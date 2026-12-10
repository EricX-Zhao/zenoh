//
// Copyright (c) 2025 ZettaScale Technology / local Android memfd backport
//
// SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
//
//! Unix abstract-socket side channel that passes memfd fds with `SCM_RIGHTS`.
//!
//! Android SELinux denies binding filesystem Unix sockets under `/data/local/tmp`
//! for the shell UID; abstract-namespace names (`\0zenoh.memfd...`) work.
//!
//! FD serving uses a **process-wide** blocking `poll` thread plus an `eventfd`
//! wake-up. Segment create/drop only registers/unregisters listen sockets; there
//! is no per-segment busy-wait sleep loop.

use std::{
    collections::{HashMap, VecDeque},
    io::{self, IoSlice, IoSliceMut},
    num::NonZeroUsize,
    os::fd::{AsFd, AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
    sync::{mpsc, Arc, Mutex, OnceLock},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use nix::{
    cmsg_space,
    errno::Errno,
    poll::{poll, PollFd, PollFlags, PollTimeout},
    sys::{
        eventfd::{EfdFlags, EventFd},
        socket::{
            accept, bind, connect, listen, recvmsg, sendmsg, socket, AddressFamily, Backlog,
            ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType, UnixAddr,
        },
    },
    unistd::close,
};

const OFFER_LEN: usize = 8; // len:u64 little-endian

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SegKey {
    ns: &'static str,
    id: u64,
}

fn abstract_name(ns: &str, id: u64) -> String {
    // Keep well under sun_path limit (~108).
    format!("zenoh.memfd.{ns}.{id}")
}

fn abstract_addr(ns: &str, id: u64) -> io::Result<UnixAddr> {
    let name = abstract_name(ns, id);
    UnixAddr::new_abstract(name.as_bytes()).map_err(io::Error::from)
}

fn offer_bytes(len: NonZeroUsize) -> [u8; OFFER_LEN] {
    (len.get() as u64).to_le_bytes()
}

fn parse_offer(buf: &[u8]) -> io::Result<NonZeroUsize> {
    if buf.len() < OFFER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "memfd offer truncated",
        ));
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&buf[..8]);
    let n = u64::from_le_bytes(raw) as usize;
    NonZeroUsize::new(n).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "memfd offer length is zero")
    })
}

fn send_fd(conn_fd: RawFd, len: NonZeroUsize, memfd: RawFd) -> io::Result<()> {
    let payload = offer_bytes(len);
    let iov = [IoSlice::new(&payload)];
    let fds = [memfd];
    let cmsgs = [ControlMessage::ScmRights(&fds)];
    sendmsg::<()>(conn_fd, &iov, &cmsgs, MsgFlags::empty(), None).map_err(io::Error::from)?;
    Ok(())
}

fn recv_fd(conn_fd: RawFd) -> io::Result<(NonZeroUsize, OwnedFd)> {
    let mut buf = [0u8; OFFER_LEN];
    let mut iov = [IoSliceMut::new(&mut buf)];
    let mut cmsg = cmsg_space!([RawFd; 1]);
    let msg = recvmsg::<()>(conn_fd, &mut iov, Some(&mut cmsg), MsgFlags::empty())
        .map_err(io::Error::from)?;

    let nbytes = msg.bytes.min(OFFER_LEN);
    let mut got_fd: Option<RawFd> = None;
    for c in msg.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = c {
            if let Some(&fd) = fds.first() {
                got_fd = Some(fd);
            }
        }
    }
    drop(iov);
    let len = parse_offer(&buf[..nbytes])?;
    let raw = got_fd.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "no SCM_RIGHTS fd in message")
    })?;
    // SAFETY: fd received via SCM_RIGHTS; take ownership.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    Ok((len, owned))
}

/// Path helper kept for cleanup of any legacy filesystem sockets.
pub fn socket_path_for_id(ns: &str, id: u64) -> std::path::PathBuf {
    let base = {
        #[cfg(target_os = "android")]
        {
            std::path::PathBuf::from("/data/local/tmp/zenoh-memfd")
        }
        #[cfg(not(target_os = "android"))]
        {
            std::env::temp_dir().join("zenoh-memfd")
        }
    };
    base.join(format!("{ns}-{id}.sock"))
}

struct LiveSeg {
    len: NonZeroUsize,
    listen: OwnedFd,
    memfd: OwnedFd,
}

enum Cmd {
    Register {
        key: SegKey,
        len: NonZeroUsize,
        listen: OwnedFd,
        memfd: OwnedFd,
        ack: mpsc::Sender<io::Result<()>>,
    },
    Unregister {
        key: SegKey,
        ack: mpsc::Sender<()>,
    },
}

struct Hub {
    eventfd: EventFd,
    cmds: Arc<Mutex<VecDeque<Cmd>>>,
    /// Thread runs for process lifetime once the first segment is registered.
    _join: JoinHandle<()>,
}

impl Hub {
    fn start() -> Self {
        let eventfd = EventFd::from_flags(EfdFlags::EFD_CLOEXEC).unwrap_or_else(|e| {
            panic!("memfd fd-serve hub: eventfd failed: {e}");
        });
        let event_dup = nix::unistd::dup(eventfd.as_raw_fd()).unwrap_or_else(|e| {
            panic!("memfd fd-serve hub: dup(eventfd) failed: {e}");
        });
        // SAFETY: freshly dup'd fd; worker owns this copy.
        let event_for_thread = unsafe { OwnedFd::from_raw_fd(event_dup) };

        let cmds = Arc::new(Mutex::new(VecDeque::<Cmd>::new()));
        let cmds_t = Arc::clone(&cmds);
        let join = thread::Builder::new()
            .name("zenoh-memfd-fdserve".into())
            .spawn(move || poll_loop(event_for_thread, cmds_t))
            .unwrap_or_else(|e| panic!("memfd fd-serve hub: spawn failed: {e}"));

        Self {
            eventfd,
            cmds,
            _join: join,
        }
    }

    fn wake(&self) {
        if let Err(e) = self.eventfd.write(1) {
            tracing::debug!("memfd fd-serve hub wake failed: {e}");
        }
    }

    fn register(
        &self,
        key: SegKey,
        len: NonZeroUsize,
        listen: OwnedFd,
        memfd: OwnedFd,
    ) -> io::Result<()> {
        let (tx, rx) = mpsc::channel();
        self.cmds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(Cmd::Register {
                key,
                len,
                listen,
                memfd,
                ack: tx,
            });
        self.wake();
        rx.recv().unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::Other,
                "memfd fd-serve hub thread gone during register",
            ))
        })
    }

    fn unregister(&self, key: SegKey) {
        let (tx, rx) = mpsc::channel();
        self.cmds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(Cmd::Unregister { key, ack: tx });
        self.wake();
        // Wait until the poll thread has removed (and dropped/closed) the fds so
        // Drop cannot race with poll/accept on a closed or reused fd.
        let _ = rx.recv();
    }
}

fn drain_accepts(seg: &LiveSeg) {
    loop {
        match accept(seg.listen.as_raw_fd()) {
            Ok(conn) => {
                if let Err(e) = send_fd(conn, seg.len, seg.memfd.as_raw_fd()) {
                    tracing::debug!("memfd fd serve to peer failed: {e}");
                }
                let _ = close(conn);
            }
            Err(Errno::EAGAIN) => break,
            Err(Errno::EINTR) => continue,
            Err(e) => {
                tracing::debug!("memfd fd server accept error: {e}");
                break;
            }
        }
    }
}

fn process_cmds(live: &mut HashMap<SegKey, LiveSeg>, cmds: &Mutex<VecDeque<Cmd>>) {
    let mut q = cmds.lock().unwrap_or_else(|e| e.into_inner());
    while let Some(cmd) = q.pop_front() {
        match cmd {
            Cmd::Register {
                key,
                len,
                listen,
                memfd,
                ack,
            } => {
                let result = if live.contains_key(&key) {
                    Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "memfd fd server already registered for {}",
                            abstract_name(key.ns, key.id)
                        ),
                    ))
                } else {
                    live.insert(
                        key,
                        LiveSeg {
                            len,
                            listen,
                            memfd,
                        },
                    );
                    tracing::trace!(
                        "memfd fd server listening on abstract {}",
                        abstract_name(key.ns, key.id)
                    );
                    Ok(())
                };
                let _ = ack.send(result);
            }
            Cmd::Unregister { key, ack } => {
                if live.remove(&key).is_some() {
                    tracing::trace!(
                        "memfd fd server stopped abstract {}",
                        abstract_name(key.ns, key.id)
                    );
                }
                // OwnedFd drop closes listen + memfd here, before ack — Drop waiters
                // only resume once the poll set no longer references those fds.
                let _ = ack.send(());
            }
        }
    }
}

fn poll_loop(event_fd: OwnedFd, cmds: Arc<Mutex<VecDeque<Cmd>>>) {
    let mut live: HashMap<SegKey, LiveSeg> = HashMap::new();
    loop {
        process_cmds(&mut live, &cmds);

        let keys: Vec<SegKey> = live.keys().copied().collect();
        let (event_readable, ready_keys) = {
            let mut pollfds: Vec<PollFd<'_>> = Vec::with_capacity(1 + keys.len());
            pollfds.push(PollFd::new(event_fd.as_fd(), PollFlags::POLLIN));
            for key in &keys {
                pollfds.push(PollFd::new(
                    live.get(key).unwrap().listen.as_fd(),
                    PollFlags::POLLIN,
                ));
            }

            match poll(&mut pollfds, PollTimeout::NONE) {
                Ok(_) => {}
                Err(Errno::EINTR) => continue,
                Err(e) => {
                    tracing::warn!("memfd fd-serve poll error: {e}");
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
            }

            let event_readable = pollfds[0]
                .revents()
                .map(|r| r.intersects(PollFlags::POLLIN | PollFlags::POLLERR))
                .unwrap_or(false);

            let mut ready_keys: Vec<SegKey> = Vec::new();
            for (i, key) in keys.iter().enumerate() {
                let readable = pollfds[i + 1]
                    .revents()
                    .map(|r| {
                        r.intersects(
                            PollFlags::POLLIN | PollFlags::POLLERR | PollFlags::POLLHUP,
                        )
                    })
                    .unwrap_or(false);
                if readable {
                    ready_keys.push(*key);
                }
            }
            (event_readable, ready_keys)
        }; // drop PollFd borrows before mutating `live`

        if event_readable {
            let mut buf = [0u8; 8];
            match nix::unistd::read(event_fd.as_raw_fd(), &mut buf) {
                Ok(_) | Err(Errno::EAGAIN) | Err(Errno::EINTR) => {}
                Err(e) => tracing::debug!("memfd eventfd read: {e}"),
            }
            process_cmds(&mut live, &cmds);
        }

        for key in ready_keys {
            if let Some(seg) = live.get(&key) {
                drain_accepts(seg);
            }
        }
    }
}

static HUB: OnceLock<Hub> = OnceLock::new();

fn hub() -> &'static Hub {
    HUB.get_or_init(Hub::start)
}

/// RAII guard: registers a listen socket with the shared poll hub until drop.
#[derive(Debug)]
pub struct MemfdFdServer {
    key: SegKey,
}

impl MemfdFdServer {
    /// Bind abstract name `zenoh.memfd.{ns}.{id}` and serve `fd` until drop.
    pub fn start(ns: &'static str, id: u64, len: NonZeroUsize, fd: OwnedFd) -> io::Result<Self> {
        let key = SegKey { ns, id };
        let addr = abstract_addr(ns, id)?;
        let listen_fd = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            None,
        )
        .map_err(io::Error::from)?;

        bind(listen_fd.as_raw_fd(), &addr).map_err(io::Error::from)?;
        listen(&listen_fd, Backlog::new(8).unwrap_or(Backlog::MAXCONN)).map_err(io::Error::from)?;

        hub().register(key, len, listen_fd, fd)?;
        Ok(Self { key })
    }
}

impl Drop for MemfdFdServer {
    fn drop(&mut self) {
        hub().unregister(self.key);
        // Best-effort: remove any legacy filesystem socket left by older builds.
        let _ = std::fs::remove_file(socket_path_for_id(self.key.ns, self.key.id));
    }
}

/// Connect to the creator's abstract socket and receive a memfd. Retries until `timeout`.
pub fn connect_recv_fd(ns: &str, id: u64, timeout: Duration) -> io::Result<(NonZeroUsize, OwnedFd)> {
    let addr = abstract_addr(ns, id)?;
    let deadline = Instant::now() + timeout;
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "memfd abstract socket not ready");
    let mut backoff = Duration::from_millis(1);
    const BACKOFF_CAP: Duration = Duration::from_millis(20);
    while Instant::now() < deadline {
        let sock = match socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_CLOEXEC,
            None,
        ) {
            Ok(s) => s,
            Err(e) => {
                last_err = io::Error::from(e);
                thread::sleep(backoff);
                backoff = (backoff * 2).min(BACKOFF_CAP);
                continue;
            }
        };
        match connect(sock.as_raw_fd(), &addr) {
            Ok(()) => {
                let raw = sock.into_raw_fd();
                let result = recv_fd(raw);
                let _ = close(raw);
                return result;
            }
            Err(e) => {
                last_err = io::Error::from(e);
                thread::sleep(backoff);
                backoff = (backoff * 2).min(BACKOFF_CAP);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "timed out waiting for memfd segment {ns}/{id} (abstract {}): {last_err}",
            abstract_name(ns, id)
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::{
        memfd::{memfd_create, MemFdCreateFlag},
        mman::{mmap, munmap, MapFlags, ProtFlags},
    };
    use nix::unistd::ftruncate;
    use std::ffi::CString;
    use std::sync::Barrier;

    #[test]
    fn shared_poll_hub_roundtrip_two_segments() {
        let barrier = Arc::new(Barrier::new(3));
        let mut servers = Vec::new();
        let mut expected = Vec::new();

        for i in 0..2u64 {
            let len = NonZeroUsize::new(4096).unwrap();
            let name = CString::new(format!("test-memfd-{i}")).unwrap();
            let fd = memfd_create(&name, MemFdCreateFlag::MFD_CLOEXEC).unwrap();
            ftruncate(&fd, len.get() as i64).unwrap();
            let ptr = unsafe {
                mmap(
                    None,
                    len,
                    ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                    MapFlags::MAP_SHARED,
                    &fd,
                    0,
                )
            }
            .unwrap();
            let msg = format!("seg-{i}");
            unsafe {
                std::ptr::copy_nonoverlapping(msg.as_ptr(), ptr.as_ptr() as *mut u8, msg.len());
            }
            unsafe { munmap(ptr, len.get()).unwrap() };

            let serve = fd.try_clone().unwrap();
            // Use a high unique id range to avoid clashing with concurrent tests.
            let id = 0x7E57_0000u64.wrapping_add(i);
            let server = MemfdFdServer::start("t", id, len, serve).unwrap();
            servers.push(server);
            expected.push((id, msg));
        }

        let mut handles = Vec::new();
        for (id, msg) in expected {
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                let (len, fd) = connect_recv_fd("t", id, Duration::from_secs(5)).unwrap();
                assert_eq!(len.get(), 4096);
                let ptr = unsafe {
                    mmap(
                        None,
                        len,
                        ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                        MapFlags::MAP_SHARED,
                        &fd,
                        0,
                    )
                }
                .unwrap();
                let got = unsafe {
                    std::slice::from_raw_parts(ptr.as_ptr() as *const u8, msg.len())
                };
                assert_eq!(got, msg.as_bytes());
                unsafe { munmap(ptr, len.get()).unwrap() };
            }));
        }

        barrier.wait();
        for h in handles {
            h.join().unwrap();
        }
        drop(servers);
    }
}
