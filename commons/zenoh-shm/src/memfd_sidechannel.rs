//
// Copyright (c) 2025 ZettaScale Technology / local Android memfd backport
//
// SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
//
//! Unix abstract-socket side channel that passes memfd fds with `SCM_RIGHTS`.
//!
//! Android SELinux denies binding filesystem Unix sockets under `/data/local/tmp`
//! for the shell UID; abstract-namespace names (`\0zenoh.memfd...`) work.

use std::{
    io::{self, IoSlice, IoSliceMut},
    num::NonZeroUsize,
    os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use nix::{
    cmsg_space,
    sys::socket::{
        accept, bind, connect, listen, recvmsg, sendmsg, socket, AddressFamily, Backlog,
        ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType, UnixAddr,
    },
    unistd::close,
};

const OFFER_LEN: usize = 8; // len:u64 little-endian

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

/// RAII guard: keeps an accept-loop thread alive for an abstract Unix socket.
#[derive(Debug)]
pub struct MemfdFdServer {
    ns: &'static str,
    id: u64,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    listen_fd: RawFd,
}

impl MemfdFdServer {
    /// Bind abstract name `zenoh.memfd.{ns}.{id}` and serve `fd` until drop.
    pub fn start(ns: &'static str, id: u64, len: NonZeroUsize, fd: OwnedFd) -> io::Result<Self> {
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

        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = Arc::clone(&stop);
        let listen_raw = listen_fd.as_raw_fd();
        // Keep OwnedFd alive in the thread via into_raw + close on exit; also store raw for Drop.
        let listen_raw_owned = listen_fd.into_raw_fd();
        let memfd_raw = fd.into_raw_fd(); // thread owns both fds

        let join = thread::Builder::new()
            .name(format!("zenoh-memfd-{ns}-{id}"))
            .spawn(move || {
                while !stop_t.load(Ordering::Relaxed) {
                    match accept(listen_raw_owned) {
                        Ok(conn) => {
                            if let Err(e) = send_fd(conn, len, memfd_raw) {
                                tracing::debug!("memfd fd serve to peer failed: {e}");
                            }
                            let _ = close(conn);
                        }
                        Err(nix::errno::Errno::EAGAIN) => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(e) => {
                            tracing::debug!("memfd fd server accept error: {e}");
                            break;
                        }
                    }
                }
                let _ = close(listen_raw_owned);
                let _ = close(memfd_raw);
            })?;

        // listen_raw is the same as listen_raw_owned; keep for Drop wake-up only.
        let _ = listen_raw;
        tracing::trace!("memfd fd server listening on abstract {}", abstract_name(ns, id));
        Ok(Self {
            ns,
            id,
            stop,
            join: Some(join),
            listen_fd: -1, // thread owns the fd now
        })
    }
}

impl Drop for MemfdFdServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        // Best-effort: remove any legacy filesystem socket left by older builds.
        let _ = std::fs::remove_file(socket_path_for_id(self.ns, self.id));
        let _ = self.listen_fd;
    }
}

/// Connect to the creator's abstract socket and receive a memfd. Retries until `timeout`.
pub fn connect_recv_fd(ns: &str, id: u64, timeout: Duration) -> io::Result<(NonZeroUsize, OwnedFd)> {
    let addr = abstract_addr(ns, id)?;
    let deadline = Instant::now() + timeout;
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "memfd abstract socket not ready");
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
                thread::sleep(Duration::from_millis(50));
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
                // sock drops here
                thread::sleep(Duration::from_millis(50));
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
