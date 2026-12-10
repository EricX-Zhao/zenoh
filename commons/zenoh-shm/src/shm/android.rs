//
// Copyright (c) 2025 ZettaScale Technology / local Android memfd backport
//
// SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
//
//! Android SHM platform: `memfd_create` + Unix `SCM_RIGHTS` fd passing.
//!
//! Android/bionic has no POSIX `shm_open` / `/dev/shm`. Segments are anonymous
//! memfds; the creator serves the fd over a Unix socket so peers can attach by id.

use std::{
    ffi::CString,
    num::NonZeroUsize,
    os::fd::{AsRawFd, OwnedFd},
    ptr::NonNull,
    time::Duration,
};

use nix::{
    sys::{
        memfd::{memfd_create, MemFdCreateFlag},
        mman::{mmap, munmap, MapFlags, ProtFlags},
        stat::fstat,
    },
    unistd::ftruncate,
};

use super::{SegmentCreateError, SegmentID, SegmentOpenError, ShmCreateResult, ShmOpenResult};
use crate::memfd_sidechannel::{connect_recv_fd, MemfdFdServer};

const OPEN_TIMEOUT: Duration = Duration::from_secs(10);

pub struct SegmentImpl<ID: SegmentID> {
    fd: OwnedFd,
    len: NonZeroUsize,
    data_ptr: NonNull<std::ffi::c_void>,
    id: ID,
    /// Keeps the SCM_RIGHTS accept loop alive while we own the segment (creator only).
    _server: Option<MemfdFdServer>,
}

impl<ID: SegmentID> std::fmt::Debug for SegmentImpl<ID> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentImpl")
            .field("fd", &self.fd.as_raw_fd())
            .field("len", &self.len)
            .field("data_ptr", &self.data_ptr)
            .field("id", &self.id.into())
            .finish()
    }
}

impl<ID: SegmentID> SegmentImpl<ID> {
    pub fn create(id: ID, len: NonZeroUsize) -> ShmCreateResult<Self> {
        let name = CString::new(format!("zenoh-{}", id.into())).map_err(|_| {
            SegmentCreateError::OsError(0)
        })?;

        let fd = memfd_create(
            &name,
            MemFdCreateFlag::MFD_CLOEXEC | MemFdCreateFlag::MFD_ALLOW_SEALING,
        )
        .map_err(|e| SegmentCreateError::OsError(e as u32))?;

        ftruncate(&fd, len.get() as i64).map_err(|e| SegmentCreateError::OsError(e as u32))?;

        let len = {
            let stat = fstat(fd.as_raw_fd()).map_err(|e| SegmentCreateError::OsError(e as u32))?;
            NonZeroUsize::new(stat.st_size as usize).ok_or(SegmentCreateError::OsError(0))?
        };

        let data_ptr = Self::map(len, &fd).map_err(|e| SegmentCreateError::OsError(e as u32))?;

        // Serve this fd to other processes that open(id).
        let serve_fd = fd.try_clone().map_err(|e| {
            SegmentCreateError::OsError(e.raw_os_error().unwrap_or(0) as u32)
        })?;
        let server = MemfdFdServer::start("s", id.into(), len, serve_fd).map_err(|e| {
            SegmentCreateError::OsError(e.raw_os_error().unwrap_or(0) as u32)
        })?;

        tracing::trace!(
            "android memfd Segment::create id={} len={} fd={}",
            id.into(),
            len,
            fd.as_raw_fd()
        );

        Ok(Self {
            fd,
            len,
            data_ptr,
            id,
            _server: Some(server),
        })
    }

    pub fn open(id: ID) -> ShmOpenResult<Self> {
        let (len, fd) = connect_recv_fd("s", id.into(), OPEN_TIMEOUT).map_err(|e| {
            tracing::debug!("android memfd Segment::open({}) failed: {e}", id.into());
            SegmentOpenError::OsError(e.raw_os_error().unwrap_or(0) as u32)
        })?;

        let data_ptr = Self::map(len, &fd).map_err(|e| SegmentOpenError::OsError(e as u32))?;

        tracing::trace!(
            "android memfd Segment::open id={} len={} fd={}",
            id.into(),
            len,
            fd.as_raw_fd()
        );

        Ok(Self {
            fd,
            len,
            data_ptr,
            id,
            _server: None,
        })
    }

    pub fn ensure_not_persistent(_id: ID) {
        // memfd is anonymous; nothing persists in a filesystem namespace.
        // Best-effort: remove a stale side-channel socket if present.
        let path = crate::memfd_sidechannel::socket_path_for_id("s", _id.into());
        let _ = std::fs::remove_file(path);
    }

    pub fn id(&self) -> ID {
        self.id
    }

    pub fn len(&self) -> NonZeroUsize {
        self.len
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.data_ptr.as_ptr() as _
    }

    fn map(len: NonZeroUsize, fd: &OwnedFd) -> nix::Result<NonNull<std::ffi::c_void>> {
        let prot = ProtFlags::PROT_READ | ProtFlags::PROT_WRITE;
        let flags = MapFlags::MAP_SHARED;
        // SAFETY: no unsafe flags; fd is a valid memfd.
        let ptr = unsafe { mmap(None, len, prot, flags, fd, 0) }?;
        // mlock is best-effort on Android (may require CAP_IPC_LOCK / fail for large maps).
        if let Err(e) = unsafe { nix::sys::mman::mlock(ptr, len.get()) } {
            tracing::debug!("android memfd mlock skipped: {e}");
        }
        Ok(ptr)
    }
}

impl<ID: SegmentID> Drop for SegmentImpl<ID> {
    fn drop(&mut self) {
        // SAFETY: data_ptr/len from our mmap.
        if let Err(e) = unsafe { munmap(self.data_ptr, self.len.get()) } {
            tracing::debug!("munmap() failed: {e}");
        }
        // OwnedFd drop closes the fd; MemfdFdServer drop stops the accept thread.
    }
}
