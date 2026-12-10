//
// Copyright (c) 2025 ZettaScale Technology / local Android memfd backport
//
// SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
//
//! Data segment backed by `memfd_create`, with fd export via the SCM_RIGHTS side channel.

use std::{
    ffi::CString,
    num::NonZeroUsize,
    os::fd::{AsRawFd, OwnedFd},
    ptr::NonNull,
    sync::Arc,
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
use rand::Rng;
use zenoh_result::{bail, ZResult};

use crate::{
    api::{
        client::shm_segment::ShmSegment,
        common::types::{ChunkID, PtrInSegment, SegmentID},
        provider::{
            chunk::{AllocatedChunk, ChunkDescriptor},
            memory_layout::MemoryLayout,
        },
    },
    memfd_sidechannel::{connect_recv_fd, MemfdFdServer},
};

const SEGMENT_DEDICATE_TRIES: usize = 100;
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub(crate) struct MemfdShmSegment {
    id: SegmentID,
    len: NonZeroUsize,
    data_ptr: NonNull<std::ffi::c_void>,
    _fd: OwnedFd,
    _server: Option<MemfdFdServer>,
}

// SAFETY: mapping is process-shared; callers serialize mutations via SHM protocols.
unsafe impl Send for MemfdShmSegment {}
unsafe impl Sync for MemfdShmSegment {}

impl MemfdShmSegment {
    pub(crate) fn create(alloc_size: NonZeroUsize) -> ZResult<Self> {
        for _ in 0..SEGMENT_DEDICATE_TRIES {
            let id: SegmentID = rand::thread_rng().gen();
            match Self::create_with_id(id, alloc_size) {
                Ok(seg) => {
                    tracing::debug!("Created memfd SHM segment, len: {alloc_size}, id: {id}");
                    return Ok(seg);
                }
                Err(e) => {
                    tracing::trace!("memfd segment id {id} create retry: {e}");
                }
            }
        }
        bail!("Unable to dedicate memfd shm segment after {SEGMENT_DEDICATE_TRIES} tries!");
    }

    fn create_with_id(id: SegmentID, len: NonZeroUsize) -> ZResult<Self> {
        // If a stale socket exists for this id, treat as collision.
        let sock = crate::memfd_sidechannel::socket_path_for_id("d", id as u64);
        if sock.exists() {
            bail!("memfd segment socket already exists for id {id}");
        }

        let name = CString::new(format!("zenoh-memfd-{id}"))?;
        let fd = memfd_create(
            &name,
            MemFdCreateFlag::MFD_CLOEXEC | MemFdCreateFlag::MFD_ALLOW_SEALING,
        )?;
        ftruncate(&fd, len.get() as i64)?;

        let len = {
            let stat = fstat(fd.as_raw_fd())?;
            NonZeroUsize::new(stat.st_size as usize)
                .ok_or_else(|| zenoh_result::zerror!("memfd size is zero"))?
        };

        let data_ptr = Self::map(len, &fd)?;
        let serve_fd = fd.try_clone()?;
        let server = MemfdFdServer::start("d", id as u64, len, serve_fd)?;

        Ok(Self {
            id,
            len,
            data_ptr,
            _fd: fd,
            _server: Some(server),
        })
    }

    pub(crate) fn open(id: SegmentID) -> ZResult<Self> {
        let (len, fd) = connect_recv_fd("d", id as u64, OPEN_TIMEOUT)?;
        let data_ptr = Self::map(len, &fd)?;
        tracing::debug!("Opened memfd SHM segment, id: {id}, len: {len}");
        Ok(Self {
            id,
            len,
            data_ptr,
            _fd: fd,
            _server: None,
        })
    }

    pub(crate) fn id(&self) -> SegmentID {
        self.id
    }

    pub(crate) fn len(&self) -> NonZeroUsize {
        self.len
    }

    pub(crate) fn as_ptr(&self) -> *mut u8 {
        self.data_ptr.as_ptr() as *mut u8
    }

    pub(crate) fn allocated_chunk(
        self: Arc<Self>,
        buf: NonNull<u8>,
        layout: &MemoryLayout,
    ) -> AllocatedChunk {
        // SAFETY: buf belongs to this segment mapping.
        let offset = unsafe { buf.as_ptr().offset_from(self.as_ptr()) as u32 };
        AllocatedChunk {
            descriptor: ChunkDescriptor::new(self.id, offset, layout.size()),
            data: PtrInSegment::new(buf.as_ptr(), self),
        }
    }

    fn map(len: NonZeroUsize, fd: &OwnedFd) -> ZResult<NonNull<std::ffi::c_void>> {
        let prot = ProtFlags::PROT_READ | ProtFlags::PROT_WRITE;
        let flags = MapFlags::MAP_SHARED;
        // SAFETY: valid memfd, non-zero len, MAP_SHARED.
        let ptr = unsafe { mmap(None, len, prot, flags, fd, 0) }?;
        if let Err(e) = unsafe { nix::sys::mman::mlock(ptr, len.get()) } {
            tracing::debug!("memfd mlock skipped: {e}");
        }
        Ok(ptr)
    }
}

impl Drop for MemfdShmSegment {
    fn drop(&mut self) {
        // SAFETY: ptr/len from our mmap.
        if let Err(e) = unsafe { munmap(self.data_ptr, self.len.get()) } {
            tracing::debug!("memfd munmap failed: {e}");
        }
    }
}

impl ShmSegment for MemfdShmSegment {
    fn map(&self, chunk: ChunkID) -> ZResult<*mut u8> {
        let offset = chunk as usize;
        if offset >= self.len.get() {
            bail!(
                "memfd chunk offset {offset} out of segment bounds ({})",
                self.len
            );
        }
        // SAFETY: offset checked against len.
        Ok(unsafe { self.as_ptr().add(offset) })
    }
}
