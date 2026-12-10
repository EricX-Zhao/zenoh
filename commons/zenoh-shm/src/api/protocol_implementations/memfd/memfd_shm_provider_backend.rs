//
// Copyright (c) 2025 ZettaScale Technology / local Android memfd backport
//
// SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
//
//! Talc-backed [`ShmProviderBackend`] using memfd segments (Android / Linux).

use std::{
    alloc::Layout,
    ptr::NonNull,
    slice,
    sync::{Arc, Mutex},
};

use talc::{ErrOnOom, Talc};
use zenoh_core::{zlock, Resolvable, Wait};
use zenoh_result::ZResult;

use super::{memfd_shm_segment::MemfdShmSegment, protocol_id::MEMFD_PROTOCOL_ID};
use crate::api::{
    common::{types::ProtocolID, with_id::WithProtocolID},
    provider::{
        chunk::ChunkDescriptor,
        memory_layout::MemoryLayout,
        shm_provider_backend::ShmProviderBackend,
        types::{AllocAlignment, ChunkAllocResult, ZAllocError, ZLayoutError},
    },
};

/// Builder to create a memfd SHM provider backend.
#[zenoh_macros::unstable_doc]
pub struct MemfdShmProviderBackendBuilder<Layout> {
    layout: Layout,
}

impl<Layout> std::fmt::Debug for MemfdShmProviderBackendBuilder<Layout> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemfdShmProviderBackendBuilder")
            .field("layout", &"..")
            .finish()
    }
}

#[zenoh_macros::unstable_doc]
impl<Layout> Resolvable for MemfdShmProviderBackendBuilder<Layout> {
    type To = ZResult<MemfdShmProviderBackend>;
}

#[zenoh_macros::unstable_doc]
impl<Layout: TryInto<MemoryLayout>> Wait for MemfdShmProviderBackendBuilder<Layout>
where
    Layout::Error: Into<ZLayoutError>,
{
    fn wait(self) -> <Self as Resolvable>::To {
        MemfdShmProviderBackend::new(&self.layout.try_into().map_err(Into::into)?)
    }
}

/// A talc allocator over a single memfd-backed shared segment.
#[zenoh_macros::unstable_doc]
pub struct MemfdShmProviderBackend {
    segment: Arc<MemfdShmSegment>,
    talc: Mutex<Talc<ErrOnOom>>,
    alignment: AllocAlignment,
}

impl std::fmt::Debug for MemfdShmProviderBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemfdShmProviderBackend")
            .field("segment_id", &self.segment.id())
            .field("segment_len", &self.segment.len())
            .field("alignment", &self.alignment)
            .finish()
    }
}

impl MemfdShmProviderBackend {
    /// Get the builder to construct a new instance.
    #[zenoh_macros::unstable_doc]
    pub fn builder<Layout>(layout: Layout) -> MemfdShmProviderBackendBuilder<Layout> {
        MemfdShmProviderBackendBuilder { layout }
    }

    fn new(layout: &MemoryLayout) -> ZResult<Self> {
        let segment = Arc::new(MemfdShmSegment::create(layout.size())?);
        let real_size = segment.len().get();
        let ptr = segment.as_ptr();

        let mut talc = Talc::new(ErrOnOom);
        // SAFETY: whole segment is a valid exclusive arena for this talc instance.
        unsafe {
            talc.claim(slice::from_raw_parts_mut(ptr, real_size).into())
                .map_err(|_| "Error initializing Memfd Talc backend!")?;
        }

        tracing::trace!(
            "Created MemfdShmProviderBackend id {}, layout {:?}",
            segment.id(),
            layout
        );

        Ok(Self {
            segment,
            talc: Mutex::new(talc),
            alignment: layout.alignment(),
        })
    }
}

impl WithProtocolID for MemfdShmProviderBackend {
    fn id(&self) -> ProtocolID {
        MEMFD_PROTOCOL_ID
    }
}

impl ShmProviderBackend for MemfdShmProviderBackend {
    fn alloc(&self, layout: &MemoryLayout) -> ChunkAllocResult {
        tracing::trace!("MemfdShmProviderBackend::alloc({:?})", layout);

        // SAFETY: layout comes from MemoryLayout.
        let alloc_layout = unsafe {
            Layout::from_size_align_unchecked(
                layout.size().get(),
                layout.alignment().get_alignment_value().get(),
            )
        };

        let alloc = {
            let mut lock = zlock!(self.talc);
            // SAFETY: layout is valid.
            unsafe { lock.malloc(alloc_layout) }
        };

        match alloc {
            Ok(buf) => Ok(self.segment.clone().allocated_chunk(buf, layout)),
            Err(_) => Err(ZAllocError::OutOfMemory),
        }
    }

    fn free(&self, chunk: &ChunkDescriptor) {
        // SAFETY: descriptor belongs to this segment / layout.
        let alloc_layout = unsafe {
            Layout::from_size_align_unchecked(
                chunk.len.get(),
                self.alignment.get_alignment_value().get(),
            )
        };
        // SAFETY: chunk offset is within segment.
        let ptr = unsafe { self.segment.as_ptr().add(chunk.chunk as usize) };
        // SAFETY: ptr+layout from our allocator.
        unsafe { zlock!(self.talc).free(NonNull::new_unchecked(ptr), alloc_layout) };
    }

    fn defragment(&self) -> usize {
        0
    }

    fn available(&self) -> usize {
        0
    }

    fn layout_for(&self, layout: MemoryLayout) -> Result<MemoryLayout, ZLayoutError> {
        layout.extend(self.alignment)
    }
}
