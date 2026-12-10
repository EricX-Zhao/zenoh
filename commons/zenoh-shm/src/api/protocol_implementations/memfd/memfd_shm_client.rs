//
// Copyright (c) 2025 ZettaScale Technology / local Android memfd backport
//
// SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
//

use std::sync::Arc;

use zenoh_result::ZResult;

use super::{memfd_shm_segment::MemfdShmSegment, protocol_id::MEMFD_PROTOCOL_ID};
use crate::api::{
    client::{shm_client::ShmClient, shm_segment::ShmSegment},
    common::{
        types::{ProtocolID, SegmentID},
        with_id::WithProtocolID,
    },
};

/// Client factory for the memfd shared-memory protocol.
///
/// `attach` connects to the creator's Unix-socket side channel and receives the
/// memfd via `SCM_RIGHTS`, then mmaps it.
#[zenoh_macros::unstable_doc]
#[derive(Debug, Default, Clone, Copy)]
pub struct MemfdShmClient;

impl WithProtocolID for MemfdShmClient {
    fn id(&self) -> ProtocolID {
        MEMFD_PROTOCOL_ID
    }
}

impl ShmClient for MemfdShmClient {
    #[zenoh_macros::unstable_doc]
    fn attach(&self, segment: SegmentID) -> ZResult<Arc<dyn ShmSegment>> {
        Ok(Arc::new(MemfdShmSegment::open(segment)?))
    }
}
