//
// Copyright (c) 2025 ZettaScale Technology / local Android memfd backport
//
// SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
//

use crate::api::common::types::ProtocolID;

/// Protocol identifier for the memfd + SCM_RIGHTS SHM backend.
///
/// Distinct from POSIX_PROTOCOL_ID (= 0).
#[zenoh_macros::unstable_doc]
pub const MEMFD_PROTOCOL_ID: ProtocolID = 0x4D46_4400; // 'MFD\0'
