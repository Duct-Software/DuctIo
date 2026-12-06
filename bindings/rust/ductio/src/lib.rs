// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Safe, owner-thread cross-platform Rust SDK for DuctIo (`duct_ffi`).
//!
//! One engine per process. Methods on [`DuctEngine`] run on its owner thread;
//! [`DuctHandler`] callbacks run on DuctIo worker threads and must return promptly.
//! No borrowed C slice or [`DuctSession`] outlives its callback without copying.

#![warn(unsafe_op_in_unsafe_fn)]

mod duct_callback;
mod duct_crypto;
mod duct_engine;
mod duct_error;
mod duct_handler;
mod duct_inter;
mod duct_noise;
mod duct_proto;
mod duct_socket;
mod duct_wire;

pub use duct_crypto::{duct_ct_equal, duct_hmac_sha256, duct_random_bytes};
pub use duct_engine::{
    DuctConnPoolStats, DuctEngine, DuctListener, DuctRuntimeStats, DuctSocketAttach,
    DUCT_SESSION_TIMER_KEYS,
};
pub use duct_error::{DuctError, DuctResult};
pub use duct_handler::{
    DuctConnCounters, DuctDialId, DuctFrameAction, DuctFrameCtx, DuctHandler, DuctProtoId,
};
pub use duct_inter::{DuctInterHost, DuctInterIngress, DuctSession};
pub use duct_noise::{DuctNoiseHandshake, DuctNoiseKeypair, DuctNoiseWire};
pub use duct_proto::DuctProto;
pub use duct_socket::DuctOwnedSocket;
#[cfg(feature = "tls-openssl")]
pub use duct_wire::DuctTlsWire;
pub use duct_wire::{DuctCustomWire, DuctParseResult, DuctSealMuxTable};
