// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Protocol handler trait, frame metadata, and shared session state definitions.

use crate::duct_inter::DuctSession;
use std::sync::{atomic::AtomicBool, Arc};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DuctDialId(pub(crate) u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DuctProtoId {
    pub(crate) index: usize,
    pub(crate) engine_id: u64,
}

/// Snapshot of native per-connection counters captured before frame acceptance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DuctConnCounters {
    pub rx_frames: u64,
    pub rx_bytes: u64,
    pub tx_frames: u64,
    pub tx_bytes: u64,
    pub tx_refused: u64,
}

/// Metadata and borrowed payload delivered to [`DuctHandler::on_frame`].
pub struct DuctFrameCtx<'a> {
    pub conn_id: u32,
    pub flags: u8,
    pub counters: DuctConnCounters,
    pub payload: &'a [u8],
}

pub enum DuctFrameAction {
    Accept(Option<Vec<u8>>),
    /// Hold a stream frame until `DuctEngine::wake` is called.
    Defer,
    Drop,
}

/// Unified worker-thread protocol callback contract.
/// Methods execute on DuctIo workers inside `catch_unwind` and must never block.
pub trait DuctHandler: Send + Sync + 'static {
    fn on_open(&self, _session: DuctSession) {}
    fn on_close(&self, _session: DuctSession, _reason: u8) {}
    fn on_error(&self, _session: Option<DuctSession>, _code: i32) {}
    fn on_dial_open(&self, _dial: DuctDialId, _session: DuctSession) {}
    fn on_dial_error(&self, _dial: DuctDialId, _code: i32) {}
    fn on_peer_key(&self, _session: DuctSession, _key: &[u8]) -> bool {
        false
    }
    fn on_conn_join(&self, _session: DuctSession, _conn_id: u32) {}
    fn on_conn_lost(&self, _session: DuctSession, _conn_id: u32, _reason: u8) {}
    fn on_send_done(&self, _session: DuctSession, _conn_id: u32, _frontier: u64, _result: i32) {}
    /// Handle an accepted frame on `session`. Panicking or returning a payload larger than
    /// the protocol's configured response limit closes `session` (`close_internal_error`).
    fn on_frame(&self, _session: DuctSession, _ctx: &DuctFrameCtx<'_>) -> DuctFrameAction {
        DuctFrameAction::Accept(None)
    }
    /// Handle a keyed session timer tick. Panicking or returning a payload larger than
    /// the protocol's configured response limit closes `session` (`close_internal_error`).
    fn on_timer(&self, _session: DuctSession, _key: u32) -> Option<Vec<u8>> {
        None
    }
    fn on_engine_timer(&self, _tag: u64) {}
}

pub(crate) struct DuctDialCtx {
    pub(crate) id: DuctDialId,
    pub(crate) handler: Arc<dyn DuctHandler>,
}

pub(crate) struct DuctProtoState {
    pub(crate) handler: Arc<dyn DuctHandler>,
    pub(crate) engine_id: u64,
    pub(crate) sealed: bool,
    pub(crate) max_response: usize,
}

pub(crate) struct DuctSessionState {
    pub(crate) handler: Arc<dyn DuctHandler>,
    pub(crate) token: u64,
    pub(crate) engine_id: u64,
    pub(crate) max_response: usize,
    pub(crate) dial: Option<Box<DuctDialCtx>>,
    /// Kept solely for sealed sessions: `src/duct_worker.c#s_peer_auth_fire` and
    /// `s_dispatch_sealed_frame` / `s_dispatch_dgram` can dispatch `on_frame` in the
    /// same turn after `on_peer_auth` rejects the peer via `close_target_session`.
    pub(crate) accepted: AtomicBool,
}

impl DuctSessionState {
    #[inline]
    pub(crate) fn session(&self) -> DuctSession {
        DuctSession {
            raw: self.token,
            engine_id: self.engine_id,
            max_response: self.max_response,
        }
    }
}
