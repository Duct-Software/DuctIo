// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Owned protocol lifecycle binding wires to `DuctHandler` instances.

use crate::duct_callback;
use crate::duct_error::{DuctError, DuctResult};
use crate::duct_handler::{DuctHandler, DuctProtoState};
use crate::duct_noise::DuctNoiseWire;
#[cfg(feature = "tls-openssl")]
use crate::duct_wire::DuctTlsWire;
use crate::duct_wire::{duct_wire_build_custom, DuctCustomWire, DuctWireKind};
use duct_ffi as ffi;
use std::{
    ffi::CString,
    ptr::{self, NonNull},
    sync::Arc,
    time::Duration,
};

/// Owned protocol binding a wire codec to a [`DuctHandler`].
pub struct DuctProto {
    pub(crate) raw: NonNull<ffi::duct_proto_t>,
    _name: CString,
    pub(crate) state: Box<DuctProtoState>,
    _wire: DuctWireKind,
}

impl DuctProto {
    /// Length-prefixed TCP/stream protocol (`max_frame == 0` picks C default: 1 MiB).
    pub fn plain(
        name: &str,
        max_frame: usize,
        handler: Arc<dyn DuctHandler>,
    ) -> DuctResult<Self> {
        let ptr = unsafe { ffi::duct_wire_create_length_prefix(max_frame) };
        let wire = DuctWireKind::Plain(NonNull::new(ptr).ok_or(DuctError::CreationFailed)?);
        let wire_max = unsafe { (*wire.ptr()).max_frame };
        Self::build(name, handler, wire, wire_max)
    }

    /// Packet-preserving datagram protocol (`max_dgram == 0` picks C default `duct_udp4_payload_max`).
    pub fn datagram(
        name: &str,
        max_dgram: usize,
        handler: Arc<dyn DuctHandler>,
    ) -> DuctResult<Self> {
        let ptr = unsafe { ffi::duct_wire_create_dgram_batch(max_dgram, false) };
        let wire = DuctWireKind::Plain(NonNull::new(ptr).ok_or(DuctError::CreationFailed)?);
        let wire_max = unsafe { (*wire.ptr()).max_frame };
        Self::build(name, handler, wire, wire_max)
    }

    pub fn custom(
        name: &str,
        codec: Arc<dyn DuctCustomWire>,
        handler: Arc<dyn DuctHandler>,
    ) -> DuctResult<Self> {
        let raw = duct_wire_build_custom(name, codec)?;
        let wire = DuctWireKind::Plain(raw);
        let wire_max = unsafe { (*wire.ptr()).max_frame };
        Self::build(name, handler, wire, wire_max)
    }

    #[cfg(feature = "tls-openssl")]
    pub fn tls_server(
        name: &str,
        wire: DuctTlsWire,
        handler: Arc<dyn DuctHandler>,
    ) -> DuctResult<Self> {
        Self::build(name, handler, DuctWireKind::Tls(wire), 0)
    }

    pub fn sealed(
        name: &str,
        noise: DuctNoiseWire,
        handler: Arc<dyn DuctHandler>,
    ) -> DuctResult<Self> {
        Self::build(name, handler, DuctWireKind::Noise(noise), 0)
    }

    pub fn with_timeouts(mut self, idle: Duration, handshake: Duration) -> DuctResult<Self> {
        let idle_ms: u32 = idle
            .as_millis()
            .try_into()
            .map_err(|_| DuctError::InvalidInput)?;
        let handshake_ms: u32 = handshake
            .as_millis()
            .try_into()
            .map_err(|_| DuctError::InvalidInput)?;
        if (!idle.is_zero() && idle_ms == 0) || (!handshake.is_zero() && handshake_ms == 0) {
            return Err(DuctError::InvalidInput);
        }
        let mut cfg = unsafe { self.raw.as_ref().cfg };
        cfg.idle_timeout_ms = idle_ms;
        cfg.join_auth_timeout_ms = handshake_ms;
        self.rebuild_cfg(&cfg)?;
        Ok(self)
    }

    /// Override per-response payload cap (`0` disables explicit host/admit cap).
    pub fn with_max_response(mut self, cap: usize) -> DuctResult<Self> {
        let mut cfg = unsafe { self.raw.as_ref().cfg };
        cfg.max_response = cap;
        self.rebuild_cfg(&cfg)?;
        self.state.max_response = cap;
        Ok(self)
    }

    fn rebuild_cfg(&mut self, cfg: &ffi::duct_proto_cfg_t) -> DuctResult<()> {
        let raw =
            NonNull::new(unsafe { ffi::duct_proto_create(cfg) }).ok_or(DuctError::CreationFailed)?;
        let old = std::mem::replace(&mut self.raw, raw);
        unsafe {
            ffi::duct_proto_destroy(old.as_ptr());
        }
        Ok(())
    }

    fn build(
        name: &str,
        handler: Arc<dyn DuctHandler>,
        wire: DuctWireKind,
        wire_max: usize,
    ) -> DuctResult<Self> {
        let name = CString::new(name).map_err(|_| DuctError::InvalidInput)?;
        let sealed = matches!(wire, DuctWireKind::Noise(_));
        let mut state = Box::new(DuctProtoState {
            handler,
            engine_id: 0,
            sealed,
            max_response: wire_max,
        });
        let mut cfg = ffi::duct_proto_cfg_t::default();
        cfg.name = name.as_ptr();
        cfg.wire = wire.ptr();
        cfg.on_frame = Some(duct_callback::duct_cb_on_frame);
        cfg.create_state_ctx = (&mut *state as *mut DuctProtoState).cast();
        cfg.user_ctx = ptr::null_mut();
        cfg.create_state = Some(duct_callback::duct_cb_create_state);
        cfg.destroy_state = Some(duct_callback::duct_cb_destroy_state);
        cfg.on_session_open = Some(duct_callback::duct_cb_on_open);
        cfg.on_session_close = Some(duct_callback::duct_cb_on_close);
        cfg.on_error = Some(duct_callback::duct_cb_on_error);
        if state.sealed {
            cfg.on_peer_auth = Some(duct_callback::duct_cb_on_peer_auth);
        }
        cfg.on_conn_join = Some(duct_callback::duct_cb_on_conn_join);
        cfg.on_conn_lost = Some(duct_callback::duct_cb_on_conn_lost);
        cfg.on_send_done = Some(duct_callback::duct_cb_on_send_done);
        cfg.on_timer = Some(duct_callback::duct_cb_on_timer);
        // Leave cfg.max_response at 0 by default (matches C duct_proto_create_tcp coarse admit),
        // while keeping wire_max for host post/reply bounds unless overridden via with_max_response.
        cfg.max_response = 0;
        let raw = NonNull::new(unsafe { ffi::duct_proto_create(&cfg) })
            .ok_or(DuctError::CreationFailed)?;
        Ok(Self {
            raw,
            _name: name,
            state,
            _wire: wire,
        })
    }
}

impl Drop for DuctProto {
    fn drop(&mut self) {
        unsafe {
            ffi::duct_proto_destroy(self.raw.as_ptr());
        }
    }
}
