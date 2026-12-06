// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Owner-thread DuctIo runtime facade (`!Send + !Sync`, singleton per process).

use crate::duct_callback::{
    duct_done_attach_socket, duct_done_drop, duct_invoke_boxed, duct_run_attach_inter,
    duct_run_attach_socket, duct_run_post_send, duct_run_timer_cancel, duct_run_timer_set,
    duct_run_wake, DuctPostCtx, DuctSocketAttachCtx, DuctTimerCmd,
};
use crate::duct_error::{duct_check, DuctError, DuctResult};
use crate::duct_handler::{DuctDialCtx, DuctDialId, DuctProtoId, DuctProtoState};
use crate::duct_inter::{DuctHostRunner, DuctInterHost, DuctInterIngress, DuctInterSlot, DuctSession};
use crate::duct_proto::DuctProto;
use crate::duct_socket::{duct_bad_sock, DuctOwnedSocket};
use duct_ffi as ffi;
use std::{
    ffi::CString,
    marker::PhantomData,
    net::SocketAddr,
    ptr::{self, NonNull},
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc,
    },
    time::Duration,
};

static ENGINE_ACTIVE: AtomicBool = AtomicBool::new(false);
static NEXT_ENGINE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_DIAL_ID: AtomicU64 = AtomicU64::new(1);

/// Maximum simultaneous live keyed timers per session (`duct_session_max_timer_keys` in `duct_protocol.h`).
pub const DUCT_SESSION_TIMER_KEYS: usize = ffi::duct_session_max_timer_keys as usize;

/// Process-wide conn pool readings (snapshot only, not reservations).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DuctConnPoolStats {
    pub free: u32,
    pub refused: u64,
}

/// Snapshot of native runtime counters (`None` when compiled without `DUCT_RUNTIME_STATS`).
pub type DuctRuntimeStats = ffi::duct_rt_stats_t;

/// Bound TCP or UDP listener handle. Close via [`DuctEngine::close_listener`].
#[derive(Debug)]
pub struct DuctListener {
    port: u16,
    fds: Vec<ffi::duct_sock_t>,
    engine_id: u64,
}

impl DuctListener {
    #[inline]
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Result channel for an asynchronous socket/descriptor transfer to a session leg.
pub struct DuctSocketAttach(mpsc::Receiver<DuctResult<()>>);

impl DuctSocketAttach {
    pub fn wait(self, timeout: Duration) -> DuctResult<()> {
        match self.0.recv_timeout(timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(DuctError::Timeout),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(DuctError::Cancelled),
        }
    }
}

/// Owner-thread DuctIo runtime facade (`!Send + !Sync`, singleton per process).
pub struct DuctEngine {
    raw: Option<NonNull<ffi::duct_engine_t>>,
    id: u64,
    protocols: Vec<DuctProto>,
    io_threads: u32,
    host: Option<DuctHostRunner>,
    inter_slot: Arc<DuctInterSlot>,
    inter_taken: bool,
    _not_send_sync: PhantomData<Rc<()>>,
}

impl DuctEngine {
    #[inline]
    fn native(&self) -> DuctResult<*mut ffi::duct_engine_t> {
        self.raw.map(NonNull::as_ptr).ok_or(DuctError::Stopped)
    }

    pub fn launch(io_threads: u32, workers: u32) -> DuctResult<Self> {
        Self::launch_inner(io_threads, workers, None)
    }

    pub fn launch_with_inter(
        io_threads: u32,
        workers: u32,
        handler: Arc<dyn DuctInterHost>,
    ) -> DuctResult<Self> {
        Self::launch_inner(io_threads, workers, Some(handler))
    }

    fn launch_inner(
        io_threads: u32,
        workers: u32,
        handler: Option<Arc<dyn DuctInterHost>>,
    ) -> DuctResult<Self> {
        if ENGINE_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(DuctError::AlreadyRunning);
        }
        let mut cfg = ffi::duct_engine_cfg_t::default();
        cfg.io_threads = io_threads;
        cfg.workers = workers;
        let id = NEXT_ENGINE_ID.fetch_add(1, Ordering::Relaxed);
        let mut host = match handler {
            Some(handler) => match DuctHostRunner::new(handler, id) {
                Ok(host) => Some(host),
                Err(err) => {
                    ENGINE_ACTIVE.store(false, Ordering::Release);
                    return Err(err);
                }
            },
            None => None,
        };
        if let Some(runner) = host.as_mut() {
            cfg.host = runner.config();
        }
        let raw = NonNull::new(unsafe { ffi::duct_engine_launch(&cfg) });
        match raw {
            Some(raw) => Ok(Self {
                raw: Some(raw),
                id,
                protocols: Vec::new(),
                io_threads,
                host,
                inter_slot: Arc::new(DuctInterSlot::new(raw.as_ptr())),
                inter_taken: false,
                _not_send_sync: PhantomData,
            }),
            None => {
                drop(host);
                ENGINE_ACTIVE.store(false, Ordering::Release);
                Err(DuctError::CreationFailed)
            }
        }
    }

    /// Take the exclusive SPSC ingress handle for this engine's inter host.
    pub fn inter_ingress(&mut self) -> DuctResult<DuctInterIngress> {
        if self.host.is_none() || self.inter_taken {
            return Err(DuctError::InvalidInput);
        }
        self.native()?;
        self.inter_taken = true;
        Ok(DuctInterIngress::new(self.inter_slot.clone(), self.id))
    }

    pub fn attach_inter(&self, session: DuctSession, conn_id: u32) -> DuctResult<()> {
        let native = self.native()?;
        if self.host.is_none()
            || session.engine_id != self.id
            || conn_id == 0
            || conn_id == u32::MAX
        {
            return Err(DuctError::InvalidInput);
        }
        duct_check(unsafe {
            ffi::duct_session_invoke(
                native,
                session.raw,
                Some(duct_run_attach_inter),
                (conn_id as usize + 1) as *mut _,
            )
        })
    }

    /// Transfer ownership of a stream socket or descriptor (TCP, Unix stream, or pipe) to a session leg.
    pub fn attach_stream_socket(
        &self,
        session: DuctSession,
        conn_id: u32,
        socket: impl Into<DuctOwnedSocket>,
    ) -> DuctResult<DuctSocketAttach> {
        self.attach_socket(session, conn_id, socket.into(), false)
    }

    /// Transfer ownership of a packet-delimited descriptor (Unix DGRAM/TUN) to a session leg.
    /// On Windows, raw packet descriptors fail on first I/O with `close_io_error` (use device legs).
    pub fn attach_packet_socket(
        &self,
        session: DuctSession,
        conn_id: u32,
        socket: impl Into<DuctOwnedSocket>,
    ) -> DuctResult<DuctSocketAttach> {
        self.attach_socket(session, conn_id, socket.into(), true)
    }

    fn attach_socket(
        &self,
        session: DuctSession,
        conn_id: u32,
        socket: DuctOwnedSocket,
        packet: bool,
    ) -> DuctResult<DuctSocketAttach> {
        let native = self.native()?;
        if session.engine_id != self.id || conn_id == 0 {
            return Err(DuctError::InvalidInput);
        }
        let (tx, rx) = mpsc::channel();
        duct_invoke_boxed(
            native,
            session.raw,
            DuctSocketAttachCtx {
                socket: Some(socket),
                conn_id,
                packet,
                result: tx,
            },
            duct_run_attach_socket,
            duct_done_attach_socket,
        )?;
        Ok(DuctSocketAttach(rx))
    }

    /// Arm or replace a keyed session timer (`key != 0`, up to [`DUCT_SESSION_TIMER_KEYS`]
    /// simultaneous live keys per session; a distinct key past the ceiling is ignored by C).
    pub fn timer_set(
        &self,
        session: DuctSession,
        key: u32,
        delay: Duration,
        interval: Duration,
    ) -> DuctResult<()> {
        let native = self.native()?;
        if session.engine_id != self.id || key == 0 || delay.is_zero() {
            return Err(DuctError::InvalidInput);
        }
        let delay_ms = u64::try_from(delay.as_millis()).map_err(|_| DuctError::InvalidInput)?;
        let interval_ms =
            u64::try_from(interval.as_millis()).map_err(|_| DuctError::InvalidInput)?;
        if delay_ms == 0 || (!interval.is_zero() && interval_ms == 0) {
            return Err(DuctError::InvalidInput);
        }
        duct_invoke_boxed(
            native,
            session.raw,
            DuctTimerCmd {
                delay_ms,
                interval_ms,
                key,
            },
            duct_run_timer_set,
            duct_done_drop::<DuctTimerCmd>,
        )
    }

    /// Cancel a keyed session timer unconditionally (`delay_ms = 0` in C, zero heap allocation).
    pub fn timer_cancel(&self, session: DuctSession, key: u32) -> DuctResult<()> {
        let native = self.native()?;
        if session.engine_id != self.id || key == 0 {
            return Err(DuctError::InvalidInput);
        }
        duct_check(unsafe {
            ffi::duct_session_invoke(
                native,
                session.raw,
                Some(duct_run_timer_cancel),
                (key as usize) as *mut _,
            )
        })
    }

    pub fn engine_timer_set(&self, id: DuctProtoId, delay: Duration, tag: u64) -> DuctResult<()> {
        let native = self.native()?;
        self.proto(id)?;
        let millis = u64::try_from(delay.as_millis()).map_err(|_| DuctError::InvalidInput)?;
        if !delay.is_zero() && millis == 0 {
            return Err(DuctError::InvalidInput);
        }
        let proto = &self.protocols[id.index];
        duct_check(unsafe {
            ffi::duct_timer_start(
                native,
                proto.raw.as_ptr(),
                (&*proto.state as *const DuctProtoState).cast_mut().cast(),
                millis,
                tag as usize,
            )
        })
    }

    pub fn add_proto(&mut self, mut proto: DuctProto) -> DuctProtoId {
        proto.state.engine_id = self.id;
        let id = DuctProtoId {
            index: self.protocols.len(),
            engine_id: self.id,
        };
        self.protocols.push(proto);
        id
    }

    fn proto(&self, id: DuctProtoId) -> DuctResult<*mut ffi::duct_proto_t> {
        if id.engine_id != self.id {
            return Err(DuctError::InvalidInput);
        }
        self.protocols
            .get(id.index)
            .map(|p| p.raw.as_ptr())
            .ok_or(DuctError::InvalidInput)
    }

    pub fn listen_tcp(&self, id: DuctProtoId, addr: SocketAddr) -> DuctResult<u16> {
        let native = self.native()?;
        let proto = self.proto(id)?;
        let host = CString::new(addr.ip().to_string()).map_err(|_| DuctError::InvalidInput)?;
        let mut port = addr.port();
        duct_check(unsafe { ffi::duct_io_listen(native, host.as_ptr(), &mut port, proto) })?;
        Ok(port)
    }

    pub fn bind_tcp(&self, id: DuctProtoId, addr: SocketAddr) -> DuctResult<DuctListener> {
        self.bind(id, addr, ffi::duct_listener_kind_listener_stream)
    }

    pub fn bind_udp(&self, id: DuctProtoId, addr: SocketAddr) -> DuctResult<DuctListener> {
        self.bind(id, addr, ffi::duct_listener_kind_listener_dgram)
    }

    fn bind(
        &self,
        id: DuctProtoId,
        addr: SocketAddr,
        kind: ffi::duct_listener_kind_t,
    ) -> DuctResult<DuctListener> {
        let native = self.native()?;
        let proto = self.proto(id)? as *const ffi::duct_proto_t;
        let host = CString::new(addr.ip().to_string()).map_err(|_| DuctError::InvalidInput)?;
        let protos = [proto];
        let mut cfg = ffi::duct_listener_cfg_t::default();
        cfg.addr = host.as_ptr();
        cfg.n_protos = 1;
        cfg.protos = protos.as_ptr();
        cfg.kind = kind;
        let mut port = addr.port();
        let mut fds = vec![duct_bad_sock(); self.io_threads as usize];
        let mut count = 0u32;
        duct_check(unsafe {
            ffi::duct_listener_bind(
                native,
                &cfg,
                &mut port,
                fds.as_mut_ptr(),
                fds.len() as u32,
                &mut count,
            )
        })?;
        if count as usize > fds.len() {
            return Err(DuctError::CreationFailed);
        }
        fds.truncate(count as usize);
        Ok(DuctListener {
            port,
            fds,
            engine_id: self.id,
        })
    }

    pub fn close_listener(&self, listener: &mut DuctListener) -> DuctResult<()> {
        if listener.engine_id != self.id {
            return Err(DuctError::InvalidInput);
        }
        while let Some(&fd) = listener.fds.last() {
            let rc = unsafe { ffi::duct_listener_close(self.native()?, fd) };
            if rc != 0 && rc != ffi::duct_result_rc_timeout {
                return Err(DuctError::Native(rc));
            }
            listener.fds.pop();
            duct_check(rc)?;
        }
        Ok(())
    }

    pub fn request_stop(&self) -> DuctResult<()> {
        duct_check(unsafe { ffi::duct_engine_request_stop(self.native()?) })
    }

    pub fn stop_on_signals(&self) -> DuctResult<()> {
        duct_check(unsafe { ffi::duct_engine_stop_on_signals(self.native()?) })
    }

    pub fn wait_for_stop(&mut self) -> DuctResult<()> {
        duct_check(unsafe { ffi::duct_engine_wait_request(self.native()?) })?;
        self.stop()
    }

    pub fn conn_pool(&self) -> DuctResult<DuctConnPoolStats> {
        self.native()?;
        Ok(DuctConnPoolStats {
            free: unsafe { ffi::duct_conns_free() },
            refused: unsafe { ffi::duct_conns_refused() },
        })
    }

    pub fn stats(&self) -> Option<DuctRuntimeStats> {
        let mut stats = DuctRuntimeStats::default();
        unsafe { ffi::duct_engine_stats(self.native().ok()?, &mut stats) }.then_some(stats)
    }

    pub fn dial_tcp(&self, id: DuctProtoId, addr: SocketAddr) -> DuctResult<DuctDialId> {
        self.dial(id, addr, ffi::duct_xport_x_tcp, 0)
    }

    pub fn dial_tcp_via(
        &self,
        id: DuctProtoId,
        addr: SocketAddr,
        egress_if: u32,
    ) -> DuctResult<DuctDialId> {
        self.dial(id, addr, ffi::duct_xport_x_tcp, egress_if)
    }

    pub fn dial_udp(&self, id: DuctProtoId, addr: SocketAddr) -> DuctResult<DuctDialId> {
        self.dial(id, addr, ffi::duct_xport_x_udp_peer, 0)
    }

    pub fn dial_udp_via(
        &self,
        id: DuctProtoId,
        addr: SocketAddr,
        egress_if: u32,
    ) -> DuctResult<DuctDialId> {
        self.dial(id, addr, ffi::duct_xport_x_udp_peer, egress_if)
    }

    fn dial(
        &self,
        id: DuctProtoId,
        addr: SocketAddr,
        xport: ffi::duct_xport_t,
        egress_if: u32,
    ) -> DuctResult<DuctDialId> {
        let native = self.native()?;
        if id.engine_id != self.id {
            return Err(DuctError::InvalidInput);
        }
        let target = CString::new(addr.to_string()).map_err(|_| DuctError::InvalidInput)?;
        let proto = self.protocols.get(id.index).ok_or(DuctError::InvalidInput)?;
        let dial_id = DuctDialId(NEXT_DIAL_ID.fetch_add(1, Ordering::Relaxed));
        let raw_ctx = Box::into_raw(Box::new(DuctDialCtx {
            id: dial_id,
            handler: proto.state.handler.clone(),
        }))
        .cast();
        let rc = unsafe {
            ffi::duct_io_connect_via(
                native,
                target.as_ptr(),
                proto.raw.as_ptr(),
                raw_ctx,
                xport,
                egress_if,
                ffi::duct_view_u8::default(),
            )
        };
        if rc != 0 {
            unsafe { drop(Box::from_raw(raw_ctx as *mut DuctDialCtx)) };
        }
        duct_check(rc)?;
        Ok(dial_id)
    }

    pub fn close(&self, session: DuctSession) -> DuctResult<()> {
        if session.engine_id != self.id {
            return Err(DuctError::InvalidInput);
        }
        duct_check(unsafe { ffi::duct_session_close(self.native()?, session.raw, 0) })
    }

    pub fn wake(&self, session: DuctSession) -> DuctResult<()> {
        if session.engine_id != self.id {
            return Err(DuctError::InvalidInput);
        }
        duct_check(unsafe {
            ffi::duct_session_invoke(self.native()?, session.raw, Some(duct_run_wake), ptr::null_mut())
        })
    }

    pub fn post(&self, session: DuctSession, payload: Vec<u8>) -> DuctResult<()> {
        self.post_to(session, ffi::duct_conn_id_same, payload, false)
    }

    /// Enqueue `payload` onto `session` on `conn_id`.
    /// Empty payloads do not pack a wire frame; with `track_done = true`, C still
    /// advances the `on_send_done` frontier.
    pub fn post_to(
        &self,
        session: DuctSession,
        conn_id: u32,
        payload: Vec<u8>,
        track_done: bool,
    ) -> DuctResult<()> {
        let native = self.native()?;
        if session.engine_id != self.id
            || (session.max_response != 0 && payload.len() > session.max_response)
        {
            return Err(DuctError::InvalidInput);
        }
        duct_invoke_boxed(
            native,
            session.raw,
            DuctPostCtx {
                payload: Some(payload),
                conn_id,
                track_done,
            },
            duct_run_post_send,
            duct_done_drop::<DuctPostCtx>,
        )
    }

    pub fn stop(&mut self) -> DuctResult<()> {
        if let Some(raw) = self.raw.take() {
            // Drain active inter callers before tearing down the native engine.
            self.inter_slot.revoke();
            let rc = unsafe { ffi::duct_engine_stop(raw.as_ptr()) };
            unsafe {
                ffi::duct_engine_destroy(raw.as_ptr());
            }
            if let Some(mut host) = self.host.take() {
                host.shutdown();
            }
            self.protocols.clear();
            ENGINE_ACTIVE.store(false, Ordering::Release);
            duct_check(rc)
        } else {
            Ok(())
        }
    }
}

impl Drop for DuctEngine {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
