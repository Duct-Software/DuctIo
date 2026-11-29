// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Lock-free `extern "C"` session callbacks, invoke trampolines, and response ownership.

use crate::duct_crypto::duct_slice_u8;
use crate::duct_error::{duct_check, DuctError, DuctResult};
use crate::duct_handler::{
    DuctConnCounters, DuctDialCtx, DuctFrameAction, DuctFrameCtx, DuctProtoState, DuctSessionState,
};
use crate::duct_socket::DuctOwnedSocket;
use duct_ffi as ffi;
use std::{
    ffi::c_void,
    panic::{catch_unwind, AssertUnwindSafe},
    ptr,
    sync::{atomic::{AtomicBool, Ordering}, mpsc},
};

pub(crate) struct DuctPostCtx {
    pub(crate) payload: Option<Vec<u8>>,
    pub(crate) conn_id: u32,
    pub(crate) track_done: bool,
}

pub(crate) struct DuctSocketAttachCtx {
    pub(crate) socket: Option<DuctOwnedSocket>,
    pub(crate) conn_id: u32,
    pub(crate) packet: bool,
    pub(crate) result: mpsc::Sender<DuctResult<()>>,
}

pub(crate) struct DuctTimerCmd {
    pub(crate) delay_ms: u64,
    pub(crate) interval_ms: u64,
    pub(crate) key: u32,
}

#[inline]
pub(crate) fn duct_invoke_boxed<T>(
    native: *mut ffi::duct_engine_t,
    session_raw: u64,
    ctx: T,
    run: unsafe extern "C" fn(*mut ffi::duct_session_t, *mut ffi::duct_response_t, *mut c_void) -> i32,
    done: unsafe extern "C" fn(i32, *mut c_void),
) -> DuctResult<()> {
    let raw = Box::into_raw(Box::new(ctx)).cast();
    let rc = unsafe {
        ffi::duct_session_invoke_done(native, session_raw, Some(run), raw, Some(done), raw)
    };
    if rc == ffi::duct_result_rc_invalid_arg {
        unsafe { drop(Box::from_raw(raw as *mut T)) };
    }
    duct_check(rc)
}

#[inline]
unsafe fn close_session_error(out: *mut ffi::duct_response_t) {
    if !out.is_null() {
        unsafe {
            (*out).control.close_target = ffi::duct_close_target_close_target_session;
            (*out).control.close_reason = ffi::duct_close_reason_close_internal_error;
        }
    }
}

unsafe extern "C" fn release_rust_vec(p: *mut c_void) {
    if !p.is_null() {
        unsafe { drop(Box::from_raw(p as *mut Vec<u8>)) };
    }
}

#[inline]
unsafe fn stage_owned_vec(
    out: *mut ffi::duct_response_t,
    bytes: Vec<u8>,
    extra_flags: ffi::duct_send_flags_t,
) {
    let owned = Box::new(bytes);
    unsafe {
        (*out).payload.data = owned.as_ptr() as *mut _;
        (*out).payload.size = owned.len();
        (*out).flags = ffi::duct_send_flags_fl_send_owned | extra_flags;
        (*out).release = Some(release_rust_vec);
        (*out).release_arg = Box::into_raw(owned).cast();
    }
}

#[inline]
unsafe fn stage_reply(out: *mut ffi::duct_response_t, bytes: Vec<u8>, max_response: usize) {
    if max_response != 0 && bytes.len() > max_response {
        unsafe { close_session_error(out) };
    } else {
        unsafe {
            stage_owned_vec(out, bytes, 0);
            (*out).conn_id = ffi::duct_conn_id_same;
            (*out).stream_id = ffi::duct_stream_id_same;
        }
    }
}

pub(crate) unsafe extern "C" fn duct_cb_create_state(
    _s: *mut ffi::duct_session_t,
    ctx: *mut c_void,
    out: *mut *mut c_void,
) -> i32 {
    if ctx.is_null() || out.is_null() {
        return ffi::duct_result_rc_invalid_arg;
    }
    let h = unsafe { &*(ctx as *const DuctProtoState) };
    let state = Box::new(DuctSessionState {
        handler: h.handler.clone(),
        token: 0,
        engine_id: h.engine_id,
        max_response: h.max_response,
        dial: None,
        accepted: AtomicBool::new(!h.sealed),
    });
    unsafe { *out = Box::into_raw(state).cast() };
    0
}

pub(crate) unsafe extern "C" fn duct_cb_destroy_state(
    _s: *mut ffi::duct_session_t,
    _ctx: *mut c_void,
    state: *mut c_void,
) {
    if !state.is_null() {
        unsafe { drop(Box::from_raw(state as *mut DuctSessionState)) };
    }
}

pub(crate) unsafe extern "C" fn duct_cb_on_open(
    _s: *mut ffi::duct_session_t,
    tok: u64,
    user: *mut c_void,
    out: *mut ffi::duct_response_t,
    state: *mut c_void,
) -> i32 {
    let state = unsafe { &mut *(state as *mut DuctSessionState) };
    state.token = tok;
    if !user.is_null() {
        state.dial = Some(unsafe { Box::from_raw(user as *mut DuctDialCtx) });
    }
    let session = state.session();
    if catch_unwind(AssertUnwindSafe(|| state.handler.on_open(session))).is_err() {
        unsafe { close_session_error(out) };
    } else if let Some(dial) = state.dial.as_ref() {
        if catch_unwind(AssertUnwindSafe(|| dial.handler.on_dial_open(dial.id, session))).is_err() {
            unsafe { close_session_error(out) };
        }
    }
    0
}

pub(crate) unsafe extern "C" fn duct_cb_on_close(
    _s: *mut ffi::duct_session_t,
    reason: u8,
    state: *mut c_void,
) {
    let state = unsafe { &*(state as *const DuctSessionState) };
    let _ = catch_unwind(AssertUnwindSafe(|| {
        state.handler.on_close(state.session(), reason)
    }));
}

pub(crate) unsafe extern "C" fn duct_cb_on_error(
    s: *mut ffi::duct_session_t,
    code: i32,
    out: *mut ffi::duct_response_t,
    state: *mut c_void,
) -> i32 {
    if s.is_null() {
        if !state.is_null() {
            let dial = unsafe { Box::from_raw(state as *mut DuctDialCtx) };
            let _ = catch_unwind(AssertUnwindSafe(|| dial.handler.on_error(None, code)));
            let _ = catch_unwind(AssertUnwindSafe(|| dial.handler.on_dial_error(dial.id, code)));
        }
    } else {
        let st = unsafe { &*(state as *const DuctSessionState) };
        if catch_unwind(AssertUnwindSafe(|| {
            st.handler.on_error(Some(st.session()), code)
        }))
        .is_err()
        {
            unsafe { close_session_error(out) };
        }
    }
    0
}

pub(crate) unsafe extern "C" fn duct_cb_on_conn_join(
    _s: *mut ffi::duct_session_t,
    conn_id: u32,
    _peer: *const ffi::duct_peer_t,
    out: *mut ffi::duct_response_t,
    state: *mut c_void,
) -> i32 {
    let state = unsafe { &*(state as *const DuctSessionState) };
    if catch_unwind(AssertUnwindSafe(|| {
        state.handler.on_conn_join(state.session(), conn_id)
    }))
    .is_err()
    {
        unsafe { close_session_error(out) };
    }
    0
}

pub(crate) unsafe extern "C" fn duct_cb_on_conn_lost(
    _s: *mut ffi::duct_session_t,
    conn_id: u32,
    reason: u8,
    out: *mut ffi::duct_response_t,
    state: *mut c_void,
) {
    let state = unsafe { &*(state as *const DuctSessionState) };
    if catch_unwind(AssertUnwindSafe(|| {
        state.handler.on_conn_lost(state.session(), conn_id, reason)
    }))
    .is_err()
    {
        unsafe { close_session_error(out) };
    }
}

pub(crate) unsafe extern "C" fn duct_cb_on_send_done(
    _s: *mut ffi::duct_session_t,
    info: *const ffi::duct_send_done_info_t,
    out: *mut ffi::duct_response_t,
    state: *mut c_void,
) -> i32 {
    let state = unsafe { &*(state as *const DuctSessionState) };
    let info = unsafe { &*info };
    if catch_unwind(AssertUnwindSafe(|| {
        state
            .handler
            .on_send_done(state.session(), info.conn_id, info.frontier, info.result)
    }))
    .is_err()
    {
        unsafe { close_session_error(out) };
    }
    0
}

pub(crate) unsafe extern "C" fn duct_cb_on_timer(
    session: *mut ffi::duct_session_t,
    out: *mut ffi::duct_response_t,
    state: *mut c_void,
    arg: u64,
) -> i32 {
    if session.is_null() {
        let state = unsafe { &*(state as *const DuctProtoState) };
        let _ = catch_unwind(AssertUnwindSafe(|| state.handler.on_engine_timer(arg)));
        return 0;
    }
    let state = unsafe { &*(state as *const DuctSessionState) };
    match catch_unwind(AssertUnwindSafe(|| {
        state.handler.on_timer(state.session(), arg as u32)
    })) {
        Ok(Some(bytes)) if !bytes.is_empty() => unsafe {
            stage_reply(out, bytes, state.max_response);
        },
        Err(_) => unsafe { close_session_error(out) },
        Ok(_) => {}
    }
    0
}

pub(crate) unsafe extern "C" fn duct_cb_on_peer_auth(
    _s: *mut ffi::duct_session_t,
    _conn: u32,
    identity: ffi::duct_view_u8,
    out: *mut ffi::duct_response_t,
    state: *mut c_void,
) {
    let state = unsafe { &*(state as *const DuctSessionState) };
    let key = unsafe { duct_slice_u8(identity) };
    match catch_unwind(AssertUnwindSafe(|| {
        state.handler.on_peer_key(state.session(), key)
    })) {
        Ok(true) => state.accepted.store(true, Ordering::Release),
        _ => unsafe { close_session_error(out) },
    }
}

pub(crate) unsafe extern "C" fn duct_cb_on_frame(
    session: *mut ffi::duct_session_t,
    conn: u32,
    frame: *const ffi::duct_frame_t,
    out: *mut ffi::duct_response_t,
    state: *mut c_void,
) -> i32 {
    let state = unsafe { &*(state as *const DuctSessionState) };
    if !state.accepted.load(Ordering::Acquire) {
        return ffi::duct_result_rc_drop;
    }
    let f = unsafe { &*frame };
    let payload = unsafe { duct_slice_u8(f.payload) };
    match catch_unwind(AssertUnwindSafe(|| {
        let counters = if session.is_null() {
            ffi::duct_conn_counters_t::default()
        } else {
            unsafe { ffi::duct_conn_counters(session, conn) }
        };
        let ctx = DuctFrameCtx {
            conn_id: conn,
            flags: f.flags,
            counters: DuctConnCounters {
                rx_frames: counters.rx_frames,
                rx_bytes: counters.rx_bytes,
                tx_frames: counters.tx_frames,
                tx_bytes: counters.tx_bytes,
                tx_refused: counters.tx_refused,
            },
            payload,
        };
        state.handler.on_frame(state.session(), &ctx)
    })) {
        Ok(DuctFrameAction::Accept(Some(bytes))) if !bytes.is_empty() => unsafe {
            stage_reply(out, bytes, state.max_response);
        },
        Ok(DuctFrameAction::Defer) => return ffi::duct_result_rc_defer,
        Ok(DuctFrameAction::Drop) => return ffi::duct_result_rc_drop,
        Ok(DuctFrameAction::Accept(_)) => {}
        Err(_) => unsafe { close_session_error(out) },
    }
    0
}

pub(crate) unsafe extern "C" fn duct_run_post_send(
    _s: *mut ffi::duct_session_t,
    out: *mut ffi::duct_response_t,
    ctx: *mut c_void,
) -> i32 {
    let cmd = unsafe { &mut *(ctx as *mut DuctPostCtx) };
    unsafe {
        (*out).conn_id = cmd.conn_id;
        (*out).stream_id = ffi::duct_stream_id_same;
    }
    let done_flag = if cmd.track_done {
        ffi::duct_send_flags_fl_send_done
    } else {
        0
    };
    if let Some(bytes) = cmd.payload.take() {
        unsafe {
            if bytes.is_empty() {
                (*out).flags = done_flag;
            } else {
                stage_owned_vec(out, bytes, done_flag);
            }
        }
    }
    0
}

pub(crate) unsafe extern "C" fn duct_done_drop<T>(_rc: i32, done_ctx: *mut c_void) {
    if !done_ctx.is_null() {
        unsafe { drop(Box::from_raw(done_ctx as *mut T)) };
    }
}

pub(crate) unsafe extern "C" fn duct_run_attach_socket(
    session: *mut ffi::duct_session_t,
    _out: *mut ffi::duct_response_t,
    ctx: *mut c_void,
) -> i32 {
    let state = unsafe { &mut *(ctx as *mut DuctSocketAttachCtx) };
    let Some(socket) = state.socket.take() else {
        let _ = state
            .result
            .send(Err(DuctError::Native(ffi::duct_result_rc_invalid_order)));
        return ffi::duct_result_rc_invalid_order;
    };
    let sock = socket.into_raw_sock();
    let rc = unsafe {
        if state.packet {
            ffi::duct_conn_attach_packet_fd(session, state.conn_id, sock, ptr::null())
        } else {
            ffi::duct_conn_attach_fd(session, state.conn_id, sock)
        }
    };
    let _ = state.result.send(duct_check(rc));
    0
}

pub(crate) unsafe extern "C" fn duct_done_attach_socket(rc: i32, done_ctx: *mut c_void) {
    if !done_ctx.is_null() {
        let state = unsafe { Box::from_raw(done_ctx as *mut DuctSocketAttachCtx) };
        if rc != ffi::duct_result_rc_ok {
            let _ = state.result.send(Err(DuctError::Native(rc)));
        }
    }
}

pub(crate) unsafe extern "C" fn duct_run_timer_set(
    _session: *mut ffi::duct_session_t,
    out: *mut ffi::duct_response_t,
    ctx: *mut c_void,
) -> i32 {
    let cmd = unsafe { &*(ctx as *const DuctTimerCmd) };
    unsafe {
        (*out).control.timer.key = cmd.key;
        (*out).control.timer.delay_ms = cmd.delay_ms;
        (*out).control.timer.interval_ms = cmd.interval_ms;
        (*out).control.timer.arg = cmd.key as usize;
    }
    0
}

pub(crate) unsafe extern "C" fn duct_run_timer_cancel(
    _session: *mut ffi::duct_session_t,
    out: *mut ffi::duct_response_t,
    ctx: *mut c_void,
) -> i32 {
    let key = (ctx as usize) as u32;
    unsafe {
        (*out).control.timer.key = key;
        (*out).control.timer.delay_ms = 0;
        (*out).control.timer.arg = key as usize;
    }
    0
}

pub(crate) unsafe extern "C" fn duct_run_attach_inter(
    _s: *mut ffi::duct_session_t,
    out: *mut ffi::duct_response_t,
    ctx: *mut c_void,
) -> i32 {
    if ctx.is_null() {
        return ffi::duct_result_rc_invalid_arg;
    }
    unsafe {
        (*out).control.open_leg.kind = ffi::duct_leg_kind_leg_kind_inter;
        (*out).control.open_leg.conn_id = (ctx as usize - 1) as u32;
    }
    0
}

pub(crate) unsafe extern "C" fn duct_run_wake(
    _session: *mut ffi::duct_session_t,
    _out: *mut ffi::duct_response_t,
    _ctx: *mut c_void,
) -> i32 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::duct_handler::DuctHandler;
    use crate::duct_inter::DuctSession;
    use std::sync::{atomic::AtomicUsize, Arc, Mutex};

    fn state_ptr(state: &DuctSessionState) -> *mut c_void {
        (state as *const DuctSessionState).cast_mut().cast()
    }

    struct Settlements(Mutex<Vec<(DuctSession, u32, u64, i32)>>);
    impl DuctHandler for Settlements {
        fn on_send_done(&self, session: DuctSession, conn_id: u32, frontier: u64, result: i32) {
            self.0
                .lock()
                .unwrap()
                .push((session, conn_id, frontier, result));
        }
    }

    #[test]
    fn send_done_preserves_native_connection_frontier_and_refusal() {
        let handler = Arc::new(Settlements(Mutex::new(Vec::new())));
        let state = Box::new(DuctSessionState {
            handler: handler.clone(),
            token: 77,
            engine_id: 1,
            max_response: 0,
            dial: None,
            accepted: AtomicBool::new(true),
        });
        let expected = [
            (7, 3, ffi::duct_result_rc_ok),
            (7, 3, ffi::duct_result_rc_again),
            (2, u64::MAX - 1, ffi::duct_result_rc_closed),
        ];
        for (conn_id, frontier, result) in expected {
            let info = ffi::duct_send_done_info_t {
                conn_id,
                frontier,
                result,
            };
            let mut out = ffi::duct_response_t::default();
            assert_eq!(
                unsafe {
                    duct_cb_on_send_done(
                        ptr::null_mut(),
                        &info,
                        &mut out,
                        state_ptr(&state),
                    )
                },
                ffi::duct_result_rc_ok
            );
        }
        let events = handler.0.lock().unwrap();
        assert_eq!(events.len(), expected.len());
        for (event, (conn_id, frontier, result)) in events.iter().zip(expected) {
            assert_eq!(*event, (state.session(), conn_id, frontier, result));
        }
    }

    struct Reject(AtomicUsize);
    impl DuctHandler for Reject {
        fn on_frame(&self, _: DuctSession, _: &DuctFrameCtx<'_>) -> DuctFrameAction {
            self.0.fetch_add(1, Ordering::Relaxed);
            DuctFrameAction::Accept(None)
        }
    }

    struct DeferOnce(AtomicUsize);
    impl DuctHandler for DeferOnce {
        fn on_frame(&self, _: DuctSession, _: &DuctFrameCtx<'_>) -> DuctFrameAction {
            if self.0.fetch_add(1, Ordering::Relaxed) == 0 {
                DuctFrameAction::Defer
            } else {
                DuctFrameAction::Accept(None)
            }
        }
    }

    #[test]
    fn deferred_frame_is_not_accepted_until_replayed() {
        let handler = Arc::new(DeferOnce(AtomicUsize::new(0)));
        let state = Box::new(DuctSessionState {
            handler: handler.clone(),
            token: 77,
            engine_id: 1,
            max_response: 0,
            dial: None,
            accepted: AtomicBool::new(true),
        });
        let mut bytes = [1u8];
        let mut frame = ffi::duct_frame_t::default();
        frame.payload.data = bytes.as_mut_ptr().cast();
        frame.payload.size = bytes.len();
        let raw_state = state_ptr(&state);
        let mut out = ffi::duct_response_t::default();
        assert_eq!(
            unsafe { duct_cb_on_frame(ptr::null_mut(), 0, &frame, &mut out, raw_state) },
            ffi::duct_result_rc_defer
        );
        assert_eq!(handler.0.load(Ordering::Relaxed), 1);
        let mut out = ffi::duct_response_t::default();
        assert_eq!(
            unsafe { duct_cb_on_frame(ptr::null_mut(), 0, &frame, &mut out, raw_state) },
            ffi::duct_result_rc_ok
        );
        assert_eq!(handler.0.load(Ordering::Relaxed), 2);
    }

    struct PanicOnFrame;
    impl DuctHandler for PanicOnFrame {
        fn on_frame(&self, _: DuctSession, _: &DuctFrameCtx<'_>) -> DuctFrameAction {
            panic!("test callback panic");
        }
    }

    #[test]
    fn rust_panic_is_contained_and_closes_session() {
        let state = Box::new(DuctSessionState {
            handler: Arc::new(PanicOnFrame),
            token: 77,
            engine_id: 1,
            max_response: 0,
            dial: None,
            accepted: AtomicBool::new(true),
        });
        let mut out = ffi::duct_response_t::default();
        let mut bytes = [1u8];
        let mut frame = ffi::duct_frame_t::default();
        frame.payload.data = bytes.as_mut_ptr().cast();
        frame.payload.size = 1;
        let rc = unsafe {
            duct_cb_on_frame(
                ptr::null_mut(),
                0,
                &frame,
                &mut out,
                state_ptr(&state),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(
            out.control.close_target,
            ffi::duct_close_target_close_target_session
        );
    }

    #[test]
    fn rejected_noise_key_never_reaches_user_frame_even_in_same_pdu() {
        let h = Arc::new(Reject(AtomicUsize::new(0)));
        let state = Box::new(DuctSessionState {
            handler: h.clone(),
            token: 42,
            engine_id: 1,
            max_response: 0,
            dial: None,
            accepted: AtomicBool::new(false),
        });
        let raw_state = state_ptr(&state);
        let mut out = ffi::duct_response_t::default();
        let mut key = [3u8; 32];
        let identity = ffi::duct_view_u8 {
            data: key.as_mut_ptr().cast(),
            size: key.len(),
        };
        unsafe {
            duct_cb_on_peer_auth(ptr::null_mut(), 0, identity, &mut out, raw_state);
        }
        let mut bytes = [7u8; 3];
        let mut frame = ffi::duct_frame_t::default();
        frame.payload.data = bytes.as_mut_ptr().cast();
        frame.payload.size = bytes.len();
        assert_eq!(
            unsafe { duct_cb_on_frame(ptr::null_mut(), 0, &frame, &mut out, raw_state) },
            ffi::duct_result_rc_drop
        );
        assert_eq!(h.0.load(Ordering::Relaxed), 0);
        assert_eq!(
            out.control.close_target,
            ffi::duct_close_target_close_target_session
        );
    }

    #[test]
    fn post_done_reclaims_unrun_and_staged_contexts() {
        let raw_unrun = Box::into_raw(Box::new(DuctPostCtx {
            payload: Some(vec![1, 2, 3]),
            conn_id: ffi::duct_conn_id_same,
            track_done: false,
        }));
        unsafe {
            duct_done_drop::<DuctPostCtx>(ffi::duct_result_rc_closed, raw_unrun.cast());
        }

        let raw_staged = Box::into_raw(Box::new(DuctPostCtx {
            payload: Some(vec![9; 64]),
            conn_id: ffi::duct_conn_id_same,
            track_done: true,
        }));
        let mut out = ffi::duct_response_t::default();
        unsafe {
            assert_eq!(
                duct_run_post_send(ptr::null_mut(), &mut out, raw_staged.cast()),
                0
            );
            duct_done_drop::<DuctPostCtx>(ffi::duct_result_rc_ok, raw_staged.cast());
            assert_eq!(out.payload.size, 64);
            assert!(out.release.is_some());
            (out.release.unwrap())(out.release_arg);
        }
    }
}
