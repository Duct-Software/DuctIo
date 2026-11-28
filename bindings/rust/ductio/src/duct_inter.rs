// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Session tokens and lock-free SPSC inter-leg host/ingress channels.

use crate::duct_crypto::duct_slice_u8;
use crate::duct_error::{duct_check, DuctError, DuctResult};
use duct_ffi as ffi;
use std::{
    mem::MaybeUninit,
    panic::{catch_unwind, AssertUnwindSafe},
    ptr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc,
    },
    thread::{self, JoinHandle},
};

const INTER_LIVE_BIT: usize = 1usize << (usize::BITS - 1);
const INTER_STACK_CAP: usize = 16;

/// Copyable, generation-checked native session handle paired with its owning engine id.
/// Does not own the session; C validates liveness on every invoke or inter call.
#[derive(Debug, Clone, Copy)]
pub struct DuctSession {
    pub(crate) raw: u64,
    pub(crate) engine_id: u64,
    pub(crate) max_response: usize,
}

impl PartialEq for DuctSession {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw && self.engine_id == other.engine_id
    }
}

impl Eq for DuctSession {}

impl std::hash::Hash for DuctSession {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
        self.engine_id.hash(state);
    }
}

impl DuctSession {
    #[inline]
    pub fn raw_word(self) -> u64 {
        self.raw
    }

    /// Configured protocol payload ceiling (`0` means unconstrained by host pre-check).
    #[inline]
    pub fn max_response(self) -> usize {
        self.max_response
    }
}

/// Receives packets emitted by inter legs on the engine's dedicated host thread.
pub trait DuctInterHost: Send + Sync + 'static {
    fn on_packet_out(&self, session: DuctSession, conn_id: u32, packet: Vec<u8>);
    fn on_resume(&self) {}
}

struct DuctHostWork {
    callback: unsafe extern "C" fn(*mut std::ffi::c_void),
    ctx: usize,
}

struct DuctHostBridge {
    sender: mpsc::Sender<DuctHostWork>,
    handler: Arc<dyn DuctInterHost>,
    engine_id: u64,
}

pub(crate) struct DuctHostRunner {
    bridge: Option<Box<DuctHostBridge>>,
    thread: Option<JoinHandle<()>>,
}

impl DuctHostRunner {
    pub(crate) fn new(handler: Arc<dyn DuctInterHost>, engine_id: u64) -> DuctResult<Self> {
        let (sender, receiver) = mpsc::channel::<DuctHostWork>();
        let thread = thread::Builder::new()
            .name("ductio-inter-host".into())
            .spawn(move || {
                for work in receiver {
                    unsafe { (work.callback)(work.ctx as *mut _) };
                }
            })
            .map_err(|_| DuctError::CreationFailed)?;
        Ok(Self {
            bridge: Some(Box::new(DuctHostBridge {
                sender,
                handler,
                engine_id,
            })),
            thread: Some(thread),
        })
    }

    pub(crate) fn config(&mut self) -> ffi::duct_host_cfg_t {
        let ctx = (&mut **self.bridge.as_mut().expect("bridge alive") as *mut DuctHostBridge).cast();
        ffi::duct_host_cfg_t {
            run: Some(host_run),
            queue_ctx: ctx,
            on_packet_out: Some(host_packet_out),
            on_inter_resume: Some(host_resume),
            ctx,
        }
    }

    pub(crate) fn shutdown(&mut self) {
        let mut bridge = self.bridge.take();
        if let Some(bridge) = bridge.as_mut() {
            // Swap in a disconnected sender so the host thread's receiver loop
            // ends and the join below can return.
            let (closed_sender, _) = mpsc::channel();
            drop(std::mem::replace(&mut bridge.sender, closed_sender));
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        drop(bridge);
    }
}

impl Drop for DuctHostRunner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

unsafe extern "C" fn host_run(
    callback: Option<unsafe extern "C" fn(*mut std::ffi::c_void)>,
    ctx: *mut std::ffi::c_void,
    queue_ctx: *mut std::ffi::c_void,
) {
    if let Some(callback) = callback {
        let bridge = unsafe { &*(queue_ctx as *const DuctHostBridge) };
        let _ = bridge.sender.send(DuctHostWork {
            callback,
            ctx: ctx as usize,
        });
    }
}

unsafe extern "C" fn host_packet_out(
    ctx: *mut std::ffi::c_void,
    token: u64,
    conn_id: u32,
    packet: ffi::duct_view_u8,
) {
    let bridge = unsafe { &*(ctx as *const DuctHostBridge) };
    let bytes = unsafe { duct_slice_u8(packet) }.to_vec();
    let session = DuctSession {
        raw: token,
        engine_id: bridge.engine_id,
        max_response: 0,
    };
    let _ = catch_unwind(AssertUnwindSafe(|| {
        bridge.handler.on_packet_out(session, conn_id, bytes)
    }));
}

unsafe extern "C" fn host_resume(ctx: *mut std::ffi::c_void) {
    let bridge = unsafe { &*(ctx as *const DuctHostBridge) };
    let _ = catch_unwind(AssertUnwindSafe(|| bridge.handler.on_resume()));
}

/// Lock-free lifetime gate shared between `DuctEngine::stop` and `DuctInterIngress`.
pub(crate) struct DuctInterSlot {
    state: AtomicUsize,
    raw: *mut ffi::duct_engine_t,
}

unsafe impl Send for DuctInterSlot {}
unsafe impl Sync for DuctInterSlot {}

struct DuctInterGuard<'a>(&'a DuctInterSlot);

impl Drop for DuctInterGuard<'_> {
    fn drop(&mut self) {
        self.0.state.fetch_sub(1, Ordering::Release);
    }
}

impl DuctInterSlot {
    pub(crate) fn new(raw: *mut ffi::duct_engine_t) -> Self {
        Self {
            state: AtomicUsize::new(INTER_LIVE_BIT),
            raw,
        }
    }

    fn enter(&self) -> Option<DuctInterGuard<'_>> {
        let prev = self.state.fetch_add(1, Ordering::Acquire);
        if (prev & INTER_LIVE_BIT) == 0 {
            self.state.fetch_sub(1, Ordering::Release);
            None
        } else {
            Some(DuctInterGuard(self))
        }
    }

    pub(crate) fn revoke(&self) {
        self.state.fetch_and(!INTER_LIVE_BIT, Ordering::AcqRel);
        let mut spins = 0u32;
        while (self.state.load(Ordering::Acquire) & !INTER_LIVE_BIT) != 0 {
            if spins < 64 {
                spins += 1;
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
    }
}

/// Exclusive SPSC ingress handle to native inter legs.
/// Not `Clone`; `&mut self` enforces single-producer serialization without a mutex.
pub struct DuctInterIngress {
    slot: Arc<DuctInterSlot>,
    engine_id: u64,
}

impl DuctInterIngress {
    pub(crate) fn new(slot: Arc<DuctInterSlot>, engine_id: u64) -> Self {
        Self { slot, engine_id }
    }

    pub fn packet(&mut self, session: DuctSession, conn_id: u32, packet: &[u8]) -> DuctResult<()> {
        self.batch(session, conn_id, &[packet])
    }

    /// Push a batch of packets to an inter leg via `duct_ffi_io_inter_batch`.
    /// Up to 16 descriptors stage on stack without heap allocation; bounds follow C's VMQ lane.
    pub fn batch(&mut self, session: DuctSession, conn_id: u32, packets: &[&[u8]]) -> DuctResult<()> {
        let count = u32::try_from(packets.len()).map_err(|_| DuctError::InvalidInput)?;
        if session.engine_id != self.engine_id || count == 0 {
            return Err(DuctError::InvalidInput);
        }
        let Some(_guard) = self.slot.enter() else {
            return Err(DuctError::Stopped);
        };
        let make_pkt = |p: &[u8]| ffi::duct_inter_pkt_t {
            payload: ffi::duct_view_u8 {
                data: if p.is_empty() {
                    ptr::null_mut()
                } else {
                    p.as_ptr().cast_mut().cast()
                },
                size: p.len(),
            },
            hold: ptr::null_mut(),
            stream_id: ffi::duct_stream_id_default,
            flags: 0,
        };
        let mut stk = [const { MaybeUninit::<ffi::duct_inter_pkt_t>::uninit() }; INTER_STACK_CAP];
        let heap: Vec<ffi::duct_inter_pkt_t>;
        let pkts_ptr = if packets.len() <= INTER_STACK_CAP {
            for (slot, p) in stk.iter_mut().zip(packets) {
                slot.write(make_pkt(p));
            }
            stk.as_ptr().cast::<ffi::duct_inter_pkt_t>()
        } else {
            heap = packets.iter().map(|p| make_pkt(p)).collect();
            heap.as_ptr()
        };
        duct_check(unsafe {
            ffi::duct_ffi_io_inter_batch(self.slot.raw, session.raw, conn_id, pkts_ptr, count)
        })
    }
}
