// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Safe Noise KEX keypairs and sealed-wire builders backed by `duct_noise`.

use crate::duct_crypto::{duct_slice_cu8, duct_slice_u8_mut, duct_view_cu8, duct_view_u8};
use crate::duct_error::{DuctError, DuctResult};
use duct_ffi as ffi;
use std::{
    ffi::CStr,
    panic::{catch_unwind, AssertUnwindSafe},
    ptr::{self, NonNull},
    sync::Arc,
};
use zeroize::{Zeroize, Zeroizing};

/// Local Noise KEX keypair (default X25519 or an explicit `duct_crypto_kex_t`).
/// Private bytes live in `Zeroizing` and are scrubbed on drop.
pub struct DuctNoiseKeypair {
    private: Zeroizing<Vec<u8>>,
    public: Vec<u8>,
    wire_public: Vec<u8>,
}

impl DuctNoiseKeypair {
    pub fn generate() -> DuctResult<Self> {
        let kex = unsafe { ffi::duct_ffi_noise_kex() };
        if kex.is_null() {
            return Err(DuctError::CreationFailed);
        }
        unsafe { Self::generate_for(kex) }
    }

    /// # Safety
    /// `kex` must point to a valid static or live `duct_crypto_kex_t` descriptor.
    pub unsafe fn generate_for(kex: *const ffi::duct_crypto_kex_t) -> DuctResult<Self> {
        unsafe { Self::init_for(kex, None) }
    }

    pub fn from_private(private: impl AsRef<[u8]>) -> DuctResult<Self> {
        let kex = unsafe { ffi::duct_ffi_noise_kex() };
        if kex.is_null() {
            return Err(DuctError::CreationFailed);
        }
        unsafe { Self::from_private_for(kex, private.as_ref()) }
    }

    /// # Safety
    /// `kex` must point to a valid static or live `duct_crypto_kex_t` descriptor.
    pub unsafe fn from_private_for(
        kex: *const ffi::duct_crypto_kex_t,
        private: &[u8],
    ) -> DuctResult<Self> {
        unsafe { Self::init_for(kex, Some(private)) }
    }

    unsafe fn init_for(
        kex: *const ffi::duct_crypto_kex_t,
        priv_in: Option<&[u8]>,
    ) -> DuctResult<Self> {
        if kex.is_null() {
            return Err(DuctError::InvalidInput);
        }
        let geom = unsafe { &*kex };
        let priv_len = geom.priv_len as usize;
        let mut private = match priv_in {
            Some(bytes) if bytes.len() == priv_len => Zeroizing::new(bytes.to_vec()),
            Some(_) => return Err(DuctError::InvalidInput),
            None => Zeroizing::new(vec![0u8; priv_len]),
        };
        let mut public = vec![0u8; geom.pub_len as usize];
        let mut wire_public = vec![0u8; geom.wire_pub_len as usize];
        let wire_view = if wire_public.is_empty() {
            ffi::duct_view_u8::default()
        } else {
            duct_view_u8(&mut wire_public)
        };
        let ok = unsafe {
            if priv_in.is_some() {
                ffi::duct_noise_keypair_from_priv_for(
                    kex,
                    duct_view_cu8(&private),
                    duct_view_u8(&mut public),
                    wire_view,
                )
            } else {
                ffi::duct_noise_keypair_generate_for(
                    kex,
                    duct_view_u8(&mut private),
                    duct_view_u8(&mut public),
                    wire_view,
                )
            }
        };
        if !ok {
            return Err(if priv_in.is_some() {
                DuctError::InvalidInput
            } else {
                DuctError::CreationFailed
            });
        }
        Ok(Self {
            private,
            public,
            wire_public,
        })
    }

    pub fn public_bytes(&self) -> &[u8] {
        &self.public
    }

    pub fn wire_public_bytes(&self) -> &[u8] {
        if self.wire_public.is_empty() {
            &self.public
        } else {
            &self.wire_public
        }
    }

    pub fn public_key(&self) -> [u8; ffi::duct_noise_key_size] {
        self.public
            .as_slice()
            .try_into()
            .expect("DuctNoiseKeypair::public_key requires a 32-byte KEX public key; use public_bytes()")
    }

    pub fn into_wire(
        self,
        remote_public: Option<[u8; ffi::duct_noise_key_size]>,
        psk: [u8; ffi::duct_noise_key_size],
        initiator: bool,
        datagram: bool,
    ) -> DuctResult<DuctNoiseWire> {
        let local_priv: [u8; ffi::duct_noise_key_size] = self
            .private
            .as_slice()
            .try_into()
            .map_err(|_| DuctError::InvalidInput)?;
        DuctNoiseWire::new(local_priv, remote_public, psk, initiator, datagram)
    }
}

type PeerVerifier = dyn Fn(&[u8]) -> bool + Send + Sync + 'static;
type PeerPsk = dyn Fn(u8, &[u8], &[u8]) -> Option<Zeroizing<Vec<u8>>> + Send + Sync + 'static;
type HelloCheck = dyn Fn(&[u8]) -> bool + Send + Sync + 'static;
type Opening = dyn Fn(u32, &mut [u8]) -> usize + Send + Sync + 'static;

#[derive(Default)]
struct DuctNoiseCallbacks {
    verify: Option<Arc<PeerVerifier>>,
    allow_list: bool,
    psk: Option<Arc<PeerPsk>>,
    hello_ok: Option<Arc<HelloCheck>>,
    opening: Option<Arc<Opening>>,
}

unsafe extern "C" fn noise_verify_peer(
    ctx: *mut std::ffi::c_void,
    peer_pub: ffi::duct_view_cu8,
) -> bool {
    if ctx.is_null() || peer_pub.data.is_null() || peer_pub.size == 0 {
        return false;
    }
    let state = unsafe { &*(ctx as *const DuctNoiseCallbacks) };
    let key = unsafe { duct_slice_cu8(peer_pub) };
    catch_unwind(AssertUnwindSafe(|| {
        state
            .verify
            .as_ref()
            .map_or(state.allow_list || state.psk.is_some(), |f| f(key))
    }))
    .unwrap_or(false)
}

unsafe extern "C" fn noise_peer_psk(
    ctx: *mut std::ffi::c_void,
    psk_slot: u8,
    peer_id: ffi::duct_view_cu8,
    hello: ffi::duct_view_cu8,
    out_psk: ffi::duct_view_u8,
) -> bool {
    if ctx.is_null() || (out_psk.size > 0 && out_psk.data.is_null()) {
        return false;
    }
    let state = unsafe { &*(ctx as *const DuctNoiseCallbacks) };
    let peer = unsafe { duct_slice_cu8(peer_id) };
    let hello_bytes = unsafe { duct_slice_cu8(hello) };
    let answer = catch_unwind(AssertUnwindSafe(|| {
        state.psk.as_ref().and_then(|f| f(psk_slot, peer, hello_bytes))
    }))
    .ok()
    .flatten();
    match answer {
        Some(psk) if psk.len() == out_psk.size => {
            if out_psk.size > 0 {
                unsafe {
                    ptr::copy_nonoverlapping(psk.as_ptr(), out_psk.data.cast::<u8>(), out_psk.size);
                }
            }
            true
        }
        _ => false,
    }
}

unsafe extern "C" fn noise_hello_ok(
    ctx: *mut std::ffi::c_void,
    hello: ffi::duct_view_cu8,
) -> bool {
    if ctx.is_null() {
        return false;
    }
    let state = unsafe { &*(ctx as *const DuctNoiseCallbacks) };
    let bytes = unsafe { duct_slice_cu8(hello) };
    catch_unwind(AssertUnwindSafe(|| {
        state.hello_ok.as_ref().is_none_or(|f| f(bytes))
    }))
    .unwrap_or(false)
}

unsafe extern "C" fn noise_opening(
    ctx: *mut std::ffi::c_void,
    index: u32,
    out: ffi::duct_view_u8,
) -> usize {
    if ctx.is_null() || (out.size > 0 && out.data.is_null()) {
        return 0;
    }
    let state = unsafe { &*(ctx as *const DuctNoiseCallbacks) };
    let bytes = unsafe { duct_slice_u8_mut(out) };
    catch_unwind(AssertUnwindSafe(|| {
        state.opening.as_ref().map_or(0, |f| f(index, bytes))
    }))
    .unwrap_or(0)
}

struct DuctNoiseSlotStorage {
    local_priv: Zeroizing<Vec<u8>>,
    local_pub: Vec<u8>,
    remote_pub: Vec<u8>,
}

struct DuctNoiseKeyMaterial {
    slots: Vec<DuctNoiseSlotStorage>,
    raw_slots: Vec<ffi::duct_noise_static_slot_t>,
    psks: Vec<Zeroizing<Vec<u8>>>,
    raw_psks: Vec<ffi::duct_view_cu8>,
    wire_key: Zeroizing<Vec<u8>>,
}

impl DuctNoiseKeyMaterial {
    fn sync_views(&mut self, cfg: &mut ffi::duct_noise_cfg_t) {
        self.raw_slots.clear();
        for slot in &self.slots {
            self.raw_slots.push(ffi::duct_noise_static_slot_t {
                priv_: duct_view_cu8(&slot.local_priv),
                pub_: duct_view_cu8(&slot.local_pub),
                remote_pub: if slot.remote_pub.is_empty() {
                    ffi::duct_view_cu8::default()
                } else {
                    duct_view_cu8(&slot.remote_pub)
                },
            });
        }
        cfg.n_static_slots = self.raw_slots.len();
        cfg.static_slots = if self.raw_slots.is_empty() {
            ptr::null()
        } else {
            self.raw_slots.as_ptr()
        };

        self.raw_psks.clear();
        for psk in &self.psks {
            self.raw_psks.push(duct_view_cu8(psk));
        }
        if self.raw_psks.is_empty() {
            cfg.n_psks = 0;
            cfg.psks = ptr::null();
            cfg.psk = ffi::duct_view_cu8::default();
        } else if self.raw_psks.len() == 1 && cfg.suite.n_psk_slots == 0 {
            cfg.n_psks = 0;
            cfg.psks = ptr::null();
            cfg.psk = self.raw_psks[0];
        } else {
            cfg.psk = ffi::duct_view_cu8::default();
            cfg.n_psks = self.raw_psks.len();
            cfg.psks = self.raw_psks.as_ptr();
        }

        cfg.wire_key = if self.wire_key.is_empty() {
            ffi::duct_view_cu8::default()
        } else {
            duct_view_cu8(&self.wire_key)
        };
    }
}

/// The two partitions the binding's Noise suite is built on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DuctNoiseHandshake {
    /// `IKpsk2`: the initiator's static key rides message 1.
    Ikpsk2,
    /// `XKpsk3`: the initiator's static key rides message 3 under a PSK.
    Xkpsk3,
}

/// The binding's Noise suite and the storage its pointers name.
struct DuctNoiseSuite {
    slots: Box<[ffi::duct_noise_slot_spec_t; 2]>,
    psk_lens: Box<[u8; 1]>,
    raw: ffi::duct_noise_suite_t,
}

impl DuctNoiseSuite {
    fn new(handshake: DuctNoiseHandshake, datagram: bool) -> DuctResult<Self> {
        let handshake = match handshake {
            DuctNoiseHandshake::Ikpsk2 => ffi::duct_ffi_noise_handshake_duct_ffi_noise_ikpsk2,
            DuctNoiseHandshake::Xkpsk3 => ffi::duct_ffi_noise_handshake_duct_ffi_noise_xkpsk3,
        };
        let mut slots = Box::new([ffi::duct_noise_slot_spec_t::default(); 2]);
        let mut psk_lens = Box::new([0u8; 1]);
        let mut raw = ffi::duct_noise_suite_t::default();
        let ok = unsafe {
            ffi::duct_ffi_noise_suite(
                handshake,
                datagram,
                slots.as_mut_ptr(),
                psk_lens.as_mut_ptr(),
                &mut raw,
            )
        };
        if !ok {
            return Err(DuctError::CreationFailed);
        }
        Ok(Self { slots, psk_lens, raw })
    }

    /// The suite, pointing at the storage this object keeps alive.
    fn raw(&self) -> ffi::duct_noise_suite_t {
        let mut raw = self.raw;
        raw.slots = self.slots.as_ptr();
        raw.psk_lens = self.psk_lens.as_ptr();
        raw
    }
}

/// Owned Noise-sealed wire builder and runtime wire handle.
pub struct DuctNoiseWire {
    raw: NonNull<ffi::duct_wire_t>,
    /// The binding's suite and its storage, `None` over a suite the caller named.
    suite: Option<Box<DuctNoiseSuite>>,
    cfg: Box<ffi::duct_noise_cfg_t>,
    vtbl: Box<ffi::duct_seal_engine_vtbl_t>,
    keys: Box<DuctNoiseKeyMaterial>,
    callbacks: Box<DuctNoiseCallbacks>,
    allowed: Vec<u8>,
    hello: Zeroizing<Box<[u8]>>,
    spec: ffi::duct_sealed_wire_cfg_t,
}

impl DuctNoiseWire {
    pub(crate) fn raw_ptr(&self) -> *mut ffi::duct_wire_t {
        self.raw.as_ptr()
    }

    pub fn new(
        mut local_private: [u8; ffi::duct_noise_key_size],
        remote_public: Option<[u8; ffi::duct_noise_key_size]>,
        mut psk: [u8; ffi::duct_noise_key_size],
        initiator: bool,
        datagram: bool,
    ) -> DuctResult<Self> {
        let kex = unsafe { ffi::duct_ffi_noise_kex() };
        if kex.is_null() {
            local_private.zeroize();
            psk.zeroize();
            return Err(DuctError::CreationFailed);
        }
        let pair = unsafe { DuctNoiseKeypair::from_private_for(kex, &local_private) };
        local_private.zeroize();
        let pair = match pair {
            Ok(p) => p,
            Err(e) => {
                psk.zeroize();
                return Err(e);
            }
        };
        if initiator && remote_public.is_none() {
            psk.zeroize();
            return Err(DuctError::InvalidInput);
        }
        let suite = match DuctNoiseSuite::new(DuctNoiseHandshake::Ikpsk2, datagram) {
            Ok(s) => s,
            Err(e) => {
                psk.zeroize();
                return Err(e);
            }
        };
        let remote = remote_public.map(|k| k.to_vec()).unwrap_or_default();
        let res = unsafe {
            Self::new_with_suite(
                suite.raw(),
                &[(&pair.private, &pair.public, &remote)],
                &[&psk],
                initiator,
                datagram,
            )
        };
        psk.zeroize();
        res.map(|mut wire| {
            wire.suite = Some(Box::new(suite));
            wire
        })
    }

    /// Build a Noise wire from an explicit `duct_noise_suite_t`, static key slots, and PSKs.
    ///
    /// # Safety
    /// Descriptor pointers inside `suite` (`hash`, `aead`, `slots`, `psk_lens`, `prog`,
    /// `rekey_prog`) must outlive this wire and any `DuctEngine` using it.
    pub unsafe fn new_with_suite(
        suite: ffi::duct_noise_suite_t,
        static_slots: &[(&[u8], &[u8], &[u8])],
        psks: &[&[u8]],
        initiator: bool,
        datagram: bool,
    ) -> DuctResult<Self> {
        let mut keys = Box::new(DuctNoiseKeyMaterial {
            slots: static_slots
                .iter()
                .map(|(pr, pu, rem)| DuctNoiseSlotStorage {
                    local_priv: Zeroizing::new(pr.to_vec()),
                    local_pub: pu.to_vec(),
                    remote_pub: rem.to_vec(),
                })
                .collect(),
            raw_slots: Vec::with_capacity(static_slots.len()),
            psks: psks.iter().map(|p| Zeroizing::new(p.to_vec())).collect(),
            raw_psks: Vec::with_capacity(psks.len()),
            wire_key: Zeroizing::new(Vec::new()),
        });
        let mut cfg = Box::new(ffi::duct_noise_cfg_t::default());
        cfg.suite = suite;
        keys.sync_views(&mut cfg);
        let mut callbacks = Box::new(DuctNoiseCallbacks::default());
        cfg.verify_peer = Some(noise_verify_peer);
        cfg.verify_ctx = (&mut *callbacks as *mut DuctNoiseCallbacks).cast();

        let framing = if datagram {
            ffi::duct_seal_framing_seal_framing_datagram
        } else {
            ffi::duct_seal_framing_seal_framing_stream
        };
        let mut vtbl = Box::new(ffi::duct_seal_engine_vtbl_t::default());
        if !unsafe { ffi::duct_noise_vtbl_for_cfg(&mut *vtbl, &*cfg, framing, 0, cfg.hello.size) } {
            return Err(DuctError::InvalidInput);
        }
        let mut spec = ffi::duct_sealed_wire_cfg_t::default();
        spec.engine = &*vtbl;
        spec.engine_cfg = (&mut *cfg as *mut ffi::duct_noise_cfg_t).cast();
        spec.role = if initiator {
            ffi::duct_seal_role_seal_role_initiator
        } else {
            ffi::duct_seal_role_seal_role_responder
        };
        spec.framing = framing;
        let raw = NonNull::new(unsafe { ffi::duct_wire_create_sealed(&spec) })
            .ok_or(DuctError::CreationFailed)?;
        Ok(Self {
            raw,
            suite: None,
            cfg,
            vtbl,
            keys,
            callbacks,
            allowed: Vec::new(),
            hello: Zeroizing::new(Box::default()),
            spec,
        })
    }

    /// Rebuild the wire over the binding's suite for `handshake`, in the wire's own framing.
    pub fn with_handshake(mut self, handshake: DuctNoiseHandshake) -> DuctResult<Self> {
        let datagram =
            self.spec.framing == ffi::duct_seal_framing_seal_framing_datagram;
        let suite = Box::new(DuctNoiseSuite::new(handshake, datagram)?);
        self.cfg.suite = suite.raw();
        self.suite = Some(suite);
        self.rebuild()?;
        Ok(self)
    }

    pub fn check_suite(&self) -> Result<(), String> {
        let mut diag = ffi::duct_noise_diag_t::default();
        let ok = unsafe {
            ffi::duct_noise_suite_check(&self.cfg.suite, self.spec.framing, &mut diag)
        };
        if ok {
            Ok(())
        } else if !diag.reason.is_null() {
            let msg = unsafe { CStr::from_ptr(diag.reason) }
                .to_string_lossy()
                .into_owned();
            Err(msg)
        } else {
            Err("invalid Noise suite".into())
        }
    }

    pub fn verify_with<F>(self, verifier: F) -> Self
    where
        F: Fn(&[u8; ffi::duct_noise_key_size]) -> bool + Send + Sync + 'static,
    {
        self.verify_bytes_with(move |key| key.try_into().is_ok_and(|k| verifier(k)))
    }

    pub fn verify_bytes_with<F>(mut self, verifier: F) -> Self
    where
        F: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        self.callbacks.verify = Some(Arc::new(verifier));
        self
    }

    /// Validate message 1's decrypted payload (the sender's hello prefix plus optional zero padding).
    pub fn with_hello_check<F>(mut self, check: F) -> Self
    where
        F: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        self.callbacks.hello_ok = Some(Arc::new(check));
        self.cfg.hello_ok = Some(noise_hello_ok);
        self
    }

    /// Set message 1 hello payload without artificial host cap; `engine_hs_budget`
    /// is bounded only by C's `duct_wire_create_sealed` check.
    pub fn with_hello(mut self, hello: &[u8]) -> DuctResult<Self> {
        let owned = Zeroizing::new(hello.to_vec().into_boxed_slice());
        self.cfg.hello = if owned.is_empty() {
            ffi::duct_view_cu8::default()
        } else {
            duct_view_cu8(&owned)
        };
        self.hello = owned;
        self.rebuild()?;
        Ok(self)
    }

    fn clear_hello(&mut self) {
        self.cfg.hello = ffi::duct_view_cu8::default();
        self.hello.zeroize();
    }

    pub fn with_wire_key(mut self, key: impl AsRef<[u8]>) -> Self {
        self.keys.wire_key = Zeroizing::new(key.as_ref().to_vec());
        self.cfg.wire_key = if self.keys.wire_key.is_empty() {
            ffi::duct_view_cu8::default()
        } else {
            duct_view_cu8(&self.keys.wire_key)
        };
        self
    }

    pub fn with_allowed_peers(self, peers: Vec<[u8; ffi::duct_noise_key_size]>) -> DuctResult<Self> {
        let slices: Vec<&[u8]> = peers.iter().map(|p| &p[..]).collect();
        self.with_allowed_peer_slices(&slices, ffi::duct_noise_key_size)
    }

    pub fn with_allowed_peer_slices(mut self, peers: &[&[u8]], stride: usize) -> DuctResult<Self> {
        if stride == 0 || peers.iter().any(|p| p.len() != stride) {
            return Err(DuctError::InvalidInput);
        }
        self.cfg.n_allowed = peers.len().try_into().map_err(|_| DuctError::InvalidInput)?;
        self.cfg.allowed_stride = stride;
        self.callbacks.allow_list = !peers.is_empty();
        let mut flat = Vec::with_capacity(peers.len() * stride);
        for peer in peers {
            flat.extend_from_slice(peer);
        }
        self.allowed = flat;
        self.cfg.allowed = if self.allowed.is_empty() {
            ptr::null()
        } else {
            self.allowed.as_ptr()
        };
        Ok(self)
    }

    pub fn with_peer_psk<F>(self, lookup: F) -> Self
    where
        F: Fn(&[u8; ffi::duct_noise_key_size], &[u8]) -> Option<[u8; ffi::duct_noise_key_size]>
            + Send
            + Sync
            + 'static,
    {
        self.with_slot_psk(move |_slot, peer, hello| {
            let key: &[u8; ffi::duct_noise_key_size] = peer.try_into().ok()?;
            lookup(key, hello).map(|mut psk| {
                let out = Zeroizing::new(psk.to_vec());
                psk.zeroize();
                out
            })
        })
    }

    pub fn with_slot_psk<F>(mut self, lookup: F) -> Self
    where
        F: Fn(u8, &[u8], &[u8]) -> Option<Zeroizing<Vec<u8>>> + Send + Sync + 'static,
    {
        self.callbacks.psk = Some(Arc::new(lookup));
        self.cfg.peer_psk = Some(noise_peer_psk);
        self
    }

    fn rebuild(&mut self) -> DuctResult<()> {
        let ok = unsafe {
            ffi::duct_noise_vtbl_for_cfg(
                &mut *self.vtbl,
                &*self.cfg,
                self.spec.framing,
                0,
                self.cfg.hello.size,
            )
        };
        if !ok {
            return Err(DuctError::InvalidInput);
        }
        self.spec.engine = &*self.vtbl;
        let raw = NonNull::new(unsafe { ffi::duct_wire_create_sealed(&self.spec) })
            .ok_or(DuctError::CreationFailed)?;
        unsafe {
            ffi::duct_ffi_wire_destroy(self.raw.as_ptr());
        }
        self.raw = raw;
        Ok(())
    }

    pub fn with_opening<F>(mut self, ceiling: u16, opening: F) -> DuctResult<Self>
    where
        F: Fn(u32, &mut [u8]) -> usize + Send + Sync + 'static,
    {
        if ceiling == 0 {
            return Err(DuctError::InvalidInput);
        }
        self.callbacks.opening = Some(Arc::new(opening));
        self.cfg.opening_next = Some(noise_opening);
        self.cfg.opening_ctx = (&mut *self.callbacks as *mut DuctNoiseCallbacks).cast();
        self.spec.opening_ceiling = ceiling;
        self.rebuild()?;
        Ok(self)
    }

    pub fn with_join_lead(
        mut self,
        mut cover_key: [u8; ffi::duct_wire_cover_key_size],
    ) -> DuctResult<Self> {
        if self.spec.framing != ffi::duct_seal_framing_seal_framing_datagram {
            cover_key.zeroize();
            return Err(DuctError::InvalidInput);
        }
        self.spec.join_lead = true;
        let lead_len = ffi::duct_seal_lead_size as u8;
        if self.spec.role == ffi::duct_seal_role_seal_role_initiator {
            self.spec.tx_prefix_len = lead_len;
        } else {
            self.spec.rx_prefix_len = lead_len;
        }
        self.spec.cover_key = cover_key;
        cover_key.zeroize();
        self.rebuild()?;
        Ok(self)
    }
}

impl Drop for DuctNoiseWire {
    fn drop(&mut self) {
        unsafe {
            ffi::duct_ffi_wire_destroy(self.raw.as_ptr());
        }
        self.cfg.static_slots = ptr::null();
        self.cfg.n_static_slots = 0;
        self.cfg.psk = ffi::duct_view_cu8::default();
        self.cfg.psks = ptr::null();
        self.cfg.n_psks = 0;
        self.cfg.wire_key = ffi::duct_view_cu8::default();
        self.clear_hello();
        self.spec.cover_key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_hello_owns_input_and_scales_past_32_bytes() {
        let mut input = vec![0x5a; 32];
        let mut wire = DuctNoiseWire::new([11; 32], None, [17; 32], false, false)
            .unwrap()
            .with_hello(&input)
            .unwrap();
        assert_ne!(wire.cfg.hello.data.cast(), input.as_ptr());
        input.fill(0xa5);
        drop(input);
        assert_eq!(
            unsafe {
                std::slice::from_raw_parts(wire.cfg.hello.data.cast::<u8>(), wire.cfg.hello.size)
            },
            &[0x5a; 32]
        );

        let large_hello = [0x42u8; 256];
        wire = wire.with_hello(&large_hello).unwrap();
        assert_eq!(wire.cfg.hello.size, large_hello.len());
        assert!(wire.vtbl.engine_hs_budget >= large_hello.len());

        wire.clear_hello();
        assert!(wire.cfg.hello.data.is_null());
        assert_eq!(wire.cfg.hello.size, 0);
        assert_eq!(&**wire.hello, &[0; 256]);
    }

    #[test]
    fn clearing_noise_allow_list_restores_default_denial() {
        let peer = [13; 32];
        let wire = DuctNoiseWire::new([11; 32], None, [17; 32], false, false)
            .unwrap()
            .with_allowed_peers(vec![peer])
            .unwrap()
            .with_allowed_peers(Vec::new())
            .unwrap();
        let verify = wire.cfg.verify_peer.unwrap();
        let peer_view = duct_view_cu8(&peer);
        assert!(!unsafe { verify(wire.cfg.verify_ctx, peer_view) });
        let wire = wire.verify_with(|_| true);
        assert!(unsafe { verify(wire.cfg.verify_ctx, peer_view) });
    }
}
