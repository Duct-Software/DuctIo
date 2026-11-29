// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Custom wire codecs, sealed-wire mux tables, and optional OpenSSL TLS wire wrappers.

use crate::duct_crypto::{duct_slice_u8, duct_view_u8};
use crate::duct_error::{DuctError, DuctResult};
use crate::duct_noise::DuctNoiseWire;
use duct_ffi as ffi;
use std::{
    ffi::CString,
    panic::{catch_unwind, AssertUnwindSafe},
    ptr::NonNull,
    sync::Arc,
};

/// Result of parsing one frame directly inside a native RX span.
pub enum DuctParseResult {
    Frame {
        consumed: usize,
        payload_len: usize,
        flags: u8,
        stream_id: u32,
    },
    Need(usize),
    Invalid {
        discard: usize,
    },
}

/// Thread-safe custom wire codec with fixed `header_size()`.
///
/// Each incoming payload starts at `header_size()` inside the span; on datagram
/// legs `header_size()` includes `duct_dgram_record_hdr_size` (4 bytes).
/// `parse` must satisfy `payload_len == consumed - header_size()`, and `pack_header`
/// must write at most `min(header_size(), wire_tx_hdr_max)` bytes into `out`.
pub trait DuctCustomWire: Send + Sync + 'static {
    fn header_size(&self) -> usize;
    fn max_frame(&self) -> usize;
    fn carries_frame_flags(&self) -> bool {
        false
    }
    fn carries_stream_ids(&self) -> bool {
        false
    }
    fn parse(&self, input: &[u8]) -> DuctParseResult;
    fn pack_header(
        &self,
        payload: &[u8],
        flags: u8,
        stream_id: u32,
        out: &mut [u8],
    ) -> DuctResult<usize>;
}

#[repr(C)]
struct DuctRustWire {
    base: ffi::duct_wire_t,
    _name: CString,
    codec: Arc<dyn DuctCustomWire>,
}

unsafe extern "C" fn custom_wire_destroy(self_: *mut ffi::duct_wire_t) {
    if !self_.is_null() {
        unsafe { drop(Box::from_raw(self_ as *mut DuctRustWire)) };
    }
}

unsafe extern "C" fn custom_wire_parse(
    self_: *const ffi::duct_wire_t,
    input: ffi::duct_view_u8,
    out: *mut ffi::duct_frame_t,
    _parser: *mut ffi::duct_wire_parser_t,
    consumed: *mut usize,
    needed: *mut usize,
) -> i32 {
    if self_.is_null()
        || out.is_null()
        || consumed.is_null()
        || needed.is_null()
        || (input.size > 0 && input.data.is_null())
    {
        return ffi::duct_result_rc_invalid_arg;
    }
    let wire = unsafe { &*(self_ as *const DuctRustWire) };
    let bytes = unsafe { duct_slice_u8(input) };
    match catch_unwind(AssertUnwindSafe(|| wire.codec.parse(bytes))) {
        Ok(DuctParseResult::Frame {
            consumed: n,
            payload_len,
            flags,
            stream_id,
        }) => {
            let offset = wire.base.header_size;
            if n == 0
                || n > bytes.len()
                || offset > n
                || payload_len != n - offset
                || payload_len > wire.base.max_frame
            {
                return ffi::duct_result_rc_invalid_arg;
            }
            unsafe {
                *consumed = n;
                *needed = 0;
                (*out).stream_id = stream_id;
                (*out).flags = flags;
                (*out).payload.data = (input.data as *mut u8).add(offset).cast();
                (*out).payload.size = payload_len;
            }
            ffi::duct_result_rc_ok
        }
        Ok(DuctParseResult::Need(n)) if n > bytes.len() => {
            unsafe {
                *consumed = 0;
                *needed = n;
            }
            ffi::duct_result_rc_again
        }
        Ok(DuctParseResult::Invalid { discard }) if discard <= bytes.len() => {
            unsafe { *consumed = discard };
            ffi::duct_result_rc_invalid_arg
        }
        _ => ffi::duct_result_rc_invalid_arg,
    }
}

unsafe extern "C" fn custom_wire_pack(
    self_: *const ffi::duct_wire_t,
    _session: *mut ffi::duct_session_t,
    frame: *const ffi::duct_frame_t,
    stage: *mut ffi::duct_wire_tx_t,
    _codec: *mut ffi::duct_wire_codec_t,
) -> i32 {
    if self_.is_null() || frame.is_null() || stage.is_null() {
        return ffi::duct_result_rc_invalid_arg;
    }
    let wire = unsafe { &*(self_ as *const DuctRustWire) };
    let frame = unsafe { &*frame };
    if frame.payload.size > wire.base.max_frame
        || (frame.payload.size > 0 && frame.payload.data.is_null())
    {
        return ffi::duct_result_rc_invalid_arg;
    }
    let bytes = unsafe { duct_slice_u8(frame.payload) };
    let mut hdr_buf = [0u8; ffi::wire_tx_hdr_max];
    let hdr_cap = wire.base.header_size.min(hdr_buf.len());
    match catch_unwind(AssertUnwindSafe(|| {
        wire.codec
            .pack_header(bytes, frame.flags, frame.stream_id, &mut hdr_buf[..hdr_cap])
    })) {
        Ok(Ok(written)) if written <= hdr_cap => {
            let hdr = if written == 0 {
                ffi::duct_view_u8::default()
            } else {
                duct_view_u8(&mut hdr_buf[..written])
            };
            unsafe { ffi::duct_wire_tx_stage(stage, hdr, frame.payload) }
        }
        _ => ffi::duct_result_rc_invalid_arg,
    }
}

pub(crate) fn duct_wire_build_custom(
    name: &str,
    codec: Arc<dyn DuctCustomWire>,
) -> DuctResult<NonNull<ffi::duct_wire_t>> {
    let name = CString::new(name).map_err(|_| DuctError::InvalidInput)?;
    let header_size = codec.header_size();
    let max_frame = codec.max_frame();
    if max_frame == 0 || header_size.checked_add(max_frame).is_none() {
        return Err(DuctError::InvalidInput);
    }
    let mut base = ffi::duct_wire_t::default();
    base.header_size = header_size;
    base.max_frame = max_frame;
    if codec.carries_frame_flags() {
        base.flags |= ffi::duct_wire_flags_fl_wire_frame_flags;
    }
    if codec.carries_stream_ids() {
        base.flags |= ffi::duct_wire_flags_fl_wire_stream_ids;
    }
    base.on_parse = Some(custom_wire_parse);
    base.on_pack = Some(custom_wire_pack);
    base.destroy = Some(custom_wire_destroy);
    let mut wire = Box::new(DuctRustWire {
        base,
        _name: name,
        codec,
    });
    wire.base.name = wire._name.as_ptr();
    NonNull::new(Box::into_raw(wire) as *mut ffi::duct_wire_t).ok_or(DuctError::CreationFailed)
}

/// Owned sealed-suite multiplexer table.
/// Entry `vtbl` and `cfg` pointers must outlive the table and any wire referencing it.
pub struct DuctSealMuxTable {
    raw: NonNull<ffi::duct_seal_mux_table_t>,
}

impl DuctSealMuxTable {
    /// # Safety
    /// Each `vtbl` and `cfg` inside `entries` must remain valid while this table is live.
    pub unsafe fn new(entries: &[ffi::duct_seal_mux_entry_t]) -> DuctResult<Self> {
        let raw = NonNull::new(unsafe {
            ffi::duct_seal_mux_table_create(entries.as_ptr(), entries.len())
        })
        .ok_or(DuctError::CreationFailed)?;
        Ok(Self { raw })
    }

    pub fn retire(&mut self, id: u16) -> bool {
        unsafe { ffi::duct_seal_mux_table_retire(self.raw.as_ptr(), id) }
    }

    pub fn as_ptr(&self) -> *mut ffi::duct_seal_mux_table_t {
        self.raw.as_ptr()
    }
}

impl Drop for DuctSealMuxTable {
    fn drop(&mut self) {
        unsafe {
            ffi::duct_seal_mux_table_destroy(self.raw.as_ptr());
        }
    }
}

/// TLS 1.3 server wire backed by an owned, configured OpenSSL context.
#[cfg(feature = "tls-openssl")]
pub struct DuctTlsWire {
    raw: NonNull<ffi::duct_wire_t>,
    _context: openssl::ssl::SslContext,
}

#[cfg(feature = "tls-openssl")]
impl DuctTlsWire {
    pub fn server(context: openssl::ssl::SslContext) -> DuctResult<Self> {
        use foreign_types::ForeignType;
        let mut spec = ffi::duct_sealed_wire_cfg_t::default();
        spec.engine = unsafe { ffi::duct_tls_openssl_vtbl() };
        spec.engine_cfg = context.as_ptr().cast();
        spec.role = ffi::duct_seal_role_seal_role_responder;
        spec.framing = ffi::duct_seal_framing_seal_framing_stream;
        let raw = NonNull::new(unsafe { ffi::duct_wire_create_sealed(&spec) })
            .ok_or(DuctError::CreationFailed)?;
        Ok(Self {
            raw,
            _context: context,
        })
    }
}

#[cfg(feature = "tls-openssl")]
impl Drop for DuctTlsWire {
    fn drop(&mut self) {
        unsafe {
            ffi::duct_ffi_wire_destroy(self.raw.as_ptr());
        }
    }
}

pub(crate) enum DuctWireKind {
    Noise(DuctNoiseWire),
    Plain(NonNull<ffi::duct_wire_t>),
    #[cfg(feature = "tls-openssl")]
    Tls(DuctTlsWire),
}

impl DuctWireKind {
    pub(crate) fn ptr(&self) -> *mut ffi::duct_wire_t {
        match self {
            Self::Noise(n) => n.raw_ptr(),
            Self::Plain(p) => p.as_ptr(),
            #[cfg(feature = "tls-openssl")]
            Self::Tls(t) => t.raw.as_ptr(),
        }
    }
}

impl Drop for DuctWireKind {
    fn drop(&mut self) {
        if let Self::Plain(p) = self {
            unsafe {
                ffi::duct_ffi_wire_destroy(p.as_ptr());
            }
        }
    }
}
