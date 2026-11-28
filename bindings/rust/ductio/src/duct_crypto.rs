// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Safe crypto and slice-view helpers backed by native `duct_ffi` primitives.

use crate::duct_error::{DuctError, DuctResult};
use duct_ffi as ffi;

#[inline]
pub(crate) fn duct_view_u8(bytes: &mut [u8]) -> ffi::duct_view_u8 {
    ffi::duct_view_u8 {
        data: bytes.as_mut_ptr().cast(),
        size: bytes.len(),
    }
}

#[inline]
pub(crate) fn duct_view_cu8(bytes: &[u8]) -> ffi::duct_view_cu8 {
    ffi::duct_view_cu8 {
        data: bytes.as_ptr().cast(),
        size: bytes.len(),
    }
}

#[inline]
pub(crate) unsafe fn duct_slice_u8<'a>(view: ffi::duct_view_u8) -> &'a [u8] {
    if view.size == 0 || view.data.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(view.data.cast::<u8>(), view.size) }
    }
}

#[inline]
pub(crate) unsafe fn duct_slice_u8_mut<'a>(view: ffi::duct_view_u8) -> &'a mut [u8] {
    if view.size == 0 || view.data.is_null() {
        &mut []
    } else {
        unsafe { std::slice::from_raw_parts_mut(view.data.cast::<u8>(), view.size) }
    }
}

#[inline]
pub(crate) unsafe fn duct_slice_cu8<'a>(view: ffi::duct_view_cu8) -> &'a [u8] {
    if view.size == 0 || view.data.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(view.data.cast::<u8>(), view.size) }
    }
}

/// Fill `out` with cryptographically secure OS random bytes. Zero-length buffers succeed.
pub fn duct_random_bytes(out: &mut [u8]) -> DuctResult<()> {
    if unsafe { ffi::duct_random_bytes(out.as_mut_ptr().cast(), out.len()) } {
        Ok(())
    } else {
        Err(DuctError::CreationFailed)
    }
}

/// Compute HMAC-SHA256 using the native Noise crypto provider.
pub fn duct_hmac_sha256(
    key: &[u8],
    data: &[u8],
) -> DuctResult<[u8; ffi::duct_hmac_sha256_size]> {
    let mut out = [0u8; ffi::duct_hmac_sha256_size];
    if unsafe { ffi::duct_hmac_sha256(duct_view_cu8(key), duct_view_cu8(data), duct_view_u8(&mut out)) }
    {
        Ok(out)
    } else {
        Err(DuctError::CreationFailed)
    }
}

/// Compare two byte slices in constant time with respect to contents.
/// Returns `false` immediately when lengths differ.
pub fn duct_ct_equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && unsafe { ffi::duct_ct_equal(a.as_ptr().cast(), b.as_ptr().cast(), a.len()) }
}
