// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Raw C23 FFI bindings generated from DuctIo's `duct_ffi.h` and `duct_*.h`.
//! The C runtime's thread-affinity, slice-lifetime and zeroization contracts apply.
#![allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    clippy::all
)]

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

/// Platform invalid socket sentinel (`INVALID_SOCKET` on Windows, `-1` on Unix), verified by `abi.rs`.
#[cfg(windows)]
pub const duct_sock_bad: duct_sock_t = !0;

/// Platform invalid socket sentinel (`INVALID_SOCKET` on Windows, `-1` on Unix), verified by `abi.rs`.
#[cfg(not(windows))]
pub const duct_sock_bad: duct_sock_t = -1;
