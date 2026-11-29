// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Native result mapping and error definitions for the DuctIo Rust SDK.

use duct_ffi as ffi;
use std::{ffi::CStr, fmt};

/// Errors returned by the safe DuctIo owner-thread API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuctError {
    /// One native runtime instance per process is already running (`DUCT_ENGINE` singleton limit).
    AlreadyRunning,
    /// The engine has stopped or has been destroyed.
    Stopped,
    /// An argument, length or token failed pre-call validation.
    InvalidInput,
    /// A native C runtime call returned a non-zero `duct_result_t` status code.
    Native(i32),
    /// Native resource or OS thread creation returned null/failure without a `duct_result_t`.
    CreationFailed,
    /// An asynchronous attach request was abandoned before completion.
    Cancelled,
    /// A bounded host wait expired before completion.
    Timeout,
}

impl fmt::Display for DuctError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRunning => f.write_str("DuctIo engine is already running in this process"),
            Self::Stopped => f.write_str("DuctIo engine has stopped"),
            Self::InvalidInput => f.write_str("invalid DuctIo argument or handle"),
            Self::Native(code) => {
                let name = unsafe { CStr::from_ptr(ffi::duct_ffi_result_name(*code)) }
                    .to_string_lossy();
                write!(f, "DuctIo returned native error {name} ({code})")
            }
            Self::CreationFailed => f.write_str("DuctIo resource creation failed"),
            Self::Cancelled => f.write_str("DuctIo command was cancelled"),
            Self::Timeout => f.write_str("DuctIo command wait timed out"),
        }
    }
}

impl std::error::Error for DuctError {}

pub type DuctResult<T> = std::result::Result<T, DuctError>;

#[inline]
pub(crate) fn duct_check(rc: i32) -> DuctResult<()> {
    if rc == ffi::duct_result_rc_ok {
        Ok(())
    } else {
        Err(DuctError::Native(rc))
    }
}
