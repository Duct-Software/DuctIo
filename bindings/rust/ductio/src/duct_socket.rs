// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Cross-platform owned socket/descriptor wrapper matching native `duct_sock_t`.

use duct_ffi as ffi;

#[inline]
pub(crate) fn duct_bad_sock() -> ffi::duct_sock_t {
    ffi::duct_sock_bad as ffi::duct_sock_t
}

/// Owned OS socket or stream descriptor transferable into a DuctIo session leg.
///
/// On Unix (`Linux`, `Android`, `macOS`, `iOS`) this wraps `OwnedFd` and accepts sockets,
/// pipes, or datagram/tun descriptors. On Windows this wraps Winsock `OwnedSocket`.
pub struct DuctOwnedSocket {
    #[cfg(unix)]
    inner: std::os::fd::OwnedFd,
    #[cfg(windows)]
    inner: std::os::windows::io::OwnedSocket,
}

impl DuctOwnedSocket {
    #[cfg(unix)]
    #[inline]
    pub(crate) fn into_raw_sock(self) -> ffi::duct_sock_t {
        use std::os::fd::IntoRawFd;
        self.inner.into_raw_fd() as ffi::duct_sock_t
    }

    #[cfg(windows)]
    #[inline]
    pub(crate) fn into_raw_sock(self) -> ffi::duct_sock_t {
        use std::os::windows::io::IntoRawSocket;
        self.inner.into_raw_socket() as ffi::duct_sock_t
    }
}

#[cfg(unix)]
impl From<std::os::fd::OwnedFd> for DuctOwnedSocket {
    fn from(fd: std::os::fd::OwnedFd) -> Self {
        Self { inner: fd }
    }
}

#[cfg(unix)]
impl From<std::os::unix::net::UnixStream> for DuctOwnedSocket {
    fn from(sock: std::os::unix::net::UnixStream) -> Self {
        Self { inner: sock.into() }
    }
}

#[cfg(unix)]
impl From<std::os::unix::net::UnixDatagram> for DuctOwnedSocket {
    fn from(sock: std::os::unix::net::UnixDatagram) -> Self {
        Self { inner: sock.into() }
    }
}

#[cfg(windows)]
impl From<std::os::windows::io::OwnedSocket> for DuctOwnedSocket {
    fn from(sock: std::os::windows::io::OwnedSocket) -> Self {
        Self { inner: sock }
    }
}

impl From<std::net::TcpStream> for DuctOwnedSocket {
    fn from(sock: std::net::TcpStream) -> Self {
        Self { inner: sock.into() }
    }
}

impl From<std::net::UdpSocket> for DuctOwnedSocket {
    fn from(sock: std::net::UdpSocket) -> Self {
        Self { inner: sock.into() }
    }
}
