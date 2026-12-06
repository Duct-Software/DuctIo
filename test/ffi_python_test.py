#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Duct Software, author: Constantin Papizh
"""Cross-language verification of DuctIo universal shared FFI library via Python ctypes."""

import ctypes
import sys
from pathlib import Path


class DuctViewU8(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("size", ctypes.c_size_t)]


class DuctViewCu8(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("size", ctypes.c_size_t)]


class DuctFfiTypeInfo(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char_p),
        ("size", ctypes.c_size_t),
        ("align", ctypes.c_size_t),
    ]


class DuctFfiConstInfo(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char_p),
        ("uval", ctypes.c_uint64),
        ("sval", ctypes.c_int64),
        ("is_signed", ctypes.c_bool),
    ]


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: ffi_python_test.py <path-to-shared-duct_ffi>", file=sys.stderr)
        return 2

    lib_path = Path(sys.argv[1]).resolve()
    lib = ctypes.CDLL(str(lib_path))

    lib.duct_ffi_abi_version.restype = ctypes.c_uint32
    lib.duct_ffi_features.restype = ctypes.c_uint32
    lib.duct_ffi_result_name.argtypes = [ctypes.c_int]
    lib.duct_ffi_result_name.restype = ctypes.c_char_p
    lib.duct_ffi_type_count.restype = ctypes.c_size_t
    lib.duct_ffi_type_find.argtypes = [ctypes.c_char_p]
    lib.duct_ffi_type_find.restype = ctypes.POINTER(DuctFfiTypeInfo)
    lib.duct_ffi_const_find.argtypes = [ctypes.c_char_p]
    lib.duct_ffi_const_find.restype = ctypes.POINTER(DuctFfiConstInfo)

    lib.duct_ffi_new.argtypes = [ctypes.c_size_t]
    lib.duct_ffi_new.restype = ctypes.c_void_p
    lib.duct_ffi_new_secret.argtypes = [ctypes.c_size_t]
    lib.duct_ffi_new_secret.restype = ctypes.c_void_p
    lib.duct_ffi_try_share.argtypes = [ctypes.c_void_p]
    lib.duct_ffi_try_share.restype = ctypes.c_void_p
    lib.duct_ffi_byte_len.argtypes = [ctypes.c_void_p]
    lib.duct_ffi_byte_len.restype = ctypes.c_size_t
    lib.duct_ffi_secure_zero.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.duct_ffi_secure_zero.restype = None
    lib.duct_ffi_del.argtypes = [ctypes.c_void_p]
    lib.duct_ffi_del.restype = None

    lib.duct_crypto_hash_sha256_builtin.argtypes = []
    lib.duct_crypto_hash_sha256_builtin.restype = ctypes.c_void_p
    lib.duct_ffi_crypto_hash.argtypes = [ctypes.c_void_p, DuctViewCu8, DuctViewU8]
    lib.duct_ffi_crypto_hash.restype = ctypes.c_bool

    ver = lib.duct_ffi_abi_version()
    assert ver == 0x00000101, f"unexpected abi version: {ver:#x}"
    feat = lib.duct_ffi_features()
    assert lib.duct_ffi_type_count() > 0
    assert lib.duct_ffi_result_name(0) == b"rc_ok"

    t_view = lib.duct_ffi_type_find(b"duct_view_u8")
    assert t_view and t_view.contents.size == ctypes.sizeof(DuctViewU8)

    t_sock = lib.duct_ffi_type_find(b"duct_sock_t")
    c_sbad = lib.duct_ffi_const_find(b"duct_sock_bad")
    assert t_sock and t_sock.contents.size in (4, 8)
    assert c_sbad

    c_lead = lib.duct_ffi_const_find(b"duct_seal_lead_size")
    assert c_lead and c_lead.contents.uval == 10

    sec_ptr = lib.duct_ffi_new_secret(32)
    assert sec_ptr
    assert lib.duct_ffi_byte_len(sec_ptr) == 32
    shared_ptr = lib.duct_ffi_try_share(sec_ptr)
    assert shared_ptr == sec_ptr
    lib.duct_ffi_del(shared_ptr)
    sec_arr = (ctypes.c_uint8 * 32).from_address(sec_ptr)
    for i in range(32):
        sec_arr[i] = 0xAA
    lib.duct_ffi_secure_zero(sec_ptr, 32)
    assert all(b == 0 for b in sec_arr)
    lib.duct_ffi_del(sec_ptr)

    sha = lib.duct_crypto_hash_sha256_builtin()
    assert sha
    src = ctypes.create_string_buffer(b"abc", 3)
    out = (ctypes.c_uint8 * 32)()
    ok = lib.duct_ffi_crypto_hash(
        sha,
        DuctViewCu8(ctypes.addressof(src), 3),
        DuctViewU8(ctypes.addressof(out), 32),
    )
    assert ok
    expected = bytes.fromhex(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    assert bytes(out) == expected

    # Exercise KEX DH via duct_ffi_crypto_kex_* when OpenSSL is built.
    if feat & 0x2:
        lib.duct_crypto_kex_ossl_x25519.restype = ctypes.c_void_p
        lib.duct_ffi_crypto_kex_keygen.argtypes = [ctypes.c_void_p, DuctViewU8, DuctViewU8, DuctViewU8]
        lib.duct_ffi_crypto_kex_keygen.restype = ctypes.c_bool
        lib.duct_ffi_crypto_kex_dh.argtypes = [ctypes.c_void_p, DuctViewCu8, DuctViewCu8, DuctViewCu8, DuctViewU8]
        lib.duct_ffi_crypto_kex_dh.restype = ctypes.c_bool
        kex = lib.duct_crypto_kex_ossl_x25519()
        assert kex
        apriv, apub = (ctypes.c_uint8 * 32)(), (ctypes.c_uint8 * 32)()
        bpriv, bpub = (ctypes.c_uint8 * 32)(), (ctypes.c_uint8 * 32)()
        ss1, ss2 = (ctypes.c_uint8 * 32)(), (ctypes.c_uint8 * 32)()
        empty_w = DuctViewU8(None, 0)
        empty_r = DuctViewCu8(None, 0)
        assert lib.duct_ffi_crypto_kex_keygen(kex, DuctViewU8(ctypes.addressof(apriv), 32), DuctViewU8(ctypes.addressof(apub), 32), empty_w)
        assert lib.duct_ffi_crypto_kex_keygen(kex, DuctViewU8(ctypes.addressof(bpriv), 32), DuctViewU8(ctypes.addressof(bpub), 32), empty_w)
        assert lib.duct_ffi_crypto_kex_dh(kex, DuctViewCu8(ctypes.addressof(apriv), 32), empty_r, DuctViewCu8(ctypes.addressof(bpub), 32), DuctViewU8(ctypes.addressof(ss1), 32))
        assert lib.duct_ffi_crypto_kex_dh(kex, DuctViewCu8(ctypes.addressof(bpriv), 32), empty_r, DuctViewCu8(ctypes.addressof(apub), 32), DuctViewU8(ctypes.addressof(ss2), 32))
        assert bytes(ss1) == bytes(ss2)
        for buf in (apriv, bpriv, ss1, ss2):
            lib.duct_ffi_secure_zero(ctypes.addressof(buf), 32)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
