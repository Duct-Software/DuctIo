/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_ffi.h
 *  @brief Universal C23 ABI seam for foreign-language bindings (Rust, Python, Go, C#).
 *
 *  Regular @c duct_* functions export directly from @c libductio / @c libduct_ffi.
 *  This header carries strictly four bridge classes unreachable without a C compiler:
 *   1. X-macro type, field-offset and constant introspection.
 *   2. Engine-tracked allocation, refcount sharing, secret-page allocation and zeroization.
 *   3. Non-inline wrappers for header macros, inlines and flexible-array structs.
 *   4. Bounds-checked dispatch bridges over crypto primitive vtables.
 *
 *  Auxiliary utility headers (@c duct_pmtu.h, @c duct_redial.h, @c duct_liveness.h,
 *  @c duct_codel.h) add wrappers here only when foreign bindings expose them directly.
 */

#ifndef DUCT_FFI_H
#define DUCT_FFI_H

/* 1. Core runtime and configuration. */
#include "duct_build_config.h"
#include "duct.h"

/* 2. Sealing, TLS and wire framing. */
#include "duct_seal_engine.h"
#include "duct_seal_mux.h"
#include "duct_tls.h"
#include "duct_dgram_frag.h"
#include "duct_dgram_replay.h"
#include "duct_stream_framer.h"

/* 3. Crypto primitives and HKDF. */
#include "duct_crypto.h"
#include "duct_crypto_suite.h"

/* 4. Runtime telemetry, queues and timers (tracked by ABI introspection). */
#include "duct_codel.h"
#include "duct_cookie.h"
#include "duct_liveness.h"
#include "duct_logfile.h"
#include "duct_pmtu.h"
#include "duct_redial.h"
#include "duct_ticks.h"

/* 5. Optional compiled subsystems. */
#if DUCT_BUILD_WITH_NOISE
#include "duct_noise.h"
#endif

#if DUCT_BUILD_WITH_OPENSSL
#include "duct_crypto_ossl.h"
#include "duct_tls_openssl.h"
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if DUCT_FFI_BUILD_SHARED && !defined(_WIN32)
    #define DUCT_FFI_API __attribute__((visibility("default")))
#else
    #define DUCT_FFI_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** @name Build capabilities & ABI revision
 *  @{ */

/** @brief Packed FFI revision (@c (major << 16) | (minor << 8) | patch). */
static constexpr uint32_t duct_ffi_version_word = 0x00000101u;

/** @brief Build-time capability flags reported by @ref duct_ffi_features. */
typedef enum duct_ffi_flags : uint32_t {
    fl_ffi_none           = 0u,
    fl_ffi_noise          = 1u << 0, /**< Built with @c DUCT_WITH_NOISE=ON. */
    fl_ffi_openssl        = 1u << 1, /**< Built with @c DUCT_WITH_OPENSSL=ON. */
    fl_ffi_stats          = 1u << 2, /**< Built with @c DUCT_ENABLE_RUNTIME_STATS=ON. */
    fl_ffi_handshake_mask = 1u << 3, /**< Built with @c duct_handshake_mask=true. */
    fl_ffi_zero_regs      = 1u << 4, /**< Built with caller-saved register scrubbing. */
} duct_ffi_flags_t;

/** @brief Return @ref duct_ffi_version_word compiled into the loaded library. */
DUCT_FFI_API uint32_t duct_ffi_abi_version(void);

/** @brief Return bitmask of @ref duct_ffi_flags_t enabled in the loaded library. */
DUCT_FFI_API duct_ffi_flags_t duct_ffi_features(void);

/** @brief Return the static C enumerator name for @p rc, or @c "unknown" when out of range. */
DUCT_FFI_API const char *duct_ffi_result_name(duct_result_t rc);

/** @} */

/** @name ABI layout & constant introspection
 *  @{ */

/** @brief Size and alignment record for one public struct, typedef or enum. */
typedef struct duct_ffi_type_info {
    const char *name;
    size_t      size;
    size_t      align;
} duct_ffi_type_info_t;

/** @brief Byte offset and width record for one public struct field. */
typedef struct duct_ffi_field_info {
    const char *type_name;
    const char *field_name;
    size_t      offset;
    size_t      size;
} duct_ffi_field_info_t;

/** @brief Value record for a public @c constexpr limit or enumerator. */
typedef struct duct_ffi_const_info {
    const char *name;
    uint64_t    uval;
    int64_t     sval;
    bool        is_signed;
} duct_ffi_const_info_t;

/** @brief Number of registered ABI types. */
DUCT_FFI_API size_t duct_ffi_type_count(void);

/** @brief Borrow ABI type record at @p index, or @c nullptr when out of range. */
DUCT_FFI_API const duct_ffi_type_info_t *duct_ffi_type_at(size_t index);

/** @brief Look up ABI type record by C typedef name, or @c nullptr if absent. */
DUCT_FFI_API const duct_ffi_type_info_t *duct_ffi_type_find(const char *name);

/** @brief Number of registered ABI struct fields. */
DUCT_FFI_API size_t duct_ffi_field_count(void);

/** @brief Borrow ABI field record at @p index, or @c nullptr when out of range. */
DUCT_FFI_API const duct_ffi_field_info_t *duct_ffi_field_at(size_t index);

/** @brief Look up ABI field record by @p type_name and @p field_name. */
DUCT_FFI_API const duct_ffi_field_info_t *
duct_ffi_field_find(const char *type_name, const char *field_name);

/** @brief Number of registered ABI constants and enumerators. */
DUCT_FFI_API size_t duct_ffi_const_count(void);

/** @brief Borrow ABI constant record at @p index, or @c nullptr when out of range. */
DUCT_FFI_API const duct_ffi_const_info_t *duct_ffi_const_at(size_t index);

/** @brief Look up ABI constant record by exact C identifier. */
DUCT_FFI_API const duct_ffi_const_info_t *duct_ffi_const_find(const char *name);

/** @} */

/** @name Engine allocator & secret memory lifecycle
 *  @{ */

/** @brief Allocate @p size zeroed bytes through @c duct_new; release via @ref duct_ffi_del. */
DUCT_FFI_API void *duct_ffi_new(size_t size);

/** @brief Allocate @p size zeroed secret bytes via @c duct_new_secret (locked and wiped on free). */
DUCT_FFI_API duct_zero_regs void *duct_ffi_new_secret(size_t size);

/** @brief Increment holder count on a @ref duct_ffi_new or @ref duct_ffi_new_secret block.
 *  Returns @p ptr, or @c nullptr if null or at the 255-holder ceiling (wraps @ref duct_try_share). */
DUCT_FFI_API void *duct_ffi_try_share(void *ptr);

/** @brief Read byte capacity stored in the header of a @ref duct_ffi_new block (wraps @ref duct_byte_len). */
DUCT_FFI_API size_t duct_ffi_byte_len(const void *ptr);

/** @brief Release one hold on a @ref duct_ffi_new or @ref duct_ffi_new_secret pointer (wraps @ref duct_del).
 *  Directly assignable to @c duct_response_t::release. */
DUCT_FFI_API duct_zero_regs void duct_ffi_del(void *ptr);

/** @brief Scrub @p size bytes at @p ptr with explicit secure zeroization and register clearing. */
DUCT_FFI_API duct_zero_regs void duct_ffi_secure_zero(void *ptr, size_t size);

/** @} */

/** @name Core runtime, wire & transport bridges
 *  @{ */

/** @brief Synchronously push @p count packets from @p pkts into an inter leg (wraps @ref duct_io_inter_batch). */
DUCT_FFI_API duct_result_t
duct_ffi_io_inter_batch(duct_engine_t           *e,
                        duct_handle_t            tok,
                        duct_conn_id_t           conn_id,
                        const duct_inter_pkt_t  *pkts,
                        unsigned                 count);

/** @brief Null-safe wrapper around @ref duct_wire_destroy. */
DUCT_FFI_API void duct_ffi_wire_destroy(duct_wire_t *w);

/** @brief Null-safe wrapper around @ref duct_wire_parser_init. */
DUCT_FFI_API void duct_ffi_wire_parser_init(const duct_wire_t *w, duct_wire_parser_t *parser);

/** @brief Borrow @c duct_proto_cfg_t from @p p, or @c nullptr when @p p is null. */
DUCT_FFI_API const duct_proto_cfg_t *duct_ffi_proto_cfg_of(const duct_proto_t *p);

/** @brief Null-safe wrapper around @ref duct_response_reset. */
DUCT_FFI_API void duct_ffi_response_reset(duct_response_t *out);

/** @brief Return true when transport @p t preserves per-message boundaries. */
DUCT_FFI_API bool duct_ffi_xport_delimited(duct_xport_t t);

/** @} */

/** @name Sealing, TLS & datagram anti-replay bridges
 *  @{ */

/** @brief Return true when @p role names @c seal_role_initiator or @c seal_role_responder. */
DUCT_FFI_API bool duct_ffi_seal_role_valid(duct_seal_role_t role);

/** @brief Compute total TLS record byte count from a 5-byte header view, or 0 on invalid header. */
DUCT_FFI_API size_t duct_ffi_tls_record_len(duct_view_u8 hdr);

/** @brief Reset sliding datagram replay window @p r to empty. */
DUCT_FFI_API void duct_ffi_dgram_replay_reset(duct_dgram_replay_t *r);

/** @brief Expand 32-bit wire counter @p low relative to @p r->top (@c UINT64_MAX on wrap/null). */
DUCT_FFI_API uint64_t duct_ffi_dgram_replay_expand32(const duct_dgram_replay_t *r, uint32_t low);

/** @brief Check whether reconstructed sequence @p seq is unseen and within the window. */
DUCT_FFI_API bool duct_ffi_dgram_replay_check(const duct_dgram_replay_t *r, uint64_t seq);

/** @brief Advance window @p r after AEAD authentication succeeds for @p seq. */
DUCT_FFI_API void duct_ffi_dgram_replay_commit(duct_dgram_replay_t *r, uint64_t seq);

/** @} */

/** @name Crypto suite vtable dispatch bridges
 *  @{ */

/** @brief Compute hash digest via @p h into @p out (checks non-null and @c h->hash_len capacity). */
DUCT_FFI_API bool
duct_ffi_crypto_hash(const duct_crypto_hash_t *h, duct_view_cu8 data, duct_view_u8 out);

/** @brief Compute HMAC via @p h into @p out with register scrubbing on return. */
DUCT_FFI_API duct_zero_regs bool
duct_ffi_crypto_hash_hmac(const duct_crypto_hash_t *h, duct_view_cu8 key,
                          duct_view_cu8 data, duct_view_u8 out);

/** @brief Squeeze @p out.size XOF bytes from @p h when @c h->xof is supported. */
DUCT_FFI_API bool
duct_ffi_crypto_hash_xof(const duct_crypto_hash_t *h, duct_view_cu8 in, duct_view_u8 out);

/** @brief Generate a keypair via @p kex into bounds-checked slices (optional @p wire_pub when empty). */
DUCT_FFI_API duct_zero_regs bool
duct_ffi_crypto_kex_keygen(const duct_crypto_kex_t *kex, duct_view_u8 priv,
                           duct_view_u8 pub, duct_view_u8 wire_pub);

/** @brief Derive public key(s) from private key @p priv via @p kex. */
DUCT_FFI_API duct_zero_regs bool
duct_ffi_crypto_kex_from_priv(const duct_crypto_kex_t *kex, duct_view_cu8 priv,
                              duct_view_u8 pub, duct_view_u8 wire_pub);

/** @brief Compute shared secret via Diffie-Hellman @p kex (@c kex->kind == @c kex_dh). */
DUCT_FFI_API duct_zero_regs bool
duct_ffi_crypto_kex_dh(const duct_crypto_kex_t *kex, duct_view_cu8 priv, duct_view_cu8 own_wire_pub,
                       duct_view_cu8 peer_wire_pub, duct_view_u8 out_ss);

/** @brief Encapsulate shared secret and ciphertext toward @p peer_wire_pub (@c kex->kind == @c kex_kem). */
DUCT_FFI_API duct_zero_regs bool
duct_ffi_crypto_kex_encap(const duct_crypto_kex_t *kex, duct_view_cu8 peer_wire_pub,
                          duct_view_u8 out_ct, duct_view_u8 out_ss);

/** @brief Decapsulate ciphertext @p ct with @p priv (@c kex->kind == @c kex_kem). */
DUCT_FFI_API duct_zero_regs bool
duct_ffi_crypto_kex_decap(const duct_crypto_kex_t *kex, duct_view_cu8 priv,
                          duct_view_cu8 ct, duct_view_u8 out_ss);

/** @brief Generate a signature keypair for @p sig, zeroizing @p priv and @p pub on failure. */
DUCT_FFI_API duct_zero_regs bool
duct_ffi_crypto_sig_keygen(const duct_crypto_sig_t *sig, duct_view_u8 priv, duct_view_u8 pub);

/** @brief Derive public verification key from canonical private key @p priv for @p sig. */
DUCT_FFI_API duct_zero_regs bool
duct_ffi_crypto_sig_from_priv(const duct_crypto_sig_t *sig, duct_view_cu8 priv, duct_view_u8 pub);

/** @brief Sign @p msg with @p priv under @p sig, writing actual byte length into @p out_sig_len. */
DUCT_FFI_API duct_zero_regs bool
duct_ffi_crypto_sig_sign(const duct_crypto_sig_t *sig, duct_view_cu8 priv, duct_view_cu8 msg,
                         duct_view_u8 out_sig, size_t *out_sig_len);

/** @brief Verify @p sig_bytes over @p msg against public key @p pub under @p sig. */
DUCT_FFI_API bool
duct_ffi_crypto_sig_verify(const duct_crypto_sig_t *sig, duct_view_cu8 pub,
                           duct_view_cu8 msg, duct_view_cu8 sig_bytes);

/** @} */

#if DUCT_BUILD_WITH_NOISE
/** @name Noise bytecode & slot builders
 *  @{ */

/** @brief Encode a @c duct_noise_insn_t predicate byte (wraps @ref duct_noise_pred). */
DUCT_FFI_API uint8_t duct_ffi_noise_pred(duct_noise_pred_mode_t mode, uint8_t slot);

/** @brief Construct an unconditional Noise handshake instruction (wraps @ref duct_noise_op). */
DUCT_FFI_API duct_noise_insn_t duct_ffi_noise_op(duct_noise_op_t op, uint8_t a, uint8_t b);

/** @brief Construct a predicated Noise handshake instruction (wraps @ref duct_noise_op_if). */
DUCT_FFI_API duct_noise_insn_t
duct_ffi_noise_op_if(duct_noise_pred_mode_t mode, uint8_t slot,
                     duct_noise_op_t op, uint8_t a, uint8_t b);

/** @brief Wrap a KEX primitive in a @ref duct_noise_slot_spec_t (wraps @ref duct_noise_slot_kex). */
DUCT_FFI_API duct_noise_slot_spec_t
duct_ffi_noise_slot_kex(const duct_crypto_kex_t *kex, duct_noise_slot_flags_t flags);

/** @brief Wrap a signature primitive in a @ref duct_noise_slot_spec_t (wraps @ref duct_noise_slot_sig). */
DUCT_FFI_API duct_noise_slot_spec_t
duct_ffi_noise_slot_sig(const duct_crypto_sig_t *sig, duct_noise_slot_flags_t flags);

/** @brief The two partitions the binding's Noise suite is built on. */
typedef enum duct_ffi_noise_handshake : uint8_t {
    duct_ffi_noise_ikpsk2 = 0, /**< @c IKpsk2: the initiator's static key rides message 1. */
    duct_ffi_noise_xkpsk3,     /**< @c XKpsk3: the initiator's static key rides message 3 under a PSK. */
} duct_ffi_noise_handshake_t;

/** @brief The binding's Noise KEX: X25519, @c nullptr in a build without the OpenSSL primitives. */
DUCT_FFI_API const duct_crypto_kex_t *duct_ffi_noise_kex(void);

/** @brief Write the binding's Noise suite for @p handshake into @p out: X25519, ChaChaPoly, BLAKE2s,
 *  one PSK of 32 bytes, @c IKpsk2 as the rekey exchange and the codecs of @p datagram framing.
 *  @p slots_out takes the two KEX slots and @p psk_lens_out the PSK width that @p out points at.
 *  @return false in a build without the OpenSSL primitives. */
DUCT_FFI_API bool
duct_ffi_noise_suite(duct_ffi_noise_handshake_t handshake, bool datagram,
                     duct_noise_slot_spec_t slots_out[2], uint8_t psk_lens_out[1],
                     duct_noise_suite_t *out);

/** @} */
#endif

#ifdef __cplusplus
}
#endif

#endif /* DUCT_FFI_H */
