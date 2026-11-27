/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#ifndef DUCT_CRYPTO_SUITE_H
#define DUCT_CRYPTO_SUITE_H

#include "duct_core.h"
#include "duct_types.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

static constexpr size_t duct_crypto_max_hash_size  = 128u;
static constexpr size_t duct_crypto_max_aead_key   = 64u;
static constexpr size_t duct_crypto_max_tag_size   = 32u;
static constexpr size_t duct_crypto_max_nonce_size = 24u;

typedef enum duct_kex_kind : uint8_t {
    kex_dh = 0,
    kex_kem,
    kex_kind_count,
} duct_kex_kind_t;

static_assert(sizeof(duct_kex_kind_t) == sizeof(uint8_t),
    "duct_kex_kind_t width");

typedef enum duct_nonce_fmt : uint8_t {
    nonce_le64_tail = 0,
    nonce_be64_tail,
    nonce_fmt_count,
} duct_nonce_fmt_t;

static_assert(sizeof(duct_nonce_fmt_t) == sizeof(uint8_t),
    "duct_nonce_fmt_t width");

typedef enum duct_aead_dir : uint8_t {
    aead_seal = 0,
    aead_open,
    aead_dir_count,
} duct_aead_dir_t;

static_assert(sizeof(duct_aead_dir_t) == sizeof(uint8_t),
    "duct_aead_dir_t width");

typedef struct duct_crypto_hash {
    /* Digest hot dispatch + widths in CL-0 ahead of cold metadata. */
    bool (*hash)(void *ctx, duct_view_cu8 data, duct_view_u8 out);
    bool (*hashv)(void *ctx, const duct_view_cu8 *iov, size_t n, duct_view_u8 out);
    bool (*hmac)(void *ctx, duct_view_cu8 key, duct_view_cu8 data, duct_view_u8 out);
    /** @brief Optional extendable-output function squeezing @p out.size bytes (null for fixed digests). */
    bool (*xof)(void *ctx, duct_view_cu8 in, duct_view_u8 out);
    void       *ctx;
    uint8_t     hash_len;
    uint8_t     block_len;
    bool (*warm_up)(void *ctx);
    const char *name;
} duct_crypto_hash_t;

static_assert(sizeof(duct_crypto_hash_t) <= 64u,
    "duct_crypto_hash_t must fit inside a single cache line");

typedef struct duct_crypto_aead {
    /* Packet hot path stays inside CL-0 ahead of cold lifecycle pointers. */
    bool (*seal)(void *prov_ctx, void *ctx, duct_view_cu8 nonce, duct_view_cu8 ad,
                 const duct_view_u8 *spans, size_t n_spans, duct_view_u8 out_ct_and_tag);
    bool (*open)(void *prov_ctx, void *ctx, duct_view_cu8 nonce, duct_view_cu8 ad,
                 duct_view_cu8 ct_and_tag, duct_view_u8 out_pt);
    void            *prov_ctx;
    uint16_t         ctx_size;
    uint8_t          key_len;
    uint8_t          nonce_len;
    uint8_t          tag_len;
    duct_nonce_fmt_t nonce_fmt;
    bool (*warm_up)(void *prov_ctx);
    bool (*init)(void *prov_ctx, void *ctx, duct_view_cu8 key, duct_aead_dir_t dir);
    void (*fini)(void *prov_ctx, void *ctx);
    const char *name;
} duct_crypto_aead_t;

static_assert(sizeof(duct_crypto_aead_t) == 64u,
    "duct_crypto_aead_t must stay packed in a single cache line");

typedef struct duct_crypto_kex {
    /* Key-agreement dispatch and primitive geometry in CL-0 ahead of cold metadata. */
    bool (*keygen)(void *ctx, duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wire_pub);
    bool (*from_priv)(void *ctx, duct_view_cu8 priv, duct_view_u8 pub, duct_view_u8 wire_pub);
    union {
        struct {
            bool (*dh)(void *ctx, duct_view_cu8 priv, duct_view_cu8 own_wire_pub,
                       duct_view_cu8 peer_wire_pub, duct_view_u8 out_ss);
        };
        struct {
            bool (*encap)(void *ctx, duct_view_cu8 peer_wire_pub,
                          duct_view_u8 out_ct, duct_view_u8 out_ss);
            bool (*decap)(void *ctx, duct_view_cu8 priv, duct_view_cu8 ct,
                          duct_view_u8 out_ss);
        };
    };
    void           *ctx;
    uint32_t        priv_len;
    uint32_t        pub_len;
    uint32_t        wire_pub_len;
    uint32_t        ct_len;
    duct_kex_kind_t kind;
    uint8_t         ss_len;
    bool (*warm_up)(void *ctx);
    /** @brief Unique protocol token name hashed into Noise initial transcript @c h0;
     *  distinct primitives/providers must use distinct names. */
    const char     *name;
} duct_crypto_kex_t;

static_assert(offsetof(duct_crypto_kex_t, warm_up) == 64u && sizeof(duct_crypto_kex_t) == 80u,
    "duct_crypto_kex_t hot dispatch and geometry must stay inside CL-0");

const duct_crypto_hash_t *duct_crypto_hash_sha256_builtin(void);

/** @brief Signature and verification primitive descriptor (e.g. Ed25519, ECDSA, ML-DSA). */
typedef struct duct_crypto_sig {
    /* Signature hot dispatch and geometry in CL-0 ahead of cold metadata. */
    bool (*sign)(void *ctx, duct_view_cu8 priv, duct_view_cu8 msg,
                 duct_view_u8 out_sig, size_t *out_sig_len);
    bool (*verify)(void *ctx, duct_view_cu8 pub, duct_view_cu8 msg, duct_view_cu8 sig);
    bool (*keygen)(void *ctx, duct_view_u8 priv, duct_view_u8 pub);
    bool (*from_priv)(void *ctx, duct_view_cu8 priv, duct_view_u8 pub);
    void       *ctx;
    uint32_t    priv_len; /**< Exact or canonical serialized private key size, bytes. */
    uint32_t    pub_len;  /**< Exact wire public key size, bytes. */
    uint32_t    sig_max;  /**< Upper bound on produced signature size, bytes. */
    bool (*warm_up)(void *ctx);
    const char *name;
} duct_crypto_sig_t;

static_assert(offsetof(duct_crypto_sig_t, name) == 64u && sizeof(duct_crypto_sig_t) == 72u,
    "duct_crypto_sig_t hot dispatch and geometry must stay inside CL-0");

/** @brief RFC 5869 HKDF-Extract: writes @c hash->hash_len PRK bytes into @p out_prk.
 *  Empty @p salt uses @c hash->hash_len zero bytes per RFC 5869 §2.2. */
duct_zero_regs bool
duct_crypto_hkdf_extract(const duct_crypto_hash_t *hash,
                         duct_view_cu8 salt, duct_view_cu8 ikm,
                         duct_view_u8 out_prk);

/** @brief RFC 5869 HKDF-Expand: fills @p out_okm.size bytes (at most @c 255 * hash->hash_len). */
duct_zero_regs bool
duct_crypto_hkdf_expand(const duct_crypto_hash_t *hash,
                        duct_view_cu8 prk, duct_view_cu8 info,
                        duct_view_u8 out_okm);

/** @brief RFC 5869 one-shot HKDF-Extract + HKDF-Expand. */
duct_zero_regs bool
duct_crypto_hkdf(const duct_crypto_hash_t *hash,
                 duct_view_cu8 salt, duct_view_cu8 ikm,
                 duct_view_cu8 info, duct_view_u8 out_okm);

#ifdef __cplusplus
}
#endif

#endif /* DUCT_CRYPTO_SUITE_H */
