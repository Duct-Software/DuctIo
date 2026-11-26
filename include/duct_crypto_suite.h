/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software */

#ifndef DUCT_CRYPTO_SUITE_H
#define DUCT_CRYPTO_SUITE_H

#include "duct_types.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

static constexpr size_t duct_crypto_max_hash_size = 64u;
static constexpr size_t duct_crypto_max_aead_key  = 32u;
static constexpr size_t duct_crypto_max_tag_size  = 16u;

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
    const char *name;
    void       *ctx;
    uint8_t     hash_len;
    uint8_t     block_len;
    bool (*warm_up)(void *ctx);
    bool (*hash)(void *ctx, const void *data, size_t len, uint8_t *out);
    bool (*hashv)(void *ctx, const duct_view_cu8 *iov, size_t n, uint8_t *out);
    bool (*hmac)(void *ctx, const void *key, size_t klen,
                 const void *data, size_t dlen, uint8_t *out);
} duct_crypto_hash_t;

typedef struct duct_crypto_aead {
    /* Packet hot path stays inside CL-0 ahead of cold lifecycle pointers. */
    bool (*seal)(void *prov_ctx, void *ctx, const uint8_t *nonce, duct_view_cu8 ad,
                 const duct_view_u8 *spans, size_t n_spans, uint8_t *out_ct_and_tag);
    bool (*open)(void *prov_ctx, void *ctx, const uint8_t *nonce, duct_view_cu8 ad,
                 duct_view_cu8 ct_and_tag, uint8_t *out_pt);
    void            *prov_ctx;
    uint16_t         ctx_size;
    uint8_t          key_len;
    uint8_t          nonce_len;
    uint8_t          tag_len;
    duct_nonce_fmt_t nonce_fmt;
    bool (*warm_up)(void *prov_ctx);
    bool (*init)(void *prov_ctx, void *ctx, const uint8_t *key, duct_aead_dir_t dir);
    void (*fini)(void *prov_ctx, void *ctx);
    const char *name;
} duct_crypto_aead_t;

typedef struct duct_crypto_kex {
    const char     *name;
    void           *ctx;
    duct_kex_kind_t kind;
    uint8_t         ss_len;
    uint16_t        priv_len;
    uint16_t        pub_len;
    uint16_t        wire_pub_len;
    uint16_t        ct_len;
    bool (*warm_up)(void *ctx);
    bool (*keygen)(void *ctx, uint8_t *priv, uint8_t *pub, uint8_t *wire_pub);
    bool (*from_priv)(void *ctx, const uint8_t *priv, uint8_t *pub, uint8_t *wire_pub);
    union {
        struct {
            bool (*dh)(void *ctx, const uint8_t *priv, const uint8_t *own_wire_pub,
                       const uint8_t *peer_wire_pub, uint8_t *out_ss);
        };
        struct {
            bool (*encap)(void *ctx, const uint8_t *peer_wire_pub, uint8_t *out_ct, uint8_t *out_ss);
            bool (*decap)(void *ctx, const uint8_t *priv, const uint8_t *ct, uint8_t *out_ss);
        };
    };
} duct_crypto_kex_t;

const duct_crypto_hash_t *duct_crypto_hash_sha256_builtin(void);

#ifdef __cplusplus
}
#endif

#endif /* DUCT_CRYPTO_SUITE_H */
