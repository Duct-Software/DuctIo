/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_crypto.h"
#include "duct_crypto_suite.h"

#include <limits.h>
#include <string.h>

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buf_len;
} s_sha256_t;

static constexpr uint32_t s_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static inline uint32_t s_rotr(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

duct_zero_regs static void s_transform(uint32_t state[static 8], const uint8_t block[static 64])
{
    duct_secret_array(uint32_t, w, 64);
    for (unsigned i = 0u; i < 16u; ++i)
        w[i] = duct_load_be32(block + (size_t)i * 4u);
    for (unsigned i = 16u; i < 64u; ++i) {
        uint32_t s0 = s_rotr(w[i - 15u], 7u) ^ s_rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        uint32_t s1 = s_rotr(w[i - 2u], 17u) ^ s_rotr(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    duct_secret_array(uint32_t, v, 8);
    memcpy(v, state, sizeof v);
    for (unsigned i = 0u; i < 64u; ++i) {
        uint32_t s1 = s_rotr(v[4], 6u) ^ s_rotr(v[4], 11u) ^ s_rotr(v[4], 25u);
        uint32_t ch = (v[4] & v[5]) ^ ((~v[4]) & v[6]);
        uint32_t t1 = v[7] + s1 + ch + s_k[i] + w[i];
        uint32_t s0 = s_rotr(v[0], 2u) ^ s_rotr(v[0], 13u) ^ s_rotr(v[0], 22u);
        uint32_t maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
        uint32_t t2 = s0 + maj;

        v[7] = v[6];
        v[6] = v[5];
        v[5] = v[4];
        v[4] = v[3] + t1;
        v[3] = v[2];
        v[2] = v[1];
        v[1] = v[0];
        v[0] = t1 + t2;
    }
    for (unsigned i = 0u; i < 8u; ++i)
        state[i] += v[i];
}

static void s_init(s_sha256_t *ctx)
{
    static constexpr uint32_t iv[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    *ctx = (s_sha256_t){};
    memcpy(ctx->state, iv, sizeof iv);
}

duct_zero_regs static void s_update(s_sha256_t *ctx, const void *data, size_t len)
{
    if (!len)
        return;
    const uint8_t *p = (const uint8_t *)data;
    ctx->bitlen += (uint64_t)len * 8u;

    if (ctx->buf_len) {
        size_t take = 64u - ctx->buf_len;
        if (take > len)
            take = len;
        memcpy(ctx->buf + ctx->buf_len, p, take);
        ctx->buf_len += take;
        p += take;
        len -= take;
        if (ctx->buf_len == 64u) {
            s_transform(ctx->state, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
    while (len >= 64u) {
        s_transform(ctx->state, p);
        p += 64u;
        len -= 64u;
    }
    if (len) {
        memcpy(ctx->buf, p, len);
        ctx->buf_len = len;
    }
}

duct_zero_regs static void s_final(s_sha256_t *ctx, uint8_t out[static 32])
{
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        s_transform(ctx->state, ctx->buf);
        ctx->buf_len = 0u;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    duct_store_be32(ctx->buf + 56u, (uint32_t)(ctx->bitlen >> 32u));
    duct_store_be32(ctx->buf + 60u, (uint32_t)ctx->bitlen);
    s_transform(ctx->state, ctx->buf);
    for (unsigned i = 0u; i < 8u; ++i)
        duct_store_be32(out + (size_t)i * 4u, ctx->state[i]);
}

duct_zero_regs static bool
s_builtin_hash([[maybe_unused]] void *ctx, duct_view_cu8 data, duct_view_u8 out)
{
    bool args_ok = (!data.size || data.data) && out.data && out.size >= 32u;
    duct_do_if(!args_ok, return false);
    duct_secret(s_sha256_t, st, {});
    s_init(&st);
    s_update(&st, data.data, data.size);
    s_final(&st, out.data);
    return true;
}

duct_zero_regs static bool
s_builtin_hashv([[maybe_unused]] void *ctx, const duct_view_cu8 *iov, size_t n, duct_view_u8 out)
{
    bool args_ok = (!n || iov) && out.data && out.size >= 32u;
    duct_do_if(!args_ok, return false);
    duct_secret(s_sha256_t, st, {});
    s_init(&st);
    for (size_t i = 0u; i < n; ++i) {
        duct_do_if(!iov[i].data && iov[i].size, return false);
        s_update(&st, iov[i].data, iov[i].size);
    }
    s_final(&st, out.data);
    return true;
}

duct_zero_regs static bool
s_builtin_hmac([[maybe_unused]] void *ctx, duct_view_cu8 key, duct_view_cu8 data, duct_view_u8 out)
{
    bool args_ok = key.size <= INT_MAX && (!key.size || key.data)
                && (!data.size || data.data) && out.data && out.size >= 32u;
    duct_do_if(!args_ok, return false);
    duct_secret_array(uint8_t, key_blk, 64, {});
    if (key.size > 64u)
        s_builtin_hash(nullptr, key, (duct_view_u8){ key_blk, sizeof key_blk });
    else if (key.size)
        memcpy(key_blk, key.data, key.size);

    duct_secret_array(uint8_t, pad, 64);
    for (size_t i = 0u; i < 64u; ++i)
        pad[i] = key_blk[i] ^ 0x36u;

    duct_secret_array(uint8_t, inner, 32);
    duct_secret(s_sha256_t, st, {});
    s_init(&st);
    s_update(&st, pad, 64u);
    s_update(&st, data.data, data.size);
    s_final(&st, inner);

    for (size_t i = 0u; i < 64u; ++i)
        pad[i] = key_blk[i] ^ 0x5cu;

    s_init(&st);
    s_update(&st, pad, 64u);
    s_update(&st, inner, 32u);
    s_final(&st, out.data);
    return true;
}

static const duct_crypto_hash_t s_sha256_builtin = {
    .hash      = s_builtin_hash,
    .hashv     = s_builtin_hashv,
    .hmac      = s_builtin_hmac,
    .hash_len  = 32u,
    .block_len = 64u,
    .name      = "SHA256",
};

const duct_crypto_hash_t *duct_crypto_hash_sha256_builtin(void)
{
    return &s_sha256_builtin;
}

duct_zero_regs bool
duct_hmac_sha256(duct_view_cu8 key, duct_view_cu8 data, duct_view_u8 out)
{
    return s_builtin_hmac(nullptr, key, data, out);
}
