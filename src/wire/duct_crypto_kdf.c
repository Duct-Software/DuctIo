/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_crypto.h"
#include "duct_crypto_suite.h"

#include <string.h>

duct_zero_regs bool
duct_crypto_hkdf_extract(const duct_crypto_hash_t *hash,
                         duct_view_cu8 salt, duct_view_cu8 ikm,
                         duct_view_u8 out_prk)
{
    bool h_ok = hash && hash->hmac && hash->hash_len > 0u && hash->hash_len <= duct_crypto_max_hash_size;
    duct_do_if(!h_ok || !out_prk.data || out_prk.size < hash->hash_len, return false);
    duct_do_if((!salt.data && salt.size) || (!ikm.data && ikm.size), return false);

    uint8_t zero_salt[duct_crypto_max_hash_size] = {}; /* RFC 5869 empty-salt zero block up to hash_len */
    duct_view_cu8 s_v = salt.size ? salt : (duct_view_cu8){ .data = zero_salt, .size = hash->hash_len };
    return hash->hmac(hash->ctx, s_v, ikm, (duct_view_u8){ .data = out_prk.data, .size = hash->hash_len });
}

duct_zero_regs bool
duct_crypto_hkdf_expand(const duct_crypto_hash_t *hash,
                        duct_view_cu8 prk, duct_view_cu8 info,
                        duct_view_u8 out_okm)
{
    bool h_ok = hash && hash->hmac && hash->hash_len > 0u && hash->hash_len <= duct_crypto_max_hash_size;
    duct_do_if(!h_ok || !prk.data || prk.size == 0u, return false);
    duct_do_if((!info.data && info.size) || !out_okm.data || out_okm.size == 0u, return false);
    size_t hlen = hash->hash_len;
    duct_do_if(out_okm.size > 255u * hlen, return false);

    duct_secret_array(uint8_t, prev_t, duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, out_blk, duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, stk, duct_crypto_max_hash_size + 257u); /* fast stack path for info <= 256B */
    duct_auto_del duct_ptr_t(uint8_t) heap = nullptr;
    size_t in_cap = hlen + info.size + 1u;
    uint8_t *in_buf = stk;
    if (in_cap > sizeof stk) {
        heap = duct_new_secret(uint8_t, in_cap);
        duct_do_if(!heap, return false);
        in_buf = duct_at(heap);
    }

    size_t off = 0u, prev_len = 0u;
    for (uint8_t ctr = 1u; off < out_okm.size; ++ctr) {
        if (prev_len)
            memcpy(in_buf, prev_t, prev_len);
        if (info.size)
            memcpy(in_buf + prev_len, info.data, info.size);
        in_buf[prev_len + info.size] = ctr;
        bool mac_ok = hash->hmac(hash->ctx, prk,
                                 (duct_view_cu8){ .data = in_buf, .size = prev_len + info.size + 1u },
                                 (duct_view_u8){ .data = out_blk, .size = hlen });
        duct_do_if(!mac_ok, duct_secure_zero(out_okm.data, off); duct_secure_zero(in_buf, in_cap);
                   return false);
        size_t take = duct_min(hlen, out_okm.size - off);
        memcpy(out_okm.data + off, out_blk, take);
        memcpy(prev_t, out_blk, hlen);
        prev_len = hlen;
        off += take;
    }
    duct_secure_zero(in_buf, in_cap);
    return true;
}

duct_zero_regs bool
duct_crypto_hkdf(const duct_crypto_hash_t *hash,
                 duct_view_cu8 salt, duct_view_cu8 ikm,
                 duct_view_cu8 info, duct_view_u8 out_okm)
{
    bool h_ok = hash && hash->hmac && hash->hash_len > 0u && hash->hash_len <= duct_crypto_max_hash_size;
    duct_do_if(!h_ok, return false);
    duct_secret_array(uint8_t, prk, duct_crypto_max_hash_size);
    bool ext_ok = duct_crypto_hkdf_extract(hash, salt, ikm, (duct_view_u8){ .data = prk, .size = hash->hash_len });
    duct_do_if(!ext_ok, return false);
    return duct_crypto_hkdf_expand(hash, (duct_view_cu8){ .data = prk, .size = hash->hash_len }, info, out_okm);
}
