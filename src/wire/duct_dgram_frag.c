/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_dgram_frag.h"
#include "duct_crypto.h"
#include "duct_hash.h"

#include <assert.h>
#include <string.h>

static constexpr size_t   s_dgram_frag_lead_size  = 4u + 8u; /* fid + 64-bit masked meta */
static constexpr size_t   s_dgram_frag_mac_size   = 8u;      /* SipHash-2-4 tag */
static constexpr size_t   s_dgram_frag_hdr_size   = s_dgram_frag_lead_size + s_dgram_frag_mac_size;
static constexpr size_t   s_dgram_frag_len_prefix = 4u;      /* be32 total_len inside reassembled payload */
static constexpr uint64_t s_dgram_frag_parity_bit = UINT64_C(1) << 63;
static constexpr uint64_t s_dgram_frag_rsv_mask   = UINT64_C(0x7fff) << 48;

static_assert(duct_dgram_frag_key_size == duct_siphash_key_size,
    "public dgram frag key size must equal SipHash-2-4 key size");
static_assert(s_dgram_frag_hdr_size == duct_dgram_frag_hdr_size,
    "public dgram frag header constant must match wire layout");

typedef struct {
    const uint8_t *chunk;
    uint32_t       fid;
    uint16_t       chunk_len;
    uint16_t       chunk_stride;
    uint16_t       k;
    uint16_t       idx;
    bool           is_parity;
} s_frag_pkt_t;

void duct_frag_rx_reset(duct_frag_rx_t *r)
{
    duct_del(r->buf);
    *r = (duct_frag_rx_t){};
}

size_t duct_frag_ceil_of(const duct_unseal_ctx_t *ctx)
{
    return ctx && ctx->opening_ceiling
         ? duct_min((size_t)ctx->opening_ceiling, duct_dgram_frag_mtu_cap)
         : duct_dgram_frag_mtu_cap;
}

static uint64_t s_frag_meta_mask(const uint8_t key[static duct_siphash_key_size], uint32_t fid)
{
    uint8_t fid_be[4];
    duct_store_be32(fid_be, fid);
    return duct_siphash24(key, fid_be, sizeof fid_be);
}

static inline uint8_t *s_frag_bs(const duct_frag_rx_t *r)
{
    return duct_at(r->buf) + ((size_t)r->k + 1u) * r->chunk_stride;
}

static inline bool s_frag_bit_test(const uint8_t *bs, uint16_t idx)
{
    return (bs[idx >> 3u] & (uint8_t)(1u << (idx & 7u))) != 0u;
}

static inline void s_frag_bit_set(uint8_t *bs, uint16_t idx)
{
    bs[idx >> 3u] |= (uint8_t)(1u << (idx & 7u));
}

static uint16_t s_frag_find_missing(const duct_frag_rx_t *r)
{
    const uint8_t *bs = s_frag_bs(r);
    size_t n_bytes = ((size_t)r->k + 7u) / 8u;
    for (size_t b = 0u; b < n_bytes; ++b) {
        if (bs[b] != 0xffu) {
            unsigned bit = duct_ctz_ull((unsigned)(uint8_t)~bs[b]);
            return (uint16_t)(b * 8u + bit);
        }
    }
    return r->k;
}

static bool s_frag_wire_decode(const uint8_t fkey[static duct_siphash_key_size],
                               duct_view_u8 pdu, s_frag_pkt_t *out)
{
    duct_do_if(pdu.size <= s_dgram_frag_hdr_size, return false);
    const uint8_t *raw = pdu.data;
    size_t mac_off = pdu.size - s_dgram_frag_mac_size;

    uint64_t want = duct_siphash24(fkey, raw, mac_off);
    uint8_t want_bytes[s_dgram_frag_mac_size];
    duct_sip_put_le64(sizeof want_bytes, want_bytes, want);
    bool mac_ok = duct_ct_equal(want_bytes, raw + mac_off, sizeof want_bytes);
    duct_do_if(!mac_ok, return false);

    uint32_t fid  = duct_load_be32(raw);
    uint64_t meta = duct_load_be64(raw + 4u) ^ s_frag_meta_mask(fkey, fid);
    duct_do_if(fid == 0u || (meta & s_dgram_frag_rsv_mask) != 0u, return false);

    bool     is_parity = (meta & s_dgram_frag_parity_bit) != 0u;
    uint16_t k         = (uint16_t)((meta >> 32) & 0xFFFFu);
    uint16_t idx       = (uint16_t)((meta >> 16) & 0xFFFFu);
    uint16_t stride    = (uint16_t)(meta & 0xFFFFu);
    duct_do_if(k < 2u || k >= UINT16_MAX || stride < 16u, return false);
    duct_do_if(is_parity ? idx != k : idx >= k, return false);

    size_t clen = mac_off - s_dgram_frag_lead_size;
    duct_do_if(clen == 0u || clen > stride, return false);
    *out = (s_frag_pkt_t){
        .chunk        = raw + s_dgram_frag_lead_size,
        .fid          = fid,
        .chunk_len    = (uint16_t)clen,
        .chunk_stride = stride,
        .k            = k,
        .idx          = idx,
        .is_parity    = is_parity,
    };
    return true;
}

bool duct_frag_is_done(const uint8_t fkey[static duct_dgram_frag_key_size],
                       duct_view_u8 pdu, uint32_t last_done_fid)
{
    if (last_done_fid == 0u)
        return false;
    s_frag_pkt_t pkt;
    return s_frag_wire_decode(fkey, pdu, &pkt) && pkt.fid == last_done_fid;
}

duct_frag_step_rc_t
duct_frag_rx_step(duct_frag_rx_t *r, uint32_t *last_done_fid,
                  const uint8_t fkey[static duct_dgram_frag_key_size],
                  duct_view_u8 body, size_t budget,
                  duct_view_u8 *out_msg, duct_ptr_t(uint8_t) *out_hold)
{
    s_frag_pkt_t pkt;
    if (!s_frag_wire_decode(fkey, body, &pkt))
        return frag_step_pass;
    if (*last_done_fid != 0u && pkt.fid == *last_done_fid)
        return frag_step_yield;

    if (r->state == frag_rx_collect && r->fid != pkt.fid)
        duct_frag_rx_reset(r);

    for (;;) {
        switch (r->state) {
        case frag_rx_idle:
            size_t bs_bytes = ((size_t)pkt.k + 7u) / 8u;
            size_t max_bytes = 0u;
            size_t allow = 0u;
            size_t data_parity = 0u;
            size_t arena_bytes = 0u;
            bool geo_bad = duct_ckd_mul(&max_bytes, (size_t)pkt.k, pkt.chunk_stride)
                        || (!duct_ckd_add(&allow, budget, pkt.chunk_stride)
                            && max_bytes - s_dgram_frag_len_prefix > allow)
                        || duct_ckd_mul(&data_parity, (size_t)pkt.k + 1u, pkt.chunk_stride)
                        || duct_ckd_add(&arena_bytes, data_parity, bs_bytes);
            duct_do_if(geo_bad, return frag_step_bad);
            r->buf = duct_new_secret(uint8_t, arena_bytes);
            duct_do_if(!r->buf, return frag_step_bad);
            r->fid          = pkt.fid;
            r->got_count    = 0u;
            r->k            = pkt.k;
            r->chunk_stride = pkt.chunk_stride;
            r->has_parity   = false;
            memset(s_frag_bs(r), 0, bs_bytes);
            r->state        = frag_rx_collect;
            continue;
        case frag_rx_collect:
            if (pkt.k != r->k || pkt.chunk_stride != r->chunk_stride) {
                duct_frag_rx_reset(r);
                return frag_step_bad;
            }
            if (pkt.is_parity) {
                if (pkt.chunk_len != r->chunk_stride) {
                    duct_frag_rx_reset(r);
                    return frag_step_bad;
                }
                if (!r->has_parity) {
                    memcpy(duct_at(r->buf) + (size_t)r->k * r->chunk_stride, pkt.chunk, pkt.chunk_len);
                    r->has_parity = true;
                }
            } else {
                bool len_ok = pkt.idx < r->k - 1u
                            ? pkt.chunk_len == r->chunk_stride
                            : pkt.chunk_len <= r->chunk_stride;
                if (!len_ok) {
                    duct_frag_rx_reset(r);
                    return frag_step_bad;
                }
                uint8_t *bs = s_frag_bs(r);
                if (!s_frag_bit_test(bs, pkt.idx)) {
                    uint8_t *slot = duct_at(r->buf) + (size_t)pkt.idx * r->chunk_stride;
                    memcpy(slot, pkt.chunk, pkt.chunk_len);
                    if (pkt.chunk_len < r->chunk_stride)
                        memset(slot + pkt.chunk_len, 0, r->chunk_stride - pkt.chunk_len);
                    s_frag_bit_set(bs, pkt.idx);
                    ++r->got_count;
                }
            }
            if (r->got_count == r->k) {
                r->state = frag_rx_complete;
                continue;
            }
            if (r->has_parity && r->got_count == r->k - 1u) {
                r->state = frag_rx_parity;
                continue;
            }
            return frag_step_yield;
        case frag_rx_parity:
            uint16_t miss_idx = s_frag_find_missing(r);
            assert(miss_idx < r->k);
            uint8_t *base = duct_at(r->buf);
            uint8_t *dst  = base + (size_t)miss_idx * r->chunk_stride;
            memcpy(dst, base + (size_t)r->k * r->chunk_stride, r->chunk_stride);
            for (uint16_t j = 0u; j < r->k; ++j)
                if (j != miss_idx) {
                    const uint8_t *src = base + (size_t)j * r->chunk_stride;
                    for (size_t b = 0u; b < r->chunk_stride; ++b)
                        dst[b] ^= src[b];
                }
            s_frag_bit_set(s_frag_bs(r), miss_idx);
            r->got_count = r->k;
            r->state     = frag_rx_complete;
            continue;
        case frag_rx_complete:
            uint8_t *assembled = duct_at(r->buf);
            uint32_t total_len = duct_load_be32(assembled);
            size_t max_payload = (size_t)r->k * r->chunk_stride;
            if (total_len == 0u || (size_t)total_len > max_payload - s_dgram_frag_len_prefix
                || total_len > budget) {
                duct_frag_rx_reset(r);
                return frag_step_bad;
            }
            *out_hold = r->buf;
            r->buf    = nullptr;
            *out_msg  = (duct_view_u8){ .data = assembled + s_dgram_frag_len_prefix, .size = total_len };
            *last_done_fid = r->fid;
            duct_frag_rx_reset(r);
            return frag_step_ready;
        default:
            duct_unreachable();
        }
    }
}

static inline uint8_t s_frag_stream_byte(const uint8_t len_be[static s_dgram_frag_len_prefix],
                                         const uint8_t *frame, size_t spos)
{
    return spos < s_dgram_frag_len_prefix ? len_be[spos]
                                          : frame[spos - s_dgram_frag_len_prefix];
}

static bool s_frag_sign_and_emit(duct_unseal_ctx_t *ctx,
                                 const uint8_t fkey[static duct_siphash_key_size],
                                 uint32_t fid, uint64_t meta_mask,
                                 uint8_t pkt[static duct_dgram_frag_mtu_cap],
                                 uint64_t meta_plain, size_t clen)
{
    duct_store_be32(pkt, fid);
    duct_store_be64(pkt + 4u, meta_plain ^ meta_mask);
    uint64_t tag = duct_siphash24(fkey, pkt, s_dgram_frag_lead_size + clen);
    duct_sip_put_le64(s_dgram_frag_mac_size, pkt + s_dgram_frag_lead_size + clen, tag);
    return ctx->tx_append(ctx, (duct_view_u8){ .data = pkt, .size = s_dgram_frag_hdr_size + clen });
}

static bool s_frag_emit_index(duct_unseal_ctx_t *ctx,
                              const uint8_t fkey[static duct_siphash_key_size],
                              uint32_t fid, uint64_t meta_mask,
                              uint16_t chunk_max, uint16_t k,
                              size_t total, const uint8_t *frame,
                              uint16_t idx, uint8_t pkt[static duct_dgram_frag_mtu_cap],
                              size_t *out_wire_len)
{
    uint8_t len_be[s_dgram_frag_len_prefix];
    duct_store_be32(len_be, (uint32_t)total);
    size_t stream_len = s_dgram_frag_len_prefix + total;

    size_t clen = chunk_max;
    uint64_t meta_plain = ((uint64_t)k << 32) | ((uint64_t)idx << 16) | (uint64_t)chunk_max;
    if (idx == k) {
        meta_plain |= s_dgram_frag_parity_bit;
        memset(pkt + s_dgram_frag_lead_size, 0, chunk_max);
        for (uint16_t d = 0u; d < k; ++d) {
            size_t off = (size_t)d * chunk_max;
            size_t take = duct_min((size_t)chunk_max, stream_len - off);
            for (size_t j = 0u; j < take; ++j)
                pkt[s_dgram_frag_lead_size + j] ^= s_frag_stream_byte(len_be, frame, off + j);
        }
    } else {
        size_t off = (size_t)idx * chunk_max;
        clen = duct_min((size_t)chunk_max, stream_len - off);
        for (size_t j = 0u; j < clen; ++j)
            pkt[s_dgram_frag_lead_size + j] = s_frag_stream_byte(len_be, frame, off + j);
    }
    if (out_wire_len)
        *out_wire_len = s_dgram_frag_hdr_size + clen;
    return s_frag_sign_and_emit(ctx, fkey, fid, meta_mask, pkt, meta_plain, clen);
}

static bool s_frag_geom(size_t frag_ceil, size_t total, size_t *out_ceil,
                        uint16_t *out_chunk_max, uint16_t *out_k)
{
    if (frag_ceil > duct_dgram_frag_mtu_cap)
        frag_ceil = duct_dgram_frag_mtu_cap;
    duct_do_if(frag_ceil < s_dgram_frag_hdr_size + 16u || total == 0u || total > UINT32_MAX - s_dgram_frag_len_prefix,
               return false);
    size_t chunk_max  = frag_ceil - s_dgram_frag_hdr_size;
    size_t stream_len = s_dgram_frag_len_prefix + total;
    size_t k          = (stream_len + chunk_max - 1u) / chunk_max;
    duct_do_if(k < 2u || k >= UINT16_MAX, return false);
    *out_ceil      = frag_ceil;
    *out_chunk_max = (uint16_t)chunk_max;
    *out_k         = (uint16_t)k;
    return true;
}

static uint32_t s_frag_new_fid(void)
{
    uint32_t fid = 0u;
    duct_discard duct_random_bytes(&fid, sizeof fid);
    return fid ? fid : 1u;
}

bool duct_frag_tx_emit(duct_unseal_ctx_t *ctx,
                       const uint8_t fkey[static duct_dgram_frag_key_size],
                       size_t frag_ceil, size_t total,
                       const uint8_t frame[static total])
{
    uint16_t chunk_max = 0u, k = 0u;
    if (!s_frag_geom(frag_ceil, total, &frag_ceil, &chunk_max, &k))
        return false;

    uint32_t fid = s_frag_new_fid();
    uint64_t meta_mask = s_frag_meta_mask(fkey, fid);
    uint8_t pkt[duct_dgram_frag_mtu_cap];
    bool ok = true;
    for (uint32_t idx = 0u; idx <= k; ++idx) {
        if (!s_frag_emit_index(ctx, fkey, fid, meta_mask, chunk_max, k, total, frame,
                               (uint16_t)idx, pkt, nullptr)) {
            ok = false;
            break;
        }
    }
    duct_secure_zero(pkt, sizeof pkt);
    return ok;
}

void duct_frag_tx_reset(duct_frag_tx_t *t)
{
    if (!t)
        return;
    duct_del(t->buf);
    *t = (duct_frag_tx_t){};
}

uint8_t *duct_frag_tx_begin(duct_frag_tx_t *t, size_t len)
{
    duct_do_if(!t || len == 0u || len > UINT32_MAX - s_dgram_frag_len_prefix, return nullptr);
    duct_frag_tx_reset(t);
    t->buf = duct_new_secret(uint8_t, len);
    duct_do_if(!t->buf, return nullptr);
    t->len = (uint32_t)len;
    return duct_at(t->buf);
}

duct_result_t duct_frag_tx_step(duct_frag_tx_t *t, duct_unseal_ctx_t *ctx,
                                const uint8_t fkey[static duct_dgram_frag_key_size],
                                size_t frag_ceil, size_t step_budget)
{
    duct_do_if(!t || !ctx || !ctx->tx_append, return rc_invalid_arg);
    if (!t->buf)
        return rc_ok;

    uint16_t chunk_max = 0u, k = 0u;
    if (!s_frag_geom(frag_ceil, t->len, &frag_ceil, &chunk_max, &k) || step_budget < frag_ceil) {
        duct_frag_tx_reset(t);
        return rc_invalid_arg;
    }
    if (!t->fid) {
        t->fid       = s_frag_new_fid();
        t->chunk_max = chunk_max;
    } else if (t->chunk_max != chunk_max) {
        /* Mid-flight ceiling shrink below locked stride cannot emit valid fragments; drop cleanly. */
        if (frag_ceil < s_dgram_frag_hdr_size + t->chunk_max) {
            duct_frag_tx_reset(t);
            return rc_invalid_arg;
        }
        chunk_max = t->chunk_max;
        size_t stream_len = s_dgram_frag_len_prefix + (size_t)t->len;
        k = (uint16_t)((stream_len + chunk_max - 1u) / chunk_max);
    }

    uint64_t meta_mask = s_frag_meta_mask(fkey, t->fid);
    const uint8_t *src = duct_at(t->buf);
    uint8_t pkt[duct_dgram_frag_mtu_cap];
    size_t spent = 0u;

    while (t->next_idx <= k) {
        size_t wlen = 0u;
        size_t stream_len = s_dgram_frag_len_prefix + (size_t)t->len;
        size_t est_clen = t->next_idx == k
                        ? chunk_max
                        : duct_min((size_t)chunk_max, stream_len - (size_t)t->next_idx * chunk_max);
        if (spent > 0u && spent + s_dgram_frag_hdr_size + est_clen > step_budget)
            break;
        if (!s_frag_emit_index(ctx, fkey, t->fid, meta_mask, chunk_max, k,
                               t->len, src, t->next_idx, pkt, &wlen))
            break;
        ++t->next_idx;
        spent += wlen;
    }
    duct_secure_zero(pkt, sizeof pkt);

    if (t->next_idx > k) {
        duct_frag_tx_reset(t);
        return rc_ok;
    }
    ctx->tx_more = true;
    return rc_again;
}
