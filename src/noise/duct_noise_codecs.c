/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_noise_internal.h"
#include "duct_core.h"
#include "duct_dgram_frag.h"
#include "duct_stream_framer.h"

#include <string.h>

static constexpr size_t s_stream_chunk_step_budget = duct_noise_pdu_ct_max;
static constexpr size_t s_stream_chunk_pay_max     = 16000u;
static constexpr size_t s_len_prefix               = 2u;

static size_t s_tp_be16_pdu_len(duct_view_u8 hdr)
{
    size_t body = hdr.size >= s_len_prefix ? duct_load_be16(hdr.data) : 0u;
    return body == 0u ? 0u : s_len_prefix + body;
}

static size_t s_tp_ctr_overhead(const duct_noise_tp_codec_t *c, size_t tag_len)
{
    return (size_t)c->counter_size + tag_len;
}

static size_t s_tp_len2_be_ctr8_seal([[maybe_unused]] const duct_noise_tp_codec_t *c,
                                     duct_noise_tp_io_t *io, const duct_view_u8 *spans,
                                     size_t n_spans, duct_view_u8 out)
{
    size_t body = duct_noise_transport_seal(io, spans, n_spans,
                                            (duct_view_u8){ out.data + s_len_prefix, out.size - s_len_prefix });
    duct_do_if(body == 0u || body > UINT16_MAX, return 0u);
    duct_store_be16(out.data, (uint16_t)body);
    return s_len_prefix + body;
}

static size_t s_tp_dgram_ctr4_seal([[maybe_unused]] const duct_noise_tp_codec_t *c,
                                   duct_noise_tp_io_t *io, const duct_view_u8 *spans,
                                   size_t n_spans, duct_view_u8 out)
{
    return duct_noise_transport_seal(io, spans, n_spans, out);
}

static duct_result_t s_tp_ctr_unseal_body(duct_noise_tp_io_t *io, duct_view_cu8 body,
                                          duct_unseal_ctx_t *ctx, bool *out_stale)
{
    size_t cap = 0u;
    auto ct = (uint8_t *)ctx->reserve(ctx, &cap);
    size_t out_len = 0u;
    bool stale = false;
    bool ok = duct_noise_transport_unseal_ex(io, body, (duct_view_u8){ ct, cap }, &out_len, &stale);
    duct_do_if(!ok, return rc_invalid_arg);
    if (out_stale)
        *out_stale = stale;
    return ctx->commit(ctx, out_len) ? rc_ok : rc_invalid_arg;
}

static duct_result_t s_tp_len2_be_ctr8_unseal([[maybe_unused]] const duct_noise_tp_codec_t *c,
                                              [[maybe_unused]] void *rx_st,
                                              duct_noise_tp_io_t *io, duct_view_u8 pdu,
                                              duct_unseal_ctx_t *ctx, bool *out_stale)
{
    duct_do_if(pdu.size <= s_len_prefix, return rc_invalid_arg);
    duct_view_cu8 body = { .data = pdu.data + s_len_prefix, .size = pdu.size - s_len_prefix };
    return s_tp_ctr_unseal_body(io, body, ctx, out_stale);
}

static duct_result_t s_tp_dgram_ctr4_unseal([[maybe_unused]] const duct_noise_tp_codec_t *c,
                                            [[maybe_unused]] void *rx_st,
                                            duct_noise_tp_io_t *io, duct_view_u8 pdu,
                                            duct_unseal_ctx_t *ctx, bool *out_stale)
{
    duct_do_if(pdu.size == 0u, return rc_invalid_arg);
    return s_tp_ctr_unseal_body(io, (duct_view_cu8){ pdu.data, pdu.size }, ctx, out_stale);
}

typedef struct {
    duct_stream_framer_t *rx;
    uint16_t              pending;
    duct_sf_rx_state_t    state;
} s_sf_rx_st_t;

static void s_sf_rx_reset(void *v, bool release)
{
    auto sf = (s_sf_rx_st_t *)v;
    if (release) {
        duct_stream_framer_destroy(sf->rx);
        sf->rx = nullptr;
    } else if (sf->rx) {
        duct_stream_framer_clear(sf->rx);
    }
    sf->pending = 0u;
    sf->state = sf_rx_hdr;
}

static size_t s_tp_enc_len2_overhead([[maybe_unused]] const duct_noise_tp_codec_t *c, size_t tag_len)
{
    return s_len_prefix + 2u * tag_len;
}

static size_t s_tp_enc_len2_seal([[maybe_unused]] const duct_noise_tp_codec_t *c,
                                   duct_noise_tp_io_t *io, const duct_view_u8 *spans,
                                   size_t n_spans, duct_view_u8 out)
{
    size_t pt_len = 0u;
    for (size_t i = 0u; i < n_spans; ++i)
        pt_len += spans[i].size;
    size_t tlen = io->aead->tag_len;
    size_t hdr_len = s_len_prefix + tlen;
    size_t body_len = pt_len + tlen;
    duct_do_if(body_len > UINT16_MAX, return 0u);
    size_t need = hdr_len + body_len;
    duct_do_if(io->send_counter >= duct_noise_seal_counter_max, return 0u);

    uint8_t pt2[s_len_prefix] = { (uint8_t)body_len, (uint8_t)(body_len >> 8u) };
    duct_view_u8 len_span = { .data = pt2, .size = sizeof pt2 };
    uint64_t counter = io->send_counter;
    bool ok = duct_noise_tp_io_seal_aead(io, counter, (duct_view_cu8){}, &len_span, 1u,
                                         (duct_view_u8){ out.data, hdr_len })
           && duct_noise_tp_io_seal_aead(io, counter + 1u, (duct_view_cu8){}, spans, n_spans,
                                         (duct_view_u8){ out.data + hdr_len, body_len })
           && duct_noise_tp_io_advance_send(io, 2u);
    duct_do_if(!ok, return 0u);
    return need;
}

static duct_result_t s_tp_enc_len2_unseal([[maybe_unused]] const duct_noise_tp_codec_t *c,
                                          void *rx_st, duct_noise_tp_io_t *io, duct_view_u8 pdu,
                                          duct_unseal_ctx_t *ctx, bool *out_stale)
{
    auto sf = (s_sf_rx_st_t *)rx_st;
    duct_do_if(pdu.size == 0u, return rc_invalid_arg);
    size_t tlen = io->aead->tag_len;
    size_t max_body = duct_noise_pdu_ct_max + tlen;
    if (!sf->rx) {
        sf->rx = duct_stream_framer_create(max_body, false);
        duct_do_if(!sf->rx, return rc_no_memory);
    }
    size_t consumed = 0u;
    duct_view_cu8 rem = { .data = pdu.data, .size = pdu.size };
    switch (sf->state) {
    case sf_rx_hdr:
        const uint8_t *hdr_ptr = nullptr;
        size_t got = duct_stream_framer_take(sf->rx, rem, s_len_prefix + tlen, &hdr_ptr);
        consumed += got;
        rem.data = (const uint8_t *)rem.data + got;
        rem.size -= got;
        if (!hdr_ptr) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        uint64_t hctr = duct_has(io->flags, fl_tp_replay_started) ? io->replay_top + 1u : 0u;
        uint8_t pt2[s_len_prefix] = {};
        bool hdr_ok = duct_noise_tp_io_open_aead(io, hctr, (duct_view_cu8){},
                                                 (duct_view_cu8){ .data = hdr_ptr, .size = s_len_prefix + tlen },
                                                 (duct_view_u8){ pt2, sizeof pt2 });
        duct_stream_framer_clear(sf->rx);
        uint16_t blen = (uint16_t)pt2[0] | ((uint16_t)pt2[1] << 8u);
        duct_do_if(!hdr_ok || blen < tlen || blen > max_body, sf->state = sf_rx_hdr; return rc_invalid_arg);
        sf->pending = blen;
        sf->state = sf_rx_body;
        [[fallthrough]];
    case sf_rx_body:
        if (rem.size == 0u) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        const uint8_t *bp = nullptr;
        got = duct_stream_framer_take(sf->rx, rem, sf->pending, &bp);
        consumed += got;
        if (!bp) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        uint16_t body_len = sf->pending;
        size_t pt_len = body_len - tlen;
        size_t cap = 0u;
        auto ct = (uint8_t *)ctx->reserve(ctx, &cap);
        uint64_t bctr = duct_has(io->flags, fl_tp_replay_started) ? io->replay_top + 2u : 1u;
        bool body_ok = pt_len <= cap
                    && duct_noise_tp_io_open_aead(io, bctr, (duct_view_cu8){},
                                                  (duct_view_cu8){ .data = bp, .size = body_len },
                                                  (duct_view_u8){ ct, cap });
        duct_stream_framer_clear(sf->rx);
        sf->pending = 0u;
        sf->state = sf_rx_hdr;
        duct_do_if(!body_ok, duct_secure_zero(ct, duct_min(pt_len, cap)); return rc_invalid_arg);
        duct_noise_tp_io_set_replay_top(io, bctr);
        if (out_stale)
            *out_stale = false;
        ctx->stream_consumed = consumed;
        return ctx->commit(ctx, pt_len) ? rc_ok : rc_invalid_arg;
    default:
        duct_unreachable();
    }
}

const duct_noise_tp_codec_t duct_noise_tp_codec_len2_be_ctr8 = {
    .name         = "len2_be_ctr8",
    .flags        = fl_tp_codec_none,
    .hdr_size     = (uint8_t)s_len_prefix,
    .counter_size = (uint8_t)duct_noise_counter_size,
    .pdu_len      = s_tp_be16_pdu_len,
    .overhead     = s_tp_ctr_overhead,
    .seal         = s_tp_len2_be_ctr8_seal,
    .unseal_step  = s_tp_len2_be_ctr8_unseal,
};

const duct_noise_tp_codec_t duct_noise_tp_codec_dgram_ctr4 = {
    .name         = "dgram_ctr4",
    .flags        = fl_tp_codec_dgram_ok,
    .hdr_size     = 0u,
    .counter_size = (uint8_t)duct_noise_counter_compact_size,
    .overhead     = s_tp_ctr_overhead,
    .seal         = s_tp_dgram_ctr4_seal,
    .unseal_step  = s_tp_dgram_ctr4_unseal,
};

const duct_noise_tp_codec_t duct_noise_tp_codec_enc_len2_le = {
    .name           = "enc_len2_le",
    .rx_state_bytes = (uint32_t)sizeof(s_sf_rx_st_t),
    .flags          = fl_tp_codec_self_frame,
    .hdr_size       = 0u,
    .counter_size   = 0u,
    .overhead       = s_tp_enc_len2_overhead,
    .seal           = s_tp_enc_len2_seal,
    .unseal_step    = s_tp_enc_len2_unseal,
    .reset          = s_sf_rx_reset,
};

#define DUCT_NOISE_TP_CODECS_X(X) \
    X(len2_be_ctr8) X(dgram_ctr4) X(enc_len2_le)

#define s_tp_codec_getter(id_) \
    const duct_noise_tp_codec_t *duct_noise_tp_##id_(void) { return &duct_noise_tp_codec_##id_; }
DUCT_NOISE_TP_CODECS_X(s_tp_codec_getter)
#undef s_tp_codec_getter

typedef struct {
    s_sf_rx_st_t           sf;
    duct_stream_chunk_tx_t tx;
    duct_stream_chunk_rx_t rx;
    size_t                 chunk_held_consumed;
    bool                   chunk_held;
} s_hs_chunk_st_t;

typedef struct {
    duct_frag_tx_t tx;
    duct_frag_rx_t rx;
    uint32_t       last_done_fid;
} s_hs_dgram_st_t;

static duct_result_t s_hs_sf_step(s_sf_rx_st_t *sf, duct_view_u8 pdu, size_t exact_or_cap,
                                  bool fixed_len, duct_unseal_ctx_t *ctx, duct_view_u8 *out_frame)
{
    *out_frame = (duct_view_u8){};
    if (!sf->rx) {
        size_t fcap = fixed_len ? exact_or_cap : duct_max(exact_or_cap, s_len_prefix);
        sf->rx = duct_stream_framer_create(fcap, true);
        duct_do_if(!sf->rx, return rc_no_memory);
    }
    size_t held_consumed = 0u;
    duct_view_cu8 held = duct_stream_framer_deferred(sf->rx, &held_consumed);
    duct_do_if(pdu.size == 0u && !held.data, return rc_invalid_arg);
    if (held.data) {
        *out_frame = (duct_view_u8){ .data = (void *)held.data, .size = held.size };
        return rc_ok;
    }

    size_t consumed = 0u;
    duct_view_cu8 rem = { .data = pdu.data, .size = pdu.size };
    switch (sf->state) {
    case sf_rx_hdr:
        size_t got = 0u;
        if (fixed_len) {
            size_t framer_max = duct_stream_framer_max(sf->rx);
            duct_do_if(exact_or_cap == 0u || exact_or_cap > framer_max, return rc_invalid_arg);
            sf->pending = (uint16_t)exact_or_cap;
            sf->state = sf_rx_body;
        } else {
            const uint8_t *hdr_ptr = nullptr;
            got = duct_stream_framer_take(sf->rx, rem, s_len_prefix, &hdr_ptr);
            consumed += got;
            rem.data = (const uint8_t *)rem.data + got;
            rem.size -= got;
            if (!hdr_ptr) {
                ctx->stream_consumed = consumed;
                return rc_ok;
            }
            uint16_t flen = (uint16_t)duct_load_be16(hdr_ptr);
            duct_stream_framer_clear(sf->rx);
            duct_do_if(exact_or_cap <= s_len_prefix || flen == 0u || flen > exact_or_cap - s_len_prefix,
                       sf->state = sf_rx_hdr; return rc_invalid_arg);
            sf->pending = flen;
            sf->state = sf_rx_body;
        }
        [[fallthrough]];
    case sf_rx_body:
        if (rem.size == 0u) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        const uint8_t *bp = nullptr;
        got = duct_stream_framer_take(sf->rx, rem, sf->pending, &bp);
        consumed += got;
        if (!bp) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        duct_view_cu8 bv = { .data = bp, .size = sf->pending };
        bool pinned = duct_stream_framer_defer(sf->rx, bv, consumed);
        duct_do_if(!pinned, s_sf_rx_reset(sf, false); return rc_no_memory);
        *out_frame = (duct_view_u8){ .data = (void *)bp, .size = sf->pending };
        return rc_ok;
    default:
        duct_unreachable();
    }
}

static void s_hs_sf_done(void *v, bool commit, size_t *io_consumed)
{
    auto sf = (s_sf_rx_st_t *)v;
    if (!sf->rx)
        return;
    size_t hc = 0u;
    duct_view_cu8 held = duct_stream_framer_deferred(sf->rx, &hc);
    if (commit && held.data && io_consumed)
        *io_consumed = hc;
    s_sf_rx_reset(sf, false);
}

static size_t s_hs_len2_wire_max([[maybe_unused]] const duct_noise_hs_codec_t *c, size_t body_max,
                                 size_t *out_step)
{
    size_t tot = s_len_prefix + body_max;
    if (out_step)
        *out_step = tot;
    return tot;
}

static duct_result_t s_hs_len2_tx([[maybe_unused]] void *st, duct_unseal_ctx_t *ctx,
                                  [[maybe_unused]] size_t budget, duct_view_cu8 msg,
                                  [[maybe_unused]] duct_view_cu8 key)
{
    duct_do_if(msg.size == 0u || msg.size > UINT16_MAX, return rc_invalid_arg);
    size_t tot = s_len_prefix + msg.size;
    duct_secret_array(uint8_t, stk, 512); /* small stack fast path for framed handshake flights */
    duct_auto_del duct_ptr_t(uint8_t) heap = nullptr;
    uint8_t *buf = duct_secret_scratch(tot, sizeof stk, stk, &heap);
    duct_do_if(!buf, return rc_no_memory);
    duct_store_be16(buf, (uint16_t)msg.size);
    memcpy(buf + s_len_prefix, msg.data, msg.size);
    bool sent = ctx->tx_append(ctx, (duct_view_u8){ .data = buf, .size = tot });
    duct_secure_zero(buf, tot);
    return sent ? rc_ok : rc_invalid_arg;
}

static duct_result_t s_hs_len2_rx(void *st, duct_view_u8 pdu, size_t exact_or_cap, bool unframed_stream,
                                  [[maybe_unused]] duct_view_cu8 key, duct_unseal_ctx_t *ctx,
                                  duct_view_u8 *out_body, [[maybe_unused]] duct_ptr_t(uint8_t) *out_hold)
{
    *out_body = (duct_view_u8){};
    if (!unframed_stream) {
        duct_do_if(pdu.size <= s_len_prefix, return rc_invalid_arg);
        *out_body = (duct_view_u8){ .data = (uint8_t *)pdu.data + s_len_prefix, .size = pdu.size - s_len_prefix };
        return rc_ok;
    }
    return s_hs_sf_step((s_sf_rx_st_t *)st, pdu, exact_or_cap, false, ctx, out_body);
}

static size_t s_hs_raw_wire_max([[maybe_unused]] const duct_noise_hs_codec_t *c, size_t body_max,
                                size_t *out_step)
{
    if (out_step)
        *out_step = body_max;
    return body_max;
}

static duct_result_t s_hs_raw_tx([[maybe_unused]] void *st, duct_unseal_ctx_t *ctx,
                                 [[maybe_unused]] size_t budget, duct_view_cu8 msg,
                                 [[maybe_unused]] duct_view_cu8 key)
{
    duct_do_if(msg.size == 0u, return rc_invalid_arg);
    return ctx->tx_append(ctx, (duct_view_u8){ .data = (void *)msg.data, .size = msg.size })
         ? rc_ok : rc_invalid_arg;
}

static duct_result_t s_hs_raw_rx(void *st, duct_view_u8 pdu, size_t exact_or_cap, bool unframed_stream,
                                 [[maybe_unused]] duct_view_cu8 key, duct_unseal_ctx_t *ctx,
                                 duct_view_u8 *out_body, [[maybe_unused]] duct_ptr_t(uint8_t) *out_hold)
{
    *out_body = (duct_view_u8){};
    if (!unframed_stream) {
        duct_do_if(pdu.size == 0u, return rc_invalid_arg);
        *out_body = pdu;
        return rc_ok;
    }
    return s_hs_sf_step((s_sf_rx_st_t *)st, pdu, exact_or_cap, true, ctx, out_body);
}

static void s_hs_chunk_reset(void *v, bool release)
{
    auto st = (s_hs_chunk_st_t *)v;
    s_sf_rx_reset(&st->sf, release);
    duct_stream_chunk_tx_reset(&st->tx);
    duct_stream_chunk_reset(&st->rx, release);
    st->chunk_held_consumed = 0u;
    st->chunk_held = false;
}

static size_t s_hs_chunk_wire_max([[maybe_unused]] const duct_noise_hs_codec_t *c, size_t body_max,
                                  size_t *out_step)
{
    if (out_step)
        *out_step = s_stream_chunk_step_budget;
    size_t n = (body_max + s_stream_chunk_pay_max - 1u) / s_stream_chunk_pay_max;
    if (n == 0u)
        n = 1u;
    return body_max + n * duct_stream_chunk_hdr_size;
}

static duct_result_t s_hs_chunk_tx(void *v, duct_unseal_ctx_t *ctx, size_t budget,
                                   duct_view_cu8 msg, [[maybe_unused]] duct_view_cu8 key)
{
    auto st = (s_hs_chunk_st_t *)v;
    if (msg.size > 0u) {
        duct_do_if(st->tx.buf != nullptr, return rc_invalid_arg);
        uint8_t *dst = duct_stream_chunk_tx_begin(&st->tx, msg.size);
        duct_do_if(!dst, return rc_no_memory);
        memcpy(dst, msg.data, msg.size);
    }
    return duct_stream_chunk_tx_step(&st->tx, ctx, s_stream_chunk_pay_max,
                                     budget ? budget : s_stream_chunk_step_budget);
}

static duct_result_t s_hs_chunk_rx(void *v, duct_view_u8 pdu, size_t exact_or_cap, bool unframed_stream,
                                   [[maybe_unused]] duct_view_cu8 key, duct_unseal_ctx_t *ctx,
                                   duct_view_u8 *out_body, [[maybe_unused]] duct_ptr_t(uint8_t) *out_hold)
{
    auto st = (s_hs_chunk_st_t *)v;
    *out_body = (duct_view_u8){};
    if (st->chunk_held && st->rx.rx) {
        size_t sz = duct_stream_framer_have(st->rx.rx);
        const uint8_t *ptr = nullptr;
        duct_discard duct_stream_framer_take(st->rx.rx, (duct_view_cu8){}, sz, &ptr);
        if (ptr) {
            *out_body = (duct_view_u8){ .data = (void *)ptr, .size = sz };
            return rc_ok;
        }
    }

    duct_view_u8 chunk_frame = {};
    if (unframed_stream) {
        size_t sf_cap = s_len_prefix + 1u + s_stream_chunk_pay_max;
        duct_result_t sfrc = s_hs_sf_step(&st->sf, pdu, sf_cap, false, ctx, &chunk_frame);
        if (sfrc != rc_ok || chunk_frame.size == 0u)
            return sfrc;
        size_t hc = 0u;
        duct_discard duct_stream_framer_deferred(st->sf.rx, &hc);
        st->chunk_held_consumed = hc;
    } else {
        duct_do_if(pdu.size <= s_len_prefix, return rc_invalid_arg);
        chunk_frame = (duct_view_u8){ .data = (uint8_t *)pdu.data + s_len_prefix, .size = pdu.size - s_len_prefix };
    }

    duct_view_u8 assembled = {};
    duct_stream_chunk_rc_t crc = duct_stream_chunk_step(
        &st->rx, (duct_view_cu8){ .data = chunk_frame.data, .size = chunk_frame.size },
        exact_or_cap, &assembled);
    if (unframed_stream && crc != stream_chunk_ready)
        s_hs_sf_done(&st->sf, crc == stream_chunk_yield, &ctx->stream_consumed);

    switch (crc) {
    case stream_chunk_yield:
        return rc_ok;
    case stream_chunk_bad:
        duct_stream_chunk_reset(&st->rx, false);
        return rc_invalid_arg;
    case stream_chunk_ready:
        st->chunk_held = true;
        *out_body = assembled;
        return rc_ok;
    case stream_chunk_count:
        duct_unreachable();
    }
    duct_unreachable();
}

static void s_hs_chunk_done(void *v, bool commit, size_t *io_consumed)
{
    auto st = (s_hs_chunk_st_t *)v;
    if (st->chunk_held) {
        if (commit && st->chunk_held_consumed > 0u && io_consumed)
            *io_consumed = st->chunk_held_consumed;
        st->chunk_held = false;
        st->chunk_held_consumed = 0u;
        s_sf_rx_reset(&st->sf, false);
        duct_stream_chunk_reset(&st->rx, false);
    }
}

static size_t s_dgram_frag_budget(size_t min_hs)
{
    if (min_hs + 4u <= duct_dgram_frag_mtu_cap)
        return min_hs;
    size_t chunk_max  = duct_dgram_frag_mtu_cap - duct_dgram_frag_hdr_size;
    size_t stream_len = 4u + min_hs;
    size_t k          = (stream_len + chunk_max - 1u) / chunk_max;
    size_t parity     = duct_min(stream_len, chunk_max) + duct_dgram_frag_hdr_size;
    return stream_len + k * duct_dgram_frag_hdr_size + parity;
}

static void s_hs_dgram_reset(void *v, bool release)
{
    auto st = (s_hs_dgram_st_t *)v;
    duct_frag_tx_reset(&st->tx);
    duct_frag_rx_reset(&st->rx);
    if (release)
        st->last_done_fid = 0u;
}

static size_t s_hs_dgram_wire_max([[maybe_unused]] const duct_noise_hs_codec_t *c, size_t body_max,
                                  size_t *out_step)
{
    size_t dg_need = s_dgram_frag_budget(body_max);
    if (out_step)
        *out_step = dg_need > s_stream_chunk_step_budget ? s_stream_chunk_step_budget : dg_need;
    return dg_need;
}

static duct_result_t s_hs_dgram_tx(void *v, duct_unseal_ctx_t *ctx, size_t budget,
                                   duct_view_cu8 msg, duct_view_cu8 key)
{
    auto st = (s_hs_dgram_st_t *)v;
    size_t frag_ceil = duct_frag_ceil_of(ctx);
    size_t eff_budget = budget ? duct_max(budget, frag_ceil) : duct_max(s_stream_chunk_step_budget, frag_ceil);
    if (msg.size == 0u)
        return duct_frag_tx_step(&st->tx, ctx, key.data, frag_ceil, eff_budget);

    if (msg.size <= frag_ceil || ctx->tx_no_frag)
        return ctx->tx_append(ctx, (duct_view_u8){ .data = (void *)msg.data, .size = msg.size })
             ? rc_ok : rc_invalid_arg;

    uint8_t *buf = duct_frag_tx_begin(&st->tx, msg.size);
    duct_do_if(!buf, return rc_no_memory);
    memcpy(buf, msg.data, msg.size);
    return duct_frag_tx_step(&st->tx, ctx, key.data, frag_ceil, eff_budget);
}

static duct_result_t s_hs_dgram_rx(void *v, duct_view_u8 pdu, size_t exact_or_cap,
                                   [[maybe_unused]] bool unframed_stream,
                                   duct_view_cu8 key, [[maybe_unused]] duct_unseal_ctx_t *ctx,
                                   duct_view_u8 *out_body, duct_ptr_t(uint8_t) *out_hold)
{
    auto st = (s_hs_dgram_st_t *)v;
    *out_body = (duct_view_u8){};
    *out_hold = nullptr;
    duct_do_if(pdu.size == 0u, return rc_invalid_arg);
    if (!key.data || key.size < duct_dgram_frag_key_size) {
        *out_body = pdu;
        return rc_ok;
    }
    duct_frag_step_rc_t rc = duct_frag_rx_step(&st->rx, &st->last_done_fid, key.data,
                                               pdu, exact_or_cap, out_body, out_hold);
    switch (rc) {
    case frag_step_pass:
        *out_body = pdu;
        return rc_ok;
    case frag_step_yield:
        *out_body = (duct_view_u8){};
        return rc_ok;
    case frag_step_ready:
        return rc_ok;
    case frag_step_bad:
        duct_frag_rx_reset(&st->rx);
        return rc_invalid_arg;
    case frag_step_count:
        duct_unreachable();
    }
    duct_unreachable();
}

const duct_noise_hs_codec_t duct_noise_hs_codec_len2_be = {
    .name        = "hs_len2_be",
    .state_bytes = (uint32_t)sizeof(s_sf_rx_st_t),
    .flags       = fl_hs_codec_none,
    .hdr_size    = (uint8_t)s_len_prefix,
    .pdu_len     = s_tp_be16_pdu_len,
    .wire_max    = s_hs_len2_wire_max,
    .tx_step     = s_hs_len2_tx,
    .rx_step     = s_hs_len2_rx,
    .rx_done     = s_hs_sf_done,
    .reset       = s_sf_rx_reset,
};

const duct_noise_hs_codec_t duct_noise_hs_codec_raw = {
    .name        = "hs_raw",
    .state_bytes = (uint32_t)sizeof(s_sf_rx_st_t),
    .flags       = fl_hs_codec_fixed_rx_len,
    .hdr_size    = 0u,
    .wire_max    = s_hs_raw_wire_max,
    .tx_step     = s_hs_raw_tx,
    .rx_step     = s_hs_raw_rx,
    .rx_done     = s_hs_sf_done,
    .reset       = s_sf_rx_reset,
};

const duct_noise_hs_codec_t duct_noise_hs_codec_dgram_frag = {
    .name        = "hs_dgram_frag",
    .state_bytes = (uint32_t)sizeof(s_hs_dgram_st_t),
    .flags       = fl_hs_codec_dgram_ok | fl_hs_codec_needs_flush,
    .hdr_size    = 0u,
    .wire_max    = s_hs_dgram_wire_max,
    .tx_step     = s_hs_dgram_tx,
    .rx_step     = s_hs_dgram_rx,
    .reset       = s_hs_dgram_reset,
};

const duct_noise_hs_codec_t duct_noise_hs_codec_stream_chunk = {
    .name        = "hs_stream_chunk",
    .state_bytes = (uint32_t)sizeof(s_hs_chunk_st_t),
    .flags       = fl_hs_codec_needs_flush,
    .hdr_size    = (uint8_t)s_len_prefix,
    .pdu_len     = s_tp_be16_pdu_len,
    .wire_max    = s_hs_chunk_wire_max,
    .tx_step     = s_hs_chunk_tx,
    .rx_step     = s_hs_chunk_rx,
    .rx_done     = s_hs_chunk_done,
    .reset       = s_hs_chunk_reset,
};

#define DUCT_NOISE_HS_CODECS_X(X) \
    X(len2_be) X(raw) X(dgram_frag) X(stream_chunk)

#define s_hs_codec_getter(id_) \
    const duct_noise_hs_codec_t *duct_noise_hs_##id_(void) { return &duct_noise_hs_codec_##id_; }
DUCT_NOISE_HS_CODECS_X(s_hs_codec_getter)
#undef s_hs_codec_getter
