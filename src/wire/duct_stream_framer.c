/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_stream_framer.h"
#include "duct_core.h"

#include <string.h>

typedef enum : uint8_t {
    fl_framer_none     = 0u,
    fl_framer_secret   = 1u << 0,
    fl_framer_deferred = 1u << 1,
} s_framer_flags_t;

struct duct_stream_framer {
    duct_ptr_t(uint8_t) buf;
    uint32_t            max_buf;
    uint32_t            cap;
    uint32_t            have;
    uint32_t            hold_consumed;
    s_framer_flags_t    flags;
};

static size_t s_framer_grow_cap(uint32_t cur, size_t target, uint32_t max_buf)
{
    size_t cap = cur ? cur : 256u;
    while (cap < target && cap < max_buf)
        cap = cap > max_buf / 2u ? max_buf : cap * 2u;
    return duct_min(cap, (size_t)max_buf);
}

static bool s_framer_ensure(duct_stream_framer_t *f, size_t target)
{
    if (f->cap >= target)
        return true;
    size_t next = s_framer_grow_cap(f->cap, target, f->max_buf);
    bool secret = duct_has(f->flags, fl_framer_secret);
    auto fresh = secret ? duct_new_secret(uint8_t, next) : duct_new(uint8_t, next);
    duct_do_if(!fresh, return false);
    if (f->have)
        memcpy(duct_at(fresh), duct_at(f->buf), f->have);
    duct_del(f->buf);
    f->buf = fresh;
    f->cap = (uint32_t)next;
    return true;
}

duct_stream_framer_t *duct_stream_framer_create(size_t max_buf, bool secret)
{
    duct_do_if(max_buf == 0u || max_buf > UINT32_MAX, return nullptr);
    auto f = duct_new(duct_stream_framer_t);
    duct_do_if(!f, return nullptr);
    f->max_buf = (uint32_t)max_buf;
    if (secret)
        f->flags = duct_or(f->flags, fl_framer_secret);
    return f;
}

void duct_stream_framer_destroy(duct_stream_framer_t *f)
{
    duct_do_if(!f, return);
    duct_del(f->buf);
    duct_del(f);
}

size_t duct_stream_framer_have(const duct_stream_framer_t *f)
{
    return f ? f->have : 0u;
}

size_t duct_stream_framer_max(const duct_stream_framer_t *f)
{
    return f ? f->max_buf : 0u;
}

static bool s_framer_append(duct_stream_framer_t *f, const uint8_t *data, size_t len)
{
    bool ensured = s_framer_ensure(f, (size_t)f->have + len);
    duct_do_if(!ensured, return false);
    if (len) {
        memcpy(duct_at(f->buf) + f->have, data, len);
        f->have += (uint32_t)len;
    }
    return true;
}

size_t duct_stream_framer_take(duct_stream_framer_t *f, duct_view_cu8 in, size_t target,
                               const uint8_t **out_ptr)
{
    duct_do_if(!out_ptr, return 0u);
    *out_ptr = nullptr;
    duct_do_if(!f || target == 0u || target > f->max_buf, return 0u);
    if (f->have == 0u && in.size >= target) {
        *out_ptr = (const uint8_t *)in.data;
        return target;
    }
    if (f->have >= target) {
        *out_ptr = duct_at(f->buf);
        return 0u;
    }
    size_t take = duct_min(in.size, target - f->have);
    bool appended = s_framer_append(f, in.data, take);
    duct_do_if(!appended, return 0u);
    if (f->have >= target)
        *out_ptr = duct_at(f->buf);
    return take;
}

void duct_stream_framer_clear(duct_stream_framer_t *f)
{
    duct_do_if(!f, return);
    if (duct_has(f->flags, fl_framer_secret) && f->have && f->buf)
        duct_secure_zero(duct_at(f->buf), f->have);
    f->have = 0u;
    f->hold_consumed = 0u;
    f->flags = duct_and(f->flags, duct_not(fl_framer_deferred));
}

bool duct_stream_framer_defer(duct_stream_framer_t *f, duct_view_cu8 body, size_t consumed)
{
    bool ok = f && body.data != nullptr && body.size > 0u && body.size <= f->max_buf;
    duct_do_if(!ok, return false);
    if (f->have == 0u) {
        bool copied = s_framer_append(f, body.data, body.size);
        duct_do_if(!copied, return false);
    } else if (f->have != body.size) {
        return false;
    }
    f->hold_consumed = (uint32_t)duct_min(consumed, (size_t)UINT32_MAX);
    f->flags = duct_or(f->flags, fl_framer_deferred);
    return true;
}

duct_view_cu8 duct_stream_framer_deferred(const duct_stream_framer_t *f, size_t *out_consumed)
{
    if (!f || !duct_has(f->flags, fl_framer_deferred))
        return (duct_view_cu8){};
    if (out_consumed)
        *out_consumed = f->hold_consumed;
    return (duct_view_cu8){ .data = duct_at(f->buf), .size = f->have };
}

typedef enum : uint8_t {
    fl_stream_chunk_none  = 0u,
    fl_stream_chunk_first = 1u << 0,
    fl_stream_chunk_last  = 1u << 1,
} s_chunk_flags_t;

void duct_stream_chunk_reset(duct_stream_chunk_rx_t *r, bool release)
{
    if (!r)
        return;
    r->state = stream_chunk_idle;
    if (release) {
        duct_stream_framer_destroy(r->rx);
        r->rx = nullptr;
    } else if (r->rx) {
        duct_stream_framer_clear(r->rx);
    }
}

static bool s_chunk_emit_one(duct_unseal_ctx_t *ctx, uint8_t fl, const uint8_t *src, size_t take,
                             uint8_t *buf)
{
    size_t body_len = 1u + take;
    duct_store_be16(buf, (uint16_t)body_len);
    buf[2] = fl;
    memcpy(buf + duct_stream_chunk_hdr_size, src, take);
    return ctx->tx_append(ctx, (duct_view_u8){ .data = buf, .size = 2u + body_len });
}

bool duct_stream_chunk_emit(duct_unseal_ctx_t *ctx, size_t chunk_max, duct_view_cu8 msg)
{
    bool args_ok = ctx && ctx->tx_append && chunk_max >= 1u
                && chunk_max <= UINT16_MAX - 1u && msg.size > 0u && msg.data != nullptr;
    duct_do_if(!args_ok, return false);

    duct_secret_array(uint8_t, stk, 2048); /* fast stack chunk buffer covering typical <=2KB chunks; large chunks heap-allocate */
    size_t wire_cap = duct_stream_chunk_hdr_size + chunk_max;
    duct_auto_del duct_ptr_t(uint8_t) heap = nullptr;
    uint8_t *buf = duct_secret_scratch(wire_cap, sizeof stk, stk, &heap);
    duct_do_if(!buf, return false);

    size_t off = 0u;
    while (off < msg.size) {
        size_t take = duct_min(chunk_max, msg.size - off);
        uint8_t fl = (uint8_t)((off == 0u ? fl_stream_chunk_first : 0u)
                             | (off + take == msg.size ? fl_stream_chunk_last : 0u));
        bool sent = s_chunk_emit_one(ctx, fl, msg.data + off, take, buf);
        duct_do_if(!sent, duct_secure_zero(buf, 3u + take); return false);
        off += take;
    }
    duct_secure_zero(buf, wire_cap);
    return true;
}

void duct_stream_chunk_tx_reset(duct_stream_chunk_tx_t *t)
{
    if (!t)
        return;
    duct_del(t->buf);
    *t = (duct_stream_chunk_tx_t){};
}

uint8_t *duct_stream_chunk_tx_begin(duct_stream_chunk_tx_t *t, size_t len)
{
    duct_do_if(!t || len == 0u || len > UINT32_MAX, return nullptr);
    duct_stream_chunk_tx_reset(t);
    t->buf = duct_new_secret(uint8_t, len);
    duct_do_if(!t->buf, return nullptr);
    t->len = (uint32_t)len;
    t->off = 0u;
    return duct_at(t->buf);
}

duct_result_t duct_stream_chunk_tx_step(duct_stream_chunk_tx_t *t, duct_unseal_ctx_t *ctx,
                                        size_t chunk_max, size_t step_budget)
{
    duct_do_if(!t || !ctx || !ctx->tx_append || chunk_max < 1u || chunk_max > UINT16_MAX - 1u
               || step_budget < duct_stream_chunk_hdr_size + 1u,
               return rc_invalid_arg);
    if (!t->buf || t->off >= t->len) {
        duct_stream_chunk_tx_reset(t);
        return rc_ok;
    }

    duct_secret_array(uint8_t, stk, 2048); /* stack chunk staging buffer for <=2KB chunks */
    size_t cap_chunk = duct_min(chunk_max, step_budget - duct_stream_chunk_hdr_size);
    size_t wire_cap = duct_stream_chunk_hdr_size + cap_chunk;
    duct_auto_del duct_ptr_t(uint8_t) heap = nullptr;
    uint8_t *buf = duct_secret_scratch(wire_cap, sizeof stk, stk, &heap);
    duct_do_if(!buf, return rc_no_memory);

    const uint8_t *src = duct_at(t->buf);
    size_t spent = 0u;
    while (t->off < t->len) {
        size_t avail = step_budget - spent;
        if (avail <= duct_stream_chunk_hdr_size)
            break;
        size_t take = duct_min(duct_min(cap_chunk, avail - duct_stream_chunk_hdr_size),
                               (size_t)(t->len - t->off));
        uint8_t fl = (uint8_t)((t->off == 0u ? fl_stream_chunk_first : 0u)
                             | (t->off + take == t->len ? fl_stream_chunk_last : 0u));
        bool sent = s_chunk_emit_one(ctx, fl, src + t->off, take, buf);
        if (!sent)
            break;
        t->off += (uint32_t)take;
        spent += duct_stream_chunk_hdr_size + take;
    }
    duct_secure_zero(buf, wire_cap);

    if (t->off >= t->len) {
        duct_stream_chunk_tx_reset(t);
        return rc_ok;
    }
    ctx->tx_more = true;
    return rc_again;
}

duct_stream_chunk_rc_t duct_stream_chunk_step(duct_stream_chunk_rx_t *r, duct_view_cu8 body,
                                              size_t budget, duct_view_u8 *out_msg)
{
    duct_do_if(!r || !out_msg || budget == 0u || budget > UINT32_MAX, return stream_chunk_bad);
    *out_msg = (duct_view_u8){};
    duct_do_if(!body.data || body.size < 2u, return stream_chunk_bad);

    uint8_t fl = body.data[0];
    bool bad_bits = (fl & (uint8_t)~(fl_stream_chunk_first | fl_stream_chunk_last)) != 0u;
    bool is_first = (fl & fl_stream_chunk_first) != 0u;
    bool is_last  = (fl & fl_stream_chunk_last) != 0u;
    if (bad_bits) {
        duct_stream_chunk_reset(r, false);
        return stream_chunk_bad;
    }

    switch (r->state) {
    case stream_chunk_idle:
        duct_do_if(!is_first, return stream_chunk_bad);
        if (!r->rx || duct_stream_framer_max(r->rx) < budget) {
            duct_stream_framer_destroy(r->rx);
            r->rx = duct_stream_framer_create(budget, true);
        }
        duct_do_if(!r->rx, return stream_chunk_bad);
        duct_stream_framer_clear(r->rx);
        r->state = stream_chunk_collecting;
        break;
    case stream_chunk_collecting:
        if (is_first || !r->rx) {
            duct_stream_chunk_reset(r, false);
            return stream_chunk_bad;
        }
        break;
    case stream_chunk_state_count:
        return stream_chunk_bad;
    }

    size_t piece_len = body.size - 1u;
    size_t have = duct_stream_framer_have(r->rx);
    if (piece_len > budget - have || !s_framer_append(r->rx, body.data + 1u, piece_len)) {
        duct_stream_chunk_reset(r, false);
        return stream_chunk_bad;
    }

    if (!is_last)
        return stream_chunk_yield;
    r->state = stream_chunk_idle;
    *out_msg = (duct_view_u8){ .data = duct_at(r->rx->buf), .size = r->rx->have };
    return stream_chunk_ready;
}
