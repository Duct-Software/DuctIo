/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software */

#include "duct_stream_framer.h"
#include "duct_core.h"

#include <string.h>

typedef enum : uint8_t {
    fl_framer_none   = 0u,
    fl_framer_secret = 1u << 0,
} s_framer_flags_t;

struct duct_stream_framer {
    duct_ptr_t(uint8_t) buf;
    uint32_t            max_buf;
    uint32_t            cap;
    uint32_t            have;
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
    bool ensured = s_framer_ensure(f, target);
    duct_do_if(!ensured, return 0u);
    size_t need = target - f->have;
    size_t take = duct_min(in.size, need);
    if (take) {
        memcpy(duct_at(f->buf) + f->have, in.data, take);
        f->have += (uint32_t)take;
    }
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
}
