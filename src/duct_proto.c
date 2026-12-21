/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_proto.c
 *  @brief Protocol handle construction.
 *
 *  @c duct_proto_create copies the author-supplied @ref duct_proto_cfg_t by
 *  value into a heap handle; the cfg's borrowed pointers (name, wire,
 *  user_ctx, the callbacks) stay valid for the protocol's lifetime as
 *  documented on the public protocol surface. The runtime borrows the resulting
 *  proto until @c duct_engine_destroy; the caller releases it afterward via
 *  @c duct_proto_destroy. @c duct_proto_create_owning stores a wire its caller
 *  built as @c owned_wire, which @c duct_proto_destroy releases;
 *  @c duct_proto_create_tcp / @c _udp build a wire of their own and hand it to it.
 */

#include "duct_protocol.h"
#include "duct_proto.h"

#include "duct_core.h"
#include "duct_logger.h"
#include "duct_wire.h"

#include <assert.h>
#include <stdatomic.h>

static constexpr unsigned proto_state_shift = 56u;
static constexpr uint64_t proto_hold_mask   = (1ull << proto_state_shift) - 1ull;

typedef struct duct_proto_off_waiter {
    struct duct_proto_off_waiter *next;
    duct_proto_off_fn             done;
    void                         *ctx;
} duct_proto_off_waiter_t;

static duct_proto_off_waiter_t *s_off_waiter_new(duct_proto_off_fn done, void *ctx)
{
    auto w = duct_new(duct_proto_off_waiter_t);
    duct_do_if(!w, return nullptr);
    w->done = done;
    w->ctx = ctx;
    return w;
}

/* Pointer Treiber stack mirroring duct_msg_stack_t without upward Tier-2 include. */
static void s_off_waiter_push(duct_proto_off_waiter_t * _Atomic *top, duct_proto_off_waiter_t *w)
{
    auto old = duct_atomic_load(top, relaxed);
    do {
        w->next = old;
    } while (!duct_atomic_cas(weak, top, &old, w, release, acquire));
}

static duct_proto_off_waiter_t *s_off_waiter_reverse(duct_proto_off_waiter_t *head)
{
    duct_proto_off_waiter_t *prev = nullptr;
    while (head) {
        auto next = head->next;
        head->next = prev;
        prev = head;
        head = next;
    }
    return prev;
}

/* Protocol handle and its lifecycle node in one allocation: the handle is
 * handed out alone, its rt tail behind the pointer. */
typedef struct {
    duct_proto_t    p;
    duct_proto_rt_t rt;
} duct_proto_box_t;

duct_proto_state_t duct_proto_state_of(const duct_proto_t *p)
{
    duct_do_if(!p, return proto_off);
    return (duct_proto_state_t)(duct_atomic_load(&p->rt->life, acquire) >> proto_state_shift);
}

bool duct_proto_hold_root(const duct_proto_t *p)
{
    duct_do_if(!p, return false);
    auto m = p->rt;
    uint64_t cur = duct_atomic_load(&m->life, acquire);
    for (;;) {
        duct_do_if((cur >> proto_state_shift) != proto_on, return false);
        duct_do_if((cur & proto_hold_mask) == proto_hold_mask, return false);
        if (duct_atomic_cas(weak, &m->life, &cur, cur + 1ull, acq_rel, acquire))
            return true;
    }
}

bool duct_proto_hold_classify(const duct_proto_t *p)
{
    duct_do_if(!p, return false);
    auto m = p->rt;
    uint64_t cur = duct_atomic_load(&m->life, acquire);
    for (;;) {
        uint64_t holds = cur & proto_hold_mask;
        switch ((duct_proto_state_t)(cur >> proto_state_shift)) {
        case proto_on:
            break;
        case proto_draining:
            duct_do_if(holds == 0u, return false);
            break;
        case proto_closing:
        case proto_off:
        case proto_enabling:
            return false;
        case proto_count:
            duct_unreachable();
        }
        duct_do_if(holds == proto_hold_mask, return false);
        if (duct_atomic_cas(weak, &m->life, &cur, cur + 1ull, acq_rel, acquire))
            return true;
    }
}

void duct_proto_hold(const duct_proto_t *p)
{
    duct_do_if(!p, return);
    uint64_t prev = duct_atomic_fetch(add, &p->rt->life, 1ull, relaxed);
    assert((prev & proto_hold_mask) > 0u);
    duct_discard prev;
}

static void s_off_waiters_fire(duct_proto_rt_t *m)
{
    auto head = s_off_waiter_reverse(duct_atomic_exchange(&m->off_waiters, nullptr, acquire));
    for (auto w = head; w; ) {
        auto next = w->next;
        w->done(m->owner, w->ctx);
        duct_del(w);
        w = next;
    }
}

void duct_proto_release(const duct_proto_t *p)
{
    duct_do_if(!p, return);
    auto m = p->rt;
    uint64_t prev = duct_atomic_fetch(sub, &m->life, 1ull, acq_rel);
    uint64_t holds_before = prev & proto_hold_mask;
    assert(holds_before > 0u);
    if (holds_before > 1u)
        return;

    /* cur starts as what this release itself left: reading life back would
     * touch rt past the decrement that zeroed the holds, racing a destroy
     * that watched the zero land — and no later write of the releaser
     * exists for that destroy to synchronize with instead. A state change
     * the derivation could miss needs a transition cas, and every
     * transition path (drain, disable_begin) holds a hold of its own across
     * its cas, so at zero holds the state this saw is the state that is.
     * A concurrent re-hold still loses nothing — the walk's cas refreshes
     * cur on failure. */
    uint64_t cur = prev - 1u;
    for (;;) {
        if ((cur & proto_hold_mask) != 0u)
            return;
        switch ((duct_proto_state_t)(cur >> proto_state_shift)) {
        case proto_draining:
        case proto_closing:
            break;
        case proto_on:
        case proto_off:
        case proto_enabling:
            return;
        case proto_count:
            duct_unreachable();
        }
        uint64_t next = (uint64_t)proto_off << proto_state_shift;
        if (duct_atomic_cas(weak, &m->life, &cur, next, acq_rel, acquire)) {
            s_off_waiters_fire(m);
            return;
        }
    }
}

static bool s_proto_cfg_valid(const duct_proto_cfg_t *cfg)
{
    duct_do_if(!cfg, return false);
    duct_do_if(!cfg->on_frame && !cfg->on_work && !cfg->on_timer, return false);
    duct_fatal(cfg->tx_olb_cap > duct_conn_tx_olb_cap);
    if (cfg->on_frame) {
        duct_do_if(cfg->preparse && cfg->preparse_mode == resolve_none, return false);
        duct_do_if(cfg->preparse && cfg->preparse_mode >= resolve_mode_count, return false);
        if (cfg->handler_kind != handler_none) {
            bool mux = duct_has(cfg->flags, fl_proto_multiplexed);
            duct_do_if(cfg->handler_kind >= handler_count, return false);
            duct_do_if(!mux, return false);
            duct_do_if(cfg->handler_kind == handler_async && !cfg->handler_async, return false);
            duct_do_if(cfg->handler_kind == handler_coro && !cfg->handler_coro, return false);
        }
        duct_do_if(!cfg->wire && cfg->max_response == 0u, return false);
    } else {
        duct_do_if(cfg->preparse != nullptr || cfg->handler_kind != handler_none, return false);
    }
    return true;
}

/** @brief Bytes to reserve for the next callback transaction on one leg,
 *  scaled by @p reserve response slots.
 *
 *  One slot normally, two when the callback can also trigger a server push,
 *  @ref duct_admit_slots. Returns 0 when @p cfg has no explicit
 *  @c max_response, meaning admission falls back to a coarse TX-backpressure
 *  check.
 *
 *  Every slot also adds @c duct_dgram_record_hdr_size, the length-prefix
 *  header the worker stages ahead of the payload on a datagram leg; on a
 *  stream leg that header is never actually staged, so the extra bytes
 *  reserved for it there just go unused. Returns @c SIZE_MAX on size
 *  overflow, a config error.
 *
 *  Computed once at construction: @c duct_proto_create copies @p cfg, and
 *  neither @c wire nor @c max_response changes after that.
 */
static size_t s_compute_admit_need(const duct_proto_cfg_t *cfg, unsigned reserve)
{
    size_t eff_max = cfg->max_response;
    if (eff_max == 0u)
        return 0u;
    size_t per_slot = eff_max;
    if (cfg->wire && cfg->wire->tx_bound) {
        per_slot = cfg->wire->tx_bound(cfg->wire, eff_max);
    } else if (cfg->wire && cfg->wire->header_size != 0u
              && duct_ckd_add(&per_slot, eff_max, cfg->wire->header_size)) {
        return SIZE_MAX;
    }
    /* per_slot may already be SIZE_MAX (tx_bound's own overflow sentinel);
     * this add always runs, so it still catches that case below. */
    if (duct_ckd_add(&per_slot, per_slot, duct_dgram_record_hdr_size))
        return SIZE_MAX;
    size_t need = 0u;
    if (duct_ckd_mul(&need, per_slot, reserve))
        return SIZE_MAX;
    return need;
}

static void s_proto_admit_fill(duct_proto_t *p)
{
    if (p->cfg.on_frame) {
        p->admit_need[0] = s_compute_admit_need(&p->cfg, admit_reserve_response);
        p->admit_need[1] = s_compute_admit_need(&p->cfg, admit_reserve_with_push);
    } else {
        p->admit_need[0] = 0u;
        p->admit_need[1] = 0u;
    }
}

duct_proto_t *duct_proto_create(const duct_proto_cfg_t *cfg)
{
    if (!s_proto_cfg_valid(cfg))
        return nullptr;
    auto box = duct_new(duct_proto_box_t);
    duct_do_if(!box, return nullptr);
    auto p = &box->p;
    p->cfg = *cfg;
    p->owned_wire = nullptr;
    p->rt = &box->rt;
    box->rt.owner = p;
    atomic_init(&box->rt.life, (uint64_t)proto_on << proto_state_shift);
    atomic_init(&box->rt.off_waiters, nullptr);
    s_proto_admit_fill(p);
    return p;
}

duct_proto_t *duct_proto_create_owning(duct_proto_cfg_t *cfg, duct_wire_t *wire)
{
    duct_do_if(!wire, return nullptr);
    duct_do_if(!cfg,
        duct_wire_destroy(wire);
        return nullptr);
    cfg->wire = wire;
    auto p = duct_proto_create(cfg);
    if (p)
        p->owned_wire = wire;
    else
        duct_wire_destroy(wire);
    return p;
}

void duct_proto_destroy(duct_proto_t *proto)
{
    if (!proto)
        return;
    assert((duct_atomic_load(&proto->rt->life, acquire) & proto_hold_mask) == 0u);
    if (proto->owned_wire)
        duct_wire_destroy(proto->owned_wire);
    auto box = DUCT_CAST(duct_proto_box_t, p, proto);
    duct_del(box);
}

static bool s_off_waiter_prep(duct_proto_off_fn done, void *ctx, duct_proto_off_waiter_t **out)
{
    *out = done ? s_off_waiter_new(done, ctx) : nullptr;
    return !done || *out != nullptr;
}

static void s_off_waiter_arm(duct_proto_t *p, duct_proto_off_waiter_t *waiter)
{
    if (waiter)
        s_off_waiter_push(&p->rt->off_waiters, waiter);
}

duct_result_t duct_proto_drain(duct_engine_t *e, duct_proto_t *p,
                               duct_proto_off_fn done, void *ctx)
{
    duct_do_if(!e || !p, return rc_invalid_arg);
    duct_proto_off_waiter_t *waiter = nullptr;
    bool prepped = s_off_waiter_prep(done, ctx, &waiter);
    duct_do_if(!prepped, return rc_no_memory);

    if (!duct_proto_hold_root(p)) {
        duct_del(waiter);
        switch (duct_proto_state_of(p)) {
        case proto_off:
            if (done)
                done(p, ctx);
            return rc_ok;
        case proto_on:
        case proto_draining:
        case proto_closing:
        case proto_enabling:
            return rc_invalid_order;
        case proto_count:
        default:
            duct_unreachable();
        }
    }
    uint64_t cur = duct_atomic_load(&p->rt->life, acquire);
    for (;;) {
        switch ((duct_proto_state_t)(cur >> proto_state_shift)) {
        case proto_on:
            break;
        case proto_draining:
        case proto_closing:
        case proto_off:
        case proto_enabling:
            duct_del(waiter);
            duct_proto_release(p);
            return rc_invalid_order;
        case proto_count:
            duct_unreachable();
        }
        uint64_t next = ((uint64_t)proto_draining << proto_state_shift) | (cur & proto_hold_mask);
        if (duct_atomic_cas(weak, &p->rt->life, &cur, next, acq_rel, acquire))
            break;
    }
    s_off_waiter_arm(p, waiter);
    duct_proto_release(p);
    return rc_ok;
}

duct_result_t duct_proto_disable_begin(duct_proto_t *p, duct_proto_off_fn done, void *ctx,
                                       bool *out_entered)
{
    *out_entered = false;
    duct_do_if(!p, return rc_invalid_arg);
    duct_proto_off_waiter_t *waiter = nullptr;
    bool prepped = s_off_waiter_prep(done, ctx, &waiter);
    duct_do_if(!prepped, return rc_no_memory);

    uint64_t cur = duct_atomic_load(&p->rt->life, acquire);
    for (;;) {
        uint64_t holds = cur & proto_hold_mask;
        switch ((duct_proto_state_t)(cur >> proto_state_shift)) {
        case proto_off:
            duct_del(waiter);
            if (done)
                done(p, ctx);
            return rc_ok;
        case proto_on:
            break;
        case proto_draining:
        case proto_closing:
            duct_do_if(holds == 0u, duct_del(waiter); return rc_invalid_order);
            break;
        case proto_enabling:
            duct_del(waiter);
            return rc_invalid_order;
        case proto_count:
            duct_unreachable();
        }
        duct_do_if(holds == proto_hold_mask, duct_del(waiter); return rc_no_memory);
        if (duct_atomic_cas(weak, &p->rt->life, &cur, cur + 1ull, acq_rel, acquire))
            break;
    }
    s_off_waiter_arm(p, waiter);

    cur = duct_atomic_load(&p->rt->life, acquire);
    for (;;) {
        switch ((duct_proto_state_t)(cur >> proto_state_shift)) {
        case proto_off:
            duct_proto_release(p);
            return rc_ok;
        case proto_closing:
            *out_entered = true;
            return rc_ok;
        case proto_on:
        case proto_draining:
        case proto_enabling:
            break;
        case proto_count:
            duct_unreachable();
        }
        uint64_t next = ((uint64_t)proto_closing << proto_state_shift) | (cur & proto_hold_mask);
        if (duct_atomic_cas(weak, &p->rt->life, &cur, next, acq_rel, acquire))
            break;
    }
    *out_entered = true;
    return rc_ok;
}

duct_result_t duct_proto_enable(duct_engine_t *e, duct_proto_t *p,
                                const duct_proto_cfg_t *cfg)
{
    duct_do_if(!e || !p, return rc_invalid_arg);
    if (cfg && !s_proto_cfg_valid(cfg))
        return rc_invalid_arg;

    uint64_t expected = (uint64_t)proto_off << proto_state_shift;
    uint64_t enabling = (uint64_t)proto_enabling << proto_state_shift;
    if (!duct_atomic_cas(strong, &p->rt->life, &expected, enabling, acq_rel, acquire))
        return rc_invalid_order;
    if (cfg) {
        p->cfg = *cfg;
        s_proto_admit_fill(p);
    }
    duct_atomic_store(&p->rt->life, (uint64_t)proto_on << proto_state_shift, release);
    return rc_ok;
}

duct_proto_t *duct_proto_create_tcp(const char *name, duct_frame_fn on_frame)
{
    duct_do_if(!on_frame, return nullptr);
    auto wire = duct_wire_create_length_prefix(0u);
    duct_do_if(!wire, return nullptr);
    return duct_proto_create_owning(&(duct_proto_cfg_t){
        .name = name,
        .on_frame = on_frame,
    }, wire);
}

duct_proto_t *duct_proto_create_udp(const char *name, duct_frame_fn on_dgram)
{
    duct_do_if(!on_dgram, return nullptr);
    auto wire = duct_wire_create_dgram_batch(0u, false);
    duct_do_if(!wire, return nullptr);
    return duct_proto_create_owning(&(duct_proto_cfg_t){
        .name = name,
        .on_frame = on_dgram,
        .max_response = 65535u,
    }, wire);
}
