/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_seal_mux.h"
#include "duct_core.h"
#include "duct_crypto.h"
#include "duct_crypto_suite.h"
#include "duct_dgram_frag.h"
#include "duct_hash.h"
#include "duct_stream_framer.h"
#include "duct_treiber.h"

#include <assert.h>
#include <stdatomic.h>
#include <stddef.h>
#include <string.h>

static constexpr size_t   s_len_prefix            = 2u;
static constexpr size_t   s_pdu_overhead          = 24u;
static constexpr size_t   s_pdu_overhead_compact  = 20u;
static constexpr size_t   s_pdu_overhead_self_frame = s_len_prefix + 2u * duct_crypto_max_tag_size;
static constexpr size_t   s_engine_hs_budget         = 512u;
static constexpr size_t   s_mux_dgram_step_cap       = 16384u;
static constexpr size_t   s_mux_flush_offer_fallback = (size_t)256u * 1024u;
static constexpr size_t   s_stk_buf_cap              = 1024u;
static constexpr uint16_t s_mux_empty_slot   = UINT16_MAX;
static constexpr unsigned s_tbl_state_shift  = 56u;
static constexpr uint64_t s_tbl_hold_mask    = (1ull << s_tbl_state_shift) - 1ull;
static constexpr uint32_t s_hub_banks        = 8u;
static constexpr uint64_t s_bank_live        = 1ull << 63;
static constexpr uint64_t s_bank_held        = 1ull << 62;
static constexpr uint64_t s_bank_cnt_mask    = s_bank_held - 1ull;

typedef enum : uint8_t {
    slot_active  = 0u,
    slot_retired = 1u,
    slot_state_count,
} s_slot_state_t;

typedef enum : uint8_t {
    fl_slot_none        = 0u,
    fl_slot_native_be16 = 1u << 0,
} s_slot_flags_t;

typedef enum : uint8_t {
    tbl_live    = 0u,
    tbl_retired = 1u,
    tbl_state_count,
} s_tbl_state_t;

typedef enum : uint8_t {
    mux_offer = 0u,
    mux_bound,
    mux_state_count,
} mux_state_t;

static_assert(sizeof(mux_state_t) == sizeof(uint8_t),
    "mux_state_t must be 8 bits wide");

typedef enum : uint8_t {
    fl_tbl_none         = 0u,
    fl_tbl_dgram_flush  = 1u << 0,
    fl_tbl_stream_flush = 1u << 1,
} tbl_flags_t;

typedef enum : uint8_t {
    fl_me_none        = 0u,
    fl_me_dgram       = 1u << 0,
    fl_me_self_frame  = 1u << 1,
    fl_me_initiator   = 1u << 2,
    fl_me_native_be16 = 1u << 3,
    fl_me_pending_hdr = 1u << 4,
} mux_flags_t;

typedef struct {
    duct_seal_mux_entry_t entry;
    uint8_t _Atomic       state;
    s_slot_flags_t        flags;
} s_mux_slot_t;

struct duct_seal_mux_table {
    /* CL-0: contended reference count & retire state written on every table borrow/release. */
    duct_cacheline_struct(
        uint64_t _Atomic life;
    );
    /* CL-1: immutable slot lookup metadata read concurrently across workers. */
    duct_cacheline_struct(
        size_t                   count;
        size_t                   cap;
        duct_ptr_t(s_mux_slot_t) entries;
        uint32_t                 max_hs_stream;
        uint32_t                 max_hs_self;
        uint32_t                 max_hs_dgram;
        uint32_t                 max_offer_dgram;
        uint16_t                 max_tp_ovh_stream;
        uint16_t                 max_tp_ovh_self;
        uint16_t                 max_tp_ovh_dgram;
        tbl_flags_t              tbl_flags;
    );
    uint16_t slots[];
};

static_assert(offsetof(struct duct_seal_mux_table, count) == duct_cacheline_size,
    "duct_seal_mux_table read-mostly fields must start on CL-1");

typedef struct {
    duct_cacheline_struct(
        duct_seal_mux_table_t *_Atomic tbl;
        uint64_t _Atomic               guard;
        uint32_t _Atomic               next;
    );
} s_mux_bank_t;

static_assert(sizeof(s_mux_bank_t) == duct_cacheline_size,
    "s_mux_bank_t must occupy one isolated cache line");

DUCT_TREIBER_DECLARE(s_mux_bank_free, s_mux_bank_t, next)

struct duct_seal_mux_hub {
    duct_cacheline_struct(
        uint32_t _Atomic active;
        uint64_t _Atomic free_head;
    );
    s_mux_bank_t banks[s_hub_banks]; /* bound matches bounded max in-flight swaps over the ~5ns reader bracket */
};

static_assert(offsetof(struct duct_seal_mux_hub, banks) == duct_cacheline_size,
    "duct_seal_mux_hub banks must start past CL-0");

typedef struct {
    duct_cacheline_struct(
        struct duct_seal_engine    base;
        duct_seal_engine_t        *inner;
        const duct_seal_mux_cfg_t *mcfg;
        duct_seal_mux_table_t     *tbl;
        union {
            struct {
                duct_stream_framer_t *rx;
                uint16_t              body_len;
                duct_sf_rx_state_t    state;
            } sf;
            duct_frag_rx_t frag;
            duct_frag_tx_t frag_tx;
        } offer;
        uint32_t                   last_done_fid;
        uint16_t                   bound_id;
        mux_state_t                state;
        mux_flags_t                flags;
    );
} mux_engine_t;

static_assert(sizeof(mux_engine_t) == duct_cacheline_size,
    "mux_engine_t must stay aligned within a single cache line");

static inline bool s_mux_dgram(const mux_engine_t *e)  { return duct_has(e->flags, fl_me_dgram); }
static inline bool s_mux_self(const mux_engine_t *e)   { return duct_has(e->flags, fl_me_self_frame); }
static inline bool s_mux_init(const mux_engine_t *e)   { return duct_has(e->flags, fl_me_initiator); }
static inline bool s_mux_native(const mux_engine_t *e) { return duct_has(e->flags, fl_me_native_be16); }
static inline bool s_mux_stream_ext_len(const mux_engine_t *e)
{
    return !duct_has(e->flags, duct_or(fl_me_dgram, fl_me_self_frame, fl_me_native_be16));
}

typedef struct {
    duct_unseal_ctx_t  base;
    mux_engine_t      *e;
    duct_unseal_ctx_t *orig;
    bool               emit_offer;
} mux_ctx_wrap_t;

static size_t s_pdu_len(duct_view_u8 hdr)
{
    auto h = (const uint8_t *)hdr.data;
    size_t body = duct_load_be16(h);
    return body == 0u ? 0u : s_len_prefix + body;
}

static size_t s_mux_hdr_size(const duct_seal_mux_cfg_t *mcfg)
{
    return mcfg && duct_has(mcfg->flags, fl_seal_mux_mask_id)
         ? duct_seal_mux_masked_hdr_size
         : duct_seal_mux_plain_hdr_size;
}

static uint32_t s_mux_key_hash(uint16_t id, duct_seal_framing_t framing)
{
    uint32_t key = ((uint32_t)id << 2u) | (uint32_t)framing;
    return key * UINT32_C(2654435761);
}

static uint64_t s_mux_mac(const duct_seal_mux_cfg_t *mcfg, const uint8_t *hdr,
                          const uint8_t *body, size_t head)
{
    uint8_t mac_in[18]; /* <=16B handshake prefix + 2B masked id */
    memcpy(mac_in, body, head);
    memcpy(mac_in + head, hdr, 2u);
    return duct_siphash24(mcfg->mux_key, mac_in, head + 2u);
}

static void s_mux_build_hdr(const duct_seal_mux_cfg_t *mcfg, uint16_t id, const uint8_t *body,
                            size_t body_len, uint8_t *out_hdr)
{
    if (!duct_has(mcfg->flags, fl_seal_mux_mask_id)) {
        duct_store_be16(out_hdr, id);
        return;
    }
    size_t head = duct_min(body_len, (size_t)16u);
    uint64_t mask = duct_siphash24(mcfg->mux_key, body, head);
    duct_store_be16(out_hdr, id ^ (uint16_t)mask);
    duct_sip_put_le64(8u, out_hdr + 2u, s_mux_mac(mcfg, out_hdr, body, head));
}

static bool s_mux_verify_hdr(const duct_seal_mux_cfg_t *mcfg, const uint8_t *hdr,
                             const uint8_t *body, size_t body_len, uint16_t *out_id)
{
    if (!duct_has(mcfg->flags, fl_seal_mux_mask_id)) {
        *out_id = (uint16_t)duct_load_be16(hdr);
        return true;
    }
    size_t head = duct_min(body_len, (size_t)16u);
    uint8_t want_tag[8]; /* SipHash-2-4 tag */
    duct_sip_put_le64(sizeof want_tag, want_tag, s_mux_mac(mcfg, hdr, body, head));
    bool tag_ok = duct_ct_equal(want_tag, hdr + 2u, sizeof want_tag);
    duct_do_if(!tag_ok, return false);
    uint16_t masked_id = (uint16_t)duct_load_be16(hdr);
    uint64_t mask = duct_siphash24(mcfg->mux_key, body, head);
    *out_id = masked_id ^ (uint16_t)mask;
    return true;
}

static bool s_vt_base_ok(const duct_seal_engine_vtbl_t *v)
{
    return v && v->create && v->destroy && v->unseal && v->seal_size && v->seal
        && v->pdu_ct_max > 0u && v->pdu_ct_max <= duct_seal_pdu_ct_max
        && v->engine_hs_budget > 0u;
}

static bool s_vt_is_be16(const duct_seal_engine_vtbl_t *v)
{
    if (!v || v->pdu_hdr_size != s_len_prefix || !v->pdu_len)
        return false;
    uint8_t sample[s_len_prefix] = { 0u, 5u };
    uint8_t zero[s_len_prefix] = { 0u, 0u };
    return v->pdu_len((duct_view_u8){ .data = sample, .size = sizeof sample }) == 7u
        && v->pdu_len((duct_view_u8){ .data = zero, .size = sizeof zero }) == 0u;
}

typedef struct {
    uint32_t hs_stream;
    uint32_t hs_self;
    uint32_t hs_dgram;
    uint32_t offer_dgram;
    uint16_t ovh_stream;
    uint16_t ovh_self;
    uint16_t ovh_dgram;
    bool     dgram_flush;
    bool     stream_flush;
} s_slot_metrics_t;

static bool s_slot_inspect(const duct_seal_mux_entry_t *ent, s_mux_slot_t *rec, s_slot_metrics_t *m)
{
    duct_do_if(!ent || !ent->vtbl, return false);
    auto v = ent->vtbl;
    bool framing_ok = ent->framing == seal_framing_stream || ent->framing == seal_framing_datagram;
    bool v_ok = framing_ok && s_vt_base_ok(v);
    duct_do_if(!v_ok, return false);

    *rec = (s_mux_slot_t){ .entry = *ent };
    *m   = (s_slot_metrics_t){};

    if (ent->framing == seal_framing_datagram) {
        bool dgram_ok = duct_has(v->flags, fl_seal_dgram_ok);
        duct_do_if(!dgram_ok, return false);
        bool flush = v->tx_flush != nullptr;
        size_t step_b = flush ? duct_min(v->engine_hs_budget, s_mux_dgram_step_cap)
                              : v->engine_hs_budget;
        size_t off_b  = ent->hs_max ? (size_t)ent->hs_max
                                    : (flush ? duct_max(v->engine_hs_budget, s_mux_flush_offer_fallback)
                                             : v->engine_hs_budget);
        m->ovh_dgram   = (uint16_t)duct_min(duct_max(v->pdu_overhead, (size_t)1u), (size_t)UINT16_MAX);
        m->hs_dgram    = (uint32_t)duct_min(step_b, (size_t)UINT32_MAX);
        m->offer_dgram = (uint32_t)duct_min(duct_max(off_b, v->engine_hs_budget), (size_t)UINT32_MAX);
        m->dgram_flush = flush;
        return true;
    }

    if (duct_has(v->flags, fl_seal_stream_self_frame)) {
        m->ovh_self     = (uint16_t)duct_min(duct_max(v->pdu_overhead, (size_t)1u), (size_t)UINT16_MAX);
        m->hs_self      = (uint32_t)duct_min(v->engine_hs_budget, (size_t)UINT32_MAX);
        m->stream_flush = v->tx_flush != nullptr;
        return true;
    }

    duct_do_if(v->pdu_hdr_size == 0u || !v->pdu_len, return false);
    bool native = s_vt_is_be16(v);
    if (native)
        rec->flags = duct_or(rec->flags, fl_slot_native_be16);
    size_t extra = native ? 0u : s_len_prefix;
    size_t ovh = v->pdu_overhead + extra;
    m->ovh_stream   = (uint16_t)duct_min(duct_max(ovh, (size_t)1u), (size_t)UINT16_MAX);
    m->hs_stream    = (uint32_t)duct_min(v->engine_hs_budget + extra, (size_t)UINT32_MAX);
    m->stream_flush = v->tx_flush != nullptr;
    return true;
}

static bool s_slot_pick(const s_mux_slot_t *slot, mux_flags_t mode,
                        const duct_seal_engine_vtbl_t **out_vt, void **out_cfg,
                        s_slot_flags_t *out_flags)
{
    if (!slot || duct_atomic_load(&slot->state, acquire) != slot_active)
        return false;
    auto v = slot->entry.vtbl;
    if (!v)
        return false;
    s_slot_flags_t sflags = fl_slot_none;
    if (duct_has(mode, fl_me_dgram)) {
        if (slot->entry.framing != seal_framing_datagram || !duct_has(v->flags, fl_seal_dgram_ok))
            return false;
    } else {
        if (slot->entry.framing != seal_framing_stream)
            return false;
        bool want_sf = duct_has(mode, fl_me_self_frame);
        bool has_sf = duct_has(v->flags, fl_seal_stream_self_frame);
        if (want_sf != has_sf)
            return false;
        if (!want_sf)
            sflags = slot->flags;
    }
    *out_vt    = v;
    *out_cfg   = slot->entry.cfg;
    *out_flags = sflags;
    return true;
}

static bool s_tbl_hold_live(duct_seal_mux_table_t *tbl)
{
    duct_do_if(!tbl, return false);
    uint64_t cur = duct_atomic_load(&tbl->life, acquire);
    for (;;) {
        duct_do_if((cur >> s_tbl_state_shift) != tbl_live, return false);
        duct_do_if((cur & s_tbl_hold_mask) == s_tbl_hold_mask, return false);
        if (duct_atomic_cas(weak, &tbl->life, &cur, cur + 1ull, acq_rel, acquire))
            return true;
    }
}

/* Valid only while the caller guarantees >= 1 existing hold on tbl (hub bank pin). */
static void s_tbl_hold_child(duct_seal_mux_table_t *tbl)
{
    uint64_t prev = duct_atomic_fetch(add, &tbl->life, 1ull, relaxed);
    assert((prev & s_tbl_hold_mask) > 0u);
    duct_discard prev;
}

static void s_tbl_release(duct_seal_mux_table_t *tbl)
{
    if (!tbl)
        return;
    uint64_t prev = duct_atomic_fetch(sub, &tbl->life, 1ull, acq_rel);
    assert((prev & s_tbl_hold_mask) > 0u);
    if ((prev & s_tbl_hold_mask) == 1ull) {
        duct_del(tbl->entries);
        duct_del(tbl);
    }
}

/* Lock-free bank reap: single winner of guard == s_bank_held resets tbl, pushes bank back to
 * Treiber free stack, and releases the table ref. Bank slots are recycled by versioned free_head
 * across swaps, making transient reader observation benign (reader validates live bit + CAS). */
static void s_hub_bank_reap(duct_seal_mux_hub_t *hub, uint32_t idx)
{
    auto b = &hub->banks[idx];
    uint64_t cur = duct_atomic_load(&b->guard, acquire);
    if (cur != s_bank_held)
        return;
    uint64_t expected = s_bank_held;
    if (!duct_atomic_cas(strong, &b->guard, &expected, 0ull, acq_rel, relaxed))
        return;
    auto old = duct_atomic_load(&b->tbl, relaxed);
    duct_atomic_store(&b->tbl, nullptr, relaxed);
    s_mux_bank_free_push(&hub->free_head, hub->banks, idx);
    s_tbl_release(old);
}

static duct_seal_mux_table_t *s_hub_acquire(duct_seal_mux_hub_t *hub)
{
    for (;;) {
        uint32_t idx = duct_atomic_load(&hub->active, acquire);
        duct_do_if(idx == treiber_empty, return nullptr);
        auto b = &hub->banks[idx];
        uint64_t cur = duct_atomic_load(&b->guard, acquire);
        if (!(cur & s_bank_live))
            continue;
        duct_do_if((cur & s_bank_cnt_mask) == s_bank_cnt_mask, return nullptr);
        if (!duct_atomic_cas(weak, &b->guard, &cur, cur + 1ull, acq_rel, acquire))
            continue;

        auto tbl = duct_atomic_load(&b->tbl, relaxed);
        if (tbl)
            s_tbl_hold_child(tbl);

        uint64_t prev = duct_atomic_fetch(sub, &b->guard, 1ull, acq_rel);
        if ((prev & ~s_bank_cnt_mask) == s_bank_held && (prev & s_bank_cnt_mask) == 1ull)
            s_hub_bank_reap(hub, idx);
        return tbl;
    }
}

static size_t s_tbl_find_idx(const duct_seal_mux_table_t *tbl, uint16_t id,
                             duct_seal_framing_t framing)
{
    bool framing_ok = framing == seal_framing_stream || framing == seal_framing_datagram;
    duct_do_if(!tbl || tbl->count == 0u || !framing_ok, return SIZE_MAX);
    auto ents = duct_at(tbl->entries);
    size_t mask = tbl->cap - 1u;
    size_t pos = s_mux_key_hash(id, framing) & mask;
    for (size_t probes = 0u; probes < tbl->cap; ++probes) {
        uint16_t idx = tbl->slots[pos];
        if (idx == s_mux_empty_slot)
            return SIZE_MAX;
        if (ents[idx].entry.id == id && ents[idx].entry.framing == framing)
            return idx;
        pos = (pos + 1u) & mask;
    }
    return SIZE_MAX;
}

duct_seal_mux_table_t *
duct_seal_mux_table_create(const duct_seal_mux_entry_t *entries, size_t count)
{
    duct_do_if(!entries || count == 0u || count >= s_mux_empty_slot, return nullptr);
    size_t cap = 8u;
    while (cap < count * 2u) {
        duct_do_if(cap > SIZE_MAX / 2u, return nullptr);
        cap *= 2u;
    }
    size_t slots_bytes = 0u;
    bool ovf = duct_ckd_mul(&slots_bytes, cap, sizeof(uint16_t));
    duct_do_if(ovf, return nullptr);

    duct_auto_del duct_ptr_t(s_mux_slot_t) ents = duct_new(s_mux_slot_t, count);
    duct_do_if(!ents, return nullptr);
    duct_auto_del auto tbl = duct_at(duct_new(struct duct_seal_mux_table, 1u,
                                              alignof(struct duct_seal_mux_table), slots_bytes));
    duct_do_if(!tbl, return nullptr);
    atomic_init(&tbl->life, 1ull);
    tbl->count = count;
    tbl->cap   = cap;

    for (size_t i = 0u; i < cap; ++i)
        tbl->slots[i] = s_mux_empty_slot;

    auto ent_arr = duct_at(ents);
    size_t mask = cap - 1u;
    for (size_t i = 0u; i < count; ++i) {
        s_mux_slot_t rec;
        s_slot_metrics_t m;
        bool rec_ok = s_slot_inspect(&entries[i], &rec, &m);
        duct_do_if(!rec_ok, return nullptr);
        ent_arr[i] = rec;
        atomic_init(&ent_arr[i].state, slot_active);

        if (m.ovh_stream   > tbl->max_tp_ovh_stream) tbl->max_tp_ovh_stream = m.ovh_stream;
        if (m.ovh_self     > tbl->max_tp_ovh_self)   tbl->max_tp_ovh_self   = m.ovh_self;
        if (m.ovh_dgram    > tbl->max_tp_ovh_dgram)  tbl->max_tp_ovh_dgram  = m.ovh_dgram;
        if (m.hs_stream    > tbl->max_hs_stream)     tbl->max_hs_stream     = m.hs_stream;
        if (m.hs_self      > tbl->max_hs_self)       tbl->max_hs_self       = m.hs_self;
        if (m.hs_dgram     > tbl->max_hs_dgram)      tbl->max_hs_dgram      = m.hs_dgram;
        if (m.offer_dgram  > tbl->max_offer_dgram)   tbl->max_offer_dgram   = m.offer_dgram;
        if (m.dgram_flush)                           tbl->tbl_flags = duct_or(tbl->tbl_flags, fl_tbl_dgram_flush);
        if (m.stream_flush)                          tbl->tbl_flags = duct_or(tbl->tbl_flags, fl_tbl_stream_flush);

        size_t pos = s_mux_key_hash(entries[i].id, entries[i].framing) & mask;
        for (;;) {
            uint16_t cur = tbl->slots[pos];
            if (cur == s_mux_empty_slot) {
                tbl->slots[pos] = (uint16_t)i;
                break;
            }
            bool dup = ent_arr[cur].entry.id == entries[i].id
                    && ent_arr[cur].entry.framing == entries[i].framing;
            duct_do_if(dup, return nullptr);
            pos = (pos + 1u) & mask;
        }
    }
    tbl->entries = duct_move(ents);
    return duct_move(tbl);
}

void duct_seal_mux_table_destroy(duct_seal_mux_table_t *tbl)
{
    if (!tbl)
        return;
    uint64_t cur = duct_atomic_load(&tbl->life, acquire);
    for (;;) {
        if ((cur >> s_tbl_state_shift) != tbl_live)
            return;
        uint64_t next = ((uint64_t)tbl_retired << s_tbl_state_shift) | (cur & s_tbl_hold_mask);
        if (duct_atomic_cas(weak, &tbl->life, &cur, next, acq_rel, acquire))
            break;
    }
    s_tbl_release(tbl);
}

bool duct_seal_mux_table_retire(duct_seal_mux_table_t *tbl, uint16_t id)
{
    size_t si = s_tbl_find_idx(tbl, id, seal_framing_stream);
    size_t di = s_tbl_find_idx(tbl, id, seal_framing_datagram);
    duct_do_if(si == SIZE_MAX && di == SIZE_MAX, return false);
    auto ents = duct_at(tbl->entries);
    if (si != SIZE_MAX)
        duct_atomic_store(&ents[si].state, slot_retired, release);
    if (di != SIZE_MAX)
        duct_atomic_store(&ents[di].state, slot_retired, release);
    return true;
}

const duct_seal_mux_entry_t *
duct_seal_mux_table_find(const duct_seal_mux_table_t *tbl, uint16_t id,
                         duct_seal_framing_t framing)
{
    size_t idx = s_tbl_find_idx(tbl, id, framing);
    return idx != SIZE_MAX ? &duct_at(tbl->entries)[idx].entry : nullptr;
}

duct_seal_mux_hub_t *duct_seal_mux_hub_create(duct_seal_mux_table_t *initial)
{
    bool held = s_tbl_hold_live(initial);
    duct_do_if(!held, return nullptr);
    auto hub = duct_new(duct_seal_mux_hub_t);
    if (!hub) {
        s_tbl_release(initial);
        return nullptr;
    }
    s_mux_bank_free_seed(&hub->free_head, hub->banks, s_hub_banks);
    uint32_t b0 = s_mux_bank_free_pop(&hub->free_head, hub->banks);
    atomic_init(&hub->banks[b0].tbl, initial);
    atomic_init(&hub->banks[b0].guard, s_bank_live | s_bank_held);
    atomic_init(&hub->active, b0);
    return hub;
}

static void s_hub_retire_bank(duct_seal_mux_hub_t *hub, uint32_t old_idx)
{
    if (old_idx == treiber_empty)
        return;
    uint64_t prev = duct_atomic_fetch(and, &hub->banks[old_idx].guard, ~s_bank_live, acq_rel);
    if ((prev & s_bank_cnt_mask) == 0u)
        s_hub_bank_reap(hub, old_idx);
}

bool duct_seal_mux_hub_swap(duct_seal_mux_hub_t *hub, duct_seal_mux_table_t *fresh)
{
    bool held = hub && s_tbl_hold_live(fresh);
    duct_do_if(!held, return false);
    uint32_t idx = s_mux_bank_free_pop(&hub->free_head, hub->banks);
    if (idx == treiber_empty) {
        s_tbl_release(fresh);
        return false;
    }
    auto b = &hub->banks[idx];
    duct_atomic_store(&b->tbl, fresh, relaxed);
    duct_atomic_store(&b->guard, s_bank_live | s_bank_held, release);
    uint32_t old_idx = duct_atomic_exchange(&hub->active, idx, acq_rel);
    s_hub_retire_bank(hub, old_idx);
    return true;
}

/* Caller contract: invoke only after stopping all concurrent mux create / hub_swap threads. */
void duct_seal_mux_hub_destroy(duct_seal_mux_hub_t *hub)
{
    if (!hub)
        return;
    uint32_t old_idx = duct_atomic_exchange(&hub->active, treiber_empty, acq_rel);
    s_hub_retire_bank(hub, old_idx);
    duct_del(hub);
}

static void *s_wrap_reserve(duct_unseal_ctx_t *wself, size_t *out_cap)
{
    auto w = DUCT_CAST(mux_ctx_wrap_t, base, wself);
    return w->orig->reserve(w->orig, out_cap);
}

static bool s_wrap_commit(duct_unseal_ctx_t *wself, size_t len)
{
    auto w = DUCT_CAST(mux_ctx_wrap_t, base, wself);
    return w->orig->commit(w->orig, len);
}

static bool s_wrap_tx_append_bare(duct_unseal_ctx_t *wself, duct_view_u8 bytes)
{
    auto w = DUCT_CAST(mux_ctx_wrap_t, base, wself);
    return w->orig->tx_append_bare && w->orig->tx_append_bare(w->orig, bytes);
}

static duct_result_t s_wrap_arm(duct_unseal_ctx_t *wself, uint32_t delay_ms)
{
    auto w = DUCT_CAST(mux_ctx_wrap_t, base, wself);
    return w->orig->arm ? w->orig->arm(w->orig, delay_ms) : rc_ok;
}

static bool s_mux_pack_emit(mux_engine_t *e, duct_unseal_ctx_t *orig, bool be16_prefix,
                            const uint8_t *hdr, size_t hdr_len,
                            const void *body, size_t body_len,
                            const uint8_t *dgram_fkey)
{
    size_t inner_len = hdr_len + body_len;
    duct_do_if(be16_prefix && (inner_len == 0u || inner_len > UINT16_MAX), return false);
    size_t lead = be16_prefix ? s_len_prefix : 0u;
    size_t total = lead + inner_len;

    duct_secret_array(uint8_t, stk, s_stk_buf_cap);
    duct_auto_del duct_ptr_t(uint8_t) heap = nullptr;
    uint8_t *buf = duct_secret_scratch(total, sizeof stk, stk, &heap);
    duct_do_if(!buf, return false);

    if (be16_prefix)
        duct_store_be16(buf, (uint16_t)inner_len);
    if (hdr_len)
        memcpy(buf + lead, hdr, hdr_len);
    if (body_len)
        memcpy(buf + lead + hdr_len, body, body_len);

    if (dgram_fkey) {
        size_t frag_ceil = duct_frag_ceil_of(orig);
        if (total > frag_ceil) {
            if (e && s_mux_dgram(e) && s_mux_init(e)) {
                duct_do_if(e->offer.frag_tx.buf != nullptr, return false);
                uint8_t *raw = duct_frag_tx_begin(&e->offer.frag_tx, total);
                duct_do_if(!raw, return false);
                memcpy(raw, buf, total);
                size_t budget = e->base.vtbl->engine_hs_budget
                              ? e->base.vtbl->engine_hs_budget : s_engine_hs_budget;
                duct_result_t trc = duct_frag_tx_step(&e->offer.frag_tx, orig, dgram_fkey,
                                                      frag_ceil, duct_max(budget, frag_ceil));
                return trc == rc_ok || trc == rc_again;
            }
            return duct_frag_tx_emit(orig, dgram_fkey, frag_ceil, total, buf);
        }
    }
    return orig->tx_append(orig, (duct_view_u8){ .data = buf, .size = total });
}

static bool s_wrap_tx_append(duct_unseal_ctx_t *wself, duct_view_u8 bytes)
{
    auto w = DUCT_CAST(mux_ctx_wrap_t, base, wself);
    auto e = w->e;

    if (w->emit_offer && duct_has(e->flags, fl_me_pending_hdr)) {
        size_t mh = s_mux_hdr_size(e->mcfg);
        size_t strip = (!s_mux_dgram(e) && !s_mux_self(e) && s_mux_native(e) && bytes.size >= s_len_prefix)
                     ? s_len_prefix : 0u;
        const uint8_t *body = (const uint8_t *)bytes.data + strip;
        size_t body_len = bytes.size - strip;
        uint8_t mhdr[duct_seal_mux_masked_hdr_size];
        s_mux_build_hdr(e->mcfg, e->bound_id, body, body_len, mhdr);

        bool dg = s_mux_dgram(e);
        bool ok = s_mux_pack_emit(e, w->orig, !dg, mhdr, mh, body, body_len,
                                  dg ? e->mcfg->mux_key : nullptr);
        if (dg)
            w->emit_offer = false;
        else if (ok) {
            e->flags = duct_and(e->flags, duct_not(fl_me_pending_hdr));
            w->emit_offer = false;
        }
        return ok;
    }

    if (s_mux_stream_ext_len(e))
        return s_mux_pack_emit(e, w->orig, true, nullptr, 0u, bytes.data, bytes.size, nullptr);

    return w->orig->tx_append(w->orig, bytes);
}

static void s_wrap_init(mux_ctx_wrap_t *w, mux_engine_t *e, duct_unseal_ctx_t *orig, bool emit_offer)
{
    *w = (mux_ctx_wrap_t){
        .base = {
            .handle          = orig->handle,
            .codec           = orig->codec,
            .tx_buf          = orig->tx_buf,
            .peer            = orig->peer,
            .reserve         = s_wrap_reserve,
            .commit          = s_wrap_commit,
            .tx_append       = s_wrap_tx_append,
            .tx_append_bare  = orig->tx_append_bare ? s_wrap_tx_append_bare : nullptr,
            .opening_ceiling = orig->opening_ceiling,
            .arm             = orig->arm ? s_wrap_arm : nullptr,
            .stream_consumed = orig->stream_consumed,
            .tx_no_frag      = s_mux_dgram(e) && emit_offer,
        },
        .e          = e,
        .orig       = orig,
        .emit_offer = emit_offer,
    };
}

static duct_result_t s_mux_forward_inner(mux_engine_t *e, duct_view_u8 inner_pdu,
                                         duct_unseal_ctx_t *orig, bool wrap_stream_len)
{
    mux_ctx_wrap_t w;
    s_wrap_init(&w, e, orig, false);

    duct_result_t rc = rc_ok;
    if (wrap_stream_len && s_mux_native(e)) {
        size_t need = s_len_prefix + inner_pdu.size;
        duct_do_if(inner_pdu.size == 0u || inner_pdu.size > UINT16_MAX, return rc_invalid_arg);
        duct_secret_array(uint8_t, stk, s_stk_buf_cap);
        duct_auto_del duct_ptr_t(uint8_t) heap = nullptr;
        uint8_t *buf = duct_secret_scratch(need, sizeof stk, stk, &heap);
        duct_do_if(!buf, return rc_no_memory);
        duct_store_be16(buf, (uint16_t)inner_pdu.size);
        memcpy(buf + s_len_prefix, inner_pdu.data, inner_pdu.size);
        rc = e->inner->vtbl->unseal(e->inner, (duct_view_u8){ .data = buf, .size = need }, &w.base);
    } else {
        rc = e->inner->vtbl->unseal(e->inner, inner_pdu, &w.base);
    }

    if (rc == rc_ok && s_mux_init(e) && duct_has(e->flags, fl_me_pending_hdr))
        e->flags = duct_and(e->flags, duct_not(fl_me_pending_hdr));
    orig->stream_consumed = w.base.stream_consumed;
    orig->rx_stale = w.base.rx_stale;
    if (w.base.tx_more)
        orig->tx_more = true;
    return rc;
}

static bool s_mux_bind_slot(mux_engine_t *e, uint16_t sid, duct_seal_role_t role)
{
    duct_seal_framing_t want_framing = s_mux_dgram(e) ? seal_framing_datagram : seal_framing_stream;
    size_t idx = s_tbl_find_idx(e->tbl, sid, want_framing);
    const s_mux_slot_t *slot = idx != SIZE_MAX ? &duct_at(e->tbl->entries)[idx] : nullptr;
    const duct_seal_engine_vtbl_t *ivt = nullptr;
    void *icfg = nullptr;
    s_slot_flags_t sflags = fl_slot_none;
    bool ok = s_slot_pick(slot, e->flags, &ivt, &icfg, &sflags);
    size_t budget = e->base.vtbl->engine_hs_budget ? e->base.vtbl->engine_hs_budget : s_engine_hs_budget;
    bool dgram_flush_slot = s_mux_dgram(e) && ok && ivt->tx_flush != nullptr;
    duct_do_if(!ok || (!dgram_flush_slot && ivt->engine_hs_budget > budget), return false);

    e->inner = ivt->create(ivt, icfg, role);
    duct_do_if(!e->inner, return false);
    e->bound_id = sid;
    if (duct_has(sflags, fl_slot_native_be16))
        e->flags = duct_or(e->flags, fl_me_native_be16);
    return true;
}

static void s_mux_sf_drop(mux_engine_t *e)
{
    duct_stream_framer_destroy(e->offer.sf.rx);
    e->offer.sf.rx = nullptr;
    e->offer.sf.body_len = 0u;
    e->offer.sf.state = sf_rx_hdr;
}

static duct_result_t s_mux_bind_offer(mux_engine_t *e, duct_view_u8 offer_body,
                                      duct_unseal_ctx_t *ctx)
{
    size_t mh = s_mux_hdr_size(e->mcfg);
    duct_do_if(offer_body.size <= mh, return rc_invalid_arg);

    if (!e->inner) {
        const uint8_t *raw = offer_body.data;
        uint16_t sid = 0u;
        bool verified = s_mux_verify_hdr(e->mcfg, raw, raw + mh, offer_body.size - mh, &sid);
        duct_do_if(!verified, return rc_invalid_arg);
        bool bound = s_mux_bind_slot(e, sid, seal_role_responder);
        duct_do_if(!bound, return rc_invalid_arg);
    }

    duct_view_u8 inner_pdu = {
        .data = (uint8_t *)offer_body.data + mh,
        .size = offer_body.size - mh,
    };
    duct_result_t rc = s_mux_forward_inner(e, inner_pdu, ctx, !s_mux_dgram(e) && !s_mux_self(e));
    if (rc == rc_ok)
        e->state = mux_bound;
    return rc;
}

static duct_result_t s_mux_sf_drive_offer(mux_engine_t *e, duct_view_u8 offer_body,
                                          size_t consumed, duct_unseal_ctx_t *ctx)
{
    duct_result_t rc = s_mux_bind_offer(e, offer_body, ctx);
    if (rc == rc_again) {
        if (!duct_stream_framer_defer(e->offer.sf.rx,
                                      (duct_view_cu8){ .data = offer_body.data, .size = offer_body.size },
                                      consumed)) {
            s_mux_sf_drop(e);
            return rc_no_memory;
        }
        return rc_again;
    }
    s_mux_sf_drop(e);
    if (rc == rc_ok)
        ctx->stream_consumed = consumed;
    return rc;
}

static duct_result_t s_mux_unseal_self(mux_engine_t *e, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    if (e->state == mux_bound)
        return s_mux_forward_inner(e, pdu, ctx, false);

    size_t held_consumed = 0u;
    duct_view_cu8 held = duct_stream_framer_deferred(e->offer.sf.rx, &held_consumed);
    duct_do_if((pdu.size == 0u && !held.data) || !e->offer.sf.rx, return rc_invalid_arg);
    if (held.data) {
        duct_result_t rc = s_mux_bind_offer(e, (duct_view_u8){ .data = (void *)held.data, .size = held.size }, ctx);
        if (rc == rc_again)
            return rc_again;
        s_mux_sf_drop(e);
        if (rc == rc_ok)
            ctx->stream_consumed = duct_min(held_consumed, pdu.size);
        return rc;
    }

    size_t consumed = 0u;
    duct_view_cu8 rem = { .data = pdu.data, .size = pdu.size };
    size_t hs_cap = e->base.vtbl->engine_hs_budget ? e->base.vtbl->engine_hs_budget : s_engine_hs_budget;

    switch (e->offer.sf.state) {
    case sf_rx_hdr:
        const uint8_t *hdr_ptr = nullptr;
        size_t got = duct_stream_framer_take(e->offer.sf.rx, rem, s_len_prefix, &hdr_ptr);
        consumed += got;
        rem.data = (const uint8_t *)rem.data + got;
        rem.size -= got;
        if (!hdr_ptr) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        uint16_t body_len = (uint16_t)duct_load_be16(hdr_ptr);
        duct_stream_framer_clear(e->offer.sf.rx);
        if (hs_cap <= s_len_prefix || body_len == 0u || body_len > hs_cap - s_len_prefix) {
            e->offer.sf.state = sf_rx_hdr;
            return rc_invalid_arg;
        }
        e->offer.sf.body_len = body_len;
        e->offer.sf.state = sf_rx_body;
        [[fallthrough]];
    case sf_rx_body:
        if (rem.size == 0u) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        const uint8_t *bp = nullptr;
        got = duct_stream_framer_take(e->offer.sf.rx, rem, e->offer.sf.body_len, &bp);
        consumed += got;
        if (!bp) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        return s_mux_sf_drive_offer(e, (duct_view_u8){ .data = (void *)bp, .size = e->offer.sf.body_len },
                                    consumed, ctx);
    default:
        duct_unreachable();
    }
}

static duct_result_t s_mux_unseal(duct_seal_engine_t *eng, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(mux_engine_t, base, eng);
    if (s_mux_self(e))
        return s_mux_unseal_self(e, pdu, ctx);

    bool dg = s_mux_dgram(e);
    if (e->state == mux_offer) {
        size_t hdr = dg ? 0u : s_len_prefix;
        duct_do_if(pdu.size <= hdr, return rc_invalid_arg);
        duct_view_u8 body = { .data = (uint8_t *)pdu.data + hdr, .size = pdu.size - hdr };

        duct_auto_del duct_ptr_t(uint8_t) reasm_hold = nullptr;
        if (dg) {
            size_t mh = s_mux_hdr_size(e->mcfg);
            size_t offer_max = e->tbl && e->tbl->max_offer_dgram
                             ? (size_t)e->tbl->max_offer_dgram + mh : 0u;
            size_t budget = duct_max(e->base.vtbl->engine_hs_budget
                                         ? e->base.vtbl->engine_hs_budget : s_engine_hs_budget,
                                     offer_max);
            duct_frag_step_rc_t frc = duct_frag_rx_step(&e->offer.frag, &e->last_done_fid,
                                                         e->mcfg->mux_key, body, budget,
                                                         &body, &reasm_hold);
            if (frc == frag_step_yield)
                return rc_ok;
            if (frc == frag_step_bad) {
                duct_frag_rx_reset(&e->offer.frag);
                return rc_invalid_arg;
            }
        }
        return s_mux_bind_offer(e, body, ctx);
    }

    if (dg) {
        duct_result_t rc = s_mux_forward_inner(e, pdu, ctx, false);
        if (rc != rc_invalid_arg || s_mux_init(e))
            return rc;
        if (e->last_done_fid != 0u && duct_frag_is_done(e->mcfg->mux_key, pdu, e->last_done_fid))
            return rc_ok;
        size_t mh = s_mux_hdr_size(e->mcfg);
        if (pdu.size > mh) {
            auto raw = (const uint8_t *)pdu.data;
            uint16_t sid = 0u;
            if (s_mux_verify_hdr(e->mcfg, raw, raw + mh, pdu.size - mh, &sid) && sid == e->bound_id)
                return s_mux_forward_inner(e, (duct_view_u8){ .data = (uint8_t *)pdu.data + mh, .size = pdu.size - mh },
                                           ctx, false);
        }
        return rc;
    }

    if (!s_mux_native(e)) {
        duct_do_if(pdu.size <= s_len_prefix, return rc_invalid_arg);
        return s_mux_forward_inner(e, (duct_view_u8){ .data = (uint8_t *)pdu.data + s_len_prefix,
                                                      .size = pdu.size - s_len_prefix },
                                   ctx, false);
    }
    return s_mux_forward_inner(e, pdu, ctx, false);
}

static size_t s_mux_unseal_size(duct_seal_engine_t *eng, duct_view_u8 pdu)
{
    const mux_engine_t *e = DUCT_CAST(mux_engine_t, base, eng);
    if (!e->inner || !e->inner->vtbl->unseal_size)
        return 0u;
    if (s_mux_stream_ext_len(e)) {
        duct_do_if(pdu.size <= s_len_prefix, return 0u);
        pdu.data = (uint8_t *)pdu.data + s_len_prefix;
        pdu.size -= s_len_prefix;
    }
    return e->inner->vtbl->unseal_size(e->inner, pdu);
}

static duct_view_u8 s_mux_peer_identity(duct_seal_engine_t *eng)
{
    const mux_engine_t *e = DUCT_CAST(mux_engine_t, base, eng);
    if (!e->inner || !e->inner->vtbl->peer_identity)
        return (duct_view_u8){};
    return e->inner->vtbl->peer_identity(e->inner);
}

static bool s_mux_derive(duct_seal_engine_t *eng, const char *label, duct_view_u8 out)
{
    const mux_engine_t *e = DUCT_CAST(mux_engine_t, base, eng);
    if (!e->inner || !e->inner->vtbl->derive)
        return false;
    return e->inner->vtbl->derive(e->inner, label, out);
}

static size_t s_mux_seal_size(duct_seal_engine_t *eng, size_t ct_len)
{
    const mux_engine_t *e = DUCT_CAST(mux_engine_t, base, eng);
    if (!e->inner)
        return 0u;
    size_t sz = e->inner->vtbl->seal_size(e->inner, ct_len);
    if (sz == 0u)
        return 0u;
    return s_mux_stream_ext_len(e) ? s_len_prefix + sz : sz;
}

static duct_result_t s_mux_seal(duct_seal_engine_t *eng, const duct_view_u8 *spans, size_t n_spans, duct_view_u8 dst)
{
    auto e = DUCT_CAST(mux_engine_t, base, eng);
    if (!e->inner || !dst.data)
        return rc_invalid_arg;
    if (s_mux_stream_ext_len(e)) {
        size_t total_ct = 0u;
        for (size_t i = 0u; i < n_spans; ++i)
            total_ct += spans[i].size;
        size_t sz = e->inner->vtbl->seal_size(e->inner, total_ct);
        if (sz == 0u || sz > UINT16_MAX || dst.size < s_len_prefix + sz)
            return rc_invalid_arg;
        duct_store_be16(dst.data, (uint16_t)sz);
        return e->inner->vtbl->seal(e->inner, spans, n_spans,
                                    (duct_view_u8){ dst.data + s_len_prefix, dst.size - s_len_prefix });
    }
    return e->inner->vtbl->seal(e->inner, spans, n_spans, dst);
}

static void s_mux_close_notify(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(mux_engine_t, base, eng);
    if (!e->inner || !e->inner->vtbl->close_notify)
        return;
    mux_ctx_wrap_t w;
    s_wrap_init(&w, e, ctx, false);
    e->inner->vtbl->close_notify(e->inner, &w.base);
}

static void s_mux_start(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(mux_engine_t, base, eng);
    if (!e->inner || !e->inner->vtbl->start)
        return;
    mux_ctx_wrap_t w;
    s_wrap_init(&w, e, ctx, true);
    e->inner->vtbl->start(e->inner, &w.base);
    if (w.base.tx_more)
        ctx->tx_more = true;
}

static duct_result_t s_mux_rekey(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(mux_engine_t, base, eng);
    if (!e->inner || !e->inner->vtbl->rekey)
        return rc_fatal; /* vtbl->rekey contract: stops timer re-arm without failing the conn */
    mux_ctx_wrap_t w;
    s_wrap_init(&w, e, ctx, false);
    duct_result_t rc = e->inner->vtbl->rekey(e->inner, &w.base);
    if (w.base.tx_more)
        ctx->tx_more = true;
    return rc;
}

static void s_mux_retry(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(mux_engine_t, base, eng);
    if (!e->inner || !e->inner->vtbl->retry || (s_mux_dgram(e) && s_mux_init(e) && e->offer.frag_tx.buf != nullptr))
        return;
    mux_ctx_wrap_t w;
    s_wrap_init(&w, e, ctx, duct_has(e->flags, fl_me_pending_hdr));
    e->inner->vtbl->retry(e->inner, &w.base);
}

static duct_result_t s_mux_tx_flush(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(mux_engine_t, base, eng);
    if (s_mux_dgram(e) && s_mux_init(e) && e->offer.frag_tx.buf != nullptr) {
        size_t frag_ceil = duct_frag_ceil_of(ctx);
        size_t budget = e->base.vtbl->engine_hs_budget ? e->base.vtbl->engine_hs_budget : s_engine_hs_budget;
        duct_result_t trc = duct_frag_tx_step(&e->offer.frag_tx, ctx, e->mcfg->mux_key,
                                              frag_ceil, duct_max(budget, frag_ceil));
        if (trc != rc_ok || ctx->tx_more)
            return trc;
    }
    if (!e->inner || !e->inner->vtbl->tx_flush)
        return rc_ok;
    mux_ctx_wrap_t w;
    s_wrap_init(&w, e, ctx, duct_has(e->flags, fl_me_pending_hdr));
    duct_result_t rc = e->inner->vtbl->tx_flush(e->inner, &w.base);
    if (w.base.tx_more)
        ctx->tx_more = true;
    return rc;
}

static void s_mux_destroy(duct_seal_engine_t *eng)
{
    if (!eng)
        return;
    auto e = DUCT_CAST(mux_engine_t, base, eng);
    if (e->inner)
        e->inner->vtbl->destroy(e->inner);
    if (s_mux_self(e))
        duct_stream_framer_destroy(e->offer.sf.rx);
    else if (s_mux_dgram(e)) {
        if (s_mux_init(e))
            duct_frag_tx_reset(&e->offer.frag_tx);
        else
            duct_frag_rx_reset(&e->offer.frag);
    }
    s_tbl_release(e->tbl);
    duct_del(e);
}

static inline void s_mux_auto_drop(mux_engine_t **ep)
{
    if (*ep)
        s_mux_destroy(&(*ep)->base);
}

static duct_seal_mux_table_t *s_mux_acquire_table(const duct_seal_mux_cfg_t *mcfg)
{
    if (mcfg->hub)
        return s_hub_acquire(mcfg->hub);
    return s_tbl_hold_live(mcfg->table) ? mcfg->table : nullptr;
}

static bool s_mux_vtbl_args_ok(duct_seal_framing_t framing, duct_seal_mux_flags_t flags)
{
    bool f_ok = framing == seal_framing_stream || framing == seal_framing_datagram;
    uint8_t allowed = (uint8_t)duct_or(fl_seal_mux_self_frame, fl_seal_mux_mask_id);
    bool bits_ok = !duct_has((uint8_t)flags, duct_not(allowed));
    bool sf_ok = framing != seal_framing_datagram || !duct_has(flags, fl_seal_mux_self_frame);
    return f_ok && bits_ok && sf_ok;
}

static duct_seal_engine_t *
s_mux_create_mode(const duct_seal_engine_vtbl_t *vt, void *cfg, duct_seal_role_t role,
                  mux_flags_t mode)
{
    const duct_seal_mux_cfg_t *mcfg = cfg;
    bool role_ok = duct_seal_role_valid(role);
    duct_seal_framing_t want_framing = duct_has(mode, fl_me_dgram) ? seal_framing_datagram : seal_framing_stream;
    bool flags_ok = mcfg && s_mux_vtbl_args_ok(want_framing, mcfg->flags);
    duct_do_if(!flags_ok || (!mcfg->table && !mcfg->hub) || !role_ok, return nullptr);

    duct_seal_mux_table_t *tbl = s_mux_acquire_table(mcfg);
    duct_do_if(!tbl, return nullptr);

    [[gnu::cleanup(s_mux_auto_drop)]] mux_engine_t *e = duct_new(mux_engine_t);
    if (!e) {
        s_tbl_release(tbl);
        return nullptr;
    }
    e->base.vtbl = vt;
    e->mcfg      = mcfg;
    e->tbl       = tbl;
    e->flags     = mode;
    if (role == seal_role_initiator)
        e->flags = duct_or(e->flags, fl_me_initiator);

    if (s_mux_init(e)) {
        bool bound = s_mux_bind_slot(e, mcfg->client_id, role);
        duct_do_if(!bound, return nullptr);
        e->state = mux_bound;
        e->flags = duct_or(e->flags, fl_me_pending_hdr);
    } else {
        e->state = mux_offer;
        if (s_mux_self(e)) {
            size_t mh = s_mux_hdr_size(mcfg);
            size_t fcap = duct_max(vt->engine_hs_budget, (size_t)tbl->max_hs_self + mh);
            e->offer.sf.rx = duct_stream_framer_create(fcap, true);
            duct_do_if(!e->offer.sf.rx, return nullptr);
            e->offer.sf.state = sf_rx_hdr;
        }
    }
    return &duct_move(e)->base;
}

static duct_seal_engine_t *s_mux_create(const duct_seal_engine_vtbl_t *vt, void *cfg, duct_seal_role_t role)
{
    return s_mux_create_mode(vt, cfg, role, fl_me_none);
}

static duct_seal_engine_t *s_mux_create_dgram(const duct_seal_engine_vtbl_t *vt, void *cfg, duct_seal_role_t role)
{
    return s_mux_create_mode(vt, cfg, role, fl_me_dgram);
}

static duct_seal_engine_t *s_mux_create_self_frame(const duct_seal_engine_vtbl_t *vt, void *cfg, duct_seal_role_t role)
{
    return s_mux_create_mode(vt, cfg, role, fl_me_self_frame);
}

#define s_mux_vtbl_common \
    .destroy          = s_mux_destroy, \
    .unseal           = s_mux_unseal, \
    .unseal_size      = s_mux_unseal_size, \
    .peer_identity    = s_mux_peer_identity, \
    .derive           = s_mux_derive, \
    .pdu_ct_max       = duct_seal_pdu_ct_max, \
    .engine_hs_budget = s_engine_hs_budget, \
    .seal_size        = s_mux_seal_size, \
    .seal             = s_mux_seal, \
    .close_notify     = s_mux_close_notify, \
    .start            = s_mux_start, \
    .rekey            = s_mux_rekey, \
    .tx_flush         = s_mux_tx_flush

static const duct_seal_engine_vtbl_t s_mux_vtbl = {
    s_mux_vtbl_common,
    .create       = s_mux_create,
    .name         = "seal-mux",
    .flags        = fl_seal_none,
    .pdu_hdr_size = s_len_prefix,
    .pdu_len      = s_pdu_len,
    .pdu_overhead = s_pdu_overhead,
};

static const duct_seal_engine_vtbl_t s_mux_vtbl_dgram = {
    s_mux_vtbl_common,
    .create       = s_mux_create_dgram,
    .name         = "seal-mux-dgram",
    .flags        = fl_seal_dgram_ok,
    .pdu_overhead = s_pdu_overhead_compact,
    .retry        = s_mux_retry,
};

static const duct_seal_engine_vtbl_t s_mux_vtbl_self_frame = {
    s_mux_vtbl_common,
    .create       = s_mux_create_self_frame,
    .name         = "seal-mux-self-frame",
    .flags        = fl_seal_stream_self_frame,
    .pdu_overhead = s_pdu_overhead_self_frame,
};

const duct_seal_engine_vtbl_t *duct_seal_mux_vtbl(void)
{
    return &s_mux_vtbl;
}

const duct_seal_engine_vtbl_t *duct_seal_mux_vtbl_dgram(void)
{
    return &s_mux_vtbl_dgram;
}

const duct_seal_engine_vtbl_t *duct_seal_mux_vtbl_stream_self_frame(void)
{
    return &s_mux_vtbl_self_frame;
}

void duct_seal_mux_vtbl_make(duct_seal_engine_vtbl_t *out,
                             duct_seal_framing_t framing,
                             duct_seal_mux_flags_t flags,
                             size_t hs_budget, size_t pdu_overhead)
{
    bool ok = out && s_mux_vtbl_args_ok(framing, flags);
    duct_do_if(!ok, return);
    bool dg = framing == seal_framing_datagram;
    bool sf = duct_has(flags, fl_seal_mux_self_frame);
    *out = dg ? s_mux_vtbl_dgram : (sf ? s_mux_vtbl_self_frame : s_mux_vtbl);
    if (hs_budget)
        out->engine_hs_budget = hs_budget;
    if (pdu_overhead)
        out->pdu_overhead = pdu_overhead;
}

bool duct_seal_mux_vtbl_for_table(duct_seal_engine_vtbl_t *out,
                                  const duct_seal_mux_table_t *tbl,
                                  duct_seal_framing_t framing,
                                  duct_seal_mux_flags_t flags,
                                  size_t hs_budget)
{
    bool ok = out && tbl && s_mux_vtbl_args_ok(framing, flags);
    duct_do_if(!ok, return false);
    bool dg = framing == seal_framing_datagram;
    bool sf = duct_has(flags, fl_seal_mux_self_frame);
    bool masked = duct_has(flags, fl_seal_mux_mask_id);
    /* pdu_overhead tracks post-settle data-plane PDUs from registered slots; offer framing (mux_hdr)
     * belongs to eff_hs below (e.g. suite_mux_dos asserts exact 34B self-frame slot overhead). */
    size_t ovh = dg ? tbl->max_tp_ovh_dgram
                    : (sf ? tbl->max_tp_ovh_self : tbl->max_tp_ovh_stream);
    duct_do_if(ovh == 0u, return false);
    size_t mux_hdr = masked ? duct_seal_mux_masked_hdr_size : duct_seal_mux_plain_hdr_size;
    size_t eff_hs = hs_budget;
    bool need_flush = false;
    if (dg) {
        size_t step_hs = (size_t)tbl->max_hs_dgram + mux_hdr;
        bool dg_flush = duct_has(tbl->tbl_flags, fl_tbl_dgram_flush);
        need_flush = dg_flush || step_hs > duct_dgram_frag_mtu_cap;
        if (dg_flush && step_hs > s_mux_dgram_step_cap)
            step_hs = duct_max((size_t)tbl->max_hs_dgram, s_mux_dgram_step_cap);
        if (!eff_hs)
            eff_hs = duct_max(s_engine_hs_budget, step_hs);
    } else {
        need_flush = duct_has(tbl->tbl_flags, fl_tbl_stream_flush);
        size_t hs = sf ? tbl->max_hs_self : tbl->max_hs_stream;
        size_t extra_len = sf ? 0u : s_len_prefix;
        if (!eff_hs)
            eff_hs = duct_max(s_engine_hs_budget, hs + mux_hdr + extra_len);
    }
    duct_seal_mux_vtbl_make(out, framing, flags, eff_hs, ovh);
    if (!need_flush)
        out->tx_flush = nullptr;
    return true;
}
