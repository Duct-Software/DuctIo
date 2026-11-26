/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_noise_internal.h"
#include "duct_core.h"
#include "duct_crypto.h"
#include "duct_hash.h"
#include "duct_stream_framer.h"
#include "duct_treiber.h"
#include "duct_xopening.h"

#include <assert.h>
#include <stdatomic.h>
#include <stddef.h>
#include <string.h>

static constexpr size_t s_len_prefix = 2u;
static constexpr size_t s_pdu_ct_max = 16384u;
static constexpr size_t s_pdu_overhead = duct_noise_counter_size + duct_noise_tag_size;
static constexpr size_t s_pdu_overhead_compact = duct_noise_counter_compact_size + duct_noise_tag_size;
static constexpr size_t s_engine_hs_budget = 512u;
static constexpr size_t s_payload_stk_cap = 256u;
static constexpr size_t s_opening_stk_cap = 512u;
static constexpr size_t s_seal_stk_spans = 16u;
static constexpr uint8_t s_hs_tries = 4u;

static constexpr size_t   s_dgram_frag_mtu_cap      = 1232u;
static constexpr size_t   s_dgram_frag_lead_size    = 4u + 4u;      /* fid + masked meta */
static constexpr size_t   s_dgram_frag_mac_size     = 8u;           /* SipHash-2-4 tag */
static constexpr size_t   s_dgram_frag_hdr_size     = s_dgram_frag_lead_size + s_dgram_frag_mac_size;
static constexpr size_t   s_dgram_frag_len_prefix   = 2u;           /* be16 total_len inside reassembled payload */
static constexpr unsigned s_dgram_frag_max_chunks   = 32u;
static constexpr uint32_t s_dgram_frag_parity_bit   = UINT32_C(1) << 31;
static constexpr uint32_t s_dgram_frag_rsv_mask     = (UINT32_C(1) << 30) | (UINT32_C(3) << 16);
static constexpr uint64_t s_offer_slack = UINT64_C(1) << 32;
static constexpr uint64_t s_offer_at_messages = duct_noise_seal_counter_max - s_offer_slack;
static constexpr uint8_t  s_rekey_fail_cap = 4u;
static constexpr uint16_t s_mux_empty_slot = UINT16_MAX;
static constexpr unsigned s_tbl_state_shift = 56u;
static constexpr uint64_t s_tbl_hold_mask   = (1ull << s_tbl_state_shift) - 1ull;
static constexpr uint32_t s_hub_banks       = 8u;
static constexpr uint64_t s_bank_live       = 1ull << 63;
static constexpr uint64_t s_bank_held       = 1ull << 62;
static constexpr uint64_t s_bank_cnt_mask   = s_bank_held - 1ull;

static_assert(s_offer_slack < duct_noise_seal_counter_max,
    "the slack is subtracted from the ceiling and must not wrap past it");
static_assert(s_rekey_fail_cap < UINT8_MAX,
    "the budget has to stop the counter short of the wrap that reopens it");

typedef enum : uint8_t {
    key_mux_offer = 0u,
    key_handshaking,
    key_confirming,
    key_settled,
    key_offering,
    key_pending,
} key_state_t;

static_assert(sizeof(key_state_t) == sizeof(uint8_t),
    "key_state_t must be 8 bits wide");

typedef enum : uint8_t {
    hc_reasm_only = 0u,
    hc_i_m2,
    hc_i_confirm,
    hc_r_m1,
    hc_r_m3,
    hc_r_confirm,
} hc_state_t;

static_assert(sizeof(hc_state_t) == sizeof(uint8_t),
    "hc_state_t must be 8 bits wide");

typedef enum : uint8_t {
    sf_rx_none = 0u,
    sf_rx_hdr,
    sf_rx_body,
} sf_rx_state_t;

static_assert(sizeof(sf_rx_state_t) == sizeof(uint8_t),
    "sf_rx_state_t must be 8 bits wide");

typedef enum : uint8_t {
    fl_eng_none      = 0u,
    fl_eng_initiator = 1u << 0,
    fl_eng_dgram     = 1u << 1,
    fl_eng_peer_s    = 1u << 2,
    fl_eng_have_ls   = 1u << 3,
    fl_eng_self_frm  = 1u << 4,
    fl_eng_mux       = 1u << 5,
    fl_eng_mux_tx    = 1u << 6,
} eng_flags_t;

typedef struct {
    uint16_t len;
    uint8_t  tag[duct_crypto_max_tag_size]; /* AEAD tag ceiling from crypto ABI */
} seen_t;

typedef enum : uint8_t {
    frag_rx_idle = 0u,
    frag_rx_collect,
    frag_rx_parity,
    frag_rx_complete,
} frag_rx_state_t;

typedef enum : uint8_t {
    frag_step_pass = 0u,
    frag_step_yield,
    frag_step_ready,
    frag_step_bad,
} frag_step_rc_t;

typedef struct {
    const uint8_t *chunk;
    uint32_t       fid;
    uint16_t       chunk_len;
    uint16_t       chunk_stride;
    uint8_t        k;
    uint8_t        idx;
    bool           is_parity;
} s_frag_pkt_t;

typedef struct {
    duct_ptr_t(uint8_t) buf;
    uint32_t            fid;
    uint32_t            got_mask;
    uint16_t            chunk_stride;
    uint8_t             k;
    bool                has_parity;
    frag_rx_state_t     state;
} frag_rx_t;

typedef struct {
    duct_noise_hs_t    *hs;
    duct_ptr_t(uint8_t) last;
    frag_rx_t           reasm;
    uint16_t            last_len;
    seen_t              seen[2]; /* initiator or responder sees at most 2 HS messages for replay */
    uint8_t             seen_n;
    hc_state_t          state;
    uint8_t             tries;
} hs_ctx_t;

typedef enum : uint8_t {
    hc_out_pass = 0u,
    hc_out_ok,
    hc_out_refused,
} hc_out_t;

typedef enum : uint8_t {
    slot_active  = 0u,
    slot_retired = 1u,
} s_slot_state_t;

typedef enum : uint8_t {
    tbl_live    = 0u,
    tbl_retired = 1u,
} s_tbl_state_t;

typedef struct {
    duct_noise_suite_entry_t entry;
    duct_noise_suite_res_t   res_stream;
    duct_noise_suite_res_t   res_dgram;
    uint8_t                  dgram_ok;
    uint8_t _Atomic          state;
} s_suite_slot_t;

struct duct_noise_suite_table {
    uint64_t _Atomic life;
    size_t           count;
    size_t           cap;
    s_suite_slot_t  *entries;
    uint16_t         max_spub_len;
    uint16_t         max_hash_len;
    uint16_t         max_ss_len;
    uint16_t         max_hs_cap;
    uint16_t         max_tp_ovh_stream;
    uint16_t         max_tp_ovh_self;
    uint16_t         max_tp_ovh_dgram;
    alignas(s_suite_slot_t) uint16_t slots[];
};

static_assert(offsetof(struct duct_noise_suite_table, slots) % alignof(s_suite_slot_t) == 0u,
    "duct_noise_suite_table::slots must preserve s_suite_slot_t alignment");

typedef struct {
    duct_noise_suite_table_t *_Atomic tbl;
    uint64_t _Atomic                  guard;
    uint32_t _Atomic                  next;
} s_mux_bank_t;

DUCT_TREIBER_DECLARE(s_mux_bank_free, s_mux_bank_t, next)

struct duct_noise_suite_hub {
    uint32_t _Atomic active;
    uint64_t _Atomic free_head;
    s_mux_bank_t     banks[s_hub_banks]; /* bound matches bounded max in-flight swaps over the ~5ns reader bracket */
};

typedef struct {
    /* CL-0: hot pointers used on steady-state seal/unseal */
    struct duct_seal_engine       base;
    duct_noise_transport_t       *tp;
    duct_noise_transport_t       *prev;
    duct_stream_framer_t         *rx_framer;
    const duct_noise_suite_res_t *su;
    const duct_noise_cfg_t       *cfg;
    duct_noise_hs_t              *hs;
    hs_ctx_t                     *hc;
    /* Cold / mux / handshake offsets; slab holds resident identity, exporter & ss_cache only */
    const duct_noise_mux_cfg_t   *mcfg;
    duct_noise_suite_table_t     *tbl;
    const s_suite_slot_t         *slot;
    uint32_t                      last_done_fid;
    uint16_t                      pending_body_len;
    uint16_t                      off_exporter;
    uint16_t                      off_ss_cache;
    key_state_t                   keys;
    sf_rx_state_t                 sf_state;
    eng_flags_t                   flags;
    uint8_t                       rekey_fails;
    alignas(16) uint8_t           slab[];
} noise_engine_t;

static_assert(offsetof(noise_engine_t, hc) + sizeof(void *) <= duct_cacheline_size,
    "noise_engine_t hot pointers must stay inside CL-0");

static inline bool s_is_init(const noise_engine_t *e)  { return duct_has(e->flags, fl_eng_initiator); }
static inline bool s_is_dgram(const noise_engine_t *e) { return duct_has(e->flags, fl_eng_dgram); }

static inline uint8_t *s_peer_id(noise_engine_t *e)          { return e->slab; }
static inline uint8_t *s_ss_cache(noise_engine_t *e)         { return e->slab + e->off_ss_cache; }
static inline uint8_t *s_exporter(noise_engine_t *e)         { return e->slab + e->off_exporter; }
static inline const uint8_t *s_peer_id_c(const noise_engine_t *e)  { return e->slab; }
static inline const uint8_t *s_exporter_c(const noise_engine_t *e) { return e->slab + e->off_exporter; }

static size_t s_hs_hdr_size(const duct_noise_suite_res_t *su, bool dgram)
{
    return dgram || su->fmt.hs_fmt == noise_hs_raw ? 0u : s_len_prefix;
}

static size_t s_eng_hs_hdr(const noise_engine_t *e)
{
    if (duct_has(e->flags, fl_eng_mux) && !duct_has(e->flags, fl_eng_self_frm))
        return e->base.vtbl->pdu_hdr_size;
    return e->su ? s_hs_hdr_size(e->su, s_is_dgram(e)) : e->base.vtbl->pdu_hdr_size;
}

static size_t s_tp_hdr_size(const noise_engine_t *e)
{
    if (duct_has(e->flags, fl_eng_mux) && !duct_has(e->flags, fl_eng_self_frm))
        return e->base.vtbl->pdu_hdr_size;
    return (s_is_dgram(e) || e->su->fmt.tp_fmt == noise_tp_enc_len2_le) ? 0u : s_len_prefix;
}

static size_t s_tp_overhead(const noise_engine_t *e)
{
    if (e->su->fmt.tp_fmt == noise_tp_enc_len2_le)
        return 2u + 2u * e->su->tag_len;
    return (size_t)e->su->counter_size + e->su->tag_len;
}

static size_t s_pay_cap(const noise_engine_t *e)
{
    return e->cfg->hello_len + duct_noise_hs_pad_max;
}

static inline size_t s_static_pub_len(const duct_noise_suite_res_t *su)
{
    return su && su->static_kex ? su->static_kex->wire_pub_len : 0u;
}

static size_t s_max_body_for_pat(const duct_noise_suite_res_t *su,
                                 const duct_noise_pattern_desc_t *pat)
{
    size_t max_body = 0u;
    if (!pat)
        return 0u;
    for (unsigned m = 0u; m < pat->n_msgs; ++m) {
        size_t fixed = duct_noise_pattern_msg_size_for(su, pat, m);
        if (fixed > max_body)
            max_body = fixed;
    }
    return max_body;
}

static size_t s_hs_frame_max_for(const duct_noise_suite_res_t *su, size_t hello_len, bool dgram)
{
    size_t max_body = duct_max(s_max_body_for_pat(su, su->pattern),
                               s_max_body_for_pat(su, su->rekey_pattern));
    return s_hs_hdr_size(su, dgram) + max_body + hello_len + duct_noise_hs_pad_max;
}

static size_t s_answer_overhead_for(const duct_noise_suite_res_t *su)
{
    return su->pattern->n_msgs > 1u ? duct_noise_pattern_msg_fixed_size(su, 1u) : duct_noise_msg2_size;
}

static size_t s_mux_hdr_size(const duct_noise_mux_cfg_t *mcfg)
{
    return mcfg && mcfg->mask_suite_id
         ? duct_noise_mux_masked_hdr_size
         : duct_noise_mux_plain_hdr_size;
}

static bool s_split(const noise_engine_t *e, duct_noise_hs_t *hs, duct_noise_transport_t **out)
{
    return duct_noise_hs_split_for(hs, e->su->counter_size, out);
}

static duct_noise_transport_t *s_tx(noise_engine_t *e)
{
    return e->keys == key_pending && !s_is_init(e) ? e->prev : e->tp;
}

duct_zero_regs static const uint8_t *s_mask_key(const duct_noise_cfg_t *cfg)
{
    static const uint8_t zero[duct_noise_key_size]; /* fixed wire key width */
    return duct_ct_equal(cfg->wire_key, zero, sizeof zero) ? cfg->psk : cfg->wire_key;
}

static uint8_t *s_scratch_get(size_t need, size_t stk_cap, uint8_t *stk, duct_ptr_t(uint8_t) *heap)
{
    if (need <= stk_cap)
        return stk;
    *heap = duct_new_secret(uint8_t, need);
    return *heap ? duct_at(*heap) : nullptr;
}

static bool s_resolve_cfg_keys(const noise_engine_t *e, const duct_noise_suite_res_t *su,
                               bool is_initiator, duct_view_cu8 *ls_priv, duct_view_cu8 *ls_pub,
                               duct_view_cu8 *rs_pub)
{
    auto c = e->cfg;
    auto skex = su->static_kex;
    *ls_priv = (duct_view_cu8){};
    *ls_pub  = (duct_view_cu8){};
    *rs_pub  = (duct_view_cu8){};
    if (!skex)
        return true;

    if (e->slot && e->slot->entry.local_static_priv.size > 0u) {
        auto ent = &e->slot->entry;
        duct_do_if(ent->local_static_priv.size != skex->priv_len
                   || ent->local_static_pub.size != skex->wire_pub_len,
                   return false);
        *ls_priv = ent->local_static_priv;
        *ls_pub  = ent->local_static_pub;
    } else if (c->local_static_priv_ex.size != 0u || c->local_static_pub_ex.size != 0u) {
        duct_do_if(c->local_static_priv_ex.size != skex->priv_len
                   || c->local_static_pub_ex.size != skex->wire_pub_len,
                   return false);
        *ls_priv = c->local_static_priv_ex;
        *ls_pub  = c->local_static_pub_ex;
    } else if (skex->priv_len == duct_noise_key_size && skex->wire_pub_len == duct_noise_key_size) {
        *ls_priv = (duct_view_cu8){ .data = c->local_static.priv, .size = duct_noise_key_size };
        *ls_pub  = (duct_view_cu8){ .data = c->local_static.pub,  .size = duct_noise_key_size };
    }

    if (is_initiator && su->pattern->pre_resp) {
        if (c->remote_static_pub_ex.size != 0u) {
            duct_do_if(c->remote_static_pub_ex.size != skex->wire_pub_len, return false);
            *rs_pub = c->remote_static_pub_ex;
        } else if (skex->wire_pub_len == duct_noise_key_size) {
            *rs_pub = (duct_view_cu8){ .data = c->remote_static_pub, .size = duct_noise_key_size };
        } else {
            return false;
        }
    }
    return true;
}

duct_zero_regs static duct_noise_hs_t *
s_hs_new_for(noise_engine_t *e, const duct_noise_suite_t *suite_override)
{
    bool init = s_is_init(e);
    duct_view_cu8 ls_priv, ls_pub, rs_pub;
    bool resolved = s_resolve_cfg_keys(e, e->su, init, &ls_priv, &ls_pub, &rs_pub);
    duct_do_if(!resolved, return nullptr);
    size_t spub_len = s_static_pub_len(e->su);
    if (duct_has(e->flags, fl_eng_peer_s) && spub_len != 0u)
        rs_pub = (duct_view_cu8){ .data = s_peer_id(e), .size = spub_len };

    const duct_noise_suite_t *base_suite = e->slot ? &e->slot->entry.suite : &e->cfg->suite;
    auto hs = duct_noise_hs_create_for_suite(
        suite_override ? suite_override : base_suite,
        ls_priv, ls_pub, rs_pub,
        (duct_view_cu8){ .data = s_mask_key(e->cfg), .size = 32u },
        init, (duct_view_u8){});
    duct_do_if(!hs, return nullptr);
    duct_noise_hs_set_psk(hs, e->cfg->psk);
    if (spub_len != 0u && (duct_has(e->flags, fl_eng_peer_s) || init))
        duct_noise_hs_set_ss_cache(hs, s_ss_cache(e), e->su->ss_len, s_peer_id(e), spub_len);
    return hs;
}

static void s_frag_rx_reset(frag_rx_t *r)
{
    duct_del(r->buf);
    *r = (frag_rx_t){};
}

static bool s_hc_init_for(noise_engine_t *e, hs_ctx_t *hc)
{
    if (s_is_dgram(e) && !hc->last) {
        size_t cap = s_hs_frame_max_for(e->su, e->cfg->hello_len, true)
                   + (e->mcfg ? s_mux_hdr_size(e->mcfg) : 0u);
        hc->last = duct_new(uint8_t, cap);
        duct_do_if(!hc->last, return false);
    }
    hc->hs = s_hs_new_for(e, nullptr);
    duct_do_if(!hc->hs, return false);
    hc->state = s_is_init(e) ? hc_i_m2 : hc_r_m1;
    return true;
}

static hs_ctx_t *s_hc_reasm_ensure(noise_engine_t *e)
{
    if (!e->hc)
        e->hc = duct_new(hs_ctx_t);
    return e->hc;
}

static void s_hc_free(noise_engine_t *e)
{
    auto hc = e->hc;
    if (!hc)
        return;
    s_frag_rx_reset(&hc->reasm);
    duct_noise_hs_destroy(hc->hs);
    duct_del(hc->last);
    duct_del(hc);
    e->hc = nullptr;
}

static void s_hc_reasm_drop(noise_engine_t *e)
{
    if (!e->hc)
        return;
    s_frag_rx_reset(&e->hc->reasm);
    if (e->hc->state == hc_reasm_only)
        s_hc_free(e);
}

static size_t s_pdu_len(duct_view_u8 hdr)
{
    auto h = (const uint8_t *)hdr.data;
    size_t body = duct_load_be16(h);
    return body == 0u ? 0u : s_len_prefix + body;
}

static duct_seal_engine_t *s_create(const duct_seal_engine_vtbl_t *self, void *cfg, duct_seal_role_t role);
static duct_seal_engine_t *s_create_dgram(const duct_seal_engine_vtbl_t *self, void *cfg, duct_seal_role_t role);

static bool s_bind_suite_runtime(noise_engine_t *e, const duct_noise_suite_res_t *su,
                                 const s_suite_slot_t *slot)
{
    bool dgram = s_is_dgram(e);
    bool init = s_is_init(e);
    size_t spub_len = s_static_pub_len(su);
    if (e->cfg->n_allowed > 0u && spub_len > 0u) {
        size_t stride = e->cfg->allowed_stride ? e->cfg->allowed_stride : spub_len;
        duct_do_if(!e->cfg->allowed || stride < spub_len, return false);
    }

    size_t hs_cap = s_hs_frame_max_for(su, e->cfg->hello_len, dgram);
    size_t budget = e->base.vtbl->engine_hs_budget ? e->base.vtbl->engine_hs_budget : s_engine_hs_budget;
    duct_do_if(hs_cap > budget, return false);

    e->su   = su;
    e->slot = slot;

    duct_view_cu8 ls_priv, ls_pub, rs_pub;
    bool keys_ok = s_resolve_cfg_keys(e, su, init, &ls_priv, &ls_pub, &rs_pub);
    duct_do_if(!keys_ok, return false);

    if (ls_priv.size != 0u)
        e->flags = duct_or(e->flags, fl_eng_have_ls);
    e->off_exporter = (uint16_t)(spub_len + e->cfg->hello_len);
    e->off_ss_cache = (uint16_t)(e->off_exporter + su->hash_len);

    if (su->fmt.tp_fmt == noise_tp_enc_len2_le) {
        e->flags = duct_or(e->flags, fl_eng_self_frm);
        if (!e->rx_framer) {
            size_t tp_max = s_pdu_ct_max + 2u * su->tag_len;
            e->rx_framer = duct_stream_framer_create(duct_max(hs_cap, tp_max), true);
            duct_do_if(!e->rx_framer, return false);
            e->sf_state = sf_rx_hdr;
        }
    }

    if (init && su->pattern->pre_resp && rs_pub.size == spub_len) {
        memcpy(s_peer_id(e), rs_pub.data, spub_len);
        e->flags = duct_or(e->flags, fl_eng_peer_s);
    }

    if (su->pattern->n_msgs >= 3u) {
        auto hc = s_hc_reasm_ensure(e);
        bool hc_ok = hc && s_hc_init_for(e, hc);
        duct_do_if(!hc_ok, return false);
    } else {
        s_hc_reasm_drop(e);
        e->hs = s_hs_new_for(e, nullptr);
        duct_do_if(!e->hs, return false);
    }

    e->keys = key_handshaking;
    return true;
}

static void s_tbl_release(duct_noise_suite_table_t *tbl)
{
    if (!tbl)
        return;
    uint64_t prev = duct_atomic_fetch(sub, &tbl->life, 1ull, acq_rel);
    assert((prev & s_tbl_hold_mask) > 0u);
    if ((prev & s_tbl_hold_mask) == 1ull)
        duct_del(tbl);
}

duct_zero_regs static void s_destroy(duct_seal_engine_t *eng)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    duct_noise_hs_destroy(e->hs);
    s_hc_free(e);
    duct_noise_transport_destroy(e->tp);
    duct_noise_transport_destroy(e->prev);
    duct_stream_framer_destroy(e->rx_framer);
    s_tbl_release(e->tbl);
    duct_del(e);
}

static inline void s_engine_auto_drop(noise_engine_t **ep)
{
    if (*ep)
        s_destroy(&(*ep)->base);
}

duct_zero_regs static duct_seal_engine_t *
s_create_framed(const duct_seal_engine_vtbl_t *vt, void *cfg, duct_seal_role_t role)
{
    auto c = (const duct_noise_cfg_t *)cfg;
    bool role_ok = duct_seal_role_valid(role);
    duct_do_if(!c || !role_ok, return nullptr);

    bool dgram = vt->retry != nullptr;
    duct_noise_suite_res_t su;
    bool su_ok = duct_noise_suite_resolve(&c->suite, dgram, &su);
    bool warm_ok = su_ok && duct_noise_suite_warm_up(&su);
    duct_do_if(!warm_ok, return nullptr);

    size_t spub_len = s_static_pub_len(&su);
    size_t res_base = duct_align_up(spub_len + c->hello_len + su.hash_len + su.ss_len,
                                    alignof(duct_noise_suite_res_t));
    size_t tail = res_base + sizeof(duct_noise_suite_res_t);

    [[gnu::cleanup(s_engine_auto_drop)]] noise_engine_t *e =
        duct_at(duct_new_secret(noise_engine_t, 1u, alignof(max_align_t), tail));
    duct_do_if(!e, return nullptr);

    e->base.vtbl = vt;
    e->cfg = c;
    if (role == seal_role_initiator)
        e->flags = duct_or(e->flags, fl_eng_initiator);
    if (dgram)
        e->flags = duct_or(e->flags, fl_eng_dgram);

    auto su_dst = (duct_noise_suite_res_t *)(e->slab + res_base);
    *su_dst = su;
    bool bound = s_bind_suite_runtime(e, su_dst, nullptr);
    duct_do_if(!bound, return nullptr);

    return &duct_move(e)->base;
}

static duct_seal_engine_t *s_create(const duct_seal_engine_vtbl_t *self, void *cfg, duct_seal_role_t role)
{
    return s_create_framed(self, cfg, role);
}

static duct_seal_engine_t *s_create_dgram(const duct_seal_engine_vtbl_t *self, void *cfg, duct_seal_role_t role)
{
    return s_create_framed(self, cfg, role);
}

static size_t s_tp_seal_one(const noise_engine_t *e, duct_noise_transport_t *t,
                            const duct_view_u8 *spans, size_t n_spans,
                            size_t pt_len, size_t out_cap, uint8_t *out)
{
    if (e->su->fmt.tp_fmt == noise_tp_enc_len2_le)
        return duct_noise_transport_seal_enc_len2_le(t, spans, n_spans, out_cap, out);
    size_t hdr = s_tp_hdr_size(e);
    size_t body = duct_noise_transport_seal_size_of(t, pt_len);
    duct_do_if(out_cap < hdr + body, return 0u);
    if (hdr)
        duct_store_be16(out, (uint16_t)body);
    size_t got = duct_noise_transport_seal(t, spans, n_spans, body, out + hdr);
    return got == body ? hdr + body : 0u;
}

static void s_mux_build_hdr(const duct_noise_mux_cfg_t *mcfg, uint16_t id, const uint8_t *body,
                            size_t body_len, uint8_t *out_hdr)
{
    if (!mcfg->mask_suite_id) {
        duct_store_be16(out_hdr, id);
        return;
    }
    size_t head = duct_min(body_len, (size_t)16u);
    uint64_t mask = duct_siphash24(mcfg->mux_key, body, head);
    duct_store_be16(out_hdr, id ^ (uint16_t)mask);
    uint8_t mac_in[18]; /* 16B handshake prefix + 2B masked suite_id */
    memcpy(mac_in, body, head);
    memcpy(mac_in + head, out_hdr, 2u);
    uint64_t tag = duct_siphash24(mcfg->mux_key, mac_in, head + 2u);
    duct_sip_put_le64(8u, out_hdr + 2u, tag);
}

static bool s_mux_verify_hdr(const duct_noise_mux_cfg_t *mcfg, const uint8_t *hdr,
                             const uint8_t *body, size_t body_len, uint16_t *out_id)
{
    if (!mcfg->mask_suite_id) {
        *out_id = (uint16_t)duct_load_be16(hdr);
        return true;
    }
    size_t head = duct_min(body_len, (size_t)16u);
    uint8_t mac_in[18]; /* 16B handshake prefix + 2B masked suite_id */
    memcpy(mac_in, body, head);
    memcpy(mac_in + head, hdr, 2u);
    uint8_t want_tag[8]; /* SipHash-2-4 tag */
    duct_sip_put_le64(sizeof want_tag, want_tag,
                      duct_siphash24(mcfg->mux_key, mac_in, head + 2u));
    bool tag_ok = duct_ct_equal(want_tag, hdr + 2u, sizeof want_tag);
    duct_do_if(!tag_ok, return false);
    uint16_t masked_id = (uint16_t)duct_load_be16(hdr);
    uint64_t mask = duct_siphash24(mcfg->mux_key, body, head);
    *out_id = masked_id ^ (uint16_t)mask;
    return true;
}

static size_t s_hs_pad_for(const noise_engine_t *e, size_t room, uint8_t out[static room], size_t lead)
{
    if (e && !s_is_dgram(e) && e->su->fmt.hs_fmt == noise_hs_raw)
        return lead;
    uint32_t draw = 0u;
    duct_discard duct_random_bytes(&draw, sizeof draw);
    size_t n = draw % (room - lead + 1u);
    memset(out + lead, 0, n);
    return lead + n;
}

static size_t s_answer_pad_len(const noise_engine_t *e, const duct_noise_hs_t *hs, size_t msg1_body,
                               size_t cap, uint8_t out[static cap])
{
    size_t m2_min = s_answer_overhead_for(duct_noise_hs_suite(hs));
    size_t room = msg1_body > m2_min ? msg1_body - m2_min : 0u;
    return duct_min(s_hs_pad_for(e, duct_min(cap, duct_noise_hs_pad_max), out, 0u), room);
}

static size_t s_msg1_payload_build(const noise_engine_t *e, size_t cap, uint8_t out[static cap])
{
    size_t lead = e->cfg->hello_len;
    if (lead)
        memcpy(out, e->cfg->hello, lead);
    return s_hs_pad_for(e, cap, out, lead);
}

static void s_frag_key_get(const noise_engine_t *e, uint8_t out_key[static duct_siphash_key_size])
{
    const uint8_t *src = e->mcfg ? e->mcfg->mux_key : s_mask_key(e->cfg);
    memcpy(out_key, src, duct_siphash_key_size);
}

static uint32_t s_frag_meta_mask(const uint8_t key[static duct_siphash_key_size], uint32_t fid)
{
    uint8_t fid_be[4];
    duct_store_be32(fid_be, fid);
    return (uint32_t)duct_siphash24(key, fid_be, sizeof fid_be);
}

static size_t s_frag_ceil_of(const duct_unseal_ctx_t *ctx)
{
    return ctx && ctx->opening_ceiling
         ? duct_min((size_t)ctx->opening_ceiling, s_dgram_frag_mtu_cap)
         : s_dgram_frag_mtu_cap;
}

static inline uint8_t s_frag_stream_byte(const uint8_t len_be[static s_dgram_frag_len_prefix],
                                         const uint8_t *frame, size_t spos)
{
    return spos < s_dgram_frag_len_prefix ? len_be[spos]
                                          : frame[spos - s_dgram_frag_len_prefix];
}

static bool s_frag_sign_and_emit(duct_unseal_ctx_t *ctx,
                                 const uint8_t fkey[static duct_siphash_key_size],
                                 uint32_t fid, uint32_t meta_mask,
                                 uint8_t pkt[static s_dgram_frag_mtu_cap],
                                 uint32_t meta_plain, size_t clen)
{
    duct_store_be32(pkt, fid);
    duct_store_be32(pkt + 4u, meta_plain ^ meta_mask);
    uint64_t tag = duct_siphash24(fkey, pkt, s_dgram_frag_lead_size + clen);
    duct_sip_put_le64(s_dgram_frag_mac_size, pkt + s_dgram_frag_lead_size + clen, tag);
    return ctx->tx_append(ctx, (duct_view_u8){ .data = pkt, .size = s_dgram_frag_hdr_size + clen });
}

static bool s_frag_tx_emit(const noise_engine_t *e, duct_unseal_ctx_t *ctx, size_t frag_ceil,
                           const uint8_t *frame, size_t total)
{
    duct_do_if(frag_ceil < s_dgram_frag_hdr_size + 16u || total > UINT16_MAX, return false);
    size_t chunk_max = frag_ceil - s_dgram_frag_hdr_size;
    size_t stream_len = s_dgram_frag_len_prefix + total;
    size_t k = (stream_len + chunk_max - 1u) / chunk_max;
    duct_do_if(k < 2u || k > s_dgram_frag_max_chunks, return false);

    duct_secret_array(uint8_t, fkey, duct_siphash_key_size);
    s_frag_key_get(e, fkey);
    uint32_t fid = 0u;
    duct_discard duct_random_bytes(&fid, sizeof fid);
    if (fid == 0u)
        fid = 1u;
    uint32_t meta_mask = s_frag_meta_mask(fkey, fid);

    uint8_t len_be[s_dgram_frag_len_prefix];
    duct_store_be16(len_be, (uint16_t)total);

    /* Single MTU-capped working buffer fits within the IPv6-safe datagram ceiling (1232 B). */
    uint8_t pkt[s_dgram_frag_mtu_cap];

    for (size_t idx = 0u; idx < k; ++idx) {
        size_t off = idx * chunk_max;
        size_t clen = duct_min(chunk_max, stream_len - off);
        for (size_t j = 0u; j < clen; ++j)
            pkt[s_dgram_frag_lead_size + j] = s_frag_stream_byte(len_be, frame, off + j);
        uint32_t meta_plain = ((uint32_t)k << 24) | ((uint32_t)idx << 18) | (uint32_t)chunk_max;
        if (!s_frag_sign_and_emit(ctx, fkey, fid, meta_mask, pkt, meta_plain, clen))
            return false;
    }

    memset(pkt + s_dgram_frag_lead_size, 0, chunk_max);
    for (size_t idx = 0u; idx < k; ++idx) {
        size_t off = idx * chunk_max;
        size_t clen = duct_min(chunk_max, stream_len - off);
        for (size_t j = 0u; j < clen; ++j)
            pkt[s_dgram_frag_lead_size + j] ^= s_frag_stream_byte(len_be, frame, off + j);
    }
    uint32_t pmeta = s_dgram_frag_parity_bit | ((uint32_t)k << 24)
                   | ((uint32_t)k << 18) | (uint32_t)chunk_max;
    return s_frag_sign_and_emit(ctx, fkey, fid, meta_mask, pkt, pmeta, chunk_max);
}

static bool s_dgram_hs_tx_emit(const noise_engine_t *e, duct_unseal_ctx_t *ctx,
                               const uint8_t *frame, size_t total)
{
    if (s_is_dgram(e) && e->su) {
        size_t frag_ceil = s_frag_ceil_of(ctx);
        bool allow_frag = e->su->fmt.hs_fmt == noise_hs_dgram_frag || total > s_dgram_frag_mtu_cap;
        if (allow_frag && total > frag_ceil)
            return s_frag_tx_emit(e, ctx, frag_ceil, frame, total);
    }
    return ctx->tx_append(ctx, (duct_view_u8){ .data = (void *)frame, .size = total });
}

duct_zero_regs static bool
s_emit_hs(noise_engine_t *e, duct_noise_hs_t *hs, duct_unseal_ctx_t *ctx,
          duct_view_u8 payload, bool record_last)
{
    bool with_mux = duct_has(e->flags, fl_eng_mux_tx);
    size_t inner_hdr = s_eng_hs_hdr(e);
    size_t mh = with_mux ? s_mux_hdr_size(e->mcfg) : 0u;
    size_t max_msg = s_hs_frame_max_for(e->su, e->cfg->hello_len, s_is_dgram(e));
    size_t cap = max_msg + mh;
    size_t budget = e->base.vtbl->engine_hs_budget ? e->base.vtbl->engine_hs_budget : s_engine_hs_budget;

    duct_secret_array(uint8_t, stk_frame, s_engine_hs_budget);
    duct_auto_del duct_ptr_t(uint8_t) heap_frame = nullptr;
    uint8_t *frame = s_scratch_get(cap, sizeof stk_frame, stk_frame, &heap_frame);
    duct_do_if(!frame, return false);

    size_t len = 0u;
    bool ok = duct_noise_hs_write_step(hs, payload, cap - inner_hdr - mh,
                                       frame + inner_hdr + mh, &len);
    duct_do_if(!ok || len == 0u || inner_hdr + mh + len > budget, return false);

    if (with_mux)
        s_mux_build_hdr(e->mcfg, e->mcfg->client_suite_id, frame + inner_hdr + mh, len,
                        frame + inner_hdr);
    if (inner_hdr)
        duct_store_be16(frame, (uint16_t)(mh + len));

    size_t total = inner_hdr + mh + len;
    if (record_last && e->hc && s_is_dgram(e)) {
        memcpy(duct_at(e->hc->last), frame, total);
        e->hc->last_len = (uint16_t)total;
    }

    bool sent = s_dgram_hs_tx_emit(e, ctx, frame, total);
    if (sent && with_mux)
        e->flags = duct_and(e->flags, duct_not(fl_eng_mux_tx));
    return sent;
}

duct_zero_regs static bool s_offer_msg1(noise_engine_t *e, duct_noise_hs_t *hs,
                                        duct_unseal_ctx_t *ctx, bool record_last)
{
    size_t pay_cap = s_pay_cap(e);
    duct_secret_array(uint8_t, stk_pay, s_payload_stk_cap);
    duct_auto_del duct_ptr_t(uint8_t) heap_pay = nullptr;
    uint8_t *pay = s_scratch_get(pay_cap, sizeof stk_pay, stk_pay, &heap_pay);
    duct_do_if(!pay, return false);
    size_t plen = s_msg1_payload_build(e, pay_cap, pay);
    return s_emit_hs(e, hs, ctx, (duct_view_u8){ .data = pay, .size = plen }, record_last);
}

duct_zero_regs static bool s_answer_hs(noise_engine_t *e, duct_noise_hs_t *hs,
                                       duct_unseal_ctx_t *ctx, size_t msg1_body, bool record_last)
{
    duct_secret_array(uint8_t, pad, duct_noise_hs_pad_max);
    size_t n = s_answer_pad_len(e, hs, msg1_body, sizeof pad, pad);
    return s_emit_hs(e, hs, ctx, (duct_view_u8){ .data = pad, .size = n }, record_last);
}

duct_zero_regs static bool s_confirm(noise_engine_t *e, duct_unseal_ctx_t *ctx)
{
    uint8_t framed[s_len_prefix + 2u + 2u * duct_crypto_max_tag_size + duct_noise_counter_size];
    size_t n = s_tp_seal_one(e, e->tp, nullptr, 0u, 0u, sizeof framed, framed);
    return n > 0u && ctx->tx_append(ctx, (duct_view_u8){ .data = framed, .size = n });
}

static void s_hc_arm(const noise_engine_t *e, duct_unseal_ctx_t *ctx)
{
    if (ctx->arm && s_is_dgram(e) && e->cfg->hs_rto_ms != 0u && e->hc->tries < s_hs_tries)
        duct_discard ctx->arm(ctx, (uint32_t)e->cfg->hs_rto_ms << e->hc->tries);
}

static bool s_opening_put(void *sink, duct_view_u8 bytes)
{
    auto ctx = (duct_unseal_ctx_t *)sink;
    return ctx->tx_append_bare(ctx, bytes);
}

static void s_emit_opening(noise_engine_t *e, duct_unseal_ctx_t *ctx)
{
    auto next = e->cfg->opening_next;
    size_t room = duct_min((size_t)ctx->opening_ceiling, s_pdu_ct_max);
    if (!next || room == 0u || !ctx->tx_append_bare)
        return;
    uint8_t stk[s_opening_stk_cap]; /* small opening packets stay off heap */
    duct_auto_del duct_ptr_t(uint8_t) heap_pkt = nullptr;
    uint8_t *pkt = room <= sizeof stk ? stk : nullptr;
    if (!pkt) {
        heap_pkt = duct_new(uint8_t, room);
        duct_do_if(!heap_pkt, return);
        pkt = duct_at(heap_pkt);
    }
    duct_discard duct_x_opening_emit(next, e->cfg->opening_ctx, pkt, room, s_opening_put, ctx);
}

duct_zero_regs static void s_start(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    bool init = s_is_init(e);
    duct_do_if(!init || !e->su, return);
    s_emit_opening(e, ctx);
    if (e->hc) {
        if (s_offer_msg1(e, e->hc->hs, ctx, true))
            s_hc_arm(e, ctx);
    } else {
        duct_discard s_offer_msg1(e, e->hs, ctx, false);
    }
}

static bool s_peer_allowed(const duct_noise_cfg_t *cfg, const duct_noise_suite_res_t *su,
                           duct_view_cu8 peer)
{
    if (cfg->n_allowed == 0u || !su->static_kex)
        return true;
    size_t stride = cfg->allowed_stride ? cfg->allowed_stride : su->static_kex->wire_pub_len;
    for (unsigned i = 0u; i < cfg->n_allowed; ++i)
        if (duct_ct_equal(cfg->allowed + (size_t)i * stride, peer.data, peer.size))
            return true;
    return false;
}

static bool s_peer_admitted(const duct_noise_cfg_t *cfg, const duct_noise_suite_res_t *su,
                            duct_view_cu8 peer)
{
    if (!s_peer_allowed(cfg, su, peer))
        return false;
    if (cfg->verify_peer_ex)
        return cfg->verify_peer_ex(cfg->verify_ctx, peer);
    if (cfg->verify_peer)
        return peer.size == duct_noise_key_size && cfg->verify_peer(cfg->verify_ctx, peer.data);
    return true;
}

static bool s_accept_remote_static(noise_engine_t *e, duct_view_cu8 remote, bool check_admit)
{
    if (remote.size == 0u)
        return true;
    if (check_admit && !s_peer_admitted(e->cfg, e->su, remote))
        return false;
    memcpy(s_peer_id(e), remote.data, remote.size);
    e->flags = duct_or(e->flags, fl_eng_peer_s);
    return true;
}

duct_zero_regs static bool
s_psk_lookup(const duct_noise_cfg_t *cfg, duct_view_cu8 remote, duct_view_u8 payload,
             uint8_t out[duct_noise_key_size])
{
    if (cfg->peer_psk_ex)
        return cfg->peer_psk_ex(cfg->verify_ctx, remote, payload, out);
    if (cfg->peer_psk)
        return remote.size == duct_noise_key_size
            && cfg->peer_psk(cfg->verify_ctx, remote.data, payload, out);
    memcpy(out, cfg->psk, duct_noise_key_size);
    return true;
}

duct_zero_regs static bool
s_psk_for(const duct_noise_cfg_t *cfg, duct_noise_hs_t *hs, duct_view_cu8 remote, duct_view_u8 payload)
{
    bool has_cb = cfg->peer_psk_ex || cfg->peer_psk;
    duct_do_if(has_cb ? (cfg->hello_len != 0u && payload.size == 0u) : payload.size < cfg->hello_len,
               return false);
    duct_secret_array(uint8_t, psk, duct_noise_key_size);
    if (!s_psk_lookup(cfg, remote, payload, psk))
        return false;
    duct_noise_hs_set_psk(hs, psk);
    return true;
}

static void s_hello_keep(noise_engine_t *e, size_t payload_len, const uint8_t payload[static payload_len])
{
    auto dst = s_peer_id(e) + s_static_pub_len(e->su);
    size_t take = duct_min(payload_len, e->cfg->hello_len);
    memcpy(dst, payload, take);
    memset(dst + take, 0, e->cfg->hello_len - take);
}

duct_zero_regs static duct_result_t s_hs_step(noise_engine_t *e, duct_view_u8 body, duct_unseal_ctx_t *ctx)
{
    size_t spub_len = s_static_pub_len(e->su);
    duct_secret_array(uint8_t, stk_remote, duct_crypto_max_hash_size);
    duct_auto_del duct_ptr_t(uint8_t) heap_remote = nullptr;
    uint8_t *remote = s_scratch_get(spub_len, sizeof stk_remote, stk_remote, &heap_remote);
    duct_do_if(!remote, return rc_no_memory);

    size_t remote_len = 0u;
    if (s_is_init(e)) {
        duct_secret_array(uint8_t, discard, duct_noise_hs_pad_max);
        size_t got = 0u;
        bool ok = duct_noise_hs_read_step(e->hs, body, nullptr, nullptr, spub_len, remote, &remote_len,
                                          sizeof discard, discard, &got);
        bool r_ok = ok && s_accept_remote_static(e, (duct_view_cu8){ remote, remote_len },
                                                 !e->su->pattern->pre_resp);
        duct_do_if(!r_ok, return rc_invalid_arg);
    } else {
        size_t pay_cap = s_pay_cap(e);
        duct_secret_array(uint8_t, stk_pay, s_payload_stk_cap);
        duct_auto_del duct_ptr_t(uint8_t) heap_pay = nullptr;
        uint8_t *payload = s_scratch_get(pay_cap, sizeof stk_pay, stk_pay, &heap_pay);
        duct_do_if(!payload, return rc_no_memory);
        size_t payload_len = 0u;
        bool ok = duct_noise_hs_read_step(e->hs, body, nullptr, nullptr, spub_len, remote, &remote_len,
                                          pay_cap, payload, &payload_len);
        duct_do_if(!ok, return rc_invalid_arg);
        if (remote_len > 0u) {
            duct_view_cu8 rview = { .data = remote, .size = remote_len };
            duct_view_u8  pview = { .data = payload, .size = payload_len };
            bool admitted = s_accept_remote_static(e, rview, true)
                         && s_psk_for(e->cfg, e->hs, rview, pview);
            duct_do_if(!admitted, return rc_invalid_arg);
        }
        s_hello_keep(e, payload_len, payload);
        bool ans_ok = s_answer_hs(e, e->hs, ctx, body.size, false);
        duct_do_if(!ans_ok, return rc_invalid_arg);
    }

    bool split = s_split(e, e->hs, &e->tp)
              && duct_noise_hs_exporter_ex(e->hs, e->su->hash_len, s_exporter(e));
    duct_do_if(!split, return rc_invalid_arg);
    duct_noise_hs_destroy(e->hs);
    e->hs = nullptr;

    bool init = s_is_init(e);
    bool need_confirm = !init && duct_has(e->flags, fl_eng_peer_s) && e->su->pattern->pre_resp;
    e->keys = need_confirm ? key_confirming : key_settled;
    bool conf_ok = !init || s_confirm(e, ctx);
    duct_do_if(!conf_ok, return rc_invalid_arg);
    return rc_ok;
}

duct_zero_regs static bool s_xk_psk_for(void *ctx, duct_view_cu8 remote, uint8_t out[duct_noise_key_size])
{
    auto e = (const noise_engine_t *)ctx;
    if (!s_peer_admitted(e->cfg, e->su, remote))
        return false;
    return s_psk_lookup(e->cfg, remote,
                        (duct_view_u8){ .data = (uint8_t *)s_peer_id_c(e) + s_static_pub_len(e->su),
                                        .size = e->cfg->hello_len },
                        out);
}

static const uint8_t *s_tag_of(const noise_engine_t *e, duct_view_u8 body)
{
    return (const uint8_t *)body.data + body.size - e->su->tag_len;
}

static void s_remember(noise_engine_t *e, duct_view_u8 body)
{
    auto hc = e->hc;
    if (!s_is_dgram(e))
        return;
    hc->seen[hc->seen_n].len = (uint16_t)body.size;
    memcpy(hc->seen[hc->seen_n].tag, s_tag_of(e, body), e->su->tag_len);
    ++hc->seen_n;
}

static bool s_repeat(const noise_engine_t *e, const hs_ctx_t *hc, duct_view_u8 body)
{
    for (unsigned i = 0u; i < hc->seen_n; ++i)
        if (body.size == hc->seen[i].len
            && memcmp(hc->seen[i].tag, s_tag_of(e, body), e->su->tag_len) == 0)
            return true;
    return false;
}

static hc_out_t s_resend(noise_engine_t *e, duct_unseal_ctx_t *ctx)
{
    auto hc = e->hc;
    if (hc->tries < s_hs_tries && hc->last) {
        ++hc->tries;
        duct_discard s_dgram_hs_tx_emit(e, ctx, duct_at(hc->last), hc->last_len);
    }
    return hc_out_ok;
}

static void s_retry(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    if (!e->hc)
        return;
    duct_discard s_resend(e, ctx);
    s_hc_arm(e, ctx);
}

duct_zero_regs static bool s_hc_settle(noise_engine_t *e)
{
    auto hc = e->hc;
    bool ok = s_split(e, hc->hs, &e->tp)
           && duct_noise_hs_exporter_ex(hc->hs, e->su->hash_len, s_exporter(e));
    duct_do_if(!ok, return false);
    duct_noise_hs_destroy(hc->hs);
    hc->hs = nullptr;
    e->keys = key_settled;
    if (s_is_dgram(e)) {
        hc->state = s_is_init(e) ? hc_i_confirm : hc_r_confirm;
        hc->tries = 0u;
    } else {
        s_hc_free(e);
    }
    return true;
}

duct_zero_regs static hc_out_t
s_hc_initiator_m2(noise_engine_t *e, duct_view_u8 body, duct_unseal_ctx_t *ctx)
{
    auto hc = e->hc;
    size_t spub_len = s_static_pub_len(e->su);
    duct_secret_array(uint8_t, stk_remote, duct_crypto_max_hash_size);
    duct_auto_del duct_ptr_t(uint8_t) heap_remote = nullptr;
    uint8_t *remote = s_scratch_get(spub_len, sizeof stk_remote, stk_remote, &heap_remote);
    duct_do_if(!remote, return hc_out_refused);

    size_t remote_len = 0u;
    duct_secret_array(uint8_t, discard, duct_noise_hs_pad_max);
    size_t got = 0u;
    bool ok = duct_noise_hs_read_step(hc->hs, body, nullptr, nullptr, spub_len, remote, &remote_len,
                                      sizeof discard, discard, &got);
    bool r_ok = ok && s_accept_remote_static(e, (duct_view_cu8){ remote, remote_len },
                                             !e->su->pattern->pre_resp);
    duct_do_if(!r_ok, return hc_out_refused);
    s_remember(e, body);

    duct_secret_array(uint8_t, pad, duct_noise_hs_pad_max);
    size_t pad_len = s_hs_pad_for(e, sizeof pad, pad, 0u);
    bool sent = s_emit_hs(e, hc->hs, ctx, (duct_view_u8){ .data = pad, .size = pad_len }, true);
    bool settled = s_hc_settle(e);
    return sent && settled ? hc_out_ok : hc_out_refused;
}

duct_zero_regs static hc_out_t
s_hc_responder_m1(noise_engine_t *e, duct_view_u8 body, duct_unseal_ctx_t *ctx)
{
    auto hc = e->hc;
    auto cfg = e->cfg;
    size_t pay_cap = s_pay_cap(e);
    duct_secret_array(uint8_t, stk_pay, s_payload_stk_cap);
    duct_auto_del duct_ptr_t(uint8_t) heap_pay = nullptr;
    uint8_t *payload = s_scratch_get(pay_cap, sizeof stk_pay, stk_pay, &heap_pay);
    duct_do_if(!payload, return hc_out_refused);

    size_t payload_len = 0u;
    bool ok = duct_noise_hs_read_step(hc->hs, body, nullptr, nullptr, 0u, nullptr, nullptr,
                                      pay_cap, payload, &payload_len);
    duct_do_if(!ok || (cfg->hello_ok ? (cfg->hello_len != 0u && payload_len == 0u)
                                     : payload_len < cfg->hello_len),
               return hc_out_refused);
    bool admitted = !cfg->hello_ok
                 || cfg->hello_ok(cfg->verify_ctx, (duct_view_u8){ .data = payload, .size = payload_len });
    if (!admitted)
        return hc_out_refused;
    s_hello_keep(e, payload_len, payload);
    s_remember(e, body);
    hc->state = hc_r_m3;
    return s_answer_hs(e, hc->hs, ctx, body.size, true) ? hc_out_ok : hc_out_refused;
}

duct_zero_regs static hc_out_t
s_hc_responder_m3(noise_engine_t *e, duct_view_u8 body, duct_unseal_ctx_t *ctx)
{
    if (s_repeat(e, e->hc, body))
        return s_resend(e, ctx);
    size_t spub_len = s_static_pub_len(e->su);
    duct_secret_array(uint8_t, stk_remote, duct_crypto_max_hash_size);
    duct_auto_del duct_ptr_t(uint8_t) heap_remote = nullptr;
    uint8_t *remote = s_scratch_get(spub_len, sizeof stk_remote, stk_remote, &heap_remote);
    duct_do_if(!remote, return hc_out_refused);

    size_t pay_cap = s_pay_cap(e);
    duct_secret_array(uint8_t, stk_pay, s_payload_stk_cap);
    duct_auto_del duct_ptr_t(uint8_t) heap_pay = nullptr;
    uint8_t *payload = s_scratch_get(pay_cap, sizeof stk_pay, stk_pay, &heap_pay);
    duct_do_if(!payload, return hc_out_refused);

    size_t remote_len = 0u, payload_len = 0u;
    bool has_psk = e->su->pattern->has_psk;
    bool ok = duct_noise_hs_read_step(e->hc->hs, body, has_psk ? s_xk_psk_for : nullptr, e,
                                      spub_len, remote, &remote_len,
                                      pay_cap, payload, &payload_len);
    bool r_ok = ok && s_accept_remote_static(e, (duct_view_cu8){ remote, remote_len }, !has_psk);
    duct_do_if(!r_ok, return hc_out_refused);
    s_remember(e, body);
    return s_hc_settle(e) ? hc_out_ok : hc_out_refused;
}

duct_zero_regs static hc_out_t s_hc_step(noise_engine_t *e, duct_view_u8 body, duct_unseal_ctx_t *ctx)
{
    switch (e->hc->state) {
    case hc_reasm_only:
        return hc_out_pass;
    case hc_i_m2:
        return s_hc_initiator_m2(e, body, ctx);
    case hc_r_m1:
        return s_hc_responder_m1(e, body, ctx);
    case hc_r_m3:
        return s_hc_responder_m3(e, body, ctx);
    case hc_i_confirm:
        return s_repeat(e, e->hc, body) ? s_resend(e, ctx) : hc_out_pass;
    case hc_r_confirm:
        return s_repeat(e, e->hc, body) ? hc_out_ok : hc_out_pass;
    }
    duct_unreachable();
}

duct_zero_regs static void s_adopt(noise_engine_t *e, duct_noise_transport_t *fresh)
{
    if (e->keys != key_pending) {
        duct_noise_transport_destroy(e->prev);
        e->prev = e->tp;
        e->tp = nullptr;
    }
    duct_noise_transport_destroy(e->tp);
    e->tp = fresh;
    e->keys = key_pending;
    e->rekey_fails = 0u;
}

duct_zero_regs static void s_promote(noise_engine_t *e)
{
    duct_noise_transport_destroy(e->prev);
    e->prev = nullptr;
    e->keys = key_settled;
    e->rekey_fails = 0u;
}

static bool s_rekey_supported(const noise_engine_t *e)
{
    return e->su && e->su->rekey_pattern
        && duct_has(e->flags, fl_eng_peer_s) && duct_has(e->flags, fl_eng_have_ls);
}

static duct_noise_suite_t s_rekey_suite_of(const noise_engine_t *e)
{
    duct_noise_suite_t rk = e->slot ? e->slot->entry.suite : e->cfg->suite;
    rk.pattern_desc       = e->su->rekey_pattern;
    rk.rekey_pattern_desc = e->su->rekey_pattern;
    return rk;
}

duct_zero_regs static duct_result_t s_rekey_msg1(noise_engine_t *e, duct_view_u8 body, duct_unseal_ctx_t *ctx)
{
    bool init = s_is_init(e);
    bool can_rekey = !init && s_rekey_supported(e);
    duct_do_if(!can_rekey || e->rekey_fails >= s_rekey_fail_cap,
               return rc_invalid_arg);

    duct_noise_suite_t rk = s_rekey_suite_of(e);
    duct_noise_suite_res_t rk_res;
    bool resolved = duct_noise_suite_resolve(&rk, s_is_dgram(e), &rk_res);
    duct_do_if(!resolved, return rc_invalid_arg);

    size_t pay_cap = s_pay_cap(e);
    size_t fixed0 = duct_noise_pattern_msg_fixed_size(&rk_res, 0u);
    size_t lo = fixed0 + ((e->cfg->peer_psk_ex || e->cfg->peer_psk) ? 0u : e->cfg->hello_len),
           hi = fixed0 + pay_cap;
    duct_do_if(body.size < lo || body.size > hi, return rc_invalid_arg);

    auto hs = s_hs_new_for(e, &rk);
    duct_do_if(!hs, return rc_invalid_arg);

    size_t spub_len = s_static_pub_len(e->su);
    duct_secret_array(uint8_t, stk_remote, duct_crypto_max_hash_size);
    duct_auto_del duct_ptr_t(uint8_t) heap_remote = nullptr;
    uint8_t *remote = s_scratch_get(spub_len, sizeof stk_remote, stk_remote, &heap_remote);

    duct_secret_array(uint8_t, stk_pay, s_payload_stk_cap);
    duct_auto_del duct_ptr_t(uint8_t) heap_pay = nullptr;
    uint8_t *payload = s_scratch_get(pay_cap, sizeof stk_pay, stk_pay, &heap_pay);

    size_t remote_len = 0u, payload_len = 0u;
    duct_noise_transport_t *fresh = nullptr;
    bool need_s_check = spub_len != 0u && duct_noise_pattern_has_token(e->su->rekey_pattern, tok_s);
    bool ok = remote && payload
           && duct_noise_hs_read_step(hs, body, nullptr, nullptr, spub_len, remote, &remote_len,
                                      pay_cap, payload, &payload_len)
           && (!need_s_check || (remote_len == spub_len && duct_ct_equal(remote, s_peer_id(e), spub_len)))
           && s_psk_for(e->cfg, hs,
                        (duct_view_cu8){ .data = spub_len ? s_peer_id(e) : nullptr, .size = spub_len },
                        (duct_view_u8){ .data = payload, .size = payload_len })
           && s_answer_hs(e, hs, ctx, body.size, false)
           && s_split(e, hs, &fresh);
    duct_noise_hs_destroy(hs);
    if (!ok) {
        duct_noise_transport_destroy(fresh);
        ++e->rekey_fails;
        return rc_invalid_arg;
    }
    s_adopt(e, fresh);
    return rc_ok;
}

duct_zero_regs static duct_result_t s_rekey_msg2(noise_engine_t *e, duct_view_u8 body)
{
    duct_do_if(!e->hs || e->rekey_fails >= s_rekey_fail_cap, return rc_invalid_arg);
    duct_secret_array(uint8_t, discard, duct_noise_hs_pad_max);
    size_t got = 0u;
    bool authed = duct_noise_hs_read_step(e->hs, body, nullptr, nullptr, 0u, nullptr, nullptr,
                                          sizeof discard, discard, &got);
    duct_do_if(!authed, ++e->rekey_fails; return rc_invalid_arg);
    duct_noise_transport_t *fresh = nullptr;
    bool split = s_split(e, e->hs, &fresh);
    duct_noise_hs_destroy(e->hs);
    e->hs = nullptr;
    duct_do_if(!split, duct_noise_transport_destroy(fresh); return rc_invalid_arg);
    s_adopt(e, fresh);
    return rc_ok;
}

duct_zero_regs static duct_result_t s_rekey(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    e->rekey_fails = 0u;
    bool offerable = s_is_init(e) && s_rekey_supported(e)
                  && (e->keys == key_settled || e->keys == key_offering);
    duct_do_if(!offerable, return rc_ok);
    duct_noise_hs_destroy(e->hs);
    e->hs = nullptr;

    duct_noise_suite_t rk = s_rekey_suite_of(e);
    e->hs = s_hs_new_for(e, &rk);
    duct_do_if(!e->hs, return rc_no_memory);
    if (!s_offer_msg1(e, e->hs, ctx, false)) {
        duct_noise_hs_destroy(e->hs);
        e->hs = nullptr;
        return rc_again;
    }
    e->keys = key_offering;
    return rc_ok;
}

static inline bool s_keys_ready(key_state_t st)
{
    switch (st) {
    case key_settled:
    case key_offering:
    case key_pending:
        return true;
    case key_mux_offer:
    case key_handshaking:
    case key_confirming:
        return false;
    }
    duct_unreachable();
}

static duct_view_u8 s_peer_identity(duct_seal_engine_t *eng)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    if (!s_keys_ready(e->keys) || !duct_has(e->flags, fl_eng_peer_s))
        return (duct_view_u8){};
    return (duct_view_u8){
        .data = s_peer_id(e),
        .size = s_static_pub_len(e->su) + (s_is_init(e) ? 0u : e->cfg->hello_len),
    };
}

duct_zero_regs static bool s_derive(duct_seal_engine_t *eng, const char *label, void *out, size_t len)
{
    const noise_engine_t *e = DUCT_CAST(noise_engine_t, base, eng);
    return e->su && s_keys_ready(e->keys)
        && duct_noise_derive_with(e->su->hash,
                                  (duct_view_cu8){ .data = s_exporter_c(e), .size = e->su->hash_len },
                                  label, len, (uint8_t *)out);
}

static size_t s_unseal_size(duct_seal_engine_t *eng, duct_view_u8 pdu)
{
    const noise_engine_t *e = DUCT_CAST(noise_engine_t, base, eng);
    if (!e->su || !s_keys_ready(e->keys))
        return 0u;
    size_t framed = s_tp_hdr_size(e) + s_tp_overhead(e);
    duct_do_if(pdu.size <= framed, return 0u);
    return pdu.size - framed;
}

static const s_suite_slot_t *s_tbl_find_slot(const duct_noise_suite_table_t *tbl, uint16_t id);

static duct_result_t s_unseal_hs_or_mux(noise_engine_t *e, duct_view_u8 body, duct_unseal_ctx_t *ctx)
{
    if (e->keys == key_mux_offer) {
        size_t mh = s_mux_hdr_size(e->mcfg);
        duct_do_if(body.size <= mh, return rc_invalid_arg);
        auto hdr = (const uint8_t *)body.data;
        uint16_t sid = 0u;
        bool verified = s_mux_verify_hdr(e->mcfg, hdr, hdr + mh, body.size - mh, &sid);
        duct_do_if(!verified, return rc_invalid_arg);

        auto rec = s_tbl_find_slot(e->tbl, sid);
        bool dgram = s_is_dgram(e);
        bool active = rec && duct_atomic_load(&rec->state, acquire) == slot_active;
        duct_do_if(!active || (dgram && !rec->dgram_ok), return rc_invalid_arg);
        const duct_noise_suite_res_t *su = dgram ? &rec->res_dgram : &rec->res_stream;
        bool self_frame = duct_has(e->flags, fl_eng_self_frm);
        duct_do_if(self_frame && su->fmt.tp_fmt != noise_tp_enc_len2_le, return rc_invalid_arg);
        bool bound = s_bind_suite_runtime(e, su, rec);
        duct_do_if(!bound, return rc_invalid_arg);

        body.data = (uint8_t *)body.data + mh;
        body.size -= mh;
    }

    if (e->hc && e->hc->state != hc_reasm_only) {
        switch (s_hc_step(e, body, ctx)) {
        case hc_out_ok:
            return rc_ok;
        case hc_out_refused:
            return rc_invalid_arg;
        case hc_out_pass:
            break;
        }
    }
    if (e->keys == key_handshaking)
        return s_hs_step(e, body, ctx);
    return rc_invalid_arg;
}

static duct_result_t s_unseal_self_hs(noise_engine_t *e, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    sf_rx_state_t save_sf = e->sf_state;
    uint16_t save_plen = e->pending_body_len;
    size_t save_have = duct_stream_framer_have(e->rx_framer);
    size_t consumed = 0u;
    duct_view_cu8 rem = { .data = pdu.data, .size = pdu.size };
    size_t hs_cap = e->keys == key_mux_offer
                  ? e->base.vtbl->engine_hs_budget
                  : s_hs_frame_max_for(e->su, e->cfg->hello_len, false);

    switch (e->sf_state) {
    case sf_rx_hdr:
        size_t got = 0u;
        if (e->keys == key_handshaking && e->su->fmt.hs_fmt == noise_hs_raw) {
            unsigned step = duct_noise_hs_step(e->hc ? e->hc->hs : e->hs);
            size_t fixed = duct_noise_pattern_msg_fixed_size(e->su, step)
                         + (step == 0u ? e->cfg->hello_len : 0u);
            duct_do_if(fixed == 0u || fixed > hs_cap, return rc_invalid_arg);
            e->pending_body_len = (uint16_t)fixed;
            e->sf_state = sf_rx_body;
        } else {
            const uint8_t *hdr_ptr = nullptr;
            got = duct_stream_framer_take(e->rx_framer, rem, s_len_prefix, &hdr_ptr);
            consumed += got;
            rem.data = (const uint8_t *)rem.data + got;
            rem.size -= got;
            if (!hdr_ptr) {
                ctx->stream_consumed = consumed;
                return rc_ok;
            }
            uint16_t hs_len = (uint16_t)duct_load_be16(hdr_ptr);
            duct_stream_framer_clear(e->rx_framer);
            if (hs_cap <= s_len_prefix || hs_len == 0u || hs_len > hs_cap - s_len_prefix) {
                e->sf_state = sf_rx_hdr;
                return rc_invalid_arg;
            }
            e->pending_body_len = hs_len;
            e->sf_state = sf_rx_body;
        }
        [[fallthrough]];
    case sf_rx_body:
        if (rem.size == 0u) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        const uint8_t *bp = nullptr;
        got = duct_stream_framer_take(e->rx_framer, rem, e->pending_body_len, &bp);
        consumed += got;
        if (!bp) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        auto rc = s_unseal_hs_or_mux(e, (duct_view_u8){ .data = (void *)bp, .size = e->pending_body_len }, ctx);
        if (rc == rc_again && save_sf == sf_rx_hdr && save_have == 0u) {
            e->sf_state = sf_rx_hdr;
            e->pending_body_len = save_plen;
            duct_stream_framer_clear(e->rx_framer);
            return rc_again;
        }
        duct_stream_framer_clear(e->rx_framer);
        e->pending_body_len = 0u;
        e->sf_state = sf_rx_hdr;
        if (rc == rc_ok)
            ctx->stream_consumed = consumed;
        return rc;
    default:
        duct_unreachable();
    }
}

static duct_result_t s_unseal_self_tp(noise_engine_t *e, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    size_t consumed = 0u;
    duct_view_cu8 rem = { .data = pdu.data, .size = pdu.size };
    switch (e->sf_state) {
    case sf_rx_hdr:
        const uint8_t *hdr_ptr = nullptr;
        size_t got = duct_stream_framer_take(e->rx_framer, rem, 2u + e->su->tag_len, &hdr_ptr);
        consumed += got;
        rem.data = (const uint8_t *)rem.data + got;
        rem.size -= got;
        if (!hdr_ptr) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        uint16_t body_len = 0u;
        bool hdr_ok = duct_noise_transport_open_len2_le_hdr(e->tp, hdr_ptr, &body_len);
        duct_stream_framer_clear(e->rx_framer);
        duct_do_if(!hdr_ok || body_len < e->su->tag_len
                   || body_len > e->base.vtbl->pdu_ct_max + e->su->tag_len,
                   return rc_invalid_arg);
        e->pending_body_len = body_len;
        e->sf_state = sf_rx_body;
        [[fallthrough]];
    case sf_rx_body:
        if (rem.size == 0u) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        const uint8_t *bp = nullptr;
        got = duct_stream_framer_take(e->rx_framer, rem, e->pending_body_len, &bp);
        consumed += got;
        if (!bp) {
            ctx->stream_consumed = consumed;
            return rc_ok;
        }
        uint16_t blen = e->pending_body_len;
        size_t cap = 0u;
        auto ct = (uint8_t *)ctx->reserve(ctx, &cap);
        size_t out_len = 0u;
        bool ok = duct_noise_transport_open_len2_le_body(e->tp, bp, blen, cap, ct, &out_len);
        duct_stream_framer_clear(e->rx_framer);
        e->pending_body_len = 0u;
        e->sf_state = sf_rx_hdr;
        duct_do_if(!ok, return rc_invalid_arg);
        s_hc_free(e);
        if (e->keys == key_confirming)
            e->keys = key_settled;
        ctx->stream_consumed = consumed;
        return ctx->commit(ctx, out_len) ? rc_ok : rc_invalid_arg;
    default:
        duct_unreachable();
    }
}

static bool s_frag_wire_decode(const noise_engine_t *e, duct_view_u8 pdu, s_frag_pkt_t *out)
{
    duct_do_if(pdu.size <= s_dgram_frag_hdr_size, return false);
    auto raw = (const uint8_t *)pdu.data;
    size_t mac_off = pdu.size - s_dgram_frag_mac_size;

    duct_secret_array(uint8_t, fkey, duct_siphash_key_size);
    s_frag_key_get(e, fkey);
    uint64_t want = duct_siphash24(fkey, raw, mac_off);
    uint8_t want_bytes[s_dgram_frag_mac_size];
    duct_sip_put_le64(sizeof want_bytes, want_bytes, want);
    bool mac_ok = duct_ct_equal(want_bytes, raw + mac_off, sizeof want_bytes);
    duct_do_if(!mac_ok, return false);

    uint32_t fid = duct_load_be32(raw);
    uint32_t meta = duct_load_be32(raw + 4u) ^ s_frag_meta_mask(fkey, fid);
    duct_do_if((meta & s_dgram_frag_rsv_mask) != 0u, return false);

    bool is_parity = (meta & s_dgram_frag_parity_bit) != 0u;
    uint8_t k      = (uint8_t)((meta >> 24) & 0x3Fu);
    uint8_t idx    = (uint8_t)((meta >> 18) & 0x3Fu);
    uint16_t stride = (uint16_t)(meta & 0xFFFFu);
    duct_do_if(k < 2u || k > s_dgram_frag_max_chunks || stride < 16u, return false);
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

static bool s_frag_is_done(const noise_engine_t *e, const s_frag_pkt_t *pkt)
{
    return e->last_done_fid != 0u && pkt->fid == e->last_done_fid;
}

static frag_step_rc_t s_frag_rx_step(noise_engine_t *e, duct_view_u8 body,
                                     duct_view_u8 *out_msg, duct_ptr_t(uint8_t) *out_hold)
{
    s_frag_pkt_t pkt;
    if (!s_frag_wire_decode(e, body, &pkt))
        return frag_step_pass;
    if (s_frag_is_done(e, &pkt))
        return frag_step_yield;

    auto hc = s_hc_reasm_ensure(e);
    duct_do_if(!hc, return frag_step_bad);
    frag_rx_t *r = &hc->reasm;
    size_t budget = e->base.vtbl->engine_hs_budget ? e->base.vtbl->engine_hs_budget : s_engine_hs_budget;

    if (r->state == frag_rx_collect && r->fid != pkt.fid)
        s_frag_rx_reset(r);

    for (;;) {
        switch (r->state) {
        case frag_rx_idle:;
            size_t max_bytes = (size_t)pkt.k * pkt.chunk_stride;
            duct_do_if(max_bytes - s_dgram_frag_len_prefix > budget + pkt.chunk_stride,
                       return frag_step_bad);
            r->buf = duct_new_secret(uint8_t, ((size_t)pkt.k + 1u) * pkt.chunk_stride);
            duct_do_if(!r->buf, return frag_step_bad);
            r->fid          = pkt.fid;
            r->k            = pkt.k;
            r->chunk_stride = pkt.chunk_stride;
            r->got_mask     = 0u;
            r->has_parity   = false;
            r->state        = frag_rx_collect;
            continue;
        case frag_rx_collect:
            if (pkt.k != r->k || pkt.chunk_stride != r->chunk_stride) {
                s_frag_rx_reset(r);
                return frag_step_bad;
            }
            if (pkt.is_parity) {
                if (pkt.chunk_len != r->chunk_stride) {
                    s_frag_rx_reset(r);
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
                    s_frag_rx_reset(r);
                    return frag_step_bad;
                }
                uint32_t bit = UINT32_C(1) << pkt.idx;
                if (!(r->got_mask & bit)) {
                    uint8_t *slot = duct_at(r->buf) + (size_t)pkt.idx * r->chunk_stride;
                    memcpy(slot, pkt.chunk, pkt.chunk_len);
                    if (pkt.chunk_len < r->chunk_stride)
                        memset(slot + pkt.chunk_len, 0, r->chunk_stride - pkt.chunk_len);
                    r->got_mask |= bit;
                }
            }
            unsigned got_n = duct_popcount_u32(r->got_mask);
            if (got_n == r->k) {
                r->state = frag_rx_complete;
                continue;
            }
            if (r->has_parity && got_n == r->k - 1u) {
                r->state = frag_rx_parity;
                continue;
            }
            return frag_step_yield;
        case frag_rx_parity:;
            uint32_t full_mask = r->k == 32u ? UINT32_MAX : ((UINT32_C(1) << r->k) - 1u);
            unsigned miss_idx = duct_ctz_ull(full_mask ^ r->got_mask);
            uint8_t *base = duct_at(r->buf);
            uint8_t *dst  = base + (size_t)miss_idx * r->chunk_stride;
            memcpy(dst, base + (size_t)r->k * r->chunk_stride, r->chunk_stride);
            for (unsigned j = 0u; j < r->k; ++j)
                if (j != miss_idx) {
                    const uint8_t *src = base + (size_t)j * r->chunk_stride;
                    for (size_t b = 0u; b < r->chunk_stride; ++b)
                        dst[b] ^= src[b];
                }
            r->got_mask = full_mask;
            r->state    = frag_rx_complete;
            continue;
        case frag_rx_complete:;
            uint8_t *assembled = duct_at(r->buf);
            uint16_t total_len = duct_load_be16(assembled);
            size_t max_payload = (size_t)r->k * r->chunk_stride;
            if (total_len == 0u || (size_t)total_len + s_dgram_frag_len_prefix > max_payload
                || total_len > budget) {
                s_frag_rx_reset(r);
                return frag_step_bad;
            }
            *out_hold = r->buf;
            r->buf    = nullptr;
            *out_msg  = (duct_view_u8){ .data = assembled + s_dgram_frag_len_prefix, .size = total_len };
            e->last_done_fid = r->fid;
            s_frag_rx_reset(r);
            return frag_step_ready;
        default:
            duct_unreachable();
        }
    }
}

static bool s_unseal_frag_step(noise_engine_t *e, duct_view_u8 *body,
                               duct_ptr_t(uint8_t) *reasm_hold, bool count_rekey_fail,
                               duct_result_t *out_rc)
{
    switch (s_frag_rx_step(e, *body, body, reasm_hold)) {
    case frag_step_yield:
        *out_rc = rc_ok;
        return true;
    case frag_step_bad:
        if (count_rekey_fail)
            ++e->rekey_fails;
        s_hc_reasm_drop(e);
        *out_rc = rc_invalid_arg;
        return true;
    case frag_step_ready:
        s_hc_reasm_drop(e);
        return false;
    case frag_step_pass:
        return false;
    }
    duct_unreachable();
}

static duct_result_t s_unseal(duct_seal_engine_t *eng, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    if (e->rx_framer) {
        duct_do_if(pdu.size == 0u, return rc_invalid_arg);
        return (e->keys == key_mux_offer || e->keys == key_handshaking)
             ? s_unseal_self_hs(e, pdu, ctx)
             : s_unseal_self_tp(e, pdu, ctx);
    }

    size_t hdr = e->base.vtbl->pdu_hdr_size;
    duct_do_if(pdu.size <= hdr, return rc_invalid_arg);
    duct_view_u8 body = { .data = (uint8_t *)pdu.data + hdr, .size = pdu.size - hdr };

    duct_auto_del duct_ptr_t(uint8_t) reasm_hold = nullptr;
    duct_result_t frag_rc = rc_ok;
    switch (e->keys) {
    case key_mux_offer:
    case key_handshaking:
        if (s_is_dgram(e) && s_unseal_frag_step(e, &body, &reasm_hold, false, &frag_rc))
            return frag_rc;
        return s_unseal_hs_or_mux(e, body, ctx);
    case key_confirming:
    case key_settled:
    case key_offering:
    case key_pending:
        break;
    }
    if (e->hc && e->hc->state != hc_reasm_only) {
        switch (s_hc_step(e, body, ctx)) {
        case hc_out_ok:
            return rc_ok;
        case hc_out_refused:
            return rc_invalid_arg;
        case hc_out_pass:
            break;
        }
    }
    if (e->keys == key_settled && s_tx(e)->send_counter >= s_offer_at_messages)
        duct_discard s_rekey(eng, ctx);

    size_t cap = 0u;
    auto ct = (uint8_t *)ctx->reserve(ctx, &cap);
    size_t out_len = 0u;
    bool pending = e->keys == key_pending;
    bool stale = false;
    bool got = duct_noise_transport_unseal_ex(e->tp, body, cap, ct, &out_len, &stale);
    if (got && (pending || e->keys == key_confirming))
        s_promote(e);
    else if (!got && pending) {
        got = duct_noise_transport_unseal_ex(e->prev, body, cap, ct, &out_len, &stale);
        if (got && duct_has(e->tp->flags, fl_tp_replay_started))
            stale = true;
    }
    if (got) {
        e->rekey_fails = 0u;
        ctx->rx_stale = stale;
        if (e->hc && e->hc->state != hc_reasm_only)
            s_hc_free(e);
        return ctx->commit(ctx, out_len) ? rc_ok : rc_invalid_arg;
    }
    if (e->keys == key_confirming) {
        s_frag_pkt_t pkt;
        return s_is_dgram(e) && s_frag_wire_decode(e, body, &pkt) && s_frag_is_done(e, &pkt)
             ? rc_ok : rc_invalid_arg;
    }

    if (s_is_dgram(e) && e->rekey_fails < s_rekey_fail_cap
        && s_unseal_frag_step(e, &body, &reasm_hold, true, &frag_rc))
        return frag_rc;

    switch (e->keys) {
    case key_offering:
        return s_rekey_msg2(e, body);
    case key_settled:
    case key_pending:
        return s_rekey_msg1(e, body, ctx);
    case key_mux_offer:
    case key_handshaking:
    case key_confirming:
        duct_unreachable();
        return rc_invalid_arg;
    }
    return rc_invalid_arg;
}

static size_t s_seal_size(duct_seal_engine_t *eng, size_t ct_len)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    duct_do_if(!e->su || e->keys == key_mux_offer || e->keys == key_handshaking, return 0u);
    uint64_t sent = s_tx(e)->send_counter;
    duct_do_if(sent > duct_noise_seal_counter_max, return 0u);
    size_t pdu_max = e->base.vtbl->pdu_ct_max;
    size_t n = ct_len / pdu_max;
    if (ct_len % pdu_max != 0u || n == 0u)
        ++n;
    return ct_len + n * (s_tp_hdr_size(e) + s_tp_overhead(e));
}

static void s_seal(duct_seal_engine_t *eng, const duct_view_u8 *spans, size_t n_spans, void *dst)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    size_t pdu_max = e->base.vtbl->pdu_ct_max;
    auto out = (uint8_t *)dst;
    size_t total = 0u;
    for (size_t i = 0u; i < n_spans; ++i)
        total += spans[i].size;
    duct_fatal(total == 0u || !e->su);

    duct_view_u8 win_stk[s_seal_stk_spans]; /* bound typical stack window to 16 spans */
    duct_auto_del duct_ptr_t(duct_view_u8) win_heap = nullptr;
    duct_view_u8 *window = n_spans <= s_seal_stk_spans ? win_stk : nullptr;
    if (!window) {
        win_heap = duct_new(duct_view_u8, n_spans);
        duct_fatal(!win_heap);
        window = duct_at(win_heap);
    }

    size_t cap = pdu_max + s_tp_hdr_size(e) + s_tp_overhead(e);
    size_t span_i = 0u, span_off = 0u, remaining = total;
    while (remaining > 0u) {
        size_t chunk = duct_min(remaining, pdu_max), left = chunk, pieces = 0u;
        while (left > 0u) {
            size_t part = duct_min(spans[span_i].size - span_off, left);
            if (part)
                window[pieces++] = (duct_view_u8){ .data = (uint8_t *)spans[span_i].data + span_off,
                                                 .size = part };
            left -= part;
            span_off += part;
            if (span_off == spans[span_i].size) {
                ++span_i;
                span_off = 0u;
            }
        }
        size_t got = s_tp_seal_one(e, s_tx(e), window, pieces, chunk, cap, out);
        duct_fatal(got == 0u);
        out += got;
        remaining -= chunk;
    }
}

#define s_vtbl_common                           \
    .destroy = s_destroy,                       \
    .unseal = s_unseal,                         \
    .unseal_size = s_unseal_size,               \
    .peer_identity = s_peer_identity,           \
    .derive = s_derive,                         \
    .pdu_ct_max = s_pdu_ct_max,                 \
    .engine_hs_budget = s_engine_hs_budget,     \
    .seal_size = s_seal_size,                   \
    .seal = s_seal,                             \
    .start = s_start,                           \
    .rekey = s_rekey

static const duct_seal_engine_vtbl_t s_vtbl = {
    s_vtbl_common,
    .create = s_create,
    .name = "noise",
    .flags = fl_seal_dgram_ok,
    .pdu_hdr_size = s_len_prefix,
    .pdu_len = s_pdu_len,
    .pdu_overhead = s_pdu_overhead,
};

static const duct_seal_engine_vtbl_t s_vtbl_dgram = {
    s_vtbl_common,
    .create = s_create_dgram,
    .name = "noise-dgram",
    .flags = fl_seal_dgram_ok,
    .pdu_overhead = s_pdu_overhead_compact,
    .retry = s_retry,
};

const duct_seal_engine_vtbl_t *duct_noise_vtbl(void)
{
    return &s_vtbl;
}

const duct_seal_engine_vtbl_t *duct_noise_vtbl_dgram(void)
{
    return &s_vtbl_dgram;
}

void duct_noise_vtbl_make(duct_seal_engine_vtbl_t *out, size_t hs_budget)
{
    duct_do_if(!out, return);
    *out = s_vtbl;
    out->engine_hs_budget = hs_budget != 0u ? hs_budget : s_engine_hs_budget;
}

bool duct_noise_vtbl_for_suite(duct_seal_engine_vtbl_t *out, const duct_noise_suite_t *suite,
                               bool dgram, size_t hs_budget)
{
    duct_do_if(!out, return false);
    duct_noise_suite_res_t su;
    bool su_ok = duct_noise_suite_resolve(suite, dgram, &su);
    bool warm_ok = su_ok && duct_noise_suite_warm_up(&su);
    duct_do_if(!warm_ok, return false);
    bool enc_len2 = su.fmt.tp_fmt == noise_tp_enc_len2_le;
    *out = dgram ? s_vtbl_dgram : s_vtbl;
    out->pdu_hdr_size = enc_len2 ? 0u : s_hs_hdr_size(&su, dgram);
    out->pdu_len      = out->pdu_hdr_size ? s_pdu_len : nullptr;
    out->pdu_overhead = enc_len2 ? (2u + 2u * su.tag_len)
                                 : ((size_t)su.counter_size + su.tag_len);
    out->flags        = enc_len2 ? fl_seal_stream_self_frame
                                 : (su.counter_size ? fl_seal_dgram_ok : fl_seal_none);
    size_t min_hs     = s_hs_frame_max_for(&su, 0u, dgram);
    out->engine_hs_budget = hs_budget ? hs_budget : duct_max(s_engine_hs_budget, min_hs);
    return true;
}

static uint32_t s_mux_id_hash(uint16_t id)
{
    return (uint32_t)id * UINT32_C(2654435761);
}

static bool s_tbl_hold_live(duct_noise_suite_table_t *tbl)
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
static void s_tbl_hold_child(duct_noise_suite_table_t *tbl)
{
    uint64_t prev = duct_atomic_fetch(add, &tbl->life, 1ull, relaxed);
    assert((prev & s_tbl_hold_mask) > 0u);
    duct_discard prev;
}

/* Lock-free bank reap: single winner of guard == s_bank_held resets tbl, pushes bank back to
 * Treiber free stack, and releases the table ref. Bank slots are recycled by versioned free_head
 * across swaps, making transient reader observation benign (reader validates live bit + CAS). */
static void s_hub_bank_reap(duct_noise_suite_hub_t *hub, uint32_t idx)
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

static duct_noise_suite_table_t *s_hub_acquire(duct_noise_suite_hub_t *hub)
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

duct_noise_suite_table_t *
duct_noise_suite_table_create(const duct_noise_suite_entry_t *entries, size_t count)
{
    duct_do_if(!entries || count == 0u || count >= s_mux_empty_slot, return nullptr);
    size_t cap = 8u;
    while (cap < count * 2u) {
        duct_do_if(cap > SIZE_MAX / 2u, return nullptr);
        cap *= 2u;
    }
    size_t slots_bytes = 0u, entries_bytes = 0u, total_tail = 0u;
    bool ovf = duct_ckd_mul(&slots_bytes, cap, sizeof(uint16_t))
            || duct_ckd_mul(&entries_bytes, count, sizeof(s_suite_slot_t));
    duct_do_if(ovf, return nullptr);
    size_t slots_padded = duct_align_up(slots_bytes, alignof(s_suite_slot_t));
    ovf = duct_ckd_add(&total_tail, slots_padded, entries_bytes);
    duct_do_if(ovf, return nullptr);

    duct_auto_del auto tbl = duct_at(duct_new(duct_noise_suite_table_t, 1u, alignof(max_align_t), total_tail));
    duct_do_if(!tbl, return nullptr);
    atomic_init(&tbl->life, 1ull);
    tbl->count   = count;
    tbl->cap     = cap;
    tbl->entries = (s_suite_slot_t *)((uint8_t *)tbl->slots + slots_padded);

    for (size_t i = 0u; i < cap; ++i)
        tbl->slots[i] = s_mux_empty_slot;

    size_t mask = cap - 1u;
    for (size_t i = 0u; i < count; ++i) {
        s_suite_slot_t rec = { .entry = entries[i] };
        bool ok = duct_noise_suite_resolve(&entries[i].suite, false, &rec.res_stream)
               && duct_noise_suite_warm_up(&rec.res_stream);
        duct_do_if(!ok, return nullptr);
        if (entries[i].suite.fmt.tp_fmt != noise_tp_enc_len2_le) {
            ok = duct_noise_suite_resolve(&entries[i].suite, true, &rec.res_dgram);
            duct_do_if(!ok, return nullptr);
            rec.dgram_ok = 1u;
            uint16_t ovh_d = (uint16_t)(rec.res_dgram.counter_size + rec.res_dgram.tag_len);
            if (ovh_d > tbl->max_tp_ovh_dgram)
                tbl->max_tp_ovh_dgram = ovh_d;
            uint16_t ovh_s = (uint16_t)(rec.res_stream.counter_size + rec.res_stream.tag_len);
            if (ovh_s > tbl->max_tp_ovh_stream)
                tbl->max_tp_ovh_stream = ovh_s;
        } else {
            uint16_t ovh_sf = (uint16_t)(2u + 2u * rec.res_stream.tag_len);
            if (ovh_sf > tbl->max_tp_ovh_self)
                tbl->max_tp_ovh_self = ovh_sf;
            if (ovh_sf > tbl->max_tp_ovh_stream)
                tbl->max_tp_ovh_stream = ovh_sf;
        }
        tbl->entries[i] = rec;
        atomic_init(&tbl->entries[i].state, slot_active);

        uint16_t spub = (uint16_t)s_static_pub_len(&rec.res_stream);
        if (spub > tbl->max_spub_len) tbl->max_spub_len = spub;
        if (rec.res_stream.hash_len > tbl->max_hash_len) tbl->max_hash_len = rec.res_stream.hash_len;
        if (rec.res_stream.ss_len > tbl->max_ss_len)     tbl->max_ss_len = rec.res_stream.ss_len;
        uint16_t hc = (uint16_t)s_hs_frame_max_for(&rec.res_stream, 0u, false);
        if (hc > tbl->max_hs_cap) tbl->max_hs_cap = hc;

        size_t pos = s_mux_id_hash(entries[i].suite.id) & mask;
        for (;;) {
            uint16_t cur = tbl->slots[pos];
            if (cur == s_mux_empty_slot) {
                tbl->slots[pos] = (uint16_t)i;
                break;
            }
            duct_do_if(tbl->entries[cur].entry.suite.id == entries[i].suite.id, return nullptr);
            pos = (pos + 1u) & mask;
        }
    }
    return duct_move(tbl);
}

void duct_noise_suite_table_destroy(duct_noise_suite_table_t *tbl)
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

static const s_suite_slot_t *s_tbl_find_slot(const duct_noise_suite_table_t *tbl, uint16_t id)
{
    duct_do_if(!tbl || tbl->count == 0u, return nullptr);
    size_t mask = tbl->cap - 1u;
    size_t pos = s_mux_id_hash(id) & mask;
    for (size_t probes = 0u; probes < tbl->cap; ++probes) {
        uint16_t idx = tbl->slots[pos];
        if (idx == s_mux_empty_slot)
            return nullptr;
        if (tbl->entries[idx].entry.suite.id == id)
            return &tbl->entries[idx];
        pos = (pos + 1u) & mask;
    }
    return nullptr;
}

bool duct_noise_suite_table_retire(duct_noise_suite_table_t *tbl, uint16_t id)
{
    auto slot = (s_suite_slot_t *)s_tbl_find_slot(tbl, id);
    duct_do_if(!slot, return false);
    duct_atomic_store(&slot->state, slot_retired, release);
    return true;
}

const duct_noise_suite_entry_t *
duct_noise_suite_table_find(const duct_noise_suite_table_t *tbl, uint16_t id)
{
    auto slot = s_tbl_find_slot(tbl, id);
    return slot ? &slot->entry : nullptr;
}

duct_noise_suite_hub_t *duct_noise_suite_hub_create(duct_noise_suite_table_t *initial)
{
    bool held = s_tbl_hold_live(initial);
    duct_do_if(!held, return nullptr);
    auto hub = duct_new(duct_noise_suite_hub_t);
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

static void s_hub_retire_bank(duct_noise_suite_hub_t *hub, uint32_t old_idx)
{
    if (old_idx == treiber_empty)
        return;
    uint64_t prev = duct_atomic_fetch(and, &hub->banks[old_idx].guard, ~s_bank_live, acq_rel);
    if ((prev & s_bank_cnt_mask) == 0u)
        s_hub_bank_reap(hub, old_idx);
}

bool duct_noise_suite_hub_swap(duct_noise_suite_hub_t *hub, duct_noise_suite_table_t *fresh)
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
void duct_noise_suite_hub_destroy(duct_noise_suite_hub_t *hub)
{
    if (!hub)
        return;
    uint32_t old_idx = duct_atomic_exchange(&hub->active, treiber_empty, acq_rel);
    s_hub_retire_bank(hub, old_idx);
    duct_del(hub);
}

static duct_noise_suite_table_t *s_mux_acquire_table(const duct_noise_mux_cfg_t *mcfg)
{
    if (mcfg->hub)
        return s_hub_acquire(mcfg->hub);
    return s_tbl_hold_live(mcfg->table) ? mcfg->table : nullptr;
}

static duct_seal_engine_t *
s_mux_create_mode(const duct_seal_engine_vtbl_t *vt, void *cfg, duct_seal_role_t role,
                  bool dgram, bool self_frame)
{
    auto mcfg = (const duct_noise_mux_cfg_t *)cfg;
    bool role_ok = duct_seal_role_valid(role);
    duct_do_if(!mcfg || !mcfg->base || (!mcfg->table && !mcfg->hub) || !role_ok, return nullptr);

    duct_noise_suite_table_t *tbl = s_mux_acquire_table(mcfg);
    duct_do_if(!tbl, return nullptr);

    const s_suite_slot_t *init_slot = nullptr;
    size_t tail = 0u;
    if (role == seal_role_initiator) {
        init_slot = s_tbl_find_slot(tbl, mcfg->client_suite_id);
        bool slot_ok = init_slot && duct_atomic_load(&init_slot->state, acquire) == slot_active
                    && (!dgram || init_slot->dgram_ok);
        if (!slot_ok) {
            s_tbl_release(tbl);
            return nullptr;
        }
        const duct_noise_suite_res_t *su = dgram ? &init_slot->res_dgram : &init_slot->res_stream;
        if (self_frame && su->fmt.tp_fmt != noise_tp_enc_len2_le) {
            s_tbl_release(tbl);
            return nullptr;
        }
        tail = s_static_pub_len(su) + mcfg->base->hello_len + su->hash_len + su->ss_len;
    } else {
        tail = tbl->max_spub_len + mcfg->base->hello_len + tbl->max_hash_len + tbl->max_ss_len;
    }

    [[gnu::cleanup(s_engine_auto_drop)]] noise_engine_t *e =
        duct_at(duct_new_secret(noise_engine_t, 1u, alignof(max_align_t), tail));
    if (!e) {
        s_tbl_release(tbl);
        return nullptr;
    }
    e->base.vtbl = vt;
    e->cfg       = mcfg->base;
    e->mcfg      = mcfg;
    e->tbl       = tbl;
    eng_flags_t fl = fl_eng_mux;
    if (role == seal_role_initiator)
        fl = duct_or(fl, fl_eng_initiator, fl_eng_mux_tx);
    if (dgram)
        fl = duct_or(fl, fl_eng_dgram);
    if (self_frame)
        fl = duct_or(fl, fl_eng_self_frm);
    e->flags = fl;

    if (init_slot) {
        const duct_noise_suite_res_t *su = dgram ? &init_slot->res_dgram : &init_slot->res_stream;
        bool bound = s_bind_suite_runtime(e, su, init_slot);
        duct_do_if(!bound, return nullptr);
    } else {
        e->keys = key_mux_offer;
        if (self_frame) {
            size_t fcap = duct_max(vt->engine_hs_budget, (size_t)tbl->max_hs_cap + s_mux_hdr_size(mcfg));
            size_t tp_max = s_pdu_ct_max + 2u * duct_crypto_max_tag_size;
            e->rx_framer = duct_stream_framer_create(duct_max(fcap, tp_max), true);
            duct_do_if(!e->rx_framer, return nullptr);
            e->sf_state = sf_rx_hdr;
        }
    }

    return &duct_move(e)->base;
}

static duct_seal_engine_t *s_mux_create(const duct_seal_engine_vtbl_t *vt, void *cfg, duct_seal_role_t role)
{
    return s_mux_create_mode(vt, cfg, role, false, false);
}

static duct_seal_engine_t *s_mux_create_dgram(const duct_seal_engine_vtbl_t *vt, void *cfg, duct_seal_role_t role)
{
    return s_mux_create_mode(vt, cfg, role, true, false);
}

static duct_seal_engine_t *s_mux_create_self_frame(const duct_seal_engine_vtbl_t *vt, void *cfg, duct_seal_role_t role)
{
    return s_mux_create_mode(vt, cfg, role, false, true);
}

static const duct_seal_engine_vtbl_t s_mux_vtbl = {
    s_vtbl_common,
    .create       = s_mux_create,
    .name         = "noise-mux",
    .flags        = fl_seal_dgram_ok,
    .pdu_hdr_size = s_len_prefix,
    .pdu_len      = s_pdu_len,
    .pdu_overhead = s_pdu_overhead,
};

static const duct_seal_engine_vtbl_t s_mux_vtbl_dgram = {
    s_vtbl_common,
    .create       = s_mux_create_dgram,
    .name         = "noise-mux-dgram",
    .flags        = fl_seal_dgram_ok,
    .pdu_overhead = s_pdu_overhead_compact,
    .retry        = s_retry,
};

static const duct_seal_engine_vtbl_t s_mux_vtbl_self_frame = {
    s_vtbl_common,
    .create       = s_mux_create_self_frame,
    .name         = "noise-mux-self-frame",
    .flags        = fl_seal_stream_self_frame,
    .pdu_overhead = 2u + 2u * duct_crypto_max_tag_size,
};

const duct_seal_engine_vtbl_t *duct_noise_mux_vtbl(void)
{
    return &s_mux_vtbl;
}

const duct_seal_engine_vtbl_t *duct_noise_mux_vtbl_dgram(void)
{
    return &s_mux_vtbl_dgram;
}

const duct_seal_engine_vtbl_t *duct_noise_mux_vtbl_stream_self_frame(void)
{
    return &s_mux_vtbl_self_frame;
}

void duct_noise_mux_vtbl_make(duct_seal_engine_vtbl_t *out,
                              bool dgram, bool self_frame,
                              size_t hs_budget, size_t pdu_overhead)
{
    duct_do_if(!out || (dgram && self_frame), return);
    *out = dgram ? s_mux_vtbl_dgram : (self_frame ? s_mux_vtbl_self_frame : s_mux_vtbl);
    if (hs_budget)
        out->engine_hs_budget = hs_budget;
    if (pdu_overhead)
        out->pdu_overhead = pdu_overhead;
}

bool duct_noise_mux_vtbl_for_table(duct_seal_engine_vtbl_t *out,
                                   const duct_noise_suite_table_t *tbl,
                                   bool dgram, bool self_frame, bool masked,
                                   size_t hs_budget)
{
    duct_do_if(!out || !tbl || (dgram && self_frame), return false);
    size_t ovh = dgram ? tbl->max_tp_ovh_dgram
                       : (self_frame ? tbl->max_tp_ovh_self : tbl->max_tp_ovh_stream);
    duct_do_if(ovh == 0u, return false);
    size_t mux_hdr = masked ? duct_noise_mux_masked_hdr_size : duct_noise_mux_plain_hdr_size;
    size_t min_hs = (size_t)tbl->max_hs_cap + mux_hdr;
    size_t eff_hs = hs_budget ? hs_budget : duct_max(s_engine_hs_budget, min_hs);
    duct_noise_mux_vtbl_make(out, dgram, self_frame, eff_hs, ovh);
    return true;
}
