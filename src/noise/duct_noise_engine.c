/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_noise_internal.h"
#include "duct_core.h"
#include "duct_crypto.h"
#include "duct_dgram_frag.h"
#include "duct_hash.h"
#include "duct_xopening.h"

#include <assert.h>
#include <stddef.h>
#include <string.h>

static constexpr size_t s_len_prefix = 2u;
static constexpr size_t s_pdu_overhead = duct_noise_counter_size + duct_noise_tag_size;
static constexpr size_t s_pdu_overhead_compact = duct_noise_counter_compact_size + duct_noise_tag_size;
static constexpr size_t s_engine_hs_budget = 512u;
static constexpr size_t s_payload_stk_cap = 256u;
static constexpr size_t s_opening_stk_cap = 512u;
static constexpr size_t s_seal_stk_spans = 16u;
static constexpr uint8_t s_hs_tries = 4u;
static constexpr uint64_t s_offer_slack = UINT64_C(1) << 32;
static constexpr uint64_t s_offer_at_messages = duct_noise_seal_counter_max - s_offer_slack;
static constexpr uint8_t  s_rekey_fail_cap = 4u;

static_assert(s_offer_slack < duct_noise_seal_counter_max,
    "the slack is subtracted from the ceiling and must not wrap past it");
static_assert(s_rekey_fail_cap < UINT8_MAX,
    "the budget has to stop the counter short of the wrap that reopens it");

typedef enum : uint8_t {
    key_handshaking = 0u,
    key_confirming,
    key_settled,
    key_offering,
    key_pending,
} key_state_t;

static_assert(sizeof(key_state_t) == sizeof(uint8_t),
    "key_state_t must be 8 bits wide");

typedef enum : uint8_t {
    hc_exchange = 0u,
    hc_confirm,
} hc_state_t;

static_assert(sizeof(hc_state_t) == sizeof(uint8_t),
    "hc_state_t must be 8 bits wide");

typedef enum : uint8_t {
    fl_eng_none          = 0u,
    fl_eng_initiator     = 1u << 0,
    fl_eng_dgram         = 1u << 1,
    fl_eng_peer_s        = 1u << 2,
    fl_eng_have_ls       = 1u << 3,
    fl_eng_rekey_confirm = 1u << 4,
    fl_eng_hs_tx_busy    = 1u << 5,
    fl_eng_hs_as_init    = 1u << 6,
} eng_flags_t;

typedef struct {
    uint32_t len;
    uint8_t  tag[duct_crypto_max_tag_size]; /* AEAD tag ceiling from crypto ABI */
} seen_t;

typedef struct {
    duct_noise_hs_t    *hs;
    duct_ptr_t(uint8_t) last;
    uint32_t            last_len;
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

typedef struct {
    /* CL-0: hot pointers used on steady-state seal/unseal. */
    duct_cacheline_struct(
        struct duct_seal_engine       base;
        duct_noise_transport_t       *tp;
        duct_noise_transport_t       *prev;
        void                         *hs_codec_st;
        const duct_noise_suite_res_t *su;
        const duct_noise_cfg_t       *cfg;
        duct_noise_hs_t              *hs;
        hs_ctx_t                     *hc;
    );
    /* CL-1: cold / handshake scalars; slab holds resident identity, exporter & ss_cache only. */
    duct_cacheline_struct(
        uint32_t                      slab_len;
        key_state_t                   keys;
        eng_flags_t                   flags;
        uint8_t                       rekey_fails;
        uint8_t                       peer_id_mask;
    );
    alignas(16) uint8_t           slab[] duct_counted_by(slab_len);
} noise_engine_t;

static_assert(offsetof(noise_engine_t, hc) + sizeof(void *) <= duct_cacheline_size,
    "noise_engine_t hot pointers must stay inside CL-0");
static_assert(offsetof(noise_engine_t, slab_len) == duct_cacheline_size,
    "noise_engine_t cold scalars must start on CL-1");
static_assert(offsetof(noise_engine_t, slab) == 2u * duct_cacheline_size,
    "noise_engine_t slab must start on CL-2");

#define s_is_init(e)     duct_has((e)->flags, fl_eng_initiator)
#define s_is_dgram(e)    duct_has((e)->flags, fl_eng_dgram)
#define s_is_unframed(e) duct_has((e)->base.vtbl->flags, fl_seal_stream_self_frame)
#define s_hs_is_init(e)  duct_has((e)->flags, fl_eng_hs_as_init)
#define s_active_hs(e)   ((e)->hc ? (e)->hc->hs : (e)->hs)
#define s_pay_cap(e)     ((e)->cfg->hello.size + duct_noise_hs_pad_max)
#define s_spub_len(su)   duct_noise_suite_static_pub_len(su)

static inline size_t s_off_exporter(const noise_engine_t *e)
{
    return s_spub_len(e->su) + e->cfg->hello.size;
}

static inline size_t s_off_ss_cache(const noise_engine_t *e)
{
    return (e->su->rekey.n_msgs == 2u && s_spub_len(e->su) != 0u)
         ? (s_off_exporter(e) + e->su->hash_len)
         : 0u;
}

static inline uint8_t *s_peer_id(noise_engine_t *e)                { return e->slab; }
static inline uint8_t *s_ss_cache(noise_engine_t *e)               { return e->slab + s_off_ss_cache(e); }
static inline uint8_t *s_exporter(noise_engine_t *e)               { return e->slab + s_off_exporter(e); }
static inline const uint8_t *s_peer_id_c(const noise_engine_t *e)  { return e->slab; }
static inline const uint8_t *s_exporter_c(const noise_engine_t *e) { return e->slab + s_off_exporter(e); }

static size_t s_max_body_for_prog(const duct_noise_suite_res_t *su,
                                  const duct_noise_prog_res_t *prog)
{
    size_t max_body = 0u;
    for (unsigned m = 0u; m < prog->n_msgs; ++m)
        max_body = duct_max(max_body, duct_noise_prog_msg_size_for(su, prog, m));
    return max_body;
}

static size_t s_hs_body_max_for(const duct_noise_suite_res_t *su, size_t hello_len)
{
    size_t max_body = duct_max(s_max_body_for_prog(su, &su->primary),
                               s_max_body_for_prog(su, &su->rekey));
    return max_body + hello_len + duct_noise_hs_pad_max;
}

static duct_noise_transport_t *s_tx(noise_engine_t *e)
{
    return e->keys == key_pending && !s_hs_is_init(e) ? e->prev : e->tp;
}

static duct_view_cu8 s_cfg_psk_view(const duct_noise_cfg_t *cfg, size_t psk_len)
{
    if (cfg->psk.size != 0u)
        return cfg->psk;
    if (psk_len > 0u && psk_len <= duct_noise_max_psk_len) {
        static const uint8_t zero[duct_noise_max_psk_len]; /* default all-zero PSK up to suite psk_len */
        return (duct_view_cu8){ .data = zero, .size = psk_len };
    }
    return (duct_view_cu8){};
}

duct_zero_regs static bool s_bytes_zero(size_t n, const uint8_t p[static n])
{
    uint8_t acc = 0u;
    for (size_t i = 0u; i < n; ++i)
        acc |= p[i];
    return acc == 0u;
}

duct_zero_regs static duct_view_cu8 s_mask_key(const duct_noise_cfg_t *cfg)
{
    if (cfg->wire_key.data && cfg->wire_key.size != 0u
        && !s_bytes_zero(cfg->wire_key.size, cfg->wire_key.data))
        return cfg->wire_key;
    if (cfg->n_psks > 0u && cfg->psks && cfg->psks[0].size != 0u)
        return cfg->psks[0];
    if (cfg->psk.size != 0u)
        return cfg->psk;
    static const uint8_t zero[duct_noise_key_size]; /* all-zero fallback mask key */
    return (duct_view_cu8){ .data = zero, .size = sizeof zero };
}

static bool s_resolve_cfg_keys(const noise_engine_t *e, const duct_noise_suite_res_t *su,
                               duct_noise_static_slot_t out[static duct_noise_max_kex_slots],
                               size_t *out_n)
{
    auto c = e->cfg;
    *out_n = 0u;
    if (su->n_static_slots == 0u || c->n_static_slots == 0u)
        return true;
    duct_do_if(!c->static_slots || c->n_static_slots > duct_noise_max_kex_slots, return false);
    size_t n = duct_min(c->n_static_slots, (size_t)su->n_static_slots);
    for (size_t i = 0u; i < n; ++i)
        out[i] = c->static_slots[i];
    *out_n = n;
    return true;
}

duct_zero_regs static duct_noise_hs_t *
s_hs_new_for(noise_engine_t *e, const duct_noise_suite_res_t *su, bool hs_init)
{
    bool is_rekey = su != e->su;
    duct_noise_static_slot_t statics[duct_noise_max_kex_slots] = {};
    size_t n_statics = 0u;
    bool resolved = s_resolve_cfg_keys(e, su, statics, &n_statics);
    duct_do_if(!resolved, return nullptr);

    size_t spub_len = s_spub_len(e->su);
    if (duct_has(e->flags, fl_eng_peer_s) && spub_len != 0u) {
        size_t off = 0u, sj = 0u;
        for (uint8_t i = 0u; i < e->su->n_slots && sj < n_statics; ++i) {
            if (!duct_has(e->su->slot_flags[i], fl_nslot_static))
                continue;
            size_t wlen = duct_noise_res_slot_pub_len(e->su, i);
            if (duct_has(e->peer_id_mask, duct_noise_slot_bit(i)))
                statics[sj].remote_pub = (duct_view_cu8){ .data = s_peer_id(e) + off, .size = wlen };
            off += wlen;
            ++sj;
        }
    }

    duct_view_cu8 psks[duct_noise_max_psk_slots] = {};
    uint8_t zero_dyn_psk[duct_noise_max_psk_len] = {};
    duct_secret_array(uint8_t, chained_psk, duct_noise_max_psk_len);
    size_t n_psks = 0u;
    if (e->cfg->n_psks > 0u) {
        duct_do_if(!e->cfg->psks || e->cfg->n_psks > su->n_psk_slots, return nullptr);
        n_psks = e->cfg->n_psks;
        for (size_t i = 0u; i < n_psks; ++i)
            psks[i] = e->cfg->psks[i];
    } else {
        psks[0] = s_cfg_psk_view(e->cfg, su->psk_lens[0]);
        if (!hs_init && psks[0].size == 0u && e->cfg->peer_psk != nullptr)
            psks[0] = (duct_view_cu8){ .data = zero_dyn_psk, .size = su->psk_lens[0] };
        n_psks = psks[0].data != nullptr ? 1u : 0u;
    }

    if (is_rekey && duct_has(e->su->rekey_flags, fl_rekey_chain_exporter)) {
        uint8_t last = (uint8_t)(su->n_psk_slots - 1u);
        size_t clen = su->psk_lens[last];
        bool derived = duct_noise_derive(e->su->hash,
            (duct_view_cu8){ .data = s_exporter_c(e), .size = e->su->hash_len },
            "rekey-chain", (duct_view_u8){ .data = chained_psk, .size = clen });
        duct_do_if(!derived, return nullptr);
        psks[last] = (duct_view_cu8){ .data = chained_psk, .size = clen };
        if (n_psks <= last)
            n_psks = (size_t)last + 1u;
    }

    duct_view_cu8 mkey = s_mask_key(e->cfg);
    auto hs = duct_noise_hs_create_for_suite(su, n_statics, statics, n_psks, psks,
                                             mkey, hs_init, (duct_view_cu8){});
    duct_do_if(!hs, return nullptr);
    if (spub_len != 0u && e->su->rekey.n_msgs == 2u && (duct_has(e->flags, fl_eng_peer_s) || hs_init))
        duct_noise_hs_set_ss_cache(hs, s_ss_cache(e), su->ss_len, s_peer_id(e), spub_len);
    return hs;
}

static void s_hs_clear_active(noise_engine_t *e)
{
    duct_noise_hs_destroy(s_active_hs(e));
    if (e->hc)
        e->hc->hs = nullptr;
    e->hs = nullptr;
}

static bool s_hc_attach(noise_engine_t *e, hs_ctx_t *hc, duct_noise_hs_t *hs)
{
    if (s_is_dgram(e) && !hc->last) {
        hc->last = duct_new(uint8_t, s_hs_body_max_for(e->su, e->cfg->hello.size));
        duct_do_if(!hc->last, return false);
    }
    hc->last_len = 0u;
    hc->seen[0] = (seen_t){};
    hc->seen[1] = (seen_t){};
    hc->seen_n = 0u;
    hc->tries = 0u;
    hc->hs = hs;
    hc->state = hc_exchange;
    return true;
}

static bool s_hc_open(noise_engine_t *e, duct_noise_hs_t *hs)
{
    if (!e->hc)
        e->hc = duct_new(hs_ctx_t);
    duct_do_if(!e->hc || !s_hc_attach(e, e->hc, hs), duct_noise_hs_destroy(hs); return false);
    return true;
}

static void s_hc_free(noise_engine_t *e)
{
    auto hc = e->hc;
    if (!hc)
        return;
    duct_noise_hs_destroy(hc->hs);
    duct_del(hc->last);
    duct_del(hc);
    e->hc = nullptr;
}

static size_t s_pdu_len(duct_view_u8 hdr)
{
    size_t body = duct_load_be16(hdr.data);
    return body ? s_len_prefix + body : 0u;
}

static void s_frag_key_get(const noise_engine_t *e, uint8_t out_key[static duct_dgram_frag_key_size])
{
    duct_view_cu8 mk = s_mask_key(e->cfg);
    size_t n = mk.data ? duct_min(mk.size, duct_dgram_frag_key_size) : 0u;
    if (n)
        memcpy(out_key, mk.data, n);
    if (n < duct_dgram_frag_key_size)
        memset(out_key + n, 0, duct_dgram_frag_key_size - n);
}

static void s_codec_reset(noise_engine_t *e, bool release)
{
    if (e->hs_codec_st && e->su && e->su->fmt.hs_codec->reset)
        e->su->fmt.hs_codec->reset(e->hs_codec_st, release);
    e->flags = duct_and(e->flags, duct_not(fl_eng_hs_tx_busy));
}

static bool s_bind_suite_runtime(noise_engine_t *e, const duct_noise_suite_res_t *su)
{
    bool dgram = s_is_dgram(e);
    bool init = s_is_init(e);
    size_t spub_len = s_spub_len(su);
    duct_do_if(su->primary.n_msgs < 1u, return false);
    if (e->cfg->n_allowed > 0u && spub_len > 0u) {
        size_t stride = e->cfg->allowed_stride ? e->cfg->allowed_stride : spub_len;
        duct_do_if(!e->cfg->allowed || stride < spub_len, return false);
    }

    auto hc_vt = su->fmt.hs_codec;
    size_t step_need = 0u;
    size_t hs_wire = hc_vt->wire_max(hc_vt, s_hs_body_max_for(su, e->cfg->hello.size), &step_need);
    size_t budget = e->base.vtbl->engine_hs_budget ? e->base.vtbl->engine_hs_budget : s_engine_hs_budget;
    /* dgram: frag header + at least 16B fragment body; stream: 2B length prefix + 2B minimal chunk body */
    size_t min_step = dgram ? (duct_dgram_frag_hdr_size + 16u) : (s_len_prefix + 2u);
    duct_do_if(e->base.vtbl->tx_flush != nullptr ? budget < min_step : hs_wire > budget, return false);

    e->su = su;
    if (hc_vt->state_bytes != 0u) {
        e->hs_codec_st = duct_at(duct_new_secret(uint8_t, 1u, alignof(max_align_t), hc_vt->state_bytes));
        duct_do_if(!e->hs_codec_st, return false);
    }

    duct_noise_static_slot_t statics[duct_noise_max_kex_slots] = {};
    size_t n_statics = 0u;
    bool keys_ok = s_resolve_cfg_keys(e, su, statics, &n_statics);
    duct_do_if(!keys_ok, return false);

    for (size_t i = 0u; i < n_statics; ++i)
        if (statics[i].priv.data != nullptr && statics[i].priv.size != 0u)
            e->flags = duct_or(e->flags, fl_eng_have_ls);

    if (su->n_static_slots > 0u && spub_len != 0u) {
        size_t off = 0u, sj = 0u;
        bool all_ok = true;
        uint8_t req_mask = init ? su->primary.pre_resp_mask : su->primary.pre_init_mask;
        for (uint8_t i = 0u; i < su->n_slots && all_ok; ++i) {
            if (!duct_has(su->slot_flags[i], fl_nslot_static))
                continue;
            size_t wlen = duct_noise_res_slot_pub_len(su, i);
            uint8_t sbit = duct_noise_slot_bit(i);
            bool have_rem = sj < n_statics && statics[sj].remote_pub.size == wlen;
            if (duct_has(req_mask, sbit) && !have_rem) {
                all_ok = false;
            } else if (have_rem) {
                memcpy(s_peer_id(e) + off, statics[sj].remote_pub.data, wlen);
                e->peer_id_mask = duct_or(e->peer_id_mask, sbit);
            }
            off += wlen;
            ++sj;
        }
        duct_do_if(!all_ok || off != spub_len, return false);
        if (e->peer_id_mask != 0u)
            e->flags = duct_or(e->flags, fl_eng_peer_s);
    }

    if (init)
        e->flags = duct_or(e->flags, fl_eng_hs_as_init);

    auto hs = s_hs_new_for(e, e->su, init);
    duct_do_if(!hs, return false);
    if (dgram)
        return s_hc_open(e, hs);
    e->hs = hs;
    return true;
}

duct_zero_regs static void s_destroy(duct_seal_engine_t *eng)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    duct_noise_hs_destroy(e->hs);
    s_hc_free(e);
    duct_noise_transport_destroy(e->tp);
    duct_noise_transport_destroy(e->prev);
    s_codec_reset(e, true);
    duct_del(e->hs_codec_st);
    duct_del(e);
}

static inline void s_engine_auto_drop(noise_engine_t **ep)
{
    if (*ep)
        s_destroy(&(*ep)->base);
}

duct_zero_regs static duct_seal_engine_t *
s_create_with_framing(const duct_seal_engine_vtbl_t *vt, void *cfg, duct_seal_role_t role,
                      duct_seal_framing_t framing)
{
    auto c = (const duct_noise_cfg_t *)cfg;
    bool role_ok = duct_seal_role_valid(role);
    duct_do_if(!c || !role_ok, return nullptr);

    bool dgram = framing == seal_framing_datagram;
    duct_noise_suite_res_t su;
    if (c->resolved) {
        memcpy(&su, c->resolved->words, sizeof su);
        duct_do_if(su.resolved_framing != framing, return nullptr);
    } else {
        bool su_ok = duct_noise_suite_resolve(&c->suite, framing, &su);
        bool warm_ok = su_ok && duct_noise_suite_warm_up(&su);
        duct_do_if(!warm_ok, return nullptr);
    }

    size_t spub_len = s_spub_len(&su);
    size_t ss_reserve = (su.rekey.n_msgs == 2u && spub_len != 0u) ? su.ss_len : 0u;
    size_t slab_base = 0u, tail = 0u;
    bool slab_ovf = duct_ckd_add(&slab_base, spub_len, c->hello.size)
                 || duct_ckd_add(&slab_base, slab_base, su.hash_len)
                 || duct_ckd_add(&slab_base, slab_base, ss_reserve);
    duct_do_if(slab_ovf, return nullptr);
    size_t res_base = duct_align_up(slab_base, alignof(duct_noise_suite_res_t));
    bool tail_ovf = duct_ckd_add(&tail, res_base, sizeof(duct_noise_suite_res_t));
    duct_do_if(tail_ovf || tail > UINT32_MAX, return nullptr);

    [[gnu::cleanup(s_engine_auto_drop)]] noise_engine_t *e =
        duct_at(duct_new_secret(noise_engine_t, 1u, alignof(noise_engine_t), tail));
    duct_do_if(!e, return nullptr);

    e->slab_len = (uint32_t)tail;
    e->base.vtbl = vt;
    e->cfg = c;
    e->keys = key_handshaking;
    if (role == seal_role_initiator)
        e->flags = duct_or(e->flags, fl_eng_initiator);
    if (dgram)
        e->flags = duct_or(e->flags, fl_eng_dgram);

    auto su_dst = (duct_noise_suite_res_t *)(e->slab + res_base);
    *su_dst = su;
    bool bound = s_bind_suite_runtime(e, su_dst);
    duct_do_if(!bound, return nullptr);

    return &duct_move(e)->base;
}

static duct_seal_engine_t *
s_create_stream(const duct_seal_engine_vtbl_t *vt, void *cfg, duct_seal_role_t role)
{
    return s_create_with_framing(vt, cfg, role, seal_framing_stream);
}

static duct_seal_engine_t *
s_create_dgram(const duct_seal_engine_vtbl_t *vt, void *cfg, duct_seal_role_t role)
{
    return s_create_with_framing(vt, cfg, role, seal_framing_datagram);
}

static size_t s_hs_pad_for(const noise_engine_t *e, size_t room, uint8_t out[static room], size_t lead)
{
    if (!s_is_dgram(e) && duct_has(e->su->fmt.hs_codec->flags, fl_hs_codec_fixed_rx_len))
        return lead;
    uint32_t draw = 0u;
    duct_discard duct_random_bytes(&draw, sizeof draw);
    size_t n = draw % (room - lead + 1u);
    memset(out + lead, 0, n);
    return lead + n;
}

static size_t s_msg1_payload_build(const noise_engine_t *e, size_t cap, uint8_t out[static cap])
{
    size_t lead = e->cfg->hello.size;
    if (lead)
        memcpy(out, e->cfg->hello.data, lead);
    return s_hs_pad_for(e, cap, out, lead);
}

static bool s_hs_tx_emit(noise_engine_t *e, duct_unseal_ctx_t *ctx,
                         duct_view_cu8 msg, bool record_last)
{
    if (record_last && e->hc && s_is_dgram(e)) {
        memcpy(duct_at(e->hc->last), msg.data, msg.size);
        e->hc->last_len = (uint32_t)msg.size;
    }

    auto hc_vt = e->su->fmt.hs_codec;
    size_t budget = e->base.vtbl->engine_hs_budget ? e->base.vtbl->engine_hs_budget : s_engine_hs_budget;
    duct_secret_array(uint8_t, fkey, duct_dgram_frag_key_size);
    s_frag_key_get(e, fkey);

    duct_result_t trc = hc_vt->tx_step(e->hs_codec_st, ctx, budget, msg,
                                       (duct_view_cu8){ .data = fkey, .size = sizeof fkey });
    switch (trc) {
    case rc_ok:
        e->flags = duct_and(e->flags, duct_not(fl_eng_hs_tx_busy));
        return true;
    case rc_again:
        if (e->base.vtbl->tx_flush != nullptr) {
            e->flags = duct_or(e->flags, fl_eng_hs_tx_busy);
            ctx->tx_more = true;
            return true;
        }
        break;
    default:
        break;
    }
    s_codec_reset(e, false);
    return false;
}

duct_zero_regs static bool
s_emit_hs(noise_engine_t *e, duct_noise_hs_t *hs, duct_unseal_ctx_t *ctx,
          duct_view_u8 payload, const duct_noise_read_policy_t *pol, bool record_last)
{
    size_t cap = s_hs_body_max_for(e->su, e->cfg->hello.size);
    duct_secret_array(uint8_t, stk_msg, s_engine_hs_budget);
    duct_auto_del duct_ptr_t(uint8_t) heap_msg = nullptr;
    uint8_t *msg = duct_secret_scratch(cap, sizeof stk_msg, stk_msg, &heap_msg);
    duct_do_if(!msg, return false);

    size_t len = 0u;
    bool ok = duct_noise_hs_write_step_with_policy(hs, (duct_view_cu8){ payload.data, payload.size },
                                                   pol, (duct_view_u8){ msg, cap }, &len);
    size_t step_need = 0u;
    size_t wire = e->su->fmt.hs_codec->wire_max(e->su->fmt.hs_codec, len, &step_need);
    size_t budget = e->base.vtbl->engine_hs_budget ? e->base.vtbl->engine_hs_budget : s_engine_hs_budget;
    bool need_flush = e->base.vtbl->tx_flush != nullptr
                   || duct_has(e->su->fmt.hs_codec->flags, fl_hs_codec_dgram_ok);
    duct_do_if(!ok || len == 0u || (!need_flush && wire > budget), return false);

    return s_hs_tx_emit(e, ctx, (duct_view_cu8){ .data = msg, .size = len }, record_last);
}

duct_zero_regs static bool s_offer_msg1(noise_engine_t *e, duct_noise_hs_t *hs,
                                        duct_unseal_ctx_t *ctx, bool record_last)
{
    size_t pay_cap = s_pay_cap(e);
    duct_secret_array(uint8_t, stk_pay, s_payload_stk_cap);
    duct_auto_del duct_ptr_t(uint8_t) heap_pay = nullptr;
    uint8_t *pay = duct_secret_scratch(pay_cap, sizeof stk_pay, stk_pay, &heap_pay);
    duct_do_if(!pay, return false);
    size_t plen = s_msg1_payload_build(e, pay_cap, pay);
    return s_emit_hs(e, hs, ctx, (duct_view_u8){ .data = pay, .size = plen }, nullptr, record_last);
}

duct_zero_regs static bool
s_answer_hs(noise_engine_t *e, duct_noise_hs_t *hs, duct_unseal_ctx_t *ctx,
            size_t msg1_body, const duct_noise_read_policy_t *pol, bool record_last)
{
    auto hsu = duct_noise_hs_suite(hs);
    size_t m2_min = duct_noise_prog_msg_max_size(hsu, 1u);
    size_t room = msg1_body > m2_min ? msg1_body - m2_min : 0u;
    duct_secret_array(uint8_t, pad, duct_noise_hs_pad_max);
    size_t n = duct_min(s_hs_pad_for(e, sizeof pad, pad, 0u), room);
    return s_emit_hs(e, hs, ctx, (duct_view_u8){ .data = pad, .size = n }, pol, record_last);
}

static constexpr size_t s_confirm_stk_cap = 128u; /* avoids heap alloc for built-in confirm PDU sizes */

duct_zero_regs static bool s_confirm(noise_engine_t *e, duct_unseal_ctx_t *ctx)
{
    auto tc = e->su->fmt.tp_codec;
    size_t ovh = tc->overhead(tc, e->su->tag_len);
    size_t cap = 0u;
    bool ovf = duct_ckd_add(&cap, tc->hdr_size, ovh);
    duct_do_if(ovf || cap == 0u, return false);
    uint8_t stk[s_confirm_stk_cap]; /* fast stack scratch for empty confirm frame before heap fallback */
    duct_auto_del duct_ptr_t(uint8_t) heap = nullptr;
    uint8_t *buf = duct_secret_scratch(cap, sizeof stk, stk, &heap);
    duct_do_if(!buf, return false);
    size_t n = tc->seal(tc, e->tp, nullptr, 0u, (duct_view_u8){ buf, cap });
    return n > 0u && ctx->tx_append(ctx, (duct_view_u8){ .data = buf, .size = n });
}

static void s_hc_arm(const noise_engine_t *e, duct_unseal_ctx_t *ctx)
{
    if (!ctx || !ctx->arm || !s_is_dgram(e) || e->cfg->hs_rto_ms == 0u || !e->hc)
        return;
    bool rekey_final = e->keys != key_handshaking && e->hc->state == hc_exchange;
    if (e->hc->tries < s_hs_tries || (rekey_final && e->hc->tries == s_hs_tries))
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
    size_t room = duct_min((size_t)ctx->opening_ceiling, duct_noise_pdu_ct_max);
    if (!next || room == 0u || !ctx->tx_append_bare)
        return;
    uint8_t stk[s_opening_stk_cap]; /* small opening packets stay off heap */
    duct_auto_del duct_ptr_t(uint8_t) heap_pkt = nullptr;
    uint8_t *pkt = duct_secret_scratch(room, sizeof stk, stk, &heap_pkt);
    duct_do_if(!pkt, return);
    duct_discard duct_x_opening_emit(next, e->cfg->opening_ctx,
                                     (duct_view_u8){ .data = pkt, .size = room }, s_opening_put, ctx);
}

static hc_out_t s_hs_settle(noise_engine_t *e, duct_noise_hs_t *hs, duct_unseal_ctx_t *ctx);

duct_zero_regs static void s_start(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    bool init = s_is_init(e);
    duct_do_if(!init, return);
    s_emit_opening(e, ctx);
    duct_noise_hs_t *hs = s_active_hs(e);
    bool sent = hs != nullptr && s_offer_msg1(e, hs, ctx, e->hc != nullptr);
    if (sent && e->su->primary.n_msgs == 1u) {
        duct_discard s_hs_settle(e, hs, ctx);
    } else if (sent && e->hc) {
        s_hc_arm(e, ctx);
    }
}

static bool s_peer_admitted(const duct_noise_cfg_t *cfg, const duct_noise_suite_res_t *su,
                            duct_view_cu8 peer)
{
    size_t spub_len = s_spub_len(su);
    if (cfg->n_allowed > 0u && spub_len > 0u) {
        duct_do_if(peer.size != spub_len, return false);
        size_t stride = cfg->allowed_stride ? cfg->allowed_stride : spub_len;
        bool found = false;
        for (unsigned i = 0u; i < cfg->n_allowed && !found; ++i)
            found = duct_ct_equal(cfg->allowed + (size_t)i * stride, peer.data, peer.size);
        duct_do_if(!found, return false);
    }
    return !cfg->verify_peer || cfg->verify_peer(cfg->verify_ctx, peer);
}

duct_zero_regs static bool
s_remote_slot_sync(noise_engine_t *e, uint8_t mask, const uint8_t *buf, size_t len, bool verify_only)
{
    size_t spub_off = 0u, buf_off = 0u;
    for (uint8_t i = 0u; i < e->su->n_slots; ++i) {
        if (!duct_has(e->su->slot_flags[i], fl_nslot_static))
            continue;
        size_t wlen = duct_noise_res_slot_pub_len(e->su, i);
        uint8_t sbit = duct_noise_slot_bit(i);
        if (duct_has(mask, sbit)) {
            duct_do_if(buf_off + wlen > len, return false);
            if (verify_only) {
                bool eq = duct_has(e->peer_id_mask, sbit)
                       && duct_ct_equal(s_peer_id(e) + spub_off, buf + buf_off, wlen);
                duct_do_if(!eq, return false);
            } else {
                memcpy(s_peer_id(e) + spub_off, buf + buf_off, wlen);
                e->peer_id_mask = duct_or(e->peer_id_mask, sbit);
            }
            buf_off += wlen;
        }
        spub_off += wlen;
    }
    return buf_off == len;
}

static bool s_accept_remote_static(noise_engine_t *e, uint8_t slot_mask,
                                   duct_view_cu8 remote, bool check_admit)
{
    if (remote.size == 0u)
        return true;
    duct_do_if(check_admit && !s_peer_admitted(e->cfg, e->su, remote), return false);
    bool placed = s_remote_slot_sync(e, slot_mask, remote.data, remote.size, false);
    duct_do_if(!placed, return false);
    e->flags = duct_or(e->flags, fl_eng_peer_s);
    return true;
}

static void s_hello_keep(noise_engine_t *e, duct_view_cu8 payload)
{
    auto dst = s_peer_id(e) + s_spub_len(e->su);
    size_t take = duct_min(payload.size, e->cfg->hello.size);
    if (take)
        memcpy(dst, payload.data, take);
    if (e->cfg->hello.size > take)
        memset(dst + take, 0, e->cfg->hello.size - take);
}

typedef struct {
    noise_engine_t *e;
    duct_view_cu8   hello_whole;
    uint8_t         learned_mask;
    bool            is_rekey;
    bool            got_hello;
} policy_ctx_t;

static bool s_policy_admit_hello(void *v, duct_view_cu8 payload)
{
    auto pctx = (policy_ctx_t *)v;
    auto cfg = pctx->e->cfg;
    bool has_psk_cb = cfg->peer_psk != nullptr;
    if (pctx->is_rekey || pctx->learned_mask != 0u) {
        bool len_ok = has_psk_cb ? (cfg->hello.size == 0u || payload.size != 0u)
                                 : (payload.size >= cfg->hello.size);
        duct_do_if(!len_ok, return false);
    } else {
        bool ask_hello = cfg->hello_ok != nullptr;
        bool len_ok = ask_hello ? (cfg->hello.size == 0u || payload.size != 0u)
                                : (payload.size >= cfg->hello.size);
        duct_do_if(!len_ok, return false);
        duct_do_if(ask_hello && !cfg->hello_ok(cfg->verify_ctx, payload), return false);
    }
    pctx->hello_whole = payload;
    pctx->got_hello = true;
    return true;
}

static bool s_policy_admit_peer(void *v, uint8_t slot_mask, duct_view_cu8 peer_pub)
{
    auto pctx = (policy_ctx_t *)v;
    auto e = pctx->e;
    if (peer_pub.size == 0u)
        return true;
    if (e->peer_id_mask != 0u && duct_has_all(e->peer_id_mask, slot_mask)) {
        bool match = s_remote_slot_sync(e, slot_mask, peer_pub.data, peer_pub.size, true);
        duct_do_if(!match, return false);
    } else {
        bool admitted = s_peer_admitted(e->cfg, e->su, peer_pub);
        duct_do_if(!admitted, return false);
    }
    pctx->learned_mask = duct_or(pctx->learned_mask, slot_mask);
    return true;
}

duct_zero_regs static bool
s_policy_psk_for(void *v, uint8_t psk_slot, duct_view_cu8 remote_static, duct_view_u8 out_psk)
{
    auto pctx = (const policy_ctx_t *)v;
    auto e = pctx->e;
    assert(e->cfg->peer_psk);
    duct_view_cu8 hello = pctx->got_hello
        ? pctx->hello_whole
        : (duct_view_cu8){ .data = s_peer_id_c(e) + s_spub_len(e->su),
                           .size = e->cfg->hello.size };
    duct_do_if(hello.size == 0u && e->cfg->hello.size != 0u, return false);
    return e->cfg->peer_psk(e->cfg->verify_ctx, psk_slot, remote_static, hello, out_psk);
}

static duct_noise_read_policy_t s_make_policy(const noise_engine_t *e, policy_ctx_t *pctx)
{
    return (duct_noise_read_policy_t){
        .ctx         = pctx,
        .admit_hello = s_policy_admit_hello,
        .admit_peer  = s_policy_admit_peer,
        .psk_for     = e->cfg->peer_psk ? s_policy_psk_for : nullptr,
    };
}

static size_t s_tag_slice(const noise_engine_t *e, duct_view_u8 body, const uint8_t **out_ptr)
{
    size_t tlen = e->su->tag_len;
    *out_ptr = (const uint8_t *)body.data + (body.size > tlen ? body.size - tlen : 0u);
    return duct_min(body.size, tlen);
}

static void s_remember(noise_engine_t *e, duct_view_u8 body)
{
    auto hc = e->hc;
    if (!hc || !s_is_dgram(e))
        return;
    const uint8_t *tp = nullptr;
    size_t n = s_tag_slice(e, body, &tp);
    seen_t *slot = &hc->seen[hc->seen_n & 1u];
    slot->len = (uint32_t)body.size;
    memcpy(slot->tag, tp, n);
    if (n < sizeof slot->tag)
        memset(slot->tag + n, 0, sizeof slot->tag - n);
    ++hc->seen_n;
}

static bool s_repeat(const noise_engine_t *e, const hs_ctx_t *hc, duct_view_u8 body)
{
    unsigned count = hc->seen_n < 2u ? hc->seen_n : 2u;
    const uint8_t *tp = nullptr;
    size_t n = s_tag_slice(e, body, &tp);
    for (unsigned i = 0u; i < count; ++i)
        if (body.size == hc->seen[i].len && memcmp(hc->seen[i].tag, tp, n) == 0)
            return true;
    return false;
}

static hc_out_t s_resend(noise_engine_t *e, duct_unseal_ctx_t *ctx)
{
    auto hc = e->hc;
    if (hc->tries < s_hs_tries && hc->last && !duct_has(e->flags, fl_eng_hs_tx_busy)) {
        ++hc->tries;
        duct_discard s_hs_tx_emit(e, ctx,
                                  (duct_view_cu8){ .data = duct_at(hc->last), .size = hc->last_len },
                                  false);
    }
    return hc_out_ok;
}

static void s_rekey_abort(noise_engine_t *e);

static void s_retry(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    if (!e->hc)
        return;
    if (e->keys != key_handshaking && e->hc->state == hc_exchange && e->hc->tries >= s_hs_tries) {
        s_rekey_abort(e);
        return;
    }
    uint8_t n_msgs = e->keys == key_pending ? e->su->rekey.n_msgs : e->su->primary.n_msgs;
    bool can_confirm_retry = e->hc->state == hc_confirm
        && (s_hs_is_init(e) == ((n_msgs & 1u) != 0u));
    if (e->hc->state != hc_exchange && !can_confirm_retry)
        return;
    duct_discard s_resend(e, ctx);
    s_hc_arm(e, ctx);
}

duct_zero_regs static hc_out_t
s_hs_settle(noise_engine_t *e, duct_noise_hs_t *hs, duct_unseal_ctx_t *ctx)
{
    bool ok = duct_noise_hs_split_for_codec(hs, e->su->fmt.tp_codec, &e->tp)
           && duct_noise_hs_exporter(hs, (duct_view_u8){ s_exporter(e), e->su->hash_len });
    duct_do_if(!ok, return hc_out_refused);
    duct_noise_hs_destroy(hs);
    if (e->hc)
        e->hc->hs = nullptr;
    else
        e->hs = nullptr;

    bool init = s_is_init(e);
    bool even_msgs = (e->su->primary.n_msgs & 1u) == 0u;
    bool need_confirm = !init && e->su->primary.n_msgs == 2u
                     && duct_has(e->flags, fl_eng_peer_s) && e->su->primary.pre_resp_mask != 0u;
    e->keys = need_confirm ? key_confirming : key_settled;
    if (init && even_msgs && !s_confirm(e, ctx))
        return hc_out_refused;

    if (e->hc) {
        e->hc->state = hc_confirm;
        e->hc->tries = 0u;
    }
    return hc_out_ok;
}

typedef enum : uint8_t {
    hs_reply_fail = 0u,
    hs_reply_wait,
    hs_reply_done,
} hs_reply_rc_t;

duct_zero_regs static hs_reply_rc_t
s_hs_step_reply(noise_engine_t *e, duct_noise_hs_t *hs, const duct_noise_prog_res_t *prog,
                unsigned step, duct_view_u8 body, const duct_noise_read_policy_t *pol,
                duct_unseal_ctx_t *ctx)
{
    bool hs_init = duct_noise_hs_is_initiator(hs);
    s_remember(e, body);
    if (duct_noise_hs_step(hs) >= prog->n_msgs)
        return hs_reply_done;
    bool record = e->hc != nullptr;
    bool sent = false;
    if (step == 0u && !hs_init) {
        sent = s_answer_hs(e, hs, ctx, body.size, pol, record);
    } else {
        duct_secret_array(uint8_t, pad, duct_noise_hs_pad_max);
        size_t pad_len = s_hs_pad_for(e, sizeof pad, pad, 0u);
        sent = s_emit_hs(e, hs, ctx, (duct_view_u8){ .data = pad, .size = pad_len }, pol, record);
    }
    duct_do_if(!sent, return hs_reply_fail);
    if (duct_noise_hs_step(hs) < prog->n_msgs) {
        if (hs_init && e->hc) {
            e->hc->tries = 0u;
            s_hc_arm(e, ctx);
        }
        return hs_reply_wait;
    }
    return hs_reply_done;
}

duct_zero_regs static bool
s_hs_read_with_policy(noise_engine_t *e, duct_noise_hs_t *hs, duct_view_u8 body,
                      policy_ctx_t *pctx, const duct_noise_read_policy_t *pol,
                      size_t pay_cap, uint8_t *pay_buf, bool keep_hello)
{
    size_t spub_len = s_spub_len(e->su);
    duct_secret_array(uint8_t, stk_remote, duct_crypto_max_hash_size);
    duct_auto_del duct_ptr_t(uint8_t) heap_remote = nullptr;
    uint8_t *remote = duct_secret_scratch(spub_len, sizeof stk_remote, stk_remote, &heap_remote);
    duct_do_if(!remote, return false);

    size_t remote_len = 0u, payload_len = 0u;
    bool ok = duct_noise_hs_read_step(hs, (duct_view_cu8){ body.data, body.size }, pol,
                                      (duct_view_u8){ remote, spub_len }, &remote_len,
                                      (duct_view_u8){ pay_buf, pay_cap }, &payload_len);
    duct_do_if(!ok, return false);

    if (pctx->learned_mask != 0u && remote_len > 0u
        && !duct_has_all(e->peer_id_mask, pctx->learned_mask)) {
        bool stored = s_accept_remote_static(e, pctx->learned_mask,
                                             (duct_view_cu8){ .data = remote, .size = remote_len },
                                             false);
        duct_do_if(!stored, return false);
    }
    if (keep_hello && pctx->got_hello && !pctx->is_rekey)
        s_hello_keep(e, (duct_view_cu8){ .data = pay_buf, .size = payload_len });
    return true;
}

duct_zero_regs static hc_out_t
s_hs_drive_step(noise_engine_t *e, duct_view_u8 body, duct_unseal_ctx_t *ctx)
{
    if (e->hc && e->hc->state == hc_confirm) {
        if (!s_repeat(e, e->hc, body))
            return hc_out_pass;
        bool last_sender_is_init = (e->su->primary.n_msgs & 1u) != 0u;
        return s_hs_is_init(e) == last_sender_is_init ? s_resend(e, ctx) : hc_out_ok;
    }

    if (e->hc && s_repeat(e, e->hc, body))
        return s_resend(e, ctx);

    duct_noise_hs_t *hs = s_active_hs(e);
    duct_do_if(!hs, return hc_out_refused);

    const duct_noise_prog_res_t *prog = &e->su->primary;
    unsigned step = duct_noise_hs_step(hs);
    size_t pay_cap = (step == 0u && !s_hs_is_init(e)) ? s_pay_cap(e) : duct_noise_hs_pad_max;
    duct_secret_array(uint8_t, stk_pay, s_payload_stk_cap);
    duct_auto_del duct_ptr_t(uint8_t) heap_pay = nullptr;
    uint8_t *pay_buf = duct_secret_scratch(pay_cap, sizeof stk_pay, stk_pay, &heap_pay);
    duct_do_if(!pay_buf, return hc_out_refused);

    policy_ctx_t pctx = { .e = e, .is_rekey = false };
    duct_noise_read_policy_t pol = s_make_policy(e, &pctx);
    if (!s_hs_read_with_policy(e, hs, body, &pctx, &pol, pay_cap, pay_buf, true))
        return hc_out_refused;

    if (s_is_dgram(e))
        s_codec_reset(e, false);

    switch (s_hs_step_reply(e, hs, prog, step, body, &pol, ctx)) {
    case hs_reply_fail:
        return hc_out_refused;
    case hs_reply_wait:
        return hc_out_ok;
    case hs_reply_done:
        return s_hs_settle(e, hs, ctx);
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

static bool s_rekey_supported_role(const noise_engine_t *e, bool offering)
{
    if (e->su->rekey.n_msgs < 2u || s_is_unframed(e))
        return false;
    bool resp_ok = duct_has(e->su->rekey_flags, fl_rekey_responder_ok);
    if (!resp_ok && offering != s_is_init(e))
        return false;

    bool peer_ready = offering ? duct_has(e->flags, fl_eng_peer_s) : duct_has(e->flags, fl_eng_have_ls);
    bool dyn_static = duct_noise_prog_has_op(&e->su->rekey, noise_op_static)
                   && (offering || duct_has(e->flags, fl_eng_have_ls));
    bool static_auth = (e->su->rekey.pre_resp_mask != 0u && peer_ready) || dyn_static;
    bool psk_auth = e->su->rekey.has_psk && duct_noise_prog_has_op(&e->su->rekey, noise_op_psk);
    return static_auth || psk_auth;
}

static duct_noise_hs_t *s_rekey_hs_create(noise_engine_t *e, bool hs_init, duct_noise_suite_res_t *out_res)
{
    *out_res = *e->su;
    out_res->primary = e->su->rekey;
    return s_hs_new_for(e, out_res, hs_init);
}

static void s_rekey_clear_state(noise_engine_t *e, bool keep_confirm_hc)
{
    s_hs_clear_active(e);
    if (!keep_confirm_hc || (e->hc && e->hc->state == hc_exchange))
        s_hc_free(e);
    s_codec_reset(e, false);
    e->flags = duct_and(e->flags, duct_not(duct_or(fl_eng_rekey_confirm, fl_eng_hs_as_init)));
}

static void s_rekey_abort(noise_engine_t *e)
{
    ++e->rekey_fails;
    s_rekey_clear_state(e, true);
    if (s_is_init(e))
        e->flags = duct_or(e->flags, fl_eng_hs_as_init);
    if (e->keys == key_offering)
        e->keys = e->prev ? key_pending : key_settled;
}

duct_zero_regs static duct_result_t s_rekey_settle(noise_engine_t *e, duct_unseal_ctx_t *ctx,
                                                bool confirm_peer)
{
    duct_noise_hs_t *hs = s_active_hs(e);
    duct_noise_transport_t *fresh = nullptr;
    bool hs_init = s_hs_is_init(e);
    bool split = duct_noise_hs_split_for_codec(hs, e->su->fmt.tp_codec, &fresh);
    bool exp_ok = !split || !duct_has(e->su->rekey_flags, fl_rekey_chain_exporter)
               || duct_noise_hs_exporter(hs, (duct_view_u8){ s_exporter(e), e->su->hash_len });
    s_hs_clear_active(e);
    duct_do_if(!split || !exp_ok, duct_noise_transport_destroy(fresh); s_rekey_abort(e); return rc_invalid_arg);
    s_adopt(e, fresh);
    if (s_is_dgram(e) && e->hc) {
        e->hc->state = hc_confirm;
        e->hc->tries = 0u;
    } else {
        s_hc_free(e);
    }
    if (hs_init && confirm_peer) {
        if (duct_has(e->flags, fl_eng_hs_tx_busy)) {
            e->flags = duct_or(e->flags, fl_eng_rekey_confirm);
        } else if (!s_confirm(e, ctx)) {
            duct_do_if(!e->base.vtbl->tx_flush, return rc_invalid_arg);
            e->flags = duct_or(e->flags, fl_eng_rekey_confirm);
            ctx->tx_more = true;
        }
    }
    return rc_ok;
}

static bool s_rekey_msg1_size_ok(const noise_engine_t *e, const duct_noise_suite_res_t *rk_res, size_t len)
{
    size_t fixed0 = duct_noise_prog_msg_max_size(rk_res, 0u);
    size_t lo = fixed0 + (e->cfg->peer_psk ? 0u : e->cfg->hello.size);
    size_t hi = fixed0 + s_pay_cap(e);
    return len >= lo && len <= hi;
}

duct_zero_regs static duct_result_t s_rekey_unseal(noise_engine_t *e, duct_view_u8 body, duct_unseal_ctx_t *ctx)
{
    duct_do_if(e->rekey_fails >= s_rekey_fail_cap, return rc_invalid_arg);
    if (duct_has(e->flags, fl_eng_hs_tx_busy) && !s_is_dgram(e)) {
        ctx->tx_more = true;
        return rc_again;
    }

    duct_noise_hs_t *hs = s_active_hs(e);
    bool fresh_hs = hs == nullptr;
    if (!fresh_hs && e->hc && s_repeat(e, e->hc, body))
        return s_resend(e, ctx) == hc_out_ok ? rc_ok : rc_invalid_arg;

    if (fresh_hs) {
        bool role_ok = s_rekey_supported_role(e, false);
        duct_do_if(!role_ok, return rc_invalid_arg);
        duct_noise_suite_res_t rk_res;
        hs = s_rekey_hs_create(e, false, &rk_res);
        duct_do_if(!hs, return rc_invalid_arg);
        duct_do_if(!s_rekey_msg1_size_ok(e, &rk_res, body.size),
                   duct_noise_hs_destroy(hs); return rc_invalid_arg);
    }

    auto su = duct_noise_hs_suite(hs);
    const duct_noise_prog_res_t *prog = &su->primary;
    unsigned step = duct_noise_hs_step(hs);
    bool hs_init = duct_noise_hs_is_initiator(hs);

    size_t pay_cap = s_pay_cap(e);
    duct_secret_array(uint8_t, stk_pay, s_payload_stk_cap);
    duct_auto_del duct_ptr_t(uint8_t) heap_pay = nullptr;
    uint8_t *pay_buf = duct_secret_scratch(pay_cap, sizeof stk_pay, stk_pay, &heap_pay);
    duct_do_if(!pay_buf, if (fresh_hs) duct_noise_hs_destroy(hs); return rc_invalid_arg);

    policy_ctx_t pctx = { .e = e, .is_rekey = true };
    duct_noise_read_policy_t pol = s_make_policy(e, &pctx);
    bool step_ok = step < prog->n_msgs && (hs_init == ((step & 1u) != 0u))
                && s_hs_read_with_policy(e, hs, body, &pctx, &pol, pay_cap, pay_buf, false);

    /* Deterministic simultaneous-rekey tie-breaker: outer responder yields only to an authentic peer msg1. */
    if (!step_ok && !fresh_hs && e->keys == key_offering && !s_is_init(e)
        && duct_has(e->su->rekey_flags, fl_rekey_responder_ok)) {
        duct_noise_suite_res_t rk_res;
        duct_noise_hs_t *cand = s_rekey_hs_create(e, false, &rk_res);
        if (cand && s_rekey_msg1_size_ok(e, &rk_res, body.size)
            && s_hs_read_with_policy(e, cand, body, &pctx, &pol, pay_cap, pay_buf, false)) {
            s_rekey_clear_state(e, false);
            e->keys = e->prev ? key_pending : key_settled;
            e->rekey_fails = 0u;
            hs = cand;
            su = duct_noise_hs_suite(hs);
            prog = &su->primary;
            step = 0u;
            fresh_hs = true;
            step_ok = true;
        } else {
            duct_noise_hs_destroy(cand);
        }
    }

    if (!step_ok) {
        if (fresh_hs) {
            duct_noise_hs_destroy(hs);
            ++e->rekey_fails;
        } else if (++e->rekey_fails >= s_rekey_fail_cap) {
            s_rekey_abort(e);
        }
        return rc_invalid_arg;
    }

    if (s_is_dgram(e))
        s_codec_reset(e, false);

    if (fresh_hs) {
        e->flags = duct_and(e->flags, duct_not(fl_eng_hs_as_init));
        if (s_is_dgram(e)) {
            duct_do_if(!s_hc_open(e, hs), return rc_invalid_arg);
        } else {
            e->hs = hs;
        }
    }

    switch (s_hs_step_reply(e, hs, prog, step, body, &pol, ctx)) {
    case hs_reply_fail:
        s_rekey_abort(e);
        return rc_invalid_arg;
    case hs_reply_wait:
        return rc_ok;
    case hs_reply_done:
        return s_rekey_settle(e, ctx, prog->n_msgs > 2u);
    }
    duct_unreachable();
}

duct_zero_regs static duct_result_t s_rekey(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    /* An explicit caller-driven outbound rekey re-arms inbound rekey acceptance after a prior fail-cap lock. */
    e->rekey_fails = 0u;
    bool offerable = s_rekey_supported_role(e, true)
                  && (e->keys == key_settled || e->keys == key_offering);
    duct_do_if(!offerable, return rc_ok);
    s_rekey_clear_state(e, false);

    duct_noise_suite_res_t rk_res;
    auto hs = s_rekey_hs_create(e, true, &rk_res);
    duct_do_if(!hs, return rc_invalid_arg);
    bool record = false;
    if (s_is_dgram(e)) {
            duct_do_if(!s_hc_open(e, hs), s_hc_free(e); return rc_invalid_arg);
        record = true;
    } else {
        e->hs = hs;
    }
    if (!s_offer_msg1(e, hs, ctx, record)) {
        s_hs_clear_active(e);
        s_hc_free(e);
        s_codec_reset(e, false);
        return rc_again;
    }
    e->flags = duct_or(e->flags, fl_eng_hs_as_init);
    e->keys = key_offering;
    s_hc_arm(e, ctx);
    return rc_ok;
}

static duct_view_u8 s_peer_identity(duct_seal_engine_t *eng)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    bool ready = e->keys >= key_settled;
    if (!ready || !duct_has(e->flags, fl_eng_peer_s))
        return (duct_view_u8){};
    return (duct_view_u8){
        .data = s_peer_id(e),
        .size = s_spub_len(e->su) + (s_is_init(e) ? 0u : e->cfg->hello.size),
    };
}

duct_zero_regs static bool s_derive(duct_seal_engine_t *eng, const char *label, duct_view_u8 out)
{
    const noise_engine_t *e = DUCT_CAST(noise_engine_t, base, eng);
    return e->su && e->keys >= key_settled
        && duct_noise_derive(e->su->hash,
                             (duct_view_cu8){ .data = s_exporter_c(e), .size = e->su->hash_len },
                             label, out);
}

static size_t s_unseal_size(duct_seal_engine_t *eng, duct_view_u8 pdu)
{
    const noise_engine_t *e = DUCT_CAST(noise_engine_t, base, eng);
    if (e->keys < key_settled)
        return 0u;
    auto tc = e->su->fmt.tp_codec;
    size_t framed = tc->hdr_size + tc->overhead(tc, e->su->tag_len);
    duct_do_if(pdu.size <= framed, return 0u);
    return pdu.size - framed;
}

static duct_result_t s_tx_flush(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    auto hc_vt = e->su->fmt.hs_codec;
    size_t budget = e->base.vtbl->engine_hs_budget ? e->base.vtbl->engine_hs_budget : s_engine_hs_budget;
    duct_result_t rc = rc_ok;
    if (duct_has(e->flags, fl_eng_hs_tx_busy)) {
        duct_secret_array(uint8_t, fkey, duct_dgram_frag_key_size);
        s_frag_key_get(e, fkey);
        rc = hc_vt->tx_step(e->hs_codec_st, ctx, budget, (duct_view_cu8){},
                            (duct_view_cu8){ .data = fkey, .size = sizeof fkey });
        if (rc == rc_ok)
            e->flags = duct_and(e->flags, duct_not(fl_eng_hs_tx_busy));
    }
    if (rc == rc_ok && duct_has(e->flags, fl_eng_rekey_confirm)) {
        if (!s_confirm(e, ctx)) {
            ctx->tx_more = true;
            return rc_again;
        }
        e->flags = duct_and(e->flags, duct_not(fl_eng_rekey_confirm));
    }
    return rc;
}

static size_t s_hs_rx_cap(const noise_engine_t *e, bool primary)
{
    auto hc_vt = e->su->fmt.hs_codec;
    if (duct_has(hc_vt->flags, fl_hs_codec_fixed_rx_len)) {
        auto hs = s_active_hs(e);
        const duct_noise_suite_res_t *su = hs ? duct_noise_hs_suite(hs) : e->su;
        const duct_noise_prog_res_t *prog = hs ? &su->primary : (primary ? &su->primary : &su->rekey);
        unsigned step = hs ? duct_noise_hs_step(hs) : 0u;
        return duct_noise_prog_msg_size_for(su, prog, step) + (step == 0u ? e->cfg->hello.size : 0u);
    }
    return hc_vt->hdr_size + s_hs_body_max_for(e->su, e->cfg->hello.size);
}

static duct_result_t s_unseal_hs_step(noise_engine_t *e, duct_view_u8 pdu, duct_unseal_ctx_t *ctx,
                                      bool primary)
{
    auto hc_vt = e->su->fmt.hs_codec;
    size_t exact_or_cap = s_hs_rx_cap(e, primary);
    duct_do_if(primary && duct_has(hc_vt->flags, fl_hs_codec_fixed_rx_len) && exact_or_cap == 0u,
               return rc_invalid_arg);

    duct_secret_array(uint8_t, fkey, duct_dgram_frag_key_size);
    s_frag_key_get(e, fkey);
    duct_auto_del duct_ptr_t(uint8_t) hold = nullptr;
    duct_view_u8 body = {};
    duct_result_t rc = hc_vt->rx_step(e->hs_codec_st, pdu, exact_or_cap, s_is_unframed(e),
                                      (duct_view_cu8){ .data = fkey, .size = sizeof fkey },
                                      ctx, &body, &hold);
    if (rc != rc_ok) {
        if (hc_vt->rx_done)
            hc_vt->rx_done(e->hs_codec_st, false, nullptr);
        return rc;
    }
    if (body.size == 0u)
        return rc_ok;

    if (duct_has(e->flags, fl_eng_hs_tx_busy) && !s_is_dgram(e)) {
        ctx->tx_more = true;
        return rc_again;
    }

    if (primary) {
        switch (s_hs_drive_step(e, body, ctx)) {
        case hc_out_ok:
            rc = rc_ok;
            break;
        case hc_out_refused:
        case hc_out_pass:
            rc = rc_invalid_arg;
            break;
        }
    } else {
        rc = s_rekey_unseal(e, body, ctx);
    }

    if (rc == rc_again)
        return rc_again;

    if (hc_vt->rx_done)
        hc_vt->rx_done(e->hs_codec_st, rc == rc_ok, &ctx->stream_consumed);
    return rc;
}

static void s_tp_unseal_finish(noise_engine_t *e, bool stale, duct_unseal_ctx_t *ctx)
{
    e->rekey_fails = 0u;
    ctx->rx_stale = stale;
    if (e->hc && e->hc->state == hc_confirm)
        s_hc_free(e);
}

static duct_result_t s_try_tp_unseal(noise_engine_t *e, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    auto tc_vt = e->su->fmt.tp_codec;
    bool unframed = s_is_unframed(e);
    duct_do_if(!unframed && pdu.size <= tc_vt->hdr_size, return rc_invalid_arg);
    bool pending = e->keys == key_pending;
    bool stale = false;
    duct_result_t rc = tc_vt->unseal_step(tc_vt, duct_noise_transport_rx_st(e->tp),
                                          e->tp, pdu, ctx, &stale);
    if (rc == rc_ok) {
        if (pending || e->keys == key_confirming)
            s_promote(e);
        s_tp_unseal_finish(e, stale, ctx);
        return rc_ok;
    }
    if (!pending)
        return rc;
    rc = tc_vt->unseal_step(tc_vt, duct_noise_transport_rx_st(e->prev),
                            e->prev, pdu, ctx, &stale);
    duct_do_if(rc != rc_ok, return rc);
    if (duct_has(e->tp->flags, fl_tp_replay_started))
        stale = true;
    s_tp_unseal_finish(e, stale, ctx);
    return rc_ok;
}

static duct_result_t s_unseal_confirm_trailing(noise_engine_t *e, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    duct_do_if(!s_is_dgram(e), return rc_invalid_arg);
    auto hc_vt = e->su->fmt.hs_codec;
    duct_secret_array(uint8_t, fkey, duct_dgram_frag_key_size);
    s_frag_key_get(e, fkey);
    duct_auto_del duct_ptr_t(uint8_t) hold = nullptr;
    duct_view_u8 body = {};
    duct_result_t rc = hc_vt->rx_step(e->hs_codec_st, pdu, s_hs_rx_cap(e, false), false,
                                      (duct_view_cu8){ .data = fkey, .size = sizeof fkey },
                                      ctx, &body, &hold);
    duct_do_if(rc != rc_ok || body.size != 0u,
               if (hc_vt->rx_done) hc_vt->rx_done(e->hs_codec_st, false, nullptr); return rc_invalid_arg);
    return rc_ok;
}

static duct_result_t s_unseal_post_tp_rekey(noise_engine_t *e, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    duct_do_if(e->rekey_fails >= s_rekey_fail_cap, return rc_invalid_arg);
    duct_result_t rc = s_unseal_hs_step(e, pdu, ctx, false);
    if (rc == rc_invalid_arg)
        ++e->rekey_fails;
    return rc;
}

static duct_result_t s_unseal_stream_sf(duct_seal_engine_t *eng, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    return e->keys == key_handshaking
         ? s_unseal_hs_step(e, pdu, ctx, true)
         : s_try_tp_unseal(e, pdu, ctx);
}

static duct_result_t s_unseal_stream_framed(duct_seal_engine_t *eng, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    if (e->keys == key_handshaking)
        return s_unseal_hs_step(e, pdu, ctx, true);

    duct_do_if(pdu.size == 0u, return rc_invalid_arg);

    if (e->keys == key_settled && s_tx(e)->send_counter >= s_offer_at_messages)
        duct_discard s_rekey(eng, ctx);

    if (s_try_tp_unseal(e, pdu, ctx) == rc_ok)
        return rc_ok;

    duct_do_if(e->keys == key_confirming, return rc_invalid_arg);

    return s_unseal_post_tp_rekey(e, pdu, ctx);
}

static duct_result_t s_unseal_dgram(duct_seal_engine_t *eng, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    if (e->keys == key_handshaking)
        return s_unseal_hs_step(e, pdu, ctx, true);

    duct_do_if(pdu.size == 0u, return rc_invalid_arg);

    if (e->hc && e->hc->state == hc_confirm && s_repeat(e, e->hc, pdu)) {
        uint8_t n_msgs = e->keys == key_pending ? e->su->rekey.n_msgs : e->su->primary.n_msgs;
        bool last_sender_is_init = (n_msgs & 1u) != 0u;
        return s_hs_is_init(e) == last_sender_is_init
             ? (s_resend(e, ctx) == hc_out_ok ? rc_ok : rc_invalid_arg)
             : rc_ok;
    }

    if (e->keys == key_settled && s_tx(e)->send_counter >= s_offer_at_messages)
        duct_discard s_rekey(eng, ctx);

    if (s_try_tp_unseal(e, pdu, ctx) == rc_ok)
        return rc_ok;

    if (e->keys == key_confirming)
        return s_unseal_confirm_trailing(e, pdu, ctx);

    return s_unseal_post_tp_rekey(e, pdu, ctx);
}

static size_t s_seal_size(duct_seal_engine_t *eng, size_t ct_len)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    duct_do_if(e->keys == key_handshaking, return 0u);
    uint64_t sent = s_tx(e)->send_counter;
    duct_do_if(sent > duct_noise_seal_counter_max, return 0u);
    auto tc = e->su->fmt.tp_codec;
    size_t pdu_max = e->base.vtbl->pdu_ct_max;
    size_t n = ct_len / pdu_max;
    if (ct_len % pdu_max != 0u || n == 0u)
        ++n;
    return ct_len + n * (tc->hdr_size + tc->overhead(tc, e->su->tag_len));
}

static void s_seal(duct_seal_engine_t *eng, const duct_view_u8 *spans, size_t n_spans, duct_view_u8 dst)
{
    auto e = DUCT_CAST(noise_engine_t, base, eng);
    size_t pdu_max = e->base.vtbl->pdu_ct_max;
    auto out = dst.data;
    size_t dst_rem = dst.size;
    size_t total = 0u;
    for (size_t i = 0u; i < n_spans; ++i)
        total += spans[i].size;
    duct_fatal(total == 0u || !e->su || !out);

    duct_view_u8 win_stk[s_seal_stk_spans]; /* bound typical stack window to 16 spans */
    duct_auto_del duct_ptr_t(duct_view_u8) win_heap = nullptr;
    duct_view_u8 *window = n_spans <= s_seal_stk_spans ? win_stk : nullptr;
    if (!window) {
        win_heap = duct_new(duct_view_u8, n_spans);
        duct_fatal(!win_heap);
        window = duct_at(win_heap);
    }

    auto tc = e->su->fmt.tp_codec;
    size_t cap = pdu_max + tc->hdr_size + tc->overhead(tc, e->su->tag_len);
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
        size_t chunk_cap = duct_min(cap, dst_rem);
        size_t got = tc->seal(tc, s_tx(e), window, pieces, (duct_view_u8){ out, chunk_cap });
        duct_fatal(got == 0u);
        out += got;
        dst_rem -= got;
        remaining -= chunk;
    }
}

#define s_vtbl_common                           \
    .destroy = s_destroy,                       \
    .unseal_size = s_unseal_size,               \
    .peer_identity = s_peer_identity,           \
    .derive = s_derive,                         \
    .pdu_ct_max = duct_noise_pdu_ct_max,        \
    .engine_hs_budget = s_engine_hs_budget,     \
    .seal_size = s_seal_size,                   \
    .seal = s_seal,                             \
    .start = s_start,                           \
    .rekey = s_rekey

static const duct_seal_engine_vtbl_t s_vtbl = {
    s_vtbl_common,
    .create = s_create_stream,
    .unseal = s_unseal_stream_framed,
    .name = "noise",
    .flags = fl_seal_dgram_ok,
    .pdu_hdr_size = s_len_prefix,
    .pdu_len = s_pdu_len,
    .pdu_overhead = s_pdu_overhead,
};

static const duct_seal_engine_vtbl_t s_vtbl_dgram = {
    s_vtbl_common,
    .create = s_create_dgram,
    .unseal = s_unseal_dgram,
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

void duct_noise_vtbl_make(duct_seal_engine_vtbl_t *out, duct_seal_framing_t framing, size_t hs_budget)
{
    duct_do_if(!out || (framing != seal_framing_stream && framing != seal_framing_datagram), return);
    *out = framing == seal_framing_datagram ? s_vtbl_dgram : s_vtbl;
    out->engine_hs_budget = hs_budget != 0u ? hs_budget : s_engine_hs_budget;
}

static bool s_vtbl_from_resolved(duct_seal_engine_vtbl_t *out, const duct_noise_suite_res_t *su,
                                 duct_seal_framing_t framing, bool already_warm,
                                 size_t hs_budget, size_t hello_max)
{
    bool warm_ok = already_warm || duct_noise_suite_warm_up(su);
    duct_do_if(!warm_ok, return false);

    bool dgram = framing == seal_framing_datagram;
    auto hc = su->fmt.hs_codec;
    auto tc = su->fmt.tp_codec;
    bool self_frame = duct_has(tc->flags, fl_tp_codec_self_frame);
    duct_do_if(!dgram && !self_frame && (hc->hdr_size != tc->hdr_size || hc->pdu_len != tc->pdu_len),
               return false);

    size_t body_max = s_hs_body_max_for(su, hello_max);
    size_t hs_step = 0u;
    duct_discard hc->wire_max(hc, body_max, &hs_step);

    *out = dgram ? s_vtbl_dgram : s_vtbl;
    if (self_frame)
        out->unseal = s_unseal_stream_sf;
    out->pdu_hdr_size = self_frame ? 0u : tc->hdr_size;
    out->pdu_len      = self_frame ? nullptr : tc->pdu_len;
    out->pdu_overhead = tc->overhead(tc, su->tag_len);
    out->flags        = self_frame ? fl_seal_stream_self_frame
                                   : (duct_has(tc->flags, fl_tp_codec_dgram_ok) || tc->counter_size
                                      ? fl_seal_dgram_ok : fl_seal_none);
    out->tx_flush     = duct_has(hc->flags, fl_hs_codec_needs_flush) ? s_tx_flush : nullptr;
    out->engine_hs_budget = hs_budget ? hs_budget : duct_max(s_engine_hs_budget, hs_step);
    return true;
}

bool (duct_noise_vtbl_for_suite)(duct_seal_engine_vtbl_t *out, const duct_noise_suite_t *suite,
                                 duct_seal_framing_t framing, size_t hs_budget, size_t hello_max)
{
    duct_do_if(!out, return false);
    duct_noise_suite_res_t su;
    bool su_ok = duct_noise_suite_resolve(suite, framing, &su);
    return su_ok && s_vtbl_from_resolved(out, &su, framing, false, hs_budget, hello_max);
}

bool duct_noise_vtbl_for_resolved(duct_seal_engine_vtbl_t *out, const duct_noise_resolved_t *resolved,
                                  duct_seal_framing_t framing, size_t hs_budget, size_t hello_max)
{
    duct_do_if(!out || !resolved, return false);
    duct_noise_suite_res_t su;
    memcpy(&su, resolved->words, sizeof su);
    duct_do_if(su.resolved_framing != framing, return false);
    return s_vtbl_from_resolved(out, &su, framing, true, hs_budget, hello_max);
}

bool duct_noise_vtbl_for_cfg(duct_seal_engine_vtbl_t *out, const duct_noise_cfg_t *cfg,
                             duct_seal_framing_t framing, size_t hs_budget, size_t hello_max)
{
    duct_do_if(!cfg, return false);
    size_t eff_hello = duct_max(cfg->hello.size, hello_max);
    if (cfg->resolved)
        return duct_noise_vtbl_for_resolved(out, cfg->resolved, framing, hs_budget, eff_hello);
    return (duct_noise_vtbl_for_suite)(out, &cfg->suite, framing, hs_budget, eff_hello);
}

bool duct_noise_vtbl_for_pattern(duct_seal_engine_vtbl_t *out, duct_noise_pattern_t pattern,
                                 duct_seal_framing_t framing, size_t hs_budget, size_t hello_max)
{
    const duct_noise_suite_t suite = { .pattern = pattern };
    return (duct_noise_vtbl_for_suite)(out, &suite, framing, hs_budget, hello_max);
}
