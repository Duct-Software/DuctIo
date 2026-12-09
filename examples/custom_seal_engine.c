/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/**
 * @file custom_seal_engine.c
 * @brief Production-oriented custom non-Noise @ref duct_seal_engine_vtbl_t over
 * the public DuctIO SDK, driving both TCP (stream) and UDP (fragmented datagram).
 *
 * Uses strictly public headers (`duct.h`, `duct_seal_engine.h`, `duct_dgram_frag.h`,
 * `duct_crypto.h`, `duct_crypto_ossl.h`) with zero Noise dependency (`builds cleanly
 * even with DUCT_WITH_NOISE=OFF`).
 *
 * Key design choices:
 * - No `bool dgram`: transport behavior is selected cleanly by `duct_seal_framing_t`
 *   (`seal_framing_stream` vs `seal_framing_datagram`) in `s_custom_vtbl_make` and read
 *   back from `vtbl->flags` (`fl_seal_dgram_ok`).
 * - Declarative N-step coroutine handshake (`0 .. cfg->n_steps - 1`), executed through
 *   one unified `s_hs_write_step` / `s_hs_read_step` engine; the live showcase runs
 *   a 4-flight mutually authenticated exchange with oversized auth blobs (> MTU)
 *   fragmented automatically via `duct_dgram_frag.h` on datagrams, plus background rekey.
 * - `custom_eng_t` is split into explicit `CL-0` (AEAD/replay hot path), `CL-1` (step,
 *   frag, retransmit state), and `CL-2` `slab[]` (`duct_counted_by`, secret arena).
 */

#include "duct.h"
#include "duct_crypto.h"
#include "duct_crypto_ossl.h"
#include "duct_dgram_frag.h"
#include "duct_dgram_replay.h"
#include "duct_seal_engine.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static constexpr size_t   s_len_prefix       = 2u;
static constexpr size_t   s_nonce_size       = 16u;
static constexpr size_t   s_proof_size       = 32u;
static constexpr size_t   s_auth_key_size    = 32u;
static constexpr size_t   s_stream_ctr_size  = 8u;
static constexpr size_t   s_dgram_ctr_size   = 4u;
static constexpr size_t   s_stk_scratch_cap  = 2048u;
static constexpr uint8_t  s_max_hs_steps     = 16u;
static constexpr uint8_t  s_max_retries      = 5u;
static constexpr uint32_t s_timer_key_round  = 1u;
static constexpr uint32_t s_timer_key_rekey  = 2u;

typedef enum : uint8_t {
    fl_cstep_none      = 0u,
    fl_cstep_kex       = 1u << 0, /**< Ephemeral KEX wire pubkey + MixHash. */
    fl_cstep_nonce     = 1u << 1, /**< 16B challenge/nonce + MixHash. */
    fl_cstep_auth_blob = 1u << 2, /**< Large peer credential/signature blob + MixHash. */
    fl_cstep_proof     = 1u << 3, /**< 32B HMAC proof over current transcript + auth_key. */
} custom_step_flags_t;

static_assert(sizeof(custom_step_flags_t) == sizeof(uint8_t),
    "custom_step_flags_t must be 8 bits wide");

typedef struct {
    custom_step_flags_t flags;
    uint16_t            blob_len;
} custom_step_t;

typedef struct {
    const duct_crypto_kex_t  *kex;
    const duct_crypto_hash_t *hash;
    const duct_crypto_aead_t *aead;
    uint8_t                   n_steps;
    const custom_step_t      *steps duct_ptr_counted_by(n_steps);
    size_t                    peer_id_len;
    const uint8_t            *peer_id_want duct_ptr_counted_by(peer_id_len);
    uint8_t                   frag_key[duct_dgram_frag_key_size]; /* 16B SipHash-2-4 fragment gate */
    uint8_t                   auth_key[s_auth_key_size];          /* 32B shared auth proof key */
    uint16_t                  hs_rto_ms;
    atomic_uint              *rekeys;                             /* Optional rekey completion count. */
} custom_cfg_t;

typedef enum : uint8_t {
    cs_hs_active = 0u,
    cs_settled,
    cs_rekey_hs,
    cs_state_count,
} custom_state_t;

static_assert(sizeof(custom_state_t) == sizeof(uint8_t),
    "custom_state_t must be 8 bits wide");

typedef enum : uint8_t {
    cm_hs_init  = 1u,
    cm_hs_rekey = 2u,
    cm_tp_data  = 3u,
    cm_kind_count,
} custom_msg_kind_t;

static_assert(sizeof(custom_msg_kind_t) == sizeof(uint8_t),
    "custom_msg_kind_t must be 8 bits wide");

typedef enum : uint8_t {
    fl_ce_none       = 0u,
    fl_ce_tx_armed   = 1u << 0,
    fl_ce_rx_armed   = 1u << 1,
    fl_ce_prev_armed = 1u << 2,
    fl_ce_peer_ok    = 1u << 3,
    fl_ce_kex_priv   = 1u << 4,
    fl_ce_kex_rem    = 1u << 5,
    fl_ce_rekeyed    = 1u << 6,
} custom_eng_flags_t;

static_assert(sizeof(custom_eng_flags_t) == sizeof(uint8_t),
    "custom_eng_flags_t must be 8 bits wide");

typedef struct {
    /* CL-0: steady-state AEAD and anti-replay hot path. */
    duct_cacheline_struct(
        struct duct_seal_engine  base;
        const custom_cfg_t      *cfg;
        void                    *tx_ctx;
        void                    *rx_ctx;
        void                    *prev_rx_ctx;
        uint64_t                 tx_seq;
        duct_dgram_replay_t      rx_replay;
    );
    /* CL-1: coroutine handshake step, retransmission, and fragmentation state. */
    duct_cacheline_struct(
        duct_frag_rx_t           frag;
        duct_ptr_t(uint8_t)      last_flight;
        uint32_t                 last_done_fid;
        uint32_t                 slab_len;
        uint16_t                 off_exporter;
        uint16_t                 off_hs;
        uint16_t                 off_peer_id;
        uint16_t                 last_flight_len;
        custom_state_t           state;
        duct_seal_role_t         role;
        uint8_t                  step;
        uint8_t                  retries;
        custom_eng_flags_t       flags;
    );
    /* CL-2: secret arena (3x AEAD ctx, exporter, active HS secrets, verified peer_id). */
    alignas(16) uint8_t          slab[] duct_counted_by(slab_len);
} custom_eng_t;

static_assert(offsetof(custom_eng_t, frag) == duct_cacheline_size,
    "custom_eng_t control state must start on CL-1");
static_assert(offsetof(custom_eng_t, slab) == 2u * duct_cacheline_size,
    "custom_eng_t slab must start on CL-2");

static inline bool s_is_dgram(const custom_eng_t *e)
{
    return duct_has(e->base.vtbl->flags, fl_seal_dgram_ok);
}

static inline size_t s_ctr_width(const custom_eng_t *e)
{
    return s_is_dgram(e) ? s_dgram_ctr_size : s_stream_ctr_size;
}

static inline size_t s_ctx_stride(const duct_crypto_aead_t *aead)
{
    return aead->ctx_size ? duct_align_up(aead->ctx_size, 16u) : 0u;
}

static inline uint8_t *s_exporter(custom_eng_t *e) { return e->slab + e->off_exporter; }
static inline uint8_t *s_hs_priv(custom_eng_t *e)  { return e->slab + e->off_hs; }
static inline uint8_t *s_hs_pub(custom_eng_t *e)           { return s_hs_priv(e) + e->cfg->kex->priv_len; }
static inline uint8_t *s_hs_rem(custom_eng_t *e)           { return s_hs_pub(e) + e->cfg->kex->wire_pub_len; }
static inline uint8_t *s_hs_tr(custom_eng_t *e)            { return s_hs_rem(e) + e->cfg->kex->wire_pub_len; }
static inline uint8_t *s_peer_id(custom_eng_t *e)          { return e->slab + e->off_peer_id; }

static uint8_t *s_scratch_get(size_t need, size_t stk_cap, uint8_t stk[static stk_cap],
                              duct_ptr_t(uint8_t) *heap)
{
    if (need <= stk_cap)
        return stk;
    *heap = duct_new_secret(uint8_t, need);
    return *heap ? duct_at(*heap) : nullptr;
}

static void s_aead_disarm(custom_eng_t *e, void *ctx, custom_eng_flags_t bit)
{
    if (ctx && duct_has(e->flags, bit)) {
        e->cfg->aead->fini(e->cfg->aead->prov_ctx, ctx);
        e->flags = duct_and(e->flags, duct_not(bit));
    }
}

static void s_hs_secrets_wipe(custom_eng_t *e)
{
    auto cfg = e->cfg;
    size_t hs_bytes = (size_t)cfg->kex->priv_len + 2u * cfg->kex->wire_pub_len + cfg->hash->hash_len;
    duct_secure_zero(s_hs_priv(e), hs_bytes);
    e->flags = duct_and(e->flags, duct_not(duct_or(fl_ce_kex_priv, fl_ce_kex_rem)));
}

static void s_last_flight_drop(custom_eng_t *e)
{
    duct_del(e->last_flight);
    e->last_flight = nullptr;
    e->last_flight_len = 0u;
    e->retries = 0u;
}

static void s_mix_hash(const duct_crypto_hash_t *h, uint8_t tr[static h->hash_len],
                       const void *data, size_t len)
{
    const duct_view_cu8 iov[2] = {
        { .data = tr, .size = h->hash_len },
        { .data = data, .size = len },
    };
    duct_discard h->hashv(h->ctx, iov, 2u, (duct_view_u8){ .data = tr, .size = h->hash_len });
}

static void s_nonce_encode(uint8_t nonce[static duct_crypto_max_nonce_size],
                           uint8_t nonce_len, duct_nonce_fmt_t fmt, uint64_t seq)
{
    memset(nonce, 0, nonce_len);
    size_t tail = (size_t)nonce_len - 8u;
    if (fmt == nonce_be64_tail)
        duct_store_be64(nonce + tail, seq);
    else
        duct_store_le64(nonce + tail, seq);
}

static bool s_replay_can_accept(const custom_eng_t *e, uint64_t seq)
{
    if (!s_is_dgram(e))
        return seq >= e->rx_replay.top;
    return duct_dgram_replay_check(&e->rx_replay, seq);
}

static void s_replay_commit(custom_eng_t *e, uint64_t seq)
{
    if (!s_is_dgram(e)) {
        e->rx_replay.top = seq + 1u;
        return;
    }
    duct_dgram_replay_commit(&e->rx_replay, seq);
}

static bool s_my_hs_turn(const custom_eng_t *e)
{
    bool init = e->role == seal_role_initiator;
    return (e->step & 1u) == (init ? 0u : 1u);
}

static size_t s_step_wire_len(const custom_cfg_t *cfg, uint8_t step)
{
    auto s = &cfg->steps[step];
    size_t len = 2u; /* cm_hs(1) + step(1) */
    if (duct_has(s->flags, fl_cstep_kex))
        len += cfg->kex->wire_pub_len;
    if (duct_has(s->flags, fl_cstep_nonce))
        len += s_nonce_size;
    if (duct_has(s->flags, fl_cstep_auth_blob))
        len += s->blob_len;
    if (duct_has(s->flags, fl_cstep_proof))
        len += s_proof_size;
    return len;
}

static size_t s_max_flight_wire_len(const custom_cfg_t *cfg, duct_seal_framing_t framing)
{
    size_t max_body = 0u;
    for (uint8_t i = 0u; i < cfg->n_steps; ++i) {
        size_t w = s_step_wire_len(cfg, i);
        if (w > max_body)
            max_body = w;
    }
    if (framing == seal_framing_stream)
        return s_len_prefix + max_body;
    if (max_body + 2u > duct_dgram_frag_mtu_cap) {
        size_t chunk_max  = duct_dgram_frag_mtu_cap - duct_dgram_frag_hdr_size;
        size_t stream_len = 2u + max_body;
        size_t k          = (stream_len + chunk_max - 1u) / chunk_max;
        size_t parity     = duct_min(stream_len, chunk_max) + duct_dgram_frag_hdr_size;
        return stream_len + k * duct_dgram_frag_hdr_size + parity;
    }
    return max_body;
}

static size_t s_custom_pdu_len(duct_view_u8 hdr)
{
    const uint8_t *h = hdr.data;
    size_t body = duct_load_be16(h);
    return body == 0u ? 0u : s_len_prefix + body;
}

static duct_result_t s_emit_wire(const custom_eng_t *e, duct_unseal_ctx_t *ctx,
                                 size_t len, uint8_t frame[static len])
{
    if (s_is_dgram(e)) {
        size_t ceil = duct_frag_ceil_of(ctx);
        if (len > ceil)
            return duct_frag_tx_emit(ctx, e->cfg->frag_key, ceil, len, frame)
                 ? rc_ok : rc_invalid_arg;
        return ctx->tx_append(ctx, (duct_view_u8){ .data = frame, .size = len })
             ? rc_ok : rc_again;
    }

    size_t total = s_len_prefix + len;
    duct_secret_array(uint8_t, stk, s_stk_scratch_cap);
    duct_auto_del duct_ptr_t(uint8_t) heap = nullptr;
    uint8_t *out = s_scratch_get(total, sizeof stk, stk, &heap);
    duct_do_if(!out, return rc_no_memory);
    duct_store_be16(out, (uint16_t)len);
    memcpy(out + s_len_prefix, frame, len);
    return ctx->tx_append(ctx, (duct_view_u8){ .data = out, .size = total })
         ? rc_ok : rc_again;
}

static void s_hs_begin_phase(custom_eng_t *e, custom_state_t target)
{
    s_hs_secrets_wipe(e);
    s_last_flight_drop(e);
    e->step = 0u;
    e->state = target;
    static const char domain[] = "DUCT-CUSTOM-V1";
    duct_discard e->cfg->hash->hash(e->cfg->hash->ctx,
                                    (duct_view_cu8){ .data = (const uint8_t *)domain, .size = sizeof domain - 1u },
                                    (duct_view_u8){ .data = s_hs_tr(e), .size = e->cfg->hash->hash_len });
}

static duct_result_t s_hs_install_keys(custom_eng_t *e)
{
    auto cfg  = e->cfg;
    auto kex  = cfg->kex;
    auto hash = cfg->hash;
    auto aead = cfg->aead;
    bool kex_ready = duct_has(e->flags, fl_ce_kex_priv) && duct_has(e->flags, fl_ce_kex_rem);
    duct_do_if(!kex_ready, return rc_invalid_arg);

    duct_secret_array(uint8_t, ss, duct_crypto_max_hash_size);
    bool dh_ok = kex->dh(kex->ctx,
                         (duct_view_cu8){ .data = s_hs_priv(e), .size = kex->priv_len },
                         (duct_view_cu8){ .data = s_hs_pub(e),  .size = kex->wire_pub_len },
                         (duct_view_cu8){ .data = s_hs_rem(e),  .size = kex->wire_pub_len },
                         (duct_view_u8){  .data = ss,           .size = kex->ss_len });
    duct_do_if(!dh_ok, return rc_invalid_arg);

    size_t hlen = hash->hash_len;
    duct_secret_array(uint8_t, prk, duct_crypto_max_hash_size);
    duct_view_u8 prk_v = { .data = prk, .size = hlen };
    bool hk_ok = hash->hmac(hash->ctx,
                            (duct_view_cu8){ .data = s_hs_tr(e), .size = hlen },
                            (duct_view_cu8){ .data = ss, .size = kex->ss_len },
                            prk_v);
    duct_do_if(!hk_ok, return rc_invalid_arg);

    duct_secret_array(uint8_t, k_i2r, duct_crypto_max_aead_key);
    duct_secret_array(uint8_t, k_r2i, duct_crypto_max_aead_key);
    duct_secret_array(uint8_t, exp_k, duct_crypto_max_hash_size);
    static const uint8_t l_i2r[] = "i2r", l_r2i[] = "r2i", l_exp[] = "exp";
    duct_view_cu8 prk_cv = { .data = prk, .size = hlen };
    hk_ok = hash->hmac(hash->ctx, prk_cv, (duct_view_cu8){ l_i2r, sizeof l_i2r - 1u },
                       (duct_view_u8){ k_i2r, aead->key_len })
         && hash->hmac(hash->ctx, prk_cv, (duct_view_cu8){ l_r2i, sizeof l_r2i - 1u },
                       (duct_view_u8){ k_r2i, aead->key_len })
         && hash->hmac(hash->ctx, prk_cv, (duct_view_cu8){ l_exp, sizeof l_exp - 1u },
                       (duct_view_u8){ exp_k, hlen });
    duct_do_if(!hk_ok, return rc_invalid_arg);

    /* Rotate active RX context into prev_rx_ctx while preserving tx/rx continuity. */
    s_aead_disarm(e, e->prev_rx_ctx, fl_ce_prev_armed);
    if (duct_has(e->flags, fl_ce_rx_armed)) {
        void *tmp = e->prev_rx_ctx;
        e->prev_rx_ctx = e->rx_ctx;
        e->rx_ctx = tmp;
        e->flags = duct_or(duct_and(e->flags, duct_not(fl_ce_rx_armed)), fl_ce_prev_armed);
    }
    s_aead_disarm(e, e->tx_ctx, fl_ce_tx_armed);

    bool init = e->role == seal_role_initiator;
    const uint8_t *tx_k = init ? k_i2r : k_r2i;
    const uint8_t *rx_k = init ? k_r2i : k_i2r;
    if (!aead->init(aead->prov_ctx, e->tx_ctx, (duct_view_cu8){ tx_k, aead->key_len }, aead_seal)
        || !aead->init(aead->prov_ctx, e->rx_ctx, (duct_view_cu8){ rx_k, aead->key_len }, aead_open)) {
        s_aead_disarm(e, e->tx_ctx, fl_ce_tx_armed);
        s_aead_disarm(e, e->rx_ctx, fl_ce_rx_armed);
        return rc_invalid_arg;
    }

    memcpy(s_exporter(e), exp_k, hlen);
    if (cfg->peer_id_len && cfg->peer_id_want)
        memcpy(s_peer_id(e), cfg->peer_id_want, cfg->peer_id_len);
    e->tx_seq = 0u;
    duct_dgram_replay_reset(&e->rx_replay);
    e->flags  = duct_or(e->flags, fl_ce_tx_armed, fl_ce_rx_armed, fl_ce_peer_ok);
    if (e->state == cs_rekey_hs) {
        e->flags = duct_or(e->flags, fl_ce_rekeyed);
        if (cfg->rekeys)
            atomic_fetch_add_explicit(cfg->rekeys, 1u, memory_order_release);
    }
    e->state  = cs_settled;
    s_hs_secrets_wipe(e);
    if (init)
        s_last_flight_drop(e);
    return rc_ok;
}

static duct_result_t s_hs_write_turn(custom_eng_t *e, duct_unseal_ctx_t *ctx)
{
    auto cfg  = e->cfg;
    auto st   = &cfg->steps[e->step];
    auto tr   = s_hs_tr(e);
    auto hash = cfg->hash;
    size_t total = s_step_wire_len(cfg, e->step);

    duct_ptr_t(uint8_t) owned = duct_new_secret(uint8_t, total);
    duct_do_if(!owned, return rc_no_memory);
    uint8_t *buf = duct_at(owned);
    size_t pos = 0u;
    buf[pos++] = (uint8_t)(e->state == cs_rekey_hs ? cm_hs_rekey : cm_hs_init);
    buf[pos++] = e->step;
    s_mix_hash(hash, tr, buf, 2u);

    if (duct_has(st->flags, fl_cstep_kex)) {
        auto k = cfg->kex;
        bool gen = k->keygen(k->ctx,
                             (duct_view_u8){ s_hs_priv(e), k->priv_len },
                             (duct_view_u8){ s_hs_pub(e),  k->wire_pub_len },
                             (duct_view_u8){});
        if (!gen) {
            duct_del(owned);
            return rc_invalid_arg;
        }
        e->flags = duct_or(e->flags, fl_ce_kex_priv);
        size_t wlen = cfg->kex->wire_pub_len;
        memcpy(buf + pos, s_hs_pub(e), wlen);
        s_mix_hash(hash, tr, buf + pos, wlen);
        pos += wlen;
    }
    if (duct_has(st->flags, fl_cstep_nonce)) {
        if (!duct_random_bytes(buf + pos, s_nonce_size)) {
            duct_del(owned);
            return rc_fatal;
        }
        s_mix_hash(hash, tr, buf + pos, s_nonce_size);
        pos += s_nonce_size;
    }
    if (duct_has(st->flags, fl_cstep_auth_blob) && st->blob_len > 0u) {
        if (!duct_random_bytes(buf + pos, st->blob_len)) {
            duct_del(owned);
            return rc_fatal;
        }
        s_mix_hash(hash, tr, buf + pos, st->blob_len);
        pos += st->blob_len;
    }
    if (duct_has(st->flags, fl_cstep_proof)) {
        bool mac_ok = hash->hmac(hash->ctx, (duct_view_cu8){ cfg->auth_key, sizeof cfg->auth_key },
                                 (duct_view_cu8){ tr, hash->hash_len },
                                 (duct_view_u8){ buf + pos, hash->hash_len });
        if (!mac_ok) {
            duct_del(owned);
            return rc_invalid_arg;
        }
        s_mix_hash(hash, tr, buf + pos, s_proof_size);
        pos += s_proof_size;
    }

    s_last_flight_drop(e);
    e->last_flight = duct_move(owned);
    e->last_flight_len = (uint16_t)pos;
    duct_result_t emit_rc = s_emit_wire(e, ctx, pos, duct_at(e->last_flight));
    duct_do_if(emit_rc != rc_ok, return emit_rc);

    ++e->step;
    if (e->step < cfg->n_steps && s_is_dgram(e) && ctx->arm && cfg->hs_rto_ms > 0u)
        duct_discard ctx->arm(ctx, cfg->hs_rto_ms);
    if (e->step == cfg->n_steps)
        return s_hs_install_keys(e);
    return rc_ok;
}

static duct_result_t s_hs_read_step(custom_eng_t *e, duct_view_u8 body, duct_unseal_ctx_t *ctx)
{
    auto cfg = e->cfg;
    duct_do_if(body.size < 2u, return rc_invalid_arg);
    const uint8_t *b = body.data;
    uint8_t msg_kind = b[0];
    uint8_t msg_step = b[1];

    /* Peer repeated an already acknowledged step of the same phase: re-emit cached reply. */
    if (e->last_flight) {
        uint8_t *lf = duct_at(e->last_flight);
        if (lf[0] == msg_kind && msg_step + 1u == lf[1])
            return s_emit_wire(e, ctx, e->last_flight_len, lf);
    }

    /* Responder enters rekey only on an explicit cm_hs_rekey step 0. */
    if (e->state == cs_settled && msg_kind == cm_hs_rekey
        && msg_step == 0u && e->role == seal_role_responder)
        s_hs_begin_phase(e, cs_rekey_hs);

    uint8_t want_kind = (uint8_t)(e->state == cs_rekey_hs ? cm_hs_rekey : cm_hs_init);
    bool bad_turn = e->state == cs_settled || msg_kind != want_kind
                 || msg_step != e->step || s_my_hs_turn(e);
    duct_do_if(bad_turn, return rc_invalid_arg);
    bool bad_len = body.size != s_step_wire_len(cfg, msg_step);
    duct_do_if(bad_len, return rc_invalid_arg);

    auto st   = &cfg->steps[msg_step];
    auto tr   = s_hs_tr(e);
    auto hash = cfg->hash;
    custom_eng_flags_t save_flags = e->flags;
    duct_secret_array(uint8_t, save_tr, duct_crypto_max_hash_size);
    memcpy(save_tr, tr, hash->hash_len);

    size_t pos = 2u;
    s_mix_hash(hash, tr, b, 2u);

    if (duct_has(st->flags, fl_cstep_kex)) {
        size_t wlen = cfg->kex->wire_pub_len;
        memcpy(s_hs_rem(e), b + pos, wlen);
        s_mix_hash(hash, tr, b + pos, wlen);
        e->flags = duct_or(e->flags, fl_ce_kex_rem);
        pos += wlen;
    }
    if (duct_has(st->flags, fl_cstep_nonce)) {
        s_mix_hash(hash, tr, b + pos, s_nonce_size);
        pos += s_nonce_size;
    }
    if (duct_has(st->flags, fl_cstep_auth_blob) && st->blob_len > 0u) {
        s_mix_hash(hash, tr, b + pos, st->blob_len);
        pos += st->blob_len;
    }
    if (duct_has(st->flags, fl_cstep_proof)) {
        duct_secret_array(uint8_t, want_mac, duct_crypto_max_hash_size);
        bool mac_ok = hash->hmac(hash->ctx, (duct_view_cu8){ cfg->auth_key, sizeof cfg->auth_key },
                                 (duct_view_cu8){ tr, hash->hash_len },
                                 (duct_view_u8){ want_mac, hash->hash_len });
        if (!mac_ok || !duct_ct_equal(want_mac, b + pos, s_proof_size)) {
            memcpy(tr, save_tr, hash->hash_len);
            if (duct_has(st->flags, fl_cstep_kex))
                duct_secure_zero(s_hs_rem(e), cfg->kex->wire_pub_len);
            e->flags = save_flags;
            return rc_invalid_arg;
        }
        s_mix_hash(hash, tr, b + pos, s_proof_size);
    }

    ++e->step;
    if (e->step == cfg->n_steps)
        return s_hs_install_keys(e);
    if (s_my_hs_turn(e))
        return s_hs_write_turn(e, ctx);
    return rc_ok;
}

static duct_result_t s_open_tp(custom_eng_t *e, duct_view_u8 body, duct_unseal_ctx_t *ctx)
{
    bool rx_ready = duct_has(e->flags, fl_ce_rx_armed);
    duct_do_if(!rx_ready, return rc_invalid_arg);
    size_t csz = s_ctr_width(e);
    size_t ovh = e->base.vtbl->pdu_overhead - e->base.vtbl->pdu_hdr_size;
    duct_do_if(body.size <= ovh, return rc_invalid_arg);

    const uint8_t *b = body.data;
    uint64_t seq = s_is_dgram(e)
                 ? duct_dgram_replay_expand32(&e->rx_replay, duct_load_be32(b + 1u))
                 : duct_load_be64(b + 1u);
    auto aead = e->cfg->aead;
    uint8_t nonce[duct_crypto_max_nonce_size];
    s_nonce_encode(nonce, aead->nonce_len, aead->nonce_fmt, seq);

    size_t ct_len = body.size - (1u + csz);
    size_t pt_len = ct_len - aead->tag_len;
    size_t cap = 0u;
    uint8_t *dst = ctx->reserve(ctx, &cap);
    duct_do_if(!dst || cap < pt_len, return rc_invalid_arg);

    duct_view_cu8 ad = { .data = b, .size = 1u + csz };
    duct_view_cu8 ct = { .data = b + 1u + csz, .size = ct_len };

    duct_view_cu8 nonce_v = { .data = nonce, .size = aead->nonce_len };
    duct_view_u8 dst_v = { .data = dst, .size = cap };
    /* Verify AEAD tag before committing replay state so unauthenticated packets cannot advance rx_top. */
    bool opened_cur = s_replay_can_accept(e, seq)
                   && aead->open(aead->prov_ctx, e->rx_ctx, nonce_v, ad, ct, dst_v);
    bool opened_prev = false;
    if (opened_cur) {
        s_replay_commit(e, seq);
        s_aead_disarm(e, e->prev_rx_ctx, fl_ce_prev_armed);
        s_last_flight_drop(e);
    } else if (duct_has(e->flags, fl_ce_prev_armed)) {
        opened_prev = aead->open(aead->prov_ctx, e->prev_rx_ctx, nonce_v, ad, ct, dst_v);
        if (opened_prev)
            s_last_flight_drop(e);
    }
    duct_do_if(!opened_cur && !opened_prev, return rc_invalid_arg);
    return ctx->commit(ctx, pt_len) ? rc_ok : rc_invalid_arg;
}

static duct_seal_engine_t *
s_custom_create(const duct_seal_engine_vtbl_t *vt, void *raw_cfg, duct_seal_role_t role)
{
    const custom_cfg_t *cfg = raw_cfg;
    bool ok = cfg && cfg->kex && cfg->kex->kind == kex_dh && cfg->kex->dh
           && cfg->kex->wire_pub_len > 0u && cfg->kex->ss_len <= duct_crypto_max_hash_size
           && cfg->hash && cfg->hash->hash && cfg->hash->hashv && cfg->hash->hmac
           && cfg->hash->hash_len >= s_proof_size && cfg->hash->hash_len <= duct_crypto_max_hash_size
           && cfg->aead && cfg->aead->init && cfg->aead->fini && cfg->aead->seal && cfg->aead->open
           && cfg->aead->nonce_len >= 8u && cfg->aead->nonce_len <= duct_crypto_max_nonce_size
           && cfg->n_steps > 0u && cfg->n_steps <= s_max_hs_steps && cfg->steps
           && duct_seal_role_valid(role);
    duct_do_if(!ok, return nullptr);

    size_t stride   = s_ctx_stride(cfg->aead);
    size_t hs_bytes = (size_t)cfg->kex->priv_len + 2u * cfg->kex->wire_pub_len + cfg->hash->hash_len;
    size_t off_exp  = 0u, off_hs = 0u, off_peer = 0u, tail = 0u;
    bool ovf = duct_ckd_mul(&off_exp, 3u, stride)
            || duct_ckd_add(&off_hs, off_exp, cfg->hash->hash_len)
            || duct_ckd_add(&off_peer, off_hs, hs_bytes)
            || duct_ckd_add(&tail, off_peer, cfg->peer_id_len)
            || off_peer > UINT16_MAX || tail > UINT32_MAX;
    duct_do_if(ovf, return nullptr);

    auto e = duct_at(duct_new_secret(custom_eng_t, 1u, alignof(custom_eng_t), tail));
    duct_do_if(!e, return nullptr);

    e->base.vtbl    = vt;
    e->cfg          = cfg;
    e->slab_len     = (uint32_t)tail; /* Initialize counted_by before indexing slab[]. */
    e->tx_ctx       = e->slab;
    e->rx_ctx       = e->slab + stride;
    e->prev_rx_ctx  = e->slab + 2u * stride;
    e->off_exporter = (uint16_t)off_exp;
    e->off_hs       = (uint16_t)off_hs;
    e->off_peer_id  = (uint16_t)off_peer;
    e->role         = role;
    s_hs_begin_phase(e, cs_hs_active);
    return &e->base;
}

static void s_custom_destroy(duct_seal_engine_t *eng)
{
    auto e = DUCT_CAST(custom_eng_t, base, eng);
    s_aead_disarm(e, e->tx_ctx, fl_ce_tx_armed);
    s_aead_disarm(e, e->rx_ctx, fl_ce_rx_armed);
    s_aead_disarm(e, e->prev_rx_ctx, fl_ce_prev_armed);
    duct_frag_rx_reset(&e->frag);
    s_last_flight_drop(e);
    duct_del(e);
}

static void s_custom_start(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(custom_eng_t, base, eng);
    if (e->state == cs_hs_active && e->step == 0u && s_my_hs_turn(e))
        duct_discard s_hs_write_turn(e, ctx);
}

static duct_result_t s_custom_unseal(duct_seal_engine_t *eng, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(custom_eng_t, base, eng);
    bool dg = s_is_dgram(e);
    size_t hdr = dg ? 0u : s_len_prefix;
    duct_do_if(pdu.size <= hdr, return rc_invalid_arg);

    uint8_t *pdata = pdu.data;
    duct_view_u8 body = { .data = pdata + hdr, .size = pdu.size - hdr };
    duct_auto_del duct_ptr_t(uint8_t) hold = nullptr;

    if (dg) {
        if (duct_frag_is_done(e->cfg->frag_key, body, e->last_done_fid))
            return rc_ok;
        duct_frag_step_rc_t frc = duct_frag_rx_step(&e->frag, &e->last_done_fid,
                                                    e->cfg->frag_key, body,
                                                    e->base.vtbl->engine_hs_budget, &body, &hold);
        if (frc == frag_step_yield)
            return rc_ok;
        duct_do_if(frc == frag_step_bad, return rc_invalid_arg);
    }

    duct_do_if(body.size == 0u, return rc_invalid_arg);
    const uint8_t *b = body.data;
    switch ((custom_msg_kind_t)b[0]) {
    case cm_hs_init:
    case cm_hs_rekey:
        return s_hs_read_step(e, body, ctx);
    case cm_tp_data:
        return s_open_tp(e, body, ctx);
    case cm_kind_count:
        break;
    }
    return rc_invalid_arg;
}

static size_t s_custom_unseal_size(duct_seal_engine_t *eng, duct_view_u8 pdu)
{
    auto e = DUCT_CAST(custom_eng_t, base, eng);
    if (!duct_has(e->flags, fl_ce_rx_armed))
        return 0u;
    size_t framed = e->base.vtbl->pdu_overhead;
    return pdu.size > framed ? pdu.size - framed : 0u;
}

static size_t s_custom_seal_size(duct_seal_engine_t *eng, size_t pt_len)
{
    auto e = DUCT_CAST(custom_eng_t, base, eng);
    if (!duct_has(e->flags, fl_ce_tx_armed))
        return 0u;
    return e->base.vtbl->pdu_overhead + pt_len;
}

static duct_result_t s_custom_seal(duct_seal_engine_t *eng, const duct_view_u8 *spans, size_t n, duct_view_u8 dst)
{
    auto e = DUCT_CAST(custom_eng_t, base, eng);
    size_t hdr = s_is_dgram(e) ? 0u : s_len_prefix;
    size_t csz = s_ctr_width(e);
    size_t pt_len = 0u;
    for (size_t i = 0u; i < n; ++i)
        pt_len += spans[i].size;

    uint8_t *out = dst.data;
    uint64_t seq = e->tx_seq++;
    size_t body_len = 1u + csz + pt_len + e->cfg->aead->tag_len;
    if (!out || dst.size < hdr + body_len)
        return rc_invalid_arg;
    if (hdr)
        duct_store_be16(out, (uint16_t)body_len);

    out[hdr] = cm_tp_data;
    if (s_is_dgram(e))
        duct_store_be32(out + hdr + 1u, (uint32_t)seq);
    else
        duct_store_be64(out + hdr + 1u, seq);

    auto aead = e->cfg->aead;
    uint8_t nonce[duct_crypto_max_nonce_size];
    s_nonce_encode(nonce, aead->nonce_len, aead->nonce_fmt, seq);
    duct_view_cu8 ad = { .data = out + hdr, .size = 1u + csz };
    duct_view_cu8 nonce_v = { .data = nonce, .size = aead->nonce_len };
    duct_view_u8 out_v = { .data = out + hdr + 1u + csz, .size = pt_len + aead->tag_len };
    duct_discard aead->seal(aead->prov_ctx, e->tx_ctx, nonce_v, ad, spans, n, out_v);
    return rc_ok;
}

static duct_result_t s_custom_rekey(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(custom_eng_t, base, eng);
    if (e->role != seal_role_initiator || e->state != cs_settled)
        return rc_ok;
    s_hs_begin_phase(e, cs_rekey_hs);
    duct_result_t rc = s_hs_write_turn(e, ctx);
    if (rc != rc_ok) {
        s_hs_secrets_wipe(e);
        s_last_flight_drop(e);
        e->state = cs_settled;
        return rc_again;
    }
    return rc_ok;
}

static void s_custom_retry(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(custom_eng_t, base, eng);
    if (!e->last_flight || e->state == cs_settled || e->retries >= s_max_retries)
        return;
    ++e->retries;
    duct_discard s_emit_wire(e, ctx, e->last_flight_len, duct_at(e->last_flight));
    if (ctx->arm && e->cfg->hs_rto_ms > 0u)
        duct_discard ctx->arm(ctx, e->cfg->hs_rto_ms);
}

static duct_view_u8 s_custom_peer_id(duct_seal_engine_t *eng)
{
    auto e = DUCT_CAST(custom_eng_t, base, eng);
    if (!duct_has(e->flags, fl_ce_peer_ok))
        return (duct_view_u8){};
    return (duct_view_u8){ .data = s_peer_id(e), .size = e->cfg->peer_id_len };
}

static bool s_custom_derive(duct_seal_engine_t *eng, const char *label, duct_view_u8 out)
{
    auto e = DUCT_CAST(custom_eng_t, base, eng);
    auto h = e->cfg->hash;
    bool peer_ready = duct_has(e->flags, fl_ce_peer_ok);
    duct_do_if(!peer_ready || !label || !out.data || out.size == 0u || out.size > h->hash_len,
               return false);
    duct_secret_array(uint8_t, tmp, duct_crypto_max_hash_size);
    bool ok = h->hmac(h->ctx, (duct_view_cu8){ s_exporter(e), h->hash_len },
                      (duct_view_cu8){ (const uint8_t *)label, strlen(label) },
                      (duct_view_u8){ tmp, h->hash_len });
    if (ok)
        memcpy(out.data, tmp, out.size);
    return ok;
}

static duct_result_t s_custom_vtbl_make(duct_seal_engine_vtbl_t *out,
                                        duct_seal_framing_t framing,
                                        const custom_cfg_t *cfg,
                                        size_t hs_budget)
{
    duct_do_if(!out || !cfg || !cfg->aead, return rc_invalid_arg);
    bool is_dgram = framing == seal_framing_datagram;
    duct_do_if(framing != seal_framing_stream && !is_dgram, return rc_invalid_arg);

    size_t min_hs = s_max_flight_wire_len(cfg, framing);
    size_t eff_hs = hs_budget ? hs_budget : min_hs;
    size_t hdr    = is_dgram ? 0u : s_len_prefix;
    size_t ctr_w  = is_dgram ? s_dgram_ctr_size : s_stream_ctr_size;

    *out = (duct_seal_engine_vtbl_t){
        .create           = s_custom_create,
        .destroy          = s_custom_destroy,
        .unseal           = s_custom_unseal,
        .unseal_size      = s_custom_unseal_size,
        .peer_identity    = s_custom_peer_id,
        .derive           = s_custom_derive,
        .pdu_overhead     = hdr + 1u + ctr_w + cfg->aead->tag_len,
        .pdu_hdr_size     = hdr,
        .pdu_len          = is_dgram ? nullptr : s_custom_pdu_len,
        .pdu_ct_max       = duct_seal_pdu_ct_max,
        .engine_hs_budget = eff_hs,
        .flags            = is_dgram ? fl_seal_dgram_ok : fl_seal_none,
        .name             = is_dgram ? "custom-pq-dgram" : "custom-pq-stream",
        .seal_size        = s_custom_seal_size,
        .seal             = s_custom_seal,
        .start            = s_custom_start,
        .rekey            = s_custom_rekey,
        .retry            = is_dgram ? s_custom_retry : nullptr,
    };
    return rc_ok;
}

/* ── Application driver exercising both TCP and UDP over the same engine ── */

static const char s_ping1[] = "custom-roundtrip-1";
static const char s_ping2[] = "custom-roundtrip-trigger-rekey";
static const char s_ping3[] = "custom-roundtrip-post-rekey";
static const uint8_t s_srv_id[] = "srv-pq-node";
static const uint8_t s_cli_id[] = "cli-pq-node";

typedef enum : unsigned {
    fl_run_none     = 0u,
    fl_run_srv_auth = 1u << 0,
    fl_run_cli_auth = 1u << 1,
    fl_run_pong1    = 1u << 2,
    fl_run_pong2    = 1u << 3,
    fl_run_pong3    = 1u << 4,
    fl_run_all      = fl_run_srv_auth | fl_run_cli_auth | fl_run_pong1 | fl_run_pong2 | fl_run_pong3,
} run_flags_t;

typedef struct {
    duct_engine_t       *io;
    atomic_uint          done_mask;
    atomic_uint          rekeys;
    const char *volatile err;
} run_ctx_t;

typedef struct {
    run_ctx_t       *app;
    uint8_t          phase;
    duct_timer_id_t  tid;
} cli_sess_state_t;

static duct_result_t s_srv_on_frame([[maybe_unused]] duct_session_t *s,
                                    [[maybe_unused]] duct_conn_id_t conn_id,
                                    const duct_frame_t *frame,
                                    duct_response_t *out,
                                    [[maybe_unused]] void *proto_state)
{
    duct_response_echo(out, frame);
    return rc_ok;
}

static void s_check_auth(run_ctx_t *app, duct_view_u8 identity,
                         size_t want_len, const uint8_t want[static want_len],
                         run_flags_t bit)
{
    if (app && identity.size == want_len && duct_ct_equal(identity.data, want, want_len))
        atomic_fetch_or_explicit(&app->done_mask, bit, memory_order_release);
}

static void s_srv_on_auth([[maybe_unused]] duct_session_t *s,
                          [[maybe_unused]] duct_conn_id_t conn_id,
                          duct_view_u8 identity,
                          [[maybe_unused]] duct_response_t *out,
                          void *proto_state)
{
    s_check_auth(proto_state, identity, sizeof s_cli_id - 1u, s_cli_id, fl_run_srv_auth);
}

static void s_cli_on_auth([[maybe_unused]] duct_session_t *s,
                          [[maybe_unused]] duct_conn_id_t conn_id,
                          duct_view_u8 identity,
                          [[maybe_unused]] duct_response_t *out,
                          void *proto_state)
{
    cli_sess_state_t *st = proto_state;
    s_check_auth(st ? st->app : nullptr, identity, sizeof s_srv_id - 1u, s_srv_id, fl_run_cli_auth);
}

static duct_result_t s_cli_create_state([[maybe_unused]] duct_session_t *s, void *ctx, void **out)
{
    auto st = duct_new(cli_sess_state_t);
    duct_do_if(!st, return rc_no_memory);
    st->app = ctx;
    *out = st;
    return rc_ok;
}

static void s_cli_destroy_state([[maybe_unused]] duct_session_t *s,
                                [[maybe_unused]] void *ctx, void *state)
{
    duct_del(state);
}

static duct_result_t s_cli_on_open([[maybe_unused]] duct_session_t *s,
                                   [[maybe_unused]] duct_handle_t tok,
                                   [[maybe_unused]] void *user_ctx,
                                   duct_response_t *out,
                                   [[maybe_unused]] void *proto_state)
{
    out->payload = duct_view_bytes((duct_view_cc){ s_ping1, sizeof s_ping1 - 1u });
    out->flags = fl_send_static;
    return rc_ok;
}

static duct_result_t s_cli_on_frame([[maybe_unused]] duct_session_t *s,
                                    [[maybe_unused]] duct_conn_id_t conn_id,
                                    const duct_frame_t *frame,
                                    duct_response_t *out,
                                    void *proto_state)
{
    cli_sess_state_t *st = proto_state;
    auto app = st->app;
    if (st->phase == 0u) {
        size_t w1 = sizeof s_ping1 - 1u;
        if (frame->payload.size == w1 && memcmp(frame->payload.data, s_ping1, w1) == 0) {
            atomic_fetch_or_explicit(&app->done_mask, fl_run_pong1, memory_order_release);
            st->phase = 1u;
            /* Delay past seal_key_lifetime_ms so ping2 triggers post-send multi-step rekey. */
            out->control.timer.delay_ms = 50u;
            out->control.timer.key      = s_timer_key_round;
            out->control.timer.id_out   = &st->tid;
        } else {
            app->err = "ping1 mismatch";
            duct_engine_request_stop(app->io);
        }
    } else if (st->phase == 1u) {
        size_t w2 = sizeof s_ping2 - 1u;
        if (frame->payload.size == w2 && memcmp(frame->payload.data, s_ping2, w2) == 0) {
            atomic_fetch_or_explicit(&app->done_mask, fl_run_pong2, memory_order_release);
            st->phase = 2u;
            /* Wait for 4-flight rekey completion so ping3 traverses the new key epoch. */
            out->control.timer.delay_ms = 40u;
            out->control.timer.key      = s_timer_key_rekey;
            out->control.timer.id_out   = &st->tid;
        } else {
            app->err = "ping2 mismatch";
            duct_engine_request_stop(app->io);
        }
    } else if (st->phase == 2u) {
        size_t w3 = sizeof s_ping3 - 1u;
        if (frame->payload.size == w3 && memcmp(frame->payload.data, s_ping3, w3) == 0) {
            atomic_fetch_or_explicit(&app->done_mask, fl_run_pong3, memory_order_release);
            st->phase = 3u;
        } else {
            app->err = "ping3 mismatch";
        }
        duct_engine_request_stop(app->io);
    }
    return rc_ok;
}

static duct_result_t s_cli_on_timer([[maybe_unused]] duct_session_t *s,
                                    duct_response_t *out,
                                    void *proto_state,
                                    [[maybe_unused]] uint64_t arg)
{
    const cli_sess_state_t *st = proto_state;
    bool post_rekey = st && st->phase == 2u;
    const char *msg = post_rekey ? s_ping3 : s_ping2;
    size_t len      = post_rekey ? (sizeof s_ping3 - 1u) : (sizeof s_ping2 - 1u);
    out->payload = duct_view_bytes((duct_view_cc){ msg, len });
    out->flags = fl_send_static;
    return rc_ok;
}

static duct_result_t s_on_error(duct_session_t *s,
                                duct_result_t error,
                                [[maybe_unused]] duct_response_t *out,
                                void *proto_state)
{
    if (error == rc_again || error == rc_frame_too_large)
        return rc_ok;
    const cli_sess_state_t *st = s ? proto_state : nullptr;
    run_ctx_t *app = st ? st->app : proto_state;
    if (app) {
        if (!app->err)
            app->err = "transport/handshake error";
        duct_engine_request_stop(app->io);
    }
    return rc_ok;
}

static duct_result_t s_srv_state_pass([[maybe_unused]] duct_session_t *s, void *ctx, void **out)
{
    *out = ctx;
    return rc_ok;
}

static duct_result_t s_run_transport(duct_seal_framing_t framing, duct_listener_kind_t lkind,
                                     duct_xport_t xport, custom_cfg_t *srv_cfg, custom_cfg_t *cli_cfg)
{
    duct_seal_engine_vtbl_t srv_vt = {}, cli_vt = {};
    if (s_custom_vtbl_make(&srv_vt, framing, srv_cfg, 0u) != rc_ok
        || s_custom_vtbl_make(&cli_vt, framing, cli_cfg, 0u) != rc_ok)
        return rc_invalid_arg;

    uint16_t ceil = framing == seal_framing_datagram ? 900u : 0u;
    duct_wire_t *srv_wire = nullptr, *cli_wire = nullptr;
    duct_proto_t *srv_proto = nullptr, *cli_proto = nullptr;
    duct_engine_t *io = nullptr;
    duct_result_t res = rc_no_memory;

    srv_wire = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .engine = &srv_vt, .engine_cfg = srv_cfg,
        .role = seal_role_responder, .framing = framing, .opening_ceiling = ceil,
    });
    cli_wire = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .engine = &cli_vt, .engine_cfg = cli_cfg,
        .role = seal_role_initiator, .framing = framing, .opening_ceiling = ceil,
    });
    if (!srv_wire || !cli_wire)
        goto cleanup;

    run_ctx_t app = {};
    srv_cfg->rekeys = &app.rekeys;
    cli_cfg->rekeys = &app.rekeys;
    srv_proto = duct_proto_create(&(duct_proto_cfg_t){
        .name             = "custom-srv",
        .wire             = srv_wire,
        .on_frame         = s_srv_on_frame,
        .create_state     = s_srv_state_pass,
        .create_state_ctx = &app,
        .on_peer_auth     = s_srv_on_auth,
        .max_response     = 4096u,
    });
    cli_proto = duct_proto_create(&(duct_proto_cfg_t){
        .name             = "custom-cli",
        .wire             = cli_wire,
        .on_frame         = s_cli_on_frame,
        .create_state     = s_cli_create_state,
        .destroy_state    = s_cli_destroy_state,
        .create_state_ctx = &app,
        .on_session_open  = s_cli_on_open,
        .on_error         = s_on_error,
        .on_timer         = s_cli_on_timer,
        .on_peer_auth     = s_cli_on_auth,
        .max_response     = 4096u,
    });
    if (!srv_proto || !cli_proto)
        goto cleanup;
    srv_proto->owned_wire = srv_wire;
    cli_proto->owned_wire = cli_wire;
    srv_wire = cli_wire = nullptr;

    io = duct_engine_launch(&(duct_engine_cfg_t){
        .io_threads           = 1u,
        .workers              = 1u,
        .seal_key_lifetime_ms = 20u,
    });
    if (!io)
        goto cleanup;
    app.io = io;

    uint16_t port = 0u;
    const duct_proto_t *protos[1] = { srv_proto };
    res = duct_listener_bind(io, &(duct_listener_cfg_t){
        .kind = lkind, .addr = "127.0.0.1", .n_protos = 1u, .protos = protos,
    }, &port, nullptr, 0u, nullptr);
    if (res != rc_ok)
        goto cleanup;

    char addr[64];
    snprintf(addr, sizeof addr, "127.0.0.1:%u", (unsigned)port);
    res = duct_io_connect(io, addr, cli_proto, &app, xport);
    if (res != rc_ok)
        goto cleanup;

    duct_engine_wait(io);
    unsigned mask   = atomic_load_explicit(&app.done_mask, memory_order_acquire);
    unsigned rekeys = atomic_load_explicit(&app.rekeys, memory_order_acquire);
    if (app.err || (mask & fl_run_all) != fl_run_all || rekeys < 2u) {
        fprintf(stderr, "custom_seal_engine: %s failed (%s, mask=0x%x, rekeys=%u)\n",
                framing == seal_framing_datagram ? "UDP" : "TCP",
                app.err ? app.err : "incomplete", mask, rekeys);
        res = rc_invalid_arg;
    }

cleanup:
    srv_cfg->rekeys = nullptr;
    cli_cfg->rekeys = nullptr;
    if (io)
        duct_engine_destroy(io);
    if (cli_proto)
        duct_proto_destroy(cli_proto);
    else if (cli_wire)
        duct_wire_destroy(cli_wire);
    if (srv_proto)
        duct_proto_destroy(srv_proto);
    else if (srv_wire)
        duct_wire_destroy(srv_wire);
    return res;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);

    auto kex  = duct_crypto_kex_ossl_x25519();
    auto hash = duct_crypto_hash_ossl_sha256();
    auto aead = duct_crypto_aead_ossl_chachapoly();
    if (!kex || !hash || !aead) {
        fprintf(stderr, "custom_seal_engine: OpenSSL crypto providers unavailable\n");
        return 1;
    }

    /* 4-flight mutually authenticated handshake with oversized blobs (> 900B UDP ceiling). */
    static const custom_step_t steps[4] = {
        { .flags = fl_cstep_kex | fl_cstep_nonce | fl_cstep_auth_blob, .blob_len = 1400u },
        { .flags = fl_cstep_kex | fl_cstep_nonce | fl_cstep_auth_blob | fl_cstep_proof, .blob_len = 1500u },
        { .flags = fl_cstep_proof, .blob_len = 0u },
        { .flags = fl_cstep_proof, .blob_len = 0u },
    };

    custom_cfg_t srv_cfg = {
        .kex = kex, .hash = hash, .aead = aead,
        .n_steps = 4u, .steps = steps,
        .peer_id_len = sizeof s_cli_id - 1u, .peer_id_want = s_cli_id,
        .hs_rto_ms = 200u,
    };
    custom_cfg_t cli_cfg = {
        .kex = kex, .hash = hash, .aead = aead,
        .n_steps = 4u, .steps = steps,
        .peer_id_len = sizeof s_srv_id - 1u, .peer_id_want = s_srv_id,
        .hs_rto_ms = 200u,
    };
    if (!duct_random_bytes(srv_cfg.frag_key, sizeof srv_cfg.frag_key)
        || !duct_random_bytes(srv_cfg.auth_key, sizeof srv_cfg.auth_key))
        return 1;
    memcpy(cli_cfg.frag_key, srv_cfg.frag_key, sizeof cli_cfg.frag_key);
    memcpy(cli_cfg.auth_key, srv_cfg.auth_key, sizeof cli_cfg.auth_key);

    duct_result_t tcp_rc = s_run_transport(seal_framing_stream, listener_stream, x_tcp, &srv_cfg, &cli_cfg);
    duct_result_t udp_rc = s_run_transport(seal_framing_datagram, listener_dgram, x_udp_peer, &srv_cfg, &cli_cfg);

    duct_secure_zero(&srv_cfg, sizeof srv_cfg);
    duct_secure_zero(&cli_cfg, sizeof cli_cfg);

    if (tcp_rc != rc_ok || udp_rc != rc_ok)
        return 1;

    printf("custom_seal_engine: OK (TCP stream + UDP frag-dgram, 4-flight non-Noise vtbl, rekey)\n");
    return 0;
}
