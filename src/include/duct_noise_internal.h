/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#ifndef DUCT_NOISE_INTERNAL_H
#define DUCT_NOISE_INTERNAL_H

#include "duct_noise.h"
#include "duct_core.h"
#include "duct_types.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

static constexpr size_t duct_noise_tag_size = 16u;

static constexpr size_t duct_noise_pdu_ct_max = 16384u;

static constexpr size_t duct_noise_max_prog_insns = 28u;

typedef struct duct_noise_prog_res {
    const char       *name;
    uint8_t           n_msgs;
    uint8_t           n_insns;
    uint8_t           pre_init_mask;
    uint8_t           pre_resp_mask;
    bool              has_psk;
    duct_noise_insn_t insns[duct_noise_max_prog_insns]; /* bounded handshake bytecode per suite */
} duct_noise_prog_res_t;

static_assert(sizeof(duct_noise_prog_res_t) == 128u,
    "duct_noise_prog_res_t fits two 64-byte cachelines");

typedef struct duct_noise_suite_res {
    duct_noise_prog_res_t     primary;
    duct_noise_prog_res_t     rekey;
    const void               *slot_alg[duct_noise_max_kex_slots]; /* KEX or SIG provider per slot */
    const duct_crypto_hash_t *hash;
    const duct_crypto_aead_t *aead;
    duct_noise_wire_fmt_t     fmt;
    duct_noise_slot_flags_t   slot_flags[duct_noise_max_kex_slots]; /* role + sig flags per slot */
    uint8_t                   psk_lens[duct_noise_max_psk_slots];   /* bounded by 4 PSK slots per suite */
    duct_noise_rekey_flags_t  rekey_flags;
    duct_seal_framing_t       resolved_framing;
    uint8_t                   n_psk_slots;
    uint8_t                   n_slots;
    uint8_t                   n_static_slots;
    uint8_t                   hash_len;
    uint8_t                   key_len;
    uint8_t                   tag_len;
    uint8_t                   ss_len;
} duct_noise_suite_res_t;

static_assert(sizeof(duct_noise_suite_res_t) == 384u,
    "duct_noise_suite_res_t fits six 64-byte cachelines");

static_assert(sizeof(duct_noise_resolved_t) == sizeof(duct_noise_suite_res_t)
              && alignof(duct_noise_resolved_t) >= alignof(duct_noise_suite_res_t),
    "duct_noise_resolved_t matches duct_noise_suite_res_t layout");

static inline uint8_t duct_noise_slot_bit(uint8_t slot)
{
    return (uint8_t)(1u << slot);
}

static inline bool duct_noise_res_slot_is_sig(const duct_noise_suite_res_t *su, uint8_t i)
{
    return duct_has(su->slot_flags[i], fl_nslot_sig);
}

static inline const duct_crypto_kex_t *duct_noise_res_slot_kex(const duct_noise_suite_res_t *su, uint8_t i)
{
    return (const duct_crypto_kex_t *)su->slot_alg[i];
}

static inline const duct_crypto_sig_t *duct_noise_res_slot_sig(const duct_noise_suite_res_t *su, uint8_t i)
{
    return (const duct_crypto_sig_t *)su->slot_alg[i];
}

static inline size_t duct_noise_res_slot_pub_len(const duct_noise_suite_res_t *su, uint8_t i)
{
    return duct_noise_res_slot_is_sig(su, i)
         ? duct_noise_res_slot_sig(su, i)->pub_len
         : duct_noise_res_slot_kex(su, i)->wire_pub_len;
}

static inline size_t duct_noise_res_slot_priv_len(const duct_noise_suite_res_t *su, uint8_t i)
{
    return duct_noise_res_slot_is_sig(su, i)
         ? duct_noise_res_slot_sig(su, i)->priv_len
         : duct_noise_res_slot_kex(su, i)->priv_len;
}

static inline const char *duct_noise_res_slot_name(const duct_noise_suite_res_t *su, uint8_t i)
{
    return duct_noise_res_slot_is_sig(su, i)
         ? duct_noise_res_slot_sig(su, i)->name
         : duct_noise_res_slot_kex(su, i)->name;
}

[[nodiscard]] bool duct_noise_suite_resolve_diag(const duct_noise_suite_t *suite, duct_seal_framing_t framing,
                                                 duct_noise_suite_res_t *out, duct_noise_diag_t *out_diag);
[[nodiscard]] bool duct_noise_suite_resolve(const duct_noise_suite_t *suite, duct_seal_framing_t framing,
                                            duct_noise_suite_res_t *out);
[[nodiscard]] bool duct_noise_suite_warm_up(const duct_noise_suite_res_t *su);

size_t duct_noise_prog_msg_size_for(const duct_noise_suite_res_t *su,
                                    const duct_noise_prog_res_t *prog, unsigned msg_idx);
size_t duct_noise_prog_msg_max_size(const duct_noise_suite_res_t *su, unsigned msg_idx);
bool   duct_noise_prog_step_has_op(const duct_noise_prog_res_t *prog, unsigned msg_idx, duct_noise_op_t op);
uint8_t duct_noise_prog_step_static_mask(const duct_noise_prog_res_t *prog, unsigned msg_idx);
bool   duct_noise_prog_has_op(const duct_noise_prog_res_t *prog, duct_noise_op_t op);
size_t duct_noise_suite_static_pub_len(const duct_noise_suite_res_t *su);

duct_zero_regs duct_noise_hs_t *
duct_noise_hs_create_for_suite(const duct_noise_suite_res_t *su,
                               size_t n_statics, const duct_noise_static_slot_t *statics,
                               size_t n_psks, const duct_view_cu8 *psks,
                               duct_view_cu8 mask_key, bool is_initiator, duct_view_cu8 prologue);

duct_nonnull(1, 2, 4) void
duct_noise_hs_set_ss_cache(duct_noise_hs_t *hs, uint8_t *cache, size_t cache_len,
                           const uint8_t *peer, size_t peer_len);

duct_nonnull(1) const duct_noise_suite_res_t *duct_noise_hs_suite(const duct_noise_hs_t *hs);

static constexpr uint8_t duct_noise_mask_msg1 = 1u;
static constexpr uint8_t duct_noise_mask_msg2 = 2u;

duct_nonnull(1, 6) bool
duct_noise_ephemeral_mask_with(const duct_crypto_hash_t *hash, duct_view_cu8 mask_key,
                               uint8_t msg, duct_view_cu8 tag,
                               size_t mask_len, uint8_t out[static mask_len]);

duct_nonnull(1, 3, 4) bool
duct_noise_ephemeral_mask(const uint8_t psk[static duct_noise_key_size], uint8_t msg,
                          const uint8_t tag[static duct_noise_tag_size],
                          uint8_t out[static duct_noise_key_size]);

static constexpr unsigned duct_noise_replay_window_bits = 2048u;
static constexpr unsigned duct_noise_replay_window_words =
    duct_noise_replay_window_bits / 64u;

static constexpr uint64_t duct_noise_seal_counter_max =
    UINT64_MAX - (UINT64_C(1) << 16u);

typedef enum duct_tp_flags : uint8_t {
    fl_tp_none           = 0u,
    fl_tp_replay_started = 1u << 0,
    fl_tp_send_ctx_init  = 1u << 1,
    fl_tp_recv_ctx_init  = 1u << 2,
} duct_tp_flags_t;

typedef struct duct_noise_transport {
    const duct_crypto_aead_t    *aead;
    const duct_noise_tp_codec_t *tp_codec;
    uint64_t                     send_counter;
    uint64_t                     replay_top;
    uint16_t                     ctx_stride;
    uint8_t                      counter_size;
    duct_tp_flags_t              flags;
    alignas(16) uint8_t          tail[];
} duct_noise_transport_t;

static constexpr size_t duct_noise_counter_size = 8u;
static constexpr size_t duct_noise_counter_compact_size = 4u;

static inline size_t duct_noise_transport_ctx_stride(const duct_noise_transport_t *t)
{
    return t->ctx_stride;
}

static inline uint8_t *duct_noise_transport_send_key(duct_noise_transport_t *t)
{
    return t->tail + 2u * duct_noise_transport_ctx_stride(t);
}

static inline uint8_t *duct_noise_transport_recv_key(duct_noise_transport_t *t)
{
    return duct_noise_transport_send_key(t) + t->aead->key_len;
}

static inline void *duct_noise_transport_send_ctx(duct_noise_transport_t *t)
{
    return t->tail;
}

static inline void *duct_noise_transport_recv_ctx(duct_noise_transport_t *t)
{
    return t->tail + duct_noise_transport_ctx_stride(t);
}

static inline size_t duct_noise_transport_bitmap_off(const duct_noise_transport_t *t)
{
    size_t after_keys = 2u * duct_noise_transport_ctx_stride(t) + 2u * t->aead->key_len;
    return duct_align_up(after_keys, alignof(uint64_t));
}

static inline size_t duct_noise_transport_rx_st_off(const duct_noise_transport_t *t)
{
    size_t bm = duct_noise_transport_bitmap_off(t)
              + duct_noise_replay_window_words * sizeof(uint64_t);
    return duct_align_up(bm, alignof(max_align_t));
}

static inline void *duct_noise_transport_rx_st(duct_noise_transport_t *t)
{
    return (t->tp_codec && t->tp_codec->rx_state_bytes)
         ? (t->tail + duct_noise_transport_rx_st_off(t))
         : nullptr;
}

duct_nonnull(1, 3, 4) void
duct_noise_counter_cover(const uint8_t key[static duct_noise_key_size], size_t wide,
                         uint8_t counter[static wide], const uint8_t sample[static 12]);

#ifdef __cplusplus
}
#endif

#endif /* DUCT_NOISE_INTERNAL_H */
