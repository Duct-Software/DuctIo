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

typedef struct duct_noise_hs duct_noise_hs_t;

typedef struct duct_noise_suite_res {
    const duct_noise_pattern_desc_t *pattern;
    const duct_noise_pattern_desc_t *rekey_pattern;
    const duct_crypto_hash_t        *hash;
    const duct_crypto_aead_t        *aead;
    const duct_crypto_kex_t         *dh;
    const duct_crypto_kex_t         *static_kex;
    const duct_crypto_kex_t         *kem;
    duct_noise_wire_fmt_t            fmt;
    uint8_t                          hash_len;
    uint8_t                          key_len;
    uint8_t                          tag_len;
    uint8_t                          ss_len;
    uint8_t                          counter_size;
    bool                             dgram;
} duct_noise_suite_res_t;

[[nodiscard]] bool duct_noise_suite_resolve(const duct_noise_suite_t *suite, bool dgram,
                                            duct_noise_suite_res_t *out);
[[nodiscard]] bool duct_noise_suite_warm_up(const duct_noise_suite_res_t *su);

size_t duct_noise_pattern_msg_size_for(const duct_noise_suite_res_t *su,
                                       const duct_noise_pattern_desc_t *pat, unsigned msg_idx);
size_t duct_noise_pattern_msg_fixed_size(const duct_noise_suite_res_t *su, unsigned msg_idx);
bool   duct_noise_pattern_step_learns_static(const duct_noise_pattern_desc_t *pat, unsigned msg_idx);
bool   duct_noise_pattern_has_token(const duct_noise_pattern_desc_t *pat, uint8_t tok);

typedef bool (*duct_noise_psk_for_t)(void *ctx, const uint8_t remote_static[duct_noise_key_size],
                                     uint8_t out_psk[duct_noise_key_size]);

typedef bool (*duct_noise_psk_for_ex_t)(void *ctx, duct_view_cu8 remote_static,
                                        uint8_t out_psk[duct_noise_key_size]);

duct_zero_regs duct_noise_hs_t *
duct_noise_hs_create_for_suite(const duct_noise_suite_t *suite,
                               duct_view_cu8 ls_priv, duct_view_cu8 ls_pub,
                               duct_view_cu8 rs_pub, duct_view_cu8 psk,
                               bool is_initiator, duct_view_u8 prologue);

duct_nonnull(1, 3) duct_noise_hs_t *
duct_noise_hs_create(const duct_noise_keypair_t *local_static,
                     const uint8_t remote_static_pub[32],
                     const uint8_t psk[32],
                     bool is_initiator);

duct_noise_hs_t *
duct_noise_hs_create_for(duct_noise_pattern_t pattern,
                         const duct_noise_keypair_t *local_static,
                         const uint8_t remote_static_pub[32],
                         const uint8_t psk[32],
                         bool is_initiator,
                         duct_view_u8 prologue);

void duct_noise_hs_destroy(duct_noise_hs_t *hs);

duct_nonnull(1, 2, 4) void
duct_noise_hs_set_ss_cache(duct_noise_hs_t *hs, uint8_t *cache, size_t cache_len,
                           const uint8_t *peer, size_t peer_len);

duct_nonnull(1, 2, 3) void
duct_noise_hs_ss_cache(duct_noise_hs_t *hs, uint8_t cache[32],
                       const uint8_t peer[32]);

duct_nonnull(1, 2) void
duct_noise_hs_set_psk(duct_noise_hs_t *hs, const uint8_t psk[duct_noise_key_size]);

duct_nonnull(1) duct_view_cu8 duct_noise_hs_hash(const duct_noise_hs_t *hs);
duct_nonnull(1) const duct_noise_suite_res_t *duct_noise_hs_suite(const duct_noise_hs_t *hs);
duct_nonnull(1) unsigned duct_noise_hs_step(const duct_noise_hs_t *hs);

static constexpr size_t duct_noise_msg1_fixed_size =
    duct_noise_key_size + (duct_noise_key_size + duct_noise_tag_size);

static inline size_t duct_noise_hs_msg1_size(size_t payload_len)
{
    return duct_noise_msg1_fixed_size + payload_len + duct_noise_tag_size;
}

static constexpr size_t duct_noise_msg2_size =
    duct_noise_key_size + duct_noise_tag_size;

static constexpr size_t duct_noise_hs_pad_max = 128u;

static constexpr uint8_t duct_noise_mask_msg1 = 1u;
static constexpr uint8_t duct_noise_mask_msg2 = 2u;

duct_nonnull(1, 6) bool
duct_noise_ephemeral_mask_with(const duct_crypto_hash_t *hash, duct_view_cu8 mask_key,
                               uint8_t msg, duct_view_cu8 tag,
                               size_t mask_len, uint8_t out[static mask_len]);

duct_nonnull(1, 3, 4) bool
duct_noise_ephemeral_mask(const uint8_t psk[duct_noise_key_size], uint8_t msg,
                          const uint8_t tag[duct_noise_tag_size],
                          uint8_t out[duct_noise_key_size]);

duct_nonnull(1, 4) bool
duct_noise_hs_write_step(duct_noise_hs_t *hs, duct_view_u8 payload, size_t out_cap,
                         uint8_t out[static out_cap], size_t *out_len);

duct_nonnull(1, 9, 10) bool
duct_noise_hs_read_step(duct_noise_hs_t *hs, duct_view_u8 msg,
                        duct_noise_psk_for_ex_t psk_for, void *ctx,
                        size_t remote_cap, uint8_t *remote_static_out,
                        size_t *remote_static_len, size_t payload_cap,
                        uint8_t payload_out[static payload_cap],
                        size_t *payload_len_out);

duct_nonnull(1, 4) bool
duct_noise_hs_write_msg1(duct_noise_hs_t *hs, duct_view_u8 payload, size_t out_cap,
                         uint8_t out[static out_cap], size_t *out_len);

duct_nonnull(1, 3, 5, 6) bool
duct_noise_hs_read_msg1(duct_noise_hs_t *hs, duct_view_u8 msg,
                        uint8_t remote_static_out[static 32], size_t payload_cap,
                        uint8_t payload_out[static payload_cap],
                        size_t *payload_len_out);

duct_nonnull(1, 4) bool
duct_noise_hs_write_msg2(duct_noise_hs_t *hs, duct_view_u8 payload, size_t out_cap,
                         uint8_t out[static out_cap], size_t *out_len);

duct_nonnull(1) bool
duct_noise_hs_read_msg2(duct_noise_hs_t *hs, duct_view_u8 msg);

static constexpr size_t duct_noise_xk_msg1_fixed_size =
    duct_noise_key_size + duct_noise_tag_size;

static constexpr size_t duct_noise_xk_msg3_fixed_size =
    duct_noise_key_size + duct_noise_tag_size + duct_noise_tag_size;

static inline size_t duct_noise_xk_msg1_size(size_t payload_len)
{
    return duct_noise_xk_msg1_fixed_size + payload_len;
}

static inline size_t duct_noise_xk_msg3_size(size_t payload_len)
{
    return duct_noise_xk_msg3_fixed_size + payload_len;
}

duct_nonnull(1, 4, 5) bool
duct_noise_hs_write_msg1_xk(duct_noise_hs_t *hs, duct_view_u8 payload, size_t out_cap,
                            uint8_t out[static out_cap], size_t *out_len);

duct_nonnull(1, 4, 5) bool
duct_noise_hs_read_msg1_xk(duct_noise_hs_t *hs, duct_view_u8 msg, size_t payload_cap,
                           uint8_t payload_out[static payload_cap],
                           size_t *payload_len_out);

duct_nonnull(1, 4, 5) bool
duct_noise_hs_write_msg2_xk(duct_noise_hs_t *hs, duct_view_u8 payload, size_t out_cap,
                            uint8_t out[static out_cap], size_t *out_len);

duct_nonnull(1) bool
duct_noise_hs_read_msg2_xk(duct_noise_hs_t *hs, duct_view_u8 msg);

duct_nonnull(1, 4, 5) bool
duct_noise_hs_write_msg3_xk(duct_noise_hs_t *hs, duct_view_u8 payload, size_t out_cap,
                            uint8_t out[static out_cap], size_t *out_len);

duct_nonnull(1, 4, 5, 7, 8) bool
duct_noise_hs_read_msg3_xk(duct_noise_hs_t *hs, duct_view_u8 msg,
                           duct_noise_psk_for_t psk_for, void *ctx,
                           uint8_t remote_static_out[static duct_noise_key_size], size_t payload_cap,
                           uint8_t payload_out[static payload_cap],
                           size_t *payload_len_out);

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
    const duct_crypto_aead_t *aead;
    uint64_t                  send_counter;
    uint64_t                  replay_top;
    uint8_t                   counter_size;
    duct_tp_flags_t           flags;
    alignas(16) uint8_t       tail[];
} duct_noise_transport_t;

static constexpr size_t duct_noise_counter_size = 8u;
static constexpr size_t duct_noise_counter_compact_size = 4u;

static inline size_t duct_noise_transport_ctx_stride(const duct_noise_transport_t *t)
{
    return t->aead->ctx_size ? duct_align_up(t->aead->ctx_size, 16u) : 0u;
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

void duct_noise_transport_destroy(duct_noise_transport_t *t);

duct_nonnull(1, 3) bool
duct_noise_hs_split_for(duct_noise_hs_t *hs, uint8_t counter_size,
                        duct_noise_transport_t **out);

duct_nonnull(1, 2) bool
duct_noise_hs_split(duct_noise_hs_t *hs, duct_noise_transport_t **out);

duct_nonnull(1, 3) bool
duct_noise_hs_exporter_ex(const duct_noise_hs_t *hs, size_t out_len,
                          uint8_t out[static out_len]);

duct_nonnull(1, 2) bool
duct_noise_hs_exporter(const duct_noise_hs_t *hs, uint8_t out[duct_noise_key_size]);

duct_nonnull(1, 3, 5) bool
duct_noise_derive_with(const duct_crypto_hash_t *hash, duct_view_cu8 key,
                       const char *label, size_t len, uint8_t out[static len]);

duct_nonnull(1, 2, 4) bool
duct_noise_derive(const uint8_t key[static duct_noise_key_size], const char *label,
                  size_t len, uint8_t out[static len]);

static inline size_t duct_noise_transport_seal_size(size_t pt_len)
{
    return duct_noise_counter_size + pt_len + duct_noise_tag_size;
}

static inline size_t
duct_noise_transport_seal_size_of(const duct_noise_transport_t *t, size_t pt_len)
{
    return t->counter_size + pt_len + t->aead->tag_len;
}

duct_nonnull(1, 5) size_t
duct_noise_transport_seal(duct_noise_transport_t *t, const duct_view_u8 *spans, size_t n,
                          size_t out_cap, uint8_t out[static out_cap]);

duct_nonnull(1, 3, 4) void
duct_noise_counter_cover(const uint8_t key[static duct_noise_key_size], size_t wide,
                         uint8_t counter[static wide], const uint8_t sample[static 12]);

duct_nonnull(1, 4) bool
duct_noise_transport_unseal(duct_noise_transport_t *t, duct_view_u8 sealed, size_t out_cap,
                            uint8_t out[static out_cap], size_t *out_len);

duct_nonnull(1, 4) bool
duct_noise_transport_unseal_ex(duct_noise_transport_t *t, duct_view_u8 sealed, size_t out_cap,
                               uint8_t out[static out_cap], size_t *out_len, bool *out_stale);

duct_nonnull(1, 5) size_t
duct_noise_transport_seal_enc_len2_le(duct_noise_transport_t *t, const duct_view_u8 *spans,
                                      size_t n, size_t out_cap, uint8_t out[static out_cap]);

duct_nonnull(1, 2, 3) bool
duct_noise_transport_open_len2_le_hdr(duct_noise_transport_t *t, const uint8_t *hdr_ct,
                                      uint16_t *out_body_len);

duct_nonnull(1, 2, 5, 6) bool
duct_noise_transport_open_len2_le_body(duct_noise_transport_t *t, const uint8_t *body_ct,
                                       size_t body_len, size_t out_cap,
                                       uint8_t out[static out_cap], size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* DUCT_NOISE_INTERNAL_H */
