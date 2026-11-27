/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_dgram_frag.h
 *  @brief Public datagram fragmentation with XOR parity recovery and SipHash-2-4 framing.
 *
 *  Allows custom @ref duct_seal_engine_vtbl_t implementations (including non-Noise
 *  schemes such as large post-quantum signatures over UDP) to split oversized
 *  handshake flights across MTU-bounded datagrams and reassemble them with
 *  single-packet parity recovery inside @c unseal().
 */

#ifndef DUCT_DGRAM_FRAG_H
#define DUCT_DGRAM_FRAG_H

#include "duct_core.h"
#include "duct_seal_engine.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief IPv6-safe UDP datagram payload ceiling used when no smaller @c opening_ceiling applies. */
static constexpr size_t duct_dgram_frag_mtu_cap  = 1232u;
/** @brief SipHash-2-4 key length gating fragment headers, bytes. */
static constexpr size_t duct_dgram_frag_key_size = 16u;
/** @brief Wire header + MAC overhead per fragment datagram (4B fid + 8B masked meta + 8B tag). */
static constexpr size_t duct_dgram_frag_hdr_size = 20u;

/** @brief Reentrant receiver state of @ref duct_frag_rx_t. */
typedef enum duct_frag_rx_state : uint8_t {
    frag_rx_idle = 0u, /**< No active flight; waiting for first authenticated fragment. */
    frag_rx_collect,   /**< Collecting numbered data chunks and optional parity chunk. */
    frag_rx_parity,    /**< Exactly one chunk missing with parity available; recovering via XOR. */
    frag_rx_complete,  /**< All chunks present; ready to validate length and transfer buffer. */
    frag_rx_count,
} duct_frag_rx_state_t;

static_assert(sizeof(duct_frag_rx_state_t) == sizeof(uint8_t),
    "duct_frag_rx_state_t must be 8 bits wide");

/** @brief Outcome returned by @ref duct_frag_rx_step. */
typedef enum duct_frag_step_rc : uint8_t {
    frag_step_pass = 0u, /**< Datagram is not a fragment authenticated under @c fkey. */
    frag_step_yield,     /**< Fragment accepted (or repeat of @c last_done_fid); awaiting remaining pieces. */
    frag_step_ready,     /**< Full frame reassembled into @c out_msg (caller owns @c out_hold). */
    frag_step_bad,       /**< Authenticated fragment carries inconsistent geometry or exceeds @c budget. */
    frag_step_count,
} duct_frag_step_rc_t;

static_assert(sizeof(duct_frag_step_rc_t) == sizeof(uint8_t),
    "duct_frag_step_rc_t must be 8 bits wide");

/** @brief Per-connection reassembly state for fragmented handshake datagrams. */
typedef struct duct_frag_rx {
    duct_ptr_t(uint8_t)  buf;          /**< Secret arena: [(k + 1) * chunk_stride data+parity][ceil(k / 8) tail bitset]. */
    uint32_t             fid;          /**< Active flight identifier, 0 when idle. */
    uint16_t             got_count;    /**< Unique data chunks received so far in [0 .. k]. */
    uint16_t             k;            /**< Total data chunk count in [2 .. UINT16_MAX - 1u]. */
    uint16_t             chunk_stride; /**< Per-chunk payload stride negotiated by first fragment. */
    bool                 has_parity;   /**< True once the XOR parity chunk has arrived. */
    duct_frag_rx_state_t state;        /**< Current state machine phase. */
} duct_frag_rx_t;

/** @brief Reentrant fragmented TX coroutine state for oversized datagram handshake flights.
 *  Empty when @c buf == nullptr; active while @c next_idx <= k. */
typedef struct duct_frag_tx {
    duct_ptr_t(uint8_t) buf;       /**< Secret serialized frame buffer of @c len bytes. */
    uint32_t            len;       /**< Total serialized frame length, bytes. */
    uint32_t            fid;       /**< Flight identifier shared across all fragments and parity. */
    uint16_t            chunk_max; /**< Payload stride per data chunk, bytes. */
    uint16_t            next_idx;  /**< Next fragment index to emit (0 .. k - 1 data, k parity). */
} duct_frag_tx_t;

/** @brief Release and zeroize @p t, resetting it to idle. */
void duct_frag_tx_reset(duct_frag_tx_t *t);

/** @brief Allocate a @p len byte secret frame buffer inside @p t for fragmented datagram TX. */
uint8_t *duct_frag_tx_begin(duct_frag_tx_t *t, size_t len);

/** @brief Emit up to @p step_budget datagram bytes from @p t capped at @p frag_ceil per packet.
 *  Sets @c ctx->tx_more and returns @c rc_again when remaining fragments or backpressure wait;
 *  wipes @p t and returns @c rc_ok once the parity fragment is sent. */
duct_result_t
duct_frag_tx_step(duct_frag_tx_t *t, duct_unseal_ctx_t *ctx,
                  const uint8_t fkey[static duct_dgram_frag_key_size],
                  size_t frag_ceil, size_t step_budget);

/** @brief Release any in-progress reassembly arena and reset @p r to @c frag_rx_idle. */
duct_nonnull(1) void duct_frag_rx_reset(duct_frag_rx_t *r);

/** @brief Effective per-datagram fragment ceiling derived from @p ctx->opening_ceiling
 *  (capped at @ref duct_dgram_frag_mtu_cap). */
size_t duct_frag_ceil_of(const duct_unseal_ctx_t *ctx);

/** @brief True if @p pdu is a valid fragment belonging to already-completed @p last_done_fid. */
duct_nonnull(1) bool
duct_frag_is_done(const uint8_t fkey[static duct_dgram_frag_key_size],
                  duct_view_u8 pdu, uint32_t last_done_fid);

/** @brief Advance the reassembly state machine with one inbound datagram @p body.
 *  When returning @c frag_step_ready, @p out_msg points into the secret allocation returned
 *  in @p out_hold; caller releases @p out_hold via @c duct_del once consumed. */
duct_nonnull(1, 2, 3, 6, 7) duct_frag_step_rc_t
duct_frag_rx_step(duct_frag_rx_t *r, uint32_t *last_done_fid,
                  const uint8_t fkey[static duct_dgram_frag_key_size],
                  duct_view_u8 body, size_t budget,
                  duct_view_u8 *out_msg, duct_ptr_t(uint8_t) *out_hold);

/** @brief Fragment @p frame into chunks capped at @p frag_ceil plus one XOR parity datagram
 *  and emit them via @p ctx->tx_append. */
duct_nonnull(1, 2, 5) bool
duct_frag_tx_emit(duct_unseal_ctx_t *ctx,
                  const uint8_t fkey[static duct_dgram_frag_key_size],
                  size_t frag_ceil, size_t total,
                  const uint8_t frame[static total]);

#ifdef __cplusplus
}
#endif

#endif /* DUCT_DGRAM_FRAG_H */
