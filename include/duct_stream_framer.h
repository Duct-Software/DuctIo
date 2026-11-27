/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#ifndef DUCT_STREAM_FRAMER_H
#define DUCT_STREAM_FRAMER_H

#include "duct_seal_engine.h"
#include "duct_types.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Per-chunk overhead for @ref duct_stream_chunk_emit / @ref duct_stream_chunk_step (2B length + 1B flags). */
static constexpr size_t duct_stream_chunk_hdr_size = 3u;

typedef struct duct_stream_framer duct_stream_framer_t;

typedef enum duct_sf_rx_state : uint8_t {
    sf_rx_hdr = 0u,
    sf_rx_body,
    sf_rx_count,
} duct_sf_rx_state_t;

static_assert(sizeof(duct_sf_rx_state_t) == sizeof(uint8_t),
    "duct_sf_rx_state_t must be 8 bits wide");

typedef enum duct_stream_chunk_rc : uint8_t {
    stream_chunk_yield = 0u, /**< Accepted leading/middle chunk; awaiting final chunk. */
    stream_chunk_ready,      /**< Complete reassembled message written into @c out_msg. */
    stream_chunk_bad,        /**< Malformed sequence flags or size exceeds @c budget. */
    stream_chunk_count,
} duct_stream_chunk_rc_t;

static_assert(sizeof(duct_stream_chunk_rc_t) == sizeof(uint8_t),
    "duct_stream_chunk_rc_t width");

typedef enum duct_stream_chunk_state : uint8_t {
    stream_chunk_idle = 0u,
    stream_chunk_collecting,
    stream_chunk_state_count,
} duct_stream_chunk_state_t;

static_assert(sizeof(duct_stream_chunk_state_t) == sizeof(uint8_t),
    "duct_stream_chunk_state_t width");

/** @brief Reassembly state for oversized TCP stream handshake flights exceeding @c engine_hs_budget. */
typedef struct duct_stream_chunk_rx {
    duct_stream_framer_t     *rx;
    duct_stream_chunk_state_t state;
} duct_stream_chunk_rx_t;

/** @brief Reentrant chunked TX coroutine state for oversized TCP stream handshake flights.
 *  Empty when @c buf == nullptr; active while @c off < @c len. */
typedef struct duct_stream_chunk_tx {
    duct_ptr_t(uint8_t) buf;
    uint32_t            len;
    uint32_t            off;
} duct_stream_chunk_tx_t;

duct_stream_framer_t *duct_stream_framer_create(size_t max_buf, bool secret);
void duct_stream_framer_destroy(duct_stream_framer_t *f);

size_t duct_stream_framer_have(const duct_stream_framer_t *f);
size_t duct_stream_framer_max(const duct_stream_framer_t *f);

size_t duct_stream_framer_take(duct_stream_framer_t *f, duct_view_cu8 in, size_t target,
                               const uint8_t **out_ptr);
void duct_stream_framer_clear(duct_stream_framer_t *f);

/** @brief Pin @p body into @p f and save @p consumed bytes for an @c rc_again redrive. */
bool duct_stream_framer_defer(duct_stream_framer_t *f, duct_view_cu8 body, size_t consumed);

/** @brief Return pinned frame from a deferred @c rc_again call, or empty view if none. */
duct_view_cu8 duct_stream_framer_deferred(const duct_stream_framer_t *f, size_t *out_consumed);

/** @brief Reset @p r, freeing any internal secret buffer when destroying, or clearing on flight reset. */
void duct_stream_chunk_reset(duct_stream_chunk_rx_t *r, bool release);

/** @brief Emit @p msg on a @c seal_framing_stream wire split into @c chunk_max payload chunks,
 *  each framed as @c [be16(1 + chunk_len)][1B flags][chunk_bytes] so flights larger than
 *  @c duct_conn_tx_olb_cap / 2 fit cleanly within @c engine_hs_budget. */
bool duct_stream_chunk_emit(duct_unseal_ctx_t *ctx, size_t chunk_max, duct_view_cu8 msg);

/** @brief Feed one received stream PDU body @c [1B flags][chunk_bytes] (after 2B outer length).
 *  On @c stream_chunk_ready, @p out_msg borrows the internal secret buffer (valid until the next step/reset). */
duct_stream_chunk_rc_t duct_stream_chunk_step(duct_stream_chunk_rx_t *r, duct_view_cu8 body,
                                              size_t budget, duct_view_u8 *out_msg);

/** @brief Release and zeroize @p t, resetting it to idle. */
void duct_stream_chunk_tx_reset(duct_stream_chunk_tx_t *t);

/** @brief Allocate a @p len byte secret buffer inside @p t for zero-copy handshake serialization. */
uint8_t *duct_stream_chunk_tx_begin(duct_stream_chunk_tx_t *t, size_t len);

/** @brief Emit up to @p step_budget wire bytes from @p t in @p chunk_max payload chunks.
 *  Sets @c ctx->tx_more and returns @c rc_again when more chunks remain or @c tx_append pauses;
 *  wipes @p t and returns @c rc_ok once @c off == @c len. */
duct_result_t duct_stream_chunk_tx_step(duct_stream_chunk_tx_t *t, duct_unseal_ctx_t *ctx,
                                        size_t chunk_max, size_t step_budget);

#ifdef __cplusplus
}
#endif

#endif
