/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_dgram_replay.h
 *  @brief Datagram 4-byte sequence reconstruction and 64-packet sliding anti-replay window.
 *
 *  Enforces a two-phase accept contract so an unauthenticated or forged packet
 *  can never slide the receiver window ahead:
 *   1. Reconstruct 64-bit sequence from 32-bit wire counter via @ref duct_dgram_replay_expand32.
 *   2. Check eligibility via @ref duct_dgram_replay_check before AEAD verify.
 *   3. Advance the window via @ref duct_dgram_replay_commit only after AEAD open succeeds.
 */

#ifndef DUCT_DGRAM_REPLAY_H
#define DUCT_DGRAM_REPLAY_H

#include "duct_core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

static constexpr size_t duct_dgram_replay_window_bits = 64u;

/** @brief 64-packet sliding anti-replay window for datagram engines.
 *  Zero-initialized state has @c win == 0; once committed, bit 0 of @c win
 *  always corresponds to @c top so @c win is nonzero for any live stream. */
typedef struct duct_dgram_replay {
    uint64_t top;
    uint64_t win;
} duct_dgram_replay_t;

/** @brief Reset @p r to its initial empty state before accepting any packet. */
duct_nonnull(1) static inline void duct_dgram_replay_reset(duct_dgram_replay_t *r)
{
    *r = (duct_dgram_replay_t){};
}

/** @brief Reconstruct the closest 64-bit counter around @c r->top matching @p low,
 *  or @c UINT64_MAX when reconstruction would wrap/underflow 64-bit bounds. */
duct_nonnull(1) static inline uint64_t
duct_dgram_replay_expand32(const duct_dgram_replay_t *r, uint32_t low)
{
    if (r->win == 0u)
        return low;
    uint32_t ahead = low - (uint32_t)r->top;
    if (ahead < (UINT32_C(1) << 31u)) {
        duct_do_if(r->top > UINT64_MAX - ahead, return UINT64_MAX);
        return r->top + ahead;
    }
    uint32_t behind = (uint32_t)r->top - low;
    duct_do_if(behind > r->top, return UINT64_MAX);
    return r->top - behind;
}

/** @brief Read-only check whether @p seq is eligible (unseen and within the 64-bit window).
 *  Call before AEAD authentication; never mutates @p r. */
duct_nonnull(1) static inline bool
duct_dgram_replay_check(const duct_dgram_replay_t *r, uint64_t seq)
{
    if (seq == UINT64_MAX)
        return false;
    if (r->win == 0u || seq > r->top)
        return true;
    uint64_t back = r->top - seq;
    return back < duct_dgram_replay_window_bits && (r->win & (UINT64_C(1) << back)) == 0u;
}

/** @brief Advance @p r after AEAD authentication succeeds for @p seq. */
duct_nonnull(1) static inline void
duct_dgram_replay_commit(duct_dgram_replay_t *r, uint64_t seq)
{
    if (r->win == 0u) {
        r->top = seq;
        r->win = 1u;
        return;
    }
    if (seq <= r->top) {
        uint64_t back = r->top - seq;
        if (back < duct_dgram_replay_window_bits)
            r->win |= UINT64_C(1) << back;
        return;
    }
    uint64_t shift = seq - r->top;
    r->win = (shift >= duct_dgram_replay_window_bits ? 0u : (r->win << shift)) | 1u;
    r->top = seq;
}

#ifdef __cplusplus
}
#endif

#endif /* DUCT_DGRAM_REPLAY_H */
