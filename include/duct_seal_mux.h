/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#ifndef DUCT_SEAL_MUX_H
#define DUCT_SEAL_MUX_H

#include "duct_seal_engine.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

static constexpr size_t duct_seal_mux_key_size        = 16u;
static constexpr size_t duct_seal_mux_plain_hdr_size  = 2u;
static constexpr size_t duct_seal_mux_masked_hdr_size = 10u;

typedef enum duct_seal_mux_flags : uint8_t {
    fl_seal_mux_none       = 0u,
    fl_seal_mux_self_frame = 1u << 0, /**< Stream outer framing carried natively inside each suite. */
    fl_seal_mux_mask_id    = 1u << 1, /**< Mask 2-byte suite id and authenticate offer with @c mux_key. */
} duct_seal_mux_flags_t;

static_assert(sizeof(duct_seal_mux_flags_t) == sizeof(uint8_t),
    "duct_seal_mux_flags_t must be 8 bits wide");

typedef struct duct_seal_mux_entry {
    uint16_t                       id;
    duct_seal_framing_t            framing;
    const duct_seal_engine_vtbl_t *vtbl;
    void                          *cfg;
    uint32_t                       hs_max; /**< Optional full handshake/offer upper bound for @c tx_flush engines (0 = auto). */
} duct_seal_mux_entry_t;

typedef struct duct_seal_mux_table duct_seal_mux_table_t;
typedef struct duct_seal_mux_hub   duct_seal_mux_hub_t;

duct_seal_mux_table_t *
duct_seal_mux_table_create(const duct_seal_mux_entry_t *entries, size_t count);

void duct_seal_mux_table_destroy(duct_seal_mux_table_t *tbl);

/** @brief Atomically mark slot @p id retired in @p tbl (release-store) so new handshakes
 *  no longer select it. Thread-safe while @p tbl is alive; existing bound conns finish normally. */
bool duct_seal_mux_table_retire(duct_seal_mux_table_t *tbl, uint16_t id);

/** @brief Look up slot descriptor @p id for @p framing in @p tbl.
 *  @return Borrowed pointer valid for the lifetime of @p tbl, or @c nullptr if absent.
 *  Wait: retired slots remain addressable and are still returned until @p tbl is destroyed. */
const duct_seal_mux_entry_t *
duct_seal_mux_table_find(const duct_seal_mux_table_t *tbl, uint16_t id,
                         duct_seal_framing_t framing);

duct_seal_mux_hub_t *duct_seal_mux_hub_create(duct_seal_mux_table_t *initial);

bool duct_seal_mux_hub_swap(duct_seal_mux_hub_t *hub, duct_seal_mux_table_t *fresh);

void duct_seal_mux_hub_destroy(duct_seal_mux_hub_t *hub);

typedef struct duct_seal_mux_cfg {
    duct_seal_mux_table_t *table;
    duct_seal_mux_hub_t   *hub;
    uint16_t               client_id;
    duct_seal_mux_flags_t  flags;
    uint8_t                mux_key[duct_seal_mux_key_size];
} duct_seal_mux_cfg_t;

const duct_seal_engine_vtbl_t *duct_seal_mux_vtbl(void);
const duct_seal_engine_vtbl_t *duct_seal_mux_vtbl_dgram(void);
const duct_seal_engine_vtbl_t *duct_seal_mux_vtbl_stream_self_frame(void);

void duct_seal_mux_vtbl_make(duct_seal_engine_vtbl_t *out,
                             duct_seal_framing_t framing,
                             duct_seal_mux_flags_t flags,
                             size_t hs_budget, size_t pdu_overhead);

[[nodiscard]] bool
duct_seal_mux_vtbl_for_table(duct_seal_engine_vtbl_t *out,
                             const duct_seal_mux_table_t *tbl,
                             duct_seal_framing_t framing,
                             duct_seal_mux_flags_t flags,
                             size_t hs_budget);

#ifdef __cplusplus
}
#endif

#endif /* DUCT_SEAL_MUX_H */
