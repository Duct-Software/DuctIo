/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#ifndef DUCT_LOG_H
#define DUCT_LOG_H

#include "duct_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Where a finished line goes: this thread's cell, straight to the sink, or
 *  through the engine's handoff.
 */
typedef enum : uint8_t {
    duct_log_way_now,
    duct_log_way_cell,
    duct_log_way_handoff,
} duct_log_way_t;

typedef bool (*duct_log_handoff_fn)(FILE *out, duct_log_lvl_t lvl, const char *line, size_t len);

enum : size_t { duct_log_cell_bytes = 16u * 1024u };

/** @brief Take the color verdict of the standard streams once for the runtime.
 *  Honors @c NO_COLOR; without it the verdict is whether stderr and stdout
 *  draw ANSI color. The call runs at engine launch, before any thread.
 */
void duct_log_color_init(void);

void duct_log_engine_set(duct_log_handoff_fn handoff);
void duct_log_way(duct_log_way_t way);
void duct_log_cell_put(FILE *out, duct_log_lvl_t lvl, const char *line, size_t len);
void duct_log_flush(void);

#ifdef __cplusplus
}
#endif

#endif
