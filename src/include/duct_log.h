/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#ifndef DUCT_LOG_H
#define DUCT_LOG_H

#include "duct_core.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum : uint8_t {
    duct_log_way_now,
    duct_log_way_cell,
    duct_log_way_handoff,
} duct_log_way_t;

typedef bool (*duct_log_handoff_fn)(FILE *out, const char *line, size_t len);

enum : size_t { duct_log_cell_bytes = 16u * 1024u };

void duct_log_engine_set(duct_log_handoff_fn handoff);
void duct_log_way(duct_log_way_t way);
void duct_log_cell_put(FILE *out, const char *line, size_t len);
void duct_log_flush(void);

#ifdef __cplusplus
}
#endif

#endif
