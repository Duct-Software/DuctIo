/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software */

#ifndef DUCT_STREAM_FRAMER_H
#define DUCT_STREAM_FRAMER_H

#include "duct_types.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct duct_stream_framer duct_stream_framer_t;

duct_stream_framer_t *duct_stream_framer_create(size_t max_buf, bool secret);
void duct_stream_framer_destroy(duct_stream_framer_t *f);

size_t duct_stream_framer_have(const duct_stream_framer_t *f);
size_t duct_stream_framer_max(const duct_stream_framer_t *f);

size_t duct_stream_framer_take(duct_stream_framer_t *f, duct_view_cu8 in, size_t target,
                               const uint8_t **out_ptr);
void duct_stream_framer_clear(duct_stream_framer_t *f);

#ifdef __cplusplus
}
#endif

#endif
