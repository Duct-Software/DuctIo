/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#ifndef DUCT_PROTO_INTERNAL_H
#define DUCT_PROTO_INTERNAL_H

#include "duct_protocol.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Upper 8 bits of duct_proto_rt_t::life store the lifecycle state. */
typedef enum duct_proto_state : uint8_t {
    proto_on       = 0u,
    proto_draining = 1u,
    proto_closing  = 2u,
    proto_off      = 3u,
    proto_enabling = 4u,
    proto_count    = 5u,
} duct_proto_state_t;

duct_proto_state_t duct_proto_state_of(const duct_proto_t *p);
bool duct_proto_hold_root(const duct_proto_t *p);
bool duct_proto_hold_classify(const duct_proto_t *p);
void duct_proto_hold(const duct_proto_t *p);
void duct_proto_release(const duct_proto_t *p);
duct_result_t duct_proto_disable_begin(duct_proto_t *p, duct_proto_off_fn done, void *ctx,
                                       bool *out_entered);

#ifdef __cplusplus
}
#endif

#endif /* DUCT_PROTO_INTERNAL_H */
