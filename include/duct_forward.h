/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software */

#ifndef DUCT_FORWARD_H
#define DUCT_FORWARD_H

#include "duct_core.h"
#include "duct_protocol.h"
#include "duct_wire.h"

#ifdef __cplusplus
extern "C" {
#endif

static constexpr unsigned duct_forward_max_endpoints = duct_session_max_legs - 1u;
static constexpr size_t   duct_forward_floor_record  = 576u;
static constexpr size_t   duct_forward_park_bytes_default  = kbytes(32u);
static constexpr uint32_t duct_forward_park_frames_default = 32u;
static constexpr uint32_t duct_forward_dial_ms_default     = 10'000u;

typedef enum duct_fwd_phase : uint8_t {
    fwd_opening = 0u,
    fwd_live    = 1u,
    fwd_closing = 2u,
    fwd_phase_count,
} duct_fwd_phase_t;

typedef enum duct_fwd_path_flags : uint8_t {
    fl_fwd_path_none      = 0u,
    fl_fwd_path_probing   = 1u << 0,
    fl_fwd_path_dosing    = 1u << 1,
    fl_fwd_path_reiterate = 1u << 2,
    fl_fwd_path_pause_rx  = 1u << 3,
} duct_fwd_path_flags_t;

typedef enum duct_fwd_ev_kind : uint8_t {
    fwd_ev_live = 0u,
    fwd_ev_walk,
    fwd_ev_zombie_drop,
    fwd_ev_park_overflow,
    fwd_ev_err_telemetry,
    fwd_ev_close,
    fwd_ev_count,
} duct_fwd_ev_kind_t;

typedef enum duct_forward_flags : uint8_t {
    fl_fwd_none         = 0u,
    fl_fwd_dgram_framed = 1u << 0,
} duct_forward_flags_t;

typedef struct duct_forward_ep {
    const char        *addr;
    duct_leg_kind_t    kind;
    uint32_t           egress_if;
    const duct_wire_t *leg_wire;
} duct_forward_ep_t;

typedef void (*duct_forward_event_fn)(void *ctx, duct_session_t *s,
                                      duct_fwd_ev_kind_t ev, duct_result_t rc);

typedef struct duct_forward_cfg {
    const char              *name;
    uint8_t                  n_endpoints;
    duct_forward_flags_t     flags;
    duct_xport_t             inbound_kind;
    const duct_forward_ep_t *endpoints duct_ptr_counted_by(n_endpoints);
    uint32_t                 park_max_frames;
    uint32_t                 dial_ms;
    uint32_t                 probe_ms;
    size_t                   record_bound;
    size_t                   park_max_bytes;
    uint64_t                 idle_timeout_ms;
    const duct_wire_t       *inbound_wire;
    duct_forward_event_fn    on_event;
    void                    *event_ctx;
} duct_forward_cfg_t;

typedef struct duct_fwd_park_node duct_fwd_park_node_t;

typedef struct duct_fwd_path {
    duct_fwd_park_node_t    *park_head,
                            *park_tail;
    uint8_t                  n_endpoints,
                             next_ep; /* 1-based conn_id of active/last dial */
    duct_fwd_phase_t         phase;
    duct_fwd_path_flags_t    flags;
    duct_conn_id_t           active;
    uint16_t                 return_legs; /**< Bitmask of the client's joined legs, bit = conn id:
                                           *   frames from these ride toward the endpoints like
                                           *   conn 0's, and the endpoint's replies rotate over
                                           *   these and conn 0. Empty, the path keeps the
                                           *   two-conn shape it always served. */
    uint8_t                  return_next; /**< Round-robin cursor over the return set. */
    const duct_forward_ep_t *endpoints duct_ptr_counted_by(n_endpoints);
    duct_forward_event_fn    on_event;
    void                    *event_ctx;
    size_t                   park_bytes,
                             park_max_bytes;
    uint32_t                 park_n,
                             park_max_frames,
                             dial_ms,
                             probe_ms,
                             timer_key,
                             probe_sent;
} duct_fwd_path_t;

duct_nonnull(1, 2) void
duct_fwd_path_init(duct_fwd_path_t *p,
                   const duct_forward_ep_t *eps, uint8_t n_eps,
                   uint32_t dial_ms, uint32_t probe_ms,
                   uint32_t park_max_frames, size_t park_max_bytes,
                   uint32_t timer_key, duct_fwd_path_flags_t flags,
                   duct_forward_event_fn on_event, void *event_ctx);

duct_nonnull(1) void
duct_fwd_path_fini(duct_fwd_path_t *p);

duct_nonnull(1, 2, 3) duct_result_t
duct_fwd_path_open(duct_fwd_path_t *p, duct_session_t *s, duct_response_t *out);

/** @brief Name @p conn_id one of the client's joined legs: its frames ride
 *  toward the endpoints, and the endpoints' replies may ride it. A conn the
 *  session dialed itself (an endpoint's own conn) is never a return leg. */
duct_nonnull(1) void
duct_fwd_path_return_join(duct_fwd_path_t *p, duct_conn_id_t conn_id);

/** @brief Take @p conn_id out of the return set; its loss never ends the path. */
duct_nonnull(1) void
duct_fwd_path_return_lost(duct_fwd_path_t *p, duct_conn_id_t conn_id);

duct_nonnull(1, 2, 4) duct_result_t
duct_fwd_path_join(duct_fwd_path_t *p, duct_session_t *s,
                   duct_conn_id_t conn_id, duct_response_t *out);

duct_nonnull(1, 2, 4, 5) duct_result_t
duct_fwd_path_frame(duct_fwd_path_t *p, duct_session_t *s,
                    duct_conn_id_t conn_id, const duct_frame_t *frame,
                    duct_response_t *out);

duct_nonnull(1, 2, 3) duct_result_t
duct_fwd_path_send_done(duct_fwd_path_t *p, duct_session_t *s,
                        const duct_send_done_info_t *info);

duct_nonnull(1, 2, 4) duct_result_t
duct_fwd_path_lost(duct_fwd_path_t *p, duct_session_t *s,
                   duct_conn_id_t conn_id, duct_response_t *out);

duct_nonnull(1, 2, 4) duct_result_t
duct_fwd_path_timer(duct_fwd_path_t *p, duct_session_t *s,
                    uint64_t arg, duct_response_t *out);

duct_nonnull(1, 2) void
duct_fwd_path_dose(duct_fwd_path_t *p, duct_session_t *s);

duct_proto_t *
duct_forward_proto_create(const duct_forward_cfg_t *cfg);

#ifdef __cplusplus
}
#endif

#endif /* DUCT_FORWARD_H */
