/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software */

#include "duct_forward.h"
#include "duct_dgram_rec.h"
#include "duct_listener.h"
#include "duct_relay.h"
#include "duct_str.h"

#include <string.h>

enum : uint64_t {
    fwd_timer_watchdog = 1u,
    fwd_timer_probe    = 2u,
};

enum {
    fwd_wire_in = 0,
    fwd_wire_ep_tcp,
    fwd_wire_ep_udp,
    fwd_wire_count,
};

struct duct_fwd_park_node {
    duct_fwd_park_node_t *next;
    duct_stream_id_t      stream_id;
    duct_frame_flags_t    frame_flags;
    uint32_t              len;
    uint8_t               data[] duct_counted_by(len);
};

typedef struct fwd_proto_ctx {
    duct_forward_ep_t     eps[duct_forward_max_endpoints];
    char                 *addrs[duct_forward_max_endpoints];
    uint8_t               n_endpoints;
    uint32_t              park_max_frames,
                          dial_ms,
                          probe_ms;
    size_t                park_max_bytes;
    duct_fwd_path_flags_t path_flags;
    duct_forward_event_fn on_event;
    void                 *event_ctx;
} fwd_proto_ctx_t;

typedef struct fwd_owned_wire {
    duct_wire_t      wire; /* First field: returned pointer alias for duct_wire_destroy. */
    duct_wire_t     *owned[fwd_wire_count];
    fwd_proto_ctx_t *ctx;
} fwd_owned_wire_t;

static inline void s_fwd_emit(const duct_fwd_path_t *p, duct_session_t *s,
                              duct_fwd_ev_kind_t ev, duct_result_t rc)
{
    if (p->on_event)
        p->on_event(p->event_ctx, s, ev, rc);
}

static duct_result_t s_fwd_close(duct_fwd_path_t *p, duct_session_t *s, duct_response_t *out,
                                 duct_close_reason_t reason, duct_fwd_ev_kind_t ev, duct_result_t rc)
{
    p->phase = fwd_closing;
    duct_response_close_session(out, reason);
    s_fwd_emit(p, s, ev, rc);
    return rc_ok;
}

static void s_park_node_release(void *arg)
{
    auto node = (duct_fwd_park_node_t *)arg;
    duct_del(node);
}

static duct_fwd_park_node_t *s_park_pop_head(duct_fwd_path_t *p)
{
    auto node = p->park_head;
    duct_do_if(!node, return nullptr);
    p->park_head = node->next;
    if (!p->park_head)
        p->park_tail = nullptr;
    --p->park_n;
    p->park_bytes -= node->len;
    node->next = nullptr;
    return node;
}

static void s_park_drop_prefix(duct_fwd_path_t *p, uint32_t count)
{
    for (; count > 0u && p->park_head; --count) {
        auto node = s_park_pop_head(p);
        duct_del(node);
    }
}

static void s_fwd_node_commit(duct_session_t *s, duct_conn_id_t dst,
                              duct_fwd_park_node_t *node,
                              duct_send_flags_t flags, void (*release)(void *))
{
    duct_response_t out;
    duct_response_reset(&out);
    out.payload = (duct_view_u8){ .data = node->data, .size = node->len };
    out.flags = flags;
    out.release = release;
    out.release_arg = release ? node : nullptr;
    out.conn_id = dst;
    out.stream_id = node->stream_id;
    out.frame_flags = node->frame_flags;
    duct_response_commit(s, 0u, node->stream_id, &out);
}

static duct_result_t s_fwd_park_append(duct_fwd_path_t *p, duct_session_t *s,
                                       const duct_frame_t *frame, duct_response_t *out)
{
    size_t len = frame->payload.size,
           alloc_sz = 0u;
    duct_fwd_park_node_t *node = nullptr;
    if (len <= UINT32_MAX && p->park_n < p->park_max_frames
        && len <= p->park_max_bytes - p->park_bytes
        && !duct_ckd_add(&alloc_sz, sizeof(duct_fwd_park_node_t), len))
        node = (duct_fwd_park_node_t *)duct_at(duct_new(uint8_t, alloc_sz, alignof(duct_fwd_park_node_t)));
    duct_do_if(!node,
        return s_fwd_close(p, s, out, close_protocol_error, fwd_ev_park_overflow, rc_no_memory));
    node->next = nullptr;
    node->stream_id = frame->stream_id;
    node->frame_flags = frame->flags;
    node->len = (uint32_t)len;
    if (len)
        memcpy(node->data, frame->payload.data, len);
    if (p->park_tail)
        p->park_tail->next = node;
    else
        p->park_head = node;
    p->park_tail = node;
    ++p->park_n;
    p->park_bytes += node->len;
    return rc_ok;
}

static void s_fwd_dial_ep(duct_fwd_path_t *p, duct_conn_id_t slot,
                          const duct_forward_ep_t *ep, duct_response_t *out)
{
    out->control.open_leg.kind = ep->kind;
    out->control.open_leg.conn_id = slot;
    out->control.open_leg.connect_addr = ep->addr;
    out->control.open_leg.egress_if = ep->egress_if;
    out->control.open_leg.leg_wire = ep->leg_wire;
    out->control.timer.key = p->timer_key;
    out->control.timer.delay_ms = p->dial_ms;
    out->control.timer.arg = fwd_timer_watchdog;
}

static void s_fwd_walk_or_close(duct_fwd_path_t *p, duct_session_t *s, duct_response_t *out)
{
    if (p->next_ep < p->n_endpoints && p->next_ep + 1u < duct_session_max_legs) {
        uint8_t ep_i = p->next_ep++;
        s_fwd_dial_ep(p, (duct_conn_id_t)p->next_ep, &p->endpoints[ep_i], out);
        s_fwd_emit(p, s, fwd_ev_walk, rc_ok);
        return;
    }
    duct_discard s_fwd_close(p, s, out, close_peer, fwd_ev_close, rc_closed);
}

static void s_fwd_go_live(duct_fwd_path_t *p, duct_session_t *s, duct_response_t *out)
{
    p->flags = duct_and(p->flags, duct_not(fl_fwd_path_probing));
    p->phase = fwd_live;
    out->control.timer.key = p->timer_key;
    out->control.timer.delay_ms = 0u;
    if (duct_has(p->flags, fl_fwd_path_pause_rx))
        out->control.rx = rx_op_resume;
    s_fwd_emit(p, s, fwd_ev_live, rc_ok);
    duct_fwd_path_dose(p, s);
}

void duct_fwd_path_init(duct_fwd_path_t *p,
                        const duct_forward_ep_t *eps, uint8_t n_eps,
                        uint32_t dial_ms, uint32_t probe_ms,
                        uint32_t park_max_frames, size_t park_max_bytes,
                        uint32_t timer_key, duct_fwd_path_flags_t flags,
                        duct_forward_event_fn on_event, void *event_ctx)
{
    *p = (duct_fwd_path_t){
        .endpoints = eps,
        .n_endpoints = n_eps,
        .dial_ms = dial_ms ? dial_ms : duct_forward_dial_ms_default,
        .probe_ms = probe_ms,
        .park_max_frames = park_max_frames ? park_max_frames : duct_forward_park_frames_default,
        .park_max_bytes = park_max_bytes ? park_max_bytes : duct_forward_park_bytes_default,
        .timer_key = timer_key ? timer_key : 1u,
        .flags = flags,
        .on_event = on_event,
        .event_ctx = event_ctx,
        .phase = fwd_opening,
    };
}

void duct_fwd_path_fini(duct_fwd_path_t *p)
{
    s_park_drop_prefix(p, p->park_n);
    p->phase = fwd_closing;
}

duct_result_t duct_fwd_path_open(duct_fwd_path_t *p, [[maybe_unused]] duct_session_t *s,
                                 duct_response_t *out)
{
    duct_do_if(!p->n_endpoints || !p->endpoints, return rc_invalid_arg);
    p->phase = fwd_opening;
    p->active = 0u;
    p->next_ep = 1u;
    s_fwd_dial_ep(p, 1u, &p->endpoints[0], out);
    if (duct_has(p->flags, fl_fwd_path_pause_rx))
        out->control.rx = rx_op_pause;
    return rc_ok;
}

duct_result_t duct_fwd_path_join(duct_fwd_path_t *p, duct_session_t *s,
                                 duct_conn_id_t conn_id, duct_response_t *out)
{
    duct_do_if(conn_id == 0u, return rc_ok);
    switch (p->phase) {
    case fwd_closing:
        return rc_ok;
    case fwd_live:
        duct_response_close_conn(out, conn_id, close_normal);
        s_fwd_emit(p, s, fwd_ev_zombie_drop, rc_ok);
        return rc_ok;
    case fwd_opening:
        if (p->active != 0u) {
            duct_response_close_conn(out, conn_id, close_normal);
            s_fwd_emit(p, s, fwd_ev_zombie_drop, rc_ok);
            return rc_ok;
        }
        p->active = conn_id;
        auto ep = &p->endpoints[conn_id - 1u];
        if (ep->kind == leg_kind_connect_dgram && p->probe_ms > 0u) {
            p->flags = duct_or(p->flags, fl_fwd_path_probing);
            /* Same timer key replaces watchdog atomically in one control slot. */
            out->control.timer.key = p->timer_key;
            out->control.timer.delay_ms = p->probe_ms;
            out->control.timer.arg = fwd_timer_probe;
            p->probe_sent = 0u;
            for (auto node = p->park_head; node; node = node->next) {
                if (!duct_conn_tx_fits(s, conn_id, node->len))
                    break;
                s_fwd_node_commit(s, conn_id, node, fl_send_copy, nullptr);
                ++p->probe_sent;
            }
            return rc_ok;
        }
        s_fwd_go_live(p, s, out);
        return rc_ok;
    case fwd_phase_count:
        duct_unreachable();
    }
    duct_unreachable();
}

void duct_fwd_path_return_join(duct_fwd_path_t *p, duct_conn_id_t conn_id)
{
    duct_do_if(conn_id == 0u || conn_id >= duct_session_max_legs, return);
    p->return_legs = (uint16_t)(p->return_legs | 1u << conn_id);
}

void duct_fwd_path_return_lost(duct_fwd_path_t *p, duct_conn_id_t conn_id)
{
    duct_do_if(conn_id >= duct_session_max_legs, return);
    p->return_legs = (uint16_t)(p->return_legs & ~(1u << conn_id));
    duct_do_if(p->return_next == conn_id, p->return_next = 0u);
}

/** @brief Whether @p conn_id is one of the client's legs: the first conn or a
 *  joined one, never one the path dialed itself. */
static bool s_return_leg(const duct_fwd_path_t *p, duct_conn_id_t conn_id)
{
    return conn_id == 0u
        || (conn_id < duct_session_max_legs && p->return_legs >> conn_id & 1u);
}

/** @brief The client leg the endpoint's next reply rides: the round-robin over
 *  the joined legs and the first conn, so the return width is the bundle's.
 *  The set's records are self-contained, so a leg boundary never breaks one. */
static duct_conn_id_t s_return_pick(duct_fwd_path_t *p)
{
    uint16_t legs = (uint16_t)(p->return_legs | 1u);
    duct_do_if(!(legs & (legs - 1u)), return 0u);
    for (unsigned step = 1u; step <= duct_session_max_legs; ++step) {
        unsigned cand = (p->return_next + step) % duct_session_max_legs;
        if (legs >> cand & 1u) {
            p->return_next = (uint8_t)cand;
            return cand;
        }
    }
    return 0u;
}

duct_result_t duct_fwd_path_frame(duct_fwd_path_t *p, duct_session_t *s,
                                  duct_conn_id_t conn_id, const duct_frame_t *frame,
                                  duct_response_t *out)
{
    switch (p->phase) {
    case fwd_closing:
        return rc_drop;
    case fwd_opening:
        if (conn_id == p->active && duct_has(p->flags, fl_fwd_path_probing)) {
            /* First reply from outbound leg confirms liveness; drop already-probed prefix. */
            s_park_drop_prefix(p, p->probe_sent);
            p->probe_sent = 0u;
            duct_response_forward(out, frame, s_return_pick(p));
            s_fwd_go_live(p, s, out);
            return rc_ok;
        }
        if (s_return_leg(p, conn_id)) {
            duct_result_t rc = s_fwd_park_append(p, s, frame, out);
            if (p->phase == fwd_opening && duct_has(p->flags, fl_fwd_path_probing)
                && p->probe_sent + 1u == p->park_n) {
                /* Forward newly parked tail record as probe if prior probe frames drained. */
                duct_response_forward(out, frame, p->active);
                ++p->probe_sent;
            }
            return rc;
        }
        return rc_drop;
    case fwd_live:
        if (s_return_leg(p, conn_id)) {
            if (p->park_head) {
                /* Preserve strict FIFO behind still-draining opening park tail. */
                duct_result_t rc = s_fwd_park_append(p, s, frame, out);
                if (p->phase == fwd_live)
                    duct_fwd_path_dose(p, s);
                return rc;
            }
            duct_response_forward(out, frame, p->active);
            return rc_ok;
        }
        if (conn_id == p->active) {
            duct_response_forward(out, frame, s_return_pick(p));
            return rc_ok;
        }
        return rc_drop;
    case fwd_phase_count:
        duct_unreachable();
    }
    duct_unreachable();
}

duct_result_t duct_fwd_path_send_done(duct_fwd_path_t *p, duct_session_t *s,
                                      const duct_send_done_info_t *info)
{
    if (p->phase == fwd_live && info->conn_id == p->active && p->park_head)
        duct_fwd_path_dose(p, s);
    return rc_ok;
}

duct_result_t duct_fwd_path_lost(duct_fwd_path_t *p, duct_session_t *s,
                                 duct_conn_id_t conn_id, duct_response_t *out)
{
    switch (p->phase) {
    case fwd_closing:
        return rc_ok;
    case fwd_live:
        return s_fwd_close(p, s, out, conn_id == 0u ? close_normal : close_peer,
                           fwd_ev_close, rc_closed);
    case fwd_opening:
        if (conn_id == 0u)
            return s_fwd_close(p, s, out, close_normal, fwd_ev_close, rc_closed);
        if (conn_id != p->next_ep) {
            /* Earlier timed-out dial resolved late: telemetry only. */
            s_fwd_emit(p, s, fwd_ev_err_telemetry, rc_closed);
            return rc_ok;
        }
        if (conn_id == p->active) {
            p->active = 0u;
            p->probe_sent = 0u;
            p->flags = duct_and(p->flags, duct_not(fl_fwd_path_probing));
        }
        s_fwd_walk_or_close(p, s, out);
        return rc_ok;
    case fwd_phase_count:
        duct_unreachable();
    }
    duct_unreachable();
}

duct_result_t duct_fwd_path_timer(duct_fwd_path_t *p, duct_session_t *s,
                                  uint64_t arg, duct_response_t *out)
{
    if (p->phase != fwd_opening)
        return rc_ok;
    if (arg == fwd_timer_watchdog && p->active == 0u
        && !duct_has(p->flags, fl_fwd_path_probing)) {
        s_fwd_walk_or_close(p, s, out);
        return rc_ok;
    }
    if (arg == fwd_timer_probe && p->active != 0u
        && duct_has(p->flags, fl_fwd_path_probing)) {
        p->flags = duct_and(p->flags, duct_not(fl_fwd_path_probing));
        p->probe_sent = 0u;
        duct_response_close_conn(out, p->active, close_timeout);
    }
    return rc_ok;
}

void duct_fwd_path_dose(duct_fwd_path_t *p, duct_session_t *s)
{
    duct_do_if(p->phase != fwd_live || !p->active, return);
    if (duct_has(p->flags, fl_fwd_path_dosing)) {
        p->flags = duct_or(p->flags, fl_fwd_path_reiterate);
        return;
    }
    p->flags = duct_or(p->flags, fl_fwd_path_dosing);
    do {
        p->flags = duct_and(p->flags, duct_not(fl_fwd_path_reiterate));
        while (p->phase == fwd_live && p->park_head) {
            if (!duct_conn_tx_fits(s, p->active, p->park_head->len))
                break;
            s_fwd_node_commit(s, p->active, s_park_pop_head(p),
                              duct_or(fl_send_owned, fl_send_done), s_park_node_release);
        }
    } while (p->phase == fwd_live
             && duct_has(p->flags, fl_fwd_path_reiterate)
             && p->park_head);
    p->flags = duct_and(p->flags,
                        duct_not(duct_or(fl_fwd_path_dosing, fl_fwd_path_reiterate)));
}

static duct_result_t s_fwd_create_state([[maybe_unused]] duct_session_t *s,
                                        void *ctx, void **out)
{
    auto fctx = (const fwd_proto_ctx_t *)ctx;
    auto st = duct_new(duct_fwd_path_t);
    duct_do_if(!st, return rc_no_memory);
    duct_fwd_path_init(st, fctx->eps, fctx->n_endpoints,
                       fctx->dial_ms, fctx->probe_ms,
                       fctx->park_max_frames, fctx->park_max_bytes,
                       1u, fctx->path_flags,
                       fctx->on_event, fctx->event_ctx);
    *out = st;
    return rc_ok;
}

static void s_fwd_destroy_state([[maybe_unused]] duct_session_t *s,
                                [[maybe_unused]] void *ctx, void *state)
{
    auto p = (duct_fwd_path_t *)state;
    duct_do_if(!p, return);
    duct_fwd_path_fini(p);
    duct_del(p);
}

static duct_result_t s_fwd_on_open(duct_session_t *s, [[maybe_unused]] duct_handle_t tok,
                                   [[maybe_unused]] void *user_ctx,
                                   duct_response_t *out, void *proto_state)
{
    return duct_fwd_path_open((duct_fwd_path_t *)proto_state, s, out);
}

static duct_result_t s_fwd_on_frame(duct_session_t *s, duct_conn_id_t conn_id,
                                    const duct_frame_t *frame,
                                    duct_response_t *out, void *proto_state)
{
    return duct_fwd_path_frame((duct_fwd_path_t *)proto_state, s, conn_id, frame, out);
}

static duct_result_t s_fwd_on_join(duct_session_t *s, duct_conn_id_t conn_id,
                                   [[maybe_unused]] const duct_peer_t *peer,
                                   duct_response_t *out, void *proto_state)
{
    return duct_fwd_path_join((duct_fwd_path_t *)proto_state, s, conn_id, out);
}

static void s_fwd_on_lost(duct_session_t *s, duct_conn_id_t conn_id,
                          [[maybe_unused]] duct_close_reason_t reason,
                          duct_response_t *out, void *proto_state)
{
    duct_discard duct_fwd_path_lost((duct_fwd_path_t *)proto_state, s, conn_id, out);
}

static duct_result_t s_fwd_on_timer(duct_session_t *s, duct_response_t *out,
                                    void *proto_state, uint64_t arg)
{
    return duct_fwd_path_timer((duct_fwd_path_t *)proto_state, s, arg, out);
}

static duct_result_t s_fwd_on_send_done(duct_session_t *s, const duct_send_done_info_t *info,
                                        [[maybe_unused]] duct_response_t *out,
                                        void *proto_state)
{
    return duct_fwd_path_send_done((duct_fwd_path_t *)proto_state, s, info);
}

static duct_result_t s_fwd_on_error(duct_session_t *s, duct_result_t error,
                                    [[maybe_unused]] duct_response_t *out,
                                    void *proto_state)
{
    auto p = (const duct_fwd_path_t *)proto_state;
    if (p)
        s_fwd_emit(p, s, fwd_ev_err_telemetry, error);
    return rc_ok;
}

static bool s_fwd_addr_valid(const char *addr)
{
    duct_do_if(!addr || !*addr, return false);
    auto split = duct_str_split(addr);
    if (!split.host || split.host_len == 0u || !split.port)
        return false;
    size_t plen = strlen(split.port);
    if (plen == 0u || plen > 5u || split.port[0] < '1' || split.port[0] > '9')
        return false;
    uint32_t port = 0u;
    for (size_t i = 0u; i < plen; ++i) {
        char c = split.port[i];
        if (c < '0' || c > '9')
            return false;
        port = port * 10u + (uint32_t)(c - '0');
    }
    return port <= UINT16_MAX;
}

static void s_fwd_ctx_free(fwd_proto_ctx_t *ctx)
{
    duct_do_if(!ctx, return);
    for (uint8_t i = 0u; i < ctx->n_endpoints; ++i)
        duct_del(ctx->addrs[i]);
    duct_del(ctx);
}

static void s_fwd_wires_destroy(duct_wire_t *owned[static fwd_wire_count])
{
    for (unsigned i = 0u; i < fwd_wire_count; ++i)
        if (owned[i])
            duct_wire_destroy(owned[i]);
}

static void s_fwd_wrap_wire_destroy(duct_wire_t *w)
{
    auto wrap = DUCT_CAST(fwd_owned_wire_t, wire, w);
    s_fwd_wires_destroy(wrap->owned);
    s_fwd_ctx_free(wrap->ctx);
    duct_del(wrap);
}

duct_proto_t *duct_forward_proto_create(const duct_forward_cfg_t *cfg)
{
    duct_do_if(!cfg || !cfg->endpoints
               || cfg->n_endpoints == 0u || cfg->n_endpoints > duct_forward_max_endpoints,
               return nullptr);

    duct_xport_t in_fit;
    uint8_t dgram_in = 0u;
    switch (cfg->inbound_kind) {
    case x_tcp:
    case x_local:
        in_fit = cfg->inbound_kind;
        break;
    case x_udp:
    case x_udp_shared:
        in_fit = x_udp_shared;
        dgram_in = 1u;
        break;
    case x_udp_peer:
        in_fit = x_udp_peer;
        dgram_in = 2u;
        break;
    default:
        return nullptr;
    }

    if (cfg->inbound_wire) {
        if (!duct_wire_framing_fits_xport(cfg->inbound_wire, in_fit))
            return nullptr;
        if (in_fit == x_udp_shared && cfg->inbound_wire->unseal
            && !duct_has(cfg->inbound_wire->flags, fl_wire_dgram_ok))
            return nullptr;
    }

    size_t bound = cfg->record_bound ? cfg->record_bound : SIZE_MAX;
    if (cfg->inbound_wire)
        bound = duct_min(bound, cfg->inbound_wire->max_frame);

    uint8_t need_ep_tcp = 0u,
            need_ep_udp = 0u;
    for (uint8_t i = 0u; i < cfg->n_endpoints; ++i) {
        auto ep = &cfg->endpoints[i];
        duct_xport_t ep_xport;
        if (ep->kind == leg_kind_connect)
            ep_xport = x_tcp;
        else if (ep->kind == leg_kind_connect_dgram)
            ep_xport = x_udp_peer;
        else
            return nullptr;
        duct_do_if(!s_fwd_addr_valid(ep->addr), return nullptr);
        if (ep->leg_wire) {
            duct_do_if(!duct_wire_framing_fits_xport(ep->leg_wire, ep_xport), return nullptr);
            bound = duct_min(bound, ep->leg_wire->max_frame);
        } else if (ep_xport == x_udp_peer)
            need_ep_udp = 1u;
        else
            need_ep_tcp = 1u;
    }

    if (bound == SIZE_MAX)
        bound = dgram_in == 1u ? (size_t)kbytes(16u)
              : dgram_in       ? (size_t)duct_udp4_payload_max
                               : (size_t)kbytes(1024u);
    if (dgram_in == 1u) {
        size_t hdr = cfg->inbound_wire
                   ? cfg->inbound_wire->header_size
                   : (duct_has(cfg->flags, fl_fwd_dgram_framed)
                      ? duct_dgram_record_hdr_size + 1u : duct_dgram_record_hdr_size);
        size_t room = duct_dgram_shared_max_response > hdr
                    ? duct_dgram_shared_max_response - hdr : 0u;
        bound = duct_min(bound, room);
    }
    if (need_ep_udp)
        bound = duct_min(bound, (size_t)duct_udp4_payload_max);
    if (need_ep_tcp)
        bound = duct_min(bound, (size_t)kbytes(1024u));
    /* The wire creators refuse sizes above duct_frame_ceiling, so the bound is
     * clamped to it before the creates run. */
    bound = duct_min(bound, duct_frame_ceiling);
    duct_do_if(bound < duct_forward_floor_record, return nullptr);

    duct_auto_del auto ctx = duct_new(fwd_proto_ctx_t);
    duct_auto_del auto wrap = duct_new(fwd_owned_wire_t);
    duct_do_if(!ctx || !wrap, return nullptr);

    ctx->n_endpoints = cfg->n_endpoints;
    ctx->park_max_frames = cfg->park_max_frames;
    ctx->park_max_bytes = cfg->park_max_bytes;
    ctx->dial_ms = cfg->dial_ms;
    ctx->probe_ms = cfg->probe_ms;
    ctx->on_event = cfg->on_event;
    ctx->event_ctx = cfg->event_ctx;
    ctx->path_flags = dgram_in ? fl_fwd_path_none : fl_fwd_path_pause_rx;

    bool framed_dgram = duct_has(cfg->flags, fl_fwd_dgram_framed);
    duct_wire_t *owned[fwd_wire_count] = {};

    if (!cfg->inbound_wire) {
        owned[fwd_wire_in] = dgram_in ? duct_wire_create_dgram_batch(bound, framed_dgram)
                                      : duct_wire_create_length_prefix(bound);
        duct_do_if(!owned[fwd_wire_in], goto fail);
    }
    if (need_ep_tcp) {
        owned[fwd_wire_ep_tcp] = duct_wire_create_length_prefix(bound);
        duct_do_if(!owned[fwd_wire_ep_tcp], goto fail);
    }
    if (need_ep_udp) {
        owned[fwd_wire_ep_udp] = duct_wire_create_dgram_batch(bound, framed_dgram);
        duct_do_if(!owned[fwd_wire_ep_udp], goto fail);
    }

    for (uint8_t i = 0u; i < cfg->n_endpoints; ++i) {
        auto src_ep = &cfg->endpoints[i];
        size_t alen = strlen(src_ep->addr) + 1u;
        ctx->addrs[i] = duct_at(duct_new(char, alen));
        duct_do_if(!ctx->addrs[i], goto fail);
        memcpy(ctx->addrs[i], src_ep->addr, alen);
        ctx->eps[i] = (duct_forward_ep_t){
            .addr = ctx->addrs[i],
            .kind = src_ep->kind,
            .egress_if = src_ep->egress_if,
            .leg_wire = src_ep->leg_wire ? src_ep->leg_wire
                      : owned[src_ep->kind == leg_kind_connect_dgram
                              ? fwd_wire_ep_udp : fwd_wire_ep_tcp],
        };
    }

    const duct_wire_t *base_wire = cfg->inbound_wire ? cfg->inbound_wire : owned[fwd_wire_in];
    wrap->wire = *base_wire;
    wrap->wire.max_frame = bound;
    wrap->wire.destroy = s_fwd_wrap_wire_destroy;
    memcpy(wrap->owned, owned, sizeof owned);
    wrap->ctx = duct_move(ctx);

    duct_proto_flags_t pflags = fl_proto_none;
    if (dgram_in == 1u)
        pflags = duct_or(pflags, fl_proto_dgram_shared);
    if (duct_has(base_wire->flags, fl_wire_stream_ids))
        pflags = duct_or(pflags, fl_proto_multiplexed);

    duct_proto_cfg_t pcfg = {
        .name             = cfg->name ? cfg->name : "forward",
        .create_state_ctx = wrap->ctx,
        .idle_timeout_ms  = (uint32_t)duct_min(cfg->idle_timeout_ms, (uint64_t)UINT32_MAX),
        .create_state     = s_fwd_create_state,
        .destroy_state    = s_fwd_destroy_state,
        .on_session_open  = s_fwd_on_open,
        .on_frame         = s_fwd_on_frame,
        .on_conn_join     = s_fwd_on_join,
        .on_conn_lost     = s_fwd_on_lost,
        .on_timer         = s_fwd_on_timer,
        .on_send_done     = s_fwd_on_send_done,
        .on_error         = s_fwd_on_error,
        .max_response     = dgram_in == 1u ? bound : 0u,
        .flags            = pflags,
    };

    auto proto = duct_proto_create_owning(&pcfg, &wrap->wire);
    if (!proto) {
        /* duct_proto_create_owning already called wrap->wire.destroy on failure. */
        wrap = nullptr;
        return nullptr;
    }
    wrap = nullptr;
    return proto;

fail:
    s_fwd_wires_destroy(owned);
    s_fwd_ctx_free(ctx);
    ctx = nullptr;
    return nullptr;
}
