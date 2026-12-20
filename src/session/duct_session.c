/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_session.c
 *  @brief Session lifecycle — executors, helpers, and io→session post wrappers.
 *
 *  Owns the session state machine + ctrl ingress. The worker TU keeps the data
 *  plane (WFQ drain, defer, timers, on_frame/on_batch dispatch, response route+TX,
 *  control application) and the declarative committer.
 */

#include "duct_session.h"
#include "duct_session_block.h"
#include "duct_conn_block.h"
#include "duct_dgram_rec.h"
#include "duct_relay.h"
#include "duct_protocol.h"
#include "duct_proto.h"
#include "duct_stream_ctx.h"
#include "duct_hash.h"
#include "duct_core.h"

#include <assert.h>
#include <string.h>

duct_session_t *duct_session_by_conn(const duct_conn_t *conn)
{
    return duct_session_attached_by_handle(
        (duct_session_handle_t){ .word = duct_atomic_load(&conn->session_token,
                                                          acquire) });
}

duct_conn_id_t duct_session_conn_id_by_handle(const duct_session_t *s,
                                              duct_conn_handle_t h)
{
    for (duct_conn_id_t i = 0u; i < duct_session_max_legs; ++i) {
        auto ch = duct_session_conn_at(s, i);
        if (ch.gen && ch.idx == h.idx && ch.gen == h.gen)
            return i;
    }
    return duct_session_max_legs;
}

void duct_session_close_walk(duct_session_t *s, duct_close_reason_t reason)
{
    duct_session_request_close(s, reason);
    /* Abandon any switch in flight: a fence landing after this point sees
     * switch_stage != switch_fencing and abandons finishing the switch on a
     * session that is already tearing down. The shared switch ctx goes with
     * it — a session past attached drops its whole switch in
     * duct_session_apply_switch's state check. */
    auto abandoned = s->switch_next;
    s->switch_next = nullptr;
    s->switch_ctx = nullptr;
    s->switch_stage = switch_none;
    duct_proto_release(abandoned);
    /* Close requests only: detach runs from duct_session_exec_conn_lost once
     * each leg's fence quiesces, so its discard and cancel steps see the leg
     * still attached. A close_normal leg's request waits behind the leg's
     * parked output, the closing session's parked answers ending voided in
     * their turn. */
    duct_conn_handle_t handle;
    duct_session_for_each_leg(s, i, handle)
        duct_worker_conn_close(handle, reason);
}

/** @brief Pre-open retire.
 *
 *  No session was ever (or is still) bound to @p conn — DOA close, join
 *  rejection before bind, or a bind race lost to I/O. Posts the owning I/O
 *  thread a close request: its dispatch claims the phase CAS, runs both
 *  teardown halves and drops the io unit of @c conn->refs, so the slot
 *  returns once this ctrl's own release drains the rest. Idempotent when
 *  I/O already closed the conn — the close claim there simply loses.
 *  No @c conn_lost is ever posted for an unbound conn.
 */
static void s_worker_retire_pre_open(duct_conn_t *conn)
{
    auto ch = duct_conn_handle_get(conn);
    duct_worker_conn_defer_discard(&ch);
    duct_io_post_close_request(&ch, close_normal);
}

void duct_session_dial_lost(const duct_proto_cfg_t *cfg, void *user_ctx, duct_result_t rc)
{
    if (!cfg->on_error)
        return;
    duct_response_t out = {};
    duct_discard cfg->on_error(nullptr, rc, &out, user_ctx);
}

/** @brief Report a dialed leg that exited before @c on_conn_join to @p s's @c on_error. */
static void s_dial_leg_error(duct_session_t *s, duct_result_t rc)
{
    auto cfg = s->proto ? duct_proto_cfg_of(s->proto) : nullptr;
    if (!cfg || !cfg->on_error)
        return;
    duct_response_t out;
    duct_response_reset(&out);
    auto erc = cfg->on_error(s, rc, &out, s->proto_state);
    duct_response_release_owned(&out);
    if (erc == rc_ok) {
        duct_response_t ctl = { .control = out.control };
        duct_response_commit(s, 0u, duct_stream_id_default, &ctl);
    }
}

/** @brief Bring a leg just bound to @p s into service: its lane armed, its codec
 *  started with the dial's @p prefix, its handshake bounded.
 *  @return false when no codec of the conn takes @p prefix; the bound is then
 *  unarmed. */
static bool s_conn_start(duct_session_t *s, duct_conn_t *conn, duct_seal_prefix_t *prefix)
{
    /* A datagram push can already have lost its race against
     * s_inter_drain, which drops the bit of a conn not yet bound to its worker,
     * and the lane then waits for its next push to arm. The bind has bound this
     * conn, so arming here has the next drain pass take that frame. */
    if (!duct_conn_has_olb(conn))
        duct_worker_inter_arm(conn->worker_id, duct_conn_idx_get(conn));
    auto handle = duct_conn_handle_get(conn);
    /* A client-role sealed wire needs its engine's start to emit a first flight
     * before the open or join callback commits anything over the conn; a plain
     * wire has no codec to start and a server-role engine's start is nullptr.
     * A codec that cannot take the dial's prefix fails here. */
    auto pr = duct_seal_prefix_view(prefix);
    if (!duct_worker_tls_ensure_started(handle, duct_view(duct_view_u8, pr.data, pr.size)))
        return false;
    /* The bound reads the codec the start just built. */
    duct_worker_join_deadline_arm(s, handle);
    return true;
}

/** @brief Resolve @p handle to its conn while no session has bound it.
 *  A stale handle answers nullptr, and so does a conn io quiesced first: no
 *  session is prepared for it and no author callback runs — the io unit of
 *  its refs already drained at the quiesce, so dropping this ctrl's own
 *  unit here is what returns the slot. */
static duct_conn_t *s_unbound_conn(duct_conn_handle_t handle)
{
    auto conn = duct_conn_by_handle(handle);
    duct_do_if(!conn, return nullptr);
    if (duct_conn_phase(conn) == conn_unbound)
        return conn;
    s_worker_retire_pre_open(conn);
    duct_conn_release(conn);
    return nullptr;
}

/** @brief Detach the leg of @p s at @p conn_id and ask io to close its bound @p conn.
 *  The bound close fence retires the conn, and the conn_lost it posts finds no
 *  leg left. A session's last leg detaching fires on_session_close and
 *  destroy_state, which release proto_state and the streams. */
static void s_refuse_leg(duct_session_t *s, duct_conn_id_t conn_id, const duct_conn_handle_t *conn)
{
    duct_discard duct_session_detach_leg(s, conn_id, close_protocol_error);
    duct_io_post_close_request(conn, close_protocol_error);
}

duct_exec_rc_t duct_session_exec_open(void *self)
{
    auto msg = (duct_msg_session_open *)self;
    auto cfg = duct_proto_cfg_of(msg->proto);
    auto conn = s_unbound_conn(msg->conn);
    if (!conn) {
        if (msg->dialed)
            duct_session_dial_lost(cfg, msg->user_ctx, rc_closed);
        duct_proto_release(msg->proto);
        return duct_msg_done(msg);
    }
    auto st = duct_proto_state_of(msg->proto);
    if (st >= proto_closing || (!msg->dialed && st != proto_on)) {
        rc_open_refused:
        s_worker_retire_pre_open(conn);
        duct_conn_release(conn);
        if (msg->dialed)
            duct_session_dial_lost(cfg, msg->user_ctx, rc_invalid_order);
        duct_proto_release(msg->proto);
        return duct_msg_done(msg);
    }
    size_t need = duct_worker_admit_need(msg->proto, duct_admit_slots(cfg));
    if (need == SIZE_MAX)
        return exec_defer;
    if (!duct_worker_admit_leg(msg->conn, need))
        return exec_defer;

    st = duct_proto_state_of(msg->proto);
    if (st >= proto_closing || (!msg->dialed && st != proto_on))
        goto rc_open_refused;

    duct_result_t rc = rc_no_memory;
    auto s = duct_session_acquire(conn->worker_id);
    if (!s)
        goto fail_retire;
    if (duct_session_attach_conn(s, msg->conn_id, msg->conn) != rc_ok)
        goto fail_release;
    s->proto = msg->proto;
    s->user_ctx = msg->user_ctx;
    if (duct_has(cfg->flags, fl_proto_multiplexed))
        duct_session_streams_alloc(s);

    auto tok = duct_session_handle_from_live(s);
    if (!duct_conn_session_bind(conn, tok.word)) {
        rc = rc_closed;
        goto fail_release;
    }
    if (!s_conn_start(s, conn, &msg->tx_prefix)) {
        /* The open never ran, so the session rolls back with no session
         * callback; the conn, already bound, closes by request and its
         * conn_lost fence finds no session. */
        s->proto = nullptr;
        duct_session_release(s);
        duct_io_post_close_request(&msg->conn, close_protocol_error);
        if (msg->dialed)
            duct_session_dial_lost(cfg, msg->user_ctx, rc_invalid_arg);
        duct_proto_release(msg->proto);
        return duct_msg_done(msg);
    }
    if (cfg->create_state) {
        auto crc = cfg->create_state(s, cfg->create_state_ctx, &s->proto_state);
        if (crc != rc_ok)
            s->proto_state = nullptr;
    }
    duct_response_t out;
    duct_response_reset(&out);
    duct_result_t orc = cfg->on_session_open
                      ? cfg->on_session_open(s, tok.word,
                                             msg->user_ctx, &out, s->proto_state)
                      : rc_ok;
    if (orc != rc_ok) {
        duct_response_release_owned(&out);
        s_refuse_leg(s, msg->conn_id, &msg->conn);
        return duct_msg_done(msg);
    }
    duct_response_commit(s, msg->conn_id, duct_stream_id_default, &out);
    duct_worker_idle_arm(s);
    return duct_msg_done(msg);

fail_release:
    s->proto = nullptr;
    duct_session_release(s);
fail_retire:
    s_worker_retire_pre_open(conn);
    duct_conn_release(conn);
    if (msg->dialed)
        duct_session_dial_lost(cfg, msg->user_ctx, rc);
    duct_proto_release(msg->proto);
    return duct_msg_done(msg);
}

duct_exec_rc_t duct_session_exec_conn_join(void *self)
{
    auto msg = (duct_msg_conn_join *)self;
    auto conn = s_unbound_conn(msg->conn);
    if (!conn) {
        if (msg->on_fail) {
            auto s = duct_session_attached_by_handle(msg->tok);
            if (s)
                msg->on_fail(s, rc_closed);
        }
        return duct_msg_done(msg);
    }
    auto s = duct_session_attached_by_handle(msg->tok);
    if (!s || msg->conn_id >= duct_session_max_legs || duct_session_conn_at(s, msg->conn_id).word) {
        /* Stale/closing token or occupied slot: no leg was ever prepared for
         * this conn. */
        if (s && msg->on_fail)
            msg->on_fail(s, rc_invalid_order);
        s_worker_retire_pre_open(conn);
        duct_conn_release(conn);
        return duct_msg_done(msg);
    }
    auto cfg = s->proto ? duct_proto_cfg_of(s->proto) : nullptr;
    /* A join without a protocol callback emits no application response.
     * The fresh leg carries a separate handshake budget; unrelated full legs must
     * not block independent listener admissions behind this control message. */
    if (cfg && cfg->on_conn_join) {
        size_t need = duct_worker_admit_need(s->proto, duct_admit_slots(cfg));
        if (need == SIZE_MAX)
            return exec_defer;
        duct_conn_handle_t handle;
        duct_session_for_each_leg(s, i, handle)
            if (!duct_worker_admit_leg(handle, need))
                return exec_defer;
        if (!duct_worker_admit_leg(msg->conn, need))
            return exec_defer;
    }
    if (duct_session_attach_conn(s, msg->conn_id, msg->conn) != rc_ok) {
        if (msg->on_fail)
            msg->on_fail(s, rc_invalid_order);
        s_worker_retire_pre_open(conn);
        duct_conn_release(conn);
        return duct_msg_done(msg);
    }
    auto tok = duct_session_handle_from_live(s);
    if (!duct_conn_session_bind(conn, tok.word)) {
        duct_discard duct_session_detach_leg(s, msg->conn_id, close_internal_error);
        if (msg->on_fail)
            msg->on_fail(s, rc_closed);
        s_worker_retire_pre_open(conn);
        duct_conn_release(conn);
        return duct_msg_done(msg);
    }
    if (!s_conn_start(s, conn, &msg->tx_prefix)) {
        s_refuse_leg(s, msg->conn_id, &msg->conn);
        if (msg->on_fail)
            msg->on_fail(s, rc_invalid_arg);
        return duct_msg_done(msg);
    }

    duct_response_t out;
    duct_response_reset(&out);
    duct_result_t jrc = cfg && cfg->on_conn_join
                       ? cfg->on_conn_join(s, msg->conn_id, &msg->peer, &out, s->proto_state)
                       : rc_ok;
    if (jrc != rc_ok) {
        duct_response_release_owned(&out);
        s_refuse_leg(s, msg->conn_id, &msg->conn);
        return duct_msg_done(msg);
    }
    duct_response_commit(s, msg->conn_id, duct_stream_id_default, &out);
    return duct_msg_done(msg);
}

static void s_session_rebind_ack(duct_session_handle_t handle);

duct_exec_rc_t duct_session_exec_conn_lost(void *self)
{
    auto msg = (duct_msg_conn_lost *)self;
    auto conn = duct_conn_by_handle(msg->conn);
    duct_do_if(!conn, return exec_done); /* already retired */
    auto handle = (duct_session_handle_t){ .word = msg->session };
    auto s = duct_session_by_handle(handle);
    if (s) {
        auto cid = duct_session_conn_id_by_handle(s, msg->conn);
        if (cid < duct_session_max_legs) {
            /* Settle any unfinished fl_send_done frontier ahead of stream cancel
             * and detach while s->proto is still live: an already-explicit
             * stream cancel stays silent in done_skip, while responses parked
             * on this dying leg resolve as rc_closed. */
            duct_worker_conn_done_close(s, cid, conn);
            /* Cancel handlers and discard deferred frames for this leg
             * before detach: both may still reference the conn's rx OLB,
             * which retire can tear down once this executor finishes. */
            duct_session_streams_cancel_conn(s, cid, msg->reason);
            duct_worker_conn_defer_discard(&msg->conn);
            /* err_out is discarded. on_conn_lost's out below is this
             * executor's only committed response. */
            auto cfg = s->proto ? duct_proto_cfg_of(s->proto) : nullptr;
            if (msg->reason == close_protocol_error && cfg && cfg->on_error) {
                duct_response_t err_out = {};
                duct_discard cfg->on_error(s, rc_invalid_arg, &err_out, s->proto_state);
            }
            /* on_conn_lost fires before the detach so it still runs for a
             * session's last leg, whose detach tears the session down inline
             * and nulls s->proto. Its control applies after, once conn_id's
             * slot is free for an open_leg redial into it. */
            duct_response_t out;
            duct_response_reset(&out);
            bool notify = cfg && cfg->on_conn_lost;
            if (notify)
                cfg->on_conn_lost(s, cid, msg->reason, &out, s->proto_state);
            duct_session_detach_leg(s, cid, msg->reason);
            /* A leg that closed owing its wire fence leaves the switch's count
             * here, ahead of the control below: a dial staged there takes
             * s->proto, which the last leg out finishes switching. */
            if (duct_atomic_load(&conn->wire_rebind_next, relaxed))
                s_session_rebind_ack(handle);
            if (notify) {
                duct_response_release_owned(&out);
                duct_response_t ctl = { .control = out.control };
                duct_response_commit(s, cid, duct_stream_id_default, &ctl);
            }
        }
        /* else: s_refuse_leg detached the leg ahead of this fence, which finds
         * no leg of the conn left. */
    }
    /* Every parked output naming this leg lets go of it ahead of the
     * physical teardown: past it the worker frees the leg's rings while its
     * handle still resolves, until the release drains the last unit. */
    duct_worker_conn_retry_discard(&msg->conn);
    /* Sealed-wire codec, if any. A handler or answer still pinning its cleartext
     * buffer keeps the buffer alive past this destroy. */
    duct_conn_sealed_codec_detach(conn);
    duct_atomic_store(&conn->session_token, handle_null, release);
    /* Every train bound for this conn is gone before the teardown half:
     * past it a later flush lands on its next occupant. */
    duct_worker_conn_train_flush(&msg->conn);
    duct_conn_teardown_worker(conn);
    if (conn->xport_type == x_inter && duct_conn_device_ops(conn))
        duct_io_conn_device_release_post(conn);
    else
        duct_conn_teardown_ctx(conn);
    duct_conn_phase_move(conn, conn_lost_posted, conn_retire_done);
    duct_conn_release(conn);
    return exec_done;
}

/** @brief Post @p msg to @p conn's worker, one unit of @c conn->refs taken
 *  for the in-flight ctrl.
 *  Callers pass @c duct_msg_ctrl_root of the message, which checks its type.
 *  The unit converts into the bound worker's own at a winning bind, and
 *  drops with the handler's exit on every path that leaves the conn
 *  unbound.
 *  @return false when no worker takes it; the unit is dropped and @p msg freed. */
static bool s_post_ctrl(duct_conn_t *conn, duct_msg_t *msg)
{
    duct_conn_ref_take(conn);
    if (duct_worker_post_ctrl_msg(conn->worker_id, msg))
        return true;
    duct_conn_release(conn);
    duct_msg_done(msg);
    return false;
}

bool duct_sessions_post_session_open(duct_conn_t *conn,
                                     const duct_proto_t *proto,
                                     void *user_ctx,
                                     duct_seal_prefix_t tx_prefix,
                                     bool dialed)
{
    auto msg = duct_msg_new_kind(session_open, duct_session_exec_open);
    if (!msg)
        return false;
    msg->conn = duct_conn_handle_get(conn);
    msg->conn_id = duct_conn_id_primary;
    msg->proto = proto;
    msg->user_ctx = user_ctx;
    msg->tx_prefix = tx_prefix;
    msg->dialed = dialed;
    return s_post_ctrl(conn, duct_msg_ctrl_root(msg));
}

static bool s_post_conn_join(duct_conn_t *conn,
                             duct_session_handle_t tok,
                             duct_conn_id_t conn_id,
                             const duct_peer_t *peer,
                             duct_seal_prefix_t tx_prefix,
                             void (*on_fail)(duct_session_t *, duct_result_t))
{
    auto msg = duct_msg_new(duct_msg_conn_join, duct_session_exec_conn_join, nullptr);
    if (!msg)
        return false;
    msg->conn = duct_conn_handle_get(conn);
    msg->conn_id = conn_id;
    msg->tok = tok;
    msg->peer = peer ? *peer : (duct_peer_t){};
    msg->tx_prefix = tx_prefix;
    msg->on_fail = on_fail;
    return s_post_ctrl(conn, duct_msg_ctrl_root(msg));
}

bool duct_sessions_post_conn_join(duct_conn_t *conn,
                                  duct_session_handle_t tok,
                                  duct_conn_id_t conn_id,
                                  const duct_peer_t *peer,
                                  duct_seal_prefix_t tx_prefix)
{
    return s_post_conn_join(conn, tok, conn_id, peer, tx_prefix, nullptr);
}

bool duct_sessions_post_dial_join(duct_conn_t *conn,
                                  duct_session_handle_t tok,
                                  duct_conn_id_t conn_id,
                                  const duct_peer_t *peer,
                                  duct_seal_prefix_t tx_prefix)
{
    return s_post_conn_join(conn, tok, conn_id, peer, tx_prefix, s_dial_leg_error);
}

/** @brief Stream-slot find/insert by id within the carved table's matching
 *  hash bucket. */
static duct_nonnull(1) duct_stream_t *
s_stream_find(const duct_session_t *s, duct_stream_id_t stream_id)
{
    for (auto h = duct_session_stream_buckets(s)[duct_hash_idx((uint64_t)stream_id,
                                                              duct_session_max_streams - 1u)];
         h; h = h->next) {
        auto node = duct_hash_entry(h, duct_stream_t, hh);
        if (duct_atomic_load(&node->id, relaxed) == stream_id)
            return node;
    }
    return nullptr;
}

static duct_nonnull(1, 3) void
s_stream_hash_insert(duct_session_t *s, duct_stream_id_t stream_id, duct_hash_handle_t *h)
{
    duct_hash_insert(&duct_session_stream_buckets(s)[duct_hash_idx((uint64_t)stream_id,
                                                                  duct_session_max_streams - 1u)],
                     h);
}

void duct_session_streams_alloc(duct_session_t *s)
{
    duct_do_if(!s, return);
    if (duct_has(s->flags, fl_session_multiplexed))
        return;
    auto streams = duct_session_streams(s);
    memset(streams, 0, session_streams_span + session_buckets_span);
    for (uint32_t i = 0u; i + 1u < duct_session_max_streams; ++i)
        streams[i].hh.next = &streams[i + 1u].hh;
    streams[duct_session_max_streams - 1u].hh.next = nullptr;
    s->stream_free_head = &streams[0u].hh;
    s->stream_count = 0u;
    s->flags = duct_or(s->flags, fl_session_multiplexed);
}

duct_stream_t *duct_session_stream_claim(duct_session_t *s, duct_stream_id_t stream_id,
                                duct_response_t *out, duct_stream_admit_t *admit)
{
    duct_stream_admit_t admit_scratch;
    duct_stream_admit_t *w = admit ? admit : &admit_scratch;
    *w = stream_admit_unusable;
    duct_do_if(!s || !duct_has(s->flags, fl_session_multiplexed) || !s->proto, return nullptr);
    duct_do_if(stream_id == 0u, return nullptr); /* stream 0 = control, never claims */
    /* Idempotent: return the existing slot without re-firing hooks. */
    auto hit = s_stream_find(s, stream_id);
    if (hit) {
        *w = stream_admit_ok;
        return hit;
    }
    *w = stream_admit_full;
    duct_do_if(!s->stream_free_head, return nullptr); /* table full */
    auto cfg = duct_proto_cfg_of(s->proto);
    void *state = nullptr;
    *w = stream_admit_rejected;
    if (cfg->create_stream_state) {
        auto rc = cfg->create_stream_state(s, stream_id, cfg->create_state_ctx, &state);
        duct_do_if(rc != rc_ok, return nullptr); /* no slot consumed */
    }
    *w = stream_admit_ok;
    /* Commit: pop a free slot and link it at the bucket head. */
    auto slot = duct_hash_entry(s->stream_free_head, duct_stream_t, hh);
    s->stream_free_head = slot->hh.next;
    duct_session_touched_update(s, slot);
    s_stream_hash_insert(s, stream_id, &slot->hh);
    slot->proto_state = state;
    duct_atomic_store(&slot->id, stream_id, relaxed);
    ++s->stream_count;
    duct_response_t scratch;
    duct_response_t *o = out ? out : &scratch;
    duct_response_reset(o);
    if (cfg->on_stream_open)
        duct_discard cfg->on_stream_open(s, stream_id, o, state);
    return slot;
}

void duct_session_stream_teardown(duct_session_t *s, duct_stream_t *slot,
                                  duct_close_reason_t reason)
{
    duct_stream_id_t sid = duct_atomic_load(&slot->id, relaxed);
    if (sid == 0u)
        return; /* already torn down (recursive close from on_stream_close) */
    duct_atomic_store(&slot->id, 0u, relaxed);
    duct_hash_remove(&slot->hh);
    auto cfg = duct_proto_cfg_of(s->proto);
    auto state = slot->proto_state;
    if (cfg->on_stream_close)
        cfg->on_stream_close(s, sid, reason, state);
    if (cfg->destroy_stream_state && state)
        cfg->destroy_stream_state(s, sid, cfg->create_state_ctx, state);
    slot->proto_state = nullptr;
    slot->handler_ctx = nullptr;
    slot->flags = fl_stream_none;
    slot->hh.next = s->stream_free_head;
    s->stream_free_head = &slot->hh;
    if (s->stream_count)
        --s->stream_count;
}

void duct_session_stream_close(duct_session_t *s, duct_stream_id_t stream_id,
                               duct_close_reason_t reason)
{
    duct_do_if(!s || !s->proto, return);
    if (!duct_has(s->flags, fl_session_multiplexed) || stream_id == 0u)
        return;
    auto slot = s_stream_find(s, stream_id);
    if (!slot)
        return; /* not claimed: idempotent */
    if (slot->handler_ctx) {
        duct_stream_cancel(slot->handler_ctx);
        slot->handler_ctx = nullptr;
    }
    duct_session_stream_teardown(s, slot, reason);
}

duct_stream_t *duct_session_stream_slot(duct_session_t *s,
                                        duct_stream_id_t stream_id)
{
    duct_do_if(!s || !duct_has(s->flags, fl_session_multiplexed) || stream_id == 0u,
               return nullptr);
    return s_stream_find(s, stream_id);
}

void duct_session_streams_destroy(duct_session_t *s)
{
    duct_do_if(!s, return);
    if (!duct_has(s->flags, fl_session_multiplexed))
        return;
    auto reason = s->close_reason;
    auto streams = duct_session_streams(s);
    for (uint32_t i = 0u; i < duct_session_max_streams; ++i) {
        auto slot = &streams[i];
        duct_stream_id_t sid = duct_atomic_load(&slot->id, relaxed);
        if (sid == 0u)
            continue;
        if (slot->handler_ctx) {
            duct_stream_cancel(slot->handler_ctx);
            slot->handler_ctx = nullptr;
        }
        duct_session_stream_teardown(s, slot, reason);
    }
    s->stream_count = 0u;
}

void duct_session_streams_cancel_conn(duct_session_t *s, duct_conn_id_t conn_id,
                                      duct_close_reason_t reason)
{
    duct_do_if(!s, return);
    if (!duct_has(s->flags, fl_session_multiplexed))
        return;
    auto streams = duct_session_streams(s);
    for (uint32_t i = 0u; i < duct_session_max_streams; ++i) {
        auto slot = &streams[i];
        duct_stream_id_t sid = duct_atomic_load(&slot->id, relaxed);
        if (sid == 0u || !slot->handler_ctx)
            continue;
        auto hctx = (duct_stream_ctx_t *)slot->handler_ctx;
        if (hctx->conn_id != conn_id)
            continue;
        duct_stream_cancel(slot->handler_ctx);
        slot->handler_ctx = nullptr;
        duct_session_stream_teardown(s, slot, reason);
    }
}

void *duct_stream_state(duct_session_t *s, duct_stream_id_t stream_id)
{
    duct_do_if(!s || !duct_has(s->flags, fl_session_multiplexed) || stream_id == 0u,
               return nullptr);
    auto slot = s_stream_find(s, stream_id);
    return slot ? slot->proto_state : nullptr;
}

uint32_t duct_session_conn_count(const duct_session_t *s)
{
    return s->conn_count;
}

duct_conn_id_t duct_session_nth_live_leg(const duct_session_t *s, uint32_t ordinal)
{
    duct_conn_handle_t h;
    uint32_t seen = 0u;
    duct_session_for_each_leg(s, i, h) {
        if (seen == ordinal)
            return i;
        ++seen;
    }
    return duct_session_max_legs;
}

void *duct_session_user_ctx(const duct_session_t *s)
{
    return s->user_ctx;
}

/* duct_stream_close / duct_stream_reset live on the worker side — they stage a
 * wire FIN/RST frame on the conn's TX OLB, which requires the worker's TX
 * plumbing (wire->on_pack + duct_olb_tx_publish + duct_io_post_tx_drain). */

duct_result_t duct_proto_switch(duct_session_t *s, const duct_proto_t *next,
                                void *migration_ctx)
{
    duct_do_if(!s || !next || !next->cfg.on_frame, return rc_invalid_arg);
    duct_do_if(s->switch_next, return rc_again);
    bool held = duct_proto_hold_root(next);
    duct_do_if(!held, return rc_invalid_order);
    s->switch_next = next;
    s->switch_ctx = migration_ctx;
    return rc_ok;
}

/** @brief Proto-switch tail.
 *
 *  New-state creation, leave phase, stream teardown, stream-table allocation
 *  for the new proto, enter phase, old-state disposal, @c s->proto commit.
 *  Shared by the same-wire synchronous path
 *  and the wire-changing path's post-fence continuation (@ref
 *  duct_session_exec_wire_fence) — identical either way, since by the time
 *  this runs every leg already parses/packs the new wire.
 */
static void s_session_finish_switch(duct_session_t *s, const duct_proto_t *next, void *ctx)
{
    auto old = s->proto;
    auto old_cfg = duct_proto_cfg_of(old);
    auto next_cfg = duct_proto_cfg_of(next);
    /* Create the new proto_state first so a failure aborts before leave. */
    void *new_state = nullptr;
    if (next_cfg->create_state) {
        auto rc = next_cfg->create_state(s, next_cfg->create_state_ctx, &new_state);
        if (rc != rc_ok) {
            duct_proto_release(next);
            return;
        }
    }
    /* Leave phase: old proto sees its live streams. */
    duct_leave_t disp = leave_destroy;
    if (old_cfg->on_proto_leave)
        disp = old_cfg->on_proto_leave(s, ctx, s->proto_state);
    if (disp == leave_reject) {
        if (next_cfg->destroy_state && new_state)
            next_cfg->destroy_state(s, next_cfg->create_state_ctx, new_state);
        duct_proto_release(next);
        return; /* abort, stay on old proto */
    }
    /* Teardown old live streams (on_stream_close fires on the old proto). */
    duct_session_streams_destroy(s);
    /* A switch is the third way a session reaches a multiplexed proto, and the
     * only one that finds the table already decided: the two open paths size it
     * from the proto they open with. Without this a session upgrading into a
     * multiplexed proto keeps a null table, so every stream id it then receives
     * claims no slot — multiplexing on, silently doing nothing. Idempotent, so
     * a multiplexed-to-multiplexed switch reuses the table the teardown above
     * just emptied. */
    if (duct_has(next_cfg->flags, fl_proto_multiplexed))
        duct_session_streams_alloc(s);
    /* Enter phase (old proto_state still valid for a close on failure). */
    duct_result_t erc = rc_ok;
    if (next_cfg->on_proto_enter)
        erc = next_cfg->on_proto_enter(s, ctx, new_state);
    if (erc != rc_ok) {
        if (next_cfg->destroy_state && new_state)
            next_cfg->destroy_state(s, next_cfg->create_state_ctx, new_state);
        duct_proto_release(next);
        duct_session_close_walk(s, close_protocol_error);
        return;
    }
    /* Dispose of the old proto_state per the leave disposition. */
    if (disp == leave_destroy && old_cfg->destroy_state && s->proto_state)
        old_cfg->destroy_state(s, old_cfg->create_state_ctx, s->proto_state);
    s->proto = next;
    s->proto_state = new_state;
    if (old_cfg->wire == next_cfg->wire) {
        duct_conn_handle_t handle;
        duct_session_for_each_leg(s, i, handle) {
            auto conn = duct_conn_by_handle(handle);
            if (conn)
                duct_conn_proto_swap(conn, next);
        }
    }
    duct_proto_release(old);
    duct_worker_idle_arm(s);
}

duct_result_t duct_session_apply_switch(duct_session_t *s)
{
    duct_do_if(!s, return rc_invalid_arg);
    auto next = s->switch_next;
    if (!next)
        return rc_ok;
    duct_do_if(s->switch_stage == switch_fencing, return rc_ok);
    auto ctx = s->switch_ctx;
    s->switch_next = nullptr;
    s->switch_ctx = nullptr;
    s->switch_stage = switch_none;
    /* Abandon the switch if the session is no longer live (e.g. the same
     * callback also declared close_target=session). */
    auto st = duct_atomic_load(&s->state, acquire);
    if (st != sess_attached) {
        duct_proto_release(next);
        return rc_closed;
    }
    if (duct_worker_session_tx_parked(s)) {
        s->switch_next = next;
        s->switch_ctx = ctx;
        s->switch_stage = switch_parked_tx;
        return rc_ok;
    }

    auto cur_cfg = duct_proto_cfg_of(s->proto);
    auto next_cfg = duct_proto_cfg_of(next);
    if (cur_cfg->wire == next_cfg->wire) {
        s_session_finish_switch(s, next, ctx);
        return rc_ok;
    }
    /* Wire changes: fan out a rebind to every leg that can have a wire.
     * x_inter never does — framing is the host's concern there; every
     * other transport does once a wire is configured, even one whose
     * *old* proto happened to be wireless (conn->wire == NULL is then
     * indistinguishable from an inter leg by that field alone, hence checking
     * the transport type). Defer the finish until
     * every counted leg confirms. */
    uint32_t pending = 0u;
    duct_conn_handle_t handle;
    duct_session_for_each_leg(s, i, handle) {
        auto conn = duct_conn_by_handle(handle);
        if (!conn || conn->xport_type == x_inter)
            continue;
        /* Refused: a leg wire that the rebind replaces with the incoming proto's,
         * and a leg that needs a wire, left by the rebind with none. */
        if ((conn->wire && conn->wire != cur_cfg->wire)
            || (duct_xport_needs_wire(conn->xport_type) && !next_cfg->wire)) {
            duct_proto_release(next);
            return rc_invalid_order;
        }
        ++pending;
    }
    if (pending == 0u) {
        s_session_finish_switch(s, next, ctx);
        return rc_ok;
    }
    s->switch_next = next;
    s->switch_ctx = ctx;
    s->switch_pending = pending;
    s->switch_stage = switch_fencing;
    duct_session_for_each_leg(s, i, handle) {
        auto conn = duct_conn_by_handle(handle);
        if (!conn || conn->xport_type == x_inter)
            continue;
        duct_io_post_wire_rebind(&handle, next);
    }
    return rc_ok;
}

/** @brief Count one leg out of a session's wire-changing switch.
 *  The leg that brings the count to zero finishes the switch, and the frames
 *  deferred under the fencing stage replay under the new wire from the next
 *  defer pass. A session that is gone or no longer attached, and one whose
 *  switch was abandoned (@c duct_session_close_walk drops the whole switch),
 *  is left alone.
 */
static void s_session_rebind_ack(duct_session_handle_t handle)
{
    auto s = duct_session_attached_by_handle(handle);
    if (!s || s->switch_stage != switch_fencing || --s->switch_pending != 0u)
        return;
    auto next = s->switch_next;
    auto ctx = s->switch_ctx;
    s->switch_next = nullptr;
    s->switch_ctx = nullptr;
    s->switch_stage = switch_none;
    s_session_finish_switch(s, next, ctx);
}

duct_exec_rc_t duct_session_exec_wire_fence(void *self)
{
    auto msg = (duct_msg_wire_fence *)self;
    /* By the time this fence lands, duct_conn_wire_rebind already rebound
     * conn->wire away from the old wire, so a leftover sealed codec is
     * reached through the conn's sealed ctx, not conn->wire. Nothing
     * upstream cancels a handler still parked on this codec's cleartext
     * buffer: the detach destroys the codec so no new task reaches it, and the
     * handler's pin keeps the buffer its frame points into. */
    auto conn = duct_conn_by_handle((duct_conn_handle_t){ .word = msg->conn });
    /* io posts no fence for a conn it has quiesced, so this one runs ahead of its
     * conn_lost, while the worker still holds the conn. */
    assert(!conn || duct_conn_phase(conn) < conn_retire_done);
    if (conn) {
        duct_conn_sealed_codec_detach(conn);
        /* conn->wire is the *new* wire by this point (same rebind-before-
         * fence ordering the old-codec detach above already relies on) —
         * a client-role engine on the new sealed wire (STARTTLS on the
         * client side) needs this exact hook to speak, the same
         * as a fresh accept/connect. msg->conn is already the handle conn
         * was resolved from above. */
        duct_discard duct_worker_tls_ensure_started(
            (duct_conn_handle_t){ .word = msg->conn }, (duct_view_u8){});
    }
    auto handle = (duct_session_handle_t){ .word = msg->session };
    s_session_rebind_ack(handle);
    return exec_done;
}

