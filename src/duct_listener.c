/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_listener.c
 *  @brief Listener lifecycle — bind, revoke, whole-engine teardown.
 *
 *  Everything here operates through @ref duct_listener_route_t
 *  never @c duct_engine_t itself — that struct stays private to the engine
 *  module, whose three thin public wrappers
 *  (@ref duct_listener_bind, @ref duct_listener_close, @ref duct_io_listen)
 *  assemble a route from their own @c e and call into
 *  @ref duct_listener_route_bind / @ref duct_listener_route_close here.
 *  Whole-engine teardown (@c s_engine_destroy) detaches every io thread's own
 *  list via @ref duct_io_listeners_detach and frees the chain with
 *  @ref duct_listener_destroy_chain.
 *
 *  A path listener's live-session count is kept here too, through
 *  @c duct_local_listener_admits, @c duct_local_listener_take and
 *  @c duct_local_listener_drop.
 */

#include "duct_listener.h"

#include "duct_wire.h"
#include "duct_build_config.h"
#include "duct_conn_block.h"
#include "duct_dgram_rec.h"
#include "duct_events.h"
#include "duct_io.h"
#include "duct_pmtu.h"
#include "duct_relay.h"
#include "duct_timer.h"
#include "duct_vmq.h"
#include "duct_xport.h"

#include <assert.h>

static uint32_t _Atomic s_sync_seq;

/** @brief Wake every host thread blocked in a listener sync wait. */
static void s_sync_wake(void)
{
    duct_atomic_fetch(add, &s_sync_seq, 1u, release);
    duct_futex_wake(&s_sync_seq, duct_futex_wake_all);
}

/* ok is written ahead of the release store of done, which the waiter's acquire
 * load of done pairs with; the duct_del goes last, since it may free the block. */
void duct_listener_sync_signal(duct_listener_sync_t *sync, bool ok)
{
    sync->ok = ok;
    duct_atomic_store(&sync->done, 1u, release);
    s_sync_wake();
    duct_del(sync);
}

static bool s_listener_sync_wait(duct_listener_sync_t *sync)
{
    auto deadline = duct_time_add(duct_time_now(),
                                  duct_time_from_us((uint64_t)duct_sync_bound_ms * 1000ull));
    for (;;) {
        /* seq read before done: a wake landing between the two loads changes
         * seq, so the wait below returns instantly and the next iteration
         * sees the signal — no lost-wake window. */
        uint32_t seq = duct_atomic_load(&s_sync_seq, acquire);
        if (duct_atomic_load(&sync->done, acquire))
            return true;
        if (!duct_deadline_wait(&s_sync_seq, seq, deadline))
            return false;
    }
}

/** @brief Wait on @p sync and report both outcomes.
 *  The caller's hold ends with its own @c duct_auto_del. @p *ok true implies
 *  this also returns true — a caller that only cares about success can check
 *  @p *ok alone. */
static bool s_sync_finish(duct_listener_sync_t *sync, bool *ok)
{
    bool signaled = s_listener_sync_wait(sync);
    *ok = signaled && sync->ok;
    return signaled;
}

/** @brief The free a retired RX pool of a listener runs at its reap. */
static void s_rx_pool_on_reap(duct_x_slot_pool_t *pool)
{
    duct_x_slot_pool_free(pool);
    duct_del(pool);
}

void duct_listener_destroy(duct_listener_t *l)
{
    if (l->local) {
        duct_local_listener_retire(l);
        duct_del(l->local);
    }
    if (l->listen_fd != duct_sock_bad)
        duct_sock_close(l->listen_fd);
    if (l->rx_slots) {
        duct_x_slot_pool_retire(l->rx_slots, s_rx_pool_on_reap);
        l->rx_slots = nullptr;
    }
    duct_io_listener_dgram_peers_free(l);
    if (l->dgram_tx_outbox)
        duct_vmq_mpsc_del((duct_vmq_mpsc_t *)l->dgram_tx_outbox);
    duct_events_dgram_tx_pool_free(l);
    for (auto b = l->box ? l->box->retired_next : nullptr; b; ) {
        auto next = b->retired_next;
        if (b->retire_sync)
            duct_listener_sync_signal(b->retire_sync, true);
        duct_del(b);
        b = next;
    }
    duct_del(l->box);
    duct_del(l);
}

void duct_listener_release_pre_conn_ref(duct_listener_t *listener)
{
    assert(listener->pre_conn_refs > 0u);
    if (--listener->pre_conn_refs == 0u && duct_has(listener->flags, fl_listener_closing))
        duct_listener_destroy(listener); /* closes listen_fd itself if still open */
}

void duct_listener_destroy_chain(duct_listener_t *head)
{
    while (head) {
        auto next = head->next;
        duct_listener_destroy(head);
        head = next;
    }
}

bool duct_local_listener_admits(duct_listener_t *listener)
{
    auto local = listener->local;
    return !local->cap || local->live < local->cap;
}

void duct_local_listener_take(duct_listener_t *listener, duct_conn_t *conn)
{
    ++listener->local->live;
    ++listener->pre_conn_refs;
    *duct_conn_listener_ref(conn) = listener;
}

void duct_local_listener_drop(duct_conn_t *conn)
{
    auto listener = *duct_conn_listener_ref(conn);
    *duct_conn_listener_ref(conn) = nullptr;
    --listener->local->live;
    duct_listener_release_pre_conn_ref(listener);
}

/* Non-zero reg->gen is published with release after fd and io_id, so lookups verify gen == g2
 * around reading fd/io_id and closes retire with a matching CAS before clearing fd. */
static bool s_reg_add(duct_listener_reg_t *regs, duct_sock_t fd, unsigned io_id, uint64_t gen)
{
    for (unsigned i = 0u; i < duct_runtime_max_listeners; ++i) {
        duct_sock_t vacant = duct_sock_bad;
        if (duct_atomic_cas(strong, &regs[i].fd, &vacant, fd, acq_rel, relaxed)) {
            duct_atomic_store(&regs[i].io_id, io_id, relaxed);
            duct_atomic_store(&regs[i].gen, gen, release);
            return true;
        }
    }
    return false;
}

static duct_listener_reg_t *
s_reg_find(duct_listener_reg_t *regs, duct_sock_t fd, unsigned *out_io_id, uint64_t *out_gen)
{
    for (unsigned i = 0u; i < duct_runtime_max_listeners; ++i) {
        uint64_t gen = duct_atomic_load(&regs[i].gen, acquire);
        if (gen == 0u)
            continue;
        if (duct_atomic_load(&regs[i].fd, acquire) != fd)
            continue;
        unsigned io_id = duct_atomic_load(&regs[i].io_id, relaxed);
        if (duct_atomic_load(&regs[i].gen, acquire) != gen)
            continue;
        *out_io_id = io_id;
        *out_gen = gen;
        return &regs[i];
    }
    return nullptr;
}

static void s_reg_retire_slot(duct_listener_reg_t *reg, uint64_t gen)
{
    uint64_t expected = gen;
    if (duct_atomic_cas(strong, &reg->gen, &expected, 0ull, acq_rel, acquire))
        duct_atomic_store(&reg->fd, duct_sock_bad, release);
}

static void s_close_fire_and_forget(duct_listener_route_t *route, duct_sock_t fd,
                                    unsigned io_id, uint64_t gen)
{
    duct_auto_del auto sync = duct_new(duct_listener_sync_t);
    if (!sync)
        return;
    unsigned reg_io = 0u;
    uint64_t reg_gen = 0u;
    auto reg = s_reg_find(route->regs, fd, &reg_io, &reg_gen);
    if (!duct_io_post_listener_close(io_id, fd, gen, sync))
        return;
    if (reg && reg_gen == gen)
        s_reg_retire_slot(reg, gen);
}

/** @brief Build @p l's own RX slot pool, the one its datagram reads and the
 *  classification of a datagram that names no conn share: the datagram
 *  arrives before any conn exists, so the listener's pool is the finest cut
 *  that matches the parties.
 *  A slot stays checked out until the worker consumes the lane entry
 *  holding it, so one duct_io_dgram_rx_drain holds up to
 *  duct_dgram_rx_batch * duct_dgram_rx_max_passes; a pool short of that
 *  stalls the socket mid-drain. The slots are the pool's ceiling: a read
 *  batch of them goes live at a time, as a drain needs them, and goes back
 *  at rest.
 *  @return @c nullptr on an allocation failure. */
static duct_x_slot_pool_t *s_rx_pool_new(const duct_listener_t *l)
{
    duct_auto_del auto pool = duct_new(duct_x_slot_pool_t);
    duct_do_if(!pool, return nullptr);
    bool ok = duct_x_slot_pool_init(pool, duct_dgram_rx_slots,
                                    duct_x_slot_span_bytes(0u, duct_dgram_record_hdr_size,
                                                           DUCT_LISTENER_DGRAM_DEFAULT),
                                    0u, duct_dgram_record_hdr_size, duct_dgram_rx_batch,
                                    duct_events_x_slot_hooks());
    duct_x_slot_pool_engage(pool);
    duct_do_if(!ok, duct_x_slot_pool_free(pool); return nullptr);
    pool->reader = l->io_id;
    return duct_move(pool);
}

/* The counts follow the outbox the slots stand behind. The small class holds the lanes' capacity in
 * path-MTU datagrams, never fewer than one chunk, and grows a send depth of slots at a time; the large
 * class holds each lane's capacity in full UDP payloads, at least one, and grows a slot per lane. The
 * lane capacity is read back from the made outbox, so the build's override and the queue's clamp are
 * both in it. */
bool duct_listener_tx_slots_new(duct_listener_t *l, uint32_t lead, uint32_t chunk)
{
    auto outbox = (duct_vmq_mpsc_t *)l->dgram_tx_outbox;
    uint32_t lanes = outbox->n_lanes;
    size_t lane_bytes = duct_mpsc_cap(outbox, 0u);
    uint32_t slot_bytes[2] = {
        (uint32_t)duct_align_up(duct_x_slot_span_bytes(lead, 0u, duct_pmtu_path_default),
                                duct_cacheline_size),
        (uint32_t)duct_align_up(duct_x_slot_span_bytes(lead, 0u, duct_udp4_payload_max),
                                duct_cacheline_size),
    };
    uint32_t count[2] = {
        (uint32_t)duct_max((size_t)lanes * lane_bytes / slot_bytes[0], (size_t)chunk),
        lanes * (uint32_t)duct_max(lane_bytes / slot_bytes[1], (size_t)1u),
    };
    uint32_t grain[2] = { chunk, lanes };
    auto pools = duct_new(duct_x_slot_pool_t, 2);
    duct_do_if(!pools, return false);
    for (unsigned c = 0u; c < 2u; ++c) {
        bool ok = duct_x_slot_pool_init(&duct_at(pools)[c], count[c], slot_bytes[c], lead, 0u,
                                        grain[c], duct_events_x_slot_hooks());
        duct_x_slot_pool_engage(&duct_at(pools)[c]);
        duct_do_if(!ok, duct_listener_tx_slots_free(duct_at(pools)); return false);
    }
    l->tx_slots = duct_at(pools);
    return true;
}

void duct_listener_tx_slots_free(duct_x_slot_pool_t *pools)
{
    for (unsigned c = 0u; c < 2u; ++c)
        duct_x_slot_pool_free(&pools[c]);
    duct_del(pools);
}

/** @brief Build node @p node of one bind and register it on its io thread.
 *  @p node picks both the io thread, node % @c n_io, and the worker,
 *  node % @c n_workers. @p fd, and @p local when set, belong to the node on
 *  every path: on a failure the path is unlinked while @p fd still pins the file's
 *  identity, then @p fd is closed and both are freed.
 */
bool duct_listener_protos_has_shared(const duct_proto_t *const *protos, unsigned n)
{
    for (unsigned i = 0u; i < n; ++i)
        if (duct_has(protos[i]->cfg.flags, fl_proto_dgram_shared))
            return true;
    return false;
}

static bool s_protos_validate(const duct_proto_t *const *protos, unsigned n, unsigned *out_keyed)
{
    unsigned keyed = 0u;
    for (unsigned i = 0u; i < n; ++i) {
        if (!protos[i] || !protos[i]->cfg.on_frame)
            return false;
        uint64_t rk = protos[i]->cfg.route_key;
        if (rk != 0u) {
            ++keyed;
            for (unsigned j = 0u; j < i; ++j)
                if (protos[j]->cfg.route_key == rk)
                    return false;
        }
    }
    if (out_keyed)
        *out_keyed = keyed;
    return true;
}

static bool s_protos_fit_xport_cfg(duct_xport_t xport, const duct_proto_t *const *protos, unsigned n)
{
    if (xport != x_udp) {
        for (unsigned i = 0u; i < n; ++i)
            if (duct_has(protos[i]->cfg.flags, fl_proto_dgram_shared)
                || !duct_wire_framing_fits_xport(protos[i]->cfg.wire, xport))
                return false;
        return true;
    }
    for (unsigned i = 0u; i < n; ++i) {
        auto pcfg = &protos[i]->cfg;
        auto wire = pcfg->wire;
        if (!wire
            || (wire->unseal && !duct_has(wire->flags, fl_wire_dgram_ok))
            || !duct_wire_framing_fits_xport(wire, x_udp_shared))
            return false;
        if (duct_has(pcfg->flags, fl_proto_dgram_shared)) {
            size_t need = 0u;
            if (pcfg->max_response == 0u
                || duct_ckd_add(&need, pcfg->max_response, wire->header_size)
                || need > duct_dgram_shared_max_response)
                return false;
        }
    }
    return true;
}

bool duct_listener_protos_fit_xport(duct_xport_t xport,
                                    const duct_proto_t *const *protos, unsigned n)
{
    duct_do_if(!protos || n == 0u, return false);
    bool valid = s_protos_validate(protos, n, nullptr);
    duct_do_if(!valid, return false);
    return s_protos_fit_xport_cfg(xport, protos, n);
}

bool duct_listener_box_fits_xport(duct_xport_t xport, const duct_protos_box_t *box)
{
    duct_do_if(!box || box->n == 0u, return false);
    return s_protos_fit_xport_cfg(xport, box->protos, box->n);
}

static duct_result_t s_sync_wait_result(duct_listener_sync_t *sync)
{
    bool ok = false;
    bool signaled = s_sync_finish(sync, &ok);
    return signaled ? (ok ? rc_ok : rc_invalid_arg) : rc_timeout;
}

static duct_protos_box_t *s_protos_box_build(const duct_proto_t *const *protos, unsigned n,
                                             unsigned n_keyed)
{
    size_t protos_bytes = 0u, route_slots = 0u, bucket_bytes = 0u, node_bytes = 0u, tail = 0u;
    bool ov = duct_ckd_mul(&protos_bytes, n, sizeof(const duct_proto_t *));
    duct_do_if(ov, return nullptr);
    if (n_keyed > 0u) {
        size_t need_slots = 0u;
        ov = duct_ckd_mul(&need_slots, n_keyed, 2u);
        duct_do_if(ov, return nullptr);
        route_slots = 8u;
        while (route_slots < need_slots) {
            duct_do_if(route_slots > SIZE_MAX / 2u, return nullptr);
            route_slots *= 2u;
        }
        ov = duct_ckd_mul(&bucket_bytes, route_slots, sizeof(duct_hash_handle_t *));
        duct_do_if(ov, return nullptr);
        ov = duct_ckd_mul(&node_bytes, n_keyed, sizeof(duct_route_node_t));
        duct_do_if(ov, return nullptr);
    }
    ov = duct_ckd_add(&tail, protos_bytes, bucket_bytes)
      || duct_ckd_add(&tail, tail, node_bytes);
    duct_do_if(ov, return nullptr);

    auto box = duct_at(duct_new(duct_protos_box_t, 1u, alignof(max_align_t), tail));
    duct_do_if(!box, return nullptr);
    box->n = n;
    box->route_mask = route_slots ? (unsigned)(route_slots - 1u) : 0u;
    for (unsigned i = 0u; i < n; ++i)
        box->protos[i] = protos[i];

    if (route_slots) {
        void *bucket_mem = &box->protos[n];
        box->route_buckets = bucket_mem;
        void *node_mem = &box->route_buckets[route_slots];
        duct_route_node_t *nodes = node_mem;
        unsigned node_i = 0u;
        for (unsigned i = 0u; i < n; ++i) {
            uint64_t key = protos[i]->cfg.route_key;
            if (key == 0u)
                continue;
            nodes[node_i] = (duct_route_node_t){ .key = key, .proto = protos[i] };
            duct_protos_box_route_hash_insert(box, key, &nodes[node_i].hh);
            ++node_i;
        }
    }
    return box;
}

duct_protos_box_t *duct_protos_box_create(const duct_proto_t *const *protos, unsigned n)
{
    duct_do_if(!protos || n == 0u, return nullptr);
    unsigned n_keyed = 0u;
    bool valid = s_protos_validate(protos, n, &n_keyed);
    duct_do_if(!valid, return nullptr);
    return s_protos_box_build(protos, n, n_keyed);
}

static _Atomic uint64_t s_listener_gen = 0u;

static duct_result_t
s_listener_make_node(duct_listener_route_t *route, const duct_listener_cfg_t *cfg,
                     duct_sock_t fd, duct_xport_t xport_type, unsigned node,
                     bool shared, duct_local_bind_t *local, uint64_t *out_gen)
{
    unsigned io_id = node % route->n_io;
    duct_result_t rc = rc_no_memory;
    duct_auto_del auto box = duct_protos_box_create(cfg->protos, cfg->n_protos);
    duct_auto_del auto sync = duct_new(duct_listener_sync_t);
    if (!box || !sync)
        goto cleanup;

    uint64_t gen = duct_atomic_fetch(add, &s_listener_gen, 1ull, relaxed) + 1ull;
    auto l = duct_new(duct_listener_t);
    if (!l)
        goto cleanup;
    *l = (duct_listener_t){
        .listen_fd = fd,
        .box = duct_move(box),
        .peek_cap = cfg->peek_cap,
        .probe_wait_ms = cfg->probe_wait_ms,
        .peek_min = cfg->peek_min,
        .gen = gen,
        .io_id = io_id,
        .worker = node % route->n_workers,
        .xport_type = xport_type,
        .local = local,
    };
    /* Several same-source datagrams of one size come back as one read, the
     * per-packet work done once for the group. Every listener read path reports
     * the segment size the split runs on, and the cap keeps a group inside the
     * span each of them offers. */
    if (xport_type == x_udp) {
        duct_discard duct_xset_dgram_gro(fd, duct_listener_dgram_span(l));
        l->rx_slots = s_rx_pool_new(l);
        if (!l->rx_slots) {
            duct_listener_destroy(l);
            return rc_no_memory;
        }
    }
    if (shared) {
        /* DUCT_DGRAM_TX_LANE_CAP env override, same knob class as
         * DUCT_DGRAM_RCVBUF: the lane is a standing queue invisible to
         * application send flow control (send_done fires at staging),
         * and its depth bounds worst-case delivery age.
         * Floor guards vmq per-entry overhead. */
        size_t lane_cap = duct_dgram_tx_outbox_cap;
        {
            const char *env = getenv("DUCT_DGRAM_TX_LANE_CAP");
            long long v = env ? atoll(env) : 0;
            if (v >= 64 * 1024)
                lane_cap = (size_t)v;
        }
        /* Stack buffer bounded by runtime worker ceiling; consumed synchronously below. */
        size_t caps[duct_runtime_max_workers];
        for (unsigned i = 0u; i < route->n_workers; ++i)
            caps[i] = lane_cap;
        l->dgram_tx_outbox = duct_vmq_mpsc_create(route->n_workers, caps, 0u);
        if (!l->dgram_tx_outbox) {
            duct_listener_destroy(l);
            return rc_no_memory;
        }
        if (!duct_events_dgram_tx_pool_alloc(l)) {
            duct_listener_destroy(l);
            return rc_no_memory;
        }
        duct_io_dgram_tx_kick_init(l);
    }
    /* duct_engine_launch always starts every io thread before returning an
     * engine handle at all, so a listener never binds before its owning io
     * thread exists — post plus bounded wait is always valid. */
    if (!duct_io_post_listener_register(l, sync)) {
        duct_listener_destroy(l);
        return rc_fatal;
    }
    bool ok;
    duct_discard s_sync_finish(sync, &ok);
    if (!ok)
        return rc_fatal;
    if (!s_reg_add(route->regs, fd, io_id, gen)) {
        s_close_fire_and_forget(route, fd, io_id, gen);
        return rc_no_memory;
    }
    if (out_gen)
        *out_gen = gen;
    return rc_ok;

cleanup:
    if (local) {
        duct_local_listener_unlink(local);
        duct_del(local);
    }
    duct_sock_close(fd);
    return rc;
}

static duct_result_t
s_listener_register(duct_listener_route_t *route, const duct_listener_cfg_t *cfg,
                    duct_sock_t fd, duct_xport_t xport_type, uint16_t port,
                    bool shared, duct_listener_out_fds_t *out, duct_local_bind_t *local)
{
    struct {
        duct_sock_t fd;
        uint64_t    gen;
    } added[duct_runtime_max_workers];
    unsigned n_fds = 0u;

    /* Where the port spreads across sockets, a shared bind takes one socket per
     * worker, its sessions opened on that worker, so a worker behind on its
     * lanes stalls only the socket its own sessions read through; any other
     * bind takes one per io thread. Elsewhere a bind is one socket. A path
     * bind is one node on every platform, node 0 owning the bound file. */
    unsigned fanout;
    switch (xport_type) {
    case x_local:
        fanout = 1u;
        break;
    default:
        fanout = duct_x_port_sharing < x_port_share_spread ? 1u
               : shared ? route->n_workers : route->n_io;
        break;
    }

    uint64_t gen = 0u;
    duct_result_t rc = s_listener_make_node(route, cfg, fd, xport_type, 0u, shared, local, &gen);
    duct_do_if(rc != rc_ok, goto fail);
    added[n_fds].fd = fd;
    added[n_fds].gen = gen;
    ++n_fds;
    if (out->fds && out->cap)
        out->fds[0] = fd;

    for (unsigned node = 1u; node < fanout; ++node) {
        uint16_t bound_port = port;
        duct_sock_t extra_fd = xport_type == x_udp
            ? duct_dgram_socket_open(cfg->addr, &bound_port, shared)
            : duct_listener_open(cfg->addr, &bound_port);
        duct_do_if(extra_fd == duct_sock_bad,
            rc = rc_fatal;
            goto fail;
        );
        rc = s_listener_make_node(route, cfg, extra_fd, xport_type, node, shared, nullptr, &gen);
        duct_do_if(rc != rc_ok, goto fail);
        added[n_fds].fd = extra_fd;
        added[n_fds].gen = gen;
        ++n_fds;
        if (out->fds && n_fds - 1u < out->cap)
            out->fds[n_fds - 1u] = extra_fd;
    }
    out->n = n_fds;
    return rc_ok;

fail:
    /* added[i] is node i's socket, read by io thread i % n_io. */
    for (unsigned i = 0u; i < n_fds; ++i)
        s_close_fire_and_forget(route, added[i].fd, i % route->n_io, added[i].gen);
    out->n = 0u;
    return rc;
}

duct_result_t duct_listener_route_bind(duct_listener_route_t *route, const duct_listener_cfg_t *cfg,
                                       uint16_t *port, duct_listener_out_fds_t *out)
{
    duct_do_if(!cfg || cfg->n_protos == 0u || !cfg->protos || !port || !out, return rc_invalid_arg);
    /* A path bind names no host, has a path that fits and is a stream; an
     * address bind names a host and sets none of the path-side fields. */
    bool local = cfg->local_path != nullptr,
         named = cfg->addr && *cfg->addr,
         fits = local && duct_local_path_fits(cfg->local_path);
    duct_do_if(local ? named || !fits || cfg->kind != listener_stream
                     : !named || cfg->local_mode || cfg->local_group || cfg->max_sessions
                           || cfg->max_conns_per_s,
               return rc_invalid_arg);
    duct_do_if(local && !duct_x_local_floor, return rc_not_supported);
    /* The probe wait holds peek_min, so it needs probe_wait_ms, a stream listener and a value
     * one read can reach: the wait then always has room for the read that completes it. */
    auto span = duct_listener_peek_span(cfg->peek_cap);
    duct_do_if(span > duct_preconn_peek_max, return rc_invalid_arg);
    duct_do_if(cfg->peek_min && (cfg->peek_min > span || !cfg->probe_wait_ms || cfg->kind == listener_dgram),
               return rc_invalid_arg);

    auto xport = cfg->kind == listener_dgram ? x_udp : (local ? x_local : x_tcp);
    if (!duct_listener_protos_fit_xport(xport, cfg->protos, cfg->n_protos))
        return rc_invalid_arg;

    if (cfg->kind == listener_dgram) {
        bool shared = duct_listener_protos_has_shared(cfg->protos, cfg->n_protos);

        duct_sock_t fd = duct_dgram_socket_open(cfg->addr, port, shared);
        if (fd == duct_sock_bad)
            return rc_fatal;
        return s_listener_register(route, cfg, fd, x_udp, *port, shared, out, nullptr);
    }

    if (local) {
        duct_auto_del auto bound = duct_new(duct_local_bind_t);
        duct_do_if(!bound, return rc_no_memory);
        duct_sock_t local_fd = duct_local_listener_open(cfg, bound);
        duct_do_if(local_fd == duct_sock_bad, return rc_fatal);
        *port = 0u;
        return s_listener_register(route, cfg, local_fd, x_local, 0u, false, out, duct_move(bound));
    }

    /* cfg->addr is the bind host; *port is in/out (0 = ephemeral, OS assigns). */
    duct_sock_t fd = duct_listener_open(cfg->addr, port);
    if (fd == duct_sock_bad)
        return rc_fatal;
    return s_listener_register(route, cfg, fd, x_tcp, *port, false, out, nullptr);
}

duct_result_t duct_listener_route_close(duct_listener_route_t *route, duct_sock_t fd)
{
    duct_do_if(fd == duct_sock_bad, return rc_invalid_arg);

    unsigned io_id = 0u;
    uint64_t gen = 0u;
    auto reg = s_reg_find(route->regs, fd, &io_id, &gen);
    duct_do_if(!reg, return rc_invalid_arg);

    duct_auto_del auto sync = duct_new(duct_listener_sync_t);
    duct_do_if(!sync, return rc_no_memory);
    if (!duct_io_post_listener_close(io_id, fd, gen, sync))
        return rc_fatal;
    s_reg_retire_slot(reg, gen);

    return s_sync_wait_result(sync);
}

duct_result_t duct_listener_route_protos_set(duct_listener_route_t *route, duct_sock_t fd,
                                             const duct_proto_t *const *protos, unsigned n)
{
    duct_do_if(fd == duct_sock_bad || !protos || n == 0u, return rc_invalid_arg);
    unsigned n_keyed = 0u;
    bool valid = s_protos_validate(protos, n, &n_keyed);
    duct_do_if(!valid, return rc_invalid_arg);

    unsigned io_id = 0u;
    uint64_t gen = 0u;
    auto reg = s_reg_find(route->regs, fd, &io_id, &gen);
    duct_do_if(!reg, return rc_invalid_arg);

    duct_auto_del auto box = s_protos_box_build(protos, n, n_keyed);
    duct_do_if(!box, return rc_no_memory);

    duct_auto_del auto sync = duct_new(duct_listener_sync_t);
    duct_do_if(!sync, return rc_no_memory);

    auto posted_box = duct_move(box);
    if (!duct_io_post_listener_protos(io_id, fd, gen, posted_box, sync)) {
        duct_del(posted_box);
        return rc_fatal;
    }

    return s_sync_wait_result(sync);
}
