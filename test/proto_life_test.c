/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#define _POSIX_C_SOURCE 200809L
#include "duct.h"
#include "duct_protocol.h"
#include "duct_stream.h"
#include "test_helpers.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr)                                                            \
    do {                                                                       \
        if (!(expr)) {                                                         \
            fprintf(stderr, "proto_life_test: %s failed at %s:%d\n",           \
                    #expr, __FILE__, __LINE__);                                \
            abort();                                                           \
        }                                                                      \
    } while (0)

typedef struct off_wait {
    atomic_int          done;
    duct_proto_t       *last_proto;
} off_wait_t;

typedef struct life_ctx {
    char                    tag;
    duct_session_t         *last_session;
    _Atomic duct_handle_t   last_tok;
    atomic_int       opens;
    atomic_int       joins;
    atomic_int       closes;
    atomic_int       shutdowns;
    atomic_int       stream_closes;
    atomic_int       steps;
    atomic_int       timers;
    atomic_int       errors;
    atomic_int       join_open_once;
} life_ctx_t;

static void on_off_done(duct_proto_t *proto, void *ctx)
{
    auto w = (off_wait_t *)ctx;
    w->last_proto = proto;
    atomic_fetch_add_explicit(&w->done, 1, memory_order_release);
    duct_futex_wake(&w->done, duct_futex_wake_all);
}

static bool wait_off(off_wait_t *w, unsigned timeout_ms)
{
    for (unsigned elapsed = 0u; elapsed < timeout_ms; elapsed += 10u) {
        if (atomic_load_explicit(&w->done, memory_order_acquire) > 0)
            return true;
        th_sleep_ms(10u);
    }
    return atomic_load_explicit(&w->done, memory_order_acquire) > 0;
}

static duct_result_t
life_create_state([[maybe_unused]] duct_session_t *s, void *ctx, void **out)
{
    *out = ctx;
    return rc_ok;
}

static duct_result_t
life_on_open(duct_session_t *s, duct_handle_t tok, [[maybe_unused]] void *user_ctx,
             [[maybe_unused]] duct_response_t *out, void *proto_state)
{
    auto ctx = (life_ctx_t *)proto_state;
    ctx->last_session = s;
    atomic_store_explicit(&ctx->last_tok, tok, memory_order_release);
    atomic_fetch_add_explicit(&ctx->opens, 1, memory_order_release);
    return rc_ok;
}

static void
life_on_close([[maybe_unused]] duct_session_t *s,
              [[maybe_unused]] duct_close_reason_t reason, void *proto_state)
{
    auto ctx = (life_ctx_t *)proto_state;
    atomic_fetch_add_explicit(&ctx->closes, 1, memory_order_release);
}

static duct_result_t
life_on_join([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_conn_id_t conn_id,
             [[maybe_unused]] const duct_peer_t *peer, [[maybe_unused]] duct_response_t *out,
             void *proto_state)
{
    auto ctx = (life_ctx_t *)proto_state;
    atomic_fetch_add_explicit(&ctx->joins, 1, memory_order_release);
    return rc_ok;
}

static duct_result_t
life_on_frame([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_conn_id_t conn_id,
              const duct_frame_t *frame, duct_response_t *out, void *proto_state)
{
    auto ctx = (life_ctx_t *)proto_state;
    if (frame->payload.size < 120u) {
        static thread_local uint8_t buf[128];
        buf[0] = (uint8_t)ctx->tag;
        if (frame->payload.size > 0u)
            memcpy(buf + 1u, frame->payload.data, frame->payload.size);
        duct_response_same(out, (duct_view_u8){ .data = buf, .size = frame->payload.size + 1u },
                           fl_send_copy, 0u);
    } else {
        duct_response_echo(out, frame);
    }
    return rc_ok;
}

static void
life_on_shutdown([[maybe_unused]] duct_session_t *s, duct_response_t *out, void *proto_state)
{
    auto ctx = (life_ctx_t *)proto_state;
    atomic_fetch_add_explicit(&ctx->shutdowns, 1, memory_order_release);
    static uint8_t bye[] = "bye";
    duct_response_same(out, (duct_view_u8){ .data = bye, .size = sizeof bye - 1u },
                       fl_send_static, 0u);
}

static duct_result_t
life_on_timer([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_response_t *out,
              void *proto_state, [[maybe_unused]] uintptr_t arg)
{
    if (proto_state) {
        auto ctx = (life_ctx_t *)proto_state;
        atomic_fetch_add_explicit(&ctx->timers, 1, memory_order_release);
    }
    return rc_ok;
}

static duct_result_t
life_on_error([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_result_t err,
              [[maybe_unused]] duct_response_t *out, [[maybe_unused]] void *proto_state)
{
    if (proto_state) {
        auto ctx = (life_ctx_t *)proto_state;
        atomic_fetch_add_explicit(&ctx->errors, 1, memory_order_release);
    }
    return rc_ok;
}

static duct_preparse_answer_t
prefix_or_join_preparse(void *ctx, [[maybe_unused]] const duct_peer_t *peer, duct_view_u8 peek)
{
    auto lc = (life_ctx_t *)ctx;
    if (peek.size == 0u)
        return (duct_preparse_answer_t){ .disp = resolve_not_me };
    auto tok = atomic_load_explicit(&lc->last_tok, memory_order_acquire);
    if (peek.data[0] == (uint8_t)'J' && tok != 0u)
        return (duct_preparse_answer_t){
            .disp    = resolve_join,
            .lead    = 1u,
            .tok     = tok,
            .conn_id = 1u,
        };
    if (peek.data[0] == (uint8_t)lc->tag || peek.data[0] == (uint8_t)'A')
        return (duct_preparse_answer_t){ .disp = resolve_new, .lead = 1u };
    return (duct_preparse_answer_t){ .disp = resolve_not_me };
}

static duct_preparse_answer_t
tag_only_preparse(void *ctx, [[maybe_unused]] const duct_peer_t *peer, duct_view_u8 peek)
{
    auto tag = *(const char *)ctx;
    if (peek.size == 0u || peek.data[0] != (uint8_t)tag)
        return (duct_preparse_answer_t){ .disp = resolve_not_me };
    return (duct_preparse_answer_t){ .disp = resolve_new, .lead = 1u };
}

static void
mux_on_stream_close([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_stream_id_t id,
                    [[maybe_unused]] duct_close_reason_t reason, void *stream_state)
{
    auto ctx = (life_ctx_t *)stream_state;
    if (ctx)
        atomic_fetch_add_explicit(&ctx->stream_closes, 1, memory_order_release);
}

static duct_result_t
mux_create_stream_state(duct_session_t *s, [[maybe_unused]] duct_stream_id_t id,
                        void *ctx, void **out)
{
    duct_discard s;
    *out = ctx;
    return rc_ok;
}

static duct_async_rc_t mux_async_handler(void *state)
{
    auto ctx = (duct_stream_ctx_t *)state;
    auto lc = (life_ctx_t *)duct_stream_ctx_state(ctx);
    auto sid = duct_stream_id(ctx);
    if (sid == 3u)
        return async_wait;

    int step = atomic_fetch_add_explicit(&lc->steps, 1, memory_order_acq_rel);
    if (step == 0) {
        static uint8_t s1[] = "s1";
        duct_response_t resp = {};
        duct_response_same(&resp, (duct_view_u8){ .data = s1, .size = sizeof s1 - 1u },
                           fl_send_static, 0u);
        duct_stream_emit_response(ctx, &resp);
        return async_yield;
    }
    return async_done;
}

static int th_send_mux(duct_sock_t fd, uint32_t stream_id, uint8_t flags,
                       const void *data, size_t len)
{
    uint32_t w0 = ((uint32_t)flags << 24u) | ((uint32_t)len & 0x00ffffffu);
    uint8_t hdr[8] = {
        (uint8_t)(w0 >> 24u), (uint8_t)(w0 >> 16u), (uint8_t)(w0 >> 8u), (uint8_t)w0,
        (uint8_t)(stream_id >> 24u), (uint8_t)(stream_id >> 16u),
        (uint8_t)(stream_id >> 8u), (uint8_t)stream_id,
    };
    if (send(fd, (const char *)hdr, (int)sizeof hdr, 0) != (int)sizeof hdr)
        return -1;
    if (len == 0u)
        return 0;
    return send(fd, (const char *)data, (int)len, 0) == (int)len ? 0 : -1;
}

static int64_t th_recv_mux(duct_sock_t fd, uint32_t *out_stream, char *buf, size_t cap)
{
    uint8_t hdr[8] = {};
    if (th_read_exact(fd, hdr, sizeof hdr) != 0)
        return -1;
    uint32_t w0 = ((uint32_t)hdr[0] << 24u) | ((uint32_t)hdr[1] << 16u)
                | ((uint32_t)hdr[2] << 8u) | (uint32_t)hdr[3];
    uint32_t sid = ((uint32_t)hdr[4] << 24u) | ((uint32_t)hdr[5] << 16u)
                 | ((uint32_t)hdr[6] << 8u) | (uint32_t)hdr[7];
    uint32_t plen = w0 & 0x00ffffffu;
    if (plen > cap || th_read_exact(fd, buf, plen) != 0)
        return -1;
    if (out_stream)
        *out_stream = sid;
    return (int64_t)plen;
}

static void sc_validation_and_empty_off(void)
{
    life_ctx_t ctx = { .tag = 'V' };
    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    CHECK(io != nullptr);
    auto lp = duct_wire_create_length_prefix(0u);
    CHECK(lp != nullptr);

    auto p = duct_proto_create(&(duct_proto_cfg_t){
        .name = "val-p", .wire = lp, .on_frame = life_on_frame,
        .create_state_ctx = &ctx, .create_state = life_create_state,
    });
    CHECK(p != nullptr);

    off_wait_t w = {};
    CHECK(duct_proto_drain(nullptr, p, on_off_done, &w) == rc_invalid_arg);
    CHECK(duct_proto_drain(io, nullptr, on_off_done, &w) == rc_invalid_arg);
    CHECK(duct_proto_disable(nullptr, p, close_normal, on_off_done, &w) == rc_invalid_arg);
    CHECK(duct_proto_disable(io, nullptr, close_normal, on_off_done, &w) == rc_invalid_arg);
    CHECK(duct_proto_enable(nullptr, p, nullptr) == rc_invalid_arg);
    CHECK(duct_proto_enable(io, nullptr, nullptr) == rc_invalid_arg);
    CHECK(duct_proto_enable(io, p, nullptr) == rc_invalid_order);

    duct_proto_cfg_t bad_cfg = { .name = "bad" };
    CHECK(duct_proto_enable(io, p, &bad_cfg) == rc_invalid_arg);

    /* Draining an unused protocol moves directly to proto_off and notifies done. */
    CHECK(duct_proto_drain(io, p, on_off_done, &w) == rc_ok);
    CHECK(wait_off(&w, 1000u) && w.last_proto == p);

    /* Calling drain again once already proto_off answers rc_ok and notifies done. */
    off_wait_t w2 = {};
    CHECK(duct_proto_drain(io, p, on_off_done, &w2) == rc_ok);
    CHECK(wait_off(&w2, 1000u));

    /* Enable back to proto_on with fresh config, then disable on empty. */
    CHECK(duct_proto_enable(io, p, &(duct_proto_cfg_t){
        .name = "val-p-2", .wire = lp, .on_frame = life_on_frame,
        .create_state_ctx = &ctx, .create_state = life_create_state,
    }) == rc_ok);
    off_wait_t w3 = {};
    CHECK(duct_proto_disable(io, p, close_normal, on_off_done, &w3) == rc_ok);
    CHECK(wait_off(&w3, 1000u));

    duct_engine_destroy(io);
    duct_proto_destroy(p);
    duct_wire_destroy(lp);
}

static void sc_drain_under_traffic(void)
{
    life_ctx_t ctx = { .tag = 'A' };
    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    CHECK(io != nullptr);
    auto lp = duct_wire_create_length_prefix(0u);
    CHECK(lp != nullptr);

    auto p = duct_proto_create(&(duct_proto_cfg_t){
        .name = "drain-p", .wire = lp,
        .create_state_ctx = &ctx, .create_state = life_create_state,
        .preparse_mode = resolve_sync, .preparse_ctx = &ctx,
        .preparse = prefix_or_join_preparse,
        .on_session_open = life_on_open,
        .on_conn_join = life_on_join,
        .on_frame = life_on_frame,
        .on_session_close = life_on_close,
    });
    CHECK(p != nullptr);

    const duct_proto_t *list[] = { p };
    uint16_t port = 0u;
    unsigned n_fds = 0u;
    CHECK(duct_listener_bind(io, &(duct_listener_cfg_t){
        .kind = listener_stream, .addr = "127.0.0.1",
        .protos = list, .n_protos = 1u, .probe_wait_ms = 500u, .peek_min = 1u,
    }, &port, nullptr, 0u, &n_fds) == rc_ok);

    pthread_t th;
    CHECK(pthread_create(&th, nullptr, th_run, io) == 0);

    duct_sock_t c1 = th_connect(port);
    CHECK(c1 != duct_sock_bad);
    CHECK(send(c1, "A", 1, 0) == 1);
    CHECK(th_send(c1, "one", 3u) == 0);
    CHECK(th_recv_eq(c1, "Aone", 4u) == 0);
    CHECK(atomic_load_explicit(&ctx.opens, memory_order_acquire) == 1);

    off_wait_t off_w = {};
    CHECK(duct_proto_drain(io, p, on_off_done, &off_w) == rc_ok);
    /* Second drain while draining is invalid_order. */
    CHECK(duct_proto_drain(io, p, nullptr, nullptr) == rc_invalid_order);
    /* Enable while draining is invalid_order. */
    CHECK(duct_proto_enable(io, p, nullptr) == rc_invalid_order);
    CHECK(atomic_load_explicit(&off_w.done, memory_order_acquire) == 0);

    /* New session attempt is rejected while draining. */
    duct_sock_t c_rej = th_connect(port);
    CHECK(c_rej != duct_sock_bad);
    CHECK(send(c_rej, "A", 1, 0) == 1);
    CHECK(th_peer_closed(c_rej, 1500));
    duct_sock_close(c_rej);

    /* Existing session leg still echoes and accepts resolve_join while draining. */
    CHECK(th_send(c1, "two", 3u) == 0);
    CHECK(th_recv_eq(c1, "Atwo", 4u) == 0);

    duct_sock_t c_join = th_connect(port);
    CHECK(c_join != duct_sock_bad);
    CHECK(send(c_join, "J", 1, 0) == 1);
    CHECK(th_send(c_join, "leg", 3u) == 0);
    CHECK(th_recv_eq(c_join, "Aleg", 4u) == 0);
    CHECK(atomic_load_explicit(&ctx.joins, memory_order_acquire) == 1);
    CHECK(atomic_load_explicit(&off_w.done, memory_order_acquire) == 0);

    /* Closing both legs moves p to proto_off and notifies done. */
    duct_sock_close(c1);
    duct_sock_close(c_join);
    CHECK(wait_off(&off_w, 3000u));
    CHECK(atomic_load_explicit(&ctx.closes, memory_order_acquire) == 1);

    /* Re-enable and verify new client is served again. */
    CHECK(duct_proto_enable(io, p, nullptr) == rc_ok);
    duct_sock_t c3 = th_connect(port);
    CHECK(c3 != duct_sock_bad);
    CHECK(send(c3, "A", 1, 0) == 1);
    CHECK(th_send(c3, "three", 5u) == 0);
    CHECK(th_recv_eq(c3, "Athree", 6u) == 0);
    duct_sock_close(c3);

    duct_engine_stop(io);
    pthread_join(th, nullptr);
    duct_engine_destroy(io);
    duct_proto_destroy(p);
    duct_wire_destroy(lp);
}

static void sc_disable_mux_and_shutdown(void)
{
    life_ctx_t ctx = { .tag = 'M' };
    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    CHECK(io != nullptr);
    auto mux = duct_wire_create_mux(0u);
    CHECK(mux != nullptr);

    auto p = duct_proto_create(&(duct_proto_cfg_t){
        .name = "mux-dis", .wire = mux, .flags = fl_proto_multiplexed,
        .create_state_ctx = &ctx, .create_state = life_create_state,
        .create_stream_state = mux_create_stream_state,
        .on_stream_close = mux_on_stream_close,
        .handler_kind = handler_async, .handler_async = mux_async_handler,
        .on_session_open = life_on_open,
        .on_frame = life_on_frame,
        .on_shutdown = life_on_shutdown,
        .on_session_close = life_on_close,
    });
    CHECK(p != nullptr);

    const duct_proto_t *list[] = { p };
    uint16_t port = 0u;
    unsigned n_fds = 0u;
    CHECK(duct_listener_bind(io, &(duct_listener_cfg_t){
        .kind = listener_stream, .addr = "127.0.0.1",
        .protos = list, .n_protos = 1u,
    }, &port, nullptr, 0u, &n_fds) == rc_ok);

    pthread_t th;
    CHECK(pthread_create(&th, nullptr, th_run, io) == 0);

    duct_sock_t c = th_connect(port);
    CHECK(c != duct_sock_bad);

    /* Open stream 3 (parks in async_wait) and stream 1 (yields then completes). */
    CHECK(th_send_mux(c, 3u, 0u, "park", 4u) == 0);
    CHECK(th_send_mux(c, 1u, 0u, "run", 3u) == 0);
    for (unsigned i = 0u; i < 100u; ++i) {
        if (atomic_load_explicit(&ctx.steps, memory_order_acquire) >= 2)
            break;
        th_sleep_ms(10u);
    }
    CHECK(atomic_load_explicit(&ctx.steps, memory_order_acquire) >= 2);

    /* Disable with close_normal: invokes on_shutdown, cancels parked stream 3, finishes off. */
    off_wait_t off_w = {};
    CHECK(duct_proto_disable(io, p, close_normal, on_off_done, &off_w) == rc_ok);
    CHECK(wait_off(&off_w, 3000u));
    CHECK(atomic_load_explicit(&ctx.shutdowns, memory_order_acquire) == 1);
    CHECK(atomic_load_explicit(&ctx.closes, memory_order_acquire) == 1);

    bool saw_bye = false;
    for (unsigned i = 0u; i < 4u; ++i) {
        char buf[64] = {};
        uint32_t sid = 0u;
        int64_t n = th_recv_mux(c, &sid, buf, sizeof buf);
        if (n < 0)
            break;
        if (sid == 0u && n == 3 && memcmp(buf, "bye", 3u) == 0)
            saw_bye = true;
    }
    CHECK(saw_bye);
    duct_sock_close(c);

    duct_engine_stop(io);
    pthread_join(th, nullptr);
    duct_engine_destroy(io);
    duct_proto_destroy(p);
    duct_wire_destroy(mux);
}

static void sc_disable_escalation_and_isolation(void)
{
    life_ctx_t ctx_a = { .tag = 'A' };
    life_ctx_t ctx_b = { .tag = 'B' };
    char route_a_tag = 'A';
    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    CHECK(io != nullptr);
    auto lp = duct_wire_create_length_prefix(0u);
    CHECK(lp != nullptr);

    auto p_a = duct_proto_create(&(duct_proto_cfg_t){
        .name = "iso-a", .wire = lp,
        .create_state_ctx = &ctx_a, .create_state = life_create_state,
        .preparse_mode = resolve_sync, .preparse_ctx = &route_a_tag,
        .preparse = tag_only_preparse,
        .on_frame = life_on_frame,
        .on_session_close = life_on_close,
    });
    auto p_b = duct_proto_create(&(duct_proto_cfg_t){
        .name = "iso-b", .wire = lp,
        .create_state_ctx = &ctx_b, .create_state = life_create_state,
        .preparse_mode = resolve_sync, .preparse_ctx = &ctx_b.tag,
        .preparse = tag_only_preparse,
        .on_frame = life_on_frame,
        .on_session_close = life_on_close,
    });
    CHECK(p_a && p_b);

    const duct_proto_t *list[] = { p_a, p_b };
    uint16_t port = 0u;
    unsigned n_fds = 0u;
    CHECK(duct_listener_bind(io, &(duct_listener_cfg_t){
        .kind = listener_stream, .addr = "127.0.0.1",
        .protos = list, .n_protos = 2u, .probe_wait_ms = 500u, .peek_min = 1u,
    }, &port, nullptr, 0u, &n_fds) == rc_ok);

    pthread_t th;
    CHECK(pthread_create(&th, nullptr, th_run, io) == 0);

    duct_sock_t ca = th_connect(port);
    duct_sock_t cb = th_connect(port);
    CHECK(ca != duct_sock_bad && cb != duct_sock_bad);
    CHECK(send(ca, "A", 1, 0) == 1);
    CHECK(send(cb, "B", 1, 0) == 1);
    CHECK(th_send(ca, "alpha", 5u) == 0 && th_recv_eq(ca, "Aalpha", 6u) == 0);
    CHECK(th_send(cb, "beta", 4u) == 0 && th_recv_eq(cb, "Bbeta", 5u) == 0);

    /* Disable p_a with normal then escalate immediately to close_timeout: both waiters fire. */
    off_wait_t w1 = {}, w2 = {};
    CHECK(duct_proto_disable(io, p_a, close_normal, on_off_done, &w1) == rc_ok);
    CHECK(duct_proto_disable(io, p_a, close_timeout, on_off_done, &w2) == rc_ok);
    CHECK(wait_off(&w1, 3000u) && wait_off(&w2, 3000u));
    CHECK(atomic_load_explicit(&ctx_a.closes, memory_order_acquire) == 1);

    /* p_b on the same listener keeps working cleanly. */
    CHECK(th_send(cb, "still", 5u) == 0 && th_recv_eq(cb, "Bstill", 6u) == 0);

    /* Enable p_a with updated config ('C' response tag) and verify new traffic sees 'C'. */
    life_ctx_t ctx_c = { .tag = 'C' };
    CHECK(duct_proto_enable(io, p_a, &(duct_proto_cfg_t){
        .name = "iso-a-re", .wire = lp,
        .create_state_ctx = &ctx_c, .create_state = life_create_state,
        .preparse_mode = resolve_sync, .preparse_ctx = &route_a_tag,
        .preparse = tag_only_preparse,
        .on_frame = life_on_frame,
        .on_session_close = life_on_close,
    }) == rc_ok);

    duct_sock_t cc = th_connect(port);
    CHECK(cc != duct_sock_bad);
    CHECK(send(cc, "A", 1, 0) == 1);
    CHECK(th_send(cc, "next", 4u) == 0 && th_recv_eq(cc, "Cnext", 5u) == 0);

    duct_sock_close(ca);
    duct_sock_close(cb);
    duct_sock_close(cc);
    duct_engine_stop(io);
    pthread_join(th, nullptr);
    duct_engine_destroy(io);
    duct_proto_destroy(p_a);
    duct_proto_destroy(p_b);
    duct_wire_destroy(lp);
}

static void sc_free_timer_and_dial_holds(void)
{
    life_ctx_t ctx = { .tag = 'T' };
    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    CHECK(io != nullptr);
    auto lp = duct_wire_create_length_prefix(0u);
    CHECK(lp != nullptr);

    auto p = duct_proto_create(&(duct_proto_cfg_t){
        .name = "timer-p", .wire = lp,
        .on_frame = life_on_frame,
        .on_timer = life_on_timer,
        .on_error = life_on_error,
    });
    CHECK(p != nullptr);

    pthread_t th;
    CHECK(pthread_create(&th, nullptr, th_run, io) == 0);

    /* Start a long free timer (5s) and immediately disable -> cancelled before firing. */
    CHECK(duct_timer_start(io, p, &ctx, 5000u, 77u) == rc_ok);
    off_wait_t off_w = {};
    CHECK(duct_proto_disable(io, p, close_normal, on_off_done, &off_w) == rc_ok);
    CHECK(wait_off(&off_w, 1500u));
    CHECK(atomic_load_explicit(&ctx.timers, memory_order_acquire) == 0);

    /* Re-enable, start a dial while disabling to verify dial holds never leak on disable. */
    CHECK(duct_proto_enable(io, p, nullptr) == rc_ok);
    CHECK(duct_io_connect(io, "127.0.0.1:1", p, &ctx, x_tcp) == rc_ok);
    off_wait_t off_w2 = {};
    CHECK(duct_proto_disable(io, p, close_normal, on_off_done, &off_w2) == rc_ok);
    CHECK(wait_off(&off_w2, 3000u));

    duct_engine_stop(io);
    pthread_join(th, nullptr);
    duct_engine_destroy(io);
    duct_proto_destroy(p);
    duct_wire_destroy(lp);
}

int main(void)
{
    sc_validation_and_empty_off();
    sc_drain_under_traffic();
    sc_disable_mux_and_shutdown();
    sc_disable_escalation_and_isolation();
    sc_free_timer_and_dial_holds();
    printf("proto_life_test: PASS\n");
    return 0;
}
