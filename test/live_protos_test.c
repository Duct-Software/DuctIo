/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#define _POSIX_C_SOURCE 200809L
#include "duct.h"
#include "duct_protocol.h"
#include "test_helpers.h"
#include "dgram_test_helpers.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr)                                                            \
    do {                                                                       \
        if (!(expr)) {                                                         \
            fprintf(stderr, "live_protos_test: %s failed at %s:%d\n",          \
                    #expr, __FILE__, __LINE__);                                \
            abort();                                                           \
        }                                                                      \
    } while (0)

typedef struct tag_ctx {
    char       tag;
    atomic_int opens;
    atomic_int hits;
} tag_ctx_t;

typedef struct router_ctx {
    uint64_t   key_a;
    uint64_t   key_b;
    atomic_int hold;
} router_ctx_t;

static duct_result_t
tag_create_state([[maybe_unused]] duct_session_t *s, void *ctx, void **out)
{
    *out = ctx;
    return rc_ok;
}

static duct_result_t
tag_on_open([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_handle_t tok,
            [[maybe_unused]] void *user_ctx, [[maybe_unused]] duct_response_t *out,
            void *proto_state)
{
    auto ctx = (tag_ctx_t *)proto_state;
    atomic_fetch_add_explicit(&ctx->opens, 1, memory_order_relaxed);
    return rc_ok;
}

static duct_result_t
tag_on_frame([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_conn_id_t conn_id,
             const duct_frame_t *frame, duct_response_t *out, void *proto_state)
{
    auto ctx = (tag_ctx_t *)proto_state;
    atomic_fetch_add_explicit(&ctx->hits, 1, memory_order_relaxed);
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

static duct_preparse_answer_t
prefix_preparse(void *ctx, [[maybe_unused]] const duct_peer_t *peer, duct_view_u8 peek)
{
    auto tag = *(const char *)ctx;
    if (peek.size == 0u || peek.data[0] != (uint8_t)tag)
        return (duct_preparse_answer_t){ .disp = resolve_not_me };
    return (duct_preparse_answer_t){ .disp = resolve_new, .lead = 1u };
}

static duct_preparse_answer_t
dgram_prefix_preparse(void *ctx, [[maybe_unused]] const duct_peer_t *peer, duct_view_u8 peek)
{
    auto tag = *(const char *)ctx;
    if (peek.size == 0u || peek.data[0] != (uint8_t)tag)
        return (duct_preparse_answer_t){ .disp = resolve_not_me };
    return (duct_preparse_answer_t){ .disp = resolve_new };
}

static duct_preparse_answer_t
router_preparse(void *ctx, [[maybe_unused]] const duct_peer_t *peer, duct_view_u8 peek)
{
    auto r = (router_ctx_t *)ctx;
    if (peek.size == 0u)
        return (duct_preparse_answer_t){ .disp = resolve_not_me };
    if (r && atomic_load_explicit(&r->hold, memory_order_acquire) == th_hold_off)
        th_hold_park(&r->hold, 2000u);
    if (peek.data[0] == 'R')
        return (duct_preparse_answer_t){
            .disp      = resolve_new,
            .lead      = 1u,
            .route_key = r->key_a,
        };
    if (peek.data[0] == 'S')
        return (duct_preparse_answer_t){
            .disp      = resolve_new,
            .lead      = 1u,
            .route_key = r->key_b,
        };
    if (peek.data[0] == 'U')
        return (duct_preparse_answer_t){
            .disp      = resolve_new,
            .lead      = 1u,
            .route_key = UINT64_C(0xdeadbeef),
        };
    return (duct_preparse_answer_t){ .disp = resolve_not_me };
}

static void sc_stream_swap_and_route(void)
{
    tag_ctx_t ctx_a = { .tag = 'A' };
    tag_ctx_t ctx_b = { .tag = 'B' };
    tag_ctx_t ctx_u = { .tag = 'U' };
    router_ctx_t rctx = { .key_a = 101u, .key_b = 202u };
    atomic_init(&rctx.hold, th_hold_released);

    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    CHECK(io != nullptr);
    auto lp = duct_wire_create_length_prefix(0u);
    CHECK(lp != nullptr);

    auto p_a = duct_proto_create(&(duct_proto_cfg_t){
        .name = "live-a", .wire = lp, .route_key = 101u,
        .create_state_ctx = &ctx_a, .create_state = tag_create_state,
        .preparse_mode = resolve_sync,
        .preparse_ctx = &ctx_a.tag, .preparse = prefix_preparse,
        .on_session_open = tag_on_open, .on_frame = tag_on_frame,
    });
    auto p_b = duct_proto_create(&(duct_proto_cfg_t){
        .name = "live-b", .wire = lp, .route_key = 202u,
        .create_state_ctx = &ctx_b, .create_state = tag_create_state,
        .preparse_mode = resolve_sync,
        .preparse_ctx = &ctx_b.tag, .preparse = prefix_preparse,
        .on_session_open = tag_on_open, .on_frame = tag_on_frame,
    });
    auto p_router = duct_proto_create(&(duct_proto_cfg_t){
        .name = "live-router", .wire = lp,
        .create_state_ctx = &ctx_u, .create_state = tag_create_state,
        .preparse_mode = resolve_sync,
        .preparse_ctx = &rctx, .preparse = router_preparse,
        .on_session_open = tag_on_open, .on_frame = tag_on_frame,
    });
    auto p_shared = duct_proto_create(&(duct_proto_cfg_t){
        .name = "live-shared-dgram", .flags = fl_proto_dgram_shared,
        .max_response = 1024u,
        .create_state_ctx = &ctx_a, .create_state = tag_create_state,
        .on_frame = tag_on_frame,
    });
    CHECK(p_a && p_b && p_router && p_shared);

    const duct_proto_t *init_list[] = { p_a };
    uint16_t port = 0u;
    duct_sock_t lfd = duct_sock_bad;
    unsigned n_fds = 0u;
    CHECK(duct_listener_bind(io, &(duct_listener_cfg_t){
        .kind = listener_stream, .addr = "127.0.0.1",
        .protos = init_list, .n_protos = 1u, .probe_wait_ms = 500u, .peek_min = 1u,
    }, &port, &lfd, 1u, &n_fds) == rc_ok && n_fds == 1u);

    /* Validation failures against invalid args / incompatible dgram-shared proto. */
    CHECK(duct_listener_protos_set(io, lfd, nullptr, 1u) == rc_invalid_arg);
    CHECK(duct_listener_protos_set(io, lfd, init_list, 0u) == rc_invalid_arg);
    CHECK(duct_listener_protos_set(io, duct_sock_bad, init_list, 1u) == rc_invalid_arg);
    const duct_proto_t *bad_xport[] = { p_shared };
    CHECK(duct_listener_protos_set(io, lfd, bad_xport, 1u) == rc_invalid_arg);

    pthread_t th;
    CHECK(pthread_create(&th, nullptr, th_run, io) == 0);

    /* Client 1 enters on p_a. */
    duct_sock_t c1 = th_connect(port);
    CHECK(c1 != duct_sock_bad);
    CHECK(send(c1, "A", 1, 0) == 1);
    CHECK(th_send(c1, "hi", 2u) == 0);
    CHECK(th_recv_eq(c1, "Ahi", 3u) == 0);

    /* Wrong prefix for [p_a] gets rejected. */
    duct_sock_t bad_c = th_connect(port);
    CHECK(bad_c != duct_sock_bad);
    CHECK(send(bad_c, "B", 1, 0) == 1);
    CHECK(th_peer_closed(bad_c, 1500) == true);
    duct_sock_close(bad_c);

    /* Live swap to [p_b, p_router]: c1 stays open on p_a, c2 reaches p_b. */
    const duct_proto_t *swap1[] = { p_b, p_router };
    CHECK(duct_listener_protos_set(io, lfd, swap1, 2u) == rc_ok);

    duct_sock_t c2 = duct_sock_bad;
    for (unsigned i = 0u; i < 40u; ++i) {
        c2 = th_connect(port);
        CHECK(c2 != duct_sock_bad);
        CHECK(send(c2, "B", 1, 0) == 1);
        if (th_send(c2, "ok", 2u) == 0 && th_recv_eq(c2, "Bok", 3u) == 0)
            break;
        duct_sock_close(c2);
        c2 = duct_sock_bad;
        th_sleep_ms(10u);
    }
    CHECK(c2 != duct_sock_bad);

    /* Existing c1 keeps serving on p_a after p_a left the listener box. */
    CHECK(th_send(c1, "still", 5u) == 0);
    CHECK(th_recv_eq(c1, "Astill", 6u) == 0);

    /* Live swap to [p_a, p_b, p_router]: verify route_key forwarding & unknown drop. */
    const duct_proto_t *swap2[] = { p_a, p_b, p_router };
    CHECK(duct_listener_protos_set(io, lfd, swap2, 3u) == rc_ok);

    duct_sock_t cr = duct_sock_bad;
    for (unsigned i = 0u; i < 40u; ++i) {
        cr = th_connect(port);
        CHECK(cr != duct_sock_bad);
        CHECK(send(cr, "R", 1, 0) == 1);
        if (th_send(cr, "rk", 2u) == 0 && th_recv_eq(cr, "Ark", 3u) == 0)
            break;
        duct_sock_close(cr);
        cr = duct_sock_bad;
        th_sleep_ms(10u);
    }
    CHECK(cr != duct_sock_bad);

    duct_sock_t cu = th_connect(port);
    CHECK(cu != duct_sock_bad);
    CHECK(send(cu, "U", 1, 0) == 1);
    CHECK(th_peer_closed(cu, 1500) == true);
    duct_sock_close(cu);

    duct_sock_close(c1);
    duct_sock_close(c2);
    duct_sock_close(cr);
    duct_listener_close(io, lfd);
    duct_engine_stop(io);
    pthread_join(th, nullptr);
    duct_engine_destroy(io);
    duct_proto_destroy(p_a);
    duct_proto_destroy(p_b);
    duct_proto_destroy(p_router);
    duct_proto_destroy(p_shared);
    duct_wire_destroy(lp);
}

static void sc_async_preparse_inflight_swap(void)
{
    tag_ctx_t ctx_a = { .tag = 'A' };
    tag_ctx_t ctx_b = { .tag = 'B' };
    router_ctx_t rctx = { .key_a = 101u, .key_b = 202u };
    atomic_init(&rctx.hold, th_hold_off);

    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    CHECK(io != nullptr);
    auto lp = duct_wire_create_length_prefix(0u);
    CHECK(lp != nullptr);

    auto p_a = duct_proto_create(&(duct_proto_cfg_t){
        .name = "async-a", .wire = lp, .route_key = 101u,
        .create_state_ctx = &ctx_a, .create_state = tag_create_state,
        .preparse_mode = resolve_sync,
        .preparse_ctx = &ctx_a.tag, .preparse = prefix_preparse,
        .on_session_open = tag_on_open, .on_frame = tag_on_frame,
    });
    auto p_b = duct_proto_create(&(duct_proto_cfg_t){
        .name = "async-b", .wire = lp, .route_key = 202u,
        .create_state_ctx = &ctx_b, .create_state = tag_create_state,
        .preparse_mode = resolve_sync,
        .preparse_ctx = &ctx_b.tag, .preparse = prefix_preparse,
        .on_session_open = tag_on_open, .on_frame = tag_on_frame,
    });
    auto p_router = duct_proto_create(&(duct_proto_cfg_t){
        .name = "async-router", .wire = lp,
        .create_state_ctx = &ctx_a, .create_state = tag_create_state,
        .preparse_mode = resolve_async,
        .preparse_ctx = &rctx, .preparse = router_preparse,
        .on_session_open = tag_on_open, .on_frame = tag_on_frame,
    });
    CHECK(p_a && p_b && p_router);

    const duct_proto_t *init_list[] = { p_router, p_a };
    uint16_t port = 0u;
    duct_sock_t lfd = duct_sock_bad;
    unsigned n_fds = 0u;
    CHECK(duct_listener_bind(io, &(duct_listener_cfg_t){
        .kind = listener_stream, .addr = "127.0.0.1",
        .protos = init_list, .n_protos = 2u, .probe_wait_ms = 500u, .peek_min = 1u,
    }, &port, &lfd, 1u, &n_fds) == rc_ok && n_fds == 1u);

    pthread_t th;
    CHECK(pthread_create(&th, nullptr, th_run, io) == 0);

    duct_sock_t c_parked = th_connect(port);
    CHECK(c_parked != duct_sock_bad);
    CHECK(send(c_parked, "R", 1, 0) == 1);
    CHECK(th_wait_int(&rctx.hold, th_hold_parked, 2000u));

    /* Swap p_a out while async preparse is still parked in flight with key_a. */
    const duct_proto_t *only_b[] = { p_b };
    CHECK(duct_listener_protos_set(io, lfd, only_b, 1u) == rc_ok);
    th_sleep_ms(30u);

    atomic_store_explicit(&rctx.hold, th_hold_released, memory_order_release);
    CHECK(th_peer_closed(c_parked, 2000) == true);
    duct_sock_close(c_parked);

    /* Replacement listener p_b works right after swap + retire drain. */
    duct_sock_t c_new = th_connect(port);
    CHECK(c_new != duct_sock_bad);
    CHECK(send(c_new, "B", 1, 0) == 1);
    CHECK(th_send(c_new, "up", 2u) == 0);
    CHECK(th_recv_eq(c_new, "Bup", 3u) == 0);
    duct_sock_close(c_new);

    duct_listener_close(io, lfd);
    duct_engine_stop(io);
    pthread_join(th, nullptr);
    duct_engine_destroy(io);
    duct_proto_destroy(p_a);
    duct_proto_destroy(p_b);
    duct_proto_destroy(p_router);
    duct_wire_destroy(lp);
}

static void sc_dgram_shared_swap(void)
{
    tag_ctx_t ctx_a = { .tag = 'A' };
    tag_ctx_t ctx_b = { .tag = 'B' };

    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    CHECK(io != nullptr);
    auto dg = duct_wire_create_dgram_batch(0u, false);
    CHECK(dg != nullptr);

    auto p_a = duct_proto_create(&(duct_proto_cfg_t){
        .name = "dgram-a", .wire = dg, .flags = fl_proto_dgram_shared,
        .max_response = 1024u,
        .create_state_ctx = &ctx_a, .create_state = tag_create_state,
        .preparse_mode = resolve_sync,
        .preparse_ctx = &ctx_a.tag, .preparse = dgram_prefix_preparse,
        .on_session_open = tag_on_open, .on_frame = tag_on_frame,
    });
    auto p_b = duct_proto_create(&(duct_proto_cfg_t){
        .name = "dgram-b", .wire = dg, .flags = fl_proto_dgram_shared,
        .max_response = 1024u,
        .create_state_ctx = &ctx_b, .create_state = tag_create_state,
        .preparse_mode = resolve_sync,
        .preparse_ctx = &ctx_b.tag, .preparse = dgram_prefix_preparse,
        .on_session_open = tag_on_open, .on_frame = tag_on_frame,
    });
    CHECK(p_a && p_b);

    const duct_proto_t *init_list[] = { p_a };
    uint16_t port = 0u;
    duct_sock_t lfd = duct_sock_bad;
    unsigned n_fds = 0u;
    CHECK(duct_listener_bind(io, &(duct_listener_cfg_t){
        .kind = listener_dgram, .addr = "127.0.0.1",
        .protos = init_list, .n_protos = 1u,
    }, &port, &lfd, 1u, &n_fds) == rc_ok && n_fds == 1u);

    pthread_t th;
    CHECK(pthread_create(&th, nullptr, th_run, io) == 0);

    duct_sock_t c1 = uc_connect(port);
    CHECK(c1 != duct_sock_bad);
    CHECK(uc_send(c1, "Aone", 4u) == 0);
    CHECK(uc_recv_eq(c1, "AAone", 5u) == 0);

    const duct_proto_t *swap_b[] = { p_b };
    CHECK(duct_listener_protos_set(io, lfd, swap_b, 1u) == rc_ok);

    duct_sock_t c2 = uc_connect(port);
    CHECK(c2 != duct_sock_bad);
    for (unsigned i = 0u; i < 40u; ++i) {
        CHECK(uc_send(c2, "Btwo", 4u) == 0);
        char buf[64] = {};
        struct pollfd pfd = { .fd = c2, .events = POLLIN };
        if (poll(&pfd, 1, 50) > 0 && recv(c2, buf, sizeof buf, 0) == 5
            && memcmp(buf, "BBtwo", 5u) == 0)
            break;
        CHECK(i + 1u < 40u);
    }

    /* Existing peer c1 stays bound to p_a across swap. */
    CHECK(uc_send(c1, "still", 5u) == 0);
    CHECK(uc_recv_eq(c1, "Astill", 6u) == 0);

    close(c1);
    close(c2);
    duct_listener_close(io, lfd);
    duct_engine_stop(io);
    pthread_join(th, nullptr);
    duct_engine_destroy(io);
    duct_proto_destroy(p_a);
    duct_proto_destroy(p_b);
    duct_wire_destroy(dg);
}

int main(void)
{
    sc_stream_swap_and_route();
    sc_async_preparse_inflight_swap();
    sc_dgram_shared_swap();
    printf("live_protos_test: PASS\n");
    return 0;
}
