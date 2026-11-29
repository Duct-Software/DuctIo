/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#include "duct.h"
#include "duct_forward.h"
#include "test_helpers.h"

#include <assert.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

typedef enum : uint32_t {
    ev_bit_live          = 1u << fwd_ev_live,
    ev_bit_walk          = 1u << fwd_ev_walk,
    ev_bit_zombie_drop   = 1u << fwd_ev_zombie_drop,
    ev_bit_park_overflow = 1u << fwd_ev_park_overflow,
    ev_bit_err_telemetry = 1u << fwd_ev_err_telemetry,
    ev_bit_close         = 1u << fwd_ev_close,
} test_ev_bits_t;

typedef struct {
    atomic_uint mask;
    atomic_int  echo_rx;
    atomic_int  echo_closed;
} fwd_obs_t;

static void s_obs_event(void *ctx, [[maybe_unused]] duct_session_t *s,
                        duct_fwd_ev_kind_t ev, [[maybe_unused]] duct_result_t rc)
{
    auto obs = (fwd_obs_t *)ctx;
    duct_atomic_fetch(or, &obs->mask, 1u << (unsigned)ev, release);
}

static duct_result_t s_echo_frame([[maybe_unused]] duct_session_t *s,
                                  [[maybe_unused]] duct_conn_id_t conn_id,
                                  const duct_frame_t *frame, duct_response_t *out,
                                  [[maybe_unused]] void *proto_state)
{
    duct_response_echo(out, frame);
    return rc_ok;
}

static void s_echo_close([[maybe_unused]] duct_session_t *s,
                         [[maybe_unused]] duct_close_reason_t reason,
                         void *user_ctx)
{
    (void)user_ctx;
}

static duct_result_t s_dgram_echo_frame([[maybe_unused]] duct_session_t *s,
                                        [[maybe_unused]] duct_conn_id_t conn_id,
                                        const duct_frame_t *frame, duct_response_t *out,
                                        [[maybe_unused]] void *proto_state)
{
    duct_response_same(out, frame->payload, fl_send_copy, frame->flags);
    return rc_ok;
}

static duct_result_t s_listen_dgram(duct_engine_t *e, uint16_t *port, const duct_proto_t *proto)
{
    return duct_listener_bind(e, &(duct_listener_cfg_t){
        .kind = listener_dgram,
        .addr = "127.0.0.1",
        .protos = &proto,
        .n_protos = 1u,
    }, port, nullptr, 0u, nullptr);
}

static uint16_t s_unused_tcp_port(void)
{
    duct_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd != duct_sock_bad);
    struct sockaddr_in sin = { .sin_family = AF_INET };
    inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
    assert(bind(fd, (struct sockaddr *)&sin, sizeof sin) == 0);
    socklen_t len = sizeof sin;
    assert(getsockname(fd, (struct sockaddr *)&sin, &len) == 0);
    uint16_t port = ntohs(sin.sin_port);
    duct_sock_close(fd);
    return port;
}

static uint16_t s_unused_udp_port(void)
{
    duct_sock_t fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(fd != duct_sock_bad);
    struct sockaddr_in sin = { .sin_family = AF_INET };
    inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
    assert(bind(fd, (struct sockaddr *)&sin, sizeof sin) == 0);
    socklen_t len = sizeof sin;
    assert(getsockname(fd, (struct sockaddr *)&sin, &len) == 0);
    uint16_t port = ntohs(sin.sin_port);
    duct_sock_close(fd);
    return port;
}

static duct_result_t s_dummy_unseal([[maybe_unused]] const struct duct_wire *self,
                                    [[maybe_unused]] duct_wire_codec_t *codec,
                                    [[maybe_unused]] duct_view_u8 pdu,
                                    [[maybe_unused]] duct_unseal_ctx_t *ctx)
{
    return rc_ok;
}

static void s_test_create_validation_and_b(void)
{
    duct_forward_ep_t valid_ep = {
        .addr = "127.0.0.1:4000",
        .kind = leg_kind_connect,
    };

    assert(!duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &valid_ep, .n_endpoints = 0u, .inbound_kind = x_tcp }));

    duct_forward_ep_t too_many[16] = {};
    for (unsigned i = 0u; i < 16u; ++i)
        too_many[i] = valid_ep;
    assert(!duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = too_many, .n_endpoints = 16u, .inbound_kind = x_tcp }));

    duct_forward_ep_t bad_addr = { .addr = "127.0.0.1:0", .kind = leg_kind_connect };
    assert(!duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &bad_addr, .n_endpoints = 1u, .inbound_kind = x_tcp }));

    assert(!duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &valid_ep, .n_endpoints = 1u,
        .inbound_kind = x_tcp, .record_bound = duct_forward_floor_record - 1u }));

    auto dgram_w = duct_wire_create_dgram_batch(1024u, false);
    assert(dgram_w);
    duct_wire_t sealed_dgram_w = *dgram_w;
    sealed_dgram_w.unseal = s_dummy_unseal;
    duct_forward_ep_t bad_fit = {
        .addr = "127.0.0.1:4000",
        .kind = leg_kind_connect,
        .leg_wire = &sealed_dgram_w,
    };
    assert(!duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &bad_fit, .n_endpoints = 1u, .inbound_kind = x_tcp }));
    duct_wire_destroy(dgram_w);

    auto lp_in = duct_wire_create_length_prefix(4096u);
    auto lp_ep = duct_wire_create_length_prefix(1024u);
    assert(lp_in && lp_ep);
    duct_forward_ep_t ep_min = {
        .addr = "127.0.0.1:4001",
        .kind = leg_kind_connect,
        .leg_wire = lp_ep,
    };
    auto p = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &ep_min,
        .n_endpoints = 1u,
        .inbound_kind = x_tcp,
        .inbound_wire = lp_in,
    });
    assert(p);
    assert(duct_proto_cfg_of(p)->wire->max_frame == 1024u);
    assert(duct_proto_cfg_of(p)->max_response == 0u);
    duct_proto_destroy(p);
    duct_wire_destroy(lp_ep);
    duct_wire_destroy(lp_in);

    /* Symmetric B for x_udp inbound: dgram_shared ceiling applies. */
    auto udp_in = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &valid_ep,
        .n_endpoints = 1u,
        .inbound_kind = x_udp,
        .record_bound = 2048u,
    });
    assert(udp_in);
    assert(duct_proto_cfg_of(udp_in)->max_response <= 2048u);
    assert(duct_proto_cfg_of(udp_in)->max_response >= duct_forward_floor_record);
    duct_proto_destroy(udp_in);

    /* Up to 15 endpoints accepted. */
    auto p15 = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = too_many,
        .n_endpoints = 15u,
        .inbound_kind = x_tcp,
    });
    assert(p15);
    duct_proto_destroy(p15);
    printf("  create_validation_and_B OK\n");
}

static void s_test_path_machine_edges(void)
{
    duct_forward_ep_t eps[3] = {
        { .addr = "127.0.0.1:5001", .kind = leg_kind_connect_dgram },
        { .addr = "127.0.0.1:5002", .kind = leg_kind_connect },
        { .addr = "127.0.0.1:5003", .kind = leg_kind_connect },
    };
    fwd_obs_t obs = {};
    duct_fwd_path_t path;
    duct_fwd_path_init(&path, eps, 3u, 500u, 200u, 2u, 1024u, 7u,
                       fl_fwd_path_pause_rx, s_obs_event, &obs);

    /* The fake session stands only while every dose stays empty: tx_fits would
     * dereference it once a park drains through a join. */
    duct_session_t *fake_s = (duct_session_t *)(uintptr_t)0x1000u;
    duct_response_t out;
    duct_response_reset(&out);
    assert(duct_fwd_path_open(&path, fake_s, &out) == rc_ok);
    assert(path.phase == fwd_opening);
    assert(path.next_ep == 1u);
    assert(out.control.open_leg.conn_id == 1u);
    assert(out.control.rx == rx_op_pause);
    assert(out.control.timer.key == 7u && out.control.timer.delay_ms == 500u);

    /* Watchdog fire on slot 1 walks to ep[1] -> slot 2. */
    duct_response_reset(&out);
    assert(duct_fwd_path_timer(&path, fake_s, 1u, &out) == rc_ok);
    assert(path.next_ep == 2u);
    assert(out.control.open_leg.conn_id == 2u);
    assert(duct_atomic_load(&obs.mask, relaxed) & ev_bit_walk);

    /* Late conn_lost of old dial slot 1 must NOT walk (audit 1.3). */
    duct_response_reset(&out);
    assert(duct_fwd_path_lost(&path, fake_s, 1u, &out) == rc_ok);
    assert(path.next_ep == 2u);
    assert(out.control.open_leg.kind == leg_kind_none);
    assert(duct_atomic_load(&obs.mask, relaxed) & ev_bit_err_telemetry);

    /* Park append in opening + overflow by frame count (limit=2). */
    uint8_t msg[] = "hello";
    duct_frame_t fr = { .stream_id = 3u, .flags = fl_frame_gso,
                        .payload = { .data = msg, .size = sizeof msg - 1u } };
    duct_response_reset(&out);
    assert(duct_fwd_path_frame(&path, fake_s, 0u, &fr, &out) == rc_ok);
    duct_response_reset(&out);
    assert(duct_fwd_path_frame(&path, fake_s, 0u, &fr, &out) == rc_ok);
    assert(path.park_n == 2u);

    /* 3rd frame overflows park -> close session. */
    duct_response_reset(&out);
    assert(duct_fwd_path_frame(&path, fake_s, 0u, &fr, &out) == rc_ok);
    assert(path.phase == fwd_closing);
    assert(out.control.close_target == close_target_session);
    assert(out.control.close_reason == close_protocol_error);
    assert(duct_atomic_load(&obs.mask, relaxed) & ev_bit_park_overflow);
    duct_fwd_path_fini(&path);

    /* Live-phase park overflow while draining tail is non-empty -> close session. */
    obs = (fwd_obs_t){};
    duct_fwd_path_init(&path, eps, 2u, 500u, 0u, 1u, 1024u, 7u,
                       fl_fwd_path_none, s_obs_event, &obs);
    duct_response_reset(&out);
    assert(duct_fwd_path_open(&path, fake_s, &out) == rc_ok);
    duct_response_reset(&out);
    assert(duct_fwd_path_frame(&path, fake_s, 0u, &fr, &out) == rc_ok);
    assert(path.park_n == 1u);
    path.phase = fwd_live;
    path.active = 1u;
    duct_response_reset(&out);
    assert(duct_fwd_path_frame(&path, fake_s, 0u, &fr, &out) == rc_ok);
    assert(path.phase == fwd_closing);
    assert(out.control.close_target == close_target_session);
    assert(out.control.close_reason == close_protocol_error);
    assert(duct_atomic_load(&obs.mask, relaxed) & ev_bit_park_overflow);
    duct_fwd_path_fini(&path);

    /* Opening-phase loss on active dial_slot walks cleanly to ep[1]. */
    obs = (fwd_obs_t){};
    duct_fwd_path_init(&path, eps, 3u, 500u, 200u, 8u, 4096u, 7u,
                       fl_fwd_path_none, s_obs_event, &obs);
    duct_response_reset(&out);
    assert(duct_fwd_path_open(&path, fake_s, &out) == rc_ok);
    duct_response_reset(&out);
    assert(duct_fwd_path_join(&path, fake_s, 1u, &out) == rc_ok);
    duct_response_reset(&out);
    assert(duct_fwd_path_lost(&path, fake_s, 1u, &out) == rc_ok);
    assert(path.active == 0u && path.next_ep == 2u && !duct_has(path.flags, fl_fwd_path_probing));
    assert(out.control.open_leg.kind == leg_kind_connect && out.control.open_leg.conn_id == 2u);
    assert(duct_atomic_load(&obs.mask, relaxed) & ev_bit_walk);
    duct_fwd_path_fini(&path);

    /* Zombie join after another leg became active -> close_target_conn. */
    obs = (fwd_obs_t){};
    duct_fwd_path_init(&path, eps, 3u, 500u, 200u, 8u, 4096u, 7u,
                       fl_fwd_path_none, s_obs_event, &obs);
    duct_response_reset(&out);
    assert(duct_fwd_path_open(&path, fake_s, &out) == rc_ok);
    duct_response_reset(&out);
    assert(duct_fwd_path_join(&path, fake_s, 1u, &out) == rc_ok);
    assert(path.active == 1u && duct_has(path.flags, fl_fwd_path_probing));
    assert(path.phase == fwd_opening);

    duct_response_reset(&out);
    assert(duct_fwd_path_join(&path, fake_s, 2u, &out) == rc_ok);
    assert(out.control.close_target == close_target_conn);
    assert(out.control.close_conn_id == 2u);
    assert(duct_atomic_load(&obs.mask, relaxed) & ev_bit_zombie_drop);

    /* First frame FROM active finishes probe -> transitions to fwd_live + forwards to conn 0. */
    duct_response_reset(&out);
    assert(duct_fwd_path_frame(&path, fake_s, 1u, &fr, &out) == rc_ok);
    assert(path.phase == fwd_live && !duct_has(path.flags, fl_fwd_path_probing));
    assert(out.conn_id == 0u && out.stream_id == duct_stream_id_same
           && out.frame_flags == fl_frame_gso);
    assert(out.control.timer.key == 7u && out.control.timer.delay_ms == 0u);
    assert(duct_atomic_load(&obs.mask, relaxed) & ev_bit_live);

    duct_fwd_path_fini(&path);
    printf("  path_machine_edges OK\n");
}

static void s_test_e2e_tcp_and_cross_xport(void)
{
    auto e = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = 1u });
    assert(e);
    uint16_t tcp_echo_port = 0u,
             udp_echo_port = 0u,
             relay_t2t_port = 0u,
             relay_t2u_port = 0u;

    auto echo_tcp = duct_proto_create_tcp("echo-tcp", s_echo_frame);
    auto echo_udp = duct_proto_create_udp("echo-udp", s_dgram_echo_frame);
    assert(echo_tcp && echo_udp);
    assert(duct_io_listen(e, "127.0.0.1", &tcp_echo_port, echo_tcp) == rc_ok);
    assert(s_listen_dgram(e, &udp_echo_port, echo_udp) == rc_ok);

    char tcp_addr[64], udp_addr[64];
    snprintf(tcp_addr, sizeof tcp_addr, "127.0.0.1:%u", (unsigned)tcp_echo_port);
    snprintf(udp_addr, sizeof udp_addr, "127.0.0.1:%u", (unsigned)udp_echo_port);

    auto explicit_wire = duct_wire_create_length_prefix(4096u);
    assert(explicit_wire);
    fwd_obs_t obs = {};
    duct_forward_ep_t ep_t2t = {
        .addr = tcp_addr, .kind = leg_kind_connect, .leg_wire = explicit_wire,
    };
    auto fwd_t2t = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &ep_t2t, .n_endpoints = 1u, .inbound_kind = x_tcp,
        .on_event = s_obs_event, .event_ctx = &obs,
    });
    assert(fwd_t2t);
    assert(duct_io_listen(e, "127.0.0.1", &relay_t2t_port, fwd_t2t) == rc_ok);

    /* TCP client -> Relay -> TCP Echo: flags preservation, large (>256B) zero-copy, short, and zero-len. */
    auto fd = th_connect(relay_t2t_port);
    assert(fd != duct_sock_bad);

    char large_tx[512], large_rx[512];
    memset(large_tx, 0x5A, sizeof large_tx);
    uint8_t rflags = 0u;
    assert(th_send_flags(fd, large_tx, sizeof large_tx, (uint8_t)fl_frame_gso, 0u) == 0);
    int64_t got = th_recv_flags(fd, sizeof large_rx, large_rx, &rflags);
    assert(got == (int64_t)sizeof large_tx);
    assert(memcmp(large_rx, large_tx, sizeof large_tx) == 0);
    assert((rflags & (uint8_t)fl_frame_gso) != 0u);

    /* Short + zero-len (engine treats payload.size == 0 as no-op TX) + follow-up roundtrip. */
    assert(th_send_flags(fd, "z", 1u, (uint8_t)fl_frame_fin, 0u) == 0);
    assert(th_recv_flags(fd, sizeof large_rx, large_rx, &rflags) == 1);
    assert(large_rx[0] == 'z' && (rflags & (uint8_t)fl_frame_fin) != 0u);
    assert(th_send_flags(fd, "", 0u, (uint8_t)fl_frame_none, 0u) == 0);
    assert(th_send_flags(fd, "after-empty", 11u, (uint8_t)fl_frame_gso, 0u) == 0);
    assert(th_recv_flags(fd, sizeof large_rx, large_rx, &rflags) == 11);
    assert(memcmp(large_rx, "after-empty", 11u) == 0 && (rflags & (uint8_t)fl_frame_gso) != 0u);

    duct_sock_close(fd);
    assert(th_wait_int((atomic_int *)&obs.mask, (int)(ev_bit_live | ev_bit_close), 2000u));

    /* TCP -> UDP Echo cross-transport relay (tests M2 leg_wire dgram_batch on connect_dgram!). */
    fwd_obs_t obs_t2u = {};
    duct_forward_ep_t ep_t2u = { .addr = udp_addr, .kind = leg_kind_connect_dgram };
    auto fwd_t2u = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &ep_t2u, .n_endpoints = 1u, .inbound_kind = x_tcp,
        .on_event = s_obs_event, .event_ctx = &obs_t2u,
    });
    assert(fwd_t2u);
    assert(duct_io_listen(e, "127.0.0.1", &relay_t2u_port, fwd_t2u) == rc_ok);

    fd = th_connect(relay_t2u_port);
    assert(fd != duct_sock_bad);
    assert(th_send(fd, large_tx, 256u) == 0);
    assert(th_recv_eq(fd, large_tx, 256u) == 0);
    duct_sock_close(fd);

    duct_engine_destroy(e);
    duct_proto_destroy(fwd_t2u);
    duct_proto_destroy(fwd_t2t);
    duct_wire_destroy(explicit_wire);
    duct_proto_destroy(echo_udp);
    duct_proto_destroy(echo_tcp);
    printf("  e2e_tcp_and_cross_xport OK\n");
}

static void s_test_e2e_dgram_and_probe_walk(void)
{
    auto e = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = 1u });
    assert(e);
    uint16_t udp_echo_port = 0u,
             silent_udp_port = 0u,
             relay_udp_port = 0u;

    auto echo_udp = duct_proto_create_udp("echo-udp2", s_dgram_echo_frame);
    assert(echo_udp);
    assert(s_listen_dgram(e, &udp_echo_port, echo_udp) == rc_ok);

    /* Silent UDP blackhole socket: dial connects locally, no response -> probe_ms fires walk! */
    duct_sock_t blackhole = socket(AF_INET, SOCK_DGRAM, 0);
    assert(blackhole != duct_sock_bad);
    struct sockaddr_in bsin = { .sin_family = AF_INET };
    inet_pton(AF_INET, "127.0.0.1", &bsin.sin_addr);
    assert(bind(blackhole, (struct sockaddr *)&bsin, sizeof bsin) == 0);
    socklen_t blen = sizeof bsin;
    assert(getsockname(blackhole, (struct sockaddr *)&bsin, &blen) == 0);
    silent_udp_port = ntohs(bsin.sin_port);

    char ep0_addr[64], ep1_addr[64];
    snprintf(ep0_addr, sizeof ep0_addr, "127.0.0.1:%u", (unsigned)silent_udp_port);
    snprintf(ep1_addr, sizeof ep1_addr, "127.0.0.1:%u", (unsigned)udp_echo_port);

    fwd_obs_t obs = {};
    duct_forward_ep_t eps[2] = {
        { .addr = ep0_addr, .kind = leg_kind_connect_dgram },
        { .addr = ep1_addr, .kind = leg_kind_connect_dgram },
    };
    auto fwd_udp = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = eps,
        .n_endpoints = 2u,
        .inbound_kind = x_udp,
        .dial_ms = 500u,
        .probe_ms = 120u,
        .on_event = s_obs_event,
        .event_ctx = &obs,
    });
    assert(fwd_udp);
    assert(s_listen_dgram(e, &relay_udp_port, fwd_udp) == rc_ok);

    duct_sock_t cli = socket(AF_INET, SOCK_DGRAM, 0);
    assert(cli != duct_sock_bad);
    struct sockaddr_in rsin = { .sin_family = AF_INET, .sin_port = htons(relay_udp_port) };
    inet_pton(AF_INET, "127.0.0.1", &rsin.sin_addr);
    assert(connect(cli, (struct sockaddr *)&rsin, sizeof rsin) == 0);

    /* Send early datagram: parks during opening, fails probe on ep[0], walks to ep[1], echoes back! */
    char msg[256];
    memset(msg, 0x33, sizeof msg);
    assert(send(cli, msg, (int)sizeof msg, 0) == (int)sizeof msg);

    struct pollfd pfd = { .fd = cli, .events = POLLIN };
    assert(poll(&pfd, 1, 3000) == 1);
    char rx[256] = {};
    assert(recv(cli, rx, (int)sizeof rx, 0) == (int)sizeof msg);
    assert(memcmp(rx, msg, sizeof msg) == 0);
    assert((duct_atomic_load(&obs.mask, acquire) & (ev_bit_walk | ev_bit_live))
           == (ev_bit_walk | ev_bit_live));

    /* Second datagram rides hot path in fwd_live. */
    memset(msg, 0x44, sizeof msg);
    assert(send(cli, msg, (int)sizeof msg, 0) == (int)sizeof msg);
    assert(poll(&pfd, 1, 2000) == 1);
    assert(recv(cli, rx, (int)sizeof rx, 0) == (int)sizeof msg);
    assert(memcmp(rx, msg, sizeof msg) == 0);
    duct_sock_close(cli);

    /* Two records probe against the silent endpoint: the join sends the
     * parked prefix as probe traffic, the late newcomer forwards itself as
     * the next probe, and the walk's fresh probe on the live endpoint sends
     * both — the first reply must drop the probed prefix, so the client
     * sees each record's echo exactly once, never a double-send. */
    uint16_t relay2_port = 0u;
    fwd_obs_t obs2 = {};
    duct_forward_ep_t eps2[2] = {
        { .addr = ep0_addr, .kind = leg_kind_connect_dgram },
        { .addr = ep1_addr, .kind = leg_kind_connect_dgram },
    };
    auto fwd2 = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = eps2,
        .n_endpoints = 2u,
        .inbound_kind = x_udp,
        .dial_ms = 500u,
        .probe_ms = 1000u,
        .on_event = s_obs_event,
        .event_ctx = &obs2,
    });
    assert(fwd2);
    assert(s_listen_dgram(e, &relay2_port, fwd2) == rc_ok);

    duct_sock_t cli2 = socket(AF_INET, SOCK_DGRAM, 0);
    assert(cli2 != duct_sock_bad);
    struct sockaddr_in r2sin = { .sin_family = AF_INET, .sin_port = htons(relay2_port) };
    inet_pton(AF_INET, "127.0.0.1", &r2sin.sin_addr);
    assert(connect(cli2, (struct sockaddr *)&r2sin, sizeof r2sin) == 0);

    char first[64], second[64];
    memset(first, 0xA1, sizeof first);
    memset(second, 0xB2, sizeof second);
    assert(send(cli2, first, (int)sizeof first, 0) == (int)sizeof first);
    th_sleep_ms(300);
    assert(send(cli2, second, (int)sizeof second, 0) == (int)sizeof second);

    struct pollfd pfd2 = { .fd = cli2, .events = POLLIN };
    char rx2[64] = {};
    unsigned seen = 0u;
    unsigned mask = 0u;
    while (mask != 3u && poll(&pfd2, 1, 4000) == 1) {
        assert(recv(cli2, rx2, (int)sizeof rx2, 0) == (int)sizeof first);
        ++seen;
        if (memcmp(rx2, first, sizeof first) == 0)
            mask |= 1u;
        else if (memcmp(rx2, second, sizeof second) == 0)
            mask |= 2u;
        else
            assert(!"unexpected echo payload");
    }
    assert(mask == 3u && seen == 2u);
    assert(poll(&pfd2, 1, 250) == 0);
    duct_sock_close(cli2);

    duct_sock_close(blackhole);
    duct_engine_destroy(e);
    duct_proto_destroy(fwd2);
    duct_proto_destroy(fwd_udp);
    duct_proto_destroy(echo_udp);
    printf("  e2e_dgram_and_probe_walk OK\n");
}

static void s_test_e2e_park_and_watchdog_walk(void)
{
    auto e = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = 1u });
    assert(e);
    /* Manual slow-accept TCP backend to force frames to park in fwd_opening,
     * plus live backend disconnect closing the frontend cleanly. */
    duct_sock_t slow_lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(slow_lfd != duct_sock_bad);
    struct sockaddr_in lsin = { .sin_family = AF_INET };
    inet_pton(AF_INET, "127.0.0.1", &lsin.sin_addr);
    assert(bind(slow_lfd, (struct sockaddr *)&lsin, sizeof lsin) == 0);
    assert(listen(slow_lfd, 4) == 0);
    socklen_t llen = sizeof lsin;
    assert(getsockname(slow_lfd, (struct sockaddr *)&lsin, &llen) == 0);
    uint16_t slow_port = ntohs(lsin.sin_port);

    char ep_addr[64];
    snprintf(ep_addr, sizeof ep_addr, "127.0.0.1:%u", (unsigned)slow_port);

    uint16_t relay_port = 0u;
    fwd_obs_t obs = {};
    duct_forward_ep_t ep = { .addr = ep_addr, .kind = leg_kind_connect };
    auto fwd = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &ep, .n_endpoints = 1u, .inbound_kind = x_tcp,
        .park_max_frames = 16u, .park_max_bytes = 32768u,
        .on_event = s_obs_event, .event_ctx = &obs,
    });
    assert(fwd);
    assert(duct_io_listen(e, "127.0.0.1", &relay_port, fwd) == rc_ok);

    duct_sock_t cli = th_connect(relay_port);
    assert(cli != duct_sock_bad);

    /* Push 4 frames immediately, then accept backend and check strict FIFO order. */
    const char *msgs[4] = { "m0-alpha", "m1-bravo", "m2-charlie", "m3-delta" };
    for (unsigned i = 0u; i < 4u; ++i)
        assert(th_send(cli, msgs[i], strlen(msgs[i])) == 0);

    duct_sock_t srv = th_accept(slow_lfd, 2000);
    assert(srv != duct_sock_bad);
    for (unsigned i = 0u; i < 4u; ++i)
        assert(th_recv_eq(srv, msgs[i], strlen(msgs[i])) == 0);

    /* Backend closes in fwd_live -> client must close cleanly (sealed-hole rule). */
    duct_sock_close(srv);
    assert(th_peer_closed(cli, 2000));
    assert((duct_atomic_load(&obs.mask, acquire) & ev_bit_close) != 0u);
    duct_sock_close(cli);
    duct_sock_close(slow_lfd);

    /* Watchdog / all-endpoints-exhausted: closed port or blackhole -> client closes. */
    uint16_t dead_port = s_unused_tcp_port();
    char dead_addr[64];
    snprintf(dead_addr, sizeof dead_addr, "127.0.0.1:%u", (unsigned)dead_port);
    duct_forward_ep_t ep_dead = { .addr = dead_addr, .kind = leg_kind_connect };
    uint16_t dead_relay_port = 0u;
    fwd_obs_t obs_dead = {};
    auto fwd_dead = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &ep_dead, .n_endpoints = 1u, .inbound_kind = x_tcp,
        .dial_ms = 120u, .on_event = s_obs_event, .event_ctx = &obs_dead,
    });
    assert(fwd_dead);
    assert(duct_io_listen(e, "127.0.0.1", &dead_relay_port, fwd_dead) == rc_ok);

    cli = th_connect(dead_relay_port);
    assert(cli != duct_sock_bad);
    assert(th_peer_closed(cli, 3000));
    duct_sock_close(cli);

    /* Pre-join dial failure + watchdog fallback (dial_ms=200, ep[0] closed port -> ep[1] live echo). */
    uint16_t live_echo_port = 0u;
    auto live_echo = duct_proto_create_tcp("echo-live", s_echo_frame);
    assert(live_echo);
    assert(duct_io_listen(e, "127.0.0.1", &live_echo_port, live_echo) == rc_ok);

    char live_addr[64];
    snprintf(live_addr, sizeof live_addr, "127.0.0.1:%u", (unsigned)live_echo_port);
    duct_forward_ep_t walk_eps[2] = {
        { .addr = dead_addr, .kind = leg_kind_connect },
        { .addr = live_addr, .kind = leg_kind_connect },
    };
    uint16_t walk_relay_port = 0u;
    fwd_obs_t obs_walk = {};
    auto fwd_walk = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = walk_eps, .n_endpoints = 2u, .inbound_kind = x_tcp,
        .dial_ms = 200u, .on_event = s_obs_event, .event_ctx = &obs_walk,
    });
    assert(fwd_walk);
    assert(duct_io_listen(e, "127.0.0.1", &walk_relay_port, fwd_walk) == rc_ok);

    cli = th_connect(walk_relay_port);
    assert(cli != duct_sock_bad);
    assert(th_send(cli, "fallback", 8u) == 0);
    assert(th_recv_eq(cli, "fallback", 8u) == 0);
    assert((duct_atomic_load(&obs_walk.mask, acquire) & (ev_bit_walk | ev_bit_live))
           == (ev_bit_walk | ev_bit_live));
    duct_sock_close(cli);

    /* Idle session closes automatically past idle_timeout_ms (120 ms). */
    duct_forward_ep_t idle_ep = { .addr = live_addr, .kind = leg_kind_connect };
    uint16_t idle_relay_port = 0u;
    fwd_obs_t obs_idle = {};
    auto fwd_idle = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &idle_ep, .n_endpoints = 1u, .inbound_kind = x_tcp,
        .idle_timeout_ms = 120u, .on_event = s_obs_event, .event_ctx = &obs_idle,
    });
    assert(fwd_idle);
    assert(duct_io_listen(e, "127.0.0.1", &idle_relay_port, fwd_idle) == rc_ok);
    cli = th_connect(idle_relay_port);
    assert(cli != duct_sock_bad);
    assert(th_send(cli, "idle", 4u) == 0);
    assert(th_recv_eq(cli, "idle", 4u) == 0);
    assert(th_peer_closed(cli, 2000));
    assert((duct_atomic_load(&obs_idle.mask, acquire) & ev_bit_close) != 0u);
    duct_sock_close(cli);

    /* Invalid egress_if triggers dial error telemetry without breaking state machine. */
    duct_forward_ep_t err_ep = {
        .addr = live_addr, .kind = leg_kind_connect, .egress_if = UINT32_MAX,
    };
    uint16_t err_relay_port = 0u;
    fwd_obs_t obs_err = {};
    auto fwd_err = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &err_ep, .n_endpoints = 1u, .inbound_kind = x_tcp,
        .dial_ms = 200u, .on_event = s_obs_event, .event_ctx = &obs_err,
    });
    assert(fwd_err);
    assert(duct_io_listen(e, "127.0.0.1", &err_relay_port, fwd_err) == rc_ok);
    cli = th_connect(err_relay_port);
    assert(cli != duct_sock_bad);
    assert(th_peer_closed(cli, 3000));
    assert((duct_atomic_load(&obs_err.mask, acquire) & (ev_bit_err_telemetry | ev_bit_close))
           == (ev_bit_err_telemetry | ev_bit_close));
    duct_sock_close(cli);

    duct_engine_destroy(e);
    duct_proto_destroy(fwd_err);
    duct_proto_destroy(fwd_idle);
    duct_proto_destroy(fwd_walk);
    duct_proto_destroy(live_echo);
    duct_proto_destroy(fwd_dead);
    duct_proto_destroy(fwd);
    printf("  e2e_park_and_watchdog_walk OK\n");
}

/* Dose stops on a full target TX and resumes from on_send_done once the
 * sink starts reading; a mid-live inbound too_large stays telemetry. */
static void s_test_e2e_dose_resume_and_error_noop(void)
{
    auto e = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = 1u });
    assert(e);

    /* A stalled TCP sink: the kernel accepts the connection into the backlog,
     * an explicit tiny receive window pins the peer window, and nothing reads
     * until the burst settles -- the forward's target ring must refuse mid
     * park and hold the tail. */
    duct_sock_t lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd != duct_sock_bad);
    struct sockaddr_in sin = { .sin_family = AF_INET };
    inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
    assert(bind(lfd, (struct sockaddr *)&sin, sizeof sin) == 0);
    assert(listen(lfd, 4) == 0);
    socklen_t slen = sizeof sin;
    assert(getsockname(lfd, (struct sockaddr *)&sin, &slen) == 0);
    char sink_addr[64];
    snprintf(sink_addr, sizeof sink_addr, "127.0.0.1:%u", (unsigned)ntohs(sin.sin_port));

    duct_forward_ep_t ep = { .addr = sink_addr, .kind = leg_kind_connect };
    uint16_t relay_port = 0u;
    fwd_obs_t obs = {};
    auto fwd = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &ep, .n_endpoints = 1u, .inbound_kind = x_tcp,
        /* The burst is sized to force the stall; the park takes the whole
         * tail with margin, or its overflow close ends the drain early —
         * an overflow of the budget is another edge, not this one's. */
        .park_max_frames = 128u, .park_max_bytes = 131072u,
        .on_event = s_obs_event, .event_ctx = &obs,
    });
    assert(fwd);
    assert(duct_io_listen(e, "127.0.0.1", &relay_port, fwd) == rc_ok);

    auto cli = th_connect(relay_port);
    assert(cli != duct_sock_bad);

    static constexpr unsigned n_recs = 90u;
    static constexpr unsigned rec_bytes = 1000u;
    char rec[rec_bytes];
    memset(rec, 0x6B, sizeof rec);
    for (unsigned i = 0u; i < n_recs; ++i)
        assert(th_send(cli, rec, sizeof rec) == 0);

    duct_sock_t sink = th_accept(lfd, 2000);
    assert(sink != duct_sock_bad);
    int rwin = 8 * 1024;
    duct_discard setsockopt(sink, SOL_SOCKET, SO_RCVBUF, (const char *)&rwin, sizeof rwin);
    th_sleep_ms(400);

    /* Part of the burst must still sit on the relay: the stalled window froze
     * the target ring mid dose and the tail parked instead of overflowing. */
    const uint64_t total = (uint64_t)n_recs * (rec_bytes + 4u);
    assert(th_rx_queued(sink) < total);

    uint64_t got = 0u;
    while (got < total) {
        int64_t n = recv(sink, rec, sizeof rec, 0);
        assert(n > 0);
        got += (uint64_t)n;
        th_sleep_ms(1);
    }
    assert((duct_atomic_load(&obs.mask, acquire) & ev_bit_live) != 0u);
    duct_sock_close(sink);
    duct_sock_close(cli);
    duct_sock_close(lfd);

    /* Mid-live too_large on a dgram inbound: the engine drops the oversized
     * datagram before the proto, the session stays live and keeps forwarding. */
    uint16_t echo_port = 0u, dgram_relay_port = 0u;
    auto echo_udp = duct_proto_create_udp("echo-udp3", s_dgram_echo_frame);
    assert(echo_udp);
    assert(s_listen_dgram(e, &echo_port, echo_udp) == rc_ok);
    char echo_addr[64];
    snprintf(echo_addr, sizeof echo_addr, "127.0.0.1:%u", (unsigned)echo_port);

    duct_forward_ep_t dep = { .addr = echo_addr, .kind = leg_kind_connect_dgram };
    fwd_obs_t dobs = {};
    auto dfwd = duct_forward_proto_create(&(duct_forward_cfg_t){
        .endpoints = &dep, .n_endpoints = 1u, .inbound_kind = x_udp,
        .record_bound = 640u, .on_event = s_obs_event, .event_ctx = &dobs,
    });
    assert(dfwd);
    assert(s_listen_dgram(e, &dgram_relay_port, dfwd) == rc_ok);

    auto dcli = socket(AF_INET, SOCK_DGRAM, 0);
    assert(dcli != duct_sock_bad);
    struct sockaddr_in rsin = { .sin_family = AF_INET, .sin_port = htons(dgram_relay_port) };
    inet_pton(AF_INET, "127.0.0.1", &rsin.sin_addr);
    assert(connect(dcli, (struct sockaddr *)&rsin, sizeof rsin) == 0);

    char msg[64];
    memset(msg, 0x77, sizeof msg);
    assert(send(dcli, msg, sizeof msg, 0) == (int)sizeof msg);
    struct pollfd pfd = { .fd = dcli, .events = POLLIN };
    assert(poll(&pfd, 1, 3000) == 1);
    char rx[64] = {};
    assert(recv(dcli, rx, sizeof rx, 0) == (int)sizeof msg);
    assert(memcmp(rx, msg, sizeof msg) == 0);
    assert((duct_atomic_load(&dobs.mask, acquire) & ev_bit_live) != 0u);

    char huge[2048];
    memset(huge, 0x88, sizeof huge);
    assert(send(dcli, huge, sizeof huge, 0) == (int)sizeof huge);
    memset(msg, 0x99, sizeof msg);
    assert(send(dcli, msg, sizeof msg, 0) == (int)sizeof msg);
    assert(poll(&pfd, 1, 3000) == 1);
    assert(recv(dcli, rx, sizeof rx, 0) == (int)sizeof msg);
    assert(memcmp(rx, msg, sizeof msg) == 0);
    assert((duct_atomic_load(&dobs.mask, acquire) & ev_bit_close) == 0u);

    duct_sock_close(dcli);
    duct_engine_destroy(e);
    duct_proto_destroy(dfwd);
    duct_proto_destroy(echo_udp);
    duct_proto_destroy(fwd);
    printf("  e2e_dose_resume_and_error_noop OK\n");
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    printf("forward_test:\n");
    s_test_create_validation_and_b();
    s_test_path_machine_edges();

    s_test_e2e_tcp_and_cross_xport();
    s_test_e2e_dgram_and_probe_walk();
    s_test_e2e_park_and_watchdog_walk();
    s_test_e2e_dose_resume_and_error_noop();
    printf("forward_test ALL OK\n");
    return 0;
}
