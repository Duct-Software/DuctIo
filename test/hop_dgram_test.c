/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

/* Mid-traffic local-port rotation on a connected UDP leg: one engine hosts
 * a listener_dgram echo server and an x_udp_peer client dialed with
 * duct_io_connect. The client pings on a repeating timer; on the hop_at-th
 * reply its on_frame calls duct_conn_hop_dgram with a null address, which
 * rotates the leg's local ephemeral port while keeping the peer. The
 * shared-socket echo answers to whichever source port the datagram arrived
 * from, so a broken swap would strand the ping-pong on the old socket. */

#include "duct.h"
#include "test_helpers.h"

#include <stdatomic.h>

duct_wire_t *duct_wire_create_dgram_batch(size_t max_dgram, bool framed);

static constexpr unsigned wait_ms = 5000u;
static constexpr uint32_t tick_ms = 40u;
static constexpr unsigned n_pings = 24u;
static constexpr unsigned hop_at  = 5u;

static const char ping_msg[] = "hop-ping";

static atomic_int g_replies = 0;
static atomic_int g_hop_rc  = -1;
static atomic_int g_hop_fired = 0;

static char g_addr[64];

static duct_result_t
srv_on_frame([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_conn_id_t conn_id,
             const duct_frame_t *frame, duct_response_t *out,
             [[maybe_unused]] void *proto_state)
{
    duct_response_echo(out, frame);
    return rc_ok;
}

static duct_result_t
cli_on_open([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_handle_t tok,
            [[maybe_unused]] void *user_ctx, duct_response_t *out,
            [[maybe_unused]] void *proto_state)
{
    out->control.timer.delay_ms = tick_ms;
    out->control.timer.interval_ms = tick_ms;
    out->control.timer.arg = 1u;
    return rc_ok;
}

static duct_result_t
cli_on_timer([[maybe_unused]] duct_session_t *s, duct_response_t *out,
             [[maybe_unused]] void *proto_state, [[maybe_unused]] uint64_t arg)
{
    duct_response_same(out, (duct_view_u8){ .data = (void *)ping_msg,
                                           .size = sizeof ping_msg - 1u },
                       fl_send_static, 0);
    out->conn_id = duct_conn_id_primary;
    return rc_ok;
}

/* The hop_at-th reply rotates the local port from the worker thread, the
 * same thread discipline every other control call already uses. */
static duct_result_t
cli_on_frame([[maybe_unused]] duct_session_t *s, duct_conn_id_t conn_id,
             [[maybe_unused]] const duct_frame_t *frame,
             [[maybe_unused]] duct_response_t *out, [[maybe_unused]] void *proto_state)
{
    if (conn_id != duct_conn_id_primary)
        return rc_ok;
    int n = duct_atomic_fetch(add, &g_replies, 1, release) + 1;
    if ((unsigned)n == hop_at && !duct_atomic_exchange(&g_hop_fired, 1, acq_rel)) {
        duct_result_t rc = duct_conn_hop_dgram(s, duct_conn_id_primary, nullptr, 0u);
        duct_atomic_store(&g_hop_rc, (int)rc, release);
    }
    return rc_ok;
}

static const char *test_hop_mid_traffic(void)
{
    if (!th_wait_at_least(&g_replies, (int)(hop_at + 5u), wait_ms))
        return "the ping-pong never crossed the hop point";
    if (duct_atomic_load(&g_hop_fired, acquire) != 1)
        return "the hop_at-th reply never fired the hop";
    if (duct_atomic_load(&g_hop_rc, acquire) != (int)rc_ok)
        return "duct_conn_hop_dgram did not accept the mid-traffic call";
    if (!th_wait_at_least(&g_replies, (int)n_pings, wait_ms))
        return "replies stopped after the local-port swap";
    return nullptr;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);

    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    if (!io) { fprintf(stderr, "hop_dgram: io create failed\n"); return 1; }

    auto srv_wire = duct_wire_create_dgram_batch(0u, false);
    auto cli_wire = duct_wire_create_dgram_batch(0u, false);
    auto srv = duct_proto_create(&(duct_proto_cfg_t){
        .name = "hop-dgram-srv", .wire = srv_wire, .on_frame = srv_on_frame,
    });
    auto cli = duct_proto_create(&(duct_proto_cfg_t){
        .name = "hop-dgram-cli", .wire = cli_wire,
        .on_frame = cli_on_frame, .on_session_open = cli_on_open,
        .on_timer = cli_on_timer,
    });
    if (srv) srv->owned_wire = srv_wire; else duct_wire_destroy(srv_wire);
    if (cli) cli->owned_wire = cli_wire; else duct_wire_destroy(cli_wire);
    if (!srv || !cli) {
        fprintf(stderr, "hop_dgram: proto create failed\n");
        duct_proto_destroy(srv); duct_proto_destroy(cli); duct_engine_destroy(io);
        return 1;
    }

    uint16_t port = 0u;
    if (duct_listener_bind(io, &(duct_listener_cfg_t){ .kind = listener_dgram,
            .addr = "127.0.0.1", .n_protos = 1,
            .protos = (const duct_proto_t *[]){ srv },
        }, &port, nullptr, 0u, nullptr) != rc_ok) {
        fprintf(stderr, "hop_dgram: listen failed\n");
        duct_proto_destroy(srv); duct_proto_destroy(cli); duct_engine_destroy(io);
        return 1;
    }
    snprintf(g_addr, sizeof g_addr, "127.0.0.1:%u", (unsigned)port);

    pthread_t th;
    if (pthread_create(&th, nullptr, th_run, io) != 0) {
        fprintf(stderr, "hop_dgram: thread create failed\n");
        duct_proto_destroy(srv); duct_proto_destroy(cli); duct_engine_destroy(io);
        return 1;
    }

    const char *err = th_connect_retry(io, g_addr, cli, x_udp_peer) == rc_ok
                    ? test_hop_mid_traffic()
                    : "x_udp_peer dial failed";

    duct_engine_stop(io);
    pthread_join(th, nullptr);

    duct_engine_destroy(io);
    duct_proto_destroy(srv);
    duct_proto_destroy(cli);

    if (err) {
        fprintf(stderr, "hop_dgram: %s\n", err);
        return 1;
    }
    printf("hop_dgram: OK (mid-traffic local-port rotation, rc_ok from worker, "
           "%u+ replies past the swap)\n", n_pings);
    return 0;
}
