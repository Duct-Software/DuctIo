/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

/**
 * @file noise_record_test.c
 * @brief A datagram-framed noise wire on a byte stream, both ends real conns.
 *
 * The wire writes a record length ahead of every PDU itself, where a datagram
 * transport's boundary would stand: the handshake's engine egress through the
 * tx stage, the cleartext frames through on_pack, and the parse reading each
 * record back off the stream. The engine is the datagram one on both sides,
 * the initiator leading its PDUs with a prefix the responder strips.
 *
 * The server echoes each frame's cleartext back; the client checks every echo
 * against the frame it sent and sends the next. The payload steps from one
 * byte to the largest a record stages whole, a lead's width at a time, so a
 * tunnel packet's sizes are crossed on the way.
 */

#include "duct.h"
#include "duct_tls.h"
#include "duct_noise.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>

#include "duct_olb_tx.h"

#include "test_helpers.h"
#include "noise_test_suites.h"

/* A frame's payload steps by a lead's width; the sweep ends at the largest one
 * a record stages whole. */
#define T_STEP duct_seal_lead_size
#define T_SPAN duct_seal_pdu_ct_max

static atomic_int g_srv_frames = 0;
static atomic_int g_cli_frames = 0;
static atomic_int g_cli_open   = 0;
static unsigned g_frames = 0u;
static const char *volatile s_err = nullptr;
static char s_diag[160];

/** @brief The bytes of frame @p i, @p size long: a pattern no other frame shares. */
static void s_fill(unsigned i, uint8_t *out, size_t size)
{
    for (size_t k = 0u; k < size; ++k)
        out[k] = (uint8_t)(i + k);
}

static size_t s_size_of(unsigned i)
{
    return 1u + i * T_STEP;
}

/** @brief True when @p frame carries exactly frame @p i. */
static bool s_frame_is(const duct_frame_t *frame, unsigned i)
{
    if (frame->payload.size != s_size_of(i))
        return false;
    uint8_t want[T_SPAN];
    s_fill(i, want, frame->payload.size);
    return memcmp(frame->payload.data, want, frame->payload.size) == 0;
}

/** @brief Echo each frame's cleartext back through the same wire. */
static duct_result_t
s_srv_frame([[maybe_unused]] duct_session_t *s,
            [[maybe_unused]] duct_conn_id_t conn_id,
            const duct_frame_t *frame, duct_response_t *out,
            [[maybe_unused]] void *proto_state)
{
    unsigned i = (unsigned)atomic_load_explicit(&g_srv_frames, memory_order_relaxed);
    if (i >= g_frames || !s_frame_is(frame, i))
        s_err = "server saw a frame it was not sent, or out of order";
    out->payload = frame->payload;
    out->flags = fl_send_copy;
    out->conn_id = duct_conn_id_same;
    out->stream_id = duct_stream_id_same;
    atomic_fetch_add_explicit(&g_srv_frames, 1, memory_order_release);
    return rc_ok;
}

/** @brief Stage frame @p i on @p out. */
static void s_send(unsigned i, duct_response_t *out)
{
    static uint8_t buf[T_SPAN];
    size_t size = s_size_of(i);
    s_fill(i, buf, size);
    out->payload = (duct_view_u8){ buf, size };
    out->flags = fl_send_copy;
    out->conn_id = duct_conn_id_same;
    out->stream_id = duct_stream_id_same;
}

/** @brief The client's opening payload. */
static duct_result_t
s_cli_open([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_handle_t tok,
           [[maybe_unused]] void *user_ctx, duct_response_t *out,
           [[maybe_unused]] void *proto_state)
{
    atomic_fetch_add(&g_cli_open, 1);
    s_send(0u, out);
    return rc_ok;
}

/** @brief Check the echo, answer it with the next frame, fall silent after the last. */
static duct_result_t
s_cli_frame([[maybe_unused]] duct_session_t *s,
            [[maybe_unused]] duct_conn_id_t conn_id,
            const duct_frame_t *frame, duct_response_t *out,
            [[maybe_unused]] void *proto_state)
{
    unsigned i = (unsigned)atomic_load_explicit(&g_cli_frames, memory_order_relaxed);
    if (i >= g_frames || !s_frame_is(frame, i)) {
        s_err = "client echo mismatched or arrived out of order";
    } else if (i + 1u < g_frames) {
        s_send(i + 1u, out);
    }
    atomic_fetch_add_explicit(&g_cli_frames, 1, memory_order_release);
    return rc_ok;
}

/** @brief Name the session's end on the diagnostic stream. */
static void s_closed([[maybe_unused]] duct_session_t *s, duct_close_reason_t reason,
                     [[maybe_unused]] void *proto_state)
{
    fprintf(stderr, "noise_record: session closed, reason %d\n", (int)reason);
}

/** @brief Name the session's error on the diagnostic stream, observing only.
 *  @c rc_again is the engine's own backpressure notice, a full ring's answer
 *  that parks the frame for a retry: not a failure. */
static duct_result_t s_failed([[maybe_unused]] duct_session_t *s, duct_result_t error,
                              duct_response_t *out, [[maybe_unused]] void *proto_state)
{
    if (error != rc_again)
        fprintf(stderr, "noise_record: session error %d\n", (int)error);
    duct_response_reset(out);
    return rc_ok;
}

/** @brief One role's record wire and the proto that takes ownership of it.
 *  The initiator leads every PDU with @ref duct_seal_lead_size prefix bytes. */
static duct_proto_t *s_proto_make(const char *name, duct_seal_role_t role,
                                  duct_noise_cfg_t *cfg,
                                  duct_frame_fn on_frame,
                                  duct_session_open_fn on_open)
{
    bool initiator = role == seal_role_initiator;
    duct_sealed_wire_cfg_t sealed = {
        .engine = duct_noise_vtbl_dgram(), .engine_cfg = cfg,
        .role = role, .framing = seal_framing_record,
        .tx_prefix_len = initiator ? duct_seal_lead_size : 0u,
        .rx_prefix_len = initiator ? 0u : duct_seal_lead_size,
    };
    memset(sealed.tx_prefix, 0x5a, duct_seal_lead_size);
    auto wire = duct_wire_create_sealed(&sealed);
    duct_do_if(!wire, return nullptr);
    auto proto = duct_proto_create(&(duct_proto_cfg_t){
        .name = name, .wire = wire,
        .on_frame = on_frame,
        .on_session_open = on_open,
        .on_error = s_failed, .on_session_close = s_closed,
    });
    if (!proto) {
        duct_wire_destroy(wire);
        return nullptr;
    }
    proto->owned_wire = wire;
    return proto;
}

/** @brief The refusals the record framing carries: an engine of no datagram fitness
 *  takes none, the wire asking what no datagram listener stands behind it to ask,
 *  and a record holds one PDU whole. */
static bool s_record_refused_right(void)
{
    duct_noise_cfg_t cfg = { .suite = t_noise_suite(t_noise_ikpsk2, true) };
    duct_seal_engine_vtbl_t unfit = *duct_noise_vtbl_dgram();
    unfit.flags = fl_seal_none;
    duct_do_if(duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .engine = &unfit, .engine_cfg = &cfg,
        .role = seal_role_responder, .framing = seal_framing_record }),
        return false);
    auto wire = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .engine = duct_noise_vtbl_dgram(), .engine_cfg = &cfg,
        .role = seal_role_responder, .framing = seal_framing_record });
    duct_do_if(!wire, return false);
    bool one_pdu = wire->tx_bound(wire, T_SPAN + 1u) == SIZE_MAX;
    duct_wire_destroy(wire);
    return one_pdu;
}

/** @brief The vtbl a suite tunes for the record framing is the one it tunes for
 *  the datagram framing: a record-framed wire is the datagram engine's. */
static bool s_record_tuned_dgram(void)
{
    duct_noise_suite_t suite = t_noise_suite(t_noise_ikpsk2, true);
    duct_seal_engine_vtbl_t as_record, as_dgram;
    duct_do_if(!duct_noise_vtbl_for_suite(&as_record, &suite, seal_framing_record, 0u, 0u)
               || !duct_noise_vtbl_for_suite(&as_dgram, &suite, seal_framing_datagram, 0u, 0u),
               return false);
    return as_record.create == as_dgram.create && as_record.unseal == as_dgram.unseal
        && as_record.pdu_hdr_size == as_dgram.pdu_hdr_size
        && as_record.pdu_overhead == as_dgram.pdu_overhead;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    t_noise_suites_init();
    t_noise_handshake_t pattern = argc > 1 && strcmp(argv[1], "xk") == 0 ? t_noise_xkpsk3
                                                                          : t_noise_ikpsk2;

    uint8_t srv_priv[duct_noise_key_size], srv_pub[duct_noise_key_size],
            cli_priv[duct_noise_key_size], cli_pub[duct_noise_key_size];
    if (!duct_noise_keypair_generate_for(duct_crypto_kex_ossl_x25519(),
            (duct_view_u8){ srv_priv, sizeof srv_priv },
            (duct_view_u8){ srv_pub, sizeof srv_pub }, (duct_view_u8){})
        || !duct_noise_keypair_generate_for(duct_crypto_kex_ossl_x25519(),
            (duct_view_u8){ cli_priv, sizeof cli_priv },
            (duct_view_u8){ cli_pub, sizeof cli_pub }, (duct_view_u8){})) {
        fprintf(stderr, "noise_record: keypair generation failed\n");
        return 1;
    }

    const duct_noise_static_slot_t srv_slot = {
        .priv = { srv_priv, sizeof srv_priv },
        .pub  = { srv_pub, sizeof srv_pub },
    };
    const duct_noise_static_slot_t cli_slot = {
        .priv       = { cli_priv, sizeof cli_priv },
        .pub        = { cli_pub, sizeof cli_pub },
        .remote_pub = { srv_pub, sizeof srv_pub },
    };
    duct_noise_cfg_t srv_cfg = { .n_static_slots = 1u, .static_slots = &srv_slot,
                                 .suite = t_noise_suite(pattern, true), .psk = t_noise_psk() },
                     cli_cfg = { .n_static_slots = 1u, .static_slots = &cli_slot,
                                 .suite = t_noise_suite(pattern, true), .psk = t_noise_psk() };

    const char *err = nullptr;
    duct_engine_t *io = nullptr;
    duct_proto_t *srv = nullptr, *cli = nullptr;
    pthread_t th;
    bool running = false;
    uint16_t port = 0u;
    char addr[64];

    if (!s_record_refused_right()) {
        err = "the record framing took an engine without datagram fitness, or a record bound a cleartext past one PDU";
        goto done;
    }
    if (!s_record_tuned_dgram()) {
        err = "a suite tuned for the record framing is not the datagram engine's";
        goto done;
    }

    io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    if (!io) {
        fprintf(stderr, "noise_record: io create failed\n");
        return 1;
    }

    srv = s_proto_make("noise-record-srv", seal_role_responder, &srv_cfg, s_srv_frame, nullptr);
    cli = s_proto_make("noise-record-cli", seal_role_initiator, &cli_cfg, s_cli_frame, s_cli_open);
    if (!srv || !cli) { err = "proto create failed"; goto done; }

    if (duct_io_listen(io, "127.0.0.1", &port, srv) != rc_ok) {
        err = "listen failed";
        goto done;
    }
    if (pthread_create(&th, nullptr, th_run, io) != 0) {
        err = "engine thread create failed";
        goto done;
    }
    running = true;

    snprintf(addr, sizeof addr, "127.0.0.1:%u", (unsigned)port);
    if (duct_io_connect(io, addr, cli, nullptr, x_tcp) != rc_ok) {
        err = "connect failed";
        goto done;
    }

    /* The sweep ends at the largest frame whose record the arena holds whole. */
    for (size_t n = 1u; n <= T_SPAN; ++n)
        if (cli->cfg.wire->tx_bound(cli->cfg.wire, n) <= duct_conn_tx_mat_cap)
            g_frames = (unsigned)((n - 1u) / T_STEP) + 1u;

    if (!th_wait_int(&g_cli_open, 1, 3000u)) { err = "client session never opened"; goto done; }
    if (!th_wait_int(&g_cli_frames, (int)g_frames, 20000u)) {
        snprintf(s_diag, sizeof s_diag, "client did not receive every echo: client %d, server %d, %s",
                 atomic_load(&g_cli_frames), atomic_load(&g_srv_frames), s_err ? s_err : "no mismatch");
        err = s_diag;
        goto done;
    }
    if (!th_wait_int(&g_srv_frames, (int)g_frames, 3000u)) {
        err = "server did not receive every frame"; goto done;
    }
    if (s_err) { err = s_err; goto done; }

done:
    if (io) {
        duct_engine_stop(io);
        if (running)
            pthread_join(th, nullptr);
        duct_engine_destroy(io);
    }
    duct_proto_destroy(cli);
    duct_proto_destroy(srv);

    if (err) {
        fprintf(stderr, "noise_record: %s\n", err);
        return 1;
    }
    printf("noise_record: OK (%s, datagram noise behind record lengths on a stream, "
           "%u frames both directions, initiator prefix)\n",
           pattern == t_noise_xkpsk3 ? "XKpsk3" : "IKpsk2", g_frames);
    return 0;
}
