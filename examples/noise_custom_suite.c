/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/**
 * @file noise_custom_suite.c
 * @brief Production-oriented custom Noise suite preset over the public DuctIO API.
 *
 * Demonstrates where custom crypto suites belong: on the application/protocol side,
 * assembled from public descriptors (`duct_crypto_ossl.h` + `duct_noise.h`) and bound
 * through `duct_noise_vtbl_for_suite` + `duct_wire_create_sealed`, with zero internal
 * headers (`duct_noise_internal.h` is not included).
 *
 * Protocol profile built here:
 * - Slots: [0] ephemeral X25519, [1] static X25519 (`fl_nslot_static | fl_nslot_pre_resp`)
 * - Minimal 2-message mutually authenticated bytecode (`CustomIKpsk2`)
 * - SHA-256 transcript + AES-256-GCM AEAD + ephemeral wire-key masking
 * - Responder admission via allowlist + `verify_peer` + per-peer `peer_psk` + `on_peer_auth`
 */

#include "duct.h"
#include "duct_crypto.h"
#include "duct_crypto_ossl.h"
#include "duct_noise.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uint8_t s_client_hello[] = "custom-v1";
static const char    s_ping_msg[]     = "ping-custom-noise";
static constexpr size_t s_hello_len   = sizeof s_client_hello - 1u;

typedef enum : unsigned {
    fl_done_none       = 0u,
    fl_done_srv_authed = 1u << 0,
    fl_done_cli_authed = 1u << 1,
    fl_done_echo_ok    = 1u << 2,
    fl_done_all        = fl_done_srv_authed | fl_done_cli_authed | fl_done_echo_ok,
} app_done_flags_t;

typedef struct {
    duct_engine_t      *io;
    const uint8_t      *expected_peer_pub;
    const uint8_t      *peer_psk;
    atomic_uint         done_mask;
    const char *volatile err;
} app_ctx_t;

typedef struct {
    app_ctx_t *app;
} session_state_t;

#define s_tokens_custom_ikpsk2(T)                                                                \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_dh, 0u, 1u) T(noise_op_static, 1u, fl_op_none)  \
    T(noise_op_dh, 1u, 1u) T(noise_op_msg_end, 0u, 0u)                                            \
    T(noise_op_ephem, 0u, fl_op_mix_key) T(noise_op_dh, 0u, 0u) T(noise_op_dh, 1u, 0u)            \
    T(noise_op_psk, 0u, fl_op_psk_dynamic) T(noise_op_msg_end, 0u, 0u)

/** @brief Application-owned Noise preset descriptor: minimal 2-message IKpsk2 on
 *  explicit KEX slots using SHA-256 + AES-256-GCM over length-prefixed PDUs. */
static duct_result_t s_custom_suite_init(duct_noise_slot_spec_t slots_out[static 2],
                                         duct_noise_resolved_t *resolved_out,
                                         duct_seal_engine_vtbl_t *vtbl_out)
{
    auto kex  = duct_crypto_kex_ossl_x25519();
    auto hash = duct_crypto_hash_ossl_sha256();
    auto aead = duct_crypto_aead_ossl_aes256gcm();
    duct_do_if(!kex || !hash || !aead, return rc_not_supported);

    DUCT_NOISE_DEFINE_HANDSHAKE(prog, "CustomIKpsk2", s_tokens_custom_ikpsk2);
    static const uint8_t psk_lens[] = { 32u };

    slots_out[0] = (duct_noise_slot_spec_t){ .kex = kex, .flags = fl_nslot_none };
    slots_out[1] = (duct_noise_slot_spec_t){ .kex = kex, .flags = fl_nslot_static | fl_nslot_pre_resp };

    const duct_noise_suite_t suite = {
        .hash        = hash,
        .aead        = aead,
        .n_psk_slots = 1u,
        .psk_lens    = psk_lens,
        .fmt     = {
            .hs_codec  = duct_noise_hs_len2_be(),
            .tp_codec  = duct_noise_tp_len2_be_ctr8(),
            .mask_mode = noise_mask_ephemeral,
        },
        .n_slots = 2u,
        .slots   = slots_out,
        .prog       = &prog,
        .rekey_prog = &prog,
    };

    duct_noise_diag_t diag = {};
    bool ok = duct_noise_resolve_suite_diag(resolved_out, &suite, seal_framing_stream, &diag);
    duct_do_if(!ok, return diag.code != rc_ok ? diag.code : rc_invalid_arg);
    return duct_noise_vtbl_for_resolved(vtbl_out, resolved_out, seal_framing_stream, 0u, s_hello_len)
         ? rc_ok : rc_invalid_arg;
}

#undef s_tokens_custom_ikpsk2

static bool s_verify_peer(void *ctx, duct_view_cu8 peer_pub)
{
    auto app = (const app_ctx_t *)ctx;
    return peer_pub.size == duct_noise_key_size
        && duct_ct_equal(peer_pub.data, app->expected_peer_pub, duct_noise_key_size);
}

static bool s_peer_psk(void *ctx, [[maybe_unused]] uint8_t psk_slot,
                       duct_view_cu8 peer_pub, duct_view_cu8 hello, duct_view_u8 out_psk)
{
    auto app = (const app_ctx_t *)ctx;
    bool peer_ok  = peer_pub.size == duct_noise_key_size
                 && duct_ct_equal(peer_pub.data, app->expected_peer_pub, duct_noise_key_size);
    bool hello_ok = hello.size >= s_hello_len
                 && duct_ct_equal(hello.data, s_client_hello, s_hello_len);
    duct_do_if(!peer_ok || !hello_ok || out_psk.size != duct_noise_key_size, return false);
    memcpy(out_psk.data, app->peer_psk, duct_noise_key_size);
    return true;
}

static void s_srv_peer_auth([[maybe_unused]] duct_session_t *s,
                            [[maybe_unused]] duct_conn_id_t conn_id,
                            duct_view_u8 identity,
                            [[maybe_unused]] duct_response_t *out,
                            void *proto_state)
{
    auto st = (const session_state_t *)proto_state;
    auto app = st->app;
    if (identity.size == duct_noise_key_size + s_hello_len
        && duct_ct_equal(identity.data, app->expected_peer_pub, duct_noise_key_size)
        && duct_ct_equal(identity.data + duct_noise_key_size, s_client_hello, s_hello_len))
        atomic_fetch_or_explicit(&app->done_mask, fl_done_srv_authed, memory_order_release);
}

static void s_cli_peer_auth([[maybe_unused]] duct_session_t *s,
                            [[maybe_unused]] duct_conn_id_t conn_id,
                            duct_view_u8 identity,
                            [[maybe_unused]] duct_response_t *out,
                            void *proto_state)
{
    auto st = (const session_state_t *)proto_state;
    auto app = st->app;
    if (identity.size == duct_noise_key_size)
        atomic_fetch_or_explicit(&app->done_mask, fl_done_cli_authed, memory_order_release);
}

static duct_result_t s_create_app_state([[maybe_unused]] duct_session_t *s, void *ctx, void **out)
{
    auto st = duct_new(session_state_t);
    duct_do_if(!st, return rc_no_memory);
    st->app = (app_ctx_t *)ctx;
    *out = st;
    return rc_ok;
}

static void s_destroy_app_state([[maybe_unused]] duct_session_t *s,
                                [[maybe_unused]] void *ctx, void *state)
{
    duct_del(state);
}

static duct_result_t s_srv_on_frame([[maybe_unused]] duct_session_t *s,
                                    [[maybe_unused]] duct_conn_id_t conn_id,
                                    const duct_frame_t *frame,
                                    duct_response_t *out,
                                    [[maybe_unused]] void *proto_state)
{
    duct_response_echo(out, frame);
    return rc_ok;
}

static duct_result_t s_cli_on_open([[maybe_unused]] duct_session_t *s,
                                   [[maybe_unused]] duct_handle_t tok,
                                   [[maybe_unused]] void *user_ctx,
                                   duct_response_t *out,
                                   [[maybe_unused]] void *proto_state)
{
    /* Buffered transparently by the sealed wire until the 2-msg handshake completes. */
    out->payload = duct_view_bytes((duct_view_cc){ s_ping_msg, sizeof s_ping_msg - 1u });
    out->flags = fl_send_static;
    return rc_ok;
}

static duct_result_t s_cli_on_frame([[maybe_unused]] duct_session_t *s,
                                    [[maybe_unused]] duct_conn_id_t conn_id,
                                    const duct_frame_t *frame,
                                    [[maybe_unused]] duct_response_t *out,
                                    void *proto_state)
{
    auto app = ((const session_state_t *)proto_state)->app;
    size_t want = sizeof s_ping_msg - 1u;
    if (frame->payload.size == want && memcmp(frame->payload.data, s_ping_msg, want) == 0)
        atomic_fetch_or_explicit(&app->done_mask, fl_done_echo_ok, memory_order_release);
    else
        app->err = "echo payload mismatch";
    duct_engine_request_stop(app->io);
    return rc_ok;
}

static duct_result_t s_on_error(duct_session_t *s,
                                duct_result_t error,
                                [[maybe_unused]] duct_response_t *out,
                                void *proto_state)
{
    /* rc_again fires when TX parks (e.g. first app payload staged before the
     * Noise handshake finishes); the runtime retries once keys settle. */
    if (error == rc_again || error == rc_frame_too_large)
        return rc_ok;
    app_ctx_t *app = s ? (proto_state ? ((const session_state_t *)proto_state)->app : nullptr)
                       : (app_ctx_t *)proto_state;
    if (app) {
        if (!app->err)
            app->err = "transport/handshake error";
        duct_engine_request_stop(app->io);
    }
    return rc_ok;
}

static duct_proto_t *s_make_proto(const char *name,
                                  const duct_seal_engine_vtbl_t *vtbl,
                                  duct_noise_cfg_t *cfg,
                                  duct_seal_role_t role,
                                  app_ctx_t *app,
                                  duct_frame_fn on_frame,
                                  duct_session_open_fn on_open,
                                  duct_peer_auth_fn on_auth)
{
    auto wire = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .engine     = vtbl,
        .engine_cfg = cfg,
        .role       = role,
        .framing    = seal_framing_stream,
    });
    duct_do_if(!wire, return nullptr);

    auto proto = duct_proto_create(&(duct_proto_cfg_t){
        .name             = name,
        .wire             = wire,
        .on_frame         = on_frame,
        .create_state     = s_create_app_state,
        .destroy_state    = s_destroy_app_state,
        .create_state_ctx = app,
        .on_session_open  = on_open,
        .on_error         = s_on_error,
        .on_peer_auth     = on_auth,
    });
    if (!proto) {
        duct_wire_destroy(wire);
        return nullptr;
    }
    proto->owned_wire = wire;
    return proto;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);

    duct_noise_slot_spec_t slots[2] = {};
    duct_noise_resolved_t  resolved = {};
    duct_seal_engine_vtbl_t vtbl    = {};
    if (s_custom_suite_init(slots, &resolved, &vtbl) != rc_ok) {
        fprintf(stderr, "noise_custom_suite: suite/vtbl init failed\n");
        return 1;
    }

    uint8_t srv_priv[duct_noise_key_size] = {}, srv_pub[duct_noise_key_size] = {};
    uint8_t cli_priv[duct_noise_key_size] = {}, cli_pub[duct_noise_key_size] = {};
    uint8_t psk[duct_noise_key_size] = {};
    uint8_t wire_key[duct_noise_key_size] = {};
    if (!duct_noise_keypair_generate_for(nullptr,
            (duct_view_u8){ srv_priv, sizeof srv_priv }, (duct_view_u8){ srv_pub, sizeof srv_pub }, (duct_view_u8){})
        || !duct_noise_keypair_generate_for(nullptr,
            (duct_view_u8){ cli_priv, sizeof cli_priv }, (duct_view_u8){ cli_pub, sizeof cli_pub }, (duct_view_u8){})
        || !duct_random_bytes(psk, sizeof psk)
        || !duct_random_bytes(wire_key, sizeof wire_key)) {
        fprintf(stderr, "noise_custom_suite: key generation failed\n");
        return 1;
    }

    app_ctx_t app = {
        .expected_peer_pub = cli_pub,
        .peer_psk          = psk,
    };

    const duct_noise_static_slot_t srv_slot = {
        .priv = { srv_priv, sizeof srv_priv },
        .pub  = { srv_pub, sizeof srv_pub },
    };
    const duct_noise_static_slot_t cli_slot = {
        .priv       = { cli_priv, sizeof cli_priv },
        .pub        = { cli_pub, sizeof cli_pub },
        .remote_pub = { srv_pub, sizeof srv_pub },
    };

    duct_noise_cfg_t srv_cfg = {
        .n_static_slots = 1u,
        .static_slots   = &srv_slot,
        .wire_key       = { wire_key, sizeof wire_key },
        .allowed        = cli_pub,
        .n_allowed      = 1u,
        .verify_peer    = s_verify_peer,
        .peer_psk       = s_peer_psk,
        .verify_ctx     = &app,
        .hello          = { .size = s_hello_len },
        .resolved       = &resolved,
    };

    duct_noise_cfg_t cli_cfg = {
        .n_static_slots = 1u,
        .static_slots   = &cli_slot,
        .psk            = { psk, sizeof psk },
        .wire_key       = { wire_key, sizeof wire_key },
        .hello          = { s_client_hello, s_hello_len },
        .resolved       = &resolved,
    };

    duct_engine_t *io  = nullptr;
    duct_proto_t  *srv = nullptr;
    duct_proto_t  *cli = nullptr;
    const char    *err = nullptr;
    uint16_t       port = 0u;

    io = duct_engine_launch(&(duct_engine_cfg_t){
        .io_threads           = 1u,
        .workers              = 1u,
        .seal_key_lifetime_ms = 60000u,
    });
    if (!io) { err = "engine launch failed"; goto cleanup; }
    app.io = io;

    srv = s_make_proto("custom-noise-srv", &vtbl, &srv_cfg, seal_role_responder,
                       &app, s_srv_on_frame, nullptr, s_srv_peer_auth);
    cli = s_make_proto("custom-noise-cli", &vtbl, &cli_cfg, seal_role_initiator,
                       &app, s_cli_on_frame, s_cli_on_open, s_cli_peer_auth);
    if (!srv || !cli) { err = "protocol setup failed"; goto cleanup; }

    if (duct_io_listen(io, "127.0.0.1", &port, srv) != rc_ok) {
        err = "listen failed";
        goto cleanup;
    }

    char addr[64];
    snprintf(addr, sizeof addr, "127.0.0.1:%u", (unsigned)port);
    if (duct_io_connect(io, addr, cli, &app, x_tcp) != rc_ok) {
        err = "connect failed";
        goto cleanup;
    }

    duct_engine_wait(io);
    if (app.err)
        err = app.err;
    else if ((atomic_load_explicit(&app.done_mask, memory_order_acquire) & fl_done_all) != fl_done_all)
        err = "handshake or echo incomplete";

cleanup:
    duct_engine_destroy(io);
    duct_proto_destroy(cli);
    duct_proto_destroy(srv);
    duct_secure_zero(&cli_cfg, sizeof cli_cfg);
    duct_secure_zero(&srv_cfg, sizeof srv_cfg);
    duct_secure_zero(srv_priv, sizeof srv_priv);
    duct_secure_zero(srv_pub, sizeof srv_pub);
    duct_secure_zero(cli_priv, sizeof cli_priv);
    duct_secure_zero(cli_pub, sizeof cli_pub);
    duct_secure_zero(psk, sizeof psk);
    duct_secure_zero(wire_key, sizeof wire_key);

    if (err) {
        fprintf(stderr, "noise_custom_suite: FAILED (%s)\n", err);
        return 1;
    }
    printf("noise_custom_suite: OK (CustomIKpsk2_25519_AESGCM_SHA256, masked e, "
           "allowlist+peer_psk, authenticated echo)\n");
    return 0;
}
