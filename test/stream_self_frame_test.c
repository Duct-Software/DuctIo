/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#include "duct.h"
#include "duct_tls.h"
#include "duct_noise.h"
#include "duct_stream_framer.h"
#include "duct_crypto.h"
#include "test_helpers.h"
#include "noise_test_suites.h"

#if DUCT_TEST_WITH_OPENSSL
    #include "duct_crypto_ossl.h"
#endif

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t key[32];
} toy_aead_ctx_t;

static bool s_toy_aead_init([[maybe_unused]] void *prov_ctx, void *ctx,
                            duct_view_cu8 key, [[maybe_unused]] duct_aead_dir_t dir)
{
    duct_do_if(!ctx || !key.data || key.size < 32u, return false);
    memcpy(((toy_aead_ctx_t *)ctx)->key, key.data, 32u);
    return true;
}

static void s_toy_aead_fini([[maybe_unused]] void *prov_ctx, void *ctx)
{
    if (ctx)
        duct_secure_zero(ctx, sizeof(toy_aead_ctx_t));
}

static void s_toy_keystream(const uint8_t key[static 32], const uint8_t nonce[static 12],
                            uint32_t ctr, uint8_t block[static 32])
{
    uint8_t msg[16];
    memcpy(msg, nonce, 12u);
    msg[12] = (uint8_t)ctr;
    msg[13] = (uint8_t)(ctr >> 8u);
    msg[14] = (uint8_t)(ctr >> 16u);
    msg[15] = (uint8_t)(ctr >> 24u);
    duct_discard duct_hmac_sha256((duct_view_cu8){ key, 32u }, (duct_view_cu8){ msg, sizeof msg },
                                  (duct_view_u8){ block, 32u });
}

static void s_toy_tag(const uint8_t key[static 32], const uint8_t nonce[static 12],
                      duct_view_cu8 ad, const uint8_t *ct, size_t ct_len,
                      uint8_t out_tag[static 16])
{
    uint8_t tag_key[32];
    s_toy_keystream(key, nonce, 0u, tag_key);
    size_t total = ad.size + ct_len + 8u;
    uint8_t *tmp = malloc(total ? total : 1u);
    if (!tmp)
        abort();
    size_t p = 0u;
    if (ad.size) {
        memcpy(tmp + p, ad.data, ad.size);
        p += ad.size;
    }
    if (ct_len) {
        memcpy(tmp + p, ct, ct_len);
        p += ct_len;
    }
    uint64_t l = (uint64_t)ad.size ^ ((uint64_t)ct_len << 32u);
    for (unsigned i = 0u; i < 8u; ++i)
        tmp[p++] = (uint8_t)(l >> (8u * i));
    uint8_t full[32];
    duct_discard duct_hmac_sha256((duct_view_cu8){ tag_key, 32u }, (duct_view_cu8){ tmp, p },
                                  (duct_view_u8){ full, sizeof full });
    memcpy(out_tag, full, 16u);
    free(tmp);
}

static bool s_toy_seal([[maybe_unused]] void *prov_ctx, void *ctx, duct_view_cu8 nonce,
                       duct_view_cu8 ad, const duct_view_u8 *spans, size_t n_spans,
                       duct_view_u8 out_ct_and_tag)
{
    duct_do_if(!ctx || !nonce.data || nonce.size < 12u || !out_ct_and_tag.data, return false);
    auto k = ((const toy_aead_ctx_t *)ctx)->key;
    size_t off = 0u;
    uint32_t blk_ctr = 1u;
    uint8_t ks[32];
    size_t ks_pos = 32u;
    for (size_t i = 0u; i < n_spans; ++i) {
        duct_do_if(off + spans[i].size + 16u > out_ct_and_tag.size, return false);
        auto s = (const uint8_t *)spans[i].data;
        for (size_t j = 0u; j < spans[i].size; ++j) {
            if (ks_pos == 32u) {
                s_toy_keystream(k, nonce.data, blk_ctr++, ks);
                ks_pos = 0u;
            }
            out_ct_and_tag.data[off++] = s[j] ^ ks[ks_pos++];
        }
    }
    duct_do_if(off + 16u > out_ct_and_tag.size, return false);
    s_toy_tag(k, nonce.data, ad, out_ct_and_tag.data, off, out_ct_and_tag.data + off);
    return true;
}

static bool s_toy_open([[maybe_unused]] void *prov_ctx, void *ctx, duct_view_cu8 nonce,
                       duct_view_cu8 ad, duct_view_cu8 ct_and_tag, duct_view_u8 out_pt)
{
    duct_do_if(!ctx || !nonce.data || nonce.size < 12u || ct_and_tag.size < 16u, return false);
    auto k = ((const toy_aead_ctx_t *)ctx)->key;
    size_t ct_len = ct_and_tag.size - 16u;
    duct_do_if(ct_len && (!out_pt.data || out_pt.size < ct_len), return false);
    auto in = (const uint8_t *)ct_and_tag.data;
    uint8_t want_tag[16];
    s_toy_tag(k, nonce.data, ad, in, ct_len, want_tag);
    if (!duct_ct_equal(want_tag, in + ct_len, 16u))
        return false;
    uint32_t blk_ctr = 1u;
    uint8_t ks[32];
    size_t ks_pos = 32u;
    for (size_t j = 0u; j < ct_len; ++j) {
        if (ks_pos == 32u) {
            s_toy_keystream(k, nonce.data, blk_ctr++, ks);
            ks_pos = 0u;
        }
        out_pt.data[j] = in[j] ^ ks[ks_pos++];
    }
    return true;
}

static bool s_toy_dh_from_priv([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                               duct_view_u8 pub, duct_view_u8 wire_pub)
{
    duct_do_if(!priv.data || priv.size < 32u || !pub.data || pub.size < 32u
               || (wire_pub.data && wire_pub.size < 32u), return false);
    uint8_t tag = 0x5au;
    duct_discard duct_hmac_sha256((duct_view_cu8){ priv.data, 32u }, (duct_view_cu8){ &tag, 1u },
                                  (duct_view_u8){ pub.data, 32u });
    if (wire_pub.data)
        memcpy(wire_pub.data, pub.data, 32u);
    return true;
}

static bool s_toy_dh_keygen(void *ctx, duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wire_pub)
{
    duct_do_if(!priv.data || priv.size < 32u, return false);
    if (!duct_random_bytes(priv.data, 32u))
        return false;
    return s_toy_dh_from_priv(ctx, (duct_view_cu8){ priv.data, 32u }, pub, wire_pub);
}

static bool s_toy_dh([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                     duct_view_cu8 own_wire_pub, duct_view_cu8 peer_wire_pub,
                     duct_view_u8 out_ss)
{
    duct_do_if(!priv.data || priv.size < 32u || !own_wire_pub.data || own_wire_pub.size < 32u
               || !peer_wire_pub.data || peer_wire_pub.size < 32u || !out_ss.data || out_ss.size < 32u,
               return false);
    uint8_t buf[64];
    int cmp = memcmp(own_wire_pub.data, peer_wire_pub.data, 32u);
    const uint8_t *a = cmp <= 0 ? own_wire_pub.data : peer_wire_pub.data;
    const uint8_t *b = cmp <= 0 ? peer_wire_pub.data : own_wire_pub.data;
    memcpy(buf, a, 32u);
    memcpy(buf + 32u, b, 32u);
    static const char key_lbl[] = "toy-dh";
    duct_discard duct_hmac_sha256((duct_view_cu8){ (const uint8_t *)key_lbl, sizeof key_lbl - 1u },
                                  (duct_view_cu8){ buf, sizeof buf }, (duct_view_u8){ out_ss.data, 32u });
    return true;
}

static const duct_crypto_aead_t s_toy_aead = {
    .name      = "ToyChaCha",
    .ctx_size  = sizeof(toy_aead_ctx_t),
    .key_len   = 32u,
    .nonce_len = 12u,
    .tag_len   = 16u,
    .nonce_fmt = nonce_le64_tail,
    .init      = s_toy_aead_init,
    .fini      = s_toy_aead_fini,
    .seal      = s_toy_seal,
    .open      = s_toy_open,
};

static const duct_crypto_kex_t s_toy_kex = {
    .name         = "ToyDH",
    .kind         = kex_dh,
    .ss_len       = 32u,
    .priv_len     = 32u,
    .pub_len      = 32u,
    .wire_pub_len = 32u,
    .keygen       = s_toy_dh_keygen,
    .from_priv    = s_toy_dh_from_priv,
    .dh           = s_toy_dh,
};

typedef struct {
    duct_unseal_ctx_t base;
    uint8_t           tx[65536];
    size_t            tx_len;
    uint8_t           ct[65536];
    size_t            ct_len;
    size_t            msg_lens[64];
    size_t            n_msgs;
} mock_port_t;

static void *s_mock_reserve(duct_unseal_ctx_t *self, size_t *out_cap)
{
    auto m = DUCT_CAST(mock_port_t, base, self);
    *out_cap = sizeof m->ct - m->ct_len;
    return m->ct + m->ct_len;
}

static bool s_mock_commit(duct_unseal_ctx_t *self, size_t len)
{
    auto m = DUCT_CAST(mock_port_t, base, self);
    if (len == 0u)
        return true;
    if (len > sizeof m->ct - m->ct_len || m->n_msgs >= 64u)
        return false;
    m->msg_lens[m->n_msgs++] = len;
    m->ct_len += len;
    return true;
}

static bool s_mock_tx_append(duct_unseal_ctx_t *self, duct_view_u8 bytes)
{
    auto m = DUCT_CAST(mock_port_t, base, self);
    if (bytes.size > sizeof m->tx - m->tx_len)
        return false;
    memcpy(m->tx + m->tx_len, bytes.data, bytes.size);
    m->tx_len += bytes.size;
    return true;
}

static void s_mock_reset(mock_port_t *m)
{
    m->tx_len = 0u;
    m->ct_len = 0u;
    m->n_msgs = 0u;
    m->base = (duct_unseal_ctx_t){
        .reserve   = s_mock_reserve,
        .commit    = s_mock_commit,
        .tx_append = s_mock_tx_append,
    };
}

static const char *s_test_framer_basic(void)
{
    auto f = duct_stream_framer_create(64u, true);
    if (!f)
        return "framer create failed";
    const uint8_t sample[10] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    const uint8_t *out = nullptr;
    size_t took = duct_stream_framer_take(f, (duct_view_cu8){ sample, sizeof sample }, 6u, &out);
    if (took != 6u || out != sample || duct_stream_framer_have(f) != 0u) {
        duct_stream_framer_destroy(f);
        return "zero-copy take failed";
    }
    for (size_t i = 0u; i < 9u; ++i) {
        took = duct_stream_framer_take(f, (duct_view_cu8){ sample + i, 1u }, 10u, &out);
        if (took != 1u || out != nullptr || duct_stream_framer_have(f) != i + 1u) {
            duct_stream_framer_destroy(f);
            return "partial take mismatched";
        }
    }
    took = duct_stream_framer_take(f, (duct_view_cu8){ sample + 9u, 1u }, 10u, &out);
    if (took != 1u || !out || memcmp(out, sample, 10u) != 0) {
        duct_stream_framer_destroy(f);
        return "final take failed";
    }
    duct_stream_framer_clear(f);
    if (duct_stream_framer_have(f) != 0u) {
        duct_stream_framer_destroy(f);
        return "clear did not reset";
    }
    duct_stream_framer_destroy(f);
    return nullptr;
}

static const char *s_feed_all(const duct_seal_engine_vtbl_t *vt, duct_seal_engine_t *eng,
                              mock_port_t *port, const uint8_t *bytes, size_t len, size_t step)
{
    size_t off = 0u;
    while (off < len) {
        size_t chunk = len - off;
        if (step && chunk > step)
            chunk = step;
        port->base.stream_consumed = 0u;
        duct_result_t rc = vt->unseal(eng, (duct_view_u8){ (void *)(bytes + off), chunk }, &port->base);
        if (rc != rc_ok || port->base.stream_consumed == 0u || port->base.stream_consumed > chunk)
            return "unseal step failed";
        off += port->base.stream_consumed;
    }
    return nullptr;
}

static const char *s_test_enc_len2_unit(const duct_crypto_hash_t *hash,
                                        const duct_crypto_aead_t *aead,
                                        const duct_crypto_kex_t *kex,
                                        bool with_kex_static)
{
    const duct_noise_slot_spec_t slots[2] = {
        duct_noise_slot_kex(kex, fl_nslot_none),
        duct_noise_slot_kex(kex, fl_nslot_static),
    };
    duct_noise_suite_t su = {
        .prog  = t_prog_nx(), .rekey_prog = t_prog_nx(),
        .n_slots = 2u, .slots = slots,
        .hash  = hash,
        .aead  = aead,
        .fmt   = {
            .hs_codec  = duct_noise_hs_len2_be(),
            .tp_codec  = duct_noise_tp_enc_len2_le(),
            .mask_mode = noise_mask_none,
        },
    };
    duct_seal_engine_vtbl_t vt;
    if (!t_vtbl_for_suite(&vt, &su, seal_framing_stream, 0u))
        return "vtbl_for_suite failed";
    if (!duct_has(vt.flags, fl_seal_stream_self_frame) || vt.pdu_hdr_size != 0u
        || vt.pdu_len != nullptr || vt.pdu_overhead != 2u + 2u * aead->tag_len)
        return "unexpected self-frame vtbl shape";

    uint8_t sp_priv[32], sp_pub[32], sp_wpub[32];
    if (with_kex_static && !kex->keygen(kex->ctx, (duct_view_u8){ sp_priv, sizeof sp_priv },
                                        (duct_view_u8){ sp_pub, sizeof sp_pub },
                                        (duct_view_u8){ sp_wpub, sizeof sp_wpub }))
        return "srv static keygen failed";

    const duct_noise_static_slot_t srv_slot = {
        .priv = { sp_priv, sizeof sp_priv },
        .pub  = { sp_wpub, sizeof sp_wpub },
    };
    duct_noise_cfg_t srv_cfg = {
        .suite          = su,
        .n_static_slots = with_kex_static ? 1u : 0u,
        .static_slots   = with_kex_static ? &srv_slot : nullptr,
    };
    duct_noise_cfg_t cli_cfg = { .suite = su };

    auto srv = vt.create(&vt, &srv_cfg, seal_role_responder);
    auto cli = vt.create(&vt, &cli_cfg, seal_role_initiator);
    if (!srv || !cli) {
        if (srv) vt.destroy(srv);
        if (cli) vt.destroy(cli);
        return "engine create failed";
    }

    static mock_port_t cp, sp;
    s_mock_reset(&cp);
    s_mock_reset(&sp);
    vt.start(cli, &cp.base);
    if (cp.tx_len == 0u) {
        vt.destroy(srv);
        vt.destroy(cli);
        return "start emitted nothing";
    }

    /* Fragment msg1 in 3-byte steps. */
    auto err = s_feed_all(&vt, srv, &sp, cp.tx, cp.tx_len, 3u);
    if (err || sp.tx_len == 0u) {
        vt.destroy(srv);
        vt.destroy(cli);
        return err ? err : "srv sent no msg2";
    }

    /* Fragment msg2 in 5-byte steps, then forward initiator confirm if emitted. */
    s_mock_reset(&cp);
    err = s_feed_all(&vt, cli, &cp, sp.tx, sp.tx_len, 5u);
    if (err || vt.peer_identity(cli).size != kex->wire_pub_len) {
        vt.destroy(srv);
        vt.destroy(cli);
        return err ? err : "cli missing peer identity";
    }
    if (cp.tx_len > 0u) {
        s_mock_reset(&sp);
        err = s_feed_all(&vt, srv, &sp, cp.tx, cp.tx_len, 7u);
        if (err) {
            vt.destroy(srv);
            vt.destroy(cli);
            return err;
        }
    }

    /* Seal three distinct messages into a single coalesced stream buffer. */
    static const uint8_t m1[] = "alpha";
    static const uint8_t m2[] = "bravo-charlie-delta-echo";
    static const uint8_t m3[] = "z";
    uint8_t wire[512];
    size_t wpos = 0u;
    const uint8_t *msgs[3] = { m1, m2, m3 };
    size_t mlens[3] = { sizeof m1 - 1u, sizeof m2 - 1u, sizeof m3 - 1u };
    uint8_t mutable_buf[64];
    for (unsigned i = 0u; i < 3u; ++i) {
        size_t need = vt.seal_size(cli, mlens[i]);
        if (need != mlens[i] + vt.pdu_overhead || wpos + need > sizeof wire) {
            vt.destroy(srv);
            vt.destroy(cli);
            return "seal_size mismatch";
        }
        memcpy(mutable_buf, msgs[i], mlens[i]);
        duct_view_u8 sv = { mutable_buf, mlens[i] };
        vt.seal(cli, &sv, 1u, (duct_view_u8){ wire + wpos, need });
        wpos += need;
    }

    /* Feed the coalesced stream using 7-byte chunks so reads split inside
       the 18B encrypted header and across PDU boundaries. */
    s_mock_reset(&sp);
    err = s_feed_all(&vt, srv, &sp, wire, wpos, 7u);
    if (err || sp.n_msgs != 3u) {
        vt.destroy(srv);
        vt.destroy(cli);
        return err ? err : "coalesced/split transport decrypt count mismatch";
    }
    if (sp.msg_lens[0] != mlens[0] || sp.msg_lens[1] != mlens[1] || sp.msg_lens[2] != mlens[2]
        || memcmp(sp.ct, m1, mlens[0]) != 0
        || memcmp(sp.ct + mlens[0], m2, mlens[1]) != 0
        || memcmp(sp.ct + mlens[0] + mlens[1], m3, mlens[2]) != 0) {
        vt.destroy(srv);
        vt.destroy(cli);
        return "coalesced cleartext content mismatch";
    }

    /* Tamper encrypted length header -> rc_invalid_arg. */
    uint8_t bad[128];
    size_t bneed = vt.seal_size(cli, mlens[0]);
    memcpy(mutable_buf, m1, mlens[0]);
    duct_view_u8 sv = { mutable_buf, mlens[0] };
    vt.seal(cli, &sv, 1u, (duct_view_u8){ bad, bneed });
    bad[4] ^= 0xffu;
    s_mock_reset(&sp);
    sp.base.stream_consumed = 0u;
    if (vt.unseal(srv, (duct_view_u8){ bad, bneed }, &sp.base) != rc_invalid_arg) {
        vt.destroy(srv);
        vt.destroy(cli);
        return "tampered enc length was not rejected";
    }

    vt.destroy(srv);
    vt.destroy(cli);
    return nullptr;
}

static atomic_int g_tcp_srv_rx = 0;
static atomic_int g_tcp_cli_rx = 0;
static const char *volatile g_tcp_err = nullptr;
static atomic_uint_fast64_t g_tcp_srv_hash = 0;

static uint64_t s_mix_hash(uint64_t h, const uint8_t *p, size_t n)
{
    for (size_t i = 0u; i < n; ++i)
        h = (h * UINT64_C(1099511628211)) ^ p[i];
    return h;
}

static duct_result_t
s_tcp_srv_frame([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_conn_id_t cid,
                const duct_frame_t *frame, duct_response_t *out,
                [[maybe_unused]] void *proto_state)
{
    uint64_t h = s_mix_hash(UINT64_C(14695981039346656037),
                            (const uint8_t *)frame->payload.data, frame->payload.size);
    atomic_fetch_xor_explicit(&g_tcp_srv_hash, h, memory_order_release);
    out->payload   = frame->payload;
    out->flags     = fl_send_copy;
    out->conn_id   = duct_conn_id_same;
    out->stream_id = duct_stream_id_same;
    atomic_fetch_add_explicit(&g_tcp_srv_rx, 1, memory_order_release);
    return rc_ok;
}

static atomic_bool g_tcp_done = false;
static uint64_t g_tcp_want_hash = 0;
static atomic_uint_fast64_t g_tcp_cli_hash = 0;
static duct_handle_t g_tcp_cli_tok;

static duct_result_t
s_tcp_cli_open([[maybe_unused]] duct_session_t *s, duct_handle_t tok,
               [[maybe_unused]] void *user_ctx, duct_response_t *out,
               [[maybe_unused]] void *proto_state)
{
    g_tcp_cli_tok = tok;
    static uint8_t first[] = "self-frame-tcp-one";
    out->payload = (duct_view_u8){ first, sizeof first - 1u };
    out->flags   = fl_send_copy;
    return rc_ok;
}

static duct_result_t
s_send_burst([[maybe_unused]] duct_session_t *s, duct_response_t *out, void *ctx)
{
    auto v = (const duct_view_u8 *)ctx;
    out->payload   = *v;
    out->flags     = fl_send_copy;
    out->conn_id   = duct_conn_id_same;
    out->stream_id = duct_stream_id_default;
    return rc_ok;
}

static duct_result_t
s_tcp_cli_frame([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_conn_id_t cid,
                const duct_frame_t *frame, [[maybe_unused]] duct_response_t *out,
                [[maybe_unused]] void *proto_state)
{
    uint64_t h = s_mix_hash(UINT64_C(14695981039346656037),
                            (const uint8_t *)frame->payload.data, frame->payload.size);
    atomic_fetch_xor_explicit(&g_tcp_cli_hash, h, memory_order_release);
    int n = atomic_fetch_add_explicit(&g_tcp_cli_rx, 1, memory_order_acq_rel) + 1;
    if (n == 5)
        atomic_store_explicit(&g_tcp_done, true, memory_order_release);
    return rc_ok;
}

static const char *s_test_live_tcp(const duct_crypto_hash_t *hash,
                                   const duct_crypto_aead_t *aead,
                                   const duct_crypto_kex_t *kex)
{
    atomic_store(&g_tcp_srv_rx, 0);
    atomic_store(&g_tcp_cli_rx, 0);
    atomic_store(&g_tcp_srv_hash, 0u);
    atomic_store(&g_tcp_cli_hash, 0u);
    atomic_store(&g_tcp_done, false);
    g_tcp_cli_tok = (duct_handle_t){};
    g_tcp_err = nullptr;

    const duct_noise_slot_spec_t slots[2] = {
        duct_noise_slot_kex(kex, fl_nslot_none),
        duct_noise_slot_kex(kex, fl_nslot_static),
    };
    duct_noise_suite_t su = {
        .prog    = t_prog_nx(), .rekey_prog = t_prog_nx(),
        .n_slots = 2u, .slots = slots,
        .hash    = hash,
        .aead    = aead,
        .fmt     = {
            .hs_codec  = duct_noise_hs_len2_be(),
            .tp_codec  = duct_noise_tp_enc_len2_le(),
            .mask_mode = noise_mask_none,
        },
    };
    duct_seal_engine_vtbl_t vt;
    if (!t_vtbl_for_suite(&vt, &su, seal_framing_stream, 0u))
        return "live tcp vtbl failed";

    uint8_t sp_priv[32], sp_pub[32], sp_wpub[32];
    if (!kex->keygen(kex->ctx, (duct_view_u8){ sp_priv, sizeof sp_priv },
                     (duct_view_u8){ sp_pub, sizeof sp_pub },
                     (duct_view_u8){ sp_wpub, sizeof sp_wpub }))
        return "live tcp keygen failed";

    const duct_noise_static_slot_t srv_slot = {
        .priv = { sp_priv, sizeof sp_priv },
        .pub  = { sp_wpub, sizeof sp_wpub },
    };
    duct_noise_cfg_t srv_cfg = {
        .suite          = su,
        .n_static_slots = 1u,
        .static_slots   = &srv_slot,
    };
    duct_noise_cfg_t cli_cfg = { .suite = su };

    auto srv_inner = duct_wire_create_length_prefix(duct_frame_ceiling);
    auto cli_inner = duct_wire_create_length_prefix(duct_frame_ceiling);
    if (!srv_inner || !cli_inner) {
        if (srv_inner) duct_wire_destroy(srv_inner);
        if (cli_inner) duct_wire_destroy(cli_inner);
        return "inner wire failed";
    }
    auto srv_wire = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .inner = srv_inner, .engine = &vt, .engine_cfg = &srv_cfg,
        .role = seal_role_responder, .framing = seal_framing_stream,
    });
    auto cli_wire = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .inner = cli_inner, .engine = &vt, .engine_cfg = &cli_cfg,
        .role = seal_role_initiator, .framing = seal_framing_stream,
    });
    if (!srv_wire || !cli_wire || srv_wire->on_parse != nullptr || cli_wire->on_parse != nullptr) {
        if (srv_wire) duct_wire_destroy(srv_wire);
        if (cli_wire) duct_wire_destroy(cli_wire);
        duct_wire_destroy(srv_inner);
        duct_wire_destroy(cli_inner);
        return "sealed self-frame wire invalid";
    }

    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    if (!io) {
        duct_wire_destroy(srv_wire);
        duct_wire_destroy(cli_wire);
        duct_wire_destroy(srv_inner);
        duct_wire_destroy(cli_inner);
        return "engine launch failed";
    }

    auto srv = duct_proto_create(&(duct_proto_cfg_t){
        .name = "self-frame-srv", .wire = srv_wire, .on_frame = s_tcp_srv_frame,
    });
    auto cli = duct_proto_create(&(duct_proto_cfg_t){
        .name = "self-frame-cli", .wire = cli_wire,
        .on_frame = s_tcp_cli_frame, .on_session_open = s_tcp_cli_open,
    });

    const char *err = nullptr;
    pthread_t th;
    bool running = false;
    uint16_t port = 0u;
    if (!srv || !cli || duct_io_listen(io, "127.0.0.1", &port, srv) != rc_ok) {
        err = "listen failed";
        goto done;
    }
    if (pthread_create(&th, nullptr, th_run, io) != 0) {
        err = "thread start failed";
        goto done;
    }
    running = true;

    char addr[64];
    snprintf(addr, sizeof addr, "127.0.0.1:%u", (unsigned)port);
    if (duct_io_connect(io, addr, cli, nullptr, x_tcp) != rc_ok) {
        err = "connect failed";
        goto done;
    }
    if (!th_wait_int(&g_tcp_cli_rx, 1, 5000u)) {
        err = "first self-frame roundtrip timed out";
        goto done;
    }

    uint8_t big[5000];
    for (size_t i = 0u; i < sizeof big; ++i)
        big[i] = (uint8_t)(i * 13u + 7u);
    static uint8_t m_a[] = "burst-a";
    static uint8_t m_b[] = "burst-b-second";
    static uint8_t m_c[] = "burst-c-third";
    static uint8_t first[] = "self-frame-tcp-one";

    g_tcp_want_hash = s_mix_hash(UINT64_C(14695981039346656037), first, sizeof first - 1u)
                    ^ s_mix_hash(UINT64_C(14695981039346656037), m_a, sizeof m_a - 1u)
                    ^ s_mix_hash(UINT64_C(14695981039346656037), m_b, sizeof m_b - 1u)
                    ^ s_mix_hash(UINT64_C(14695981039346656037), m_c, sizeof m_c - 1u)
                    ^ s_mix_hash(UINT64_C(14695981039346656037), big, sizeof big);

    duct_view_u8 burst[4] = {
        { m_a, sizeof m_a - 1u },
        { m_b, sizeof m_b - 1u },
        { m_c, sizeof m_c - 1u },
        { big, sizeof big },
    };
    for (unsigned i = 0u; i < 4u; ++i)
        duct_session_invoke(io, g_tcp_cli_tok, s_send_burst, &burst[i]);

    if (!th_wait_int(&g_tcp_cli_rx, 5, 5000u)) {
        err = "burst echoes timed out";
        goto done;
    }
    if (atomic_load(&g_tcp_srv_hash) != g_tcp_want_hash
        || atomic_load(&g_tcp_cli_hash) != g_tcp_want_hash) {
        err = "echo hash mismatch";
        goto done;
    }

done:
    duct_engine_stop(io);
    if (running)
        pthread_join(th, nullptr);
    duct_engine_destroy(io);
    if (srv) duct_proto_destroy(srv);
    if (cli) duct_proto_destroy(cli);
    duct_wire_destroy(srv_wire);
    duct_wire_destroy(cli_wire);
    duct_wire_destroy(srv_inner);
    duct_wire_destroy(cli_inner);
    return err;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    auto err = s_test_framer_basic();
    if (!err)
        err = s_test_enc_len2_unit(duct_crypto_hash_sha256_builtin(), &s_toy_aead, &s_toy_kex, true);
    if (!err)
        err = s_test_live_tcp(duct_crypto_hash_sha256_builtin(), &s_toy_aead, &s_toy_kex);
#if DUCT_TEST_WITH_OPENSSL
    if (!err)
        err = s_test_enc_len2_unit(duct_crypto_hash_ossl_sha256(),
                                   duct_crypto_aead_ossl_chachapoly(),
                                   duct_crypto_kex_ossl_x25519(), true);
    if (!err)
        err = s_test_live_tcp(duct_crypto_hash_ossl_sha256(),
                              duct_crypto_aead_ossl_chachapoly(),
                              duct_crypto_kex_ossl_x25519());
#endif
    if (err) {
        fprintf(stderr, "stream_self_frame: %s\n", err);
        return 1;
    }
    printf("stream_self_frame: OK (zero-copy framer, SV2 enc_len2_le, live TCP multi-PDU/split)\n");
    return 0;
}
