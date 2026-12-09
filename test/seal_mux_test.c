/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#include "duct_seal_mux.h"
#include "duct_core.h"

#if DUCT_TEST_WITH_NOISE
    #include "duct_noise.h"
    #include "duct_crypto_suite.h"
    #include "duct_dgram_frag.h"
#endif

#if DUCT_TEST_WITH_OPENSSL
    #include "duct_crypto_ossl.h"
    #include "duct_tls_openssl.h"
    #include <openssl/evp.h>
    #include <openssl/ssl.h>
    #include <openssl/x509.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noise_test_suites.h"

typedef struct {
    duct_unseal_ctx_t base;
    uint8_t           pkts[32][18000];
    size_t            pkt_len[32];
    unsigned          n_pkts;
    uint8_t           rx[18000];
    size_t            rx_len;
} mux_sink_t;

static bool s_sink_append(duct_unseal_ctx_t *ctx, duct_view_u8 bytes)
{
    auto s = DUCT_CAST(mux_sink_t, base, ctx);
    if (s->n_pkts >= 32u || bytes.size > sizeof s->pkts[0])
        return false;
    memcpy(s->pkts[s->n_pkts], bytes.data, bytes.size);
    s->pkt_len[s->n_pkts] = bytes.size;
    ++s->n_pkts;
    return true;
}

static void *s_sink_reserve(duct_unseal_ctx_t *ctx, size_t *out_cap)
{
    auto s = DUCT_CAST(mux_sink_t, base, ctx);
    *out_cap = sizeof s->rx;
    return s->rx;
}

static bool s_sink_commit(duct_unseal_ctx_t *ctx, size_t len)
{
    auto s = DUCT_CAST(mux_sink_t, base, ctx);
    if (len > sizeof s->rx)
        return false;
    s->rx_len = len;
    return true;
}

static void s_sink_reset(mux_sink_t *s, uint16_t ceiling)
{
    s->n_pkts = 0u;
    s->rx_len = 0u;
    s->base = (duct_unseal_ctx_t){
        .reserve         = s_sink_reserve,
        .commit          = s_sink_commit,
        .tx_append       = s_sink_append,
        .opening_ceiling = ceiling,
    };
}

/* Custom non-Noise crypto engines: 2B be16, 4B 'CX'+len stream, and dgram with large offer. */
typedef struct {
    struct duct_seal_engine base;
    uint8_t                 hdr_len;
    bool                    is_init;
    bool                    settled;
    bool                    defer_once;
    size_t                  offer_pad;
    uint8_t                 key[16];
    uint8_t                 last_m1[2048];
    size_t                  last_m1_len;
} cust_eng_t;

typedef struct {
    uint8_t  key[16];
    size_t   offer_pad;
    bool     defer_once;
} cust_cfg_t;

static size_t s_be16_len(duct_view_u8 hdr)
{
    auto h = (const uint8_t *)hdr.data;
    size_t body = duct_load_be16(h);
    return body == 0u ? 0u : 2u + body;
}

static size_t s_cx4_len(duct_view_u8 hdr)
{
    auto h = (const uint8_t *)hdr.data;
    if (h[0] != 'C' || h[1] != 'X')
        return 0u;
    size_t body = duct_load_be16(h + 2u);
    return body == 0u ? 0u : 4u + body;
}

static duct_seal_engine_t *s_cust_create(const duct_seal_engine_vtbl_t *self, void *cfg, duct_seal_role_t role)
{
    auto c = (const cust_cfg_t *)cfg;
    if (!c || !duct_seal_role_valid(role))
        return nullptr;
    auto e = duct_new(cust_eng_t);
    if (!e)
        return nullptr;
    e->base.vtbl = self;
    e->hdr_len    = (uint8_t)self->pdu_hdr_size;
    e->is_init    = role == seal_role_initiator;
    e->defer_once = !e->is_init && c->defer_once;
    e->offer_pad  = c->offer_pad;
    memcpy(e->key, c->key, sizeof e->key);
    return &e->base;
}

static void s_cust_destroy(duct_seal_engine_t *eng)
{
    auto e = DUCT_CAST(cust_eng_t, base, eng);
    duct_del(e);
}

static void s_cust_write_hdr(uint8_t hdr_len, uint8_t *dst, size_t body_len)
{
    if (hdr_len == 2u) {
        duct_store_be16(dst, (uint16_t)body_len);
    } else if (hdr_len == 4u) {
        dst[0] = 'C';
        dst[1] = 'X';
        duct_store_be16(dst + 2u, (uint16_t)body_len);
    }
}

static void s_cust_start(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(cust_eng_t, base, eng);
    if (!e->is_init || e->offer_pad + 8u > sizeof e->last_m1 - 4u)
        return;
    size_t body = 8u + e->offer_pad;
    size_t total = e->hdr_len + body;
    s_cust_write_hdr(e->hdr_len, e->last_m1, body);
    memcpy(e->last_m1 + e->hdr_len, "HELO", 4u);
    memset(e->last_m1 + e->hdr_len + 4u, 0x22, e->offer_pad);
    memcpy(e->last_m1 + e->hdr_len + 4u + e->offer_pad, e->key, 4u);
    e->last_m1_len = total;
    ctx->tx_append(ctx, (duct_view_u8){ .data = e->last_m1, .size = total });
}

static void s_cust_retry(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(cust_eng_t, base, eng);
    if (!e->settled && e->last_m1_len > 0u)
        ctx->tx_append(ctx, (duct_view_u8){ .data = e->last_m1, .size = e->last_m1_len });
}

static duct_result_t s_cust_unseal(duct_seal_engine_t *eng, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(cust_eng_t, base, eng);
    if (e->defer_once) {
        e->defer_once = false;
        ctx->tx_more = true;
        return rc_again;
    }
    if (pdu.size <= e->hdr_len)
        return rc_invalid_arg;
    auto body = (const uint8_t *)pdu.data + e->hdr_len;
    size_t blen = pdu.size - e->hdr_len;

    if (!e->settled) {
        if (!e->is_init) {
            if (blen < 8u || memcmp(body, "HELO", 4u) != 0 || memcmp(body + blen - 4u, e->key, 4u) != 0)
                return rc_invalid_arg;
            e->settled = true;
            uint8_t ack[16];
            s_cust_write_hdr(e->hdr_len, ack, 8u);
            memcpy(ack + e->hdr_len, "ACK!", 4u);
            memcpy(ack + e->hdr_len + 4u, e->key, 4u);
            return ctx->tx_append(ctx, (duct_view_u8){ ack, e->hdr_len + 8u }) ? rc_ok : rc_invalid_arg;
        }
        if (blen != 8u || memcmp(body, "ACK!", 4u) != 0 || memcmp(body + 4u, e->key, 4u) != 0)
            return rc_invalid_arg;
        e->settled = true;
        return rc_ok;
    }

    if (blen < 1u)
        return rc_invalid_arg;
    size_t pt_len = blen - 1u;
    size_t cap = 0u;
    auto out = (uint8_t *)ctx->reserve(ctx, &cap);
    if (!out || pt_len > cap || body[pt_len] != (e->key[0] ^ 0x5au))
        return rc_invalid_arg;
    for (size_t i = 0u; i < pt_len; ++i)
        out[i] = body[i] ^ e->key[i % sizeof e->key];
    return ctx->commit(ctx, pt_len) ? rc_ok : rc_invalid_arg;
}

static size_t s_cust_unseal_size(duct_seal_engine_t *eng, duct_view_u8 pdu)
{
    auto e = DUCT_CAST(cust_eng_t, base, eng);
    if (!e->settled || pdu.size <= e->hdr_len + 1u)
        return 0u;
    return pdu.size - e->hdr_len - 1u;
}

static duct_view_u8 s_cust_peer_id(duct_seal_engine_t *eng)
{
    auto e = DUCT_CAST(cust_eng_t, base, eng);
    return e->settled ? (duct_view_u8){ e->key, 4u } : (duct_view_u8){};
}

static size_t s_cust_seal_size(duct_seal_engine_t *eng, size_t ct_len)
{
    auto e = DUCT_CAST(cust_eng_t, base, eng);
    return e->settled ? e->hdr_len + ct_len + 1u : 0u;
}

static duct_result_t s_cust_seal(duct_seal_engine_t *eng, const duct_view_u8 *spans, size_t n_spans, duct_view_u8 dst)
{
    auto e = DUCT_CAST(cust_eng_t, base, eng);
    size_t ct = 0u;
    for (size_t i = 0u; i < n_spans; ++i)
        ct += spans[i].size;
    auto p = dst.data;
    if (!p)
        return rc_invalid_arg;
    s_cust_write_hdr(e->hdr_len, p, ct + 1u);
    size_t off = 0u;
    for (size_t s = 0u; s < n_spans; ++s) {
        auto sp = (const uint8_t *)spans[s].data;
        for (size_t i = 0u; i < spans[s].size; ++i, ++off)
            p[e->hdr_len + off] = sp[i] ^ e->key[off % sizeof e->key];
    }
    p[e->hdr_len + off] = (uint8_t)(e->key[0] ^ 0x5au);
    return rc_ok;
}

static const duct_seal_engine_vtbl_t s_cust_be16_vtbl = {
    .create = s_cust_create, .destroy = s_cust_destroy, .unseal = s_cust_unseal,
    .unseal_size = s_cust_unseal_size, .peer_identity = s_cust_peer_id,
    .pdu_overhead = 1u, .pdu_hdr_size = 2u, .pdu_len = s_be16_len,
    .pdu_ct_max = duct_seal_pdu_ct_max, .engine_hs_budget = 256u,
    .seal_size = s_cust_seal_size, .seal = s_cust_seal, .start = s_cust_start,
    .name = "cust-be16",
};

static const duct_seal_engine_vtbl_t s_cust_cx4_vtbl = {
    .create = s_cust_create, .destroy = s_cust_destroy, .unseal = s_cust_unseal,
    .unseal_size = s_cust_unseal_size, .peer_identity = s_cust_peer_id,
    .pdu_overhead = 3u, .pdu_hdr_size = 4u, .pdu_len = s_cx4_len,
    .pdu_ct_max = duct_seal_pdu_ct_max, .engine_hs_budget = 256u,
    .seal_size = s_cust_seal_size, .seal = s_cust_seal, .start = s_cust_start,
    .name = "cust-cx4",
};

static const duct_seal_engine_vtbl_t s_cust_dgram_vtbl = {
    .create = s_cust_create, .destroy = s_cust_destroy, .unseal = s_cust_unseal,
    .unseal_size = s_cust_unseal_size, .peer_identity = s_cust_peer_id,
    .pdu_overhead = 1u, .pdu_hdr_size = 0u,
    .pdu_ct_max = duct_seal_pdu_ct_max, .engine_hs_budget = 2048u,
    .flags = fl_seal_dgram_ok,
    .seal_size = s_cust_seal_size, .seal = s_cust_seal, .start = s_cust_start,
    .retry = s_cust_retry,
    .name = "cust-dgram",
};

static const duct_seal_engine_vtbl_t s_cust_sf_vtbl = {
    .create = s_cust_create, .destroy = s_cust_destroy, .unseal = s_cust_unseal,
    .unseal_size = s_cust_unseal_size, .peer_identity = s_cust_peer_id,
    .pdu_overhead = 1u, .pdu_hdr_size = 0u,
    .pdu_ct_max = duct_seal_pdu_ct_max, .engine_hs_budget = 256u,
    .flags = fl_seal_stream_self_frame,
    .seal_size = s_cust_seal_size, .seal = s_cust_seal, .start = s_cust_start,
    .name = "cust-sf",
};

static const char *s_drive_mux(const duct_seal_engine_vtbl_t *mvt,
                               const duct_seal_mux_cfg_t *srv_cfg,
                               const duct_seal_mux_cfg_t *cli_cfg,
                               uint16_t ceil, bool dgram_drop_first, bool check_rekey_fatal,
                               bool check_peer_id)
{
    auto srv = mvt->create(mvt, (void *)srv_cfg, seal_role_responder);
    auto cli = mvt->create(mvt, (void *)cli_cfg, seal_role_initiator);
    if (!srv || !cli) {
        if (srv) mvt->destroy(srv);
        if (cli) mvt->destroy(cli);
        return "mux create failed";
    }

    static mux_sink_t cs, ss;
    s_sink_reset(&cs, ceil);
    s_sink_reset(&ss, ceil);
    mvt->start(cli, &cs.base);
    if (cs.n_pkts == 0u) {
        mvt->destroy(srv); mvt->destroy(cli);
        return "start produced nothing";
    }

    if (dgram_drop_first && cs.n_pkts > 2u) {
        /* Test mux retry() re-prepending mux_hdr + dgram frag recovery after dropping packet 0. */
        s_sink_reset(&cs, ceil);
        mvt->retry(cli, &cs.base);
        if (cs.n_pkts < 2u) {
            mvt->destroy(srv); mvt->destroy(cli);
            return "dgram mux retry produced no fragments";
        }
        for (unsigned p = 1u; p < cs.n_pkts; ++p)
            if (mvt->unseal(srv, (duct_view_u8){ cs.pkts[p], cs.pkt_len[p] }, &ss.base) != rc_ok) {
                mvt->destroy(srv); mvt->destroy(cli);
                return "srv dgram parity recovery failed";
            }
    } else {
        for (unsigned round = 0u; round < 6u && (cs.n_pkts > 0u || ss.n_pkts > 0u); ++round) {
            for (unsigned p = 0u; p < cs.n_pkts; ++p)
                if (mvt->unseal(srv, (duct_view_u8){ cs.pkts[p], cs.pkt_len[p] }, &ss.base) != rc_ok) {
                    mvt->destroy(srv); mvt->destroy(cli);
                    return "srv unseal failed";
                }
            cs.n_pkts = 0u;
            for (unsigned p = 0u; p < ss.n_pkts; ++p)
                if (mvt->unseal(cli, (duct_view_u8){ ss.pkts[p], ss.pkt_len[p] }, &cs.base) != rc_ok) {
                    mvt->destroy(srv); mvt->destroy(cli);
                    return "cli unseal failed";
                }
            ss.n_pkts = 0u;
        }
    }
    if (ss.n_pkts > 0u) {
        for (unsigned p = 0u; p < ss.n_pkts; ++p)
            if (mvt->unseal(cli, (duct_view_u8){ ss.pkts[p], ss.pkt_len[p] }, &cs.base) != rc_ok) {
                mvt->destroy(srv); mvt->destroy(cli);
                return "cli final unseal failed";
            }
    }

    if (check_rekey_fatal && mvt->rekey(cli, &cs.base) != rc_fatal) {
        mvt->destroy(srv); mvt->destroy(cli);
        return "rekey on engine without rekey hook did not return rc_fatal";
    }

    uint8_t msg[] = "heterogeneous-mux-payload";
    size_t sz = mvt->seal_size(cli, sizeof msg);
    if (sz == 0u) {
        mvt->destroy(srv); mvt->destroy(cli);
        return "seal_size 0 after handshake";
    }
    uint8_t sealed[256];
    duct_view_u8 sp = { msg, sizeof msg };
    mvt->seal(cli, &sp, 1u, (duct_view_u8){ sealed, sz });
    size_t got_usz = mvt->unseal_size(srv, (duct_view_u8){ sealed, sz });
    if (got_usz != sizeof msg && (check_peer_id || got_usz != 0u)) {
        mvt->destroy(srv); mvt->destroy(cli);
        return "unseal_size mismatch";
    }
    ss.rx_len = 0u;
    if (mvt->unseal(srv, (duct_view_u8){ sealed, sz }, &ss.base) != rc_ok
        || ss.rx_len != sizeof msg || memcmp(ss.rx, msg, sizeof msg) != 0) {
        mvt->destroy(srv); mvt->destroy(cli);
        return "transport payload mismatch";
    }
    if (check_peer_id && mvt->peer_identity(srv).size == 0u) {
        mvt->destroy(srv); mvt->destroy(cli);
        return "peer_identity empty after handshake";
    }

    mvt->destroy(srv);
    mvt->destroy(cli);
    return nullptr;
}

#if DUCT_TEST_WITH_OPENSSL
static bool s_make_tls_cert(EVP_PKEY **out_pkey, X509 **out_cert)
{
    auto pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    if (!pctx) return false;
    EVP_PKEY *pkey = nullptr;
    bool ok = EVP_PKEY_keygen_init(pctx) > 0
           && EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) > 0
           && EVP_PKEY_keygen(pctx, &pkey) > 0;
    EVP_PKEY_CTX_free(pctx);
    if (!ok) return false;

    auto cert = X509_new();
    if (!cert) { EVP_PKEY_free(pkey); return false; }
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600L);
    X509_set_pubkey(cert, pkey);
    auto name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"seal-mux-tls", -1, -1, 0);
    X509_set_issuer_name(cert, name);
    if (X509_sign(cert, pkey, EVP_sha256()) == 0) {
        X509_free(cert); EVP_PKEY_free(pkey);
        return false;
    }
    *out_pkey = pkey;
    *out_cert = cert;
    return true;
}
#endif

static const char *s_test_heterogeneous_mux(void)
{
    cust_cfg_t c_be16 = { .key = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 }, .offer_pad = 0u };
    cust_cfg_t c_cx4  = { .key = { 9,8,7,6,5,4,3,2,1,0,1,2,3,4,5,6 }, .offer_pad = 1500u };

    duct_seal_mux_entry_t srv_entries[8] = {};
    duct_seal_mux_entry_t cli_entries[8] = {};
    size_t n = 0u;

    /* 0x1001: custom be16 stream-only */
    srv_entries[n] = (duct_seal_mux_entry_t){
        .id = 0x1001u, .framing = seal_framing_stream, .vtbl = &s_cust_be16_vtbl, .cfg = &c_be16,
    };
    cli_entries[n] = srv_entries[n];
    ++n;

    /* 0x1002: custom 4B 'CX' stream + custom oversized-offer dgram */
    srv_entries[n] = (duct_seal_mux_entry_t){
        .id = 0x1002u, .framing = seal_framing_stream, .vtbl = &s_cust_cx4_vtbl, .cfg = &c_cx4,
    };
    cli_entries[n] = srv_entries[n];
    ++n;
    srv_entries[n] = (duct_seal_mux_entry_t){
        .id = 0x1002u, .framing = seal_framing_datagram, .vtbl = &s_cust_dgram_vtbl, .cfg = &c_cx4,
    };
    cli_entries[n] = srv_entries[n];
    ++n;

#if DUCT_TEST_WITH_NOISE && DUCT_TEST_WITH_OPENSSL
    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    const duct_crypto_aead_t *aead = duct_crypto_aead_ossl_chachapoly();
    const duct_crypto_kex_t *dh = duct_crypto_kex_ossl_x25519();
    duct_seal_engine_vtbl_t nv_stream, nv_dgram, nv_self;
    duct_noise_cfg_t noise_cfg = {};
    duct_noise_cfg_t noise_cfg_dg = {};
    duct_noise_cfg_t self_cfg = {};
    const duct_noise_slot_spec_t nn_slots[1] = { duct_noise_slot_kex(dh, fl_nslot_none) };
    {
        duct_noise_suite_t nn = {
            .prog = t_prog_nn(), .rekey_prog = t_rekey_psk2(),
            .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
            .fmt = t_wire_fmt(false, noise_mask_ephemeral),
            .n_slots = 1u, .slots = nn_slots,
            .hash = sha, .aead = aead,
        };
        duct_noise_suite_t nn_dg = nn;
        nn_dg.fmt = t_wire_fmt(true, noise_mask_ephemeral);
        noise_cfg.suite = nn;
        noise_cfg_dg.suite = nn_dg;
        if (!t_vtbl_for_suite(&nv_stream, &nn, seal_framing_stream, 0u)
            || !t_vtbl_for_suite(&nv_dgram, &nn_dg, seal_framing_datagram, 0u))
            return "noise vtbl failed";
        srv_entries[n] = (duct_seal_mux_entry_t){
            .id = 0x2001u, .framing = seal_framing_stream, .vtbl = &nv_stream, .cfg = &noise_cfg,
        };
        cli_entries[n] = srv_entries[n];
        ++n;
        srv_entries[n] = (duct_seal_mux_entry_t){
            .id = 0x2001u, .framing = seal_framing_datagram, .vtbl = &nv_dgram, .cfg = &noise_cfg_dg,
        };
        cli_entries[n] = srv_entries[n];
        ++n;

        nn.fmt.tp_codec = duct_noise_tp_enc_len2_le();
        self_cfg.suite = nn;
        if (!t_vtbl_for_suite(&nv_self, &nn, seal_framing_stream, 0u))
            return "noise self-frame vtbl failed";
        /* Stream self_frame-only entry in the SAME heterogeneous table (Decision 1). */
        srv_entries[n] = (duct_seal_mux_entry_t){
            .id = 0x2002u, .framing = seal_framing_stream, .vtbl = &nv_self, .cfg = &self_cfg,
        };
        cli_entries[n] = srv_entries[n];
        ++n;
    }
#endif

#if DUCT_TEST_WITH_OPENSSL
    EVP_PKEY *pkey = nullptr;
    X509 *cert = nullptr;
    if (!s_make_tls_cert(&pkey, &cert))
        return "tls cert failed";
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    if (!sctx || !cctx || SSL_CTX_use_certificate(sctx, cert) != 1 || SSL_CTX_use_PrivateKey(sctx, pkey) != 1)
        return "tls ctx setup failed";
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, nullptr);

    duct_tls_cfg_t tls_srv_cfg = { .ctx = sctx };
    duct_tls_cfg_t tls_cli_cfg = { .ctx = cctx, .sni = "mux.local" };
    const duct_seal_engine_vtbl_t *tls_srv_vt = nullptr, *tls_cli_vt = nullptr;
    if (duct_tls_openssl_vtbl_create(&tls_srv_vt, sctx, TLS1_3_VERSION, 0u) != rc_tls_ok
        || duct_tls_openssl_vtbl_create(&tls_cli_vt, cctx, TLS1_3_VERSION, 0u) != rc_tls_ok) {
        duct_tls_openssl_vtbl_destroy(&tls_srv_vt);
        duct_tls_openssl_vtbl_destroy(&tls_cli_vt);
        return "tls vtbl create failed";
    }
    srv_entries[n] = (duct_seal_mux_entry_t){
        .id = 0x3001u, .framing = seal_framing_stream, .vtbl = tls_srv_vt, .cfg = &tls_srv_cfg,
    };
    cli_entries[n] = (duct_seal_mux_entry_t){
        .id = 0x3001u, .framing = seal_framing_stream, .vtbl = tls_cli_vt, .cfg = &tls_cli_cfg,
    };
    ++n;
#endif

    auto srv_tbl = duct_seal_mux_table_create(srv_entries, n);
    auto cli_tbl = duct_seal_mux_table_create(cli_entries, n);
    auto hub = duct_seal_mux_hub_create(srv_tbl);
    if (!srv_tbl || !cli_tbl || !hub) {
#if DUCT_TEST_WITH_OPENSSL
        duct_tls_openssl_vtbl_destroy(&tls_srv_vt);
        duct_tls_openssl_vtbl_destroy(&tls_cli_vt);
#endif
        return "mixed heterogeneous table/hub create failed";
    }

    duct_seal_engine_vtbl_t mvt_stream, mvt_dgram;
    if (!duct_seal_mux_vtbl_for_table(&mvt_stream, srv_tbl, seal_framing_stream, fl_seal_mux_mask_id, 0u)
        || !duct_seal_mux_vtbl_for_table(&mvt_dgram, srv_tbl, seal_framing_datagram, fl_seal_mux_mask_id, 0u)) {
#if DUCT_TEST_WITH_OPENSSL
        duct_tls_openssl_vtbl_destroy(&tls_srv_vt);
        duct_tls_openssl_vtbl_destroy(&tls_cli_vt);
#endif
        return "vtbl_for_table failed on mixed table";
    }

    uint8_t mkey[duct_seal_mux_key_size] = { 0x11, 0x22, 0x33, 0x44 };
    duct_seal_mux_cfg_t srv_mux = { .hub = hub, .flags = fl_seal_mux_mask_id };
    memcpy(srv_mux.mux_key, mkey, sizeof mkey);

    /* Drive every compatible stream engine through the same mux hub! */
    const uint16_t stream_ids[] = {
        0x1001u, 0x1002u,
#if DUCT_TEST_WITH_NOISE && DUCT_TEST_WITH_OPENSSL
        0x2001u,
#endif
#if DUCT_TEST_WITH_OPENSSL
        0x3001u,
#endif
    };
    for (size_t i = 0u; i < sizeof stream_ids / sizeof stream_ids[0]; ++i) {
        duct_seal_mux_cfg_t cli_mux = { .table = cli_tbl, .client_id = stream_ids[i], .flags = fl_seal_mux_mask_id };
        memcpy(cli_mux.mux_key, mkey, sizeof mkey);
        const char *err = s_drive_mux(&mvt_stream, &srv_mux, &cli_mux, 0u, false,
                                      stream_ids[i] == 0x1001u || stream_ids[i] == 0x1002u,
                                      stream_ids[i] == 0x1001u || stream_ids[i] == 0x1002u);
        if (err) {
            fprintf(stderr, "seal_mux stream id=0x%04x: %s\n", stream_ids[i], err);
#if DUCT_TEST_WITH_OPENSSL
            duct_tls_openssl_vtbl_destroy(&tls_srv_vt);
            duct_tls_openssl_vtbl_destroy(&tls_cli_vt);
#endif
            return err;
        }
    }

    /* Drive custom dgram with oversized (>1232B) offer + dropped fragment + retry! */
    duct_seal_mux_cfg_t cli_dg = { .table = cli_tbl, .client_id = 0x1002u, .flags = fl_seal_mux_mask_id };
    memcpy(cli_dg.mux_key, mkey, sizeof mkey);
    const char *dg_err = s_drive_mux(&mvt_dgram, &srv_mux, &cli_dg, 1232u, true, true, true);
    if (dg_err) {
#if DUCT_TEST_WITH_OPENSSL
        duct_tls_openssl_vtbl_destroy(&tls_srv_vt);
        duct_tls_openssl_vtbl_destroy(&tls_cli_vt);
#endif
        return dg_err;
    }

    /* Incompatible slot mode in mixed table: 0x1001 (stream-only) must fail dgram create. */
    duct_seal_mux_cfg_t cli_bad_dg = { .table = cli_tbl, .client_id = 0x1001u, .flags = fl_seal_mux_mask_id };
    memcpy(cli_bad_dg.mux_key, mkey, sizeof mkey);
    if (mvt_dgram.create(&mvt_dgram, &cli_bad_dg, seal_role_initiator) != nullptr) {
#if DUCT_TEST_WITH_OPENSSL
        duct_tls_openssl_vtbl_destroy(&tls_srv_vt);
        duct_tls_openssl_vtbl_destroy(&tls_cli_vt);
#endif
        return "stream-only slot unexpectedly created on dgram mux";
    }

#if DUCT_TEST_WITH_NOISE && DUCT_TEST_WITH_OPENSSL
    /* 0x2002 (self_frame-only) must fail plain stream mux create & succeed on self_frame mux! */
    duct_seal_mux_cfg_t cli_sf = { .table = cli_tbl, .client_id = 0x2002u, .flags = fl_seal_mux_mask_id };
    memcpy(cli_sf.mux_key, mkey, sizeof mkey);
    if (mvt_stream.create(&mvt_stream, &cli_sf, seal_role_initiator) != nullptr) {
        duct_tls_openssl_vtbl_destroy(&tls_srv_vt);
        duct_tls_openssl_vtbl_destroy(&tls_cli_vt);
        return "self_frame-only slot unexpectedly created on plain stream mux";
    }
    duct_seal_engine_vtbl_t mvt_sf;
    if (!duct_seal_mux_vtbl_for_table(&mvt_sf, srv_tbl, seal_framing_stream,
                                      fl_seal_mux_self_frame | fl_seal_mux_mask_id, 0u)) {
        duct_tls_openssl_vtbl_destroy(&tls_srv_vt);
        duct_tls_openssl_vtbl_destroy(&tls_cli_vt);
        return "self_frame vtbl_for_table failed on mixed table";
    }
    auto sf_err = s_drive_mux(&mvt_sf, &srv_mux, &cli_sf, 0u, false, false, false);
    if (sf_err) {
        duct_tls_openssl_vtbl_destroy(&tls_srv_vt);
        duct_tls_openssl_vtbl_destroy(&tls_cli_vt);
        return sf_err;
    }
#endif

    duct_seal_mux_table_destroy(srv_tbl);
    duct_seal_mux_table_destroy(cli_tbl);
    duct_seal_mux_hub_destroy(hub);
#if DUCT_TEST_WITH_OPENSSL
    duct_tls_openssl_vtbl_destroy(&tls_srv_vt);
    duct_tls_openssl_vtbl_destroy(&tls_cli_vt);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    X509_free(cert);
    EVP_PKEY_free(pkey);
#endif
    return nullptr;
}

#if DUCT_TEST_WITH_NOISE
typedef struct {
    duct_unseal_ctx_t base;
    uint8_t          *buf;
    size_t            cap;
    size_t            len;
    size_t            pkt_lens[300];
    unsigned          n_pkts;
    unsigned          rx_pkt;
    uint8_t           rx[512];
    size_t            rx_len;
} big_mux_sink_t;

static bool s_big_append(duct_unseal_ctx_t *ctx, duct_view_u8 pdu)
{
    auto s = DUCT_CAST(big_mux_sink_t, base, ctx);
    if (s->len + pdu.size > s->cap || s->n_pkts >= 300u)
        return false;
    memcpy(s->buf + s->len, pdu.data, pdu.size);
    s->len += pdu.size;
    s->pkt_lens[s->n_pkts++] = pdu.size;
    return true;
}

static void *s_big_reserve(duct_unseal_ctx_t *ctx, size_t *out_cap)
{
    auto s = DUCT_CAST(big_mux_sink_t, base, ctx);
    *out_cap = sizeof s->rx;
    return s->rx;
}

static bool s_big_commit(duct_unseal_ctx_t *ctx, size_t len)
{
    auto s = DUCT_CAST(big_mux_sink_t, base, ctx);
    if (len > sizeof s->rx)
        return false;
    s->rx_len = len;
    return true;
}

static bool s_big_drain(const duct_seal_engine_vtbl_t *vt, duct_seal_engine_t *e, big_mux_sink_t *s)
{
    for (unsigned step = 0u; step < 32u && s->base.tx_more; ++step) {
        if (!vt->tx_flush)
            return false;
        s->base.tx_more = false;
        duct_result_t rc = vt->tx_flush(e, &s->base);
        if (rc != rc_ok && rc != rc_again)
            return false;
        if (rc == rc_ok && !s->base.tx_more)
            return true;
    }
    return !s->base.tx_more;
}

enum { mux48_len = 48000u };

static bool m48_from_priv([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                          duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 64u || !pub.data || pub.size < mux48_len
        || (wpub.data && wpub.size < mux48_len))
        return false;
    for (size_t i = 0u; i < mux48_len; ++i)
        pub.data[i] = (uint8_t)(priv.data[i & 63u] ^ (uint8_t)(i * 113u + 0x2du));
    if (wpub.data)
        memcpy(wpub.data, pub.data, mux48_len);
    return true;
}

static bool m48_keygen(void *ctx, duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 64u)
        return false;
    for (size_t i = 0u; i < 64u; ++i)
        priv.data[i] = (uint8_t)(i * 17u + 3u);
    return m48_from_priv(ctx, (duct_view_cu8){ priv.data, 64u }, pub, wpub);
}

static bool m48_encap([[maybe_unused]] void *ctx, duct_view_cu8 peer_wp,
                      duct_view_u8 out_ct, duct_view_u8 out_ss)
{
    if (!peer_wp.data || peer_wp.size < mux48_len || !out_ct.data || out_ct.size < mux48_len
        || !out_ss.data || out_ss.size < 32u)
        return false;
    for (size_t i = 0u; i < mux48_len; ++i)
        out_ct.data[i] = (uint8_t)(peer_wp.data[i] ^ 0x71u);
    uint8_t blk[64];
    for (size_t i = 0u; i < 64u; ++i)
        blk[i] = (uint8_t)(peer_wp.data[i] ^ out_ct.data[i] ^ peer_wp.data[mux48_len - 1u - i]);
    return duct_crypto_hash_sha256_builtin()->hash(
        nullptr, (duct_view_cu8){ blk, sizeof blk }, (duct_view_u8){ out_ss.data, 32u });
}

static bool m48_decap([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                      duct_view_cu8 ct, duct_view_u8 out_ss)
{
    if (!priv.data || priv.size < 64u || !ct.data || ct.size < mux48_len
        || !out_ss.data || out_ss.size < 32u)
        return false;
    uint8_t blk[64];
    for (size_t i = 0u; i < 64u; ++i) {
        size_t tail = mux48_len - 1u - i;
        uint8_t p_head = (uint8_t)(priv.data[i & 63u] ^ (uint8_t)(i * 113u + 0x2du));
        uint8_t p_tail = (uint8_t)(priv.data[tail & 63u] ^ (uint8_t)(tail * 113u + 0x2du));
        blk[i] = (uint8_t)(p_head ^ ct.data[i] ^ p_tail);
    }
    return duct_crypto_hash_sha256_builtin()->hash(
        nullptr, (duct_view_cu8){ blk, sizeof blk }, (duct_view_u8){ out_ss.data, 32u });
}

static const duct_crypto_kex_t s_mux_kem48 = {
    .name = "MuxKEM48", .kind = kex_kem, .ss_len = 32u,
    .priv_len = 64u, .pub_len = mux48_len, .wire_pub_len = mux48_len, .ct_len = mux48_len,
    .keygen = m48_keygen, .from_priv = m48_from_priv, .encap = m48_encap, .decap = m48_decap,
};

static bool m48_aead_init([[maybe_unused]] void *p, void *ctx, duct_view_cu8 k, [[maybe_unused]] duct_aead_dir_t d)
{
    if (!ctx || !k.data || k.size < 32u)
        return false;
    memcpy(ctx, k.data, 32u);
    return true;
}

static void m48_aead_fini([[maybe_unused]] void *p, void *ctx)
{
    duct_secure_zero(ctx, 32u);
}

static bool m48_aead_seal([[maybe_unused]] void *p, void *ctx, duct_view_cu8 nonce, duct_view_cu8 ad,
                          const duct_view_u8 *spans, size_t n, duct_view_u8 out_ct_tag)
{
    auto h = duct_crypto_hash_sha256_builtin();
    const uint8_t *k = ctx;
    if (!ctx || !nonce.data || nonce.size < 12u || !out_ct_tag.data)
        return false;
    uint8_t *out = out_ct_tag.data;
    size_t pos = 0u;
    uint8_t blk_in[48], ks[32];
    memcpy(blk_in, k, 32u);
    memcpy(blk_in + 32u, nonce.data, 12u);
    for (size_t i = 0u; i < n; ++i) {
        if (pos + spans[i].size + 16u > out_ct_tag.size)
            return false;
        if (spans[i].size)
            memcpy(out + pos, spans[i].data, spans[i].size);
        pos += spans[i].size;
    }
    if (pos + 16u > out_ct_tag.size)
        return false;
    for (size_t off = 0u, ctr = 0u; off < pos; off += 32u, ++ctr) {
        duct_store_be32(blk_in + 44u, (uint32_t)ctr);
        if (!h->hash(nullptr, (duct_view_cu8){ blk_in, sizeof blk_in }, (duct_view_u8){ ks, sizeof ks }))
            return false;
        size_t take = duct_min((size_t)32u, pos - off);
        for (size_t j = 0u; j < take; ++j)
            out[off + j] ^= ks[j];
    }
    const duct_view_cu8 iov[3] = {
        { nonce.data, 12u }, { ad.data, ad.size }, { out, pos },
    };
    uint8_t mac_in[12u + 512u + 512u]; /* test only: bounded msg/ad */
    if (ad.size + pos + 12u > sizeof mac_in)
        return false;
    memcpy(mac_in, iov[0].data, 12u);
    if (ad.size) memcpy(mac_in + 12u, ad.data, ad.size);
    if (pos) memcpy(mac_in + 12u + ad.size, out, pos);
    uint8_t mac[32];
    if (!h->hmac(nullptr, (duct_view_cu8){ k, 32u },
                 (duct_view_cu8){ mac_in, 12u + ad.size + pos }, (duct_view_u8){ mac, sizeof mac }))
        return false;
    memcpy(out + pos, mac, 16u);
    return true;
}

static bool m48_aead_open([[maybe_unused]] void *p, void *ctx, duct_view_cu8 nonce, duct_view_cu8 ad,
                          duct_view_cu8 ct_tag, duct_view_u8 out_pt_v)
{
    if (!ctx || !nonce.data || nonce.size < 12u || ct_tag.size < 16u)
        return false;
    size_t pt_len = ct_tag.size - 16u;
    if (pt_len && (!out_pt_v.data || out_pt_v.size < pt_len))
        return false;
    uint8_t *out_pt = out_pt_v.data;
    auto h = duct_crypto_hash_sha256_builtin();
    const uint8_t *k = ctx;
    uint8_t mac_in[12u + 512u + 512u], mac[32];
    if (ad.size + pt_len + 12u > sizeof mac_in)
        return false;
    memcpy(mac_in, nonce.data, 12u);
    if (ad.size) memcpy(mac_in + 12u, ad.data, ad.size);
    if (pt_len) memcpy(mac_in + 12u + ad.size, ct_tag.data, pt_len);
    if (!h->hmac(nullptr, (duct_view_cu8){ k, 32u },
                 (duct_view_cu8){ mac_in, 12u + ad.size + pt_len }, (duct_view_u8){ mac, sizeof mac })
        || !duct_ct_equal(mac, ct_tag.data + pt_len, 16u))
        return false;
    uint8_t blk_in[48], ks[32];
    memcpy(blk_in, k, 32u);
    memcpy(blk_in + 32u, nonce.data, 12u);
    for (size_t off = 0u, ctr = 0u; off < pt_len; off += 32u, ++ctr) {
        duct_store_be32(blk_in + 44u, (uint32_t)ctr);
        if (!h->hash(nullptr, (duct_view_cu8){ blk_in, sizeof blk_in }, (duct_view_u8){ ks, sizeof ks }))
            return false;
        size_t take = duct_min((size_t)32u, pt_len - off);
        for (size_t j = 0u; j < take; ++j)
            out_pt[off + j] = ct_tag.data[off + j] ^ ks[j];
    }
    return true;
}

static const duct_crypto_aead_t s_mux_toy_aead = {
    .seal = m48_aead_seal, .open = m48_aead_open, .ctx_size = 32u,
    .key_len = 32u, .nonce_len = 12u, .tag_len = 16u, .nonce_fmt = nonce_le64_tail,
    .init = m48_aead_init, .fini = m48_aead_fini, .name = "MuxToyAEAD",
};

static const char *s_test_mux_oversized_48k(void)
{
    uint8_t ipriv[64], rpriv[64], psk[32] = { 0x33u };
    uint8_t *ipub = malloc(mux48_len), *rpub = malloc(mux48_len);
    if (!ipub || !rpub) { free(ipub); free(rpub); return "mux48 oom"; }
    if (!duct_noise_keypair_generate_for(&s_mux_kem48, (duct_view_u8){ ipriv, sizeof ipriv }, (duct_view_u8){ ipub, mux48_len }, (duct_view_u8){})
        || !duct_noise_keypair_generate_for(&s_mux_kem48, (duct_view_u8){ rpriv, sizeof rpriv }, (duct_view_u8){ rpub, mux48_len }, (duct_view_u8){})) {
        free(ipub); free(rpub);
        return "mux48 keygen failed";
    }

    const duct_noise_slot_spec_t slots[] = {
        { .kex = &s_mux_kem48, .flags = fl_nslot_static | fl_nslot_pre_init | fl_nslot_pre_resp },
    };
    static const duct_noise_insn_t insns[] = {
        duct_noise_op(noise_op_kem,     0u, fl_op_none),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_kem,     0u, fl_op_none),
        duct_noise_op(noise_op_psk,     0u, 0u),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    const duct_noise_prog_t prog = {
        .name = "M48K", .n_msgs = 2u, .has_psk = true, .insns = insns,
    };
    const duct_noise_static_slot_t isl = {
        .priv = { ipriv, sizeof ipriv }, .pub = { ipub, mux48_len }, .remote_pub = { rpub, mux48_len },
    };
    const duct_noise_static_slot_t rsl = {
        .priv = { rpriv, sizeof rpriv }, .pub = { rpub, mux48_len }, .remote_pub = { ipub, mux48_len },
    };

    const duct_seal_framing_t framings[2] = { seal_framing_stream, seal_framing_datagram };
    const char *err = nullptr;
    for (unsigned fi = 0u; fi < 2u && !err; ++fi) {
        duct_seal_framing_t fr = framings[fi];
        duct_noise_suite_t su = {
            .hash = duct_crypto_hash_sha256_builtin(), .aead = &s_mux_toy_aead,
            .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
            .n_slots = 1u, .slots = slots, .prog = &prog, .rekey_prog = &prog,
            .fmt = { .hs_codec = fr == seal_framing_datagram ? duct_noise_hs_dgram_frag() : duct_noise_hs_stream_chunk(),
                     .tp_codec = fr == seal_framing_datagram ? duct_noise_tp_dgram_ctr4() : duct_noise_tp_len2_be_ctr8(),
                     .mask_mode = noise_mask_none },
        };
        duct_noise_cfg_t nci = { .suite = su, .n_static_slots = 1u, .static_slots = &isl, .psk = { psk, sizeof psk } };
        duct_noise_cfg_t ncr = { .suite = su, .n_static_slots = 1u, .static_slots = &rsl, .psk = { psk, sizeof psk } };
        duct_seal_engine_vtbl_t nvt;
        if (!t_vtbl_for_suite(&nvt, &su, fr, 0u)) { err = "mux48 inner vtbl failed"; break; }

        duct_seal_mux_entry_t ent_srv = { .id = 0x4801u, .framing = fr, .vtbl = &nvt, .cfg = &ncr };
        duct_seal_mux_entry_t ent_cli = { .id = 0x4801u, .framing = fr, .vtbl = &nvt, .cfg = &nci };
        auto tsrv = duct_seal_mux_table_create(&ent_srv, 1u);
        auto tcli = duct_seal_mux_table_create(&ent_cli, 1u);
        duct_seal_engine_vtbl_t mvt;
        if (!tsrv || !tcli || !duct_seal_mux_vtbl_for_table(&mvt, tsrv, fr, fl_seal_mux_mask_id, 0u)) {
            duct_seal_mux_table_destroy(tsrv); duct_seal_mux_table_destroy(tcli);
            err = "mux48 table/vtbl failed"; break;
        }
        if (fr == seal_framing_datagram && (!mvt.tx_flush || mvt.engine_hs_budget > 16384u)) {
            duct_seal_mux_table_destroy(tsrv); duct_seal_mux_table_destroy(tcli);
            err = "mux48 dgram vtbl eff_hs exceeded step cap"; break;
        }
        uint8_t mkey[duct_seal_mux_key_size] = { 0xabu };
        duct_seal_mux_cfg_t ms = { .table = tsrv, .flags = fl_seal_mux_mask_id };
        duct_seal_mux_cfg_t mc = { .table = tcli, .client_id = 0x4801u, .flags = fl_seal_mux_mask_id };
        memcpy(ms.mux_key, mkey, sizeof mkey);
        memcpy(mc.mux_key, mkey, sizeof mkey);

        auto ei = mvt.create(&mvt, &mc, seal_role_initiator);
        auto er = mvt.create(&mvt, &ms, seal_role_responder);
        size_t cap = 128u * 1024u;
        big_mux_sink_t *si = calloc(1u, sizeof *si), *sr = calloc(1u, sizeof *sr);
        uint8_t *bi = malloc(cap), *br = malloc(cap);
        if (!ei || !er || !si || !sr || !bi || !br) {
            if (ei) mvt.destroy(ei);
            if (er) mvt.destroy(er);
            free(si); free(sr); free(bi); free(br);
            duct_seal_mux_table_destroy(tsrv); duct_seal_mux_table_destroy(tcli);
            err = "mux48 alloc/create failed"; break;
        }
        si->base = (duct_unseal_ctx_t){ .tx_append = s_big_append, .reserve = s_big_reserve, .commit = s_big_commit };
        sr->base = (duct_unseal_ctx_t){ .tx_append = s_big_append, .reserve = s_big_reserve, .commit = s_big_commit };
        si->buf = bi; si->cap = cap;
        sr->buf = br; sr->cap = cap;

        mvt.start(ei, &si->base);
        if (!s_big_drain(&mvt, ei, si)) { err = "mux48 cli tx_flush failed"; }
        for (size_t off = 0u; !err && off < si->len; ) {
            size_t n = si->pkt_lens[si->rx_pkt++];
            if (mvt.unseal(er, (duct_view_u8){ bi + off, n }, &sr->base) != rc_ok || !s_big_drain(&mvt, er, sr))
                err = "mux48 srv unseal failed";
            off += n;
        }
        for (size_t off = 0u; !err && off < sr->len; ) {
            size_t n = sr->pkt_lens[sr->rx_pkt++];
            if (mvt.unseal(ei, (duct_view_u8){ br + off, n }, &si->base) != rc_ok || !s_big_drain(&mvt, ei, si))
                err = "mux48 cli unseal failed";
            off += n;
        }
        if (!err) {
            uint8_t msg[] = "mux-48k-ok", wire[256];
            size_t sl = mvt.seal_size(ei, sizeof msg - 1u);
            duct_view_u8 sp = { msg, sizeof msg - 1u };
            mvt.seal(ei, &sp, 1u, (duct_view_u8){ wire, sl });
            sr->rx_len = 0u;
            if (!sl || mvt.unseal(er, (duct_view_u8){ wire, sl }, &sr->base) != rc_ok
                || sr->rx_len != sizeof msg - 1u || memcmp(sr->rx, msg, sr->rx_len) != 0)
                err = "mux48 transport failed";
        }
        mvt.destroy(ei); mvt.destroy(er);
        free(si); free(sr); free(bi); free(br);
        duct_seal_mux_table_destroy(tsrv); duct_seal_mux_table_destroy(tcli);
    }
    free(ipub);
    free(rpub);
    if (err)
        return err;

    /* Explicit hs_max > 256 KiB dynamically sizes mux UDP offer reassembly without hardcoded cap. */
    static const uint8_t rk280_key[duct_seal_mux_key_size] = { 0xabu };
    duct_seal_engine_vtbl_t big_nvt = *duct_noise_vtbl_dgram();
    big_nvt.engine_hs_budget = 16384u;
    big_nvt.tx_flush = (duct_result_t (*)(duct_seal_engine_t *, duct_unseal_ctx_t *))1; /* table check only */
    const duct_seal_mux_entry_t big_ent = {
        .id = 0x4802u, .framing = seal_framing_datagram, .vtbl = &big_nvt, .hs_max = 300u * 1024u,
    };
    auto t300 = duct_seal_mux_table_create(&big_ent, 1u);
    duct_seal_engine_vtbl_t vt300;
    if (!t300 || !duct_seal_mux_vtbl_for_table(&vt300, t300, seal_framing_datagram, fl_seal_mux_none, 0u)
        || vt300.engine_hs_budget > 16384u) {
        duct_seal_mux_table_destroy(t300);
        return "300KB table/vtbl eff_hs failed";
    }
    duct_seal_mux_cfg_t ms300 = { .table = t300, .flags = fl_seal_mux_none };
    memcpy(ms300.mux_key, rk280_key, sizeof rk280_key);
    auto er300 = vt300.create(&vt300, &ms300, seal_role_responder);
    size_t pay_len = 270u * 1024u;
    uint8_t *offer270 = calloc(1u, duct_seal_mux_plain_hdr_size + pay_len);
    uint8_t *wire270 = malloc(320u * 1024u);
    big_mux_sink_t *s270 = calloc(1u, sizeof *s270);
    if (!er300 || !offer270 || !wire270 || !s270) {
        if (er300) vt300.destroy(er300);
        free(offer270); free(wire270); free(s270);
        duct_seal_mux_table_destroy(t300);
        return "300KB test alloc failed";
    }
    duct_store_be16(offer270, 0x4802u);
    s270->base = (duct_unseal_ctx_t){ .tx_append = s_big_append, .reserve = s_big_reserve, .commit = s_big_commit };
    s270->buf = wire270; s270->cap = 320u * 1024u;
    if (!duct_frag_tx_emit(&s270->base, ms300.mux_key, duct_dgram_frag_mtu_cap,
                           duct_seal_mux_plain_hdr_size + pay_len, offer270)) {
        vt300.destroy(er300); free(offer270); free(wire270); free(s270); duct_seal_mux_table_destroy(t300);
        return "270KB frag emit failed";
    }
    /* Feed every data fragment; last data fragment triggers reassembly (no 256 KiB cap) then inner create/unseal rejects empty body. */
    size_t off = 0u;
    for (unsigned p = 0u; p < s270->n_pkts - 2u; ++p) {
        size_t n = s270->pkt_lens[p];
        if (vt300.unseal(er300, (duct_view_u8){ wire270 + off, n }, &s270->base) != rc_ok) {
            vt300.destroy(er300); free(offer270); free(wire270); free(s270); duct_seal_mux_table_destroy(t300);
            return "270KB fragment rejected under 300KB hs_max";
        }
        off += n;
    }
    vt300.destroy(er300);
    free(offer270);
    free(wire270);
    free(s270);
    duct_seal_mux_table_destroy(t300);
    return nullptr;
}
#endif

/* Regression (M-1): multi-PDU self_frame mux offer deferred by inner rc_again must survive redrive. */
static const char *s_test_mux_sf_offer_rc_again(void)
{
    static const uint8_t key[16] = { 0x31u, 0x41u, 0x59u, 0x26u };
    cust_cfg_t c_cli = {};
    cust_cfg_t c_srv = { .defer_once = true };
    memcpy(c_cli.key, key, sizeof key);
    memcpy(c_srv.key, key, sizeof key);

    const duct_seal_mux_entry_t e_cli = {
        .id = 0x5501u, .framing = seal_framing_stream, .vtbl = &s_cust_sf_vtbl, .cfg = &c_cli,
    };
    const duct_seal_mux_entry_t e_srv = {
        .id = 0x5501u, .framing = seal_framing_stream, .vtbl = &s_cust_sf_vtbl, .cfg = &c_srv,
    };
    auto t_cli = duct_seal_mux_table_create(&e_cli, 1u);
    auto t_srv = duct_seal_mux_table_create(&e_srv, 1u);
    duct_seal_engine_vtbl_t mvt;
    if (!t_cli || !t_srv
        || !duct_seal_mux_vtbl_for_table(&mvt, t_srv, seal_framing_stream, fl_seal_mux_self_frame, 0u)) {
        duct_seal_mux_table_destroy(t_cli);
        duct_seal_mux_table_destroy(t_srv);
        return "sf rc_again mux table/vtbl failed";
    }

    static const uint8_t mkey[duct_seal_mux_key_size] = { 0x77u };
    duct_seal_mux_cfg_t mc_cli = { .table = t_cli, .client_id = 0x5501u, .flags = fl_seal_mux_self_frame };
    duct_seal_mux_cfg_t mc_srv = { .table = t_srv, .flags = fl_seal_mux_self_frame };
    memcpy(mc_cli.mux_key, mkey, sizeof mkey);
    memcpy(mc_srv.mux_key, mkey, sizeof mkey);

    auto ei = mvt.create(&mvt, &mc_cli, seal_role_initiator);
    auto er = mvt.create(&mvt, &mc_srv, seal_role_responder);
    static mux_sink_t cs, ss;
    s_sink_reset(&cs, 0u);
    s_sink_reset(&ss, 0u);
    if (!ei || !er) {
        if (ei) mvt.destroy(ei);
        if (er) mvt.destroy(er);
        duct_seal_mux_table_destroy(t_cli);
        duct_seal_mux_table_destroy(t_srv);
        return "sf rc_again create failed";
    }

    mvt.start(ei, &cs.base);
    if (cs.n_pkts != 1u || cs.pkt_len[0] < 10u) {
        mvt.destroy(ei); mvt.destroy(er);
        duct_seal_mux_table_destroy(t_cli); duct_seal_mux_table_destroy(t_srv);
        return "sf rc_again start offer unexpected";
    }

    /* Split offer across 3 chunks: [2B hdr][5B partial body][rest + 3B dummy trailing]. */
    const uint8_t *offer = cs.pkts[0];
    size_t offer_len = cs.pkt_len[0];
    if (mvt.unseal(er, (duct_view_u8){ (void *)offer, 2u }, &ss.base) != rc_ok
        || ss.base.stream_consumed != 2u) {
        mvt.destroy(ei); mvt.destroy(er);
        duct_seal_mux_table_destroy(t_cli); duct_seal_mux_table_destroy(t_srv);
        return "sf rc_again hdr piece failed";
    }
    if (mvt.unseal(er, (duct_view_u8){ (void *)(offer + 2u), 5u }, &ss.base) != rc_ok
        || ss.base.stream_consumed != 5u) {
        mvt.destroy(ei); mvt.destroy(er);
        duct_seal_mux_table_destroy(t_cli); duct_seal_mux_table_destroy(t_srv);
        return "sf rc_again body piece1 failed";
    }
    uint8_t tail_buf[256];
    size_t rest_len = offer_len - 7u;
    memcpy(tail_buf, offer + 7u, rest_len);
    memset(tail_buf + rest_len, 0xee, 3u);

    ss.base.tx_more = false;
    ss.base.stream_consumed = 0u;
    if (mvt.unseal(er, (duct_view_u8){ tail_buf, rest_len + 3u }, &ss.base) != rc_again
        || !ss.base.tx_more) {
        mvt.destroy(ei); mvt.destroy(er);
        duct_seal_mux_table_destroy(t_cli); duct_seal_mux_table_destroy(t_srv);
        return "sf rc_again did not propagate inner rc_again";
    }
    /* Redrive with the same uncommitted tail_buf: must finish offer, consume exact rest_len, and emit ACK! */
    ss.base.stream_consumed = 0u;
    if (mvt.unseal(er, (duct_view_u8){ tail_buf, rest_len + 3u }, &ss.base) != rc_ok
        || ss.base.stream_consumed != rest_len || ss.n_pkts != 1u) {
        mvt.destroy(ei); mvt.destroy(er);
        duct_seal_mux_table_destroy(t_cli); duct_seal_mux_table_destroy(t_srv);
        return "sf rc_again redrive failed or consumed wrong byte count";
    }
    if (mvt.unseal(ei, (duct_view_u8){ ss.pkts[0], ss.pkt_len[0] }, &cs.base) != rc_ok) {
        mvt.destroy(ei); mvt.destroy(er);
        duct_seal_mux_table_destroy(t_cli); duct_seal_mux_table_destroy(t_srv);
        return "sf rc_again initiator ack unseal failed";
    }
    uint8_t msg[] = "sf-again-ok", sealed[64];
    size_t sl = mvt.seal_size(ei, sizeof msg - 1u);
    duct_view_u8 sp = { msg, sizeof msg - 1u };
    mvt.seal(ei, &sp, 1u, (duct_view_u8){ sealed, sl });
    ss.rx_len = 0u;
    if (!sl || mvt.unseal(er, (duct_view_u8){ sealed, sl }, &ss.base) != rc_ok
        || ss.rx_len != sizeof msg - 1u || memcmp(ss.rx, msg, ss.rx_len) != 0) {
        mvt.destroy(ei); mvt.destroy(er);
        duct_seal_mux_table_destroy(t_cli); duct_seal_mux_table_destroy(t_srv);
        return "sf rc_again transport failed";
    }

    mvt.destroy(ei);
    mvt.destroy(er);
    duct_seal_mux_table_destroy(t_cli);
    duct_seal_mux_table_destroy(t_srv);
    return nullptr;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    auto err = s_test_heterogeneous_mux();
    if (err) {
        fprintf(stderr, "seal_mux: %s\n", err);
        return 1;
    }
    err = s_test_mux_sf_offer_rc_again();
    if (err) {
        fprintf(stderr, "seal_mux (sf-rc-again): %s\n", err);
        return 1;
    }
#if DUCT_TEST_WITH_NOISE
    err = s_test_mux_oversized_48k();
    if (err) {
        fprintf(stderr, "seal_mux (48k): %s\n", err);
        return 1;
    }
#endif
    printf("seal_mux: OK (heterogeneous custom+Noise+TLS mux, mixed table lazy check, 48KB TCP+UDP mux offer)\n");
    return 0;
}
