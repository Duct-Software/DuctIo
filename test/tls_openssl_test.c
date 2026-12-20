/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

/**
 * @file tls_openssl_test.c
 * @brief Integration test: the OpenSSL engine adapter over a real TCP
 * conn, client side driven by a genuine independent OpenSSL @c SSL — proof
 * of real interop, not just internal self-consistency (unlike
 * @c tls_null_test.c, whose fake engine cannot be handshaken by anything
 * other than itself).
 *
 * loopback
 * handshake + echo + close_notify. Every other RX-dispatch edge case
 * (parked handler, mid-record defer/replay, auth-failure close, STARTTLS
 * lifecycle) is already proven engine-agnostic by tls_null_test.c and
 * wire_change_test.c — this file only has to prove the *adapter* is
 * correct, not the dispatch machinery again. One addition beyond the bare
 * test: ALPN, since ALPN passthrough is otherwise a
 * claimed but never-exercised capability.
 *
 * Certificate: a self-signed EC P-256 leaf, generated programmatically at
 * startup (no checked-in key material, no external files, no subprocess —
 * this codebase's tests never shell out). Client-side verification is
 * disabled (SSL_VERIFY_NONE) — expected and correct for a self-signed
 * loopback test, not a production recommendation.
 */

#include "duct.h"
#include "duct_tls_openssl.h"
#include "duct_stream_ctx.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>

#include "test_helpers.h"

/* ── Private "mux" inner wire: [sid(4 BE)][flags(1)][len(4 BE)] + payload —
 * same shape every other TLS/stream test in this tree already uses locally. */

static constexpr size_t mux_hdr_size = 9u;

typedef struct {
    uint8_t  hdr_buf[9];
    uint32_t partial_len;
    bool     hdr_done;
} mux_parser_t;

typedef struct { duct_wire_t base; } mux_wire_t;

static duct_result_t
mux_parse([[maybe_unused]] const duct_wire_t *self,
         duct_view_u8 input, duct_frame_t *out, duct_wire_parser_t *parser,
         size_t *consumed, size_t *needed)
{
    auto st = (mux_parser_t *)parser;
    *consumed = 0u;
    *needed = 0u;
    uint8_t *p = (uint8_t *)input.data;
    uint8_t *end = p + input.size;

    if (!st->hdr_done) {
        if (st->partial_len > 0u) {
            p += st->partial_len;
            uint32_t want = (uint32_t)mux_hdr_size - st->partial_len;
            uint32_t copy = (uint32_t)(end - p) < want ? (uint32_t)(end - p) : want;
            memcpy(st->hdr_buf + st->partial_len, p, copy);
            st->partial_len += copy;
            p += copy;
            if (st->partial_len < (uint32_t)mux_hdr_size) {
                *needed = mux_hdr_size - st->partial_len;
                return rc_again;
            }
            st->hdr_done = true;
        } else if ((size_t)(end - p) >= mux_hdr_size) {
            memcpy(st->hdr_buf, p, mux_hdr_size);
            p += mux_hdr_size;
            st->hdr_done = true;
        } else {
            memcpy(st->hdr_buf, p, (size_t)(end - p));
            st->partial_len = (uint32_t)(end - p);
            *needed = mux_hdr_size - st->partial_len;
            return rc_again;
        }
    } else {
        p += mux_hdr_size;
    }

    uint32_t sid = ((uint32_t)st->hdr_buf[0] << 24u) | ((uint32_t)st->hdr_buf[1] << 16u)
                 | ((uint32_t)st->hdr_buf[2] <<  8u) |  (uint32_t)st->hdr_buf[3];
    uint32_t len = ((uint32_t)st->hdr_buf[5] << 24u) | ((uint32_t)st->hdr_buf[6] << 16u)
                 | ((uint32_t)st->hdr_buf[7] <<  8u) |  (uint32_t)st->hdr_buf[8];
    st->hdr_done = false;
    st->partial_len = 0u;

    if (len > (1u << 16u)) {
        *consumed = (size_t)(p - (uint8_t *)input.data);
        return rc_invalid_arg;
    }
    if ((size_t)(end - p) < len) {
        st->hdr_done = true;
        *consumed = (size_t)(p - (uint8_t *)input.data);
        *needed = len;
        return rc_again;
    }
    *out = (duct_frame_t){ .stream_id = sid, .flags = fl_frame_none,
                           .payload = { .data = p, .size = len } };
    *consumed = (size_t)((p + len) - (uint8_t *)input.data);
    return rc_ok;
}

static size_t
mux_pack_header([[maybe_unused]] const duct_wire_t *self,
               const duct_frame_t *frame, uint8_t buf[16])
{
    uint32_t sid = frame->stream_id;
    uint32_t len = (uint32_t)frame->payload.size;
    buf[0] = (uint8_t)(sid >> 24u); buf[1] = (uint8_t)(sid >> 16u);
    buf[2] = (uint8_t)(sid >>  8u); buf[3] = (uint8_t)(sid);
    buf[4] = 0u;
    buf[5] = (uint8_t)(len >> 24u); buf[6] = (uint8_t)(len >> 16u);
    buf[7] = (uint8_t)(len >>  8u); buf[8] = (uint8_t)(len);
    return mux_hdr_size;
}

static duct_result_t
mux_pack(const duct_wire_t *self, [[maybe_unused]] duct_session_t *s,
        const duct_frame_t *frame, duct_wire_tx_t *stage,
        [[maybe_unused]] duct_wire_codec_t *codec)
{
    uint8_t hdr[16];
    mux_pack_header(self, frame, hdr);
    return duct_wire_tx_stage(stage,
        duct_view(duct_view_u8, hdr, mux_hdr_size), frame->payload);
}

static_assert(sizeof(mux_parser_t) <= duct_wire_parser_slot,
              "the test wire's parser exceeds the conn block's parser slot");

static void mux_init_parser([[maybe_unused]] const duct_wire_t *self,
                            [[maybe_unused]] duct_wire_parser_t *storage)
{
}

static void mux_destroy(duct_wire_t *self) { duct_del(self); }

static duct_wire_t *mux_wire_create(void)
{
    auto w = duct_new(mux_wire_t);
    duct_do_if(!w, return nullptr);
    w->base = (duct_wire_t){
        .name = "tls-openssl-mux", .header_size = mux_hdr_size,
        .destroy = mux_destroy, .on_parse = mux_parse, .on_pack = mux_pack,
        .pack_header = mux_pack_header,
        .parser_max = sizeof(mux_parser_t), .init_parser = mux_init_parser,
    };
    return &w->base;
}

static size_t s_mux_frame(uint8_t *out, size_t cap, uint32_t sid, const void *payload, size_t len)
{
    if (cap < mux_hdr_size + len)
        return 0u;
    out[0] = (uint8_t)(sid >> 24u); out[1] = (uint8_t)(sid >> 16u);
    out[2] = (uint8_t)(sid >>  8u); out[3] = (uint8_t)(sid);
    out[4] = 0u;
    out[5] = (uint8_t)(len >> 24u); out[6] = (uint8_t)(len >> 16u);
    out[7] = (uint8_t)(len >>  8u); out[8] = (uint8_t)(len);
    memcpy(out + mux_hdr_size, payload, len);
    return mux_hdr_size + len;
}

/* ── Self-signed EC P-256 leaf, generated once at startup ────────────── */

static bool s_make_self_signed(EVP_PKEY **out_pkey, X509 **out_cert)
{
    auto pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    if (!pctx)
        return false;
    EVP_PKEY *pkey = nullptr;
    bool ok = EVP_PKEY_keygen_init(pctx) > 0
           && EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) > 0
           && EVP_PKEY_keygen(pctx, &pkey) > 0;
    EVP_PKEY_CTX_free(pctx);
    if (!ok)
        return false;

    auto cert = X509_new();
    if (!cert) { EVP_PKEY_free(pkey); return false; }
    X509_set_version(cert, 2); /* X.509 v3 is version value 2 (zero-based) */
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600L); /* 1h, test-only */
    X509_set_pubkey(cert, pkey);
    auto name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        (const unsigned char *)"duct-tls-openssl-test", -1, -1, 0);
    X509_set_issuer_name(cert, name); /* self-signed: issuer == subject */
    if (X509_sign(cert, pkey, EVP_sha256()) == 0) {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return false;
    }
    *out_pkey = pkey;
    *out_cert = cert;
    return true;
}

/* ── ALPN ─────────────────────────────────────────────────────────────── */

static const char alpn_proto[] = "duct-echo";
/* Client-side wire format: [len][bytes...], one entry. */
static const unsigned char client_alpn_wire[] = { 9u, 'd','u','c','t','-','e','c','h','o' };

/* Unconditionally selects alpn_proto rather than negotiating against `in` —
 * this test's own client always offers exactly one, matching protocol, so a
 * real negotiation (SSL_select_next_proto) would pick the same result; a
 * real integrator's own callback should validate against `in`/`inlen`. */
static int
s_alpn_select_cb([[maybe_unused]] SSL *ssl, const unsigned char **out, unsigned char *outlen,
                 [[maybe_unused]] const unsigned char *in, [[maybe_unused]] unsigned int inlen,
                 [[maybe_unused]] void *arg)
{
    *out = (const unsigned char *)alpn_proto;
    *outlen = (unsigned char)(sizeof(alpn_proto) - 1u);
    return SSL_TLSEXT_ERR_OK;
}

/* ── g_records log (tls_null_test.c's own pattern) ───────────────────── */

typedef struct { duct_stream_id_t stream_id; size_t len; char data[64]; } record_t;
static constexpr unsigned max_records = 8u;
static record_t g_records[max_records];
static atomic_uint g_next_idx = 0u;
static atomic_uint g_published = 0u;
static atomic_int  g_open_count = 0;

static void s_log(duct_stream_id_t sid, duct_view_u8 data)
{
    unsigned i = atomic_fetch_add(&g_next_idx, 1u);
    if (i < max_records) {
        g_records[i].stream_id = sid;
        g_records[i].len = data.size < sizeof(g_records[i].data) ? data.size : sizeof(g_records[i].data);
        memcpy(g_records[i].data, data.data, g_records[i].len);
    }
    atomic_store(&g_published, i + 1u);
}

/* ── Protocol callbacks ───────────────────────────────────────────────── */

static constexpr duct_stream_id_t echo_stream_id = 1u;
static constexpr duct_stream_id_t close_stream_id = 2u;

static duct_result_t
s_on_frame([[maybe_unused]] duct_session_t *s,
          [[maybe_unused]] duct_conn_id_t conn_id,
          [[maybe_unused]] const duct_frame_t *frame,
          [[maybe_unused]] duct_response_t *out,
          [[maybe_unused]] void *proto_state)
{
    return rc_drop; /* stream-0 fallback, never reached -- every frame here targets a real stream */
}

/* Same one-yield-then-commit shape as tls_null_test.c's own s_handler:
 * async_yield's hctx->out is what actually gets committed
 * (s_hctx_async_done), a plain async_done never emits — so a real response
 * is staged on the first (yield) step and the second (done) step is a
 * pure no-op, gated by hctx->stream_state. */
static duct_async_rc_t s_handler(void *state)
{
    auto hctx = (duct_stream_ctx_t *)state;
    duct_view_u8 p = hctx->frame.payload;
    duct_response_reset(&hctx->out);

    if (hctx->stream_id == close_stream_id) {
        if (!hctx->stream_state) {
            hctx->stream_state = (void *)(uintptr_t)1;
            duct_response_close_session(&hctx->out, close_normal);
            return async_yield;
        }
        return async_done;
    }
    if (hctx->stream_id == echo_stream_id) {
        if (!hctx->stream_state) {
            hctx->stream_state = (void *)(uintptr_t)1;
            hctx->out.payload = p;
            hctx->out.flags = fl_send_copy;
            hctx->out.conn_id = duct_conn_id_same;
            hctx->out.stream_id = duct_stream_id_same;
            return async_yield;
        }
        return async_done;
    }
    s_log(hctx->stream_id, p);
    return async_done;
}

static duct_result_t
s_on_session_open([[maybe_unused]] duct_session_t *s,
                  [[maybe_unused]] duct_handle_t tok,
                  [[maybe_unused]] void *user_ctx,
                  [[maybe_unused]] duct_response_t *out,
                  [[maybe_unused]] void *proto_state)
{
    atomic_fetch_add(&g_open_count, 1);
    return rc_ok;
}

/* ── Scenarios ────────────────────────────────────────────────────────── */

static int s_ssl_recv_exact(SSL *ssl, void *buf, size_t n)
{
    size_t got = 0u;
    while (got < n) {
        int r = SSL_read(ssl, (char *)buf + got, (int)(n - got));
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static const char *sc_handshake_and_alpn(SSL *ssl)
{
    const unsigned char *sel = nullptr;
    unsigned int sel_len = 0u;
    SSL_get0_alpn_selected(ssl, &sel, &sel_len);
    if (!sel || sel_len != sizeof(alpn_proto) - 1u || memcmp(sel, alpn_proto, sel_len) != 0)
        return "ALPN negotiation mismatch";
    return nullptr;
}

static const char *sc_echo(SSL *ssl)
{
    uint8_t plain[32];
    size_t plen = s_mux_frame(plain, sizeof plain, echo_stream_id, "echo-me!", 8u);
    if (!plen || SSL_write(ssl, plain, (int)plen) != (int)plen)
        return "echo send failed";
    uint8_t decoded[32];
    if (s_ssl_recv_exact(ssl, decoded, plen) != 0)
        return "echo response not received";
    if (memcmp(decoded, plain, plen) != 0)
        return "echo response content mismatch";
    return nullptr;
}

static const char *sc_close_notify(SSL *ssl)
{
    uint8_t trigger[16];
    size_t tlen = s_mux_frame(trigger, sizeof trigger, close_stream_id, "bye", 3u);
    if (!tlen || SSL_write(ssl, trigger, (int)tlen) != (int)tlen)
        return "close trigger send failed";
    uint8_t buf[4];
    int r = SSL_read(ssl, buf, sizeof buf);
    if (r > 0)
        return "conn still delivering data after close trigger";
    if (SSL_get_error(ssl, r) != SSL_ERROR_ZERO_RETURN)
        return "expected a clean TLS close_notify shutdown";
    return nullptr;
}

/* ── Initiator vtbl: start() emits a ClientHello carrying our SNI ─────── */

static uint8_t g_client_hello[2048];
static size_t g_client_hello_len;

static bool s_capture_append([[maybe_unused]] duct_unseal_ctx_t *self, duct_view_u8 bytes)
{
    if (g_client_hello_len + bytes.size > sizeof g_client_hello)
        return false;
    memcpy(g_client_hello + g_client_hello_len, bytes.data, bytes.size);
    g_client_hello_len += bytes.size;
    return true;
}

static const char *sc_client_start(SSL_CTX *client_ctx)
{
    static const char sni[] = "a4f9m2v7qk3wdu7xh1e5c6duct90b8.duct.software";
    const duct_seal_engine_vtbl_t *vt = nullptr;
    duct_tls_cfg_t cfg = { .ctx = client_ctx, .sni = sni };
    const char *err = nullptr;
    duct_seal_engine_t *e = nullptr;
    if (duct_tls_openssl_vtbl_create(&vt, client_ctx, TLS1_3_VERSION, 0u) != rc_tls_ok)
        return "client engine create failed";
    e = vt->create(vt, &cfg, seal_role_initiator);
    if (!e) {
        err = "client engine create failed";
        goto out;
    }
    duct_unseal_ctx_t ctx = {};
    ctx.tx_append = s_capture_append;
    g_client_hello_len = 0u;
    vt->start(e, &ctx);
    if (g_client_hello_len < 76u)
        err = "start emitted no ClientHello";
    else if (g_client_hello[0] != 0x16 || g_client_hello[1] != 0x03 || g_client_hello[2] != 0x01)
        err = "the first flight is not a TLS handshake record";
    else if (g_client_hello[5] != 0x01)
        err = "the first flight is not a ClientHello";
    else {
        size_t at = 44u + (size_t)g_client_hello[43];
        at += 2u + (size_t)(g_client_hello[at] << 8u | g_client_hello[at + 1u]);
        at += 1u + (size_t)g_client_hello[at];
        if (at + 2u >= g_client_hello_len)
            err = "the ClientHello carries no extensions";
        else {
            size_t ext_end = at + 2u + (size_t)(g_client_hello[at] << 8u | g_client_hello[at + 1u]);
            const uint8_t *host = nullptr;
            size_t host_len = 0u;
            if (ext_end > g_client_hello_len)
                err = "the captured ClientHello is cut short";
            else {
                at += 2u;
                while (at + 4u <= ext_end) {
                    unsigned type = (unsigned)(g_client_hello[at] << 8u | g_client_hello[at + 1u]);
                    size_t len = (size_t)(g_client_hello[at + 2u] << 8u | g_client_hello[at + 3u]);
                    if (at + 4u + len > ext_end)
                        break;
                    if (type == 0u && len > 5u && g_client_hello[at + 4u + 2u] == 0u) {
                        size_t hl = (size_t)(g_client_hello[at + 4u + 3u] << 8u
                                           | g_client_hello[at + 4u + 4u]);
                        if (at + 4u + 5u + hl <= ext_end) {
                            host = g_client_hello + at + 4u + 5u;
                            host_len = hl;
                        }
                        break;
                    }
                    at += 4u + len;
                }
                if (!host || host_len != sizeof sni - 1u || memcmp(host, sni, host_len) != 0)
                    err = "the ClientHello's server name is not the configured one";
            }
        }
    }
out:
    if (e)
        vt->destroy(e);
    duct_tls_openssl_vtbl_destroy(&vt);
    return err;
}

static uint8_t s_c2s[32768], s_s2c[32768], s_plain[32];
static size_t s_c2s_n, s_s2c_n;

static bool s_tx12(duct_unseal_ctx_t *self, duct_view_u8 bytes)
{
    (void)self;
    if (s_c2s_n + bytes.size > sizeof s_c2s)
        return false;
    memcpy(s_c2s + s_c2s_n, bytes.data, bytes.size);
    s_c2s_n += bytes.size;
    return true;
}

static void *s_res12(duct_unseal_ctx_t *self, size_t *cap)
{
    (void)self;
    *cap = sizeof s_plain;
    return s_plain;
}

static bool s_com12(duct_unseal_ctx_t *self, size_t len)
{
    (void)self;
    return len <= sizeof s_plain;
}

static bool s_take_records(uint8_t *buf, size_t *len, int (*eat)(void *, const uint8_t *, size_t), void *eat_ctx)
{
    size_t off = 0u;
    while (*len - off >= 5u) {
        size_t rec = 5u + ((size_t)buf[off + 3] << 8 | buf[off + 4]);
        if (rec > 18432u)
            return false;
        if (off + rec > *len)
            break;
        if (eat(eat_ctx, buf + off, rec) != 0)
            return false;
        off += rec;
    }
    memmove(buf, buf + off, *len - off);
    *len -= off;
    return true;
}

static int s_eat_ssl(void *ssl, const uint8_t *rec, size_t n)
{
    return BIO_write(SSL_get_rbio((SSL *)ssl), rec, (int)n) == (int)n ? 0 : -1;
}

static int s_eat_engine(void *pair, const uint8_t *rec, size_t n)
{
    auto p = (duct_seal_engine_t **)pair;
    duct_unseal_ctx_t ctx = {
        .reserve = s_res12, .commit = s_com12, .tx_append = s_tx12,
    };
    return p[0]->vtbl->unseal(p[0], (duct_view_u8){ (uint8_t *)(uintptr_t)rec, n }, &ctx) == rc_ok ? 0 : -1;
}

static bool s_drain_ssl(SSL *ssl)
{
    auto w = SSL_get_wbio(ssl);
    for (;;) {
        if (s_s2c_n >= sizeof s_s2c)
            return false;
        int n = BIO_read(w, s_s2c + s_s2c_n, (int)(sizeof s_s2c - s_s2c_n));
        if (n <= 0)
            return true;
        s_s2c_n += (size_t)n;
    }
}

static const char *sc_tls12(EVP_PKEY *pkey, X509 *cert)
{
    const duct_seal_engine_vtbl_t *made = nullptr;
    const duct_seal_engine_vtbl_t *mixed_vt = nullptr;
    SSL_CTX *probe = SSL_CTX_new(TLS_client_method());
    SSL_CTX *mixed = SSL_CTX_new(TLS_client_method());
    const char *pre = nullptr;
    if (!probe || !mixed)
        pre = "probe ctx failed";
    else if (duct_tls_openssl_vtbl_create(&made, probe, TLS1_3_VERSION, 0u) != rc_tls_ok
             || made->pdu_overhead != 17u || made->engine_hs_budget == 0u)
        pre = "tls 1.3 vtbl overhead is not 17";
    else if (SSL_CTX_set_cipher_list(mixed,
                 "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-SHA256") != 1)
        pre = "mixed cipher list failed";
    else if (duct_tls_openssl_vtbl_create(&mixed_vt, mixed, TLS1_2_VERSION, 0u) != rc_tls_cipher_mix)
        pre = "mixed tls 1.2 cipher list was not a cipher mix";
    else {
        duct_tls_cfg_t named = { .ctx = probe, .sni = "responder.example" };
        duct_seal_engine_t *rejected = made->create(made, &named, seal_role_responder);
        if (rejected) {
            made->destroy(rejected);
            pre = "responder accepted a server name";
        }
    }
    duct_tls_openssl_vtbl_destroy(&made);
    duct_tls_openssl_vtbl_destroy(&mixed_vt);
    SSL_CTX_free(probe);
    SSL_CTX_free(mixed);
    if (pre)
        return pre;
    SSL_CTX *ccm8 = SSL_CTX_new(TLS_client_method());
    SSL_CTX *ccm_mix = SSL_CTX_new(TLS_client_method());
    const duct_seal_engine_vtbl_t *ccm8_vt = nullptr;
    const duct_seal_engine_vtbl_t *ccm_mix_vt = nullptr;
    if (!ccm8 || !ccm_mix)
        return "ccm ctx failed";
    /* The library admits this suite at security level 0 alone. */
    SSL_CTX_set_security_level(ccm8, 0);
    SSL_CTX_set_security_level(ccm_mix, 0);
    if (SSL_CTX_set_cipher_list(ccm8, "ECDHE-ECDSA-AES128-CCM8") != 1
        || SSL_CTX_set_cipher_list(ccm_mix, "ECDHE-ECDSA-AES128-CCM8:ECDHE-ECDSA-AES128-GCM-SHA256") != 1) {
        SSL_CTX_free(ccm8);
        SSL_CTX_free(ccm_mix);
        return "ccm cipher list failed";
    }
    if (duct_tls_openssl_vtbl_create(&ccm8_vt, ccm8, TLS1_2_VERSION, 0u) != rc_tls_ok
        || ccm8_vt->pdu_overhead != 16u) {
        duct_tls_openssl_vtbl_destroy(&ccm8_vt);
        SSL_CTX_free(ccm8);
        SSL_CTX_free(ccm_mix);
        return "ccm8 vtbl overhead is not 16";
    }
    if (duct_tls_openssl_vtbl_create(&ccm_mix_vt, ccm_mix, TLS1_2_VERSION, 0u) != rc_tls_cipher_mix) {
        duct_tls_openssl_vtbl_destroy(&ccm8_vt);
        duct_tls_openssl_vtbl_destroy(&ccm_mix_vt);
        SSL_CTX_free(ccm8);
        SSL_CTX_free(ccm_mix);
        return "ccm8 mixed with gcm was not a cipher mix";
    }
    duct_tls_openssl_vtbl_destroy(&ccm8_vt);
    duct_tls_openssl_vtbl_destroy(&ccm_mix_vt);
    SSL_CTX_free(ccm8);
    SSL_CTX_free(ccm_mix);
    SSL_CTX *unknown = SSL_CTX_new(TLS_client_method());
    const duct_seal_engine_vtbl_t *bad = nullptr;
    if (!unknown)
        return "unknown-version ctx failed";
    if (duct_tls_openssl_vtbl_create(&bad, unknown, 0x0305, 0u) != rc_tls_version) {
        duct_tls_openssl_vtbl_destroy(&bad);
        SSL_CTX_free(unknown);
        return "unknown tls version was not refused as a version";
    }
    SSL_CTX_free(unknown);
    SSL_CTX *empty = SSL_CTX_new(TLS_client_method());
    const duct_seal_engine_vtbl_t *empty_vt = nullptr;
    duct_tls_openssl_rc_t empty_rc;
    if (!empty)
        return "empty-list ctx failed";
    if (SSL_CTX_set_ciphersuites(empty, "") != 1) {
        SSL_CTX_free(empty);
        return "openssl refused an empty ciphersuite list";
    }
    empty_rc = duct_tls_openssl_vtbl_create(&empty_vt, empty, TLS1_3_VERSION, 0u);
    duct_tls_openssl_vtbl_destroy(&empty_vt);
    SSL_CTX_free(empty);
    if (empty_rc != rc_tls_no_cipher)
        return "empty tls 1.3 cipher list was not refused";

    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL *ssl = nullptr;
    duct_seal_engine_t *eng = nullptr;
    const duct_seal_engine_vtbl_t *vt = nullptr;
    const char *err = nullptr;
    if (!sctx || !cctx) {
        err = "tls 1.2 ctx failed";
        goto done;
    }
    if (SSL_CTX_use_certificate(sctx, cert) != 1 || SSL_CTX_use_PrivateKey(sctx, pkey) != 1) {
        err = "tls 1.2 cert failed";
        goto done;
    }
    if (SSL_CTX_set_cipher_list(sctx, "ECDHE-ECDSA-AES128-GCM-SHA256") != 1
        || SSL_CTX_set_cipher_list(cctx, "ECDHE-ECDSA-AES128-GCM-SHA256") != 1) {
        err = "tls 1.2 cipher list failed";
        goto done;
    }
    if (duct_tls_openssl_vtbl_create(&vt, cctx, TLS1_2_VERSION, 0u) != rc_tls_ok
        || vt->pdu_overhead != 24u) {
        err = "tls 1.2 create failed";
        goto done;
    }
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, nullptr);
    ssl = SSL_new(sctx);
    if (!ssl) {
        err = "tls 1.2 SSL_new failed";
        goto done;
    }
    BIO *rbio = BIO_new(BIO_s_mem()), *wbio = BIO_new(BIO_s_mem());
    if (!rbio || !wbio) {
        if (rbio) BIO_free(rbio);
        if (wbio) BIO_free(wbio);
        err = "tls 1.2 bio failed";
        goto done;
    }
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_accept_state(ssl);

    duct_tls_cfg_t cfg = { .ctx = cctx, .sni = "tls12.example" };
    eng = vt->create(vt, &cfg, seal_role_initiator);
    if (!eng) {
        err = "tls 1.2 engine create failed";
        goto done;
    }
    s_c2s_n = s_s2c_n = 0u;
    duct_unseal_ctx_t start_ctx = { .tx_append = s_tx12 };
    vt->start(eng, &start_ctx);
    bool up = false;
    for (int i = 0; i < 12 && !up; ++i) {
        if (!s_take_records(s_c2s, &s_c2s_n, s_eat_ssl, ssl)) {
            err = "tls 1.2 server rejected a record";
            goto done;
        }
        if (!SSL_is_init_finished(ssl)) {
            int hs = SSL_do_handshake(ssl);
            if (hs != 1 && SSL_get_error(ssl, hs) != SSL_ERROR_WANT_READ) {
                err = "tls 1.2 server handshake failed";
                goto done;
            }
        }
        if (!s_drain_ssl(ssl)) {
            err = "tls 1.2 server flight did not fit";
            goto done;
        }
        duct_seal_engine_t *slot = eng;
        if (!s_take_records(s_s2c, &s_s2c_n, s_eat_engine, &slot)) {
            err = "tls 1.2 client rejected a record";
            goto done;
        }
        up = SSL_is_init_finished(ssl) && vt->seal_size(eng, 1u) != 0u;
    }
    if (!up || SSL_version(ssl) != TLS1_2_VERSION) {
        err = "tls 1.2 did not negotiate";
        goto done;
    }
    char ping[] = "ping";
    size_t sealed_len = vt->seal_size(eng, sizeof ping - 1u);
    if (sealed_len != sizeof ping - 1u + 5u + 24u) {
        err = "tls 1.2 record overhead is not 24";
        goto done;
    }
    uint8_t dst[64];
    vt->seal(eng, &(duct_view_u8){ (uint8_t *)ping, sizeof ping - 1u }, 1u,
            (duct_view_u8){ dst, sizeof dst });
    if (BIO_write(SSL_get_rbio(ssl), dst, (int)sealed_len) != (int)sealed_len) {
        err = "tls 1.2 app write failed";
        goto done;
    }
    char got[8];
    int n = SSL_read(ssl, got, sizeof got);
    if (n != (int)(sizeof ping - 1u) || memcmp(got, ping, sizeof ping - 1u) != 0)
        err = "tls 1.2 app data mismatch";

done:
    if (eng)
        eng->vtbl->destroy(eng);
    if (ssl)
        SSL_free(ssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    duct_tls_openssl_vtbl_destroy(&vt);
    return err;
}

static const char *sc_cbc(EVP_PKEY *pkey, X509 *cert)
{
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    SSL *ssl = nullptr;
    duct_seal_engine_t *eng = nullptr;
    const duct_seal_engine_vtbl_t *vt = nullptr;
    const char *err = nullptr;
    uint8_t dst[160];
    if (!sctx || !cctx) {
        err = "cbc ctx failed";
        goto done;
    }
    if (SSL_CTX_use_certificate(sctx, cert) != 1 || SSL_CTX_use_PrivateKey(sctx, pkey) != 1
        || SSL_CTX_set_cipher_list(sctx, "ECDHE-ECDSA-AES128-SHA256") != 1
        || SSL_CTX_set_cipher_list(cctx, "ECDHE-ECDSA-AES128-SHA256") != 1
        || duct_tls_openssl_vtbl_create(&vt, cctx, TLS1_2_VERSION, 0u) != rc_tls_ok
        || vt->pdu_overhead != 64u) {
        err = "cbc ctx setup failed";
        goto done;
    }
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, nullptr);
    ssl = SSL_new(sctx);
    if (!ssl) {
        err = "cbc SSL_new failed";
        goto done;
    }
    BIO *rbio = BIO_new(BIO_s_mem()), *wbio = BIO_new(BIO_s_mem());
    if (!rbio || !wbio) {
        if (rbio) BIO_free(rbio);
        if (wbio) BIO_free(wbio);
        err = "cbc bio failed";
        goto done;
    }
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_accept_state(ssl);
    duct_tls_cfg_t cfg = { .ctx = cctx, .sni = "cbc.example" };
    eng = vt->create(vt, &cfg, seal_role_initiator);
    if (!eng) {
        err = "cbc engine create failed";
        goto done;
    }
    s_c2s_n = s_s2c_n = 0u;
    duct_unseal_ctx_t start_ctx = { .tx_append = s_tx12 };
    vt->start(eng, &start_ctx);
    bool up = false;
    for (int i = 0; i < 12 && !up; ++i) {
        if (!s_take_records(s_c2s, &s_c2s_n, s_eat_ssl, ssl)) {
            err = "cbc server rejected a record";
            goto done;
        }
        if (!SSL_is_init_finished(ssl)) {
            int hs = SSL_do_handshake(ssl);
            if (hs != 1 && SSL_get_error(ssl, hs) != SSL_ERROR_WANT_READ) {
                err = "cbc server handshake failed";
                goto done;
            }
        }
        if (!s_drain_ssl(ssl)) {
            err = "cbc server flight did not fit";
            goto done;
        }
        duct_seal_engine_t *slot = eng;
        if (!s_take_records(s_s2c, &s_s2c_n, s_eat_engine, &slot)) {
            err = "cbc client rejected a record";
            goto done;
        }
        up = SSL_is_init_finished(ssl) && vt->seal_size(eng, 1u) != 0u;
    }
    if (!up || SSL_version(ssl) != TLS1_2_VERSION) {
        err = "cbc did not negotiate";
        goto done;
    }
    static const struct { size_t len; size_t sealed; } samples[] = {
        { 16u, 16u + 5u + 64u },
        { 15u, 15u + 5u + 49u },
    };
    for (size_t s = 0; s < 2u; ++s) {
        uint8_t plain[16];
        memset(plain, 0x11, samples[s].len);
        size_t sealed_len = vt->seal_size(eng, samples[s].len);
        if (sealed_len != samples[s].sealed) {
            err = "cbc record overhead mismatch";
            goto done;
        }
        vt->seal(eng, &(duct_view_u8){ plain, samples[s].len }, 1u,
                (duct_view_u8){ dst, sizeof dst });
        if (BIO_write(SSL_get_rbio(ssl), dst, (int)sealed_len) != (int)sealed_len) {
            err = "cbc app write failed";
            goto done;
        }
        uint8_t got[16];
        int n = SSL_read(ssl, got, sizeof got);
        if (n != (int)samples[s].len || memcmp(got, plain, samples[s].len) != 0) {
            err = "cbc app data mismatch";
            goto done;
        }
    }

done:
    if (eng)
        eng->vtbl->destroy(eng);
    if (ssl)
        SSL_free(ssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    duct_tls_openssl_vtbl_destroy(&vt);
    return err;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);

    /* Every early-return goes through cleanup: below, which frees whatever
     * of these has been created so far (each free is nullptr/no-op-safe) --
     * pre-declared here, not at first use, specifically to support that. */
    EVP_PKEY *pkey = nullptr;
    X509 *cert = nullptr;
    SSL_CTX *server_ctx = nullptr,
            *client_ctx = nullptr;
    duct_engine_t *io = nullptr;
    duct_wire_t *inner = nullptr,
                *tls_wire = nullptr;
    const duct_seal_engine_vtbl_t *server_vt = nullptr;
    duct_tls_cfg_t server_cfg = {};
    duct_proto_t *proto = nullptr;
    duct_sock_t fd = duct_sock_bad;
    SSL *ssl = nullptr;
    bool thread_started = false;
    pthread_t th;
    const char *err = nullptr;

    if (!s_make_self_signed(&pkey, &cert)) { err = "self-signed cert generation failed"; goto cleanup; }
    err = sc_tls12(pkey, cert);
    if (err) goto cleanup;
    err = sc_cbc(pkey, cert);
    if (err) goto cleanup;

    server_ctx = SSL_CTX_new(TLS_server_method());
    client_ctx = SSL_CTX_new(TLS_client_method());
    if (!server_ctx || !client_ctx) { err = "SSL_CTX_new failed"; goto cleanup; }
    if (SSL_CTX_use_certificate(server_ctx, cert) != 1
        || SSL_CTX_use_PrivateKey(server_ctx, pkey) != 1) {
        err = "server cert/key install failed";
        goto cleanup;
    }
    SSL_CTX_set_alpn_select_cb(server_ctx, s_alpn_select_cb, nullptr);
    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_NONE, nullptr);
    if (SSL_CTX_set_alpn_protos(client_ctx, client_alpn_wire, sizeof client_alpn_wire) != 0) {
        err = "client ALPN setup failed";
        goto cleanup;
    }

    io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    if (!io) { err = "io create failed"; goto cleanup; }

    inner = mux_wire_create();
    if (!inner) { err = "inner wire create failed"; goto cleanup; }
    if (duct_tls_openssl_vtbl_create(&server_vt, server_ctx, TLS1_3_VERSION, 0u) != rc_tls_ok) {
        err = "tls vtbl create failed";
        goto cleanup;
    }
    server_cfg = (duct_tls_cfg_t){ .ctx = server_ctx };
    tls_wire = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
            .inner = inner, .engine = server_vt,
            .engine_cfg = &server_cfg, .role = seal_role_responder,
            .framing = seal_framing_stream });
    if (!tls_wire) { err = "tls wire create failed"; goto cleanup; }
    proto = duct_proto_create(&(duct_proto_cfg_t){
        .name = "tls-openssl", .wire = tls_wire,
        .flags = fl_proto_multiplexed,
        .on_frame = s_on_frame,
        .handler_kind = handler_async, .handler_async = s_handler,
        .on_session_open = s_on_session_open,
    });
    if (!proto) { err = "proto create failed"; goto cleanup; }

    uint16_t port = 0u;
    if (duct_io_listen(io, "127.0.0.1", &port, proto) != rc_ok) { err = "listen failed"; goto cleanup; }
    if (pthread_create(&th, nullptr, th_run, io) != 0) { err = "thread create failed"; goto cleanup; }
    thread_started = true;

    fd = th_connect(port);
    if (fd == duct_sock_bad) {
        err = "connect failed";
    } else if (!(ssl = SSL_new(client_ctx))) {
        err = "SSL_new failed";
    } else {
        SSL_set_fd(ssl, (int)fd);
        if (SSL_connect(ssl) != 1) {
            err = "SSL_connect failed";
        } else if (!th_wait_int(&g_open_count, 1, 2000u)) {
            err = "session not opened";
        } else {
            if (!err) err = sc_handshake_and_alpn(ssl);
            if (!err) err = sc_echo(ssl);
            if (!err) err = sc_close_notify(ssl);
        }
    }
    if (!err) err = sc_client_start(client_ctx);

cleanup:
    if (ssl) SSL_free(ssl);
    if (fd != duct_sock_bad) duct_sock_close(fd);
    if (thread_started) {
        duct_engine_stop(io);
        pthread_join(th, nullptr);
    }
    duct_engine_destroy(io);
    duct_proto_destroy(proto);
    if (tls_wire) duct_wire_destroy(tls_wire);
    if (inner) duct_wire_destroy(inner);
    duct_tls_openssl_vtbl_destroy(&server_vt);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);
    X509_free(cert);
    EVP_PKEY_free(pkey);

    if (err) {
        fprintf(stderr, "tls_openssl: %s\n", err);
        ERR_print_errors_fp(stderr);
        return 1;
    }
    printf("tls_openssl: OK (real OpenSSL handshake+ALPN, echo, close_notify)\n");
    return 0;
}
