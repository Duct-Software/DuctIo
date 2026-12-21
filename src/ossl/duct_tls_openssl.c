/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_tls_openssl.c
 *  @brief OpenSSL memory-BIO adapter.
 *
 *  An @c SSL object is irreversibly stateful: once a record's bytes reach
 *  @c BIO_write, @c SSL_do_handshake / @c SSL_read may already have advanced
 *  past them. @c unseal therefore answers every record with one of two
 *  verdicts — @c rc_ok once its bytes are absorbed, even with the handshake
 *  or a cleartext frame still in progress, or @c rc_invalid_arg on a fatal
 *  one. @ref s_unseal carries the full mapping.
 */

#include "duct_tls_openssl.h"
#include "duct_core.h"
#include "duct_logger.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#include <string.h>

/** @brief Real TLS record cleartext cap.
 *  Pinned into the @c SSL via @c create's @c SSL_set_max_send_fragment, so
 *  @c seal's per-chunk @c SSL_write calls and @c seal_size's formula derive
 *  one record count.
 */
static constexpr size_t s_record_ct_max = 16384u;
static constexpr size_t s_aead_tag_size = 16u;
static constexpr size_t s_tls13_content_type = 1u;
static constexpr size_t s_tls12_explicit_nonce = 8u;
static constexpr size_t s_tls13_expansion = s_tls13_content_type + s_aead_tag_size;
static constexpr size_t s_tls13_ccm8_expansion = s_tls13_content_type + 8u;
static constexpr size_t s_tls12_gcm_expansion = s_tls12_explicit_nonce + s_aead_tag_size;
static constexpr size_t s_tls12_ccm8_expansion = s_tls12_explicit_nonce + 8u;
static constexpr size_t s_tls12_aead_expansion = s_aead_tag_size;
/** @brief Suite ids carrying the 8-octet CCM tag: TLS 1.2 by RFC 6655, RFC 7251 and RFC 8442,
 *  TLS 1.3 by RFC 9846. CCM and CCM8 share one EVP cipher, so the tag length lives only in
 *  the suite id; both registry ranges are closed, the set stands. */
static constexpr uint16_t s_ccm8_ids[] = {
    0xc0a0u, 0xc0a1u, 0xc0a2u, 0xc0a3u, /* 1.2: RSA, DHE_RSA */
    0xc0a8u, 0xc0a9u, 0xc0aau, 0xc0abu, /* 1.2: PSK, DHE_PSK */
    0xc0aeu, 0xc0afu,                   /* 1.2: ECDHE_ECDSA */
    0xd003u,                            /* 1.2: ECDHE_PSK, RFC 8442 */
    0x1305u,                            /* 1.3: AES_128_CCM_8_SHA256, RFC 9846 */
};
/** @brief Default @c engine_hs_budget for this vtbl.
 *  Generous for one small EC leaf certificate's whole TLS 1.3 flight —
 *  ServerHello..Finished, no intermediates; a large RSA chain needs more.
 */
static constexpr size_t s_engine_hs_budget = 16384u;

typedef struct {
    struct duct_seal_engine base;
    SSL *ssl;
    /** @brief Per-conn scratch, s_record_ct_max bytes.
     *  Shared by seal()'s per-record cleartext staging and by wbio-draining
     *  in unseal/close_notify; this codec's single worker-thread owner
     *  serializes the two uses.
     */
    duct_ptr_t(uint8_t) scratch;
} openssl_engine_t;

typedef struct {
    size_t fixed;
    size_t block;
    size_t mac;
} s_exp_t;

/** @brief Whether @p cipher is a CCM suite with the 8-octet tag. */
static bool s_ccm8(const SSL_CIPHER *cipher)
{
    auto id = (uint16_t)SSL_CIPHER_get_id(cipher);
    for (size_t i = 0u; i < sizeof s_ccm8_ids / sizeof s_ccm8_ids[0]; ++i)
        if (s_ccm8_ids[i] == id)
            return true;
    return false;
}

static s_exp_t s_exp(const SSL_CIPHER *cipher, int ver)
{
    int nid = SSL_CIPHER_get_cipher_nid(cipher);
    const EVP_CIPHER *evp = EVP_get_cipherbynid(nid);
    unsigned long flags;
    int mode, block, mac;
    const EVP_MD *md;
    s_exp_t e = {};
    if (!evp)
        return e;
    flags = EVP_CIPHER_get_flags(evp);
    mode = EVP_CIPHER_get_mode(evp);
    if (flags & EVP_CIPH_FLAG_AEAD_CIPHER) {
        if (ver >= TLS1_3_VERSION)
            e.fixed = s_ccm8(cipher) ? s_tls13_ccm8_expansion : s_tls13_expansion;
        else if (mode == EVP_CIPH_CCM_MODE)
            e.fixed = s_ccm8(cipher) ? s_tls12_ccm8_expansion : s_tls12_gcm_expansion;
        else
            e.fixed = mode == EVP_CIPH_GCM_MODE ? s_tls12_gcm_expansion : s_tls12_aead_expansion;
        return e;
    }
    if (mode != EVP_CIPH_CBC_MODE || ver >= TLS1_3_VERSION)
        return e;
    block = EVP_CIPHER_get_block_size(evp);
    md = EVP_get_digestbynid(SSL_CIPHER_get_digest_nid(cipher));
    mac = md ? EVP_MD_get_size(md) : 0;
    if (block <= 1 || mac <= 0)
        return e;
    e.block = (size_t)block;
    e.mac = (size_t)mac;
    e.fixed = (ver >= TLS1_1_VERSION ? e.block : 0u) + e.mac;
    return e;
}

static duct_tls_openssl_rc_t s_list_overhead(SSL_CTX *ctx, int ver, size_t *overhead)
{
    SSL *probe = nullptr;
    STACK_OF(SSL_CIPHER) *sk = nullptr;
    size_t got = 0u;
    duct_tls_openssl_rc_t rc = rc_tls_ok;
    int n;
    *overhead = 0u;
    if (ver <= 0)
        return rc_tls_version;
    probe = SSL_new(ctx);
    if (!probe)
        return rc_tls_no_memory;
    if (SSL_set_min_proto_version(probe, ver) != 1 || SSL_set_max_proto_version(probe, ver) != 1) {
        SSL_free(probe);
        return rc_tls_version;
    }
    sk = SSL_get1_supported_ciphers(probe);
    n = sk ? sk_SSL_CIPHER_num(sk) : 0;
    if (n == 0)
        rc = rc_tls_no_cipher;
    for (int i = 0; rc == rc_tls_ok && i < n; ++i) {
        s_exp_t e = s_exp(sk_SSL_CIPHER_value(sk, i), ver);
        size_t one = !e.fixed ? 0u : e.block ? e.fixed + e.block : e.fixed;
        if (!one)
            rc = rc_tls_unsupported;
        else if (got && one != got)
            rc = rc_tls_cipher_mix;
        else
            got = one;
    }
    sk_SSL_CIPHER_free(sk);
    SSL_free(probe);
    if (rc == rc_tls_ok)
        *overhead = got;
    return rc;
}

static size_t s_record_body(const SSL *ssl, size_t chunk)
{
    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    s_exp_t e;
    size_t pad;
    if (!cipher)
        return 0u;
    e = s_exp(cipher, SSL_version(ssl));
    if (!e.fixed)
        return 0u;
    if (!e.block)
        return e.fixed;
    pad = e.block - ((chunk + e.mac) % e.block);
    return e.fixed + pad;
}

duct_zero_regs static duct_seal_engine_t *s_create_ver(const duct_seal_engine_vtbl_t *self, SSL_CTX *ctx,
                                                      duct_seal_role_t role, int ver)
{
    /* A role naming neither side is refused here as well as at wire
     * construction: the table from duct_tls_openssl_vtbl_create is public, so
     * this create is reachable without duct_wire_create_sealed validating one.
     * The ternary below reads every other value as the initiator side, so an
     * unchecked seal_role_unset puts a responder into a client handshake. */
    bool role_ok = duct_seal_role_valid(role);
    duct_do_if(!role_ok, return nullptr);

    BIO *rbio = nullptr,
        *wbio = nullptr;
    openssl_engine_t *e = nullptr;

    duct_do_if(!ctx || ver <= 0, return nullptr);
    auto ssl = SSL_new(ctx);
    duct_do_if(!ssl, return nullptr);
    if (!SSL_set_min_proto_version(ssl, ver)
        || !SSL_set_max_proto_version(ssl, ver)
        || !SSL_set_max_send_fragment(ssl, (long)s_record_ct_max))
        goto fail;
    SSL_set_options(ssl, SSL_OP_NO_RENEGOTIATION);

    rbio = BIO_new(BIO_s_mem());
    wbio = BIO_new(BIO_s_mem());
    if (!rbio || !wbio)
        goto fail;
    SSL_set_bio(ssl, rbio, wbio); /* ssl owns both from here on */
    rbio = wbio = nullptr;        /* cleared: the fail path frees them via SSL_free */
    role == seal_role_responder ? SSL_set_accept_state(ssl)
                                : SSL_set_connect_state(ssl);

    e = duct_new(openssl_engine_t);
    if (!e)
        goto fail;
    e->ssl = ssl;
    e->scratch = duct_new_secret(uint8_t, s_record_ct_max);
    if (!e->scratch)
        goto fail;
    e->base.vtbl = self;
    return &e->base;

fail:
    if (rbio) BIO_free(rbio);
    if (wbio) BIO_free(wbio);
    SSL_free(ssl); /* also frees rbio/wbio once SSL_set_bio has run */
    duct_del(e);   /* null-safe: frees the scratch with the engine */
    return nullptr;
}

duct_zero_regs static void s_destroy(duct_seal_engine_t *eng)
{
    auto e = DUCT_CAST(openssl_engine_t, base, eng);
    SSL_free(e->ssl);
    duct_del(e->scratch);
    duct_del(e);
}

duct_zero_regs static duct_seal_engine_t *s_create_bound(const duct_seal_engine_vtbl_t *self, void *cfg,
                                                         duct_seal_role_t role)
{
    auto cc = (duct_tls_cfg_t *)cfg;
    auto ctx = cc ? cc->ctx : nullptr;
    int ver = ctx ? (int)SSL_CTX_get_min_proto_version(ctx) : 0;
    if (!self || self->pdu_overhead == 0u || !ver || ver != (int)SSL_CTX_get_max_proto_version(ctx))
        return nullptr;
    if (cc->sni && role != seal_role_initiator)
        return nullptr;
    auto e = DUCT_CAST(openssl_engine_t, base, s_create_ver(self, ctx, role, ver));
    if (!e)
        return nullptr;
    if (cc->sni && !SSL_set_tlsext_host_name(e->ssl, cc->sni)) {
        s_destroy(&e->base);
        return nullptr;
    }
    return &e->base;
}

/** @brief Drain every byte OpenSSL has queued for egress into
 *  @p ctx->tx_append.
 *
 *  Queued egress is a handshake flight, an alert, or a session ticket;
 *  drained s_record_ct_max per call.
 *  @return false when tx_append refused the bytes, engine_hs_budget
 *  exhausted; the caller turns that into a fatal result, since draining
 *  already took those bytes out of wbio.
 */
static duct_result_t s_drain_wbio(openssl_engine_t *e, duct_unseal_ctx_t *ctx)
{
    auto wbio = SSL_get_wbio(e->ssl);
    for (size_t pending; (pending = (size_t)BIO_pending(wbio)) > 0u; ) {
        size_t chunk = duct_min(pending, s_record_ct_max);
        int n = BIO_read(wbio, duct_at(e->scratch), (int)chunk);
        /* On a memory BIO owned by this one worker thread, BIO_read hands
         * over exactly what BIO_pending just reported. */
        if (n <= 0)
            return rc_invalid_arg;
        if (!ctx->tx_append(ctx, (duct_view_u8){ .data = duct_at(e->scratch), .size = (size_t)n }))
            return rc_invalid_arg;
    }
    return rc_ok;
}

/** @brief Consume one full TLS record.
 *
 *  Io-side framing already guarantees @p record is exactly one record,
 *  header included. @c BIO_write comes first and consumes the record for
 *  good: from there on @c SSL_do_handshake / @c SSL_read may have advanced
 *  past those bytes, so every outcome below is terminal for this record.
 *  - Mid-handshake, @c SSL_ERROR_WANT_READ: bytes absorbed, the next
 *   handshake step awaits more — @c rc_ok, no cleartext.
 *  - Post-handshake, @c SSL_ERROR_ZERO_RETURN, the peer's own TLS
 *   close_notify, or @c SSL_ERROR_WANT_READ, a control message such as a
 *   session ticket: @c rc_ok, no cleartext; the io thread owns close
 *   detection.
 *  - Any other @c SSL_get_error result, or @c tx_append failing while
 *   draining egress: @c rc_invalid_arg, fatal.
 */
static duct_result_t
s_unseal(duct_seal_engine_t *eng, duct_view_u8 record, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(openssl_engine_t, base, eng);
    auto rbio = SSL_get_rbio(e->ssl);
    int wrote = BIO_write(rbio, record.data, (int)record.size);
    duct_do_if(wrote != (int)record.size, return rc_invalid_arg);

    if (!SSL_is_init_finished(e->ssl)) {
        int rc = SSL_do_handshake(e->ssl);
        if (rc != 1) {
            int err = SSL_get_error(e->ssl, rc);
            duct_do_if(err != SSL_ERROR_WANT_READ, return rc_invalid_arg);
        }
        if (SSL_is_init_finished(e->ssl) && !s_record_body(e->ssl, 0u))
            return rc_invalid_arg;
    } else {
        size_t cap = 0u;
        auto ct = (uint8_t *)ctx->reserve(ctx, &cap);
        int n = SSL_read(e->ssl, ct, (int)cap);
        if (n <= 0) {
            int err = SSL_get_error(e->ssl, n);
            duct_do_if(err != SSL_ERROR_ZERO_RETURN && err != SSL_ERROR_WANT_READ,
                      return rc_invalid_arg);
        } else {
            bool published = ctx->commit(ctx, (size_t)n);
            duct_do_if(!published, return rc_invalid_arg);
        }
    }
    return s_drain_wbio(e, ctx);
}

/** @brief Sealed byte count for @p ct_len.
 *
 *  0 while the handshake runs, otherwise one record per chunk of
 *  s_record_ct_max, each chunk plus its header and s_record_body.
 *  s_seal chunks the same way, so the two agree on the byte count
 *  s_tls_on_pack reserves its TX span from.
 */
static size_t s_seal_size(duct_seal_engine_t *eng, size_t ct_len)
{
    auto e = DUCT_CAST(openssl_engine_t, base, eng);
    if (!SSL_is_init_finished(e->ssl))
        return 0u;
    size_t remaining = ct_len;
    size_t total = 0u;
    do {
        size_t chunk = remaining > s_record_ct_max ? s_record_ct_max : remaining;
        size_t body = s_record_body(e->ssl, chunk);
        if (!body)
            return 0u;
        total += chunk + duct_tls_record_hdr_size + body;
        if (ct_len == 0u)
            break;
        remaining -= chunk;
    } while (remaining > 0u);
    return total;
}

/** @brief Seal @p spans as one logical cleartext stream into @p dst.
 *
 *  One @c SSL_write per s_record_ct_max-sized chunk keeps the record count
 *  equal to seal_size's own `n`, which the reserved @p dst span is sized for.
 *  Each chunk's cleartext is gathered into the reusable @c scratch buffer
 *  first, since @c SSL_write takes one contiguous span, then sealed straight
 *  into @p dst at the running offset.
 *
 *  A 0-byte @p total or a null @p dst returns @c rc_invalid_arg: @c SSL_write
 *  emits no record for the empty case, so seal_size's reserved span would
 *  reach the peer uninitialized. The TLS wire's own on_pack keeps that case
 *  away from here while this vtbl leaves @c seals_empty false.
 */
static duct_result_t s_seal(duct_seal_engine_t *eng, const duct_view_u8 *spans, size_t n_spans, duct_view_u8 dst)
{
    auto e = DUCT_CAST(openssl_engine_t, base, eng);
    auto out = dst.data;
    size_t rem_cap = dst.size;
    size_t total = 0u;
    for (size_t i = 0u; i < n_spans; ++i)
        total += spans[i].size;
    if (total == 0u || !out)
        return rc_invalid_arg;

    size_t span_i = 0u, span_off = 0u, remaining = total;
    while (remaining > 0u) {
        size_t chunk = duct_min(remaining, s_record_ct_max);
        size_t written = 0u;
        while (written < chunk) {
            if (span_off == spans[span_i].size) { ++span_i; span_off = 0u; continue; }
            size_t avail = spans[span_i].size - span_off;
            size_t take = duct_min(avail, chunk - written);
            memcpy(duct_at(e->scratch) + written, (const uint8_t *)spans[span_i].data + span_off, take);
            span_off += take;
            written += take;
        }
        int wrote = SSL_write(e->ssl, duct_at(e->scratch), (int)chunk);
        duct_fatal(wrote != (int)chunk,
                   "ssl_write short: expected=%zu wrote=%d ssl_err=%d",
                   chunk, wrote, SSL_get_error(e->ssl, wrote));
        auto wbio = SSL_get_wbio(e->ssl);
        int pending = BIO_pending(wbio);
        size_t body = s_record_body(e->ssl, chunk);
        /* One SSL_write(chunk) queues exactly one app-data record
         * (chunk + hdr + overhead). Checked before BIO_read: a record
         * coalesced alongside it — KeyUpdate, a deferred ticket, since the
         * SSL_CTX is the caller's own — puts more in the BIO than seal_size
         * budgeted for this chunk, and BIO_read overruns the reserved span. */
        size_t expected = chunk + duct_tls_record_hdr_size + body;
        duct_fatal(!body || (size_t)pending != expected || (size_t)pending > rem_cap,
                   "span mismatch: expected=%zu (chunk=%zu hdr=%zu body=%zu)"
                   " pending=%d rem_cap=%zu",
                   expected, chunk, duct_tls_record_hdr_size, body, pending, rem_cap);
        int got = BIO_read(wbio, out, pending);
        duct_fatal(got != pending, "bio_read short: pending=%d got=%d", pending, got);
        out += got;
        rem_cap -= (size_t)got;
        remaining -= chunk;
    }
    return rc_ok;
}

duct_zero_regs static void s_close_notify(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(openssl_engine_t, base, eng);
    SSL_shutdown(e->ssl); /* first call sends our close_notify and returns
                             at once, with the peer's reply still outstanding */
    duct_discard s_drain_wbio(e, ctx);
}

duct_zero_regs static void s_start(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(openssl_engine_t, base, eng);
    if (SSL_is_server(e->ssl))
        return;
    duct_discard SSL_do_handshake(e->ssl);
    duct_discard s_drain_wbio(e, ctx);
}

duct_tls_openssl_rc_t duct_tls_openssl_vtbl_create(const duct_seal_engine_vtbl_t **out, SSL_CTX *ctx,
                                               int version, size_t hs_budget)
{
    size_t overhead = 0u;
    duct_seal_engine_vtbl_t *vt = nullptr;
    duct_tls_openssl_rc_t rc;
    if (out)
        *out = nullptr;
    if (!out || !ctx)
        return rc_tls_invalid_arg;
    rc = s_list_overhead(ctx, version, &overhead);
    if (rc != rc_tls_ok)
        return rc;
    vt = duct_new(duct_seal_engine_vtbl_t);
    if (!vt)
        return rc_tls_no_memory;
    if (SSL_CTX_set_min_proto_version(ctx, version) != 1
        || SSL_CTX_set_max_proto_version(ctx, version) != 1) {
        duct_del(vt);
        return rc_tls_version;
    }
    *vt = (duct_seal_engine_vtbl_t){
        .name = "tls",
        .create = s_create_bound,
        .destroy = s_destroy,
        .unseal = s_unseal,
        .start = s_start,
        .pdu_hdr_size = duct_tls_record_hdr_size,
        .pdu_len = duct_tls_record_len,
        .pdu_overhead = overhead,
        .pdu_ct_max = s_record_ct_max,
        .engine_hs_budget = hs_budget != 0u ? hs_budget : s_engine_hs_budget,
        .seal_size = s_seal_size,
        .seal = s_seal,
        .close_notify = s_close_notify,
    };
    *out = vt;
    return rc_tls_ok;
}

void duct_tls_openssl_vtbl_destroy(const duct_seal_engine_vtbl_t **vt)
{
    if (vt)
        duct_del(*vt);
}
