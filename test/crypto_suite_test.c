/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#include "duct_core.h"
#include "duct_crypto.h"
#include "duct_crypto_suite.h"
#include "duct_dgram_replay.h"
#include "duct_str.h"
#include "duct_stream_framer.h"

#ifdef DUCT_TEST_WITH_OPENSSL
#include "duct_crypto_ossl.h"
#endif

#include <stdio.h>
#include <string.h>

#define CHECK(expr, msg) \
    do { if (!(expr)) { fprintf(stderr, "crypto_suite FAIL: %s\n", msg); return 1; } } while (0)

typedef struct {
    unsigned warm_calls;
    unsigned init_calls;
    unsigned fini_calls;
    uint8_t  xor_key;
} mock_ctx_t;

static bool s_mock_warm(void *ctx)
{
    auto m = (mock_ctx_t *)ctx;
    duct_do_if(!m, return false);
    ++m->warm_calls;
    return true;
}

static bool s_mock_init(void *prov_ctx, void *ctx, duct_view_cu8 key, duct_aead_dir_t dir)
{
    auto m = (mock_ctx_t *)prov_ctx;
    duct_do_if(!m || !ctx || !key.data || key.size < 1u, return false);
    ++m->init_calls;
    auto st = (uint8_t *)ctx;
    st[0] = (uint8_t)(key.data[0] ^ m->xor_key);
    st[1] = (uint8_t)dir;
    return true;
}

static void s_mock_fini(void *prov_ctx, void *ctx)
{
    auto m = (mock_ctx_t *)prov_ctx;
    ++m->fini_calls;
    duct_secure_zero(ctx, 16u);
}

static bool s_mock_seal([[maybe_unused]] void *prov_ctx, void *ctx, duct_view_cu8 nonce,
                        duct_view_cu8 ad, const duct_view_u8 *spans, size_t n_spans,
                        duct_view_u8 out_ct_and_tag)
{
    bool args_ok = ctx && nonce.data && nonce.size >= 1u && out_ct_and_tag.data;
    duct_do_if(!args_ok, return false);
    auto st = (const uint8_t *)ctx;
    size_t off = 0u;
    for (size_t s = 0u; s < n_spans; ++s) {
        duct_do_if(off + spans[s].size + 16u > out_ct_and_tag.size, return false);
        for (size_t i = 0u; i < spans[s].size; ++i)
            out_ct_and_tag.data[off++] = (uint8_t)(spans[s].data[i] ^ st[0] ^ nonce.data[0]);
    }
    duct_do_if(off + 16u > out_ct_and_tag.size, return false);
    uint8_t tag = st[0] ^ nonce.data[0];
    for (size_t i = 0u; i < ad.size; ++i)
        tag ^= ad.data[i];
    for (size_t i = 0u; i < off; ++i)
        tag ^= out_ct_and_tag.data[i];
    memset(out_ct_and_tag.data + off, tag, 16u);
    return true;
}

static bool s_mock_open([[maybe_unused]] void *prov_ctx, void *ctx, duct_view_cu8 nonce,
                        duct_view_cu8 ad, duct_view_cu8 ct_and_tag, duct_view_u8 out_pt)
{
    if (ct_and_tag.size < 16u || !nonce.data || nonce.size < 1u)
        return false;
    auto st = (const uint8_t *)ctx;
    size_t pt_len = ct_and_tag.size - 16u;
    duct_do_if(pt_len && (!out_pt.data || out_pt.size < pt_len), return false);
    uint8_t tag = st[0] ^ nonce.data[0];
    for (size_t i = 0u; i < ad.size; ++i)
        tag ^= ad.data[i];
    for (size_t i = 0u; i < pt_len; ++i)
        tag ^= ct_and_tag.data[i];
    uint8_t expect[16];
    memset(expect, tag, sizeof expect);
    if (!duct_ct_equal(expect, ct_and_tag.data + pt_len, 16u)) {
        if (pt_len)
            duct_secure_zero(out_pt.data, pt_len);
        return false;
    }
    for (size_t i = 0u; i < pt_len; ++i)
        out_pt.data[i] = (uint8_t)(ct_and_tag.data[i] ^ st[0] ^ nonce.data[0]);
    return true;
}

static bool s_mock_kem_encap(void *ctx, duct_view_cu8 peer_pub, duct_view_u8 out_ct, duct_view_u8 out_ss)
{
    auto m = (mock_ctx_t *)ctx;
    bool args_ok = m && peer_pub.data && peer_pub.size >= 1u && out_ct.data && out_ct.size >= 1u
                && out_ss.data && out_ss.size >= 1u;
    duct_do_if(!args_ok, return false);
    out_ct.data[0] = (uint8_t)(peer_pub.data[0] ^ m->xor_key);
    out_ss.data[0] = peer_pub.data[0];
    return true;
}

static bool s_mock_kem_decap(void *ctx, duct_view_cu8 priv, duct_view_cu8 ct, duct_view_u8 out_ss)
{
    auto m = (mock_ctx_t *)ctx;
    bool args_ok = m && priv.data && priv.size >= 1u && ct.data && ct.size >= 1u
                && out_ss.data && out_ss.size >= 1u;
    duct_do_if(!args_ok, return false);
    out_ss.data[0] = (uint8_t)(ct.data[0] ^ priv.data[0] ^ m->xor_key);
    return true;
}

static int t_builtin_sha256(void)
{
    auto h = duct_crypto_hash_sha256_builtin();
    CHECK(h && h->hash_len == 32u && h->block_len == 64u, "builtin sha256 descriptor");

    uint8_t d1[32], d2[32];
    char hex[65];
    static const char abc[] = "abc";
    CHECK(h->hash(h->ctx, (duct_view_cu8){ (const uint8_t *)abc, 3u }, (duct_view_u8){ d1, sizeof d1 }),
          "builtin hash abc");
    duct_hex_encode(d1, sizeof d1, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "builtin sha256(abc) matches FIPS 180-4");

    static const uint8_t v0[] = { 'a' }, v1[] = { 'b', 'c' };
    duct_view_cu8 iov[2] = {
        { v0, sizeof v0 },
        { v1, sizeof v1 },
    };
    CHECK(h->hashv(h->ctx, iov, 2u, (duct_view_u8){ d2, sizeof d2 }) && memcmp(d1, d2, 32u) == 0,
          "builtin hashv matches contiguous hash");

    static const uint8_t key[] = "Jefe";
    static const uint8_t msg[] = "what do ya want for nothing?";
    CHECK(h->hmac(h->ctx, (duct_view_cu8){ key, 4u }, (duct_view_cu8){ msg, 28u },
                  (duct_view_u8){ d1, sizeof d1 }),
          "builtin hmac");
    duct_hex_encode(d1, sizeof d1, hex);
    CHECK(strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0,
          "builtin hmac matches RFC 4231 case 2");
    return 0;
}

static int t_mock_provider(void)
{
    mock_ctx_t mctx = { .xor_key = 0x5au };
    duct_crypto_aead_t aead = {
        .seal = s_mock_seal, .open = s_mock_open, .prov_ctx = &mctx,
        .ctx_size = 16u, .key_len = 32u, .nonce_len = 12u, .tag_len = 16u,
        .nonce_fmt = nonce_le64_tail, .warm_up = s_mock_warm,
        .init = s_mock_init, .fini = s_mock_fini, .name = "mock-aead",
    };
    duct_crypto_kex_t kem = {
        .name = "mock-kem", .ctx = &mctx, .kind = kex_kem,
        .ss_len = 32u, .priv_len = 32u, .pub_len = 64u, .wire_pub_len = 64u, .ct_len = 64u,
        .warm_up = s_mock_warm, .encap = s_mock_kem_encap, .decap = s_mock_kem_decap,
    };

    CHECK(aead.warm_up(aead.prov_ctx) && kem.warm_up(kem.ctx) && mctx.warm_calls == 2u,
          "mock warm_up receives provider ctx");

    uint8_t ctx_s[16] = {}, ctx_r[16] = {};
    uint8_t key[32] = { 0x11u }, nonce[12] = { 0x03u };
    duct_view_cu8 key_v = { key, sizeof key }, nonce_v = { nonce, sizeof nonce };
    CHECK(aead.init(aead.prov_ctx, ctx_s, key_v, aead_seal)
              && aead.init(aead.prov_ctx, ctx_r, key_v, aead_open)
              && mctx.init_calls == 2u,
          "mock init binds direction");

    uint8_t p1[] = "hello ", p2[] = "world";
    static const uint8_t hdr_ad[] = { 'h', 'd', 'r' };
    duct_view_u8 spans[2] = { { p1, 6u }, { p2, 5u } };
    duct_view_cu8 ad = { hdr_ad, sizeof hdr_ad };
    uint8_t ct[11u + 16u], pt[11u];
    CHECK(aead.seal(aead.prov_ctx, ctx_s, nonce_v, ad, spans, 2u, (duct_view_u8){ ct, sizeof ct }),
          "mock scatter seal");
    CHECK(aead.open(aead.prov_ctx, ctx_r, nonce_v, ad, (duct_view_cu8){ ct, sizeof ct },
                    (duct_view_u8){ pt, sizeof pt })
              && memcmp(pt, "hello world", 11u) == 0,
          "mock open recovers scatter plaintext");
    ct[0] ^= 1u;
    CHECK(!aead.open(aead.prov_ctx, ctx_r, nonce_v, ad, (duct_view_cu8){ ct, sizeof ct },
                     (duct_view_u8){ pt, sizeof pt })
              && pt[0] == 0u,
          "mock tamper fails and wipes output");
    aead.fini(aead.prov_ctx, ctx_s);
    aead.fini(aead.prov_ctx, ctx_r);
    CHECK(mctx.fini_calls == 2u && ctx_s[0] == 0u, "mock fini releases ctx");

    uint8_t peer_pub[64] = { 0x33u }, priv[32] = {}, kem_ct[64] = {}, ss1[32] = {}, ss2[32] = {};
    CHECK(kem.encap(kem.ctx, (duct_view_cu8){ peer_pub, sizeof peer_pub },
                    (duct_view_u8){ kem_ct, sizeof kem_ct }, (duct_view_u8){ ss1, sizeof ss1 })
              && kem.decap(kem.ctx, (duct_view_cu8){ priv, sizeof priv },
                           (duct_view_cu8){ kem_ct, sizeof kem_ct }, (duct_view_u8){ ss2, sizeof ss2 })
              && memcmp(ss1, ss2, 32u) == 0,
          "kem union encap/decap round-trip");
    return 0;
}

typedef struct {
    duct_unseal_ctx_t base;
    uint8_t           chunks[16][16400];
    size_t            chunk_len[16];
    size_t            n_chunks;
} s_chunk_sink_t;

static bool s_chunk_tx_append(duct_unseal_ctx_t *self, duct_view_u8 bytes)
{
    auto s = (s_chunk_sink_t *)self;
    if (s->n_chunks >= 16u || bytes.size > sizeof s->chunks[0])
        return false;
    memcpy(s->chunks[s->n_chunks], bytes.data, bytes.size);
    s->chunk_len[s->n_chunks] = bytes.size;
    ++s->n_chunks;
    return true;
}

static int t_hkdf_replay_and_stream_chunk(void)
{
    /* RFC 5869 Appendix A.1 (SHA-256 test case 1). */
    auto sha = duct_crypto_hash_sha256_builtin();
    uint8_t ikm[22]; memset(ikm, 0x0bu, sizeof ikm);
    static const uint8_t salt[13] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    static const uint8_t info[10] = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9 };
    static const char want_okm[] =
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
    uint8_t okm[42] = {};
    CHECK(duct_crypto_hkdf(sha,
              (duct_view_cu8){ ikm, 0u }, (duct_view_cu8){}, (duct_view_cu8){}, (duct_view_u8){ okm, sizeof okm }),
          "hkdf empty salt/ikm/info succeeds");
    CHECK(duct_crypto_hkdf(sha,
              (duct_view_cu8){ salt, sizeof salt },
              (duct_view_cu8){ ikm, sizeof ikm },
              (duct_view_cu8){ info, sizeof info },
              (duct_view_u8){ okm, sizeof okm }),
          "hkdf RFC 5869 case 1");
    char hex[85] = {};
    duct_hex_encode(okm, sizeof okm, hex);
    CHECK(strcmp(hex, want_okm) == 0, "hkdf RFC 5869 OKM matches vector");

    /* Two-phase datagram replay + 32-bit counter expansion around wraparound. */
    duct_dgram_replay_t rep = {};
    CHECK(duct_dgram_replay_expand32(&rep, 7u) == 7u && duct_dgram_replay_check(&rep, 7u),
          "initial packet eligible");
    duct_dgram_replay_commit(&rep, UINT64_C(0x100000010));
    CHECK(!duct_dgram_replay_check(&rep, UINT64_C(0x100000010)),
          "committed packet rejected as duplicate");
    uint64_t wrapped_back = duct_dgram_replay_expand32(&rep, UINT32_C(0xffffffff));
    CHECK(wrapped_back == UINT64_C(0x0ffffffff) && duct_dgram_replay_check(&rep, wrapped_back),
          "32-bit wraparound backward reconstruction and out-of-order check");
    duct_dgram_replay_commit(&rep, wrapped_back);
    CHECK(!duct_dgram_replay_check(&rep, wrapped_back), "replayed out-of-order rejected");
    CHECK(!duct_dgram_replay_check(&rep, UINT64_C(0x0ffffffc0)),
          "packet outside 64-bit window rejected");

    /* TCP stream chunking of an oversized 44 KiB PQ handshake payload (> 32 KiB tx_olb_cap/2). */
    static uint8_t big_msg[45000];
    for (size_t i = 0u; i < sizeof big_msg; ++i)
        big_msg[i] = (uint8_t)(i * 131u + 17u);
    auto sink = duct_new(s_chunk_sink_t);
    CHECK(sink != nullptr, "alloc chunk sink");
    sink->base.tx_append = s_chunk_tx_append;
    CHECK(duct_stream_chunk_emit(&sink->base, 12000u,
              (duct_view_cu8){ big_msg, sizeof big_msg })
              && sink->n_chunks == 4u,
          "45KB flight emits in 4 bounded <=12003B stream chunks");
    duct_stream_chunk_rx_t crx = {};
    duct_view_u8 assembled = {};
    for (size_t i = 0u; i < sink->n_chunks; ++i) {
        size_t pdu_len = duct_load_be16(sink->chunks[i]);
        CHECK(pdu_len + 2u == sink->chunk_len[i] && pdu_len <= 12001u,
              "stream chunk length prefix bounded");
        duct_stream_chunk_rc_t rc = duct_stream_chunk_step(&crx,
            (duct_view_cu8){ sink->chunks[i] + 2u, pdu_len }, sizeof big_msg, &assembled);
        CHECK(rc == (i + 1u < sink->n_chunks ? stream_chunk_yield : stream_chunk_ready),
              "stream chunk state machine transition");
    }
    CHECK(assembled.size == sizeof big_msg && memcmp(assembled.data, big_msg, sizeof big_msg) == 0,
          "reassembled 45KB TCP handshake payload matches verbatim");
    duct_stream_chunk_reset(&crx, true);
    duct_del(sink);
    return 0;
}

#ifdef DUCT_TEST_WITH_OPENSSL
static int t_ossl_providers(void)
{
    const duct_crypto_hash_t *hashes[3] = {
        duct_crypto_hash_ossl_blake2s(),
        duct_crypto_hash_ossl_sha256(),
        duct_crypto_hash_ossl_sha512(),
    };
    for (size_t i = 0u; i < 3u; ++i) {
        auto h = hashes[i];
        CHECK(h && h->warm_up(h->ctx), "ossl hash warm_up");
        uint8_t d1[64] = {}, d2[64] = {}, mac[64] = {};
        duct_view_cu8 iov[2] = {
            { (const uint8_t *)"part1-", 6u },
            { (const uint8_t *)"part2", 5u },
        };
        CHECK(h->hash(h->ctx, (duct_view_cu8){ (const uint8_t *)"part1-part2", 11u },
                      (duct_view_u8){ d1, h->hash_len })
                  && h->hashv(h->ctx, iov, 2u, (duct_view_u8){ d2, h->hash_len })
                  && memcmp(d1, d2, h->hash_len) == 0
                  && h->hmac(h->ctx, (duct_view_cu8){ (const uint8_t *)"key", 3u },
                             (duct_view_cu8){ (const uint8_t *)"part1-part2", 11u },
                             (duct_view_u8){ mac, h->hash_len }),
              "ossl hash/hashv/hmac");
    }

    const duct_crypto_aead_t *aeads[2] = {
        duct_crypto_aead_ossl_chachapoly(),
        duct_crypto_aead_ossl_aes256gcm(),
    };
    for (size_t i = 0u; i < 2u; ++i) {
        auto a = aeads[i];
        CHECK(a && a->ctx_size > 0u && a->ctx_size <= 64u && a->warm_up(a->prov_ctx),
              "ossl aead warm_up");
        duct_auto_del auto cs = duct_new_secret(uint8_t, a->ctx_size);
        duct_auto_del auto cr = duct_new_secret(uint8_t, a->ctx_size);
        uint8_t key[32] = { 0x42u, 0x01u }, nonce[12] = { 0x07u };
        duct_view_cu8 key_v = { key, sizeof key }, nonce_v = { nonce, sizeof nonce };
        CHECK(a->init(a->prov_ctx, duct_at(cs), key_v, aead_seal)
                  && a->init(a->prov_ctx, duct_at(cr), key_v, aead_open),
              "ossl aead init");
        uint8_t s1[] = "alpha-", s2[] = "beta";
        duct_view_u8 spans[2] = { { s1, 6u }, { s2, 4u } };
        duct_view_cu8 ad = { (const uint8_t *)"aad", 3u };
        uint8_t ct[10u + 16u], pt[10u];
        CHECK(a->seal(a->prov_ctx, duct_at(cs), nonce_v, ad, spans, 2u,
                      (duct_view_u8){ ct, sizeof ct }),
              "ossl aead seal");
        CHECK(a->open(a->prov_ctx, duct_at(cr), nonce_v, ad, (duct_view_cu8){ ct, sizeof ct },
                      (duct_view_u8){ pt, sizeof pt })
                  && memcmp(pt, "alpha-beta", 10u) == 0,
              "ossl aead open");
        ct[10u] ^= 0xffu;
        CHECK(!a->open(a->prov_ctx, duct_at(cr), nonce_v, ad, (duct_view_cu8){ ct, sizeof ct },
                       (duct_view_u8){ pt, sizeof pt })
                  && pt[0] == 0u,
              "ossl aead tamper fail wipes plaintext");
        a->fini(a->prov_ctx, duct_at(cs));
        a->fini(a->prov_ctx, duct_at(cr));
    }

    const duct_crypto_kex_t *kexs[2] = {
        duct_crypto_kex_ossl_x25519(),
        duct_crypto_kex_ossl_secp256k1(),
    };
    for (size_t i = 0u; i < 2u; ++i) {
        auto k = kexs[i];
        CHECK(k && k->warm_up(k->ctx), "ossl kex warm_up");
        uint8_t priv_a[64] = {}, pub_a[64] = {}, wpub_a[64] = {}, pub_chk[64] = {}, wpub_chk[64] = {};
        uint8_t priv_b[64] = {}, pub_b[64] = {}, wpub_b[64] = {};
        duct_view_u8 w_a = { wpub_a, k->wire_pub_len }, w_b = { wpub_b, k->wire_pub_len };
        duct_view_cu8 cw_a = { wpub_a, k->wire_pub_len }, cw_b = { wpub_b, k->wire_pub_len };
        CHECK(k->keygen(k->ctx, (duct_view_u8){ priv_a, k->priv_len },
                        (duct_view_u8){ pub_a, k->pub_len }, w_a)
                  && k->from_priv(k->ctx, (duct_view_cu8){ priv_a, k->priv_len },
                                  (duct_view_u8){ pub_chk, k->pub_len },
                                  (duct_view_u8){ wpub_chk, k->wire_pub_len })
                  && memcmp(pub_a, pub_chk, k->pub_len) == 0
                  && k->keygen(k->ctx, (duct_view_u8){ priv_b, k->priv_len },
                               (duct_view_u8){ pub_b, k->pub_len }, w_b),
              "ossl kex keygen + from_priv");
        uint8_t ss_a[32] = {}, ss_b[32] = {}, zero_pub[64] = {};
        CHECK(k->dh(k->ctx, (duct_view_cu8){ priv_a, k->priv_len }, cw_a, cw_b,
                    (duct_view_u8){ ss_a, k->ss_len })
                  && k->dh(k->ctx, (duct_view_cu8){ priv_b, k->priv_len }, cw_b, cw_a,
                           (duct_view_u8){ ss_b, k->ss_len })
                  && memcmp(ss_a, ss_b, k->ss_len) == 0,
              "ossl kex bilateral ECDH agreement");
        CHECK(!k->dh(k->ctx, (duct_view_cu8){ priv_a, k->priv_len }, cw_a,
                     (duct_view_cu8){ zero_pub, k->wire_pub_len },
                     (duct_view_u8){ ss_a, k->ss_len }),
              "ossl kex rejects all-zero peer key");
    }

    /* Classical signature primitives (Ed25519, ECDSA-P256). */
    const duct_crypto_sig_t *sigs[2] = {
        duct_crypto_sig_ossl_ed25519(),
        duct_crypto_sig_ossl_ecdsa_p256(),
    };
    static uint8_t msg[96] = "classical-signature-msg";
    for (size_t i = 0u; i < 2u; ++i) {
        auto sg = sigs[i];
        CHECK(sg && sg->warm_up(sg->ctx), "ossl sig warm_up");
        duct_auto_del auto priv = duct_new_secret(uint8_t, sg->priv_len);
        duct_auto_del auto pub  = duct_new(uint8_t, sg->pub_len);
        duct_auto_del auto pub2 = duct_new(uint8_t, sg->pub_len);
        duct_auto_del auto sig  = duct_new(uint8_t, sg->sig_max);
        size_t sig_len = 0u;
        CHECK(sg->keygen(sg->ctx, (duct_view_u8){ duct_at(priv), sg->priv_len },
                         (duct_view_u8){ duct_at(pub), sg->pub_len })
                  && sg->from_priv(sg->ctx, (duct_view_cu8){ duct_at(priv), sg->priv_len },
                                   (duct_view_u8){ duct_at(pub2), sg->pub_len })
                  && memcmp(duct_at(pub), duct_at(pub2), sg->pub_len) == 0,
              "ossl sig keygen + from_priv");
        CHECK(sg->sign(sg->ctx, (duct_view_cu8){ duct_at(priv), sg->priv_len },
                       (duct_view_cu8){ msg, sizeof msg },
                       (duct_view_u8){ duct_at(sig), sg->sig_max }, &sig_len)
                  && sig_len > 0u && sig_len <= sg->sig_max
                  && sg->verify(sg->ctx, (duct_view_cu8){ duct_at(pub), sg->pub_len },
                                (duct_view_cu8){ msg, sizeof msg },
                                (duct_view_cu8){ duct_at(sig), sig_len }),
              "ossl sig sign + verify");
        msg[0] ^= 1u;
        CHECK(!sg->verify(sg->ctx, (duct_view_cu8){ duct_at(pub), sg->pub_len },
                          (duct_view_cu8){ msg, sizeof msg },
                          (duct_view_cu8){ duct_at(sig), sig_len }),
              "ossl sig rejects tampered message");
        msg[0] ^= 1u;
    }
    return 0;
}
#endif

int main(void)
{
    if (t_builtin_sha256() || t_mock_provider() || t_hkdf_replay_and_stream_chunk())
        return 1;
#ifdef DUCT_TEST_WITH_OPENSSL
    if (t_ossl_providers())
        return 1;
#endif
    printf("crypto_suite: OK\n");
    return 0;
}
