/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#include "duct_core.h"
#include "duct_crypto.h"
#include "duct_crypto_suite.h"
#include "duct_str.h"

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

static bool s_mock_init(void *prov_ctx, void *ctx, const uint8_t *key, duct_aead_dir_t dir)
{
    auto m = (mock_ctx_t *)prov_ctx;
    duct_do_if(!m || !ctx || !key, return false);
    ++m->init_calls;
    auto st = (uint8_t *)ctx;
    st[0] = (uint8_t)(key[0] ^ m->xor_key);
    st[1] = (uint8_t)dir;
    return true;
}

static void s_mock_fini(void *prov_ctx, void *ctx)
{
    auto m = (mock_ctx_t *)prov_ctx;
    ++m->fini_calls;
    duct_secure_zero(ctx, 16u);
}

static bool s_mock_seal([[maybe_unused]] void *prov_ctx, void *ctx, const uint8_t *nonce,
                        duct_view_cu8 ad, const duct_view_u8 *spans, size_t n_spans,
                        uint8_t *out_ct_and_tag)
{
    duct_do_if(!ctx || !nonce || !out_ct_and_tag, return false);
    auto st = (const uint8_t *)ctx;
    size_t off = 0u;
    for (size_t s = 0u; s < n_spans; ++s) {
        for (size_t i = 0u; i < spans[s].size; ++i)
            out_ct_and_tag[off++] = (uint8_t)(spans[s].data[i] ^ st[0] ^ nonce[0]);
    }
    uint8_t tag = st[0] ^ nonce[0];
    for (size_t i = 0u; i < ad.size; ++i)
        tag ^= ad.data[i];
    for (size_t i = 0u; i < off; ++i)
        tag ^= out_ct_and_tag[i];
    memset(out_ct_and_tag + off, tag, 16u);
    return true;
}

static bool s_mock_open([[maybe_unused]] void *prov_ctx, void *ctx, const uint8_t *nonce,
                        duct_view_cu8 ad, duct_view_cu8 ct_and_tag, uint8_t *out_pt)
{
    if (ct_and_tag.size < 16u)
        return false;
    auto st = (const uint8_t *)ctx;
    size_t pt_len = ct_and_tag.size - 16u;
    uint8_t tag = st[0] ^ nonce[0];
    for (size_t i = 0u; i < ad.size; ++i)
        tag ^= ad.data[i];
    for (size_t i = 0u; i < pt_len; ++i)
        tag ^= ct_and_tag.data[i];
    uint8_t expect[16];
    memset(expect, tag, sizeof expect);
    if (!duct_ct_equal(expect, ct_and_tag.data + pt_len, 16u)) {
        duct_secure_zero(out_pt, pt_len);
        return false;
    }
    for (size_t i = 0u; i < pt_len; ++i)
        out_pt[i] = (uint8_t)(ct_and_tag.data[i] ^ st[0] ^ nonce[0]);
    return true;
}

static bool s_mock_kem_encap(void *ctx, const uint8_t *peer_pub, uint8_t *out_ct, uint8_t *out_ss)
{
    auto m = (mock_ctx_t *)ctx;
    duct_do_if(!m || !peer_pub || !out_ct || !out_ss, return false);
    out_ct[0] = (uint8_t)(peer_pub[0] ^ m->xor_key);
    out_ss[0] = peer_pub[0];
    return true;
}

static bool s_mock_kem_decap(void *ctx, const uint8_t *priv, const uint8_t *ct, uint8_t *out_ss)
{
    auto m = (mock_ctx_t *)ctx;
    duct_do_if(!m || !priv || !ct || !out_ss, return false);
    out_ss[0] = (uint8_t)(ct[0] ^ priv[0] ^ m->xor_key);
    return true;
}

static int t_builtin_sha256(void)
{
    auto h = duct_crypto_hash_sha256_builtin();
    CHECK(h && h->hash_len == 32u && h->block_len == 64u, "builtin sha256 descriptor");

    uint8_t d1[32], d2[32];
    char hex[65];
    static const char abc[] = "abc";
    CHECK(h->hash(h->ctx, abc, 3u, d1), "builtin hash abc");
    duct_hex_encode(d1, sizeof d1, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "builtin sha256(abc) matches FIPS 180-4");

    static const uint8_t v0[] = { 'a' }, v1[] = { 'b', 'c' };
    duct_view_cu8 iov[2] = {
        { v0, sizeof v0 },
        { v1, sizeof v1 },
    };
    CHECK(h->hashv(h->ctx, iov, 2u, d2) && memcmp(d1, d2, 32u) == 0,
          "builtin hashv matches contiguous hash");

    static const uint8_t key[] = "Jefe";
    static const uint8_t msg[] = "what do ya want for nothing?";
    CHECK(h->hmac(h->ctx, key, 4u, msg, 28u, d1), "builtin hmac");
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
    CHECK(aead.init(aead.prov_ctx, ctx_s, key, aead_seal)
              && aead.init(aead.prov_ctx, ctx_r, key, aead_open)
              && mctx.init_calls == 2u,
          "mock init binds direction");

    uint8_t p1[] = "hello ", p2[] = "world";
    static const uint8_t hdr_ad[] = { 'h', 'd', 'r' };
    duct_view_u8 spans[2] = { { p1, 6u }, { p2, 5u } };
    duct_view_cu8 ad = { hdr_ad, sizeof hdr_ad };
    uint8_t ct[11u + 16u], pt[11u];
    CHECK(aead.seal(aead.prov_ctx, ctx_s, nonce, ad, spans, 2u, ct), "mock scatter seal");
    CHECK(aead.open(aead.prov_ctx, ctx_r, nonce, ad, (duct_view_cu8){ ct, sizeof ct }, pt)
              && memcmp(pt, "hello world", 11u) == 0,
          "mock open recovers scatter plaintext");
    ct[0] ^= 1u;
    CHECK(!aead.open(aead.prov_ctx, ctx_r, nonce, ad, (duct_view_cu8){ ct, sizeof ct }, pt)
              && pt[0] == 0u,
          "mock tamper fails and wipes output");
    aead.fini(aead.prov_ctx, ctx_s);
    aead.fini(aead.prov_ctx, ctx_r);
    CHECK(mctx.fini_calls == 2u && ctx_s[0] == 0u, "mock fini releases ctx");

    uint8_t peer_pub[64] = { 0x33u }, priv[32] = {}, kem_ct[64] = {}, ss1[32] = {}, ss2[32] = {};
    CHECK(kem.encap(kem.ctx, peer_pub, kem_ct, ss1)
              && kem.decap(kem.ctx, priv, kem_ct, ss2)
              && memcmp(ss1, ss2, 32u) == 0,
          "kem union encap/decap round-trip");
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
        CHECK(h->hash(h->ctx, "part1-part2", 11u, d1)
                  && h->hashv(h->ctx, iov, 2u, d2)
                  && memcmp(d1, d2, h->hash_len) == 0
                  && h->hmac(h->ctx, "key", 3u, "part1-part2", 11u, mac),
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
        CHECK(a->init(a->prov_ctx, duct_at(cs), key, aead_seal)
                  && a->init(a->prov_ctx, duct_at(cr), key, aead_open),
              "ossl aead init");
        uint8_t s1[] = "alpha-", s2[] = "beta";
        duct_view_u8 spans[2] = { { s1, 6u }, { s2, 4u } };
        duct_view_cu8 ad = { (const uint8_t *)"aad", 3u };
        uint8_t ct[10u + 16u], pt[10u];
        CHECK(a->seal(a->prov_ctx, duct_at(cs), nonce, ad, spans, 2u, ct), "ossl aead seal");
        CHECK(a->open(a->prov_ctx, duct_at(cr), nonce, ad, (duct_view_cu8){ ct, sizeof ct }, pt)
                  && memcmp(pt, "alpha-beta", 10u) == 0,
              "ossl aead open");
        ct[10u] ^= 0xffu;
        CHECK(!a->open(a->prov_ctx, duct_at(cr), nonce, ad, (duct_view_cu8){ ct, sizeof ct }, pt)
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
        CHECK(k->keygen(k->ctx, priv_a, pub_a, wpub_a)
                  && k->from_priv(k->ctx, priv_a, pub_chk, wpub_chk)
                  && memcmp(pub_a, pub_chk, k->pub_len) == 0
                  && k->keygen(k->ctx, priv_b, pub_b, wpub_b),
              "ossl kex keygen + from_priv");
        uint8_t ss_a[32] = {}, ss_b[32] = {}, zero_pub[64] = {};
        CHECK(k->dh(k->ctx, priv_a, wpub_a, wpub_b, ss_a)
                  && k->dh(k->ctx, priv_b, wpub_b, wpub_a, ss_b)
                  && memcmp(ss_a, ss_b, k->ss_len) == 0,
              "ossl kex bilateral ECDH agreement");
        CHECK(!k->dh(k->ctx, priv_a, wpub_a, zero_pub, ss_a),
              "ossl kex rejects all-zero peer key");
    }
    return 0;
}
#endif

int main(void)
{
    if (t_builtin_sha256() || t_mock_provider())
        return 1;
#ifdef DUCT_TEST_WITH_OPENSSL
    if (t_ossl_providers())
        return 1;
#endif
    printf("crypto_suite: OK\n");
    return 0;
}
