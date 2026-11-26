/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#include "duct_noise.h"
#include "duct_noise_internal.h"
#include "duct_crypto.h"
#include "duct_hash.h"

#if DUCT_TEST_WITH_OPENSSL
#include "duct_crypto_ossl.h"
#endif

#include <stdio.h>
#include <string.h>

typedef struct {
    duct_unseal_ctx_t base;
    uint8_t          *buf;
    size_t            cap;
    size_t            len;
    uint8_t           rx[4096];
    size_t            rx_len;
} test_wire_ctx_t;

static bool s_sink_append(duct_unseal_ctx_t *ctx, duct_view_u8 pdu)
{
    auto s = DUCT_CAST(test_wire_ctx_t, base, ctx);
    if (s->len + pdu.size > s->cap)
        return false;
    memcpy(s->buf + s->len, pdu.data, pdu.size);
    s->len += pdu.size;
    return true;
}

static void *s_rx_reserve(duct_unseal_ctx_t *ctx, size_t *out_cap)
{
    auto s = DUCT_CAST(test_wire_ctx_t, base, ctx);
    *out_cap = sizeof s->rx;
    return s->rx;
}

static bool s_rx_commit(duct_unseal_ctx_t *ctx, size_t len)
{
    auto s = DUCT_CAST(test_wire_ctx_t, base, ctx);
    if (len > sizeof s->rx)
        return false;
    s->rx_len = len;
    return true;
}

static size_t s_read_pdu(const uint8_t *buf, size_t len, size_t *off, size_t hdr)
{
    if (*off >= len)
        return 0u;
    if (hdr == 2u) {
        if (*off + 2u > len)
            return 0u;
        size_t n = 2u + (size_t)duct_load_be16(buf + *off);
        if (*off + n > len)
            return 0u;
        *off += n;
        return n;
    }
    size_t n = len - *off;
    *off = len;
    return n;
}

static const char *s_drive_engine_exchange(const duct_seal_engine_vtbl_t *vt,
                                           const duct_noise_cfg_t *icfg,
                                           const duct_noise_cfg_t *rcfg)
{
    auto ei = vt->create(vt, (void *)icfg, seal_role_initiator);
    auto er = vt->create(vt, (void *)rcfg, seal_role_responder);
    if (!ei || !er) {
        if (ei) vt->destroy(ei);
        if (er) vt->destroy(er);
        return "engine create failed";
    }

    uint8_t ibuf[2048], rbuf[2048];
    test_wire_ctx_t ictx = {
        .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit },
        .buf = ibuf, .cap = sizeof ibuf,
    };
    test_wire_ctx_t rctx = {
        .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit },
        .buf = rbuf, .cap = sizeof rbuf,
    };

    vt->start(ei, &ictx.base);
    size_t ioff = 0u, roff = 0u;
    for (unsigned round = 0u; round < 6u && (ioff < ictx.len || roff < rctx.len); ++round) {
        while (ioff < ictx.len) {
            size_t start = ioff;
            size_t n = s_read_pdu(ibuf, ictx.len, &ioff, vt->pdu_hdr_size);
            if (!n || vt->unseal(er, (duct_view_u8){ ibuf + start, n }, &rctx.base) != rc_ok) {
                vt->destroy(ei); vt->destroy(er);
                return "responder engine unseal failed";
            }
        }
        while (roff < rctx.len) {
            size_t start = roff;
            size_t n = s_read_pdu(rbuf, rctx.len, &roff, vt->pdu_hdr_size);
            if (!n || vt->unseal(ei, (duct_view_u8){ rbuf + start, n }, &ictx.base) != rc_ok) {
                vt->destroy(ei); vt->destroy(er);
                return "initiator engine unseal failed";
            }
        }
    }

    uint8_t msg[] = "suite engine message";
    size_t mlen = sizeof msg - 1u;
    uint8_t wire[256];
    size_t slen = vt->seal_size(ei, mlen);
    if (!slen || slen > sizeof wire) {
        vt->destroy(ei); vt->destroy(er);
        return "seal_size invalid after handshake";
    }
    duct_view_u8 sp = { msg, mlen };
    vt->seal(ei, &sp, 1u, wire);

    size_t woff = 0u;
    size_t plen = s_read_pdu(wire, slen, &woff, vt->pdu_hdr_size);
    rctx.rx_len = 0u;
    if (plen != slen || vt->unseal(er, (duct_view_u8){ wire, plen }, &rctx.base) != rc_ok
        || rctx.rx_len != mlen || memcmp(rctx.rx, msg, rctx.rx_len) != 0) {
        vt->destroy(ei); vt->destroy(er);
        return "responder transport unseal mismatch";
    }

    uint8_t exp_i[32], exp_r[32];
    if (!vt->derive(ei, "suite-check", exp_i, sizeof exp_i)
        || !vt->derive(er, "suite-check", exp_r, sizeof exp_r)
        || memcmp(exp_i, exp_r, sizeof exp_i) != 0) {
        vt->destroy(ei); vt->destroy(er);
        return "exporter mismatch";
    }

    vt->destroy(ei);
    vt->destroy(er);
    return nullptr;
}

/* Self-contained non-OpenSSL test primitives (proves zero OpenSSL linkage works). */
static uint32_t s_prng = 0x13579bdfu;
static uint8_t s_next_byte(void)
{
    s_prng ^= s_prng << 13u;
    s_prng ^= s_prng >> 17u;
    s_prng ^= s_prng << 5u;
    return (uint8_t)(s_prng >> 24u);
}

typedef struct { uint8_t key[32]; } toy_aead_ctx_t;

static bool toy_aead_init([[maybe_unused]] void *prov, void *ctx, const uint8_t *key, [[maybe_unused]] duct_aead_dir_t dir)
{
    if (!ctx || !key)
        return false;
    memcpy(((toy_aead_ctx_t *)ctx)->key, key, 32u);
    return true;
}

static void toy_aead_fini([[maybe_unused]] void *prov, void *ctx)
{
    duct_secure_zero(ctx, sizeof(toy_aead_ctx_t));
}

static void toy_keystream(const uint8_t key[32], const uint8_t nonce[12], size_t n, uint8_t out[static n])
{
    const duct_crypto_hash_t *h = duct_crypto_hash_sha256_builtin();
    uint8_t blk_in[48], blk[32];
    memcpy(blk_in, key, 32u);
    memcpy(blk_in + 32u, nonce, 12u);
    for (size_t off = 0u, ctr = 0u; off < n; off += 32u, ++ctr) {
        duct_store_be32(blk_in + 44u, (uint32_t)ctr);
        h->hash(nullptr, blk_in, sizeof blk_in, blk);
        size_t take = n - off < 32u ? n - off : 32u;
        memcpy(out + off, blk, take);
    }
}

static bool toy_aead_tag(const uint8_t key[32], const uint8_t nonce[12], duct_view_cu8 ad,
                         const uint8_t *ct, size_t ct_len, uint8_t tag[16])
{
    const duct_crypto_hash_t *h = duct_crypto_hash_sha256_builtin();
    size_t tot = 12u + ad.size + ct_len;
    uint8_t msg[tot];
    memcpy(msg, nonce, 12u);
    if (ad.size) memcpy(msg + 12u, ad.data, ad.size);
    if (ct_len)  memcpy(msg + 12u + ad.size, ct, ct_len);
    uint8_t mac[32];
    bool ok = h->hmac(nullptr, key, 32u, msg, tot, mac);
    memcpy(tag, mac, 16u);
    return ok;
}

static bool toy_aead_seal([[maybe_unused]] void *prov, void *ctx, const uint8_t *nonce, duct_view_cu8 ad,
                          const duct_view_u8 *spans, size_t n_spans, uint8_t *out)
{
    auto k = ((const toy_aead_ctx_t *)ctx)->key;
    size_t total = 0u;
    for (size_t i = 0u; i < n_spans; ++i) total += spans[i].size;
    size_t pos = 0u;
    for (size_t i = 0u; i < n_spans; ++i) {
        if (spans[i].size) memcpy(out + pos, spans[i].data, spans[i].size);
        pos += spans[i].size;
    }
    if (total) {
        uint8_t ks[total];
        toy_keystream(k, nonce, total, ks);
        for (size_t i = 0u; i < total; ++i) out[i] ^= ks[i];
    }
    return toy_aead_tag(k, nonce, ad, out, total, out + total);
}

static bool toy_aead_open([[maybe_unused]] void *prov, void *ctx, const uint8_t *nonce, duct_view_cu8 ad,
                          duct_view_cu8 ct_and_tag, uint8_t *out_pt)
{
    if (ct_and_tag.size < 16u) return false;
    size_t pt_len = ct_and_tag.size - 16u;
    auto k = ((const toy_aead_ctx_t *)ctx)->key;
    uint8_t expect[16];
    if (!toy_aead_tag(k, nonce, ad, ct_and_tag.data, pt_len, expect))
        return false;
    if (!duct_ct_equal(expect, ct_and_tag.data + pt_len, 16u))
        return false;
    if (pt_len) {
        uint8_t ks[pt_len];
        toy_keystream(k, nonce, pt_len, ks);
        for (size_t i = 0u; i < pt_len; ++i)
            out_pt[i] = ((const uint8_t *)ct_and_tag.data)[i] ^ ks[i];
    }
    return true;
}

static const duct_crypto_aead_t s_toy_aead = {
    .seal = toy_aead_seal, .open = toy_aead_open, .ctx_size = sizeof(toy_aead_ctx_t),
    .key_len = 32u, .nonce_len = 12u, .tag_len = 16u, .nonce_fmt = nonce_le64_tail,
    .init = toy_aead_init, .fini = toy_aead_fini, .name = "ToyAEAD",
};

/* Commutative 33-byte mock DH (pub_i = G_i + priv_i) for non-OpenSSL test coverage. */
static bool toy_dh_from_priv([[maybe_unused]] void *ctx, const uint8_t *priv, uint8_t *pub, uint8_t *wpub)
{
    if (!priv || !pub || !wpub)
        return false;
    uint8_t sum = 0u;
    for (size_t i = 0u; i < 32u; ++i) {
        pub[i] = (uint8_t)(priv[i] ^ 0x5au);
        sum = (uint8_t)(sum + priv[i]);
    }
    pub[32] = (uint8_t)(0x02u | (sum & 1u));
    memcpy(wpub, pub, 33u);
    return true;
}

static bool toy_dh_keygen(void *ctx, uint8_t *priv, uint8_t *pub, uint8_t *wpub)
{
    for (size_t i = 0u; i < 32u; ++i)
        priv[i] = s_next_byte();
    priv[0] |= 1u;
    return toy_dh_from_priv(ctx, priv, pub, wpub);
}

static bool toy_dh_op([[maybe_unused]] void *ctx, const uint8_t *priv,
                      [[maybe_unused]] const uint8_t *own_wp, const uint8_t *peer_wp, uint8_t *out_ss)
{
    if (!priv || !peer_wp || !out_ss)
        return false;
    for (size_t i = 0u; i < 32u; ++i)
        out_ss[i] = (uint8_t)(priv[i] ^ (peer_wp[i] ^ 0x5au));
    out_ss[0] |= 1u;
    return true;
}

static const duct_crypto_kex_t s_toy_dh33 = {
    .name = "ToyDH33", .kind = kex_dh, .ss_len = 32u, .priv_len = 32u, .pub_len = 33u,
    .wire_pub_len = 33u, .ct_len = 33u, .keygen = toy_dh_keygen, .from_priv = toy_dh_from_priv,
    .dh = toy_dh_op,
};

static bool toy_kem_keygen([[maybe_unused]] void *ctx, uint8_t *priv, uint8_t *pub, uint8_t *wpub)
{
    if (!priv || !pub || !wpub)
        return false;
    for (size_t i = 0u; i < 64u; ++i) priv[i] = s_next_byte();
    for (size_t i = 0u; i < 64u; ++i) pub[i] = (uint8_t)(priv[i] ^ 0xa3u);
    memcpy(wpub, pub, 64u);
    return true;
}

static bool toy_kem_from_priv([[maybe_unused]] void *ctx, const uint8_t *priv, uint8_t *pub, uint8_t *wpub)
{
    if (!priv || !pub || !wpub)
        return false;
    for (size_t i = 0u; i < 64u; ++i) pub[i] = (uint8_t)(priv[i] ^ 0xa3u);
    memcpy(wpub, pub, 64u);
    return true;
}

static bool toy_kem_encap([[maybe_unused]] void *ctx, const uint8_t *peer_wp, uint8_t *out_ct, uint8_t *out_ss)
{
    for (size_t i = 0u; i < 48u; ++i) out_ct[i] = (uint8_t)(peer_wp[i] ^ 0x3cu);
    const duct_crypto_hash_t *h = duct_crypto_hash_sha256_builtin();
    uint8_t in[112];
    memcpy(in, peer_wp, 64u);
    memcpy(in + 64u, out_ct, 48u);
    return h->hash(nullptr, in, sizeof in, out_ss);
}

static bool toy_kem_decap([[maybe_unused]] void *ctx, const uint8_t *priv, const uint8_t *ct, uint8_t *out_ss)
{
    uint8_t pub[64];
    for (size_t i = 0u; i < 64u; ++i) pub[i] = (uint8_t)(priv[i] ^ 0xa3u);
    const duct_crypto_hash_t *h = duct_crypto_hash_sha256_builtin();
    uint8_t in[112];
    memcpy(in, pub, 64u);
    memcpy(in + 64u, ct, 48u);
    return h->hash(nullptr, in, sizeof in, out_ss);
}

static const duct_crypto_kex_t s_toy_kem = {
    .name = "ToyKEM", .kind = kex_kem, .ss_len = 32u, .priv_len = 64u, .pub_len = 64u,
    .wire_pub_len = 64u, .ct_len = 48u, .keygen = toy_kem_keygen, .from_priv = toy_kem_from_priv,
    .encap = toy_kem_encap, .decap = toy_kem_decap,
};

static bool s_verify_match(void *ctx, duct_view_cu8 pub)
{
    auto expect = (const duct_view_cu8 *)ctx;
    return pub.size == expect->size && memcmp(pub.data, expect->data, expect->size) == 0;
}

static const char *t_non_ossl_nx_and_hfs(void)
{
    uint8_t r_priv[32], r_pub[33], r_wp[33];
    if (!duct_noise_keypair_generate_for(&s_toy_dh33, r_priv, r_pub, r_wp))
        return "toy keypair failed";

    const duct_noise_suite_t nx_suite = {
        .pattern_desc = duct_noise_pattern_nx(),
        .hash         = duct_crypto_hash_sha256_builtin(),
        .aead         = &s_toy_aead,
        .dh           = &s_toy_dh33,
        .fmt          = { .hs_fmt = noise_hs_len2_be, .tp_fmt = noise_tp_len2_be_ctr8, .mask_mode = noise_mask_none },
    };
    duct_seal_engine_vtbl_t vt;
    if (!duct_noise_vtbl_for_suite(&vt, &nx_suite, false, 0u))
        return "vtbl_for_suite failed";

    duct_view_cu8 expect_r = { r_wp, sizeof r_wp };
    duct_noise_cfg_t icfg = {
        .suite = nx_suite,
        .verify_peer_ex = s_verify_match,
        .verify_ctx = &expect_r,
    };
    duct_noise_cfg_t rcfg = {
        .suite = nx_suite,
        .local_static_priv_ex = { r_priv, sizeof r_priv },
        .local_static_pub_ex  = { r_wp,   sizeof r_wp   },
    };
    auto err = s_drive_engine_exchange(&vt, &icfg, &rcfg);
    if (err)
        return err;

    /* HFS hybrid KEM suite (with custom non-OpenSSL primitives only). */
    uint8_t i_priv[32], i_pub[33], i_wp[33], psk[32] = { 0x42u };
    if (!duct_noise_keypair_generate_for(&s_toy_dh33, i_priv, i_pub, i_wp))
        return "toy i keypair failed";
    const duct_noise_suite_t hfs_suite = {
        .pattern_desc = duct_noise_pattern_ikhfspsk2(),
        .hash         = duct_crypto_hash_sha256_builtin(),
        .aead         = &s_toy_aead,
        .dh           = &s_toy_dh33,
        .kem          = &s_toy_kem,
        .fmt          = { .mask_mode = noise_mask_none },
    };
    if (!duct_noise_vtbl_for_suite(&vt, &hfs_suite, false, 0u))
        return "hfs vtbl_for_suite failed";
    duct_noise_cfg_t hi_cfg = {
        .suite = hfs_suite,
        .local_static_priv_ex = { i_priv, sizeof i_priv },
        .local_static_pub_ex  = { i_wp,   sizeof i_wp   },
        .remote_static_pub_ex = { r_wp,   sizeof r_wp   },
    };
    memcpy(hi_cfg.psk, psk, sizeof psk);
    duct_noise_cfg_t hr_cfg = {
        .suite = hfs_suite,
        .local_static_priv_ex = { r_priv, sizeof r_priv },
        .local_static_pub_ex  = { r_wp,   sizeof r_wp   },
        .allowed        = i_wp,
        .n_allowed      = 1u,
        .allowed_stride = sizeof i_wp,
    };
    memcpy(hr_cfg.psk, psk, sizeof psk);
    return s_drive_engine_exchange(&vt, &hi_cfg, &hr_cfg);
}

#if DUCT_TEST_WITH_OPENSSL
static const char *t_ossl_multi_suites(void)
{
    /* 1) Cross-implementation interop: builtin SHA-256 (responder) vs OpenSSL SHA-256 (initiator) over NX_secp256k1_ChaChaPoly_SHA256. */
    uint8_t r_priv[32], r_pub[33], r_wp[33];
    auto secp = duct_crypto_kex_ossl_secp256k1();
    if (!duct_noise_keypair_generate_for(secp, r_priv, r_pub, r_wp))
        return "secp256k1 keypair failed";

    const duct_noise_suite_t isuite = {
        .pattern_desc = duct_noise_pattern_nx(),
        .hash         = duct_crypto_hash_ossl_sha256(),
        .aead         = duct_crypto_aead_ossl_chachapoly(),
        .dh           = secp,
        .fmt          = { .mask_mode = noise_mask_none },
    };
    duct_seal_engine_vtbl_t vt;
    if (!duct_noise_vtbl_for_suite(&vt, &isuite, false, 0u))
        return "ossl nx secp256k1 vtbl failed";
    auto rsuite = isuite;
    rsuite.hash = duct_crypto_hash_sha256_builtin();

    duct_view_cu8 expect_r = { r_wp, sizeof r_wp };
    duct_noise_cfg_t icfg = { .suite = isuite, .verify_peer_ex = s_verify_match, .verify_ctx = &expect_r };
    duct_noise_cfg_t rcfg = {
        .suite = rsuite,
        .local_static_priv_ex = { r_priv, sizeof r_priv },
        .local_static_pub_ex  = { r_wp,   sizeof r_wp   },
    };
    auto err = s_drive_engine_exchange(&vt, &icfg, &rcfg);
    if (err)
        return err;

    /* 2) IKpsk2_25519_AESGCM_SHA512 (64-byte hash, big-endian 8B AEAD nonce per Noise spec). */
    duct_noise_keypair_t ki = {}, kr = {};
    if (!duct_noise_keypair_generate(&ki) || !duct_noise_keypair_generate(&kr))
        return "25519 keygen failed";
    const duct_noise_suite_t aes512 = {
        .pattern_desc = duct_noise_pattern_ikpsk2(),
        .hash         = duct_crypto_hash_ossl_sha512(),
        .aead         = duct_crypto_aead_ossl_aes256gcm(),
        .dh           = duct_crypto_kex_ossl_x25519(),
    };
    if (!duct_noise_vtbl_for_suite(&vt, &aes512, false, 0u))
        return "aesgcm sha512 vtbl failed";
    duct_noise_cfg_t ai = { .suite = aes512, .local_static = ki, .psk = { 9u } };
    memcpy(ai.remote_static_pub, kr.pub, 32u);
    duct_noise_cfg_t ar = { .suite = aes512, .local_static = kr, .psk = { 9u }, .allowed = ki.pub, .n_allowed = 1u };
    err = s_drive_engine_exchange(&vt, &ai, &ar);
    if (err)
        return err;

    /* 3) 3-message Noise_XX_secp256k1_ChaChaPoly_SHA256 with mutual static verification. */
    uint8_t i_priv[32], i_pub[33], i_wp[33];
    if (!duct_noise_keypair_generate_for(secp, i_priv, i_pub, i_wp))
        return "secp256k1 initiator keypair failed";
    const duct_noise_suite_t xx = {
        .pattern_desc = duct_noise_pattern_xx(),
        .hash         = duct_crypto_hash_ossl_sha256(),
        .aead         = duct_crypto_aead_ossl_chachapoly(),
        .dh           = secp,
        .fmt          = { .mask_mode = noise_mask_none },
    };
    if (!duct_noise_vtbl_for_suite(&vt, &xx, false, 0u))
        return "xx secp256k1 vtbl failed";
    duct_noise_cfg_t xxi = {
        .suite = xx,
        .local_static_priv_ex = { i_priv, sizeof i_priv },
        .local_static_pub_ex  = { i_wp,   sizeof i_wp   },
        .verify_peer_ex       = s_verify_match,
        .verify_ctx           = &expect_r,
    };
    duct_noise_cfg_t xxr = {
        .suite = xx,
        .local_static_priv_ex = { r_priv, sizeof r_priv },
        .local_static_pub_ex  = { r_wp,   sizeof r_wp   },
        .allowed        = i_wp,
        .n_allowed      = 1u,
        .allowed_stride = sizeof i_wp,
    };
    return s_drive_engine_exchange(&vt, &xxi, &xxr);
}
#endif

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    auto err = t_non_ossl_nx_and_hfs();
    if (err) {
        fprintf(stderr, "noise_suite (non-ossl): %s\n", err);
        return 1;
    }
#if DUCT_TEST_WITH_OPENSSL
    err = t_ossl_multi_suites();
    if (err) {
        fprintf(stderr, "noise_suite (ossl): %s\n", err);
        return 1;
    }
#endif
    printf("noise_suite: OK (declarative patterns, FAM slabs, variable keys, non-OpenSSL suite%s)\n",
#if DUCT_TEST_WITH_OPENSSL
           ", OpenSSL SHA256/SHA512/AESGCM/secp256k1 interop");
#else
           "");
#endif
    return 0;
}
