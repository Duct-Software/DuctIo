/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#include "duct.h"
#include "duct_noise.h"
#include "duct_noise_internal.h"
#include "duct_crypto.h"
#include "duct_hash.h"
#include "duct_wire.h"

#if DUCT_TEST_WITH_OPENSSL
#include "duct_crypto_ossl.h"
#endif

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_helpers.h"
#include "noise_test_suites.h"

typedef struct {
    duct_unseal_ctx_t base;
    uint8_t          *buf;
    size_t            cap;
    size_t            len;
    size_t            pkt_lens[256];
    unsigned          n_pkts;
    unsigned          rx_pkt;
    uint8_t           rx[16384];
    size_t            rx_len;
    unsigned          tx_calls;
    unsigned          fail_every;
    unsigned          fail_after;
    unsigned          arms;
} test_wire_ctx_t;

static bool s_sink_append(duct_unseal_ctx_t *ctx, duct_view_u8 pdu)
{
    auto s = DUCT_CAST(test_wire_ctx_t, base, ctx);
    ++s->tx_calls;
    if (s->fail_after && s->tx_calls > s->fail_after)
        return false;
    if (s->fail_every && pdu.size > 64u && (s->tx_calls % s->fail_every) == 0u)
        return false;
    if (s->len + pdu.size > s->cap || s->n_pkts >= 256u)
        return false;
    memcpy(s->buf + s->len, pdu.data, pdu.size);
    s->len += pdu.size;
    s->pkt_lens[s->n_pkts++] = pdu.size;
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

static size_t s_ctx_next_pdu(test_wire_ctx_t *c, size_t *off, size_t hdr)
{
    if (*off >= c->len)
        return 0u;
    if (hdr == 0u && c->rx_pkt < c->n_pkts) {
        size_t n = c->pkt_lens[c->rx_pkt++];
        *off += n;
        return n;
    }
    return s_read_pdu(c->buf, c->len, off, hdr);
}

static bool s_drain_tx(const duct_seal_engine_vtbl_t *vt, duct_seal_engine_t *e,
                       test_wire_ctx_t *ctx)
{
    for (unsigned step = 0u; step < 64u && (ctx->base.tx_more || ctx->fail_every); ++step) {
        if (!ctx->base.tx_more)
            return true;
        if (!vt->tx_flush)
            return false;
        ctx->base.tx_more = false;
        duct_result_t rc = vt->tx_flush(e, &ctx->base);
        if (rc != rc_ok && rc != rc_again)
            return false;
        if (rc == rc_ok && !ctx->base.tx_more)
            return true;
    }
    return !ctx->base.tx_more;
}

static const char *s_drive_engine_pair(const duct_seal_engine_vtbl_t *vt,
                                       const duct_noise_cfg_t *icfg,
                                       const duct_noise_cfg_t *rcfg,
                                       unsigned fail_every,
                                       duct_seal_engine_t **out_ei,
                                       duct_seal_engine_t **out_er)
{
    auto ei = vt->create(vt, (void *)icfg, seal_role_initiator);
    auto er = vt->create(vt, (void *)rcfg, seal_role_responder);
    if (!ei || !er) {
        if (ei) vt->destroy(ei);
        if (er) vt->destroy(er);
        return "engine create failed";
    }

    size_t buf_cap = 192u * 1024u;
    uint8_t *ibuf = malloc(buf_cap);
    uint8_t *rbuf = malloc(buf_cap);
    if (!ibuf || !rbuf) {
        free(ibuf); free(rbuf);
        vt->destroy(ei); vt->destroy(er);
        return "oom allocating test buffers";
    }

    test_wire_ctx_t ictx = {
        .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit },
        .buf = ibuf, .cap = buf_cap, .fail_every = fail_every,
    };
    test_wire_ctx_t rctx = {
        .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit },
        .buf = rbuf, .cap = buf_cap, .fail_every = fail_every,
    };

    const char *err = nullptr;
    vt->start(ei, &ictx.base);
    if (!s_drain_tx(vt, ei, &ictx)) { err = "initiator tx_flush failed"; goto out; }

    size_t ioff = 0u, roff = 0u;
    for (unsigned round = 0u; round < 8u && (ioff < ictx.len || roff < rctx.len); ++round) {
        while (ioff < ictx.len) {
            size_t start = ioff;
            size_t n = s_ctx_next_pdu(&ictx, &ioff, vt->pdu_hdr_size);
            if (!n || vt->unseal(er, (duct_view_u8){ ibuf + start, n }, &rctx.base) != rc_ok
                || !s_drain_tx(vt, er, &rctx)) {
                err = "responder engine unseal failed";
                goto out;
            }
        }
        while (roff < rctx.len) {
            size_t start = roff;
            size_t n = s_ctx_next_pdu(&rctx, &roff, vt->pdu_hdr_size);
            if (!n || vt->unseal(ei, (duct_view_u8){ rbuf + start, n }, &ictx.base) != rc_ok
                || !s_drain_tx(vt, ei, &ictx)) {
                err = "initiator engine unseal failed";
                goto out;
            }
        }
    }

    uint8_t msg[] = "suite engine message";
    size_t mlen = sizeof msg - 1u;
    uint8_t wire[256];
    size_t slen = vt->seal_size(ei, mlen);
    if (!slen || slen > sizeof wire) {
        err = "seal_size invalid after handshake";
        goto out;
    }
    duct_view_u8 sp = { msg, mlen };
    vt->seal(ei, &sp, 1u, (duct_view_u8){ wire, slen });

    size_t woff = 0u;
    size_t plen = s_read_pdu(wire, slen, &woff, vt->pdu_hdr_size);
    rctx.rx_len = 0u;
    if (plen != slen || vt->unseal(er, (duct_view_u8){ wire, plen }, &rctx.base) != rc_ok
        || rctx.rx_len != mlen || memcmp(rctx.rx, msg, rctx.rx_len) != 0) {
        err = "responder transport unseal mismatch";
        goto out;
    }

    uint8_t exp_i[32], exp_r[32];
    if (!vt->derive(ei, "suite-check", (duct_view_u8){ exp_i, sizeof exp_i })
        || !vt->derive(er, "suite-check", (duct_view_u8){ exp_r, sizeof exp_r })
        || memcmp(exp_i, exp_r, sizeof exp_i) != 0) {
        err = "exporter mismatch";
        goto out;
    }

out:
    free(ibuf);
    free(rbuf);
    if (err || !out_ei || !out_er) {
        vt->destroy(ei);
        vt->destroy(er);
    } else {
        *out_ei = ei;
        *out_er = er;
    }
    return err;
}

static const char *s_drive_engine_exchange(const duct_seal_engine_vtbl_t *vt,
                                           const duct_noise_cfg_t *icfg,
                                           const duct_noise_cfg_t *rcfg)
{
    return s_drive_engine_pair(vt, icfg, rcfg, 0u, nullptr, nullptr);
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

static bool toy_aead_init([[maybe_unused]] void *prov, void *ctx, duct_view_cu8 key, [[maybe_unused]] duct_aead_dir_t dir)
{
    if (!ctx || !key.data || key.size < 32u)
        return false;
    memcpy(((toy_aead_ctx_t *)ctx)->key, key.data, 32u);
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
        h->hash(nullptr, (duct_view_cu8){ blk_in, sizeof blk_in }, (duct_view_u8){ blk, sizeof blk });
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
    bool ok = h->hmac(nullptr, (duct_view_cu8){ key, 32u }, (duct_view_cu8){ msg, tot },
                      (duct_view_u8){ mac, sizeof mac });
    memcpy(tag, mac, 16u);
    return ok;
}

static bool toy_aead_seal([[maybe_unused]] void *prov, void *ctx, duct_view_cu8 nonce, duct_view_cu8 ad,
                          const duct_view_u8 *spans, size_t n_spans, duct_view_u8 out)
{
    if (!ctx || !nonce.data || nonce.size < 12u || !out.data)
        return false;
    auto k = ((const toy_aead_ctx_t *)ctx)->key;
    size_t total = 0u;
    for (size_t i = 0u; i < n_spans; ++i) total += spans[i].size;
    if (total + 16u > out.size)
        return false;
    size_t pos = 0u;
    for (size_t i = 0u; i < n_spans; ++i) {
        if (spans[i].size) memcpy(out.data + pos, spans[i].data, spans[i].size);
        pos += spans[i].size;
    }
    if (total) {
        uint8_t ks[total];
        toy_keystream(k, nonce.data, total, ks);
        for (size_t i = 0u; i < total; ++i) out.data[i] ^= ks[i];
    }
    return toy_aead_tag(k, nonce.data, ad, out.data, total, out.data + total);
}

static bool toy_aead_open([[maybe_unused]] void *prov, void *ctx, duct_view_cu8 nonce, duct_view_cu8 ad,
                          duct_view_cu8 ct_and_tag, duct_view_u8 out_pt)
{
    if (!ctx || !nonce.data || nonce.size < 12u || ct_and_tag.size < 16u)
        return false;
    size_t pt_len = ct_and_tag.size - 16u;
    if (pt_len > out_pt.size)
        return false;
    auto k = ((const toy_aead_ctx_t *)ctx)->key;
    uint8_t expect[16];
    if (!toy_aead_tag(k, nonce.data, ad, ct_and_tag.data, pt_len, expect))
        return false;
    if (!duct_ct_equal(expect, ct_and_tag.data + pt_len, 16u))
        return false;
    if (pt_len) {
        uint8_t ks[pt_len];
        toy_keystream(k, nonce.data, pt_len, ks);
        for (size_t i = 0u; i < pt_len; ++i)
            out_pt.data[i] = ct_and_tag.data[i] ^ ks[i];
    }
    return true;
}

static const duct_crypto_aead_t s_toy_aead = {
    .seal = toy_aead_seal, .open = toy_aead_open, .ctx_size = sizeof(toy_aead_ctx_t),
    .key_len = 32u, .nonce_len = 12u, .tag_len = 16u, .nonce_fmt = nonce_le64_tail,
    .init = toy_aead_init, .fini = toy_aead_fini, .name = "ToyAEAD",
};

/* Commutative 33-byte mock DH (pub_i = G_i + priv_i) for non-OpenSSL test coverage. */
static bool toy_dh_from_priv([[maybe_unused]] void *ctx, duct_view_cu8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 32u || !pub.data || pub.size < 33u)
        return false;
    if (wpub.data && wpub.size < 33u)
        return false;
    uint8_t sum = 0u;
    for (size_t i = 0u; i < 32u; ++i) {
        pub.data[i] = (uint8_t)(priv.data[i] ^ 0x5au);
        sum = (uint8_t)(sum + priv.data[i]);
    }
    pub.data[32] = (uint8_t)(0x02u | (sum & 1u));
    if (wpub.data)
        memcpy(wpub.data, pub.data, 33u);
    return true;
}

static bool toy_dh_keygen(void *ctx, duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 32u)
        return false;
    for (size_t i = 0u; i < 32u; ++i)
        priv.data[i] = s_next_byte();
    priv.data[0] |= 1u;
    return toy_dh_from_priv(ctx, (duct_view_cu8){ priv.data, priv.size }, pub, wpub);
}

static bool toy_dh_op([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                      [[maybe_unused]] duct_view_cu8 own_wp, duct_view_cu8 peer_wp, duct_view_u8 out_ss)
{
    if (!priv.data || priv.size < 32u || !peer_wp.data || peer_wp.size < 33u
        || !out_ss.data || out_ss.size < 32u)
        return false;
    for (size_t i = 0u; i < 32u; ++i)
        out_ss.data[i] = (uint8_t)(priv.data[i] ^ (peer_wp.data[i] ^ 0x5au));
    out_ss.data[0] |= 1u;
    return true;
}

static const duct_crypto_kex_t s_toy_dh33 = {
    .name = "ToyDH33", .kind = kex_dh, .ss_len = 32u, .priv_len = 32u, .pub_len = 33u,
    .wire_pub_len = 33u, .ct_len = 33u, .keygen = toy_dh_keygen, .from_priv = toy_dh_from_priv,
    .dh = toy_dh_op,
};

static bool toy_kem_keygen([[maybe_unused]] void *ctx, duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 64u || !pub.data || pub.size < 64u)
        return false;
    if (wpub.data && wpub.size < 64u)
        return false;
    for (size_t i = 0u; i < 64u; ++i) priv.data[i] = s_next_byte();
    for (size_t i = 0u; i < 64u; ++i) pub.data[i] = (uint8_t)(priv.data[i] ^ 0xa3u);
    if (wpub.data)
        memcpy(wpub.data, pub.data, 64u);
    return true;
}

static bool toy_kem_from_priv([[maybe_unused]] void *ctx, duct_view_cu8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 64u || !pub.data || pub.size < 64u)
        return false;
    if (wpub.data && wpub.size < 64u)
        return false;
    for (size_t i = 0u; i < 64u; ++i) pub.data[i] = (uint8_t)(priv.data[i] ^ 0xa3u);
    if (wpub.data)
        memcpy(wpub.data, pub.data, 64u);
    return true;
}

static bool toy_kem_encap([[maybe_unused]] void *ctx, duct_view_cu8 peer_wp, duct_view_u8 out_ct, duct_view_u8 out_ss)
{
    if (!peer_wp.data || peer_wp.size < 64u || !out_ct.data || out_ct.size < 48u
        || !out_ss.data || out_ss.size < 32u)
        return false;
    for (size_t i = 0u; i < 48u; ++i) out_ct.data[i] = (uint8_t)(peer_wp.data[i] ^ 0x3cu);
    const duct_crypto_hash_t *h = duct_crypto_hash_sha256_builtin();
    uint8_t in[112];
    memcpy(in, peer_wp.data, 64u);
    memcpy(in + 64u, out_ct.data, 48u);
    return h->hash(nullptr, (duct_view_cu8){ in, sizeof in }, out_ss);
}

static bool toy_kem_decap([[maybe_unused]] void *ctx, duct_view_cu8 priv, duct_view_cu8 ct, duct_view_u8 out_ss)
{
    if (!priv.data || priv.size < 64u || !ct.data || ct.size < 48u || !out_ss.data || out_ss.size < 32u)
        return false;
    uint8_t pub[64];
    for (size_t i = 0u; i < 64u; ++i) pub[i] = (uint8_t)(priv.data[i] ^ 0xa3u);
    const duct_crypto_hash_t *h = duct_crypto_hash_sha256_builtin();
    uint8_t in[112];
    memcpy(in, pub, 64u);
    memcpy(in + 64u, ct.data, 48u);
    return h->hash(nullptr, (duct_view_cu8){ in, sizeof in }, out_ss);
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
    if (!duct_noise_keypair_generate_for(&s_toy_dh33,
            (duct_view_u8){ r_priv, sizeof r_priv },
            (duct_view_u8){ r_pub, sizeof r_pub },
            (duct_view_u8){ r_wp, sizeof r_wp }))
        return "toy keypair failed";

    const duct_noise_slot_spec_t nx_slots[2] = {
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_none),
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_static),
    };
    const duct_noise_suite_t nx_suite = {
        .prog    = t_prog_nx(),
        .hash    = duct_crypto_hash_sha256_builtin(),
        .aead    = &s_toy_aead,
        .n_slots = 2u,
        .slots   = nx_slots,
        .rekey_prog = t_prog_nx(),
        .fmt     = { .hs_codec = duct_noise_hs_len2_be(), .tp_codec = duct_noise_tp_len2_be_ctr8(), .mask_mode = noise_mask_none },
    };
    duct_seal_engine_vtbl_t vt;
    if (!t_vtbl_for_suite(&vt, &nx_suite, seal_framing_stream, 0u))
        return "vtbl_for_suite failed";

    duct_view_cu8 expect_r = { r_wp, sizeof r_wp };
    const duct_noise_static_slot_t nx_rslot = {
        .priv = { r_priv, sizeof r_priv },
        .pub  = { r_wp,   sizeof r_wp   },
    };
    duct_noise_cfg_t icfg = {
        .suite = nx_suite,
        .verify_peer = s_verify_match,
        .verify_ctx = &expect_r,
    };
    duct_noise_cfg_t rcfg = {
        .suite = nx_suite,
        .n_static_slots = 1u,
        .static_slots   = &nx_rslot,
    };
    auto err = s_drive_engine_exchange(&vt, &icfg, &rcfg);
    if (err)
        return err;

    /* HFS hybrid KEM suite (with custom non-OpenSSL primitives only). */
    uint8_t i_priv[32], i_pub[33], i_wp[33], psk[32] = { 0x42u };
    if (!duct_noise_keypair_generate_for(&s_toy_dh33,
            (duct_view_u8){ i_priv, sizeof i_priv },
            (duct_view_u8){ i_pub, sizeof i_pub },
            (duct_view_u8){ i_wp, sizeof i_wp }))
        return "toy i keypair failed";
    const duct_noise_slot_spec_t hfs_slots[3] = {
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_none),
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_static | fl_nslot_pre_resp),
        duct_noise_slot_kex(&s_toy_kem,  fl_nslot_none),
    };
    const duct_noise_suite_t hfs_suite = {
        .prog    = t_prog_hybrid(),
        .hash    = duct_crypto_hash_sha256_builtin(),
        .aead    = &s_toy_aead,
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 3u,
        .slots   = hfs_slots,
        .rekey_prog = t_prog_hybrid(),
        .fmt     = t_wire_fmt(false, noise_mask_none),
    };
    if (!t_vtbl_for_suite(&vt, &hfs_suite, seal_framing_stream, 0u))
        return "hfs vtbl_for_suite failed";
    const duct_noise_static_slot_t hi_slot = {
        .priv       = { i_priv, sizeof i_priv },
        .pub        = { i_wp,   sizeof i_wp   },
        .remote_pub = { r_wp,   sizeof r_wp   },
    };
    const duct_noise_static_slot_t hr_slot = {
        .priv = { r_priv, sizeof r_priv },
        .pub  = { r_wp,   sizeof r_wp   },
    };
    duct_noise_cfg_t hi_cfg = {
        .suite = hfs_suite,
        .n_static_slots = 1u,
        .static_slots   = &hi_slot,
        .psk            = { psk, sizeof psk },
    };
    duct_noise_cfg_t hr_cfg = {
        .suite = hfs_suite,
        .n_static_slots = 1u,
        .static_slots   = &hr_slot,
        .psk            = { psk, sizeof psk },
        .allowed        = i_wp,
        .n_allowed      = 1u,
        .allowed_stride = sizeof i_wp,
    };
    return s_drive_engine_exchange(&vt, &hi_cfg, &hr_cfg);
}

#if DUCT_TEST_WITH_OPENSSL
static const char *t_ossl_multi_suites(void)
{
    /* 1) Cross-implementation interop: builtin SHA-256 (responder) vs OpenSSL SHA-256 (initiator) over NX_secp256k1_ChaChaPoly_SHA256. */
    uint8_t r_priv[32], r_pub[33], r_wp[33];
    auto secp = duct_crypto_kex_ossl_secp256k1();
    if (!duct_noise_keypair_generate_for(secp,
            (duct_view_u8){ r_priv, sizeof r_priv },
            (duct_view_u8){ r_pub, sizeof r_pub },
            (duct_view_u8){ r_wp, sizeof r_wp }))
        return "secp256k1 keypair failed";

    const duct_noise_slot_spec_t nx_secp_slots[2] = {
        duct_noise_slot_kex(secp, fl_nslot_none),
        duct_noise_slot_kex(secp, fl_nslot_static),
    };
    const duct_noise_suite_t isuite = {
        .prog    = t_prog_nx(),
        .hash    = duct_crypto_hash_ossl_sha256(),
        .aead    = duct_crypto_aead_ossl_chachapoly(),
        .n_slots = 2u,
        .slots   = nx_secp_slots,
        .rekey_prog = t_prog_nx(),
        .fmt     = t_wire_fmt(false, noise_mask_none),
    };
    duct_seal_engine_vtbl_t vt;
    if (!t_vtbl_for_suite(&vt, &isuite, seal_framing_stream, 0u))
        return "ossl nx secp256k1 vtbl failed";
    auto rsuite = isuite;
    rsuite.hash = duct_crypto_hash_sha256_builtin();

    duct_view_cu8 expect_r = { r_wp, sizeof r_wp };
    const duct_noise_static_slot_t nx_rslot = {
        .priv = { r_priv, sizeof r_priv },
        .pub  = { r_wp,   sizeof r_wp   },
    };
    duct_noise_cfg_t icfg = { .suite = isuite, .verify_peer = s_verify_match, .verify_ctx = &expect_r };
    duct_noise_cfg_t rcfg = {
        .suite = rsuite,
        .n_static_slots = 1u,
        .static_slots   = &nx_rslot,
    };
    auto err = s_drive_engine_exchange(&vt, &icfg, &rcfg);
    if (err)
        return err;

    /* 2) IKpsk2_25519_AESGCM_SHA512 (64-byte hash, big-endian 8B AEAD nonce per Noise spec). */
    uint8_t ki_priv[32], ki_pub[32], kr_priv[32], kr_pub[32], psk9[32] = { 9u };
    if (!duct_noise_keypair_generate_for(duct_crypto_kex_ossl_x25519(),
            (duct_view_u8){ ki_priv, sizeof ki_priv },
            (duct_view_u8){ ki_pub, sizeof ki_pub }, (duct_view_u8){})
        || !duct_noise_keypair_generate_for(duct_crypto_kex_ossl_x25519(),
            (duct_view_u8){ kr_priv, sizeof kr_priv },
            (duct_view_u8){ kr_pub, sizeof kr_pub }, (duct_view_u8){}))
        return "25519 keygen failed";
    const duct_noise_slot_spec_t ik_x25519_slots[2] = {
        duct_noise_slot_kex(duct_crypto_kex_ossl_x25519(), fl_nslot_none),
        duct_noise_slot_kex(duct_crypto_kex_ossl_x25519(), fl_nslot_static | fl_nslot_pre_resp),
    };
    const duct_noise_suite_t aes512 = {
        .prog    = duct_noise_prog_ikpsk2(),
        .hash    = duct_crypto_hash_ossl_sha512(),
        .aead    = duct_crypto_aead_ossl_aes256gcm(),
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 2u,
        .slots   = ik_x25519_slots,
        .rekey_prog = duct_noise_prog_ikpsk2(),
        .fmt     = t_wire_fmt(false, noise_mask_ephemeral),
    };
    if (!t_vtbl_for_suite(&vt, &aes512, seal_framing_stream, 0u))
        return "aesgcm sha512 vtbl failed";
    const duct_noise_static_slot_t ai_slot = {
        .priv       = { ki_priv, sizeof ki_priv },
        .pub        = { ki_pub, sizeof ki_pub },
        .remote_pub = { kr_pub, sizeof kr_pub },
    };
    const duct_noise_static_slot_t ar_slot = {
        .priv = { kr_priv, sizeof kr_priv },
        .pub  = { kr_pub, sizeof kr_pub },
    };
    duct_noise_cfg_t ai = {
        .suite = aes512, .n_static_slots = 1u, .static_slots = &ai_slot,
        .psk = { psk9, sizeof psk9 },
    };
    duct_noise_cfg_t ar = {
        .suite = aes512, .n_static_slots = 1u, .static_slots = &ar_slot,
        .psk = { psk9, sizeof psk9 }, .allowed = ki_pub, .n_allowed = 1u,
    };
    err = s_drive_engine_exchange(&vt, &ai, &ar);
    if (err)
        return err;

    /* 3) 3-message Noise_XX_secp256k1_ChaChaPoly_SHA256 with mutual static verification. */
    uint8_t i_priv[32], i_pub[33], i_wp[33];
    if (!duct_noise_keypair_generate_for(secp,
            (duct_view_u8){ i_priv, sizeof i_priv },
            (duct_view_u8){ i_pub, sizeof i_pub },
            (duct_view_u8){ i_wp, sizeof i_wp }))
        return "secp256k1 initiator keypair failed";
    const duct_noise_suite_t xx = {
        .prog    = t_prog_xx(),
        .hash    = duct_crypto_hash_ossl_sha256(),
        .aead    = duct_crypto_aead_ossl_chachapoly(),
        .n_slots = 2u,
        .slots   = nx_secp_slots,
        .rekey_prog = t_prog_xx(),
        .fmt     = t_wire_fmt(false, noise_mask_none),
    };
    if (!t_vtbl_for_suite(&vt, &xx, seal_framing_stream, 0u))
        return "xx secp256k1 vtbl failed";
    const duct_noise_static_slot_t xxi_slot = {
        .priv = { i_priv, sizeof i_priv },
        .pub  = { i_wp,   sizeof i_wp   },
    };
    const duct_noise_static_slot_t xxr_slot = {
        .priv = { r_priv, sizeof r_priv },
        .pub  = { r_wp,   sizeof r_wp   },
    };
    duct_noise_cfg_t xxi = {
        .suite          = xx,
        .n_static_slots = 1u,
        .static_slots   = &xxi_slot,
        .verify_peer    = s_verify_match,
        .verify_ctx     = &expect_r,
    };
    duct_noise_cfg_t xxr = {
        .suite          = xx,
        .n_static_slots = 1u,
        .static_slots   = &xxr_slot,
        .allowed        = i_wp,
        .n_allowed      = 1u,
        .allowed_stride = sizeof i_wp,
    };
    err = s_drive_engine_exchange(&vt, &xxi, &xxr);
    if (err)
        return err;

    /* 4) KEM + DH hybrid (s_toy_kem + X25519 IKhfspsk2) end-to-end + duct_wire_create_sealed budget check. */
    uint8_t pi_dh_priv[32], pi_dh_pub[32], pr_dh_priv[32], pr_dh_pub[32];
    uint8_t pr_kem_priv[64], pr_kem_pub[64], ppsk[32] = { 0x42u };
    if (!duct_noise_keypair_generate_for(duct_crypto_kex_ossl_x25519(),
            (duct_view_u8){ pi_dh_priv, sizeof pi_dh_priv },
            (duct_view_u8){ pi_dh_pub, sizeof pi_dh_pub }, (duct_view_u8){})
        || !duct_noise_keypair_generate_for(duct_crypto_kex_ossl_x25519(),
            (duct_view_u8){ pr_dh_priv, sizeof pr_dh_priv },
            (duct_view_u8){ pr_dh_pub, sizeof pr_dh_pub }, (duct_view_u8){})
        || !duct_noise_keypair_generate_for(&s_toy_kem,
            (duct_view_u8){ pr_kem_priv, sizeof pr_kem_priv },
            (duct_view_u8){ pr_kem_pub, sizeof pr_kem_pub }, (duct_view_u8){}))
        return "hybrid kem/x25519 keygen failed";

    const duct_noise_slot_spec_t hyb_slots[3] = {
        duct_noise_slot_kex(duct_crypto_kex_ossl_x25519(), fl_nslot_none),
        duct_noise_slot_kex(duct_crypto_kex_ossl_x25519(), fl_nslot_static | fl_nslot_pre_resp),
        duct_noise_slot_kex(&s_toy_kem,                    fl_nslot_none),
    };
    const duct_noise_suite_t hyb_suite = {
        .prog    = t_prog_hybrid(),
        .hash    = duct_crypto_hash_ossl_sha256(),
        .aead    = duct_crypto_aead_ossl_chachapoly(),
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 3u,
        .slots   = hyb_slots,
        .rekey_prog = t_prog_hybrid(),
        .fmt     = t_wire_fmt(false, noise_mask_ephemeral),
    };
    const duct_noise_static_slot_t hyb_islots[] = {
        { .priv = { pi_dh_priv, sizeof pi_dh_priv },
          .pub  = { pi_dh_pub,  sizeof pi_dh_pub  },
          .remote_pub = { pr_dh_pub, sizeof pr_dh_pub } },
        { .remote_pub = { pr_kem_pub, sizeof pr_kem_pub } },
    };
    const duct_noise_static_slot_t hyb_rslots[] = {
        { .priv = { pr_dh_priv, sizeof pr_dh_priv },
          .pub  = { pr_dh_pub,  sizeof pr_dh_pub  } },
        { .priv = { pr_kem_priv, sizeof pr_kem_priv },
          .pub  = { pr_kem_pub,  sizeof pr_kem_pub  } },
    };
    duct_noise_cfg_t pqi = {
        .suite = hyb_suite, .n_static_slots = 2u, .static_slots = hyb_islots,
        .psk = { ppsk, sizeof ppsk },
    };
    duct_noise_cfg_t pqr = {
        .suite = hyb_suite, .n_static_slots = 2u, .static_slots = hyb_rslots,
        .psk = { ppsk, sizeof ppsk }, .allowed = pi_dh_pub, .n_allowed = 1u,
    };
    if (!t_vtbl_for_suite(&vt, &hyb_suite, seal_framing_stream, 0u))
        return "hybrid ikhfspsk2 stream vtbl failed";
    if (vt.engine_hs_budget == 0u || vt.engine_hs_budget > 32768u)
        return "hybrid engine_hs_budget out of tx_olb_cap/2 range";
    err = s_drive_engine_exchange(&vt, &pqi, &pqr);
    if (err)
        return err;

    auto w_stream = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .engine     = &vt,
        .engine_cfg = &pqi,
        .role       = seal_role_initiator,
        .framing    = seal_framing_stream,
    });
    if (!w_stream)
        return "hybrid stream duct_wire_create_sealed failed";
    duct_wire_destroy(w_stream);

    duct_noise_suite_t hyb_dgram = hyb_suite;
    hyb_dgram.fmt = t_wire_fmt(true, noise_mask_ephemeral);
    duct_seal_engine_vtbl_t vt_dg;
    if (!t_vtbl_for_suite(&vt_dg, &hyb_dgram, seal_framing_datagram, 0u))
        return "hybrid ikhfspsk2 dgram vtbl failed";
    auto w_dgram = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .engine     = &vt_dg,
        .engine_cfg = &pqi,
        .role       = seal_role_initiator,
        .framing    = seal_framing_datagram,
    });
    if (!w_dgram)
        return "hybrid dgram duct_wire_create_sealed failed";
    duct_wire_destroy(w_dgram);

    /* 5) Multi-slot KEM + Ed25519 signature suite with responder-only SIG rekey. */
    auto ed = duct_crypto_sig_ossl_ed25519();
    if (!ed)
        return "ed25519 primitive missing";
    uint8_t ed_priv[32], ed_pub[32];
    if (!ed->keygen(ed->ctx, (duct_view_u8){ ed_priv, sizeof ed_priv }, (duct_view_u8){ ed_pub, sizeof ed_pub }))
        return "ed25519 keygen failed";

    const duct_noise_slot_spec_t ksig_slots[] = {
        { .kex = duct_crypto_kex_ossl_x25519(), .flags = fl_nslot_none },
        { .kex = &s_toy_kem,                    .flags = fl_nslot_static | fl_nslot_pre_resp },
        { .sig = ed,                            .flags = fl_nslot_static | fl_nslot_pre_resp | fl_nslot_sig },
    };
    static const duct_noise_insn_t ksig_insns[] = {
        duct_noise_op(noise_op_ephem,   0u, fl_op_none),
        duct_noise_op(noise_op_kem,     1u, fl_op_none),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_ephem,   0u, fl_op_none),
        duct_noise_op(noise_op_dh,      0u, 0u),
        duct_noise_op(noise_op_sig,     2u, fl_op_none),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    const duct_noise_prog_t ksig_prog = {
        .name    = "KEMSIG",
        .n_msgs  = 2u,
        .insns   = ksig_insns,
    };
    const duct_noise_suite_t ksig_suite = {
        .hash       = duct_crypto_hash_ossl_sha256(),
        .aead       = duct_crypto_aead_ossl_chachapoly(),
        .n_slots    = 3u,
        .slots      = ksig_slots,
        .prog       = &ksig_prog,
        .rekey_prog = &ksig_prog,
        .fmt        = t_wire_fmt(false, noise_mask_ephemeral),
    };
    const duct_noise_static_slot_t ksig_islots[] = {
        { .remote_pub = { pr_kem_pub, sizeof pr_kem_pub } },
        { .remote_pub = { ed_pub,     ed->pub_len } },
    };
    const duct_noise_static_slot_t ksig_rslots[] = {
        { .priv = { pr_kem_priv, sizeof pr_kem_priv }, .pub = { pr_kem_pub, sizeof pr_kem_pub } },
        { .priv = { ed_priv,     ed->priv_len },       .pub = { ed_pub,     ed->pub_len } },
    };
    duct_noise_cfg_t pqs_i = { .suite = ksig_suite, .n_static_slots = 2u, .static_slots = ksig_islots };
    duct_noise_cfg_t pqs_r = { .suite = ksig_suite, .n_static_slots = 2u, .static_slots = ksig_rslots };
    duct_seal_engine_vtbl_t vt_pqs;
    if (!t_vtbl_for_suite(&vt_pqs, &ksig_suite, seal_framing_stream, 0u))
        return "kemsig vtbl failed";
    duct_seal_engine_t *psi = nullptr, *psr = nullptr;
    err = s_drive_engine_pair(&vt_pqs, &pqs_i, &pqs_r, 0u, &psi, &psr);
    if (err)
        return err;

    /* Responder-SIG one-sided rekey (neither client static nor PSK). */
    {
        uint8_t rki[16384], rkr[16384];
        test_wire_ctx_t ci = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = rki, .cap = sizeof rki };
        test_wire_ctx_t cr = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = rkr, .cap = sizeof rkr };
        if (vt_pqs.rekey(psi, &ci.base) != rc_ok || ci.len == 0u
            || vt_pqs.unseal(psr, (duct_view_u8){ rki, ci.len }, &cr.base) != rc_ok || cr.len == 0u
            || (ci.len = 0u, vt_pqs.unseal(psi, (duct_view_u8){ rkr, cr.len }, &ci.base) != rc_ok)) {
            vt_pqs.destroy(psi); vt_pqs.destroy(psr);
            return "kemsig one-sided rekey failed";
        }
        uint8_t post[16] = "after-sig-rekey", post_w[128];
        size_t psl = vt_pqs.seal_size(psi, sizeof post);
        duct_view_u8 psp = { post, sizeof post };
        vt_pqs.seal(psi, &psp, 1u, (duct_view_u8){ post_w, psl });
        cr.rx_len = 0u;
        if (psl == 0u || vt_pqs.unseal(psr, (duct_view_u8){ post_w, psl }, &cr.base) != rc_ok
            || cr.rx_len != sizeof post || memcmp(cr.rx, post, sizeof post) != 0) {
            vt_pqs.destroy(psi); vt_pqs.destroy(psr);
            return "kemsig post-rekey data failed";
        }
        vt_pqs.destroy(psi);
        vt_pqs.destroy(psr);
    }

    /* 6) Dynamic ECDSA-P256 (variable DER length + verify_peer) and Ed25519 (slen == sig_max) + tamper check. */
    const duct_crypto_sig_t *sigs[2] = { duct_crypto_sig_ossl_ecdsa_p256(), duct_crypto_sig_ossl_ed25519() };
    for (unsigned si = 0u; si < 2u; ++si) {
        auto sig = sigs[si];
        if (!sig)
            return "ecdsa/ed25519 primitive missing";
        uint8_t sp_priv[128], sp_pub[96];
        if (sig->priv_len > sizeof sp_priv || sig->pub_len > sizeof sp_pub
            || !sig->keygen(sig->ctx,
                    (duct_view_u8){ sp_priv, sig->priv_len },
                    (duct_view_u8){ sp_pub,  sig->pub_len }))
            return "ecdsa/ed25519 keygen failed";
        const duct_noise_slot_spec_t dyn_slots[] = {
            { .kex = duct_crypto_kex_ossl_x25519(), .flags = fl_nslot_none },
            { .sig = sig,                           .flags = fl_nslot_static | fl_nslot_sig },
        };
        static const duct_noise_insn_t dyn_insns[] = {
            duct_noise_op(noise_op_ephem,   0u, fl_op_none),
            duct_noise_op(noise_op_msg_end, 0u, 0u),
            duct_noise_op(noise_op_ephem,   0u, fl_op_none),
            duct_noise_op(noise_op_dh,      0u, 0u),
            duct_noise_op(noise_op_static,  1u, fl_op_none),
            duct_noise_op(noise_op_sig,     1u, fl_op_none),
            duct_noise_op(noise_op_msg_end, 0u, 0u),
            duct_noise_op(noise_op_pat_end, 0u, 0u),
        };
        const duct_noise_prog_t dyn_prog = {
            .name    = "NXSIG",
            .n_msgs  = 2u,
            .insns   = dyn_insns,
        };
    const duct_noise_suite_t dyn_suite = {
        .hash = duct_crypto_hash_ossl_sha256(),
        .aead = duct_crypto_aead_ossl_chachapoly(),
        .n_slots = 2u, .slots = dyn_slots, .prog = &dyn_prog, .rekey_prog = &dyn_prog,
        .fmt = t_wire_fmt(false, noise_mask_none),
    };
        duct_seal_engine_vtbl_t dyn_vt;
        if (!t_vtbl_for_suite(&dyn_vt, &dyn_suite, seal_framing_stream, 0u))
            return "dyn sig vtbl failed";
        duct_view_cu8 exp_sp = { sp_pub, sig->pub_len };
        const duct_noise_static_slot_t dyn_rslots[] = {
            { .priv = { sp_priv, sig->priv_len }, .pub = { sp_pub, sig->pub_len } },
        };
        duct_noise_cfg_t dyn_ic = { .suite = dyn_suite, .verify_peer = s_verify_match, .verify_ctx = &exp_sp };
        duct_noise_cfg_t dyn_rc = { .suite = dyn_suite, .n_static_slots = 1u, .static_slots = dyn_rslots };
        err = s_drive_engine_exchange(&dyn_vt, &dyn_ic, &dyn_rc);
        if (err)
            return err;

        /* Negative: corrupt a byte inside responder's msg2 encrypted signature -> client unseal must fail. */
        auto bi = dyn_vt.create(&dyn_vt, &dyn_ic, seal_role_initiator);
        auto br = dyn_vt.create(&dyn_vt, &dyn_rc, seal_role_responder);
        uint8_t bb1[512], bb2[512];
        test_wire_ctx_t ci = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = bb1, .cap = sizeof bb1 };
        test_wire_ctx_t cr = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = bb2, .cap = sizeof bb2 };
        dyn_vt.start(bi, &ci.base);
        if (dyn_vt.unseal(br, (duct_view_u8){ bb1, ci.len }, &cr.base) != rc_ok || cr.len < 32u) {
            dyn_vt.destroy(bi); dyn_vt.destroy(br);
            return "neg sig setup failed";
        }
        bb2[cr.len - 20u] ^= 0xffu;
        auto bad_rc = dyn_vt.unseal(bi, (duct_view_u8){ bb2, cr.len }, &ci.base);
        dyn_vt.destroy(bi);
        dyn_vt.destroy(br);
        if (bad_rc == rc_ok)
            return "tampered signature accepted";
    }
    return nullptr;
}
#endif

/* Generic 128-byte hash + 64B-key / 24B-nonce / variable-tag AEAD built from SHA-256. */
static bool toy128_hash([[maybe_unused]] void *ctx, duct_view_cu8 data, duct_view_u8 out)
{
    if (!out.data || out.size < 128u)
        return false;
    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    uint8_t base[32];
    if (!sha->hash(nullptr, data, (duct_view_u8){ base, sizeof base }))
        return false;
    for (uint8_t ctr = 0u; ctr < 4u; ++ctr) {
        uint8_t blk_in[33];
        memcpy(blk_in, base, 32u);
        blk_in[32] = ctr;
        if (!sha->hash(nullptr, (duct_view_cu8){ blk_in, sizeof blk_in },
                       (duct_view_u8){ out.data + (size_t)ctr * 32u, 32u }))
            return false;
    }
    return true;
}

static bool toy128_hmac([[maybe_unused]] void *ctx, duct_view_cu8 key, duct_view_cu8 data, duct_view_u8 out)
{
    if (!out.data || out.size < 128u)
        return false;
    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    uint8_t base[32];
    if (!sha->hmac(nullptr, key, data, (duct_view_u8){ base, sizeof base }))
        return false;
    for (uint8_t ctr = 0u; ctr < 4u; ++ctr) {
        uint8_t blk_in[33];
        memcpy(blk_in, base, 32u);
        blk_in[32] = (uint8_t)(ctr + 0x80u);
        if (!sha->hash(nullptr, (duct_view_cu8){ blk_in, sizeof blk_in },
                       (duct_view_u8){ out.data + (size_t)ctr * 32u, 32u }))
            return false;
    }
    return true;
}

static const duct_crypto_hash_t s_toy_hash128 = {
    .name = "ToyH128", .hash_len = 128u, .block_len = 128u,
    .hash = toy128_hash, .hmac = toy128_hmac,
};

typedef struct {
    uint8_t key[64];
    uint8_t key_len;
    uint8_t nonce_len;
    uint8_t tag_len;
} flex_aead_ctx_t;

static bool flex_aead_init(void *prov, void *ctx, duct_view_cu8 key, [[maybe_unused]] duct_aead_dir_t dir)
{
    auto spec = (const flex_aead_ctx_t *)prov;
    auto c = (flex_aead_ctx_t *)ctx;
    if (!spec || !c || !key.data || key.size < spec->key_len)
        return false;
    *c = *spec;
    memcpy(c->key, key.data, spec->key_len);
    return true;
}

static void flex_aead_fini([[maybe_unused]] void *prov, void *ctx)
{
    duct_secure_zero(ctx, sizeof(flex_aead_ctx_t));
}

static void flex_ks(const flex_aead_ctx_t *c, const uint8_t *nonce, size_t n, uint8_t out[static n])
{
    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    uint8_t blk_in[64 + 24 + 4], blk[32];
    memcpy(blk_in, c->key, c->key_len);
    memcpy(blk_in + c->key_len, nonce, c->nonce_len);
    for (size_t off = 0u, ctr = 0u; off < n; off += 32u, ++ctr) {
        duct_store_be32(blk_in + c->key_len + c->nonce_len, (uint32_t)ctr);
        sha->hash(nullptr, (duct_view_cu8){ blk_in, (size_t)c->key_len + c->nonce_len + 4u },
                  (duct_view_u8){ blk, sizeof blk });
        size_t take = n - off < 32u ? n - off : 32u;
        memcpy(out + off, blk, take);
    }
}

static bool flex_tag(const flex_aead_ctx_t *c, const uint8_t *nonce, duct_view_cu8 ad,
                     const uint8_t *ct, size_t ct_len, uint8_t *out_tag)
{
    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    size_t tot = c->nonce_len + ad.size + ct_len;
    uint8_t msg[tot];
    memcpy(msg, nonce, c->nonce_len);
    if (ad.size) memcpy(msg + c->nonce_len, ad.data, ad.size);
    if (ct_len)  memcpy(msg + c->nonce_len + ad.size, ct, ct_len);
    uint8_t mac[32];
    bool ok = sha->hmac(nullptr, (duct_view_cu8){ c->key, c->key_len },
                        (duct_view_cu8){ msg, tot }, (duct_view_u8){ mac, sizeof mac });
    memcpy(out_tag, mac, c->tag_len);
    return ok;
}

static bool flex_aead_seal([[maybe_unused]] void *prov, void *ctx, duct_view_cu8 nonce, duct_view_cu8 ad,
                           const duct_view_u8 *spans, size_t n_spans, duct_view_u8 out)
{
    auto c = (const flex_aead_ctx_t *)ctx;
    if (!c || !nonce.data || nonce.size < c->nonce_len || !out.data)
        return false;
    size_t total = 0u;
    for (size_t i = 0u; i < n_spans; ++i) total += spans[i].size;
    if (total + c->tag_len > out.size)
        return false;
    size_t pos = 0u;
    for (size_t i = 0u; i < n_spans; ++i) {
        if (spans[i].size) memcpy(out.data + pos, spans[i].data, spans[i].size);
        pos += spans[i].size;
    }
    if (total) {
        uint8_t ks[total];
        flex_ks(c, nonce.data, total, ks);
        for (size_t i = 0u; i < total; ++i) out.data[i] ^= ks[i];
    }
    return flex_tag(c, nonce.data, ad, out.data, total, out.data + total);
}

static bool flex_aead_open([[maybe_unused]] void *prov, void *ctx, duct_view_cu8 nonce, duct_view_cu8 ad,
                           duct_view_cu8 ct_and_tag, duct_view_u8 out_pt)
{
    auto c = (const flex_aead_ctx_t *)ctx;
    if (!c || !nonce.data || nonce.size < c->nonce_len || ct_and_tag.size < c->tag_len)
        return false;
    size_t pt_len = ct_and_tag.size - c->tag_len;
    if (pt_len > out_pt.size)
        return false;
    uint8_t expect[32];
    if (!flex_tag(c, nonce.data, ad, ct_and_tag.data, pt_len, expect))
        return false;
    if (!duct_ct_equal(expect, ct_and_tag.data + pt_len, c->tag_len))
        return false;
    if (pt_len) {
        uint8_t ks[pt_len];
        flex_ks(c, nonce.data, pt_len, ks);
        for (size_t i = 0u; i < pt_len; ++i)
            out_pt.data[i] = ct_and_tag.data[i] ^ ks[i];
    }
    return true;
}

static const char *t_flex_nonces_tags_and_4msg(void)
{
    uint8_t i_priv[32], i_pub[33], i_wp[33];
    uint8_t r_priv[32], r_pub[33], r_wp[33];
    if (!duct_noise_keypair_generate_for(&s_toy_dh33,
            (duct_view_u8){ i_priv, sizeof i_priv },
            (duct_view_u8){ i_pub, sizeof i_pub },
            (duct_view_u8){ i_wp, sizeof i_wp })
        || !duct_noise_keypair_generate_for(&s_toy_dh33,
            (duct_view_u8){ r_priv, sizeof r_priv },
            (duct_view_u8){ r_pub, sizeof r_pub },
            (duct_view_u8){ r_wp, sizeof r_wp }))
        return "flex keygen failed";

    /* 1) 24B-nonce, 64B-key, 32B-tag, 128B-hash (XChaCha / extended ceiling shape) stream + dgram. */
    flex_aead_ctx_t xspec = { .key_len = 64u, .nonce_len = 24u, .tag_len = 32u };
    const duct_crypto_aead_t aead_x24 = {
        .seal = flex_aead_seal, .open = flex_aead_open, .prov_ctx = &xspec,
        .ctx_size = sizeof(flex_aead_ctx_t), .key_len = 64u, .nonce_len = 24u, .tag_len = 32u,
        .nonce_fmt = nonce_le64_tail, .init = flex_aead_init, .fini = flex_aead_fini,
        .name = "ToyXChaCha64",
    };
    const duct_noise_slot_spec_t ik_dh33_slots[2] = {
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_none),
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_static | fl_nslot_pre_resp),
    };
    const duct_noise_suite_t xsuite = {
        .prog    = duct_noise_prog_ikpsk2(),
        .hash    = &s_toy_hash128, .aead = &aead_x24,
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 2u, .slots = ik_dh33_slots,
        .rekey_prog = duct_noise_prog_ikpsk2(),
        .fmt     = t_wire_fmt(false, noise_mask_ephemeral),
    };
    duct_noise_suite_t xsuite_dg = xsuite;
    xsuite_dg.fmt = t_wire_fmt(true, noise_mask_ephemeral);
    duct_seal_engine_vtbl_t vt;
    uint8_t psk[32] = { 0x7au };
    const duct_noise_static_slot_t xislot = {
        .priv       = { i_priv, sizeof i_priv },
        .pub        = { i_wp,   sizeof i_wp   },
        .remote_pub = { r_wp,   sizeof r_wp   },
    };
    const duct_noise_static_slot_t xrslot = {
        .priv = { r_priv, sizeof r_priv },
        .pub  = { r_wp,   sizeof r_wp   },
    };
    duct_noise_cfg_t xicfg = {
        .suite = xsuite, .n_static_slots = 1u, .static_slots = &xislot,
        .psk = { psk, sizeof psk },
    };
    duct_noise_cfg_t xrcfg = {
        .suite = xsuite, .n_static_slots = 1u, .static_slots = &xrslot,
        .psk = { psk, sizeof psk },
    };

    for (unsigned dg = 0u; dg < 2u; ++dg) {
        xicfg.suite = dg ? xsuite_dg : xsuite;
        xrcfg.suite = xicfg.suite;
        if (!t_vtbl_for_suite(&vt, &xicfg.suite,
                dg ? seal_framing_datagram : seal_framing_stream, 0u))
            return "x24 vtbl_for_suite failed";
        auto err = s_drive_engine_exchange(&vt, &xicfg, &xrcfg);
        if (err)
            return err;
    }

    /* 2) Truncated 8-byte tag in dgram (ensures counter_cover doesn't over-read empty payload confirm). */
    flex_aead_ctx_t tspec = { .key_len = 32u, .nonce_len = 8u, .tag_len = 8u };
    const duct_crypto_aead_t aead_tag8 = {
        .seal = flex_aead_seal, .open = flex_aead_open, .prov_ctx = &tspec,
        .ctx_size = sizeof(flex_aead_ctx_t), .key_len = 32u, .nonce_len = 8u, .tag_len = 8u,
        .nonce_fmt = nonce_be64_tail, .init = flex_aead_init, .fini = flex_aead_fini,
        .name = "ToyTag8",
    };
    const duct_noise_suite_t tag8_suite = {
        .prog    = duct_noise_prog_ikpsk2(),
        .hash    = duct_crypto_hash_sha256_builtin(), .aead = &aead_tag8,
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 2u, .slots = ik_dh33_slots,
        .rekey_prog = duct_noise_prog_ikpsk2(),
        .fmt     = t_wire_fmt(true, noise_mask_ephemeral),
    };
    if (!t_vtbl_for_suite(&vt, &tag8_suite, seal_framing_datagram, 0u))
        return "tag8 dgram vtbl failed";
    xicfg.suite = tag8_suite;
    xrcfg.suite = tag8_suite;
    auto err = s_drive_engine_exchange(&vt, &xicfg, &xrcfg);
    if (err)
        return err;

    /* 3) transport_flags mode gating: stream-only suite rejected in dgram, accepted in stream. */
    duct_noise_suite_t stream_only = xsuite;
    stream_only.transport_flags = fl_noise_xport_stream;
    if (t_vtbl_for_suite(&vt, &stream_only, seal_framing_datagram, 0u)
        || !t_vtbl_for_suite(&vt, &stream_only, seal_framing_stream, 0u))
        return "fl_noise_xport_stream enforcement failed";

    duct_noise_suite_t dgram_only = xsuite_dg;
    dgram_only.transport_flags = fl_noise_xport_dgram;
    if (t_vtbl_for_suite(&vt, &dgram_only, seal_framing_stream, 0u)
        || !t_vtbl_for_suite(&vt, &dgram_only, seal_framing_datagram, 0u))
        return "fl_noise_xport_dgram enforcement failed";

    /* 4) 4-message handshake pattern in stream AND dgram (with dropped m4 + retry recovery). */
    static const duct_noise_insn_t insns_4msg[] = {
        duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
        duct_noise_op(noise_op_dh,      0u, 0u),
        duct_noise_op(noise_op_static,  1u, fl_op_none),
        duct_noise_op(noise_op_dh,      0u, 1u),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_static,  1u, fl_op_none),
        duct_noise_op(noise_op_dh,      1u, 0u),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_psk,     0u, 0u),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    static const duct_noise_prog_t pat_4msg = {
        .name = "XX4psk", .n_msgs = 4u, .has_psk = true, .insns = insns_4msg,
    };
    const duct_noise_slot_spec_t xx_dh33_slots[2] = {
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_none),
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_static),
    };
    const duct_noise_suite_t s4 = {
        .prog    = &pat_4msg,
        .hash    = duct_crypto_hash_sha256_builtin(), .aead = &s_toy_aead,
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 2u, .slots = xx_dh33_slots,
        .rekey_prog = &pat_4msg,
        .fmt     = t_wire_fmt(false, noise_mask_none),
    };
    duct_noise_suite_t s4_dg = s4;
    s4_dg.fmt = t_wire_fmt(true, noise_mask_none);
    const duct_noise_static_slot_t c4i_slot = {
        .priv = { i_priv, sizeof i_priv },
        .pub  = { i_wp,   sizeof i_wp   },
    };
    const duct_noise_static_slot_t c4r_slot = {
        .priv = { r_priv, sizeof r_priv },
        .pub  = { r_wp,   sizeof r_wp   },
    };
    duct_noise_cfg_t c4i = {
        .suite = s4, .n_static_slots = 1u, .static_slots = &c4i_slot,
        .psk = { psk, sizeof psk },
    };
    duct_noise_cfg_t c4r = {
        .suite = s4, .n_static_slots = 1u, .static_slots = &c4r_slot,
        .psk = { psk, sizeof psk },
    };

    for (unsigned dg = 0u; dg < 2u; ++dg) {
        c4i.suite = dg ? s4_dg : s4;
        c4r.suite = c4i.suite;
        if (!t_vtbl_for_suite(&vt, &c4i.suite,
                dg ? seal_framing_datagram : seal_framing_stream, 0u))
            return "4-msg vtbl failed";
        err = s_drive_engine_exchange(&vt, &c4i, &c4r);
        if (err)
            return err;
    }

    /* 4b) 4-message dgram retry recovery when responder's final msg4 is lost. */
    c4i.suite = s4_dg;
    c4r.suite = s4_dg;
    if (!t_vtbl_for_suite(&vt, &s4_dg, seal_framing_datagram, 0u))
        return "4-msg dgram retry vtbl failed";
    auto ei4 = vt.create(&vt, &c4i, seal_role_initiator);
    auto er4 = vt.create(&vt, &c4r, seal_role_responder);
    if (!ei4 || !er4)
        return "4-msg retry create failed";
    uint8_t b4i[1024], b4r[1024];
    test_wire_ctx_t ci4 = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = b4i, .cap = sizeof b4i };
    test_wire_ctx_t cr4 = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = b4r, .cap = sizeof b4r };
    vt.start(ei4, &ci4.base); /* m1 */
    if (vt.unseal(er4, (duct_view_u8){ b4i, ci4.len }, &cr4.base) != rc_ok) { vt.destroy(ei4); vt.destroy(er4); return "4m retry m1"; }
    ci4.len = 0u;
    if (vt.unseal(ei4, (duct_view_u8){ b4r, cr4.len }, &ci4.base) != rc_ok) { vt.destroy(ei4); vt.destroy(er4); return "4m retry m2"; }
    cr4.len = 0u;
    if (vt.unseal(er4, (duct_view_u8){ b4i, ci4.len }, &cr4.base) != rc_ok || cr4.len == 0u) {
        vt.destroy(ei4); vt.destroy(er4); return "4m retry m3";
    }
    /* Drop cr4 (m4)! Initiator retries m3 via retry(); responder in hc_confirm must resend m4. */
    ci4.len = 0u;
    cr4.len = 0u;
    vt.retry(ei4, &ci4.base);
    if (ci4.len == 0u || vt.unseal(er4, (duct_view_u8){ b4i, ci4.len }, &cr4.base) != rc_ok || cr4.len == 0u) {
        vt.destroy(ei4); vt.destroy(er4); return "4m responder did not resend m4 on m3 replay";
    }
    ci4.len = 0u;
    if (vt.unseal(ei4, (duct_view_u8){ b4r, cr4.len }, &ci4.base) != rc_ok) {
        vt.destroy(ei4); vt.destroy(er4); return "4m initiator failed on replayed m4";
    }
    if (ci4.len > 0u && vt.unseal(er4, (duct_view_u8){ b4i, ci4.len }, &cr4.base) != rc_ok) {
        vt.destroy(ei4); vt.destroy(er4); return "4m responder confirm failed";
    }
    uint8_t msg4[] = "4msg-retry-data";
    uint8_t sealed4[128];
    size_t sl4 = vt.seal_size(ei4, sizeof msg4);
    duct_view_u8 sp4 = { msg4, sizeof msg4 };
    vt.seal(ei4, &sp4, 1u, (duct_view_u8){ sealed4, sl4 });
    cr4.rx_len = 0u;
    if (sl4 == 0u || vt.unseal(er4, (duct_view_u8){ sealed4, sl4 }, &cr4.base) != rc_ok
        || cr4.rx_len != sizeof msg4 || memcmp(cr4.rx, msg4, sizeof msg4) != 0) {
        vt.destroy(ei4); vt.destroy(er4); return "4m post-retry data failed";
    }
    vt.destroy(ei4);
    vt.destroy(er4);

    /* 5) PSK-only rekey without responder static (no pre_resp, no s/skem). */
    static const duct_noise_insn_t insns_nnpsk2[] = {
        duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
        duct_noise_op(noise_op_dh,      0u, 0u),
        duct_noise_op(noise_op_psk,     0u, 0u),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    static const duct_noise_prog_t pat_nnpsk2 = {
        .name = "NNpsk2", .n_msgs = 2u, .has_psk = true, .insns = insns_nnpsk2,
    };
    const duct_noise_slot_spec_t nn_dh33_slots[1] = {
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_none),
    };
    const duct_noise_suite_t psk_su = {
        .prog    = &pat_nnpsk2, .rekey_prog = &pat_nnpsk2,
        .hash    = duct_crypto_hash_sha256_builtin(), .aead = &s_toy_aead,
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 1u, .slots = nn_dh33_slots,
        .fmt     = t_wire_fmt(false, noise_mask_none),
    };
    if (!t_vtbl_for_suite(&vt, &psk_su, seal_framing_stream, 0u))
        return "nnpsk2 vtbl failed";
    duct_noise_cfg_t pi = { .suite = psk_su, .psk = { psk, sizeof psk } };
    duct_noise_cfg_t pr = { .suite = psk_su, .psk = { psk, sizeof psk } };
    auto ep_i = vt.create(&vt, &pi, seal_role_initiator);
    auto ep_r = vt.create(&vt, &pr, seal_role_responder);
    if (!ep_i || !ep_r)
        return "nnpsk2 create failed";
    uint8_t bpi[512], bpr[512];
    test_wire_ctx_t cpi = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = bpi, .cap = sizeof bpi };
    test_wire_ctx_t cpr = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = bpr, .cap = sizeof bpr };
    vt.start(ep_i, &cpi.base);
    if (vt.unseal(ep_r, (duct_view_u8){ bpi, cpi.len }, &cpr.base) != rc_ok) { vt.destroy(ep_i); vt.destroy(ep_r); return "nnpsk2 m1"; }
    cpi.len = 0u;
    if (vt.unseal(ep_i, (duct_view_u8){ bpr, cpr.len }, &cpi.base) != rc_ok) { vt.destroy(ep_i); vt.destroy(ep_r); return "nnpsk2 m2"; }
    if (cpi.len > 0u && vt.unseal(ep_r, (duct_view_u8){ bpi, cpi.len }, &cpr.base) != rc_ok) { vt.destroy(ep_i); vt.destroy(ep_r); return "nnpsk2 confirm"; }

    cpi.len = 0u;
    cpr.len = 0u;
    if (vt.rekey(ep_i, &cpi.base) != rc_ok || cpi.len == 0u) {
        vt.destroy(ep_i); vt.destroy(ep_r); return "psk-only rekey initiate failed";
    }
    if (vt.unseal(ep_r, (duct_view_u8){ bpi, cpi.len }, &cpr.base) != rc_ok || cpr.len == 0u) {
        vt.destroy(ep_i); vt.destroy(ep_r); return "psk-only rekey responder failed";
    }
    cpi.len = 0u;
    if (vt.unseal(ep_i, (duct_view_u8){ bpr, cpr.len }, &cpi.base) != rc_ok) {
        vt.destroy(ep_i); vt.destroy(ep_r); return "psk-only rekey initiator finish failed";
    }
    uint8_t rk_msg[] = "after-psk-rekey";
    uint8_t rk_sealed[128];
    size_t rk_sz = vt.seal_size(ep_i, sizeof rk_msg);
    duct_view_u8 rk_sp = { rk_msg, sizeof rk_msg };
    vt.seal(ep_i, &rk_sp, 1u, (duct_view_u8){ rk_sealed, rk_sz });
    cpr.rx_len = 0u;
    if (rk_sz == 0u || vt.unseal(ep_r, (duct_view_u8){ rk_sealed, rk_sz }, &cpr.base) != rc_ok
        || cpr.rx_len != sizeof rk_msg || memcmp(cpr.rx, rk_msg, sizeof rk_msg) != 0) {
        vt.destroy(ep_i); vt.destroy(ep_r); return "psk-only rekey post-data failed";
    }
    vt.destroy(ep_i);
    vt.destroy(ep_r);
    return nullptr;
}

/* 48,000-byte toy KEM exercising oversized (> 32 KiB) TCP handshake chunking,
 * reentrant backpressure (fail_every = 2), rekey, partial disconnect cleanup,
 * and live loopback OS TCP socket exchange via duct_engine_launch. */
enum { toy48_len = 48000u };

static bool toy48_from_priv([[maybe_unused]] void *ctx, duct_view_cu8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 64u || !pub.data || pub.size < toy48_len)
        return false;
    if (wpub.data && wpub.size < toy48_len)
        return false;
    for (size_t i = 0u; i < toy48_len; ++i)
        pub.data[i] = (uint8_t)(priv.data[i & 63u] ^ (uint8_t)(i * 131u + 0x5au));
    if (wpub.data)
        memcpy(wpub.data, pub.data, toy48_len);
    return true;
}

static bool toy48_keygen(void *ctx, duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 64u)
        return false;
    for (size_t i = 0u; i < 64u; ++i)
        priv.data[i] = s_next_byte();
    return toy48_from_priv(ctx, (duct_view_cu8){ priv.data, priv.size }, pub, wpub);
}

static bool toy48_encap([[maybe_unused]] void *ctx, duct_view_cu8 peer_wp, duct_view_u8 out_ct, duct_view_u8 out_ss)
{
    if (!peer_wp.data || peer_wp.size < toy48_len || !out_ct.data || out_ct.size < toy48_len
        || !out_ss.data || out_ss.size < 32u)
        return false;
    for (size_t i = 0u; i < toy48_len; ++i)
        out_ct.data[i] = (uint8_t)(peer_wp.data[i] ^ 0x3cu);
    const duct_crypto_hash_t *h = duct_crypto_hash_sha256_builtin();
    uint8_t blk[64];
    for (size_t i = 0u; i < 64u; ++i)
        blk[i] = (uint8_t)(peer_wp.data[i] ^ out_ct.data[i] ^ peer_wp.data[toy48_len - 1u - i]);
    return h->hash(nullptr, (duct_view_cu8){ blk, sizeof blk }, out_ss);
}

static bool toy48_decap([[maybe_unused]] void *ctx, duct_view_cu8 priv, duct_view_cu8 ct, duct_view_u8 out_ss)
{
    if (!priv.data || priv.size < 64u || !ct.data || ct.size < toy48_len
        || !out_ss.data || out_ss.size < 32u)
        return false;
    uint8_t blk[64];
    for (size_t i = 0u; i < 64u; ++i) {
        size_t tail = toy48_len - 1u - i;
        uint8_t p_head = (uint8_t)(priv.data[i & 63u] ^ (uint8_t)(i * 131u + 0x5au));
        uint8_t p_tail = (uint8_t)(priv.data[tail & 63u] ^ (uint8_t)(tail * 131u + 0x5au));
        blk[i] = (uint8_t)(p_head ^ ct.data[i] ^ p_tail);
    }
    return duct_crypto_hash_sha256_builtin()->hash(nullptr, (duct_view_cu8){ blk, sizeof blk }, out_ss);
}

static const duct_crypto_kex_t s_toy_kem48k = {
    .name = "ToyKEM48K", .kind = kex_kem, .ss_len = 32u,
    .priv_len = 64u, .pub_len = toy48_len, .wire_pub_len = toy48_len, .ct_len = toy48_len,
    .keygen = toy48_keygen, .from_priv = toy48_from_priv,
    .encap = toy48_encap, .decap = toy48_decap,
};

static atomic_int g48_cli_open = 0, g48_srv_rx = 0, g48_cli_rx = 0;
static const char *g48_err = nullptr;
static const char g48_p1[] = "pq48k-hello-over-tcp-stream";
static const char g48_p2[] = "pq48k-second-msg";

static duct_result_t s48_srv_frame([[maybe_unused]] duct_session_t *s,
                                   [[maybe_unused]] duct_conn_id_t cid,
                                   const duct_frame_t *f, duct_response_t *out,
                                   [[maybe_unused]] void *ps)
{
    int n = atomic_load_explicit(&g48_srv_rx, memory_order_relaxed);
    if (n == 0 && (f->payload.size != sizeof g48_p1 - 1u || memcmp(f->payload.data, g48_p1, f->payload.size) != 0))
        g48_err = "48k loopback srv wrong first payload";
    if (n == 1 && (f->payload.size != sizeof g48_p2 - 1u || memcmp(f->payload.data, g48_p2, f->payload.size) != 0))
        g48_err = "48k loopback srv wrong second payload";
    out->payload = f->payload;
    out->flags = fl_send_copy;
    out->conn_id = duct_conn_id_same;
    out->stream_id = duct_stream_id_same;
    atomic_fetch_add_explicit(&g48_srv_rx, 1, memory_order_release);
    return rc_ok;
}

static duct_result_t s48_cli_open([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_handle_t tok,
                                  [[maybe_unused]] void *uc, duct_response_t *out,
                                  [[maybe_unused]] void *ps)
{
    atomic_fetch_add_explicit(&g48_cli_open, 1, memory_order_release);
    out->payload = (duct_view_u8){ (void *)g48_p1, sizeof g48_p1 - 1u };
    out->flags = fl_send_copy;
    return rc_ok;
}

static duct_result_t s48_cli_frame([[maybe_unused]] duct_session_t *s,
                                   [[maybe_unused]] duct_conn_id_t cid,
                                   const duct_frame_t *f, duct_response_t *out,
                                   [[maybe_unused]] void *ps)
{
    int n = atomic_load_explicit(&g48_cli_rx, memory_order_relaxed);
    if (n == 0) {
        if (f->payload.size != sizeof g48_p1 - 1u || memcmp(f->payload.data, g48_p1, f->payload.size) != 0)
            g48_err = "48k loopback cli wrong first echo";
        else {
            out->payload = (duct_view_u8){ (void *)g48_p2, sizeof g48_p2 - 1u };
            out->flags = fl_send_copy;
            out->conn_id = duct_conn_id_same;
            out->stream_id = duct_stream_id_same;
        }
    } else if (n == 1 && (f->payload.size != sizeof g48_p2 - 1u || memcmp(f->payload.data, g48_p2, f->payload.size) != 0)) {
        g48_err = "48k loopback cli wrong second echo";
    }
    atomic_fetch_add_explicit(&g48_cli_rx, 1, memory_order_release);
    return rc_ok;
}

static const char *t_oversized_48k_tcp(void)
{
    uint8_t ipriv[64], rpriv[64];
    uint8_t *ipub = malloc(toy48_len), *rpub = malloc(toy48_len);
    if (!ipub || !rpub) {
        free(ipub); free(rpub);
        return "48k oom";
    }
    if (!duct_noise_keypair_generate_for(&s_toy_kem48k,
            (duct_view_u8){ ipriv, sizeof ipriv }, (duct_view_u8){ ipub, toy48_len }, (duct_view_u8){})
        || !duct_noise_keypair_generate_for(&s_toy_kem48k,
            (duct_view_u8){ rpriv, sizeof rpriv }, (duct_view_u8){ rpub, toy48_len }, (duct_view_u8){})) {
        free(ipub); free(rpub);
        return "48k keygen failed";
    }

    const duct_noise_slot_spec_t slots[] = {
        { .kex = &s_toy_dh33,   .flags = fl_nslot_none },
        { .kex = &s_toy_kem48k, .flags = fl_nslot_static | fl_nslot_pre_init | fl_nslot_pre_resp },
    };
    static const duct_noise_insn_t insns[] = {
        duct_noise_op(noise_op_ephem,   0u, fl_op_none),
        duct_noise_op(noise_op_kem,     1u, fl_op_none),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
        duct_noise_op(noise_op_dh,      0u, 0u),
        duct_noise_op(noise_op_kem,     1u, fl_op_none),
        duct_noise_op(noise_op_psk,     0u, 0u),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    const duct_noise_prog_t prog = {
        .name    = "PQ48K2M",
        .n_msgs  = 2u,
        .has_psk = true,
        .insns   = insns,
    };
    const duct_noise_suite_t su = {
        .hash       = duct_crypto_hash_sha256_builtin(),
        .aead       = &s_toy_aead,
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots    = 2u,
        .slots      = slots,
        .prog       = &prog,
        .rekey_prog = &prog,
        .fmt        = { .hs_codec = duct_noise_hs_stream_chunk(),
                        .tp_codec = duct_noise_tp_len2_be_ctr8(), .mask_mode = noise_mask_none },
    };
    const duct_noise_static_slot_t islots[] = {
        { .priv = { ipriv, sizeof ipriv }, .pub = { ipub, toy48_len }, .remote_pub = { rpub, toy48_len } },
    };
    const duct_noise_static_slot_t rslots[] = {
        { .priv = { rpriv, sizeof rpriv }, .pub = { rpub, toy48_len }, .remote_pub = { ipub, toy48_len } },
    };
    uint8_t psk[32] = { 0x61u };
    duct_noise_cfg_t ci = { .suite = su, .n_static_slots = 1u, .static_slots = islots, .psk = { psk, sizeof psk } };
    duct_noise_cfg_t cr = { .suite = su, .n_static_slots = 1u, .static_slots = rslots, .psk = { psk, sizeof psk } };

    duct_seal_engine_vtbl_t vt;
    const char *err = nullptr;
    if (!t_vtbl_for_suite(&vt, &su, seal_framing_stream, 0u)) { err = "48k vtbl failed"; goto cleanup_keys; }
    if (!vt.tx_flush || vt.engine_hs_budget > 16384u || vt.pdu_hdr_size != 2u) {
        err = "the chunked stream codec did not bring its tx_flush";
        goto cleanup_keys;
    }

    /* 1) Simulated TX backpressure (fail_every = 2) + post-handshake chunked rekey. */
    duct_seal_engine_t *ei = nullptr, *er = nullptr;
    err = s_drive_engine_pair(&vt, &ci, &cr, 2u, &ei, &er);
    if (err)
        goto cleanup_keys;

    uint8_t *rki = malloc(192u * 1024u), *rkr = malloc(192u * 1024u);
    test_wire_ctx_t kci = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = rki, .cap = 192u * 1024u, .fail_every = 2u };
    test_wire_ctx_t kcr = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = rkr, .cap = 192u * 1024u, .fail_every = 2u };
    if (vt.rekey(ei, &kci.base) != rc_ok || !s_drain_tx(&vt, ei, &kci) || kci.len <= 40000u) {
        free(rki); free(rkr); vt.destroy(ei); vt.destroy(er);
        err = "48k rekey tx chunking failed";
        goto cleanup_keys;
    }
    for (size_t off = 0u; off < kci.len; ) {
        size_t start = off;
        size_t n = s_read_pdu(rki, kci.len, &off, vt.pdu_hdr_size);
        if (!n || vt.unseal(er, (duct_view_u8){ rki + start, n }, &kcr.base) != rc_ok) {
            free(rki); free(rkr); vt.destroy(ei); vt.destroy(er);
            err = "48k rekey responder unseal failed";
            goto cleanup_keys;
        }
    }
    if (!s_drain_tx(&vt, er, &kcr) || kcr.len <= 40000u) {
        free(rki); free(rkr); vt.destroy(ei); vt.destroy(er);
        err = "48k rekey responder reply failed";
        goto cleanup_keys;
    }
    for (size_t off = 0u; off < kcr.len; ) {
        size_t start = off;
        size_t n = s_read_pdu(rkr, kcr.len, &off, vt.pdu_hdr_size);
        if (!n || vt.unseal(ei, (duct_view_u8){ rkr + start, n }, &kci.base) != rc_ok) {
            free(rki); free(rkr); vt.destroy(ei); vt.destroy(er);
            err = "48k rekey initiator finish failed";
            goto cleanup_keys;
        }
    }
    free(rki);
    free(rkr);
    vt.destroy(ei);
    vt.destroy(er);

    /* 2) Partial disconnect mid-TX and mid-RX chunked flight + malformed chunk error check. */
    auto pei = vt.create(&vt, &ci, seal_role_initiator);
    auto per = vt.create(&vt, &cr, seal_role_responder);
    uint8_t *pbuf = malloc(192u * 1024u);
    test_wire_ctx_t pci = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = pbuf, .cap = 192u * 1024u, .fail_every = 2u };
    test_wire_ctx_t pcr = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = pbuf, .cap = 192u * 1024u };
    vt.start(pei, &pci.base);
    if (!pci.base.tx_more || pci.len == 0u) {
        free(pbuf); vt.destroy(pei); vt.destroy(per);
        err = "48k partial tx did not pause with tx_more";
        goto cleanup_keys;
    }
    /* Feed only first chunk to responder, then feed a malformed invalid-flags chunk. */
    size_t poff = 0u;
    size_t c1 = s_read_pdu(pbuf, pci.len, &poff, vt.pdu_hdr_size);
    if (!c1 || vt.unseal(per, (duct_view_u8){ pbuf, c1 }, &pcr.base) != rc_ok) {
        free(pbuf); vt.destroy(pei); vt.destroy(per);
        err = "48k responder failed first partial chunk";
        goto cleanup_keys;
    }
    uint8_t bad_chunk[8] = { 0x00u, 0x06u, 0x04u, 1u, 2u, 3u, 4u, 5u };
    if (vt.unseal(per, (duct_view_u8){ bad_chunk, sizeof bad_chunk }, &pcr.base) == rc_ok) {
        free(pbuf); vt.destroy(pei); vt.destroy(per);
        err = "48k responder accepted chunk with reserved flags";
        goto cleanup_keys;
    }
    /* Now destroy both mid-flight; ASan + leak sanitizer confirm secret buffer cleanup. */
    free(pbuf);
    vt.destroy(pei);
    vt.destroy(per);

    /* 3) Live OS loopback TCP exchange over duct_engine_launch + duct_wire_create_sealed. */
    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    if (!io) { err = "48k io launch failed"; goto cleanup_keys; }

    auto wsrv = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .engine = &vt, .engine_cfg = &cr, .role = seal_role_responder, .framing = seal_framing_stream });
    auto wcli = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .engine = &vt, .engine_cfg = &ci, .role = seal_role_initiator, .framing = seal_framing_stream });
    if (!wsrv || !wcli) {
        if (wsrv) duct_wire_destroy(wsrv);
        if (wcli) duct_wire_destroy(wcli);
        duct_engine_destroy(io);
        err = "48k sealed wire create failed";
        goto cleanup_keys;
    }
    auto srv = duct_proto_create(&(duct_proto_cfg_t){ .name = "pq48-srv", .wire = wsrv, .on_frame = s48_srv_frame });
    auto cli = duct_proto_create(&(duct_proto_cfg_t){ .name = "pq48-cli", .wire = wcli, .on_frame = s48_cli_frame, .on_session_open = s48_cli_open });
    if (!srv || !cli) {
        if (srv) { srv->owned_wire = wsrv; duct_proto_destroy(srv); } else duct_wire_destroy(wsrv);
        if (cli) { cli->owned_wire = wcli; duct_proto_destroy(cli); } else duct_wire_destroy(wcli);
        duct_engine_destroy(io);
        err = "48k proto create failed";
        goto cleanup_keys;
    }
    srv->owned_wire = wsrv;
    cli->owned_wire = wcli;

    uint16_t port = 0u;
    pthread_t th;
    bool running = false;
    char addr[64];
    if (duct_io_listen(io, "127.0.0.1", &port, srv) != rc_ok) { err = "48k listen failed"; goto io_done; }
    if (pthread_create(&th, nullptr, th_run, io) != 0) { err = "48k thread failed"; goto io_done; }
    running = true;
    snprintf(addr, sizeof addr, "127.0.0.1:%u", (unsigned)port);
    if (duct_io_connect(io, addr, cli, nullptr, x_tcp) != rc_ok) { err = "48k connect failed"; goto io_done; }
    if (!th_wait_int(&g48_cli_open, 1, 5000u)
        || !th_wait_int(&g48_srv_rx, 2, 5000u)
        || !th_wait_int(&g48_cli_rx, 2, 5000u)) {
        err = "48k loopback tcp handshake/data timeout";
        goto io_done;
    }
    err = g48_err;

io_done:
    duct_engine_stop(io);
    if (running) pthread_join(th, nullptr);
    duct_engine_destroy(io);
    duct_proto_destroy(srv);
    duct_proto_destroy(cli);

cleanup_keys:
    free(ipub);
    free(rpub);
    return err;
}

/* Mock 70 KB KEM + 66 KB SIG proving uint32_t lengths > 64 KiB + 48 KB UDP frag_tx_step + 3-msg XKpsk3 rekey + XOF hook. */
enum { toy70_len = 70000u, toy66_sig = 66000u };

static bool toy70_from_priv([[maybe_unused]] void *ctx, duct_view_cu8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 64u || !pub.data || pub.size < toy70_len)
        return false;
    if (wpub.data && wpub.size < toy70_len)
        return false;
    for (size_t i = 0u; i < toy70_len; ++i)
        pub.data[i] = (uint8_t)(priv.data[i & 63u] ^ (uint8_t)(i * 97u + 0x1bu));
    if (wpub.data)
        memcpy(wpub.data, pub.data, toy70_len);
    return true;
}

static bool toy70_keygen(void *ctx, duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 64u)
        return false;
    for (size_t i = 0u; i < 64u; ++i)
        priv.data[i] = s_next_byte();
    return toy70_from_priv(ctx, (duct_view_cu8){ priv.data, priv.size }, pub, wpub);
}

static bool toy70_encap([[maybe_unused]] void *ctx, duct_view_cu8 peer_wp, duct_view_u8 out_ct, duct_view_u8 out_ss)
{
    if (!peer_wp.data || peer_wp.size < toy70_len || !out_ct.data || out_ct.size < toy70_len
        || !out_ss.data || out_ss.size < 32u)
        return false;
    for (size_t i = 0u; i < toy70_len; ++i)
        out_ct.data[i] = (uint8_t)(peer_wp.data[i] ^ 0x4eu);
    uint8_t blk[64];
    for (size_t i = 0u; i < 64u; ++i)
        blk[i] = (uint8_t)(peer_wp.data[i] ^ out_ct.data[i] ^ peer_wp.data[toy70_len - 1u - i]);
    return duct_crypto_hash_sha256_builtin()->hash(nullptr, (duct_view_cu8){ blk, sizeof blk }, out_ss);
}

static bool toy70_decap([[maybe_unused]] void *ctx, duct_view_cu8 priv, duct_view_cu8 ct, duct_view_u8 out_ss)
{
    if (!priv.data || priv.size < 64u || !ct.data || ct.size < toy70_len
        || !out_ss.data || out_ss.size < 32u)
        return false;
    uint8_t blk[64];
    for (size_t i = 0u; i < 64u; ++i) {
        size_t tail = toy70_len - 1u - i;
        uint8_t p_head = (uint8_t)(priv.data[i & 63u] ^ (uint8_t)(i * 97u + 0x1bu));
        uint8_t p_tail = (uint8_t)(priv.data[tail & 63u] ^ (uint8_t)(tail * 97u + 0x1bu));
        blk[i] = (uint8_t)(p_head ^ ct.data[i] ^ p_tail);
    }
    return duct_crypto_hash_sha256_builtin()->hash(nullptr, (duct_view_cu8){ blk, sizeof blk }, out_ss);
}

static const duct_crypto_kex_t s_toy_kem70k = {
    .name = "ToyKEM70K", .kind = kex_kem, .ss_len = 32u,
    .priv_len = 64u, .pub_len = toy70_len, .wire_pub_len = toy70_len, .ct_len = toy70_len,
    .keygen = toy70_keygen, .from_priv = toy70_from_priv, .encap = toy70_encap, .decap = toy70_decap,
};

static bool toy66_sig_from_priv([[maybe_unused]] void *ctx, duct_view_cu8 priv, duct_view_u8 pub)
{
    if (priv.size != 32u || pub.size < 32u)
        return false;
    for (size_t i = 0u; i < 32u; ++i)
        pub.data[i] = (uint8_t)(priv.data[i] ^ 0xc5u);
    return true;
}

static bool toy66_sig_keygen(void *ctx, duct_view_u8 priv, duct_view_u8 pub)
{
    if (priv.size < 32u || pub.size < 32u)
        return false;
    for (size_t i = 0u; i < 32u; ++i)
        priv.data[i] = s_next_byte();
    return toy66_sig_from_priv(ctx, (duct_view_cu8){ priv.data, 32u }, pub);
}

static bool toy66_sig_sign([[maybe_unused]] void *ctx, duct_view_cu8 priv, duct_view_cu8 msg,
                           duct_view_u8 out_sig, size_t *out_sig_len)
{
    if (priv.size != 32u || out_sig.size < toy66_sig)
        return false;
    uint8_t pub[32], mac[32];
    toy66_sig_from_priv(nullptr, priv, (duct_view_u8){ pub, sizeof pub });
    if (!duct_crypto_hash_sha256_builtin()->hmac(nullptr, (duct_view_cu8){ pub, sizeof pub }, msg,
                                                 (duct_view_u8){ mac, sizeof mac }))
        return false;
    memcpy(out_sig.data, mac, 32u);
    for (size_t i = 32u; i < toy66_sig; ++i)
        out_sig.data[i] = (uint8_t)(mac[i & 31u] ^ (uint8_t)i);
    *out_sig_len = toy66_sig;
    return true;
}

static bool toy66_sig_verify([[maybe_unused]] void *ctx, duct_view_cu8 pub, duct_view_cu8 msg,
                             duct_view_cu8 sig)
{
    if (pub.size != 32u || sig.size != toy66_sig)
        return false;
    uint8_t mac[32];
    if (!duct_crypto_hash_sha256_builtin()->hmac(nullptr, pub, msg, (duct_view_u8){ mac, sizeof mac }))
        return false;
    if (memcmp(sig.data, mac, 32u) != 0)
        return false;
    for (size_t i = 32u; i < toy66_sig; ++i)
        if (sig.data[i] != (uint8_t)(mac[i & 31u] ^ (uint8_t)i))
            return false;
    return true;
}

static const duct_crypto_sig_t s_toy_sig66k = {
    .name = "ToySIG66K", .priv_len = 32u, .pub_len = 32u, .sig_max = toy66_sig,
    .keygen = toy66_sig_keygen, .from_priv = toy66_sig_from_priv,
    .sign = toy66_sig_sign, .verify = toy66_sig_verify,
};

static duct_result_t s_arm_count(duct_unseal_ctx_t *c, [[maybe_unused]] uint32_t ms)
{
    ++DUCT_CAST(test_wire_ctx_t, base, c)->arms;
    return rc_ok;
}

static bool s_toy_xof([[maybe_unused]] void *ctx, duct_view_cu8 in, duct_view_u8 out)
{
    if ((!in.data && in.size) || (!out.data && out.size))
        return false;
    auto h = duct_crypto_hash_sha256_builtin();
    size_t msg_len = 4u + in.size;
    duct_auto_del auto buf = duct_new(uint8_t, msg_len);
    if (!buf)
        return false;
    uint8_t *p = duct_at(buf);
    if (in.size)
        memcpy(p + 4u, in.data, in.size);
    size_t off = 0u;
    for (uint32_t ctr = 0u; off < out.size; ++ctr) {
        duct_store_be32(p, ctr);
        uint8_t blk[32];
        if (!h->hash(nullptr, (duct_view_cu8){ p, msg_len }, (duct_view_u8){ blk, sizeof blk }))
            return false;
        size_t take = duct_min((size_t)32u, out.size - off);
        memcpy(out.data + off, blk, take);
        off += take;
    }
    return true;
}

static bool s_toy_xof_hash([[maybe_unused]] void *ctx, duct_view_cu8 data, duct_view_u8 out)
{
    if (!out.data || out.size < 32u)
        return false;
    return s_toy_xof(nullptr, data, (duct_view_u8){ .data = out.data, .size = 32u });
}

static const duct_crypto_hash_t s_toy_xof_only = {
    .name = "ToyXOF", .hash_len = 32u, .hash = s_toy_xof_hash, .xof = s_toy_xof,
};

static const char *t_unbounded_pq_udp_and_3msg_rekey(void)
{
    /* 1) 48 KB KEM over seal_framing_datagram (UDP tx_flush + unbounded tail bitset + backpressure). */
    uint8_t ipriv48[64], rpriv48[64];
    uint8_t *ipub48 = malloc(toy48_len), *rpub48 = malloc(toy48_len);
    if (!ipub48 || !rpub48) { free(ipub48); free(rpub48); return "udp48 oom"; }
    if (!duct_noise_keypair_generate_for(&s_toy_kem48k,
            (duct_view_u8){ ipriv48, sizeof ipriv48 }, (duct_view_u8){ ipub48, toy48_len }, (duct_view_u8){})
        || !duct_noise_keypair_generate_for(&s_toy_kem48k,
            (duct_view_u8){ rpriv48, sizeof rpriv48 }, (duct_view_u8){ rpub48, toy48_len }, (duct_view_u8){})) {
        free(ipub48); free(rpub48); return "udp48 keygen failed";
    }
    const duct_noise_slot_spec_t u48_slots[] = {
        { .kex = &s_toy_dh33,   .flags = fl_nslot_none },
        { .kex = &s_toy_kem48k, .flags = fl_nslot_static | fl_nslot_pre_init | fl_nslot_pre_resp },
    };
    static const duct_noise_insn_t u48_insns[] = {
        duct_noise_op(noise_op_ephem,   0u, fl_op_none),
        duct_noise_op(noise_op_kem,     1u, fl_op_none),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
        duct_noise_op(noise_op_dh,      0u, 0u),
        duct_noise_op(noise_op_kem,     1u, fl_op_none),
        duct_noise_op(noise_op_psk,     0u, 0u),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    const duct_noise_prog_t u48_prog = {
        .name = "PQ48KUDP", .n_msgs = 2u, .has_psk = true, .insns = u48_insns,
    };
    const duct_noise_suite_t u48_su = {
        .hash = duct_crypto_hash_sha256_builtin(), .aead = &s_toy_aead,
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 2u, .slots = u48_slots, .prog = &u48_prog, .rekey_prog = &u48_prog,
        .fmt = t_wire_fmt(true, noise_mask_none),
    };
    const duct_noise_static_slot_t u48_isl[] = {
        { .priv = { ipriv48, sizeof ipriv48 }, .pub = { ipub48, toy48_len }, .remote_pub = { rpub48, toy48_len } },
    };
    const duct_noise_static_slot_t u48_rsl[] = {
        { .priv = { rpriv48, sizeof rpriv48 }, .pub = { rpub48, toy48_len }, .remote_pub = { ipub48, toy48_len } },
    };
    uint8_t psk48[32] = { 0x55u };
    duct_noise_cfg_t u48_ci = { .suite = u48_su, .n_static_slots = 1u, .static_slots = u48_isl, .psk = { psk48, sizeof psk48 } };
    duct_noise_cfg_t u48_cr = { .suite = u48_su, .n_static_slots = 1u, .static_slots = u48_rsl, .psk = { psk48, sizeof psk48 } };
    duct_seal_engine_vtbl_t vt_udp48;
    if (!t_vtbl_for_suite(&vt_udp48, &u48_su, seal_framing_datagram, 0u)
        || !vt_udp48.tx_flush || vt_udp48.engine_hs_budget > 16384u) {
        free(ipub48); free(rpub48);
        return "udp48 vtbl did not enable tx_flush within step budget";
    }
    const char *err = s_drive_engine_pair(&vt_udp48, &u48_ci, &u48_cr, 3u, nullptr, nullptr);
    if (err) {
        free(ipub48);
        free(rpub48);
        return err;
    }

    /* 1b) Regression (H-1): initiator with active trailing tx_dgram (parity held by backpressure)
     *     must still accept responder's msg2 (reconstructed from k data chunks) and discard stale tx_dgram. */
    {
        auto pei = vt_udp48.create(&vt_udp48, &u48_ci, seal_role_initiator);
        auto hei = vt_udp48.create(&vt_udp48, &u48_ci, seal_role_initiator);
        auto her = vt_udp48.create(&vt_udp48, &u48_cr, seal_role_responder);
        size_t cap48 = 192u * 1024u;
        uint8_t *pb = malloc(cap48), *hb1 = malloc(cap48), *hb2 = malloc(cap48);
        if (!pei || !hei || !her || !pb || !hb1 || !hb2) {
            if (pei) vt_udp48.destroy(pei);
            if (hei) vt_udp48.destroy(hei);
            if (her) vt_udp48.destroy(her);
            free(pb); free(hb1); free(hb2); free(ipub48); free(rpub48);
            return "H-1 oom";
        }
        test_wire_ctx_t pctx = { .base = { .tx_append = s_sink_append }, .buf = pb, .cap = cap48 };
        vt_udp48.start(pei, &pctx.base);
        if (!s_drain_tx(&vt_udp48, pei, &pctx) || pctx.n_pkts < 2u) {
            vt_udp48.destroy(pei); vt_udp48.destroy(hei); vt_udp48.destroy(her);
            free(pb); free(hb1); free(hb2); free(ipub48); free(rpub48);
            return "H-1 msg1 chunk count probe failed";
        }
        unsigned data_pkts = pctx.n_pkts - 1u;
        vt_udp48.destroy(pei);
        free(pb);

        test_wire_ctx_t hc1 = {
            .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit },
            .buf = hb1, .cap = cap48, .fail_after = data_pkts,
        };
        test_wire_ctx_t hc2 = {
            .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit },
            .buf = hb2, .cap = cap48,
        };
        vt_udp48.start(hei, &hc1.base);
        while (hc1.base.tx_more && hc1.n_pkts < data_pkts) {
            hc1.base.tx_more = false;
            duct_discard vt_udp48.tx_flush(hei, &hc1.base);
        }
        if (hc1.n_pkts != data_pkts || !hc1.base.tx_more) {
            vt_udp48.destroy(hei); vt_udp48.destroy(her);
            free(hb1); free(hb2); free(ipub48); free(rpub48);
            return "H-1 did not pause with active tx_dgram parity";
        }
        size_t off1 = 0u;
        for (unsigned p = 0u; p < hc1.n_pkts; ++p) {
            size_t n = hc1.pkt_lens[p];
            if (vt_udp48.unseal(her, (duct_view_u8){ hb1 + off1, n }, &hc2.base) != rc_ok) {
                vt_udp48.destroy(hei); vt_udp48.destroy(her);
                free(hb1); free(hb2); free(ipub48); free(rpub48);
                return "H-1 responder unseal of k data chunks failed";
            }
            off1 += n;
        }
        if (!s_drain_tx(&vt_udp48, her, &hc2) || hc2.n_pkts == 0u) {
            vt_udp48.destroy(hei); vt_udp48.destroy(her);
            free(hb1); free(hb2); free(ipub48); free(rpub48);
            return "H-1 responder msg2 drain failed";
        }
        hc1.fail_after = 0u;
        size_t off2 = 0u;
        for (unsigned p = 0u; p < hc2.n_pkts; ++p) {
            size_t n = hc2.pkt_lens[p];
            if (vt_udp48.unseal(hei, (duct_view_u8){ hb2 + off2, n }, &hc1.base) != rc_ok) {
                vt_udp48.destroy(hei); vt_udp48.destroy(her);
                free(hb1); free(hb2); free(ipub48); free(rpub48);
                return "H-1 initiator with active tx_dgram rejected responder msg2";
            }
            off2 += n;
        }
        uint8_t hmsg[] = "h1-udp-healed", hwire[128];
        size_t hw = vt_udp48.seal_size(hei, sizeof hmsg - 1u);
        duct_view_u8 hsp = { hmsg, sizeof hmsg - 1u };
        vt_udp48.seal(hei, &hsp, 1u, (duct_view_u8){ hwire, hw });
        hc2.rx_len = 0u;
        if (!hw || vt_udp48.unseal(her, (duct_view_u8){ hwire, hw }, &hc2.base) != rc_ok
            || hc2.rx_len != sizeof hmsg - 1u || memcmp(hc2.rx, hmsg, hc2.rx_len) != 0) {
            vt_udp48.destroy(hei); vt_udp48.destroy(her);
            free(hb1); free(hb2); free(ipub48); free(rpub48);
            return "H-1 healed transport failed";
        }
        vt_udp48.destroy(hei);
        vt_udp48.destroy(her);
        free(hb1);
        free(hb2);
    }
    free(ipub48);
    free(rpub48);

    /* 2) > 64 KiB uint32_t lengths (70 KB KEM + 66 KB SIG) over seal_framing_stream. */
    uint8_t kpriv70[64], spriv66[32], spub66[32];
    uint8_t *kpub70 = malloc(toy70_len);
    if (!kpub70) return "70k oom";
    if (!duct_noise_keypair_generate_for(&s_toy_kem70k,
            (duct_view_u8){ kpriv70, sizeof kpriv70 }, (duct_view_u8){ kpub70, toy70_len }, (duct_view_u8){})
        || !s_toy_sig66k.keygen(nullptr, (duct_view_u8){ spriv66, sizeof spriv66 },
                                         (duct_view_u8){ spub66, sizeof spub66 })) {
        free(kpub70);
        return "70k/66k keygen failed";
    }
    const duct_noise_slot_spec_t u32_slots[] = {
        { .kex = &s_toy_dh33,    .flags = fl_nslot_none },
        { .kex = &s_toy_kem70k,  .flags = fl_nslot_static | fl_nslot_pre_resp },
        { .sig = &s_toy_sig66k,  .flags = fl_nslot_static | fl_nslot_pre_resp | fl_nslot_sig },
    };
    static const duct_noise_insn_t u32_insns[] = {
        duct_noise_op(noise_op_ephem,   0u, fl_op_none),
        duct_noise_op(noise_op_kem,     1u, fl_op_none),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_ephem,   0u, fl_op_none),
        duct_noise_op(noise_op_dh,      0u, 0u),
        duct_noise_op(noise_op_sig,     2u, fl_op_none),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    const duct_noise_prog_t u32_prog = { .name = "PQ70KS66K", .n_msgs = 2u, .insns = u32_insns };
    const duct_noise_suite_t u32_su = {
        .hash = duct_crypto_hash_sha256_builtin(), .aead = &s_toy_aead,
        .n_slots = 3u, .slots = u32_slots, .prog = &u32_prog, .rekey_prog = &u32_prog,
        .fmt = { .hs_codec = duct_noise_hs_stream_chunk(),
                 .tp_codec = duct_noise_tp_len2_be_ctr8(), .mask_mode = noise_mask_none },
    };
    const duct_noise_static_slot_t u32_isl[] = {
        { .remote_pub = { kpub70, toy70_len } },
        { .remote_pub = { spub66, sizeof spub66 } },
    };
    const duct_noise_static_slot_t u32_rsl[] = {
        { .priv = { kpriv70, sizeof kpriv70 }, .pub = { kpub70, toy70_len } },
        { .priv = { spriv66, sizeof spriv66 }, .pub = { spub66, sizeof spub66 } },
    };
    duct_noise_cfg_t u32_ci = { .suite = u32_su, .n_static_slots = 2u, .static_slots = u32_isl };
    duct_noise_cfg_t u32_cr = { .suite = u32_su, .n_static_slots = 2u, .static_slots = u32_rsl };
    duct_seal_engine_vtbl_t vt_u32;
    if (!t_vtbl_for_suite(&vt_u32, &u32_su, seal_framing_stream, 0u) || !vt_u32.tx_flush) {
        free(kpub70);
        return "70k+66k vtbl failed";
    }
    err = s_drive_engine_pair(&vt_u32, &u32_ci, &u32_cr, 0u, nullptr, nullptr);
    free(kpub70);
    if (err)
        return err;

    /* 3) 3-message XKpsk3 rekey + immediate server-push confirm guarantee (silent client after rekey). */
    uint8_t ip3[32], ix3[33], iw3[33], rp3[32], rx3[33], rw3[33], xpsk[32] = { 0x91u };
    if (!duct_noise_keypair_generate_for(&s_toy_dh33, (duct_view_u8){ ip3, sizeof ip3 }, (duct_view_u8){ ix3, sizeof ix3 }, (duct_view_u8){ iw3, sizeof iw3 })
        || !duct_noise_keypair_generate_for(&s_toy_dh33, (duct_view_u8){ rp3, sizeof rp3 }, (duct_view_u8){ rx3, sizeof rx3 }, (duct_view_u8){ rw3, sizeof rw3 }))
        return "xk3 rekey keygen failed";
    const duct_noise_slot_spec_t xk_dh33_slots[2] = {
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_none),
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_static | fl_nslot_pre_resp),
    };
    const duct_noise_suite_t xk_su = {
        .prog       = duct_noise_prog_xkpsk3(),
        .rekey_prog = duct_noise_prog_xkpsk3(),
        .hash       = duct_crypto_hash_sha256_builtin(), .aead = &s_toy_aead,
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots    = 2u, .slots = xk_dh33_slots,
        .fmt        = t_wire_fmt(false, noise_mask_none),
    };
    const duct_noise_static_slot_t xk_isl = {
        .priv = { ip3, sizeof ip3 }, .pub = { iw3, sizeof iw3 }, .remote_pub = { rw3, sizeof rw3 },
    };
    const duct_noise_static_slot_t xk_rsl = {
        .priv = { rp3, sizeof rp3 }, .pub = { rw3, sizeof rw3 },
    };
    duct_noise_cfg_t xk_ci = { .suite = xk_su, .n_static_slots = 1u, .static_slots = &xk_isl, .psk = { xpsk, sizeof xpsk } };
    duct_noise_cfg_t xk_cr = { .suite = xk_su, .n_static_slots = 1u, .static_slots = &xk_rsl, .psk = { xpsk, sizeof xpsk }, .allowed = iw3, .n_allowed = 1u, .allowed_stride = sizeof iw3 };
    duct_seal_engine_vtbl_t vt_xk;
    if (!t_vtbl_for_suite(&vt_xk, &xk_su, seal_framing_stream, 0u))
        return "3-msg xk rekey vtbl failed";
    duct_seal_engine_t *xei = nullptr, *xer = nullptr;
    err = s_drive_engine_pair(&vt_xk, &xk_ci, &xk_cr, 0u, &xei, &xer);
    if (err)
        return err;

    uint8_t bx1[1024], bx2[1024];
    test_wire_ctx_t cx1 = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = bx1, .cap = sizeof bx1 };
    test_wire_ctx_t cx2 = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = bx2, .cap = sizeof bx2 };
    if (vt_xk.rekey(xei, &cx1.base) != rc_ok || cx1.len == 0u) {
        vt_xk.destroy(xei); vt_xk.destroy(xer); return "xk 3m rekey m1 failed";
    }
    if (vt_xk.unseal(xer, (duct_view_u8){ bx1, cx1.len }, &cx2.base) != rc_ok || cx2.len == 0u) {
        vt_xk.destroy(xei); vt_xk.destroy(xer); return "xk 3m rekey m2 failed";
    }
    cx1.len = 0u;
    if (vt_xk.unseal(xei, (duct_view_u8){ bx2, cx2.len }, &cx1.base) != rc_ok || cx1.len == 0u) {
        vt_xk.destroy(xei); vt_xk.destroy(xer); return "xk 3m rekey m3+confirm failed";
    }
    /* cx1 now holds [msg3][confirm]! Deliver both; verify responder immediately switches to fresh keys! */
    for (size_t off = 0u; off < cx1.len; ) {
        size_t start = off;
        size_t n = s_read_pdu(bx1, cx1.len, &off, vt_xk.pdu_hdr_size);
        if (!n || vt_xk.unseal(xer, (duct_view_u8){ bx1 + start, n }, &cx2.base) != rc_ok) {
            vt_xk.destroy(xei); vt_xk.destroy(xer); return "xk 3m rekey responder m3/confirm failed";
        }
    }
    /* Responder pushes immediately under fresh key with client silent; old exporter/key must be gone. */
    uint8_t srv_push[] = "srv-push-after-3m-rekey", push_w[128];
    size_t pw = vt_xk.seal_size(xer, sizeof srv_push);
    duct_view_u8 psp = { srv_push, sizeof srv_push };
    vt_xk.seal(xer, &psp, 1u, (duct_view_u8){ push_w, pw });
    cx1.rx_len = 0u;
    if (!pw || vt_xk.unseal(xei, (duct_view_u8){ push_w, pw }, &cx1.base) != rc_ok
        || cx1.rx_len != sizeof srv_push || memcmp(cx1.rx, srv_push, sizeof srv_push) != 0) {
        vt_xk.destroy(xei); vt_xk.destroy(xer); return "xk 3m server immediate fresh-key push failed";
    }
    vt_xk.destroy(xei);
    vt_xk.destroy(xer);

    /* 4) UDP rekey unified hs_ctx_t retry (lost msg1 + lost msg2) & retry-exhaustion abort. */
    uint8_t uip[32], uix[33], uiw[33], urp[32], urx[33], urw[33], upsk[32] = { 0x77u };
    if (!duct_noise_keypair_generate_for(&s_toy_dh33, (duct_view_u8){ uip, sizeof uip }, (duct_view_u8){ uix, sizeof uix }, (duct_view_u8){ uiw, sizeof uiw })
        || !duct_noise_keypair_generate_for(&s_toy_dh33, (duct_view_u8){ urp, sizeof urp }, (duct_view_u8){ urx, sizeof urx }, (duct_view_u8){ urw, sizeof urw }))
        return "udp rekey keygen failed";
    const duct_noise_slot_spec_t ik_u_slots[2] = {
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_none),
        duct_noise_slot_kex(&s_toy_dh33, fl_nslot_static | fl_nslot_pre_resp),
    };
    const duct_noise_suite_t urk_su = {
        .prog       = duct_noise_prog_ikpsk2(),
        .rekey_prog = duct_noise_prog_ikpsk2(),
        .hash       = duct_crypto_hash_sha256_builtin(), .aead = &s_toy_aead,
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots    = 2u, .slots = ik_u_slots,
        .fmt        = t_wire_fmt(true, noise_mask_none),
    };
    const duct_noise_static_slot_t urk_isl = { .priv = { uip, sizeof uip }, .pub = { uiw, sizeof uiw }, .remote_pub = { urw, sizeof urw } };
    const duct_noise_static_slot_t urk_rsl = { .priv = { urp, sizeof urp }, .pub = { urw, sizeof urw }, .remote_pub = { uiw, sizeof uiw } };
    duct_noise_cfg_t urk_ci = { .suite = urk_su, .n_static_slots = 1u, .static_slots = &urk_isl, .psk = { upsk, sizeof upsk }, .hs_rto_ms = 20u };
    duct_noise_cfg_t urk_cr = { .suite = urk_su, .n_static_slots = 1u, .static_slots = &urk_rsl, .psk = { upsk, sizeof upsk }, .hs_rto_ms = 20u };
    duct_seal_engine_vtbl_t vt_urk;
    if (!t_vtbl_for_suite(&vt_urk, &urk_su, seal_framing_datagram, 0u))
        return "udp rekey vtbl failed";
    duct_seal_engine_t *uei = nullptr, *uer = nullptr;
    err = s_drive_engine_pair(&vt_urk, &urk_ci, &urk_cr, 0u, &uei, &uer);
    if (err)
        return err;

    uint8_t ub1[1024], ub2[1024];
    test_wire_ctx_t uc1 = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit, .arm = s_arm_count }, .buf = ub1, .cap = sizeof ub1 };
    test_wire_ctx_t uc2 = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit }, .buf = ub2, .cap = sizeof ub2 };

    /* 4a) Drop msg1 -> retry resends msg1; drop msg2 -> retry resends msg1 -> responder hc_confirm resends msg2. */
    if (vt_urk.rekey(uei, &uc1.base) != rc_ok || uc1.len == 0u || uc1.arms != 1u) {
        vt_urk.destroy(uei); vt_urk.destroy(uer); return "udp rekey start/arm failed";
    }
    /* Drop initial ub1, trigger timer retry to resend msg1. */
    uc1.len = 0u;
    vt_urk.retry(uei, &uc1.base);
    if (uc1.len == 0u || uc1.arms != 2u) {
        vt_urk.destroy(uei); vt_urk.destroy(uer); return "udp rekey retry1 did not resend/rearm";
    }
    /* Responder unseals msg1 and produces msg2; drop msg2. */
    if (vt_urk.unseal(uer, (duct_view_u8){ ub1, uc1.len }, &uc2.base) != rc_ok || uc2.len == 0u) {
        vt_urk.destroy(uei); vt_urk.destroy(uer); return "udp rekey responder msg2 failed";
    }
    /* Initiator retries msg1 again -> responder in hc_confirm must resend msg2! */
    uc1.len = 0u;
    uc2.len = 0u;
    vt_urk.retry(uei, &uc1.base);
    if (uc1.len == 0u
        || vt_urk.unseal(uer, (duct_view_u8){ ub1, uc1.len }, &uc2.base) != rc_ok
        || uc2.len == 0u
        || vt_urk.unseal(uei, (duct_view_u8){ ub2, uc2.len }, &uc1.base) != rc_ok) {
        vt_urk.destroy(uei); vt_urk.destroy(uer); return "udp rekey hc_confirm resend healing failed";
    }
    /* Exchange data under healed fresh keys. */
    uint8_t udp_msg[] = "udp-healed-rekey", udp_w[128];
    size_t usw = vt_urk.seal_size(uei, sizeof udp_msg);
    duct_view_u8 usp = { udp_msg, sizeof udp_msg };
    vt_urk.seal(uei, &usp, 1u, (duct_view_u8){ udp_w, usw });
    uc2.rx_len = 0u;
    if (!usw || vt_urk.unseal(uer, (duct_view_u8){ udp_w, usw }, &uc2.base) != rc_ok
        || uc2.rx_len != sizeof udp_msg || memcmp(uc2.rx, udp_msg, sizeof udp_msg) != 0) {
        vt_urk.destroy(uei); vt_urk.destroy(uer); return "udp healed rekey data failed";
    }
    /* Responder replies under fresh keys so initiator promotes key_pending -> key_settled before next rekey. */
    uint8_t udp_ack[] = "udp-ack";
    size_t uaw = vt_urk.seal_size(uer, sizeof udp_ack);
    duct_view_u8 uap = { udp_ack, sizeof udp_ack };
    vt_urk.seal(uer, &uap, 1u, (duct_view_u8){ udp_w, uaw });
    uc1.rx_len = 0u;
    if (!uaw || vt_urk.unseal(uei, (duct_view_u8){ udp_w, uaw }, &uc1.base) != rc_ok
        || uc1.rx_len != sizeof udp_ack || memcmp(uc1.rx, udp_ack, sizeof udp_ack) != 0) {
        vt_urk.destroy(uei); vt_urk.destroy(uer); return "udp healed rekey ack failed";
    }

    /* 4b) Retry exhaustion aborts hung rekey without killing active transport session! */
    uc1.arms = 0u;
    uc1.len = 0u;
    if (vt_urk.rekey(uei, &uc1.base) != rc_ok || uc1.arms != 1u) {
        vt_urk.destroy(uei); vt_urk.destroy(uer); return "udp rekey exhaustion start failed";
    }
    for (unsigned t = 0u; t < 5u; ++t) {
        uc1.len = 0u;
        vt_urk.retry(uei, &uc1.base);
    }
    if (uc1.arms != 5u) {
        vt_urk.destroy(uei); vt_urk.destroy(uer); return "udp rekey did not run full retry + final abort timer chain";
    }
    /* After abort, active transport keys must still encrypt/decrypt without error! */
    uint8_t still_alive[] = "still-alive-after-rekey-timeout";
    size_t sw = vt_urk.seal_size(uei, sizeof still_alive);
    duct_view_u8 sp = { still_alive, sizeof still_alive };
    vt_urk.seal(uei, &sp, 1u, (duct_view_u8){ udp_w, sw });
    uc2.rx_len = 0u;
    if (!sw || vt_urk.unseal(uer, (duct_view_u8){ udp_w, sw }, &uc2.base) != rc_ok
        || uc2.rx_len != sizeof still_alive || memcmp(uc2.rx, still_alive, sizeof still_alive) != 0) {
        vt_urk.destroy(uei); vt_urk.destroy(uer); return "udp transport died after rekey retry exhaustion";
    }
    vt_urk.destroy(uei);
    vt_urk.destroy(uer);

    /* 5) Pure XOF-only hash (hmac == nullptr, xof != nullptr) + noise_mask_ephemeral + >2*hlen derive. */
    const duct_noise_suite_t xof_su = {
        .prog       = duct_noise_prog_ikpsk2(),
        .rekey_prog = duct_noise_prog_xkpsk3(),
        .hash       = &s_toy_xof_only, .aead = &s_toy_aead,
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots    = 2u, .slots = ik_u_slots,
        .fmt        = t_wire_fmt(false, noise_mask_ephemeral),
    };
    uint8_t xk_i[32] = { 0x12u };
    duct_noise_cfg_t xof_ci = { .suite = xof_su, .n_static_slots = 1u, .static_slots = &urk_isl, .psk = { upsk, sizeof upsk }, .wire_key = { xk_i, sizeof xk_i } };
    duct_noise_cfg_t xof_cr = { .suite = xof_su, .n_static_slots = 1u, .static_slots = &urk_rsl, .psk = { upsk, sizeof upsk }, .wire_key = { xk_i, sizeof xk_i } };
    duct_seal_engine_vtbl_t vt_xof;
    if (!t_vtbl_for_suite(&vt_xof, &xof_su, seal_framing_stream, 0u))
        return "xof-only suite vtbl failed";
    duct_seal_engine_t *xeo = nullptr, *xro = nullptr;
    err = s_drive_engine_pair(&vt_xof, &xof_ci, &xof_cr, 0u, &xeo, &xro);
    if (err)
        return err;
    uint8_t d1[80] = {}, d2[80] = {};
    if (!vt_xof.derive(xeo, "xof-exporter", (duct_view_u8){ d1, sizeof d1 })
        || !vt_xof.derive(xro, "xof-exporter", (duct_view_u8){ d2, sizeof d2 })
        || memcmp(d1, d2, sizeof d1) != 0) {
        vt_xof.destroy(xeo); vt_xof.destroy(xro); return "xof >2*hlen derive mismatch";
    }
    vt_xof.destroy(xeo);
    vt_xof.destroy(xro);
    return nullptr;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    auto err = t_non_ossl_nx_and_hfs();
    if (err) {
        fprintf(stderr, "noise_suite (non-ossl): %s\n", err);
        return 1;
    }
    err = t_flex_nonces_tags_and_4msg();
    if (err) {
        fprintf(stderr, "noise_suite (flex): %s\n", err);
        return 1;
    }
    err = t_oversized_48k_tcp();
    if (err) {
        fprintf(stderr, "noise_suite (48k-tcp): %s\n", err);
        return 1;
    }
    err = t_unbounded_pq_udp_and_3msg_rekey();
    if (err) {
        fprintf(stderr, "noise_suite (unbounded-udp-3m): %s\n", err);
        return 1;
    }
#if DUCT_TEST_WITH_OPENSSL
    err = t_ossl_multi_suites();
    if (err) {
        fprintf(stderr, "noise_suite (ossl): %s\n", err);
        return 1;
    }
#endif
    printf("noise_suite: OK (declarative patterns, 24B nonces, 32B tags, 128B hash, "
           "4-msg retry, PSK/3-msg XK rekey, xport flags, >64KB PQ + 48KB TCP/UDP chunking%s)\n",
#if DUCT_TEST_WITH_OPENSSL
           ", OpenSSL interop & SIG");
#else
           "");
#endif
    return 0;
}
