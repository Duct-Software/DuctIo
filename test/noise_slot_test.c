/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software */

#include "duct_noise.h"
#include "duct_noise_internal.h"
#include "duct_crypto.h"
#include "duct_crypto_suite.h"
#include "duct_dgram_frag.h"

#if DUCT_TEST_WITH_OPENSSL
#include "duct_crypto_ossl.h"
#endif

#include <stdio.h>
#include <string.h>

#include "noise_test_suites.h"

/* Deterministic toy primitives so all slot mechanics run with and without OpenSSL. */
static void s_mix64(uint64_t *st, const uint8_t *in, size_t n)
{
    for (size_t i = 0u; i < n; ++i) {
        *st ^= in[i];
        *st *= 0x100000001b3ULL;
        *st ^= *st >> 29;
    }
}

static bool s_toy_hashv_n(size_t out_len, const duct_view_cu8 *iov, size_t n, uint8_t *out)
{
    if (!out || (!iov && n != 0u))
        return false;
    uint64_t st[8] = {
        0x243f6a8885a308d3ULL, 0x13198a2e03707344ULL, 0xa4093822299f31d0ULL, 0x082efa98ec4e6c89ULL,
        0x452821e638d01377ULL, 0xbe5466cf34e90c6cULL, 0xc0ac29b7c97c50ddULL, 0x3f84d5b5b5470917ULL,
    };
    for (size_t k = 0u; k < n; ++k) {
        for (size_t j = 0u; j < 8u; ++j)
            s_mix64(&st[j], iov[k].data, iov[k].size);
        for (size_t j = 0u; j < 8u; ++j)
            st[j] ^= st[(j + 1u) & 7u] * 0x9e3779b97f4a7c15ULL;
    }
    size_t pos = 0u;
    for (size_t j = 0u; pos < out_len; ++j) {
        uint64_t v = st[j & 7u] + j * 0x9e3779b97f4a7c15ULL;
        size_t take = duct_min(sizeof v, out_len - pos);
        memcpy(out + pos, &v, take);
        pos += take;
    }
    return true;
}

static bool s_toy_hash32(void *, duct_view_cu8 in, duct_view_u8 out)
{
    if (!out.data || out.size < 32u)
        return false;
    return s_toy_hashv_n(32u, &in, 1u, out.data);
}

static bool s_toy_hashv32(void *, const duct_view_cu8 *iov, size_t n, duct_view_u8 out)
{
    if (!out.data || out.size < 32u)
        return false;
    return s_toy_hashv_n(32u, iov, n, out.data);
}

static bool s_toy_hmac32(void *, duct_view_cu8 key, duct_view_cu8 msg, duct_view_u8 out)
{
    if (!out.data || out.size < 32u)
        return false;
    static const uint8_t sep = 0x7fu;
    const duct_view_cu8 iov[3] = { key, { &sep, 1u }, msg };
    return s_toy_hashv_n(32u, iov, 3u, out.data);
}

static bool s_toy_hash64(void *, duct_view_cu8 in, duct_view_u8 out)
{
    if (!out.data || out.size < 64u)
        return false;
    return s_toy_hashv_n(64u, &in, 1u, out.data);
}

static bool s_toy_hashv64(void *, const duct_view_cu8 *iov, size_t n, duct_view_u8 out)
{
    if (!out.data || out.size < 64u)
        return false;
    return s_toy_hashv_n(64u, iov, n, out.data);
}

static bool s_toy_hmac64(void *, duct_view_cu8 key, duct_view_cu8 msg, duct_view_u8 out)
{
    if (!out.data || out.size < 64u)
        return false;
    static const uint8_t sep = 0x5au;
    const duct_view_cu8 iov[3] = { key, { &sep, 1u }, msg };
    return s_toy_hashv_n(64u, iov, 3u, out.data);
}

static const duct_crypto_hash_t s_toy_h32 = {
    .name = "TOYH32", .hash_len = 32u, .hash = s_toy_hash32, .hmac = s_toy_hmac32, .hashv = s_toy_hashv32,
};

static const duct_crypto_hash_t s_toy_h64 = {
    .name = "TOYH64", .hash_len = 64u, .hash = s_toy_hash64, .hmac = s_toy_hmac64, .hashv = s_toy_hashv64,
};

static bool s_toy_aead_init(void *, void *ctx, duct_view_cu8 key, duct_aead_dir_t)
{
    if (!ctx || !key.data || key.size < 32u)
        return false;
    memcpy(ctx, key.data, 32u);
    return true;
}

static void s_toy_aead_fini(void *, void *ctx)
{
    duct_secure_zero(ctx, 32u);
}

static void s_toy_stream(const uint8_t *key, const uint8_t *nonce, size_t pos, size_t n, uint8_t *dst,
                         const uint8_t *src)
{
    uint8_t blk[32];
    size_t done = 0u;
    while (done < n) {
        uint8_t ctr[4];
        duct_store_le32(ctr, (uint32_t)(pos / 32u));
        const duct_view_cu8 iov[3] = { { key, 32u }, { nonce, 12u }, { ctr, 4u } };
        s_toy_hashv_n(32u, iov, 3u, blk);
        size_t off = pos & 31u;
        size_t take = duct_min(32u - off, n - done);
        for (size_t i = 0u; i < take; ++i)
            dst[done + i] = (uint8_t)(src[done + i] ^ blk[off + i]);
        pos += take;
        done += take;
    }
}

static bool s_toy_seal(void *, void *ctx, duct_view_cu8 nonce, duct_view_cu8 ad,
                       const duct_view_u8 *spans, size_t n, duct_view_u8 out)
{
    if (!ctx || !nonce.data || nonce.size < 12u || !out.data)
        return false;
    auto key = (const uint8_t *)ctx;
    size_t total = 0u;
    for (size_t i = 0u; i < n; ++i) {
        if (total + spans[i].size > out.size)
            return false;
        s_toy_stream(key, nonce.data, total, spans[i].size, out.data + total, spans[i].data);
        total += spans[i].size;
    }
    if (total + 16u > out.size)
        return false;
    const duct_view_cu8 miov[4] = { { key, 32u }, { nonce.data, 12u }, ad, { out.data, total } };
    uint8_t tag[32];
    s_toy_hashv_n(32u, miov, 4u, tag);
    memcpy(out.data + total, tag, 16u);
    return true;
}

static bool s_toy_open(void *, void *ctx, duct_view_cu8 nonce, duct_view_cu8 ad,
                       duct_view_cu8 ct, duct_view_u8 out)
{
    if (!ctx || !nonce.data || nonce.size < 12u || ct.size < 16u)
        return false;
    auto key = (const uint8_t *)ctx;
    size_t pt_len = ct.size - 16u;
    if (pt_len > out.size)
        return false;
    const duct_view_cu8 miov[4] = { { key, 32u }, { nonce.data, 12u }, ad, { ct.data, pt_len } };
    uint8_t want[32];
    s_toy_hashv_n(32u, miov, 4u, want);
    if (!duct_ct_equal(want, ct.data + pt_len, 16u))
        return false;
    if (pt_len)
        s_toy_stream(key, nonce.data, 0u, pt_len, out.data, ct.data);
    return true;
}

static const duct_crypto_aead_t s_toy_aead = {
    .name = "TOYAEAD", .ctx_size = 32u, .key_len = 32u, .nonce_len = 12u,
    .nonce_fmt = nonce_be64_tail, .tag_len = 16u,
    .init = s_toy_aead_init, .fini = s_toy_aead_fini, .seal = s_toy_seal, .open = s_toy_open,
};

static inline uint64_t s_load_le64(const void *p)
{
    uint32_t lo = duct_load_le32(p);
    uint32_t hi = duct_load_le32((const uint8_t *)p + 4u);
    return (uint64_t)lo | ((uint64_t)hi << 32u);
}

static inline void s_store_le64(void *p, uint64_t v)
{
    duct_store_le32(p, (uint32_t)v);
    duct_store_le32((uint8_t *)p + 4u, (uint32_t)(v >> 32u));
}

/* Commutative ring DH: G * priv_i mod 2^64 per word so a*(G*b) == b*(G*a). */
static constexpr uint64_t s_dh_gen = 0x9e3779b97f4a7c15ULL;

static bool s_toy_dh_from_priv(void *, duct_view_cu8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 32u || !pub.data || pub.size < 32u)
        return false;
    if (wpub.data && wpub.size < 32u)
        return false;
    for (unsigned i = 0u; i < 4u; ++i) {
        uint64_t w = s_load_le64(priv.data + 8u * i) | 1ULL;
        uint64_t pw = s_dh_gen * w;
        s_store_le64(pub.data + 8u * i, pw);
        if (wpub.data)
            s_store_le64(wpub.data + 8u * i, pw);
    }
    return true;
}

static bool s_toy_dh_keygen(void *ctx, duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 32u)
        return false;
    if (!duct_random_bytes(priv.data, 32u))
        return false;
    priv.data[0] |= 1u;
    return s_toy_dh_from_priv(ctx, (duct_view_cu8){ priv.data, priv.size }, pub, wpub);
}

static bool s_toy_dh_dh(void *, duct_view_cu8 priv, duct_view_cu8, duct_view_cu8 peer_wpub, duct_view_u8 ss)
{
    if (!priv.data || priv.size < 32u || !peer_wpub.data || peer_wpub.size < 32u || !ss.data || ss.size < 32u)
        return false;
    for (unsigned i = 0u; i < 4u; ++i) {
        uint64_t a = s_load_le64(priv.data + 8u * i) | 1ULL;
        uint64_t b = s_load_le64(peer_wpub.data + 8u * i);
        s_store_le64(ss.data + 8u * i, a * b);
    }
    return true;
}

static const duct_crypto_kex_t s_toy_dh = {
    .name = "TOYDH", .kind = kex_dh, .priv_len = 32u, .pub_len = 32u, .wire_pub_len = 32u, .ss_len = 32u,
    .keygen = s_toy_dh_keygen, .from_priv = s_toy_dh_from_priv, .dh = s_toy_dh_dh,
};

/* Parameterized mock KEM via kex->ctx. */
static bool s_toy_kem_keygen(void *ctx, duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    auto k = (const duct_crypto_kex_t *)ctx;
    if (!priv.data || priv.size < k->priv_len || !pub.data || pub.size < k->wire_pub_len)
        return false;
    if (wpub.data && wpub.size < k->wire_pub_len)
        return false;
    if (!duct_random_bytes(priv.data, k->priv_len))
        return false;
    for (size_t i = 0u; i < k->wire_pub_len; ++i)
        pub.data[i] = (uint8_t)(priv.data[i % k->priv_len] ^ 0xA3u ^ (uint8_t)i);
    if (wpub.data)
        memcpy(wpub.data, pub.data, k->wire_pub_len);
    return true;
}

static bool s_toy_kem_encap(void *ctx, duct_view_cu8 pk, duct_view_u8 ct, duct_view_u8 ss)
{
    auto k = (const duct_crypto_kex_t *)ctx;
    if (!pk.data || pk.size < k->wire_pub_len || !ct.data || ct.size < k->ct_len
        || !ss.data || ss.size < k->ss_len)
        return false;
    uint8_t seed[32];
    if (!duct_random_bytes(seed, sizeof seed))
        return false;
    memcpy(ct.data, seed, sizeof seed);
    for (size_t i = sizeof seed; i < k->ct_len; ++i)
        ct.data[i] = (uint8_t)(pk.data[(i - sizeof seed) % k->wire_pub_len] ^ seed[i & 31u]);
    const duct_view_cu8 iov[2] = { { seed, sizeof seed }, { pk.data, k->wire_pub_len } };
    return s_toy_hashv_n(k->ss_len, iov, 2u, ss.data);
}

static bool s_toy_kem_decap(void *ctx, duct_view_cu8 sk, duct_view_cu8 ct, duct_view_u8 ss)
{
    auto k = (const duct_crypto_kex_t *)ctx;
    if (!sk.data || sk.size < k->priv_len || !ct.data || ct.size < 32u || !ss.data || ss.size < k->ss_len)
        return false;
    uint8_t pk[512];
    for (size_t i = 0u; i < k->wire_pub_len; ++i)
        pk[i] = (uint8_t)(sk.data[i % k->priv_len] ^ 0xA3u ^ (uint8_t)i);
    const duct_view_cu8 iov[2] = { { ct.data, 32u }, { pk, k->wire_pub_len } };
    return s_toy_hashv_n(k->ss_len, iov, 2u, ss.data);
}

static duct_crypto_kex_t s_toy_kem = {
    .name = "TOYKEM96", .kind = kex_kem, .priv_len = 64u, .pub_len = 96u,
    .wire_pub_len = 96u, .ct_len = 128u, .ss_len = 32u,
    .ctx = &s_toy_kem,
    .keygen = s_toy_kem_keygen, .encap = s_toy_kem_encap, .decap = s_toy_kem_decap,
};

static duct_crypto_kex_t s_toy_kem_large = {
    .name = "TOYKEM400", .kind = kex_kem, .priv_len = 128u, .pub_len = 400u,
    .wire_pub_len = 400u, .ct_len = 432u, .ss_len = 32u,
    .ctx = &s_toy_kem_large,
    .keygen = s_toy_kem_keygen, .encap = s_toy_kem_encap, .decap = s_toy_kem_decap,
};

typedef struct {
    duct_unseal_ctx_t base;
    uint8_t           pkts[32][4096];
    size_t            pkt_len[32];
    unsigned          n_pkts;
    uint8_t           rx[4096];
    size_t            rx_len;
} mem_sink_t;

static bool s_sink_append(duct_unseal_ctx_t *ctx, duct_view_u8 pdu)
{
    auto s = DUCT_CAST(mem_sink_t, base, ctx);
    if (s->n_pkts >= 32u || pdu.size > sizeof s->pkts[0])
        return false;
    memcpy(s->pkts[s->n_pkts], pdu.data, pdu.size);
    s->pkt_len[s->n_pkts] = pdu.size;
    ++s->n_pkts;
    return true;
}

static void *s_rx_reserve(duct_unseal_ctx_t *ctx, size_t *out_cap)
{
    auto s = DUCT_CAST(mem_sink_t, base, ctx);
    *out_cap = sizeof s->rx;
    return s->rx;
}

static bool s_rx_commit(duct_unseal_ctx_t *ctx, size_t len)
{
    auto s = DUCT_CAST(mem_sink_t, base, ctx);
    if (len > sizeof s->rx)
        return false;
    s->rx_len = len;
    return true;
}

static int s_test_ikhfspsk2_masks_e_and_e1(const duct_crypto_hash_t *h,
                                           const duct_crypto_aead_t *aead,
                                           const duct_crypto_kex_t *dh)
{
    uint8_t rs_priv[64], rs_pub[64], is_priv[64], is_pub[64];
    if (!dh->keygen(dh->ctx, (duct_view_u8){ rs_priv, dh->priv_len }, (duct_view_u8){ rs_pub, dh->pub_len },
                    (duct_view_u8){})
        || !dh->keygen(dh->ctx, (duct_view_u8){ is_priv, dh->priv_len }, (duct_view_u8){ is_pub, dh->pub_len },
                       (duct_view_u8){}))
        return 1;

    uint8_t psk[32], wkey[32];
    memset(psk, 0x22, sizeof psk);
    memset(wkey, 0x77, sizeof wkey);

    const duct_noise_slot_spec_t slots[3] = {
        duct_noise_slot_kex(dh, fl_nslot_none),
        duct_noise_slot_kex(dh, fl_nslot_static | fl_nslot_pre_resp),
        duct_noise_slot_kex(&s_toy_kem, fl_nslot_none),
    };
    duct_noise_suite_t su_masked = {
        .prog = t_prog_hybrid(),
        .hash = h, .aead = aead, .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 3u, .slots = slots, .rekey_prog = t_prog_hybrid(),
        .fmt = t_wire_fmt(false, noise_mask_ephemeral),
    };
    duct_noise_suite_t su_clear = su_masked;
    su_clear.fmt.mask_mode = noise_mask_none;

    const duct_noise_static_slot_t i_slot = {
        .priv = { is_priv, dh->priv_len }, .pub = { is_pub, dh->wire_pub_len },
        .remote_pub = { rs_pub, dh->wire_pub_len },
    };
    const duct_noise_static_slot_t r_slot = {
        .priv = { rs_priv, dh->priv_len }, .pub = { rs_pub, dh->wire_pub_len },
    };

    const duct_view_cu8 psk_v = { psk, 32u };
    auto hi = duct_noise_hs_create(&su_masked, seal_framing_stream, 1u, &i_slot,
                                   1u, &psk_v, (duct_view_cu8){ wkey, 32u },
                                   true, (duct_view_cu8){});
    auto hr_masked = duct_noise_hs_create(&su_masked, seal_framing_stream, 1u, &r_slot,
                                          1u, &psk_v, (duct_view_cu8){ wkey, 32u },
                                          false, (duct_view_cu8){});
    auto hr_clear = duct_noise_hs_create(&su_clear, seal_framing_stream, 1u, &r_slot,
                                         1u, &psk_v, (duct_view_cu8){},
                                         false, (duct_view_cu8){});
    if (!hi || !hr_masked || !hr_clear) {
        duct_noise_hs_destroy(hi);
        duct_noise_hs_destroy(hr_masked);
        duct_noise_hs_destroy(hr_clear);
        return 1;
    }

    uint8_t msg1[512], msg1_unmasked[512], msg2[512], pay[64];
    size_t m1_len = 0u, m2_len = 0u, got_pay = 0u;
    uint8_t got_rs[64];
    size_t got_rs_len = 0u;
    const uint8_t hello[] = "e-plus-e1-mask";
    if (!duct_noise_hs_write_step(hi, (duct_view_cu8){ hello, sizeof hello - 1u },
                                  (duct_view_u8){ msg1, sizeof msg1 }, &m1_len)) {
        fprintf(stderr, "noise_slot: IKhfspsk2 write msg1 failed\n");
        return 1;
    }

    /* Removing the mask across the full (e + e1) span must produce the exact unmasked msg1! */
    size_t lead_ephem = dh->wire_pub_len + s_toy_kem.wire_pub_len;
    size_t tlen = aead->tag_len;
    uint8_t mask[256];
    if (!duct_noise_ephemeral_mask(h, (duct_view_cu8){ wkey, 32u }, duct_noise_mask_msg1,
                                        (duct_view_cu8){ msg1 + m1_len - tlen, tlen },
                                        lead_ephem, mask))
        return 1;
    memcpy(msg1_unmasked, msg1, m1_len);
    for (size_t i = 0u; i < lead_ephem; ++i)
        msg1_unmasked[i] ^= mask[i];

    /* Unmasked reader accepts the explicitly unmasked (e + e1) buffer; masked reader accepts raw msg1. */
    if (!duct_noise_hs_read_step(hr_clear, (duct_view_cu8){ msg1_unmasked, m1_len }, nullptr,
                                 (duct_view_u8){ got_rs, sizeof got_rs }, &got_rs_len,
                                 (duct_view_u8){ pay, sizeof pay }, &got_pay)
        || got_pay != sizeof hello - 1u || memcmp(pay, hello, got_pay) != 0) {
        fprintf(stderr, "noise_slot: e + e1 masking did not cover full leading ephem span\n");
        return 1;
    }
    if (!duct_noise_hs_read_step(hr_masked, (duct_view_cu8){ msg1, m1_len }, nullptr,
                                 (duct_view_u8){ got_rs, sizeof got_rs }, &got_rs_len,
                                 (duct_view_u8){ pay, sizeof pay }, &got_pay)) {
        fprintf(stderr, "noise_slot: masked IKhfspsk2 responder failed\n");
        return 1;
    }

    /* Full completion proves BOTH responder KEM keygen (e1) AND initiator KEM decap agree! */
    if (!duct_noise_hs_write_step(hr_masked, (duct_view_cu8){},
                                  (duct_view_u8){ msg2, sizeof msg2 }, &m2_len)
        || !duct_noise_hs_read_step(hi, (duct_view_cu8){ msg2, m2_len }, nullptr,
                                    (duct_view_u8){}, nullptr,
                                    (duct_view_u8){ pay, sizeof pay }, &got_pay)) {
        fprintf(stderr, "noise_slot: IKhfspsk2 msg2 (with masked e1) failed\n");
        return 1;
    }

    uint8_t exp_i[32], exp_r[32];
    if (!duct_noise_hs_exporter(hi, (duct_view_u8){ exp_i, sizeof exp_i })
        || !duct_noise_hs_exporter(hr_masked, (duct_view_u8){ exp_r, sizeof exp_r })
        || memcmp(exp_i, exp_r, 32u) != 0) {
        fprintf(stderr, "noise_slot: IKhfspsk2 exporter mismatch\n");
        return 1;
    }
    duct_noise_hs_destroy(hi);
    duct_noise_hs_destroy(hr_masked);
    duct_noise_hs_destroy(hr_clear);
    return 0;
}

static const duct_noise_insn_t s_dual_hyb_insns[] = {
    /* Msg 0 (init -> resp): e, e1, es(0->1), skem(3), s(1), s1(3), ss(1->1) */
    duct_noise_op(noise_op_ephem,  0u, fl_op_mix_key),
    duct_noise_op(noise_op_ephem,  2u, fl_op_none),
    duct_noise_op(noise_op_dh,     0u, 1u),
    duct_noise_op(noise_op_kem,    3u, fl_op_none),
    duct_noise_op(noise_op_static, 1u, fl_op_none),
    duct_noise_op(noise_op_static, 3u, fl_op_none),
    duct_noise_op(noise_op_dh,     1u, 1u),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    /* Msg 1 (resp -> init): e, ee, se(1->0), ekem(2), skem(3), psk */
    duct_noise_op(noise_op_ephem,  0u, fl_op_mix_key),
    duct_noise_op(noise_op_dh,     0u, 0u),
    duct_noise_op(noise_op_dh,     1u, 0u),
    duct_noise_op(noise_op_kem,    2u, fl_op_none),
    duct_noise_op(noise_op_kem,    3u, fl_op_none),
    duct_noise_op(noise_op_psk,    0u, 0u),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    duct_noise_op(noise_op_pat_end, 0u, 0u),
};

static const duct_noise_prog_t s_dual_hyb_prog = {
    .name = "DualHyb", .n_msgs = 2u, .has_psk = true, .insns = s_dual_hyb_insns,
};

typedef struct {
    const uint8_t *want_id;
    size_t         want_len;
    unsigned       calls;
} peer_verify_ctx_t;

static bool s_verify_peer_ex_cb(void *ctx, duct_view_cu8 peer_id)
{
    auto v = (peer_verify_ctx_t *)ctx;
    ++v->calls;
    return peer_id.size == v->want_len && memcmp(peer_id.data, v->want_id, v->want_len) == 0;
}

static int s_drive_engine_pair(const duct_seal_engine_vtbl_t *vt, bool dgram, uint16_t ceil,
                               const duct_noise_cfg_t *icfg, const duct_noise_cfg_t *rcfg,
                               size_t expect_id_len)
{
    auto ei = vt->create(vt, (void *)icfg, seal_role_initiator);
    auto er = vt->create(vt, (void *)rcfg, seal_role_responder);
    if (!ei || !er) {
        if (ei) vt->destroy(ei);
        if (er) vt->destroy(er);
        return 1;
    }
    mem_sink_t si = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve,
                                .commit = s_rx_commit, .opening_ceiling = ceil } };
    mem_sink_t sr = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve,
                                .commit = s_rx_commit, .opening_ceiling = ceil } };
    vt->start(ei, &si.base);
    if (si.n_pkts == 0u)
        return 1;

    /* For multi-frag datagram flights, drop chunk 1 to prove parity recovery with multi-slot suite. */
    unsigned drop_i = (dgram && si.n_pkts >= 3u) ? 1u : UINT8_MAX;
    for (unsigned i = 0u; i < si.n_pkts; ++i) {
        if (i == drop_i) continue;
        if (vt->unseal(er, (duct_view_u8){ si.pkts[i], si.pkt_len[i] }, &sr.base) != rc_ok) {
            fprintf(stderr, "noise_slot: er unseal msg1 pkt %u failed\n", i);
            return 1;
        }
    }
    si.n_pkts = 0u;
    unsigned drop_r = (dgram && sr.n_pkts >= 3u) ? 0u : UINT8_MAX;
    for (unsigned i = 0u; i < sr.n_pkts; ++i) {
        if (i == drop_r) continue;
        if (vt->unseal(ei, (duct_view_u8){ sr.pkts[i], sr.pkt_len[i] }, &si.base) != rc_ok) {
            fprintf(stderr, "noise_slot: ei unseal msg2 pkt %u failed\n", i);
            return 1;
        }
    }
    sr.n_pkts = 0u;
    for (unsigned i = 0u; i < si.n_pkts; ++i)
        if (vt->unseal(er, (duct_view_u8){ si.pkts[i], si.pkt_len[i] }, &sr.base) != rc_ok)
            return 1;
    for (unsigned i = 0u; i < sr.n_pkts; ++i)
        if (vt->unseal(ei, (duct_view_u8){ sr.pkts[i], sr.pkt_len[i] }, &si.base) != rc_ok)
            return 1;

    duct_view_u8 id_i = vt->peer_identity(ei), id_r = vt->peer_identity(er);
    if (id_i.size != expect_id_len || id_r.size != expect_id_len + icfg->hello.size) {
        fprintf(stderr, "noise_slot: unexpected peer_identity sizes %zu / %zu\n", id_i.size, id_r.size);
        return 1;
    }
    uint8_t k_i[32], k_r[32];
    if (!vt->derive(ei, "slot-exp", (duct_view_u8){ k_i, sizeof k_i })
        || !vt->derive(er, "slot-exp", (duct_view_u8){ k_r, sizeof k_r })
        || memcmp(k_i, k_r, sizeof k_i) != 0)
        return 1;

    static uint8_t msg[] = "multi-slot-payload";
    uint8_t pdu[512];
    duct_view_u8 span = { msg, sizeof msg - 1u };
    size_t slen = vt->seal_size(ei, span.size);
    if (slen == 0u || slen > sizeof pdu) {
        fprintf(stderr, "noise_slot: seal_size=%zu invalid\n", slen);
        return 1;
    }
    vt->seal(ei, &span, 1u, (duct_view_u8){ pdu, slen });
    sr.rx_len = 0u;
    if (vt->unseal(er, (duct_view_u8){ pdu, slen }, &sr.base) != rc_ok
        || sr.rx_len != span.size || memcmp(sr.rx, msg, span.size) != 0) {
        fprintf(stderr, "noise_slot: app transport er unseal failed\n");
        return 1;
    }

    /* Test multi-slot rekey. */
    si.n_pkts = 0u; sr.n_pkts = 0u;
    if (vt->rekey(ei, &si.base) != rc_ok || si.n_pkts == 0u) {
        fprintf(stderr, "noise_slot: rekey offer failed pkts=%u\n", si.n_pkts);
        return 1;
    }
    for (unsigned i = 0u; i < si.n_pkts; ++i)
        if (vt->unseal(er, (duct_view_u8){ si.pkts[i], si.pkt_len[i] }, &sr.base) != rc_ok) {
            fprintf(stderr, "noise_slot: rekey msg1 failed\n");
            return 1;
        }
    for (unsigned i = 0u; i < sr.n_pkts; ++i)
        if (vt->unseal(ei, (duct_view_u8){ sr.pkts[i], sr.pkt_len[i] }, &si.base) != rc_ok) {
            fprintf(stderr, "noise_slot: rekey msg2 failed\n");
            return 1;
        }

    vt->seal(er, &span, 1u, (duct_view_u8){ pdu, slen });
    si.rx_len = 0u;
    if (vt->unseal(ei, (duct_view_u8){ pdu, slen }, &si.base) != rc_ok
        || si.rx_len != span.size || memcmp(si.rx, msg, span.size) != 0)
        return 1;

    vt->destroy(ei);
    vt->destroy(er);
    return 0;
}

static int s_test_multi_slot_hybrid(const duct_crypto_hash_t *h,
                                    const duct_crypto_aead_t *aead,
                                    const duct_crypto_kex_t *dh)
{
    uint8_t idh_priv[64], idh_pub[64], rdh_priv[64], rdh_pub[64];
    uint8_t ikem_priv[128], ikem_pub[400], rkem_priv[128], rkem_pub[400];
    auto skem = &s_toy_kem_large;
    if (!dh->keygen(dh->ctx, (duct_view_u8){ idh_priv, dh->priv_len }, (duct_view_u8){ idh_pub, dh->pub_len },
                    (duct_view_u8){})
        || !dh->keygen(dh->ctx, (duct_view_u8){ rdh_priv, dh->priv_len }, (duct_view_u8){ rdh_pub, dh->pub_len },
                       (duct_view_u8){})
        || !skem->keygen(skem->ctx, (duct_view_u8){ ikem_priv, skem->priv_len },
                         (duct_view_u8){ ikem_pub, skem->wire_pub_len }, (duct_view_u8){})
        || !skem->keygen(skem->ctx, (duct_view_u8){ rkem_priv, skem->priv_len },
                         (duct_view_u8){ rkem_pub, skem->wire_pub_len }, (duct_view_u8){}))
        return 1;

    const duct_noise_slot_spec_t slots[4] = {
        { .kex = dh,         .flags = fl_nslot_none },
        { .kex = dh,         .flags = fl_nslot_static | fl_nslot_pre_resp },
        { .kex = &s_toy_kem, .flags = fl_nslot_none },
        { .kex = skem,       .flags = fl_nslot_static | fl_nslot_pre_resp },
    };
    const duct_noise_static_slot_t i_statics[2] = {
        { .priv = { idh_priv, dh->priv_len }, .pub = { idh_pub, dh->wire_pub_len },
          .remote_pub = { rdh_pub, dh->wire_pub_len } },
        { .priv = { ikem_priv, skem->priv_len }, .pub = { ikem_pub, skem->wire_pub_len },
          .remote_pub = { rkem_pub, skem->wire_pub_len } },
    };
    const duct_noise_static_slot_t r_statics[2] = {
        { .priv = { rdh_priv, dh->priv_len }, .pub = { rdh_pub, dh->wire_pub_len } },
        { .priv = { rkem_priv, skem->priv_len }, .pub = { rkem_pub, skem->wire_pub_len } },
    };

    size_t spub_len = dh->wire_pub_len + skem->wire_pub_len;
    uint8_t allowed_buf[2][512] = {};
    memcpy(allowed_buf[1], idh_pub, dh->wire_pub_len);
    memcpy(allowed_buf[1] + dh->wire_pub_len, ikem_pub, skem->wire_pub_len);

    peer_verify_ctx_t vctx = { .want_id = allowed_buf[1], .want_len = spub_len };
    uint8_t psk[32], wkey[32];
    memset(psk, 0x33, sizeof psk);
    memset(wkey, 0x44, sizeof wkey);
    const uint8_t hello[] = "HYB";

    for (unsigned dg = 0u; dg < 2u; ++dg) {
        bool is_dgram = dg != 0u;
        duct_noise_suite_t su = {
            .hash = h, .aead = aead,
            .fmt = { .hs_codec = is_dgram ? duct_noise_hs_dgram_frag() : duct_noise_hs_len2_be(),
                     .tp_codec = is_dgram ? duct_noise_tp_dgram_ctr4() : duct_noise_tp_len2_be_ctr8(),
                     .mask_mode = noise_mask_ephemeral },
            .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
            .n_slots = 4u, .slots = slots,
            .prog = &s_dual_hyb_prog, .rekey_prog = &s_dual_hyb_prog,
        };
        duct_seal_engine_vtbl_t vt;
        duct_seal_framing_t framing = is_dgram ? seal_framing_datagram : seal_framing_stream;
        if (!t_vtbl_for_suite(&vt, &su, framing, 4096u)) {
            fprintf(stderr, "noise_slot: vtbl_for_suite failed (dgram=%d)\n", is_dgram);
            return 1;
        }
        duct_noise_cfg_t icfg = {
            .suite = su, .n_static_slots = 2u, .static_slots = i_statics,
            .psk = { psk, 32u }, .wire_key = { wkey, 32u },
            .hello = { hello, sizeof hello - 1u },
        };
        duct_noise_cfg_t rcfg = {
            .suite = su, .n_static_slots = 2u, .static_slots = r_statics,
            .psk = { psk, 32u }, .wire_key = { wkey, 32u },
            .allowed = allowed_buf[0], .n_allowed = 2u, .allowed_stride = sizeof allowed_buf[0],
            .verify_peer = s_verify_peer_ex_cb, .verify_ctx = &vctx,
            .hello = { .size = sizeof hello - 1u },
        };

        if (s_drive_engine_pair(&vt, is_dgram, is_dgram ? 480u : 0u, &icfg, &rcfg, spub_len) != 0)
            return 1;
    }
    if (vctx.calls != 2u) {
        fprintf(stderr, "noise_slot: verify_peer_ex called %u times (expected 2)\n", vctx.calls);
        return 1;
    }
    return 0;
}

typedef struct {
    const uint8_t *psk;
    size_t         len;
    bool           reject;
} dyn_psk_ctx_t;

static bool s_dyn_psk_cb(void *ctx, [[maybe_unused]] uint8_t psk_slot,
                         [[maybe_unused]] duct_view_cu8 peer_id,
                         [[maybe_unused]] duct_view_cu8 hello, duct_view_u8 out_psk)
{
    auto d = (const dyn_psk_ctx_t *)ctx;
    if (d->reject || out_psk.size != d->len || !out_psk.data)
        return false;
    memcpy(out_psk.data, d->psk, d->len);
    return true;
}

static bool s_dyn_psk_policy_for(void *ctx, uint8_t psk_slot, duct_view_cu8 remote, duct_view_u8 out_psk)
{
    return s_dyn_psk_cb(ctx, psk_slot, remote, (duct_view_cu8){}, out_psk);
}

static int s_test_extended_psk_and_asym(const duct_crypto_hash_t *h64)
{
    uint8_t ipriv[32], ipub[32], rpriv[128], rpub[400];
    if (!s_toy_dh.keygen(s_toy_dh.ctx, (duct_view_u8){ ipriv, sizeof ipriv }, (duct_view_u8){ ipub, sizeof ipub },
                         (duct_view_u8){})
        || !s_toy_kem_large.keygen(s_toy_kem_large.ctx, (duct_view_u8){ rpriv, sizeof rpriv },
                                   (duct_view_u8){ rpub, sizeof rpub }, (duct_view_u8){}))
        return 1;

    /* Asymmetric slots: 0=DH ephem, 1=DH static(pre_init, init ONLY), 2=KEM static(pre_resp, resp ONLY). */
    static const duct_noise_insn_t asym_insns[] = {
        duct_noise_op(noise_op_ephem,  0u, fl_op_mix_key),
        duct_noise_op(noise_op_kem,    2u, fl_op_none),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_ephem,  0u, fl_op_mix_key),
        duct_noise_op(noise_op_dh,     0u, 0u),
        duct_noise_op(noise_op_dh,     1u, 0u),
        duct_noise_op(noise_op_psk,    0u, fl_op_psk_dynamic),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    static const duct_noise_prog_t asym_prog = {
        .name = "AsymIK", .n_msgs = 2u, .has_psk = true, .insns = asym_insns,
    };
    const duct_noise_slot_spec_t slots[3] = {
        { .kex = &s_toy_dh,        .flags = fl_nslot_none },
        { .kex = &s_toy_dh,        .flags = fl_nslot_static | fl_nslot_pre_init },
        { .kex = &s_toy_kem_large, .flags = fl_nslot_static | fl_nslot_pre_resp },
    };

    /* Initiator supplies slot 0 local + slot 1 remote_pub (leaving slot 0 remote + slot 1 local EMPTY!). */
    const duct_noise_static_slot_t i_statics[2] = {
        { .priv = { ipriv, 32u }, .pub = { ipub, 32u } },
        { .remote_pub = { rpub, 400u } },
    };
    /* Responder supplies slot 0 remote_pub + slot 1 local (leaving slot 0 local + slot 1 remote EMPTY!). */
    const duct_noise_static_slot_t r_statics[2] = {
        { .remote_pub = { ipub, 32u } },
        { .priv = { rpriv, 128u }, .pub = { rpub, 400u } },
    };

    uint8_t psk48[48], wkey48[48];
    for (size_t i = 0u; i < sizeof psk48; ++i) {
        psk48[i]  = (uint8_t)(0x10u + i);
        wkey48[i] = (uint8_t)(0x80u + i);
    }

    static const uint8_t psk48_lens[] = { 48u };
    duct_noise_suite_t su = {
        .hash = h64, .aead = &s_toy_aead,
        .fmt = { .hs_codec = duct_noise_hs_len2_be(), .tp_codec = duct_noise_tp_len2_be_ctr8(),
                 .mask_mode = noise_mask_ephemeral },
        .n_psk_slots = 1u, .psk_lens = psk48_lens, .n_slots = 3u, .slots = slots,
        .prog = &asym_prog, .rekey_prog = &asym_prog,
    };

    const duct_view_cu8 psk48_v = { psk48, sizeof psk48 };
    auto hi = duct_noise_hs_create(&su, seal_framing_stream, 2u, i_statics,
                                   1u, &psk48_v,
                                   (duct_view_cu8){ wkey48, sizeof wkey48 },
                                   true, (duct_view_cu8){});
    auto hr = duct_noise_hs_create(&su, seal_framing_stream, 2u, r_statics,
                                   1u, &psk48_v,
                                   (duct_view_cu8){ wkey48, sizeof wkey48 },
                                   false, (duct_view_cu8){});
    if (!hi || !hr) {
        fprintf(stderr, "noise_slot: asymmetric 48B PSK create failed\n");
        return 1;
    }

    uint8_t msg1[1024], msg2[1024], pay[64];
    size_t m1 = 0u, m2 = 0u, got_p = 0u;
    if (!duct_noise_hs_write_step(hi, (duct_view_cu8){}, (duct_view_u8){ msg1, sizeof msg1 }, &m1)
        || !duct_noise_hs_read_step(hr, (duct_view_cu8){ msg1, m1 }, nullptr,
                                    (duct_view_u8){}, nullptr,
                                    (duct_view_u8){ pay, sizeof pay }, &got_p)
        || !duct_noise_hs_write_step(hr, (duct_view_cu8){}, (duct_view_u8){ msg2, sizeof msg2 }, &m2))
        return 1;

    /* Bad dynamic PSK on responder side must fail & keep step unchanged. */
    dyn_psk_ctx_t dctx = { .psk = psk48, .len = 48u, .reject = true };
    const duct_noise_read_policy_t dpol = { .ctx = &dctx, .psk_for = s_dyn_psk_policy_for };
    if (duct_noise_hs_read_step(hi, (duct_view_cu8){ msg2, m2 }, &dpol,
                                (duct_view_u8){}, nullptr,
                                (duct_view_u8){ pay, sizeof pay }, &got_p)
        || duct_noise_hs_step(hi) != 1u) {
        fprintf(stderr, "noise_slot: rejected dyn psk did not roll back\n");
        return 1;
    }
    dctx.reject = false;
    if (!duct_noise_hs_read_step(hi, (duct_view_cu8){ msg2, m2 }, &dpol,
                                 (duct_view_u8){}, nullptr,
                                 (duct_view_u8){ pay, sizeof pay }, &got_p)) {
        fprintf(stderr, "noise_slot: accepted dyn 48B psk failed\n");
        return 1;
    }
    uint8_t exp_i[64], exp_r[64];
    if (!duct_noise_hs_exporter(hi, (duct_view_u8){ exp_i, 64u })
        || !duct_noise_hs_exporter(hr, (duct_view_u8){ exp_r, 64u })
        || memcmp(exp_i, exp_r, 64u) != 0)
        return 1;
    duct_noise_hs_destroy(hi);
    duct_noise_hs_destroy(hr);

    /* Also run dynamic peer_psk through engine API with 48B psk & wire_key. */
    duct_seal_engine_vtbl_t vt;
    if (!t_vtbl_for_suite(&vt, &su, seal_framing_stream, 4096u))
        return 1;
    duct_noise_cfg_t icfg = {
        .suite = su, .n_static_slots = 2u, .static_slots = i_statics,
        .psk = { psk48, sizeof psk48 }, .wire_key = { wkey48, sizeof wkey48 },
    };
    duct_noise_cfg_t rcfg = {
        .suite = su, .n_static_slots = 2u, .static_slots = r_statics,
        .psk = { psk48, sizeof psk48 }, .wire_key = { wkey48, sizeof wkey48 },
        .peer_psk = s_dyn_psk_cb, .verify_ctx = &dctx,
    };
    if (s_drive_engine_pair(&vt, false, 0u, &icfg, &rcfg, 432u) != 0) {
        fprintf(stderr, "noise_slot: extended psk+asym engine pair failed\n");
        return 1;
    }

    /* NK-5 regression: psk_lens[0] == 48 with all-zero wire_key falls back mask to psk[48] while peer_psk overrides handshake PSK. */
    static const uint8_t zero48[48] = {};
    uint8_t mask48[48];
    memset(mask48, 0x5Eu, sizeof mask48);
    duct_noise_cfg_t icfg_m = icfg;
    icfg_m.wire_key = (duct_view_cu8){ mask48, sizeof mask48 };
    duct_noise_cfg_t rcfg_dyn_fallback = {
        .suite = su, .n_static_slots = 2u, .static_slots = r_statics,
        .psk = { mask48, sizeof mask48 },
        .wire_key = { zero48, sizeof zero48 },
        .peer_psk = s_dyn_psk_cb, .verify_ctx = &dctx,
    };
    if (s_drive_engine_pair(&vt, false, 0u, &icfg_m, &rcfg_dyn_fallback, 432u) != 0) {
        fprintf(stderr, "noise_slot: zero wire_key fallback to psk[48] under psk_lens[0]=48 failed\n");
        return 1;
    }
    return 0;
}

static int s_test_mask_key_follows_psk_slot(void)
{
    static const duct_noise_insn_t psk1_insns[] = {
        duct_noise_op(noise_op_ephem, 0u, fl_op_none), duct_noise_op(noise_op_psk, 1u, fl_op_none),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_ephem, 0u, fl_op_none), duct_noise_op(noise_op_dh, 0u, 0u),
        duct_noise_op(noise_op_psk, 1u, fl_op_none),
        duct_noise_op(noise_op_msg_end, 0u, 0u), duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    static const duct_noise_prog_t psk1_prog = {
        .name = "PskSlot1", .n_msgs = 2u, .has_psk = true, .insns = psk1_insns,
    };
    static const uint8_t lens2[2] = { 32u, 32u };
    const duct_noise_slot_spec_t one[1] = { duct_noise_slot_kex(&s_toy_dh, fl_nslot_none) };
    duct_noise_suite_t su = {
        .hash = &s_toy_h32, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
        .n_psk_slots = 2u, .psk_lens = lens2, .n_slots = 1u, .slots = one,
        .prog = &psk1_prog, .rekey_prog = &psk1_prog,
    };
    duct_noise_suite_t su_clear = su;
    su_clear.fmt.mask_mode = noise_mask_none;

    uint8_t psk[32];
    memset(psk, 0x44, sizeof psk);
    const duct_view_cu8 psks[2] = { {}, { psk, sizeof psk } };
    auto hi = duct_noise_hs_create(&su, seal_framing_stream, 0u, nullptr, 2u, psks,
                                   (duct_view_cu8){}, true, (duct_view_cu8){});
    auto hr_masked = duct_noise_hs_create(&su, seal_framing_stream, 0u, nullptr, 2u, psks,
                                          (duct_view_cu8){}, false, (duct_view_cu8){});
    auto hr_clear = duct_noise_hs_create(&su_clear, seal_framing_stream, 0u, nullptr, 2u, psks,
                                         (duct_view_cu8){}, false, (duct_view_cu8){});
    if (!hi || !hr_masked || !hr_clear) {
        duct_noise_hs_destroy(hi);
        duct_noise_hs_destroy(hr_masked);
        duct_noise_hs_destroy(hr_clear);
        return 1;
    }

    uint8_t msg1[512], unmasked[512], msg2[512], pay[64], mask[32];
    size_t m1 = 0u, m2 = 0u, got = 0u;
    bool clear_ok = false, pair_ok = false;
    if (duct_noise_hs_write_step(hi, (duct_view_cu8){}, (duct_view_u8){ msg1, sizeof msg1 }, &m1)
        && duct_noise_ephemeral_mask(&s_toy_h32, psks[1], duct_noise_mask_msg1,
                                     (duct_view_cu8){ msg1 + m1 - s_toy_aead.tag_len, s_toy_aead.tag_len },
                                     sizeof mask, mask)) {
        memcpy(unmasked, msg1, m1);
        for (size_t i = 0u; i < sizeof mask; ++i)
            unmasked[i] ^= mask[i];
        clear_ok = duct_noise_hs_read_step(hr_clear, (duct_view_cu8){ unmasked, m1 }, nullptr,
                                           (duct_view_u8){}, nullptr,
                                           (duct_view_u8){ pay, sizeof pay }, &got);
        pair_ok = duct_noise_hs_read_step(hr_masked, (duct_view_cu8){ msg1, m1 }, nullptr,
                                          (duct_view_u8){}, nullptr,
                                          (duct_view_u8){ pay, sizeof pay }, &got)
               && duct_noise_hs_write_step(hr_masked, (duct_view_cu8){},
                                           (duct_view_u8){ msg2, sizeof msg2 }, &m2)
               && duct_noise_hs_read_step(hi, (duct_view_cu8){ msg2, m2 }, nullptr,
                                          (duct_view_u8){}, nullptr,
                                          (duct_view_u8){ pay, sizeof pay }, &got);
        uint8_t exp_i[32], exp_r[32];
        pair_ok = pair_ok && duct_noise_hs_exporter(hi, (duct_view_u8){ exp_i, sizeof exp_i })
                  && duct_noise_hs_exporter(hr_masked, (duct_view_u8){ exp_r, sizeof exp_r })
                  && memcmp(exp_i, exp_r, sizeof exp_i) == 0;
    }
    duct_noise_hs_destroy(hi);
    duct_noise_hs_destroy(hr_masked);
    duct_noise_hs_destroy(hr_clear);
    if (!clear_ok || !pair_ok) {
        fprintf(stderr, "noise_slot: the mask key did not follow PSK slot 1 (clear %d, pair %d)\n",
                clear_ok, pair_ok);
        return 1;
    }
    return 0;
}

static int s_test_negative_validation(void)
{
    duct_noise_suite_res_t res;
    const duct_noise_slot_spec_t two[2] = {
        { .kex = &s_toy_dh,  .flags = fl_nslot_none },
        { .kex = &s_toy_kem, .flags = fl_nslot_static | fl_nslot_pre_resp },
    };
    const duct_noise_slot_spec_t bad_pre[1] = {
        { .kex = &s_toy_dh, .flags = fl_nslot_pre_init },
    };
    static const duct_noise_insn_t oob_insns[] = {
        duct_noise_op(noise_op_ephem, 2u, 0u), duct_noise_op(noise_op_msg_end, 0u, 0u), duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    static const duct_noise_insn_t bad_dh_insns[] = {
        duct_noise_op(noise_op_dh, 0u, 1u), duct_noise_op(noise_op_msg_end, 0u, 0u), duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    static const duct_noise_insn_t bad_kem_insns[] = {
        duct_noise_op(noise_op_kem, 0u, 0u), duct_noise_op(noise_op_msg_end, 0u, 0u), duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    static const duct_noise_insn_t ok_insns[] = {
        duct_noise_op(noise_op_ephem, 0u, 0u), duct_noise_op(noise_op_psk, 0u, 0u),
        duct_noise_op(noise_op_msg_end, 0u, 0u), duct_noise_op(noise_op_pat_end, 0u, 0u),
    };

    const duct_noise_prog_t p_oob = { "BadOOB", 1u, false, oob_insns };
    const duct_noise_prog_t p_dh  = { "BadDH",  1u, false, bad_dh_insns };
    const duct_noise_prog_t p_kem = { "BadKEM", 1u, false, bad_kem_insns };
    const duct_noise_prog_t p_ok  = { "Ok",     1u, true,  ok_insns };

    static const uint8_t wide_lens[] = { (uint8_t)(duct_noise_max_psk_len + 1u) };
    duct_noise_suite_t s0 = { .hash = &s_toy_h32, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
                              .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .rekey_prog = t_rekey_psk2(),
                              .n_slots = 0u, .slots = two, .prog = &p_ok };
    duct_noise_suite_t s9 = { .hash = &s_toy_h32, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
                              .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .rekey_prog = t_rekey_psk2(),
                              .n_slots = 9u, .slots = two, .prog = &p_ok };
    duct_noise_suite_t sp = { .hash = &s_toy_h32, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
                              .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .rekey_prog = t_rekey_psk2(),
                              .n_slots = 1u, .slots = bad_pre, .prog = &p_ok };
    duct_noise_suite_t so = { .hash = &s_toy_h32, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
                              .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .rekey_prog = t_rekey_psk2(),
                              .n_slots = 2u, .slots = two, .prog = &p_oob };
    duct_noise_suite_t sd = { .hash = &s_toy_h32, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
                              .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .rekey_prog = t_rekey_psk2(),
                              .n_slots = 2u, .slots = two, .prog = &p_dh };
    duct_noise_suite_t sk = { .hash = &s_toy_h32, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
                              .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .rekey_prog = t_rekey_psk2(),
                              .n_slots = 2u, .slots = two, .prog = &p_kem };
    duct_noise_suite_t sw = { .hash = &s_toy_h64, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
                              .n_psk_slots = 1u, .psk_lens = wide_lens, .rekey_prog = t_rekey_psk2(),
                              .n_slots = 2u, .slots = two, .prog = &p_ok };

    if (duct_noise_suite_resolve(&s0, false, &res) || duct_noise_suite_resolve(&s9, false, &res)
        || duct_noise_suite_resolve(&sp, false, &res) || duct_noise_suite_resolve(&so, false, &res)
        || duct_noise_suite_resolve(&sd, false, &res) || duct_noise_suite_resolve(&sk, false, &res)
        || duct_noise_suite_resolve(&sw, false, &res)) {
        fprintf(stderr, "noise_slot: invalid suite resolved cleanly\n");
        return 1;
    }

    /* Semantic def-use rejections: KEM before ephem/static, DH before ephem/pre_resp. */
    const duct_noise_slot_spec_t defuse_slots[3] = {
        { .kex = &s_toy_dh,  .flags = fl_nslot_none },
        { .kex = &s_toy_dh,  .flags = fl_nslot_static }, /* intentionally NO fl_nslot_pre_resp */
        { .kex = &s_toy_kem, .flags = fl_nslot_none },
    };
    static const duct_noise_insn_t early_ekem[] = {
        duct_noise_op(noise_op_kem, 2u, 0u), duct_noise_op(noise_op_msg_end, 0u, 0u), duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    static const duct_noise_insn_t early_es[] = {
        duct_noise_op(noise_op_ephem, 0u, 0u), duct_noise_op(noise_op_dh, 0u, 1u),
        duct_noise_op(noise_op_msg_end, 0u, 0u), duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    static const duct_noise_insn_t no_ephem_dh[] = {
        duct_noise_op(noise_op_dh, 0u, 0u), duct_noise_op(noise_op_msg_end, 0u, 0u), duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    const duct_noise_prog_t p_ekem_early = { "EarlyEKEM", 1u, false, early_ekem };
    const duct_noise_prog_t p_es_early   = { "EarlyES",   1u, false, early_es };
    const duct_noise_prog_t p_no_e       = { "NoE",       1u, false, no_ephem_dh };
    duct_noise_suite_t se1 = { .hash = &s_toy_h32, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
                               .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .rekey_prog = t_rekey_psk2(),
                               .n_slots = 3u, .slots = defuse_slots, .prog = &p_ekem_early };
    duct_noise_suite_t se2 = { .hash = &s_toy_h32, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
                               .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .rekey_prog = t_rekey_psk2(),
                               .n_slots = 3u, .slots = defuse_slots, .prog = &p_es_early };
    duct_noise_suite_t se3 = { .hash = &s_toy_h32, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
                               .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .rekey_prog = t_rekey_psk2(),
                               .n_slots = 3u, .slots = defuse_slots, .prog = &p_no_e };
    if (duct_noise_suite_resolve(&se1, false, &res) || duct_noise_suite_resolve(&se2, false, &res)
        || duct_noise_suite_resolve(&se3, false, &res)) {
        fprintf(stderr, "noise_slot: def-use violation passed suite resolve\n");
        return 1;
    }

    /* Custom prog without pre_resp flag on static slot must fail def-use validation on resolve. */
    static const duct_noise_insn_t bad_pat_insns[] = {
        duct_noise_op(noise_op_ephem,   0u, 0u),
        duct_noise_op(noise_op_dh,      0u, 1u),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    static const duct_noise_prog_t bad_pat_prog = {
        .name = "BadPatNoPreResp", .n_msgs = 1u, .insns = bad_pat_insns,
    };
    const duct_noise_slot_spec_t bad_slots[2] = {
        duct_noise_slot_kex(&s_toy_dh, fl_nslot_none),
        duct_noise_slot_kex(&s_toy_dh, fl_nslot_static),
    };
    duct_noise_suite_t sb_pat = {
        .prog = &bad_pat_prog, .hash = &s_toy_h32, .aead = &s_toy_aead,
        .fmt = t_wire_fmt(false, noise_mask_ephemeral),
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .rekey_prog = t_rekey_psk2(),
        .n_slots = 2u, .slots = bad_slots,
    };
    if (duct_noise_suite_resolve(&sb_pat, false, &res)) {
        fprintf(stderr, "noise_slot: prog without pre_resp passed suite resolve\n");
        return 1;
    }

    uint8_t wrong_psk[16] = {};
    const duct_view_cu8 wrong_psk_v = { wrong_psk, sizeof wrong_psk };
    static const uint8_t psk48_lens[] = { 48u };
    duct_noise_suite_t sok = { .hash = &s_toy_h32, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
                               .n_psk_slots = 1u, .psk_lens = psk48_lens, .rekey_prog = t_rekey_psk2(),
                               .n_slots = 2u, .slots = two, .prog = &p_ok };
    if (duct_noise_hs_create(&sok, seal_framing_stream, 0u, nullptr, 1u, &wrong_psk_v,
                             (duct_view_cu8){}, true, (duct_view_cu8){}) != nullptr) {
        fprintf(stderr, "noise_slot: wrong psk_ex size accepted\n");
        return 1;
    }
    return 0;
}

static int s_test_vtbl_overloads(void)
{
    uint8_t idh_priv[32], idh_pub[32], rdh_priv[32], rdh_pub[32];
    uint8_t ikem_priv[128], ikem_pub[400], rkem_priv[128], rkem_pub[400];
    auto skem = &s_toy_kem_large;
    if (!s_toy_dh.keygen(s_toy_dh.ctx, (duct_view_u8){ idh_priv, 32u }, (duct_view_u8){ idh_pub, 32u },
                         (duct_view_u8){})
        || !s_toy_dh.keygen(s_toy_dh.ctx, (duct_view_u8){ rdh_priv, 32u }, (duct_view_u8){ rdh_pub, 32u },
                            (duct_view_u8){})
        || !skem->keygen(skem->ctx, (duct_view_u8){ ikem_priv, skem->priv_len },
                         (duct_view_u8){ ikem_pub, skem->wire_pub_len }, (duct_view_u8){})
        || !skem->keygen(skem->ctx, (duct_view_u8){ rkem_priv, skem->priv_len },
                         (duct_view_u8){ rkem_pub, skem->wire_pub_len }, (duct_view_u8){}))
        return 1;

    const duct_noise_slot_spec_t slots[4] = {
        { .kex = &s_toy_dh,  .flags = fl_nslot_none },
        { .kex = &s_toy_dh,  .flags = fl_nslot_static | fl_nslot_pre_resp },
        { .kex = &s_toy_kem, .flags = fl_nslot_none },
        { .kex = skem,       .flags = fl_nslot_static | fl_nslot_pre_resp },
    };
    const duct_noise_static_slot_t i_statics[2] = {
        { .priv = { idh_priv, 32u }, .pub = { idh_pub, 32u }, .remote_pub = { rdh_pub, 32u } },
        { .priv = { ikem_priv, skem->priv_len }, .pub = { ikem_pub, skem->wire_pub_len },
          .remote_pub = { rkem_pub, skem->wire_pub_len } },
    };
    const duct_noise_static_slot_t r_statics[2] = {
        { .priv = { rdh_priv, 32u }, .pub = { rdh_pub, 32u } },
        { .priv = { rkem_priv, skem->priv_len }, .pub = { rkem_pub, skem->wire_pub_len } },
    };

    duct_noise_suite_t su = {
        .hash = &s_toy_h32, .aead = &s_toy_aead,
        .fmt  = { .hs_codec = duct_noise_hs_dgram_frag(), .tp_codec = duct_noise_tp_dgram_ctr4(),
                  .mask_mode = noise_mask_ephemeral },
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 4u, .slots = slots, .prog = &s_dual_hyb_prog, .rekey_prog = &s_dual_hyb_prog,
    };

    duct_seal_engine_vtbl_t vt3 = {}, vt4 = {}, vt5 = {};
    if (!t_vtbl_for_suite(&vt3, &su, seal_framing_stream)
        || !t_vtbl_for_suite(&vt4, &su, seal_framing_stream, 0u)
        || !t_vtbl_for_suite(&vt5, &su, seal_framing_stream, 0u, 256u)) {
        fprintf(stderr, "noise_slot: vtbl overload calls failed\n");
        return 1;
    }
    if (vt3.engine_hs_budget != vt4.engine_hs_budget || vt5.engine_hs_budget < vt3.engine_hs_budget + 256u) {
        fprintf(stderr, "noise_slot: unexpected overload budgets (%zu / %zu / %zu)\n",
                vt3.engine_hs_budget, vt4.engine_hs_budget, vt5.engine_hs_budget);
        return 1;
    }

    uint8_t hello[256];
    memset(hello, 0x41, sizeof hello);
    uint8_t psk[32], wkey[32];
    memset(psk, 0x33, sizeof psk);
    memset(wkey, 0x44, sizeof wkey);

    for (unsigned dg = 0u; dg < 2u; ++dg) {
        bool is_dgram = dg != 0u;
        su.fmt.hs_codec = is_dgram ? duct_noise_hs_dgram_frag() : duct_noise_hs_len2_be();
        su.fmt.tp_codec = is_dgram ? duct_noise_tp_dgram_ctr4() : duct_noise_tp_len2_be_ctr8();

        duct_noise_cfg_t icfg = {
            .suite = su, .n_static_slots = 2u, .static_slots = i_statics,
            .psk = { psk, sizeof psk }, .wire_key = { wkey, sizeof wkey },
            .hello = { hello, sizeof hello },
        };
        duct_noise_cfg_t rcfg = {
            .suite = su, .n_static_slots = 2u, .static_slots = r_statics,
            .psk = { psk, sizeof psk }, .wire_key = { wkey, sizeof wkey },
            .hello = { .size = sizeof hello },
        };

        /* The cfg form folds hello_len and dgram frag overhead. */
        duct_seal_engine_vtbl_t vt_cfg = {};
        if (!duct_noise_vtbl_for_cfg(&vt_cfg, &rcfg,
                is_dgram ? seal_framing_datagram : seal_framing_stream, 0u, 0u)) {
            fprintf(stderr, "noise_slot: cfg overload failed (dgram=%d)\n", is_dgram);
            return 1;
        }
        if (s_drive_engine_pair(&vt_cfg, is_dgram, is_dgram ? 1232u : 0u, &icfg, &rcfg, 432u) != 0) {
            fprintf(stderr, "noise_slot: cfg overload handshake+rekey failed (dgram=%d)\n", is_dgram);
            return 1;
        }
    }
    return 0;
}

typedef struct {
    uint8_t  type;
    uint16_t body_len;
    uint8_t  state;
} custom_tp_rx_t;

static constexpr uint8_t k_custom_hs_tag = 0x5Eu;
static constexpr uint8_t k_custom_tp_tag = 0xA7u;

static size_t s_custom_tag3_pdu_len(duct_view_u8 hdr)
{
    if (hdr.size < 3u)
        return 0u;
    const uint8_t *p = hdr.data;
    size_t blen = duct_load_be16(p + 1u);
    return blen == 0u ? 0u : 3u + blen;
}

static size_t s_custom_hs_wire_max([[maybe_unused]] const duct_noise_hs_codec_t *c, size_t body_max,
                                   size_t *out_step)
{
    size_t tot = 3u + body_max;
    if (out_step)
        *out_step = tot;
    return tot;
}

static duct_result_t s_custom_hs_tx([[maybe_unused]] void *st, duct_unseal_ctx_t *ctx,
                                    [[maybe_unused]] size_t budget, duct_view_cu8 msg,
                                    [[maybe_unused]] duct_view_cu8 key)
{
    duct_do_if(msg.size == 0u || msg.size > UINT16_MAX, return rc_invalid_arg);
    uint8_t buf[1024];
    size_t tot = 3u + msg.size;
    duct_do_if(tot > sizeof buf, return rc_invalid_arg);
    buf[0] = k_custom_hs_tag;
    duct_store_be16(buf + 1u, (uint16_t)msg.size);
    memcpy(buf + 3u, msg.data, msg.size);
    return ctx->tx_append(ctx, (duct_view_u8){ .data = buf, .size = tot }) ? rc_ok : rc_invalid_arg;
}

static duct_result_t s_custom_hs_rx([[maybe_unused]] void *st, duct_view_u8 pdu,
                                    [[maybe_unused]] size_t exact_or_cap,
                                    [[maybe_unused]] bool unframed_stream,
                                    [[maybe_unused]] duct_view_cu8 key,
                                    [[maybe_unused]] duct_unseal_ctx_t *ctx,
                                    duct_view_u8 *out_body, duct_ptr_t(uint8_t) *out_hold)
{
    *out_hold = nullptr;
    const uint8_t *p = pdu.data;
    duct_do_if(pdu.size <= 3u || p[0] != k_custom_hs_tag, return rc_invalid_arg);
    *out_body = (duct_view_u8){ .data = (uint8_t *)pdu.data + 3u, .size = pdu.size - 3u };
    return rc_ok;
}

static const duct_noise_hs_codec_t s_custom_hs_codec = {
    .name     = "custom_tag3_hs",
    .hdr_size = 3u,
    .pdu_len  = s_custom_tag3_pdu_len,
    .wire_max = s_custom_hs_wire_max,
    .tx_step  = s_custom_hs_tx,
    .rx_step  = s_custom_hs_rx,
};

static size_t s_custom_tp_overhead([[maybe_unused]] const duct_noise_tp_codec_t *c, size_t tag_len)
{
    return 8u + tag_len;
}

static size_t s_custom_tp_seal(const duct_noise_tp_codec_t *c, duct_noise_tp_io_t *io,
                               const duct_view_u8 *spans, size_t n_spans, duct_view_u8 out)
{
    duct_noise_tp_io_info_t info = duct_noise_tp_io_info(io);
    size_t hdr = c->hdr_size;
    size_t pt_len = 0u;
    for (size_t i = 0u; i < n_spans; ++i)
        pt_len += spans[i].size;
    size_t body = 8u + pt_len + info.tag_len;
    duct_do_if(hdr < 3u || body > UINT16_MAX || !out.data || out.size < hdr + body, return 0u);
    memset(out.data, 0, hdr);
    out.data[0] = k_custom_tp_tag;
    duct_store_be16(out.data + 1u, (uint16_t)body);
    uint64_t ctr = info.send_counter;
    duct_store_le64(out.data + hdr, ctr);
    duct_view_cu8 ad = { .data = out.data, .size = hdr };
    if (!duct_noise_tp_io_seal_aead(io, ctr, ad, spans, n_spans,
                                    (duct_view_u8){ out.data + hdr + 8u, pt_len + info.tag_len })
        || !duct_noise_tp_io_advance_send(io, 1u))
        return 0u;
    duct_noise_tp_io_cover_counter(io, true,
                                   (duct_view_u8){ out.data + hdr, 8u },
                                   (duct_view_cu8){ out.data + hdr + 8u, pt_len + info.tag_len });
    return hdr + body;
}

static duct_result_t s_custom_tp_unseal(const duct_noise_tp_codec_t *c,
                                        [[maybe_unused]] void *rx_st,
                                        duct_noise_tp_io_t *io, duct_view_u8 pdu,
                                        duct_unseal_ctx_t *ctx, bool *out_stale)
{
    duct_noise_tp_io_info_t info = duct_noise_tp_io_info(io);
    size_t hdr = c->hdr_size;
    const uint8_t *p = pdu.data;
    duct_do_if(pdu.size < hdr + 8u + info.tag_len || p[0] != k_custom_tp_tag, return rc_invalid_arg);
    uint8_t ctr_raw[8];
    memcpy(ctr_raw, p + hdr, sizeof ctr_raw);
    size_t body_off = hdr + 8u;
    duct_noise_tp_io_cover_counter(io, false,
                                   (duct_view_u8){ ctr_raw, sizeof ctr_raw },
                                   (duct_view_cu8){ p + body_off, pdu.size - body_off });
    uint64_t ctr = duct_load_le64(ctr_raw);
    size_t pt_len = pdu.size - body_off - info.tag_len;
    size_t cap = 0u;
    auto pt = (uint8_t *)ctx->reserve(ctx, &cap);
    duct_do_if(pt_len > cap, return rc_invalid_arg);
    duct_view_cu8 ad = { .data = p, .size = hdr };
    duct_view_cu8 ct = { .data = p + body_off, .size = pdu.size - body_off };
    if (!duct_noise_tp_io_open_aead(io, ctr, ad, ct, (duct_view_u8){ pt, cap })
        || !duct_noise_tp_io_replay_accept(io, ctr, out_stale))
        return rc_invalid_arg;
    return ctx->commit(ctx, pt_len) ? rc_ok : rc_invalid_arg;
}

static const duct_noise_tp_codec_t s_custom_tp_codec = {
    .name           = "custom_tag3_tp",
    .rx_state_bytes = (uint32_t)sizeof(custom_tp_rx_t),
    .flags          = fl_tp_codec_none,
    .hdr_size       = 3u,
    .counter_size   = 8u,
    .pdu_len        = s_custom_tag3_pdu_len,
    .overhead       = s_custom_tp_overhead,
    .seal           = s_custom_tp_seal,
    .unseal_step    = s_custom_tp_unseal,
};

static const duct_noise_tp_codec_t s_big_dgram_tp_codec = {
    .name           = "custom_big160_dgram_tp",
    .rx_state_bytes = (uint32_t)sizeof(custom_tp_rx_t),
    .flags          = fl_tp_codec_dgram_ok,
    .hdr_size       = 160u,
    .counter_size   = 8u,
    .overhead       = s_custom_tp_overhead,
    .seal           = s_custom_tp_seal,
    .unseal_step    = s_custom_tp_unseal,
};

static int s_test_custom_codecs_and_generic(void)
{
#if DUCT_TEST_WITH_OPENSSL
    const duct_noise_slot_spec_t nn_slot = duct_noise_slot_kex(duct_crypto_kex_ossl_x25519(), fl_nslot_none);
    const duct_noise_suite_t nn_su = {
        .prog = t_prog_nn(), .n_slots = 1u, .slots = &nn_slot,
        .hash = duct_crypto_hash_ossl_blake2s(), .aead = duct_crypto_aead_ossl_chachapoly(),
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .rekey_prog = t_rekey_psk2(),
        .fmt = t_wire_fmt(false, noise_mask_ephemeral),
    };
    const duct_noise_suite_t ik_su = t_noise_suite(t_noise_ikpsk2, false);
    duct_seal_engine_vtbl_t nn_vt = {}, pat_vt = {};
    if (!t_vtbl_for_suite(&nn_vt, &nn_su, seal_framing_stream)
        || !t_vtbl_for_suite(&pat_vt, &ik_su, seal_framing_stream)) {
        fprintf(stderr, "noise_slot: nn suite / trusted suite vtbl failed\n");
        return 1;
    }
#endif

    uint8_t ipriv[32], ipub[32], rpriv[32], rpub[32], psk[32];
    if (!s_toy_dh.keygen(s_toy_dh.ctx, (duct_view_u8){ ipriv, 32u }, (duct_view_u8){ ipub, 32u },
                         (duct_view_u8){})
        || !s_toy_dh.keygen(s_toy_dh.ctx, (duct_view_u8){ rpriv, 32u }, (duct_view_u8){ rpub, 32u },
                            (duct_view_u8){}))
        return 1;
    memset(psk, 0x71, sizeof psk);

    const duct_noise_slot_spec_t slots[2] = {
        duct_noise_slot_kex(&s_toy_dh, fl_nslot_none),
        duct_noise_slot_kex(&s_toy_dh, fl_nslot_static | fl_nslot_pre_resp),
    };
    const duct_noise_static_slot_t islot[1] = {
        { .priv = { ipriv, 32u }, .pub = { ipub, 32u }, .remote_pub = { rpub, 32u } },
    };
    const duct_noise_static_slot_t rslot[1] = {
        { .priv = { rpriv, 32u }, .pub = { rpub, 32u } },
    };
    const duct_noise_suite_t su = {
        .hash = &s_toy_h32, .aead = &s_toy_aead,
        .fmt = { .hs_codec = &s_custom_hs_codec, .tp_codec = &s_custom_tp_codec, .mask_mode = noise_mask_none },
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 2u, .slots = slots,
        .prog = duct_noise_prog_ikpsk2(), .rekey_prog = duct_noise_prog_ikpsk2(),
    };
    duct_noise_resolved_t resolved = {};
    duct_seal_engine_vtbl_t pvt = {}, cvt = {};
    if (!t_vtbl_for_suite(&pvt, &su, seal_framing_stream, 2048u)
        || pvt.pdu_hdr_size != 3u || pvt.pdu_overhead != 8u + 16u
        || !duct_noise_resolve_suite(&resolved, &su, seal_framing_stream)
        || !duct_noise_vtbl_for_resolved(&cvt, &resolved, seal_framing_stream, 2048u, 0u)
        || memcmp(&pvt, &cvt, sizeof pvt) != 0) {
        fprintf(stderr, "noise_slot: suite / resolved vtbl failed\n");
        return 1;
    }
    duct_seal_engine_vtbl_t vt = {};
    if (!t_vtbl_for_suite(&vt, &su, seal_framing_stream, 2048u)
        || vt.pdu_hdr_size != 3u || vt.pdu_overhead != 8u + 16u) {
        fprintf(stderr, "noise_slot: custom codec vtbl failed\n");
        return 1;
    }
    const duct_noise_cfg_t icfg = { .resolved = &resolved, .n_static_slots = 1u, .static_slots = islot, .psk = { psk, 32u } };
    const duct_noise_cfg_t rcfg = { .resolved = &resolved, .n_static_slots = 1u, .static_slots = rslot, .psk = { psk, 32u } };
    if (!duct_noise_vtbl_for_cfg(&vt, &icfg, seal_framing_stream, 2048u, 0u)
        || s_drive_engine_pair(&vt, false, 0u, &icfg, &rcfg, 32u) != 0)
        return 1;

    /* Verify custom tp_codec rejects tampered header tag byte. */
    auto ei = vt.create(&vt, (void *)&icfg, seal_role_initiator);
    auto er = vt.create(&vt, (void *)&rcfg, seal_role_responder);
    mem_sink_t si = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit } };
    mem_sink_t sr = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit } };
    vt.start(ei, &si.base);
    if (si.pkts[0][0] != k_custom_hs_tag
        || vt.unseal(er, (duct_view_u8){ si.pkts[0], si.pkt_len[0] }, &sr.base) != rc_ok
        || vt.unseal(ei, (duct_view_u8){ sr.pkts[0], sr.pkt_len[0] }, &si.base) != rc_ok)
        return 1;
    uint8_t msg[] = "hdr-tag", pdu[128];
    size_t slen = vt.seal_size(ei, sizeof msg);
    vt.seal(ei, &(duct_view_u8){ msg, sizeof msg }, 1u, (duct_view_u8){ pdu, slen });
    if (pdu[0] != k_custom_tp_tag)
        return 1;
    pdu[0] ^= 1u;
    if (vt.unseal(er, (duct_view_u8){ pdu, slen }, &sr.base) == rc_ok) {
        fprintf(stderr, "noise_slot: tampered custom tp header accepted\n");
        return 1;
    }
    vt.destroy(ei);
    vt.destroy(er);

    /* P4-5: dgram confirm (s_confirm) under 3-msg XKpsk3 with >128B external tp_codec overhead. */
    const duct_noise_suite_t big_su = {
        .hash = &s_toy_h32, .aead = &s_toy_aead,
        .fmt = { .hs_codec = duct_noise_hs_dgram_frag(), .tp_codec = &s_big_dgram_tp_codec, .mask_mode = noise_mask_none },
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 2u, .slots = slots,
        .prog = duct_noise_prog_xkpsk3(), .rekey_prog = duct_noise_prog_ikpsk2(),
    };
    duct_seal_engine_vtbl_t big_vt = {};
    if (!t_vtbl_for_suite(&big_vt, &big_su, seal_framing_datagram, 2048u)
        || big_vt.pdu_hdr_size != 160u || big_vt.pdu_overhead != 8u + 16u) {
        fprintf(stderr, "noise_slot: big dgram tp_codec vtbl failed\n");
        return 1;
    }
    const duct_noise_cfg_t big_icfg = { .suite = big_su, .n_static_slots = 1u, .static_slots = islot, .psk = { psk, 32u } };
    const duct_noise_cfg_t big_rcfg = { .suite = big_su, .n_static_slots = 1u, .static_slots = rslot, .psk = { psk, 32u } };
    if (s_drive_engine_pair(&big_vt, true, 0u, &big_icfg, &big_rcfg, 32u) != 0) {
        fprintf(stderr, "noise_slot: big dgram tp_codec s_confirm settle failed\n");
        return 1;
    }

    /* P2-3: duct_noise_tp_io_advance_send & seal_aead enforce duct_noise_seal_counter_max. */
    const duct_view_cu8 psk_v = { psk, 32u };
    auto hi = duct_noise_hs_create(&su, seal_framing_stream, 1u, islot, 1u, &psk_v,
                                   (duct_view_cu8){}, true, (duct_view_cu8){});
    auto hr = duct_noise_hs_create(&su, seal_framing_stream, 1u, rslot, 1u, &psk_v,
                                   (duct_view_cu8){}, false, (duct_view_cu8){});
    uint8_t hm1[256], hm2[256], hpay[64], hrs[32];
    size_t hn1 = 0u, hn2 = 0u, hrsl = 0u, hpl = 0u;
    duct_noise_transport_t *t_lim = nullptr;
    if (!hi || !hr
        || !duct_noise_hs_write_step(hi, (duct_view_cu8){}, (duct_view_u8){ hm1, sizeof hm1 }, &hn1)
        || !duct_noise_hs_read_step(hr, (duct_view_cu8){ hm1, hn1 }, nullptr,
                                    (duct_view_u8){ hrs, sizeof hrs }, &hrsl,
                                    (duct_view_u8){ hpay, sizeof hpay }, &hpl)
        || !duct_noise_hs_write_step(hr, (duct_view_cu8){}, (duct_view_u8){ hm2, sizeof hm2 }, &hn2)
        || !duct_noise_hs_read_step(hi, (duct_view_cu8){ hm2, hn2 }, nullptr,
                                    (duct_view_u8){}, nullptr,
                                    (duct_view_u8){ hpay, sizeof hpay }, &hpl)
        || !duct_noise_hs_split(hi, &t_lim)) {
        duct_noise_hs_destroy(hi);
        duct_noise_hs_destroy(hr);
        return 1;
    }
    duct_noise_hs_destroy(hi);
    duct_noise_hs_destroy(hr);

    uint8_t ct_out[32];
    if (!duct_noise_tp_io_advance_send(t_lim, duct_noise_seal_counter_max)
        || !duct_noise_tp_io_seal_aead(t_lim, duct_noise_seal_counter_max, (duct_view_cu8){}, nullptr, 0u,
                                       (duct_view_u8){ ct_out, sizeof ct_out })
        || !duct_noise_tp_io_advance_send(t_lim, 1u)
        || duct_noise_tp_io_advance_send(t_lim, 1u)
        || duct_noise_tp_io_advance_send(t_lim, UINT64_MAX)
        || duct_noise_tp_io_seal_aead(t_lim, duct_noise_seal_counter_max + 1u, (duct_view_cu8){}, nullptr, 0u,
                                      (duct_view_u8){ ct_out, sizeof ct_out })
        || duct_noise_tp_io_info(t_lim).send_counter != duct_noise_seal_counter_max + 1u) {
        fprintf(stderr, "noise_slot: tp_io counter ceiling check failed\n");
        duct_noise_transport_destroy(t_lim);
        return 1;
    }
    duct_noise_transport_destroy(t_lim);
    return 0;
}

typedef struct {
    uint8_t  slot0_psk[32];
    uint8_t  slot1_psk[48];
    unsigned admit_calls;
    unsigned psk_calls;
    uint8_t  last_psk_slot;
    bool     reject_peer;
} multi_psk_ctx_t;

static bool s_multi_verify_peer(void *ctx, [[maybe_unused]] duct_view_cu8 peer_id)
{
    auto m = (multi_psk_ctx_t *)ctx;
    ++m->admit_calls;
    return !m->reject_peer;
}

static bool s_multi_psk_cb(void *ctx, uint8_t psk_slot, [[maybe_unused]] duct_view_cu8 peer_id,
                           [[maybe_unused]] duct_view_cu8 hello, duct_view_u8 out)
{
    auto m = (multi_psk_ctx_t *)ctx;
    ++m->psk_calls;
    m->last_psk_slot = psk_slot;
    if (psk_slot == 1u && out.size == sizeof m->slot1_psk) {
        memcpy(out.data, m->slot1_psk, sizeof m->slot1_psk);
        return true;
    }
    return false;
}

#define s_tokens_pred(T)                                                                          \
    T(noise_op_ephem, 0u, fl_op_none)                                                             \
    T(noise_op_static, 1u, fl_op_none, noise_pred_lack_rem, 1u)                                   \
    T(noise_op_msg_end, 0u, 0u)                                                                   \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_dh, 0u, 0u) T(noise_op_dh, 0u, 1u)               \
    T(noise_op_dh, 1u, 1u, noise_pred_have_rem, 1u)                                               \
    T(noise_op_msg_end, 0u, 0u)
#define s_tokens_toy_n(T) \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_dh, 0u, 1u) T(noise_op_msg_end, 0u, 0u)
#define s_tokens_diag_ok(T)                                                                       \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_dh, 0u, 1u) T(noise_op_msg_end, 0u, 0u)          \
    T(noise_op_ephem, 0u, fl_op_mix_key) T(noise_op_dh, 0u, 0u) T(noise_op_msg_end, 0u, 0u)
#define s_tokens_bad_flag(T) \
    T(noise_op_static, 1u, fl_op_none) T(noise_op_msg_end, 0u, 0u)
#define s_tokens_defuse(T) \
    T(noise_op_dh, 0u, 1u) T(noise_op_msg_end, 0u, 0u)

static int s_test_predicates_multi_psk_and_rekey(void)
{
    /* 1. Predicated ISA: lack_rem(1) skips sending s(1) when slot 1 has pre_init. */
    DUCT_NOISE_DEFINE_HANDSHAKE(pred_prog, "PredMode", s_tokens_pred);
    uint8_t ipriv[32], ipub[32], rpriv[32], rpub[32];
    if (!s_toy_dh.keygen(s_toy_dh.ctx, (duct_view_u8){ ipriv, sizeof ipriv }, (duct_view_u8){ ipub, sizeof ipub },
                         (duct_view_u8){})
        || !s_toy_dh.keygen(s_toy_dh.ctx, (duct_view_u8){ rpriv, sizeof rpriv }, (duct_view_u8){ rpub, sizeof rpub },
                            (duct_view_u8){}))
        return 1;
    const duct_noise_slot_spec_t slots_known[2] = {
        { .kex = &s_toy_dh, .flags = fl_nslot_none },
        { .kex = &s_toy_dh, .flags = fl_nslot_static | fl_nslot_pre_init | fl_nslot_pre_resp },
    };
    const duct_noise_static_slot_t st_i[1] = {
        { .priv = { ipriv, 32u }, .pub = { ipub, 32u }, .remote_pub = { rpub, 32u } },
    };
    const duct_noise_static_slot_t st_r[1] = {
        { .priv = { rpriv, 32u }, .pub = { rpub, 32u }, .remote_pub = { ipub, 32u } },
    };
    const duct_noise_suite_t su_known = {
        .hash = &s_toy_h32, .aead = &s_toy_aead, .fmt = t_wire_fmt(false, noise_mask_ephemeral),
        .n_slots = 2u, .slots = slots_known, .prog = &pred_prog, .rekey_prog = &pred_prog,
    };
    auto hi_k = duct_noise_hs_create(&su_known, seal_framing_stream, 1u, st_i, 0u, nullptr,
                                     (duct_view_cu8){}, true, (duct_view_cu8){});
    auto hr_k = duct_noise_hs_create(&su_known, seal_framing_stream, 1u, st_r, 0u, nullptr,
                                     (duct_view_cu8){}, false, (duct_view_cu8){});
    if (!hi_k || !hr_k)
        return 1;
    uint8_t m1[256], m2[256], pay[64], rs_out[32];
    size_t l1 = 0u, l2 = 0u, rs_l = 0u, pl = 0u;
    if (!duct_noise_hs_write_step(hi_k, (duct_view_cu8){}, (duct_view_u8){ m1, sizeof m1 }, &l1)
        || l1 != 32u
        || !duct_noise_hs_read_step(hr_k, (duct_view_cu8){ m1, l1 }, nullptr,
                                    (duct_view_u8){ rs_out, sizeof rs_out }, &rs_l,
                                    (duct_view_u8){ pay, sizeof pay }, &pl)
        || !duct_noise_hs_write_step(hr_k, (duct_view_cu8){}, (duct_view_u8){ m2, sizeof m2 }, &l2)
        || !duct_noise_hs_read_step(hi_k, (duct_view_cu8){ m2, l2 }, nullptr,
                                    (duct_view_u8){}, nullptr,
                                    (duct_view_u8){ pay, sizeof pay }, &pl)) {
        fprintf(stderr, "noise_slot: predicated have_rem/lack_rem handshake failed (l1=%zu)\n", l1);
        return 1;
    }
    uint8_t ek1[32], ek2[32];
    if (!duct_noise_hs_exporter(hi_k, (duct_view_u8){ ek1, 32u })
        || !duct_noise_hs_exporter(hr_k, (duct_view_u8){ ek2, 32u })
        || memcmp(ek1, ek2, 32u) != 0)
        return 1;
    duct_noise_hs_destroy(hi_k);
    duct_noise_hs_destroy(hr_k);

    /* 2. Multi-PSK (32B static slot 0 + 48B dynamic slot 1) + admit_peer before psk + responder/simultaneous/chained rekey. */
    static const uint8_t psk_lens[2] = { 32u, 48u };
    static const duct_noise_insn_t multi_xx4_insns[] = {
        duct_noise_op(noise_op_ephem, 0u, fl_op_none),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_ephem, 0u, fl_op_none),
        duct_noise_op(noise_op_dh, 0u, 0u),
        duct_noise_op(noise_op_static, 1u, fl_op_none),
        duct_noise_op(noise_op_dh, 0u, 1u),
        duct_noise_op(noise_op_admit_peer, 2u, 0u),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_static, 1u, fl_op_none),
        duct_noise_op(noise_op_dh, 1u, 0u),
        duct_noise_op(noise_op_psk, 0u, 0u),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_psk, 1u, fl_op_psk_dynamic),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    const duct_noise_prog_t multi_xx4 = {
        .name = "MultiXX4", .n_msgs = 4u, .has_psk = true, .insns = multi_xx4_insns,
    };
    static const duct_noise_insn_t chain_rk_insns[] = {
        duct_noise_op(noise_op_ephem, 0u, fl_op_mix_key),
        duct_noise_op(noise_op_static, 1u, fl_op_none),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_ephem, 0u, fl_op_mix_key),
        duct_noise_op(noise_op_dh, 0u, 0u),
        duct_noise_op(noise_op_static, 1u, fl_op_none),
        duct_noise_op(noise_op_dh, 1u, 0u),
        duct_noise_op(noise_op_dh, 0u, 1u),
        duct_noise_op(noise_op_dh, 1u, 1u),
        duct_noise_op(noise_op_psk, 1u, 0u),
        duct_noise_op(noise_op_msg_end, 0u, 0u),
        duct_noise_op(noise_op_pat_end, 0u, 0u),
    };
    const duct_noise_prog_t chain_rk = {
        .name = "ChainIK", .n_msgs = 2u, .has_psk = true, .insns = chain_rk_insns,
    };
    const duct_noise_slot_spec_t mslots[2] = {
        { .kex = &s_toy_dh, .flags = fl_nslot_none },
        { .kex = &s_toy_dh, .flags = fl_nslot_static },
    };
    const duct_noise_suite_t msu = {
        .hash = &s_toy_h64, .aead = &s_toy_aead,
        .n_psk_slots = 2u, .psk_lens = psk_lens,
        .rekey_flags = fl_rekey_responder_ok | fl_rekey_chain_exporter,
        .n_slots = 2u, .slots = mslots,
        .prog = &multi_xx4, .rekey_prog = &chain_rk,
        .fmt = t_wire_fmt(false, noise_mask_ephemeral),
    };
    duct_seal_engine_vtbl_t vt = {};
    if (!t_vtbl_for_suite(&vt, &msu, seal_framing_stream, 2048u)) {
        fprintf(stderr, "noise_slot: multi-PSK vtbl failed\n");
        return 1;
    }

    multi_psk_ctx_t mctx = { .reject_peer = true };
    memset(mctx.slot0_psk, 0x22, sizeof mctx.slot0_psk);
    memset(mctx.slot1_psk, 0x44, sizeof mctx.slot1_psk);
    const duct_view_cu8 ips[2] = {
        { mctx.slot0_psk, sizeof mctx.slot0_psk },
        { mctx.slot1_psk, sizeof mctx.slot1_psk },
    };
    const duct_view_cu8 rps[1] = { { mctx.slot0_psk, sizeof mctx.slot0_psk } };
    const duct_noise_static_slot_t mi_s[1] = { { .priv = { ipriv, 32u }, .pub = { ipub, 32u } } };
    const duct_noise_static_slot_t mr_s[1] = { { .priv = { rpriv, 32u }, .pub = { rpub, 32u } } };
    duct_noise_cfg_t icfg = {
        .suite = msu, .n_static_slots = 1u, .static_slots = mi_s,
        .n_psks = 2u, .psks = ips, .verify_peer = s_multi_verify_peer, .verify_ctx = &mctx,
    };
    duct_noise_cfg_t rcfg = {
        .suite = msu, .n_static_slots = 1u, .static_slots = mr_s,
        .n_psks = 1u, .psks = rps, .peer_psk = s_multi_psk_cb, .verify_ctx = &mctx,
    };

    /* Verify explicit admit_peer rejects on msg 1 (step 1) BEFORE dynamic slot-1 peer_psk runs. */
    auto ei_bad = vt.create(&vt, &icfg, seal_role_initiator);
    auto er_bad = vt.create(&vt, &rcfg, seal_role_responder);
    mem_sink_t si = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit } };
    mem_sink_t sr = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit } };
    vt.start(ei_bad, &si.base);
    if (vt.unseal(er_bad, (duct_view_u8){ si.pkts[0], si.pkt_len[0] }, &sr.base) != rc_ok
        || vt.unseal(ei_bad, (duct_view_u8){ sr.pkts[0], sr.pkt_len[0] }, &si.base) == rc_ok
        || mctx.admit_calls != 1u || mctx.psk_calls != 0u) {
        fprintf(stderr, "noise_slot: admit_peer failed to reject before peer_psk\n");
        return 1;
    }
    vt.destroy(ei_bad);
    vt.destroy(er_bad);

    /* Full 4-msg handshake with multi-PSK. */
    mctx.reject_peer = false;
    mctx.admit_calls = 0u;
    auto ei = vt.create(&vt, &icfg, seal_role_initiator);
    auto er = vt.create(&vt, &rcfg, seal_role_responder);
    si = (mem_sink_t){ .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit } };
    sr = (mem_sink_t){ .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit } };
    vt.start(ei, &si.base);
    if (vt.unseal(er, (duct_view_u8){ si.pkts[0], si.pkt_len[0] }, &sr.base) != rc_ok) return 1;
    si.n_pkts = 0u;
    if (vt.unseal(ei, (duct_view_u8){ sr.pkts[0], sr.pkt_len[0] }, &si.base) != rc_ok) return 1;
    sr.n_pkts = 0u;
    if (vt.unseal(er, (duct_view_u8){ si.pkts[0], si.pkt_len[0] }, &sr.base) != rc_ok) return 1;
    si.n_pkts = 0u;
    if (vt.unseal(ei, (duct_view_u8){ sr.pkts[0], sr.pkt_len[0] }, &si.base) != rc_ok) return 1;
    if (mctx.psk_calls != 1u || mctx.last_psk_slot != 1u) {
        fprintf(stderr, "noise_slot: expected dynamic slot-1 peer_psk call\n");
        return 1;
    }

    /* Responder-initiated rekey using chained exporter into last PSK slot. */
    si.n_pkts = 0u; sr.n_pkts = 0u;
    if (vt.rekey(er, &sr.base) != rc_ok || sr.n_pkts != 1u) {
        fprintf(stderr, "noise_slot: responder-initiated rekey failed to emit\n");
        return 1;
    }
    if (vt.unseal(ei, (duct_view_u8){ sr.pkts[0], sr.pkt_len[0] }, &si.base) != rc_ok || si.n_pkts != 1u
        || vt.unseal(er, (duct_view_u8){ si.pkts[0], si.pkt_len[0] }, &sr.base) != rc_ok) {
        fprintf(stderr, "noise_slot: responder rekey exchange failed\n");
        return 1;
    }
    /* Responder in key_pending sends under prev while initiator sends under fresh and promotes responder. */
    static uint8_t d1[] = "resp-pending", d2[] = "init-fresh";
    uint8_t pdu[256];
    size_t sl1 = vt.seal_size(er, sizeof d1);
    vt.seal(er, &(duct_view_u8){ d1, sizeof d1 }, 1u, (duct_view_u8){ pdu, sl1 });
    if (vt.unseal(ei, (duct_view_u8){ pdu, sl1 }, &si.base) != rc_ok || si.rx_len != sizeof d1)
        return 1;
    size_t sl2 = vt.seal_size(ei, sizeof d2);
    vt.seal(ei, &(duct_view_u8){ d2, sizeof d2 }, 1u, (duct_view_u8){ pdu, sl2 });
    if (vt.unseal(er, (duct_view_u8){ pdu, sl2 }, &sr.base) != rc_ok || sr.rx_len != sizeof d2)
        return 1;

    /* Simultaneous rekey + spoof immunity + second chained epoch rotation. */
    si.n_pkts = 0u; sr.n_pkts = 0u;
    if (vt.rekey(ei, &si.base) != rc_ok || vt.rekey(er, &sr.base) != rc_ok
        || si.n_pkts != 1u || sr.n_pkts != 1u)
        return 1;
    uint8_t spoof[32] = { 0u, 16u, 0xFFu };
    if (vt.unseal(er, (duct_view_u8){ spoof, sizeof spoof }, &sr.base) == rc_ok)
        return 1;
    mem_sink_t sr2 = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit } };
    if (vt.unseal(ei, (duct_view_u8){ sr.pkts[0], sr.pkt_len[0] }, &si.base) == rc_ok) {
        fprintf(stderr, "noise_slot: initiator should reject colliding responder msg1\n");
        return 1;
    }
    if (vt.unseal(er, (duct_view_u8){ si.pkts[0], si.pkt_len[0] }, &sr2.base) != rc_ok || sr2.n_pkts != 1u) {
        fprintf(stderr, "noise_slot: responder failed to yield in simultaneous rekey\n");
        return 1;
    }
    if (vt.unseal(ei, (duct_view_u8){ sr2.pkts[0], sr2.pkt_len[0] }, &si.base) != rc_ok) {
        fprintf(stderr, "noise_slot: initiator failed to settle simultaneous rekey\n");
        return 1;
    }
    uint8_t e1[32], e2[32];
    if (!vt.derive(ei, "epoch2", (duct_view_u8){ e1, sizeof e1 })
        || !vt.derive(er, "epoch2", (duct_view_u8){ e2, sizeof e2 })
        || memcmp(e1, e2, sizeof e1) != 0) {
        fprintf(stderr, "noise_slot: chained exporter epoch mismatch\n");
        return 1;
    }
    vt.destroy(ei);
    vt.destroy(er);
    return 0;
}

static int s_test_one_msg_n_engine(void)
{
    DUCT_NOISE_DEFINE_HANDSHAKE(n_prog, "ToyN", s_tokens_toy_n);

    const duct_noise_slot_spec_t slots[2] = {
        duct_noise_slot_kex(&s_toy_dh, fl_nslot_none),
        duct_noise_slot_kex(&s_toy_dh, fl_nslot_static | fl_nslot_pre_resp),
    };
    const duct_noise_suite_t su = {
        .hash    = &s_toy_h32,
        .aead    = &s_toy_aead,
        .fmt     = { .hs_codec = duct_noise_hs_len2_be(), .tp_codec = duct_noise_tp_len2_be_ctr8() },
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 2u,
        .slots   = slots,
        .prog    = &n_prog,
        .rekey_prog = t_rekey_psk2(),
    };

    duct_seal_engine_vtbl_t vt = {};
    if (!t_vtbl_for_suite(&vt, &su, seal_framing_stream, 0u, 0u)) {
        fprintf(stderr, "noise_slot: 1-msg vtbl_for_suite failed\n");
        return 1;
    }

    uint8_t rpriv[32], rpub[32];
    if (!s_toy_dh_keygen(nullptr, (duct_view_u8){ rpriv, sizeof rpriv },
                         (duct_view_u8){ rpub, sizeof rpub }, (duct_view_u8){}))
        return 1;
    const duct_noise_static_slot_t islot = { .remote_pub = { rpub, sizeof rpub } };
    const duct_noise_static_slot_t rslot = { .priv = { rpriv, sizeof rpriv }, .pub = { rpub, sizeof rpub } };

    duct_noise_cfg_t icfg = { .suite = su, .n_static_slots = 1u, .static_slots = &islot, .psk = t_noise_psk() };
    duct_noise_cfg_t rcfg = { .suite = su, .n_static_slots = 1u, .static_slots = &rslot, .psk = t_noise_psk() };
    auto ei = vt.create(&vt, &icfg, seal_role_initiator);
    auto er = vt.create(&vt, &rcfg, seal_role_responder);
    if (!ei || !er) {
        fprintf(stderr, "noise_slot: 1-msg create failed ei=%p er=%p\n", (void *)ei, (void *)er);
        vt.destroy(ei);
        vt.destroy(er);
        return 1;
    }

    mem_sink_t si = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit } };
    mem_sink_t sr = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve, .commit = s_rx_commit } };
    vt.start(ei, &si.base);
    if (si.n_pkts != 1u || vt.seal_size(ei, 8u) == 0u) {
        fprintf(stderr, "noise_slot: 1-msg start failed n_pkts=%u seal_sz=%zu\n", si.n_pkts, vt.seal_size(ei, 8u));
        vt.destroy(ei);
        vt.destroy(er);
        return 1;
    }
    duct_result_t ur = vt.unseal(er, (duct_view_u8){ si.pkts[0], si.pkt_len[0] }, &sr.base);
    if (ur != rc_ok || sr.n_pkts != 0u || vt.seal_size(er, 8u) == 0u) {
        fprintf(stderr, "noise_slot: 1-msg resp unseal failed ur=%d n_pkts=%u seal_sz=%zu\n",
                (int)ur, sr.n_pkts, vt.seal_size(er, 8u));
        vt.destroy(ei);
        vt.destroy(er);
        return 1;
    }

    uint8_t m_ir[] = "1-msg-i-to-r", m_ri[] = "1-msg-r-to-i", pdu[256];
    size_t sl1 = vt.seal_size(ei, sizeof m_ir);
    vt.seal(ei, &(duct_view_u8){ m_ir, sizeof m_ir }, 1u, (duct_view_u8){ pdu, sl1 });
    if (vt.unseal(er, (duct_view_u8){ pdu, sl1 }, &sr.base) != rc_ok
        || sr.rx_len != sizeof m_ir || memcmp(sr.rx, m_ir, sizeof m_ir) != 0) {
        fprintf(stderr, "noise_slot: 1-msg tp i->r failed sl1=%zu rx_len=%zu\n", sl1, sr.rx_len);
        vt.destroy(ei);
        vt.destroy(er);
        return 1;
    }

    size_t sl2 = vt.seal_size(er, sizeof m_ri);
    vt.seal(er, &(duct_view_u8){ m_ri, sizeof m_ri }, 1u, (duct_view_u8){ pdu, sl2 });
    if (vt.unseal(ei, (duct_view_u8){ pdu, sl2 }, &si.base) != rc_ok
        || si.rx_len != sizeof m_ri || memcmp(si.rx, m_ri, sizeof m_ri) != 0) {
        fprintf(stderr, "noise_slot: 1-msg tp r->i failed sl2=%zu rx_len=%zu\n", sl2, si.rx_len);
        vt.destroy(ei);
        vt.destroy(er);
        return 1;
    }

    /* The suite's rekey is its own two-message program, not the one-message
     * handshake: the initiator opens it, each end answers once, and both carry
     * under the keys it left. */
    si.n_pkts = 0u;
    sr.n_pkts = 0u;
    duct_result_t rki = vt.rekey(ei, &si.base);
    if (rki != rc_ok || si.n_pkts != 1u
        || vt.unseal(er, (duct_view_u8){ si.pkts[0], si.pkt_len[0] }, &sr.base) != rc_ok
        || sr.n_pkts != 1u
        || vt.unseal(ei, (duct_view_u8){ sr.pkts[0], sr.pkt_len[0] }, &si.base) != rc_ok) {
        fprintf(stderr, "noise_slot: the 1-msg suite's rekey did not complete rki=%d pkts=%u/%u\n",
                (int)rki, si.n_pkts, sr.n_pkts);
        vt.destroy(ei);
        vt.destroy(er);
        return 1;
    }
    sl1 = vt.seal_size(ei, sizeof m_ir);
    vt.seal(ei, &(duct_view_u8){ m_ir, sizeof m_ir }, 1u, (duct_view_u8){ pdu, sl1 });
    sl2 = vt.seal_size(er, sizeof m_ri);
    vt.seal(er, &(duct_view_u8){ m_ri, sizeof m_ri }, 1u, (duct_view_u8){ pdu + sl1, sl2 });
    if (vt.unseal(er, (duct_view_u8){ pdu, sl1 }, &sr.base) != rc_ok
        || sr.rx_len != sizeof m_ir || memcmp(sr.rx, m_ir, sizeof m_ir) != 0
        || vt.unseal(ei, (duct_view_u8){ pdu + sl1, sl2 }, &si.base) != rc_ok
        || si.rx_len != sizeof m_ri || memcmp(si.rx, m_ri, sizeof m_ri) != 0) {
        fprintf(stderr, "noise_slot: 1-msg tp after rekey failed\n");
        vt.destroy(ei);
        vt.destroy(er);
        return 1;
    }

    vt.destroy(ei);
    vt.destroy(er);
    return 0;
}

static int s_test_suite_check_diag(void)
{
    DUCT_NOISE_DEFINE_HANDSHAKE(ok_prog, "DiagOK", s_tokens_diag_ok);

    const duct_noise_slot_spec_t ok_slots[2] = {
        duct_noise_slot_kex(&s_toy_dh, fl_nslot_none),
        duct_noise_slot_kex(&s_toy_dh, fl_nslot_static | fl_nslot_pre_resp),
    };
    const duct_noise_suite_t ok_su = {
        .hash = &s_toy_h32, .aead = &s_toy_aead,
        .fmt = { .hs_codec = duct_noise_hs_len2_be(), .tp_codec = duct_noise_tp_len2_be_ctr8() },
        .n_slots = 2u, .slots = ok_slots, .prog = &ok_prog, .rekey_prog = &ok_prog,
    };
    duct_noise_diag_t diag = {};
    if (!duct_noise_suite_check(&ok_su, seal_framing_stream, &diag)
        || diag.code != rc_ok || diag.slot != -1 || diag.step != -1 || diag.reason != nullptr) {
        fprintf(stderr, "noise_slot: diag case 0 failed code=%d slot=%d step=%d reason=%s\n",
                (int)diag.code, diag.slot, diag.step, diag.reason ? diag.reason : "null");
        return 1;
    }

    /* 1. Slot-flag violation: static op on slot 1 without fl_nslot_static. */
    DUCT_NOISE_DEFINE_HANDSHAKE(bad_flag_prog, "BadFlag", s_tokens_bad_flag);
    const duct_noise_slot_spec_t nostat_slots[2] = {
        duct_noise_slot_kex(&s_toy_dh, fl_nslot_none),
        duct_noise_slot_kex(&s_toy_dh, fl_nslot_none),
    };
    const duct_noise_suite_t bad_flag_su = {
        .hash = &s_toy_h32, .aead = &s_toy_aead,
        .fmt = { .hs_codec = duct_noise_hs_len2_be(), .tp_codec = duct_noise_tp_len2_be_ctr8() },
        .n_slots = 2u, .slots = nostat_slots, .prog = &bad_flag_prog, .rekey_prog = &ok_prog,
    };
    if (duct_noise_suite_check(&bad_flag_su, seal_framing_stream, &diag)
        || diag.code != rc_invalid_arg || diag.slot != 1 || diag.step != 0 || diag.insn != 0u
        || !diag.reason) {
        fprintf(stderr, "noise_slot: diag case 1 got code=%d slot=%d step=%d insn=%u reason=%s\n",
                (int)diag.code, diag.slot, diag.step, diag.insn, diag.reason ? diag.reason : "null");
        return 1;
    }

    /* 2. Def-use violation: dh(0, 1) before ephem(0) initializes slot 0. */
    DUCT_NOISE_DEFINE_HANDSHAKE(defuse_prog, "DefUse", s_tokens_defuse);
    const duct_noise_suite_t defuse_su = {
        .hash = &s_toy_h32, .aead = &s_toy_aead,
        .fmt = { .hs_codec = duct_noise_hs_len2_be(), .tp_codec = duct_noise_tp_len2_be_ctr8() },
        .n_slots = 2u, .slots = ok_slots, .prog = &defuse_prog, .rekey_prog = &ok_prog,
    };
    if (duct_noise_suite_check(&defuse_su, seal_framing_stream, &diag)
        || diag.code != rc_invalid_arg || diag.slot != 0 || diag.step != 0 || diag.insn != 0u
        || !diag.reason) {
        fprintf(stderr, "noise_slot: diag case 2 got code=%d slot=%d step=%d insn=%u reason=%s\n",
                (int)diag.code, diag.slot, diag.step, diag.insn, diag.reason ? diag.reason : "null");
        return 1;
    }

    /* 3. AEAD key_len > hash->hash_len. */
    duct_crypto_aead_t big_aead = s_toy_aead;
    big_aead.key_len = 64u;
    const duct_noise_suite_t keylen_su = {
        .hash = &s_toy_h32, .aead = &big_aead,
        .n_slots = 2u, .slots = ok_slots, .prog = &ok_prog,
    };
    if (duct_noise_suite_check(&keylen_su, seal_framing_stream, &diag)
        || diag.code != rc_invalid_arg || diag.slot != -1 || diag.step != -1 || !diag.reason) {
        fprintf(stderr, "noise_slot: diag case 3 got code=%d slot=%d step=%d reason=%s\n",
                (int)diag.code, diag.slot, diag.step, diag.reason ? diag.reason : "null");
        return 1;
    }

    /* 4. Datagram framing with stream-only codecs. */
    if (duct_noise_suite_check(&ok_su, seal_framing_datagram, &diag)
        || diag.code != rc_invalid_arg || diag.slot != -1 || !diag.reason) {
        fprintf(stderr, "noise_slot: diag case 4 got code=%d slot=%d step=%d reason=%s\n",
                (int)diag.code, diag.slot, diag.step, diag.reason ? diag.reason : "null");
        return 1;
    }

    return 0;
}

#undef s_tokens_pred
#undef s_tokens_toy_n
#undef s_tokens_diag_ok
#undef s_tokens_bad_flag
#undef s_tokens_defuse

int main(void)
{
#if DUCT_TEST_WITH_OPENSSL
    t_noise_suites_init();
#endif
    if (s_test_ikhfspsk2_masks_e_and_e1(&s_toy_h32, &s_toy_aead, &s_toy_dh) != 0)
        return 1;
    if (s_test_multi_slot_hybrid(&s_toy_h32, &s_toy_aead, &s_toy_dh) != 0)
        return 1;
    if (s_test_extended_psk_and_asym(&s_toy_h64) != 0)
        return 1;
    if (s_test_mask_key_follows_psk_slot() != 0)
        return 1;
    if (s_test_negative_validation() != 0)
        return 1;
    if (s_test_vtbl_overloads() != 0)
        return 1;
    if (s_test_custom_codecs_and_generic() != 0)
        return 1;
    if (s_test_predicates_multi_psk_and_rekey() != 0)
        return 1;
    if (s_test_one_msg_n_engine() != 0)
        return 1;
    if (s_test_suite_check_diag() != 0)
        return 1;

#if DUCT_TEST_WITH_OPENSSL
    auto ossl_h = duct_crypto_hash_ossl_blake2s();
    auto ossl_h64 = duct_crypto_hash_ossl_sha512();
    auto ossl_a = duct_crypto_aead_ossl_chachapoly();
    auto ossl_k = duct_crypto_kex_ossl_x25519();
    if (!ossl_h || !ossl_h64 || !ossl_a || !ossl_k)
        return 1;
    if (s_test_ikhfspsk2_masks_e_and_e1(ossl_h, ossl_a, ossl_k) != 0)
        return 1;
    if (s_test_multi_slot_hybrid(ossl_h, ossl_a, ossl_k) != 0)
        return 1;
    if (s_test_extended_psk_and_asym(ossl_h64) != 0)
        return 1;
#endif

    printf("noise_slot: OK (e+e1 mask, 4-slot hybrid stream+dgram+rekey, 48B psk/wire_key/dyn, asym, validation, overloads)\n");
    return 0;
}
