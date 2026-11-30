/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#include "duct_noise.h"
#include "duct_noise_internal.h"
#include "duct_seal_mux.h"
#include "duct_crypto.h"
#include "duct_hash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noise_test_suites.h"

typedef struct {
    duct_unseal_ctx_t base;
    uint8_t           pkts[32][1500];
    size_t            pkt_len[32];
    unsigned          n_pkts;
    uint8_t           rx[4096];
    size_t            rx_len;
} frag_sink_t;

static bool s_sink_append(duct_unseal_ctx_t *ctx, duct_view_u8 pdu)
{
    auto s = DUCT_CAST(frag_sink_t, base, ctx);
    if (s->n_pkts >= 32u || pdu.size > sizeof s->pkts[0])
        return false;
    memcpy(s->pkts[s->n_pkts], pdu.data, pdu.size);
    s->pkt_len[s->n_pkts] = pdu.size;
    ++s->n_pkts;
    return true;
}

static void *s_rx_reserve(duct_unseal_ctx_t *ctx, size_t *out_cap)
{
    auto s = DUCT_CAST(frag_sink_t, base, ctx);
    *out_cap = sizeof s->rx;
    return s->rx;
}

static bool s_rx_commit(duct_unseal_ctx_t *ctx, size_t len)
{
    auto s = DUCT_CAST(frag_sink_t, base, ctx);
    if (len > sizeof s->rx)
        return false;
    s->rx_len = len;
    return true;
}

static uint32_t s_prng_state = 0x51a9d317u;
static uint8_t s_next_byte(void)
{
    uint32_t x = s_prng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    s_prng_state = x;
    return (uint8_t)(x >> 16);
}

typedef struct {
    uint8_t key[32];
} toy_aead_ctx_t;

static bool toy_aead_init([[maybe_unused]] void *prov, void *ctx, duct_view_cu8 key,
                          [[maybe_unused]] duct_aead_dir_t dir)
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

static void toy_keystream(const uint8_t key[static 32], const uint8_t nonce[static 12],
                          size_t n, uint8_t *out)
{
    const duct_crypto_hash_t *h = duct_crypto_hash_sha256_builtin();
    uint8_t block[32], in[48];
    memcpy(in, key, 32u);
    memcpy(in + 32u, nonce, 12u);
    for (uint32_t ctr = 0u, off = 0u; off < n; ++ctr) {
        duct_store_be32(in + 44u, ctr);
        duct_discard h->hash(nullptr, (duct_view_cu8){ in, sizeof in }, (duct_view_u8){ block, sizeof block });
        size_t take = n - off < 32u ? n - off : 32u;
        memcpy(out + off, block, take);
        off += (uint32_t)take;
    }
}

static void toy_tag(const uint8_t key[static 32], const uint8_t nonce[static 12],
                    duct_view_cu8 ad, const uint8_t *ct, size_t len, uint8_t out_tag[static 16])
{
    const duct_crypto_hash_t *h = duct_crypto_hash_sha256_builtin();
    uint8_t digest[32];
    size_t tot = 12u + ad.size + len;
    uint8_t *buf = malloc(tot);
    memcpy(buf, nonce, 12u);
    if (ad.size)
        memcpy(buf + 12u, ad.data, ad.size);
    if (len)
        memcpy(buf + 12u + ad.size, ct, len);
    duct_discard h->hmac(nullptr, (duct_view_cu8){ key, 32u }, (duct_view_cu8){ buf, tot },
                         (duct_view_u8){ digest, sizeof digest });
    memcpy(out_tag, digest, 16u);
    free(buf);
}

static bool toy_aead_seal([[maybe_unused]] void *prov, void *ctx, duct_view_cu8 nonce,
                          duct_view_cu8 ad, const duct_view_u8 *spans, size_t n_spans,
                          duct_view_u8 out_ct_and_tag)
{
    if (!ctx || !nonce.data || nonce.size < 12u || (!spans && n_spans > 0u) || !out_ct_and_tag.data)
        return false;
    const uint8_t *k = ((const toy_aead_ctx_t *)ctx)->key;
    size_t total = 0u;
    for (size_t i = 0u; i < n_spans; ++i)
        total += spans[i].size;
    if (out_ct_and_tag.size < total + 16u)
        return false;
    uint8_t *ks = total ? malloc(total) : nullptr;
    if (total)
        toy_keystream(k, nonce.data, total, ks);
    size_t off = 0u;
    for (size_t i = 0u; i < n_spans; ++i) {
        const uint8_t *p = spans[i].data;
        for (size_t j = 0u; j < spans[i].size; ++j)
            out_ct_and_tag.data[off + j] = p[j] ^ ks[off + j];
        off += spans[i].size;
    }
    toy_tag(k, nonce.data, ad, out_ct_and_tag.data, total, out_ct_and_tag.data + total);
    free(ks);
    return true;
}

static bool toy_aead_open([[maybe_unused]] void *prov, void *ctx, duct_view_cu8 nonce,
                          duct_view_cu8 ad, duct_view_cu8 ct_and_tag, duct_view_u8 out_pt)
{
    if (!ctx || !nonce.data || nonce.size < 12u || ct_and_tag.size < 16u)
        return false;
    const uint8_t *k = ((const toy_aead_ctx_t *)ctx)->key;
    size_t pt_len = ct_and_tag.size - 16u;
    if (pt_len && (!out_pt.data || out_pt.size < pt_len))
        return false;
    uint8_t want[16];
    toy_tag(k, nonce.data, ad, ct_and_tag.data, pt_len, want);
    if (!duct_ct_equal(want, (const uint8_t *)ct_and_tag.data + pt_len, 16u))
        return false;
    if (pt_len) {
        uint8_t *ks = malloc(pt_len);
        toy_keystream(k, nonce.data, pt_len, ks);
        for (size_t i = 0u; i < pt_len; ++i)
            out_pt.data[i] = ((const uint8_t *)ct_and_tag.data)[i] ^ ks[i];
        free(ks);
    }
    return true;
}

static const duct_crypto_aead_t s_toy_aead = {
    .seal = toy_aead_seal, .open = toy_aead_open, .ctx_size = sizeof(toy_aead_ctx_t),
    .key_len = 32u, .nonce_len = 12u, .tag_len = 16u, .nonce_fmt = nonce_le64_tail,
    .init = toy_aead_init, .fini = toy_aead_fini, .name = "ToyAEAD",
};

/* Deterministic large KEM provider (priv=2400, pub=1184, ct=1088, ss=32) for MTU frag & large-key paths. */
enum {
    lk_priv_len = 2400u,
    lk_pub_len  = 1184u,
    lk_ct_len   = 1088u,
    lk_ss_len   = 32u,
};

static bool s_lk_from_priv([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                           duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < lk_priv_len || !pub.data || pub.size < lk_pub_len
        || (wpub.data && wpub.size < lk_pub_len))
        return false;
    const duct_crypto_hash_t *h = duct_crypto_hash_sha256_builtin();
    uint8_t tag[32], in[36];
    /* Expand digest of priv across wire_pub_len so wrong priv fails decap. */
    duct_discard h->hash(nullptr, (duct_view_cu8){ priv.data, lk_priv_len }, (duct_view_u8){ tag, sizeof tag });
    memcpy(in, tag, 32u);
    for (uint32_t off = 0u, ctr = 0u; off < lk_pub_len; ++ctr) {
        duct_store_be32(in + 32u, ctr);
        uint8_t blk[32];
        duct_discard h->hash(nullptr, (duct_view_cu8){ in, sizeof in }, (duct_view_u8){ blk, sizeof blk });
        size_t take = lk_pub_len - off < 32u ? lk_pub_len - off : 32u;
        memcpy(pub.data + off, blk, take);
        off += (uint32_t)take;
    }
    if (wpub.data)
        memcpy(wpub.data, pub.data, lk_pub_len);
    return true;
}

static bool s_lk_keygen(void *ctx, duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < lk_priv_len)
        return false;
    for (size_t i = 0u; i < lk_priv_len; ++i)
        priv.data[i] = s_next_byte();
    return s_lk_from_priv(ctx, (duct_view_cu8){ priv.data, lk_priv_len }, pub, wpub);
}

static bool s_lk_encap([[maybe_unused]] void *ctx, duct_view_cu8 peer_wp,
                       duct_view_u8 out_ct, duct_view_u8 out_ss)
{
    if (!peer_wp.data || peer_wp.size < lk_pub_len || !out_ct.data || out_ct.size < lk_ct_len
        || !out_ss.data || out_ss.size < lk_ss_len)
        return false;
    for (size_t i = 0u; i < lk_ct_len; ++i)
        out_ct.data[i] = s_next_byte();
    const duct_crypto_hash_t *h = duct_crypto_hash_sha256_builtin();
    return h->hmac(nullptr, (duct_view_cu8){ out_ct.data, 32u },
                   (duct_view_cu8){ peer_wp.data, lk_pub_len },
                   (duct_view_u8){ out_ss.data, lk_ss_len });
}

static bool s_lk_decap([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                       duct_view_cu8 ct, duct_view_u8 out_ss)
{
    if (!ct.data || ct.size < 32u || !out_ss.data || out_ss.size < lk_ss_len)
        return false;
    uint8_t pub[lk_pub_len], wpub[lk_pub_len];
    if (!s_lk_from_priv(nullptr, priv, (duct_view_u8){ pub, sizeof pub }, (duct_view_u8){ wpub, sizeof wpub }))
        return false;
    const duct_crypto_hash_t *h = duct_crypto_hash_sha256_builtin();
    return h->hmac(nullptr, (duct_view_cu8){ ct.data, 32u },
                   (duct_view_cu8){ wpub, lk_pub_len },
                   (duct_view_u8){ out_ss.data, lk_ss_len });
}

static const duct_crypto_kex_t s_large_kem = {
    .name = "LargeKEM", .kind = kex_kem, .ss_len = lk_ss_len,
    .priv_len = lk_priv_len, .pub_len = lk_pub_len,
    .wire_pub_len = lk_pub_len, .ct_len = lk_ct_len,
    .keygen = s_lk_keygen, .from_priv = s_lk_from_priv,
    .encap = s_lk_encap, .decap = s_lk_decap,
};

static bool s_policy_admit(void *ctx, duct_view_cu8 peer_pub)
{
    const bool *allow = (const bool *)ctx;
    return allow && *allow && peer_pub.size == lk_pub_len;
}

static int s_test_resolve_and_mask(void)
{
    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();

    /* Stage A: resolve succeeds for pure-KEM IKkempsk2 slots, rejects mismatched DH slot. */
    static const duct_noise_slot_spec_t kem_slots[2] = {
        { .kex = &s_large_kem, .flags = fl_nslot_none },
        { .kex = &s_large_kem, .flags = fl_nslot_static | fl_nslot_pre_resp },
    };
    duct_noise_suite_t valid = {
        .prog = t_prog_kem(), .rekey_prog = t_prog_kem(),
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 2u, .slots = kem_slots,
        .hash = sha, .aead = &s_toy_aead,
        .fmt = { .hs_codec = duct_noise_hs_dgram_frag(), .tp_codec = duct_noise_tp_dgram_ctr4(),
                 .mask_mode = noise_mask_ephemeral },
    };
    duct_noise_suite_res_t res = {};
    if (!duct_noise_suite_resolve(&valid, seal_framing_datagram, &res)) {
        fprintf(stderr, "resolve failed for valid pure-KEM suite\n");
        return 1;
    }
    if (res.n_slots != 2u
        || duct_noise_res_slot_kex(&res, 0u) != &s_large_kem
        || duct_noise_res_slot_kex(&res, 1u) != &s_large_kem
        || !res.rekey.name || strcmp(res.rekey.name, t_prog_kem()->name) != 0) {
        fprintf(stderr, "resolve returned unexpected slots or rekey program\n");
        return 1;
    }

    static const duct_noise_slot_spec_t bad_slots[1] = {
        { .kex = &s_large_kem, .flags = fl_nslot_static | fl_nslot_pre_resp },
    };
    duct_noise_suite_t bad_no_kem = {
        .prog = t_prog_kem(), .rekey_prog = t_prog_kem(),
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .fmt = t_wire_fmt(true, noise_mask_ephemeral),
        .n_slots = 1u, .slots = bad_slots,
        .hash = sha, .aead = &s_toy_aead,
    };
    if (duct_noise_suite_resolve(&bad_no_kem, seal_framing_datagram, &res)) {
        fprintf(stderr, "resolve should fail when IKkempsk2 lacks slot 0\n");
        return 1;
    }

    /* Explicit rekey_prog must be 2-msg mutually authenticated (pre_resp + static/skem). */
    duct_noise_suite_t bad_rekey_nn = valid;
    bad_rekey_nn.rekey_prog = t_prog_nn();
    if (duct_noise_suite_resolve(&bad_rekey_nn, seal_framing_datagram, &res)) {
        fprintf(stderr, "resolve should reject unauthenticated rekey_prog\n");
        return 1;
    }

    /* Ephemeral mask requires hash_len >= 32 (mask_key capacity). */
    duct_crypto_hash_t short_sha = *sha;
    short_sha.hash_len = 20u;
    duct_noise_suite_t bad_short_hash = valid;
    bad_short_hash.hash = &short_sha;
    if (duct_noise_suite_resolve(&bad_short_hash, seal_framing_datagram, &res)) {
        fprintf(stderr, "resolve should reject noise_mask_ephemeral with hash_len < 32\n");
        return 1;
    }

    /* Stream mask > hash_len (1184 bytes HMAC-CTR). */
    uint8_t mkey[32]; memset(mkey, 0x71, sizeof mkey);
    uint8_t tag[16];  memset(tag, 0x33, sizeof tag);
    uint8_t m1[lk_pub_len], m2[lk_pub_len];
    if (!duct_noise_ephemeral_mask(sha, (duct_view_cu8){ mkey, sizeof mkey }, 1u,
                                        (duct_view_cu8){ tag, sizeof tag }, sizeof m1, m1)
        || !duct_noise_ephemeral_mask(sha, (duct_view_cu8){ mkey, sizeof mkey }, 1u,
                                           (duct_view_cu8){ tag, sizeof tag }, sizeof m2, m2)) {
        fprintf(stderr, "ephemeral_mask > hash_len failed\n");
        return 1;
    }
    if (memcmp(m1, m2, sizeof m1) != 0 || memcmp(m1, m1 + 32u, 32u) == 0) {
        fprintf(stderr, "ephemeral_mask CTR output invalid\n");
        return 1;
    }

    /* Direct hs handshake + rollback check for tok_skem. */
    uint8_t i_priv[lk_priv_len], i_pub[lk_pub_len], i_wp[lk_pub_len];
    uint8_t r_priv[lk_priv_len], r_pub[lk_pub_len], r_wp[lk_pub_len];
    uint8_t wrong_priv[lk_priv_len], wrong_pub[lk_pub_len], wrong_wp[lk_pub_len];
    s_lk_keygen(nullptr, (duct_view_u8){ i_priv, sizeof i_priv }, (duct_view_u8){ i_pub, sizeof i_pub },
                (duct_view_u8){ i_wp, sizeof i_wp });
    s_lk_keygen(nullptr, (duct_view_u8){ r_priv, sizeof r_priv }, (duct_view_u8){ r_pub, sizeof r_pub },
                (duct_view_u8){ r_wp, sizeof r_wp });
    s_lk_keygen(nullptr, (duct_view_u8){ wrong_priv, sizeof wrong_priv },
                (duct_view_u8){ wrong_pub, sizeof wrong_pub }, (duct_view_u8){ wrong_wp, sizeof wrong_wp });

    uint8_t psk[32]; memset(psk, 0x42, sizeof psk);
    const duct_noise_static_slot_t hs_islot = {
        .priv = { i_priv, lk_priv_len }, .pub = { i_wp, lk_pub_len }, .remote_pub = { r_wp, lk_pub_len },
    };
    const duct_noise_static_slot_t bad_rslot = {
        .priv = { wrong_priv, lk_priv_len }, .pub = { wrong_wp, lk_pub_len },
    };
    const duct_view_cu8 psk_v = { psk, 32u };
    auto hs_i = duct_noise_hs_create(&valid, seal_framing_datagram, 1u, &hs_islot, 1u, &psk_v,
                                     (duct_view_cu8){}, true, (duct_view_cu8){});
    auto hs_r_bad = duct_noise_hs_create(&valid, seal_framing_datagram, 1u, &bad_rslot, 1u, &psk_v,
                                         (duct_view_cu8){}, false, (duct_view_cu8){});
    if (!hs_i || !hs_r_bad) {
        fprintf(stderr, "hs create failed\n");
        return 1;
    }
    uint8_t msg1[4096], rpay[256], rs_out[lk_pub_len];
    size_t m1_len = 0u, rpay_len = 0u, rs_len = 0u;
    uint8_t hi[] = { 'H', 'I' };
    if (!duct_noise_hs_write_step(hs_i, (duct_view_cu8){ hi, sizeof hi },
                                  (duct_view_u8){ msg1, sizeof msg1 }, &m1_len)) {
        fprintf(stderr, "hs_write_step failed\n");
        return 1;
    }
    if (duct_noise_hs_read_step(hs_r_bad, (duct_view_cu8){ msg1, m1_len }, nullptr,
                                (duct_view_u8){ rs_out, sizeof rs_out }, &rs_len,
                                (duct_view_u8){ rpay, sizeof rpay }, &rpay_len)) {
        fprintf(stderr, "wrong static kem key unexpectedly passed read_step\n");
        return 1;
    }
    duct_noise_hs_destroy(hs_r_bad);

    const duct_noise_static_slot_t hs_rslot = {
        .priv = { r_priv, lk_priv_len }, .pub = { r_wp, lk_pub_len },
    };
    auto hs_r = duct_noise_hs_create(&valid, seal_framing_datagram, 1u, &hs_rslot, 1u, &psk_v,
                                     (duct_view_cu8){}, false, (duct_view_cu8){});
    if (!hs_r || !duct_noise_hs_read_step(hs_r, (duct_view_cu8){ msg1, m1_len }, nullptr,
                                          (duct_view_u8){ rs_out, sizeof rs_out }, &rs_len,
                                          (duct_view_u8){ rpay, sizeof rpay }, &rpay_len)
        || rs_len != lk_pub_len || memcmp(rs_out, i_wp, lk_pub_len) != 0
        || rpay_len != 2u || memcmp(rpay, hi, 2u) != 0) {
        fprintf(stderr, "hs_read_step IKkempsk2 msg1 failed\n");
        return 1;
    }
    uint8_t msg2[4096];
    size_t m2_len = 0u;
    if (!duct_noise_hs_write_step(hs_r, (duct_view_cu8){}, (duct_view_u8){ msg2, sizeof msg2 }, &m2_len)
        || !duct_noise_hs_read_step(hs_i, (duct_view_cu8){ msg2, m2_len }, nullptr,
                                    (duct_view_u8){}, nullptr,
                                    (duct_view_u8){ rpay, sizeof rpay }, &rpay_len)) {
        fprintf(stderr, "IKkempsk2 msg2 exchange failed\n");
        return 1;
    }
    duct_noise_transport_t *ti = nullptr, *tr = nullptr;
    if (!duct_noise_hs_split(hs_i, &ti) || !duct_noise_hs_split(hs_r, &tr)) {
        fprintf(stderr, "hs_split failed\n");
        return 1;
    }
    uint8_t ct[256], pt[256];
    uint8_t ok_plain[] = { 'o', 'k' };
    size_t ct_n = duct_noise_transport_seal(ti, &(duct_view_u8){ ok_plain, sizeof ok_plain }, 1u,
                                            (duct_view_u8){ ct, sizeof ct });
    size_t pt_n = 0u;
    if (!ct_n || !duct_noise_transport_unseal(tr, (duct_view_cu8){ ct, ct_n },
                                              (duct_view_u8){ pt, sizeof pt }, &pt_n)
        || pt_n != sizeof ok_plain || memcmp(pt, ok_plain, sizeof ok_plain) != 0) {
        fprintf(stderr, "transport seal/unseal after IKkempsk2 failed\n");
        return 1;
    }
    duct_noise_transport_destroy(ti);
    duct_noise_transport_destroy(tr);
    duct_noise_hs_destroy(hs_i);
    duct_noise_hs_destroy(hs_r);

    /* Policy refusal check for verify_peer on IKkempsk2. */
    duct_noise_suite_t s_def = valid;
    duct_seal_engine_vtbl_t vt;
    if (!t_vtbl_for_suite(&vt, &s_def, seal_framing_datagram, 8192u))
        return 1;
    const duct_noise_static_slot_t islot = {
        .priv       = { i_priv, lk_priv_len },
        .pub        = { i_wp, lk_pub_len },
        .remote_pub = { r_wp, lk_pub_len },
    };
    const duct_noise_static_slot_t rslot = {
        .priv = { r_priv, lk_priv_len },
        .pub  = { r_wp, lk_pub_len },
    };
    duct_noise_cfg_t icfg = {
        .suite          = s_def,
        .n_static_slots = 1u,
        .static_slots   = &islot,
        .psk            = { psk, 32u },
    };
    bool admit_flag = false;
    duct_noise_cfg_t rcfg_deny = {
        .suite          = s_def,
        .n_static_slots = 1u,
        .static_slots   = &rslot,
        .psk            = { psk, 32u },
        .verify_peer    = s_policy_admit,
        .verify_ctx     = &admit_flag,
    };
    auto ei = vt.create(&vt, &icfg, seal_role_initiator);
    auto er = vt.create(&vt, &rcfg_deny, seal_role_responder);
    if (!ei || !er)
        return 1;
    frag_sink_t si = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve,
                                 .commit = s_rx_commit, .opening_ceiling = 1232u } };
    frag_sink_t sr = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve,
                                 .commit = s_rx_commit, .opening_ceiling = 1232u } };
    vt.start(ei, &si.base);
    duct_result_t rc = rc_ok;
    for (unsigned i = 0u; i < si.n_pkts && rc == rc_ok; ++i)
        rc = vt.unseal(er, (duct_view_u8){ si.pkts[i], si.pkt_len[i] }, &sr.base);
    vt.destroy(ei);
    vt.destroy(er);
    if (rc == rc_ok) {
        fprintf(stderr, "verify_peer_ex denial did not reject fragmented handshake\n");
        return 1;
    }
    return 0;
}

static int s_deliver_frags_drop_and_shuffle(const duct_seal_engine_vtbl_t *vt,
                                            duct_seal_engine_t *dst, frag_sink_t *src,
                                            frag_sink_t *dst_sink, int drop_idx)
{
    /* Deliver in reverse + duplicate chunk 0 + optionally drop drop_idx (parity still recovers 1 loss). */
    unsigned n = src->n_pkts;
    if (n < 3u) {
        fprintf(stderr, "expected fragmented output (>= 3 pkts including parity), got %u\n", n);
        return 1;
    }
    /* Duplicate first packet (last when reversed or index 0) to test idempotency. */
    for (int i = (int)n - 1; i >= 0; --i) {
        if (i == drop_idx)
            continue;
        duct_result_t rc = vt->unseal(dst, (duct_view_u8){ src->pkts[i], src->pkt_len[i] }, &dst_sink->base);
        if (rc != rc_ok) {
            fprintf(stderr, "unseal failed on frag %d (drop=%d): %d\n", i, drop_idx, (int)rc);
            return 1;
        }
        /* Duplicate first delivered packet once. */
        if (i == (int)n - 1) {
            rc = vt->unseal(dst, (duct_view_u8){ src->pkts[i], src->pkt_len[i] }, &dst_sink->base);
            if (rc != rc_ok) {
                fprintf(stderr, "duplicate frag rejected: %d\n", (int)rc);
                return 1;
            }
        }
    }
    return 0;
}

static int s_test_dgram_frag_rekey_and_mux(void)
{
    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    uint8_t i_priv[lk_priv_len], i_pub[lk_pub_len], i_wp[lk_pub_len];
    uint8_t r_priv[lk_priv_len], r_pub[lk_pub_len], r_wp[lk_pub_len];
    s_lk_keygen(nullptr, (duct_view_u8){ i_priv, sizeof i_priv },
                (duct_view_u8){ i_pub, sizeof i_pub }, (duct_view_u8){ i_wp, sizeof i_wp });
    s_lk_keygen(nullptr, (duct_view_u8){ r_priv, sizeof r_priv },
                (duct_view_u8){ r_pub, sizeof r_pub }, (duct_view_u8){ r_wp, sizeof r_wp });

    uint8_t psk[32]; memset(psk, 0x55, sizeof psk);
    uint8_t wkey[32]; memset(wkey, 0x99, sizeof wkey);

    static const duct_noise_slot_spec_t kem_slots[2] = {
        { .kex = &s_large_kem, .flags = fl_nslot_none },
        { .kex = &s_large_kem, .flags = fl_nslot_static | fl_nslot_pre_resp },
    };
    duct_noise_suite_t su = {
        .prog = t_prog_kem(),
        .rekey_prog = t_prog_kem(),
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 2u, .slots = kem_slots,
        .hash = sha, .aead = &s_toy_aead,
        .fmt = { .hs_codec = duct_noise_hs_dgram_frag(), .tp_codec = duct_noise_tp_dgram_ctr4(),
                 .mask_mode = noise_mask_ephemeral },
    };

    duct_seal_engine_vtbl_t vt;
    if (!t_vtbl_for_suite(&vt, &su, seal_framing_datagram, 8192u))
        return 1;

    uint8_t hello_bytes[] = "LARGE-KEM-HELLO";
    const duct_noise_static_slot_t islot = {
        .priv       = { i_priv, lk_priv_len },
        .pub        = { i_wp, lk_pub_len },
        .remote_pub = { r_wp, lk_pub_len },
    };
    const duct_noise_static_slot_t rslot = {
        .priv = { r_priv, lk_priv_len },
        .pub  = { r_wp, lk_pub_len },
    };
    duct_noise_cfg_t icfg = {
        .suite          = su,
        .n_static_slots = 1u,
        .static_slots   = &islot,
        .psk            = { psk, 32u },
        .wire_key       = { wkey, 32u },
        .hello          = { hello_bytes, sizeof hello_bytes - 1u },
    };
    duct_noise_cfg_t rcfg = {
        .suite          = su,
        .n_static_slots = 1u,
        .static_slots   = &rslot,
        .psk            = { psk, 32u },
        .wire_key       = { wkey, 32u },
        .hello          = { .size = sizeof hello_bytes - 1u },
    };

    /* Case 1: drop last data chunk (k - 1) on msg1, and drop chunk 0 on msg2, testing both parity recoveries. */
    auto ei = vt.create(&vt, &icfg, seal_role_initiator);
    auto er = vt.create(&vt, &rcfg, seal_role_responder);
    if (!ei || !er)
        return 1;
    frag_sink_t si = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve,
                                 .commit = s_rx_commit, .opening_ceiling = 1232u } };
    frag_sink_t sr = { .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve,
                                 .commit = s_rx_commit, .opening_ceiling = 1232u } };
    vt.start(ei, &si.base);
    if (si.n_pkts < 3u) {
        fprintf(stderr, "msg1 should fragment under ceiling 1232 (got %u pkts)\n", si.n_pkts);
        return 1;
    }
    for (unsigned p = 0u; p < si.n_pkts; ++p)
        if (si.pkt_len[p] > 1232u) {
            fprintf(stderr, "fragment %u exceeded 1232 ceiling: %zu\n", p, si.pkt_len[p]);
            return 1;
        }
    /* Drop last data fragment (si.n_pkts - 2) -> parity is si.n_pkts - 1. */
    if (s_deliver_frags_drop_and_shuffle(&vt, er, &si, &sr, (int)si.n_pkts - 2) != 0)
        return 1;
    /* Deliver duplicate chunk from already-completed msg1 fid: must be absorbed as yield with 0 replies. */
    unsigned before_dup = sr.n_pkts;
    if (vt.unseal(er, (duct_view_u8){ si.pkts[0], si.pkt_len[0] }, &sr.base) != rc_ok
        || sr.n_pkts != before_dup) {
        fprintf(stderr, "late duplicate frag after completion triggered unexpected state\n");
        return 1;
    }
    if (sr.n_pkts < 3u) {
        fprintf(stderr, "msg2 should fragment under ceiling 1232 (got %u pkts)\n", sr.n_pkts);
        return 1;
    }
    si.n_pkts = 0u;
    /* Drop chunk 0 on msg2; parity recovers it. */
    if (s_deliver_frags_drop_and_shuffle(&vt, ei, &sr, &si, 0) != 0)
        return 1;

    /* Exchange confirms + transport application data. */
    for (unsigned p = 0u; p < si.n_pkts; ++p)
        if (vt.unseal(er, (duct_view_u8){ si.pkts[p], si.pkt_len[p] }, &sr.base) != rc_ok)
            return 1;

    uint8_t app_pdu[256];
    uint8_t msg[] = "post-frag-app-data";
    size_t slen = vt.seal_size(ei, sizeof msg);
    vt.seal(ei, &(duct_view_u8){ msg, sizeof msg }, 1u, (duct_view_u8){ app_pdu, slen });
    if (vt.unseal(er, (duct_view_u8){ app_pdu, slen }, &sr.base) != rc_ok
        || sr.rx_len != sizeof msg || memcmp(sr.rx, msg, sizeof msg) != 0) {
        fprintf(stderr, "app data unseal failed after frag handshake\n");
        return 1;
    }

    /* Inject 3 bogus packets, then authentic transport PDU resets rekey_fails; 3 more bogus still permit rekey. */
    uint8_t bogus[64];
    memset(bogus, 0xaa, sizeof bogus);
    for (unsigned b = 0u; b < 3u; ++b)
        if (vt.unseal(er, (duct_view_u8){ bogus, sizeof bogus }, &sr.base) == rc_ok)
            return 1;
    slen = vt.seal_size(ei, sizeof msg);
    vt.seal(ei, &(duct_view_u8){ msg, sizeof msg }, 1u, (duct_view_u8){ app_pdu, slen });
    sr.rx_len = 0u;
    if (vt.unseal(er, (duct_view_u8){ app_pdu, slen }, &sr.base) != rc_ok)
        return 1;
    for (unsigned b = 0u; b < 3u; ++b)
        if (vt.unseal(er, (duct_view_u8){ bogus, sizeof bogus }, &sr.base) == rc_ok)
            return 1;

    /* Stage B + C: fragmented rekey using IKkempsk2 (no fallback to IKpsk2). */
    si.n_pkts = 0u;
    sr.n_pkts = 0u;
    if (vt.rekey(ei, &si.base) != rc_ok || si.n_pkts < 3u) {
        fprintf(stderr, "rekey trigger or fragmentation failed (pkts=%u)\n", si.n_pkts);
        return 1;
    }
    if (s_deliver_frags_drop_and_shuffle(&vt, er, &si, &sr, 1) != 0 || sr.n_pkts < 3u) {
        fprintf(stderr, "rekey msg1 delivery failed\n");
        return 1;
    }
    if (s_deliver_frags_drop_and_shuffle(&vt, ei, &sr, &si, (int)sr.n_pkts - 2) != 0) {
        fprintf(stderr, "rekey msg2 delivery failed\n");
        return 1;
    }

    uint8_t msg_after[] = "after-frag-kem-rekey";
    slen = vt.seal_size(ei, sizeof msg_after);
    vt.seal(ei, &(duct_view_u8){ msg_after, sizeof msg_after }, 1u, (duct_view_u8){ app_pdu, slen });
    sr.rx_len = 0u;
    if (vt.unseal(er, (duct_view_u8){ app_pdu, slen }, &sr.base) != rc_ok
        || sr.rx_len != sizeof msg_after || memcmp(sr.rx, msg_after, sizeof msg_after) != 0) {
        fprintf(stderr, "data after fragmented KEM rekey failed\n");
        return 1;
    }
    vt.destroy(ei);
    vt.destroy(er);

    /* Case 2: multiplexed dgram_frag over hub with masked id + lost fragment. */
    duct_seal_engine_vtbl_t nvt_dgram;
    if (!t_vtbl_for_suite(&nvt_dgram, &su, seal_framing_datagram, 0u))
        return 1;

    duct_noise_cfg_t base_i = {
        .suite          = su,
        .n_static_slots = 1u,
        .static_slots   = &islot,
        .psk            = { psk, 32u },
    };
    duct_noise_cfg_t base_r = {
        .suite          = su,
        .n_static_slots = 1u,
        .static_slots   = &rslot,
        .psk            = { psk, 32u },
        .hello          = {},
    };

    duct_seal_mux_entry_t entries_r[1] = {{
        .id      = 0x4242u,
        .framing = seal_framing_datagram,
        .vtbl    = &nvt_dgram,
        .cfg     = &base_r,
    }};
    duct_seal_mux_entry_t entries_i[1] = {{
        .id      = 0x4242u,
        .framing = seal_framing_datagram,
        .vtbl    = &nvt_dgram,
        .cfg     = &base_i,
    }};
    auto tbl_r = duct_seal_mux_table_create(entries_r, 1u);
    auto tbl_i = duct_seal_mux_table_create(entries_i, 1u);
    auto hub = duct_seal_mux_hub_create(tbl_r);
    duct_seal_engine_vtbl_t mvt;
    if (!tbl_r || !tbl_i || !hub
        || !duct_seal_mux_vtbl_for_table(&mvt, tbl_r, seal_framing_datagram, fl_seal_mux_mask_id, 0u))
        return 1;

    duct_seal_mux_cfg_t mci = {
        .table     = tbl_i,
        .client_id = 0x4242u,
        .flags     = fl_seal_mux_mask_id,
    };
    memset(mci.mux_key, 0x3cu, sizeof mci.mux_key);
    duct_seal_mux_cfg_t mcr = {
        .hub   = hub,
        .flags = fl_seal_mux_mask_id,
    };
    memset(mcr.mux_key, 0x3cu, sizeof mcr.mux_key);

    auto mei = mvt.create(&mvt, &mci, seal_role_initiator);
    auto mer = mvt.create(&mvt, &mcr, seal_role_responder);
    if (!mei || !mer)
        return 1;
    si = (frag_sink_t){ .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve,
                                  .commit = s_rx_commit, .opening_ceiling = 1232u } };
    sr = (frag_sink_t){ .base = { .tx_append = s_sink_append, .reserve = s_rx_reserve,
                                  .commit = s_rx_commit, .opening_ceiling = 1232u } };
    mvt.start(mei, &si.base);
    if (s_deliver_frags_drop_and_shuffle(&mvt, mer, &si, &sr, 0) != 0)
        return 1;
    si.n_pkts = 0u;
    if (s_deliver_frags_drop_and_shuffle(&mvt, mei, &sr, &si, 1) != 0)
        return 1;
    for (unsigned p = 0u; p < si.n_pkts; ++p)
        if (mvt.unseal(mer, (duct_view_u8){ si.pkts[p], si.pkt_len[p] }, &sr.base) != rc_ok)
            return 1;
    uint8_t mapp[256];
    uint8_t mtxt[] = "mux-frag-ok";
    size_t mlen = mvt.seal_size(mei, sizeof mtxt);
    mvt.seal(mei, &(duct_view_u8){ mtxt, sizeof mtxt }, 1u, (duct_view_u8){ mapp, mlen });
    sr.rx_len = 0u;
    if (mvt.unseal(mer, (duct_view_u8){ mapp, mlen }, &sr.base) != rc_ok
        || sr.rx_len != sizeof mtxt || memcmp(sr.rx, mtxt, sizeof mtxt) != 0) {
        fprintf(stderr, "mux frag data exchange failed\n");
        return 1;
    }

    /* Double destroy while hub/engines still hold refs must be idempotent without premature free. */
    duct_seal_mux_table_destroy(tbl_r);
    duct_seal_mux_table_destroy(tbl_r);
    duct_seal_mux_table_destroy(tbl_i);
    mvt.destroy(mei);
    mvt.destroy(mer);
    duct_seal_mux_hub_destroy(hub);
    return 0;
}

int main(void)
{
    if (s_test_resolve_and_mask() != 0)
        return 1;
    if (s_test_dgram_frag_rekey_and_mux() != 0)
        return 1;
    printf("noise_kem_frag_test: PASS\n");
    return 0;
}
