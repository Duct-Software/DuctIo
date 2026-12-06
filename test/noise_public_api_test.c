/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#include "duct.h"
#include "duct_crypto.h"
#include "duct_noise.h"

#if DUCT_TEST_WITH_OPENSSL
#include "duct_crypto_ossl.h"
#include "noise_test_suites.h"
#endif

#include <stdio.h>
#include <string.h>

static bool s_pub_aead_tag(const uint8_t key[static 32], duct_view_cu8 nonce,
                           duct_view_cu8 ad, duct_view_cu8 body, uint8_t out_tag[static 16])
{
    if (ad.size > 256u || body.size > 512u)
        return false;
    uint8_t mac_in[12u + 256u + 512u];
    memcpy(mac_in, nonce.data, 12u);
    if (ad.size > 0u)
        memcpy(mac_in + 12u, ad.data, ad.size);
    if (body.size > 0u)
        memcpy(mac_in + 12u + ad.size, body.data, body.size);
    uint8_t full[32];
    if (!duct_hmac_sha256((duct_view_cu8){ key, 32u },
                          (duct_view_cu8){ mac_in, 12u + ad.size + body.size },
                          (duct_view_u8){ full, sizeof full }))
        return false;
    memcpy(out_tag, full, 16u);
    return true;
}

static bool s_pub_aead_init(void *, void *ctx, duct_view_cu8 key, duct_aead_dir_t)
{
    if (!ctx || !key.data || key.size < 32u)
        return false;
    memcpy(ctx, key.data, 32u);
    return true;
}

static void s_pub_aead_fini(void *, void *ctx)
{
    duct_secure_zero(ctx, 32u);
}

static bool s_pub_aead_seal(void *, void *ctx, duct_view_cu8 nonce, duct_view_cu8 ad,
                            const duct_view_u8 *spans, size_t n_spans, duct_view_u8 out)
{
    if (!ctx || !nonce.data || nonce.size < 12u || !out.data)
        return false;
    auto key = (const uint8_t *)ctx;
    size_t total = 0u;
    for (size_t i = 0u; i < n_spans; ++i)
        total += spans[i].size;
    if (total > 512u || total + 16u > out.size)
        return false;
    size_t off = 0u;
    for (size_t i = 0u; i < n_spans; ++i) {
        if (spans[i].size > 0u)
            memcpy(out.data + off, spans[i].data, spans[i].size);
        off += spans[i].size;
    }
    return s_pub_aead_tag(key, nonce, ad, (duct_view_cu8){ out.data, total }, out.data + total);
}

static bool s_pub_aead_open(void *, void *ctx, duct_view_cu8 nonce, duct_view_cu8 ad,
                            duct_view_cu8 ct, duct_view_u8 out)
{
    if (!ctx || !nonce.data || nonce.size < 12u || ct.size < 16u)
        return false;
    auto key = (const uint8_t *)ctx;
    size_t pt_len = ct.size - 16u;
    if (pt_len > out.size)
        return false;
    uint8_t want[16];
    if (!s_pub_aead_tag(key, nonce, ad, (duct_view_cu8){ ct.data, pt_len }, want)
        || !duct_ct_equal(want, ct.data + pt_len, sizeof want))
        return false;
    if (pt_len > 0u)
        memcpy(out.data, ct.data, pt_len);
    return true;
}

static const duct_crypto_aead_t s_pub_aead = {
    .name = "PubToyAEAD", .ctx_size = 32u, .key_len = 32u, .nonce_len = 12u,
    .nonce_fmt = nonce_be64_tail, .tag_len = 16u,
    .init = s_pub_aead_init, .fini = s_pub_aead_fini,
    .seal = s_pub_aead_seal, .open = s_pub_aead_open,
};

static inline uint64_t s_pub_load64(const uint8_t *p)
{
    return (uint64_t)duct_load_le32(p) | ((uint64_t)duct_load_le32(p + 4u) << 32u);
}

static inline void s_pub_store64(uint8_t *p, uint64_t v)
{
    duct_store_le32(p, (uint32_t)v);
    duct_store_le32(p + 4u, (uint32_t)(v >> 32u));
}

static constexpr uint64_t s_pub_gen = 0x9e3779b97f4a7c15ULL;

static bool s_pub_dh_from_priv(void *, duct_view_cu8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 32u || !pub.data || pub.size < 32u)
        return false;
    if (wpub.data && wpub.size < 32u)
        return false;
    for (unsigned i = 0u; i < 4u; ++i) {
        uint64_t pw = s_pub_gen * (s_pub_load64(priv.data + 8u * i) | 1ULL);
        s_pub_store64(pub.data + 8u * i, pw);
        if (wpub.data)
            s_pub_store64(wpub.data + 8u * i, pw);
    }
    return true;
}

static bool s_pub_dh_keygen(void *ctx, duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wpub)
{
    if (!priv.data || priv.size < 32u || !duct_random_bytes(priv.data, 32u))
        return false;
    priv.data[0] |= 1u;
    return s_pub_dh_from_priv(ctx, (duct_view_cu8){ priv.data, priv.size }, pub, wpub);
}

static bool s_pub_dh(void *, duct_view_cu8 priv, duct_view_cu8, duct_view_cu8 peer_wpub, duct_view_u8 ss)
{
    if (!priv.data || priv.size < 32u || !peer_wpub.data || peer_wpub.size < 32u
        || !ss.data || ss.size < 32u)
        return false;
    for (unsigned i = 0u; i < 4u; ++i) {
        uint64_t a = s_pub_load64(priv.data + 8u * i) | 1ULL;
        uint64_t b = s_pub_load64(peer_wpub.data + 8u * i);
        s_pub_store64(ss.data + 8u * i, a * b);
    }
    return true;
}

static const duct_crypto_kex_t s_pub_dh_kex = {
    .name = "PubToyDH", .kind = kex_dh, .priv_len = 32u, .pub_len = 32u,
    .wire_pub_len = 32u, .ss_len = 32u,
    .keygen = s_pub_dh_keygen, .from_priv = s_pub_dh_from_priv, .dh = s_pub_dh,
};

typedef struct {
    const uint8_t *expected_peer;
    const uint8_t *psk;
    unsigned       hello_calls;
    unsigned       peer_calls;
    unsigned       psk_calls;
} pub_pol_ctx_t;

static bool s_pub_admit_hello(void *c, duct_view_cu8 pay)
{
    auto p = (pub_pol_ctx_t *)c;
    ++p->hello_calls;
    return pay.size == 5u && memcmp(pay.data, "allow", 5u) == 0;
}

static bool s_pub_admit_peer(void *c, uint8_t slot_mask, duct_view_cu8 peer_id)
{
    auto p = (pub_pol_ctx_t *)c;
    ++p->peer_calls;
    return slot_mask == (1u << 1u) && peer_id.size == 32u
        && memcmp(peer_id.data, p->expected_peer, 32u) == 0;
}

static bool s_pub_psk_for(void *c, uint8_t slot, duct_view_cu8 peer_id, duct_view_u8 out_psk)
{
    auto p = (pub_pol_ctx_t *)c;
    ++p->psk_calls;
    if (slot != 0u || peer_id.size != 32u || memcmp(peer_id.data, p->expected_peer, 32u) != 0
        || !out_psk.data || out_psk.size < 32u)
        return false;
    memcpy(out_psk.data, p->psk, 32u);
    return true;
}

static int s_test_read_policy_resolved(const duct_noise_resolved_t *res,
                                       const duct_noise_static_slot_t *ini_st,
                                       const duct_noise_static_slot_t *rsp_st,
                                       const uint8_t *i_pub,
                                       const uint8_t *r_pub,
                                       const uint8_t *psk)
{
    static_assert(duct_noise_resolved_words == 48u
                  && sizeof(duct_noise_resolved_t) == duct_noise_resolved_words * sizeof(uint64_t));

    const uint8_t zero_psk[32] = {};
    const duct_view_cu8 psk_v = { psk, 32u };
    const duct_view_cu8 bad_psk_v = { zero_psk, 32u };
    pub_pol_ctx_t r_ctx = { .expected_peer = i_pub, .psk = psk };
    pub_pol_ctx_t i_ctx = { .expected_peer = r_pub, .psk = psk };
    const duct_noise_read_policy_t pol_r = {
        .ctx = &r_ctx, .admit_hello = s_pub_admit_hello, .admit_peer = s_pub_admit_peer,
    };
    const duct_noise_read_policy_t pol_i = {
        .ctx = &i_ctx, .admit_peer = s_pub_admit_peer, .psk_for = s_pub_psk_for,
    };

    uint8_t msg1[256], msg2[256], rs_out[32], pay[64];
    size_t n1 = 0u, n2 = 0u, rs_len = 0u, plen = 0u;
    int rc = 1;

    /* 1. Rejected hello: admit_hello returns false after peer identity passes. */
    auto hi = duct_noise_hs_create_resolved(res, 1u, ini_st, 1u, &bad_psk_v,
                                            psk_v, true, (duct_view_cu8){});
    auto hr = duct_noise_hs_create_resolved(res, 1u, rsp_st, 1u, &psk_v,
                                            psk_v, false, (duct_view_cu8){});
    if (!hi || !hr) { fprintf(stderr, "pub_api: reject hs create failed\n"); goto out; }
    static const uint8_t deny_pay[] = "deny!";
    if (!duct_noise_hs_write_step(hi, (duct_view_cu8){ deny_pay, sizeof deny_pay - 1u },
                                  (duct_view_u8){ msg1, sizeof msg1 }, &n1)) {
        fprintf(stderr, "pub_api: deny write_step failed\n");
        goto out;
    }
    bool rd_ok = duct_noise_hs_read_step(hr, (duct_view_cu8){ msg1, n1 }, &pol_r,
                                         (duct_view_u8){ rs_out, sizeof rs_out }, &rs_len,
                                         (duct_view_u8){ pay, sizeof pay }, &plen);
    if (rd_ok || r_ctx.hello_calls != 1u || r_ctx.peer_calls != 1u) {
        fprintf(stderr, "pub_api: admit_hello refusal check failed (rd=%d n1=%zu %u/%u)\n",
                (int)rd_ok, n1, r_ctx.hello_calls, r_ctx.peer_calls);
        goto out;
    }
    duct_noise_hs_destroy(hi);
    duct_noise_hs_destroy(hr);

    /* 2. Accepted hello + admit_peer on responder, dynamic psk_for on initiator. */
    hi = duct_noise_hs_create_resolved(res, 1u, ini_st, 1u, &bad_psk_v,
                                       psk_v, true, (duct_view_cu8){});
    hr = duct_noise_hs_create_resolved(res, 1u, rsp_st, 1u, &psk_v,
                                       psk_v, false, (duct_view_cu8){});
    if (!hi || !hr) { fprintf(stderr, "pub_api: accept hs create failed\n"); goto out; }
    static const uint8_t allow_pay[] = "allow";
    if (!duct_noise_hs_write_step(hi, (duct_view_cu8){ allow_pay, sizeof allow_pay - 1u },
                                  (duct_view_u8){ msg1, sizeof msg1 }, &n1)
        || !duct_noise_hs_read_step(hr, (duct_view_cu8){ msg1, n1 }, &pol_r,
                                    (duct_view_u8){ rs_out, sizeof rs_out }, &rs_len,
                                    (duct_view_u8){ pay, sizeof pay }, &plen)
        || r_ctx.hello_calls != 2u || r_ctx.peer_calls != 2u) {
        fprintf(stderr, "pub_api: pol_r msg1 accept failed\n");
        goto out;
    }
    if (!duct_noise_hs_write_step(hr, (duct_view_cu8){},
                                  (duct_view_u8){ msg2, sizeof msg2 }, &n2)
        || !duct_noise_hs_read_step(hi, (duct_view_cu8){ msg2, n2 }, &pol_i,
                                    (duct_view_u8){ rs_out, sizeof rs_out }, &rs_len,
                                    (duct_view_u8){ pay, sizeof pay }, &plen)
        || i_ctx.psk_calls != 1u) {
        fprintf(stderr, "pub_api: pol_i psk_for failed (%u)\n", i_ctx.psk_calls);
        goto out;
    }
    uint8_t ei[32], er[32];
    if (!duct_noise_hs_exporter(hi, (duct_view_u8){ ei, sizeof ei })
        || !duct_noise_hs_exporter(hr, (duct_view_u8){ er, sizeof er })
        || memcmp(ei, er, sizeof ei) != 0) {
        fprintf(stderr, "pub_api: pol exporter mismatch\n");
        goto out;
    }
    rc = 0;
out:
    duct_noise_hs_destroy(hi);
    duct_noise_hs_destroy(hr);
    return rc;
}

static int s_drive_resolved_exchange(const duct_noise_resolved_t *res,
                                     size_t n_statics,
                                     const duct_noise_static_slot_t *ini_stat,
                                     const duct_noise_static_slot_t *rsp_stat,
                                     size_t n_psks, const duct_view_cu8 *psks,
                                     unsigned n_msgs,
                                     const duct_crypto_hash_t *derive_hash)
{
    static const uint8_t pro_bytes[] = "public-api-prologue";
    duct_view_cu8 pro = { pro_bytes, sizeof pro_bytes - 1u };
    auto hi = duct_noise_hs_create_resolved(res, n_statics, ini_stat, n_psks, psks,
                                            (duct_view_cu8){}, true, pro);
    auto hr = duct_noise_hs_create_resolved(res, n_statics, rsp_stat, n_psks, psks,
                                            (duct_view_cu8){}, false, pro);
    if (!hi || !hr) { fprintf(stderr, "pub_api: hs_create failed\n"); goto fail; }

    static const uint8_t tag_bytes[] = "hello-step";
    uint8_t msg[512], remote_s[64], pay[64];
    for (unsigned step = 0u; step < n_msgs; ++step) {
        bool ini_sends = (step % 2u) == 0u;
        auto wr = ini_sends ? hi : hr;
        auto rd = ini_sends ? hr : hi;
        size_t mlen = 0u, rslen = 0u, plen = 0u;
        if (!duct_noise_hs_write_step(wr, (duct_view_cu8){ tag_bytes, sizeof tag_bytes - 1u },
                                      (duct_view_u8){ msg, sizeof msg }, &mlen)) {
            fprintf(stderr, "pub_api: write_step failed step=%u\n", step);
            goto fail;
        }
        if (!duct_noise_hs_read_step(rd, (duct_view_cu8){ msg, mlen }, nullptr,
                                     (duct_view_u8){ remote_s, sizeof remote_s }, &rslen,
                                     (duct_view_u8){ pay, sizeof pay }, &plen)
            || plen != sizeof tag_bytes - 1u
            || memcmp(pay, tag_bytes, plen) != 0) {
            fprintf(stderr, "pub_api: read_step failed step=%u plen=%zu\n", step, plen);
            goto fail;
        }
    }

    uint8_t exp_i[32], exp_r[32], drv_i[32], drv_r[32];
    if (!duct_noise_hs_exporter(hi, (duct_view_u8){ exp_i, sizeof exp_i })
        || !duct_noise_hs_exporter(hr, (duct_view_u8){ exp_r, sizeof exp_r })
        || memcmp(exp_i, exp_r, sizeof exp_i) != 0) {
        fprintf(stderr, "pub_api: exporter failed\n");
        goto fail;
    }
    if (!duct_noise_derive(derive_hash, (duct_view_cu8){ exp_i, 32u }, "app-key",
                           (duct_view_u8){ drv_i, sizeof drv_i })
        || !duct_noise_derive(derive_hash, (duct_view_cu8){ exp_r, 32u }, "app-key",
                              (duct_view_u8){ drv_r, sizeof drv_r })
        || memcmp(drv_i, drv_r, sizeof drv_i) != 0) {
        fprintf(stderr, "pub_api: derive mismatch\n");
        goto fail;
    }

    duct_noise_transport_t *ti = nullptr, *tr = nullptr;
    if (!duct_noise_hs_split(hi, &ti) || !duct_noise_hs_split(hr, &tr))
        goto fail;
    duct_noise_hs_destroy(hi);
    duct_noise_hs_destroy(hr);
    hi = nullptr;
    hr = nullptr;

    static const uint8_t ping[] = "pub-ping", pong[] = "pub-pong";
    uint8_t sealed[128], plain[128];
    size_t cap_need = duct_noise_transport_seal_size(ti, sizeof ping - 1u);
    if (cap_need == 0u || cap_need > sizeof sealed)
        goto fail_tp;
    size_t slen = duct_noise_transport_seal(ti, &(duct_view_u8){ (void *)ping, sizeof ping - 1u }, 1u,
                                            (duct_view_u8){ sealed, cap_need });
    size_t olen = 0u;
    bool stale = true;
    if (slen != cap_need
        || !duct_noise_transport_unseal_ex(tr, (duct_view_cu8){ sealed, slen },
                                           (duct_view_u8){ plain, sizeof plain }, &olen, &stale)
        || stale || olen != sizeof ping - 1u || memcmp(plain, ping, olen) != 0)
        goto fail_tp;

    slen = duct_noise_transport_seal(tr, &(duct_view_u8){ (void *)pong, sizeof pong - 1u }, 1u,
                                     (duct_view_u8){ sealed, sizeof sealed });
    if (slen == 0u
        || !duct_noise_transport_unseal(ti, (duct_view_cu8){ sealed, slen },
                                        (duct_view_u8){ plain, sizeof plain }, &olen)
        || olen != sizeof pong - 1u || memcmp(plain, pong, olen) != 0)
        goto fail_tp;

    duct_noise_transport_destroy(ti);
    duct_noise_transport_destroy(tr);
    return 0;

fail_tp:
    duct_noise_transport_destroy(ti);
    duct_noise_transport_destroy(tr);
    return 1;
fail:
    duct_noise_hs_destroy(hi);
    duct_noise_hs_destroy(hr);
    return 1;
}

#define s_tokens_pub_ik(T)                                                                       \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_dh, 0u, 1u) T(noise_op_static, 1u, fl_op_none)  \
    T(noise_op_dh, 1u, 1u) T(noise_op_admit_peer, 0xffu, fl_op_none)                              \
    T(noise_op_admit_hello, 0u, fl_op_none) T(noise_op_msg_end, 0u, 0u)                           \
    T(noise_op_ephem, 0u, fl_op_mix_key) T(noise_op_dh, 0u, 0u) T(noise_op_dh, 1u, 0u)            \
    T(noise_op_psk, 0u, fl_op_psk_dynamic) T(noise_op_msg_end, 0u, 0u)
#define s_tokens_bad_admit_wild(T)                                                               \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_admit_peer, 0xffu, fl_op_none)                   \
    T(noise_op_static, 1u, fl_op_none) T(noise_op_dh, 1u, 1u) T(noise_op_msg_end, 0u, 0u)         \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_dh, 0u, 0u) T(noise_op_msg_end, 0u, 0u)
#define s_tokens_bad_admit_mask(T)                                                               \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_admit_peer, 2u, fl_op_none)                      \
    T(noise_op_static, 1u, fl_op_none) T(noise_op_dh, 1u, 1u) T(noise_op_msg_end, 0u, 0u)         \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_dh, 0u, 0u) T(noise_op_msg_end, 0u, 0u)

static int s_test_hash_and_resolved(void)
{
    uint8_t k[32], d2[32];
    if (!duct_random_bytes(k, sizeof k)) { fprintf(stderr, "pub_api: rand k\n"); return 1; }
#if DUCT_TEST_WITH_OPENSSL
    auto def_hash = duct_crypto_hash_ossl_blake2s();
#else
    auto def_hash = duct_crypto_hash_sha256_builtin();
#endif
    if (!def_hash) { fprintf(stderr, "pub_api: def_hash null\n"); return 1; }
    if (duct_noise_derive(nullptr, (duct_view_cu8){ k, sizeof k },
                          "default-hash-test", (duct_view_u8){ d2, sizeof d2 })
        || !duct_noise_derive(def_hash, (duct_view_cu8){ k, sizeof k },
                              "default-hash-test", (duct_view_u8){ d2, sizeof d2 })) {
        fprintf(stderr, "pub_api: a null hash derived, or the named hash did not\n");
        return 1;
    }

    DUCT_NOISE_DEFINE_HANDSHAKE(pub_ik, "PublicIKpsk2", s_tokens_pub_ik);

    const duct_noise_slot_spec_t slots[2] = {
        duct_noise_slot_kex(&s_pub_dh_kex, fl_nslot_none),
        duct_noise_slot_kex(&s_pub_dh_kex, fl_nslot_static | fl_nslot_pre_resp),
    };
    static const uint8_t psk_lens[] = { 32u };
    const duct_noise_suite_t su = {
        .hash        = def_hash,
        .aead        = &s_pub_aead,
        .n_psk_slots = 1u,
        .psk_lens    = psk_lens,
        .n_slots     = 2u,
        .slots       = slots,
        .prog        = &pub_ik,
        .rekey_prog  = &pub_ik,
        .fmt     = {
            .hs_codec  = duct_noise_hs_len2_be(),
            .tp_codec  = duct_noise_tp_len2_be_ctr8(),
            .mask_mode = noise_mask_ephemeral,
        },
    };

    duct_noise_diag_t diag = {};
    duct_noise_resolved_t res = {};
    if (!duct_noise_resolve_suite_diag(&res, &su, seal_framing_stream, &diag)
        || diag.code != rc_ok || diag.slot != -1 || diag.step != -1 || diag.reason != nullptr) {
        fprintf(stderr, "pub_api: noossl resolve+diag failed code=%d reason=%s\n",
                (int)diag.code, diag.reason ? diag.reason : "null");
        return 1;
    }

    /* P2-2: admit_peer before any learned/known static key in that mask must fail compile+diag / check. */
    DUCT_NOISE_DEFINE_HANDSHAKE(bad_admit_wild, "BadAdmitWild", s_tokens_bad_admit_wild);
    DUCT_NOISE_DEFINE_HANDSHAKE(bad_admit_mask, "BadAdmitMask", s_tokens_bad_admit_mask);
    duct_noise_suite_t su_bad = su;
    duct_noise_resolved_t bad_res = {};
    su_bad.prog = &bad_admit_wild;
    if (duct_noise_resolve_suite_diag(&bad_res, &su_bad, seal_framing_stream, &diag) || diag.code != rc_invalid_arg) {
        fprintf(stderr, "pub_api: vacant admit_peer(0xff) unexpectedly passed resolve\n");
        return 1;
    }
    su_bad.prog = &bad_admit_mask;
    if (duct_noise_suite_check(&su_bad, seal_framing_stream, &diag) || diag.code != rc_invalid_arg) {
        fprintf(stderr, "pub_api: premature admit_peer(2) unexpectedly passed suite_check\n");
        return 1;
    }

    duct_seal_engine_vtbl_t res_vt = {};
    if (!duct_noise_vtbl_for_resolved(&res_vt, &res, seal_framing_stream, 0u, 0u)) {
        fprintf(stderr, "pub_api: vtbl_for_suite(resolved) failed\n");
        return 1;
    }

    uint8_t i_priv[32], i_pub[32], r_priv[32], r_pub[32], psk[32];
    if (!s_pub_dh_keygen(nullptr, (duct_view_u8){ i_priv, sizeof i_priv },
                         (duct_view_u8){ i_pub, sizeof i_pub }, (duct_view_u8){})
        || !s_pub_dh_keygen(nullptr, (duct_view_u8){ r_priv, sizeof r_priv },
                            (duct_view_u8){ r_pub, sizeof r_pub }, (duct_view_u8){})
        || !duct_random_bytes(psk, sizeof psk))
        return 1;
    const duct_noise_static_slot_t ini_st = {
        .priv = { i_priv, sizeof i_priv }, .pub = { i_pub, sizeof i_pub }, .remote_pub = { r_pub, sizeof r_pub },
    };
    const duct_noise_static_slot_t rsp_st = {
        .priv = { r_priv, sizeof r_priv }, .pub = { r_pub, sizeof r_pub },
    };
    const duct_view_cu8 psk_v = { psk, sizeof psk };
    if (s_drive_resolved_exchange(&res, 1u, &ini_st, &rsp_st, 1u, &psk_v, 2u, def_hash) != 0)
        return 1;
    return s_test_read_policy_resolved(&res, &ini_st, &rsp_st, i_pub, r_pub, psk);
}

#undef s_tokens_pub_ik
#undef s_tokens_bad_admit_wild
#undef s_tokens_bad_admit_mask

#if DUCT_TEST_WITH_OPENSSL
static int s_test_trusted_suites(void)
{
    static const struct {
        t_noise_handshake_t  hs;
        unsigned             n_msgs;
        unsigned             n_statics;
        bool                 pre_resp;
        bool                 has_psk;
    } cases[] = {
        { t_noise_ikpsk2, 2u, 1u, true,  true  },
        { t_noise_xkpsk3, 3u, 1u, true,  true  },
    };

    uint8_t i_priv[32], i_pub[32], r_priv[32], r_pub[32], psk[32];
    if (!duct_noise_keypair_generate_for(duct_crypto_kex_ossl_x25519(),
            (duct_view_u8){ i_priv, sizeof i_priv },
            (duct_view_u8){ i_pub, sizeof i_pub }, (duct_view_u8){})
        || !duct_noise_keypair_generate_for(duct_crypto_kex_ossl_x25519(),
            (duct_view_u8){ r_priv, sizeof r_priv },
            (duct_view_u8){ r_pub, sizeof r_pub }, (duct_view_u8){})
        || !duct_random_bytes(psk, sizeof psk))
        return 1;

    for (size_t i = 0u; i < sizeof cases / sizeof cases[0]; ++i) {
        duct_noise_diag_t diag = {};
        duct_noise_resolved_t res = {};
        const duct_noise_suite_t su = t_noise_suite(cases[i].hs, false);
        if (!duct_noise_resolve_suite_diag(&res, &su, seal_framing_stream, &diag)
            || diag.code != rc_ok || diag.slot != -1 || diag.step != -1 || diag.reason != nullptr) {
            fprintf(stderr, "pub_api: trusted suite %zu resolve+diag failed reason=%s\n",
                    i, diag.reason ? diag.reason : "null");
            return 1;
        }

        const duct_noise_static_slot_t ini_st = {
            .priv       = { i_priv, sizeof i_priv },
            .pub        = { i_pub, sizeof i_pub },
            .remote_pub = cases[i].pre_resp ? (duct_view_cu8){ r_pub, sizeof r_pub } : (duct_view_cu8){},
        };
        const duct_noise_static_slot_t rsp_st = {
            .priv = { r_priv, sizeof r_priv },
            .pub  = { r_pub, sizeof r_pub },
        };
        const duct_view_cu8 psk_v = { psk, sizeof psk };
        int rc = s_drive_resolved_exchange(&res,
                                           cases[i].n_statics,
                                           cases[i].n_statics ? &ini_st : nullptr,
                                           cases[i].n_statics ? &rsp_st : nullptr,
                                           cases[i].has_psk ? 1u : 0u,
                                           cases[i].has_psk ? &psk_v : nullptr,
                                           cases[i].n_msgs,
                                           duct_crypto_hash_ossl_blake2s());
        if (rc != 0)
            return 1;
    }
    return 0;
}
#endif

int main(void)
{
#if DUCT_TEST_WITH_OPENSSL
    t_noise_suites_init();
#endif
    if (s_test_hash_and_resolved() != 0)
        return 1;
#if DUCT_TEST_WITH_OPENSSL
    if (s_test_trusted_suites() != 0)
        return 1;
#endif
    printf("noise_public_api: OK (no-internal resolved hs, a null hash refused, both trusted suites)\n");
    return 0;
}
