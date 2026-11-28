/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_ffi.h"

#include <assert.h>
#include <stdint.h>
#include <string.h>

static void s_test_introspection(void)
{
    uint32_t ver = duct_ffi_abi_version();
    assert(ver == duct_ffi_version_word);

    duct_ffi_flags_t feat = duct_ffi_features();
#if DUCT_BUILD_WITH_NOISE
    bool has_noise = duct_has(feat, fl_ffi_noise);
    assert(has_noise);
#else
    bool has_noise = duct_has(feat, fl_ffi_noise);
    assert(!has_noise);
#endif
#if DUCT_BUILD_WITH_OPENSSL
    bool has_ossl = duct_has(feat, fl_ffi_openssl);
    assert(has_ossl);
#else
    bool has_ossl = duct_has(feat, fl_ffi_openssl);
    assert(!has_ossl);
#endif

    const char *rc_ok_s  = duct_ffi_result_name(rc_ok),
               *rc_inv_s = duct_ffi_result_name(rc_invalid_arg),
               *rc_bad_s = duct_ffi_result_name((duct_result_t)999);
    int eq_ok  = strcmp(rc_ok_s, "rc_ok"),
        eq_inv = strcmp(rc_inv_s, "rc_invalid_arg"),
        eq_bad = strcmp(rc_bad_s, "unknown");
    assert(eq_ok == 0 && eq_inv == 0 && eq_bad == 0);

    size_t n_types = duct_ffi_type_count();
    assert(n_types > 0u);
    for (size_t i = 0u; i < n_types; ++i) {
        const duct_ffi_type_info_t *t = duct_ffi_type_at(i);
        assert(t != nullptr && t->name != nullptr && t->size > 0u && t->align > 0u);
        const duct_ffi_type_info_t *found = duct_ffi_type_find(t->name);
        assert(found == t);
    }
    const duct_ffi_type_info_t *t_sock = duct_ffi_type_find("duct_sock_t"),
                               *t_oob  = duct_ffi_type_at(n_types),
                               *t_null = duct_ffi_type_find(nullptr),
                               *t_miss = duct_ffi_type_find("nonexistent_type");
    assert(t_sock != nullptr && t_sock->size == sizeof(duct_sock_t));
    assert(t_oob == nullptr && t_null == nullptr && t_miss == nullptr);

    size_t n_fields = duct_ffi_field_count();
    assert(n_fields > 0u);
    for (size_t i = 0u; i < n_fields; ++i) {
        const duct_ffi_field_info_t *f = duct_ffi_field_at(i);
        assert(f != nullptr && f->size > 0u);
        const duct_ffi_field_info_t *found = duct_ffi_field_find(f->type_name, f->field_name);
        assert(found == f);
    }
    const duct_ffi_field_info_t *f_oob  = duct_ffi_field_at(n_fields),
                                *f_null = duct_ffi_field_find(nullptr, "x");
    assert(f_oob == nullptr && f_null == nullptr);

    size_t n_consts = duct_ffi_const_count();
    assert(n_consts > 0u);
    for (size_t i = 0u; i < n_consts; ++i) {
        const duct_ffi_const_info_t *c = duct_ffi_const_at(i);
        assert(c != nullptr);
        const duct_ffi_const_info_t *found = duct_ffi_const_find(c->name);
        assert(found == c);
    }
    const duct_ffi_const_info_t *c_sbad = duct_ffi_const_find("duct_sock_bad"),
                                *c_oob  = duct_ffi_const_at(n_consts),
                                *c_null = duct_ffi_const_find(nullptr);
    assert(c_sbad != nullptr);
    assert(c_oob == nullptr && c_null == nullptr);
}

static void s_test_alloc_and_inlines(void)
{
    uint8_t *buf = duct_ffi_new(128u);
    assert(buf != nullptr);
    size_t cap = duct_ffi_byte_len(buf);
    assert(cap == 128u);
    for (size_t i = 0u; i < 128u; ++i)
        assert(buf[i] == 0u);
    buf[0] = 0x5au;

    void *shared = duct_ffi_try_share(buf);
    assert(shared == buf);
    duct_ffi_del(shared);
    assert(buf[0] == 0x5au);

    duct_ffi_secure_zero(buf, 128u);
    assert(buf[0] == 0u);
    duct_ffi_del(buf);

    uint8_t *sec = duct_ffi_new_secret(64u);
    assert(sec != nullptr);
    size_t sec_cap = duct_ffi_byte_len(sec);
    assert(sec_cap == 64u);
    for (size_t i = 0u; i < 64u; ++i)
        sec[i] = (uint8_t)(i + 1u);
    duct_ffi_secure_zero(sec, 64u);
    assert(sec[63] == 0u);
    duct_ffi_del(sec);
    duct_ffi_del(nullptr);

    void  *zero_a = duct_ffi_new(0u),
          *zero_s = duct_ffi_new_secret(0u),
          *sh_n   = duct_ffi_try_share(nullptr);
    size_t sz_n   = duct_ffi_byte_len(nullptr);
    assert(zero_a == nullptr && zero_s == nullptr && sh_n == nullptr && sz_n == 0u);

    bool role_init  = duct_ffi_seal_role_valid(seal_role_initiator),
         role_resp  = duct_ffi_seal_role_valid(seal_role_responder),
         role_unset = duct_ffi_seal_role_valid(seal_role_unset),
         delim_tcp  = duct_ffi_xport_delimited(x_tcp),
         delim_udp  = duct_ffi_xport_delimited(x_udp);
    assert(role_init && role_resp && !role_unset && !delim_tcp && delim_udp);

    uint8_t tls_hdr[5] = { 0x17u, 0x03u, 0x03u, 0x00u, 0x20u };
    size_t len_ok  = duct_ffi_tls_record_len((duct_view_u8){ tls_hdr, sizeof tls_hdr }),
           len_bad = duct_ffi_tls_record_len((duct_view_u8){ tls_hdr, 4u });
    assert(len_ok == 37u && len_bad == 0u);

    duct_dgram_replay_t rep = {};
    duct_ffi_dgram_replay_reset(&rep);
    uint64_t seq = duct_ffi_dgram_replay_expand32(&rep, 7u);
    assert(seq == 7u);
    bool pre_commit = duct_ffi_dgram_replay_check(&rep, seq);
    assert(pre_commit);
    duct_ffi_dgram_replay_commit(&rep, seq);
    bool post_commit = duct_ffi_dgram_replay_check(&rep, seq);
    assert(!post_commit);

    duct_result_t irc = duct_ffi_io_inter_batch(nullptr, handle_null, 0u, nullptr, 0u);
    assert(irc == rc_invalid_arg);
}

static void s_test_crypto_primitives(void)
{
    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    assert(sha != nullptr);
    static const uint8_t abc[3] = { 'a', 'b', 'c' };
    static const uint8_t expected[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    uint8_t digest[32] = {};
    bool ok = duct_ffi_crypto_hash(sha, (duct_view_cu8){ abc, sizeof abc },
                                   (duct_view_u8){ digest, sizeof digest });
    int eq = memcmp(digest, expected, sizeof expected);
    assert(ok && eq == 0);

#if DUCT_BUILD_WITH_OPENSSL
    const duct_crypto_kex_t *kex = duct_crypto_kex_ossl_x25519();
    assert(kex != nullptr && kex->priv_len == 32u && kex->pub_len == 32u && kex->ss_len == 32u);
    uint8_t a_priv[32] = {}, a_pub[32] = {},
            b_priv[32] = {}, b_pub[32] = {},
            ss_ab[32]  = {}, ss_ba[32] = {};
    bool ka = duct_ffi_crypto_kex_keygen(kex, (duct_view_u8){ a_priv, sizeof a_priv },
                                         (duct_view_u8){ a_pub, sizeof a_pub }, (duct_view_u8){}),
         kb = duct_ffi_crypto_kex_keygen(kex, (duct_view_u8){ b_priv, sizeof b_priv },
                                         (duct_view_u8){ b_pub, sizeof b_pub }, (duct_view_u8){});
    assert(ka && kb);
    bool dh1 = duct_ffi_crypto_kex_dh(kex, (duct_view_cu8){ a_priv, sizeof a_priv }, (duct_view_cu8){},
                                      (duct_view_cu8){ b_pub, sizeof b_pub }, (duct_view_u8){ ss_ab, sizeof ss_ab }),
         dh2 = duct_ffi_crypto_kex_dh(kex, (duct_view_cu8){ b_priv, sizeof b_priv }, (duct_view_cu8){},
                                      (duct_view_cu8){ a_pub, sizeof a_pub }, (duct_view_u8){ ss_ba, sizeof ss_ba });
    int dh_eq = memcmp(ss_ab, ss_ba, sizeof ss_ab);
    assert(dh1 && dh2 && dh_eq == 0);
    duct_ffi_secure_zero(a_priv, sizeof a_priv);
    duct_ffi_secure_zero(b_priv, sizeof b_priv);
    duct_ffi_secure_zero(ss_ab, sizeof ss_ab);
    duct_ffi_secure_zero(ss_ba, sizeof ss_ba);

    const duct_crypto_sig_t *sig = duct_crypto_sig_ossl_ed25519();
    assert(sig != nullptr);
    uint8_t priv[64]  = {},
            pub[64]   = {},
            sbuf[128] = {};
    assert(sig->priv_len <= sizeof priv && sig->pub_len <= sizeof pub && sig->sig_max <= sizeof sbuf);

    bool kg = duct_ffi_crypto_sig_keygen(sig, (duct_view_u8){ priv, sig->priv_len },
                                         (duct_view_u8){ pub, sig->pub_len });
    assert(kg);
    size_t slen = 0u;
    bool signed_ok = duct_ffi_crypto_sig_sign(sig, (duct_view_cu8){ priv, sig->priv_len },
                                              (duct_view_cu8){ abc, sizeof abc },
                                              (duct_view_u8){ sbuf, sig->sig_max }, &slen);
    assert(signed_ok);
    bool ver_ok = duct_ffi_crypto_sig_verify(sig, (duct_view_cu8){ pub, sig->pub_len },
                                             (duct_view_cu8){ abc, sizeof abc },
                                             (duct_view_cu8){ sbuf, slen });
    assert(ver_ok);
    sbuf[0] ^= 0x01u;
    bool ver_bad = duct_ffi_crypto_sig_verify(sig, (duct_view_cu8){ pub, sig->pub_len },
                                              (duct_view_cu8){ abc, sizeof abc },
                                              (duct_view_cu8){ sbuf, slen });
    assert(!ver_bad);
    duct_ffi_secure_zero(priv, sizeof priv);
#endif

#if DUCT_BUILD_WITH_NOISE
    uint8_t pred = duct_ffi_noise_pred(noise_pred_have_rem, 3u);
    duct_noise_insn_t insn = duct_ffi_noise_op_if(noise_pred_have_rem, 3u, noise_op_dh, 1u, 2u);
    assert(insn.op == noise_op_dh && insn.a == 1u && insn.b == 2u && insn.pred == pred);

    duct_noise_slot_spec_t kslot = duct_ffi_noise_slot_kex(nullptr, fl_nslot_static);
    assert(kslot.kex == nullptr && kslot.flags == fl_nslot_static);
#endif
}

int main(void)
{
    s_test_introspection();
    s_test_alloc_and_inlines();
    s_test_crypto_primitives();
    return 0;
}
