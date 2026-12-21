/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_crypto_ossl.h"
#include "duct_crypto_ossl_internal.h"
#include "duct_core.h"
#include "duct_logger.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>

#include <limits.h>
#include <string.h>

static constexpr unsigned s_scope_blocks_max = 256u;
static constexpr size_t   s_ossl_aead_tag_len = 16u;
static thread_local bool     s_secret_scope;
static thread_local unsigned s_scope_blocks;

bool duct_ossl_scope_enter(void)
{
    bool outer = s_secret_scope;
    s_secret_scope = true;
    return outer;
}

void duct_ossl_scope_leave(bool *outer)
{
    s_secret_scope = *outer;
    if (!*outer)
        s_scope_blocks = 0u;
}

static void *s_ossl_alloc(size_t n, bool secret)
{
    return duct_at(secret ? duct_new_secret(uint8_t, n) : duct_new(uint8_t, n));
}

static void *s_ossl_malloc(size_t n, [[maybe_unused]] const char *file, [[maybe_unused]] int line)
{
    bool secret = s_secret_scope && ++s_scope_blocks <= s_scope_blocks_max;
    if (s_scope_blocks == s_scope_blocks_max + 1u)
        duct_diag("OpenSSL made over %u blocks in one secret scope; pre-fetch algorithms outside scope",
                  s_scope_blocks_max);
    return s_ossl_alloc(n, secret);
}

static void *s_ossl_realloc(void *old, size_t n, const char *file, int line)
{
    duct_do_if(!old, return s_ossl_malloc(n, file, line));
    if (!n) {
        duct_del(old);
        return nullptr;
    }
    const duct_alloc_hdr_t *h = duct_block_hdr(old);
    void *fresh = s_ossl_alloc(n, h->secret);
    duct_do_if(!fresh, return nullptr);
    memcpy(fresh, old, duct_min((size_t)h->size, n));
    duct_del(old);
    return fresh;
}

static void s_ossl_free(void *p, [[maybe_unused]] const char *file, [[maybe_unused]] int line)
{
    duct_del(p);
}

[[gnu::constructor(DUCT_CTOR_PRI_CORE)]] static void s_ossl_mem_ctor(void)
{
    if (!CRYPTO_set_mem_functions(s_ossl_malloc, s_ossl_realloc, s_ossl_free)) {
        duct_diag("OpenSSL custom allocator hook skipped: CRYPTO_set_mem_functions failed");
        return;
    }
    EVP_CIPHER_free(EVP_CIPHER_fetch(nullptr, "ChaCha20-Poly1305", nullptr));
    EVP_CIPHER_free(EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr));
    EVP_MD_free(EVP_MD_fetch(nullptr, "BLAKE2S-256", nullptr));
    EVP_MD_free(EVP_MD_fetch(nullptr, "SHA256", nullptr));
    EVP_MD_free(EVP_MD_fetch(nullptr, "SHA512", nullptr));
    EVP_MD_free(EVP_MD_fetch(nullptr, "SHA3-256", nullptr));
    EVP_MD_free(EVP_MD_fetch(nullptr, "SHA3-512", nullptr));
    EVP_MD_free(EVP_MD_fetch(nullptr, "SHAKE128", nullptr));
    EVP_MD_free(EVP_MD_fetch(nullptr, "SHAKE256", nullptr));
    EVP_MAC_free(EVP_MAC_fetch(nullptr, "HMAC", nullptr));
    EVP_KEYMGMT_free(EVP_KEYMGMT_fetch(nullptr, "X25519", nullptr));
    EVP_KEYEXCH_free(EVP_KEYEXCH_fetch(nullptr, "X25519", nullptr));
    EVP_KEYMGMT_free(EVP_KEYMGMT_fetch(nullptr, "EC", nullptr));
    EVP_KEYEXCH_free(EVP_KEYEXCH_fetch(nullptr, "ECDH", nullptr));
    EVP_SIGNATURE_free(EVP_SIGNATURE_fetch(nullptr, "ED25519", nullptr));
    EVP_SIGNATURE_free(EVP_SIGNATURE_fetch(nullptr, "ECDSA", nullptr));
    EVP_KEYMGMT_free(EVP_KEYMGMT_fetch(nullptr, "ED25519", nullptr));
    uint8_t seed = 0u;
    duct_discard RAND_priv_bytes(&seed, 1u);
}

typedef struct {
    const EVP_MD *(*md)(void);
    const char     *alg_name;
    uint8_t         out_len;
} s_ossl_md_cfg_t;

static bool s_md_warm(void *ctx)
{
    auto c = (const s_ossl_md_cfg_t *)ctx;
    auto md = EVP_MD_fetch(nullptr, c->alg_name, nullptr);
    bool ok = md != nullptr;
    EVP_MD_free(md);
    auto mac = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
    ok = ok && mac != nullptr;
    EVP_MAC_free(mac);
    return ok;
}

duct_zero_regs static bool s_md_hash(void *ctx, duct_view_cu8 data, duct_view_u8 out)
{
    auto c = (const s_ossl_md_cfg_t *)ctx;
    unsigned int outlen = 0u;
    bool ok = (!data.size || data.data) && out.data && out.size >= c->out_len
           && EVP_Digest(data.data, data.size, out.data, &outlen, c->md(), nullptr) == 1
           && outlen == c->out_len;
    return ok;
}

duct_zero_regs static bool s_md_hashv(void *ctx, const duct_view_cu8 *iov, size_t n, duct_view_u8 out)
{
    auto c = (const s_ossl_md_cfg_t *)ctx;
    bool args_ok = (!n || iov) && out.data && out.size >= c->out_len;
    duct_do_if(!args_ok, return false);
    auto mctx = EVP_MD_CTX_new();
    duct_do_if(!mctx, return false);
    bool ok = EVP_DigestInit_ex(mctx, c->md(), nullptr) == 1;
    for (size_t i = 0u; ok && i < n; ++i) {
        if (iov[i].size)
            ok = iov[i].data && EVP_DigestUpdate(mctx, iov[i].data, iov[i].size) == 1;
    }
    unsigned int outlen = 0u;
    ok = ok && EVP_DigestFinal_ex(mctx, out.data, &outlen) == 1 && outlen == c->out_len;
    EVP_MD_CTX_free(mctx);
    return ok;
}

duct_zero_regs static bool s_md_hmac(void *ctx, duct_view_cu8 key, duct_view_cu8 data, duct_view_u8 out)
{
    auto c = (const s_ossl_md_cfg_t *)ctx;
    bool args_ok = key.size <= INT_MAX && (!key.size || key.data)
                && (!data.size || data.data) && out.data && out.size >= c->out_len;
    duct_do_if(!args_ok, return false);
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    unsigned int outlen = 0u;
    bool ok = HMAC(c->md(), key.data, (int)key.size, data.data, data.size, out.data, &outlen) != nullptr
           && outlen == c->out_len;
    return ok;
}

static s_ossl_md_cfg_t s_md_blake2s_cfg = { EVP_blake2s256, "BLAKE2S-256", 32u };
static s_ossl_md_cfg_t s_md_sha256_cfg  = { EVP_sha256,     "SHA256",      32u };
static s_ossl_md_cfg_t s_md_sha512_cfg  = { EVP_sha512,     "SHA512",      64u };

const duct_crypto_hash_t duct_crypto_ossl_blake2s = {
    .hash = s_md_hash, .hashv = s_md_hashv, .hmac = s_md_hmac, .ctx = &s_md_blake2s_cfg,
    .hash_len = 32u, .block_len = 64u, .warm_up = s_md_warm, .name = "BLAKE2s",
};
const duct_crypto_hash_t duct_crypto_ossl_sha256 = {
    .hash = s_md_hash, .hashv = s_md_hashv, .hmac = s_md_hmac, .ctx = &s_md_sha256_cfg,
    .hash_len = 32u, .block_len = 64u, .warm_up = s_md_warm, .name = "SHA256",
};
const duct_crypto_hash_t duct_crypto_ossl_sha512 = {
    .hash = s_md_hash, .hashv = s_md_hashv, .hmac = s_md_hmac, .ctx = &s_md_sha512_cfg,
    .hash_len = 64u, .block_len = 128u, .warm_up = s_md_warm, .name = "SHA512",
};

const duct_crypto_hash_t *duct_crypto_hash_ossl_blake2s(void) { return &duct_crypto_ossl_blake2s; }
const duct_crypto_hash_t *duct_crypto_hash_ossl_sha256(void)  { return &duct_crypto_ossl_sha256;  }
const duct_crypto_hash_t *duct_crypto_hash_ossl_sha512(void)  { return &duct_crypto_ossl_sha512;  }

typedef struct {
    const EVP_CIPHER *(*cipher)(void);
    const char         *alg_name;
} s_ossl_aead_cfg_t;

static bool s_aead_warm(void *prov_ctx)
{
    auto c = (const s_ossl_aead_cfg_t *)prov_ctx;
    auto cip = EVP_CIPHER_fetch(nullptr, c->alg_name, nullptr);
    bool ok = cip != nullptr;
    EVP_CIPHER_free(cip);
    return ok;
}

duct_zero_regs static bool s_aead_init(void *prov_ctx, void *ctx, duct_view_cu8 key, duct_aead_dir_t dir)
{
    auto cfg = (const s_ossl_aead_cfg_t *)prov_ctx;
    bool args_ok = cfg && ctx && key.data && key.size == 32u;
    duct_do_if(!args_ok, return false);
    auto slot = (EVP_CIPHER_CTX **)ctx;
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto c = EVP_CIPHER_CTX_new();
    duct_do_if(!c, return false);
    int ok = dir == aead_seal
        ? EVP_EncryptInit_ex(c, cfg->cipher(), nullptr, key.data, nullptr)
        : EVP_DecryptInit_ex(c, cfg->cipher(), nullptr, key.data, nullptr);
    if (ok != 1) {
        EVP_CIPHER_CTX_free(c);
        return false;
    }
    *slot = c;
    return true;
}

duct_zero_regs static void s_aead_fini([[maybe_unused]] void *prov_ctx, void *ctx)
{
    auto slot = (EVP_CIPHER_CTX **)ctx;
    EVP_CIPHER_CTX_free(*slot);
    *slot = nullptr;
}

duct_zero_regs static bool
s_aead_seal([[maybe_unused]] void *prov_ctx, void *ctx, duct_view_cu8 nonce,
            duct_view_cu8 ad, const duct_view_u8 *spans, size_t n_spans, duct_view_u8 out_ct_and_tag)
{
    auto c = ctx ? *(EVP_CIPHER_CTX **)ctx : nullptr;
    bool args_ok = c && nonce.data && nonce.size == 12u && (!ad.size || ad.data)
                && ad.size <= INT_MAX && (!n_spans || spans) && out_ct_and_tag.data;
    duct_do_if(!args_ok, return false);
    size_t total_pt = 0u;
    for (size_t i = 0u; i < n_spans; ++i) {
        bool span_ok = (!spans[i].size || spans[i].data) && spans[i].size <= INT_MAX
                    && !duct_ckd_add(&total_pt, total_pt, spans[i].size);
        duct_do_if(!span_ok, return false);
    }
    size_t need = 0u;
    bool ovf = duct_ckd_add(&need, total_pt, s_ossl_aead_tag_len);
    duct_do_if(ovf || out_ct_and_tag.size < need, return false);

    uint8_t *out = out_ct_and_tag.data;
    int len = 0;
    bool ok = EVP_EncryptInit_ex(c, nullptr, nullptr, nullptr, nonce.data) == 1;
    if (ok && ad.size)
        ok = EVP_EncryptUpdate(c, nullptr, &len, ad.data, (int)ad.size) == 1;
    int written = 0;
    for (size_t i = 0u; ok && i < n_spans; ++i) {
        if (spans[i].size) {
            ok = EVP_EncryptUpdate(c, out + written, &len, spans[i].data, (int)spans[i].size) == 1;
            written += len;
        }
    }
    int fin_len = 0;
    ok = ok && EVP_EncryptFinal_ex(c, out + written, &fin_len) == 1;
    written += fin_len;
    ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, (int)s_ossl_aead_tag_len, out + written) == 1;
    return ok;
}

duct_zero_regs static bool
s_aead_open([[maybe_unused]] void *prov_ctx, void *ctx, duct_view_cu8 nonce,
            duct_view_cu8 ad, duct_view_cu8 ct_and_tag, duct_view_u8 out_pt)
{
    auto c = ctx ? *(EVP_CIPHER_CTX **)ctx : nullptr;
    bool args_ok = c && nonce.data && nonce.size == 12u && (!ad.size || ad.data) && ad.size <= INT_MAX
                && ct_and_tag.data && ct_and_tag.size >= s_ossl_aead_tag_len;
    duct_do_if(!args_ok, return false);
    size_t pt_len = ct_and_tag.size - s_ossl_aead_tag_len;
    duct_do_if(pt_len > INT_MAX || (pt_len && (!out_pt.data || out_pt.size < pt_len)), return false);
    uint8_t tag[s_ossl_aead_tag_len];
    memcpy(tag, ct_and_tag.data + pt_len, sizeof tag);
    bool ok = EVP_DecryptInit_ex(c, nullptr, nullptr, nullptr, nonce.data) == 1;
    int len = 0;
    if (ok && ad.size)
        ok = EVP_DecryptUpdate(c, nullptr, &len, ad.data, (int)ad.size) == 1;
    if (ok && pt_len)
        ok = EVP_DecryptUpdate(c, out_pt.data, &len, ct_and_tag.data, (int)pt_len) == 1;
    ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, sizeof tag, tag) == 1;
    int fin_len = 0;
    uint8_t fin_sink = 0u;
    uint8_t *fin_dst = pt_len ? out_pt.data + len : &fin_sink;
    ok = ok && EVP_DecryptFinal_ex(c, fin_dst, &fin_len) == 1;
    if (!ok && pt_len)
        duct_secure_zero(out_pt.data, pt_len);
    return ok;
}

static s_ossl_aead_cfg_t s_aead_chacha_cfg = { EVP_chacha20_poly1305, "ChaCha20-Poly1305" };
static s_ossl_aead_cfg_t s_aead_aesgcm_cfg = { EVP_aes_256_gcm,       "AES-256-GCM"       };

const duct_crypto_aead_t duct_crypto_ossl_chachapoly = {
    .seal = s_aead_seal, .open = s_aead_open, .prov_ctx = &s_aead_chacha_cfg,
    .ctx_size = sizeof(EVP_CIPHER_CTX *), .key_len = 32u, .nonce_len = 12u, .tag_len = s_ossl_aead_tag_len,
    .nonce_fmt = nonce_le64_tail, .warm_up = s_aead_warm, .init = s_aead_init, .fini = s_aead_fini,
    .name = "ChaChaPoly",
};

const duct_crypto_aead_t duct_crypto_ossl_aes256gcm = {
    .seal = s_aead_seal, .open = s_aead_open, .prov_ctx = &s_aead_aesgcm_cfg,
    .ctx_size = sizeof(EVP_CIPHER_CTX *), .key_len = 32u, .nonce_len = 12u, .tag_len = s_ossl_aead_tag_len,
    .nonce_fmt = nonce_be64_tail, .warm_up = s_aead_warm, .init = s_aead_init, .fini = s_aead_fini,
    .name = "AESGCM",
};

const duct_crypto_aead_t *duct_crypto_aead_ossl_chachapoly(void) { return &duct_crypto_ossl_chachapoly; }
const duct_crypto_aead_t *duct_crypto_aead_ossl_aes256gcm(void)  { return &duct_crypto_ossl_aes256gcm;  }

duct_zero_regs static bool s_is_all_zero_kex(size_t n, const uint8_t p[static n])
{
    uint8_t acc = 0u;
    for (size_t i = 0u; i < n; ++i)
        acc |= p[i];
    return acc == 0u;
}

static bool s_x25519_warm([[maybe_unused]] void *ctx)
{
    auto km = EVP_KEYMGMT_fetch(nullptr, "X25519", nullptr);
    auto ke = EVP_KEYEXCH_fetch(nullptr, "X25519", nullptr);
    bool ok = km && ke;
    EVP_KEYMGMT_free(km);
    EVP_KEYEXCH_free(ke);
    return ok;
}

duct_zero_regs static bool s_x25519_from_priv([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                                              duct_view_u8 pub, duct_view_u8 wire_pub)
{
    bool args_ok = priv.data && priv.size == 32u && pub.data && pub.size >= 32u
                && (!wire_pub.data ? wire_pub.size == 0u : wire_pub.size >= 32u);
    duct_do_if(!args_ok, return false);
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data, 32u);
    duct_do_if(!pkey, return false);
    size_t pub_len = 32u;
    bool ok = EVP_PKEY_get_raw_public_key(pkey, pub.data, &pub_len) == 1 && pub_len == 32u;
    EVP_PKEY_free(pkey);
    duct_do_if(!ok, return false);
    if (wire_pub.data)
        memcpy(wire_pub.data, pub.data, 32u);
    return true;
}

duct_zero_regs static bool s_x25519_keygen([[maybe_unused]] void *ctx, duct_view_u8 priv,
                                           duct_view_u8 pub, duct_view_u8 wire_pub)
{
    bool args_ok = priv.data && priv.size >= 32u && pub.data && pub.size >= 32u
                && (!wire_pub.data ? wire_pub.size == 0u : wire_pub.size >= 32u);
    duct_do_if(!args_ok, return false);
    if (RAND_priv_bytes(priv.data, 32) != 1)
        return false;
    priv.data[0] &= 248u;
    priv.data[31] = (uint8_t)((priv.data[31] & 127u) | 64u);
    if (!s_x25519_from_priv(nullptr, (duct_view_cu8){ priv.data, 32u }, pub, wire_pub)) {
        duct_secure_zero(priv.data, 32u);
        return false;
    }
    return true;
}

duct_zero_regs static bool s_x25519_dh([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                                       [[maybe_unused]] duct_view_cu8 own_wire_pub,
                                       duct_view_cu8 peer_wire_pub, duct_view_u8 out_ss)
{
    bool args_ok = priv.data && priv.size == 32u && peer_wire_pub.data && peer_wire_pub.size == 32u
                && out_ss.data && out_ss.size >= 32u;
    duct_do_if(!args_ok, return false);
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto privkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data, 32u);
    duct_do_if(!privkey, return false);
    auto pubkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_wire_pub.data, 32u);
    auto dctx = pubkey ? EVP_PKEY_CTX_new(privkey, nullptr) : nullptr;
    size_t outlen = 32u;
    bool ok = dctx && EVP_PKEY_derive_init(dctx) == 1
           && EVP_PKEY_derive_set_peer(dctx, pubkey) == 1
           && EVP_PKEY_derive(dctx, out_ss.data, &outlen) == 1
           && outlen == 32u && !s_is_all_zero_kex(32u, out_ss.data);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(pubkey);
    EVP_PKEY_free(privkey);
    if (!ok)
        duct_secure_zero(out_ss.data, 32u);
    return ok;
}

duct_zero_regs static bool s_ec_pub_from_bn_grp(const EC_GROUP *grp, const BIGNUM *bn, uint8_t out_pub[static 33])
{
    const BIGNUM *order = EC_GROUP_get0_order(grp);
    bool ok = bn && !BN_is_zero(bn) && order && BN_cmp(bn, order) < 0;
    auto pt = ok ? EC_POINT_new(grp) : nullptr;
    ok = pt && EC_POINT_mul(grp, pt, bn, nullptr, nullptr, nullptr) == 1
      && !EC_POINT_is_at_infinity(grp, pt)
      && EC_POINT_point2oct(grp, pt, POINT_CONVERSION_COMPRESSED, out_pub, 33u, nullptr) == 33u;
    EC_POINT_free(pt);
    return ok;
}

duct_zero_regs static bool s_ec_pub_from_bn(int nid, const BIGNUM *bn, uint8_t out_pub[static 33])
{
    auto grp = EC_GROUP_new_by_curve_name(nid);
    duct_do_if(!grp, return false);
    bool ok = s_ec_pub_from_bn_grp(grp, bn, out_pub);
    EC_GROUP_free(grp);
    return ok;
}

duct_zero_regs static bool s_ec_pub_from_priv_raw(int nid, const uint8_t priv[static 32], uint8_t pub_buf[static 33])
{
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    BIGNUM *bn = BN_bin2bn(priv, 32, nullptr);
    duct_do_if(!bn, return false);
    bool ok = s_ec_pub_from_bn(nid, bn, pub_buf);
    BN_clear_free(bn);
    return ok;
}

duct_zero_regs static EVP_PKEY *s_ec_pkey_from_priv(int nid, const char *grp_name,
                                                     const uint8_t priv[static 32], uint8_t pub_buf[static 33])
{
    bool pub_ok = s_ec_pub_from_priv_raw(nid, priv, pub_buf);
    duct_do_if(!pub_ok, return nullptr);
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    BIGNUM *bn = BN_bin2bn(priv, 32, nullptr);
    duct_do_if(!bn, return nullptr);
    auto bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = nullptr;
    EVP_PKEY *pkey = nullptr;
    auto kctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    if (bld && kctx
        && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, grp_name, strlen(grp_name)) == 1
        && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, bn) == 1
        && OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub_buf, 33u) == 1) {
        params = OSSL_PARAM_BLD_to_param(bld);
        if (params && EVP_PKEY_fromdata_init(kctx) == 1)
            duct_discard EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_KEYPAIR, params);
    }
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    EVP_PKEY_CTX_free(kctx);
    BN_clear_free(bn);
    return pkey;
}

static EVP_PKEY *s_ec_pkey_from_pub(const char *grp_name, const uint8_t pub_buf[static 33])
{
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto pctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    auto bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = nullptr;
    EVP_PKEY *pubkey = nullptr;
    if (pctx && bld
        && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, grp_name, strlen(grp_name)) == 1
        && OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub_buf, 33u) == 1) {
        params = OSSL_PARAM_BLD_to_param(bld);
        if (params && EVP_PKEY_fromdata_init(pctx) == 1)
            duct_discard EVP_PKEY_fromdata(pctx, &pubkey, EVP_PKEY_PUBLIC_KEY, params);
    }
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    EVP_PKEY_CTX_free(pctx);
    return pubkey;
}

duct_zero_regs static bool s_ec_keygen_raw(int nid, uint8_t priv[static 32], uint8_t pub[static 33])
{
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto grp = EC_GROUP_new_by_curve_name(nid);
    BIGNUM *bn = grp ? BN_secure_new() : nullptr;
    const BIGNUM *order = grp ? EC_GROUP_get0_order(grp) : nullptr;
    bool ok = grp && bn && order;
    if (ok) {
        do {
            ok = BN_priv_rand_range(bn, order) == 1;
        } while (ok && BN_is_zero(bn));
    }
    ok = ok && BN_bn2binpad(bn, priv, 32) == 32 && s_ec_pub_from_bn_grp(grp, bn, pub);
    BN_clear_free(bn);
    EC_GROUP_free(grp);
    if (!ok) {
        duct_secure_zero(priv, 32u);
        return false;
    }
    return true;
}

static bool s_secp256k1_warm([[maybe_unused]] void *ctx)
{
    auto km = EVP_KEYMGMT_fetch(nullptr, "EC", nullptr);
    auto ke = EVP_KEYEXCH_fetch(nullptr, "ECDH", nullptr);
    auto warm_pk = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp256k1");
    bool ok = km && ke && warm_pk;
    EVP_PKEY_free(warm_pk);
    EVP_KEYMGMT_free(km);
    EVP_KEYEXCH_free(ke);
    return ok;
}

duct_zero_regs static bool s_secp256k1_keygen([[maybe_unused]] void *ctx, duct_view_u8 priv,
                                              duct_view_u8 pub, duct_view_u8 wire_pub)
{
    bool args_ok = priv.data && priv.size >= 32u && pub.data && pub.size >= 33u
                && (!wire_pub.data ? wire_pub.size == 0u : wire_pub.size >= 33u);
    duct_do_if(!args_ok, return false);
    bool ok = s_ec_keygen_raw(NID_secp256k1, priv.data, pub.data);
    duct_do_if(!ok, return false);
    if (wire_pub.data)
        memcpy(wire_pub.data, pub.data, 33u);
    return true;
}

duct_zero_regs static bool s_secp256k1_from_priv([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                                                 duct_view_u8 pub, duct_view_u8 wire_pub)
{
    bool args_ok = priv.data && priv.size == 32u && pub.data && pub.size >= 33u
                && (!wire_pub.data ? wire_pub.size == 0u : wire_pub.size >= 33u);
    duct_do_if(!args_ok, return false);
    bool ok = s_ec_pub_from_priv_raw(NID_secp256k1, priv.data, pub.data);
    duct_do_if(!ok, return false);
    if (wire_pub.data)
        memcpy(wire_pub.data, pub.data, 33u);
    return true;
}

duct_zero_regs static bool s_secp256k1_dh([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                                          [[maybe_unused]] duct_view_cu8 own_wire_pub,
                                          duct_view_cu8 peer_wire_pub, duct_view_u8 out_ss)
{
    bool args_ok = priv.data && priv.size == 32u && peer_wire_pub.data && peer_wire_pub.size == 33u
                && out_ss.data && out_ss.size >= 32u;
    duct_do_if(!args_ok, return false);
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    uint8_t own_pub[33];
    auto privkey = s_ec_pkey_from_priv(NID_secp256k1, "secp256k1", priv.data, own_pub);
    duct_do_if(!privkey, return false);
    auto pubkey = s_ec_pkey_from_pub("secp256k1", peer_wire_pub.data);
    auto dctx = pubkey ? EVP_PKEY_CTX_new(privkey, nullptr) : nullptr;
    size_t outlen = 32u;
    bool ok = dctx && EVP_PKEY_derive_init(dctx) == 1
           && EVP_PKEY_derive_set_peer(dctx, pubkey) == 1
           && EVP_PKEY_derive(dctx, out_ss.data, &outlen) == 1
           && outlen == 32u && !s_is_all_zero_kex(32u, out_ss.data);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(pubkey);
    EVP_PKEY_free(privkey);
    if (!ok)
        duct_secure_zero(out_ss.data, 32u);
    return ok;
}

duct_zero_regs static EVP_PKEY *s_ossl_pkey_from_raw(const char *alg, const char *pname,
                                                     const void *buf, size_t len, int sel)
{
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto ctx = EVP_PKEY_CTX_new_from_name(nullptr, alg, nullptr);
    OSSL_PARAM params[2] = { /* bounded OSSL_PARAM pair + sentinel */
        OSSL_PARAM_construct_octet_string(pname, (void *)buf, len),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY *pk = nullptr;
    if (ctx && EVP_PKEY_fromdata_init(ctx) == 1)
        duct_discard EVP_PKEY_fromdata(ctx, &pk, sel, params);
    duct_secure_zero(params, sizeof params);
    EVP_PKEY_CTX_free(ctx);
    return pk;
}

duct_zero_regs static bool s_ossl_keygen_raw(const char *alg, uint32_t priv_len, uint8_t priv[static priv_len],
                                             uint32_t pub_len, uint8_t pub[static pub_len])
{
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto pk = EVP_PKEY_Q_keygen(nullptr, nullptr, alg);
    duct_do_if(!pk, return false);
    size_t prl = priv_len, pul = pub_len;
    bool ok = EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PRIV_KEY, priv, prl, &prl) == 1
           && prl == priv_len
           && EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, pub, pul, &pul) == 1
           && pul == pub_len;
    EVP_PKEY_free(pk);
    if (!ok)
        duct_secure_zero(priv, priv_len);
    return ok;
}

duct_zero_regs static bool s_ossl_pub_from_priv_raw(const char *alg, uint32_t priv_len,
                                                    const uint8_t priv[static priv_len],
                                                    uint32_t pub_len, uint8_t pub[static pub_len])
{
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto pk = s_ossl_pkey_from_raw(alg, OSSL_PKEY_PARAM_PRIV_KEY, priv, priv_len, EVP_PKEY_KEYPAIR);
    duct_do_if(!pk, return false);
    size_t pul = pub_len;
    bool ok = EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, pub, pul, &pul) == 1
           && pul == pub_len;
    EVP_PKEY_free(pk);
    return ok;
}

const duct_crypto_kex_t duct_crypto_ossl_x25519 = {
    .name = "25519", .kind = kex_dh, .ss_len = 32u,
    .priv_len = 32u, .pub_len = 32u, .wire_pub_len = 32u, .ct_len = 32u,
    .warm_up = s_x25519_warm, .keygen = s_x25519_keygen, .from_priv = s_x25519_from_priv,
    .dh = s_x25519_dh,
};

const duct_crypto_kex_t duct_crypto_ossl_secp256k1 = {
    .name = "secp256k1", .kind = kex_dh, .ss_len = 32u,
    .priv_len = 32u, .pub_len = 33u, .wire_pub_len = 33u, .ct_len = 33u,
    .warm_up = s_secp256k1_warm, .keygen = s_secp256k1_keygen, .from_priv = s_secp256k1_from_priv,
    .dh = s_secp256k1_dh,
};

const duct_crypto_kex_t *duct_crypto_kex_ossl_x25519(void)    { return &duct_crypto_ossl_x25519;    }
const duct_crypto_kex_t *duct_crypto_kex_ossl_secp256k1(void) { return &duct_crypto_ossl_secp256k1; }

duct_zero_regs static bool s_pkey_digest_sign(EVP_PKEY *pkey, const char *mdname, duct_view_cu8 msg,
                                              duct_view_u8 out_sig, size_t *out_sig_len)
{
    auto mctx = EVP_MD_CTX_new();
    size_t slen = out_sig.size;
    bool ok = mctx
           && EVP_DigestSignInit_ex(mctx, nullptr, mdname, nullptr, nullptr, pkey, nullptr) == 1
           && EVP_DigestSign(mctx, out_sig.data, &slen, msg.data, msg.size) == 1;
    EVP_MD_CTX_free(mctx);
    if (ok)
        *out_sig_len = slen;
    return ok;
}

static bool s_pkey_digest_verify(EVP_PKEY *pkey, const char *mdname,
                                 duct_view_cu8 msg, duct_view_cu8 sig)
{
    auto mctx = EVP_MD_CTX_new();
    bool ok = mctx
           && EVP_DigestVerifyInit_ex(mctx, nullptr, mdname, nullptr, nullptr, pkey, nullptr) == 1
           && EVP_DigestVerify(mctx, sig.data, sig.size, msg.data, msg.size) == 1;
    EVP_MD_CTX_free(mctx);
    return ok;
}

typedef struct {
    const char *alg_name;
    const char *md_name;
    uint32_t    priv_len;
    uint32_t    pub_len;
    uint32_t    sig_max;
} s_ossl_raw_sig_cfg_t;

static bool s_raw_sig_warm(void *ctx)
{
    auto c = (const s_ossl_raw_sig_cfg_t *)ctx;
    auto km = EVP_KEYMGMT_fetch(nullptr, c->alg_name, nullptr);
    auto sg = EVP_SIGNATURE_fetch(nullptr, c->alg_name, nullptr);
    bool ok = km && sg;
    EVP_KEYMGMT_free(km);
    EVP_SIGNATURE_free(sg);
    return ok;
}

duct_zero_regs static bool s_raw_sig_keygen(void *ctx, duct_view_u8 priv, duct_view_u8 pub)
{
    auto c = (const s_ossl_raw_sig_cfg_t *)ctx;
    duct_do_if(!priv.data || priv.size < c->priv_len || !pub.data || pub.size < c->pub_len, return false);
    return s_ossl_keygen_raw(c->alg_name, c->priv_len, priv.data, c->pub_len, pub.data);
}

duct_zero_regs static bool s_raw_sig_from_priv(void *ctx, duct_view_cu8 priv, duct_view_u8 pub)
{
    auto c = (const s_ossl_raw_sig_cfg_t *)ctx;
    duct_do_if(!priv.data || priv.size != c->priv_len || !pub.data || pub.size < c->pub_len, return false);
    return s_ossl_pub_from_priv_raw(c->alg_name, c->priv_len, priv.data, c->pub_len, pub.data);
}

duct_zero_regs static bool s_raw_sig_sign(void *ctx, duct_view_cu8 priv, duct_view_cu8 msg,
                                          duct_view_u8 out_sig, size_t *out_sig_len)
{
    auto c = (const s_ossl_raw_sig_cfg_t *)ctx;
    bool args_ok = priv.data && priv.size == c->priv_len && (!msg.size || msg.data)
                && out_sig.data && out_sig.size >= c->sig_max && out_sig_len;
    duct_do_if(!args_ok, return false);
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto pk = s_ossl_pkey_from_raw(c->alg_name, OSSL_PKEY_PARAM_PRIV_KEY,
                                   priv.data, priv.size, EVP_PKEY_KEYPAIR);
    duct_do_if(!pk, return false);
    bool ok = s_pkey_digest_sign(pk, c->md_name, msg, out_sig, out_sig_len);
    EVP_PKEY_free(pk);
    return ok;
}

static bool s_raw_sig_verify(void *ctx, duct_view_cu8 pub, duct_view_cu8 msg, duct_view_cu8 sig)
{
    auto c = (const s_ossl_raw_sig_cfg_t *)ctx;
    bool args_ok = pub.data && pub.size == c->pub_len && (!msg.size || msg.data)
                && sig.data && sig.size > 0u && sig.size <= c->sig_max;
    duct_do_if(!args_ok, return false);
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto pk = s_ossl_pkey_from_raw(c->alg_name, OSSL_PKEY_PARAM_PUB_KEY,
                                   pub.data, pub.size, EVP_PKEY_PUBLIC_KEY);
    duct_do_if(!pk, return false);
    bool ok = s_pkey_digest_verify(pk, c->md_name, msg, sig);
    EVP_PKEY_free(pk);
    return ok;
}

static bool s_p256_warm([[maybe_unused]] void *ctx)
{
    auto km = EVP_KEYMGMT_fetch(nullptr, "EC", nullptr);
    auto sg = EVP_SIGNATURE_fetch(nullptr, "ECDSA", nullptr);
    auto md = EVP_MD_fetch(nullptr, "SHA256", nullptr);
    auto pk = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    bool ok = km && sg && md && pk;
    EVP_PKEY_free(pk);
    EVP_KEYMGMT_free(km);
    EVP_SIGNATURE_free(sg);
    EVP_MD_free(md);
    return ok;
}

duct_zero_regs static bool s_p256_keygen([[maybe_unused]] void *ctx, duct_view_u8 priv, duct_view_u8 pub)
{
    duct_do_if(!priv.data || priv.size < 32u || !pub.data || pub.size < 33u, return false);
    return s_ec_keygen_raw(NID_X9_62_prime256v1, priv.data, pub.data);
}

duct_zero_regs static bool s_p256_from_priv([[maybe_unused]] void *ctx, duct_view_cu8 priv, duct_view_u8 pub)
{
    duct_do_if(!priv.data || priv.size != 32u || !pub.data || pub.size < 33u, return false);
    return s_ec_pub_from_priv_raw(NID_X9_62_prime256v1, priv.data, pub.data);
}

duct_zero_regs static bool s_p256_sign([[maybe_unused]] void *ctx, duct_view_cu8 priv, duct_view_cu8 msg,
                                       duct_view_u8 out_sig, size_t *out_sig_len)
{
    bool args_ok = priv.data && priv.size == 32u && (!msg.size || msg.data)
                && out_sig.data && out_sig.size >= 72u && out_sig_len;
    duct_do_if(!args_ok, return false);
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    uint8_t pub_tmp[33]; /* compressed P-256 point built alongside scalar for EVP_PKEY_KEYPAIR */
    auto pk = s_ec_pkey_from_priv(NID_X9_62_prime256v1, "P-256", priv.data, pub_tmp);
    duct_do_if(!pk, return false);
    bool ok = s_pkey_digest_sign(pk, "SHA256", msg, out_sig, out_sig_len);
    EVP_PKEY_free(pk);
    return ok;
}

static bool s_p256_verify([[maybe_unused]] void *ctx, duct_view_cu8 pub, duct_view_cu8 msg, duct_view_cu8 sig)
{
    bool args_ok = pub.data && pub.size == 33u && (!msg.size || msg.data)
                && sig.data && sig.size > 0u && sig.size <= 72u;
    duct_do_if(!args_ok, return false);
    auto pk = s_ec_pkey_from_pub("P-256", pub.data);
    duct_do_if(!pk, return false);
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    bool ok = s_pkey_digest_verify(pk, "SHA256", msg, sig);
    EVP_PKEY_free(pk);
    return ok;
}

static s_ossl_raw_sig_cfg_t s_ed25519_cfg = { "ED25519",   nullptr, 32u,   32u,   64u   };

const duct_crypto_sig_t duct_crypto_ossl_ed25519 = {
    .name = "Ed25519", .ctx = &s_ed25519_cfg, .priv_len = 32u, .pub_len = 32u, .sig_max = 64u,
    .warm_up = s_raw_sig_warm, .keygen = s_raw_sig_keygen, .from_priv = s_raw_sig_from_priv,
    .sign = s_raw_sig_sign, .verify = s_raw_sig_verify,
};

const duct_crypto_sig_t duct_crypto_ossl_ecdsa_p256 = {
    .name = "ECDSA-P256", .priv_len = 32u, .pub_len = 33u, .sig_max = 72u,
    .warm_up = s_p256_warm, .keygen = s_p256_keygen, .from_priv = s_p256_from_priv,
    .sign = s_p256_sign, .verify = s_p256_verify,
};

const duct_crypto_sig_t *duct_crypto_sig_ossl_ed25519(void)    { return &duct_crypto_ossl_ed25519;    }
const duct_crypto_sig_t *duct_crypto_sig_ossl_ecdsa_p256(void) { return &duct_crypto_ossl_ecdsa_p256; }
