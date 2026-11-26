/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software */

#include "duct_crypto_ossl.h"
#include "duct_crypto_ossl_internal.h"
#include "duct_core.h"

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

static constexpr unsigned s_scope_blocks_max = 128u;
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
    EVP_MAC_free(EVP_MAC_fetch(nullptr, "HMAC", nullptr));
    EVP_KEYMGMT_free(EVP_KEYMGMT_fetch(nullptr, "X25519", nullptr));
    EVP_KEYEXCH_free(EVP_KEYEXCH_fetch(nullptr, "X25519", nullptr));
    EVP_KEYMGMT_free(EVP_KEYMGMT_fetch(nullptr, "EC", nullptr));
    EVP_KEYEXCH_free(EVP_KEYEXCH_fetch(nullptr, "ECDH", nullptr));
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

duct_zero_regs static bool s_md_hash(void *ctx, const void *data, size_t len, uint8_t *out)
{
    auto c = (const s_ossl_md_cfg_t *)ctx;
    unsigned int outlen = 0u;
    return EVP_Digest(data, len, out, &outlen, c->md(), nullptr) == 1 && outlen == c->out_len;
}

duct_zero_regs static bool s_md_hashv(void *ctx, const duct_view_cu8 *iov, size_t n, uint8_t *out)
{
    auto c = (const s_ossl_md_cfg_t *)ctx;
    auto mctx = EVP_MD_CTX_new();
    duct_do_if(!mctx, return false);
    bool ok = EVP_DigestInit_ex(mctx, c->md(), nullptr) == 1;
    for (size_t i = 0u; ok && i < n; ++i)
        if (iov[i].size)
            ok = EVP_DigestUpdate(mctx, iov[i].data, iov[i].size) == 1;
    unsigned int outlen = 0u;
    ok = ok && EVP_DigestFinal_ex(mctx, out, &outlen) == 1 && outlen == c->out_len;
    EVP_MD_CTX_free(mctx);
    return ok;
}

duct_zero_regs static bool s_md_hmac(void *ctx, const void *key, size_t klen,
                                     const void *data, size_t dlen, uint8_t *out)
{
    auto c = (const s_ossl_md_cfg_t *)ctx;
    duct_do_if(klen > INT_MAX, return false);
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    unsigned int outlen = 0u;
    bool ok = HMAC(c->md(), key, (int)klen, (const unsigned char *)data, dlen, out, &outlen) != nullptr
           && outlen == c->out_len;
    return ok;
}

static s_ossl_md_cfg_t s_md_blake2s_cfg = { EVP_blake2s256, "BLAKE2S-256", 32u };
static s_ossl_md_cfg_t s_md_sha256_cfg  = { EVP_sha256,     "SHA256",      32u };
static s_ossl_md_cfg_t s_md_sha512_cfg  = { EVP_sha512,     "SHA512",      64u };

static const duct_crypto_hash_t s_hash_blake2s = {
    .name = "BLAKE2s", .ctx = &s_md_blake2s_cfg, .hash_len = 32u, .block_len = 64u,
    .warm_up = s_md_warm, .hash = s_md_hash, .hashv = s_md_hashv, .hmac = s_md_hmac,
};
static const duct_crypto_hash_t s_hash_sha256 = {
    .name = "SHA256", .ctx = &s_md_sha256_cfg, .hash_len = 32u, .block_len = 64u,
    .warm_up = s_md_warm, .hash = s_md_hash, .hashv = s_md_hashv, .hmac = s_md_hmac,
};
static const duct_crypto_hash_t s_hash_sha512 = {
    .name = "SHA512", .ctx = &s_md_sha512_cfg, .hash_len = 64u, .block_len = 128u,
    .warm_up = s_md_warm, .hash = s_md_hash, .hashv = s_md_hashv, .hmac = s_md_hmac,
};

const duct_crypto_hash_t *duct_crypto_hash_ossl_blake2s(void) { return &s_hash_blake2s; }
const duct_crypto_hash_t *duct_crypto_hash_ossl_sha256(void)  { return &s_hash_sha256;  }
const duct_crypto_hash_t *duct_crypto_hash_ossl_sha512(void)  { return &s_hash_sha512;  }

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

duct_zero_regs static bool s_aead_init(void *prov_ctx, void *ctx, const uint8_t *key, duct_aead_dir_t dir)
{
    auto cfg = (const s_ossl_aead_cfg_t *)prov_ctx;
    auto slot = (EVP_CIPHER_CTX **)ctx;
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto c = EVP_CIPHER_CTX_new();
    duct_do_if(!c, return false);
    int ok = dir == aead_seal
        ? EVP_EncryptInit_ex(c, cfg->cipher(), nullptr, key, nullptr)
        : EVP_DecryptInit_ex(c, cfg->cipher(), nullptr, key, nullptr);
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
s_aead_seal([[maybe_unused]] void *prov_ctx, void *ctx, const uint8_t *nonce,
            duct_view_cu8 ad, const duct_view_u8 *spans, size_t n_spans, uint8_t *out_ct_and_tag)
{
    auto c = *(EVP_CIPHER_CTX **)ctx;
    duct_do_if(!c || ad.size > INT_MAX, return false);
    int len = 0;
    bool ok = EVP_EncryptInit_ex(c, nullptr, nullptr, nullptr, nonce) == 1;
    if (ok && ad.size)
        ok = EVP_EncryptUpdate(c, nullptr, &len, ad.data, (int)ad.size) == 1;
    int written = 0;
    for (size_t i = 0u; ok && i < n_spans; ++i) {
        duct_do_if(spans[i].size > INT_MAX, ok = false; break);
        if (spans[i].size) {
            ok = EVP_EncryptUpdate(c, out_ct_and_tag + written, &len,
                                   spans[i].data, (int)spans[i].size) == 1;
            written += len;
        }
    }
    int fin_len = 0;
    ok = ok && EVP_EncryptFinal_ex(c, out_ct_and_tag + written, &fin_len) == 1;
    written += fin_len;
    ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, (int)s_ossl_aead_tag_len, out_ct_and_tag + written) == 1;
    return ok;
}

duct_zero_regs static bool
s_aead_open([[maybe_unused]] void *prov_ctx, void *ctx, const uint8_t *nonce,
            duct_view_cu8 ad, duct_view_cu8 ct_and_tag, uint8_t *out_pt)
{
    auto c = *(EVP_CIPHER_CTX **)ctx;
    duct_do_if(!c || ct_and_tag.size < s_ossl_aead_tag_len || ad.size > INT_MAX, return false);
    size_t pt_len = ct_and_tag.size - s_ossl_aead_tag_len;
    duct_do_if(pt_len > INT_MAX, return false);
    uint8_t tag[s_ossl_aead_tag_len];
    memcpy(tag, ct_and_tag.data + pt_len, sizeof tag);
    bool ok = EVP_DecryptInit_ex(c, nullptr, nullptr, nullptr, nonce) == 1;
    int len = 0;
    if (ok && ad.size)
        ok = EVP_DecryptUpdate(c, nullptr, &len, ad.data, (int)ad.size) == 1;
    if (ok && pt_len)
        ok = EVP_DecryptUpdate(c, out_pt, &len, ct_and_tag.data, (int)pt_len) == 1;
    ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, sizeof tag, tag) == 1;
    int fin_len = 0;
    ok = ok && EVP_DecryptFinal_ex(c, out_pt + len, &fin_len) == 1;
    if (!ok)
        duct_secure_zero(out_pt, pt_len);
    return ok;
}

static s_ossl_aead_cfg_t s_aead_chacha_cfg = { EVP_chacha20_poly1305, "ChaCha20-Poly1305" };
static s_ossl_aead_cfg_t s_aead_aesgcm_cfg = { EVP_aes_256_gcm,       "AES-256-GCM"       };

static const duct_crypto_aead_t s_aead_chachapoly = {
    .seal = s_aead_seal, .open = s_aead_open, .prov_ctx = &s_aead_chacha_cfg,
    .ctx_size = sizeof(EVP_CIPHER_CTX *), .key_len = 32u, .nonce_len = 12u, .tag_len = s_ossl_aead_tag_len,
    .nonce_fmt = nonce_le64_tail, .warm_up = s_aead_warm, .init = s_aead_init, .fini = s_aead_fini,
    .name = "ChaChaPoly",
};

static const duct_crypto_aead_t s_aead_aes256gcm = {
    .seal = s_aead_seal, .open = s_aead_open, .prov_ctx = &s_aead_aesgcm_cfg,
    .ctx_size = sizeof(EVP_CIPHER_CTX *), .key_len = 32u, .nonce_len = 12u, .tag_len = s_ossl_aead_tag_len,
    .nonce_fmt = nonce_be64_tail, .warm_up = s_aead_warm, .init = s_aead_init, .fini = s_aead_fini,
    .name = "AESGCM",
};

const duct_crypto_aead_t *duct_crypto_aead_ossl_chachapoly(void) { return &s_aead_chachapoly; }
const duct_crypto_aead_t *duct_crypto_aead_ossl_aes256gcm(void)  { return &s_aead_aes256gcm;  }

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

duct_zero_regs static bool s_x25519_keygen([[maybe_unused]] void *ctx, uint8_t *priv,
                                           uint8_t *pub, uint8_t *wire_pub)
{
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
    duct_do_if(!pkey, return false);
    size_t priv_len = 32u, pub_len = 32u;
    bool ok = EVP_PKEY_get_raw_private_key(pkey, priv, &priv_len) == 1 && priv_len == 32u
           && EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len) == 1 && pub_len == 32u;
    EVP_PKEY_free(pkey);
    if (!ok) {
        duct_secure_zero(priv, 32u);
        return false;
    }
    memcpy(wire_pub, pub, 32u);
    return true;
}

duct_zero_regs static bool s_x25519_from_priv([[maybe_unused]] void *ctx, const uint8_t *priv,
                                              uint8_t *pub, uint8_t *wire_pub)
{
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv, 32u);
    duct_do_if(!pkey, return false);
    size_t pub_len = 32u;
    bool ok = EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len) == 1 && pub_len == 32u;
    EVP_PKEY_free(pkey);
    duct_do_if(!ok, return false);
    memcpy(wire_pub, pub, 32u);
    return true;
}

duct_zero_regs static bool s_x25519_dh([[maybe_unused]] void *ctx, const uint8_t *priv,
                                       [[maybe_unused]] const uint8_t *own_wire_pub,
                                       const uint8_t *peer_wire_pub, uint8_t *out_ss)
{
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto privkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv, 32u);
    duct_do_if(!privkey, return false);
    auto pubkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_wire_pub, 32u);
    auto dctx = pubkey ? EVP_PKEY_CTX_new(privkey, nullptr) : nullptr;
    size_t outlen = 32u;
    bool ok = dctx && EVP_PKEY_derive_init(dctx) == 1
           && EVP_PKEY_derive_set_peer(dctx, pubkey) == 1
           && EVP_PKEY_derive(dctx, out_ss, &outlen) == 1
           && outlen == 32u && !s_is_all_zero_kex(32u, out_ss);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(pubkey);
    EVP_PKEY_free(privkey);
    if (!ok)
        duct_secure_zero(out_ss, 32u);
    return ok;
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

duct_zero_regs static bool s_secp256k1_pub_from_bn(const BIGNUM *bn, uint8_t out_pub[static 33])
{
    auto grp = EC_GROUP_new_by_curve_name(NID_secp256k1);
    duct_do_if(!grp, return false);
    const BIGNUM *order = EC_GROUP_get0_order(grp);
    bool ok = bn && !BN_is_zero(bn) && order && BN_cmp(bn, order) < 0;
    auto pt = ok ? EC_POINT_new(grp) : nullptr;
    ok = pt && EC_POINT_mul(grp, pt, bn, nullptr, nullptr, nullptr) == 1
      && !EC_POINT_is_at_infinity(grp, pt)
      && EC_POINT_point2oct(grp, pt, POINT_CONVERSION_COMPRESSED, out_pub, 33u, nullptr) == 33u;
    EC_POINT_free(pt);
    EC_GROUP_free(grp);
    return ok;
}

duct_zero_regs static EVP_PKEY *s_secp256k1_pkey_from_priv(const uint8_t priv[static 32], uint8_t pub_buf[static 33])
{
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    BIGNUM *bn = BN_bin2bn(priv, 32, nullptr);
    duct_do_if(!bn, return nullptr);
    bool pub_ok = s_secp256k1_pub_from_bn(bn, pub_buf);
    if (!pub_ok) {
        BN_clear_free(bn);
        return nullptr;
    }
    auto bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = nullptr;
    EVP_PKEY *pkey = nullptr;
    auto kctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    char grp_name[] = "secp256k1";
    if (bld && kctx
        && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, grp_name, sizeof grp_name - 1u) == 1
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

duct_zero_regs static bool s_secp256k1_keygen([[maybe_unused]] void *ctx, uint8_t *priv,
                                              uint8_t *pub, uint8_t *wire_pub)
{
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    auto pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp256k1");
    duct_do_if(!pkey, return false);
    BIGNUM *bn = nullptr;
    bool ok = EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &bn) == 1
           && bn && BN_bn2binpad(bn, priv, 32) == 32
           && s_secp256k1_pub_from_bn(bn, pub);
    BN_clear_free(bn);
    EVP_PKEY_free(pkey);
    if (!ok) {
        duct_secure_zero(priv, 32u);
        return false;
    }
    memcpy(wire_pub, pub, 33u);
    return true;
}

duct_zero_regs static bool s_secp256k1_from_priv([[maybe_unused]] void *ctx, const uint8_t *priv,
                                                 uint8_t *pub, uint8_t *wire_pub)
{
    [[gnu::cleanup(duct_ossl_scope_leave)]] bool outer = duct_ossl_scope_enter();
    BIGNUM *bn = BN_bin2bn(priv, 32, nullptr);
    duct_do_if(!bn, return false);
    bool ok = s_secp256k1_pub_from_bn(bn, pub);
    BN_clear_free(bn);
    duct_do_if(!ok, return false);
    memcpy(wire_pub, pub, 33u);
    return true;
}

duct_zero_regs static bool s_secp256k1_dh([[maybe_unused]] void *ctx, const uint8_t *priv,
                                          [[maybe_unused]] const uint8_t *own_wire_pub,
                                          const uint8_t *peer_wire_pub, uint8_t *out_ss)
{
    uint8_t own_pub[33];
    auto privkey = s_secp256k1_pkey_from_priv(priv, own_pub);
    duct_do_if(!privkey, return false);

    auto pctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    auto bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = nullptr;
    EVP_PKEY *pubkey = nullptr;
    char grp_name[] = "secp256k1";
    if (pctx && bld
        && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, grp_name, sizeof grp_name - 1u) == 1
        && OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, peer_wire_pub, 33u) == 1) {
        params = OSSL_PARAM_BLD_to_param(bld);
        if (params && EVP_PKEY_fromdata_init(pctx) == 1)
            duct_discard EVP_PKEY_fromdata(pctx, &pubkey, EVP_PKEY_PUBLIC_KEY, params);
    }

    auto dctx = pubkey ? EVP_PKEY_CTX_new(privkey, nullptr) : nullptr;
    size_t outlen = 32u;
    bool ok = dctx && EVP_PKEY_derive_init(dctx) == 1
           && EVP_PKEY_derive_set_peer(dctx, pubkey) == 1
           && EVP_PKEY_derive(dctx, out_ss, &outlen) == 1
           && outlen == 32u && !s_is_all_zero_kex(32u, out_ss);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(pubkey);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(privkey);
    if (!ok)
        duct_secure_zero(out_ss, 32u);
    return ok;
}

static const duct_crypto_kex_t s_kex_x25519 = {
    .name = "25519", .kind = kex_dh, .ss_len = 32u,
    .priv_len = 32u, .pub_len = 32u, .wire_pub_len = 32u, .ct_len = 32u,
    .warm_up = s_x25519_warm, .keygen = s_x25519_keygen, .from_priv = s_x25519_from_priv,
    .dh = s_x25519_dh,
};

static const duct_crypto_kex_t s_kex_secp256k1 = {
    .name = "secp256k1", .kind = kex_dh, .ss_len = 32u,
    .priv_len = 32u, .pub_len = 33u, .wire_pub_len = 33u, .ct_len = 33u,
    .warm_up = s_secp256k1_warm, .keygen = s_secp256k1_keygen, .from_priv = s_secp256k1_from_priv,
    .dh = s_secp256k1_dh,
};

const duct_crypto_kex_t *duct_crypto_kex_ossl_x25519(void)    { return &s_kex_x25519;    }
const duct_crypto_kex_t *duct_crypto_kex_ossl_secp256k1(void) { return &s_kex_secp256k1; }
