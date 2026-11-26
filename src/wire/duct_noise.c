/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_noise_internal.h"
#include "duct_core.h"
#include "duct_crypto.h"
#include "duct_hash.h"

#if DUCT_BUILD_WITH_OPENSSL
#include "duct_crypto_ossl.h"
#endif

#include <assert.h>
#include <stdio.h>
#include <string.h>

static const uint8_t s_tok_ikpsk2[] = {
    tok_e, tok_es, tok_s, tok_ss, tok_msg_end,
    tok_e, tok_ee, tok_se, tok_psk, tok_msg_end,
    tok_pat_end,
};

static const uint8_t s_tok_xkpsk3[] = {
    tok_e, tok_es, tok_msg_end,
    tok_e, tok_ee, tok_msg_end,
    tok_s, tok_se, tok_psk, tok_msg_end,
    tok_pat_end,
};

static const uint8_t s_tok_nx[] = {
    tok_e, tok_msg_end,
    tok_e, tok_ee, tok_s, tok_es, tok_msg_end,
    tok_pat_end,
};

static const uint8_t s_tok_xx[] = {
    tok_e, tok_msg_end,
    tok_e, tok_ee, tok_s, tok_es, tok_msg_end,
    tok_s, tok_se, tok_msg_end,
    tok_pat_end,
};

static const uint8_t s_tok_nn[] = {
    tok_e, tok_msg_end,
    tok_e, tok_ee, tok_msg_end,
    tok_pat_end,
};

static const uint8_t s_tok_ikhfspsk2[] = {
    tok_e, tok_es, tok_s, tok_ss, tok_msg_end,
    tok_e, tok_ee, tok_se, tok_ekem, tok_psk, tok_msg_end,
    tok_pat_end,
};

static const uint8_t s_tok_kem_ikpsk2[] = {
    tok_ek, tok_skem, tok_s, tok_msg_end,
    tok_ekem, tok_skem, tok_psk, tok_msg_end,
    tok_pat_end,
};

static const duct_noise_pattern_desc_t s_pat_ikpsk2 = {
    .name = "IKpsk2", .pre_init = 0u, .pre_resp = 1u, .n_msgs = 2u, .has_psk = true, .tokens = s_tok_ikpsk2,
};
static const duct_noise_pattern_desc_t s_pat_xkpsk3 = {
    .name = "XKpsk3", .pre_init = 0u, .pre_resp = 1u, .n_msgs = 3u, .has_psk = true, .tokens = s_tok_xkpsk3,
};
static const duct_noise_pattern_desc_t s_pat_nx = {
    .name = "NX", .pre_init = 0u, .pre_resp = 0u, .n_msgs = 2u, .has_psk = false, .tokens = s_tok_nx,
};
static const duct_noise_pattern_desc_t s_pat_xx = {
    .name = "XX", .pre_init = 0u, .pre_resp = 0u, .n_msgs = 3u, .has_psk = false, .tokens = s_tok_xx,
};
static const duct_noise_pattern_desc_t s_pat_nn = {
    .name = "NN", .pre_init = 0u, .pre_resp = 0u, .n_msgs = 2u, .has_psk = false, .tokens = s_tok_nn,
};
static const duct_noise_pattern_desc_t s_pat_ikhfspsk2 = {
    .name = "IKhfspsk2", .pre_init = 0u, .pre_resp = 1u, .n_msgs = 2u, .has_psk = true, .tokens = s_tok_ikhfspsk2,
};
static const duct_noise_pattern_desc_t s_pat_kem_ikpsk2 = {
    .name = "IKkempsk2", .pre_init = 0u, .pre_resp = 1u, .n_msgs = 2u, .has_psk = true, .tokens = s_tok_kem_ikpsk2,
};

const duct_noise_pattern_desc_t *duct_noise_pattern_ikpsk2(void)     { return &s_pat_ikpsk2;     }
const duct_noise_pattern_desc_t *duct_noise_pattern_xkpsk3(void)     { return &s_pat_xkpsk3;     }
const duct_noise_pattern_desc_t *duct_noise_pattern_nx(void)         { return &s_pat_nx;         }
const duct_noise_pattern_desc_t *duct_noise_pattern_xx(void)         { return &s_pat_xx;         }
const duct_noise_pattern_desc_t *duct_noise_pattern_nn(void)         { return &s_pat_nn;         }
const duct_noise_pattern_desc_t *duct_noise_pattern_ikhfspsk2(void)  { return &s_pat_ikhfspsk2;  }
const duct_noise_pattern_desc_t *duct_noise_pattern_kem_ikpsk2(void) { return &s_pat_kem_ikpsk2; }

static const duct_crypto_hash_t *s_default_hash(void)
{
#if DUCT_BUILD_WITH_OPENSSL
    return duct_crypto_hash_ossl_blake2s();
#else
    return nullptr;
#endif
}

static const duct_crypto_aead_t *s_default_aead(void)
{
#if DUCT_BUILD_WITH_OPENSSL
    return duct_crypto_aead_ossl_chachapoly();
#else
    return nullptr;
#endif
}

static const duct_crypto_kex_t *s_default_kex(void)
{
#if DUCT_BUILD_WITH_OPENSSL
    return duct_crypto_kex_ossl_x25519();
#else
    return nullptr;
#endif
}

duct_zero_regs static bool s_is_all_zero(size_t n, const uint8_t p[static n])
{
    uint8_t acc = 0u;
    for (size_t i = 0u; i < n; ++i)
        acc |= p[i];
    return acc == 0u;
}

static uint8_t *s_hs_scratch_get(size_t need, size_t stk_cap, uint8_t stk[static stk_cap],
                                 duct_ptr_t(uint8_t) *heap_out)
{
    if (need <= stk_cap)
        return stk;
    *heap_out = duct_new_secret(uint8_t, need);
    return *heap_out ? duct_at(*heap_out) : nullptr;
}

static const uint8_t *s_msg_tokens(const duct_noise_pattern_desc_t *pat, unsigned msg_idx)
{
    const uint8_t *p = pat->tokens;
    for (unsigned i = 0u; i < msg_idx; ++i) {
        while (*p != tok_msg_end && *p != tok_pat_end)
            ++p;
        duct_do_if(*p == tok_pat_end, return nullptr);
        ++p;
    }
    return p;
}

static_assert(tok_count <= 32, "token bitmask requires tok_count <= 32");

static uint32_t s_pattern_tok_mask(const duct_noise_pattern_desc_t *pat)
{
    uint32_t mask = 0u;
    if (pat && pat->tokens)
        for (const uint8_t *p = pat->tokens; *p != tok_pat_end; ++p)
            if (*p < tok_count)
                mask |= UINT32_C(1) << *p;
    return mask;
}

static bool s_msg_has_tok(const duct_noise_pattern_desc_t *pat, unsigned msg_idx, uint8_t tok)
{
    const uint8_t *p = s_msg_tokens(pat, msg_idx);
    bool found = false;
    if (p)
        for (; *p != tok_msg_end && *p != tok_pat_end && !found; ++p)
            found = *p == tok;
    return found;
}

bool duct_noise_pattern_has_token(const duct_noise_pattern_desc_t *pat, uint8_t tok)
{
    return tok < tok_count && (s_pattern_tok_mask(pat) & (UINT32_C(1) << tok)) != 0u;
}

bool duct_noise_pattern_step_learns_static(const duct_noise_pattern_desc_t *pat, unsigned msg_idx)
{
    return s_msg_has_tok(pat, msg_idx, tok_s);
}

static bool s_kex_valid_dh(const duct_crypto_kex_t *k)
{
    return k && k->name && k->kind == kex_dh && k->keygen && k->from_priv && k->dh
        && k->priv_len != 0u && k->pub_len != 0u && k->wire_pub_len != 0u
        && k->ss_len != 0u && k->ss_len <= duct_crypto_max_hash_size;
}

static bool s_kex_valid_kem(const duct_crypto_kex_t *k)
{
    return k && k->name && k->kind == kex_kem && k->keygen && k->encap && k->decap
        && k->priv_len != 0u && k->wire_pub_len != 0u && k->ct_len != 0u
        && k->ss_len != 0u && k->ss_len <= duct_crypto_max_hash_size;
}

static bool s_pattern_desc_ok(const duct_noise_pattern_desc_t *pat)
{
    duct_do_if(!pat || !pat->name || !pat->name[0] || !pat->n_msgs || !pat->tokens, return false);
    unsigned msgs = 0u;
    bool has_tok_psk = false;
    for (const uint8_t *p = pat->tokens; *p != tok_pat_end; ++p) {
        duct_do_if(*p >= tok_count, return false);
        if (*p == tok_msg_end)
            ++msgs;
        else if (*p == tok_psk)
            has_tok_psk = true;
    }
    return msgs == pat->n_msgs && (!has_tok_psk || pat->has_psk);
}

static bool s_pattern_kex_compat_mask(const duct_noise_pattern_desc_t *pat, uint32_t tm,
                                      const duct_crypto_kex_t *dh,
                                      const duct_crypto_kex_t *skex,
                                      const duct_crypto_kex_t *kem)
{
    constexpr uint32_t m_e    = UINT32_C(1) << tok_e;
    constexpr uint32_t m_ee   = UINT32_C(1) << tok_ee;
    constexpr uint32_t m_es   = UINT32_C(1) << tok_es;
    constexpr uint32_t m_se   = UINT32_C(1) << tok_se;
    constexpr uint32_t m_ss   = UINT32_C(1) << tok_ss;
    constexpr uint32_t m_s    = UINT32_C(1) << tok_s;
    constexpr uint32_t m_ek   = UINT32_C(1) << tok_ek;
    constexpr uint32_t m_ekem = UINT32_C(1) << tok_ekem;
    constexpr uint32_t m_skem = UINT32_C(1) << tok_skem;

    bool has_s    = (tm & m_s) != 0u || pat->pre_init || pat->pre_resp;
    bool dh_ok    = (tm & (m_e | m_ee | m_es | m_se)) == 0u || s_kex_valid_dh(dh);
    bool sdh_ok   = (tm & (m_es | m_se | m_ss)) == 0u || s_kex_valid_dh(skex);
    bool skem_ok  = (tm & m_skem) == 0u || s_kex_valid_kem(skex);
    bool s_ok     = !has_s || (skex && (s_kex_valid_dh(skex) || s_kex_valid_kem(skex)));
    bool ekem_ok  = (tm & m_ekem) == 0u || (tm & (m_ek | m_e)) != 0u;
    bool kem_ok   = (tm & (m_ek | m_ekem)) == 0u || s_kex_valid_kem(kem);
    return dh_ok && sdh_ok && skem_ok && s_ok && ekem_ok && kem_ok;
}

static bool s_pattern_kex_compat(const duct_noise_pattern_desc_t *pat,
                                 const duct_crypto_kex_t *dh,
                                 const duct_crypto_kex_t *skex,
                                 const duct_crypto_kex_t *kem)
{
    return s_pattern_kex_compat_mask(pat, s_pattern_tok_mask(pat), dh, skex, kem);
}

bool duct_noise_suite_resolve(const duct_noise_suite_t *suite, bool dgram, duct_noise_suite_res_t *out)
{
    duct_do_if(!out, return false);
    const duct_noise_suite_t empty = {};
    const duct_noise_suite_t *s = suite ? suite : &empty;

    const duct_noise_pattern_desc_t *pat = s->pattern_desc;
    if (!pat) {
        switch (s->pattern) {
        case noise_pattern_ikpsk2:
            pat = &s_pat_ikpsk2;
            break;
        case noise_pattern_xkpsk3:
            pat = &s_pat_xkpsk3;
            break;
        default:
            return false;
        }
    }
    bool pat_ok = s_pattern_desc_ok(pat);
    duct_do_if(!pat_ok, return false);

    uint32_t tm = s_pattern_tok_mask(pat);
    bool need_dh   = (tm & ((UINT32_C(1) << tok_e) | (UINT32_C(1) << tok_ee)
                          | (UINT32_C(1) << tok_es) | (UINT32_C(1) << tok_se))) != 0u;
    bool need_sdh  = (tm & ((UINT32_C(1) << tok_es) | (UINT32_C(1) << tok_se)
                          | (UINT32_C(1) << tok_ss))) != 0u;
    bool need_skem = (tm & (UINT32_C(1) << tok_skem)) != 0u;
    bool need_ekem = (tm & ((UINT32_C(1) << tok_ek) | (UINT32_C(1) << tok_ekem))) != 0u;
    bool need_s    = (tm & (UINT32_C(1) << tok_s)) != 0u || pat->pre_init || pat->pre_resp;

    auto hash = s->hash ? s->hash : s_default_hash();
    auto aead = s->aead ? s->aead : s_default_aead();
    auto dh = s->dh ? s->dh : (need_dh ? s_default_kex() : nullptr);
    auto kem = s->kem;
    const duct_crypto_kex_t *skex = s->dh_static;
    if (!skex)
        skex = need_sdh ? dh : (need_skem ? kem : (need_s ? (dh ? dh : kem) : nullptr));
    duct_do_if(!hash || !aead, return false);

    duct_do_if(!hash->name || !hash->hash || !hash->hmac
               || hash->hash_len == 0u || hash->hash_len > duct_crypto_max_hash_size,
               return false);
    duct_do_if(!aead->name || !aead->init || !aead->fini || !aead->seal || !aead->open
               || aead->key_len == 0u || aead->key_len > duct_crypto_max_aead_key
               || aead->key_len > hash->hash_len
               || aead->nonce_len != 12u || aead->nonce_fmt >= nonce_fmt_count
               || aead->tag_len == 0u || aead->tag_len > duct_crypto_max_tag_size,
               return false);
    bool compat = s_pattern_kex_compat_mask(pat, tm, dh, skex, kem);
    duct_do_if(!compat, return false);

    const duct_noise_pattern_desc_t *rpat = s->rekey_pattern_desc;
    if (rpat) {
        uint32_t rtm = s_pattern_tok_mask(rpat);
        bool r_auth = rpat->pre_resp
                   && (rtm & ((UINT32_C(1) << tok_s) | (UINT32_C(1) << tok_skem))) != 0u;
        bool rok = s_pattern_desc_ok(rpat) && rpat->n_msgs == 2u && r_auth
                && s_pattern_kex_compat_mask(rpat, rtm, dh, skex, kem);
        duct_do_if(!rok, return false);
    } else if (pat->n_msgs == 2u && pat->pre_resp) {
        rpat = pat;
    } else {
        /* Fallback rekey candidate priority for 3-msg/other primary patterns: pure-KEM, HFS, or DH. */
        const duct_noise_pattern_desc_t *cands[3] = {
            &s_pat_kem_ikpsk2, &s_pat_ikhfspsk2, &s_pat_ikpsk2,
        };
        for (size_t i = 0u; !rpat && i < 3u; ++i)
            if (s_pattern_kex_compat(cands[i], dh, skex, kem))
                rpat = cands[i];
        if (!rpat && pat->n_msgs == 2u)
            rpat = pat;
    }

    duct_do_if(s->fmt.hs_fmt >= noise_hs_fmt_count || s->fmt.tp_fmt >= noise_tp_fmt_count
               || s->fmt.mask_mode >= noise_mask_mode_count,
               return false);
    duct_do_if(s->fmt.mask_mode == noise_mask_ephemeral && hash->hash_len < 32u, return false);
    duct_do_if(dgram && s->fmt.tp_fmt == noise_tp_enc_len2_le, return false);

    uint8_t ctr = (uint8_t)duct_noise_counter_size;
    if (dgram || s->fmt.tp_fmt == noise_tp_dgram_ctr4)
        ctr = (uint8_t)duct_noise_counter_compact_size;
    else if (s->fmt.tp_fmt == noise_tp_enc_len2_le)
        ctr = 0u;

    uint8_t ss_max = 0u;
    if (dh && dh->ss_len > ss_max) ss_max = dh->ss_len;
    if (skex && skex->ss_len > ss_max) ss_max = skex->ss_len;
    if ((need_ekem || need_skem) && kem && kem->ss_len > ss_max) ss_max = kem->ss_len;

    *out = (duct_noise_suite_res_t){
        .pattern       = pat,
        .rekey_pattern = rpat,
        .hash          = hash,
        .aead          = aead,
        .dh            = need_dh ? dh : nullptr,
        .static_kex    = skex,
        .kem           = (need_ekem || need_skem) ? kem : nullptr,
        .fmt           = s->fmt,
        .hash_len      = hash->hash_len,
        .key_len       = aead->key_len,
        .tag_len       = aead->tag_len,
        .ss_len        = ss_max,
        .counter_size  = ctr,
        .dgram         = dgram,
    };
    return true;
}

bool duct_noise_suite_warm_up(const duct_noise_suite_res_t *su)
{
    duct_do_if(!su, return false);
    if (su->hash->warm_up && !su->hash->warm_up(su->hash->ctx))
        return false;
    if (su->aead->warm_up && !su->aead->warm_up(su->aead->prov_ctx))
        return false;
    if (su->dh && su->dh->warm_up && !su->dh->warm_up(su->dh->ctx))
        return false;
    if (su->static_kex && su->static_kex != su->dh && su->static_kex->warm_up
        && !su->static_kex->warm_up(su->static_kex->ctx))
        return false;
    if (su->kem && su->kem != su->static_kex && su->kem->warm_up && !su->kem->warm_up(su->kem->ctx))
        return false;
    return true;
}

size_t duct_noise_pattern_msg_size_for(const duct_noise_suite_res_t *su,
                                       const duct_noise_pattern_desc_t *pat, unsigned msg_idx)
{
    duct_do_if(!su || !pat || msg_idx >= pat->n_msgs, return 0u);
    bool key_armed = false;
    bool kem_sent = false;
    bool inline_ek = duct_noise_pattern_has_token(pat, tok_ekem)
                  && !duct_noise_pattern_has_token(pat, tok_ek);
    size_t total = 0u;
    const uint8_t *p = pat->tokens;

    for (unsigned step = 0u; step <= msg_idx; ++step) {
        total = 0u;
        for (; *p != tok_msg_end && *p != tok_pat_end; ++p) {
            switch (*p) {
            case tok_e:
                duct_do_if(!su->dh, return 0u);
                total += su->dh->wire_pub_len;
                if (inline_ek && !kem_sent && su->kem) {
                    total += su->kem->wire_pub_len;
                    kem_sent = true;
                }
                if (pat->has_psk)
                    key_armed = true;
                break;
            case tok_ek:
                duct_do_if(!su->kem, return 0u);
                total += su->kem->wire_pub_len;
                if (pat->has_psk)
                    key_armed = true;
                break;
            case tok_s:
                duct_do_if(!su->static_kex, return 0u);
                total += su->static_kex->wire_pub_len + (key_armed ? su->tag_len : 0u);
                break;
            case tok_es:
            case tok_se:
            case tok_ee:
            case tok_ss:
            case tok_psk:
                key_armed = true;
                break;
            case tok_ekem:
                duct_do_if(!su->kem, return 0u);
                total += su->kem->ct_len;
                key_armed = true;
                break;
            case tok_skem:
                duct_do_if(!su->static_kex, return 0u);
                total += su->static_kex->ct_len;
                key_armed = true;
                break;
            default:
                return 0u;
            }
        }
        total += key_armed ? su->tag_len : 0u;
        if (*p == tok_msg_end)
            ++p;
    }
    return total;
}

size_t duct_noise_pattern_msg_fixed_size(const duct_noise_suite_res_t *su, unsigned msg_idx)
{
    return su ? duct_noise_pattern_msg_size_for(su, su->pattern, msg_idx) : 0u;
}

static bool s_pattern_msg_has_key(const duct_noise_pattern_desc_t *pat, unsigned msg_idx)
{
    bool key_armed = false;
    const uint8_t *p = pat->tokens;
    for (unsigned step = 0u; step <= msg_idx; ++step) {
        for (; *p != tok_msg_end && *p != tok_pat_end; ++p) {
            switch (*p) {
            case tok_e:
            case tok_ek:
                if (pat->has_psk)
                    key_armed = true;
                break;
            case tok_es:
            case tok_se:
            case tok_ee:
            case tok_ss:
            case tok_psk:
            case tok_ekem:
            case tok_skem:
                key_armed = true;
                break;
            default:
                break;
            }
        }
        if (*p == tok_msg_end)
            ++p;
    }
    return key_armed;
}

typedef enum s_hs_flags : uint8_t {
    fl_hs_none      = 0u,
    fl_hs_has_key   = 1u << 0,
    fl_hs_ls        = 1u << 1,
    fl_hs_rs        = 1u << 2,
    fl_hs_kem_sk    = 1u << 3,
    fl_hs_initiator = 1u << 4,
} hs_flags_t;

struct duct_noise_hs {
    uint64_t               n;
    const uint8_t         *ss_peer;
    uint8_t               *ss_cache;
    duct_noise_suite_res_t su;
    uint16_t               ss_peer_len;
    uint16_t               ss_cache_len;
    uint16_t               off_ck;
    uint16_t               off_k;
    uint16_t               off_mask_key;
    uint16_t               off_psk;
    uint16_t               off_ls_priv;
    uint16_t               off_ls_pub;
    uint16_t               off_le_priv;
    uint16_t               off_le_pub;
    uint16_t               off_rs;
    uint16_t               off_re;
    uint16_t               off_kem_sk;
    uint16_t               off_kem_remote;
    uint8_t                step;
    hs_flags_t             flags;
    alignas(16) uint8_t    buf[];
};

static inline uint8_t *s_hs_h(duct_noise_hs_t *hs)          { return hs->buf; }
static inline uint8_t *s_hs_ck(duct_noise_hs_t *hs)         { return hs->buf + hs->off_ck; }
static inline uint8_t *s_hs_k(duct_noise_hs_t *hs)          { return hs->buf + hs->off_k; }
static inline uint8_t *s_hs_mask_key(duct_noise_hs_t *hs)   { return hs->buf + hs->off_mask_key; }
static inline uint8_t *s_hs_psk(duct_noise_hs_t *hs)        { return hs->buf + hs->off_psk; }
static inline uint8_t *s_hs_ls_priv(duct_noise_hs_t *hs)    { return hs->buf + hs->off_ls_priv; }
static inline uint8_t *s_hs_ls_pub(duct_noise_hs_t *hs)     { return hs->buf + hs->off_ls_pub; }
static inline uint8_t *s_hs_le_priv(duct_noise_hs_t *hs)    { return hs->buf + hs->off_le_priv; }
static inline uint8_t *s_hs_le_pub(duct_noise_hs_t *hs)     { return hs->buf + hs->off_le_pub; }
static inline uint8_t *s_hs_rs(duct_noise_hs_t *hs)         { return hs->buf + hs->off_rs; }
static inline uint8_t *s_hs_re(duct_noise_hs_t *hs)         { return hs->buf + hs->off_re; }
static inline uint8_t *s_hs_kem_sk(duct_noise_hs_t *hs)     { return hs->buf + hs->off_kem_sk; }
static inline uint8_t *s_hs_kem_remote(duct_noise_hs_t *hs) { return hs->buf + hs->off_kem_remote; }

static inline const uint8_t *s_hs_h_c(const duct_noise_hs_t *hs)        { return hs->buf; }
static inline const uint8_t *s_hs_ck_c(const duct_noise_hs_t *hs)       { return hs->buf + hs->off_ck; }
static inline const uint8_t *s_hs_mask_key_c(const duct_noise_hs_t *hs) { return hs->buf + hs->off_mask_key; }

static void s_nonce_from_counter(uint8_t nonce[static 12], duct_nonce_fmt_t fmt, uint64_t n)
{
    memset(nonce, 0, 4u);
    if (fmt == nonce_be64_tail)
        for (unsigned i = 0u; i < 8u; ++i)
            nonce[4u + i] = (uint8_t)(n >> (56u - 8u * i));
    else
        for (unsigned i = 0u; i < 8u; ++i)
            nonce[4u + i] = (uint8_t)(n >> (8u * i));
}

duct_zero_regs static bool
s_hashv_two(const duct_crypto_hash_t *h, uint8_t *acc, size_t acc_len,
            const void *data, size_t data_len)
{
    if (h->hashv) {
        const duct_view_cu8 iov[2] = {
            { .data = acc,  .size = acc_len  },
            { .data = data, .size = data_len },
        };
        return h->hashv(h->ctx, iov, data_len ? 2u : 1u, acc);
    }
    size_t total = 0u;
    bool ovf = duct_ckd_add(&total, acc_len, data_len);
    duct_do_if(ovf, return false);
    duct_auto_del auto tmp = duct_new_secret(uint8_t, total);
    duct_do_if(!tmp, return false);
    memcpy(duct_at(tmp), acc, acc_len);
    if (data_len)
        memcpy(duct_at(tmp) + acc_len, data, data_len);
    return h->hash(h->ctx, duct_at(tmp), total, acc);
}

duct_zero_regs static bool
s_hkdf(const duct_crypto_hash_t *h, const uint8_t *ck, const void *ikm, size_t ikm_len,
       uint8_t *out1, uint8_t *out2, uint8_t *out3)
{
    size_t hlen = h->hash_len;
    duct_secret_array(uint8_t, temp_key, duct_crypto_max_hash_size);
    bool ok = h->hmac(h->ctx, ck, hlen, ikm, ikm_len, temp_key);
    uint8_t one = 0x01u;
    ok = ok && h->hmac(h->ctx, temp_key, hlen, &one, 1u, out1);
    duct_secret_array(uint8_t, buf, duct_crypto_max_hash_size + 1u);
    memcpy(buf, out1, hlen);
    buf[hlen] = 0x02u;
    ok = ok && h->hmac(h->ctx, temp_key, hlen, buf, hlen + 1u, out2);
    if (out3) {
        memcpy(buf, out2, hlen);
        buf[hlen] = 0x03u;
        ok = ok && h->hmac(h->ctx, temp_key, hlen, buf, hlen + 1u, out3);
    }
    return ok;
}

duct_zero_regs static bool s_mix_hash(duct_noise_hs_t *hs, const void *data, size_t len)
{
    return s_hashv_two(hs->su.hash, s_hs_h(hs), hs->su.hash_len, data, len);
}

duct_zero_regs static bool s_mix_key(duct_noise_hs_t *hs, const uint8_t *ikm, size_t ikm_len)
{
    duct_secret_array(uint8_t, new_ck, duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, new_k,  duct_crypto_max_hash_size);
    bool ok = s_hkdf(hs->su.hash, s_hs_ck(hs), ikm, ikm_len, new_ck, new_k, nullptr);
    duct_do_if(!ok, return false);
    memcpy(s_hs_ck(hs), new_ck, hs->su.hash_len);
    memcpy(s_hs_k(hs), new_k, hs->su.key_len);
    hs->flags = duct_or(hs->flags, fl_hs_has_key);
    hs->n = 0u;
    return true;
}

duct_zero_regs static bool s_mix_key_and_hash(duct_noise_hs_t *hs, const uint8_t *psk, size_t psk_len)
{
    duct_secret_array(uint8_t, new_ck, duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, temp_h, duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, new_k,  duct_crypto_max_hash_size);
    bool ok = s_hkdf(hs->su.hash, s_hs_ck(hs), psk, psk_len, new_ck, temp_h, new_k);
    duct_do_if(!ok, return false);
    memcpy(s_hs_ck(hs), new_ck, hs->su.hash_len);
    ok = s_mix_hash(hs, temp_h, hs->su.hash_len);
    duct_do_if(!ok, return false);
    memcpy(s_hs_k(hs), new_k, hs->su.key_len);
    hs->flags = duct_or(hs->flags, fl_hs_has_key);
    hs->n = 0u;
    return true;
}

duct_zero_regs static bool
s_encrypt_and_hash(duct_noise_hs_t *hs, const void *pt, size_t pt_len,
                   uint8_t *out, size_t *out_len)
{
    if (!duct_has(hs->flags, fl_hs_has_key)) {
        if (pt_len)
            memcpy(out, pt, pt_len);
        *out_len = pt_len;
        return s_mix_hash(hs, out, pt_len);
    }

    auto aead = hs->su.aead;
    uint8_t nonce[12];
    s_nonce_from_counter(nonce, aead->nonce_fmt, hs->n);

    size_t csz = aead->ctx_size ? aead->ctx_size : 1u;
    alignas(16) uint8_t ctx[csz];
    duct_auto_zero(ctx);
    memset(ctx, 0, csz);
    bool armed = aead->init(aead->prov_ctx, ctx, s_hs_k(hs), aead_seal);
    duct_do_if(!armed, return false);

    duct_view_cu8 ad = { .data = s_hs_h(hs), .size = hs->su.hash_len };
    duct_view_u8 span = { .data = (void *)pt, .size = pt_len };
    bool ok = aead->seal(aead->prov_ctx, ctx, nonce, ad, &span, pt_len ? 1u : 0u, out);
    aead->fini(aead->prov_ctx, ctx);
    duct_do_if(!ok, return false);

    *out_len = pt_len + hs->su.tag_len;
    hs->n++;
    return s_mix_hash(hs, out, *out_len);
}

duct_zero_regs static bool
s_decrypt_and_hash(duct_noise_hs_t *hs, const void *ct, size_t ct_len,
                   uint8_t *out, size_t *out_len)
{
    if (!duct_has(hs->flags, fl_hs_has_key)) {
        if (ct_len)
            memcpy(out, ct, ct_len);
        *out_len = ct_len;
        return s_mix_hash(hs, ct, ct_len);
    }
    duct_do_if(ct_len < hs->su.tag_len, return false);
    size_t pt_len = ct_len - hs->su.tag_len;

    auto aead = hs->su.aead;
    uint8_t nonce[12];
    s_nonce_from_counter(nonce, aead->nonce_fmt, hs->n);

    size_t csz = aead->ctx_size ? aead->ctx_size : 1u;
    alignas(16) uint8_t ctx[csz];
    duct_auto_zero(ctx);
    memset(ctx, 0, csz);
    bool armed = aead->init(aead->prov_ctx, ctx, s_hs_k(hs), aead_open);
    duct_do_if(!armed, return false);

    duct_view_cu8 ad = { .data = s_hs_h(hs), .size = hs->su.hash_len };
    duct_view_cu8 ct_v = { .data = ct, .size = ct_len };
    bool ok = aead->open(aead->prov_ctx, ctx, nonce, ad, ct_v, out);
    aead->fini(aead->prov_ctx, ctx);
    if (!ok) {
        duct_secure_zero(out, pt_len);
        return false;
    }

    hs->n++;
    *out_len = pt_len;
    return s_mix_hash(hs, ct, ct_len);
}

duct_zero_regs static bool
s_kex_dh(const duct_crypto_kex_t *kex, const uint8_t *priv, const uint8_t *own_wire_pub,
         const uint8_t *peer_wire_pub, uint8_t *out_ss)
{
    bool ok = kex->dh(kex->ctx, priv, own_wire_pub, peer_wire_pub, out_ss);
    if (!ok || s_is_all_zero(kex->ss_len, out_ss)) {
        duct_secure_zero(out_ss, kex->ss_len);
        return false;
    }
    return true;
}

duct_zero_regs static bool s_dh_ss(duct_noise_hs_t *hs, uint8_t *out_ss)
{
    auto kex = hs->su.static_kex;
    size_t wlen = kex->wire_pub_len;
    bool pinned = hs->ss_peer && hs->ss_cache && hs->ss_peer_len == wlen
               && hs->ss_cache_len == kex->ss_len
               && duct_ct_equal(hs->ss_peer, s_hs_rs(hs), wlen);
    if (pinned && !s_is_all_zero(kex->ss_len, hs->ss_cache)) {
        memcpy(out_ss, hs->ss_cache, kex->ss_len);
        return true;
    }
    bool ok = s_kex_dh(kex, s_hs_ls_priv(hs), s_hs_ls_pub(hs), s_hs_rs(hs), out_ss);
    if (ok && pinned)
        memcpy(hs->ss_cache, out_ss, kex->ss_len);
    return ok;
}

duct_zero_regs bool
duct_noise_keypair_generate_for(const duct_crypto_kex_t *kex,
                                uint8_t *priv, uint8_t *pub, uint8_t *wire_pub)
{
    duct_do_if(!kex->keygen, return false);
    return kex->keygen(kex->ctx, priv, pub, wire_pub);
}

duct_zero_regs bool
duct_noise_keypair_from_priv_for(const duct_crypto_kex_t *kex,
                                 const uint8_t *priv, uint8_t *pub, uint8_t *wire_pub)
{
    duct_do_if(!kex->from_priv, return false);
    return kex->from_priv(kex->ctx, priv, pub, wire_pub);
}

duct_zero_regs bool duct_noise_keypair_generate(duct_noise_keypair_t *out)
{
    auto kex = s_default_kex();
    duct_do_if(!out || !kex, return false);
    duct_secret_array(uint8_t, wp, duct_noise_key_size);
    bool ok = kex->keygen(kex->ctx, out->priv, out->pub, wp);
    if (!ok)
        duct_secure_zero(out, sizeof *out);
    return ok;
}

duct_zero_regs bool duct_noise_keypair_from_priv(duct_noise_keypair_t *out, const uint8_t priv[32])
{
    auto kex = s_default_kex();
    duct_do_if(!kex, return false);
    duct_secret_array(uint8_t, wp, duct_noise_key_size);
    memcpy(out->priv, priv, sizeof out->priv);
    bool ok = kex->from_priv(kex->ctx, priv, out->pub, wp);
    if (!ok)
        duct_secure_zero(out, sizeof *out);
    return ok;
}

static const char s_mask_label[] = "duct handshake mask";

duct_zero_regs bool
duct_noise_ephemeral_mask_with(const duct_crypto_hash_t *hash, duct_view_cu8 mask_key,
                               uint8_t msg, duct_view_cu8 tag,
                               size_t mask_len, uint8_t out[static mask_len])
{
    duct_do_if(!hash->hmac || !mask_key.data || !mask_key.size
               || !tag.data || !tag.size || mask_len == 0u || tag.size > duct_crypto_max_tag_size,
               return false);
    duct_secret_array(uint8_t, key, duct_crypto_max_hash_size);
    bool ok = hash->hmac(hash->ctx, mask_key.data, mask_key.size,
                         s_mask_label, sizeof s_mask_label - 1u, key);
    duct_do_if(!ok, return false);

    uint8_t in[1u + duct_crypto_max_tag_size + 4u] = { msg };
    memcpy(in + 1u, tag.data, tag.size);
    duct_secret_array(uint8_t, digest, duct_crypto_max_hash_size);
    size_t hlen = hash->hash_len;
    size_t off = 0u;
    for (uint32_t ctr = 0u; off < mask_len; ++ctr) {
        size_t in_len = 1u + tag.size;
        if (ctr > 0u) {
            duct_store_be32(in + in_len, ctr);
            in_len += 4u;
        }
        ok = hash->hmac(hash->ctx, key, hlen, in, in_len, digest);
        duct_do_if(!ok, return false);
        size_t take = duct_min(hlen, mask_len - off);
        memcpy(out + off, digest, take);
        off += take;
    }
    return true;
}

duct_zero_regs bool
duct_noise_ephemeral_mask(const uint8_t psk[duct_noise_key_size], uint8_t msg,
                          const uint8_t tag[duct_noise_tag_size],
                          uint8_t out[duct_noise_key_size])
{
    auto hash = s_default_hash();
    duct_do_if(!hash, return false);
    return duct_noise_ephemeral_mask_with(hash,
                                          (duct_view_cu8){ .data = psk, .size = duct_noise_key_size },
                                          msg,
                                          (duct_view_cu8){ .data = tag, .size = duct_noise_tag_size },
                                          duct_noise_key_size, out);
}

duct_zero_regs static bool
s_ephemeral_mask(const duct_noise_hs_t *hs, uint8_t which, size_t wlen, size_t msg_len,
                 const uint8_t msg[static msg_len], uint8_t ephemeral[static 1])
{
    if (!duct_handshake_mask || hs->su.fmt.mask_mode != noise_mask_ephemeral || wlen == 0u)
        return true;
    size_t tlen = hs->su.tag_len;
    duct_do_if(msg_len < wlen + tlen, return false);
    uint8_t stk[256]; /* fast path avoids heap allocation for ephemeral keys up to 256 bytes */
    duct_auto_del duct_ptr_t(uint8_t) heap_mask = nullptr;
    uint8_t *mask = s_hs_scratch_get(wlen, sizeof stk, stk, &heap_mask);
    duct_do_if(!mask, return false);
    bool ok = duct_noise_ephemeral_mask_with(hs->su.hash,
                                             (duct_view_cu8){ .data = s_hs_mask_key_c(hs), .size = hs->su.hash_len },
                                             which,
                                             (duct_view_cu8){ .data = msg + msg_len - tlen, .size = tlen },
                                             wlen, mask);
    if (ok)
        for (size_t i = 0u; i < wlen; ++i)
            ephemeral[i] ^= mask[i];
    duct_secure_zero(mask, wlen);
    return ok;
}

static size_t s_proto_name(const duct_noise_suite_res_t *su, size_t cap, char out[static cap])
{
    const char *primary = su->dh ? su->dh->name
                        : (su->kem ? su->kem->name : (su->static_kex ? su->static_kex->name : "none"));
    const char *extra = nullptr;
    if (su->dh && su->kem && !strchr(primary, '+'))
        extra = su->kem->name;
    else if (!su->dh && su->kem && su->static_kex && su->static_kex != su->kem && !strchr(primary, '+'))
        extra = su->static_kex->name;

    int n = extra
        ? snprintf(out, cap, "Noise_%s_%s+%s_%s_%s",
                   su->pattern->name, primary, extra, su->aead->name, su->hash->name)
        : snprintf(out, cap, "Noise_%s_%s_%s_%s",
                   su->pattern->name, primary, su->aead->name, su->hash->name);
    if (n <= 0 || (size_t)n >= cap)
        return 0u;
    return (size_t)n;
}

duct_zero_regs duct_noise_hs_t *
duct_noise_hs_create_for_suite(const duct_noise_suite_t *suite,
                               duct_view_cu8 ls_priv, duct_view_cu8 ls_pub,
                               duct_view_cu8 rs_pub, duct_view_cu8 psk,
                               bool is_initiator, duct_view_u8 prologue)
{
    duct_noise_suite_res_t su;
    bool resolved = duct_noise_suite_resolve(suite, false, &su);
    duct_do_if(!resolved, return nullptr);

    auto pat = su.pattern;
    auto dh = su.dh;
    auto skex = su.static_kex;
    auto kem = su.kem;
    bool init_sends_s = false, resp_sends_s = false;
    bool init_decap_skem = false, resp_decap_skem = false;
    {
        unsigned step = 0u;
        for (const uint8_t *p = pat->tokens; *p != tok_pat_end; ++p) {
            if (*p == tok_msg_end) {
                ++step;
            } else if (*p == tok_s) {
                if ((step % 2u) == 0u)
                    init_sends_s = true;
                else
                    resp_sends_s = true;
            } else if (*p == tok_skem) {
                if ((step % 2u) == 0u)
                    resp_decap_skem = true;
                else
                    init_decap_skem = true;
            }
        }
    }
    bool need_ls = is_initiator
        ? (pat->pre_init || init_sends_s || init_decap_skem
           || duct_noise_pattern_has_token(pat, tok_se)
           || duct_noise_pattern_has_token(pat, tok_ss))
        : (pat->pre_resp || resp_sends_s || resp_decap_skem
           || duct_noise_pattern_has_token(pat, tok_es)
           || duct_noise_pattern_has_token(pat, tok_ss));
    if (need_ls)
        duct_do_if(!skex || !ls_priv.data || ls_priv.size != skex->priv_len
                   || !ls_pub.data || ls_pub.size != skex->wire_pub_len,
                   return nullptr);
    if (is_initiator && pat->pre_resp)
        duct_do_if(!skex || !rs_pub.data || rs_pub.size != skex->wire_pub_len, return nullptr);
    if (rs_pub.data)
        duct_do_if(!skex || rs_pub.size != skex->wire_pub_len, return nullptr);
    if (pat->has_psk)
        duct_do_if(!psk.data || psk.size != 32u, return nullptr);

    size_t skex_priv = skex ? skex->priv_len : 0u;
    size_t skex_wpub = skex ? skex->wire_pub_len : 0u;
    size_t dh_priv   = dh ? dh->priv_len : 0u;
    size_t dh_wpub   = dh ? dh->wire_pub_len : 0u;

    size_t tail = su.hash_len;
    bool has_mask = su.fmt.mask_mode == noise_mask_ephemeral;
    uint16_t off_ck         = (uint16_t)tail; tail += su.hash_len;
    uint16_t off_k          = (uint16_t)tail; tail += su.key_len;
    uint16_t off_mask_key   = (uint16_t)tail; tail += has_mask ? su.hash_len : 0u;
    uint16_t off_psk        = (uint16_t)tail; tail += pat->has_psk ? 32u : 0u;
    uint16_t off_ls_priv    = (uint16_t)tail; tail += skex_priv;
    uint16_t off_ls_pub     = (uint16_t)tail; tail += skex_wpub;
    uint16_t off_le_priv    = (uint16_t)tail; tail += dh_priv;
    uint16_t off_le_pub     = (uint16_t)tail; tail += dh_wpub;
    uint16_t off_rs         = (uint16_t)tail; tail += skex_wpub;
    uint16_t off_re         = (uint16_t)tail; tail += dh_wpub;
    uint16_t off_kem_sk     = (uint16_t)tail; tail += kem ? kem->priv_len : 0u;
    uint16_t off_kem_remote = (uint16_t)tail; tail += kem ? kem->wire_pub_len : 0u;

    auto hs = duct_at(duct_new_secret(duct_noise_hs_t, 1u, alignof(max_align_t), tail));
    duct_do_if(!hs, return nullptr);
    hs->su = su;
    if (is_initiator)
        hs->flags = duct_or(hs->flags, fl_hs_initiator);
    hs->off_ck         = off_ck;
    hs->off_k          = off_k;
    hs->off_mask_key   = off_mask_key;
    hs->off_psk        = off_psk;
    hs->off_ls_priv    = off_ls_priv;
    hs->off_ls_pub     = off_ls_pub;
    hs->off_le_priv    = off_le_priv;
    hs->off_le_pub     = off_le_pub;
    hs->off_rs         = off_rs;
    hs->off_re         = off_re;
    hs->off_kem_sk     = off_kem_sk;
    hs->off_kem_remote = off_kem_remote;

    if (skex && ls_priv.data && ls_priv.size == skex_priv && ls_pub.data && ls_pub.size == skex_wpub) {
        memcpy(s_hs_ls_priv(hs), ls_priv.data, skex_priv);
        memcpy(s_hs_ls_pub(hs),  ls_pub.data,  skex_wpub);
        hs->flags = duct_or(hs->flags, fl_hs_ls);
    }
    if (psk.data && psk.size == 32u) {
        if (pat->has_psk)
            memcpy(s_hs_psk(hs), psk.data, 32u);
        if (has_mask && su.hash_len >= 32u)
            memcpy(s_hs_mask_key(hs), psk.data, 32u);
    }

    char pname[128];
    size_t plen = s_proto_name(&su, sizeof pname, pname);
    bool ok = plen != 0u;
    if (ok) {
        if (plen <= su.hash_len)
            memcpy(s_hs_h(hs), pname, plen);
        else
            ok = su.hash->hash(su.hash->ctx, pname, plen, s_hs_h(hs));
    }
    memcpy(s_hs_ck(hs), s_hs_h(hs), su.hash_len);
    ok = ok && s_mix_hash(hs, prologue.data, prologue.size);

    if (ok && pat->pre_init) {
        const uint8_t *init_s = is_initiator ? s_hs_ls_pub(hs) : rs_pub.data;
        if (!init_s)
            ok = false;
        else {
            if (!is_initiator && rs_pub.data) {
                memcpy(s_hs_rs(hs), rs_pub.data, skex_wpub);
                hs->flags = duct_or(hs->flags, fl_hs_rs);
            }
            ok = s_mix_hash(hs, init_s, skex_wpub);
        }
    }
    if (ok && pat->pre_resp) {
        const uint8_t *resp_s = is_initiator
            ? rs_pub.data
            : (duct_has(hs->flags, fl_hs_ls) ? s_hs_ls_pub(hs) : nullptr);
        if (!resp_s)
            ok = false;
        else {
            if (is_initiator) {
                memcpy(s_hs_rs(hs), rs_pub.data, skex_wpub);
                hs->flags = duct_or(hs->flags, fl_hs_rs);
            }
            ok = s_mix_hash(hs, resp_s, skex_wpub);
        }
    }
    if (ok)
        return hs;
    duct_noise_hs_destroy(hs);
    return nullptr;
}

duct_zero_regs duct_noise_hs_t *
duct_noise_hs_create_for(duct_noise_pattern_t pattern, const duct_noise_keypair_t *local_static,
                         const uint8_t remote_static_pub[32], const uint8_t psk[32],
                         bool is_initiator, duct_view_u8 prologue)
{
    duct_do_if(pattern >= noise_pattern_count, return nullptr);
    const duct_noise_suite_t suite = { .pattern = pattern };
    return duct_noise_hs_create_for_suite(
        &suite,
        (duct_view_cu8){ .data = local_static ? local_static->priv : nullptr,
                         .size = local_static ? duct_noise_key_size : 0u },
        (duct_view_cu8){ .data = local_static ? local_static->pub  : nullptr,
                         .size = local_static ? duct_noise_key_size : 0u },
        (duct_view_cu8){ .data = remote_static_pub,
                         .size = remote_static_pub ? duct_noise_key_size : 0u },
        (duct_view_cu8){ .data = psk, .size = psk ? 32u : 0u },
        is_initiator, prologue);
}

duct_zero_regs duct_noise_hs_t *
duct_noise_hs_create(const duct_noise_keypair_t *local_static, const uint8_t remote_static_pub[32],
                     const uint8_t psk[32], bool is_initiator)
{
    return duct_noise_hs_create_for(noise_pattern_ikpsk2, local_static, remote_static_pub, psk,
                                    is_initiator, (duct_view_u8){});
}

void duct_noise_hs_set_ss_cache(duct_noise_hs_t *hs, uint8_t *cache, size_t cache_len,
                                const uint8_t *peer, size_t peer_len)
{
    hs->ss_cache = cache;
    hs->ss_cache_len = cache_len <= UINT16_MAX ? (uint16_t)cache_len : 0u;
    hs->ss_peer = peer;
    hs->ss_peer_len = peer_len <= UINT16_MAX ? (uint16_t)peer_len : 0u;
}

void duct_noise_hs_ss_cache(duct_noise_hs_t *hs, uint8_t cache[32], const uint8_t peer[32])
{
    duct_noise_hs_set_ss_cache(hs, cache, 32u, peer, 32u);
}

duct_zero_regs void duct_noise_hs_set_psk(duct_noise_hs_t *hs, const uint8_t psk[duct_noise_key_size])
{
    if (hs->su.pattern->has_psk)
        memcpy(s_hs_psk(hs), psk, 32u);
}

duct_view_cu8 duct_noise_hs_hash(const duct_noise_hs_t *hs)
{
    return (duct_view_cu8){ .data = s_hs_h_c(hs), .size = hs->su.hash_len };
}

unsigned duct_noise_hs_step(const duct_noise_hs_t *hs)
{
    return hs->step;
}

const duct_noise_suite_res_t *duct_noise_hs_suite(const duct_noise_hs_t *hs)
{
    return &hs->su;
}

duct_zero_regs void duct_noise_hs_destroy(duct_noise_hs_t *hs)
{
    duct_del(hs);
}

duct_zero_regs static bool
s_exec_dh_tok(duct_noise_hs_t *hs, uint8_t tok)
{
    auto dh = hs->su.dh;
    auto skex = hs->su.static_kex;
    size_t len = hs->su.ss_len;
    duct_secret_array(uint8_t, ss, duct_crypto_max_hash_size);
    bool ok = false;

    bool init = duct_has(hs->flags, fl_hs_initiator);
    switch (tok) {
    case tok_es:
        ok = init
            ? s_kex_dh(skex, s_hs_le_priv(hs), s_hs_le_pub(hs), s_hs_rs(hs), ss)
            : s_kex_dh(skex, s_hs_ls_priv(hs), s_hs_ls_pub(hs), s_hs_re(hs), ss);
        len = skex->ss_len;
        break;
    case tok_se:
        ok = init
            ? s_kex_dh(skex, s_hs_ls_priv(hs), s_hs_ls_pub(hs), s_hs_re(hs), ss)
            : s_kex_dh(skex, s_hs_le_priv(hs), s_hs_le_pub(hs), s_hs_rs(hs), ss);
        len = skex->ss_len;
        break;
    case tok_ee:
        ok = s_kex_dh(dh, s_hs_le_priv(hs), s_hs_le_pub(hs), s_hs_re(hs), ss);
        len = dh->ss_len;
        break;
    case tok_ss:
        ok = s_dh_ss(hs, ss);
        len = skex->ss_len;
        break;
    default:
        return false;
    }
    return ok && s_mix_key(hs, ss, len);
}

duct_zero_regs static bool
s_kem_encap_mix(duct_noise_hs_t *hs, const duct_crypto_kex_t *alg, const uint8_t *peer_pk,
                uint8_t *out, size_t *io_pos)
{
    duct_secret_array(uint8_t, kss, duct_crypto_max_hash_size);
    size_t pos = *io_pos;
    bool ok = alg->encap(alg->ctx, peer_pk, out + pos, kss)
           && s_mix_hash(hs, out + pos, alg->ct_len)
           && s_mix_key(hs, kss, alg->ss_len);
    duct_do_if(!ok, return false);
    *io_pos = pos + alg->ct_len;
    return true;
}

duct_zero_regs static bool
s_kem_decap_mix(duct_noise_hs_t *hs, const duct_crypto_kex_t *alg, const uint8_t *sk,
                const uint8_t *ct, size_t *io_pos)
{
    duct_secret_array(uint8_t, kss, duct_crypto_max_hash_size);
    bool ok = alg->decap(alg->ctx, sk, ct, kss)
           && s_mix_hash(hs, ct, alg->ct_len)
           && s_mix_key(hs, kss, alg->ss_len);
    if (ok)
        *io_pos += alg->ct_len;
    return ok;
}

static bool s_kem_ephem_keygen_write(duct_noise_hs_t *hs, uint8_t *out, size_t *io_pos)
{
    auto kem = hs->su.kem;
    duct_do_if(!kem, return false);
    size_t pub_cap = kem->pub_len ? kem->pub_len : kem->wire_pub_len;
    uint8_t stk_pub[256]; /* fast path avoids heap allocation for ephemeral KEM public keys */
    duct_auto_del duct_ptr_t(uint8_t) heap_pub = nullptr;
    uint8_t *pub_dst = s_hs_scratch_get(pub_cap, sizeof stk_pub, stk_pub, &heap_pub);
    duct_do_if(!pub_dst, return false);

    size_t pos = *io_pos;
    bool ok = kem->keygen(kem->ctx, s_hs_kem_sk(hs), pub_dst, out + pos);
    duct_secure_zero(pub_dst, pub_cap);
    duct_do_if(!ok, return false);
    hs->flags = duct_or(hs->flags, fl_hs_kem_sk);
    ok = s_mix_hash(hs, out + pos, kem->wire_pub_len);
    if (ok)
        *io_pos = pos + kem->wire_pub_len;
    return ok;
}

static bool s_write_tok_e(duct_noise_hs_t *hs, bool mix_e, bool inline_ekem,
                          uint8_t *out, size_t *io_pos)
{
    auto dh = hs->su.dh;
    duct_do_if(!dh, return false);
    uint8_t tmp_pub[256]; /* fast path avoids heap allocation for DH pubkeys up to 256 bytes */
    size_t pub_cap = dh->pub_len;
    duct_auto_del duct_ptr_t(uint8_t) heap_pub = nullptr;
    uint8_t *pub_dst = s_hs_scratch_get(pub_cap, sizeof tmp_pub, tmp_pub, &heap_pub);
    duct_do_if(!pub_dst, return false);

    size_t pos = *io_pos;
    bool ok = dh->keygen(dh->ctx, s_hs_le_priv(hs), pub_dst, out + pos);
    duct_secure_zero(pub_dst, pub_cap);
    duct_do_if(!ok, return false);
    memcpy(s_hs_le_pub(hs), out + pos, dh->wire_pub_len);
    ok = s_mix_hash(hs, out + pos, dh->wire_pub_len);
    pos += dh->wire_pub_len;
    if (ok && inline_ekem && hs->step == 0u && hs->su.kem)
        ok = s_kem_ephem_keygen_write(hs, out, &pos);
    if (ok && mix_e)
        ok = s_mix_key(hs, s_hs_le_pub(hs), dh->wire_pub_len);
    *io_pos = pos;
    return ok;
}

duct_zero_regs bool
duct_noise_hs_write_step(duct_noise_hs_t *hs, duct_view_u8 payload, size_t out_cap,
                         uint8_t out[static out_cap], size_t *out_len)
{
    auto pat = hs->su.pattern;
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->step >= pat->n_msgs || (init != ((hs->step % 2u) == 0u)),
               return false);
    size_t need = duct_noise_pattern_msg_fixed_size(&hs->su, hs->step) + payload.size;
    duct_do_if(out_cap < need, return false);

    const uint8_t *toks = s_msg_tokens(pat, hs->step);
    duct_do_if(!toks, return false);

    auto skex = hs->su.static_kex;
    auto kem = hs->su.kem;
    bool inline_ek = duct_noise_pattern_has_token(pat, tok_ekem)
                  && !duct_noise_pattern_has_token(pat, tok_ek);
    size_t ephem_wlen = 0u;
    size_t pos = 0u;

    for (const uint8_t *p = toks; *p != tok_msg_end && *p != tok_pat_end; ++p) {
        size_t ct_len = 0u;
        bool step_ok = false;

        switch (*p) {
        case tok_e:
            if (p == toks && hs->step < 2u && hs->su.dh)
                ephem_wlen = hs->su.dh->wire_pub_len;
            step_ok = s_write_tok_e(hs, pat->has_psk, inline_ek, out, &pos);
            duct_do_if(!step_ok, return false);
            break;
        case tok_ek:
            duct_do_if(!kem, return false);
            if (p == toks && hs->step < 2u)
                ephem_wlen = kem->wire_pub_len;
            step_ok = s_kem_ephem_keygen_write(hs, out, &pos);
            if (step_ok && pat->has_psk && !s_msg_has_tok(pat, hs->step, tok_skem))
                step_ok = s_mix_key(hs, out + pos - kem->wire_pub_len, kem->wire_pub_len);
            duct_do_if(!step_ok, return false);
            break;
        case tok_s:
            duct_do_if(!skex, return false);
            step_ok = s_encrypt_and_hash(hs, s_hs_ls_pub(hs), skex->wire_pub_len, out + pos, &ct_len);
            duct_do_if(!step_ok, return false);
            pos += ct_len;
            break;
        case tok_es:
        case tok_se:
        case tok_ee:
        case tok_ss:
            step_ok = s_exec_dh_tok(hs, *p);
            duct_do_if(!step_ok, return false);
            break;
        case tok_ekem:
            duct_do_if(!kem, return false);
            step_ok = s_kem_encap_mix(hs, kem, s_hs_kem_remote(hs), out, &pos);
            duct_do_if(!step_ok, return false);
            break;
        case tok_skem:;
            bool have_rs = duct_has(hs->flags, fl_hs_rs);
            duct_do_if(!skex || skex->kind != kex_kem || !have_rs, return false);
            step_ok = s_kem_encap_mix(hs, skex, s_hs_rs(hs), out, &pos);
            duct_do_if(!step_ok, return false);
            break;
        case tok_psk:
            step_ok = s_mix_key_and_hash(hs, s_hs_psk(hs), 32u);
            duct_do_if(!step_ok, return false);
            break;
        default:
            return false;
        }
    }

    size_t pay_ct_len = 0u;
    bool ok = s_encrypt_and_hash(hs, payload.data, payload.size, out + pos, &pay_ct_len);
    duct_do_if(!ok, return false);
    pos += pay_ct_len;
    assert(pos == need);

    if (ephem_wlen != 0u && duct_has(hs->flags, fl_hs_has_key)) {
        uint8_t which = hs->step == 0u ? duct_noise_mask_msg1 : duct_noise_mask_msg2;
        bool masked = s_ephemeral_mask(hs, which, ephem_wlen, pos, out, out);
        duct_do_if(!masked, return false);
    }

    if (out_len)
        *out_len = pos;
    ++hs->step;
    return true;
}

duct_zero_regs bool
duct_noise_hs_read_step(duct_noise_hs_t *hs, duct_view_u8 msg,
                        duct_noise_psk_for_ex_t psk_for, void *ctx,
                        size_t remote_cap, uint8_t *remote_static_out,
                        size_t *remote_static_len, size_t payload_cap,
                        uint8_t payload_out[static payload_cap], size_t *payload_len_out)
{
    auto pat = hs->su.pattern;
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->step >= pat->n_msgs || (init == ((hs->step % 2u) == 0u)),
               return false);
    size_t fixed = duct_noise_pattern_msg_fixed_size(&hs->su, hs->step);
    duct_do_if(msg.size < fixed || msg.size - fixed > payload_cap, return false);

    const uint8_t *toks = s_msg_tokens(pat, hs->step);
    duct_do_if(!toks, return false);

    auto dh = hs->su.dh;
    auto skex = hs->su.static_kex;
    auto kem = hs->su.kem;
    size_t skex_wpub = skex ? skex->wire_pub_len : 0u;
    size_t dh_wpub   = dh ? dh->wire_pub_len : 0u;
    bool inline_ek = duct_noise_pattern_has_token(pat, tok_ekem)
                  && !duct_noise_pattern_has_token(pat, tok_ek);
    auto p = (const uint8_t *)msg.data;
    size_t pos = 0u;

    /* Snapshot only what a read mutates so failed auth or policy rolls back cleanly. */
    duct_secret_array(uint8_t, save_h,  duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, save_ck, duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, save_k,  duct_crypto_max_aead_key);
    duct_secret_array(uint8_t, save_rs_buf, duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, save_re_buf, duct_crypto_max_hash_size);
    duct_auto_del duct_ptr_t(uint8_t) heap_rs = nullptr;
    duct_auto_del duct_ptr_t(uint8_t) heap_re = nullptr;
    uint8_t *save_rs = s_hs_scratch_get(skex_wpub, sizeof save_rs_buf, save_rs_buf, &heap_rs);
    uint8_t *save_re = s_hs_scratch_get(dh_wpub,   sizeof save_re_buf, save_re_buf, &heap_re);
    duct_do_if(!save_rs || !save_re, return false);

    memcpy(save_h,  s_hs_h(hs),  hs->su.hash_len);
    memcpy(save_ck, s_hs_ck(hs), hs->su.hash_len);
    memcpy(save_k,  s_hs_k(hs),  hs->su.key_len);
    if (skex_wpub)
        memcpy(save_rs, s_hs_rs(hs), skex_wpub);
    if (dh_wpub)
        memcpy(save_re, s_hs_re(hs), dh_wpub);
    uint64_t save_n = hs->n;
    hs_flags_t save_flags = hs->flags;
    bool msg_has_key = s_pattern_msg_has_key(pat, hs->step);
    bool ok = true;
    bool saw_s = false;
    bool wrote_kem_remote = false;

    for (const uint8_t *tk = toks; ok && *tk != tok_msg_end && *tk != tok_pat_end; ++tk) {
        size_t ct_len = 0u, got_s = 0u;
        uint8_t which = 0u;

        switch (*tk) {
        case tok_e:
            duct_do_if(!dh, ok = false; break);
            memcpy(s_hs_re(hs), p + pos, dh->wire_pub_len);
            if (tk == toks && hs->step < 2u && msg_has_key) {
                which = hs->step == 0u ? duct_noise_mask_msg1 : duct_noise_mask_msg2;
                ok = s_ephemeral_mask(hs, which, dh->wire_pub_len, msg.size, p, s_hs_re(hs));
            }
            ok = ok && s_mix_hash(hs, s_hs_re(hs), dh->wire_pub_len);
            pos += dh->wire_pub_len;
            if (ok && inline_ek && hs->step == 0u && kem) {
                memcpy(s_hs_kem_remote(hs), p + pos, kem->wire_pub_len);
                wrote_kem_remote = true;
                ok = s_mix_hash(hs, s_hs_kem_remote(hs), kem->wire_pub_len);
                pos += kem->wire_pub_len;
            }
            if (ok && pat->has_psk)
                ok = s_mix_key(hs, s_hs_re(hs), dh->wire_pub_len);
            break;
        case tok_ek:
            duct_do_if(!kem, ok = false; break);
            memcpy(s_hs_kem_remote(hs), p + pos, kem->wire_pub_len);
            wrote_kem_remote = true;
            if (tk == toks && hs->step < 2u && msg_has_key) {
                which = hs->step == 0u ? duct_noise_mask_msg1 : duct_noise_mask_msg2;
                ok = s_ephemeral_mask(hs, which, kem->wire_pub_len, msg.size, p, s_hs_kem_remote(hs));
            }
            ok = ok && s_mix_hash(hs, s_hs_kem_remote(hs), kem->wire_pub_len);
            pos += kem->wire_pub_len;
            if (ok && pat->has_psk && !s_msg_has_tok(pat, hs->step, tok_skem))
                ok = s_mix_key(hs, s_hs_kem_remote(hs), kem->wire_pub_len);
            break;
        case tok_s:
            duct_do_if(!skex, ok = false; break);
            ct_len = skex_wpub + (duct_has(hs->flags, fl_hs_has_key) ? hs->su.tag_len : 0u);
            ok = s_decrypt_and_hash(hs, p + pos, ct_len, s_hs_rs(hs), &got_s)
              && got_s == skex_wpub;
            if (ok) {
                hs->flags = duct_or(hs->flags, fl_hs_rs);
                saw_s = true;
            }
            pos += ct_len;
            break;
        case tok_es:
        case tok_se:
        case tok_ee:
        case tok_ss:
            ok = s_exec_dh_tok(hs, *tk);
            break;
        case tok_ekem:
            bool kem_ok = kem && duct_has(hs->flags, fl_hs_kem_sk);
            duct_do_if(!kem_ok, ok = false; break);
            ok = s_kem_decap_mix(hs, kem, s_hs_kem_sk(hs), p + pos, &pos);
            break;
        case tok_skem:
            bool skem_ok = skex && skex->kind == kex_kem && duct_has(hs->flags, fl_hs_ls);
            duct_do_if(!skem_ok, ok = false; break);
            ok = s_kem_decap_mix(hs, skex, s_hs_ls_priv(hs), p + pos, &pos);
            break;
        case tok_psk:
            if (psk_for) {
                duct_secret_array(uint8_t, psk_buf, 32);
                duct_view_cu8 rs_view = {
                    .data = duct_has(hs->flags, fl_hs_rs) ? s_hs_rs(hs) : nullptr,
                    .size = duct_has(hs->flags, fl_hs_rs) ? skex_wpub : 0u,
                };
                ok = psk_for(ctx, rs_view, psk_buf);
                if (ok)
                    memcpy(s_hs_psk(hs), psk_buf, 32u);
            }
            ok = ok && s_mix_key_and_hash(hs, s_hs_psk(hs), 32u);
            break;
        default:
            ok = false;
            break;
        }
    }

    size_t got_pay = 0u;
    if (ok)
        ok = s_decrypt_and_hash(hs, p + pos, msg.size - pos, payload_out, &got_pay);
    if (ok && saw_s && remote_static_out && remote_cap < skex_wpub)
        ok = false;
    if (!ok) {
        memcpy(s_hs_h(hs),  save_h,  hs->su.hash_len);
        memcpy(s_hs_ck(hs), save_ck, hs->su.hash_len);
        memcpy(s_hs_k(hs),  save_k,  hs->su.key_len);
        if (skex_wpub)
            memcpy(s_hs_rs(hs), save_rs, skex_wpub);
        if (dh_wpub)
            memcpy(s_hs_re(hs), save_re, dh_wpub);
        if (wrote_kem_remote && kem)
            duct_secure_zero(s_hs_kem_remote(hs), kem->wire_pub_len);
        hs->n = save_n;
        hs->flags = save_flags;
        return false;
    }

    if (saw_s && remote_static_out) {
        memcpy(remote_static_out, s_hs_rs(hs), skex_wpub);
        if (remote_static_len)
            *remote_static_len = skex_wpub;
    } else if (remote_static_len) {
        *remote_static_len = 0u;
    }

    *payload_len_out = got_pay;
    ++hs->step;
    return true;
}

typedef struct {
    duct_noise_psk_for_t fn;
    void                *ctx;
} s_legacy_psk_wrap_t;

duct_zero_regs static bool s_legacy_psk_trampoline(void *ctx, duct_view_cu8 rs, uint8_t out_psk[32])
{
    auto w = (const s_legacy_psk_wrap_t *)ctx;
    duct_do_if(rs.size != duct_noise_key_size, return false);
    return w->fn(w->ctx, rs.data, out_psk);
}

duct_zero_regs bool
duct_noise_hs_write_msg1(duct_noise_hs_t *hs, duct_view_u8 payload, size_t out_cap,
                         uint8_t out[static out_cap], size_t *out_len)
{
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->su.pattern != &s_pat_ikpsk2 || !init || hs->step != 0u, return false);
    return duct_noise_hs_write_step(hs, payload, out_cap, out, out_len);
}

duct_zero_regs bool
duct_noise_hs_read_msg1(duct_noise_hs_t *hs, duct_view_u8 msg,
                        uint8_t remote_static_out[static 32], size_t payload_cap,
                        uint8_t payload_out[static payload_cap], size_t *payload_len_out)
{
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->su.pattern != &s_pat_ikpsk2 || init || hs->step != 0u, return false);
    return duct_noise_hs_read_step(hs, msg, nullptr, nullptr, 32u, remote_static_out, nullptr,
                                   payload_cap, payload_out, payload_len_out);
}

duct_zero_regs bool
duct_noise_hs_write_msg2(duct_noise_hs_t *hs, duct_view_u8 payload, size_t out_cap,
                         uint8_t out[static out_cap], size_t *out_len)
{
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->su.pattern != &s_pat_ikpsk2 || init || hs->step != 1u, return false);
    return duct_noise_hs_write_step(hs, payload, out_cap, out, out_len);
}

duct_zero_regs static bool
s_hs_read_empty_msg2(duct_noise_hs_t *hs, const duct_noise_pattern_desc_t *pat, duct_view_u8 msg)
{
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->su.pattern != pat || !init || hs->step != 1u, return false);
    duct_do_if(msg.size < duct_noise_msg2_size
               || msg.size - duct_noise_msg2_size > duct_noise_hs_pad_max, return false);
    duct_secret_array(uint8_t, discard, duct_noise_hs_pad_max);
    size_t got = 0u;
    return duct_noise_hs_read_step(hs, msg, nullptr, nullptr, 0u, nullptr, nullptr,
                                   sizeof discard, discard, &got);
}

duct_zero_regs bool duct_noise_hs_read_msg2(duct_noise_hs_t *hs, duct_view_u8 msg)
{
    return s_hs_read_empty_msg2(hs, &s_pat_ikpsk2, msg);
}

duct_zero_regs bool
duct_noise_hs_write_msg1_xk(duct_noise_hs_t *hs, duct_view_u8 payload, size_t out_cap,
                            uint8_t out[static out_cap], size_t *out_len)
{
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->su.pattern != &s_pat_xkpsk3 || !init || hs->step != 0u, return false);
    return duct_noise_hs_write_step(hs, payload, out_cap, out, out_len);
}

duct_zero_regs bool
duct_noise_hs_read_msg1_xk(duct_noise_hs_t *hs, duct_view_u8 msg, size_t payload_cap,
                           uint8_t payload_out[static payload_cap], size_t *payload_len_out)
{
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->su.pattern != &s_pat_xkpsk3 || init || hs->step != 0u, return false);
    return duct_noise_hs_read_step(hs, msg, nullptr, nullptr, 0u, nullptr, nullptr,
                                   payload_cap, payload_out, payload_len_out);
}

duct_zero_regs bool
duct_noise_hs_write_msg2_xk(duct_noise_hs_t *hs, duct_view_u8 payload, size_t out_cap,
                            uint8_t out[static out_cap], size_t *out_len)
{
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->su.pattern != &s_pat_xkpsk3 || init || hs->step != 1u, return false);
    return duct_noise_hs_write_step(hs, payload, out_cap, out, out_len);
}

duct_zero_regs bool duct_noise_hs_read_msg2_xk(duct_noise_hs_t *hs, duct_view_u8 msg)
{
    return s_hs_read_empty_msg2(hs, &s_pat_xkpsk3, msg);
}

duct_zero_regs bool
duct_noise_hs_write_msg3_xk(duct_noise_hs_t *hs, duct_view_u8 payload, size_t out_cap,
                            uint8_t out[static out_cap], size_t *out_len)
{
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->su.pattern != &s_pat_xkpsk3 || !init || hs->step != 2u, return false);
    return duct_noise_hs_write_step(hs, payload, out_cap, out, out_len);
}

duct_zero_regs bool
duct_noise_hs_read_msg3_xk(duct_noise_hs_t *hs, duct_view_u8 msg, duct_noise_psk_for_t psk_for, void *ctx,
                           uint8_t remote_static_out[static duct_noise_key_size], size_t payload_cap,
                           uint8_t payload_out[static payload_cap], size_t *payload_len_out)
{
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->su.pattern != &s_pat_xkpsk3 || init || hs->step != 2u, return false);
    s_legacy_psk_wrap_t wrap = { .fn = psk_for, .ctx = ctx };
    return duct_noise_hs_read_step(hs, msg, psk_for ? s_legacy_psk_trampoline : nullptr, &wrap,
                                   32u, remote_static_out, nullptr,
                                   payload_cap, payload_out, payload_len_out);
}

duct_zero_regs bool
duct_noise_hs_split_for(duct_noise_hs_t *hs, uint8_t counter_size, duct_noise_transport_t **out)
{
    duct_do_if(hs->step != hs->su.pattern->n_msgs, return false);
    *out = nullptr;

    duct_secret_array(uint8_t, k1, duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, k2, duct_crypto_max_hash_size);
    bool ok = s_hkdf(hs->su.hash, s_hs_ck(hs), nullptr, 0u, k1, k2, nullptr);
    duct_do_if(!ok, return false);

    auto aead = hs->su.aead;
    size_t ctx_pad = aead->ctx_size ? duct_align_up(aead->ctx_size, 16u) : 0u;
    size_t klen = aead->key_len;
    size_t after_keys = 2u * ctx_pad + 2u * klen;
    size_t off_bm = duct_align_up(after_keys, alignof(uint64_t));
    size_t tail = counter_size ? off_bm + (size_t)duct_noise_replay_window_words * sizeof(uint64_t)
                               : after_keys;

    auto t = duct_at(duct_new_secret(duct_noise_transport_t, 1u, alignof(max_align_t), tail));
    duct_do_if(!t, return false);
    t->aead         = aead;
    t->counter_size = counter_size;

    bool init = duct_has(hs->flags, fl_hs_initiator);
    const uint8_t *tx_src = init ? k1 : k2;
    const uint8_t *rx_src = init ? k2 : k1;
    memcpy(duct_noise_transport_send_key(t), tx_src, klen);
    memcpy(duct_noise_transport_recv_key(t), rx_src, klen);
    *out = t;
    return true;
}

duct_zero_regs bool duct_noise_hs_split(duct_noise_hs_t *hs, duct_noise_transport_t **out)
{
    return duct_noise_hs_split_for(hs, hs->su.counter_size, out);
}

duct_zero_regs bool
duct_noise_hs_exporter_ex(const duct_noise_hs_t *hs, size_t out_len, uint8_t out[static out_len])
{
    duct_do_if(hs->step != hs->su.pattern->n_msgs || out_len == 0u || out_len > hs->su.hash_len,
               return false);
    duct_secret_array(uint8_t, k1,    duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, spare, duct_crypto_max_hash_size);
    bool ok = s_hkdf(hs->su.hash, s_hs_ck_c(hs), s_hs_h_c(hs), hs->su.hash_len, k1, spare, nullptr);
    if (ok)
        memcpy(out, k1, out_len);
    return ok;
}

duct_zero_regs bool duct_noise_hs_exporter(const duct_noise_hs_t *hs, uint8_t out[duct_noise_key_size])
{
    return duct_noise_hs_exporter_ex(hs, duct_noise_key_size, out);
}

duct_zero_regs bool
duct_noise_derive_with(const duct_crypto_hash_t *hash, duct_view_cu8 key,
                       const char *label, size_t len, uint8_t out[static len])
{
    duct_do_if(!hash->hmac || !key.data || !key.size, return false);
    size_t hlen = hash->hash_len;
    duct_do_if(len == 0u || len > 2u * hlen, return false);
    duct_secret_array(uint8_t, okm, 2u * duct_crypto_max_hash_size);
    bool ok = s_hkdf(hash, key.data, label, strlen(label), okm, okm + hlen, nullptr);
    if (ok)
        memcpy(out, okm, len);
    return ok;
}

duct_zero_regs bool
duct_noise_derive(const uint8_t key[static duct_noise_key_size], const char *label,
                  size_t len, uint8_t out[static len])
{
    auto hash = s_default_hash();
    duct_do_if(!hash, return false);
    return duct_noise_derive_with(hash, (duct_view_cu8){ .data = key, .size = duct_noise_key_size },
                                  label, len, out);
}

static bool s_replay_bit_test(const duct_noise_transport_t *t, uint64_t counter)
{
    unsigned word = (unsigned)((counter / 64u) % duct_noise_replay_window_words);
    uint64_t w = 0u;
    memcpy(&w, t->tail + duct_noise_transport_bitmap_off(t) + (size_t)word * sizeof w, sizeof w);
    return (w & (UINT64_C(1) << (counter % 64u))) != 0u;
}

static void s_replay_bit_set(duct_noise_transport_t *t, uint64_t counter)
{
    unsigned word = (unsigned)((counter / 64u) % duct_noise_replay_window_words);
    uint64_t w = 0u;
    size_t off = duct_noise_transport_bitmap_off(t) + (size_t)word * sizeof w;
    memcpy(&w, t->tail + off, sizeof w);
    w |= UINT64_C(1) << (counter % 64u);
    memcpy(t->tail + off, &w, sizeof w);
}

static void s_replay_bit_clear(duct_noise_transport_t *t, uint64_t counter)
{
    unsigned word = (unsigned)((counter / 64u) % duct_noise_replay_window_words);
    uint64_t w = 0u;
    size_t off = duct_noise_transport_bitmap_off(t) + (size_t)word * sizeof w;
    memcpy(&w, t->tail + off, sizeof w);
    w &= ~(UINT64_C(1) << (counter % 64u));
    memcpy(t->tail + off, &w, sizeof w);
}

static bool s_replay_accept(duct_noise_transport_t *t, uint64_t counter, bool *out_stale)
{
    if (!t->counter_size) {
        if (out_stale)
            *out_stale = false;
        return true;
    }
    if (!duct_has(t->flags, fl_tp_replay_started)) {
        t->flags = duct_or(t->flags, fl_tp_replay_started);
        t->replay_top = counter;
        s_replay_bit_set(t, counter);
        if (out_stale)
            *out_stale = false;
        return true;
    }
    uint64_t window_bits = duct_noise_replay_window_bits;
    if (counter <= t->replay_top) {
        uint64_t back = t->replay_top - counter;
        duct_do_if(back >= window_bits, return false);
        bool seen = s_replay_bit_test(t, counter);
        duct_do_if(seen, return false);
        s_replay_bit_set(t, counter);
        if (out_stale)
            *out_stale = counter < t->replay_top;
        return true;
    }
    uint64_t advance = counter - t->replay_top;
    uint64_t clear_from = advance > window_bits ? counter - window_bits + 1u : t->replay_top + 1u;
    for (uint64_t c = clear_from; c < counter; ++c)
        s_replay_bit_clear(t, c);
    t->replay_top = counter;
    s_replay_bit_set(t, counter);
    if (out_stale)
        *out_stale = false;
    return true;
}

static void *s_aead_ctx(duct_noise_transport_t *t, duct_aead_dir_t dir)
{
    bool is_seal = dir == aead_seal;
    duct_tp_flags_t bit = is_seal ? fl_tp_send_ctx_init : fl_tp_recv_ctx_init;
    void *ctx = is_seal ? duct_noise_transport_send_ctx(t) : duct_noise_transport_recv_ctx(t);
    if (duct_has(t->flags, bit))
        return ctx;
    const uint8_t *key = is_seal ? duct_noise_transport_send_key(t) : duct_noise_transport_recv_key(t);
    bool armed_ok = t->aead->init(t->aead->prov_ctx, ctx, key, dir);
    duct_do_if(!armed_ok, return nullptr);
    t->flags = duct_or(t->flags, bit);
    return ctx;
}

void duct_noise_counter_cover(const uint8_t key[static duct_noise_key_size], size_t wide,
                              uint8_t counter[static wide], const uint8_t sample[static 12])
{
    uint8_t in[12], draw[8];
    memcpy(in, sample, sizeof in);
    duct_sip_put_le64(sizeof draw, draw, duct_siphash24(key, in, sizeof in));
    for (size_t i = 0u; i < wide; ++i)
        counter[i] ^= draw[i];
}

size_t
duct_noise_transport_seal(duct_noise_transport_t *t, const duct_view_u8 *spans, size_t n,
                          size_t out_cap, uint8_t out[static out_cap])
{
    size_t wide = t->counter_size;
    size_t need = duct_noise_transport_seal_size_of(t, 0u);
    for (size_t i = 0u; i < n; ++i)
        need += spans[i].size;
    duct_do_if(out_cap < need || t->send_counter > duct_noise_seal_counter_max, return 0u);

    uint64_t counter = t->send_counter;
    for (unsigned i = 0u; i < wide; ++i)
        out[i] = (uint8_t)(counter >> (8u * i));

    uint8_t nonce[12];
    s_nonce_from_counter(nonce, t->aead->nonce_fmt, counter);

    void *cctx = s_aead_ctx(t, aead_seal);
    duct_do_if(!cctx, return 0u);
    bool ok = t->aead->seal(t->aead->prov_ctx, cctx, nonce, (duct_view_cu8){},
                            spans, n, out + wide);
    duct_do_if(!ok, return 0u);

    if (wide)
        duct_noise_counter_cover(duct_noise_transport_send_key(t), wide, out, out + wide);
    t->send_counter = counter + 1u;
    return need;
}

static uint64_t s_expand_counter(const duct_noise_transport_t *t, uint32_t low)
{
    if (!duct_has(t->flags, fl_tp_replay_started))
        return low;
    uint32_t ahead = low - (uint32_t)t->replay_top;
    if (ahead < (UINT32_C(1) << 31u)) {
        duct_do_if(t->replay_top > UINT64_MAX - ahead, return UINT64_MAX);
        return t->replay_top + ahead;
    }
    uint32_t behind = (uint32_t)t->replay_top - low;
    duct_do_if(behind > t->replay_top, return UINT64_MAX);
    return t->replay_top - behind;
}

duct_zero_regs void duct_noise_transport_destroy(duct_noise_transport_t *t)
{
    duct_do_if(!t, return);
    if (duct_has(t->flags, fl_tp_send_ctx_init))
        t->aead->fini(t->aead->prov_ctx, duct_noise_transport_send_ctx(t));
    if (duct_has(t->flags, fl_tp_recv_ctx_init))
        t->aead->fini(t->aead->prov_ctx, duct_noise_transport_recv_ctx(t));
    duct_del(t);
}

bool
duct_noise_transport_unseal_ex(duct_noise_transport_t *t, duct_view_u8 sealed, size_t out_cap,
                               uint8_t out[static out_cap], size_t *out_len, bool *out_stale)
{
    size_t wide = t->counter_size;
    size_t tlen = t->aead->tag_len;
    duct_do_if(sealed.size < wide + tlen, return false);
    auto p = (const uint8_t *)sealed.data;

    uint64_t counter = 0u;
    if (wide) {
        uint8_t low[duct_noise_counter_size];
        memcpy(low, p, wide);
        duct_noise_counter_cover(duct_noise_transport_recv_key(t), wide, low, p + wide);
        for (unsigned i = 0u; i < wide; ++i)
            counter |= (uint64_t)low[i] << (8u * i);
        if (wide == duct_noise_counter_compact_size) {
            counter = s_expand_counter(t, (uint32_t)counter);
            duct_do_if(counter == UINT64_MAX, return false);
        }
    } else {
        counter = duct_has(t->flags, fl_tp_replay_started) ? t->replay_top + 1u : 0u;
    }

    size_t pt_len = sealed.size - wide - tlen;
    duct_do_if(pt_len > out_cap, return false);

    uint8_t nonce[12];
    s_nonce_from_counter(nonce, t->aead->nonce_fmt, counter);

    void *cctx = s_aead_ctx(t, aead_open);
    duct_do_if(!cctx, return false);
    bool ok = t->aead->open(t->aead->prov_ctx, cctx, nonce, (duct_view_cu8){},
                            (duct_view_cu8){ .data = p + wide, .size = pt_len + tlen }, out);
    if (!ok) {
        duct_secure_zero(out, pt_len);
        return false;
    }

    ok = s_replay_accept(t, counter, out_stale);
    if (!ok) {
        duct_secure_zero(out, pt_len);
        return false;
    }
    *out_len = pt_len;
    return true;
}

bool
duct_noise_transport_unseal(duct_noise_transport_t *t, duct_view_u8 sealed, size_t out_cap,
                            uint8_t out[static out_cap], size_t *out_len)
{
    return duct_noise_transport_unseal_ex(t, sealed, out_cap, out, out_len, nullptr);
}

size_t
duct_noise_transport_seal_enc_len2_le(duct_noise_transport_t *t, const duct_view_u8 *spans,
                                      size_t n, size_t out_cap, uint8_t out[static out_cap])
{
    size_t pt_len = 0u;
    for (size_t i = 0u; i < n; ++i)
        pt_len += spans[i].size;
    size_t tlen = t->aead->tag_len;
    size_t hdr_len = 2u + tlen;
    size_t body_len = pt_len + tlen;
    duct_do_if(body_len > UINT16_MAX, return 0u);
    size_t need = hdr_len + body_len;
    duct_do_if(out_cap < need || t->send_counter >= duct_noise_seal_counter_max, return 0u);

    uint8_t pt2[2] = { (uint8_t)body_len, (uint8_t)(body_len >> 8u) };
    duct_view_u8 len_span = { .data = pt2, .size = sizeof pt2 };
    void *cctx = s_aead_ctx(t, aead_seal);
    duct_do_if(!cctx, return 0u);

    uint64_t counter = t->send_counter;
    uint8_t nonce[12];
    s_nonce_from_counter(nonce, t->aead->nonce_fmt, counter);
    bool ok = t->aead->seal(t->aead->prov_ctx, cctx, nonce, (duct_view_cu8){}, &len_span, 1u, out);
    duct_do_if(!ok, return 0u);

    s_nonce_from_counter(nonce, t->aead->nonce_fmt, counter + 1u);
    ok = t->aead->seal(t->aead->prov_ctx, cctx, nonce, (duct_view_cu8){}, spans, n, out + hdr_len);
    duct_do_if(!ok, return 0u);

    t->send_counter = counter + 2u;
    return need;
}

bool
duct_noise_transport_open_len2_le_hdr(duct_noise_transport_t *t, const uint8_t *hdr_ct,
                                      uint16_t *out_body_len)
{
    uint64_t counter = duct_has(t->flags, fl_tp_replay_started) ? t->replay_top + 1u : 0u;
    uint8_t nonce[12];
    s_nonce_from_counter(nonce, t->aead->nonce_fmt, counter);
    void *cctx = s_aead_ctx(t, aead_open);
    duct_do_if(!cctx, return false);

    uint8_t pt2[2] = {};
    bool ok = t->aead->open(t->aead->prov_ctx, cctx, nonce, (duct_view_cu8){},
                            (duct_view_cu8){ .data = hdr_ct, .size = 2u + t->aead->tag_len }, pt2);
    duct_do_if(!ok, return false);
    *out_body_len = (uint16_t)pt2[0] | ((uint16_t)pt2[1] << 8u);
    return true;
}

bool
duct_noise_transport_open_len2_le_body(duct_noise_transport_t *t, const uint8_t *body_ct,
                                       size_t body_len, size_t out_cap,
                                       uint8_t out[static out_cap], size_t *out_len)
{
    size_t tlen = t->aead->tag_len;
    duct_do_if(body_len < tlen, return false);
    size_t pt_len = body_len - tlen;
    duct_do_if(pt_len > out_cap, return false);

    uint64_t counter = duct_has(t->flags, fl_tp_replay_started) ? t->replay_top + 2u : 1u;
    uint8_t nonce[12];
    s_nonce_from_counter(nonce, t->aead->nonce_fmt, counter);
    void *cctx = s_aead_ctx(t, aead_open);
    duct_do_if(!cctx, return false);

    bool ok = t->aead->open(t->aead->prov_ctx, cctx, nonce, (duct_view_cu8){},
                            (duct_view_cu8){ .data = body_ct, .size = body_len }, out);
    if (!ok) {
        duct_secure_zero(out, pt_len);
        return false;
    }
    t->replay_top = counter;
    t->flags = duct_or(t->flags, fl_tp_replay_started);
    *out_len = pt_len;
    return true;
}
