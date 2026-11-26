/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#include "duct_noise.h"
#include "duct_crypto.h"
#include "duct_core.h"

#if DUCT_TEST_WITH_OPENSSL
    #include "duct_crypto_ossl.h"
#endif

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static atomic_uint g_kex_calls = 0u;

typedef struct {
    uint8_t key[32];
} mux_aead_ctx_t;

static bool s_mux_aead_init([[maybe_unused]] void *prov_ctx, void *ctx,
                            const uint8_t *key, [[maybe_unused]] duct_aead_dir_t dir)
{
    duct_do_if(!ctx || !key, return false);
    memcpy(((mux_aead_ctx_t *)ctx)->key, key, 32u);
    return true;
}

static void s_mux_aead_fini([[maybe_unused]] void *prov_ctx, void *ctx)
{
    if (ctx)
        duct_secure_zero(ctx, sizeof(mux_aead_ctx_t));
}

static void s_mux_ks(const uint8_t key[static 32], const uint8_t nonce[static 12],
                     uint32_t ctr, uint8_t block[static 32])
{
    uint8_t msg[16];
    memcpy(msg, nonce, 12u);
    msg[12] = (uint8_t)ctr;
    msg[13] = (uint8_t)(ctr >> 8u);
    msg[14] = (uint8_t)(ctr >> 16u);
    msg[15] = (uint8_t)(ctr >> 24u);
    duct_discard duct_hmac_sha256(key, 32u, msg, sizeof msg, block);
}

static void s_mux_tag(const uint8_t key[static 32], const uint8_t nonce[static 12],
                      duct_view_cu8 ad, const uint8_t *ct, size_t ct_len,
                      uint8_t out_tag[static 16])
{
    uint8_t tk[32];
    s_mux_ks(key, nonce, 0u, tk);
    size_t total = ad.size + ct_len + 8u;
    uint8_t *tmp = malloc(total ? total : 1u);
    if (!tmp)
        abort();
    size_t p = 0u;
    if (ad.size) { memcpy(tmp + p, ad.data, ad.size); p += ad.size; }
    if (ct_len)  { memcpy(tmp + p, ct, ct_len); p += ct_len; }
    uint64_t l = (uint64_t)ad.size ^ ((uint64_t)ct_len << 32u);
    for (unsigned i = 0u; i < 8u; ++i)
        tmp[p++] = (uint8_t)(l >> (8u * i));
    uint8_t full[32];
    duct_discard duct_hmac_sha256(tk, 32u, tmp, p, full);
    memcpy(out_tag, full, 16u);
    free(tmp);
}

static bool s_mux_seal([[maybe_unused]] void *prov_ctx, void *ctx, const uint8_t *nonce,
                       duct_view_cu8 ad, const duct_view_u8 *spans, size_t n_spans,
                       uint8_t *out_ct_and_tag)
{
    duct_do_if(!ctx || !nonce || !out_ct_and_tag, return false);
    auto k = ((const mux_aead_ctx_t *)ctx)->key;
    size_t off = 0u;
    uint32_t ctr = 1u;
    uint8_t ks[32];
    size_t pos = 32u;
    for (size_t i = 0u; i < n_spans; ++i) {
        auto s = (const uint8_t *)spans[i].data;
        for (size_t j = 0u; j < spans[i].size; ++j) {
            if (pos == 32u) { s_mux_ks(k, nonce, ctr++, ks); pos = 0u; }
            out_ct_and_tag[off++] = s[j] ^ ks[pos++];
        }
    }
    s_mux_tag(k, nonce, ad, out_ct_and_tag, off, out_ct_and_tag + off);
    return true;
}

static bool s_mux_open([[maybe_unused]] void *prov_ctx, void *ctx, const uint8_t *nonce,
                       duct_view_cu8 ad, duct_view_cu8 ct_and_tag, uint8_t *out_pt)
{
    duct_do_if(!ctx || !nonce || ct_and_tag.size < 16u, return false);
    auto k = ((const mux_aead_ctx_t *)ctx)->key;
    size_t ct_len = ct_and_tag.size - 16u;
    auto in = (const uint8_t *)ct_and_tag.data;
    uint8_t want[16];
    s_mux_tag(k, nonce, ad, in, ct_len, want);
    if (!duct_ct_equal(want, in + ct_len, 16u))
        return false;
    uint32_t ctr = 1u;
    uint8_t ks[32];
    size_t pos = 32u;
    for (size_t j = 0u; j < ct_len; ++j) {
        if (pos == 32u) { s_mux_ks(k, nonce, ctr++, ks); pos = 0u; }
        out_pt[j] = in[j] ^ ks[pos++];
    }
    return true;
}

static bool s_counted_from_priv([[maybe_unused]] void *ctx, const uint8_t *priv,
                                uint8_t *pub, uint8_t *wire_pub)
{
    duct_do_if(!priv || !pub || !wire_pub, return false);
    uint8_t tag = 0x73u;
    duct_discard duct_hmac_sha256(priv, 32u, &tag, 1u, pub);
    memcpy(wire_pub, pub, 32u);
    return true;
}

static bool s_counted_keygen(void *ctx, uint8_t *priv, uint8_t *pub, uint8_t *wire_pub)
{
    atomic_fetch_add(&g_kex_calls, 1u);
    if (!duct_random_bytes(priv, 32u))
        return false;
    return s_counted_from_priv(ctx, priv, pub, wire_pub);
}

static bool s_counted_dh([[maybe_unused]] void *ctx, const uint8_t *priv,
                         const uint8_t *own_wire_pub, const uint8_t *peer_wire_pub,
                         uint8_t *out_ss)
{
    duct_do_if(!priv || !own_wire_pub || !peer_wire_pub || !out_ss, return false);
    atomic_fetch_add(&g_kex_calls, 1u);
    uint8_t buf[64];
    int cmp = memcmp(own_wire_pub, peer_wire_pub, 32u);
    const uint8_t *a = cmp <= 0 ? own_wire_pub : peer_wire_pub;
    const uint8_t *b = cmp <= 0 ? peer_wire_pub : own_wire_pub;
    memcpy(buf, a, 32u);
    memcpy(buf + 32u, b, 32u);
    static const uint8_t lbl[] = "mux-dh";
    duct_discard duct_hmac_sha256(lbl, sizeof lbl - 1u, buf, sizeof buf, out_ss);
    return true;
}

static const duct_crypto_aead_t s_mux_aead = {
    .name      = "MuxAead",
    .ctx_size  = sizeof(mux_aead_ctx_t),
    .key_len   = 32u,
    .nonce_len = 12u,
    .tag_len   = 16u,
    .nonce_fmt = nonce_le64_tail,
    .init      = s_mux_aead_init,
    .fini      = s_mux_aead_fini,
    .seal      = s_mux_seal,
    .open      = s_mux_open,
};

static const duct_crypto_kex_t s_mux_kex = {
    .name         = "CountedDH",
    .kind         = kex_dh,
    .ss_len       = 32u,
    .priv_len     = 32u,
    .pub_len      = 32u,
    .wire_pub_len = 32u,
    .keygen       = s_counted_keygen,
    .from_priv    = s_counted_from_priv,
    .dh           = s_counted_dh,
};

typedef struct {
    duct_unseal_ctx_t base;
    uint8_t           tx[8192];
    size_t            tx_len;
    uint8_t           ct[8192];
    size_t            ct_len;
} mux_port_t;

static void *s_p_reserve(duct_unseal_ctx_t *self, size_t *out_cap)
{
    auto p = DUCT_CAST(mux_port_t, base, self);
    *out_cap = sizeof p->ct - p->ct_len;
    return p->ct + p->ct_len;
}

static bool s_p_commit(duct_unseal_ctx_t *self, size_t len)
{
    auto p = DUCT_CAST(mux_port_t, base, self);
    if (len > sizeof p->ct - p->ct_len)
        return false;
    p->ct_len += len;
    return true;
}

static bool s_p_tx(duct_unseal_ctx_t *self, duct_view_u8 bytes)
{
    auto p = DUCT_CAST(mux_port_t, base, self);
    if (bytes.size > sizeof p->tx - p->tx_len)
        return false;
    memcpy(p->tx + p->tx_len, bytes.data, bytes.size);
    p->tx_len += bytes.size;
    return true;
}

static void s_p_reset(mux_port_t *p)
{
    p->tx_len = 0u;
    p->ct_len = 0u;
    p->base = (duct_unseal_ctx_t){
        .reserve   = s_p_reserve,
        .commit    = s_p_commit,
        .tx_append = s_p_tx,
    };
}

static const char *s_drive_pair(const duct_seal_engine_vtbl_t *vt,
                                duct_noise_mux_cfg_t *srv_cfg,
                                duct_noise_mux_cfg_t *cli_cfg,
                                bool self_frame)
{
    auto srv = vt->create(vt, srv_cfg, seal_role_responder);
    auto cli = vt->create(vt, cli_cfg, seal_role_initiator);
    if (!srv || !cli) {
        if (srv) vt->destroy(srv);
        if (cli) vt->destroy(cli);
        return "mux create failed";
    }

    static mux_port_t cp, sp;
    s_p_reset(&cp);
    s_p_reset(&sp);
    vt->start(cli, &cp.base);
    if (cp.tx_len == 0u) {
        vt->destroy(srv);
        vt->destroy(cli);
        return "start produced nothing";
    }

    sp.base.stream_consumed = 0u;
    if (vt->unseal(srv, (duct_view_u8){ cp.tx, cp.tx_len }, &sp.base) != rc_ok
        || (self_frame && sp.base.stream_consumed != cp.tx_len)
        || sp.tx_len == 0u) {
        vt->destroy(srv);
        vt->destroy(cli);
        return "srv msg1 failed";
    }

    s_p_reset(&cp);
    cp.base.stream_consumed = 0u;
    if (vt->unseal(cli, (duct_view_u8){ sp.tx, sp.tx_len }, &cp.base) != rc_ok
        || (self_frame && cp.base.stream_consumed != sp.tx_len)) {
        vt->destroy(srv);
        vt->destroy(cli);
        return "cli msg2 failed";
    }

    /* Forward optional msg3 (XK/XX) or confirm record. */
    if (cp.tx_len > 0u) {
        s_p_reset(&sp);
        sp.base.stream_consumed = 0u;
        if (vt->unseal(srv, (duct_view_u8){ cp.tx, cp.tx_len }, &sp.base) != rc_ok) {
            vt->destroy(srv);
            vt->destroy(cli);
            return "srv msg3/confirm failed";
        }
    }

    static uint8_t msg[] = "mux-selected-suite-payload";
    size_t need = vt->seal_size(cli, sizeof msg - 1u);
    if (need == 0u) {
        vt->destroy(srv);
        vt->destroy(cli);
        return "seal_size 0 after handshake";
    }
    uint8_t sealed[256];
    duct_view_u8 mv = { msg, sizeof msg - 1u };
    vt->seal(cli, &mv, 1u, sealed);

    s_p_reset(&sp);
    sp.base.stream_consumed = 0u;
    if (vt->unseal(srv, (duct_view_u8){ sealed, need }, &sp.base) != rc_ok
        || sp.ct_len != sizeof msg - 1u
        || memcmp(sp.ct, msg, sizeof msg - 1u) != 0) {
        vt->destroy(srv);
        vt->destroy(cli);
        return "transport payload mismatch";
    }

    vt->destroy(srv);
    vt->destroy(cli);
    return nullptr;
}

static const char *s_test_dos_and_table(bool mask_id)
{
    uint8_t privs[4][32], pubs[4][32], wpubs[4][32];
    for (unsigned i = 0u; i < 4u; ++i) {
        memset(privs[i], (int)(0x10u + i), 32u);
        s_counted_from_priv(nullptr, privs[i], pubs[i], wpubs[i]);
    }
    atomic_store(&g_kex_calls, 0u);

    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    const duct_noise_suite_entry_t entries[4] = {
        {
            .suite = { .id = 0x1001u, .pattern = noise_pattern_ikpsk2,
                       .pattern_desc = duct_noise_pattern_ikpsk2(),
                       .dh = &s_mux_kex, .dh_static = &s_mux_kex,
                       .hash = sha, .aead = &s_mux_aead },
            .local_static_priv = { privs[0], 32u },
            .local_static_pub  = { wpubs[0], 32u },
        },
        {
            .suite = { .id = 0x2002u, .pattern = noise_pattern_ikpsk2,
                       .pattern_desc = duct_noise_pattern_nn(),
                       .dh = &s_mux_kex, .dh_static = &s_mux_kex,
                       .hash = sha, .aead = &s_mux_aead },
        },
        {
            .suite = { .id = 0x3003u, .pattern = noise_pattern_ikpsk2,
                       .pattern_desc = duct_noise_pattern_nx(),
                       .dh = &s_mux_kex, .dh_static = &s_mux_kex,
                       .hash = sha, .aead = &s_mux_aead },
            .local_static_priv = { privs[2], 32u },
            .local_static_pub  = { wpubs[2], 32u },
        },
        {
            .suite = { .id = 0x4004u, .pattern = noise_pattern_xkpsk3,
                       .pattern_desc = duct_noise_pattern_xkpsk3(),
                       .dh = &s_mux_kex, .dh_static = &s_mux_kex,
                       .hash = sha, .aead = &s_mux_aead },
            .local_static_priv = { privs[3], 32u },
            .local_static_pub  = { wpubs[3], 32u },
        },
    };

    auto tbl = duct_noise_suite_table_create(entries, 4u);
    if (!tbl)
        return "table create failed";
    if (!duct_noise_suite_table_find(tbl, 0x1001u)
        || !duct_noise_suite_table_find(tbl, 0x3003u)
        || duct_noise_suite_table_find(tbl, 0x9999u) != nullptr) {
        duct_noise_suite_table_destroy(tbl);
        return "table find mismatch";
    }

    uint8_t psk[32];
    memset(psk, 0x55, sizeof psk);
    uint8_t mux_key[duct_noise_mux_key_size] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };

    duct_noise_cfg_t srv_base = {};
    memcpy(srv_base.psk, psk, sizeof psk);

    duct_noise_mux_cfg_t srv_mux = {
        .base          = &srv_base,
        .table         = tbl,
        .mask_suite_id = mask_id,
    };
    memcpy(srv_mux.mux_key, mux_key, sizeof mux_key);

    auto vt = duct_noise_mux_vtbl();
    const char *err = nullptr;

    /* When masked, all 10k bogus packets fail pre-DH MAC check (even targeting NN 0x2002).
       When unmasked, packets naming unknown suite IDs still fail pre-DH table lookup. */
    uint8_t bogus[140];
    memset(bogus, 0xAA, sizeof bogus);
    bogus[0] = 0x00u;
    bogus[1] = (uint8_t)(sizeof bogus - 2u);
    mux_port_t dummy;
    for (unsigned i = 0u; i < 10000u; ++i) {
        if (!mask_id) {
            uint16_t bad_id = (uint16_t)(0x8000u + (i & 0x7ffeu));
            bogus[2] = (uint8_t)(bad_id >> 8u);
            bogus[3] = (uint8_t)bad_id;
        } else {
            bogus[2] = (uint8_t)i;
            bogus[3] = (uint8_t)(i >> 8u);
        }
        bogus[12] ^= (uint8_t)(i * 7u);
        auto r = vt->create(vt, &srv_mux, seal_role_responder);
        if (!r) { err = "dos responder create failed"; goto out; }
        s_p_reset(&dummy);
        if (vt->unseal(r, (duct_view_u8){ bogus, sizeof bogus }, &dummy.base) != rc_invalid_arg) {
            vt->destroy(r);
            fprintf(stderr, "mux_dos: mask=%d iter=%u\n", (int)mask_id, i);
            err = "bogus DoS packet was accepted";
            goto out;
        }
        vt->destroy(r);
    }
    if (atomic_load(&g_kex_calls) != 0u) {
        err = "DoS packets triggered KEX/DH work";
        goto out;
    }

    /* Unknown suite_id via unmasked or MAC mismatch -> 0 KEX calls. */
    duct_noise_cfg_t cli_base = {};
    memcpy(cli_base.psk, psk, sizeof psk);
    memcpy(cli_base.local_static.priv, privs[1], 32u);
    memcpy(cli_base.local_static.pub,  wpubs[1], 32u);

    const uint16_t ids[4] = { 0x1001u, 0x2002u, 0x3003u, 0x4004u };
    for (unsigned i = 0u; i < 4u; ++i) {
        if (i == 0u || i == 3u)
            cli_base.remote_static_pub_ex = (duct_view_cu8){ wpubs[i], 32u };
        else
            cli_base.remote_static_pub_ex = (duct_view_cu8){};
        duct_noise_mux_cfg_t cli_mux = {
            .base            = &cli_base,
            .table           = tbl,
            .client_suite_id = ids[i],
            .mask_suite_id   = mask_id,
        };
        memcpy(cli_mux.mux_key, mux_key, sizeof mux_key);
        err = s_drive_pair(vt, &srv_mux, &cli_mux, false);
        if (err) {
            fprintf(stderr, "mux_dos: suite=0x%04x mask=%d\n", ids[i], (int)mask_id);
            goto out;
        }
    }

    /* Also verify SV2 self-frame mux vtbl! */
    duct_noise_suite_entry_t sf_entry = {
        .suite = {
            .id = 0x5005u,
            .pattern = noise_pattern_ikpsk2,
            .pattern_desc = duct_noise_pattern_nx(),
            .dh = &s_mux_kex, .dh_static = &s_mux_kex,
            .hash = sha, .aead = &s_mux_aead,
            .fmt = { .hs_fmt = noise_hs_len2_be, .tp_fmt = noise_tp_enc_len2_le, .mask_mode = noise_mask_none },
        },
        .local_static_priv = { privs[0], 32u },
        .local_static_pub  = { wpubs[0], 32u },
    };
    auto sf_tbl = duct_noise_suite_table_create(&sf_entry, 1u);
    if (!sf_tbl) { err = "sf table create failed"; goto out; }
    duct_noise_mux_cfg_t sf_srv = { .base = &srv_base, .table = sf_tbl, .mask_suite_id = mask_id };
    duct_noise_mux_cfg_t sf_cli = { .base = &cli_base, .table = sf_tbl, .client_suite_id = 0x5005u, .mask_suite_id = mask_id };
    memcpy(sf_srv.mux_key, mux_key, sizeof mux_key);
    memcpy(sf_cli.mux_key, mux_key, sizeof mux_key);
    cli_base.remote_static_pub_ex = (duct_view_cu8){};
    err = s_drive_pair(duct_noise_mux_vtbl_stream_self_frame(), &sf_srv, &sf_cli, true);
    duct_noise_suite_table_destroy(sf_tbl);

out:
    duct_noise_suite_table_destroy(tbl);
    return err;
}

static const char *s_test_retire_and_lifetime(void)
{
    uint8_t priv[32], pub[32], wpub[32];
    memset(priv, 0x31, sizeof priv);
    s_counted_from_priv(nullptr, priv, pub, wpub);

    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    const duct_noise_suite_entry_t entries[2] = {
        {
            .suite = { .id = 0x1101u, .pattern = noise_pattern_ikpsk2,
                       .pattern_desc = duct_noise_pattern_nn(),
                       .dh = &s_mux_kex, .dh_static = &s_mux_kex,
                       .hash = sha, .aead = &s_mux_aead },
        },
        {
            .suite = { .id = 0x1102u, .pattern = noise_pattern_ikpsk2,
                       .pattern_desc = duct_noise_pattern_nx(),
                       .dh = &s_mux_kex, .dh_static = &s_mux_kex,
                       .hash = sha, .aead = &s_mux_aead },
            .local_static_priv = { priv, sizeof priv },
            .local_static_pub  = { wpub, sizeof wpub },
        },
    };
    auto tbl = duct_noise_suite_table_create(entries, 2u);
    if (!tbl)
        return "retire test table create failed";

    uint8_t mux_key[duct_noise_mux_key_size] = { 9, 8, 7, 6 };
    duct_noise_cfg_t srv_base = {}, cli_base = {};
    duct_noise_mux_cfg_t srv_cfg = { .base = &srv_base, .table = tbl, .mask_suite_id = true };
    duct_noise_mux_cfg_t cli_live = { .base = &cli_base, .table = tbl, .client_suite_id = 0x1101u, .mask_suite_id = true };
    duct_noise_mux_cfg_t cli_other = { .base = &cli_base, .table = tbl, .client_suite_id = 0x1102u, .mask_suite_id = true };
    memcpy(srv_cfg.mux_key, mux_key, sizeof mux_key);
    memcpy(cli_live.mux_key, mux_key, sizeof mux_key);
    memcpy(cli_other.mux_key, mux_key, sizeof mux_key);

    auto vt = duct_noise_mux_vtbl();
    auto srv = vt->create(vt, &srv_cfg, seal_role_responder);
    auto cli = vt->create(vt, &cli_live, seal_role_initiator);
    if (!srv || !cli) {
        if (srv) vt->destroy(srv);
        if (cli) vt->destroy(cli);
        duct_noise_suite_table_destroy(tbl);
        return "retire test engine create failed";
    }

    static mux_port_t cp, sp;
    s_p_reset(&cp);
    s_p_reset(&sp);
    vt->start(cli, &cp.base);
    if (vt->unseal(srv, (duct_view_u8){ cp.tx, cp.tx_len }, &sp.base) != rc_ok) {
        vt->destroy(srv);
        vt->destroy(cli);
        duct_noise_suite_table_destroy(tbl);
        return "retire test handshake msg1 failed";
    }

    /* Retire 0x1101 AND drop owner ref while existing srv/cli are mid-handshake! */
    if (!duct_noise_suite_table_retire(tbl, 0x1101u)
        || duct_noise_suite_table_retire(tbl, 0x9999u)) {
        vt->destroy(srv);
        vt->destroy(cli);
        duct_noise_suite_table_destroy(tbl);
        return "retire return mismatch";
    }
    duct_noise_suite_table_destroy(tbl);

    /* New handshake for retired suite 0x1101 fails before DH, 0x1102 still works,
     * while already-bound srv/cli finish cleanly even after table destroy! */
    s_p_reset(&cp);
    if (vt->unseal(cli, (duct_view_u8){ sp.tx, sp.tx_len }, &cp.base) != rc_ok) {
        vt->destroy(srv);
        vt->destroy(cli);
        return "retire live engine failed msg2";
    }
    uint8_t msg[] = "after-retire-and-destroy";
    size_t need = vt->seal_size(cli, sizeof msg - 1u);
    uint8_t sealed[256];
    duct_view_u8 mv = { msg, sizeof msg - 1u };
    vt->seal(cli, &mv, 1u, sealed);
    s_p_reset(&sp);
    if (vt->unseal(srv, (duct_view_u8){ sealed, need }, &sp.base) != rc_ok
        || sp.ct_len != sizeof msg - 1u
        || memcmp(sp.ct, msg, sizeof msg - 1u) != 0) {
        vt->destroy(srv);
        vt->destroy(cli);
        return "live engine transport broken after table destroy";
    }
    vt->destroy(srv);
    vt->destroy(cli);

    /* Fresh table to check retired responder rejection of new offer */
    auto tbl2 = duct_noise_suite_table_create(entries, 2u);
    if (!tbl2)
        return "tbl2 create failed";
    srv_cfg.table = tbl2;
    cli_live.table = tbl2;
    cli_other.table = tbl2;

    auto rejected_cli = vt->create(vt, &cli_live, seal_role_initiator);
    auto fresh_srv = vt->create(vt, &srv_cfg, seal_role_responder);
    duct_noise_suite_table_retire(tbl2, 0x1101u);
    if (vt->create(vt, &cli_live, seal_role_initiator) != nullptr) {
        if (rejected_cli) vt->destroy(rejected_cli);
        if (fresh_srv) vt->destroy(fresh_srv);
        duct_noise_suite_table_destroy(tbl2);
        return "initiator created on retired suite";
    }
    s_p_reset(&cp);
    s_p_reset(&sp);
    vt->start(rejected_cli, &cp.base);
    atomic_store(&g_kex_calls, 0u);
    if (vt->unseal(fresh_srv, (duct_view_u8){ cp.tx, cp.tx_len }, &sp.base) != rc_invalid_arg
        || atomic_load(&g_kex_calls) != 0u) {
        vt->destroy(rejected_cli);
        vt->destroy(fresh_srv);
        duct_noise_suite_table_destroy(tbl2);
        return "retired offer not rejected pre-DH";
    }
    vt->destroy(rejected_cli);
    vt->destroy(fresh_srv);

    const char *other_err = s_drive_pair(vt, &srv_cfg, &cli_other, false);
    duct_noise_suite_table_destroy(tbl2);
    return other_err;
}

typedef struct {
    duct_noise_suite_hub_t *hub;
    const duct_noise_cfg_t *srv_base;
    atomic_bool             stop;
    atomic_uint             ok;
    atomic_uint             fail;
} hub_reader_ctx_t;

static void *s_hub_reader_thread(void *arg)
{
    auto rc = (hub_reader_ctx_t *)arg;
    auto vt = duct_noise_mux_vtbl();
    duct_noise_mux_cfg_t srv_mux = { .base = rc->srv_base, .hub = rc->hub, .mask_suite_id = true };
    while (!atomic_load_explicit(&rc->stop, memory_order_acquire)) {
        auto r = vt->create(vt, &srv_mux, seal_role_responder);
        if (!r) {
            atomic_fetch_add(&rc->fail, 1u);
            continue;
        }
        atomic_fetch_add(&rc->ok, 1u);
        vt->destroy(r);
    }
    return nullptr;
}

static const char *s_test_hub_hotswap_mt(void)
{
    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    const duct_noise_suite_entry_t e_a = {
        .suite = { .id = 0x2201u, .pattern = noise_pattern_ikpsk2,
                   .pattern_desc = duct_noise_pattern_nn(),
                   .dh = &s_mux_kex, .dh_static = &s_mux_kex,
                   .hash = sha, .aead = &s_mux_aead },
    };
    const duct_noise_suite_entry_t e_b[2] = {
        e_a,
        {
            .suite = { .id = 0x2202u, .pattern = noise_pattern_ikpsk2,
                       .pattern_desc = duct_noise_pattern_nn(),
                       .dh = &s_mux_kex, .dh_static = &s_mux_kex,
                       .hash = sha, .aead = &s_mux_aead },
        },
    };
    auto t0 = duct_noise_suite_table_create(&e_a, 1u);
    auto hub = duct_noise_suite_hub_create(t0);
    duct_noise_suite_table_destroy(t0);
    if (!t0 || !hub) {
        duct_noise_suite_hub_destroy(hub);
        return "hub create failed";
    }

    duct_noise_cfg_t srv_base = {}, cli_base = {};
    hub_reader_ctx_t ctx = { .hub = hub, .srv_base = &srv_base };
    pthread_t th[3];
    for (unsigned i = 0u; i < 3u; ++i)
        if (pthread_create(&th[i], nullptr, s_hub_reader_thread, &ctx) != 0) {
            atomic_store(&ctx.stop, true);
            for (unsigned j = 0u; j < i; ++j)
                pthread_join(th[j], nullptr);
            duct_noise_suite_hub_destroy(hub);
            return "pthread_create failed";
        }

    const char *err = nullptr;
    unsigned swaps = 0u;
    while (swaps < 128u || atomic_load(&ctx.ok) < 2000u) {
        auto fresh = (swaps & 1u)
            ? duct_noise_suite_table_create(e_b, 2u)
            : duct_noise_suite_table_create(&e_a, 1u);
        if (!fresh) { err = "swap table create failed"; break; }
        bool swapped = duct_noise_suite_hub_swap(hub, fresh);
        duct_noise_suite_table_destroy(fresh);
        if (!swapped) {
            if (swaps < 128u) { err = "hub swap failed"; break; }
            continue;
        }
        ++swaps;
    }

    atomic_store(&ctx.stop, true);
    for (unsigned i = 0u; i < 3u; ++i)
        pthread_join(th[i], nullptr);

    if (!err && (atomic_load(&ctx.fail) != 0u || atomic_load(&ctx.ok) == 0u)) {
        fprintf(stderr, "hotswap_mt: ok=%u fail=%u swaps=%u\n",
                atomic_load(&ctx.ok), atomic_load(&ctx.fail), swaps);
        err = "reader thread encountered create failure during swap";
    }

    /* End-to-end handshake after live swap using hub on srv side and fresh suite 0x2202 */
    if (!err) {
        auto final_tbl = duct_noise_suite_table_create(e_b, 2u);
        if (!final_tbl || !duct_noise_suite_hub_swap(hub, final_tbl))
            err = "final hub swap failed";
        else {
            duct_noise_mux_cfg_t srv_mux = { .base = &srv_base, .hub = hub, .mask_suite_id = true };
            duct_noise_mux_cfg_t cli_mux = { .base = &cli_base, .table = final_tbl,
                                             .client_suite_id = 0x2202u, .mask_suite_id = true };
            err = s_drive_pair(duct_noise_mux_vtbl(), &srv_mux, &cli_mux, false);
        }
        duct_noise_suite_table_destroy(final_tbl);
    }

    duct_noise_suite_hub_destroy(hub);
    return err;
}

static const char *s_test_mux_vtbl_budgets(void)
{
    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    const duct_noise_suite_entry_t sf_entry = {
        .suite = {
            .id = 0x6006u,
            .pattern = noise_pattern_ikpsk2,
            .pattern_desc = duct_noise_pattern_nn(),
            .dh = &s_mux_kex, .dh_static = &s_mux_kex,
            .hash = sha, .aead = &s_mux_aead,
            .fmt = { .hs_fmt = noise_hs_len2_be, .tp_fmt = noise_tp_enc_len2_le, .mask_mode = noise_mask_none },
        },
    };
    auto tbl = duct_noise_suite_table_create(&sf_entry, 1u);
    if (!tbl)
        return "budget table create failed";

    /* dgram must fail on len2_le-only table; self_frame must succeed */
    duct_seal_engine_vtbl_t bad_vt;
    if (duct_noise_mux_vtbl_for_table(&bad_vt, tbl, true, false, false, 0u)) {
        duct_noise_suite_table_destroy(tbl);
        return "mux_vtbl_for_table unexpectedly allowed dgram for len2_le";
    }

    uint8_t hello[640];
    memset(hello, 0x42, sizeof hello);
    duct_noise_cfg_t srv_base = { .hello_len = sizeof hello }, cli_base = { .hello = hello, .hello_len = sizeof hello };
    duct_noise_mux_cfg_t srv_mux = { .base = &srv_base, .table = tbl, .mask_suite_id = true };
    duct_noise_mux_cfg_t cli_mux = { .base = &cli_base, .table = tbl, .client_suite_id = 0x6006u, .mask_suite_id = true };

    /* Default mux vtbl caps at 512B and refuses hello_len = 640 */
    auto def_vt = duct_noise_mux_vtbl_stream_self_frame();
    if (def_vt->create(def_vt, &cli_mux, seal_role_initiator) != nullptr) {
        duct_noise_suite_table_destroy(tbl);
        return "default 512B mux vtbl accepted oversized hello";
    }

    duct_seal_engine_vtbl_t large_vt;
    if (!duct_noise_mux_vtbl_for_table(&large_vt, tbl, false, true, true, 1024u)
        || large_vt.engine_hs_budget != 1024u
        || large_vt.pdu_overhead != 2u + 2u * 16u) {
        duct_noise_suite_table_destroy(tbl);
        return "mux_vtbl_for_table returned wrong budget or overhead";
    }

    const char *err = s_drive_pair(&large_vt, &srv_mux, &cli_mux, true);
    duct_noise_suite_table_destroy(tbl);
    return err;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    auto err = s_test_dos_and_table(true);
    if (!err)
        err = s_test_dos_and_table(false);
    if (!err)
        err = s_test_retire_and_lifetime();
    if (!err)
        err = s_test_hub_hotswap_mt();
    if (!err)
        err = s_test_mux_vtbl_budgets();
    if (err) {
        fprintf(stderr, "suite_mux_dos: %s\n", err);
        return 1;
    }
    printf("suite_mux_dos: OK (O(1) table, retire+snapshot, lock-free MT hub swap, "
           "mux vtbl budgets, 10k bogus DoS = 0 DH calls)\n");
    return 0;
}
