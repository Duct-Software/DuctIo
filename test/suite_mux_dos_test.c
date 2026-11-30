/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

#include "duct_noise.h"
#include "duct_seal_mux.h"
#include "duct_crypto.h"
#include "duct_core.h"
#include "noise_test_suites.h"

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
                            duct_view_cu8 key, [[maybe_unused]] duct_aead_dir_t dir)
{
    duct_do_if(!ctx || !key.data || key.size < 32u, return false);
    memcpy(((mux_aead_ctx_t *)ctx)->key, key.data, 32u);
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
    duct_discard duct_hmac_sha256((duct_view_cu8){ key, 32u }, (duct_view_cu8){ msg, sizeof msg },
                                  (duct_view_u8){ block, 32u });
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
    duct_discard duct_hmac_sha256((duct_view_cu8){ tk, 32u }, (duct_view_cu8){ tmp, p },
                                  (duct_view_u8){ full, sizeof full });
    memcpy(out_tag, full, 16u);
    free(tmp);
}

static bool s_mux_seal([[maybe_unused]] void *prov_ctx, void *ctx, duct_view_cu8 nonce,
                       duct_view_cu8 ad, const duct_view_u8 *spans, size_t n_spans,
                       duct_view_u8 out_ct_and_tag)
{
    duct_do_if(!ctx || !nonce.data || nonce.size < 12u || !out_ct_and_tag.data, return false);
    auto k = ((const mux_aead_ctx_t *)ctx)->key;
    size_t off = 0u;
    uint32_t ctr = 1u;
    uint8_t ks[32];
    size_t pos = 32u;
    for (size_t i = 0u; i < n_spans; ++i) {
        duct_do_if(off + spans[i].size + 16u > out_ct_and_tag.size, return false);
        auto s = (const uint8_t *)spans[i].data;
        for (size_t j = 0u; j < spans[i].size; ++j) {
            if (pos == 32u) { s_mux_ks(k, nonce.data, ctr++, ks); pos = 0u; }
            out_ct_and_tag.data[off++] = s[j] ^ ks[pos++];
        }
    }
    duct_do_if(off + 16u > out_ct_and_tag.size, return false);
    s_mux_tag(k, nonce.data, ad, out_ct_and_tag.data, off, out_ct_and_tag.data + off);
    return true;
}

static bool s_mux_open([[maybe_unused]] void *prov_ctx, void *ctx, duct_view_cu8 nonce,
                       duct_view_cu8 ad, duct_view_cu8 ct_and_tag, duct_view_u8 out_pt)
{
    duct_do_if(!ctx || !nonce.data || nonce.size < 12u || ct_and_tag.size < 16u, return false);
    auto k = ((const mux_aead_ctx_t *)ctx)->key;
    size_t ct_len = ct_and_tag.size - 16u;
    duct_do_if(ct_len && (!out_pt.data || out_pt.size < ct_len), return false);
    auto in = (const uint8_t *)ct_and_tag.data;
    uint8_t want[16];
    s_mux_tag(k, nonce.data, ad, in, ct_len, want);
    if (!duct_ct_equal(want, in + ct_len, 16u))
        return false;
    uint32_t ctr = 1u;
    uint8_t ks[32];
    size_t pos = 32u;
    for (size_t j = 0u; j < ct_len; ++j) {
        if (pos == 32u) { s_mux_ks(k, nonce.data, ctr++, ks); pos = 0u; }
        out_pt.data[j] = in[j] ^ ks[pos++];
    }
    return true;
}

static bool s_counted_from_priv([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                                duct_view_u8 pub, duct_view_u8 wire_pub)
{
    duct_do_if(!priv.data || priv.size < 32u || !pub.data || pub.size < 32u
               || (wire_pub.data && wire_pub.size < 32u), return false);
    uint8_t tag = 0x73u;
    duct_discard duct_hmac_sha256((duct_view_cu8){ priv.data, 32u }, (duct_view_cu8){ &tag, 1u },
                                  (duct_view_u8){ pub.data, 32u });
    if (wire_pub.data)
        memcpy(wire_pub.data, pub.data, 32u);
    return true;
}

static bool s_counted_keygen(void *ctx, duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wire_pub)
{
    duct_do_if(!priv.data || priv.size < 32u, return false);
    atomic_fetch_add(&g_kex_calls, 1u);
    if (!duct_random_bytes(priv.data, 32u))
        return false;
    return s_counted_from_priv(ctx, (duct_view_cu8){ priv.data, 32u }, pub, wire_pub);
}

static bool s_counted_dh([[maybe_unused]] void *ctx, duct_view_cu8 priv,
                         duct_view_cu8 own_wire_pub, duct_view_cu8 peer_wire_pub,
                         duct_view_u8 out_ss)
{
    duct_do_if(!priv.data || priv.size < 32u || !own_wire_pub.data || own_wire_pub.size < 32u
               || !peer_wire_pub.data || peer_wire_pub.size < 32u || !out_ss.data || out_ss.size < 32u,
               return false);
    atomic_fetch_add(&g_kex_calls, 1u);
    uint8_t buf[64];
    int cmp = memcmp(own_wire_pub.data, peer_wire_pub.data, 32u);
    const uint8_t *a = cmp <= 0 ? own_wire_pub.data : peer_wire_pub.data;
    const uint8_t *b = cmp <= 0 ? peer_wire_pub.data : own_wire_pub.data;
    memcpy(buf, a, 32u);
    memcpy(buf + 32u, b, 32u);
    static const uint8_t lbl[] = "mux-dh";
    duct_discard duct_hmac_sha256((duct_view_cu8){ lbl, sizeof lbl - 1u },
                                  (duct_view_cu8){ buf, sizeof buf }, (duct_view_u8){ out_ss.data, 32u });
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
                                duct_seal_mux_cfg_t *srv_cfg,
                                duct_seal_mux_cfg_t *cli_cfg,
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
    vt->seal(cli, &mv, 1u, (duct_view_u8){ sealed, need });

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
        s_counted_from_priv(nullptr, (duct_view_cu8){ privs[i], 32u },
                            (duct_view_u8){ pubs[i], 32u }, (duct_view_u8){ wpubs[i], 32u });
    }
    atomic_store(&g_kex_calls, 0u);

    uint8_t psk[32];
    memset(psk, 0x55, sizeof psk);
    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();

    static const duct_noise_slot_spec_t slots_nn[1] = {
        { .kex = &s_mux_kex, .flags = fl_nslot_none },
    };
    static const duct_noise_slot_spec_t slots_st[2] = {
        { .kex = &s_mux_kex, .flags = fl_nslot_none },
        { .kex = &s_mux_kex, .flags = fl_nslot_static },
    };
    static const duct_noise_slot_spec_t slots_pre[2] = {
        { .kex = &s_mux_kex, .flags = fl_nslot_none },
        { .kex = &s_mux_kex, .flags = fl_nslot_static | fl_nslot_pre_resp },
    };
    const duct_noise_suite_t suites[4] = {
        { .prog = duct_noise_prog_ikpsk2(), .rekey_prog = duct_noise_prog_ikpsk2(),
          .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .fmt = t_wire_fmt(false, noise_mask_ephemeral),
          .n_slots = 2u, .slots = slots_pre, .hash = sha, .aead = &s_mux_aead },
        { .prog = t_prog_nn(), .rekey_prog = t_rekey_psk2(),
          .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .fmt = t_wire_fmt(false, noise_mask_ephemeral),
          .n_slots = 1u, .slots = slots_nn, .hash = sha, .aead = &s_mux_aead },
        { .prog = t_prog_nx(), .rekey_prog = t_prog_nx(), .fmt = t_wire_fmt(false, noise_mask_ephemeral),
          .n_slots = 2u, .slots = slots_st, .hash = sha, .aead = &s_mux_aead },
        { .prog = duct_noise_prog_xkpsk3(), .rekey_prog = duct_noise_prog_ikpsk2(),
          .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .fmt = t_wire_fmt(false, noise_mask_ephemeral),
          .n_slots = 2u, .slots = slots_pre, .hash = sha, .aead = &s_mux_aead },
    };
    const uint16_t ids[4] = { 0x1001u, 0x2002u, 0x3003u, 0x4004u };

    duct_seal_engine_vtbl_t vts[4];
    duct_noise_static_slot_t srv_slots[4] = {};
    duct_noise_static_slot_t cli_slots[4] = {};
    duct_noise_cfg_t srv_cfgs[4] = {};
    duct_noise_cfg_t cli_cfgs[4] = {};
    duct_seal_mux_entry_t srv_entries[4] = {};
    duct_seal_mux_entry_t cli_entries[4] = {};

    for (unsigned i = 0u; i < 4u; ++i) {
        if (!t_vtbl_for_suite(&vts[i], &suites[i], seal_framing_stream, 0u))
            return "noise vtbl create failed";
        srv_cfgs[i].suite = suites[i];
        srv_cfgs[i].psk   = (duct_view_cu8){ psk, sizeof psk };
        if (i != 1u) {
            srv_slots[i] = (duct_noise_static_slot_t){
                .priv = { privs[i], 32u }, .pub = { wpubs[i], 32u },
            };
            srv_cfgs[i].n_static_slots = 1u;
            srv_cfgs[i].static_slots   = &srv_slots[i];
        }
        cli_cfgs[i].suite = suites[i];
        cli_cfgs[i].psk   = (duct_view_cu8){ psk, sizeof psk };
        cli_slots[i] = (duct_noise_static_slot_t){
            .priv = { privs[1], 32u }, .pub = { wpubs[1], 32u },
        };
        if (i == 0u || i == 3u)
            cli_slots[i].remote_pub = (duct_view_cu8){ wpubs[i], 32u };
        cli_cfgs[i].n_static_slots = 1u;
        cli_cfgs[i].static_slots   = &cli_slots[i];

        srv_entries[i] = (duct_seal_mux_entry_t){
            .id = ids[i], .framing = seal_framing_stream, .vtbl = &vts[i], .cfg = &srv_cfgs[i],
        };
        cli_entries[i] = (duct_seal_mux_entry_t){
            .id = ids[i], .framing = seal_framing_stream, .vtbl = &vts[i], .cfg = &cli_cfgs[i],
        };
    }

    auto tbl = duct_seal_mux_table_create(srv_entries, 4u);
    auto cli_tbl = duct_seal_mux_table_create(cli_entries, 4u);
    if (!tbl || !cli_tbl) {
        duct_seal_mux_table_destroy(tbl);
        duct_seal_mux_table_destroy(cli_tbl);
        return "table create failed";
    }
    if (!duct_seal_mux_table_find(tbl, 0x1001u, seal_framing_stream)
        || !duct_seal_mux_table_find(tbl, 0x3003u, seal_framing_stream)
        || duct_seal_mux_table_find(tbl, 0x9999u, seal_framing_stream) != nullptr) {
        duct_seal_mux_table_destroy(tbl);
        duct_seal_mux_table_destroy(cli_tbl);
        return "table find mismatch";
    }

    uint8_t mux_key[duct_seal_mux_key_size] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    duct_seal_mux_flags_t mflags = mask_id ? fl_seal_mux_mask_id : fl_seal_mux_none;
    duct_seal_mux_cfg_t srv_mux = {
        .table = tbl,
        .flags = mflags,
    };
    memcpy(srv_mux.mux_key, mux_key, sizeof mux_key);

    auto vt = duct_seal_mux_vtbl();
    const char *err = nullptr;

    /* When masked, all 10k bogus packets fail pre-DH MAC check (even targeting NN 0x2002).
       When unmasked, packets naming unknown id fail pre-DH table lookup. */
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

    for (unsigned i = 0u; i < 4u; ++i) {
        duct_seal_mux_cfg_t cli_mux = {
            .table     = cli_tbl,
            .client_id = ids[i],
            .flags     = mflags,
        };
        memcpy(cli_mux.mux_key, mux_key, sizeof mux_key);
        err = s_drive_pair(vt, &srv_mux, &cli_mux, false);
        if (err) {
            fprintf(stderr, "mux_dos: suite=0x%04x mask=%d\n", ids[i], (int)mask_id);
            goto out;
        }
    }

    /* Also verify SV2 self-frame mux vtbl! */
    static const duct_noise_slot_spec_t sf_slots[2] = {
        { .kex = &s_mux_kex, .flags = fl_nslot_none },
        { .kex = &s_mux_kex, .flags = fl_nslot_static },
    };
    const duct_noise_suite_t sf_suite = {
        .prog = t_prog_nx(), .rekey_prog = t_prog_nx(), .n_slots = 2u, .slots = sf_slots,
        .hash = sha, .aead = &s_mux_aead,
        .fmt = { .hs_codec = duct_noise_hs_len2_be(), .tp_codec = duct_noise_tp_enc_len2_le(), .mask_mode = noise_mask_none },
    };
    duct_seal_engine_vtbl_t sf_nv;
    if (!t_vtbl_for_suite(&sf_nv, &sf_suite, seal_framing_stream, 0u)) {
        err = "sf noise vtbl failed";
        goto out;
    }
    const duct_noise_static_slot_t sf_srv_slot = {
        .priv = { privs[0], 32u },
        .pub  = { wpubs[0], 32u },
    };
    duct_noise_cfg_t sf_srv_base = {
        .suite          = sf_suite,
        .n_static_slots = 1u,
        .static_slots   = &sf_srv_slot,
        .psk            = { psk, sizeof psk },
    };
    duct_noise_cfg_t sf_cli_base = {
        .suite = sf_suite,
        .psk   = { psk, sizeof psk },
    };
    duct_seal_mux_entry_t sf_srv_ent = { .id = 0x5005u, .framing = seal_framing_stream, .vtbl = &sf_nv, .cfg = &sf_srv_base };
    duct_seal_mux_entry_t sf_cli_ent = { .id = 0x5005u, .framing = seal_framing_stream, .vtbl = &sf_nv, .cfg = &sf_cli_base };
    auto sf_srv_tbl = duct_seal_mux_table_create(&sf_srv_ent, 1u);
    auto sf_cli_tbl = duct_seal_mux_table_create(&sf_cli_ent, 1u);
    if (!sf_srv_tbl || !sf_cli_tbl) {
        duct_seal_mux_table_destroy(sf_srv_tbl);
        duct_seal_mux_table_destroy(sf_cli_tbl);
        err = "sf table create failed";
        goto out;
    }
    duct_seal_mux_cfg_t sf_srv = { .table = sf_srv_tbl, .flags = mflags };
    duct_seal_mux_cfg_t sf_cli = { .table = sf_cli_tbl, .client_id = 0x5005u, .flags = mflags };
    memcpy(sf_srv.mux_key, mux_key, sizeof mux_key);
    memcpy(sf_cli.mux_key, mux_key, sizeof mux_key);
    err = s_drive_pair(duct_seal_mux_vtbl_stream_self_frame(), &sf_srv, &sf_cli, true);
    duct_seal_mux_table_destroy(sf_srv_tbl);
    duct_seal_mux_table_destroy(sf_cli_tbl);

out:
    duct_seal_mux_table_destroy(tbl);
    duct_seal_mux_table_destroy(cli_tbl);
    return err;
}

static const char *s_test_retire_and_lifetime(void)
{
    uint8_t priv[32], pub[32], wpub[32];
    memset(priv, 0x31, sizeof priv);
    s_counted_from_priv(nullptr, (duct_view_cu8){ priv, 32u },
                        (duct_view_u8){ pub, 32u }, (duct_view_u8){ wpub, 32u });

    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    static const duct_noise_slot_spec_t r_slots_nn[1] = {
        { .kex = &s_mux_kex, .flags = fl_nslot_none },
    };
    static const duct_noise_slot_spec_t r_slots_nx[2] = {
        { .kex = &s_mux_kex, .flags = fl_nslot_none },
        { .kex = &s_mux_kex, .flags = fl_nslot_static },
    };
    const duct_noise_suite_t s_nn = {
        .prog = t_prog_nn(), .rekey_prog = t_rekey_psk2(),
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .fmt = t_wire_fmt(false, noise_mask_ephemeral),
        .n_slots = 1u, .slots = r_slots_nn, .hash = sha, .aead = &s_mux_aead,
    };
    const duct_noise_suite_t s_nx = {
        .prog = t_prog_nx(), .rekey_prog = t_prog_nx(), .fmt = t_wire_fmt(false, noise_mask_ephemeral),
        .n_slots = 2u, .slots = r_slots_nx, .hash = sha, .aead = &s_mux_aead,
    };
    duct_seal_engine_vtbl_t vt_nn, vt_nx;
    if (!t_vtbl_for_suite(&vt_nn, &s_nn, seal_framing_stream, 0u)
        || !t_vtbl_for_suite(&vt_nx, &s_nx, seal_framing_stream, 0u))
        return "retire vtbl create failed";

    const duct_noise_static_slot_t nx_slot = {
        .priv = { priv, sizeof priv },
        .pub  = { wpub, sizeof wpub },
    };
    duct_noise_cfg_t c_nn = { .suite = s_nn };
    duct_noise_cfg_t c_nx = {
        .suite          = s_nx,
        .n_static_slots = 1u,
        .static_slots   = &nx_slot,
    };
    const duct_seal_mux_entry_t entries[2] = {
        { .id = 0x1101u, .framing = seal_framing_stream, .vtbl = &vt_nn, .cfg = &c_nn },
        { .id = 0x1102u, .framing = seal_framing_stream, .vtbl = &vt_nx, .cfg = &c_nx },
    };
    auto tbl = duct_seal_mux_table_create(entries, 2u);
    if (!tbl)
        return "retire test table create failed";

    uint8_t mux_key[duct_seal_mux_key_size] = { 9, 8, 7, 6 };
    duct_seal_mux_cfg_t srv_cfg   = { .table = tbl, .flags = fl_seal_mux_mask_id };
    duct_seal_mux_cfg_t cli_live  = { .table = tbl, .client_id = 0x1101u, .flags = fl_seal_mux_mask_id };
    duct_seal_mux_cfg_t cli_other = { .table = tbl, .client_id = 0x1102u, .flags = fl_seal_mux_mask_id };
    memcpy(srv_cfg.mux_key, mux_key, sizeof mux_key);
    memcpy(cli_live.mux_key, mux_key, sizeof mux_key);
    memcpy(cli_other.mux_key, mux_key, sizeof mux_key);

    auto vt = duct_seal_mux_vtbl();
    auto srv = vt->create(vt, &srv_cfg, seal_role_responder);
    auto cli = vt->create(vt, &cli_live, seal_role_initiator);
    if (!srv || !cli) {
        if (srv) vt->destroy(srv);
        if (cli) vt->destroy(cli);
        duct_seal_mux_table_destroy(tbl);
        return "retire test engine create failed";
    }

    static mux_port_t cp, sp;
    s_p_reset(&cp);
    s_p_reset(&sp);
    vt->start(cli, &cp.base);
    if (vt->unseal(srv, (duct_view_u8){ cp.tx, cp.tx_len }, &sp.base) != rc_ok) {
        vt->destroy(srv);
        vt->destroy(cli);
        duct_seal_mux_table_destroy(tbl);
        return "retire test handshake msg1 failed";
    }

    /* Retire 0x1101 AND drop owner ref while existing srv/cli are mid-handshake! */
    if (!duct_seal_mux_table_retire(tbl, 0x1101u)
        || duct_seal_mux_table_retire(tbl, 0x9999u)) {
        vt->destroy(srv);
        vt->destroy(cli);
        duct_seal_mux_table_destroy(tbl);
        return "retire return mismatch";
    }
    duct_seal_mux_table_destroy(tbl);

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
    vt->seal(cli, &mv, 1u, (duct_view_u8){ sealed, need });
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
    auto tbl2 = duct_seal_mux_table_create(entries, 2u);
    if (!tbl2)
        return "tbl2 create failed";
    srv_cfg.table = tbl2;
    cli_live.table = tbl2;
    cli_other.table = tbl2;

    auto rejected_cli = vt->create(vt, &cli_live, seal_role_initiator);
    auto fresh_srv = vt->create(vt, &srv_cfg, seal_role_responder);
    duct_seal_mux_table_retire(tbl2, 0x1101u);
    if (vt->create(vt, &cli_live, seal_role_initiator) != nullptr) {
        if (rejected_cli) vt->destroy(rejected_cli);
        if (fresh_srv) vt->destroy(fresh_srv);
        duct_seal_mux_table_destroy(tbl2);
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
        duct_seal_mux_table_destroy(tbl2);
        return "retired offer not rejected pre-DH";
    }
    vt->destroy(rejected_cli);
    vt->destroy(fresh_srv);

    const char *other_err = s_drive_pair(vt, &srv_cfg, &cli_other, false);
    duct_seal_mux_table_destroy(tbl2);
    return other_err;
}

typedef struct {
    duct_seal_mux_hub_t *hub;
    atomic_bool          stop;
    atomic_uint          ok;
    atomic_uint          fail;
} hub_reader_ctx_t;

static void *s_hub_reader_thread(void *arg)
{
    auto rc = (hub_reader_ctx_t *)arg;
    auto vt = duct_seal_mux_vtbl();
    duct_seal_mux_cfg_t srv_mux = { .hub = rc->hub, .flags = fl_seal_mux_mask_id };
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
    static const duct_noise_slot_spec_t h_slots[1] = {
        { .kex = &s_mux_kex, .flags = fl_nslot_none },
    };
    const duct_noise_suite_t su = {
        .prog = t_prog_nn(), .rekey_prog = t_rekey_psk2(),
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(), .fmt = t_wire_fmt(false, noise_mask_ephemeral),
        .n_slots = 1u, .slots = h_slots, .hash = sha, .aead = &s_mux_aead,
    };
    duct_seal_engine_vtbl_t nvt;
    if (!t_vtbl_for_suite(&nvt, &su, seal_framing_stream, 0u))
        return "hub vtbl create failed";
    duct_noise_cfg_t base_cfg = { .suite = su };

    const duct_seal_mux_entry_t e_a = { .id = 0x2201u, .framing = seal_framing_stream, .vtbl = &nvt, .cfg = &base_cfg };
    const duct_seal_mux_entry_t e_b[2] = {
        e_a,
        { .id = 0x2202u, .framing = seal_framing_stream, .vtbl = &nvt, .cfg = &base_cfg },
    };
    auto t0 = duct_seal_mux_table_create(&e_a, 1u);
    auto hub = duct_seal_mux_hub_create(t0);
    duct_seal_mux_table_destroy(t0);
    if (!t0 || !hub) {
        duct_seal_mux_hub_destroy(hub);
        return "hub create failed";
    }

    hub_reader_ctx_t ctx = { .hub = hub };
    pthread_t th[3];
    for (unsigned i = 0u; i < 3u; ++i)
        if (pthread_create(&th[i], nullptr, s_hub_reader_thread, &ctx) != 0) {
            atomic_store(&ctx.stop, true);
            for (unsigned j = 0u; j < i; ++j)
                pthread_join(th[j], nullptr);
            duct_seal_mux_hub_destroy(hub);
            return "pthread_create failed";
        }

    const char *err = nullptr;
    unsigned swaps = 0u;
    while (swaps < 128u || atomic_load(&ctx.ok) < 2000u) {
        auto fresh = (swaps & 1u)
            ? duct_seal_mux_table_create(e_b, 2u)
            : duct_seal_mux_table_create(&e_a, 1u);
        if (!fresh) { err = "swap table create failed"; break; }
        bool swapped = duct_seal_mux_hub_swap(hub, fresh);
        duct_seal_mux_table_destroy(fresh);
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

    /* End-to-end handshake after live swap using hub on srv side and fresh id 0x2202 */
    if (!err) {
        auto final_tbl = duct_seal_mux_table_create(e_b, 2u);
        if (!final_tbl || !duct_seal_mux_hub_swap(hub, final_tbl))
            err = "final hub swap failed";
        else {
            duct_seal_mux_cfg_t srv_mux = { .hub = hub, .flags = fl_seal_mux_mask_id };
            duct_seal_mux_cfg_t cli_mux = { .table = final_tbl, .client_id = 0x2202u, .flags = fl_seal_mux_mask_id };
            err = s_drive_pair(duct_seal_mux_vtbl(), &srv_mux, &cli_mux, false);
        }
        duct_seal_mux_table_destroy(final_tbl);
    }

    duct_seal_mux_hub_destroy(hub);
    return err;
}

static const char *s_test_mux_vtbl_budgets(void)
{
    const duct_crypto_hash_t *sha = duct_crypto_hash_sha256_builtin();
    static const duct_noise_slot_spec_t b_slots[1] = {
        { .kex = &s_mux_kex, .flags = fl_nslot_none },
    };
    const duct_noise_suite_t sf_suite = {
        .prog = t_prog_nn(), .rekey_prog = t_rekey_psk2(),
        .n_psk_slots = 1u, .psk_lens = t_psk_len32(),
        .n_slots = 1u, .slots = b_slots,
        .hash = sha, .aead = &s_mux_aead,
        .fmt = { .hs_codec = duct_noise_hs_len2_be(), .tp_codec = duct_noise_tp_enc_len2_le(), .mask_mode = noise_mask_none },
    };
    duct_seal_engine_vtbl_t sf_nv;
    if (!t_vtbl_for_suite(&sf_nv, &sf_suite, seal_framing_stream, 1024u))
        return "budget noise vtbl create failed";

    uint8_t hello[640];
    memset(hello, 0x42, sizeof hello);
    duct_noise_cfg_t srv_base = { .suite = sf_suite, .hello = { .size = sizeof hello } };
    duct_noise_cfg_t cli_base = { .suite = sf_suite, .hello = { hello, sizeof hello } };

    const duct_seal_mux_entry_t sf_srv_ent = { .id = 0x6006u, .framing = seal_framing_stream, .vtbl = &sf_nv, .cfg = &srv_base };
    const duct_seal_mux_entry_t sf_cli_ent = { .id = 0x6006u, .framing = seal_framing_stream, .vtbl = &sf_nv, .cfg = &cli_base };
    auto tbl_srv = duct_seal_mux_table_create(&sf_srv_ent, 1u);
    auto tbl_cli = duct_seal_mux_table_create(&sf_cli_ent, 1u);
    if (!tbl_srv || !tbl_cli) {
        duct_seal_mux_table_destroy(tbl_srv);
        duct_seal_mux_table_destroy(tbl_cli);
        return "budget table create failed";
    }

    /* dgram must fail on self_frame-only table; self_frame must succeed */
    duct_seal_engine_vtbl_t bad_vt;
    if (duct_seal_mux_vtbl_for_table(&bad_vt, tbl_srv, seal_framing_datagram, fl_seal_mux_none, 0u)) {
        duct_seal_mux_table_destroy(tbl_srv);
        duct_seal_mux_table_destroy(tbl_cli);
        return "mux_vtbl_for_table unexpectedly allowed dgram for self_frame";
    }

    duct_seal_mux_cfg_t srv_mux = { .table = tbl_srv, .flags = fl_seal_mux_mask_id };
    duct_seal_mux_cfg_t cli_mux = { .table = tbl_cli, .client_id = 0x6006u, .flags = fl_seal_mux_mask_id };

    /* Default mux vtbl caps at 512B and refuses inner engine needing 1024B */
    auto def_vt = duct_seal_mux_vtbl_stream_self_frame();
    if (def_vt->create(def_vt, &cli_mux, seal_role_initiator) != nullptr) {
        duct_seal_mux_table_destroy(tbl_srv);
        duct_seal_mux_table_destroy(tbl_cli);
        return "default 512B mux vtbl accepted oversized engine budget";
    }

    duct_seal_engine_vtbl_t large_vt;
    if (!duct_seal_mux_vtbl_for_table(&large_vt, tbl_srv, seal_framing_stream,
                                      fl_seal_mux_self_frame | fl_seal_mux_mask_id, 1024u)
        || large_vt.engine_hs_budget != 1024u
        || large_vt.pdu_overhead != 2u + 2u * 16u) {
        duct_seal_mux_table_destroy(tbl_srv);
        duct_seal_mux_table_destroy(tbl_cli);
        return "mux_vtbl_for_table returned wrong budget or overhead";
    }

    const char *err = s_drive_pair(&large_vt, &srv_mux, &cli_mux, true);
    duct_seal_mux_table_destroy(tbl_srv);
    duct_seal_mux_table_destroy(tbl_cli);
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
