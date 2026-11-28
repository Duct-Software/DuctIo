/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_noise_internal.h"
#include "duct_bits.h"
#include "duct_core.h"
#include "duct_crypto.h"
#include "duct_crypto_suite.h"
#include "duct_dgram_replay.h"
#include "duct_hash.h"

#if DUCT_BUILD_WITH_OPENSSL
#include "duct_crypto_ossl.h"
#endif

#include <assert.h>
#include <stdio.h>
#include <string.h>

DUCT_NOISE_DEF_PROG(s_prog_ikpsk2, "IKpsk2", 2u, true,
    duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
    duct_noise_op(noise_op_dh,      0u, 1u),
    duct_noise_op(noise_op_static,  1u, fl_op_none),
    duct_noise_op(noise_op_dh,      1u, 1u),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
    duct_noise_op(noise_op_dh,      0u, 0u),
    duct_noise_op(noise_op_dh,      1u, 0u),
    duct_noise_op(noise_op_psk,     0u, fl_op_psk_dynamic),
    duct_noise_op(noise_op_msg_end, 0u, 0u));

DUCT_NOISE_DEF_PROG(s_prog_xkpsk3, "XKpsk3", 3u, true,
    duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
    duct_noise_op(noise_op_dh,      0u, 1u),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
    duct_noise_op(noise_op_dh,      0u, 0u),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    duct_noise_op(noise_op_static,  1u, fl_op_none),
    duct_noise_op(noise_op_dh,      1u, 0u),
    duct_noise_op(noise_op_admit_peer, 2u, 0u),
    duct_noise_op(noise_op_psk,     0u, fl_op_psk_dynamic),
    duct_noise_op(noise_op_msg_end, 0u, 0u));

DUCT_NOISE_DEF_PROG(s_prog_xxpsk3, "XXpsk3", 3u, true,
    duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
    duct_noise_op(noise_op_dh,      0u, 0u),
    duct_noise_op(noise_op_static,  1u, fl_op_none),
    duct_noise_op(noise_op_dh,      0u, 1u),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    duct_noise_op(noise_op_static,  1u, fl_op_none),
    duct_noise_op(noise_op_dh,      1u, 0u),
    duct_noise_op(noise_op_admit_peer, 2u, 0u),
    duct_noise_op(noise_op_psk,     0u, fl_op_psk_dynamic),
    duct_noise_op(noise_op_msg_end, 0u, 0u));

DUCT_NOISE_DEF_PROG(s_prog_nx, "NX", 2u, false,
    duct_noise_op(noise_op_ephem,   0u, fl_op_none),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    duct_noise_op(noise_op_ephem,   0u, fl_op_none),
    duct_noise_op(noise_op_dh,      0u, 0u),
    duct_noise_op(noise_op_static,  1u, fl_op_none),
    duct_noise_op(noise_op_dh,      0u, 1u),
    duct_noise_op(noise_op_msg_end, 0u, 0u));

DUCT_NOISE_DEF_PROG(s_prog_xx, "XX", 3u, false,
    duct_noise_op(noise_op_ephem,   0u, fl_op_none),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    duct_noise_op(noise_op_ephem,   0u, fl_op_none),
    duct_noise_op(noise_op_dh,      0u, 0u),
    duct_noise_op(noise_op_static,  1u, fl_op_none),
    duct_noise_op(noise_op_dh,      0u, 1u),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    duct_noise_op(noise_op_static,  1u, fl_op_none),
    duct_noise_op(noise_op_dh,      1u, 0u),
    duct_noise_op(noise_op_msg_end, 0u, 0u));

DUCT_NOISE_DEF_PROG(s_prog_nn, "NN", 2u, false,
    duct_noise_op(noise_op_ephem,   0u, fl_op_none),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    duct_noise_op(noise_op_ephem,   0u, fl_op_none),
    duct_noise_op(noise_op_dh,      0u, 0u),
    duct_noise_op(noise_op_msg_end, 0u, 0u));

DUCT_NOISE_DEF_PROG(s_prog_ikhfspsk2, "IKhfspsk2", 2u, true,
    duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
    duct_noise_op(noise_op_ephem,   2u, fl_op_none),
    duct_noise_op(noise_op_dh,      0u, 1u),
    duct_noise_op(noise_op_static,  1u, fl_op_none),
    duct_noise_op(noise_op_dh,      1u, 1u),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
    duct_noise_op(noise_op_dh,      0u, 0u),
    duct_noise_op(noise_op_dh,      1u, 0u),
    duct_noise_op(noise_op_kem,     2u, fl_op_none),
    duct_noise_op(noise_op_psk,     0u, fl_op_psk_dynamic),
    duct_noise_op(noise_op_msg_end, 0u, 0u));

DUCT_NOISE_DEF_PROG(s_prog_kem_ikpsk2, "IKkempsk2", 2u, true,
    duct_noise_op(noise_op_ephem,   0u, fl_op_mix_key),
    duct_noise_op(noise_op_kem,     1u, fl_op_none),
    duct_noise_op(noise_op_static,  1u, fl_op_none),
    duct_noise_op(noise_op_msg_end, 0u, 0u),
    duct_noise_op(noise_op_kem,     0u, fl_op_none),
    duct_noise_op(noise_op_kem,     1u, fl_op_none),
    duct_noise_op(noise_op_psk,     0u, fl_op_psk_dynamic),
    duct_noise_op(noise_op_msg_end, 0u, 0u));

#define DUCT_NOISE_PROGS_X(X) \
    X(ikpsk2) X(xkpsk3) X(xxpsk3) X(nx) X(xx) X(nn) X(ikhfspsk2) X(kem_ikpsk2)

#define s_prog_getter(id_) \
    const duct_noise_prog_t *duct_noise_prog_##id_(void) { return &s_prog_##id_; }
DUCT_NOISE_PROGS_X(s_prog_getter)
#undef s_prog_getter

static const duct_crypto_hash_t *s_default_hash(void)
{
#if DUCT_BUILD_WITH_OPENSSL
    return duct_crypto_hash_ossl_blake2s();
#else
    return duct_crypto_hash_sha256_builtin();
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

duct_zero_regs static bool s_is_all_zero(size_t n, const uint8_t *p)
{
    uint8_t acc = 0u;
    for (size_t i = 0u; i < n; ++i)
        acc |= p[i];
    return acc == 0u;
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

static bool s_kex_valid_any(const duct_crypto_kex_t *k)
{
    return s_kex_valid_dh(k) || s_kex_valid_kem(k);
}

static bool s_sig_valid(const duct_crypto_sig_t *s)
{
    return s && s->name && s->name[0] && s->keygen && s->from_priv && s->sign && s->verify
        && s->priv_len != 0u && s->pub_len != 0u && s->sig_max != 0u && s->sig_max <= UINT32_MAX - 4u;
}

static bool s_emit_insn_pred(duct_noise_prog_res_t *out, duct_noise_op_t op,
                             uint8_t a, uint8_t b, uint8_t pred)
{
    duct_do_if(out->n_insns >= duct_noise_max_prog_insns, return false);
    out->insns[out->n_insns++] = (duct_noise_insn_t){ .op = op, .a = a, .b = b, .pred = pred };
    return true;
}

#define s_emit_insn(out_, op_, a_, b_) s_emit_insn_pred((out_), (op_), (a_), (b_), 0u)

#define s_pred_mode(pred_) ((duct_noise_pred_mode_t)((uint8_t)(pred_) >> 6u))
#define s_pred_slot(pred_) ((uint8_t)((pred_) & 7u))

static void s_diag_set(duct_noise_diag_t *d, duct_result_t code, int8_t slot,
                       int8_t step, uint8_t insn, const char *reason)
{
    if (d)
        *d = (duct_noise_diag_t){
            .code   = code,
            .slot   = slot,
            .step   = step,
            .insn   = insn,
            .reason = reason,
        };
}

#define s_diag_fail(d_, code_, slot_, step_, insn_, reason_) \
    (s_diag_set((d_), (code_), (slot_), (step_), (insn_), (reason_)), false)

static bool s_prog_validate_ops(const duct_noise_suite_res_t *su,
                                uint8_t pre_init_mask, uint8_t pre_resp_mask,
                                const duct_noise_prog_res_t *prog,
                                duct_noise_diag_t *diag)
{
    assert(prog && prog->name && prog->name[0] && prog->n_msgs && prog->n_msgs <= 8u);
    unsigned msgs = 0u;
    bool has_psk_insn = false;
    uint8_t n_slots = su->n_slots;
    uint8_t stat_slots_mask = 0u;
    for (uint8_t si = 0u; si < n_slots; ++si)
        if (duct_has(su->slot_flags[si], fl_nslot_static))
            stat_slots_mask = duct_or(stat_slots_mask, duct_noise_slot_bit(si));
    uint8_t init_ephem_priv = 0u;
    uint8_t resp_ephem_priv = 0u;
    uint8_t init_knows_rem = pre_resp_mask;
    uint8_t resp_knows_rem = pre_init_mask;
    uint8_t step_learned_stat = 0u;

    size_t i = 0u;
    for (; i < prog->n_insns && i < duct_noise_max_prog_insns; ++i) {
        duct_noise_insn_t in = prog->insns[i];
        if (in.op == noise_op_pat_end)
            break;
        int8_t st = (int8_t)msgs;
        uint8_t idx = (uint8_t)i;
        duct_do_if(in.op >= noise_op_count,
                   return s_diag_fail(diag, rc_invalid_arg, -1, st, idx, "unknown handshake opcode"));
        duct_noise_pred_mode_t pmode = s_pred_mode(in.pred);
        uint8_t pslot = s_pred_slot(in.pred);
        bool pred_bad = pmode != noise_pred_always
                     ? (pslot >= n_slots || duct_has(in.pred, (uint8_t)0x38u))
                     : (in.pred != 0u);
        duct_do_if(pred_bad,
                   return s_diag_fail(diag, rc_invalid_arg, (int8_t)pslot, st, idx, "invalid instruction predicate"));

        bool init_sends = (msgs & 1u) == 0u;
        uint8_t a_bit = in.a < n_slots ? duct_noise_slot_bit(in.a) : 0u;
        uint8_t b_bit = in.b < n_slots ? duct_noise_slot_bit(in.b) : 0u;
        uint8_t p_bit = pmode != noise_pred_always ? duct_noise_slot_bit(pslot) : 0u;
        bool cond = pmode != noise_pred_always;
        uint8_t eff_loc_i = duct_or(init_ephem_priv, pmode == noise_pred_have_local && init_sends ? p_bit : 0u);
        uint8_t eff_loc_r = duct_or(resp_ephem_priv, pmode == noise_pred_have_local && !init_sends ? p_bit : 0u);
        uint8_t eff_rem_i = duct_or(init_knows_rem, pmode == noise_pred_have_rem && init_sends ? p_bit : 0u);
        uint8_t eff_rem_r = duct_or(resp_knows_rem, pmode == noise_pred_have_rem && !init_sends ? p_bit : 0u);

        switch (in.op) {
        case noise_op_msg_end:
            duct_do_if(cond || in.a != 0u || in.b != 0u,
                       return s_diag_fail(diag, rc_invalid_arg, -1, st, idx, "msg_end cannot carry args or predicate"));
            step_learned_stat = 0u;
            ++msgs;
            break;
        case noise_op_ephem:
            bool ep_stat = in.a < n_slots && (duct_has(su->slot_flags[in.a], fl_nslot_static)
                                              || duct_noise_res_slot_is_sig(su, in.a));
            bool ep_bad_flags = duct_has(in.b, duct_not((uint8_t)fl_op_mix_key));
            duct_do_if(in.a >= n_slots || ep_bad_flags || ep_stat,
                       return s_diag_fail(diag, rc_invalid_arg, (int8_t)in.a, st, idx,
                                          "ephem requires non-static KEX slot"));
            if (!cond) {
                if (init_sends) {
                    init_ephem_priv = duct_or(init_ephem_priv, a_bit);
                    resp_knows_rem  = duct_or(resp_knows_rem, a_bit);
                } else {
                    resp_ephem_priv = duct_or(resp_ephem_priv, a_bit);
                    init_knows_rem  = duct_or(init_knows_rem, a_bit);
                }
            }
            break;
        case noise_op_static:
            bool st_ok = in.a < n_slots && duct_has(su->slot_flags[in.a], fl_nslot_static);
            duct_do_if(in.a >= n_slots || in.b != fl_op_none || !st_ok,
                       return s_diag_fail(diag, rc_invalid_arg, (int8_t)in.a, st, idx,
                                          "static requires fl_nslot_static slot"));
            if (!cond) {
                if (init_sends)
                    resp_knows_rem = duct_or(resp_knows_rem, a_bit);
                else
                    init_knows_rem = duct_or(init_knows_rem, a_bit);
                step_learned_stat = duct_or(step_learned_stat, a_bit);
            }
            break;
        case noise_op_dh:
            bool ab_ok = in.a < n_slots && in.b < n_slots
                      && !duct_noise_res_slot_is_sig(su, in.a)
                      && !duct_noise_res_slot_is_sig(su, in.b);
            const duct_crypto_kex_t *ka = ab_ok ? duct_noise_res_slot_kex(su, in.a) : nullptr;
            const duct_crypto_kex_t *kb = ab_ok ? duct_noise_res_slot_kex(su, in.b) : nullptr;
            bool same_alg = ka && kb && (ka == kb
                || (ka->kind == kex_dh && kb->kind == kex_dh
                    && ka->dh == kb->dh && ka->priv_len == kb->priv_len
                    && ka->wire_pub_len == kb->wire_pub_len && ka->ss_len == kb->ss_len
                    && strcmp(ka->name, kb->name) == 0));
            bool dh_types = ka && kb && ka->kind == kex_dh && same_alg;
            duct_do_if(!dh_types,
                       return s_diag_fail(diag, rc_invalid_arg, (int8_t)in.a, st, idx,
                                          "dh requires matching kex_dh slots"));
            bool a_stat = duct_has(su->slot_flags[in.a], fl_nslot_static);
            bool b_stat = duct_has(su->slot_flags[in.b], fl_nslot_static);
            bool a_ready = (a_stat || duct_has(eff_loc_i, a_bit)) && duct_has(eff_rem_r, a_bit);
            bool b_ready = (b_stat || duct_has(eff_loc_r, b_bit)) && duct_has(eff_rem_i, b_bit);
            duct_do_if(!a_ready || !b_ready,
                       return s_diag_fail(diag, rc_invalid_arg, (int8_t)(!a_ready ? in.a : in.b), st, idx,
                                          "dh uses slot key before transmission or pre-message"));
            break;
        case noise_op_kem:
            bool kem_ok = in.a < n_slots && in.b == fl_op_none
                       && !duct_noise_res_slot_is_sig(su, in.a)
                       && duct_noise_res_slot_kex(su, in.a)->kind == kex_kem;
            duct_do_if(!kem_ok,
                       return s_diag_fail(diag, rc_invalid_arg, (int8_t)in.a, st, idx,
                                          "kem requires kex_kem slot"));
            bool k_stat = duct_has(su->slot_flags[in.a], fl_nslot_static);
            uint8_t sender_knows = init_sends ? eff_rem_i : eff_rem_r;
            uint8_t recv_priv = k_stat ? 0xffu : (init_sends ? eff_loc_r : eff_loc_i);
            bool kem_ready = duct_has(duct_and(sender_knows, recv_priv), a_bit);
            duct_do_if(!kem_ready,
                       return s_diag_fail(diag, rc_invalid_arg, (int8_t)in.a, st, idx,
                                          "kem encapsulates to unknown peer slot key"));
            break;
        case noise_op_psk:
            bool psk_bad = in.a >= su->n_psk_slots || duct_has(in.b, duct_not((uint8_t)fl_op_psk_dynamic));
            duct_do_if(psk_bad,
                       return s_diag_fail(diag, rc_invalid_arg, (int8_t)in.a, st, idx,
                                          "psk slot out of range or invalid flag"));
            has_psk_insn = true;
            break;
        case noise_op_sig:
            bool sig_ok = in.a < n_slots && in.b == fl_op_none
                       && duct_noise_res_slot_is_sig(su, in.a);
            uint8_t verif_knows = init_sends ? eff_rem_r : eff_rem_i;
            bool sig_ready = sig_ok && duct_has(verif_knows, a_bit);
            duct_do_if(!sig_ready,
                       return s_diag_fail(diag, rc_invalid_arg, (int8_t)in.a, st, idx,
                                          "sig requires pre-known fl_nslot_sig verifier key"));
            break;
        case noise_op_admit_hello:
            duct_do_if(in.a != 0u || in.b != 0u,
                       return s_diag_fail(diag, rc_invalid_arg, -1, st, idx, "admit_hello takes zero operands"));
            break;
        case noise_op_admit_peer:
            uint8_t valid_mask = n_slots == 8u ? 0xffu : (uint8_t)(duct_noise_slot_bit(n_slots) - 1u);
            uint8_t rem_knows_now = init_sends ? eff_rem_r : eff_rem_i;
            bool mask_ok = in.a == 0xffu
                ? step_learned_stat != 0u
                : (in.a != 0u && duct_has_all(duct_and(valid_mask, stat_slots_mask, rem_knows_now), in.a));
            duct_do_if(in.b != 0u || !mask_ok,
                       return s_diag_fail(diag, rc_invalid_arg, -1, st, idx,
                                          "admit_peer mask out of bounds or lacks learned static slot"));
            break;
        default:
            return s_diag_fail(diag, rc_invalid_arg, -1, st, idx, "unsupported opcode");
        }
    }
    bool count_ok = i < prog->n_insns && msgs == prog->n_msgs
                 && (!has_psk_insn || prog->has_psk);
    duct_do_if(!count_ok,
               return s_diag_fail(diag, rc_invalid_arg, -1, (int8_t)msgs, (uint8_t)i,
                                  "prog msg_end count or has_psk mismatch"));
    return true;
}

static bool s_prog_validate_and_copy(const duct_noise_suite_res_t *su,
                                     uint8_t pre_init_mask, uint8_t pre_resp_mask,
                                     const duct_noise_prog_t *prog, duct_noise_prog_res_t *out,
                                     duct_noise_diag_t *diag)
{
    duct_do_if(!prog || !prog->name || !prog->name[0] || !prog->n_msgs || prog->n_msgs > 8u
               || !prog->insns || !su || su->n_slots == 0u,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, 0u,
                                  "prog missing name, insns, valid n_msgs (1..8), or slots"));
    *out = (duct_noise_prog_res_t){
        .name          = prog->name,
        .n_msgs        = prog->n_msgs,
        .pre_init_mask = pre_init_mask,
        .pre_resp_mask = pre_resp_mask,
        .has_psk       = prog->has_psk,
    };

    bool has_hello = false;
    bool has_peer_admit = false;
    size_t raw_cnt = 0u;
    for (; raw_cnt < duct_noise_max_prog_insns; ++raw_cnt) {
        duct_noise_insn_t in = prog->insns[raw_cnt];
        if (in.op == noise_op_pat_end)
            break;
        if (in.op == noise_op_admit_hello)
            has_hello = true;
        if (in.op == noise_op_admit_peer)
            has_peer_admit = true;
    }
    duct_do_if(raw_cnt >= duct_noise_max_prog_insns,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, (uint8_t)raw_cnt,
                                  "prog exceeds max instructions or lacks noise_op_pat_end"));

    unsigned step = 0u;
    uint8_t step_stat_mask = 0u;
    for (size_t i = 0u; i < raw_cnt; ++i) {
        duct_noise_insn_t in = prog->insns[i];
        bool emitted = true;
        switch (in.op) {
        case noise_op_static:
        case noise_op_sig:
            if (in.a < su->n_slots)
                step_stat_mask = duct_or(step_stat_mask, duct_noise_slot_bit(in.a));
            break;
        case noise_op_psk:
            if (!has_peer_admit && step_stat_mask != 0u) {
                emitted = s_emit_insn(out, noise_op_admit_peer, step_stat_mask, 0u);
                step_stat_mask = 0u;
            }
            break;
        case noise_op_msg_end:
            if (!has_peer_admit && step_stat_mask != 0u)
                emitted = s_emit_insn(out, noise_op_admit_peer, step_stat_mask, 0u);
            if (emitted && !has_hello && step == 0u)
                emitted = s_emit_insn(out, noise_op_admit_hello, 0u, 0u);
            step_stat_mask = 0u;
            ++step;
            break;
        default:
            break;
        }
        bool step_ok = emitted && s_emit_insn_pred(out, in.op, in.a, in.b, in.pred);
        duct_do_if(!step_ok,
                   return s_diag_fail(diag, rc_invalid_arg, -1, (int8_t)step, (uint8_t)i,
                                      "prog expanded instructions exceed limit"));
    }
    bool term_ok = s_emit_insn(out, noise_op_pat_end, 0u, 0u);
    duct_do_if(!term_ok,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, (uint8_t)raw_cnt,
                                  "prog lacks room for terminator"));
    return s_prog_validate_ops(su, out->pre_init_mask, out->pre_resp_mask, out, diag);
}

static bool s_slots_validate(size_t n_slots, const duct_noise_slot_spec_t *slots,
                             duct_noise_suite_res_t *out, uint8_t *out_pre_i, uint8_t *out_pre_r,
                             duct_noise_diag_t *diag)
{
    duct_do_if(n_slots == 0u || n_slots > duct_noise_max_kex_slots || !slots,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, 0u,
                                  "n_slots must be in 1..duct_noise_max_kex_slots with non-null slots"));
    uint8_t n_stat = 0u, pre_i = 0u, pre_r = 0u, ss_max = 0u;
    duct_noise_slot_flags_t allowed_flags = duct_or(fl_nslot_static, fl_nslot_pre_init,
                                                    fl_nslot_pre_resp, fl_nslot_sig);
    for (size_t i = 0u; i < n_slots; ++i) {
        duct_noise_slot_flags_t f = slots[i].flags;
        bool bad_flags = duct_has(f, duct_not(allowed_flags));
        duct_do_if(bad_flags,
                   return s_diag_fail(diag, rc_invalid_arg, (int8_t)i, -1, 0u,
                                      "unknown duct_noise_slot_flags_t bits"));
        bool is_sig  = duct_has(f, fl_nslot_sig);
        bool is_stat = duct_has(f, fl_nslot_static);
        bool is_pre  = duct_has(f, fl_nslot_pre_init) || duct_has(f, fl_nslot_pre_resp);
        duct_do_if(!is_stat && (is_pre || is_sig),
                   return s_diag_fail(diag, rc_invalid_arg, (int8_t)i, -1, 0u,
                                      "pre_init/pre_resp/sig flags require fl_nslot_static"));
        if (is_sig) {
            bool sig_ok = s_sig_valid(slots[i].sig);
            duct_do_if(!sig_ok,
                       return s_diag_fail(diag, rc_invalid_arg, (int8_t)i, -1, 0u,
                                          "invalid duct_crypto_sig_t descriptor"));
            out->slot_alg[i] = slots[i].sig;
        } else {
            const duct_crypto_kex_t *k = slots[i].kex;
            bool kex_ok = s_kex_valid_any(k);
            duct_do_if(!kex_ok,
                       return s_diag_fail(diag, rc_invalid_arg, (int8_t)i, -1, 0u,
                                          "invalid duct_crypto_kex_t descriptor"));
            if (k->ss_len > ss_max)
                ss_max = k->ss_len;
            out->slot_alg[i] = k;
        }
        out->slot_flags[i] = f;
        uint8_t sbit = duct_noise_slot_bit((uint8_t)i);
        if (is_stat)
            ++n_stat;
        if (duct_has(f, fl_nslot_pre_init))
            pre_i = duct_or(pre_i, sbit);
        if (duct_has(f, fl_nslot_pre_resp))
            pre_r = duct_or(pre_r, sbit);
    }
    out->n_slots = (uint8_t)n_slots;
    out->n_static_slots = n_stat;
    out->ss_len = ss_max;
    *out_pre_i = pre_i;
    *out_pre_r = pre_r;
    return true;
}

typedef struct {
    const duct_crypto_hash_t     *hash;
    const duct_crypto_aead_t     *aead;
    const uint8_t                *psk_lens;
    duct_noise_wire_fmt_t         fmt;
    duct_noise_transport_flags_t  transport_flags;
    duct_noise_rekey_flags_t      rekey_flags;
    uint8_t                       n_psk_slots;
    uint8_t                       psk_len;
} s_suite_meta_t;

static bool s_resolve_core_meta(const s_suite_meta_t *m, duct_seal_framing_t framing,
                                duct_noise_suite_res_t *out, duct_noise_diag_t *diag)
{
    bool framing_ok = framing == seal_framing_stream || framing == seal_framing_datagram;
    duct_do_if(!out || !framing_ok,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, 0u,
                                  "framing must be seal_framing_stream or seal_framing_datagram"));
    bool dgram = framing == seal_framing_datagram;

    auto hash = m->hash ? m->hash : s_default_hash();
    auto aead = m->aead ? m->aead : s_default_aead();
    duct_do_if(!hash || !aead,
               return s_diag_fail(diag, rc_not_supported, -1, -1, 0u,
                                  "missing hash or aead (no OpenSSL default available)"));
    bool has_kdf = hash->hmac != nullptr || hash->xof != nullptr;
    duct_do_if(!hash->name || !hash->hash || !has_kdf
               || hash->hash_len == 0u || hash->hash_len > duct_crypto_max_hash_size,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, 0u,
                                  "invalid hash descriptor or missing hmac/xof"));
    duct_do_if(!aead->name || !aead->init || !aead->fini || !aead->seal || !aead->open
               || aead->key_len == 0u || aead->key_len > duct_crypto_max_aead_key
               || aead->key_len > hash->hash_len
               || aead->nonce_len < 8u || aead->nonce_len > duct_crypto_max_nonce_size
               || aead->nonce_fmt >= nonce_fmt_count
               || aead->tag_len == 0u || aead->tag_len > duct_crypto_max_tag_size,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, 0u,
                                  "invalid aead descriptor or key_len > hash_len"));

    uint8_t xport = m->transport_flags;
    uint8_t allowed_xport = (uint8_t)duct_or(fl_noise_xport_stream, fl_noise_xport_dgram);
    bool bad_xport = duct_has(xport, duct_not(allowed_xport));
    duct_do_if(bad_xport,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, 0u, "unknown transport_flags bits"));
    bool mode_forbidden = xport != 0u
                       && !duct_has(xport, (uint8_t)(dgram ? fl_noise_xport_dgram : fl_noise_xport_stream));
    duct_do_if(mode_forbidden,
               return s_diag_fail(diag, rc_not_supported, -1, -1, 0u,
                                  dgram ? "suite forbids datagram framing" : "suite forbids stream framing"));

    uint8_t allowed_rk = (uint8_t)duct_or(fl_rekey_responder_ok, fl_rekey_chain_exporter);
    bool bad_rk = duct_has(m->rekey_flags, duct_not(allowed_rk));
    duct_do_if(bad_rk,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, 0u, "unknown rekey_flags bits"));

    auto hc = m->fmt.hs_codec ? m->fmt.hs_codec
                              : (dgram ? duct_noise_hs_dgram_frag() : duct_noise_hs_len2_be());
    auto tc = m->fmt.tp_codec ? m->fmt.tp_codec
                              : (dgram ? duct_noise_tp_dgram_ctr4() : duct_noise_tp_len2_be_ctr8());
    bool codecs_ok = hc && hc->name && hc->tx_step && hc->rx_step && hc->wire_max
                  && tc && tc->name && tc->overhead && tc->seal && tc->unseal_step
                  && m->fmt.mask_mode < noise_mask_mode_count;
    duct_do_if(!codecs_ok,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, 0u,
                                  "incomplete hs_codec/tp_codec or invalid mask_mode"));
    duct_do_if(m->fmt.mask_mode == noise_mask_ephemeral && hash->hash_len < 32u,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, 0u,
                                  "noise_mask_ephemeral requires hash_len >= 32"));
    bool dgram_bad = dgram
                  && (!duct_has(hc->flags, fl_hs_codec_dgram_ok)
                      || !duct_has(tc->flags, fl_tp_codec_dgram_ok)
                      || duct_has(tc->flags, fl_tp_codec_self_frame));
    duct_do_if(dgram_bad,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, 0u,
                                  "datagram framing requires dgram-capable hs/tp codecs without self-frame"));
    bool stream_bad = !dgram && !duct_has(tc->flags, fl_tp_codec_self_frame)
                   && !duct_has(tc->flags, fl_tp_codec_dgram_ok)
                   && (tc->hdr_size == 0u || !tc->pdu_len);
    duct_do_if(stream_bad,
               return s_diag_fail(diag, rc_invalid_arg, -1, -1, 0u,
                                  "stream framing requires hdr_size + pdu_len or fl_tp_codec_self_frame"));

    uint8_t n_psk_slots = m->n_psk_slots;
    uint8_t psk_lens[duct_noise_max_psk_slots] = {};
    if (n_psk_slots == 0u) {
        n_psk_slots = 1u;
        psk_lens[0] = m->psk_len ? m->psk_len : (uint8_t)duct_noise_key_size;
        duct_do_if(psk_lens[0] > duct_noise_max_psk_len,
                   return s_diag_fail(diag, rc_invalid_arg, 0, -1, 0u, "psk_len exceeds max"));
    } else {
        duct_do_if(n_psk_slots > duct_noise_max_psk_slots || !m->psk_lens,
                   return s_diag_fail(diag, rc_invalid_arg, -1, -1, 0u,
                                      "n_psk_slots invalid or psk_lens null"));
        for (uint8_t pi = 0u; pi < n_psk_slots; ++pi) {
            psk_lens[pi] = m->psk_lens[pi] ? m->psk_lens[pi] : (uint8_t)duct_noise_key_size;
            duct_do_if(psk_lens[pi] > duct_noise_max_psk_len,
                       return s_diag_fail(diag, rc_invalid_arg, (int8_t)pi, -1, 0u,
                                          "psk_lens[slot] exceeds max"));
        }
    }

    *out = (duct_noise_suite_res_t){
        .hash             = hash,
        .aead             = aead,
        .fmt              = { .hs_codec = hc, .tp_codec = tc, .mask_mode = m->fmt.mask_mode },
        .n_psk_slots      = n_psk_slots,
        .rekey_flags      = m->rekey_flags,
        .resolved_framing = framing,
        .hash_len         = hash->hash_len,
        .key_len          = aead->key_len,
        .tag_len          = aead->tag_len,
    };
    memcpy(out->psk_lens, psk_lens, sizeof psk_lens);
    return true;
}

static void s_finish_stream_hs_codec(bool dgram, const duct_noise_hs_codec_t *user_hc,
                                     duct_noise_suite_res_t *res)
{
    if (!dgram && user_hc == nullptr) {
        size_t pri_max = 0u;
        for (unsigned m = 0u; m < res->primary.n_msgs; ++m)
            pri_max = duct_max(pri_max, duct_noise_prog_msg_size_for(res, &res->primary, m));
        for (unsigned m = 0u; m < res->rekey.n_msgs; ++m)
            pri_max = duct_max(pri_max, duct_noise_prog_msg_size_for(res, &res->rekey, m));
        if (pri_max > duct_noise_pdu_ct_max)
            res->fmt.hs_codec = duct_noise_hs_stream_chunk();
    }
}

typedef struct {
    const duct_noise_prog_t *prog;
    const duct_noise_prog_t *rekey_prog;
    uint8_t                  n_slots;
    duct_noise_slot_flags_t  slot_flags[2];
} s_builtin_pattern_t;

static const s_builtin_pattern_t s_builtin_patterns[noise_pattern_count] = {
    [noise_pattern_ikpsk2] = { &s_prog_ikpsk2, nullptr,       2u, { fl_nslot_none, fl_nslot_static | fl_nslot_pre_resp } },
    [noise_pattern_xkpsk3] = { &s_prog_xkpsk3, &s_prog_ikpsk2, 2u, { fl_nslot_none, fl_nslot_static | fl_nslot_pre_resp } },
    [noise_pattern_xxpsk3] = { &s_prog_xxpsk3, nullptr,       2u, { fl_nslot_none, fl_nslot_static } },
    [noise_pattern_nx]     = { &s_prog_nx,     nullptr,       2u, { fl_nslot_none, fl_nslot_static } },
    [noise_pattern_xx]     = { &s_prog_xx,     nullptr,       2u, { fl_nslot_none, fl_nslot_static } },
    [noise_pattern_nn]     = { &s_prog_nn,     nullptr,       1u, { fl_nslot_none, fl_nslot_none } },
};

static bool s_prog_rekey_eligible(const duct_noise_prog_res_t *prog, uint8_t pre_r)
{
    return prog->n_msgs >= 2u
        && (pre_r != 0u
            || duct_noise_prog_has_op(prog, noise_op_static)
            || (prog->has_psk && duct_noise_prog_has_op(prog, noise_op_psk)));
}

bool duct_noise_suite_resolve_diag(const duct_noise_suite_t *suite, duct_seal_framing_t framing,
                                   duct_noise_suite_res_t *out, duct_noise_diag_t *out_diag)
{
    if (out_diag)
        *out_diag = (duct_noise_diag_t){ .code = rc_ok, .slot = -1, .step = -1 };
    duct_do_if(!out,
               return s_diag_fail(out_diag, rc_invalid_arg, -1, -1, 0u, "out suite buffer is null"));

    const duct_noise_suite_t empty = {};
    const duct_noise_suite_t *s = suite ? suite : &empty;
    const s_suite_meta_t meta = {
        .hash            = s->hash,
        .aead            = s->aead,
        .psk_lens        = s->psk_lens,
        .fmt             = s->fmt,
        .transport_flags = s->transport_flags,
        .rekey_flags     = s->rekey_flags,
        .n_psk_slots     = s->n_psk_slots,
        .psk_len         = s->psk_len,
    };
    duct_noise_suite_res_t res = {};
    bool meta_ok = s_resolve_core_meta(&meta, framing, &res, out_diag);
    duct_do_if(!meta_ok, return false);

    const duct_noise_prog_t *pri_prog = s->prog;
    const duct_noise_prog_t *rek_prog = s->rekey_prog;
    size_t n_slots = s->n_slots;
    const duct_noise_slot_spec_t *slots = s->slots;
    duct_noise_slot_spec_t def_slots[2];

    if (!pri_prog) {
        duct_do_if(s->pattern >= noise_pattern_count,
                   return s_diag_fail(out_diag, rc_invalid_arg, -1, -1, 0u,
                                      "built-in pattern enum out of range"));
        const auto bp = &s_builtin_patterns[s->pattern];
        pri_prog = bp->prog;
        if (!slots && n_slots == 0u) {
            const duct_crypto_kex_t *dk = s_default_kex();
            duct_do_if(!dk,
                       return s_diag_fail(out_diag, rc_not_supported, 0, -1, 0u,
                                          "no built-in KEX without OpenSSL; provide explicit slots"));
            n_slots = bp->n_slots;
            for (size_t i = 0u; i < n_slots; ++i)
                def_slots[i] = duct_noise_slot_kex(dk, bp->slot_flags[i]);
            slots = def_slots;
        }
        if (!rek_prog)
            rek_prog = bp->rekey_prog;
    }

    uint8_t pre_i = 0u, pre_r = 0u;
    bool slots_ok = s_slots_validate(n_slots, slots, &res, &pre_i, &pre_r, out_diag);
    duct_do_if(!slots_ok, return false);
    bool p_ok = s_prog_validate_and_copy(&res, pre_i, pre_r, pri_prog, &res.primary, out_diag);
    duct_do_if(!p_ok, return false);

    if (rek_prog) {
        bool r_ok = s_prog_validate_and_copy(&res, pre_i, pre_r, rek_prog, &res.rekey, out_diag);
        duct_do_if(!r_ok, return false);
        bool r_auth = s_prog_rekey_eligible(&res.rekey, pre_r);
        duct_do_if(!r_auth,
                   return s_diag_fail(out_diag, rc_invalid_arg, -1, -1, 0u,
                                      "rekey_prog must have >= 2 msgs with authentication (pre_resp/static/psk)"));
    } else if (s_prog_rekey_eligible(&res.primary, pre_r)) {
        res.rekey = res.primary;
    }

    s_finish_stream_hs_codec(framing == seal_framing_datagram, s->fmt.hs_codec, &res);
    *out = res;
    return true;
}

bool duct_noise_suite_check(const duct_noise_suite_t *suite, duct_seal_framing_t framing,
                            duct_noise_diag_t *out_diag)
{
    duct_noise_suite_res_t su;
    return duct_noise_suite_resolve_diag(suite, framing, &su, out_diag);
}

bool duct_noise_suite_resolve(const duct_noise_suite_t *suite, duct_seal_framing_t framing,
                              duct_noise_suite_res_t *out)
{
    return duct_noise_suite_resolve_diag(suite, framing, out, nullptr);
}

static bool s_resolve_from_res(duct_noise_resolved_t *out, bool ok, const duct_noise_suite_res_t *su,
                               duct_noise_diag_t *out_diag)
{
    duct_do_if(!ok, return false);
    if (!duct_noise_suite_warm_up(su))
        return s_diag_fail(out_diag, rc_not_supported, -1, -1, 0u, "suite primitive warm_up failed");
    duct_do_if(!out, return s_diag_fail(out_diag, rc_invalid_arg, -1, -1, 0u, "out resolved buffer is null"));
    memcpy(out->words, su, sizeof *su);
    return true;
}

bool duct_noise_resolve_suite_diag(duct_noise_resolved_t *out, const duct_noise_suite_t *suite,
                                   duct_seal_framing_t framing, duct_noise_diag_t *out_diag)
{
    duct_noise_suite_res_t su;
    bool ok = duct_noise_suite_resolve_diag(suite, framing, &su, out_diag);
    return s_resolve_from_res(out, ok, &su, out_diag);
}

bool duct_noise_resolve_suite(duct_noise_resolved_t *out, const duct_noise_suite_t *suite,
                              duct_seal_framing_t framing)
{
    return duct_noise_resolve_suite_diag(out, suite, framing, nullptr);
}

bool duct_noise_resolve_pattern_diag(duct_noise_resolved_t *out, duct_noise_pattern_t pattern,
                                     duct_seal_framing_t framing, duct_noise_diag_t *out_diag)
{
    const duct_noise_suite_t suite = { .pattern = pattern };
    return duct_noise_resolve_suite_diag(out, &suite, framing, out_diag);
}

bool duct_noise_resolve_pattern(duct_noise_resolved_t *out, duct_noise_pattern_t pattern,
                                duct_seal_framing_t framing)
{
    return duct_noise_resolve_pattern_diag(out, pattern, framing, nullptr);
}

bool duct_noise_suite_warm_up(const duct_noise_suite_res_t *su)
{
    duct_do_if(!su, return false);
    duct_do_if(su->hash->warm_up && !su->hash->warm_up(su->hash->ctx), return false);
    duct_do_if(su->aead->warm_up && !su->aead->warm_up(su->aead->prov_ctx), return false);
    for (uint8_t i = 0u; i < su->n_slots; ++i) {
        bool sig = duct_noise_res_slot_is_sig(su, i);
        const void *ptr = su->slot_alg[i];
        bool dup = false;
        for (uint8_t prev = 0u; prev < i && !dup; ++prev)
            dup = su->slot_alg[prev] == ptr;
        if (dup)
            continue;
        bool (*warm)(void *) = sig ? duct_noise_res_slot_sig(su, i)->warm_up
                                   : duct_noise_res_slot_kex(su, i)->warm_up;
        void *wctx = sig ? duct_noise_res_slot_sig(su, i)->ctx
                         : duct_noise_res_slot_kex(su, i)->ctx;
        duct_do_if(warm && !warm(wctx), return false);
    }
    return true;
}

static const duct_noise_insn_t *s_prog_step_insns(const duct_noise_prog_res_t *prog, unsigned msg_idx)
{
    const duct_noise_insn_t *p = prog->insns;
    for (unsigned i = 0u; i < msg_idx; ++i) {
        while (p->op != noise_op_msg_end && p->op != noise_op_pat_end)
            ++p;
        duct_do_if(p->op == noise_op_pat_end, return nullptr);
        ++p;
    }
    return p;
}

bool duct_noise_prog_step_has_op(const duct_noise_prog_res_t *prog, unsigned msg_idx, duct_noise_op_t op)
{
    const duct_noise_insn_t *p = prog ? s_prog_step_insns(prog, msg_idx) : nullptr;
    bool found = false;
    if (p)
        for (; p->op != noise_op_msg_end && p->op != noise_op_pat_end && !found; ++p)
            found = p->op == op;
    return found;
}

uint8_t duct_noise_prog_step_static_mask(const duct_noise_prog_res_t *prog, unsigned msg_idx)
{
    const duct_noise_insn_t *p = prog ? s_prog_step_insns(prog, msg_idx) : nullptr;
    uint8_t mask = 0u;
    if (p)
        for (; p->op != noise_op_msg_end && p->op != noise_op_pat_end; ++p)
            if (p->op == noise_op_static && p->a < duct_noise_max_kex_slots)
                mask = duct_or(mask, duct_noise_slot_bit(p->a));
    return mask;
}

bool duct_noise_prog_has_op(const duct_noise_prog_res_t *prog, duct_noise_op_t op)
{
    if (!prog)
        return false;
    for (uint8_t i = 0u; i < prog->n_insns; ++i)
        if (prog->insns[i].op == op)
            return true;
    return false;
}

size_t duct_noise_suite_static_pub_len(const duct_noise_suite_res_t *su)
{
    if (!su)
        return 0u;
    size_t total = 0u;
    for (uint8_t i = 0u; i < su->n_slots; ++i)
        if (duct_has(su->slot_flags[i], fl_nslot_static))
            total += duct_noise_res_slot_pub_len(su, i);
    return total;
}

typedef enum : uint8_t {
    hs_size_max = 0u,
    hs_size_actual,
    hs_size_min_uncond,
} hs_size_mode_t;

static size_t s_prog_msg_size_mode(const duct_noise_suite_res_t *su,
                                   const duct_noise_prog_res_t *prog, unsigned msg_idx,
                                   hs_size_mode_t mode, const duct_noise_hs_t *hs);

size_t duct_noise_prog_msg_max_size(const duct_noise_suite_res_t *su, unsigned msg_idx)
{
    return su ? duct_noise_prog_msg_size_for(su, &su->primary, msg_idx) : 0u;
}

typedef enum s_hs_flags : uint8_t {
    fl_hs_none      = 0u,
    fl_hs_has_key   = 1u << 0,
    fl_hs_initiator = 1u << 1,
} hs_flags_t;

typedef struct {
    uint32_t off_priv;
    uint32_t off_pub;
    uint32_t off_rem;
} hs_slot_off_t;

struct duct_noise_hs {
    uint64_t               n;
    const uint8_t         *ss_peer;
    uint8_t               *ss_cache;
    duct_noise_suite_res_t su;
    hs_slot_off_t          slot_off[duct_noise_max_kex_slots]; /* offsets into buf[] for each KEX slot */
    uint32_t               buf_len;
    uint16_t               ss_peer_len;
    uint16_t               ss_cache_len;
    uint16_t               off_ck;
    uint16_t               off_k;
    uint16_t               off_mask_key;
    uint16_t               off_psk[duct_noise_max_psk_slots];
    uint8_t                mask_key_len;
    uint8_t                step;
    hs_flags_t             flags;
    uint8_t                have_local_mask;
    uint8_t                have_remote_mask;
    alignas(16) uint8_t    buf[] duct_counted_by(buf_len);
};

static inline uint8_t *s_hs_h(duct_noise_hs_t *hs)        { return hs->buf; }
static inline uint8_t *s_hs_ck(duct_noise_hs_t *hs)       { return hs->buf + hs->off_ck; }
static inline uint8_t *s_hs_k(duct_noise_hs_t *hs)        { return hs->buf + hs->off_k; }
static inline uint8_t *s_hs_mask_key(duct_noise_hs_t *hs) { return hs->buf + hs->off_mask_key; }
static inline uint8_t *s_hs_psk_slot(duct_noise_hs_t *hs, uint8_t slot)
{
    return hs->buf + hs->off_psk[slot];
}

typedef struct {
    bool is_local;
    bool invert;
} pred_rule_t;

static const pred_rule_t s_pred_rules[noise_pred_mode_count] = {
    [noise_pred_have_rem]   = { .is_local = false, .invert = false },
    [noise_pred_lack_rem]   = { .is_local = false, .invert = true  },
    [noise_pred_have_local] = { .is_local = true,  .invert = false },
};

static bool s_pred_holds(const duct_noise_hs_t *hs, uint8_t pred)
{
    uint8_t mode = s_pred_mode(pred);
    if (mode == noise_pred_always)
        return true;
    if (!hs || mode >= noise_pred_mode_count)
        return false;
    pred_rule_t r = s_pred_rules[mode];
    uint8_t src = r.is_local ? hs->have_local_mask : hs->have_remote_mask;
    bool has = duct_has(src, duct_noise_slot_bit(s_pred_slot(pred)));
    return r.invert ? !has : has;
}

static size_t s_prog_msg_size_mode(const duct_noise_suite_res_t *su,
                                   const duct_noise_prog_res_t *prog, unsigned msg_idx,
                                   hs_size_mode_t mode, const duct_noise_hs_t *hs)
{
    duct_do_if(!su || !prog || msg_idx >= prog->n_msgs, return 0u);
    bool key_armed = false;
    size_t total = 0u;
    const duct_noise_insn_t *p = prog->insns;

    for (unsigned step = 0u; step <= msg_idx; ++step) {
        total = 0u;
        for (; p->op != noise_op_msg_end && p->op != noise_op_pat_end; ++p) {
            bool active = mode == hs_size_actual
                ? s_pred_holds(hs, p->pred)
                : (mode == hs_size_max || p->pred == 0u);
            if (!active)
                continue;
            switch (p->op) {
            case noise_op_ephem:
                duct_do_if(p->a >= su->n_slots, return 0u);
                total += duct_noise_res_slot_kex(su, p->a)->wire_pub_len;
                if (duct_has(p->b, fl_op_mix_key))
                    key_armed = true;
                break;
            case noise_op_static:
                duct_do_if(p->a >= su->n_slots, return 0u);
                total += duct_noise_res_slot_pub_len(su, p->a) + (key_armed ? su->tag_len : 0u);
                break;
            case noise_op_dh:
            case noise_op_psk:
                key_armed = true;
                break;
            case noise_op_kem:
                bool kem_bad = p->a >= su->n_slots || duct_noise_res_slot_is_sig(su, p->a);
                duct_do_if(kem_bad, return 0u);
                total += duct_noise_res_slot_kex(su, p->a)->ct_len;
                key_armed = true;
                break;
            case noise_op_sig:
                bool sig_bad = p->a >= su->n_slots || !duct_noise_res_slot_is_sig(su, p->a);
                duct_do_if(sig_bad, return 0u);
                total += 4u + (size_t)duct_noise_res_slot_sig(su, p->a)->sig_max
                      + (key_armed ? su->tag_len : 0u);
                break;
            case noise_op_admit_hello:
            case noise_op_admit_peer:
                break;
            default:
                return 0u;
            }
        }
        total += key_armed ? su->tag_len : 0u;
        if (p->op == noise_op_msg_end)
            ++p;
    }
    return total;
}

static bool s_prog_msg_has_key(const duct_noise_prog_res_t *prog, unsigned msg_idx)
{
    constexpr uint32_t k_arms = (UINT32_C(1) << noise_op_dh)
                              | (UINT32_C(1) << noise_op_kem)
                              | (UINT32_C(1) << noise_op_psk);
    bool key_armed = false;
    const duct_noise_insn_t *p = prog->insns;
    for (unsigned step = 0u; step <= msg_idx; ++step) {
        for (; p->op != noise_op_msg_end && p->op != noise_op_pat_end; ++p) {
            if ((p->op < noise_op_count && duct_has(k_arms, UINT32_C(1) << p->op))
                || (p->op == noise_op_ephem && duct_has(p->b, fl_op_mix_key)))
                key_armed = true;
        }
        if (p->op == noise_op_msg_end)
            ++p;
    }
    return key_armed;
}

size_t duct_noise_prog_msg_size_for(const duct_noise_suite_res_t *su,
                                    const duct_noise_prog_res_t *prog, unsigned msg_idx)
{
    return s_prog_msg_size_mode(su, prog, msg_idx, hs_size_max, nullptr);
}

static inline uint8_t *s_hs_priv(duct_noise_hs_t *hs, uint8_t slot)
{
    return hs->buf + hs->slot_off[slot].off_priv;
}

static inline uint8_t *s_hs_pub(duct_noise_hs_t *hs, uint8_t slot)
{
    return hs->buf + hs->slot_off[slot].off_pub;
}

static inline uint8_t *s_hs_rem(duct_noise_hs_t *hs, uint8_t slot)
{
    return hs->buf + hs->slot_off[slot].off_rem;
}

static inline const uint8_t *s_hs_h_c(const duct_noise_hs_t *hs)        { return hs->buf; }
static inline const uint8_t *s_hs_ck_c(const duct_noise_hs_t *hs)       { return hs->buf + hs->off_ck; }
static inline const uint8_t *s_hs_mask_key_c(const duct_noise_hs_t *hs) { return hs->buf + hs->off_mask_key; }

static void s_nonce_from_counter(uint8_t nonce[static duct_crypto_max_nonce_size],
                                 uint8_t nonce_len, duct_nonce_fmt_t fmt, uint64_t n)
{
    assert(nonce_len >= 8u && nonce_len <= duct_crypto_max_nonce_size);
    size_t lead = (size_t)nonce_len - 8u;
    if (lead)
        memset(nonce, 0, lead);
    if (fmt == nonce_be64_tail)
        for (unsigned i = 0u; i < 8u; ++i)
            nonce[lead + i] = (uint8_t)(n >> (56u - 8u * i));
    else
        for (unsigned i = 0u; i < 8u; ++i)
            nonce[lead + i] = (uint8_t)(n >> (8u * i));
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
        return h->hashv(h->ctx, iov, data_len ? 2u : 1u, (duct_view_u8){ acc, acc_len });
    }
    size_t total = 0u;
    bool ovf = duct_ckd_add(&total, acc_len, data_len);
    duct_do_if(ovf, return false);
    duct_auto_del auto tmp = duct_new_secret(uint8_t, total);
    duct_do_if(!tmp, return false);
    memcpy(duct_at(tmp), acc, acc_len);
    if (data_len)
        memcpy(duct_at(tmp) + acc_len, data, data_len);
    return h->hash(h->ctx, (duct_view_cu8){ duct_at(tmp), total }, (duct_view_u8){ acc, acc_len });
}

static constexpr size_t s_xof_stk_cap = 256u; /* fast stack scratch for domain-separated XOF KDF/mask input */

duct_zero_regs static bool
s_xof_squeeze(const duct_crypto_hash_t *h, uint8_t tag,
              duct_view_cu8 a, duct_view_cu8 b, duct_view_cu8 c,
              size_t out_len, uint8_t out[static out_len])
{
    size_t need = 0u;
    bool ovf = duct_ckd_add(&need, 1u + 4u + 4u, a.size)
            || duct_ckd_add(&need, need, b.size)
            || duct_ckd_add(&need, need, c.size);
    duct_do_if(ovf || a.size > UINT32_MAX || b.size > UINT32_MAX, return false);

    duct_secret_array(uint8_t, stk, s_xof_stk_cap);
    duct_auto_del duct_ptr_t(uint8_t) heap = nullptr;
    uint8_t *in = duct_secret_scratch(need, sizeof stk, stk, &heap);
    duct_do_if(!in, return false);

    in[0] = tag;
    duct_store_be32(in + 1u, (uint32_t)a.size);
    duct_store_be32(in + 5u, (uint32_t)b.size);
    size_t pos = 9u;
    if (a.size) { memcpy(in + pos, a.data, a.size); pos += a.size; }
    if (b.size) { memcpy(in + pos, b.data, b.size); pos += b.size; }
    if (c.size) { memcpy(in + pos, c.data, c.size); pos += c.size; }
    return h->xof(h->ctx, (duct_view_cu8){ .data = in, .size = pos },
                          (duct_view_u8){ .data = out, .size = out_len });
}

duct_zero_regs static bool
s_kdf(const duct_crypto_hash_t *h, const uint8_t *ck, const void *ikm, size_t ikm_len,
      uint8_t *out1, uint8_t *out2, uint8_t *out3)
{
    size_t hlen = h->hash_len;
    size_t total = (out3 ? 3u : 2u) * hlen;
    duct_secret_array(uint8_t, okm, 3u * duct_crypto_max_hash_size);
    bool ok = false;
    if (h->xof) {
        ok = s_xof_squeeze(h, 0x01u,
                           (duct_view_cu8){ .data = ck, .size = hlen },
                           (duct_view_cu8){ .data = ikm, .size = ikm_len },
                           (duct_view_cu8){},
                           total, okm);
    } else {
        duct_secret_array(uint8_t, prk, duct_crypto_max_hash_size);
        ok = duct_crypto_hkdf_extract(h, (duct_view_cu8){ .data = ck, .size = hlen },
                                      (duct_view_cu8){ .data = ikm, .size = ikm_len },
                                      (duct_view_u8){ .data = prk, .size = hlen });
        ok = ok && duct_crypto_hkdf_expand(h, (duct_view_cu8){ .data = prk, .size = hlen },
                                           (duct_view_cu8){},
                                           (duct_view_u8){ .data = okm, .size = total });
    }
    if (ok) {
        memcpy(out1, okm, hlen);
        memcpy(out2, okm + hlen, hlen);
        if (out3)
            memcpy(out3, okm + 2u * hlen, hlen);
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
    bool ok = s_kdf(hs->su.hash, s_hs_ck(hs), ikm, ikm_len, new_ck, new_k, nullptr);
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
    bool ok = s_kdf(hs->su.hash, s_hs_ck(hs), psk, psk_len, new_ck, temp_h, new_k);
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
    uint8_t nonce[duct_crypto_max_nonce_size];
    s_nonce_from_counter(nonce, aead->nonce_len, aead->nonce_fmt, hs->n);

    size_t csz = aead->ctx_size ? aead->ctx_size : 1u;
    alignas(16) uint8_t ctx[csz];
    duct_auto_zero(ctx);
    memset(ctx, 0, csz);
    bool armed = aead->init(aead->prov_ctx, ctx,
                            (duct_view_cu8){ s_hs_k(hs), hs->su.key_len }, aead_seal);
    duct_do_if(!armed, return false);

    duct_view_cu8 ad = { .data = s_hs_h(hs), .size = hs->su.hash_len };
    duct_view_u8 span = { .data = (void *)pt, .size = pt_len };
    size_t out_len_v = pt_len + hs->su.tag_len;
    bool ok = aead->seal(aead->prov_ctx, ctx, (duct_view_cu8){ nonce, aead->nonce_len },
                         ad, &span, pt_len ? 1u : 0u, (duct_view_u8){ out, out_len_v });
    aead->fini(aead->prov_ctx, ctx);
    duct_do_if(!ok, return false);

    *out_len = out_len_v;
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
    uint8_t nonce[duct_crypto_max_nonce_size];
    s_nonce_from_counter(nonce, aead->nonce_len, aead->nonce_fmt, hs->n);

    size_t csz = aead->ctx_size ? aead->ctx_size : 1u;
    alignas(16) uint8_t ctx[csz];
    duct_auto_zero(ctx);
    memset(ctx, 0, csz);
    bool armed = aead->init(aead->prov_ctx, ctx,
                            (duct_view_cu8){ s_hs_k(hs), hs->su.key_len }, aead_open);
    duct_do_if(!armed, return false);

    duct_view_cu8 ad = { .data = s_hs_h(hs), .size = hs->su.hash_len };
    duct_view_cu8 ct_v = { .data = ct, .size = ct_len };
    bool ok = aead->open(aead->prov_ctx, ctx, (duct_view_cu8){ nonce, aead->nonce_len },
                         ad, ct_v, (duct_view_u8){ out, pt_len });
    aead->fini(aead->prov_ctx, ctx);
    duct_do_if(!ok, duct_secure_zero(out, pt_len); return false);

    hs->n++;
    *out_len = pt_len;
    return s_mix_hash(hs, ct, ct_len);
}

duct_zero_regs static bool
s_kex_dh(const duct_crypto_kex_t *kex, const uint8_t *priv, const uint8_t *own_wire_pub,
         const uint8_t *peer_wire_pub, uint8_t *out_ss)
{
    bool ok = kex->dh(kex->ctx,
                      (duct_view_cu8){ priv, kex->priv_len },
                      (duct_view_cu8){ own_wire_pub, kex->wire_pub_len },
                      (duct_view_cu8){ peer_wire_pub, kex->wire_pub_len },
                      (duct_view_u8){ out_ss, kex->ss_len });
    duct_do_if(!ok || s_is_all_zero(kex->ss_len, out_ss), duct_secure_zero(out_ss, kex->ss_len); return false);
    return true;
}

duct_zero_regs static bool
s_dh_ss(duct_noise_hs_t *hs, uint8_t a, uint8_t b, uint8_t *out_ss)
{
    bool init = duct_has(hs->flags, fl_hs_initiator);
    uint8_t ls_slot = init ? a : b;
    uint8_t rs_slot = init ? b : a;
    auto kex = duct_noise_res_slot_kex(&hs->su, a);
    size_t wlen = kex->wire_pub_len;
    bool pinned = a == b && hs->su.n_static_slots == 1u
               && hs->ss_peer && hs->ss_cache && hs->ss_peer_len == wlen
               && hs->ss_cache_len == kex->ss_len
               && duct_ct_equal(hs->ss_peer, s_hs_rem(hs, rs_slot), wlen);
    if (pinned && !s_is_all_zero(kex->ss_len, hs->ss_cache)) {
        memcpy(out_ss, hs->ss_cache, kex->ss_len);
        return true;
    }
    bool ok = s_kex_dh(kex, s_hs_priv(hs, ls_slot), s_hs_pub(hs, ls_slot),
                       s_hs_rem(hs, rs_slot), out_ss);
    if (ok && pinned)
        memcpy(hs->ss_cache, out_ss, kex->ss_len);
    return ok;
}

const duct_crypto_kex_t *duct_noise_kex_default(void)
{
    return s_default_kex();
}

static bool s_kex_derive_keypair(const duct_crypto_kex_t *kex, bool from_priv,
                               duct_view_cu8 priv_in, duct_view_u8 priv_out,
                               duct_view_u8 pub, duct_view_u8 wire_pub)
{
    const duct_crypto_kex_t *k = kex ? kex : s_default_kex();
    duct_do_if(!k || !pub.data || pub.size < k->pub_len, return false);
    if (from_priv) {
        bool ok_in = k->from_priv && priv_in.data && priv_in.size == k->priv_len;
        duct_do_if(!ok_in, return false);
    } else {
        bool ok_out = k->keygen && priv_out.data && priv_out.size >= k->priv_len;
        duct_do_if(!ok_out, return false);
    }
    if (!wire_pub.data)
        duct_do_if(wire_pub.size != 0u, return false);
    else
        duct_do_if(wire_pub.size < k->wire_pub_len, return false);

    return from_priv ? k->from_priv(k->ctx, priv_in, pub, wire_pub)
                     : k->keygen(k->ctx, priv_out, pub, wire_pub);
}

duct_zero_regs bool
duct_noise_keypair_generate_for(const duct_crypto_kex_t *kex,
                                duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wire_pub)
{
    return s_kex_derive_keypair(kex, false, (duct_view_cu8){}, priv, pub, wire_pub);
}

duct_zero_regs bool
duct_noise_keypair_from_priv_for(const duct_crypto_kex_t *kex,
                                 duct_view_cu8 priv, duct_view_u8 pub, duct_view_u8 wire_pub)
{
    return s_kex_derive_keypair(kex, true, priv, (duct_view_u8){}, pub, wire_pub);
}

static const char s_mask_label[] = "duct handshake mask";

duct_zero_regs bool
duct_noise_ephemeral_mask_with(const duct_crypto_hash_t *hash, duct_view_cu8 mask_key,
                               uint8_t msg, duct_view_cu8 tag,
                               size_t mask_len, uint8_t out[static mask_len])
{
    bool has_mac = hash->hmac != nullptr || hash->xof != nullptr;
    duct_do_if(!has_mac || !mask_key.data || !mask_key.size
               || !tag.data || !tag.size || mask_len == 0u || tag.size > duct_crypto_max_tag_size,
               return false);
    if (hash->xof) {
        uint8_t hdr[sizeof s_mask_label] = {}; /* [1B msg][domain label] */
        hdr[0] = msg;
        memcpy(hdr + 1u, s_mask_label, sizeof s_mask_label - 1u);
        return s_xof_squeeze(hash, 0x03u,
                             mask_key,
                             tag,
                             (duct_view_cu8){ .data = hdr, .size = sizeof hdr },
                             mask_len, out);
    }
    duct_secret_array(uint8_t, key, duct_crypto_max_hash_size);
    size_t hlen = hash->hash_len;
    duct_view_u8 lbl = duct_view_bytes((duct_view_cc){ .data = s_mask_label, .size = sizeof s_mask_label - 1u });
    bool ok = hash->hmac(hash->ctx, mask_key,
                         (duct_view_cu8){ .data = lbl.data, .size = lbl.size },
                         (duct_view_u8){ key, hlen });
    duct_do_if(!ok, return false);

    uint8_t in[1u + duct_crypto_max_tag_size + 4u] = { msg };
    memcpy(in + 1u, tag.data, tag.size);
    duct_secret_array(uint8_t, digest, duct_crypto_max_hash_size);
    size_t off = 0u;
    for (uint32_t ctr = 0u; off < mask_len; ++ctr) {
        size_t in_len = 1u + tag.size;
        if (ctr > 0u) {
            duct_store_be32(in + in_len, ctr);
            in_len += 4u;
        }
        ok = hash->hmac(hash->ctx, (duct_view_cu8){ key, hlen },
                        (duct_view_cu8){ in, in_len }, (duct_view_u8){ digest, hlen });
        duct_do_if(!ok, return false);
        size_t take = duct_min(hlen, mask_len - off);
        memcpy(out + off, digest, take);
        off += take;
    }
    return true;
}

duct_zero_regs bool
duct_noise_ephemeral_mask(const uint8_t psk[static duct_noise_key_size], uint8_t msg,
                          const uint8_t tag[static duct_noise_tag_size],
                          uint8_t out[static duct_noise_key_size])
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
                 const uint8_t msg[static msg_len], uint8_t ephemeral[static wlen])
{
    if (!duct_handshake_mask || hs->su.fmt.mask_mode != noise_mask_ephemeral || wlen == 0u)
        return true;
    size_t tlen = hs->su.tag_len;
    duct_do_if(msg_len < wlen + tlen, return false);
    uint8_t stk[512]; /* fast path avoids heap allocation for masked ephemeral span(s) up to 512 bytes */
    duct_auto_del duct_ptr_t(uint8_t) heap_mask = nullptr;
    uint8_t *mask = duct_secret_scratch(wlen, sizeof stk, stk, &heap_mask);
    duct_do_if(!mask, return false);
    bool ok = duct_noise_ephemeral_mask_with(hs->su.hash,
                                             (duct_view_cu8){ .data = s_hs_mask_key_c(hs), .size = hs->mask_key_len },
                                             which,
                                             (duct_view_cu8){ .data = msg + msg_len - tlen, .size = tlen },
                                             wlen, mask);
    if (ok)
        for (size_t i = 0u; i < wlen; ++i)
            ephemeral[i] ^= mask[i];
    duct_secure_zero(mask, wlen);
    return ok;
}

static bool s_kbuf_has_token(const char *kbuf, const char *tok)
{
    size_t tlen = strlen(tok);
    for (const char *p = kbuf; *p != '\0';) {
        const char *sep = strchr(p, '+');
        size_t seg = sep ? (size_t)(sep - p) : strlen(p);
        if (seg == tlen && memcmp(p, tok, tlen) == 0)
            return true;
        if (!sep)
            break;
        p = sep + 1u;
    }
    return false;
}

static size_t s_proto_name(const duct_noise_suite_res_t *su, size_t cap, char out[static cap])
{
    char kbuf[128] = "none";
    size_t klen = 0u;
    for (uint8_t i = 0u; i < su->n_slots; ++i) {
        const char *kname = duct_noise_res_slot_name(su, i);
        bool dup = false;
        for (uint8_t prev = 0u; prev < i && !dup; ++prev)
            dup = strcmp(duct_noise_res_slot_name(su, prev), kname) == 0;
        if (!dup && klen > 0u)
            dup = s_kbuf_has_token(kbuf, kname);
        if (!dup) {
            size_t add = strlen(kname);
            size_t need = (klen ? 1u : 0u) + add;
            duct_do_if(klen + need >= sizeof kbuf, return 0u);
            if (klen)
                kbuf[klen++] = '+';
            memcpy(kbuf + klen, kname, add + 1u);
            klen += add;
        }
    }
    int n = snprintf(out, cap, "Noise_%s_%s_%s_%s",
                     su->primary.name, kbuf, su->aead->name, su->hash->name);
    duct_do_if(n <= 0 || (size_t)n >= cap, return 0u);
    return (size_t)n;
}

static void s_hs_prog_needs(const duct_noise_suite_res_t *su, bool is_initiator,
                            uint8_t *out_local, uint8_t *out_remote, uint8_t *out_psk_mask)
{
    uint8_t need_l = is_initiator ? su->primary.pre_init_mask : su->primary.pre_resp_mask;
    uint8_t need_r = is_initiator ? su->primary.pre_resp_mask : su->primary.pre_init_mask;
    uint8_t need_psk = 0u;
    unsigned step = 0u;

    for (uint8_t i = 0u; i < su->primary.n_insns; ++i) {
        duct_noise_insn_t in = su->primary.insns[i];
        switch (in.op) {
        case noise_op_msg_end:
            ++step;
            break;
        case noise_op_psk:
            if (in.pred == 0u && in.a < duct_noise_max_psk_slots)
                need_psk = duct_or(need_psk, duct_noise_slot_bit(in.a));
            break;
        case noise_op_static:
        case noise_op_sig:
            if (in.pred == 0u && is_initiator == ((step & 1u) == 0u))
                need_l = duct_or(need_l, duct_noise_slot_bit(in.a));
            break;
        case noise_op_dh:
            if (in.pred == 0u) {
                uint8_t my_slot = is_initiator ? in.a : in.b;
                if (duct_has(su->slot_flags[my_slot], fl_nslot_static))
                    need_l = duct_or(need_l, duct_noise_slot_bit(my_slot));
            }
            break;
        case noise_op_kem:
            if (in.pred == 0u && duct_has(su->slot_flags[in.a], fl_nslot_static)
                && is_initiator == ((step & 1u) != 0u))
                need_l = duct_or(need_l, duct_noise_slot_bit(in.a));
            break;
        default:
            break;
        }
    }
    *out_local = need_l;
    *out_remote = need_r;
    if (out_psk_mask)
        *out_psk_mask = need_psk;
}

static uint32_t s_hs_total_rem_bytes(const duct_noise_hs_t *hs)
{
    uint32_t sum = 0u;
    for (uint8_t i = 0u; i < hs->su.n_slots; ++i)
        sum += (uint32_t)duct_noise_res_slot_pub_len(&hs->su, i);
    return sum;
}

static duct_view_cu8 s_hs_mask_statics_view(const duct_noise_hs_t *hs, uint8_t mask,
                                            size_t stk_cap, uint8_t stk[static stk_cap],
                                            duct_ptr_t(uint8_t) *heap)
{
    uint8_t active = duct_and(mask, hs->have_remote_mask);
    uint8_t last_slot = UINT8_MAX;
    uint8_t n_present = 0u;
    size_t total = 0u;
    for (uint8_t i = 0u; i < hs->su.n_slots; ++i) {
        if (duct_has(hs->su.slot_flags[i], fl_nslot_static)
            && duct_has(active, duct_noise_slot_bit(i))) {
            last_slot = i;
            ++n_present;
            total += duct_noise_res_slot_pub_len(&hs->su, i);
        }
    }
    if (n_present == 0u)
        return (duct_view_cu8){};
    if (n_present == 1u)
        return (duct_view_cu8){
            .data = hs->buf + hs->slot_off[last_slot].off_rem,
            .size = total,
        };
    uint8_t *dst = duct_secret_scratch(total, stk_cap, stk, heap);
    duct_do_if(!dst, return (duct_view_cu8){});
    size_t pos = 0u;
    for (uint8_t i = 0u; i < hs->su.n_slots; ++i) {
        if (duct_has(hs->su.slot_flags[i], fl_nslot_static)
            && duct_has(active, duct_noise_slot_bit(i))) {
            size_t wlen = duct_noise_res_slot_pub_len(&hs->su, i);
            memcpy(dst + pos, hs->buf + hs->slot_off[i].off_rem, wlen);
            pos += wlen;
        }
    }
    return (duct_view_cu8){ .data = dst, .size = pos };
}

duct_zero_regs duct_noise_hs_t *
duct_noise_hs_create_for_suite(const duct_noise_suite_res_t *su_in,
                               size_t n_statics, const duct_noise_static_slot_t *statics,
                               size_t n_psks, const duct_view_cu8 *psks,
                               duct_view_cu8 mask_key, bool is_initiator, duct_view_cu8 prologue)
{
    duct_do_if(!su_in || su_in->n_slots == 0u || su_in->n_slots > duct_noise_max_kex_slots,
               return nullptr);
    duct_do_if(n_statics > 0u && !statics, return nullptr);
    duct_do_if(n_psks > 0u && !psks, return nullptr);
    duct_noise_suite_res_t su = *su_in;

    uint8_t need_local = 0u;
    uint8_t need_remote = 0u;
    uint8_t need_psk_mask = 0u;
    s_hs_prog_needs(&su, is_initiator, &need_local, &need_remote, &need_psk_mask);

    size_t stat_idx = 0u;
    uint8_t local_mask = 0u;
    uint8_t remote_mask = 0u;
    for (uint8_t i = 0u; i < su.n_slots; ++i) {
        if (!duct_has(su.slot_flags[i], fl_nslot_static))
            continue;
        size_t prlen = duct_noise_res_slot_priv_len(&su, i);
        size_t wlen  = duct_noise_res_slot_pub_len(&su, i);
        duct_noise_static_slot_t ss = stat_idx < n_statics ? statics[stat_idx] : (duct_noise_static_slot_t){};
        ++stat_idx;

        uint8_t sbit = duct_noise_slot_bit(i);
        bool has_l = ss.priv.data != nullptr || ss.pub.data != nullptr;
        if (has_l) {
            duct_do_if(!ss.priv.data || ss.priv.size != prlen
                       || !ss.pub.data || ss.pub.size != wlen,
                       return nullptr);
            local_mask = duct_or(local_mask, sbit);
        }
        if (ss.remote_pub.data != nullptr) {
            duct_do_if(ss.remote_pub.size != wlen, return nullptr);
            remote_mask = duct_or(remote_mask, sbit);
        }
        bool miss_l = duct_has(need_local, sbit) && !has_l;
        bool miss_r = duct_has(need_remote, sbit) && !ss.remote_pub.data;
        duct_do_if(miss_l || miss_r, return nullptr);
    }

    for (uint8_t pi = 0u; pi < su.n_psk_slots; ++pi) {
        duct_view_cu8 pv = pi < n_psks ? psks[pi] : (duct_view_cu8){};
        if (pv.data != nullptr) {
            duct_do_if(pv.size != su.psk_lens[pi], return nullptr);
        } else if (pi == 0u && su.primary.has_psk && duct_has(need_psk_mask, (uint8_t)1u)) {
            return nullptr;
        }
    }

    duct_view_cu8 psk0 = (n_psks > 0u && psks) ? psks[0] : (duct_view_cu8){};
    bool has_mask = su.fmt.mask_mode == noise_mask_ephemeral;
    duct_view_cu8 mk_src = (mask_key.data != nullptr && mask_key.size != 0u) ? mask_key : psk0;
    if (mask_key.data != nullptr && mask_key.size != 0u)
        duct_do_if(mask_key.size > duct_noise_max_psk_len, return nullptr);
    size_t mk_cap = has_mask ? duct_max((size_t)su.hash_len, mk_src.size) : 0u;

    size_t tail = su.hash_len;
    uint16_t off_ck       = (uint16_t)tail; tail += su.hash_len;
    uint16_t off_k        = (uint16_t)tail; tail += su.key_len;
    uint16_t off_mask_key = (uint16_t)tail; tail += mk_cap;
    uint16_t off_psk[duct_noise_max_psk_slots] = {};
    for (uint8_t pi = 0u; pi < su.n_psk_slots; ++pi) {
        off_psk[pi] = (uint16_t)tail;
        tail += su.psk_lens[pi];
    }

    hs_slot_off_t soff[duct_noise_max_kex_slots] = {};
    for (uint8_t i = 0u; i < su.n_slots; ++i) {
        size_t prlen = duct_noise_res_slot_priv_len(&su, i);
        size_t wlen  = duct_noise_res_slot_pub_len(&su, i);
        bool is_stat = duct_has(su.slot_flags[i], fl_nslot_static);
        bool keep_pub = is_stat || (!duct_noise_res_slot_is_sig(&su, i)
                                    && duct_noise_res_slot_kex(&su, i)->kind == kex_dh);
        soff[i].off_priv = (uint32_t)tail;
        tail += prlen;
        soff[i].off_pub = (uint32_t)tail;
        tail += keep_pub ? wlen : 0u;
        soff[i].off_rem = (uint32_t)tail;
        tail += wlen;
    }
    duct_do_if(tail > UINT32_MAX, return nullptr);

    auto hs = duct_at(duct_new_secret(duct_noise_hs_t, 1u, alignof(max_align_t), tail));
    duct_do_if(!hs, return nullptr);
    hs->su = su;
    hs->buf_len = (uint32_t)tail;
    if (is_initiator)
        hs->flags = duct_or(hs->flags, fl_hs_initiator);
    hs->off_ck       = off_ck;
    hs->off_k        = off_k;
    hs->off_mask_key = off_mask_key;
    memcpy(hs->off_psk, off_psk, sizeof off_psk);
    hs->mask_key_len = (uint8_t)mk_cap;
    memcpy(hs->slot_off, soff, sizeof soff);

    stat_idx = 0u;
    for (uint8_t i = 0u; i < su.n_slots; ++i) {
        if (!duct_has(su.slot_flags[i], fl_nslot_static))
            continue;
        size_t prlen = duct_noise_res_slot_priv_len(&su, i);
        size_t wlen  = duct_noise_res_slot_pub_len(&su, i);
        const duct_noise_static_slot_t *ss = stat_idx < n_statics ? &statics[stat_idx] : nullptr;
        ++stat_idx;
        if (!ss)
            continue;
        uint8_t sbit = duct_noise_slot_bit(i);
        if (duct_has(local_mask, sbit)) {
            memcpy(s_hs_priv(hs, i), ss->priv.data, prlen);
            memcpy(s_hs_pub(hs, i),  ss->pub.data,  wlen);
            hs->have_local_mask = duct_or(hs->have_local_mask, sbit);
        }
        if (duct_has(remote_mask, sbit)) {
            memcpy(s_hs_rem(hs, i), ss->remote_pub.data, wlen);
            hs->have_remote_mask = duct_or(hs->have_remote_mask, sbit);
        }
    }

    for (uint8_t pi = 0u; pi < su.n_psk_slots; ++pi) {
        if (pi < n_psks && psks[pi].data)
            memcpy(s_hs_psk_slot(hs, pi), psks[pi].data, su.psk_lens[pi]);
    }
    if (has_mask && mk_src.data && mk_src.size != 0u)
        memcpy(s_hs_mask_key(hs), mk_src.data, mk_src.size);

    char pname[256];
    size_t plen = s_proto_name(&su, sizeof pname, pname);
    bool ok = plen != 0u;
    if (ok) {
        if (plen <= su.hash_len) {
            memcpy(s_hs_h(hs), pname, plen);
        } else {
            duct_view_u8 pv = duct_view_bytes((duct_view_cc){ .data = pname, .size = plen });
            ok = su.hash->hash(su.hash->ctx,
                               (duct_view_cu8){ .data = pv.data, .size = pv.size },
                               (duct_view_u8){ s_hs_h(hs), su.hash_len });
        }
    }
    memcpy(s_hs_ck(hs), s_hs_h(hs), su.hash_len);
    ok = ok && s_mix_hash(hs, prologue.data, prologue.size);

    const struct { uint8_t mask; bool mine; } pre[2] = {
        { su.primary.pre_init_mask, is_initiator },
        { su.primary.pre_resp_mask, !is_initiator },
    };
    for (size_t p = 0u; p < 2u && ok; ++p) {
        for (uint8_t i = 0u; ok && i < su.n_slots; ++i) {
            uint8_t sbit = duct_noise_slot_bit(i);
            if (!duct_has(pre[p].mask, sbit))
                continue;
            const uint8_t *key = pre[p].mine
                ? (duct_has(hs->have_local_mask, sbit) ? s_hs_pub(hs, i) : nullptr)
                : (duct_has(hs->have_remote_mask, sbit) ? s_hs_rem(hs, i) : nullptr);
            ok = key != nullptr && s_mix_hash(hs, key, duct_noise_res_slot_pub_len(&su, i));
        }
    }
    if (ok)
        return hs;
    duct_noise_hs_destroy(hs);
    return nullptr;
}

duct_zero_regs duct_noise_hs_t *
duct_noise_hs_create(const duct_noise_suite_t *suite, duct_seal_framing_t framing,
                     size_t n_statics, const duct_noise_static_slot_t *statics,
                     size_t n_psks, const duct_view_cu8 *psks,
                     duct_view_cu8 mask_key, bool is_initiator, duct_view_cu8 prologue)
{
    duct_noise_suite_res_t su;
    bool resolved = duct_noise_suite_resolve(suite, framing, &su);
    duct_do_if(!resolved, return nullptr);
    return duct_noise_hs_create_for_suite(&su, n_statics, statics, n_psks, psks,
                                          mask_key, is_initiator, prologue);
}

duct_zero_regs duct_noise_hs_t *
duct_noise_hs_create_resolved(const duct_noise_resolved_t *resolved,
                              size_t n_statics, const duct_noise_static_slot_t *statics,
                              size_t n_psks, const duct_view_cu8 *psks,
                              duct_view_cu8 mask_key, bool is_initiator, duct_view_cu8 prologue)
{
    duct_do_if(!resolved, return nullptr);
    duct_noise_suite_res_t su;
    memcpy(&su, resolved->words, sizeof su);
    return duct_noise_hs_create_for_suite(&su, n_statics, statics, n_psks, psks,
                                          mask_key, is_initiator, prologue);
}

void duct_noise_hs_set_ss_cache(duct_noise_hs_t *hs, uint8_t *cache, size_t cache_len,
                                const uint8_t *peer, size_t peer_len)
{
    hs->ss_cache = cache;
    hs->ss_cache_len = cache_len <= UINT16_MAX ? (uint16_t)cache_len : 0u;
    hs->ss_peer = peer;
    hs->ss_peer_len = peer_len <= UINT16_MAX ? (uint16_t)peer_len : 0u;
}

duct_zero_regs void duct_noise_hs_set_psk(duct_noise_hs_t *hs, uint8_t slot, duct_view_cu8 psk)
{
    if (hs->su.primary.has_psk && slot < hs->su.n_psk_slots
        && psk.data && psk.size == hs->su.psk_lens[slot])
        memcpy(s_hs_psk_slot(hs, slot), psk.data, psk.size);
}

duct_view_cu8 duct_noise_hs_hash(const duct_noise_hs_t *hs)
{
    return (duct_view_cu8){ .data = s_hs_h_c(hs), .size = hs->su.hash_len };
}

unsigned duct_noise_hs_step(const duct_noise_hs_t *hs)
{
    return hs->step;
}

bool duct_noise_hs_is_initiator(const duct_noise_hs_t *hs)
{
    return duct_has(hs->flags, fl_hs_initiator);
}

const duct_noise_suite_res_t *duct_noise_hs_suite(const duct_noise_hs_t *hs)
{
    return &hs->su;
}

duct_zero_regs void duct_noise_hs_destroy(duct_noise_hs_t *hs)
{
    duct_del(hs);
}

duct_zero_regs static bool s_exec_dh_insn(duct_noise_hs_t *hs, duct_noise_insn_t insn)
{
    uint8_t a = insn.a, b = insn.b;
    auto kex = duct_noise_res_slot_kex(&hs->su, a);
    bool a_stat = duct_has(hs->su.slot_flags[a], fl_nslot_static);
    bool b_stat = duct_has(hs->su.slot_flags[b], fl_nslot_static);
    bool init = duct_has(hs->flags, fl_hs_initiator);
    uint8_t l_slot = init ? a : b;
    uint8_t r_slot = init ? b : a;
    bool have_keys = duct_has(hs->have_local_mask, duct_noise_slot_bit(l_slot))
                  && duct_has(hs->have_remote_mask, duct_noise_slot_bit(r_slot));
    duct_do_if(!have_keys, return false);

    duct_secret_array(uint8_t, ss, duct_crypto_max_hash_size);
    bool ok = (a_stat && b_stat)
        ? s_dh_ss(hs, a, b, ss)
        : s_kex_dh(kex, s_hs_priv(hs, l_slot), s_hs_pub(hs, l_slot), s_hs_rem(hs, r_slot), ss);
    return ok && s_mix_key(hs, ss, kex->ss_len);
}

duct_zero_regs static bool
s_kem_encap_mix(duct_noise_hs_t *hs, const duct_crypto_kex_t *alg, const uint8_t *peer_pk,
                uint8_t *out, size_t *io_pos)
{
    duct_secret_array(uint8_t, kss, duct_crypto_max_hash_size);
    size_t pos = *io_pos;
    bool ok = alg->encap(alg->ctx,
                         (duct_view_cu8){ peer_pk, alg->wire_pub_len },
                         (duct_view_u8){ out + pos, alg->ct_len },
                         (duct_view_u8){ kss, alg->ss_len })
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
    bool ok = alg->decap(alg->ctx,
                         (duct_view_cu8){ sk, alg->priv_len },
                         (duct_view_cu8){ ct, alg->ct_len },
                         (duct_view_u8){ kss, alg->ss_len })
           && s_mix_hash(hs, ct, alg->ct_len)
           && s_mix_key(hs, kss, alg->ss_len);
    if (ok)
        *io_pos += alg->ct_len;
    return ok;
}

duct_zero_regs static bool
s_write_ephem_insn(duct_noise_hs_t *hs, duct_noise_insn_t insn, uint8_t *out, size_t *io_pos)
{
    uint8_t slot = insn.a;
    auto kex = duct_noise_res_slot_kex(&hs->su, slot);
    size_t pub_cap = kex->pub_len ? kex->pub_len : kex->wire_pub_len;
    uint8_t stk_pub[256]; /* fast path avoids heap allocation for ephemeral pubkeys up to 256 bytes */
    duct_auto_del duct_ptr_t(uint8_t) heap_pub = nullptr;
    uint8_t *pub_dst = duct_secret_scratch(pub_cap, sizeof stk_pub, stk_pub, &heap_pub);
    duct_do_if(!pub_dst, return false);

    size_t pos = *io_pos;
    bool ok = kex->keygen(kex->ctx,
                          (duct_view_u8){ s_hs_priv(hs, slot), kex->priv_len },
                          (duct_view_u8){ pub_dst, pub_cap },
                          (duct_view_u8){ out + pos, kex->wire_pub_len });
    duct_secure_zero(pub_dst, pub_cap);
    duct_do_if(!ok, return false);

    hs->have_local_mask = duct_or(hs->have_local_mask, duct_noise_slot_bit(slot));
    if (kex->kind == kex_dh)
        memcpy(s_hs_pub(hs, slot), out + pos, kex->wire_pub_len);
    ok = s_mix_hash(hs, out + pos, kex->wire_pub_len);
    pos += kex->wire_pub_len;
    if (ok && duct_has(insn.b, fl_op_mix_key))
        ok = s_mix_key(hs, out + pos - kex->wire_pub_len, kex->wire_pub_len);
    *io_pos = pos;
    return ok;
}

duct_zero_regs static bool
s_write_sig_insn(duct_noise_hs_t *hs, uint8_t slot, uint8_t *out, size_t *out_len)
{
    bool have_l = duct_has(hs->have_local_mask, duct_noise_slot_bit(slot));
    duct_do_if(!have_l, return false);
    auto sig = duct_noise_res_slot_sig(&hs->su, slot);
    size_t plain_len = 4u + (size_t)sig->sig_max;
    uint8_t stk[256]; /* small stack fast path for Ed25519/ECDSA signatures */
    duct_auto_del duct_ptr_t(uint8_t) heap = nullptr;
    uint8_t *plain = duct_secret_scratch(plain_len, sizeof stk, stk, &heap);
    duct_do_if(!plain, return false);

    size_t slen = 0u;
    bool ok = sig->sign(sig->ctx,
                        (duct_view_cu8){ .data = s_hs_priv(hs, slot), .size = sig->priv_len },
                        (duct_view_cu8){ .data = s_hs_h(hs), .size = hs->su.hash_len },
                        (duct_view_u8){ .data = plain + 4u, .size = sig->sig_max }, &slen);
    ok = ok && slen > 0u && slen <= sig->sig_max;
    if (ok) {
        duct_store_be32(plain, (uint32_t)slen);
        if (slen < sig->sig_max)
            memset(plain + 4u + slen, 0, sig->sig_max - slen);
        ok = s_encrypt_and_hash(hs, plain, plain_len, out, out_len);
    }
    duct_secure_zero(plain, plain_len);
    return ok;
}

duct_zero_regs static bool
s_read_sig_insn(duct_noise_hs_t *hs, uint8_t slot, const uint8_t *wire, size_t avail, size_t *out_len)
{
    bool have_r = duct_has(hs->have_remote_mask, duct_noise_slot_bit(slot));
    duct_do_if(!have_r, return false);
    auto sig = duct_noise_res_slot_sig(&hs->su, slot);
    size_t plain_len = 4u + (size_t)sig->sig_max;
    size_t wire_len = plain_len + (duct_has(hs->flags, fl_hs_has_key) ? hs->su.tag_len : 0u);
    duct_do_if(avail < wire_len, return false);

    duct_secret_array(uint8_t, h_before, duct_crypto_max_hash_size);
    memcpy(h_before, s_hs_h(hs), hs->su.hash_len);

    uint8_t stk[256]; /* small stack fast path for Ed25519/ECDSA signatures */
    duct_auto_del duct_ptr_t(uint8_t) heap = nullptr;
    uint8_t *plain = duct_secret_scratch(plain_len, sizeof stk, stk, &heap);
    duct_do_if(!plain, return false);

    size_t got = 0u;
    bool ok = s_decrypt_and_hash(hs, wire, wire_len, plain, &got) && got == plain_len;
    uint32_t slen = ok ? duct_load_be32(plain) : 0u;
    ok = ok && slen > 0u && slen <= sig->sig_max
      && s_is_all_zero(sig->sig_max - slen, plain + 4u + slen)
      && sig->verify(sig->ctx,
                     (duct_view_cu8){ .data = s_hs_rem(hs, slot), .size = sig->pub_len },
                     (duct_view_cu8){ .data = h_before, .size = hs->su.hash_len },
                     (duct_view_cu8){ .data = plain + 4u, .size = slen });
    duct_secure_zero(plain, plain_len);
    if (ok)
        *out_len = wire_len;
    return ok;
}

static size_t s_leading_ephem_len(const duct_noise_hs_t *hs, const duct_noise_insn_t *insns)
{
    size_t total = 0u;
    for (const duct_noise_insn_t *p = insns; p->op == noise_op_ephem; ++p)
        if (s_pred_holds(hs, p->pred))
            total += duct_noise_res_slot_kex(&hs->su, p->a)->wire_pub_len;
    return total;
}

duct_zero_regs static bool
s_hs_lookup_psk(duct_noise_hs_t *hs, uint8_t slot, uint8_t psk_flags,
                const duct_noise_read_policy_t *policy)
{
    if (!duct_has(psk_flags, fl_op_psk_dynamic) || !policy || !policy->psk_for)
        return true;
    duct_secret_array(uint8_t, psk_buf, duct_noise_max_psk_len);
    uint8_t id_stk[512]; /* fast path avoids heap allocation for peer static ID concatenation */
    duct_auto_del duct_ptr_t(uint8_t) id_heap = nullptr;
    duct_view_cu8 rs_view = s_hs_mask_statics_view(hs, 0xffu, sizeof id_stk, id_stk, &id_heap);
    uint8_t psk_len = hs->su.psk_lens[slot];
    bool ok = policy->psk_for(policy->ctx, slot, rs_view,
                              (duct_view_u8){ .data = psk_buf, .size = psk_len });
    if (ok)
        memcpy(s_hs_psk_slot(hs, slot), psk_buf, psk_len);
    return ok;
}

duct_zero_regs bool
duct_noise_hs_write_step_with_policy(duct_noise_hs_t *hs, duct_view_cu8 payload,
                                     const duct_noise_read_policy_t *policy,
                                     duct_view_u8 out, size_t *out_len)
{
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->step >= hs->su.primary.n_msgs || (init != ((hs->step % 2u) == 0u)),
               return false);
    duct_do_if(payload.size && !payload.data, return false);
    size_t need = s_prog_msg_size_mode(&hs->su, &hs->su.primary, hs->step, hs_size_actual, hs)
                + payload.size;
    duct_do_if(!out.data || out.size < need, return false);

    const duct_noise_insn_t *insns = s_prog_step_insns(&hs->su.primary, hs->step);
    duct_do_if(!insns, return false);

    size_t ephem_total = hs->step < 2u ? s_leading_ephem_len(hs, insns) : 0u;
    size_t pos = 0u;

    uint8_t slot = 0u;
    for (const duct_noise_insn_t *p = insns; p->op != noise_op_msg_end && p->op != noise_op_pat_end; ++p) {
        if (!s_pred_holds(hs, p->pred))
            continue;
        size_t ct_len = 0u;
        bool step_ok = false;

        switch (p->op) {
        case noise_op_ephem:
            step_ok = s_write_ephem_insn(hs, *p, out.data, &pos);
            duct_do_if(!step_ok, return false);
            break;
        case noise_op_static:
            slot = p->a;
            bool have_l = duct_has(hs->have_local_mask, duct_noise_slot_bit(slot));
            duct_do_if(!have_l, return false);
            step_ok = s_encrypt_and_hash(hs, s_hs_pub(hs, slot),
                                         duct_noise_res_slot_pub_len(&hs->su, slot), out.data + pos, &ct_len);
            duct_do_if(!step_ok, return false);
            pos += ct_len;
            break;
        case noise_op_dh:
            step_ok = s_exec_dh_insn(hs, *p);
            duct_do_if(!step_ok, return false);
            break;
        case noise_op_kem:
            slot = p->a;
            bool have_r = duct_has(hs->have_remote_mask, duct_noise_slot_bit(slot));
            duct_do_if(!have_r, return false);
            step_ok = s_kem_encap_mix(hs, duct_noise_res_slot_kex(&hs->su, slot), s_hs_rem(hs, slot),
                                      out.data, &pos);
            duct_do_if(!step_ok, return false);
            break;
        case noise_op_psk:
            slot = p->a;
            step_ok = s_hs_lookup_psk(hs, slot, p->b, policy)
                   && s_mix_key_and_hash(hs, s_hs_psk_slot(hs, slot), hs->su.psk_lens[slot]);
            duct_do_if(!step_ok, return false);
            break;
        case noise_op_sig:
            slot = p->a;
            step_ok = s_write_sig_insn(hs, slot, out.data + pos, &ct_len);
            duct_do_if(!step_ok, return false);
            pos += ct_len;
            break;
        case noise_op_admit_hello:
        case noise_op_admit_peer:
            break;
        default:
            return false;
        }
    }

    size_t pay_ct_len = 0u;
    bool ok = s_encrypt_and_hash(hs, payload.data, payload.size, out.data + pos, &pay_ct_len);
    duct_do_if(!ok, return false);
    pos += pay_ct_len;
    assert(pos == need);

    if (ephem_total != 0u && duct_has(hs->flags, fl_hs_has_key)) {
        uint8_t which = hs->step == 0u ? duct_noise_mask_msg1 : duct_noise_mask_msg2;
        bool masked = s_ephemeral_mask(hs, which, ephem_total, pos, out.data, out.data);
        duct_do_if(!masked, return false);
    }

    if (out_len)
        *out_len = pos;
    ++hs->step;
    return true;
}

duct_zero_regs bool
duct_noise_hs_write_step(duct_noise_hs_t *hs, duct_view_cu8 payload,
                         duct_view_u8 out, size_t *out_len)
{
    return duct_noise_hs_write_step_with_policy(hs, payload, nullptr, out, out_len);
}

static void s_snapshot_rem(const duct_noise_hs_t *hs, size_t rem_bytes, uint8_t dst[static rem_bytes])
{
    size_t off = 0u;
    for (uint8_t i = 0u; i < hs->su.n_slots && off < rem_bytes; ++i) {
        size_t wlen = duct_noise_res_slot_pub_len(&hs->su, i);
        memcpy(dst + off, hs->buf + hs->slot_off[i].off_rem, wlen);
        off += wlen;
    }
}

static void s_restore_rem(duct_noise_hs_t *hs, size_t rem_bytes, const uint8_t src[static rem_bytes])
{
    size_t off = 0u;
    for (uint8_t i = 0u; i < hs->su.n_slots && off < rem_bytes; ++i) {
        size_t wlen = duct_noise_res_slot_pub_len(&hs->su, i);
        memcpy(s_hs_rem(hs, i), src + off, wlen);
        off += wlen;
    }
}

duct_zero_regs bool
duct_noise_hs_read_step(duct_noise_hs_t *hs, duct_view_cu8 msg,
                        const duct_noise_read_policy_t *policy,
                        duct_view_u8 out_remote_static, size_t *out_remote_len,
                        duct_view_u8 out_payload, size_t *out_payload_len)
{
    bool init = duct_has(hs->flags, fl_hs_initiator);
    duct_do_if(hs->step >= hs->su.primary.n_msgs || (init == ((hs->step % 2u) == 0u)),
               return false);
    duct_do_if(msg.size && !msg.data, return false);
    size_t min_fixed = s_prog_msg_size_mode(&hs->su, &hs->su.primary, hs->step, hs_size_min_uncond, hs);
    duct_do_if(msg.size < min_fixed, return false);

    const duct_noise_insn_t *insns = s_prog_step_insns(&hs->su.primary, hs->step);
    duct_do_if(!insns, return false);

    duct_secret_array(uint8_t, save_h,  duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, save_ck, duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, save_k,  duct_crypto_max_aead_key);
    uint8_t stk_rem_snap[512]; /* snapshot for atomic rollback on auth failure or policy reject */
    duct_auto_del duct_ptr_t(uint8_t) heap_rem_snap = nullptr;
    size_t rem_bytes = s_hs_total_rem_bytes(hs);
    uint8_t *save_rem = duct_secret_scratch(rem_bytes, sizeof stk_rem_snap, stk_rem_snap, &heap_rem_snap);
    duct_do_if(!save_rem, return false);
    duct_auto_zero(stk_rem_snap);

    memcpy(save_h,  s_hs_h(hs),  hs->su.hash_len);
    memcpy(save_ck, s_hs_ck(hs), hs->su.hash_len);
    memcpy(save_k,  s_hs_k(hs),  hs->su.key_len);
    s_snapshot_rem(hs, rem_bytes, save_rem);
    uint64_t save_n = hs->n;
    hs_flags_t save_flags = hs->flags;
    uint8_t save_have_local = hs->have_local_mask;
    uint8_t save_have_remote = hs->have_remote_mask;

    auto p = (const uint8_t *)msg.data;
    size_t ephem_total = (hs->step < 2u && s_prog_msg_has_key(&hs->su.primary, hs->step))
        ? s_leading_ephem_len(hs, insns)
        : 0u;
    uint8_t stk_unmasked[512]; /* scratch buffer for unmasked ephemeral pubkeys up to 512 bytes */
    duct_auto_del duct_ptr_t(uint8_t) heap_unmasked = nullptr;
    uint8_t *unmasked = nullptr;
    bool unmasked_armed = ephem_total != 0u && ephem_total + hs->su.tag_len <= msg.size
                       && duct_handshake_mask && hs->su.fmt.mask_mode == noise_mask_ephemeral;
    bool ok = true;
    if (unmasked_armed) {
        unmasked = duct_secret_scratch(ephem_total, sizeof stk_unmasked, stk_unmasked, &heap_unmasked);
        ok = unmasked != nullptr;
        if (ok) {
            memcpy(unmasked, p, ephem_total);
            uint8_t which = hs->step == 0u ? duct_noise_mask_msg1 : duct_noise_mask_msg2;
            ok = s_ephemeral_mask(hs, which, ephem_total, msg.size, p, unmasked);
        }
    }

    size_t pos = 0u;
    size_t ephem_off = 0u;
    bool still_leading = true;
    bool want_admit_hello = false;
    uint8_t learned_mask = 0u;

    uint8_t rslot = 0u;
    size_t rwlen = 0u;
    for (const duct_noise_insn_t *in = insns; ok && in->op != noise_op_msg_end && in->op != noise_op_pat_end; ++in) {
        if (!s_pred_holds(hs, in->pred))
            continue;
        size_t ct_len = 0u;
        size_t got_s = 0u;
        if (in->op != noise_op_ephem)
            still_leading = false;

        switch (in->op) {
        case noise_op_ephem:
            rslot = in->a;
            rwlen = duct_noise_res_slot_kex(&hs->su, rslot)->wire_pub_len;
            if (msg.size - pos < rwlen) {
                ok = false;
                break;
            }
            const uint8_t *src = (still_leading && unmasked_armed) ? (unmasked + ephem_off) : (p + pos);
            uint8_t *dst = s_hs_rem(hs, rslot);
            memcpy(dst, src, rwlen);
            hs->have_remote_mask = duct_or(hs->have_remote_mask, duct_noise_slot_bit(rslot));
            ok = s_mix_hash(hs, dst, rwlen);
            pos += rwlen;
            if (still_leading)
                ephem_off += rwlen;
            if (ok && duct_has(in->b, fl_op_mix_key))
                ok = s_mix_key(hs, dst, rwlen);
            break;
        case noise_op_static:
            rslot = in->a;
            rwlen = duct_noise_res_slot_pub_len(&hs->su, rslot);
            ct_len = rwlen + (duct_has(hs->flags, fl_hs_has_key) ? hs->su.tag_len : 0u);
            if (msg.size - pos < ct_len) {
                ok = false;
                break;
            }
            ok = s_decrypt_and_hash(hs, p + pos, ct_len, s_hs_rem(hs, rslot), &got_s)
              && got_s == rwlen;
            if (ok) {
                hs->have_remote_mask = duct_or(hs->have_remote_mask, duct_noise_slot_bit(rslot));
                learned_mask = duct_or(learned_mask, duct_noise_slot_bit(rslot));
            }
            pos += ct_len;
            break;
        case noise_op_dh:
            ok = s_exec_dh_insn(hs, *in);
            break;
        case noise_op_kem:
            rslot = in->a;
            const duct_crypto_kex_t *kk = duct_noise_res_slot_kex(&hs->su, rslot);
            size_t kct = kk->ct_len;
            if (!duct_has(hs->have_local_mask, duct_noise_slot_bit(rslot)) || msg.size - pos < kct) {
                ok = false;
                break;
            }
            ok = s_kem_decap_mix(hs, kk, s_hs_priv(hs, rslot), p + pos, &pos);
            break;
        case noise_op_psk:
            rslot = in->a;
            ok = s_hs_lookup_psk(hs, rslot, in->b, policy)
              && s_mix_key_and_hash(hs, s_hs_psk_slot(hs, rslot), hs->su.psk_lens[rslot]);
            break;
        case noise_op_sig:
            rslot = in->a;
            ok = s_read_sig_insn(hs, rslot, p + pos, msg.size - pos, &ct_len);
            pos += ct_len;
            break;
        case noise_op_admit_hello:
            want_admit_hello = true;
            break;
        case noise_op_admit_peer:
            if (policy && policy->admit_peer) {
                uint8_t amask = in->a == 0xffu ? learned_mask : in->a;
                assert(amask != 0u);
                uint8_t id_stk[512]; /* fast path for admitted remote static IDs */
                duct_auto_del duct_ptr_t(uint8_t) id_heap = nullptr;
                duct_view_cu8 pv = s_hs_mask_statics_view(hs, amask, sizeof id_stk, id_stk, &id_heap);
                if (pv.size > 0u)
                    ok = policy->admit_peer(policy->ctx, amask, pv);
            }
            break;
        default:
            ok = false;
            break;
        }
    }
    if (unmasked)
        duct_secure_zero(unmasked, ephem_total);

    size_t pay_tag = duct_has(hs->flags, fl_hs_has_key) ? hs->su.tag_len : 0u;
    size_t got_pay = 0u;
    if (ok) {
        size_t rem_len = msg.size - pos;
        size_t pt_need = rem_len >= pay_tag ? rem_len - pay_tag : 0u;
        ok = rem_len >= pay_tag && pt_need <= out_payload.size
          && (!pt_need || out_payload.data != nullptr)
          && s_decrypt_and_hash(hs, p + pos, rem_len, out_payload.data, &got_pay);
    }
    if (ok && want_admit_hello && policy && policy->admit_hello)
        ok = policy->admit_hello(policy->ctx, (duct_view_cu8){ .data = out_payload.data, .size = got_pay });

    size_t learned_total = 0u;
    if (ok && learned_mask != 0u) {
        for (uint8_t i = 0u; i < hs->su.n_slots; ++i)
            if (duct_has(learned_mask, duct_noise_slot_bit(i)))
                learned_total += duct_noise_res_slot_pub_len(&hs->su, i);
        if (out_remote_static.data && out_remote_static.size < learned_total)
            ok = false;
    }

    if (!ok) {
        memcpy(s_hs_h(hs),  save_h,  hs->su.hash_len);
        memcpy(s_hs_ck(hs), save_ck, hs->su.hash_len);
        memcpy(s_hs_k(hs),  save_k,  hs->su.key_len);
        s_restore_rem(hs, rem_bytes, save_rem);
        duct_secure_zero(save_rem, rem_bytes);
        hs->n = save_n;
        hs->flags = save_flags;
        hs->have_local_mask = save_have_local;
        hs->have_remote_mask = save_have_remote;
        return false;
    }
    duct_secure_zero(save_rem, rem_bytes);

    if (learned_mask != 0u && out_remote_static.data) {
        size_t wpos = 0u;
        for (uint8_t i = 0u; i < hs->su.n_slots; ++i) {
            if (duct_has(learned_mask, duct_noise_slot_bit(i))) {
                size_t wlen = duct_noise_res_slot_pub_len(&hs->su, i);
                memcpy(out_remote_static.data + wpos, s_hs_rem(hs, i), wlen);
                wpos += wlen;
            }
        }
        if (out_remote_len)
            *out_remote_len = wpos;
    } else if (out_remote_len) {
        *out_remote_len = 0u;
    }

    if (out_payload_len)
        *out_payload_len = got_pay;
    ++hs->step;
    return true;
}

duct_zero_regs bool
duct_noise_hs_split_for_codec(duct_noise_hs_t *hs, const duct_noise_tp_codec_t *tp_codec,
                              duct_noise_transport_t **out)
{
    duct_do_if(!tp_codec || hs->step != hs->su.primary.n_msgs, return false);
    *out = nullptr;

    duct_secret_array(uint8_t, k1, duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, k2, duct_crypto_max_hash_size);
    bool ok = s_kdf(hs->su.hash, s_hs_ck(hs), nullptr, 0u, k1, k2, nullptr);
    duct_do_if(!ok, return false);

    auto aead = hs->su.aead;
    uint8_t counter_size = tp_codec->counter_size;
    size_t ctx_pad = aead->ctx_size ? duct_align_up(aead->ctx_size, 16u) : 0u;
    size_t klen = aead->key_len;
    size_t after_keys = 2u * ctx_pad + 2u * klen;
    size_t off_bm = duct_align_up(after_keys, alignof(uint64_t));
    size_t bm_end = (counter_size || tp_codec->rx_state_bytes)
                  ? off_bm + (size_t)duct_noise_replay_window_words * sizeof(uint64_t)
                  : after_keys;
    size_t tail = tp_codec->rx_state_bytes
                ? duct_align_up(bm_end, alignof(max_align_t)) + tp_codec->rx_state_bytes
                : bm_end;

    auto t = duct_at(duct_new_secret(duct_noise_transport_t, 1u, alignof(max_align_t), tail));
    duct_do_if(!t, return false);
    t->aead         = aead;
    t->tp_codec     = tp_codec;
    t->ctx_stride   = (uint16_t)ctx_pad;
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
    return duct_noise_hs_split_for_codec(hs, hs->su.fmt.tp_codec, out);
}

duct_zero_regs bool
duct_noise_hs_exporter(const duct_noise_hs_t *hs, duct_view_u8 out)
{
    duct_do_if(hs->step != hs->su.primary.n_msgs || !out.data
               || out.size == 0u || out.size > hs->su.hash_len,
               return false);
    duct_secret_array(uint8_t, k1,    duct_crypto_max_hash_size);
    duct_secret_array(uint8_t, spare, duct_crypto_max_hash_size);
    bool ok = s_kdf(hs->su.hash, s_hs_ck_c(hs), s_hs_h_c(hs), hs->su.hash_len, k1, spare, nullptr);
    if (ok)
        memcpy(out.data, k1, out.size);
    return ok;
}

duct_zero_regs bool
duct_noise_derive(const duct_crypto_hash_t *hash, duct_view_cu8 key,
                  const char *label, duct_view_u8 out)
{
    auto h = hash ? hash : s_default_hash();
    duct_do_if(!h, return false);
    bool has_mac = h->hmac != nullptr || h->xof != nullptr;
    duct_do_if(!has_mac || !key.data || !key.size || !out.data || out.size == 0u, return false);
    if (h->xof) {
        duct_view_u8 lbl = duct_view_bytes((duct_view_cc){ .data = label, .size = strlen(label) });
        return s_xof_squeeze(h, 0x02u, key,
                             (duct_view_cu8){ .data = lbl.data, .size = lbl.size },
                             (duct_view_cu8){},
                             out.size, out.data);
    }
    size_t hlen = h->hash_len;
    duct_do_if(out.size > 2u * hlen, return false);
    duct_secret_array(uint8_t, okm, 2u * duct_crypto_max_hash_size);
    bool ok = s_kdf(h, key.data, label, strlen(label), okm, okm + hlen, nullptr);
    if (ok)
        memcpy(out.data, okm, out.size);
    return ok;
}

static inline uint64_t *s_replay_bm(const duct_noise_transport_t *t)
{
    return (uint64_t *)(t->tail + duct_noise_transport_bitmap_off(t));
}

static bool s_replay_bit_test(const duct_noise_transport_t *t, uint64_t counter)
{
    return duct_bits_test_plain(s_replay_bm(t), (unsigned)(counter % duct_noise_replay_window_bits));
}

static void s_replay_bit_set(duct_noise_transport_t *t, uint64_t counter)
{
    duct_bits_set_plain(s_replay_bm(t), (unsigned)(counter % duct_noise_replay_window_bits));
}

static void s_replay_bit_clear(duct_noise_transport_t *t, uint64_t counter)
{
    duct_bits_clear_plain(s_replay_bm(t), (unsigned)(counter % duct_noise_replay_window_bits));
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
    bool armed_ok = t->aead->init(t->aead->prov_ctx, ctx,
                                  (duct_view_cu8){ key, t->aead->key_len }, dir);
    duct_do_if(!armed_ok, return nullptr);
    t->flags = duct_or(t->flags, bit);
    return ctx;
}

static void s_counter_cover_avail(const uint8_t key[static duct_noise_key_size], size_t wide,
                                  uint8_t counter[static wide], const uint8_t *sample, size_t avail)
{
    uint8_t in[12] = {};
    uint8_t draw[8];
    memcpy(in, sample, duct_min(avail, sizeof in));
    duct_sip_put_le64(sizeof draw, draw, duct_siphash24(key, in, sizeof in));
    for (size_t i = 0u; i < wide; ++i)
        counter[i] ^= draw[i];
}

void duct_noise_counter_cover(const uint8_t key[static duct_noise_key_size], size_t wide,
                              uint8_t counter[static wide], const uint8_t sample[static 12])
{
    s_counter_cover_avail(key, wide, counter, sample, 12u);
}

size_t duct_noise_transport_seal_size(const duct_noise_transport_t *t, size_t pt_len)
{
    return t->counter_size + pt_len + t->aead->tag_len;
}

size_t
duct_noise_transport_seal(duct_noise_transport_t *t, const duct_view_u8 *spans, size_t n,
                          duct_view_u8 out)
{
    size_t wide = t->counter_size;
    size_t need = duct_noise_transport_seal_size(t, 0u);
    for (size_t i = 0u; i < n; ++i)
        need += spans[i].size;
    duct_do_if(!out.data || out.size < need || t->send_counter > duct_noise_seal_counter_max, return 0u);

    uint64_t counter = t->send_counter;
    for (unsigned i = 0u; i < wide; ++i)
        out.data[i] = (uint8_t)(counter >> (8u * i));

    uint8_t nonce[duct_crypto_max_nonce_size];
    s_nonce_from_counter(nonce, t->aead->nonce_len, t->aead->nonce_fmt, counter);

    void *cctx = s_aead_ctx(t, aead_seal);
    duct_do_if(!cctx, return 0u);
    bool ok = t->aead->seal(t->aead->prov_ctx, cctx,
                            (duct_view_cu8){ nonce, t->aead->nonce_len }, (duct_view_cu8){},
                            spans, n, (duct_view_u8){ out.data + wide, need - wide });
    duct_do_if(!ok, return 0u);

    if (wide)
        s_counter_cover_avail(duct_noise_transport_send_key(t), wide, out.data, out.data + wide, need - wide);
    t->send_counter = counter + 1u;
    return need;
}

static uint64_t s_expand_counter(const duct_noise_transport_t *t, uint32_t low)
{
    const duct_dgram_replay_t r = {
        .top = t->replay_top,
        .win = duct_has(t->flags, fl_tp_replay_started) ? 1u : 0u,
    };
    return duct_dgram_replay_expand32(&r, low);
}

duct_zero_regs void duct_noise_transport_destroy(duct_noise_transport_t *t)
{
    duct_do_if(!t, return);
    if (t->tp_codec && t->tp_codec->reset) {
        void *rx_st = duct_noise_transport_rx_st(t);
        if (rx_st)
            t->tp_codec->reset(rx_st, true);
    }
    if (duct_has(t->flags, fl_tp_send_ctx_init))
        t->aead->fini(t->aead->prov_ctx, duct_noise_transport_send_ctx(t));
    if (duct_has(t->flags, fl_tp_recv_ctx_init))
        t->aead->fini(t->aead->prov_ctx, duct_noise_transport_recv_ctx(t));
    duct_del(t);
}

bool
duct_noise_transport_unseal_ex(duct_noise_transport_t *t, duct_view_cu8 sealed, duct_view_u8 out,
                               size_t *out_len, bool *out_stale)
{
    size_t wide = t->counter_size;
    size_t tlen = t->aead->tag_len;
    duct_do_if(!sealed.data || sealed.size < wide + tlen, return false);
    const uint8_t *p = sealed.data;

    uint64_t counter = 0u;
    if (wide) {
        uint8_t low[duct_noise_counter_size];
        memcpy(low, p, wide);
        s_counter_cover_avail(duct_noise_transport_recv_key(t), wide, low, p + wide, sealed.size - wide);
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
    duct_do_if(pt_len > out.size || (pt_len && !out.data), return false);

    uint8_t nonce[duct_crypto_max_nonce_size];
    s_nonce_from_counter(nonce, t->aead->nonce_len, t->aead->nonce_fmt, counter);

    void *cctx = s_aead_ctx(t, aead_open);
    duct_do_if(!cctx, return false);
    bool ok = t->aead->open(t->aead->prov_ctx, cctx,
                            (duct_view_cu8){ nonce, t->aead->nonce_len }, (duct_view_cu8){},
                            (duct_view_cu8){ .data = p + wide, .size = pt_len + tlen },
                            out);
    duct_do_if(!ok, if (pt_len) duct_secure_zero(out.data, pt_len); return false);

    ok = s_replay_accept(t, counter, out_stale);
    duct_do_if(!ok, if (pt_len) duct_secure_zero(out.data, pt_len); return false);
    if (out_len)
        *out_len = pt_len;
    return true;
}

bool
duct_noise_transport_unseal(duct_noise_transport_t *t, duct_view_cu8 sealed,
                            duct_view_u8 out, size_t *out_len)
{
    return duct_noise_transport_unseal_ex(t, sealed, out, out_len, nullptr);
}

duct_noise_tp_io_info_t duct_noise_tp_io_info(const duct_noise_tp_io_t *io)
{
    assert(io);
    return (duct_noise_tp_io_info_t){
        .send_counter   = io->send_counter,
        .replay_top     = io->replay_top,
        .tag_len        = io->aead->tag_len,
        .counter_size   = io->counter_size,
        .replay_started = duct_has(io->flags, fl_tp_replay_started),
    };
}

bool duct_noise_tp_io_advance_send(duct_noise_tp_io_t *io, uint64_t delta)
{
    assert(io);
    static constexpr uint64_t send_ceiling = duct_noise_seal_counter_max + 1u;
    duct_do_if(io->send_counter > send_ceiling || delta > send_ceiling - io->send_counter,
               return false);
    io->send_counter += delta;
    return true;
}

void duct_noise_tp_io_set_replay_top(duct_noise_tp_io_t *io, uint64_t top)
{
    assert(io);
    io->replay_top = top;
    io->flags = duct_or(io->flags, fl_tp_replay_started);
}

uint64_t duct_noise_tp_io_expand32(const duct_noise_tp_io_t *io, uint32_t low)
{
    assert(io);
    return s_expand_counter(io, low);
}

bool duct_noise_tp_io_replay_accept(duct_noise_tp_io_t *io, uint64_t ctr, bool *out_stale)
{
    assert(io);
    return s_replay_accept(io, ctr, out_stale);
}

bool duct_noise_tp_io_seal_aead(duct_noise_tp_io_t *io, uint64_t ctr, duct_view_cu8 ad,
                                const duct_view_u8 *spans, size_t n_spans, duct_view_u8 out_ct_and_tag)
{
    assert(io && out_ct_and_tag.data);
    duct_do_if(ctr > duct_noise_seal_counter_max, return false);
    void *cctx = s_aead_ctx(io, aead_seal);
    duct_do_if(!cctx, return false);
    uint8_t nonce[duct_crypto_max_nonce_size];
    s_nonce_from_counter(nonce, io->aead->nonce_len, io->aead->nonce_fmt, ctr);
    return io->aead->seal(io->aead->prov_ctx, cctx,
                          (duct_view_cu8){ nonce, io->aead->nonce_len },
                          ad, spans, n_spans, out_ct_and_tag);
}

bool duct_noise_tp_io_open_aead(duct_noise_tp_io_t *io, uint64_t ctr, duct_view_cu8 ad,
                                duct_view_cu8 ct_and_tag, duct_view_u8 out_pt)
{
    assert(io);
    void *cctx = s_aead_ctx(io, aead_open);
    duct_do_if(!cctx, return false);
    uint8_t nonce[duct_crypto_max_nonce_size];
    s_nonce_from_counter(nonce, io->aead->nonce_len, io->aead->nonce_fmt, ctr);
    return io->aead->open(io->aead->prov_ctx, cctx,
                          (duct_view_cu8){ nonce, io->aead->nonce_len },
                          ad, ct_and_tag, out_pt);
}

void duct_noise_tp_io_cover_counter(duct_noise_tp_io_t *io, bool is_send,
                                    duct_view_u8 counter_bytes, duct_view_cu8 sample)
{
    if (!io || counter_bytes.size == 0u || !counter_bytes.data)
        return;
    const uint8_t *key = is_send ? duct_noise_transport_send_key(io) : duct_noise_transport_recv_key(io);
    s_counter_cover_avail(key, counter_bytes.size, counter_bytes.data, sample.data, sample.size);
}
