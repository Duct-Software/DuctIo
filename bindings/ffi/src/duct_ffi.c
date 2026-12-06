/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#include "duct_ffi.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define s_ffi_type_item(T) { #T, sizeof(T), alignof(T) },

#define s_ffi_field_item(T, F) \
    { #T, #F, offsetof(T, F), sizeof(((T *)nullptr)->F) },

#define s_ffi_uconst_item(N) { #N, (uint64_t)(N), 0, false },
#define s_ffi_sconst_item(N) { #N, 0u, (int64_t)(N), true },

#define s_ffi_result_codes(X) \
    X(rc_ok)                  \
    X(rc_defer)               \
    X(rc_drop)                \
    X(rc_again)               \
    X(rc_closed)              \
    X(rc_fatal)               \
    X(rc_not_implemented)     \
    X(rc_not_supported)       \
    X(rc_invalid_arg)         \
    X(rc_invalid_order)       \
    X(rc_no_memory)           \
    X(rc_dns_fail)            \
    X(rc_conn_refused)        \
    X(rc_conn_timeout)        \
    X(rc_timeout)             \
    X(rc_frame_too_large)

static const duct_ffi_type_info_t s_ffi_types[] = {
    /* Core scalar handles, sockets and wire types. */
    s_ffi_type_item(duct_sock_t)
    s_ffi_type_item(duct_handle_t)
    s_ffi_type_item(duct_conn_id_t)
    s_ffi_type_item(duct_stream_id_t)
    s_ffi_type_item(duct_timer_id_t)
    s_ffi_type_item(duct_view_u8)
    s_ffi_type_item(duct_view_cu8)
    s_ffi_type_item(duct_frame_t)
    s_ffi_type_item(duct_inter_pkt_t)
    s_ffi_type_item(duct_inter_batch_t)
    s_ffi_type_item(duct_peer_t)
    s_ffi_type_item(duct_host_cfg_t)
    s_ffi_type_item(duct_engine_cfg_t)
    s_ffi_type_item(duct_proto_cfg_t)
    s_ffi_type_item(duct_response_t)
    s_ffi_type_item(duct_send_done_info_t)
    s_ffi_type_item(duct_conn_counters_t)
    s_ffi_type_item(duct_rt_stats_t)
    s_ffi_type_item(duct_wire_t)
    s_ffi_type_item(duct_result_t)
    s_ffi_type_item(duct_xport_t)
    s_ffi_type_item(duct_send_flags_t)
    s_ffi_type_item(duct_close_target_t)
    s_ffi_type_item(duct_close_reason_t)
    s_ffi_type_item(duct_rx_op_t)
    s_ffi_type_item(duct_stream_op_t)
    s_ffi_type_item(duct_stream_error_t)
    s_ffi_type_item(duct_leg_kind_t)
    s_ffi_type_item(duct_listener_kind_t)
    s_ffi_type_item(duct_listener_cfg_t)
    s_ffi_type_item(duct_handler_kind_t)
    s_ffi_type_item(duct_async_rc_t)
    s_ffi_type_item(duct_resolve_disposition_t)

    /* Sealing, crypto suites, mux and framing. */
    s_ffi_type_item(duct_seal_flags_t)
    s_ffi_type_item(duct_seal_role_t)
    s_ffi_type_item(duct_seal_framing_t)
    s_ffi_type_item(duct_seal_engine_vtbl_t)
    s_ffi_type_item(duct_sealed_wire_cfg_t)
    s_ffi_type_item(duct_seal_mux_flags_t)
    s_ffi_type_item(duct_seal_mux_entry_t)
    s_ffi_type_item(duct_seal_mux_cfg_t)
    s_ffi_type_item(duct_kex_kind_t)
    s_ffi_type_item(duct_nonce_fmt_t)
    s_ffi_type_item(duct_aead_dir_t)
    s_ffi_type_item(duct_crypto_hash_t)
    s_ffi_type_item(duct_crypto_aead_t)
    s_ffi_type_item(duct_crypto_kex_t)
    s_ffi_type_item(duct_crypto_sig_t)
    s_ffi_type_item(duct_frag_rx_t)
    s_ffi_type_item(duct_frag_tx_t)
    s_ffi_type_item(duct_dgram_replay_t)
    s_ffi_type_item(duct_stream_chunk_rx_t)
    s_ffi_type_item(duct_stream_chunk_tx_t)
    s_ffi_type_item(duct_ffi_flags_t)
    s_ffi_type_item(duct_ffi_type_info_t)
    s_ffi_type_item(duct_ffi_field_info_t)
    s_ffi_type_item(duct_ffi_const_info_t)

#if DUCT_BUILD_WITH_NOISE
    /* Noise programmable handshake and suites. */
    s_ffi_type_item(duct_noise_op_t)
    s_ffi_type_item(duct_noise_op_flags_t)
    s_ffi_type_item(duct_noise_pred_mode_t)
    s_ffi_type_item(duct_noise_insn_t)
    s_ffi_type_item(duct_noise_slot_flags_t)
    s_ffi_type_item(duct_noise_slot_spec_t)
    s_ffi_type_item(duct_noise_prog_t)
    s_ffi_type_item(duct_noise_static_slot_t)
    s_ffi_type_item(duct_noise_hs_codec_flags_t)
    s_ffi_type_item(duct_noise_hs_codec_t)
    s_ffi_type_item(duct_noise_tp_codec_flags_t)
    s_ffi_type_item(duct_noise_tp_io_info_t)
    s_ffi_type_item(duct_noise_tp_codec_t)
    s_ffi_type_item(duct_noise_mask_mode_t)
    s_ffi_type_item(duct_noise_wire_fmt_t)
    s_ffi_type_item(duct_ffi_noise_handshake_t)
    s_ffi_type_item(duct_noise_transport_flags_t)
    s_ffi_type_item(duct_noise_rekey_flags_t)
    s_ffi_type_item(duct_noise_suite_t)
    s_ffi_type_item(duct_noise_cfg_t)
    s_ffi_type_item(duct_noise_diag_t)
    s_ffi_type_item(duct_noise_resolved_t)
    s_ffi_type_item(duct_noise_read_policy_t)
#endif
};

static const duct_ffi_field_info_t s_ffi_fields[] = {
    s_ffi_field_item(duct_proto_cfg_t, on_frame)
    s_ffi_field_item(duct_proto_cfg_t, on_peer_auth)
    s_ffi_field_item(duct_response_t, payload)
    s_ffi_field_item(duct_response_t, control)
    s_ffi_field_item(duct_wire_t, header_size)
    s_ffi_field_item(duct_wire_t, max_frame)
    s_ffi_field_item(duct_wire_t, on_parse)
    s_ffi_field_item(duct_wire_t, init_parser)
    s_ffi_field_item(duct_send_done_info_t, conn_id)
    s_ffi_field_item(duct_send_done_info_t, frontier)
    s_ffi_field_item(duct_send_done_info_t, result)
    s_ffi_field_item(duct_crypto_aead_t, ctx_size)
    s_ffi_field_item(duct_crypto_kex_t, priv_len)
    s_ffi_field_item(duct_crypto_kex_t, warm_up)
    s_ffi_field_item(duct_crypto_sig_t, priv_len)
    s_ffi_field_item(duct_crypto_sig_t, name)
    s_ffi_field_item(duct_seal_engine_vtbl_t, seal)
    s_ffi_field_item(duct_seal_mux_entry_t, id)
    s_ffi_field_item(duct_seal_mux_entry_t, cfg)
    s_ffi_field_item(duct_seal_mux_cfg_t, client_id)
    s_ffi_field_item(duct_seal_mux_cfg_t, mux_key)
#if DUCT_BUILD_WITH_NOISE
    s_ffi_field_item(duct_noise_suite_t, hash)
    s_ffi_field_item(duct_noise_suite_t, slots)
    s_ffi_field_item(duct_noise_suite_t, prog)
    s_ffi_field_item(duct_noise_cfg_t, static_slots)
    s_ffi_field_item(duct_noise_cfg_t, verify_peer)
    s_ffi_field_item(duct_noise_cfg_t, peer_psk)
    s_ffi_field_item(duct_noise_cfg_t, hello)
    s_ffi_field_item(duct_noise_cfg_t, resolved)
    s_ffi_field_item(duct_noise_cfg_t, suite)
    s_ffi_field_item(duct_noise_diag_t, reason)
#endif
};

static const duct_ffi_const_info_t s_ffi_consts[] = {
    /* Core runtime limits, socket sentinel and result codes. */
#ifdef _WIN32
    s_ffi_uconst_item(duct_sock_bad)
#else
    s_ffi_sconst_item(duct_sock_bad)
#endif
    s_ffi_uconst_item(duct_conn_id_primary)
    s_ffi_uconst_item(duct_stream_id_default)
    s_ffi_uconst_item(duct_conn_id_same)
    s_ffi_uconst_item(duct_stream_id_same)
    s_ffi_uconst_item(duct_session_max_timer_keys)
    s_ffi_uconst_item(handle_null)
    s_ffi_uconst_item(duct_wire_parser_slot)
    s_ffi_uconst_item(duct_wire_codec_slot)
    s_ffi_uconst_item(wire_tx_hdr_max)
    s_ffi_uconst_item(duct_wire_cover_key_size)
    s_ffi_uconst_item(duct_udp4_payload_max)
    s_ffi_uconst_item(duct_runtime_max_conns)
    s_ffi_uconst_item(duct_runtime_max_io_threads)
    s_ffi_uconst_item(duct_runtime_max_workers)
    s_ffi_uconst_item(duct_session_max_legs)
    s_ffi_uconst_item(duct_session_max_streams)
    s_ffi_uconst_item(duct_wire_ct_buf_max)
    s_ffi_uconst_item(duct_session_lead_size)
    s_ffi_uconst_item(duct_tls_record_hdr_size)
    s_ffi_uconst_item(duct_dgram_replay_window_bits)
    s_ffi_result_codes(s_ffi_sconst_item)
    s_ffi_uconst_item(x_tcp)
    s_ffi_uconst_item(fl_send_owned)
    s_ffi_uconst_item(fl_send_done)
    s_ffi_uconst_item(close_target_session)
    s_ffi_uconst_item(close_internal_error)

    /* Sealing, crypto primitives and mux constants. */
    s_ffi_uconst_item(seal_role_initiator)
    s_ffi_uconst_item(seal_role_responder)
    s_ffi_uconst_item(seal_framing_stream)
    s_ffi_uconst_item(seal_framing_datagram)
    s_ffi_uconst_item(duct_seal_pdu_ct_max)
    s_ffi_uconst_item(duct_seal_prefix_max)
    s_ffi_uconst_item(duct_seal_lead_size)
    s_ffi_uconst_item(duct_seal_mux_key_size)
    s_ffi_uconst_item(duct_seal_mux_plain_hdr_size)
    s_ffi_uconst_item(duct_seal_mux_masked_hdr_size)
    s_ffi_uconst_item(duct_hmac_sha256_size)
    s_ffi_uconst_item(duct_crypto_max_hash_size)
    s_ffi_uconst_item(duct_crypto_max_aead_key)
    s_ffi_uconst_item(duct_crypto_max_tag_size)
    s_ffi_uconst_item(duct_crypto_max_nonce_size)
#if DUCT_BUILD_WITH_NOISE
    s_ffi_uconst_item(duct_noise_key_size)
    s_ffi_uconst_item(duct_noise_max_kex_slots)
    s_ffi_uconst_item(duct_noise_max_psk_slots)
    s_ffi_uconst_item(duct_noise_max_psk_len)
    s_ffi_uconst_item(duct_noise_resolved_words)
    s_ffi_uconst_item(duct_noise_hs_pad_max)
#endif
};

/* Shared lookup for tables whose first member is const char *name. */
static const void *s_find_by_name(const void *base, size_t count, size_t stride, const char *name)
{
    auto p = (const unsigned char *)base;
    for (size_t i = 0u; i < count; ++i, p += stride) {
        const char *entry_name = *(const char *const *)p;
        if (strcmp(entry_name, name) == 0)
            return p;
    }
    return nullptr;
}

static size_t s_kex_peer_pub_len(const duct_crypto_kex_t *kex)
{
    return kex->wire_pub_len ? kex->wire_pub_len : kex->pub_len;
}

/* --- Build capabilities & ABI revision --- */

uint32_t duct_ffi_abi_version(void)
{
    return duct_ffi_version_word;
}

duct_ffi_flags_t duct_ffi_features(void)
{
    duct_ffi_flags_t feat = fl_ffi_none;
#if DUCT_BUILD_WITH_NOISE
    feat = duct_or(feat, fl_ffi_noise);
#endif
#if DUCT_BUILD_WITH_OPENSSL
    feat = duct_or(feat, fl_ffi_openssl);
#endif
#if DUCT_RUNTIME_STATS
    feat = duct_or(feat, fl_ffi_stats);
#endif
    if (duct_handshake_mask)
        feat = duct_or(feat, fl_ffi_handshake_mask);
#if DUCT_HAS_ZERO_CALL_USED_REGS
    feat = duct_or(feat, fl_ffi_zero_regs);
#endif
    return feat;
}

const char *duct_ffi_result_name(duct_result_t rc)
{
#define s_ffi_rc_case(N) case N: return #N;
    switch (rc) {
    s_ffi_result_codes(s_ffi_rc_case)
    case rc_count:
        break;
    }
#undef s_ffi_rc_case
    return "unknown";
}

/* --- ABI layout & constant introspection --- */

size_t duct_ffi_type_count(void)
{
    return sizeof(s_ffi_types) / sizeof(s_ffi_types[0]);
}

const duct_ffi_type_info_t *duct_ffi_type_at(size_t index)
{
    size_t n = duct_ffi_type_count();
    duct_do_if(index >= n, return nullptr);
    return &s_ffi_types[index];
}

const duct_ffi_type_info_t *duct_ffi_type_find(const char *name)
{
    duct_do_if(!name, return nullptr);
    return s_find_by_name(s_ffi_types, duct_ffi_type_count(), sizeof(s_ffi_types[0]), name);
}

size_t duct_ffi_field_count(void)
{
    return sizeof(s_ffi_fields) / sizeof(s_ffi_fields[0]);
}

const duct_ffi_field_info_t *duct_ffi_field_at(size_t index)
{
    size_t n = duct_ffi_field_count();
    duct_do_if(index >= n, return nullptr);
    return &s_ffi_fields[index];
}

const duct_ffi_field_info_t *
duct_ffi_field_find(const char *type_name, const char *field_name)
{
    duct_do_if(!type_name || !field_name, return nullptr);
    size_t n = duct_ffi_field_count();
    for (size_t i = 0u; i < n; ++i)
        if (strcmp(s_ffi_fields[i].type_name, type_name) == 0
            && strcmp(s_ffi_fields[i].field_name, field_name) == 0)
            return &s_ffi_fields[i];
    return nullptr;
}

size_t duct_ffi_const_count(void)
{
    return sizeof(s_ffi_consts) / sizeof(s_ffi_consts[0]);
}

const duct_ffi_const_info_t *duct_ffi_const_at(size_t index)
{
    size_t n = duct_ffi_const_count();
    duct_do_if(index >= n, return nullptr);
    return &s_ffi_consts[index];
}

const duct_ffi_const_info_t *duct_ffi_const_find(const char *name)
{
    duct_do_if(!name, return nullptr);
    return s_find_by_name(s_ffi_consts, duct_ffi_const_count(), sizeof(s_ffi_consts[0]), name);
}

/* --- Engine allocator & secret memory lifecycle --- */

void *duct_ffi_new(size_t size)
{
    duct_do_if(size == 0u, return nullptr);
    auto p = duct_new(uint8_t, size);
    duct_do_if(!p, return nullptr);
    return duct_at(p);
}

duct_zero_regs void *duct_ffi_new_secret(size_t size)
{
    duct_do_if(size == 0u, return nullptr);
    auto p = duct_new_secret(uint8_t, size);
    duct_do_if(!p, return nullptr);
    return duct_at(p);
}

void *duct_ffi_try_share(void *ptr)
{
    duct_do_if(!ptr, return nullptr);
    return duct_try_share((duct_ptr_t(uint8_t))ptr);
}

size_t duct_ffi_byte_len(const void *ptr)
{
    duct_do_if(!ptr, return 0u);
    return duct_byte_len((duct_ptr_t(const uint8_t))ptr);
}

duct_zero_regs void duct_ffi_del(void *ptr)
{
    duct_del_fn(ptr);
}

duct_zero_regs void duct_ffi_secure_zero(void *ptr, size_t size)
{
    duct_do_if(!ptr || size == 0u, return);
    duct_secure_zero(ptr, size);
}

/* --- Core runtime, wire & transport bridges --- */

duct_result_t
duct_ffi_io_inter_batch(duct_engine_t *e,
                        duct_handle_t tok,
                        duct_conn_id_t conn_id,
                        const duct_inter_pkt_t *pkts,
                        unsigned count)
{
    duct_do_if(!e || !pkts || count == 0u, return rc_invalid_arg);

    size_t pkts_bytes = 0u;
    bool ov = duct_ckd_mul(&pkts_bytes, (size_t)count, sizeof(duct_inter_pkt_t));
    duct_do_if(ov, return rc_invalid_arg);

    /* Stack fast-path avoids heap allocation for small bursts; larger bursts grow via duct_new. */
    enum : unsigned { ffi_inter_stack_cap = 16u };
    alignas(duct_inter_batch_t) unsigned char
        stk[sizeof(duct_inter_batch_t) + ffi_inter_stack_cap * sizeof(duct_inter_pkt_t)] = {};
    duct_auto_del duct_ptr_t(duct_inter_batch_t) heap = nullptr;
    duct_inter_batch_t *batch = nullptr;

    if (count <= ffi_inter_stack_cap)
        batch = (duct_inter_batch_t *)stk;
    else {
        heap = duct_new(duct_inter_batch_t, 1u, alignof(duct_inter_batch_t), pkts_bytes);
        duct_do_if(!heap, return rc_no_memory);
        batch = duct_at(heap);
    }

    batch->n = count;
    memcpy(batch->pkts, pkts, pkts_bytes);
    return duct_io_inter_batch(e, tok, conn_id, batch);
}

void duct_ffi_wire_destroy(duct_wire_t *w)
{
    duct_do_if(!w, return);
    duct_wire_destroy(w);
}

void duct_ffi_wire_parser_init(const duct_wire_t *w, duct_wire_parser_t *parser)
{
    duct_do_if(!w || !parser, return);
    duct_wire_parser_init(w, parser);
}

const duct_proto_cfg_t *duct_ffi_proto_cfg_of(const duct_proto_t *p)
{
    duct_do_if(!p, return nullptr);
    return duct_proto_cfg_of(p);
}

void duct_ffi_response_reset(duct_response_t *out)
{
    duct_do_if(!out, return);
    duct_response_reset(out);
}

bool duct_ffi_xport_delimited(duct_xport_t t)
{
    return duct_xport_delimited(t);
}

/* --- Sealing, TLS & datagram anti-replay bridges --- */

bool duct_ffi_seal_role_valid(duct_seal_role_t role)
{
    return duct_seal_role_valid(role);
}

size_t duct_ffi_tls_record_len(duct_view_u8 hdr)
{
    duct_do_if(!hdr.data || hdr.size < duct_tls_record_hdr_size, return 0u);
    return duct_tls_record_len(hdr);
}

void duct_ffi_dgram_replay_reset(duct_dgram_replay_t *r)
{
    duct_do_if(!r, return);
    duct_dgram_replay_reset(r);
}

uint64_t duct_ffi_dgram_replay_expand32(const duct_dgram_replay_t *r, uint32_t low)
{
    duct_do_if(!r, return UINT64_MAX);
    return duct_dgram_replay_expand32(r, low);
}

bool duct_ffi_dgram_replay_check(const duct_dgram_replay_t *r, uint64_t seq)
{
    duct_do_if(!r, return false);
    return duct_dgram_replay_check(r, seq);
}

void duct_ffi_dgram_replay_commit(duct_dgram_replay_t *r, uint64_t seq)
{
    duct_do_if(!r, return);
    duct_dgram_replay_commit(r, seq);
}

/* --- Crypto suite vtable dispatch bridges --- */

bool duct_ffi_crypto_hash(const duct_crypto_hash_t *h, duct_view_cu8 data, duct_view_u8 out)
{
    bool bad = (data.size && !data.data) || (out.size && !out.data);
    duct_do_if(!h || !h->hash || bad || out.size < h->hash_len || !out.data, return false);
    return h->hash(h->ctx, data, out);
}

duct_zero_regs bool
duct_ffi_crypto_hash_hmac(const duct_crypto_hash_t *h, duct_view_cu8 key,
                          duct_view_cu8 data, duct_view_u8 out)
{
    bool bad = (key.size && !key.data) || (data.size && !data.data) || (out.size && !out.data);
    duct_do_if(!h || !h->hmac || bad || out.size < h->hash_len || !out.data, return false);
    return h->hmac(h->ctx, key, data, out);
}

bool duct_ffi_crypto_hash_xof(const duct_crypto_hash_t *h, duct_view_cu8 in, duct_view_u8 out)
{
    bool bad = (in.size && !in.data) || (out.size && !out.data);
    duct_do_if(!h || !h->xof || bad, return false);
    return h->xof(h->ctx, in, out);
}

duct_zero_regs bool
duct_ffi_crypto_kex_keygen(const duct_crypto_kex_t *kex, duct_view_u8 priv,
                           duct_view_u8 pub, duct_view_u8 wire_pub)
{
    duct_do_if(!kex || !kex->keygen || !priv.data || !pub.data
               || priv.size < kex->priv_len || pub.size < kex->pub_len, return false);
    bool wire_bad = wire_pub.data && wire_pub.size < kex->wire_pub_len;
    duct_do_if(wire_bad || (wire_pub.size && !wire_pub.data), return false);
    bool ok = kex->keygen(kex->ctx, priv, pub, wire_pub);
    if (!ok) {
        duct_secure_zero(priv.data, priv.size);
        duct_secure_zero(pub.data, pub.size);
        if (wire_pub.data)
            duct_secure_zero(wire_pub.data, wire_pub.size);
    }
    return ok;
}

duct_zero_regs bool
duct_ffi_crypto_kex_from_priv(const duct_crypto_kex_t *kex, duct_view_cu8 priv,
                              duct_view_u8 pub, duct_view_u8 wire_pub)
{
    duct_do_if(!kex || !kex->from_priv || !priv.data || !pub.data
               || priv.size != kex->priv_len || pub.size < kex->pub_len, return false);
    bool wire_bad = wire_pub.data && wire_pub.size < kex->wire_pub_len;
    duct_do_if(wire_bad || (wire_pub.size && !wire_pub.data), return false);
    bool ok = kex->from_priv(kex->ctx, priv, pub, wire_pub);
    if (!ok) {
        duct_secure_zero(pub.data, pub.size);
        if (wire_pub.data)
            duct_secure_zero(wire_pub.data, wire_pub.size);
    }
    return ok;
}

duct_zero_regs bool
duct_ffi_crypto_kex_dh(const duct_crypto_kex_t *kex, duct_view_cu8 priv, duct_view_cu8 own_wire_pub,
                       duct_view_cu8 peer_wire_pub, duct_view_u8 out_ss)
{
    duct_do_if(!kex || kex->kind != kex_dh || !kex->dh
               || !priv.data || !peer_wire_pub.data || !out_ss.data, return false);
    size_t peer_need = s_kex_peer_pub_len(kex);
    bool own_bad = own_wire_pub.size && !own_wire_pub.data;
    duct_do_if(own_bad || priv.size != kex->priv_len
               || peer_wire_pub.size != peer_need || out_ss.size < kex->ss_len, return false);
    bool ok = kex->dh(kex->ctx, priv, own_wire_pub, peer_wire_pub, out_ss);
    if (!ok)
        duct_secure_zero(out_ss.data, out_ss.size);
    return ok;
}

duct_zero_regs bool
duct_ffi_crypto_kex_encap(const duct_crypto_kex_t *kex, duct_view_cu8 peer_wire_pub,
                          duct_view_u8 out_ct, duct_view_u8 out_ss)
{
    duct_do_if(!kex || kex->kind != kex_kem || !kex->encap
               || !peer_wire_pub.data || !out_ct.data || !out_ss.data, return false);
    size_t peer_need = s_kex_peer_pub_len(kex);
    duct_do_if(peer_wire_pub.size != peer_need
               || out_ct.size < kex->ct_len || out_ss.size < kex->ss_len, return false);
    bool ok = kex->encap(kex->ctx, peer_wire_pub, out_ct, out_ss);
    if (!ok) {
        duct_secure_zero(out_ct.data, out_ct.size);
        duct_secure_zero(out_ss.data, out_ss.size);
    }
    return ok;
}

duct_zero_regs bool
duct_ffi_crypto_kex_decap(const duct_crypto_kex_t *kex, duct_view_cu8 priv,
                          duct_view_cu8 ct, duct_view_u8 out_ss)
{
    duct_do_if(!kex || kex->kind != kex_kem || !kex->decap
               || !priv.data || !ct.data || !out_ss.data
               || priv.size != kex->priv_len || ct.size != kex->ct_len
               || out_ss.size < kex->ss_len, return false);
    bool ok = kex->decap(kex->ctx, priv, ct, out_ss);
    if (!ok)
        duct_secure_zero(out_ss.data, out_ss.size);
    return ok;
}

duct_zero_regs bool
duct_ffi_crypto_sig_keygen(const duct_crypto_sig_t *sig, duct_view_u8 priv, duct_view_u8 pub)
{
    duct_do_if(!sig || !sig->keygen || !priv.data || !pub.data
               || priv.size < sig->priv_len || pub.size < sig->pub_len, return false);
    bool ok = sig->keygen(sig->ctx, priv, pub);
    if (!ok) {
        duct_secure_zero(priv.data, priv.size);
        duct_secure_zero(pub.data, pub.size);
    }
    return ok;
}

duct_zero_regs bool
duct_ffi_crypto_sig_from_priv(const duct_crypto_sig_t *sig, duct_view_cu8 priv, duct_view_u8 pub)
{
    duct_do_if(!sig || !sig->from_priv || !priv.data || !pub.data
               || priv.size != sig->priv_len || pub.size < sig->pub_len, return false);
    bool ok = sig->from_priv(sig->ctx, priv, pub);
    if (!ok)
        duct_secure_zero(pub.data, pub.size);
    return ok;
}

duct_zero_regs bool
duct_ffi_crypto_sig_sign(const duct_crypto_sig_t *sig, duct_view_cu8 priv, duct_view_cu8 msg,
                         duct_view_u8 out_sig, size_t *out_sig_len)
{
    bool bad = msg.size && !msg.data;
    duct_do_if(!sig || !sig->sign || !priv.data || bad || !out_sig.data || !out_sig_len
               || priv.size != sig->priv_len || out_sig.size < sig->sig_max, return false);
    bool ok = sig->sign(sig->ctx, priv, msg, out_sig, out_sig_len);
    if (!ok) {
        duct_secure_zero(out_sig.data, out_sig.size);
        *out_sig_len = 0u;
    }
    return ok;
}

bool
duct_ffi_crypto_sig_verify(const duct_crypto_sig_t *sig, duct_view_cu8 pub,
                           duct_view_cu8 msg, duct_view_cu8 sig_bytes)
{
    bool bad = msg.size && !msg.data;
    duct_do_if(!sig || !sig->verify || !pub.data || bad
               || !sig_bytes.data || pub.size != sig->pub_len, return false);
    return sig->verify(sig->ctx, pub, msg, sig_bytes);
}

/* --- Noise bytecode & slot builders --- */

#if DUCT_BUILD_WITH_NOISE
uint8_t duct_ffi_noise_pred(duct_noise_pred_mode_t mode, uint8_t slot)
{
    return duct_noise_pred(mode, slot);
}

duct_noise_insn_t duct_ffi_noise_op(duct_noise_op_t op, uint8_t a, uint8_t b)
{
    return duct_noise_op(op, a, b);
}

duct_noise_insn_t
duct_ffi_noise_op_if(duct_noise_pred_mode_t mode, uint8_t slot,
                     duct_noise_op_t op, uint8_t a, uint8_t b)
{
    return duct_noise_op_if(mode, slot, op, a, b);
}

duct_noise_slot_spec_t
duct_ffi_noise_slot_kex(const duct_crypto_kex_t *kex, duct_noise_slot_flags_t flags)
{
    return duct_noise_slot_kex(kex, flags);
}

duct_noise_slot_spec_t
duct_ffi_noise_slot_sig(const duct_crypto_sig_t *sig, duct_noise_slot_flags_t flags)
{
    return duct_noise_slot_sig(sig, flags);
}

const duct_crypto_kex_t *duct_ffi_noise_kex(void)
{
#if DUCT_BUILD_WITH_OPENSSL
    return duct_crypto_kex_ossl_x25519();
#else
    return nullptr;
#endif
}

bool duct_ffi_noise_suite([[maybe_unused]] duct_ffi_noise_handshake_t handshake,
                          [[maybe_unused]] bool datagram,
                          [[maybe_unused]] duct_noise_slot_spec_t slots_out[2],
                          [[maybe_unused]] uint8_t psk_lens_out[1],
                          duct_noise_suite_t *out)
{
    if (!out)
        return false;
#if DUCT_BUILD_WITH_OPENSSL
    const duct_crypto_kex_t *kex = duct_crypto_kex_ossl_x25519();
    slots_out[0] = duct_noise_slot_kex(kex, fl_nslot_none);
    slots_out[1] = duct_noise_slot_kex(kex, fl_nslot_static | fl_nslot_pre_resp);
    psk_lens_out[0] = 32u;
    *out = (duct_noise_suite_t){
        .hash        = duct_crypto_hash_ossl_blake2s(),
        .aead        = duct_crypto_aead_ossl_chachapoly(),
        .n_psk_slots = 1u,
        .psk_lens    = psk_lens_out,
        .n_slots     = 2u,
        .slots       = slots_out,
        .prog        = handshake == duct_ffi_noise_xkpsk3 ? duct_noise_prog_xkpsk3() : duct_noise_prog_ikpsk2(),
        .rekey_prog  = duct_noise_prog_ikpsk2(),
        .fmt         = {
            .hs_codec  = datagram ? duct_noise_hs_dgram_frag() : duct_noise_hs_len2_be(),
            .tp_codec  = datagram ? duct_noise_tp_dgram_ctr4() : duct_noise_tp_len2_be_ctr8(),
            .mask_mode = noise_mask_ephemeral,
        },
    };
    return true;
#else
    return false;
#endif
}
#endif
