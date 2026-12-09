/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software */

#include "duct.h"
#include "duct_core.h"
#include "duct_dgram_frag.h"
#include "duct_seal_engine.h"
#include "duct_wire.h"
#include "test_helpers.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr size_t s_pq_msg1_len   = 704u;
static constexpr size_t s_pq_msg2_len   = 720u;
static constexpr size_t s_sdk_overhead  = 8u; /* 4B seq + 4B tag */
static constexpr uint16_t s_ceiling_cap = 300u;

static const uint8_t s_frag_key[duct_dgram_frag_key_size] = {
    0x10u, 0x21u, 0x32u, 0x43u, 0x54u, 0x65u, 0x76u, 0x87u,
    0x98u, 0xa9u, 0xbau, 0xcbu, 0xdcu, 0xedu, 0xfeu, 0x0fu,
};

typedef struct {
    duct_unseal_ctx_t base;
    uint8_t           pkts[16][1600];
    size_t            pkt_len[16];
    unsigned          n_pkts;
    uint8_t           rx[4096];
    size_t            rx_len;
} frag_unit_sink_t;

static bool s_unit_append(duct_unseal_ctx_t *ctx, duct_view_u8 bytes)
{
    auto s = DUCT_CAST(frag_unit_sink_t, base, ctx);
    if (s->n_pkts >= 16u || bytes.size > sizeof s->pkts[0])
        return false;
    memcpy(s->pkts[s->n_pkts], bytes.data, bytes.size);
    s->pkt_len[s->n_pkts] = bytes.size;
    ++s->n_pkts;
    return true;
}

static void *s_unit_reserve(duct_unseal_ctx_t *ctx, size_t *out_cap)
{
    auto s = DUCT_CAST(frag_unit_sink_t, base, ctx);
    *out_cap = sizeof s->rx;
    return s->rx;
}

static bool s_unit_commit(duct_unseal_ctx_t *ctx, size_t len)
{
    auto s = DUCT_CAST(frag_unit_sink_t, base, ctx);
    if (len > sizeof s->rx)
        return false;
    s->rx_len = len;
    return true;
}

static int s_test_public_frag_sdk_parity(void)
{
    uint8_t payload[700];
    for (size_t i = 0u; i < sizeof payload; ++i)
        payload[i] = (uint8_t)(i * 37u + 11u);

    frag_unit_sink_t sink = {
        .base = {
            .tx_append       = s_unit_append,
            .reserve         = s_unit_reserve,
            .commit          = s_unit_commit,
            .opening_ceiling = s_ceiling_cap,
        },
    };
    size_t ceil = duct_frag_ceil_of(&sink.base);
    if (ceil != s_ceiling_cap) {
        fprintf(stderr, "dgram_frag_sdk: wrong frag ceil %zu\n", ceil);
        return 1;
    }
    if (!duct_frag_tx_emit(&sink.base, s_frag_key, ceil, sizeof payload, payload)
        || sink.n_pkts < 3u) {
        fprintf(stderr, "dgram_frag_sdk: emit failed (%u pkts)\n", sink.n_pkts);
        return 1;
    }
    for (unsigned i = 0u; i < sink.n_pkts; ++i) {
        if (sink.pkt_len[i] > s_ceiling_cap) {
            fprintf(stderr, "dgram_frag_sdk: frag %u exceeded ceiling (%zu)\n", i, sink.pkt_len[i]);
            return 1;
        }
    }

    duct_frag_rx_t rx = {};
    uint32_t last_fid = 0u;
    duct_view_u8 msg = {};
    duct_ptr_t(uint8_t) hold = nullptr;
    bool got_ready = false;

    /* Drop chunk 1, reverse remaining chunks, rely on parity chunk (n_pkts - 1). */
    for (int i = (int)sink.n_pkts - 1; i >= 0; --i) {
        if (i == 1)
            continue;
        duct_frag_step_rc_t rc = duct_frag_rx_step(
            &rx, &last_fid, s_frag_key, (duct_view_u8){ sink.pkts[i], sink.pkt_len[i] },
            4096u, &msg, &hold);
        if (i > 0 && rc != frag_step_yield) {
            fprintf(stderr, "dgram_frag_sdk: unexpected step rc %d at i=%d\n", (int)rc, i);
            duct_frag_rx_reset(&rx);
            duct_del(hold);
            return 1;
        }
        if (i == 0 && rc == frag_step_ready)
            got_ready = true;
    }
    if (!got_ready || msg.size != sizeof payload || memcmp(msg.data, payload, sizeof payload) != 0) {
        fprintf(stderr, "dgram_frag_sdk: parity recovery payload mismatch (size=%zu)\n", msg.size);
        duct_frag_rx_reset(&rx);
        duct_del(hold);
        return 1;
    }
    if (!duct_frag_is_done(s_frag_key, (duct_view_u8){ sink.pkts[0], sink.pkt_len[0] }, last_fid)) {
        fprintf(stderr, "dgram_frag_sdk: duct_frag_is_done returned false on completed fid\n");
        duct_frag_rx_reset(&rx);
        duct_del(hold);
        return 1;
    }
    duct_frag_rx_reset(&rx);
    duct_del(hold);
    return 0;
}

/* --- Non-Noise external engine using public duct_dgram_frag.h + ctx->opening_ceiling over UDP --- */

typedef struct {
    struct duct_seal_engine base;
    duct_frag_rx_t          reasm;
    uint32_t                last_fid;
    uint64_t                tx_seq;
    uint64_t                rx_seq;
    uint16_t                seen_unseal_ceil;
    bool                    is_init;
    bool                    settled;
    bool                    peer_set;
    uint8_t                 peer_tag[8];
} pq_dummy_eng_t;

static atomic_int g_srv_open = 0;
static atomic_int g_srv_frames = 0;
static atomic_int g_cli_frames = 0;
static atomic_int g_ceil_mismatch = 0;

static void s_pq_destroy(duct_seal_engine_t *eng)
{
    auto e = DUCT_CAST(pq_dummy_eng_t, base, eng);
    duct_frag_rx_reset(&e->reasm);
    duct_del(e);
}

static duct_seal_engine_t *
s_pq_create(const duct_seal_engine_vtbl_t *vt, [[maybe_unused]] void *cfg, duct_seal_role_t role)
{
    auto e = duct_at(duct_new(pq_dummy_eng_t, 1u));
    if (!e)
        return nullptr;
    e->base.vtbl = vt;
    e->is_init = role == seal_role_initiator;
    return &e->base;
}

static void s_pq_start(duct_seal_engine_t *eng, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(pq_dummy_eng_t, base, eng);
    if (!e->is_init || e->settled)
        return;
    size_t ceil = duct_frag_ceil_of(ctx);
    if (ceil != s_ceiling_cap) {
        atomic_store_explicit(&g_ceil_mismatch, 1, memory_order_release);
        return;
    }
    uint8_t msg1[s_pq_msg1_len];
    msg1[0] = 0x51u;
    for (size_t i = 1u; i < sizeof msg1; ++i)
        msg1[i] = (uint8_t)(i ^ 0xA5u);
    duct_discard duct_frag_tx_emit(ctx, s_frag_key, ceil, sizeof msg1, msg1);
}

static uint32_t s_pq_tag(const uint8_t *pt, size_t n, uint32_t seq)
{
    uint32_t h = 0x811c9dc5u ^ seq;
    for (size_t i = 0u; i < n; ++i)
        h = (h ^ pt[i]) * 0x01000193u;
    return h;
}

static duct_result_t s_pq_unseal(duct_seal_engine_t *eng, duct_view_u8 pdu, duct_unseal_ctx_t *ctx)
{
    auto e = DUCT_CAST(pq_dummy_eng_t, base, eng);
    if (ctx->opening_ceiling != s_ceiling_cap)
        atomic_store_explicit(&g_ceil_mismatch, 2, memory_order_release);
    e->seen_unseal_ceil = ctx->opening_ceiling;

    duct_view_u8 body = pdu;
    duct_ptr_t(uint8_t) hold = nullptr;
    if (duct_frag_is_done(s_frag_key, pdu, e->last_fid))
        return rc_ok;

    duct_frag_step_rc_t frc = duct_frag_rx_step(&e->reasm, &e->last_fid, s_frag_key,
                                                pdu, 4096u, &body, &hold);
    if (frc == frag_step_yield)
        return rc_ok;
    if (frc == frag_step_bad)
        return rc_invalid_arg;

    duct_result_t rc = rc_ok;
    auto b = (const uint8_t *)body.data;
    if (!e->settled && !e->is_init && body.size == s_pq_msg1_len && b[0] == 0x51u) {
        size_t ceil = duct_frag_ceil_of(ctx);
        if (ceil != s_ceiling_cap)
            atomic_store_explicit(&g_ceil_mismatch, 3, memory_order_release);
        uint8_t msg2[s_pq_msg2_len];
        msg2[0] = 0x52u;
        for (size_t i = 1u; i < sizeof msg2; ++i)
            msg2[i] = (uint8_t)(i ^ 0x3Cu);
        if (!duct_frag_tx_emit(ctx, s_frag_key, ceil, sizeof msg2, msg2)) {
            rc = rc_invalid_arg;
        } else {
            memcpy(e->peer_tag, "PQ-PEER!", 8u);
            e->peer_set = true;
            e->settled = true;
        }
    } else if (!e->settled && e->is_init && body.size == s_pq_msg2_len && b[0] == 0x52u) {
        memcpy(e->peer_tag, "PQ-SRV!!", 8u);
        e->peer_set = true;
        e->settled = true;
    } else if (e->settled && body.size > s_sdk_overhead) {
        size_t pt_len = body.size - s_sdk_overhead;
        uint32_t seq = duct_load_le32(b);
        uint32_t tag = duct_load_le32(b + 4u);
        size_t cap = 0u;
        auto dst = (uint8_t *)ctx->reserve(ctx, &cap);
        if (!dst || cap < pt_len) {
            rc = rc_invalid_arg;
        } else {
            for (size_t i = 0u; i < pt_len; ++i)
                dst[i] = (uint8_t)(b[s_sdk_overhead + i] ^ 0x5Au ^ (uint8_t)seq);
            if (s_pq_tag(dst, pt_len, seq) != tag || !ctx->commit(ctx, pt_len))
                rc = rc_invalid_arg;
        }
    } else {
        rc = rc_invalid_arg;
    }
    duct_del(hold);
    return rc;
}

static size_t s_pq_unseal_size(duct_seal_engine_t *eng, duct_view_u8 pdu)
{
    auto e = DUCT_CAST(pq_dummy_eng_t, base, eng);
    if (!e->settled || pdu.size <= s_sdk_overhead)
        return 0u;
    return pdu.size - s_sdk_overhead;
}

static size_t s_pq_seal_size(duct_seal_engine_t *eng, size_t pt_len)
{
    auto e = DUCT_CAST(pq_dummy_eng_t, base, eng);
    if (!e->settled || pt_len == 0u)
        return 0u;
    return pt_len + s_sdk_overhead;
}

static duct_result_t s_pq_seal(duct_seal_engine_t *eng, const duct_view_u8 *spans, size_t n_spans, duct_view_u8 dst)
{
    auto e = DUCT_CAST(pq_dummy_eng_t, base, eng);
    uint32_t seq = (uint32_t)++e->tx_seq;
    uint8_t pt_buf[2048];
    size_t pt_len = 0u;
    for (size_t i = 0u; i < n_spans; ++i) {
        memcpy(pt_buf + pt_len, spans[i].data, spans[i].size);
        pt_len += spans[i].size;
    }
    if (!dst.data || dst.size < s_sdk_overhead + pt_len)
        return rc_invalid_arg;
    auto out = dst.data;
    uint32_t tag = s_pq_tag(pt_buf, pt_len, seq);
    duct_store_le32(out, seq);
    duct_store_le32(out + 4u, tag);
    for (size_t i = 0u; i < pt_len; ++i)
        out[s_sdk_overhead + i] = (uint8_t)(pt_buf[i] ^ 0x5Au ^ (uint8_t)seq);
    return rc_ok;
}

static duct_view_u8 s_pq_peer_id(duct_seal_engine_t *eng)
{
    auto e = DUCT_CAST(pq_dummy_eng_t, base, eng);
    return e->peer_set ? (duct_view_u8){ e->peer_tag, sizeof e->peer_tag } : (duct_view_u8){};
}

static bool s_pq_derive([[maybe_unused]] duct_seal_engine_t *eng, [[maybe_unused]] const char *label,
                        duct_view_u8 out)
{
    if (!out.data && out.size != 0u)
        return false;
    if (out.size != 0u)
        memset(out.data, 0x33, out.size);
    return true;
}

static duct_result_t s_pq_rekey([[maybe_unused]] duct_seal_engine_t *eng,
                                [[maybe_unused]] duct_unseal_ctx_t *ctx)
{
    return rc_ok;
}

static const duct_seal_engine_vtbl_t s_pq_vtbl = {
    .name             = "pq-dummy-frag",
    .flags            = fl_seal_dgram_ok,
    .pdu_overhead     = s_sdk_overhead,
    .pdu_ct_max       = 2048u,
    .engine_hs_budget = 900u,
    .create           = s_pq_create,
    .destroy          = s_pq_destroy,
    .start            = s_pq_start,
    .unseal           = s_pq_unseal,
    .unseal_size      = s_pq_unseal_size,
    .seal_size        = s_pq_seal_size,
    .seal             = s_pq_seal,
    .rekey            = s_pq_rekey,
    .peer_identity    = s_pq_peer_id,
    .derive           = s_pq_derive,
};

static uint8_t s_app_msg[] = "frag-sdk-live-udp-roundtrip";

static duct_result_t
s_live_cli_open([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_handle_t tok,
                [[maybe_unused]] void *user_ctx, duct_response_t *out,
                [[maybe_unused]] void *proto_state)
{
    out->payload = (duct_view_u8){ s_app_msg, sizeof s_app_msg - 1u };
    out->flags = fl_send_copy;
    return rc_ok;
}

static duct_result_t
s_live_srv_open([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_handle_t tok,
                [[maybe_unused]] void *user_ctx, [[maybe_unused]] duct_response_t *out,
                [[maybe_unused]] void *proto_state)
{
    atomic_fetch_add_explicit(&g_srv_open, 1, memory_order_release);
    return rc_ok;
}

static duct_result_t
s_live_srv_frame([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_conn_id_t conn_id,
                 const duct_frame_t *frame, duct_response_t *out,
                 [[maybe_unused]] void *proto_state)
{
    if (frame->payload.size == sizeof s_app_msg - 1u
        && memcmp(frame->payload.data, s_app_msg, sizeof s_app_msg - 1u) == 0) {
        duct_response_same(out, frame->payload, fl_send_copy, fl_frame_none);
        atomic_fetch_add_explicit(&g_srv_frames, 1, memory_order_release);
    }
    return rc_ok;
}

static duct_result_t
s_live_cli_frame([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_conn_id_t conn_id,
                 const duct_frame_t *frame, [[maybe_unused]] duct_response_t *out,
                 [[maybe_unused]] void *proto_state)
{
    if (frame->payload.size == sizeof s_app_msg - 1u
        && memcmp(frame->payload.data, s_app_msg, sizeof s_app_msg - 1u) == 0)
        atomic_fetch_add_explicit(&g_cli_frames, 1, memory_order_release);
    return rc_ok;
}

static int s_test_live_udp_opening_ceiling(void)
{
    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    if (!io) {
        fprintf(stderr, "dgram_frag_sdk: engine_launch failed\n");
        return 1;
    }
    auto srv_wire = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .engine = &s_pq_vtbl, .role = seal_role_responder,
        .framing = seal_framing_datagram, .opening_ceiling = s_ceiling_cap,
    });
    auto cli_wire = duct_wire_create_sealed(&(duct_sealed_wire_cfg_t){
        .engine = &s_pq_vtbl, .role = seal_role_initiator,
        .framing = seal_framing_datagram, .opening_ceiling = s_ceiling_cap,
    });
    if (!srv_wire || !cli_wire) {
        fprintf(stderr, "dgram_frag_sdk: create_sealed failed srv=%p cli=%p\n",
                (void *)srv_wire, (void *)cli_wire);
        if (srv_wire) duct_wire_destroy(srv_wire);
        if (cli_wire) duct_wire_destroy(cli_wire);
        duct_engine_destroy(io);
        return 1;
    }
    auto srv_proto = duct_proto_create(&(duct_proto_cfg_t){
        .name = "pq-srv", .wire = srv_wire,
        .on_frame = s_live_srv_frame, .on_session_open = s_live_srv_open,
        .max_response = 1024u, .flags = fl_proto_dgram_shared,
    });
    if (srv_proto) srv_proto->owned_wire = srv_wire; else duct_wire_destroy(srv_wire);
    auto cli_proto = duct_proto_create(&(duct_proto_cfg_t){
        .name = "pq-cli", .wire = cli_wire,
        .on_frame = s_live_cli_frame, .on_session_open = s_live_cli_open,
    });
    if (cli_proto) cli_proto->owned_wire = cli_wire; else duct_wire_destroy(cli_wire);
    if (!srv_proto || !cli_proto) {
        fprintf(stderr, "dgram_frag_sdk: proto_create failed srv=%p cli=%p\n",
                (void *)srv_proto, (void *)cli_proto);
        duct_proto_destroy(srv_proto);
        duct_proto_destroy(cli_proto);
        duct_engine_destroy(io);
        return 1;
    }

    const duct_proto_t *plist = srv_proto;
    uint16_t port = 0u;
    unsigned n_fds = 0u;
    duct_result_t brc = duct_listener_bind(io, &(duct_listener_cfg_t){
            .kind = listener_dgram, .addr = "127.0.0.1", .n_protos = 1, .protos = &plist,
        }, &port, nullptr, 0u, &n_fds);
    if (brc != rc_ok) {
        fprintf(stderr, "dgram_frag_sdk: listener_bind failed rc=%d\n", (int)brc);
        duct_proto_destroy(srv_proto);
        duct_proto_destroy(cli_proto);
        duct_engine_destroy(io);
        return 1;
    }
    pthread_t th;
    if (pthread_create(&th, nullptr, th_run, io) != 0) {
        fprintf(stderr, "dgram_frag_sdk: pthread_create failed\n");
        duct_proto_destroy(srv_proto);
        duct_proto_destroy(cli_proto);
        duct_engine_destroy(io);
        return 1;
    }

    char addr[64];
    snprintf(addr, sizeof addr, "127.0.0.1:%u", (unsigned)port);
    int rc = 0;
    duct_result_t crc = duct_io_connect(io, addr, cli_proto, nullptr, x_udp_peer);
    if (crc != rc_ok) {
        fprintf(stderr, "dgram_frag_sdk: io_connect failed rc=%d\n", (int)crc);
        rc = 1;
    } else if (!th_wait_int(&g_srv_open, 1, 3000u)
               || !th_wait_int(&g_srv_frames, 1, 3000u)
               || !th_wait_int(&g_cli_frames, 1, 3000u)
               || atomic_load_explicit(&g_ceil_mismatch, memory_order_acquire) != 0) {
        fprintf(stderr, "dgram_frag_sdk: wait failed open=%d srv=%d cli=%d ceil=%d\n",
                atomic_load(&g_srv_open), atomic_load(&g_srv_frames),
                atomic_load(&g_cli_frames), atomic_load(&g_ceil_mismatch));
        rc = 1;
    }

    duct_engine_stop(io);
    pthread_join(th, nullptr);
    duct_engine_destroy(io);
    duct_proto_destroy(cli_proto);
    duct_proto_destroy(srv_proto);
    if (rc != 0)
        fprintf(stderr, "dgram_frag_sdk: live UDP opening_ceiling propagation failed (mismatch=%d)\n",
                atomic_load(&g_ceil_mismatch));
    return rc;
}

typedef struct {
    duct_unseal_ctx_t base;
    uint8_t           pkts[160][320];
    size_t            pkt_len[160];
    unsigned          n_pkts;
    unsigned          tx_calls;
    unsigned          fail_every;
} large_frag_sink_t;

static bool s_large_append(duct_unseal_ctx_t *ctx, duct_view_u8 bytes)
{
    auto s = DUCT_CAST(large_frag_sink_t, base, ctx);
    ++s->tx_calls;
    if (s->fail_every && (s->tx_calls % s->fail_every) == 0u)
        return false;
    if (s->n_pkts >= 160u || bytes.size > sizeof s->pkts[0])
        return false;
    memcpy(s->pkts[s->n_pkts], bytes.data, bytes.size);
    s->pkt_len[s->n_pkts] = bytes.size;
    ++s->n_pkts;
    return true;
}

static int s_test_unbounded_arena_bitset_and_tx_step(void)
{
    /* 21,000B payload across 220B MTU => chunk_max = 200B => k = 106 chunks (> 64 limit). */
    enum { big_len = 21000u, step_ceil = 220u, miss_chunk = 75u };
    uint8_t *big = malloc(big_len);
    large_frag_sink_t *sink = calloc(1u, sizeof *sink);
    if (!big || !sink) {
        free(big); free(sink);
        return 1;
    }
    for (size_t i = 0u; i < big_len; ++i)
        big[i] = (uint8_t)((i * 73u + 19u) ^ (i >> 8u));

    sink->base.tx_append = s_large_append;
    sink->fail_every = 3u;

    duct_frag_tx_t ftx = {};
    uint8_t *raw = duct_frag_tx_begin(&ftx, big_len);
    if (!raw) {
        free(big); free(sink);
        return 1;
    }
    memcpy(raw, big, big_len);

    unsigned steps = 0u;
    for (;;) {
        sink->base.tx_more = false;
        duct_result_t rc = duct_frag_tx_step(&ftx, &sink->base, s_frag_key, step_ceil, 1200u);
        ++steps;
        if (rc == rc_ok && !sink->base.tx_more)
            break;
        if (rc != rc_again || !sink->base.tx_more || steps > 128u) {
            fprintf(stderr, "dgram_frag_sdk: tx_step stalled rc=%d steps=%u\n", (int)rc, steps);
            duct_frag_tx_reset(&ftx);
            free(big); free(sink);
            return 1;
        }
    }
    if (sink->n_pkts != 107u) {
        fprintf(stderr, "dgram_frag_sdk: expected 107 chunks, got %u\n", sink->n_pkts);
        free(big); free(sink);
        return 1;
    }

    duct_frag_rx_t rx = {};
    uint32_t last_fid = 0u;
    duct_view_u8 msg = {};
    duct_ptr_t(uint8_t) hold = nullptr;
    bool ready = false;
    for (unsigned i = 0u; i < sink->n_pkts; ++i) {
        if (i == miss_chunk)
            continue;
        duct_frag_step_rc_t frc = duct_frag_rx_step(
            &rx, &last_fid, s_frag_key, (duct_view_u8){ sink->pkts[i], sink->pkt_len[i] },
            32768u, &msg, &hold);
        if (i < sink->n_pkts - 1u && frc != frag_step_yield) {
            fprintf(stderr, "dgram_frag_sdk: bad step rc=%d at chunk %u\n", (int)frc, i);
            duct_frag_rx_reset(&rx); duct_del(hold);
            free(big); free(sink);
            return 1;
        }
        if (i == sink->n_pkts - 1u && frc == frag_step_ready)
            ready = true;
    }
    int fail = !ready || msg.size != big_len || memcmp(msg.data, big, big_len) != 0;
    if (fail)
        fprintf(stderr, "dgram_frag_sdk: >100-chunk tail-bitset parity recovery mismatch\n");
    duct_frag_rx_reset(&rx);
    duct_del(hold);
    free(big);
    free(sink);
    return fail;
}

int main(void)
{
    if (s_test_public_frag_sdk_parity() != 0)
        return 1;
    if (s_test_unbounded_arena_bitset_and_tx_step() != 0)
        return 1;
    if (s_test_live_udp_opening_ceiling() != 0)
        return 1;
    printf("dgram_frag_sdk: OK (public frag SDK parity + >100-chunk bitset/tx_step + live UDP opening_ceiling=%u)\n",
           (unsigned)s_ceiling_cap);
    return 0;
}
