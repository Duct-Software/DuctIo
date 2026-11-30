/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_rio.c
 *  @brief Windows Registered I/O receive and send rings.
 *
 *  A listener's datagrams are posted with @c RIOReceiveEx and completed from
 *  its completion queue. Sends are posted with @c RIOSendEx from the
 *  listener's TX slots.
 */

#include "duct_rio.h"
#include "duct_conn.h"
#include "duct_conn_block.h"
#include "duct_io.h"
#include "duct_listener.h"
#include "duct_proto.h"
#include "duct_relay.h"
#include "duct_span.h"
#include "duct_vmq.h"
#include "duct_wfq_msg.h"
#include "duct_xport.h"

#include <string.h>

/* RIO only supports single-buffer RIOSendEx without scatter/gather, so a listener
 * qualifies only when every bound proto has an unsealed wire whose plain header
 * is 0 bytes (packed record matches payload verbatim). */
bool duct_rio_protos_ok(const duct_proto_t *const *protos, unsigned n)
{
    duct_do_if(!protos || !n, return false);
    uint8_t hdr[wire_tx_hdr_max];
    duct_frame_t plain = {};
    for (unsigned i = 0u; i < n; ++i) {
        auto proto = protos[i];
        auto wire = proto ? duct_proto_cfg_of(proto)->wire : nullptr;
        if (!wire || wire->unseal || !wire->pack_header)
            return false;
        if (wire->pack_header(wire, &plain, hdr) != 0u)
            return false;
    }
    return true;
}

bool duct_rio_listener_ok(const duct_listener_t *listener)
{
    auto box = listener ? listener->box : nullptr;
    return box && duct_rio_protos_ok(box->protos, box->n);
}

bool duct_rio_load(SOCKET probe, RIO_EXTENSION_FUNCTION_TABLE *out)
{
    /* Zeroed before the call: a provider reporting success while writing
     * fewer bytes than sizeof(*out) leaves the trailing pointer fields
     * as null, preventing uninitialized memory reads. */
    *out = (RIO_EXTENSION_FUNCTION_TABLE){};
    GUID id = WSAID_MULTIPLE_RIO;
    DWORD bytes = 0;
    int rc = WSAIoctl(probe, SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER,
                      &id, sizeof id, out, sizeof *out, &bytes, nullptr, nullptr);
    bool of = rc != 0
           || bytes < sizeof bytes
           || out->cbSize < sizeof *out;
    duct_do_if(of, return false);
    return out->RIORegisterBuffer && out->RIOCreateRequestQueue
        && out->RIOCreateCompletionQueue && out->RIOSendEx
        && out->RIODequeueCompletion && out->RIONotify
        && out->RIOCloseCompletionQueue && out->RIODeregisterBuffer
        && out->RIOResizeCompletionQueue;
}

RIO_EXTENSION_FUNCTION_TABLE *duct_rio_resolve(void)
{
#if DUCT_RIO_FORCE_DISABLE
    /* DUCT_RIO_FORCE_DISABLE build-time override: skips the probe, reports
     * RIO unavailable unconditionally, for deterministic fallback-path.
     */
    return nullptr;
#else
    auto probe = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
                            WSA_FLAG_OVERLAPPED | WSA_FLAG_REGISTERED_IO);
    duct_do_if(probe == duct_sock_bad, return nullptr);
    duct_auto_del auto table = duct_new(RIO_EXTENSION_FUNCTION_TABLE);
    bool ok = table && duct_rio_load(probe, table);
    closesocket(probe);
    return ok ? duct_move(table) : nullptr;
#endif
}

/** @brief One receive descriptor of a ring, the context of its posted receive. */
struct duct_rio_rx_slot {
    duct_rio_rx_t *ring;     /**< The ring this descriptor belongs to. */
    uint32_t       pool_idx; /**< RX pool slot a pooled descriptor reads into, @c treiber_empty for a private cell. */
};

static_assert(alignof(duct_rio_rx_slot_t) > duct_rio_ctx_send_bit,
    "a receive slot's address must leave duct_rio_ctx_send_bit clear");

/** @brief One listener's receive ring: private cells and RX pool slots behind one set of descriptors.
 *  The io thread alone touches it. The first @c first_pooled descriptors read into private cells,
 *  the rest into slots of the listener's RX pool, whose chunks the pool registers.
 */
struct duct_rio_rx {
    RIO_BUFFERID        cells_id, /**< Registration of @c block. */
                        priv_id;  /**< Registration of @c priv, invalid without private cells. */
    RIO_RQ              rq;       /**< Request queue the receives post on, handed over by @c duct_rio_rx_arm. */
    duct_ptr_t(uint8_t) block,    /**< Address cells and control cells of every descriptor. */
                        priv;     /**< Data cells of the private descriptors, @c read_bytes each;
                                      null without private cells. */
    duct_ptr_t(duct_rio_rx_slot_t) slots; /**< The descriptors. */
    duct_ptr_t(unsigned) free_stack; /**< Indices of the descriptors with no receive posted. */
    void               *owner;    /**< The backend's listener context, freed with the ring. */
    duct_listener_t    *listener; /**< Listener a datagram is delivered to. */
    duct_x_slot_pool_t *pool;     /**< The listener's RX pool. */
    unsigned            first_pooled, /**< Index of the first pooled descriptor. */
                        read_bytes,   /**< Bytes one receive reads, the listener's datagram span. */
                        free_count;   /**< Descriptors on @c free_stack. */
    uint32_t            spare_slot;
    bool                closing;  /**< The owner let go: nothing is delivered or re-posted. */
};

/** @brief Register a grown pool chunk as a RIO buffer.
 *  The buffer id is stored in @p cookie.
 *  @param[out] cookie  Buffer id of a successful registration.
 *  @retval rc_ok     The chunk is registered.
 *  @retval rc_again  The system refused the registration.
 */
static duct_result_t s_chunk_up(void *ctx, void *base, size_t bytes, uintptr_t *cookie)
{
    auto rio = (const RIO_EXTENSION_FUNCTION_TABLE *)ctx;
    auto id = rio->RIORegisterBuffer((char *)base, (DWORD)bytes);
    bool ok = duct_rio_buf_ok(id);
    duct_do_if(!ok, return rc_again);
    *cookie = (uintptr_t)id;
    return rc_ok;
}

/** @brief Pool hook: deregister the RIO buffer a retired chunk was registered as. */
static void s_chunk_down(void *ctx, uintptr_t cookie)
{
    auto rio = (const RIO_EXTENSION_FUNCTION_TABLE *)ctx;
    rio->RIODeregisterBuffer((RIO_BUFFERID)cookie);
}

duct_x_slot_hooks_t duct_rio_slot_hooks(const RIO_EXTENSION_FUNCTION_TABLE *rio)
{
    return (duct_x_slot_hooks_t){ .up = s_chunk_up, .down = s_chunk_down, .ctx = (void *)rio };
}

/** @brief RIO span of @p len bytes at @p lead bytes into slot @p idx of @p pool.
 *  The buffer id is the cookie of the slot's chunk, the offset counted from the chunk's base.
 */
static RIO_BUF s_slot_buf(const duct_x_slot_pool_t *pool, uint32_t idx, size_t lead, ULONG len)
{
    return (RIO_BUF){ (RIO_BUFFERID)duct_x_slot_cookie(pool, idx),
                      (ULONG)(duct_x_slot_chunk_off(pool, idx) + lead), len };
}

/** @brief Index of descriptor @p slot in its ring. */
static inline unsigned s_rx_idx(const duct_rio_rx_slot_t *slot)
{
    return (unsigned)(slot - duct_at(slot->ring->slots));
}

/** @brief Address cell of descriptor @p i inside @p ring's registered block. */
static inline struct sockaddr_storage *s_rx_addr(duct_rio_rx_t *ring, unsigned i)
{
    return (struct sockaddr_storage *)(duct_at(ring->block)
                                       + (size_t)i * sizeof(struct sockaddr_storage));
}

/** @brief Bytes of one slot's control cell: the header and room for the
 *  segment-size cmsg. Cells sit ahead of the data cells, which keeps them
 *  aligned for @c WSACMSGHDR whatever size a data cell takes. */
static constexpr size_t s_rx_ctl_cell = RIO_CMSG_BASE_SIZE + sizeof(duct_x_cmsg_dword_t);

/** @brief Control cell @p i inside @p ring's registered block. */
static inline RIO_CMSG_BUFFER *s_rx_ctl(duct_rio_rx_t *ring, unsigned i)
{
    return (RIO_CMSG_BUFFER *)(duct_at(ring->block)
                               + (size_t)duct_len(ring->slots) * sizeof(struct sockaddr_storage)
                               + (size_t)i * s_rx_ctl_cell);
}

/** @brief Segment size reported for descriptor @p i.
 *  @c TotalLength is limited to the control cell, so the walk stays inside it.
 *  @return The segment size. 0 when the read did not coalesce.
 */
static inline size_t s_rx_seg(duct_rio_rx_t *ring, unsigned i)
{
    auto ctl = s_rx_ctl(ring, i);
    size_t len = duct_min((size_t)ctl->TotalLength, s_rx_ctl_cell);
    if (len < RIO_CMSG_BASE_SIZE)
        return 0u;
    return duct_x_gro_seg((WSABUF){ (ULONG)(len - RIO_CMSG_BASE_SIZE),
                                    (char *)ctl + RIO_CMSG_BASE_SIZE });
}

unsigned duct_rio_rx_depth(const duct_rio_rx_t *ring)
{
    return (unsigned)duct_len(ring->slots);
}

void duct_rio_rx_arm(duct_rio_rx_t *ring, RIO_RQ rq)
{
    ring->rq = rq;
}

/** @brief Deregister @p ring's registered buffer and private cells. */
static void s_rx_unregister(const RIO_EXTENSION_FUNCTION_TABLE *rio, duct_rio_rx_t *ring)
{
    if (duct_rio_buf_ok(ring->cells_id))
        rio->RIODeregisterBuffer(ring->cells_id);
    if (duct_rio_buf_ok(ring->priv_id))
        rio->RIODeregisterBuffer(ring->priv_id);
}

/** @brief Return the pool slots of the @p pooled descriptors from @p slots on to @p pool. */
static void s_rx_unpool(duct_x_slot_pool_t *pool, const duct_rio_rx_slot_t *slots, unsigned pooled)
{
    uint32_t buf[64];
    unsigned n = 0u;
    for (unsigned i = 0u; i < pooled; ++i) {
        if (slots[i].pool_idx == treiber_empty)
            continue;
        buf[n++] = slots[i].pool_idx;
        if (n == sizeof buf / sizeof buf[0]) {
            duct_x_slot_release_n(pool, buf, n);
            n = 0u;
        }
    }
    if (n)
        duct_x_slot_release_n(pool, buf, n);
}

duct_rio_rx_t *duct_rio_rx_create(const RIO_EXTENSION_FUNCTION_TABLE *rio,
                                  void *owner, duct_listener_t *listener)
{
    auto pool = listener->rx_slots;
    unsigned span = (unsigned)duct_listener_dgram_span(listener);
    unsigned want = duct_rio_rx_ring_slots(duct_dgram_sock_rcvbuf, span);
    size_t blk_bytes = (size_t)want * (sizeof(struct sockaddr_storage) + s_rx_ctl_cell);
    duct_auto_del auto ring = duct_new(duct_rio_rx_t);
    duct_auto_del auto slots = duct_new(duct_rio_rx_slot_t, want);
    duct_auto_del auto free_stack = duct_new(unsigned, want);
    duct_auto_del auto block = duct_new(uint8_t, blk_bytes);
    duct_do_if(!ring || !slots || !free_stack || !block, return nullptr);
    /* The pooled descriptors take the high indices: the refill pops the free stack from its top,
     * so they post first. A pool that cannot register chunks, or lends fewer slots than asked,
     * leaves the low descriptors on private cells, and at most half the pool goes to the ring. */
    bool shared = pool->range.base && pool->hooks.up;
    unsigned pooled = 0u,
             room = shared ? duct_min(want, (unsigned)duct_len(pool->slots) / 2u) : 0u;
    for (; pooled < room; ++pooled) {
        uint32_t idx = duct_x_slot_acquire(pool);
        duct_do_if(idx == treiber_empty, break);
        duct_at(slots)[want - 1u - pooled].pool_idx = idx;
    }
    unsigned first = want - pooled;
    size_t priv_bytes = (size_t)first * span;
    duct_auto_del auto priv = duct_new(uint8_t, priv_bytes);
    duct_do_if(first && !priv, s_rx_unpool(pool, duct_at(slots) + first, pooled); return nullptr);
    ring->cells_id = rio->RIORegisterBuffer((char *)duct_at(block), (DWORD)blk_bytes);
    if (priv)
        ring->priv_id = rio->RIORegisterBuffer((char *)duct_at(priv), (DWORD)priv_bytes);
    bool registered = duct_rio_buf_ok(ring->cells_id) && (!priv || duct_rio_buf_ok(ring->priv_id));
    duct_do_if(!registered,
        s_rx_unregister(rio, ring);
        s_rx_unpool(pool, duct_at(slots) + first, pooled);
        return nullptr
    );
    for (unsigned i = 0u; i < want; ++i) {
        duct_at(slots)[i].ring = ring;
        if (i < first)
            duct_at(slots)[i].pool_idx = treiber_empty;
        duct_at(free_stack)[i] = i;
    }
    ring->owner = owner;
    ring->listener = listener;
    ring->pool = pool;
    ring->first_pooled = first;
    ring->read_bytes = span;
    ring->free_count = want;
    ring->spare_slot = treiber_empty;
    ring->slots = duct_move(slots);
    ring->free_stack = duct_move(free_stack);
    ring->block = duct_move(block);
    ring->priv = duct_move(priv);
    return duct_move(ring);
}

void duct_rio_rx_destroy(const RIO_EXTENSION_FUNCTION_TABLE *rio, duct_rio_rx_t *ring)
{
    s_rx_unregister(rio, ring);
    if (ring->spare_slot != treiber_empty)
        duct_x_slot_release(ring->pool, ring->spare_slot);
    s_rx_unpool(ring->pool, duct_at(ring->slots) + ring->first_pooled,
                (unsigned)duct_len(ring->slots) - ring->first_pooled);
    duct_del(ring->priv);
    duct_del(ring->block);
    duct_del(ring->slots);
    duct_del(ring->free_stack);
    duct_del(ring);
}

/** @brief Post one @c RIOReceiveEx for descriptor @p i.
 *  The control cell's @c TotalLength is set to 0 before the post. A completion
 *  with no control message then reads as an uncoalesced datagram.
 *  @return true when @c RIOReceiveEx accepts the post.
 */
static bool s_rx_post(const RIO_EXTENSION_FUNCTION_TABLE *rio, duct_rio_rx_t *ring, unsigned i)
{
    auto desc = &duct_at(ring->slots)[i];
    RIO_BUF addr_buf = { ring->cells_id,
        (ULONG)((char *)s_rx_addr(ring, i) - (char *)ring->block),
        sizeof(struct sockaddr_storage) };
    auto ctl = s_rx_ctl(ring, i);
    ctl->TotalLength = 0u;
    RIO_BUF ctl_buf = { ring->cells_id,
        (ULONG)((char *)ctl - (char *)ring->block),
        (ULONG)s_rx_ctl_cell };
    RIO_BUF data_buf = i >= ring->first_pooled
        ? s_slot_buf(ring->pool, desc->pool_idx, ring->pool->payload_off, ring->read_bytes)
        : (RIO_BUF){ ring->priv_id, (ULONG)((size_t)i * ring->read_bytes), ring->read_bytes };
    return rio->RIOReceiveEx(ring->rq, &data_buf, 1u, nullptr, &addr_buf,
        &ctl_buf, nullptr, 0u, desc);
}

/** @brief Post receives from @p ring's free stack.
 *  A descriptor is popped only after @c RIOReceiveEx accepts it. A refusal
 *  leaves the descriptor on the stack for the next refill.
 *  @return The number of descriptors still unposted.
 */
static unsigned s_rx_refill(const RIO_EXTENSION_FUNCTION_TABLE *rio, duct_rio_rx_t *ring)
{
    while (ring->free_count) {
        bool posted = s_rx_post(rio, ring, duct_at(ring->free_stack)[ring->free_count - 1u]);
        duct_do_if(!posted, break);
        --ring->free_count;
    }
    return ring->free_count;
}

bool duct_rio_rx_prime(const RIO_EXTENSION_FUNCTION_TABLE *rio, duct_rio_rx_t *ring)
{
    return s_rx_refill(rio, ring) < duct_len(ring->slots);
}

bool duct_rio_rx_close(const RIO_EXTENSION_FUNCTION_TABLE *rio, duct_rio_rx_t *ring)
{
    ring->closing = true;
    if (ring->free_count != duct_len(ring->slots))
        return false;
    void *owner = ring->owner;
    duct_rio_rx_destroy(rio, ring);
    duct_del(owner);
    return true;
}

void duct_rio_rx_dispatch(const RIO_EXTENSION_FUNCTION_TABLE *rio,
                          duct_rio_rx_slot_t *slot, LONG status, ULONG bytes)
{
    auto ring = slot->ring;
    unsigned i = s_rx_idx(slot);
    if (!ring->closing)
        switch (status) {
        case 0: {
            auto peer = duct_io_peer_from_sockaddr((const struct sockaddr *)s_rx_addr(ring, i));
            if (i < ring->first_pooled) {
                duct_io_on_dgram(ring->listener, &peer,
                                 &(duct_view_u8){ duct_at(ring->priv)
                                                      + (size_t)i * ring->read_bytes, bytes },
                                 (uint32_t)s_rx_seg(ring, i));
                break;
            }
            if (ring->spare_slot == treiber_empty)
                ring->spare_slot = duct_x_slot_acquire(ring->pool);
            bool lent = duct_io_on_dgram_slot(ring->listener, &peer, slot->pool_idx, bytes,
                                              (uint32_t)s_rx_seg(ring, i),
                                              ring->spare_slot != treiber_empty);
            if (lent) {
                slot->pool_idx = ring->spare_slot;
                ring->spare_slot = treiber_empty;
            }
            break;
        }
        default:
            duct_dbg_errf("RIO status %ld", (long)status);
            break;
        }
    duct_at(ring->free_stack)[ring->free_count++] = i;
    if (ring->closing) {
        duct_discard duct_rio_rx_close(rio, ring);
        return;
    }
    duct_discard s_rx_refill(rio, ring);
}

typedef struct duct_rio_tx duct_rio_tx_t;

/* One send in flight on a listener's RIO request queue. */
struct duct_rio_tx_op {
    duct_rio_tx_t *tx;
    duct_span_t    span;       /* Pinned zero-copy span when active; zeroed for cold/empty. */
    uint64_t       handle;     /* Origin conn handle word for settle gate + done_delta. */
    uint32_t       slot;       /* Cold staging slot index, or treiber_empty. */
    uint32_t       done_delta; /* fl_send_done count transferred out of the TX entry. */
};

static_assert(alignof(duct_rio_tx_op_t) > duct_rio_ctx_send_bit,
    "a send's context must leave duct_rio_ctx_send_bit free to tag");

/* Per-listener RIO send state owned by the IO thread until the last in-flight op settles. */
struct duct_rio_tx {
    RIO_RQ                              rq;
    const RIO_EXTENSION_FUNCTION_TABLE *rio;
    duct_listener_t                    *listener; /* nullptr once closing */
    duct_ptr_t(struct sockaddr_storage) addrs;    /* Pre-registered peer address slots, one per op. */
    RIO_BUFFERID                        addr_id;
    duct_x_slot_pool_t                  cold;     /* Fallback registered pool for unregistered/static/preparse sends. */
    duct_ptr_t(duct_rio_tx_op_t)        ops;
    duct_ptr_t(unsigned)                free_stack;
    unsigned                            free_count,
                                        inflight;
};

/* Callback context passed through duct_io_dgram_send_drain. */
typedef struct {
    const RIO_EXTENSION_FUNCTION_TABLE *rio;
    duct_rio_tx_t                      *tx;
} tx_post_t;

/* Release cold staging pool, registered address buffer and send descriptor arrays. */
static void s_tx_release(duct_rio_tx_t *tx)
{
    duct_x_slot_pool_free(&tx->cold);
    if (duct_rio_buf_ok(tx->addr_id))
        tx->rio->RIODeregisterBuffer(tx->addr_id);
    duct_del(tx->addrs);
    duct_del(tx->ops);
    duct_del(tx->free_stack);
    duct_del(tx);
}

bool duct_rio_tx_create(const RIO_EXTENSION_FUNCTION_TABLE *rio, duct_listener_t *listener)
{
    duct_auto_del auto tx = duct_new(duct_rio_tx_t);
    duct_auto_del auto addrs = duct_new(struct sockaddr_storage, duct_rio_tx_depth);
    duct_auto_del auto ops = duct_new(duct_rio_tx_op_t, duct_rio_tx_depth);
    duct_auto_del auto free_stack = duct_new(unsigned, duct_rio_tx_depth);
    duct_do_if(!tx || !addrs || !ops || !free_stack, return false);

    RIO_BUFFERID addr_id = rio->RIORegisterBuffer(
        (char *)duct_at(addrs), (DWORD)(duct_rio_tx_depth * sizeof(struct sockaddr_storage)));
    duct_do_if(!duct_rio_buf_ok(addr_id), return false);

    size_t resp_max = 0u;
    if (listener->box)
        for (unsigned i = 0u; i < listener->box->n; ++i) {
            auto proto = listener->box->protos[i];
            if (proto)
                resp_max = duct_max(resp_max, duct_proto_cfg_of(proto)->max_response);
        }
    uint32_t cold_cap = (uint32_t)duct_min(
        resp_max ? duct_max(resp_max, (size_t)kbytes(2u)) : (size_t)duct_udp4_payload_max,
        (size_t)duct_udp4_payload_max);
    uint32_t slot_bytes = (uint32_t)duct_align_up(
        duct_x_slot_span_bytes(0u, 0u, cold_cap), duct_cacheline_size);
    if (!duct_x_slot_pool_init(&tx->cold, duct_rio_tx_depth, slot_bytes,
                               0u, 0u, 4u, duct_rio_slot_hooks(rio))) {
        duct_x_slot_pool_free(&tx->cold);
        rio->RIODeregisterBuffer(addr_id);
        return false;
    }
    duct_x_slot_pool_engage(&tx->cold);

    for (unsigned i = 0u; i < duct_rio_tx_depth; ++i)
        duct_at(free_stack)[i] = i;
    tx->rio = rio;
    tx->listener = listener;
    tx->addrs = duct_move(addrs);
    tx->addr_id = addr_id;
    tx->free_count = duct_rio_tx_depth;
    tx->ops = duct_move(ops);
    tx->free_stack = duct_move(free_stack);
    listener->dgram_tx_reg = duct_move(tx);
    return true;
}

void duct_rio_tx_arm(duct_listener_t *listener, RIO_RQ rq)
{
    ((duct_rio_tx_t *)listener->dgram_tx_reg)->rq = rq;
}

void duct_rio_tx_free(duct_listener_t *listener)
{
    auto tx = (duct_rio_tx_t *)listener->dgram_tx_reg;
    listener->dgram_tx_reg = nullptr;
    tx->listener = nullptr;
    if (!tx->inflight)
        s_tx_release(tx);
}

/* Resolve a zero-copy span pointing into a RIO-registered substrate (conn OLB rx block,
 * engaged rx_slot pool chunk, or a static span inside a conn block) into a single
 * RIO_BUF slice; returns false for cold copy. */
static bool s_rio_span_buf(const duct_span_t *span, RIO_BUF *out)
{
    uint32_t blen = duct_span_len(span);
    switch (duct_span_kind_of(span)) {
    case span_rx: {
        auto conn = (const duct_conn_t *)duct_span_base(span);
        auto id = (RIO_BUFFERID)duct_conn_mem_cookie(conn);
        duct_do_if(!duct_rio_buf_ok(id), return false);
        *out = (RIO_BUF){
            .BufferId = id,
            .Offset = (ULONG)(duct_conn_page0() + duct_span_off(span)),
            .Length = blen,
        };
        return true;
    }
    case span_ptr: {
        void *base = duct_span_base(span);
        duct_do_if(!duct_x_slot_obj_is(base), return false);
        auto pool = duct_x_slot_pool_of(base);
        duct_do_if(!pool->hooks.up, return false);
        uint32_t idx = duct_x_slot_index(pool, base);
        auto id = (RIO_BUFFERID)duct_x_slot_cookie(pool, idx);
        duct_do_if(!duct_rio_buf_ok(id), return false);
        size_t slot_off = (size_t)((const uint8_t *)base - duct_x_slot_data(pool, idx))
                        + duct_span_off(span);
        *out = (RIO_BUF){
            .BufferId = id,
            .Offset = (ULONG)(duct_x_slot_chunk_off(pool, idx) + slot_off),
            .Length = blen,
        };
        return true;
    }
    default: {
        duct_do_if(duct_span_kind_of(span) != span_static, return false);
        auto base = (const uint8_t *)duct_span_base(span);
        auto conn = duct_conn_block_of(base);
        duct_do_if(!conn, return false);
        auto id = (RIO_BUFFERID)duct_conn_mem_cookie(conn);
        duct_do_if(!duct_rio_buf_ok(id), return false);
        *out = (RIO_BUF){
            .BufferId = id,
            .Offset = (ULONG)((uintptr_t)base - (uintptr_t)conn + duct_span_off(span)),
            .Length = blen,
        };
        return true;
    }
    }
}

static void s_rio_op_drop(duct_rio_tx_t *tx, duct_rio_tx_op_t *op)
{
    if (op->slot != treiber_empty)
        duct_x_slot_release(&tx->cold, op->slot);
    else if (op->span.tagged_base)
        duct_span_payload_drop(&op->span);
}

/* Format peer address into pre-registered slot @p op_idx and issue RIOSendEx. */
static bool s_rio_post_send(const RIO_EXTENSION_FUNCTION_TABLE *rio, duct_rio_tx_t *tx,
                            unsigned op_idx, const duct_peer_t *peer, RIO_BUF data_buf)
{
    duct_discard duct_io_sockaddr_from_peer(peer, &duct_at(tx->addrs)[op_idx]);
    RIO_BUF addr_buf = {
        .BufferId = tx->addr_id,
        .Offset = (ULONG)(op_idx * sizeof(struct sockaddr_storage)),
        .Length = sizeof(struct sockaddr_storage),
    };
    auto op = &duct_at(tx->ops)[op_idx];
    if (!rio->RIOSendEx(tx->rq, &data_buf, 1u, nullptr, &addr_buf,
                        nullptr, nullptr, 0u, duct_rio_ctx_send(op)))
        return false;
    --tx->free_count;
    ++tx->inflight;
    return true;
}

/* Post one outbox descriptor entry over RIOSendEx (zero-copy when registered, cold slot otherwise);
 * returns 0 only when TX descriptors are exhausted so the entry stays queued. */
static unsigned s_tx_post(void *arg, const duct_dgram_tx_entry_t *const *entries,
                          [[maybe_unused]] unsigned n)
{
    assert(n == 1u);
    auto entry = entries[0];
    auto post = (tx_post_t *)arg;
    auto tx = post->tx;
    duct_do_if(!tx->free_count, return 0u);

    duct_span_t span;
    memcpy(&span, entry->desc + dgram_tx_desc_half, sizeof span);
    uint32_t hlen = duct_span_hdr_len(&span);
    uint32_t blen = duct_span_len(&span);
    uint32_t dd = duct_span_done_delta(&span);
    uint32_t total = hlen + blen;

    RIO_BUF data_buf;
    uint32_t cold_slot = treiber_empty;
    if (hlen == 0u && blen > 0u && s_rio_span_buf(&span, &data_buf)) {
        /* Hot registered zero-copy path: span stays pinned until completion. */
    } else if (total == 0u) {
        data_buf = (RIO_BUF){ .BufferId = tx->addr_id, .Offset = 0u, .Length = 0u };
        duct_span_payload_drop(&span);
        span = (duct_span_t){};
    } else {
        cold_slot = total <= duct_x_slot_cap(&tx->cold)
                  ? duct_x_slot_acquire(&tx->cold) : treiber_empty;
        if (cold_slot == treiber_empty) {
            duct_span_payload_drop(&span);
            duct_io_dgram_tx_settle(entry->handle, dd);
            return 1u;
        }
        uint8_t *dst = duct_x_slot_payload(&tx->cold, cold_slot);
        if (hlen)
            memcpy(dst, entry->desc, hlen);
        if (blen)
            memcpy(dst + hlen, duct_span_body(&span).data, blen);
        duct_span_payload_drop(&span);
        span = (duct_span_t){};
        data_buf = s_slot_buf(&tx->cold, cold_slot, tx->cold.payload_off, total);
    }

    unsigned op_idx = duct_at(tx->free_stack)[tx->free_count - 1u];
    auto op = &duct_at(tx->ops)[op_idx];
    *op = (duct_rio_tx_op_t){
        .tx = tx,
        .span = span,
        .handle = entry->handle,
        .slot = cold_slot,
        .done_delta = dd,
    };
    if (!s_rio_post_send(post->rio, tx, op_idx, &entry->peer, data_buf)) {
        s_rio_op_drop(tx, op);
        duct_io_dgram_tx_settle(entry->handle, dd);
    }
    return 1u;
}

void duct_rio_tx_drain(const RIO_EXTENSION_FUNCTION_TABLE *rio, duct_listener_t *listener)
{
    tx_post_t post = { .rio = rio, .tx = (duct_rio_tx_t *)listener->dgram_tx_reg };
    duct_io_dgram_send_drain(listener, s_tx_post, &post, 1u);
}

bool duct_rio_tx_send(const duct_listener_t *listener, const duct_peer_t *peer, duct_view_u8 payload)
{
    auto tx = (duct_rio_tx_t *)listener->dgram_tx_reg;
    duct_do_if(!tx || !tx->listener || !tx->free_count, return false);
    duct_do_if(payload.size > duct_x_slot_cap(&tx->cold), return false);
    uint32_t cold_slot = duct_x_slot_acquire(&tx->cold);
    duct_do_if(cold_slot == treiber_empty, return false);

    if (payload.size)
        memcpy(duct_x_slot_payload(&tx->cold, cold_slot), payload.data, payload.size);
    RIO_BUF data_buf = payload.size
        ? s_slot_buf(&tx->cold, cold_slot, tx->cold.payload_off, (ULONG)payload.size)
        : (RIO_BUF){ .BufferId = tx->addr_id, .Offset = 0u, .Length = 0u };
    unsigned op_idx = duct_at(tx->free_stack)[tx->free_count - 1u];
    duct_at(tx->ops)[op_idx] = (duct_rio_tx_op_t){ .tx = tx, .slot = cold_slot };
    if (!s_rio_post_send(tx->rio, tx, op_idx, peer, data_buf)) {
        duct_x_slot_release(&tx->cold, cold_slot);
        return false;
    }
    return true;
}

/* Retire one completed TX op, release its cold slot or zero-copy span pin, advance
 * done/gate state, and return the live owning listener (or nullptr when closing). */
static duct_listener_t *s_tx_settle(duct_rio_tx_op_t *op)
{
    auto tx = op->tx;
    uint64_t hw = op->handle;
    uint32_t dd = op->done_delta;
    s_rio_op_drop(tx, op);
    duct_at(tx->free_stack)[tx->free_count++] = (unsigned)(op - duct_at(tx->ops));
    duct_io_dgram_tx_settle(hw, dd);
    auto listener = tx->listener;
    if (--tx->inflight == 0u && !listener)
        s_tx_release(tx);
    return listener;
}

void duct_rio_tx_complete(const RIO_EXTENSION_FUNCTION_TABLE *rio, duct_rio_tx_op_t *op)
{
    auto listener = s_tx_settle(op);
    if (listener)
        duct_rio_tx_drain(rio, listener);
}

/* Both loops below batch, and a completion they hand on can free the ring or
 * pool it belongs to. That stays safe because a slot is returned when its
 * completion is processed, never when it is dequeued: a later entry of the
 * same batch for that same ring or pool means a slot is still out, so the
 * free cannot have happened ahead of it. Returning a slot at dequeue time
 * turns either batch into a use-after-free. RIODequeueCompletion signals
 * failure as RIO_CORRUPT_CQ, ULONG_MAX, in the count itself, so each loop
 * bounds that count by the array's own size before indexing with it. */
void duct_rio_cq_drain(const RIO_EXTENSION_FUNCTION_TABLE *rio, RIO_CQ cq)
{
    RIORESULT results[duct_rio_cq_batch];
    ULONG n;
    while ((n = rio->RIODequeueCompletion(cq, results, duct_rio_cq_batch)) > 0u
           && n <= duct_rio_cq_batch)
        for (ULONG i = 0u; i < n; ++i) {
            auto ctx = results[i].RequestContext;
            if (duct_rio_ctx_is_send(ctx)) {
                duct_rio_tx_complete(rio, (duct_rio_tx_op_t *)duct_rio_ctx_slot(ctx));
                continue;
            }
            duct_rio_rx_dispatch(rio, (duct_rio_rx_slot_t *)duct_rio_ctx_slot(ctx),
                                 results[i].Status, results[i].BytesTransferred);
        }
    rio->RIONotify(cq);
}

void duct_rio_cq_flush(const RIO_EXTENSION_FUNCTION_TABLE *rio, RIO_CQ cq)
{
    RIORESULT results[duct_rio_cq_batch];
    ULONG n;
    while ((n = rio->RIODequeueCompletion(cq, results, duct_rio_cq_batch)) > 0u
           && n <= duct_rio_cq_batch)
        for (ULONG i = 0u; i < n; ++i) {
            auto ctx = results[i].RequestContext;
            if (duct_rio_ctx_is_send(ctx)) {
                duct_discard s_tx_settle((duct_rio_tx_op_t *)duct_rio_ctx_slot(ctx));
                continue;
            }
            duct_rio_rx_dispatch(rio, (duct_rio_rx_slot_t *)duct_rio_ctx_slot(ctx),
                                 results[i].Status, results[i].BytesTransferred);
        }
    rio->RIONotify(cq);
}

RIO_CQ duct_rio_cq_create(const RIO_EXTENSION_FUNCTION_TABLE *rio,
                          PRIO_NOTIFICATION_COMPLETION notify,
                          DWORD *cq_depth, DWORD *cq_used)
{
    RIO_CQ cq = rio->RIOCreateCompletionQueue(duct_rio_cq_depth, notify);
    if (cq) {
        rio->RIONotify(cq);
        *cq_depth = duct_rio_cq_depth;
        *cq_used = 0u;
    }
    return cq;
}

void duct_rio_cq_close(const RIO_EXTENSION_FUNCTION_TABLE *rio, RIO_CQ cq)
{
    rio->RIOCloseCompletionQueue(cq);
}

bool duct_rio_cq_ensure(const RIO_EXTENSION_FUNCTION_TABLE *rio, RIO_CQ cq,
                        DWORD *cq_depth, DWORD *cq_used, DWORD need)
{
    DWORD required = *cq_used + need;
    if (required > *cq_depth) {
        BOOL ok = rio->RIOResizeCompletionQueue(cq, required);
        duct_do_if(!ok, return false);
        *cq_depth = required;
    }
    *cq_used = required;
    return true;
}
