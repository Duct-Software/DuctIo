/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_worker.c
 *  @brief Worker: WFQ drain, defer retry, timers, declarative dispatch.
 *
 *  The protocol's on_frame/on_dgram callback runs with a duct_response_t
 *  out-parameter; s_commit_response does the TX path (route, stage,
 *  publish, release, io wake), and s_ctl_apply applies the declarative
 *  side effects (stream fin/reset, open leg, timer start/cancel, RX
 *  pause/resume, close). Session lifecycle composition and
 *  on_session_open/on_session_close firing live in the session TU; this
 *  file binds conns and tears io legs down.
 *
 *  Frame dispatch covers both a plain wire's RX ring span
 *  (s_dispatch_frame) and a sealed wire's decrypted cleartext
 *  (s_dispatch_sealed_frame); a multiplexed protocol's stream handler runs
 *  as a stackless async or stackful coroutine through the worker's own
 *  coop scheduler. Transient TX backpressure across every retry class
 *  (emit, frame, timer, fin) parks on one unified retry list, drained
 *  each cycle by s_retry_drain.
 */

#include "duct_worker.h"
#include "duct_build_config.h"
#include "duct_conn_block.h"
#include "duct_session_block.h"
#include "duct_block_pool.h"
#include "duct_log.h"
#include "duct_relay.h"
#include "duct_dgram_out.h"
#include "duct_protocol.h"
#include "duct_proto.h"
#include "duct_session.h"
#include "duct_stats.h"
#include "duct_span.h"
#include "duct_vmq.h"
#include "duct_vnet.h"
#include "duct_wfq.h"
#include "duct_timer.h"
#include "duct_bits.h"
#include "duct_core.h"
#include "duct_hash.h"
#include "duct_join.h"
#include "duct_coro.h"
#include "duct_stream_ctx.h"
#include "duct_dgram_rec.h"
#include "duct_x_slot.h"
#include "duct_ticks.h"
#include "duct_olb_rx.h"
#include "duct_olb_tx.h"
#include "duct_wire_codec.h"
#include "duct_wire_tx.h"
#include "duct_tls.h"
#if DUCT_RUNTIME_STATS
#include "duct_runtime_stats.h"
#endif

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>


/** @brief Sentinel for the ticket parameter of @c s_commit_response: take a
 *  fresh ticket from the target OLB.
 *  Reaching UINT32_MAX takes 2^32 commits on one OLB.
 */
static constexpr uint32_t duct_tx_ticket_fresh = UINT32_MAX;

/** @brief Advance a tx_seq counter, skipping @c duct_tx_ticket_fresh so the
 *  sentinel never collides with a real ticket after a wrap. */
static inline uint32_t s_tx_seq_advance(uint32_t v)
{
    return v + 1u == duct_tx_ticket_fresh ? v + 2u : v + 1u;
}

/** @brief One conn's commit-ticket counters, wherever its xport keeps them. */
typedef struct { uint32_t *next,
                          *serve; } tx_seq_ref_t;

/** @brief Resolve @p conn's ticket counters: its TX OLB's pair when it has
 *  one, @c duct_conn_t::tx_seq when it has no OLB at all.
 *  Both members are null together, which is the answer for an OLB xport whose
 *  buffer is not wired up yet — @ref duct_conn_setup fills it, and it never
 *  runs for @c x_inter or @c x_udp_shared.
 */
static inline tx_seq_ref_t s_tx_seq_of(duct_conn_t *conn)
{
    if (!duct_conn_has_olb(conn))
        return (tx_seq_ref_t){ &duct_conn_tx_seq(conn)->next,
                               &duct_conn_tx_seq(conn)->serve };
    auto tx = duct_conn_tx_olb(conn);
    duct_do_if(!tx, return (tx_seq_ref_t){});
    return (tx_seq_ref_t){ &tx->tx_seq_next, &tx->tx_seq_serve };
}

/** @brief Claim @p seq's next commit ticket, or re-present @p *ticket from an
 *  earlier blocked attempt.
 *
 *  @return false while an older ticket has not published yet: the caller must
 *  not stage, and must carry @p *ticket into its own retry. Order, not space —
 *  a false here says nothing about how much room is free.
 */
duct_nonnull(2) static inline bool
s_tx_ticket_take(tx_seq_ref_t seq, uint32_t *ticket)
{
    if (*ticket == duct_tx_ticket_fresh) {
        *ticket = *seq.next;
        *seq.next = s_tx_seq_advance(*seq.next);
    }
    return *ticket == *seq.serve;
}

/** @brief Let the ticket behind the one just resolved through. Exactly one
 *  call per @ref s_tx_ticket_take that reached a definitive outcome; a still-
 *  blocked attempt leaves its ticket outstanding for the retry instead.
 */
static inline void s_tx_ticket_resolve(tx_seq_ref_t seq)
{
    *seq.serve = s_tx_seq_advance(*seq.serve);
}

/** @brief Resolve @p ticket on @p conn in its turn, for an output that stages
 *  nothing.
 *  @return false while an older ticket of @p conn waits; true once this one
 *  resolved, and for a gone @p conn or one without counters. */
static bool s_tx_ticket_pass(duct_conn_t *conn, uint32_t ticket)
{
    auto seq = conn ? s_tx_seq_of(conn) : (tx_seq_ref_t){};
    if (seq.serve && *seq.serve != ticket)
        return false;
    if (seq.serve)
        s_tx_ticket_resolve(seq);
    return true;
}

static bool s_hold_adopt(const duct_session_t *s, duct_tx_hold_t *h, const duct_conn_t *owner);

/** @brief Test whether @p ticket on @p leg is still ahead of the leg's serve counter.
 *  A leg that is gone, or no longer one of @p s's, reads as served.
 */
static bool s_tx_pending(const duct_session_t *s, duct_handle_t leg, uint32_t ticket)
{
    auto handle = (duct_conn_handle_t){ .word = leg };
    auto conn = s && duct_session_conn_id_by_handle(s, handle) < duct_session_max_legs
              ? duct_conn_by_handle(handle) : nullptr;
    auto seq = conn ? s_tx_seq_of(conn) : (tx_seq_ref_t){};
    return seq.serve && (int32_t)(*seq.serve - ticket) <= 0;
}

/** @brief Test whether the parked output @p h names still waits for its turn.
 *  It waits while its leg, still one of @p s's, has not served its ticket; a
 *  published or abandoned ticket and a leg gone or detached clear @p h. A
 *  detached leg is never read: the conn-lost consume detaches it before the
 *  retire confirm that hands its rings to io's teardown. When @p h clears and
 *  @p owner, the conn whose dispatch @p h belongs to and null for the session's
 *  timer hold, is set, a parked answer of that dispatch still waiting takes
 *  @p h over: the hold stands until the last of them is served, on whichever
 *  leg it parked. */
static bool s_tx_held(const duct_session_t *s, duct_tx_hold_t *h, const duct_conn_t *owner)
{
    if (h->leg == handle_null)
        return false;
    if (s_tx_pending(s, h->leg, h->ticket))
        return true;
    h->leg = handle_null;
    return owner && s_hold_adopt(s, h, owner);
}

/** @brief Resolve the hold @p conn's inbound waits on: its RX ring's, or its
 *  inter lane's on a conn without a ring. */
static duct_tx_hold_t *s_conn_tx_hold(const duct_conn_t *conn)
{
    static_assert(sizeof(duct_tx_hold_t) == vmq_hold_bytes,
                  "the lane's parking slot holds the conn layer's hold word");
    auto rx = duct_conn_rx_olb(conn);
    if (rx)
        return &rx->tx_hold;
    auto lane = duct_conn_lane(conn);
    assert(lane);
    return (duct_tx_hold_t *)(void *)&duct_mpsc_ctrl(lane, 0u)->tx_hold;
}

/** @brief Unbounded drain quota sentinel. */
static constexpr size_t   wfq_quota_none          = SIZE_MAX;
static constexpr unsigned worker_ext_drain_quota  = 16u;
static constexpr unsigned worker_log_lines_quota  = 256u;
static constexpr size_t   egress_lane_cap = kbytes(256u);

/** @brief Fraction of the key lifetime each arm pulls its fire forward within. */
static constexpr unsigned rekey_spread_div = 4u;

/** @brief Internal result of a synchronous response commit. */
typedef enum duct_commit_rc : uint8_t {
    commit_ok,      /**< Handed off for delivery -- staged, reserved, or
                      *  sent; never wire-confirmed. */
    commit_closed,
    commit_invalid,
    commit_internal,
} duct_commit_rc_t;

/** @brief Handler coroutine step outcome, runtime-agnostic: async_yield /
 *  coro_state_suspended -> emit, async_wait / coro_state_waiting -> wait, async_done /
 *  coro_state_done -> done.
 */
typedef enum duct_handler_event : uint8_t {
    handler_event_emit,
    handler_event_wait,
    handler_event_done,
} duct_handler_event_t;

/** @brief What the runtime-specific caller must do with the coroutine next. */
typedef enum duct_handler_outcome : uint8_t {
    handler_outcome_run,
    handler_outcome_park,
    handler_outcome_release,
    /** Commit hit transient TX backpressure; context is queued in the worker
     *  retry list (@ref s_retry_emit_save), with subsequent dispatch handled
     *  by @ref s_retry_drain.
     */
    handler_outcome_retry,
} duct_handler_outcome_t;

#ifndef DUCT_BITMAP_WORDS
#define DUCT_BITMAP_WORDS ((duct_max_conns + 63u) / 64u)
#endif

typedef struct retry_node retry_node_t;

/** @brief The worker's defer FIFO with its conn mask.
 *  The queue holds @c batch_defer_node_t copies alone; @c mask carries a
 *  bit per conn index with a node queued, so a conn's teardown finds its
 *  deferred batches without walking the queue.
 */
typedef struct duct_deferred_queue {
    duct_msg_queue_t    q;
    uint64_t _Atomic    mask[DUCT_BITMAP_WORDS];
} duct_deferred_queue_t;

/** @brief Payload byte floor under which an outbound record copies its
 *  source instead of pinning it: the share/pin RMW pair costs more than
 *  staging a sub-MTU frame, and control datagrams live under it (§2.2's
 *  knob). Static and already-owned sources reference regardless — they pin
 *  with nothing at all or ride a share the send's own release path already
 *  owed. */
static constexpr uint32_t duct_tx_span_threshold = 128u;

/** @brief One @c x_udp_shared send this drain pass has staged but not yet
 *  handed to the kernel: the payload as one @c duct_span_t reference
 *  (§2.4's batch entry shape — inline wire header plus span), pinned at
 *  append and unpinned at whichever point resolves this entry (send,
 *  lane-copy, retry-save, or terminal drop) — see @ref s_worker_dgram_flush.
 *  A @c span_ptr entry's base is a whole @c duct_new-style block (heap,
 *  ct chunk or x_slot object) so its single duct_del drops the share the
 *  pin took; a @c span_rx entry's pin rides the inbound conn's refs unit.
 *  @c handle is re-resolved at flush time; callback state for
 *  @ref s_fire_send_done is copied into this entry to outlive transient
 *  handler context.
 */
typedef struct {
    duct_conn_handle_t handle;
    duct_peer_t        peer;
    duct_peer_t        local;
    duct_span_t        span;
    uint8_t            hdr[wire_tx_hdr_max];
    uint8_t            hdr_len;
    bool               send_done;
} duct_worker_dgram_batch_entry_t;

/** @brief One worker drain pass's @c x_udp_shared batching state -- the
 *  entry array is allocated once per worker thread (@c s_run_loop),
 *  sized to @c duct_async_cycle_quota, the ceiling on how many responses
 *  one @c duct_coop_cycle call can produce. The kick array has the same size, and @c n and
 *  @c kick_n stay under it. This struct only borrows those arrays and is
 *  handed to @c s_commit_response's @c x_udp_shared case through @ref
 *  duct_worker_t::dgram_pass, reset per pass. Entry payloads ride their
 *  spans; this struct carries no byte storage of its own.
 */
typedef struct {
    duct_worker_dgram_batch_entry_t *entries;
    uint32_t                        n;
    uint64_t                        first_ns; /**< Monotonic stamp of the entry
                                     *  that opened this batch; the latency
                                     *  budget runs from it. Meaningless while
                                     *  @c n is zero. */
    duct_listener_t                 *listener; /**< This batch's listener;
                                     *  nullptr when empty. A commit for a
                                     *  different listener flushes first --
                                     *  one send-batch call targets exactly
                                     *  one socket. */
    duct_listener_t                 **kick_listeners; /**< Distinct listeners
                                     *  using lane reservations during this
                                     *  pass, batched for notification at
                                     *  flush. */
    uint32_t                        kick_n;
} dgram_pass_t;

/** @brief This worker's train of TCP segments or UDP datagrams bound for one vnet tun leg.
 *  No pass ends with a train open; @c gro.segs of 0 marks it empty. Each payload
 *  span rides a block the train holds a @c duct_share reference on until the
 *  write — the sealed packet's own decrypt block where the payload lies in
 *  one, a private copy otherwise. */
typedef struct {
    duct_conn_handle_t conn; /**< Leg the train is bound for; a handle, so a leg
                               *  gone by the flush resolves to nothing. */
    duct_vnet_gro_t    gro;  /**< Segments merged so far. */
    void              *blocks[duct_vnet_gro_span_max]; /**< Block behind each
                               *  payload span of @c gro, by span, held by the
                               *  train's own share. The span of a payload the
                               *  copy's allocation could not serve has none:
                               *  nullptr, its train written at once. */
    uint64_t           done_pending; /**< Settled fl_send_done delta held on this train. */
} vnet_train_t;

/** @brief This worker's train of frames staged, unpublished, on one
 *  @c x_udp_peer or @c x_tcp leg's TX ring.
 *  No frame batch or inter lane drain ends with a train open, and a commit
 *  outside them sends its frame at once. */
typedef struct {
    duct_conn_handle_t conn;     /**< Leg the frames are bound for; a handle,
                                   *  so a leg gone by the flush resolves to
                                   *  nothing. */
    uint32_t           frames;   /**< Frames staged since the train opened;
                                   *  0 marks it empty. */
    bool               more;     /**< More frames of the dispatch in flight
                                   *  still to come after the current one. Set
                                   *  per frame of a frame batch and across an
                                   *  inter lane drain, each of which flushes
                                   *  the train when it ends. */
    uint64_t           first_ns; /**< Tick stamp of the train's opening, which
                                   *  @c duct_dgram_batch_wait_ns runs from. */
} tx_train_t;

/** @brief State of one worker thread.
 *  The leading group holds the fields producer threads write: the wake
 *  latch, the control stack, the WFQ waiter bits and the inter-lane arm
 *  bitmap with its count. It fills whole cache lines, so a producer's write
 *  never invalidates a field only this worker writes. The fields behind it
 *  are written by this worker, set at init, or set once at start or stop.
 *  The worker array is allocated with @c duct_new, which honours the line
 *  alignment of the struct.
 */
typedef struct duct_worker {
    duct_cacheline_struct(
        /* A declaration of its own: the group's alignas aligns every declarator
         * of the first declaration to a line. */
        uint32_t _Atomic        wake_latch;    /**< Wake flag of this worker's park.
                                                 *  A producer exchanges it to 1 and
                                                 *  wakes the futex when it read 0.
                                                 *  The worker clears it ahead of its
                                                 *  last re-check and waits on it
                                                 *  while it reads 0. */
        uint32_t _Atomic        retry_epoch;   /**< Lap counter of the retry list.
                                                 *  Each TX-room wake through
                                                 *  @c duct_worker_wake_id adds 1, as
                                                 *  does a retry pass that resolved a
                                                 *  node; @c s_retry_drain attempts
                                                 *  every parked node once per value. */
        duct_msg_stack_t        ctrl_stack;    /**< Control messages posted by any
                                                 *  thread through
                                                 *  @c duct_worker_post_ctrl. The
                                                 *  worker detaches the whole stack
                                                 *  in its drain. */
        duct_wfq_io_waiters_t   wfq_io_waiters; /**< Bit per io thread waiting for room
                                                 *  in this worker's WFQ lanes.
                                                 *  @c s_drain_kick_io_waiters takes
                                                 *  the word and wakes each io thread
                                                 *  whose bit it held. */
    );
    duct_cacheline_struct(
        uint64_t _Atomic        inter_summary[(DUCT_BITMAP_WORDS + bits_index_mask) >> bits_word_shift];
    );
    duct_cacheline_struct(
        uint64_t _Atomic        inter_armed[DUCT_BITMAP_WORDS]; /**< Bit per conn
                                                 *  index with an unconsumed
                                                 *  inter_lane push. Producers arm it
                                                 *  through @c duct_worker_inter_arm,
                                                 *  and this worker's drain grabs
                                                 *  every word, dropping the bit of a
                                                 *  conn not bound to it. */
    );
    duct_cacheline_struct(
        uint64_t _Atomic        done_summary[(DUCT_BITMAP_WORDS + bits_index_mask) >> bits_word_shift];
    );
    duct_cacheline_struct(
        uint64_t _Atomic        done_armed[DUCT_BITMAP_WORDS];
    );
    duct_timers_t           timers;
    duct_deferred_queue_t   defer_q;
    duct_vmq_mpsc_t        *host_egress; /**< Host-bridge egress, this worker's
                                    * alone to produce on; null without a
                                    * bridge. */
    duct_msg_queue_t       ext_pending;
    duct_coop_t     coop;
    /** Unified TX-backpressure retry queue (emit/frame/timer/fin/dgram/engine), FIFO —
     *  see retry_node_t and s_retry_drain. retry_tail is nullptr
     *  exactly when retry_head is.
     */
    retry_node_t         *retry_head,
                           *retry_tail;
    /** @brief The worker's dead sessions awaiting their grace ticks; the
     *  owner alone pushes and drains, so the links are plain. */
    duct_session_t       *reclaim_head;
    /** @brief This worker's private sweep cursor for the session block pool. */
    duct_sweep_cursor_t    sess_sweep;
    /** @brief Runtime-wide WFQ; this worker drains its assigned lanes. */
    duct_vmq_mpsc_t        *wfq;
    unsigned                worker_id;
    unsigned                n_workers;
    unsigned                n_io;
    int                     cpu;           /**< Logical cpu this worker placed
                                             *  itself on, -1 unpinned. Written
                                             *  once ahead of the release store
                                             *  of @c started, which
                                             *  @ref duct_engine_thread_cpu
                                             *  relies on. */
    duct_spin_state_t       spin;
    uint64_t                pass_ns;       /**< Monotonic reading taken at the top of
                                             *  this worker's current loop pass,
                                             *  nanoseconds. It does not move inside the
                                             *  pass, so the idle stamps and the idle
                                             *  expiries of one pass read one value. */
    bool                    spinning;      /**< Spin decision of the last idle pass;
                                             *  its changes feed busy_enter/exit. */
    bool _Atomic            shutdown;
    unsigned _Atomic        started;
    duct_x_slot_pool_t      ct_chunks; /**< Cleartext chunks of the sealed
                               *  codecs this worker builds, one per conn,
                               *  sized by the wire-declared ct_buf_max
                               *  ceiling. Built by its first sealed codec,
                               *  freed with the worker. */
    bool                    ct_chunks_live;
    /** @brief This worker's @c x_udp_shared batching state, null outside its
     *  run loop.
     *  Bound once at loop entry and cleared at exit, so a null here tells
     *  @ref s_worker_dgram_flush there is no loop to flush for. The counters
     *  inside reset per pass, not this pointer.
     *  @c s_commit_response accumulates datagrams into this batch;
     *  @ref s_worker_dgram_flush sends them at pass completion.
     */
    dgram_pass_t           *dgram_pass;
    uint32_t                  dgram_parked; /**< Datagram retry nodes this worker
                                              *  holds parked. While any is, a
                                              *  datagram commit waits and the
                                              *  flush parks what it cannot send. */
    vnet_train_t           *vnet_train; /**< This worker's vnet train, null
                                            *  outside its run loop. */
    duct_tx_hold_t           *hold_into;  /**< Hold an output parked now
                                            *  writes: the dispatched conn's
                                            *  around a frame's or an inter
                                            *  message's dispatch, the
                                            *  session's around a timer's
                                            *  invoke, null elsewhere. */
    const duct_conn_t        *hold_conn;  /**< Conn whose dispatch @c hold_into
                                            *  belongs to, null around a timer's
                                            *  invoke and elsewhere. A frame or
                                            *  fin parked meanwhile records its
                                            *  handle. */
    duct_span_t              *rx_ack;    /**< Span of the frame whose answer is
                                            *  being taken, null elsewhere; a
                                            *  park aliasing the frame takes it
                                            *  over and clears this. */
    const duct_msg_inter_batch_t *slot_now; /**< Inter batch in dispatch whose
                                            *  RX slot may hold an answer's
                                            *  bytes, null for a batch that
                                            *  carries none and outside a
                                            *  dispatch. @ref s_slot_pin pins
                                            *  an answer that lies in it. */
    duct_ptr_t(uint8_t)     host_hold;
    tx_train_t             tx_train;    /**< This worker's @c x_udp_peer or
                                            *  @c x_tcp train. */
#if DUCT_RUNTIME_STATS
    duct_worker_rt_t        rtstats;
#endif
} duct_worker_t;

static_assert(alignof(duct_worker_t) == duct_cacheline_size,
    "a worker starts on a cacheline");
static_assert(offsetof(duct_worker_t, wake_latch) < offsetof(duct_worker_t, timers)
              && offsetof(duct_worker_t, timers) % duct_cacheline_size == 0u,
    "the fields other threads write fill cachelines of their own");

typedef struct {
    duct_worker_t    *workers;
    pthread_t        *threads;
    unsigned          n_workers;
    uint64_t _Atomic  warm;
    uint64_t          seal_key_lifetime_ms;
    duct_block_pool_t log_blocks;
} duct_worker_module_state_t;

static duct_worker_module_state_t s_wmod;

duct_msg_chain_decl(duct_msg_log_line,
    uint16_t        len;   /**< Body bytes, a line never passes log_line_max. */
    duct_log_lvl_t  lvl;
    uint8_t         spare;
    uint32_t        blk;
    char            text[];
);

duct_msg_chain_decl(duct_msg_log_flush,
    struct duct_log_flush_wait *wait; /**< The waiting thread's tally, null for a batch's own write task. */
    uint32_t                     gen;  /**< The tally's epoch the message belongs to. */
);

/* A pooled node's block returns with the thread's next release commit and
 * the drain's exec_done path never touches the node again; a heap node frees
 * like any message. */
static duct_exec_rc_t s_msg_exec_log_line(void *self)
{
    auto m = (duct_msg_log_line *)self;
    duct_log_cell_put(m->lvl, m->text, m->len);
    if (m->blk == duct_blk_none)
        return duct_msg_done(m);
    duct_block_pool_release_defer(&s_wmod.log_blocks, m->blk);
    return exec_done;
}

/* The batch's own write task and a flush-all's per-worker task land here: the
 * worker writes its region, then answers its waiter — the generation keeps a
 * straggler of a timed-out batch off the next one's count. */
static duct_exec_rc_t s_msg_exec_log_flush(void *self)
{
    auto m = (duct_msg_log_flush *)self;
    duct_log_flush();
    if (m->wait && duct_atomic_load(&m->wait->gen, acquire) == m->gen) {
        auto left = duct_atomic_fetch(sub, &m->wait->count, 1u, acq_rel);
        if (left == 1u)
            duct_futex_wake(&m->wait->count, 1u);
    }
    return duct_msg_done(m);
}

static thread_local unsigned s_log_pick;
static thread_local unsigned s_log_home = duct_worker_none;

static unsigned s_log_warm_pick(void)
{
    uint64_t warm = duct_atomic_load(&s_wmod.warm, relaxed);
    if (s_log_home < s_wmod.n_workers && (warm >> s_log_home) & 1u)
        return s_log_home;
    auto n = s_wmod.n_workers;
    unsigned k = s_log_pick++ % n, id = k;
    if (warm) {
        unsigned s = k & 63u;
        uint64_t rot = (warm >> s) | (warm << ((64u - s) & 63u));
        if (n < 64u) {
            rot &= (1ull << n) - 1ull;
            if (rot) {
                unsigned bit = (unsigned)__builtin_ctzll(rot);
                id = s + bit < n ? s + bit : k;
            }
        } else
            id = (s + (unsigned)__builtin_ctzll(rot)) & 63u;
    }
    s_log_home = id;
    return id;
}

static bool s_log_handoff(duct_log_lvl_t lvl, const char *line, size_t len)
{
    auto id = s_log_warm_pick();
    auto blk = duct_block_pool_acquire(&s_wmod.log_blocks);
    duct_msg_log_line *m;
    if (blk == duct_blk_none) {
        m = duct_msg_new(duct_msg_log_line, s_msg_exec_log_line, msg_kind_log_line, len);
        if (!m)
            return false;
    } else {
        m = (duct_msg_log_line *)duct_block_pool_at(&s_wmod.log_blocks, blk);
        m->msg.exec_fn = s_msg_exec_log_line;
        m->msg.arg = (void *)msg_kind_log_line;
    }
    m->len = (uint16_t)len;
    m->lvl = lvl;
    m->blk = blk;
    memcpy(m->text, line, len);
    if (!duct_worker_post_ctrl_msg(id, &m->msg)) {
        if (blk == duct_blk_none)
            duct_msg_done(m);
        else
            duct_block_pool_release(&s_wmod.log_blocks, blk, 0u);
        return false;
    }
    return true;
}

/* The worker's own write task: the message lands in this worker's stack, in
 * the tail, so the io lines queued ahead of it glue into the region first and
 * the task writes everything at once. No node, or the thread is no worker —
 * the region writes here and the batch ends. */
static bool s_log_arm(void)
{
    auto m = duct_msg_new(duct_msg_log_flush, s_msg_exec_log_flush, msg_kind_log_flush);
    bool posted = m && duct_worker_post_ctrl_msg(duct_worker_self(), &m->msg);
    if (!posted) {
        if (m)
            duct_msg_done(m);
        duct_log_flush();
        return false;
    }
    return true;
}

/* The fatal flush: every worker writes its batch while the calling thread
 * waits, bounded. The tally lives in this thread's storage — a worker past
 * the bound touches live memory later, and its epoch keeps it off the next
 * batch's count. */
static void s_log_flush_all(void)
{
    auto self = duct_worker_self();
    auto n = s_wmod.n_workers;
    /* A worker's own region writes here: the tally counts the workers the
     * flush tasks go to, and its own region answers by this call alone. */
    duct_do_if(self != duct_worker_none, duct_log_flush());
    static thread_local duct_log_flush_wait_t wait;
    uint32_t mine = duct_atomic_fetch(add, &wait.gen, 1u, acq_rel) + 1u;
    duct_atomic_store(&wait.count, n - (self < n ? 1u : 0u), release);
    for (unsigned i = 0u; i < n; ++i) {
        if (i == self)
            continue;
        auto m = duct_msg_new(duct_msg_log_flush, s_msg_exec_log_flush, msg_kind_log_flush);
        if (!m) {
            duct_atomic_fetch(sub, &wait.count, 1u, acq_rel); /* this worker gets no message */
            continue;
        }
        m->wait = &wait;
        m->gen = mine;
        if (!duct_worker_post_ctrl_msg(i, &m->msg)) {
            duct_msg_done(m);
            duct_atomic_fetch(sub, &wait.count, 1u, acq_rel); /* this worker does not answer */
        }
    }
    duct_drain_wait(&wait.count, duct_sync_bound_ms);
}

static const duct_log_engine_t s_log_engine = {
    .handoff = s_log_handoff, .arm = s_log_arm, .flush_all = s_log_flush_all,
};

const duct_log_engine_t *duct_worker_log_engine(void)
{
    return &s_log_engine;
}

#if DUCT_RUNTIME_STATS
const duct_worker_rt_t *duct_worker_rtstats(unsigned worker_id)
{
    if (worker_id >= s_wmod.n_workers)
        return nullptr;
    return &s_wmod.workers[worker_id].rtstats;
}
#endif

/** @brief TLS pointer to the currently running worker; file-static only. */
static thread_local duct_worker_t *s_this_worker;

#if DUCT_RUNTIME_STATS
void duct_worker_rtstat_tcp_write(size_t cap, size_t total)
{
    duct_rtstat_obj_inc(s_this_worker, rtstats.tcp_writes, 1);
    duct_rtstat_obj_inc(s_this_worker, rtstats.tcp_eor_writes, cap != 0u);
    duct_rtstat_obj_inc(s_this_worker, rtstats.tcp_cut_writes, cap && total > cap);
}

void duct_worker_rtstat_fast_miss(bool armed)
{
    duct_rtstat_obj_inc(s_this_worker, rtstats.fastpath_armed_skip, armed);
    duct_rtstat_obj_inc(s_this_worker, rtstats.fastpath_eagain, !armed);
}
#endif

static duct_exec_rc_t s_dispatch_msg(duct_vmq_hdr_t *hdr);
static duct_exec_rc_t s_dispatch_batch(duct_vmq_hdr_t *hdr, duct_worker_t *w,
                                       uint32_t *out_defer_idx);
static bool s_defer_batch_from_vmq(duct_deferred_queue_t *q,
                                   const duct_vmq_hdr_t *hdr, uint32_t from);
static duct_exec_rc_t
s_dispatch_batch_frames(duct_worker_t *w, const duct_msg_frame_batch_t *b,
                        uint32_t from, uint32_t *out_defer_idx);

/** @brief Where an inbound sealed packet's cleartext lands: a destination
 *  reservation taken before the decrypt, so the cleartext lands where it will be
 *  sent from, else a region of the worker's cleartext ring.
 *
 *  Lives on @ref s_inter_pkt's stack for one packet and doubles as that
 *  packet's unseal context: @c base leads the struct, which lets
 *  @ref s_redirect_reserve and @ref s_redirect_commit cast back to it. @c at is
 *  the frame payload the protocol then sees; where that is @c span, a response
 *  that is the whole of it, written whole, is recognised at the commit by
 *  pointer and published in place.
 *
 *  @c span and @c ct are the only fields the declaration initialises, and the
 *  only ones any path reads before @ref redirect_take has run; @c take writes
 *  the rest ahead of the reservation it may fail to get. A field added here that
 *  some path reads before then has to be initialised at the declaration too.
 */
typedef struct {
    duct_unseal_ctx_t        base;
    void                    *span;      /**< Reserved bytes, null while no
                                          *  reservation is open. Whoever
                                          *  consumes it clears it, leaving
                                          *  @ref s_redirect_release only what
                                          *  nothing took. */
    size_t                   cap;       /**< Length of the unseal target: the
                                          *  cleartext count @c unseal_size
                                          *  reported for @c span, the region's
                                          *  size for @c ct. */
    size_t                   len;       /**< Bytes committed into the target so
                                          *  far. */
    duct_conn_id_t           conn_id;   /**< Leg @c route answered for this
                                          *  packet, carried into the commit so
                                          *  the callback runs once. */
    duct_stream_id_t         stream_id; /**< Stream from that same answer. */
    const duct_device_ops_t *dev;       /**< Set when the destination is a
                                          *  device leg, null when @c host
                                          *  carries the reservation instead. */
    duct_host_egress_hold_t  host;
    void                    *ct;        /**< Cleartext-ring region the packet
                                          *  decrypts into, null where a
                                          *  reservation or a plain wire is in
                                          *  play. @ref s_redirect_release drops
                                          *  its hold; a vnet train that took a
                                          *  reference keeps the region. */
    void                    *at;        /**< Where the unseal writes, @c span or
                                          *  @c ct, set ahead of the unseal. */
} redirect_t;

/** @brief A payload source's §2.1 classification verdict. */
typedef enum : uint8_t {
    payload_ref,  /**< @c out_span is held — a pin or a free reference. */
    payload_copy, /**< Copy the bytes; ownership hooks fire at the copy. */
} payload_class_t;

/** @brief Recognize an outbound payload's substrate (§2.1): a recognized
 *  engine substrate rides a pinned reference, every other source copies.
 *
 *  The range check runs against the dispatch's own substrates: the inbound
 *  frame's RX ring (@c w->hold_conn — its span pinning through the §2.3 refs
 *  unit), the sealed packet's decrypt block (@p redirect->ct), the inter
 *  batch's RX slot (@c w->slot_now), and a block the response already owns
 *  with no release hook. Static bytes and an owned-without-release block
 *  reference unconditionally — they pin with nothing at all or with the
 *  share the send's own release path already owed. Every other source — a
 *  foreign @c fl_send_copy pointer, a custom @c release payload, a
 *  sub-threshold frame (§2.2's knob: the share RMW costs more than a small
 *  memcpy), a share at the 255-holder ceiling — answers @c payload_copy,
 *  the caller staging the bytes into the carrier its record owns (§2.1: a
 *  descriptor never carries a release hook, so the hook fires at the copy).
 */
static payload_class_t
s_payload_classify(duct_view_u8 payload, duct_send_flags_t flags,
                   void (*release)(void *), void *release_arg,
                   redirect_t *redirect, duct_span_t *out_span)
{
    auto w = s_this_worker;
    auto at = (const uint8_t *)payload.data;
    uint32_t len = (uint32_t)payload.size;

    bool static_src = duct_has(flags, fl_send_static);
    bool owned_plain = !static_src && duct_has(flags, fl_send_owned)
                    && !release;
    if (static_src && !((uintptr_t)at & duct_span_tag_mask)) {
        /* 4-aligned static bytes ride as-is; the tag bits must not alias
         * the address, and an unaligned literal copies like any foreign
         * buffer. */
        *out_span = duct_span_of_static(at, len);
        return payload_ref;
    }
    void *share_base = nullptr;
    if (owned_plain) {
        share_base = release_arg ? release_arg : (void *)at;
    } else if (!static_src && redirect && redirect->ct) {
        auto base = (const uint8_t *)redirect->ct;
        if (at >= base && at + len <= base + redirect->cap)
            share_base = redirect->ct;
    } else if (!static_src && w && w->host_hold) {
        auto base = (const uint8_t *)duct_at(w->host_hold);
        size_t cap = duct_byte_len(w->host_hold);
        if (at >= base && (size_t)(at - base) <= cap
            && len <= cap - (size_t)(at - base))
            share_base = (void *)w->host_hold;
    }
    if (!share_base && !static_src && w && w->slot_now) {
        /* The inter batch's RX slot. The slot's lifetime authority is its
         * pool's claim count — the lane's release respects a claim, while a
         * @c duct_try_share of the slot object's own word touches a header
         * nothing on the slot path reads — so the pin is the claim the emit
         * answer's slot pin already takes (@c duct_x_slot_claim), past the
         * bound of which the copy below answers. */
        auto pool = w->slot_now->rx_pool;
        auto idx = w->slot_now->rx_slot;
        auto base = (const uint8_t *)duct_x_slot_data(pool, idx);
        auto obj = duct_x_slot_obj(pool, idx);
        if (len >= duct_tx_span_threshold
            && at >= base && at + len <= base + pool->slot_bytes
            && duct_x_slot_claim(pool, idx)) {
            *out_span = duct_span_of_ptr(obj, (uint32_t)(at - (const uint8_t *)obj), len);
            return payload_ref;
        }
    }
    if (share_base) {
        auto base = (const uint8_t *)share_base;
        uint32_t off = (uint32_t)(at - base);
        if (len >= duct_tx_span_threshold
            && duct_try_share(share_base)) {
            *out_span = duct_span_of_ptr(share_base, off, len);
            return payload_ref;
        }
    }
    if (!share_base && !static_src && !owned_plain && w && w->hold_conn) {
        /* The dispatched frame's RX ring: a relay answer reading its own
         * inbound bytes (§2.3 — the pin's refs unit holds the block while
         * the record lives). */
        auto rx = duct_conn_rx_olb(w->hold_conn);
        auto base = duct_conn_rx_data(w->hold_conn);
        if (rx && at >= base && at + len <= base + rx->h.buf_size
            && len >= duct_tx_span_threshold) {
            *out_span = duct_span_of_rx((duct_conn_t *)w->hold_conn,
                                        (uint32_t)(at - base), len);
            if (duct_span_pin(out_span, rx))
                return payload_ref;
        }
    }
    return payload_copy;
}

/* Stage a copy when payload_classify found no zero-copy substrate or pin ceiling was hit. */
static bool s_dgram_span_take(duct_response_t *out, redirect_t *redirect,
                              duct_span_t *out_span)
{
    if (s_payload_classify(out->payload, out->flags, out->release,
                           out->release_arg, redirect, out_span)
        == payload_ref)
        return true;
    /* Copy: foreign or sub-threshold. Fire any custom release/owned free once
     * here and clear response fields so outer commit cleanup will not double-free. */
    uint32_t len = (uint32_t)out->payload.size;
    auto copy = duct_at(duct_new(uint8_t, len));
    duct_do_if(!copy, return false);
    memcpy(copy, out->payload.data, len);
    if (!duct_has(out->flags, fl_send_static)
        && (out->release || duct_has(out->flags, fl_send_owned))) {
        duct_response_release_owned(out);
        out->flags = duct_and(out->flags, duct_not(fl_send_owned));
        out->release = nullptr;
        out->release_arg = nullptr;
    }
    *out_span = duct_span_of_ptr(copy, 0u, len);
    return true;
}

/** @brief A span's payload view: the shared §5.3 resolver. */
static duct_view_u8 s_dgram_span_body(duct_span_t *span)
{
    return duct_span_body(span);
}

/** @brief The entry's payload view: the span's bytes where they live. */
static duct_view_u8 s_dgram_entry_body(duct_worker_dgram_batch_entry_t *e)
{
    return s_dgram_span_body(&e->span);
}

/** @brief Drop a dgram descriptor's payload reference at whichever point
 *  resolved it — send, lane-copy, retry-save's takeover or terminal drop:
 *  the shared §5.3 payload drop, rx pins running the §2.3 step and
 *  slot-obj spans dropping the claim that is the slot's lifetime
 *  authority. */
static void s_dgram_span_drop(duct_span_t *span)
{
    duct_span_payload_drop(span);
}

/** @brief Drop one batch entry's payload reference. */
static void s_dgram_entry_span_drop(const duct_worker_dgram_batch_entry_t *e)
{
    s_dgram_span_drop((duct_span_t *)&e->span);
}

static duct_nonnull(1, 4, 5) duct_commit_rc_t s_commit_response(duct_session_t *s,
                                                                duct_conn_id_t in_conn,
                                                                duct_stream_id_t in_stream,
                                                                duct_response_t *out,
                                                                uint32_t *ticket, bool is_replay,
                                                                redirect_t *redirect);
static duct_commit_rc_t s_response_put(duct_session_t *s, duct_response_t *out,
                                       duct_conn_id_t conn_id, duct_stream_id_t stream_id,
                                       duct_frame_flags_t flags, redirect_t *redirect,
                                       duct_stream_ctx_t *hctx);
static duct_commit_rc_t s_response_take(duct_session_t *s, duct_response_t *out,
                                        duct_conn_id_t conn_id, duct_stream_id_t stream_id,
                                        duct_frame_flags_t flags, redirect_t *redirect,
                                        duct_stream_ctx_t *hctx);
static void s_response_switch(duct_session_t *s);
static void s_vnet_train_flush(duct_worker_t *w);
static void s_response_drop(duct_session_t *s, duct_response_t *out);
static void s_response_take_control(duct_session_t *s, const duct_response_t *out);
static duct_commit_rc_t s_response_retry(duct_session_t *s, duct_response_t *out,
                                         duct_conn_id_t conn_id, duct_stream_id_t stream_id,
                                         duct_frame_flags_t flags, uint32_t *ticket);
static void s_response_settle(duct_session_t *s, const duct_response_t *out,
                              duct_stream_id_t stream_id, duct_frame_flags_t flags);
static void s_commit_ticket_abandon(duct_conn_t *conn, uint32_t ticket, duct_response_t *out);
static duct_dgram_tx_entry_t *
s_dgram_tx_lane_reserve(const duct_vmq_lane_t *ln, size_t entry_bytes,
                        duct_vmq_reserve_pos_t *out_pos, duct_vmq_push_rc_t *out_rc);

/* Enforce 1-in-flight fairness per session on async shared-dgram outbox listeners.
 * Returns false (transitioning busy -> wait) while an entry for @p s is still unsettled. */
static inline bool s_dgram_tx_gate_open(duct_session_t *s)
{
    uint8_t busy = dgram_tx_busy;
    return duct_atomic_load(&s->dgram_tx_inflight, acquire) == (uint8_t)dgram_tx_idle
        || (!duct_atomic_cas(strong, &s->dgram_tx_inflight, &busy, (uint8_t)dgram_tx_wait,
                             acq_rel, acquire)
            && busy != (uint8_t)dgram_tx_wait);
}

static inline void s_dgram_tx_gate_arm(duct_session_t *s)
{
    duct_atomic_store(&s->dgram_tx_inflight, (uint8_t)dgram_tx_busy, release);
}

/* Reserved lane slot on a shared datagram listener before descriptor publish. */
typedef struct {
    duct_vmq_lane_t        ln;
    duct_vmq_reserve_pos_t pos;
    duct_dgram_tx_entry_t *entry;
} dgram_out_t;

/* Reserve one entry on this worker's MPSC lane of @p listener's shared dgram outbox.
 * Uses armed reservation so wait_latch is set on full, closing the race with IO drain wake. */
static bool s_dgram_out_open(duct_listener_t *listener, const duct_peer_t *peer,
                             const duct_peer_t *local, dgram_out_t *o,
                             duct_vmq_push_rc_t *rc)
{
    o->ln = duct_mpsc_lane(duct_io_dgram_shared_outbox(listener), s_this_worker->worker_id);
    o->entry = s_dgram_tx_lane_reserve(&o->ln, sizeof(duct_dgram_tx_entry_t), &o->pos, rc);
    duct_do_if(!o->entry, return false);
    o->entry->peer = *peer;
    o->entry->local = local ? *local : (duct_peer_t){};
    o->entry->handle = 0u;
    return true;
}

/* Write the flat { hdr[16], duct_span_t } descriptor into the reserved lane entry;
 * ownership of @p span moves to the IO thread upon subsequent publish. */
static void s_dgram_out_desc(dgram_out_t *o, const uint8_t hdr[static wire_tx_hdr_max],
                             const duct_span_t *span)
{
    static_assert(wire_tx_hdr_max == dgram_tx_desc_half,
                  "the descriptor's inline header half is the wire header ceiling");
    static_assert(sizeof(duct_span_t) == dgram_tx_desc_half,
                  "the descriptor's span half is one span");
    memcpy(o->entry->desc, hdr, wire_tx_hdr_max);
    memcpy(o->entry->desc + dgram_tx_desc_half, span, sizeof(duct_span_t));
}

/* Commit the descriptor entry on the worker's MPSC outbox lane. */
static void s_dgram_out_publish(dgram_out_t *o)
{
    duct_vmq_publish_shrink(&o->ln, &o->pos, sizeof(duct_dgram_tx_entry_t));
}

static bool s_dgram_out_fits(duct_listener_t *listener)
{
    auto ln = duct_mpsc_lane(duct_io_dgram_shared_outbox(listener), s_this_worker->worker_id);
    return duct_vmq_room(&ln) >= vmq_msg_aligned(sizeof(duct_dgram_tx_entry_t));
}

static void s_ctl_apply_now(duct_session_t *s, const duct_response_t *out);
static void s_ctl_apply_after(duct_session_t *s, const duct_response_t *out);
static void s_ctl_send_fin(duct_session_t *s, duct_conn_id_t target,
                                     duct_stream_id_t stream_id, duct_frame_flags_t flg,
                                     duct_stream_error_t err);
static duct_olb_tx_result_t s_ctl_fin_stage(duct_conn_t *conn, duct_session_t *s,
                                            duct_stream_id_t stream_id,
                                            duct_frame_flags_t flg,
                                            duct_stream_error_t err, uint32_t *ticket);

static bool s_retry_frame_save(duct_worker_t *w, duct_session_t *s, duct_conn_id_t conn_id,
                               duct_stream_id_t stream_id, duct_frame_flags_t frame_flags,
                               duct_response_t *out, uint32_t ticket);
static duct_wire_codec_t *s_tls_codec(duct_conn_t *conn);
/** @brief Outcome of the copy a parked response takes of its payload. */
typedef enum : uint8_t {
    own_kept,   /**< Owned or static already and not pooled, left as it is. */
    own_copied, /**< Copied into a buffer the response owns. */
    own_failed, /**< The copy found no memory, the payload staying where it was. */
} own_t;
static own_t s_retry_emit_payload_own(duct_response_t *out);
static bool s_retry_emit_save(duct_worker_t *w, duct_stream_ctx_t *hctx, uint32_t ticket);
static void s_retry_emit_discard(duct_worker_t *w, duct_stream_ctx_t *target);

static void s_timer_invoke(duct_session_t *s, const duct_proto_cfg_t *cfg, uint64_t token);
static duct_exec_rc_t s_timer_fire(void *arg);
static void s_ctrl_msg_abandon(duct_msg_t *msg);

static void s_hctx_async_done(duct_async_t *co, duct_async_rc_t rc, void *ctx);
static void s_hctx_sf_resume(duct_coro_t *co, void *ctx);
static void s_tx_train_flush(duct_worker_t *w);
static void s_tx_train_flush_for(duct_conn_handle_t conn);
static void s_worker_dgram_flush(void);

/** @brief s_rx_ack's @c end_off sentinel: nothing to advance
 *  dispatch_frontier to. Defensive re-entry only — see s_hctx_rx_ack.
 */
static constexpr uint32_t s_dispatch_frontier_skip = UINT32_MAX;

/** @brief The frame batch in flight on this worker.
 *  @c conn is its leg while the batch dispatches; @c owed records that an ack
 *  of that leg left its read-latch check to the batch end, @c prev the acked
 *  total the first of those acks shifted from — the edge the batch-end check
 *  crosses is that first shift's, so a latch armed anywhere inside the batch
 *  still gets its one post.
 */
static thread_local struct {
    const duct_conn_t *conn;
    bool               owed;
    uint64_t           prev;
} s_rx_ack_batch;

/** @brief Post @p conn's read resume strictly on the ack crossing edge
 *  @c prev_acked < R ≤ new_acked.
 *  The @c seq_cst fence pairs with @ref s_rx_latch's: either this sees the
 *  armed target, or the io thread's recheck after arming sees the acked
 *  total and disarms. A stalled reactive backend never re-signals backlog
 *  already signaled, so this post is what resumes the read — exactly one
 *  per latch: the edge fires for the single shift that crosses R, and io's
 *  disarm store answers it.
 */
static void s_rx_ack_check(duct_conn_t *conn, uint64_t prev_acked, uint64_t new_acked)
{
    atomic_thread_fence(memory_order_seq_cst);
    auto rx = duct_conn_rx_olb(conn);
    uint64_t target = duct_atomic_load(&rx->resume_at, relaxed);
    if (duct_olb_rx_resume_crossed(prev_acked, new_acked, target)) {
        auto ch = duct_conn_handle_get(conn);
        duct_io_post_rx_read(&ch);
        duct_rtstat_obj_inc(s_this_worker, rtstats.rx_resume_post, 1);
    }
}

/** @brief Ack @p len ring bytes of @p conn and advance its dispatch_frontier to @p end_off.
 *  @p end_off is the ring offset past the acked frame's last byte,
 *  @c s_dispatch_frontier_skip when nothing advances; the frontier moves in
 *  the same call as its ack. The read-latch check runs right away, except
 *  for the leg a batch is dispatching: @ref s_dispatch_batch_frames runs it
 *  once at the batch end, so a batch pays one fence.
 */
static inline void s_rx_ack(duct_conn_t *conn, size_t len, uint32_t end_off)
{
    auto rx = duct_conn_rx_olb(conn);
    uint64_t prev_acked = duct_atomic_load(&rx->acked, relaxed);
    uint64_t acked = duct_olb_rx_ack(rx, len);
    if (end_off != s_dispatch_frontier_skip)
        duct_atomic_store(&rx->dispatch_frontier, end_off, release);
    if (s_rx_ack_batch.conn == conn) {
        if (!s_rx_ack_batch.owed) {
            s_rx_ack_batch.owed = true;
            s_rx_ack_batch.prev = prev_acked;
        }
    } else
        s_rx_ack_check(conn, prev_acked, acked);
}

/** @brief Sealed-codec cleartext-buffer compaction.
 *
 *  Moves the unparsed tail @c [ct_parse_off, ct_len) to base, once nothing
 *  can still reference the consumed prefix. Safe only while the codec is the
 *  buffer's one holder and @c ct_ack_off == ct_parse_off, every parsed frame
 *  fully acked — short of that, a pinned frame's payload still points
 *  somewhere in @c [ct_ack_off, ct_parse_off) and a memmove dangles it.
 */
static void s_codec_compact(duct_wire_codec_t *codec)
{
    /* The codec alone reads 0 or 1 on the chunk's record — the lane's own
     * count. A pin beside the codec makes it 2 and up. */
    auto buf = duct_at(codec->ct_buf);
    auto pool = duct_x_slot_pool_of(buf);
    if (duct_x_slot_hold_count(pool, duct_x_slot_index(pool, buf)) > 1u
        || codec->ct_ack_off != codec->ct_parse_off)
        return;
    size_t tail = codec->ct_len - codec->ct_parse_off;
    auto ct = duct_at(codec->ct_buf);
    if (tail)
        memmove(ct, ct + codec->ct_parse_off, tail);
    codec->ct_len = (uint32_t)tail;
    codec->ct_parse_off = 0u;
    codec->ct_ack_off = 0u;
}

static bool s_codec_spill(duct_wire_codec_t *codec, duct_x_slot_pool_t *chunks, size_t need)
{
    size_t tail = codec->ct_len - codec->ct_parse_off;
    size_t cap = duct_x_slot_obj_cap(duct_at(codec->ct_buf));
    duct_do_if(!chunks || tail + need > cap, return false);
    uint32_t idx = duct_x_slot_acquire(chunks);
    duct_do_if(idx == treiber_empty, return false);
    auto fresh = (duct_ptr_t(uint8_t))duct_x_slot_obj(chunks, idx);
    auto old = duct_at(codec->ct_buf);
    if (tail)
        memcpy(duct_at(fresh), old + codec->ct_parse_off, tail);
    codec->ct_buf = duct_move(fresh);
    codec->ct_len = (uint32_t)tail;
    codec->ct_parse_off = 0u;
    codec->ct_ack_off = 0u;
    duct_x_slot_release_obj(old);
    return true;
}

/** @brief The codec of @p conn, if it is still the one that owns cleartext buffer @p block.
 *  A conn rebound or lost since a pin was taken answers nullptr: the pin's ack and
 *  compaction have no codec left to reach. */
static duct_wire_codec_t *s_ct_codec_of(duct_conn_t *conn, const void *block)
{
    auto sc = conn ? duct_conn_sealed_ctx(conn) : nullptr;
    return sc && sc->codec && duct_at(sc->codec->ct_buf) == block ? sc->codec : nullptr;
}

/** @brief Drop one pin on cleartext buffer @p block, compacting the buffer where
 *  @p conn's codec still owns it.
 *  The block is the codec's cleartext chunk — its pin drops on the chunk's
 *  record, the last pin releasing the chunk once the codec is gone too — or
 *  the record's decrypt block, a heap share. */
static void s_ct_pin_release(duct_conn_t *conn, void *block)
{
    if (duct_x_slot_obj_is(block)) {
        auto pool = duct_x_slot_pool_of(block);
        uint32_t idx = duct_x_slot_index(pool, block);
        if (duct_x_slot_unpin(pool, idx))
            duct_x_slot_release(pool, idx);
    } else {
        duct_del(block);
    }
    auto sc = conn ? duct_conn_sealed_ctx(conn) : nullptr;
    if (sc && sc->codec)
        s_codec_compact(sc->codec);
}

/** @brief True when @p base is a cleartext chunk of this worker's chunk
 *  pool — the sealed record substrate, whose pin rides the chunk's record
 *  holders (@c duct_x_slot_pin), never the claim counter a listener RX
 *  slot's lifetime answers. The one pool this worker carves codecs'
 *  cleartext from decides by address. */
static bool s_ct_chunk_is(const void *base)
{
    return duct_x_slot_obj_is(base)
        && duct_x_slot_pool_of(base) == &s_this_worker->ct_chunks;
}

/** @brief One held frame's ack, the §1.1 span form.
 *
 *  Acks an RX ring span's bytes via @ref s_rx_ack — the window's end is the
 *  span's own @c off + @c len — or a sealed record's cleartext span through
 *  @c ct_ack_off of @p conn's codec, which counts only while that codec
 *  still owns the span's chunk, opportunistically compacting @c ct_buf now
 *  that this ack may have just made it possible. The claimed-slot and
 *  owned-copy substrates carry no ack of their own: their bytes sit outside
 *  every ring, accounted nowhere but their reference, which the caller
 *  drops at the same resolution.
 */
static void s_frame_ack_apply(duct_conn_t *conn, duct_span_t span)
{
    switch (duct_span_kind_of(&span)) {
    case span_rx:
        s_rx_ack(conn, duct_span_len(&span),
                 duct_span_off(&span) + duct_span_len(&span));
        break;
    case span_ptr: {
        auto base = duct_span_base(&span);
        if (s_ct_chunk_is(base)) {
            auto codec = s_ct_codec_of(conn, base);
            if (codec) {
                codec->ct_ack_off += duct_span_len(&span);
                s_codec_compact(codec);
            }
        }
        break;
    }
    default:
        break;
    }
}

static_assert(duct_session_max_streams + 3u <= UINT8_MAX,
              "a codec's buffer holds one pin per parked stream handler and per answer it parks");

/** @brief Held-frame source pin against compaction.
 *
 *  Raises an RX ring span's @c rx->pins — the §2.3 window pin, whose 0 → 1
 *  edge takes the conn's refs unit — or the cleartext chunk's record-hold
 *  count, while a multiplexed handler owns the frame. A claimed RX slot and
 *  an owned copy arrive already held: the claim was the pin's own act at
 *  dispatch, the copy is the handler's outright. @ref s_hctx_hold_release
 *  is the release of all four.
 */
static void s_frame_hold_pin(duct_conn_t *conn, duct_span_t span)
{
    switch (duct_span_kind_of(&span)) {
    case span_rx:
        duct_span_rx_pin(conn, duct_conn_rx_olb(conn));
        break;
    case span_ptr: {
        auto base = duct_span_base(&span);
        if (s_ct_chunk_is(base)) {
            auto pool = duct_x_slot_pool_of(base);
            duct_x_slot_pin(pool, duct_x_slot_index(pool, base));
        }
        break;
    }
    default:
        break;
    }
}

/** @brief Drop a held frame's substrate reference, pinned — the release
 *  half of §1.1's one span per held payload.
 *
 *  A ring span runs the §2.3 unpin step; a pointer span resolves by its
 *  base: a cleartext chunk through its pool's record holders, a claimed RX
 *  slot through the claim, an owned block by the delete. Nothing else holds.
 *  @p conn is the span's own leg where the substrate needs one, null where
 *  the caller knows it resolves none.
 */
static void s_ingress_drop_pinned(duct_conn_t *conn, duct_span_t *span)
{
    switch (duct_span_kind_of(span)) {
    case span_rx:
        if (conn && duct_conn_rx_olb(conn))
            duct_span_unpin(span, duct_conn_rx_hdr(conn));
        break;
    case span_ptr: {
        auto base = duct_span_base(span);
        if (duct_x_slot_obj_is(base)) {
            if (s_ct_chunk_is(base))
                s_ct_pin_release(conn, base);
            else {
                auto pool = duct_x_slot_pool_of(base);
                duct_io_rx_slot_drop(pool, duct_x_slot_index(pool, base), true);
            }
        } else
            duct_del(base);
        break;
    }
    default:
        break;
    }
}

/** @brief Drop what a frame's producer created before any hold was raised:
 *  the copy it materialized, the claim it took on its RX slot. A ring span
 *  and a cleartext chunk pin only at the hold, so nothing of theirs drops
 *  here — the sites ahead of @c s_frame_hold_pin resolve through this. */
static void s_ingress_drop_created(duct_span_t span)
{
    if (duct_span_kind_of(&span) != span_ptr)
        return;
    auto base = duct_span_base(&span);
    if (!duct_x_slot_obj_is(base)) {
        duct_del(base);
        return;
    }
    if (s_ct_chunk_is(base))
        return;
    auto pool = duct_x_slot_pool_of(base);
    duct_io_rx_slot_drop(pool, duct_x_slot_index(pool, base), true);
}

/** @brief Conditional on_error fire, control-only.
 *  Fires @c cfg->on_error if set, applies its control-only out on rc_ok;
 *  out->payload/flags/release are not read — see duct_error_fn.
 */
static void s_fire_error(duct_session_t *s,
                                const duct_proto_cfg_t *cfg, duct_result_t err)
{
    if (!cfg->on_error)
        return;
    duct_response_t out;
    duct_response_reset(&out);
    if (cfg->on_error(s, err, &out, s->proto_state) == rc_ok)
        s_response_take_control(s, &out);
}

static void s_fire_send_done_raw(duct_session_t *s,
                                 const duct_proto_cfg_t *cfg,
                                 duct_conn_id_t cid,
                                 uint64_t frontier,
                                 duct_result_t result)
{
    duct_do_if(!cfg, return);
    if (!cfg->on_send_done)
        return;
    duct_send_done_info_t info = {
        .conn_id = cid, .frontier = frontier, .result = result,
    };
    duct_response_t done_out;
    duct_response_reset(&done_out);
    if (cfg->on_send_done(s, &info, &done_out, s->proto_state) == rc_ok)
        s_response_take_control(s, &done_out);
}

static uint32_t s_tx_done_take_delta(duct_conn_t *conn)
{
    auto txq = duct_conn_tx_seq(conn);
    uint32_t extra = duct_span_done_max - 1u;
    uint32_t take_ctl = txq->done_ctl < extra ? txq->done_ctl : extra;
    txq->done_ctl -= take_ctl;
    extra -= take_ctl;
    uint32_t take_skip = txq->done_skip < extra ? txq->done_skip : extra;
    txq->done_skip -= take_skip;
    return 1u + take_ctl + take_skip;
}

static uint64_t s_tx_done_take_all(duct_conn_t *conn)
{
    auto txq = duct_conn_tx_seq(conn);
    uint64_t delta = 1u + (uint64_t)txq->done_ctl + txq->done_skip;
    txq->done_ctl = 0u;
    txq->done_skip = 0u;
    return delta;
}

static void s_conn_done_flush(duct_session_t *s, duct_conn_id_t conn_id, duct_conn_t *conn)
{
    duct_do_if(!s || !s->proto || conn_id >= duct_session_max_legs, return);
    auto txq = duct_conn_tx_seq(conn);
    auto txd = duct_conn_tx_done(conn);
    uint64_t done_seq = duct_atomic_load(&txd->seq, acquire);
    if (txq->done_ctl && done_seq + txq->done_skip + txq->done_ctl == txq->done_posted) {
        uint64_t carry = (uint64_t)txq->done_ctl + txq->done_skip;
        txq->done_ctl = 0u;
        txq->done_skip = 0u;
        done_seq = duct_atomic_fetch(add, &txd->seq, carry, relaxed) + carry;
    }
    if (done_seq <= txq->done_reported)
        return;
    if (done_seq > txq->done_posted)
        done_seq = txq->done_posted;
    txq->done_reported = done_seq;
    s_fire_send_done_raw(s, duct_proto_cfg_of(s->proto), conn_id, done_seq, rc_ok);
}

static void s_conn_done_flush_handle(duct_conn_handle_t handle)
{
    auto conn = duct_conn_by_handle(handle);
    if (!conn)
        return;
    auto s = duct_session_by_conn(conn);
    if (!s || !s->proto)
        return;
    auto cid = duct_session_conn_id_by_handle(s, handle);
    if (cid < duct_session_max_legs) {
        s_conn_done_flush(s, cid, conn);
        s_response_switch(s);
    }
}

void duct_worker_conn_done_close(duct_session_t *s, duct_conn_id_t conn_id, duct_conn_t *conn)
{
    if (!s->proto)
        return;
    s_conn_done_flush(s, conn_id, conn);
    if (!s->proto)
        return;
    auto txq = duct_conn_tx_seq(conn);
    if (txq->done_posted - txq->done_reported <= txq->done_skip) {
        txq->done_reported = txq->done_posted;
        return;
    }
    uint64_t done_seq = duct_atomic_load(&duct_conn_tx_done(conn)->seq, acquire);
    duct_result_t res = done_seq >= txq->done_posted ? rc_ok : rc_closed;
    uint64_t frontier = txq->done_posted;
    txq->done_reported = frontier;
    s_fire_send_done_raw(s, duct_proto_cfg_of(s->proto), conn_id, frontier, res);
    s_response_switch(s);
}

/** @brief Stage @p frame onto @p stage through @p wire @c on_pack.
 *
 *  A null @p wire stages the payload by itself, which carries a leg with no
 *  wire at all. @p codec is the caller's to resolve, this function
 *  holding no @c conn to read one from: null for a plain wire, and for a
 *  sealed wire whose codec does not exist yet, before its first RX task.
 */
static duct_olb_tx_result_t
s_wire_pack_into(const duct_wire_t *wire, duct_session_t *s,
                const duct_frame_t *frame, duct_wire_tx_t *stage,
                duct_wire_codec_t *codec)
{
    if (!wire) {
        auto rc = duct_wire_tx_stage(stage, (duct_view_u8){}, frame->payload);
        return rc == rc_ok ? olb_tx_ok : rc == rc_invalid_arg ? olb_tx_too_large : olb_tx_full;
    }
    assert(wire->on_pack);
    auto wrc = wire->on_pack(wire, s, frame, stage, codec);
    return wrc == rc_ok ? olb_tx_ok : wrc == rc_invalid_arg ? olb_tx_too_large : olb_tx_full;
}

/** @brief Bytes @p conn's wire packs @p payload_size into, its header
 *  included.
 *  @return false when the size overflows or the wire @c tx_bound
 *  refuses it; @p out_need carries an answer only on true.
 */
static bool s_tx_wire_need(const duct_conn_t *conn, size_t payload_size, size_t *out_need)
{
    if (conn->wire && conn->wire->tx_bound) {
        *out_need = conn->wire->tx_bound(conn->wire, payload_size);
        return *out_need != SIZE_MAX;
    }
    *out_need = 0u;
    return !duct_ckd_add(out_need, payload_size,
                         conn->wire ? conn->wire->header_size : 0u);
}

/** @brief Wire bytes @p conn's TX ring holds a @p payload_size frame under:
 *  what the wire packs, plus a vnet leg's inline virtio header — the record
 *  the descriptor carries, its header half included.
 *  @return false on the same terms as @ref s_tx_wire_need.
 */
static bool s_tx_frame_need(const duct_conn_t *conn, size_t payload_size, size_t *out_need)
{
    return s_tx_wire_need(conn, payload_size, out_need)
        && !duct_ckd_add(out_need, *out_need, conn->vnet_hdr_len);
}

/** @brief Transactional record stage onto @p conn's TX descriptor ring.
 *
 *  The wire packs its header into the record's inline half and the payload
 *  rides §2.1's classification: a recognized substrate pinned by reference,
 *  a sealed codec's whole record sealed into the materialize arena (the
 *  ciphertext does not exist before staging — the encrypt destination), a
 *  sub-threshold or foreign source copied into it with the response's
 *  ownership hooks fired at the copy. On a vnet leg the inline header
 *  carries the record's virtio header, its GSO prefix built here — the map's
 *  one materialize-class backfill — and the gso flag rides the span's own
 *  bit; the datagram record header and its two-phase backfill are dead.
 *  All-or-nothing: on failure (@c olb_tx_full or @c olb_tx_too_large) the
 *  staging cursors rewind through @c duct_olb_tx_unmark and any pin taken is
 *  dropped before the answer. Callers publish after @c olb_tx_ok.
 */
static duct_olb_tx_result_t
s_tx_stage_frame(duct_conn_t *conn, duct_session_t *s, const duct_frame_t *frame,
                 duct_response_t *own, redirect_t *redirect)
{
    auto tx = duct_conn_tx_olb(conn);
    size_t need = 0u;
    if (!s_tx_frame_need(conn, frame->payload.size, &need))
        return olb_tx_too_large;
    if (!duct_olb_tx_room_contig(tx, need)) {
        return olb_tx_full;
    }

    /* conn->wire->unseal gates the sealed-only s_tls_codec call: guards a
     * client-first protocol reaching TX before session bind or a wire-fence
     * finish runs. wire->unseal is already resident (read for tx_bound/
     * on_pack above/below), so a plain wire never touches ctx's cold cache
     * line to rule this out. */
    auto codec = conn->wire && conn->wire->unseal ? s_tls_codec(conn) : nullptr;
    /* A sealed record's cut is the codec's own: a vnet leg's gso prefix
     * segments the ciphertext mid-PDU, so the flag refuses instead of staging
     * a record the kernel would cut. */
    duct_do_if(codec && conn->vnet_hdr_len
               && duct_has(frame->flags, fl_frame_gso), return olb_tx_too_large);
    auto mark = duct_olb_tx_mark(tx);
    duct_wire_tx_t stage = {};
    stage.kind = wire_tx_ring;
    stage.ring.tx = tx;
    auto wrc = s_wire_pack_into(conn->wire, s, frame, &stage, codec);
    if (wrc != olb_tx_ok) {
        duct_olb_tx_unmark(tx, mark);
        return wrc;
    }
    auto d = duct_olb_tx_desc_open(tx);
    if (!d) {
        duct_olb_tx_unmark(tx, mark);
        return olb_tx_full;
    }
    /* The wire's packed prefix rides the record's inline header — the vnet
     * leg overwrites it below with its virtio header, the sealed record
     * folded its prefix into the ciphertext span ahead of it. */
    duct_span_t span;
    uint32_t hdr_len = stage.ring.hdr_len;
    bool gso = false;
    if (stage.ring.sealed_len) {
        assert(!stage.ring.hdr_len);
        /* §2.1's encrypt-destination class: the codec sealed its whole
         * record — prefix and ciphertext — into the arena run span_open
         * took at the arena's write position. */
        uint32_t off = (uint32_t)((tx->mat_tail - stage.ring.sealed_len)
                                  % duct_conn_tx_mat_cap);
        span = duct_span_of_mat(duct_conn_tx_mat(conn), off,
                                stage.ring.sealed_len);
        /* The vnet leg still names its record with the virtio header, zeroed:
         * the sealed PDU's cut is the codec's own. */
        if (conn->vnet_hdr_len) {
            memcpy(d->hdr, duct_vnet_zero, conn->vnet_hdr_len);
            duct_span_meta_set(&span, conn->vnet_hdr_len, false);
        }
    } else {
        /* What the descriptor's span covers: the wire's payload, a vnet leg's
         * GSO record stepping past its segment size onto its packet, the
         * device reading none of that lead. */
        duct_view_u8 payload = stage.ring.payload;
        if (conn->vnet_hdr_len) {
            /* The vnet leg's inline header is the record's virtio header, its
             * GSO prefix built off the payload here (§2.1's cut class). A wire
             * staging header bytes of its own has nowhere to put them past
             * this overwrite, so such a record refuses. */
            duct_do_if(stage.ring.hdr_len,
                       duct_olb_tx_unmark(tx, mark); return olb_tx_too_large);
            uint8_t vh[duct_vnet_hdr_max];
            if (duct_has(frame->flags, fl_frame_gso)) {
                duct_do_if(!duct_vnet_gso_open(&payload, vh),
                           duct_olb_tx_unmark(tx, mark); return olb_tx_too_large);
                gso = true;
                need -= duct_vnet_gso_lead;
            } else
                memcpy(vh, duct_vnet_zero, conn->vnet_hdr_len);
            memcpy(d->hdr, vh, conn->vnet_hdr_len);
            hdr_len = conn->vnet_hdr_len;
        } else if (stage.ring.hdr_len)
            memcpy(d->hdr, stage.ring.hdr, stage.ring.hdr_len);
        if (s_payload_classify(payload,
                               own ? own->flags : fl_send_copy,
                               own ? own->release : nullptr,
                               own ? own->release_arg : nullptr,
                               redirect, &span) == payload_ref) {
            duct_span_meta_set(&span, hdr_len, gso);
        } else {
            /* §2.1's copy class: foreign or sub-threshold bytes, and a custom
             * release or owned free firing here, once, on the worker — the response
             * leaving holding nothing, or the commit's own cleanup releases a
             * second time (@c duct_response_release_owned clears nothing by
             * contract). */
            size_t len = payload.size;
            size_t off = duct_olb_tx_mat_open(tx, len);
            if (off == SIZE_MAX) {
                duct_olb_tx_unmark(tx, mark);
                duct_do_if(len > duct_conn_tx_mat_cap, return olb_tx_too_large);
                return olb_tx_full;
            }
            if (len)
                memcpy(duct_olb_tx_mat_at(tx, off), payload.data, len);
            span = duct_span_of_mat(duct_conn_tx_mat(conn), (uint32_t)off,
                                    (uint32_t)len);
            duct_span_meta_set(&span, hdr_len, gso);
            if (own && !duct_has(own->flags, fl_send_static)
                && (own->release || duct_has(own->flags, fl_send_owned))) {
                duct_response_release_owned(own);
                own->flags = duct_and(own->flags, duct_not(fl_send_owned));
                own->release = nullptr;
                own->release_arg = nullptr;
            }
        }
    }
    if (own && duct_has(own->flags, fl_send_done))
        duct_span_done_set(&span, s_tx_done_take_delta(conn));
    d->span = span;
    duct_olb_tx_staged_bytes_add(tx, duct_span_wire_len(&d->span));
    duct_conn_tx_staged(conn, need);
    return olb_tx_ok;
}

static void s_wake(unsigned worker_id)
{
    if (worker_id >= s_wmod.n_workers)
        return;
    auto w = &s_wmod.workers[worker_id];
    if (duct_atomic_exchange(&w->wake_latch, 1u, release) == 0u) {
        if (worker_id < 64u)
            duct_atomic_fetch(or, &s_wmod.warm, 1ull << worker_id, relaxed);
        duct_futex_wake((void *)&w->wake_latch, 1);
    }
}

void duct_worker_wake_id(unsigned worker_id)
{
    if (worker_id >= s_wmod.n_workers)
        return;
    duct_atomic_fetch(add, &s_wmod.workers[worker_id].retry_epoch, 1u, release);
    s_wake(worker_id);
}

duct_vmq_mpsc_t *duct_worker_egress_lane(unsigned worker_id)
{
    return worker_id < s_wmod.n_workers ? s_wmod.workers[worker_id].host_egress
                                        : nullptr;
}

unsigned duct_worker_egress_self(void)
{
    auto w = s_this_worker;
    return w && w->host_egress ? w->worker_id : conn_worker_none;
}

static_assert(conn_worker_none == duct_worker_none, "worker none sentinels must match");

unsigned duct_worker_self(void)
{
    auto w = s_this_worker;
    return w ? w->worker_id : duct_worker_none;
}

void duct_worker_egress_abandon(unsigned worker_id)
{
    duct_do_if(worker_id >= s_wmod.n_workers, return);
    s_wmod.workers[worker_id].host_egress = nullptr;
}

uint32_t _Atomic *duct_worker_wake_latch(unsigned worker_id)
{
    if (worker_id >= s_wmod.n_workers)
        return nullptr;
    return &s_wmod.workers[worker_id].wake_latch;
}

static inline void s_bitmap_arm_2lvl(uint64_t _Atomic *armed, uint64_t _Atomic *summary,
                                     unsigned conn_idx)
{
    if (duct_bits_set_if_new(armed, conn_idx)) {
        atomic_thread_fence(memory_order_seq_cst);
        duct_bits_set_if_new(summary, conn_idx >> bits_word_shift);
    }
}

static inline void s_worker_inter_arm(duct_worker_t *w, unsigned conn_idx)
{
    s_bitmap_arm_2lvl(w->inter_armed, w->inter_summary, conn_idx);
}

void duct_worker_inter_arm(unsigned worker_id, unsigned conn_idx)
{
    duct_do_if(worker_id >= s_wmod.n_workers, return);
    s_worker_inter_arm(&s_wmod.workers[worker_id], conn_idx);
}

void duct_worker_done_arm(unsigned worker_id, unsigned conn_idx)
{
    duct_do_if(worker_id >= s_wmod.n_workers, return);
    auto w = &s_wmod.workers[worker_id];
    s_bitmap_arm_2lvl(w->done_armed, w->done_summary, conn_idx);
}

static inline void s_tx_done_skip(duct_conn_t *conn)
{
    auto txq = duct_conn_tx_seq(conn);
    txq->done_skip += 1u;
    if (txq->done_ctl && s_this_worker
        && duct_conn_phase(conn) < conn_quiesced
        && txq->done_reported < txq->done_posted
        && duct_atomic_load(&duct_conn_tx_done(conn)->seq, relaxed)
           + txq->done_skip + txq->done_ctl == txq->done_posted)
        s_bitmap_arm_2lvl(s_this_worker->done_armed, s_this_worker->done_summary,
                          duct_conn_idx_get(conn));
}

/** @brief Per-response payload cap; 0 indicates no explicit cap (coarse
 *  backpressure check applies). Raw (wire-less) protocols cannot reach 0
 *  here — @c duct_proto_create rejects that combo.
 *  The wire's @c max_frame is a parse-time legality bound and no fallback
 *  here: it can exceed the TX OLB capacity, the length-prefix wire's 1 MiB
 *  default among such values, which makes admission block forever.
 */
static inline size_t s_admit_eff_max(const duct_proto_cfg_t *cfg)
{
    return cfg->max_response;
}

/** @brief True if the target TX OLB has room for @p need.
 *
 *  @p need 0 (no explicit cap) falls back to the OLB's coarse backpressure
 *  signal. A null or closing conn is not a backpressure signal; real closure
 *  is reported by the commit path as @c commit_closed.
 */
static inline bool s_admit_leg_room(const duct_conn_t *conn, size_t need)
{
    duct_do_if(!conn, return true);
    auto tx = duct_conn_tx_olb(conn);
    if (!tx)
        return true;
    return need != 0u ? duct_olb_tx_room_contig(tx, need)
                      : !duct_olb_tx_backpressure(tx);
}

/** @brief Arm @p conn's TX-room wake ahead of the caller's last room check.
 *  The stored value is the monotonic packed-head target the wait resolves at
 *  — @p need is the contiguous span a refused room check demanded, 0 the
 *  coarse backpressure form — and the fence pairs with the one io runs after
 *  each head advance: either that check sees the room, or io sees the target
 *  and its next advance's crossing edge wakes this worker. An arm placed
 *  after a failed check lets io free the room unseen. A lane conn arms on
 *  its resident header's zeroed words: the target takes the any-signal
 *  shape its device wake reads.
 */
static void s_tx_wait_arm(duct_conn_t *conn, size_t need)
{
    duct_olb_tx_wait_arm(duct_conn_tx_hdr(conn),
                         duct_olb_tx_wait_target(duct_conn_tx_hdr(conn), need));
}

/** @brief Test @p conn's TX room for @p need, and on a refusal flush this
 *  worker's train and test again. */
static bool s_admit_leg_room_flushed(duct_conn_handle_t handle, const duct_conn_t *conn,
                                     size_t need)
{
    if (s_admit_leg_room(conn, need))
        return true;
    /* Frames on this worker's train hold room without being published, so no
     * io drain frees it and no tx_advance wake follows; the flush does. */
    s_tx_train_flush_for(handle);
    return s_admit_leg_room(conn, need);
}

bool duct_worker_admit_leg(duct_conn_handle_t handle, size_t need)
{
    auto conn = duct_conn_by_handle(handle);
    if (s_admit_leg_room_flushed(handle, conn, need))
        return true;
    s_tx_wait_arm(conn, need);
    return s_admit_leg_room(conn, need);
}

/** @brief External ctrl_stack harvest into the local FIFO. */
static duct_nonnull(1) void s_drain_harvest_ext(duct_worker_t *w)
{
    auto chain = duct_msg_stack_detach(&w->ctrl_stack);
    if (!chain)
        return;
    auto fifo = duct_msg_reverse(chain);
    if (w->ext_pending.head)
        duct_msg_next(w->ext_pending.tail) = fifo;
    else
        w->ext_pending.head = fifo;
    w->ext_pending.tail = chain;
}

/** @brief Bounded quota execution from the ext-pending FIFO; deferral stops the pass. */
static duct_nonnull(1) size_t s_drain_ext(duct_worker_t *w)
{
    if (!w->ext_pending.head)
        return 0u;
    auto cur = w->ext_pending.head;
    auto saved_tail = w->ext_pending.tail;
    size_t count = 0u, lines = 0u;
    w->ext_pending.head = nullptr;
    w->ext_pending.tail = nullptr;
    while (cur && count < worker_ext_drain_quota) {
        if (cur->exec_fn == s_msg_exec_log_line && lines == worker_log_lines_quota)
            break;
        auto next = duct_msg_next(cur);
        auto fn = cur->exec_fn;
        auto rc = exec_done;
        duct_msg_next(cur) = nullptr;
        if (fn)
            rc = fn(cur);
        switch (rc) {
        case exec_done:
            break;
        case exec_defer:
            duct_msg_next(cur) = next;
            w->ext_pending.head = cur;
            w->ext_pending.tail = saved_tail;
            return count;
        case exec_drop:
            duct_del(cur);
            break;
        }
        fn == s_msg_exec_log_line ? (void)++lines : (void)++count;
        cur = next;
    }
    if (cur) {
        w->ext_pending.head = cur;
        w->ext_pending.tail = saved_tail;
    }
    return count + lines;
}

/** @brief Resolve outcome for @c s_dispatch_resolve. */
typedef enum : uint8_t { res_ok, res_gone, res_no_proto, res_unbound, res_retired } resolve_rc_t;

static resolve_rc_t
s_dispatch_resolve(duct_conn_handle_t h, duct_conn_t **out_conn, duct_session_t **out_s);

static duct_nonnull(1, 2) size_t s_drain_lane(const duct_vmq_lane_t *ln,
                                              duct_worker_t *w,
                                              size_t max_frames,
                                              size_t max_bytes)
{
    duct_vmq_drain_pos_t pos = duct_vmq_drain_begin(ln);
    size_t slots = 0u,          /* VMQ slots consumed; gates commit_head */
           frames_used = 0u,    /* frames charged against quota */
           bytes_used = 0u;     /* wire bytes charged against quota */
    for (duct_vmq_hdr_t *hdr = nullptr;
         frames_used < max_frames && bytes_used < max_bytes
         && (hdr = duct_vmq_drain_peek(ln, &pos)) != nullptr; ) {
        duct_exec_rc_t rc;
        size_t quota,
               charge_bytes = 0u;
        uint32_t batch_defer_idx = 0u;
        if (hdr->type == msg_frame_batch) {
            duct_conn_t *bconn;
            duct_session_t *bsess;
            if (s_dispatch_resolve((duct_conn_handle_t){
                    .word = ((const duct_msg_frame_batch_t *)&hdr->payload[0])->conn },
                    &bconn, &bsess) == res_unbound)
                break;
            rc = s_dispatch_batch(hdr, w, &batch_defer_idx);
            auto b = (const duct_msg_frame_batch_t *)&hdr->payload[0];
            /* On partial defer, only acked frames [0..i) count against quota,
             * a pad charging neither frames nor bytes; deferred frames [i..n)
             * are replayed via the defer queue. A defer at index zero charges
             * one frame unit to ensure loop progress. */
            uint32_t done_n = rc == exec_defer ? batch_defer_idx : b->n,
                     frames_n = 0u;
            for (uint32_t k = 0u; k < done_n; ++k)
                if (!(b->frames[k].flags & duct_frame_pad)) {
                    charge_bytes += b->frames[k].len;
                    ++frames_n;
                }
            quota = rc == exec_defer && batch_defer_idx == 0u ? 1u : frames_n;
        } else {
            rc = s_dispatch_msg(hdr);
            quota = 1u;
        }
        pos.head += pos.step;
        ++slots;
        frames_used += quota;
        bytes_used += charge_bytes;
        duct_rtstat_obj_inc(w, rtstats.wfq_drain, quota);
        if (rc != exec_defer)
            continue;
        /* Only msg_frame_batch's own dispatch ever returns exec_defer —
         * msg_callback always runs to completion. Batch defer
         * (partial or full): one heap node, cursor = batch_defer_idx. */
        assert(hdr->type == msg_frame_batch);
        if (batch_defer_idx > 0u)
            duct_rtstat_obj_inc(w, rtstats.batch_partial_defer, 1);
        if (!s_defer_batch_from_vmq(&w->defer_q, hdr, batch_defer_idx)) {
            /* Defer node OOM is terminal for the undeferred suffix:
             * drops the suffix and notifies the protocol via on_error with
             * rc_no_memory. */
            auto b = (const duct_msg_frame_batch_t *)&hdr->payload[0];
            auto c = duct_conn_by_handle((duct_conn_handle_t){ .word = b->conn });
            if (c && duct_conn_rx_olb(c))
                for (uint32_t j = batch_defer_idx; j < b->n; ++j)
                    s_rx_ack(c, b->frames[j].len, b->frames[j].offset + b->frames[j].len);
            duct_rtstat_obj_inc(w, rtstats.defer_oom_drop, b->n - batch_defer_idx);
            auto s = c ? duct_session_by_conn(c) : nullptr;
            if (s && s->proto)
                s_fire_error(s, duct_proto_cfg_of(s->proto), rc_no_memory);
        }
    }
    if (slots != 0u)
        duct_vmq_commit_head(ln, pos.gen, pos.head);
    return slots;
}

/** @brief WFQ-lane range drain, [from, to), per-lane frame + byte quota. */
static duct_nonnull(4) size_t s_drain_range(duct_vmq_mpsc_t *wfq,
                                                    unsigned from, unsigned to,
                                                    duct_worker_t *w,
                                                    size_t max_per_lane,
                                                    size_t byte_quota)
{
    size_t total = 0u;
    for (unsigned i = from; i < to; ++i) {
        auto ln = duct_mpsc_lane(wfq, i);
        total += s_drain_lane(&ln, w, max_per_lane, byte_quota);
    }
    return total;
}

void duct_worker_wfq_wait_arm(unsigned worker_id, unsigned io_id)
{
    if (worker_id >= s_wmod.n_workers || io_id >= duct_wfq_io_waiters_max)
        return;
    duct_atomic_fetch(or, &s_wmod.workers[worker_id].wfq_io_waiters,
                      1ull << io_id, release);
    /* Also wakes worker_id through the same wake_latch/futex pair its
     * sleep path checks: setting wfq_io_waiters alone does not unblock a
     * worker already past its pre-sleep drain and about to call
     * duct_futex_wait, and nothing else re-arms that wait later — the
     * retry stalls forever. */
    s_wake(worker_id);
}

void duct_worker_wfq_wait_clear(unsigned worker_id, unsigned io_id)
{
    if (worker_id >= s_wmod.n_workers || io_id >= duct_wfq_io_waiters_max)
        return;
    duct_atomic_fetch(and, &s_wmod.workers[worker_id].wfq_io_waiters,
                      ~(1ull << io_id), relaxed);
}

/** @brief Armed-waiter kick, every bit, once.
 *  Called after the normal lane is drained, where frame batches are
 *  published.
 */
static void s_drain_kick_io_waiters(duct_worker_t *w)
{
    uint64_t bits = duct_atomic_exchange(&w->wfq_io_waiters, 0u, acq_rel);
    while (bits) {
        unsigned io_id = duct_ctz_ull(bits);
        bits &= bits - 1u;
        duct_io_wake(io_id);
    }
}

/** @brief Drain one fair pass across ext, HI, NORM, and LO lane ranges.
 *
 *  @ref duct_wfq_pri_lane maps each (priority, worker_id, io_id) to exactly
 *  one lane; @p hi_lane / @p norm_lane / @p lo_lane are the base (io_id 0) of
 *  @p w three @c n_io-wide ranges — one lane per producer I/O thread keeps
 *  every ring single-producer/single-consumer. A base index @c >= wfq->n_lanes
 *  is treated as an empty range without indexing past @c lane_off[].
 */
static duct_nonnull(1) size_t s_drain_pass(duct_worker_t *w,
                                                   unsigned hi_lane,
                                                   unsigned norm_lane,
                                                   unsigned lo_lane)
{
    auto wfq = w->wfq;
    size_t drained = 0u;
    /* Frame batches are published only to the NORM lane; HI and LO never
     * carry wire bytes, so their byte quota stays unbounded. */
    if (hi_lane < wfq->n_lanes)
        drained += s_drain_range(wfq, hi_lane, hi_lane + w->n_io, w,
                                        duct_wfq_quota_fast, wfq_quota_none);
    if (norm_lane < wfq->n_lanes)
        drained += s_drain_range(wfq, norm_lane, norm_lane + w->n_io, w,
                                        duct_wfq_quota_norm, duct_wfq_byte_quota_norm);
    s_drain_kick_io_waiters(w);
    if (lo_lane < wfq->n_lanes)
        drained += s_drain_range(wfq, lo_lane, lo_lane + w->n_io, w,
                                        duct_wfq_quota_bg, wfq_quota_none);
    drained += s_drain_ext(w);
    return drained;
}

/** @brief Deferred batch node: inline batch copy + cursor. The node carves in
 *  its session's page-0 defer region — a sessionless conn's batch, still
 *  inside its bind window, in that conn block's TX retry copy units instead.
 */
duct_msg_chain_decl(batch_defer_node_t,
    uint32_t from;  /**< Cursor: first unprocessed frame index. */
    alignas(alignof(duct_conn_handle_t)) duct_msg_frame_batch_t batch;
);

/** @brief Size of a defer node for a batch of @p n frames. */
static inline size_t s_defer_node_size(unsigned n)
{
    return sizeof(batch_defer_node_t) + (size_t)n * sizeof(duct_msg_frame_t);
}

static uint32_t s_defer_units_of(unsigned n)
{
    return (uint32_t)((s_defer_node_size(n) + session_defer_grain - 1u)
                      / session_defer_grain);
}

static uint8_t *s_defer_region_take(duct_session_t *s, uint32_t units)
{
    auto maps = duct_session_defer_maps(s);
    uint32_t run = 0u;
    for (uint32_t i = 0u; i < duct_session_defer_units; ++i) {
        if (maps->units[i >> 6] & (1ull << (i & 63u))) {
            run = 0u;
            continue;
        }
        if (++run == units) {
            uint32_t base = i + 1u - units;
            for (uint32_t k = base; k <= i; ++k)
                maps->units[k >> 6] |= 1ull << (k & 63u);
            return duct_session_defer_region(s) + (size_t)base * session_defer_grain;
        }
    }
    return nullptr;
}

static bool s_defer_in_session(const duct_session_t *s, const void *p)
{
    auto base = duct_session_defer_region(s);
    return (const uint8_t *)p >= base
        && (const uint8_t *)p < base + duct_session_defer_bytes;
}

static void s_defer_region_release(const duct_session_t *s, batch_defer_node_t *node)
{
    auto maps = duct_session_defer_maps(s);
    uint32_t base = (uint32_t)(((uintptr_t)node
                                - (uintptr_t)duct_session_defer_region(s))
                               / session_defer_grain);
    for (uint32_t k = base, units = s_defer_units_of(node->batch.n);
         k < base + units; ++k)
        maps->units[k >> 6] &= ~(1ull << (k & 63u));
}

static uint8_t *s_retry_copy_take(duct_conn_t *conn, size_t len);
static void s_retry_copy_release(duct_conn_t *conn, void *p, size_t len);

/** @brief The session whose block carries @p p, by address alone.
 *
 *  A closing session no longer resolves through its conn, so the node's home
 *  is a fact of the pool maps, not of any live binding.
 *  @return The owning session, or null when @p p sits outside the session
 *          pool — a conn-copy node of the bind window.
 */
static duct_session_t *s_defer_node_session(const void *p)
{
    auto blocks = duct_session_pool_blocks();
    auto base = (const uint8_t *)blocks->vm.base;
    if ((const uint8_t *)p < base
        || (const uint8_t *)p >= base + (size_t)blocks->n_blocks * blocks->block_size)
        return nullptr;
    return (duct_session_t *)(base
        + (size_t)(((const uint8_t *)p - base) / blocks->block_size)
              * blocks->block_size);
}

/** @brief Return @p node to the region it carved: its session's defer region
 *  where it holds one, else the TX retry copy units of @p conn — the
 *  sessionless bind window's home. The teardown disciplines guarantee a live
 *  owner here: a session's nodes leave the queue before its block returns, a
 *  conn's before its block retires.
 */
static void s_defer_node_free(duct_conn_t *conn, batch_defer_node_t *node)
{
    assert(conn);
    auto s = s_defer_node_session(node);
    if (s) {
        s_defer_region_release(s, node);
        return;
    }
    s_retry_copy_release(conn, node, s_defer_node_size(node->batch.n));
}

static void s_defer_clear(duct_deferred_queue_t *q)
{
    for (auto m = q->q.head; m; ) {
        auto next = duct_msg_next(m);
        auto node = DUCT_CAST(batch_defer_node_t, msg, m);
        auto conn = duct_conn_by_handle((duct_conn_handle_t){ .word = node->batch.conn });
        assert(conn);
        s_defer_node_free(conn, node);
        m = next;
    }
    q->q.head = nullptr;
    q->q.tail = nullptr;
    for (unsigned i = 0u; i < DUCT_BITMAP_WORDS; ++i)
        duct_atomic_store(&q->mask[i], 0u, relaxed);
}

static inline bool
s_defer_mask_test(const uint64_t _Atomic *mask, duct_conn_handle_t h)
{
    return h.gen != 0u && duct_bits_test(mask, (unsigned)h.idx);
}

static inline void
s_defer_mask_set(uint64_t _Atomic *mask, duct_conn_handle_t h)
{
    if (h.gen != 0u)
        duct_bits_set(mask, (unsigned)h.idx);
}

/** @brief Ready-node enqueue into the defer FIFO; mask bit from @c batch.conn. */
static void
s_defer_node_push(duct_deferred_queue_t *q, batch_defer_node_t *node)
{
    duct_msg_queue_push(&q->q, &node->msg);
    auto h = (duct_conn_handle_t){ .word = node->batch.conn };
    if (h.gen != 0u && duct_conn_by_handle(h))
        duct_bits_set(q->mask, (unsigned)h.idx);
}

/** @brief Defer-node admission under its budget, payload copied, cursor set.
 *  The node carves in the batch's session's page-0 defer region, first-fit
 *  over the grain units; a conn still inside its bind window has no session,
 *  so its node takes that conn block's TX retry copy units. Either home
 *  answering empty is the allocation failing — the caller drops the suffix.
 *  @retval true   Success.
 *  @retval false  Budget spent, or the copy region full.
 */
static bool
s_defer_batch_from_vmq(duct_deferred_queue_t *q,
                       const duct_vmq_hdr_t *hdr,
                       uint32_t from)
{
    auto batch = (const duct_msg_frame_batch_t *)&hdr->payload[0];
    auto conn = duct_conn_by_handle((duct_conn_handle_t){ .word = batch->conn });
    assert(conn);
    auto s = duct_session_by_conn(conn);
    auto node = s ? (batch_defer_node_t *)s_defer_region_take(s, s_defer_units_of(batch->n))
                  : (batch_defer_node_t *)s_retry_copy_take(conn,
                                                            s_defer_node_size(batch->n));
    if (!node)
        return false;
    node->from = from;
    memcpy(&node->batch, hdr->payload,
           sizeof(duct_msg_frame_batch_t) + (size_t)batch->n * sizeof(duct_msg_frame_t));
    s_defer_node_push(q, node);
    return true;
}

/** @brief Deferred-batch replay from node->from.
 *  Returns exec_done when all frames processed, exec_defer if re-deferred
 *  (node->from updated).
 */
static duct_exec_rc_t s_defer_replay_node(batch_defer_node_t *node)
{
    auto w = s_this_worker;
    assert(w);
    auto b = &node->batch;
    auto conn = duct_conn_by_handle((duct_conn_handle_t){ .word = b->conn });
    if (!conn)
        return exec_done;
    return s_dispatch_batch_frames(w, b, node->from, &node->from);
}

/** @brief One defer-FIFO retry pass; re-deferral keeps the same node.
 *
 *  Only batch_defer_node nodes live in the queue. s_defer_replay_node uses
 *  node->from as cursor; on re-defer the cursor advances, the node stays.
 */
static duct_nonnull(1) bool s_defer_drain(duct_worker_t *w)
{
    auto q = &w->defer_q;
    if (!q->q.head)
        return false;
    duct_msg_t *kept = nullptr,
               *kept_tail = nullptr;
    bool progress = false;
    uint64_t _Atomic mask[DUCT_BITMAP_WORDS] = {};
    for (auto m = q->q.head; m; ) {
        auto next = duct_msg_next(m);
        auto node = DUCT_CAST(batch_defer_node_t, msg, m);
        auto h = (duct_conn_handle_t){ .word = node->batch.conn };
        if (s_defer_mask_test(mask, h)) {
            duct_msg_next(m) = nullptr;
            if (kept_tail)
                duct_msg_next(kept_tail) = m;
            else
                kept = m;
            kept_tail = m;
        } else {
            auto rc = s_defer_replay_node(node);
            if (rc == exec_defer) {
                s_defer_mask_set(mask, h);
                duct_msg_next(m) = nullptr;
                if (kept_tail)
                    duct_msg_next(kept_tail) = m;
                else
                    kept = m;
                kept_tail = m;
            } else {
                progress = true;
                auto live = duct_conn_by_handle(h);
                assert(live);
                s_defer_node_free(live, node);
            }
        }
        m = next;
    }
    q->q.head = kept;
    q->q.tail = kept_tail;
    memcpy(q->mask, mask, sizeof(mask));
    return progress;
}

void duct_worker_conn_defer_discard(const duct_conn_handle_t *conn)
{
    auto w = s_this_worker;
    assert(w);
    auto ch = *conn;
    duct_do_if(ch.gen == 0u, return);
    auto q = &w->defer_q;
    auto c = duct_conn_by_handle(ch);
    duct_msg_t *kept = nullptr,
               *kept_tail = nullptr;
    for (auto m = q->q.head; m; ) {
        auto next = duct_msg_next(m);
        auto node = DUCT_CAST(batch_defer_node_t, msg, m);
        if (node->batch.conn == conn->word) {
            if (c && duct_conn_rx_olb(c))
                for (uint32_t k = node->from; k < node->batch.n; ++k) {
                    auto f = &node->batch.frames[k];
                    s_rx_ack(c, f->len, f->offset + f->len);
                }
            assert(c);
            s_defer_node_free(c, node);
        } else {
            duct_msg_next(m) = nullptr;
            if (kept_tail)
                duct_msg_next(kept_tail) = m;
            else
                kept = m;
            kept_tail = m;
        }
        m = next;
    }
    q->q.head = kept;
    q->q.tail = kept_tail;
    duct_bits_clear(q->mask, (unsigned)ch.idx);
}

static duct_exec_rc_t s_dispatch_msg(duct_vmq_hdr_t *hdr)
{
    auto m = (duct_msg_t *)&hdr->payload[0];
    return m->exec_fn ? m->exec_fn(m) : exec_done;
}

/** @brief Shared handle → conn → session → proto resolution for frame/inter-pkt
 *  dispatch and frame retry. @c res_unbound is a live conn with no session yet,
 *  @c phase == conn_unbound and no @c fl_req_close armed — its own ctrl
 *  (session_open/conn_join) is still queued behind the ext_pending backlog
 *  while this handle's WFQ traffic already drained, not a torn-down conn; a
 *  close request posted means the ctrl handler already refused the bind and
 *  the io run is dropping the last unit, so deferring to a bind that will
 *  never come would orphan the node past the slot's recycle. Both tests read
 *  one acquire load of the word. @c res_retired is a live conn
 *  with no session at or past @c conn_retire_done: its worker has finished
 *  the teardown half and the release count is draining, so a caller
 *  reads and acks none of them. Centralizes resolution only, not policy:
 *  callers apply their own distinct outcome per state (defer/drop/ack), and
 *  anything beyond conn+session+proto — @c rx_buf, @c wire_rebind_next —
 *  stays a per-site check outside this helper.
 */
static resolve_rc_t
s_dispatch_resolve(duct_conn_handle_t h, duct_conn_t **out_conn, duct_session_t **out_s)
{
    auto conn = duct_conn_by_handle(h);
    auto s = conn ? duct_session_by_conn(conn) : nullptr;
    *out_conn = conn;
    *out_s = s;
    if (!conn)
        return res_gone;
    if (!s) {
        uint64_t word = duct_atomic_load(duct_conn_gen_req(conn), acquire);
        auto phase = duct_gen_req_phase(word);
        if (phase == conn_unbound && !(word & (uint64_t)fl_req_close))
            return res_unbound;
        return phase >= conn_retire_done ? res_retired : res_gone;
    }
    return s->proto ? res_ok : res_no_proto;
}

static inline bool s_hctx_parked(const duct_stream_ctx_t *h);
static inline void s_hctx_wake(duct_coop_t *cp, duct_stream_ctx_t *h);

static bool s_engine_park_flush(duct_conn_t *conn);
static uint8_t *s_engine_park_span(duct_conn_t *conn, duct_wire_codec_t *codec, size_t len);
static void s_engine_retry_ensure(duct_conn_t *conn, duct_wire_codec_t *codec);

static void redirect_take(duct_session_t *s, const duct_proto_cfg_t *cfg,
                          duct_conn_id_t cid, duct_stream_id_t sid,
                          const duct_wire_codec_t *codec, duct_view_u8 pdu,
                          redirect_t *out);
static void s_redirect_release(redirect_t *r);
static void *s_redirect_reserve(duct_unseal_ctx_t *self, size_t *out_cap);
static bool s_redirect_commit(duct_unseal_ctx_t *self, size_t len);

static duct_exec_rc_t s_dispatch_one_frame(duct_worker_t *w, duct_conn_t *conn,
    duct_session_t *s, duct_conn_id_t cid,
    duct_frame_t frame, duct_span_t ack, redirect_t *redirect);

static duct_exec_rc_t s_dispatch_sealed_frame(duct_worker_t *w, duct_conn_t *conn,
    duct_session_t *s, duct_conn_handle_t handle, const duct_msg_frame_t *task);

static void s_sealed_stale_ack(duct_conn_t *conn, const duct_msg_frame_t *task)
{
    auto sc = duct_conn_sealed_ctx(conn);
    uint32_t unacked = task->len;
    if (sc && sc->codec && sc->codec->task_off > 0u) {
        unacked = sc->codec->task_off < task->len ? task->len - sc->codec->task_off : 0u;
        sc->codec->task_off = 0u;
    }
    if (sc && sc->head_unsealed) {
        sc->head_unsealed = false;
        if (!sc->codec || unacked == task->len)
            unacked = 0u;
    }
    if (unacked > 0u)
        s_rx_ack(conn, unacked, task->offset + task->len);
}

static duct_exec_rc_t s_dispatch_frame(duct_worker_t *w, duct_conn_handle_t handle,
                                        const duct_msg_frame_t *task)
{
    duct_conn_t *conn;
    duct_session_t *s;
    auto rr = s_dispatch_resolve(handle, &conn, &s);
    /* A frame queued or deferred ahead of the retire confirm reaches here after it: the ext queue
     * drains ahead of the lanes, and the defer queue replays in a pass of its own. io frees the rings
     * once it takes the retire request, so none is read or acked. */
    if (rr == res_retired)
        return exec_done;
    if (rr == res_gone) {
        /* A closing session is a sink until its outbound ring drains. Leaving
         * these bytes unacked can close both peers' windows permanently.
         * Bound conns only: a word still at conn_bound has not taken the
         * close claim, so nothing has entered any release path and the ring
         * is stable under the ack; past the claim, a bound conn's finalize
         * runs at the conn_lost consume on this same worker — never parallel
         * to a frame of its own — while an unbound conn io discards
         * mid-batch with its frames deferred unacked, io's release and the
         * next acquire's page-0 reset running parallel to this frame. The
         * session_token load — retained until that consume — is the one
         * race-free word that still names the bound conns among them. */
        if (conn
            && (duct_conn_phase(conn) == conn_bound
                || duct_atomic_load(&conn->session_token, acquire) != handle_null)
            && duct_conn_rx_olb(conn)) {
            if (task->sealed_epoch)
                s_sealed_stale_ack(conn, task);
            else
                s_rx_ack(conn, task->len, task->offset + task->len);
        }
        return exec_done;
    }
    if (!duct_conn_rx_olb(conn))
        /* Checked ahead of res_unbound on purpose: rx_buf is set at accept,
         * before any ctrl post, so a live conn with a pending bind (the
         * res_unbound case below) should already have it — this only drops
         * (not defers) whatever state manages to reach here without one. */
        return exec_done;
    if (rr == res_unbound)
        /* Retry once the session bind completes. */
        return exec_defer;
    if (rr == res_no_proto) {
        /* Session torn down by another worker — ack and drop. */
        s_rx_ack(conn, task->len, task->offset + task->len);
        return exec_done;
    }
    if (s->switch_stage == switch_fencing)
        return exec_defer; /* wire-changing switch in flight; replayed once every leg's fence lands, no ack */
    if (task->flags & duct_frame_pad) {
        s_rx_ack(conn, task->len, task->offset + task->len);
        return exec_done;
    }
    if (task->flags & duct_frame_end) {
        /* A parse error records close_protocol_error before posting the end;
         * any other end is the peer's FIN. */
        auto reason = duct_gen_req_reason(duct_atomic_load(duct_conn_gen_req(conn), relaxed));
        duct_worker_conn_close(handle, reason == close_protocol_error ? reason : close_peer);
        return exec_done;
    }
    /* task->sealed_epoch, not conn->wire->unseal: a deferred task can
     * outlive its own conn's wire rebind (same reasoning as
     * task->header_size just below, duct_msg_frame_t's own doc) —
     * re-deriving sealed-ness from conn->wire on every replay reroutes a
     * stale task through whatever dispatch path the current wire implies.
     * Zero means "parsed under a plain wire";
     * s_dispatch_sealed_frame itself compares the nonzero generation
     * against the conn's current one to catch a stale replay. */
    if (task->sealed_epoch)
        return s_dispatch_sealed_frame(w, conn, s, handle, task);
    auto cid = duct_session_conn_id_by_handle(s, handle);
    /* A refused join detaches its leg and leaves the conn bound until the
     * close fence lands, so frames already posted for it resolve here with no
     * leg in the session: ack and drop. */
    if (cid == duct_session_max_legs) {
        s_rx_ack(conn, task->len, task->offset + task->len);
        return exec_done;
    }
    /* task->header_size, pinned at parse time — not conn->wire->header_size,
     * which may already be the *next* wire's for a frame replayed past its
     * own conn's rebind. */
    size_t hdr = task->header_size;
    duct_frame_t frame = {
        .stream_id = task->stream_id,
        .flags = task->flags,
        .payload = { .data = duct_conn_rx_data(conn) + task->offset + hdr,
                     .size = task->len - hdr },
    };
    return s_dispatch_one_frame(w, conn, s, cid, frame,
        duct_span_of_rx((duct_conn_t *)conn, task->offset, task->len), nullptr);
}

typedef enum duct_stream_claim_rc : uint8_t {
    claim_fallthrough, /**< stream_id == 0 or handler_kind == handler_none: caller runs on_frame. */
    claim_handled,      /**< Claimed, errored, or handed to a handler coroutine. */
    claim_busy,         /**< Existing handler_ctx not parked; caller decides defer vs drop. */
    claim_count,        /**< Not a valid outcome — array sizing, loop bounds. */
} duct_stream_claim_rc_t;

/** @brief Close @p sid on fl_frame_rst as close_peer, on a bare fl_frame_fin
 *  as close_normal. Flags carrying neither are a no-op. */
static void s_stream_close_on_flags(duct_session_t *s, duct_stream_id_t sid,
                                    duct_frame_flags_t flags)
{
    if (duct_has(flags, duct_or(fl_frame_fin, fl_frame_rst)))
        duct_session_stream_close(s, sid,
            duct_has(flags, fl_frame_rst) ? close_peer : close_normal);
}

/** @brief Stream claim, server-push, and handler-coroutine dispatch for one
 *  frame.
 *
 *  Shared by @c s_dispatch_frame_body and @c s_inter_pkt, which differ in what
 *  a failed claim or a busy stream should do — replay versus drop — so that
 *  decision, and the hold ahead of it, stay with each caller.
 *  @p ack — the frame's held-payload span — is only read from, or handed off into the
 *  handler ctx; the caller still owns resolving it on every returned path.
 */
static duct_stream_claim_rc_t s_dispatch_stream_claim(duct_worker_t *w, duct_conn_t *conn,
    duct_session_t *s, const duct_proto_cfg_t *cfg, duct_conn_id_t cid,
    duct_frame_t frame, duct_span_t ack)
{
    /* An RST names a stream to end, so it opens none: a refusal below answers
     * the peer's RST with an RST, and two ends doing that never stop. The term
     * is on rst alone — a fin arrives with the final data of a one-frame
     * exchange and has to open the stream it ends. The last term asks whether
     * the slot is taken; duct_stream_state answers slot->proto_state instead,
     * null on a claimed stream whenever the proto sets no create_stream_state,
     * and costs a second hash lookup per frame. */
    if (duct_has(cfg->flags, fl_proto_multiplexed) && frame.stream_id != 0u
        && duct_has(s->flags, fl_session_multiplexed)
        && !duct_has(frame.flags, fl_frame_rst)
        && !duct_session_stream_slot(s, frame.stream_id)) {
        duct_response_t open_out = {};
        duct_stream_admit_t admit;
        /* The RST needs no wire-capability check: a non-zero stream_id reaches
         * here only from a wire that parses one, and every such wire carries
         * the flags too. rc_again, not rc_no_memory — nothing allocated and
         * failed, and the peer may retry this stream once a slot frees. */
        if (!duct_session_stream_claim(s, frame.stream_id, &open_out, &admit)) {
            if (admit == stream_admit_full) {
                s_ctl_send_fin(s, cid, frame.stream_id, fl_frame_rst, stream_err_refused);
                s_fire_error(s, cfg, rc_again);
            } else if (admit == stream_admit_rejected) {
                s_ctl_send_fin(s, cid, frame.stream_id, fl_frame_rst, stream_err_rejected);
                s_fire_error(s, cfg, rc_invalid_arg);
            } else {
                s_fire_error(s, cfg, rc_invalid_arg);
            }
            s_frame_ack_apply(conn, ack);
            s_ingress_drop_created(ack);
            return claim_handled;
        }
        if (cfg->on_stream_open)
            duct_discard s_response_put(s, &open_out, cid, frame.stream_id, fl_frame_none,
                                        nullptr, nullptr);
    }
    if (cfg->handler_kind == handler_none || frame.stream_id == 0u)
        return claim_fallthrough;
    auto cp = &w->coop;
    auto slot = duct_session_stream_slot(s, frame.stream_id);
    /* An abort ends both halves at once, so the handler is cancelled rather
     * than handed a frame whose reply nobody is left to read. A fin ends only
     * the peer's half and falls through: the handler runs on, and the stream
     * closes when it returns (@ref s_hctx_stream_done). */
    if (duct_has(frame.flags, fl_frame_rst)) {
        s_stream_close_on_flags(s, frame.stream_id, frame.flags);
        s_frame_ack_apply(conn, ack);
        s_ingress_drop_created(ack);
        return claim_handled;
    }
    /* Past its own end: the peer already said it was done. */
    if (slot && duct_has(slot->flags, fl_stream_peer_done)) {
        s_ctl_send_fin(s, cid, frame.stream_id, fl_frame_rst, stream_err_rejected);
        s_fire_error(s, cfg, rc_invalid_arg);
        s_frame_ack_apply(conn, ack);
        s_ingress_drop_created(ack);
        return claim_handled;
    }
    if (slot && slot->handler_ctx && !s_hctx_parked(slot->handler_ctx))
        return claim_busy;
    /* Recorded here, past the busy check and before either delivery branch:
     * a deferred frame has not reached the handler yet, and marking it early
     * leaves its own replay to meet the refusal above. */
    if (slot && duct_has(frame.flags, fl_frame_fin))
        slot->flags = duct_or(slot->flags, fl_stream_peer_done);
    if (slot && slot->handler_ctx) {
        auto hctx = slot->handler_ctx;
        /* dispatch_frontier does NOT advance here: the handler may hold
         * frame.payload well past this call (async_yield turns), so
         * advancing marks this offset reached before it is actually read.
         * the frame's pin already covers that window; s_hctx_rx_ack advances
         * dispatch_frontier once the handler is truly done. */
        hctx->frame = frame;
        hctx->conn_id = cid;
        hctx->span = ack;
        s_frame_hold_pin(conn, ack);
        duct_response_reset(&hctx->out);
        s_hctx_wake(cp, hctx);
        return claim_handled;
    }
    /* First frame: create handler coro + ctx. RX not acked — handler owns it.
     * slot is non-NULL here: claim above succeeded (fl_proto_multiplexed +
     * handler_kind != none is validated by duct_proto_create, which also
     * guarantees the streams region is initialized). */
    assert(slot);
    /* dispatch_frontier does not advance here either — same reasoning as
     * the existing-hctx branch above; s_hctx_rx_ack advances it once the
     * handler is truly done with frame.payload. handler_oom below is the
     * one exit from this branch that never reads it, so it advances
     * frontier itself. */
    auto hctx = duct_session_stream_ctx_slot(s, slot);
    *hctx = (duct_stream_ctx_t){
        .s = s, .stream_id = frame.stream_id, .conn_id = cid,
        .frame = frame, .span = ack,
        .out = { .control.stream_op_conn_id = duct_conn_id_same },
        .stream_state = slot->proto_state,
    };
    s_frame_hold_pin(conn, ack);
    slot->handler_ctx = hctx;
    if (cfg->handler_kind == handler_async) {
        auto co = duct_async_acquire(&cp->async_pool, cfg->handler_async);
        if (!co)
            goto handler_oom;
        co->state = hctx;
        co->on_done = s_hctx_async_done;
        co->on_done_ctx = hctx;
        co->in_wait = false;
        hctx->au = co;
        duct_async_queue_enqueue(&cp->async_queue, co, coop_run);
    } else if (cfg->handler_kind == handler_coro) {
        auto co = duct_coro_acquire(&cp->pool, cfg->handler_coro, hctx);
        if (!co)
            goto handler_oom;
        co->on_resume = s_hctx_sf_resume;
        co->on_resume_ctx = hctx;
        hctx->co = co;
        duct_coro_queue_put(&cp->queue, co);
    } else {
        /* handler_kind == handler_none is rejected by duct_proto_create for
         * multiplexed protos with a stream_handler; reaching here means a
         * bypass. Roll back the ctx — no coro to cancel. */
        goto handler_oom;
    }
    return claim_handled;

handler_oom:
    slot->handler_ctx = nullptr;
    s_fire_error(s, cfg, rc_no_memory);
    duct_session_stream_close(s, frame.stream_id, close_internal_error);
    /* The hold this branch raised above is this path's own to drop — a
     * leaked pin would hold the ring's window (and the conn's refs unit)
     * past every resolution this frame will ever get. */
    s_frame_ack_apply(conn, ack);
    s_ingress_drop_pinned(conn, &ack);
    return claim_handled;
}

/** @brief Stamp @p s's idle clock for a frame accepted on @p conn.
 *  Only a session with an idle timer pending takes a stamp, and only from a
 *  socket leg: a frame off an attached fd or a device says nothing of the peer.
 */
static inline void s_idle_heard(const duct_worker_t *w, const duct_conn_t *conn,
                                duct_session_t *s)
{
    if (s->idle_at != session_idle_unarmed && duct_conn_peer_socket(conn))
        s->idle_at = w->pass_ns;
}

/** @brief Count one frame of @p bytes payload in leg @p cid's rx tally. */
static inline void s_count_rx(const duct_session_t *s, duct_conn_id_t cid, size_t bytes)
{
    assert(cid < duct_session_max_legs);
    auto tally = &duct_session_counters(s)[cid];
    tally->rx_frames += 1u;
    tally->rx_bytes += bytes;
}

/** @brief Claim, handler or @c on_frame, and answer for one already resolved
 *  frame, wherever its bytes came from.
 *
 *  The RX ring through @c s_dispatch_frame, or a sealed wire's decrypted
 *  cleartext through @c s_dispatch_sealed_frame. @p ack — the held payload's
 *  span — tells every ack site in this body, and the multiplexed-handler
 *  completion path which can finish long after this call returns, which
 *  sink to advance. An answer parked aliasing the frame carries @p ack,
 *  which lands as the answer resolves.
 *
 *  A frame counts in its leg's rx tally once a stream handler claims it or
 *  @c on_frame answers with anything but @c rc_defer; a deferred frame counts
 *  at its replay.
 *
 *  @p cid stays a parameter because @ref duct_session_conn_id_by_handle is a
 *  real per-session-leg lookup, and the sealed drain loop below calls this
 *  once per inner frame in one record; hoisting that lookup out to once per
 *  task is load-bearing.
 */
static duct_exec_rc_t s_dispatch_frame_body(duct_worker_t *w, duct_conn_t *conn,
    duct_session_t *s, const duct_proto_cfg_t *cfg, duct_conn_id_t cid,
    duct_frame_t frame, duct_span_t ack, redirect_t *redirect)
{
    switch (s_dispatch_stream_claim(w, conn, s, cfg, cid, frame, ack)) {
    case claim_handled:
        s_count_rx(s, cid, frame.payload.size);
        s_idle_heard(w, conn, s);
        return exec_done;
    case claim_busy:    return exec_defer;
    case claim_fallthrough: break;
    default: duct_unreachable();
    }
    duct_response_t out;
    duct_response_reset(&out);
    auto rc = cfg->on_frame(s, cid, &frame, &out, s->proto_state);
    if (rc == rc_defer) {
        duct_response_release_owned(&out);
        return exec_defer;
    }
    s_count_rx(s, cid, frame.payload.size);
    if (rc != rc_ok) {
        /* Discard: ack the bytes, no response / control / stream close. A
         * proto_switch recorded during the callback still applies. */
        s_frame_ack_apply(conn, ack);
        s_ingress_drop_created(ack);
        s_response_drop(s, &out);
        return exec_done;
    }
    s_idle_heard(w, conn, s);
    w->rx_ack = &ack;
    auto c_rc = s_response_take(s, &out, cid, frame.stream_id, frame.flags, redirect, nullptr);
    if (w->rx_ack) {
        /* No park took the frame's reference over: its ack lands and what
         * the producer created drops here. */
        s_frame_ack_apply(conn, ack);
        s_ingress_drop_created(ack);
    }
    w->rx_ack = nullptr;
    if (c_rc == commit_internal)
        return exec_done;
    /* Adoption takes on_frame's rc_ok on a frame whose ack total reaches
     * roam_at. No byte past this frame's datagram is acked yet, a sealed
     * record's ring bytes going at its unseal, so reaching roam_at places the
     * frame at or past the datagram that proposed the address. A frame a
     * stream handler still holds only keeps acked short, deferring the move
     * to a later accept. */
    if (duct_has(duct_conn_state(conn), fl_conn_roaming)) {
        auto rx = duct_conn_rx_olb(conn);
        uint64_t at = duct_atomic_load(&rx->acked, relaxed);
        if (at >= duct_atomic_load(&rx->roam_at, acquire)) {
            duct_atomic_store(&rx->accept_at, at, release);
            auto sc = duct_conn_sealed_ctx(conn);
            if (sc && sc->codec)
                duct_wire_codec_owd_reset(sc->codec);
            auto rh = duct_conn_handle_get(conn);
            /* io re-points the socket on this post: records committed ahead
             * of it leave through the current peer. */
            s_tx_train_flush_for(rh);
            duct_io_post_peer_roam(&rh);
        }
    }
    return exec_done;
}

/** @brief Dispatch one frame of @p conn unless an answer to an earlier one still
 *  waits parked.
 *  The wait is @p conn's RX ring hold, which every output parked during the
 *  dispatch writes and which stands until the last of them is served, on
 *  whichever leg it parked; @c exec_defer leaves the frame for its replay once
 *  those outputs publish, fail or lose their legs. */
static duct_exec_rc_t s_dispatch_one_frame(duct_worker_t *w, duct_conn_t *conn,
    duct_session_t *s, duct_conn_id_t cid,
    duct_frame_t frame, duct_span_t ack, redirect_t *redirect)
{
    auto cfg = duct_proto_cfg_of(s->proto);
    duct_do_if(!cfg->on_frame, return exec_done);
    auto hold = s_conn_tx_hold(conn);
    if (s_tx_held(s, hold, conn)) {
        return exec_defer;
    }
    w->hold_into = hold;
    w->hold_conn = conn;
    auto rc = s_dispatch_frame_body(w, conn, s, cfg, cid, frame, ack, redirect);
    w->hold_into = nullptr;
    w->hold_conn = nullptr;
    return rc;
}

/** @brief Engine decrypt-in-place target: @p self's codec cleartext buffer
 *  at its current write cursor, with the room left there.
 *
 *  Never fails, and its one driver reaches it holding at least @c pdu_ct_max:
 *  @ref s_dispatch_sealed_frame defers until the room left in @c ct_buf clears
 *  that bar. Reporting the room lets an engine size its write against the
 *  span it was handed; @ref s_unseal_commit catches one that does not. No
 *  copy from an engine-owned buffer — the engine decrypts straight
 *  into codec state.
 */
static void *s_unseal_reserve(duct_unseal_ctx_t *self, size_t *out_cap)
{
    auto codec = self->codec;
    *out_cap = duct_x_slot_obj_cap(duct_at(codec->ct_buf)) - codec->ct_len;
    return duct_at(codec->ct_buf) + codec->ct_len;
}

/** @brief Cleartext-cursor advance for @p len just-decrypted bytes.
 *  Makes them visible to the RX drain, out of @ref s_unseal_reserve's span.
 *
 *  Bytes written but never committed this way (an aborted or
 *  still-buffering decrypt) stay invisible — the next reservation starts
 *  at the same, un-advanced cursor and overwrites them.
 *
 *  Returns false if @p len exceeds available buffer capacity without
 *  advancing the cursor.
 */
static bool s_unseal_commit(duct_unseal_ctx_t *self, size_t len)
{
    auto codec = self->codec;
    size_t room = duct_x_slot_obj_cap(duct_at(codec->ct_buf)) - codec->ct_len;
    duct_do_if(len > room, return false);
    codec->ct_len += (uint32_t)len;
    return true;
}

/** @brief Engine decrypt-in-place target: what is left of @p self's destination
 *  reservation or cleartext-ring region.
 *  Cursor-shaped as @ref s_unseal_reserve over the codec buffer; appends
 *  subsequent chunks sequentially for engines splitting cleartext across
 *  multiple commits.
 */
static void *s_redirect_reserve(duct_unseal_ctx_t *self, size_t *out_cap)
{
    auto r = DUCT_CAST(redirect_t, base, self);
    *out_cap = r->cap - r->len;
    return (char *)r->at + r->len;
}

/** @brief Advance the target's write cursor by @p len decrypted bytes.
 *  Nothing is published here: a destination sees a reserved span only once the
 *  response commit resolves it. A @p len past what is left is refused, the same
 *  bound @ref s_unseal_commit enforces on the codec buffer.
 */
static bool s_redirect_commit(duct_unseal_ctx_t *self, size_t len)
{
    auto r = DUCT_CAST(redirect_t, base, self);
    duct_do_if(len > r->cap - r->len, return false);
    r->len += len;
    return true;
}

/** @brief Stage engine egress, a handshake reply or an alert, into @p self's
 *  TX descriptor ring or its codec's engine park.
 *  The codec's PDU prefix goes out ahead of @p bytes: handshake bytes never
 *  pass the packer, so the prefix is added here, both materializing into the
 *  arena run the record's span names. A codec with a join lead leads the
 *  record once the bytes behind its prefix are written. The ring takes the
 *  record only while the park is empty, and publishes it and posts io's
 *  drain; otherwise the park keeps it, ahead of every later byte of the
 *  conn. @p bare sends one opening packet alone and never parks: an
 *  @c x_udp_peer conn stages it as a record, an @c x_tcp conn also writes
 *  the packet's end into the socket's opening, for io to cut its writes at.
 *  @return @c false once the conn is gone, for a @p bare the conn refuses or
 *  finds no room for in the ring or the opening, and when the park has no room
 *  or no memory.
 */
static bool s_unseal_tx_stage(duct_unseal_ctx_t *self, duct_view_u8 bytes, bool bare)
{
    assert(self->tx_buf->kind == wire_tx_ring);
    auto olb = self->tx_buf->ring.tx;
    auto h = (duct_conn_handle_t){ .word = self->handle };
    auto conn = duct_conn_by_handle(h);
    if (!conn || (bare && conn->xport_type != x_udp_peer && conn->xport_type != x_tcp))
        return false;
    /* Train records staged in this pass take its room: they go out first. */
    s_tx_train_flush_for(h);
    /* The opening's cuts count from the stream's first byte, so its first
     * packet stages ahead of every byte published or written, a lead apart. */
    auto opening = bare && conn->xport_type == x_tcp ? &duct_x_sock_tx_of(olb)->opening : nullptr;
    uint64_t ahead = opening ? duct_olb_tx_stream_pos(olb) : 0u;
    if (opening && (!duct_x_opening_room(opening, ahead, bytes.size)
                    || (!duct_x_opening_count(opening) && olb->stream_end != 0u)))
        return false;
    auto mark = duct_olb_tx_mark(olb);
    size_t pre = bare ? 0u : self->codec->tx_prefix_len,
           len = pre + bytes.size;
    uint8_t *span = self->codec->engine_park_len ? nullptr
                  : (uint8_t *)duct_olb_tx_span_open(olb, len);
    bool ring = span != nullptr;
    if (!ring && !bare)
        span = s_engine_park_span(conn, self->codec, len);
    if (!span)
        return false;
    duct_tx_desc_t *d = nullptr;
    if (ring) {
        d = duct_olb_tx_desc_open(olb);
        if (!d) {
            duct_olb_tx_unmark(olb, mark);
            return false;
        }
    }
    if (opening)
        duct_x_opening_push(opening, ahead, bytes.size);
    if (pre)
        memcpy(span, self->codec->prefix, pre);
    if (bytes.size)
        memcpy(span + pre, bytes.data, bytes.size);
    if (pre)
        duct_wire_codec_lead(self->codec, pre + bytes.size, span);
    if (d) {
        /* The arena run span_open took is the record's span whole; its wire
         * length carries no inline header. */
        d->span = duct_span_of_mat(duct_conn_tx_mat(conn),
                                   (uint32_t)((olb->mat_tail - len)
                                              % duct_conn_tx_mat_cap),
                                   (uint32_t)len);
        duct_olb_tx_staged_bytes_add(olb, (uint32_t)len);
        duct_olb_tx_publish(olb);
        duct_io_post_tx_drain(DUCT_CAST(duct_conn_handle_t, word, &self->handle));
    }
    return true;
}

/** @brief Stage engine egress behind the codec's PDU prefix. */
static bool s_unseal_tx_append(duct_unseal_ctx_t *self, duct_view_u8 bytes)
{
    return s_unseal_tx_stage(self, bytes, false);
}

/** @brief Stage one opening packet without the codec's PDU prefix. */
static bool s_unseal_tx_append_bare(duct_unseal_ctx_t *self, duct_view_u8 bytes)
{
    return s_unseal_tx_stage(self, bytes, true);
}

/** @brief Engine egress on a datagram conn, staged into the listener
 *  dgram outbox addressed to the peer.
 *  Returns false on outbox reservation failure. Carries the codec's PDU prefix
 *  and join lead.
 */
static bool s_unseal_tx_append_dgram(duct_unseal_ctx_t *self, duct_view_u8 bytes)
{
    auto h = (duct_conn_handle_t){ .word = self->handle };
    auto conn = duct_conn_by_handle(h);
    if (!conn || conn->xport_type != x_udp_shared
        || !duct_conn_dgram_ctx(conn)->listener)
        return false;
    auto dctx = duct_conn_dgram_ctx(conn);
    auto listener = dctx->listener;
    size_t pre = self->codec->tx_prefix_len;
    /* Sealed engine egress (handshake/rekey/close_notify) on x_udp_shared:
     * callers treat false from tx_append as fatal, so these rare packets
     * bypass the per-session data gate and materialize into one owned span. */
    auto copy = duct_at(duct_new(uint8_t, pre + bytes.size));
    duct_do_if(!copy, return false);
    duct_io_post_dgram_tx(listener);
    dgram_out_t dout;
    duct_vmq_push_rc_t push_rc;
    if (!s_dgram_out_open(listener, &dctx->peer, &dctx->local, &dout, &push_rc)) {
        duct_del(copy);
        return false;
    }
    if (pre)
        memcpy(copy, self->codec->prefix, pre);
    if (bytes.size)
        memcpy(copy + pre, bytes.data, bytes.size);
    if (pre)
        duct_wire_codec_lead(self->codec, pre + bytes.size, copy);
    duct_span_t span = duct_span_of_ptr(copy, 0u, (uint32_t)(pre + bytes.size));
    s_dgram_out_desc(&dout, (const uint8_t[wire_tx_hdr_max]){}, &span);
    s_dgram_out_publish(&dout);
    duct_io_post_dgram_tx(listener);
    return true;
}

static duct_result_t s_hs_arm(duct_unseal_ctx_t *self, uint32_t delay_ms);

/** @brief The conn's peer address: the RX ring's own for a socket conn, the
 *  shared ctx's for a shared leg, none for a conn that names no address. A
 *  socket conn mid-hop answers the hop's target: the I/O thread rewrites the
 *  ring's copy under @c fl_conn_hopping, so the worker reads it only past
 *  that flag. Read into every engine context the worker builds. */
static duct_peer_t s_conn_peer(const duct_conn_t *conn)
{
    auto rx = duct_conn_rx_olb(conn);
    if (rx) {
        if (duct_has(duct_conn_state(conn), fl_conn_hopping))
            return *duct_conn_hop_peer(conn);
        return rx->peer;
    }
    if (conn->xport_type == x_udp_shared && duct_conn_dgram_ctx(conn)->listener)
        return duct_conn_dgram_ctx(conn)->peer;
    return (duct_peer_t){};
}

/** @brief Build the context an engine emits through outside any inbound PDU.
 *  @p tx_stage is the caller's own storage, borrowed by the returned context.
 *  The append is picked by xport: an @c x_udp_shared conn owns no ring and
 *  stages into its listener's dgram outbox. The bare append is the ring's for
 *  every xport and takes an @c x_udp_peer or @c x_tcp conn alone. The context
 *  carries the codec's opening ceiling, and arms the engine's @c retry through
 *  @c s_hs_arm. */

static duct_unseal_ctx_t s_engine_ctx(duct_conn_t *conn,
                                      duct_wire_codec_t *codec,
                                      duct_wire_tx_t *tx_stage)
{
    auto handle = duct_conn_handle_get(conn);
    *tx_stage = (duct_wire_tx_t){ .kind = wire_tx_ring, .ring = { .tx = duct_conn_tx_olb(conn) } };
    return (duct_unseal_ctx_t){
        .handle = handle.word,
        .codec = codec, .tx_buf = tx_stage,
        .peer = s_conn_peer(conn),
        .tx_append = conn->xport_type == x_udp_shared
                   ? s_unseal_tx_append_dgram : s_unseal_tx_append,
        .tx_append_bare = s_unseal_tx_append_bare,
        .opening_ceiling = codec->opening_ceiling,
        .arm = s_hs_arm,
    };
}

/** @brief Find the codec whose engine sends @p conn's @c close_notify for a
 *  close of @p reason.
 *  Null for a plain wire, a conn without its codec yet, an engine that sends
 *  none, and a @c close_protocol_error close: @c close_notify announces a
 *  graceful end. */
static duct_wire_codec_t *s_notify_codec(duct_conn_t *conn, duct_close_reason_t reason)
{
    auto sc = reason != close_protocol_error && conn->wire && conn->wire->unseal
            ? duct_conn_sealed_ctx(conn) : nullptr;
    auto codec = sc ? sc->codec : nullptr;
    return codec && codec->engine->vtbl->close_notify ? codec : nullptr;
}

/** @brief Stage @p conn's engine @c close_notify for a close of @p reason into
 *  its TX ring or engine park.
 *  Nothing is staged where @ref s_notify_codec answers null. */
static void s_close_notify(duct_conn_t *conn, duct_close_reason_t reason)
{
    auto codec = s_notify_codec(conn, reason);
    if (!codec)
        return;
    duct_wire_tx_t tx_stage;
    auto ctx = s_engine_ctx(conn, codec, &tx_stage);
    codec->engine->vtbl->close_notify(codec->engine, &ctx);
}

static duct_timer_handle_t s_timer_handle_of(const duct_worker_t *w, const duct_timer_t *t)
{
    return duct_timer_make_handle(w->worker_id, 0u, t->id);
}

/** @brief Mark the codec this timer was armed for as past its key lifetime.
 *  The conn is resolved from @c token afresh, so one reclaimed since the arm is
 *  passed over, and a codec rebuilt since carries another @c rekey_timer. Nothing
 *  is sent here: the conn's next PDU either way takes the rekey. */
static duct_exec_rc_t s_rekey_fire(void *arg)
{
    auto t = (duct_timer_t *)arg;
    duct_do_if(!t, return exec_done);
    auto w = s_this_worker;
    duct_do_if(!w, return exec_done);
    duct_conn_handle_t handle = { .word = t->ctx.token };
    auto conn = duct_conn_by_handle(handle);
    auto sc = conn ? duct_conn_sealed_ctx(conn) : nullptr;
    if (sc && sc->codec && sc->codec->rekey_timer == s_timer_handle_of(w, t))
        sc->codec->rekey_due = true;
    return exec_done;
}

uint64_t _Atomic duct_timer_global_id = 0;

/** @brief Arm a timer of @p w's set running @p exec after @p delay_us, again
 *  every @p interval_us unless that is 0, its payload @p ctx folded into the
 *  wheel node — no heap allocation, nothing to release at retirement.
 *  @return the timer's handle, @c timer_handle_null when no node is to be had.
 */
static duct_timer_handle_t
s_timer_arm(duct_worker_t *w, duct_timer_ctx_t ctx, uint64_t delay_us, uint64_t interval_us,
            duct_exec_fn exec, void (*arg_free)(void *))
{
    return duct_timer_add_ctx_owned(&w->timers, w->worker_id, 0u, delay_us, interval_us,
                                    interval_us ? 0u : 1u, exec, &ctx, arg_free);
}

/** @brief Arm a one-shot timer running @p exec after @p delay_us, its payload
 *  holding @p session_tok and @p token.
 *  @return the timer's handle, @c timer_handle_null when no node is to be had.
 */
static duct_timer_handle_t
s_timer_arm_once(duct_worker_t *w, duct_handle_t session_tok, uint64_t token, uint64_t delay_us,
                 duct_exec_fn exec)
{
    duct_timer_ctx_t ctx = { .session_tok = session_tok, .token = token };
    return s_timer_arm(w, ctx, delay_us, 0u, exec, nullptr);
}

/** @brief Find the slot of @p tk holding @p key, @c session_timer_keys for none.
 *  Key 0 finds a free slot.
 */
static unsigned s_timer_key_find(const duct_session_timer_key_t *tk, uint32_t key)
{
    for (unsigned i = 0u; i < session_timer_keys; ++i)
        if (tk[i].key == key)
            return i;
    return session_timer_keys;
}

/** @brief Find the slot of @p s holding @p timer under @p key, nullptr for none.
 *  A timer replaced or cancelled under its key is not held.
 */
static duct_session_timer_key_t *
s_timer_key_held(const duct_session_t *s, uint32_t key, duct_timer_handle_t timer)
{
    auto tk = duct_session_timer_keys(s);
    unsigned at = s_timer_key_find(tk, key);
    return at < session_timer_keys && tk[at].timer == timer ? &tk[at] : nullptr;
}

/** @brief Test whether @p timer's node in @p w's set carries an interval.
 *  A session timer with one runs unbounded, so the answer is whether it arms
 *  again after this fire. */
static bool s_timer_repeats(duct_worker_t *w, duct_timer_handle_t timer)
{
    auto t = duct_timer_hash_find(&w->timers, duct_timer_handle_id(timer));
    return t && (t->interval.tv_sec || t->interval.tv_nsec);
}

/** @brief Free the slot of the fire of @p timer under @p key unless the timer repeats.
 *  The timer set says which: a node with an interval stays armed and keeps its
 *  slot until it is cancelled or replaced, while a one-shot's node is retired
 *  after this fire.
 */
static void s_timer_key_spend(duct_worker_t *w, const duct_session_t *s, uint32_t key,
                               duct_timer_handle_t timer)
{
    auto held = key && !s_timer_repeats(w, timer) ? s_timer_key_held(s, key, timer) : nullptr;
    if (held)
        *held = (duct_session_timer_key_t){};
}

/** @brief Arm @p codec's one-shot key-lifetime timer, its handle kept in
 *  @c rekey_timer.
 *
 *  Each fire is pulled forward by up to a @c rekey_spread_div'th of the
 *  lifetime, so conns opened in one burst stop coming due together — on a
 *  single worker that is one stall of their handshakes added together. The
 *  shift only ever subtracts: the lifetime bounds how long a key carries
 *  traffic.
 *
 *  A zero lifetime, an engine declining @c rekey and a failed allocation all
 *  leave the conn with the key set it has. */
static void s_rekey_arm(duct_conn_t *conn, duct_wire_codec_t *codec)
{
    auto w = s_this_worker;
    uint64_t lifetime_ms = s_wmod.seal_key_lifetime_ms;
    duct_do_if(!w, return);
    if (!lifetime_ms || !codec->engine->vtbl->rekey)
        return;
    uint64_t delay_us = 0u;
    bool overflow = duct_ckd_mul(&delay_us, lifetime_ms, 1000u);
    duct_do_if(overflow, return);
    uint64_t token = duct_conn_handle_get(conn).word;
    /* The handle is the spread's only input: it differs across live conns by
     * construction, and hashing it costs the worker no generator state and no
     * call out. */
    uint64_t spread = delay_us / rekey_spread_div;
    uint64_t first = delay_us - duct_splitmix64(token) % (spread + 1u);
    auto h = s_timer_arm_once(w, duct_atomic_load(&conn->session_token, acquire),
                              token, first, s_rekey_fire);
    if (h != timer_handle_null)
        codec->rekey_timer = h;
}

/** @brief Run the engine's @c retry for the conn @p arg names.
 *  The conn is resolved from @c token afresh, so one gone or reused is left
 *  alone, as is a conn whose codec is gone or whose engine declines @c retry. The
 *  timer retires with this fire; @c retry arms the next. */
static duct_exec_rc_t s_hs_retry_fire(void *arg)
{
    auto t = (duct_timer_t *)arg;
    assert(t);
    duct_conn_handle_t handle = { .word = t->ctx.token };
    auto conn = duct_conn_by_handle(handle);
    auto sc = conn ? duct_conn_sealed_ctx(conn) : nullptr;
    auto codec = sc ? sc->codec : nullptr;
    if (!codec || !codec->engine->vtbl->retry)
        return exec_done;
    duct_wire_tx_t tx_stage;
    auto ectx = s_engine_ctx(conn, codec, &tx_stage);
    codec->engine->vtbl->retry(codec->engine, &ectx);
    return exec_done;
}

/** @brief Arm a one-shot timer that runs @c s_hs_retry_fire for the conn @p self
 *  names, @p delay_ms milliseconds from now.
 *  The timer rides the conn's session, so the session's end retires it.
 *  @return rc_ok when armed, rc_closed for a conn that is gone, rc_no_memory when
 *  no timer context or node is to be had. */
static duct_result_t s_hs_arm(duct_unseal_ctx_t *self, uint32_t delay_ms)
{
    auto w = s_this_worker;
    assert(w);
    auto h = (duct_conn_handle_t){ .word = self->handle };
    auto conn = duct_conn_by_handle(h);
    duct_do_if(!conn, return rc_closed);
    return s_timer_arm_once(w, duct_atomic_load(&conn->session_token, acquire),
                            h.word, (uint64_t)delay_ms * 1000u,
                            s_hs_retry_fire) == timer_handle_null ? rc_no_memory : rc_ok;
}

/** @brief Bytes one engine message takes on @p conn's egress: the engine's
 *  budget and the codec's PDU prefix, the record the descriptor carries. */
static size_t s_hs_need(const duct_conn_t *conn,
                        const duct_wire_codec_t *codec)
{
    size_t step = codec->engine->vtbl->engine_hs_budget;
    if (conn->xport_type == x_udp_shared && codec->engine->vtbl->tx_flush != nullptr)
        step = duct_min(step, (size_t)1232u);
    return step + codec->tx_prefix_len;
}

/** @brief Test whether one engine message fits @p conn's egress now.
 *  The engine's budget counts its own bytes alone, and @c tx_append adds the
 *  codec's PDU prefix to each message, plus a record header on a ring. An
 *  @c x_udp_shared conn's message takes an entry on this worker's lane of its
 *  listener's outbox. Only this worker fills either, so a true answer holds
 *  until it writes again; a conn with neither answers true. */
static bool s_hs_fits(const duct_conn_t *conn, const duct_wire_codec_t *codec)
{
    size_t need = s_hs_need(conn, codec);
    if (conn->xport_type == x_udp_shared)
        return s_dgram_out_fits(duct_conn_dgram_ctx(conn)->listener);
    auto tx = duct_conn_tx_olb(conn);
    return !tx || duct_olb_tx_room_contig(tx, need);
}

/** @brief Run @p codec's due rekey through @p ctx and arm its next lifetime.
 *  A conn short of room for one engine message leaves it due, as do
 *  @c rc_again and @c rc_no_memory, for the conn's next PDU; @c rc_fatal arms
 *  nothing more. */
static void s_rekey_take(duct_conn_t *conn, duct_wire_codec_t *codec, duct_unseal_ctx_t *ctx)
{
    if (!codec->rekey_due || !s_hs_fits(conn, codec))
        return;
    auto rc = codec->engine->vtbl->rekey(codec->engine, ctx);
    if (ctx->tx_more)
        s_engine_retry_ensure(conn, codec);
    if (rc == rc_again || rc == rc_no_memory)
        return;
    codec->rekey_due = false;
    duct_wire_codec_owd_reset(codec);
    if (rc != rc_fatal)
        s_rekey_arm(conn, codec);
}

/** @brief Take @p conn's due rekey after a committed send.
 *  The flag is read ahead of building the engine context, so a send with no
 *  rekey due builds none. */
static void s_rekey_on_send(duct_conn_t *conn)
{
    auto sc = duct_conn_sealed_ctx(conn);
    auto codec = sc ? sc->codec : nullptr;
    if (!codec || !codec->rekey_due)
        return;
    duct_wire_tx_t tx_stage;
    auto ectx = s_engine_ctx(conn, codec, &tx_stage);
    s_rekey_take(conn, codec, &ectx);
}

/** @brief Close the joined leg @p arg names unless its codec has named its
 *  peer.
 *  The conn is resolved from @c token afresh, so one gone or reused is left
 *  alone. */
static duct_exec_rc_t s_join_deadline_fire(void *arg)
{
    auto t = (duct_timer_t *)arg;
    duct_do_if(!t, return exec_done);
    duct_conn_handle_t handle = { .word = t->ctx.token };
    auto conn = duct_conn_by_handle(handle);
    auto sc = conn ? duct_conn_sealed_ctx(conn) : nullptr;
    if (!sc || (sc->codec && sc->codec->peer_announced))
        return exec_done;
    duct_io_post_close_request(&handle, close_timeout);
    return exec_done;
}

void duct_worker_join_deadline_arm(duct_session_t *s, duct_conn_handle_t handle)
{
    auto w = s_this_worker;
    assert(w);
    auto conn = duct_conn_by_handle(handle);
    auto sc = conn ? duct_conn_sealed_ctx(conn) : nullptr;
    if (!s->proto || !sc || !sc->codec || !sc->codec->engine->vtbl->peer_identity)
        return;
    auto cfg = duct_proto_cfg_of(s->proto);
    uint64_t ms = cfg->join_auth_timeout_ms ? cfg->join_auth_timeout_ms
                                            : duct_join_auth_default_ms;
    duct_discard s_timer_arm_once(w, duct_session_handle_from_live(s).word, handle.word,
                                  ms * 1000u, s_join_deadline_fire);
}

/** @brief Coalescing window of the timer wheel, nanoseconds: a drain fires a
 *  timer due that far ahead of the pass time.
 *  The pass time does not move inside a drain, so an idle remainder under the
 *  window falls due again at once; the expiry counts it as elapsed. */
static constexpr uint64_t idle_coalesce_ns = duct_timer_coalesce_us * 1000u;

static duct_exec_rc_t s_idle_fire(void *arg);

/** @brief Arm @p s's idle timer to fire in @p delay_ns, rounded up to the
 *  wheel's microsecond, leaving the session unarmed when no timer is to be had. */
static void s_idle_timer(duct_worker_t *w, duct_session_t *s, uint64_t delay_ns)
{
    if (s_timer_arm_once(w, duct_session_handle_from_live(s).word, 0u, (delay_ns + 999u) / 1000u,
                         s_idle_fire) == timer_handle_null)
        s->idle_at = session_idle_unarmed;
}

/** @brief Idle span of @p s's protocol of the moment, nanoseconds; 0 for a
 *  protocol with no bound. */
static uint64_t s_idle_span_ns(const duct_session_t *s)
{
    return (uint64_t)duct_proto_cfg_of(s->proto)->idle_timeout_ms * 1'000'000u;
}

/** @brief Close the session @p arg names if it accepted no frame from a socket
 *  leg for its protocol's span, else re-arm for what remains of it.
 *  The span is read afresh at each expiry, so a protocol switch changes it from
 *  the next one on, and a protocol with none retires the timer and leaves the
 *  session unarmed. */
static duct_exec_rc_t s_idle_fire(void *arg)
{
    auto t = (duct_timer_t *)arg;
    assert(t);
    auto w = s_this_worker;
    assert(w);
    auto s = duct_session_attached_by_handle((duct_session_handle_t){ .word = t->ctx.session_tok });
    if (!s)
        return exec_done;
    assert(s->idle_at != session_idle_unarmed);
    uint64_t span_ns = s_idle_span_ns(s),
             quiet_ns = w->pass_ns - s->idle_at;
    if (span_ns && quiet_ns + idle_coalesce_ns < span_ns) {
        s_idle_timer(w, s, span_ns - quiet_ns);
        return exec_done;
    }
    s->idle_at = session_idle_unarmed;
    if (span_ns)
        duct_session_close_walk(s, close_timeout);
    return exec_done;
}

void duct_worker_idle_arm(duct_session_t *s)
{
    uint64_t span_ns = s_idle_span_ns(s);
    if (s->idle_at != session_idle_unarmed || !span_ns)
        return;
    auto w = s_this_worker;
    assert(w);
    s->idle_at = w->pass_ns;
    s_idle_timer(w, s, span_ns);
}

/** @brief Resolve @p conn's sealed-wire codec, building it on first use with
 *  @p tx_prefix.
 *
 *  A fresh codec takes @p tx_prefix, arms its key-lifetime timer and
 *  fires the engine's own start(). Nullptr for a plain wire, an ineligible
 *  xport, a failed build, or a prefix the codec cannot take, that codec
 *  destroyed unarmed. It tests the wire itself: s_tx_stage_frame's hot path
 *  proves it first, duct_worker_tls_ensure_started does not.
 */
/** @brief This worker's cleartext chunk pool, made on the first sealed
 *  codec it builds.
 *  Slots of @c duct_wire_ct_buf_max payload bytes, grown eight at a time;
 *  a codec holds a borrowed chunk, and a cross-leg pin outlives both it and
 *  the conn through the slot's own header.
 *  @return The pool, @c nullptr when its range cannot be made.
 */
static duct_x_slot_pool_t *s_ct_chunks(duct_worker_t *w)
{
    if (!w->ct_chunks_live) {
        bool ok = duct_x_slot_pool_init(&w->ct_chunks, duct_wire_ct_chunks,
                                        duct_x_slot_span_bytes(0u, 0u,
                                                               (uint32_t)duct_wire_ct_buf_max),
                                        0u, 0u, 8u, (duct_x_slot_hooks_t){});
        duct_x_slot_pool_engage(&w->ct_chunks);
        duct_do_if(!ok, duct_x_slot_pool_free(&w->ct_chunks); return nullptr);
        w->ct_chunks_live = true;
    }
    return &w->ct_chunks;
}

/** @brief Carve @p conn's codec slot and its inner parser slot over
 *  pre-zeroed block storage and build the codec into them.
 *  The slots are wiped ahead of the build — a worker-side rebuild of a
 *  rekeyed codec must read nothing of the old one — and @c init_codec takes
 *  @p chunks for the codec's cleartext buffer.
 *  @return The codec, or @c nullptr without a chunk pool or when the wire
 *          refuses the build.
 */
static void s_codec_proto_pin(const duct_conn_t *conn, duct_wire_codec_t *codec)
{
    auto p = duct_atomic_load(&duct_conn_ctx(conn)->proto, acquire);
    if (p) {
        duct_proto_hold(p);
        codec->proto = p;
    }
}

duct_zero_regs static duct_wire_codec_t *s_codec_carve(duct_conn_t *conn, duct_x_slot_pool_t *chunks)
{
    auto codec = duct_conn_codec_slot(conn);
    auto inner_parser = duct_conn_wire_parser_slot(conn, 1u);
    duct_secure_zero(codec, sizeof *codec);
    memset(inner_parser, 0, duct_wire_parser_slot);
    return chunks
         ? conn->wire->init_codec(conn->wire, conn->xport_type, codec, inner_parser, chunks)
         : nullptr;
}

static duct_wire_codec_t *s_tls_codec_open(duct_conn_t *conn, duct_view_u8 tx_prefix)
{
    if (!conn->wire || !conn->wire->unseal)
        return nullptr;
    auto sc = duct_conn_sealed_ctx(conn);
    if (!sc)
        return nullptr;
    if (sc->codec)
        return sc->codec;
    auto codec = s_codec_carve(conn, s_ct_chunks(s_this_worker));
    if (!codec)
        return nullptr;
    /* A dial's prefix lands here and nowhere else: the codec exists from here
     * and start() emits below, the one point a first flight can still carry
     * it. A stream codec takes no per-PDU prefix, so an x_tcp or x_local conn
     * writes the bytes once instead, as the stream's lead. */
    duct_view_u8 lead = {};
    if (tx_prefix.size) {
        if (tx_prefix.size == codec->tx_prefix_len)
            memcpy(codec->prefix, tx_prefix.data, tx_prefix.size);
        else if (!codec->tx_prefix_len
                 && (conn->xport_type == x_tcp || conn->xport_type == x_local))
            lead = tx_prefix;
        else {
            duct_wire_codec_destroy(codec);
            return nullptr;
        }
    }
    sc->codec = codec;
    s_codec_proto_pin(conn, codec);
    s_rekey_arm(conn, codec);
    auto tx = duct_conn_tx_olb(conn);
    if (!tx)
        return codec;
    /* The lead leaves in the first flight's own publish, so io never drains it
     * alone; with no start, or one emitting nothing, the publish below hands it
     * to the next drain. A dialed conn builds its codec at its join, its ring
     * still empty, so a lead of at most duct_seal_prefix_max bytes stages. */
    if (lead.size) {
        duct_discard duct_olb_tx_stage(tx, nullptr, 0u, lead.data, lead.size);
        duct_conn_tx_staged(conn, lead.size);
    }
    if (codec->engine->vtbl->start) {
        duct_wire_tx_t tx_stage;
        auto ctx = s_engine_ctx(conn, codec, &tx_stage);
        codec->engine->vtbl->start(codec->engine, &ctx);
        if (ctx.tx_more)
            s_engine_retry_ensure(conn, codec);
    }
    if (lead.size)
        duct_olb_tx_publish(tx);
    return codec;
}

/** @brief Resolve @p conn's sealed-wire codec, building it on first use with no
 *  prefix. */
static duct_wire_codec_t *s_tls_codec(duct_conn_t *conn)
{
    return s_tls_codec_open(conn, (duct_view_u8){});
}

bool duct_worker_tls_ensure_started(duct_conn_handle_t handle, duct_view_u8 tx_prefix)
{
    auto conn = duct_conn_by_handle(handle);
    return !conn || s_tls_codec_open(conn, tx_prefix) || !tx_prefix.size;
}

/** @brief Unrecoverable sealed-path failure handling: close, never
 *  drop-and-continue.
 *
 *  A dropped or rejected record desyncs the AEAD sequence, so every later
 *  record fails authentication anyway. Fires the protocol's on_error, then
 *  posts a @c close_protocol_error close request at once, which io carries
 *  out once the TX ring drains.
 */
static void s_sealed_fatal(duct_conn_handle_t handle, duct_session_t *s,
                           const duct_proto_cfg_t *cfg, duct_result_t rc)
{
    s_fire_error(s, cfg, rc);
    duct_io_post_close_request(&handle, close_protocol_error);
}

/** @brief Whether a leg of @p s other than @p cid has a codec that named the
 *  peer. */
static bool s_leg_named_besides(duct_session_t *s, duct_conn_id_t cid)
{
    duct_conn_handle_t h;
    duct_session_for_each_leg(s, i, h) {
        auto conn = i != cid ? duct_conn_by_handle(h) : nullptr;
        auto sc = conn ? duct_conn_sealed_ctx(conn) : nullptr;
        if (sc && sc->codec && sc->codec->peer_announced)
            return true;
    }
    return false;
}

/** @brief Act on @p codec's first identity: hold it to the session's, key the
 *  session where no other leg of it has named the peer, then hand it to the
 *  protocol.
 *
 *  Keying covers the first naming and a later one with every other naming leg
 *  gone, a fresh dial that stands on a new relation at the far end.
 *
 *  Asked after every accepted unseal; an engine answers an identity only once
 *  the peer has proven it holds the leg's keys, and @c peer_announced holds
 *  every PDU after an accepted naming off. A naming under an identity other
 *  than the session's closes the leg unless @c fl_proto_join_any_peer, and
 *  answers false for the caller to drop that PDU's cleartext; the leg keeps
 *  @c peer_announced clear, so each PDU it unseals before the close lands is
 *  refused alike.
 *
 *  The datagram call site sits inside @ref s_inter_pkt's redirect scope:
 *  @c unseal_size answers 0 until the identity does, so no destination leg
 *  holds a reservation for the one PDU this commits a response under.
 */
static bool s_peer_auth_fire(duct_session_t *s, const duct_proto_cfg_t *cfg,
                             duct_conn_id_t cid, duct_wire_codec_t *codec)
{
    auto vt = codec->engine->vtbl;
    if (codec->peer_announced || !vt->peer_identity)
        return true;
    auto id = vt->peer_identity(codec->engine);
    if (id.size == 0u)
        return true;
    bool named = s->join.id != nullptr;
    if (named) {
        bool stranger = !duct_has(cfg->flags, fl_proto_join_any_peer)
                     && !duct_join_same_peer(s, id);
        duct_do_if(stranger, duct_discard duct_conn_close(s, cid, close_protocol_error);
                             return false);
    }
    bool stored = named && s_leg_named_besides(s, cid);
    if (!stored)
        stored = duct_join_install(s, id, vt, codec->engine);
    /* A leg that goes on with no identity stored leaves the session unnamed, and the next naming leg keys it
     * without the same-peer rule. */
    duct_do_if(!stored, duct_discard duct_conn_close(s, cid, close_internal_error);
                        return false);
    codec->peer_announced = true;
    if (!cfg->on_peer_auth)
        return true;
    duct_response_t out;
    duct_response_reset(&out);
    cfg->on_peer_auth(s, cid, id, &out, s->proto_state);
    duct_response_commit(s, cid, duct_stream_id_default, &out);
    return true;
}

/** @brief Unseal one already-parsed sealed record and dispatch the frames
 *  inside it.
 *
 *  @p task's whole RX-ring span, header included, is unsealed into @p conn's
 *  codec, then 0 or more complete inner frames drain out of its cleartext
 *  buffer through the same hold, claim, handler and answer pipeline the plain
 *  path uses; the sealed path forks only the frame source. The unseal waits
 *  only while the codec's engine park has no room for one more engine message
 *  and cannot flush whole into the ring.
 *
 *  @p task->sealed_epoch snapshots the wire-binding generation that parsed
 *  it, which is no longer @p conn's current one once a deferred task replays
 *  across a protocol switch away from, or between, sealed wires. The leading
 *  generation check keeps that safe, uniformly for a task deferred
 *  before its own ack-at-unseal ran and one deferred after. A task of a leg
 *  the session no longer holds, a refused join's leg awaiting its close
 *  fence, is disposed of by the same check.
 */
static duct_exec_rc_t s_dispatch_sealed_frame(duct_worker_t *w, duct_conn_t *conn,
    duct_session_t *s, duct_conn_handle_t handle, const duct_msg_frame_t *task)
{
    auto cfg = duct_proto_cfg_of(s->proto);
    auto cid = duct_session_conn_id_by_handle(s, handle);
    if (task->sealed_epoch != conn->wire_epoch || cid == duct_session_max_legs) {
        s_sealed_stale_ack(conn, task);
        return exec_done;
    }
    auto sc = duct_conn_sealed_ctx(conn);
    if (!sc) {
        s_sealed_fatal(handle, s, cfg, rc_invalid_arg);
        return exec_done;
    }
    auto codec = sc->codec;
    if (!codec) {
        codec = s_codec_carve(conn, s_ct_chunks(s_this_worker));
        if (!codec) {
            s_sealed_fatal(handle, s, cfg, rc_no_memory);
            return exec_done;
        }
        sc->codec = codec;
        s_codec_proto_pin(conn, codec);
    }
    bool self_frame = duct_has(codec->engine->vtbl->flags, fl_seal_stream_self_frame);
    [[gnu::cleanup(s_redirect_release)]] redirect_t redirect;
    redirect.span = nullptr;
    redirect.ct = nullptr;
    for (;;) {
        if (!sc->head_unsealed) {
            auto vt = codec->engine->vtbl;
            if (duct_x_slot_obj_cap(duct_at(codec->ct_buf)) - codec->ct_len < vt->pdu_ct_max) {
                s_codec_compact(codec);
                if (duct_x_slot_obj_cap(duct_at(codec->ct_buf)) - codec->ct_len < vt->pdu_ct_max
                    && !s_codec_spill(codec, s_ct_chunks(s_this_worker), vt->pdu_ct_max)) {
                    return exec_defer;
                }
            }
            if (codec->engine_park_len
                && duct_conn_park_cap - codec->engine_park_len < s_hs_need(conn, codec)
                && !s_engine_park_flush(conn)) {
                return exec_defer;
            }
            size_t hdr = self_frame ? 0u : task->header_size;
            size_t skip = codec->task_off + hdr;
            duct_view_u8 pdu = { .data = duct_conn_rx_data(conn) + task->offset + skip,
                               .size = task->len - skip };
            redirect.span = nullptr;
            redirect.ct = nullptr;
            redirect.len = 0u;
            redirect.cap = 0u;
            if (duct_conn_record_framed(conn) && !s_tx_held(s, s_conn_tx_hold(conn), conn))
                redirect_take(s, cfg, cid, 0u, codec, pdu, &redirect);
            auto tx_stage = (duct_wire_tx_t){ .kind = wire_tx_ring, .ring = { .tx = duct_conn_tx_olb(conn) } };
            redirect.at = redirect.span;
            redirect.base = (duct_unseal_ctx_t){
                .handle = handle.word,
                .codec = codec, .tx_buf = &tx_stage,
                .peer = s_conn_peer(conn),
                .reserve = redirect.span ? s_redirect_reserve : s_unseal_reserve,
                .commit = redirect.span ? s_redirect_commit : s_unseal_commit,
                .tx_append = s_unseal_tx_append,
                .opening_ceiling = codec->opening_ceiling,
                .stream_consumed = 0u,
            };
            auto ct_was = codec->ct_len;
            s_rekey_take(conn, codec, &redirect.base);
            auto rc = conn->wire->unseal(conn->wire, codec, pdu, &redirect.base);
            if (rc == rc_again) {
                s_tx_wait_arm(conn, 0u);
                rc = conn->wire->unseal(conn->wire, codec, pdu, &redirect.base);
                if (rc == rc_again) {
                    if (redirect.base.tx_more)
                        s_engine_retry_ensure(conn, codec);
                    return exec_defer;
                }
            }
            if (redirect.base.tx_more)
                s_engine_retry_ensure(conn, codec);
            if (rc != rc_ok) {
                uint32_t unacked = task->len - codec->task_off;
                codec->task_off = 0u;
                if (duct_conn_record_framed(conn)) {
                    s_fire_error(s, cfg, rc);
                    s_rx_ack(conn, unacked, task->offset + task->len);
                } else {
                    s_sealed_fatal(handle, s, cfg, rc);
                }
                return exec_done;
            }
            if (self_frame) {
                uint32_t step = (uint32_t)redirect.base.stream_consumed;
                if (step == 0u || step > task->len - codec->task_off) {
                    codec->task_off = 0u;
                    s_sealed_fatal(handle, s, cfg, rc_invalid_arg);
                    return exec_done;
                }
                codec->task_off += step;
                s_rx_ack(conn, step, task->offset + codec->task_off);
            } else {
                s_rx_ack(conn, task->len, task->offset + task->len);
            }
            sc->head_unsealed = true;
            if (!s_peer_auth_fire(s, cfg, cid, codec)) {
                codec->ct_len = ct_was;
                sc->head_unsealed = false;
                if (self_frame) {
                    uint32_t rem = task->len - codec->task_off;
                    codec->task_off = 0u;
                    if (rem)
                        s_rx_ack(conn, rem, task->offset + task->len);
                }
                return exec_done;
            }
        }
        if (!codec->inner) {
            bool redir = redirect.span != nullptr;
            uint32_t consumed = redir ? (uint32_t)redirect.len
                                      : (codec->ct_len - codec->ct_parse_off);
            if (consumed > 0u) {
                void *src = redir ? redirect.span
                                  : (void *)(duct_at(codec->ct_buf) + codec->ct_parse_off);
                duct_frame_t frame = { .payload = { .data = src, .size = consumed } };
                duct_span_t span = redir ? (duct_span_t){}
                                         : duct_span_of_ptr(duct_at(codec->ct_buf), 0u, consumed);
                if (s_dispatch_one_frame(w, conn, s, cid, frame, span,
                                         redir ? &redirect : nullptr) == exec_defer) {
                    if (redir) {
                        memcpy(duct_at(codec->ct_buf) + codec->ct_len, redirect.span, consumed);
                        codec->ct_len += consumed;
                    }
                    return exec_defer;
                }
                if (!redir)
                    codec->ct_parse_off += consumed;
            }
            sc->head_unsealed = false;
            s_codec_compact(codec);
        } else {
            bool need_more = false;
            for (;;) {
                duct_frame_t frame = {};
                size_t consumed = 0u;
                [[maybe_unused]] size_t needed = 0u;
                duct_view_u8 avail = { .data = duct_at(codec->ct_buf) + codec->ct_parse_off,
                                     .size = codec->ct_len - codec->ct_parse_off };
                auto rc = codec->inner->on_parse(codec->inner, avail, &frame,
                                                 codec->inner_parser, &consumed, &needed);
                if (rc == rc_again) {
                    sc->head_unsealed = false;
                    s_codec_compact(codec);
                    need_more = true;
                    break;
                }
                if (rc != rc_ok || consumed == 0u) {
                    codec->task_off = 0u;
                    s_sealed_fatal(handle, s, cfg, rc == rc_ok ? rc_invalid_arg : rc);
                    return exec_done;
                }
                auto span = duct_span_of_ptr(duct_at(codec->ct_buf), 0u, consumed);
                if (s_dispatch_one_frame(w, conn, s, cid, frame, span, nullptr) == exec_defer)
                    return exec_defer;
                codec->ct_parse_off += (uint32_t)consumed;
            }
            if (!need_more) {
                codec->task_off = 0u;
                return exec_done;
            }
        }
        if (redirect.span) {
            duct_x_slot_release_obj(redirect.ct);
            redirect.span = nullptr;
            redirect.ct = nullptr;
        }
        if (!self_frame || codec->task_off >= task->len) {
            codec->task_off = 0u;
            return exec_done;
        }
    }
}

/** @brief Batch frame iteration [from..n), one s_dispatch_frame call each.
 *  Returns exec_done when all processed, exec_defer at the first defer.
 */
static duct_exec_rc_t
s_dispatch_batch_run(duct_worker_t *w, duct_conn_handle_t h, const duct_msg_frame_batch_t *b,
                     uint32_t from, uint32_t *out_defer_idx)
{
    for (uint32_t i = from; i < b->n; ++i) {
        w->tx_train.more = i + 1u < b->n;
        auto rc = s_dispatch_frame(w, h, &b->frames[i]);
        if (rc == exec_defer) {
            if (out_defer_idx)
                *out_defer_idx = i;
            return exec_defer;
        }
        /* A multiplexed handler stream's frame dispatch only wakes its
         * coroutine (duct_async_queue_wake_coro/duct_coop_wake) — the step
         * that actually parks it again (in_wait) runs from duct_coop_cycle,
         * not the wake itself. Without a cycle here, the next same-stream
         * frame later in this same batch sees the handler still
         * not-yet-parked and defers the whole remainder, even though
         * nothing is actually blocked — just not yet scheduled. */
        duct_coop_cycle(&w->coop);
    }
    return exec_done;
}

/** @brief Dispatch batch @p b from frame @p from, checking its leg's read
 *  latch once at the end.
 *  The end check runs only after an ack of that leg, so it reads a conn its
 *  worker has not retired: @c s_dispatch_frame drops a retired conn's frames
 *  unacked, and a retire is confirmed by a message of its own, never inside a
 *  batch; io reclaims a conn after that confirm. An unbound conn io may
 *  reclaim mid-batch; its frames defer unacked. What the batch committed goes
 *  out at its end: this worker's train and its @c x_udp_shared pass.
 */
static duct_exec_rc_t
s_dispatch_batch_frames(duct_worker_t *w, const duct_msg_frame_batch_t *b,
                        uint32_t from, uint32_t *out_defer_idx)
{
    auto h = (duct_conn_handle_t){ .word = b->conn };
    auto conn = duct_conn_by_handle(h);
    s_rx_ack_batch.conn = conn;
    auto rc = s_dispatch_batch_run(w, h, b, from, out_defer_idx);
    bool owed = s_rx_ack_batch.owed;
    uint64_t prev = s_rx_ack_batch.prev;
    s_rx_ack_batch.conn = nullptr;
    s_rx_ack_batch.owed = false;
    /* The batch holds no refs unit of its own — generations guard its stale
     * runs — but this deferred ack-check touches the ring past the run, and
     * a close that drained every unit lets the slot's next acquire memset
     * that ring under the load. The §5 word pin is the gate the resolve
     * cannot be: pinned, the word cannot reach its generation bump (the
     * finish parks it at conn_spent), so the check below either sees a live
     * conn or pins nothing at all. */
    if (owed && duct_conn_pin(conn, h.gen) == rc_ok) {
        s_rx_ack_check(conn, prev,
                       duct_atomic_load(&duct_conn_rx_olb(conn)->acked, relaxed));
        duct_conn_unpin(conn);
    }
    w->tx_train.more = false;
    s_tx_train_flush(w);
    s_worker_dgram_flush();
    return rc;
}

duct_exec_rc_t duct_msg_exec_frame_batch(void *self)
{
    auto batch = (duct_msg_frame_batch_t *)self;
    auto w = s_this_worker;
    assert(w);
    auto conn = duct_conn_by_handle((duct_conn_handle_t){ .word = batch->conn });
    if (!conn)
        return exec_done;
    uint32_t defer_idx = 0u;
    return s_dispatch_batch_frames(w, batch, 0u, &defer_idx);
}

static duct_exec_rc_t s_dispatch_batch(duct_vmq_hdr_t *hdr, duct_worker_t *w,
                                              uint32_t *out_defer_idx)
{
    auto batch = (const duct_msg_frame_batch_t *)&hdr->payload[0];
    auto h = (duct_conn_handle_t){ .word = batch->conn };
    auto conn = duct_conn_by_handle(h);
    if (!conn)
        return exec_done;

    /* Defer guard: if the conn's defer bit is set, defer the whole batch. */
    if (duct_bits_test(w->defer_q.mask, (unsigned)h.idx)) {
        *out_defer_idx = 0u;
        return exec_defer;
    }

    return s_dispatch_batch_frames(w, batch, 0u, out_defer_idx);
}

/** @brief Where @p pkt's bytes live: device memory the batch borrowed, an RX
 *  slot, or the batch's own tail.
 *  The choice is per packet, so one batch holds both borrowed and slot-resident
 *  ones. A null hold entry says this packet takes an offset instead,
 *  which is why a producer never lends a null pointer.
 */
static void *s_inter_payload(const duct_msg_inter_batch_t *b,
                             const duct_msg_inter_pkt_t *pkt)
{
    auto held = duct_msg_inter_holds((duct_msg_inter_batch_t *)b);
    if (held) {
        auto lent = held[pkt - duct_msg_inter_pkts((duct_msg_inter_batch_t *)b)];
        if (lent)
            return (uint8_t *)lent + pkt->offset;
    }
    if (b->rx_pool)
        return duct_x_slot_data(b->rx_pool, b->rx_slot) + pkt->offset;
    return (char *)b + pkt->offset;
}

/** @brief Strip @p codec's prefix from @p pdu, size its cleartext and reserve
 *  space on the leg @c route sends this packet to, for the unseal to decrypt
 *  straight into.
 *
 *  @p out's @c span stays null, and the packet takes the copy path, when @p cfg
 *  does not route, @p codec carries an inner wire, @p unseal_size is absent or
 *  0, or the destination is no live @c x_inter leg, has no room, or is a
 *  read-only device.
 *
 *  @c route is evaluated here before @c on_frame using pre-frame protocol state.
 */
static void redirect_take(duct_session_t *s, const duct_proto_cfg_t *cfg,
                          duct_conn_id_t cid, duct_stream_id_t sid,
                          const duct_wire_codec_t *codec, duct_view_u8 pdu,
                          redirect_t *out)
{
    if (!cfg->route || codec->inner)
        return;
    auto vt = codec->engine->vtbl;
    size_t size = 0u;
    if (vt->unseal_size && duct_wire_codec_rx_strip(codec, &pdu))
        size = vt->unseal_size(codec->engine, pdu);
    if (size == 0u)
        return;
    duct_conn_id_t   rconn = cid;
    duct_stream_id_t rstream = sid;
    cfg->route(cid, sid, s->proto_state, &rconn, &rstream);
    if (rconn >= duct_session_max_legs)
        return;
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, rconn));
    if (!conn || conn->xport_type != x_inter)
        return;
    out->conn_id = rconn;
    out->stream_id = rstream;
    out->cap = size;
    out->len = 0u;
    auto dev = duct_conn_device_ops(conn);
    out->dev = dev;
    if (dev) {
        /* A read-only device has no send memory to lend. */
        if (!dev->write_reserve)
            return;
        auto span = dev->write_reserve(dev->ctx, size);
        duct_do_if(!span, return);
        out->span = span;
        return;
    }
    auto stok = duct_session_handle_from_live(s);
    out->span = duct_host_egress_reserve(&stok, rconn, size, &out->host);
}

/** @brief Close whatever reservation @p r still holds, delivering nothing.
 *
 *  Releases active reservations at scope exit. Commits zero bytes for unused
 *  device reservations or abandons host egress reservations.
 */
static void s_redirect_release(redirect_t *r)
{
    duct_del(r->ct);
    if (!r->span)
        return;
    if (r->dev)
        duct_discard r->dev->write_commit(r->dev->ctx, r->span, 0u);
    else
        duct_host_egress_abandon(&r->host);
}

/** @brief Per-packet dispatch for one inter frame.
 *
 *  Mirrors s_dispatch_frame's "plain path" tail — on_frame, response commit,
 *  control apply, proto switch — and takes the multiplexed stream-claim branch
 *  as well, handing it a copy of the payload since a parked handler outlives
 *  the batch. The @c inter_lane head advance releases packet memory.
 *
 *  rc_defer from on_frame has no replay path here: the lane consumed the
 *  message once @ref s_inter_msg_take took it, so the packet drops and says so
 *  through @c on_error with @c rc_again. @c rc_drop is the deliberate discard
 *  and reports nothing; a proto_switch on_frame recorded applies on either of
 *  its exits.
 *
 *  A sealed packet decrypts into the destination leg's own egress memory when
 *  the protocol routes and @ref redirect_take reserves it there, else into a cleartext-ring region
 *  sized to the datagram and the inner header; @ref s_redirect_release closes
 *  either on every return.
 */
/** @brief Compare peer IP networks ignoring port and low IPv6 host bits so
 *  proactive 5-tuple rotation does not discard the OWD baseline. */
static inline bool s_same_ip_net(const duct_peer_t *a, const duct_peer_t *b)
{
    if (a->family != b->family)
        return false;
    if (a->family == AF_INET)
        return memcmp(a->addr.v4, b->addr.v4, sizeof a->addr.v4) == 0;
    if (a->family == AF_INET6)
        return memcmp(a->addr.v6, b->addr.v6, 8u) == 0;
    return true;
}

/** @brief Record worker acceptance or rejection of @p b's candidate sequence
 *  and nudge I/O to reconcile @c dgram_peers when roaming is active.
 *  Stores @c accepted_seq before @c settled_seq (both release) so I/O loading in
 *  the opposite order never observes a settled candidate without its acceptance. */
static void s_shared_peer_settle(duct_conn_t *conn, const duct_msg_inter_batch_t *b, bool accept)
{
    if (!b->cand_seq)
        return;
    auto ctx = duct_conn_dgram_ctx(conn);
    uint64_t acc = duct_atomic_load(&ctx->accepted_seq, relaxed);
    if (accept) {
        if (b->cand_seq > acc)
            duct_atomic_store(&ctx->accepted_seq, b->cand_seq, release);
    } else if (b->cand_seq <= acc) {
        return;
    }
    if (b->cand_seq > duct_atomic_load(&ctx->settled_seq, relaxed))
        duct_atomic_store(&ctx->settled_seq, b->cand_seq, release);
    if (duct_has(duct_conn_state(conn), fl_conn_roaming)) {
        auto h = (duct_conn_handle_t){ .word = b->conn };
        duct_io_post_peer_roam(&h);
    }
}

/** @brief Adopt @p b's peer/local endpoint on a shared UDP leg and advance
 *  candidate promotion when @p b carries a candidate sequence. */
static void s_shared_peer_update(duct_conn_t *conn, const duct_msg_inter_batch_t *b,
                                 bool sealed)
{
    auto ctx = duct_conn_dgram_ctx(conn);
    uint64_t prev = duct_atomic_load(&ctx->accepted_seq, relaxed);
    if (b->cand_seq < prev)
        return;
    if (sealed && !s_same_ip_net(&ctx->peer, &b->peer)) {
        auto sc = duct_conn_sealed_ctx(conn);
        if (sc && sc->codec)
            duct_wire_codec_owd_reset(sc->codec);
    }
    ctx->peer = b->peer;
    ctx->local = b->local;
    if (b->cand_seq) {
        uint64_t prev = duct_atomic_load(&ctx->accepted_seq, relaxed);
        if (b->cand_seq > prev)
            duct_atomic_store(&ctx->accepted_seq, b->cand_seq, release);
        if (duct_has(duct_conn_state(conn), fl_conn_roaming)) {
            auto h = (duct_conn_handle_t){ .word = b->conn };
            duct_io_post_peer_roam(&h);
        }
    }
    s_shared_peer_settle(conn, b, true);
}

static void s_inter_pkt(duct_conn_handle_t handle,
                                  const duct_msg_inter_batch_t *b, const duct_msg_inter_pkt_t *pkt)
{
    duct_conn_t *conn;
    duct_session_t *s;
    if (s_dispatch_resolve(handle, &conn, &s) != res_ok)
        return;
    if (s->switch_stage == switch_fencing)
        return; /* wire-changing switch in flight elsewhere in the session; no replay path here */
    auto cfg = duct_proto_cfg_of(s->proto);
    duct_do_if(!cfg->on_frame, return);
    auto w = s_this_worker;
    auto cid = duct_session_conn_id_by_handle(s, handle);
    /* A refused join's leg awaiting its close fence: dropped with no callback
     * and no report. */
    if (cid == duct_session_max_legs)
        return;
    duct_frame_t frame = {
        .stream_id = pkt->stream_id,
        .flags = pkt->flags,
        .payload = { .data = s_inter_payload(b, pkt), .size = pkt->len },
    };
    /* Each datagram constitutes a complete PDU, allocated in a discrete
     * cleartext region. */
    [[gnu::cleanup(s_redirect_release)]] redirect_t redirect;
    redirect.span = nullptr;
    redirect.ct = nullptr;
    bool shared = conn->xport_type == x_udp_shared;
    bool sealed = conn->wire && conn->wire->unseal;
    if (sealed) {
        auto codec = s_tls_codec(conn);
        if (!codec)
            return;
        /* The strip runs before the question, not after: unseal_size answers
         * about the engine's own PDU, and counting the conn's prefix into it
         * over-reserves on the destination leg, while a datagram too short to
         * hold an engine PDU at all answers nonzero and takes cfg->route plus a
         * reservation on forged bytes. */
        redirect_take(s, cfg, cid, frame.stream_id, codec, frame.payload, &redirect);
        if (!redirect.span) {
            /* The cleartext is the datagram at most, plus the inner wire's
             * header a control datagram gets ahead of its payload. The
             * decrypt target is a whole duct_new block — the packet's
             * cleartext rides it pinned (a handler claim, a batch entry or
             * a vnet train take a duct_share of it) instead of a bump
             * region no one could hold. */
            size_t room = frame.payload.size + (codec->inner ? codec->inner->header_size : 0u);
            redirect.ct = duct_at(duct_new(uint8_t, room));
            if (!redirect.ct) {
                s_fire_error(s, cfg, rc_again);
                return;
            }
            redirect.cap = room;
            redirect.len = 0u;
        }
        redirect.at = redirect.span ? redirect.span : redirect.ct;
        redirect.base = (duct_unseal_ctx_t){
            .handle = handle.word,
            .codec = codec,
            .peer = s_conn_peer(conn),
            .reserve = s_redirect_reserve,
            .commit = s_redirect_commit,
            .tx_append = s_unseal_tx_append_dgram,
            .opening_ceiling = codec->opening_ceiling,
        };
        s_rekey_take(conn, codec, &redirect.base);
        auto urc = conn->wire->unseal(conn->wire, codec, frame.payload, &redirect.base);
        if (urc != rc_ok) {
            if (shared)
                s_shared_peer_settle(conn, b, false);
            duct_rtstat_obj_inc(s_this_worker, rtstats.unseal_refused, 1u);
            s_fire_error(s, cfg, urc);
            return;
        }
        if (!s_peer_auth_fire(s, cfg, cid, codec)) {
            if (shared)
                s_shared_peer_settle(conn, b, false);
            return;
        }
        frame.payload = duct_view(duct_view_u8, (void *)redirect.at, redirect.len);
        if (frame.payload.size == 0u)
            return;
        /* A datagram PDU holds exactly one inner frame, datagram framing
         * sealing one per PDU; a cleartext that frame does not fill exactly
         * costs only this datagram. */
        if (codec->inner) {
            duct_frame_t inner = {};
            size_t consumed = 0u,
                   needed = 0u;
            bool whole = frame.payload.size >= codec->inner->header_size
                      && codec->inner->on_parse(codec->inner, frame.payload, &inner,
                                                codec->inner_parser, &consumed,
                                                &needed) == rc_ok
                      && consumed == frame.payload.size;
            if (!whole) {
                if (shared)
                    s_shared_peer_settle(conn, b, false);
                duct_rtstat_obj_inc(s_this_worker, rtstats.unseal_refused, 1u);
                s_fire_error(s, cfg, rc_invalid_arg);
                return;
            }
            frame = inner;
        }
    }
    /* A sealed wire authenticates the datagram itself, so its source is adopted
     * here, ahead of every dispatch path below — the handler claim among them,
     * which returns before the plain-wire gate further down. Sound while the
     * engine carries the replay window @c fl_wire_dgram_ok stands for: without
     * one, a captured datagram replayed from a foreign address moves the
     * endpoint. */
    if (sealed && shared) {
        if (!redirect.base.rx_stale)
            s_shared_peer_update(conn, b, true);
        else
            s_shared_peer_settle(conn, b, false);
    }
    if (duct_has(cfg->flags, fl_proto_multiplexed) && frame.stream_id != 0u
        && cfg->handler_kind != handler_none) {
        /* Claim-eligible: the VMQ batch this frame lives in commits — frees
         * for producer reuse — the instant s_inter_drain's loop returns, but
         * handler dispatch is always queued to a later duct_coop_cycle pass,
         * so the payload needs a hold of its own before the coroutine is
         * queued: a claim on the RX slot it lies in, a share of the sealed
         * packet's decrypt block (§2: the !sealed carve-out dies — the
         * cleartext block is a whole duct_new block, pinnable through
         * duct_share with no copy), else a copy. An RST takes neither, still
         * closing the stream before any handler reads its bytes; a fin takes
         * one like any other. An empty payload takes neither: a count of 0
         * makes duct_new answer nullptr, not out-of-memory. */
        bool is_rst = duct_has(frame.flags, fl_frame_rst);
        void *copy = nullptr;
        bool slot_pinned = frame.payload.size && !is_rst && !sealed && b->rx_pool
                       && duct_x_slot_holds(b->rx_pool, b->rx_slot, frame.payload.data)
                       && duct_x_slot_claim(b->rx_pool, b->rx_slot);
        void *pin_blk = sealed ? redirect.ct : (w ? (void *)w->host_hold : nullptr);
        size_t pin_cap = sealed ? redirect.cap
                       : (w && w->host_hold ? duct_byte_len(w->host_hold) : 0u);
        bool ct_pinned = false;
        if (frame.payload.size && !is_rst && !slot_pinned && pin_blk
            && (const uint8_t *)frame.payload.data >= (const uint8_t *)pin_blk
            && (size_t)((const uint8_t *)frame.payload.data - (const uint8_t *)pin_blk) <= pin_cap
            && frame.payload.size <= pin_cap
                   - (size_t)((const uint8_t *)frame.payload.data - (const uint8_t *)pin_blk)) {
            ct_pinned = duct_try_share(pin_blk) != nullptr;
            if (ct_pinned)
                copy = pin_blk;
        }
        if (!slot_pinned && !ct_pinned && frame.payload.size && !is_rst) {
            copy = duct_new(uint8_t, frame.payload.size);
            if (!copy) {
                s_fire_error(s, cfg, rc_no_memory);
                return;
            }
            memcpy(copy, frame.payload.data, frame.payload.size);
        }
        /* An RST never reaches a handler (s_dispatch_stream_claim closes the
         *  stream first) — payload.data stays whatever it was, unread. Every
         *  other path keeps frame.payload.data where it lies — a claimed slot
         *  byte, the pinned block's interior, the copy — with the span
         *  naming the substrate: the slot object its claim pins, the block's
         *  base (the decrypt block for a ct pin, duct_del of whose base drops
         *  the share), so handlers never retain pointers into the freed
         *  inter batch. */
        if (!is_rst && !slot_pinned && !ct_pinned)
            frame.payload.data = copy;
        duct_span_t span;
        if (is_rst || !frame.payload.size)
            span = (duct_span_t){}; /* nothing held: mat without a window */
        else if (slot_pinned) {
            auto obj = duct_x_slot_obj(b->rx_pool, b->rx_slot);
            span = duct_span_of_ptr(obj,
                (uint32_t)((const uint8_t *)frame.payload.data - (const uint8_t *)obj),
                (uint32_t)frame.payload.size);
        } else if (ct_pinned)
            span = duct_span_of_ptr(copy,
                (uint32_t)((const uint8_t *)frame.payload.data - (const uint8_t *)copy),
                (uint32_t)frame.payload.size);
        else
            span = duct_span_of_ptr(copy, 0u, (uint32_t)frame.payload.size);
        switch (s_dispatch_stream_claim(w, conn, s, cfg, cid, frame, span)) {
        case claim_handled:
            s_count_rx(s, cid, frame.payload.size);
            s_idle_heard(w, conn, s);
            return;
        case claim_busy:
            /* No replay path here: the frame is already off the lane. */
            s_frame_ack_apply(conn, span);
            s_ingress_drop_created(span);
            s_fire_error(s, cfg, rc_again);
            return;
        case claim_fallthrough:
            break; /* unreachable: gated above by the same condition */
        default:
            duct_unreachable();
        }
    }
    duct_response_t out;
    duct_response_reset(&out);
    auto rc = cfg->on_frame(s, cid, &frame, &out, s->proto_state);
    /* Every answer counts: rc_defer drops the packet below, so no replay
     * counts it. */
    s_count_rx(s, cid, frame.payload.size);
    if (rc != rc_ok) {
        if (!sealed && shared)
            s_shared_peer_settle(conn, b, false);
        if (rc == rc_defer)
            s_fire_error(s, cfg, rc_again);
        s_response_drop(s, &out);
        return;
    }
    s_idle_heard(w, conn, s);
    /* A plain wire authenticates nothing, so this return is the only affirmative
     * available: a protocol routing by its own preparse key accepts datagrams
     * from any source, and an unauthenticated one must not redirect the
     * session's replies. Sits ahead of the commit below, which sends to this
     * field, so the migrated datagram is answered at its new address. Past conn
     * creation this worker both writes and reads the field, so the plain write
     * races nothing. */
    if (!sealed && shared)
        s_shared_peer_update(conn, b, false);
    duct_discard s_response_take(s, &out, cid, frame.stream_id, frame.flags, &redirect, nullptr);
}

/** @brief Dispatch every packet of one message on the inter lane of @p arg, a
 *  @c duct_conn_t, unless an answer of that conn still waits parked.
 *  The lane's hold is read once per message and written by every output the
 *  message's packets park, and stands until the last is served on whichever leg
 *  it parked, so a conn parks at most one message's answers.
 *  @return false to leave this message, and the lane behind it, unread: a
 *  producer then meets a full lane. */
static bool s_inter_msg_take(duct_vmq_hdr_t *hdr, void *arg)
{
    auto conn = (duct_conn_t *)arg;
    auto b = (duct_msg_inter_batch_t *)&hdr->payload[0];
    auto hold = s_conn_tx_hold(conn);
    auto w = s_this_worker;
    if (s_tx_held(duct_session_by_conn(conn), hold, conn)) {
        duct_rtstat_obj_inc(w, rtstats.inter_held, 1);
        return false;
    }
    auto h = (duct_conn_handle_t){ .word = b->conn };
    duct_conn_t *rconn;
    duct_session_t *rsess;
    if (s_dispatch_resolve(h, &rconn, &rsess) == res_unbound)
        return false;
    auto pkts = duct_msg_inter_pkts(b);
    auto held = duct_msg_inter_holds(b);
    w->hold_into = hold;
    w->hold_conn = conn;
    w->slot_now = b->rx_pool ? b : nullptr;
    for (uint32_t i = 0u; i < b->n; ++i) {
        bool host_hold = !duct_conn_device_ops(conn) && held && held[i];
        w->host_hold = host_hold ? (duct_ptr_t(uint8_t))held[i] : nullptr;
        s_inter_pkt(h, b, &pkts[i]);
        w->host_hold = nullptr;
        if (host_hold)
            duct_del(held[i]);
    }
    w->slot_now = nullptr;
    w->hold_into = nullptr;
    w->hold_conn = nullptr;
    /* After the loop: every packet in the batch reads the same slot, and this
     * drop ends the lane's hold on it. A path that outlives the call holds a
     * claim of its own or an owned copy: a claiming multiplexed handler (s_inter_pkt)
     * and a parked answer lying in the slot (s_slot_pin) take a claim, a sealed
     * frame or a claim past the bound takes a copy. Anything else that starts
     * retaining the payload needs a claim here, since a released slot is handed
     * straight out again. */
    if (b->rx_pool)
        duct_io_rx_slot_drop(b->rx_pool, b->rx_slot, false);
    return true;
}

/** @brief Inter-armed bitmap scan, one full drain of each armed conn's
 *  inter_lane.
 *  No quota applies: a lane is bounded by its own capacity. A bit whose conn
 *  is not bound to this worker is dropped, its lane unread: it was armed
 *  behind the retire confirm or left by the slot's earlier conn, and io frees
 *  or reuses what it names.
 *  @return Messages drained.
 */
typedef struct {
    uint64_t _Atomic *summary;
    uint64_t _Atomic *armed;
    unsigned          sw;
    uint64_t          sbits;
    unsigned          word;
    uint64_t          bits;
} bitmap_2lvl_iter_t;

static inline bool s_bitmap_2lvl_next(bitmap_2lvl_iter_t *it, unsigned *out_idx)
{
    static constexpr unsigned sum_words =
        (DUCT_BITMAP_WORDS + bits_index_mask) >> bits_word_shift;
    for (;;) {
        if (it->bits) {
            unsigned bit = duct_ctz_ull(it->bits);
            it->bits &= it->bits - 1u;
            *out_idx = (it->word << bits_word_shift) | bit;
            return true;
        }
        while (it->sbits) {
            unsigned sbit = duct_ctz_ull(it->sbits);
            it->sbits &= it->sbits - 1u;
            unsigned word = ((it->sw - 1u) << bits_word_shift) | sbit;
            if (word >= DUCT_BITMAP_WORDS)
                break;
            it->bits = duct_bits_grab(it->armed, word);
            if (it->bits) {
                it->word = word;
                break;
            }
        }
        if (it->bits)
            continue;
        while (it->sw < sum_words) {
            uint64_t sbits = duct_bits_grab(it->summary, it->sw++);
            if (sbits) {
                atomic_thread_fence(memory_order_seq_cst);
                it->sbits = sbits;
                break;
            }
        }
        if (!it->sbits)
            return false;
    }
}

static bool s_done_drain(duct_worker_t *w)
{
    bitmap_2lvl_iter_t it = { .summary = w->done_summary, .armed = w->done_armed };
    bool progress = false;
    unsigned idx;
    while (s_bitmap_2lvl_next(&it, &idx)) {
        auto conn = duct_conn_by_idx(idx);
        if (!conn || conn->worker_id != w->worker_id
            || duct_conn_phase(conn) >= conn_retire_done)
            continue;
        auto s = duct_session_by_conn(conn);
        if (!s || !s->proto)
            continue;
        auto cid = duct_session_conn_id_by_handle(s, duct_conn_handle_get(conn));
        if (cid >= duct_session_max_legs)
            continue;
        s_conn_done_flush(s, cid, conn);
        s_response_switch(s);
        progress = true;
    }
    return progress;
}

static size_t s_inter_drain(duct_worker_t *w)
{
    bitmap_2lvl_iter_t it = { .summary = w->inter_summary, .armed = w->inter_armed };
    size_t total = 0u;
    unsigned idx;
    while (s_bitmap_2lvl_next(&it, &idx)) {
        auto conn = duct_conn_by_idx(idx);
        /* A bit outlives its conn and names a slot io has retired or handed
         * to another worker — or a slot nothing ever held — so this is the
         * one field read before the match. */
        if (!conn)
            continue;
        if (conn->worker_id != w->worker_id
            || duct_conn_phase(conn) != conn_bound)
            continue;
        auto lane = duct_conn_lane(conn);
        if (!lane)
            continue;
        bool stopped = false;
        /* Handle taken before the drain: dispatching a packet can close
         * this conn, and the resume is addressed to the leg that was
         * read, not to whatever the slot holds afterwards. Null for
         * anything but a device leg, which the post below tests —
         * a live conn's handle never carries a zero generation. */
        auto ch = conn->xport_type == x_inter && duct_conn_device_ops(conn)
                ? duct_conn_handle_get(conn) : conn_handle_null;
        /* The hold is read per message: the first one it stops stays on
         * the lane with every message behind it, and the conn is re-armed
         * so the pass after the parked answer leaves finds it again. */
        w->tx_train.more = true;
        total += duct_vmq_mpsc_drain_while(lane, s_inter_msg_take, conn, &stopped);
        w->tx_train.more = false;
        s_tx_train_flush(w);
        s_worker_dgram_flush();
        if (stopped) {
            s_worker_inter_arm(w, idx);
            continue;
        }
        /* Only a lane this pass emptied resumes the device: an io thread
         * woken over a partly full lane has to stop again without reading,
         * and a lane still holding bytes is still armed, so the pass that
         * does empty it carries the resume instead. */
        if (ch.word) {
            auto ln = duct_mpsc_lane(lane, 0u);
            if (!duct_vmq_unread(ln.ctrl))
                duct_io_post_rx_read(&ch);
        }
    }
    /* on_inter_resume is a coarse "a lane made room, maybe retry a
     * deferred push" hint, not a per-push guarantee. */
    if (total)
        duct_host_inter_resume_fire();
    return total;
}

/** @brief True if @p h's active coro is parked, for whichever runtime it
 *  uses — au: in_wait; co: state == coro_state_waiting.
 */
static inline bool s_hctx_parked(const duct_stream_ctx_t *h)
{
    if (h->au)
        return h->au->in_wait;
    if (h->co)
        return h->co->state == coro_state_waiting;
    return true;
}

/** @brief Parked-coro wake, on whichever runtime @p h uses. */
static inline void s_hctx_wake(duct_coop_t *cp, duct_stream_ctx_t *h)
{
    if (h->au)
        duct_async_queue_wake_coro(&cp->async_queue, h->au);
    else if (h->co)
        duct_coop_wake(cp, h->co);
}

/** @brief Coro enqueue, to run (@p run true) or park (false).
 *
 *  @c au only: @c duct_coro_queue_put derives run-vs-park from @c
 *  co->state itself, so @p run is inert on the co path — callers merging
 *  both outcomes into one co call site (@ref s_hctx_sf_resume) may pass
 *  either.
 */
static inline void s_hctx_enqueue(duct_coop_t *cp, duct_stream_ctx_t *h, bool run)
{
    if (h->au)
        duct_async_queue_enqueue(&cp->async_queue, h->au, run ? coop_run : coop_wait);
    else if (h->co)
        duct_coro_queue_put(&cp->queue, h->co);
}

/** @brief Coro removal from its queue, release to its pool. */
static inline void s_hctx_remove_release(duct_coop_t *cp, duct_stream_ctx_t *h)
{
    if (h->au) {
        duct_async_queue_remove(&cp->async_queue, h->au);
        duct_async_release(&cp->async_pool, h->au);
    } else if (h->co) {
        duct_coro_queue_remove(&cp->queue, h->co);
        duct_coro_release(&cp->pool, h->co);
    }
}

/** @brief Held-frame ack (RX byte count + dispatch_frontier) without pin
 *  release.
 *
 *  Idempotent through the span's own window: a frame acked at a
 *  TX-backpressure park leaves @c span.len at zero, and the handler's own
 *  later @c async_wait or @c async_done adds nothing — @ref duct_olb_rx_ack
 *  sums, so a second call moves @c head past bytes nobody read.
 *
 *  Leaves the pin up and @c frame in place, which lets a
 *  handler read @c duct_stream_frame again after the park.
 *  @ref s_hctx_hold_release is the other half, run when the handler's turn
 *  truly ends.
 */
static void s_hctx_rx_ack_only(duct_stream_ctx_t *hctx)
{
    uint32_t len = duct_span_len(&hctx->span);
    if (!len)
        return;
    auto c = duct_conn_by_handle(duct_session_conn_at(hctx->s, hctx->conn_id));
    switch (duct_span_kind_of(&hctx->span)) {
    case span_rx:
        if (c && duct_conn_rx_olb(c))
            /* The window's end is the span's own off + len — the offset
             * pair the frame was dispatched with, hdr cancelling out the
             * same way s_dispatch_frame computed its payload. */
            s_rx_ack(c, len, duct_span_off(&hctx->span) + len);
        break;
    case span_ptr:
        /* No ring, no dispatch_frontier — the sealed record this frame came
         * from was already s_rx_ack'd at unseal time. The conn only finds
         * the codec that owns the acked chunk, and c is nullptr once the leg
         * is gone. */
        if (s_ct_chunk_is(duct_span_base(&hctx->span)))
            s_frame_ack_apply(c, hctx->span);
        break;
    default:
        break;
    }
    /* The window is accounted; the substrate stays named for the pin's
     * release alone. */
    hctx->span.len = 0u;
}

/** @brief Held-frame pin release, @c frame cleared.
 *
 *  Idempotent — a no-op if the frame was never held or the pin was
 *  already released. The ring pin's drop is the §2.3 step, acq_rel and
 *  ending in the conn's release, so it, and everything this handler step
 *  did with the frame's bytes before it, is visible to a racing compaction
 *  check the instant it observes the count.
 *
 *  Sealed case: the pin is a hold on the codec's cleartext chunk. A codec a
 *  @c proto_switch fence destroyed while this handler was parked on it
 *  leaves the chunk to this release, which frees it as the last holder.
 */
static void s_hctx_hold_release(duct_stream_ctx_t *hctx)
{
    if (hctx->frame.payload.data)
        s_ingress_drop_pinned(
            duct_conn_by_handle(duct_session_conn_at(hctx->s, hctx->conn_id)),
            &hctx->span);
    hctx->frame = (duct_frame_t){};
    hctx->span = (duct_span_t){};
}

/** @brief Full release: ack then drop the pin in one step —
 *  the normal (non-retry) disposition once a handler step is truly done
 *  with its held frame (wait / done / immediate terminal failure).
 */
static void s_hctx_rx_ack(duct_stream_ctx_t *hctx)
{
    s_hctx_rx_ack_only(hctx);
    s_hctx_hold_release(hctx);
}

/** @brief True when @p conn's leg round-trips fl_frame_fin and fl_frame_rst.
 *  A null @p conn and a leg with no wire both answer false. */
static bool s_conn_carries_frame_flags(const duct_conn_t *conn)
{
    return conn && conn->wire && duct_has(conn->wire->flags, fl_wire_frame_flags);
}

/** @brief True when @p conn's leg can carry a control frame naming @p sid.
 *  Stream 0 is connection-level and needs no id on the wire, so a
 *  length-prefix leg stays a valid target for it. */
static bool s_conn_can_send_fin(const duct_conn_t *conn, duct_stream_id_t sid)
{
    return s_conn_carries_frame_flags(conn)
        && (sid == 0u || duct_has(conn->wire->flags, fl_wire_stream_ids));
}

/** @brief True when @p conn has somewhere to stage a standalone control frame.
 *  A per-conn TX ring on the shapes that own one, and for @c x_udp_shared the
 *  listener's outbox its data already rides. @c x_inter has neither: a device
 *  leg carries no peer and no framing.
 */
static bool s_conn_ctl_stageable(const duct_conn_t *conn)
{
    return duct_conn_tx_olb(conn) || conn->xport_type == x_udp_shared;
}

/** @brief Terminal-failure stream disposition: close_internal_error if the
 *  session's proto is still live, otherwise just drop the slot's handler_ctx
 *  link (the session already tore down around this handler). Tells the peer
 *  before tearing down locally: an RST where the leg can carry one for this
 *  stream, otherwise the whole conn closes — a leg that cannot say "this
 *  stream only" leaves nothing between silence and taking the rest of the
 *  conn's streams down with it.
 *
 *  Checks @ref s_conn_can_send_fin directly; sends RST if supported, or
 *  closes the connection.
 */
static void s_hctx_stream_fail(duct_session_t *s, duct_stream_ctx_t *hctx)
{
    auto sid = hctx->stream_id;
    auto cid = hctx->conn_id;
    auto slot = duct_session_stream_slot(s, sid);
    if (slot && s->proto) {
        slot->handler_ctx = nullptr;
        auto conn = duct_conn_by_handle(duct_session_conn_at(s, cid));
        if (s_conn_can_send_fin(conn, sid))
            s_ctl_send_fin(s, cid, sid, fl_frame_rst, stream_err_internal);
        else
            duct_discard duct_conn_close(s, cid, close_internal_error);
        duct_session_stream_teardown(s, slot, close_internal_error);
    } else if (slot)
        slot->handler_ctx = nullptr;
}

/** @brief Normal-completion stream disposition. */
static void s_hctx_stream_done(duct_session_t *s, duct_stream_ctx_t *hctx)
{
    auto slot = duct_session_stream_slot(s, hctx->stream_id);
    if (slot) {
        slot->handler_ctx = nullptr;
        duct_session_stream_teardown(s, slot, close_normal);
    }
}

/* Word-wise compare against duct_response_reset's own state: a step that
 * yielded without writing out leaves it byte-identical to the template, and
 * the whole emit turn (commit preamble, control walk, re-reset) is then a
 * no-op -- a polling ingest step yields empty at spin rates, where that
 * walk sits on every pass. A false "dirty" verdict
 * (e.g. a compiler leaving compound-literal padding unzeroed) only takes
 * the ordinary path. */
static const duct_response_t s_response_clean = { .control.stream_op_conn_id = duct_conn_id_same };

static_assert(sizeof(duct_response_t) % sizeof(uint64_t) == 0u, "word-wise response compare");

static inline bool s_response_is_clean(const duct_response_t *out)
{
    auto a = (const unsigned char *)out;
    auto b = (const unsigned char *)&s_response_clean;
    uint64_t diff = 0u;
    for (size_t i = 0u; i < sizeof *out; i += sizeof(uint64_t)) {
        uint64_t x,
                 y;
        memcpy(&x, a + i, sizeof x);
        memcpy(&y, b + i, sizeof y);
        diff |= x ^ y;
    }
    return diff == 0u;
}

/** @brief Runtime-agnostic handler step completion: takes a yielded response,
 *  running on once it commits or parks and tearing the stream down when it
 *  fails, acks + parks a wait, or acks + tears down the stream on done. Shared by @ref
 *  s_hctx_async_done and @ref s_hctx_sf_resume, which only translate their
 *  own rc/state into a @ref duct_handler_event_t and act on the returned
 *  @ref duct_handler_outcome_t — rescheduling for run/park, releasing the
 *  coroutine for their own runtime on release.
 */
static void s_hctx_release(duct_stream_ctx_t *hctx)
{
    *hctx = (duct_stream_ctx_t){};
}

static inline bool s_hctx_live_stepping(const duct_stream_ctx_t *hctx,
                                        const duct_session_t *s, duct_stream_id_t sid)
{
    return hctx->s == s && hctx->stream_id == sid && !hctx->au && !hctx->co;
}

static duct_handler_outcome_t s_hctx_complete(duct_stream_ctx_t *hctx,
                                                 duct_handler_event_t event)
{
    auto s = hctx->s;
    auto sid = hctx->stream_id;
    switch (event) {
    case handler_event_emit:
        if (s_response_is_clean(&hctx->out)) {
            /* Empty yield: nothing to commit, apply, or reset. A pending
             * duct_proto_switch is imperative state outside out, so its
             * apply still runs. */
            s_response_drop(s, &hctx->out);
            return s_hctx_live_stepping(hctx, s, sid) ? handler_outcome_run : handler_outcome_release;
        }
        switch (s_response_take(s, &hctx->out, hctx->conn_id, sid, fl_frame_none,
                                nullptr, hctx)) {
        case commit_ok:
            if (!s_hctx_live_stepping(hctx, s, sid))
                return handler_outcome_release;
            duct_response_reset(&hctx->out);
            return handler_outcome_run;
        case commit_internal:
            if (!s_hctx_live_stepping(hctx, s, sid))
                return handler_outcome_release;
            duct_response_reset(&hctx->out);
            return handler_outcome_retry;
        default:
            if (!s_hctx_live_stepping(hctx, s, sid))
                return handler_outcome_release;
            s_hctx_rx_ack(hctx);
            s_hctx_stream_fail(s, hctx);
            s_hctx_release(hctx);
            return handler_outcome_release;
        }
    case handler_event_wait:
        /* Ack deferred until handler parks — OLB won't compact past un-acked offset. */
        s_hctx_rx_ack(hctx);
        if (!s_response_is_clean(&hctx->out)) {
            s_response_drop(s, &hctx->out);
            if (!s_hctx_live_stepping(hctx, s, sid))
                return handler_outcome_release;
            duct_response_reset(&hctx->out);
        }
        hctx->frame = (duct_frame_t){};
        return handler_outcome_park;
    default: /* handler_event_done */
        if (!s_response_is_clean(&hctx->out)) {
            s_response_drop(s, &hctx->out);
            if (!s_hctx_live_stepping(hctx, s, sid))
                return handler_outcome_release;
        }
        s_hctx_rx_ack(hctx);
        s_hctx_stream_done(s, hctx);
        s_hctx_release(hctx);
        return handler_outcome_release;
    }
}

static void s_hctx_async_done(duct_async_t *co, duct_async_rc_t rc, void *ctx)
{
    auto hctx = (duct_stream_ctx_t *)ctx;
    auto w = s_this_worker;
    assert(w);
    auto cp = &w->coop;
    if (hctx->au != co)
        return;
    hctx->au = nullptr;
    duct_handler_event_t event = rc == async_yield ? handler_event_emit :
                                 rc == async_wait  ? handler_event_wait :
                                                  handler_event_done;

    switch (s_hctx_complete(hctx, event)) {
    case handler_outcome_run:
        hctx->au = co;
        s_hctx_enqueue(cp, hctx, true);
        break;
    case handler_outcome_park:
        hctx->au = co;
        s_hctx_enqueue(cp, hctx, false);
        break;
    case handler_outcome_retry:
        /* Left unenqueued while tracked in w->retry_head until s_retry_drain
         * resumes it. */
        hctx->au = co;
        break;
    case handler_outcome_release:
        /* async_done: duct_coop_cycle releases after this callback returns.
         * emit/wait-turned-failure or re-entrant cancel: step did not return
         * async_done, so release here once. */
        if (event != handler_event_done)
            duct_async_release(&cp->async_pool, co);
        break;
    }
}

static void s_hctx_sf_resume(duct_coro_t *co, void *ctx)
{
    auto hctx = (duct_stream_ctx_t *)ctx;
    auto w = s_this_worker;
    assert(w);
    auto cp = &w->coop;
    if (hctx->co != co)
        return;
    hctx->co = nullptr;
    duct_handler_event_t event = co->state == coro_state_suspended ? handler_event_emit :
                                 co->state == coro_state_waiting  ? handler_event_wait :
                                                               handler_event_done;

    switch (s_hctx_complete(hctx, event)) {
    case handler_outcome_run:
    case handler_outcome_park:
        hctx->co = co;
        s_hctx_enqueue(cp, hctx, true); /* run inert on the co path, see s_hctx_enqueue's own doc */
        break;
    case handler_outcome_retry:
        /* Left unenqueued while tracked in w->retry_head until s_retry_drain
         * resumes it; co->state remains coro_state_suspended. */
        hctx->co = co;
        break;
    case handler_outcome_release:
        /* duct_coop_cycle destroys on coro_state_done; it already popped co off
         * the run queue before calling on_resume, so no queue_remove here. */
        co->state = coro_state_done;
        break;
    }
}

void duct_stream_cancel(duct_stream_ctx_t *hctx)
{
    duct_do_if(!hctx, return);
    /* Null off a worker thread: engine teardown reaches here from whichever
     * thread called duct_engine_destroy, through duct_sessions_reclaim_shutdown,
     * which forces conn_count to 0 and the state to closing so its own
     * s_session_maybe_fire_close runs the teardown that calls
     * duct_session_streams_destroy. The worker-owned retry list and coop queues
     * are already quiesced by then, so only the ctx needs releasing -- which is
     * why s_retry_clear drops a parked node without touching its hctx. */
    auto w = s_this_worker;
    /* Releases any pending RX frame hold retained by this handler context. */
    if (hctx->frame.payload.data && hctx->s)
        s_hctx_rx_ack(hctx);
    if (w) {
        s_retry_emit_discard(w, hctx);
        s_hctx_remove_release(&w->coop, hctx);
    }
    s_hctx_release(hctx);
}

/** @brief Which TX-backpressure class an @c retry_node_t holds. */
typedef enum : uint8_t { retry_emit, retry_frame, retry_timer, retry_fin,
                         retry_dgram_tx, retry_engine, retry_close } retry_kind_t;

/** @brief Inbound substrate a parked payload points into, as a
 *  @c duct_span_kind_t: @c span_mat none or copied, @c span_rx the inbound
 *  conn's RX ring, @c span_ptr the inbound sealed conn's cleartext chunk.
 *  The node's @c ack_len / @c ack_end / @c ct_block words are that span's
 *  unpacked @c len and @c off + @c len / @c base — one reference per held
 *  payload, §1.1, stored in the slot's own words. */
typedef duct_span_kind_t alias_t;
static_assert(span_mat == 0u, "the parked substrate kind keeps the none slot");

/** @brief Unified TX-backpressure retry node: one list and one drain for
 *  every class that parks work on a transient failure.
 *
 *  @c s_retry_drain is that drain, in list order; the classes are emit, frame
 *  and fin on a commit_internal failure, timer behind its session's parked
 *  timer output, dgram_tx on a full lane, engine for a codec's parked engine
 *  egress, and close for a close that follows its leg's parked
 *  output. emit re-resolves nothing at retry time, @c emit.hctx being a
 *  direct, still-live pointer, safe only under the lifetime invariant below.
 *  The rest carry a handle or token and re-resolve fresh each pass, since none
 *  has a per-stream owner to discard its node on teardown.
 *
 *  Storage splits by lifetime class (map §2, amendment "1b tail 2"): the
 *  frame, fin, engine, close and dgram_tx nodes die with their conn and come
 *  from that conn block's own TX retry region — @c s_retry_node_take hands
 *  one out, @c s_retry_node_drop returns it, both behind the
 *  @c duct_conn_retry_tx_nodes quota. The emit (stream-owned) and timer
 *  (session-owned) nodes come from their session block's own emit and timer
 *  regions through @c s_retry_sess_node_take and @c s_retry_sess_node_release
 *  — the session block, never the conn block.
 *
 *  Lifetime invariant: every path that frees a @c duct_stream_ctx_t must
 *  first remove its emit node from this list, or @c s_retry_drain
 *  dereferences a dangling @c emit.hctx. Exactly two paths do:
 *  @ref duct_stream_cancel through @c s_retry_emit_discard, and this drain's
 *  own terminal branch, which consumes the node in place. The drain's emit
 *  case also treats a ctx whose @c s reads null as voided, so a release that
 *  skipped the discard empties the node in place instead of faulting.
 */
typedef struct retry_node {
    struct retry_node  *next;
    retry_kind_t        kind;
    uint32_t            attempt_epoch; /* s_retry_lap of the epoch of its last
                                         * attempt, 0 before the first. */
    duct_conn_handle_t  handle;        /* The ticket-owning routed leg every
                                         * conn-owned class parks against; a
                                         * zero word marks the two session-owned
                                         * classes. */
    union {
        /* A copy-mode payload is the node's own copy; a static or owned one
         * keeps pointing where it did. hctx's pin stays live until this node
         * resolves; a voided node (teardown or dead-stream exit) nulls
         * @c hctx as its marker -- the drain's voided branch, the hold scan
         * and the switch gate read that, and @c tok resolves the session
         * safely across teardown for ticket pass and slot drop. The ticket
         * stays for the drain to resolve at its turn.
         * See s_retry_emit_save. */
        struct { duct_stream_ctx_t  *hctx;
                 duct_handle_t       tok;
                 const duct_proto_t *proto;
                 duct_response_t     out;
                 uint32_t            ticket; } emit;
        /* pin: the inbound buffer the payload, uncopied, points into, for an
         * answer carrying its frame's ack or one s_retry_copy_own left in
         * place. ack_len is a carried ack's length, 0 for none; ack_end is its
         * ring end under span_rx, ct_block the pinned buffer under span_ptr.
         * A slot-pinned answer (span_mat, the response's release hook set)
         * carries its RX slot claim in slot_pool/slot_idx — the node is the pin
         * record, the claim outliving no node that holds it. rx_handle is the
         * inbound leg the payload was read from, meaningful only while pinned
         * or carrying an ack; hold_of is the conn whose dispatch parked the
         * node, 0 for none. The ticket-owning routed leg — re-resolve target
         * and TX-wait owner — is the head's @c handle. */
        struct { duct_response_t           out;
                 const duct_proto_t       *proto;
                 duct_conn_handle_t        rx_handle, hold_of;
                 struct duct_x_slot_pool  *slot_pool;
                 union { uint32_t ack_end; void *ct_block; };
                 duct_stream_id_t          sid;
                 uint32_t                  ack_len,
                                           ticket,
                                           slot_idx;
                 duct_frame_flags_t        flags;
                 alias_t                   pin; } frame;
        struct { duct_handle_t tok; uint64_t token; duct_timer_handle_t self; uint32_t key; } timer;
        /* Bare control frame: no payload, so no ring pin and no ownership
         * to settle. Carries a handle and re-resolves like frame does, for
         * the same reason — no per-stream owner discards it on teardown —
         * and a hold_of as frame's. */
        struct { duct_conn_handle_t hold_of; duct_stream_id_t sid;
                 duct_stream_error_t err; uint32_t ticket; duct_frame_flags_t flags; } fin;
        /* The parked datagram's own descriptor — the entry's span taken over
         * whole, pin and inline header included (§2.1): the payload stays
         * where its author built it and the node holds its reference until
         * the drain resolves it. listener is used after handle
         * re-resolution. No subsequent worker datagram leaves ahead of a
         * parked one; dgram_parked gates flush and commits while any is
         * parked. */
        struct { duct_listener_t    *listener;
                 const duct_proto_t *proto;
                 duct_span_t         span;
                 duct_peer_t         peer;
                 duct_peer_t         local;
                 uint8_t             hdr[wire_tx_hdr_max];
                 uint8_t             hdr_len;
                 bool                send_done; } dgram_tx;
        /* The conn whose codec's engine park holds bytes, and the wire
         * binding they were staged under: a rebind since drops the node. */
        struct { uint8_t wire_epoch; } engine;
        /* A close of the leg that follows its output, its ticket taken behind
         * the leg's parked output: posted with its reason in that ticket's
         * turn, once the engine park flushed and the ring has room for the
         * close_notify the reason stages. */
        struct { uint32_t ticket; duct_close_reason_t reason; } close;
    };
} retry_node_t;

static void s_retry_enqueue(duct_worker_t *w, retry_node_t *node);

/* The conn block's TX retry node slot is the worker's own retry_node_t,
 * exactly: the stride constant in duct_conn_block.h and the type cannot
 * drift apart. */
static_assert(sizeof(retry_node_t) == conn_retry_tx_node_span,
              "the TX retry node slot must carry a retry_node_t whole");

/** @brief The conn whose block a parked node's storage belongs to, by the
 *  head's handle word: the leg the node leaves on, for every conn-owned class.
 *  @return null for the two session-owned classes (emit, timer — a zero
 *  handle word) and for a handle that no longer resolves. */
static duct_conn_t *s_retry_node_owner(const retry_node_t *node)
{
    duct_do_if(!node->handle.word, return nullptr);
    return duct_conn_by_handle(node->handle);
}

/** @brief Mask of the valid bits of bitmap word @p w over @p n slots. */
static inline uint64_t s_retry_word_mask(size_t w, uint32_t n)
{
    uint32_t rem = n - (uint32_t)(w << 6);
    return rem >= 64u ? ~0ull : ((1ull << rem) - 1ull);
}

/** @brief Take one of @p conn's TX retry node slots, lowest free index first.
 *
 *  The maps are the owning worker's alone (plain words): saves, the drain, the
 *  conn-lost discard and the teardown clear all run on it, and page 0's
 *  acquire reset zeroed the maps before the io-to-worker handoff published
 *  the conn. A save past the @c duct_conn_retry_tx_nodes quota answers null —
 *  the caller's allocation-failure path, as B2b's batch retry region refuses.
 *
 *  @return the slot, or null when the conn's quota is spent.
 */
static retry_node_t *s_retry_node_take(duct_conn_t *conn)
{
    bool tail_ok = duct_conn_ensure_tail(conn);
    duct_do_if(!tail_ok, return nullptr);
    auto maps = duct_conn_tx_retry_maps(conn);
    for (size_t w = 0u; w < sizeof maps->nodes / sizeof maps->nodes[0]; ++w) {
        uint64_t free_bits = ~maps->nodes[w] & s_retry_word_mask(w, duct_conn_retry_tx_nodes);
        if (!free_bits)
            continue;
        uint32_t idx = (uint32_t)(w << 6) + duct_ctz_ull(free_bits);
        maps->nodes[w] |= 1ull << (idx & 63u);
        return (retry_node_t *)duct_conn_tx_retry_node_slot(conn, idx);
    }
    return nullptr;
}

/** @brief Return @p node to its conn's TX retry node slot. */
static void s_retry_node_release(duct_conn_t *conn, retry_node_t *node)
{
    auto base = duct_conn_tx_retry_node_slot(conn, 0u);
    uint32_t idx = (uint32_t)(((uintptr_t)node - (uintptr_t)base)
                              / conn_retry_tx_node_span);
    auto maps = duct_conn_tx_retry_maps(conn);
    maps->nodes[idx >> 6] &= ~(1ull << (idx & 63u));
}

static_assert(sizeof(retry_node_t) == session_retry_node_span,
              "the session block's retry slot must carry a retry_node_t whole");

/** @brief Test whether @p node lies inside @p s's two session-owned retry
 *  regions. */
static bool s_retry_sess_is_regional(const duct_session_t *s, const retry_node_t *node)
{
    uint8_t *base = duct_session_retry_emit_slot(s, 0u);
    return (const uint8_t *)node >= base
        && (const uint8_t *)node < base + session_emit_region + session_timer_region;
}

/** @brief Return @p node to the session region it carved, its map bit back. */
static void s_retry_sess_node_release(duct_session_t *s, retry_node_t *node)
{
    duct_do_if(!s_retry_sess_is_regional(s, node), return);
    auto maps = duct_session_retry_maps(s);
    if ((uint8_t *)node < duct_session_retry_emit_slot(s, duct_session_retry_emit_nodes)) {
        uint32_t idx = (uint32_t)(((uintptr_t)node
                                   - (uintptr_t)duct_session_retry_emit_slot(s, 0u))
                                  / session_retry_node_span);
        maps->emit[idx >> 6] &= ~(1ull << (idx & 63u));
        return;
    }
    uint32_t idx = (uint32_t)(((uintptr_t)node
                               - (uintptr_t)duct_session_retry_timer_slot(s, 0u))
                              / session_retry_node_span);
    maps->timer[idx >> 6] &= ~(1ull << (idx & 63u));
}

/** @brief Take one of @p s's session-owned retry node slots for @p kind,
 *  lowest free index first; @c nullptr past the region's quota — the
 *  caller's allocation-failure path. */
static retry_node_t *s_retry_sess_node_take(duct_session_t *s, retry_kind_t kind)
{
    uint32_t n = kind == retry_emit ? duct_session_retry_emit_nodes
                                    : duct_session_retry_timer_nodes;
    auto maps = duct_session_retry_maps(s);
    uint64_t *words = kind == retry_emit ? maps->emit : maps->timer;
    for (size_t w = 0u; w < (n + 63u) / 64u; ++w) {
        uint64_t free_bits = ~words[w] & s_retry_word_mask(w, n);
        if (!free_bits)
            continue;
        uint32_t idx = (uint32_t)(w << 6) + duct_ctz_ull(free_bits);
        words[w] |= 1ull << (idx & 63u);
        return (retry_node_t *)(kind == retry_emit
             ? duct_session_retry_emit_slot(s, idx)
             : duct_session_retry_timer_slot(s, idx));
    }
    return nullptr;
}

/** @brief End @p node: every class returns to the region it was carved in —
 *  a conn-owned node to its conn block, the session-owned emit and timer
 *  nodes to their session block.
 *
 *  A node whose owner no longer resolves returns nothing: its teardown
 *  dropped every such node off this list ahead of the block's release, so a
 *  straggler here means the block is already past reuse — its maps were
 *  zeroed at the next acquire, and the stale slot dies with the block. */
static void s_retry_conn_node_release(retry_node_t *node)
{
    auto conn = s_retry_node_owner(node);
    if (conn)
        s_retry_node_release(conn, node);
}

static void s_retry_node_drop(retry_node_t *node)
{
    const duct_proto_t *proto = nullptr;
    switch (node->kind) {
    case retry_emit:
        duct_conn_lane_unfence_at(node->emit.out.payload.data, node->emit.out.payload.size);
        proto = node->emit.proto;
        node->emit.proto = nullptr;
        auto eh = (duct_session_handle_t){ .word = node->emit.tok };
        auto es = duct_session_by_handle(eh);
        if (es)
            s_retry_sess_node_release(es, node);
        break;
    case retry_timer:
        auto th = (duct_session_handle_t){ .word = node->timer.tok };
        if (duct_session_block_live(th.id))
            s_retry_sess_node_release(duct_session_block_at(th.id), node);
        break;
    case retry_frame:
        proto = node->frame.proto;
        node->frame.proto = nullptr;
        s_retry_conn_node_release(node);
        break;
    case retry_dgram_tx:
        proto = node->dgram_tx.proto;
        node->dgram_tx.proto = nullptr;
        s_retry_conn_node_release(node);
        break;
    case retry_fin:
    case retry_engine:
    case retry_close:
        s_retry_conn_node_release(node);
        break;
    }
    duct_proto_release(proto);
}

static uint32_t s_retry_copy_units(size_t len)
{
    return (uint32_t)(len / duct_conn_retry_tx_copy_max
                      + (len % duct_conn_retry_tx_copy_max != 0u));
}

/** @brief Take @p conn's TX retry copy units for @p len bytes: a copy that
 *  fits a unit of @c duct_conn_retry_tx_copy_max takes one, a wider copy
 *  spans the consecutive units it needs, first-fit from the lowest. A copy
 *  past the whole copy budget, an empty one, or one without a free run
 *  answers null — the caller's allocation-failure path.
 *  @return the first spanned unit's bytes, or null. */
static uint8_t *s_retry_copy_take(duct_conn_t *conn, size_t len)
{
    uint32_t units = s_retry_copy_units(len);
    duct_do_if(units == 0u || units > duct_conn_retry_tx_copies, return nullptr);
    bool tail_ok = duct_conn_ensure_tail(conn);
    duct_do_if(!tail_ok, return nullptr);
    auto maps = duct_conn_tx_retry_maps(conn);
    uint32_t run = 0u;
    for (uint32_t i = 0u; i < duct_conn_retry_tx_copies; ++i) {
        if (maps->copies[i >> 6] & (1ull << (i & 63u))) {
            run = 0u;
            continue;
        }
        if (++run == units) {
            for (uint32_t u = units; u--; )
                maps->copies[(i - u) >> 6] |= 1ull << ((i - u) & 63u);
            return duct_conn_tx_retry_copy_slot(conn, i - units + 1u);
        }
    }
    return nullptr;
}

/** @brief True when @p p is one of @p conn's TX retry copy slots. */
static bool s_retry_copy_is_regional(const duct_conn_t *conn, const void *p)
{
    auto base = duct_conn_tx_retry_copy_slot(conn, 0u);
    return (const uint8_t *)p >= base
        && (const uint8_t *)p
               < base + (size_t)duct_conn_retry_tx_copies * duct_conn_retry_tx_copy_max;
}

/** @brief Return the copy @p p of @p len bytes to @p conn's TX retry region:
 *  the same consecutive units its take spanned — the ceil count @p len
 *  derives, never a stored length. */
static void s_retry_copy_release(duct_conn_t *conn, void *p, size_t len)
{
    auto base = duct_conn_tx_retry_copy_slot(conn, 0u);
    uint32_t idx = (uint32_t)(((uintptr_t)p - (uintptr_t)base)
                              / duct_conn_retry_tx_copy_max);
    uint32_t units = s_retry_copy_units(len);
    auto maps = duct_conn_tx_retry_maps(conn);
    for (uint32_t u = 0u; u < units; ++u)
        maps->copies[(idx + u) >> 6] &= ~(1ull << ((idx + u) & 63u));
}

/** @brief Release a parked frame answer's payload: a copy the conn's TX
 *  retry region took returns its slot, any other payload releases through
 *  the response's own ownership. The payload leaves holding nothing, on
 *  either path. */
static void s_retry_frame_out_release(retry_node_t *node)
{
    auto conn = s_retry_node_owner(node);
    if (conn && s_retry_copy_is_regional(conn, node->frame.out.payload.data))
        s_retry_copy_release(conn, node->frame.out.payload.data,
                             node->frame.out.payload.size);
    else
        duct_response_release_owned(&node->frame.out);
    node->frame.out.payload = (duct_view_u8){};
    node->frame.out.flags = duct_and(node->frame.out.flags, duct_not(fl_send_owned));
    node->frame.out.release = nullptr;
    node->frame.out.release_arg = nullptr;
}

/** @brief Drop a parked dgram's span — the §5.1 matrix unpin, rx spans the
 *  §2.3 step, whose last pin may post a read and release the base conn. The
 *  parked conn and the span's substrate need not agree: an rx span outlives
 *  its own leg's death by its refs unit, the pin's own base naming the leg. */
static void s_retry_dgram_block_release(retry_node_t *node)
{
    s_dgram_span_drop(&node->dgram_tx.span);
    node->dgram_tx.span = (duct_span_t){};
}

/** @brief Hand @p h to a parked answer of @p owner's dispatch that still waits on its ticket.
 *  A frame or fin node matches by its @c hold_of, an emit node by the inbound
 *  conn of its stream; the first match in list order takes @p h.
 *  @return false when no answer of the dispatch is left waiting.
 */
static bool s_hold_adopt(const duct_session_t *s, duct_tx_hold_t *h, const duct_conn_t *owner)
{
    auto of = duct_conn_handle_get(owner);
    for (auto n = s_this_worker->retry_head; n; n = n->next) {
        duct_tx_hold_t waits = {};
        switch (n->kind) {
        case retry_frame:
            if (n->frame.hold_of.word == of.word)
                waits = (duct_tx_hold_t){ n->handle.word, n->frame.ticket };
            break;
        case retry_fin:
            if (n->fin.hold_of.word == of.word)
                waits = (duct_tx_hold_t){ n->handle.word, n->fin.ticket };
            break;
        case retry_emit:
            if (!n->emit.hctx || n->emit.hctx->s != s)
                break; /* voided: the answer is gone, the hold moot */
            if (duct_session_conn_at(s, n->emit.hctx->conn_id).word == of.word)
                waits = (duct_tx_hold_t){ duct_session_conn_at(s, n->emit.out.conn_id).word,
                                          n->emit.ticket };
            break;
        case retry_timer:
        case retry_dgram_tx:
        case retry_engine:
        case retry_close:
            break;
        }
        if (waits.leg != handle_null && s_tx_pending(s, waits.leg, waits.ticket)) {
            *h = waits;
            return true;
        }
    }
    return false;
}

/** @brief Stage @p conn's parked engine bytes whole into its TX ring, ahead of
 *  every later byte.
 *  @return true once the park is empty; false while the ring has no room for
 *  all of it, the conn's TX-room wake armed. */
static bool s_engine_park_flush(duct_conn_t *conn)
{
    auto sc = duct_conn_sealed_ctx(conn);
    auto codec = sc ? sc->codec : nullptr;
    if (!codec || !codec->engine_park_len)
        return true;
    auto tx = duct_conn_tx_olb(conn);
    size_t n = codec->engine_park_len;
    if (!tx || duct_olb_tx_stage(tx, nullptr, 0u, duct_conn_engine_park(conn), n) != olb_tx_ok) {
        s_tx_wait_arm(conn, n);
        return false;
    }
    duct_conn_tx_staged(conn, n);
    codec->engine_park_len = 0u;
    duct_olb_tx_publish(tx);
    auto handle = duct_conn_handle_get(conn);
    duct_io_post_tx_drain(&handle);
    return true;
}

static void s_engine_retry_ensure(duct_conn_t *conn, duct_wire_codec_t *codec)
{
    if (!codec || codec->tx_resume)
        return;
    bool tail_ok = duct_conn_ensure_tail(conn);
    duct_do_if(!tail_ok, return);
    auto node = s_retry_node_take(conn);
    duct_do_if(!node, return);
    *node = (retry_node_t){
        .kind = retry_engine,
        .handle = duct_conn_handle_get(conn),
        .engine = { .wire_epoch = conn->wire_epoch },
    };
    codec->tx_resume = true;
    s_retry_enqueue(s_this_worker, node);
    s_tx_wait_arm(conn, 0u);
}

/** @brief Reserve @p len bytes at the end of @p conn's engine park region.
 *  Bytes into an empty park queue a @c retry_engine node that flushes them
 *  once the ring frees; the conn's TX-room wake is armed.
 *  @return the span, nullptr when the park has no room or its conn's TX retry
 *          node quota is spent. */
static uint8_t *s_engine_park_span(duct_conn_t *conn, duct_wire_codec_t *codec, size_t len)
{
    /* The park's whole capacity is two engine messages — one reply parked
     * leaves room for a second in flight — which a sealed wire refuses a
     * budget the smallest TX ring cannot take whole. */
    assert(2u * s_hs_need(conn, codec) <= duct_conn_park_cap);
    duct_do_if(len > duct_conn_park_cap - codec->engine_park_len, return nullptr);
    if (!codec->tx_resume) {
        s_engine_retry_ensure(conn, codec);
        duct_do_if(!codec->tx_resume, return nullptr);
    }
    auto span = duct_conn_engine_park(conn) + codec->engine_park_len;
    codec->engine_park_len += (uint32_t)len;
    s_tx_wait_arm(conn, 0u);
    return span;
}

/** @brief Drop the pin a parked @c retry_frame node holds on its inbound
 *  buffer.
 *  A ring pin resolves @c node->frame.rx_handle, not its @c handle: the pin
 *  was taken against the leg the payload was read from, which routing can
 *  make a different one from the leg that owns the ticket — and runs the
 *  §2.3 step, whose last action may release that leg's block. A cleartext
 *  pin drops its hold on the chunk whether that leg resolves or not.
 *  Resets @c pin, so a second call on a node kept voided does nothing.
 */
static void s_retry_frame_pins_release(retry_node_t *node)
{
    duct_conn_lane_unfence_at(node->frame.out.payload.data, node->frame.out.payload.size);
    switch (node->frame.pin) {
    case span_rx: {
        auto rx_conn = duct_conn_by_handle(node->frame.rx_handle);
        if (rx_conn && duct_conn_rx_olb(rx_conn))
            duct_span_rx_unpin(rx_conn, duct_conn_rx_hdr(rx_conn));
        break;
    }
    case span_ptr:
        s_ct_pin_release(duct_conn_by_handle(node->frame.rx_handle), node->frame.ct_block);
        break;
    case span_mat:
    case span_static:
        break;
    }
    node->frame.pin = span_mat;
}

/** @brief End a parked @c retry_frame node: land the frame ack it carries, then
 *  drop its pin.
 *  The ack lands whether the answer published, failed or lost its leg; an
 *  inbound leg gone since took its ring with it. */
static void s_retry_frame_done(retry_node_t *node)
{
    if (node->frame.ack_len) {
        auto rx = duct_conn_by_handle(node->frame.rx_handle);
        if (rx && duct_conn_rx_olb(rx))
            s_frame_ack_apply(rx, node->frame.pin == span_rx
                ? duct_span_of_rx(rx, node->frame.ack_end - node->frame.ack_len,
                                  node->frame.ack_len)
                : duct_span_of_ptr(node->frame.ct_block, 0u, node->frame.ack_len));
        node->frame.ack_len = 0u;
    }
    s_retry_frame_pins_release(node);
}

/** @brief Release @p out's owned payload and leave it holding none: no owner flag, no release hook.
 *  The send-done flag and token stay.
 */
static void s_response_void_payload(duct_response_t *out)
{
    duct_response_release_owned(out);
    out->payload = (duct_view_u8){};
    out->flags = duct_and(out->flags, duct_not(fl_send_owned));
    out->release = nullptr;
    out->release_arg = nullptr;
}

/** @brief Empty a parked @c retry_frame node in place: land its carried ack,
 *  drop its pin and release its payload — a regional copy back to its slot.
 *  Its ticket stays for the drain to resolve in turn, and its frame flags
 *  clear, so no fin or rst follows; a second call does nothing. */
static void s_retry_frame_void(retry_node_t *node)
{
    if (duct_has(node->frame.out.flags, fl_send_done)) {
        auto conn = duct_conn_by_handle(node->handle);
        if (conn)
            s_tx_done_skip(conn);
    }
    s_retry_frame_done(node);
    s_retry_frame_out_release(node);
    node->frame.out.flags = (duct_send_flags_t)0;
    node->frame.flags = fl_frame_none;
}

/** @brief Debug-only: true if @p hctx already has an emit node parked in
 *  @p w's retry list. Backs the single-membership assert in @ref
 *  s_retry_emit_save; compiled away with NDEBUG, so the O(n) scan costs
 *  nothing in release builds.
 */
[[maybe_unused]] static bool s_retry_has_emit(const duct_worker_t *w, const duct_stream_ctx_t *hctx)
{
    for (auto n = w->retry_head; n; n = n->next)
        if (n->kind == retry_emit && n->emit.hctx == hctx)
            return true;
    return false;
}

/** @brief Append @p node to @p w's retry FIFO tail — O(1), the rest of
 *  the queue untouched. Oldest-first drain order, matching insertion.
 */
static void s_retry_enqueue(duct_worker_t *w, retry_node_t *node)
{
    node->next = nullptr;
    if (w->retry_tail)
        w->retry_tail->next = node;
    else
        w->retry_head = node;
    w->retry_tail = node;
}

/** @brief Park one packed @c x_udp_shared datagram whose outbox-lane reserve
 *  failed at flush time.
 *
 *  The node is the conn's own TX retry region and takes the entry's descriptor
 *  over whole — span with its pin, inline header — so the payload stays where
 *  its author built it and retries by @c s_retry_drain until the lane has
 *  room again; send_done and on_error for the entry are deferred to the
 *  node's own resolution.
 *  @return false when the region refuses — its node quota spent — or the
 *  entry's conn is already gone, whose silent-drop discipline the caller's
 *  terminal-drop accounting carries; both leave the span to the caller's
 *  drop, which the flush runs on every non-parked path. */
static bool s_retry_dgram_tx_save(duct_worker_t *w, const duct_worker_dgram_batch_entry_t *e,
                                  duct_listener_t *listener)
{
    auto conn = duct_conn_by_handle(e->handle);
    duct_do_if(!conn, return false);
    auto node = s_retry_node_take(conn);
    duct_do_if(!node, return false);
    node->kind = retry_dgram_tx;
    node->handle = e->handle;
    auto dgram_proto = duct_atomic_load(&duct_conn_ctx(conn)->proto, acquire);
    if (dgram_proto)
        duct_proto_hold(dgram_proto);
    node->dgram_tx.proto = dgram_proto;
    node->dgram_tx.listener = listener;
    node->dgram_tx.peer = e->peer;
    node->dgram_tx.local = e->local;
    node->dgram_tx.send_done = e->send_done;
    node->dgram_tx.span = e->span;
    node->dgram_tx.hdr_len = e->hdr_len;
    memcpy(node->dgram_tx.hdr, e->hdr, e->hdr_len);
    s_retry_enqueue(w, node);
    ++w->dgram_parked;
    duct_rtstat_obj_inc(w, rtstats.retry_saved, 1);
    return true;
}

/** @brief Reserve @p entry_bytes on @p ln, this worker's @c dgram_tx_outbox
 *  lane, armed for the drain's wake on a refusal.
 *  @ref duct_vmq_reserve_armed carries the protocol.
 *  @return null with @p *out_rc carrying the failing attempt's cause.
 */
static duct_dgram_tx_entry_t *
s_dgram_tx_lane_reserve(const duct_vmq_lane_t *ln, size_t entry_bytes,
                        duct_vmq_reserve_pos_t *out_pos, duct_vmq_push_rc_t *out_rc)
{
    return (duct_dgram_tx_entry_t *)
        duct_vmq_reserve_armed(ln, dgram_tx_msg, 0u, entry_bytes, out_pos, out_rc);
}

/** @brief Validate a slot pin for @p out and take the claim: the payload lies
 *  wholly inside @p batch's RX slot and is copy-mode. The copy path stays for
 *  a batch without one, a payload that is empty, owned or static, one that
 *  does not lie wholly inside the slot, and a claim past the pool's bound.
 *  @return true with the claim taken, @p *out_pool and @p *out_idx naming it. */
static bool s_slot_pin_claim(duct_response_t *out, const duct_msg_inter_batch_t *batch,
                             struct duct_x_slot_pool **out_pool, uint32_t *out_idx)
{
    if (!batch || !batch->rx_pool || !out->payload.data
        || duct_has(out->flags, duct_or(fl_send_owned, fl_send_static)))
        return false;
    auto pool = batch->rx_pool;
    auto at = (const char *)out->payload.data;
    auto end = (const char *)duct_x_slot_data(pool, batch->rx_slot) + pool->slot_bytes;
    if (!duct_x_slot_holds(pool, batch->rx_slot, at) || out->payload.size > (size_t)(end - at))
        return false;
    if (!duct_x_slot_claim(pool, batch->rx_slot))
        return false;
    *out_pool = pool;
    *out_idx = batch->rx_slot;
    return true;
}

/** @brief A pinned emit answer's heap record: the claimed RX slot by its
 *  pool and index, freed with the record. Heap by the same map rule as the
 *  emit node itself — an emit answer is stream-owned and outlives its
 *  inbound leg, so the conn block cannot carry it (session block, Step 2). */
typedef struct {
    struct duct_x_slot_pool *pool;
    uint32_t                  idx;
} s_slot_pin_t;

/** @brief Release of a pinned emit answer: drop its claim on the RX slot and
 *  free the pin record. */
static void s_slot_pin_drop(void *arg)
{
    auto pin = (s_slot_pin_t *)arg;
    duct_io_rx_slot_drop(pin->pool, pin->idx, true);
    duct_del(pin);
}

/** @brief Pin a parked emit answer's payload onto the RX slot its frame's
 *  span names, through a heap record: the payload lies wholly inside the
 *  slot and is copy-mode, the claim taken on it; false leaves the answer
 *  unpinned, the copy path next. */
static bool s_slot_pin_heap(duct_response_t *out, const duct_span_t *slot)
{
    if (!out->payload.data
        || duct_has(out->flags, duct_or(fl_send_owned, fl_send_static)))
        return false;
    auto base = duct_span_base(slot);
    auto pool = duct_x_slot_pool_of(base);
    uint32_t idx = duct_x_slot_index(pool, base);
    auto at = (const char *)out->payload.data;
    auto end = (const char *)duct_x_slot_data(pool, idx) + pool->slot_bytes;
    if (!duct_x_slot_holds(pool, idx, at) || out->payload.size > (size_t)(end - at))
        return false;
    if (!duct_x_slot_claim(pool, idx))
        return false;
    auto pin = duct_new(s_slot_pin_t);
    if (!pin) {
        duct_io_rx_slot_drop(pool, idx, true);
        return false;
    }
    *pin = (s_slot_pin_t){ .pool = pool, .idx = idx };
    out->flags = duct_or(out->flags, fl_send_owned);
    out->release = s_slot_pin_drop;
    out->release_arg = pin;
    return true;
}

/** @brief Release of a pinned frame answer: drop its claim on the RX slot.
 *  The pin record is the parked node itself (@c frame.slot_pool/slot_idx), so
 *  nothing frees here — every release path that fires this hook (the replay
 *  commit's own cleanup, a void, the conn-lost discard, the teardown clear)
 *  runs while the node still exists, the drain returning it to its region
 *  after. */
static void s_slot_pin_node_drop(void *arg)
{
    auto node = (retry_node_t *)arg;
    duct_io_rx_slot_drop((struct duct_x_slot_pool *)node->frame.slot_pool,
                         node->frame.slot_idx, true);
}

/** @brief Backpressure-hit commit save, as a retry_emit node in @p w's
 *  unified retry list.
 *
 *  Acks @p hctx's frame for flow control and leaves its pin up: the
 *  park comes from an @c async_yield, and the resumed handler reads the same
 *  frame through @ref duct_stream_frame until it answers @c async_wait or
 *  @c async_done, which drop it; @ref s_retry_drain drops it only where the
 *  retry fails outright. A payload inside the frame's owned copy rides a share
 *  of it and one inside its claimed RX slot is pinned by @ref s_slot_pin_heap;
 *  any other copy-mode payload is copied through @ref s_retry_emit_payload_own, a
 *  failed copy leaving it in place, valid while the handler is suspended. The
 *  park holds the stream's inbound conn: its hold takes the emit's ticket on
 *  the routed leg.
 *  @p hctx->out parks as the handler left it otherwise: @ref s_commit_response
 *  skips releasing an @c fl_send_owned buffer on @c commit_internal, and an
 *  early release here leaves the deferred retry staging freed bytes.
 *
 *  The emit node and its copy stay heap — deferred to the session block by
 *  the map's "1b tail 2" amendment: an emit answer is stream-owned and
 *  outlives any conn block a carrier could name.
 *
 *  @return false when the node finds no memory: ticket abandoned, owned
 *          payload released, @c rc_again through on_send_done.
 */
static bool s_retry_emit_save(duct_worker_t *w, duct_stream_ctx_t *hctx, uint32_t ticket)
{
    assert(!s_retry_has_emit(w, hctx)); /* single-membership: a parked coro cannot step again */
    auto s = hctx->s;
    auto at = (const char *)hctx->out.payload.data;
    auto base = (const char *)duct_span_base(&hctx->span);
    auto fstart = (const char *)hctx->frame.payload.data;
    bool owned_block = duct_span_kind_of(&hctx->span) == span_ptr
                    && !duct_x_slot_obj_is(base);
    void *shared = nullptr;
    if (owned_block && base && at && fstart
        && !duct_has(hctx->out.flags, duct_or(fl_send_owned, fl_send_static))
        && at >= fstart && (size_t)(at - fstart) <= hctx->frame.payload.size
        && hctx->out.payload.size <= hctx->frame.payload.size - (size_t)(at - fstart)
        && (shared = duct_try_share((void *)base)) != nullptr) {
        hctx->out.release_arg = shared;
        hctx->out.release = nullptr;
        hctx->out.flags = duct_or(hctx->out.flags, fl_send_owned);
    } else if (duct_span_kind_of(&hctx->span) == span_ptr
               && duct_x_slot_obj_is(base) && !s_ct_chunk_is(base))
        duct_discard s_slot_pin_heap(&hctx->out, &hctx->span);
    if (hctx->out.payload.data)
        duct_discard s_retry_emit_payload_own(&hctx->out);
    auto node = s_retry_sess_node_take(s, retry_emit);
    auto out_conn = duct_conn_by_handle(duct_session_conn_at(s, hctx->out.conn_id));
    if (!node) {
        s_commit_ticket_abandon(out_conn, ticket, &hctx->out);
        if (duct_has(hctx->out.flags, fl_send_done)) {
            uint64_t frontier = out_conn ? duct_conn_tx_seq(out_conn)->done_reported : 0u;
            s_fire_send_done_raw(s, duct_proto_cfg_of(s->proto), hctx->out.conn_id,
                                 frontier, rc_again);
        }
        return false;
    }
    if (out_conn && duct_has(hctx->out.flags, fl_send_done))
        duct_conn_tx_seq(out_conn)->done_posted += 1u;
    *node = (retry_node_t){
        .kind = retry_emit,
        .emit = { .hctx = hctx, .tok = duct_session_handle_from_live(s).word,
                  .proto = nullptr, .out = hctx->out, .ticket = ticket },
    };
    if ((hctx->out.release || duct_has(hctx->out.flags, fl_send_done)) && s->proto) {
        duct_proto_hold(s->proto);
        node->emit.proto = s->proto;
    }
    duct_conn_lane_fence_view(hctx->out.payload);
    s_retry_enqueue(w, node);
    auto rx_conn = duct_conn_by_handle(duct_session_conn_at(s, hctx->conn_id));
    if (rx_conn)
        *s_conn_tx_hold(rx_conn) = (duct_tx_hold_t){
            duct_session_conn_at(s, hctx->out.conn_id).word, ticket };
    s_hctx_rx_ack_only(hctx);
    duct_rtstat_obj_inc(w, rtstats.retry_saved, 1);
    return true;
}

/** @brief Copy a copy-mode emit payload into a heap buffer the response
 *  itself owns.
 *
 *  The emit class's copy stays heap with its node — deferred to the session
 *  block by the map's "1b tail 2" amendment. The copy discipline is
 *  @ref s_retry_copy_own's; only the backing store differs.
 *
 *  @p out carries a payload — the caller tests that to decide whether the
 *  alias question arises at all.
 *  @return @c own_copied once the response owns the copy, @c own_kept for a
 *  payload it already owns or declares static, @c own_failed when the
 *  allocation fails, the payload then staying where it was.
 */
static own_t s_retry_emit_payload_own(duct_response_t *out)
{
    assert(out->payload.data);
    if (duct_has(out->flags, duct_or(fl_send_owned, fl_send_static)))
        return own_kept;
    auto copy = duct_new(uint8_t, out->payload.size);
    duct_do_if(!copy, return own_failed);
    memcpy(copy, out->payload.data, out->payload.size);
    out->payload.data = duct_at(copy);
    out->flags = duct_or(out->flags, fl_send_owned);
    out->release = nullptr;
    out->release_arg = nullptr;
    return own_copied;
}

/** @brief Copy a copy-mode frame payload into @p conn's TX retry copy region.
 *
 *  A parked response waits on TX room with no bound, so a payload left
 *  aliasing a receive buffer holds that buffer for the same stretch — which
 *  on the RX ring blocks compaction and stops the conn reading for every
 *  other stream — and one left aliasing author memory outlives the callback
 *  that lent it. The copy lands in one of the conn block's own knob-capped
 *  slots and dies with the block, so the payload is deliberately left
 *  unflagged: @c fl_send_owned promises a whole heap block whose header the
 *  drop path reads, and a carved copy has none — an owning flag here would
 *  have the replay's classification pin a non-object. The frame saver and
 *  the conn-lost discard take it.
 *
 *  @p out carries a payload — the caller tests that to decide whether the
 *  alias question arises at all.
 *  @return @c own_copied once the response owns the copy, @c own_kept for a
 *  payload it already owns or declares static, @c own_failed when the copy
 *  exceeds the region's ceiling or its slots are spent — the payload then
 *  staying where it was, as an allocation failure leaves it.
 */
static own_t s_retry_copy_own(duct_conn_t *conn, duct_response_t *out)
{
    assert(out->payload.data);
    if (duct_has(out->flags, duct_or(fl_send_owned, fl_send_static)))
        return own_kept;
    auto copy = s_retry_copy_take(conn, out->payload.size);
    duct_do_if(!copy, return own_failed);
    memcpy(copy, out->payload.data, out->payload.size);
    out->payload.data = copy;
    out->release = nullptr;
    out->release_arg = nullptr;
    return own_copied;
}

/** @brief Classify @p p against RX ring @p rx and @p codec's cleartext
 *  buffer, either of them null for none, as is a codec that has no buffer:
 *  the §1.1 substrate question, answered with the span kind whose pin the
 *  parked answer's source takes. */
static alias_t s_rx_span_kind(const duct_olb_rx_t *rx, const duct_wire_codec_t *codec,
                              const void *p)
{
    ptrdiff_t delta = rx ? (const uint8_t *)p - duct_olb_rx_data(rx) : -1;
    if (delta >= 0 && (size_t)delta < rx->h.buf_size)
        return span_rx;
    delta = codec && codec->ct_buf ? (const uint8_t *)p - duct_at(codec->ct_buf) : -1;
    return delta >= 0 && (size_t)delta < duct_x_slot_obj_cap(duct_at(codec->ct_buf)) ? span_ptr : span_mat;
}

/** @brief Backpressure-hit response save, as a retry_frame node of @p conn's
 *  own TX retry region, on @p w's unified retry list.
 *
 *  @p frame_flags replays the inbound frame's flags into a post-retry fin or
 *  rst, none where no frame came in. The ticket's leg comes from
 *  @c out->conn_id, routing being free to answer a leg other than the inbound
 *  one at @p conn_id the payload was read on, which it stands in for out of
 *  range or gone. The node writes @c w->hold_into's hold and records
 *  @c w->hold_conn's handle as its @c hold_of. An answer lying in the RX slot of
 *  the batch in dispatch, @c w->slot_now, is pinned onto the node itself —
 *  the claim rides @c frame.slot_pool/slot_idx, no heap record on a conn
 *  path. One aliasing the frame in dispatch stays uncopied
 *  and takes over its ack from @c w->rx_ack, landing it as the answer resolves;
 *  any other payload @ref s_retry_copy_own copies into the region, an alias
 *  staying where it declines or the copy fails. An alias pins the inbound rx
 *  ring's span or the sealed codec's cleartext chunk, released by
 *  @ref s_retry_frame_done.
 *  A torn-down conn drops the node at retry: a ring pin stays unreleased, a
 *  cleartext pin is released and the last release frees the buffer.
 *  @return false on the region's refusal — its node quota spent, or a copy no
 *          pin covers past its slots or ceiling — exactly the allocation
 *          failure of old: ticket abandoned, owned payload released,
 *          @c rc_again reported.
 */
static bool s_retry_frame_save(duct_worker_t *w, duct_session_t *s, duct_conn_id_t conn_id,
                               duct_stream_id_t stream_id, duct_frame_flags_t frame_flags,
                               duct_response_t *out, uint32_t ticket)
{
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, out->conn_id));
    assert(conn);
    auto rx_conn = conn_id < duct_session_max_legs
                 ? duct_conn_by_handle(duct_session_conn_at(s, conn_id)) : nullptr;
    if (!rx_conn)
        rx_conn = conn;
    auto handle = duct_conn_handle_get(conn);
    auto rx = duct_conn_rx_olb(rx_conn);
    auto sc = duct_conn_sealed_ctx(rx_conn);
    auto codec = sc ? sc->codec : nullptr;
    alias_t alias = out->payload.data ? s_rx_span_kind(rx, codec, out->payload.data) : span_mat;
    auto node = s_retry_node_take(conn);
    if (!node) {
        s_commit_ticket_abandon(conn, ticket, out);
        if (duct_has(out->flags, fl_send_done))
            s_fire_send_done_raw(s, duct_proto_cfg_of(s->proto), out->conn_id,
                                 duct_conn_tx_seq(conn)->done_reported, rc_again);
        return false;
    }
    /* The claim rides the node; the hook lands on out ahead of the fill below
     * so the parked copy carries it, the slot words after it. */
    struct duct_x_slot_pool *pin_pool;
    uint32_t pin_idx;
    bool slot_pinned = alias == span_mat
                     && s_slot_pin_claim(out, w->slot_now, &pin_pool, &pin_idx);
    if (slot_pinned) {
        out->flags = duct_or(out->flags, fl_send_owned);
        out->release = s_slot_pin_node_drop;
        out->release_arg = node;
    }
    auto ack = w->rx_ack;
    bool carry = ack && !duct_has(out->flags, duct_or(fl_send_owned, fl_send_static))
              && (alias == span_rx ? duct_span_kind_of(ack) == span_rx
                  : alias == span_ptr && duct_span_kind_of(ack) == span_ptr
                    && duct_span_base(ack) == duct_at(codec->ct_buf));
    auto owned = out->payload.data && !carry ? s_retry_copy_own(conn, out) : own_kept;
    if (owned == own_failed && alias == span_mat && !slot_pinned) {
        s_retry_node_release(conn, node);
        s_commit_ticket_abandon(conn, ticket, out);
        if (duct_has(out->flags, fl_send_done))
            s_fire_send_done_raw(s, duct_proto_cfg_of(s->proto), out->conn_id,
                                 duct_conn_tx_seq(conn)->done_reported, rc_again);
        return false;
    }
    duct_conn_lane_fence_view(out->payload);
    alias_t pin = owned == own_copied ? span_mat : alias;
    *node = (retry_node_t){
        .kind = retry_frame,
        .handle = handle,
        .frame = { .out = *out, .proto = nullptr,
                   .rx_handle = duct_conn_handle_get(rx_conn),
                   .hold_of = w->hold_conn ? duct_conn_handle_get(w->hold_conn) : conn_handle_null,
                   .sid = stream_id, .ticket = ticket, .flags = frame_flags, .pin = pin },
    };
    if (out->release || duct_has(out->flags, fl_send_done)) {
        auto hold_p = s && s->proto ? s->proto
                    : duct_atomic_load(&duct_conn_ctx(conn)->proto, acquire);
        if (hold_p) {
            duct_proto_hold(hold_p);
            node->frame.proto = hold_p;
        }
    }
    if (slot_pinned) {
        node->frame.slot_pool = pin_pool;
        node->frame.slot_idx = pin_idx;
    }
    switch (pin) {
    case span_rx:
        /* The §2.3 window pin, its 0 → 1 edge taking the inbound conn's
         * refs unit: the parked answer's bytes stay read-able whatever
         * becomes of the leg, and the last drop returns them. */
        duct_span_rx_pin(rx_conn, rx);
        node->frame.ack_len = carry ? duct_span_len(ack) : 0u;
        node->frame.ack_end = carry ? duct_span_off(ack) + duct_span_len(ack) : 0u;
        break;
    case span_ptr: {
        auto buf = duct_at(codec->ct_buf);
        auto pool = duct_x_slot_pool_of(buf);
        duct_x_slot_pin(pool, duct_x_slot_index(pool, buf));
        node->frame.ct_block = buf;
        node->frame.ack_len = carry ? duct_span_len(ack) : 0u;
        break;
    }
    case span_mat:
    case span_static:
        break;
    }
    if (carry)
        w->rx_ack = nullptr;
    if (duct_has(out->flags, fl_send_done))
        duct_conn_tx_seq(conn)->done_posted += 1u;
    s_retry_enqueue(w, node);
    if (w->hold_into)
        *w->hold_into = (duct_tx_hold_t){ handle.word, ticket };
    duct_rtstat_obj_inc(w, rtstats.retry_saved, 1);
    return true;
}

/** @brief Blocked FIN/RST save, as a retry_fin node of @p conn's own TX retry
 *  region, on @p w's unified retry list.
 *
 *  Re-resolved fresh via @c handle at retry time, like @ref
 *  s_retry_frame_save; a conn gone by then drops the node, its ticket dying
 *  with the OLB that issued it. The node writes @c w->hold_into's hold and
 *  records @c w->hold_conn's handle as its @c hold_of.
 *
 *  @return false when the region's node quota is spent — @p ticket is then
 *  still outstanding and the caller must resolve it, or every later commit on
 *  this OLB waits on one that never publishes.
 */
static bool s_retry_fin_save(duct_worker_t *w, duct_conn_t *conn,
                             duct_stream_id_t stream_id,
                             duct_frame_flags_t flags, duct_stream_error_t err,
                             uint32_t ticket)
{
    auto node = s_retry_node_take(conn);
    if (!node)
        return false;
    *node = (retry_node_t){
        .kind = retry_fin,
        .handle = duct_conn_handle_get(conn),
        .fin = { .hold_of = w->hold_conn ? duct_conn_handle_get(w->hold_conn) : conn_handle_null,
                 .sid = stream_id, .flags = flags, .err = err, .ticket = ticket },
    };
    s_retry_enqueue(w, node);
    if (w->hold_into)
        *w->hold_into = (duct_tx_hold_t){ node->handle.word, ticket };
    duct_rtstat_obj_inc(w, rtstats.retry_saved, 1);
    return true;
}

/** @brief Blocked on_timer-fire save, as a retry_timer node of @p s's own
 *  timer region, on @p w's unified retry list.
 *
 *  Re-resolved fresh via @c session_tok at retry time (@ref s_retry_drain),
 *  same rationale as @ref s_retry_frame_save. The node carries the fire's key
 *  and timer handle, so a fire whose key slot no longer holds that timer drops
 *  at retry. The fire waits on its session's @c timer_hold: the parked output
 *  it names arms the leg's TX-room wake at each attempt, and resolving it is
 *  progress that brings this node another one.
 *
 *  @return false when the region's node quota is spent: the fire is lost.
 */
static bool s_retry_timer_save(duct_worker_t *w, duct_session_t *s, const duct_timer_t *t)
{
    auto node = s_retry_sess_node_take(s, retry_timer);
    if (!node)
        return false;
    *node = (retry_node_t){
        .kind = retry_timer,
        .timer = { .tok = t->ctx.session_tok, .token = t->ctx.token,
                   .self = s_timer_handle_of(w, t), .key = t->ctx.key },
    };
    s_retry_enqueue(w, node);
    duct_rtstat_obj_inc(w, rtstats.retry_saved, 1);
    return true;
}

/** @brief Test whether @p conn's ring takes its close for @p reason behind
 *  every byte staged before it.
 *  Flushes the engine park first and wants room for one engine message where
 *  @ref s_notify_codec names a @c close_notify; a false answer has the conn's
 *  TX-room wake armed. */
static bool s_close_ready(duct_conn_t *conn, duct_close_reason_t reason)
{
    if (!s_engine_park_flush(conn))
        return false;
    auto codec = s_notify_codec(conn, reason);
    return !codec || duct_worker_admit_leg(duct_conn_handle_get(conn), s_hs_need(conn, codec));
}

/** @brief Park @p conn's close for @p reason as a @c retry_close node of its
 *  own TX retry region, on a ticket of its own, behind every ticket the conn
 *  has issued.
 *  @return false when the region's node quota is spent, nothing taken. */
static bool s_retry_close_save(duct_worker_t *w, duct_conn_t *conn, duct_close_reason_t reason)
{
    auto node = s_retry_node_take(conn);
    if (!node)
        return false;
    uint32_t ticket = duct_tx_ticket_fresh;
    duct_discard s_tx_ticket_take(s_tx_seq_of(conn), &ticket);
    *node = (retry_node_t){
        .kind = retry_close,
        .handle = duct_conn_handle_get(conn),
        .close = { .ticket = ticket, .reason = reason },
    };
    s_retry_enqueue(w, node);
    duct_rtstat_obj_inc(w, rtstats.retry_saved, 1);
    return true;
}

/* Reused from WFQ's own per-pass frame quota, same idiom as the frame-rx
 * batch byte budget. */
static constexpr unsigned retry_drain_quota = 64u;

/** @brief Mark of an attempt in retry epoch @p epoch.
 *  Always odd, so a node never attempted, its mark 0, never matches one. */
static inline uint32_t s_retry_lap(uint32_t epoch)
{
    return epoch << 1u | 1u;
}

/** @brief Unified TX-backpressure retry pass, every node kind.
 *
 *  @c retry_node_t carries the node shape and the cross-class invariants.
 *  retry_emit keeps its live hctx: success resumes the coroutine, a terminal
 *  failure tears down as the immediate path does, minus the RX ack its save
 *  made. retry_frame and retry_fin re-resolve conn and session fresh: a frame
 *  replays through @ref s_response_retry, and one an RST voided, or either
 *  kind whose session is gone, resolves its ticket in turn and ends there, a
 *  gone conn taking its ticket with it; every frame's end lands the ack it
 *  carries. A retry_timer drops with its session or its key slot's timer and
 *  waits while the session's @c timer_hold stands. retry_engine flushes its
 *  conn's park whole, and retry_close posts its close in its ticket's turn.
 *
 *  A frame, fin or emit attempt arms its leg's TX-room wake first, see
 *  @ref s_tx_wait_arm, and a park flush or a close's room check on failing; a
 *  save arms nothing, the attempt later in the same pass does.
 *
 *  @return true if any node resolved, success or terminal, or the quota ended
 *  the lap with nodes untried; either way another pass has work.
 */
static duct_nonnull(1) bool s_retry_drain(duct_worker_t *w)
{
    if (!w->retry_head)
        return false;
    bool progress = false;
    uint32_t epoch = duct_atomic_load(&w->retry_epoch, acquire);
    /* One attempt per node already queued at entry up to budget; re-enqueued
     * nodes yield to subsequent passes. */
    auto stop_after = w->retry_tail;
    /* A datagram the lane refuses keeps every later one of this lap parked. */
    bool dgram_blocked = false;
    for (unsigned budget = retry_drain_quota; budget && w->retry_head; --budget) {
        auto node = w->retry_head;
        bool last_of_lap = node == stop_after;
        w->retry_head = node->next;
        if (!w->retry_head)
            w->retry_tail = nullptr;
        node->next = nullptr;
        node->attempt_epoch = s_retry_lap(epoch);
        bool keep = false;
        switch (node->kind) {
        case retry_engine: {
            auto conn = duct_conn_by_handle(node->handle);
            auto session = conn ? duct_session_by_conn(conn) : nullptr;
            if (conn && conn->wire_epoch != node->engine.wire_epoch)
                conn = nullptr;
            if (conn && !s_engine_park_flush(conn)) {
                keep = true;
                break;
            }
            auto rsc = conn ? duct_conn_sealed_ctx(conn) : nullptr;
            auto rcodec = rsc ? rsc->codec : nullptr;
            if (conn && rcodec && rcodec->engine->vtbl->tx_flush) {
                if (!s_hs_fits(conn, rcodec)) {
                    s_tx_wait_arm(conn, s_hs_need(conn, rcodec));
                    if (!s_hs_fits(conn, rcodec)) {
                        keep = true;
                        break;
                    }
                }
                duct_wire_tx_t rtx;
                auto rctx = s_engine_ctx(conn, rcodec, &rtx);
                uint32_t tx_was = rcodec->engine_park_len;
                auto frc = rcodec->engine->vtbl->tx_flush(rcodec->engine, &rctx);
                if (frc == rc_again || rctx.tx_more || rcodec->engine_park_len) {
                    s_tx_wait_arm(conn, 0u);
                    if (rcodec->engine_park_len == tx_was)
                        progress = true;
                    keep = true;
                    break;
                }
                if (frc != rc_ok && session) {
                    rcodec->tx_resume = false;
                    s_retry_node_drop(node);
                    auto rproto = session->proto;
                    if (rproto)
                        s_sealed_fatal(node->handle, session, duct_proto_cfg_of(rproto), frc);
                    progress = true;
                    break;
                }
            }
            if (rcodec)
                rcodec->tx_resume = false;
            s_retry_node_drop(node);
            /* This engine output may have been the switch's last barrier. */
            if (session)
                s_response_switch(session);
            progress = true;
            break;
        }
        case retry_close:
            auto close_conn = duct_conn_by_handle(node->handle);
            if (close_conn) {
                auto cseq = s_tx_seq_of(close_conn);
                if (*cseq.serve != node->close.ticket || !s_close_ready(close_conn, node->close.reason)) {
                    keep = true;
                    break;
                }
                s_close_notify(close_conn, node->close.reason);
                s_tx_ticket_resolve(cseq);
                duct_io_post_close_request(&node->handle, node->close.reason);
            }
            auto close_s = close_conn ? duct_session_by_conn(close_conn) : nullptr;
            progress = true;
            s_retry_node_drop(node);
            if (close_s)
                s_response_switch(close_s);
            break;
        case retry_emit: {
            auto hctx = node->emit.hctx;
            if (hctx && !hctx->s) {
                /* Released in place without a cancel while popped: void in
                 * place and settle its ticket on the voided branch below. */
                s_response_void_payload(&node->emit.out);
                node->emit.hctx = hctx = nullptr;
            }
            if (hctx) {
                auto s = hctx->s;
                auto sid = hctx->stream_id;
                auto emit_ticket = node->emit.ticket;
                /* node->emit.out.conn_id, not hctx->conn_id: s_commit_response
                 * already route-resolved the real target leg, which a multiplexed
                 * emit's round-robin routing can differ from. */
                auto emit_conn = duct_conn_by_handle(duct_session_conn_at(s, node->emit.out.conn_id));
                if (emit_conn)
                    s_tx_wait_arm(emit_conn, 0u);
                auto c_rc = s_response_retry(s, &node->emit.out, hctx->conn_id, sid,
                                             fl_frame_none, &emit_ticket);
                bool alive = hctx->s == s && hctx->stream_id == sid;
                if (c_rc != commit_internal) {
                    progress = true;
                    if (alive) {
                        if (c_rc == commit_ok)
                            /* Frame and pin survive: handler parked on async_yield. */
                            s_hctx_enqueue(&w->coop, hctx, true);
                        else {
                            s_hctx_hold_release(hctx);
                            s_hctx_remove_release(&w->coop, hctx);
                            s_hctx_stream_fail(s, hctx);
                            s_hctx_release(hctx);
                        }
                    }
                    s_retry_node_drop(node);
                    break;
                }
                if (alive) {
                    keep = true;
                    break;
                }
                /* The stream died while its answer waits for the ring: void in
                 * place and settle the ticket below in sequence order so an
                 * abandon never holes tx_seq_serve mid-run. */
                auto drop_conn = duct_conn_by_handle(duct_session_conn_at(s, node->emit.out.conn_id));
                if (drop_conn && duct_has(node->emit.out.flags, fl_send_done))
                    s_tx_done_skip(drop_conn);
                duct_conn_lane_unfence_at(node->emit.out.payload.data,
                                          node->emit.out.payload.size);
                s_response_void_payload(&node->emit.out);
                node->emit.hctx = nullptr;
            }
            auto es = duct_session_attached_by_handle((duct_session_handle_t){ .word = node->emit.tok });
            auto conn = es ? duct_conn_by_handle(duct_session_conn_at(es, node->emit.out.conn_id))
                           : nullptr;
            if (!s_tx_ticket_pass(conn, node->emit.ticket)) {
                keep = true;
                break;
            }
            progress = true;
            s_retry_node_drop(node);
            break;
        }
        case retry_frame: {
            duct_conn_t *conn;
            duct_session_t *s;
            bool live = s_dispatch_resolve(node->handle, &conn, &s) == res_ok;
            if (!live)
                s_retry_frame_void(node);
            if (!live || node->frame.out.payload.size == 0u) {
                if (!s_tx_ticket_pass(conn, node->frame.ticket)) {
                    keep = true;
                    break;
                }
                progress = true;
                if (live) {
                    s_response_settle(s, &node->frame.out, node->frame.sid, node->frame.flags);
                    s_response_switch(s);
                }
                s_retry_node_drop(node);
                break;
            }
            auto cid = duct_session_conn_id_by_handle(s, node->handle);
            auto frame_ticket = node->frame.ticket;
            s_tx_wait_arm(conn, 0u);
            auto c_rc = s_response_retry(s, &node->frame.out, cid, node->frame.sid,
                                         node->frame.flags, &frame_ticket);
            if (c_rc == commit_internal) {
                keep = true;
                break;
            }
            progress = true;
            /* Resolved (success or terminal) — s_commit_response's own
             * cleanup already advanced duct_conn_tx_olb(conn)->tx_seq_serve past this
             * ticket; nothing to clear here explicitly. */
            s_retry_frame_done(node);
            s_retry_node_drop(node);
            break;
        }
        case retry_fin: {
            duct_conn_t *fin_conn;
            duct_session_t *s;
            if (s_dispatch_resolve(node->handle, &fin_conn, &s) != res_ok) {
                if (!s_tx_ticket_pass(fin_conn, node->fin.ticket)) {
                    keep = true;
                    break;
                }
                progress = true;
                s_retry_node_drop(node);
                break;
            }
            uint32_t fin_ticket = node->fin.ticket;
            s_tx_wait_arm(fin_conn, 0u);
            auto fin_st = s_ctl_fin_stage(fin_conn, s, node->fin.sid, node->fin.flags,
                                          node->fin.err, &fin_ticket);
            if (fin_st == olb_tx_full) {
                /* The ticket is unchanged: only a fresh one is ever minted,
                 * and this node's was minted at save. */
                keep = true;
                break;
            }
            progress = true;
            if (fin_st != olb_tx_ok && s->proto)
                s_fire_error(s, duct_proto_cfg_of(s->proto), rc_invalid_arg);
            s_response_switch(s);
            s_retry_node_drop(node);
            break;
        }
        case retry_timer: {
            auto stok = (duct_session_handle_t){ .word = node->timer.tok };
            auto s = duct_session_attached_by_handle(stok);
            auto cfg = s && s->proto ? duct_proto_cfg_of(s->proto) : nullptr;
            bool fresh = s && (!node->timer.key || s_timer_key_held(s, node->timer.key, node->timer.self)),
                 due = fresh && cfg && cfg->on_timer;
            if (due && s_tx_held(s, duct_session_timer_hold(s), nullptr)) {
                keep = true;
                break;
            }
            progress = true;
            if (fresh)
                s_timer_key_spend(w, s, node->timer.key, node->timer.self);
            if (due)
                s_timer_invoke(s, cfg, node->timer.token);
            s_retry_node_drop(node);
            break;
        }
        case retry_dgram_tx: {
            auto dconn = duct_conn_by_handle(node->handle);
            if (!dconn) {
                /* Conn/session closed while parked -- same silent-drop
                 * discipline as the flush's own dead-handle case. */
                s_retry_dgram_block_release(node);
                s_retry_node_drop(node);
                --w->dgram_parked;
                progress = true;
                break;
            }
            if (dgram_blocked) {
                keep = true;
                break;
            }
            auto ds = duct_session_by_conn(dconn);
            bool gated = ds && duct_io_dgram_shared_needs_lane_tx(node->dgram_tx.listener);
            if (gated && !s_dgram_tx_gate_open(ds)) {
                /* Hold only this session's entry while its unsettled send is out;
                 * other sessions in the retry queue still drain freely. */
                keep = true;
                break;
            }
            /* Pre-arm ahead of the reserve below; the post-write kick
             * after publish stays the race backstop. */
            duct_io_post_dgram_tx(node->dgram_tx.listener);
            duct_vmq_push_rc_t drc;
            dgram_out_t dout;
            bool staged = s_dgram_out_open(node->dgram_tx.listener, &node->dgram_tx.peer,
                                           &node->dgram_tx.local, &dout, &drc);
            if (!staged && drc == vmq_push_too_large) {
                /* Terminal: this entry can never fit the lane at all --
                 * unreachable for any datagram a commit already staged
                 * once. The drop accounting stays, and send_done
                 * reports failure at the current frontier (slot enters done_skip). */
                duct_rtstat_obj_inc(w, rtstats.dgram_shared_tx_drop, 1);
                if (node->dgram_tx.send_done) {
                    s_tx_done_skip(dconn);
                    if (ds) {
                        auto cid = duct_session_conn_id_by_handle(ds, node->handle);
                        s_fire_send_done_raw(ds, duct_proto_cfg_of(ds->proto), cid,
                                             duct_conn_tx_seq(dconn)->done_reported,
                                             rc_no_memory);
                    }
                }
                s_retry_dgram_block_release(node);
                s_retry_node_drop(node);
                --w->dgram_parked;
                progress = true;
                break;
            }
            if (!staged) {
                dgram_blocked = true;
                keep = true; /* lane still full -- next pass, wait_latch armed */
                break;
            }
            uint32_t dd = node->dgram_tx.send_done ? s_tx_done_take_delta(dconn) : 0u;
            dout.entry->handle = node->handle.word;
            if (dd)
                duct_span_done_set(&node->dgram_tx.span, dd);
            /* Descriptor ownership transfers to the IO drain upon publish; do not drop here. */
            s_dgram_out_desc(&dout, node->dgram_tx.hdr, &node->dgram_tx.span);
            if (gated)
                s_dgram_tx_gate_arm(ds);
            s_dgram_out_publish(&dout);
            duct_rtstat_obj_inc(w, rtstats.dgram_lane_staged, 1);
            duct_io_post_dgram_tx(node->dgram_tx.listener);
            s_retry_node_drop(node);
            --w->dgram_parked;
            progress = true;
            break;
        }
        }
        if (keep)
            s_retry_enqueue(w, node);
        if (last_of_lap) {
            if (progress)
                duct_discard duct_atomic_fetch(add, &w->retry_epoch, 1u, release);
            return progress || epoch != duct_atomic_load(&w->retry_epoch, acquire);
        }
    }
    /* A room wake must reach every queued ticket, including a serving ticket
     * beyond this quota. Stop after one blocked lap in the current epoch. */
    /* Resolving a ticket can unblock a node already attempted earlier in
     * this lap, even without a subsequent IO wake. */
    if (progress)
        duct_discard duct_atomic_fetch(add, &w->retry_epoch, 1u, release);
    epoch = duct_atomic_load(&w->retry_epoch, acquire);
    for (auto node = w->retry_head; node; node = node->next)
        if (node->attempt_epoch != s_retry_lap(epoch))
            return true;
    return progress;
}

/** @brief Drop every node still parked on @p w's retry list.
 *  Each kind releases what it owns, through the same calls @ref s_retry_drain
 *  makes when it gives a node up, with one exception: an emit node's hctx is
 *  left to @ref duct_stream_cancel. Enumerating all seven with no @c default
 *  makes an eighth kind warn here as well as there. A conn-owned node returns
 *  to its block's region through @ref s_retry_node_drop; at this worker's
 *  teardown the blocks may follow it down whole, and a handle already past
 *  resolving simply returns nothing.
 */
static void s_retry_clear(duct_worker_t *w)
{
    for (auto node = w->retry_head; node; ) {
        auto next = node->next;
        switch (node->kind) {
        case retry_emit:
            duct_response_release_owned(&node->emit.out);
            break;
        case retry_frame:
            s_retry_frame_pins_release(node);
            s_retry_frame_out_release(node);
            break;
        case retry_dgram_tx:
            s_retry_dgram_block_release(node);
            break;
        case retry_engine: /* Codec teardown owns the bounded buffer. */
        case retry_timer:
        case retry_fin:
        case retry_close:
            break;
        }
        s_retry_node_drop(node);
        node = next;
    }
    w->retry_head = nullptr;
    w->retry_tail = nullptr;
    w->dgram_parked = 0u;
}

/** @brief Unlink @p target's emit node from @p w's unified retry list.
 *
 *  Releases the node payload and resolves its ticket via
 *  @ref s_commit_ticket_abandon. The caller handles RX hold release.
 */
static void s_retry_emit_discard(duct_worker_t *w, duct_stream_ctx_t *target)
{
    retry_node_t *prev = nullptr;
    for (auto node = w->retry_head; node; prev = node, node = node->next) {
        if (node->kind != retry_emit || node->emit.hctx != target)
            continue;
        /* node->emit.out.conn_id, not target->conn_id -- see s_retry_emit_save.
         * If this node's ticket sits at the front (or its leg is gone), drop it
         * now; if behind earlier tickets, empty in place so s_retry_drain
         * advances tx_seq_serve in order without taking the leg down. */
        auto conn = duct_conn_by_handle(duct_session_conn_at(target->s, node->emit.out.conn_id));
        if (conn && duct_has(node->emit.out.flags, fl_send_done))
            s_tx_done_skip(conn);
        duct_conn_lane_unfence_at(node->emit.out.payload.data,
                                  node->emit.out.payload.size);
        s_response_void_payload(&node->emit.out);
        if (!conn || s_tx_ticket_pass(conn, node->emit.ticket)) {
            if (prev)
                prev->next = node->next;
            else
                w->retry_head = node->next;
            if (w->retry_tail == node)
                w->retry_tail = prev;
            node->next = nullptr;
            s_retry_node_drop(node);
        } else {
            node->emit.hctx = nullptr;
        }
        return;
    }
}

/** @brief Empty out every parked retry_frame node whose response goes out on
 *  leg @p handle's stream @p sid, landing its carried ack and releasing its
 *  payload and ring pins now.
 *  Run by @ref s_ctl_send_fin ahead of an RST: the peer discards that queued
 *  tail on arrival anyway.
 *
 *  Emptied, not unlinked, because the node's ticket still has to resolve in
 *  order — tx_seq_serve advances one step at a time, so dropping a node
 *  that is not at the front of the sequence leaves a hole no later commit
 *  on this OLB can get past. @ref s_retry_drain still takes each node in its
 *  turn, resolving the ticket itself and settling the response's control.
 *
 *  That control stays: an author's close riding along with the discarded
 *  payload is not part of the reset stream, and its timer ran at intake.
 */
static void s_retry_frame_void_stream(duct_worker_t *w, duct_conn_handle_t handle,
                                      duct_stream_id_t sid)
{
    for (auto node = w->retry_head; node; node = node->next) {
        if (node->kind != retry_frame || node->frame.out.stream_id != sid
            || node->handle.word != handle.word)
            continue;
        s_retry_frame_void(node);
    }
}

static void s_retry_timer_discard(duct_worker_t *w, duct_handle_t tok)
{
    retry_node_t *prev = nullptr;
    for (auto node = w->retry_head; node; ) {
        auto next = node->next;
        if (node->kind != retry_timer || node->timer.tok != tok) {
            prev = node;
            node = next;
            continue;
        }
        if (prev)
            prev->next = next;
        else
            w->retry_head = next;
        if (w->retry_tail == node)
            w->retry_tail = prev;
        s_retry_node_drop(node);
        node = next;
    }
}

void duct_worker_conn_retry_discard(const duct_conn_handle_t *conn)
{
    auto w = s_this_worker;
    assert(w);
    auto h = *conn;
    retry_node_t *prev = nullptr;
    for (retry_node_t *node = w->retry_head, *next; node; node = next) {
        next = node->next;
        bool drop = false;
        switch (node->kind) {
        case retry_frame:
            if (node->handle.word == h.word) {
                s_retry_frame_done(node);
                s_retry_frame_out_release(node);
                drop = true;
            } else if (node->frame.rx_handle.word == h.word && node->frame.pin != span_mat) {
                /* The inbound leg is going and the payload still aliases its
                 * buffer: copy it onto the node's own conn's region — the
                 * target leg, alive while its node stays parked. */
                auto owner = duct_conn_by_handle(node->handle);
                if (owner && s_retry_copy_own(owner, &node->frame.out) == own_copied)
                    s_retry_frame_done(node);
                else
                    s_retry_frame_void(node);
            }
            break;
        case retry_fin:
        case retry_engine:
        case retry_close:
            drop = node->handle.word == h.word;
            break;
        case retry_dgram_tx:
            drop = node->handle.word == h.word;
            if (drop) {
                s_retry_dgram_block_release(node);
                --w->dgram_parked;
            }
            break;
        case retry_emit:
        case retry_timer:
            break;
        }
        if (!drop) {
            prev = node;
            continue;
        }
        if (prev)
            prev->next = next;
        else
            w->retry_head = next;
        if (w->retry_tail == node)
            w->retry_tail = prev;
        s_retry_node_drop(node);
    }
}

/** @brief Release a response whose ticket was issued but never reaches @c s_commit_response.
 *
 *  Reached from a failed @c s_retry_frame_save or @c s_retry_emit_save
 *  allocation, from @c s_retry_emit_discard unlinking a still-parked node out
 *  from under a cancelled stream, and from @c s_ctl_send_fin when a fin cannot
 *  be parked. The response is left holding no payload. The serve counter
 *  advances once for each ticket that reaches an outcome, so a ticket left
 *  unresolved wedges every later commit on this conn, not just this one
 *  response.
 *
 *  @p ticket at the front of its queue, tx_seq_serve == ticket, advances serve
 *  as a normal resolution does, through @ref s_tx_ticket_pass. Off the front,
 *  another ticket still queued ahead of it, as an answer queued behind parked
 *  host sends is, serve cannot skip just this one without a hole the later
 *  commits cannot pass, so the conn closes. A conn without counters, an OLB
 *  xport whose buffer was never wired up, takes the release alone.
 */
static void
s_commit_ticket_abandon(duct_conn_t *conn, uint32_t ticket, duct_response_t *out)
{
    s_response_void_payload(out);
    if (!conn || s_tx_ticket_pass(conn, ticket))
        return;
    auto handle = duct_conn_handle_get(conn);
    duct_io_post_close_request(&handle, close_internal_error);
}

/** @brief Commit failure tail: fire send-done and on_error, and hand back the
 *  commit outcome.
 *  @c commit_closed skips on_error, nothing protocol-level having gone wrong
 *  with the peer just gone; every other failure, a malformed request or
 *  exhausted TX room, is the protocol's to hear about. Every outcome but
 *  @c commit_internal counts in the addressed leg's @c tx_refused, after both
 *  callbacks.
 */
static duct_commit_rc_t
s_commit_fail(duct_session_t *s, const duct_proto_cfg_t *cfg,
              duct_conn_id_t conn_id, duct_conn_t *conn, duct_response_t *out,
              duct_result_t done_rc, duct_commit_rc_t commit_rc, bool is_replay)
{
    if (commit_rc != commit_internal && duct_has(out->flags, fl_send_done)) {
        if (is_replay && conn)
            s_tx_done_skip(conn);
        uint64_t frontier = conn ? duct_conn_tx_seq(conn)->done_reported : 0u;
        s_fire_send_done_raw(s, cfg, conn_id, frontier, done_rc);
    }
    if (commit_rc != commit_closed && !(commit_rc == commit_internal && is_replay))
        s_fire_error(s, cfg, done_rc);
    if (commit_rc == commit_internal && s_this_worker)
        duct_rtstat_obj_inc(s_this_worker, rtstats.commit_internal, 1);
    if (commit_rc != commit_internal && conn_id < duct_session_max_legs)
        duct_session_counters(s)[conn_id].tx_refused += 1u;
    return commit_rc;
}

/** @brief Get this pass's queued @c x_udp_shared entries onto the wire.
 *
 *  Runs at each frame batch, inter lane drain and drain pass end, and inline
 *  wherever a commit or control stage needs the pass out or the pool relieved.
 *
 *  Takes the pass -- entry count and listener read, then cleared -- before the
 *  batch goes out, and the batch precedes any callback: a send-done re-entering
 *  here finds nothing to resend, and a fin it stages lands behind its own data.
 *
 *  An entry the batch does not resolve retries once through the per-worker
 *  @c dgram_tx_outbox lane, then parks via @ref s_retry_dgram_tx_save, the rest
 *  of the pass parking behind it; only a failed park is terminal, counted via
 *  @c dgram_shared_tx_drop. The batch runs only while that lane is empty and
 *  nothing of this worker is parked, so no pass sends past what an earlier one
 *  left in either and reorders one conn's datagrams. A listener holding an RIO
 *  send state takes the lane alone: its socket serves RIO calls only, so the
 *  worker's own grouped send never runs on it and every entry stages into the
 *  lane for the io thread's registered-slot send.
 *
 *  @ref s_fire_send_done fires exactly once per entry -- here for sent,
 *  lane-staged or terminal-dropped, later when a parked entry resolves. A
 *  session already closed resolves to no conn, and that entry drops silently.
 */
static void
s_worker_dgram_flush(void)
{
    auto w = s_this_worker;
    auto pass = w ? w->dgram_pass : nullptr;
    duct_do_if(!pass, goto kick);
    if (!pass->n)
        goto kick;
    {
    uint32_t n = pass->n;
    auto listener = pass->listener;
    pass->n = 0u;
    pass->listener = nullptr;
    auto ln = duct_mpsc_lane(duct_io_dgram_shared_outbox(listener), w->worker_id);
    uint32_t resolved = 0u;
    if (!w->dgram_parked && !duct_io_dgram_shared_needs_lane_tx(listener)
        && duct_vmq_room(&ln) == ln.capacity) {
        if (n >= 3u) {
            for (uint32_t i = 0u; i + 2u < n; ++i) {
                uint32_t put = i + 1u;
                for (uint32_t j = put; j < n; ++j) {
                    if (!duct_x_same_peer(&pass->entries[j].peer, &pass->entries[i].peer)
                        || !duct_x_same_peer(&pass->entries[j].local, &pass->entries[i].local))
                        continue;
                    if (j != put) {
                        auto tmp = pass->entries[j];
                        memmove(&pass->entries[put + 1u], &pass->entries[put],
                                (j - put) * sizeof pass->entries[0]);
                        pass->entries[put] = tmp;
                    }
                    ++put;
                }
                if (put > i + 1u)
                    i = put - 1u;
            }
        }
        duct_dgram_out_t msgs[n];
        for (uint32_t i = 0u; i < n; ++i)
            msgs[i] = (duct_dgram_out_t){
                .peer  = pass->entries[i].peer,
                .local = pass->entries[i].local,
                .hdr   = { .data = pass->entries[i].hdr,
                           .size = pass->entries[i].hdr_len },
                .body  = s_dgram_entry_body(&pass->entries[i]),
            };
        duct_x_gso_tally_t tally = {};
        resolved = duct_io_dgram_shared_send_batch(listener, msgs, n, &tally);
        duct_rtstat_obj_inc(w, rtstats.dgram_batch_calls, 1);
        duct_rtstat_obj_inc(w, rtstats.dgram_batch_msgs, n);
        duct_rtstat_obj_max(w, rtstats.dgram_batch_max, (uint64_t)n);
        duct_rtstat_obj_inc(w, rtstats.dgram_tx_gso_writes, tally.writes);
        duct_rtstat_obj_inc(w, rtstats.dgram_tx_gso_dgrams, tally.dgrams);
        for (uint32_t i = 0u; i < resolved; ++i) {
            auto body = s_dgram_entry_body(&pass->entries[i]);
            duct_conn_lane_unfence_at(body.data, body.size);
        }
    }
    if (resolved < n)
        /* Pre-arm ahead of the fallback loop below, which may reserve
         * into the lane per entry; the pass's coalesced kick_listeners
         * kick still lands once at the very end. */
        duct_io_post_dgram_tx(listener);
    duct_rtstat_obj_inc(w, rtstats.dgram_fast_sent, resolved);

    bool need_kick = false;
    for (uint32_t i = 0u; i < n; ++i) {
        auto e = &pass->entries[i];
        bool ok = i < resolved;
        bool parked = false;
        bool moved = false;
        if (!ok) {
            duct_vmq_push_rc_t push_rc;
            dgram_out_t o;
            bool staged = !w->dgram_parked
                       && s_dgram_out_open(listener, &e->peer, &e->local, &o, &push_rc);
            if (staged) {
                auto c = duct_conn_by_handle(e->handle);
                uint32_t dd = e->send_done && c ? s_tx_done_take_delta(c) : 0u;
                o.entry->handle = e->handle.word;
                if (dd)
                    duct_span_done_set(&e->span, dd);
                s_dgram_out_desc(&o, e->hdr, &e->span);
                s_dgram_out_publish(&o);
                moved = true;
                duct_rtstat_obj_inc(w, rtstats.dgram_lane_staged, 1);
                need_kick = true;
                ok = true;
            } else if (s_retry_dgram_tx_save(w, e, listener))
                parked = true; /* send_done/on_error defer until drain */
            else
                duct_rtstat_obj_inc(w, rtstats.dgram_shared_tx_drop, 1);
        }
        if (!parked && !moved)
            s_dgram_entry_span_drop(e);
        if (parked)
            continue;
        if (!ok || (i < resolved && e->send_done)) {
            auto conn = duct_conn_by_handle(e->handle);
            auto s = conn ? duct_session_by_conn(conn) : nullptr;
            if (!s)
                continue;
            if (ok) {
                duct_atomic_fetch(add, &duct_conn_tx_done(conn)->seq,
                                  s_tx_done_take_all(conn), relaxed);
            } else {
                auto cfg = duct_proto_cfg_of(s->proto);
                if (e->send_done) {
                    s_tx_done_skip(conn);
                    auto cid = duct_session_conn_id_by_handle(s, e->handle);
                    s_fire_send_done_raw(s, cfg, cid, duct_conn_tx_seq(conn)->done_reported,
                                         rc_no_memory);
                }
                s_fire_error(s, cfg, rc_again);
            }
        }
    }
    for (uint32_t i = 0u; i < resolved; ++i)
        if (pass->entries[i].send_done)
            s_conn_done_flush_handle(pass->entries[i].handle);
    if (need_kick && pass->kick_n < duct_async_cycle_quota)
        pass->kick_listeners[pass->kick_n++] = listener;
    else if (need_kick)
        duct_io_post_dgram_tx(listener); /* pending-kick set full: kick now, don't lose it */
    /* The callbacks above invoke close, attach, timer, and rx operations,
     * which post messages without committing to this batch. */
    assert(pass->n == 0u);
    }
kick:
    duct_do_if(!pass, return);
    for (uint32_t i = 0u; i < pass->kick_n; ++i)
        duct_io_post_dgram_tx(pass->kick_listeners[i]);
    pass->kick_n = 0u;
}

#if !DUCT_EVENTS_MODEL_IOCP
/** @brief Stage @p need bytes of one whole packed datagram, retrying the
 *  allocation once after a dgram-batch flush freed this pass's entries. */
static void *s_dgram_stage_or_flush(size_t need)
{
    auto staged = duct_at(duct_new(uint8_t, need));
    if (!staged) {
        s_worker_dgram_flush();
        staged = duct_at(duct_new(uint8_t, need));
    }
    return staged;
}
#endif

/** @brief Context for response commit helpers. */
typedef struct {
    duct_session_t         *s;
    duct_conn_id_t           out_conn;
    duct_stream_id_t         out_stream;
    duct_response_t        *out;
    duct_conn_t             *conn;
    duct_conn_handle_t       handle;
    bool                     is_replay;
    /** @brief Destination reservation or cleartext-ring region of the packet in
     *  dispatch, open across this commit.
     *  Nullptr from every caller but @ref s_inter_pkt. */
    redirect_t            *redirect;
} commit_ctx_t;

/** @brief Route a commit failure to @c s_commit_fail with @p ctx's saved identity. */
static duct_commit_rc_t
s_commit_ctx_fail(const commit_ctx_t *ctx, duct_result_t err, duct_commit_rc_t crc)
{
    return s_commit_fail(ctx->s, duct_proto_cfg_of(ctx->s->proto), ctx->out_conn, ctx->conn, ctx->out,
                         err, crc, ctx->is_replay);
}

/** @brief Advance @c tx_done->seq inline and flush frontier for non-ring paths. */
static void
s_conn_done_inline_settle(const commit_ctx_t *ctx)
{
    if (!duct_has(ctx->out->flags, fl_send_done))
        return;
    duct_atomic_fetch(add, &duct_conn_tx_done(ctx->conn)->seq,
                      s_tx_done_take_all(ctx->conn), relaxed);
    s_conn_done_flush(ctx->s, ctx->out_conn, ctx->conn);
}

/** @brief Publish a successful stage; drain-completion frontier fires when io drains it. */
static duct_commit_rc_t
s_commit_ctx_ok(const commit_ctx_t *ctx)
{
    duct_olb_tx_publish(duct_conn_tx_olb(ctx->conn));
    duct_io_post_tx_drain(&ctx->handle);
    return commit_ok;
}

/** @brief Map an OLB stage result to a commit outcome.
 *  Routes pack failures uniformly; @c olb_tx_full maps to retryable @c rc_again
 *  while other failures map to terminal @c rc_invalid_arg.
 */
static duct_commit_rc_t
s_commit_stage_result(const commit_ctx_t *ctx, duct_olb_tx_result_t st)
{
    switch (st) {
    case olb_tx_ok:   return s_commit_ctx_ok(ctx);
    case olb_tx_full: return s_commit_ctx_fail(ctx, rc_again, commit_internal);
    default:          return s_commit_ctx_fail(ctx, rc_invalid_arg, commit_invalid);
    }
}

/** @brief Commit an @c x_inter response to device memory or host queue.
 *  Transports without write callbacks reject commits with @c commit_invalid.
 *  The device's @c write_commit answers @c rc_ok for a packet taken and
 *  @c rc_closed to close the leg; @c rc_drop and other answers fail with
 *  @c commit_invalid.
 *
 *  A ring with no room and the host's own @c rc_again both park the response on the retry list. Nothing
 *  overtakes it there: a leg with no TX OLB keeps its ticket sequence in @c duct_conn_t::tx_seq, so a later
 *  commit on this conn waits its turn the same way an OLB leg's does.
 *
 *  A payload that is the whole reservation @c ctx->redirect already holds on this same leg, written whole, is
 *  sent from where it lies, and the reservation is marked consumed so the caller's release finds none. Every
 *  other payload, the head of the reservation included, is copied into a fresh one of its own size, and the
 *  untouched hold closes at that release.
 */
static duct_commit_rc_t
s_commit_inter(const commit_ctx_t *ctx)
{
    auto s = ctx->s; auto out = ctx->out;
    auto out_conn = ctx->out_conn;
    auto r = ctx->redirect;
    bool direct = r && r->span && r->conn_id == out_conn
               && out->payload.data == r->span && out->payload.size == r->len && r->len == r->cap;
    auto dev = duct_conn_device_ops(ctx->conn);
    if (dev) {
        /* A response routed to a read-only device is refused. */
        duct_do_if(!dev->write_reserve, return s_commit_ctx_fail(ctx, rc_invalid_arg, commit_invalid));
        size_t len = out->payload.size;
        void *buf;
        if (direct) {
            buf = r->span;
            r->span = nullptr;
        } else {
            buf = dev->write_reserve(dev->ctx, len);
            if (!buf)
                return s_commit_ctx_fail(ctx, rc_again, commit_internal);
            memcpy(buf, out->payload.data, len);
        }
        auto wrc = dev->write_commit(dev->ctx, buf, len);
        if (wrc == rc_closed) {
            duct_io_post_close_request(&ctx->handle, close_io_error);
            return s_commit_ctx_fail(ctx, rc_closed, commit_closed);
        }
        if (wrc != rc_ok)
            return s_commit_ctx_fail(ctx, wrc == rc_drop ? rc_drop : rc_invalid_arg, commit_invalid);
        s_conn_done_inline_settle(ctx);
        return commit_ok;
    }
    if (direct) {
        r->span = nullptr;
        duct_host_egress_publish(&r->host, out->payload.size);
        s_conn_done_inline_settle(ctx);
        return commit_ok;
    }
    if (!duct_host_egress_enabled()) {
        s_conn_done_inline_settle(ctx);
        return commit_ok;
    }
    auto stok = duct_session_handle_from_live(s);
    duct_result_t hrc;
    duct_span_t span;
    if (s_payload_classify(out->payload, out->flags, out->release,
                           out->release_arg, r, &span) == payload_ref) {
        hrc = duct_host_packet_out_span(&stok, out_conn, &span);
        if (hrc != rc_ok)
            duct_span_payload_drop(&span);
    } else
        hrc = duct_host_packet_out(&stok, out_conn, out->payload);
    if (hrc == rc_again)
        return s_commit_ctx_fail(ctx, rc_again, commit_internal);
    if (hrc != rc_ok)
        return s_commit_ctx_fail(ctx, rc_invalid_arg, commit_invalid);
    s_conn_done_inline_settle(ctx);
    return commit_ok;
}

static duct_olb_tx_result_t
s_dgram_vmq_stage_copy(duct_conn_t *conn, duct_session_t *s, const duct_frame_t *wf,
                       duct_wire_codec_t *codec, size_t need, duct_span_t *out_span)
{
    duct_auto_del auto copy = duct_at(duct_new(uint8_t, need));
    duct_do_if(!copy, return olb_tx_full);
    auto view = (duct_vmq_tx_view_t){ .data = copy, .stage = 0u, .capacity = need };
    auto tx_stage = (duct_wire_tx_t){ .kind = wire_tx_vmq_view, .vmq_view = view };
    auto prc = s_wire_pack_into(conn->wire, s, wf, &tx_stage, codec);
    if (prc != olb_tx_ok)
        return prc;
    *out_span = duct_span_of_ptr(duct_move(copy), 0u, (uint32_t)tx_stage.vmq_view.stage);
    return olb_tx_ok;
}

/** @brief Commit an @c x_udp_shared response using listener-configured TX dispatch.
 *  For reactive backends without async outbox, queues entries into the worker
 *  batch array for transmission by @ref s_worker_dgram_flush. On IOCP or
 *  async-outbox backends, reserves slots in the listener @c dgram_tx_outbox.
 */
static duct_commit_rc_t
s_commit_dgram_shared(const commit_ctx_t *ctx)
{
    auto s = ctx->s; auto out = ctx->out;
    auto conn = ctx->conn;
    auto out_stream = ctx->out_stream;
    auto dctx = duct_conn_dgram_ctx(conn);
    auto listener = dctx->listener;
#if !DUCT_EVENTS_MODEL_IOCP
    if (!duct_io_dgram_shared_needs_lane_tx(listener)) {
        if (s_this_worker->dgram_parked)
            return s_commit_ctx_fail(ctx, rc_again, commit_internal);
        auto pass = s_this_worker->dgram_pass;
        /* duct_dgram_batch_wait_ns bounds how long the batch's first entry
         * waits, measured from its enqueue timestamp. */
        uint64_t now = duct_ticks_mono_ns();
        bool no_room = pass->n >= duct_async_cycle_quota
                     || (pass->listener && pass->listener != listener)
                     || (pass->n && now - pass->first_ns >= duct_dgram_batch_wait_ns);
        if (no_room) {
            s_worker_dgram_flush();
            duct_do_if(!s->proto || duct_conn_phase(conn) >= conn_quiesced,
                       return s_commit_ctx_fail(ctx, rc_closed, commit_closed));
        }
        size_t need = 0u;
        duct_do_if(!s_tx_wire_need(conn, out->payload.size, &need),
                   return s_commit_ctx_fail(ctx, rc_invalid_arg, commit_invalid));
        auto codec = conn->wire && conn->wire->unseal ? s_tls_codec(conn) : nullptr;
        duct_frame_t frame = {
            .stream_id = out_stream, .payload = out->payload, .flags = out->frame_flags,
        };

        duct_worker_dgram_batch_entry_t *entry;
        /* fl_wire_gather is the wire declaring it packs into a span pair, so
         * on_pack writes its header straight into the entry and the payload
         * rides the entry's span where its author built it — §2.4's
         * { hdr[16], duct_span_t }: the recognized substrates pin, sealed
         * wires and foreign or sub-threshold payloads materialize (the
         * sealed ciphertext does not exist before staging — §2.1's
         * encrypt-destination class — and a gather target carries no
         * encrypt destination). */
        bool gathers = duct_has(conn->wire->flags, fl_wire_gather) && !codec;
        if (gathers) {
            entry = &pass->entries[pass->n];
            duct_view_u8 bufs[2] = { { .data = entry->hdr } };
            auto stage = (duct_wire_tx_t){ .kind = wire_tx_gather, .gather = bufs };
            auto prc = s_wire_pack_into(conn->wire, s, &frame, &stage, codec);
            if (prc != olb_tx_ok)
                return s_commit_stage_result(ctx, prc);
            entry->hdr_len = (uint8_t)bufs[0].size;
            duct_span_t span;
            if (!s_dgram_span_take(out, ctx->redirect, &span))
                return s_commit_ctx_fail(ctx, rc_again, commit_internal);
            duct_span_meta_set(&span, entry->hdr_len, false);
            entry->span = span;
        } else {
            duct_auto_del auto staged = s_dgram_stage_or_flush(need);
            duct_do_if(!staged, return s_commit_ctx_fail(ctx, rc_again, commit_internal));
            duct_do_if(!s->proto || duct_conn_phase(conn) >= conn_quiesced || !conn->wire,
                       return s_commit_ctx_fail(ctx, rc_closed, commit_closed));
            codec = conn->wire->unseal ? s_tls_codec(conn) : nullptr;
            auto view = (duct_vmq_tx_view_t){ .data = staged, .stage = 0u, .capacity = need };
            auto stage = (duct_wire_tx_t){ .kind = wire_tx_vmq_view, .vmq_view = view };
            auto prc = s_wire_pack_into(conn->wire, s, &frame, &stage, codec);
            if (prc != olb_tx_ok)
                return s_commit_stage_result(ctx, prc);
            entry = &pass->entries[pass->n];
            entry->hdr_len = 0u;
            entry->span = duct_span_of_ptr(duct_move(staged), 0u, (uint32_t)stage.vmq_view.stage);
        }
        duct_conn_lane_fence_view(duct_span_body(&entry->span));
        pass->listener = listener;
        /* Each branch takes its slot past its own last chance to flush --
         * nothing reaches the pass from on_pack, while s_dgram_stage_or_flush
         * empties it and renumbers from zero on an exhausted allocation. */
        assert(entry == &pass->entries[pass->n]);
        entry->handle = ctx->handle;
        entry->peer = dctx->peer;
        entry->local = dctx->local;
        entry->send_done = duct_has(out->flags, fl_send_done);
        if (!pass->n)
            pass->first_ns = now;
        ++pass->n;
        return commit_ok;
    }
#endif
    /* Session 1-in-flight fairness gate on async outbox listeners: while an unsettled
     * entry is still out, hold subsequent records in the session's own retry queue
     * instead of occupying shared worker lanes. */
    if (!s_dgram_tx_gate_open(s))
        return s_commit_ctx_fail(ctx, rc_again, commit_internal);

    size_t need = 0u;
    duct_do_if(!s_tx_wire_need(conn, out->payload.size, &need),
               return s_commit_ctx_fail(ctx, rc_invalid_arg, commit_invalid));
    auto codec = conn->wire && conn->wire->unseal ? s_tls_codec(conn) : nullptr;
    duct_frame_t frame = {
        .stream_id = out_stream, .payload = out->payload, .flags = out->frame_flags,
    };
    /* Pre-arm ahead of reserve; post-publish kick remains the race backstop. */
    duct_io_post_dgram_tx(listener);
    dgram_out_t dout;
    duct_vmq_push_rc_t push_rc;
    if (!s_dgram_out_open(listener, &dctx->peer, &dctx->local, &dout, &push_rc)) {
        duct_rtstat_obj_inc(s_this_worker, rtstats.dgram_shared_tx_drop, 1);
        return push_rc == vmq_push_too_large
             ? s_commit_ctx_fail(ctx, rc_invalid_arg, commit_invalid)
             : s_commit_ctx_fail(ctx, rc_again, commit_internal);
    }
    uint8_t hdr[wire_tx_hdr_max] = {};
    duct_span_t span;
    if (duct_has(conn->wire->flags, fl_wire_gather) && !codec) {
        duct_view_u8 bufs[2] = { { .data = hdr } };
        auto tx_stage = (duct_wire_tx_t){ .kind = wire_tx_gather, .gather = bufs };
        auto prc = s_wire_pack_into(conn->wire, s, &frame, &tx_stage, nullptr);
        if (prc != olb_tx_ok)
            return s_commit_stage_result(ctx, prc);
        duct_do_if(!s_dgram_span_take(out, ctx->redirect, &span),
                   return s_commit_ctx_fail(ctx, rc_again, commit_internal));
        duct_span_meta_set(&span, (uint32_t)bufs[0].size, false);
    } else {
        auto prc = s_dgram_vmq_stage_copy(conn, s, &frame, codec, need, &span);
        if (prc != olb_tx_ok)
            return s_commit_stage_result(ctx, prc);
    }
    duct_conn_lane_fence_view(duct_span_body(&span));
    uint32_t dd = duct_has(out->flags, fl_send_done) ? s_tx_done_take_delta(conn) : 0u;
    if (dd)
        duct_span_done_set(&span, dd);
    dout.entry->handle = ctx->handle.word;
    s_dgram_out_desc(&dout, hdr, &span);
    s_dgram_tx_gate_arm(s);
    duct_rtstat_obj_inc(s_this_worker, rtstats.dgram_lane_staged, 1);
    s_dgram_out_publish(&dout);
    duct_io_post_dgram_tx(listener);
    return commit_ok;
}

/** @brief Send @p w's train from its ring, or hand it to io.
 *  While io has nothing published on the ring, the worker sends the staged
 *  records itself — gathering their spans straight from the sources — and
 *  publishes only what the socket refused: an @c x_udp_peer train in
 *  segmented or batched calls, an @c x_tcp one as one write, and that only
 *  while @ref duct_io_parked reports its io thread parked. Otherwise the
 *  records are published for io's drain. A leg gone or fenced for close
 *  drops the train, its records completing with their unpins. */
static void s_tx_train_flush(duct_worker_t *w)
{
    auto t = &w->tx_train;
    if (!t->frames)
        return;
    t->frames = 0u;
    auto conn = duct_conn_by_handle(t->conn);
    auto tx = conn ? duct_conn_tx_olb(conn) : nullptr;
    if (!tx || duct_conn_phase(conn) >= conn_quiesced)
        return; /* the close paths' purge drops the train's records */
    if (!duct_olb_tx_published(tx) && (conn->xport_type != x_tcp || duct_io_parked(conn))) {
        size_t sent = 0u;
        duct_result_t rc;
        if (conn->xport_type == x_tcp) {
            duct_view_u8 iov[2u * duct_dgram_tx_batch];
            unsigned n = duct_olb_tx_peek_staged_iov(tx, duct_dgram_tx_batch, iov);
            rc = n && duct_io_stream_send_fast(conn, iov, n, &sent) ? rc_ok : rc_again;
        } else {
            duct_x_gso_tally_t tally = {};
            rc = duct_io_udp_peer_send_staged(conn, &sent, &tally);
            duct_rtstat_obj_inc(w, rtstats.dgram_tx_gso_writes, tally.writes);
            duct_rtstat_obj_inc(w, rtstats.dgram_tx_gso_dgrams, tally.dgrams);
        }
        if (rc == rc_ok) {
            duct_olb_tx_sent_staged(tx);
            s_conn_done_flush_handle(t->conn);
            return;
        }
        if (sent) {
            duct_olb_tx_advance_worker(tx, sent);
            s_conn_done_flush_handle(t->conn);
        }
    }
    duct_olb_tx_publish(tx);
    duct_io_post_tx_drain(&t->conn);
}

/** @brief Flush this worker's train when it is bound for @p conn. */
static void s_tx_train_flush_for(duct_conn_handle_t conn)
{
    auto w = s_this_worker;
    if (w && w->tx_train.frames && w->tx_train.conn.word == conn.word)
        s_tx_train_flush(w);
}

#if !DUCT_EVENTS_MODEL_IOCP
/** @brief Put @p ctx's commit on this worker's train, opening one for its leg
 *  where none is.
 *  A train bound for another leg is flushed first. False off a worker thread,
 *  and while io holds queued records or a write-armed socket on the leg: a
 *  direct send starts only where io has nothing left to drain, so that commit
 *  stages and publishes behind them. */
static bool s_tx_train_board(const commit_ctx_t *ctx)
{
    auto w = s_this_worker;
    if (!w)
        return false;
    auto t = &w->tx_train;
    if (t->frames && t->conn.word == ctx->handle.word)
        return true;
    s_tx_train_flush(w);
    auto conn = ctx->conn;
    if (duct_has(duct_conn_state(conn), fl_conn_hopping)
        || duct_olb_tx_published(duct_conn_tx_olb(conn))
        || duct_olb_tx_write_armed(duct_conn_tx_olb(conn)))
        return false;
    t->conn = ctx->handle;
    t->first_ns = duct_ticks_mono_ns();
    return true;
}

/** @brief Stage @p frame onto this worker's open train and flush the train once
 *  it is due.
 *  The train goes out once no frame of the dispatch in flight follows, at
 *  @c duct_dgram_tx_batch frames, or once @c duct_dgram_batch_wait_ns has
 *  passed since it opened, so a lone frame leaves at once; both limits bound an
 *  @c x_tcp train too. A full ring behind a loaded train sends the train, then
 *  stages @p frame again and publishes it.
 */
static duct_commit_rc_t s_commit_train(const commit_ctx_t *ctx, const duct_frame_t *frame)
{
    auto w = s_this_worker;
    auto t = &w->tx_train;
    auto st = s_tx_stage_frame(ctx->conn, ctx->s, frame, ctx->out, ctx->redirect);
    if (st == olb_tx_full && t->frames) {
        s_tx_train_flush(w);
        duct_do_if(!ctx->s->proto || duct_conn_phase(ctx->conn) >= conn_quiesced,
                   return s_commit_ctx_fail(ctx, rc_closed, commit_closed));
        return s_commit_stage_result(ctx, s_tx_stage_frame(ctx->conn, ctx->s, frame, ctx->out, ctx->redirect));
    }
    if (st != olb_tx_ok)
        return s_commit_stage_result(ctx, st);
    if (++t->frames >= duct_dgram_tx_batch || !t->more
        || duct_ticks_mono_ns() - t->first_ns >= duct_dgram_batch_wait_ns) {
        duct_rtstat_obj_inc(w, rtstats.tx_train_flush_full, t->frames >= duct_dgram_tx_batch);
        duct_rtstat_obj_inc(w, rtstats.tx_train_flush_end,
                            t->frames < duct_dgram_tx_batch && !t->more);
        duct_rtstat_obj_inc(w, rtstats.tx_train_flush_wait,
                            t->frames < duct_dgram_tx_batch && t->more);
        s_tx_train_flush(w);
    }
    return commit_ok;
}
#endif

/** @brief Commit an @c x_udp_peer response onto this worker's train, or stage
 *  and publish it. */
static duct_commit_rc_t
s_commit_udp_peer(const commit_ctx_t *ctx)
{
    auto conn = ctx->conn;
    if (!duct_conn_tx_olb(conn))
        return s_commit_ctx_fail(ctx, rc_closed, commit_closed);
    duct_frame_t wire_frame = {
        .stream_id = ctx->out_stream, .payload = ctx->out->payload,
        .flags = ctx->out->frame_flags,
    };
#if !DUCT_EVENTS_MODEL_IOCP
    if (s_tx_train_board(ctx))
        return s_commit_train(ctx, &wire_frame);
#endif
    return s_commit_stage_result(ctx, s_tx_stage_frame(conn, ctx->s, &wire_frame, ctx->out, ctx->redirect));
}

/** @brief Commit an @c x_tcp, @c x_raw or @c x_local response, trying one
 *  direct send whenever the TX ring was idle before staging.
 *
 *  An idle ring — nothing queued ahead of io — makes an immediate send
 *  safe: @c write and @c send can fall short, so this path runs only with
 *  nothing else ahead of these bytes. The stage is the descriptor the wire
 *  built either way, and the direct attempt gathers its spans straight
 *  from the sources (§2's one commit: the old gather fork is gone); what
 *  the socket refused stays staged and publishes for io's stepper. An
 *  @c x_tcp frame behind a busy ring boards this worker's train instead,
 *  @ref s_commit_train; only one the train turns away takes the send here.
 */
static duct_commit_rc_t
s_commit_stream(const commit_ctx_t *ctx)
{
    auto s = ctx->s; auto out = ctx->out; auto conn = ctx->conn;
    auto out_stream = ctx->out_stream;
    if (!duct_conn_tx_olb(conn))
        return s_commit_ctx_fail(ctx, rc_closed, commit_closed);
    duct_frame_t wire_frame = {
        .stream_id = out_stream, .payload = out->payload, .flags = out->frame_flags,
    };
#if !DUCT_EVENTS_MODEL_IOCP
    bool olb_was_idle = !duct_olb_tx_published(duct_conn_tx_olb(conn));
    if (olb_was_idle && conn->xport_type == x_tcp && s_tx_train_board(ctx))
        return s_commit_train(ctx, &wire_frame);
#endif
    auto st = s_tx_stage_frame(conn, s, &wire_frame, out, ctx->redirect);
    if (st != olb_tx_ok)
        return s_commit_stage_result(ctx, st);
#if !DUCT_EVENTS_MODEL_IOCP
    if (olb_was_idle) {
        auto tx = duct_conn_tx_olb(conn);
        duct_view_u8 iov[2u * duct_dgram_tx_batch];
        unsigned n = duct_olb_tx_peek_staged_iov(tx, duct_dgram_tx_batch, iov);
        size_t written = 0u;
        if (n && duct_io_stream_send_fast(conn, iov, n, &written)) {
            /* Every byte reached the kernel -- nothing to publish, the
             * records completing here with their unpins. */
            duct_olb_tx_sent_staged(tx);
            s_conn_done_flush(s, ctx->out_conn, conn);
            return commit_ok;
        }
        if (written > 0u) {
            duct_olb_tx_advance_worker(tx, written);
            s_conn_done_flush(s, ctx->out_conn, conn);
        }
    }
#endif
    return s_commit_ctx_ok(ctx);
}

/** @brief Write @p w's open train to its leg as one segmented write, then return
 *  every reference its spans hold.
 *  A leg gone or fenced for close drops the train unwritten; a write the fd
 *  refuses counts in @c vnet_tx_drop. */
static void s_vnet_train_flush(duct_worker_t *w)
{
    auto t = w->vnet_train;
    unsigned segs = t->gro.segs;
    if (!segs)
        return;
    uint64_t dp = t->done_pending;
    t->done_pending = 0u;
    auto conn = duct_conn_by_handle(t->conn);
    uint8_t vh[duct_vnet_hdr_max];
    duct_vnet_gro_finish(&t->gro, vh);
    if (conn && duct_conn_phase(conn) < conn_quiesced) {
        t->gro.bufs[0] = (duct_view_u8)(duct_view_u8){ .size = conn->vnet_hdr_len, .data = vh };
        size_t written = 0u;
        if (!duct_io_stream_send_fast(conn, t->gro.bufs, duct_vnet_gro_front + t->gro.nspans,
                                      &written) && !written)
            duct_rtstat_obj_inc(w, rtstats.vnet_tx_drop, 1);
        else if (segs > 1u) {
            duct_rtstat_obj_inc(w, rtstats.vnet_tx_gro_writes, 1);
            duct_rtstat_obj_inc(w, rtstats.vnet_tx_gro_pkts, segs);
        } else
            duct_rtstat_obj_inc(w, rtstats.vnet_tx_gro_single, 1);
        if (dp) {
            duct_atomic_fetch(add, &duct_conn_tx_done(conn)->seq, dp, relaxed);
            s_conn_done_flush_handle(t->conn);
        }
    }
    for (unsigned i = 0u; i < t->gro.nspans; ++i)
        duct_del(t->blocks[i]);
}

/** @brief Flush this worker's train when it is bound for @p conn. */
static void s_vnet_train_flush_for(duct_conn_handle_t conn)
{
    auto w = s_this_worker;
    auto t = w ? w->vnet_train : nullptr;
    if (t && t->gro.segs && t->conn.word == conn.word)
        s_vnet_train_flush(w);
}

void duct_worker_conn_train_flush(const duct_conn_handle_t *conn)
{
    s_tx_train_flush_for(*conn);
    s_vnet_train_flush_for(*conn);
}

#if !DUCT_EVENTS_MODEL_IOCP
/** @brief Offer packet @p pkt, bound for @p conn, to this worker's train.
 *  @p mss is a GSO record's segment size, 0 for a plain packet. A UDP datagram
 *  joins only where @p conn carries @c fl_conn_vnet_uso.
 *  A payload inside @p redirect's region stays where it lies, the train taking a
 *  reference on the region; any other is copied into a region of its own before
 *  this returns. A copy the ring has no room for writes the train at once, this
 *  payload in it.
 *  @return true once the train holds it; false hands it back, this worker's
 *          train already written. */
static bool s_vnet_train_take(duct_conn_t *conn, duct_view_u8 pkt, size_t mss,
                              const redirect_t *redirect, duct_send_flags_t send_flags)
{
    auto w = s_this_worker;
    if (!w)
        return false;
    auto t = w->vnet_train;
    auto h = duct_conn_handle_get(conn);
    if (t->gro.segs && t->conn.word != h.word)
        s_vnet_train_flush(w);
    auto merge = duct_has(duct_conn_state(conn), fl_conn_vnet_uso) ? vnet_merge_tcp_udp
                                                                    : vnet_merge_tcp;
    for (;;) {
        auto rc = duct_vnet_gro_offer(&t->gro, pkt.size, (const uint8_t *)pkt.data, mss, merge);
        if (rc == vnet_gro_flush_first) {
            s_vnet_train_flush(w);
            continue;
        }
        if (rc == vnet_gro_alone) {
            s_vnet_train_flush(w);
            return false;
        }
        t->conn = h;
        if (duct_has(send_flags, fl_send_done))
            t->done_pending += s_tx_done_take_all(conn);
        unsigned k = t->gro.nspans - 1u;
        auto span = &t->gro.bufs[duct_vnet_gro_front + k];
        auto at = (const char *)span->data;
        auto home = redirect ? (const char *)redirect->ct : nullptr;
        void *block = home && at >= home && at + span->size <= home + redirect->cap
                    ? duct_try_share(redirect->ct)
                    : nullptr;
        if (!block) {
            auto copy = duct_at(duct_new(uint8_t, span->size));
            if (!copy) {
                t->blocks[k] = nullptr;
                s_vnet_train_flush(w);
                return true;
            }
            memcpy(copy, span->data, span->size);
            span->data = copy;
            block = copy;
        }
        t->blocks[k] = block;
        if (rc == vnet_gro_taken_last)
            s_vnet_train_flush(w);
        return true;
    }
}
#endif

/** @brief Commit a response on a packet-fd leg, reaching the device ahead of
 *  the ring where there is nothing queued.
 *
 *  The stage is the descriptor either way — its inline header carrying the
 *  record's virtio header on a vnet leg, its GSO prefix built at the stage —
 *  and an idle ring's direct send gathers the staged records' spans straight
 *  from the sources. A write that moved anything counts as sent: a packet fd
 *  takes a datagram whole, leaving no remainder to resume, and staging the
 *  frame again puts the packet's head on the wire a second time.
 *
 *  On a vnet leg a packet goes to this worker's train first, a GSO record as
 *  the packet past its segment size, which no device reads, and the direct
 *  send and the stage below both flush that train before they touch the conn,
 *  which keeps the leg's packets in order. A GSO record's header is built
 *  before either path, so one no segmentation takes fails with
 *  @c rc_invalid_arg, and the direct send posts its packet under that header.
 */
static duct_commit_rc_t
s_commit_packet_fd(const commit_ctx_t *ctx)
{
    auto conn = ctx->conn;
    if (!duct_conn_tx_olb(conn))
        return s_commit_ctx_fail(ctx, rc_closed, commit_closed);
    duct_frame_t wire_frame = {
        .stream_id = ctx->out_stream,
        .payload = ctx->out->payload,
        .flags = ctx->out->frame_flags,
    };
    duct_view_u8 pkt = wire_frame.payload;
    /* Only a transparent record wire without framing flags carries raw IP packets
     * for the GRO train; sealed or header-framing wires must go through s_tx_stage_frame. */
    bool vnet_raw = conn->vnet_hdr_len
                 && (!conn->wire || (!conn->wire->unseal
                                     && duct_wire_records(conn->wire)
                                     && !duct_has(conn->wire->flags, fl_wire_frame_flags)));
    bool gso = vnet_raw && duct_has(wire_frame.flags, fl_frame_gso);
    uint8_t vh[duct_vnet_hdr_max];
    size_t mss = gso ? duct_vnet_gso_open(&pkt, vh) : 0u;
    bool bad = gso && (!mss || (duct_vnet_gso_is_udp(vh) && !duct_has(duct_conn_state(conn), fl_conn_vnet_uso)));
    duct_do_if(bad, return s_commit_ctx_fail(ctx, rc_invalid_arg, commit_invalid));
#if !DUCT_EVENTS_MODEL_IOCP
    bool idle = !duct_olb_tx_published(duct_conn_tx_olb(conn));
    if (idle && vnet_raw
        && s_vnet_train_take(conn, pkt, mss, ctx->redirect,
                             ctx->out->flags)) {
        return commit_ok;
    }
    s_vnet_train_flush_for(ctx->handle);
    duct_do_if(!ctx->s->proto || duct_conn_phase(conn) >= conn_quiesced,
               return s_commit_ctx_fail(ctx, rc_closed, commit_closed));
    if (idle) {
        auto st = s_tx_stage_frame(conn, ctx->s, &wire_frame, ctx->out, ctx->redirect);
        if (st != olb_tx_ok)
            return s_commit_stage_result(ctx, st);
        auto tx = duct_conn_tx_olb(conn);
        duct_view_u8 iov[2u * duct_dgram_tx_batch];
        unsigned n = duct_olb_tx_peek_staged_iov(tx, duct_dgram_tx_batch, iov);
        size_t written = 0u;
        if (n && duct_io_stream_send_fast(conn, iov, n, &written)) {
            duct_olb_tx_sent_staged(tx);
            s_conn_done_flush(ctx->s, ctx->out_conn, conn);
            return commit_ok;
        }
        if (written > 0u) {
            /* A packet fd takes a datagram whole: no remainder to resume. */
            duct_olb_tx_sent_staged(tx);
            s_conn_done_flush(ctx->s, ctx->out_conn, conn);
            return commit_ok;
        }
        return s_commit_ctx_ok(ctx);
    }
#endif
    s_vnet_train_flush_for(ctx->handle);
    return s_commit_stage_result(ctx, s_tx_stage_frame(conn, ctx->s, &wire_frame, ctx->out, ctx->redirect));
}

/** @brief Commit a response for any xport without its own s_commit_* case.
 *  Plain stage-then-publish through @ref s_tx_stage_frame.
 */
static duct_commit_rc_t
s_commit_generic(const commit_ctx_t *ctx)
{
    auto conn = ctx->conn;
    if (!duct_conn_tx_olb(conn))
        return s_commit_ctx_fail(ctx, rc_closed, commit_closed);
    duct_frame_t wire_frame = {
        .stream_id = ctx->out_stream,
        .payload = ctx->out->payload,
        .flags = ctx->out->frame_flags,
    };
    return s_commit_stage_result(ctx, s_tx_stage_frame(conn, ctx->s, &wire_frame, ctx->out, ctx->redirect));
}

/** @brief Validate and dispatch one response commit to its xport's own
 *  s_commit_* handler.
 *  @p is_replay marks @ref s_response_retry's replay of a parked
 *  retry_emit/retry_frame node -- s_commit_fail's on_error suppression
 *  reads it, since the node's owner already heard about this same
 *  commit_internal condition on the attempt that first saved it.
 *  @ref s_response_put passes false for every fresh response, a server push
 *  taken inside this very commit included. @p ticket is a fresh one from
 *  @ref s_response_put or the node's own from @ref s_response_retry.
 *
 *  @p redirect carries open destination reservations or cleartext regions
 *  from @ref s_inter_pkt, caching pre-resolved routes. Nullptr for other
 *  callers.
 *
 *  A @c commit_ok for a payload counts in the addressed leg's tx tally, after
 *  the callbacks its xport's commit fired.
 */
static duct_commit_rc_t s_commit_response(duct_session_t *s,
                                          duct_conn_id_t in_conn,
                                          duct_stream_id_t in_stream,
                                          duct_response_t *out,
                                          uint32_t *ticket, bool is_replay,
                                          redirect_t *redirect)
{
    duct_do_if(!s->proto, return commit_closed);
    duct_commit_rc_t rc = commit_ok;
    /* Early declare: assigned once resolved below, read at cleanup's own
     * ticket bookkeeping -- several earlier guards goto cleanup before that
     * resolution runs. */
    duct_conn_t *conn = nullptr;
    tx_seq_ref_t seq = {};
    auto cfg = duct_proto_cfg_of(s->proto);
    /* route() runs only when a field is `same`, seeing the inbound frame's
     * own in_conn/in_stream; its output overwrites only the `same` field(s)
     * -- an explicit author value stays. */
    duct_conn_id_t out_conn = out->conn_id;
    duct_stream_id_t out_stream = out->stream_id;
    /* Author's raw stream_id before route resolution: a server-push claim
     * fires only on an explicit non-zero, non-same override — a route-resolved
     * target is not an author push and must not trigger on_stream_open. */
    duct_stream_id_t out_stream_pre = out_stream;
    if (out_conn == duct_conn_id_same || out_stream == duct_stream_id_same) {
        duct_conn_id_t   rconn = in_conn;
        duct_stream_id_t rstream = in_stream;
        if (redirect && redirect->span) {
            rconn = redirect->conn_id;
            rstream = redirect->stream_id;
        } else if (cfg->route)
            cfg->route(in_conn, in_stream, s->proto_state, &rconn, &rstream);
        if (out_conn == duct_conn_id_same)   out_conn = rconn;
        if (out_stream == duct_stream_id_same) out_stream = rstream;
    }
    out->conn_id   = out_conn;
    out->stream_id = out_stream;
    commit_ctx_t ctx = {
        .s = s, .out_conn = out_conn, .out_stream = out_stream,
        .out = out, .is_replay = is_replay,
        .redirect = redirect,
    };
    /* Server push: an explicit non-zero override on an unclaimed stream
     * claims it and fires on_stream_open, whose response goes through
     * s_response_put ahead of this one's payload. Its code stays out of this
     * call's: morphing commit_ok into commit_internal here lets the caller
     * re-consume — a retry-save use-after-free — or double-release an
     * already-published payload; the push reports its own failure. */
    if (duct_has(cfg->flags, fl_proto_multiplexed)
        && out_stream_pre != 0u && out_stream_pre != duct_stream_id_same
        && duct_has(s->flags, fl_session_multiplexed)
        && !duct_session_stream_slot(s, out_stream))
    {
        duct_response_t open_out = {};
        duct_stream_admit_t admit;
        if (duct_session_stream_claim(s, out_stream, &open_out, &admit)) {
            if (cfg->on_stream_open)
                duct_discard s_response_put(s, &open_out, out_conn, out_stream, fl_frame_none,
                                            nullptr, nullptr);
        } else
            s_fire_error(s, cfg, admit == stream_admit_full ? rc_again : rc_invalid_arg);
    }
    if (out->payload.size == 0u) {
        if (duct_has(out->flags, fl_send_done)) {
            auto c = out_conn < duct_session_max_legs
                   ? duct_conn_by_handle(duct_session_conn_at(s, out_conn)) : nullptr;
            duct_do_if(!c,
                       s_fire_send_done_raw(s, cfg, out_conn, 0u,
                                            out_conn < duct_session_max_legs ? rc_closed : rc_invalid_arg);
                       goto cleanup);
            auto txq = duct_conn_tx_seq(c);
            txq->done_posted += 1u;
            txq->done_ctl += 1u;
            s_conn_done_flush(s, out_conn, c);
        }
        goto cleanup;
    }
    size_t eff_max = s_admit_eff_max(cfg);
    duct_do_if(eff_max != 0u && out->payload.size > eff_max,
        rc = s_commit_ctx_fail(&ctx, rc_invalid_arg, commit_invalid);
        goto cleanup;
    );
    duct_do_if(out_conn >= duct_session_max_legs,
        rc = s_commit_ctx_fail(&ctx, rc_invalid_arg, commit_invalid);
        goto cleanup;
    );
    auto handle = duct_session_conn_at(s, out_conn);
    conn = duct_conn_by_handle(handle);
    duct_do_if(!conn,
        rc = s_commit_ctx_fail(&ctx, rc_closed, commit_closed);
        goto cleanup;
    );
    ctx.conn = conn;
    ctx.handle = handle;
    /* A GSO record rides a vnet leg's record prefix or a wire's flags. Staged
     * raw on any other leg it reaches the peer as a malformed packet, so the
     * commit fails and stages nothing. */
    bool flags_ride = s_conn_carries_frame_flags(conn);
    bool gso_blind = duct_has(out->frame_flags, fl_frame_gso) && !flags_ride
                  && !conn->vnet_hdr_len;
    duct_do_if(gso_blind,
        rc = s_commit_ctx_fail(&ctx, rc_not_supported, commit_invalid);
        goto cleanup;
    );
    /* The payload still goes; only the flags have nowhere to ride. The first
     * attempt reports, a replay of the same response stays quiet. */
    if (duct_has(out->frame_flags, duct_or(fl_frame_fin, fl_frame_rst)) && !is_replay
        && !flags_ride)
        s_fire_error(s, cfg, rc_not_supported);
    /* Ticket: this conn's own request-order sequencer, kept in its TX OLB or,
     * for a leg without one, in duct_conn_t::tx_seq -- both park on
     * commit_internal, so both need the order. A replay passes its ticket
     * back in, a fresh caller gets the next one, and a mismatch means an
     * earlier response has not published yet -- order, not space, is
     * enforced. */
    seq = s_tx_seq_of(conn);
    if (seq.next && !s_tx_ticket_take(seq, ticket)) {
        rc = s_commit_ctx_fail(&ctx, rc_again, commit_internal);
        goto cleanup;
    }

    if (!s_engine_park_flush(conn)) {
        rc = s_commit_ctx_fail(&ctx, rc_again, commit_internal);
        goto cleanup;
    }

    bool posted_now = !is_replay && duct_has(out->flags, fl_send_done);
    if (posted_now)
        duct_conn_tx_seq(conn)->done_posted += 1u;

    switch (conn->xport_type) {
    case x_inter:
        rc = s_commit_inter(&ctx);
        break;
    case x_udp_shared:
        rc = s_commit_dgram_shared(&ctx);
        break;
    case x_udp_peer:
        rc = s_commit_udp_peer(&ctx);
        break;
    case x_tcp:
    case x_raw:
    case x_local:
        rc = s_commit_stream(&ctx);
        break;
    case x_raw_packet:
        rc = s_commit_packet_fd(&ctx);
        break;
    default:
        rc = s_commit_generic(&ctx);
        break;
    }
    if (rc != commit_ok) {
        if (posted_now)
            duct_conn_tx_seq(conn)->done_posted -= 1u;
    } else {
        auto tally = &duct_session_counters(s)[out_conn];
        tally->tx_frames += 1u;
        tally->tx_bytes += out->payload.size;
        s_rekey_on_send(conn);
    }

cleanup:
    /* Resolves the ticket taken at the gate above, exactly once, from
     * whichever exit got here. Skipped when rc is commit_internal. */
    if (seq.serve && rc != commit_internal)
        s_tx_ticket_resolve(seq);
    /* commit_internal is the one exception: ownership passes back to the
     * caller for a possible retry-save read before release -- releasing
     * here too double-releases, and reading after is a use-after-free.
     * Every other outcome releases unconditionally. A replay of a parked
     * frame answer may carry its conn block's own regional copy: the slot
     * returns there, the payload leaving holding nothing. */
    if (rc != commit_internal) {
        if (conn && s_retry_copy_is_regional(conn, out->payload.data)) {
            s_retry_copy_release(conn, out->payload.data, out->payload.size);
            out->payload = (duct_view_u8){};
            out->flags = duct_and(out->flags, duct_not(fl_send_owned));
            out->release = nullptr;
            out->release_arg = nullptr;
        } else {
            duct_response_release_owned(out);
        }
    }
    return rc;
}

/** @brief Log @p out's open_leg declaration when @p rc says the session refused
 *  it. */
static void s_leg_refused(const duct_response_t *out, duct_result_t rc)
{
    if (rc == rc_ok)
        return;
    auto leg = &out->control.open_leg;
    const char *what = leg->kind == leg_kind_inter ? "inter attach"
                     : leg->kind == leg_kind_join  ? "join dial" : "dial";
    const char *why = rc == rc_invalid_arg   ? "bad argument"
                    : rc == rc_invalid_order ? "slot taken, no live leg to take an io thread from, or no join key"
                    : rc == rc_no_memory     ? "out of memory" : "refused";
    duct_diag("%s%s%s at conn %u refused: %s", what, leg->connect_addr ? " " : "",
              leg->connect_addr ? leg->connect_addr : "", (unsigned)leg->conn_id, why);
}

/** @brief Apply @p out's open_leg, timer and rx, the control effects that wait
 *  on no payload.
 *  Runs once per response as it is taken, in the callback's own turn: open_leg's
 *  pointers and timer's id_out name author memory valid through that turn. */
static void s_ctl_apply_now(duct_session_t *s, const duct_response_t *out)
{
    auto w = s_this_worker;
    /* Open leg — leg_kind_accept is a declarative no-op here; leg_kind_inter
     * attaches now. Every effect this pass applies is best-effort and reports
     * nothing to the author: a declaration the session cannot honour is logged
     * by s_leg_refused and absorbed, the author having no move to make on it.
     * A dial already in flight is the exception, reaching on_error through
     * s_msg_exec_leg_error — that failure is the peer's, and retry or
     * fallback is the author's. */
    auto leg = &out->control.open_leg;
    duct_result_t rc = rc_ok;
    if (leg->kind == leg_kind_inter)
        rc = duct_conn_attach_inter(s, leg->conn_id);
    else if (leg->kind == leg_kind_connect || leg->kind == leg_kind_connect_dgram)
        rc = duct_conn_attach_connect(
            s, leg->conn_id, leg->connect_addr,
            leg->kind == leg_kind_connect_dgram ? x_udp_peer : x_tcp,
            leg->tx_prefix, leg->tcp_congestion, leg->egress_if, leg->leg_wire);
    else if (leg->kind == leg_kind_join) {
        uint8_t lead[duct_join_lead_size];
        rc = duct_join_lead(s, leg->conn_id, lead)
           ? duct_conn_attach_connect(
                 s, leg->conn_id, leg->connect_addr, x_tcp,
                 (duct_view_u8)(duct_view_u8){ .size = sizeof lead, .data = lead }, leg->tcp_congestion,
                 leg->egress_if, leg->leg_wire)
           : rc_invalid_order;
    }
    s_leg_refused(out, rc);
    /* A key names one timer of the session: its holder is cancelled and the
     * slot freed before anything starts, so a replaced timer never fires and a
     * zero delay_ms ends at the cancel. A new key takes a free slot; with none
     * free the start is refused. */
    auto tm = &out->control.timer;
    auto tk = duct_session_timer_keys(s);
    unsigned at = tm->key ? s_timer_key_find(tk, tm->key) : session_timer_keys;
    if (at < session_timer_keys) {
        duct_timer_cancel(&w->timers, tk[at].timer);
        tk[at] = (duct_session_timer_key_t){};
    } else if (tm->key)
        at = s_timer_key_find(tk, 0u);
    if (tm->delay_ms != 0u && tm->key && at == session_timer_keys)
        duct_diag("timer key %u refused: every key slot is live", (unsigned)tm->key);
    else if (tm->delay_ms != 0u) {
        uint64_t delay_us = 0u,
                 interval_us = 0u;
        bool of = duct_ckd_mul(&delay_us, tm->delay_ms, 1000u)
               || duct_ckd_mul(&interval_us, tm->interval_ms, 1000u);
        duct_timer_ctx_t ctx = { .session_tok = duct_session_handle_from_live(s).word,
                                 .token = tm->arg, .key = tm->key };
        duct_timer_handle_t h = of ? timer_handle_null
                                   : s_timer_arm(w, ctx, delay_us, interval_us, s_timer_fire,
                                                 nullptr);
        if (tm->id_out)
            *tm->id_out = h != timer_handle_null ? duct_timer_handle_id(h) : 0u;
        if (tm->key && h != timer_handle_null)
            tk[at] = (duct_session_timer_key_t){ .timer = h, .key = tm->key };
    }
    if (tm->cancel_id != 0u) {
        auto gone = duct_timer_make_handle(w->worker_id, 0u, tm->cancel_id);
        duct_timer_cancel(&w->timers, gone);
        for (unsigned i = 0u; i < session_timer_keys; ++i)
            if (tk[i].timer == gone)
                tk[i] = (duct_session_timer_key_t){};
    }
    /* RX pause/resume — per live leg. */
    if (out->control.rx != rx_op_none) {
        duct_conn_handle_t handle;
        duct_session_for_each_leg(s, i, handle) {
            auto conn = duct_conn_by_handle(handle);
            if (!conn)
                continue;
            /* The suspend bit lives on the rx header's ack line — this
             * worker's own line — for every leg, ring or lane. */
            if (out->control.rx == rx_op_pause)
                duct_atomic_store(&duct_conn_rx_hdr(conn)->suspended, 1u, relaxed);
            else {
                duct_atomic_store(&duct_conn_rx_hdr(conn)->suspended, 0u, relaxed);
                /* A reactive backend's readiness signal may not re-fire for
                 * data that arrived while suspended; post an rx_read so the
                 * io thread reads explicitly on resume. */
                duct_io_post_rx_read(&handle);
            }
        }
    }
}

/** @brief Apply @p out's stream_op and close_target, the control effects that
 *  follow its payload onto the wire. */
static void s_ctl_apply_after(duct_session_t *s, const duct_response_t *out)
{
    /* Stream fin/reset, staged ahead of the close below so a close that drains
     * carries the frame; the imperative calls also tear down the local stream
     * slot. */
    if (out->control.stream_op == stream_op_fin)
        duct_discard duct_stream_close(s, out->control.stream_op_conn_id,
                                       out->control.stream_op_stream_id);
    else if (out->control.stream_op == stream_op_reset)
        duct_discard duct_stream_reset(s, out->control.stream_op_conn_id,
                                       out->control.stream_op_stream_id,
                                       out->control.stream_op_error);
    /* Close intent, after the response is on the wire. */
    if (out->control.close_target == close_target_session)
        duct_session_close_walk(s, out->control.close_reason);
    else if (out->control.close_target == close_target_conn)
        duct_discard duct_conn_close(s, out->control.close_conn_id, out->control.close_reason);
}

/** @brief Apply what follows a response's staged payload: its stream_op and
 *  close, and the close of inbound stream @p stream_id where @p flags carry a
 *  FIN or RST. */
static void s_response_settle(duct_session_t *s, const duct_response_t *out,
                              duct_stream_id_t stream_id, duct_frame_flags_t flags)
{
    s_ctl_apply_after(s, out);
    s_stream_close_on_flags(s, stream_id, flags);
}

/** @brief Take a response of control alone, on_error's or on_send_done's, both
 *  halves at once. */
static void s_response_take_control(duct_session_t *s, const duct_response_t *out)
{
    s_ctl_apply_now(s, out);
    s_ctl_apply_after(s, out);
}

/** @brief Test whether any TX retry node of @p s's responses sits parked on
 *  this worker's retry list.
 *  The protocol switch's retry gate: a parked emit by its handler context,
 *  a conn-owned class by a leg of @p s; a switch recorded while any stands
 *  waits at @c switch_parked_tx.
 */
bool duct_worker_session_tx_parked(const duct_session_t *s)
{
    auto w = s_this_worker;
    duct_do_if(!w, return false);
    for (auto n = w->retry_head; n; n = n->next) {
        duct_conn_handle_t leg;
        switch (n->kind) {
        case retry_emit:
            if (n->emit.hctx && n->emit.hctx->s == s)
                return true;
            continue;
        case retry_frame:
        case retry_engine:
        case retry_fin:
        case retry_close:
            leg = n->handle;
            break;
        case retry_timer:
        case retry_dgram_tx:
            continue;
        }
        if (duct_session_conn_id_by_handle(s, leg) < duct_session_max_legs)
            return true;
    }
    return false;
}

/** @brief Apply @p s's pending protocol switch once no response of it waits
 *  parked.
 *  A parked emit, frame, engine output or FIN/RST stages under its original
 *  wire, so the switch waits for the last of them — @c duct_session_apply_switch
 *  parks in @c switch_parked_tx until then. Refused switches across
 *  incompatible legs deliver @c rc_invalid_order via @c on_error. */
static void s_response_switch(duct_session_t *s)
{
    if (!s->switch_next || s->switch_stage == switch_fencing)
        return;
    if (duct_session_apply_switch(s) == rc_invalid_order)
        s_fire_error(s, duct_proto_cfg_of(s->proto), rc_invalid_order);
}

/** @brief Release a response its callback declined, and let the turn's switch
 *  through. */
static void s_response_drop(duct_session_t *s, duct_response_t *out)
{
    duct_response_release_owned(out);
    s_response_switch(s);
}

/** @brief Take one response through intake, commit and settle, leaving the
 *  turn's switch pending.
 *  open_leg, timer and rx apply first, whatever the payload does. A committed
 *  payload settles at once; one the ring cannot take parks, as a handler's emit
 *  where @p hctx is set, and settles at its replay. A failed commit has reported
 *  itself. A stream-open push calls this directly: it lands ahead of its
 *  frame's on_frame or inside the pushing response's commit, where a switch is
 *  early.
 *  @return the commit's code, commit_invalid where the park found no memory.
 */
static duct_commit_rc_t s_response_put(duct_session_t *s, duct_response_t *out,
                                       duct_conn_id_t conn_id, duct_stream_id_t stream_id,
                                       duct_frame_flags_t flags, redirect_t *redirect,
                                       duct_stream_ctx_t *hctx)
{
    assert(!duct_has_all(out->flags, duct_or(fl_send_static, fl_send_owned)));
    if (!s->proto) {
        duct_response_release_owned(out);
        return commit_closed;
    }
    s_ctl_apply_now(s, out);
    uint32_t ticket = duct_tx_ticket_fresh;
    auto rc = s_commit_response(s, conn_id, stream_id, out, &ticket, false, redirect);
    if (rc == commit_ok)
        s_response_settle(s, out, stream_id, flags);
    else if (rc == commit_internal) {
        if (hctx && !s_hctx_live_stepping(hctx, s, stream_id)) {
            /* The stream died with its answer mid-commit: drop its payload and
             * settle its ticket in order (immediately if at front or leg gone,
             * else parked empty as a retry_frame) so later commits never wedge
             * behind an abandoned ticket hole. */
            s_response_void_payload(out);
            auto conn = duct_conn_by_handle(duct_session_conn_at(s, out->conn_id));
            if (!conn || s_tx_ticket_pass(conn, ticket)) {
                s_response_switch(s);
                return commit_closed;
            }
            duct_discard s_retry_frame_save(s_this_worker, s, conn_id, stream_id,
                                            fl_frame_none, out, ticket);
            return commit_closed;
        }
        if (!(hctx ? s_retry_emit_save(s_this_worker, hctx, ticket)
                   : s_retry_frame_save(s_this_worker, s, conn_id, stream_id, flags, out,
                                        ticket)))
            rc = commit_invalid;
    }
    return rc;
}

/** @brief Take a turn's own response, then the turn's pending switch unless its
 *  payload parked. */
static duct_commit_rc_t s_response_take(duct_session_t *s, duct_response_t *out,
                                        duct_conn_id_t conn_id, duct_stream_id_t stream_id,
                                        duct_frame_flags_t flags, redirect_t *redirect,
                                        duct_stream_ctx_t *hctx)
{
    auto rc = s_response_put(s, out, conn_id, stream_id, flags, redirect, hctx);
    if (rc != commit_internal)
        s_response_switch(s);
    return rc;
}

/** @brief Replay a parked response's commit on its @p ticket, then settle it
 *  and let the switch through unless it parks again. */
static duct_commit_rc_t s_response_retry(duct_session_t *s, duct_response_t *out,
                                         duct_conn_id_t conn_id, duct_stream_id_t stream_id,
                                         duct_frame_flags_t flags, uint32_t *ticket)
{
    auto rc = s_commit_response(s, conn_id, stream_id, out, ticket, true, nullptr);
    if (rc == commit_ok)
        s_response_settle(s, out, stream_id, flags);
    if (rc != commit_internal)
        s_response_switch(s);
    return rc;
}

/** @brief Stage @p wf onto the listener outbox an @c x_udp_shared leg sends
 *  through, where any other shape has a ring of its own.
 *
 *  Takes the lane slot even on a backend whose data path batches instead:
 *  a stream of responses earns batching, and a control frame is one per
 *  stream close. @ref s_worker_dgram_flush runs first for the ordering that
 *  buys — batched data and a lane entry drain on different schedules, so a fin
 *  published while its own stream's bytes still sit in the batch reaches the
 *  peer ahead of them.
 *
 *  @return The same three outcomes @ref s_ctl_fin_stage maps, a full lane
 *          being @c olb_tx_full.
 */
static duct_olb_tx_result_t
s_ctl_fin_stage_dgram(duct_conn_t *conn, duct_session_t *s, const duct_frame_t *wf)
{
    auto w = s_this_worker;
    duct_do_if(!w || !conn->wire, return olb_tx_too_large);
    size_t need = 0u;
    bool sized = s_tx_wire_need(conn, wf->payload.size, &need);
    duct_do_if(!sized, return olb_tx_too_large);
    auto dctx = duct_conn_dgram_ctx(conn);
    auto listener = dctx->listener;

    s_worker_dgram_flush();
    dgram_out_t dout;
    duct_vmq_push_rc_t push_rc;
    if (!s_dgram_out_open(listener, &dctx->peer, &dctx->local, &dout, &push_rc)) {
        duct_rtstat_obj_inc(w, rtstats.dgram_shared_tx_drop, 1);
        return push_rc == vmq_push_too_large ? olb_tx_too_large : olb_tx_full;
    }
    duct_span_t span;
    auto prc = s_dgram_vmq_stage_copy(conn, s, wf, s_tls_codec(conn), need, &span);
    duct_do_if(prc != olb_tx_ok, return prc);
    s_dgram_out_desc(&dout, (const uint8_t[wire_tx_hdr_max]){}, &span);
    duct_rtstat_obj_inc(w, rtstats.dgram_lane_staged, 1);
    s_dgram_out_publish(&dout);
    duct_io_post_dgram_tx(listener);
    return olb_tx_ok;
}

/** @brief One ticket-ordered FIN/RST staging attempt on @p conn.
 *
 *  Shared by the first attempt (@ref s_ctl_send_fin) and every replay of a
 *  parked one (@ref s_retry_drain). A FIN stages empty; an RST stages @p err
 *  as its four payload bytes, rebuilt from the scalar on each attempt, so a
 *  parked node owns no buffer. Either way the frame carries position: released
 *  ahead of a response still waiting its turn on this leg, it tells the peer
 *  the stream ended before the data that ends it.
 *
 *  Where it stages follows the leg: a ring for the shapes that own one,
 *  @ref s_ctl_fin_stage_dgram's listener outbox for @c x_udp_shared. The ticket
 *  is taken the same way either side of that fork, @ref s_tx_seq_of answering
 *  for a leg with no ring out of @c duct_conn_t::tx_seq.
 *
 *  @retval olb_tx_ok         Published, io woken.
 *  @retval olb_tx_full       Blocked, by an older ticket or by room;
 *                            @p ticket stays outstanding for the retry.
 *  @retval olb_tx_too_large  Terminal; the ticket is resolved here.
 */
static duct_olb_tx_result_t s_ctl_fin_stage(duct_conn_t *conn, duct_session_t *s,
                                            duct_stream_id_t stream_id,
                                            duct_frame_flags_t flg,
                                            duct_stream_error_t err, uint32_t *ticket)
{
    /* duct_conn_tx_olb, never duct_conn_tx_olb(conn): on a leg without a ring that word
     * carries duct_conn_t::tx_seq, which as a pointer looks live once the
     * counters advance. Null from it is the fork below, not a refusal — only a
     * leg with neither ring nor outbox stops here, and every entry filters on
     * s_conn_ctl_stageable first, so this catches the next one that forgets. */
    auto tx = duct_conn_tx_olb(conn);
    bool stageable = s_conn_ctl_stageable(conn);
    duct_do_if(!stageable, return olb_tx_full);
    auto seq = s_tx_seq_of(conn);
    if (!s_tx_ticket_take(seq, ticket) || !s_engine_park_flush(conn))
        return olb_tx_full;
    uint8_t code[4];
    duct_store_be32(code, (uint32_t)err);
    duct_frame_t wf = { .stream_id = stream_id, .flags = flg };
    if (duct_has(flg, fl_frame_rst))
        wf.payload = duct_view(duct_view_u8, (void *)code, sizeof code);
    auto st = tx ? s_tx_stage_frame(conn, s, &wf, nullptr, nullptr)
                 : s_ctl_fin_stage_dgram(conn, s, &wf);
    if (st == olb_tx_full)
        return olb_tx_full;
    if (st == olb_tx_ok && tx) {
        duct_olb_tx_publish(tx);
        auto handle = duct_conn_handle_get(conn);
        duct_io_post_tx_drain(&handle);
    }
    s_tx_ticket_resolve(seq);
    return st;
}

/** @brief Stage a FIN or RST control frame on a leg that can carry it, its io
 *  thread woken.
 *
 *  @c duct_conn_id_same takes the first leg that can, searching past those that
 *  cannot; any other value pins the frame to exactly that leg and stops there,
 *  retargeting a named leg being how an author's own mistake goes unseen.
 *  Either way a search ending empty answers @c rc_not_supported through
 *  @c on_error. Invalid configurations (missing wire, unsupported stream
 *  flags, nonexistent leg, or unstageable device) report errors via @c on_error.
 *  The local stream closes regardless; this only answers whether the peer was told.
 *
 *  Ordered behind whatever is already queued on that leg, parking on the
 *  unified retry list when its turn has not come. An RST first voids the
 *  queued tail of its own stream (@ref s_retry_frame_void_stream) — that
 *  tail is bytes the peer discards on arrival. A FIN keeps its tail: it
 *  means "everything before this is the whole stream", so arriving without
 *  that data hands the peer a cleanly truncated stream.
 */
static void s_ctl_send_fin(duct_session_t *s, duct_conn_id_t target,
                                     duct_stream_id_t stream_id, duct_frame_flags_t flg,
                                     duct_stream_error_t err)
{
    duct_conn_handle_t handle;
    duct_session_for_each_leg(s, i, handle) {
        if (target != duct_conn_id_same && i != target)
            continue;
        auto conn = duct_conn_by_handle(handle);
        /* Verifies wire support for FIN frames and staging availability on the
         * target connection. */
        if (!conn || !s_conn_ctl_stageable(conn)
            || !s_conn_can_send_fin(conn, stream_id)) {
            if (target != duct_conn_id_same)
                break;
            continue;
        }
        auto w = s_this_worker;
        if (duct_has(flg, fl_frame_rst) && w)
            s_retry_frame_void_stream(w, handle, stream_id);
        uint32_t ticket = duct_tx_ticket_fresh;
        auto st = s_ctl_fin_stage(conn, s, stream_id, flg, err, &ticket);
        if (st == olb_tx_full
            && !(w && s_retry_fin_save(w, conn, stream_id, flg, err, ticket))) {
            /* Nowhere to park it, so this ticket has no replay left to
             * resolve it — hand it to the same abandon path a failed
             * retry-save uses, and report the frame as dropped below. */
            duct_response_t none;
            duct_response_reset(&none);
            s_commit_ticket_abandon(conn, ticket, &none);
            st = olb_tx_too_large;
        }
        if (st == olb_tx_too_large && s->proto)
            /* Notifies protocol of dropped control frame via rc_invalid_arg. */
            s_fire_error(s, duct_proto_cfg_of(s->proto), rc_invalid_arg);
        return; /* target resolved to this leg */
    }
    if (s->proto)
        s_fire_error(s, duct_proto_cfg_of(s->proto), rc_not_supported);
}

/** @brief Invoke on_timer and take its response.
 *  Shared by s_timer_fire's own fire and s_retry_drain's retry_timer case, the
 *  two places on_timer runs once @p s's @c timer_hold has cleared; an output
 *  that parks here sets that hold.
 */
static void s_timer_invoke(duct_session_t *s, const duct_proto_cfg_t *cfg, uint64_t token)
{
    auto w = s_this_worker;
    assert(!w->hold_conn);
    w->hold_into = duct_session_timer_hold(s);
    duct_response_t out;
    duct_response_reset(&out);
    duct_discard cfg->on_timer(s, &out, s->proto_state, token);
    duct_conn_id_t in_conn = duct_conn_id_same;
    duct_conn_handle_t h;
    duct_session_for_each_leg(s, i, h) { in_conn = i; break; }
    duct_discard s_response_take(s, &out, in_conn, duct_stream_id_default, fl_frame_none,
                                 nullptr, nullptr);
    w->hold_into = nullptr;
}

/** @brief Run a free timer's @c on_timer with a null session and release the
 *  response it fills.
 */
static duct_exec_rc_t s_timer_fire_free(void *arg)
{
    auto t = (const duct_timer_t *)arg;
    duct_do_if(!t, return exec_done);
    duct_response_t out;
    duct_response_reset(&out);
    duct_discard duct_proto_cfg_of(t->ctx.proto)->on_timer(nullptr, &out, t->ctx.user_ctx,
                                                           t->ctx.arg);
    duct_response_release_owned(&out);
    return exec_done;
}

static duct_exec_rc_t s_timer_fire(void *arg)
{
    auto t = (duct_timer_t *)arg;
    duct_do_if(!t, return exec_done);
    auto w = s_this_worker;
    assert(w);
    duct_timer_handle_t self = s_timer_handle_of(w, t);
    auto stok = (duct_session_handle_t){ .word = t->ctx.session_tok };
    auto s = duct_session_attached_by_handle(stok);
    if (!s) {
        /* Reclaimed or closing: cancel this (possibly recurring) timer now —
         * resolve will keep failing every future fire otherwise. */
        duct_timer_cancel(&w->timers, self);
        return exec_done;
    }
    auto cfg = s->proto ? duct_proto_cfg_of(s->proto) : nullptr;
    bool runs = cfg && cfg->on_timer;
    if (runs && s_tx_held(s, duct_session_timer_hold(s), nullptr)) {
        /* The session's last timer output waits parked. A repeating timer's
         * tick is dropped, its next one taking its place as the timer set
         * folds overdue ticks; a one-shot fire parks as a retry_timer node,
         * run once that output resolves, its key keeping its slot meanwhile.
         * The timer node itself is left as-is either way. */
        if (s_timer_repeats(w, self) || s_retry_timer_save(w, s, t))
            return exec_done;
        runs = false;
    }
    s_timer_key_spend(w, s, t->ctx.key, self);
    if (runs)
        s_timer_invoke(s, cfg, t->ctx.token);
    return exec_done;
}

typedef bool (*timer_pred_fn)(const duct_timer_t *t, const void *key);

static bool s_timer_is_session(const duct_timer_t *t, const void *key)
{
    return t->exec != s_timer_fire_free
        && t->ctx.session_tok == ((const duct_session_handle_t *)key)->word;
}

static bool s_timer_is_proto_free(const duct_timer_t *t, const void *key)
{
    return t->exec == s_timer_fire_free && t->ctx.proto == (const duct_proto_t *)key;
}

static void s_timers_cancel_where(duct_worker_t *w, timer_pred_fn pred, const void *key)
{
    auto sen = &w->timers.sentinel;
    for (auto t = sen->next; t != sen; t = t->next) {
        if (!t->arg || !pred(t, key))
            continue;
        if (t->arg_free)
            t->arg_free(t->arg);
        t->arg = nullptr;
        t->arg_free = nullptr;
        duct_hash_remove(&t->hh);
    }
}

void duct_worker_session_timers_cancel(const duct_session_handle_t *h)
{
    auto w = s_this_worker;
    if (!w)
        return;
    s_timers_cancel_where(w, s_timer_is_session, h);
    s_retry_timer_discard(w, h->word);
}

static void s_worker_proto_timers_cancel(duct_worker_t *w, const duct_proto_t *proto)
{
    s_timers_cancel_where(w, s_timer_is_proto_free, proto);
}

/** @brief Push the freshly dead @p s onto this worker's reclaim list, its
 *  head. The owner's closing→dead transition calls it; off a worker thread
 *  it is a no-op, the shutdown walk returning the block itself. */
void duct_worker_reclaim_add(duct_session_t *s)
{
    auto w = s_this_worker;
    duct_do_if(!w, return);
    s->reclaim_next = w->reclaim_head
        ? duct_session_idx_get(w->reclaim_head) : duct_blk_none;
    w->reclaim_head = s;
}

void duct_worker_session_defer_discard(const duct_session_t *s)
{
    auto w = s_this_worker;
    duct_do_if(!w, return);
    auto q = &w->defer_q;
    duct_msg_t *kept = nullptr,
               *kept_tail = nullptr;
    for (auto m = q->q.head; m; ) {
        auto next = duct_msg_next(m);
        auto node = DUCT_CAST(batch_defer_node_t, msg, m);
        if (s_defer_in_session(s, node))
            s_defer_region_release(s, node);
        else {
            duct_msg_next(m) = nullptr;
            if (kept_tail)
                duct_msg_next(kept_tail) = m;
            else
                kept = m;
            kept_tail = m;
        }
        m = next;
    }
    q->q.head = kept;
    q->q.tail = kept_tail;
}

void duct_worker_reclaim_reset_all(void)
{
    for (unsigned i = 0u; i < s_wmod.n_workers; ++i)
        s_wmod.workers[i].reclaim_head = nullptr;
}

/** @brief The owner's idle-pass drain: tick every dead session's grace,
 *  return the spent ones' blocks, and give the session pool one sweep step.
 *  A non-owner's pass never reaches a foreign session — each list is its
 *  owner's alone.
 */
static void s_sessions_reclaim_drain(duct_worker_t *w)
{
    duct_session_t *prev = nullptr;
    for (auto s = w->reclaim_head; s; ) {
        uint32_t next = s->reclaim_next;
        duct_session_t *next_s = next == duct_blk_none
            ? nullptr : duct_session_block_at(next);
        if (!duct_session_dead_tick(s)) {
            prev = s;
            s = next_s;
            continue;
        }
        if (prev)
            prev->reclaim_next = next;
        else
            w->reclaim_head = next_s;
        s = next_s;
    }
    duct_discard duct_block_pool_sweep_step(duct_session_pool_blocks(), &w->sess_sweep, 1u);
}

/** @brief Shutdown drain: flush the defer queue and this worker's own lanes,
 *  then cleanup. Every worker runs its own shutdown drain concurrently as it
 *  exits, so — same as the main loop — only @p w's own three lanes are
 *  touched; together all workers still cover every lane exactly once. A ctrl
 *  message that defers on its last attempt completes what it owes and is freed.
 */
static duct_nonnull(1) void s_shutdown_drain(duct_worker_t *w)
{
    duct_do_if(!w->wfq, return);
    auto wfq = w->wfq;
    unsigned lanes[3] = {
        duct_wfq_pri_lane(wfq_pri_hi, w->worker_id, w->n_workers, 0u, w->n_io),
        duct_wfq_pri_lane(wfq_pri_norm, w->worker_id, w->n_workers, 0u, w->n_io),
        duct_wfq_pri_lane(wfq_pri_lo, w->worker_id, w->n_workers, 0u, w->n_io),
    };
    s_defer_drain(w);
    for (;;) {
        s_drain_harvest_ext(w);
        size_t drained = s_drain_ext(w);
        for (unsigned i = 0u; i < 3u; ++i)
            if (lanes[i] < wfq->n_lanes)
                drained += s_drain_range(wfq, lanes[i], lanes[i] + w->n_io, w,
                                                wfq_quota_none, wfq_quota_none);
        drained += s_inter_drain(w);
        if (!drained)
            break;
    }
    while (w->ext_pending.head) {
        auto node = w->ext_pending.head;
        auto next = duct_msg_next(node);
        switch (node->exec_fn ? node->exec_fn(node) : exec_drop) {
        case exec_done:
            break;
        case exec_defer:
        case exec_drop:
            s_ctrl_msg_abandon(node);
            duct_del(node);
            break;
        }
        w->ext_pending.head = next;
    }
    w->ext_pending.tail = nullptr;
    /* Both clears run past the loop above, not before it: an ext_pending
     * exec_fn dispatches, and a dispatch can defer a batch or park a
     * response. Clearing first empties the two lists and lets that same loop
     * refill them. */
    s_defer_clear(&w->defer_q);
    s_retry_clear(w);
    duct_block_pool_release_commit(&s_wmod.log_blocks);
}

/** @brief Run one worker sub-pass over every source of worker work.
 *  The run loop makes one busy and one idle pass per iteration.
 *  @return nonzero when the pass moved anything or left work only another
 *  pass reaches: the units drained, else 1 for defer or retry progress, a
 *  retry lap its quota cut short, or a retry node waiting on held pool regions.
 */
static size_t s_run_pass(duct_worker_t *w, unsigned hi_lane, unsigned norm_lane,
                         unsigned lo_lane, struct timespec now)
{
    bool progress = s_done_drain(w);
    progress |= s_defer_drain(w);
    s_drain_harvest_ext(w);
    size_t drained = s_drain_pass(w, hi_lane, norm_lane, lo_lane);
    drained += s_inter_drain(w);
    /* The loop iteration's `now`: timers fire at millisecond coalescing, which
     * the microseconds since its read cannot move. */
    duct_timers_drain_at(&w->timers, now);
    drained += duct_coop_cycle(&w->coop);
    /* After every drain that saves a retry node, so a node saved this pass
     * gets its armed attempt before the worker can park. */
    progress |= s_retry_drain(w);
    /* x_udp_shared responses this sub-pass committed outside a frame
     * batch or an inter lane drain, which send their own: control and
     * host messages, timers, the coop cycle, the retry drain. */
    s_worker_dgram_flush();
    s_vnet_train_flush(w);
    duct_log_flush();
    duct_block_pool_release_commit(&s_wmod.log_blocks);
    assert(!w->tx_train.frames);
    return drained ? drained : progress;
}

static void s_run_loop(duct_worker_t *w)
{
    duct_do_if(!w || !w->wfq, return);
    unsigned hi_lane = duct_wfq_pri_lane(wfq_pri_hi, w->worker_id, w->n_workers, 0u, w->n_io),
             norm_lane = duct_wfq_pri_lane(wfq_pri_norm, w->worker_id, w->n_workers, 0u, w->n_io),
             lo_lane = duct_wfq_pri_lane(wfq_pri_lo, w->worker_id, w->n_workers, 0u, w->n_io);
    /* Per-pass timestamps via duct_ticks_mono_ns, cheap enough to read at
     * spin-loop pass rates. Timer deadlines are stamped from the same tick
     * clock, so a deadline and the pass comparing it share one timeline;
     * a park that spans the recalibration window lands on the re-anchor
     * path and returns the real clock on its own. */

    /* x_udp_shared batching scratch, allocated once per worker thread
     * lifetime. Entry payloads ride their spans; these arrays carry only
     * entry and kick bookkeeping. */
    duct_auto_del auto dgram_entries =
        duct_at(duct_new(duct_worker_dgram_batch_entry_t, duct_async_cycle_quota));
    duct_auto_del auto dgram_kick_listeners =
        duct_at(duct_new(duct_listener_t *, duct_async_cycle_quota));
    duct_auto_del auto dgram_pass = duct_new(dgram_pass_t);
    duct_auto_del auto vnet_train = duct_new(vnet_train_t);
    duct_do_if(!dgram_entries || !dgram_kick_listeners || !dgram_pass || !vnet_train, return);
    *dgram_pass = (dgram_pass_t){
        .entries = dgram_entries,
        .kick_listeners = dgram_kick_listeners,
    };

    s_this_worker = w;
    w->dgram_pass = dgram_pass;
    w->vnet_train = vnet_train;
    while (!duct_atomic_load(&w->shutdown, relaxed)) {
        dgram_pass->n = 0u;
        dgram_pass->kick_n = 0u;
        dgram_pass->listener = nullptr;
        duct_rtstat_obj_inc(w, rtstats.loop_pass, 1);
        uint64_t now_ns = duct_ticks_mono_ns();
        w->pass_ns = now_ns;
        auto now = duct_time_from_ns(now_ns);
        duct_timers_drain_at(&w->timers, now);
        size_t drained = s_run_pass(w, hi_lane, norm_lane, lo_lane, now);
        if (drained != 0u) {
            duct_spin_next(&w->spin, true, now_ns);
            continue;
        }
        /* Idle: tick this worker's dead sessions and step the session pool's
         * tail sweep. The close callback fires at the detach/close-request
         *  transition, not here — this only reclaims slots, safe with a
         * non-empty defer_q since conn-lost consume discards a conn's defer
         * node before its leg detaches. Conn slots need no idle drain of
         * their own: the release count tears one down the instant its last
         * unit drains. */
        s_sessions_reclaim_drain(w);
        if (duct_atomic_load(&w->shutdown, acquire))
            break;
        duct_timers_maybe_trim(&w->timers);
        /* Re-check before sleeping: a producer may have posted during dispatch,
         * and a TX-room wake landing after the pass above is erased by this
         * store, so the rerun covers every source, defer and retry included.
         * The seq_cst fence closes the Dekker gap against duct_vmq_notify's
         * publish-then-exchange and io's room release: a plain release store
         * lets this clear sit in the store buffer past the recheck loads, the
         * producer's exchange sees the pre-clear 1 and skips the wake while the
         * rerun sees nothing: lost wakeup, park forever. */
        duct_atomic_store(&w->wake_latch, 0u, release);
        if (w->worker_id < 64u)
            duct_atomic_fetch(and, &s_wmod.warm, ~(1ull << w->worker_id), relaxed);
        atomic_thread_fence(memory_order_seq_cst);
        drained = s_run_pass(w, hi_lane, norm_lane, lo_lane, now);
        if (drained != 0u) {
            duct_spin_next(&w->spin, true, now_ns);
            continue;
        }
        if (duct_atomic_load(&w->shutdown, acquire))
            break;
        now_ns = duct_ticks_mono_ns();
        now = duct_time_from_ns(now_ns);
        uint32_t timeout_ms = duct_deadline_to_ms_at(duct_timers_nearest(&w->timers), now);
        if (!duct_atomic_load(&w->wake_latch, acquire)) {
            /* Both passes came back empty with no wake latched: this is the
             * worker's empty poll, where its idle stretch starts. */
            bool in_window = duct_spin_next(&w->spin, false, now_ns);
            if (in_window != w->spinning) {
                if (in_window)
                    duct_rtstat_obj_inc(w, rtstats.busy_enter, 1);
                else
                    duct_rtstat_obj_inc(w, rtstats.busy_exit, 1);
                w->spinning = in_window;
            }
            if (in_window) {
                duct_rtstat_obj_inc(w, rtstats.busy_spin, 1);
                duct_cpu_relax();
            } else if (duct_timers_due_soon(&w->timers, now)) {
                /* Sub-millisecond timer deadline pending: relax CPU without
                 * entering blocking wait. */
                duct_cpu_relax();
            } else {
                duct_rtstat_obj_inc(w, rtstats.futex_wait, 1);
                duct_discard duct_futex_wait((void *)&w->wake_latch, 0u, timeout_ms);
            }
        }
    }
    s_shutdown_drain(w);
    /* The drain commits into the train as a pass does. */
    s_vnet_train_flush(w);
    assert(!w->tx_train.frames);
    w->dgram_pass = nullptr;
    w->vnet_train = nullptr;
    s_this_worker = nullptr;
}

bool duct_worker_module_alive(void)
{
    return s_wmod.workers != nullptr;
}

bool duct_worker_module_init(unsigned n_workers,
                             unsigned n_io,
                             duct_vmq_mpsc_t *wfq,
                             uint64_t seal_key_lifetime_ms)
{
    duct_do_if(s_wmod.workers, return false);
#if DUCT_BUILD_WITH_LOG_POOL
    /* One page per block, page0 the whole block, floor the whole pool: the
     * handoff keeps one mebibyte of lines in flight and hands the overflow to
     * the heap. The init orders the pool ahead of the worker array so a later
     * failure leaves nothing posted into it. */
    auto log_pool_bytes = kbytes(1024u);
    duct_do_if(!duct_block_pool_init(&s_wmod.log_blocks,
                                     (uint32_t)(log_pool_bytes / duct_page_size()),
                                     (uint32_t)duct_page_size(), (uint32_t)duct_page_size(),
                                     log_pool_bytes),
               return false);
#endif
    s_wmod.seal_key_lifetime_ms = seal_key_lifetime_ms;

    s_wmod.workers = duct_at(duct_new(duct_worker_t, n_workers));
    if (!s_wmod.workers)
        return false;
    /* After the array: duct_worker_module_cleanup walks n_workers entries of it. */
    s_wmod.n_workers = n_workers;
    atomic_init(&s_wmod.warm, 0u);
    s_wmod.threads = duct_at(duct_new(pthread_t, n_workers));
    if (!s_wmod.threads)
        return false;

    for (unsigned i = 0u; i < n_workers; ++i) {
        auto w = &s_wmod.workers[i];
        w->worker_id = i;
        w->n_workers = n_workers;
        w->n_io = n_io;
        w->wfq = wfq;
        atomic_init(&w->shutdown, false);
        atomic_init(&w->wake_latch, 0u);
        atomic_init(&w->retry_epoch, 0u);
        atomic_init(&w->started, 0u);
        atomic_init(&w->wfq_io_waiters, 0u);
        if (duct_host_egress_enabled()) {
            w->host_egress = duct_vmq_mpsc_new(1u, (size_t[]){ egress_lane_cap });
            if (!w->host_egress)
                return false;
        }
        duct_timers_init(&w->timers);
    }
    for (unsigned lane = 0u; lane < wfq->n_lanes; ++lane)
        duct_vmq_bind_wake(duct_mpsc_ctrl(wfq, lane),
                           &s_wmod.workers[(lane / n_io) % n_workers].wake_latch);
    return true;
}

static void *s_pthread_proc(void *arg)
{
    auto id = (unsigned)(uintptr_t)arg;
    duct_worker_thread_entry(id);
    return nullptr;
}

static constexpr unsigned start_rendezvous_timeout_ms = 1000u;

void duct_worker_thread_entry(unsigned worker_id)
{
    if (worker_id >= s_wmod.n_workers)
        return;
    auto w = &s_wmod.workers[worker_id];
    char dbg_name[16];
    duct_discard snprintf(dbg_name, sizeof dbg_name, "duct-wrk-%hu", (unsigned short)worker_id);
    duct_thread_set_name(dbg_name);
    duct_thread_block_stop_signals();
    /* Workers take the slots after every io thread's with io-first pinning, and
     * the table from slot 0 without it. */
    unsigned pin_slot = (duct_thread_pin_io_first ? w->n_io : 0u) + worker_id;
    w->cpu = duct_thread_pinning ? duct_thread_bind_cpu(pin_slot) : -1;
    if (duct_thread_pinning && w->cpu < 0)
        duct_rtstat_obj_inc(w, rtstats.pin_fail, 1);
    s_this_worker = w;
    duct_log_way(duct_log_way_cell);
    /* The statistics shards number the I/O threads first, then the workers. */
    duct_stats_bind(w->n_io + worker_id);
    /* Stackful coro pools use mmap guard pages; TSAN cannot instrument mmap
     * regions ("unexpected memory mapping"). Under TSAN, disable the stackful
     * pool — stackless coros (calloc-backed) remain available. GCC spells
     * the build __SANITIZE_THREAD__; a clang build answers __has_feature. */
    unsigned stack_slots = duct_coro_stack_slots;
#if defined(__SANITIZE_THREAD__) || duct_has_feature(thread_sanitizer)
    stack_slots = 0u;
#endif
    if (stack_slots != 0u || duct_coro_sl_slots != 0u)
        duct_coop_init(&w->coop,
                               stack_slots, duct_coro_sl_slots,
                               duct_coro_stack_bytes);
    duct_atomic_store(&w->started, 1u, release);
    duct_futex_wake(&w->started, 1);
    s_run_loop(w);
    duct_log_way(duct_log_way_sync);
    duct_coop_fini(&w->coop);
    s_this_worker = nullptr;
    duct_stats_unbind();
}

int duct_worker_thread_cpu(unsigned worker_id)
{
    return worker_id < s_wmod.n_workers ? s_wmod.workers[worker_id].cpu : -1;
}

bool duct_worker_module_start_threads(void)
{
    for (unsigned i = 0u; i < s_wmod.n_workers; ++i) {
        if (pthread_create(&s_wmod.threads[i], nullptr,
                           s_pthread_proc, (void *)(uintptr_t)i) != 0) {
            for (unsigned j = 0u; j < i; ++j) {
                duct_atomic_store(&s_wmod.workers[j].shutdown, true, release);
                s_wake(j);
                pthread_join(s_wmod.threads[j], nullptr);
            }
            return false;
        }
        /* Rendezvous: wait for the thread to init + start (or fail); either
         * way, shutdown+wake+join tears it down before rollback continues —
         * an init-failed thread has already returned on its own, so the
         * extra shutdown store/wake lands on a dead thread and is a
         * harmless no-op. */
        if (!duct_thread_started_wait(&s_wmod.workers[i].started, start_rendezvous_timeout_ms)) {
            duct_atomic_store(&s_wmod.workers[i].shutdown, true, release);
            s_wake(i);
            pthread_join(s_wmod.threads[i], nullptr);
            goto rollback;
        }
    }
    return true;

rollback:
    for (unsigned j = 0u; j < s_wmod.n_workers; ++j) {
        if (duct_atomic_load(&s_wmod.workers[j].started, acquire) == 1u) {
            duct_atomic_store(&s_wmod.workers[j].shutdown, true, release);
            s_wake(j);
            pthread_join(s_wmod.threads[j], nullptr);
        }
    }
    return false;
}

void duct_worker_module_request_shutdown(void)
{
    for (unsigned i = 0u; i < s_wmod.n_workers; ++i) {
        duct_atomic_store(&s_wmod.workers[i].shutdown, true, release);
        s_wake(i);
    }
}

void duct_worker_module_join(void)
{
    for (unsigned i = 0u; i < s_wmod.n_workers; ++i)
        pthread_join(s_wmod.threads[i], nullptr);
}

void duct_worker_module_cleanup(void)
{
    if (!s_wmod.workers) {
        /* A module_init that failed before the worker array: give the pool
         * back so a retry does not inherit the reserve. */
        duct_do_if(s_wmod.log_blocks.vm.base, duct_block_pool_shutdown(&s_wmod.log_blocks));
        return;
    }
    for (unsigned i = 0u; i < s_wmod.n_workers; ++i) {
        duct_timers_destroy(&s_wmod.workers[i].timers);
        s_defer_clear(&s_wmod.workers[i].defer_q);
        /* Late-arrival ctrl nodes (posted after this worker's s_shutdown_drain
         * harvested): workers are joined, so no new producers. They are not
         * executed — sessions are being torn down, so conn-lost and open
         * callbacks have no observable sink — but a stranded invoke or dialed
         * open still reports rc_closed to its completion, then the node is
         * freed; a pooled log line only gives its block back. */
        auto head = duct_msg_stack_detach(&s_wmod.workers[i].ctrl_stack);
        while (head) {
            auto next = duct_msg_next(head);
            s_ctrl_msg_abandon(head);
            if ((uintptr_t)head->arg != msg_kind_log_line)
                duct_msg_done(head);
            head = next;
        }
        if (s_wmod.workers[i].host_egress) {
            duct_vmq_mpsc_del(s_wmod.workers[i].host_egress);
            s_wmod.workers[i].host_egress = nullptr;
        }
        if (s_wmod.workers[i].ct_chunks_live) {
            duct_x_slot_pool_free(&s_wmod.workers[i].ct_chunks);
            s_wmod.workers[i].ct_chunks_live = false;
        }
    }
    /* Clear worker count prior to deallocating worker arrays to safeguard
     * boundary checks. */
    s_wmod.n_workers = 0u;
    duct_del(s_wmod.workers);
    duct_del(s_wmod.threads);
    duct_block_pool_shutdown(&s_wmod.log_blocks);
}

bool duct_worker_post_ctrl_msg(unsigned worker_id, duct_msg_t *msg)
{
    if (worker_id >= s_wmod.n_workers)
        return false;
    auto w = &s_wmod.workers[worker_id];
    duct_msg_stack_push(&w->ctrl_stack, msg);
    s_wake(worker_id);
    return true;
}

/** @brief Pre-session connect failure payload — no conn or session exists
 *  yet, see @c duct_error_fn's pre-session semantics.
 */
duct_msg_chain_decl(duct_msg_connect_error,
    const duct_proto_t *proto;
    void               *user_ctx;
    duct_result_t       err;
);

/** @brief Deliver a dial's failure to its protocol.
 *  Answers @c exec_done on every path: the io threads that post it are joined before a
 *  worker's last harvest, so the shutdown drain runs it and its message needs no kind.
 */
static duct_exec_rc_t s_msg_exec_connect_error(void *self)
{
    auto m = (duct_msg_connect_error *)self;
    duct_session_dial_lost(duct_proto_cfg_of(m->proto), m->user_ctx, m->err);
    duct_proto_release(m->proto);
    return duct_msg_done(m);
}

static void s_ctrl_abandon_connect_error(duct_msg_connect_error *m)
{
    duct_session_dial_lost(duct_proto_cfg_of(m->proto), m->user_ctx, rc_closed);
    duct_proto_release(m->proto);
}

void duct_worker_post_connect_error(unsigned worker_id, const duct_proto_t *proto,
                                    void *user_ctx, duct_result_t err)
{
    auto m = duct_msg_new_kind(connect_error, s_msg_exec_connect_error);
    if (!m) {
        duct_proto_release(proto);
        return;
    }
    m->proto = proto;
    m->user_ctx = user_ctx;
    m->err = err;
    if (!duct_worker_post_ctrl(worker_id, m)) {
        duct_proto_release(proto);
        duct_msg_done(m);
    }
}

/** @brief Live-session leg error payload: a leg dial's failure, or a standing
 *  leg's wire refusing a frame for its size.
 *  The session already exists and is resolved by token, same as any other
 *  cross-thread session ctrl message; @see duct_msg_connect_error for the
 *  shape carrying a dial that never reached one.
 */
duct_msg_chain_decl(duct_msg_leg_error,
    duct_handle_t tok;
    duct_result_t err;
);

static duct_exec_rc_t s_msg_exec_leg_error(void *self)
{
    auto m = (duct_msg_leg_error *)self;
    auto stok = (duct_session_handle_t){ .word = m->tok };
    auto s = duct_session_attached_by_handle(stok);
    if (s && s->proto)
        s_fire_error(s, duct_proto_cfg_of(s->proto), m->err);
    return duct_msg_done(m);
}

void duct_worker_post_leg_error(unsigned worker_id,
                                const duct_session_handle_t *h,
                                duct_result_t err)
{
    auto m = duct_msg_new(duct_msg_leg_error,
                          s_msg_exec_leg_error,
                          nullptr);
    duct_do_if(!m, return);
    m->tok = h->word;
    m->err = err;
    if (!duct_worker_post_ctrl(worker_id, m))
        duct_msg_done(m);
}

/** @brief Session-less timer start payload: the protocol whose @c on_timer runs,
 *  its context, the delay in microseconds and the token.
 */
duct_msg_chain_decl(duct_msg_timer_start,
    const duct_proto_t *proto;
    void               *user_ctx;
    uint64_t            delay_us;
    uintptr_t           arg;
);

static void s_free_timer_arg_free(void *arg)
{
    auto t = (const duct_timer_t *)arg;
    duct_proto_release(t->ctx.proto);
}

static duct_exec_rc_t s_msg_exec_timer_start(void *self)
{
    auto m = (duct_msg_timer_start *)self;
    if (duct_proto_state_of(m->proto) >= proto_closing) {
        duct_proto_release(m->proto);
        return duct_msg_done(m);
    }
    duct_timer_ctx_t ctx = { .proto = m->proto, .user_ctx = m->user_ctx, .arg = m->arg };
    auto h = s_timer_arm(s_this_worker, ctx, m->delay_us, 0u, s_timer_fire_free,
                         s_free_timer_arg_free);
    if (h == timer_handle_null)
        duct_proto_release(m->proto);
    return duct_msg_done(m);
}

static void s_ctrl_abandon_timer_start(duct_msg_timer_start *m)
{
    duct_proto_release(m->proto);
}

duct_result_t duct_worker_post_timer_start(unsigned worker_id, const duct_proto_t *proto,
                                           void *user_ctx, uint64_t delay_us, uintptr_t arg)
{
    auto m = duct_msg_new_kind(timer_start, s_msg_exec_timer_start);
    duct_do_if(!m, return rc_no_memory);
    m->proto = proto;
    m->user_ctx = user_ctx;
    m->delay_us = delay_us;
    m->arg = arg;
    if (duct_worker_post_ctrl(worker_id, m))
        return rc_ok;
    duct_msg_done(m);
    return rc_invalid_order;
}

duct_msg_chain_decl(duct_msg_worker_post,
    duct_engine_t *e;
    duct_worker_fn fn;
    void          *ctx;
);

static duct_exec_rc_t s_msg_exec_worker_post(void *self)
{
    auto m = (duct_msg_worker_post *)self;
    m->fn(m->e, s_this_worker->worker_id, m->ctx);
    return duct_msg_done(m);
}

duct_result_t duct_worker_post_work(unsigned worker_id, duct_engine_t *e,
                                    duct_worker_fn fn, void *ctx)
{
    auto m = duct_msg_new(duct_msg_worker_post, s_msg_exec_worker_post, nullptr);
    duct_do_if(!m, return rc_no_memory);
    m->e = e;
    m->fn = fn;
    m->ctx = ctx;
    if (duct_worker_post_ctrl(worker_id, m))
        return rc_ok;
    duct_msg_done(m);
    return rc_invalid_order;
}

duct_msg_chain_decl(duct_msg_proto_post,
    duct_engine_t *e;
    duct_proto_t  *proto;
    void          *user_ctx;
    uintptr_t      arg;
);

static duct_exec_rc_t s_msg_exec_proto_post(void *self)
{
    auto m = (duct_msg_proto_post *)self;
    auto cfg = duct_proto_cfg_of(m->proto);
    cfg->on_work(m->e, s_this_worker->worker_id,
                 m->user_ctx ? m->user_ctx : cfg->user_ctx, m->arg);
    duct_proto_release(m->proto);
    return duct_msg_done(m);
}

static void s_ctrl_abandon_proto_post(duct_msg_proto_post *m)
{
    duct_proto_release(m->proto);
}

typedef struct proto_disable_ctx {
    duct_worker_t      *w;
    duct_close_reason_t reason;
    bool                wait_runnable;
} proto_disable_ctx_t;

static bool s_session_has_runnable_coro(duct_session_t *s)
{
    bool runnable = false;
    if (!duct_has(s->flags, fl_session_multiplexed))
        return false;
    auto streams = duct_session_streams(s);
    for (uint32_t i = 0u; i < duct_session_max_streams; ++i) {
        auto h = streams[i].handler_ctx;
        if (h && !s_hctx_parked(h)) {
            runnable = true;
            break;
        }
    }
    return runnable;
}

static void s_proto_disable_session(duct_session_t *s, void *ctx)
{
    auto d = (proto_disable_ctx_t *)ctx;
    auto cfg = s->proto ? duct_proto_cfg_of(s->proto) : nullptr;
    if (cfg && cfg->on_shutdown && !duct_has(s->flags, fl_session_shutdown_sent)) {
        s->flags = duct_or(s->flags, fl_session_shutdown_sent);
        duct_response_t out;
        duct_response_reset(&out);
        cfg->on_shutdown(s, &out, s->proto_state);
        duct_response_commit(s, duct_conn_id_primary, duct_stream_id_default, &out);
    }
    auto st = duct_atomic_load(&s->state, acquire);
    if (st > sess_closing || (st == sess_closing && d->reason != close_timeout))
        return;
    if (d->reason != close_timeout
        && !duct_atomic_load(&d->w->shutdown, acquire)
        && s_session_has_runnable_coro(s)) {
        d->wait_runnable = true;
        return;
    }
    duct_session_close_walk(s, d->reason);
}

duct_msg_chain_decl(duct_msg_proto_disable,
    const duct_proto_t *proto;
    duct_close_reason_t reason;
);

static duct_exec_rc_t s_msg_exec_proto_disable(void *self)
{
    auto m = (duct_msg_proto_disable *)self;
    auto w = s_this_worker;
    s_worker_proto_timers_cancel(w, m->proto);
    proto_disable_ctx_t d = { .w = w, .reason = m->reason };
    duct_sessions_for_each_worker_proto(w->worker_id, m->proto,
                                        m->reason == close_timeout ? sess_closing : sess_attached,
                                        s_proto_disable_session, &d);
    if (d.wait_runnable && !duct_atomic_load(&w->shutdown, acquire)) {
        duct_discard duct_worker_post_ctrl(w->worker_id, m);
        return exec_done;
    }
    duct_proto_release(m->proto);
    return duct_msg_done(m);
}

static void s_ctrl_abandon_proto_disable(duct_msg_proto_disable *m)
{
    duct_proto_release(m->proto);
}

duct_result_t duct_worker_post_proto_disable(unsigned worker_id, const duct_proto_t *proto,
                                             duct_close_reason_t reason)
{
    auto m = duct_msg_new_kind(proto_disable, s_msg_exec_proto_disable);
    duct_do_if(!m, return rc_no_memory);
    m->proto = proto;
    m->reason = reason;
    if (duct_worker_post_ctrl(worker_id, m))
        return rc_ok;
    duct_msg_done(m);
    return rc_invalid_order;
}

duct_result_t duct_worker_post_proto(unsigned worker_id, duct_engine_t *e,
                                     duct_proto_t *proto, void *user_ctx, uintptr_t arg)
{
    auto m = duct_msg_new_kind(proto_post, s_msg_exec_proto_post);
    duct_do_if(!m, return rc_no_memory);
    m->e = e;
    m->proto = proto;
    m->user_ctx = user_ctx;
    m->arg = arg;
    if (duct_worker_post_ctrl(worker_id, m))
        return rc_ok;
    duct_msg_done(m);
    return rc_invalid_order;
}

/** @brief Host-driven invoke payload: @c fn
 *  gets the same full-commit treatment as any response-producing callback,
 *  not on_error/on_send_done's control-only one.
 */
duct_msg_chain_decl(duct_msg_session_invoke,
    duct_handle_t                tok;
    duct_session_fn             fn;
    void                        *ctx;
    duct_session_invoke_done_fn on_done;
    void                        *done_ctx;
);

static duct_exec_rc_t s_msg_exec_session_invoke(void *self)
{
    auto m = (duct_msg_session_invoke *)self;
    auto stok = (duct_session_handle_t){ .word = m->tok };
    auto s = duct_session_attached_by_handle(stok);
    duct_result_t rc = rc_closed;
    if (s) {
        duct_response_t out;
        duct_response_reset(&out);
        rc = m->fn(s, &out, m->ctx);
        duct_response_commit(s, duct_conn_id_primary, duct_stream_id_default, &out);
    }
    if (m->on_done)
        m->on_done(rc, m->done_ctx);
    return duct_msg_done(m);
}

/** @brief Report a dialed open that never ran as lost with @c rc_closed. */
static void s_ctrl_abandon_session_open(duct_msg_session_open *m)
{
    if (m->dialed)
        duct_session_dial_lost(duct_proto_cfg_of(m->proto), m->user_ctx, rc_closed);
    duct_proto_release(m->proto);
}

/** @brief Complete an invoke that never ran with @c rc_closed. */
static void s_ctrl_abandon_session_invoke(duct_msg_session_invoke *m)
{
    if (m->on_done)
        m->on_done(rc_closed, m->done_ctx);
}

/** @brief Give a stranded log line's node back: the pool block, or the heap. */
static void s_ctrl_abandon_log_line(duct_msg_log_line *m)
{
    if (m->blk == duct_blk_none)
        duct_msg_done(m);
    else
        duct_block_pool_release(&s_wmod.log_blocks, m->blk, 0u);
}

/** @brief Give a stranded flush task's node back; the tally it answers is the
 *  waiting thread's own storage, so there is nothing to undo. */
static void s_ctrl_abandon_log_flush(duct_msg_log_flush *m)
{
    duct_msg_done(m);
}

/* One case per kind of the ctrl list, calling its handler on the message cast to the kind's type; the
 * kinds of the io list stand as bare cases with nothing to give back. */
#define s_ctrl_abandon_case(name) \
    case msg_kind_##name: s_ctrl_abandon_##name((duct_msg_##name *)msg); break;
#define s_ctrl_abandon_other(name) case msg_kind_##name:

/* The io kinds stay bare because s_engine_halt_threads joins io threads before workers finish
 * draining ctrl_stack; pre_parse holds fd, box->inflight, listener pre_conn_refs, and possibly
 * proto, so it must drain before duct_listener_destroy_chain runs ahead of worker cleanup. */
static void s_ctrl_msg_abandon(duct_msg_t *msg)
{
    duct_fatal((uintptr_t)msg->arg >= msg_kind_count);
    switch ((duct_msg_kind_t)(uintptr_t)msg->arg) {
    case msg_kind_plain:
    case msg_kind_embedded:
    duct_msg_sweep_io(s_ctrl_abandon_other)
        break;
    duct_msg_sweep_ctrl(s_ctrl_abandon_case)
    }
}
#undef s_ctrl_abandon_case
#undef s_ctrl_abandon_other

bool duct_worker_post_session_invoke(unsigned worker_id, const duct_session_handle_t *tok,
                                        duct_session_fn fn, void *ctx,
                                        duct_session_invoke_done_fn on_done, void *done_ctx)
{
    auto m = duct_msg_new_kind(session_invoke, s_msg_exec_session_invoke);
    if (!m) {
        if (on_done)
            on_done(rc_no_memory, done_ctx);
        return false;
    }
    m->tok = tok->word;
    m->fn = fn;
    m->ctx = ctx;
    m->on_done = on_done;
    m->done_ctx = done_ctx;
    if (!duct_worker_post_ctrl(worker_id, m)) {
        s_ctrl_abandon_session_invoke(m);
        duct_msg_done(m);
        return false;
    }
    return true;
}

duct_result_t duct_stream_close(duct_session_t *s, duct_conn_id_t conn_id,
                                duct_stream_id_t stream_id)
{
    duct_do_if(!s, return rc_invalid_arg);
    s_ctl_send_fin(s, conn_id, stream_id, fl_frame_fin, stream_err_none);
    duct_session_stream_close(s, stream_id, close_normal);
    return rc_ok;
}

duct_result_t duct_stream_reset(duct_session_t *s, duct_conn_id_t conn_id,
                                duct_stream_id_t stream_id, duct_stream_error_t err)
{
    duct_do_if(!s, return rc_invalid_arg);
    s_ctl_send_fin(s, conn_id, stream_id, fl_frame_rst, err);
    duct_session_stream_close(s, stream_id, close_peer);
    return rc_ok;
}

/* A close with nothing parked ahead of it and room for its close_notify posts
 * at once, and so does one whose node finds no memory, its alert staged where
 * the ring or the park takes it. */
void duct_worker_conn_close(duct_conn_handle_t handle, duct_close_reason_t reason)
{
    auto conn = duct_conn_by_handle(handle);
    auto seq = conn && duct_conn_tx_olb(conn)
                    && (reason == close_normal || reason == close_peer || reason == close_protocol_error)
             ? s_tx_seq_of(conn) : (tx_seq_ref_t){};
    if (seq.next) {
        if ((*seq.next != *seq.serve || !s_close_ready(conn, reason))
            && s_retry_close_save(s_this_worker, conn, reason))
            return;
        s_close_notify(conn, reason);
    }
    duct_io_post_close_request(&handle, reason);
}

duct_result_t duct_conn_close(duct_session_t *s, duct_conn_id_t conn_id,
                              duct_close_reason_t reason)
{
    duct_do_if(conn_id >= duct_session_max_legs, return rc_invalid_arg);
    auto handle = duct_session_conn_at(s, conn_id);
    if (!handle.word)
        return rc_ok;
    duct_worker_conn_close(handle, reason);
    return rc_ok;
}

/** @brief I/O thread owning this session's legs; @c conn_io_none when none is live.
 *  Every attach posts to the io_id of a leg already attached, so one session's
 *  legs share one thread and any live leg answers for it.
 */
static unsigned s_session_io_id(const duct_session_t *s)
{
    duct_conn_handle_t handle;
    duct_session_for_each_leg(s, i, handle) {
        auto conn = duct_conn_by_handle(handle);
        if (conn)
            return conn->io_id;
    }
    return conn_io_none;
}

duct_result_t duct_conn_attach_inter(duct_session_t *s, duct_conn_id_t conn_id)
{
    duct_do_if(conn_id >= duct_session_max_legs, return rc_invalid_arg);
    bool occupied = duct_session_conn_at(s, conn_id).word != 0u;
    duct_do_if(occupied, return rc_invalid_order);
    auto io_id = s_session_io_id(s);
    duct_do_if(io_id == conn_io_none, return rc_invalid_order);
    auto cap = duct_proto_cfg_of(s->proto)->max_response;
    bool fits = cap == 0u || duct_host_egress_fits(cap);
    duct_do_if(!fits, return rc_invalid_arg);
    auto stok = duct_session_handle_from_live(s);
    return duct_io_post_attach_inter(io_id, &stok, conn_id, s->proto)
         ? rc_ok : rc_no_memory;
}

/** @brief Attach caller-owned @p fd as an @p xport leg at @p conn_id.
 *  Closes @p fd on every rejection, so ownership transfers whatever the answer.
 *  A packet fd needs a protocol that carries a wire, and the wire the leg binds,
 *  @p leg_wire or the protocol's own, has to fit @p xport's framing: either
 *  failure answers @c rc_invalid_arg.
 */
static duct_result_t s_attach_fd_as(duct_session_t *s, duct_conn_id_t conn_id,
                                    duct_sock_t fd, duct_xport_t xport,
                                    const duct_wire_t *leg_wire)
{
    if (conn_id >= duct_session_max_legs || fd == duct_sock_bad) {
        duct_sock_close(fd);
        return rc_invalid_arg;
    }
    auto cfg = s->proto ? duct_proto_cfg_of(s->proto) : nullptr;
    if (!cfg) {
        duct_sock_close(fd);
        return rc_invalid_order;
    }
    if ((duct_xport_needs_wire(xport) && !cfg->wire)
        || !duct_wire_framing_fits_xport(leg_wire ? leg_wire : cfg->wire, xport)) {
        duct_sock_close(fd);
        return rc_invalid_arg;
    }
    if (duct_session_conn_at(s, conn_id).word) {
        duct_sock_close(fd);
        return rc_invalid_order;
    }
    auto io_id = s_session_io_id(s);
    if (io_id == conn_io_none) {
        duct_sock_close(fd);
        return rc_invalid_order;
    }
    auto stok = duct_session_handle_from_live(s);
    return duct_io_post_attach_fd(io_id, &stok, conn_id, fd, xport, s->proto,
                                  leg_wire)
         ? rc_ok : rc_no_memory;
}

duct_result_t duct_conn_attach_fd(duct_session_t *s, duct_conn_id_t conn_id, duct_sock_t fd)
{
    return s_attach_fd_as(s, conn_id, fd, x_raw, nullptr);
}

duct_result_t duct_conn_attach_packet_fd(duct_session_t *s, duct_conn_id_t conn_id,
                                          duct_sock_t fd, const duct_wire_t *leg_wire)
{
    return s_attach_fd_as(s, conn_id, fd, x_raw_packet, leg_wire);
}

duct_result_t duct_conn_set_tx_prefix(duct_session_t *s, duct_conn_id_t conn_id,
                                      duct_view_u8 prefix)
{
    duct_do_if(conn_id >= duct_session_max_legs, return rc_invalid_arg);
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    duct_do_if(!conn, return rc_invalid_order);
    auto sc = duct_conn_sealed_ctx(conn);
    duct_do_if(!sc || !sc->codec, return rc_invalid_order);
    auto codec = sc->codec;
    duct_do_if(codec->tx_prefix_len == 0u || !prefix.data
              || prefix.size != codec->tx_prefix_len, return rc_invalid_arg);
    memcpy(codec->prefix, prefix.data, prefix.size);
    return rc_ok;
}

duct_result_t duct_conn_path_mtu(duct_session_t *s, duct_conn_id_t conn_id, uint16_t *out)
{
    duct_do_if(conn_id >= duct_session_max_legs, return rc_invalid_arg);
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    duct_do_if(!conn, return rc_invalid_order);
    if (conn->xport_type != x_tcp && conn->xport_type != x_udp_peer)
        return rc_not_supported;
    duct_do_if(duct_has(duct_conn_state(conn), fl_conn_hopping), return rc_again);
    return duct_io_path_mtu(conn, out) ? rc_ok : rc_invalid_order;
}

duct_result_t duct_conn_addrs(duct_session_t *s, duct_conn_id_t conn_id,
                              duct_peer_t *local, duct_peer_t *remote)
{
    duct_do_if(conn_id >= duct_session_max_legs, return rc_invalid_arg);
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    duct_do_if(!conn, return rc_invalid_order);
    if (conn->xport_type != x_tcp && conn->xport_type != x_udp_peer
        && conn->xport_type != x_udp_shared)
        return rc_not_supported;
    duct_do_if(duct_has(duct_conn_state(conn), fl_conn_hopping), return rc_again);
    return duct_io_addrs(conn, local, remote);
}

duct_result_t duct_conn_hop_dgram(duct_session_t *s, duct_conn_id_t conn_id,
                                  const char *addr, uint32_t egress_if)
{
    duct_do_if(conn_id >= duct_session_max_legs, return rc_invalid_arg);
    auto w = s_this_worker;
    duct_do_if(!w || s->worker_id != w->worker_id, return rc_invalid_order);
    auto h = duct_session_conn_at(s, conn_id);
    auto conn = duct_conn_by_handle(h);
    duct_do_if(!conn || duct_conn_phase(conn) >= conn_quiesced, return rc_invalid_order);
    if (conn->xport_type != x_udp_peer)
        return rc_not_supported;
    if (duct_has(duct_conn_state(conn), fl_conn_hopping))
        return rc_again;
    duct_peer_t peer = {};
    if (addr && *addr) {
        if (!duct_connect_parse_peer(addr, &peer))
            return rc_invalid_arg;
    } else {
        auto rx = duct_conn_rx_olb(conn);
        peer = rx ? rx->peer : (duct_peer_t){};
        if (!peer.family && duct_io_addrs(conn, nullptr, &peer) != rc_ok)
            return rc_invalid_order;
    }
#if !DUCT_EVENTS_MODEL_IOCP
    if (w->tx_train.frames && w->tx_train.conn.word == h.word) {
        s_tx_train_flush(w);
        duct_do_if(!s->proto || duct_conn_phase(conn) >= conn_quiesced,
                   return rc_invalid_order);
    }
#endif
    return duct_io_dgram_hop_start(conn, h, &peer, egress_if);
}

bool duct_conn_hopping(const duct_session_t *s, duct_conn_id_t conn_id)
{
    duct_do_if(conn_id >= duct_session_max_legs, return false);
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    return conn && duct_has(duct_conn_state(conn), fl_conn_hopping);
}

duct_result_t duct_conn_tcp_congestion(duct_session_t *s, duct_conn_id_t conn_id,
                                       char out[duct_tcp_cc_name_max])
{
    duct_do_if(conn_id >= duct_session_max_legs, return rc_invalid_arg);
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    duct_do_if(!conn, return rc_invalid_order);
    if (conn->xport_type != x_tcp)
        return rc_not_supported;
    return duct_io_tcp_congestion(conn, out);
}

duct_result_t duct_conn_tcp_stats(duct_session_t *s, duct_conn_id_t conn_id, duct_tcp_stats_t *out)
{
    duct_do_if(conn_id >= duct_session_max_legs, return rc_invalid_arg);
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    duct_do_if(!conn, return rc_invalid_order);
    if (conn->xport_type != x_tcp)
        return rc_not_supported;
    return duct_io_tcp_stats(conn, out);
}

duct_result_t duct_conn_set_ack_timeout(duct_session_t *s, duct_conn_id_t conn_id, uint32_t ms)
{
    duct_do_if(conn_id >= duct_session_max_legs || ms > (uint32_t)INT32_MAX,
               return rc_invalid_arg);
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    duct_do_if(!conn, return rc_invalid_order);
    if (conn->xport_type != x_tcp)
        return rc_not_supported;
    return duct_io_tcp_ack_timeout(conn, ms);
}

/** @brief Return the GSO record ceiling of vnet leg @p conn: its wire's @c max_frame capped at 65535, bytes. */
static uint16_t s_gso_ceiling(const duct_conn_t *conn)
{
    return (uint16_t)duct_min(conn->wire->max_frame, (size_t)UINT16_MAX);
}

duct_result_t duct_conn_set_gso(duct_session_t *s, duct_conn_id_t conn_id, uint16_t max)
{
    duct_do_if(conn_id >= duct_session_max_legs, return rc_invalid_arg);
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    duct_do_if(!conn, return rc_invalid_order);
    duct_do_if(!conn->vnet_hdr_len, return rc_not_supported);
    uint16_t ceiling = s_gso_ceiling(conn);
    duct_do_if(max > ceiling, return rc_invalid_arg);
    duct_atomic_store(&conn->vnet_gso, max, relaxed);
    return rc_ok;
}

uint16_t duct_conn_gso_max(const duct_session_t *s, duct_conn_id_t conn_id)
{
    auto conn = conn_id < duct_session_max_legs ? duct_conn_by_handle(duct_session_conn_at(s, conn_id))
                                                : nullptr;
    return conn && conn->vnet_hdr_len ? s_gso_ceiling(conn) : 0u;
}

bool duct_conn_has_vnet_uso(const duct_session_t *s, duct_conn_id_t conn_id)
{
    auto conn = conn_id < duct_session_max_legs ? duct_conn_by_handle(duct_session_conn_at(s, conn_id))
                                                : nullptr;
    return conn && conn->vnet_hdr_len && duct_has(duct_conn_state(conn), fl_conn_vnet_uso);
}

duct_result_t duct_conn_set_uso(duct_session_t *s, duct_conn_id_t conn_id, bool on)
{
    duct_do_if(conn_id >= duct_session_max_legs, return rc_invalid_arg);
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    duct_do_if(!conn, return rc_invalid_order);
    duct_do_if(!conn->vnet_hdr_len, return rc_not_supported);
    if (on)
        duct_conn_state_set(conn, fl_conn_vnet_uso_tx);
    else
        duct_conn_state_clear(conn, fl_conn_vnet_uso_tx);
    return rc_ok;
}

duct_result_t duct_conn_set_dgram_env(duct_session_t *s, duct_conn_id_t conn_id, bool on)
{
    duct_do_if(conn_id >= duct_session_max_legs, return rc_invalid_arg);
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    duct_do_if(!conn, return rc_invalid_order);
    auto codec = conn->wire && conn->wire->unseal ? s_tls_codec(conn) : nullptr;
    duct_do_if(!codec || !codec->env_capable, return rc_not_supported);
    codec->env_on = on;
    return rc_ok;
}

uint64_t duct_conn_dgram_remote_q(const duct_session_t *s, duct_conn_id_t conn_id, uint64_t now)
{
    if (conn_id >= duct_session_max_legs)
        return 0u;
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    auto sc = conn ? duct_conn_sealed_ctx(conn) : nullptr;
    auto codec = sc ? sc->codec : nullptr;
    if (!codec || !codec->owd.remote_q_have
        || now - codec->owd.remote_q_at > duct_owd_stale_ns)
        return 0u;
    return codec->owd.remote_q_ns;
}

duct_result_t duct_conn_tx_end(duct_session_t *s, duct_conn_id_t conn_id,
                               duct_tx_pos_t *out, size_t *queued)
{
    duct_do_if(conn_id >= duct_session_max_legs, return rc_invalid_arg);
    auto h = duct_session_conn_at(s, conn_id);
    auto conn = duct_conn_by_handle(h);
    if (!conn)
        return rc_invalid_order;
    auto tx = duct_conn_tx_olb(conn);
    if (!tx)
        return rc_not_supported;
    *out = (duct_tx_pos_t){ .at = tx->stream_end, .leg = h.word };
    *queued = duct_olb_tx_published(tx);
    return rc_ok;
}

bool duct_conn_tx_sent(duct_session_t *s, duct_conn_id_t conn_id, duct_tx_pos_t pos)
{
    if (conn_id >= duct_session_max_legs)
        return true;
    auto h = duct_session_conn_at(s, conn_id);
    auto conn = h.word == pos.leg ? duct_conn_by_handle(h) : nullptr;
    auto tx = conn ? duct_conn_tx_olb(conn) : nullptr;
    return !tx || duct_olb_tx_drained(tx) >= pos.at;
}

bool duct_conn_tx_fits(duct_session_t *s, duct_conn_id_t conn_id, size_t size)
{
    if (conn_id >= duct_session_max_legs)
        return true;
    auto handle = duct_session_conn_at(s, conn_id);
    auto conn = duct_conn_by_handle(handle);
    if (!conn || !duct_conn_tx_olb(conn))
        return true;
    auto cfg = duct_proto_cfg_of(s->proto);
    size_t need = 0u;
    if (!s_tx_frame_need(conn, size, &need)
        || duct_ckd_add(&need, need, duct_worker_admit_need(s->proto, duct_admit_slots(cfg))))
        return false;
    return s_admit_leg_room_flushed(handle, conn, need);
}

size_t duct_conn_tx_quantum(duct_session_t *s, duct_conn_id_t conn_id)
{
    if (conn_id >= duct_session_max_legs)
        return 0u;
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    auto tx = conn ? duct_conn_tx_olb(conn) : nullptr;
    return tx ? duct_x_sock_tx_quantum(duct_x_sock_tx_of(tx)) : 0u;
}

uint64_t duct_conn_tx_unsent(duct_session_t *s, duct_conn_id_t conn_id)
{
    if (conn_id >= duct_session_max_legs)
        return duct_tx_unsent_unread;
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    if (!conn || conn->xport_type != x_tcp)
        return duct_tx_unsent_unread;
    return duct_io_tx_unsent(conn);
}

size_t duct_conn_tx_cap(duct_session_t *s, duct_conn_id_t conn_id)
{
    if (conn_id >= duct_session_max_legs)
        return 0u;
    auto conn = duct_conn_by_handle(duct_session_conn_at(s, conn_id));
    auto tx = conn ? duct_conn_tx_olb(conn) : nullptr;
    /* The logical wire budget — the protocol's own ceiling where it named
     * one — not the region the carve placed descriptors and arena in. */
    return tx ? duct_olb_tx_byte_cap(tx) : 0u;
}

duct_conn_counters_t duct_conn_counters(const duct_session_t *s, duct_conn_id_t conn_id)
{
    return conn_id < duct_session_max_legs ? duct_session_counters(s)[conn_id]
                                           : (duct_conn_counters_t){};
}

bool duct_session_closing(const duct_session_t *s)
{
    return duct_atomic_load(&s->state, acquire) != sess_attached;
}

duct_result_t duct_conn_attach_device(duct_session_t *s, duct_conn_id_t conn_id,
                                      const duct_device_ops_t *ops)
{
    duct_do_if(!ops->release, return rc_invalid_arg);
    bool usable = ops->wait_handle && ops->read
               && (ops->write_reserve != nullptr) == (ops->write_commit != nullptr);
    duct_do_if(!usable, ops->release(ops->ctx); return rc_invalid_arg);
    duct_do_if(ops->rx_span > duct_ipv4_len_max || ops->rx_span > duct_device_rx_span_max,
               ops->release(ops->ctx); return rc_invalid_arg);
    duct_do_if(conn_id >= duct_session_max_legs,
               ops->release(ops->ctx); return rc_invalid_arg);
    bool occupied = duct_session_conn_at(s, conn_id).word != 0u;
    duct_do_if(occupied, ops->release(ops->ctx); return rc_invalid_order);
    auto io_id = s_session_io_id(s);
    duct_do_if(io_id == conn_io_none, ops->release(ops->ctx); return rc_invalid_order);
    auto stok = duct_session_handle_from_live(s);
    return duct_io_post_attach_device(io_id, &stok, conn_id, ops, s->proto)
         ? rc_ok : rc_no_memory;
}

duct_result_t duct_conn_attach_connect(duct_session_t *s, duct_conn_id_t conn_id,
                                        const char *addr, duct_xport_t xport,
                                        duct_view_u8 tx_prefix, const char *tcp_congestion,
                                        uint32_t egress_if, const duct_wire_t *leg_wire)
{
    duct_do_if(conn_id >= duct_session_max_legs || !addr, return rc_invalid_arg);
    duct_do_if(leg_wire && !duct_wire_framing_fits_xport(leg_wire, xport), return rc_invalid_arg);
    bool occupied = duct_session_conn_at(s, conn_id).word != 0u;
    duct_do_if(occupied, return rc_invalid_order);
    auto io_id = s_session_io_id(s);
    duct_do_if(io_id == conn_io_none, return rc_invalid_order);
    auto live = duct_session_handle_from_live(s);
    auto seed = (duct_conn_intent_t){
        .kind = intent_leg, .proto = s->proto, .leg_wire = leg_wire,
        .xport = xport, .egress_if = egress_if,
        .worker = conn_worker_none,
        .leg = { .hsession = live.word, .conn_id = conn_id },
    };
    size_t cc_len = tcp_congestion ? strnlen(tcp_congestion, sizeof seed.leg.tcp_congestion) : 0u;
    duct_do_if(cc_len == sizeof seed.leg.tcp_congestion, return rc_invalid_arg);
    if (!duct_seal_prefix_set(&seed.tx_prefix, tx_prefix))
        return rc_invalid_arg;
    if (cc_len)
        memcpy(seed.leg.tcp_congestion, tcp_congestion, cc_len);
    return duct_connect_start(io_id, addr, &seed, duct_proto_cfg_of(s->proto)->connect_timeout_ms);
}

void duct_response_commit(duct_session_t *s,
                          duct_conn_id_t in_conn,
                          duct_stream_id_t in_stream,
                          duct_response_t *out)
{
    duct_do_if(!s, return);
    duct_do_if(!s_this_worker, return);
    duct_discard s_response_take(s, out, in_conn, in_stream, fl_frame_none, nullptr, nullptr);
}

