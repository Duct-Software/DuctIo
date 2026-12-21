/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_io.c
 *  @brief Transport executor: accepts, connects, and joins conns, drains
 *  RX into the OLB, drains TX out of it, and decides when a conn or
 *  listener drives.
 *
 *  A worker asking the I/O thread to act on a conn posts one message onto
 *  that thread's own stack; repeated requests for the same conn coalesce
 *  into one pending bit. Each accepted conn lands on a worker chosen by
 *  its pool index modulo the worker count.
 */

#include "duct_io.h"
#include "duct_xport.h"
#include "duct_conn_block.h"
#include "duct_dgram_rec.h"
#include "duct_events.h"
#include "duct_frame_rx.h"
#include "duct_x_slot.h"
#include "duct_hash.h"
#include "duct_join.h"
#include "duct_listener.h"
#include "duct_logger.h"
#include "duct_log.h"
#include "duct_olb_rx.h"
#include "duct_olb_tx.h"
#include "duct_pre_conn.h"
#include "duct_protocol.h"
#include "duct_proto.h"
#include "duct_relay.h"
#include "duct_session.h"
#include "duct_span.h"
#include "duct_stats.h"
#include "duct_timer.h"
#include "duct_vmq.h"
#include "duct_vnet.h"
#include "duct_wfq_msg.h"

#if DUCT_RUNTIME_STATS
#include "duct_runtime_stats.h"
#include "duct_worker.h"
#endif

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h> /* duct_sock_close is a macro alias for close(). */

/* Berkeley socket shapes mirrored by Winsock, so the peer and
 * sockaddr conversions below stay portable across both; only the header
 * differs. */
#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <afunix.h>
#else
    #include <netinet/in.h>
    #include <sys/socket.h>
    #include <sys/un.h>
#endif

/** @brief One I/O thread's post target: any thread pushes a message onto
 *  its stack and kicks its events handle when the thread may be parked. The
 *  events handle is opaque backend state the thread allocates for itself.
 */
typedef struct duct_io_trunk {
    duct_msg_stack_t    stack;
    bool _Atomic        parked;  /**< Park announcement: true while the
                                   *  thread's next event wait can block. Set
                                   *  by @ref duct_io_work_pending ahead of
                                   *  that wait, cleared by
                                   *  @ref duct_io_on_tick on the next pass. */
    duct_events_env_t  *events;
} duct_io_trunk_t;

/** @brief Message that puts an io thread's parked listeners back on its
 *  readiness set.
 *  One is embedded per io thread. @c latch keeps it at most once in flight: a
 *  poster's exchange from 0 to 1 pushes it, and its exec takes the latch back
 *  first.
 */
duct_msg_chain_decl(duct_msg_rx_resume, uint32_t _Atomic latch);

/** @brief One io thread's fixed pre-conn slab: every pending dial and parked
 *  probe of the thread, a record and a probe-peek tail each, outside any conn
 *  block so the admission stage never spends a @c duct_max_conns slot.
 *  The owning thread alone takes and frees records — the whole-engine teardown
 *  walk runs with the threads joined — so the free stack carries no atomic.
 */
typedef struct duct_pre_conn_slab {
    duct_ptr_t(duct_pre_conn_t) slots;      /**< The records, @c n of them. */
    duct_ptr_t(uint8_t)         peeks;      /**< Probe-peek tails, @c duct_preconn_peek_max
                                             *  each, slot i's at its @c i * the tail. */
    duct_ptr_t(uint32_t)        free_stack; /**< Indices of the records not taken. */
    uint32_t                    free_n,     /**< Records the stack still holds. */
                                n;          /**< Records the slab was made with. */
} duct_pre_conn_slab_t;

/** @brief Retired hop sockets one io thread keeps draining at once. Live
 *  generations at once = swap rate x reap hold; the stand's threshold
 *  crossing measured ~65 swaps/s, so a 250 ms hold keeps ~16 alive and 64
 *  slots carry the double plus the extensions a flow-controlled rx ring
 *  adds, the oldest force-closed on overflow. */
static constexpr unsigned duct_sock_reap_slots = 64u;

/** @brief How long a retired socket stays open past its swap. The bound is
 *  the straggler band's own life: the roam candidate's trip (half a round
 *  trip), the peer's classify-and-promote of it (measured ~50 ms, its
 *  accepted-seq watermark gate), and the air time of the last datagram the
 *  peer addressed to the old tuple before it switched (a full round trip).
 *  The stand measured that sum at ~220 ms; 250 ms carries the margin. The
 *  close itself stays soft -- the reap pass drains first and extends the
 *  hold when the band cannot land yet -- so the number bounds the wait, the
 *  drained-dry proof closes. */
static constexpr uint64_t duct_sock_reap_hold_ns = 250u * 1000u * 1000u;

/** @brief The tick's wake bound while a wheel entry exists. A swap strands
 *  the in-flight window on the retired socket, and the strand's datagrams
 *  land in the conn's ring only when a drain pass reaches that socket -- the
 *  live leg's drives do not reach it while the peer still feeds the old
 *  tuple, which on a download-heavy conn is nearly every datagram. The pass
 *  therefore wakes at this quantum, so a datagram waits one quantum past its
 *  arrival instead of one reap hold: the delivery keeps the wire's pace and
 *  its order, and the loaded RTT stops riding the reap hold. The reap's own
 *  deadline wake rides the same bound. */
static constexpr uint32_t duct_sock_band_drain_ms = 10u;

/** @brief One wheel entry: a retired socket, the owning conn's tag word its
 *  drains resolve through, and the earliest close time. */
typedef struct {
    duct_sock_t     fd;      /**< The retired socket. */
    uint64_t        tag;     /**< The owning conn's tag word; its rx drains. */
    struct timespec reap_at; /**< Earliest close time. */
} duct_sock_reap_t;

/** @brief The io thread's socket wheel: the retired @c x_udp_peer sockets
 *  still owed their straggler bands, FIFO by deadline, each closed by the
 *  tick's single reap pass once its hold has run. */
typedef struct {
    duct_sock_reap_t slot[duct_sock_reap_slots];
    unsigned head,           /**< The oldest entry, the next reap's. */
             n;              /**< Entries the wheel holds. */
} duct_sock_wheel_t;

/** @brief Transport executor state. */
typedef struct duct_io {
    bool _Atomic           shutdown;
    unsigned _Atomic       started;       /**< Start rendezvous: 0 pending, 1
                                           *  running, 2 the events backend
                                           *  failed to start. */
    int                    cpu;           /**< Logical cpu this thread placed
                                           *  itself on, -1 unpinned. Written
                                           *  once ahead of the release store
                                           *  of @c started, which
                                           *  @ref duct_engine_thread_cpu
                                           *  relies on. */
    duct_io_trunk_t     trunk;
    duct_frame_rx_ctx_t    frame_rx;
    duct_wfq_route_t     route;
    pthread_t              thread;
    duct_timers_t          timers;
    duct_sock_wheel_t      socks;         /**< The retired hop sockets' wheel. */
    duct_pre_conn_t       *pre_conns;       /**< Pending dial and
                                              *  probe-wait admissions. */
    duct_pre_conn_slab_t  pre_conn_slab;    /**< The records those admissions
                                              *  come from, a fixed per-thread
                                              *  slab outside any conn block. */
    duct_listener_t        *listeners;
    struct duct_device_leg *devices;      /**< Device legs this thread carries,
                                           *  carved in their conns' blocks and
                                           *  linked through their @c prev and
                                           *  @c next. */
    duct_x_slot_pool_t     device_rx;     /**< The thread's one device rx pool,
                                           *  every leg's reads landing in it;
                                           *  live between the first spanning
                                           *  device it carries and the engine's
                                           *  cleanup. */
    bool                   device_rx_live;
    duct_x_slot_pool_t    *held_pool;    /**< Pool the slots in @c held come
                                           *  from, the drained listener's; null
                                           *  while none are held. */
    duct_msg_rx_resume     rx_resume;    /**< Resume a stalled pool's slot
                                           *  return posts this thread. */
    struct timespec        sweep_at;     /**< Earliest time of the next sweep of this
                                           *  thread's slot pools. The tick tests it on
                                           *  each pass; no timer holds it. */
    uint32_t               held[duct_dgram_rx_batch], /**< Slots checked out for
                                           *  the batch in flight; an entry goes
                                           *  @c treiber_empty once the lane
                                           *  owns that slot. */
                           n_held;       /**< Entries of @c held in use. Zero
                                           *  between batches;
                                           *  @ref duct_io_rx_slots_acquire
                                           *  refuses to start on top of a
                                           *  non-zero one. */
    duct_ptr_t(uint8_t)    vnet_hdr;     /**< Owner of a vnet leg's header scratch.
                                           *  @ref duct_vnet_hdr_max bytes on the
                                           *  owner cacheline, released with the
                                           *  trunk. */
    duct_view_u8           vnet_hdr_span; /**< The scratch lent to a read: the
                                           *  reading conn's @c vnet_hdr_len at
                                           *  each reserve. The kernel writes the
                                           *  @c virtio_net_hdr here, the packet
                                           *  into the leg's ring. */
    duct_ptr_t(uint8_t)    dgram_scratch; /**< Read buffer of a datagram read that finds
                                           *  no RX slot. Null until the first such
                                           *  read, made by @ref duct_io_dgram_rx_scratch
                                           *  and freed by @ref duct_io_cleanup. */
#if DUCT_RUNTIME_STATS
    duct_io_rt_t           rtstats;
    bool                    spinning;       /**< True while the last pass
                                              *  was busy-spinning. */
#endif
} duct_io_t;

/** @brief State of the io module, one per process. */
typedef struct {
    duct_io_t *xports; /**< The io objects, one for each io thread; nullptr before the engine's init and after its cleanup. */
    unsigned   n_io;   /**< Entries of @c xports; 0 outside an engine's life. */
    unsigned _Atomic accept_parked; /**< Count of stream listeners parked for want of a
                                      *  descriptor, across io threads. A closing socket
                                      *  posts the resume while it is not 0. */
} duct_io_module_state_t;

static duct_io_module_state_t s_imod;

static thread_local duct_io_t *s_io_this;

#if DUCT_RUNTIME_STATS
const duct_io_rt_t *duct_io_rtstats(unsigned io_id)
{
    if (io_id >= s_imod.n_io)
        return nullptr;
    return &s_imod.xports[io_id].rtstats;
}

void duct_io_rtstat_wfq_push_full_inc(void)
{
    duct_rtstat_obj_inc(s_io_this, rtstats.wfq_push_full, 1);
}

void duct_io_rtstat_fence_push_full_inc(void)
{
    duct_rtstat_obj_inc(s_io_this, rtstats.fence_push_full, 1);
}

void duct_io_rtstat_busy_track(bool in_window)
{
    auto t = s_io_this;
    duct_rtstat_obj_inc(t, rtstats.loop_pass, 1);
    if (in_window != t->spinning) {
        if (in_window)
            duct_rtstat_obj_inc(t, rtstats.busy_enter, 1);
        else
            duct_rtstat_obj_inc(t, rtstats.busy_exit, 1);
        t->spinning = in_window;
    }
    if (in_window)
        duct_rtstat_obj_inc(t, rtstats.busy_spin, 1);
}
#endif

/** @brief Add @p tally to this io thread's segmented-write counters. */
static inline void s_rtstat_gso([[maybe_unused]] duct_x_gso_tally_t tally)
{
    duct_rtstat_obj_inc(s_io_this, rtstats.dgram_tx_gso_writes, tally.writes);
    duct_rtstat_obj_inc(s_io_this, rtstats.dgram_tx_gso_dgrams, tally.dgrams);
}

/** @brief Count one coalesced read of @p n bytes cut at @p seg on this io thread. */
static inline void s_rtstat_gro([[maybe_unused]] size_t n, [[maybe_unused]] size_t seg)
{
    duct_rtstat_obj_inc(s_io_this, rtstats.dgram_rx_gro_reads, 1);
    duct_rtstat_obj_inc(s_io_this, rtstats.dgram_rx_gro_dgrams, (n + seg - 1u) / seg);
}

/** A conn's tag encodes its pool index with a truncated generation above
 *  it as one plain integer. A slot that closes and is reused right away
 *  gets a fresh generation, so a stale tag left over from the same
 *  readiness batch resolves to nothing. The truncated generation
 *  outlasts any realistic recycle count for one slot.
 */
static constexpr unsigned xport_conn_tag_shift = 2u;
static constexpr unsigned xport_conn_gen_bits = 60u - hconn_idx_bits;
static constexpr uint64_t xport_conn_gen_mask = (1ull << xport_conn_gen_bits) - 1;
static constexpr uint64_t xport_conn_idx_mask = (1ull << hconn_idx_bits) - 1;

static inline uint64_t s_conn_tag_word(duct_conn_t *conn)
{
    uint64_t gen = duct_gen_req_gen(duct_atomic_load(duct_conn_gen_req(conn), relaxed)) & xport_conn_gen_mask;
    return (gen << (hconn_idx_bits + xport_conn_tag_shift))
         | ((uint64_t)duct_conn_idx_get(conn) << xport_conn_tag_shift);
}

/** @brief Resolves a packed idx+generation word back to its conn.
 *  @return nullptr if the slot was torn down and reissued since the
 *  word was minted.
 */
static inline duct_conn_t *s_conn_from_tag(void *tag)
{
    uint64_t word = (uint64_t)(uintptr_t)tag;
    unsigned idx = (unsigned)((word >> xport_conn_tag_shift) & xport_conn_idx_mask);
    auto conn = duct_conn_by_idx(idx);
    duct_do_if(!conn, return nullptr);
    uint64_t gen = (word >> (hconn_idx_bits + xport_conn_tag_shift)) & xport_conn_gen_mask;
    uint64_t cur = duct_gen_req_gen(duct_atomic_load(duct_conn_gen_req(conn), acquire));
    return (cur & xport_conn_gen_mask) == gen ? conn : nullptr;
}

static bool s_conn_close(duct_io_t *t, duct_conn_t *conn, duct_close_reason_t reason);
static bool s_conn_register(duct_io_t *t, duct_conn_t *conn, bool promote);
static void s_close_fd(duct_sock_t fd, bool abort);
static duct_conn_t *
s_conn_prepare(duct_listener_t *listener, const duct_peer_t *peer,
               duct_view_u8 payload, const duct_proto_t *proto,
               duct_xport_t xport, duct_sock_t fd, bool promote,
               uint32_t worker_id, const duct_wire_t *leg_wire);
static void s_rx_start(duct_conn_t *conn);
static void s_tx_start(duct_conn_t *conn);
static void s_pre_conn_free(duct_io_t *t, duct_pre_conn_t *pre_conn);
static duct_pre_conn_t *s_pre_conn_take(duct_io_t *t);
static uint8_t *s_pre_conn_peek_tail(duct_io_t *t, duct_pre_conn_t *pre_conn);
static duct_exec_rc_t s_pre_conn_timeout_fire(void *arg);
static unsigned s_dgram_peer_idx(const duct_peer_t *peer);
static bool s_dgram_peer_find(duct_listener_t *listener, const duct_peer_t *peer,
                              duct_conn_t **out_conn, bool *out_candidate,
                              uint64_t *out_cand_seq);
static bool s_dgram_peer_find_at(duct_listener_t *listener, unsigned idx,
                                 const duct_peer_t *peer,
                                 duct_conn_t **out_conn, bool *out_candidate,
                                 uint64_t *out_cand_seq);
static void s_dgram_peer_candidate_clear(duct_conn_t *conn);
static void s_dgram_shared_reconcile(duct_listener_t *listener, duct_conn_t *conn, bool drop_to_cap);
static void s_dgram_peer_add(duct_listener_t *listener, const duct_peer_t *peer, duct_conn_t *conn);
static void s_dgram_peer_add_at(duct_listener_t *listener, const duct_peer_t *peer,
                                duct_conn_t *conn, bool candidate, uint64_t cand_seq);
static void s_dgram_peer_add_idx(duct_listener_t *listener, unsigned idx, const duct_peer_t *peer,
                                 duct_conn_t *conn, bool candidate, uint64_t cand_seq);
static void s_dgram_peer_add_pending(duct_listener_t *listener, const duct_peer_t *peer);
static void s_dgram_peer_clear_pending_at(duct_listener_t *listener, unsigned idx, const duct_peer_t *peer);
static duct_exec_rc_t s_preparse_exec_result(void *self);
static void s_retire_drain(duct_listener_t *l);
static void s_io_abandon_listener_register(duct_msg_listener_register *m);
static inline void s_msg_push(unsigned io_id, duct_msg_t *msg);

/** @brief Post the message @p m to io thread @p io_id's trunk and kick it.
 *  @p m points at a message type of @c duct_msg_post_io; any other type stops the build.
 */
#define s_msg_post(io_id, m)                                                             \
    ({                                                                                   \
        static_assert(_Generic((m), duct_msg_post_io(duct_msg_arm) default: false),      \
                      "s_msg_post: not a message type of an io trunk");                  \
        s_msg_push((io_id), &(m)->msg);                                                  \
    })

static void s_req_do_tx_drain(duct_conn_t *conn);
static void s_req_do_rx_read(duct_conn_t *conn);
static void s_device_drive(duct_conn_t *conn);
static duct_x_slot_pool_t *s_device_rx_pool(duct_io_t *t);
static struct duct_device_leg *s_device_find(const duct_io_t *t, const void *handle);
static void s_device_link(duct_io_t *t, duct_conn_t *conn);
static void s_device_unlink(duct_io_t *t, duct_conn_t *conn);
static bool s_req_do_close(duct_io_t *t, duct_conn_t *conn);
static void s_fence_retry(duct_io_t *t, duct_conn_t *conn);
static void s_conn_lost_publish(duct_io_t *t, duct_conn_t *conn);

int duct_io_sockaddr_from_peer(const duct_peer_t *peer, struct sockaddr_storage *out)
{
    if (peer->family == AF_INET6) {
        auto a6 = (struct sockaddr_in6 *)out;
        *a6 = (struct sockaddr_in6){ .sin6_family = AF_INET6, .sin6_port = htons(peer->port) };
        memcpy(&a6->sin6_addr, peer->addr.v6, sizeof a6->sin6_addr);
        return sizeof *a6;
    }
    auto a4 = (struct sockaddr_in *)out;
    *a4 = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons(peer->port) };
    memcpy(&a4->sin_addr, peer->addr.v4, sizeof a4->sin_addr);
    return sizeof *a4;
}

int duct_io_sockaddr_from_path(const char *path, struct sockaddr_storage *out)
{
    auto un = (struct sockaddr_un *)out;
    *un = (struct sockaddr_un){ .sun_family = AF_UNIX };
    memcpy(un->sun_path, path, strlen(path) + 1u);
    return sizeof *un;
}

duct_peer_t duct_io_peer_from_sockaddr(const struct sockaddr *sa)
{
    duct_peer_t peer = {};
    if (!sa)
        return peer;
    if (sa->sa_family == AF_INET6) {
        auto a6 = (const struct sockaddr_in6 *)sa;
        peer = (duct_peer_t){ .family = AF_INET6, .port = ntohs(a6->sin6_port) };
        memcpy(peer.addr.v6, &a6->sin6_addr, sizeof peer.addr.v6);
    } else if (sa->sa_family == AF_INET) {
        auto a4 = (const struct sockaddr_in *)sa;
        peer = (duct_peer_t){ .family = AF_INET, .port = ntohs(a4->sin_port) };
        memcpy(peer.addr.v4, &a4->sin_addr, sizeof peer.addr.v4);
    }
    return peer;
}

/** @brief Connected per-peer datagram socket, SO_REUSEPORT-bound to
 *  @p listen_fd's local address, connected to @p peer.
 *  @return duct_sock_bad on failure, with the fd already closed.
 */
static duct_sock_t s_dgram_peer_socket_open(duct_sock_t listen_fd, const duct_peer_t *peer)
{
    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)duct_io_sockaddr_from_peer(peer, &ss);
    duct_sock_t fd = duct_sock_bad;
    if (duct_xopen_dgram_peer(listen_fd, (struct sockaddr *)&ss, slen, &fd) != rc_ok)
        return duct_sock_bad;
    return fd;
}

/** @brief Wake @p trunk's thread for a message just pushed, if it may be
 *  parked.
 *  The seq_cst fence pairs with @ref duct_io_work_pending's: either that park
 *  check sees the push and the thread stays awake, or this sees the
 *  announcement and kicks. A kick lands in the events handle's own wake
 *  state, so one sent to a thread already awake costs a spurious wake only.
 */
static void s_kick(duct_io_trunk_t *trunk)
{
    atomic_thread_fence(memory_order_seq_cst);
    if (duct_atomic_load(&trunk->parked, relaxed))
        duct_events_kick(trunk->events);
}

/** @brief Acquire a conn slot and set it up on @p fd, its worker picked by slot
 *  index among this io thread's route.
 *  Its TX OLB takes @p proto's @c tx_olb_cap, raised to @c duct_conn_tx_olb_cap,
 *  which a conn without a protocol takes as is. Its socket takes @p proto's
 *  send options and @p tcp_congestion through @c duct_xset_sock_tx, once, and
 *  a TCP socket's receive buffer goes to the follow through
 *  @c duct_xset_sock_rx.
 *  @return nullptr with @p fd unwatched and closed when no slot or no ring is to be had. */
static duct_conn_t *s_conn_new(duct_sock_t fd, duct_xport_t xport, const duct_proto_t *proto,
                               const char *tcp_congestion)
{
    auto t = s_io_this;
    auto conn = duct_conn_acquire();
    if (!conn) {
        s_close_fd(fd, false);
        return nullptr;
    }
    auto cfg = proto ? duct_proto_cfg_of(proto) : nullptr;
    /* The protocol's own per-conn capacity honoured as this ring's byte
     * budget (§2.2): a smaller @c tx_olb_cap tightens admission's byte limb,
     * 0 or a value past the build ceiling takes the ceiling. */
    size_t tx_cap = cfg && cfg->tx_olb_cap
                  ? duct_min(cfg->tx_olb_cap, duct_conn_tx_olb_cap)
                  : duct_conn_tx_olb_cap;
    if (duct_conn_setup(conn, fd, xport, tx_cap) != rc_ok) {
        s_close_fd(fd, false);
        duct_conn_release(conn);
        return nullptr;
    }
    duct_xset_sock_tx(duct_x_sock_tx_of(duct_conn_tx_olb(conn)), fd, xport,
                      cfg ? cfg->tcp_notsent_lowat : 0u,
                      cfg ? cfg->tcp_notsent_lowat_us : 0u, tcp_congestion);
    duct_xset_sock_rx(duct_x_sock_rx_of(duct_conn_rx_olb(conn)), fd, xport);
    conn->worker_id = duct_conn_idx_get(conn) % t->route.n_workers;
    return conn;
}

static bool s_listener_register(duct_io_t *t, duct_listener_t *listener)
{
    if (!listener || listener->listen_fd == duct_sock_bad)
        return false;
    return duct_events_watch(t->trunk.events, listener->listen_fd, io_tag_listener, listener,
                             x_tcp /* unused for io_tag_listener */);
}

/** @brief Arm @p conn's fd with the events backend and put it on this thread's
 *  live-conn list.
 *
 *  @p promote takes an fd already watched as @c io_tag_pre_conn — a resolved
 *  dial, a probe-wait retry, or an async pre-parse that left it registered —
 *  and replaces that narrower interest in place. A fresh watch is the other
 *  case, and an @c x_inter conn never reaches it: that leg has no fd and
 *  attaches through a separate path.
 *
 *  @return @c false with nothing linked and no stat counted.
 */
static bool s_conn_register(duct_io_t *t, duct_conn_t *conn, bool promote)
{
    if (!conn || conn->fd == duct_sock_bad)
        return false;
    assert(conn->worker_id != conn_worker_none);
    auto tag = (void *)(uintptr_t)s_conn_tag_word(conn);
    bool armed;
    if (promote)
        armed = duct_events_promote(t->trunk.events, conn->fd, tag);
    else {
        assert(conn->xport_type != x_inter);
        armed = duct_events_watch(t->trunk.events, conn->fd, io_tag_conn, tag,
                                  conn->xport_type);
    }
    if (!armed)
        return false;
    conn->io_id = t->route.thread_id;
    duct_conn_io_list_link(conn, t->route.thread_id);
    duct_rtstat_obj_inc(t, rtstats.conns_added, 1);
    return true;
}

/** @brief Reclaim @p conn that failed before going live, its fd's watch dropped first.
 *  A promoted fd still carries the io_tag_pre_conn watch, which the close in
 *  @c duct_conn_teardown_worker leaves behind. */
static void s_conn_unwatch_reclaim(duct_io_t *t, duct_conn_t *conn)
{
    duct_events_unwatch(t->trunk.events, conn->fd, nullptr);
    duct_conn_discard(conn);
}

/** @brief Propagate a failed outbound dial to whichever worker owns
 *  @p seed's target — a leg's session, or a fresh session's own protocol.
 */
static void s_connect_error(const duct_wfq_route_t *route,
                            duct_conn_intent_t seed, duct_result_t err)
{
    if (seed.kind == intent_leg) {
        auto leg_tok = (duct_session_handle_t){ .word = seed.leg.hsession };
        auto target = duct_session_by_handle(leg_tok);
        if (!target)
            return;
        auto worker_id = (unsigned)target->worker_id;
        duct_worker_post_leg_error(worker_id, DUCT_CAST(duct_session_handle_t, word, &seed.leg.hsession), err);
        return;
    }
    duct_worker_post_connect_error(route->thread_id % route->n_workers,
                                   seed.proto, seed.user_ctx, err);
}

/** @brief Report a refused frame once per drive or error event to @p conn's protocol:
 *  @c rc_drop on a packet device, @c rc_frame_too_large on a wire. */
static void s_frame_refused(duct_conn_t *conn)
{
    auto tok = duct_atomic_load(&conn->session_token, acquire);
    bool delimited = duct_xport_delimited(conn->xport_type);
    duct_do_if(!delimited || tok == handle_null, return);
    auto h = (duct_session_handle_t){ .word = tok };
    duct_worker_post_leg_error(conn->worker_id, &h,
                               conn->xport_type == x_raw_packet ? rc_drop : rc_frame_too_large);
}

/** @brief Bind @p conn's wire and join it to @p seed's target — a leg's
 *  session, or open a fresh one.
 *  Both posts carry @p seed's prefix to the worker, whose codec takes it as it
 *  is built.
 */
static bool s_connect_ok(duct_conn_t *conn, duct_conn_intent_t seed)
{
    if (duct_conn_bind_wire(conn, seed.proto, seed.leg_wire) != rc_ok) {
        duct_io_conn_close(conn, close_internal_error);
        return false;
    }
    if (seed.kind == intent_leg) {
        auto leg_tok = (duct_session_handle_t){ .word = seed.leg.hsession };
        auto target = duct_session_by_handle(leg_tok);
        if (!target) {
            duct_io_conn_close(conn, close_internal_error);
            return false;
        }
        conn->worker_id = (uint32_t)target->worker_id;
        if (duct_sessions_post_dial_join(conn, leg_tok, seed.leg.conn_id, &(duct_peer_t){},
                                         seed.tx_prefix))
            return true;
        duct_io_conn_close(conn, close_internal_error);
        return false;
    }
    if (duct_sessions_post_session_open(conn, seed.proto, seed.user_ctx, seed.tx_prefix, true))
        return true;
    duct_io_conn_close(conn, close_internal_error);
    return false;
}

/* Ingress lane capacity for one x_inter or x_udp_shared conn. A reservation
 * this refuses drops the datagram outright, counted as dgram_shared_rx_drop,
 * so the size bounds how far the io thread may run ahead of its worker. */
static constexpr size_t inter_lane_cap = duct_inter_lane_cap;

/** @brief Give @p conn its ingress lane, bound to its worker's wake latch.
 *  @c conn->worker_id is read here, so it must already be final.
 */
static void s_inter_lane_attach(duct_conn_t *conn)
{
    duct_conn_carve_lane(conn);
    duct_vmq_bind_wake(duct_mpsc_ctrl(duct_conn_lane(conn), 0u),
                       duct_worker_wake_latch(conn->worker_id));
}

/** @brief Acquire an @c x_inter conn and give it the lane its worker wakes on.
 *
 *  What both attach paths share and nothing more: no @c duct_conn_setup (no
 *  OLBs — TX egresses through the host, RX lands inline on the lane), no wire
 *  bind, no events registration. Whatever a caller owns beyond the conn —
 *  the device path's @c duct_device_ops_t and its release discipline — stays
 *  with that caller.
 *
 *  @return the conn, or @c nullptr with nothing left allocated.
 */
static duct_conn_t *
s_inter_conn_create(const duct_wfq_route_t *route, duct_session_t *target)
{
    auto conn = duct_conn_acquire();
    duct_do_if(!conn, return nullptr);
    conn->xport_type = x_inter;
    conn->io_id = route->thread_id;
    conn->worker_id = (uint32_t)target->worker_id;
    s_inter_lane_attach(conn);
    return conn;
}

/** @brief Create an @c x_inter conn (no fd, no OLBs) and join it to
 *  @p tok's session at @p conn_id.
 */
static void s_attach_inter(const duct_wfq_route_t *route, const duct_session_handle_t *tok,
                           duct_conn_id_t conn_id, [[maybe_unused]] const duct_proto_t *proto)
{
    auto stok = *tok;
    auto target = duct_session_by_handle(stok);
    duct_do_if(!target, return);
    auto conn = s_inter_conn_create(route, target);
    duct_do_if(!conn, return);
    if (!duct_sessions_post_conn_join(conn, stok, conn_id, &(duct_peer_t){}, (duct_seal_prefix_t){}))
        duct_io_conn_close(conn, close_internal_error);
}

/** @brief Create a device-backed x_inter conn on the io thread and join it to
 *  @p tok's session at @p conn_id.
 *
 *  A handle one of this thread's device legs already holds is refused before
 *  any conn exists. Releases @p ops's ctx on every failure that leaves no conn
 *  behind, and hands it to the conn's ctx region otherwise — from there
 *  duct_conn_teardown_io is the one release site, which is why the watch failure
 *  reclaims without releasing. The ctx region doubles as the device
 *  discriminator: a host-driven x_inter conn leaves it null.
 */
static void s_attach_device(const duct_wfq_route_t *route,
                            const duct_session_handle_t *tok,
                            duct_conn_id_t conn_id,
                            const duct_device_ops_t *ops,
                            const duct_proto_t *proto)
{
    auto stok = *tok;
    auto target = duct_session_by_handle(stok);
    duct_do_if(!target, ops->release(ops->ctx); return);
    bool occupied = duct_session_conn_at(target, conn_id).word != 0u;
    duct_do_if(occupied, ops->release(ops->ctx); return);
    auto dup = s_device_find(s_io_this, ops->wait_handle);
    duct_do_if(dup, ops->release(ops->ctx); return);
    if (ops->rx_span && !s_device_rx_pool(s_io_this)) {
        ops->release(ops->ctx);
        return;
    }
    const duct_proto_t *hold_proto = proto ? proto : target->proto;
    if (hold_proto && !duct_proto_hold_classify(hold_proto)) {
        ops->release(ops->ctx);
        return;
    }
    auto conn = s_inter_conn_create(route, target);
    if (!conn) {
        duct_proto_release(hold_proto);
        ops->release(ops->ctx);
        return;
    }
    auto leg = duct_conn_device_leg(conn);
    leg->ops = *ops;
    leg->prev = leg->next = nullptr;
    leg->n_held = 0u;
    duct_conn_ctx(conn)->link = &leg->ops;
    duct_atomic_store(&duct_conn_ctx(conn)->proto, hold_proto, release);
    if (!duct_events_watch_device(s_io_this->trunk.events, ops->wait_handle,
                                  (void *)(uintptr_t)s_conn_tag_word(conn))) {
        duct_conn_discard(conn);
        return;
    }
    s_device_link(s_io_this, conn);
    duct_conn_io_list_link(conn, route->thread_id);
    if (!duct_sessions_post_conn_join(conn, stok, conn_id, &(duct_peer_t){}, (duct_seal_prefix_t){}))
        duct_io_conn_close(conn, close_internal_error);
}

/** @brief Create an x_udp_shared conn on a pool slot alone.
 *  No fd and no OLBs: the wire is bound and the ctx points back at
 *  @p listener, whose TX outbox it sends through. @p worker_id comes from the
 *  joining leg's session when given; a new session runs on the listener's
 *  worker where the port spreads, a shared bind then holding one node per
 *  worker, and by conn slot otherwise. Posting the session open or join is the
 *  caller's job.
 */
static duct_conn_t *
s_dgram_shared_conn_new(const duct_wfq_route_t *route, duct_listener_t *listener,
                        const duct_peer_t *peer, const duct_peer_t *local,
                        const duct_proto_t *proto, uint32_t worker_id)
{
    auto conn = duct_conn_acquire();
    duct_do_if(!conn, return nullptr);
    conn->xport_type = x_udp_shared;
    conn->io_id = route->thread_id;
    conn->worker_id = worker_id != conn_worker_none ? worker_id
                    : duct_x_port_sharing == x_port_share_spread ? listener->worker
                    : duct_conn_idx_get(conn) % route->n_workers;
    s_inter_lane_attach(conn);
    if (duct_conn_bind_wire(conn, proto, nullptr) != rc_ok) {
        duct_conn_discard(conn);
        return nullptr;
    }
    *duct_conn_dgram_ctx(conn) = (duct_dgram_shared_ctx_t){
        .listener = listener, .peer = *peer,
        .local = local ? *local : (duct_peer_t){},
    };
    ++listener->pre_conn_refs;
    return conn;
}

/** @brief One frame parsed directly inside the reserved inter_lane message.
 *
 *  @c s_dgram_shared_route reserves that message, and @c payload aliases its
 *  memory, per the @c on_parse contract.
 */
typedef struct s_dgram_shared_frame {
    duct_view_u8         payload;
    duct_stream_id_t   stream_id;
    duct_frame_flags_t flags;
} dgram_shared_frame_t;

/** @brief Parse-loop cap, sized for a jumbo-MTU datagram packed with the
 *  smallest realistic sub-frame: about 98 in the worst case, with
 *  headroom to 160. A datagram carrying more sub-frames than this
 *  silently drops the remainder.
 */
static constexpr unsigned s_dgram_shared_frame_cap = 160u;

/** @brief Parse every frame out of the record-header-prefixed @p scratch,
 *  in place. @return frame count, @p frames filled that many.
 */
static unsigned s_dgram_shared_parse(duct_conn_t *conn, uint8_t *scratch, size_t scratch_bytes,
                                     dgram_shared_frame_t *frames)
{
    unsigned n = 0u;
    size_t off = 0u;
    while (off < scratch_bytes && n < s_dgram_shared_frame_cap) {
        duct_view_u8 input = { .data = scratch + off, .size = scratch_bytes - off };
        duct_frame_t frame = {};
        size_t consumed = 0u,
               needed = 0u;
        /* A datagram is atomic, so rc_again here always means truncated or
         * malformed input. Stop, keep what already parsed cleanly, drop
         * the remainder. */
        auto rc = conn->wire->on_parse(conn->wire, input, &frame, conn->wire_parser, &consumed, &needed);
        if (rc != rc_ok || consumed == 0u)
            break;
        frames[n++] = (dgram_shared_frame_t){
            .payload = frame.payload, .stream_id = frame.stream_id, .flags = frame.flags,
        };
        off += consumed;
    }
    return n;
}

/** @brief Fill @p stage's descriptors from @p frames, offsets set to where
 *  each payload actually landed, and publish.
 *  Those offsets count from @p base: the batch itself when the bytes ride
 *  inline, the slot when @c stage->rx_pool carries them.
 */
static void s_dgram_shared_publish(duct_conn_t *conn, const duct_peer_t *peer,
                                   const duct_peer_t *local, uint64_t cand_seq,
                                   duct_msg_inter_batch_t *stage, const duct_vmq_lane_t *ln,
                                   duct_vmq_reserve_pos_t *pos, const dgram_shared_frame_t *frames,
                                   unsigned n_frames, const uint8_t *base)
{
    auto ch = duct_conn_handle_get(conn);
    stage->conn = ch.word;
    stage->n = n_frames;
    stage->peer = *peer;
    stage->local = local ? *local : (duct_peer_t){};
    stage->cand_seq = cand_seq;
    auto pkts = duct_msg_inter_pkts(stage);
    for (unsigned i = 0u; i < n_frames; ++i)
        pkts[i] = (duct_msg_inter_pkt_t){
            .offset = (uint32_t)((const uint8_t *)frames[i].payload.data - base),
            .len = (uint32_t)frames[i].payload.size,
            .stream_id = frames[i].stream_id, .flags = frames[i].flags,
        };
    duct_vmq_publish(ln, pos);
    duct_conn_lane_staged(conn, pos->aligned);
    duct_worker_inter_arm(conn->worker_id, duct_conn_idx_get(conn));
    duct_vmq_notify(ln->ctrl);
}

/** @brief Reserve @p total bytes on @p ln as an inter_msg_batch.
 *  Counts the drop here, so a caller adds no counting of its own.
 *  @return the batch, unpublished, or nullptr on a refused reservation.
 */
static duct_msg_inter_batch_t *
s_dgram_shared_reserve(const duct_vmq_lane_t *ln, size_t total, duct_vmq_reserve_pos_t *pos)
{
    duct_vmq_push_rc_t rc;
    auto stage = (duct_msg_inter_batch_t *)
        duct_vmq_reserve(ln, inter_msg_batch, 0u, total, pos, &rc);
    if (!stage) {
        duct_rtstat_obj_inc(s_io_this, rtstats.dgram_shared_rx_drop, 1);
        return nullptr;
    }
    stage->rx_pool = nullptr;
    stage->pkts_off = (uint32_t)sizeof(duct_msg_inter_batch_t);
    stage->holds_off = 0u;
    return stage;
}

/** @brief Descriptor bytes for an @p n_frames inter batch, header included.
 *  @return true on overflow, @p out then unusable. */
static bool s_inter_desc_bytes(unsigned n_frames, size_t *out)
{
    *out = 0u;
    return duct_ckd_mul(out, (size_t)n_frames, sizeof(duct_msg_inter_pkt_t))
        || duct_ckd_add(out, *out, sizeof(duct_msg_inter_batch_t));
}

/** @brief Find the slot of @p pool whose payload starts at @p ptr.
 *  The read spans a pass hands out are slices of one allocation, so the index
 *  falls out of the offset, and the exact-payload test rejects an interior
 *  pointer the division alone maps to a real slot. @c treiber_empty for any
 *  other pointer, and for a null @p pool, outside a pass that holds slots.
 */
static uint32_t
s_rx_slot_of_payload(const duct_x_slot_pool_t *pool, const void *ptr)
{
    if (!pool || !duct_x_slot_pool_owns(pool, ptr))
        return treiber_empty;
    uint32_t idx = duct_x_slot_index(pool, ptr);
    return ptr == duct_x_slot_payload(pool, idx) ? idx : treiber_empty;
}

/** @brief Hand @p slot to @p stage: the batch resolves its packets through the
 *  pool, and @p t stops counting the slot as checked out so the pass-end
 *  release leaves it with the lane.
 */
static void s_dgram_slot_lend(duct_io_t *t, duct_msg_inter_batch_t *stage, uint32_t slot)
{
    stage->rx_pool = t->held_pool;
    stage->rx_slot = slot;
    for (uint32_t i = 0u; i < t->n_held; ++i)
        if (t->held[i] == slot)
            t->held[i] = treiber_empty;
    duct_rtstat_obj_inc(t, rtstats.dgram_rx_slot_route, 1);
}

/** @brief Route @p data by reference when it was read into one of this
 *  thread's checked-out slots, publishing descriptors alone and moving that
 *  slot to the lane.
 *
 *  Pointer identity decides: a datagram read through other paths
 *  takes the copying path instead. The record header fills the gap preceding
 *  the payload, allowing in-place parsing over the slot.
 *
 *  @return true once this datagram is accounted for, dropped included; false
 *          leaves it entirely to the caller.
 */
static bool
s_dgram_shared_route_slot(duct_conn_t *conn, const duct_peer_t *peer,
                          const duct_peer_t *local, uint64_t cand_seq,
                          const duct_view_u8 *data)
{
    auto t = s_io_this;
    uint32_t slot = s_rx_slot_of_payload(t->held_pool, data->data);
    if (slot == treiber_empty)
        return false;
    auto base = (uint8_t *)duct_x_slot_data(t->held_pool, slot);
    auto rec = duct_x_slot_payload(t->held_pool, slot) - duct_dgram_record_hdr_size;

    duct_dgram_rec_hdr_encode(rec, data->size);
    size_t scratch_bytes = duct_dgram_record_hdr_size + data->size;

    dgram_shared_frame_t frames[s_dgram_shared_frame_cap];
    unsigned n_frames = s_dgram_shared_parse(conn, rec, scratch_bytes, frames);
    duct_do_if(!n_frames, return true);

    size_t desc_bytes;
    bool of = s_inter_desc_bytes(n_frames, &desc_bytes);
    duct_do_if(of, duct_rtstat_obj_inc(t, rtstats.dgram_shared_rx_drop, 1); return true);

    auto ln = duct_mpsc_lane(duct_conn_lane(conn), 0u);
    duct_vmq_reserve_pos_t pos;
    auto stage = s_dgram_shared_reserve(&ln, desc_bytes, &pos);
    duct_do_if(!stage, return true);

    s_dgram_slot_lend(t, stage, slot);
    s_dgram_shared_publish(conn, peer, local, cand_seq, stage, &ln, &pos, frames, n_frames, base);
    return true;
}

/** @brief Check a datagram of @p size against @p conn's wire @c max_frame,
 *  counting the drop when it is past it.
 *  A wire declaring @c max_frame 0, or no wire at all, bounds nothing.
 *  @c on_parse cannot be the one to refuse such a datagram: @c rc_invalid_arg
 *  there is a read-wire protocol error, which ends the conn, where a datagram
 *  costs only itself.
 *  @return true for a datagram past the bound; the caller drops it. */
static bool s_dgram_rx_oversize(const duct_conn_t *conn, size_t size)
{
    if (!conn->wire || !conn->wire->max_frame || size <= conn->wire->max_frame)
        return false;
    duct_rtstat_obj_inc(s_io_this, rtstats.dgram_rx_oversize, 1);
    return true;
}

/** @brief Check a datagram of @p len against @p conn's wire bounds.
 *  @return false for @ref duct_dgram_len_truncated, under
 *          @ref duct_wire_dgram_min, and past @c max_frame, which
 *          @ref s_dgram_rx_oversize counts. */
static bool s_dgram_rx_admits(const duct_conn_t *conn, size_t len)
{
    return len != duct_dgram_len_truncated && len >= duct_wire_dgram_min(conn->wire)
        && !s_dgram_rx_oversize(conn, len);
}

/** @brief Wire-parses one already-classified datagram on the io thread
 *  and pushes it onto its conn's inter_lane as one inter batch. Every
 *  path that already knows which x_udp_shared conn a datagram belongs
 *  to converges here to route it in. The §5 pin holds the slot — and
 *  with it @c conn->wire and the parser state — across the parse.
 */
static void s_dgram_shared_route_pinned(duct_conn_t *conn, const duct_peer_t *peer,
                                        const duct_peer_t *local, uint64_t cand_seq,
                                        const duct_view_u8 *data)
{
    duct_do_if(!conn->wire || !conn->wire_parser, return);
    /* Bound before anything is spent on it: past this line a datagram takes a
     * lane reservation of its own size, or an RX slot held until the worker
     * drains, so oversize garbage occupies either at the sender's choosing. */
    if (s_dgram_rx_oversize(conn, data->size))
        return;

    if (s_dgram_shared_route_slot(conn, peer, local, cand_seq, data))
        return;

    uint8_t rhdr[duct_dgram_record_hdr_size];
    duct_dgram_rec_hdr_encode(rhdr, data->size);
    size_t scratch_bytes = 0u;
    bool scratch_of = duct_ckd_add(&scratch_bytes, sizeof rhdr, data->size);
    duct_do_if(scratch_of, return);

    /* Reserve for one frame initially and parse directly into the reservation.
     * Multiplexed datagrams expand the slot in place to preserve parser replay
     * state. Descriptors follow payload data. */
    static constexpr size_t payload_off = sizeof(duct_msg_inter_batch_t);
    size_t desc_off = 0u;
    bool of = duct_ckd_add(&desc_off, payload_off, scratch_bytes);
    duct_do_if(of, return);
    desc_off = duct_align_up(desc_off, 8u);
    size_t total_1 = 0u;
    bool total_of = duct_ckd_add(&total_1, desc_off, sizeof(duct_msg_inter_pkt_t));
    duct_do_if(total_of, return);

    auto ln = duct_mpsc_lane(duct_conn_lane(conn), 0u);
    duct_vmq_reserve_pos_t pos;
    auto stage = s_dgram_shared_reserve(&ln, total_1, &pos);
    /* A refused reservation drops the datagram: this path carries the loss
     * the way UDP does, with nothing queued for a later attempt. */
    duct_do_if(!stage, return);

    duct_rtstat_obj_inc(s_io_this, rtstats.dgram_rx_slot_copy, 1);
    auto scratch = (uint8_t *)stage + payload_off;
    memcpy(scratch, rhdr, sizeof rhdr);
    if (data->size)
        memcpy(scratch + sizeof rhdr, data->data, data->size);

    dgram_shared_frame_t frames[s_dgram_shared_frame_cap];
    unsigned n_frames = s_dgram_shared_parse(conn, scratch, scratch_bytes, frames);
    if (n_frames == 0u)
        return;

    if (n_frames > 1u) {
        size_t desc_bytes = 0u,
               total = 0u;
        of = duct_ckd_mul(&desc_bytes, (size_t)n_frames, sizeof(duct_msg_inter_pkt_t))
          || duct_ckd_add(&total, desc_off, desc_bytes);
        duct_do_if(of, duct_rtstat_obj_inc(s_io_this, rtstats.dgram_shared_rx_drop, 1); return);
        auto grown = s_dgram_shared_reserve(&ln, total, &pos);
        duct_do_if(!grown, return);
        if (grown != stage) {
            auto moved = (uint8_t *)grown + payload_off;
            memmove(moved, scratch, scratch_bytes);
            ptrdiff_t shift = moved - scratch;
            for (unsigned i = 0u; i < n_frames; ++i)
                frames[i].payload.data = (uint8_t *)frames[i].payload.data + shift;
            stage = grown;
        }
    }
    stage->pkts_off = (uint32_t)desc_off;
    stage->holds_off = 0u;
    s_dgram_shared_publish(conn, peer, local, cand_seq, stage, &ln, &pos, frames, n_frames,
                           (const uint8_t *)stage);
}

static void s_dgram_shared_route(duct_conn_t *conn, const duct_peer_t *peer,
                                 const duct_peer_t *local, uint64_t cand_seq,
                                 const duct_view_u8 *data)
{
    auto h = duct_conn_handle_get(conn);
    auto pr = duct_conn_pin(conn, h.gen);
    duct_do_if(pr == rc_closed, return);
    if (pr == rc_ok) {
        s_dgram_shared_route_pinned(conn, peer, local, cand_seq, data);
        duct_conn_unpin(conn);
        return;
    }
    /* rc_defer: an unbound conn's first datagram rides unpinned — its io
     * teardown runs on this same thread. */
    s_dgram_shared_route_pinned(conn, peer, local, cand_seq, data);
}

/** @brief Route a whole coalesced read by reference: @p seg-sized datagrams
 *  packed back to back in one slot become one inter batch of @p seg-sized
 *  descriptors, its tail descriptor short whenever the last datagram is.
 *
 *  A slot is the unit of ownership the lane takes, so splitting the read and
 *  routing each datagram on its own leaves every one behind the first with an
 *  interior pointer and a copy. The batch message already addresses several
 *  frames of one slot by offset, which lets all of them ride the one slot
 *  instead.
 *
 *  The wire gate buys that: no record header is written and @c on_parse
 *  never runs, so this is exact only where the record prefix is the wire's
 *  whole per-datagram header and a record therefore parses to its own body.
 *  Every other wire falls back to the caller's split, the same shape
 *  @c s_dgram_pack_header answering 0 gives the TX side.
 *
 *  @return true once the read is accounted for, dropped included; false leaves
 *          it entirely to the caller.
 */
static bool
s_dgram_shared_route_group_pinned(duct_conn_t *conn, const duct_peer_t *peer,
                                  const duct_peer_t *local, duct_view_u8 *data, uint32_t seg,
                                  uint64_t cand_seq)
{
    if (!conn->wire || !conn->wire_parser)
        return false;
    bool records = duct_wire_records(conn->wire);
    if (!records)
        return false;
    if (conn->wire->max_frame && seg > conn->wire->max_frame)
        return false;

    unsigned n_frames = (unsigned)((data->size + seg - 1u) / seg);
    if (n_frames > s_dgram_shared_frame_cap)
        return false;

    auto t = s_io_this;
    uint32_t slot = s_rx_slot_of_payload(t->held_pool, data->data);
    if (slot == treiber_empty)
        return false;

    size_t desc_bytes;
    bool of = s_inter_desc_bytes(n_frames, &desc_bytes);
    duct_do_if(of, return false);

    auto ln = duct_mpsc_lane(duct_conn_lane(conn), 0u);
    duct_vmq_reserve_pos_t pos;
    auto stage = s_dgram_shared_reserve(&ln, desc_bytes, &pos);
    /* One reservation carries the whole read, so a refusal loses every datagram
     * in it; the reserve counted one, the rest are counted here. */
    duct_do_if(!stage, duct_rtstat_obj_inc(t, rtstats.dgram_shared_rx_drop,
                                           n_frames - 1u); return true);

    dgram_shared_frame_t frames[s_dgram_shared_frame_cap];
    for (unsigned i = 0u; i < n_frames; ++i) {
        size_t off = (size_t)i * seg;
        size_t take = duct_min(data->size - off, (size_t)seg);
        frames[i] = (dgram_shared_frame_t){
            .payload = { .data = data->data + off, .size = take },
            .stream_id = duct_stream_id_default, .flags = fl_frame_none,
        };
    }
    s_dgram_slot_lend(t, stage, slot);
    s_dgram_shared_publish(conn, peer, local, cand_seq, stage, &ln, &pos,
                           frames, n_frames,
                           (const uint8_t *)duct_x_slot_data(t->held_pool, slot));
    return true;
}

static bool
s_dgram_shared_route_group(duct_listener_t *listener, const duct_peer_t *peer,
                           const duct_peer_t *local, duct_view_u8 *data, uint32_t seg)
{
    duct_conn_t *conn = nullptr;
    uint64_t cand_seq = 0u;
    bool known = s_dgram_peer_find(listener, peer, &conn, nullptr, &cand_seq);
    if (!known || !conn || conn->xport_type != x_udp_shared)
        return false;
    auto h = duct_conn_handle_get(conn);
    auto pr = duct_conn_pin(conn, h.gen);
    duct_do_if(pr == rc_closed, return false);
    if (pr != rc_ok) /* rc_defer: unbound — unpinned, same-thread teardown */
        return s_dgram_shared_route_group_pinned(conn, peer, local, data, seg, cand_seq);
    bool taken = s_dgram_shared_route_group_pinned(conn, peer, local, data, seg, cand_seq);
    duct_conn_unpin(conn);
    return taken;
}

/** @brief Light-attach done: route the first datagram and alias the peer in
 *  dgram_peers.
 *
 *  Shared by @c s_dgram_shared_admit_join and the new-session datagram admit
 *  path once each has posted its own way.
 */
static void
s_dgram_shared_admit_tail(duct_listener_t *listener, const duct_peer_t *peer,
                          const duct_peer_t *local, const duct_view_u8 *data, duct_conn_t *conn)
{
    s_dgram_shared_route(conn, peer, local, 0u, data);
    s_dgram_peer_add(listener, peer, conn);
}

/** @brief resolve_join(empty-slot) tail for fl_proto_dgram_shared. */
static void
s_dgram_shared_admit_join(const duct_wfq_route_t *route, duct_listener_t *listener,
                          const duct_peer_t *peer, const duct_peer_t *local,
                          const duct_view_u8 *data, const duct_proto_t *proto,
                          uint32_t worker_id, duct_session_handle_t tok, duct_conn_id_t conn_id)
{
    auto conn = s_dgram_shared_conn_new(route, listener, peer, local, proto, worker_id);
    if (!conn)
        return;
    if (!duct_sessions_post_conn_join(conn, tok, conn_id, peer, (duct_seal_prefix_t){})) {
        duct_io_conn_close(conn, close_internal_error);
        return;
    }
    s_dgram_shared_admit_tail(listener, peer, local, data, conn);
}

/** @brief Create an @p xport conn atop a caller-owned @p fd and join it
 *  to @p tok's session at @p conn_id.
 */
static void s_attach_fd(const duct_session_handle_t *tok,
                        duct_conn_id_t conn_id, duct_sock_t fd,
                        duct_xport_t xport, const duct_proto_t *proto,
                        const duct_wire_t *leg_wire)
{
    auto stok = *tok;
    auto target = duct_session_by_handle(stok);
    if (!target) {
        duct_sock_close(fd);
        return;
    }
    /* A reactive backend's drive loop needs a would-block signal to detect
     * exhaustion, so this forces non-blocking regardless of what the
     * caller already set. */
    duct_xset_nonblock(fd);
    duct_peer_t none = {};
    auto conn = s_conn_prepare(nullptr, &none, (duct_view_u8){}, proto,
                               xport, fd, false,
                               (uint32_t)target->worker_id,
                               leg_wire);
    duct_do_if(!conn, return);
    if (!duct_sessions_post_conn_join(conn, stok, conn_id, &none, (duct_seal_prefix_t){}))
        duct_io_conn_close(conn, close_internal_error);
}

/** @brief Create an @c x_raw_packet conn atop a caller-owned @p fd and open a session on it.
 *  @p user_ctx goes to @c on_session_open; a conn that cannot be set up reaches
 *  @p proto's @c on_error with @c rc_no_memory.
 */
static void s_open_packet_fd(duct_io_t *t, duct_sock_t fd, duct_proto_t *proto, void *user_ctx)
{
    /* The events backend reads the fd to would-block, so it is made non-blocking
     * whatever the caller set. */
    duct_xset_nonblock(fd);
    duct_peer_t none = {};
    auto conn = s_conn_prepare(nullptr, &none, (duct_view_u8){}, proto, x_raw_packet, fd, false,
                               conn_worker_none, nullptr);
    if (conn && duct_sessions_post_session_open(conn, proto, user_ctx, (duct_seal_prefix_t){}, true))
        return;
    if (conn)
        duct_io_conn_close(conn, close_internal_error);
    s_connect_error(&t->route, (duct_conn_intent_t){ .kind = intent_session, .proto = proto,
                                                     .xport = x_raw_packet, .user_ctx = user_ctx },
                    rc_no_memory);
}

/** @brief Ask @p cfg's preparse, and answer with what the engine will act on.
 *
 *  A @c resolve_join naming a leg past @c duct_session_max_legs comes back
 *  @c resolve_reject, and so does a lead past @p data. The bounds belong here
 *  because this is where an author's answer enters: @ref duct_session_conn_at
 *  indexes @c conns with no bound of its own, the io-side readers of that slot
 *  take the leg id straight from this return, and a seed starts past the lead.
 *  @p out_lead takes the lead of a @c resolve_new or @c resolve_join alone, so
 *  a fallback match after this call inherits none.
 */
static duct_preparse_answer_t
s_preparse_call(const duct_protos_box_t *box, const duct_proto_cfg_t *cfg,
                const duct_peer_t *peer, duct_view_u8 data, const duct_proto_t **out_target)
{
    auto ans = cfg->preparse(cfg->preparse_ctx, peer, data);
    if (ans.disp != resolve_join && ans.disp != resolve_new && ans.disp != resolve_retry)
        return ans;
    if ((ans.disp == resolve_join || ans.disp == resolve_new)
        && (ans.lead > data.size || (ans.disp == resolve_join && ans.conn_id >= duct_session_max_legs)))
        return (duct_preparse_answer_t){ .disp = resolve_reject };
    if (ans.route_key != 0u) {
        auto target = duct_protos_box_route_find(box, ans.route_key);
        if (!target)
            return (duct_preparse_answer_t){ .disp = resolve_reject };
        *out_target = target;
    }
    return ans;
}

/** @brief Classification bytes of @p m as a buffer.
 *  A message that carries none answers a null @c data.
 */
static duct_view_u8 s_preparse_payload(duct_msg_pre_parse *m)
{
    return m->payload_len ? (duct_view_u8){ .data = m->payload, .size = m->payload_len } : (duct_view_u8){};
}

static const duct_proto_t *
s_resolve_target_take(const duct_proto_t *caller_held, const duct_proto_t *target,
                      duct_resolve_disposition_t disp)
{
    if (target != caller_held) {
        duct_proto_release(caller_held);
        if (!target || !duct_proto_hold_classify(target))
            return nullptr;
    }
    auto st = duct_proto_state_of(target);
    if (st >= proto_closing || (disp == resolve_new && st != proto_on)) {
        duct_proto_release(target);
        return nullptr;
    }
    return target;
}

static duct_exec_rc_t s_preparse_exec(void *self)
{
    auto msg = (duct_msg_pre_parse *)self;
    auto listener = msg->listener;
    auto box = msg->box;

    const duct_proto_t *matched = nullptr, *fallback = nullptr;
    duct_preparse_answer_t ans = { .disp = resolve_not_me, .conn_id = duct_conn_id_primary };
    auto payload = s_preparse_payload(msg);

    for (unsigned i = 0u; i < box->n; ++i) {
        auto proto = box->protos[i];
        if (!duct_proto_hold_classify(proto))
            continue;
        auto cfg = &proto->cfg;
        if (!cfg->preparse) {
            if (!fallback && !cfg->route_key && duct_proto_state_of(proto) == proto_on)
                fallback = proto;
            else
                duct_proto_release(proto);
            continue;
        }
        if (cfg->preparse_mode != resolve_async) {
            duct_proto_release(proto);
            continue;
        }
        const duct_proto_t *target = proto;
        ans = s_preparse_call(box, cfg, &msg->peer, payload, &target);
        if (ans.disp == resolve_hold)
            ans.disp = resolve_not_me;
        if (ans.disp == resolve_not_me) {
            duct_proto_release(proto);
            continue;
        }
        if (ans.disp == resolve_reject) {
            duct_proto_release(proto);
            matched = nullptr;
            break;
        }
        matched = s_resolve_target_take(proto, target, ans.disp);
        if (!matched) {
            ans.disp = resolve_reject;
            break;
        }
        break;
    }

    if (ans.disp == resolve_not_me && fallback) {
        matched = fallback;
        fallback = nullptr;
        ans = (duct_preparse_answer_t){
            .disp = resolve_new,
            .conn_id = duct_conn_id_primary,
            .user_ctx = matched->cfg.user_ctx,
        };
    }
    if (fallback)
        duct_proto_release(fallback);

    msg->decision = ans.disp;
    msg->lead = ans.lead;
    msg->proto = matched;
    msg->join_tok = ans.tok;
    msg->join_conn_id = ans.conn_id;
    msg->user_ctx = ans.user_ctx;
    msg->msg.exec_fn = s_preparse_exec_result;
    s_msg_post(listener->io_id, msg);
    return exec_done;
}

static bool s_preparse_post(duct_listener_t *listener, duct_sock_t fd,
                                       const duct_peer_t *peer, const duct_peer_t *local,
                                       duct_view_u8 peek, bool fd_registered)
{
    auto msg = duct_msg_new_kind(pre_parse, s_preparse_exec, peek.size);
    if (!msg)
        return false;
    msg->listener = listener;
    msg->box = listener->box;
    msg->fd = fd;
    msg->peer = peer ? *peer : (duct_peer_t){};
    msg->local = local ? *local : (duct_peer_t){};
    msg->payload_len = (uint32_t)peek.size;
    if (peek.size)
        memcpy(msg->payload, peek.data, peek.size);
    msg->fd_registered = fd_registered;
    if (!duct_worker_post_ctrl(listener->worker, msg)) {
        /* Drop: the caller still owns fd and must release it. */
        duct_msg_done(msg);
        return false;
    }
    ++listener->box->inflight;
    ++listener->pre_conn_refs;
    /* Datagram only: marks this peer pending so a retransmit arriving
     * during this round trip is not classified again as a brand-new peer.
     * Cleared once the decision lands, whatever it turns out to be. */
    if (listener->xport_type == x_udp)
        s_dgram_peer_add_pending(listener, peer);
    return true;
}

/** @brief Close @p fd after taking it off this thread's readiness set.
 *
 *  @p abort takes the abortive close: the peer reads a reset instead of a
 *  FIN. It fits the deadline cut of a held park — the reference server's
 *  idle bound leaves its own reset behind at sixty seconds — and nothing
 *  else; a reply just written closes gently so its delivery survives.
 *
 *  On a probe-wait retry, @p fd still carries its pre-conn watch, and the
 *  caller frees that pre_conn the instant classification returns; a
 *  backend whose interest set is a plain userspace array keeps a dangling
 *  entry pointing at freed memory if close() runs first. The unwatch does
 *  nothing for an @p fd never registered. A stream listener parked for want
 *  of a descriptor is resumed once @p fd is gone.
 */
static void s_close_fd(duct_sock_t fd, bool abort)
{
    duct_events_unwatch(s_io_this->trunk.events, fd, nullptr);
    if (abort)
        duct_sock_rst_close(fd);
    else
        duct_sock_close(fd);
    duct_io_accept_resume();
}

/** @brief Shared sync-preparse resolution result.
 *
 *  Either a match, or still @c resolve_not_me pending the has-async and
 *  fallback tail, @c s_resolve_finish. @c want_async is set only by that tail,
 *  when no sync proto matched and at least one async-preparse proto is
 *  registered; the caller performs the handoff, this struct only reports it.
 */
typedef struct {
    const duct_proto_t        *proto;
    const duct_proto_t        *fallback;
    duct_handle_t              tok;
    void                      *user_ctx;
    size_t                     lead;
    duct_conn_id_t             conn_id;
    duct_resolve_disposition_t disp;
    bool                       want_async;
} resolve_result_t;

static resolve_result_t
s_resolve_lead(const duct_listener_t *listener, size_t n, const uint8_t peek[static n])
{
    resolve_result_t r = { .disp = resolve_not_me, .conn_id = duct_conn_id_primary };
    duct_session_handle_t tok;
    duct_conn_id_t cid;
    const duct_proto_t *proto;
    auto box = listener->box;
    bool joins = n >= duct_join_lead_size
              && duct_join_match(peek, box->protos, box->n, &tok, &cid, &proto);
    if (joins && duct_proto_hold_classify(proto))
        r = (resolve_result_t){ .disp = resolve_join, .proto = proto, .tok = tok.word,
                                  .conn_id = cid, .lead = duct_join_lead_size };
    return r;
}

static resolve_result_t
s_resolve_dgram_lead(const duct_listener_t *listener, const duct_view_u8 *data)
{
    auto box = listener->box;
    const duct_proto_t *proto = nullptr;
    auto tok = duct_join_dgram_match(data->size, data->data, box->protos, box->n, &proto);
    if (tok.word != handle_null && duct_proto_hold_classify(proto))
        return (resolve_result_t){ .disp = resolve_join, .proto = proto,
                                     .tok = tok.word, .conn_id = duct_conn_id_primary };
    return (resolve_result_t){ .disp = resolve_not_me };
}

static resolve_result_t
s_resolve_sync(duct_listener_t *listener, const duct_peer_t *peer, const duct_view_u8 *data)
{
    auto box = listener->box;
    resolve_result_t r = { .disp = resolve_not_me, .conn_id = duct_conn_id_primary };
    for (unsigned i = 0u; i < box->n; ++i) {
        auto proto = box->protos[i];
        if (!duct_proto_hold_classify(proto))
            continue;
        auto cfg = &proto->cfg;
        if (!cfg->preparse) {
            if (!r.fallback && !cfg->route_key && duct_proto_state_of(proto) == proto_on)
                r.fallback = proto;
            else
                duct_proto_release(proto);
            continue;
        }
        if (cfg->preparse_mode != resolve_sync) {
            if (cfg->preparse_mode == resolve_async)
                r.want_async = true;
            duct_proto_release(proto);
            continue;
        }
        const duct_proto_t *target = proto;
        auto ans = s_preparse_call(box, cfg, peer, *data, &target);
        if (ans.disp == resolve_not_me) {
            duct_proto_release(proto);
            continue;
        }
        if (ans.disp == resolve_reject) {
            duct_proto_release(proto);
            duct_proto_release(r.fallback);
            r.fallback = nullptr;
            r.disp = resolve_reject;
            r.proto = nullptr;
            break;
        }
        if (ans.disp != resolve_hold) {
            target = s_resolve_target_take(proto, target, ans.disp);
            if (!target) {
                duct_proto_release(r.fallback);
                r.fallback = nullptr;
                r.disp = resolve_reject;
                r.proto = nullptr;
                break;
            }
        }
        duct_proto_release(r.fallback);
        r.fallback = nullptr;
        r.disp = ans.disp;
        r.proto = target;
        r.tok = ans.tok;
        r.conn_id = ans.conn_id;
        r.user_ctx = ans.user_ctx;
        r.lead = ans.lead;
        break;
    }
    return r;
}

static inline resolve_result_t s_resolve_finish(resolve_result_t r)
{
    if (r.fallback) {
        if (r.disp == resolve_not_me && !r.want_async) {
            r.disp = resolve_new;
            r.proto = r.fallback;
            r.user_ctx = r.fallback->cfg.user_ctx;
        } else {
            duct_proto_release(r.fallback);
        }
        r.fallback = nullptr;
    }
    return r;
}

/** @brief Park @p fd as a probe-wait pre_conn that holds the bytes @p held.
 *  Arms the listener's @c probe_wait_ms deadline once; the reads that follow fill the
 *  pre_conn's own buffer and leave it where it was. Without a timer the wait has no
 *  deadline and ends at the next read.
 *  @return false, with nothing left behind, on an allocation or watch failure, and
 *          with the listener already holding @c DUCT_LISTENER_PROBE_PARK_MAX parks:
 *          the caller classifies the bytes it read as a listener that never waited
 *          does.
 */
static bool s_probe_wait_begin(duct_listener_t *listener, duct_sock_t fd, const duct_peer_t *peer,
                               duct_view_u8 held)
{
    auto t = s_io_this;
    if (listener->probe_parks >= DUCT_LISTENER_PROBE_PARK_MAX)
        return false;
    auto pre_conn = s_pre_conn_take(t);
    if (!pre_conn)
        return false;
    *pre_conn = (duct_pre_conn_t){
        .fd = fd, .kind = pre_conn_probe,
        .probe = { .listener = listener, .peer = *peer },
    };
    pre_conn->probe.peek = (duct_ptr_t(uint8_t))s_pre_conn_peek_tail(t, pre_conn);
    pre_conn->probe.peek_len = (uint16_t)held.size;
    if (held.size)
        memcpy(duct_at(pre_conn->probe.peek), held.data, held.size);
    pre_conn->next = t->pre_conns;
    t->pre_conns = pre_conn;
    if (duct_events_watch(t->trunk.events, fd, io_tag_pre_conn, pre_conn,
                          x_tcp /* unused for io_tag_pre_conn */)) {
        ++listener->pre_conn_refs;
        ++listener->probe_parks;
        auto h = duct_timer_add(&t->timers, (uint8_t)t->route.thread_id, 0u,
                                (uint64_t)listener->probe_wait_ms * 1000u, 0u, 1u,
                                s_pre_conn_timeout_fire, pre_conn, nullptr);
        if (h != timer_handle_null)
            pre_conn->timeout = h;
        return true;
    }
    s_pre_conn_free(t, pre_conn);
    return false;
}

/** @brief Write on @p fd the reply @p proto's preparse staged, where it staged one.
 *  Every stream answer goes out through here: ahead of the close a retry takes,
 *  ahead of the session's first byte or a joined leg's, ahead of the wait a
 *  hold holds. @p proto null, or an answer of no bytes, sends nothing. */
static void s_preparse_reply_write(const duct_proto_t *proto, duct_sock_t fd, duct_xport_t xport,
                                   const duct_peer_t *peer)
{
    duct_view_u8 reply = {};
    auto cfg = proto ? duct_proto_cfg_of(proto) : nullptr;
    if (cfg && cfg->preparse_reply
        && cfg->preparse_reply(cfg->preparse_ctx, peer, &reply) && reply.size)
        duct_discard duct_xwrite(fd, xport, reply, &(size_t){0u}, nullptr, 0);
}

/** @brief Classify and dispatch one accepted stream @p fd from the @p n bytes of @p peek already read.
 *
 *  A read under @c listener->peek_min waits first, ahead of the join lead and every
 *  pre-parse. A longer one resolves the engine join lead, then the sync pre-parses,
 *  and an empty read still unmatched waits too. Then the fd closes on reject, retry
 *  or no match, goes to the async pre-parse hand-off, or becomes a conn through
 *  resolve_join or resolve_new.
 *
 *  A wait parks the fd as a probe-wait pre_conn, whose resolution calls this again
 *  with @p allow_wait false: an fd waits once, and a read still short is classified
 *  as it stands. A pre-parse's @c resolve_hold asks the same machinery for more
 *  bytes: parked with the deadline still armed the answer is more waiting, the
 *  caller keeping its pre_conn; past the deadline, the read span, a closed peer or
 *  an accept path with no wait to give, the connection closes, beyond any fallback.
 *
 *  @param probe    The pre_conn this resolution serves, null from the accept path.
 *  @param more     Whether more bytes can still arrive on @p fd; a FIN-ended read holds nothing.
 *  @return true with @p fd consumed or parked; false only for a probe-resolution
 *          still waiting on more bytes, its pre_conn left armed and held.
 */
static bool s_classify_stream(const duct_wfq_route_t *route, duct_listener_t *listener,
                                 duct_sock_t fd, const duct_peer_t *peer,
                                 duct_view_u8 peek, bool allow_wait,
                                 duct_pre_conn_t *probe, bool more)
{
    size_t n = peek.size;
    if (allow_wait && n < listener->peek_min && s_probe_wait_begin(listener, fd, peer, peek))
        return true;

    auto r = s_resolve_lead(listener, n, (const uint8_t *)peek.data);
    if (r.disp == resolve_not_me)
        r = s_resolve_sync(listener, peer, &peek);
    switch (r.disp) {
    case resolve_hold:
        /* A wait is granted only while more bytes can still arrive and the probe
         * read span still has room for them: the span's last byte ends the hold,
         * and so does a peer whose FIN sent its last. A deadline cuts the rest.
         * A hold that can wait no longer closes: its bytes belong to the holding
         * protocol, never to a fallback or async pre-parse. The deadline's own
         * cut closes abortively — the peer reads a reset, as a reference server's
         * idle bound leaves one — while a peer's finished stream closes gently.
         * A hold answers where its protocol staged one and the listener still
         * grants the wait, from the accept path or a probe retry alike, and the
         * peer's next bytes re-classify the connection; an empty reply holds
         * silently. */
        bool room = more && n < duct_listener_peek_span(listener->peek_cap);
        if (room && probe && probe->timeout != timer_handle_null) {
            s_preparse_reply_write(r.proto, fd, listener->xport_type, peer);
            duct_proto_release(r.proto);
            return false;
        }
        if (room && allow_wait && listener->probe_wait_ms
            && s_probe_wait_begin(listener, fd, peer, peek)) {
            s_preparse_reply_write(r.proto, fd, listener->xport_type, peer);
            duct_proto_release(r.proto);
            return true;
        }
        duct_proto_release(r.proto);
        /* @p more rides the deadline's own fire: its cut closes abortively,
         * the peer reading a reset as a reference idle bound leaves one. A
         * peer whose FIN ended the hold closes gently, its side already gone. */
        s_close_fd(fd, more);
        return true;
    case resolve_retry:
        /* A stranger's stream is answered on its own connection, as a datagram
         * one is off the listener: the reply the protocol's preparse_reply builds
         * goes out ahead of the close, costing no conn and no session. */
        s_preparse_reply_write(r.proto, fd, listener->xport_type, peer);
        [[fallthrough]];
    case resolve_reject:
        duct_proto_release(r.proto);
        s_close_fd(fd, false);
        return true;
    case resolve_not_me:
        /* On empty reads, waits once for initial peer bytes when @p allow_wait is
         *  set before falling back to async/fallback/reject. */
        if (n == 0u && allow_wait && listener->probe_wait_ms
            && s_probe_wait_begin(listener, fd, peer, peek)) {
            duct_proto_release(r.fallback);
            return true;
        }
        break;
    case resolve_new:
    case resolve_join:
        break;
    case resolve_count:
        duct_unreachable();
    }

    r = s_resolve_finish(r);
    duct_view_u8 peek_buf = n > r.lead
        ? (duct_view_u8){ .data = (uint8_t *)peek.data + r.lead, .size = n - r.lead }
        : (duct_view_u8){};
    switch (r.disp) {
    case resolve_not_me:
        /* No sync match, an async proto exists: hand the fd + peek to the
         * listener's home worker for classification. A probe-wait retry
         * drops its io_tag_pre_conn watch outright first, since the caller
         * frees that pre_conn the instant this function returns. */
        if (r.want_async) {
            if (!allow_wait)
                duct_events_unwatch(s_io_this->trunk.events, fd, nullptr);
            if (!s_preparse_post(listener, fd, peer, nullptr, peek, false))
                s_close_fd(fd, false);
            return true;
        }
        [[fallthrough]];
    default:
        duct_proto_release(r.proto);
        s_close_fd(fd, false);
        return true;
    case resolve_join:
        if (!r.proto) {
            s_close_fd(fd, false);
            return true;
        }
        auto tok = (duct_session_handle_t){ .word = r.tok };
        auto target = duct_session_by_handle(tok);
        /* Occupancy is authoritative on the worker, which refuses an occupied
         * slot for good. Reading it here keeps a stale conn_id from
         * spending a socket, a conn slot and a reactor registration on its
         * way to that refusal. */
        if (!target || duct_session_conn_at(target, r.conn_id).word) {
            duct_proto_release(r.proto);
            s_close_fd(fd, false);
            return true;
        }
        /* resolve_new's shape: the joined leg's reply leaves ahead of its first byte. */
        s_preparse_reply_write(r.proto, fd, listener->xport_type, peer);
        /* Occupancy is authoritative on the worker; the I/O thread only
         * routes, so a stale conn_id here creates and tears down a conn.
         * A probe-wait retry arrives with its fd already watched, which
         * !allow_wait hands over as the promotion. */
        auto join_conn = s_conn_prepare(listener, peer, peek_buf, r.proto, listener->xport_type, fd,
                                        !allow_wait, (uint32_t)target->worker_id, nullptr);
        if (!join_conn) {
            duct_proto_release(r.proto);
            return true;
        }
        /* Join ctrl runs before any frame reaches the WFQ lane. */
        if (!duct_sessions_post_conn_join(join_conn, tok, r.conn_id, peer, (duct_seal_prefix_t){}))
            duct_io_conn_close(join_conn, close_internal_error);
        else if (peek_buf.size)
            duct_frame_rx_post(route, &s_io_this->frame_rx, join_conn);
        duct_proto_release(r.proto);
        return true;
    case resolve_new:
        if (!r.proto) {
            s_close_fd(fd, false);
            return true;
        }
        /* resolve_new — resolve_join's shape without a session to join. The reply
         * leaves ahead of the conn's first egress, so the peer reads it exactly
         * where a retry's answer stands: before any session byte. */
        s_preparse_reply_write(r.proto, fd, listener->xport_type, peer);
        auto new_conn = s_conn_prepare(listener, peer, peek_buf, r.proto, listener->xport_type, fd,
                                       !allow_wait, conn_worker_none, nullptr);
        if (!new_conn) {
            duct_proto_release(r.proto);
            return true;
        }
        /* session_open runs before any frame. */
        if (!duct_sessions_post_session_open(new_conn, r.proto, r.user_ctx, (duct_seal_prefix_t){}, false)) {
            duct_proto_release(r.proto);
            duct_io_conn_close(new_conn, close_internal_error);
        } else if (peek_buf.size)
            duct_frame_rx_post(route, &s_io_this->frame_rx, new_conn);
        return true;
    }
}

/** @brief End the pause of the path listener @p arg: clear its pace and put its read interest back. */
static duct_exec_rc_t s_listener_pace_fire(void *arg)
{
    auto listener = (duct_listener_t *)arg;
    listener->local->pace = timer_handle_null;
    duct_events_listener_rx_interest(s_io_this->trunk.events, listener, true);
    return exec_done;
}

/** @brief Pause @p listener's accepts for 1/rate s: arm its pace timer and withdraw its read interest.
 *  A timer that cannot be armed keeps the listener accepting. */
static void s_listener_pace_begin(duct_io_t *t, duct_listener_t *listener)
{
    auto local = listener->local;
    auto h = duct_timer_add(&t->timers, (uint8_t)t->route.thread_id, 0u,
                            1'000'000u / local->rate, 0u, 1u,
                            s_listener_pace_fire, listener, nullptr);
    if (h == timer_handle_null)
        return;
    local->pace = h;
    duct_events_listener_rx_interest(t->trunk.events, listener, false);
}

/** @brief Cancel @p listener's pace timer when one is armed. */
static void s_listener_pace_end(duct_io_t *t, duct_listener_t *listener)
{
    if (!duct_listener_held(listener))
        return;
    auto local = listener->local;
    duct_timer_cancel(&t->timers, local->pace);
    local->pace = timer_handle_null;
}

/* Owns only the fast path — a single proto with no pre-parse and no probe
 * wait, so nothing to read before deciding — and the first, synchronous probe
 * read; everything past that
 * shares one model-agnostic tail with a probe-wait's retry. The route comes
 * from the calling thread's own I/O context, that thread's event or
 * completion loop always being the caller. */
void duct_io_on_accept(duct_listener_t *listener, duct_sock_t fd, const duct_peer_t *peer)
{
    auto route = &s_io_this->route;
    /* Every accept of a paced listener starts the pause, whatever becomes of the client. */
    if (duct_listener_paced(listener))
        s_listener_pace_begin(s_io_this, listener);

    /* Fast path: single proto, no pre-parse, no probe wait. A declared probe
     * wait takes the first bytes, where a join lead travels. */
    auto box = listener->box;
    if (box->n == 1u && !box->protos[0]->cfg.preparse && !box->protos[0]->cfg.route_key
        && !listener->probe_wait_ms) {
        auto p0 = box->protos[0];
        if (!duct_proto_hold_root(p0)) {
            duct_sock_close(fd);
            return;
        }
        auto conn = s_conn_prepare(listener, peer, (duct_view_u8){},
                                   p0, listener->xport_type, fd, false,
                                   conn_worker_none, nullptr);
        if (!conn) {
            duct_proto_release(p0);
            return;
        }
        if (!duct_sessions_post_session_open(conn, p0,
                                             p0->cfg.user_ctx,
                                             (duct_seal_prefix_t){}, false)) {
            duct_proto_release(p0);
            duct_io_conn_close(conn, close_internal_error);
        }
        return;
    }

    /* Sync dispatch: read, iterate sync pre-parses, then fallback. The read is
     * destructive, peek-then-reread being unreliable on some targets' socket
     * APIs, so every classification path here consumes the bytes for good and
     * re-injects them, less the lead a preparse consumed, into the conn's own
     * RX OLB once one exists. */
    uint8_t peek[DUCT_LISTENER_PEEK_MAX];
    size_t n = 0;
    duct_view_u8 peek_buf = { .data = peek, .size = duct_listener_peek_span(listener->peek_cap) };
    /* rc_again is a would-block signal, nothing arrived yet: proceed with
     * n==0 so a preparse that needs no bytes can still classify. Any other
     * code, a FIN among them, means the peer is gone, so drop the fd. */
    auto peek_rc = duct_xread(fd, listener->xport_type, peek_buf, &n, nullptr, 0, nullptr);
    duct_do_if(peek_rc != rc_ok && peek_rc != rc_again,
        duct_sock_close(fd);
        return;
    );
    s_classify_stream(route, listener, fd, peer,
                      (duct_view_u8){ .data = peek, .size = n },
                      /* allow_wait */ true, nullptr, /* more */ true);
}

/** @brief Open, create, bind, seed and register one conn for the session layer.
 *
 *  @p fd is @c duct_sock_bad for a datagram peer, which has no per-peer socket
 *  yet — classification ran on the shared socket, where TCP had @c accept4 — so
 *  one opens from @p listener's socket, @c nullptr where no listener backs
 *  this conn. @p promote re-tags an existing @c io_tag_pre_conn descriptor in place.
 *  @p worker_id of @c conn_worker_none keeps whatever @ref s_conn_new chose.
 *
 *  The wire binds for a joined leg exactly as for a new session: two legs of
 *  one session on different wires frame one and leave the other raw. First
 *  bytes land before registration, since a proactive backend posts its first
 *  read there, sized off the ring's stage as it stands; appending after that
 *  leaves the posted read stale. A live @p payload pointer seeds even at size
 *  zero — an empty datagram is a record of its own — unless it falls outside
 *  @ref duct_wire_dgram_min to @c max_frame, and is dropped whole.
 *
 *  @return The conn, the protocol ctrl post still owed and due before any frame
 *          reaches the WFQ lane; @c nullptr with socket and slot released.
 */
static duct_conn_t *
s_conn_prepare(duct_listener_t *listener, const duct_peer_t *peer,
               duct_view_u8 payload, const duct_proto_t *proto,
               duct_xport_t xport, duct_sock_t fd, bool promote,
               uint32_t worker_id, const duct_wire_t *leg_wire)
{
    switch (xport) {
    case x_udp_peer:
        if (fd == duct_sock_bad)
            fd = s_dgram_peer_socket_open(listener->listen_fd, peer);
        break;
    case x_local:
        /* Checked ahead of s_conn_new: a client past the session cap takes no pool slot. */
        if (!duct_local_listener_admits(listener)) {
            if (promote)
                s_close_fd(fd, false);
            else
                duct_sock_close(fd);
            return nullptr;
        }
        break;
    default:
        break;
    }
    if (fd == duct_sock_bad)
        return nullptr;
    auto conn = s_conn_new(fd, xport, proto,
                           proto ? duct_proto_cfg_of(proto)->tcp_congestion : nullptr);
    if (!conn)
        return nullptr;
    auto rx = duct_conn_rx_olb(conn);
    if (rx)
        rx->peer = *peer;
    if (worker_id != conn_worker_none)
        conn->worker_id = worker_id;
    if (duct_conn_bind_wire(conn, proto, leg_wire) != rc_ok) {
        s_conn_unwatch_reclaim(s_io_this, conn);
        return nullptr;
    }
    if (payload.data) {
        if (!duct_conn_record_framed(conn))
            duct_olb_rx_append_raw(duct_conn_rx_olb(conn), payload.data, payload.size);
        else if (s_dgram_rx_admits(conn, payload.size))
            duct_dgram_rx_append(duct_conn_rx_olb(conn), payload.data, payload.size);
        duct_conn_rx_staged(conn, payload.size);
    }
    if (!s_conn_register(s_io_this, conn, promote)) {
        s_conn_unwatch_reclaim(s_io_this, conn);
        return nullptr;
    }
    switch (xport) {
    case x_local:
        /* Counted once registered, so every conn that counts has a teardown to drop it. */
        duct_local_listener_take(listener, conn);
        break;
    default:
        break;
    }
    return conn;
}

/** @brief Append one listener-classified datagram to @p conn's own RX ring.
 *
 *  The worker post stays the caller's, which lets the roam branch put its
 *  candidate and its flag between the two.
 *
 *  Enforces datagram bounds checks for peer datagrams arriving on shared
 *  listener sockets. The other checks are @ref s_conn_prepare's seed,
 *  @ref duct_io_rx_commit, and @ref duct_io_rx_commit_units.
 *
 *  Connections assigned to other I/O threads are rejected immediately.
 *
 *  @return false for a missing conn or ring, a conn owned elsewhere, a datagram
 *          outside the wire's bounds, and a ring with no room; nothing appended
 *          in any of them.
 */
static bool s_dgram_rx_append_checked(duct_conn_t *conn, const duct_view_u8 *data)
{
    size_t avail = 0u;
    auto rx = conn ? duct_conn_rx_olb(conn) : nullptr;
    if (!rx
        || conn->io_id != s_io_this->route.thread_id
        || !s_dgram_rx_admits(conn, data->size)
        || duct_olb_rx_try_space(rx, sizeof(duct_dgram_rec_hdr_t) + data->size, true,
                                 &(uint8_t *){nullptr}, &avail) == olb_rx_full)
        return false;
    duct_dgram_rx_append(rx, data->data, data->size);
    duct_conn_rx_staged(conn, data->size);
    return true;
}

/** @brief Answer @p peer with whatever @p proto offers, for a @c resolve_retry.
 *  Sends straight off the listener's own socket: a retry exists to cost no conn
 *  and no session, so nothing is looked up and nothing is allocated. A listener
 *  holding an RIO send state answers through it — a socket registered for RIO
 *  serves RIO calls alone, and a raw sendto on it would report the bytes taken
 *  and lose them. */
static void s_preparse_retry_reply(const duct_listener_t *listener,
                                   const duct_proto_t *proto,
                                   const duct_peer_t *peer,
                                   const duct_peer_t *local)
{
    if (!proto)
        return;
    auto cfg = duct_proto_cfg_of(proto);
    duct_view_u8 reply = {};
    if (!cfg->preparse_reply
        || !cfg->preparse_reply(cfg->preparse_ctx, peer, &reply)
        || !reply.size)
        return;
    if (duct_events_dgram_reply(listener, peer, reply) != rc_not_supported)
        return;
    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)duct_io_sockaddr_from_peer(peer, &ss);
    duct_discard duct_xsend_dgram_from(listener->listen_fd, (struct sockaddr *)&ss,
                                       slen, local, reply);
}

/** @brief Register @p peer as a roaming candidate on @p conn (an @c x_udp_shared
 *  leg) and dispatch @p data with its monotonic @p cand_seq. The §5 pin spans
 *  the registration: a quiesced conn never re-enters @c dgram_peers. */
static void s_dgram_shared_roam_route(duct_listener_t *listener,
                                      const duct_peer_t *peer, const duct_peer_t *local,
                                      const duct_view_u8 *data, duct_conn_t *conn)
{
    auto h = duct_conn_handle_get(conn);
    auto pr = duct_conn_pin(conn, h.gen);
    duct_do_if(pr == rc_closed, return);
    /* rc_defer: unbound — unpinned, same-thread teardown */
    duct_conn_t *dup = nullptr;
    uint64_t seq = 0u;
    if (s_dgram_peer_find(listener, peer, &dup, nullptr, &seq) && dup == conn)
        s_dgram_shared_route_pinned(conn, peer, local, seq, data);
    else {
        s_dgram_peer_candidate_clear(conn);
        s_dgram_shared_reconcile(listener, conn, true);
        seq = ++duct_conn_dgram_ctx(conn)->cand_seq;
        if (!seq)
            seq = ++duct_conn_dgram_ctx(conn)->cand_seq;
        s_dgram_peer_add_at(listener, peer, conn, true, seq);
        duct_conn_state_set(conn, fl_conn_roaming);
        s_dgram_shared_route_pinned(conn, peer, local, seq, data);
    }
    if (pr == rc_ok)
        duct_conn_unpin(conn);
}

/** @brief Classification and dispatch for one already-received datagram
 *  on the listener's shared classification socket: dedup against
 *  in-flight spun-off peers, then fast-path, join-lead, sync-preparse, or
 *  async-preparse resolution, then session-open or conn-join for a
 *  fresh peer. Called from a reactive backend's own readiness-driven
 *  datagram loop or a proactive one's own completion handler.
 */
static void s_classify_dgram(const duct_wfq_route_t *route, duct_listener_t *listener,
                             const duct_peer_t *peer, const duct_peer_t *local,
                             const duct_view_u8 *data)
{
    unsigned peer_idx = s_dgram_peer_idx(peer);
    duct_conn_t *existing = nullptr;
    bool is_candidate = false;
    uint64_t cand_seq = 0u;
    if (s_dgram_peer_find_at(listener, peer_idx, peer, &existing, &is_candidate, &cand_seq)) {
        /* Dispatches datagrams from known peer addresses without re-evaluating
         * new connection classification. */
        if (existing && existing->xport_type == x_udp_shared) {
            s_dgram_shared_route(existing, peer, local, cand_seq, data);
            return;
        }
        /* A datagram from an address this leg is already reachable at retires
         * any candidate standing for it: the client is still where it was, and
         * a surviving candidate is one this frame's own acceptance confirms,
         * for an address nobody accepted anything from. */
        if (existing && !is_candidate)
            s_dgram_peer_candidate_clear(existing);
        if (!s_dgram_rx_append_checked(existing, data))
            return;
        duct_frame_rx_post(route, &s_io_this->frame_rx, existing);
        return;
    }

    /* No probe-wait analog for dgram (a datagram is always a complete
     * read), so this runs the join-lead check, the sync loop and the
     * has-async/fallback tail back to back with nothing between them. A
     * single-proto-no-preparse listener needs no special fast path: the
     * tail's own fallback loop already resolves to the same result (sync
     * loop skips the proto, fallback loop matches it: resolve_new +
     * user_ctx = cfg->user_ctx). */
    auto r = s_resolve_dgram_lead(listener, data);
    if (r.disp == resolve_not_me)
        r = s_resolve_sync(listener, peer, data);
    if (r.disp == resolve_hold)
        r.disp = resolve_not_me;
    r = s_resolve_finish(r);

    switch (r.disp) {
    case resolve_not_me:
        if (r.want_async) {
            duct_discard s_preparse_post(listener, duct_sock_bad, peer, local, *data, false);
            return;
        }
        [[fallthrough]];
    case resolve_reject:
        duct_proto_release(r.proto);
        return;
    case resolve_retry:
        s_preparse_retry_reply(listener, r.proto, peer, local);
        duct_proto_release(r.proto);
        return;
    case resolve_hold:
    case resolve_count:
        duct_unreachable();
    case resolve_join:
        if (!r.proto)
            return;
        auto tok = (duct_session_handle_t){ .word = r.tok };
        auto target = duct_session_by_handle(tok);
        if (!target) {
            duct_proto_release(r.proto);
            return;
        }
        if (duct_has(duct_proto_cfg_of(r.proto)->flags, fl_proto_dgram_shared)) {
            /* Occupied slot: this leg's client roamed, its address changing
             * under preparse's own CID map. Registers the new peer as a
             * candidate (retiring older addresses only after worker AEAD
             * confirmation) and routes inbound traffic onto the existing conn. */
            auto slot = duct_session_conn_at(target, r.conn_id);
            if (slot.word) {
                auto conn = duct_conn_by_handle(slot);
                if (conn && conn->xport_type == x_udp_shared)
                    s_dgram_shared_roam_route(listener, peer, local, data, conn);
                duct_proto_release(r.proto);
                return;
            }
            s_dgram_shared_admit_join(route, listener, peer, local, data, r.proto,
                                      (uint32_t)target->worker_id, tok, r.conn_id);
            duct_proto_release(r.proto);
            return;
        }
        auto held = duct_session_conn_at(target, r.conn_id);
        if (held.word) {
            /* This leg's client changed address. The new one routes inbound
             * now, off preparse alone, the same way the shared branch above
             * aliases its own; the socket replies leave on moves later, once
             * the protocol accepts a frame. Splitting the two keeps a
             * guessed session handle from redirecting a session's replies,
             * which a connect() doing both at once cannot. */
            auto roamed = duct_conn_by_handle(held);
            /* Cross-thread SO_REUSEPORT datagrams targeting legs assigned to
             * other I/O threads are dropped. */
            if (!roamed || roamed->xport_type != x_udp_peer
                || roamed->io_id != s_io_this->route.thread_id) {
                duct_proto_release(r.proto);
                return;
            }
            /* Append, candidate, ack total, flag, post: the worker learns of
             * this frame only from that post and reads roam_at only under the
             * flag, so it never sees either half-set. A refused append leaves
             * the leg the candidate it already had. */
            if (!s_dgram_rx_append_checked(roamed, data)) {
                duct_proto_release(r.proto);
                return;
            }
            auto rx = duct_conn_rx_olb(roamed);
            s_dgram_peer_candidate_clear(roamed);
            s_dgram_peer_add_idx(listener, peer_idx, peer, roamed, true, 0u);
            duct_atomic_store(&rx->roam_at,
                      duct_olb_rx_total_at(rx, duct_atomic_load(&rx->h.stage, relaxed)),
                      release);
            duct_conn_state_set(roamed, fl_conn_roaming);
            duct_frame_rx_post(route, &s_io_this->frame_rx, roamed);
            duct_proto_release(r.proto);
            return;
        }
        auto jconn = s_conn_prepare(listener, peer, *data, r.proto, x_udp_peer,
                                    duct_sock_bad, false, (uint32_t)target->worker_id, nullptr);
        if (!jconn) {
            duct_proto_release(r.proto);
            return;
        }
        if (!duct_sessions_post_conn_join(jconn, tok, r.conn_id, peer, (duct_seal_prefix_t){})) {
            duct_io_conn_close(jconn, close_internal_error);
            duct_proto_release(r.proto);
            return;
        }
        duct_frame_rx_post(route, &s_io_this->frame_rx, jconn);
        s_dgram_peer_add_idx(listener, peer_idx, peer, jconn, false, 0u);
        duct_proto_release(r.proto);
        return;
    case resolve_new:
        if (!r.proto)
            return;
        if (duct_has(duct_proto_cfg_of(r.proto)->flags, fl_proto_dgram_shared)) {
            auto sconn = s_dgram_shared_conn_new(route, listener, peer, local, r.proto, conn_worker_none);
            if (!sconn) {
                duct_proto_release(r.proto);
                return;
            }
            if (!duct_sessions_post_session_open(sconn, r.proto, r.user_ctx, (duct_seal_prefix_t){}, false)) {
                duct_proto_release(r.proto);
                duct_io_conn_close(sconn, close_internal_error);
                return;
            }
            s_dgram_shared_admit_tail(listener, peer, local, data, sconn);
            return;
        }
        auto nconn = s_conn_prepare(listener, peer, *data, r.proto, x_udp_peer,
                                    duct_sock_bad, false, conn_worker_none, nullptr);
        if (!nconn) {
            duct_proto_release(r.proto);
            return;
        }
        if (!duct_sessions_post_session_open(nconn, r.proto, r.user_ctx, (duct_seal_prefix_t){}, false)) {
            duct_proto_release(r.proto);
            duct_io_conn_close(nconn, close_internal_error);
            return;
        }
        duct_frame_rx_post(route, &s_io_this->frame_rx, nconn);
        s_dgram_peer_add_idx(listener, peer_idx, peer, nconn, false, 0u);
        return;
    }
}

/* Reached from a reactive backend's readiness-driven read loop, or from a
 * proactive one's completion handler. */
void duct_io_on_dgram_from(duct_listener_t *listener, const duct_peer_t *peer,
                           const duct_peer_t *local, duct_view_u8 *data, uint32_t seg)
{
    /* A zero-length datagram is a datagram, and the single-unit path carries
     * it: the split loop's condition is false at once for an empty read. */
    if (!seg || seg >= data->size) {
        s_classify_dgram(&s_io_this->route, listener, peer, local, data);
        return;
    }
    s_rtstat_gro(data->size, seg);
    if (s_dgram_shared_route_group(listener, peer, local, data, seg))
        return;
    /* Walked apart one datagram at a time, so nothing past here learns they
     * arrived together. */
    for (size_t off = 0u; off < data->size; off += seg) {
        size_t take = duct_min(data->size - off, (size_t)seg);
        s_classify_dgram(&s_io_this->route, listener, peer, local,
                         &(duct_view_u8){ .data = data->data + off, .size = take });
    }
}

void duct_io_on_dgram(duct_listener_t *listener, const duct_peer_t *peer,
                      duct_view_u8 *data, uint32_t seg)
{
    duct_io_on_dgram_from(listener, peer, nullptr, data, seg);
}

bool duct_io_on_dgram_slot(duct_listener_t *listener, const duct_peer_t *peer, uint32_t slot,
                           size_t bytes, uint32_t seg, bool lend)
{
    auto t = s_io_this;
    auto pool = listener->rx_slots;
    if (lend) {
        t->held[0] = slot;
        t->n_held = 1u;
        t->held_pool = pool;
    }
    auto span = duct_listener_rx_span(listener, pool, slot);
    duct_io_on_dgram(listener, peer, &(duct_view_u8){ .data = span.data, .size = bytes }, seg);
    bool lent = lend && t->held[0] == treiber_empty;
    t->n_held = 0u;
    t->held_pool = nullptr;
    return lent;
}

uint32_t duct_io_rx_slots_acquire(duct_listener_t *listener, duct_view_u8 *out)
{
    auto t = s_io_this;
    duct_do_if(!t || t->n_held, return 0u);
    auto pool = listener->rx_slots;
    t->n_held = duct_x_slot_acquire_n(pool, t->held, duct_dgram_rx_batch);
    for (uint32_t i = 0u; i < t->n_held; ++i)
        out[i] = duct_listener_rx_span(listener, pool, t->held[i]);
    if (t->n_held)
        t->held_pool = pool;
    return t->n_held;
}

void duct_io_rx_slots_release(void)
{
    auto t = s_io_this;
    duct_do_if(!t || !t->held_pool, return);
    uint32_t back = 0u;
    for (uint32_t i = 0u; i < t->n_held; ++i)
        if (t->held[i] != treiber_empty)
            t->held[back++] = t->held[i];
    duct_x_slot_release_n(t->held_pool, t->held, back);
    t->n_held = 0u;
    t->held_pool = nullptr;
}

duct_view_u8 duct_io_dgram_rx_scratch(void)
{
    auto t = s_io_this;
    duct_do_if(!t, return (duct_view_u8){});
    if (!t->dgram_scratch)
        t->dgram_scratch = duct_new(uint8_t, DUCT_LISTENER_DGRAM_DEFAULT);
    duct_do_if(!t->dgram_scratch, return (duct_view_u8){});
    return (duct_view_u8){ .data = duct_at(t->dgram_scratch), .size = duct_len(t->dgram_scratch) };
}

/** @brief Take @p listener's socket off @p t's readiness set, or put it back. */
static void s_listener_rx_park(duct_io_t *t, duct_listener_t *listener, bool parked)
{
    listener->flags = parked
        ? duct_or(listener->flags, fl_listener_rx_parked)
        : duct_and(listener->flags, duct_not(fl_listener_rx_parked));
    duct_events_listener_rx_interest(t->trunk.events, listener, !parked);
}

/* The re-check runs past a seq_cst fence that pairs with the seq_cst step ahead of
 * s_rx_unstall and the slot return of duct_io_rx_slot_drop: either it sees their
 * slot, or they see stalled and post the resume. */
bool duct_io_dgram_rx_stall(duct_listener_t *listener)
{
    auto t = s_io_this;
    auto pool = listener->rx_slots;
    if (!pool->range.base || !duct_atomic_load(&pool->live, acquire))
        return false;
    s_listener_rx_park(t, listener, true);
    duct_atomic_store(&pool->stalled, true, relaxed);
    atomic_thread_fence(memory_order_seq_cst);
    if (!duct_x_slot_pool_dry(pool)
        && duct_atomic_exchange(&pool->stalled, false, acq_rel)) {
        s_listener_rx_park(t, listener, false);
        return false;
    }
    return true;
}

/** @brief Put back every parked listener of this thread: a stream listener at once, a
 *  datagram listener whose pool is no longer stalled.
 *  The latch goes back by exchange, so a poster that found it still up has its
 *  stall clear published to this walk.
 */
static duct_exec_rc_t s_msg_exec_rx_resume(void *self)
{
    auto m = (duct_msg_rx_resume *)self;
    duct_discard duct_atomic_exchange(&m->latch, 0u, acq_rel);
    auto t = s_io_this;
    for (auto l = t->listeners; l; l = l->next) {
        if (!duct_has(l->flags, fl_listener_rx_parked))
            continue;
        if (!l->rx_slots)
            duct_io_accept_unpark(l);
        else if (!duct_atomic_load(&l->rx_slots->stalled, acquire))
            s_listener_rx_park(t, l, false);
    }
    return exec_done;
}

/** @brief Post io thread @p io_id its resume, unless one is already in flight.
 *  Posts nothing to a thread whose events duct_io_cleanup has already closed, nor
 *  once the cleanup is done: a slot returned or a socket closed during engine
 *  teardown finds that thread's @c trunk.events null or @c s_imod.n_io 0.
 */
static void s_rx_resume_post(unsigned io_id)
{
    if (io_id >= s_imod.n_io || !s_imod.xports[io_id].trunk.events)
        return;
    auto t = &s_imod.xports[io_id];
    if (duct_atomic_exchange(&t->rx_resume.latch, 1u, acq_rel) != 0u)
        return;
    s_msg_post(io_id, &t->rx_resume);
}

/** @brief Take @p pool's stall back, where it is stalled, and post its reader
 *  the resume.
 *  The caller's seq_cst return ahead of the test pairs with the fence
 *  @ref duct_io_dgram_rx_stall takes between setting @c stalled and its re-check. */
static void s_rx_unstall(duct_x_slot_pool_t *pool)
{
    if (duct_x_slot_unstall(pool))
        s_rx_resume_post(pool->reader);
}

void duct_io_rx_slot_drop(duct_x_slot_pool_t *pool, uint32_t idx, bool claim)
{
    bool last = duct_x_slot_drop(pool, idx, claim);
    duct_do_if(!last, return);
    duct_x_slot_release(pool, idx);
    s_rx_unstall(pool);
    duct_x_slot_pool_reap(pool);
}

void duct_io_accept_park(duct_listener_t *listener)
{
    s_listener_rx_park(s_io_this, listener, true);
    duct_atomic_fetch(add, &s_imod.accept_parked, 1u, seq_cst);
}

void duct_io_accept_unpark(duct_listener_t *listener)
{
    s_listener_rx_park(s_io_this, listener, false);
    duct_atomic_fetch(sub, &s_imod.accept_parked, 1u, relaxed);
}

duct_result_t duct_io_accept(duct_listener_t *listener, duct_sock_t *fd, struct sockaddr_storage *addr)
{
    auto rc = duct_xaccept(listener->listen_fd, fd, addr);
    if (rc != rc_defer)
        return rc;
    duct_io_accept_park(listener);
    rc = duct_xaccept(listener->listen_fd, fd, addr);
    if (rc != rc_defer)
        duct_io_accept_unpark(listener);
    return rc;
}

/* The fence pairs with the seq_cst raise of duct_io_accept_park: either this read sees
 * the park, or the accept duct_io_accept retries past that park sees the descriptor the
 * caller has just closed. */
void duct_io_accept_resume(void)
{
    atomic_thread_fence(memory_order_seq_cst);
    if (!duct_atomic_load(&s_imod.accept_parked, relaxed))
        return;
    for (unsigned i = 0u; i < s_imod.n_io; ++i)
        s_rx_resume_post(i);
}

/** @brief Scope-exit end of the async pre-parse message @p r points at.
 *  Gives back the listener reference taken when the job was posted, then frees the message. The
 *  release is the last use of @c listener: it frees the listener when @c duct_listener_close
 *  already ran and this was the last outstanding reference.
 */
static void s_preparse_end(duct_msg_pre_parse **r)
{
    auto m = *r;
    auto l = m->listener;
    auto b = m->box;
    --b->inflight;
    if (b != l->box)
        s_retire_drain(l);
    if (m->proto)
        duct_proto_release(m->proto);
    duct_listener_release_pre_conn_ref(l);
    duct_del(m);
}

static duct_exec_rc_t s_preparse_exec_result(void *self)
{
    [[gnu::cleanup(s_preparse_end)]] duct_msg_pre_parse *result = self;
    auto l = result->listener;
    auto payload = s_preparse_payload(result);
    auto route = &s_io_this->route;
    bool is_dgram = l && l->xport_type == x_udp;
    unsigned peer_idx = is_dgram ? s_dgram_peer_idx(&result->peer) : 0u;
    if (is_dgram)
        s_dgram_peer_clear_pending_at(l, peer_idx, &result->peer);

    if (result->box != l->box && result->proto && !duct_protos_box_has(l->box, result->proto))
        result->decision = resolve_reject;
    if (result->decision == resolve_new && result->proto
        && duct_proto_state_of(result->proto) != proto_on)
        result->decision = resolve_reject;

    switch (result->decision) {
    case resolve_retry:
        if (is_dgram)
            s_preparse_retry_reply(l, result->proto, &result->peer, &result->local);
        [[fallthrough]];
    case resolve_reject:
    case resolve_not_me:
    case resolve_hold:
    case resolve_count:
        if (!is_dgram && result->fd != duct_sock_bad)
            s_close_fd(result->fd, false);
        return exec_done;
    case resolve_join:
    case resolve_new:
        if (!result->proto) {
            if (!is_dgram && result->fd != duct_sock_bad)
                s_close_fd(result->fd, false);
            return exec_done;
        }
        break;
    }

    duct_session_t *target = nullptr;
    duct_session_handle_t join_tok = {};
    if (result->decision == resolve_join) {
        join_tok = (duct_session_handle_t){ .word = result->join_tok };
        target = duct_session_by_handle(join_tok);
        if (!target) {
            if (!is_dgram && result->fd != duct_sock_bad)
                s_close_fd(result->fd, false);
            return exec_done;
        }
    }

    if (is_dgram && duct_has(duct_proto_cfg_of(result->proto)->flags, fl_proto_dgram_shared)) {
        if (!target) {
            auto conn = s_dgram_shared_conn_new(route, l, &result->peer, &result->local,
                                                result->proto, conn_worker_none);
            if (!conn)
                return exec_done;
            if (!duct_sessions_post_session_open(conn, result->proto, result->user_ctx,
                                                 (duct_seal_prefix_t){}, false)) {
                duct_io_conn_close(conn, close_internal_error);
                return exec_done;
            }
            result->proto = nullptr;
            s_dgram_shared_admit_tail(l, &result->peer, &result->local, &payload, conn);
            return exec_done;
        }
        auto slot = duct_session_conn_at(target, result->join_conn_id);
        if (slot.word) {
            auto held = duct_conn_by_handle(slot);
            if (held && held->xport_type == x_udp_shared)
                s_dgram_shared_roam_route(l, &result->peer, &result->local,
                                          &payload, held);
            return exec_done;
        }
        s_dgram_shared_admit_join(route, l, &result->peer, &result->local,
                                  &payload, result->proto, (uint32_t)target->worker_id,
                                  join_tok, result->join_conn_id);
        return exec_done;
    }

    /* A stream conn's seed starts past the lead its preparse consumed. */
    auto seed = payload;
    if (!is_dgram && result->lead)
        seed = result->lead < seed.size
             ? (duct_view_u8){ .data = (uint8_t *)seed.data + result->lead,
                             .size = seed.size - result->lead }
             : (duct_view_u8){};
    auto conn = s_conn_prepare(l,
                               &result->peer, seed, result->proto,
                               is_dgram ? x_udp_peer : l->xport_type,
                               is_dgram ? duct_sock_bad : result->fd,
                               result->fd_registered,
                               target ? (uint32_t)target->worker_id
                                      : conn_worker_none,
                               nullptr);
    if (!conn)
        return exec_done;
    bool posted = target
        ? duct_sessions_post_conn_join(conn, join_tok, result->join_conn_id, &result->peer,
                                       (duct_seal_prefix_t){})
        : duct_sessions_post_session_open(conn, result->proto, result->user_ctx,
                                          (duct_seal_prefix_t){}, false);
    if (!posted) {
        duct_io_conn_close(conn, close_internal_error);
        return exec_done;
    }
    if (!target)
        result->proto = nullptr;
    if (seed.data)
        duct_frame_rx_post(route, &s_io_this->frame_rx, conn);
    if (is_dgram)
        s_dgram_peer_add_idx(l, peer_idx, &result->peer, conn, false, 0u);
    return exec_done;
}

/** @brief Tracks active datagram peers in @c dgram_peers to route packets
 *  from the shared listener to existing connections.
 */
typedef struct s_dgram_peer_node {
    duct_hash_handle_t  hh;
    duct_peer_t         peer;
    duct_conn_handle_t  conn;
    uint64_t            cand_seq;
    bool                candidate;
} dgram_peer_node_t;

/** @brief Bucket count for dgram_peers: internal dispatch-path sizing.
 *  Power of two so the mask-and index stays one instruction.
 */
static constexpr unsigned s_dgram_peer_buckets = 128u;
static constexpr unsigned s_dgram_peer_mask = s_dgram_peer_buckets - 1u;
/** @brief Maximum concurrent unpromoted candidate addresses kept per @c x_udp_shared conn. */
static constexpr unsigned s_dgram_peer_cand_cap = 4u;

/* Folds the family-and-port word and all 16 bytes of addr.v6 through the splitmix64 finalizer,
 * whatever the family: an IPv4 peer's unused tail is zero, as duct_x_same_peer, which compares the
 * same bytes, requires. */
uint64_t duct_peer_hash(const duct_peer_t *peer)
{
    uint32_t family_port;
    memcpy(&family_port, &peer->family, sizeof family_port);
    uint64_t lo, hi;
    memcpy(&lo, peer->addr.v6, sizeof lo);
    memcpy(&hi, peer->addr.v6 + sizeof lo, sizeof hi);
    uint64_t h = duct_splitmix64(family_port);
    h = duct_splitmix64(h ^ lo);
    return duct_splitmix64(h ^ hi);
}

/** @brief Lookup for @p peer among in-flight entries.
 *
 *  @retval false  No entry was ever recorded for @p peer: a fresh peer,
 *                 safe to resolve as new.
 *  @retval true   A matching entry exists, even if its conn has since been
 *                 reclaimed, @p out_conn left null then — that peer identity
 *                 was just torn down, and admission must not re-admit it as
 *                 new on losing a race with the conn's own reclaim.
 *  @param out_candidate  True when the match is an address @p out_conn routes
 *                 from but does not yet reply to. Null to ignore.
 *
 *  A dead match is pruned here, safe because dgram_peers is io-thread-owned
 *  for a listener's whole live span. A node whose conn is the null handle is
 *  a pending entry, an async pre-parse in flight with no conn yet: a live
 *  match, never pruned, since a null handle resolves to no conn either way.
 */
static unsigned s_dgram_peer_idx(const duct_peer_t *peer)
{
    return duct_hash_idx(duct_peer_hash(peer), s_dgram_peer_mask);
}

static bool
s_dgram_peer_find_at(duct_listener_t *listener, unsigned idx, const duct_peer_t *peer,
                     duct_conn_t **out_conn, bool *out_candidate, uint64_t *out_cand_seq)
{
    *out_conn = nullptr;
    if (out_candidate)
        *out_candidate = false;
    if (out_cand_seq)
        *out_cand_seq = 0u;
    auto buckets = (duct_hash_handle_t **)listener->dgram_peers;
    if (!buckets)
        return false;
    for (auto h = buckets[idx]; h;) {
        auto next = h->next;
        auto node = duct_hash_entry(h, dgram_peer_node_t, hh);
        if (!duct_x_same_peer(&node->peer, peer)) {
            h = next;
            continue;
        }
        if (!node->conn.word)
            return true;
        auto conn = duct_conn_by_handle(node->conn);
        if (!conn || duct_conn_phase(conn) >= conn_quiesced) {
            bool shared = conn ? conn->xport_type == x_udp_shared
                               : listener->dgram_tx_outbox != nullptr;
            /* Quiesced: the node goes; a shared listener classifies the next
             * opening datagram afresh, while x_udp_peer keeps its one-shot guard. */
            duct_hash_remove(&node->hh);
            duct_del(node);
            if (!shared)
                return true;
            h = next;
            continue;
        }
        *out_conn = conn;
        if (out_candidate)
            *out_candidate = node->candidate;
        if (out_cand_seq)
            /* Routing seq: a settled node keeps its watermark in cand_seq,
             * but only a candidate's datagram carries one. */
            *out_cand_seq = node->candidate ? node->cand_seq : 0u;
        return true;
    }
    return false;
}

static bool
s_dgram_peer_find(duct_listener_t *listener, const duct_peer_t *peer,
                  duct_conn_t **out_conn, bool *out_candidate, uint64_t *out_cand_seq)
{
    return s_dgram_peer_find_at(listener, s_dgram_peer_idx(peer), peer,
                                out_conn, out_candidate, out_cand_seq);
}

static duct_hash_handle_t **s_dgram_peer_ensure_buckets(duct_listener_t *listener)
{
    auto buckets = (duct_hash_handle_t **)listener->dgram_peers;
    if (!buckets) {
        buckets = duct_at(duct_new(duct_hash_handle_t *, s_dgram_peer_buckets));
        if (!buckets)
            return nullptr;
        listener->dgram_peers = buckets;
    }
    return buckets;
}

static duct_hash_handle_t **
s_dgram_peer_prepare_bucket(duct_listener_t *listener, unsigned idx)
{
    auto buckets = s_dgram_peer_ensure_buckets(listener);
    if (!buckets)
        return nullptr;
    auto h = buckets[idx];
    while (h) {
        auto next = h->next;
        auto node = duct_hash_entry(h, dgram_peer_node_t, hh);
        if (node->conn.word && !duct_conn_by_handle(node->conn)) {
            duct_hash_remove(&node->hh);
            duct_del(node);
        }
        h = next;
    }
    return buckets;
}

static void s_dgram_peer_add_idx(duct_listener_t *listener, unsigned idx, const duct_peer_t *peer,
                                 duct_conn_t *conn, bool candidate, uint64_t cand_seq)
{
    auto buckets = s_dgram_peer_prepare_bucket(listener, idx);
    if (!buckets)
        return;
    auto node = duct_new(dgram_peer_node_t);
    if (!node)
        return;
    *node = (dgram_peer_node_t){ .peer = *peer, .conn = duct_conn_handle_get(conn),
                                   .cand_seq = cand_seq, .candidate = candidate };
    duct_hash_insert(&buckets[idx], &node->hh);
}

static void s_dgram_peer_add_at(duct_listener_t *listener, const duct_peer_t *peer,
                                duct_conn_t *conn, bool candidate, uint64_t cand_seq)
{
    s_dgram_peer_add_idx(listener, s_dgram_peer_idx(peer), peer, conn, candidate, cand_seq);
}

static void s_dgram_peer_add(duct_listener_t *listener, const duct_peer_t *peer, duct_conn_t *conn)
{
    s_dgram_peer_add_idx(listener, s_dgram_peer_idx(peer), peer, conn, false, 0u);
}

/** @brief @p conn's candidate node, and in @p out_listener the listener holding
 *  it.
 *  A full walk of every listener this io thread owns, which keeps the address
 *  off the conn itself; it runs once per roam, against a table
 *  @ref s_dgram_peer_prepare already walks whole on every insert.
 */
static dgram_peer_node_t *
s_dgram_peer_candidate_find(duct_conn_t *conn, duct_listener_t **out_listener)
{
    auto handle = duct_conn_handle_get(conn);
    for (auto l = s_io_this->listeners; l; l = l->next) {
        auto buckets = (duct_hash_handle_t **)l->dgram_peers;
        if (!buckets)
            continue;
        for (unsigned i = 0u; i < s_dgram_peer_buckets; ++i)
            for (auto h = buckets[i]; h; h = h->next) {
                auto node = duct_hash_entry(h, dgram_peer_node_t, hh);
                if (node->candidate && node->conn.word == handle.word) {
                    *out_listener = l;
                    return node;
                }
            }
    }
    return nullptr;
}

/** @brief Unmap every address @p keep's conn answered at before @p keep.
 *  A retired address left mapped routes into this session whoever the kernel
 *  hands that 4-tuple to next.
 */
static void s_dgram_peer_drop_others(duct_listener_t *listener,
                                     const dgram_peer_node_t *keep)
{
    auto buckets = (duct_hash_handle_t **)listener->dgram_peers;
    if (!buckets)
        return;
    for (unsigned i = 0u; i < s_dgram_peer_buckets; ++i) {
        auto h = buckets[i];
        while (h) {
            auto next = h->next;
            auto node = duct_hash_entry(h, dgram_peer_node_t, hh);
            if (node != keep && node->conn.word == keep->conn.word) {
                duct_hash_remove(&node->hh);
                duct_del(node);
            }
            h = next;
        }
    }
}

/** @brief Drop @p conn's candidate address and lower its roaming flag.
 *  The flag test leads so every other conn pays one relaxed load for this.
 */
static void s_dgram_peer_candidate_clear(duct_conn_t *conn)
{
    if (!duct_has(duct_conn_state(conn), fl_conn_roaming))
        return;
    duct_listener_t *listener = nullptr;
    auto node = s_dgram_peer_candidate_find(conn, &listener);
    if (node) {
        duct_hash_remove(&node->hh);
        duct_del(node);
    }
    duct_conn_state_clear(conn, fl_conn_roaming);
}

/** @brief Reconcile @p conn's @c dgram_peers entries on an @c x_udp_shared leg
 *  against the worker's @c settled_seq and @c accepted_seq frontiers.
 *
 *  @c settled_seq is loaded (acquire) strictly ahead of @c accepted_seq to pair
 *  with the worker's release order: seeing a @c settled_seq at or past a node's
 *  @c cand_seq guarantees its acceptance (if accepted) is already visible in
 *  @c accepted_seq. Promotes the node matching @c accepted_seq, drops superseded
 *  entries (@c < accepted_seq) and worker-rejected candidates, and when
 *  @p drop_to_cap holds, evicts the oldest remaining candidate if @p conn
 *  already reached @ref s_dgram_peer_cand_cap.
 */
static void s_dgram_shared_reconcile(duct_listener_t *listener, duct_conn_t *conn, bool drop_to_cap)
{
    if (!listener || !listener->dgram_peers) {
        duct_conn_state_clear(conn, fl_conn_roaming);
        return;
    }
    auto dctx = duct_conn_dgram_ctx(conn);
    uint64_t set = duct_atomic_load(&dctx->settled_seq, acquire);
    uint64_t acc = duct_atomic_load(&dctx->accepted_seq, acquire);
    uint64_t conn_word = duct_conn_handle_get(conn).word;
    auto buckets = (duct_hash_handle_t **)listener->dgram_peers;

    unsigned n_cand = 0u;
    dgram_peer_node_t *oldest = nullptr;
    for (unsigned i = 0u; i < s_dgram_peer_buckets; ++i) {
        auto h = buckets[i];
        while (h) {
            auto next = h->next;
            auto node = duct_hash_entry(h, dgram_peer_node_t, hh);
            if (node->conn.word == conn_word) {
                if (node->cand_seq < acc
                    || (node->candidate && node->cand_seq > acc && node->cand_seq <= set)) {
                    duct_hash_remove(&node->hh);
                    duct_del(node);
                } else if (node->cand_seq == acc) {
                    node->candidate = false;
                } else if (node->candidate) {
                    ++n_cand;
                    if (!oldest || node->cand_seq < oldest->cand_seq)
                        oldest = node;
                }
            }
            h = next;
        }
    }
    if (drop_to_cap && n_cand >= s_dgram_peer_cand_cap && oldest) {
        duct_hash_remove(&oldest->hh);
        duct_del(oldest);
        --n_cand;
    }
    if (!n_cand)
        duct_conn_state_clear(conn, fl_conn_roaming);
}

/** @brief Move @p conn's connected socket to its candidate address.
 *
 *  The move runs only while the ring's @c accept_at reaches its @c roam_at: a
 *  candidate replaced since the worker's post carries a later @c roam_at, and
 *  an ack of a rejected frame never raises @c accept_at. A refused move leaves
 *  the flag raised, and the next accepted frame asks again.
 */
static void s_req_do_peer_roam(duct_conn_t *conn)
{
    if (conn->xport_type == x_udp_shared) {
        s_dgram_shared_reconcile(duct_conn_dgram_ctx(conn)->listener, conn, false);
        return;
    }
    duct_listener_t *listener = nullptr;
    auto node = s_dgram_peer_candidate_find(conn, &listener);
    if (!node) {
        duct_conn_state_clear(conn, fl_conn_roaming);
        return;
    }
    if (conn->xport_type == x_udp_shared) {
        auto dctx = duct_conn_dgram_ctx(conn);
        if (duct_atomic_load(&dctx->accepted_seq, acquire) < node->cand_seq)
            return;
        s_dgram_peer_drop_others(listener, node);
        node->candidate = false;
        duct_conn_state_clear(conn, fl_conn_roaming);
        return;
    }
    auto rx = duct_conn_rx_olb(conn);
    if (duct_atomic_load(&rx->accept_at, acquire) < duct_atomic_load(&rx->roam_at, relaxed))
        return;
    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)duct_io_sockaddr_from_peer(&node->peer, &ss);
    if (duct_xconnect_dgram_peer(conn->fd, (struct sockaddr *)&ss, slen) != rc_ok)
        return;
    s_dgram_peer_drop_others(listener, node);
    node->candidate = false;
    duct_conn_state_clear(conn, fl_conn_roaming | fl_conn_gso_off);
}

/** @brief In-flight marker for @p peer's async pre-parse decision,
 *  before any conn exists. Blocks a retransmit from resolving as a
 *  brand-new peer while classification is still on a worker. Cleared
 *  once the decision lands, whatever it turns out to be.
 */
static void s_dgram_peer_add_pending(duct_listener_t *listener, const duct_peer_t *peer)
{
    auto buckets = s_dgram_peer_ensure_buckets(listener);
    if (!buckets)
        return;
    auto node = duct_new(dgram_peer_node_t);
    if (!node)
        return;
    *node = (dgram_peer_node_t){ .peer = *peer, .conn = conn_handle_null };
    duct_hash_insert(&buckets[s_dgram_peer_idx(peer)], &node->hh);
}

static void s_dgram_peer_clear_pending_at(duct_listener_t *listener, unsigned idx, const duct_peer_t *peer)
{
    auto buckets = (duct_hash_handle_t **)listener->dgram_peers;
    if (!buckets)
        return;
    for (auto h = buckets[idx]; h; h = h->next) {
        auto node = duct_hash_entry(h, dgram_peer_node_t, hh);
        if (!node->conn.word && duct_x_same_peer(&node->peer, peer)) {
            duct_hash_remove(&node->hh);
            duct_del(node);
            return;
        }
    }
}

void duct_io_listener_dgram_peers_free(duct_listener_t *listener)
{
    auto buckets = (duct_hash_handle_t **)listener->dgram_peers;
    if (!buckets)
        return;
    for (unsigned i = 0u; i < s_dgram_peer_buckets; ++i)
        for (auto h = buckets[i]; h; ) {
            auto next = h->next;
            auto node = duct_hash_entry(h, dgram_peer_node_t, hh);
            duct_del(node);
            h = next;
        }
    duct_del(buckets);
    listener->dgram_peers = nullptr;
}

/* Read-only over the table; the entries themselves are torn down afterward. */
void duct_io_listener_dgram_peers_close_all(duct_listener_t *listener)
{
    auto buckets = (duct_hash_handle_t **)listener->dgram_peers;
    if (!buckets)
        return;
    for (unsigned i = 0u; i < s_dgram_peer_buckets; ++i)
        for (auto h = buckets[i]; h; h = h->next) {
            auto node = duct_hash_entry(h, dgram_peer_node_t, hh);
            auto conn = duct_conn_by_handle(node->conn);
            if (!conn)
                continue;
            /* A connected socket that takes its own peer's datagrams keeps
             * receiving with the listener gone. */
            if (conn->xport_type == x_udp_peer && duct_x_port_sharing >= x_port_share_connected)
                continue;
            duct_io_conn_close(conn, close_io_error);
        }
}

/** @brief Congestion control a dial's socket asks for: a leg dial's own, else
 *  its protocol's. */
static const char *s_dial_cc(const duct_conn_intent_t *seed)
{
    return seed->kind == intent_leg && seed->leg.tcp_congestion[0]
         ? seed->leg.tcp_congestion : duct_proto_cfg_of(seed->proto)->tcp_congestion;
}

/** @brief Promotes successfully dialed @p fd into a connection.
 *  Acquires slot, re-tags pending dial descriptor in place, dispatches
 *  session-open or leg-attach, and starts TX.
 *
 *  Registers before the wire binds and before @c worker_id, the one admitted
 *  path that skips @ref s_conn_prepare. An outbound dial carries nothing
 *  buffered, so the seed-before-register rule that helper keeps has no case
 *  here; a dial that ever carries a payload to seed turns this into the defect
 *  the rule prevents. @p peer is the dialed address, the conn's own from here
 *  on; an @c x_local dial names a path, so its @c duct_peer_t stays empty.
 *
 *  @return false only if the acquire or register step failed. The
 *  caller still owns reporting that; this only decides whether to.
 */
static bool s_dial_promote(duct_io_t *t, duct_sock_t fd, duct_conn_intent_t seed,
                           const duct_peer_t *peer)
{
    auto conn = s_conn_new(fd, seed.xport, seed.proto, s_dial_cc(&seed));
    if (!conn)
        return false;
    if (seed.worker != conn_worker_none)
        conn->worker_id = seed.worker;
    auto rx = duct_conn_rx_olb(conn);
    if (rx)
        rx->peer = *peer;
    if (!s_conn_register(t, conn, true)) {
        s_conn_unwatch_reclaim(t, conn);
        return false;
    }
    if (!s_connect_ok(conn, seed))
        return false;
    /* TX kick only: promoting the fd already armed its read interest, and
     * a proactive backend forbids re-posting RX mid-flight. A
     * level-triggered backend still needs write-interest reconciled once,
     * harmless elsewhere. */
    s_tx_start(conn);
    return true;
}

/** @brief Outbound connect start on the reactor.
 *  Connects prepared descriptor and registers a pending dial to defer connection
 *  slot acquisition until resolution. @p seed specifies dial variant; xport
 *  reads @p target as peer address or socket path.
 *
 *  On proactive backends, datagram connects post synthetic completions since
 *  ConnectEx does not support datagram sockets.
 */
static void s_dial_begin(duct_io_t *t, const duct_dial_target_t *target,
                            duct_conn_intent_t seed, uint32_t connect_timeout_ms, duct_sock_t fd)
{
    struct sockaddr_storage ss;
    socklen_t slen;
    switch (seed.xport) {
    case x_local:
        slen = (socklen_t)duct_io_sockaddr_from_path(target->path, &ss);
        break;
    default:
        slen = (socklen_t)duct_io_sockaddr_from_peer(&target->peer, &ss);
        break;
    }
    auto err = duct_xconnect(seed.xport, fd, (struct sockaddr *)&ss, slen);
    if (err != rc_ok) {
        s_connect_error(&t->route, seed, err);
        return;
    }
    auto pre_conn = s_pre_conn_take(t);
    if (!pre_conn) {
        duct_sock_close(fd);
        s_connect_error(&t->route, seed, rc_no_memory);
        return;
    }
    *pre_conn = (duct_pre_conn_t){ .fd = fd, .kind = pre_conn_dial,
                                   .dial = { .seed = seed, .target = *target } };
    pre_conn->next = t->pre_conns;
    t->pre_conns = pre_conn;
    if (!duct_events_watch(t->trunk.events, fd, io_tag_pre_conn, pre_conn, seed.xport)) {
        /* Nothing was ever posted to the OS on a registration failure, so
         * there is no completion to defer to on any backend — a plain
         * free is correct here. */
        s_pre_conn_free(t, pre_conn);
        duct_sock_close(fd);
        s_connect_error(&t->route, seed, rc_no_memory);
        return;
    }
    if (connect_timeout_ms == 0u)
        return;
    uint64_t delay_us = 0u;
    if (duct_ckd_mul(&delay_us, connect_timeout_ms, 1000u))
        return;
    auto h = duct_timer_add(&t->timers, (uint8_t)t->route.thread_id, 0u,
                            delay_us, 0u, 1u, s_pre_conn_timeout_fire, pre_conn, nullptr);
    if (h != timer_handle_null)
        pre_conn->timeout = h;
}

/** @brief Take one record off @p t's pre-conn slab.
 *  @return the record, @c nullptr when the slab is spent — the caller refuses
 *          the admission exactly as its allocation failing once did.
 */
static duct_pre_conn_t *s_pre_conn_take(duct_io_t *t)
{
    auto s = &t->pre_conn_slab;
    if (!s->free_n)
        return nullptr;
    return &duct_at(s->slots)[duct_at(s->free_stack)[--s->free_n]];
}

/** @brief The probe-peek tail of @p pre_conn's slot in @p t's slab. */
static uint8_t *s_pre_conn_peek_tail(duct_io_t *t, duct_pre_conn_t *pre_conn)
{
    auto s = &t->pre_conn_slab;
    return duct_at(s->peeks)
         + (size_t)(pre_conn - duct_at(s->slots)) * duct_preconn_peek_max;
}

/** @brief Releases @p pre_conn: cancels armed timer, unlinks from
 *  @p t->pre_conns, and releases its record back to the slab. Does not modify
 *  descriptor lifecycle.
 */
static void s_pre_conn_free(duct_io_t *t, duct_pre_conn_t *pre_conn)
{
    if (pre_conn->timeout != timer_handle_null)
        duct_timer_cancel(&t->timers, pre_conn->timeout);
    for (duct_pre_conn_t **pp = &t->pre_conns; *pp; pp = &(*pp)->next) {
        if (*pp != pre_conn)
            continue;
        *pp = pre_conn->next;
        break;
    }
    auto s = &t->pre_conn_slab;
    duct_at(s->free_stack)[s->free_n++] = (uint32_t)(pre_conn - duct_at(s->slots));
}

/** @brief @p pre_conn timeout report to its caller, then free. Sole
 *  resolver for a timeout, on either backend: called directly on
 *  reactive backends, where the fire is the only signal that will ever
 *  arrive, or by the guaranteed-later completion upcall a proactive
 *  backend owes, once it observes @p pre_conn->timed_out already set.
 *  Does not touch the fd, already closed by whichever path set
 *  @c timed_out.
 */
static void s_pre_conn_resolve_timeout(duct_io_t *t, duct_pre_conn_t *pre_conn)
{
    if (pre_conn->kind == pre_conn_dial)
        s_connect_error(&t->route, pre_conn->dial.seed, rc_conn_timeout);
    s_pre_conn_free(t, pre_conn);
}

/** @brief Resolve a probe-wait @p pre_conn with the bytes it holds.
 *  Classifies @c probe.peek with @c allow_wait false, then frees @p pre_conn with its
 *  deadline and drops the listener's reference.
 *
 *  A reactive backend reaches it from the deadline fire or from the upcall, a
 *  proactive one from the upcall alone, its fire only cancelling the read.
 *  Whichever comes first resolves and the other can no longer occur, so no flag
 *  arbitrates as it does for a dial.
 *
 *  @return true when the classification held the wait for more bytes: @p pre_conn
 *          stays armed and held, unresolved. false once it resolved and
 *          @p pre_conn is gone.
 */
static bool s_pre_conn_resolve_probe(duct_io_t *t, duct_pre_conn_t *pre_conn, bool more)
{
    auto listener = pre_conn->probe.listener;
    auto fd = pre_conn->fd;
    auto peer = pre_conn->probe.peer;
    if (!s_classify_stream(&t->route, listener, fd, &peer,
                           (duct_view_u8){ .data = duct_at(pre_conn->probe.peek),
                                           .size = pre_conn->probe.peek_len },
                           /* allow_wait */ false, pre_conn, more))
        return true;
    /* The park's slot goes back here, where the park's reference keeps the
     * listener alive: whole-engine teardown frees probe parks on its own,
     * so s_pre_conn_free itself cannot touch one. */
    --listener->probe_parks;
    s_pre_conn_free(t, pre_conn);
    duct_listener_release_pre_conn_ref(listener);
    return false;
}

/** @brief Dispatch dial or probe-wait timeout fire.
 *  A null @p arg indicates the timer was cancelled; retiring the node at its
 *  deadline is a no-op.
 *
 *  Cancelling the fd's I/O gates resolution: true, on reactive backends
 *  always, means this fire is the only signal ever coming, so it
 *  resolves directly. False, on a proactive backend only, means the
 *  cancelled op still owes one guaranteed-later completion, which resolves
 *  it instead; resolving here as well double-resolves the same @p pre_conn.
 *
 *  Probe-wait resolves through the probe path, whose classification owns
 *  the fd's fate — a hold cut by the deadline closes it there. Dial closes
 *  it unconditionally and resolves through the timeout path, gated on the
 *  guaranteed-later path by @c timed_out.
 */
static duct_exec_rc_t s_pre_conn_timeout_fire(void *arg)
{
    if (!arg)
        return exec_done;
    auto pre_conn = (duct_pre_conn_t *)arg;
    pre_conn->timeout = timer_handle_null; /* just fired — not armed anymore */
    auto cancel = duct_events_cancel_io_of(s_io_this->trunk.events);
    if (cancel)
        cancel(s_io_this->trunk.events, pre_conn->fd);
    if (pre_conn->kind != pre_conn_probe) {
        pre_conn->timed_out = true;
        s_close_fd(pre_conn->fd, false);
        if (!cancel)
            s_pre_conn_resolve_timeout(s_io_this, pre_conn);
        return exec_done;
    }
    if (cancel)
        return exec_done;
    /* The deadline nulls the timer before this, so a hold can wait no
     * longer: it closes the connection, never holds again. */
    duct_discard s_pre_conn_resolve_probe(s_io_this, pre_conn, true);
    return exec_done;
}

/* When pre_conn->timed_out is raised on proactive backends, reports
 * timeout directly. */
void duct_io_on_pre_conn_dialed(duct_pre_conn_t *pre_conn, duct_result_t rc)
{
    auto t = s_io_this;
    if (pre_conn->timed_out) {
        s_pre_conn_resolve_timeout(t, pre_conn);
        return;
    }
    auto fd = pre_conn->fd;
    auto seed = pre_conn->dial.seed;
    auto peer = pre_conn->dial.target.peer;
    s_pre_conn_free(t, pre_conn);
    if (rc == rc_ok) {
        if (!s_dial_promote(t, fd, seed, &peer))
            s_connect_error(&t->route, seed, rc_no_memory);
        return;
    }
        s_close_fd(fd, false);
    s_connect_error(&t->route, seed, rc);
}

/* A read that leaves peek.size under peek_min keeps the wait with its deadline
 * as armed, so a peer dripping bytes is cut when a silent one is. Past peek_min
 * a resolution may still hold for a pre-parse that wants more bytes, reported as
 * this function's true with the pre_conn kept, which a proactive backend posts
 * its next read off. A read at the peer's FIN resolves as its last: no hold asks
 * a closed stream for bytes. An iocp read the deadline cancelled comes as rc_ok
 * with no bytes and resolves on the nulled timer's fire, a hold closing there.
 * A peer gone before its first byte closes, as for duct_io_on_accept's own reads. */
bool duct_io_on_pre_conn_probed(duct_pre_conn_t *pre_conn, duct_result_t rc, size_t n)
{
    auto p = &pre_conn->probe;
    switch (rc) {
    case rc_again:
        return true;
    case rc_ok:
        p->peek_len = (uint16_t)(p->peek_len + n);
        if (pre_conn->timeout != timer_handle_null && p->peek_len < p->listener->peek_min)
            return true;
        break;
    case rc_closed:
        if (p->peek_len)
            break;
        [[fallthrough]];
    default:
        auto listener = p->listener;
        s_close_fd(pre_conn->fd, false);
        /* The park's slot goes back beside its reference, as in
         * s_pre_conn_resolve_probe. */
        --listener->probe_parks;
        s_pre_conn_free(s_io_this, pre_conn);
        duct_listener_release_pre_conn_ref(listener);
        return false;
    }
    return s_pre_conn_resolve_probe(s_io_this, pre_conn, rc == rc_ok);
}

void duct_io_on_pre_conn_readable(duct_pre_conn_t *pre_conn)
{
    for (;;) {
        size_t n = 0u;
        auto rc = duct_xread(pre_conn->fd, pre_conn->probe.listener->xport_type,
                             duct_pre_conn_probe_room(pre_conn), &n, nullptr, 0, nullptr);
        if (!duct_io_on_pre_conn_probed(pre_conn, rc, n) || rc != rc_ok)
            return;
    }
}

/** @brief Entry guard and kick-off for one conn's RX drive; the actual
 *  recv()-to-EAGAIN loop runs in the events backend, calling back into
 *  this file's own reserve, commit, and done steps. This function only
 *  decides whether a drive should start at all.
 */
static bool s_rx_reserve_space(duct_io_t *t, duct_conn_t *conn, size_t min_avail,
                               uint8_t **out_ptr, size_t *out_avail);

/** @brief Reserve ring room for one retired band's datagram, through the
 *  live path's own space-with-latch dance. The band is a straggler the
 *  worker parses by its own wire ordering, so the live socket's
 *  suspended/stalled read-ahead gate does not apply -- but the ring's room
 *  does, and where it is short the latch's resume post re-drives this conn,
 *  whose start drains the band. No latch of the band's own is written past
 *  that dance.
 *
 *  @p held, the bytes the socket's queue reports, sizes the ask: a band's
 *  datagram reserves only what it needs, so a small straggler slips into a
 *  small ring window the live flow's full-unit ask would wait past. */
static bool s_hop_band_reserve(duct_conn_t *conn, size_t held, duct_io_xfer_t *out)
{
    if (duct_conn_state(conn) & (fl_conn_closed | fl_conn_rx_eof))
        return false;
    auto rx = duct_conn_rx_olb(conn);
    /* An undescribed coalesced group still in the ring leaves the band's read
     * nowhere to land: wait, the live drive clears it first. */
    if (rx->group_bytes)
        return false;
    size_t rec = duct_conn_record_framed(conn) ? sizeof(duct_dgram_rec_hdr_t) : 0u,
           scratch = rec ? duct_events_rx_scratch : 0u;
    size_t unit = held < rx->read_unit ? held : rx->read_unit;
    size_t min_avail = rec ? unit + rec + scratch : held;
    if (min_avail > rx->h.buf_size)
        min_avail = rx->h.buf_size;
    uint8_t *ptr = nullptr;
    size_t avail = 0u;
    if (!s_rx_reserve_space(s_io_this, conn, min_avail, &ptr, &avail))
        return false;
    *out = (duct_io_xfer_t){
        .buf = ptr + rec, .size = avail - rec - scratch, .units = 1u,
    };
    return true;
}

/** @brief Non-blockingly drain any delayed datagrams queued on @p fd, one of
 *  @p conn's retired hop sockets. @return true when the queue is proven
 *  drained to would-block; false when the conn is gone or its rx ring cannot
 *  take the band yet, so data may still wait. A read error on the retired
 *  descriptor is counted and stepped over -- the queue keeps delivering after
 *  one (both stacks report the error once, then carry on) -- so old-tuple ICMP
 *  never disturbs the active leg and never starves the band. */
static bool s_hop_fd_one_drain(duct_conn_t *conn, duct_sock_t fd)
{
    if (!conn || fd == duct_sock_bad || duct_has(duct_conn_state(conn), fl_conn_closed))
        return true;
    auto rx = duct_conn_rx_olb(conn);
    if (!rx)
        return true;
    auto tag = (void *)(uintptr_t)s_conn_tag_word(conn);
    bool drained = false;
    for (unsigned pass = 0u; pass < 64u; ++pass) {
        size_t held = 0u;
        if (!duct_x_dgram_held(fd, &held))
            /* Unreadable/closed descriptor: treat as drained so the reap
             * closes it instead of extending forever. */
            return true;
        if (!held) {
            /* The socket itself says dry, whatever the rx ring's room: the
             * band landed through the live leg's drives or never existed. */
            drained = true;
            break;
        }
        duct_io_xfer_t xfer;
        if (!s_hop_band_reserve(conn, held, &xfer)) {
            /* The band waits for the ring the live flow keeps full. */
            duct_rtstat_obj_inc(s_io_this, rtstats.dgram_hop_band_stall, 1);
            break;
        }
        size_t got = 0u,
               seg = 0u;
        auto rc = duct_xread(fd, x_udp_peer,
                             (duct_view_u8){ .data = xfer.buf, .size = xfer.size },
                             &got, nullptr, 0u, &seg);
        if (rc == rc_again) {
            drained = true;
            break;
        }
        if (rc == rc_drop)
            /* A datagram past the wire's bounds was dequeued whole and
             * dropped: the queue moved, the next read may still find more. */
            duct_rtstat_obj_inc(s_io_this, rtstats.dgram_hop_band_drop, 1);
        else if (rc != rc_ok) {
            /* The error was the descriptor's, not the band's: the queue
             * carries on behind it, and a later pass takes what it holds. */
            duct_rtstat_obj_inc(s_io_this, rtstats.dgram_hop_band_error, 1);
        } else {
            duct_rtstat_obj_inc(s_io_this, rtstats.dgram_hop_band_taken, 1);
            duct_io_rx_commit(tag, got, seg);
        }
    }
    return drained;
}

/** @brief Give one unwatched retired hop socket to the io thread's wheel: its
 *  reap hold runs from now, past the peer's roam lag plus a return trip, so
 *  the straggler band lands before the close. A full wheel reaps its oldest
 *  ahead of time. I/O-thread-only. */
static void s_sock_wheel_give(duct_io_t *t, duct_sock_t fd, uint64_t tag)
{
    if (fd == duct_sock_bad)
        return;
    duct_x_dgram_silence_reset(fd);
    auto w = &t->socks;
    duct_rtstat_obj_inc(t, rtstats.dgram_hop_wheel_give, 1);
    if (w->n == duct_sock_reap_slots) {
        auto old = &w->slot[w->head];
        s_hop_fd_one_drain(s_conn_from_tag((void *)(uintptr_t)old->tag), old->fd);
        duct_sock_close(old->fd);
        w->head = (w->head + 1u) % duct_sock_reap_slots;
        w->n--;
        duct_rtstat_obj_inc(t, rtstats.dgram_hop_wheel_forced, 1);
    }
    w->slot[(w->head + w->n) % duct_sock_reap_slots] = (duct_sock_reap_t){
        .fd = fd, .tag = tag,
        .reap_at = duct_time_add(duct_time_now(), duct_time_from_ns(duct_sock_reap_hold_ns)) };
    w->n++;
}

/** @brief Drain every retired socket of @p conn's still on the wheel. Each
 *  entry also drains on the tick and at its reap pass; this walk carries a
 *  band further when the rx ring freed room between arrivals. I/O-thread-only. */
static void s_hop_fd_drain(duct_io_t *t, duct_conn_t *conn)
{
    auto w = &t->socks;
    if (!w->n)
        return;
    auto tag = s_conn_tag_word(conn);
    for (unsigned i = 0u; i < w->n; ++i) {
        auto slot = &w->slot[(w->head + i) % duct_sock_reap_slots];
        if (slot->tag == tag)
            s_hop_fd_one_drain(conn, slot->fd);
    }
}

/** @brief Reap every wheel entry whose hold has run: drain its straggler band
 *  into the owning conn's rx ring, then close. A band the rx ring cannot take
 *  yet extends its hold and moves to the wheel's tail so later entries with
 *  earlier deadlines still reap on time without breaking FIFO order.
 *  I/O-thread-only. */
static void s_sock_wheel_reap(duct_io_t *t, struct timespec now)
{
    auto w = &t->socks;
    for (unsigned rem = w->n; rem && w->n && duct_time_le(w->slot[w->head].reap_at, now); --rem) {
        auto slot = w->slot[w->head];
        w->head = (w->head + 1u) % duct_sock_reap_slots;
        w->n--;
        if (!s_hop_fd_one_drain(s_conn_from_tag((void *)(uintptr_t)slot.tag), slot.fd)) {
            slot.reap_at = duct_time_add(now, duct_time_from_ns(duct_sock_reap_hold_ns));
            w->slot[(w->head + w->n) % duct_sock_reap_slots] = slot;
            w->n++;
            duct_rtstat_obj_inc(t, rtstats.dgram_hop_wheel_extend, 1);
            continue;
        }
        duct_sock_close(slot.fd);
        duct_rtstat_obj_inc(t, rtstats.dgram_hop_wheel_reap, 1);
    }
}

/** @brief Drain every wheel entry's straggler band once, expired or not.
 *  The reap pass only reaches an entry at its hold's deadline, and the
 *  owning conn's rx drives only run on live arrivals; a band whose peer still
 *  feeds the old tuple waits for whichever pass comes first. This pass is
 *  that first on the tick's cadence. I/O-thread-only. */
static void s_sock_wheel_drain(duct_io_t *t)
{
    auto w = &t->socks;
    for (unsigned i = 0u; i < w->n; ++i) {
        auto slot = &w->slot[(w->head + i) % duct_sock_reap_slots];
        s_hop_fd_one_drain(s_conn_from_tag((void *)(uintptr_t)slot->tag), slot->fd);
    }
}

/** @brief Drop every wheel entry of @p conn's now: the conn is detaching, its
 *  retired sockets have no rx ring left to drain into. Keeps the survivors'
 *  order. I/O-thread-only. */
static void s_sock_wheel_drop_conn(duct_io_t *t, uint64_t tag)
{
    auto w = &t->socks;
    unsigned kept = 0u;
    for (unsigned i = 0u; i < w->n; ++i) {
        auto slot = &w->slot[(w->head + i) % duct_sock_reap_slots];
        if (slot->tag == tag) {
            duct_sock_close(slot->fd);
            continue;
        }
        if (kept != i)
            w->slot[(w->head + kept) % duct_sock_reap_slots] = *slot;
        kept++;
    }
    w->n = kept;
}

static void s_rx_start(duct_conn_t *conn)
{
    if (!conn || !duct_conn_rx_olb(conn))
        return;
    s_hop_fd_drain(s_io_this, conn);
    auto st = duct_conn_state(conn);
    if (st & fl_conn_closed)
        /* The close decision already unwatched this fd: no reactive
         * interest remains to drop, and the worker's teardown half may be
         * closing the descriptor under us — its fd store is the one write
         * this read must not race. */
        return;
    auto rx = duct_conn_rx_olb(conn);
    if ((st & fl_conn_rx_eof) || duct_atomic_load(&rx->suspended, relaxed)
        || (duct_olb_rx_stalled(rx)
            && (!rx->pass_end || duct_olb_rx_room(rx) == 0u))) {
        /* The stall gate is the derived latch: the worker has not acked up
         * to the resume target the ring names. */
        duct_events_rx_stall(conn->fd, rx->h.ext_ptr);
        return;
    }
    /* A protocol error leaves the wire's parser state untrustworthy, so
     * reading on desynced state risks misparsed frame boundaries — RX
     * stops for good while TX still drains gracefully. Checked alone:
     * fl_conn_closing only lands once the close fence has run, but RX
     * must stop the instant the error is detected. duct_conn_acquire
     * resets this field per generation, so a stale value cannot leak
     * into a reused slot. */
    if (duct_gen_req_reason(duct_atomic_load(duct_conn_gen_req(conn), relaxed)) == close_protocol_error) {
        duct_events_rx_stall(conn->fd, duct_conn_rx_olb(conn)->h.ext_ptr);
        return;
    }
    duct_events_drive_rx((void *)(uintptr_t)s_conn_tag_word(conn));
}

/** @brief Latch @p conn's RX as stalled until the worker's acks cross its
 *  resume target.
 *  Publishes @ref duct_olb_rx_resume_total for @p min_avail and @p restart as
 *  @c resume_at (release) ahead of the @c seq_cst fence, then re-checks
 *  @c acked: the fence pairs with the worker's @ref s_rx_ack_check, so
 *  either that check sees the target and its crossing ack reposts the
 *  read, or this side sees the ack already past the target and disarms at
 *  once — an armed word always names a target strictly ahead of @c acked,
 *  which is what makes the worker's edge post exact.
 *
 *  A live span pin is the one disarm exception (§2.3): the wrap form's
 *  target is the posted drain, the acks may all be in while the pin still
 *  holds the wrap window, and past this disarm nothing ack-side can wake
 *  the parked read — the last pin's 1 → 0 drop re-checks the target by
 *  level and posts, so the word stays armed for it while @c pins is
 *  nonzero.
 */
static void s_rx_latch([[maybe_unused]] duct_io_t *t, duct_conn_t *conn,
                       size_t min_avail, bool restart)
{
    auto rx = duct_conn_rx_olb(conn);
    uint64_t target = duct_olb_rx_resume_total(rx, min_avail, restart);
    duct_atomic_store(&rx->resume_at, target, release);
    atomic_thread_fence(memory_order_seq_cst);
    if (duct_atomic_load(&rx->acked, acquire) >= target
        && duct_atomic_load(&rx->pins, relaxed) == 0u)
        duct_atomic_store(&rx->resume_at, 0u, relaxed);
    duct_rtstat_obj_inc(t, rtstats.rx_full_latch, 1);
}

/** @brief Repost @p conn's read when no worker ack is left to cross the
 *  latch.
 *  A posted byte still unacked means an ack is coming, and the armed target
 *  sits strictly past @c acked, so that ack's crossing edge carries the
 *  repost with it; past that, nothing else wakes this conn, so the repost
 *  chains on itself until the stall lifts.
 */
static void s_rx_latch_repost(duct_conn_t *conn)
{
    auto rx = duct_conn_rx_olb(conn);
    uint64_t head = duct_atomic_load(&rx->h.head, relaxed);
    if (head < duct_olb_rx_posted_total(rx)
        && (!rx->pass_end || duct_olb_rx_room(rx) == 0u))
        return;
    auto ch = duct_conn_handle_get(conn);
    duct_io_post_rx_read(&ch);
}

/** @brief Shared OLB-space-with-latch dance: tries the OLB's own space check
 *  and, when it answers @c olb_rx_full, latches the stall and rechecks.
 *
 *  @p min_avail is 1 for a stream conn. A record-framed one demands
 *  @c duct_olb_rx_t::read_unit plus the backend's read scratch, clamped to the
 *  buffer, or @c duct_vnet_cut_max on a vnet leg, and may open a second pass;
 *  a stream conn waits for compaction.
 *
 *  The latch synchronizes with worker acknowledgments to avoid polling for
 *  buffer space.
 *
 *  @retval false  No room after the recheck; the latch is set, and either the
 *                 worker's owed ack or the self-repost retries.
 *  @retval true   The output pointer and length hold the raw OLB reservation.
 */
static bool s_rx_reserve_space([[maybe_unused]] duct_io_t *t, duct_conn_t *conn, size_t min_avail,
                               uint8_t **out_ptr, size_t *out_avail)
{
    bool restart = duct_conn_record_framed(conn);
    auto rx = duct_conn_rx_olb(conn);
    auto space = duct_olb_rx_try_space(rx, min_avail, restart, out_ptr, out_avail);
    if (space != olb_rx_full) {
        duct_atomic_store(&rx->resume_at, 0u, relaxed);
        return true;
    }
    /* A stalled reactive backend will not re-fire for backlog already
     * signaled, so a worker ack reposts against the latch. */
    s_rx_latch(t, conn, min_avail, restart);
    space = duct_olb_rx_try_space(rx, min_avail, restart, out_ptr, out_avail);
    if (space == olb_rx_full) {
        s_rx_latch_repost(conn);
        return false;
    }
    duct_atomic_store(&rx->resume_at, 0u, relaxed);
    return true;
}

/** @brief Fill @p out's reconciliation fields and refuse the read.
 *  @c fd and @c io_priv are set even on this false return: a level-triggered
 *  backend reads them off its drive loop's exit to reconcile its own
 *  read-interest bit on a "not driving this turn" outcome.
 */
static bool s_rx_reserve_stall(const duct_conn_t *conn, duct_io_xfer_t *out)
{
    assert(duct_conn_has_olb(conn));
    auto rx = duct_conn_rx_olb(conn);
    out->fd = conn->fd;
    out->io_priv = rx->h.ext_ptr;
    out->olb_hdr = &rx->h;
    return false;
}

/** @brief Most ring bytes one batched read lays out, the span one coalesced read
 *  takes.
 *  Every unit but the last staged one fills a whole read unit however short its
 *  datagram, so a wire with a large @c max_frame stays on single reads, which
 *  pack its ring. */
static constexpr size_t rx_units_span = kbytes(64u);
static_assert(duct_x_recv_batch_max <= UINT16_MAX, "duct_io_xfer_t::units must hold a whole batch");

/* Supplies the stream-vs-record minimum, and on a record-framed xport hands
 * back a pointer one header past the reservation, leaving the gap
 * duct_io_rx_commit fills. There the span also stops duct_events_rx_scratch
 * short of the reservation's end, room the backend keeps its per-read state
 * in until the read completes. A vnet leg's span holds the packet alone; its
 * header span rides out->ctx. */
bool duct_io_rx_reserve(void *tag, duct_io_xfer_t *out)
{
    auto conn = s_conn_from_tag(tag);
    duct_do_if(!conn, return false);
    auto rx = duct_conn_rx_olb(conn);
    /* Closed/suspended/ended gate: a reactive backend already checked this
     * before reaching here, so it is redundant there. A proactive
     * backend's own completion chain reposts unconditionally without
     * touching duct_conn_t, so only this check stops its next read after an
     * rx_op_pause or the end of the conn's input. */
    if ((duct_conn_state(conn) & (fl_conn_closed | fl_conn_rx_eof))
        || duct_atomic_load(&rx->suspended, relaxed)) {
        return s_rx_reserve_stall(conn, out);
    }
    /* An in-flight proactive read owns the cursor its reservation handed it:
     * reserving under it could compact the region its completion stages
     * into. Reactive backends never raise fl_olb_io_busy. */
    if (duct_has(duct_atomic_load(&rx->h.lifecycle, relaxed), fl_olb_io_busy))
        return s_rx_reserve_stall(conn, out);
    auto t = s_io_this;
    uint8_t *ptr = nullptr;
    size_t avail = 0u;
    size_t rec = duct_conn_record_framed(conn) ? sizeof(duct_dgram_rec_hdr_t) : 0u,
           scratch = rec ? duct_events_rx_scratch : 0u;
    size_t min_avail = 1u;
    if (rec) {
        /* The OLB describes one coalesced group at a time, so a read landing
         * on top of an undescribed one has nowhere to go: committed as a single
         * record it fails the first datagram and drops the rest with it.
         * Refusing the read leaves those datagrams in the kernel socket buffer,
         * and the group is described without a read at all — by the post
         * duct_frame_rx_retry_drain makes once the node blocking it drains. */
        if (rx->group_bytes) {
            s_rx_latch(t, conn, 1u, false);
            s_rx_latch_repost(conn);
            return s_rx_reserve_stall(conn, out);
        }
        duct_olb_rx_rewind(rx);
        /* Demands room for the largest span one read can answer with, so recv()
         * is never offered less: a token minimum lets a nearly-full OLB hand it
         * a smaller one, and MSG_TRUNC then costs the whole arriving datagram,
         * or every datagram of an arriving group. Latching parks that backlog
         * in the kernel socket buffer intact instead. The clamp covers a wire
         * declaring max_frame past the whole OLB, and a read span no larger
         * than the record header, which a conn carrying no wire keeps for
         * its whole life. */
        min_avail = rx->read_unit + scratch;
        if (min_avail <= rec + scratch || min_avail > rx->h.buf_size)
            min_avail = rx->h.buf_size;
        /* A vnet read lands in the ring and is cut there, so the room to demand
         * is the largest cut, which keeps the span above duct_vnet_gso_max: a
         * tun clips a longer read to its span with no sign. */
        if (conn->vnet_hdr_len)
            min_avail = duct_vnet_cut_max;
    }
    if (!s_rx_reserve_space(t, conn, min_avail, &ptr, &avail)) {
        return s_rx_reserve_stall(conn, out);
    }
    uint8_t *buf = ptr + rec;
    size_t size = avail - rec - scratch,
           unit = rx->read_unit;
    uint16_t units = 1u;
    void *ctx = nullptr;
    if (conn->vnet_hdr_len) {
        t->vnet_hdr_span = (duct_view_u8){ duct_at(t->vnet_hdr), conn->vnet_hdr_len };
        ctx = &t->vnet_hdr_span;
    } else if (conn->xport_type == x_udp_peer && conn->wire_parser && unit > rec
               && duct_has(duct_conn_state(conn), fl_conn_dgram_gro)
               && t->frame_rx.frame_ceiling > 1u) {
        /* One datagram per read unit, a record header gap ahead of each span.
         * Only the wire parse walks that layout, and a frame posts together
         * with the pad after it, which a frame_ceiling of 1 has no room for. */
        size_t fit = duct_min(duct_min((size_t)duct_x_recv_batch_max, rx_units_span / unit),
                              (avail - scratch) / unit);
        if (fit > 1u) {
            units = (uint16_t)fit;
            size = unit - rec;
        }
    }
    /* ctx is the read argument duct_xread takes on x_raw_packet, the vnet
     * header span, and null on every other xport that has a ring. It is never
     * the conn's ctx region, which holds the xport's own conn state. */
    *out = (duct_io_xfer_t){
        .buf = buf, .size = size,
        .fd = conn->fd, .xport_type = conn->xport_type,
        .ctx = ctx,
        .io_priv = rx->h.ext_ptr, .olb_hdr = &rx->h,
        .units = units,
    };
    return true;
}

/** @brief Stage a coalesced read of @p seg-sized datagrams: the first as an
 *  ordinary record, the rest as the OLB's coalesced tail.
 *
 *  A record prefix delimits one datagram for @c on_parse, and the read landed
 *  packed with room for exactly one — the gap @ref duct_io_rx_reserve leaves in
 *  front of it. The first datagram takes that gap. The rest carry their length
 *  in the descriptor the worker actually reads, so they need no prefix and
 *  nothing moves to make room for one.
 *
 *  Cutting from @p seg alone holds only where a record parses to its own body,
 *  @ref duct_wire_records. Coalescing is asked for at wire bind and only for
 *  such a wire, so @p seg reaches here set on no other.
 *
 *  @return false while the OLB's previous coalesced tail is still undescribed;
 *          the caller then commits nothing and the read is lost.
 */
static bool s_dgram_rx_commit_group(duct_olb_rx_t *rx, size_t n, size_t seg)
{
    duct_do_if(rx->group_bytes, return false);
    duct_dgram_rx_header_commit(rx, seg);
    auto h = &rx->h;
    uint32_t staged0 = duct_atomic_load(&h->stage, relaxed);
    rx->group_off = staged0;
    rx->group_seg = (uint32_t)seg;
    rx->group_bytes = (uint32_t)(n - seg);
    duct_atomic_store(&h->tail, staged0 + (n - seg), release);
    duct_atomic_store(&h->stage, staged0 + (uint32_t)(n - seg), relaxed);
    return true;
}

/** @brief Cut a vnet leg's read of @p n bytes, header span and packet, in
 *  place in @p conn's ring under the leg's GSO record bound, and publish it.
 *  @return false when the cut refused the read, which is then lost. */
static bool s_vnet_rx_commit(duct_conn_t *conn, size_t n)
{
    auto rx = duct_conn_rx_olb(conn);
    auto h = &rx->h;
    unsigned pkts = 0u;
    auto state = duct_conn_state(conn);
    bool uso = duct_has(state, fl_conn_vnet_uso) && duct_has(state, fl_conn_vnet_uso_tx);
    size_t out = duct_vnet_cut(duct_at(s_io_this->vnet_hdr),
                               duct_olb_rx_room(rx),
                               duct_conn_rx_data(conn)
                                 + duct_atomic_load(&h->stage, relaxed),
                               n - conn->vnet_hdr_len,
                               duct_atomic_load(&conn->vnet_gso, relaxed),
                               uso, &pkts);
    if (!out) {
        duct_rtstat_obj_inc(s_io_this, rtstats.vnet_rx_drop, 1);
        return false;
    }
    if (pkts > 1u) {
        duct_rtstat_obj_inc(s_io_this, rtstats.vnet_rx_tso_reads, 1);
        duct_rtstat_obj_inc(s_io_this, rtstats.vnet_rx_tso_pkts, pkts);
    }
    uint32_t staged1 = duct_atomic_load(&h->stage, relaxed);
    duct_atomic_store(&h->tail, staged1 + out, release);
    duct_atomic_store(&h->stage, staged1 + (uint32_t)out, relaxed);
    return true;
}

void duct_io_rx_commit(void *tag, size_t n, size_t seg)
{
    auto conn = s_conn_from_tag(tag);
    duct_do_if(!conn, return);
    duct_conn_rx_staged(conn, n);
    if (duct_conn_record_framed(conn)) {
        /* A datagram outside its wire's bounds is dropped whole, nothing
         * committed, a coalesced read held to max_frame by its segment. A vnet
         * read carries its virtio_net_hdr on top of the minimum and skips the
         * max_frame bound: it holds a whole offloaded packet train. */
        size_t min = duct_wire_dgram_min(conn->wire) + conn->vnet_hdr_len;
        duct_do_if(n < min, return);
        if (!conn->vnet_hdr_len && s_dgram_rx_oversize(conn, seg && seg < n ? seg : n))
            return;
        /* Read off this conn's own connected socket, so the source is the
         * address it already replies to: any candidate standing for this leg
         * is stale from here. */
        s_dgram_peer_candidate_clear(conn);
        /* A coalesced read is described or lost, never committed as one record:
         * its bytes are several datagrams, and a wire handed them as one fails
         * the first and drops the rest with it. A vnet read likewise becomes one
         * record per packet, or is lost whole. Both post at once, so the worker
         * starts on a burst while this thread reads the rest, and the OLB's one
         * coalesced tail clears before the next reserve. A single record waits
         * for read_unit unposted bytes, which hands small datagrams over in
         * read-unit batches; duct_io_rx_done posts the rest. */
        if (conn->vnet_hdr_len) {
            if (!s_vnet_rx_commit(conn, n))
                return;
        } else if (seg && seg < n) {
            s_rtstat_gro(n, seg);
            if (!s_dgram_rx_commit_group(duct_conn_rx_olb(conn), n, seg))
                return;
        } else {
            auto rx = duct_conn_rx_olb(conn);
            duct_dgram_rx_header_commit(rx, n);
            if (duct_atomic_load(&rx->h.stage, relaxed) - rx->posted_off
                < rx->read_unit)
                return;
        }
        auto t = s_io_this;
        duct_frame_rx_post(&t->route, &t->frame_rx, conn);
        return;
    }
    auto h = &duct_conn_rx_olb(conn)->h;
    uint32_t staged2 = duct_atomic_load(&h->stage, relaxed);
    duct_atomic_store(&h->tail, staged2 + n, release);
    duct_atomic_store(&h->stage, staged2 + (uint32_t)n, relaxed);
}

void duct_io_rx_commit_units(void *tag, const uint32_t *lens, uint32_t n)
{
    auto conn = s_conn_from_tag(tag);
    duct_do_if(!conn, return);
    auto rx = duct_conn_rx_olb(conn);
    size_t rec = sizeof(duct_dgram_rec_hdr_t),
           unit = rx->read_unit;
    auto base = duct_olb_rx_data(rx) + duct_atomic_load(&rx->h.stage, relaxed);
    uint32_t last = n;
    for (uint32_t i = 0u; i < n; ++i) {
        uint32_t hdr = duct_dgram_rec_void;
        if (s_dgram_rx_admits(conn, lens[i])) {
            hdr = rec + lens[i] < unit ? lens[i] | duct_dgram_rec_padded : lens[i];
            last = i;
        }
        duct_dgram_rec_hdr_encode(base + (size_t)i * unit, hdr);
    }
    if (last == n)
        return;
    /* The ring stops at the last datagram's end, so its record carries no
     * padded bit: every pad acks staged bytes only. */
    duct_dgram_rec_hdr_encode(base + (size_t)last * unit, lens[last]);
    duct_conn_rx_staged(conn, (size_t)last * unit + rec + lens[last]);
    s_dgram_peer_candidate_clear(conn);
    auto h = &rx->h;
    uint32_t staged3 = duct_atomic_load(&h->stage, relaxed);
    duct_atomic_store(&h->tail, staged3 + (size_t)last * unit + rec + lens[last], release);
    duct_atomic_store(&h->stage,
                      staged3 + (uint32_t)((size_t)last * unit + rec + lens[last]), relaxed);
    auto t = s_io_this;
    duct_frame_rx_post(&t->route, &t->frame_rx, conn);
}

/** @brief Step TCP receive-window tuning after a dry RX drive. A drive the full
 *  ring latched ends on the backend's initial rc_again too, its kernel queue
 *  still full, and a buffer shrunk under that queue has the kernel prune it. */
static void s_rx_follow([[maybe_unused]] duct_io_t *t, duct_conn_t *conn)
{
    if (conn->xport_type != x_tcp)
        return;
    auto rx = duct_conn_rx_olb(conn);
    if (duct_has(duct_conn_state(conn), fl_conn_closed)
        || duct_atomic_load(&rx->suspended, relaxed) || duct_olb_rx_stalled(rx))
        return;
    switch (duct_x_sock_rx_follow(duct_x_sock_rx_of(rx), conn->fd,
                                  duct_atomic_load(&rx->acked, relaxed))) {
    case x_follow_set:
        duct_rtstat_obj_inc(t, rtstats.tcp_rcvbuf_sets, 1);
        [[fallthrough]];
    case x_follow_read:
        duct_rtstat_obj_inc(t, rtstats.tcp_rcvbuf_reads, 1);
        break;
    case x_follow_none:
        break;
    }
}

void duct_io_rx_done(void *tag, duct_result_t rc)
{
    auto conn = s_conn_from_tag(tag);
    duct_do_if(!conn, return);
    auto t = s_io_this;
    /* Unconditional: duct_frame_rx_post's own tail-vs-posted_off check
     * already no-ops when nothing new arrived, so there is no cheaper
     * gate to duplicate here. */
    duct_frame_rx_post(&t->route, &t->frame_rx, conn);
    /* Retired wheel sockets drain on the live leg's drives and on the tick's
     * cadence; carry bands further when the ring freed room. */
    if (t->socks.n)
        s_hop_fd_drain(t, conn);
    switch (rc) {
    case rc_again:
        s_rx_follow(t, conn);
        break;
    case rc_closed:
        /* The input ends once: a parse error in this same drive ends it first. */
        if (duct_conn_reads_eof(conn) && !duct_has(duct_conn_state(conn), fl_conn_rx_eof)) {
            duct_conn_state_set(conn, fl_conn_rx_eof);
            duct_frame_rx_end(&t->route, &t->frame_rx, conn);
        }
        break;
    case rc_fatal:
    case rc_invalid_arg:
        /* rc_invalid_arg is duct_xread refusing this conn's transport on this
         * build, a permanent condition: the close carries it to the protocol
         * as on_conn_lost with close_io_error. */
        s_conn_close(t, conn, close_io_error);
        break;
    case rc_frame_too_large:
        s_frame_refused(conn);
        break;
    default:
        break;
    }
}

/** @brief Entry guard and kick-off for one conn's TX drive; the actual
 *  send()-until-drained-or-blocked loop runs in the events backend,
 *  calling back into this file's own peek, advance, and done steps.
 */
static void s_tx_start(duct_conn_t *conn)
{
    if (!conn || !duct_conn_tx_olb(conn) || duct_has(duct_conn_state(conn), fl_conn_closed))
        return;
    duct_events_drive_tx((void *)(uintptr_t)s_conn_tag_word(conn));
}

/** @brief Fill @p out's reconciliation fields, settle a pending close, refuse
 *  the send.
 *  Same write-interest reconciliation as @ref s_rx_reserve_stall, and the
 *  fields are captured ahead of the close because that close can reclaim
 *  @p conn outright. A close this call wins leaves @c out->fd at
 *  @c duct_sock_bad: the conn's reactor entry is gone, its poll slot free to
 *  hold another entry by then, and nothing is left to reconcile.
 *  @param queued whether the ring holds any unfinished record; only none
 *                transitions @c fl_conn_closing.
 */
static bool s_tx_peek_idle(duct_conn_t *conn, bool queued, duct_io_xfer_t *out)
{
    assert(duct_conn_has_olb(conn));
    out->fd = conn->fd;
    out->io_priv = duct_conn_tx_olb(conn)->h.ext_ptr;
    out->olb_hdr = &duct_conn_tx_olb(conn)->h;
    if (!queued && duct_has(duct_conn_state(conn), fl_conn_closing)
        && s_conn_close(s_io_this, conn,
                        duct_gen_req_reason(duct_atomic_load(duct_conn_gen_req(conn), relaxed))))
        out->fd = duct_sock_bad;
    return false;
}

/** @brief Wake @p conn's worker if this completion advance crossed its armed
 *  TX-wait target.
 *  Called after every drained-position advance, with @p prev and @p new
 *  bracketing it. The fence pairs with the worker's arm, so either its room
 *  check after arming sees what io freed, or the target load here sees the
 *  arm, and the crossing edge @c prev < T ≤ @c new fires exactly once per
 *  arm — the position is monotonic, so a spent target can never cross again
 *  and no clear write exists. The value spares a worker with nothing blocked
 *  a futex round trip per drained record.
 */
static void s_tx_wake_waiter(duct_conn_t *conn, uint64_t prev, uint64_t now)
{
    atomic_thread_fence(memory_order_seq_cst);
    uint64_t target = duct_atomic_load(&duct_conn_tx_olb(conn)->resume_at, relaxed);
    if (!duct_olb_tx_wait_crossed(prev, now, target))
        return;
    duct_worker_wake_id(conn->worker_id);
}

/** @brief Signal-side form of the TX wake: a device whose send ring freed
 *  room raises its handle, and any armed wait answers — a lane conn's zeroed
 *  ring words give its target the "next signal" shape no head advance ever
 *  crosses.
 */
static void s_tx_wake_signalled(duct_conn_t *conn)
{
    atomic_thread_fence(memory_order_seq_cst);
    if (duct_atomic_load(&duct_conn_tx_hdr(conn)->resume_at, relaxed) == 0u)
        return;
    duct_worker_wake_id(conn->worker_id);
}

/* Record-framed: whole records from the head, two spans each — the inline
 * header a record's descriptor carries and its payload span — a datagram
 * shipping whole or not at all. Stream: the head record's remaining bytes
 * first, its cursor already inside it, then whole records behind, an @c x_tcp
 * leg cut to the opening's piece. Nothing queued resolves a pending
 * respond-then-close right here: fl_conn_closing was set while this conn
 * still had unflushed TX, and this is the drain that finally empties it. */
bool duct_io_tx_peek(void *tag, duct_io_xfer_t *out)
{
    auto conn = s_conn_from_tag(tag);
    duct_do_if(!conn, return false);
    if (duct_has(duct_conn_state(conn), fl_conn_hopping)) {
        /* The hop pacer holds the leg: the composed quanta wait in the ring
         * until the deferred swap lands, the path takes one quantum per
         * interval. The swap's own s_tx_start resumes the drive. */
        return s_tx_peek_idle(conn, true, out);
    }
    auto tx = duct_conn_tx_olb(conn);
    out->iov_n = duct_olb_tx_peek_iov(tx, duct_conn_record_framed(conn),
                                      duct_tx_peek_recs, out->iov);
    if (!out->iov_n)
        return s_tx_peek_idle(conn, false, out);
    /* The opening's piece bounds one write on a stream leg: cut the gather
     * at it, the last span shortened and the rest left for the next peek. */
    if (conn->xport_type == x_tcp) {
        size_t piece = duct_x_sock_tx_piece(duct_x_sock_tx_of(tx));
        if (piece) {
            size_t total = 0u;
            unsigned n = out->iov_n;
            for (unsigned i = 0u; i < n; ++i) {
                if (total + out->iov[i].size <= piece) {
                    total += out->iov[i].size;
                    continue;
                }
                out->iov[i].size = piece - total;
                out->iov_n = i + 1u;
                break;
            }
        }
    }
    out->fd = conn->fd;
    out->xport_type = conn->xport_type;
    out->io_priv = tx->h.ext_ptr;
    out->olb_hdr = &tx->h;
    return true;
}

/** @brief Release @p offered bytes of @p conn's TX ring, @p n of them sent.
 *  @p offered is a snapshot the peek call already captured this same drive
 *  iteration; re-reading the ring's queued bytes here races a
 *  concurrently-staging worker.
 *  @return true while the drive may continue.
 */
static bool s_tx_advance(duct_conn_t *conn, size_t offered, size_t n)
{
    auto tx = duct_conn_tx_olb(conn);
    uint64_t prev = duct_atomic_load(&tx->drained, relaxed);
    bool done_adv = false;
    bool zero = duct_olb_tx_advance_done(tx, n, duct_conn_record_framed(conn), &done_adv);
    uint64_t now = duct_atomic_load(&tx->drained, relaxed);
    /* Counted here, where an iocp completion lands as well as a write's return. */
    if (conn->xport_type == x_tcp)
        duct_x_sock_tx_sent(duct_x_sock_tx_of(tx), n);
    if (now != prev)
        s_tx_wake_waiter(conn, prev, now);
    else if (zero)
        /* A zero-wire record freed its slot without moving a byte: an armed
         * word still names a position io has now moved past. */
        s_tx_wake_signalled(conn);
    if (done_adv && conn->worker_id != conn_worker_none) {
        duct_worker_done_arm(conn->worker_id, duct_conn_idx_get(conn));
        duct_worker_wake_id(conn->worker_id);
    }
    return n == offered; /* short write: socket buffer full, caller stops */
}

bool duct_io_tx_advance(void *tag, size_t offered, size_t n)
{
    auto conn = s_conn_from_tag(tag);
    duct_do_if(!conn, return false);
    return s_tx_advance(conn, offered, n);
}

/** @brief Address up to @p max whole records queued at @p conn's ring head,
 *  their two spans each — the grouped send's and the staged drain's record
 *  view of the descriptor ring. A partial head record (a stream short write
 *  left it) is not a record the group may take: the walk stops there.
 *  @return records addressed; 0 on a leg with no record boundaries to find.
 */
static unsigned s_tx_peek_recs(duct_conn_t *conn, duct_tx_rec_t *recs, unsigned max)
{
    auto tx = duct_conn_tx_olb(conn);
    if (!duct_conn_record_framed(conn) || duct_atomic_load(&tx->cursor_off, relaxed))
        return 0u;
    duct_view_u8 iov[2u * duct_tx_peek_recs];
    unsigned n = duct_olb_tx_peek_iov(tx, false, max, iov);
    n /= 2u;
    for (unsigned i = 0u; i < n; ++i)
        recs[i] = (duct_tx_rec_t){ .hdr = iov[2u * i], .body = iov[2u * i + 1u] };
    return n;
}

unsigned duct_io_tx_peek_recs(void *tag, duct_tx_rec_t *recs, unsigned max)
{
    auto conn = s_conn_from_tag(tag);
    duct_do_if(!conn, return 0u);
    return s_tx_peek_recs(conn, recs, duct_min(max, duct_tx_peek_recs));
}

void duct_io_tx_advance_records(void *tag, unsigned n)
{
    auto conn = s_conn_from_tag(tag);
    duct_do_if(!conn, return);
    assert(n <= duct_dgram_tx_batch);
    if (n > 1u)
        s_rtstat_gso((duct_x_gso_tally_t){ .writes = 1u, .dgrams = n });
    duct_tx_rec_t recs[duct_tx_peek_recs];
    n = s_tx_peek_recs(conn, recs, n);
    for (unsigned i = 0u; i < n; ++i) {
        size_t wire = duct_x_dgram_len_rec(&recs[i]);
        duct_discard s_tx_advance(conn, wire, wire);
    }
}

DUCT_XSEND_GROUPED_DECLARE(s_peer_send_grouped, duct_dgram_out_t)
DUCT_XSEND_GROUPED_DECLARE(s_rec_send_grouped, duct_tx_rec_t)

/** @brief Fold one send's @p rc into @p out_rc, the verdict of the drive it belongs to.
 *  A frame the wire refused for its size is stepped over and the drive goes on;
 *  the refusal stays in @p out_rc until the drive ends, where @ref duct_io_tx_done
 *  reports it once, and only a failure that ends the drive speaks over it
 *  (flushing any prior @c rc_drop ahead of a @c rc_defer self-post).
 *  @return true while the drive goes on. */
static bool s_tx_answer(duct_conn_t *conn, duct_result_t *out_rc, duct_result_t rc)
{
    switch (rc) {
    case rc_ok:
        if (*out_rc != rc_drop)
            *out_rc = rc_ok;
        return true;
    case rc_drop:
        *out_rc = rc_drop;
        return true;
    case rc_again:
        if (*out_rc != rc_drop)
            *out_rc = rc_again;
        return false;
    case rc_defer:
        if (*out_rc == rc_drop)
            s_frame_refused(conn);
        *out_rc = rc_defer;
        return false;
    default:
        *out_rc = rc;
        return false;
    }
}

/** @brief Ship the records queued behind @p conn's head in one pass.
 *
 *  Only a connected per-peer socket qualifies: the batch carries no
 *  destination per entry, and a leg whose ring holds a byte stream has no
 *  record boundaries to send on. A single record declines too, leaving the
 *  caller's one-record path to handle it without a second ring walk.
 *
 *  @param rc the send's answer, once this call took the batch. @c rc_drop names
 *         the head record as one the path never carries: it is stepped over
 *         here, as the one-record path steps over its own, and it stays for
 *         the caller to keep.
 *  @return true once this call took the batch, whatever the send answered.
 */
static bool s_tx_send_batch(duct_conn_t *conn, const duct_io_xfer_t *p,
                            duct_result_t *rc)
{
    switch (p->xport_type) {
    case x_udp_peer:
        break;
    case x_raw: case x_raw_packet: case x_tcp: case x_udp:
    case x_udp_shared: case x_bt: case x_can: case x_inter: case x_local:
        return false;
    }
    duct_tx_rec_t recs[duct_dgram_tx_batch];
    unsigned n = s_tx_peek_recs(conn, recs, duct_dgram_tx_batch);
    if (n < 2u)
        return false;
    bool gso = !duct_has(duct_conn_state(conn), fl_conn_gso_off);
    unsigned sent = 0u;
    duct_x_gso_tally_t tally = {};
    *rc = s_rec_send_grouped(p->fd, recs, n, &sent, &tally, &gso);
    if (!gso)
        duct_conn_state_set(conn, fl_conn_gso_off);
    s_rtstat_gso(tally);
    for (unsigned i = 0u; i < sent; ++i)
        duct_discard s_tx_advance(conn, duct_x_dgram_len_rec(&recs[i]),
                                  duct_x_dgram_len_rec(&recs[i]));
    switch (*rc) {
    case rc_ok:
        if (sent < n)
            *rc = rc_again;
        break;
    case rc_drop:
        size_t len = duct_x_dgram_len_rec(&recs[sent]);
        duct_discard s_tx_advance(conn, len, len);
        break;
    default:
        break;
    }
    return true;
}

/* Resolves connection tag once for batch send and cursor advance. */
bool duct_io_tx_send(void *tag, const duct_io_xfer_t *p, duct_result_t *out_rc)
{
    auto conn = s_conn_from_tag(tag);
    duct_do_if(!conn,
        *out_rc = rc_closed;
        return false
    );
    duct_result_t rc;
    if (s_tx_send_batch(conn, p, &rc))
        return s_tx_answer(conn, out_rc, rc);
    size_t nwritten = 0u,
           offered = 0u;
    for (unsigned i = 0u; i < p->iov_n; ++i)
        offered += p->iov[i].size;
    /* Under the platform's cap a write takes at most the cap, with the flags
     * the cap names. A capped write counts whole, so the drive goes on until
     * the socket refuses. */
    int flags = 0;
    if (p->xport_type == x_tcp) {
        size_t cap = duct_x_sock_tx_cap(duct_x_sock_tx_of(duct_conn_tx_hdr(conn)), &flags);
        duct_rtstat_obj_inc(s_io_this, rtstats.tcp_writes, 1);
        duct_rtstat_obj_inc(s_io_this, rtstats.tcp_eor_writes, cap != 0u);
        if (cap && offered > cap) {
            duct_view_u8 cut[2u * duct_tx_peek_recs];
            unsigned m = 0u;
            for (size_t left = cap; m < p->iov_n && left; ++m) {
                cut[m] = (duct_view_u8){ .data = p->iov[m].data,
                                         .size = duct_min(p->iov[m].size, left) };
                left -= cut[m].size;
            }
            /* A capped write counts whole: the cap is the offered the advance
             * reconciles against, so a socket that took the cap keeps the
             * drive on — answering short here would arm write interest for a
             * socket whose readiness never changes again, with nothing left
             * to wake io (the worker's own path is armed-gated, the kernel's
             * edge needs a readiness transition an idle socket never gives),
             * and the lowat follow would never step again. */
            offered = cap;
            rc = duct_xwritev(p->fd, p->xport_type, cut, m, &nwritten, flags);
            goto advance;
        }
    }
    rc = duct_xwritev(p->fd, p->xport_type, p->iov, p->iov_n, &nwritten, flags);
advance:
    switch (rc) {
    case rc_ok:
        /* Whole or short, the send went: the cursor steps, and a refusal the
         * drive met stays for the drive's end. */
        bool go_on = s_tx_advance(conn, offered, nwritten);
        duct_discard s_tx_answer(conn, out_rc, rc);
        return go_on;
    case rc_drop:
        duct_discard s_tx_advance(conn, offered, offered);
        return s_tx_answer(conn, out_rc, rc);
    default:
        return s_tx_answer(conn, out_rc, rc);
    }
}

void duct_io_tx_done(void *tag, duct_result_t rc)
{
    if (rc != rc_drop && rc != rc_fatal && rc != rc_defer)
        return;
    auto conn = s_conn_from_tag(tag);
    duct_do_if(!conn, return);
    switch (rc) {
    case rc_drop:
        /* A drive that refused a frame for its size tells of it here, once. */
        s_frame_refused(conn);
        break;
    case rc_fatal:
        s_conn_close(s_io_this, conn, close_io_error);
        break;
    case rc_defer:
        auto h = duct_conn_handle_get(conn);
        duct_io_post_tx_drain(&h);
        break;
    default:
        break;
    }
}

void duct_io_tx_write_armed_set(void *tag, bool armed)
{
    auto conn = s_conn_from_tag(tag);
    duct_do_if(!conn, return);
    if (!duct_conn_has_olb(conn))
        return;
    duct_olb_tx_write_armed_set(duct_conn_tx_olb(conn), armed);
    /* Only a drive the socket refused with bytes still readable steps the
     * platform's lowat follow: a leg that never backs up keeps the bound it
     * was created with. */
    if (armed && conn->xport_type == x_tcp)
        switch (duct_x_sock_tx_follow(duct_x_sock_tx_of(duct_conn_tx_olb(conn)), conn->fd)) {
        case x_follow_set:
            duct_rtstat_obj_inc(s_io_this, rtstats.tcp_lowat_sets, 1);
            [[fallthrough]];
        case x_follow_read:
            duct_rtstat_obj_inc(s_io_this, rtstats.tcp_lowat_reads, 1);
            break;
        case x_follow_none:
            break;
        }
}

/** @brief Push @p conn's staged TX out, unless nothing here owns its egress.
 *  No @c x_inter leg has one this thread drives: a device leg is written into
 *  by the worker that commits, a host-driven one by the host. The guard earns
 *  its place on the union — @c tx_buf is the word an inter lane spans, so
 *  @ref s_tx_start reads a lane pointer as an OLB without it.
 */
static void s_req_do_tx_drain(duct_conn_t *conn)
{
    duct_do_if(conn->xport_type == x_inter, return);
    s_tx_start(conn);
}

static void s_req_do_rx_read(duct_conn_t *conn)
{
    /* Disarm the value latch: the crossing post this run answers is spent,
     * and s_rx_start's derived stall gate must let the re-drive through. */
    auto rx = duct_conn_rx_olb(conn);
    if (rx)
        duct_atomic_store(&rx->resume_at, 0u, relaxed);
    /* The ctx region, not the xport alone: a host-driven x_inter leg has no
     * device to read and belongs on the socket path below. Disarming first
     * lets this drive get past s_device_drive's own entry guard. */
    if (conn->xport_type == x_inter && duct_conn_device_ops(conn)) {
        s_device_drive(conn);
        return;
    }
    s_rx_start(conn);
}

/** @brief Claim a posted close request on @p conn.
 *  An empty TX ring, or a @c close_timeout reason, which drops what the ring
 *  holds, closes now; a ring still draining leaves @c fl_conn_closing set for
 *  @ref s_tx_peek_idle to close on once a drive finds it empty. A cleared flag
 *  means a slot recycle or a race already resolved this close, a no-op.
 *  @return true once this call wins the close; a caller dispatching
 *  further bits against @p conn must stop there.
 */
static bool s_req_do_close(duct_io_t *t, duct_conn_t *conn)
{
    if (!duct_has(duct_conn_state(conn), fl_conn_closing))
        return false;
    auto reason = duct_gen_req_reason(duct_atomic_load(duct_conn_gen_req(conn), relaxed));
    if (reason != close_timeout && duct_conn_tx_olb(conn)
        && duct_olb_tx_descs_held(duct_conn_tx_olb(conn)) != 0u)
        return false;
    return s_conn_close(t, conn, reason);
}

/** @brief Coalesced per-conn I/O request resolved by handle to drop stale
 *  requests across slot reclaims.
 *
 *  Dispatches every req_flags bit live at execution time in the fixed order
 *  rel_pend -> wire_rebind -> tx_drain -> close_req -> peer_roam -> rx_resume
 *  -> fence_retry. A rel_pend pass keeps only the close bit — the slot's
 *  release reached zero with this node posted, so the word, not a refs
 *  unit, holds the slot until this run's trailing duct_conn_release_finish
 *  returns it; the close claim inside the pass clears the bit the finish
 *  waits on. wire_rebind runs next so a same-pass rx_resume sees
 *  the already-rebound wire. tx_drain runs before close_req so a
 *  respond-then-close turn gets its best chance at closing in the same
 *  wake. On a closed conn only fence_retry and a stale close bit run.
 *  Cross-conn order is unspecified; only this per-conn ordering is a
 *  correctness requirement.
 */
static duct_exec_rc_t s_req_exec(void *self)
{
    auto m = (duct_msg_conn_req *)self;
    auto conn = duct_conn_by_handle(m->handle);
    if (!conn)
        return exec_done;
    auto t = s_io_this;
    /* fetch_and, not exchange: gen_req's generation, and between close posts
     * its reason, must survive this clear — the flags bits other than
     * fl_req_close get zeroed. The close bit survives until the claim CAS
     * clears it together with the quiesce, so a word reader never sees the
     * flag gone while the phase still reads conn_unbound — that gap would
     * let a dispatch defer a frame onto a conn whose last unit the posted
     * close is about to drop. Returns the pre-clear word, so bits set after
     * an earlier racing post but before this AND still land in it. acq_rel,
     * not acquire: this clear re-opens the coalescing gate in
     * s_req_post_ex, so its store must publish what duct_io_on_wake already
     * did to &m->msg — the reverse-pass write to its own next pointer —
     * before a winning racer there writes that same pointer again. */
    uint64_t word = duct_atomic_fetch(and, duct_conn_gen_req(conn),
                                      ~((uint64_t)gen_req_flags_mask
                                        & ~(uint64_t)fl_req_close), acq_rel);
    duct_conn_req_flags_t flags = duct_gen_req_flags(word);
    bool rel = (word & gen_req_rel_pend) != 0u;
    if (rel)
        flags &= fl_req_close;
    if (duct_has(duct_conn_state(conn), fl_conn_closed)) {
        if (duct_has(flags, fl_req_close))
            duct_atomic_fetch(and, duct_conn_gen_req(conn),
                              ~(uint64_t)fl_req_close, release);
        flags &= fl_req_fence_retry;
    }
    /* Rebind first: nothing else in this function touches the wire, but
     * running it first keeps any rx_resume in the same pass reading the
     * already-rebound wire. */
    if (duct_has(flags, fl_req_wire_rebind))
        duct_conn_wire_rebind(&t->route, conn);
    if (duct_has(flags, fl_req_tx_drain))
        s_req_do_tx_drain(conn);
    if (duct_has(flags, fl_req_close)) {
        /* I/O-thread-local now: the worker's post only packs fl_req_close
         * and reason into gen_req — this dispatch actually arms the
         * persistent pending flag, single-threaded, with no race
         * against s_tx_start's own later read of it. */
        duct_conn_state_set(conn, fl_conn_closing);
        if (s_req_do_close(t, conn)) {
            if (rel)
                duct_conn_release_finish(conn, m->handle.gen);
            return exec_done; /* conn may already be a different occupant's past this point */
        }
        if (duct_conn_phase(conn) >= conn_quiesced)
            /* A close already claimed elsewhere consumed this post; the bit
             * the run-clear kept has no handler left to drop it. */
            duct_atomic_fetch(and, duct_conn_gen_req(conn),
                              ~(uint64_t)fl_req_close, release);
    }
    if (duct_has(flags, fl_req_peer_roam))
        s_req_do_peer_roam(conn);
    if (duct_has(flags, fl_req_rx_resume))
        s_req_do_rx_read(conn);
    if (duct_has(flags, fl_req_fence_retry))
        s_fence_retry(t, conn);
    if (rel)
        duct_conn_release_finish(conn, m->handle.gen);
    return exec_done;
}

duct_exec_fn duct_io_conn_req_exec_fn(void)
{
    return s_req_exec;
}

/** @brief Generation-checked CAS of @p bit into @p handle's conn's
 *  gen_req. On a 0->nonzero req_flags transition, posts conn's own
 *  embedded request message onto @p trunk's stack. Any other flags bit
 *  already set means a message for this conn is already posted and not
 *  yet drained, so the CAS alone is enough — that message resolves
 *  whatever bits are live when it runs.
 *
 *  A generation mismatch means a reclaim already won this conn's retire
 *  race, so the post is rejected outright. The generation check and the
 *  flags CAS run as one atomic operation on the same word, so a racing
 *  post and a racing reclaim order through gen_req's own modification
 *  order, with no gap between them.
 *
 *  The kick that returns a blocked wait is skipped when the posting thread
 *  owns @p trunk: the message already sits on that thread's own stack, and
 *  @ref duct_io_on_tick dispatches it before the next wait.
 *
 *  @return The 0->nonzero transition.
 */
static bool
s_req_post_ex(duct_io_trunk_t *trunk, duct_conn_handle_t handle,
                         duct_conn_req_flags_t bit, bool set_reason, duct_close_reason_t reason)
{
    /* The raw page-0 address, not the active-guarded resolver: a posted
     * request races the slot's retire by design, and the generation word
     * below is page 0, resident for any slot that was ever live. */
    auto conn = duct_conn_block_at(handle.idx);
    uint64_t old = duct_atomic_load(duct_conn_gen_req(conn), relaxed);
    for (;; duct_cpu_relax()) {
        if (duct_gen_req_gen(old) != handle.gen)
            return false; /* slot already retired/reused under us: reject outright */
        uint64_t want = set_reason
            ? (old & ~(gen_req_reason_mask << gen_req_reason_shift))
              | ((uint64_t)reason << gen_req_reason_shift) | (uint64_t)bit
            : old | (uint64_t)bit;
        /* acq_rel and acquire, not release and relaxed: the flags read
         * this loop settles on must acquire the acq_rel clear of this
         * same word on the dispatch side, or a winning 0->nonzero
         * transition here can push the message while the io thread's
         * own reverse pass is still writing that same node's next
         * pointer. */
        if (duct_atomic_cas(weak, duct_conn_gen_req(conn), &old, want, acq_rel, acquire))
            break;
    }
    if (duct_gen_req_flags(old))
        return false; /* coalesced: a message for conn is already posted */
    auto m = duct_conn_req_msg(conn);
    m->handle = handle;
    duct_msg_stack_push(&trunk->stack, &m->msg);
    auto t = s_io_this;
    if (!t || trunk != &t->trunk)
        s_kick(trunk);
    return true;
}

bool duct_io_trunk_req_post(duct_io_trunk_t *trunk, duct_conn_handle_t handle,
                              duct_conn_req_flags_t bit)
{
    return s_req_post_ex(trunk, handle, bit, false, close_normal);
}

/** @brief Close-request post: packs @p reason into gen_req atomically
 *  with fl_req_close, in the same CAS, so a losing race can never leave
 *  a stale reason for a winning one.
 */
static bool
s_req_post_close(duct_io_trunk_t *trunk, duct_conn_handle_t handle, duct_close_reason_t reason)
{
    return s_req_post_ex(trunk, handle, fl_req_close, true, reason);
}

/** @brief @p handle resolve, an out-of-range io_id rejected in the same step. */
static inline duct_conn_t *s_conn_ranged(duct_conn_handle_t handle)
{
    auto c = duct_conn_by_handle(handle);
    return (c && c->io_id < s_imod.n_io) ? c : nullptr;
}

/** @brief One duct_io_post_* function @p fn: resolves the conn, then
 *  posts @p bit through the trunk.
 */
#define s_io_post_bit(fn, bit) \
    void fn(const duct_conn_handle_t *conn) \
    { \
        auto _c = s_conn_ranged(*conn); \
        if (!_c) \
            return; \
        duct_io_trunk_req_post(&s_imod.xports[_c->io_id].trunk, *conn, (bit)); \
    }

/** @brief Shared push+kick tail for every msg-poster below. */
static inline void s_msg_push(unsigned io_id, duct_msg_t *msg)
{
    duct_msg_stack_push(&s_imod.xports[io_id].trunk.stack, msg);
    s_kick(&s_imod.xports[io_id].trunk);
}

/** @brief Any-thread to io outbound connect request: dns_err == rc_ok
 *  carries a resolved target, its prepared socket and a peer or, for
 *  x_local, a socket path; any other value is a DNS failure delivered
 *  straight to whichever on_error channel seed.kind selects.
 */
static duct_sock_t s_hop_fd_spare(int family, uint32_t egress_if);

duct_msg_chain_decl(duct_msg_dgram_hop,
    duct_conn_handle_t  conn;
    duct_peer_t         peer;
    uint32_t            egress_if;
);

/** @brief The swap the threshold crossing asked: the peer reads off the conn's
 *  own view, the spare the previous swap parked feeds the new socket. The
 *  threshold crossing itself quantizes the swaps -- one pending swap per conn,
 *  the next crossing waits on @c fl_conn_hopping -- and the wheel holds every
 *  retired generation past the peer's roam lag, so no timer gates the rate. */
static duct_exec_rc_t s_msg_exec_dgram_hop(void *self);

static duct_exec_rc_t s_msg_exec_dgram_hop(void *self)
{
    auto m = (duct_msg_dgram_hop *)self;
    auto t = s_io_this;
    auto conn = duct_conn_by_handle(m->conn);
    if (!conn || duct_has(duct_conn_state(conn), fl_conn_closed)
        || conn->xport_type != x_udp_peer) {
        if (conn)
            duct_conn_state_clear(conn, fl_conn_hopping);
        return duct_msg_done(m);
    }
    /* The parked spare or a fresh open connects here: a failure leaves the
     * leg on its current tuple, the next threshold hop retries. Discard a
     * parked spare whose family or egress interface no longer matches. */
    duct_sock_t new_fd = duct_sock_bad;
    if (conn->hop_arm_fd != duct_sock_bad) {
        if (conn->hop_arm_family == (uint8_t)m->peer.family
            && conn->hop_arm_if == m->egress_if)
            new_fd = conn->hop_arm_fd;
        else
            duct_sock_close(conn->hop_arm_fd);
        conn->hop_arm_fd = duct_sock_bad;
    }
    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)duct_io_sockaddr_from_peer(&m->peer, &ss);
    if (new_fd != duct_sock_bad
        && duct_xconnect(x_udp_peer, new_fd, (struct sockaddr *)&ss, slen) != rc_ok) {
        duct_sock_close(new_fd);
        new_fd = duct_sock_bad;
    }
    if (new_fd == duct_sock_bad) {
        new_fd = s_hop_fd_spare(m->peer.family, m->egress_if);
        if (new_fd != duct_sock_bad
            && duct_xconnect(x_udp_peer, new_fd, (struct sockaddr *)&ss, slen) != rc_ok) {
            duct_sock_close(new_fd);
            new_fd = duct_sock_bad;
        }
    }
    if (new_fd == duct_sock_bad) {
        duct_conn_state_clear(conn, fl_conn_hopping);
        duct_rtstat_obj_inc(s_io_this, rtstats.dgram_hop_swap_fail, 1);
        return duct_msg_done(m);
    }
    auto rx = duct_conn_rx_olb(conn);
    duct_sock_t old_fd = conn->fd;
#if DUCT_EVENTS_MODEL_IOCP
    /* One outstanding read owns the op context its successor reuses, so the
     * swap cannot post: register the new socket without driving (watch
     * posts no read for an x_udp_peer conn), cancel the old socket's ops,
     * and let each cancelled completion chain its successor on the already
     * swapped fd. A stopped read chain (pause, rx-full latch) needs no
     * completion: its resume post reads the fd fresh once it restarts. */
    if (!duct_events_watch(t->trunk.events, new_fd, io_tag_conn,
                           (void *)(uintptr_t)s_conn_tag_word(conn), x_udp_peer)) {
        duct_sock_close(new_fd);
        duct_conn_state_clear(conn, fl_conn_hopping);
        duct_rtstat_obj_inc(s_io_this, rtstats.dgram_hop_swap_fail, 1);
        return duct_msg_done(m);
    }
    duct_events_cancel_io_of(t->trunk.events)(t->trunk.events, old_fd);
    conn->fd = new_fd;
    if (rx)
        rx->peer = m->peer;
    s_sock_wheel_give(t, old_fd, s_conn_tag_word(conn));
    duct_conn_state_clear(conn, fl_conn_hopping | fl_conn_gso_off);
#else
    auto tx = duct_conn_tx_olb(conn);
    duct_events_unwatch(t->trunk.events, old_fd, rx ? rx->h.ext_ptr : nullptr);
    if (tx)
        duct_olb_tx_write_armed_set(tx, false);
    conn->fd = new_fd;
    if (rx)
        rx->peer = m->peer;
    /* The swapped-in socket takes the dialed-conn watch: full read interest
     * on every backend, no x_udp_peer narrowing -- the shared-listener
     * demux exists for accepted legs, this conn is the client's own dial. */
    if (!duct_events_promote(t->trunk.events, conn->fd,
                             (void *)(uintptr_t)s_conn_tag_word(conn))) {
        s_hop_fd_one_drain(conn, old_fd);
        duct_sock_close(old_fd);
        duct_conn_state_clear(conn, fl_conn_hopping);
        duct_io_conn_close(conn, close_io_error);
        return duct_msg_done(m);
    }
    /* The retired socket carries no reactor watch: its band drains on the
     * live leg's drives and on the tick's reap pass, staying off the backend's
     * handle budget. Give it to the wheel before s_rx_start so any first-pass
     * ring room reaches it right away. */
    s_sock_wheel_give(t, old_fd, s_conn_tag_word(conn));
    duct_conn_state_clear(conn, fl_conn_hopping | fl_conn_gso_off);
    s_tx_start(conn);
    s_rx_start(conn);
#endif
    /* Park the next hop's spare against this swap's family and egress_if; a
     * failed open parks nothing and the next swap opens fresh. */
    conn->hop_arm_fd = s_hop_fd_spare(m->peer.family, m->egress_if);
    conn->hop_arm_family = conn->hop_arm_fd != duct_sock_bad ? (uint8_t)m->peer.family : 0u;
    conn->hop_arm_if = conn->hop_arm_fd != duct_sock_bad ? m->egress_if : 0u;
    return duct_msg_done(m);
}

duct_msg_chain_decl(duct_msg_io_connect,
    duct_dial_target_t   target;
    uint32_t             connect_timeout_ms;
    duct_result_t        dns_err;
    duct_sock_t          fd;
    duct_conn_intent_t  seed;
);

static duct_exec_rc_t s_msg_exec_connect(void *self)
{
    auto m = (duct_msg_io_connect *)self;
    auto t = s_io_this;
    if (m->dns_err != rc_ok)
        s_connect_error(&t->route, m->seed, m->dns_err);
    else
        s_dial_begin(t, &m->target, m->seed, m->connect_timeout_ms, m->fd);
    return duct_msg_done(m);
}

void duct_io_post_close_request(const duct_conn_handle_t *conn, duct_close_reason_t reason)
{
    duct_worker_conn_train_flush(conn);
    auto c = s_conn_ranged(*conn);
    if (!c)
        return;
    s_req_post_close(&s_imod.xports[c->io_id].trunk, *conn, reason);
}

bool duct_io_parked(const duct_conn_t *conn)
{
    return conn->io_id < s_imod.n_io && duct_atomic_load(&s_imod.xports[conn->io_id].trunk.parked, relaxed);
}

bool duct_io_path_mtu(const duct_conn_t *conn, uint16_t *out)
{
    return !duct_has(duct_conn_state(conn), fl_conn_closed) && duct_xget_path_mtu(conn->fd, out);
}

duct_result_t duct_io_addrs(const duct_conn_t *conn, duct_peer_t *local, duct_peer_t *remote)
{
    if (duct_has(duct_conn_state(conn), fl_conn_closed))
        return rc_invalid_order;
    auto shared = conn->xport_type == x_udp_shared
                ? duct_conn_dgram_ctx(conn) : nullptr;
    struct sockaddr_storage mine, theirs;
    socklen_t len = sizeof mine;
    if (local && getsockname(shared ? shared->listener->listen_fd : conn->fd,
                             (struct sockaddr *)&mine, &len) != 0)
        return rc_invalid_order;
    len = sizeof theirs;
    if (remote && !shared && getpeername(conn->fd, (struct sockaddr *)&theirs, &len) != 0)
        return rc_invalid_order;
    if (local) {
        auto mine_peer = duct_io_peer_from_sockaddr((struct sockaddr *)&mine);
        if (shared && shared->local.family) {
            *local = shared->local;
            if (!local->port)
                local->port = mine_peer.port;
        } else {
            *local = mine_peer;
        }
    }
    if (remote)
        *remote = shared ? shared->peer : duct_io_peer_from_sockaddr((struct sockaddr *)&theirs);
    return rc_ok;
}

duct_result_t duct_io_tcp_congestion(const duct_conn_t *conn, char out[duct_tcp_cc_name_max])
{
    if (duct_has(duct_conn_state(conn), fl_conn_closed))
        return rc_invalid_order;
    return duct_xget_tcp_congestion(conn->fd, out) ? rc_ok : rc_not_supported;
}

duct_result_t duct_io_tcp_stats(const duct_conn_t *conn, duct_tcp_stats_t *out)
{
    if (duct_has(duct_conn_state(conn), fl_conn_closed))
        return rc_invalid_order;
    return duct_xget_tcp_stats(duct_x_sock_stats_of(duct_conn_tx_olb(conn)), conn->fd, out)
         ? rc_ok : rc_not_supported;
}

uint64_t duct_io_tx_unsent(const duct_conn_t *conn)
{
    if (duct_has(duct_conn_state(conn), fl_conn_closed))
        return duct_tx_unsent_unread;
    return duct_xget_tx_unsent(conn->fd);
}

duct_result_t duct_io_tcp_ack_timeout(const duct_conn_t *conn, uint32_t ms)
{
    if (duct_has(duct_conn_state(conn), fl_conn_closed))
        return rc_invalid_order;
    return duct_xset_tcp_ack_timeout(conn->fd, ms) ? rc_ok : rc_not_supported;
}

void duct_io_post_tx_drain(const duct_conn_handle_t *conn)
{
    auto c = s_conn_ranged(*conn);
    if (!c)
        return;
    auto t = &s_imod.xports[c->io_id];
    if (!duct_io_trunk_req_post(&t->trunk, *conn, fl_req_tx_drain)) {
        duct_rtstat_atomic_inc(&t->rtstats.tx_drain_deduped, 1);
        return;
    }
    duct_rtstat_atomic_inc(&t->rtstats.tx_drain_posts, 1);
}

s_io_post_bit(duct_io_post_rx_read, fl_req_rx_resume)
s_io_post_bit(duct_io_post_peer_roam, fl_req_peer_roam)

duct_msg_chain_decl(duct_msg_listener_pre_conn_ref,
    duct_listener_t              *listener;
);

static duct_exec_rc_t s_msg_exec_listener_pre_conn_ref(void *self)
{
    auto m = (duct_msg_listener_pre_conn_ref *)self;
    duct_listener_release_pre_conn_ref(m->listener);
    return duct_msg_done(m);
}

/** @brief Release one @c pre_conn_refs unit of @p listener from any thread.
 *  The release can destroy the listener, and destruction touches the events
 *  backend, so off the listener's own io thread it posts the finish to that
 *  thread's trunk; with the io module already down — engine shutdown past
 *  @c duct_io_cleanup — the threads are joined and the release runs inline.
 */
void duct_io_listener_pre_conn_ref_release(duct_listener_t *listener)
{
    auto io_id = listener->io_id;
    if (s_io_this && s_io_this->route.thread_id == io_id) {
        duct_listener_release_pre_conn_ref(listener);
        return;
    }
    if (io_id >= s_imod.n_io) {
        duct_listener_release_pre_conn_ref(listener);
        return;
    }
    auto m = duct_msg_new_kind(listener_pre_conn_ref, s_msg_exec_listener_pre_conn_ref);
    if (!m) {
        duct_listener_release_pre_conn_ref(listener);
        return;
    }
    m->listener = listener;
    s_msg_push(io_id, &m->msg);
}

duct_msg_chain_decl(duct_msg_conn_device_release,
    duct_conn_handle_t           conn;
);

static duct_exec_rc_t s_msg_exec_conn_device_release(void *self)
{
    auto m = (duct_msg_conn_device_release *)self;
    auto conn = duct_conn_by_handle(m->conn);
    assert(conn);
    duct_conn_teardown_ctx(conn);
    duct_conn_release(conn);
    return duct_msg_done(m);
}

/** @brief Hand @p conn's device holds and @c ops->release to its owning io
 *  thread, one unit of @c conn->refs borrowed for the posted finish.
 *  The conn-lost consume calls this past its lane drain: a host callback
 *  keeps its io thread contract, and the borrow keeps the slot resolvable
 *  until the finish drops it.
 */
void duct_io_conn_device_release_post(duct_conn_t *conn)
{
    duct_conn_ref_take(conn);
    auto m = duct_msg_new(duct_msg_conn_device_release, s_msg_exec_conn_device_release, nullptr);
    if (!m) {
        duct_conn_teardown_ctx(conn);
        duct_conn_release(conn);
        return;
    }
    m->conn = duct_conn_handle_get(conn);
    s_msg_push(conn->io_id, &m->msg);
}

void duct_io_post_wire_rebind(const duct_conn_handle_t *conn, const duct_proto_t *next)
{
    auto c = s_conn_ranged(*conn);
    if (!c)
        return;
    duct_atomic_store(&c->wire_rebind_next, next, release);
    duct_io_trunk_req_post(&s_imod.xports[c->io_id].trunk, *conn, fl_req_wire_rebind);
}

/* Kicks without the park check: what it wakes the thread for, the frame-rx
 * retry drain, pushes nothing onto the trunk for that check to see. */
void duct_io_wake(unsigned io_id)
{
    if (io_id >= s_imod.n_io)
        return;
    duct_events_kick(s_imod.xports[io_id].trunk.events);
}

/** @brief The two halves of one outbox entry's descriptor form: its inline
 *  wire header span and its payload span. */
static void s_dgram_tx_desc_parts(const duct_dgram_tx_entry_t *e,
                                  duct_view_u8 *out_hdr, duct_span_t *out_span)
{
    static_assert(wire_tx_hdr_max == dgram_tx_desc_half,
                  "the descriptor's inline header half is the wire header ceiling");
    static_assert(sizeof(duct_span_t) == dgram_tx_desc_half,
                  "the descriptor's span half is one span");
    auto span = (const duct_span_t *)(const void *)(e->desc + dgram_tx_desc_half);
    *out_hdr = (duct_view_u8){ .data = (void *)(uintptr_t)e->desc,
                               .size = duct_span_hdr_len(span) };
    *out_span = *span;
}

/** @brief Sends one queued datagram. @p arg is the owning listener. A
 *  closed listener, with listen_fd already duct_sock_bad, is terminal,
 *  treated as sent — nothing left to retry it against, and a descriptor
 *  entry's payload reference drops here.
 *  @return false only on EAGAIN or EWOULDBLOCK; the drain loop stops
 *  there and leaves this entry, and the rest of the lane, queued.
 */
static void s_dgram_tx_span_settle(duct_span_t *span, uint64_t handle)
{
    uint32_t dd = duct_span_done_delta(span);
    duct_span_payload_drop(span);
    duct_io_dgram_tx_settle(handle, dd);
}

static bool s_dgram_tx_send(duct_vmq_hdr_t *hdr, void *arg)
{
    auto listener = (duct_listener_t *)arg;
    duct_do_if(listener->listen_fd != duct_sock_bad, return false);
    auto entry = (duct_dgram_tx_entry_t *)&hdr->payload[0];
    duct_view_u8 h;
    duct_span_t span;
    s_dgram_tx_desc_parts(entry, &h, &span);
    s_dgram_tx_span_settle(&span, entry->handle);
    return true;
}

/* The batch goes through s_peer_send_grouped: each group of one peer's equal-sized
 * datagrams leaves as one segmented write, each stretch between groups through
 * duct_xsend_peers. A refused segmentation falls back to those plain sends,
 * which count an undeliverable datagram resolved, so no answer here closes the
 * shared socket. */
uint32_t duct_io_dgram_shared_send_batch(duct_listener_t *listener,
                                         const duct_dgram_out_t *msgs, uint32_t n,
                                         duct_x_gso_tally_t *tally)
{
    /* listen_fd is provably valid here: the caller's own conn is alive, and
     * that conn's own pre_conn_refs contribution alone keeps this listener
     * from ever reaching duct_listener_destroy while it is. */
    assert(listener->listen_fd != duct_sock_bad);
    bool gso = !duct_atomic_load(&listener->dgram_tx_gso_off, relaxed);
    unsigned sent = 0u;
    duct_discard s_peer_send_grouped(listener->listen_fd, msgs, n, &sent, tally, &gso);
    if (!gso)
        duct_atomic_store(&listener->dgram_tx_gso_off, 1u, relaxed);
    return sent;
}

duct_vmq_mpsc_t *duct_io_dgram_shared_outbox(duct_listener_t *listener)
{
    return (duct_vmq_mpsc_t *)listener->dgram_tx_outbox;
}

duct_x_slot_pool_t *duct_io_dgram_shared_rx_slots(duct_listener_t *listener)
{
    return listener->rx_slots;
}

bool duct_io_dgram_shared_needs_lane_tx(duct_listener_t *listener)
{
    return duct_has(listener->flags, fl_listener_async_outbox);
}

duct_result_t duct_io_udp_peer_send_staged(duct_conn_t *conn, size_t *out_sent,
                                           duct_x_gso_tally_t *tally)
{
    *out_sent = 0u;
    auto tx = duct_conn_tx_olb(conn);
    if (duct_has(duct_conn_state(conn), fl_conn_hopping)
        || duct_olb_tx_write_armed(tx)) {
#if DUCT_RUNTIME_STATS
        duct_worker_rtstat_fast_miss(true);
#endif
        return rc_again;
    }
    assert(conn->fd != duct_sock_bad);
    duct_tx_rec_t recs[duct_dgram_tx_batch];
    unsigned n = duct_olb_tx_peek_staged_recs(tx, recs, duct_dgram_tx_batch);
    if (!n)
        return rc_again;
    unsigned taken = 0u;
    duct_result_t rc = rc_ok,
                  verdict = rc_ok;
    while (taken < n) {
        unsigned sent = 0u;
        /* A lone record takes the plain send io's own one-record drain makes. */
        if (n - taken == 1u) {
            rc = duct_xsend_plain(conn->fd, &recs[taken], 1u, &sent);
        } else {
            bool gso = !duct_has(duct_conn_state(conn), fl_conn_gso_off);
            rc = s_rec_send_grouped(conn->fd, &recs[taken], n - taken, &sent, tally, &gso);
            if (!gso)
                duct_conn_state_set(conn, fl_conn_gso_off);
        }
        for (unsigned i = taken; i < taken + sent; ++i)
            *out_sent += duct_x_dgram_len_rec(&recs[i]);
        taken += sent;
        if (rc != rc_drop)
            break;
        /* The head record is one the path will never carry: it counts as
         * taken, the rest of the run sends on behind it, and the train's
         * refusal is reported once below. */
        *out_sent += duct_x_dgram_len_rec(&recs[taken]);
        ++taken;
        verdict = rc_drop;
    }
    if (verdict == rc_drop)
        s_frame_refused(conn);
    if (taken == n)
        return rc_ok;
#if DUCT_RUNTIME_STATS
    duct_worker_rtstat_fast_miss(false);
#endif
    return rc == rc_ok ? rc_again : rc;
}

bool duct_io_stream_send_fast(duct_conn_t *conn, const duct_view_u8 *bufs,
                              unsigned n, size_t *out_written)
{
    if (duct_olb_tx_write_armed(duct_conn_tx_olb(conn))) {
#if DUCT_RUNTIME_STATS
        duct_worker_rtstat_fast_miss(true);
#endif
        *out_written = 0u;
        return false;
    }
    /* conn->fd is provably valid here: the calling worker is still
     * dispatching this conn's own commit. */
    assert(conn->fd != duct_sock_bad);
    size_t total = 0u;
    for (unsigned i = 0u; i < n; ++i)
        total += bufs[i].size;
    /* Under the platform's cap only the cap goes, with its flags, and the rest
     * is the caller's to publish for io, the answer a short write gets. A TCP
     * conn alone reads the cap, so a packet-fd leg's direct write here loads
     * nothing of its TX ring. */
    int flags = 0;
    size_t cap = 0u;
    if (conn->xport_type == x_tcp) {
        cap = duct_x_sock_tx_cap(duct_x_sock_tx_of(duct_conn_tx_olb(conn)), &flags);
#if DUCT_RUNTIME_STATS
        duct_worker_rtstat_tcp_write(cap, total);
#endif
    }
    size_t offered = total;
    duct_result_t rc;
    if (cap && total > cap) {
        duct_view_u8 cut[n];
        unsigned m = 0u;
        for (size_t left = cap; m < n && left; ++m) {
            cut[m] = (duct_view_u8){ .data = bufs[m].data, .size = duct_min(bufs[m].size, left) };
            left -= cut[m].size;
        }
        offered = cap;
        rc = duct_xwritev(conn->fd, conn->xport_type, cut, m, out_written, flags);
    } else
        rc = duct_xwritev(conn->fd, conn->xport_type, bufs, n, out_written, flags);
    /* Every byte the socket took counts toward the opening's packets, a short
     * write's too. */
    if (conn->xport_type == x_tcp)
        duct_x_sock_tx_sent(duct_x_sock_tx_of(duct_conn_tx_olb(conn)), *out_written);
    bool took = rc == rc_ok && *out_written == offered;
#if DUCT_RUNTIME_STATS
    if (!took)
        duct_worker_rtstat_fast_miss(false);
#endif
    return took && offered == total;
}

/** @brief Walk one outbox lane of a listener whose socket is closed.
 *  s_dgram_tx_send answers a closed socket as sent, so every entry commits
 *  unsent and the lane drains clean. */
static bool s_dgram_tx_lane_drain_single(duct_vmq_lane_t *ln, duct_listener_t *listener,
                                         size_t *out_peeked)
{
    auto pos = duct_vmq_drain_begin(ln);
    duct_vmq_hdr_t *hdr;
    size_t sent = 0u;
    bool clean = true;
    while ((hdr = duct_vmq_drain_peek(ln, &pos)) != nullptr) {
        ++*out_peeked;
        if (!s_dgram_tx_send(hdr, listener)) {
            clean = false;
            break;
        }
        pos.head += pos.step;
        ++sent;
    }
    if (sent)
        duct_vmq_commit_head(ln, pos.gen, pos.head);
    return clean;
}

/** @brief Send one outbox lane's snapshot in stack-held chunks.
 *  A chunk is @ref duct_x_gso_segs_max entries: it bounds the stack arrays Linux
 *  @c duct_xsend_peers sizes by its count, and still holds the longest group one
 *  segmented write takes. The lane head commits once, past the last entry
 *  sent; a chunk sent short or answered @c rc_again stops the lane with the
 *  rest queued. Every entry this path addresses carries the §2.4 descriptor
 *  form — a proactive backend owns a staged entry's send — and a sent
 *  entry's payload pin drops right after the send: the bytes have left for
 *  the kernel, the reference has nothing left to hold.
 *  @return true once the snapshot drained whole.
 */
void duct_io_dgram_tx_settle(uint64_t h_word, uint32_t done_d)
{
    duct_do_if(!h_word, return);
    duct_conn_handle_t h = { .word = h_word };
    auto c = duct_conn_by_handle(h);
    duct_do_if(!c, return);
    duct_do_if(duct_conn_pin(c, h.gen) != rc_ok, return);
    auto s = duct_session_by_conn(c);
    uint8_t prev = s ? duct_atomic_exchange(&s->dgram_tx_inflight, (uint8_t)dgram_tx_idle, acq_rel)
                     : (uint8_t)dgram_tx_idle;
    if (c->worker_id != conn_worker_none) {
        if (done_d) {
            duct_atomic_fetch(add, &duct_conn_tx_done(c)->seq, done_d, release);
            duct_worker_done_arm(c->worker_id, duct_conn_idx_get(c));
        }
        if (done_d || prev == (uint8_t)dgram_tx_wait)
            duct_worker_wake_id(c->worker_id);
    }
    duct_conn_unpin(c);
}

static bool s_dgram_tx_lane_drain_batch(duct_vmq_lane_t *ln, duct_listener_t *listener,
                                        size_t *out_peeked)
{
    auto pos = duct_vmq_drain_begin(ln);
    size_t head = pos.head;
    unsigned offered = 0u,
             resolved = 0u;
    duct_x_gso_tally_t tally = {};
    bool clean = true;
    for (;;) {
        duct_dgram_out_t outs[duct_x_gso_segs_max];
        duct_span_t spans[duct_x_gso_segs_max];
        uint64_t handles[duct_x_gso_segs_max];
        size_t heads[duct_x_gso_segs_max];
        unsigned n = 0u;
        duct_vmq_hdr_t *hdr;
        while (n < duct_x_gso_segs_max && (hdr = duct_vmq_drain_peek(ln, &pos)) != nullptr) {
            auto entry = (duct_dgram_tx_entry_t *)&hdr->payload[0];
            duct_view_u8 h;
            s_dgram_tx_desc_parts(entry, &h, &spans[n]);
            handles[n] = entry->handle;
            outs[n] = (duct_dgram_out_t){
                .peer = entry->peer,
                .local = entry->local,
                .hdr = h,
                .body = duct_span_body(&spans[n]),
            };
            pos.head += pos.step;
            heads[n++] = pos.head;
        }
        if (!n)
            break;
        *out_peeked += n;
        offered += n;
        bool gso = !duct_atomic_load(&listener->dgram_tx_gso_off, relaxed);
        unsigned sent = 0u;
        auto rc = s_peer_send_grouped(listener->listen_fd, outs, n, &sent, &tally, &gso);
        if (!gso)
            duct_atomic_store(&listener->dgram_tx_gso_off, 1u, relaxed);
        resolved += sent;
        if (sent) {
            for (unsigned i = 0u; i < sent; ++i)
                s_dgram_tx_span_settle(&spans[i], handles[i]);
            head = heads[sent - 1u];
        }
        if (rc != rc_ok || sent < n) {
            clean = false;
            break;
        }
    }
    if (offered) {
        duct_rtstat_obj_inc(s_io_this, rtstats.dgram_tx_batch_calls, 1);
        duct_rtstat_obj_inc(s_io_this, rtstats.dgram_tx_batch_msgs, offered);
        duct_rtstat_obj_max(s_io_this, rtstats.dgram_tx_batch_max, (uint64_t)offered);
    }
    duct_rtstat_obj_inc(s_io_this, rtstats.dgram_tx_lane_sent, resolved);
    s_rtstat_gso(tally);
    if (resolved)
        duct_vmq_commit_head(ln, pos.gen, head);
    return clean;
}

/** @brief Drain every worker lane of @p listener's dgram_tx_outbox.
 *  An open socket drains through s_dgram_tx_lane_drain_batch, a closed one
 *  through s_dgram_tx_lane_drain_single.
 *
 *  @return true once every lane drained clean this pass;
 *          false if any lane stopped early and still has work queued.
 *  @param out_peeked incremented by the number of lane entries actually
 *         looked at this call, across every lane. 0 on return means the
 *         call was a pure no-op, with no syscall issued anywhere.
 */
static bool s_dgram_tx_outbox_drain(duct_listener_t *listener, size_t *out_peeked)
{
    auto outbox = (duct_vmq_mpsc_t *)listener->dgram_tx_outbox;
    duct_do_if(!outbox, return true);
    bool all_drained = true;
    bool open = listener->listen_fd != duct_sock_bad;
    for (unsigned i = 0u; i < outbox->n_lanes; ++i) {
        auto ln = duct_mpsc_lane(outbox, i);
        bool lane_drained = open ? s_dgram_tx_lane_drain_batch(&ln, listener, out_peeked)
                                 : s_dgram_tx_lane_drain_single(&ln, listener, out_peeked);
        if (!lane_drained)
            all_drained = false;
        /* Claims and clears worker wait_latch armed on failed reservations;
         * wakes the worker by ID on success. */
        if (duct_vmq_ack_waiter(ln.ctrl))
            duct_worker_wake_id(i);
    }
    return all_drained;
}

void duct_io_dgram_send_drain(duct_listener_t *listener, duct_dgram_send_fn send, void *arg,
                              unsigned max_batch)
{
    auto outbox = (duct_vmq_mpsc_t *)listener->dgram_tx_outbox;
    unsigned cap = max_batch ? (unsigned)duct_min((size_t)max_batch, duct_x_gso_segs_max) : 1u;
    const duct_dgram_tx_entry_t *entries[duct_x_gso_segs_max];
    size_t next_heads[duct_x_gso_segs_max];
    bool full = false;
    for (unsigned k = 0u; k < outbox->n_lanes; ++k) {
        unsigned i = (listener->tx_lane + k) % outbox->n_lanes;
        auto ln = duct_mpsc_lane(outbox, i);
        auto pos = duct_vmq_drain_begin(&ln);
        size_t commit_head = pos.head;
        bool any = false;
        while (!full) {
            unsigned n = 0u;
            auto scan = pos;
            duct_vmq_hdr_t *hdr;
            while (n < cap && (hdr = duct_vmq_drain_peek(&ln, &scan)) != nullptr) {
                scan.head += scan.step;
                entries[n] = (const duct_dgram_tx_entry_t *)&hdr->payload[0];
                next_heads[n] = scan.head;
                ++n;
            }
            if (!n)
                break;
            unsigned took = send(arg, entries, n);
            if (!took) {
                full = true;
                break;
            }
            assert(took <= n);
            commit_head = next_heads[took - 1u];
            pos.head = commit_head;
            any = true;
        }
        if (any)
            duct_vmq_commit_head(&ln, pos.gen, commit_head);
        if (duct_vmq_ack_waiter(ln.ctrl))
            duct_worker_wake_id(i);
    }
    listener->tx_lane = (listener->tx_lane + 1u) % outbox->n_lanes;
}

/* Arms write interest only while a lane is EAGAIN-blocked and
 * disarms the instant it clears: a level-triggered backend left armed spins
 * on an always-writable UDP socket whatever is queued. A proactive backend
 * owns dgram TX through its own kick path and returns early below, which is
 * why that early return answers rc_ok with nothing measured. */
bool duct_io_on_dgram_tx_writable(duct_listener_t *listener)
{
    if (duct_events_dgram_tx_kick(s_io_this->trunk.events, listener) == rc_ok)
        return true;
    size_t peeked = 0u;
    bool want_armed = !s_dgram_tx_outbox_drain(listener, &peeked);
    if (want_armed != duct_has(listener->flags, fl_listener_tx_write_armed)) {
        duct_events_dgram_tx_interest(s_io_this->trunk.events, listener, want_armed);
        listener->flags = want_armed
            ? duct_or(listener->flags, fl_listener_tx_write_armed)
            : duct_and(listener->flags, duct_not(fl_listener_tx_write_armed));
    }
    return peeked > 0u;
}

/** @brief Worker to io wake for one listener's dgram_tx_outbox: drains
 *  every worker lane and sends. @c m is @p listener's own embedded
 *  dgram_tx_kick, never heap-owned — nothing to free on return.
 */
static duct_exec_rc_t s_msg_exec_dgram_tx_kick(void *self)
{
    auto m = (duct_msg_dgram_tx_kick *)self;
    /* The same Dekker gap as a plain wake-latch clear: a release store
     * alone lets this sit in the store buffer past the outbox drain
     * below, so a worker's post-dgram-tx exchange can still observe the
     * pre-clear 1 and skip re-posting, a lost kick. */
    duct_atomic_store(&m->listener->wake_latch, 0u, release);
    atomic_thread_fence(memory_order_seq_cst);
    duct_rtstat_obj_inc(s_io_this, rtstats.dgram_tx_real_kick, 1);
    if (!duct_io_on_dgram_tx_writable(m->listener))
        duct_rtstat_obj_inc(s_io_this, rtstats.dgram_tx_real_kick_idle, 1);
    return exec_done;
}

void duct_io_dgram_tx_kick_init(duct_listener_t *listener)
{
    listener->dgram_tx_kick.msg = duct_msg_init_embedded(s_msg_exec_dgram_tx_kick);
    listener->dgram_tx_kick.listener = listener;
}

void duct_io_post_dgram_tx(duct_listener_t *listener)
{
    /* acq_rel: the acquire pairs with the kick exec's release clear, so the io
     * thread's reverse pass over this node's next pointer is over before the
     * push below reuses the node. */
    if (duct_atomic_exchange(&listener->wake_latch, 1u, acq_rel) != 0u)
        return;
    s_msg_post(listener->io_id, &listener->dgram_tx_kick);
}

/** @brief Shared builder for every connect-request poster: @p target
 *  nullptr means the DNS-failure variant, where dns_err carries the
 *  failure and the target is left zeroed and unused.
 */
static duct_socket_prepare_fn s_socket_prepare;
static void *s_socket_ctx;

static duct_sock_t s_hop_fd_spare(int family, uint32_t egress_if)
{
    duct_sock_t fd = duct_xsocket(family, x_udp_peer, egress_if, nullptr);
    if (fd != duct_sock_bad && s_socket_prepare
        && !s_socket_prepare(s_socket_ctx, fd, family)) {
        duct_sock_close(fd);
        fd = duct_sock_bad;
    }
    return fd;
}

duct_result_t
duct_io_dgram_hop_start(duct_conn_t *conn, duct_conn_handle_t handle,
                        const duct_peer_t *peer, uint32_t egress_if)
{
    *duct_conn_hop_peer(conn) = *peer;
    duct_conn_state_set(conn, fl_conn_hopping);
    auto m = duct_msg_new_kind(dgram_hop, s_msg_exec_dgram_hop);
    if (!m) {
        duct_conn_state_clear(conn, fl_conn_hopping);
        return rc_no_memory;
    }
    m->conn = handle;
    m->peer = *peer;
    m->egress_if = egress_if;
    s_msg_post(conn->io_id, m);
    return rc_ok;
}

static bool s_msg_post_connect(unsigned io_id, const duct_dial_target_t *target,
                                  duct_conn_intent_t seed, uint32_t connect_timeout_ms,
                                  duct_result_t dns_err, duct_sock_t fd)
{
    if (io_id >= s_imod.n_io)
        return false;
    auto m = duct_msg_new_kind(io_connect, s_msg_exec_connect);
    if (!m)
        return false;
    if (target)
        m->target = *target;
    m->connect_timeout_ms = connect_timeout_ms;
    m->dns_err = dns_err;
    m->fd = fd;
    m->seed = seed;
    s_msg_post(io_id, m);
    return true;
}

bool duct_io_post_connect(unsigned io_id, const duct_peer_t *peer, const duct_conn_intent_t *seed,
                          uint32_t connect_timeout_ms)
{
    duct_sock_t fd = duct_xsocket(peer->family, seed->xport, seed->egress_if, s_dial_cc(seed));
    if (fd != duct_sock_bad && s_socket_prepare && !s_socket_prepare(s_socket_ctx, fd, peer->family)) {
        duct_sock_close(fd);
        fd = duct_sock_bad;
    }
    if (fd == duct_sock_bad)
        return duct_io_post_connect_failed(io_id, seed, rc_fatal);
    if (!s_msg_post_connect(io_id, &(duct_dial_target_t){ .peer = *peer }, *seed,
                            connect_timeout_ms, rc_ok, fd)) {
        duct_sock_close(fd);
        return false;
    }
    return true;
}

bool duct_io_post_connect_local(unsigned io_id, const char *path, const duct_conn_intent_t *seed,
                                uint32_t connect_timeout_ms)
{
    duct_sock_t fd = duct_xsocket(AF_UNIX, x_local, 0u, nullptr);
    if (fd == duct_sock_bad)
        return duct_io_post_connect_failed(io_id, seed, rc_fatal);
    duct_dial_target_t target = {};
    memcpy(target.path, path, strlen(path) + 1u);
    if (!s_msg_post_connect(io_id, &target, *seed, connect_timeout_ms, rc_ok, fd)) {
        duct_sock_close(fd);
        return false;
    }
    return true;
}

bool duct_io_post_connect_failed(unsigned io_id, const duct_conn_intent_t *seed, duct_result_t err)
{
    return s_msg_post_connect(io_id, nullptr, *seed, 0u, err, duct_sock_bad);
}

/** @brief Worker to io attach-inter request: creates the conn on
 *  @p io_id, then joins it to the session already attached on the
 *  worker. proto is the worker's own s->proto, read on the worker, the
 *  same thread as the session, not re-derived here from a cross-thread
 *  session read.
 */
duct_msg_chain_decl(duct_msg_attach_inter,
    duct_handle_t      tok;
    duct_conn_id_t     conn_id;
    const duct_proto_t *proto;
);

static duct_exec_rc_t s_msg_exec_attach_inter(void *self)
{
    auto m = (duct_msg_attach_inter *)self;
    s_attach_inter(&s_io_this->route, DUCT_CAST(duct_session_handle_t, word, &m->tok), m->conn_id, m->proto);
    return duct_msg_done(m);
}

bool duct_io_post_attach_inter(unsigned io_id, const duct_session_handle_t *tok,
                               duct_conn_id_t conn_id, const duct_proto_t *proto)
{
    if (io_id >= s_imod.n_io)
        return false;
    auto m = duct_msg_new(duct_msg_attach_inter, s_msg_exec_attach_inter, nullptr);
    if (!m)
        return false;
    m->tok = tok->word;
    m->conn_id = conn_id;
    m->proto = proto;
    s_msg_post(io_id, m);
    return true;
}

/** @brief Worker to io attach-fd request: registers m->fd, already open
 *  and caller-owned until this point, on @p io_id, then joins it to the
 *  session already attached on the worker. Same shape as the
 *  attach-inter request, minus the inter-lane creation.
 */
duct_msg_chain_decl(duct_msg_attach_device,
    duct_handle_t      tok;
    duct_conn_id_t     conn_id;
    duct_device_ops_t  ops;
    const duct_proto_t *proto;
);

static duct_exec_rc_t s_msg_exec_attach_device(void *self)
{
    auto m = (duct_msg_attach_device *)self;
    s_attach_device(&s_io_this->route, DUCT_CAST(duct_session_handle_t, word, &m->tok),
                    m->conn_id, &m->ops, m->proto);
    return duct_msg_done(m);
}

bool duct_io_post_attach_device(unsigned io_id, const duct_session_handle_t *tok,
                                duct_conn_id_t conn_id,
                                const duct_device_ops_t *ops,
                                const duct_proto_t *proto)
{
    duct_do_if(io_id >= s_imod.n_io, ops->release(ops->ctx); return false);
    auto m = duct_msg_new_kind(attach_device, s_msg_exec_attach_device);
    duct_do_if(!m, ops->release(ops->ctx); return false);
    m->tok = tok->word;
    m->conn_id = conn_id;
    m->ops = *ops;
    m->proto = proto;
    s_msg_post(io_id, m);
    return true;
}

duct_msg_chain_decl(duct_msg_attach_fd,
    duct_handle_t      tok;
    duct_conn_id_t     conn_id;
    duct_xport_t       xport;
    duct_sock_t        fd;
    const duct_proto_t *proto;
    const duct_wire_t  *leg_wire;
);

static duct_exec_rc_t s_msg_exec_attach_fd(void *self)
{
    auto m = (duct_msg_attach_fd *)self;
    s_attach_fd(DUCT_CAST(duct_session_handle_t, word, &m->tok), m->conn_id, m->fd, m->xport,
                m->proto, m->leg_wire);
    return duct_msg_done(m);
}

bool duct_io_post_attach_fd(unsigned io_id, const duct_session_handle_t *tok,
                            duct_conn_id_t conn_id, duct_sock_t fd,
                            duct_xport_t xport, const duct_proto_t *proto,
                            const duct_wire_t *leg_wire)
{
    if (io_id >= s_imod.n_io) {
        duct_sock_close(fd);
        return false;
    }
    auto m = duct_msg_new_kind(attach_fd, s_msg_exec_attach_fd);
    if (!m) {
        duct_sock_close(fd);
        return false;
    }
    m->tok = tok->word;
    m->conn_id = conn_id;
    m->fd = fd;
    m->xport = xport;
    m->proto = proto;
    m->leg_wire = leg_wire;
    s_msg_post(io_id, m);
    return true;
}

duct_msg_chain_decl(duct_msg_open_packet_fd,
    duct_sock_t   fd;
    duct_proto_t *proto;
    void         *user_ctx;
);

static duct_exec_rc_t s_msg_exec_open_packet_fd(void *self)
{
    auto m = (duct_msg_open_packet_fd *)self;
    s_open_packet_fd(s_io_this, m->fd, m->proto, m->user_ctx);
    return duct_msg_done(m);
}

bool duct_io_post_open_packet_fd(unsigned io_id, duct_sock_t fd, duct_proto_t *proto, void *user_ctx)
{
    auto m = duct_msg_new_kind(open_packet_fd, s_msg_exec_open_packet_fd);
    duct_do_if(!m, duct_sock_close(fd); return false);
    m->fd = fd;
    m->proto = proto;
    m->user_ctx = user_ctx;
    s_msg_post(io_id, m);
    return true;
}

/** @brief Host to io listener revocation: unlinks fd's node from this
 *  thread's own list, deregisters, then either closes the socket and
 *  frees the node right away, when there are no outstanding
 *  pre_conn_refs, or defers both to the last reference's release — a
 *  worker committing a response for an x_udp_shared conn may still be
 *  reserving into this listener's own dgram_tx_outbox lane. A path
 *  listener unlinks its file and closes its socket at once, whatever
 *  is outstanding, and defers the free alone. Signals sync either way.
 */
duct_msg_chain_decl(duct_msg_listener_close,
    duct_sock_t                  fd;
    uint64_t                     gen;
    duct_listener_sync_t        *sync;
);

duct_msg_chain_decl(duct_msg_listener_protos,
    duct_sock_t                  fd;
    uint64_t                     gen;
    duct_protos_box_t           *box;
    duct_listener_sync_t        *sync;
);

static duct_listener_t *
s_listener_find(duct_io_t *t, duct_sock_t fd, uint64_t gen, duct_listener_t **out_prev)
{
    duct_listener_t *prev = nullptr, *l = t->listeners;
    while (l && (l->listen_fd != fd || l->gen != gen)) {
        prev = l;
        l = l->next;
    }
    if (out_prev)
        *out_prev = prev;
    return l;
}

static void s_retire_drain(duct_listener_t *l)
{
    if (!l || !l->box)
        return;
    while (l->box->retired_next) {
        auto b = l->box->retired_next;
        if (b->inflight != 0u)
            break;
        l->box->retired_next = b->retired_next;
        if (b->retire_sync)
            duct_listener_sync_signal(b->retire_sync, true);
        duct_del(b);
    }
}

static void s_retire_append(duct_protos_box_t *head, duct_protos_box_t *old)
{
    auto tail = head;
    while (tail->retired_next)
        tail = tail->retired_next;
    tail->retired_next = old;
}

static duct_exec_rc_t s_msg_exec_listener_close(void *self)
{
    auto m = (duct_msg_listener_close *)self;
    duct_listener_t *prev = nullptr;
    auto l = s_listener_find(s_io_this, m->fd, m->gen, &prev);
    if (l) {
        if (prev)
            prev->next = l->next;
        else
            s_io_this->listeners = l->next;
        duct_events_unwatch(s_io_this->trunk.events, l->listen_fd, nullptr);
        /* Unconditional on every platform: the callee itself decides
         * per-xport, per-platform, which conns actually need it. */
        duct_io_listener_dgram_peers_close_all(l);
        /* A held node is the arg of its pace timer, which must not outlive it. */
        s_listener_pace_end(s_io_this, l);
        /* A node parked for want of a descriptor leaves the count with the list. */
        if (duct_has(l->flags, fl_listener_rx_parked) && !l->rx_slots)
            duct_atomic_fetch(sub, &s_imod.accept_parked, 1u, relaxed);
        if (l->pre_conn_refs == 0u)
            duct_listener_destroy(l); /* closes listen_fd itself */
        else {
            l->flags = duct_or(l->flags, fl_listener_closing);
            if (l->xport_type == x_local)
                duct_local_listener_retire(l);
        }
    }
    duct_listener_sync_signal(m->sync, l != nullptr);
    return duct_msg_done(m);
}

bool duct_io_post_listener_close(unsigned io_id, duct_sock_t fd, uint64_t gen,
                                 duct_listener_sync_t *sync)
{
    if (io_id >= s_imod.n_io)
        return false;
    auto m = duct_msg_new_kind(listener_close, s_msg_exec_listener_close);
    if (!m)
        return false;
    m->fd = fd;
    m->gen = gen;
    m->sync = duct_share(sync);
    s_msg_post(io_id, m);
    return true;
}

static duct_exec_rc_t s_msg_exec_listener_protos(void *self)
{
    auto m = (duct_msg_listener_protos *)self;
    auto l = s_listener_find(s_io_this, m->fd, m->gen, nullptr);
    bool ok = l && duct_listener_box_fits_xport(l->xport_type, m->box);
    if (ok && l->xport_type == x_udp)
        ok = duct_listener_protos_has_shared(m->box->protos, m->box->n)
          == (l->dgram_tx_outbox != nullptr);
    if (!ok) {
        duct_del(m->box);
        duct_listener_sync_signal(m->sync, false);
        return duct_msg_done(m);
    }
    auto old = l->box;
    m->box->retired_next = old ? old->retired_next : nullptr;
    l->box = m->box;
    if (old) {
        old->retired_next = nullptr;
        old->retire_sync = m->sync;
        s_retire_append(l->box, old);
        s_retire_drain(l);
    } else {
        duct_listener_sync_signal(m->sync, true);
    }
    return duct_msg_done(m);
}

bool duct_io_post_listener_protos(unsigned io_id, duct_sock_t fd, uint64_t gen,
                                  duct_protos_box_t *box, duct_listener_sync_t *sync)
{
    if (io_id >= s_imod.n_io)
        return false;
    auto m = duct_msg_new_kind(listener_protos, s_msg_exec_listener_protos);
    if (!m)
        return false;
    m->fd = fd;
    m->gen = gen;
    m->box = box;
    m->sync = duct_share(sync);
    s_msg_post(io_id, m);
    return true;
}

bool duct_io_is_self(void)
{
    return s_io_this != nullptr;
}

/** @brief Host to io listener registration, the sole registration path
 *  a listener bind takes: registers on this thread, links the node
 *  into this thread's own list on success or frees it on failure, then
 *  signals sync.
 */
duct_msg_chain_decl(duct_msg_listener_register,
    duct_listener_t             *listener;
    duct_listener_sync_t        *sync;
);

static duct_exec_rc_t s_msg_exec_listener_register(void *self)
{
    auto m = (duct_msg_listener_register *)self;
    auto listener = m->listener;
    if (s_listener_register(s_io_this, listener)) {
        listener->next = s_io_this->listeners;
        s_io_this->listeners = listener;
        duct_listener_sync_signal(m->sync, true);
    } else {
        s_io_abandon_listener_register(m);
    }
    return duct_msg_done(m);
}

bool duct_io_post_listener_register(duct_listener_t *listener, duct_listener_sync_t *sync)
{
    if (listener->io_id >= s_imod.n_io)
        return false;
    auto m = duct_msg_new_kind(listener_register, s_msg_exec_listener_register);
    if (!m)
        return false;
    m->listener = listener;
    m->sync = duct_share(sync);
    s_msg_post(listener->io_id, m);
    return true;
}

void duct_io_on_wake(void)
{
    auto t = s_io_this;
    auto head = duct_msg_reverse(duct_msg_stack_detach(&t->trunk.stack));
    for (auto n = head; n; ) {
        auto next = duct_msg_next(n);
        duct_discard n->exec_fn(n);
        n = next;
    }
    if (t->frame_rx.retry_q.head)
        duct_frame_rx_retry_drain(&t->route, &t->frame_rx);
}

static_assert(sizeof(duct_msg_inter_batch_t)
              + (size_t)duct_device_rx_batch * sizeof(duct_msg_inter_pkt_t) < inter_lane_cap,
              "a descriptor-only device batch must always fit its lane");

/** @brief Packets a leg driving @p ops may hold lent at once.
 *  @c duct_device_hold_cap for a device that answers @c release_read, none for one that does not.
 *  It bounds the lending gate of @ref s_device_drive, which the conn block's
 *  fixed @c held region sizes.
 */
static unsigned s_device_hold_cap(const duct_device_ops_t *ops)
{
    return ops->release_read ? duct_device_hold_cap : 0u;
}

/** @brief The io thread's one device rx pool, made on the first spanning
 *  device it carries.
 *  Every leg of the thread reads into it: a leg reads only on a lane
 *  @c duct_vmq_room reports whole, which has handed every earlier slot of its
 *  own back, so a compliant reader never finds a shared pool dry. A slot
 *  serves one read of @c duct_device_rx_batch buffers of
 *  @c duct_device_rx_span_max bytes, grown by the slot and trimmed by the
 *  tick's sweep.
 *  @return the pool, @c nullptr when its range cannot be made.
 */
static duct_x_slot_pool_t *s_device_rx_pool(duct_io_t *t)
{
    if (t->device_rx_live)
        return &t->device_rx;
    bool ok = duct_x_slot_pool_init(
                  &t->device_rx, duct_device_hold_cap,
                  duct_x_slot_span_bytes(0u, duct_dgram_record_hdr_size,
                                         (uint32_t)duct_device_rx_span_max * duct_device_rx_batch),
                  0u, duct_dgram_record_hdr_size, 1u, (duct_x_slot_hooks_t){});
    duct_x_slot_pool_engage(&t->device_rx);
    duct_do_if(!ok, duct_x_slot_pool_free(&t->device_rx); return nullptr);
    t->device_rx.reader = t->route.thread_id;
    t->device_rx_live = true;
    return &t->device_rx;
}

/** @brief Find the device leg of @p t holding @p handle, @c nullptr when none does. */
static duct_device_leg_t *s_device_find(const duct_io_t *t, const void *handle)
{
    auto leg = t->devices;
    while (leg && leg->ops.wait_handle != handle)
        leg = leg->next;
    return leg;
}

/** @brief Put @p conn's device leg at the head of @p t's device list. */
static void s_device_link(duct_io_t *t, duct_conn_t *conn)
{
    auto leg = duct_conn_device_leg(conn);
    leg->next = t->devices;
    if (t->devices)
        t->devices->prev = leg;
    t->devices = leg;
}

/** @brief Take @p conn's device leg off @p t's device list. */
static void s_device_unlink(duct_io_t *t, duct_conn_t *conn)
{
    auto leg = duct_conn_device_leg(conn);
    if (leg->prev)
        leg->prev->next = leg->next;
    else
        t->devices = leg->next;
    if (leg->next)
        leg->next->prev = leg->prev;
    leg->prev = leg->next = nullptr;
}

/** @brief Hand every held packet back to @p leg's device. */
static void s_device_holds_release(duct_device_leg_t *leg)
{
    for (unsigned i = 0u; i < leg->n_held; ++i)
        leg->ops.release_read(leg->ops.ctx, leg->held[i]);
    leg->n_held = 0u;
}

void duct_io_device_teardown(duct_conn_t *conn)
{
    auto link = duct_conn_device_ops(conn);
    duct_do_if(conn->xport_type != x_inter || !link, return);
    s_device_holds_release(duct_conn_device_leg(conn));
}

/** @brief Copy @p n packets from @p bufs onto @p conn's inter lane and arm
 *  its worker.
 *  The io thread that owns @p conn runs this, so it needs none of the
 *  §5 word pin @ref duct_io_inter_batch takes for a host caller: the io
 *  owner's own @c refs unit holds the slot for the length of this push.
 *
 *  Places the longest fitting prefix of @p bufs onto the lane.
 *
 *  @retval rc_ok          all @p n placed, with room left for another batch
 *                         that size.
 *  @retval rc_again       all @p n placed, and the next one no longer fits.
 *  @retval rc_defer       a tail was dropped, nothing fit, or fence units
 *                         hold the lane's bytes and the wrap is refused.
 *  @retval rc_invalid_arg the first packet outgrows a whole empty lane — a
 *                         permanent drop, never backpressure: latching on it
 *                         wedges the device for good.
 */
static duct_result_t
s_device_push(duct_conn_t *conn, const duct_view_u8 *bufs, unsigned n)
{
    assert(n);
    auto ln = duct_mpsc_lane(duct_conn_lane(conn), 0u);
    size_t room = duct_vmq_room(&ln);

    size_t need = sizeof(duct_msg_inter_batch_t);
    unsigned fit = 0u;
    for (unsigned i = 0u; i < n; ++i) {
        if (bufs[i].size > ln.capacity)
            break;
        size_t next = need + sizeof(duct_msg_inter_pkt_t) + bufs[i].size;
        if (vmq_msg_aligned(next) > room)
            break;
        need = next;
        fit = i + 1u;
    }
    if (!fit)
        return vmq_msg_aligned(sizeof(duct_msg_inter_batch_t)
                               + sizeof(duct_msg_inter_pkt_t) + bufs[0].size)
             > ln.capacity ? rc_invalid_arg : rc_defer;

    duct_vmq_reserve_pos_t pos;
    auto stage = (duct_msg_inter_batch_t *)
        duct_vmq_reserve(&ln, inter_msg_batch, 0u, need, &pos,
                         &(duct_vmq_push_rc_t){});
    duct_do_if(!stage, return rc_defer);

    auto h = duct_conn_handle_get(conn);
    stage->conn = h.word;
    stage->n = fit;
    stage->peer = (duct_peer_t){};
    stage->rx_pool = nullptr;
    stage->pkts_off = (uint32_t)sizeof(duct_msg_inter_batch_t);
    stage->holds_off = 0u;
    auto pkts = duct_msg_inter_pkts(stage);
    size_t cursor = sizeof(duct_msg_inter_batch_t)
                  + (size_t)fit * sizeof(duct_msg_inter_pkt_t);
    for (unsigned i = 0u; i < fit; ++i) {
        pkts[i] = (duct_msg_inter_pkt_t){
            .offset = (uint32_t)cursor,
            .len = (uint32_t)bufs[i].size,
            .stream_id = duct_stream_id_default,
        };
        if (bufs[i].size)
            memcpy((char *)stage + cursor, bufs[i].data, bufs[i].size);
        cursor += bufs[i].size;
    }
    duct_vmq_publish(&ln, &pos);
    duct_conn_lane_staged(conn, pos.aligned);
    duct_worker_inter_arm(conn->worker_id, duct_conn_idx_get(conn));
    duct_vmq_notify(ln.ctrl);
    if (fit < n)
        return rc_defer;
    return ln.capacity - (pos.off + pos.aligned) >= pos.aligned ? rc_ok : rc_again;
}

/** @brief Offer @p slot's payload area to one device read, cut into
 *  @c duct_device_rx_batch buffers of @p span bytes.
 *
 *  Carves slot payload into descriptor spans. For @c treiber_empty,
 *  buffers are initialized to empty.
 */
static void s_device_carve(const duct_x_slot_pool_t *pool, uint32_t slot, size_t span,
                           duct_view_u8 *bufs)
{
    if (slot == treiber_empty) {
        for (unsigned i = 0u; i < duct_device_rx_batch; ++i)
            bufs[i] = (duct_view_u8){};
        return;
    }
    auto base = duct_x_slot_payload(pool, slot);
    for (unsigned i = 0u; i < duct_device_rx_batch; ++i)
        bufs[i] = (duct_view_u8){ .data = base + i * span, .size = span };
}

static_assert(duct_device_rx_batch <= 32u,
              "one buffer per bit of the mask s_device_split fills");

/** @brief Sort the @p n buffers a device returned into the two kinds a
 *  descriptor batch can address.
 *
 *  @param out_slot_mask  Bit @c i set when @p bufs[i] and its whole span lie
 *                        inside @p slot, so an offset reaches it.
 *  @param out_lent       Buffers outside @p pool altogether, which the batch
 *                        carries as pointers into the device's own memory.
 *  @return false when some buffer is neither: a span running past the slot's
 *          end, a null pointer, or pool bytes belonging to another slot.
 *          Lending any of those hands engine memory to @c ops.release_read,
 *          and a null one collides with the hold array's own "resolve by
 *          offset" entry, so the batch is copied instead. @c treiber_empty
 *          offered no slot and puts every buffer in the second kind.
 *  @note The mask is filled as far as the refusal, which leaves every bit it
 *        does set true.
 */
static bool s_device_split(const duct_x_slot_pool_t *pool, uint32_t slot,
                           const duct_view_u8 *bufs, unsigned n,
                           uint32_t *out_slot_mask, unsigned *out_lent)
{
    *out_slot_mask = 0u;
    *out_lent = 0u;
    auto base = slot == treiber_empty
              ? nullptr : (const char *)duct_x_slot_data(pool, slot);
    for (unsigned i = 0u; i < n; ++i) {
        auto p = (const char *)bufs[i].data;
        duct_do_if(!p, return false);
        if (base && duct_x_slot_holds(pool, slot, p)) {
            size_t off = (size_t)(p - base);
            duct_do_if(bufs[i].size > pool->slot_bytes - off, return false);
            *out_slot_mask |= 1u << i;
            continue;
        }
        bool ours = duct_x_slot_pool_owns(pool, p);
        duct_do_if(ours, return false);
        ++*out_lent;
    }
    return true;
}

/** @brief Publish @p n device packets onto @p conn's inter lane as
 *  descriptors, whole or not at all.
 *
 *  Each packet is addressed the way @ref s_device_split classified it: a bit
 *  of @p slot_mask means an offset into @p slot, the @p lent others a pointer
 *  in the hold array behind the descriptors, where a null entry marks the
 *  ones addressed by offset. Both kinds live in one message, so a batch
 *  answered from both memories needs no copy. A message carries descriptors
 *  alone, so its size is independent of what the packets hold.
 *
 *  Ownership divides on the publish. @p slot passes to the batch whenever any
 *  packet resolves through it, and the worker's batch handler returns it;
 *  every other exit leaves the slot with the caller. A lent packet is
 *  recorded in @p leg instead and goes back to the device at
 *  @ref s_device_holds_release, which every drive pass runs once the lane
 *  reads empty — @ref duct_vmq_drain commits its head after the whole pass,
 *  so an empty lane means every callback that saw those bytes has returned.
 *  @return @c rc_ok published, @c rc_defer the lane has no room this pass,
 *          @c rc_invalid_arg the descriptor block overflowed @c size_t.
 */
static duct_result_t
s_device_push_desc(duct_conn_t *conn, duct_device_leg_t *leg,
                   duct_x_slot_pool_t *pool, uint32_t slot,
                   const duct_view_u8 *bufs, unsigned n,
                   uint32_t slot_mask, unsigned lent)
{
    auto ln = duct_mpsc_lane(duct_conn_lane(conn), 0u);
    size_t need = 0u, holds = 0u;
    bool of = s_inter_desc_bytes(n, &need);
    if (lent)
        of = of || duct_ckd_mul(&holds, (size_t)n, sizeof(void *))
                || duct_ckd_add(&need, need, holds);
    duct_do_if(of, return rc_invalid_arg);
    size_t want = vmq_msg_aligned(need);
    size_t room = duct_vmq_room(&ln);
    duct_do_if(want > room, return rc_defer);

    duct_vmq_reserve_pos_t pos;
    auto stage = (duct_msg_inter_batch_t *)
        duct_vmq_reserve(&ln, inter_msg_batch, 0u, need, &pos,
                         &(duct_vmq_push_rc_t){});
    duct_do_if(!stage, return rc_defer);

    auto h = duct_conn_handle_get(conn);
    stage->conn = h.word;
    stage->n = n;
    stage->peer = (duct_peer_t){};
    stage->rx_pool = slot_mask ? pool : nullptr;
    stage->rx_slot = slot;
    stage->pkts_off = (uint32_t)sizeof(duct_msg_inter_batch_t);
    stage->holds_off = lent ? (uint32_t)(sizeof(duct_msg_inter_batch_t)
                              + (size_t)n * sizeof(duct_msg_inter_pkt_t)) : 0u;
    auto pkts = duct_msg_inter_pkts(stage);
    auto held = duct_msg_inter_holds(stage);
    auto base = slot_mask ? (const char *)duct_x_slot_data(pool, slot) : nullptr;
    for (unsigned i = 0u; i < n; ++i) {
        bool ours = (slot_mask >> i) & 1u;
        pkts[i] = (duct_msg_inter_pkt_t){
            .offset = ours ? (uint32_t)((const char *)bufs[i].data - base) : 0u,
            .len = (uint32_t)bufs[i].size,
            .stream_id = duct_stream_id_default,
        };
        if (!held)
            continue;
        held[i] = ours ? nullptr : bufs[i].data;
        if (!ours)
            leg->held[leg->n_held++] = bufs[i];
    }
    duct_vmq_publish(&ln, &pos);
    duct_conn_lane_staged(conn, pos.aligned);
    duct_worker_inter_arm(conn->worker_id, duct_conn_idx_get(conn));
    duct_vmq_notify(ln.ctrl);
    return rc_ok;
}

/** @brief Take @p conn's device off the readiness set until the worker's
 *  lane drain frees room. The stall state itself is derived — the lane not
 *  whole is what @ref s_device_drive re-reads on every entry; a lane this
 *  pass emptied carries the resume as its own rx_read post. */
static void s_device_stall(duct_conn_t *conn)
{
    duct_events_device_rx_interest(s_io_this->trunk.events,
        duct_conn_device_ops(conn)->wait_handle, false);
}

/** @brief Read @p conn's device until it runs dry, the lane stops taking a
 *  whole batch, or the pass budget is spent.
 *  Bounded at @c duct_dgram_rx_max_passes for the reason @ref
 *  duct_io_dgram_rx_drain is: a device at line rate must not hold this io
 *  thread past its timers and past the trunk of worker posts every other conn
 *  it owns is waiting on.
 *
 *  Runs only on a drained lane, so a read meets the whole capacity, and what
 *  that buys splits by how the batch is addressed. Reaching
 *  @ref s_device_push_desc it is descriptors alone and lands whole whatever
 *  the packets hold. Falling to @ref s_device_push it lands whole only while
 *  @c duct_device_rx_batch packets at the device's MTU stay under
 *  @c inter_lane_cap — 32 at an Ethernet 1500 against 144 KB — that copy
 *  dropping the tail a jumbo frame leaves no room for.
 *  Releases lent packets on fully drained lanes. If unread bytes remain,
 *  stalls the device off the readiness set until the worker's lane drain
 *  posts the resume.
 */
static void s_device_drive(duct_conn_t *conn)
{
    if (duct_has(duct_conn_state(conn), fl_conn_closed)
        || duct_atomic_load(&duct_conn_rx_hdr(conn)->suspended, relaxed))
        return;
    auto ln = duct_mpsc_lane(duct_conn_lane(conn), 0u);
    if (duct_vmq_room(&ln) != ln.capacity) {
        /* The lane still holds batches the worker has not drained: that
         * not-whole lane is the derived RX-full gate the bit once carried. */
        s_device_stall(conn);
        return;
    }
    auto t = s_io_this;
    auto leg = duct_conn_device_leg(conn);
    auto dev = &leg->ops;
    auto pool = &t->device_rx;
    /* A device signals one handle, and a device whose send ring just freed
     * room raises it too. Answering every wake with the TX nudge makes such
     * a device prompt without a second handle or a capability
     * flag; one that never signals writability costs a flag test here, and
     * its parked response waits for the worker's next event. */
    s_tx_wake_signalled(conn);
    duct_events_device_rx_interest(t->trunk.events, dev->wait_handle, true);
    for (unsigned pass = 0u; pass < duct_dgram_rx_max_passes; ++pass) {
        if (leg->n_held && duct_vmq_room(&ln) == ln.capacity)
            s_device_holds_release(leg);
        duct_view_u8 views[duct_device_rx_batch];
        uint32_t slot = dev->rx_span ? duct_x_slot_acquire(pool) : treiber_empty;
        s_device_carve(pool, slot, dev->rx_span, views);
        unsigned n = 0u;
        auto rc = dev->read(dev->ctx, views, duct_device_rx_batch, &n);
        duct_do_if(rc == rc_closed,
                   duct_x_slot_release(pool, slot);
                   duct_io_conn_close(conn, close_io_error); return);
        if (n == 0u) {
            duct_x_slot_release(pool, slot);
            return;
        }
        /* Clamped, not trusted: bufs holds exactly this many. */
        if (n > duct_device_rx_batch)
            n = duct_device_rx_batch;
        uint32_t slot_mask = 0u;
        unsigned lent = 0u;
        bool desc = s_device_split(pool, slot, views, n, &slot_mask, &lent)
                 && s_device_hold_cap(dev) - leg->n_held >= lent;
        auto push = desc
                  ? s_device_push_desc(conn, leg, pool, slot, views, n, slot_mask, lent)
                  : s_device_push(conn, views, n);
        /* Device memory the hold list did not take is done with the moment the
         * batch is placed or refused: the copy path has the bytes, and a
         * refusal drops them. Only a recorded packet outlives this loop. */
        if (dev->release_read && !(desc && lent && push == rc_ok))
            for (unsigned i = 0u; i < n; ++i)
                if (!duct_x_slot_pool_owns(pool, views[i].data))
                    dev->release_read(dev->ctx, views[i]);
        if (!desc || !slot_mask || push != rc_ok)
            duct_x_slot_release(pool, slot);
        if (push == rc_defer || push == rc_again) {
            s_device_stall(conn);
            return;
        }
        if (n < duct_device_rx_batch)
            return;
    }
    auto ch = duct_conn_handle_get(conn);
    duct_io_post_rx_read(&ch);
}

void duct_io_on_device(void *tag)
{
    auto conn = s_conn_from_tag(tag);
    auto link = conn ? duct_conn_device_ops(conn) : nullptr;
    duct_do_if(!link, return);
    s_device_drive(conn);
}

void duct_io_on_event(duct_io_event_t *ev)
{
    auto t = s_io_this;
    auto conn = s_conn_from_tag(ev->ptr);
    duct_do_if(!conn, return);
    if (duct_has(ev->flags, duct_or(io_ev_error, io_ev_hup))) {
        /* Consume queued EMSGSIZE / transient send errors on datagram sockets
         * without closing, and continue draining edge-triggered queues;
         * x_raw_packet (e.g. AF_NETLINK) carries RX overrun as ENOBUFS here
         * and must tear down on any non-zero socket error. */
        int err = 0;
        socklen_t err_len = sizeof err;
        bool stands =
            duct_xport_delimited(conn->xport_type)
            && duct_has(ev->flags, io_ev_error)
            && getsockopt(conn->fd, SOL_SOCKET, SO_ERROR,
                          (char *)&err, &err_len) == 0
            && (err == 0
                || (conn->xport_type != x_raw_packet
                    && (err == EMSGSIZE || duct_x_send_retryable(err))));
        if (!stands) {
            if (err)
                duct_log_err(err, "duct: datagram conn ends on its socket error");
            s_conn_close(t, conn, close_io_error);
            return;
        }
        if (err == EMSGSIZE)
            s_frame_refused(conn);
    }
    if (conn->xport_type == x_inter && duct_conn_device_ops(conn)) {
        s_device_drive(conn);
        return;
    }
    if (duct_has(ev->flags, io_ev_read)) {
        /* The peer's first delivery on the new socket says it has switched
         * its replies over: any parked generations' stragglers drain on
         * s_rx_start and the wheel's tick cadence until reaped. */
        s_rx_start(conn);
    }
    if (duct_has(duct_conn_state(conn), fl_conn_closed))
        return;
    if (duct_has(ev->flags, io_ev_write))
        s_tx_start(conn);
}

/* Uses duct_conn_rx_olb because rx_buf aliases inter_lane: on an x_inter or
 * x_udp_shared conn, checking rx_buf alone treats a lane pointer as an OLB.
 * The predicate checks xport_type instead and never reads the union. */
void duct_io_on_relocate(duct_io_tag_t kind, void *tag, void *io_priv)
{
    if (kind != io_tag_conn)
        return;
    auto conn = s_conn_from_tag(tag);
    duct_do_if(!conn, return);
    if (!duct_conn_rx_olb(conn))
        return;
    duct_conn_rx_olb(conn)->h.ext_ptr = duct_conn_tx_olb(conn)->h.ext_ptr = io_priv;
}

/** @brief Test whether a listener of @p t ahead of @p upto reads into RX pool @p pool.
 *  A pool shared by several listeners is swept once, at the first.
 */
static bool s_pool_listed_before(const duct_io_t *t, const duct_listener_t *upto,
                                 const duct_x_slot_pool_t *pool)
{
    for (auto p = t->listeners; p != upto; p = p->next)
        if (p->rx_slots == pool)
            return true;
    return false;
}

/** @brief Least time between the sweeps of an io thread's slot pools, nanoseconds.
 *  A sweep pops every free slot of a pool and so leaves its list empty for a moment, and a grow costs a
 *  registration on a proactive backend; the pause keeps a bursty sender from growing and trimming a
 *  pool in step with it. The tick tests it on the clock read it already takes: nothing is armed and no
 *  park is shortened for it.
 */
static constexpr uint64_t s_slot_sweep_ns = 1'000'000'000u;

/** @brief Sweep every slot pool @p t holds: the RX pool of each listener, the two TX pools of each
 *  listener and the thread's one device rx pool.
 *  A swept RX pool resumes its stalled reader, and swept TX pools drain their listener's lanes
 *  again, since the sweep leaves a pool dry for a moment.
 */
static void s_pools_sweep(duct_io_t *t)
{
    for (auto l = t->listeners; l; l = l->next) {
        auto rx = l->rx_slots;
        if (rx && !s_pool_listed_before(t, l, rx) && duct_x_slot_pool_sweep(rx))
            s_rx_unstall(rx);
    }
    if (t->device_rx_live)
        duct_discard duct_x_slot_pool_sweep(&t->device_rx);
}

/** @brief Conn-pool sweep work one io tick may take — a run word or a dirty
 *  block — bounding the stepper's syscall spike on the io pass. */
static constexpr uint32_t conn_sweep_quota = 1u;

uint32_t duct_io_on_tick(void)
{
    auto t = s_io_this;
    /* Reuses a single monotonic clock reading across the I/O pass. */
    duct_atomic_store(&t->trunk.parked, false, relaxed);
    if (duct_atomic_load(&t->trunk.stack.top, relaxed))
        duct_io_on_wake();
    if (!t->route.thread_id)
        duct_conn_pool_sweep(conn_sweep_quota);
    auto now = duct_time_from_ns(duct_ticks_mono_ns());
    duct_timers_drain_at(&t->timers, now);
    duct_timers_maybe_trim(&t->timers);
    if (duct_time_le(t->sweep_at, now)) {
        t->sweep_at = duct_time_add(now, duct_time_from_ns(s_slot_sweep_ns));
        s_pools_sweep(t);
    }
    /* The socket wheel reaps on the same pass: retired hop sockets close one
     * reap hold past their swap, and while any entry exists the pass also
     * drains every band it holds and wakes at the band's quantum -- a strand
     * waits one quantum past its arrival, not one reap hold. */
    s_sock_wheel_reap(t, now);
    if (t->socks.n)
        s_sock_wheel_drain(t);
    auto to = duct_deadline_to_ms_at(duct_timers_nearest(&t->timers), now);
    if (t->socks.n) {
        auto wheel_to = duct_deadline_to_ms_at(t->socks.slot[t->socks.head].reap_at, now);
        if (wheel_to < to)
            to = wheel_to;
        if (to > duct_sock_band_drain_ms)
            to = duct_sock_band_drain_ms;
    }
    return to;
}

bool duct_io_work_pending(void)
{
    auto t = s_io_this;
    duct_atomic_store(&t->trunk.parked, true, relaxed);
    atomic_thread_fence(memory_order_seq_cst);
    return duct_atomic_load(&t->trunk.stack.top, relaxed) != nullptr;
}

bool duct_io_timer_due_soon(void)
{
    auto t = s_io_this;
    return duct_timers_due_soon(&t->timers, duct_time_from_ns(duct_ticks_mono_ns()));
}

/** @brief Raise @p t's shutdown flag and kick its trunk.
 *  The kick returns a blocked event wait right away, so shutdown
 *  needs no timeout watchdog to notice it. It skips the park check: the
 *  flag is no trunk message, and that check reads nothing else. */
static duct_nonnull(1) void s_request_shutdown(duct_io_t *t)
{
    duct_atomic_store(&t->shutdown, true, release);
    duct_events_kick(t->trunk.events);
}

/** @brief Drop @p conn from the events backend, by wait handle for a
 *  device-backed x_inter conn and by fd for everything else.
 *  A device leg leaves its thread's device list first. */
static void s_conn_deregister(duct_io_t *t, duct_conn_t *conn)
{
    if (conn->xport_type == x_inter && duct_conn_device_ops(conn)) {
        s_device_unlink(t, conn);
        duct_events_unwatch_device(t->trunk.events,
            duct_conn_device_ops(conn)->wait_handle);
        return;
    }
    auto rx = duct_conn_rx_olb(conn);
    duct_events_unwatch(t->trunk.events, conn->fd, rx ? rx->h.ext_ptr : nullptr);
}

/** @brief Take @p conn off this io thread: its queued retry frames, its reactor
 *  watch and the live-conn list.
 *
 *  Its request flags stay: only its request node's run reopens the request
 *  gate, and that run keeps just the fence's own requests on a closed conn.
 *
 *  @c fl_conn_closed is set before deregistration; in-flight completions
 *  stall on that flag in @ref duct_io_rx_reserve.
 *  @ref duct_conn_io_list_unlink excludes host-driven @c x_inter internally; a
 *  device-backed one was linked at attach and is unlinked here.
 */
static void s_conn_detach(duct_io_t *t, duct_conn_t *conn)
{
    duct_frame_rx_retry_discard(&t->frame_rx, conn);
    duct_conn_state_set(conn, fl_conn_closed);
    s_sock_wheel_drop_conn(t, s_conn_tag_word(conn));
    s_conn_deregister(t, conn);
    duct_conn_io_list_unlink(conn, t->route.thread_id);
}

/** @brief Publish @p conn's @c conn_lost onto its owner worker's WFQ lane.
 *
 *  Called once the io thread has torn down the fd/poll registration for a
 *  conn that was bound to a live session — pushes the conn_lost message onto
 *  the worker's normal WFQ lane, where @ref duct_session_exec_conn_lost runs
 *  it, so it drains after every frame batch already accepted for this conn.
 *  Advances the phase @c conn_quiesced → @c conn_lost_posted inside the word
 *  once the lane slot is reserved and before the message is published, so
 *  the worker never sees the message ahead of the state; a lane with no room
 *  leaves the conn @c conn_quiesced and arms @c fl_req_fence_retry instead.
 *  On the successful publish the io unit of @c conn->refs drops here — the
 *  worker's consume and every in-flight kernel borrow drain the rest.
 */
static void s_conn_lost_publish(duct_io_t *t, duct_conn_t *conn)
{
    auto lane_id = duct_wfq_pri_lane(wfq_pri_norm, conn->worker_id, t->route.n_workers,
                                     t->route.thread_id, t->route.n_io);
    auto lane = duct_mpsc_lane(t->route.wfq, lane_id);
    duct_vmq_reserve_pos_t pos;
    duct_vmq_push_rc_t rc;
    auto dst = duct_vmq_reserve(&lane, msg_callback, wfq_pri_norm,
                                sizeof(duct_msg_conn_lost), &pos, &rc);
    if (!dst) {
#if DUCT_RUNTIME_STATS
        duct_io_rtstat_fence_push_full_inc();
#endif
        duct_io_trunk_req_post(&t->trunk, duct_conn_handle_get(conn), fl_req_fence_retry);
        duct_worker_wfq_wait_arm(conn->worker_id, t->route.thread_id);
        return;
    }
    duct_msg_conn_lost m = {
        .msg = { .exec_fn = duct_session_exec_conn_lost, .arg = nullptr },
        .conn = duct_conn_handle_get(conn),
        .session = duct_atomic_load(&conn->session_token, acquire),
        .reason = conn->close_reason,
    };
    memcpy(dst, &m, sizeof m);
    duct_conn_phase_move(conn, conn_quiesced, conn_lost_posted);
    duct_vmq_publish(&lane, &pos);
    duct_vmq_notify(lane.ctrl);
    duct_conn_release(conn);
}

/** @brief Retry a fence-retry request for @p conn.
 *
 *  Independent things it may be retrying:
 *  — a close still at @c conn_quiesced, its conn_lost unposted for a full
 *  lane,
 *  — a wire-rebind fence whose sentinel is still set, on a conn short of
 *  @c conn_quiesced.
 */
static void s_fence_retry(duct_io_t *t, duct_conn_t *conn)
{
    if (duct_conn_phase(conn) == conn_quiesced)
        s_conn_lost_publish(t, conn);
    if (duct_atomic_load(&conn->wire_rebind_next, relaxed))
        duct_conn_wire_rebind(&t->route, conn); /* rebind already done or buf still not drained */
}

/** @brief Unified close: I/O-side quiesce, unbound and bound paths.
 *
 *  CASes the @c gen_req phase below @c conn_quiesced to @c conn_quiesced;
 *  any other state means a concurrent or earlier close already ran —
 *  idempotent either way. Deregisters from the events backend only; the fd
 *  stays open until the physical teardown half, since a worker's TX fast
 *  path may still be using it for a commit queued before this quiesce won.
 *
 *  @c conn_unbound: a ctrl still in flight holds its own @c refs unit, so
 *  the discard here leaves the slot's return to that ctrl handler's own
 *  release when one exists, and finishes it now when none does.
 *  @c conn_bound: publishes conn_lost onto the owner worker's WFQ lane;
 *  the physical half, and the fd close, wait behind every already-queued
 *  commit there, same-lane FIFO.
 *
 *  @retval true   Won the phase CAS — callers still dispatching work
 *                 against @p conn must stop.
 *  @retval false  Close already claimed elsewhere; @p conn untouched.
 */
static bool s_conn_close(duct_io_t *t, duct_conn_t *conn, duct_close_reason_t reason)
{
    assert(conn);
    duct_conn_phase_t pre;
    if (!duct_conn_close_claim(conn, &pre)) {
        /* already claimed by a concurrent/earlier close — no-op; a post that
         * raced it left its fl_req_close armed on the quiesced word, and no
         * winning claim is left to clear it. */
        duct_atomic_fetch(and, duct_conn_gen_req(conn),
                          ~(uint64_t)fl_req_close, release);
        return false;
    }
    if (getenv("DUCT_TCP_INFO_LOG"))
        duct_x_tcp_close_diag(conn->fd, reason);
    s_conn_detach(t, conn);
    duct_conn_teardown_io(conn);
    if (pre == conn_unbound) {
        /* A rel_pend run arrives with refs already at zero: its trailing
         * duct_conn_release_finish owns the return, and the decrement the
         * discard path owes would underflow. The bit cannot change between
         * the claim and this load — arming needs a 0-cross, and the io unit
         * this caller holds keeps refs above zero outside that run. */
        bool rel = (duct_atomic_load(duct_conn_gen_req(conn), acquire)
                    & gen_req_rel_pend) != 0u;
        duct_conn_teardown_worker(conn);
        duct_conn_teardown_ctx(conn);
        if (!rel)
            duct_conn_release(conn);
        return true;
    }
    conn->close_reason = reason;
    s_conn_lost_publish(t, conn);
    return true;
}

/** @brief Non-graceful teardown for process shutdown: no conn_lost, no phase
 *  dance — workers may already be gone. Releases every resource directly,
 *  the conn's pending requests dropped first, since no request node runs
 *  past shutdown to release a held return.
 */
static void s_conn_shutdown(duct_io_t *t, duct_conn_t *conn)
{
    s_conn_detach(t, conn);
    duct_atomic_fetch(and, duct_conn_gen_req(conn),
                      ~((uint64_t)gen_req_flags_mask | gen_req_rel_pend), relaxed);
    duct_conn_discard(conn);
}

void duct_io_conn_close(duct_conn_t *conn, duct_close_reason_t reason)
{
    s_conn_close(s_io_this, conn, reason);
}

bool duct_io_init(unsigned n_io, duct_vmq_mpsc_t *wfq, unsigned n_workers)
{
    /* duct_engine_launch is this function's sole caller and already
     * rejects cfg->io_threads > duct_runtime_max_io_threads before n_io
     * ever reaches here. */
    assert(n_io <= duct_runtime_max_io_threads);

    s_imod.xports = duct_at(duct_new(duct_io_t, n_io));
    if (!s_imod.xports)
        return false;
    /* After the array: duct_io_cleanup walks n_io entries of it. */
    s_imod.n_io = n_io;

    for (unsigned i = 0u; i < n_io; ++i) {
        auto t = &s_imod.xports[i];
        atomic_init(&t->shutdown, false);
        atomic_init(&t->started, 0u);
        atomic_init(&t->trunk.stack.top, nullptr);
        atomic_init(&t->trunk.parked, false);
        atomic_init(&t->rx_resume.latch, 0u);
        t->route = (duct_wfq_route_t){
            .wfq = wfq,
            .n_workers = n_workers,
            .n_io = n_io,
            .thread_id = i,
            .trunk = &t->trunk,
        };
        duct_timers_init(&t->timers);
        if (!duct_frame_rx_ctx_init(&t->frame_rx, wfq, n_workers, n_io))
            return false;
        t->rx_resume.msg = duct_msg_init_embedded(s_msg_exec_rx_resume);
        /* A cache line of its own: the kernel writes this block on every vnet read of
         *  its thread, and the threads' blocks are allocated back to back. */
        t->vnet_hdr = duct_new(uint8_t, duct_vnet_hdr_max, duct_cacheline_size);
        if (!t->vnet_hdr)
            return false;
        auto slab = &t->pre_conn_slab;
        slab->slots = duct_new(duct_pre_conn_t, duct_preconn_slots);
        slab->peeks = duct_new(uint8_t,
                               (size_t)duct_preconn_slots * duct_preconn_peek_max);
        slab->free_stack = duct_new(uint32_t, duct_preconn_slots);
        if (!duct_at(slab->slots) || !duct_at(slab->peeks) || !duct_at(slab->free_stack))
            return false;
        slab->n = slab->free_n = duct_preconn_slots;
        for (uint32_t s = 0u; s < duct_preconn_slots; ++s)
            duct_at(slab->free_stack)[s] = duct_preconn_slots - 1u - s;
    }
    return true;
}

void duct_io_configure_sockets(duct_socket_prepare_fn prepare, void *ctx)
{
    s_socket_prepare = prepare;
    s_socket_ctx = ctx;
}

static void *s_pthread_proc(void *arg)
{
    auto id = (unsigned)(uintptr_t)arg;
    duct_io_thread_entry(id);
    return nullptr;
}

void duct_io_thread_entry(unsigned io_id)
{
    if (io_id >= s_imod.n_io)
        return;
    auto t = &s_imod.xports[io_id];
    char dbg_name[16];
    duct_discard snprintf(dbg_name, sizeof dbg_name, "duct-io-%hu", (unsigned short)io_id);
    duct_thread_set_name(dbg_name);
    duct_thread_block_stop_signals();
    /* With io-first pinning off, io still claims a slot -- after every
     * worker, so the clean cores go to the bottleneck first and io gets
     * its own core only when the table is deep enough. A too-small table
     * leaves this thread unpinned and shows as one pin_fail. */
    unsigned pin_slot = duct_thread_pin_io_first ? io_id : t->route.n_workers + io_id;
    t->cpu = duct_thread_pinning ? duct_thread_bind_cpu(pin_slot) : -1;
    if (duct_thread_pinning && t->cpu < 0)
        duct_rtstat_obj_inc(t, rtstats.pin_fail, 1);
    t->trunk.events = duct_events_init();
    if (!t->trunk.events) {
        duct_atomic_store(&t->started, 2u, release);
        duct_futex_wake(&t->started, 1);
        return;
    }
    s_io_this = t;
    duct_log_way(duct_log_way_handoff);
    /* The statistics shards number the I/O threads first, then the workers. */
    duct_stats_bind(io_id);
    duct_atomic_store(&t->started, 1u, release);
    duct_futex_wake(&t->started, 1);
    duct_events_run_loop(t->trunk.events, &t->shutdown);
    duct_log_way(duct_log_way_sync);
    s_io_this = nullptr;
    duct_stats_unbind();
}

int duct_io_thread_cpu(unsigned io_id)
{
    return io_id < s_imod.n_io ? s_imod.xports[io_id].cpu : -1;
}

static constexpr unsigned xport_start_rendezvous_timeout_ms = 1000u;

bool duct_io_start_threads(void)
{
    for (unsigned i = 0u; i < s_imod.n_io; ++i) {
        if (pthread_create(&s_imod.xports[i].thread, nullptr,
                           s_pthread_proc, (void *)(uintptr_t)i) != 0) {
            /* Rollback already-started threads. */
            for (unsigned j = 0u; j < i; ++j) {
                s_request_shutdown(&s_imod.xports[j]);
                pthread_join(s_imod.xports[j].thread, nullptr);
            }
            return false;
        }
        /* Rendezvous: waits for the thread to init its own events
         * backend and start — pinning is best-effort and cannot fail
         * startup — or to fail that init. Either way, shutdown and join
         * tear it down before rollback continues: an already-failed
         * thread has already returned on its own, so the extra shutdown
         * store and kick land on a dead thread as a harmless no-op. */
        if (!duct_thread_started_wait(&s_imod.xports[i].started, xport_start_rendezvous_timeout_ms)) {
            s_request_shutdown(&s_imod.xports[i]);
            pthread_join(s_imod.xports[i].thread, nullptr);
            goto rollback;
        }
    }
    return true;

rollback:
    for (unsigned j = 0u; j < s_imod.n_io; ++j) {
        if (duct_atomic_load(&s_imod.xports[j].started, acquire) == 1u) {
            s_request_shutdown(&s_imod.xports[j]);
            pthread_join(s_imod.xports[j].thread, nullptr);
        }
    }
    return false;
}

void duct_io_request_shutdown(void)
{
    for (unsigned i = 0u; i < s_imod.n_io; ++i)
        s_request_shutdown(&s_imod.xports[i]);
}

void duct_io_join(void)
{
    for (unsigned i = 0u; i < s_imod.n_io; ++i)
        pthread_join(s_imod.xports[i].thread, nullptr);
}

duct_listener_t *duct_io_listeners_detach(void)
{
    duct_listener_t *head = nullptr;
    for (unsigned i = 0u; i < s_imod.n_io; ++i) {
        auto l = s_imod.xports[i].listeners;
        while (l) {
            auto next = l->next;
            l->next = head;
            head = l;
            l = next;
        }
        s_imod.xports[i].listeners = nullptr;
    }
    /* The parks leave with the listeners: the closes of duct_io_cleanup then post no
     * resume to a thread already stopped. */
    duct_atomic_store(&s_imod.accept_parked, 0u, relaxed);
    return head;
}

/** @brief Report a dial the engine ends before it resolves to the protocol that made it.
 *  Only a fresh session's seed reports, with @p rc; a leg's session closes with the engine.
 */
static void s_dial_abandon(const duct_conn_intent_t *seed, duct_result_t rc)
{
    if (seed->kind == intent_session) {
        duct_session_dial_lost(duct_proto_cfg_of(seed->proto), seed->user_ctx, rc);
        duct_proto_release(seed->proto);
    }
}

/** @brief Call the release of the device an unrun attach carries.
 *  No leg has taken the device, so its release is due here.
 */
static void s_io_abandon_attach_device(duct_msg_attach_device *m)
{
    m->ops.release(m->ops.ctx);
}

/** @brief Close the fd an unrun attach carries. */
static void s_io_abandon_attach_fd(duct_msg_attach_fd *m)
{
    duct_sock_close(m->fd);
}

/** @brief Close the fd of an unrun packet-fd open and report the open lost with @c rc_closed. */
static void s_io_abandon_open_packet_fd(duct_msg_open_packet_fd *m)
{
    duct_sock_close(m->fd);
    duct_session_dial_lost(duct_proto_cfg_of(m->proto), m->user_ctx, rc_closed);
    duct_proto_release(m->proto);
}

/** @brief Report a dial that never ran as lost, a session dial only.
 *  The code is the lookup failure's, else @c rc_closed.
 */
static void s_io_abandon_io_connect(duct_msg_io_connect *m)
{
    if (m->fd != duct_sock_bad)
        duct_sock_close(m->fd);
    s_dial_abandon(&m->seed, m->dns_err != rc_ok ? m->dns_err : rc_closed);
}

static void s_io_abandon_dgram_hop([[maybe_unused]] duct_msg_dgram_hop *m)
{
    /* No resource rides the message: the swap opens its socket on the io side. */
}

/** @brief Drop what an unrun pre-parse job holds: a stream's probe fd and the listener reference.
 *  The peek bytes are the message's tail and go with it.
 */
static void s_io_abandon_pre_parse(duct_msg_pre_parse *m)
{
    if (m->listener->xport_type != x_udp && m->fd != duct_sock_bad)
        duct_sock_close(m->fd);
    if (m->box)
        --m->box->inflight;
    if (m->proto)
        duct_proto_release(m->proto);
    duct_listener_release_pre_conn_ref(m->listener);
}

static void s_io_abandon_listener_pre_conn_ref(duct_msg_listener_pre_conn_ref *m)
{
    duct_listener_release_pre_conn_ref(m->listener);
}

/** @brief Destroy the listener an unrun registration carries and signal its sync failed.
 *  A registration the io thread refuses ends the same way.
 */
static void s_io_abandon_listener_register(duct_msg_listener_register *m)
{
    duct_listener_destroy(m->listener);
    duct_listener_sync_signal(m->sync, false);
}

/** @brief Signal failed the sync an unrun listener close carries. */
static void s_io_abandon_listener_close(duct_msg_listener_close *m)
{
    duct_listener_sync_signal(m->sync, false);
}

static void s_io_abandon_listener_protos(duct_msg_listener_protos *m)
{
    duct_del(m->box);
    duct_listener_sync_signal(m->sync, false);
}

/* One case per kind of the io list, calling its handler on the message cast to the kind's type; the
 * kinds of the ctrl list stand as bare cases with nothing to give back. */
#define s_io_abandon_case(name) \
    case msg_kind_##name: s_io_abandon_##name((duct_msg_##name *)msg); break;
#define s_io_abandon_other(name) case msg_kind_##name:

/** @brief Give back what a trunk-stack message no io thread ran still owns, by its kind.
 *  Runs on the thread that destroys the engine, the io threads joined: no case
 *  may reach @c s_io_this, and a device's @c release and the @c on_error of a
 *  packet-fd open or a dial land on this thread.
 */
static void s_trunk_msg_abandon(duct_msg_t *msg)
{
    duct_fatal((uintptr_t)msg->arg >= msg_kind_count);
    switch ((duct_msg_kind_t)(uintptr_t)msg->arg) {
    case msg_kind_plain:
    case msg_kind_embedded:
    duct_msg_sweep_ctrl(s_io_abandon_other)
        break;
    duct_msg_sweep_io(s_io_abandon_case)
    }
}
#undef s_io_abandon_case
#undef s_io_abandon_other

void duct_io_cleanup(void)
{
    for (unsigned i = 0u; i < s_imod.n_io; ++i) {
        auto t = &s_imod.xports[i];
        /* Drop all conns still owned by this io thread — s_conn_shutdown
         * unlinks each as it goes, so the next pointer is captured first. */
        for (auto conn = duct_conn_io_list_head(i); conn; ) {
            auto next = conn->io_next;
            s_conn_shutdown(t, conn);
            conn = next;
        }
        /* Drain orphan messages from trunk stack. Embedded messages
         * (msg_kind_embedded) are skipped as their lifetimes are managed
         * by parent objects; other messages release associated resources
         * and are freed. */
        auto head = duct_msg_stack_detach(&t->trunk.stack);
        while (head) {
            auto next = duct_msg_next(head);
            if ((duct_msg_kind_t)(uintptr_t)head->arg != msg_kind_embedded) {
                s_trunk_msg_abandon(head);
                duct_msg_done(head);
            }
            head = next;
        }
        /* Drops all still-pending dial and probe-wait admissions,
         * mirroring the conn loop above. This is whole-engine teardown
         * with this thread already joined: no concurrent resolver, no
         * deferred-completion dance needed, a direct free is enough. A
         * dial reports through s_dial_abandon first; a probe's park gives
         * back its listener reference last: the listener structs outlive
         * this walk, and a closing one is freed by that release. */
        for (auto pre_conn = t->pre_conns; pre_conn; ) {
            auto next = pre_conn->next;
            if (pre_conn->kind == pre_conn_dial)
                s_dial_abandon(&pre_conn->dial.seed, rc_closed);
            duct_events_unwatch(t->trunk.events, pre_conn->fd, nullptr);
            duct_sock_close(pre_conn->fd);
            auto listener = pre_conn->kind == pre_conn_probe ? pre_conn->probe.listener : nullptr;
            s_pre_conn_free(t, pre_conn);
            duct_do_if(listener, duct_listener_release_pre_conn_ref(listener));
            pre_conn = next;
        }
        /* Every conn drop above already discarded its own retry node; this
         * also frees batch_buf — belt-and-suspenders for anything the
         * loop missed. */
        duct_frame_rx_ctx_destroy(&t->frame_rx);
        duct_del(t->pre_conn_slab.slots);
        duct_del(t->pre_conn_slab.peeks);
        duct_del(t->pre_conn_slab.free_stack);
        t->pre_conn_slab = (duct_pre_conn_slab_t){};
        if (t->device_rx_live) {
            duct_x_slot_pool_free(&t->device_rx);
            t->device_rx_live = false;
        }
        duct_del(t->vnet_hdr);
        duct_del(t->dgram_scratch);
        duct_timers_destroy(&t->timers);
        duct_events_fini(t->trunk.events);
        t->trunk.events = nullptr;
    }
    duct_del(s_imod.xports);
    s_imod.n_io = 0u;
}
