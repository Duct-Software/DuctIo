/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_events.c
 *  @brief @c poll and @c WSAPoll readiness reactor.
 *
 *  Fallback event model. Each I/O thread keeps its own poll set. Slot 0 is
 *  the waker, a self-connected loopback UDP socket.
 */

#include "duct_events.h"

#include "duct_listener.h"
#include "duct_logger.h"
#include "duct_pre_conn.h"
#include "duct_xport.h"

#include <assert.h>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include "duct_rio.h"
    typedef WSAPOLLFD   duct_pollfd_t;
    typedef int         duct_socklen_t;
#else
    #include <errno.h>
    #include <limits.h>
    #include <poll.h>
    #include <unistd.h>
    typedef struct pollfd   duct_pollfd_t;
    typedef socklen_t       duct_socklen_t;
#endif

/** @brief Capacity of one thread's poll set.
 *  One slot per connection, one per listener, and one for the waker.
 */
static constexpr unsigned events_max_handles
    = duct_runtime_max_conns + duct_runtime_max_listeners + 1u;

typedef struct duct_events_slot {
    duct_io_tag_t kind;
    void         *tag;
} duct_events_slot_t;

/** @brief Poll set, cancel hook and parallel tag array of one I/O thread.
 *  @c fds stays a contiguous array, the argument shape of @c poll and @c WSAPoll.
 *  Interest lives in @c events. A move swaps @c fds and @c slots together and
 *  tells each owner its new address.
 */
typedef struct duct_events_env {
    void (*cancel_io)(duct_events_env_t *env, duct_sock_t fd);
    duct_pollfd_t      fds[events_max_handles];
    duct_events_slot_t slots[events_max_handles];
    unsigned    n_entries,
                n_polled;  /**< Entries the wait takes, a prefix of @c fds.
                             *  Past it sit conns held out of the wait and
                             *  entries watched since the last one; the scan
                             *  ahead of each wait brings back every entry
                             *  with interest. */
    duct_sock_t wake_sock; /**< Same fd as @c fds[0] — a self-connected
                             * loopback UDP socket. @ref duct_events_kick
                             * sends a zero-length datagram into it,
                             * waking the poll. */
} duct_events_env_t;

/** @brief Self-connected loopback UDP socket used to wake the poll.
 *  One descriptor is both the polled read side and the kick target.
 *  @c connect to its own bound address lets @c duct_events_kick use @c send
 *  and the drain use @c recv.
 *  @return The socket. @c duct_sock_bad when @c socket, @c bind or @c connect fails.
 */
static duct_sock_t s_make_wake_sock(void)
{
    duct_sock_t sock = socket(AF_INET, SOCK_DGRAM, 0);
    duct_do_if(sock == duct_sock_bad, return sock);
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    auto a = (struct sockaddr *)&addr;
    auto alen = (duct_socklen_t)sizeof addr;
    bool bound = bind(sock, a, alen) == 0
              && getsockname(sock, a, &alen) == 0
              && connect(sock, a, alen) == 0;
    duct_do_if(!bound,
            duct_sock_close(sock);
            return duct_sock_bad;
    );
    duct_xset_nonblock(sock);
    return sock;
}

duct_events_env_t *duct_events_init(void)
{
    duct_auto_del auto env = duct_new(duct_events_env_t);
    duct_do_if(!env, return nullptr);
    env->cancel_io = nullptr;
    duct_sock_t wake_sock = s_make_wake_sock();
    duct_do_if(wake_sock == duct_sock_bad, return nullptr);
    env->wake_sock = wake_sock;
    env->fds[0] = (duct_pollfd_t){ .fd = wake_sock, .events = POLLIN };
    env->slots[0] = (duct_events_slot_t){ .kind = io_tag_wake, .tag = nullptr };
    env->n_entries = env->n_polled = 1u;
    return duct_move(env);
}

void (*duct_events_cancel_io_of(duct_events_env_t *env))(duct_events_env_t *env, duct_sock_t fd)
{
    return env->cancel_io;
}

void duct_events_fini(duct_events_env_t *env)
{
    duct_sock_close(env->wake_sock);
    duct_del(env);
}

void duct_events_rx_stall(duct_sock_t fd, void *rx_io_priv)
{
    auto p = (duct_pollfd_t *)rx_io_priv;
    duct_fatal(!p || p->fd != fd);
    p->events &= ~(short)POLLIN;
}

void duct_events_drive_rx(void *tag)
{
    duct_result_t rc = rc_again;
    duct_io_xfer_t r = { .fd = duct_sock_bad };
    while (duct_io_rx_reserve(tag, &r)) {
        size_t nread = 0u,
               seg = 0u;
        auto step = r.units > 1u
            ? duct_io_dgram_rx_units(tag, &r)
            : duct_xread(r.fd, r.xport_type, (duct_view_u8){ .data = r.buf, .size = r.size },
                         &nread, r.ctx, 0, &seg);
        if (r.units == 1u && step == rc_ok)
            duct_io_rx_commit(tag, nread, seg);
        if (!duct_events_rx_step(&rc, step))
            break;
    }
    /* Re-arm POLLIN unconditionally: reaching this function proves whatever
     * earlier cleared it via duct_events_rx_stall no longer applies,
     * regardless of what this pass itself read. r.fd is duct_sock_bad only
     * for a stale tag — a "buffer still full" reserve failure fills it in. */
    if (r.fd != duct_sock_bad) {
        auto p = (duct_pollfd_t *)r.io_priv;
        duct_fatal(!p || p->fd != r.fd);
        p->events |= POLLIN;
    }
    duct_io_rx_done(tag, rc);
}

void duct_events_drive_tx(void *tag)
{
    duct_result_t rc = rc_again;
    bool filled = false;
    duct_io_xfer_t p = { .fd = duct_sock_bad };
    while ((filled = duct_io_tx_peek(tag, &p))) {
        if (!duct_io_tx_send(tag, &p, &rc))
            break;
    }
    /* poll()/WSAPoll() is level-triggered, no EPOLLET, so each drive must
     * reconcile POLLOUT; p.fd remains duct_sock_bad for a stale tag and for a
     * close the peek itself settled, whose entry is gone; every other exit
     * reconciles. */
    if (p.fd != duct_sock_bad) {
        auto pf = (duct_pollfd_t *)p.io_priv;
        duct_fatal(!pf || pf->fd != p.fd);
        pf->events = filled ? (short)(pf->events | POLLOUT)
                             : (short)(pf->events & ~(short)POLLOUT);
        duct_io_tx_write_armed_set(tag, filled);
    }
    duct_io_tx_done(tag, rc); /* reports a refused frame once; closes on rc_fatal */
}

/** @brief Index of @p fd in @p env.
 *  @return The slot index. @c UINT_MAX when @p fd is absent.
 */
static inline unsigned s_find_slot(duct_events_env_t *env, duct_sock_t fd)
{
    for (unsigned i = 0u; i < env->n_entries; ++i)
        if (env->fds[i].fd == fd)
            return i;
    return UINT_MAX;
}

/** @brief Slot of @p fd, from @p io_priv when it still names @p fd.
 *  Otherwise the slot is found by scanning @c fds.
 *  @return The slot index. @c UINT_MAX when @p fd was never registered.
 *  @note @c duct_events_unwatch accepts an unregistered @p fd.
 */
static inline unsigned s_slot_lookup(duct_events_env_t *env,
                                     duct_sock_t fd, void *io_priv)
{
    auto p = (duct_pollfd_t *)io_priv;
    return p && p->fd == fd ? (unsigned)(p - env->fds) : s_find_slot(env, fd);
}

/** @brief Exchange slots @p a and @p b and report each owner's new address. */
static void s_swap(duct_events_env_t *env, unsigned a, unsigned b)
{
    if (a == b)
        return;
    auto fd = env->fds[a];
    auto slot = env->slots[a];
    env->fds[a] = env->fds[b];
    env->slots[a] = env->slots[b];
    env->fds[b] = fd;
    env->slots[b] = slot;
    duct_io_on_relocate(env->slots[a].kind, env->slots[a].tag, &env->fds[a]);
    duct_io_on_relocate(env->slots[b].kind, env->slots[b].tag, &env->fds[b]);
}

bool duct_events_watch(duct_events_env_t *env, duct_sock_t fd,
                       duct_io_tag_t kind, void *tag_ptr,
                       duct_xport_t xport_type)
{
    duct_do_if(fd == duct_sock_bad, return false);
    duct_do_if(env->n_entries >= sizeof env->fds / sizeof env->fds[0], return false);
    short interest = 0;
    switch (kind) {
    case io_tag_listener:
        /* POLLOUT starts unarmed even for a dgram_tx_outbox listener — a
         * UDP socket is writable almost always, so leaving it on
         * unconditionally spins poll() every turn regardless of traffic;
         * @ref duct_events_dgram_tx_interest arms it reactively, only
         * while a real EAGAIN is outstanding. poll has no edge-triggered
         * mode at all, making reactive arming mandatory here. */
        interest = POLLIN;
        break;
    case io_tag_pre_conn:
        switch (((duct_pre_conn_t *)tag_ptr)->kind) {
        case pre_conn_probe: /* still dialing or probe-waiting */
            interest = POLLIN;
            break;
        case pre_conn_dial:
            interest = POLLIN | POLLOUT;
            break;
        }
        break;
    case io_tag_conn:
        duct_do_if(xport_type == x_inter, interest = POLLIN; break);
        interest = POLLOUT | POLLIN;
        /* Below x_port_share_connected the shared listener takes a per-peer
         * leg's datagrams and routes them to the leg, so its own socket is
         * watched for writes alone. */
        if (xport_type == x_udp_peer && duct_x_port_sharing < x_port_share_connected)
            interest &= ~(short)POLLIN;
        break;
    default:
        return false;
    }
    unsigned i = env->n_entries++;
    env->fds[i] = (duct_pollfd_t){ .fd = fd, .events = interest };
    env->slots[i] = (duct_events_slot_t){ .kind = kind, .tag = tag_ptr };
    duct_io_on_relocate(kind, tag_ptr, &env->fds[i]);
    return true;
}

/* Off Windows a device is a descriptor, so it goes through this backend's own
 * watch, whose io_tag_conn case narrows to POLLIN for x_inter — POLLOUT on a
 * tun descriptor is ready almost always and spins poll() every turn. Under
 * Windows a device is a waitable handle, which WSAPoll cannot take at all. */
bool duct_events_watch_device([[maybe_unused]] duct_events_env_t *env,
                              [[maybe_unused]] void *device,
                              [[maybe_unused]] void *tag_ptr)
{
#ifdef _WIN32
    return false;
#else
    return duct_events_watch(env, (duct_sock_t)(intptr_t)device,
                             io_tag_conn, tag_ptr, x_inter);
#endif
}

void duct_events_unwatch_device([[maybe_unused]] duct_events_env_t *env,
                                [[maybe_unused]] void *device)
{
#ifndef _WIN32
    duct_events_unwatch(env, (duct_sock_t)(intptr_t)device, nullptr);
#endif
}

/** @brief Set or clear @c POLLIN on the slot of @p fd.
 *  An unregistered @p fd is left unchanged.
 */
static void s_read_interest(duct_events_env_t *env, duct_sock_t fd, bool want)
{
    unsigned i = s_find_slot(env, fd);
    duct_do_if(i == UINT_MAX, return);
    if (want)
        env->fds[i].events |= (short)POLLIN;
    else
        env->fds[i].events &= ~(short)POLLIN;
}

void duct_events_device_rx_interest([[maybe_unused]] duct_events_env_t *env,
                                    [[maybe_unused]] void *device,
                                    [[maybe_unused]] bool want)
{
#ifndef _WIN32
    s_read_interest(env, (duct_sock_t)(intptr_t)device, want);
#endif
}

void duct_events_unwatch(duct_events_env_t *env, duct_sock_t fd, void *rx_io_priv)
{
    if (fd == duct_sock_bad)
        return;
    unsigned i = s_slot_lookup(env, fd, rx_io_priv);
    if (i == UINT_MAX)
        return; /* never registered, or already removed — tolerated */
    /* A polled entry leaves the polled part first, so both parts stay dense. */
    if (i < env->n_polled) {
        s_swap(env, i, --env->n_polled);
        i = env->n_polled;
    }
    unsigned last = --env->n_entries;
    env->fds[i] = env->fds[last];
    env->slots[i] = env->slots[last];
    if (i != last)
        duct_io_on_relocate(env->slots[i].kind, env->slots[i].tag, &env->fds[i]);
}

bool duct_events_promote(duct_events_env_t *env, duct_sock_t fd, void *tag_ptr)
{
    unsigned i = s_find_slot(env, fd);
    if (i == UINT_MAX) {
        /* A fresh fd -- the hop's swapped-in socket was never watched: take
         * the full conn set, POLLOUT armed once here and owned by s_drive_tx
         * from then on, kept in step with duct_io_tx_write_armed_set. */
        duct_do_if(env->n_entries >= sizeof env->fds / sizeof env->fds[0], return false);
        i = env->n_entries++;
        env->fds[i] = (duct_pollfd_t){ .fd = fd, .events = POLLIN | POLLOUT };
        env->slots[i] = (duct_events_slot_t){ .kind = io_tag_conn, .tag = tag_ptr };
        duct_io_on_relocate(io_tag_conn, tag_ptr, &env->fds[i]);
        return true;
    }
    /* fd is already in env->fds[]; the tag changes, and the read side is
     * widened to the full conn set — a pre_conn_probe registered POLLIN
     * alone. No x_udp_peer narrowing: a promoted conn holds a real,
     * unshared socket. POLLOUT is left exactly as it stands: s_drive_tx owns
     * that bit and keeps it in step with duct_io_tx_write_armed_set,
     * and arming it with nothing to send spins poll() every turn. */
    env->fds[i].events |= POLLIN;
    env->slots[i] = (duct_events_slot_t){ .kind = io_tag_conn, .tag = tag_ptr };
    duct_io_on_relocate(io_tag_conn, tag_ptr, &env->fds[i]);
    return true;
}

void duct_events_kick(duct_events_env_t *env)
{
    duct_discard send(env->wake_sock, nullptr, 0, 0);
}

void duct_events_dgram_tx_interest(duct_events_env_t *env, duct_listener_t *listener, bool armed)
{
    unsigned i = s_find_slot(env, listener->listen_fd);
    duct_do_if(i == UINT_MAX, return);
    env->fds[i].events = (short)((duct_has(listener->flags, fl_listener_rx_parked) ? 0 : POLLIN)
                                 | (armed ? POLLOUT : 0));
}

void duct_events_listener_rx_interest(duct_events_env_t *env, duct_listener_t *listener, bool want)
{
    s_read_interest(env, listener->listen_fd, want);
}

duct_result_t duct_events_dgram_tx_pool_alloc([[maybe_unused]] duct_listener_t *listener)
{
    return rc_ok;
}

void duct_events_dgram_tx_pool_free([[maybe_unused]] duct_listener_t *listener)
{
}

duct_result_t duct_events_dgram_tx_kick([[maybe_unused]] duct_events_env_t *env,
                                        [[maybe_unused]] duct_listener_t *listener)
{
    return rc_not_supported;
}

duct_x_slot_hooks_t duct_events_x_slot_hooks(void)
{
    return (duct_x_slot_hooks_t){};
}

duct_result_t duct_events_dgram_sock_registered([[maybe_unused]] const struct duct_proto *const *protos,
                                                 [[maybe_unused]] unsigned n)
{
    return rc_not_supported;
}

duct_result_t duct_events_dgram_reply([[maybe_unused]] const duct_listener_t *listener,
                                      [[maybe_unused]] const duct_peer_t *peer,
                                      [[maybe_unused]] duct_view_u8 payload)
{
    return rc_not_supported;
}

#ifdef _WIN32
duct_result_t duct_events_rio_available(void)
{
    return rc_not_supported;
}

duct_result_t duct_events_dgram_shared_rio_capable(void)
{
    return rc_not_supported;
}
#endif

/** @brief Accept from @p listener while it is not held and @c duct_io_accept returns @c rc_ok.
 *  Each accepted descriptor is passed to @c duct_io_on_accept.
 */
static inline void s_handle_accept(duct_listener_t *listener)
{
    duct_sock_t fd;
    struct sockaddr_storage addr;
    while (!duct_listener_held(listener) && duct_io_accept(listener, &fd, &addr) == rc_ok) {
        auto peer = duct_io_peer_from_sockaddr((struct sockaddr *)&addr);
        duct_io_on_accept(listener, fd, &peer);
    }
}

/** @brief Readiness flags of a @c poll or @c WSAPoll @c revents word.
 *  @c POLLHUP is mapped by @c duct_x_poll_hup. A peer FIN is readability:
 *  @c POLLIN, or a @c POLLHUP that @c duct_x_poll_hup reports as a read.
 *  @c POLLNVAL is reported as @c io_ev_error. @c poll returns it for a
 *  descriptor closed under the watch. Darwin returns it for a descriptor
 *  its kqueue cannot watch.
 *  @return @c io_ev_read, @c io_ev_write, @c io_ev_error and @c io_ev_hup.
 */
static inline duct_io_ev_flags_t s_events_flags(short revents)
{
    duct_io_ev_flags_t flags = 0u;
    if (revents & POLLIN)
        flags = duct_or(flags, io_ev_read);
    if (revents & POLLHUP)
        flags = duct_or(flags, duct_x_poll_hup);
    if (revents & POLLOUT)
        flags = duct_or(flags, io_ev_write);
    if (revents & (POLLERR | POLLNVAL))
        flags = duct_or(flags, io_ev_error);
    return flags;
}

/** @brief Connect result for dial events @p revents on @p fd.
 *  An event without @c POLLERR, @c POLLHUP and @c POLLNVAL is a completed connect.
 *  Any other event reads @c SO_ERROR.
 *  @return @c rc_ok for a completed connect. The @c SO_ERROR code otherwise.
 *          @c rc_fatal when @c SO_ERROR is success and the event still decodes
 *          as @c io_ev_error or @c io_ev_hup.
 */
static duct_result_t s_dial_outcome(duct_sock_t fd, short revents)
{
    if (!(revents & (POLLERR | POLLHUP | POLLNVAL)))
        return rc_ok;
    auto rc = duct_xconnect_result(fd);
    return rc == rc_ok && duct_has(s_events_flags(revents), duct_or(io_ev_error, io_ev_hup)) ? rc_fatal : rc;
}

/** @brief Dispatch one signaled slot, route by tag kind. */
static inline void s_events_dispatch(duct_events_env_t *env, unsigned i)
{
    auto slot = &env->slots[i];
    switch (slot->kind) {
    case io_tag_wake:
        duct_result_t n;
        /* x_udp_peer: duct_xread's own case 0 exemption treats a
         * zero-length datagram as a real drained kick, not EOF —
         * only rc_again (would-block) stops the drain. */
        do {
            n = duct_xread(env->wake_sock, x_udp_peer,
                            (duct_view_u8){ (uint8_t[64]){ }, 64 },
                            &(size_t){}, nullptr, 0, nullptr);
        } while (n == rc_ok);
        duct_io_on_wake();
        break;
    case io_tag_listener:
        auto flags = s_events_flags(env->fds[i].revents);
        auto listener = (duct_listener_t *)env->slots[i].tag;
        if (duct_has(flags, duct_or(io_ev_error, io_ev_hup))) {
            /* UDP: POLLERR here is a per-destination async ICMP error
             * (e.g. Port Unreachable once some registered peer goes away),
             * not listener socket failure -- getsockopt(SO_ERROR) reads and
             * clears it. Left unread, poll keeps re-reporting POLLERR on
             * every pass and io_ev_read below never runs again, silently
             * refusing every future peer's registration on this listener.
             * A stream listener's own accept socket erroring here is a
             * real fault -- still bail for that case. */
            if (listener->xport_type == x_udp) {
                int sock_err = 0;
                duct_socklen_t err_len = sizeof sock_err;
                duct_discard getsockopt(listener->listen_fd, SOL_SOCKET, SO_ERROR,
                                        (char *)&sock_err, &err_len);
            } else
                break;
        }
        if (duct_has(flags, io_ev_write))
            duct_io_on_dgram_tx_writable(listener);
        if (duct_has(flags, io_ev_read))
            listener->xport_type == x_udp ? duct_io_dgram_rx_drain(listener)
                                          : s_handle_accept(listener);
        break;
    case io_tag_pre_conn:
        auto pre_conn = (duct_pre_conn_t *)env->slots[i].tag;
        if (pre_conn->kind == pre_conn_probe)
            duct_io_on_pre_conn_readable(pre_conn);
        else
            duct_io_on_pre_conn_dialed(pre_conn, s_dial_outcome(pre_conn->fd, env->fds[i].revents));
        break;
    case io_tag_conn:
        auto tag = slot->tag;
        auto revents = env->fds[i].revents;
        duct_io_on_event(&(duct_io_event_t){ io_tag_conn, tag, s_events_flags(revents) });
        /* WSAPoll raises POLLHUP for a peer's FIN whatever the interest, past
         * the EOF read too, so a conn it woke for that alone and the dispatch
         * left with no interest is held out of the wait; a reset then shows
         * once the conn has interest again. Linux raises POLLHUP alone only
         * with both directions shut, which closes the conn in this dispatch,
         * and Darwin raises nothing for an entry with no interest. */
        if (revents == POLLHUP && i < env->n_polled && env->slots[i].tag == tag
            && !env->fds[i].events)
            s_swap(env, i, --env->n_polled);
        break;
    case io_tag_rio_cq:
        duct_unreachable();
    }
}

void duct_events_run_loop(duct_events_env_t *env, bool _Atomic *shutdown)
{
    duct_spin_state_t spin = {};
    bool in_window = true;
    while (!duct_atomic_load(shutdown, acquire)) {
        uint32_t timer_ms = duct_io_on_tick();
#if DUCT_RUNTIME_STATS
        duct_io_rtstat_busy_track(in_window);
#endif
        int timeout = in_window ? 0
                    : duct_io_work_pending() ? 0
                    : duct_io_timer_due_soon() ? 0
                    : timer_ms == DUCT_TIMEOUT_INFINITE ? -1 : (int)timer_ms;
        /* A held-out conn rejoins with its interest, a fresh watch with its first. */
        for (unsigned i = env->n_polled; i < env->n_entries; ++i)
            if (env->fds[i].events)
                s_swap(env, i, env->n_polled++);
        unsigned n_polled = env->n_polled;
        int n;
#ifdef _WIN32
        n = WSAPoll(env->fds, n_polled, timeout);
        duct_do_if(n == SOCKET_ERROR, return);
#else
        do {
            n = poll(env->fds, n_polled, timeout);
        } while (n < 0 && errno == EINTR);
        duct_do_if(n < 0, return);
#endif
        in_window = duct_spin_next(&spin, n > 0, duct_ticks_mono_ns());
        if (n == 0)
            duct_cpu_relax();
        for (unsigned i = 0u; i < n_polled && i < env->n_polled; ++i)
            if (env->fds[i].revents)
                s_events_dispatch(env, i);
    }
}
