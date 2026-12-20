/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_resolve.c
 *  @brief DNS lookup for every platform but Windows.
 *
 *  A detached thread runs one blocking @c duct_resolve_addrinfo. The lookup cannot be
 *  cancelled, so the thread can return after the engine is gone.
 *  @c duct_resolve_cancel_all closes a gate. A thread that finds the gate
 *  closed drops the result and touches no engine state.
 */

#ifndef _WIN32

#include "duct_proto.h"
#include "duct_relay.h"
#include "duct_session.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if DUCT_HAS_NAME_MODULES
#include <link.h>
#endif

/** @brief Fill @p out from the first @c addrinfo result.
 *  @param[out] out  Peer. Written only for @c AF_INET and @c AF_INET6.
 *  @retval true   The family is @c AF_INET or @c AF_INET6.
 *  @retval false  Any other family.
 */
static bool s_peer_from_addrinfo(const struct addrinfo *ai, duct_peer_t *out)
{
    switch (ai->ai_family) {
    case AF_INET6:
        auto a6 = (const struct sockaddr_in6 *)ai->ai_addr;
        *out = (duct_peer_t){ .family = AF_INET6, .port = ntohs(a6->sin6_port) };
        memcpy(out->addr.v6, &a6->sin6_addr, sizeof out->addr.v6);
        break;
    case AF_INET:
        auto a4 = (const struct sockaddr_in *)ai->ai_addr;
        *out = (duct_peer_t){ .family = AF_INET, .port = ntohs(a4->sin_port) };
        memcpy(out->addr.v4, &a4->sin_addr, sizeof out->addr.v4);
        break;
    default:
        return false;
    }
    return true;
}

#if DUCT_HAS_NAME_MODULES
/** @brief Note a program interpreter on the executable: a dynamically linked one carries it. */
static int s_interpreter_of(struct dl_phdr_info *info, [[maybe_unused]] size_t size, void *dynamic)
{
    for (unsigned i = 0u; i < info->dlpi_phnum; ++i)
        if (info->dlpi_phdr[i].p_type == PT_INTERP)
            *(bool *)dynamic = true;
    return 1;
}
#endif

bool duct_resolve_names(void)
{
#if DUCT_HAS_NAME_MODULES
    bool dynamic = false;
    dl_iterate_phdr(s_interpreter_of, &dynamic);
    return dynamic;
#else
    return true;
#endif
}

int duct_resolve_addrinfo(const char *host, const char *port, const struct addrinfo *hints,
                          struct addrinfo **res)
{
    struct addrinfo gated = *hints;
    if (!duct_resolve_names())
        gated.ai_flags |= AI_NUMERICHOST | AI_NUMERICSERV;
    return getaddrinfo(host, port, &gated, res);
}

/** @brief Job handed to the detached DNS resolver thread.
 *  The thread frees it before exiting — nothing joins this thread.
 */
typedef struct {
    char                 host[256];
    char                 port_buf[6];
    unsigned             io_id;
    uint32_t             connect_timeout_ms,
                         gate;               /**< Value of @c s_gate at the job's start.
                                               *  The job posts only while the gate
                                               *  still holds it. */
    duct_conn_intent_t  seed;
} dns_job_t;

/** @brief Gate the resolver threads post through, odd while open.
 *  Opening and closing each add one, so a value names one open stretch and no
 *  later stretch repeats it. */
static uint32_t _Atomic s_gate;

/** @brief Count of threads inside the post section.
 *  The futex word @ref duct_resolve_cancel_all waits on. */
static uint32_t _Atomic s_posters;

/** @brief Open the gate when it is closed.
 *  @return The odd value a job started now posts under.
 */
static uint32_t s_gate_open(void)
{
    uint32_t g = duct_atomic_load(&s_gate, relaxed);
    while (!(g & 1u) && !duct_atomic_cas(weak, &s_gate, &g, g + 1u, relaxed, relaxed))
        ;
    return g | 1u;
}

/** @brief Enter the post section while the gate still holds @p gate.
 *  The poster count rises before the gate is read.
 *  @c duct_resolve_cancel_all closes the gate before it reads the count.
 *  All four accesses are sequentially consistent, so either this thread
 *  reads the gate closed or the cancel reads the raised count.
 *  @retval true   The gate still holds @p gate.
 *  @retval false  The gate has changed. The poster count is dropped, and the
 *                 last poster wakes the waiter.
 */
static bool s_post_enter(uint32_t gate)
{
    duct_atomic_fetch(add, &s_posters, 1u, seq_cst);
    if (duct_atomic_load(&s_gate, seq_cst) == gate)
        return true;
    if (duct_atomic_fetch(sub, &s_posters, 1u, seq_cst) == 1u)
        duct_futex_wake(&s_posters, duct_futex_wake_all);
    return false;
}

/** @brief Leave the post section.
 *  The last thread out of a closed gate wakes @ref duct_resolve_cancel_all. */
static void s_post_leave(void)
{
    if (duct_atomic_fetch(sub, &s_posters, 1u, seq_cst) == 1u
        && !(duct_atomic_load(&s_gate, seq_cst) & 1u))
        duct_futex_wake(&s_posters, duct_futex_wake_all);
}

/** @brief Resolve one job's host and post the result while the gate holds the
 *  job's value. */
static void *s_dns_resolve_thread(void *arg)
{
    duct_thread_block_stop_signals();
    duct_auto_del auto job = (dns_job_t *)arg;
    struct addrinfo *res = nullptr,
                    hints = { .ai_family = AF_UNSPEC,
                              .ai_socktype = job->seed.xport == x_udp_peer ? SOCK_DGRAM : SOCK_STREAM };
    duct_peer_t peer = {};
    bool ok = duct_resolve_addrinfo(job->host, job->port_buf, &hints, &res) == 0
            && res && s_peer_from_addrinfo(res, &peer);
    if (res)
        freeaddrinfo(res);
    if (s_post_enter(job->gate)) {
        if (ok)
            duct_io_post_connect(job->io_id, &peer, &job->seed, job->connect_timeout_ms);
        else
            duct_io_post_connect_failed(job->io_id, &job->seed, rc_dns_fail);
        s_post_leave();
    } else if (job->seed.kind == intent_session) {
        /* The gate closed under the lookup: the seed's proto hold never
         * reaches a message, so it dies here, the way an abandoned dial's
         * would — the proto and its callbacks outlive the engine. */
        duct_session_dial_lost(duct_proto_cfg_of(job->seed.proto), job->seed.user_ctx, rc_closed);
        duct_proto_release(job->seed.proto);
    }
    return nullptr;
}

duct_result_t duct_resolve_start(unsigned io_id, const char *host, uint16_t port,
                                 uint32_t connect_timeout_ms, const duct_conn_intent_t *seed)
{
    duct_auto_del auto job = duct_new(dns_job_t);
    duct_do_if(!job, return rc_no_memory);
    job->seed = *seed;
    size_t hlen = strlen(host) + 1u;
    memcpy(job->host, host, hlen);
    duct_discard snprintf(job->port_buf, sizeof job->port_buf, "%u", (unsigned)port);
    job->io_id = io_id;
    job->connect_timeout_ms = connect_timeout_ms;
    job->gate = s_gate_open();

    pthread_t th;
    int err = pthread_create(&th, nullptr, s_dns_resolve_thread, job);
    duct_do_if(err != 0, return rc_dns_fail);
    /* The thread owns the job from its creation and frees it on every path. */
    duct_discard duct_move(job);
    pthread_detach(th);
    return rc_ok;
}

/* The gate closes ahead of the wait, so a lookup that returns from here on
 * finds it closed and drops its result. The wait covers the post section
 * alone, never the lookup. The post section is an allocation, a lock-free
 * push and a non-blocking wake, so it ends on its own and takes no bound. */
void duct_resolve_cancel_all(void)
{
    uint32_t g = duct_atomic_load(&s_gate, relaxed);
    while ((g & 1u) && !duct_atomic_cas(weak, &s_gate, &g, g + 1u, seq_cst, relaxed))
        ;
    uint32_t n = 0u;
    while ((n = duct_atomic_load(&s_posters, seq_cst)) != 0u)
        duct_futex_wait(&s_posters, n, DUCT_TIMEOUT_INFINITE);
}

#endif
