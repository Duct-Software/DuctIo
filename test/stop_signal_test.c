/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

/**
 *  @file stop_signal_test.c
 *  @brief The stop-signal path survives landing inside an instrumented atomic.
 *
 * A stop signal may arrive while the receiving thread is inside an
 * instrumented atomic; the handler then runs on that same thread. The
 * sanitizer runtime is not reentrant from a handler, so the stop path
 * compiles uninstrumented — were it instrumented, the handler's atomic
 * store could deadlock on the runtime's slot locks and the process would
 * never leave. Each child parks its main thread in a spin of instrumented
 * atomics while a shooter thread delivers SIGINT, and the engine must
 * still come down inside the alarm bound.
 */

#include "duct.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static constexpr unsigned n_children = 16u;
static constexpr unsigned spin_rounds = 10'000'000u;
static constexpr unsigned n_shots = 500u;
static constexpr unsigned child_bound_s = 15u;

/* 0 while shots may still fly, 1 once the wait has returned. */
static unsigned _Atomic s_shots_open;

/** @brief Deliver SIGINT to the process until the run is over.
 *  Blocks the stop signals first, so every shot lands on the main thread —
 *  the engine's own threads block them by construction.
 */
static void *s_shooter(void *arg)
{
    duct_discard arg;
    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGINT);
    duct_discard pthread_sigmask(SIG_BLOCK, &stop, nullptr);
    struct timespec gap = { .tv_sec = 0, .tv_nsec = 100'000 };
    for (unsigned k = 0u; k < n_shots; ++k) {
        if (duct_atomic_load(&s_shots_open, relaxed) != 0u)
            return nullptr;
        duct_discard kill(getpid(), SIGINT);
        nanosleep(&gap, nullptr);
    }
    return nullptr;
}

/** @brief One run: launch, arm, storm the spin, come down, leave. */
static void s_child(void)
{
    alarm(child_bound_s);
    duct_engine_cfg_t cfg = { .io_threads = 1u, .workers = 1u };
    auto engine = duct_engine_launch(&cfg);
    if (!engine)
        _exit(2);
    duct_discard duct_engine_stop_on_signals(engine);
    pthread_t shooter;
    if (pthread_create(&shooter, nullptr, s_shooter, nullptr) != 0) {
        duct_engine_destroy(engine);
        _exit(3);
    }
    unsigned _Atomic spin = 0u;
    for (unsigned i = 0u; i < spin_rounds; ++i)
        duct_atomic_fetch(add, &spin, 1u, relaxed);
    duct_engine_wait_request(engine);
    duct_atomic_store(&s_shots_open, 1u, release);
    pthread_join(shooter, nullptr);
    alarm(0);
    duct_engine_destroy(engine);
    _exit(0);
}

static const char *tc_signal_storm(void)
{
    for (unsigned r = 0u; r < n_children; ++r) {
        pid_t pid = fork();
        if (pid == 0)
            s_child();
        int status = 0;
        duct_discard waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            static char msg[64];
            snprintf(msg, sizeof msg, "child %u left with status %d", r, status);
            return msg;
        }
    }
    return nullptr;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    auto err = tc_signal_storm();
    if (err) {
        fprintf(stderr, "stop_signal: %s\n", err);
        return 1;
    }
    printf("stop_signal: %u children rode the storm down\n", n_children);
    return 0;
}
