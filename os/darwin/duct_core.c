/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov, Olzhas Zharasbayev */

/** @file duct_core.c
 *  @brief Darwin side of the memory, wait and thread primitives.
 *
 *  Stores the page size and the online CPU count, raises the descriptor limit,
 *  and performs the anonymous mappings, the address wait and the stop-signal
 *  hook. Pinning is not available. Tun offload and UDP segmentation are reported
 *  absent.
 */

#define __STDC_WANT_LIB_EXT1__ 1

#include "duct_core.h"
#include "duct_logger.h"
#include "duct_xport.h"

#include <errno.h>
#include <limits.h>
#include <os/os_sync_wait_on_address.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>

size_t pg_size = 4096u;
unsigned cpu_count = 1u;

duct_result_t duct_x_vnet_offload([[maybe_unused]] int fd) { return rc_not_supported; }

bool duct_x_has_gso(void) { return false; }
size_t duct_x_vnet_hdr_len([[maybe_unused]] int fd) { return 0u; }

static void duct_ctor(void) __attribute__((constructor));
/** @brief Process startup.
 *  Runs as a constructor before @c main.
 *  Stores the page size, or 4096 when @c sysconf of @c _SC_PAGESIZE fails, and
 *  the online CPU count, or 1 when @c sysconf of @c _SC_NPROCESSORS_ONLN fails.
 *  Raises the soft descriptor limit to the smaller of the hard limit and
 *  @c OPEN_MAX. @c setrlimit rejects a soft limit of @c RLIM_INFINITY, the
 *  usual hard value here. Aborts when the limit is still below
 *  @c duct_runtime_max_fds.
 */
static void duct_ctor(void)
{
    long n = sysconf(_SC_PAGESIZE);
    pg_size = n > 0 ? (size_t)n : 4096u;
    n = sysconf(_SC_NPROCESSORS_ONLN);
    cpu_count = n > 0 ? (unsigned)n : 1u;
    struct rlimit fds;
    if (getrlimit(RLIMIT_NOFILE, &fds) == 0) {
        rlim_t ceiling = duct_min(fds.rlim_max, (rlim_t)OPEN_MAX),
               limit = fds.rlim_cur;
        if (limit < ceiling
            && setrlimit(RLIMIT_NOFILE, &(struct rlimit){ ceiling, fds.rlim_max }) == 0)
            limit = ceiling;
        if (limit < duct_runtime_max_fds)
            duct_diag("descriptor limit %llu is under the %u a full engine holds",
                      (unsigned long long)limit, duct_runtime_max_fds);
        duct_fatal(limit < duct_runtime_max_fds);
    }
}

/** @brief Map at least @p size bytes with protection @p prot.
 *  The length is rounded up to the page size from @c sysconf. The mapping is
 *  private and anonymous.
 *  @return A handle with @c base and @c size. A zeroed handle when @p size is 0,
 *          the page size or the rounded length is 0, or @c mmap fails.
 */
static duct_vm_handle_t s_vm_map(size_t size, int prot)
{
    duct_do_if(size == 0, return (duct_vm_handle_t){});
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    duct_do_if(!page, return (duct_vm_handle_t){});
    size_t aligned = duct_align_up(size, page);
    duct_do_if(!aligned, return (duct_vm_handle_t){});
    void *base = mmap(nullptr, aligned, prot, MAP_PRIVATE | MAP_ANON, -1, 0);
    return base == MAP_FAILED ? (duct_vm_handle_t){}
                              : (duct_vm_handle_t){ .base = base, .size = aligned };
}

duct_vm_handle_t duct_vm_new(size_t size)
{
    return s_vm_map(size, PROT_READ | PROT_WRITE);
}

duct_vm_handle_t duct_vm_reserve(size_t size)
{
    return s_vm_map(size, PROT_NONE);
}

duct_vm_handle_t duct_vm_reserve_lazy(size_t size)
{
    return s_vm_map(size, PROT_READ | PROT_WRITE);
}

/* mprotect to read/write, then mlock. MADV_ZERO_WIRED_PAGES is applied and its
 * result is ignored. A failure of either call unlocks the range and makes it
 * inaccessible. */
duct_result_t duct_vm_lock(void *base, size_t size)
{
    if (mprotect(base, size, PROT_READ | PROT_WRITE) == 0 && mlock(base, size) == 0) {
        duct_discard madvise(base, size, MADV_ZERO_WIRED_PAGES);
        return rc_ok;
    }
    duct_discard munlock(base, size);
    duct_discard mprotect(base, size, PROT_NONE);
    return rc_no_memory;
}

void duct_vm_del(duct_vm_handle_t *h)
{
    duct_do_if(!h->base || !h->size, return);
    munmap(h->base, h->size);
    *h = (duct_vm_handle_t){};
}

/* MADV_FREE_REUSABLE lets the kernel reclaim the pages. A page written again
 * before reclaim keeps its data, so the reuse does not call MADV_FREE_REUSE. */
void duct_vm_discard(void *base, size_t size)
{
    if (size)
        duct_discard madvise(base, size, MADV_FREE_REUSABLE);
}

duct_result_t duct_vm_commit([[maybe_unused]] void *base, [[maybe_unused]] size_t size)
{
    return rc_ok;
}

void duct_vm_decommit(void *base, size_t size)
{
    duct_vm_discard(base, size);
}

void duct_vm_reuse(void *base, size_t size)
{
    if (size)
        duct_discard madvise(base, size, MADV_FREE_REUSE);
}

int duct_thread_bind_cpu([[maybe_unused]] unsigned cpu_index)
{
    return -1; /* Darwin's affinity tags are advisory; pinning defaults off. */
}

void duct_thread_set_name(const char *name)
{
    duct_discard pthread_setname_np(name);
}

bool duct_futex_wait(void *addr, uint32_t expected, uint32_t timeout_ms)
{
    for (;;) {
        int rc = timeout_ms == DUCT_TIMEOUT_INFINITE
            ? os_sync_wait_on_address(addr, expected, sizeof expected,
                                      OS_SYNC_WAIT_ON_ADDRESS_NONE)
            : os_sync_wait_on_address_with_timeout(addr, expected, sizeof expected,
                                                   OS_SYNC_WAIT_ON_ADDRESS_NONE,
                                                   OS_CLOCK_MACH_ABSOLUTE_TIME,
                                                   (uint64_t)timeout_ms * 1000000ull);
        if (rc >= 0)
            return true;
        if (errno != EINTR && errno != EFAULT)
            return false;
        /* os_sync can fail copyin transiently. Re-read before
         * retrying so a publication does not leave the waiter parked. */
        if (atomic_load_explicit((uint32_t _Atomic *)addr, memory_order_acquire) != expected)
            return true;
    }
}

void duct_futex_wake(void *addr, uint32_t count)
{
    if (count == duct_futex_wake_all) {
        duct_discard os_sync_wake_by_address_all(addr, sizeof(uint32_t),
                                                OS_SYNC_WAKE_BY_ADDRESS_NONE);
        return;
    }
    for (uint32_t i = 0u; i < count; ++i)
        if (os_sync_wake_by_address_any(addr, sizeof(uint32_t), OS_SYNC_WAKE_BY_ADDRESS_NONE) < 0)
            return;
}

/** @brief Signals the stop hook handles and engine threads block. */
static const int s_stop_signals[] = { SIGINT, SIGTERM, SIGHUP };

static constexpr unsigned s_stop_count = sizeof s_stop_signals / sizeof *s_stop_signals;

/** @brief Handlers replaced by @c duct_stop_hook_arm. */
static struct sigaction s_stop_previous[s_stop_count];

void duct_thread_block_stop_signals(void)
{
    sigset_t stop;
    sigemptyset(&stop);
    for (unsigned i = 0u; i < s_stop_count; ++i)
        sigaddset(&stop, s_stop_signals[i]);
    duct_discard pthread_sigmask(SIG_BLOCK, &stop, nullptr);
}

/** @brief Handler for the stop signals.
 *  Saves @c errno, calls @c duct_on_stop_signal, then restores @c errno.
 *  Uninstrumented under ThreadSanitizer: the runtime is not reentrant from
 *  a signal handler.
 */
duct_no_tsan static void s_on_stop_signal([[maybe_unused]] int signo)
{
    int saved = errno;
    duct_on_stop_signal();
    errno = saved;
}

void duct_stop_hook_arm(void)
{
    struct sigaction act = { .sa_handler = s_on_stop_signal, .sa_flags = SA_RESTART };
    sigemptyset(&act.sa_mask);
    for (unsigned i = 0u; i < s_stop_count; ++i)
        duct_discard sigaction(s_stop_signals[i], &act, &s_stop_previous[i]);
}

void duct_stop_hook_disarm(void)
{
    for (unsigned i = 0u; i < s_stop_count; ++i)
        duct_discard sigaction(s_stop_signals[i], &s_stop_previous[i], nullptr);
}

/** @brief Convert @p tv to nanoseconds.
 *  @return @c tv_sec * 1000000000 + @c tv_usec * 1000.
 */
static uint64_t s_timeval_ns(struct timeval tv)
{
    return (uint64_t)tv.tv_sec * 1000000000ull + (uint64_t)tv.tv_usec * 1000u;
}

duct_cpu_time_t duct_process_cpu(void)
{
    struct rusage ru = {};
    duct_discard getrusage(RUSAGE_SELF, &ru);
    return (duct_cpu_time_t){ .user_ns = s_timeval_ns(ru.ru_utime), .kernel_ns = s_timeval_ns(ru.ru_stime) };
}

#if !DUCT_HAS_MEMSET_EXPLICIT
void duct_secure_zero(void *p, size_t n)
{
    if (!p || !n)
        return;
#ifdef __STDC_LIB_EXT1__
    duct_discard memset_s(p, n, 0, n);
#elif DUCT_HAS_EXPLICIT_BZERO
    explicit_bzero(p, n);
#else
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0u; i < n; ++i)
        vp[i] = 0u;
#endif
}
#endif
