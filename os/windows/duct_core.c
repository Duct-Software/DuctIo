/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_core.c
 *  @brief Windows side of the memory, wait and thread primitives.
 *
 *  Stores the page size and the active CPU count, pins a thread to one logical
 *  CPU of each physical core in group 0, and performs the anonymous mappings,
 *  the address wait and the console stop hook. Starts Winsock 2.2 and resolves
 *  @c WSARecvMsg while probing UDP segmentation.
 */

#include "duct_core.h"

#include "duct_xport.h"

#include <winsock2.h>
#include <windows.h>
#include <pthread.h>

size_t pg_size;
unsigned cpu_count;

/** @brief @c WSARecvMsg resolved by @c s_probe_udp. Null when the lookup failed. */
static LPFN_WSARECVMSG s_wsa_recvmsg;
/** @brief Stack acceptance of @c UDP_SEND_MSG_SIZE, recorded by @c s_probe_udp. */
static bool s_gso;

LPFN_WSARECVMSG duct_x_wsa_recvmsg(void)
{
    return s_wsa_recvmsg;
}

bool duct_x_has_gso(void)
{
    return s_gso;
}

/**
 *  @name CPU pin pool
 *  One slot is one physical core in processor group 0. The pool is filled from
 *  the process affinity mask before any thread is pinned.
 *  @{
 */
typedef struct {
    KAFFINITY avail,        /**< Cpus of group 0 this process may run on. Zero marks the pool unfilled. */
              core[64];     /**< Per cpu, the mask of every logical cpu sharing its physical core. */
} pin_pool_t;

/** @brief CPUs this process may pin onto, and the sibling mask of each core.
 *  The first call reads the process affinity mask and the processor-core topology.
 *  A process that spans several processor groups is refused: @c avail stays 0
 *  and pinning stays off. Only group 0 is recorded. A topology buffer that is
 *  too small leaves each CPU as its own core.
 *  @return The pool. @c avail of 0 means it is still unfilled.
 */
static const pin_pool_t *s_pin_pool(void)
{
    static pin_pool_t pool;
    if (pool.avail != 0)
        return &pool;

    DWORD_PTR proc,
              sys;
    BOOL ok = GetProcessAffinityMask(GetCurrentProcess(), &proc, &sys);
    duct_do_if(!ok, return &pool);

    /* Each cpu maps to its individual core until the topology query refines it; a
     * buffer too small for the reply leaves this standing and hands out one
     * slot per logical cpu. */
    for (unsigned cpu = 0u; cpu < 64u; ++cpu)
        pool.core[cpu] = (KAFFINITY)1 << cpu;

    alignas(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX) char buf[8192];
    DWORD len = sizeof buf;
    if (GetLogicalProcessorInformationEx(
            RelationProcessorCore, (SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *)buf, &len))
        for (DWORD off = 0u; off < len; ) {
            auto rec = (SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *)(buf + off);
            /* Advancing by a zero Size never terminates the walk. */
            if (rec->Size == 0u)
                break;
            off += rec->Size;
            /* SetThreadIdealProcessor addresses the calling thread's own group,
             * so only group 0 is usable. A core record carries exactly one. */
            if (rec->Processor.GroupMask[0].Group != 0)
                continue;
            KAFFINITY m = rec->Processor.GroupMask[0].Mask;
            for (unsigned cpu = 0u; cpu < 64u; ++cpu)
                if (m & ((KAFFINITY)1 << cpu))
                    pool.core[cpu] = m;
        }

    pool.avail = (KAFFINITY)proc;
    return &pool;
}

/** @brief Logical CPU for pin slot @p slot.
 *  Slots count distinct sibling masks in ascending CPU order.
 *  @return The logical CPU. -1 when @p slot is past the last core.
 */
static int s_pin_cpu_at(unsigned slot)
{
    auto pool = s_pin_pool();
    KAFFINITY taken = 0;
    unsigned n = 0u;
    for (unsigned cpu = 0u; cpu < 64u; ++cpu) {
        KAFFINITY bit = (KAFFINITY)1 << cpu;
        if (!(pool->avail & bit) || (taken & bit))
            continue;
        taken |= pool->core[cpu];
        if (n++ == slot)
            return (int)cpu;
    }
    return -1;
}
/** @} */

/** @brief Resolve @c WSARecvMsg and test UDP send segmentation.
 *  Uses one throwaway UDP socket. @c s_wsa_recvmsg stays null when the socket
 *  or the extension lookup fails. @c s_gso becomes true when
 *  @c UDP_SEND_MSG_SIZE is accepted.
 */
static void s_probe_udp(void)
{
    auto probe = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    duct_do_if(probe == INVALID_SOCKET, return);
    s_wsa_recvmsg =
        (LPFN_WSARECVMSG)duct_x_wsa_ext_pfn(probe, (GUID)WSAID_WSARECVMSG);
    /* Only a stack that segments sends answers this option. */
    DWORD seg = 0u;
    int rc = getsockopt(probe, IPPROTO_UDP, UDP_SEND_MSG_SIZE,
                        (char *)&seg, &(int){ sizeof seg });
    closesocket(probe);
    duct_do_if(rc != 0, return);
    s_gso = true;
}

static void duct_ctor(void) __attribute__((constructor(DUCT_CTOR_PRI_CORE)));
/** @brief Core-tier process startup.
 *  Runs as a constructor at @c DUCT_CTOR_PRI_CORE, before @c main.
 *  Stores the page size, or 4096 when @c GetSystemInfo reports 0, and the active
 *  CPU count across all processor groups, or 0 when @c GetActiveProcessorCount returns 0.
 *  Fills the pin pool, starts Winsock 2.2, and probes UDP segmentation.
 */
static void duct_ctor(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    pg_size = si.dwPageSize ? (size_t)si.dwPageSize : 4096u;

    DWORD n = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    cpu_count = n ? (unsigned)n : 0u;
    /* Primes the pin pool while the map is still the one every later bind
     * resolves against: a SetProcessAffinityMask after this point cannot shift
     * a slot onto a cpu another thread already holds. */
    duct_discard s_pin_pool();
    duct_discard WSAStartup(MAKEWORD(2, 2), &(WSADATA){});
    s_probe_udp();
}

/** @brief Winsock teardown.
 *  A destructor at @c DUCT_CTOR_PRI_CORE runs after a destructor at
 *  @c DUCT_CTOR_PRI_STATE, so sockets stay usable through state teardown.
 */
static void duct_dtor(void) __attribute__((destructor(DUCT_CTOR_PRI_CORE)));
static void duct_dtor(void)
{
    duct_discard WSACleanup();
}

/** @brief Allocate at least @p size bytes as @c VirtualAlloc type @p type.
 *  @p protect is the page protection. The length is rounded up to the page size.
 *  @return A handle with @c base and @c size. A zeroed handle when @p size is 0,
 *          the rounded length overflows, or @c VirtualAlloc fails.
 */
static duct_vm_handle_t s_vm_map(size_t size, DWORD type, DWORD protect)
{
    duct_do_if(size == 0, return (duct_vm_handle_t){});
    auto aligned_size = duct_align_up(size, pg_size);
    duct_do_if(aligned_size == 0, return (duct_vm_handle_t){});
    auto p = VirtualAlloc(nullptr, aligned_size, type, protect);
    return p ? (duct_vm_handle_t){ p, aligned_size }
             : (duct_vm_handle_t){};
}

duct_vm_handle_t duct_vm_new(size_t size)
{
    return s_vm_map(size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
}

duct_vm_handle_t duct_vm_reserve(size_t size)
{
    return s_vm_map(size, MEM_RESERVE, PAGE_NOACCESS);
}

duct_vm_handle_t duct_vm_reserve_lazy(size_t size)
{
    return s_vm_map(size, MEM_RESERVE, PAGE_NOACCESS);
}

/* MEM_COMMIT, then VirtualLock. A refusal with ERROR_WORKING_SET_QUOTA is tried
 * once more after the process working set is raised by size. A range that stays
 * unlocked is decommitted. */
duct_result_t duct_vm_lock(void *base, size_t size)
{
    auto committed = VirtualAlloc(base, size, MEM_COMMIT, PAGE_READWRITE);
    duct_do_if(!committed, return rc_no_memory);
    bool locked = VirtualLock(base, size) != 0;
    if (!locked && GetLastError() == ERROR_WORKING_SET_QUOTA) {
        SIZE_T low, high;
        locked = GetProcessWorkingSetSize(GetCurrentProcess(), &low, &high)
              && SetProcessWorkingSetSize(GetCurrentProcess(), low + size, high + size)
              && VirtualLock(base, size);
    }
    if (locked)
        return rc_ok;
    duct_discard VirtualFree(base, size, MEM_DECOMMIT);
    return rc_no_memory;
}

void duct_vm_del(duct_vm_handle_t *h)
{
    duct_do_if(!h->base || h->size == 0, return);
    VirtualFree(h->base, 0, MEM_RELEASE);
    *h = (duct_vm_handle_t){};
}

/* DiscardVirtualMemory drops the contents and leaves the range committed.
 * The next access demand-zeros the pages. */
void duct_vm_discard(void *base, size_t size)
{
    if (size)
        duct_discard DiscardVirtualMemory(base, size);
}

duct_result_t duct_vm_commit(void *base, size_t size)
{
    void *ok = VirtualAlloc(base, size, MEM_COMMIT, PAGE_READWRITE);
    duct_do_if(!ok, return rc_no_memory);
    return rc_ok;
}

void duct_vm_decommit(void *base, size_t size)
{
    if (size)
        duct_discard VirtualFree(base, size, MEM_DECOMMIT);
}

void duct_vm_reuse([[maybe_unused]] void *base, [[maybe_unused]] size_t size)
{
}

/* The cpu returned is the thread's ideal processor; the scheduler stays free to
 * run the thread on any other. */
int duct_thread_bind_cpu(unsigned cpu_index)
{
    int cpu = s_pin_cpu_at(cpu_index);
    duct_do_if(cpu < 0, return -1);
    return SetThreadIdealProcessor(GetCurrentThread(), (DWORD)cpu) != (DWORD)-1 ? cpu : -1;
}

void duct_thread_set_name(const char *name)
{
    duct_discard pthread_setname_np(pthread_self(), name);
}

/* Console events arrive on a thread the system starts, so there is no signal mask. */
void duct_thread_block_stop_signals(void)
{
}

/** @brief How long a close-console handler waits, in milliseconds.
 *  Windows ends the process when the close handler returns, so the wait stays
 *  inside the time Windows allows the handler to run.
 */
static constexpr DWORD s_close_hold_ms = 4000u;

/** @brief Console control handler.
 *  @c CTRL_CLOSE_EVENT waits @c s_close_hold_ms after recording the stop,
 *  because returning from @c CTRL_CLOSE_EVENT ends the process.
 *  @retval TRUE   @c CTRL_C_EVENT, @c CTRL_BREAK_EVENT or @c CTRL_CLOSE_EVENT.
 *                 The stop request is recorded.
 *  @retval FALSE  Any other event. The next handler receives it.
 */
static BOOL WINAPI s_on_console_event(DWORD type)
{
    switch (type) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
        duct_on_stop_signal();
        return TRUE;
    case CTRL_CLOSE_EVENT:
        duct_on_stop_signal();
        Sleep(s_close_hold_ms);
        return TRUE;
    default:
        return FALSE;
    }
}

void duct_stop_hook_arm(void)
{
    duct_discard SetConsoleCtrlHandler(s_on_console_event, TRUE);
}

void duct_stop_hook_disarm(void)
{
    duct_discard SetConsoleCtrlHandler(s_on_console_event, FALSE);
}

/** @brief Convert @p ft to nanoseconds.
 *  @p ft counts 100 ns ticks.
 *  @return The tick count times 100.
 */
static uint64_t s_filetime_ns(FILETIME ft)
{
    return ((uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime) * 100u;
}

duct_cpu_time_t duct_process_cpu(void)
{
    FILETIME created,
             exited,
             kernel,
             user;
    duct_cpu_time_t cpu = {};
    if (GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
        cpu = (duct_cpu_time_t){ .user_ns = s_filetime_ns(user), .kernel_ns = s_filetime_ns(kernel) };
    return cpu;
}

bool duct_futex_wait(void *addr, uint32_t expected, uint32_t timeout_ms)
{
    uint32_t exp = expected;
    /* WaitOnAddress returns TRUE both when woken and when *addr already
     * differs from exp. For WaitOnAddress, 0 means non-blocking poll,
     * whereas DUCT_TIMEOUT_INFINITE (0) requests blocking indefinitely. */
    return WaitOnAddress(addr, &exp, sizeof exp,
                         timeout_ms == DUCT_TIMEOUT_INFINITE
                         ? INFINITE : timeout_ms) != FALSE;
}

void duct_futex_wake(void *addr, uint32_t count)
{
    count > 1u ? WakeByAddressAll(addr) : WakeByAddressSingle(addr);
}

#if !DUCT_HAS_MEMSET_EXPLICIT
void duct_secure_zero(void *p, size_t n)
{
    if (p && n)
        SecureZeroMemory(p, n);
}
#endif
