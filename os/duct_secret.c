/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_secret.c
 *  @brief Locked-page arena for @c duct_new_secret blocks.
 *
 *  Seven slot classes, 64 to 4096 bytes, each a pool over its own reservation,
 *  built by the first secret of its class. A page is locked when the pool
 *  grows into it, and excluded from core files when the platform can do so,
 *  until the process ends. Nothing sweeps these pools. The free-list links
 *  sit in their own array: a pop reads the top slot's link while another
 *  thread may already own the slot and write its object over it. A lock the
 *  system refuses ends the growth of its class.
 *
 *  A slot holds the 8-byte @c duct_alloc_hdr_t at its first byte and the
 *  object behind it, and comes out zeroed. A fresh page reads zero, and
 *  @c duct_secret_release wipes the header and the object before the slot
 *  goes back. A secret the arena does not take stays on the heap, marked
 *  secret and wiped at its release: a block aligned past 8 or over 4088
 *  bytes, a class whose pages are spent or whose lock was refused, a pool
 *  whose build failed, and any block of an AddressSanitizer build.
 */

#include "duct_core.h"
#include "duct_x_slot.h"

/** @brief Slot classes, numbered 1 to 7; class 0 marks a block on the heap. */
enum : unsigned { s_classes = 7u };
static_assert(s_classes < 1u << alloc_arena_bits, "a class number fits the arena field of the header");

/** @brief AddressSanitizer keeps every secret on the heap.
 *  The sanitizer tracks a heap block and reports its use after the release.
 *  A slot returns to its class at once, inside a mapping the sanitizer does
 *  not track. GCC spells the build __SANITIZE_ADDRESS__; a clang build
 *  answers __has_feature instead.
 */
#if defined(__SANITIZE_ADDRESS__) || duct_has_feature(address_sanitizer)
static constexpr bool s_sanitized = true;
#else
static constexpr bool s_sanitized = false;
#endif

/** @brief Pool of each slot class.
 *  Index 0 is unused. A class stays null until its first secret builds the pool.
 */
static duct_x_slot_pool_t *_Atomic s_pools[s_classes + 1u];

/** @brief Slot size of class @p c.
 *  @return 64 bytes for class 1, doubling each class up to 4096 for class 7.
 */
static size_t s_slot_size(unsigned c)
{
    return (size_t)1u << (c + 5u);
}

/** @brief Slots of class @p c on one page.
 *  @return The page size divided by the slot size.
 */
static uint32_t s_per_page(unsigned c)
{
    return (uint32_t)(duct_page_size() / s_slot_size(c));
}

/** @brief Page count of the reservation for class @p c.
 *  @return Enough pages for @c duct_runtime_max_conns slots, plus one.
 */
static uint32_t s_run_pages(unsigned c)
{
    size_t page = duct_page_size();
    return (uint32_t)(((size_t)duct_runtime_max_conns * s_slot_size(c) + page - 1u) / page + 1u);
}

/** @brief Smallest class whose slot holds @p total bytes.
 *  @return The class, 1 through 7. 0 when @p total is above 4096.
 */
static unsigned s_class(size_t total)
{
    unsigned c = 1u;
    while (c <= s_classes && s_slot_size(c) < total)
        ++c;
    return c <= s_classes ? c : 0u;
}

/** @brief Lock one page of a class pool's reserved range.
 *  @retval rc_ok         The page is readable, writable and locked.
 *  @retval rc_no_memory  Commit or lock failed. The class grows no further.
 *  @see duct_vm_lock
 */
static duct_result_t
s_lock([[maybe_unused]] void *ctx, void *base, size_t bytes, [[maybe_unused]] uintptr_t *cookie)
{
    return duct_vm_lock(base, bytes);
}

/** @brief Pool of class @p c, built and published by the first caller.
 *  A chunk is one page of @c s_per_page slots. The range is @c s_run_pages
 *  pages, reserved for @c s_lock to open one page at a time.
 *  @return The pool. @c nullptr when it cannot be built.
 */
static duct_x_slot_pool_t *s_pool_of(unsigned c)
{
    auto pool = duct_atomic_load(&s_pools[c], acquire);
    if (pool)
        return pool;
    duct_auto_del auto fresh = duct_new(duct_x_slot_pool_t);
    duct_do_if(!fresh, return nullptr);
    uint32_t per = s_per_page(c);
    bool ok = duct_x_slot_pool_init(fresh, s_run_pages(c) * per, (uint32_t)s_slot_size(c), 0u, 0u,
                                    per, (duct_x_slot_hooks_t){ .up = s_lock, .reserve = true });
    duct_do_if(!ok, return nullptr);
    return duct_x_slot_pool_publish(&s_pools[c], duct_move(fresh));
}

/** @brief Pop a free slot of class @p c.
 *  The pool grows by one page when none is free.
 *  @return The slot. @c nullptr when the pool cannot be built or the class has no free slot.
 */
static unsigned char *s_slot(unsigned c)
{
    auto pool = s_pool_of(c);
    duct_do_if(!pool, return nullptr);
    uint32_t i = duct_x_slot_acquire(pool);
    return i == treiber_empty ? nullptr : (unsigned char *)duct_x_slot_data(pool, i);
}

void *duct_secret_adopt(void *obj)
{
    auto h = duct_block_hdr(obj);
    /* Set ahead of every exit: a block left on the heap is wiped by its release. */
    h->secret = 1;
    /* A slot starts on a multiple of 64, so its object sits on 8 modulo 16: a block aligned wider stays. */
    unsigned c = s_sanitized || ((uintptr_t)obj & 15u) != 8u ? 0u : s_class(sizeof *h + h->size);
    auto slot = c ? s_slot(c) : nullptr;
    duct_do_if(!slot, return obj);
    /* Nothing is copied: duct_new zeroed the object and the caller has written none of it. */
    auto moved = (duct_alloc_hdr_t *)slot;
    moved->arena = c;
    moved->back = 1u;
    moved->secret = 1;
    moved->size = h->size;
    duct_atomic_store(&moved->holders, (uint8_t)1u, relaxed);
    free((unsigned char *)obj - (size_t)h->back * sizeof *h);
    return slot + sizeof *h;
}

duct_zero_regs bool duct_secret_release(void *obj)
{
    auto h = duct_block_hdr(obj);
    unsigned c = h->arena;
    size_t size = h->size;
    if (!c) {
        /* A heap block keeps its header: duct_del reads back from it for the free. */
        duct_secure_zero(obj, size);
        return true;
    }
    /* A slot is wiped whole, header included. The next secret finds it zero. */
    duct_secure_zero(h, sizeof *h + size);
    auto pool = duct_atomic_load(&s_pools[c], acquire);
    duct_x_slot_release(pool, duct_x_slot_index(pool, h));
    return false;
}
