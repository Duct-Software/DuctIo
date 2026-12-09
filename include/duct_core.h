/*  SPDX-License-Identifier: Apache-2.0  */
/*  Copyright (c) 2026 Duct Software, author: Constantin Papizh  */

/** @file duct_core.h
 *  @brief Base facilities the rest of the engine calls.
 *
 *  Guards and attributes, logging with a pluggable logger, type-checked atomic
 *  and bit operations, checked arithmetic, and endian loads and stores.
 *  Allocation with a holder count, secret blocks, virtual memory, futex waits,
 *  threads and the stop hook. The rest of the functions live in @c src and @c os.
 */

#ifndef DUCT_CORE_H
#define DUCT_CORE_H

#include "duct_build_config.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <stdbool.h>

#include "duct_types.h"

/** @brief Void cast for a discarded result. */
#define duct_discard (void)

/** @brief Non-null assumption for the listed arguments, as a compiler attribute.
 *
 *  Marks the arguments at the 1-based indices as never null, so the compiler
 *  may drop their later null checks.
 *
 *  @param ...  1-based indices of the arguments that are never null.
 */
#if defined(__GNUC__) || defined(__clang__)
    #define duct_nonnull(...) __attribute__((nonnull(__VA_ARGS__)))
#else
    #define duct_nonnull(...)
#endif

#if DUCT_HAS_ZERO_CALL_USED_REGS
    /** @brief Attribute that zeroes the call-clobbered registers a function has used, on return.
     *
     *  Put the attribute on a function that held secrets in registers: keys, credentials,
     *  tokens, plaintexts.
     */
    #define duct_zero_regs __attribute__((zero_call_used_regs("used")))
#else
    #define duct_zero_regs
#endif

/** @brief printf format check of a variadic function, as a compiler attribute.
 *
 *  The compiler then checks that every argument after the format string has the
 *  type the format asks for.
 *  @param f  1-based index of the printf format argument.
 *  @param a  1-based index of the first argument the format consumes.
 */
#if defined(__MINGW32__) && defined(__MINGW_GNU_PRINTF)
    #define duct_printf_like(f, a) __MINGW_GNU_PRINTF(f, a)
#elif defined(__GNUC__) || defined(__clang__)
    #define duct_printf_like(f, a) __attribute__((format(printf, f, a)))
#else
    #define duct_printf_like(f, a)
#endif

/** @brief Criticality of a log line, oldest first: the index is the severity,
 *  so a runtime floor filters with one compare. The level of a line decides
 *  its word on a plain sink and the color of the line on a colored console.
 */
typedef enum duct_log_lvl : uint8_t {
    duct_log_lvl_fatal,   /**< duct_fatal — bold white on red. */
    duct_log_lvl_err,     /**< duct_log_err — bold red. */
    duct_log_lvl_warn,    /**< a warn line — yellow. */
    duct_log_lvl_info,    /**< duct_log — gray. */
    duct_log_lvl_dbg,     /**< a dbg line — faint. */
} duct_log_lvl_t;

/** @brief Write one timestamped line at the level @p lvl and with the module
 *  @p tag; the process decides where the line goes.
 *
 *  A line opens with the RFC-styled local time to the millisecond and a space.
 *  A tag that is not null renders as @c "[tag]" right after, the pad after the
 *  closing bracket holding the field at sixteen columns; a null tag leaves the
 *  field out. On a plain sink — a file, or a stream the color verdict turned
 *  down — the level word follows over five columns; a colored console leaves
 *  the word out and carries the level in the color of the whole line.
 *
 *  The sink is the process's to name. With a logger installed, the line joins
 *  the engine's batch and @c write of the @ref duct_logger_t receives the
 *  batch's whole runs; with no logger, the level picks the console stream —
 *  @c info, @c dbg and @c warn read on @c stdout, @c err and @c fatal on
 *  @c stderr.
 *
 *  The stamp comes from the calling thread's wall clock and formats the month,
 *  the day, the hour and the minute once per minute. The platform can reject
 *  the second that opens a minute; every stamp of that minute then carries
 *  @c 000 00 00:00: in its place. A line holds at most 1023 bytes, newline
 *  included; the call cuts a longer text and ends it with @c "...".
 *
 *  @param tag  Module tag of the line without brackets, null for none.
 *  @param lvl  Criticality of the line.
 *  @param fmt  printf format of the text after the fixed header, without a newline.
 *  @param ...  Arguments of @p fmt.
 */
duct_nonnull(3) void duct_log(const char *tag, duct_log_lvl_t lvl,
                              const char *fmt, ...) duct_printf_like(3, 4);

/** @brief Write one timestamped line the way @c duct_log formats it, with no
 *  batch: the line leaves the calling thread at once.
 *
 *  With a logger installed, @c write and @c flush of the @ref duct_logger_t
 *  run back to back on the calling thread; with no logger, the level picks the
 *  console stream as @c duct_log does. The call exists for the line that must
 *  not wait for a batch — the fatal note of @c duct_fatal.
 *
 *  @param tag  Module tag of the line without brackets, null for none.
 *  @param lvl  Criticality of the line.
 *  @param fmt  printf format of the text after the fixed header, without a newline.
 *  @param ...  Arguments of @p fmt.
 */
duct_nonnull(3) void duct_log_sync(const char *tag, duct_log_lvl_t lvl,
                                   const char *fmt, ...) duct_printf_like(3, 4);

/** @brief Process logger that receives every batched line of @c duct_log.
 *
 *  With a logger installed, the engine's batch hands @c write one run of whole
 *  lines of one level, in order, and @c flush pushes the copied runs out once
 *  per batch. @c write only copies and must not call @c duct_log; it may run
 *  while the batch's thread moves on. @c flush may be null.
 */
typedef struct {
    void (*write)(void *ctx, duct_log_lvl_t lvl, const char *line, size_t len); /**< One run of whole finished lines of one level,
                                                                                  *   stamp and newline included, not NUL-terminated. */
    void (*flush)(void *ctx);                                                   /**< Push the copied runs out; may be null. */
    void  *ctx;                                                                 /**< First argument of @c write. */
} duct_logger_t;

/** @brief Write every thread's held lines: this thread's batch at once, every
 *  worker's batch through the engine, bounded by five seconds.
 *
 *  The call exists for the line that must not wait for a batch: @c duct_fatal
 *  runs it before its own line, and a host closing a run's file runs it before
 *  the close so the file holds the whole run. Returns with this thread's lines
 *  out; a worker that does not answer inside the bound leaves its lines to its
 *  next pass.
 */
void duct_log_flush_all(void);

/** @brief Install @p logger as the process logger.
 *
 *  Stores @p logger by pointer and replaces the logger installed before. The
 *  engine keeps reading the structure until @ref duct_logger_fini removes
 *  @p logger: the structure must stay valid until then. The call ignores a
 *  logger with a null @c write; the logger installed before stays.
 */
duct_nonnull(1) void duct_logger_init(const duct_logger_t *logger);

/** @brief Uninstall @p logger.
 *
 *  Removes only a logger that is the one installed; a different logger stays.
 *  With no logger left, @c duct_log writes the stream again. The call does not
 *  wait for a thread still inside @c write: @p logger and the @c ctx of @p logger
 *  must stay valid until the thread has returned.
 */
duct_nonnull(1) void duct_logger_fini(const duct_logger_t *logger);

#if DUCT_DBG
/** @brief Async note of the firing guard: function, line, printf detail. Rides
 *  @c duct_log and waits in the batch with every other diag line.
 *
 *  @param fmt  printf format of the detail, a string literal; empty — the site
 *               prefix only.
 *  @param ...  Arguments of @p fmt.
 */
#define duct_dbg_err(fmt, ...)                                                 \
    duct_log(nullptr, duct_log_lvl_dbg,                                        \
             "Condition fail at %s():%d" __VA_OPT__(": ") fmt,                 \
             __func__, __LINE__ __VA_OPT__(,) __VA_ARGS__)
/** @brief Guard note with the file, of the sites still on the old form; dies
 *  when the last site moves to @c duct_dbg_err.
 *
 *  @param fmt  printf format of the detail, a string literal.
 *  @param ...  Arguments of @p fmt.
 */
#define duct_dbg_errf(fmt, ...)                                                \
    duct_log(nullptr, duct_log_lvl_dbg,                                        \
             "Condition fail at [%s]:%d %s(): " fmt,                           \
             __FILE__, __LINE__, __func__ __VA_OPT__(,) __VA_ARGS__)
#else
#define duct_dbg_err(fmt, ...)                                                 \
    do { __VA_OPT__(if (0) duct_log(nullptr, duct_log_lvl_dbg, fmt, __VA_ARGS__);) } while (0)
#define duct_dbg_errf(fmt, ...) ((void)0)
#endif

/** @brief Diag line of the engine, under the module tag @c duct.
 *
 *  @param fmt  printf format of the line, a string literal without a newline.
 *  @param ...  Arguments of @p fmt.
 */
#define duct_diag(fmt, ...) \
    duct_log("duct", duct_log_lvl_info, fmt __VA_OPT__(,) __VA_ARGS__)

/* Cold-path hint: C23 statement attribute where the toolchain knows it
 * (clang 20+, gcc 15+); empty elsewhere — older libclang would warn. */
#if defined(__has_c_attribute)
#  if __has_c_attribute(unlikely)
#    define duct_cold [[unlikely]]
#  else
#    define duct_cold
#  endif
#else
#  define duct_cold
#endif

/** @brief Guarded evaluation of @p expr under @p cond, with a note through @c duct_dbg_err.
 *
 *  Evaluates @p expr only while @p cond is true, after the note. The branch
 *  carries @c duct_cold. The macro yields no value.
 *  @param cond  Condition of the branch.
 *  @param expr  Expression or statement to evaluate while @p cond is true.
 *  @hideinitializer
 */
#define duct_do_if(cond, expr) ({ if (cond) duct_cold { duct_dbg_err(); expr; } })

/** @brief Guard chain links: the fired condition's text lands in @c duct_why.
 *  The links alternate so a chain @c (a)(b)(c) reads each group's truth and
 *  stops at the first fired one; the bare link name that ends a chain is the
 *  statement's own zero constant.
 */
#if DUCT_DBG
#define duct_do_if2_a(c) ((c) ? (duct_why = #c, 1) : 0) || duct_do_if2_b
#define duct_do_if2_b(c) ((c) ? (duct_why = #c, 1) : 0) || duct_do_if2_a
#else
#define duct_do_if2_a(c) ((c) ? 1 : 0) || duct_do_if2_b
#define duct_do_if2_b(c) ((c) ? 1 : 0) || duct_do_if2_a
#endif

/** @brief If any of the @p conds groups fires, log the guard site and evaluate
 *  @p expr.
 *
 *  @p conds is one or more parenthesized groups @c (a)(b)(c) — an OR chain
 *  with short-circuit: the first true group fires, its source text lands in
 *  the scope-local @c duct_why, and the groups to its right are not evaluated.
 *  A top-level @c && stays inside one group. The optional trailing arguments
 *  are the printf detail of the log line; @c duct_why is passed by hand as an
 *  argument (@c "why `%s`"). @p expr is a statement or a block. The branch is
 *  marked @c duct_cold.
 *  @param conds  OR chain of parenthesized groups.
 *  @param expr  Statement or block to evaluate while a group fired.
 *  @param ...  printf detail of the log line, @p fmt with its arguments.
 *  @hideinitializer
 */
#define duct_do_if2(conds, expr, ...)                    \
    ({                                                   \
        enum { duct_do_if2_a = 0, duct_do_if2_b = 0 };   \
        [[maybe_unused]] const char *duct_why = nullptr; \
        if (duct_do_if2_a conds)                         \
            duct_cold {                                  \
                duct_dbg_err(__VA_ARGS__);               \
                expr;                                    \
            }                                            \
    })

/** @brief Unqualified-type comparison of @p x and @p y.
 *  @return Nonzero when the unqualified types are the same.
 */
#define duct_is_types_compatible(x, y) \
    _Generic((typeof_unqual(x) *){}, typeof_unqual(y) *: 1, default: 0)

/** @brief @c _Atomic test of the object at @p p.
 *  @return Nonzero when the pointee is @c _Atomic, under any @c const and
 *          @c volatile qualification.
 */
#define duct_is_atomic_ptr(p) (                                                 \
       duct_is_types_compatible((p), (typeof_unqual(*(p)) _Atomic *)0)          \
    || duct_is_types_compatible((p), (typeof_unqual(*(p)) _Atomic const *)0)    \
    || duct_is_types_compatible((p), (typeof_unqual(*(p)) _Atomic volatile *)0) \
    || duct_is_types_compatible((p), (typeof_unqual(*(p)) _Atomic const volatile *)0))


/**
 *  @name Type-checked atomic operations
 *  The macros paste @p mo, @p succ and @p fail after @c memory_order_.
 *
 *  @li @c relaxed  No synchronization with other accesses.
 *  @li @c acquire  Acquire load. Pairs with a release store.
 *  @li @c release  Release store. Pairs with an acquire load.
 *  @li @c acq_rel  Acquire and release on one read-modify-write.
 *  @li @c seq_cst  Acquire-release. All @c seq_cst operations have one total order.
 *
 *  @p op is one of @c add, @c sub, @c or, @c and, @c xor. Each macro pastes
 *  @p op into @c atomic_fetch_##op##_explicit.
 *  @{
 */

/** @brief Atomic load at @p p.
 *  @return The value at @p p, read with order @p mo.
 *  @hideinitializer
 */
#define duct_atomic_load(p, mo)                             \
    ({                                                      \
        auto _p = (p);                                      \
        static_assert(duct_is_atomic_ptr(_p),               \
            "duct_atomic_load: expected _Atomic pointer");  \
        atomic_load_explicit(_p, memory_order_##mo);        \
    })

/** @brief Atomic store of @p v at @p p.
 *  @hideinitializer
 */
#define duct_atomic_store(p, v, mo)                         \
    ({                                                      \
        auto _p = (p);                                      \
        auto _v = (v);                                      \
        static_assert(duct_is_atomic_ptr(_p),               \
            "duct_atomic_store: expected _Atomic pointer"); \
        atomic_store_explicit(_p, _v, memory_order_##mo);   \
    })

/** @brief Atomic read-modify-write: apply @p op and @p v at @p p.
 *  @return The value before the operation.
 *  @hideinitializer
 */
#define duct_atomic_fetch(op, p, v, mo)                             \
    ({                                                              \
        auto _p = (p);                                              \
        auto _v = (v);                                              \
        static_assert(duct_is_atomic_ptr(_p),                       \
            "duct_atomic_fetch: expected _Atomic pointer");         \
        atomic_fetch_##op##_explicit(_p, _v, memory_order_##mo);    \
    })

/** @brief Atomically replace the value at @p p with @p v.
 *  @return The value replaced.
 *  @hideinitializer
 */
#define duct_atomic_exchange(p, v, mo)                          \
    ({                                                          \
        auto _p = (p);                                          \
        auto _v = (v);                                          \
        static_assert(duct_is_atomic_ptr(_p),                   \
            "duct_atomic_exchange: expected _Atomic pointer");  \
        atomic_exchange_explicit(_p, _v, memory_order_##mo);    \
    })

/** @brief Atomic compare-and-swap at @p p.
 *  @param mode         @c weak can fail even when the values are equal.
 *                      @c strong fails only when they differ.
 *  @param[in,out] exp  Expected value. On failure, receives the value at @p p.
 *  @param succ         Memory order of a successful swap.
 *  @param fail         Memory order of a failed comparison. No stronger than @p succ.
 *  @return Nonzero when the swap stores @p des.
 *  @hideinitializer
 */
#define duct_atomic_cas(mode, p, exp, des, succ, fail)                  \
    ({                                                                  \
        auto _p = (p);                                                  \
        auto _ep = (exp);                                               \
        auto _dv = (des);                                               \
        static_assert(duct_is_atomic_ptr(_p),                           \
            "duct_atomic_cas_" #mode ": expected _Atomic pointer");     \
        atomic_compare_exchange_##mode##_explicit(                      \
            _p, _ep, _dv, memory_order_##succ, memory_order_##fail);    \
    })
/** @} */

/**
 *  @name Feature probes
 *  A compiler with no @c __has_include, @c __has_builtin or @c __has_feature
 *  expands the matching macro to 0.
 *  @{
 */
#ifdef __has_include
    /** @brief Availability of header @p hdr.
     *  @return Nonzero when @p hdr can be included.
     */
    #define duct_has_include(hdr) __has_include(hdr)
#else
    /** @brief Availability of header @p hdr.
     *  @return 0.
     */
    #define duct_has_include(hdr) 0
#endif

#ifdef __has_builtin
    /** @brief Availability of builtin @p b.
     *  @return Nonzero when @p b is available.
     */
    #define duct_has_builtin(b) __has_builtin(b)
#else
    /** @brief Availability of builtin @p b.
     *  @return 0.
     */
    #define duct_has_builtin(b) 0
#endif

#ifdef __has_feature
    /** @brief Availability of feature @p feature.
     *  @return Nonzero when @p feature is available.
     */
    #define duct_has_feature(feature) __has_feature(feature)
#else
    /** @brief Availability of feature @p feature.
     *  @return 0.
     */
    #define duct_has_feature(feature) 0
#endif

#if (defined(__GNUC__) || defined(__clang__)) \
    && (defined(__SANITIZE_THREAD__) || duct_has_feature(thread_sanitizer))
/** @brief Attribute that compiles the marked function without ThreadSanitizer
 *  instrumentation.
 *
 *  For the path a signal handler runs: the runtime's atomic interceptors are
 *  not reentrant from a handler, and a stop signal landing while the same
 *  thread is inside an instrumented atomic deadlocks the handler's own
 *  instrumented store on the runtime's slot locks.
 */
#define duct_no_tsan __attribute__((no_sanitize("thread")))
#else
#define duct_no_tsan
#endif

/** @} */

#if duct_has_include(<stdckdint.h>)
    #include <stdckdint.h>
    /** @brief Checked multiply of @p a and @p b.
     *  @param[out] r  Product. Written on overflow as well.
     *  @return Nonzero on overflow.
     */
    #define duct_ckd_mul(r, a, b) ckd_mul((r), (a), (b))
    /** @brief Checked addition of @p a and @p b.
     *  @param[out] r  Sum. Written on overflow as well.
     *  @return Nonzero on overflow.
     */
    #define duct_ckd_add(r, a, b) ckd_add((r), (a), (b))
    /** @brief Checked subtraction of @p b from @p a.
     *  @param[out] r  Difference. Written on overflow as well.
     *  @return Nonzero on overflow.
     */
    #define duct_ckd_sub(r, a, b) ckd_sub((r), (a), (b))
#else
    /** @brief Checked multiply of @p a and @p b.
     *  @param[out] r  Product. Written on overflow as well.
     *  @return Nonzero on overflow.
     */
    #define duct_ckd_mul(r, a, b) __builtin_mul_overflow((a), (b), (r))
    /** @brief Checked addition of @p a and @p b.
     *  @param[out] r  Sum. Written on overflow as well.
     *  @return Nonzero on overflow.
     */
    #define duct_ckd_add(r, a, b) __builtin_add_overflow((a), (b), (r))
    /** @brief Checked subtraction of @p b from @p a.
     *  @param[out] r  Difference. Written on overflow as well.
     *  @return Nonzero on overflow.
     */
    #define duct_ckd_sub(r, a, b) __builtin_sub_overflow((a), (b), (r))
#endif

#if duct_has_include(<stdbit.h>)
    #include <stdbit.h>
    /** @brief Trailing-zero count of @p v.
     *  @pre @p v is nonzero. The @c __builtin_ctzll form is undefined at zero.
     *  @return The number of trailing zero bits.
     */
    #define duct_ctz_ull(v)     stdc_trailing_zeros_ull(v)
    #define duct_popcount_u32(v) ((unsigned)stdc_count_ones((uint32_t)(v)))
#else
    /** @brief Trailing-zero count of @p v.
     *  @pre @p v is nonzero. @c __builtin_ctzll is undefined at zero.
     *  @return The number of trailing zero bits.
     */
    #define duct_ctz_ull(v)     ((unsigned)__builtin_ctzll(v))
    #define duct_popcount_u32(v) ((unsigned)__builtin_popcount((uint32_t)(v)))
#endif

/** @brief Prefetch of @p p for a later read. */
#if duct_has_builtin(__builtin_prefetch)
    #define duct_prefetch_read(p) __builtin_prefetch((p), 0, 0)
#else
    #define duct_prefetch_read(p) (duct_discard p)
#endif

/** @brief Mark this point as unreachable for the compiler. */
#ifdef unreachable
    #define duct_unreachable() unreachable()
#else
    #define duct_unreachable() __builtin_unreachable()
#endif

/** @brief Smaller of @p a and @p b, at the common type of both.
 *
 *  Evaluates each argument once. Arguments of different types fail to compile.
 *  @param a  First of the two operands.
 *  @param b  Second of the two operands.
 *  @return @p a when @p a < @p b, otherwise @p b.
 *  @hideinitializer
 */
#define duct_min(a, b)                                      \
    ({                                                      \
        static_assert(duct_is_types_compatible((a), (b)),   \
            "duct_min: incompatible argument types");       \
        auto _a = (a);                                      \
        auto _b = (b);                                      \
        _a < _b ? _a : _b;                                  \
    })

/** @brief Larger of @p a and @p b, at the common type of both.
 *
 *  Evaluates each argument once. Arguments of different types fail to compile.
 *  @param a  First of the two operands.
 *  @param b  Second of the two operands.
 *  @return @p a when @p a > @p b, otherwise @p b.
 *  @hideinitializer
 */
#define duct_max(a, b)                                      \
    ({                                                      \
        static_assert(duct_is_types_compatible((a), (b)),   \
            "duct_max: incompatible argument types");       \
        auto _a = (a);                                      \
        auto _b = (b);                                      \
        _a > _b ? _a : _b;                                  \
    })

/** @brief Round @p value up to a multiple of @p alignment.
 *  @return The rounded value, or 0 when @p alignment is 0, is not a power of
 *          two, or the sum overflows @c size_t.
 *  @hideinitializer
 */
#define duct_align_up(value, alignment)                     \
    (size_t)({                                              \
        size_t _v = (value), _a = (alignment), _out = 0;    \
        if (_a != 0u && (_a & (_a - 1u)) == 0u) {           \
            size_t _m = _a - 1u, _rem = _v & _m;            \
            if (_rem == 0u)                                 \
                _out = _v;                                  \
            else if (duct_ckd_add(&_out, _v, _a - _rem))    \
                _out = 0u;                                  \
        }                                                   \
        _out;                                               \
    })

/** @brief Kilobyte count of @p b.
 *  @return @p b * 1024.
 */
#define kbytes(b) ((size_t)(b) << 10)
/** @brief Megabyte count of @p b.
 *  @return @p b * 1024 * 1024.
 */
#define mbytes(b) ((size_t)(b) << 20)

/** @brief Anonymous struct of the listed fields, aligned to one cache line.
 *
 *  C @c alignas cannot decorate a bare field list, so the fields become
 *  a struct. A variable of the type starts on a cache line, and so does each
 *  element of an array of the type.
 *
 *  @param ...  Field declarations of the struct.
 *  @code
 *  typedef duct_cacheline_struct(int a; int b) foo_t;
 *  @endcode
 */
#define duct_cacheline_struct(...) struct { alignas(duct_cacheline_size) __VA_ARGS__; }

/** @brief Cache-line struct of the listed fields, padded by the array @p _ext.
 *
 *  Adds a @c char array named @p _ext after the fields. The size of the array
 *  rounds the struct up to a whole number of cache lines. The macro fails to
 *  compile when the fields fill whole cache lines: @ref duct_cacheline_struct
 *  then fits the fields.
 *
 *  @param _ext  Name of the padding array.
 *  @param ...  Field declarations of the struct; the list may be empty.
 */
#define duct_cacheline_struct_ext(_ext, ...)                                                \
    duct_cacheline_struct(__VA_ARGS__ __VA_OPT__(;)                                         \
        char _ext[                                                                          \
            duct_cacheline_size - (sizeof(struct { __VA_ARGS__ __VA_OPT__(;) })             \
                                   % duct_cacheline_size)                                   \
        ];                                                                                  \
        static_assert(                                                                      \
            (   sizeof(struct { __VA_ARGS__ __VA_OPT__(;) }) == 0u                          \
             || sizeof(struct { __VA_ARGS__ __VA_OPT__(;) }) % duct_cacheline_size != 0u),  \
            "fields fill the line: use duct_cacheline_struct()");                           \
    )

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Process page size, bytes.
 *  @return The size cached at process start.
 */
static inline size_t duct_page_size(void)
{
    extern size_t pg_size;
    return pg_size;
}

#ifdef _WIN32
    #include <winsock2.h>

    /** @brief Shut down sending on @p fd, then close the socket.
     *
     *  Does nothing for @c duct_sock_bad. The shutdown sends the FIN after the
     *  queued data, so the peer reads EOF and not a reset.
     */
    #define duct_sock_close(fd)                         \
        do {                                            \
            if (fd != duct_sock_bad) {                  \
                duct_sock_t _fd = (fd);                 \
                duct_discard shutdown(_fd, SD_SEND);    \
                duct_discard closesocket(_fd);          \
            }                                           \
        } while (0)

    /** @brief Close @p fd so that the peer reads a reset, not a FIN.
     *
     *  Does nothing for @c duct_sock_bad. Sets a zero linger first, so the
     *  close discards the queued data and sends the reset.
     */
    #define duct_sock_rst_close(fd)                     \
        do {                                            \
            if (fd != duct_sock_bad) {                  \
                duct_sock_t _fd = (fd);                 \
                struct linger _l = {1, 0};              \
                duct_discard setsockopt(_fd, SOL_SOCKET, SO_LINGER, \
                                        (const char *)&_l, sizeof _l); \
                duct_discard closesocket(_fd);          \
            }                                           \
        } while (0)

    typedef SOCKET duct_sock_t;
    constexpr auto duct_sock_bad = INVALID_SOCKET;
    #define duct_sock_err WSAGetLastError()
#else
    #include <errno.h>
    #include <sys/socket.h>
    #include <unistd.h>

    /** @brief Shut down sending on @p fd, then close the socket.
     *
     *  Does nothing for @c duct_sock_bad. The shutdown sends the FIN after the
     *  queued data, so the peer reads EOF and not a reset.
     */
    #define duct_sock_close(fd)                         \
        do {                                            \
            if (fd != duct_sock_bad) {                  \
                duct_sock_t _fd = (fd);                 \
                duct_discard shutdown(_fd, SHUT_WR);    \
                duct_discard close(_fd);                \
            }                                           \
        } while (0)

    /** @brief Close @p fd so that the peer reads a reset, not a FIN.
     *
     *  Does nothing for @c duct_sock_bad. Sets a zero linger first, so the
     *  close discards the queued data and sends the reset.
     */
    #define duct_sock_rst_close(fd)                     \
        do {                                            \
            if (fd != duct_sock_bad) {                  \
                duct_sock_t _fd = (fd);                 \
                struct linger _l = {1, 0};              \
                duct_discard setsockopt(_fd, SOL_SOCKET, SO_LINGER, &_l, sizeof _l); \
                duct_discard close(_fd);                \
            }                                           \
        } while (0)

    /** @brief Platform socket handle type, invalid-handle sentinel, and close() alias. */
    typedef int duct_sock_t;
    constexpr auto duct_sock_bad = -1;
    #define duct_sock_err errno
#endif

/** @brief Callback that prepares an outgoing IP socket before the connect.
 *
 *  The engine creates an outgoing socket, calls the callback, then connects.
 *  The callback borrows @p fd; the engine closes @p fd.
 *
 *  @param ctx     The @c socket_ctx the host set in the engine configuration.
 *  @param fd      The fresh socket.
 *  @param family  Address family of the socket, @c AF_INET or @c AF_INET6.
 *  @return True to connect over @p fd. False closes the socket and fails the dial.
 */
typedef bool (*duct_socket_prepare_fn)(void *ctx, duct_sock_t fd, int family);

/** @brief Size in bytes of the error text @c duct_log_err appends. */
static constexpr size_t duct_err_text_max = 256u;

/** @brief Write the system's text for error @p err into @p buf.
 *
 *  When the system has no text for @p err, or the text does not fit in @p cap,
 *  writes @c "error N" instead. On Windows the text is US English. Several
 *  threads may call the function at once.
 *
 *  @param err  Error code: an @c errno value, or on Windows a Win32 or WSA code,
 *              an HRESULT or a WFP code.
 *  @param[out] buf  Buffer of @p cap bytes; receives the text, NUL-terminated.
 *  @param cap  Size of @p buf in bytes.
 *  @return @p buf. An empty string when @p cap is 0.
 */
duct_nonnull(2) static inline const char *duct_strerr(int err, char *buf, size_t cap)
{
    duct_do_if(cap == 0u, return "");
#ifdef _WIN32
    if (0 == FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM
                            | FORMAT_MESSAGE_IGNORE_INSERTS
                            | FORMAT_MESSAGE_MAX_WIDTH_MASK,
                            nullptr, (DWORD)err,
                            MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
                            buf, (DWORD)cap, nullptr))
        duct_discard snprintf(buf, cap, "error %d", err);
#else
    auto r = strerror_r(err, buf, cap);
    const char *s = _Generic(r, char *: r, default: r == 0 ? buf : nullptr);
    if (!s)
        duct_discard snprintf(buf, cap, "error %d", err);
    else if (s != buf)
        duct_discard snprintf(buf, cap, "%s", s);
#endif
    return buf;
}

/** @brief Timestamped line at the err level with the text of error @p err
 *  appended.
 *
 *  Formats @p fmt with the arguments, then appends @c ": " and the text that
 *  @ref duct_strerr gives for @p err. The function evaluates @p err once, in no
 *  fixed order against the arguments of @p fmt.
 *
 *  @param err  Error code. No argument of @p fmt may change the value @p err reads.
 *  @param fmt  printf format of the line, a string literal without a newline.
 *  @param ...  Arguments of @p fmt.
 */
#define duct_log_err(err, fmt, ...) \
    duct_log(nullptr, duct_log_lvl_err, fmt ": %s", __VA_ARGS__ __VA_OPT__(,) \
             duct_strerr((int)(err), (char[duct_err_text_max]){}, duct_err_text_max))

/** @name Endian fields
 *  Loads and stores copy the field one byte at a time. The address may have any
 *  alignment, and the host may use either byte order. A store writes only the
 *  bytes of the field.
 *  @{
 */
/** @brief Load a 16-bit big-endian value from @p p.
 *  @return The integer in host byte order.
 */
duct_nonnull(1) static inline uint16_t duct_load_be16(const void *p)
{
    auto b = (const uint8_t *)p;
    return (uint16_t)((uint16_t)b[0] << 8u | b[1]);
}

/** @brief Load a 32-bit big-endian value from @p p.
 *  @return The integer in host byte order.
 */
duct_nonnull(1) static inline uint32_t duct_load_be32(const void *p)
{
    auto b = (const uint8_t *)p;
    return (uint32_t)b[0] << 24u | (uint32_t)b[1] << 16u | (uint32_t)b[2] << 8u | b[3];
}

/** @brief Store @p v at @p p as a 16-bit big-endian value. */
duct_nonnull(1) static inline void duct_store_be16(void *p, uint16_t v)
{
    auto b = (uint8_t *)p;
    b[0] = (uint8_t)(v >> 8u);
    b[1] = (uint8_t)v;
}

/** @brief Store @p v at @p p as a 32-bit big-endian value. */
duct_nonnull(1) static inline void duct_store_be32(void *p, uint32_t v)
{
    auto b = (uint8_t *)p;
    b[0] = (uint8_t)(v >> 24u);
    b[1] = (uint8_t)(v >> 16u);
    b[2] = (uint8_t)(v >> 8u);
    b[3] = (uint8_t)v;
}

/** @brief Load a 32-bit little-endian value from @p p.
 *  @return The integer in host byte order.
 */
duct_nonnull(1) static inline uint32_t duct_load_le32(const void *p)
{
    auto b = (const uint8_t *)p;
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8u)
         | ((uint32_t)b[2] << 16u) | ((uint32_t)b[3] << 24u);
}

/** @brief Store @p v at @p p as a 32-bit little-endian value. */
duct_nonnull(1) static inline void duct_store_le32(void *p, uint32_t v)
{
    auto b = (uint8_t *)p;
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8u);
    b[2] = (uint8_t)(v >> 16u);
    b[3] = (uint8_t)(v >> 24u);
}

/** @brief Load a 64-bit big-endian value from @p p.
 *  @return The integer in host byte order.
 */
duct_nonnull(1) static inline uint64_t duct_load_be64(const void *p)
{
    auto b = (const uint8_t *)p;
    return ((uint64_t)duct_load_be32(b) << 32u) | (uint64_t)duct_load_be32(b + 4u);
}

/** @brief Store @p v at @p p as a 64-bit big-endian value. */
duct_nonnull(1) static inline void duct_store_be64(void *p, uint64_t v)
{
    auto b = (uint8_t *)p;
    duct_store_be32(b,      (uint32_t)(v >> 32u));
    duct_store_be32(b + 4u, (uint32_t)v);
}

/** @brief Load a 64-bit little-endian value from @p p.
 *  @return The integer in host byte order.
 */
duct_nonnull(1) static inline uint64_t duct_load_le64(const void *p)
{
    auto b = (const uint8_t *)p;
    return (uint64_t)duct_load_le32(b) | ((uint64_t)duct_load_le32(b + 4u) << 32u);
}

/** @brief Store @p v at @p p as a 64-bit little-endian value. */
duct_nonnull(1) static inline void duct_store_le64(void *p, uint64_t v)
{
    auto b = (uint8_t *)p;
    duct_store_le32(b,      (uint32_t)v);
    duct_store_le32(b + 4u, (uint32_t)(v >> 32u));
}
/** @} */

/** @brief Header in the 8 bytes below @p p.
 *  @hideinitializer
 */
#define duct_block_hdr(p)                                                                   \
    ({                                                                                      \
        auto _ah = (p);                                                                     \
        (duct_alloc_hdr_t *)((uintptr_t)_ah - sizeof(duct_alloc_hdr_t));                    \
    })

enum : unsigned { alloc_back_bits = 10 /**< Width of @c duct_alloc_hdr_t::back, bits. */ };
enum : unsigned { alloc_arena_bits = 3 /**< Width of @c duct_alloc_hdr_t::arena, bits. */ };
enum : unsigned { alloc_touched_bits = 12 /**< Width of the touched field, bits. */ };
enum : unsigned { alloc_size_bits = 40u - alloc_touched_bits /**< Width of @c duct_alloc_hdr_t::size, bits. */ };
enum : unsigned { alloc_slot_bits = 18 /**< Width of a slot index, the handle index width. */ };

/** @brief Header that @c duct_new stores in the 8 bytes before an object.
 *
 *  @c duct_new stores holder count 1. Other threads change @c holders through
 *  @ref duct_share and @ref duct_del. The other fields belong to the owner
 *  thread; each sits outside the byte of @c holders.
 */
typedef struct duct_alloc_hdr {
    uint16_t arena         : alloc_arena_bits; /**< Arena class of a secret slot, 1 to 7. 0 means the block is on the heap.
                                                *   First field, so @c back occupies bits 3 to 12. */
    uint16_t back          : alloc_back_bits; /**< Bytes from the @c calloc base to the object, divided by 8.
                                                *   An arena slot starts at the header, so the value is 1. */
    uint16_t secret        : 1;               /**< 1 when the block came from @c duct_new_secret. */
    uint16_t tag           : 2;               /**< Caller tag. 0 at @c duct_new. @c duct_share does not change it. */
    uint8_t _Atomic holders;                  /**< Holder count: 1 from @c duct_new, +1 per @c duct_share, -1 per @c duct_del. */
    uint8_t touched_lo;                       /**< Low 8 bits of the touched high-water. */
    uint32_t touched_hi    : 4;               /**< High 4 bits of the touched high-water. */
    uint32_t size          : alloc_size_bits; /**< Requested size in bytes, including a tail. */
} duct_alloc_hdr_t;

/** @brief Largest alignment @c duct_new accepts, in bytes. */
static constexpr size_t duct_alloc_align_max = 4096u;
static_assert(sizeof(duct_alloc_hdr_t) == 8u, "one header on every target");
static_assert(alignof(max_align_t) >= sizeof(duct_alloc_hdr_t), "calloc aligns to the header");
static_assert(offsetof(duct_alloc_hdr_t, holders) == 2u, "the count sits in the byte after the bit-fields");
static_assert(offsetof(duct_alloc_hdr_t, touched_lo) == 3u, "the touched low half takes the byte after the count");
static_assert(duct_alloc_align_max / sizeof(duct_alloc_hdr_t) < 1u << alloc_back_bits,
              "the offset to the base fits its field");

enum : unsigned { duct_tag_width = 2u /**< Width of @c duct_alloc_hdr_t::tag, bits. */ };
enum : unsigned { duct_tag_mask = (1u << duct_tag_width) - 1u /**< The tag's full value. */ };

/** @brief Tag of the heap block @p obj.
 *  @return The two tag bits.
 */
duct_nonnull(1) static inline unsigned duct_tag_get(const void *obj)
{
    return duct_block_hdr(obj)->tag;
}

/** @brief Store the two low bits of @p tag on the heap block @p obj.
 *
 *  @param obj  Object from @ref duct_new.
 *  @param tag  New tag. The call drops the bits above @c duct_tag_mask.
 */
duct_nonnull(1) static inline void duct_tag_set(void *obj, unsigned tag)
{
    duct_block_hdr(obj)->tag = (uint16_t)(tag & duct_tag_mask);
}

/** @brief Touched high-water stored in @p h.
 *  @return The 12-bit value from @c touched_lo and @c touched_hi.
 */
duct_nonnull(1) static inline unsigned duct_alloc_touched(const duct_alloc_hdr_t *h)
{
    return (unsigned)h->touched_lo | (unsigned)h->touched_hi << 8u;
}

/** @brief Encode @p used out of @p capacity bytes for the touched field.
 *
 *  Returns @p used unchanged while @p capacity is at most 4095. Beyond that,
 *  returns @p used scaled to 0 to 4095 and rounded to the nearest: @p used 0
 *  gives 0, and a @p used of @p capacity gives 4095.
 *  @param used  Bytes touched so far.
 *  @param capacity  Bytes the block holds.
 *  @return The encoded value, at most 4095.
 */
static inline unsigned duct_alloc_touched_encode(size_t used, size_t capacity)
{
    constexpr size_t field_max = (1u << alloc_touched_bits) - 1u;
    size_t out = 0u;
    if (capacity <= field_max)
        out = used;
    else if (used)
        out = (used * field_max + capacity / 2u) / capacity;
    return (unsigned)duct_min(out, field_max);
}

/** @brief Store @p touched in the header @p h.
 *
 *  Stores the low 8 bits of @p touched in @c touched_lo and the high 4 bits in
 *  @c touched_hi, the two fields @ref duct_alloc_touched reads. The store leaves
 *  @c holders untouched, so other threads may change the holder count at the
 *  same time.
 *
 *  @param h        Header of the block.
 *  @param touched  Value from @ref duct_alloc_touched_encode.
 */
duct_nonnull(1) static inline void duct_alloc_touched_set(duct_alloc_hdr_t *h, unsigned touched)
{
    h->touched_lo = (uint8_t)touched;
    h->touched_hi = (touched >> 8u) & 0xfu;
}

/** @brief Move a fresh heap block into the locked secret arena.
 *
 *  Takes an arena slot when @p obj is 8-byte aligned but not 16-byte aligned and
 *  the build runs without AddressSanitizer. The header with the object must also
 *  fit a size class of the arena, and a slot of the class must be free. The
 *  call then writes a new header into the zeroed slot, copies nothing, and frees
 *  the heap block. Without a slot @p obj stays on the heap. The call sets the
 *  secret flag in either case, so @ref duct_del wipes the block at release.
 *
 *  @param obj  Pointer from @ref duct_new to a block the caller has not written yet.
 *  @return The object's address: @p obj on the heap, otherwise the arena slot's.
 */
[[nodiscard]] duct_nonnull(1) void *duct_secret_adopt(void *obj);

/** @brief Wipe the secret block at @p obj and, for an arena slot, return the slot.
 *
 *  @param obj  Object from @ref duct_new_secret.
 *  @retval true   The block sits on the heap: the function wipes the object, and
 *                 the caller frees the block through @ref duct_del.
 *  @retval false  The block is an arena slot: the function wipes the slot together
 *                 with the header and returns the slot to the pool of its class.
 *                 The caller frees nothing.
 */
duct_nonnull(1) bool duct_secret_release(void *obj);

/** @brief Zero @p n bytes at @p p so that the compiler keeps the store.
 *
 *  Does nothing for a null @p p or a zero @p n.
 *  @param p  Start of the range.
 *  @param n  Length of the range in bytes.
 */
#if defined(DUCT_HAS_MEMSET_EXPLICIT) && DUCT_HAS_MEMSET_EXPLICIT
#define duct_secure_zero(p, n)                                                              \
    ({                                                                                      \
        void *_zp = (p);                                                                    \
        size_t _zn = (n);                                                                   \
        if (_zp && _zn)                                                                     \
            memset_explicit(_zp, 0, _zn);                                                   \
    })
#else
void duct_secure_zero(void *p, size_t n);
#endif

/** @brief Allocate zeroed storage for one @c T, or for a count of @c T.
 *
 *  Returns @c T * without a count and @c duct_ptr_t(T) with one. Without a tail,
 *  @ref duct_len reads the count back from the header. The caller is holder 1.
 *
 *  @param T    Type of an element.
 *  @param ...  The count, the alignment and the tail, each optional. The count is
 *              1 by default and the tail 0 by default; the alignment is
 *              @c alignof(T), never below 8. The tail is extra storage after the
 *              last element, and @ref duct_byte_len counts the tail.
 *  @return @c nullptr when the count is 0, the alignment is not a power of two or
 *          exceeds @c duct_alloc_align_max, the byte size reaches @c 1 << alloc_size_bits
 *          (256 MiB), a size overflows, or @c calloc fails. Otherwise the zeroed storage.
 *  @code
 *  auto p   = duct_new(duct_timer_t);
 *  auto arr = duct_new(duct_frame_t, n, 64);
 *  @endcode
 *  @warning Free the pointer only through @ref duct_del or @ref duct_del_fn.
 *  @hideinitializer
 */
#define duct_new(T, ...)                                                                    \
    ({                                                                                      \
        size_t _va[] = { 0 __VA_OPT__(, __VA_ARGS__), 0, 0, 0 };                            \
        constexpr size_t _vc = sizeof(_va) / sizeof(size_t) - 4u;                           \
        static_assert(_vc <= 3u, "duct_new takes a type, count, alignment and tail bytes"); \
        size_t _n    = _vc == 0u ? 1u : _va[1],                                             \
               _req  = _vc > 1u ? _va[2] : 0u,                                              \
               _tail = _vc > 2u ? _va[3] : 0u,                                              \
               _al   = duct_max(_req ? _req : alignof(T), sizeof(duct_alloc_hdr_t)),        \
               _mul  = 0u,                                                                  \
               _total = 0u;                                                                 \
        uint32_t _bytes = 0u;                                                               \
        unsigned char *_p = nullptr;                                                        \
        if (_n != 0u && (_req & (_req - 1u)) == 0u && _al <= duct_alloc_align_max           \
            && !duct_ckd_mul(&_mul, _n, sizeof(T))                                          \
            && !duct_ckd_add(&_bytes, _mul, _tail)                                          \
            && _bytes < (1u << alloc_size_bits) && !duct_ckd_add(&_total, _bytes, _al)) {   \
            auto _raw = (unsigned char *)calloc(1u, _total);                                \
            if (_raw) {                                                                     \
                /* _al is a power of two: the round-up is a mask. */                        \
                _p = _al == sizeof(duct_alloc_hdr_t) ? _raw + sizeof(duct_alloc_hdr_t)      \
                   : (unsigned char *)(((size_t)_raw + sizeof(duct_alloc_hdr_t) + _al - 1u) & -_al); \
                auto _h = duct_block_hdr(_p);                                               \
                _h->back = (size_t)(_p - _raw) / sizeof(duct_alloc_hdr_t);                  \
                _h->size = _bytes;                                                          \
                duct_atomic_store(&_h->holders, (uint8_t)1u, relaxed);                      \
            }                                                                               \
        }                                                                                   \
        _Generic((char (*)[_vc + 1u])nullptr, char (*)[1]: (T *)_p, default: (duct_ptr_t(T))_p); \
    })

/** @brief Zeroed storage for one @c T, wiped by @c duct_del at release.
 *
 *  Allocates through @ref duct_new with the same arguments, then hands the block
 *  to @ref duct_secret_adopt. The block moves into the locked secret arena when
 *  a slot is found and stays on the heap otherwise. The secret flag makes
 *  @ref duct_del wipe the block at release in both cases.
 *  @param T    Element type, as for @ref duct_new.
 *  @param ...  Count, alignment and tail, as for @ref duct_new.
 *  @return The pointer @ref duct_new returned, or the slot's address after the move.
 *  @hideinitializer
 */
#define duct_new_secret(T, ...)                                                             \
    ({                                                                                      \
        auto _ns = duct_new(T __VA_OPT__(,) __VA_ARGS__);                                   \
        if (_ns)                                                                            \
            _ns = (typeof(_ns))duct_secret_adopt(_ns);                                      \
        _ns;                                                                                \
    })

/** @brief Test whether @p p is a @c duct_ptr_t.
 *
 *  The macro applies @c [0] to @c *p, so a pointer to a scalar or a struct
 *  fails to compile.
 *  @return Nonzero, as an integer constant expression, when @p p is a
 *          @c duct_ptr_t, a const view included; zero otherwise.
 */
#define duct_is_ptr(p)                                                                      \
    (duct_is_types_compatible((p), (duct_ptr_t(typeof((*(p))[0])))nullptr)                  \
     && _Generic(1 ? (int *)nullptr : (void *)((size_t)sizeof(*(p)) * 0u), int *: 1, default: 0))

/** @brief Pointer to the first element of the array @p p.
 *
 *  Returns the same address typed as a pointer to the element: the element at
 *  index @c i sits at @c duct_at(p) + i. @p p must be a @c duct_ptr_t: other
 *  types fail to compile.
 *  @return @c T *, or @c const T * for const elements. @c nullptr when @p p is @c nullptr.
 *  @hideinitializer
 */
#define duct_at(p)                                                                          \
    ({                                                                                      \
        auto _ap = (p);                                                                     \
        static_assert(duct_is_ptr(_ap), "duct_at takes a duct_ptr_t");                      \
        (typeof(&(*_ap)[0]))(void *)_ap;                                                    \
    })

/** @brief Byte size of the array @p p, read from the header.
 *
 *  @p p must be a @c duct_ptr_t: other types fail to compile. The size is the
 *  one @ref duct_new stored, the count times the element size plus the tail.
 *  @pre @p p is not @c nullptr.
 *  @return The byte count stored in the header.
 *  @hideinitializer
 */
#define duct_byte_len(p)                                                                    \
    ({                                                                                      \
        auto _bl = (p);                                                                     \
        static_assert(duct_is_ptr(_bl), "duct_byte_len takes a duct_ptr_t");                \
        (size_t)duct_block_hdr(_bl)->size;                                                  \
    })

/** @brief Element count of the array @p p.
 *
 *  @p p must be a @c duct_ptr_t: other types fail to compile. The count is the
 *  byte size from @ref duct_byte_len divided by the element size; a tail adds
 *  its whole elements to the count.
 *  @pre @p p is not @c nullptr.
 *  @return The element count, the whole elements of the tail included.
 *  @hideinitializer
 */
#define duct_len(p)                                                                         \
    ({                                                                                      \
        auto _lp = (p);                                                                     \
        duct_byte_len(_lp) / sizeof((*_lp)[0]);                                             \
    })

#define DUCT_CAST(to_type, member, e) \
    ({ \
        static_assert(_Generic((e), \
            typeof(((to_type *)0)->member) *: 1, \
            const typeof(((to_type *)0)->member) *: 1, \
            default: 0), \
                      "DUCT_CAST: the value is not the type this container embeds"); \
        static_assert(offsetof(to_type, member) == 0u, \
                      #to_type " embeds " #member " first"); \
        _Generic((e), \
                 const typeof(((to_type *)0)->member) *: (const to_type *)(e), \
                 default: (to_type *)(e)); \
    })

#define DUCT_VIEW_DECLARE(T, name) typedef struct { T *data; size_t size; } name;

#define duct_view(V, p, n)                                                           \
    ({                                                                                \
        static_assert(sizeof(*(p)) < duct_ptr_bound_bytes / 2u,                       \
            "duct_view takes an element pointer; a duct_ptr_t goes through duct_view_all"); \
        static_assert(_Generic((p), void *: 1, const void *: 1,                       \
            default: duct_is_types_compatible(&(p)[0],                               \
                        (*(V *)nullptr).data)),                                      \
            "duct_view element type differs from the view's");                        \
        (V){ (p), (n) };                                                              \
    })

#define duct_view_all(V, p)                                                           \
    ({                                                                                \
        auto _va = (p);                                                               \
        static_assert(duct_is_ptr(_va), "duct_view_all takes a duct_ptr_t");          \
        static_assert(duct_is_types_compatible(*duct_at(_va), *(*(V *)nullptr).data), \
            "duct_view_all element type differs from the view's");                    \
        (V){ duct_at(_va), duct_len(_va) };                                           \
    })

#define duct_view_widen(CV, v)                                                        \
    ({                                                                                \
        static_assert(sizeof(*(v).data) == sizeof(*(*(CV *)nullptr).data)              \
            && duct_is_types_compatible(*(v).data, *(*(CV *)nullptr).data),           \
            "duct_view_widen keeps the element type and drops writability alone");    \
        (CV){ (v).data, (v).size };                                                   \
    })

#define duct_view_slice(V, v, off, n)                                                 \
    ({                                                                                \
        V _vs = (v);                                                                  \
        static_assert(duct_is_types_compatible(*_vs.data, *(*(V *)nullptr).data),     \
            "duct_view_slice element type differs from the view's");                  \
        size_t _vo = (off), _vn = (n);                                                \
        assert(_vo + _vn <= _vs.size);                                                \
        (V){ _vs.data + _vo, _vn };                                                   \
    })

#define duct_view_len(v)   ({ auto _vl = (v); _vl.size; })
#define duct_view_byte_len(v) ({ auto _vb = (v); _vb.size * sizeof(*_vb.data); })
#define duct_view_at(v, i) ({ auto _vat = (v); assert((i) < _vat.size); _vat.data[(i)]; })

/** @brief Add one holder of the block @p p.
 *
 *  Increments @c holders with @c memory_order_relaxed and returns @p p. Call
 *  @ref duct_share before another thread can see @p p, and publish @p p with a
 *  store of @c release or stronger. Every holder releases once through @ref duct_del.
 *  The count is 8 bits and wraps at 255; @ref duct_try_share refuses a block
 *  already at 255.
 *  @pre @p p is not @c nullptr.
 *  @return @p p.
 *  @hideinitializer
 */
#define duct_share(p)                                                                       \
    ({                                                                                      \
        auto _sp = (p);                                                                     \
        duct_atomic_fetch(add, &duct_block_hdr(_sp)->holders, (uint8_t)1u, relaxed);        \
        _sp;                                                                                \
    })

/** @brief Add one holder of the block @p p while the count stays below 255.
 *
 *  Increments @c holders with @c memory_order_relaxed and returns @p p. When the
 *  count already is 255, the macro subtracts the increment again and returns
 *  @c nullptr, so the count never wraps.
 *  @pre @p p is not @c nullptr.
 *  @return @p p with a holder added, or @c nullptr when the count was 255.
 *  @hideinitializer
 */
#define duct_try_share(p)                                                                   \
    ({                                                                                      \
        auto _tp = (p);                                                                     \
        auto _th = &duct_block_hdr(_tp)->holders;                                           \
        if (duct_atomic_fetch(add, _th, (uint8_t)1u, relaxed) == UINT8_MAX) {               \
            duct_atomic_fetch(sub, _th, (uint8_t)1u, relaxed);                              \
            _tp = nullptr;                                                                  \
        }                                                                                   \
        _tp;                                                                                \
    })

/** @brief Release one holder of @p ptr and set @p ptr to @c nullptr.
 *
 *  A sole holder releases at once, the count reading 1. Any other holder
 *  subtracts one with @c acq_rel; the subtraction to zero names the last. A
 *  sole or last holder alone reads the header's other fields, past every other
 *  holder's @ref duct_tag_set. The wipe of a secret block follows, then the
 *  free of the heap block or the return of the arena slot. An earlier release
 *  only decrements the count. A null @p ptr changes nothing.
 *
 *  @param[in,out] ptr  Lvalue that holds @ref duct_new or @ref duct_new_secret storage.
 *  @warning A copy of the pointer released without @ref duct_share frees the
 *           block that other holders still use.
 */
#define duct_del(ptr)                                                                       \
    do {                                                                                    \
        auto _dp = &(ptr);                                                                  \
        auto _d = (unsigned char *)(uintptr_t)*_dp;                                         \
        if (_d) {                                                                           \
            auto _h = duct_block_hdr(_d);                                                   \
            if (duct_atomic_load(&_h->holders, acquire) == 1u                               \
                || duct_atomic_fetch(sub, &_h->holders, (uint8_t)1u, acq_rel) == 1u) {      \
                if (_h->arena)                                                              \
                    duct_discard duct_secret_release(_d);                                   \
                else if (!_h->secret || duct_secret_release(_d))                             \
                    free(_d - (size_t)_h->back * sizeof(duct_alloc_hdr_t));                 \
            }                                                                               \
        }                                                                                   \
        *_dp = nullptr;                                                                     \
    } while (0)

/** @brief Release the block held by a @c void * pointer, as a @c void (*)(void *) function.
 *
 *  Runs @c duct_del on the parameter: the block loses one holder. The caller's
 *  pointer, passed by value, keeps the old value.
 *
 *  @param p  Pointer to the block, passed by value.
 */
static inline void duct_del_fn(void *p) { duct_del(p); }

#if !defined(__has_attribute) || !__has_attribute(cleanup)
#error "duct_core.h needs the cleanup attribute: GCC 13+ or a Clang that takes C23"
#endif

/** @brief Cleanup function behind @c duct_auto_del.
 *
 *  Runs @ref duct_del on the pointer variable at @p pp.
 *
 *  @param pp  Address of the pointer variable the attribute decorates.
 */
static inline void duct_auto_del_fn(void *pp) { duct_del_fn(*(void **)pp); }

/** @brief Attribute that runs @c duct_del on a pointer variable when the scope ends.
 *
 *  Put the attribute on the declaration. The cleanup runs when the scope ends by a @c return,
 *  from anywhere in the function, or at the end of a loop iteration.
 *  @note The cleanup does not run on @c longjmp, @c abort or @c exit, nor when
 *        a handler coroutine ends while parked in @c duct_stream_emit_and_wait
 *        or @c duct_stream_emit_and_yield.
 *  @code
 *  duct_auto_del auto p = duct_new(duct_timer_t);
 *  @endcode
 */
#define duct_auto_del [[gnu::cleanup(duct_auto_del_fn)]]

/** @brief Value of @p ptr, leaving @c nullptr in @p ptr.
 *
 *  A variable under @ref duct_auto_del then releases nothing at scope exit.
 *  @param ptr  Lvalue pointer variable.
 *  @return The pointer @p ptr held.
 *  @hideinitializer
 */
#define duct_move(ptr)                                                                      \
    ({                                                                                      \
        auto _mp = (ptr);                                                                   \
        (ptr) = nullptr;                                                                    \
        _mp;                                                                                \
    })

/** @brief Cleanup function behind @c duct_auto_zero.
 *
 *  Wipes the bytes that the view @p r names with @ref duct_secure_zero.
 *
 *  @param r  View of the bytes to wipe: address and length.
 */
duct_zero_regs static inline void duct_auto_zero_fn(duct_view_u8 *r) { duct_secure_zero(r->data, r->size); }

/** @brief Attribute that wipes the variable or array @p name when the scope ends.
 *
 *  Write the macro on the line after the declaration of @p name. The macro
 *  declares a hidden view of the bytes of @p name, and @ref duct_auto_zero_fn
 *  wipes the bytes of @p name at scope exit. The wipe runs after a @c return
 *  expression that reads @p name.
 *  @code
 *  uint8_t key[32];
 *  duct_auto_zero(key);
 *  @endcode
 */
#define duct_auto_zero(name)                                                                \
    [[gnu::cleanup(duct_auto_zero_fn)]] duct_view_u8 name##_zero_ =                         \
        { (uint8_t *)&(name), sizeof(name) }

/** @brief Declaration of @p name of type @p T, wiped at scope end.
 *
 *  @p T may be @c auto.
 *
 *  @param T    Type of the variable.
 *  @param name Name of the variable.
 *  @param ...  Initializer of the variable, braces included.
 *  @code
 *  duct_secret(uint8_t, tag, 0u);
 *  duct_secret(auto, copy, original);
 *  @endcode
 */
#define duct_secret(T, name, ...)                                                           \
    T name __VA_OPT__(= __VA_ARGS__);                                                       \
    duct_auto_zero(name)

/** @brief Declaration of the array @p name of @p n elements of type @p T, wiped at scope end.
 *
 *  @param T    Type of one array element.
 *  @param name Name of the array.
 *  @param n    Element count, a constant expression.
 *  @param ...  Initializer of the array, braces included.
 *  @code
 *  duct_secret_array(uint8_t, key, 32);
 *  @endcode
 */
#define duct_secret_array(T, name, n, ...)                                                  \
    T name[n] __VA_OPT__(= __VA_ARGS__);                                                    \
    duct_auto_zero(name)

/** @brief Secret scratch from @p stk, or from a new secret block in @p heap.
 *  @param[out] heap  Receives the block when @p need does not fit in @p stk.
 *  @return @p stk when @p need fits in @p stk_cap. Otherwise the new block,
 *          or @c nullptr when the allocation fails.
 */
static inline uint8_t *duct_secret_scratch(size_t need, size_t stk_cap, uint8_t *stk,
                                           duct_ptr_t(uint8_t) *heap)
{
    if (need <= stk_cap)
        return stk;
    *heap = duct_new_secret(uint8_t, need);
    return *heap ? duct_at(*heap) : nullptr;
}

/** @brief Anonymous private mapping. */
typedef struct duct_vm_handle {
    void  *base; /**< First byte of the mapping. @c nullptr when the call failed. */
    size_t size; /**< Length in bytes after rounding up to the page size. */
} duct_vm_handle_t;

/** @brief Map at least @p size bytes of private memory, readable and writable.
 *
 *  Rounds @p size up to the page size. The pages read as zero.
 *  @return The mapping. On failure, or for @p size 0, both fields of the
 *          @ref duct_vm_handle_t are 0.
 */
[[nodiscard]] duct_vm_handle_t duct_vm_new(size_t size);

/** @brief Reserve at least @p size bytes of address space without access.
 *
 *  Rounds @p size up to the page size. Doesn't commit memory: the range faults
 *  until @ref duct_vm_lock, and @ref duct_vm_del releases the range.
 *  @return The reservation. On failure, or for @p size 0, both fields of the
 *          @ref duct_vm_handle_t are 0.
 */
[[nodiscard]] duct_vm_handle_t duct_vm_reserve(size_t size);

/** @brief Commit, lock and make writable the pages of [@p base, @p base + @p size).
 *
 *  The range lies inside a @ref duct_vm_reserve or @ref duct_vm_reserve_lazy
 *  reservation and covers whole pages. A failure leaves the range inaccessible
 *  and unlocked. On Linux the pages also stay out of core dumps.
 *  @param base  Start of the range, on a page boundary.
 *  @param size  Length of the range, a multiple of the page size.
 *  @retval rc_ok         The pages are readable, writable and locked.
 *  @retval rc_no_memory  The commit or the lock failed.
 */
[[nodiscard]] duct_nonnull(1) duct_result_t duct_vm_lock(void *base, size_t size);

/** @brief Release the mapping of @p h and zero the handle.
 *
 *  Does nothing for a handle with a null @c base or a zero @c size.
 */
duct_nonnull(1) void duct_vm_del(duct_vm_handle_t *h);

/** @brief Drop the contents of the pages in [@p base, @p base + @p size).
 *
 *  Hands the pages back to the OS. The range stays mapped; the contents are
 *  undefined until a thread writes the pages again. Does nothing for @p size 0.
 *  @param base  Start of the range, on a page boundary.
 *  @param size  Length of the range, a multiple of the page size.
 */
duct_nonnull(1) void duct_vm_discard(void *base, size_t size);

/** @brief Reserve at least @p size bytes of address space without charging commit up front.
 *
 *  Rounds @p size up to the page size. Linux and Darwin map the range readable and
 *  writable at once, with no commit charge on Linux. Windows reserves the range
 *  without access, and @ref duct_vm_commit makes the pages writable.
 *  @return The reservation. On failure, or for @p size 0, both fields of the
 *          @ref duct_vm_handle_t are 0.
 */
[[nodiscard]] duct_vm_handle_t duct_vm_reserve_lazy(size_t size);

/** @brief Commit the pages of [@p base, @p base + @p size) inside a lazy reservation.
 *
 *  Does nothing on Linux and Darwin, where @ref duct_vm_reserve_lazy maps the
 *  range writable. Windows makes the pages readable and writable.
 *  @param base  Start of the range, on a page boundary.
 *  @param size  Length of the range, a multiple of the page size.
 *  @retval rc_ok         The range is committed and writable.
 *  @retval rc_no_memory  The system refused the commit.
 */
[[nodiscard]] duct_nonnull(1) duct_result_t duct_vm_commit(void *base, size_t size);

/** @brief Release the commit of the pages in [@p base, @p base + @p size).
 *
 *  On Windows the pages become inaccessible until @ref duct_vm_commit runs again;
 *  the reservation around the pages stays. On Linux and Darwin the call does what
 *  @ref duct_vm_discard does.
 *  @param base  Start of the range, on a page boundary.
 *  @param size  Length of the range, a multiple of the page size.
 */
duct_nonnull(1) void duct_vm_decommit(void *base, size_t size);

/** @brief Mark the pages of [@p base, @p base + @p size) as in use again.
 *
 *  On Darwin the call tells the kernel to keep pages that @ref duct_vm_discard
 *  offered for reuse. Linux and Windows do nothing.
 *  @param base  Start of the range, on a page boundary.
 *  @param size  Length of the range, a multiple of the page size.
 */
duct_nonnull(1) void duct_vm_reuse(void *base, size_t size);

/** @brief Timeout of @c duct_futex_wait with no time limit. */
#define DUCT_TIMEOUT_INFINITE 0u

/** @brief Sleep while the @c uint32_t at @p addr equals @p expected.
 *
 *  Returns once the word differs from @p expected or a wake on @p addr arrives.
 *  The word may hold @p expected again by then: read the word after the call.
 *  @param addr  Address of the @c uint32_t to wait on.
 *  @param expected  Value the word must hold for the thread to sleep.
 *  @param timeout_ms  Limit in milliseconds, or @ref DUCT_TIMEOUT_INFINITE.
 *  @retval true   The word left @p expected, or a wake arrived.
 *  @retval false  The timeout expired, or the OS refused the wait.
 */
duct_nonnull(1) bool duct_futex_wait(void *addr, uint32_t expected, uint32_t timeout_ms);

/** @brief Wake count of @c duct_futex_wake for every waiter. */
static constexpr uint32_t duct_futex_wake_all = (uint32_t)INT32_MAX;

/** @brief Wake threads sleeping on @p addr in @c duct_futex_wait.
 *
 *  Linux and Darwin wake at most @p count threads. Windows wakes one thread for
 *  a @p count of 0 or 1 and every waiter for a larger @p count.
 */
duct_nonnull(1) void duct_futex_wake(void *addr, uint32_t count);

/** @brief Wait until a spawned thread stores the start result in @p started.
 *
 *  Sleeps once, while @p started still reads 0, then reads the word again.
 *  @param started  Word the thread stores 1 into on success and 2 into on failure.
 *  @param timeout_ms  Limit in milliseconds, or @ref DUCT_TIMEOUT_INFINITE.
 *  @retval true   @p started reads 1.
 *  @retval false  @p started reads 0 after the wait, or 2.
 */
duct_nonnull(1) static inline bool
duct_thread_started_wait(unsigned _Atomic *started, uint32_t timeout_ms)
{
    if (duct_atomic_load(started, acquire) == 0u) {
        duct_futex_wait(started, 0u, timeout_ms);
        if (duct_atomic_load(started, acquire) == 0u)
            return false;
    }
    return duct_atomic_load(started, acquire) == 1u;
}

/** @brief Pause instruction for a spin loop.
 *
 *  Issues @c pause on x86 and @c yield on ARM; other targets get a compiler
 *  barrier alone.
 */
static inline void duct_cpu_relax(void)
{
#if defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__arm__) && (defined(__ARM_ARCH_7A__) || defined(__ARM_ARCH_8A__))
    __asm__ volatile("yield" ::: "memory");
#else
    __asm__ volatile("" ::: "memory");
#endif
}

/** @brief Number of online CPUs, cached at process start.
 *  @return The count from process start. 0 if the startup query failed.
 */
static inline unsigned duct_cpu_online_count(void)
{
    extern unsigned cpu_count;
    return cpu_count;
}

/** @brief Bind the calling thread to the CPU at @p cpu_index of the pin list.
 *
 *  The pin list holds one logical CPU per physical core, built at process start.
 *  Linux pins the thread to the CPU. Windows makes the CPU the thread's ideal
 *  processor, and the scheduler may still run the thread elsewhere. Darwin does not pin.
 *  @param cpu_index  Index into the pin list.
 *  @return The logical CPU selected, or -1 when the index is out of range or the
 *          OS refuses.
 */
[[nodiscard]] int duct_thread_bind_cpu(unsigned cpu_index);

/** @brief Name the calling thread @p name.
 *
 *  Linux keeps the current name when @p name exceeds 15 bytes.
 */
duct_nonnull(1) void duct_thread_set_name(const char *name);

/** @brief Block the stop signals in the calling thread.
 *
 *  Adds @c SIGINT, @c SIGTERM and @c SIGHUP to the thread's signal mask.
 *  Does nothing on Windows.
 */
void duct_thread_block_stop_signals(void);

/** @brief Install the handlers that record a stop request.
 *
 *  On POSIX, replaces the handlers of @c SIGINT, @c SIGTERM and @c SIGHUP and
 *  keeps the previous ones for @ref duct_stop_hook_disarm. On Windows, registers
 *  a console control handler. Each handler calls @ref duct_on_stop_signal.
 */
void duct_stop_hook_arm(void);

/** @brief Removal of the handlers @c duct_stop_hook_arm installed.
 *
 *  On POSIX, restores the handlers saved by @ref duct_stop_hook_arm. On Windows,
 *  removes the console control handler.
 */
void duct_stop_hook_disarm(void);

/** @brief Record the stop request and wake every thread waiting for a stop.
 *
 *  The handlers of @ref duct_stop_hook_arm call the function.
 */
void duct_on_stop_signal(void);

/** @brief CPU time of one process, in nanoseconds. */
typedef struct duct_cpu_time {
    uint64_t user_ns,   /**< User-mode time of every thread this process has run. */
             kernel_ns; /**< Kernel-mode time of the same threads. */
} duct_cpu_time_t;

/** @brief CPU time the process has used, in nanoseconds.
 *
 *  Counts the user and kernel time of every thread, threads that have exited
 *  included.
 *  @return A @ref duct_cpu_time_t with @c user_ns and @c kernel_ns. Both are 0
 *          when the OS rejects the query.
 */
duct_cpu_time_t duct_process_cpu(void);

struct tm;

/** @brief Convert the epoch second @p sec to local time.
 *  @param[out] out  Broken-down time in the process time zone.
 *  @retval true   The function fills @p out in.
 *  @retval false  The platform rejected @p sec. @p out then holds unspecified contents.
 */
duct_nonnull(2) bool duct_localtime(int64_t sec, struct tm *out);

/** @brief Fold @p a, @p b and the remaining arguments with the expression @p combine.
 *
 *  Sets @c _r to @p a; then runs @p combine once per further argument, with
 *  @c _x set to the argument and @c _r holding the result so far. Returns the
 *  last @c _r.
 *  @param combine  Expression over @c _r and @c _x; @ref duct_or passes
 *                  @c duct_flag_op(|, _r, _x).
 *  @param a  First value, the initial @c _r.
 *  @param b  Second value, the first @c _x.
 *  @param ...  Further values, converted to the type of @p a.
 *  @return The final @c _r.
 */
#define duct_va_fold(combine, a, b, ...)                                \
    ({                                                                  \
        typedef typeof(a) _T;                                           \
        _T _v[] = { (a), (b) __VA_OPT__(, __VA_ARGS__) };               \
        _T _r = _v[0];                                                  \
        for (unsigned _i = 1u; _i < sizeof(_v) / sizeof(_v[0]); ++_i)   \
        {                                                               \
            auto _x = _v[_i];                                           \
            _r = (combine);                                             \
        }                                                               \
        _r;                                                             \
    })

/** @brief Bitwise @p op over @p a and @p b, at the width of their type.
 *
 *  @p a and @p b must share a type of 1, 2, 4 or 8 bytes; the result has the same type.
 *  @param op  Bitwise operator, one of @c |, @c & and @c ^.
 *  @param a  Left operand of @p op.
 *  @param b  Right operand of @p op.
 *  @return The result, converted back to the operand type.
 *  @hideinitializer
 */
#define duct_flag_op(op, a, b)                                          \
    ({                                                                  \
        auto _a = (a);                                                  \
        auto _b = (b);                                                  \
        static_assert(duct_is_types_compatible(_a, _b),                 \
            "duct_flag_op: incompatible argument types");               \
        typedef typeof(_a) _T;                                          \
        _T _out;                                                        \
        switch (sizeof(_T)) {                                           \
        case 1:  _out = (_T)(uint8_t)(_a op _b); break;                 \
        case 2:  _out = (_T)(uint16_t)(_a op _b); break;                \
        case 4:  _out = (_T)(uint32_t)(_a op _b); break;                \
        case 8:  _out = (_T)(uint64_t)(_a op _b); break;                \
        default: duct_unreachable();                                    \
        }                                                               \
        _out;                                                           \
    })

/** @brief Bitwise OR of @p a, @p b and the further operands.
 *
 *  @param a  First operand of the OR.
 *  @param b  Second operand of the OR.
 *  @param ...  Further operands, converted to the type of @p a.
 *  @return The OR, at the width of the operands.
 */
#define duct_or(a, b, ...) \
    duct_va_fold(duct_flag_op(|, _r, _x), a, b, __VA_ARGS__)

/** @brief Bitwise AND of @p a, @p b and the further operands.
 *
 *  @param a  First operand of the AND.
 *  @param b  Second operand of the AND.
 *  @param ...  Further operands, converted to the type of @p a.
 *  @return The AND, at the width of the operands.
 */
#define duct_and(a, b, ...) \
    duct_va_fold(duct_flag_op(&, _r, _x), a, b, __VA_ARGS__)

/** @brief Bitwise XOR of @p a, @p b and the further operands.
 *
 *  @param a  First operand of the XOR.
 *  @param b  Second operand of the XOR.
 *  @param ...  Further operands, converted to the type of @p a.
 *  @return The XOR, at the width of the operands.
 */
#define duct_xor(a, b, ...) \
    duct_va_fold(duct_flag_op(^, _r, _x), a, b, __VA_ARGS__)

/** @brief Bitwise complement of @p x.
 *  @return The complement, at the width of @p x.
 *  @hideinitializer
 */
#define duct_not(x)                                 \
    ({                                              \
        auto _v = (x);                              \
        typedef typeof(_v) _T;                      \
        _T _out;                                    \
        switch (sizeof(_T)) {                       \
        case 1:  _out = (_T)(uint8_t)~_v; break;    \
        case 2:  _out = (_T)(uint16_t)~_v; break;   \
        case 4:  _out = (_T)(uint32_t)~_v; break;   \
        case 8:  _out = (_T)(uint64_t)~_v; break;   \
        default: duct_unreachable();                \
        }                                           \
        _out;                                       \
    })

/** @brief Test whether @p st has any bit of @p bit set.
 *  @return Nonzero when @c (@p st & @p bit) != 0.
 *  @hideinitializer
 */
#define duct_has(st, bit)                   \
    ({                                      \
        auto _st = (st);                    \
        auto _bit = (bit);                  \
        duct_flag_op(&, _st, _bit) != 0;    \
    })

/** @brief Test whether @p st has every bit of @p mask set.
 *  @return Nonzero when @c (@p st & @p mask) == @p mask.
 *  @hideinitializer
 */
#define duct_has_all(st, mask)                  \
    ({                                          \
        auto _st = (st);                        \
        auto _mask = (mask);                    \
        duct_flag_op(&, _st, _mask) == (_mask); \
    })

/** @brief Constructor priority of the core initialization, 101.
 *
 *  Constructors at @c DUCT_CTOR_PRI_CORE run before constructors at @c DUCT_CTOR_PRI_STATE.
 */
#define DUCT_CTOR_PRI_CORE  101
/** @brief @c constructor priority used for state initialization. */
#define DUCT_CTOR_PRI_STATE 102

/** @brief If @p cond is true, write every thread's held lines, log the fatal
 *  line and call @c abort.
 *
 *  The held lines leave first through @ref duct_log_flush_all, so the log
 *  holds everything the process printed; the fatal line follows through
 *  @ref duct_log_sync, the one write that cannot wait for a batch. An optional
 *  layout follows it as a second fatal-level line of its own, naming the
 *  expected and the actual values: @c duct_fatal(x != y, "x=%zu y=%d", x, y).
 */
#define duct_fatal(cond, ...)                                                  \
    duct_do_if((cond),                                                         \
        duct_log_flush_all();                                                  \
        duct_log_sync(nullptr, duct_log_lvl_fatal,                             \
                      "%s:%d %s: fatal error: %s",                             \
                      __FILE__, __LINE__, __func__, #cond);                    \
        __VA_OPT__(duct_log_sync(nullptr, duct_log_lvl_fatal, __VA_ARGS__);)    \
        abort();                                                               \
    )

/**
 *  @name Runtime counters
 *  With @c DUCT_RUNTIME_STATS defined, the macros update counters.
 *  Without @c DUCT_RUNTIME_STATS, each macro expands to a discarded 0 and never
 *  evaluates its arguments.
 *  @{
 */
#if DUCT_RUNTIME_STATS
    /** @brief Struct field @p name of type @p T. */
    #define duct_rtstat_field(T, name) T name
    /** @brief Add @p delta to @p var. */
    #define duct_rtstat_inc(var, delta) (duct_discard ((var) += (uint64_t)(delta)))
    /** @brief Maximum of @p var and @p val.
     *  @return @p var when @p var > @p val. Otherwise @p val.
     */
    #define duct_rtstat_max(var, val) duct_max((var), (val))
    /** @brief Relaxed atomic add of @p delta to the counter at @p ptr. */
    #define duct_rtstat_atomic_inc(ptr, delta) \
        duct_atomic_fetch(add, (ptr), (uint64_t)(delta), relaxed)
    /** @brief Add @p delta to the counter @p field of @p obj.
     *
     *  Runs @ref duct_stat_add on @p obj: one relaxed load of the counter and
     *  one relaxed store. The calling thread must be the only writer of the
     *  counters of @p obj.
     *  @param obj   Object that holds the counters.
     *  @param field Name of the counter inside @p obj.
     *  @param delta Value the counter rises by.
     */
    #define duct_rtstat_obj_inc(obj, field, delta)  duct_stat_add(obj, field, delta)
    /** @brief Raise the counter @p field of @p obj to @p val when @p val is greater.
     *
     *  Reads and writes with @c memory_order_relaxed; the calling thread must be
     *  the only writer of the counters of @p obj.
     *  @param obj   Object that holds the counters.
     *  @param field Name of the counter inside @p obj.
     *  @param val   Value the counter rises to.
     */
    #define duct_rtstat_obj_max(obj, field, val)                                           \
        duct_atomic_store(&(obj)->field,                                                  \
                          duct_max(duct_atomic_load(&(obj)->field, relaxed), (uint64_t)(val)), \
                          relaxed)
#else
    #define duct_rtstat_field(T, name)
    #define duct_rtstat_inc(var, delta)             (duct_discard 0)
    #define duct_rtstat_max(var, val)               (duct_discard 0)
    #define duct_rtstat_atomic_inc(ptr, delta)      (duct_discard 0)
    #define duct_rtstat_obj_inc(obj, field, delta)  (duct_discard 0)
    #define duct_rtstat_obj_max(obj, field, val)    (duct_discard 0)
#endif /* DUCT_RUNTIME_STATS */
/** @} */

/** @brief Add @p delta to the counter @p field of @p shard.
 *
 *  Reads and writes with @c memory_order_relaxed, so the call is not an atomic
 *  read-modify-write: only the thread that owns @p shard may write the counters.
 *  A second writer can lose updates.
 *  @param shard  Object that holds the counters; evaluated twice.
 *  @param field  Name of the counter inside @p shard.
 *  @param delta  Value the counter rises by.
 *  @see @ref duct_stats_shard, which returns the shard of a worker.
 *  @hideinitializer
 */
#define duct_stat_add(shard, field, delta)                                              \
    duct_atomic_store(&(shard)->field,                                                  \
                      duct_atomic_load(&(shard)->field, relaxed) + (uint64_t)(delta),   \
                      relaxed)

#ifdef __cplusplus
}
#endif

#endif /* DUCT_CORE_H */