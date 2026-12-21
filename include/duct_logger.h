/*  SPDX-License-Identifier: Apache-2.0  */
/*  Copyright (c) 2026 Duct Software, author: Constantin Papizh  */

/** @file duct_logger.h
 *  @brief The engine's log line and the process logger.
 */

#ifndef DUCT_LOGGER_H
#define DUCT_LOGGER_H

#include "duct_core.h"

#ifdef __cplusplus
extern "C" {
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

duct_nonnull(3) void duct_log_console_line(const char *tag, duct_log_lvl_t lvl,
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

/** @brief Diag line of the engine, under the module tag @c duct.
 *
 *  @param fmt  printf format of the line, a string literal without a newline.
 *  @param ...  Arguments of @p fmt.
 */
#define duct_diag(fmt, ...) \
    duct_log("duct", duct_log_lvl_info, fmt __VA_OPT__(,) __VA_ARGS__)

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

#ifdef __cplusplus
}
#endif

#endif
