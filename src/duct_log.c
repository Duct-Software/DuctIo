/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_log.c
 *  @brief Timestamped log line of the engine and of the programs built on it.
 *
 *  A line opens with the RFC-styled local time to the millisecond, @c "Dec 02
 *  14:44:46.724". Each thread keeps the month, day, hour and minute of the
 *  minute it last wrote as text and writes the seconds and milliseconds as
 *  digits from its wall clock, so a line inside that minute costs no calendar
 *  conversion. A plain sink — a file, or a stream the color verdict turned
 *  down — reads the level word between the stamp and the text; a colored
 *  console leaves it out and carries the level in the line's color.
 *
 *  The process names the sink: with a logger installed, the thread's finished
 *  lines join its batch — the worker's own lines in its region, an io thread's
 *  handed to a worker — and the batch leaves through the logger at the start
 *  of the worker's next pass, one @c write per run of one level and one
 *  @c flush per batch. With no logger, the level picks the console stream, and
 *  the batch frames each run of one level in its level's color at the write.
 *  @c duct_log_sync skips every batch and hands the line to the logger or the
 *  console at once. @c duct_log_console_line skips the logger and the batch both.
 *
 *  Color rides the write, never the line: a colored span is framed by its
 *  level's escape and one reset at the write, so every sink receives the very
 *  bytes that were built. A console run bound for @c stderr flushes @c stdout
 *  first, so a @c 2>&1 pipe never lets @c stderr jump ahead of the buffered
 *  @c stdout lines.
 */

#include "duct_core.h"
#include "duct_logger.h"
#include "duct_file.h"
#include "duct_log.h"
#include "duct_ticks.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** Stamp head of a second the platform cannot convert, and the template the head's fields are written over. */
static constexpr char log_blank_head[] = "000 00 00:00:";

/** @brief Sizes of the line buffer, the stamp and the tag field, bytes and columns. */
enum : size_t {
    log_line_max   = 1024u,                     /**< Buffer a line is built in. */
    log_head_len   = sizeof log_blank_head - 1u, /**< Stamp head: month, day, hour and minute, ending in a colon. */
    log_stamp_len  = log_head_len + 7u,         /**< Whole stamp: the head, two digits of seconds, a point, three of milliseconds and a blank. */
    log_lvl_w      = 5u,                        /**< Columns of the level word of a plain sink. */
    log_tag_field  = 16u,                       /**< Columns of the bracketed tag field, the pad after the closing bracket in. */
    log_tag_wide_max = 64u,                     /**< Widest tag text a line carries; a longer tag clips to this width, keeping the body its room. */
};

/** @brief Time constants of the stamp. */
enum : uint64_t {
    log_second_ns = 1'000'000'000u, /**< Nanoseconds in a second. */
    log_milli_ns  = 1'000'000u,     /**< Nanoseconds in a millisecond. */
    log_resync_ns = log_second_ns,  /**< Longest time a step of the system clock stays out of the stamps. */
    log_minute_s  = 60u,            /**< Seconds one stamp head serves. */
};

/** RFC month names of the stamp head, index = @c tm_mon. */
static constexpr char log_months[12][4] = {
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
};

/** @brief Head escape and its length of a level, the frame a colored console
 *  span opens with; the file never sees these bytes. Index = @c duct_log_lvl_t.
 */
struct lvl_color { char sgr[12]; uint8_t len; }; /**< The widest escape is the fatal's, ten bytes. */
static constexpr struct lvl_color log_lvl_color[] = {
    [duct_log_lvl_fatal] = { "\x1b[1;97;41m", 10u },
    [duct_log_lvl_err]   = { "\x1b[1;31m", 7u },
    [duct_log_lvl_warn]  = { "\x1b[33m", 5u },
    [duct_log_lvl_info]  = { "\x1b[90m", 5u },
    [duct_log_lvl_dbg]   = { "\x1b[2m", 4u },
};

/** @brief Level word of a plain sink, left-aligned over @c log_lvl_w columns;
 *  a colored console carries the level in the color instead. Index = @c duct_log_lvl_t.
 */
struct lvl_word { char name[6]; uint8_t len; }; /**< The widest word is the fatal's, five bytes. */
static constexpr struct lvl_word log_lvl_name[] = {
    [duct_log_lvl_fatal] = { "FATAL", 5u },
    [duct_log_lvl_err]   = { "ERR", 3u },
    [duct_log_lvl_warn]  = { "WARN", 4u },
    [duct_log_lvl_info]  = { "INFO", 4u },
    [duct_log_lvl_dbg]   = { "DBG", 3u },
};

/** @brief The installed logger, nullptr for none. */
static const duct_logger_t * _Atomic s_logger;

/** @brief The engine's handoff, arm and flush-all, registered at launch, nullptr
 *  on every thread whose way is @c sync.
 */
static const duct_log_engine_t * _Atomic s_engine;

/* The color verdict of the two standard streams, taken at the first console write:
 * bit 0 says it is taken, bits 1 and 2 that stderr and stdout draw color. */
enum : uint8_t {
    log_color_taken = 1u << 0,
    log_color_err   = 1u << 1,
    log_color_out   = 1u << 2,
};
static uint8_t _Atomic s_color;

static thread_local duct_log_way_t s_way;

typedef struct {
    uint32_t       len;  /**< The line with its stamp and newline, bytes. */
    duct_log_lvl_t lvl;  /**< The level the run is grouped by, the console stream it names. */
} log_rec_t;

typedef enum : uint8_t {
    cell_idle,    /**< Records none. */
    cell_armed,   /**< Records stand, the writing task is posted to this worker's stack. */
    cell_writing, /**< The final walk runs on this thread: a line born inside it leaves at once. */
} log_cell_state_t;

typedef struct {
    size_t           used;
    log_cell_state_t state;
    char             data[];
} log_cell_t;

static thread_local log_cell_t *s_cell;

static void s_emit(duct_log_lvl_t lvl, const char *line, size_t total, bool sync);

/** @brief Stamp state of one thread, shared by @c duct_log and @c duct_log_sync. */
typedef struct {
    duct_tickwall_t wall;  /**< Wall clock the seconds and milliseconds are read from. */
    int64_t         start; /**< Epoch second the head's minute began at, 0 before the first line. */
    char            head[sizeof log_blank_head]; /**< RFC month, day, hour and minute of that minute as MMM 00 00:00:. */
} log_stamp_t;

static thread_local log_stamp_t s_stamp;

/** @brief Write @p value at @p at as @p width decimal digits, zero padded.
 *  A value wider than @p width keeps its low digits.
 */
static void s_digits(char *at, unsigned value, unsigned width)
{
    while (width--) {
        at[width] = (char)('0' + value % 10u);
        value /= 10u;
    }
}

/** @brief Rebuild @p stamp's head and start for the local minute that holds @p sec.
 *  A second the platform cannot convert leaves the blank head and a minute that begins at @p sec.
 */
static void s_minute(log_stamp_t *stamp, int64_t sec)
{
    struct tm local = {};
    bool known = duct_localtime(sec, &local);
    stamp->start = known ? sec - local.tm_sec : sec;
    memcpy(stamp->head, log_blank_head, sizeof stamp->head);
    if (!known)
        return;
    memcpy(stamp->head, log_months[local.tm_mon], 3u);
    s_digits(stamp->head + 4, (unsigned)local.tm_mday, 2u);
    s_digits(stamp->head + 7, (unsigned)local.tm_hour, 2u);
    s_digits(stamp->head + 10, (unsigned)local.tm_min, 2u);
}

FILE *duct_log_console(duct_log_lvl_t lvl)
{
    switch (lvl) {
    case duct_log_lvl_info:
    case duct_log_lvl_dbg:
    case duct_log_lvl_warn:
        return stdout;
    case duct_log_lvl_err:
    case duct_log_lvl_fatal:
        break;
    }
    return stderr;
}

/* Whether the stream @p out draws color. Honors @c NO_COLOR. */
static bool s_color_stream(FILE *out)
{
    uint8_t color = duct_atomic_load(&s_color, acquire);
    if (!(color & log_color_taken)) {
        auto no_color = getenv("NO_COLOR");
        color = log_color_taken
              | (no_color && no_color[0] ? 0u : (duct_file_color_vt(stderr) ? log_color_err : 0u)
                                          | (duct_file_color_vt(stdout) ? log_color_out : 0u));
        duct_atomic_store(&s_color, color, release);
    }
    return out == stderr ? color & log_color_err : out == stdout && (color & log_color_out);
}

/** @brief Write one run of whole lines of one level to its console stream.
 *
 *  A run bound for @c stderr flushes @c stdout first — @c stderr is not
 *  buffered and would otherwise jump ahead of the @c stdout a @c 2>&1 pipe
 *  holds. A colored stream frames the run in its level's escape and one reset;
 *  a plain one takes the bytes bare.
 */
static void s_console_write(duct_log_lvl_t lvl, const char *line, size_t len)
{
    FILE *out = duct_log_console(lvl);
    duct_do_if(out == stderr, fflush(stdout));
    auto esc = log_lvl_color[lvl];
    if (!esc.len || !s_color_stream(out)) {
        duct_discard fwrite(line, 1u, len, out);
        return;
    }
    /* The line the builder handed over never passes log_line_max, so the
     * framed run fits its buffer with the escape and the reset in. */
    char buf[log_line_max + 16u]; /* the widest head + the line + one reset */
    memcpy(buf, esc.sgr, esc.len);
    memcpy(buf + esc.len, line, len);
    memcpy(buf + esc.len + len, "\x1b[0m", 4u);
    duct_discard fwrite(buf, 1u, esc.len + len + 4u, out);
}

/* The records of one run share the level: the walk squeezes each run's bodies
 * together in place, closing the holes the record heads leave between them,
 * and hands the run to the logger or frames it for the console. */
static void s_cell_write(log_cell_t *cell)
{
    auto logger = duct_atomic_load(&s_logger, acquire);
    size_t at = 0u, flat = 0u;
    while (at < cell->used) {
        log_rec_t head;
        memcpy(&head, cell->data + at, sizeof head);
        size_t body = at + sizeof head;
        size_t end = body + head.len;
        while (end < cell->used) {
            log_rec_t next;
            memcpy(&next, cell->data + end, sizeof next);
            if (next.lvl != head.lvl)
                break;
            end += sizeof next + next.len;
        }
        size_t to = flat;
        for (size_t walk = at; walk < end;) {
            log_rec_t rec;
            memcpy(&rec, cell->data + walk, sizeof rec);
            size_t rbody = walk + sizeof rec;
            if (to != rbody)
                memmove(cell->data + to, cell->data + rbody, rec.len);
            to += rec.len;
            walk = rbody + rec.len;
        }
        if (logger)
            logger->write(logger->ctx, head.lvl, cell->data + flat, to - flat);
        else
            s_console_write(head.lvl, cell->data + flat, to - flat);
        flat = to;
        at = end;
    }
    if (logger && logger->flush)
        logger->flush(logger->ctx);
}

static bool s_cell_arm(void)
{
    auto engine = duct_atomic_load(&s_engine, acquire);
    return engine->arm(); /* false — the arm wrote the region here */
}

void duct_log_cell_put(duct_log_lvl_t lvl, const char *line, size_t len)
{
    auto cell = s_cell ? s_cell
              : (s_cell = duct_at(duct_new(log_cell_t, 1u, 0u, duct_log_cell_bytes)));
    if (!cell || cell->state == cell_writing) {
        s_emit(lvl, line, len, true); /* no memory for a region, or a line born inside the walk */
        return;
    }
    size_t need = sizeof(log_rec_t) + len;
    if (cell->used + need > duct_log_cell_bytes)
        duct_log_flush(); /* the valve: the region is full, this pass writes it here */
    log_rec_t head = { .len = (uint32_t)len, .lvl = lvl };
    memcpy(cell->data + cell->used, &head, sizeof head);
    memcpy(cell->data + cell->used + sizeof head, line, len);
    cell->used += need;
    if (cell->state == cell_idle)
        cell->state = s_cell_arm() ? cell_armed : cell_idle;
}

void duct_log_flush(void)
{
    auto cell = s_cell;
    duct_do_if(!cell || cell->state != cell_armed, return);
    cell->state = cell_writing;
    s_cell_write(cell);
    cell->used = 0u;
    cell->state = cell_idle;
}

void duct_log_flush_all(void)
{
    duct_log_flush(); /* this thread's region — at once */
    auto engine = duct_atomic_load(&s_engine, acquire);
    if (engine && engine->flush_all) /* a host thread calls it too — the registration may be gone */
        engine->flush_all();
}

void duct_log_way(duct_log_way_t way)
{
    if (s_way == duct_log_way_cell && way != duct_log_way_cell) {
        duct_log_flush();
        duct_del(s_cell);
        s_cell = nullptr;
    }
    s_way = way;
}

void duct_log_engine_set(const duct_log_engine_t *engine)
{
    duct_atomic_store(&s_engine, engine, release);
}

/* The stamp and the tag field of a line. */
static size_t s_head(const char *tag, char line[static log_line_max])
{
    uint64_t wall = duct_tickwall_read_ns(&s_stamp.wall, log_resync_ns);
    int64_t sec = (int64_t)(wall / log_second_ns);
    if ((uint64_t)(sec - s_stamp.start) >= log_minute_s)
        s_minute(&s_stamp, sec);
    memcpy(line, s_stamp.head, log_head_len);
    s_digits(line + log_head_len, (unsigned)(sec - s_stamp.start), 2u);
    line[log_head_len + 2u] = '.';
    s_digits(line + log_head_len + 3u, (unsigned)(wall % log_second_ns / log_milli_ns), 3u);
    line[log_stamp_len - 1u] = ' ';
    size_t at = log_stamp_len;
    if (tag) {
        size_t wide = duct_min(strlen(tag), log_tag_wide_max);
        line[at++] = '[';
        memcpy(line + at, tag, wide);
        at += wide;
        line[at++] = ']';
        size_t field = wide + 3u < log_tag_field ? log_tag_field : wide + 3u;
        size_t pad = field - (wide + 2u);
        memset(line + at, ' ', pad);
        at += pad;
    }
    return at;
}

/* The level word and a blank after it. */
static size_t s_word(duct_log_lvl_t lvl, size_t at, char line[static log_line_max])
{
    auto word = log_lvl_name[lvl];
    memcpy(line + at, word.name, word.len);
    memset(line + at + word.len, ' ', log_lvl_w - word.len + 1u);
    return at + log_lvl_w + 1u;
}

static size_t s_text(const char *fmt, va_list args, size_t at, char line[static log_line_max])
{
    size_t room = log_line_max - at - 1u;
    int wanted = vsnprintf(line + at, room, fmt, args);
    size_t len = wanted < 0 ? 0u : (size_t)wanted < room ? (size_t)wanted : room - 1u;
    if (wanted >= 0 && (size_t)wanted >= room)
        memcpy(line + at + len - 3u, "...", 3u);
    line[at + len] = '\n';
    return at + len + 1u;
}

/* The level word while a logger stands or the console stream is plain. */
static size_t s_line(const char *tag, duct_log_lvl_t lvl, const char *fmt, va_list args,
                     char line[static log_line_max])
{
    size_t at = s_head(tag, line);
    if (duct_atomic_load(&s_logger, acquire) || !s_color_stream(duct_log_console(lvl)))
        at = s_word(lvl, at, line);
    return s_text(fmt, args, at, line);
}

/* The console's own line: the level word only on a plain stream. */
static size_t s_console_line(const char *tag, duct_log_lvl_t lvl, const char *fmt, va_list args,
                             char line[static log_line_max])
{
    size_t at = s_head(tag, line);
    if (!s_color_stream(duct_log_console(lvl)))
        at = s_word(lvl, at, line);
    return s_text(fmt, args, at, line);
}

/** @brief Write one line out at once: the logger takes it and its flush
 *  answers in the same call — a single line's write and its fate land
 *  together — else the level's console stream takes the bytes.
 */
static void s_write_now(duct_log_lvl_t lvl, const char *line, size_t total)
{
    auto logger = duct_atomic_load(&s_logger, acquire);
    if (logger) {
        logger->write(logger->ctx, lvl, line, total);
        if (logger->flush)
            logger->flush(logger->ctx);
        return;
    }
    s_console_write(lvl, line, total);
}

/** @brief Send a built line its way: a sync line leaves at once, the rest
 *  follows the thread's way, and a line whose way cannot hold it — no engine,
 *  no batch memory, a region mid-write — leaves at once too.
 */
static void s_emit(duct_log_lvl_t lvl, const char *line, size_t total, bool sync)
{
    if (sync) {
        s_write_now(lvl, line, total);
        return;
    }
    switch (s_way) {
    case duct_log_way_handoff: {
        auto engine = duct_atomic_load(&s_engine, acquire);
        if (engine->handoff(lvl, line, total))
            return;
        break;
    }
    case duct_log_way_cell:
        duct_log_cell_put(lvl, line, total);
        return;
    case duct_log_way_sync:
        break;
    }
    s_write_now(lvl, line, total);
}

void duct_log(const char *tag, duct_log_lvl_t lvl, const char *fmt, ...)
{
    char line[log_line_max];
    va_list args;
    va_start(args, fmt);
    size_t total = s_line(tag, lvl, fmt, args, line);
    va_end(args);
    s_emit(lvl, line, total, false);
}

void duct_log_sync(const char *tag, duct_log_lvl_t lvl, const char *fmt, ...)
{
    char line[log_line_max];
    va_list args;
    va_start(args, fmt);
    size_t total = s_line(tag, lvl, fmt, args, line);
    va_end(args);
    s_emit(lvl, line, total, true);
}

void duct_log_console_line(const char *tag, duct_log_lvl_t lvl, const char *fmt, ...)
{
    char line[log_line_max];
    va_list args;
    va_start(args, fmt);
    size_t total = s_console_line(tag, lvl, fmt, args, line);
    va_end(args);
    s_console_write(lvl, line, total);
}

void duct_guard_note([[maybe_unused]] const char *fmt, ...)
{
#if DUCT_DBG
    char line[log_line_max];
    va_list args;
    va_start(args, fmt);
    size_t total = s_line(nullptr, duct_log_lvl_dbg, fmt, args, line);
    va_end(args);
    s_emit(duct_log_lvl_dbg, line, total, false);
#endif
}

void duct_logger_init(const duct_logger_t *logger)
{
    if (logger->write)
        duct_atomic_store(&s_logger, logger, release);
}

void duct_logger_fini(const duct_logger_t *logger)
{
    const duct_logger_t *none = nullptr;
    duct_discard duct_atomic_cas(strong, &s_logger, &logger, none, acq_rel, relaxed);
}
