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
 *  A finished line goes to the process's logger when one is installed, to the
 *  stream otherwise. The logger is one atomic pointer read once per line, so a
 *  line meets the old logger or the new. Color rides the write, never the
 *  line: a colored span is framed by its level's escape and one reset at the
 *  flush, so every file receives the very bytes that were built.
 */

#include "duct_core.h"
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

static _Atomic duct_log_handoff_fn s_handoff;

/** @brief Color verdicts of the two standard streams, fixed at engine launch;
 *  every other out is a file and colors never. */
static bool s_color_err, s_color_out;

static thread_local duct_log_way_t s_way;

typedef struct {
    FILE          *out;
    uint32_t       len;
    duct_log_lvl_t lvl;    /**< Was spare: the key of the color group of a flush. */
    uint8_t        pad[3];
} log_rec_t;

typedef enum : uint8_t {
    cell_idle,
    cell_writing,
} log_cell_state_t;

typedef struct {
    size_t           used;
    log_cell_state_t state;
    char             data[];
} log_cell_t;

static thread_local log_cell_t *s_cell;

/** @brief Stamp state of one thread. */
typedef struct {
    duct_tickwall_t wall;  /**< Wall clock the seconds and milliseconds are read from. */
    int64_t         start; /**< Epoch second the head's minute began at, 0 before the first line. */
    char            head[sizeof log_blank_head]; /**< RFC month, day, hour and minute of that minute as MMM 00 00:00:. */
} log_stamp_t;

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

/** @brief Whether the stream @p out draws color; the verdict is runtime-fixed. */
static bool s_color_stream(FILE *out)
{
    return out == stderr ? s_color_err : out == stdout && s_color_out;
}

static void s_write_now(FILE *out, duct_log_lvl_t lvl, const char *line, size_t total)
{
    auto logger = duct_atomic_load(&s_logger, acquire);
    if (!logger) {
        auto esc = log_lvl_color[lvl];
        if (!esc.len || !s_color_stream(out)) {
            duct_discard fwrite(line, 1u, total, out);
            return;
        }
        char buf[log_line_max + 16u]; /* the widest head + the line + one reset */
        memcpy(buf, esc.sgr, esc.len);
        memcpy(buf + esc.len, line, total);
        memcpy(buf + esc.len + total, "\x1b[0m", 4u);
        duct_discard fwrite(buf, 1u, esc.len + total + 4u, out);
        return;
    }
    logger->write(logger->ctx, out, line, total);
    if (logger->flush)
        logger->flush(logger->ctx);
}

/* The records of one group share the stream and the level: the walk squeezes
 * each group's bodies together in place, closing the holes the record heads
 * leave between them, and a colored console group is framed by its level's
 * escape and one reset at the write. */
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
            if (next.out != head.out || next.lvl != head.lvl)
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
        auto esc = log_lvl_color[head.lvl];
        if (logger) {
            logger->write(logger->ctx, head.out, cell->data + flat, to - flat);
        } else if (esc.len && s_color_stream(head.out)) {
            size_t span = to - flat;
            if (span <= log_line_max) {
                char buf[log_line_max + 16u];
                memcpy(buf, esc.sgr, esc.len);
                memcpy(buf + esc.len, cell->data + flat, span);
                memcpy(buf + esc.len + span, "\x1b[0m", 4u);
                duct_discard fwrite(buf, 1u, esc.len + span + 4u, head.out);
            } else {
                fwrite(esc.sgr, 1u, esc.len, head.out);
                fwrite(cell->data + flat, 1u, span, head.out);
                fwrite("\x1b[0m", 1u, 4u, head.out);
            }
        } else {
            duct_discard fwrite(cell->data + flat, 1u, to - flat, head.out);
        }
        flat = to;
        at = end;
    }
    if (logger && logger->flush)
        logger->flush(logger->ctx);
}

void duct_log_cell_put(FILE *out, duct_log_lvl_t lvl, const char *line, size_t len)
{
    auto cell = s_cell ? s_cell
              : (s_cell = duct_at(duct_new(log_cell_t, 1u, 0u, duct_log_cell_bytes)));
    if (!cell || cell->state == cell_writing) {
        s_write_now(out, lvl, line, len);
        return;
    }
    size_t need = sizeof(log_rec_t) + len;
    if (cell->used + need > duct_log_cell_bytes)
        duct_log_flush();
    log_rec_t head = { .out = out, .len = (uint32_t)len, .lvl = lvl };
    memcpy(cell->data + cell->used, &head, sizeof head);
    memcpy(cell->data + cell->used + sizeof head, line, len);
    cell->used += need;
}

void duct_log_flush(void)
{
    auto cell = s_cell;
    if (!cell || !cell->used || cell->state == cell_writing)
        return;
    cell->state = cell_writing;
    s_cell_write(cell);
    cell->used = 0u;
    cell->state = cell_idle;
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

void duct_log_engine_set(duct_log_handoff_fn handoff)
{
    duct_atomic_store(&s_handoff, handoff, release);
}

void duct_log_color_init(void)
{
    auto no_color = getenv("NO_COLOR");
    duct_do_if(no_color && no_color[0], return);
    s_color_err = duct_file_color_vt(stderr);
    s_color_out = duct_file_color_vt(stdout);
}

/* The head is rebuilt when the clock leaves its minute. The unsigned difference sends a clock
 * stepped back to the rebuild as well. A line's tag, when the call carries one, renders into
 * the bracketed field after the stamp; the level word of a plain sink rides after the field,
 * and a colored console carries the level in the color of the whole line instead. */
static void s_line_v(FILE *out, const char *tag, duct_log_lvl_t lvl, const char *fmt, va_list args)
{
    static thread_local log_stamp_t stamp;
    char line[log_line_max];
    uint64_t wall = duct_tickwall_read_ns(&stamp.wall, log_resync_ns);
    int64_t sec = (int64_t)(wall / log_second_ns);
    if ((uint64_t)(sec - stamp.start) >= log_minute_s)
        s_minute(&stamp, sec);
    memcpy(line, stamp.head, log_head_len);
    s_digits(line + log_head_len, (unsigned)(sec - stamp.start), 2u);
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
    auto word = log_lvl_name[lvl];
    if (!s_color_stream(out) || duct_atomic_load(&s_logger, acquire)
        || s_way == duct_log_way_handoff) {
        memcpy(line + at, word.name, word.len);
        memset(line + at + word.len, ' ', log_lvl_w - word.len + 1u);
        at += log_lvl_w + 1u;
    }
    size_t room = sizeof line - at - 1u;
    int wanted = vsnprintf(line + at, room, fmt, args);
    size_t len = wanted < 0 ? 0u : (size_t)wanted < room ? (size_t)wanted : room - 1u;
    if (wanted >= 0 && (size_t)wanted >= room)
        memcpy(line + at + len - 3u, "...", 3u);
    line[at + len] = '\n';
    size_t total = at + len + 1u;
    if (s_way == duct_log_way_cell) {
        duct_log_cell_put(out, lvl, line, total);
        return;
    }
    if (s_way == duct_log_way_handoff) {
        auto handoff = duct_atomic_load(&s_handoff, acquire);
        if (handoff(out, lvl, line, total))
            return;
    }
    s_write_now(out, lvl, line, total);
}

void duct_log(FILE *out, const char *tag, duct_log_lvl_t lvl, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    s_line_v(out, tag, lvl, fmt, args);
    va_end(args);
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
