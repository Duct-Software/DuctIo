/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_log.c
 *  @brief Timestamped log line of the engine and of the programs built on it.
 *
 *  A line opens with the local time to the millisecond. Each thread keeps the date, hour
 *  and minute of the minute it last wrote as text and writes the seconds and milliseconds
 *  as digits from its wall clock, so a line inside that minute costs no calendar conversion.
 *
 *  A finished line goes to the process's logger when one is installed, to the stream otherwise.
 *  The logger is one atomic pointer read once per line, so a line meets the old logger or the new.
 */

#include "duct_core.h"
#include "duct_log.h"
#include "duct_ticks.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/** Stamp head of a second the platform cannot convert, and the template the head's fields are written over. */
static constexpr char log_blank_head[] = "0000-00-00 00:00:";

/** @brief Sizes of the line buffer and of the stamp, bytes. */
enum : size_t {
    log_line_max  = 1024u,                      /**< Buffer a line is built in. */
    log_head_len  = sizeof log_blank_head - 1u, /**< Stamp head: date, hour and minute, ending in a colon. */
    log_stamp_len = log_head_len + 7u,          /**< Whole stamp: the head, two digits of seconds, a point, three of milliseconds and a blank. */
};

/** @brief Time constants of the stamp. */
enum : uint64_t {
    log_second_ns = 1'000'000'000u, /**< Nanoseconds in a second. */
    log_milli_ns  = 1'000'000u,     /**< Nanoseconds in a millisecond. */
    log_resync_ns = log_second_ns,  /**< Longest time a step of the system clock stays out of the stamps. */
    log_minute_s  = 60u,            /**< Seconds one stamp head serves. */
};

/** @brief The installed logger, nullptr for none. */
static const duct_logger_t * _Atomic s_logger;

static _Atomic duct_log_handoff_fn s_handoff;

static thread_local duct_log_way_t s_way;

typedef struct {
    FILE    *out;
    uint32_t len;
    uint32_t pad;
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
    char            head[sizeof log_blank_head]; /**< Local date, hour and minute of that minute as YYYY-MM-DD HH:MM:. */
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
    s_digits(stamp->head, (unsigned)(local.tm_year + 1900), 4u);
    s_digits(stamp->head + 5, (unsigned)(local.tm_mon + 1), 2u);
    s_digits(stamp->head + 8, (unsigned)local.tm_mday, 2u);
    s_digits(stamp->head + 11, (unsigned)local.tm_hour, 2u);
    s_digits(stamp->head + 14, (unsigned)local.tm_min, 2u);
}

static void s_write_now(FILE *out, const char *line, size_t len)
{
    auto logger = duct_atomic_load(&s_logger, acquire);
    if (!logger) {
        duct_discard fwrite(line, 1u, len, out);
        return;
    }
    logger->write(logger->ctx, out, line, len);
    if (logger->flush)
        logger->flush(logger->ctx);
}

/* The records of one group are handed over as one span of whole lines: the
 * walk squeezes each group's bodies together in place, closing the holes the
 * record heads leave between them. */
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
            if (next.out != head.out)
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
            logger->write(logger->ctx, head.out, cell->data + flat, to - flat);
        else
            duct_discard fwrite(cell->data + flat, 1u, to - flat, head.out);
        flat = to;
        at = end;
    }
    if (logger && logger->flush)
        logger->flush(logger->ctx);
}

void duct_log_cell_put(FILE *out, const char *line, size_t len)
{
    auto cell = s_cell ? s_cell
              : (s_cell = duct_at(duct_new(log_cell_t, 1u, 0u, duct_log_cell_bytes)));
    if (!cell || cell->state == cell_writing) {
        s_write_now(out, line, len);
        return;
    }
    size_t need = sizeof(log_rec_t) + len;
    if (cell->used + need > duct_log_cell_bytes)
        duct_log_flush();
    log_rec_t head = { .out = out, .len = (uint32_t)len };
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

/* The head is rebuilt when the clock leaves its minute. The unsigned difference sends a clock
 * stepped back to the rebuild as well. */
void duct_log(FILE *out, const char *fmt, ...)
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
    size_t room = sizeof line - log_stamp_len - 1u;
    va_list args;
    va_start(args, fmt);
    int wanted = vsnprintf(line + log_stamp_len, room, fmt, args);
    va_end(args);
    size_t len = wanted < 0 ? 0u : (size_t)wanted < room ? (size_t)wanted : room - 1u;
    if (wanted >= 0 && (size_t)wanted >= room)
        memcpy(line + log_stamp_len + len - 3u, "...", 3u);
    line[log_stamp_len + len] = '\n';
    size_t total = log_stamp_len + len + 1u;
    if (s_way == duct_log_way_cell) {
        duct_log_cell_put(out, line, total);
        return;
    }
    if (s_way == duct_log_way_handoff) {
        auto handoff = duct_atomic_load(&s_handoff, acquire);
        if (handoff(out, line, total))
            return;
    }
    s_write_now(out, line, total);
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
