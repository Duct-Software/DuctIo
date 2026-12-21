/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

/** @file log_test.c
 *  @brief The timestamped log line of duct_core.h and the batch it travels in.
 *
 *  The line's shape: @c sc_line expects a line to open with the local date and
 *  time to the millisecond, as of the moment of the call, then a blank, the
 *  level word and the formatted message. @c sc_burst expects lines written back
 *  to back by one thread to come out whole, in order, none lost, with stamps
 *  that never leave the span of the writing. @c sc_truncate expects a message
 *  past the line cap to be cut to a line of that cap ending in an ellipsis.
 *  @c sc_threads expects the lines of several plain threads to come out whole,
 *  each once. @c sc_localtime expects a plain time to convert and a time past
 *  the platform's range to be refused. @c sc_tag expects the bracketed tag
 *  field over sixteen columns and the level word after it. @c sc_error expects
 *  duct_log_err to append the text duct_strerr gives for the code. @c sc_logger
 *  expects a logger with no write function to be ignored, a later logger to
 *  take over, a finished earlier one to leave the standing one alone, and the
 *  console to take the lines once the last logger left. @c sc_console_line and
 *  @c sc_guard_note expect the console's own line and the guard note.
 *
 *  The batch: @c sc_cell_batch expects a thread's way @c cell to hold its lines
 *  until the flush, then to hand them to the logger whole, in order, in one
 *  write and one flush. @c sc_cell_valve expects a regionful of lines to leave
 *  through more than one write, none lost, no piece wider than the region.
 *  @c sc_cell_writing expects a line the logger's own write makes to arrive at
 *  once, leave nothing behind and come once. @c sc_sync expects a sync line to
 *  pass the region's standing line. @c sc_handoff expects a hand-off thread's
 *  lines to reach the logger through duct_log_flush_all, every write made on a
 *  worker. @c sc_flush_all expects a worker busy in its work to answer the
 *  flush-all with its line at the logger. @c sc_stop_flush expects the stop to
 *  write the last line of a worker still in its work. @c sc_concurrent expects
 *  the lines of workers and hand-off threads at once to come out whole, each
 *  once, a worker's in order, every write on a worker. @c sc_bench times the
 *  ways per call.
 */

#include "duct_core.h"
#include "duct.h"
#include "duct_log.h"
#include "duct_logger.h"
#include "duct_ticks.h"
#include "test_helpers.h"

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define expect(cond, msg) do { if (!(cond)) return msg; } while (0)

/** @brief Threads that write at once. */
static constexpr unsigned log_threads  = 4u;
/** @brief Lines each thread writes. */
static constexpr unsigned log_lines    = 200u;
/** @brief Bytes of the longest line the log writes, newline included. */
static constexpr size_t   log_cap      = 1024u;
/** @brief Lines one thread writes back to back. */
static constexpr unsigned log_burst    = 2000u;
/** @brief Milliseconds a stamp may fall behind the one before it: the two clock reads of a resync are not one instant. */
static constexpr long long log_jitter_ms = 2;
/** @brief Lines a cell scenario's thread writes for one batch. */
static constexpr unsigned cell_lines   = 50u;
/** @brief Lines the valve scenario writes past one region. */
static constexpr unsigned valve_lines  = 200u;
/** @brief Lines the hand-off scenario's thread posts. */
static constexpr unsigned hand_lines   = 30u;
/** @brief Workers the engine runs and hand-off threads that write at once. */
static constexpr unsigned log_workers  = 4u;
static constexpr unsigned log_hands    = 2u;
/** @brief Bytes of the span the capture logger keeps, the widest burst included. */
static constexpr size_t   span_cap     = 131072u;
/** @brief Milliseconds the checks wait for the last lines to land. */
static constexpr unsigned log_wait_ms  = 5000u;

/** @brief Columns ahead of the message of a tagless line: the stamp, its blank and the level word. */
static constexpr size_t msg_at = 26u;

/** @brief Whether @p hay holds @p needle whole. */
static bool s_holds(const char *hay, size_t len, const char *needle, size_t wide)
{
    if (len < wide)
        return false;
    for (size_t at = 0u; at <= len - wide; ++at)
        if (memcmp(hay + at, needle, wide) == 0)
            return true;
    return false;
}

/** @brief What the test logger took: the lines, the calls and the worker verdict of each write. */
typedef struct {
    atomic_uint     lines;     /**< Whole lines taken, counted by their newlines. */
    atomic_uint     flushes;   /**< Flush calls of the logger. */
    atomic_uint     writes;    /**< Write calls of the logger. */
    atomic_uint     on_worker; /**< Write calls made on a worker thread. */
    atomic_ullong   max_piece; /**< Widest run one write call took, bytes. */
    pthread_mutex_t lock;      /**< Guards the span and the echo flag. */
    char            span[span_cap]; /**< The taken bytes, in the order the writes came. */
    size_t          used;      /**< Bytes the span holds. */
    bool            echo;      /**< A write holding the echo token calls duct_log itself. */
} taken_t;

/** @brief The first capture tally, the scenarios' shared one. */
static taken_t s_taken;
/** @brief The second capture tally, the logger takeover's later one. */
static taken_t s_later;

/** @brief Zero the tally's counters and span for its next scenario. */
static void taken_reset(taken_t *taken)
{
    duct_atomic_store(&taken->lines, 0u, relaxed);
    duct_atomic_store(&taken->flushes, 0u, relaxed);
    duct_atomic_store(&taken->writes, 0u, relaxed);
    duct_atomic_store(&taken->on_worker, 0u, relaxed);
    duct_atomic_store(&taken->max_piece, 0ull, relaxed);
    pthread_mutex_lock(&taken->lock);
    taken->used = 0u;
    taken->span[0] = '\0';
    taken->echo = false;
    pthread_mutex_unlock(&taken->lock);
}

/** @brief Whether the run @p lines holds the token the write's own line carries. */
static bool s_echo_token(const char *lines, size_t len)
{
    return s_holds(lines, len, "outer", 5u);
}

static void taken_write(void *ctx, duct_log_lvl_t lvl, const char *lines, size_t len)
{
    auto taken = (taken_t *)ctx;
    duct_do_if(duct_worker_self() != duct_worker_none,
               duct_atomic_fetch(add, &taken->on_worker, 1u, relaxed));
    duct_atomic_fetch(add, &taken->writes, 1u, relaxed);
    unsigned nl = 0u;
    for (size_t at = 0u; at < len; ++at)
        nl += lines[at] == '\n';
    duct_atomic_fetch(add, &taken->lines, nl, relaxed);
    duct_do_if(duct_atomic_load(&taken->max_piece, relaxed) < (unsigned long long)len,
               duct_atomic_store(&taken->max_piece, (unsigned long long)len, relaxed));
    pthread_mutex_lock(&taken->lock);
    size_t room = sizeof taken->span - taken->used - 1u;
    size_t take = len < room ? len : room;
    memcpy(taken->span + taken->used, lines, take);
    taken->used += take;
    taken->span[taken->used] = '\0';
    bool echo = taken->echo && s_echo_token(lines, len);
    pthread_mutex_unlock(&taken->lock);
    /* A line born inside the write finds the region mid-write and leaves at once. */
    duct_do_if(echo, duct_log(nullptr, lvl, "the inner line the write echoes"));
}

static void taken_flush(void *ctx)
{
    duct_atomic_fetch(add, &((taken_t *)ctx)->flushes, 1u, relaxed);
}

static const duct_logger_t s_taken_logger = { .write = taken_write, .flush = taken_flush, .ctx = &s_taken };
static const duct_logger_t s_later_logger = { .write = taken_write, .flush = taken_flush, .ctx = &s_later };

/** @brief The engine-less scenarios' table: the arm answers yes and posts
 *  nothing, so the batch stands until the test writes it itself. */
static bool s_fake_arm(void)
{
    return true;
}

static const duct_log_engine_t s_fake_engine = { .arm = s_fake_arm };

/** RFC month names of the stamp, index = the number of the month minus one. */
static constexpr char stamp_months[12][4] = {
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
};

/** @brief Parse the stamp at the head of @p line.
 *  The RFC stamp carries no year; the run's own year stands in, the tests read the
 *  stamps on the thread that wrote them. The message offset walks past the level
 *  word every logger line carries.
 *  @return the offset of the message, 0 when the line does not open with a stamp or names a time that does not exist.
 */
static size_t stamp_of(const char *line, time_t *when)
{
    char month_name[4] = {};
    int day, hour, minute, second, milli, used = 0;
    if (sscanf(line, "%3[A-Za-z]%2d %2d:%2d:%2d.%3d%n", month_name, &day, &hour, &minute, &second, &milli,
               &used) != 6 || used != 19 || line[used] != ' ')
        return 0u;
    int month = 0;
    while (month < 12 && memcmp(stamp_months[month], month_name, 3u) != 0)
        ++month;
    if (month == 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 61)
        return 0u;
    time_t now = time(nullptr);
    struct tm tm = { .tm_year = localtime(&now)->tm_year, .tm_mon = month, .tm_mday = day,
                     .tm_hour = hour, .tm_min = minute, .tm_sec = second, .tm_isdst = -1 };
    *when = mktime(&tm);
    return msg_at;
}

/** @brief Copy the one line at @p at, its newline in, into @p out.
 *  @return the bytes consumed, the walk's step to the next line.
 */
static size_t s_line_copy(char *out, size_t cap, const char *at)
{
    const char *end = strchr(at, '\n');
    size_t wide = end ? (size_t)(end - at) + 1u : strlen(at);
    duct_do_if(wide + 1u > cap, wide = cap - 1u);
    memcpy(out, at, wide);
    out[wide] = '\0';
    return wide;
}

static const char *sc_line(void)
{
    time_t before = time(nullptr);
    duct_log(nullptr, duct_log_lvl_info, "port %u of %s", 4433u, "the server");
    duct_log(nullptr, duct_log_lvl_info, "%s", "");
    time_t after = time(nullptr);
    pthread_mutex_lock(&s_taken.lock);
    char first[log_cap],
         second[log_cap];
    size_t took = s_line_copy(first, sizeof first, s_taken.span);
    size_t took2 = took ? s_line_copy(second, sizeof second, s_taken.span + took) : 0u;
    bool two = took && took2 && s_taken.span[took + took2] == '\0';
    pthread_mutex_unlock(&s_taken.lock);
    expect(two, "two lines written do not read back as two lines");
    time_t when = 0;
    size_t at = stamp_of(first, &when);
    expect(at, "a line does not open with the stamp");
    expect(when >= before - 1 && when <= after + 1, "the stamp is not the time of the call");
    expect(strcmp(first + at, "port 4433 of the server\n") == 0, "the message is not the one formatted");
    at = stamp_of(second, &when);
    expect(at && strcmp(second + at, "\n") == 0, "an empty message is not a stamp and a newline");
    expect(when >= before - 1 && when <= after + 1, "the stamp of a second line is not the time of the call");
    return nullptr;
}

static const char *sc_burst(void)
{
    taken_reset(&s_taken);
    time_t before = time(nullptr);
    for (unsigned n = 0u; n < log_burst; ++n)
        duct_log(nullptr, duct_log_lvl_info, "n%u", n);
    time_t after = time(nullptr);
    pthread_mutex_lock(&s_taken.lock);
    long long last_ms = 0;
    unsigned total = 0u;
    const char *err = nullptr;
    for (const char *line = s_taken.span; !err && line && *line;) {
        time_t when = 0;
        size_t at = stamp_of(line, &when);
        unsigned n = 0u;
        long long ms = (long long)when * 1000 + (line[16] - '0') * 100 + (line[17] - '0') * 10 + (line[18] - '0');
        if (!at || sscanf(line + at, "n%u", &n) != 1 || n != total)
            err = "a line of a burst is not whole or out of order";
        else if (when < before - 1 || when > after + 1)
            err = "the stamp of a line of a burst is not the time of the call";
        else if (ms + log_jitter_ms < last_ms)
            err = "a stamp of a burst goes back";
        else {
            last_ms = ms;
            ++total;
        }
        line = strchr(line, '\n');
        line = line ? line + 1 : nullptr;
    }
    pthread_mutex_unlock(&s_taken.lock);
    return err ? err : total != log_burst ? "a line of a burst is lost" : nullptr;
}

static const char *sc_truncate(void)
{
    taken_reset(&s_taken);
    char big[3000];
    memset(big, 'x', sizeof big - 1u);
    big[sizeof big - 1u] = '\0';
    duct_log(nullptr, duct_log_lvl_info, "%s", big);
    duct_log(nullptr, duct_log_lvl_info, "after %d", 7);
    pthread_mutex_lock(&s_taken.lock);
    char cut[log_cap + 1u],
         next[log_cap];
    size_t took = s_line_copy(cut, sizeof cut, s_taken.span);
    size_t took2 = took ? s_line_copy(next, sizeof next, s_taken.span + took) : 0u;
    bool read = took && took2 && s_taken.span[took + took2] == '\0';
    pthread_mutex_unlock(&s_taken.lock);
    expect(read, "a long line and a short one do not read back");
    size_t len = strlen(cut);
    expect(len <= log_cap && len > log_cap - 8u, "a long message is not cut to the line cap");
    expect(len >= 4u && memcmp(cut + len - 4u, "...\n", 4u) == 0, "a cut line does not end in an ellipsis");
    time_t when = 0;
    size_t at = stamp_of(next, &when);
    expect(at && strcmp(next + at, "after 7\n") == 0, "the line after a cut one is not whole");
    return nullptr;
}

static void *writer(void *arg)
{
    unsigned id = (unsigned)(uintptr_t)arg;
    for (unsigned n = 0u; n < log_lines; ++n)
        duct_log(nullptr, duct_log_lvl_info, "t%u n%u", id, n);
    return nullptr;
}

static const char *sc_threads(void)
{
    taken_reset(&s_taken);
    pthread_t threads[log_threads];
    unsigned started = 0u;
    for (; started < log_threads; ++started)
        if (pthread_create(&threads[started], nullptr, writer, (void *)(uintptr_t)started) != 0)
            break;
    for (unsigned i = 0u; i < started; ++i)
        pthread_join(threads[i], nullptr);
    expect(started == log_threads, "a writer thread does not start");
    static bool seen[log_threads][log_lines];
    memset(seen, 0, sizeof seen);
    unsigned total = 0u;
    const char *err = nullptr;
    time_t lo = time(nullptr) - 60;
    pthread_mutex_lock(&s_taken.lock);
    for (const char *line = s_taken.span; !err && line && *line;) {
        time_t when = 0;
        size_t at = stamp_of(line, &when);
        unsigned id, n;
        char end = '\0';
        if (!at || sscanf(line + at, "t%u n%u%c", &id, &n, &end) != 3 || end != '\n' || id >= log_threads
            || n >= log_lines || when < lo || when > lo + 120)
            err = "a line written by a thread is not whole";
        else if (seen[id][n])
            err = "a line written by a thread comes out twice";
        else {
            seen[id][n] = true;
            ++total;
        }
        line = strchr(line, '\n');
        line = line ? line + 1 : nullptr;
    }
    pthread_mutex_unlock(&s_taken.lock);
    return err ? err : total != log_threads * log_lines ? "a line written by a thread is lost" : nullptr;
}

static const char *sc_localtime(void)
{
    struct tm tm = {};
    expect(duct_localtime(1'700'000'000, &tm), "a plain time does not convert");
    expect(tm.tm_year == 123, "a time of November 2023 is not in the year 2023");
    expect(!duct_localtime(INT64_MAX, &tm), "a time past the platform's range converts");
    return nullptr;
}

/** @brief Columns the RFC stamp, the tag field and the level word of a line take. */
enum : size_t {
    tag_stamp_cols  = 20u, /**< The stamp and its blank. */
    tag_field_cols  = 16u, /**< The bracketed tag, the pad after the closing bracket in. */
    tag_lvl_cols    = 6u,  /**< The level word over five columns and its blank. */
};

static const char *sc_tag(void)
{
    taken_reset(&s_taken);
    duct_log("ductun-client", duct_log_lvl_info, "netgen %u begins", 7u);
    duct_log("duct", duct_log_lvl_dbg, "tiny");
    duct_log(nullptr, duct_log_lvl_info, "no tag at all");
    pthread_mutex_lock(&s_taken.lock);
    char wide[log_cap],
         narrow[log_cap],
         plain[log_cap];
    size_t took = s_line_copy(wide, sizeof wide, s_taken.span);
    size_t took2 = took ? s_line_copy(narrow, sizeof narrow, s_taken.span + took) : 0u;
    size_t took3 = took && took2 ? s_line_copy(plain, sizeof plain, s_taken.span + took + took2) : 0u;
    bool three = took && took2 && took3 && s_taken.span[took + took2 + took3] == '\0';
    pthread_mutex_unlock(&s_taken.lock);
    expect(three, "the tagged lines do not read back as three");
    constexpr size_t body_at = tag_stamp_cols + tag_field_cols + tag_lvl_cols;
    time_t when = 0;
    expect(stamp_of(wide, &when) != 0u, "a tagged line does not open with the stamp");
    expect(memcmp(wide + tag_stamp_cols, "[ductun-client] ", tag_field_cols) == 0,
           "the tag is not bracketed and padded to its field");
    expect(memcmp(wide + tag_stamp_cols + tag_field_cols, "INFO ", 5u) == 0 && wide[body_at - 1u] == ' ',
           "the level word does not follow the tag field");
    expect(strcmp(wide + body_at, "netgen 7 begins\n") == 0, "the tagged message is not the one formatted");
    expect(memcmp(narrow + tag_stamp_cols, "[duct]          ", tag_field_cols) == 0
           && strcmp(narrow + body_at, "tiny\n") == 0,
           "a short tag does not hold its field");
    time_t bare = 0;
    size_t at = stamp_of(plain, &bare);
    expect(at && strcmp(plain + at, "no tag at all\n") == 0,
           "a line without a tag does not read as before");
    return nullptr;
}

static const char *sc_error(void)
{
    taken_reset(&s_taken);
    constexpr int code = 2;
    char text[duct_err_text_max];
    duct_strerr(code, text, sizeof text);
    duct_log_err(code, "port %u of %s", 4433u, "the server");
    duct_log_err(code, "plain");
    char want[log_cap];
    snprintf(want, sizeof want, "port 4433 of the server: %s\n", text);
    pthread_mutex_lock(&s_taken.lock);
    bool full = strstr(s_taken.span, want) != nullptr;
    snprintf(want, sizeof want, "plain: %s\n", text);
    full = full && strstr(s_taken.span, want) != nullptr;
    pthread_mutex_unlock(&s_taken.lock);
    expect(full, "a line with an error is not the message, a colon and the text of the code");
    return nullptr;
}

/** @brief A logger with no write function: the slot refuses it, the lines pass it by. */
static const duct_logger_t s_mute_logger = {};

static const char *sc_logger(void)
{
    taken_reset(&s_taken);
    taken_reset(&s_later);
    duct_logger_init(&s_mute_logger);
    duct_logger_init(&s_taken_logger);
    duct_log(nullptr, duct_log_lvl_info, "to the logger %d", 1);
    duct_log_err(2, "and again");
    expect(duct_atomic_load(&s_taken.lines, acquire) == 2u,
           "a standing logger does not take the lines written while it stands");
    duct_logger_init(&s_mute_logger);
    duct_log(nullptr, duct_log_lvl_info, "the mute one takes nothing");
    expect(duct_atomic_load(&s_taken.lines, acquire) == 3u, "a logger with no write function took the line");
    duct_logger_init(&s_later_logger);
    duct_log(nullptr, duct_log_lvl_info, "to the later logger");
    duct_logger_fini(&s_taken_logger);
    duct_log(nullptr, duct_log_lvl_info, "still the later one");
    expect(duct_atomic_load(&s_later.lines, acquire) == 2u
           && duct_atomic_load(&s_taken.lines, acquire) == 3u,
           "a logger installed later does not take over, or an earlier one left takes lines again");
    duct_logger_fini(&s_later_logger);
    duct_log(nullptr, duct_log_lvl_info, "the console takes the last one");
    expect(duct_atomic_load(&s_later.lines, acquire) == 2u,
           "a finished logger took a line written after it left");
    char text[duct_err_text_max],
         want[log_cap];
    duct_strerr(2, text, sizeof text);
    snprintf(want, sizeof want, "and again: %s\n", text);
    pthread_mutex_lock(&s_taken.lock);
    bool got_err = strstr(s_taken.span, want) != nullptr;
    pthread_mutex_unlock(&s_taken.lock);
    expect(got_err, "a line in the logger is not the line the console would have had");
    duct_logger_init(&s_taken_logger);
    return nullptr;
}

/* stdout goes to a temporary file for a scenario's span: the info level's console stream. */
static FILE *s_stdout_capture(int *saved)
{
    fflush(nullptr);
    *saved = dup(fileno(stdout));
    FILE *cap = tmpfile();
    if (*saved < 0 || !cap) {
        if (*saved >= 0)
            close(*saved);
        return nullptr;
    }
    dup2(fileno(cap), fileno(stdout));
    return cap;
}

static void s_stdout_release(FILE *cap, int saved)
{
    fflush(nullptr);
    dup2(saved, fileno(stdout));
    close(saved);
    rewind(cap);
}

static const char *sc_console_line(void)
{
    taken_reset(&s_taken);
    int saved = -1;
    FILE *cap = s_stdout_capture(&saved);
    expect(cap, "the console capture does not start");
    duct_log_console_line("ductun-client", duct_log_lvl_info, "to the terminal %d", 1);
    duct_log(nullptr, duct_log_lvl_info, "to the logger %d", 2);
    s_stdout_release(cap, saved);
    char text[log_cap] = {};
    size_t n = fread(text, 1u, sizeof text - 1u, cap);
    text[n] = '\0';
    fclose(cap);
    expect(strstr(text, "[ductun-client]") && strstr(text, "INFO ") && strstr(text, "to the terminal 1\n"),
           "the console's own line is not a stamped line on the console stream");
    expect(!strstr(text, "to the logger"), "a line of the logger reached the console stream");
    expect(duct_atomic_load(&s_taken.lines, acquire) == 1u, "the logger did not take its own line alone");
    return nullptr;
}

static const char *sc_guard_note(void)
{
    taken_reset(&s_taken);
    duct_guard_note("the guard note %d", 7);
#if DUCT_DBG
    bool got = false;
    pthread_mutex_lock(&s_taken.lock);
    got = strstr(s_taken.span, "the guard note 7\n") != nullptr;
    pthread_mutex_unlock(&s_taken.lock);
    expect(duct_atomic_load(&s_taken.lines, acquire) == 1u && got,
           "the guard note does not reach the logger as one line");
#else
    expect(duct_atomic_load(&s_taken.lines, acquire) == 0u, "a build without DUCT_DBG took the guard note");
#endif
    return nullptr;
}

static const char *sc_cell_batch(void)
{
    duct_log_engine_set(&s_fake_engine);
    taken_reset(&s_taken);
    duct_log_way(duct_log_way_cell);
    for (unsigned n = 0u; n < cell_lines; ++n)
        duct_log(nullptr, duct_log_lvl_info, "n%u", n);
    expect(duct_atomic_load(&s_taken.lines, acquire) == 0u, "a cell line left before the batch's flush");
    duct_log_flush();
    expect(duct_atomic_load(&s_taken.lines, acquire) == cell_lines, "the batch's lines did not all reach the logger");
    expect(duct_atomic_load(&s_taken.flushes, acquire) == 1u, "the batch's flush is not one call");
    expect(duct_atomic_load(&s_taken.writes, acquire) == 1u, "the batch did not leave in one write");
    pthread_mutex_lock(&s_taken.lock);
    const char *at = s_taken.span;
    bool ordered = true;
    for (unsigned want = 0u; ordered && want < cell_lines; ++want) {
        unsigned got_seq = 0u;
        char end = '\0';
        ordered = sscanf(at + msg_at, "n%u%c", &got_seq, &end) == 2 && end == '\n' && got_seq == want;
        at = strchr(at, '\n');
        at = at ? at + 1 : nullptr;
        ordered = ordered && (want + 1u < cell_lines ? at != nullptr : at && !*at);
    }
    pthread_mutex_unlock(&s_taken.lock);
    expect(ordered, "the batch's lines did not keep their order");
    duct_log_way(duct_log_way_sync);
    return nullptr;
}

/** @brief The pad that pushes every valve line past a hundred bytes. */
static constexpr char valve_pad[] =
    " of the valve line that pushes the region past its cap with room to spare";

static const char *sc_cell_valve(void)
{
    duct_log_engine_set(&s_fake_engine);
    taken_reset(&s_taken);
    duct_log_way(duct_log_way_cell);
    for (unsigned n = 0u; n < valve_lines; ++n)
        duct_log(nullptr, duct_log_lvl_info, "v%03u%s", n, valve_pad);
    duct_log_flush();
    duct_log_way(duct_log_way_sync);
    expect(duct_atomic_load(&s_taken.lines, acquire) == valve_lines, "the valve lost a line of the region");
    expect(duct_atomic_load(&s_taken.flushes, acquire) > 1u, "the valve left the region to one write");
    expect(duct_atomic_load(&s_taken.max_piece, relaxed) <= duct_log_cell_bytes,
           "a piece of the valve is wider than the region");
    return nullptr;
}

static const char *sc_cell_writing(void)
{
    duct_log_engine_set(&s_fake_engine);
    taken_reset(&s_taken);
    pthread_mutex_lock(&s_taken.lock);
    s_taken.echo = true;
    pthread_mutex_unlock(&s_taken.lock);
    duct_log_way(duct_log_way_cell);
    duct_log(nullptr, duct_log_lvl_info, "the outer line the write echoes");
    duct_log_flush();
    expect(duct_atomic_load(&s_taken.lines, acquire) == 2u,
           "the echoed line did not arrive at once, or the outer line was lost");
    pthread_mutex_lock(&s_taken.lock);
    auto outer = strstr(s_taken.span, "the outer line");
    auto inner = strstr(s_taken.span, "the inner line");
    bool once = outer && inner && outer < inner && !strstr(outer + 1u, "the outer line")
             && !strstr(inner + 1u, "the inner line");
    pthread_mutex_unlock(&s_taken.lock);
    expect(once, "the echoed line did not come once after the line that wrote it");
    duct_log_flush();
    expect(duct_atomic_load(&s_taken.lines, acquire) == 2u, "a line of the region stayed behind the flush");
    expect(duct_atomic_load(&s_taken.writes, acquire) == 2u, "the second flush wrote the empty region");
    duct_log_way(duct_log_way_sync);
    return nullptr;
}

static const char *sc_sync(void)
{
    duct_log_engine_set(&s_fake_engine);
    taken_reset(&s_taken);
    duct_log_way(duct_log_way_cell);
    duct_log(nullptr, duct_log_lvl_info, "the region's line");
    expect(duct_atomic_load(&s_taken.lines, acquire) == 0u, "a region line left before its flush");
    duct_log_sync(nullptr, duct_log_lvl_info, "the sync line");
    expect(duct_atomic_load(&s_taken.lines, acquire) == 1u, "the sync line did not reach the logger at once");
    pthread_mutex_lock(&s_taken.lock);
    bool alone = strstr(s_taken.span, "the sync line") && !strstr(s_taken.span, "the region's line");
    pthread_mutex_unlock(&s_taken.lock);
    expect(alone, "the sync call wrote the region's line too");
    duct_log_flush();
    expect(duct_atomic_load(&s_taken.lines, acquire) == 2u, "the region's line did not leave at its flush");
    duct_log_way(duct_log_way_sync);
    return nullptr;
}

static void *hand_writer(void *)
{
    duct_log_way(duct_log_way_handoff);
    for (unsigned n = 0u; n < hand_lines; ++n)
        duct_log(nullptr, duct_log_lvl_info, "h n%u", n);
    duct_log_way(duct_log_way_sync);
    return nullptr;
}

static const char *sc_handoff(void)
{
    taken_reset(&s_taken);
    auto engine = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = 2u });
    expect(engine, "the engine does not launch");
    pthread_t hand;
    expect(pthread_create(&hand, nullptr, hand_writer, nullptr) == 0, "the hand-off thread does not start");
    pthread_join(hand, nullptr);
    duct_log_flush_all();
    expect(duct_atomic_load(&s_taken.lines, acquire) == hand_lines, "the hand-off lines did not all reach the logger");
    expect(duct_atomic_load(&s_taken.on_worker, acquire) == duct_atomic_load(&s_taken.writes, acquire)
           && duct_atomic_load(&s_taken.writes, acquire) != 0u,
           "a write of the hand-off batch left a worker thread");
    expect(duct_engine_stop(engine) == rc_ok, "the engine does not stop");
    duct_engine_destroy(engine);
    return nullptr;
}

static void s_slow_writer(duct_engine_t *, unsigned, void *)
{
    duct_log(nullptr, duct_log_lvl_info, "the flush-all line");
    th_sleep_ms(200u);
}

static const char *sc_flush_all(void)
{
    taken_reset(&s_taken);
    auto engine = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = 1u });
    expect(engine, "the engine does not launch");
    expect(duct_worker_post_work(0u, engine, s_slow_writer, nullptr) == rc_ok, "the slow writer is not posted");
    duct_log_flush_all();
    pthread_mutex_lock(&s_taken.lock);
    bool took_line = strstr(s_taken.span, "the flush-all line") != nullptr;
    pthread_mutex_unlock(&s_taken.lock);
    expect(took_line, "the flush-all returned before the worker's line reached the logger");
    expect(duct_atomic_load(&s_taken.on_worker, acquire) == duct_atomic_load(&s_taken.writes, acquire)
           && duct_atomic_load(&s_taken.writes, acquire) != 0u,
           "the worker's batch left a worker thread");
    expect(duct_engine_stop(engine) == rc_ok, "the engine does not stop");
    duct_engine_destroy(engine);
    return nullptr;
}

static void s_slow_stopper(duct_engine_t *, unsigned, void *)
{
    duct_log(nullptr, duct_log_lvl_info, "the stop line");
    th_sleep_ms(300u);
}

static const char *sc_stop_flush(void)
{
    taken_reset(&s_taken);
    auto engine = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = 1u });
    expect(engine, "the engine does not launch");
    expect(duct_worker_post_work(0u, engine, s_slow_stopper, nullptr) == rc_ok, "the slow stopper is not posted");
    expect(duct_engine_stop(engine) == rc_ok, "the engine does not stop");
    duct_engine_destroy(engine);
    pthread_mutex_lock(&s_taken.lock);
    bool took_line = strstr(s_taken.span, "the stop line") != nullptr;
    pthread_mutex_unlock(&s_taken.lock);
    expect(took_line, "the stop did not write the worker's last line");
    expect(duct_atomic_load(&s_taken.on_worker, acquire) == duct_atomic_load(&s_taken.writes, acquire)
           && duct_atomic_load(&s_taken.writes, acquire) != 0u,
           "the stopped worker's batch left a worker thread");
    return nullptr;
}

/** @brief Rows of the concurrent tally: a worker's lines at 0, a hand-off thread's at 1. */
enum : unsigned { batch_worker = 0u, batch_hand = 1u, batch_kinds = 2u };

/** @brief What the concurrent tally counts: the tagged lines, the anomalies, the writes off a worker, the flushes and each writer's lines seen. */
typedef struct {
    atomic_uint     lines;      /**< Tagged lines taken. */
    atomic_ullong   bad;        /**< Lines repeated or out of order where order holds. */
    atomic_ullong   off_worker; /**< Write calls made off a worker thread. */
    atomic_ullong   flushes;    /**< Flush calls of the logger. */
    atomic_ullong   runs;       /**< Posted worker writers that ran. */
    pthread_mutex_t lock;       /**< Guards the tally of lines. */
    unsigned        last[log_workers]; /**< Last sequence of a worker's writer, UINT_MAX before its first line. */
    bool            seen[batch_kinds][log_workers][log_lines]; /**< Whether a writer's line of a sequence came out. */
} batch_t;

/** @brief The concurrent tally. */
static batch_t got;

static void batch_write(void *ctx, duct_log_lvl_t, const char *lines, size_t len)
{
    auto got = (batch_t *)ctx;
    if (duct_worker_self() == duct_worker_none)
        duct_atomic_fetch(add, &got->off_worker, 1ull, relaxed);
    /* A run of one level may carry several writers' lines: the line names no
     * stream any more, only the level groups a run. Each line answers for
     * itself; the worker's own stay in order inside its region. */
    for (size_t at = 0u; at < len;) {
        const char *line = lines + at;
        const char *stop = (const char *)memchr(line, '\n', len - at);
        size_t wide = stop ? (size_t)(stop - line) : len - at;
        at += wide + 1u;
        unsigned id, seq, kind;
        if (wide > msg_at && sscanf(line + msg_at, "w%u n%u", &id, &seq) == 2)
            kind = batch_worker;
        else if (wide > msg_at && sscanf(line + msg_at, "h%u n%u", &id, &seq) == 2)
            kind = batch_hand;
        else
            continue;
        pthread_mutex_lock(&got->lock);
        if (kind == batch_worker) {
            unsigned prev = got->last[id];
            if (prev == UINT_MAX ? seq != 0u : seq != prev + 1u)
                duct_atomic_fetch(add, &got->bad, 1ull, relaxed);
            got->last[id] = seq;
        }
        if (got->seen[kind][id][seq])
            duct_atomic_fetch(add, &got->bad, 1ull, relaxed);
        got->seen[kind][id][seq] = true;
        pthread_mutex_unlock(&got->lock);
        duct_atomic_fetch(add, &got->lines, 1u, release);
    }
}

static void batch_flush(void *ctx)
{
    duct_atomic_fetch(add, &((batch_t *)ctx)->flushes, 1ull, relaxed);
}

static void work_writer(duct_engine_t *, unsigned, void *ctx)
{
    duct_atomic_fetch(add, &got.runs, 1ull, relaxed);
    unsigned at = (unsigned)(uintptr_t)ctx;
    for (unsigned n = 0u; n < log_lines; ++n)
        duct_log(nullptr, duct_log_lvl_info, "w%u n%u", at, n);
}

static void *hand_writer_at(void *ctx)
{
    unsigned at = (unsigned)(uintptr_t)ctx;
    duct_log_way(duct_log_way_handoff);
    for (unsigned n = 0u; n < log_lines; ++n)
        duct_log(nullptr, duct_log_lvl_info, "h%u n%u", at, n);
    duct_log_way(duct_log_way_sync);
    return nullptr;
}

static const char *sc_concurrent(void)
{
    memset(got.last, 0xff, sizeof got.last);
    expect(pthread_mutex_init(&got.lock, nullptr) == 0, "the tally's lock does not open");
    auto engine = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = log_workers });
    expect(engine, "the engine does not launch");
    const duct_logger_t logger = { .write = batch_write, .flush = batch_flush, .ctx = &got };
    duct_logger_init(&logger);
    for (unsigned i = 0u; i < log_workers; ++i)
        expect(duct_worker_post_work(i, engine, work_writer, (void *)(uintptr_t)i) == rc_ok, "a worker's writing is not posted");
    pthread_t hands[log_hands];
    unsigned started = 0u;
    for (; started < log_hands; ++started)
        if (pthread_create(&hands[started], nullptr, hand_writer_at, (void *)(uintptr_t)started) != 0)
            break;
    for (unsigned i = 0u; i < started; ++i)
        pthread_join(hands[i], nullptr);
    expect(started == log_hands, "a hand-off thread does not start");
    unsigned waited = 0u;
    while (duct_atomic_load(&got.lines, acquire) < (log_workers + log_hands) * log_lines && waited < log_wait_ms) {
        th_sleep_ms(5u);
        waited += 5u;
    }
    expect(duct_atomic_load(&got.lines, acquire) == (log_workers + log_hands) * log_lines, "a line written at once is lost");
    expect(duct_atomic_load(&got.off_worker, relaxed) == 0u, "the logger wrote off a worker thread");
    expect(duct_atomic_load(&got.bad, relaxed) == 0u, "lines written at once came out twice or out of order");
    expect(duct_atomic_load(&got.runs, relaxed) == log_workers, "a posted worker writer did not run");
    for (unsigned i = 0u; i < log_workers; ++i)
        expect(got.last[i] == log_lines - 1u, "a worker's lines did not all come out in order");
    for (unsigned k = 0u; k < batch_kinds; ++k)
        for (unsigned i = 0u; i < (k == batch_worker ? log_workers : log_hands); ++i)
            for (unsigned n = 0u; n < log_lines; ++n)
                expect(got.seen[k][i][n], "a line written at once is lost");
    expect(duct_atomic_load(&got.flushes, relaxed) != 0u, "the logger was never flushed");
    duct_logger_fini(&logger);
    expect(duct_engine_stop(engine) == rc_ok, "the engine does not stop");
    duct_engine_destroy(engine);
    pthread_mutex_destroy(&got.lock);
    return nullptr;
}

/** @brief Calls the bench warms up with and times per way. */
static constexpr unsigned bench_warm  = 500u;
static constexpr unsigned bench_calls = 10000u;

/** @brief Nanoseconds of one call, the bench's samples, reused per way. */
static uint32_t bench_samples[bench_calls];

/** @brief Lines the bench's logger dropped. */
static atomic_uint s_bench_lines;

/** @brief Median and min the worker's bench answers. */
static uint32_t s_bench_cell,
                s_bench_cell_min;

static int bench_cmp(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

static uint32_t bench_median(void)
{
    qsort(bench_samples, bench_calls, sizeof bench_samples[0], bench_cmp);
    return bench_samples[bench_calls / 2u];
}

static uint32_t bench_time(atomic_uint *done)
{
    for (unsigned n = 0u; n < bench_warm; ++n)
        duct_log(nullptr, duct_log_lvl_info, "bench warm %u", n);
    for (unsigned n = 0u; n < bench_calls; ++n) {
        uint64_t at = duct_ticks_mono_ns();
        duct_log(nullptr, duct_log_lvl_info, "bench %u", n);
        bench_samples[n] = (uint32_t)(duct_ticks_mono_ns() - at);
    }
    uint32_t med = bench_median();
    if (!done)
        return med;
    s_bench_cell = med;
    s_bench_cell_min = bench_samples[0];
    duct_atomic_store(done, 1u, release);
    return med;
}

static void *bench_hand(void *ctx)
{
    duct_log_way(duct_log_way_handoff);
    bench_time(nullptr);
    duct_log_way(duct_log_way_sync);
    return ctx;
}

static void bench_worker(duct_engine_t *, unsigned, void *ctx)
{
    bench_time((atomic_uint *)ctx);
}

/** @brief The bench's logger: the lines are dropped, only their arrival counts. */
static void bench_drop(void *ctx, duct_log_lvl_t, const char *lines, size_t len)
{
    unsigned nl = 0u;
    for (size_t at = 0u; at < len; ++at)
        nl += lines[at] == '\n';
    duct_atomic_fetch(add, (atomic_uint *)ctx, nl, relaxed);
}

static const duct_logger_t s_bench_logger = { .write = bench_drop, .ctx = &s_bench_lines };

static const char *sc_bench(void)
{
    auto engine = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = log_workers });
    expect(engine, "the engine does not launch");
    duct_logger_init(&s_bench_logger);

    pthread_t hand;
    expect(pthread_create(&hand, nullptr, bench_hand, nullptr) == 0, "the bench thread does not start");
    pthread_join(hand, nullptr);
    uint32_t hand_med = bench_median(), hand_min = bench_samples[0];

    atomic_uint cell_done;
    atomic_init(&cell_done, 0u);
    expect(duct_worker_post_work(0u, engine, bench_worker, &cell_done) == rc_ok, "the worker's bench is not posted");
    unsigned waited = 0u;
    while (duct_atomic_load(&cell_done, acquire) == 0u && waited < log_wait_ms) {
        th_sleep_ms(5u);
        waited += 5u;
    }
    expect(duct_atomic_load(&cell_done, acquire) == 1u, "the worker's bench did not run");
    uint32_t cell_med = s_bench_cell, cell_min = s_bench_cell_min;

    bench_time(nullptr);
    uint32_t sync_med = bench_median(), sync_min = bench_samples[0];

    for (unsigned n = 0u; n < bench_warm; ++n) {
        void *p = calloc(1u, 128u);
        free(p);
    }
    for (unsigned n = 0u; n < bench_calls; ++n) {
        uint64_t at = duct_ticks_mono_ns();
        void *p = calloc(1u, 128u);
        free(p);
        bench_samples[n] = (uint32_t)(duct_ticks_mono_ns() - at);
    }
    uint32_t alloc_med = bench_median(), alloc_min = bench_samples[0];

    printf("log: bench handoff %u/%uns cell %u/%uns sync %u/%uns alloc %u/%uns (median/min of %u calls)\n",
           hand_med, hand_min, cell_med, cell_min, sync_med, sync_min, alloc_med, alloc_min, bench_calls);

    duct_logger_fini(&s_bench_logger);
    duct_logger_init(&s_taken_logger);
    expect(duct_engine_stop(engine) == rc_ok, "the engine does not stop");
    duct_engine_destroy(engine);
    return nullptr;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    if (pthread_mutex_init(&s_taken.lock, nullptr) != 0 || pthread_mutex_init(&s_later.lock, nullptr) != 0)
        return 1;
    duct_logger_init(&s_taken_logger);
    duct_log_engine_set(&s_fake_engine);
    const char *err = sc_line();
    if (!err)
        err = sc_burst();
    if (!err)
        err = sc_truncate();
    if (!err)
        err = sc_threads();
    if (!err)
        err = sc_localtime();
    if (!err)
        err = sc_tag();
    if (!err)
        err = sc_error();
    if (!err)
        err = sc_logger();
    if (!err)
        err = sc_console_line();
    if (!err)
        err = sc_guard_note();
    if (!err)
        err = sc_cell_batch();
    if (!err)
        err = sc_cell_valve();
    if (!err)
        err = sc_cell_writing();
    if (!err)
        err = sc_sync();
    if (!err)
        err = sc_handoff();
    if (!err)
        err = sc_flush_all();
    if (!err)
        err = sc_stop_flush();
    if (!err)
        err = sc_concurrent();
    if (!err)
        err = sc_bench();
    duct_logger_fini(&s_taken_logger);
    if (err) {
        fprintf(stderr, "log: %s\n", err);
        return 1;
    }
    printf("log: OK (stamp, cut, threads, local time, tag, error text, logger, console line, guard note, cell batch, valve, writing, sync, handoff, flush-all, stop, concurrent)\n");
    return 0;
}
