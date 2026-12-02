/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

/** @file log_test.c
 *  @brief The timestamped log line of duct_core.h and the local time it reads.
 *
 *  @c sc_line expects a line to open with the local date and time to the
 *  millisecond, as of the moment of the call, then a blank, the formatted message
 *  and one newline. @c sc_burst expects lines written back to back by one thread to come
 *  out whole, in order, none lost, with stamps that go back by no more than two milliseconds
 *  and never leave the span of the writing. @c sc_truncate expects a message past the line cap to be cut
 *  to a line of that cap ending in an ellipsis and a newline, and the next line
 *  to be whole. @c sc_threads expects lines written by several threads to one
 *  stream to come out whole, none lost, repeated or joined to another.
 *  @c sc_localtime expects a plain time to convert and a time past the platform's
 *  range to be refused. @c sc_error expects duct_log_err to write the message, a colon
 *  and the text duct_strerr gives for the code. @c sc_logger expects an initialised
 *  logger to take every line, whole, in place of the stream while it stands, a later one
 *  to take over, a finished one that is no longer installed to leave the installed one
 *  alone, a logger with no write function to be ignored, and the stream to take the lines
 *  again once the last logger is finished. @c sc_concurrent expects lines written at once by
 *  the engine's workers and by hand-off threads to come out whole, none lost, repeated or out
 *  of order, one writer's lines never joined to another's, and every write and flush of the
 *  logger to happen on a worker thread. A host that gives no temporary
 *  file skips the stream checks with a note and passes.
 */

#include "duct_core.h"
#include "duct.h"
#include "duct_log.h"
#include "duct_ticks.h"
#include "test_helpers.h"

#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define expect(cond, msg) do { if (!(cond)) return msg; } while (0)

/** @brief Threads that write at once. */
static constexpr unsigned log_threads = 4u;
/** @brief Lines each thread writes. */
static constexpr unsigned log_lines   = 200u;
/** @brief Bytes of the longest line the log writes, newline included. */
static constexpr size_t   log_cap     = 1024u;
/** @brief Lines one thread writes back to back. */
static constexpr unsigned log_burst   = 2000u;
/** @brief Milliseconds a stamp may fall behind the one before it: the two clock reads of a resync are not one instant. */
static constexpr long long log_jitter_ms = 2;

/** @brief Whether the host gave a temporary file; a note when it did not. */
static bool g_skipped;

/** RFC month names of the stamp, index = the number of the month minus one. */
static constexpr char stamp_months[12][4] = {
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
};

/** @brief Columns of the RFC stamp and of the level word a plain sink writes after it. */
enum : size_t {
    stamp_rfc_len  = 19u, /**< @c "Dec 02 14:44:46.724", the blank of the caller after it. */
    stamp_lvl_cols = 6u,  /**< The level word over five columns and its blank. */
};

/** @brief Parse the stamp at the head of @p line.
 *  The RFC stamp carries no year; the run's own year stands in, the tests read the
 *  stamps on the thread that wrote them. The message offset walks past the level
 *  word every plain-sink line carries.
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
    return stamp_rfc_len + 1u + stamp_lvl_cols;
}

static const char *sc_line(void)
{
    FILE *out = tmpfile();
    if (!out) {
        g_skipped = true;
        return nullptr;
    }
    time_t before = time(nullptr);
    duct_log(out, nullptr, duct_log_lvl_info, "port %u of %s", 4433u, "the server");
    duct_log(out, nullptr, duct_log_lvl_info, "%s", "");
    time_t after = time(nullptr);
    rewind(out);
    char first[log_cap],
         second[log_cap],
         third[log_cap];
    bool read = fgets(first, sizeof first, out) && fgets(second, sizeof second, out);
    bool more = read && fgets(third, sizeof third, out);
    fclose(out);
    expect(read && !more, "two lines written do not read back as two lines");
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
    FILE *out = tmpfile();
    if (!out) {
        g_skipped = true;
        return nullptr;
    }
    time_t before = time(nullptr);
    for (unsigned n = 0u; n < log_burst; ++n)
        duct_log(out, nullptr, duct_log_lvl_info, "n%u", n);
    time_t after = time(nullptr);
    rewind(out);
    char line[log_cap];
    long long last_ms = 0;
    unsigned total = 0u;
    const char *err = nullptr;
    while (!err && fgets(line, sizeof line, out)) {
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
    }
    fclose(out);
    return err ? err : total != log_burst ? "a line of a burst is lost" : nullptr;
}

static const char *sc_truncate(void)
{
    FILE *out = tmpfile();
    if (!out) {
        g_skipped = true;
        return nullptr;
    }
    char big[3000];
    memset(big, 'x', sizeof big - 1u);
    big[sizeof big - 1u] = '\0';
    duct_log(out, nullptr, duct_log_lvl_info, "%s", big);
    duct_log(out, nullptr, duct_log_lvl_info, "after %d", 7);
    rewind(out);
    char cut[4 * log_cap],
         next[log_cap];
    bool read = fgets(cut, sizeof cut, out) && fgets(next, sizeof next, out);
    fclose(out);
    expect(read, "a long line and a short one do not read back");
    size_t len = strlen(cut);
    expect(len <= log_cap && len > log_cap - 8u, "a long message is not cut to the line cap");
    expect(len >= 4u && memcmp(cut + len - 4u, "...\n", 4u) == 0, "a cut line does not end in an ellipsis");
    expect(strchr(cut, '\n') == cut + len - 1u, "a cut line holds more than one newline");
    time_t when = 0;
    size_t at = stamp_of(next, &when);
    expect(at && strcmp(next + at, "after 7\n") == 0, "the line after a cut one is not whole");
    return nullptr;
}

static void *writer(void *arg)
{
    FILE *out = ((void **)arg)[0];
    unsigned id = (unsigned)(uintptr_t)((void **)arg)[1];
    for (unsigned n = 0u; n < log_lines; ++n)
        duct_log(out, nullptr, duct_log_lvl_info, "t%u n%u", id, n);
    return nullptr;
}

static const char *sc_threads(void)
{
    FILE *out = tmpfile();
    if (!out) {
        g_skipped = true;
        return nullptr;
    }
    pthread_t threads[log_threads];
    void *args[log_threads][2];
    unsigned started = 0u;
    for (; started < log_threads; ++started) {
        args[started][0] = out;
        args[started][1] = (void *)(uintptr_t)started;
        if (pthread_create(&threads[started], nullptr, writer, args[started]) != 0)
            break;
    }
    for (unsigned i = 0u; i < started; ++i)
        pthread_join(threads[i], nullptr);
    expect(started == log_threads, "a writer thread does not start");
    rewind(out);
    static bool seen[log_threads][log_lines];
    memset(seen, 0, sizeof seen);
    unsigned total = 0u;
    char line[log_cap];
    const char *err = nullptr;
    time_t lo = time(nullptr) - 60;
    while (!err && fgets(line, sizeof line, out)) {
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
    }
    fclose(out);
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

/** @brief Columns the RFC stamp, the tag field and the level word of a plain sink take. */
enum : size_t {
    tag_stamp_cols  = 20u, /**< The stamp and its blank. */
    tag_field_cols  = 16u, /**< The bracketed tag, the pad after the closing bracket in. */
    tag_lvl_cols    = 6u,  /**< The level word over five columns and its blank. */
};

static const char *sc_tag(void)
{
    FILE *out = tmpfile();
    if (!out) {
        g_skipped = true;
        return nullptr;
    }
    duct_log(out, "ductun-client", duct_log_lvl_info, "netgen %u begins", 7u);
    duct_log(out, "duct", duct_log_lvl_dbg, "tiny");
    duct_log(out, nullptr, duct_log_lvl_info, "no tag at all");
    rewind(out);
    char wide[log_cap],
         narrow[log_cap],
         plain[log_cap];
    bool read = fgets(wide, sizeof wide, out) && fgets(narrow, sizeof narrow, out)
             && fgets(plain, sizeof plain, out);
    fclose(out);
    expect(read, "the tagged lines do not read back");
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
    FILE *out = tmpfile();
    if (!out) {
        g_skipped = true;
        return nullptr;
    }
    constexpr int code = 2;
    char text[duct_err_text_max];
    duct_strerr(code, text, sizeof text);
    duct_log_err(out, code, "port %u of %s", 4433u, "the server");
    duct_log_err(out, code, "plain");
    rewind(out);
    char line[2][log_cap];
    bool read = fgets(line[0], sizeof line[0], out) && fgets(line[1], sizeof line[1], out);
    fclose(out);
    expect(read, "two lines written with an error do not read back");
    static const char *const head[] = { "port 4433 of the server", "plain" };
    for (size_t i = 0u; i < sizeof head / sizeof head[0]; ++i) {
        time_t when = 0;
        size_t at = stamp_of(line[i], &when);
        char want[log_cap];
        snprintf(want, sizeof want, "%s: %s\n", head[i], text);
        expect(at && strcmp(line[i] + at, want) == 0, "a line with an error is not the message, a colon and the text of the code");
    }
    return nullptr;
}

/** @brief What a test logger took: the lines, their bytes and the last one. */
typedef struct {
    atomic_uint  lines;
    atomic_ullong bytes;
    char         last[log_cap];
} taken_t;

static void taken_write(void *ctx, FILE *, const char *line, size_t len)
{
    auto taken = (taken_t *)ctx;
    duct_atomic_fetch(add, &taken->lines, 1u, relaxed);
    duct_atomic_fetch(add, &taken->bytes, (unsigned long long)len, relaxed);
    memcpy(taken->last, line, len);
    taken->last[len] = '\0';
}

static const char *sc_logger(void)
{
    FILE *out = tmpfile();
    if (!out) {
        g_skipped = true;
        return nullptr;
    }
    static taken_t got, later_got;
    duct_logger_t logger = { .write = taken_write, .ctx = &got },
                  later = { .write = taken_write, .ctx = &later_got },
                  mute = {};
    duct_logger_init(&mute);
    duct_log(out, nullptr, duct_log_lvl_info, "no write function");
    duct_logger_init(&logger);
    duct_log(out, nullptr, duct_log_lvl_info, "to the logger %d", 1);
    duct_log_err(out, 2, "and again");
    duct_logger_init(&later);
    duct_log(out, nullptr, duct_log_lvl_info, "to the later logger");
    duct_logger_fini(&logger);
    duct_log(out, nullptr, duct_log_lvl_info, "still the later one");
    duct_logger_fini(&later);
    duct_log(out, nullptr, duct_log_lvl_info, "to the stream");
    rewind(out);
    char first[log_cap],
         second[log_cap],
         third[log_cap];
    bool two = fgets(first, sizeof first, out) && fgets(second, sizeof second, out)
            && !fgets(third, sizeof third, out);
    fclose(out);
    expect(duct_atomic_load(&got.lines, relaxed) == 2u, "a logger does not take the lines written while it stands");
    expect(duct_atomic_load(&later_got.lines, relaxed) == 2u, "a logger installed later does not take over, or keeps no line after an earlier logger left");
    char text[duct_err_text_max],
         want[log_cap];
    duct_strerr(2, text, sizeof text);
    snprintf(want, sizeof want, "and again: %s\n", text);
    time_t when = 0;
    size_t at = stamp_of(got.last, &when);
    expect(at && strcmp(got.last + at, want) == 0, "a line in the logger is not the line the stream would have had");
    expect(duct_atomic_load(&got.bytes, relaxed) > strlen(got.last), "a logger is not handed both lines whole");
    expect(two && strstr(first, "no write function") && strstr(second, "to the stream"),
           "a logger with no write function takes the lines, or a line written after the last logger left is not the stream's alone");
    return nullptr;
}

/** @brief Workers the engine runs and threads that write the hand-off way, at once. */
static constexpr unsigned log_workers  = 4u;
static constexpr unsigned log_hands    = 2u;
/** @brief Milliseconds the concurrent check waits for the last lines to land. */
static constexpr unsigned log_wait_ms  = 5000u;

/** @brief Rows of the concurrent tally: a worker's lines at 0, a hand-off thread's at 1. */
enum : unsigned { batch_worker = 0u, batch_hand = 1u, batch_kinds = 2u };

/** @brief What the concurrent tally counts: the tagged lines, the anomalies, the writes off a worker, the flushes and each writer's lines seen. */
typedef struct {
    atomic_uint     lines;      /**< Tagged lines taken. */
    atomic_ullong   bad;        /**< Lines repeated, out of order where order holds, or a writer's lines joined to another's. */
    atomic_ullong   off_worker; /**< Write calls made off a worker thread. */
    atomic_ullong   flushes;    /**< Flush calls of the logger. */
    atomic_ullong   runs;       /**< Posted worker writers that ran. */
    pthread_mutex_t lock;       /**< Guards the tally of lines. */
    unsigned        last[log_workers]; /**< Last sequence of a worker's writer, UINT_MAX before its first line. */
    bool            seen[batch_kinds][log_workers][log_lines]; /**< Whether a writer's line of a sequence came out. */
} batch_t;

/** @brief Streams the concurrent writers take, one each. */
static FILE *s_batch_out[log_workers + log_hands];

/** @brief The concurrent tally. */
static batch_t got;

static void batch_write(void *ctx, FILE *, const char *lines, size_t len)
{
    auto got = (batch_t *)ctx;
    if (duct_worker_self() == duct_worker_none)
        duct_atomic_fetch(add, &got->off_worker, 1ull, relaxed);
    unsigned kind0 = UINT_MAX, id0 = 0u;
    for (size_t at = 0u; at < len;) {
        const char *line = lines + at;
        const char *stop = (const char *)memchr(line, '\n', len - at);
        size_t wide = stop ? (size_t)(stop - line) : len - at;
        at += wide + 1u;
        unsigned id, seq, kind;
        if (wide > 26u && sscanf(line + 26u, "w%u n%u", &id, &seq) == 2)
            kind = batch_worker;
        else if (wide > 26u && sscanf(line + 26u, "h%u n%u", &id, &seq) == 2)
            kind = batch_hand;
        else
            continue;
        if (kind0 == UINT_MAX) {
            kind0 = kind;
            id0 = id;
        } else if (kind0 != kind || id0 != id)
            duct_atomic_fetch(add, &got->bad, 1ull, relaxed);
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
        duct_log(s_batch_out[at], nullptr, duct_log_lvl_info, "w%u n%u", at, n);
}

static void *hand_writer(void *ctx)
{
    unsigned at = (unsigned)(uintptr_t)ctx;
    duct_log_way(duct_log_way_handoff);
    for (unsigned n = 0u; n < log_lines; ++n)
        duct_log(s_batch_out[log_workers + at], nullptr, duct_log_lvl_info, "h%u n%u", at, n);
    duct_log_way(duct_log_way_now);
    return nullptr;
}

static const char *sc_concurrent(void)
{
    memset(got.last, 0xff, sizeof got.last);
    expect(pthread_mutex_init(&got.lock, nullptr) == 0, "the tally's lock does not open");
    unsigned outs = 0u;
    for (; outs < log_workers + log_hands && (s_batch_out[outs] = tmpfile()); ++outs) {}
    if (outs != log_workers + log_hands) {
        g_skipped = true;
        while (outs--)
            fclose(s_batch_out[outs]);
        pthread_mutex_destroy(&got.lock);
        return nullptr;
    }
    auto engine = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = log_workers });
    expect(engine, "the engine does not launch");
    const duct_logger_t logger = { .write = batch_write, .flush = batch_flush, .ctx = &got };
    duct_logger_init(&logger);
    for (unsigned i = 0u; i < log_workers; ++i)
        expect(duct_worker_post_work(i, engine, work_writer, (void *)(uintptr_t)i) == rc_ok, "a worker's writing is not posted");
    pthread_t hands[log_hands];
    unsigned started = 0u;
    for (; started < log_hands; ++started)
        if (pthread_create(&hands[started], nullptr, hand_writer, (void *)(uintptr_t)started) != 0)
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
    expect(duct_atomic_load(&got.bad, relaxed) == 0u, "lines written at once came out twice, out of order or with a writer's lines joined to another's");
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
    for (unsigned i = 0u; i < log_workers + log_hands; ++i)
        fclose(s_batch_out[i]);
    pthread_mutex_destroy(&got.lock);
    return nullptr;
}

/** @brief Calls the bench warms up with and times per way. */
static constexpr unsigned bench_warm  = 500u;
static constexpr unsigned bench_calls = 10000u;

/** @brief Nanoseconds of one call, the bench's samples, reused per way. */
static uint32_t bench_samples[bench_calls];

/** @brief Stream the bench's calls take. */
static FILE *s_bench_out;

/** @brief Median and min the worker's bench answers, and the flag it sets. */
static uint32_t s_bench_cell,
                s_bench_cell_min;
static atomic_uint s_bench_done;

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
        duct_log(s_bench_out, nullptr, duct_log_lvl_info, "bench warm %u", n);
    for (unsigned n = 0u; n < bench_calls; ++n) {
        uint64_t at = duct_ticks_mono_ns();
        duct_log(s_bench_out, nullptr, duct_log_lvl_info, "bench %u", n);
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
    duct_log_way(duct_log_way_now);
    return ctx;
}

static void bench_worker(duct_engine_t *, unsigned, void *ctx)
{
    bench_time((atomic_uint *)ctx);
}

static const char *sc_bench(void)
{
    s_bench_out = tmpfile();
    if (!s_bench_out) {
        g_skipped = true;
        return nullptr;
    }
    auto engine = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = log_workers });
    expect(engine, "the engine does not launch");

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
    uint32_t now_med = bench_median(), now_min = bench_samples[0];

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

    printf("log: bench handoff %u/%uns cell %u/%uns now %u/%uns alloc %u/%uns (median/min of %u calls)\n",
           hand_med, hand_min, cell_med, cell_min, now_med, now_min, alloc_med, alloc_min, bench_calls);

    expect(duct_engine_stop(engine) == rc_ok, "the engine does not stop");
    duct_engine_destroy(engine);
    fclose(s_bench_out);
    s_bench_out = nullptr;
    return nullptr;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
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
        err = sc_concurrent();
    if (!err)
        err = sc_bench();
    if (err) {
        fprintf(stderr, "log: %s\n", err);
        return 1;
    }
    printf("log: OK (stamp, cut, threads, local time, tag, error text, logger, concurrent)%s\n", g_skipped ? "; stream checks skipped, no temporary file" : "");
    return 0;
}
