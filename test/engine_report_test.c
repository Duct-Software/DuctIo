/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

/** @file engine_report_test.c
 *  @brief duct_engine_stats_print and duct_process_cpu.
 *
 *  @c sc_print launches an engine, stops it and hands its counters to the process's
 *  log: the test's capture logger stands in for it. A call with a null engine or a
 *  null tag writes nothing. Every line leads with the log stamp, then the tag, and
 *  the first is the pool's refusals. A build with counters compiled out has one line
 *  more, saying so; any other has the report's eight leaders, nine lines in all.
 *  @c sc_cpu spins for 200 ms and expects the process's processor time to have
 *  grown, by under two seconds.
 */

#include "duct.h"
#include "duct_logger.h"
#include "duct_ticks.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

/** @brief Columns ahead of the message of a line: the RFC stamp, the tag field and the level word. */
static constexpr size_t stamp_len = 42u;
/** @brief Column the bracketed tag field opens at, right after the stamp. */
static constexpr size_t tag_at = 20u;
/** @brief Bytes of the report the capture logger keeps. */
static constexpr size_t report_cap = 16384u;

/** @brief What the capture logger took: the report's bytes, in the order the writes came. */
typedef struct {
    pthread_mutex_t lock;  /**< Guards the span. */
    char            span[report_cap];
    size_t          used;
} report_t;

static report_t s_report;

static void report_write(void *ctx, duct_log_lvl_t, const char *lines, size_t len)
{
    auto rep = (report_t *)ctx;
    pthread_mutex_lock(&rep->lock);
    size_t take = len < sizeof rep->span - rep->used - 1u ? len : sizeof rep->span - rep->used - 1u;
    memcpy(rep->span + rep->used, lines, take);
    rep->used += take;
    rep->span[rep->used] = '\0';
    pthread_mutex_unlock(&rep->lock);
}

static const duct_logger_t s_report_logger = { .write = report_write, .ctx = &s_report };

/** @brief Print a stopped engine's counters to the capture logger and read the lines back.
 *  @return the text of the first failed check, nullptr when all hold. */
static const char *sc_print(void)
{
    auto e = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = 1u });
    if (!e)
        return "engine launch failed";
    duct_rt_stats_t counters = {};
    bool counted = duct_engine_stats(e, &counters);
    if (pthread_mutex_init(&s_report.lock, nullptr) != 0) {
        duct_engine_destroy(e);
        return "the report's lock does not open";
    }
    duct_logger_init(&s_report_logger);
    duct_engine_stats_print(nullptr, "tag");
    duct_engine_stats_print(e, nullptr);
    size_t nothing = s_report.used;
    duct_engine_stop(e);
    duct_engine_stats_print(e, "tag");
    duct_logger_fini(&s_report_logger);
    duct_engine_destroy(e);
    char text[report_cap] = {};
    pthread_mutex_lock(&s_report.lock);
    memcpy(text, s_report.span, s_report.used < sizeof text - 1u ? s_report.used : sizeof text - 1u);
    pthread_mutex_unlock(&s_report.lock);
    pthread_mutex_destroy(&s_report.lock);
    if (nothing != 0u)
        return "a call with a null argument wrote something";
    if (text[0] == '\0')
        return "the report is empty";

    unsigned lines = 0u;
    for (char *line = text; *line;) {
        if (strlen(line) < stamp_len + 5u || line[stamp_len - 1u] != ' ' || strncmp(line + tag_at, "[tag]", 5u) != 0)
            return "a line does not lead with the stamp, the tag field and the level word";
        ++lines;
        char *end = strchr(line, '\n');
        line = end ? end + 1 : line + strlen(line);
    }
    if (!strstr(text, "conn pool refused="))
        return "the pool line is missing";
    if (!counted)
        return lines == 2u && strstr(text, "engine stats compiled out\n")
             ? nullptr : "a build without counters did not say so in one line";
    static const char *const leaders[] = {
        "fastpath ", "dgram sent ", "offload ", "train flush ",
        "tcp ", "drops ", "hop swaps ", "backpressure ",
    };
    for (unsigned i = 0u; i < sizeof leaders / sizeof leaders[0]; ++i)
        if (!strstr(text, leaders[i]))
            return "a line of the counters is missing";
    return lines == 9u ? nullptr : "the report is not nine lines";
}

/** @brief Spin for 200 ms and read the process's processor time either side.
 *  @return the text of the first failed check, nullptr when all hold. */
static const char *sc_cpu(void)
{
    duct_cpu_time_t before = duct_process_cpu();
    uint64_t start = duct_ticks_mono_ns();
    volatile uint64_t spin = 0u;
    do
        for (unsigned i = 0u; i < 100000u; ++i)
            spin += i;
    while (duct_ticks_mono_ns() - start < 200'000'000u);
    duct_cpu_time_t after = duct_process_cpu();
    if (after.user_ns < before.user_ns || after.kernel_ns < before.kernel_ns)
        return "a reading went back";
    uint64_t spent = (after.user_ns - before.user_ns) + (after.kernel_ns - before.kernel_ns);
    if (spent == 0u)
        return "200 ms of spinning cost no cpu";
    return spent < 2'000'000'000u ? nullptr : "200 ms of spinning cost over two seconds of cpu";
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    const char *err = sc_print();
    if (!err)
        err = sc_cpu();
    if (err) {
        fprintf(stderr, "engine_report: %s\n", err);
        return 1;
    }
    printf("engine_report: OK (the counters' report, the process's cpu)\n");
    return 0;
}
