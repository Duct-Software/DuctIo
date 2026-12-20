/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */
/* AI-generated test code. */

/** @file logfile_test.c
 *  @brief The file sink and the platform resolver of the state directory, engine side.
 *
 *  @c sc_append_reopen expects a reopen to append, the two lines reading back whole and
 *  stamped. @c sc_threads expects the lines of several writers whole, each once.
 *  @c sc_batch_file expects a way @c cell thread's forty lines to reach the file whole and
 *  in order at the flush, and the fini to leave the file as it stands. @c sc_echo expects
 *  the one line in the file alone: the installed logger takes the line and the console is
 *  not looked at. @c sc_crop expects a long message cut to a 1023-byte line ending in an
 *  ellipsis. @c sc_selfremove expects the fatal run of the level's console stream, one diag
 *  and the file left open; @c sc_selfremove_threads expects one removal, a diag per thread
 *  in flight and the lines after it raw on the console stream. @c sc_fini_order expects the
 *  lines after the fini to pass the finished sink by and a second fini to pass. The open
 *  refusals expect the false return to leave @c file null. @c sc_append_two_procs expects
 *  the lines of two processes whole. The resolver scenarios hold each platform's env ladder,
 *  the mkdir refusal, the host's cap and the end-to-end run out of a resolved directory.
 */

#include "duct_file.h"
#include "duct_log.h"
#include "duct_logfile.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <io.h>
#include <sys/stat.h>
#include <windows.h>
#define s_getcwd(buf, cap)   _getcwd(buf, (int)(cap))
#define s_mkdir(path)        _mkdir(path)
#define s_chmod_ro(path)     _chmod(path, _S_IREAD)
#define s_chmod_rw(path)     _chmod(path, _S_IWRITE)
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#define s_getcwd(buf, cap)   getcwd(buf, cap)
#define s_mkdir(path)        mkdir(path, 0755)
#define s_chmod_ro(path)     chmod(path, 0444)
#define s_chmod_rw(path)     chmod(path, 0644)
#endif

#define expect(cond, msg) do { if (!(cond)) return msg; } while (0)

static constexpr char     log_path[]  = "ductio_logfile_test.log";
static constexpr char     product[]   = "ductio_logfile_test";
static constexpr unsigned thr_count  = 4u;
static constexpr unsigned thr_lines  = 200u;
static constexpr unsigned proc_lines = 100u;
static constexpr size_t   log_stamp  = 26u;

static bool g_skipped_root;

/** RFC month names of the stamp, index = the number of the month minus one. */
static constexpr char stamp_months[12][4] = {
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
};

static bool s_stamp_ok(const char *line)
{
    char month[4] = {};
    unsigned day, hour, minute, second, milli;
    char blank = '\0';
    if (sscanf(line, "%3[A-Za-z]%2u %2u:%2u:%2u.%3u%c", month, &day, &hour, &minute, &second,
               &milli, &blank) != 7
        || blank != ' ' || day < 1u || day > 31u || hour > 23u || minute > 59u || second > 61u)
        return false;
    unsigned which = 0u;
    while (which < 12u && memcmp(stamp_months[which], month, 3u) != 0)
        ++which;
    return which < 12u;
}

static void s_env(const char *name, const char *value)
{
#ifdef _WIN32
    char slot[512];
    snprintf(slot, sizeof slot, "%s=%s", name, value ? value : "");
    duct_discard _putenv(slot);
#else
    if (value)
        setenv(name, value, 1);
    else
        unsetenv(name);
#endif
}

/* Both _putenv and setenv free the block a getenv pointer reads: a restore
 * value survives only as a copy taken before the first s_env call. */
static void s_env_keep(char *out, size_t cap, const char *name)
{
    const char *v = getenv(name);
    snprintf(out, cap, "%s", v ? v : "");
}

static bool s_dir_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static unsigned s_count_lines(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0u;
    unsigned total = 0u;
    char line[1100];
    while (fgets(line, sizeof line, f))
        ++total;
    fclose(f);
    return total;
}

static const char *sc_append_reopen(void)
{
    unlink(log_path);
    duct_logfile_t sink = {};
    expect(duct_logfile_init(&sink, log_path), "the append open was refused");
    duct_logger_init(&sink.logger);
    duct_log(nullptr, duct_log_lvl_info, "first %u", 1u);
    duct_logfile_fini(&sink);
    expect(duct_logfile_init(&sink, log_path), "the reopen was refused");
    duct_logger_init(&sink.logger);
    duct_log(nullptr, duct_log_lvl_info, "second %u", 2u);
    duct_logfile_fini(&sink);
    FILE *f = fopen(log_path, "rb");
    expect(f, "the log file does not read back");
    char line[1100],
         first[1100],
         second[1100];
    bool read = fgets(line, sizeof line, f) != nullptr;
    snprintf(first, sizeof first, "%s", line);
    bool more = read && fgets(line, sizeof line, f) != nullptr;
    snprintf(second, sizeof second, "%s", line);
    bool past = more && fgets(line, sizeof line, f) != nullptr;
    fclose(f);
    unlink(log_path);
    expect(read && more && !past, "two logged lines do not read back as two lines");
    expect(s_stamp_ok(first) && strstr(first, "first 1\n"), "the first line is not the stamped message");
    expect(s_stamp_ok(second) && strstr(second, "second 2\n"), "the reopened log did not append the second line");
    return nullptr;
}

static void *s_writer(void *arg)
{
    unsigned id = *(const unsigned *)arg;
    for (unsigned n = 0u; n < thr_lines; ++n)
        duct_log(nullptr, duct_log_lvl_info, "t%u n%u", id, n);
    return nullptr;
}

static const char *sc_threads(void)
{
    unlink(log_path);
    duct_logfile_t sink = {};
    expect(duct_logfile_init(&sink, log_path), "the log file does not open");
    duct_logger_init(&sink.logger);
    pthread_t threads[thr_count];
    unsigned ids[thr_count],
             started = 0u;
    for (; started < thr_count; ++started) {
        ids[started] = started;
        if (pthread_create(&threads[started], nullptr, s_writer, &ids[started]) != 0)
            break;
    }
    for (unsigned i = 0u; i < started; ++i)
        pthread_join(threads[i], nullptr);
    duct_logfile_fini(&sink);
    expect(started == thr_count, "a writer thread does not start");
    bool seen[thr_count][thr_lines] = {};
    unsigned total = 0u;
    char line[1100];
    const char *err = nullptr;
    FILE *f = fopen(log_path, "rb");
    expect(f, "the log file does not read back");
    while (!err && fgets(line, sizeof line, f)) {
        unsigned id, n;
        char end = '\0';
        if (!s_stamp_ok(line) || sscanf(line + log_stamp, "t%u n%u%c", &id, &n, &end) != 3 || end != '\n'
            || id >= thr_count || n >= thr_lines)
            err = "a line in the log file is not whole";
        else if (seen[id][n])
            err = "a line in the log file comes out twice";
        else {
            seen[id][n] = true;
            ++total;
        }
    }
    fclose(f);
    unlink(log_path);
    return err ? err : total != thr_count * thr_lines ? "a line in the log file is lost" : nullptr;
}

/** @brief The batch scenario's arm: the batch stands until the test writes it itself. */
static bool s_batch_arm(void)
{
    return true;
}

static const duct_log_engine_t s_batch_engine = { .arm = s_batch_arm };

/** @brief Lines the batch scenario's thread writes for one file batch. */
static constexpr unsigned batch_lines = 40u;

static const char *sc_batch_file(void)
{
    unlink(log_path);
    duct_logfile_t sink = {};
    expect(duct_logfile_init(&sink, log_path), "the log file does not open");
    duct_logger_init(&sink.logger);
    duct_log_engine_set(&s_batch_engine);
    duct_log_way(duct_log_way_cell);
    for (unsigned n = 0u; n < batch_lines; ++n)
        duct_log(nullptr, duct_log_lvl_info, "b n%u", n);
    duct_log_flush();
    duct_log_way(duct_log_way_sync);
    duct_logfile_fini(&sink);
    bool seen[batch_lines] = {};
    unsigned total = 0u;
    char line[1100];
    const char *err = nullptr;
    FILE *f = fopen(log_path, "rb");
    expect(f, "the log file does not read back");
    while (!err && fgets(line, sizeof line, f)) {
        unsigned n;
        char end = '\0';
        if (!s_stamp_ok(line) || sscanf(line + log_stamp, "b n%u%c", &n, &end) != 2 || end != '\n'
            || n >= batch_lines)
            err = "a line of the batch is not whole";
        else if (seen[n])
            err = "a line of the batch comes out twice";
        else {
            seen[n] = true;
            ++total;
        }
    }
    bool past = !err && fgets(line, sizeof line, f) != nullptr;
    fclose(f);
    unlink(log_path);
    if (err)
        return err;
    expect(!past, "the log file holds a line past the batch");
    return total == batch_lines ? nullptr : "a line of the batch is lost or out of the file";
}

static const char *sc_echo(void)
{
    unlink(log_path);
    duct_logfile_t sink = {};
    expect(duct_logfile_init(&sink, log_path), "the log file does not open");
    duct_logger_init(&sink.logger);
    duct_log(nullptr, duct_log_lvl_info, "fanout %u", 3u);
    duct_logfile_fini(&sink);
    char file_line[1100],
         past[1100];
    FILE *f = fopen(log_path, "rb");
    expect(f, "the log file does not read back");
    bool file_read = fgets(file_line, sizeof file_line, f) != nullptr;
    bool file_past = file_read && fgets(past, sizeof past, f) != nullptr;
    fclose(f);
    unlink(log_path);
    expect(file_read && !file_past, "the log file does not hold the one logged line");
    expect(s_stamp_ok(file_line) && strstr(file_line, "fanout 3\n"), "the file's line is not the stamped message");
    return nullptr;
}

static const char *sc_crop(void)
{
    unlink(log_path);
    duct_logfile_t sink = {};
    expect(duct_logfile_init(&sink, log_path), "the log file does not open");
    duct_logger_init(&sink.logger);
    char big[2000];
    memset(big, 'x', sizeof big - 1u);
    big[sizeof big - 1u] = '\0';
    duct_log(nullptr, duct_log_lvl_info, "%s", big);
    duct_logfile_fini(&sink);
    char line[1100],
         past[1100];
    FILE *f = fopen(log_path, "rb");
    expect(f, "the log file does not read back");
    bool read = fgets(line, sizeof line, f) != nullptr;
    bool past_took = read && fgets(past, sizeof past, f) != nullptr;
    fclose(f);
    unlink(log_path);
    expect(read && !past_took, "the cut line and the end do not read back as one line");
    expect(strlen(line) == 1023u, "a long message is not cut to a 1023-byte line");
    expect(memcmp(line + 1019u, "...\n", 4u) == 0, "a cut line does not end in an ellipsis and a newline");
    expect(s_stamp_ok(line), "a cut line does not open with the stamp");
    return nullptr;
}

#ifndef _WIN32
/** @brief Stand in for the console stream the remnant writes: fd 1 goes to a temporary
 *  file for the scenario's span, the buffered lines flushed through it before the restore. */
static FILE *s_console_capture(int *saved)
{
    fflush(nullptr);
    *saved = dup(STDOUT_FILENO);
    FILE *cap = tmpfile();
    if (*saved < 0 || !cap) {
        if (*saved >= 0)
            close(*saved);
        return nullptr;
    }
    dup2(fileno(cap), STDOUT_FILENO);
    return cap;
}

static void s_console_release(FILE *cap, int saved)
{
    fflush(nullptr);
    dup2(saved, STDOUT_FILENO);
    close(saved);
    rewind(cap);
}

static unsigned s_capture_diag(FILE *cap)
{
    unsigned total = 0u;
    char line[1100];
    rewind(cap);
    while (fgets(line, sizeof line, cap))
        if (strstr(line, "log file"))
            ++total;
    return total;
}

static unsigned s_capture_rest(FILE *cap)
{
    unsigned total = 0u;
    char line[1100];
    rewind(cap);
    while (fgets(line, sizeof line, cap))
        if (!strstr(line, "log file"))
            ++total;
    return total;
}

static const char *sc_selfremove(void)
{
    int saved = -1;
    FILE *cap = s_console_capture(&saved);
    expect(cap, "the console capture does not start");
    duct_logfile_t sink = {};
    expect(duct_logfile_init(&sink, "/dev/full"), "the full device does not open for append");
    duct_logger_init(&sink.logger);
    duct_log(nullptr, duct_log_lvl_info, "lost %u", 6u);
    expect(sink.file != nullptr, "the self-removal closed the file before the fini");
    duct_logfile_fini(&sink);
    s_console_release(cap, saved);
    unsigned diags = s_capture_diag(cap);
    unsigned rest = s_capture_rest(cap);
    fclose(cap);
    expect(diags == 1u, "the self-removal does not diag once");
    expect(rest == 0u, "the removed sink's buffered line reached the console stream");
    return nullptr;
}

static void *s_full_writer(void *arg)
{
    unsigned id = *(const unsigned *)arg;
    for (unsigned n = 0u; n < 20u; ++n)
        duct_log(nullptr, duct_log_lvl_info, "t%u n%u", id, n);
    return nullptr;
}

static const char *sc_selfremove_threads(void)
{
    int saved = -1;
    FILE *cap = s_console_capture(&saved);
    expect(cap, "the stderr capture does not start");
    duct_logfile_t sink = {};
    expect(duct_logfile_init(&sink, "/dev/full"), "the full device does not open for append");
    duct_logger_init(&sink.logger);
    pthread_t threads[thr_count];
    unsigned ids[thr_count],
             started = 0u;
    for (; started < thr_count; ++started) {
        ids[started] = started;
        if (pthread_create(&threads[started], nullptr, s_full_writer, &ids[started]) != 0)
            break;
    }
    for (unsigned i = 0u; i < started; ++i)
        pthread_join(threads[i], nullptr);
    duct_logfile_fini(&sink);
    s_console_release(cap, saved);
    unsigned diags = s_capture_diag(cap);
    expect(started == thr_count, "a writer thread does not start");
    expect(diags >= 1u && diags <= thr_count, "the fatal writes a diag per thread in flight or none");
    bool whole = true;
    unsigned raw = 0u;
    char line[1100];
    rewind(cap);
    while (fgets(line, sizeof line, cap)) {
        if (strstr(line, "log file"))
            continue;
        unsigned id, n;
        char end = '\0';
        whole = whole && s_stamp_ok(line) && sscanf(line + log_stamp, "t%u n%u%c", &id, &n, &end) == 3
             && end == '\n' && id < thr_count;
        ++raw;
    }
    fclose(cap);
    expect(whole, "a raw line of the fatal is not whole");
    expect(raw >= thr_count, "the raw stream does not hold a line per writer thread");
    return nullptr;
}
#endif

/** @brief What the probe logger took once the file sink left: the lines' count and the last run. */
static unsigned s_probe_lines;
static char     s_probe_last[1100];

static void s_probe_write(void *, duct_log_lvl_t, const char *lines, size_t len)
{
    unsigned nl = 0u;
    for (size_t at = 0u; at < len; ++at)
        nl += lines[at] == '\n';
    s_probe_lines += nl;
    size_t take = len < sizeof s_probe_last - 1u ? len : sizeof s_probe_last - 1u;
    memcpy(s_probe_last, lines, take);
    s_probe_last[take] = '\0';
}

static const duct_logger_t s_probe_logger = { .write = s_probe_write };

static const char *sc_fini_order(void)
{
    unlink(log_path);
    duct_logfile_t sink = {};
    expect(duct_logfile_init(&sink, log_path), "the log file does not open");
    duct_logger_init(&sink.logger);
    duct_log(nullptr, duct_log_lvl_info, "before %u", 8u);
    duct_logfile_fini(&sink);
    expect(sink.file == nullptr, "the fini leaves the file handle behind");
    s_probe_lines = 0u;
    s_probe_last[0] = '\0';
    duct_logger_init(&s_probe_logger);
    duct_log(nullptr, duct_log_lvl_info, "after %u", 8u);
    duct_logger_fini(&s_probe_logger);
    unsigned lines = s_count_lines(log_path);
    unlink(log_path);
    expect(s_probe_lines == 1u, "a line after the fini does not reach the process's sink");
    expect(strstr(s_probe_last, "after 8\n"), "the probe's line is not the one formatted");
    expect(lines == 1u, "a line after the fini reaches the log file");
    duct_logfile_fini(&sink);
    return nullptr;
}

static const char *sc_open_dir(void)
{
    duct_logfile_t sink = {};
    expect(!duct_logfile_init(&sink, "no_such_dir/ductio_logfile_test.log"),
           "an open into a missing directory was taken");
    expect(sink.file == nullptr, "a refused open leaves a file handle behind");
    return nullptr;
}

static const char *sc_open_perm(void)
{
#ifndef _WIN32
    /* Root opens a read-only file for writing. */
    if (geteuid() == 0) {
        g_skipped_root = true;
        return nullptr;
    }
#endif
    FILE *f = fopen(log_path, "wb");
    expect(f, "the permission file does not create");
    fclose(f);
    expect(s_chmod_ro(log_path) == 0, "the permission file does not turn read-only");
    duct_logfile_t sink = {};
    bool opened = duct_logfile_init(&sink, log_path);
    expect(s_chmod_rw(log_path) == 0, "the permission file does not turn writable again");
    unlink(log_path);
    expect(!opened, "an append open of a read-only file was taken");
    expect(sink.file == nullptr, "a refused open leaves a file handle behind");
    return nullptr;
}

static const char *sc_open_long(void)
{
    char path[5000];
    memset(path, 'a', sizeof path - 1u);
    path[sizeof path - 1u] = '\0';
    duct_logfile_t sink = {};
    expect(!duct_logfile_init(&sink, path), "an open of a 4999-byte path was taken");
    expect(sink.file == nullptr, "a refused open leaves a file handle behind");
    return nullptr;
}

#ifndef _WIN32
static const char *sc_append_two_procs(void)
{
    unlink(log_path);
    pid_t kids[2];
    for (unsigned k = 0u; k < 2u; ++k) {
        kids[k] = fork();
        expect(kids[k] >= 0, "a writer process does not start");
        if (kids[k] == 0) {
            duct_logfile_t sink = {};
            if (!duct_logfile_init(&sink, log_path))
                _exit(2);
            duct_logger_init(&sink.logger);
            for (unsigned n = 0u; n < proc_lines; ++n)
                duct_log(nullptr, duct_log_lvl_info, "p%u n%u", k, n);
            duct_logfile_fini(&sink);
            _exit(0);
        }
    }
    for (unsigned k = 0u; k < 2u; ++k) {
        int status = 0;
        expect(waitpid(kids[k], &status, 0) == kids[k] && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "a writer process does not end cleanly");
    }
    bool seen[2u][proc_lines] = {};
    unsigned total = 0u;
    char line[1100];
    const char *err = nullptr;
    FILE *f = fopen(log_path, "rb");
    expect(f, "the log file does not read back");
    while (!err && fgets(line, sizeof line, f)) {
        unsigned p, n;
        char end = '\0';
        if (!s_stamp_ok(line) || sscanf(line + log_stamp, "p%u n%u%c", &p, &n, &end) != 3 || end != '\n'
            || p >= 2u || n >= proc_lines)
            err = "a line of two processes is not whole";
        else if (seen[p][n])
            err = "a line of two processes comes out twice";
        else {
            seen[p][n] = true;
            ++total;
        }
    }
    fclose(f);
    unlink(log_path);
    return err ? err : total != 2u * proc_lines ? "a line of two processes is lost" : nullptr;
}

static const char *sc_resolver_xdg(void)
{
    char base[512],
         want[512],
         dir[512];
    expect(s_getcwd(base, sizeof base), "the working directory does not read");
    expect(snprintf(want, sizeof want, "%s/ductio_logfile_test_xdg", base) > 0, "the base path does not build");
    expect(s_mkdir(want) == 0, "the resolver base does not create");
    char saved[512];
    s_env_keep(saved, sizeof saved, "XDG_STATE_HOME");
    s_env("XDG_STATE_HOME", want);
    bool got = duct_set_state_dir(dir, sizeof dir, product);
    s_env("XDG_STATE_HOME", saved);
    char made_path[512];
    expect(snprintf(made_path, sizeof made_path, "%s/%s", want, product) > 0, "the product path does not build");
    bool made = s_dir_exists(made_path);
    rmdir(made_path);
    rmdir(want);
    expect(got, "an absolute XDG_STATE_HOME does not resolve");
    expect(strcmp(dir, made_path) == 0, "the resolved directory is not the product directory under XDG_STATE_HOME");
    expect(made, "the resolver does not make the product directory");
    return nullptr;
}

static const char *sc_resolver_home(void)
{
    char base[512],
         local[512],
         state[512],
         made_path[512],
         dir[512];
    expect(s_getcwd(base, sizeof base), "the working directory does not read");
    expect(snprintf(local, sizeof local, "%s/.local", base) > 0, "the local path does not build");
    expect(snprintf(state, sizeof state, "%s/.local/state", base) > 0, "the state path does not build");
    expect(snprintf(made_path, sizeof made_path, "%s/.local/state/%s", base, product) > 0,
           "the product path does not build");
    expect(s_mkdir(local) == 0 && s_mkdir(state) == 0, "the HOME state parent does not create");
    char saved[512],
         saved_home[512];
    s_env_keep(saved, sizeof saved, "XDG_STATE_HOME");
    s_env_keep(saved_home, sizeof saved_home, "HOME");
    s_env("XDG_STATE_HOME", nullptr);
    s_env("HOME", base);
    bool got = duct_set_state_dir(dir, sizeof dir, product);
    s_env("XDG_STATE_HOME", saved);
    s_env("HOME", saved_home);
    bool made = s_dir_exists(made_path);
    rmdir(made_path);
    rmdir(state);
    rmdir(local);
    expect(got, "an unset XDG_STATE_HOME with a HOME does not fall back to the state home");
    expect(strcmp(dir, made_path) == 0, "the resolved directory is not the product directory under the HOME state");
    expect(made, "the resolver does not make the product directory");
    return nullptr;
}

static const char *sc_resolver_syslog(void)
{
    if (geteuid() == 0) {
        g_skipped_root = true;
        return nullptr;
    }
    char saved[512],
         saved_home[512];
    s_env_keep(saved, sizeof saved, "XDG_STATE_HOME");
    s_env_keep(saved_home, sizeof saved_home, "HOME");
    s_env("XDG_STATE_HOME", nullptr);
    s_env("HOME", nullptr);
    char dir[512];
    bool got = duct_set_state_dir(dir, sizeof dir, product);
    s_env("XDG_STATE_HOME", saved);
    s_env("HOME", saved_home);
    if (got) {
        char made_path[512];
        expect(snprintf(made_path, sizeof made_path, "/var/log/%s", product) > 0, "the product path does not build");
        rmdir(made_path);
    }
    expect(!got, "a mkdir refusal under /var/log is not a no-default answer");
    return nullptr;
}

static const char *sc_resolver_rel(void)
{
    char base[512],
         local[512],
         state[512],
         made_path[512],
         dir[512];
    expect(s_getcwd(base, sizeof base), "the working directory does not read");
    expect(snprintf(local, sizeof local, "%s/.local", base) > 0, "the local path does not build");
    expect(snprintf(state, sizeof state, "%s/.local/state", base) > 0, "the state path does not build");
    expect(snprintf(made_path, sizeof made_path, "%s/.local/state/%s", base, product) > 0,
           "the product path does not build");
    expect(s_mkdir(local) == 0 && s_mkdir(state) == 0, "the HOME state parent does not create");
    char saved[512],
         saved_home[512];
    s_env_keep(saved, sizeof saved, "XDG_STATE_HOME");
    s_env_keep(saved_home, sizeof saved_home, "HOME");
    s_env("XDG_STATE_HOME", "relative/state");
    s_env("HOME", base);
    bool got = duct_set_state_dir(dir, sizeof dir, product);
    s_env("XDG_STATE_HOME", saved);
    s_env("HOME", saved_home);
    bool made = s_dir_exists(made_path);
    rmdir(made_path);
    rmdir(state);
    rmdir(local);
    expect(got, "a relative XDG_STATE_HOME does not fall through to the HOME state");
    expect(strcmp(dir, made_path) == 0, "the resolved directory is not the HOME state after a relative XDG_STATE_HOME");
    expect(made, "the resolver does not make the product directory");
    return nullptr;
}

static const char *sc_resolver_mkdir(void)
{
    char ro[512],
         block[512],
         dir[512];
    snprintf(ro, sizeof ro, "/tmp/ductio_logfile_test_ro_XXXXXX");
    expect(mkdtemp(ro), "the refusal base does not create");
    expect(snprintf(block, sizeof block, "%s/ductio_logfile_test_blk", ro) > 0, "the block path does not build");
    /* A regular file stands where the state home belongs, so the mkdir under it
     * refuses for every caller, the root's DAC bypass included. */
    FILE *blk = fopen(block, "wb");
    expect(blk, "the blocking file does not create");
    fclose(blk);
    char saved[512];
    s_env_keep(saved, sizeof saved, "XDG_STATE_HOME");
    s_env("XDG_STATE_HOME", block);
    bool got = duct_set_state_dir(dir, sizeof dir, product);
    s_env("XDG_STATE_HOME", saved);
    unlink(block);
    rmdir(ro);
    expect(!got, "a mkdir refusal is not a no-default answer");
    return nullptr;
}
#endif

static const char *sc_resolver_cap(void)
{
    char tiny[4];
    expect(!duct_set_state_dir(tiny, sizeof tiny, product), "a cap past the path is not a no-default answer");
    return nullptr;
}

#ifdef _WIN32
static const char *sc_resolver_lad(void)
{
    char cwd[512],
         base[512],
         made_path[512],
         dir[512];
    expect(s_getcwd(cwd, sizeof cwd), "the working directory does not read");
    expect(snprintf(made_path, sizeof made_path, "%s\\ductio_logfile_test_lad\\%s", cwd, product) > 0,
           "the product path does not build");
    expect(snprintf(base, sizeof base, "%s\\ductio_logfile_test_lad", cwd) > 0, "the base path does not build");
    expect(s_mkdir(base) == 0, "the resolver base does not create");
    char saved[512];
    s_env_keep(saved, sizeof saved, "LOCALAPPDATA");
    s_env("LOCALAPPDATA", base);
    bool got = duct_set_state_dir(dir, sizeof dir, product);
    s_env("LOCALAPPDATA", saved);
    bool made = s_dir_exists(made_path);
    RemoveDirectoryA(made_path);
    RemoveDirectoryA(base);
    expect(got, "a set LOCALAPPDATA does not resolve");
    expect(strcmp(dir, made_path) == 0, "the resolved directory is not the product directory under LOCALAPPDATA");
    expect(made, "the resolver does not make the product directory");
    return nullptr;
}

static const char *sc_resolver_pd(void)
{
    char cwd[512],
         base[512],
         made_path[512],
         dir[512];
    expect(s_getcwd(cwd, sizeof cwd), "the working directory does not read");
    expect(snprintf(made_path, sizeof made_path, "%s\\ductio_logfile_test_pd\\%s", cwd, product) > 0,
           "the product path does not build");
    expect(snprintf(base, sizeof base, "%s\\ductio_logfile_test_pd", cwd) > 0, "the base path does not build");
    expect(s_mkdir(base) == 0, "the resolver base does not create");
    char saved[512];
    s_env_keep(saved, sizeof saved, "ProgramData");
    s_env("LOCALAPPDATA", "");
    s_env("ProgramData", base);
    bool got = duct_set_state_dir(dir, sizeof dir, product);
    s_env("ProgramData", saved);
    bool made = s_dir_exists(made_path);
    RemoveDirectoryA(made_path);
    RemoveDirectoryA(base);
    expect(got, "an empty LOCALAPPDATA with ProgramData does not resolve");
    expect(strcmp(dir, made_path) == 0, "the resolved directory is not the product directory under ProgramData");
    expect(made, "the resolver does not make the product directory");
    return nullptr;
}

static const char *sc_resolver_none(void)
{
    char saved[512],
         saved_pd[512];
    s_env_keep(saved, sizeof saved, "LOCALAPPDATA");
    s_env_keep(saved_pd, sizeof saved_pd, "ProgramData");
    s_env("LOCALAPPDATA", "");
    s_env("ProgramData", "");
    char dir[512];
    bool got = duct_set_state_dir(dir, sizeof dir, product);
    s_env("LOCALAPPDATA", saved);
    s_env("ProgramData", saved_pd);
    expect(!got, "no environment variable is not a no-default answer");
    return nullptr;
}
#endif

static const char *sc_resolver_e2e(void)
{
    char base[512],
         made_path[512],
         dir[512];
    expect(s_getcwd(base, sizeof base), "the working directory does not read");
    expect(snprintf(made_path, sizeof made_path, "%s/ductio_logfile_test_e2e/%s", base, product) > 0,
           "the product path does not build");
    char env_base[512];
    expect(snprintf(env_base, sizeof env_base, "%s/ductio_logfile_test_e2e", base) > 0, "the base path does not build");
    expect(s_mkdir(env_base) == 0, "the resolver base does not create");
#ifdef _WIN32
    char saved[512];
    s_env_keep(saved, sizeof saved, "LOCALAPPDATA");
    s_env("LOCALAPPDATA", env_base);
#else
    char saved[512];
    s_env_keep(saved, sizeof saved, "XDG_STATE_HOME");
    s_env("XDG_STATE_HOME", env_base);
#endif
    bool got = duct_set_state_dir(dir, sizeof dir, product);
    size_t used = got ? strlen(dir) : 0u;
    bool path_ok = got && snprintf(dir + used, sizeof dir - used, ".log") > 0;
    duct_logfile_t sink = {};
    bool opened = path_ok && duct_logfile_init(&sink, dir);
    if (opened) {
        duct_logger_init(&sink.logger);
        duct_log(nullptr, duct_log_lvl_info, "e2e %u", 25u);
        duct_logfile_fini(&sink);
    }
    unsigned lines = opened ? s_count_lines(dir) : 0u;
    char text[1100] = "";
    if (lines == 1u) {
        FILE *f = fopen(dir, "rb");
        if (f) {
            char *line = fgets(text, sizeof text, f);
            duct_discard line;
            fclose(f);
        }
    }
    unlink(dir);
    rmdir(made_path);
    rmdir(env_base);
#ifdef _WIN32
    s_env("LOCALAPPDATA", saved);
#else
    s_env("XDG_STATE_HOME", saved);
#endif
    expect(got && path_ok, "the resolver does not hand a product directory to append .log to");
    expect(opened, "the end-to-end open of the resolved path was refused");
    expect(lines == 1u && s_stamp_ok(text) && strstr(text, "e2e 25\n"),
           "the first line does not land in the resolved file");
    return nullptr;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    static const struct { const char *name; const char *(*fn)(void); } cases[] = {
        { "append_reopen",      sc_append_reopen },
        { "threads",            sc_threads },
        { "batch_file",         sc_batch_file },
        { "echo",               sc_echo },
        { "crop",               sc_crop },
#ifndef _WIN32
        { "selfremove",         sc_selfremove },
        { "selfremove_threads", sc_selfremove_threads },
#endif
        { "fini_order",         sc_fini_order },
        { "open_dir",           sc_open_dir },
        { "open_perm",          sc_open_perm },
        { "open_long",          sc_open_long },
#ifndef _WIN32
        { "append_two_procs",   sc_append_two_procs },
        { "resolver_xdg",       sc_resolver_xdg },
        { "resolver_home",      sc_resolver_home },
        { "resolver_syslog",    sc_resolver_syslog },
        { "resolver_rel",       sc_resolver_rel },
        { "resolver_mkdir",     sc_resolver_mkdir },
#endif
        { "resolver_cap",       sc_resolver_cap },
#ifdef _WIN32
        { "resolver_lad",       sc_resolver_lad },
        { "resolver_pd",        sc_resolver_pd },
        { "resolver_none",      sc_resolver_none },
#endif
        { "resolver_e2e",       sc_resolver_e2e },
    };
    int failed = 0;
    for (size_t i = 0u; i < sizeof cases / sizeof cases[0]; ++i) {
        const char *err = cases[i].fn();
        printf("logfile: %-20s %s%s\n", cases[i].name, err ? "FAILED: " : "ok", err ? err : "");
        failed += err != nullptr;
    }
    if (g_skipped_root)
        printf("logfile: the /var/log and read-only refusals were skipped, the caller is root\n");
    return failed ? 1 : 0;
}
