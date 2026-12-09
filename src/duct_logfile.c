/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_logfile.c
 *  @brief The file sink: the open, the batch's writes and the self-removal on a refused write.
 *
 *  One carrier, two fields: the slot logger, the append file. The engine's batch hands the
 *  sink one run of whole lines of one level; the sink writes it to the file, and the batch's
 *  flush pushes it out — one write per run, one flush per batch. A run the file refuses
 *  takes the sink out of the slot, gives the run whole to the level's console stream and
 *  says the file's fate through @c duct_diag, the file staying open for the fini.
 */

#include "duct_logfile.h"

#include "duct_file.h"
#include "duct_log.h"

static void s_write(void *ctx, duct_log_lvl_t lvl, const char *lines, size_t len)
{
    auto sink = (duct_logfile_t *)ctx;
    if (sink->file && duct_file_write(sink->file, lines, len) == rc_ok)
        return;
    duct_logger_fini(&sink->logger);
    duct_discard fwrite(lines, 1u, len, duct_log_console(lvl));
    duct_diag("log file: the writes keep failing, the file sink removed itself");
}

static void s_flush(void *ctx)
{
    auto sink = (duct_logfile_t *)ctx;
    if (!sink->file || duct_file_flush(sink->file) == rc_ok)
        return;
    duct_logger_fini(&sink->logger);
    duct_diag("log file: the writes keep failing, the file sink removed itself");
}

bool duct_logfile_init(duct_logfile_t *sink, const char *path)
{
    sink->logger = (duct_logger_t){ .write = s_write, .flush = s_flush, .ctx = sink };
    sink->file = duct_file_open(path, duct_file_app);
    if (sink->file)
        duct_discard duct_file_setbuf(sink->file, duct_log_cell_bytes);
    return sink->file != nullptr;
}

void duct_logfile_fini(duct_logfile_t *sink)
{
    duct_logger_fini(&sink->logger);
    duct_file_close(sink->file);
    sink->file = nullptr;
}
