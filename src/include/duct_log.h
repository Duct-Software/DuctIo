/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#ifndef DUCT_LOG_H
#define DUCT_LOG_H

#include "duct_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief How this thread treats a finished line: hand it to a worker, hold it
 *  in this thread's batch, or write it out at once. A thread's way lives only
 *  inside the engine's registration; every other thread writes at once.
 */
typedef enum : uint8_t {
    duct_log_way_sync,    /**< The line leaves the calling thread at once. */
    duct_log_way_cell,    /**< The line joins this thread's batch; the worker writes it at its next pass. */
    duct_log_way_handoff, /**< The line goes to a worker's batch; this thread waits for nothing. */
} duct_log_way_t;

/** @brief The three functions the engine gives the log: the io thread's
 *  handoff, the worker's batch arm, and the fatal flush of every worker.
 */
typedef struct {
    bool (*handoff)(duct_log_lvl_t lvl, const char *line, size_t len); /**< A line from an io thread to a worker's batch; false — the caller writes it out. */
    bool (*arm)(void);                                                 /**< Arm the writing task of this worker's batch; false — the batch was written here. */
    void (*flush_all)(void);                                           /**< Write every worker's batch and wait, bounded. */
} duct_log_engine_t;

enum : size_t { duct_log_cell_bytes = 16u * 1024u };

/** @brief The tally a flush-all waits on: the count of workers that have not
 *  written yet and the batch's epoch. The tally lives in the waiting thread's
 *  own storage, so a straggler touching it past the wait's bound finds live
 *  memory; the epoch keeps that straggler off the next batch's count.
 */
typedef struct duct_log_flush_wait {
    uint32_t _Atomic count;
    uint32_t _Atomic gen;
} duct_log_flush_wait_t;

/** @brief The console stream of a level: @c info, @c dbg and @c warn read on
 *  @c stdout, @c err and @c fatal on @c stderr.
 */
FILE *duct_log_console(duct_log_lvl_t lvl);

/** @brief Take the color verdict of the standard streams once for the runtime.
 *  Honors @c NO_COLOR; without it the verdict is whether stderr and stdout
 *  draw ANSI color. The call runs at engine launch, before any thread.
 */
void duct_log_color_init(void);

void duct_log_engine_set(const duct_log_engine_t *engine);
void duct_log_way(duct_log_way_t way);
void duct_log_cell_put(duct_log_lvl_t lvl, const char *line, size_t len);
void duct_log_flush(void);

#ifdef __cplusplus
}
#endif

#endif
