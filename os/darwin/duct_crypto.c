/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software */

/** @file duct_crypto.c
 *  @brief Darwin random bytes.
 *
 *  @c duct_random_bytes draws from @c arc4random_buf, which is available on
 *  macOS and iOS without @c sys/random.h.
 */

#include "duct_crypto.h"

#include <stdlib.h>

duct_zero_regs bool duct_random_bytes(void *out, size_t n)
{
    /* arc4random_buf is the public generator on macOS and iOS. */
    if (n != 0u)
        arc4random_buf(out, n);
    return true;
}
