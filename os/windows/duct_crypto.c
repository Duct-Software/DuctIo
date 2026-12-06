/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software */

/** @file duct_crypto.c
 *  @brief Windows random bytes.
 *
 *  @c duct_random_bytes draws from @c BCryptGenRandom.
 */

#include "duct_crypto.h"

#include <windows.h>
#include <bcrypt.h>
#include <limits.h>

duct_zero_regs bool duct_random_bytes(void *out, size_t n)
{
    auto at = (uint8_t *)out;
    while (n != 0u) {
        ULONG take = n > ULONG_MAX ? ULONG_MAX : (ULONG)n; /* BCryptGenRandom takes a ULONG count. */
        NTSTATUS st = BCryptGenRandom(nullptr, at, take, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        duct_do_if(!BCRYPT_SUCCESS(st), return false);
        at += take;
        n -= take;
    }
    return true;
}
