/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#ifndef DUCT_CRYPTO_OSSL_INTERNAL_H
#define DUCT_CRYPTO_OSSL_INTERNAL_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

bool duct_ossl_scope_enter(void);
void duct_ossl_scope_leave(bool *outer);

#ifdef __cplusplus
}
#endif

#endif /* DUCT_CRYPTO_OSSL_INTERNAL_H */
