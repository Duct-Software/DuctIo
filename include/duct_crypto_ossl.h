/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

#ifndef DUCT_CRYPTO_OSSL_H
#define DUCT_CRYPTO_OSSL_H

#include "duct_crypto_suite.h"

#ifdef __cplusplus
extern "C" {
#endif

const duct_crypto_hash_t *duct_crypto_hash_ossl_blake2s(void);
const duct_crypto_hash_t *duct_crypto_hash_ossl_sha256(void);
const duct_crypto_hash_t *duct_crypto_hash_ossl_sha512(void);

const duct_crypto_aead_t *duct_crypto_aead_ossl_chachapoly(void);
const duct_crypto_aead_t *duct_crypto_aead_ossl_aes256gcm(void);

const duct_crypto_kex_t *duct_crypto_kex_ossl_x25519(void);
const duct_crypto_kex_t *duct_crypto_kex_ossl_secp256k1(void);

const duct_crypto_sig_t *duct_crypto_sig_ossl_ed25519(void);
const duct_crypto_sig_t *duct_crypto_sig_ossl_ecdsa_p256(void);

#ifdef __cplusplus
}
#endif

#endif /* DUCT_CRYPTO_OSSL_H */
