/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_tls_openssl.h
 *  @brief OpenSSL memory-BIO sealing adapter.
 *
 *  Fills a @ref duct_seal_engine_vtbl_t. Built only when
 *  @c DUCT_WITH_OPENSSL is ON.
 *
 *  @c duct_tls_openssl_vtbl_create allocates the table for one protocol
 *  version and returns it through @p out. @c pdu_overhead is the expansion of
 *  that context's cipher list. A list whose suites do not share one expansion
 *  is refused. @c engine_cfg is a caller-owned @ref duct_tls_cfg_t, its
 *  @c SSL_CTX configured before @c create and borrowed for the life of every
 *  conn. @c start emits the first flight only for the initiator.
 *  @c duct_tls_openssl_vtbl_destroy releases the table.
 *
 *  @c seals_empty stays false, since @c SSL_write emits a record only for a
 *  non-empty cleartext: with @c inner == nullptr a sealed wire drops an
 *  empty response, and @c s_seal's @c duct_fatal guards that invariant.
 *
 *  @see @ref duct_seal_engine_vtbl_t for the contract this implements.
 */

#ifndef DUCT_TLS_OPENSSL_H
#define DUCT_TLS_OPENSSL_H

#include "duct_logger.h"
#include "duct_seal_engine.h"
#include "duct_tls.h"

#include <openssl/ssl.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Per-conn TLS configuration, the sealed wire's @c engine_cfg.
 *  @c sni names a NUL-terminated server name the initiator's ClientHello
 *  carries, read at each conn's creation; null leaves the hello without one.
 *  A responder given a name is refused. The storage is the caller's and may
 *  change between conns.
 */
typedef struct {
    SSL_CTX *ctx;
    const char *sni;
} duct_tls_cfg_t;

typedef enum duct_tls_openssl_rc : int {
    rc_tls_ok = 0,
    rc_tls_invalid_arg,
    rc_tls_no_memory,
    rc_tls_version,
    rc_tls_no_cipher,
    rc_tls_cipher_mix,
    rc_tls_unsupported,
} duct_tls_openssl_rc_t;

duct_tls_openssl_rc_t duct_tls_openssl_vtbl_create(const duct_seal_engine_vtbl_t **out, SSL_CTX *ctx,
                                                 int version, size_t hs_budget);

void duct_tls_openssl_vtbl_destroy(const duct_seal_engine_vtbl_t **vt);

#ifdef __cplusplus
}
#endif

#endif /* DUCT_TLS_OPENSSL_H */
