/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

/** @file noise_keypair_test.c
 *  @brief duct_noise_keypair_from_priv against the keypair it must equal.
 *
 *  @c sc_from_priv expects the keypair derived from a generated private key to
 *  equal the generated one.
 */

#include "duct_crypto_ossl.h"
#include "duct_noise.h"

#include <stdio.h>
#include <string.h>

/** @brief Derive a keypair from a generated private key and compare the two.
 *  @return the text of the first failed check, nullptr when all hold. */
static const char *sc_from_priv(void)
{
    uint8_t m_priv[duct_noise_key_size] = {}, m_pub[duct_noise_key_size] = {};
    if (!duct_noise_keypair_generate_for(duct_crypto_kex_ossl_x25519(),
            (duct_view_u8){ m_priv, sizeof m_priv }, (duct_view_u8){ m_pub, sizeof m_pub },
            (duct_view_u8){}))
        return "keypair generation failed";

    uint8_t d_pub[duct_noise_key_size] = {}, d_wire[duct_noise_key_size] = {};
    if (!duct_noise_keypair_from_priv_for(duct_crypto_kex_ossl_x25519(),
            (duct_view_cu8){ m_priv, sizeof m_priv }, (duct_view_u8){ d_pub, sizeof d_pub },
            (duct_view_u8){ d_wire, sizeof d_wire }))
        return "keypair from a raw private key failed";
    if (memcmp(d_pub, m_pub, sizeof d_pub) != 0 || memcmp(d_wire, m_pub, sizeof d_wire) != 0)
        return "the keypair from the raw private key is not the generated one";

    /* Short slice must be rejected safely rather than writing past bounds. */
    if (duct_noise_keypair_generate_for(duct_crypto_kex_ossl_x25519(),
            (duct_view_u8){ m_priv, sizeof m_priv - 1u }, (duct_view_u8){ d_pub, sizeof d_pub },
            (duct_view_u8){}))
        return "short priv slice accepted";
    if (duct_noise_keypair_generate_for(nullptr,
            (duct_view_u8){ m_priv, sizeof m_priv }, (duct_view_u8){ d_pub, sizeof d_pub },
            (duct_view_u8){}))
        return "a null kex generated a pair";
    return nullptr;
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    const char *err = sc_from_priv();
    if (err) {
        fprintf(stderr, "noise_keypair: %s\n", err);
        return 1;
    }
    printf("noise_keypair: OK (from the raw key equals the generated pair)\n");
    return 0;
}
