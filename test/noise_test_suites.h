/* AI-generated test code. */
#ifndef DUCT_NOISE_TEST_SUITES_H
#define DUCT_NOISE_TEST_SUITES_H

#include <assert.h>
/* The whole header is Noise: nothing of it stands in a build without Noise. */
#if DUCT_TEST_WITH_NOISE || DUCT_BUILD_WITH_NOISE
#if DUCT_TEST_WITH_OPENSSL || DUCT_BUILD_WITH_OPENSSL
#include "duct_crypto_ossl.h"
#endif

typedef enum t_noise_handshake { t_noise_ikpsk2 = 0, t_noise_xkpsk3 } t_noise_handshake_t;

static inline duct_noise_slot_spec_t *t_noise_slots(void)
{
    static duct_noise_slot_spec_t slots[2];
    return slots;
}

/* The helpers that name the OpenSSL provider stand only in a build that has it. */
#if DUCT_TEST_WITH_OPENSSL || DUCT_BUILD_WITH_OPENSSL
static inline void t_noise_suites_init(void)
{
    const duct_crypto_kex_t *kex = duct_crypto_kex_ossl_x25519();
    t_noise_slots()[0] = duct_noise_slot_kex(kex, fl_nslot_none);
    t_noise_slots()[1] = duct_noise_slot_kex(kex, fl_nslot_static | fl_nslot_pre_resp);
}
#endif

static inline duct_noise_wire_fmt_t t_wire_fmt(bool dgram, duct_noise_mask_mode_t mask)
{
    return (duct_noise_wire_fmt_t){
        .hs_codec  = dgram ? duct_noise_hs_dgram_frag() : duct_noise_hs_len2_be(),
        .tp_codec  = dgram ? duct_noise_tp_dgram_ctr4() : duct_noise_tp_len2_be_ctr8(),
        .mask_mode = mask,
    };
}

static inline const uint8_t *t_psk_len32(void)
{
    static const uint8_t lens[] = { 32u };
    return lens;
}

static inline duct_view_cu8 t_noise_psk(void)
{
    static const uint8_t psk[32] = {
        0xb3, 0xa6, 0x51, 0xf4, 0x0d, 0x91, 0x87, 0x2c,
        0x6e, 0x3f, 0xa8, 0x15, 0xd2, 0x49, 0x7b, 0xe0,
        0x24, 0x9c, 0xf7, 0x5a, 0x83, 0x1e, 0xc6, 0x38,
        0xad, 0x62, 0x0b, 0x95, 0xe9, 0x4d, 0x71, 0xd8,
    };
    return (duct_view_cu8){ .data = psk, .size = sizeof psk };
}

#if DUCT_TEST_WITH_OPENSSL || DUCT_BUILD_WITH_OPENSSL
static inline duct_noise_suite_t t_noise_suite(t_noise_handshake_t hs, bool dgram)
{
    const duct_noise_slot_spec_t *slots = t_noise_slots();
    assert(slots[0].kex != nullptr);
    return (duct_noise_suite_t){
        .hash        = duct_crypto_hash_ossl_blake2s(),
        .aead        = duct_crypto_aead_ossl_chachapoly(),
        .n_psk_slots = 1u,
        .psk_lens    = t_psk_len32(),
        .n_slots     = 2u,
        .slots       = slots,
        .prog        = hs == t_noise_xkpsk3 ? duct_noise_prog_xkpsk3() : duct_noise_prog_ikpsk2(),
        .rekey_prog  = duct_noise_prog_ikpsk2(),
        .fmt         = t_wire_fmt(dgram, noise_mask_ephemeral),
    };
}
#endif

static inline const char *t_noise_name(t_noise_handshake_t hs)
{
    return hs == t_noise_xkpsk3 ? "XKpsk3" : "IKpsk2";
}

#if DUCT_TEST_WITH_OPENSSL || DUCT_BUILD_WITH_OPENSSL
static inline const duct_noise_suite_t *t_noise_ptr(t_noise_handshake_t hs, bool dgram)
{
    static duct_noise_suite_t held[2];
    held[dgram] = t_noise_suite(hs, dgram);
    return &held[dgram];
}
#endif

#define t_tokens_nn(T)                                                                            \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_msg_end, 0u, 0u)                                 \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_dh, 0u, 0u) T(noise_op_msg_end, 0u, 0u)
#define t_tokens_nx(T)                                                                            \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_msg_end, 0u, 0u)                                 \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_dh, 0u, 0u) T(noise_op_static, 1u, fl_op_none)  \
    T(noise_op_dh, 0u, 1u) T(noise_op_msg_end, 0u, 0u)
#define t_tokens_xx(T)                                                                            \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_msg_end, 0u, 0u)                                 \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_dh, 0u, 0u) T(noise_op_static, 1u, fl_op_none)  \
    T(noise_op_dh, 0u, 1u) T(noise_op_msg_end, 0u, 0u)                                            \
    T(noise_op_static, 1u, fl_op_none) T(noise_op_dh, 1u, 0u) T(noise_op_msg_end, 0u, 0u)
#define t_tokens_hybrid(T)                                                                        \
    T(noise_op_ephem, 0u, fl_op_mix_key) T(noise_op_ephem, 2u, fl_op_none)                        \
    T(noise_op_dh, 0u, 1u) T(noise_op_static, 1u, fl_op_none) T(noise_op_dh, 1u, 1u)              \
    T(noise_op_msg_end, 0u, 0u)                                                                   \
    T(noise_op_ephem, 0u, fl_op_mix_key) T(noise_op_dh, 0u, 0u) T(noise_op_dh, 1u, 0u)            \
    T(noise_op_kem, 2u, fl_op_none) T(noise_op_psk, 0u, fl_op_psk_dynamic)                        \
    T(noise_op_msg_end, 0u, 0u)
#define t_tokens_kem(T)                                                                           \
    T(noise_op_ephem, 0u, fl_op_mix_key) T(noise_op_kem, 1u, fl_op_none)                          \
    T(noise_op_static, 1u, fl_op_none) T(noise_op_msg_end, 0u, 0u)                                \
    T(noise_op_kem, 0u, fl_op_none) T(noise_op_kem, 1u, fl_op_none)                               \
    T(noise_op_psk, 0u, fl_op_psk_dynamic) T(noise_op_msg_end, 0u, 0u)
#define t_tokens_rekey_psk2(T)                                                                    \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_psk, 0u, fl_op_none) T(noise_op_msg_end, 0u, 0u) \
    T(noise_op_ephem, 0u, fl_op_none) T(noise_op_dh, 0u, 0u) T(noise_op_psk, 0u, fl_op_none)      \
    T(noise_op_msg_end, 0u, 0u)

static inline const duct_noise_prog_t *t_prog_nn(void)
{
    DUCT_NOISE_DEFINE_HANDSHAKE(prog, "NN", t_tokens_nn);
    return &prog;
}

static inline const duct_noise_prog_t *t_prog_nx(void)
{
    DUCT_NOISE_DEFINE_HANDSHAKE(prog, "NX", t_tokens_nx);
    return &prog;
}

static inline const duct_noise_prog_t *t_prog_xx(void)
{
    DUCT_NOISE_DEFINE_HANDSHAKE(prog, "XX", t_tokens_xx);
    return &prog;
}

static inline const duct_noise_prog_t *t_prog_hybrid(void)
{
    DUCT_NOISE_DEFINE_HANDSHAKE(prog, "IKhfspsk2", t_tokens_hybrid);
    return &prog;
}

static inline const duct_noise_prog_t *t_prog_kem(void)
{
    DUCT_NOISE_DEFINE_HANDSHAKE(prog, "IKkempsk2", t_tokens_kem);
    return &prog;
}

static inline const duct_noise_prog_t *t_rekey_psk2(void)
{
    DUCT_NOISE_DEFINE_HANDSHAKE(prog, "NNpsk2", t_tokens_rekey_psk2);
    return &prog;
}

#undef t_tokens_nn
#undef t_tokens_nx
#undef t_tokens_xx
#undef t_tokens_hybrid
#undef t_tokens_kem
#undef t_tokens_rekey_psk2

#define t_vtbl_for_suite(out_, su_, framing_, ...)                                       \
    ({                                                                                    \
        size_t t_args_[] = { 0u __VA_OPT__(, __VA_ARGS__), 0u, 0u };                      \
        duct_noise_vtbl_for_suite((out_), (su_), (framing_), t_args_[1], t_args_[2]);     \
    })
#endif
#endif
