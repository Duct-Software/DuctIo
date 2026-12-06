/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_noise.h
 *  @brief Noise key-agreement & transport engine for sealed wires.
 *
 *  Present only in a @c DUCT_WITH_NOISE build. Pass @ref duct_noise_vtbl,
 *  @ref duct_noise_vtbl_dgram, or a custom @ref duct_noise_vtbl_for_suite vtbl
 *  to @ref duct_wire_create_sealed with a @ref duct_noise_cfg_t as its
 *  @c engine_cfg, as the OpenSSL vtbl is passed with an @c SSL_CTX.
 *
 *  An integrator supplies KEX slot keys in @c duct_noise_cfg_t and lets the
 *  wire drive the handshake and rekey pattern. @c cfg.suite names the suite
 *  whole: programs, slots, primitives, codecs and PSK widths.
 *
 *  @see @ref duct_seal_engine_vtbl_t for what the engine owes the wire.
 */

#ifndef DUCT_NOISE_H
#define DUCT_NOISE_H

#include "duct_crypto.h"
#include "duct_crypto_suite.h"
#include "duct_seal_engine.h"
#include "duct_types.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Default X25519 key / PSK byte width used by built-in Noise suites. */
static constexpr size_t duct_noise_key_size = 32u;

/** @brief Generate a fresh keypair for @p kex into bounds-checked slices.
 *  Pass empty @p wire_pub (@c .data = nullptr, .size = 0) to discard separate wire encoding. */
duct_zero_regs bool
duct_noise_keypair_generate_for(const duct_crypto_kex_t *kex,
                                duct_view_u8 priv, duct_view_u8 pub, duct_view_u8 wire_pub);

/** @brief Derive public key(s) for @p kex from private key slice @p priv.
 *  Pass empty @p wire_pub (@c .data = nullptr, .size = 0) to discard separate wire encoding. */
duct_zero_regs bool
duct_noise_keypair_from_priv_for(const duct_crypto_kex_t *kex,
                                 duct_view_cu8 priv, duct_view_u8 pub, duct_view_u8 wire_pub);

static constexpr size_t duct_noise_max_kex_slots = 8u; /**< Max KEX/SIG slots in a suite (fits a 3-bit slot index and uint8_t bitmask). */
static constexpr size_t duct_noise_max_psk_slots = 4u; /**< Max independent PSK slots in a suite/handshake. */
static constexpr size_t duct_noise_max_psk_len   = duct_crypto_max_hash_size; /**< Largest byte width of a PSK or wire mask key. */

/** @brief Handshake bytecode instruction opcode executed per message step. */
typedef enum duct_noise_op : uint8_t {
    noise_op_pat_end = 0u, /**< Program terminator. */
    noise_op_msg_end,      /**< Boundary ending one handshake flight (encrypts trailing payload). */
    noise_op_ephem,        /**< Generate/read ephemeral key in slot @c a; @c b holds @ref fl_op_mix_key. */
    noise_op_static,       /**< Encrypt/decrypt static wire pubkey in slot @c a. */
    noise_op_dh,           /**< Keyed DH between initiator slot @c a and responder slot @c b. */
    noise_op_kem,          /**< KEM encaps (write) / decaps (read) targeting key in slot @c a. */
    noise_op_psk,          /**< MixKeyAndHash of PSK slot @c a; @c b holds @ref fl_op_psk_dynamic for read-side callback lookup. */
    noise_op_sig,          /**< Sign (write) / verify (read) current transcript hash with signature slot @c a. */
    noise_op_admit_hello,  /**< Validate/capture step hello payload via engine admission policy. */
    noise_op_admit_peer,   /**< Validate authenticated static peer key(s) in @c a slot mask (0xff = all learned). */
    noise_op_count,
} duct_noise_op_t;

static_assert(sizeof(duct_noise_op_t) == sizeof(uint8_t),
    "duct_noise_op_t width");

/** @brief Per-instruction modifiers encoded in @c duct_noise_insn_t.b. */
typedef enum duct_noise_op_flags : uint8_t {
    fl_op_none        = 0u,
    fl_op_mix_key     = 1u << 0, /**< Also feed ephemeral wire key into MixKey (PSK-mode Noise). */
    fl_op_psk_dynamic = 1u << 1, /**< On @c noise_op_psk read steps only, request PSK via @c cfg.peer_psk / @c psk_for (write steps use static slots; ignored on initiator msg1). */
} duct_noise_op_flags_t;

static_assert(sizeof(duct_noise_op_flags_t) == sizeof(uint8_t),
    "duct_noise_op_flags_t width");

/** @brief Predicate mode encoded in the top 2 bits of @c duct_noise_insn_t.pred (low 3 bits = slot). */
typedef enum duct_noise_pred_mode : uint8_t {
    noise_pred_always     = 0u, /**< Execute unconditionally (@c pred == 0). */
    noise_pred_have_rem   = 1u, /**< Execute only when @c have_remote_mask carries @c slot. */
    noise_pred_lack_rem   = 2u, /**< Execute only when @c have_remote_mask lacks @c slot. */
    noise_pred_have_local = 3u, /**< Execute only when @c have_local_mask carries @c slot. */
    noise_pred_mode_count,
} duct_noise_pred_mode_t;

static_assert(sizeof(duct_noise_pred_mode_t) == sizeof(uint8_t),
    "duct_noise_pred_mode_t width");

/** @brief Encode a predicate byte for @c duct_noise_insn_t.pred. */
#define duct_noise_pred(mode, slot) \
    ((uint8_t)((mode) == noise_pred_always ? 0u : (((uint8_t)(mode) << 6u) | ((slot) & 7u))))

/** @brief Construct an unconditional 4-byte @ref duct_noise_insn_t instruction. */
#define duct_noise_op(op_, a_, b_) \
    ((duct_noise_insn_t){ (op_), (uint8_t)(a_), (uint8_t)(b_), 0u })

/** @brief Construct a predicated 4-byte @ref duct_noise_insn_t instruction. */
#define duct_noise_op_if(mode_, slot_, op_, a_, b_) \
    ((duct_noise_insn_t){ (op_), (uint8_t)(a_), (uint8_t)(b_), duct_noise_pred((mode_), (slot_)) })

/** @brief Single fixed-width 4-byte instruction in a @ref duct_noise_prog_t handshake program. */
typedef struct duct_noise_insn {
    duct_noise_op_t op;
    uint8_t         a;
    uint8_t         b;
    uint8_t         pred; /**< Encoded @ref duct_noise_pred_mode_t | slot; 0 = unconditional. */
} duct_noise_insn_t;

static_assert(sizeof(duct_noise_insn_t) == 4u,
    "duct_noise_insn_t must remain 4 bytes packed");

/** @brief Role and pre-message attributes of one @ref duct_noise_slot_spec_t KEX/SIG slot. */
typedef enum duct_noise_slot_flags : uint8_t {
    fl_nslot_none     = 0u,
    fl_nslot_static   = 1u << 0, /**< Slot carries a long-term static keypair / peer pubkey. */
    fl_nslot_pre_init = 1u << 1, /**< Initiator's static key in this slot is hashed as a pre-message. */
    fl_nslot_pre_resp = 1u << 2, /**< Responder's static key in this slot is hashed as a pre-message. */
    fl_nslot_sig      = 1u << 3, /**< Slot holds a @ref duct_crypto_sig_t signature primitive (requires @c fl_nslot_static). */
} duct_noise_slot_flags_t;

static_assert(sizeof(duct_noise_slot_flags_t) == sizeof(uint8_t),
    "duct_noise_slot_flags_t width");

/** @brief Binding between one slot index and a concrete DH/KEM or SIG primitive. */
typedef struct duct_noise_slot_spec {
    union {
        const duct_crypto_kex_t *kex;
        const duct_crypto_sig_t *sig;
    };
    duct_noise_slot_flags_t flags;
} duct_noise_slot_spec_t;

/**
 *  @name Slot literals
 *  A slot is one entry of @c duct_noise_suite_t.slots: it names a key exchange or a
 *  signature primitive. Both macros expand to a constant expression, so a suite
 *  lists its slots in a static initializer:
 *  @code
 *  static const duct_noise_slot_spec_t slots[] = {
 *      duct_noise_slot_kex(&duct_crypto_ossl_x25519, fl_nslot_none),
 *      duct_noise_slot_kex(&duct_crypto_ossl_x25519, fl_nslot_static | fl_nslot_pre_resp),
 *  };
 *  @endcode
 *  The flags are the bits of @ref duct_noise_slot_flags_t.
 *  @{
 */

/** @brief A slot for the key exchange primitive @p kex_.
 *  @param kex_    Pointer to the @ref duct_crypto_kex_t descriptor of the primitive.
 *  @param flags_  Role of the slot.
 *  @return The slot, as a constant expression.
 *  @hideinitializer
 */
#define duct_noise_slot_kex(kex_, flags_) \
    ((duct_noise_slot_spec_t){ .kex = (kex_), .flags = (flags_) })

/** @brief A slot for the signature primitive @p sig_.
 *
 *  @c fl_nslot_sig is set on top of @p flags_.
 *
 *  @param sig_    Pointer to the @ref duct_crypto_sig_t descriptor of the primitive.
 *  @param flags_  Role of the slot.
 *  @return The slot, as a constant expression.
 *  @hideinitializer
 */
#define duct_noise_slot_sig(sig_, flags_) \
    ((duct_noise_slot_spec_t){ .sig = (sig_), .flags = (flags_) | fl_nslot_sig })

/** @} */

/** @brief Declarative handshake program compiled over @c duct_noise_suite_t.n_slots slots.
 *
 *  @c name plus deduplicated @c kex->name values form @c Noise_<prog>_<kex>_<aead>_<hash>;
 *  distinct KEX providers in custom suites must expose distinct @c name strings. */
typedef struct duct_noise_prog {
    const char              *name;
    uint8_t                  n_msgs;
    bool                     has_psk;
    const duct_noise_insn_t *insns;
} duct_noise_prog_t;

static_assert(sizeof(duct_noise_prog_t) == 24u,
    "duct_noise_prog_t packed width");

/**
 *  @name Handshake programs
 *  A handshake program is a list of instructions. @ref DUCT_NOISE_DEFINE_HANDSHAKE
 *  takes the list as a macro and builds two objects from it: the instruction table
 *  and the @ref duct_noise_prog_t. It walks the list twice: once through
 *  @c duct_noise_token_insn, which emits the instructions; once through
 *  @c duct_noise_token_msgs and @c duct_noise_token_psk, which count the messages
 *  and set @c has_psk.
 *
 *  The list macro takes one parameter; its body calls that parameter once per
 *  instruction, with these arguments:
 *  @li @c op   The operation, a @ref duct_noise_op_t value.
 *  @li @c a    The slot the operation reads or writes.
 *  @li @c b    The second slot for @c noise_op_dh, or the flags for @c noise_op_ephem
 *              and @c noise_op_psk; the other operations ignore it.
 *  @li @c ...  Optional condition: a @ref duct_noise_pred_mode_t value and its slot.
 *              The instruction runs only while the condition is true; without a
 *              condition it always runs.
 *
 *  A message ends with a @c noise_op_msg_end token; one message per line keeps the
 *  list readable. To define a program, write the list and name it in
 *  @ref DUCT_NOISE_DEFINE_HANDSHAKE.
 *  @{
 */

/** @brief The instruction of one token.
 *  @return A @ref duct_noise_insn_t, as a constant expression.
 *  @hideinitializer
 */
#define duct_noise_token_insn(op_, a_, b_, ...)                                             \
    ((duct_noise_insn_t){ (op_), (uint8_t)(a_), (uint8_t)(b_),                               \
                          0u __VA_OPT__(+ duct_noise_pred(__VA_ARGS__)) }),

/** @brief The weight of one token in the message count.
 *  @return @c + 1 for @c noise_op_msg_end, @c + 0 for every other operation; summed
 *          over the whole list, it is the message count.
 */
#define duct_noise_token_msgs(op_, ...)                                                     \
    + ((op_) == noise_op_msg_end)

/** @brief The share of one token in the PSK flag.
 *  @return @c || 1 for @c noise_op_psk, @c || 0 for every other operation; OR-ed
 *          over the whole list, it is true when the handshake mixes a PSK.
 */
#define duct_noise_token_psk(op_, ...)                                                      \
    || ((op_) == noise_op_psk)

/** @brief Definition of the handshake program @p sym_ and its instruction table.
 *
 *  Both are @c static const; the table's name is @c duct_noise_insns_ followed by
 *  @p sym_, and the table ends with @c noise_op_pat_end.
 *
 *  @param sym_        Name of the @ref duct_noise_prog_t object.
 *  @param wire_name_  Name of the pattern on the wire, kept in @c duct_noise_prog_t.name.
 *  @param tokens_     The token list: a macro of one parameter; its body calls that
 *                    parameter once per instruction.
 *  @code
 *  #define s_tokens_nn(T) T(noise_op_ephem, 0u, fl_op_none) T(noise_op_msg_end, 0u, 0u)
 *  DUCT_NOISE_DEFINE_HANDSHAKE(nn, "NN", s_tokens_nn);
 *  #undef s_tokens_nn
 *  @endcode
 *  @hideinitializer
 */
#define DUCT_NOISE_DEFINE_HANDSHAKE(sym_, wire_name_, tokens_)                               \
    static const duct_noise_insn_t duct_noise_insns_##sym_[] = {                             \
        tokens_(duct_noise_token_insn)                                                       \
        duct_noise_op(noise_op_pat_end, 0u, 0u),                                             \
    };                                                                                       \
    static const duct_noise_prog_t sym_ = {                                                  \
        .name    = (wire_name_),                                                             \
        .n_msgs  = 0u tokens_(duct_noise_token_msgs),                                         \
        .has_psk = false tokens_(duct_noise_token_psk),                                       \
        .insns   = duct_noise_insns_##sym_,                                                  \
    }

/** @brief Definition of the handshake program @p sym_ for other translation units.
 *
 *  The same as @ref DUCT_NOISE_DEFINE_HANDSHAKE, except that the program is visible
 *  to other translation units under the name @c duct_noise_ followed by @p sym_.
 *
 *  @param sym_        Name of the program; the prefix @c duct_noise_ is added.
 *  @param wire_name_  Name of the pattern on the wire.
 *  @param tokens_     The token list, as for @ref DUCT_NOISE_DEFINE_HANDSHAKE.
 *  @hideinitializer
 */
#define DUCT_NOISE_PUBLISH_HANDSHAKE(sym_, wire_name_, tokens_)                              \
    static const duct_noise_insn_t duct_noise_insns_##sym_[] = {                             \
        tokens_(duct_noise_token_insn)                                                       \
        duct_noise_op(noise_op_pat_end, 0u, 0u),                                             \
    };                                                                                       \
    const duct_noise_prog_t duct_noise_##sym_ = {                                            \
        .name    = (wire_name_),                                                             \
        .n_msgs  = 0u tokens_(duct_noise_token_msgs),                                         \
        .has_psk = false tokens_(duct_noise_token_psk),                                       \
        .insns   = duct_noise_insns_##sym_,                                                  \
    }

/** @} */

/** @brief Caller-provided key material for one @c fl_nslot_static slot in slot order. */
typedef struct duct_noise_static_slot {
    duct_view_cu8 priv;
    duct_view_cu8 pub;
    duct_view_cu8 remote_pub;
} duct_noise_static_slot_t;

/** @brief Capability flags of a @ref duct_noise_hs_codec_t handshake framing object. */
typedef enum duct_noise_hs_codec_flags : uint8_t {
    fl_hs_codec_none         = 0u,
    fl_hs_codec_dgram_ok     = 1u << 0,
    fl_hs_codec_needs_flush  = 1u << 1,
    fl_hs_codec_fixed_rx_len = 1u << 2,
} duct_noise_hs_codec_flags_t;

static_assert(sizeof(duct_noise_hs_codec_flags_t) == sizeof(uint8_t),
    "duct_noise_hs_codec_flags_t width");

/** @brief Pluggable handshake wire-framing coroutine vtbl. */
typedef struct duct_noise_hs_codec {
    const char *name;
    uint32_t    state_bytes;
    uint8_t     flags;
    uint8_t     hdr_size;
    /** @brief Pure PDU length parser for stream mode (same contract as @ref duct_seal_engine_vtbl_t::pdu_len:
     *  returns @c 0 on zeroed header @c {0,0} and accepts synthetic probes such as @c {0,5}). */
    size_t        (*pdu_len)(duct_view_u8 hdr);
    size_t        (*wire_max)(const struct duct_noise_hs_codec *c, size_t body_max, size_t *out_step_budget);
    duct_result_t (*tx_step)(void *st, duct_unseal_ctx_t *ctx, size_t step_budget,
                             duct_view_cu8 msg, duct_view_cu8 key);
    duct_result_t (*rx_step)(void *st, duct_view_u8 pdu, size_t exact_or_cap, bool unframed_stream,
                             duct_view_cu8 key, duct_unseal_ctx_t *ctx,
                             duct_view_u8 *out_body, duct_ptr_t(uint8_t) *out_hold);
    void          (*rx_done)(void *st, bool commit, size_t *io_consumed);
    void          (*reset)(void *st, bool release);
} duct_noise_hs_codec_t;

const duct_noise_hs_codec_t *duct_noise_hs_len2_be(void);
const duct_noise_hs_codec_t *duct_noise_hs_raw(void);
const duct_noise_hs_codec_t *duct_noise_hs_dgram_frag(void);
const duct_noise_hs_codec_t *duct_noise_hs_stream_chunk(void);
extern const duct_noise_hs_codec_t duct_noise_hs_codec_len2_be, duct_noise_hs_codec_raw,
                                    duct_noise_hs_codec_dgram_frag, duct_noise_hs_codec_stream_chunk;

/** @brief Capability flags of a @ref duct_noise_tp_codec_t transport framing object. */
typedef enum duct_noise_tp_codec_flags : uint8_t {
    fl_tp_codec_none       = 0u,
    fl_tp_codec_dgram_ok   = 1u << 0,
    fl_tp_codec_self_frame = 1u << 1,
} duct_noise_tp_codec_flags_t;

static_assert(sizeof(duct_noise_tp_codec_flags_t) == sizeof(uint8_t),
    "duct_noise_tp_codec_flags_t width");

typedef struct duct_noise_hs        duct_noise_hs_t;
typedef struct duct_noise_transport duct_noise_transport_t;
typedef duct_noise_transport_t      duct_noise_tp_io_t;

/** @brief Snapshot of transport codec metadata and counters returned by @ref duct_noise_tp_io_info. */
typedef struct duct_noise_tp_io_info {
    uint64_t send_counter;
    uint64_t replay_top;
    uint8_t  tag_len;
    uint8_t  counter_size;
    bool     replay_started;
} duct_noise_tp_io_info_t;

duct_noise_tp_io_info_t duct_noise_tp_io_info(const duct_noise_tp_io_t *io);
[[nodiscard]] bool duct_noise_tp_io_advance_send(duct_noise_tp_io_t *io, uint64_t delta);
void     duct_noise_tp_io_set_replay_top(duct_noise_tp_io_t *io, uint64_t top);
uint64_t duct_noise_tp_io_expand32(const duct_noise_tp_io_t *io, uint32_t low);
bool     duct_noise_tp_io_replay_accept(duct_noise_tp_io_t *io, uint64_t ctr, bool *out_stale);
bool     duct_noise_tp_io_seal_aead(duct_noise_tp_io_t *io, uint64_t ctr, duct_view_cu8 ad,
                                    const duct_view_u8 *spans, size_t n_spans, duct_view_u8 out_ct_and_tag);
bool     duct_noise_tp_io_open_aead(duct_noise_tp_io_t *io, uint64_t ctr, duct_view_cu8 ad,
                                    duct_view_cu8 ct_and_tag, duct_view_u8 out_pt);
void     duct_noise_tp_io_cover_counter(duct_noise_tp_io_t *io, bool is_send,
                                        duct_view_u8 counter_bytes, duct_view_cu8 sample);

/** @brief Pluggable transport wire-framing & AEAD record codec vtbl. */
typedef struct duct_noise_tp_codec {
    const char *name;
    uint32_t    rx_state_bytes;
    uint8_t     flags;
    uint8_t     hdr_size;
    uint8_t     counter_size;
    /** @brief Pure PDU length parser for stream mode (same contract as @ref duct_seal_engine_vtbl_t::pdu_len:
     *  returns @c 0 on zeroed header @c {0,0} and accepts synthetic probes such as @c {0,5}). */
    size_t        (*pdu_len)(duct_view_u8 hdr);
    /** @brief Required transport wire-overhead estimator, bytes added past @c hdr_size.
     *  Must be non-null; returns total per-PDU overhead (e.g. @c counter_size + tag_len, or full
     *  self-framing overhead when @c hdr_size is 0) so @c hdr_size + overhead covers empty confirm PDUs. */
    size_t        (*overhead)(const struct duct_noise_tp_codec *c, size_t tag_len);
    size_t        (*seal)(const struct duct_noise_tp_codec *c, duct_noise_tp_io_t *io,
                          const duct_view_u8 *spans, size_t n_spans, duct_view_u8 out);
    duct_result_t (*unseal_step)(const struct duct_noise_tp_codec *c, void *rx_st, duct_noise_tp_io_t *io,
                                 duct_view_u8 pdu, duct_unseal_ctx_t *ctx, bool *out_stale);
    void          (*reset)(void *rx_st, bool release);
} duct_noise_tp_codec_t;

const duct_noise_tp_codec_t *duct_noise_tp_len2_be_ctr8(void);
const duct_noise_tp_codec_t *duct_noise_tp_dgram_ctr4(void);
const duct_noise_tp_codec_t *duct_noise_tp_enc_len2_le(void);
extern const duct_noise_tp_codec_t duct_noise_tp_codec_len2_be_ctr8, duct_noise_tp_codec_dgram_ctr4,
                                    duct_noise_tp_codec_enc_len2_le;

typedef enum duct_noise_mask_mode : uint8_t {
    noise_mask_ephemeral = 0,
    noise_mask_none,
    noise_mask_mode_count,
} duct_noise_mask_mode_t;

static_assert(sizeof(duct_noise_mask_mode_t) == sizeof(uint8_t),
    "duct_noise_mask_mode_t width");

/** @brief Wire framing codecs and ephemeral masking mode for a Noise suite. */
typedef struct duct_noise_wire_fmt {
    const duct_noise_hs_codec_t *hs_codec;
    const duct_noise_tp_codec_t *tp_codec;
    duct_noise_mask_mode_t       mask_mode;
} duct_noise_wire_fmt_t;

const duct_noise_prog_t *duct_noise_prog_ikpsk2(void);
const duct_noise_prog_t *duct_noise_prog_xkpsk3(void);
extern const duct_noise_prog_t duct_noise_ikpsk2, duct_noise_xkpsk3;

typedef enum duct_noise_transport_flags : uint8_t {
    fl_noise_xport_none   = 0u,
    fl_noise_xport_stream = 1u << 0,
    fl_noise_xport_dgram  = 1u << 1,
} duct_noise_transport_flags_t;

static_assert(sizeof(duct_noise_transport_flags_t) == sizeof(uint8_t),
    "duct_noise_transport_flags_t width");

/** @brief Generalized rekey behavior flags on @ref duct_noise_suite_t. */
typedef enum duct_noise_rekey_flags : uint8_t {
    fl_rekey_none           = 0u,
    fl_rekey_responder_ok   = 1u << 0, /**< Allow responder-role engines to initiate rekey(). */
    fl_rekey_chain_exporter = 1u << 1, /**< Derive active epoch secret into last PSK slot before rekey. */
} duct_noise_rekey_flags_t;

static_assert(sizeof(duct_noise_rekey_flags_t) == sizeof(uint8_t),
    "duct_noise_rekey_flags_t width");

/** @brief Unified handshake suite of a Noise engine instance: every field is the consumer's word. */
typedef struct duct_noise_suite {
    /** @brief Framings the suite resolves under; @c fl_noise_xport_none admits both. */
    duct_noise_transport_flags_t  transport_flags;
    /** @brief PSK slots, one width each in @c psk_lens; a program mixing a PSK needs at least one. */
    uint8_t                       n_psk_slots;
    /** @brief Who may open a rekey, and whether the last PSK slot carries the epoch into it. */
    duct_noise_rekey_flags_t      rekey_flags;
    /** @brief Number of KEX/SIG slots in @c slots (at most @ref duct_noise_max_kex_slots). */
    uint8_t                       n_slots;
    /** @brief Hash of the transcript, the keys and the masks. */
    const duct_crypto_hash_t     *hash;
    /** @brief AEAD of the handshake and the transport; its key length at most the hash length. */
    const duct_crypto_aead_t     *aead;
    const uint8_t                *psk_lens duct_ptr_counted_by(n_psk_slots);
    /** @brief KEX/SIG slot definitions indexed by @c prog and @c rekey_prog. */
    const duct_noise_slot_spec_t *slots duct_ptr_counted_by(n_slots);
    /** @brief Slot bytecode program of the initial handshake. */
    const duct_noise_prog_t      *prog;
    /** @brief Slot bytecode program of the rekey exchange (2..8 messages with authentication). */
    const duct_noise_prog_t      *rekey_prog;
    /** @brief Handshake and transport codecs and the mask mode, named for the framing the suite resolves under. */
    duct_noise_wire_fmt_t         fmt;
} duct_noise_suite_t;

/** @brief Static keys, pre-shared key(s), admitted peers and suite for a Noise engine. */
typedef struct duct_noise_cfg {
    size_t                          n_static_slots;
    const duct_noise_static_slot_t *static_slots duct_ptr_counted_by(n_static_slots);
    /** @brief Single-slot PSK slice when @c n_psks == 0; an initiator of a PSK program names it. */
    duct_view_cu8                   psk;
    /** @brief Optional multi-PSK array matching @c suite.psk_lens in slot order. */
    size_t                          n_psks;
    const duct_view_cu8            *psks duct_ptr_counted_by(n_psks);
    /** @brief Ephemeral handshake mask key slice (empty or all-zero falls back to slot 0 PSK). */
    duct_view_cu8                   wire_key;
    /** @brief Static public keys a responder admits back to back (@c allowed_stride bytes apart; 0 uses suite key width). */
    const uint8_t                  *allowed;
    size_t                          allowed_stride;
    /** @brief Responder-side peer identity check over the authenticated wire static key(s). */
    bool                          (*verify_peer)(void *ctx, duct_view_cu8 peer_pub);
    /** @brief Responder-side dynamic PSK lookup writing @c out_psk.size bytes into @p out_psk. */
    bool                          (*peer_psk)(void *ctx, uint8_t psk_slot, duct_view_cu8 peer_id,
                                              duct_view_cu8 hello, duct_view_u8 out_psk);
    /** @brief Responder-side check of message 1 payload before replying under patterns without pre-message static. */
    bool                          (*hello_ok)(void *ctx, duct_view_cu8 hello);
    /** @brief Context handed to @c verify_peer, @c peer_psk and @c hello_ok unchanged. */
    void                           *verify_ctx;
    /** @brief Leading bytes of message 1's payload carrying the caller's hello (empty for none). */
    duct_view_cu8                   hello;
    /** @brief Write opening packet @p idx (0, 1, ...) into @p out; 0 or > @c out.size ends opening. */
    size_t                        (*opening_next)(void *ctx, unsigned idx, duct_view_u8 out);
    void                           *opening_ctx;
    unsigned                        n_allowed;
    /** @brief First resend delay on a datagram handshake, milliseconds (0 disables timer resend). */
    uint16_t                        hs_rto_ms;
    /** @brief Optional pre-resolved suite snapshot from @ref duct_noise_resolve_suite (skips per-conn resolve/warm-up). */
    const struct duct_noise_resolved *resolved;
    /** @brief Suite of a conn's first exchange, resolved per conn unless @c resolved is set. */
    duct_noise_suite_t              suite;
} duct_noise_cfg_t;

/** @brief Structured diagnostic emitted by @ref duct_noise_suite_check on validation failure. */
typedef struct duct_noise_diag {
    duct_result_t code;   /**< Result code (@c rc_ok on valid suite, else rejection reason). */
    int8_t        slot;   /**< Offending slot index, or -1 if not slot-specific. */
    int8_t        step;   /**< Offending handshake message index, or -1 if not step-specific. */
    uint8_t       insn;   /**< Offending instruction index within program when @c step >= 0 or validation failed. */
    const char   *reason; /**< Static diagnostic message (@c nullptr on success). */
} duct_noise_diag_t;

/** @brief Validate @p suite for @p framing and optionally fill @p out_diag on success or failure. */
[[nodiscard]] bool
duct_noise_suite_check(const duct_noise_suite_t *suite, duct_seal_framing_t framing,
                       duct_noise_diag_t *out_diag);

/** @brief Fixed 8-byte word count backing @ref duct_noise_resolved_t (opaque stack buffer avoids heap alloc). */
static constexpr size_t duct_noise_resolved_words = 48u;

/** @brief Opaque pre-validated and pre-warmed Noise suite snapshot (avoids per-conn resolve). */
typedef struct duct_noise_resolved {
    alignas(8) uint64_t words[duct_noise_resolved_words];
} duct_noise_resolved_t;

[[nodiscard]] bool
duct_noise_resolve_suite(duct_noise_resolved_t *out, const duct_noise_suite_t *suite,
                         duct_seal_framing_t framing);
/** @brief Validate, warm up, and snapshot @p suite once into @p out, filling @p out_diag if non-null.
 *  Pass @p out to @ref duct_noise_vtbl_for_resolved and @c duct_noise_cfg_t::resolved for 1x total resolve. */
[[nodiscard]] bool
duct_noise_resolve_suite_diag(duct_noise_resolved_t *out, const duct_noise_suite_t *suite,
                              duct_seal_framing_t framing, duct_noise_diag_t *out_diag);

/** @brief Build a Noise vtbl from a pre-resolved @ref duct_noise_resolved_t without re-validating. */
[[nodiscard]] bool
duct_noise_vtbl_for_resolved(duct_seal_engine_vtbl_t *out, const duct_noise_resolved_t *resolved,
                             duct_seal_framing_t framing, size_t hs_budget, size_t hello_max);

/** @brief Noise engine vtbl whose PDUs lead with a 2-byte big-endian length.
 *
 *  Each PDU carries a length of its own, so the vtbl needs no TLS record header
 *  and no wire but @ref duct_wire_create_sealed. A wire built from it carries
 *  one @ref duct_seal_role_t, and an initiator emits message 1 without waiting
 *  for inbound bytes. Sets @c fl_seal_dgram_ok: every PDU carries its own
 *  sequence number and a replay window, so a datagram listener admits it.
 */
const duct_seal_engine_vtbl_t *duct_noise_vtbl(void);

/** @brief Noise engine vtbl for a datagram wire.
 *
 *  It is @ref duct_noise_vtbl without the length prefix and with a shorter
 *  sequence number. A datagram is one PDU and the record header already delimits
 *  it, so every PDU leads with the low 4 bytes of the 64-bit counter its nonce
 *  is built from. The receiver rebuilds the counter as the one nearest the
 *  highest it has accepted that has those bytes; a datagram more than 2^31
 *  counters from that one decrypts under a nonce the sender never used and is
 *  dropped.
 *
 *  @c pdu_hdr_size is 0, @c pdu_len unset and @c pdu_overhead 4 bytes less than
 *  @ref duct_noise_vtbl's. A @c seal_framing_datagram wire admits it and a
 *  stream wire refuses it. Both ends of a conn use this variant or neither: a
 *  mixed pair refuses each other's PDUs.
 */
const duct_seal_engine_vtbl_t *duct_noise_vtbl_dgram(void);

/** @brief Copy the built-in @p framing variant (@ref duct_noise_vtbl or @ref duct_noise_vtbl_dgram)
 *  into @p out with @p hs_budget as @c engine_hs_budget (0 keeps the default). No-op on @c nullptr @p out
 *  or invalid @p framing.
 */
void duct_noise_vtbl_make(duct_seal_engine_vtbl_t *out, duct_seal_framing_t framing, size_t hs_budget);

/** @brief Build a suite-tuned Noise vtbl with @p hello_max headroom folded into
 *  the auto-computed @c engine_hs_budget (when @p hs_budget is 0). */
[[nodiscard]] bool
duct_noise_vtbl_for_suite(duct_seal_engine_vtbl_t *out, const duct_noise_suite_t *suite,
                          duct_seal_framing_t framing, size_t hs_budget, size_t hello_max);

/** @brief Build a Noise vtbl tuned for @p cfg, folding @c cfg->suite and @c cfg->hello_len
 *  (or @p hello_max when larger) into the auto-computed @c engine_hs_budget. */
[[nodiscard]] bool
duct_noise_vtbl_for_cfg(duct_seal_engine_vtbl_t *out, const duct_noise_cfg_t *cfg,
                        duct_seal_framing_t framing, size_t hs_budget, size_t hello_max);

/** @name Standalone handshake & transport state machine
 *  Direct step-by-step Noise execution for integrators and tests driving framing
 *  outside @ref duct_wire_create_sealed.
 *  @{
 */
static constexpr size_t duct_noise_hs_pad_max = 128u;

/** @brief Responder/initiator admission and dynamic PSK lookup hooks for @ref duct_noise_hs_read_step. */
typedef struct duct_noise_read_policy {
    void *ctx;
    bool (*admit_hello)(void *ctx, duct_view_cu8 payload);
    bool (*admit_peer)(void *ctx, uint8_t slot_mask, duct_view_cu8 peer_pub);
    bool (*psk_for)(void *ctx, uint8_t psk_slot, duct_view_cu8 peer_id, duct_view_u8 out_psk);
} duct_noise_read_policy_t;

duct_zero_regs duct_noise_hs_t *
duct_noise_hs_create(const duct_noise_suite_t *suite, duct_seal_framing_t framing,
                     size_t n_statics, const duct_noise_static_slot_t *statics,
                     size_t n_psks, const duct_view_cu8 *psks,
                     duct_view_cu8 mask_key, bool is_initiator, duct_view_cu8 prologue);

duct_zero_regs duct_noise_hs_t *
duct_noise_hs_create_resolved(const duct_noise_resolved_t *resolved,
                              size_t n_statics, const duct_noise_static_slot_t *statics,
                              size_t n_psks, const duct_view_cu8 *psks,
                              duct_view_cu8 mask_key, bool is_initiator, duct_view_cu8 prologue);

void duct_noise_hs_destroy(duct_noise_hs_t *hs);

duct_nonnull(1) void
duct_noise_hs_set_psk(duct_noise_hs_t *hs, uint8_t slot, duct_view_cu8 psk);

duct_nonnull(1) duct_view_cu8 duct_noise_hs_hash(const duct_noise_hs_t *hs);
duct_nonnull(1) unsigned      duct_noise_hs_step(const duct_noise_hs_t *hs);
duct_nonnull(1) bool          duct_noise_hs_is_initiator(const duct_noise_hs_t *hs);

duct_nonnull(1) bool
duct_noise_hs_write_step_with_policy(duct_noise_hs_t *hs, duct_view_cu8 payload,
                                     const duct_noise_read_policy_t *policy,
                                     duct_view_u8 out, size_t *out_len);

duct_nonnull(1) bool
duct_noise_hs_write_step(duct_noise_hs_t *hs, duct_view_cu8 payload,
                         duct_view_u8 out, size_t *out_len);

duct_nonnull(1) bool
duct_noise_hs_read_step(duct_noise_hs_t *hs, duct_view_cu8 msg,
                        const duct_noise_read_policy_t *policy,
                        duct_view_u8 out_remote_static, size_t *out_remote_len,
                        duct_view_u8 out_payload, size_t *out_payload_len);

duct_nonnull(1, 3) bool
duct_noise_hs_split_for_codec(duct_noise_hs_t *hs, const duct_noise_tp_codec_t *tp_codec,
                              duct_noise_transport_t **out);

duct_nonnull(1, 2) bool
duct_noise_hs_split(duct_noise_hs_t *hs, duct_noise_transport_t **out);

duct_nonnull(1) bool
duct_noise_hs_exporter(const duct_noise_hs_t *hs, duct_view_u8 out);

duct_nonnull(3) bool
duct_noise_derive(const duct_crypto_hash_t *hash, duct_view_cu8 key,
                  const char *label, duct_view_u8 out);

void duct_noise_transport_destroy(duct_noise_transport_t *t);

duct_nonnull(1) size_t
duct_noise_transport_seal_size(const duct_noise_transport_t *t, size_t pt_len);

duct_nonnull(1) size_t
duct_noise_transport_seal(duct_noise_transport_t *t, const duct_view_u8 *spans, size_t n,
                          duct_view_u8 out);

duct_nonnull(1) bool
duct_noise_transport_unseal(duct_noise_transport_t *t, duct_view_cu8 sealed,
                            duct_view_u8 out, size_t *out_len);

duct_nonnull(1) bool
duct_noise_transport_unseal_ex(duct_noise_transport_t *t, duct_view_cu8 sealed,
                               duct_view_u8 out, size_t *out_len, bool *out_stale);
/** @} */

#ifdef __cplusplus
}
#endif

#endif
