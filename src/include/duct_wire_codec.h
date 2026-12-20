/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_wire_codec.h
 *  @brief Per-conn sealed-wire reassembly state.
 *
 *  Holds one sealed connection's decrypted cleartext @c ct_buf
 *  and the tracking cursors, and the join lead state of the datagrams an
 *  initiator's codec seals.
 */

#ifndef DUCT_WIRE_CODEC_H
#define DUCT_WIRE_CODEC_H

#include "duct_hash.h"
#include "duct_seal_engine.h"
#include "duct_wire.h"
#include "duct_types.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct duct_seal_engine duct_seal_engine_t;
struct duct_proto;

/** @brief Where a codec stands on leading its datagrams with a join lead. */
typedef enum duct_lead_state : uint8_t {
    lead_state_none,    /**< The codec's datagrams carry no join lead. */
    lead_state_unkeyed, /**< Led from the first datagram sealed after the engine
                          *  can derive the join key. */
    lead_state_keyed,   /**< Key and name derived: every datagram is led. */
} duct_lead_state_t;

static_assert(sizeof(duct_lead_state_t) == sizeof(uint8_t),
              "duct_lead_state_t width must be 1 byte");

/** @brief Decryption and reassembly state for one sealed connection's
 *  incoming records.
 *
 *  Heap-allocated by a sealed wire's @c create_codec, mutated only by
 *  the worker thread. A parked, multiplexed handler or a parked answer can
 *  hold a live pointer into that cleartext across an async boundary, and
 *  takes a hold on @c ct_buf for as long: the buffer is not compacted while
 *  held, and outlives @c destroy until the last hold is dropped.
 *
 *  Field order is load-bearing: the pointers and cursors the parse and
 *  unseal paths read fill the first cache line exactly.
 */
typedef struct duct_wire_codec {
    /** @brief The inner wire framing unsealed cleartext.
     *
     *  Its own @c on_parse drives @c inner_parser to split @c ct_buf's
     *  cleartext into frames. Nullptr means whole-record dispatch — the
     *  sealed record's cleartext is one frame, no inner wire to drain
     *  through.
     *
     *  Borrowed; must outlive this codec.
     */
    const duct_wire_t *inner;

    duct_wire_parser_t *inner_parser; /**< @c inner's parse state. */

    duct_ptr_t(uint8_t) ct_buf; /**< Cleartext buffer, nullptr on the codec of an
                               *  @c x_udp_shared conn, else a chunk of the cleartext
                               *  slot pool, its capacity @c duct_x_slot_obj_cap's.
                               *  The codec holds the chunk and every pin adds one
                               *  holder. */

    uint32_t ct_ack_off,   /**< Ack cursor: bytes before this offset
                             *  have been acknowledged by the handler and
                             *  are safe to discard on the next
                             *  compaction. */
             ct_parse_off, /**< Parse cursor: @c [ct_ack_off,ct_parse_off)
                             *  has been parsed but may still be held by
                             *  parked handler. Advanced by the consumed
                             *  byte count each time @c inner->on_parse
                             *  extracts a frame. */

             ct_len,       /**< Total decrypted bytes currently in
                             *  @c ct_buf. @c [ct_parse_off,ct_len) is
                             *  still unparsed. */
             task_off;

    duct_seal_engine_t *engine; /**< Seal-engine instance. */

    /** @brief Bytes this conn leads every PDU it sends with, the wire's
     *  @c tx_prefix until the protocol names the conn. Only the first
     *  @c tx_prefix_len go out. */
    uint8_t prefix[duct_seal_prefix_max],
            tx_prefix_len, /**< Live width of @c prefix, copied from the wire
                             *  when this codec is built. */
            rx_prefix_len, /**< Width taken off an incoming PDU before the
                             *  engine sees it, copied from the wire the same
                             *  way. */
            rec_len; /**< Record length ahead of every PDU this conn's wire
                      *  writes on a byte stream, copied from the wire; 0 where
                      *  the transport or the engine frames. */

    /** @brief True once this codec's engine handed its peer identity to the
     *  protocol, which happens at most once per codec.
     *
     *  A wire rebind destroys this codec, so the fresh handshake that
     *  follows authenticates its peer and announces again.
     */
    bool peer_announced;

    /** @brief True once this codec's key set has outlived its lifetime, until
     *  the conn's next PDU either way takes the rekey.
     *
     *  It ends with the codec: a wire rebind's fresh key set starts a new
     *  lifetime, and a flag set under an engine that rekeys never reaches one
     *  that does not.
     */
    bool rekey_due;

    /** @brief Join lead state of the datagrams this codec seals.
     *
     *  A codec of an initiator's @c join_lead wire starts @c lead_state_unkeyed
     *  and turns @c lead_state_keyed at the first datagram sealed after its engine
     *  can derive the key; every other codec stays @c lead_state_none. Read for
     *  every datagram sealed, so it sits with the prefix the lead replaces.
     */
    duct_lead_state_t lead_state;
    bool env_capable;
    bool env_on;

    uint64_t rekey_timer; /**< Handle of this codec's last lifetime timer;
                            *  a fire carrying another belongs to a codec this
                            *  one replaced and marks nothing. */

    struct {
        uint64_t half_at,
                 rx_q_at,
                 floor_at,
                 remote_q_at,
                 remote_q_ns;
        uint32_t mins[2],
                 floor_us,
                 rx_q_us;
        uint8_t  slot;
        bool     have,
                 remote_q_have;
    } owd;

    uint16_t opening_ceiling; /**< Largest opening packet, bytes: the wire's
                                *  @c opening_ceiling, 0 for a wire with none. */

    /** @brief Join lead material of this codec's datagrams.
     *  @c key and @c name hold the engine's derivation once @c lead_state is
     *  @c lead_state_keyed; @c cover_key is the wire's, copied when a codec with a
     *  lead is built.
     */
    struct {
        uint8_t key[duct_siphash_key_size],
                cover_key[duct_siphash_key_size],
                name[2];
    } lead;

    uint32_t engine_park_len; /**< Bytes waiting in the conn block's engine
                                *  park, 0 for an empty park. */
    bool     tx_resume;       /**< True while a @c retry_engine node is queued
                                *  to drain parked bytes or resume @c tx_flush. */

    /** @brief Release this codec's resources.
     *  Frees the seal engine and @c ct_buf — a pin keeps the cleartext
     *  buffer until it is dropped — and wipes the codec's block slot, whose
     *  storage the conn block owns and reuses. The engine park is the block's
     *  own region and needs no release. Callable at any time.
     */
    void (*release)(struct duct_wire_codec *self);
    /* Proto hold keeping owned_wire / engine vtbl alive until codec destruction. */
    const struct duct_proto *proto;
} duct_wire_codec_t;

static_assert(offsetof(duct_wire_codec_t, engine) + sizeof(void *) <= duct_cacheline_size,
              "the pointers and cursors the parse and unseal paths read fill the first"
              " cache line exactly");
static_assert(sizeof(duct_wire_codec_t) <= duct_wire_codec_slot,
              "the conn block's codec slot ceiling holds the codec struct");

/** @brief Derive @p c's lead key at the first datagram after the handshake and
 *  write the lead into @p dgram.
 *  A datagram sealed before the engine can derive the key keeps the prefix it
 *  has. Callers go through @ref duct_wire_codec_lead, which has checked
 *  @c lead_state. */
void duct_wire_codec_lead_write(duct_wire_codec_t *c, size_t len, uint8_t dgram[static len]);

/** @brief Lead datagram @p dgram with @p c's join lead.
 *
 *  @p len counts the whole datagram, its prefix already in place. Called after
 *  the PDU behind the prefix is written, since the MAC covers it. A datagram of a
 *  codec in @c lead_state_none keeps the prefix it has. The first call after the
 *  handshake derives the key.
 */
static inline void duct_wire_codec_lead(duct_wire_codec_t *c, size_t len, uint8_t dgram[static len])
{
    if (c->lead_state != lead_state_none)
        duct_wire_codec_lead_write(c, len, dgram);
}

/** @brief Advance @p pdu past this codec's RX prefix.
 *
 *  The one strip both readers take: the wire's own @c unseal, and the redirect
 *  sizing on the datagram path, which asks the engine how much cleartext a PDU
 *  holds and must not count bytes that are not the engine's.
 *
 *  @return false when @p pdu is too short to carry the prefix, @p pdu left
 *          untouched — what is refused here never reaches the AEAD.
 */
static inline bool duct_wire_codec_rx_strip(const duct_wire_codec_t *c,
                                            duct_view_u8 *pdu)
{
    if (pdu->size < c->rx_prefix_len)
        return false;
    pdu->data = (uint8_t *)pdu->data + c->rx_prefix_len;
    pdu->size -= c->rx_prefix_len;
    return true;
}

static constexpr uint64_t duct_owd_window_ns = 15000000000ull; /**< One OWD minimum half-window. */
static constexpr uint64_t duct_owd_stale_ns  =  1000000000ull; /**< Queue estimates older than this read 0. */
static constexpr uint64_t duct_owd_hold_ns   =  1000000000ull;
static constexpr uint64_t duct_owd_step_ns   =   250000000ull;
static constexpr uint64_t duct_owd_gap_ns    =   200000000ull; /**< A receive pause this long resets the decay. */

/** @brief The 8-byte datagram trailer: the sender's TX stamp in µs (low 32 of
 *  the monotonic clock) and its last receive-queue estimate in µs.
 */
typedef struct duct_dgram_env {
    uint32_t tx_us;
    uint32_t peer_q_us;
} duct_dgram_env_t;

static_assert(sizeof(duct_dgram_env_t) == 8u, "duct_dgram_env_t must be 8 bytes");

/** @brief Drop the OWD estimate: a new path — roam, rekey, peer change — starts fresh. */
duct_nonnull(1) void duct_wire_codec_owd_reset(duct_wire_codec_t *c);
/** @brief Fill @p out for the next datagram: the TX stamp and our latest
 *  receive-queue estimate when younger than @c duct_owd_stale_ns, 0 otherwise.
 */
duct_nonnull(1, 2) void duct_wire_codec_owd_tx(const duct_wire_codec_t *c,
                                               duct_dgram_env_t *out, uint64_t now_ns);
/** @brief Account a received trailer: the two-half-window OWD minimum feeds the
 *  excess-queue estimate — fast rise, 3/4 decay, reset after a pause — and the
 *  peer's reported queue is recorded for @c duct_conn_dgram_remote_q.
 */
duct_nonnull(1, 2) void duct_wire_codec_owd_rx(duct_wire_codec_t *c,
                                               const duct_dgram_env_t *env, uint64_t now_ns);

#ifdef __cplusplus
}
#endif

#endif /* DUCT_WIRE_CODEC_H */
