/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

/* AI-generated test code. */

#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "duct.h"
#include "duct_wire.h"
#include "duct_conn_block.h"

#include <stdio.h>

static_assert(duct_udp4_payload_max == 65507u,
              "the rx floor's atom moved off the option-less IPv4 datagram");
static_assert(duct_conn_rx_floor == 131022u,
              "the rx floor moved off twice the worst datagram plus its record header");
static_assert(duct_frame_ceiling == duct_ipv4_len_max,
              "the default ceiling left the packet wire's law");
static_assert(duct_inter_lane_cap == duct_conn_rx_olb_cap + kbytes(16u),
              "the default lane left its derived identity of rx knob plus slack");
static_assert(duct_inter_lane_floor <= duct_inter_lane_cap,
              "the lane floor exceeded the derived lane");

static void s_destroy_quietly(duct_wire_t *w)
{
    if (w && w->destroy)
        w->destroy(w);
}

int main(void)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);

    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    if (!io) {
        fprintf(stderr, "cap_range: io create failed\n");
        return 1;
    }

    const char *err = nullptr;
    auto ceiling = duct_frame_ceiling;

    if (duct_wire_create_length_prefix(ceiling + 1u))
        err = "length-prefix accepted a frame above the ceiling";
    if (!err) {
        auto w = duct_wire_create_length_prefix(ceiling);
        if (!w)
            err = "length-prefix refused the ceiling itself";
        s_destroy_quietly(w);
    }
    if (!err) {
        auto w = duct_wire_create_length_prefix(0u);
        if (!w || w->max_frame != ceiling)
            err = "length-prefix's default frame did not clamp to the ceiling";
        s_destroy_quietly(w);
    }

    if (!err && duct_wire_create_dgram_batch(ceiling + 1u, false))
        err = "dgram-batch accepted a datagram above the ceiling";
    if (!err) {
        auto w = duct_wire_create_dgram_batch(0u, false);
        if (!w || w->max_frame != duct_udp4_payload_max)
            err = "dgram-batch's default datagram did not clamp to the udp payload bound";
        s_destroy_quietly(w);
    }

    if (!err && duct_wire_create_mux(ceiling + 1u))
        err = "mux accepted a frame above the ceiling";
    if (!err) {
        auto w = duct_wire_create_mux(ceiling);
        if (!w)
            err = "mux refused the ceiling itself";
        s_destroy_quietly(w);
    }

    if (!err && duct_wire_create_mux_dgram(ceiling + 1u))
        err = "mux-dgram accepted a datagram above the ceiling";
    if (!err) {
        auto w = duct_wire_create_mux_dgram(0u);
        if (!w)
            err = "mux-dgram refused its default datagram bound";
        s_destroy_quietly(w);
    }

    if (!err) {
        auto w = duct_wire_packet();
        if (!w || w->max_frame != duct_ipv4_len_max)
            err = "the packet wire did not carry the default ceiling's clamp";
    }

    duct_engine_destroy(io);

    if (err) {
        fprintf(stderr, "cap_range: %s\n", err);
        return 1;
    }
    printf("cap_range: OK (the knobs' range is the law: the ceiling refuses "
           "wires above it and clamps every default to itself)\n");
    return 0;
}
