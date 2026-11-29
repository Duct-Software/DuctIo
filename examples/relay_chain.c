/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software */

#include "duct.h"
#include "duct_forward.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#endif

static duct_result_t
s_echo_on_frame([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_conn_id_t conn_id,
                const duct_frame_t *frame, duct_response_t *out, [[maybe_unused]] void *state)
{
    duct_response_echo(out, frame);
    return rc_ok;
}

static duct_result_t
s_udp_echo_on_frame([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_conn_id_t conn_id,
                    const duct_frame_t *frame, duct_response_t *out, [[maybe_unused]] void *state)
{
    duct_response_same(out, frame->payload, fl_send_copy, frame->flags);
    return rc_ok;
}

static int s_tcp_roundtrip(uint16_t port, const char *msg)
{
    duct_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == duct_sock_bad)
        return -1;
    struct sockaddr_in sin = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
    if (connect(fd, (struct sockaddr *)&sin, sizeof sin) != 0) {
        duct_sock_close(fd);
        return -1;
    }
    uint32_t len = (uint32_t)strlen(msg);
    uint8_t hdr[4] = {
        (uint8_t)(len >> 24u), (uint8_t)(len >> 16u), (uint8_t)(len >> 8u), (uint8_t)len,
    };
    char buf[256] = {};
    bool ok = send(fd, (const char *)hdr, 4, 0) == 4
           && send(fd, msg, (int)len, 0) == (int)len
           && recv(fd, (char *)hdr, 4, 0) == 4
           && recv(fd, buf, (int)len, 0) == (int)len
           && memcmp(buf, msg, len) == 0;
    duct_sock_close(fd);
    return ok ? 0 : -1;
}

static int s_udp_roundtrip(uint16_t port, const char *msg)
{
    duct_sock_t fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == duct_sock_bad)
        return -1;
    struct sockaddr_in sin = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
    if (connect(fd, (struct sockaddr *)&sin, sizeof sin) != 0) {
        duct_sock_close(fd);
        return -1;
    }
    size_t len = strlen(msg);
    char buf[256] = {};
    bool ok = send(fd, msg, (int)len, 0) == (int)len
           && recv(fd, buf, (int)sizeof buf, 0) == (int)len
           && memcmp(buf, msg, len) == 0;
    duct_sock_close(fd);
    return ok ? 0 : -1;
}

static duct_result_t s_listen_dgram(duct_engine_t *e, uint16_t *port, const duct_proto_t *proto)
{
    return duct_listener_bind(e, &(duct_listener_cfg_t){
        .kind = listener_dgram,
        .addr = "127.0.0.1",
        .protos = &proto,
        .n_protos = 1u,
    }, port, nullptr, 0u, nullptr);
}

static void s_require(bool ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "relay_chain: failed: %s\n", what);
        exit(1);
    }
}

int main(void)
{
    setvbuf(stdout, nullptr, _IONBF, 0u);
    auto e = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1u, .workers = 1u });
    s_require(e != nullptr, "duct_engine_launch");

    /* TCP chain: client -> relay1 -> relay2 -> tcp_echo */
    uint16_t echo_tcp_port = 0u, relay2_tcp_port = 0u, relay1_tcp_port = 0u;
    auto echo_tcp = duct_proto_create_tcp("echo-tcp", s_echo_on_frame);
    s_require(echo_tcp != nullptr, "echo_tcp create");
    s_require(duct_io_listen(e, "127.0.0.1", &echo_tcp_port, echo_tcp) == rc_ok, "echo_tcp listen");

    char addr_echo_tcp[64], addr_r2_tcp[64];
    snprintf(addr_echo_tcp, sizeof addr_echo_tcp, "127.0.0.1:%u", (unsigned)echo_tcp_port);
    duct_forward_ep_t ep_r2_tcp = { .addr = addr_echo_tcp, .kind = leg_kind_connect };
    auto r2_tcp = duct_forward_proto_create(&(duct_forward_cfg_t){
        .name = "relay2-tcp", .endpoints = &ep_r2_tcp, .n_endpoints = 1u, .inbound_kind = x_tcp,
    });
    s_require(r2_tcp != nullptr, "r2_tcp create");
    s_require(duct_io_listen(e, "127.0.0.1", &relay2_tcp_port, r2_tcp) == rc_ok, "r2_tcp listen");

    snprintf(addr_r2_tcp, sizeof addr_r2_tcp, "127.0.0.1:%u", (unsigned)relay2_tcp_port);
    duct_forward_ep_t ep_r1_tcp = { .addr = addr_r2_tcp, .kind = leg_kind_connect };
    auto r1_tcp = duct_forward_proto_create(&(duct_forward_cfg_t){
        .name = "relay1-tcp", .endpoints = &ep_r1_tcp, .n_endpoints = 1u, .inbound_kind = x_tcp,
    });
    s_require(r1_tcp != nullptr, "r1_tcp create");
    s_require(duct_io_listen(e, "127.0.0.1", &relay1_tcp_port, r1_tcp) == rc_ok, "r1_tcp listen");
    s_require(s_tcp_roundtrip(relay1_tcp_port, "chain-tcp-hello") == 0, "tcp roundtrip");
    printf("TCP chain OK (port %u -> %u -> %u)\n",
           (unsigned)relay1_tcp_port, (unsigned)relay2_tcp_port, (unsigned)echo_tcp_port);

    /* UDP chain: client -> relay1 -> relay2 -> udp_echo */
    uint16_t echo_udp_port = 0u, relay2_udp_port = 0u, relay1_udp_port = 0u;
    auto echo_udp = duct_proto_create_udp("echo-udp", s_udp_echo_on_frame);
    s_require(echo_udp != nullptr, "echo_udp create");
    s_require(s_listen_dgram(e, &echo_udp_port, echo_udp) == rc_ok, "echo_udp listen");

    char addr_echo_udp[64], addr_r2_udp[64];
    snprintf(addr_echo_udp, sizeof addr_echo_udp, "127.0.0.1:%u", (unsigned)echo_udp_port);
    duct_forward_ep_t ep_r2_udp = { .addr = addr_echo_udp, .kind = leg_kind_connect_dgram };
    auto r2_udp = duct_forward_proto_create(&(duct_forward_cfg_t){
        .name = "relay2-udp", .endpoints = &ep_r2_udp, .n_endpoints = 1u, .inbound_kind = x_udp,
    });
    s_require(r2_udp != nullptr, "r2_udp create");
    s_require(s_listen_dgram(e, &relay2_udp_port, r2_udp) == rc_ok, "r2_udp listen");

    snprintf(addr_r2_udp, sizeof addr_r2_udp, "127.0.0.1:%u", (unsigned)relay2_udp_port);
    duct_forward_ep_t ep_r1_udp = { .addr = addr_r2_udp, .kind = leg_kind_connect_dgram };
    auto r1_udp = duct_forward_proto_create(&(duct_forward_cfg_t){
        .name = "relay1-udp", .endpoints = &ep_r1_udp, .n_endpoints = 1u, .inbound_kind = x_udp,
    });
    s_require(r1_udp != nullptr, "r1_udp create");
    s_require(s_listen_dgram(e, &relay1_udp_port, r1_udp) == rc_ok, "r1_udp listen");

    s_require(s_udp_roundtrip(relay1_udp_port, "chain-udp-hello") == 0, "udp roundtrip");
    printf("UDP chain OK (port %u -> %u -> %u)\n",
           (unsigned)relay1_udp_port, (unsigned)relay2_udp_port, (unsigned)echo_udp_port);

    duct_engine_destroy(e);
    duct_proto_destroy(r1_udp);
    duct_proto_destroy(r2_udp);
    duct_proto_destroy(echo_udp);
    duct_proto_destroy(r1_tcp);
    duct_proto_destroy(r2_tcp);
    duct_proto_destroy(echo_tcp);
    return 0;
}
