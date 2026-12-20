/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

/** @file resolve_test.c
 *  @brief The rule of @c duct_resolve_names in @c duct_resolve_addrinfo and in a listener's bind:
 *  a number resolves always, a name only where the rule allows it.
 */

#include "duct.h"
#include "duct_relay.h"

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#else
    #include <netdb.h>
#endif

#include <stdio.h>

#if DUCT_HAS_NAME_MODULES
#include <link.h>
#endif

#define CHECK(expr, msg) \
    do { if (!(expr)) { fprintf(stderr, "FAIL: %s\n", msg); return 1; } } while (0)

#if DUCT_HAS_NAME_MODULES
static int s_interpreter_of(struct dl_phdr_info *info, [[maybe_unused]] size_t size, void *found)
{
    for (unsigned i = 0u; i < info->dlpi_phnum; ++i)
        if (info->dlpi_phdr[i].p_type == PT_INTERP)
            *(bool *)found = true;
    return 1;
}

/** @brief Whether the executable carries a program interpreter, as a dynamically linked one does. */
static bool s_dynamic_link(void)
{
    bool found = false;
    dl_iterate_phdr(s_interpreter_of, &found);
    return found;
}
#endif

/** @brief Whether @c duct_resolve_addrinfo resolves @p host. */
static bool s_resolves(const char *host)
{
    struct addrinfo hints = { .ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICSERV },
                    *res = nullptr;
    bool ok = duct_resolve_addrinfo(host, "0", &hints, &res) == 0 && res;
    if (res)
        freeaddrinfo(res);
    return ok;
}

static duct_result_t
s_on_frame([[maybe_unused]] duct_session_t *s, [[maybe_unused]] duct_conn_id_t conn_id,
           [[maybe_unused]] const duct_frame_t *frame, [[maybe_unused]] duct_response_t *out,
           [[maybe_unused]] void *proto_state)
{
    return rc_ok;
}

/** @brief What @c duct_io_listen answers for a stream listener on @p host. */
static duct_result_t s_listen(const char *host)
{
    auto io = duct_engine_launch(&(duct_engine_cfg_t){ .io_threads = 1, .workers = 1 });
    if (!io)
        return rc_no_memory;
    auto wire = duct_wire_create_length_prefix(0u);
    auto proto = wire ? duct_proto_create(&(duct_proto_cfg_t){
        .name = "resolve", .wire = wire, .on_frame = s_on_frame }) : nullptr;
    duct_result_t rc = rc_no_memory;
    if (proto) {
        proto->owned_wire = wire;
        uint16_t port = 0u;
        rc = duct_io_listen(io, host, &port, proto);
    } else if (wire)
        duct_wire_destroy(wire);
    duct_engine_destroy(io);
    duct_proto_destroy(proto);
    return rc;
}

int main(void)
{
    bool names = duct_resolve_names();
#if DUCT_HAS_NAME_MODULES
    CHECK(names == s_dynamic_link(), "the rule does not follow the executable's link");
#endif
    CHECK(s_resolves("127.0.0.1"), "a number does not resolve");
    CHECK(s_resolves("localhost") == names,
          names ? "a name does not resolve" : "a name resolved where the rule refuses names");
    CHECK(s_listen("127.0.0.1") == rc_ok, "a listener on a number is refused");
    CHECK((s_listen("localhost") == rc_ok) == names,
          names ? "a listener on a name is refused"
                : "a listener on a name was taken where the rule refuses names");
    printf("resolve: OK (%s)\n", names ? "names" : "numbers alone");
    return 0;
}
