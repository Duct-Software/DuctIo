/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Duct Software, author: Constantin Papizh */

/** @file duct_estats.c
 *  @brief Windows read of a TCP connection's unsent bytes.
 */

#include "duct_xport.h"

#include <iphlpapi.h>

uint64_t duct_xget_tx_unsent(SOCKET fd)
{
    struct sockaddr_storage local, remote;
    if (getsockname(fd, (struct sockaddr *)&local, &(int){ sizeof local }) != 0
        || getpeername(fd, (struct sockaddr *)&remote, &(int){ sizeof remote }) != 0
        || local.ss_family != remote.ss_family)
        return duct_tx_unsent_unread;
    switch (local.ss_family) {
    case AF_INET:
        TCP_ESTATS_SEND_BUFF_RW_v0 rw = {};
        TCP_ESTATS_SEND_BUFF_ROD_v0 rod = {};
        auto l = (const struct sockaddr_in *)&local;
        auto r = (const struct sockaddr_in *)&remote;
        MIB_TCPROW row = { .dwState = MIB_TCP_STATE_ESTAB,
                           .dwLocalAddr = l->sin_addr.s_addr, .dwLocalPort = l->sin_port,
                           .dwRemoteAddr = r->sin_addr.s_addr, .dwRemotePort = r->sin_port };
        ULONG rc = GetPerTcpConnectionEStats(&row, TcpConnectionEstatsSendBuff, (PUCHAR)&rw, 0,
                                       sizeof rw, nullptr, 0, 0, (PUCHAR)&rod, 0, sizeof rod);
        if (rc != NO_ERROR)
            break;
        if (!rw.EnableCollection) {
            rw.EnableCollection = TRUE;
            duct_discard SetPerTcpConnectionEStats(&row, TcpConnectionEstatsSendBuff, (PUCHAR)&rw,
                                                   0, sizeof rw, 0);
            break;
        }
        return rod.CurAppWQueue;
    case AF_INET6:
        auto l6 = (const struct sockaddr_in6 *)&local;
        auto r6 = (const struct sockaddr_in6 *)&remote;
        MIB_TCP6ROW row6 = { .State = MIB_TCP_STATE_ESTAB,
                           .LocalAddr = l6->sin6_addr, .dwLocalScopeId = l6->sin6_scope_id,
                           .dwLocalPort = l6->sin6_port,
                           .RemoteAddr = r6->sin6_addr, .dwRemoteScopeId = r6->sin6_scope_id,
                           .dwRemotePort = r6->sin6_port };
        rc = GetPerTcp6ConnectionEStats(&row6, TcpConnectionEstatsSendBuff, (PUCHAR)&rw, 0,
                                        sizeof rw, nullptr, 0, 0, (PUCHAR)&rod, 0, sizeof rod);
        if (rc == NO_ERROR) {
            if (!rw.EnableCollection) {
                rw.EnableCollection = TRUE;
                duct_discard SetPerTcp6ConnectionEStats(&row6, TcpConnectionEstatsSendBuff, (PUCHAR)&rw,
                                                    0, sizeof rw, 0);
                break;
            }
            return rod.CurAppWQueue;
        }
    default:
        break;
    }
    return duct_tx_unsent_unread;
}
