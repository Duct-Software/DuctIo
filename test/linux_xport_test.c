/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2026 Duct Software */

/** @file linux_xport_test.c
 *  @brief A packet device's refusal of one frame costs that frame, not the conn.
 *  An epoll descriptor stands in for the device on the read side: it answers
 *  @c EINVAL to @c read() in both forms the tun leg reads with.
 */
#include "duct_xport.h"

#include <sys/epoll.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    static const struct {
        int           err;
        duct_xport_t  xport;
        duct_result_t want;
    } send[] = {
        { EINVAL,    x_raw_packet, rc_drop },
        { EIO,       x_raw_packet, rc_drop },
        { ENOMEM,    x_raw_packet, rc_defer },
        { EMSGSIZE,  x_raw_packet, rc_drop },
        { EBADFD,    x_raw_packet, rc_fatal },
        { EFAULT,    x_raw_packet, rc_fatal },
        { EINVAL,    x_tcp,        rc_fatal },
        { EIO,       x_udp_peer,   rc_fatal },
        { ENOMEM,    x_udp_shared, rc_fatal },
    };
    int pass = 0;
    int epoll_fd = -1;
    unsigned char buf[1500];
    uint8_t hdr[10] = {};

    for (unsigned i = 0u; i < sizeof send / sizeof *send; ++i) {
        duct_result_t got = duct_x_send_err(send[i].err, send[i].xport, 1500u);
        if (got != send[i].want) {
            fprintf(stderr, "linux_xport: send errno %d on transport %u answered %d, not %d\n",
                    send[i].err, (unsigned)send[i].xport, (int)got, (int)send[i].want);
            goto done;
        }
    }
    epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0)
        goto done;
    size_t n = 99u;
    duct_view_u8 dst = { buf, sizeof buf };
    if (duct_xread(epoll_fd, x_raw_packet, dst, &n, nullptr, 0, nullptr) != rc_drop || n != 0u) {
        fprintf(stderr, "linux_xport: the packet the device refused ended the read\n");
        goto done;
    }
    if (duct_xread(epoll_fd, x_raw_packet, dst, &n, &(duct_view_u8){ hdr, sizeof hdr }, 0, nullptr)
        != rc_drop || n != 0u) {
        fprintf(stderr, "linux_xport: the vnet-header read did not step over the refused packet\n");
        goto done;
    }
    if (duct_xread(epoll_fd, x_udp_peer, dst, &n, nullptr, MSG_DONTWAIT, nullptr) != rc_fatal) {
        fprintf(stderr, "linux_xport: a socket transport's EINVAL did not end its conn\n");
        goto done;
    }
    pass = 1;
done:
    if (epoll_fd >= 0)
        close(epoll_fd);
    return pass ? 0 : 1;
}
