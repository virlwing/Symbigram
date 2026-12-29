/* SPDX-License-Identifier: GPL-3.0-or-later
 * One IPv4 TURN allocation. The relay has its own ICE transactions.
 */
#ifndef TGVOIP_TURN_UDP_H
#define TGVOIP_TURN_UDP_H
#include "ice_agent.h"

typedef struct turn_udp {
    ice_agent ice;
    hal_addr server;
    char user[128], password[128], realm[128], nonce[256];
    hal_u8 key[16], tx[12], request[1024], wire[2112];
    hal_size size;
    int enabled, authenticated, allocated, advertised, selected, failed;
    unsigned int method, attempts, challenges, pending, permitted;
    hal_u32 retry, refresh, expiry, renew, permission_expiry, started;
    int waiting;
} turn_udp;
#endif
