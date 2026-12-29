/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef TGVOIP_REFLECTOR_H
#define TGVOIP_REFLECTOR_H
#include "ice_agent.h"
#define CALL_MAX_REFLECTORS 4
#define REFLECTOR_ROUTE_BASE 3

typedef struct reflector_port {
    ice_agent ice;
    hal_addr server;
    hal_u8 tag[16], remote[4];
    hal_u32 next, check_at;
    unsigned int id, attempts;
    unsigned int hello_sent, incoming, hello_replies, framed_packets, checks_sent;
    int ready, advertised, failed, have_peer;
} reflector_port;

struct call_media;
int reflector_candidate(reflector_port *r, const char *sdp);
int reflector_poll(struct call_media *m, hal_u32 now);
int reflector_send(void *ctx, const hal_addr *to, const void *data, hal_size n);
int reflector_receive(struct call_media *m, const hal_addr *from,
                      hal_u8 *data, hal_size *n);
#endif
