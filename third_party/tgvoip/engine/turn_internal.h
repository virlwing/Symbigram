#ifndef TGVOIP_TURN_INTERNAL_H
#define TGVOIP_TURN_INTERNAL_H
#include "call_media.h"
int turn_poll(call_media *m, hal_u32 now);
int turn_send(void *ctx, const hal_addr *peer, const void *data, hal_size len);
int turn_receive(call_media *m, hal_addr *from, hal_u8 *buf, hal_size *len);
void turn_close(call_media *m);
#endif
