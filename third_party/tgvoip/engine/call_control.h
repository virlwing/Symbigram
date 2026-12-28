/*
 * Stateful tgcalls V2 encrypted control channel.
 *
 * Combines call_crypto's EncryptedConnection packet layer with the sequence,
 * replay and acknowledgement rules used by gotd/tgcalls.  The JSON bodies are
 * opaque here; call_signal_parse handles them.  This module is strict C89 and
 * uses no heap.
 *
 * The host drains pending acknowledgements with call_control_send_acks().
 * Outgoing messages are sent with call_control_send_message(); they require an
 * ack.  Incoming messages that require an ack are queued until that call.
 */

#ifndef TGVOIP_CALL_CONTROL_H
#define TGVOIP_CALL_CONTROL_H

#include "call_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CALL_CONTROL_MAX_PACKET      4096u
#define CALL_CONTROL_MAX_PAYLOAD     2048u
#define CALL_CONTROL_MAX_PENDING_ACKS 64u
#define CALL_CONTROL_MAX_RECORDS     16u
#define CALL_CONTROL_SEEN_LIMIT      128u

/* A packet that was authentic but whose counter was already accepted. */
#define CALL_CONTROL_ERR_REPLAY     (-20)

typedef void (*call_control_message_fn)(void *user, const hal_u8 *payload,
                                        hal_size payload_len);

typedef struct call_control_record {
    const hal_u8 *payload;
    hal_size len;
} call_control_record;

typedef struct call_control {
    hal_u8 key[CALL_KEY_SIZE];
    int ready;
    int is_caller;
    hal_u32 out_seq;
    hal_u32 seen[CALL_CONTROL_SEEN_LIMIT];
    hal_size seen_count;
    hal_size seen_next;
    hal_u32 to_ack[CALL_CONTROL_MAX_PENDING_ACKS];
    hal_size ack_count;
} call_control;

void call_control_reset(call_control *c);
void call_control_init(call_control *c, const hal_u8 key[CALL_KEY_SIZE],
                       hal_bool local_is_caller);

/*
 * Seal one JSON payload with a fresh sequence and the requires-ack flag.
 * The output buffer includes the 16-byte msg_key.  Sequence state advances
 * only on success.
 */
int call_control_send_message(call_control *c, const void *payload,
                              hal_size payload_len, void *packet_out,
                              hal_size packet_cap, hal_size *packet_len);

/*
 * Seal one acknowledgement packet for every queued ack.  If nothing is
 * pending, succeeds with *packet_len = 0 and consumes no sequence number.
 */
int call_control_send_acks(call_control *c, void *packet_out, hal_size packet_cap,
                           hal_size *packet_len);

/* Seal an explicit ack list without consuming the internal "received" queue.
 * This is for hosts that already drain acks themselves; 1..MAX_PENDING_ACKS
 * entries are supported. */
int call_control_send_ack_list(call_control *c, const hal_u32 *ack_seqs,
                               hal_size ack_count, void *packet_out,
                               hal_size packet_cap, hal_size *packet_len);

/* Copy and clear the internal acknowledgement queue.  All entries are drained;
 * HAL_ERR_NOMEM is returned (without changing the queue) when cap is too small. */
int call_control_drain_acks(call_control *c, hal_u32 *out, hal_size cap,
                            hal_size *count);

/*
 * Open one incoming packet.  Payloads are delivered through cb (which may be
 * NULL); cb must not call back into this channel.  A malformed, forged or
 * wrongly-keyed packet returns HAL_ERR_INVAL, a duplicate returns
 * CALL_CONTROL_ERR_REPLAY, and an ack-queue overflow returns HAL_ERR_NOMEM.
 * On any error no messages are delivered, no acks are queued and replay state
 * is unchanged.
 */
int call_control_receive(call_control *c, const void *packet, hal_size packet_len,
                         call_control_message_fn cb, void *user,
                         int *message_count);

hal_size call_control_pending_acks(const call_control *c);
hal_u32 call_control_out_sequence(const call_control *c);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_CALL_CONTROL_H */
