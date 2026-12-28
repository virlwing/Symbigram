/*
 * Stateful tgcalls V2 control channel. Strict C89, no allocation.
 */
#include "call_control.h"

#include <string.h>

static hal_u32 be32(const hal_u8 *p)
{
    return ((hal_u32)p[0] << 24) | ((hal_u32)p[1] << 16)
         | ((hal_u32)p[2] << 8) | (hal_u32)p[3];
}

static int seen_contains(const call_control *c, hal_u32 value)
{
    hal_size i;

    for (i = 0; i < c->seen_count; i++) {
        if (c->seen[i] == value) return 1;
    }
    return 0;
}

static void seen_insert(call_control *c, hal_u32 value)
{
    if (c->seen_count < CALL_CONTROL_SEEN_LIMIT) {
        c->seen[c->seen_count++] = value;
        if (c->seen_count == CALL_CONTROL_SEEN_LIMIT) c->seen_next = 0u;
    } else {
        c->seen[c->seen_next] = value;
        c->seen_next = (c->seen_next + 1u) % CALL_CONTROL_SEEN_LIMIT;
    }
}

void call_control_reset(call_control *c)
{
    if (c != NULL) memset(c, 0, sizeof(*c));
}

void call_control_init(call_control *c, const hal_u8 key[CALL_KEY_SIZE],
                       hal_bool local_is_caller)
{
    if (c == NULL) return;
    memset(c, 0, sizeof(*c));
    if (key == NULL) return;
    memcpy(c->key, key, CALL_KEY_SIZE);
    c->is_caller = local_is_caller ? 1 : 0;
    c->ready = 1;
}

hal_size call_control_pending_acks(const call_control *c)
{
    return c == NULL ? 0u : c->ack_count;
}

hal_u32 call_control_out_sequence(const call_control *c)
{
    return c == NULL ? 0u : c->out_seq;
}

int call_control_send_message(call_control *c, const void *payload,
                              hal_size payload_len, void *packet_out,
                              hal_size packet_cap, hal_size *packet_len)
{
    hal_u8 body[CALL_CONTROL_MAX_PAYLOAD + 16u];
    hal_u32 seq;
    hal_size body_len;
    int rc;

    if (packet_len != NULL) *packet_len = 0u;
    if (c == NULL || !c->ready || payload == NULL || payload_len == 0u
        || payload_len > CALL_CONTROL_MAX_PAYLOAD || packet_out == NULL)
        return HAL_ERR_INVAL;

    seq = (c->out_seq + 1u) & CALL_SIG_COUNTER_MASK;
    rc = call_sig_build_message_body(seq | CALL_SIG_REQUIRES_ACK_BIT, payload,
                                     payload_len, body, sizeof(body), &body_len);
    if (rc != HAL_OK) return rc;
    rc = call_sig_encrypt_packet(c->key, c->is_caller ? HAL_TRUE : HAL_FALSE,
                                body, body_len, (hal_u8 *)packet_out, packet_cap,
                                packet_len);
    if (rc != HAL_OK) return rc;
    c->out_seq = seq;
    return HAL_OK;
}

int call_control_send_acks(call_control *c, void *packet_out, hal_size packet_cap,
                           hal_size *packet_len)
{
    hal_u8 body[5u + 5u * CALL_CONTROL_MAX_PENDING_ACKS];
    hal_u32 seq;
    hal_size body_len;
    int rc;

    if (packet_len != NULL) *packet_len = 0u;
    if (c == NULL || !c->ready) return HAL_ERR_INVAL;
    if (c->ack_count == 0u) return HAL_OK;
    if (packet_out == NULL) return HAL_ERR_INVAL;
    seq = (c->out_seq + 1u) & CALL_SIG_COUNTER_MASK;
    rc = call_sig_build_acks_body(seq, c->to_ack, c->ack_count,
                                  body, sizeof(body), &body_len);
    if (rc != HAL_OK) return rc;
    rc = call_sig_encrypt_packet(c->key, c->is_caller ? HAL_TRUE : HAL_FALSE,
                                body, body_len, (hal_u8 *)packet_out, packet_cap,
                                packet_len);
    if (rc != HAL_OK) return rc;
    c->out_seq = seq;
    c->ack_count = 0u;
    return HAL_OK;
}

int call_control_send_ack_list(call_control *c, const hal_u32 *ack_seqs,
                               hal_size ack_count, void *packet_out,
                               hal_size packet_cap, hal_size *packet_len)
{
    hal_u8 body[5u + 5u * CALL_CONTROL_MAX_PENDING_ACKS];
    hal_u32 seq;
    hal_size body_len;
    int rc;

    if (packet_len != NULL) *packet_len = 0u;
    if (c == NULL || !c->ready || ack_seqs == NULL || ack_count == 0u
        || ack_count > CALL_CONTROL_MAX_PENDING_ACKS || packet_out == NULL)
        return HAL_ERR_INVAL;
    seq = (c->out_seq + 1u) & CALL_SIG_COUNTER_MASK;
    rc = call_sig_build_acks_body(seq, ack_seqs, ack_count, body, sizeof(body), &body_len);
    if (rc != HAL_OK) return rc;
    rc = call_sig_encrypt_packet(c->key, c->is_caller ? HAL_TRUE : HAL_FALSE,
                                body, body_len, (hal_u8 *)packet_out, packet_cap,
                                packet_len);
    if (rc != HAL_OK) return rc;
    c->out_seq = seq;
    return HAL_OK;
}

int call_control_drain_acks(call_control *c, hal_u32 *out, hal_size cap,
                            hal_size *count)
{
    if (count != NULL) *count = 0u;
    if (c == NULL || out == NULL || count == NULL) return HAL_ERR_INVAL;
    if (cap < c->ack_count) return HAL_ERR_NOMEM;
    if (c->ack_count != 0u) memcpy(out, c->to_ack, c->ack_count * sizeof(hal_u32));
    *count = c->ack_count;
    c->ack_count = 0u;
    return HAL_OK;
}

int call_control_receive(call_control *c, const void *packet, hal_size packet_len,
                         call_control_message_fn cb, void *user,
                         int *message_count)
{
    hal_u8 body[CALL_CONTROL_MAX_PACKET];
    call_control_record records[CALL_CONTROL_MAX_RECORDS];
    hal_u32 new_acks[CALL_CONTROL_MAX_RECORDS];
    hal_size body_len;
    hal_size pos;
    hal_size i;
    hal_size rec_count;
    hal_size new_ack_count;
    hal_u32 seq;
    hal_u32 first_counter;
    int single;
    int rc;

    if (message_count != NULL) *message_count = 0;
    if (c == NULL || !c->ready || packet == NULL || packet_len < 21u
        || packet_len > CALL_CONTROL_MAX_PACKET)
        return HAL_ERR_INVAL;

    rc = call_sig_decrypt_packet(c->key, c->is_caller ? HAL_TRUE : HAL_FALSE,
                                 (const hal_u8 *)packet, packet_len,
                                 body, sizeof(body), &body_len);
    if (rc != HAL_OK) return HAL_ERR_INVAL;
    if (body_len < 5u) return HAL_ERR_INVAL;

    rec_count = 0u;
    new_ack_count = 0u;
    pos = 4u;
    seq = be32(body);
    single = (seq & CALL_SIG_SINGLE_MESSAGE_BIT) != 0u ? 1 : 0;

    for (;;) {
        hal_u8 tag;

        if (pos >= body_len) return HAL_ERR_INVAL;
        tag = body[pos++];
        if (tag == CALL_SIG_TAG_CUSTOM) {
            hal_u32 payload_len;
            hal_size remaining;

            if (pos + 4u > body_len) return HAL_ERR_INVAL;
            payload_len = be32(body + pos);
            pos += 4u;
            remaining = body_len - pos;
            if ((hal_size)payload_len > remaining) return HAL_ERR_INVAL;
            if (rec_count >= CALL_CONTROL_MAX_RECORDS) return HAL_ERR_INVAL;
            records[rec_count].payload = body + pos;
            records[rec_count].len = (hal_size)payload_len;
            rec_count++;
            if ((seq & CALL_SIG_REQUIRES_ACK_BIT) != 0u) {
                if (new_ack_count >= CALL_CONTROL_MAX_RECORDS) return HAL_ERR_INVAL;
                new_acks[new_ack_count++] = seq;
            }
            pos += (hal_size)payload_len;
        } else if (tag == CALL_SIG_TAG_ACK || tag == CALL_SIG_TAG_EMPTY) {
            /* Empty and ack records carry no application payload. */
        } else {
            return HAL_ERR_INVAL;
        }

        if (pos >= body_len) break;
        if (single) return HAL_ERR_INVAL;
        if (pos + 4u > body_len) return HAL_ERR_INVAL;
        seq = be32(body + pos);
        pos += 4u;
    }

    if (c->ack_count + new_ack_count > CALL_CONTROL_MAX_PENDING_ACKS)
        return HAL_ERR_NOMEM;

    first_counter = be32(body) & CALL_SIG_COUNTER_MASK;
    if (seen_contains(c, first_counter)) return CALL_CONTROL_ERR_REPLAY;

    seen_insert(c, first_counter);
    for (i = 0u; i < new_ack_count; i++) c->to_ack[c->ack_count++] = new_acks[i];
    for (i = 0u; i < rec_count; i++) {
        if (cb != NULL) cb(user, records[i].payload, records[i].len);
    }
    if (message_count != NULL) *message_count = (int)rec_count;
    return HAL_OK;
}
