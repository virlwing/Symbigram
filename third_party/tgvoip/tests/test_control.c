/*
 * Stateful tgcalls V2 control-channel tests.
 *
 * The first part replays the three gotd packets in tests/vectors/golden.txt:
 * caller message, its ack packet, and the callee's first message.  The rest
 * covers chaining, replay, malformed/forged packets and the JSON bridge.
 */
#include "call_control.h"
#include "call_signaling.h"

#include <stdio.h>
#include <string.h>

static int checks_run;
static int checks_failed;

static void check(int ok, const char *message, int line)
{
    checks_run++;
    if (!ok) {
        checks_failed++;
        fprintf(stderr, "FAIL (line %d): %s\n", line, message);
    }
}

#define CHECK(cond, msg) check((cond) ? 1 : 0, (msg), __LINE__)

typedef struct capture {
    int count;
    hal_size lens[4];
    hal_u8 payloads[4][2048];
} capture;

static void on_message(void *user, const hal_u8 *payload, hal_size len)
{
    capture *c = (capture *)user;

    if (c->count < 4 && len <= sizeof(c->payloads[0])) {
        memcpy(c->payloads[c->count], payload, len);
        c->lens[c->count] = len;
    }
    c->count++;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *hex, hal_u8 *out, hal_size cap)
{
    hal_size n = 0u;
    int hi;
    int lo;

    while (hex[0] != '\0') {
        if (hex[1] == '\0') return -1;
        hi = hex_value(hex[0]);
        lo = hex_value(hex[1]);
        if (hi < 0 || lo < 0 || n >= cap) return -1;
        out[n++] = (hal_u8)((hi << 4) | lo);
        hex += 2;
    }
    return (int)n;
}

static int load_hex(const char *path, const char *key, hal_u8 *out, hal_size cap)
{
    FILE *f;
    char line[8192];
    size_t klen = strlen(key);
    int result = -1;

    f = fopen(path, "r");
    if (f == NULL) return -1;
    while (fgets(line, sizeof(line), f) != NULL) {
        char *p;
        size_t n;
        if (strncmp(line, key, klen) != 0 || line[klen] != '=') continue;
        p = line + klen + 1;
        n = strlen(p);
        while (n > 0 && (p[n - 1] == '\n' || p[n - 1] == '\r')) p[--n] = '\0';
        result = hex_decode(p, out, cap);
        break;
    }
    fclose(f);
    return result;
}

static int encrypt_body(const hal_u8 key[CALL_KEY_SIZE], hal_bool caller,
                        const hal_u8 *body, hal_size body_len,
                        hal_u8 *packet, hal_size cap, hal_size *packet_len)
{
    return call_sig_encrypt_packet(key, caller, body, body_len, packet, cap, packet_len);
}

int main(int argc, char **argv)
{
    const char *vec = (argc > 1) ? argv[1] : "tests/vectors/golden.txt";
    hal_u8 key[CALL_KEY_SIZE];
    hal_u8 caller_payload[2048];
    hal_u8 expected_caller_packet[2048];
    hal_u8 expected_ack_packet[2048];
    hal_u8 callee_payload[2048];
    hal_u8 expected_callee_packet[2048];
    hal_u8 packet[4096];
    hal_u8 body[4096];
    hal_u8 b1[2048];
    hal_u8 b2[2048];
    hal_u8 ts_b1[2064];
    hal_u8 ts_b2[2064];
    int caller_payload_len;
    int expected_caller_len;
    int expected_ack_len;
    int callee_payload_len;
    int expected_callee_len;
    hal_size packet_len = 0u;
    hal_size body_len = 0u;
    hal_size b1_len = 0u;
    hal_size b2_len = 0u;
    int msg_count;
    capture cap;
    call_control caller;
    call_control callee;
    call_control c1;
    call_control c2;
    call_control c3;
    call_control c4;
    call_control c5;
    call_control c6;
    call_control c7;
    hal_u32 drained[4];
    hal_size drained_count;
    hal_size acklist_len;
    char initial_json[2048];
    hal_size initial_len;
    call_signal_message sig;
    hal_u32 seq_before;
    hal_size i;

    caller_payload_len = load_hex(vec, "sig.caller.payload", caller_payload, sizeof(caller_payload));
    expected_caller_len = load_hex(vec, "sig.caller.packet", expected_caller_packet, sizeof(expected_caller_packet));
    expected_ack_len = load_hex(vec, "sig.ack.packet", expected_ack_packet, sizeof(expected_ack_packet));
    callee_payload_len = load_hex(vec, "sig.callee.payload", callee_payload, sizeof(callee_payload));
    expected_callee_len = load_hex(vec, "sig.callee.packet", expected_callee_packet, sizeof(expected_callee_packet));
    CHECK(load_hex(vec, "sig.key", key, sizeof(key)) == (int)CALL_KEY_SIZE, "golden key");
    CHECK(caller_payload_len > 0 && expected_caller_len > 0 && expected_ack_len > 0,
          "golden caller vectors");
    CHECK(callee_payload_len > 0 && expected_callee_len > 0, "golden callee vectors");

    /* Exact sequence/ack behaviour against the gotd fixtures. */
    call_control_init(&caller, key, HAL_TRUE);
    call_control_init(&callee, key, HAL_FALSE);
    cap.count = 0;
    CHECK(call_control_send_message(&caller, caller_payload, (hal_size)caller_payload_len,
                                    packet, sizeof(packet), &packet_len) == HAL_OK,
          "caller sends first message");
    CHECK((int)packet_len == expected_caller_len
          && memcmp(packet, expected_caller_packet, packet_len) == 0,
          "caller packet matches gotd");
    CHECK(call_control_out_sequence(&caller) == 1u, "caller sequence is 1");
    CHECK(call_control_receive(&callee, packet, packet_len, on_message, &cap, &msg_count) == HAL_OK,
          "callee opens caller packet");
    CHECK(msg_count == 1 && cap.count == 1 && cap.lens[0] == (hal_size)caller_payload_len
          && memcmp(cap.payloads[0], caller_payload, (hal_size)caller_payload_len) == 0,
          "callee gets caller JSON");
    CHECK(call_control_pending_acks(&callee) == 1u, "one ack queued");
    CHECK(call_control_receive(&callee, packet, packet_len, on_message, &cap, &msg_count)
          == CALL_CONTROL_ERR_REPLAY && msg_count == 0 && cap.count == 1,
          "replayed caller packet rejected");
    CHECK(call_control_pending_acks(&callee) == 1u, "replay did not queue more acks");
    CHECK(call_control_send_acks(&callee, packet, sizeof(packet), &packet_len) == HAL_OK,
          "callee sends ack packet");
    CHECK((int)packet_len == expected_ack_len
          && memcmp(packet, expected_ack_packet, packet_len) == 0,
          "ack packet matches gotd");
    CHECK(call_control_pending_acks(&callee) == 0u, "ack queue drained");
    CHECK(call_control_receive(&caller, packet, packet_len, on_message, &cap, &msg_count) == HAL_OK
          && msg_count == 0, "caller opens ack packet");
    CHECK(call_control_send_message(&callee, callee_payload, (hal_size)callee_payload_len,
                                    packet, sizeof(packet), &packet_len) == HAL_OK,
          "callee sends first message");
    CHECK((int)packet_len == expected_callee_len
          && memcmp(packet, expected_callee_packet, packet_len) == 0,
          "callee packet matches gotd");
    CHECK(call_control_out_sequence(&callee) == 2u, "callee sequence is 2");
    cap.count = 0;
    CHECK(call_control_receive(&caller, packet, packet_len, on_message, &cap, &msg_count) == HAL_OK,
          "caller opens callee packet");
    CHECK(msg_count == 1 && cap.count == 1 && cap.lens[0] == (hal_size)callee_payload_len
          && memcmp(cap.payloads[0], callee_payload, (hal_size)callee_payload_len) == 0,
          "caller gets callee JSON");
    CHECK(call_control_drain_acks(&caller, drained, 4u, &drained_count) == HAL_OK
          && drained_count == 1u && call_control_pending_acks(&caller) == 0u,
          "explicit ack drain");
    CHECK(call_control_send_ack_list(&caller, drained, drained_count, packet,
                                     sizeof(packet), &acklist_len) == HAL_OK,
          "explicit ack list packet");
    CHECK(call_control_receive(&callee, packet, acklist_len, on_message, &cap,
                               &msg_count) == HAL_OK && msg_count == 0,
          "callee opens explicit ack packet");

    /* A packet may carry several chained records. */
    call_control_init(&c3, key, HAL_TRUE);
    call_control_init(&c4, key, HAL_FALSE);
    cap.count = 0;
    CHECK(call_sig_build_message_body(0x40000001u, "one", 3u, b1, sizeof(b1), &b1_len) == HAL_OK
          && call_sig_build_message_body(0x40000002u, "two", 3u, b2, sizeof(b2), &b2_len) == HAL_OK,
          "build chained bodies");
    CHECK(encrypt_body(key, HAL_TRUE, b1, b1_len, ts_b1, sizeof(ts_b1), &body_len) == HAL_OK,
          "encrypt first body");
    CHECK(encrypt_body(key, HAL_TRUE, b2, b2_len, ts_b2, sizeof(ts_b2), &body_len) == HAL_OK,
          "encrypt second body");
    memcpy(body, b1, b1_len);
    memcpy(body + b1_len, b2, b2_len);
    CHECK(encrypt_body(key, HAL_TRUE, body, b1_len + b2_len, packet, sizeof(packet), &packet_len)
          == HAL_OK, "encrypt chained packet");
    CHECK(call_control_receive(&c4, packet, packet_len, on_message, &cap, &msg_count) == HAL_OK
          && msg_count == 2 && cap.count == 2, "chained records delivered");
    CHECK(cap.lens[0] == 3u && memcmp(cap.payloads[0], "one", 3u) == 0
          && cap.lens[1] == 3u && memcmp(cap.payloads[1], "two", 3u) == 0,
          "chained payloads");
    CHECK(call_control_pending_acks(&c4) == 2u, "two chained acks queued");

    /* A message without the requires-ack bit does not queue an ack. */
    call_control_init(&c1, key, HAL_TRUE);
    call_control_init(&c2, key, HAL_FALSE);
    cap.count = 0;
    CHECK(call_sig_build_message_body(0x00000005u, "x", 1u, b1, sizeof(b1), &b1_len) == HAL_OK
          && encrypt_body(key, HAL_TRUE, b1, b1_len, packet, sizeof(packet), &packet_len) == HAL_OK,
          "encrypt non-ack message");
    CHECK(call_control_receive(&c2, packet, packet_len, on_message, &cap, &msg_count) == HAL_OK
          && msg_count == 1 && call_control_pending_acks(&c2) == 0u,
          "non-ack message delivered without ack");

    /* Malformed and forged packets must not deliver or queue anything. */
    memset(body, 0, sizeof(body));
    body[0] = 0x40u; body[1] = 0u; body[2] = 0u; body[3] = 7u;
    body[4] = 0x55u;
    CHECK(encrypt_body(key, HAL_TRUE, body, 5u, packet, sizeof(packet), &packet_len) == HAL_OK
          && call_control_receive(&c2, packet, packet_len, on_message, &cap, &msg_count)
             == HAL_ERR_INVAL && msg_count == 0, "unknown record rejected");

    body[4] = 0x7fu;
    body[5] = 0u; body[6] = 0u; body[7] = 0u; body[8] = 10u;
    body[9] = 'a'; body[10] = 'b';
    CHECK(encrypt_body(key, HAL_TRUE, body, 11u, packet, sizeof(packet), &packet_len) == HAL_OK
          && call_control_receive(&c2, packet, packet_len, on_message, &cap, &msg_count)
             == HAL_ERR_INVAL && msg_count == 0, "truncated custom payload rejected");

    memcpy(ts_b1, expected_caller_packet, packet_len = (hal_size)expected_caller_len);
    ts_b1[packet_len - 1u] ^= 0x01u;
    CHECK(call_control_receive(&callee, ts_b1, packet_len, on_message, &cap, &msg_count)
          == HAL_ERR_INVAL && msg_count == 0, "forged packet rejected");

    /* Single-message bit forbids trailing records. */
    CHECK(call_sig_build_message_body(0x80000001u, "a", 1u, b1, sizeof(b1), &b1_len) == HAL_OK
          && call_sig_build_message_body(0x00000002u, "b", 1u, b2, sizeof(b2), &b2_len) == HAL_OK,
          "build single-flag bodies");
    memcpy(body, b1, b1_len); memcpy(body + b1_len, b2, b2_len);
    CHECK(encrypt_body(key, HAL_TRUE, body, b1_len + b2_len, packet, sizeof(packet), &packet_len)
          == HAL_OK && call_control_receive(&c2, packet, packet_len, on_message, &cap, &msg_count)
          == HAL_ERR_INVAL, "single-message trailing data rejected");

    /* Output failure must not consume a sequence; empty ack send consumes none. */
    call_control_init(&c5, key, HAL_TRUE);
    seq_before = call_control_out_sequence(&c5);
    CHECK(call_control_send_message(&c5, "abc", 3u, body, 4u, &packet_len) != HAL_OK
          && call_control_out_sequence(&c5) == seq_before, "small send buffer leaves sequence");
    CHECK(call_control_send_acks(&c5, packet, sizeof(packet), &packet_len) == HAL_OK
          && packet_len == 0u && call_control_out_sequence(&c5) == seq_before,
          "empty ack send consumes no sequence");
    CHECK(call_control_send_message(&c5, caller_payload, (hal_size)caller_payload_len,
                                    packet, 16u, &packet_len) != HAL_OK
          && call_control_out_sequence(&c5) == seq_before,
          "short packet buffer leaves sequence");

    /* JSON bridge: an InitialSetup sealed by the channel parses at the peer. */
    call_control_init(&c6, key, HAL_TRUE);
    call_control_init(&c7, key, HAL_FALSE);
    CHECK(call_signal_build_initial_setup("ufrag-X", "pwd-X", "sha-256", "actpass",
                                          "AA:BB", HAL_FALSE, initial_json,
                                          sizeof(initial_json), &initial_len) == HAL_OK,
          "build JSON through channel");
    CHECK(call_control_send_message(&c6, initial_json, initial_len, packet, sizeof(packet),
                                    &packet_len) == HAL_OK, "send JSON through channel");
    cap.count = 0;
    CHECK(call_control_receive(&c7, packet, packet_len, on_message, &cap, &msg_count) == HAL_OK
          && msg_count == 1 && cap.lens[0] == initial_len, "receive JSON through channel");
    CHECK(call_signal_parse((const char *)cap.payloads[0], cap.lens[0], &sig) == HAL_OK
          && sig.kind == CALL_SIGNAL_KIND_INITIAL_SETUP
          && strcmp(sig.u.initial.ufrag, "ufrag-X") == 0, "channel payload parses as JSON");

    /* Ensure every byte of a packet > buffer or short packet is handled. */
    CHECK(call_control_receive(&c7, packet, 20u, on_message, &cap, &msg_count) == HAL_ERR_INVAL,
          "short packet rejected");
    for (i = 0u; i < 8u; i++) packet[i] ^= 0xffu;
    CHECK(call_control_receive(&c7, packet, 20u, on_message, &cap, &msg_count) == HAL_ERR_INVAL,
          "short forged packet rejected");

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d control checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d stateful control-channel checks\n", checks_run);
    return 0;
}
