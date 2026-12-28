/*
 * C89 harness for tests/vectors/golden.txt.
 *
 * The golden file is produced from gotd/td v0.180.0 by
 * scripts/gen_gotd_vectors.sh. This test is an independent implementation:
 * it feeds the reference bodies through the C89 crypto core and checks every
 * DH public value, shared secret, fingerprint, plaintext body and packet.
 */

#include "hal.h"
#include "hal_sim.h"
#include "engine/call_crypto.h"

#include <stdio.h>
#include <string.h>

#define MAX_HEX_BYTES 2048

typedef struct vectors {
    hal_u8 prime[CALL_KEY_SIZE];
    hal_size prime_len;
    hal_u32 g;
    hal_u32 key_size;

    hal_u8 caller_rng_byte[1];
    hal_size caller_rng_byte_len;
    hal_u8 caller_server_random[CALL_KEY_SIZE];
    hal_size caller_server_random_len;
    hal_u8 caller_public[CALL_KEY_SIZE];
    hal_size caller_public_len;
    hal_u8 callee_rng_byte[1];
    hal_size callee_rng_byte_len;
    hal_u8 callee_server_random[CALL_KEY_SIZE];
    hal_size callee_server_random_len;
    hal_u8 callee_public[CALL_KEY_SIZE];
    hal_size callee_public_len;
    hal_u8 shared_key[CALL_KEY_SIZE];
    hal_size shared_key_len;
    hal_u8 fingerprint[CALL_KEY_FINGERPRINT_SIZE];
    hal_size fingerprint_len;

    hal_u8 sig_key[CALL_KEY_SIZE];
    hal_size sig_key_len;
    hal_u8 caller_payload[MAX_HEX_BYTES];
    hal_size caller_payload_len;
    hal_u32 caller_seq;
    hal_u8 caller_body[MAX_HEX_BYTES];
    hal_size caller_body_len;
    hal_u8 caller_packet[MAX_HEX_BYTES];
    hal_size caller_packet_len;
    hal_u32 ack_seq;
    hal_u8 ack_body[MAX_HEX_BYTES];
    hal_size ack_body_len;
    hal_u8 ack_packet[MAX_HEX_BYTES];
    hal_size ack_packet_len;
    hal_u8 callee_payload[MAX_HEX_BYTES];
    hal_size callee_payload_len;
    hal_u32 callee_seq;
    hal_u8 callee_body[MAX_HEX_BYTES];
    hal_size callee_body_len;
    hal_u8 callee_packet[MAX_HEX_BYTES];
    hal_size callee_packet_len;
} vectors;

static int checks_run;
static int checks_failed;

static void check(int condition, const char *message, int line)
{
    checks_run++;
    if (!condition) {
        checks_failed++;
        fprintf(stderr, "FAIL (line %d): %s\n", line, message);
    }
}

#define CHECK(cond, msg) check((cond) ? 1 : 0, (msg), __LINE__)

static int hex_nibble(int c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int hex_decode(const char *s, hal_u8 *out, hal_size cap, hal_size *outlen)
{
    hal_size n;
    hal_size i;

    n = (hal_size)strlen(s);
    if ((n & 1u) != 0 || n / 2u > cap) {
        return 0;
    }
    for (i = 0; i < n; i += 2) {
        int hi;
        int lo;
        hi = hex_nibble((unsigned char)s[i]);
        lo = hex_nibble((unsigned char)s[i + 1]);
        if (hi < 0 || lo < 0) {
            return 0;
        }
        out[i / 2] = (hal_u8)((hi << 4) | lo);
    }
    *outlen = n / 2u;
    return 1;
}

static int parse_u32(const char *s, hal_u32 *out)
{
    unsigned long v;
    const char *p;

    if (s == NULL || *s == '\0') {
        return 0;
    }
    v = 0;
    for (p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return 0;
        }
        v = v * 10ul + (unsigned long)(*p - '0');
        if (v > 0xfffffffful) {
            return 0;
        }
    }
    *out = (hal_u32)v;
    return 1;
}

#define READ_HEX(field_name, member, capacity, len_member) \
    if (strcmp(key, field_name) == 0) { \
        if (!hex_decode(value, v->member, capacity, &v->len_member)) { \
            fprintf(stderr, "bad hex value for %s\n", field_name); \
            ok = 0; \
        } \
    } else

#define READ_U32(field_name, member) \
    if (strcmp(key, field_name) == 0) { \
        if (!parse_u32(value, &v->member)) { \
            fprintf(stderr, "bad decimal value for %s\n", field_name); \
            ok = 0; \
        } \
    } else

static int read_vectors(const char *path, vectors *v)
{
    FILE *f;
    char line[8192];
    int ok;

    memset(v, 0, sizeof(*v));
    f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "cannot open vectors file: %s\n", path);
        return 0;
    }

    ok = 1;
    while (fgets(line, sizeof(line), f) != NULL) {
        char *eq;
        char *key;
        char *value;
        hal_size n;

        n = (hal_size)strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
            line[--n] = '\0';
        }
        if (line[0] == '#' || line[0] == '\0') {
            continue;
        }
        eq = strchr(line, '=');
        if (eq == NULL) {
            fprintf(stderr, "malformed vectors line: %s\n", line);
            ok = 0;
            continue;
        }
        *eq = '\0';
        key = line;
        value = eq + 1;

        READ_HEX("dh.prime", prime, CALL_KEY_SIZE, prime_len)
        READ_U32("dh.g", g)
        READ_U32("dh.key_size", key_size)
        READ_HEX("dh.caller.rng_byte", caller_rng_byte, 1, caller_rng_byte_len)
        READ_HEX("dh.caller.server_random", caller_server_random,
                 CALL_KEY_SIZE, caller_server_random_len)
        READ_HEX("dh.caller.public", caller_public, CALL_KEY_SIZE,
                 caller_public_len)
        READ_HEX("dh.callee.rng_byte", callee_rng_byte, 1, callee_rng_byte_len)
        READ_HEX("dh.callee.server_random", callee_server_random,
                 CALL_KEY_SIZE, callee_server_random_len)
        READ_HEX("dh.callee.public", callee_public, CALL_KEY_SIZE,
                 callee_public_len)
        READ_HEX("dh.shared_key", shared_key, CALL_KEY_SIZE, shared_key_len)
        READ_HEX("dh.fingerprint", fingerprint, CALL_KEY_FINGERPRINT_SIZE,
                 fingerprint_len)
        READ_HEX("sig.key", sig_key, CALL_KEY_SIZE, sig_key_len)
        READ_HEX("sig.caller.payload", caller_payload, MAX_HEX_BYTES,
                 caller_payload_len)
        READ_U32("sig.caller.seq", caller_seq)
        READ_HEX("sig.caller.body", caller_body, MAX_HEX_BYTES, caller_body_len)
        READ_HEX("sig.caller.packet", caller_packet, MAX_HEX_BYTES,
                 caller_packet_len)
        READ_U32("sig.ack.seq", ack_seq)
        READ_HEX("sig.ack.body", ack_body, MAX_HEX_BYTES, ack_body_len)
        READ_HEX("sig.ack.packet", ack_packet, MAX_HEX_BYTES, ack_packet_len)
        READ_HEX("sig.callee.payload", callee_payload, MAX_HEX_BYTES,
                 callee_payload_len)
        READ_U32("sig.callee.seq", callee_seq)
        READ_HEX("sig.callee.body", callee_body, MAX_HEX_BYTES,
                 callee_body_len)
        READ_HEX("sig.callee.packet", callee_packet, MAX_HEX_BYTES,
                 callee_packet_len)
        {
            fprintf(stderr, "unknown vectors field: %s\n", key);
            ok = 0;
        }
    }
    fclose(f);

    if (v->prime_len != CALL_KEY_SIZE || v->g != 2u ||
        v->key_size != CALL_KEY_SIZE ||
        v->caller_rng_byte_len != 1 || v->caller_server_random_len != CALL_KEY_SIZE ||
        v->caller_public_len != CALL_KEY_SIZE || v->callee_rng_byte_len != 1 ||
        v->callee_server_random_len != CALL_KEY_SIZE ||
        v->callee_public_len != CALL_KEY_SIZE ||
        v->shared_key_len != CALL_KEY_SIZE ||
        v->fingerprint_len != CALL_KEY_FINGERPRINT_SIZE ||
        v->sig_key_len != CALL_KEY_SIZE || v->caller_payload_len == 0 ||
        v->caller_body_len == 0 || v->caller_packet_len == 0 ||
        v->ack_body_len == 0 || v->ack_packet_len == 0 ||
        v->callee_payload_len == 0 || v->callee_body_len == 0 ||
        v->callee_packet_len == 0) {
        fprintf(stderr, "vectors file is missing required fields\n");
        ok = 0;
    }
    return ok;
}

static int bytes_equal(const hal_u8 *a, hal_size alen,
                       const hal_u8 *b, hal_size blen)
{
    if (alen != blen) {
        return 0;
    }
    if (alen == 0) {
        return 1;
    }
    return memcmp(a, b, alen) == 0;
}

static void test_dh(const vectors *v)
{
    call_dh_group group;
    call_dh_secret caller_secret;
    call_dh_secret callee_secret;
    hal_u8 key_from_caller[CALL_KEY_SIZE];
    hal_u8 key_from_callee[CALL_KEY_SIZE];
    hal_u8 fp_from_caller[CALL_KEY_FINGERPRINT_SIZE];
    hal_u8 fp_from_callee[CALL_KEY_FINGERPRINT_SIZE];
    hal_u8 fp_only[CALL_KEY_FINGERPRINT_SIZE];
    hal_u8 bad_peer[CALL_KEY_SIZE];
    hal_u8 bad_key[CALL_KEY_SIZE];
    int rc;
    int i;

    hal_sim_reset();
    hal_sim_random_fill(v->caller_rng_byte[0]);
    group.p = v->prime;
    group.p_len = v->prime_len;
    group.g = v->g;

    rc = call_dh_generate(&group, v->caller_server_random,
                          v->caller_server_random_len, &caller_secret);
    CHECK(rc == HAL_OK, "caller DH generate succeeds");
    CHECK(bytes_equal(caller_secret.pub, CALL_KEY_SIZE,
                      v->caller_public, v->caller_public_len),
          "caller public value matches gotd");

    hal_sim_random_fill(v->callee_rng_byte[0]);
    rc = call_dh_generate(&group, v->callee_server_random,
                          v->callee_server_random_len, &callee_secret);
    CHECK(rc == HAL_OK, "callee DH generate succeeds");
    CHECK(bytes_equal(callee_secret.pub, CALL_KEY_SIZE,
                      v->callee_public, v->callee_public_len),
          "callee public value matches gotd");

    rc = call_dh_compute_key(&group, &caller_secret,
                             v->callee_public, v->callee_public_len,
                             key_from_caller, fp_from_caller);
    CHECK(rc == HAL_OK, "caller compute_key succeeds");
    CHECK(bytes_equal(key_from_caller, CALL_KEY_SIZE,
                      v->shared_key, v->shared_key_len),
          "caller shared key matches gotd");
    CHECK(bytes_equal(fp_from_caller, CALL_KEY_FINGERPRINT_SIZE,
                      v->fingerprint, v->fingerprint_len),
          "caller key fingerprint matches gotd");

    rc = call_dh_compute_key(&group, &callee_secret,
                             v->caller_public, v->caller_public_len,
                             key_from_callee, fp_from_callee);
    CHECK(rc == HAL_OK, "callee compute_key succeeds");
    CHECK(bytes_equal(key_from_caller, CALL_KEY_SIZE,
                      key_from_callee, CALL_KEY_SIZE),
          "both sides derive the same shared key");
    CHECK(bytes_equal(fp_from_caller, CALL_KEY_FINGERPRINT_SIZE,
                      fp_from_callee, CALL_KEY_FINGERPRINT_SIZE),
          "both sides derive the same fingerprint");

    rc = call_key_fingerprint(v->shared_key, fp_only);
    CHECK(rc == HAL_OK && bytes_equal(fp_only, CALL_KEY_FINGERPRINT_SIZE,
                                      v->fingerprint, v->fingerprint_len),
          "standalone fingerprint helper matches gotd");

    memset(bad_peer, 0, sizeof(bad_peer));
    rc = call_dh_compute_key(&group, &caller_secret,
                             bad_peer, CALL_KEY_SIZE, bad_key, NULL);
    CHECK(rc == HAL_ERR_INVAL, "peer public value 0 is rejected");

    memset(bad_peer, 0, sizeof(bad_peer));
    bad_peer[CALL_KEY_SIZE - 1] = 1;
    rc = call_dh_compute_key(&group, &caller_secret,
                             bad_peer, CALL_KEY_SIZE, bad_key, NULL);
    CHECK(rc == HAL_ERR_INVAL, "peer public value 1 is rejected");

    memcpy(bad_peer, v->prime, CALL_KEY_SIZE);
    bad_peer[CALL_KEY_SIZE - 1] = (hal_u8)(bad_peer[CALL_KEY_SIZE - 1] - 1u);
    rc = call_dh_compute_key(&group, &caller_secret,
                             bad_peer, CALL_KEY_SIZE, bad_key, NULL);
    CHECK(rc == HAL_ERR_INVAL, "peer public value p-1 is rejected");

    for (i = 0; i < (int)(CALL_KEY_SIZE / 2); i++) {
        bad_peer[i] = 0xff;
        bad_peer[CALL_KEY_SIZE - 1 - i] = 0xff;
    }
    rc = call_dh_compute_key(&group, &caller_secret,
                             bad_peer, CALL_KEY_SIZE, bad_key, NULL);
    CHECK(rc == HAL_ERR_INVAL, "an out-of-range peer value is rejected");
}

static void test_signaling(const vectors *v)
{
    hal_u8 built_body[MAX_HEX_BYTES];
    hal_u8 built_packet[MAX_HEX_BYTES];
    hal_u8 opened_body[MAX_HEX_BYTES];
    hal_u8 tampered[MAX_HEX_BYTES];
    hal_u8 bad_key[CALL_KEY_SIZE];
    hal_u32 ack_seqs[1];
    hal_size built_len;
    hal_size opened_len;
    int rc;

    hal_sim_reset();
    ack_seqs[0] = v->caller_seq;

    rc = call_sig_build_message_body(v->caller_seq,
                                     v->caller_payload, v->caller_payload_len,
                                     built_body, sizeof(built_body), &built_len);
    CHECK(rc == HAL_OK && bytes_equal(built_body, built_len,
                                      v->caller_body, v->caller_body_len),
          "caller message body matches gotd");

    rc = call_sig_build_acks_body(v->ack_seq, ack_seqs, 1,
                                  built_body, sizeof(built_body), &built_len);
    CHECK(rc == HAL_OK && bytes_equal(built_body, built_len,
                                      v->ack_body, v->ack_body_len),
          "ack body (flags preserved) matches gotd");

    rc = call_sig_build_message_body(v->callee_seq,
                                     v->callee_payload, v->callee_payload_len,
                                     built_body, sizeof(built_body), &built_len);
    CHECK(rc == HAL_OK && bytes_equal(built_body, built_len,
                                      v->callee_body, v->callee_body_len),
          "callee message body matches gotd");

    rc = call_sig_encrypt_packet(v->sig_key, HAL_TRUE,
                                 v->caller_body, v->caller_body_len,
                                 built_packet, sizeof(built_packet), &built_len);
    CHECK(rc == HAL_OK && bytes_equal(built_packet, built_len,
                                      v->caller_packet, v->caller_packet_len),
          "caller packet matches gotd");

    rc = call_sig_encrypt_packet(v->sig_key, HAL_FALSE,
                                 v->ack_body, v->ack_body_len,
                                 built_packet, sizeof(built_packet), &built_len);
    CHECK(rc == HAL_OK && bytes_equal(built_packet, built_len,
                                      v->ack_packet, v->ack_packet_len),
          "ack packet matches gotd");

    rc = call_sig_encrypt_packet(v->sig_key, HAL_FALSE,
                                 v->callee_body, v->callee_body_len,
                                 built_packet, sizeof(built_packet), &built_len);
    CHECK(rc == HAL_OK && bytes_equal(built_packet, built_len,
                                      v->callee_packet, v->callee_packet_len),
          "callee packet matches gotd");

    rc = call_sig_decrypt_packet(v->sig_key, HAL_FALSE,
                                 v->caller_packet, v->caller_packet_len,
                                 opened_body, sizeof(opened_body), &opened_len);
    CHECK(rc == HAL_OK && bytes_equal(opened_body, opened_len,
                                      v->caller_body, v->caller_body_len),
          "callee opens caller packet");

    rc = call_sig_decrypt_packet(v->sig_key, HAL_TRUE,
                                 v->ack_packet, v->ack_packet_len,
                                 opened_body, sizeof(opened_body), &opened_len);
    CHECK(rc == HAL_OK && bytes_equal(opened_body, opened_len,
                                      v->ack_body, v->ack_body_len),
          "caller opens ack packet");

    rc = call_sig_decrypt_packet(v->sig_key, HAL_TRUE,
                                 v->callee_packet, v->callee_packet_len,
                                 opened_body, sizeof(opened_body), &opened_len);
    CHECK(rc == HAL_OK && bytes_equal(opened_body, opened_len,
                                      v->callee_body, v->callee_body_len),
          "caller opens callee packet");

    rc = call_sig_decrypt_packet(v->sig_key, HAL_TRUE,
                                 v->caller_packet, v->caller_packet_len,
                                 opened_body, sizeof(opened_body), &opened_len);
    CHECK(rc == HAL_ERR_INVAL, "wrong direction/offset is rejected");

    memcpy(tampered, v->caller_packet, v->caller_packet_len);
    tampered[v->caller_packet_len - 1] ^= 0x01u;
    rc = call_sig_decrypt_packet(v->sig_key, HAL_FALSE,
                                 tampered, v->caller_packet_len,
                                 opened_body, sizeof(opened_body), &opened_len);
    CHECK(rc == HAL_ERR_INVAL, "tampered packet is rejected");

    rc = call_sig_decrypt_packet(v->sig_key, HAL_FALSE,
                                 v->caller_packet, 20,
                                 opened_body, sizeof(opened_body), &opened_len);
    CHECK(rc == HAL_ERR_INVAL, "short packet is rejected");

    memcpy(bad_key, v->sig_key, CALL_KEY_SIZE);
    /*
     * The V2 AES-CTR KDF only reads key bytes at offsets x+... and 88+x,
     * so flipping byte 0 would leave this packet's key material unchanged.
     * Byte 200 participates for both control-channel directions.
     */
    bad_key[200] ^= 0x01u;
    rc = call_sig_decrypt_packet(bad_key, HAL_FALSE,
                                 v->caller_packet, v->caller_packet_len,
                                 opened_body, sizeof(opened_body), &opened_len);
    CHECK(rc == HAL_ERR_INVAL, "wrong call key is rejected");
}

int main(int argc, char **argv)
{
    vectors v;
    const char *path;

    path = argc > 1 ? argv[1] : "tests/vectors/golden.txt";
    if (!read_vectors(path, &v)) {
        return 1;
    }

    test_dh(&v);
    test_signaling(&v);

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d checks against %s\n", checks_run, path);
    return 0;
}
