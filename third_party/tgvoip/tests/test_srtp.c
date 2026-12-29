/*
 * C89 SRTP test using Pion-generated golden packets.
 *
 * The fixture contains six packets with one SSRC: normal traffic, a jump near
 * sequence rollover, 0xffff -> 0x0000, and a packet carrying CSRCs plus an RTP
 * header extension. Expected ciphertext and auth tags come from Pion srtp.
 */

#include "hal.h"
#include "hal_sim.h"
#include "engine/srtp.h"

#include <stdio.h>
#include <string.h>

#define SRTP_MAX_PACKETS 16
#define SRTP_MAX_PACKET_LEN 2048

typedef struct srtp_vectors {
    hal_u8 master_key[VOIP_SRTP_MASTER_KEY_LEN];
    hal_size master_key_len;
    hal_u8 master_salt[VOIP_SRTP_MASTER_SALT_LEN];
    hal_size master_salt_len;
    hal_u32 packet_count;
    hal_u8 plain[SRTP_MAX_PACKETS][SRTP_MAX_PACKET_LEN];
    hal_size plain_len[SRTP_MAX_PACKETS];
    hal_u8 protected[SRTP_MAX_PACKETS][SRTP_MAX_PACKET_LEN];
    hal_size protected_len[SRTP_MAX_PACKETS];
} srtp_vectors;

static union {
    long double align;
    hal_u8 bytes[256 * 1024];
} arena_storage;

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

static int read_vectors(const char *path, srtp_vectors *v)
{
    FILE *f;
    char line[8192];
    int ok;
    int i;

    memset(v, 0, sizeof(*v));
    f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "cannot open SRTP vectors: %s\n", path);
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
            ok = 0;
            continue;
        }
        *eq = '\0';
        key = line;
        value = eq + 1;

        if (strcmp(key, "srtp.profile") == 0) {
            if (strcmp(value, "AES_CM_128_HMAC_SHA1_80") != 0) {
                ok = 0;
            }
        } else if (strcmp(key, "srtp.master_key") == 0) {
            if (!hex_decode(value, v->master_key, VOIP_SRTP_MASTER_KEY_LEN,
                            &v->master_key_len)) {
                ok = 0;
            }
        } else if (strcmp(key, "srtp.master_salt") == 0) {
            if (!hex_decode(value, v->master_salt, VOIP_SRTP_MASTER_SALT_LEN,
                            &v->master_salt_len)) {
                ok = 0;
            }
        } else if (strcmp(key, "srtp.packet_count") == 0) {
            if (!parse_u32(value, &v->packet_count) ||
                v->packet_count > SRTP_MAX_PACKETS) {
                ok = 0;
            }
        } else if (strncmp(key, "srtp.packet.", 12) == 0) {
            int idx;
            char field[32];
            if (sscanf(key, "srtp.packet.%d.%31s", &idx, field) != 2 ||
                idx < 0 || idx >= SRTP_MAX_PACKETS) {
                ok = 0;
            } else if (strcmp(field, "plain") == 0) {
                if (!hex_decode(value, v->plain[idx], SRTP_MAX_PACKET_LEN,
                                &v->plain_len[idx])) {
                    ok = 0;
                }
            } else if (strcmp(field, "protected") == 0) {
                if (!hex_decode(value, v->protected[idx],
                                SRTP_MAX_PACKET_LEN,
                                &v->protected_len[idx])) {
                    ok = 0;
                }
            } else {
                ok = 0;
            }
        } else {
            ok = 0;
        }
    }
    fclose(f);

    if (v->master_key_len != VOIP_SRTP_MASTER_KEY_LEN ||
        v->master_salt_len != VOIP_SRTP_MASTER_SALT_LEN ||
        v->packet_count == 0 || v->packet_count > SRTP_MAX_PACKETS) {
        ok = 0;
    }
    for (i = 0; i < (int)v->packet_count; i++) {
        if (v->plain_len[i] == 0 || v->protected_len[i] !=
            v->plain_len[i] + VOIP_SRTP_AUTH_TAG_LEN) {
            ok = 0;
        }
    }
    return ok;
}

static int bytes_equal(const hal_u8 *a, hal_size alen,
                       const hal_u8 *b, hal_size blen)
{
    return alen == blen && (alen == 0 || memcmp(a, b, alen) == 0);
}

static int fresh_contexts(const srtp_vectors *v, hal_arena **arena_out,
                          voip_srtp **send_ctx, voip_srtp **recv_ctx)
{
    hal_arena *arena;
    int rc;

    rc = hal_arena_init(&arena, arena_storage.bytes, sizeof(arena_storage.bytes));
    if (rc != HAL_OK) {
        return 0;
    }
    *arena_out = arena;
    *send_ctx = NULL;
    *recv_ctx = NULL;
    if (voip_srtp_create(send_ctx, arena, v->master_key, v->master_salt,
                         VOIP_SRTP_DIRECTION_SEND) != HAL_OK) {
        return 0;
    }
    if (voip_srtp_create(recv_ctx, arena, v->master_key, v->master_salt,
                         VOIP_SRTP_DIRECTION_RECEIVE) != HAL_OK) {
        return 0;
    }
    return 1;
}

static void destroy_contexts(hal_arena *arena, voip_srtp *send_ctx,
                             voip_srtp *recv_ctx)
{
    if (send_ctx != NULL) {
        voip_srtp_destroy(send_ctx);
    }
    if (recv_ctx != NULL) {
        voip_srtp_destroy(recv_ctx);
    }
    hal_arena_reset(arena);
}

static void test_vectors(const srtp_vectors *v)
{
    hal_arena *arena;
    voip_srtp *send_ctx;
    voip_srtp *recv_ctx;
    hal_u8 out[SRTP_MAX_PACKET_LEN];
    hal_size out_len;
    int init_ok;
    int rc;
    int i;

    init_ok = fresh_contexts(v, &arena, &send_ctx, &recv_ctx);
    CHECK(init_ok, "SRTP contexts create succeeds");
    if (!init_ok) {
        return;
    }

    for (i = 0; i < (int)v->packet_count; i++) {
        char message[80];

        out_len = 0;
        rc = voip_srtp_protect_rtp(send_ctx, v->plain[i], v->plain_len[i],
                                   out, sizeof(out), &out_len);
        sprintf(message, "protect packet %d matches Pion", i);
        CHECK(rc == HAL_OK &&
              bytes_equal(out, out_len, v->protected[i], v->protected_len[i]),
              message);

        out_len = 0;
        rc = voip_srtp_unprotect_rtp(recv_ctx, v->protected[i],
                                     v->protected_len[i],
                                     out, sizeof(out), &out_len);
        sprintf(message, "unprotect packet %d matches Pion plaintext", i);
        CHECK(rc == HAL_OK &&
              bytes_equal(out, out_len, v->plain[i], v->plain_len[i]),
              message);
    }

    destroy_contexts(arena, send_ctx, recv_ctx);
}

static void test_replay_and_tamper(const srtp_vectors *v)
{
    hal_arena *arena;
    voip_srtp *send_ctx;
    voip_srtp *recv_ctx;
    hal_u8 out[SRTP_MAX_PACKET_LEN];
    hal_u8 damaged[SRTP_MAX_PACKET_LEN];
    hal_size out_len;
    int init_ok;
    int rc;

    init_ok = fresh_contexts(v, &arena, &send_ctx, &recv_ctx);
    CHECK(init_ok, "second pair of SRTP contexts create succeeds");
    if (!init_ok) {
        return;
    }

    rc = voip_srtp_unprotect_rtp(recv_ctx, v->protected[0],
                                 v->protected_len[0],
                                 out, sizeof(out), &out_len);
    CHECK(rc == HAL_OK, "first receipt of packet 0 succeeds");
    rc = voip_srtp_unprotect_rtp(recv_ctx, v->protected[0],
                                 v->protected_len[0],
                                 out, sizeof(out), &out_len);
    CHECK(rc == HAL_ERR_INVAL, "duplicate packet 0 is rejected");

    memcpy(damaged, v->protected[1], v->protected_len[1]);
    damaged[v->protected_len[1] - 1] ^= 0x01u;
    rc = voip_srtp_unprotect_rtp(recv_ctx, damaged, v->protected_len[1],
                                 out, sizeof(out), &out_len);
    CHECK(rc == HAL_ERR_INVAL, "tampered packet 1 is rejected");

    memcpy(damaged, v->protected[1], v->protected_len[1]);
    damaged[12] ^= 0x01u; /* encrypted payload byte */
    rc = voip_srtp_unprotect_rtp(recv_ctx, damaged, v->protected_len[1],
                                 out, sizeof(out), &out_len);
    CHECK(rc == HAL_ERR_INVAL, "tampered ciphertext is rejected");

    rc = voip_srtp_protect_rtp(recv_ctx, v->plain[0], v->plain_len[0],
                               out, sizeof(out), &out_len);
    CHECK(rc == HAL_ERR_INVAL, "protect on a receive context is rejected");

    destroy_contexts(arena, send_ctx, recv_ctx);
}

static void test_out_of_order(const srtp_vectors *v)
{
    hal_arena *arena;
    voip_srtp *send_ctx;
    voip_srtp *recv_ctx;
    hal_u8 out[SRTP_MAX_PACKET_LEN];
    hal_size out_len;
    int init_ok;
    int rc;

    init_ok = fresh_contexts(v, &arena, &send_ctx, &recv_ctx);
    CHECK(init_ok, "third pair of SRTP contexts create succeeds");
    if (!init_ok) {
        return;
    }

    rc = voip_srtp_unprotect_rtp(recv_ctx, v->protected[1],
                                 v->protected_len[1],
                                 out, sizeof(out), &out_len);
    CHECK(rc == HAL_OK, "packet 1 accepted first");
    rc = voip_srtp_unprotect_rtp(recv_ctx, v->protected[0],
                                 v->protected_len[0],
                                 out, sizeof(out), &out_len);
    CHECK(rc == HAL_OK &&
          bytes_equal(out, out_len, v->plain[0], v->plain_len[0]),
          "older packet 0 accepted later within replay window");

    destroy_contexts(arena, send_ctx, recv_ctx);
}

/* Pion srtp/v3 v3.0.12 starts at index 1. Our first report uses 0. */
static void test_control(const srtp_vectors *v)
{
    static const hal_u8 report[] = {0x80,0xc9,0x00,0x01,0x11,0x22,0x33,0x44,0x81,0xca,0x00,0x03,0x11,0x22,0x33,0x44,0x01,0x04,0x61,0x62,0x63,0x64,0x00,0x00};
    static const hal_u8 pion[] = {0x80,0xc9,0x00,0x01,0x11,0x22,0x33,0x44,0x68,0x3b,0x5e,0x2e,0x88,0xfe,0xb8,0x07,0xc2,0x6f,0x8b,0x7c,0xe9,0x1f,0x48,0x41,0x80,0x00,0x00,0x01,0xc1,0xac,0x39,0xb7,0xc7,0xf6,0x5b,0xf9,0x88,0xfd};
    hal_arena *arena;
    voip_srtp *tx = NULL, *rx = NULL;
    hal_u8 first[64], packet[64], out[64];
    hal_size n = 0, m = 0, k = 0;
    int ok = hal_arena_init(&arena, arena_storage.bytes, sizeof(arena_storage.bytes)) == HAL_OK &&
        voip_srtcp_create(&tx, arena, v->master_key, v->master_salt, VOIP_SRTP_DIRECTION_SEND) == HAL_OK &&
        voip_srtcp_create(&rx, arena, v->master_key, v->master_salt, VOIP_SRTP_DIRECTION_RECEIVE) == HAL_OK;
    CHECK(ok, "SRTCP contexts");
    if (!ok) return;
    CHECK(voip_srtcp_protect(tx, report, sizeof(report), first, sizeof(first), &m) == HAL_OK &&
          m == sizeof(pion) && first[27] == 0, "initial SRTCP index zero");
    CHECK(voip_srtcp_protect(tx, report, sizeof(report), packet, sizeof(packet), &n) == HAL_OK &&
          n == sizeof(pion) && !memcmp(packet, pion, n), "Pion SRTCP vector");
    packet[9] ^= 1;
    CHECK(voip_srtcp_unprotect(rx, packet, n, out, sizeof(out), &k) == HAL_ERR_INVAL && !k,
          "reject modified SRTCP ciphertext");
    CHECK(voip_srtcp_unprotect(rx, pion, sizeof(pion), out, sizeof(out), &k) == HAL_OK &&
          k == sizeof(report) && !memcmp(out, report, k), "Pion packet after forgery");
    CHECK(voip_srtcp_unprotect(rx, first, m, out, sizeof(out), &k) == HAL_OK, "reordered report");
    CHECK(voip_srtcp_unprotect(rx, first, m, out, sizeof(out), &k) == HAL_ERR_INVAL,
          "reject SRTCP replay");
    destroy_contexts(arena, tx, rx);
}

int main(int argc, char **argv)
{
    srtp_vectors v;
    const char *path;

    path = argc > 1 ? argv[1] : "tests/vectors/srtp_golden.txt";
    if (!read_vectors(path, &v)) {
        fprintf(stderr, "failed to read SRTP vectors from %s\n", path);
        return 1;
    }

    test_control(&v);
    test_vectors(&v);
    test_replay_and_tamper(&v);
    test_out_of_order(&v);

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d SRTP checks against %s\n", checks_run, path);
    return 0;
}
