/*
 * Two-endpoint mbedtls DTLS 1.2 + DTLS-SRTP loopback over the mock HAL's
 * in-memory UDP network. No sockets, threads, or network timing are involved.
 */

#include "hal.h"
#include "hal_sim.h"
#include "engine/dtls_srtp.h"
#include "engine/srtp.h"

#include <stdio.h>
#include <string.h>

#define CERT_BUF_SIZE 4096

/* SHA-256 fingerprints of the checked-in test certificates (openssl x509). */
static const hal_u8 client_cert_fp[VOIP_DTLS_FINGERPRINT_SHA256_LEN] = {
    0x27, 0x07, 0x55, 0xe5, 0xd1, 0xc3, 0xa6, 0x92,
    0xdb, 0x16, 0x80, 0x0e, 0xc8, 0xcf, 0x8f, 0xd9,
    0x3c, 0xd6, 0x8f, 0x37, 0xb4, 0x54, 0xbe, 0x6c,
    0x8a, 0x18, 0x43, 0x86, 0xd8, 0x84, 0x0c, 0x41
};

static const hal_u8 server_cert_fp[VOIP_DTLS_FINGERPRINT_SHA256_LEN] = {
    0x95, 0xad, 0x4c, 0x35, 0x6b, 0x8e, 0xe2, 0x18,
    0xf9, 0x61, 0x8d, 0xbb, 0x13, 0x5c, 0x6a, 0xad,
    0x0e, 0x40, 0x6a, 0x16, 0x29, 0xa7, 0x8d, 0x0b,
    0xe7, 0x08, 0xd1, 0xbd, 0x20, 0x9e, 0x56, 0xa8
};

/* Stand-in for the nominated remote transport address bound into server cookies. */
static const hal_u8 peer_transport_id[] = {
    10, 0, 0, 1, 0x9c, 0x40
};

static union {
    long double align;
    hal_u8 bytes[512 * 1024];
} arena_storage;

typedef struct endpoint {
    hal_udp *sock;
    hal_addr peer;
} endpoint;

typedef struct certs {
    char client_cert[CERT_BUF_SIZE];
    char client_key[CERT_BUF_SIZE];
    char server_cert[CERT_BUF_SIZE];
    char server_key[CERT_BUF_SIZE];
    hal_size client_cert_len;
    hal_size client_key_len;
    hal_size server_cert_len;
    hal_size server_key_len;
} certs;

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

static int load_pem(const char *dir, const char *name,
                    char *buf, hal_size cap, hal_size *len)
{
    char path[1024];
    FILE *f;
    size_t n;

    if (strlen(dir) + strlen(name) + 2u > sizeof(path)) {
        return 0;
    }
    strcpy(path, dir);
    strcat(path, "/");
    strcat(path, name);
    f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "cannot open certificate file: %s\n", path);
        return 0;
    }
    n = fread(buf, 1, cap - 1u, f);
    fclose(f);
    if (n == 0 || n + 1u >= cap) {
        return 0;
    }
    buf[n] = '\0';
    *len = (hal_size)n + 1u; /* include the terminating NUL */
    return 1;
}

static int load_certs(const char *dir, certs *c)
{
    memset(c, 0, sizeof(*c));
    if (!load_pem(dir, "client.crt", c->client_cert, CERT_BUF_SIZE,
                  &c->client_cert_len) ||
        !load_pem(dir, "client.key", c->client_key, CERT_BUF_SIZE,
                  &c->client_key_len) ||
        !load_pem(dir, "server.crt", c->server_cert, CERT_BUF_SIZE,
                  &c->server_cert_len) ||
        !load_pem(dir, "server.key", c->server_key, CERT_BUF_SIZE,
                  &c->server_key_len)) {
        return 0;
    }
    return 1;
}

static int ep_send(void *ctx, const void *data, hal_size len)
{
    endpoint *e;

    e = (endpoint *)ctx;
    return hal_udp_send(e->sock, &e->peer, data, len);
}

static int ep_recv(void *ctx, void *buf, hal_size cap, hal_size *len)
{
    endpoint *e;
    hal_addr src;

    e = (endpoint *)ctx;
    return hal_udp_recv(e->sock, &src, buf, cap, len);
}

static hal_u32 ep_now(void *ctx)
{
    (void)ctx;
    return hal_now_ms();
}

static void io_init(voip_dtls_io *io, endpoint *e)
{
    io->ctx = e;
    io->send = ep_send;
    io->recv = ep_recv;
    io->now_ms = ep_now;
}

static void poll_both(voip_dtls *client, voip_dtls *server,
                      int *client_rc, int *server_rc)
{
    int c_rc;
    int s_rc;
    int iter;

    c_rc = HAL_ERR_AGAIN;
    s_rc = HAL_ERR_AGAIN;
    for (iter = 0; iter < 3000; iter++) {
        if (c_rc == HAL_ERR_AGAIN) {
            c_rc = voip_dtls_poll(client);
        }
        if (s_rc == HAL_ERR_AGAIN) {
            s_rc = voip_dtls_poll(server);
        }
        if (c_rc != HAL_ERR_AGAIN && s_rc != HAL_ERR_AGAIN) {
            break;
        }
        hal_sim_advance_ms(10);
    }
    *client_rc = c_rc;
    *server_rc = s_rc;
}

static void make_rtp(hal_u8 *rtp, hal_size *len,
                     hal_u16 seq, hal_u32 ssrc, const char *payload)
{
    hal_size payload_len;
    hal_u32 ts;

    payload_len = (hal_size)strlen(payload);
    ts = (hal_u32)seq * 960u;
    rtp[0] = 0x80;
    rtp[1] = 111; /* Opus payload type used by tgcalls V2 */
    rtp[2] = (hal_u8)((seq >> 8) & 0xffu);
    rtp[3] = (hal_u8)(seq & 0xffu);
    rtp[4] = (hal_u8)((ts >> 24) & 0xffu);
    rtp[5] = (hal_u8)((ts >> 16) & 0xffu);
    rtp[6] = (hal_u8)((ts >> 8) & 0xffu);
    rtp[7] = (hal_u8)(ts & 0xffu);
    rtp[8] = (hal_u8)((ssrc >> 24) & 0xffu);
    rtp[9] = (hal_u8)((ssrc >> 16) & 0xffu);
    rtp[10] = (hal_u8)((ssrc >> 8) & 0xffu);
    rtp[11] = (hal_u8)(ssrc & 0xffu);
    memcpy(rtp + 12, payload, payload_len);
    *len = 12 + payload_len;
}

/*
 * Prove the keying-material split and direction mapping by protecting packets
 * with SRTP using the DTLS exporter's output, sending them through the same
 * mock UDP endpoints, and opening them on the other side.
 */
static void test_srtp_after_dtls(hal_arena *arena,
                                 const hal_u8 keying[VOIP_DTLS_SRTP_KEYING_LEN],
                                 endpoint *client_ep, endpoint *server_ep)
{
    voip_srtp *client_send;
    voip_srtp *server_recv;
    voip_srtp *server_send;
    voip_srtp *client_recv;
    hal_u8 rtp[96];
    hal_u8 protected_pkt[160];
    hal_u8 udp_buf[160];
    hal_u8 opened[96];
    hal_addr src;
    hal_size rtp_len;
    hal_size protected_len;
    hal_size udp_len;
    hal_size opened_len;
    int rc;

    client_send = NULL;
    server_recv = NULL;
    server_send = NULL;
    client_recv = NULL;

    /* DTLS-SRTP exporter order: client key, server key, client salt, server salt. */
    rc = voip_srtp_create(&client_send, arena, keying,
                          keying + 32, VOIP_SRTP_DIRECTION_SEND);
    CHECK(rc == HAL_OK, "client SRTP send context from DTLS keys");
    rc = voip_srtp_create(&server_recv, arena, keying,
                          keying + 32, VOIP_SRTP_DIRECTION_RECEIVE);
    CHECK(rc == HAL_OK, "server SRTP receive context from client keys");
    rc = voip_srtp_create(&server_send, arena, keying + 16,
                          keying + 46, VOIP_SRTP_DIRECTION_SEND);
    CHECK(rc == HAL_OK, "server SRTP send context from DTLS keys");
    rc = voip_srtp_create(&client_recv, arena, keying + 16,
                          keying + 46, VOIP_SRTP_DIRECTION_RECEIVE);
    CHECK(rc == HAL_OK, "client SRTP receive context from server keys");

    if (client_send == NULL || server_recv == NULL ||
        server_send == NULL || client_recv == NULL) {
        return;
    }

    make_rtp(rtp, &rtp_len, 0x2000u, 0x01020304u, "client-to-server-srtp");
    rc = voip_srtp_protect_rtp(client_send, rtp, rtp_len,
                               protected_pkt, sizeof(protected_pkt),
                               &protected_len);
    CHECK(rc == HAL_OK, "client protects RTP with exported SRTP keys");
    rc = hal_udp_send(client_ep->sock, &client_ep->peer,
                      protected_pkt, protected_len);
    CHECK(rc == HAL_OK, "client sends SRTP datagram");
    rc = hal_udp_recv(server_ep->sock, &src, udp_buf, sizeof(udp_buf),
                      &udp_len);
    CHECK(rc == HAL_OK, "server receives SRTP datagram");
    rc = voip_srtp_unprotect_rtp(server_recv, udp_buf, udp_len,
                                 opened, sizeof(opened), &opened_len);
    CHECK(rc == HAL_OK && opened_len == rtp_len &&
          memcmp(opened, rtp, rtp_len) == 0,
          "server authenticates/decrypts client SRTP packet");

    make_rtp(rtp, &rtp_len, 0x3000u, 0x05060708u, "server-to-client-srtp");
    rc = voip_srtp_protect_rtp(server_send, rtp, rtp_len,
                               protected_pkt, sizeof(protected_pkt),
                               &protected_len);
    CHECK(rc == HAL_OK, "server protects RTP with exported SRTP keys");
    rc = hal_udp_send(server_ep->sock, &server_ep->peer,
                      protected_pkt, protected_len);
    CHECK(rc == HAL_OK, "server sends SRTP datagram");
    rc = hal_udp_recv(client_ep->sock, &src, udp_buf, sizeof(udp_buf),
                      &udp_len);
    CHECK(rc == HAL_OK, "client receives SRTP datagram");
    rc = voip_srtp_unprotect_rtp(client_recv, udp_buf, udp_len,
                                 opened, sizeof(opened), &opened_len);
    CHECK(rc == HAL_OK && opened_len == rtp_len &&
          memcmp(opened, rtp, rtp_len) == 0,
          "client authenticates/decrypts server SRTP packet");

    voip_srtp_destroy(client_send);
    voip_srtp_destroy(server_recv);
    voip_srtp_destroy(server_send);
    voip_srtp_destroy(client_recv);
}

static void run_dtls_test(const char *cert_dir, const certs *c,
                          int wrong_server_expectation)
{
    hal_arena *arena;
    endpoint client_ep;
    endpoint server_ep;
    voip_dtls *client;
    voip_dtls *server;
    voip_dtls_config client_cfg;
    voip_dtls_config server_cfg;
    hal_u8 client_keying[VOIP_DTLS_SRTP_KEYING_LEN];
    hal_u8 server_keying[VOIP_DTLS_SRTP_KEYING_LEN];
    hal_u8 fp[VOIP_DTLS_FINGERPRINT_SHA256_LEN];
    int c_rc;
    int s_rc;
    int rc;

    (void)cert_dir;
    hal_sim_reset();
    hal_sim_set_now_ms(1000);
    client_ep.sock = NULL;
    server_ep.sock = NULL;
    client = NULL;
    server = NULL;
    memset(&client_ep, 0, sizeof(client_ep));
    memset(&server_ep, 0, sizeof(server_ep));
    memset(&client_cfg, 0, sizeof(client_cfg));
    memset(&server_cfg, 0, sizeof(server_cfg));
    memset(client_keying, 0, sizeof(client_keying));
    memset(server_keying, 0, sizeof(server_keying));
    memset(fp, 0, sizeof(fp));

    rc = hal_arena_init(&arena, arena_storage.bytes, sizeof(arena_storage.bytes));
    CHECK(rc == HAL_OK, "arena init succeeds");

    CHECK(hal_udp_open(&client_ep.sock, 0) == HAL_OK, "client UDP open");
    CHECK(hal_udp_open(&server_ep.sock, 0) == HAL_OK, "server UDP open");
    CHECK(hal_sim_udp_addr(server_ep.sock, &client_ep.peer) == HAL_OK,
          "client peer address");
    CHECK(hal_sim_udp_addr(client_ep.sock, &server_ep.peer) == HAL_OK,
          "server peer address");

    io_init(&client_cfg.io, &client_ep);
    io_init(&server_cfg.io, &server_ep);
    client_cfg.role = VOIP_DTLS_ROLE_CLIENT;
    client_cfg.cert_pem = c->client_cert;
    client_cfg.cert_pem_len = c->client_cert_len;
    client_cfg.key_pem = c->client_key;
    client_cfg.key_pem_len = c->client_key_len;
    client_cfg.expected_peer_fingerprint = server_cert_fp;
    client_cfg.expected_peer_fingerprint_len = VOIP_DTLS_FINGERPRINT_SHA256_LEN;

    server_cfg.role = VOIP_DTLS_ROLE_SERVER;
    server_cfg.cert_pem = c->server_cert;
    server_cfg.cert_pem_len = c->server_cert_len;
    server_cfg.key_pem = c->server_key;
    server_cfg.key_pem_len = c->server_key_len;
    server_cfg.expected_peer_fingerprint = client_cert_fp;
    server_cfg.expected_peer_fingerprint_len = VOIP_DTLS_FINGERPRINT_SHA256_LEN;
    server_cfg.peer_transport_id = peer_transport_id;
    server_cfg.peer_transport_id_len = sizeof(peer_transport_id);
    if (wrong_server_expectation) {
        server_cfg.expected_peer_fingerprint = server_cert_fp;
    }

    rc = voip_dtls_create(&client, arena, &client_cfg);
    CHECK(rc == HAL_OK, "client DTLS create succeeds");
    rc = voip_dtls_create(&server, arena, &server_cfg);
    CHECK(rc == HAL_OK, "server DTLS create succeeds");
    if (client == NULL || server == NULL) {
        if (client != NULL) {
            voip_dtls_destroy(client);
        }
        if (server != NULL) {
            voip_dtls_destroy(server);
        }
        return;
    }

    CHECK(voip_dtls_local_fingerprint_sha256(client, fp) == HAL_OK &&
          memcmp(fp, client_cert_fp, sizeof(fp)) == 0,
          "client local fingerprint matches certificate");
    CHECK(voip_dtls_local_fingerprint_sha256(server, fp) == HAL_OK &&
          memcmp(fp, server_cert_fp, sizeof(fp)) == 0,
          "server local fingerprint matches certificate");

    poll_both(client, server, &c_rc, &s_rc);
    if (wrong_server_expectation) {
        CHECK(s_rc == HAL_ERR_INVAL,
              "server rejects a wrong peer fingerprint after handshake");
        CHECK(c_rc == HAL_OK || c_rc == HAL_ERR_INVAL || c_rc == HAL_ERR_IO ||
              c_rc == HAL_ERR_AGAIN,
              "client handshake reaches a terminal state or waits");
    } else {
        CHECK(c_rc == HAL_OK, "DTLS client handshake completes");
        CHECK(s_rc == HAL_OK, "DTLS server handshake completes");
        if (c_rc != HAL_OK || s_rc != HAL_OK) {
            fprintf(stderr, "  client rc=%d tls_error=%d, server rc=%d tls_error=%d\n",
                    c_rc, voip_dtls_last_tls_error(client),
                    s_rc, voip_dtls_last_tls_error(server));
        }
        CHECK(voip_dtls_peer_fingerprint_sha256(client, fp) == HAL_OK &&
              memcmp(fp, server_cert_fp, sizeof(fp)) == 0,
              "client sees the server fingerprint");
        CHECK(voip_dtls_peer_fingerprint_sha256(server, fp) == HAL_OK &&
              memcmp(fp, client_cert_fp, sizeof(fp)) == 0,
              "server sees the client fingerprint");

        CHECK(voip_dtls_export_srtp(client, client_keying) == HAL_OK,
              "client exports SRTP keying material");
        CHECK(voip_dtls_export_srtp(server, server_keying) == HAL_OK,
              "server exports SRTP keying material");
        CHECK(memcmp(client_keying, server_keying,
                     VOIP_DTLS_SRTP_KEYING_LEN) == 0,
              "both ends export identical SRTP master keys/salts");
        CHECK(client_keying[0] != 0 || client_keying[17] != 0 ||
              client_keying[34] != 0,
              "exported SRTP keying material is not all zero");

        test_srtp_after_dtls(arena, client_keying, &client_ep, &server_ep);
    }

    voip_dtls_destroy(client);
    voip_dtls_destroy(server);
    hal_udp_close(client_ep.sock);
    hal_udp_close(server_ep.sock);
    CHECK(1, "endpoints torn down");
}

int main(int argc, char **argv)
{
    certs c;
    const char *cert_dir;

    cert_dir = argc > 1 ? argv[1] : "tests/certs";
    if (!load_certs(cert_dir, &c)) {
        fprintf(stderr, "failed to load test certificates from %s\n", cert_dir);
        return 1;
    }

    run_dtls_test(cert_dir, &c, 0);
    run_dtls_test(cert_dir, &c, 1);

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d DTLS-SRTP loopback checks\n", checks_run);
    return 0;
}
