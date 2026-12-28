/*
 * Two-endpoint call-stack integration:
 *   tgcalls V2 signaling (call_controller) ->
 *   ICE host-candidate checks (ice_agent) ->
 *   DTLS 1.2 + DTLS-SRTP export (dtls_srtp).
 *
 * Signaling is carried in queues (a stand-in for phone.sendSignalingData);
 * ICE and DTLS datagrams use an in-memory packet transport.  The test certs
 * and fingerprints are the same checked-in test material as test_dtls.
 */
#include "call_controller.h"
#include "ice_agent.h"
#include "dtls_srtp.h"
#include "hal.h"
#include "hal_sim.h"

#include <stdio.h>
#include <string.h>

#define QMAX 8
#define PKTMAX 2048
#define CERT_BUF_SIZE 4096

#define CLIENT_FP_TEXT "27:07:55:e5:d1:c3:a6:92:db:16:80:0e:c8:cf:8f:d9:3c:d6:8f:37:b4:54:be:6c:8a:18:43:86:d8:84:0c:41"
#define SERVER_FP_TEXT "95:ad:4c:35:6b:8e:e2:18:f9:61:8d:bb:13:5c:6a:ad:0e:40:6a:16:29:a7:8d:0b:e7:08:d1:bd:20:9e:56:a8"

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

typedef struct pktq {
    hal_u8 data[QMAX][PKTMAX];
    hal_size len[QMAX];
    int count;
} pktq;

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

typedef struct endpoint {
    call_controller ctrl;
    ice_agent ice;
    ice_candidate local;
    char local_candidate[256];
    int have_local_candidate;
    char remote_candidate[QMAX][256];
    int remote_candidate_count;
    pktq signaling_out;
    pktq ice_out;
    pktq dtls_in;
    struct endpoint *peer;
    voip_dtls *dtls;
} endpoint;

static endpoint ep_caller;
static endpoint ep_callee;
static certs test_certs;
static union {
    long double align;
    hal_u8 bytes[512 * 1024];
} arena_storage;

static int queue_push(pktq *q, const void *data, hal_size len)
{
    if (q->count >= QMAX || len > PKTMAX) return HAL_ERR_NOMEM;
    memcpy(q->data[q->count], data, len);
    q->len[q->count] = len;
    q->count++;
    return HAL_OK;
}

static int queue_pop(pktq *q, void *data, hal_size cap, hal_size *len)
{
    if (q->count == 0) return HAL_ERR_AGAIN;
    if (q->len[0] > cap) return HAL_ERR_INVAL;
    memcpy(data, q->data[0], q->len[0]);
    *len = q->len[0];
    if (q->count > 1) {
        memmove(q->data[0], q->data[1], (hal_size)(q->count - 1) * sizeof(q->data[0]));
        memmove(&q->len[0], &q->len[1], (hal_size)(q->count - 1) * sizeof(q->len[0]));
    }
    q->count--;
    return HAL_OK;
}

static int ctrl_emit(void *user, const hal_u8 *packet, hal_size len)
{
    return queue_push(&((endpoint *)user)->signaling_out, packet, len);
}

static void ctrl_event(void *user, call_controller_event event, const void *data)
{
    endpoint *e = (endpoint *)user;
    if (event == CALL_CONTROLLER_EVENT_REMOTE_CANDIDATE && data != NULL) {
        if (e->remote_candidate_count < QMAX
            && strlen((const char *)data) < sizeof(e->remote_candidate[0])) {
            strcpy(e->remote_candidate[e->remote_candidate_count++], (const char *)data);
        }
    }
}

static int ice_send(void *user, const hal_addr *to, const void *data, hal_size len)
{
    (void)to;
    return queue_push(&((endpoint *)user)->ice_out, data, len);
}

static int dtls_send(void *ctx, const void *data, hal_size len)
{
    endpoint *e = (endpoint *)ctx;
    if (e->peer == NULL) return HAL_ERR_INVAL;
    return queue_push(&e->peer->dtls_in, data, len);
}

static int dtls_recv(void *ctx, void *buf, hal_size cap, hal_size *len)
{
    return queue_pop(&((endpoint *)ctx)->dtls_in, buf, cap, len);
}

static hal_u32 dtls_now(void *ctx)
{
    (void)ctx;
    return hal_now_ms();
}

static int deliver_signaling(endpoint *from, endpoint *to)
{
    int i;
    int rc;

    for (i = 0; i < from->signaling_out.count; i++) {
        rc = call_controller_handle_packet(&to->ctrl, from->signaling_out.data[i],
                                           from->signaling_out.len[i]);
        if (rc != HAL_OK) return rc;
    }
    from->signaling_out.count = 0;
    return HAL_OK;
}

static int pump_signaling(endpoint *a, endpoint *b)
{
    int rounds;
    int rc;

    for (rounds = 0; rounds < 32; rounds++) {
        if (a->signaling_out.count != 0) {
            rc = deliver_signaling(a, b);
            if (rc != HAL_OK) return rc;
        } else if (b->signaling_out.count != 0) {
            rc = deliver_signaling(b, a);
            if (rc != HAL_OK) return rc;
        } else {
            return HAL_OK;
        }
    }
    return HAL_ERR_IO;
}

static int load_pem(const char *dir, const char *name, char *buf, hal_size cap,
                    hal_size *len)
{
    char path[1024];
    FILE *f;
    size_t n;

    if (strlen(dir) + strlen(name) + 2u > sizeof(path)) return 0;
    strcpy(path, dir);
    strcat(path, "/");
    strcat(path, name);
    f = fopen(path, "rb");
    if (f == NULL) return 0;
    n = fread(buf, 1, cap - 1u, f);
    fclose(f);
    if (n == 0u || n + 1u >= cap) return 0;
    buf[n] = '\0';
    *len = (hal_size)n + 1u;
    return 1;
}

static int load_certs(const char *dir)
{
    memset(&test_certs, 0, sizeof(test_certs));
    return load_pem(dir, "client.crt", test_certs.client_cert, CERT_BUF_SIZE,
                    &test_certs.client_cert_len)
        && load_pem(dir, "client.key", test_certs.client_key, CERT_BUF_SIZE,
                    &test_certs.client_key_len)
        && load_pem(dir, "server.crt", test_certs.server_cert, CERT_BUF_SIZE,
                    &test_certs.server_cert_len)
        && load_pem(dir, "server.key", test_certs.server_key, CERT_BUF_SIZE,
                    &test_certs.server_key_len);
}

static int init_endpoint(endpoint *e, const hal_u8 key[CALL_KEY_SIZE],
                         int controlling, const char *ufrag, const char *pwd,
                         const char *cert_fp, hal_u32 audio_ssrc, hal_u32 video_ssrc,
                         int last, hal_u16 port)
{
    call_controller_config ccfg;
    ice_agent_config icfg;
    hal_addr addr;
    hal_size sdp_len;
    int rc;

    memset(e, 0, sizeof(*e));
    memset(&addr, 0, sizeof(addr));
    addr.family = HAL_ADDR_IPV4;
    addr.ip[0] = 10u; addr.ip[1] = 0u; addr.ip[2] = 0u; addr.ip[3] = (hal_u8)last;
    addr.port = port;
    if (ice_candidate_host(&e->local, "1", &addr) != HAL_OK) return HAL_ERR_INVAL;
    if (ice_candidate_format(&e->local, e->local_candidate, sizeof(e->local_candidate),
                             &sdp_len) != HAL_OK)
        return HAL_ERR_INVAL;
    e->have_local_candidate = 1;

    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.is_caller = controlling ? HAL_TRUE : HAL_FALSE;
    ccfg.key = key;
    ccfg.local_ufrag = ufrag;
    ccfg.local_pwd = pwd;
    ccfg.local_fingerprint_hash = "sha-256";
    ccfg.local_fingerprint = cert_fp;
    ccfg.audio_ssrc = audio_ssrc;
    ccfg.video_ssrc = video_ssrc;
    ccfg.emit_packet = ctrl_emit;
    ccfg.event = ctrl_event;
    ccfg.user = e;
    rc = call_controller_init(&e->ctrl, &ccfg);
    if (rc != HAL_OK) return rc;

    memset(&icfg, 0, sizeof(icfg));
    icfg.controlling = controlling;
    icfg.local_ufrag = ufrag;
    icfg.local_pwd = pwd;
    memset(icfg.tiebreaker, controlling ? 0x11u : 0x22u, sizeof(icfg.tiebreaker));
    icfg.local = e->local;
    return ice_agent_init(&e->ice, &icfg);
}

static int deliver_ice(endpoint *from, endpoint *to)
{
    int i;
    int rc;

    for (i = 0; i < from->ice_out.count; i++) {
        rc = ice_agent_handle_datagram(&to->ice, &from->local.addr,
                                       from->ice_out.data[i], from->ice_out.len[i],
                                       hal_now_ms(), ice_send, to);
        if (rc != HAL_OK) return rc;
    }
    from->ice_out.count = 0;
    return HAL_OK;
}

static int pump_ice(endpoint *a, endpoint *b)
{
    int rounds;
    int rc;
    for (rounds = 0; rounds < 200; rounds++) {
        if (!ice_agent_is_selected(&a->ice, NULL)) {
            rc = ice_agent_poll(&a->ice, hal_now_ms(), ice_send, a);
            if (rc != HAL_OK) return rc;
        }
        if (a->ice_out.count != 0) {
            rc = deliver_ice(a, b);
            if (rc != HAL_OK) return rc;
        }
        if (b->ice_out.count != 0) {
            rc = deliver_ice(b, a);
            if (rc != HAL_OK) return rc;
        }
        if (ice_agent_is_selected(&a->ice, NULL) && ice_agent_is_selected(&b->ice, NULL))
            break;
        hal_sim_advance_ms(10u);
    }
    if (a->ice_out.count != 0 || b->ice_out.count != 0) return HAL_ERR_IO;
    return (ice_agent_is_selected(&a->ice, NULL)
            && ice_agent_is_selected(&b->ice, NULL)) ? HAL_OK : HAL_ERR_TIMEOUT;
}

static int make_peer_id(const hal_addr *addr, hal_u8 out[6])
{
    if (addr->family != HAL_ADDR_IPV4) return HAL_ERR_INVAL;
    memcpy(out, addr->ip, 4u);
    out[4] = (hal_u8)(addr->port >> 8);
    out[5] = (hal_u8)(addr->port & 0xffu);
    return HAL_OK;
}

int main(int argc, char **argv)
{
    const char *cert_dir = (argc > 1) ? argv[1] : "tests/certs";
    hal_u8 key[CALL_KEY_SIZE];
    hal_u8 client_cert_fp[32];
    hal_u8 server_cert_fp[32];
    hal_u8 signaled_client_fp[32];
    hal_u8 signaled_server_fp[32];
    hal_u8 caller_keying[VOIP_DTLS_SRTP_KEYING_LEN];
    hal_u8 callee_keying[VOIP_DTLS_SRTP_KEYING_LEN];
    hal_u8 server_peer_id[6];
    hal_addr selected_caller;
    hal_addr selected_callee;
    hal_arena *arena = NULL;
    voip_dtls_config client_cfg;
    voip_dtls_config server_cfg;
    voip_dtls_io io;
    int i;
    int rc;
    int client_rc;
    int server_rc;

    for (i = 0; i < (int)CALL_KEY_SIZE; i++) key[i] = (hal_u8)((i * 29 + 3) & 0xff);
    hal_sim_reset();
    hal_sim_set_now_ms(1000u);
    CHECK(load_certs(cert_dir), "load test certificates");
    CHECK(call_signal_fingerprint_sha256(CLIENT_FP_TEXT, client_cert_fp) == HAL_OK
          && call_signal_fingerprint_sha256(SERVER_FP_TEXT, server_cert_fp) == HAL_OK,
          "parse certificate fingerprints");
    CHECK(init_endpoint(&ep_caller, key, 1, "callerUfrag", "callerPwd",
                        CLIENT_FP_TEXT, 1111u, 1112u, 1, 40000u) == HAL_OK,
          "init caller endpoint");
    CHECK(init_endpoint(&ep_callee, key, 0, "calleeUfrag", "calleePwd",
                        SERVER_FP_TEXT, 2222u, 2223u, 2, 40001u) == HAL_OK,
          "init callee endpoint");
    ep_caller.peer = &ep_callee;
    ep_callee.peer = &ep_caller;

    CHECK(call_controller_start(&ep_caller.ctrl) == HAL_OK, "caller InitialSetup");
    CHECK(pump_signaling(&ep_caller, &ep_callee) == HAL_OK, "initial signaling pump");
    CHECK(ep_caller.ctrl.remote_setup_known && ep_callee.ctrl.remote_setup_known,
          "both know remote setup");
    CHECK(call_controller_add_candidate(&ep_caller.ctrl, ep_caller.local_candidate) == HAL_OK
          && call_controller_add_candidate(&ep_callee.ctrl, ep_callee.local_candidate) == HAL_OK,
          "both send candidates");
    CHECK(pump_signaling(&ep_caller, &ep_callee) == HAL_OK, "candidate signaling pump");
    CHECK(ep_caller.remote_candidate_count == 1 && ep_callee.remote_candidate_count == 1,
          "both captured a remote candidate");
    CHECK(call_controller_set_media_ready(&ep_caller.ctrl) == HAL_OK
          && call_controller_set_media_ready(&ep_callee.ctrl) == HAL_OK,
          "both become media ready");
    CHECK(pump_signaling(&ep_caller, &ep_callee) == HAL_OK, "negotiation signaling pump");
    CHECK(ep_caller.ctrl.negotiated && ep_callee.ctrl.negotiated, "both negotiated");

    /* Feed the credentials and peer candidates from signaling into ICE. */
    CHECK(ice_agent_set_remote(&ep_caller.ice, ep_callee.ctrl.local_ufrag,
                               ep_callee.ctrl.local_pwd) == HAL_OK
          && ice_agent_set_remote(&ep_callee.ice, ep_caller.ctrl.local_ufrag,
                                  ep_caller.ctrl.local_pwd) == HAL_OK,
          "ICE remote credentials");
    {
        ice_candidate c;
        CHECK(ice_candidate_parse(ep_caller.remote_candidate[0], &c) == HAL_OK
              && ice_agent_add_remote_candidate(&ep_caller.ice, &c) == HAL_OK,
              "caller adds remote ICE candidate");
        CHECK(ice_candidate_parse(ep_callee.remote_candidate[0], &c) == HAL_OK
              && ice_agent_add_remote_candidate(&ep_callee.ice, &c) == HAL_OK,
              "callee adds remote ICE candidate");
    }
    CHECK(pump_ice(&ep_caller, &ep_callee) == HAL_OK, "ICE checks and nomination complete");
    CHECK(ice_agent_is_selected(&ep_caller.ice, &selected_caller)
          && ice_agent_is_selected(&ep_callee.ice, &selected_callee),
          "ICE selected endpoints");
    CHECK(selected_caller.port == 40001u && selected_callee.port == 40000u,
          "ICE selected peer ports");
    CHECK(ep_caller.ice_out.count == 0 && ep_callee.ice_out.count == 0,
          "ICE queues drained");

    /* DTLS uses fingerprints learned through the V2 JSON signaling. */
    CHECK(call_signal_fingerprint_sha256(ep_caller.ctrl.remote_fp, signaled_server_fp) == HAL_OK
          && call_signal_fingerprint_sha256(ep_callee.ctrl.remote_fp, signaled_client_fp) == HAL_OK,
          "signaled fingerprints decode");
    CHECK(memcmp(signaled_server_fp, server_cert_fp, 32u) == 0
          && memcmp(signaled_client_fp, client_cert_fp, 32u) == 0,
          "signaled fingerprints match certificates");
    CHECK(make_peer_id(&selected_caller, server_peer_id) == HAL_OK,
          "DTLS server peer transport id");
    CHECK(hal_arena_init(&arena, arena_storage.bytes, sizeof(arena_storage.bytes)) == HAL_OK,
          "DTLS arena init");
    memset(&io, 0, sizeof(io));
    io.send = dtls_send;
    io.recv = dtls_recv;
    io.now_ms = dtls_now;
    memset(&client_cfg, 0, sizeof(client_cfg));
    memset(&server_cfg, 0, sizeof(server_cfg));
    client_cfg.role = VOIP_DTLS_ROLE_CLIENT;
    client_cfg.cert_pem = test_certs.client_cert;
    client_cfg.cert_pem_len = test_certs.client_cert_len;
    client_cfg.key_pem = test_certs.client_key;
    client_cfg.key_pem_len = test_certs.client_key_len;
    client_cfg.expected_peer_fingerprint = signaled_server_fp;
    client_cfg.expected_peer_fingerprint_len = sizeof(signaled_server_fp);
    client_cfg.io = io;
    client_cfg.io.ctx = &ep_caller;
    server_cfg.role = VOIP_DTLS_ROLE_SERVER;
    server_cfg.cert_pem = test_certs.server_cert;
    server_cfg.cert_pem_len = test_certs.server_cert_len;
    server_cfg.key_pem = test_certs.server_key;
    server_cfg.key_pem_len = test_certs.server_key_len;
    server_cfg.expected_peer_fingerprint = signaled_client_fp;
    server_cfg.expected_peer_fingerprint_len = sizeof(signaled_client_fp);
    server_cfg.peer_transport_id = server_peer_id;
    server_cfg.peer_transport_id_len = sizeof(server_peer_id);
    server_cfg.io = io;
    server_cfg.io.ctx = &ep_callee;

    rc = voip_dtls_create(&ep_caller.dtls, arena, &client_cfg);
    CHECK(rc == HAL_OK && ep_caller.dtls != NULL, "DTLS client create");
    rc = voip_dtls_create(&ep_callee.dtls, arena, &server_cfg);
    CHECK(rc == HAL_OK && ep_callee.dtls != NULL, "DTLS server create");

    client_rc = HAL_ERR_AGAIN;
    server_rc = HAL_ERR_AGAIN;
    for (i = 0; i < 4000; i++) {
        if (client_rc == HAL_ERR_AGAIN) client_rc = voip_dtls_poll(ep_caller.dtls);
        if (server_rc == HAL_ERR_AGAIN) server_rc = voip_dtls_poll(ep_callee.dtls);
        if (client_rc != HAL_ERR_AGAIN && server_rc != HAL_ERR_AGAIN) break;
        hal_sim_advance_ms(10u);
    }
    CHECK(client_rc == HAL_OK, "DTLS client completes");
    CHECK(server_rc == HAL_OK, "DTLS server completes");
    if (client_rc != HAL_OK || server_rc != HAL_OK) {
        fprintf(stderr, "  client rc=%d tls=%d server rc=%d tls=%d\n", client_rc,
                voip_dtls_last_tls_error(ep_caller.dtls), server_rc,
                voip_dtls_last_tls_error(ep_callee.dtls));
    }
    CHECK(voip_dtls_export_srtp(ep_caller.dtls, caller_keying) == HAL_OK
          && voip_dtls_export_srtp(ep_callee.dtls, callee_keying) == HAL_OK,
          "both export SRTP keying");
    CHECK(client_rc == HAL_OK && server_rc == HAL_OK
          && memcmp(caller_keying, callee_keying, sizeof(caller_keying)) == 0,
          "SRTP keying agrees");

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d call-stack checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d call-stack integration checks\n", checks_run);
    return 0;
}
