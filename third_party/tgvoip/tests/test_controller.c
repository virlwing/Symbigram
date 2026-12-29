/*
 * tgcalls V2 call-setup controller tests over an in-memory packet transport.
 * Two controllers perform the full setup handshake, candidate exchange and
 * channel negotiation; a second pair exercises the remote-offer-first path.
 */
#include "call_controller.h"
#include "hal_sim.h"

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
#define MAX_QUEUE 8

typedef struct endpoint {
    call_controller ctrl;
    hal_u8 packets[MAX_QUEUE][4096];
    hal_size lens[MAX_QUEUE];
    int queue_count;
    int overflow;
    int setup_events;
    int candidate_events;
    int negotiated_events;
    int media_events;
    char last_candidate[256];
    int muted;
} endpoint;

static endpoint ep_a;
static endpoint ep_b;
static endpoint ep_c;
static endpoint ep_d;

static int emit_packet(void *user, const hal_u8 *packet, hal_size packet_len)
{
    endpoint *e = (endpoint *)user;

    if (e->queue_count >= MAX_QUEUE) {
        e->overflow = 1;
        return HAL_OK;
    }
    memcpy(e->packets[e->queue_count], packet, packet_len);
    e->lens[e->queue_count] = packet_len;
    e->queue_count++;
    return HAL_OK;
}

static void on_event(void *user, call_controller_event event, const void *data)
{
    endpoint *e = (endpoint *)user;

    switch (event) {
    case CALL_CONTROLLER_EVENT_REMOTE_SETUP:
        e->setup_events++;
        break;
    case CALL_CONTROLLER_EVENT_REMOTE_CANDIDATE:
        e->candidate_events++;
        strncpy(e->last_candidate, (const char *)data, sizeof(e->last_candidate) - 1u);
        e->last_candidate[sizeof(e->last_candidate) - 1u] = '\0';
        break;
    case CALL_CONTROLLER_EVENT_NEGOTIATED:
        e->negotiated_events++;
        break;
    case CALL_CONTROLLER_EVENT_REMOTE_MEDIA_STATE:
        e->media_events++;
        e->muted = ((const call_signal_media_state *)data)->muted;
        break;
    default:
        break;
    }
}

static void endpoint_reset(endpoint *e)
{
    memset(e, 0, sizeof(*e));
}

static int deliver(endpoint *from, endpoint *to)
{
    int i;
    int rc;

    for (i = 0; i < from->queue_count; i++) {
        rc = call_controller_handle_packet(&to->ctrl, from->packets[i], from->lens[i]);
        if (rc != HAL_OK) return rc;
    }
    from->queue_count = 0;
    return HAL_OK;
}

static int pump(endpoint *a, endpoint *b)
{
    int rounds;
    int rc;

    for (rounds = 0; rounds < 32; rounds++) {
        if (a->queue_count != 0) {
            rc = deliver(a, b);
            if (rc != HAL_OK) return rc;
        } else if (b->queue_count != 0) {
            rc = deliver(b, a);
            if (rc != HAL_OK) return rc;
        } else {
            return HAL_OK;
        }
    }
    return HAL_ERR_IO;
}

static int init_endpoint(endpoint *e, const hal_u8 key[CALL_KEY_SIZE],
                         const char *ufrag, const char *pwd, const char *fp,
                         hal_u32 audio_ssrc, hal_u32 video_ssrc, hal_bool caller)
{
    call_controller_config cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.is_caller = caller;
    cfg.key = key;
    cfg.local_ufrag = ufrag;
    cfg.local_pwd = pwd;
    cfg.local_fingerprint_hash = "sha-256";
    cfg.local_fingerprint = fp;
    cfg.audio_ssrc = audio_ssrc;
    cfg.video_ssrc = video_ssrc;
    cfg.emit_packet = emit_packet;
    cfg.event = on_event;
    cfg.user = e;
    return call_controller_init(&e->ctrl, &cfg);
}

static void make_key(hal_u8 key[CALL_KEY_SIZE])
{
    hal_size i;
    for (i = 0u; i < CALL_KEY_SIZE; i++) key[i] = (hal_u8)((i * 37u + 11u) & 0xffu);
}

static void handshake_pair(endpoint *a, endpoint *b)
{
    CHECK(call_controller_start(&a->ctrl) == HAL_OK, "caller start");
    CHECK(pump(a, b) == HAL_OK, "initial setup pump");
}

int main(void)
{
    hal_u8 key[CALL_KEY_SIZE];
    hal_u8 packet[4096];
    hal_size packet_len;
    char json[2048];
    hal_size json_len;
    int rc;

    hal_sim_reset();
    make_key(key);
    endpoint_reset(&ep_a);
    endpoint_reset(&ep_b);
    endpoint_reset(&ep_c);
    endpoint_reset(&ep_d);

    CHECK(init_endpoint(&ep_a, key, "callerU", "callerPwd", "AA:BB:CC:DD",
                        1111u, 1112u, HAL_TRUE) == HAL_OK, "init caller");
    CHECK(init_endpoint(&ep_b, key, "calleeU", "calleePwd", "11:22:33:44",
                        2222u, 2223u, HAL_FALSE) == HAL_OK, "init callee");
    CHECK(ep_a.ctrl.ready && ep_b.ctrl.ready, "controllers ready");
    CHECK(strcmp(ep_a.ctrl.exchange_id, ep_b.ctrl.exchange_id) != 0, "exchange ids differ");
    CHECK(call_controller_set_media_ready(&ep_a.ctrl) == HAL_ERR_INVAL,
          "media-ready before remote setup rejected");
    CHECK(call_controller_start(&ep_b.ctrl) == HAL_OK && ep_b.queue_count == 0,
          "callee start is a no-op");

    CHECK(call_controller_start(&ep_a.ctrl) == HAL_OK, "caller start");
    CHECK(deliver(&ep_a, &ep_b) == HAL_OK, "initial setup delivered");
    CHECK(ep_b.setup_events == 1 && ep_b.queue_count == 2,
          "callee receives setup and emits passive setup plus ack");
    CHECK(strcmp(ep_b.ctrl.remote_ufrag, "callerU") == 0
          && strcmp(ep_b.ctrl.remote_pwd, "callerPwd") == 0
          && strcmp(ep_b.ctrl.remote_fp, "AA:BB:CC:DD") == 0, "callee remote params");
    CHECK(strcmp(ep_b.ctrl.local_setup, "passive") == 0, "callee local setup role");
    CHECK(pump(&ep_a, &ep_b) == HAL_OK, "setup replies pump");
    CHECK(ep_a.ctrl.remote_setup_known && ep_b.ctrl.remote_setup_known, "both remote setup known");
    CHECK(strcmp(ep_a.ctrl.remote_ufrag, "calleeU") == 0
          && strcmp(ep_a.ctrl.remote_fp, "11:22:33:44") == 0, "caller remote params");
    CHECK(ep_a.setup_events == 1 && ep_b.setup_events == 1, "one setup event each");
    CHECK(call_controller_start(&ep_a.ctrl) == HAL_OK && ep_a.queue_count == 0,
          "repeat caller start is a no-op");

    CHECK(call_controller_add_candidate(&ep_a.ctrl, "candidate:caller") == HAL_OK
          && ep_a.queue_count == 1, "caller candidate queued");
    CHECK(call_controller_add_candidate(&ep_b.ctrl, "candidate:callee") == HAL_OK
          && ep_b.queue_count == 1, "callee candidate queued");
    CHECK(pump(&ep_a, &ep_b) == HAL_OK, "candidate pump");
    CHECK(ep_a.candidate_events == 1 && strcmp(ep_a.last_candidate, "candidate:callee") == 0,
          "caller got callee candidate");
    CHECK(ep_b.candidate_events == 1 && strcmp(ep_b.last_candidate, "candidate:caller") == 0,
          "callee got caller candidate");

    CHECK(call_controller_set_media_ready(&ep_a.ctrl) == HAL_OK
          && call_controller_set_media_ready(&ep_b.ctrl) == HAL_OK, "both media ready");
    CHECK(ep_a.queue_count == 1 && ep_b.queue_count == 1, "both emit an offer");
    CHECK(pump(&ep_a, &ep_b) == HAL_OK, "negotiation pump");
    CHECK(ep_a.ctrl.negotiated && ep_b.ctrl.negotiated, "both negotiated");
    CHECK(ep_a.negotiated_events == 1 && ep_b.negotiated_events == 1,
          "one negotiation event each");
    CHECK(ep_a.ctrl.peer_audio_ssrc == 2222u && ep_a.ctrl.peer_video_ssrc == 2223u,
          "caller captured callee SSRCs");
    CHECK(ep_b.ctrl.peer_audio_ssrc == 1111u && ep_b.ctrl.peer_video_ssrc == 1112u,
          "callee captured caller SSRCs");
    CHECK(!ep_a.overflow && !ep_b.overflow, "packet queues did not overflow");
    CHECK(ep_a.queue_count == 0 && ep_b.queue_count == 0, "handshake queues drained");

    /* MediaState goes through the same channel and raises the event. */
    CHECK(call_signal_build_media_state(HAL_TRUE, HAL_FALSE, "inactive", 0, "inactive",
                                        json, sizeof(json), &json_len) == HAL_OK,
          "build media state");
    rc = call_control_send_message(&ep_a.ctrl.control, json, json_len, packet,
                                   sizeof(packet), &packet_len);
    CHECK(rc == HAL_OK && call_controller_handle_packet(&ep_b.ctrl, packet, packet_len) == HAL_OK,
          "MediaState handled");
    CHECK(ep_b.media_events == 1 && ep_b.muted == 1, "MediaState event");
    CHECK(pump(&ep_a, &ep_b) == HAL_OK, "MediaState ack pump");
    CHECK(ep_b.ctrl.remote_media_known && ep_b.ctrl.remote_media.muted == 1,
          "MediaState stored");

    /* Remote offer arriving before the local host is ready to negotiate. */
    CHECK(init_endpoint(&ep_c, key, "cU", "cP", "CC:CC", 3333u, 3334u, HAL_TRUE) == HAL_OK
          && init_endpoint(&ep_d, key, "dU", "dP", "DD:DD", 4444u, 4445u, HAL_FALSE) == HAL_OK,
          "init second pair");
    handshake_pair(&ep_c, &ep_d);
    CHECK(pump(&ep_c, &ep_d) == HAL_OK, "second setup pump");
    CHECK(call_controller_set_media_ready(&ep_c.ctrl) == HAL_OK && ep_c.queue_count == 1,
          "first offer from c");
    CHECK(deliver(&ep_c, &ep_d) == HAL_OK, "early remote offer delivered");
    CHECK(ep_d.ctrl.have_pending_remote_offer && !ep_d.ctrl.negotiated,
          "d holds remote offer without negotiating");
    CHECK(ep_d.queue_count == 1, "d only queued the ack");
    CHECK(call_controller_set_media_ready(&ep_d.ctrl) == HAL_OK && ep_d.ctrl.negotiated,
          "d answers pending offer when ready");
    CHECK(ep_d.negotiated_events == 1, "d negotiation event after answer");
    CHECK(ep_d.queue_count == 3, "ack, echoed answer, independent offer");
    CHECK(call_controller_handle_packet(&ep_c.ctrl, ep_d.packets[0], ep_d.lens[0]) == HAL_OK
          && call_controller_handle_packet(&ep_c.ctrl, ep_d.packets[1], ep_d.lens[1]) == HAL_OK,
          "receive ack and answer before peer offer");
    CHECK(ep_c.ctrl.negotiated && !ep_c.ctrl.peer_audio_ssrc,
          "echoed local audio SSRC does not bind incoming audio");
    CHECK(deliver(&ep_c, &ep_d) == HAL_OK, "ack the answer");
    CHECK(call_controller_handle_packet(&ep_c.ctrl, ep_d.packets[2], ep_d.lens[2]) == HAL_OK,
          "late peer offer received");
    ep_d.queue_count = 0;
    CHECK(ep_c.ctrl.peer_audio_pt == 111 && ep_c.queue_count > 0,
          "late offer supplies Opus and gets answered");
    CHECK(pump(&ep_c, &ep_d) == HAL_OK, "pending-offer pump");
    CHECK(ep_c.ctrl.negotiated && ep_c.negotiated_events == 1, "c negotiated from d reply");
    CHECK(ep_c.ctrl.peer_audio_ssrc == 4444u && ep_d.ctrl.peer_audio_ssrc == 3333u,
          "second pair peer SSRCs");
    CHECK(!ep_c.overflow && !ep_d.overflow, "second pair queues did not overflow");

    /* A peer can assign a different dynamic Opus payload on its own stream. */
    CHECK(call_signal_build_audio_answer("2147483648", 4444u, 109, json, sizeof(json),
                                         &json_len) == HAL_OK, "build updated audio offer");
    rc = call_control_send_message(&ep_d.ctrl.control, json, json_len, packet,
                                   sizeof(packet), &packet_len);
    CHECK(rc == HAL_OK && call_controller_handle_packet(&ep_c.ctrl, packet, packet_len) == HAL_OK,
          "receive updated offer");
    CHECK(ep_c.ctrl.peer_audio_pt == 109 && ep_c.ctrl.peer_audio_ssrc == 4444u
          && ep_c.negotiated_events == 1, "update peer codec without restarting media");

    /* Garbage must be rejected without changing controller state. */
    memset(packet, 0, sizeof(packet));
    CHECK(call_controller_handle_packet(&ep_a.ctrl, packet, 32u) == HAL_ERR_INVAL,
          "garbage packet rejected");
    CHECK(call_controller_handle_packet(&ep_a.ctrl, packet, 20u) == HAL_ERR_INVAL,
          "short packet rejected");

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d controller checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d call-controller checks\n", checks_run);
    return 0;
}
