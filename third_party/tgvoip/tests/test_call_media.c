/*
 * Two-endpoint call_media integration test.
 *
 * The session under test owns no sockets or audio devices.  This harness gives
 * each endpoint in-memory signaling/UDP queues and the simulator's 20 ms audio
 * rings, then drives the whole stack: V2 signaling -> host-candidate ICE ->
 * DTLS-SRTP -> SRTP/RTP -> Opus -> jitter -> speaker.  No live network or
 * credentials are involved.
 */
#include "call_media.h"
#include "hal.h"
#include "hal_sim.h"

#include <stdio.h>
#include <string.h>

#define QMAX 64
#define PKTMAX 4096
#define FRAMES 120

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

typedef struct endpoint {
    call_media media;
    pktq signaling_in;
    pktq udp_in;
    hal_audio *audio;
    hal_addr local;
    struct endpoint *peer;
    hal_u32 events[16];
    int event_count;
} endpoint;

static endpoint ep_caller;
static endpoint ep_callee;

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
    if (q->count == 0) {
        if (len != NULL) *len = 0u;
        return HAL_ERR_AGAIN;
    }
    if (q->len[0] > cap) return HAL_ERR_INVAL;
    memcpy(data, q->data[0], q->len[0]);
    if (len != NULL) *len = q->len[0];
    if (q->count > 1) {
        memmove(q->data[0], q->data[1], (size_t)(q->count - 1) * sizeof(q->data[0]));
        memmove(q->len, q->len + 1, (size_t)(q->count - 1) * sizeof(q->len[0]));
    }
    q->count--;
    return HAL_OK;
}

static int signaling_send(void *ctx, const hal_u8 *packet, hal_size len)
{
    endpoint *e = (endpoint *)ctx;
    return queue_push(&e->peer->signaling_in, packet, len);
}

static int udp_send(void *ctx, const hal_addr *to, const void *data, hal_size len)
{
    endpoint *e = (endpoint *)ctx;

    /* Tiny fake STUN server: reply to plain Binding probes sent to
     * 10.0.0.99:3478 with a mapped address.  All other datagrams go to the
     * peer endpoint as before. */
    if (to != NULL && to->port == 3478u && len >= 20u) {
        hal_u8 response[128];
        hal_size response_len = 0u;
        hal_addr mapped;
        const hal_u8 *packet = (const hal_u8 *)data;

        memset(&mapped, 0, sizeof(mapped));
        mapped.family = HAL_ADDR_IPV4;
        mapped.ip[0] = 203u; mapped.ip[1] = 0u; mapped.ip[2] = 113u; mapped.ip[3] = 7u;
        mapped.port = 54321u;
        if (ice_stun_build_response(packet + 8u, &mapped, "stun-test",
                                    response, sizeof(response), &response_len) == HAL_OK)
            return queue_push(&e->udp_in, response, response_len);
        return HAL_OK;
    }
    return queue_push(&e->peer->udp_in, data, len);
}

static int udp_recv(void *ctx, hal_addr *from, void *buf, hal_size cap, hal_size *len)
{
    endpoint *e = (endpoint *)ctx;
    int rc = queue_pop(&e->udp_in, buf, cap, len);
    if (rc == HAL_OK) *from = e->peer->local;
    return rc;
}

static int mic_read(void *ctx, hal_s16 *frame)
{
    endpoint *e = (endpoint *)ctx;
    return hal_audio_mic_read(e->audio, frame);
}

static int spk_write(void *ctx, const hal_s16 *frame)
{
    endpoint *e = (endpoint *)ctx;
    return hal_audio_spk_write(e->audio, frame);
}

static hal_u32 now_cb(void *ctx)
{
    (void)ctx;
    return hal_now_ms();
}

static void event_cb(void *ctx, call_media_event event, int detail)
{
    endpoint *e = (endpoint *)ctx;
    (void)detail;
    if (e->event_count < 16) e->events[e->event_count++] = (hal_u32)event;
}

static int pump_signaling(void)
{
    int round;
    int moved;

    for (round = 0; round < 400; round++) {
        hal_u8 packet[PKTMAX];
        hal_size len = 0u;
        int rc;

        moved = 0;
        while (queue_pop(&ep_caller.signaling_in, packet, sizeof(packet), &len) == HAL_OK) {
            rc = call_media_handle_signaling(&ep_caller.media, packet, len);
            if (rc != HAL_OK) {
                fprintf(stderr, "caller signaling rc=%d\n", rc);
                return rc;
            }
            moved = 1;
        }
        while (queue_pop(&ep_callee.signaling_in, packet, sizeof(packet), &len) == HAL_OK) {
            rc = call_media_handle_signaling(&ep_callee.media, packet, len);
            if (rc != HAL_OK) {
                fprintf(stderr, "callee signaling rc=%d\n", rc);
                return rc;
            }
            moved = 1;
        }
        if (!moved) break;
    }
    return HAL_OK;
}

static void fill_tone(hal_s16 *pcm, hal_u32 samples, hal_u32 *phase,
                      hal_u32 increment, long amplitude)
{
    hal_u32 i;
    long p;
    long v;

    for (i = 0; i < samples; i++) {
        *phase = (*phase + increment) % 1000u;
        p = (long)*phase;
        if (p < 500) v = -amplitude + (p * (2 * amplitude)) / 1000;
        else v = amplitude - ((p - 500) * (2 * amplitude)) / 1000;
        pcm[i] = (hal_s16)v;
    }
}

static unsigned long abs_sum(const hal_s16 *pcm, hal_u32 samples)
{
    unsigned long sum = 0;
    hal_u32 i;
    long v;

    for (i = 0; i < samples; i++) {
        v = (long)pcm[i];
        if (v < 0) v = -v;
        sum += (unsigned long)v;
    }
    return sum;
}

static int setup_endpoint(endpoint *e, endpoint *peer, int caller,
                          hal_u8 last, hal_u16 port, const hal_u8 key[CALL_KEY_SIZE])
{
    call_media_io io;
    hal_audio_config audio_cfg;
    int rc;

    memset(e, 0, sizeof(*e));
    e->peer = peer;
    memset(&e->local, 0, sizeof(e->local));
    e->local.family = HAL_ADDR_IPV4;
    e->local.ip[0] = 10u; e->local.ip[1] = 0u; e->local.ip[2] = 0u;
    e->local.ip[3] = last;
    e->local.port = port;

    memset(&audio_cfg, 0, sizeof(audio_cfg));
    audio_cfg.sample_rate = HAL_AUDIO_RATE_16000;
    audio_cfg.frame_ms = HAL_AUDIO_FRAME_MS;
    audio_cfg.mic_ring_frames = 12u;
    audio_cfg.spk_ring_frames = 12u;
    rc = hal_audio_open(&e->audio, &audio_cfg);
    if (rc != HAL_OK) return rc;
    rc = hal_audio_start(e->audio);
    if (rc != HAL_OK) return rc;

    memset(&io, 0, sizeof(io));
    io.ctx = e;
    io.signaling_send = signaling_send;
    io.udp_send = udp_send;
    io.udp_recv = udp_recv;
    io.audio_mic_read = mic_read;
    io.audio_spk_write = spk_write;
    io.now_ms = now_cb;
    io.event = event_cb;
    return call_media_init(&e->media, key, caller, &e->local, &io);
}

int main(void)
{
    hal_u8 key[CALL_KEY_SIZE];
    hal_s16 mic_a[CALL_MEDIA_FRAME_SAMPLES];
    hal_s16 mic_b[CALL_MEDIA_FRAME_SAMPLES];
    hal_s16 spk[CALL_MEDIA_FRAME_SAMPLES];
    hal_u32 phase_a = 0u;
    hal_u32 phase_b = 0u;
    hal_addr stun;
    hal_u8 tx[ICE_STUN_TX_LEN];
    hal_u8 probe[20];
    hal_size probe_len = 0u;
    unsigned long energy_a = 0;
    unsigned long energy_b = 0;
    hal_u32 samples_a = 0u;
    hal_u32 samples_b = 0u;
    int i;
    int rc;

    for (i = 0; i < (int)CALL_KEY_SIZE; i++) key[i] = (hal_u8)((i * 31 + 7) & 0xff);
    hal_sim_reset();
    hal_sim_set_now_ms(1000u);
    memset(&stun, 0, sizeof(stun));
    stun.family = HAL_ADDR_IPV4;
    stun.ip[0] = 10u; stun.ip[1] = 0u; stun.ip[2] = 0u; stun.ip[3] = 99u;
    stun.port = 3478u;
    memset(tx, 0x5a, sizeof(tx));
    CHECK(ice_stun_build_binding_probe(tx, probe, sizeof(probe), &probe_len) == HAL_OK
          && probe_len == 20u && probe[0] == 0u && probe[1] == 1u
          && memcmp(probe + 8u, tx, sizeof(tx)) == 0,
          "plain STUN Binding probe builder");

    CHECK(call_media_init(NULL, key, 1, NULL, NULL) == HAL_ERR_INVAL,
          "null session init rejected");

    rc = setup_endpoint(&ep_caller, &ep_callee, 1, 1u, 40000u, key);
    CHECK(rc == HAL_OK, "caller endpoint init");
    rc = setup_endpoint(&ep_callee, &ep_caller, 0, 2u, 40001u, key);
    CHECK(rc == HAL_OK, "callee endpoint init");
    if (call_media_has_failed(&ep_caller.media) || call_media_has_failed(&ep_callee.media)) {
        fprintf(stderr, "setup failed\n");
        return 1;
    }
    CHECK(call_media_set_stun_server(&ep_caller.media, &stun) == HAL_OK
          && call_media_set_stun_server(&ep_callee.media, &stun) == HAL_OK,
          "STUN server configured for both endpoints");
    CHECK(ep_caller.media.audio_ssrc != 0u && ep_caller.media.video_ssrc != 0u,
          "caller SSRCs are non-zero");
    CHECK(ep_callee.media.audio_ssrc != 0u && ep_callee.media.video_ssrc != 0u,
          "callee SSRCs are non-zero");
    CHECK(strstr(ep_caller.media.cert_pem, "BEGIN CERTIFICATE") != NULL
          && strstr(ep_caller.media.key_pem, "PRIVATE KEY") != NULL,
          "caller runtime identity exists");
    CHECK(strstr(ep_callee.media.cert_pem, "BEGIN CERTIFICATE") != NULL
          && strstr(ep_callee.media.key_pem, "PRIVATE KEY") != NULL,
          "callee runtime identity exists");

    CHECK(call_media_start(&ep_caller.media) == HAL_OK, "caller start emits setup");
    CHECK(call_media_start(&ep_callee.media) == HAL_OK, "callee start is a no-op");
    CHECK(pump_signaling() == HAL_OK, "initial signaling pump");
    CHECK(ep_caller.media.ctrl.remote_setup_known
          && ep_callee.media.ctrl.remote_setup_known,
          "both know the remote setup");

    for (i = 0; i < 1200; i++) {
        if (call_media_has_failed(&ep_caller.media)
            || call_media_has_failed(&ep_callee.media)) break;
        rc = call_media_tick(&ep_caller.media, hal_now_ms());
        if (rc == HAL_OK) rc = call_media_tick(&ep_callee.media, hal_now_ms());
        if (rc != HAL_OK) break;
        rc = pump_signaling();
        if (rc != HAL_OK) break;
        if (call_media_is_media_active(&ep_caller.media)
            && call_media_is_media_active(&ep_callee.media)) break;
        hal_sim_advance_ms(20u);
    }
    CHECK(!call_media_has_failed(&ep_caller.media)
          && !call_media_has_failed(&ep_callee.media), "no handshake failure");
    CHECK(ep_caller.media.local_candidate_sent && ep_callee.media.local_candidate_sent,
          "both sent explicit host candidates");
    CHECK(ep_caller.media.gather_done && ep_callee.media.gather_done
          && ep_caller.media.reflexive_valid && ep_callee.media.reflexive_valid,
          "both learned a server-reflexive address");
    CHECK(ep_caller.media.srflx_candidate_sent && ep_callee.media.srflx_candidate_sent,
          "both advertised a srflx candidate");
    CHECK(ep_caller.media.ice_selected_seen && ep_callee.media.ice_selected_seen,
          "both ICE agents selected a pair");
    CHECK(ep_caller.media.dtls_done && ep_callee.media.dtls_done,
          "both DTLS handshakes completed");
    CHECK(ep_caller.media.negotiated && ep_callee.media.negotiated,
          "both negotiated channels");
    CHECK(call_media_is_media_active(&ep_caller.media)
          && call_media_is_media_active(&ep_callee.media),
          "both media loops active");
    if (call_media_has_failed(&ep_caller.media) || call_media_has_failed(&ep_callee.media)) {
        fprintf(stderr, "caller failed=%d rc=%d, callee failed=%d rc=%d\n",
                ep_caller.media.failed, ep_caller.media.failed_rc,
                ep_callee.media.failed, ep_callee.media.failed_rc);
    }

    for (i = 0; i < FRAMES; i++) {
        fill_tone(mic_a, CALL_MEDIA_FRAME_SAMPLES, &phase_a, 23u, 12000L);
        fill_tone(mic_b, CALL_MEDIA_FRAME_SAMPLES, &phase_b, 47u, 8000L);
        if (hal_sim_audio_push_mic(ep_caller.audio, mic_a) != HAL_OK) break;
        if (hal_sim_audio_push_mic(ep_callee.audio, mic_b) != HAL_OK) break;
        rc = call_media_tick(&ep_caller.media, hal_now_ms());
        if (rc == HAL_OK) rc = call_media_tick(&ep_callee.media, hal_now_ms());
        if (rc != HAL_OK) break;
        if (pump_signaling() != HAL_OK) break;
        while (hal_sim_audio_pop_spk(ep_caller.audio, spk) == HAL_OK) {
            energy_a += abs_sum(spk, CALL_MEDIA_FRAME_SAMPLES);
            samples_a += CALL_MEDIA_FRAME_SAMPLES;
        }
        while (hal_sim_audio_pop_spk(ep_callee.audio, spk) == HAL_OK) {
            energy_b += abs_sum(spk, CALL_MEDIA_FRAME_SAMPLES);
            samples_b += CALL_MEDIA_FRAME_SAMPLES;
        }
        hal_sim_advance_ms(20u);
    }

    CHECK(ep_caller.media.frames_sent >= 30u && ep_callee.media.frames_sent >= 30u,
          "both sides encoded and sent audio frames");
    CHECK(ep_caller.media.rtp_received >= 15u && ep_callee.media.rtp_received >= 15u,
          "both sides unprotect and receive RTP/Opus");
    CHECK(ep_caller.media.frames_played >= 15u && ep_callee.media.frames_played >= 15u,
          "both jitter buffers drove the speaker");
    CHECK(samples_a >= CALL_MEDIA_FRAME_SAMPLES * 10u
          && energy_a / samples_a > 100ul, "caller speaker received audible tone");
    CHECK(samples_b >= CALL_MEDIA_FRAME_SAMPLES * 10u
          && energy_b / samples_b > 100ul, "callee speaker received audible tone");
    CHECK(ep_caller.media.rtp_drops < ep_caller.media.rtp_received
          && ep_callee.media.rtp_drops < ep_callee.media.rtp_received,
          "most media packets survived the whole path");
    CHECK(!call_media_has_failed(&ep_caller.media)
          && !call_media_has_failed(&ep_callee.media), "media run did not fail");

    printf("  caller: sent=%u received=%u played=%u drops=%u energy=%lu/%u\n",
           ep_caller.media.frames_sent, ep_caller.media.rtp_received,
           ep_caller.media.frames_played, ep_caller.media.rtp_drops,
           energy_a, samples_a);
    printf("  callee: sent=%u received=%u played=%u drops=%u energy=%lu/%u\n",
           ep_callee.media.frames_sent, ep_callee.media.rtp_received,
           ep_callee.media.frames_played, ep_callee.media.rtp_drops,
           energy_b, samples_b);

    call_media_destroy(&ep_caller.media);
    hal_audio_stop(ep_caller.audio);
    hal_audio_close(ep_caller.audio);
    call_media_destroy(&ep_callee.media);
    hal_audio_stop(ep_callee.audio);
    hal_audio_close(ep_callee.audio);

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d call-media checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d call-media checks\n", checks_run);
    return 0;
}
