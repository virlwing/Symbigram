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
#include "mbedtls_compat.h"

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
    hal_u8 registered[16];
    int hellos;
    int event_count, permission, corrupted, authenticated_requests;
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

/* Independent fixture for alice:test:pass. Only relay-to-relay traffic
 * reaches the peer. Both allocations use port 50000 on different IPs. */
static int relay_mode, refreshed, released, forwarded, blocked;
static hal_addr server;
static const hal_u8 key16[16] = {
    0x8d,0x67,0xe4,0x87,0xa9,0x2c,0x59,0xbf,
    0xa4,0x71,0x70,0x52,0xd3,0x45,0xef,0xf7
};

static int fake_turn(endpoint *e, const hal_u8 *p, hal_size len)
{
    static const hal_u8 challenge[] = {
        0,9,0,4,0,0,4,1, 0,20,0,4,'t','e','s','t',
        0,21,0,4,'a','b','c','d'
    };
    static const hal_u8 relay[] = {0,22,0,8,0,1,0xe2,0x42,0xe1,0x12,0xa6,0x42};
    static const hal_u8 life[] = {0,13,0,4,0,0,0,2};
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    hal_u8 r[PKTMAX], digest[20];
    hal_size n = 20u, i;
    int permitted = 0;
    if (len < 20u || len > sizeof(r) || p[0] || 20u + 256u*p[2] + p[3] != len)
        return HAL_ERR_INVAL;
    memcpy(r, p, 20u);
    r[0] = 1;
    if (p[1] == 0x16u) {
        if (len < 36u || !e->permission || !e->peer->permission ||
            p[21] != 18 || p[33] != 19 || memcmp(p + 24, relay + 4, 7u) ||
            p[31] != (0x42u ^ e->peer->local.ip[3])) return HAL_OK;
        memcpy(r, p, len);
        r[1] = 0x17;
        r[31] = (hal_u8)(0x42u ^ e->local.ip[3]);
        forwarded++;
        return queue_push(&e->peer->udp_in, r, len);
    }
    if (p[1] == 3 && len == 36u) {
        if (p[21] != 25 || p[24] != 17) return HAL_ERR_INVAL;
        r[1] = 0x13;
        r[3] = sizeof(challenge);
        memcpy(r + 20, challenge, sizeof(challenge));
        return queue_push(&e->udp_in, r, 20u + sizeof(challenge));
    }
    if (len < 44u || p[len-23] != 8 || p[len-21] != 20 ||
        mbedtls_md_hmac(md, key16, 16u, p, len-24u, digest) ||
        memcmp(digest, p+len-20u, 20u)) return HAL_ERR_INVAL;
    if (p[1] == 3) {
        e->authenticated_requests++;
        memcpy(r + n, relay, 12u);
        r[n+11] ^= e->local.ip[3];
        n += 12u;
        memcpy(r + n, relay, 12u);
        r[n+1] = 32;
        n += 12u;
    } else if (p[1] == 8) {
        for (i = 20u; i + 12u <= len && p[i+1] == 18; i += 12u)
            if (!memcmp(p+i+4, relay+4, 7u) &&
                p[i+11] == (0x42u ^ e->peer->local.ip[3])) permitted = 1;
        e->permission = permitted;
    } else if (p[1] == 4) {
        if (!p[26] && !p[27]) { released++; return HAL_OK; }
        refreshed++;
    } else return HAL_ERR_INVAL;
    if (p[1] != 8) {
        memcpy(r+n, life, 8u);
        n += 8u;
    }
    r[3] = (hal_u8)(n + 4u);
    r[n] = 0; r[n+1] = 8; r[n+2] = 0; r[n+3] = 20;
    if (mbedtls_md_hmac(md, key16, 16u, r, n, r+n+4)) return HAL_ERR_IO;
    if (p[1] == 3 && !e->corrupted) {
        /* Drop the first legitimate answer. A forged MAC must not suffice. */
        r[n+4] ^= 1u;
        e->corrupted = 1;
    }
    return queue_push(&e->udp_in, r, n+24u);
}

/* Echo the special control marker, then forward intact addressed frames.
 * Drop the first hello so premature advertising and missing retries fail. */
static int lose_caller_ack, delayed_peer;
static int fake_reflector(endpoint *e, const hal_u8 *p, hal_size n)
{
    static const hal_u8 suffix[24] = {
        255,255,255,255,255,255,255,255,255,255,255,255,254,255,255,255,
        0,0,0,0,0,0,0,123
    };
    hal_size payload;
    if (n == 40u && !memcmp(p+16, suffix, 24u)) {
        if (++e->hellos == 1) return HAL_OK;
        memcpy(e->registered, p, 16u);
        if (lose_caller_ack && e == &ep_caller) return HAL_OK;
        return queue_push(&e->udp_in, p, 28u);
    }
    if (delayed_peer && n >= 24u) {
        /* First signalled interface never answers. The real one comes up
         * well after all seven of the original probes would be exhausted. */
        if (hal_now_ms() < 4000u || (e == &ep_caller && p[12] == 42 &&
            !p[13] && !p[14] && !p[15])) return HAL_OK;
    }
    if (n < 24u || memcmp(e->peer->registered, p, 16u) ||
        memcmp(e->registered+12, p+16, 4u) || p[20] || p[21]) return HAL_ERR_INVAL;
    payload = (hal_size)p[22]*256u + p[23];
    if (!payload || n != 24u + ((payload+3u)&~3u)) return HAL_ERR_INVAL;
    forwarded++;
    return queue_push(&e->peer->udp_in, p, n);
}

static int udp_send(void *ctx, const hal_addr *to, const void *data, hal_size len)
{
    endpoint *e = (endpoint *)ctx;

    if (relay_mode == 2) {
        if (to->port == 598 && !memcmp(to->ip, server.ip, 4u)) return HAL_OK;
        if (to->port != server.port || memcmp(to->ip, server.ip, 4u)) {
            blocked++;
            return HAL_ERR_IO;
        }
        return fake_reflector(e, (const hal_u8 *)data, len);
    }
    if (relay_mode && to->port == server.port)
        return fake_turn(e, (const hal_u8 *)data, len);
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
    if (relay_mode) { blocked++; return HAL_OK; }
    return queue_push(&e->peer->udp_in, data, len);
}

static int udp_recv(void *ctx, hal_addr *from, void *buf, hal_size cap, hal_size *len)
{
    endpoint *e = (endpoint *)ctx;
    int rc = queue_pop(&e->udp_in, buf, cap, len);
    if (rc == HAL_OK) *from = relay_mode ? server : e->peer->local;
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

static int silence_udp(void *ctx, const hal_addr *to, const void *data, hal_size len)
{
    (void)ctx; (void)to; (void)data; (void)len;
    return HAL_OK;
}

static int speaker_result;
static int broken_speaker(void *ctx, const hal_s16 *frame)
{
    (void)ctx; (void)frame;
    return speaker_result;
}

enum scenario { NORMAL, NO_ANSWER, EARLY_LOSS, NO_OUTPUT, BLOCKED_OUTPUT };
static enum scenario scenario;

static int run_call(void)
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
    if (relay_mode == 2) {
        static const hal_u8 tag[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        server = stun;
        server.port = 598;
        CHECK(call_media_set_reflector(&ep_caller.media, &server, 1, tag) == HAL_OK &&
              call_media_set_reflector(&ep_callee.media, &server, 1, tag) == HAL_OK,
              "configure unreachable primary reflector");
        CHECK(call_media_set_reflector(&ep_caller.media, &server, 2, tag) == HAL_ERR_INVAL,
              "reject duplicate endpoint");
        server.port = 599;
        CHECK(call_media_set_reflector(&ep_caller.media, &server, 1, tag) == HAL_ERR_INVAL,
              "reject duplicate relay id");
        ep_caller.media.relay_only = ep_callee.media.relay_only = 1;
        CHECK(call_media_set_reflector(&ep_caller.media, &server, 3, tag) == HAL_OK &&
              call_media_set_reflector(&ep_callee.media, &server, 3, tag) == HAL_OK,
              "configure reflector");
        if (delayed_peer) {
            reflector_port *r = &ep_caller.media.reflectors[1];
            const char *stale = "candidate:4 1 udp 100 reflector-3-42.reflector 599 typ relay";
            CHECK(reflector_candidate(r, stale) == HAL_OK &&
                  reflector_candidate(r, stale) == HAL_OK && r->ice.check_count == 1,
                  "deduplicate an inactive interface");
        }
        CHECK(reflector_candidate(&ep_caller.media.reflectors[1],
              "candidate:4 1 udp 100 reflector-1-42.reflector 599 typ relay") == HAL_ERR_INVAL &&
              reflector_candidate(&ep_caller.media.reflectors[1],
              "candidate:4 1 udp 100 reflector-3-4294967296.reflector 599 typ relay") == HAL_ERR_INVAL,
              "reject mismatched reflector ID and overflowing tag");
    } else if (relay_mode) {
        server = stun;
        server.port = 3479u;
        CHECK(call_media_set_turn_server(&ep_caller.media, &server, "reflector", "pass")
              == HAL_ERR_INVAL, "reject proprietary relay");
        CHECK(call_media_set_turn_server(&ep_caller.media, &server, "alice", "pass") == HAL_OK &&
              call_media_set_turn_server(&ep_callee.media, &server, "alice", "pass") == HAL_OK,
              "TURN configured");
    }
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
    if (scenario == NO_ANSWER) {
        hal_sim_advance_ms(CALL_MEDIA_SETUP_MS);
        CHECK(call_media_tick(&ep_caller.media, hal_now_ms()) == HAL_ERR_TIMEOUT &&
              call_media_has_failed(&ep_caller.media), "no peer setup times out");
        goto done;
    }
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
    if (relay_mode == 2) {
        CHECK(!ep_caller.media.local_candidate_sent && !ep_callee.media.local_candidate_sent &&
              !ep_caller.media.gather_attempts && !ep_callee.media.gather_attempts && !blocked,
              "relay-only mode suppresses host signaling, STUN and direct UDP");
        CHECK(ep_caller.media.reflectors[0].attempts >= 2 &&
              !ep_caller.media.reflectors[0].advertised, "silent primary is never advertised");
        CHECK(ep_caller.hellos >= 2 && ep_callee.hellos >= 2 &&
              ep_caller.media.reflectors[1].ice.selected && ep_callee.media.reflectors[1].ice.selected,
              "reflector handshake retries and nomination");
        if (delayed_peer) {
            const ice_agent *a = &ep_caller.media.reflectors[1].ice;
            CHECK(a->check_count == 2 && a->packet_tag == a->checks[1].tag &&
                  a->checks[1].attempts > 4 && a->successes && a->requests,
                  "late second tag succeeds with bidirectional relay checks");
        }
        if (lose_caller_ack) {
            const reflector_port *matched = &ep_caller.media.reflectors[1];
            CHECK(matched->hello_sent >= 3 && matched->checks_sent &&
                  matched->ready && !matched->hello_replies && matched->framed_packets && matched->ice.selected,
                  "matched relay succeeds through authenticated ICE without caller hello replies");
        }
    } else {
        CHECK(ep_caller.media.local_candidate_sent && ep_callee.media.local_candidate_sent,
              "both sent explicit host candidates");
        CHECK(ep_caller.media.gather_done && ep_callee.media.gather_done
              && ep_caller.media.reflexive_valid && ep_callee.media.reflexive_valid,
              "both learned a server-reflexive address");
        CHECK(ep_caller.media.srflx_candidate_sent && ep_callee.media.srflx_candidate_sent,
              "both advertised a srflx candidate");
    }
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

    /* Receive-only interval first, then start both microphones. */
    for (i = 0; i < 10; ++i) {
        hal_u32 before = ep_caller.media.frames_played;
        hal_sim_advance_ms(i == 2 ? 40u : (i == 3 ? 0u : 20u));
        if (call_media_tick(&ep_caller.media, hal_now_ms()) != HAL_OK ||
            call_media_tick(&ep_callee.media, hal_now_ms()) != HAL_OK) break;
        if (i == 2) CHECK(ep_caller.media.frames_played == before + 2u,
                          "late timer catches up one speaker block");
        if (i == 3) CHECK(ep_caller.media.frames_played == before,
                          "early timer does not consume future audio");
    }
    CHECK(ep_caller.media.rtcp.rr_received && ep_callee.media.rtcp.rr_received,
          "SRTCP receiver reports before capture");
    for (i = 0; i < FRAMES; i++) {
        if (scenario == EARLY_LOSS) {
            if (i == 1) ep_callee.media.io.udp_send = silence_udp;
            if (i == 13) ep_callee.media.io.udp_send = udp_send;
        }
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

    CHECK(ep_caller.media.rtcp.sr_received && ep_callee.media.rtcp.sr_received &&
          ep_caller.media.rtcp.peer_packets && ep_callee.media.rtcp.peer_octets,
          "SRTCP sender reports and payload statistics");
    CHECK(ep_caller.media.rtcp.blocks && ep_callee.media.rtcp.blocks &&
          !ep_caller.media.rtcp.drops && !ep_callee.media.rtcp.drops,
          "authenticated reception blocks both ways");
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

    if (scenario == EARLY_LOSS) {
        call_media *a = &ep_caller.media;
        CHECK(voip_jitter_decoded_packets(a->jitter) > 90u &&
              voip_jitter_drop_count(a->jitter) == 1u, "restart partial prefill after early gap");
        /* Drain already queued peer traffic, then simulate a disconnected path. */
        CHECK(call_media_tick(a, hal_now_ms()) == HAL_OK, "drain last peer packets");
        hal_sim_advance_ms(CALL_MEDIA_IDLE_MS);
        CHECK(call_media_tick(a, hal_now_ms()) == HAL_ERR_TIMEOUT &&
              !call_media_is_media_active(a), "lost peer stops media");
        goto done;
    }
    if (scenario == NO_OUTPUT || scenario == BLOCKED_OUTPUT) {
        call_media *a = &ep_caller.media;
        a->io.audio_spk_write = broken_speaker;
        speaker_result = scenario == NO_OUTPUT ? HAL_ERR_IO : HAL_ERR_AGAIN;
        if (scenario == BLOCKED_OUTPUT) {
            CHECK(call_media_tick(a, hal_now_ms()) == HAL_OK, "tolerate temporary speaker backpressure");
            hal_sim_advance_ms(CALL_MEDIA_SPEAKER_STALL_MS);
        }
        CHECK(call_media_tick(a, hal_now_ms()) == HAL_ERR_IO && a->audio_error == 2 &&
              !call_media_is_media_active(a), "report failed or persistently blocked speaker");
        goto done;
    }
    if (relay_mode == 2) {
        hal_u8 invalid[28];
        hal_size size = sizeof(invalid);
        reflector_port *r = &ep_caller.media.reflectors[1];
        memset(invalid, 0, sizeof(invalid));
        memcpy(invalid, r->tag, 16u);
        memcpy(invalid+16, ep_callee.media.reflectors[1].tag+12, 4u);
        invalid[23] = 8;
        CHECK(reflector_receive(&ep_caller.media, &server, invalid, &size) == 1,
              "reject truncated reflector payload");
        invalid[23] = 4;
        invalid[16] ^= 1;
        CHECK(reflector_receive(&ep_caller.media, &server, invalid, &size) == 1,
              "reject mismatched sender tag");
        CHECK(r->malformed && r->other_tag, "malformed and unrelated frames counted separately");
        if (delayed_peer) {
            memset(invalid+16, 0, 4u);
            invalid[16] = 42;
            CHECK(reflector_receive(&ep_caller.media, &server, invalid, &size) == 1 &&
                  r->ice.packet_tag == r->ice.checks[1].tag, "lock selected tag for voice");
        }
        CHECK(forwarded > 240 && !blocked, "all media through reflector framing");
    } else if (relay_mode) {
        CHECK(ep_caller.media.turn.selected && ep_callee.media.turn.selected,
              "both selected relays");
        CHECK(blocked && forwarded > 200, "direct traffic blocked and voice relayed");
        CHECK(ep_caller.authenticated_requests >= 2 && ep_callee.authenticated_requests >= 2,
              "bad integrity response forced both Allocate retransmissions");
        CHECK(refreshed >= 2, "short allocations refreshed");
        CHECK(ep_caller.media.turn.advertised && ep_callee.media.turn.advertised,
              "both relay candidates signaled");
        hal_sim_advance_ms(3000u);
        CHECK(call_media_tick(&ep_caller.media, hal_now_ms()) == HAL_ERR_TIMEOUT &&
              call_media_has_failed(&ep_caller.media) &&
              !call_media_is_media_active(&ep_caller.media),
              "expired selected relay clears active voice state");

    }
done:
    call_media_destroy(&ep_caller.media);
    hal_audio_stop(ep_caller.audio);
    hal_audio_close(ep_caller.audio);
    call_media_destroy(&ep_callee.media);
    hal_audio_stop(ep_callee.audio);
    hal_audio_close(ep_callee.audio);

    if (relay_mode == 1) CHECK(released == 2, "both allocations released");
    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d call-media checks failed\n", checks_failed, checks_run);
        return 1;
    }
    if (lose_caller_ack) printf("PASS: %d call-media checks\n", checks_run);
    return 0;
}

int main(void)
{
    voice_rtcp stats;
    memset(&stats, 0, sizeof(stats));
    voice_note_rtp(&stats, 65535u, 0xfffffc40u, 100u);
    voice_note_rtp(&stats, 0u, 0u, 120u);
    voice_note_rtp(&stats, 1u, 960u, 140u);
    CHECK(stats.highest == 65537u && stats.received == 3 && !stats.jitter16,
          "RTP timestamp and sequence wrap in RTCP reports");
    if (run_call()) return 1;
    scenario = NO_ANSWER;
    if (run_call()) return 1;
    scenario = NO_OUTPUT;
    if (run_call()) return 1;
    scenario = BLOCKED_OUTPUT;
    if (run_call()) return 1;
    scenario = EARLY_LOSS;
    if (run_call()) return 1;
    relay_mode = 2;
    if (run_call()) return 1;
    scenario = NORMAL;
    relay_mode = 1;
    forwarded = blocked = 0;
    if (run_call()) return 1;
    relay_mode = 2;
    forwarded = blocked = 0;
    if (run_call()) return 1;
    delayed_peer = 1;
    forwarded = blocked = 0;
    if (run_call()) return 1;
    delayed_peer = 0;
    lose_caller_ack = 1;
    forwarded = blocked = 0;
    return run_call();
}
