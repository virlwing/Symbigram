/*
 * Two-endpoint media path over the mock HAL's UDP network and audio rings:
 * PCM mic -> fixed-point Opus -> RTP -> SRTP -> UDP -> SRTP -> RTP ->
 * jitter buffer -> Opus decoder -> PCM speaker, in both directions.
 *
 * DTLS key export is covered by test_dtls; here the SRTP keys are fixed test
 * keys so the codec/jitter/network path can be checked deterministically.
 */

#include "hal.h"
#include "hal_sim.h"
#include "engine/opus_codec.h"
#include "engine/srtp.h"
#include "engine/voip_jitter.h"

#include <stdio.h>
#include <string.h>

#define MEDIA_FRAMES 80u
#define MEDIA_FRAME_SAMPLES 320u
#define MEDIA_EXTRA_TICKS 4u
#define MEDIA_UDP_MAX 2048u

typedef struct media_endpoint {
    hal_udp *udp;
    hal_addr peer;
    hal_audio *audio;
    voip_opus_encoder *enc;
    voip_opus_decoder *dec;
    voip_jitter *jitter;
    voip_srtp *srtp_out;
    voip_srtp *srtp_in;
    hal_u16 next_seq;
    hal_u32 next_ts;
    hal_u32 ssrc;
    hal_u32 phase;
    hal_u32 tone_inc;
    long amplitude;
} media_endpoint;

static union {
    long double align;
    hal_u8 bytes[512 * 1024];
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

static void fill_tone(hal_s16 *pcm, hal_u32 samples, hal_u32 *phase,
                      hal_u32 increment, long amplitude)
{
    hal_u32 i;
    long p;
    long v;

    for (i = 0; i < samples; i++) {
        *phase = (*phase + increment) % 1000u;
        p = (long)*phase;
        if (p < 500) {
            v = -amplitude + (p * (2 * amplitude)) / 1000;
        } else {
            v = amplitude - ((p - 500) * (2 * amplitude)) / 1000;
        }
        pcm[i] = (hal_s16)v;
    }
}

static unsigned long abs_sum(const hal_s16 *pcm, hal_u32 samples)
{
    unsigned long sum;
    hal_u32 i;
    long v;

    sum = 0;
    for (i = 0; i < samples; i++) {
        v = (long)pcm[i];
        if (v < 0) {
            v = -v;
        }
        sum += (unsigned long)v;
    }
    return sum;
}

static void write_be16(hal_u8 *p, hal_u16 v)
{
    p[0] = (hal_u8)((v >> 8) & 0xffu);
    p[1] = (hal_u8)(v & 0xffu);
}

static void write_be32(hal_u8 *p, hal_u32 v)
{
    p[0] = (hal_u8)((v >> 24) & 0xffu);
    p[1] = (hal_u8)((v >> 16) & 0xffu);
    p[2] = (hal_u8)((v >> 8) & 0xffu);
    p[3] = (hal_u8)(v & 0xffu);
}

static hal_u16 read_be16(const hal_u8 *p)
{
    return (hal_u16)(((hal_u16)p[0] << 8) | (hal_u16)p[1]);
}

static hal_u32 read_be32(const hal_u8 *p)
{
    return ((hal_u32)p[0] << 24) | ((hal_u32)p[1] << 16) |
           ((hal_u32)p[2] << 8) | (hal_u32)p[3];
}

static int media_send_frame(media_endpoint *e, const hal_s16 *pcm)
{
    hal_u8 opus[VOIP_OPUS_MAX_PACKET_BYTES];
    hal_u8 rtp[VOIP_OPUS_MAX_PACKET_BYTES + 12u];
    hal_u8 protected_pkt[VOIP_OPUS_MAX_PACKET_BYTES + 12u +
                         VOIP_SRTP_AUTH_TAG_LEN];
    hal_size opus_len;
    hal_size rtp_len;
    hal_size protected_len;
    int rc;

    opus_len = 0;
    rc = voip_opus_encode(e->enc, pcm, MEDIA_FRAME_SAMPLES,
                          opus, sizeof(opus), &opus_len);
    if (rc != HAL_OK || opus_len == 0) {
        return rc != HAL_OK ? rc : HAL_ERR_IO;
    }

    rtp[0] = 0x80; /* V=2, no padding, no extension, no CSRC */
    rtp[1] = 111;  /* Opus payload type used by tgcalls V2 */
    write_be16(rtp + 2, e->next_seq);
    write_be32(rtp + 4, e->next_ts);
    write_be32(rtp + 8, e->ssrc);
    memcpy(rtp + 12, opus, opus_len);
    rtp_len = 12 + opus_len;

    protected_len = 0;
    rc = voip_srtp_protect_rtp(e->srtp_out, rtp, rtp_len,
                               protected_pkt, sizeof(protected_pkt),
                               &protected_len);
    if (rc != HAL_OK) {
        return rc;
    }
    rc = hal_udp_send(e->udp, &e->peer, protected_pkt, protected_len);
    if (rc != HAL_OK) {
        return rc;
    }

    e->next_seq = (hal_u16)(e->next_seq + 1u);
    e->next_ts += 960u; /* 20 ms at the RTP Opus clock rate of 48 kHz */
    return HAL_OK;
}

static int media_drain_receiver(media_endpoint *e, hal_u32 *received)
{
    hal_u8 protected_pkt[MEDIA_UDP_MAX];
    hal_u8 plain[MEDIA_UDP_MAX];
    hal_addr src;
    hal_size protected_len;
    hal_size plain_len;
    hal_size header_len;
    hal_size words;
    hal_u16 seq;
    hal_u32 ts;
    int rc;

    for (;;) {
        protected_len = 0;
        rc = hal_udp_recv(e->udp, &src, protected_pkt,
                          sizeof(protected_pkt), &protected_len);
        if (rc == HAL_ERR_AGAIN) {
            return HAL_OK;
        }
        if (rc != HAL_OK) {
            return rc;
        }

        plain_len = 0;
        rc = voip_srtp_unprotect_rtp(e->srtp_in, protected_pkt, protected_len,
                                     plain, sizeof(plain), &plain_len);
        if (rc != HAL_OK) {
            return rc;
        }
        if (plain_len < 13 ||
            (plain[0] >> 6) != 2u || (plain[1] & 0x7fu) != 111u) {
            return HAL_ERR_INVAL;
        }

        header_len = 12u + 4u * (hal_size)(plain[0] & 0x0fu);
        if (header_len > plain_len) {
            return HAL_ERR_INVAL;
        }
        if ((plain[0] & 0x10u) != 0) {
            if (header_len + 4u > plain_len) {
                return HAL_ERR_INVAL;
            }
            words = read_be16(plain + header_len + 2);
            if (4u + 4u * words > plain_len - header_len) {
                return HAL_ERR_INVAL;
            }
            header_len += 4u + 4u * words;
        }
        if (header_len >= plain_len) {
            return HAL_ERR_INVAL;
        }

        seq = read_be16(plain + 2);
        ts = read_be32(plain + 4);
        rc = voip_jitter_push(e->jitter, seq, ts,
                              plain + header_len, plain_len - header_len);
        if (rc != HAL_OK) {
            return rc;
        }
        (*received)++;
    }
}

static void destroy_endpoint(media_endpoint *e)
{
    if (e->jitter != NULL) {
        voip_jitter_destroy(e->jitter);
        e->jitter = NULL;
    }
    if (e->srtp_out != NULL) {
        voip_srtp_destroy(e->srtp_out);
        e->srtp_out = NULL;
    }
    if (e->srtp_in != NULL) {
        voip_srtp_destroy(e->srtp_in);
        e->srtp_in = NULL;
    }
    if (e->enc != NULL) {
        voip_opus_encoder_destroy(e->enc);
        e->enc = NULL;
    }
    if (e->dec != NULL) {
        voip_opus_decoder_destroy(e->dec);
        e->dec = NULL;
    }
    if (e->audio != NULL) {
        hal_audio_stop(e->audio);
        hal_audio_close(e->audio);
        e->audio = NULL;
    }
    if (e->udp != NULL) {
        hal_udp_close(e->udp);
        e->udp = NULL;
    }
}

static int setup_endpoint(media_endpoint *e, hal_arena *arena,
                          voip_srtp *srtp_out, voip_srtp *srtp_in,
                          const hal_audio_config *audio_cfg,
                          hal_u16 first_seq, hal_u32 first_ts, hal_u32 ssrc,
                          hal_u32 tone_inc, long amplitude)
{
    int rc;

    rc = hal_audio_open(&e->audio, audio_cfg);
    if (rc != HAL_OK) {
        return rc;
    }
    rc = hal_audio_start(e->audio);
    if (rc != HAL_OK) {
        return rc;
    }
    rc = voip_opus_encoder_create(&e->enc, 16000u, 20000u);
    if (rc != HAL_OK) {
        return rc;
    }
    rc = voip_opus_decoder_create(&e->dec, 16000u);
    if (rc != HAL_OK) {
        return rc;
    }
    rc = voip_jitter_create(&e->jitter, arena, e->dec, 12u, 4u,
                            MEDIA_FRAME_SAMPLES);
    if (rc != HAL_OK) {
        return rc;
    }
    e->srtp_out = srtp_out;
    e->srtp_in = srtp_in;
    e->next_seq = first_seq;
    e->next_ts = first_ts;
    e->ssrc = ssrc;
    e->phase = 0;
    e->tone_inc = tone_inc;
    e->amplitude = amplitude;
    return HAL_OK;
}

static void run_media(void)
{
    media_endpoint a;
    media_endpoint b;
    hal_arena *arena;
    hal_audio_config audio_cfg;
    hal_u8 key_a[VOIP_SRTP_MASTER_KEY_LEN];
    hal_u8 salt_a[VOIP_SRTP_MASTER_SALT_LEN];
    hal_u8 key_b[VOIP_SRTP_MASTER_KEY_LEN];
    hal_u8 salt_b[VOIP_SRTP_MASTER_SALT_LEN];
    voip_srtp *a_out;
    voip_srtp *a_in;
    voip_srtp *b_out;
    voip_srtp *b_in;
    hal_s16 mic_a[MEDIA_FRAME_SAMPLES];
    hal_s16 mic_b[MEDIA_FRAME_SAMPLES];
    hal_s16 decoded[MEDIA_FRAME_SAMPLES];
    hal_s16 spk[MEDIA_FRAME_SAMPLES];
    hal_bool played;
    hal_u32 tick;
    hal_u32 sent_a;
    hal_u32 sent_b;
    hal_u32 received_a;
    hal_u32 received_b;
    hal_u32 frames_a;
    hal_u32 frames_b;
    unsigned long energy_a;
    unsigned long energy_b;
    unsigned long samples_a;
    unsigned long samples_b;
    double mean_a;
    double mean_b;
    int rc;
    int i;

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    a_out = NULL;
    a_in = NULL;
    b_out = NULL;
    b_in = NULL;
    arena = NULL;

    hal_sim_reset();
    hal_sim_set_now_ms(1000);

    rc = hal_arena_init(&arena, arena_storage.bytes,
                        sizeof(arena_storage.bytes));
    CHECK(rc == HAL_OK, "media arena init");
    if (rc != HAL_OK) {
        return;
    }

    rc = hal_udp_open(&a.udp, 0);
    CHECK(rc == HAL_OK, "media endpoint A UDP open");
    rc = hal_udp_open(&b.udp, 0);
    CHECK(rc == HAL_OK, "media endpoint B UDP open");
    if (a.udp == NULL || b.udp == NULL) {
        goto cleanup;
    }
    CHECK(hal_sim_udp_addr(b.udp, &a.peer) == HAL_OK,
          "media A peer address");
    CHECK(hal_sim_udp_addr(a.udp, &b.peer) == HAL_OK,
          "media B peer address");

    memset(&audio_cfg, 0, sizeof(audio_cfg));
    audio_cfg.sample_rate = HAL_AUDIO_RATE_16000;
    audio_cfg.frame_ms = HAL_AUDIO_FRAME_MS;
    audio_cfg.mic_ring_frames = 8;
    audio_cfg.spk_ring_frames = 8;

    for (i = 0; i < (int)VOIP_SRTP_MASTER_KEY_LEN; i++) {
        key_a[i] = (hal_u8)(0x11 + i * 3);
        key_b[i] = (hal_u8)(0x91 + i * 5);
    }
    for (i = 0; i < (int)VOIP_SRTP_MASTER_SALT_LEN; i++) {
        salt_a[i] = (hal_u8)(0x41 + i);
        salt_b[i] = (hal_u8)(0xa1 + i * 2);
    }

    rc = voip_srtp_create(&a_out, arena, key_a, salt_a,
                          VOIP_SRTP_DIRECTION_SEND);
    CHECK(rc == HAL_OK, "media SRTP A->B send context");
    rc = voip_srtp_create(&b_in, arena, key_a, salt_a,
                          VOIP_SRTP_DIRECTION_RECEIVE);
    CHECK(rc == HAL_OK, "media SRTP B receive context");
    rc = voip_srtp_create(&b_out, arena, key_b, salt_b,
                          VOIP_SRTP_DIRECTION_SEND);
    CHECK(rc == HAL_OK, "media SRTP B->A send context");
    rc = voip_srtp_create(&a_in, arena, key_b, salt_b,
                          VOIP_SRTP_DIRECTION_RECEIVE);
    CHECK(rc == HAL_OK, "media SRTP A receive context");
    if (a_out == NULL || b_in == NULL || b_out == NULL || a_in == NULL) {
        goto cleanup;
    }

    rc = setup_endpoint(&a, arena, a_out, a_in, &audio_cfg,
                        1000u, 0x10000000u, 0x01020304u, 28u, 12000L);
    CHECK(rc == HAL_OK, "media endpoint A setup");
    if (rc != HAL_OK) {
        goto cleanup;
    }
    rc = setup_endpoint(&b, arena, b_out, b_in, &audio_cfg,
                        2000u, 0x20000000u, 0x05060708u, 55u, 6000L);
    CHECK(rc == HAL_OK, "media endpoint B setup");
    if (rc != HAL_OK) {
        goto cleanup;
    }

    sent_a = 0;
    sent_b = 0;
    received_a = 0;
    received_b = 0;
    energy_a = 0;
    energy_b = 0;
    samples_a = 0;
    samples_b = 0;

    for (tick = 0; tick < MEDIA_FRAMES + MEDIA_EXTRA_TICKS; tick++) {
        if (tick < MEDIA_FRAMES) {
            fill_tone(mic_a, MEDIA_FRAME_SAMPLES, &a.phase,
                      a.tone_inc, a.amplitude);
            fill_tone(mic_b, MEDIA_FRAME_SAMPLES, &b.phase,
                      b.tone_inc, b.amplitude);
            rc = hal_sim_audio_push_mic(a.audio, mic_a);
            if (rc != HAL_OK) {
                CHECK(0, "push A mic frame");
                goto cleanup;
            }
            rc = hal_sim_audio_push_mic(b.audio, mic_b);
            if (rc != HAL_OK) {
                CHECK(0, "push B mic frame");
                goto cleanup;
            }
        }

        rc = hal_audio_mic_read(a.audio, mic_a);
        if (rc == HAL_OK) {
            rc = media_send_frame(&a, mic_a);
            if (rc != HAL_OK) {
                CHECK(0, "A encodes, protects and sends a frame");
                goto cleanup;
            }
            sent_a++;
        } else if (rc != HAL_ERR_AGAIN) {
            CHECK(0, "A mic read succeeds or reports empty");
            goto cleanup;
        }

        rc = hal_audio_mic_read(b.audio, mic_b);
        if (rc == HAL_OK) {
            rc = media_send_frame(&b, mic_b);
            if (rc != HAL_OK) {
                CHECK(0, "B encodes, protects and sends a frame");
                goto cleanup;
            }
            sent_b++;
        } else if (rc != HAL_ERR_AGAIN) {
            CHECK(0, "B mic read succeeds or reports empty");
            goto cleanup;
        }

        rc = media_drain_receiver(&a, &received_a);
        if (rc != HAL_OK) {
            CHECK(0, "A receives, opens and queues incoming SRTP");
            goto cleanup;
        }
        rc = media_drain_receiver(&b, &received_b);
        if (rc != HAL_OK) {
            CHECK(0, "B receives, opens and queues incoming SRTP");
            goto cleanup;
        }

        rc = voip_jitter_tick(a.jitter, decoded, &played);
        if (rc != HAL_OK) {
            CHECK(0, "A jitter tick succeeds");
            goto cleanup;
        }
        if (played) {
            rc = hal_audio_spk_write(a.audio, decoded);
            if (rc != HAL_OK) {
                CHECK(0, "A speaker accepts decoded frame");
                goto cleanup;
            }
        }
        if (hal_sim_audio_pop_spk(a.audio, spk) == HAL_OK) {
            energy_a += abs_sum(spk, MEDIA_FRAME_SAMPLES);
            samples_a += MEDIA_FRAME_SAMPLES;
        }

        rc = voip_jitter_tick(b.jitter, decoded, &played);
        if (rc != HAL_OK) {
            CHECK(0, "B jitter tick succeeds");
            goto cleanup;
        }
        if (played) {
            rc = hal_audio_spk_write(b.audio, decoded);
            if (rc != HAL_OK) {
                CHECK(0, "B speaker accepts decoded frame");
                goto cleanup;
            }
        }
        if (hal_sim_audio_pop_spk(b.audio, spk) == HAL_OK) {
            energy_b += abs_sum(spk, MEDIA_FRAME_SAMPLES);
            samples_b += MEDIA_FRAME_SAMPLES;
        }
    }

    frames_a = voip_jitter_frames_played(a.jitter);
    frames_b = voip_jitter_frames_played(b.jitter);
    CHECK(sent_a == MEDIA_FRAMES, "A sent every microphone frame");
    CHECK(sent_b == MEDIA_FRAMES, "B sent every microphone frame");
    CHECK(received_a == MEDIA_FRAMES, "A received every peer packet");
    CHECK(received_b == MEDIA_FRAMES, "B received every peer packet");
    CHECK(frames_a == MEDIA_FRAMES, "A played every incoming audio frame");
    CHECK(frames_b == MEDIA_FRAMES, "B played every incoming audio frame");
    CHECK(voip_jitter_plc_count(a.jitter) == 0u &&
          voip_jitter_plc_count(b.jitter) == 0u,
          "no PLC under clean loopback delivery");
    CHECK(voip_jitter_late_count(a.jitter) == 0u &&
          voip_jitter_late_count(b.jitter) == 0u &&
          voip_jitter_drop_count(a.jitter) == 0u &&
          voip_jitter_drop_count(b.jitter) == 0u &&
          voip_jitter_duplicate_count(a.jitter) == 0u &&
          voip_jitter_duplicate_count(b.jitter) == 0u,
          "no late, dropped or duplicate packets in clean loopback");

    mean_a = samples_a == 0 ? 0.0 :
             (double)energy_a / (double)samples_a;
    mean_b = samples_b == 0 ? 0.0 :
             (double)energy_b / (double)samples_b;
    CHECK(samples_a != 0 && samples_b != 0,
          "both speakers produced PCM");
    CHECK(mean_a > 1500.0, "A speaker hears B's quieter tone");
    CHECK(mean_b > 3000.0, "B speaker hears A's louder tone");
    CHECK(mean_b > mean_a * 1.3,
          "the two directions carry their own distinct audio streams");

    printf("  decoded mean |x|: A speaker (B's tone) %.0f, "
           "B speaker (A's tone) %.0f\n", mean_a, mean_b);

cleanup:
    destroy_endpoint(&a);
    destroy_endpoint(&b);
    if (a_out != NULL) {
        voip_srtp_destroy(a_out);
    }
    if (b_in != NULL) {
        voip_srtp_destroy(b_in);
    }
    if (b_out != NULL) {
        voip_srtp_destroy(b_out);
    }
    if (a_in != NULL) {
        voip_srtp_destroy(a_in);
    }
}

int main(void)
{
    run_media();

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d end-to-end media checks\n", checks_run);
    return 0;
}
