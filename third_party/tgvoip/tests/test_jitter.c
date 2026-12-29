/*
 * Jitter-buffer unit test with real fixed-point Opus packets.
 * Covers startup reordering, a mid-stream missing packet (PLC), duplicate and
 * late drops, full starvation/resume, and sequence-cursor hold during starvation.
 */

#include "hal.h"
#include "engine/opus_codec.h"
#include "engine/voip_jitter.h"

#include <stdio.h>
#include <string.h>

#define TEST_PACKETS 32

static hal_u8 packets[TEST_PACKETS][VOIP_JITTER_MAX_PACKET_BYTES];
static hal_size packet_len[TEST_PACKETS];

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

static void fill_tone(hal_s16 *pcm, hal_u32 samples,
                      hal_u32 *phase, hal_u32 increment)
{
    hal_u32 i;
    long p;
    long v;
    const long amplitude = 12000;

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

static int make_packets(void)
{
    voip_opus_encoder *enc;
    hal_s16 pcm[320];
    hal_u32 phase;
    hal_u32 frame;
    hal_size len;
    int rc;

    enc = NULL;
    if (voip_opus_encoder_create(&enc, 16000u, 20000u) != HAL_OK) {
        return 0;
    }
    phase = 0;
    for (frame = 0; frame < TEST_PACKETS; frame++) {
        fill_tone(pcm, 320u, &phase, 28u);
        len = 0;
        rc = voip_opus_encode(enc, pcm, 320u, packets[frame],
                              VOIP_JITTER_MAX_PACKET_BYTES, &len);
        if (rc != HAL_OK || len == 0) {
            voip_opus_encoder_destroy(enc);
            return 0;
        }
        packet_len[frame] = len;
    }
    voip_opus_encoder_destroy(enc);
    return 1;
}

static int play_ticks(voip_jitter *jb, voip_opus_decoder *dec,
                      int ticks, hal_u32 *played_out)
{
    hal_s16 pcm[320];
    hal_bool played;
    hal_u32 played_count;
    int i;
    int rc;

    played_count = 0;
    for (i = 0; i < ticks; i++) {
        rc = voip_jitter_tick(jb, pcm, &played);
        if (rc != HAL_OK) {
            return 0;
        }
        if (played) {
            played_count++;
        }
    }
    (void)dec;
    *played_out = played_count;
    return 1;
}

static voip_jitter *make_jitter(voip_opus_decoder *dec, hal_u32 capacity,
                                hal_u32 target_depth)
{
    hal_arena *arena;
    voip_jitter *jb;

    jb = NULL;
    if (hal_arena_init(&arena, arena_storage.bytes,
                       sizeof(arena_storage.bytes)) != HAL_OK) {
        return NULL;
    }
    if (voip_jitter_create(&jb, arena, dec, capacity, target_depth, 320u)
        != HAL_OK) {
        return NULL;
    }
    return jb;
}

static void test_reordered_startup(voip_opus_decoder *dec)
{
    voip_jitter *jb;
    hal_u32 played;
    int order[4];
    int i;

    jb = make_jitter(dec, 8u, 4u);
    CHECK(jb != NULL, "jitter buffer create for reorder test");
    if (jb == NULL) {
        return;
    }
    order[0] = 0;
    order[1] = 2;
    order[2] = 1;
    order[3] = 3;
    for (i = 0; i < 4; i++) {
        CHECK(voip_jitter_push(jb, (hal_u16)order[i],
                               (hal_u32)order[i] * 960u,
                               packets[order[i]], packet_len[order[i]]) == HAL_OK,
              "push reordered startup packet");
    }
    CHECK(play_ticks(jb, dec, 6, &played),
          "reordered startup ticks complete");
    CHECK(played == 4u, "all four reordered frames play");
    CHECK(voip_jitter_frames_played(jb) == 4u,
          "reorder frames-played counter");
    CHECK(voip_jitter_plc_count(jb) == 0u,
          "no PLC for reordering within the buffer");

    voip_jitter_destroy(jb);
}

static void test_missing_packet(voip_opus_decoder *dec)
{
    voip_jitter *jb;
    hal_u32 played;
    hal_u16 seq;

    jb = make_jitter(dec, 16u, 4u);
    CHECK(jb != NULL, "jitter buffer create for loss test");
    if (jb == NULL) {
        return;
    }
    for (seq = 0; seq < 10u; seq++) {
        if (seq == 5u) {
            continue;
        }
        CHECK(voip_jitter_push(jb, seq, (hal_u32)seq * 960u,
                               packets[seq], packet_len[seq]) == HAL_OK,
              "push loss-test packet");
    }
    CHECK(play_ticks(jb, dec, 12, &played), "loss-test ticks complete");
    CHECK(played == 10u, "ten ticks produce audio or concealment");
    CHECK(voip_jitter_frames_played(jb) == 10u,
          "loss frames-played counter");
    CHECK(voip_jitter_plc_count(jb) == 1u,
          "exactly one PLC frame for the missing packet");
    CHECK(voip_jitter_late_count(jb) == 0u, "no late packets in loss test");

    voip_jitter_destroy(jb);
}

static void test_duplicate_late_and_starve(voip_opus_decoder *dec)
{
    voip_jitter *jb;
    hal_s16 pcm[320];
    hal_bool played;
    hal_u32 played_count;
    hal_u16 seq;

    jb = make_jitter(dec, 16u, 4u);
    CHECK(jb != NULL, "jitter buffer create for duplicate/starvation test");
    if (jb == NULL) {
        return;
    }
    for (seq = 20; seq < 24u; seq++) {
        CHECK(voip_jitter_push(jb, seq, (hal_u32)seq * 960u,
                               packets[seq % TEST_PACKETS],
                               packet_len[seq % TEST_PACKETS]) == HAL_OK,
              "push starvation-test startup packet");
    }
    CHECK(voip_jitter_push(jb, 21u, 21u * 960u,
                           packets[21], packet_len[21]) == HAL_OK,
          "duplicate push is accepted for counting");
    CHECK(voip_jitter_duplicate_count(jb) == 1u,
          "duplicate counter increments");
    CHECK(play_ticks(jb, dec, 4, &played_count),
          "startup ticks complete");
    CHECK(played_count == 4u, "all four startup frames play");

    CHECK(voip_jitter_tick(jb, pcm, &played) == HAL_OK,
          "starved tick succeeds");
    CHECK(!played, "starved tick emits silence without playing");
    CHECK(voip_jitter_frames_played(jb) == 4u,
          "starvation does not advance sequence cursor");

    CHECK(voip_jitter_push(jb, 24u, 24u * 960u,
                           packets[24], packet_len[24]) == HAL_OK,
          "packet arrives after starvation");
    CHECK(voip_jitter_tick(jb, pcm, &played) == HAL_OK && played,
          "playout resumes with the new packet");
    CHECK(voip_jitter_frames_played(jb) == 5u,
          "resumed frame increments play count");
    CHECK(voip_jitter_push(jb, 20u, 20u * 960u,
                           packets[20], packet_len[20]) == HAL_OK,
          "late packet is accepted for counting");
    CHECK(voip_jitter_late_count(jb) == 1u,
          "late packet counter increments");

    voip_jitter_destroy(jb);
}

/* A peer can pack several speaker ticks into one packet, or split
 * one tick between packets. Check PCM against a continuous Opus decode. */
static void test_packet_size(hal_u32 samples)
{
    voip_opus_encoder *enc = NULL;
    voip_opus_decoder *ref = NULL;
    voip_opus_decoder *dec = NULL;
    voip_jitter *jb;
    hal_s16 input[960];
    hal_s16 expected[8 * 960];
    hal_s16 pcm[320];
    hal_u32 phase = 0u;
    hal_u32 i;
    hal_u32 ticks = 0u;
    hal_bool played;

    CHECK(voip_opus_encoder_create(&enc, 16000u, 20000u) == HAL_OK, "duration encoder");
    CHECK(voip_opus_decoder_create(&ref, 16000u) == HAL_OK, "reference decoder");
    CHECK(voip_opus_decoder_create(&dec, 16000u) == HAL_OK, "duration decoder");
    jb = make_jitter(dec, 12u, 4u);
    CHECK(jb != NULL, "duration jitter");
    if (jb == NULL || !enc || !ref || !dec) return;
    for (i = 0; i < 8u; ++i) {
        fill_tone(input, samples, &phase, 19u + i);
        CHECK(voip_opus_encode(enc, input, samples, packets[i], sizeof(packets[i]),
                               &packet_len[i]) == HAL_OK, "encode variable packet");
        CHECK(voip_opus_decode(ref, packets[i], packet_len[i], expected + i * samples,
                               samples) == HAL_OK, "decode reference packet");
        CHECK(voip_jitter_push(jb, (hal_u16)(999u + i), i * samples * 3u,
                               packets[i], packet_len[i]) == HAL_OK, "push variable packet");
    }
    for (i = 0; i < 8u * samples; i += 320u) {
        CHECK(voip_jitter_tick(jb, pcm, &played) == HAL_OK, "play variable packet");
        if (!played || memcmp(pcm, expected + i, sizeof(pcm)) != 0) break;
        ++ticks;
    }
    if (ticks != 8u * samples / 320u)
        fprintf(stderr, "%u ms packets: %u matching speaker ticks of %u, PLC %u\n",
                (unsigned)samples / 16u, (unsigned)ticks, (unsigned)samples / 40u,
                (unsigned)voip_jitter_plc_count(jb));
    CHECK(ticks == 8u * samples / 320u, "all PCM delivered once in 20 ms blocks");
    CHECK(!voip_jitter_plc_count(jb), "valid packet durations need no concealment");
    CHECK(voip_jitter_decoded_packets(jb) == 8u && !voip_jitter_decode_errors(jb),
          "count packets separately from speaker ticks");
    CHECK(voip_jitter_long_packets(jb) == (samples > 320u ? 8u : 0u),
          "diagnose multi-tick packets");
    CHECK(voip_jitter_tick(jb, pcm, &played) == HAL_OK && !played, "no stale audio");
    voip_jitter_destroy(jb);
    voip_opus_decoder_destroy(dec);
    voip_opus_decoder_destroy(ref);
    voip_opus_encoder_destroy(enc);
}

static void test_wrap_and_restart(voip_opus_decoder *dec)
{
    voip_jitter *jb = make_jitter(dec, 12u, 4u);
    hal_u32 i;
    hal_u32 played;
    hal_u8 malformed[1] = { 0xffu };
    CHECK(jb != NULL, "restart jitter");
    if (!jb) return;
    for (i = 0u; i < 12u; ++i) {
        CHECK(voip_jitter_push(jb, (hal_u16)(65530u + i), i * 960u,
                               packets[i], packet_len[i]) == HAL_OK, "wrap packet");
    }
    CHECK(play_ticks(jb, dec, 12, &played) && played == 12u &&
          !voip_jitter_plc_count(jb) && !voip_jitter_drop_count(jb),
          "12-packet window spans sequence wrap");
    CHECK(voip_jitter_push(jb, 100u, 96000u, malformed, 1u) == HAL_OK, "malformed Opus");
    for (i = 1u; i < 4u; ++i) {
        CHECK(voip_jitter_push(jb, (hal_u16)(100u + i), (100u + i) * 960u,
                               packets[i], packet_len[i]) == HAL_OK, "restart packet");
    }
    CHECK(play_ticks(jb, dec, 4, &played) && played == 4u &&
          voip_jitter_decode_errors(jb) == 1u && voip_jitter_plc_count(jb) == 1u &&
          voip_jitter_decoded_packets(jb) == 15u, "resume after gap and malformed packet");
    voip_jitter_destroy(jb);
}

int main(void)
{
    voip_opus_decoder *dec;

    if (!make_packets()) {
        fprintf(stderr, "failed to create Opus test packets\n");
        return 1;
    }
    dec = NULL;
    if (voip_opus_decoder_create(&dec, 16000u) != HAL_OK) {
        fprintf(stderr, "failed to create Opus decoder\n");
        return 1;
    }

    test_reordered_startup(dec);
    test_missing_packet(dec);
    test_duplicate_late_and_starve(dec);

    test_wrap_and_restart(dec);
    test_packet_size(160u);
    test_packet_size(320u);
    test_packet_size(640u);
    test_packet_size(960u);
    voip_opus_decoder_destroy(dec);
    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d jitter-buffer checks\n", checks_run);
    return 0;
}
