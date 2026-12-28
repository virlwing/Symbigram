/*
 * Fixed-point Opus wrapper smoke/energy test at 8 kHz and 16 kHz, mono, 20 ms.
 * No microphone or speaker is involved: PCM is synthesized and decoded locally.
 */

#include "hal.h"
#include "engine/opus_codec.h"

#include <stdio.h>
#include <string.h>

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

static void run_rate(hal_u32 sample_rate)
{
    voip_opus_encoder *enc;
    voip_opus_decoder *dec;
    hal_u32 frame_samples;
    hal_u32 phase;
    hal_u32 frame;
    hal_u32 increment;
    hal_u32 frames;
    hal_s16 pcm[320];
    hal_s16 decoded[320];
    hal_u8 packet[VOIP_OPUS_MAX_PACKET_BYTES];
    hal_size packet_len;
    unsigned long total_encoded;
    unsigned long total_decoded_abs;
    hal_u32 decoded_samples;
    hal_u32 frames_played;
    int rc;

    frame_samples = sample_rate / 50u;
    increment = sample_rate == 16000u ? 28u : 55u; /* about 440-448 Hz */
    frames = 100;
    phase = 0;
    total_encoded = 0;
    total_decoded_abs = 0;
    decoded_samples = 0;
    frames_played = 0;

    enc = NULL;
    dec = NULL;
    rc = voip_opus_encoder_create(&enc, sample_rate, 20000);
    CHECK(rc == HAL_OK && enc != NULL, "Opus encoder create succeeds");
    rc = voip_opus_decoder_create(&dec, sample_rate);
    CHECK(rc == HAL_OK && dec != NULL, "Opus decoder create succeeds");
    if (enc == NULL || dec == NULL) {
        if (enc != NULL) {
            voip_opus_encoder_destroy(enc);
        }
        if (dec != NULL) {
            voip_opus_decoder_destroy(dec);
        }
        return;
    }

    for (frame = 0; frame < frames; frame++) {
        fill_tone(pcm, frame_samples, &phase, increment);
        packet_len = 0;
        rc = voip_opus_encode(enc, pcm, frame_samples, packet,
                              sizeof(packet), &packet_len);
        if (rc != HAL_OK || packet_len == 0 ||
            packet_len > sizeof(packet)) {
            CHECK(0, "Opus encode returns a packet");
            break;
        }
        total_encoded += (unsigned long)packet_len;

        rc = voip_opus_decode(dec, packet, packet_len, decoded, frame_samples);
        if (rc != HAL_OK) {
            CHECK(0, "Opus decode succeeds");
            break;
        }
        frames_played++;
        if (frame >= 20u) {
            total_decoded_abs += abs_sum(decoded, frame_samples);
            decoded_samples += frame_samples;
        }
    }

    CHECK(frames_played == frames, "all Opus frames encode and decode");
    CHECK(total_encoded > 0, "encoded Opus output is non-empty");
    CHECK(decoded_samples > 0 &&
          total_decoded_abs > (unsigned long)decoded_samples * 1000ul,
          "decoded tone has substantial energy");

    rc = voip_opus_decode(dec, NULL, 0, decoded, frame_samples);
    CHECK(rc == HAL_OK, "Opus PLC decode succeeds for a missing frame");
    rc = voip_opus_decode(dec, NULL, 0, decoded, frame_samples);
    CHECK(rc == HAL_OK, "a second Opus PLC frame succeeds");

    printf("  %u Hz: %u frames, average %.1f encoded bytes, decoded mean |x| %.0f\n",
           (unsigned int)sample_rate, (unsigned int)frames_played,
           frames_played == 0 ? 0.0 :
               (double)total_encoded / (double)frames_played,
           decoded_samples == 0 ? 0.0 :
               (double)total_decoded_abs / (double)decoded_samples);

    voip_opus_encoder_destroy(enc);
    voip_opus_decoder_destroy(dec);
}

int main(void)
{
    run_rate(8000u);
    run_rate(16000u);

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d fixed-point Opus checks\n", checks_run);
    return 0;
}
