/*
 * Fixed-point libopus wrapper for one mono voice stream.
 *
 * libopus itself is built with OPUS_FIXED_POINT=1 and without the float API.
 * Encoder/decoder state is created once per call; per-frame encode/decode/PLC
 * calls do not allocate in libopus. State creation is the only place libopus's
 * own allocator is used (a Symbian port can replace libopus's allocator or
 * pre-create these objects).
 */

#ifndef TGVOIP_OPUS_CODEC_H
#define TGVOIP_OPUS_CODEC_H

#include "hal.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VOIP_OPUS_FRAME_MS 20u
#define VOIP_OPUS_MAX_PACKET_BYTES 1275u

typedef struct voip_opus_encoder voip_opus_encoder;
typedef struct voip_opus_decoder voip_opus_decoder;

/*
 * sample_rate is 8000 or 16000 Hz. bitrate is bits/second (e.g. 16000-24000).
 * The encoder is configured for VOIP, complexity 0, mono, 20 ms frames,
 * in-band FEC, no DTX, VBR.
 */
int voip_opus_encoder_create(voip_opus_encoder **out,
                             hal_u32 sample_rate, hal_u32 bitrate);
void voip_opus_encoder_destroy(voip_opus_encoder *encoder);

/*
 * Encode one 20 ms frame of mono signed-16 PCM. frame_samples must be
 * sample_rate / 50 (160 at 8 kHz, 320 at 16 kHz). out_len receives the Opus
 * packet size (0 < bytes <= 1275 in practice).
 */
int voip_opus_encode(voip_opus_encoder *encoder,
                     const hal_s16 *pcm, hal_u32 frame_samples,
                     hal_u8 *out, hal_size out_cap, hal_size *out_len);

int voip_opus_decoder_create(voip_opus_decoder **out, hal_u32 sample_rate);
void voip_opus_decoder_destroy(voip_opus_decoder *decoder);

/* Number of mono samples at the decoder rate, or zero on invalid framing. */
hal_u32 voip_opus_packet_samples(voip_opus_decoder *decoder,
                                  const hal_u8 *packet, hal_size packet_len);

/*
 * Decode one packet into exactly frame_samples PCM samples.
 * packet_len == 0 (packet may be NULL) requests Opus packet-loss concealment
 * for one frame. A corrupt packet returns HAL_ERR_IO and leaves output
 * unspecified; callers normally request PLC instead.
 */
int voip_opus_decode(voip_opus_decoder *decoder,
                     const hal_u8 *packet, hal_size packet_len,
                     hal_s16 *pcm, hal_u32 frame_samples);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_OPUS_CODEC_H */
