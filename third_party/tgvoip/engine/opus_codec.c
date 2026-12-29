#include "opus_codec.h"
#include "opus_compat.h"

#include <string.h>

static int map_opus_error(int err)
{
    if (err == OPUS_OK) {
        return HAL_OK;
    }
    if (err == OPUS_BAD_ARG || err == OPUS_BUFFER_TOO_SMALL) {
        return HAL_ERR_INVAL;
    }
    if (err == OPUS_ALLOC_FAIL) {
        return HAL_ERR_NOMEM;
    }
    return HAL_ERR_IO;
}

int voip_opus_encoder_create(voip_opus_encoder **out,
                             hal_u32 sample_rate, hal_u32 bitrate)
{
    OpusEncoder *enc;
    int err;
    int ret;

    if (out == NULL) {
        return HAL_ERR_INVAL;
    }
    *out = NULL;
    if ((sample_rate != 8000u && sample_rate != 16000u) || bitrate == 0u ||
        bitrate > 510000u) {
        return HAL_ERR_INVAL;
    }

    err = OPUS_OK;
    enc = opus_encoder_create((opus_int32)sample_rate, 1,
                              OPUS_APPLICATION_VOIP, &err);
    if (enc == NULL || err != OPUS_OK) {
        if (enc != NULL) {
            opus_encoder_destroy(enc);
        }
        return map_opus_error(err);
    }

    ret = opus_encoder_ctl(enc, OPUS_SET_COMPLEXITY(0));
    if (ret == OPUS_OK) {
        ret = opus_encoder_ctl(enc, OPUS_SET_BITRATE((opus_int32)bitrate));
    }
    if (ret == OPUS_OK) {
        ret = opus_encoder_ctl(enc, OPUS_SET_SIGNAL(OPUS_SIGNAL_VOICE));
    }
    if (ret == OPUS_OK) {
        ret = opus_encoder_ctl(enc, OPUS_SET_INBAND_FEC(1));
    }
    if (ret == OPUS_OK) {
        ret = opus_encoder_ctl(enc, OPUS_SET_DTX(0));
    }
    if (ret == OPUS_OK) {
        ret = opus_encoder_ctl(enc, OPUS_SET_VBR(1));
    }
    if (ret != OPUS_OK) {
        opus_encoder_destroy(enc);
        return map_opus_error(ret);
    }

    *out = (voip_opus_encoder *)enc;
    return HAL_OK;
}

void voip_opus_encoder_destroy(voip_opus_encoder *encoder)
{
    if (encoder != NULL) {
        opus_encoder_destroy((OpusEncoder *)encoder);
    }
}

int voip_opus_encode(voip_opus_encoder *encoder,
                     const hal_s16 *pcm, hal_u32 frame_samples,
                     hal_u8 *out, hal_size out_cap, hal_size *out_len)
{
    opus_int32 cap;
    int nb;

    if (out_len == NULL) {
        return HAL_ERR_INVAL;
    }
    *out_len = 0;
    if (encoder == NULL || pcm == NULL || out == NULL ||
        frame_samples == 0u || frame_samples > 0x7fffffffu) {
        return HAL_ERR_INVAL;
    }
    if (out_cap == 0) {
        return HAL_ERR_NOMEM;
    }
    cap = out_cap > 0x7fffffffu ? 0x7fffffff : (opus_int32)out_cap;
    nb = opus_encode((OpusEncoder *)encoder, (const opus_int16 *)pcm,
                     (opus_int32)frame_samples, out, cap);
    if (nb < 0) {
        return map_opus_error(nb);
    }
    *out_len = (hal_size)nb;
    return HAL_OK;
}

int voip_opus_decoder_create(voip_opus_decoder **out, hal_u32 sample_rate)
{
    OpusDecoder *dec;
    int err;

    if (out == NULL) {
        return HAL_ERR_INVAL;
    }
    *out = NULL;
    if (sample_rate != 8000u && sample_rate != 16000u) {
        return HAL_ERR_INVAL;
    }
    err = OPUS_OK;
    dec = opus_decoder_create((opus_int32)sample_rate, 1, &err);
    if (dec == NULL || err != OPUS_OK) {
        if (dec != NULL) {
            opus_decoder_destroy(dec);
        }
        return map_opus_error(err);
    }
    *out = (voip_opus_decoder *)dec;
    return HAL_OK;
}

void voip_opus_decoder_destroy(voip_opus_decoder *decoder)
{
    if (decoder != NULL) {
        opus_decoder_destroy((OpusDecoder *)decoder);
    }
}

hal_u32 voip_opus_packet_samples(voip_opus_decoder *decoder,
                                  const hal_u8 *packet, hal_size packet_len)
{
    int samples;
    if (!decoder || !packet || !packet_len || packet_len > VOIP_OPUS_MAX_PACKET_BYTES)
        return 0u;
    samples = opus_decoder_get_nb_samples((OpusDecoder *)decoder, packet,
                                          (opus_int32)packet_len);
    return samples > 0 ? (hal_u32)samples : 0u;
}

int voip_opus_decode(voip_opus_decoder *decoder,
                     const hal_u8 *packet, hal_size packet_len,
                     hal_s16 *pcm, hal_u32 frame_samples)
{
    opus_int32 pkt_len;
    int got;

    if (decoder == NULL || pcm == NULL || frame_samples == 0u ||
        frame_samples > 0x7fffffffu) {
        return HAL_ERR_INVAL;
    }
    if (packet_len == 0) {
        pkt_len = 0;
        packet = NULL; /* Opus PLC request */
    } else {
        if (packet == NULL || packet_len > 0x7fffffffu) {
            return HAL_ERR_INVAL;
        }
        pkt_len = (opus_int32)packet_len;
    }

    got = opus_decode((OpusDecoder *)decoder, packet, pkt_len,
                      (opus_int16 *)pcm, (opus_int32)frame_samples, 0);
    if (got < 0) {
        return map_opus_error(got);
    }
    if ((hal_u32)got != frame_samples) {
        return HAL_ERR_IO;
    }
    return HAL_OK;
}
