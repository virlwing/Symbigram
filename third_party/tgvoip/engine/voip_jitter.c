#include "voip_jitter.h"

#include <string.h>

typedef struct voip_jitter_slot {
    hal_u16 seq;
    hal_u32 samples;
    hal_u16 len;
    hal_bool present;
    hal_u8 payload[VOIP_JITTER_MAX_PACKET_BYTES];
} voip_jitter_slot;

struct voip_jitter {
    voip_opus_decoder *decoder;
    hal_u32 capacity;
    hal_u32 target_depth;
    hal_u32 frame_samples;

    hal_bool initialized;
    hal_bool started;
    hal_u16 next_seq;
    hal_u16 highest_seq;
    hal_u32 buffered;
    hal_u32 queued_samples;

    /* At most 120 ms of mono Opus output at 16 kHz. No per-tick allocation. */
    hal_s16 decoded[6u * 320u];
    hal_u32 position;
    hal_u32 remaining;
    hal_u32 last_samples;
    hal_u32 decoded_packets;
    hal_u32 long_packets;
    hal_u32 decode_errors;

    voip_jitter_slot slots[VOIP_JITTER_MAX_FRAMES];

    hal_u32 frames_played;
    hal_u32 plc_count;
    hal_u32 late_count;
    hal_u32 duplicate_count;
    hal_u32 drop_count;
};

static hal_s16 seq_delta(hal_u16 a, hal_u16 b)
{
    return (hal_s16)((a - b) & 0xffff);
}

int voip_jitter_create(voip_jitter **out, hal_arena *arena,
                       voip_opus_decoder *decoder,
                       hal_u32 capacity_frames,
                       hal_u32 target_depth_frames,
                       hal_u32 frame_samples)
{
    voip_jitter *jb;

    if (out == NULL) {
        return HAL_ERR_INVAL;
    }
    *out = NULL;
    if (arena == NULL || decoder == NULL) {
        return HAL_ERR_INVAL;
    }
    if (capacity_frames < 2u ||
        capacity_frames > VOIP_JITTER_MAX_FRAMES ||
        target_depth_frames == 0u ||
        target_depth_frames > capacity_frames) {
        return HAL_ERR_INVAL;
    }
    if (frame_samples != 160u && frame_samples != 320u) {
        return HAL_ERR_INVAL;
    }

    jb = (voip_jitter *)hal_arena_alloc(arena, sizeof(*jb), 8);
    if (jb == NULL) {
        return HAL_ERR_NOMEM;
    }
    memset(jb, 0, sizeof(*jb));
    jb->decoder = decoder;
    jb->capacity = capacity_frames;
    jb->target_depth = target_depth_frames;
    jb->frame_samples = frame_samples;
    *out = jb;
    return HAL_OK;
}

void voip_jitter_destroy(voip_jitter *jb)
{
    if (jb != NULL) {
        memset(jb, 0, sizeof(*jb));
    }
}

int voip_jitter_push(voip_jitter *jb, hal_u16 rtp_seq, hal_u32 rtp_timestamp,
                     const hal_u8 *payload, hal_size payload_len)
{
    voip_jitter_slot *slot;
    hal_s16 diff_next;
    hal_s16 diff_high;
    hal_u32 idx;
    int span;

    if (jb == NULL || payload == NULL || payload_len == 0 ||
        payload_len > VOIP_JITTER_MAX_PACKET_BYTES) {
        return HAL_ERR_INVAL;
    }

    (void)rtp_timestamp;
    /* A partial prefill cannot drain until playback starts. Resync if the
     * new packet is beyond its entire window, including across seq wrap. */
    if (jb->initialized && (!jb->buffered || !jb->started) &&
        seq_delta(rtp_seq, jb->next_seq) >= (hal_s16)jb->capacity) {
        if (jb->buffered) {
            for (idx = 0; idx < VOIP_JITTER_MAX_FRAMES; ++idx)
                jb->slots[idx].present = HAL_FALSE;
            jb->drop_count += jb->buffered;
            jb->buffered = jb->queued_samples = 0u;
        }
        jb->initialized = HAL_FALSE;
        jb->started = HAL_FALSE;
        jb->last_samples = 0u;
    }
    if (!jb->initialized) {
        jb->initialized = HAL_TRUE;
        jb->next_seq = rtp_seq;
        jb->highest_seq = rtp_seq;
    } else if (!jb->started) {
        diff_next = seq_delta(rtp_seq, jb->next_seq);
        if (diff_next < 0) {
            /* An earlier packet arrived during prefill: move the playout head
             * only if it keeps everything within the bounded window. */
            span = (int)seq_delta(jb->highest_seq, rtp_seq) + 1;
            if (span <= 0 || span > (int)jb->capacity) {
                jb->late_count++;
                return HAL_OK;
            }
            jb->next_seq = rtp_seq;
        }
    }

    diff_next = seq_delta(rtp_seq, jb->next_seq);
    if (diff_next < 0) {
        jb->late_count++;
        return HAL_OK;
    }
    if (diff_next >= (hal_s16)jb->capacity) {
        jb->drop_count++;
        return HAL_OK;
    }

    diff_high = seq_delta(rtp_seq, jb->highest_seq);
    if (diff_high > 0) {
        jb->highest_seq = rtp_seq;
    }

    /* The physical ring divides 65536, even when the receive window is 12. */
    idx = (hal_u32)rtp_seq % VOIP_JITTER_MAX_FRAMES;
    slot = &jb->slots[idx];
    if (slot->present) {
        if (slot->seq == rtp_seq) {
            jb->duplicate_count++;
        } else {
            jb->drop_count++;
        }
        return HAL_OK;
    }

    slot->seq = rtp_seq;
    slot->samples = voip_opus_packet_samples(jb->decoder, payload, payload_len);
    if (slot->samples > 6u * jb->frame_samples) slot->samples = 0u;
    jb->queued_samples += slot->samples ? slot->samples : jb->frame_samples;
    slot->len = (hal_u16)payload_len;
    memcpy(slot->payload, payload, payload_len);
    slot->present = HAL_TRUE;
    jb->buffered++;
    return HAL_OK;
}

/* Consume exactly one sequence number. The PCM can span several ticks. */
static int decode_next(voip_jitter *jb)
{
    voip_jitter_slot *slot = &jb->slots[jb->next_seq % VOIP_JITTER_MAX_FRAMES];
    hal_u32 samples = jb->last_samples ? jb->last_samples : jb->frame_samples;
    int rc = HAL_ERR_INVAL;

    if (slot->present && slot->seq == jb->next_seq) {
        slot->present = HAL_FALSE;
        --jb->buffered;
        jb->queued_samples -= slot->samples ? slot->samples : jb->frame_samples;
        if (slot->samples) {
            samples = slot->samples;
            rc = voip_opus_decode(jb->decoder, slot->payload, slot->len,
                                  jb->decoded, samples);
        }
        if (rc == HAL_OK) {
            jb->last_samples = samples;
            ++jb->decoded_packets;
            if (samples > jb->frame_samples) ++jb->long_packets;
        } else {
            ++jb->decode_errors;
        }
    }
    if (rc != HAL_OK) {
        ++jb->plc_count;
        rc = voip_opus_decode(jb->decoder, NULL, 0, jb->decoded, samples);
    }
    jb->next_seq = (hal_u16)(jb->next_seq + 1u);
    jb->position = 0u;
    jb->remaining = rc == HAL_OK ? samples : 0u;
    return rc;
}

int voip_jitter_tick(voip_jitter *jb, hal_s16 *pcm, hal_bool *played)
{
    hal_u32 written = 0u;

    if (!jb || !pcm || !played) return HAL_ERR_INVAL;
    *played = HAL_FALSE;
    memset(pcm, 0, (hal_size)jb->frame_samples * sizeof(hal_s16));
    while (written < jb->frame_samples) {
        hal_u32 n;
        if (!jb->remaining) {
            int rc;
            if (!jb->buffered) break;
            if (!jb->started) {
                hal_u32 span = (hal_u32)seq_delta(jb->highest_seq, jb->next_seq) + 1u;
                /* Count a missing packet as one tick. Never wait beyond
                 * the sequence window, even with very short packets. */
                hal_u32 ready = jb->queued_samples + (span - jb->buffered) * jb->frame_samples;
                if (span < jb->capacity && ready < jb->target_depth * jb->frame_samples)
                    break;
                jb->started = HAL_TRUE;
            }
            rc = decode_next(jb);
            if (rc != HAL_OK) return rc;
        }
        n = jb->frame_samples - written;
        if (n > jb->remaining) n = jb->remaining;
        memcpy(pcm + written, jb->decoded + jb->position, n * sizeof(*pcm));
        jb->position += n;
        jb->remaining -= n;
        written += n;
    }
    if (written) {
        ++jb->frames_played;
        *played = HAL_TRUE;
    }
    return HAL_OK;
}

hal_bool voip_jitter_started(const voip_jitter *jb)
{
    return jb != NULL && jb->started;
}

hal_u32 voip_jitter_frames_played(const voip_jitter *jb)
{
    return jb == NULL ? 0 : jb->frames_played;
}

hal_u32 voip_jitter_plc_count(const voip_jitter *jb)
{
    return jb == NULL ? 0 : jb->plc_count;
}

hal_u32 voip_jitter_late_count(const voip_jitter *jb)
{
    return jb == NULL ? 0 : jb->late_count;
}

hal_u32 voip_jitter_duplicate_count(const voip_jitter *jb)
{
    return jb == NULL ? 0 : jb->duplicate_count;
}

hal_u32 voip_jitter_drop_count(const voip_jitter *jb)
{
    return jb == NULL ? 0 : jb->drop_count;
}

hal_u32 voip_jitter_decoded_packets(const voip_jitter *jb)
{
    return jb ? jb->decoded_packets : 0u;
}

hal_u32 voip_jitter_long_packets(const voip_jitter *jb)
{
    return jb ? jb->long_packets : 0u;
}

hal_u32 voip_jitter_decode_errors(const voip_jitter *jb)
{
    return jb ? jb->decode_errors : 0u;
}
