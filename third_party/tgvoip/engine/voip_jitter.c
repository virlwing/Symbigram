#include "voip_jitter.h"

#include <string.h>

typedef struct voip_jitter_slot {
    hal_u16 seq;
    hal_u32 timestamp;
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

    idx = (hal_u32)rtp_seq % jb->capacity;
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
    slot->timestamp = rtp_timestamp;
    slot->len = (hal_u16)payload_len;
    memcpy(slot->payload, payload, payload_len);
    slot->present = HAL_TRUE;
    jb->buffered++;
    return HAL_OK;
}

int voip_jitter_tick(voip_jitter *jb, hal_s16 *pcm, hal_bool *played)
{
    voip_jitter_slot *slot;
    hal_u32 idx;
    int span;
    int rc;
    int plc;

    if (jb == NULL || pcm == NULL || played == NULL) {
        return HAL_ERR_INVAL;
    }
    *played = HAL_FALSE;
    memset(pcm, 0, (hal_size)jb->frame_samples * sizeof(hal_s16));
    if (!jb->initialized) {
        return HAL_OK;
    }

    if (!jb->started) {
        span = (int)seq_delta(jb->highest_seq, jb->next_seq) + 1;
        if (span < (int)jb->target_depth) {
            return HAL_OK;
        }
        jb->started = HAL_TRUE;
    }

    plc = 0;
    rc = HAL_OK;
    idx = (hal_u32)jb->next_seq % jb->capacity;
    slot = &jb->slots[idx];
    if (slot->present && slot->seq == jb->next_seq) {
        rc = voip_opus_decode(jb->decoder, slot->payload, slot->len,
                              pcm, jb->frame_samples);
        slot->present = HAL_FALSE;
        jb->buffered--;
        if (rc != HAL_OK) {
            plc = 1;
            rc = voip_opus_decode(jb->decoder, NULL, 0,
                                  pcm, jb->frame_samples);
        }
    } else if (jb->buffered != 0) {
        /* There are newer packets, so this missing frame is a real gap. */
        plc = 1;
        rc = voip_opus_decode(jb->decoder, NULL, 0, pcm, jb->frame_samples);
    } else {
        /* Fully starved: hold the sequence cursor and wait for packets. */
        return HAL_OK;
    }

    if (plc) {
        jb->plc_count++;
    }
    if (rc != HAL_OK) {
        memset(pcm, 0, (hal_size)jb->frame_samples * sizeof(hal_s16));
    }

    jb->next_seq = (hal_u16)(jb->next_seq + 1u);
    jb->frames_played++;
    *played = HAL_TRUE;
    return rc;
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
