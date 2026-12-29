/*
 * Small fixed-capacity Opus jitter buffer for one SSRC.
 *
 * Packets are ordered by sequence number and decoded at their native
 * duration. Each speaker tick consumes 20 ms of PCM across packet boundaries.
 * On starvation the sequence cursor waits for the next arrival. All storage
 * is part of the call arena. The caller retains ownership of the decoder.
 */

#ifndef TGVOIP_VOIP_JITTER_H
#define TGVOIP_VOIP_JITTER_H

#include "hal.h"
#include "opus_codec.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VOIP_JITTER_MAX_FRAMES 32u
#define VOIP_JITTER_MAX_PACKET_BYTES VOIP_OPUS_MAX_PACKET_BYTES

typedef struct voip_jitter voip_jitter;

/*
 * capacity_frames: 2..32 slots.
 * target_depth_frames: prefill in 20 ms ticks, capped by packet capacity.
 * frame_samples: PCM samples per 20 ms frame (160 or 320).
 */
int voip_jitter_create(voip_jitter **out, hal_arena *arena,
                       voip_opus_decoder *decoder,
                       hal_u32 capacity_frames,
                       hal_u32 target_depth_frames,
                       hal_u32 frame_samples);

/* Does not destroy the caller-owned Opus decoder. */
void voip_jitter_destroy(voip_jitter *jb);

/*
 * Offer one received Opus payload. payload_len must be 1..1275 (zero-length
 * DTX packets are not handled by this phase). Returns HAL_OK for valid
 * packets, including ones intentionally dropped as late/duplicate/too-far;
 * the counters below record those drops. Returns HAL_ERR_INVAL/HAL_ERR_NOMEM
 * for malformed calls.
 */
int voip_jitter_push(voip_jitter *jb, hal_u16 rtp_seq, hal_u32 rtp_timestamp,
                     const hal_u8 *payload, hal_size payload_len);

/*
 * Advance playout by one 20 ms tick. Fills exactly frame_samples samples.
 * *played is HAL_TRUE if a decoded or concealed frame was produced; it is
 * HAL_FALSE for prefill silence or a fully-starved buffer (output is silence).
 */
int voip_jitter_tick(voip_jitter *jb, hal_s16 *pcm, hal_bool *played);

/* Diagnostics/test hooks. */
hal_bool voip_jitter_started(const voip_jitter *jb);
hal_u32 voip_jitter_frames_played(const voip_jitter *jb);
hal_u32 voip_jitter_plc_count(const voip_jitter *jb);
hal_u32 voip_jitter_late_count(const voip_jitter *jb);
hal_u32 voip_jitter_duplicate_count(const voip_jitter *jb);
hal_u32 voip_jitter_drop_count(const voip_jitter *jb);
hal_u32 voip_jitter_decoded_packets(const voip_jitter *jb);
hal_u32 voip_jitter_long_packets(const voip_jitter *jb);
hal_u32 voip_jitter_decode_errors(const voip_jitter *jb);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_VOIP_JITTER_H */
