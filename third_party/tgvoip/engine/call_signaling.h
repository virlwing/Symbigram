/*
 * tgcalls V2 JSON control messages carried inside EncryptedConnection.
 *
 * The wire format is the one used by gotd/td's telegram/calls package and
 * tgcalls V2.  This module only encodes/decodes the JSON bodies; sequencing,
 * encryption and ack/retransmit policy stay in the caller.  It is strict C89
 * and has no allocation or platform dependency beyond hal.h.
 */

#ifndef TGVOIP_CALL_SIGNALING_H
#define TGVOIP_CALL_SIGNALING_H

#include "hal.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CALL_SIGNAL_MAX_CANDIDATES  16u
#define CALL_SIGNAL_MAX_SDP        255u
#define CALL_SIGNAL_MAX_FINGERPRINTS 4u
#define CALL_SIGNAL_MAX_CONTENTS     2u
#define CALL_SIGNAL_MAX_PAYLOAD_TYPES 2u
#define CALL_SIGNAL_MAX_FEEDBACK_TYPES 6u
#define CALL_SIGNAL_MAX_TOKENS     384u

typedef enum call_signal_kind {
    CALL_SIGNAL_KIND_UNKNOWN = 0,
    CALL_SIGNAL_KIND_INITIAL_SETUP,
    CALL_SIGNAL_KIND_CANDIDATES,
    CALL_SIGNAL_KIND_MEDIA_STATE,
    CALL_SIGNAL_KIND_NEGOTIATE_CHANNELS
} call_signal_kind;

typedef struct call_signal_fingerprint {
    char hash[24];
    char setup[16];
    char fingerprint[120];
} call_signal_fingerprint;

typedef struct call_signal_initial_setup {
    char ufrag[65];
    char pwd[129];
    int renomination;
    int fingerprint_count;
    call_signal_fingerprint fingerprints[CALL_SIGNAL_MAX_FINGERPRINTS];
} call_signal_initial_setup;

typedef struct call_signal_candidates {
    int count;
    char sdp[CALL_SIGNAL_MAX_CANDIDATES][CALL_SIGNAL_MAX_SDP + 1];
} call_signal_candidates;

typedef struct call_signal_media_state {
    int muted;
    int low_battery;
    char video_state[32];
    int video_rotation;
    char screencast_state[32];
} call_signal_media_state;

typedef struct call_signal_feedback_type {
    char type[24];
    char subtype[24];
} call_signal_feedback_type;

typedef struct call_signal_payload_type {
    int id;
    char name[24];
    int clockrate;
    int channels;
    int feedback_count;
    call_signal_feedback_type feedback[CALL_SIGNAL_MAX_FEEDBACK_TYPES];
    int useinbandfec;
    int minptime;
} call_signal_payload_type;

typedef struct call_signal_content {
    char type[16];
    hal_u32 ssrc;
    int payload_count;
    call_signal_payload_type payloads[CALL_SIGNAL_MAX_PAYLOAD_TYPES];
} call_signal_content;

typedef struct call_signal_negotiate_channels {
    char exchange_id[24];
    int content_count;
    call_signal_content contents[CALL_SIGNAL_MAX_CONTENTS];
} call_signal_negotiate_channels;

typedef struct call_signal_message {
    call_signal_kind kind;
    union {
        call_signal_initial_setup initial;
        call_signal_candidates candidates;
        call_signal_media_state media;
        call_signal_negotiate_channels negotiate;
    } u;
} call_signal_message;

/*
 * Builders.  Each writes a NUL-terminated JSON body and returns its length in
 * *out_len (not counting the NUL).  HAL_ERR_INVAL means an argument is too
 * long/invalid or the output buffer is too small.  A single fingerprint is
 * sufficient for our client; the parser accepts up to four from a peer.
 */
int call_signal_build_initial_setup(const char *ufrag, const char *pwd,
                                    const char *hash, const char *setup,
                                    const char *fingerprint,
                                    hal_bool renomination,
                                    char *out, hal_size cap, hal_size *out_len);

int call_signal_build_candidates(const char *const *sdp, hal_size count,
                                 char *out, hal_size cap, hal_size *out_len);

int call_signal_build_media_state(hal_bool muted, hal_bool low_battery,
                                  const char *video_state, int video_rotation,
                                  const char *screencast_state,
                                  char *out, hal_size cap, hal_size *out_len);

/*
 * Build the standard audio + video NegotiateChannels offer.  The caller gives
 * both SSRCs (the video one is only negotiated, never sent by this audio-only
 * engine).  Output is byte-for-byte the same shape as gotd/tgcalls V2:
 * Opus/111 with transport-cc and useinbandfec, VP8/100 with the usual feedback
 * list, and the two rtcp-fb RTP extensions.
 */
int call_signal_build_negotiate(const char *exchange_id,
                                hal_u32 audio_ssrc, hal_u32 video_ssrc,
                                char *out, hal_size cap, hal_size *out_len);

/* Answer the peer's audio channel using its stream and payload identifiers. */
int call_signal_build_audio_answer(const char *exchange_id, hal_u32 ssrc, int pt,
                                   char *out, hal_size cap, hal_size *out_len);
int call_signal_is_opus(const call_signal_payload_type *pt);

/*
 * Decode one control message.  Returns HAL_OK for supported and correctly
 * formed messages.  A valid JSON message with an unknown @type sets
 * kind=UNKNOWN and returns HAL_OK so older/newer peers can be ignored.
 * Malformed JSON, a missing @type, or a known message with invalid required
 * fields is HAL_ERR_INVAL.  out must be non-NULL and is fully overwritten.
 */
int call_signal_parse(const char *json, hal_size len, call_signal_message *out);

/* Decode a colon-separated SHA-256 certificate fingerprint (tgcalls
 * fingerprints field) into 32 bytes. */
int call_signal_fingerprint_sha256(const char *text, hal_u8 out[32]);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_CALL_SIGNALING_H */
