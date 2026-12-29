/*
 * tgcalls V2 call-setup controller.
 *
 * Drives the JSON handshake on top of call_control:
 *   caller: sends InitialSetup(actpass) at start; callee answers passively
 *   both:   exchange Candidates and (when DTLS is up) NegotiateChannels
 *   both:   queue/receive ACKs through call_control
 *
 * It deliberately has no UDP, DTLS or audio dependencies.  The host supplies
 * local ICE credentials and the DTLS certificate fingerprint, sends the
 * emitted phone.sendSignalingData packets, delivers incoming packets here,
 * and drives ICE/DTLS when the controller reports remote setup and candidates.
 */

#ifndef TGVOIP_CALL_CONTROLLER_H
#define TGVOIP_CALL_CONTROLLER_H

#include "call_control.h"
#include "call_signaling.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum call_controller_event {
    CALL_CONTROLLER_EVENT_REMOTE_SETUP = 1,
    CALL_CONTROLLER_EVENT_REMOTE_CANDIDATE,
    CALL_CONTROLLER_EVENT_NEGOTIATED,
    CALL_CONTROLLER_EVENT_REMOTE_MEDIA_STATE
} call_controller_event;

/* data is unused for SETUP, const char *sdpString for CANDIDATE,
 * unused for NEGOTIATED, const call_signal_media_state * for MEDIA_STATE.
 * Event and emit callbacks must not call back into the controller. */
typedef int (*call_controller_emit_fn)(void *user, const hal_u8 *packet,
                                       hal_size packet_len);
typedef void (*call_controller_event_fn)(void *user, call_controller_event event,
                                         const void *data);

typedef struct call_controller_config {
    hal_bool is_caller;
    const hal_u8 *key;                  /* 256-byte call DH key */
    const char *local_ufrag;
    const char *local_pwd;
    const char *local_fingerprint_hash; /* e.g. "sha-256" */
    const char *local_fingerprint;      /* colon-separated hex */
    hal_u32 audio_ssrc;
    hal_u32 video_ssrc;                 /* video_ssrc+1 is used for RTX */
    call_controller_emit_fn emit_packet;
    call_controller_event_fn event;
    void *user;
} call_controller_config;

typedef struct call_controller {
    call_control control;
    int ready;
    int is_caller;

    char local_ufrag[65];
    char local_pwd[129];
    char local_fp_hash[24];
    char local_fp[120];
    char local_setup[16];
    int local_setup_sent;

    char remote_ufrag[65];
    char remote_pwd[129];
    char remote_fp_hash[24];
    char remote_fp[120];
    char remote_setup[16];
    int remote_setup_known;

    hal_u32 audio_ssrc;
    hal_u32 video_ssrc;
    hal_u32 peer_audio_ssrc;
    int peer_audio_pt;
    hal_u32 peer_video_ssrc;

    char exchange_id[24];
    int offer_sent;
    int negotiated;
    char pending_exchange_id[24];
    int have_pending_remote_offer;

    call_signal_media_state remote_media;
    int remote_media_known;

    call_controller_emit_fn emit_packet;
    call_controller_event_fn event;
    void *user;
} call_controller;

/*
 * Validate and copy local parameters, generate a random exchange id, and
 * initialise the encrypted channel.  The caller keeps ownership of the key and
 * other string arguments.  HAL_ERR_INVAL for missing/overlong parameters;
 * HAL_ERR_IO if exchange-id random generation fails.
 */
int call_controller_init(call_controller *c, const call_controller_config *cfg);

/* Caller: emit InitialSetup(actpass), once.  Callee: no-op until the peer's
 * setup arrives. */
int call_controller_start(call_controller *c);

/* Emit a Candidates message containing one local SDP candidate line. */
int call_controller_add_candidate(call_controller *c, const char *sdp);

/* Call after DTLS is established.  Emits our NegotiateChannels offer once and
 * answers any remote offer that arrived first.  No-op if already offered. */
int call_controller_set_media_ready(call_controller *c);

/*
 * Decrypt, acknowledge and dispatch one phone.sendSignalingData payload.
 * Replies (passive InitialSetup, NegotiateChannels reply) are emitted through
 * emit_packet before the ACK packet.  HAL_ERR_INVAL/NOMEM come from the
 * control channel; CALL_CONTROL_ERR_REPLAY means the packet was a duplicate.
 * Emit errors are returned after state has been updated; the host should end
 * or reconnect the call rather than silently ignore them.
 */
int call_controller_handle_packet(call_controller *c, const void *packet,
                                  hal_size packet_len);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_CALL_CONTROLLER_H */
