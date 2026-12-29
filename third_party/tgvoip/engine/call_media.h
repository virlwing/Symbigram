/*
 * call_media - one voice call's transport/audio session.
 *
 * It orchestrates the pieces that the narrower engine modules deliberately do
 * not own: runtime certificate identity, the V2 controller, host-candidate ICE,
 * DTLS-SRTP, SRTP, RTP, fixed-point Opus and the jitter buffer.  Packet I/O,
 * signaling I/O and the 20 ms audio rings are supplied by the host through
 * call_media_io; there are no sockets, threads or Qt dependencies here.
 *
 * Integration order:
 *   init -> start (caller) -> handle_signaling(packets) -> tick(now_ms)
 * The host must keep calling tick at least every 20 ms once media is active.
 */

#ifndef TGVOIP_CALL_MEDIA_H
#define TGVOIP_CALL_MEDIA_H

#include "hal.h"
#include "call_controller.h"
#include "ice_agent.h"
#include "turn_udp.h"
#include "dtls_srtp.h"
#include "srtp.h"
#include "voice_rtcp.h"
#include "reflector.h"
#include "opus_codec.h"
#include "voip_jitter.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CALL_MEDIA_ARENA_BYTES        (128u * 1024u)
#define CALL_MEDIA_SETUP_MS           35000u
#define CALL_MEDIA_IDLE_MS            20000u
#define CALL_MEDIA_SPEAKER_STALL_MS   3000u
#define CALL_MEDIA_SAMPLE_RATE        16000u
#define CALL_MEDIA_FRAME_SAMPLES      320u
#define CALL_MEDIA_MAX_DTLS_QUEUE     16u
#define CALL_MEDIA_MAX_DTLS_PACKET    2048u
#define CALL_MEDIA_MAX_REMOTE_CANDS   8u
#define CALL_MEDIA_MAX_CANDIDATE_LEN  255u
#define CALL_MEDIA_CERT_PEM_MAX       2048u
#define CALL_MEDIA_KEY_PEM_MAX        1024u

typedef enum call_media_event {
    CALL_MEDIA_EVENT_NONE = 0,
    CALL_MEDIA_EVENT_ICE_SELECTED = 1,
    CALL_MEDIA_EVENT_DTLS_READY,
    CALL_MEDIA_EVENT_NEGOTIATED,
    CALL_MEDIA_EVENT_MEDIA_ACTIVE,
    CALL_MEDIA_EVENT_FAILED
} call_media_event;

typedef struct call_media_io {
    void *ctx;
    /* Send one sealed phone.sendSignalingData packet. */
    int (*signaling_send)(void *ctx, const hal_u8 *packet, hal_size len);
    /* Datagram send/recv. RECV must not block and returns HAL_ERR_AGAIN dry. */
    int (*udp_send)(void *ctx, const hal_addr *to, const void *data, hal_size len);
    int (*udp_recv)(void *ctx, hal_addr *from, void *buf, hal_size cap, hal_size *len);
    /* One 20 ms mono signed-16 frame, 320 samples at 16 kHz. */
    int (*audio_mic_read)(void *ctx, hal_s16 *frame);
    int (*audio_spk_write)(void *ctx, const hal_s16 *frame);
    hal_u32 (*now_ms)(void *ctx);
    void (*event)(void *ctx, call_media_event event, int detail);
} call_media_io;

typedef struct call_media {
    call_media_io io;
    call_controller ctrl;
    ice_agent ice;
    turn_udp turn;
    voice_rtcp rtcp;
    reflector_port reflectors[CALL_MAX_REFLECTORS];
    int reflector_count;
    hal_u8 reflector_wire[CALL_MEDIA_MAX_DTLS_PACKET + 24u];
    int relay_only; /* Set before start when phoneCall disallows P2P. */
    hal_arena *arena;
    union {
        long double align;
        hal_u8 bytes[CALL_MEDIA_ARENA_BYTES];
    } arena_storage;

    char cert_pem[CALL_MEDIA_CERT_PEM_MAX];
    char key_pem[CALL_MEDIA_KEY_PEM_MAX];
    char local_ufrag[17];
    char local_pwd[33];
    char local_fp_text[96];
    char local_candidate_sdp[256];
    hal_u8 local_fp[32];
    hal_u8 remote_fp[32];
    hal_u8 tiebreaker[8];
    hal_addr gather_server;
    hal_u8 gather_tx[ICE_STUN_TX_LEN];
    hal_addr reflexive_addr;
    hal_u32 gather_attempts;
    hal_u32 gather_next_ms;
    int gather_enabled;
    int gather_done;
    int reflexive_valid;
    hal_u32 audio_ssrc;
    hal_u32 video_ssrc;
    hal_addr local_addr;
    ice_candidate local_candidate;
    hal_addr selected_remote;

    voip_dtls *dtls;
    voip_srtp *srtp_out;
    voip_srtp *srtp_in;
    voip_opus_encoder *encoder;
    voip_opus_decoder *decoder;
    voip_jitter *jitter;

    hal_u8 dtls_in[CALL_MEDIA_MAX_DTLS_QUEUE][CALL_MEDIA_MAX_DTLS_PACKET];
    hal_size dtls_in_len[CALL_MEDIA_MAX_DTLS_QUEUE];
    hal_u32 dtls_in_count;

    char remote_candidates[CALL_MEDIA_MAX_REMOTE_CANDS][CALL_MEDIA_MAX_CANDIDATE_LEN + 1u];
    hal_u32 remote_candidate_count;

    hal_u16 rtp_seq;
    hal_u32 rtp_ts;
    hal_u32 frames_sent;
    hal_u32 frames_played;
    hal_u32 next_playout_ms;
    hal_u32 setup_ms, last_peer_ms, speaker_wait_ms;
    int setup_started, speaker_waiting, audio_error;
    hal_u32 rtp_received;
    hal_u32 rtp_drops;
    hal_u32 rtp_other_stream;
    hal_u32 rtp_other_payload;
    hal_u32 remote_candidates_dropped;

    int initialized;
    int failed;
    int failed_rc;
    int local_candidate_sent;
    int srflx_candidate_sent;
    int ice_remote_set;
    int ice_selected_seen;
    int dtls_created;
    int dtls_done;
    int media_ready_called;
    int negotiated;
    int media_started;
} call_media;

/*
 * key is the 256-byte call DH key. local_addr is the address:port the host has
 * already bound for UDP.  All callbacks except event are required.  A fresh
 * ECDSA P-256 identity is generated and used for this session's DTLS.
 */
int call_media_init(call_media *m, const hal_u8 key[CALL_KEY_SIZE],
                    int is_caller, const hal_addr *local_addr,
                    const call_media_io *io);

/* Optional: query this STUN server for a server-reflexive candidate.  Call
 * after init and before start; the host candidate is still advertised
 * immediately, and the srflx candidate is added later when the Binding
 * response arrives.  A missing/failed query does not fail the call. */
int call_media_set_stun_server(call_media *m, const hal_addr *server);

/* Append a distinct random-tag IPv4 reflector before starting signaling. */
int call_media_set_reflector(call_media *m, const hal_addr *server,
                             unsigned int id, const hal_u8 peer_tag[16]);

/* Optional IPv4 UDP TURN, configured once before start. Credentials are
 * copied (1..127 bytes each). Direct candidates remain enabled. */
int call_media_set_turn_server(call_media *m, const hal_addr *server,
                               const char *user, const char *password);

/* Caller emits InitialSetup on its first successful call; callee is a no-op. */
int call_media_start(call_media *m);

/* Feed one sealed updatePhoneCallSignalingData packet (duplicates are ignored). */
int call_media_handle_signaling(call_media *m, const void *packet, hal_size len);

/* Drive ICE, DTLS, RTP/RTCP audio, Opus and jitter; pass a monotonic ms. */
int call_media_tick(call_media *m, hal_u32 now_ms);

void call_media_destroy(call_media *m);

int call_media_is_media_active(const call_media *m);
int call_media_has_failed(const call_media *m);
int call_media_last_error(const call_media *m);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_CALL_MEDIA_H */
