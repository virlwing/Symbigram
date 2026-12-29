/*
 * SRTP packet protection: RFC 3711, profile SRTP_AES128_CM_HMAC_SHA1_80.
 *
 * mbedtls performs the DTLS handshake and exports the SRTP master key/salt
 * pairs; this module implements the packet transform itself (AES-128-CM key
 * derivation and encryption, HMAC-SHA1-80 authentication, ROC handling and a
 * 64-packet receive replay window). One context handles one direction and one
 * SSRC, which matches a single audio stream. SRTCP uses separate contexts and replay windows.
 *
 * The RTP header, CSRC list and RTP header extensions are authenticated but
 * left in the clear (standard SRTP, no RFC 6904 header-extension encryption,
 * no MKI). RTP padding bytes, when present, are part of the encrypted payload.
 */

#ifndef TGVOIP_SRTP_H
#define TGVOIP_SRTP_H

#include "hal.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VOIP_SRTP_MASTER_KEY_LEN  16u
#define VOIP_SRTP_MASTER_SALT_LEN 14u
#define VOIP_SRTP_AUTH_TAG_LEN    10u
#define VOIP_SRTP_REPLAY_WINDOW   64u

#define VOIP_SRTP_DIRECTION_SEND    1
#define VOIP_SRTP_DIRECTION_RECEIVE 2

typedef struct voip_srtp voip_srtp;

/*
 * Create one direction context from a (master_key, master_salt) pair. For a
 * real call the send context uses the local writer's keys from the DTLS-SRTP
 * exporter and the receive context uses the remote writer's keys.
 *
 * direction is VOIP_SRTP_DIRECTION_SEND or _RECEIVE. The context starts with
 * no packets processed (ROC 0, no highest sequence). Key derivation uses no
 * key-derivation rate (kdr = 0); a context must be replaced before 2^48
 * packets, which is far beyond a voice call's lifetime.
 */
int voip_srtp_create(voip_srtp **out, hal_arena *arena,
                     const hal_u8 master_key[VOIP_SRTP_MASTER_KEY_LEN],
                     const hal_u8 master_salt[VOIP_SRTP_MASTER_SALT_LEN],
                     int direction);

/* RFC 3711 SRTCP. Separate instance per SSRC/direction, same master
 * material as SRTP. Encrypted packets only. Buffers must not overlap. */
int voip_srtcp_create(voip_srtp **out, hal_arena *arena,
                      const hal_u8 *key, const hal_u8 *salt, int direction);
int voip_srtcp_protect(voip_srtp *ctx, const hal_u8 *in, hal_size n,
                       hal_u8 *out, hal_size cap, hal_size *written);
int voip_srtcp_unprotect(voip_srtp *ctx, const hal_u8 *in, hal_size n,
                         hal_u8 *out, hal_size cap, hal_size *written);

void voip_srtp_destroy(voip_srtp *srtp);

/*
 * Protect one RTP packet. Input is the complete RTP packet (header +
 * payload); output is header + encrypted payload + 10-byte auth tag.
 * Returns HAL_OK and sets *out_len, HAL_ERR_NOMEM for insufficient output
 * capacity, HAL_ERR_INVAL for malformed RTP, or HAL_ERR_IO for a crypto
 * primitive failure. Buffers must not overlap.
 */
int voip_srtp_protect_rtp(voip_srtp *srtp,
                          const hal_u8 *rtp, hal_size rtp_len,
                          hal_u8 *out, hal_size out_cap, hal_size *out_len);

/*
 * Authenticate and decrypt one SRTP packet. Replay, forged tags, malformed
 * RTP and buffers that do not fit all return HAL_ERR_INVAL; the receive state
 * is updated only after successful authentication and decryption. Partial,
 * failed plaintext leaves *out_len at 0. Buffers must not overlap.
 */
int voip_srtp_unprotect_rtp(voip_srtp *srtp,
                            const hal_u8 *srtp_pkt, hal_size srtp_len,
                            hal_u8 *out, hal_size out_cap, hal_size *out_len);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_SRTP_H */
