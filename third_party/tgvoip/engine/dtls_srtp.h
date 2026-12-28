/*
 * DTLS 1.2 + DTLS-SRTP handshake wrapper (mbedtls 3.6 backend).
 *
 * This module performs the peer-to-peer DTLS handshake and exports the SRTP
 * master-keying material for the selected AES128_CM_HMAC_SHA1_80 profile. It
 * does NOT protect RTP packets; engine/srtp.c will consume the exported keys.
 * It also does not demultiplex STUN/DTLS/SRTP: the caller passes only DTLS
 * datagrams to the io.recv callback.
 *
 * Certificates are self-signed and authenticated by comparing the SHA-256
 * fingerprint exchanged in the K-protected call-signaling channel. mbedtls's
 * X.509 chain verification is therefore replaced by a verify callback that
 * accepts, followed by the mandatory fingerprint comparison in this module.
 */

#ifndef TGVOIP_DTLS_SRTP_H
#define TGVOIP_DTLS_SRTP_H

#include "hal.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VOIP_DTLS_ROLE_CLIENT 0
#define VOIP_DTLS_ROLE_SERVER 1

#define VOIP_DTLS_FINGERPRINT_SHA256_LEN 32u
#define VOIP_DTLS_SRTP_KEYING_LEN         60u

typedef struct voip_dtls_io {
    void *ctx;

    /* Send one datagram. HAL_OK = all queued; HAL_ERR_AGAIN = not queued. */
    int (*send)(void *ctx, const void *data, hal_size len);

    /* Receive one datagram without blocking. HAL_ERR_AGAIN = none pending. */
    int (*recv)(void *ctx, void *buf, hal_size cap, hal_size *len);

    /* Monotonic milliseconds for DTLS retransmission timers. */
    hal_u32 (*now_ms)(void *ctx);
} voip_dtls_io;

typedef struct voip_dtls_config {
    int role;                     /* VOIP_DTLS_ROLE_CLIENT or _SERVER */
    const char *cert_pem;         /* local self-signed certificate (PEM) */
    hal_size cert_pem_len;
    const char *key_pem;          /* local ECDSA P-256 private key (PEM) */
    hal_size key_pem_len;

    /*
     * Mandatory peer authentication value learned from call signaling:
     * SHA-256 of the peer certificate DER. Length must be 32 (NULL/0 disables
     * only for early bring-up tests; production must supply it).
     */
    const hal_u8 *expected_peer_fingerprint;
    hal_size expected_peer_fingerprint_len;

    /*
     * Server only: remote transport identifier bound into the DTLS cookie
     * (for example the packed remote IP+port of the nominated ICE pair).
     * Required for the server role, ignored for the client role.
     */
    const hal_u8 *peer_transport_id;
    hal_size peer_transport_id_len;
    voip_dtls_io io;
} voip_dtls_config;

/* Opaque, allocated from arena. */
typedef struct voip_dtls voip_dtls;

int voip_dtls_create(voip_dtls **out, hal_arena *arena,
                     const voip_dtls_config *cfg);

/* Free mbedtls-internal state. The voip_dtls object itself is in the arena. */
void voip_dtls_destroy(voip_dtls *dtls);

/*
 * Drive the DTLS handshake from the engine tick. Call repeatedly until it
 * stops returning HAL_ERR_AGAIN. On HAL_OK the handshake is complete, the
 * SRTP keys are exported and the peer fingerprint has been checked. A failure
 * is sticky and returned again by later calls. Errors:
 *   HAL_ERR_AGAIN  handshake needs more ticks/packets/timer expiry
 *   HAL_ERR_INVAL  peer fingerprint mismatch or unacceptable SRTP profile
 *   HAL_ERR_IO     TLS/mbedtls failure (bad cert/key, alert, timeout, ...)
 */
int voip_dtls_poll(voip_dtls *dtls);

/* SHA-256 of the local/peer certificate DER. Peer is valid once established. */
int voip_dtls_local_fingerprint_sha256(const voip_dtls *dtls,
                                       hal_u8 out[VOIP_DTLS_FINGERPRINT_SHA256_LEN]);
int voip_dtls_peer_fingerprint_sha256(const voip_dtls *dtls,
                                      hal_u8 out[VOIP_DTLS_FINGERPRINT_SHA256_LEN]);

/*
 * After voip_dtls_poll() returned HAL_OK: copy the 60-byte DTLS-SRTP exporter
 * output in RFC 5764 order:
 *   client_write_master_key[16] || server_write_master_key[16] ||
 *   client_write_master_salt[14] || server_write_master_salt[14]
 * Only SRTP_AES128_CM_HMAC_SHA1_80 is accepted in this phase.
 * Returns HAL_ERR_AGAIN before the handshake completes.
 */
int voip_dtls_export_srtp(const voip_dtls *dtls,
                          hal_u8 keying[VOIP_DTLS_SRTP_KEYING_LEN]);

/*
 * Last raw mbedtls error seen while polling (0 if none). Diagnostic only;
 * callers must branch on the HAL_ERR_* result of voip_dtls_poll().
 */
int voip_dtls_last_tls_error(const voip_dtls *dtls);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_DTLS_SRTP_H */
