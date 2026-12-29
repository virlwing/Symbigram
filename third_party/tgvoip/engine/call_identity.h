/*
 * Per-call DTLS identity.
 *
 * Generates a fresh ECDSA P-256 private key and a self-signed X.509 v3
 * certificate in PEM form, and returns the SHA-256 of the certificate DER.
 * The certificate is authenticated only by the fingerprint carried in the
 * tgcalls V2 signaling channel; no CA chain is used.  A fresh identity is
 * intended for each call (or at least each install), never a shared test key.
 */

#ifndef TGVOIP_CALL_IDENTITY_H
#define TGVOIP_CALL_IDENTITY_H

#include "hal.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CALL_IDENTITY_CERT_PEM_MAX   2048u
#define CALL_IDENTITY_KEY_PEM_MAX    1024u
#define CALL_IDENTITY_FINGERPRINT_LEN 32u

/*
 * Write a new certificate and private key as NUL-terminated PEM into the
 * caller's buffers and store their lengths (excluding the terminator) plus
 * the SHA-256 fingerprint of the certificate DER.  Returns HAL_OK, HAL_ERR_INVAL
 * for bad arguments, or HAL_ERR_NOMEM/HAL_ERR_IO if the RNG or mbedtls fails.
 * Uses hal_random() for all randomness.  The certificate is valid for the fixed
 * range 2025-01-01..2035-01-01; WebRTC authenticates by fingerprint, not date.
 */
int call_identity_generate(char *cert_pem, hal_size cert_cap, hal_size *cert_len,
                           char *key_pem, hal_size key_cap, hal_size *key_len,
                           hal_u8 fingerprint[CALL_IDENTITY_FINGERPRINT_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_CALL_IDENTITY_H */
