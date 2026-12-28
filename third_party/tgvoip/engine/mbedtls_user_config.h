/*
 * Extra mbedtls features needed by the call engine. Passed to mbedtls via
 * MBEDTLS_USER_CONFIG_FILE. mbedtls 3.6's default config already enables
 * DTLS 1.2, X.509 parsing/writing, ECDSA P-256 and platform calloc hooks; the
 * DTLS-SRTP extension is the one feature we must switch on explicitly.
 *
 * mbedtls only negotiates use_srtp / exports SRTP master keys. Packet
 * protection lives in engine/srtp.c.
 */
#ifndef TGVOIP_MBEDTLS_USER_CONFIG_H
#define TGVOIP_MBEDTLS_USER_CONFIG_H

#define MBEDTLS_SSL_DTLS_SRTP

#endif /* TGVOIP_MBEDTLS_USER_CONFIG_H */
