/*
 * Call-protocol cryptography core (tgcalls V2 signaling).
 *
 * Pure C89 logic, apart from mbedtls primitives used inside the .c file.
 * This module is deliberately hidden behind call_crypto.h: no mbedtls type
 * appears here. The only platform call is hal_random() for DH exponents and
 * the arena-backed mbedtls calloc/free configured by the host.
 */

#ifndef TGVOIP_CALL_CRYPTO_H
#define TGVOIP_CALL_CRYPTO_H

#include "hal.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CALL_KEY_SIZE            256u
#define CALL_KEY_FINGERPRINT_SIZE 8u
#define CALL_SIG_MSG_KEY_SIZE    16u

/* V2 EncryptedConnection record tags and sequence flags. */
#define CALL_SIG_TAG_CUSTOM        0x7fu
#define CALL_SIG_TAG_ACK           0xffu
#define CALL_SIG_TAG_EMPTY         0xfeu
#define CALL_SIG_SINGLE_MESSAGE_BIT 0x80000000u
#define CALL_SIG_REQUIRES_ACK_BIT   0x40000000u
#define CALL_SIG_COUNTER_MASK       0x3fffffffu

/*
 * Telegram call DH group. Phase 2 supports the protocol's 2048-bit,
 * 256-byte prime with a small generator g. The caller is responsible for
 * obtaining p from authenticated messages.getDhConfig and for validating it
 * as a safe prime (that check is added with the live signaling layer).
 */
typedef struct call_dh_group {
    const hal_u8 *p;      /* exactly CALL_KEY_SIZE bytes, big-endian */
    hal_size p_len;       /* must equal CALL_KEY_SIZE */
    hal_u32 g;            /* 2..7 */
} call_dh_group;

/* Private exponent plus public value, each left-padded to 256 bytes. */
typedef struct call_dh_secret {
    hal_u8 exp[CALL_KEY_SIZE];
    hal_u8 pub[CALL_KEY_SIZE];
} call_dh_secret;

/*
 * Generate a random exponent and g^exp mod p using the gotd/tgcalls algorithm:
 * read 256 bytes from hal_random(), optionally XOR server_random (256 bytes),
 * reduce modulo p-3 and add 2, then retry up to 16 times until the public
 * value lies strictly inside (2^1984, p - 2^1984).
 *
 * server_random may be NULL with length 0, or exactly CALL_KEY_SIZE bytes.
 * Fails with HAL_ERR_IO if hal_random fails, HAL_ERR_INVAL on bad arguments,
 * HAL_ERR_NOMEM if mbedtls bignum allocation fails.
 */
int call_dh_generate(const call_dh_group *group,
                     const hal_u8 *server_random,
                     hal_size server_random_len,
                     call_dh_secret *secret);

/*
 * Compute the 256-byte shared key from the peer's public value and our
 * secret, exactly as phone call DH does. peer_public is big-endian, 1..256
 * bytes; shorter values are accepted and left-padded. Values outside the
 * safety range, zero, one, p-1 and above are rejected.
 *
 * fingerprint_le receives the low 64 bits of SHA-1(shared_key), little
 * endian (the TL key_fingerprint byte order). It may be NULL.
 */
int call_dh_compute_key(const call_dh_group *group,
                        const call_dh_secret *secret,
                        const hal_u8 *peer_public,
                        hal_size peer_public_len,
                        hal_u8 shared_key[CALL_KEY_SIZE],
                        hal_u8 fingerprint_le[CALL_KEY_FINGERPRINT_SIZE]);

/* Compute only the 8-byte little-endian key fingerprint. */
int call_key_fingerprint(const hal_u8 key[CALL_KEY_SIZE],
                         hal_u8 fingerprint_le[CALL_KEY_FINGERPRINT_SIZE]);

/*
 * Build the plaintext record bodies used by EncryptedConnection.
 *
 * message_body:  seq(4 BE) | 0x7f | payload_len(4 BE) | payload
 * acks_body:     head_seq(4 BE) | 0xfe |
 *                (ack_seq(4 BE) | 0xff) * ack_count
 *
 * The caller chooses seq/head_seq, including ack-flag bits if wanted. The
 * buffers must not overflow the supplied capacity. ack_count must be >= 1.
 */
int call_sig_build_message_body(hal_u32 seq,
                                const void *payload,
                                hal_size payload_len,
                                hal_u8 *body_out,
                                hal_size body_cap,
                                hal_size *body_len);

int call_sig_build_acks_body(hal_u32 head_seq,
                             const hal_u32 *ack_seqs,
                             hal_size ack_count,
                             hal_u8 *body_out,
                             hal_size body_cap,
                             hal_size *body_len);

/*
 * Encrypt/decrypt one EncryptedConnection packet:
 *   [ msg_key(16) | AES-256-CTR(body) ]
 *
 * local_is_caller describes THIS endpoint's role (it is not the direction of
 * a particular packet). The key offset x is 128 for the caller's outgoing
 * records and 136 for the callee's outgoing records; decryption uses the x of
 * the sender. This matches tgcalls' EncryptedConnection and gotd's
 * signalingEncryption.
 *
 * encrypt_packet requires body_len >= 1 and packet_cap >= 16 + body_len.
 * decrypt_packet requires packet_len >= 21 and reconstructs the exact sender
 * body after verifying msg_key. Input and output buffers must not overlap.
 * Neither function tracks sequence numbers/replays; that belongs to the
 * stateful channel layer.
 *
 * Errors: HAL_ERR_INVAL for malformed/forged input or capacity problems,
 * HAL_ERR_NOMEM for mbedtls allocation failure, HAL_ERR_IO for an unexpected
 * crypto primitive failure.
 */
int call_sig_encrypt_packet(const hal_u8 key[CALL_KEY_SIZE],
                            hal_bool local_is_caller,
                            const hal_u8 *body,
                            hal_size body_len,
                            hal_u8 *packet_out,
                            hal_size packet_cap,
                            hal_size *packet_len);

int call_sig_decrypt_packet(const hal_u8 key[CALL_KEY_SIZE],
                            hal_bool local_is_caller,
                            const hal_u8 *packet,
                            hal_size packet_len,
                            hal_u8 *body_out,
                            hal_size body_cap,
                            hal_size *body_len);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_CALL_CRYPTO_H */
