/*
 * ICE candidates and ICE STUN Binding messages.
 *
 * This is the transport-facing layer below call_controller.  It parses SDP
 * candidates, builds Pion-compatible short-term-credential Binding requests /
 * success responses (USERNAME, PRIORITY, ICE-CONTROLLING/CONTROLLED,
 * USE-CANDIDATE, MESSAGE-INTEGRITY, FINGERPRINT) and verifies their integrity.
 * It does not run ICE checks or own sockets; that is the next layer.
 */

#ifndef TGVOIP_ICE_STUN_H
#define TGVOIP_ICE_STUN_H

#include "hal.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ICE_CANDIDATE_MAX_LEN 255u
#define ICE_STUN_MAX_MESSAGE 1024u
#define ICE_STUN_TX_LEN 12u
#define ICE_STUN_MAX_USERNAME 191u

#define ICE_CANDIDATE_TYPE_HOST 126u
#define ICE_CANDIDATE_TYPE_SRFLX 100u
#define ICE_CANDIDATE_TYPE_PRFLX 110u
#define ICE_CANDIDATE_TYPE_RELAY 0u
#define ICE_LOCAL_PREFERENCE 65535u

typedef struct ice_candidate {
    char foundation[16];
    int component;
    char transport[8];
    hal_u32 priority;
    hal_addr addr;
    char type[12];
} ice_candidate;

/* Parse an SDP candidate line ("candidate:..." or "a=candidate:...").  Only
 * UDP and numeric IPv4 candidates are accepted for now; Telegram's reflector
 * hostnames return HAL_ERR_UNSUPPORTED. */
int ice_candidate_parse(const char *sdp, ice_candidate *out);

/* Format back into the sdpString form used by tgcalls Candidates JSON. */
int ice_candidate_format(const ice_candidate *c, char *out, hal_size cap,
                         hal_size *out_len);

/* RFC 8445 candidate priority formula. */
hal_u32 ice_candidate_priority(hal_u32 type_preference, hal_u32 local_preference,
                              int component);

/* Build a local host candidate with the standard host type/local preference. */
int ice_candidate_host(ice_candidate *out, const char *foundation,
                       const hal_addr *addr);

typedef struct ice_stun_request {
    hal_u8 transaction[ICE_STUN_TX_LEN];
    const char *username;
    const char *password;
    hal_u32 priority;
    hal_u8 tiebreaker[8];
    int controlling;    /* 1: ICE-CONTROLLING, 0: ICE-CONTROLLED */
    int use_candidate;
} ice_stun_request;

/* Build a Binding Request.  Attribute order matches Pion's ICE agents:
 * USERNAME, USE-CANDIDATE (if set), ICE-CONTROLLING/CONTROLLED, PRIORITY,
 * MESSAGE-INTEGRITY, FINGERPRINT. */
int ice_stun_build_request(const ice_stun_request *req, hal_u8 *out,
                           hal_size cap, hal_size *out_len);

/* Build a plain STUN Binding request (header only, no credentials) for
 * querying an external STUN server and learning the mapped address. */
int ice_stun_build_binding_probe(const hal_u8 transaction[ICE_STUN_TX_LEN],
                                 hal_u8 *out, hal_size cap, hal_size *out_len);

/* Build a Binding Success Response to a request with the given transaction id:
 * XOR-MAPPED-ADDRESS, MESSAGE-INTEGRITY, FINGERPRINT. */
int ice_stun_build_response(const hal_u8 transaction[ICE_STUN_TX_LEN],
                            const hal_addr *mapped, const char *password,
                            hal_u8 *out, hal_size cap, hal_size *out_len);

typedef struct ice_stun_message {
    int is_request;
    int is_success;
    hal_u8 transaction[ICE_STUN_TX_LEN];
    int has_username;
    char username[ICE_STUN_MAX_USERNAME + 1u];
    int has_priority;
    hal_u32 priority;
    int has_role;
    int controlling;          /* with ICE-CONTROLLING; else ICE-CONTROLLED */
    hal_u8 tiebreaker[8];
    int use_candidate;
    int has_xor_mapped;
    hal_addr xor_mapped;
    int has_integrity;
    int has_fingerprint;
} ice_stun_message;

/* True when a UDP datagram looks like a STUN message (RFC 7983 demux). */
int ice_stun_is_message(const hal_u8 *data, hal_size len);

/* Structural decode; does not verify the keyed integrity. */
int ice_stun_parse(const hal_u8 *msg, hal_size len, ice_stun_message *out);

/* Verify both MESSAGE-INTEGRITY (HMAC-SHA1, short-term password) and
 * FINGERPRINT.  Both are mandatory for this ICE implementation.  Returns
 * HAL_OK only when both are present and correct. */
int ice_stun_verify(const hal_u8 *msg, hal_size len, const char *password);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_ICE_STUN_H */
