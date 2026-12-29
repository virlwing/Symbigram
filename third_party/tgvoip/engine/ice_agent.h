/*
 * Minimal ICE agent with host candidates.
 *
 * The controlling side nominates with USE-CANDIDATE. Relay checklists
 * initiate connectivity checks on both sides. The host owns the socket.
 */

#ifndef TGVOIP_ICE_AGENT_H
#define TGVOIP_ICE_AGENT_H

#include "ice_stun.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ICE_AGENT_MAX_REMOTE 8u
#define ICE_AGENT_MAX_ATTEMPTS 7u
#define ICE_AGENT_RTO_MS 100u
#define ICE_AGENT_KEEPALIVE_MS 5000u

typedef int (*ice_agent_send_fn)(void *user, const hal_addr *to,
                                 const void *data, hal_size len);

typedef struct ice_agent_config {
    int controlling;
    const char *local_ufrag;
    const char *local_pwd;
    hal_u8 tiebreaker[8];
    ice_candidate local;
} ice_agent_config;

typedef struct ice_agent_check {
    hal_addr remote;
    hal_u32 tag; /* Logical peer on a multiplexed relay, zero for ordinary ICE. */
    hal_u8 tx[ICE_STUN_TX_LEN];
    int have_tx;
    unsigned int attempts;
    hal_u32 next_ms;
    int valid;
} ice_agent_check;

typedef struct ice_agent {
    int ready;
    int controlling;
    char local_ufrag[65];
    char local_pwd[129];
    char remote_ufrag[65];
    char remote_pwd[129];
    int remote_known;
    hal_u8 tiebreaker[8];
    ice_candidate local;
    ice_agent_check checks[ICE_AGENT_MAX_REMOTE];
    unsigned int check_count;
    /* Set by the relay before handling an incoming packet and by poll()
     * before synchronous sends. Pinned to the nominated tag on selection. */
    hal_u32 packet_tag;
    int relay_checks;
    unsigned int requests, successes, rejected;
    int selected;
    hal_addr selected_remote;
    hal_u32 keepalive_next_ms;
} ice_agent;

int ice_agent_init(ice_agent *a, const ice_agent_config *cfg);
int ice_agent_set_remote(ice_agent *a, const char *ufrag, const char *pwd);
int ice_agent_add_tagged_candidate(ice_agent *a, const ice_candidate *remote, hal_u32 tag);
int ice_agent_add_remote_candidate(ice_agent *a, const ice_candidate *remote);

/*
 * Periodic tick.  Before selection the controlling agent sends/retransmits
 * checks. Controlled relay checks omit nomination.  After selection both sides
 * send a STUN Binding keepalive every ICE_AGENT_KEEPALIVE_MS so a NAT mapping
 * does not silently expire during a long call.  now_ms is optional; pass 0 for
 * an immediate first controlling check.
 */
int ice_agent_poll(ice_agent *a, hal_u32 now_ms, ice_agent_send_fn send_cb,
                   void *user);

/*
 * Process one STUN datagram from `from`.  Binding requests are answered with
 * a Binding success signed with the local password; a USE-CANDIDATE request
 * selects the pair.  A success response matching a pending transaction
 * selects the remote address for the controlling side.  Datagrams that are
 * not STUN return HAL_ERR_UNSUPPORTED; the host should hand those to DTLS.
 */
int ice_agent_handle_datagram(ice_agent *a, const hal_addr *from,
                              const hal_u8 *data, hal_size len, hal_u32 now_ms,
                              ice_agent_send_fn send_cb, void *user);

/* Returns 1 and copies the selected remote endpoint when ICE has completed. */
int ice_agent_is_selected(const ice_agent *a, hal_addr *remote_out);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_ICE_AGENT_H */
