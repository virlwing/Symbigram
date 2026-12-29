/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef VOICE_RTCP_H
#define VOICE_RTCP_H
#include "srtp.h"
#include "ice_agent.h"
typedef struct voice_rtcp {
    voip_srtp *tx, *rx;
    hal_u32 next, octets, last_tx_ms, last_tx_ts, prior_sent;
    hal_u32 base, highest, received, prior_received, prior_expected;
    hal_u32 transit, jitter16, lsr, sr_time;
    hal_u32 sent, sr_received, rr_received, blocks, drops;
    hal_u32 peer_loss, peer_jitter, peer_packets, peer_octets;
} voice_rtcp;

struct call_media;
void voice_note_rtp(voice_rtcp *r, hal_u16 seq, hal_u32 ts, hal_u32 now);
void voice_read_rtcp(struct call_media *m, const hal_u8 *p, hal_size n, hal_u32 now);
int voice_send_rtcp(struct call_media *m, hal_u32 now, ice_agent_send_fn send);
#endif
