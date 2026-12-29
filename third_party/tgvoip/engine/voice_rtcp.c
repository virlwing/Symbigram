/* SPDX-License-Identifier: GPL-3.0-or-later
 * One negotiated Opus stream, 48 kHz RTP clock, relative NTP timestamps.
 */
#include "call_media.h"
#include <string.h>

static hal_u32 read32(const hal_u8 *p)
{
    return ((hal_u32)p[0] << 24) | ((hal_u32)p[1] << 16)
         | ((hal_u32)p[2] << 8) | p[3];
}
static void write32(hal_u8 *p, hal_u32 v)
{
    p[0] = (hal_u8)(v >> 24);
    p[1] = (hal_u8)(v >> 16);
    p[2] = (hal_u8)(v >> 8);
    p[3] = (hal_u8)v;
}

void voice_note_rtp(voice_rtcp *r, hal_u16 seq, hal_u32 ts, hal_u32 now)
{
    hal_u32 transit = now * 48u - ts;
    if (!r->received) {
        r->base = r->highest = seq;
    } else {
        hal_u32 d = transit - r->transit;
        hal_u16 step = (hal_u16)(seq - (hal_u16)r->highest);
        if (step < 32768u) r->highest += step;
        if (d > 0x7fffffffu) d = 0u - d;
        if (d < 0x08000000u)
            r->jitter16 += d - ((r->jitter16 + 8u) >> 4);
    }
    r->received++;
    r->transit = transit;
}

static void make_block(voice_rtcp *r, hal_u8 *p, hal_u32 peer, hal_u32 now)
{
    hal_u32 expected = r->highest - r->base + 1u;
    hal_u32 interval = expected - r->prior_expected;
    hal_u32 got = r->received - r->prior_received;
    hal_u32 delta = now - r->sr_time;
    hal_u32 lost = expected - r->received;
    hal_u32 fraction = 0;
    if (interval > got) fraction = ((interval - got) << 8) / interval;
    if (expected >= r->received && lost > 0x7fffffu) lost = 0x7fffffu;
    write32(p, peer);
    write32(p+4, (lost & 0xffffffu) | ((fraction > 255u ? 255u : fraction) << 24));
    write32(p+8, r->highest);
    write32(p+12, r->jitter16 >> 4);
    write32(p+16, r->lsr);
    write32(p+20, r->sr_received ? ((delta / 1000u) << 16) +
            ((delta % 1000u) << 16) / 1000u : 0u);
}

int voice_send_rtcp(call_media *m, hal_u32 now, ice_agent_send_fn send)
{
    static const char digits[] = "0123456789abcdef";
    voice_rtcp *r = &m->rtcp;
    hal_u8 packet[72], wire[86];
    hal_size n, size;
    int sender, rc;
    unsigned int i;
    if ((hal_s32)(now - r->next) < 0) return HAL_OK;
    sender = m->frames_sent != r->prior_sent;
    n = sender ? 28u : 8u;
    memset(packet, 0, sizeof(packet));
    packet[0] = 0x80;
    packet[1] = (hal_u8)(sender ? 200 : 201);
    write32(packet+4, m->audio_ssrc);
    if (sender) {
        hal_u32 ms = now % 1000u;
        write32(packet+8, now / 1000u);
        write32(packet+12, ms * 4294967u + ms * 296u / 1000u);
        write32(packet+16, r->last_tx_ts + (now - r->last_tx_ms) * 48u);
        write32(packet+20, m->frames_sent);
        write32(packet+24, r->octets);
    }
    if (r->received) {
        make_block(r, packet+n, m->ctrl.peer_audio_ssrc, now);
        packet[0]++;
        n += 24u;
    }
    packet[3] = (hal_u8)(n / 4u - 1u);
    /* SDES with a session-local CNAME from the random audio SSRC. */
    write32(packet+n, 0x81ca0004u);
    write32(packet+n+4, m->audio_ssrc);
    packet[n+8] = 1;
    packet[n+9] = 8;
    for (i = 0; i < 8u; i++)
        packet[n+10+i] = (hal_u8)digits[(m->audio_ssrc >> (28u-i*4u)) & 15u];
    rc = voip_srtcp_protect(r->tx, packet, n+20u, wire, sizeof(wire), &size);
    if (rc != HAL_OK) return rc;
    rc = send(m, &m->selected_remote, wire, size);
    if (rc == HAL_ERR_AGAIN) return HAL_OK;
    if (rc != HAL_OK) return rc;
    r->prior_expected = r->received ? r->highest - r->base + 1u : 0u;
    r->prior_received = r->received;
    r->prior_sent = m->frames_sent;
    r->sent++;
    r->next = now + (r->sent == 1u ? 1200u : 5000u);
    return HAL_OK;
}

void voice_read_rtcp(call_media *m, const hal_u8 *p, hal_size n, hal_u32 now)
{
    voice_rtcp *r = &m->rtcp;
    hal_u8 plain[CALL_MEDIA_MAX_DTLS_PACKET];
    hal_size len, pos, size, offset, i;
    if (!m->media_started || n < 22u || read32(p+4) != m->ctrl.peer_audio_ssrc ||
        voip_srtcp_unprotect(r->rx, p, n, plain, sizeof(plain), &len) != HAL_OK)
        goto drop;
    /* Validate every component before committing any report statistics. */
    for (pos = 0; pos < len; pos += size) {
        const hal_u8 *q = plain + pos;
        hal_size useful;
        if (len-pos < 4u || (q[0] >> 6) != 2u) goto drop;
        size = (((hal_size)q[2] << 8) + q[3] + 1u) * 4u;
        if (size > len-pos) goto drop;
        useful = size;
        if (q[0] & 32u) {
            if (size != len-pos || !q[size-1] || q[size-1] > size-4u) goto drop;
            useful -= q[size-1];
        }
        if (q[1] == 200 || q[1] == 201) {
            offset = q[1] == 200 ? 28u : 8u;
            if (useful < offset + 24u*(q[0]&31u)) goto drop;
        }
    }
    for (pos = 0; pos < len; pos += size) {
        const hal_u8 *q = plain + pos;
        size = (((hal_size)q[2] << 8) + q[3] + 1u) * 4u;
        if ((q[1] != 200 && q[1] != 201) || read32(q+4) != m->ctrl.peer_audio_ssrc)
            continue;
        m->last_peer_ms = now;
        if (q[1] == 200) {
            r->sr_received++;
            r->lsr = read32(q+10);
            r->sr_time = now;
            r->peer_packets = read32(q+20);
            r->peer_octets = read32(q+24);
            offset = 28u;
        } else {
            r->rr_received++;
            offset = 8u;
        }
        for (i = 0; i < (q[0]&31u); i++, offset += 24u) {
            if (read32(q+offset) != m->audio_ssrc) continue;
            r->blocks++;
            r->peer_loss = read32(q+offset+4);
            r->peer_jitter = read32(q+offset+12);
        }
    }
    return;
drop:
    r->drops++;
}
