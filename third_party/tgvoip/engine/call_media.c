/* One voice-call media session. Strict C89, no OS or Qt dependencies. */
#include "turn_internal.h"
#include "call_identity.h"
#include "call_signaling.h"

#include <string.h>

#define OPUS_PAYLOAD_TYPE       111u
#define RTP_FIXED_HEADER        12u

static void put_be16(hal_u8 *p, hal_u16 v)
{
    p[0] = (hal_u8)(v >> 8);
    p[1] = (hal_u8)(v & 0xffu);
}

static void put_be32(hal_u8 *p, hal_u32 v)
{
    p[0] = (hal_u8)(v >> 24);
    p[1] = (hal_u8)((v >> 16) & 0xffu);
    p[2] = (hal_u8)((v >> 8) & 0xffu);
    p[3] = (hal_u8)(v & 0xffu);
}

static hal_u16 get_be16(const hal_u8 *p)
{
    return (hal_u16)(((hal_u16)p[0] << 8) | p[1]);
}

static hal_u32 get_be32(const hal_u8 *p)
{
    return ((hal_u32)p[0] << 24) | ((hal_u32)p[1] << 16)
         | ((hal_u32)p[2] << 8) | (hal_u32)p[3];
}

static void random_hex(char *out, hal_size hex_chars)
{
    hal_u8 bytes[16];
    static const char digits[] = "0123456789abcdef";
    hal_size n = hex_chars / 2u;
    hal_size i;

    if (n > sizeof(bytes)) n = sizeof(bytes);
    if (hal_random(bytes, n) != HAL_OK) {
        for (i = 0u; i < n; i++) bytes[i] = (hal_u8)(0xa5u + i);
    }
    for (i = 0u; i < n; i++) {
        out[i * 2u] = digits[bytes[i] >> 4];
        out[i * 2u + 1u] = digits[bytes[i] & 15u];
    }
    out[n * 2u] = '\0';
}

static void format_fp(const hal_u8 fp[32], char out[96])
{
    static const char digits[] = "0123456789abcdef";
    int i;
    int pos = 0;

    for (i = 0; i < 32; i++) {
        if (i != 0) out[pos++] = ':';
        out[pos++] = digits[fp[i] >> 4];
        out[pos++] = digits[fp[i] & 15];
    }
    out[pos] = '\0';
}

static void emit_event(call_media *m, call_media_event event, int detail)
{
    if (m->io.event != NULL) m->io.event(m->io.ctx, event, detail);
}

static int fail(call_media *m, int rc)
{
    if (!m->failed) {
        m->failed = 1;
        m->failed_rc = rc;
        emit_event(m, CALL_MEDIA_EVENT_FAILED, rc);
    }
    return rc;
}

static int send_signaling(void *user, const hal_u8 *packet, hal_size len)
{
    call_media *m = (call_media *)user;
    return m->io.signaling_send(m->io.ctx, packet, len);
}

static int ice_send(void *user, const hal_addr *to, const void *data, hal_size len)
{
    call_media *m = (call_media *)user;
    return m->io.udp_send(m->io.ctx, to, data, len);
}

enum { DIRECT = 0, CONSUMED = 1, TURN = 2, REFLECTOR = REFLECTOR_ROUTE_BASE };

static int active_route(call_media *m)
{
    int i;
    for (i = 0; i < m->reflector_count; ++i)
        if (m->reflectors[i].ice.selected) return REFLECTOR + i;
    return m->turn.selected ? TURN : DIRECT;
}

static ice_agent *agent_for(call_media *m, int route)
{
    if (route >= REFLECTOR) return &m->reflectors[route - REFLECTOR].ice;
    return route == TURN ? &m->turn.ice : &m->ice;
}

static ice_agent_send_fn sender_for(int route)
{
    if (route >= REFLECTOR) return reflector_send;
    return route == TURN ? turn_send : ice_send;
}

static int selected_send(void *user, const void *data, hal_size len)
{
    call_media *m = (call_media *)user;
    return sender_for(active_route(m))(m, &m->selected_remote, data, len);
}

static int dtls_recv(void *user, void *buf, hal_size cap, hal_size *len)
{
    call_media *m = (call_media *)user;
    hal_size n;

    if (m->dtls_in_count == 0u) {
        if (len != NULL) *len = 0u;
        return HAL_ERR_AGAIN;
    }
    n = m->dtls_in_len[0];
    if (n > cap) return HAL_ERR_INVAL;
    memcpy(buf, m->dtls_in[0], n);
    if (len != NULL) *len = n;
    if (m->dtls_in_count > 1u) {
        memmove(m->dtls_in[0], m->dtls_in[1],
                (hal_size)(m->dtls_in_count - 1u) * sizeof(m->dtls_in[0]));
        memmove(m->dtls_in_len, m->dtls_in_len + 1,
                (hal_size)(m->dtls_in_count - 1u) * sizeof(m->dtls_in_len[0]));
    }
    m->dtls_in_count--;
    return HAL_OK;
}

static hal_u32 now_ms_cb(void *user)
{
    call_media *m = (call_media *)user;
    return m->io.now_ms(m->io.ctx);
}

static void ctrl_event(void *user, call_controller_event event, const void *data)
{
    call_media *m = (call_media *)user;

    if (event == CALL_CONTROLLER_EVENT_REMOTE_CANDIDATE && data != NULL) {
        hal_size n = (hal_size)strlen((const char *)data);
        if (m->remote_candidate_count < CALL_MEDIA_MAX_REMOTE_CANDS
            && n <= CALL_MEDIA_MAX_CANDIDATE_LEN) {
            strcpy(m->remote_candidates[m->remote_candidate_count], (const char *)data);
            m->remote_candidate_count++;
        } else {
            m->remote_candidates_dropped++;
        }
    } else if (event == CALL_CONTROLLER_EVENT_NEGOTIATED) {
        m->negotiated = 1;
        emit_event(m, CALL_MEDIA_EVENT_NEGOTIATED, 0);
    } else if (event == CALL_CONTROLLER_EVENT_REMOTE_MEDIA_STATE) {
        (void)data;
    }
}

static int send_srflx_candidate(call_media *m)
{
    ice_candidate candidate;
    char sdp[256];
    hal_size len = 0u;
    int rc;

    if (m->srflx_candidate_sent || !m->gather_done || !m->reflexive_valid)
        return HAL_OK;
    if (m->reflexive_addr.family != HAL_ADDR_IPV4
        || (m->reflexive_addr.ip[0] == m->local_addr.ip[0]
            && m->reflexive_addr.ip[1] == m->local_addr.ip[1]
            && m->reflexive_addr.ip[2] == m->local_addr.ip[2]
            && m->reflexive_addr.ip[3] == m->local_addr.ip[3]
            && m->reflexive_addr.port == m->local_addr.port)) {
        m->srflx_candidate_sent = 1;
        return HAL_OK;
    }
    rc = ice_candidate_host(&candidate, "2", &m->reflexive_addr);
    if (rc != HAL_OK) return rc;
    candidate.priority = ice_candidate_priority(ICE_CANDIDATE_TYPE_SRFLX,
                                                ICE_LOCAL_PREFERENCE, 1);
    strcpy(candidate.type, "srflx");
    rc = ice_candidate_format(&candidate, sdp, sizeof(sdp), &len);
    if (rc != HAL_OK) return rc;
    rc = call_controller_add_candidate(&m->ctrl, sdp);
    if (rc != HAL_OK) return fail(m, rc);
    m->srflx_candidate_sent = 1;
    return HAL_OK;
}

static int apply_pending(call_media *m)
{
    int rc, i;

    if (!m->ctrl.remote_setup_known) return HAL_OK;
    if (!m->ice_remote_set) {
        rc = ice_agent_set_remote(&m->ice, m->ctrl.remote_ufrag, m->ctrl.remote_pwd);
        if (rc != HAL_OK) return fail(m, rc);
        if (m->turn.enabled)
            ice_agent_set_remote(&m->turn.ice, m->ctrl.remote_ufrag, m->ctrl.remote_pwd);
        for (i = 0; i < m->reflector_count; ++i)
            ice_agent_set_remote(&m->reflectors[i].ice, m->ctrl.remote_ufrag, m->ctrl.remote_pwd);
        m->ice_remote_set = 1;
    }
    while (m->remote_candidate_count > 0u) {
        char sdp[CALL_MEDIA_MAX_CANDIDATE_LEN + 1u];
        ice_candidate candidate;

        strcpy(sdp, m->remote_candidates[0]);
        if (m->remote_candidate_count > 1u) {
            memmove(m->remote_candidates[0], m->remote_candidates[1],
                    (hal_size)(m->remote_candidate_count - 1u)
                    * sizeof(m->remote_candidates[0]));
        }
        m->remote_candidate_count--;
        if (strstr(sdp, " reflector-")) {
            for (i = 0; i < m->reflector_count; ++i)
                if (reflector_candidate(&m->reflectors[i], sdp) == HAL_OK) break;
            if (i == m->reflector_count) m->remote_candidates_dropped++;
            continue;
        }
        rc = ice_candidate_parse(sdp, &candidate);
        if (rc == HAL_OK) rc = ice_agent_add_remote_candidate(&m->ice, &candidate);
        if (rc == HAL_OK && m->turn.enabled)
            ice_agent_add_remote_candidate(&m->turn.ice, &candidate);
        if (rc != HAL_OK) m->remote_candidates_dropped++;
    }
    if (!m->relay_only && m->ctrl.local_setup_sent && !m->local_candidate_sent) {
        rc = call_controller_add_candidate(&m->ctrl, m->local_candidate_sdp);
        if (rc != HAL_OK) return fail(m, rc);
        m->local_candidate_sent = 1;
    }
    if (m->local_candidate_sent) {
        rc = send_srflx_candidate(m);
        if (rc != HAL_OK) return rc;
    }
    return HAL_OK;
}

static void note_ice_selected(call_media *m)
{
    if (!m->ice_selected_seen &&
        (m->ice.selected || m->turn.ice.selected || active_route(m) >= REFLECTOR)) {
        m->turn.selected = m->turn.ice.selected;
        m->ice_selected_seen = 1;
        emit_event(m, CALL_MEDIA_EVENT_ICE_SELECTED, 0);
    }
}

static int pack_peer_id(const hal_addr *addr, hal_u8 out[6])
{
    if (addr->family != HAL_ADDR_IPV4 || addr->port == 0u) return HAL_ERR_INVAL;
    memcpy(out, addr->ip, 4u);
    out[4] = (hal_u8)(addr->port >> 8);
    out[5] = (hal_u8)(addr->port & 0xffu);
    return HAL_OK;
}

static int start_dtls(call_media *m)
{
    voip_dtls_config cfg;
    voip_dtls_io io;
    hal_u8 peer_id[6];
    int rc;

    if (m->dtls_created) return HAL_OK;
    if (!ice_agent_is_selected(agent_for(m, active_route(m)), &m->selected_remote)) return HAL_OK;
    if (call_signal_fingerprint_sha256(m->ctrl.remote_fp, m->remote_fp) != HAL_OK)
        return fail(m, HAL_ERR_INVAL);

    memset(&cfg, 0, sizeof(cfg));
    memset(&io, 0, sizeof(io));
    cfg.role = m->ctrl.is_caller ? VOIP_DTLS_ROLE_CLIENT : VOIP_DTLS_ROLE_SERVER;
    cfg.cert_pem = m->cert_pem;
    cfg.cert_pem_len = (hal_size)strlen(m->cert_pem) + 1u;
    cfg.key_pem = m->key_pem;
    cfg.key_pem_len = (hal_size)strlen(m->key_pem) + 1u;
    cfg.expected_peer_fingerprint = m->remote_fp;
    cfg.expected_peer_fingerprint_len = 32u;
    if (cfg.role == VOIP_DTLS_ROLE_SERVER) {
        rc = pack_peer_id(&m->selected_remote, peer_id);
        if (rc != HAL_OK) return fail(m, rc);
        cfg.peer_transport_id = peer_id;
        cfg.peer_transport_id_len = sizeof(peer_id);
    }
    io.ctx = m;
    io.send = selected_send;
    io.recv = dtls_recv;
    io.now_ms = now_ms_cb;
    cfg.io = io;

    rc = voip_dtls_create(&m->dtls, m->arena, &cfg);
    if (rc != HAL_OK) return fail(m, rc);
    m->dtls_created = 1;
    return HAL_OK;
}

static int export_keys(call_media *m)
{
    hal_u8 keying[VOIP_DTLS_SRTP_KEYING_LEN];
    const hal_u8 *send_key;
    const hal_u8 *send_salt;
    const hal_u8 *recv_key;
    const hal_u8 *recv_salt;
    int rc;

    rc = voip_dtls_export_srtp(m->dtls, keying);
    if (rc != HAL_OK) return fail(m, rc);

    if (m->ctrl.is_caller) {
        send_key = keying;
        send_salt = keying + 32;
        recv_key = keying + 16;
        recv_salt = keying + 46;
    } else {
        send_key = keying + 16;
        send_salt = keying + 46;
        recv_key = keying;
        recv_salt = keying + 32;
    }
    rc = voip_srtp_create(&m->srtp_out, m->arena, send_key, send_salt,
                          VOIP_SRTP_DIRECTION_SEND);
    if (rc != HAL_OK) return fail(m, rc);
    rc = voip_srtp_create(&m->srtp_in, m->arena, recv_key, recv_salt,
                          VOIP_SRTP_DIRECTION_RECEIVE);
    if (rc != HAL_OK) return fail(m, rc);
    rc = voip_srtcp_create(&m->rtcp.tx, m->arena, send_key, send_salt, VOIP_SRTP_DIRECTION_SEND);
    if (rc == HAL_OK)
        rc = voip_srtcp_create(&m->rtcp.rx, m->arena, recv_key, recv_salt, VOIP_SRTP_DIRECTION_RECEIVE);
    return rc == HAL_OK ? HAL_OK : fail(m, rc);
}

static int start_media(call_media *m)
{
    hal_u8 rnd[4];
    int rc;

    if (m->media_started) return HAL_OK;
    if (!m->dtls_done || !m->negotiated) return HAL_OK;
    rc = export_keys(m);
    if (rc != HAL_OK) {
        m->audio_error = 1;
        return fail(m, rc);
    }
    rc = voip_opus_encoder_create(&m->encoder, CALL_MEDIA_SAMPLE_RATE, 20000u);
    if (rc != HAL_OK) return fail(m, rc);
    rc = voip_opus_decoder_create(&m->decoder, CALL_MEDIA_SAMPLE_RATE);
    if (rc != HAL_OK) return fail(m, rc);
    rc = voip_jitter_create(&m->jitter, m->arena, m->decoder, 12u, 4u,
                            CALL_MEDIA_FRAME_SAMPLES);
    if (rc != HAL_OK) return fail(m, rc);

    if (hal_random(rnd, 2u) == HAL_OK)
        m->rtp_seq = get_be16(rnd);
    else
        m->rtp_seq = 0u;
    if (hal_random(rnd, 4u) == HAL_OK)
        m->rtp_ts = get_be32(rnd);
    else
        m->rtp_ts = 0u;
    m->rtcp.next = m->io.now_ms(m->io.ctx) + 100u;
    m->next_playout_ms = m->io.now_ms(m->io.ctx) + VOIP_OPUS_FRAME_MS;
    m->last_peer_ms = m->io.now_ms(m->io.ctx);
    m->media_started = 1;
    emit_event(m, CALL_MEDIA_EVENT_MEDIA_ACTIVE, 0);
    return HAL_OK;
}

static void queue_dtls(call_media *m, const hal_u8 *data, hal_size len)
{
    if (len == 0u || len > CALL_MEDIA_MAX_DTLS_PACKET) return;
    if (m->dtls_in_count >= CALL_MEDIA_MAX_DTLS_QUEUE) return;
    memcpy(m->dtls_in[m->dtls_in_count], data, len);
    m->dtls_in_len[m->dtls_in_count] = len;
    m->dtls_in_count++;
}

static void handle_rtp(call_media *m, const hal_u8 *packet, hal_size len)
{
    hal_size header_len;
    hal_size payload_len;
    hal_size words;
    hal_u16 seq;
    hal_u32 ts;
    int rc;

    hal_u8 plain[CALL_MEDIA_MAX_DTLS_PACKET];

    if (!m->media_started || len < 12u) return;
    if (!m->ctrl.peer_audio_ssrc || get_be32(packet + 8) != m->ctrl.peer_audio_ssrc) {
        m->rtp_other_stream++;
        return;
    }
    rc = voip_srtp_unprotect_rtp(m->srtp_in, packet, len, plain,
                                 sizeof(plain), &payload_len);
    if (rc != HAL_OK) {
        m->rtp_drops++;
        return;
    }
    if (payload_len < 13u || (plain[0] >> 6) != 2u) {
        m->rtp_drops++;
        return;
    }
    if ((plain[1] & 0x7fu) != (unsigned)m->ctrl.peer_audio_pt) {
        m->rtp_other_payload++;
        m->rtp_drops++;
        return;
    }
    header_len = RTP_FIXED_HEADER + 4u * (hal_size)(plain[0] & 0x0fu);
    if (header_len > payload_len) {
        m->rtp_drops++;
        return;
    }
    if ((plain[0] & 0x10u) != 0u) {
        if (header_len + 4u > payload_len) {
            m->rtp_drops++;
            return;
        }
        words = get_be16(plain + header_len + 2u);
        if (4u + 4u * words > payload_len - header_len) {
            m->rtp_drops++;
            return;
        }
        header_len += 4u + 4u * words;
    }
    if ((plain[0] & 0x20u) != 0u) {
        hal_size pad;
        if (header_len + 1u >= payload_len) {
            m->rtp_drops++;
            return;
        }
        pad = plain[payload_len - 1u];
        if (pad == 0u || pad > payload_len - header_len - 1u) {
            m->rtp_drops++;
            return;
        }
        payload_len -= pad;
    }
    if (header_len >= payload_len) {
        m->rtp_drops++;
        return;
    }
    seq = get_be16(plain + 2u);
    ts = get_be32(plain + 4u);
    m->last_peer_ms = m->io.now_ms(m->io.ctx);
    voice_note_rtp(&m->rtcp, seq, ts, m->last_peer_ms);
    rc = voip_jitter_push(m->jitter, seq, ts, plain + header_len,
                          payload_len - header_len);
    if (rc == HAL_OK) m->rtp_received++;
    else m->rtp_drops++;
}

static int drain_udp(call_media *m)
{
    hal_u8 buf[CALL_MEDIA_MAX_DTLS_PACKET + 64u];
    hal_u32 i;
    ice_stun_message stun;

    for (i = 0u; i < 64u; i++) {
        hal_addr from;
        hal_size len = 0u;
        int route;
        int rc = m->io.udp_recv(m->io.ctx, &from, buf, sizeof(buf), &len);

        if (rc == HAL_ERR_AGAIN) break;
        if (rc != HAL_OK) return fail(m, rc);
        if (len == 0u) continue;
        route = reflector_receive(m, &from, buf, &len);
        if (!route) route = turn_receive(m, &from, buf, &len);
        if (route == CONSUMED || len > CALL_MEDIA_MAX_DTLS_PACKET ||
            (route == DIRECT && m->relay_only)) continue;
        if (!route && m->gather_enabled && !m->gather_done && ice_stun_is_message(buf, len)
            && ice_stun_parse(buf, len, &stun) == HAL_OK && stun.is_success
            && memcmp(stun.transaction, m->gather_tx, ICE_STUN_TX_LEN) == 0) {
            if (stun.has_xor_mapped && stun.xor_mapped.family == HAL_ADDR_IPV4
                && stun.xor_mapped.port != 0u) {
                m->reflexive_addr = stun.xor_mapped;
                m->reflexive_valid = 1;
            }
            m->gather_done = 1;
            continue;
        }
        if (m->ice_selected_seen) {
            const hal_addr *peer = &agent_for(m, active_route(m))->selected_remote;
            if (route != active_route(m) || from.port != peer->port ||
                memcmp(from.ip, peer->ip, 4u)) continue;
        } else if (!ice_stun_is_message(buf, len)) continue;
        if (ice_stun_is_message(buf, len)) {
            rc = ice_agent_handle_datagram(agent_for(m, route), &from, buf, len,
                                           m->io.now_ms(m->io.ctx), sender_for(route), m);
            /* A valid ICE transaction also proves relay reachability.
             * A datagram with correct framing alone proves nothing. */
            if (rc == HAL_ERR_INVAL || rc == HAL_ERR_UNSUPPORTED)
                ++agent_for(m, route)->rejected;
            if (rc == HAL_OK && route >= REFLECTOR)
                m->reflectors[route - REFLECTOR].ready = 1;
            note_ice_selected(m);
            if (rc != HAL_OK && rc != HAL_ERR_INVAL && rc != HAL_ERR_UNSUPPORTED)
                return fail(m, rc);
        } else if (buf[0] >= 20u && buf[0] <= 63u) {
            queue_dtls(m, buf, len);
        } else if (buf[0] >= 128u && buf[0] <= 191u) {
            if (len >= 2u && buf[1] >= 192u && buf[1] <= 223u)
                voice_read_rtcp(m, buf, len, m->io.now_ms(m->io.ctx));
            else handle_rtp(m, buf, len);
        }
    }
    return HAL_OK;
}

static int poll_dtls(call_media *m)
{
    hal_u32 i;
    int rc;

    if (!m->dtls_created || m->dtls_done) return HAL_OK;
    for (i = 0u; i < 32u; i++) {
        rc = voip_dtls_poll(m->dtls);
        if (rc == HAL_ERR_AGAIN) break;
        if (rc != HAL_OK) return fail(m, rc);
        m->dtls_done = 1;
        emit_event(m, CALL_MEDIA_EVENT_DTLS_READY, 0);
        break;
    }
    if (m->dtls_done && !m->media_ready_called) {
        rc = call_controller_set_media_ready(&m->ctrl);
        if (rc != HAL_OK) return fail(m, rc);
        m->media_ready_called = 1;
    }
    return HAL_OK;
}

static int send_audio_frame(call_media *m)
{
    hal_s16 pcm[CALL_MEDIA_FRAME_SAMPLES];
    hal_u8 opus[VOIP_OPUS_MAX_PACKET_BYTES];
    hal_u8 rtp[RTP_FIXED_HEADER + VOIP_OPUS_MAX_PACKET_BYTES];
    hal_u8 protected_packet[RTP_FIXED_HEADER + VOIP_OPUS_MAX_PACKET_BYTES
                            + VOIP_SRTP_AUTH_TAG_LEN];
    hal_size opus_len = 0u;
    hal_size rtp_len;
    hal_size protected_len = 0u;
    int rc;

    rc = m->io.audio_mic_read(m->io.ctx, pcm);
    if (rc == HAL_ERR_AGAIN) return HAL_OK;
    if (rc != HAL_OK) {
        m->audio_error = 1;
        return fail(m, rc);
    }
    rc = voip_opus_encode(m->encoder, pcm, CALL_MEDIA_FRAME_SAMPLES,
                          opus, sizeof(opus), &opus_len);
    if (rc != HAL_OK) return fail(m, rc);
    if (opus_len == 0u) return HAL_OK;

    memset(rtp, 0, RTP_FIXED_HEADER);
    rtp[0] = 0x80u;
    rtp[1] = OPUS_PAYLOAD_TYPE;
    put_be16(rtp + 2u, m->rtp_seq);
    put_be32(rtp + 4u, m->rtp_ts);
    put_be32(rtp + 8u, m->audio_ssrc);
    memcpy(rtp + RTP_FIXED_HEADER, opus, opus_len);
    rtp_len = RTP_FIXED_HEADER + opus_len;

    rc = voip_srtp_protect_rtp(m->srtp_out, rtp, rtp_len, protected_packet,
                               sizeof(protected_packet), &protected_len);
    if (rc != HAL_OK) return fail(m, rc);
    /* A protected packet consumes its sequence number even on backpressure. */
    m->rtp_seq = (hal_u16)(m->rtp_seq + 1u);
    m->rtp_ts += 960u;
    rc = selected_send(m, protected_packet, protected_len);
    if (rc == HAL_ERR_AGAIN) return HAL_OK;
    if (rc != HAL_OK) return fail(m, rc);
    m->rtcp.octets += (hal_u32)opus_len;
    m->rtcp.last_tx_ts = m->rtp_ts - 960u;
    m->rtcp.last_tx_ms = m->io.now_ms(m->io.ctx);
    m->frames_sent++;
    return HAL_OK;
}

static int play_audio_frame(call_media *m)
{
    hal_s16 pcm[CALL_MEDIA_FRAME_SAMPLES];
    hal_bool played = HAL_FALSE;
    int rc;

    rc = voip_jitter_tick(m->jitter, pcm, &played);
    if (rc != HAL_OK) return fail(m, rc);
    rc = m->io.audio_spk_write(m->io.ctx, pcm);
    if (rc == HAL_ERR_AGAIN) {
        hal_u32 now = m->io.now_ms(m->io.ctx);
        if (!m->speaker_waiting) {
            m->speaker_waiting = 1;
            m->speaker_wait_ms = now;
        }
        if (now - m->speaker_wait_ms < CALL_MEDIA_SPEAKER_STALL_MS) return HAL_OK;
        rc = HAL_ERR_IO;
    }
    if (rc != HAL_OK) {
        m->audio_error = 2;
        return fail(m, rc);
    }
    m->speaker_waiting = 0;
    m->frames_played++;
    return HAL_OK;
}

int call_media_init(call_media *m, const hal_u8 key[CALL_KEY_SIZE],
                    int is_caller, const hal_addr *local_addr,
                    const call_media_io *io)
{
    call_controller_config ccfg;
    ice_agent_config icfg;
    hal_size candidate_len;
    hal_size cert_len = 0u;
    hal_size key_len = 0u;
    hal_u8 rnd[4];
    hal_u32 ssrc;
    int rc;

    if (m == NULL || key == NULL || local_addr == NULL || io == NULL)
        return HAL_ERR_INVAL;
    if (io->signaling_send == NULL || io->udp_send == NULL
        || io->udp_recv == NULL || io->audio_mic_read == NULL
        || io->audio_spk_write == NULL || io->now_ms == NULL)
        return HAL_ERR_INVAL;

    memset(m, 0, sizeof(*m));
    m->io = *io;
    m->local_addr = *local_addr;

    rc = call_identity_generate(m->cert_pem, sizeof(m->cert_pem), &cert_len,
                                m->key_pem, sizeof(m->key_pem), &key_len,
                                m->local_fp);
    if (rc != HAL_OK) return rc;
    format_fp(m->local_fp, m->local_fp_text);

    random_hex(m->local_ufrag, 8u);
    random_hex(m->local_pwd, 32u);
    if (hal_random(m->tiebreaker, sizeof(m->tiebreaker)) != HAL_OK) return HAL_ERR_IO;
    if (hal_random(rnd, 4u) != HAL_OK) return HAL_ERR_IO;
    ssrc = get_be32(rnd) & 0x7fffffffu;
    if (ssrc == 0u) ssrc = 1u;
    m->audio_ssrc = ssrc;
    m->video_ssrc = ssrc + 1u;

    rc = hal_arena_init(&m->arena, m->arena_storage.bytes,
                        sizeof(m->arena_storage.bytes));
    if (rc != HAL_OK) return rc;
    rc = ice_candidate_host(&m->local_candidate, "1", local_addr);
    if (rc != HAL_OK) return rc;
    rc = ice_candidate_format(&m->local_candidate, m->local_candidate_sdp,
                              sizeof(m->local_candidate_sdp), &candidate_len);
    if (rc != HAL_OK) return rc;

    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.is_caller = is_caller ? HAL_TRUE : HAL_FALSE;
    ccfg.key = key;
    ccfg.local_ufrag = m->local_ufrag;
    ccfg.local_pwd = m->local_pwd;
    ccfg.local_fingerprint_hash = "sha-256";
    ccfg.local_fingerprint = m->local_fp_text;
    ccfg.audio_ssrc = m->audio_ssrc;
    ccfg.video_ssrc = m->video_ssrc;
    ccfg.emit_packet = send_signaling;
    ccfg.event = ctrl_event;
    ccfg.user = m;
    rc = call_controller_init(&m->ctrl, &ccfg);
    if (rc != HAL_OK) return rc;

    memset(&icfg, 0, sizeof(icfg));
    icfg.controlling = is_caller ? 1 : 0;
    icfg.local_ufrag = m->local_ufrag;
    icfg.local_pwd = m->local_pwd;
    memcpy(icfg.tiebreaker, m->tiebreaker, sizeof(icfg.tiebreaker));
    icfg.local = m->local_candidate;
    rc = ice_agent_init(&m->ice, &icfg);
    if (rc != HAL_OK) return rc;

    m->initialized = 1;
    return HAL_OK;
}

int call_media_set_stun_server(call_media *m, const hal_addr *server)
{
    if (m == NULL || !m->initialized || server == NULL) return HAL_ERR_INVAL;
    if (server->family != HAL_ADDR_IPV4 || server->port == 0u) return HAL_ERR_INVAL;
    m->gather_server = *server;
    m->gather_enabled = 1;
    m->gather_attempts = 0u;
    m->gather_done = 0;
    m->reflexive_valid = 0;
    m->gather_next_ms = 0u;
    return HAL_OK;
}

int call_media_start(call_media *m)
{
    if (m == NULL || !m->initialized) return HAL_ERR_INVAL;
    if (m->failed) return m->failed_rc;
    if (!m->setup_started) {
        m->setup_started = 1;
        m->setup_ms = m->io.now_ms(m->io.ctx);
    }
    return call_controller_start(&m->ctrl);
}

int call_media_handle_signaling(call_media *m, const void *packet, hal_size len)
{
    int rc;

    if (m == NULL || !m->initialized) return HAL_ERR_INVAL;
    if (m->failed) return m->failed_rc;
    rc = call_controller_handle_packet(&m->ctrl, packet, len);
    if (rc == CALL_CONTROL_ERR_REPLAY || rc == HAL_ERR_INVAL) return HAL_OK;
    if (rc != HAL_OK) return fail(m, rc);
    return apply_pending(m);
}

int call_media_tick(call_media *m, hal_u32 now_ms)
{
    int rc;

    if (m == NULL || !m->initialized) return HAL_ERR_INVAL;
    if (m->failed) return m->failed_rc;

    if (m->setup_started && !m->media_started &&
        now_ms - m->setup_ms >= CALL_MEDIA_SETUP_MS) return fail(m, HAL_ERR_TIMEOUT);
    rc = apply_pending(m);
    if (rc != HAL_OK) return rc;
    if (!m->relay_only && m->gather_enabled && !m->gather_done && m->gather_attempts < 2u
        && (m->gather_attempts == 0u
            || (hal_s32)(now_ms - m->gather_next_ms) >= 0)) {
        hal_u8 probe[20];
        hal_size probe_len = 0u;
        if (m->gather_attempts == 0u
            && hal_random(m->gather_tx, ICE_STUN_TX_LEN) != HAL_OK) {
            m->gather_attempts = 2u;
        } else if (ice_stun_build_binding_probe(m->gather_tx, probe, sizeof(probe),
                                               &probe_len) == HAL_OK) {
            if (m->io.udp_send(m->io.ctx, &m->gather_server, probe, probe_len) == HAL_OK) {
                m->gather_attempts++;
                m->gather_next_ms = now_ms + 500u;
            }
        }
    }
    rc = turn_poll(m, now_ms);
    if (rc != HAL_OK) return fail(m, rc);
    rc = reflector_poll(m, now_ms);
    if (rc != HAL_OK) return fail(m, rc);
    if (m->relay_only && (!m->turn.enabled || m->turn.failed)) {
        int i;
        for (i = 0; i < m->reflector_count; ++i)
            if (!m->reflectors[i].failed) break;
        if (i == m->reflector_count) return fail(m, HAL_ERR_TIMEOUT);
    }
    if (!m->relay_only && active_route(m) == DIRECT)
        rc = ice_agent_poll(&m->ice, now_ms, ice_send, m);
    if (rc != HAL_OK) return fail(m, rc);
    note_ice_selected(m);
    if (m->ice_selected_seen && !m->dtls_created) {
        rc = start_dtls(m);
        if (rc != HAL_OK) return rc;
    }
    rc = drain_udp(m);
    if (rc != HAL_OK) return rc;
    note_ice_selected(m);
    if (m->ice_selected_seen && !m->dtls_created) {
        rc = start_dtls(m);
        if (rc != HAL_OK) return rc;
    }
    rc = poll_dtls(m);
    if (rc != HAL_OK) return rc;
    if (m->media_started) {
        /* Only authenticated peer audio or control reports count. Timers
         * can tick while drain_udp runs, so sample the same clock again. */
        if (m->io.now_ms(m->io.ctx) - m->last_peer_ms >= CALL_MEDIA_IDLE_MS)
            return fail(m, HAL_ERR_TIMEOUT);
        rc = send_audio_frame(m);
        if (rc != HAL_OK) return rc;
        rc = voice_send_rtcp(m, now_ms, sender_for(active_route(m)));
        if (rc != HAL_OK) return fail(m, rc);
        /* Qt timer intervals can run long on S60. Pace playback in elapsed
         * time, with at most one extra speaker block per callback. */
        {
            int budget = 2;
            while (budget-- > 0 && (hal_s32)(now_ms - m->next_playout_ms) >= 0) {
                rc = play_audio_frame(m);
                if (rc != HAL_OK) return rc;
                m->next_playout_ms += VOIP_OPUS_FRAME_MS;
            }
            if ((hal_s32)(now_ms - m->next_playout_ms) >= 0)
                m->next_playout_ms = now_ms + VOIP_OPUS_FRAME_MS;
        }
    } else if (m->dtls_done && m->negotiated) {
        rc = start_media(m);
        if (rc != HAL_OK) return rc;
    }
    return HAL_OK;
}

void call_media_destroy(call_media *m)
{
    if (m == NULL) return;
    if (m->turn.enabled) turn_close(m);
    if (m->dtls != NULL) {
        voip_dtls_destroy(m->dtls);
        m->dtls = NULL;
    }
    voip_srtp_destroy(m->rtcp.tx);
    voip_srtp_destroy(m->rtcp.rx);
    m->rtcp.tx = m->rtcp.rx = NULL;
    if (m->srtp_out != NULL) {
        voip_srtp_destroy(m->srtp_out);
        m->srtp_out = NULL;
    }
    if (m->srtp_in != NULL) {
        voip_srtp_destroy(m->srtp_in);
        m->srtp_in = NULL;
    }
    if (m->jitter != NULL) {
        voip_jitter_destroy(m->jitter);
        m->jitter = NULL;
    }
    if (m->encoder != NULL) {
        voip_opus_encoder_destroy(m->encoder);
        m->encoder = NULL;
    }
    if (m->decoder != NULL) {
        voip_opus_decoder_destroy(m->decoder);
        m->decoder = NULL;
    }
    m->media_started = 0;
    m->initialized = 0;
}

int call_media_is_media_active(const call_media *m)
{
    return (m != NULL && !m->failed && m->media_started) ? 1 : 0;
}

int call_media_has_failed(const call_media *m)
{
    return (m != NULL && m->failed) ? 1 : 0;
}

int call_media_last_error(const call_media *m)
{
    return (m != NULL) ? m->failed_rc : HAL_ERR_INVAL;
}
