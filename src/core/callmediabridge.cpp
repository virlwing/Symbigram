// Symbigram S60 - Qt/Symbian wrapper around the C89 call_media session.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#include "callmediabridge.h"
#include "../symbian/voiceinput.h"

#include <QTimer>
#include <new>
#include <string.h>

CallMediaBridge::CallMediaBridge(CallMediaSignalingSink *sink, QObject *parent)
    : QObject(parent), m_sink(sink), m_media(0), m_udp(0), m_proxy(0), m_audio(0),
      m_timer(0), m_active(false), m_muted(false), m_failed(false), m_error(HAL_OK),
      m_micFrames(0), m_micSignal(0), m_spkSignal(0)
{
}

CallMediaBridge::~CallMediaBridge()
{
    stop();
}

bool CallMediaBridge::start(const QByteArray &key, bool isCaller,
                            const CallMediaServers &servers)
{
    hal_addr addrs[8];
    hal_size count = 0;
    hal_size i;
    hal_u16 port = 0;
    hal_addr local;
    hal_audio_config audioCfg;
    call_media_io io;
    int rc;

    stop();
    if (m_sink == 0 || key.size() != CALL_KEY_SIZE) return false;

    if (hal_udp_open(&m_udp, 0) != HAL_OK || m_udp == 0) return false;
    if (hal_udp_local_port(m_udp, &port) != HAL_OK || port == 0) {
        stop();
        return false;
    }
    if (!servers.proxy.enabled && servers.p2p && hal_local_addrs(addrs, 8u, &count) != HAL_OK) count = 0;
    memset(&local, 0, sizeof(local));
    local.port = port;
    for (i = 0u; i < count && i < 8u; i++) {
        if (addrs[i].family == HAL_ADDR_IPV4) {
            local = addrs[i];
            local.port = port;
            break;
        }
    }
    // EKA2L1 can bind UDP without exposing an interface to Qt. In this
    // case the wildcard is only a bind address, never an ICE candidate.
    const bool direct = !servers.proxy.enabled && servers.p2p && local.family == HAL_ADDR_IPV4;
    if (!direct) local.family = HAL_ADDR_IPV4;

    memset(&audioCfg, 0, sizeof(audioCfg));
    audioCfg.sample_rate = HAL_AUDIO_RATE_16000;
    audioCfg.frame_ms = HAL_AUDIO_FRAME_MS;
    audioCfg.mic_ring_frames = 12u;
    audioCfg.spk_ring_frames = 12u;
    if (hal_audio_open(&m_audio, &audioCfg) != HAL_OK || m_audio == 0) {
        stop();
        return false;
    }
    m_micFrames = m_micSignal = m_spkSignal = 0;
    s60_mic_mute(m_audio, m_muted);
    if (hal_audio_start(m_audio) != HAL_OK) {
        stop();
        return false;
    }

    try {
        m_media = new call_media;
    } catch (...) {
        m_media = 0;
    }
    if (m_media == 0) {
        stop();
        return false;
    }

    memset(&io, 0, sizeof(io));
    io.ctx = this;
    io.signaling_send = signalingSend;
    io.udp_send = udpSend;
    io.udp_recv = udpRecv;
    io.audio_mic_read = micRead;
    io.audio_spk_write = spkWrite;
    io.now_ms = nowMs;
    io.event = engineEvent;

    rc = call_media_init(m_media, reinterpret_cast<const hal_u8 *>(key.constData()),
                         isCaller ? 1 : 0, &local, &io);
    if (rc != HAL_OK) {
        stop();
        return false;
    }
    m_media->relay_only = !direct;
    if (direct && servers.hasStun)
        (void)call_media_set_stun_server(m_media, &servers.stun);
    if (servers.hasTurn)
        (void)call_media_set_turn_server(m_media, &servers.turn,
                                         servers.username.constData(), servers.password.constData());
    for (int index = 0; index < servers.reflectors.size(); ++index) {
        const CallReflector &relay = servers.reflectors.at(index);
        if (relay.peerTag.size() == 16)
            (void)call_media_set_reflector(m_media, &relay.address, relay.id,
                             reinterpret_cast<const hal_u8 *>(relay.peerTag.constData()));
    }
    if (!direct && !m_media->turn.enabled && !m_media->reflector_count) {
        stop();
        return false;
    }
    // Do not advertise a local address or send direct checks when proxied.
    // Start signaling immediately, but hold UDP timers until ASSOCIATE succeeds.
    if (servers.proxy.enabled) {
        m_proxy = new CallProxy(this);
        m_proxy->open(servers.proxy);
    }
    /* InitialSetup is emitted synchronously from call_media_start(), and its
     * signaling callback checks isActive(), so mark the bridge active first. */
    m_active = true;
    rc = call_media_start(m_media);
    if (rc != HAL_OK) {
        stop();
        return false;
    }

    m_timer = new QTimer(this);
    connect(m_timer, SIGNAL(timeout()), this, SLOT(onTick()));
    m_timer->start(20);
    m_failureSummary.clear();
    m_failed = false;
    m_error = HAL_OK;
    return true;
}

void CallMediaBridge::stop()
{
    if (m_timer != 0) {
        m_timer->stop();
        m_timer->deleteLater();
        m_timer = 0;
    }
    if (m_media != 0) {
        call_media_destroy(m_media);
        delete m_media;
        m_media = 0;
    }
    delete m_proxy;
    m_proxy = 0;
    if (m_audio != 0) {
        hal_audio_stop(m_audio);
        hal_audio_close(m_audio);
        m_audio = 0;
    }
    if (m_udp != 0) {
        hal_udp_close(m_udp);
        m_udp = 0;
    }
    m_active = false;
}

bool CallMediaBridge::mediaActive() const
{
    return m_media != 0 && call_media_is_media_active(m_media) != 0;
}

QString CallMediaBridge::statusText() const
{
    if (m_failed) return m_failureReason;
    if (!m_active || !m_media) return QLatin1String("Call signaling only");

    if (m_proxy && !m_proxy->error().isEmpty()) return m_proxy->error();
    if (m_proxy && !m_proxy->ready()) return tr("Connecting to call proxy...");
    if (mediaActive()) return QLatin1String("Encrypted voice");
    if (m_media->dtls_done) return QLatin1String("Securing audio...");
    if (m_media->ice_selected_seen) return tr("Securing voice...");
    if (!m_media->ctrl.remote_setup_known) return tr("Waiting for voice setup...");
    if (m_media->relay_only) {
        int ready = 0, matched = 0, checking = 0;
        for (int i = 0; i < m_media->reflector_count; ++i) {
            const reflector_port &r = m_media->reflectors[i];
            if (r.ready) ++ready;
            if (r.ready && r.have_peer) ++matched;
            if (r.advertised && r.have_peer && !r.failed) ++checking;
        }
        if (checking) return tr("Checking relay connection");
        if (m_media->turn.allocated && !m_media->turn.failed && m_media->turn.permitted)
            return tr("Checking TURN path");
        if (!ready) return tr("Waiting for relay replies");
        if (!matched) return tr("Waiting for peer relay");
        return tr("Checking relay connection");
    }
    return QLatin1String("Connecting media...");
}

QString CallMediaBridge::summary() const
{
    if (!m_media) return m_failureSummary;
    int replies = 0, peers = 0;
    unsigned int incoming = 0, malformed = 0, other = 0, early = 0, tags = 0;
    unsigned int probes = 0, requests = 0, successes = 0, rejected = 0;
    for (int i = 0; i < m_media->reflector_count; ++i) {
        const reflector_port &r = m_media->reflectors[i];
        if (r.ready) ++replies;
        if (r.have_peer) ++peers;
        incoming += r.incoming;
        malformed += r.malformed;
        other += r.other_tag;
        early += r.pre_ice;
        tags += r.ice.check_count;
        probes += r.checks_sent;
        requests += r.ice.requests;
        successes += r.ice.successes;
        rejected += r.ice.rejected;
    }
    QString result = statusText();
    result += m_proxy ? tr("\nCall proxy: SOCKS5") : tr("\nCall proxy: off");
    if (m_media->reflector_count)
        result += tr("\nRelays reachable %1/%2, peer matches %3")
                .arg(replies).arg(m_media->reflector_count).arg(peers);
    if (!m_media->ice_selected_seen) {
        if (m_media->reflector_count) {
            result += tr("\nPeer tags %1, relay packets %2").arg(tags).arg(incoming);
            result += tr("\nICE probes sent %1, replies %2").arg(probes).arg(successes);
            result += tr("\nPeer checks %1, ICE rejected %2").arg(requests).arg(rejected);
            result += tr("\nOther tags %1, malformed %2").arg(other).arg(malformed);
            if (early) result += tr("\nEarly data packets %1").arg(early);
        }
        const turn_udp &t = m_media->turn;
        if (t.enabled) {
            if (t.failed) result += tr("\nTURN failed");
            else if (!t.allocated) result += tr("\nTURN allocation pending");
            else result += tr("\nTURN peers %1/%2, replies %3")
                    .arg(t.permitted).arg(t.ice.check_count).arg(t.ice.successes);
        }
    }
    if (m_media->media_started) {
        result += tr("\nAudio packets sent %1, received %2")
                .arg(m_media->frames_sent).arg(m_media->rtp_received);
        result += tr("\nMic signal %1/%2, speaker %3/%4")
                .arg(m_micSignal).arg(m_micFrames).arg(m_spkSignal).arg(m_media->frames_played);
        const voip_jitter *jb = m_media->jitter;
        result += tr("\nDecoded %1, over 20 ms %2, errors %3")
                .arg(voip_jitter_decoded_packets(jb)).arg(voip_jitter_long_packets(jb))
                .arg(voip_jitter_decode_errors(jb));
        const unsigned skipped = voip_jitter_drop_count(jb) + voip_jitter_late_count(jb)
                                 + voip_jitter_duplicate_count(jb);
        if (skipped || voip_jitter_plc_count(jb))
            result += tr("\nSkipped %1, concealed %2").arg(skipped).arg(voip_jitter_plc_count(jb));
        if (!m_media->ctrl.peer_audio_ssrc) result += tr("\nWaiting for peer audio offer");
        if (m_media->rtp_other_stream || m_media->rtp_drops)
            result += tr("\nOther stream %1, codec %2, drops %3")
                    .arg(m_media->rtp_other_stream).arg(m_media->rtp_other_payload)
                    .arg(m_media->rtp_drops - m_media->rtp_other_payload);
    }
    if (m_error != HAL_OK) result += tr("\nMedia error %1").arg(m_error);
    return result;
}

bool CallMediaBridge::handleSignaling(const QByteArray &packet)
{
    int rc;
    if (!m_active || m_media == 0) return false;
    rc = call_media_handle_signaling(m_media, packet.constData(),
                                     hal_size(packet.size()));
    return rc == HAL_OK && !call_media_has_failed(m_media);
}

void CallMediaBridge::onTick()
{
    int rc;
    if (!m_active || m_media == 0) return;
    if (m_proxy) {
        m_proxy->poll();
        if (!m_proxy->ready() && m_proxy->error().isEmpty()) return;
    }
    rc = m_proxy && !m_proxy->ready() ? HAL_ERR_CLOSED : call_media_tick(m_media, hal_now_ms());
    if (rc != HAL_OK || call_media_has_failed(m_media)) {
        m_error = rc != HAL_OK ? rc : call_media_last_error(m_media);
        m_failed = true;
        if (m_media->audio_error == 2) m_failureReason = tr("Speaker unavailable.");
        else if (m_media->audio_error == 1) m_failureReason = tr("Microphone unavailable.");
        else if (m_proxy && !m_proxy->error().isEmpty()) m_failureReason = m_proxy->error();
        else if (m_error == HAL_ERR_TIMEOUT) m_failureReason = m_media->media_started
                ? tr("Lost connection to the other caller.") : tr("Voice setup timed out.");
        else m_failureReason = tr("Voice connection failed.");
        m_failureSummary = summary();
        int error = m_error;
        stop();
        if (m_sink != 0) m_sink->callMediaFailed(error);
    }
}

int CallMediaBridge::signalingSend(void *ctx, const hal_u8 *packet, hal_size len)
{
    CallMediaBridge *self = static_cast<CallMediaBridge *>(ctx);
    if (self == 0 || self->m_sink == 0) return HAL_ERR_INVAL;
    QByteArray data(reinterpret_cast<const char *>(packet), int(len));
    return self->m_sink->sendCallMediaSignaling(data) ? HAL_OK : HAL_ERR_IO;
}

int CallMediaBridge::udpSend(void *ctx, const hal_addr *to, const void *data, hal_size len)
{
    CallMediaBridge *self = static_cast<CallMediaBridge *>(ctx);
    if (self == 0 || self->m_udp == 0) return HAL_ERR_CLOSED;
    if (self->m_proxy) return self->m_proxy->sendPacket(self->m_udp, to, data, len);
    return hal_udp_send(self->m_udp, to, data, len);
}

int CallMediaBridge::udpRecv(void *ctx, hal_addr *from, void *buf, hal_size cap, hal_size *len)
{
    CallMediaBridge *self = static_cast<CallMediaBridge *>(ctx);
    if (self == 0 || self->m_udp == 0) return HAL_ERR_CLOSED;
    if (self->m_proxy) return self->m_proxy->receivePacket(self->m_udp, from, buf, cap, len);
    return hal_udp_recv(self->m_udp, from, buf, cap, len);
}

void CallMediaBridge::setMuted(bool muted)
{
    s60_mic_mute(m_audio, muted);
    m_muted = muted;
}

static bool hasSignal(const hal_s16 *frame)
{
    for (unsigned i = 0; i < CALL_MEDIA_FRAME_SAMPLES; ++i)
        if (frame[i] > 8 || frame[i] < -8) return true;
    return false;
}

int CallMediaBridge::micRead(void *ctx, hal_s16 *frame)
{
    CallMediaBridge *self = static_cast<CallMediaBridge *>(ctx);
    if (self == 0 || self->m_audio == 0) return HAL_ERR_AGAIN;
    if (self->m_muted) {
        /* Keep RTP flowing with silence so the peer's jitter buffer does not
         * see an artificial gap. */
        memset(frame, 0, CALL_MEDIA_FRAME_SAMPLES * sizeof(hal_s16));
        return HAL_OK;
    }
    const int rc = hal_audio_mic_read(self->m_audio, frame);
    if (rc == HAL_OK) {
        ++self->m_micFrames;
        if (hasSignal(frame)) ++self->m_micSignal;
    }
    return rc;
}

int CallMediaBridge::spkWrite(void *ctx, const hal_s16 *frame)
{
    CallMediaBridge *self = static_cast<CallMediaBridge *>(ctx);
    if (self == 0 || self->m_audio == 0) return HAL_ERR_AGAIN;
    const int rc = hal_audio_spk_write(self->m_audio, frame);
    if (rc == HAL_OK && hasSignal(frame)) ++self->m_spkSignal;
    return rc;
}

hal_u32 CallMediaBridge::nowMs(void *ctx)
{
    Q_UNUSED(ctx);
    return hal_now_ms();
}

void CallMediaBridge::engineEvent(void *ctx, call_media_event event, int detail)
{
    CallMediaBridge *self = static_cast<CallMediaBridge *>(ctx);
    Q_UNUSED(detail);
    if (self == 0) return;
    if (event == CALL_MEDIA_EVENT_FAILED) {
        self->m_failed = true;
        return;
    }
    if (event == CALL_MEDIA_EVENT_NONE) return;
    if (self->m_sink != 0) self->m_sink->callMediaStateChanged();
}
