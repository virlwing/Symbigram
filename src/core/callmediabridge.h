// Symbigram S60 - Qt/Symbian wrapper around the C89 call_media session.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
//
// The engine owns call state, ICE, DTLS-SRTP and the Opus/jitter path but no
// sockets, timers or audio devices.  This class supplies those through the
// Symbian HAL, a 20 ms QTimer, and a sink for sealed signaling packets.
#ifndef CALLMEDIABRIDGE_H
#define CALLMEDIABRIDGE_H

#include <QByteArray>
#include <QObject>
#include <QList>
#include <QString>

#include "call_media.h"
#include "callproxy.h"

class QTimer;

struct CallReflector
{
    hal_addr address;
    unsigned int id;
    QByteArray peerTag;
};

struct CallMediaServers
{
    CallMediaServers() : p2p(false), hasStun(false), hasTurn(false) {}
    bool p2p, hasStun, hasTurn;
    hal_addr stun, turn;
    CallProxySettings proxy;
    QList<CallReflector> reflectors;
    QByteArray username, password;
};

class CallMediaSignalingSink
{
public:
    virtual ~CallMediaSignalingSink() {}
    virtual bool sendCallMediaSignaling(const QByteArray &packet) = 0;
    virtual void callMediaStateChanged() = 0;
    virtual void callMediaFailed(int error) = 0;
};

class CallMediaBridge : public QObject
{
    Q_OBJECT
public:
    explicit CallMediaBridge(CallMediaSignalingSink *sink, QObject *parent = 0);
    ~CallMediaBridge();

    /// Opens UDP/audio, generates the per-call identity and starts a caller's
    /// InitialSetup. Proxied calls must end if setup fails.
    bool start(const QByteArray &key, bool isCaller, const CallMediaServers &servers);
    void stop();

    bool isActive() const { return m_active; }
    bool mediaActive() const;
    void setMuted(bool muted);
    bool isMuted() const { return m_muted; }
    QString statusText() const;
    QString summary() const;
    bool failed() const { return m_failed; }

    /// Feed one sealed V2 packet. Returns false only for a hard local failure;
    /// duplicates and forged packets are ignored by the engine.
    bool handleSignaling(const QByteArray &packet);

private slots:
    void onTick();

private:
    static int signalingSend(void *ctx, const hal_u8 *packet, hal_size len);
    static int udpSend(void *ctx, const hal_addr *to, const void *data, hal_size len);
    static int udpRecv(void *ctx, hal_addr *from, void *buf, hal_size cap, hal_size *len);
    static int micRead(void *ctx, hal_s16 *frame);
    static int spkWrite(void *ctx, const hal_s16 *frame);
    static hal_u32 nowMs(void *ctx);
    static void engineEvent(void *ctx, call_media_event event, int detail);

    CallMediaSignalingSink *m_sink;
    call_media *m_media;
    hal_udp *m_udp;
    CallProxy *m_proxy;
    hal_audio *m_audio;
    QTimer *m_timer;
    bool m_active;
    bool m_muted;
    bool m_failed;
    int m_error;
    unsigned m_micFrames, m_micSignal, m_spkSignal;
    QString m_failureSummary, m_failureReason;
};

#endif // CALLMEDIABRIDGE_H
