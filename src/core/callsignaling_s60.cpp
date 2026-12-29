// Symbigram S60 - CallSignaling backed by the strict-C89 tgvoip call_control module.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
//
// The desktop/CLI targets use callsignaling.cpp (the original pairwise
// implementation).  The S60 build compiles this file instead, so the encrypted
// control channel used by TelegramSession is the same state machine that the
// host engine test suite exercises.  This covers only phone.sendSignalingData;
// ICE, DTLS and media are not driven by this class.
#include "callsignaling.h"

#include "call_control.h"

namespace
{
    const quint32 SigSingleMessageBit = 0x80000000u;
    const quint32 SigRequiresAckBit = 0x40000000u;
    const int MaxAcks = int(CALL_CONTROL_MAX_PENDING_ACKS);

    void appendBe32(QByteArray &out, quint32 v)
    {
        out.append(char((v >> 24) & 0xff));
        out.append(char((v >> 16) & 0xff));
        out.append(char((v >> 8) & 0xff));
        out.append(char(v & 0xff));
    }

    call_control *engineOf(void *p)
    {
        return static_cast<call_control *>(p);
    }

    struct ReceiveCapture
    {
        QList<QByteArray> *out;
    };

    void collectMessage(void *user, const hal_u8 *payload, hal_size payloadLen)
    {
        ReceiveCapture *capture = static_cast<ReceiveCapture *>(user);
        if (capture == 0 || capture->out == 0 || payload == 0) return;
        capture->out->append(QByteArray(reinterpret_cast<const char *>(payload),
                                        int(payloadLen)));
    }
}

CallSignaling::CallSignaling()
    : m_isCaller(false), m_outSeq(0), m_engine(0)
{
}

CallSignaling::~CallSignaling()
{
    reset();
}

void CallSignaling::init(const QByteArray &key, bool localIsCaller)
{
    m_key = key;
    m_isCaller = localIsCaller;
    m_outSeq = 0;
    m_seen.clear();
    m_seenOrder.clear();
    m_toAck.clear();

    if (m_engine == 0) m_engine = new call_control;
    call_control *c = engineOf(m_engine);
    if (key.size() == 256) {
        call_control_init(c, reinterpret_cast<const hal_u8 *>(key.constData()),
                          localIsCaller ? HAL_TRUE : HAL_FALSE);
        m_outSeq = call_control_out_sequence(c);
    } else {
        call_control_reset(c);
    }
}

void CallSignaling::reset()
{
    m_key.clear();
    m_outSeq = 0;
    m_seen.clear();
    m_seenOrder.clear();
    m_toAck.clear();
    if (m_engine != 0) {
        call_control_reset(engineOf(m_engine));
        delete engineOf(m_engine);
        m_engine = 0;
    }
}

QByteArray CallSignaling::buildMessageBody(quint32 seq, const QByteArray &payload)
{
    QByteArray body;
    body.reserve(9 + payload.size());
    appendBe32(body, seq);
    body.append(char(0x7f));
    appendBe32(body, quint32(payload.size()));
    body.append(payload);
    return body;
}

QByteArray CallSignaling::buildAcksBody(quint32 headSeq, const QList<quint32> &ackSeqs)
{
    if (ackSeqs.isEmpty()) return QByteArray();
    QByteArray body;
    body.reserve(5 + ackSeqs.size() * 5);
    appendBe32(body, headSeq);
    body.append(char(0xfe));
    for (int i = 0; i < ackSeqs.size(); ++i) {
        appendBe32(body, ackSeqs.at(i));
        body.append(char(0xff));
    }
    return body;
}

QByteArray CallSignaling::encryptMessage(const QByteArray &payload)
{
    if (!isReady() || m_engine == 0) return QByteArray();
    QByteArray packet(CALL_CONTROL_MAX_PACKET, '\0');
    hal_size packetLen = 0;
    const int rc = call_control_send_message(
        engineOf(m_engine), payload.constData(), hal_size(payload.size()),
        packet.data(), hal_size(packet.size()), &packetLen);
    if (rc != HAL_OK) return QByteArray();
    packet.resize(int(packetLen));
    m_outSeq = call_control_out_sequence(engineOf(m_engine));
    return packet;
}

QByteArray CallSignaling::encryptAcks(const QList<quint32> &seqs)
{
    if (!isReady() || m_engine == 0 || seqs.isEmpty()) return QByteArray();
    if (seqs.size() > MaxAcks) return QByteArray();

    hal_u32 list[CALL_CONTROL_MAX_PENDING_ACKS];
    for (int i = 0; i < seqs.size(); ++i) list[i] = hal_u32(seqs.at(i));

    QByteArray packet(CALL_CONTROL_MAX_PACKET, '\0');
    hal_size packetLen = 0;
    const int rc = call_control_send_ack_list(
        engineOf(m_engine), list, hal_size(seqs.size()), packet.data(),
        hal_size(packet.size()), &packetLen);
    if (rc != HAL_OK || packetLen == 0) return QByteArray();
    packet.resize(int(packetLen));
    m_outSeq = call_control_out_sequence(engineOf(m_engine));
    return packet;
}

QList<QByteArray> CallSignaling::decryptMessages(const QByteArray &packet, bool *ok)
{
    QList<QByteArray> out;
    if (ok) *ok = false;
    if (!isReady() || m_engine == 0 || packet.isEmpty()) return out;

    ReceiveCapture capture;
    capture.out = &out;
    int messageCount = 0;
    const int rc = call_control_receive(
        engineOf(m_engine), packet.constData(), hal_size(packet.size()),
        collectMessage, &capture, &messageCount);
    if (rc != HAL_OK) {
        out.clear();
        return out;
    }
    m_outSeq = call_control_out_sequence(engineOf(m_engine));
    if (ok) *ok = true;
    return out;
}

QList<quint32> CallSignaling::drainAcks()
{
    QList<quint32> out;
    if (m_engine == 0) return out;

    hal_u32 list[CALL_CONTROL_MAX_PENDING_ACKS];
    hal_size count = 0;
    if (call_control_drain_acks(engineOf(m_engine), list,
                                hal_size(CALL_CONTROL_MAX_PENDING_ACKS),
                                &count) != HAL_OK)
        return out;
    for (hal_size i = 0; i < count; ++i) out.append(quint32(list[i]));
    return out;
}
