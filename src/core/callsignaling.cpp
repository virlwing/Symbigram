// Symbigram - a Telegram client for Symbian Anna/Belle.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#include "callsignaling.h"
#include "crypto.h"

namespace
{
    const quint32 SigSingleMessageBit = 0x80000000u;
    const quint32 SigRequiresAckBit = 0x40000000u;
    const quint32 SigCounterMask = 0x3fffffffu;
    const int SeenLimit = 512;          // bounded replay memory for a 128 MB phone

    void appendBe32(QByteArray &out, quint32 v)
    {
        out.append(char((v >> 24) & 0xff));
        out.append(char((v >> 16) & 0xff));
        out.append(char((v >> 8) & 0xff));
        out.append(char(v & 0xff));
    }

    quint32 be32At(const QByteArray &data, int pos)
    {
        return (quint32(uchar(data.at(pos))) << 24)
             | (quint32(uchar(data.at(pos + 1))) << 16)
             | (quint32(uchar(data.at(pos + 2))) << 8)
             | quint32(uchar(data.at(pos + 3)));
    }
}

CallSignaling::CallSignaling()
    : m_isCaller(false), m_outSeq(0)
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
}

void CallSignaling::reset()
{
    m_key.clear();
    m_outSeq = 0;
    m_seen.clear();
    m_seenOrder.clear();
    m_toAck.clear();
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

QByteArray CallSignaling::messageKey(const QByteArray &body, int x) const
{
    QByteArray input = m_key.mid(88 + x, 32);
    input.append(body);
    return Crypto::sha256(input).mid(8, 16);
}

void CallSignaling::deriveAesKeyIv(int x, const QByteArray &msgKey,
                                   QByteArray *aesKey, QByteArray *iv) const
{
    QByteArray aInput = msgKey;
    aInput.append(m_key.mid(x, 36));
    QByteArray bInput = m_key.mid(40 + x, 36);
    bInput.append(msgKey);

    const QByteArray shaA = Crypto::sha256(aInput);
    const QByteArray shaB = Crypto::sha256(bInput);

    QByteArray key;
    key.reserve(32);
    key.append(shaA.left(8));
    key.append(shaB.mid(8, 16));
    key.append(shaA.mid(24, 8));

    QByteArray vector;
    vector.reserve(16);
    vector.append(shaB.left(4));
    vector.append(shaA.mid(8, 8));
    vector.append(shaB.mid(24, 4));

    *aesKey = key;
    *iv = vector;
}

QByteArray CallSignaling::encryptRaw(const QByteArray &body)
{
    if (!isReady() || body.isEmpty()) return QByteArray();
    // The caller's outgoing records use x=128, the callee's x=136.
    const int x = m_isCaller ? 128 : 136;
    const QByteArray msgKey = messageKey(body, x);
    if (msgKey.size() != 16) return QByteArray();
    QByteArray aesKey, iv;
    deriveAesKeyIv(x, msgKey, &aesKey, &iv);

    AesCtr ctr;
    ctr.init(aesKey, iv);
    if (!ctr.isReady()) return QByteArray();
    QByteArray sealed = body;
    ctr.apply(sealed);

    QByteArray packet;
    packet.reserve(16 + sealed.size());
    packet.append(msgKey);
    packet.append(sealed);
    return packet;
}

QByteArray CallSignaling::encryptMessage(const QByteArray &payload)
{
    if (!isReady()) return QByteArray();
    m_outSeq = (m_outSeq + 1) & SigCounterMask;
    const quint32 seq = m_outSeq | SigRequiresAckBit;
    return encryptRaw(buildMessageBody(seq, payload));
}

QByteArray CallSignaling::encryptAcks(const QList<quint32> &seqs)
{
    if (!isReady() || seqs.isEmpty()) return QByteArray();
    m_outSeq = (m_outSeq + 1) & SigCounterMask;
    return encryptRaw(buildAcksBody(m_outSeq, seqs));
}

QByteArray CallSignaling::decryptRaw(const QByteArray &packet, bool *ok)
{
    if (ok) *ok = false;
    if (!isReady() || packet.size() < 21) return QByteArray();

    // Decryption mirrors the sender's direction: caller receives with x=136,
    // callee receives with x=128.
    const int x = m_isCaller ? 136 : 128;
    const QByteArray msgKey = packet.left(16);
    QByteArray aesKey, iv;
    deriveAesKeyIv(x, msgKey, &aesKey, &iv);

    AesCtr ctr;
    ctr.init(aesKey, iv);
    if (!ctr.isReady()) return QByteArray();
    QByteArray body = packet.mid(16);
    ctr.apply(body);

    const QByteArray expected = messageKey(body, x);
    if (expected.size() != 16 || !Crypto::constantTimeEquals(expected, msgKey)) {
        body.clear();                    // do not hand forged plaintext onward
        return QByteArray();
    }

    const quint32 counter = be32At(body, 0) & SigCounterMask;
    if (m_seen.contains(counter)) return QByteArray();   // replay or duplicate
    if (m_seenOrder.size() >= SeenLimit) {
        m_seen.remove(m_seenOrder.takeFirst());
    }
    m_seen.insert(counter);
    m_seenOrder.append(counter);
    if (ok) *ok = true;
    return body;
}

QList<QByteArray> CallSignaling::decryptMessages(const QByteArray &packet, bool *ok)
{
    QList<QByteArray> out;
    if (ok) *ok = false;

    bool rawOk = false;
    const QByteArray body = decryptRaw(packet, &rawOk);
    if (!rawOk || body.size() < 5) return out;

    quint32 seq = be32At(body, 0);
    const bool single = (seq & SigSingleMessageBit) != 0;
    int pos = 4;

    while (pos < body.size()) {
        const quint8 type = quint8(uchar(body.at(pos++)));
        if (type == 0xfe || type == 0xff) {
            // Empty/ack records carry no payload here.
        } else if (type == 0x7f) {
            if (pos + 4 > body.size()) return QList<QByteArray>();
            const quint32 len = be32At(body, pos);
            pos += 4;
            if (len > quint32(body.size() - pos)) return QList<QByteArray>();
            out.append(body.mid(pos, int(len)));
            pos += int(len);
            if ((seq & SigRequiresAckBit) != 0) m_toAck.append(seq);
        } else {
            return QList<QByteArray>();
        }

        if (pos >= body.size()) break;
        if (single) return QList<QByteArray>();     // trailing data in a single-message packet
        if (pos + 4 > body.size()) return QList<QByteArray>();
        seq = be32At(body, pos);
        pos += 4;
    }
    if (ok) *ok = true;
    return out;
}

QList<quint32> CallSignaling::drainAcks()
{
    QList<quint32> out = m_toAck;
    m_toAck.clear();
    return out;
}
