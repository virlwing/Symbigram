// Symbigram - a Telegram client for Symbian Anna/Belle.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
//
// tgcalls V2 EncryptedConnection: the encrypted, sequenced control channel
// carried by phone.sendSignalingData. Its record format and AES/HMAC-style KDF
// are the ones already verified in telegram-voip's C89 call_crypto module.
// See VOIP.md for what still has to sit on top (ICE/DTLS-SRTP/media).
#ifndef CALLSIGNALING_H
#define CALLSIGNALING_H

#include <QByteArray>
#include <QList>
#include <QSet>

class CallSignaling
{
public:
    CallSignaling();
    ~CallSignaling();

    /// The 256-byte call DH key and which side this endpoint is. A key of the
    /// wrong size makes the channel not ready; no packet will be produced.
    void init(const QByteArray &key, bool localIsCaller);
    void reset();
    bool isReady() const { return m_key.size() == 256; }
    bool isCaller() const { return m_isCaller; }

    /// Seals one JSON control message (requires-ack flag set) and advances the
    /// outgoing sequence. Empty on an uninitialised channel.
    QByteArray encryptMessage(const QByteArray &payload);
    /// Seals one packet acknowledging received sequence numbers. Empty if
    /// there is nothing to acknowledge.
    QByteArray encryptAcks(const QList<quint32> &seqs);
    /// Opens a packet and returns the contained custom payloads. Queue-accepts
    /// any Requires-Ack records; the caller sends drainAcks() back. `ok` is
    /// false for a malformed, forged, replayed or wrongly-keyed packet.
    QList<QByteArray> decryptMessages(const QByteArray &packet, bool *ok = 0);
    /// Returns and clears the acknowledgements owed for received messages.
    QList<quint32> drainAcks();

    quint32 outgoingSequence() const { return m_outSeq; }

    // Exposed for the wire-format self test and for a future C89 bridge.
    static QByteArray buildMessageBody(quint32 seq, const QByteArray &payload);
    static QByteArray buildAcksBody(quint32 headSeq, const QList<quint32> &ackSeqs);

private:
    QByteArray encryptRaw(const QByteArray &body);
    QByteArray decryptRaw(const QByteArray &packet, bool *ok);
    QByteArray messageKey(const QByteArray &body, int x) const;
    void deriveAesKeyIv(int x, const QByteArray &msgKey,
                        QByteArray *aesKey, QByteArray *iv) const;

    QByteArray m_key;
    bool m_isCaller;
    quint32 m_outSeq;
    QSet<quint32> m_seen;
    QList<quint32> m_seenOrder;
    QList<quint32> m_toAck;
#ifdef SGM_S60V5
    void *m_engine;   // call_control*, used by the S60 C89 engine backend
#endif
};

#endif // CALLSIGNALING_H
