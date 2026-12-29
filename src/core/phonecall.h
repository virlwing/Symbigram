// Symbigram - a Telegram client for Symbian Anna/Belle.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
//
// State and arithmetic for one 1:1 voice call: the per-call 2048-bit DH,
// g_a/g_b, the 256-byte shared key and its 64-bit fingerprint, plus the
// endpoint list Telegram returns in phoneCall. Media transport is separate.
#ifndef PHONECALL_H
#define PHONECALL_H

#include <QByteArray>
#include <QList>
#include <QString>

struct TgCallConnection
{
    enum Kind { Legacy, WebRtc };
    TgCallConnection() : kind(Legacy), id(0), port(0), turn(false), stun(false), tcp(false) {}
    Kind kind;
    qint64 id;
    QString ip;
    QString ipv6;
    int port;
    QByteArray peerTag;      ///< legacy phoneConnection reflector tag
    bool turn;               ///< phoneConnectionWebrtc
    bool stun;
    bool tcp;
    QString username;
    QString password;
};

class PhoneCall
{
public:
    enum State {
        Idle,
        Waiting,          ///< outgoing request sent/accepted by server, no g_b yet
        RequestedToMe,    ///< incoming phoneCallRequested
        AcceptedByMe,     ///< callee sent g_b, waiting for phoneCall
        AcceptedByPeer,   ///< caller got g_b and sent confirmCall
        Established,      ///< phoneCall with g_a_or_b and key fingerprint received
        Discarded
    };
    enum Role { NoRole, Caller, Callee };

    PhoneCall();
    ~PhoneCall();

    State state() const { return m_state; }
    Role role() const { return m_role; }
    bool isCreator() const { return m_role == Caller; }
    qint64 callId() const { return m_callId; }
    qint64 accessHash() const { return m_accessHash; }
    qint64 peerUserId() const { return m_peerUserId; }
    qint64 adminId() const { return m_adminId; }
    qint64 participantId() const { return m_participantId; }
    int date() const { return m_date; }
    int startDate() const { return m_startDate; }
    qint64 keyFingerprint() const { return m_keyFingerprint; }
    const QByteArray &key() const { return m_key; }
    const QByteArray &gA() const { return m_gA; }
    const QByteArray &gAHash() const { return m_gAHash; }
    const QList<TgCallConnection> &connections() const { return m_connections; }

    /// Caller: generate a/g_a, remember the hash to send, and wait.
    QByteArray startAsCaller(qint64 peerUserId, int g, const QByteArray &p);
    /// A PhoneCallWaiting object or the caller-side RPC result filled in ids.
    void applyWaiting(qint64 id, qint64 accessHash, int date, qint64 adminId, qint64 participantId);
    /// Callee: remember the caller's g_a_hash until phoneCall carries g_a.
    void setIncomingRequest(qint64 id, qint64 accessHash, int date,
                            qint64 adminId, qint64 participantId,
                            const QByteArray &gAHash);
    /// Callee: generate b/g_b for phone.acceptCall.
    QByteArray acceptIncoming(int g, const QByteArray &p);
    /// Caller: derive the shared key from the callee's g_b.
    bool completeAsCaller(const QByteArray &gB, int g, const QByteArray &p);
    /// Both sides: finish from phoneCall's g_a_or_b and verify its fingerprint.
    bool finishEstablished(const QByteArray &peerPublic, int g, const QByteArray &p,
                           qint64 fingerprint, const QList<TgCallConnection> &connections,
                           int startDate);

private:
    QByteArray generateKeyPair(int g, const QByteArray &p);
    bool computeShared(const QByteArray &peerPublic, const QByteArray &p);
    static qint64 fingerprintOf(const QByteArray &key);
    void clearSecrets();

    State m_state;
    Role m_role;
    qint64 m_callId;
    qint64 m_accessHash;
    qint64 m_peerUserId;
    qint64 m_adminId;
    qint64 m_participantId;
    int m_date;
    int m_startDate;
    QByteArray m_p;
    QByteArray m_scalar;
    QByteArray m_gA;
    QByteArray m_gAHash;
    QByteArray m_key;
    qint64 m_keyFingerprint;
    QList<TgCallConnection> m_connections;
};

#endif // PHONECALL_H
