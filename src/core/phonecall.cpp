// Symbigram - a Telegram client for Symbian Anna/Belle.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
//
// The arithmetic of a phone call's Diffie-Hellman handshake. Compare with SecretChat:
// the call uses the same 2048-bit prime from messages.getDhConfig and the same
// 2^1984..p-2^1984 bounds check, but the caller commits to g_a with SHA256(g_a)
// before the callee picks g_b. We transmit both public values padded to 256 bytes.
#include "phonecall.h"
#include "bigint.h"
#include "crypto.h"
#include "dh.h"
#include "tlreader.h"

#include <QDebug>

namespace
{
    qint64 toInt64LE(const QByteArray &b, int offset)
    {
        quint64 v = 0;
        for (int i = 0; i < 8; ++i) v |= quint64(uchar(b.at(offset + i))) << (8 * i);
        return qint64(v);
    }
}

PhoneCall::PhoneCall()
    : m_state(Idle), m_role(NoRole), m_callId(0), m_accessHash(0), m_peerUserId(0),
      m_adminId(0), m_participantId(0), m_date(0), m_startDate(0), m_keyFingerprint(0)
{
}

PhoneCall::~PhoneCall()
{
    clearSecrets();
}

void PhoneCall::clearSecrets()
{
    // Best effort; QByteArray is not locked memory on Symbian, but it at least does
    // not sit in a long-lived buffer after the handshake.
    m_scalar.clear();
    m_p.clear();
    m_key.clear();
}

qint64 PhoneCall::fingerprintOf(const QByteArray &key)
{
    // Low 64 bits of SHA1(key), little-endian - phoneCall.key_fingerprint.
    const QByteArray sha = Crypto::sha1(key);
    return toInt64LE(sha, 12);
}

QByteArray PhoneCall::generateKeyPair(int g, const QByteArray &p)
{
    const BigInt prime = BigInt::fromBytesBE(p);
    m_p = p;
    for (;;) {
        m_scalar = Crypto::randomBytes(256);
        BigInt pub = BigInt::modPow(BigInt::fromUInt(quint32(g)),
                                    BigInt::fromBytesBE(m_scalar), prime);
        try {
            DhValidation::validatePublicValue(pub, prime, "call DH public value");
            return pub.toBytesBE(256);
        } catch (const TlException &) {
            // The probability of hitting the rejected range is negligible; retry anyway.
        }
    }
}

QByteArray PhoneCall::startAsCaller(qint64 peerUserId, int g, const QByteArray &p)
{
    m_role = Caller;
    m_peerUserId = peerUserId;
    m_state = Idle;
    m_callId = 0;
    m_accessHash = 0;
    m_keyFingerprint = 0;
    m_connections.clear();
    m_scalar.clear();
    m_gA.clear();
    m_gAHash.clear();
    m_key.clear();

    if (g < 2 || p.size() != 256) return QByteArray();
    m_gA = generateKeyPair(g, p);
    if (m_gA.isEmpty()) return QByteArray();
    m_gAHash = Crypto::sha256(m_gA);
    m_state = Waiting;
    return m_gA;
}

void PhoneCall::applyWaiting(qint64 id, qint64 accessHash, int date, qint64 adminId, qint64 participantId)
{
    // The ids in phoneCallWaiting (and in the requestCall/acceptCall RPC wrappers) are
    // authoritative; the participants are filled in for the caller as well.
    m_callId = id;
    m_accessHash = accessHash;
    m_date = date;
    if (adminId) m_adminId = adminId;
    if (participantId) m_participantId = participantId;
    if (m_state == Idle) m_state = Waiting;
}

void PhoneCall::setIncomingRequest(qint64 id, qint64 accessHash, int date,
                                   qint64 adminId, qint64 participantId,
                                   const QByteArray &gAHash)
{
    m_role = Callee;
    m_state = RequestedToMe;
    m_callId = id;
    m_accessHash = accessHash;
    m_date = date;
    m_adminId = adminId;
    m_participantId = participantId;
    m_peerUserId = adminId;             // the caller is the admin of a 1:1 call
    m_gAHash = gAHash;
    m_keyFingerprint = 0;
    m_connections.clear();
    m_scalar.clear();
    m_key.clear();
}

QByteArray PhoneCall::acceptIncoming(int g, const QByteArray &p)
{
    if (m_state != RequestedToMe || m_gAHash.size() != 32) return QByteArray();
    if (g < 2 || p.size() != 256) return QByteArray();
    m_p = p;
    const QByteArray gB = generateKeyPair(g, p);
    if (gB.isEmpty()) return QByteArray();
    // Keep b until phoneCall supplies g_a; only then can the shared key be derived.
    m_state = AcceptedByMe;
    return gB;
}

bool PhoneCall::completeAsCaller(const QByteArray &gB, int g, const QByteArray &p)
{
    Q_UNUSED(g);
    if (m_role != Caller || m_scalar.isEmpty() || p.size() != 256) return false;
    try {
        if (!computeShared(gB, p)) return false;
    } catch (const TlException &e) {
        qWarning("call: g_b rejected: %s", qPrintable(e.message()));
        return false;
    }
    m_gAHash = QByteArray();            // no longer needed on the caller side
    m_keyFingerprint = fingerprintOf(m_key);
    m_scalar.clear();
    m_p.clear();
    m_state = AcceptedByPeer;
    return true;
}

bool PhoneCall::finishEstablished(const QByteArray &peerPublic, int g, const QByteArray &p,
                                  qint64 fingerprint, const QList<TgCallConnection> &connections,
                                  int startDate)
{
    Q_UNUSED(g);
    if (m_role == Callee) {
        // The caller committed to SHA256(g_a) in phoneCallRequested; check the revealed value.
        if (m_gAHash.size() != 32 || Crypto::sha256(peerPublic) != m_gAHash) {
            qWarning() << "call: g_a does not match the caller's commitment";
            m_state = Discarded;
            return false;
        }
        try {
            if (!computeShared(peerPublic, p)) { m_state = Discarded; return false; }
        } catch (const TlException &e) {
            qWarning("call: g_a rejected: %s", qPrintable(e.message()));
            m_state = Discarded;
            return false;
        }
        m_keyFingerprint = fingerprintOf(m_key);
        m_gA = peerPublic;
        m_scalar.clear();
        m_p.clear();
    } else if (m_role == Caller) {
        // CompleteAsCaller already derived the key from g_b in phoneCallAccepted. The
        // g_a_or_b in the final phoneCall is the caller's own g_a; the fingerprint is
        // the cross-check that both derivations agree.
        if (m_key.isEmpty()) { m_state = Discarded; return false; }
    } else {
        m_state = Discarded;
        return false;
    }

    if (m_keyFingerprint != fingerprint) {
        qWarning() << "call: key fingerprint mismatch";
        m_state = Discarded;
        return false;
    }
    m_connections = connections;
    m_startDate = startDate;
    m_state = Established;
    return true;
}

bool PhoneCall::computeShared(const QByteArray &peerPublic, const QByteArray &p)
{
    // Some clients omit leading zeroes on unsigned big-endian integers.
    // A signed integer encoder can also add one sign byte. Never truncate
    // a significant byte. The numeric range check below remains mandatory.
    if (p != m_p || m_scalar.isEmpty()) return false;
    const int size = peerPublic.size();
    if (size < 249 || size > 257) return false;
    if (size == 257 && (peerPublic.at(0) != 0 || uchar(peerPublic.at(1)) < 128))
        return false;
    const BigInt prime = BigInt::fromBytesBE(p);
    if (prime.isZero()) return false;
    const BigInt other = BigInt::fromBytesBE(peerPublic);
    if (DhValidation::publicValueError(other, prime)) return false;
    m_key = BigInt::modPow(other, BigInt::fromBytesBE(m_scalar), prime).toBytesBE(256);
    return true;
}
