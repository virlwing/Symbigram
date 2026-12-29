// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#include "proxyvault.h"
#include "crypto.h"
#include <QDataStream>
#include <QDir>
#include <QFile>
#include <QSettings>
#include <QTemporaryFile>
#include <mbedtls/chachapoly.h>
#include <mbedtls/platform_util.h>

#ifndef SGM_S60V5
// The X6 HAL supplies this hook in the full voice build.
extern "C" void mbedtls_platform_zeroize(void *buf, size_t len)
{
    volatile unsigned char *p = static_cast<volatile unsigned char *>(buf);
    while (len--) *p++ = 0;
}
#endif

namespace {
const int KeySize = 32, NonceSize = 12, TagSize = 16, Header = NonceSize + TagSize;

QString prefix(ProxyVault::Group g)
{
    return g == ProxyVault::Voice ? QLatin1String("callProxy/") : QLatin1String("proxy/");
}

bool readKey(QByteArray &key, bool create)
{
#ifdef Q_OS_SYMBIAN
    // Both Symbigram targets have SID 0xE4B1C2D3. Do not use shared C:/Data.
    const QString dir = QLatin1String("C:/private/E4B1C2D3");
#else
    const QString dir = QDir::homePath() + QLatin1String("/.symbigram");
#endif
    QFile f(dir + QLatin1String("/proxy-v1.key"));
    if (create && !f.exists()) {
        if (!QDir().mkpath(dir)) return false;
        QTemporaryFile tmp(f.fileName() + QLatin1String(".XXXXXX"));
        if (!tmp.open()) return false;
#ifndef Q_OS_SYMBIAN
        if (!tmp.setPermissions(QFile::ReadOwner | QFile::WriteOwner)) return false;
#endif
        QByteArray fresh = Crypto::randomBytes(KeySize);
        const bool ok = tmp.write(fresh) == KeySize && tmp.flush();
        mbedtls_platform_zeroize(fresh.data(), fresh.size());
        tmp.close();
        if (!ok || !tmp.rename(f.fileName())) return false;
        tmp.setAutoRemove(false);
    }
    if (!f.open(QIODevice::ReadOnly)) return false;
    key = f.read(KeySize + 1);
    return key.size() == KeySize;
}

// Bind ciphertext to the intended server, credential type and proxy group.
// 'enabled' can be toggled without re-encrypting the credential.
QByteArray context(ProxyVault::Group g, const QString &host, const QString &port,
                   const QString &user, int kind)
{
    QByteArray aad;
    QDataStream stream(&aad, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_4_6);
    // QSettings maps a null QString to an empty string on disk. QDataStream
    // distinguishes the two, so normalize before authenticating the fields.
    const QString empty = QString::fromLatin1("");
    stream << quint32(1) << prefix(g) << (host.isEmpty() ? empty : host)
           << (port.isEmpty() ? empty : port) << (user.isEmpty() ? empty : user)
           << qint32(kind);
    return aad;
}

const unsigned char *bytes(const QByteArray &a)
{
    return reinterpret_cast<const unsigned char *>(a.constData());
}

bool transform(bool seal, const QByteArray &aad, QByteArray &plain, QByteArray &box)
{
    if (!seal && (box.size() <= Header || box.size() > Header + 16384)) return false;
    if (seal) {
        if (plain.size() > 16384) return false;
        box = Crypto::randomBytes(NonceSize);
        box.resize(Header + plain.size());
    } else {
        plain.resize(box.size() - Header);
    }
    QByteArray key;
    if (!readKey(key, seal)) return false;
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    int rc = mbedtls_chachapoly_setkey(&ctx, bytes(key));
    mbedtls_platform_zeroize(key.data(), key.size());
    unsigned char *nonce = reinterpret_cast<unsigned char *>(box.data());
    unsigned char *tag = nonce + NonceSize;
    unsigned char *cipher = nonce + Header;
    if (!rc && seal)
        rc = mbedtls_chachapoly_encrypt_and_tag(&ctx, plain.size(), nonce, bytes(aad),
                                                aad.size(), bytes(plain), cipher, tag);
    else if (!rc)
        rc = mbedtls_chachapoly_auth_decrypt(&ctx, plain.size(), nonce, bytes(aad),
                aad.size(), tag, cipher, reinterpret_cast<unsigned char *>(plain.data()));
    mbedtls_chachapoly_free(&ctx);
    return rc == 0;
}

void clearLegacy(QSettings &s, ProxyVault::Group g)
{
    if (g == ProxyVault::Voice) s.remove(QLatin1String("callProxy/password"));
    else {
        s.remove(QLatin1String("proxy/pass"));
        s.remove(QLatin1String("proxy/secret"));
    }
}
}

bool ProxyVault::save(QSettings &s, Group g, bool enabled, const QString &host,
                      const QString &port, const QString &user, int kind, const QString &credential)
{
    const QString p = prefix(g);
    if (kind == 1 && credential.isEmpty()) return false;
    QByteArray box;
    if (!credential.isEmpty()) {
        QByteArray plain = credential.toUtf8();
        bool ok = false;
        try { ok = transform(true, context(g, host, port, user, kind), plain, box); }
        catch (...) { ok = false; }
        mbedtls_platform_zeroize(plain.data(), plain.size());
        if (!ok) return false;
    }
    s.setValue(p + QLatin1String("enabled"), enabled);
    s.setValue(p + QLatin1String("host"), host);
    s.setValue(p + QLatin1String("port"), port);
    s.setValue(p + QLatin1String("user"), user);
    if (g == Chat) s.setValue(p + QLatin1String("kind"), kind);
    s.setValue(p + QLatin1String("sealedV1"), QString::fromLatin1(box.toBase64()));
    clearLegacy(s, g);
    s.sync();
    return s.status() == QSettings::NoError;
}

bool ProxyVault::load(QSettings &s, Group g, QString &credential)
{
    credential.clear();
    const QString p = prefix(g);
    const QString field = p + QLatin1String("sealedV1");
    const int kind = g == Chat ? s.value(p + QLatin1String("kind"), 0).toInt() : 0;
    const QString host = s.value(p + QLatin1String("host")).toString();
    const QString port = s.value(p + QLatin1String("port")).toString();
    const QString user = s.value(p + QLatin1String("user")).toString();
    if (!s.contains(field)) {
        // Upgrade the old settings once. Never fall back to a stale plaintext
        // value if a sealed record exists but fails authentication.
        const QString old = g == Voice ? QLatin1String("callProxy/password") :
            kind == 1 ? QLatin1String("proxy/secret") : QLatin1String("proxy/pass");
        if (!s.contains(old) && (g == Voice || (!s.contains(QLatin1String("proxy/pass"))
                && !s.contains(QLatin1String("proxy/secret"))))) return kind == 0;
        const QString original = s.value(old).toString();
        if (!save(s, g, s.value(p + QLatin1String("enabled")).toBool(),
                  host, port, user, kind, original)) return false;
        credential = original;
        return true;
    }
    const QByteArray encoded = s.value(field).toString().toLatin1();
    if (encoded.isEmpty()) return kind == 0;
    if (encoded.size() > 22000) return false;
    QByteArray box = QByteArray::fromBase64(encoded), plain;
    if (box.toBase64() != encoded) return false;
    const bool ok = transform(false, context(g, host, port, user, kind), plain, box);
    if (ok) credential = QString::fromUtf8(plain.constData(), plain.size());
    mbedtls_platform_zeroize(plain.data(), plain.size());
    return ok;
}
