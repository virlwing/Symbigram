// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#include "proxyvault.h"
#include "crypto.h"
#include <QDataStream>
#include <QDir>
#include <QFile>
#include <QSettings>
#include <QTemporaryFile>
#include <QFileInfo>
#ifdef Q_OS_SYMBIAN
#include <f32file.h>
#elif defined(Q_OS_WIN)
#include <windows.h>
#else
#include <unistd.h>
#include <stdio.h>
#endif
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

bool readKey(QByteArray &key, bool create, bool account)
{
#ifdef Q_OS_SYMBIAN
    // Both Symbigram targets have SID 0xE4B1C2D3. Do not use shared C:/Data.
    const QString dir = QLatin1String("C:/private/E4B1C2D3");
#else
    const QString dir = QDir::homePath() + QLatin1String("/.symbigram");
#endif
    QFile f(dir + QLatin1String(account ? "/account-v1.key" : "/proxy-v1.key"));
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

bool transform(bool seal, const QByteArray &aad, QByteArray &plain, QByteArray &box, bool account = false)
{
    const int limit = account ? 1024 * 1024 : 16384;
    if (!seal && (box.size() <= Header || box.size() > Header + limit)) return false;
    if (seal) {
        if (plain.size() > limit) return false;
        box = Crypto::randomBytes(NonceSize);
        box.resize(Header + plain.size());
    } else {
        plain.resize(box.size() - Header);
    }
    QByteArray key;
    if (!readKey(key, seal, account)) return false;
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

namespace {
QByteArray fileContext(AccountStore::Record type)
{
    return type == AccountStore::Session ? QByteArray("Symbigram/session/v1")
                                          : QByteArray("Symbigram/secret-chats/v1");
}

// Same-directory native renames only. Qt 4 QFile::rename may fall back
// to copying. EKA2L1 implements RFs::Replace by deleting the target first,
// so journal the previous file with RFs::Rename instead.
bool replaceFile(const QString &from, const QString &to)
{
#ifdef Q_OS_SYMBIAN
    const QString src = QDir::toNativeSeparators(from);
    const QString dst = QDir::toNativeSeparators(to);
    RFs fs;
    if (fs.Connect() != KErrNone) return false;
    if (src.size() > KMaxFileName || dst.size() > KMaxFileName - 9) {
        fs.Close();
        return false;
    }
    const TPtrC source(src.utf16(), src.size()), target(dst.utf16(), dst.size());
    const QString old = dst + QLatin1String(".previous");
    const TPtrC backup(old.utf16(), old.size());
    TInt err = fs.Rename(target, backup);
    const bool previous = err == KErrNone;
    if (previous || err == KErrNotFound) {
        err = fs.Rename(source, target);
        if (previous) {
            if (err == KErrNone) err = fs.Delete(backup);
            else fs.Rename(backup, target);
        }
    }
    fs.Close();
    return err == KErrNone;
#elif defined(Q_OS_WIN)
    return MoveFileExW(reinterpret_cast<LPCWSTR>(from.utf16()), reinterpret_cast<LPCWSTR>(to.utf16()),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
    return ::rename(QFile::encodeName(from).constData(), QFile::encodeName(to).constData()) == 0;
#endif
}
}

AccountStore::Result AccountStore::read(const QString &path, Record record, QByteArray &plain)
{
    plain.clear();
    QFile f(path);
    const QString old = path + QLatin1String(".previous");
    if (!f.exists() && QFile::exists(old) && !replaceFile(old, path)) return Invalid;
    if (!f.exists()) return Missing;
    if (!f.open(QIODevice::ReadOnly) || f.size() < 4 || f.size() > 1024 * 1024 + Header + 4)
        return Invalid;
    QByteArray data = f.readAll();
    if (data.size() != f.size() || f.error() != QFile::NoError) return Invalid;
    if (data.startsWith(record == Session ? "SGM1" : "SGMS")) {
        plain = data;
        return Legacy;
    }
    if (!data.startsWith("SGV1")) return Invalid;
    data.remove(0, 4);
    if (!transform(false, fileContext(record), plain, data, true)) {
        mbedtls_platform_zeroize(plain.data(), plain.size());
        plain.clear();
        return Invalid;
    }
    if (QFile::exists(old) && !QFile::remove(old)) return Invalid;
    return Verified;
}

bool AccountStore::write(const QString &path, Record record, const QByteArray &plain)
{
    if (plain.isEmpty() || path.isEmpty()) return false;
    QByteArray box, input = plain;
    try {
        if (!transform(true, fileContext(record), input, box, true)) return false;
    } catch (...) { return false; }
    const QFileInfo dest(path);
    if (!QDir().mkpath(dest.absolutePath())) return false;
    QTemporaryFile f(dest.absoluteFilePath() + QLatin1String(".XXXXXX"));
    if (!f.open()) return false;
#ifndef Q_OS_SYMBIAN
    if (!f.setPermissions(QFile::ReadOwner | QFile::WriteOwner)) return false;
#endif
    if (f.write("SGV1", 4) != 4 || f.write(box) != box.size() || !f.flush()) return false;
#if defined(Q_OS_UNIX) && !defined(Q_OS_SYMBIAN)
    if (::fsync(f.handle()) != 0) return false;
#endif
    const QString temp = f.fileName();
    f.close();
    if (f.error() != QFile::NoError || !replaceFile(temp, dest.absoluteFilePath())) return false;
    f.setAutoRemove(false);
    return true;
}
