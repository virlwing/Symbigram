// Alternate X6 main for a local, network-free proxy storage check.
// Only synthetic settings are touched. Run twice to test cross-process reads.
#include "proxyvault.h"
#include "telegramsession.h"
#include <QDataStream>
#include <QDir>
#include <QApplication>
#include <QFile>
#include <QLabel>
#include <QSettings>

#define CHECK(test) do { if (!(test)) return QString::fromLatin1("FAIL line %1").arg(__LINE__); } while (0)

static QString accountCheck()
{
    const QString dir = QLatin1String("E:/private/E4B1C2D3/account-test/");
    CHECK(QDir().mkpath(dir));
    const QString path = dir + QLatin1String("session.dat");
    const QString chats = dir + QLatin1String("secretchats.dat");
    const QString old = path + QLatin1String(".previous");
    const QByteArray sample(256, 'T');
    QByteArray data, secret, read;
    QDataStream out(&data, QIODevice::WriteOnly);
    out.setVersion(QDataStream::Qt_4_7);
    out << quint32(0x53474d31) << sample << qint64(1) << qint64(2) << qint32(0)
        << qint32(2) << quint8(1) << qint32(0) << qint32(0) << qint32(0) << qint32(0)
        << qint64(7) << qint32(0);
    QDataStream chat(&secret, QIODevice::WriteOnly);
    chat.setVersion(QDataStream::Qt_4_7);
    chat << quint32(0x53474d53) << qint32(1) << qint32(5) << qint64(12) << qint64(6)
         << qint64(7) << qint64(6) << quint8(1) << qint32(1) << qint32(0)
         << QByteArray() << QByteArray() << QByteArray() << sample << qint64(7)
         << qint32(0) << qint32(0) << qint32(0) << qint32(100);
    QFile session(path), messages(chats);
    if (!QFile::exists(old)) {
        CHECK(session.open(QIODevice::WriteOnly) && session.write(data) == data.size());
        session.close();
        CHECK(messages.open(QIODevice::WriteOnly) && messages.write(secret) == secret.size());
        messages.close();
        TelegramSession state;
        state.setSessionFile(path);
        CHECK(!state.storageBlocked() && state.isSignedIn());
        CHECK(AccountStore::read(path, AccountStore::Session, read) == AccountStore::Verified && read == data);
        CHECK(AccountStore::read(chats, AccountStore::Secrets, read) == AccountStore::Verified && read == secret);
        CHECK(session.open(QIODevice::ReadOnly) && !session.readAll().contains(sample));
        session.close();
        CHECK(AccountStore::write(path, AccountStore::Session, data));
        CHECK(QFile::rename(path, old)); // interrupted replacement
    } else {
        TelegramSession restored;
        restored.setSessionFile(path);
        CHECK(restored.isSignedIn() && !restored.storageBlocked());
        CHECK(AccountStore::read(path, AccountStore::Secrets, read) == AccountStore::Invalid && read.isEmpty());
        CHECK(AccountStore::read(path, AccountStore::Session, read) == AccountStore::Verified && read == data);
        CHECK(AccountStore::read(chats, AccountStore::Secrets, read) == AccountStore::Verified && read == secret);
        CHECK(session.open(QIODevice::ReadWrite) && session.seek(9));
        const QByteArray byte = session.read(1);
        CHECK(byte.size() == 1 && session.seek(9) && session.putChar(byte.at(0) ^ 1));
        session.close();
        TelegramSession rejected;
        rejected.setSessionFile(path);
        CHECK(rejected.storageBlocked() && !rejected.isSignedIn());
        CHECK(QFile::remove(path) && QFile::remove(chats));
    }
    return QString();
}

static QString exercise()
{
    const QString account = accountCheck();
    if (!account.isEmpty()) return account;
    const QString path = QLatin1String("C:/private/E4B1C2D3/proxy-test.ini");
    const QString host = QLatin1String("proxy.example");
    const QString port = QLatin1String("1080");
    const QString user = QLatin1String("unit");
    const QString pass = QLatin1String("test-only-") + QChar(0x0639);
    const QString voice = QLatin1String("test-only-voice");
    const QString mt = QLatin1String("test-only-mt");
    QString value;
    const bool restart = QFile::exists(path + QLatin1String(".ready"));
    QSettings s(path, QSettings::IniFormat);
    if (restart) {
        CHECK(ProxyVault::load(s, ProxyVault::Chat, value) && value == mt);
        CHECK(ProxyVault::load(s, ProxyVault::Voice, value) && value == voice);
    }
    s.clear();
    s.setValue(QLatin1String("proxy/pass"), pass);
    s.setValue(QLatin1String("proxy/host"), host);
    s.setValue(QLatin1String("proxy/port"), port);
    s.setValue(QLatin1String("proxy/user"), user);
    s.setValue(QLatin1String("callProxy/password"), voice);
    s.sync();
    CHECK(ProxyVault::load(s, ProxyVault::Chat, value) && value == pass);
    CHECK(ProxyVault::load(s, ProxyVault::Voice, value) && value == voice);
    CHECK(!s.contains(QLatin1String("proxy/pass")) && !s.contains(QLatin1String("callProxy/password")));
    CHECK(ProxyVault::load(s, ProxyVault::Chat, value) && value == pass);
    const QString field = QLatin1String("proxy/sealedV1");
    const QString first = s.value(field).toString();
    CHECK(!first.isEmpty());
    CHECK(ProxyVault::save(s, ProxyVault::Chat, true, host, port, user, 0, pass));
    CHECK(s.value(field).toString() != first);
    s.setValue(QLatin1String("proxy/host"), QLatin1String("changed.example"));
    CHECK(!ProxyVault::load(s, ProxyVault::Chat, value) && value.isEmpty());
    s.setValue(QLatin1String("proxy/host"), host);
    QString changed = first;
    changed[18] = changed.at(18) == QLatin1Char('A') ? QLatin1Char('B') : QLatin1Char('A');
    s.setValue(field, changed);
    CHECK(!ProxyVault::load(s, ProxyVault::Chat, value) && value.isEmpty());
    CHECK(ProxyVault::save(s, ProxyVault::Chat, false, host, port, QString(), 0, QString()));
    CHECK(ProxyVault::load(s, ProxyVault::Chat, value) && value.isEmpty());
    s.remove(field);
    s.setValue(QLatin1String("proxy/kind"), 1);
    s.setValue(QLatin1String("proxy/secret"), mt);
    CHECK(ProxyVault::load(s, ProxyVault::Chat, value) && value == mt);
    CHECK(!s.contains(QLatin1String("proxy/secret")));
    CHECK(ProxyVault::load(s, ProxyVault::Chat, value) && value == mt);
    CHECK(ProxyVault::load(s, ProxyVault::Voice, value) && value == voice);
    QFile disk(path);
    CHECK(disk.open(QIODevice::ReadOnly));
    const QByteArray data = disk.readAll();
    CHECK(data.contains("sealedV1") && !data.contains("test-only"));
    disk.close();
    if (restart) {
        CHECK(QFile::remove(path));
        CHECK(QFile::remove(path + QLatin1String(".ready")));
        return QLatin1String("PASS 2/2\nRestart and storage");
    }
    QFile ready(path + QLatin1String(".ready"));
    CHECK(ready.open(QIODevice::WriteOnly));
    ready.close();
    return QLatin1String("PASS 1/2\nStorage and tamper checks\nClose and launch again");
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    const QString result = exercise();
    QFile report(QLatin1String("C:/sg-vault-test.txt"));
    if (report.open(QIODevice::WriteOnly)) { report.write(result.toUtf8()); report.close(); }
    if (result.startsWith(QLatin1String("PASS"))) return 0;
    QLabel label(result);
    label.setAlignment(Qt::AlignCenter);
    label.showFullScreen();
    return app.exec();
}
