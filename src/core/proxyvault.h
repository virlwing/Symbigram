// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#ifndef PROXYVAULT_H
#define PROXYVAULT_H
#include <QString>
#include <QByteArray>
class QSettings;

// Always pass settings positioned at the root. One authenticated value per proxy.
namespace ProxyVault {
    enum Group { Chat, Voice };
    bool load(QSettings &settings, Group group, QString &credential);
    bool save(QSettings &settings, Group group, bool enabled, const QString &host,
              const QString &port, const QString &user, int kind, const QString &credential);
}

// Files are sealed before any bytes hit disk. A legacy result must be
// validated by the record parser before rewriting it in the new format.
namespace AccountStore {
    enum Record { Session, Secrets };
    enum Result { Missing, Invalid, Legacy, Verified };
    Result read(const QString &path, Record record, QByteArray &plain);
    bool write(const QString &path, Record record, const QByteArray &plain);
}
#endif
