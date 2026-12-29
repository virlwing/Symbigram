// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#ifndef PROXYVAULT_H
#define PROXYVAULT_H
#include <QString>
class QSettings;

// Always pass settings positioned at the root. One authenticated value per proxy.
namespace ProxyVault {
    enum Group { Chat, Voice };
    bool load(QSettings &settings, Group group, QString &credential);
    bool save(QSettings &settings, Group group, bool enabled, const QString &host,
              const QString &port, const QString &user, int kind, const QString &credential);
}
#endif
