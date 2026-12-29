// Symbigram S60 - entry point for the Discofi-style Qt Widgets frontend.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#include "s60ui.h"

#include "appcontroller.h"
#include "authkeyhandshake.h"
#include "tgtypes.h"
#include "tlobject.h"

#include <QApplication>
#include <QDateTime>
#include <QFile>
#include <QLocale>
#include <QPixmapCache>
#include <QSettings>
#include <QTextStream>
#include <QTranslator>

// Keep the same crash trail as the QML application: qDebug/qWarning go to the ring the
// About/log code can show, and to SGM_LOG_FILE when set.  This is the only practical way to
// see diagnostics from a GUI-subsystem Symbian build.
static QFile *logFile = 0;

static void fileMessageHandler(QtMsgType type, const char *msg)
{
    AppController::appendLog(QString::fromLatin1(type == QtDebugMsg ? "D "
                              : type == QtWarningMsg ? "W " : "E ")
                             + QString::fromLocal8Bit(msg));
    if (!logFile) return;
    QTextStream out(logFile);
    out << QDateTime::currentDateTime().toString(QLatin1String("HH:mm:ss.zzz "))
        << (type == QtDebugMsg ? "D " : type == QtWarningMsg ? "W " : "E ")
        << msg << endl;
    out.flush();
}

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);

    const QByteArray logPath = qgetenv("SGM_LOG_FILE");
    if (!logPath.isEmpty()) {
        logFile = new QFile(QString::fromLocal8Bit(logPath));
        if (!logFile->open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text)) {
            delete logFile;
            logFile = 0;
        }
    }
    qInstallMsgHandler(fileMessageHandler);

    app.setApplicationName(QLatin1String("Symbigram"));
    app.setOrganizationName(QLatin1String("Symbigram"));
    app.setQuitOnLastWindowClosed(true);

    // The list avatars are small, and the X6 has 128 MB of RAM in total.  A few avatar
    // thumbnails are useful; an unbounded pixmap cache is not.
    QPixmapCache::setCacheLimit(1024);

    qRegisterMetaType<TlObject>("TlObject");
    qRegisterMetaType<TgPeer>("TgPeer");
    qRegisterMetaType<TgInvite>("TgInvite");
    qRegisterMetaType<TgMessage>("TgMessage");
    qRegisterMetaType<QList<TgMessage> >("QList<TgMessage>");
    qRegisterMetaType<AuthKey>("AuthKey");

    QSettings settings(QLatin1String("Symbigram"), QLatin1String("Symbigram"));
    const QString lang = AppController::effectiveLanguage(settings);
    QTranslator translator;
    if (lang != QLatin1String("en")) {
        const QString pack = AppController::translationsDir()
                           + QLatin1String("/symbigram_") + lang;
        if (translator.load(pack)
            || translator.load(QLatin1String(":/translations/symbigram_") + lang)) {
            app.installTranslator(&translator);
        }
    }

    AppController controller;
    S60Ui ui(&controller);
    controller.setView(&ui);

#if defined(Q_OS_SYMBIAN) || defined(Q_WS_SIMULATOR)
    ui.setAttribute(Qt::WA_LockPortraitOrientation, true);
    ui.showFullScreen();
#else
    ui.show();
#endif

    controller.start();
    return app.exec();
}
