# Symbigram S60 5th Edition (Nokia X6-00) - Discofi-style Qt Widgets frontend.
# Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#
# This target keeps the Telegram MTProto/TL core, models and call signaling from the main
# application but replaces the Qt Quick/QML frontend with a small custom-painted Qt Widgets
# shell.  It is built with the Qt 4.7.3 S60v5 kit, not the Qt 4.7.4 Anna/Belle kit.

TEMPLATE = app
TARGET = Symbigram
VERSION = 1.0.162

QT += core gui network

include(core.pri)
HEADERS += src/core/proxyvault.h
SOURCES += src/core/proxyvault.cpp

INCLUDEPATH += src/app src/s60

# Strict-C89 call/media engine and its pinned mbedtls 3.6.8 dependency.
include(tgvoip.pri)

# Use the C89 call_control backend for the encrypted signaling channel on S60.
# The desktop/CLI targets keep the original callsignaling.cpp.
SOURCES -= $$PWD/src/core/callsignaling.cpp
SOURCES += src/core/callsignaling_s60.cpp

HEADERS += \
    src/symbian/s60capture.h \
    src/symbian/voiceinput.h \
    src/s60/s60ui.h \
    src/app/appcontroller.h \
    src/app/chatsmodel.h \
    src/app/messagesmodel.h \
    src/app/topicsmodel.h \
    src/app/phonebook.h \
    src/app/imagepicker.h \
    src/app/thumbnailer.h \
    src/app/notifier.h \
    src/app/mediacache.h \
    src/app/voiceplayer.h \
    src/app/voicerecorder.h \
    src/app/piglernotifier.h \
    src/core/callproxy.h \
    src/core/callmediabridge.h

SOURCES += \
    src/s60/main_s60.cpp \
    src/s60/s60ui.cpp \
    src/app/appcontroller.cpp \
    src/app/chatsmodel.cpp \
    src/app/messagesmodel.cpp \
    src/app/topicsmodel.cpp \
    src/app/phonebook.cpp \
    src/app/imagepicker.cpp \
    src/app/thumbnailer.cpp \
    src/app/notifier.cpp \
    src/app/mediacache.cpp \
    src/app/voiceplayer.cpp \
    src/app/voicerecorder.cpp \
    src/app/piglernotifier.cpp \
    src/symbian/halsymbian.cpp \
    src/core/callproxy.cpp \
    src/core/callmediabridge.cpp

# The built-in translations; no QML resources and no emoji-rich-text artwork are needed by
# the plain-text message delegate.
RESOURCES += translations.qrc

DEFINES += APP_VERSION=$$VERSION SGM_S60V5

symbian {
    TARGET.UID3 = 0xE4B1C2D3
    DEFINES += SGM_UID3=0xE4B1C2D3
    TARGET.CAPABILITY += NetworkServices ReadUserData WriteUserData UserEnvironment
    TARGET.EPOCHEAPSIZE = 0x020000 0x4000000
    TARGET.EPOCSTACKSIZE = 0x14000
    ICON = icon.svg


    # The standard notifier (tone/vibration/global query) and the address book, media and
    # device libraries.  Pigler and the Belle-only discreet-popup APIs are not compiled here.
    LIBS += -lavkon -laknnotify -lhwrmvibraclient -lcone -leikcore -lapgrfx -lws32
    LIBS += -lhal -lesock -linsock -lc
    LIBS += -lmediaclientaudiostream -lmediaclientaudioinputstream -lmediaclientaudio
    INCLUDEPATH += $$[QT_INSTALL_PREFIX]/epoc32/include/platform/mw
    INCLUDEPATH += $$[QT_INSTALL_PREFIX]/epoc32/include/platform

    vendorinfo = \
        "%{\"Symbigram\"}" \
        ":\"Symbigram\""
    my_deployment.pkg_prerules = vendorinfo
    DEPLOYMENT += my_deployment
}

OTHER_FILES += README.md VOIP.md credentials.cfg.template
