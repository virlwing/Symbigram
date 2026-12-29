// Symbigram S60 - one SOCKS5 UDP association per voice call.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#ifndef CALLPROXY_H
#define CALLPROXY_H
#include <QObject>
#include <QByteArray>
#include <QString>
#include "../../third_party/tgvoip/hal.h" // The Symbian SDK also provides hal.h.

template<class Client> class S60Stream;

struct CallProxySettings {
    bool enabled, credentialsValid;
    QString host, port, user, password;
    CallProxySettings() : enabled(false), credentialsValid(true) {}
    static CallProxySettings load();
    bool save() const;
};

// The TCP control channel stays open for the entire UDP association.
// Only unfragmented IPv4 datagrams are supported by the S60 media engine.
class CallProxy : public QObject
{
public:
    explicit CallProxy(QObject *parent = 0);
    ~CallProxy();
    void open(const CallProxySettings &config);
    void poll();
    bool ready() const { return state == Ready; }
    QString error() const { return failure; }
    int sendPacket(hal_udp *socket, const hal_addr *to, const void *data, hal_size len);
    int receivePacket(hal_udp *socket, hal_addr *from, void *data, hal_size cap, hal_size *len);
private:
    friend class S60Stream<CallProxy>;
    enum State { Idle, Connecting, Method, Challenge, Auth, Associate, Ready, Failed };
    void onConnected();
    void onReadyRead();
    void onDisconnected();
    void fail(const QString &why);
    void associate();
    S60Stream<CallProxy> *tcp;
    State state;
    hal_u32 started;
    QString failure;
    QByteArray input, user, password, pairing;
    int method;
    hal_addr relay;
    hal_u8 wire[2200];
};
#endif
