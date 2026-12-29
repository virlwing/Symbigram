// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#include "callproxy.h"
#include <QSettings>
#include <QHostAddress>
#include <string.h>
#include "../symbian/s60tcp.h"

CallProxySettings CallProxySettings::load()
{
    QSettings s(QLatin1String("Symbigram"), QLatin1String("Symbigram"));
    s.beginGroup(QLatin1String("callProxy"));
    CallProxySettings c;
    c.enabled = s.value(QLatin1String("enabled"), false).toBool();
    c.host = s.value(QLatin1String("host")).toString();
    c.port = s.value(QLatin1String("port"), QLatin1String("1080")).toString();
    c.user = s.value(QLatin1String("user")).toString();
    c.password = s.value(QLatin1String("password")).toString();
    return c;
}

bool CallProxySettings::save() const
{
    QSettings s(QLatin1String("Symbigram"), QLatin1String("Symbigram"));
    s.beginGroup(QLatin1String("callProxy"));
    s.setValue(QLatin1String("enabled"), enabled);
    s.setValue(QLatin1String("host"), host);
    s.setValue(QLatin1String("port"), port);
    s.setValue(QLatin1String("user"), user);
    s.setValue(QLatin1String("password"), password);
    s.sync();
    return s.status() == QSettings::NoError;
}

CallProxy::CallProxy(QObject *parent)
    : QObject(parent), tcp(0), state(Idle), started(0)
{
    memset(&relay, 0, sizeof(relay));
}

CallProxy::~CallProxy() { delete tcp; }

void CallProxy::open(const CallProxySettings &config)
{
    if (state != Idle) return;
    const int port = config.port.toInt();
    user = config.user.toUtf8();
    password = config.password.toUtf8();
    if (config.host.isEmpty() || port <= 0 || port > 65535 || user.size() > 255 ||
        password.size() > 255 || user.isEmpty() != password.isEmpty()) {
        fail(tr("Invalid call proxy settings."));
        return;
    }
    state = Connecting;
    started = hal_now_ms();
    tcp = new S60Stream<CallProxy>(*this);
    tcp->open(config.host, quint16(port));
}

void CallProxy::poll()
{
    if (state != Idle && state != Ready && state != Failed && hal_now_ms() - started >= 12000u)
        fail(tr("Call proxy timed out."));
}

void CallProxy::fail(const QString &why)
{
    if (state == Failed) return;
    failure = why;
    state = Failed;
    if (tcp) tcp->abort();
}

void CallProxy::onDisconnected() { fail(tr("Call proxy disconnected.")); }

void CallProxy::onConnected()
{
    state = Method;
    // Offer exactly the configured authentication method.
    tcp->write(QByteArray("\x05\x01", 2) + char(user.isEmpty() ? 0 : 2));
}

void CallProxy::associate()
{
    // RFC 1928 section 6. The external UDP endpoint is unknown behind NAT.
    state = Associate;
    tcp->write(QByteArray("\x05\x03\x00\x01", 4) + QByteArray(6, char(0)));
}

void CallProxy::onReadyRead()
{
    input += tcp->readAll();
    const QString invalid = tr("Invalid SOCKS5 reply.");
    if (state == Ready || input.size() > 512) { fail(invalid); return; }
    if (state == Method && input.size() >= 2) {
        if (uchar(input.at(0)) != 5 || uchar(input.at(1)) != (user.isEmpty() ? 0 : 2)) {
            fail(tr("SOCKS5 authentication method refused."));
            return;
        }
        input.remove(0, 2);
        if (user.isEmpty()) associate();
        else {
            state = Auth;
            tcp->write(QByteArray(1, char(1)) + char(user.size()) + user +
                       char(password.size()) + password);
            user.clear();
            password.clear();
        }
    }
    if (state == Auth && input.size() >= 2) {
        if (uchar(input.at(0)) != 1 || input.at(1) != 0) {
            fail(tr("Call proxy login failed."));
            return;
        }
        input.remove(0, 2);
        associate();
    }
    if (state != Associate || input.size() < 4) return;
    if (uchar(input.at(0)) != 5 || input.at(2) != 0) { fail(invalid); return; }
    if (input.at(1) != 0) { fail(tr("SOCKS5 UDP refused (%1).").arg(int(uchar(input.at(1))))); return; }
    if (input.at(3) != 1) { fail(tr("Call proxy needs an IPv4 UDP relay.")); return; }
    if (input.size() < 10) return;
    if (input.size() != 10) { fail(invalid); return; }
    relay.family = HAL_ADDR_IPV4;
    relay.port = (uchar(input.at(8)) << 8) | uchar(input.at(9));
    memcpy(relay.ip, input.constData() + 4, 4);
    if (!(relay.ip[0] | relay.ip[1] | relay.ip[2] | relay.ip[3])) {
        const quint32 ip = tcp->peerIPv4();
        for (int i = 0; i < 4; ++i) relay.ip[i] = hal_u8(ip >> (24 - 8*i));
    }
    if (!relay.port || !relay.ip[0] || relay.ip[0] >= 224) { fail(invalid); return; }
    state = Ready;
    input.clear();
}

int CallProxy::sendPacket(hal_udp *socket, const hal_addr *to, const void *data, hal_size len)
{
    if (!ready()) return HAL_ERR_CLOSED;
    if (!to || to->family != HAL_ADDR_IPV4 || !to->port || !data || len > sizeof(wire)-10u)
        return HAL_ERR_INVAL;
    wire[0] = wire[1] = wire[2] = 0;
    wire[3] = 1;
    memcpy(wire+4, to->ip, 4);
    wire[8] = hal_u8(to->port >> 8);
    wire[9] = hal_u8(to->port);
    memcpy(wire+10, data, len);
    return hal_udp_send(socket, &relay, wire, len+10u);
}

int CallProxy::receivePacket(hal_udp *socket, hal_addr *from, void *data, hal_size cap, hal_size *len)
{
    if (!ready()) return HAL_ERR_CLOSED;
    *len = 0;
    // Bound the work per tick even if the socket gets unrelated traffic.
    for (int i = 0; i < 8; ++i) {
        hal_addr src;
        hal_size n = 0;
        const int rc = hal_udp_recv(socket, &src, wire, sizeof(wire), &n);
        if (rc != HAL_OK) return rc;
        if (src.family != relay.family || src.port != relay.port || memcmp(src.ip, relay.ip, 4) ||
            n <= 10u || n > sizeof(wire) || n-10u > cap ||
            wire[0] || wire[1] || wire[2] || wire[3] != 1) continue;
        memset(from, 0, sizeof(*from));
        from->family = HAL_ADDR_IPV4;
        memcpy(from->ip, wire+4, 4);
        from->port = (wire[8] << 8) | wire[9];
        if (!from->port) continue;
        *len = n-10u;
        memcpy(data, wire+10, *len);
        return HAL_OK;
    }
    return HAL_ERR_AGAIN;
}
