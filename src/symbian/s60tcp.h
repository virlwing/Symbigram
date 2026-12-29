// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#ifndef S60TCP_H
#define S60TCP_H

#include <e32base.h>
#include <es_sock.h>
#include <in_sock.h>

// Each direction needs its own active request and persistent descriptor.
// No Open C select(), helper thread or blocking wait on the UI thread.
template<class Client> class S60Stream : public CActive
{
    class Writer : public CActive {
    public:
        explicit Writer(S60Stream &owner) : CActive(EPriorityStandard), tcp(owner), view(0,0) {
            CActiveScheduler::Add(this);
        }
        void enqueue(const QByteArray &bytes) {
            pending.append(bytes);
            pump();
        }
        void reset() {
            Cancel();
            sending.clear();
            pending.clear();
        }
    private:
        void pump() {
            if (IsActive() || pending.isEmpty()) return;
            sending = pending;
            pending.clear();
            view.Set(reinterpret_cast<const TUint8 *>(sending.constData()), sending.size());
            tcp.socket.Write(view, iStatus);
            SetActive();
        }
        void RunL() {
            sending.clear();
            if (iStatus.Int()) tcp.error(iStatus.Int());
            else pump();
        }
        void DoCancel() { tcp.socket.CancelWrite(); }
        S60Stream &tcp;
        QByteArray sending, pending;
        TPtrC8 view;
    };

public:
    explicit S60Stream(Client &t)
        : CActive(EPriorityStandard), transport(t), writer(*this), connected(false), resolving(false) {
        CActiveScheduler::Add(this);
    }
    ~S60Stream() { abort(); }
    void open(const QString &host, quint16 port) {
        TInt rc = server.Connect();
        if (!rc) rc = socket.Open(server, KAfInet, KSockStream, KProtocolInetTcp);
        if (rc) { error(rc); return; }
        const quint32 ip = QHostAddress(host).toIPv4Address();
        address = TInetAddr(ip, port);
        if (!ip) {
            if (host.isEmpty() || host.size() > name.MaxLength()) { error(KErrArgument); return; }
            rc = resolver.Open(server, KAfInet, KProtocolInetUdp);
            if (rc) { error(rc); return; }
            name.Copy(TPtrC(reinterpret_cast<const TUint16 *>(host.utf16()), host.size()));
            resolving = true;
            resolver.GetByName(name, entry, iStatus);
            SetActive();
            return;
        }
        socket.Connect(address, iStatus);
        SetActive();
    }
    void abort() {
        writer.reset();
        Cancel();
        if (resolving) resolver.Close();
        resolving = false;
        socket.Close();
        server.Close();
        connected = false;
        received.clear();
    }
    quint32 peerIPv4() const { return address.Address(); }
    bool isConnected() const { return connected; }
    void write(const QByteArray &bytes) { writer.enqueue(bytes); }
    QByteArray readAll() {
        QByteArray bytes = received;
        received.clear();
        return bytes;
    }
private:
    void error(TInt rc) { transport.fail(QObject::tr("TCP connection failed (%1).").arg(rc)); }
    void DoCancel() {
        if (resolving) resolver.Cancel();
        else if (connected) socket.CancelRecv();
        else socket.CancelConnect();
    }
    void RunL() {
        if (iStatus.Int()) { error(iStatus.Int()); return; }
        if (resolving) {
            resolving = false;
            resolver.Close();
            const TUint32 ip = TInetAddr::Cast(entry().iAddr).Address();
            if (!ip) { error(KErrNotFound); return; }
            address.SetAddress(ip);
            socket.Connect(address, iStatus);
            SetActive();
            return;
        }
        if (!connected) {
            connected = true;
            transport.onConnected();
        } else {
            if (!buffer.Length()) { transport.onDisconnected(); return; }
            received.append(reinterpret_cast<const char *>(buffer.Ptr()), buffer.Length());
            transport.onReadyRead();
        }
        // The callback may have closed this socket or started a new connection.
        if (!connected || IsActive()) return;
        buffer.Zero();
        socket.RecvOneOrMore(buffer, 0, iStatus, length);
        SetActive();
    }
    Client &transport;
    RSocketServ server;
    RSocket socket;
    Writer writer;
    bool connected;
    bool resolving;
    RHostResolver resolver;
    TNameEntry entry;
    TBuf<253> name;
    TInetAddr address;
    TBuf8<8192> buffer;
    TSockXfrLength length;
    QByteArray received;
};
#endif
