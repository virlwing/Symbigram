// Standalone S60 loopback smoke test. Build in place of main_s60.cpp.
#include "callproxy.h"
#include <QApplication>
#include <QTime>
#include <QFile>
#include <e32std.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <string.h>
static void note(QString msg) {
    QFile f(QLatin1String("C:/sgptest.txt"));
    if(f.open(QIODevice::WriteOnly|QIODevice::Append)){f.write(msg.toLatin1());f.write("\n");f.close();}
}
static bool readable(int fd) {
    fd_set r;
    FD_ZERO(&r); FD_SET(fd,&r);
    timeval t = {0,0};
    return ::select(fd+1,&r,0,0,&t)==1 && FD_ISSET(fd,&r);
}
#define CHECK(x) if (!(x)) {note(QString::fromLatin1("failed line %1").arg(__LINE__));return 1;}
int main(int argc,char **argv) {
    QApplication app(argc,argv);
    note(QLatin1String("begin"));
    int listener=::socket(AF_INET,SOCK_STREAM,0);
    sockaddr_in s;
    memset(&s,0,sizeof(s));
    s.sin_family=AF_INET;
    s.sin_addr.s_addr=htonl(0x7f000001u);
    CHECK(listener>=0 && !::bind(listener,(sockaddr*)&s,sizeof(s)) && !::listen(listener,1));
    socklen_t size=sizeof(s);
    CHECK(!::getsockname(listener,(sockaddr*)&s,&size));
    hal_udp *client=0,*mock=0;
    hal_u16 port=0;
    CHECK(!hal_udp_open(&client,0) && !hal_udp_open(&mock,0) && !hal_udp_local_port(mock,&port));
    CallProxySettings c;
    c.enabled=true;
    c.host=QLatin1String("127.0.0.1");
    c.port=QString::number(ntohs(s.sin_port));
    c.user=QLatin1String("x"); c.password=QLatin1String("y");
    CallProxy proxy;
    proxy.open(c);
    hal_addr to;
    memset(&to,0,sizeof(to));
    to.family=HAL_ADDR_IPV4;to.ip[0]=192;to.ip[2]=2;to.ip[3]=1;to.port=443;
    CHECK(proxy.sendPacket(client,&to,"test",4)==HAL_ERR_CLOSED);
    QByteArray input;
    QTime timer; timer.start();
    int state=0,fd=-1;
    note(QLatin1String("listening"));
    while(timer.elapsed()<10000) {
        app.processEvents();
        proxy.poll();
        if(!proxy.error().isEmpty()) break;
        if(fd<0 && readable(listener)) {
            fd=::accept(listener,0,0);
            CHECK(fd>=0);
            note(QLatin1String("accepted"));
        }
        char buf[128];
        if(fd>=0 && state<3 && readable(fd)) {
            int n=::recv(fd,buf,sizeof(buf),0);
            CHECK(n>0);
            input.append(buf,n);
            const char *requests[]={"050102","0101780179","05030001000000000000"};
            const char *replies[]={"0502","0100","0500000100000000"};
            QByteArray expected=QByteArray::fromHex(requests[state]);
            if(input.size()>=expected.size()) {
                CHECK(input==expected);
                input.clear();
                QByteArray reply=QByteArray::fromHex(replies[state]);
                if(state==2) reply+=QByteArray(1,char(port>>8))+char(port);
                CHECK(::send(fd,reply.constData(),reply.size(),0)==reply.size());
                ++state;
            }
        }
        if(state==3 && proxy.ready()) {
            note(QLatin1String("auth + associate ok"));
            CHECK(proxy.sendPacket(client,&to,"test",4)==HAL_OK);
            state=4;
        }
        hal_addr from;
        hal_size n=0;
        if(state==4 && !hal_udp_recv(mock,&from,buf,sizeof(buf),&n)) {
            CHECK(QByteArray(buf,n).toHex()=="00000001c000020101bb74657374");
            buf[2]=1;buf[10]='F';
            CHECK(!hal_udp_send(mock,&from,buf,n));
            buf[2]=0;buf[10]='t';
            CHECK(!hal_udp_send(mock,&from,buf,n));
            state=5;
        }
        if(state==5 && !proxy.receivePacket(client,&from,buf,sizeof(buf),&n)) {
            CHECK(n==4 && !memcmp(buf,"test",4) && !memcmp(from.ip,to.ip,4) && from.port==443);
            note(QLatin1String("UDP round trip ok"));
            ::close(fd);fd=-1; state=6;
        }
        User::After(5000);
    }
    note(QString::fromLatin1("state %1 %2").arg(state).arg(proxy.error()));
    CHECK(state==6 && !proxy.error().isEmpty() && proxy.sendPacket(client,&to,"test",4)==HAL_ERR_CLOSED);
    hal_udp_close(client);hal_udp_close(mock);::close(listener);
    note(QLatin1String("PASS"));
    return 0;
}
