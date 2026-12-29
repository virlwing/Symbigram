// Symbigram S60 - Symbian HAL backing for the C89 VoIP engine.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
//
// This file implements the HAL for the present engine: secure random, the
// monotonic clock, the fixed arena, IPv4 local-address enumeration and UDP
// over QUdpSocket (sharing the QNetworkSession the rest of the app opens).
// The 20 ms PCM microphone/speaker rings use CMdaAudioInputStream and
// CMdaAudioOutputStream with preallocated frames.  TCP and TLS are still
// explicit HAL_ERR_UNSUPPORTED stubs; no call media loop or C++ bridge drives
// the HAL yet.
// Symbian's SDK also has an unrelated epoc32/include/hal.h; use the engine
// HAL explicitly so the quoted include cannot pick up the SDK header.
#include "../../third_party/tgvoip/hal.h"
#include "crypto.h"

#include <e32std.h>
#include <hal.h>
#include <QtGlobal>
#include <QUdpSocket>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include <QNetworkInterface>
#include <QHostAddress>
#include <mbedtls/platform_time.h>
#include <mbedtls/platform_util.h>
#include "s60capture.h"
#include "voiceinput.h"
#include <mdaaudioinputstream.h>
#include <mdaaudiooutputstream.h>
#include <mda/common/audio.h>
#include <string.h>

namespace
{
struct HalBlock
{
    HalBlock *next;
    hal_size size;
    int free;
};
}

struct hal_arena
{
    HalBlock *head;
    hal_u8 *storage;
    hal_size bytes;
};

struct hal_udp
{
    QUdpSocket *socket;
    int fd;
    hal_u16 port;
};

namespace
{
const int HalAudioMaxFrameBytes = 640;   // 16 kHz, mono, 16-bit, 20 ms
}

// hal_audio is the C handle, but its implementation is the two MDA callbacks
// and the preallocated 20 ms rings.  The rings are allocated only in open;
// the per-frame paths copy to/from them without touching the heap.
struct hal_audio : public MMdaAudioInputStreamCallback,
                   public MMdaAudioOutputStreamCallback
{
    hal_u32 rate;
    hal_u32 frame_samples;
    hal_u32 frame_bytes;
    hal_u32 mic_cap;
    hal_u32 spk_cap;
    hal_s16 *mic_ring;
    hal_s16 *spk_ring;
    hal_u32 mic_head;
    hal_u32 mic_count;
    hal_u32 spk_head;
    hal_u32 spk_count;
    CMdaAudioInputStream *mic;
    CMdaAudioOutputStream *spk;
    hal_u8 mic_storage[HalAudioMaxFrameBytes];
    hal_u8 spk_storage[HalAudioMaxFrameBytes];
    TPtr8 mic_buf;
    TPtr8 spk_buf;
    S60Capture capture;
    hal_u32 mic_wait, partial;
    bool muted, discard_next;
    bool started;
    bool mic_ready;
    bool spk_ready;
    bool spk_failed, mic_failed;
    bool mic_pending;
    bool spk_pending;

    hal_audio()
        : rate(0), frame_samples(0), frame_bytes(0), mic_cap(0), spk_cap(0),
          mic_ring(0), spk_ring(0), mic_head(0), mic_count(0), spk_head(0),
          spk_count(0), mic(0), spk(0), mic_buf(mic_storage, 0, 0),
          spk_buf(spk_storage, 0, 0), mic_wait(0), partial(0),
          muted(false), discard_next(false), started(false), mic_ready(false),
          spk_ready(false), spk_failed(false), mic_failed(false), mic_pending(false), spk_pending(false)
    {
    }

    ~hal_audio()
    {
        delete[] mic_ring;
        delete[] spk_ring;
    }

    void issueMicRead()
    {
        TInt err = KErrNone;
        if (!started || mic == 0 || !mic_ready || mic_pending) return;
        mic_wait = hal_now_ms();
        mic_buf.SetLength(0);
        TRAP(err, mic->ReadL(mic_buf));
        if (err == KErrNone) mic_pending = true;
        else { mic_ready = false; mic_failed = true; }
    }

    static void captured(void *ctx, const TDesC8 &data)
    {
        static_cast<hal_audio *>(ctx)->pushMic(data);
    }

    void pushMic(const TDesC8 &data)
    {
        if (!started || muted) return;
        if (discard_next) { discard_next = false; return; }
        // DevSound on the X6 returns 4096-byte blocks. Retain the tail
        // across callbacks and expose only complete 20 ms PCM frames.
        hal_u32 left = hal_u32(data.Length());
        const TUint8 *src = data.Ptr();
        while (left) {
            if (mic_count == mic_cap) {
                mic_head = (mic_head + 1u) % mic_cap;
                --mic_count;
            }
            const hal_u32 slot = (mic_head + mic_count) % mic_cap;
            hal_u8 *dest = reinterpret_cast<hal_u8 *>(mic_ring + slot * frame_samples);
            const hal_u32 n = qMin(left, frame_bytes - partial);
            memcpy(dest + partial, src, n);
            partial += n;
            src += n;
            left -= n;
            if (partial == frame_bytes) { ++mic_count; partial = 0; }
        }
    }

    void checkInput()
    {
        // EKA2L1 can start MDA capture but never complete ReadL (missing
        // dispatcher 0x54). Only switch on a stalled, successfully opened
        // stream. Permission and device errors are not retried.
        if (!mic || !mic_pending || hal_now_ms() - mic_wait < 650u) return;
        CMdaAudioInputStream *stalled = mic;
        mic = 0;
        mic_ready = mic_pending = false;
        stalled->Stop();
        delete stalled;
        partial = mic_count = mic_head = 0;
        capture.open(TInt(rate), this, captured);
    }

    void pumpSpk()
    {
        TInt err = KErrNone;
        if (!started || spk == 0 || !spk_ready || spk_pending || spk_count == 0)
            return;
        memcpy(spk_storage, spk_ring + spk_head * frame_samples, frame_bytes);
        spk_head = (spk_head + 1u) % spk_cap;
        spk_count--;
        spk_buf.SetLength(TInt(frame_bytes));
        TRAP(err, spk->WriteL(spk_buf));
        if (err == KErrNone) spk_pending = true;
        else { spk_ready = false; spk_failed = true; }
    }

    void MaiscOpenComplete(TInt aError)
    {
        if (aError != KErrNone || mic == 0) { mic_ready = false; mic_failed = true; return; }
        mic_ready = true;
        TRAP_IGNORE(mic->SetGain(mic->MaxGain()));
        issueMicRead();
    }

    void MaiscBufferCopied(TInt aError, const TDesC8 &aBuffer)
    {
        mic_pending = false;
        if (!started || !mic) return;
        if (aError != KErrNone) { mic_failed = true; return; }
        pushMic(aBuffer);
        issueMicRead();
    }

    void MaiscRecordComplete(TInt)
    {
        mic_pending = false;
        mic_ready = false;
        if (started && mic) mic_failed = true;
    }

    void MaoscOpenComplete(TInt aError)
    {
        if (aError != KErrNone || spk == 0) { spk_ready = false; spk_failed = true; return; }
        spk_ready = true;
        TRAP_IGNORE(spk->SetVolume(spk->MaxVolume()));
        pumpSpk();
    }

    void MaoscBufferCopied(TInt aError, const TDesC8 &)
    {
        spk_pending = false;
        if (!started) return;
        if (aError != KErrNone && aError != KErrAbort) { spk_ready = false; spk_failed = true; return; }
        pumpSpk();
    }

    void MaoscPlayComplete(TInt error)
    {
        spk_pending = false;
        if (started && error != KErrNone && error != KErrUnderflow && error != KErrAbort)
            spk_failed = true;
        if (started) pumpSpk();
    }
};

namespace
{
hal_size blockHeader()
{
    return (sizeof(HalBlock) + 7u) & ~hal_size(7u);
}

hal_size arenaOffset()
{
    return (sizeof(hal_arena) + 7u) & ~hal_size(7u);
}
}

extern "C" {

// mbedtls uses a monotonic millisecond clock for DTLS retransmission.
mbedtls_ms_time_t mbedtls_ms_time(void)
{
    return (mbedtls_ms_time_t)hal_now_ms();
}

// Symbian elf2e32 cannot relocate an imported memset symbol from a data
// function pointer (mbedtls' default secure-zeroize trick), so supply the
// alternative implementation.  The volatile pointer keeps the loop from being
// optimised away.
void mbedtls_platform_zeroize(void *buf, size_t len)
{
    volatile unsigned char *p = static_cast<volatile unsigned char *>(buf);
    while (len != 0u) {
        *p++ = 0u;
        len--;
    }
}

int hal_random(void *buf, hal_size len)
{
    if (buf == 0 && len != 0u) return HAL_ERR_INVAL;
    if (len == 0u) return HAL_OK;
    try {
        const QByteArray bytes = Crypto::randomBytes(int(len));
        if (bytes.size() != int(len)) return HAL_ERR_IO;
        memcpy(buf, bytes.constData(), len);
        return HAL_OK;
    } catch (...) {
        return HAL_ERR_IO;
    }
}

hal_u32 hal_now_ms(void)
{
    // System ticks are much coarser than milliseconds. Use nanokernel
    // ticks and the device period for ICE, relay, DTLS and audio deadlines.
    static TInt periodUs = 0;
    if (!periodUs) {
        TInt us = 0;
        periodUs = HAL::Get(HALData::ENanoTickPeriod, us) == KErrNone && us > 0 ? us : 1000;
    }
    const TUint32 ticks = User::NTickCount();
    if (periodUs == 1000) return hal_u32(ticks);
    return hal_u32((quint64(ticks) * quint64(periodUs)) / 1000u);
}

int hal_arena_init(hal_arena **out, void *storage, hal_size bytes)
{
    hal_arena *arena;
    HalBlock *first;
    hal_size off;
    hal_size hdr;
    hal_size available;

    if (out == 0 || storage == 0) return HAL_ERR_INVAL;
    *out = 0;
    off = arenaOffset();
    hdr = blockHeader();
    if (bytes < off + hdr + 8u) return HAL_ERR_NOMEM;

    arena = static_cast<hal_arena *>(storage);
    arena->storage = static_cast<hal_u8 *>(storage);
    arena->bytes = bytes;
    available = (bytes - off) & ~hal_size(7u);
    first = reinterpret_cast<HalBlock *>(arena->storage + off);
    first->next = 0;
    first->size = available;
    first->free = 1;
    arena->head = first;
    *out = arena;
    return HAL_OK;
}

void *hal_arena_alloc(hal_arena *arena, hal_size bytes, hal_size alignment)
{
    HalBlock *b;
    HalBlock *nb;
    hal_size hdr;
    hal_size rounded;
    hal_size total;

    if (arena == 0 || bytes == 0u) return 0;
    if (alignment == 0u || (alignment & (alignment - 1u)) != 0u || alignment > 8u)
        return 0;
    if (bytes > hal_size(-1) - 7u) return 0;
    rounded = (bytes + 7u) & ~hal_size(7u);
    hdr = blockHeader();
    if (rounded > hal_size(-1) - hdr) return 0;
    total = hdr + rounded;

    for (b = arena->head; b != 0; b = b->next) {
        if (b->free && b->size >= total) {
            if (b->size - total >= hdr + 8u) {
                nb = reinterpret_cast<HalBlock *>(reinterpret_cast<hal_u8 *>(b) + total);
                nb->next = b->next;
                nb->size = b->size - total;
                nb->free = 1;
                b->next = nb;
                b->size = total;
            }
            b->free = 0;
            return reinterpret_cast<hal_u8 *>(b) + hdr;
        }
    }
    return 0;
}

void hal_arena_free(hal_arena *arena, void *ptr)
{
    HalBlock *b;
    HalBlock *prev;
    HalBlock *cur;

    if (arena == 0 || ptr == 0) return;
    b = reinterpret_cast<HalBlock *>(reinterpret_cast<hal_u8 *>(ptr) - blockHeader());

    prev = 0;
    cur = arena->head;
    while (cur != 0 && cur != b) {
        prev = cur;
        cur = cur->next;
    }
    if (cur == 0) return;

    b->free = 1;
    while (b->next != 0 && b->next->free) {
        b->size += b->next->size;
        b->next = b->next->next;
    }
    if (prev != 0 && prev->free) {
        prev->size += b->size;
        prev->next = b->next;
    }
}

void hal_arena_reset(hal_arena *arena)
{
    hal_size off;
    hal_size available;
    HalBlock *first;

    if (arena == 0) return;
    off = arenaOffset();
    available = (arena->bytes - off) & ~hal_size(7u);
    first = reinterpret_cast<HalBlock *>(arena->storage + off);
    first->next = 0;
    first->size = available;
    first->free = 1;
    arena->head = first;
}

int hal_local_addrs(hal_addr *out, hal_size capacity, hal_size *count)
{
    QList<QHostAddress> addresses;
    hal_size n = 0u;
    int i;

    if (count == 0 || (out == 0 && capacity != 0u)) return HAL_ERR_INVAL;
    *count = 0u;
    addresses = QNetworkInterface::allAddresses();
    for (i = 0; i < addresses.size(); ++i) {
        const QHostAddress a = addresses.at(i);
        quint32 v;
        int j;
        int duplicate = 0;

        if (a.protocol() != QAbstractSocket::IPv4Protocol) continue;
        v = a.toIPv4Address();
        if ((v >> 24) == 127u) continue;   // skip loopback
        if (v == 0u || v == 0xffffffffu) continue;
        for (j = 0; j < int(n); ++j) {
            if (out[j].ip[0] == hal_u8(v >> 24) && out[j].ip[1] == hal_u8(v >> 16)
                && out[j].ip[2] == hal_u8(v >> 8) && out[j].ip[3] == hal_u8(v)) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate) continue;
        if (n < capacity) {
            memset(&out[n], 0, sizeof(out[n]));
            out[n].family = HAL_ADDR_IPV4;
            out[n].port = 0u;
            out[n].ip[0] = hal_u8(v >> 24);
            out[n].ip[1] = hal_u8(v >> 16);
            out[n].ip[2] = hal_u8(v >> 8);
            out[n].ip[3] = hal_u8(v);
        }
        n++;
    }
    *count = n;
    return HAL_OK;
}

int hal_udp_open(hal_udp **out, hal_u16 local_port)
{
    QUdpSocket *socket;
    hal_udp *handle;

    if (out == 0) return HAL_ERR_INVAL;
    *out = 0;
    handle = new hal_udp;
    handle->fd = -1;
    socket = new QUdpSocket;
    if (socket->bind(QHostAddress::Any, local_port) && socket->localPort()) {
        handle->socket = socket;
        handle->port = socket->localPort();
    } else {
        // EKA2L1 may reject Qt's nonblocking option. Open C can still
        // bind UDP and poll a single-reader socket using zero-time select.
        delete socket;
        handle->socket = 0;
        sockaddr_in local;
        memset(&local, 0, sizeof(local));
        local.sin_family = AF_INET;
        local.sin_port = htons(local_port);
        socklen_t size = sizeof(local);
        const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0 || fd >= FD_SETSIZE ||
            ::bind(fd, reinterpret_cast<sockaddr *>(&local), size) != 0 ||
            ::getsockname(fd, reinterpret_cast<sockaddr *>(&local), &size) != 0 ||
            !local.sin_port) {
            if (fd >= 0) ::close(fd);
            delete handle;
            return HAL_ERR_IO;
        }
        handle->fd = fd;
        handle->port = ntohs(local.sin_port);
    }
    *out = handle;
    return HAL_OK;
}

void hal_udp_close(hal_udp *sock)
{
    if (sock == 0) return;
    if (sock->fd >= 0) ::close(sock->fd);
    if (sock->socket != 0) {
        sock->socket->close();
        delete sock->socket;
    }
    delete sock;
}

int hal_udp_local_port(const hal_udp *sock, hal_u16 *port)
{
    if (sock == 0 || port == 0) return HAL_ERR_INVAL;
    *port = sock->port;
    return HAL_OK;
}

int hal_udp_send(hal_udp *sock, const hal_addr *dst, const void *data, hal_size len)
{
    QHostAddress address;
    quint32 v;
    qint64 written;

    if (sock == 0 || dst == 0
        || (data == 0 && len != 0u))
        return HAL_ERR_INVAL;
    if (dst->family != HAL_ADDR_IPV4) return HAL_ERR_UNSUPPORTED;
    v = (quint32(dst->ip[0]) << 24) | (quint32(dst->ip[1]) << 16)
      | (quint32(dst->ip[2]) << 8) | quint32(dst->ip[3]);
    if (sock->fd >= 0) {
        sockaddr_in to;
        memset(&to, 0, sizeof(to));
        to.sin_family = AF_INET;
        to.sin_port = htons(dst->port);
        to.sin_addr.s_addr = htonl(v);
        const int n = ::sendto(sock->fd, data, len, 0,
                               reinterpret_cast<sockaddr *>(&to), sizeof(to));
        return n >= 0 && hal_size(n) == len ? HAL_OK : HAL_ERR_IO;
    }
    address.setAddress(v);
    written = sock->socket->writeDatagram(static_cast<const char *>(data),
                                          qint64(len), address, dst->port);
    if (written < 0 || written != qint64(len)) return HAL_ERR_IO;
    return HAL_OK;
}

int hal_udp_recv(hal_udp *sock, hal_addr *src, void *buf, hal_size cap,
                 hal_size *len)
{
    QHostAddress from;
    quint16 from_port = 0;
    qint64 got;

    if (sock == 0 || src == 0 || buf == 0 || len == 0)
        return HAL_ERR_INVAL;
    *len = 0u;
    if (sock->fd >= 0) {
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(sock->fd, &readable);
        timeval timeout = {0, 0};
        const int ready = ::select(sock->fd + 1, &readable, 0, 0, &timeout);
        if (ready < 0) return errno == EINTR ? HAL_ERR_AGAIN : HAL_ERR_IO;
        if (!ready || !FD_ISSET(sock->fd, &readable)) return HAL_ERR_AGAIN;
        sockaddr_in peer;
        socklen_t size = sizeof(peer);
        const int n = ::recvfrom(sock->fd, buf, cap, 0,
                                 reinterpret_cast<sockaddr *>(&peer), &size);
        if (n < 0) return errno == EINTR || errno == EAGAIN ? HAL_ERR_AGAIN : HAL_ERR_IO;
        memset(src, 0, sizeof(*src));
        src->family = HAL_ADDR_IPV4;
        src->port = ntohs(peer.sin_port);
        memcpy(src->ip, &peer.sin_addr.s_addr, 4);
        *len = hal_size(n);
        return HAL_OK;
    }
    if (!sock->socket->hasPendingDatagrams()) return HAL_ERR_AGAIN;
    got = sock->socket->readDatagram(static_cast<char *>(buf), qint64(cap),
                                     &from, &from_port);
    if (got < 0) {
        return sock->socket->state() == QAbstractSocket::UnconnectedState
            ? HAL_ERR_AGAIN : HAL_ERR_IO;
    }
    memset(src, 0, sizeof(*src));
    src->port = hal_u16(from_port);
    if (from.protocol() == QAbstractSocket::IPv4Protocol) {
        quint32 v = from.toIPv4Address();
        src->family = HAL_ADDR_IPV4;
        src->ip[0] = hal_u8(v >> 24);
        src->ip[1] = hal_u8(v >> 16);
        src->ip[2] = hal_u8(v >> 8);
        src->ip[3] = hal_u8(v);
    } else {
        Q_IPV6ADDR v6 = from.toIPv6Address();
        src->family = HAL_ADDR_IPV6;
        memcpy(src->ip, v6.c, 16u);
    }
    *len = hal_size(got);
    return HAL_OK;
}

int hal_tcp_open(hal_tcp **out, const char *host, hal_u16 port)
{
    Q_UNUSED(host); Q_UNUSED(port);
    if (out != 0) *out = 0;
    return HAL_ERR_UNSUPPORTED;
}
int hal_tcp_step(hal_tcp *sock) { Q_UNUSED(sock); return HAL_ERR_UNSUPPORTED; }
int hal_tcp_send(hal_tcp *sock, const void *data, hal_size len, hal_size *sent)
{
    Q_UNUSED(sock); Q_UNUSED(data); Q_UNUSED(len);
    if (sent != 0) *sent = 0u;
    return HAL_ERR_UNSUPPORTED;
}
int hal_tcp_recv(hal_tcp *sock, void *buf, hal_size cap, hal_size *got)
{
    Q_UNUSED(sock); Q_UNUSED(buf); Q_UNUSED(cap);
    if (got != 0) *got = 0u;
    return HAL_ERR_UNSUPPORTED;
}
void hal_tcp_close(hal_tcp *sock) { Q_UNUSED(sock); }

int hal_tls_open(hal_tls **out, const hal_tls_config *cfg)
{
    Q_UNUSED(cfg);
    if (out != 0) *out = 0;
    return HAL_ERR_UNSUPPORTED;
}
int hal_tls_step(hal_tls *tls) { Q_UNUSED(tls); return HAL_ERR_UNSUPPORTED; }
int hal_tls_send(hal_tls *tls, const void *data, hal_size len, hal_size *sent)
{
    Q_UNUSED(tls); Q_UNUSED(data); Q_UNUSED(len);
    if (sent != 0) *sent = 0u;
    return HAL_ERR_UNSUPPORTED;
}
int hal_tls_recv(hal_tls *tls, void *buf, hal_size cap, hal_size *got)
{
    Q_UNUSED(tls); Q_UNUSED(buf); Q_UNUSED(cap);
    if (got != 0) *got = 0u;
    return HAL_ERR_UNSUPPORTED;
}
void hal_tls_close(hal_tls *tls) { Q_UNUSED(tls); }

int hal_audio_open(hal_audio **out, const hal_audio_config *cfg)
{
    hal_audio *audio;

    if (out == 0) return HAL_ERR_INVAL;
    *out = 0;
    if (cfg == 0) return HAL_ERR_INVAL;
    if (cfg->sample_rate != HAL_AUDIO_RATE_8000 && cfg->sample_rate != HAL_AUDIO_RATE_16000)
        return HAL_ERR_INVAL;
    if (cfg->frame_ms != HAL_AUDIO_FRAME_MS)
        return HAL_ERR_INVAL;
    if (cfg->mic_ring_frames < 2u || cfg->mic_ring_frames > 32u
        || cfg->spk_ring_frames < 2u || cfg->spk_ring_frames > 32u)
        return HAL_ERR_INVAL;

    try {
        audio = new hal_audio;
        audio->rate = cfg->sample_rate;
        audio->frame_samples = cfg->sample_rate / 1000u * 20u;
        audio->frame_bytes = audio->frame_samples * 2u;
        if (audio->frame_bytes > hal_u32(HalAudioMaxFrameBytes)) {
            delete audio;
            return HAL_ERR_INVAL;
        }
        audio->mic_cap = cfg->mic_ring_frames;
        audio->spk_cap = cfg->spk_ring_frames;
        audio->mic_ring = new hal_s16[hal_size(audio->mic_cap * audio->frame_samples)];
        audio->spk_ring = new hal_s16[hal_size(audio->spk_cap * audio->frame_samples)];
        audio->mic_buf.Set(audio->mic_storage, 0, TInt(audio->frame_bytes));
        audio->spk_buf.Set(audio->spk_storage, 0, TInt(audio->frame_bytes));
    } catch (...) {
        return HAL_ERR_NOMEM;
    }
    *out = audio;
    return HAL_OK;
}

int hal_audio_start(hal_audio *audio)
{
    TMdaAudioDataSettings mic_settings;
    TMdaAudioDataSettings spk_settings;
    TInt err = KErrNone;

    if (audio == 0 || audio->mic_ring == 0 || audio->spk_ring == 0)
        return HAL_ERR_INVAL;
    if (audio->started) return HAL_OK;

    audio->mic_failed = audio->spk_failed = false;
    audio->started = true;
    audio->mic_ready = false;
    audio->spk_ready = false;
    audio->mic_pending = false;
    audio->spk_pending = false;

    TRAP(err, audio->mic = CMdaAudioInputStream::NewL(*audio));
    if (err != KErrNone || audio->mic == 0) {
        audio->started = false;
        audio->mic = 0;
        return HAL_ERR_IO;
    }
    TRAP(err, audio->spk = CMdaAudioOutputStream::NewL(*audio));
    if (err != KErrNone || audio->spk == 0) {
        delete audio->mic;
        audio->mic = 0;
        audio->spk = 0;
        audio->started = false;
        return HAL_ERR_IO;
    }

    mic_settings.Query();
    mic_settings.iChannels = TMdaAudioDataSettings::EChannelsMono;
    mic_settings.iSampleRate = (audio->rate == HAL_AUDIO_RATE_8000)
        ? TMdaAudioDataSettings::ESampleRate8000Hz
        : TMdaAudioDataSettings::ESampleRate16000Hz;
    spk_settings.Query();
    spk_settings.iChannels = TMdaAudioDataSettings::EChannelsMono;
    spk_settings.iSampleRate = mic_settings.iSampleRate;

    TRAP(err, audio->mic->Open(&mic_settings));
    if (err != KErrNone) {
        delete audio->mic;
        delete audio->spk;
        audio->mic = 0;
        audio->spk = 0;
        audio->started = false;
        return HAL_ERR_IO;
    }
    TRAP(err, audio->spk->Open(&spk_settings));
    if (err != KErrNone) {
        delete audio->mic;
        delete audio->spk;
        audio->mic = 0;
        audio->spk = 0;
        audio->started = false;
        return HAL_ERR_IO;
    }
    return HAL_OK;
}

void hal_audio_stop(hal_audio *audio)
{
    if (audio == 0) return;
    audio->started = false;
    audio->capture.close();
    audio->partial = 0;
    if (audio->mic != 0) {
        audio->mic->Stop();
        delete audio->mic;
        audio->mic = 0;
    }
    if (audio->spk != 0) {
        audio->spk->Stop();
        delete audio->spk;
        audio->spk = 0;
    }
    audio->mic_ready = false;
    audio->spk_ready = false;
    audio->mic_pending = false;
    audio->spk_pending = false;
    audio->mic_count = 0;
    audio->spk_count = 0;
    audio->mic_head = 0;
    audio->spk_head = 0;
}

void hal_audio_close(hal_audio *audio)
{
    if (audio == 0) return;
    hal_audio_stop(audio);
    delete audio;
}

void s60_mic_mute(hal_audio *audio, bool muted)
{
    if (!audio || audio->muted == muted) return;
    audio->muted = muted;
    audio->partial = audio->mic_count = audio->mic_head = 0;
    audio->discard_next = !muted; // the current device block may span unmute
}

int hal_audio_mic_read(hal_audio *audio, hal_s16 *frame)
{
    if (audio == 0 || audio->mic_ring == 0 || frame == 0) return HAL_ERR_INVAL;
    if (!audio->started || audio->muted) return HAL_ERR_AGAIN;
    audio->checkInput();
    if (audio->mic_failed || (!audio->mic && !audio->capture.active())) return HAL_ERR_IO;
    if (!audio->mic_count) return HAL_ERR_AGAIN;
    memcpy(frame, audio->mic_ring + audio->mic_head * audio->frame_samples,
           audio->frame_bytes);
    audio->mic_head = (audio->mic_head + 1u) % audio->mic_cap;
    audio->mic_count--;
    return HAL_OK;
}

int hal_audio_spk_write(hal_audio *audio, const hal_s16 *frame)
{
    hal_u32 slot;

    if (audio == 0 || audio->spk_ring == 0 || frame == 0) return HAL_ERR_INVAL;
    if (audio->spk_failed) return HAL_ERR_IO;
    if (!audio->started || audio->spk_count >= audio->spk_cap) return HAL_ERR_AGAIN;
    slot = (audio->spk_head + audio->spk_count) % audio->spk_cap;
    memcpy(audio->spk_ring + slot * audio->frame_samples, frame,
           audio->frame_bytes);
    audio->spk_count++;
    audio->pumpSpk();
    return HAL_OK;
}

} // extern "C"
