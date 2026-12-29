// SPDX-License-Identifier: GPL-3.0-or-later
// Offline steady-state benchmark. Built only by profile_x6.py.
#include "call_media.h"
#include <QApplication>
#include <QFile>
#include <QTextStream>
#include <e32std.h>
#include <string.h>

static unsigned counter()
{
    unsigned value;
    asm volatile("mov %0, r9" : "=r"(value) :: "memory");
    return value;
}

static int heapBytes()
{
    TInt bytes = 0;
    User::AllocSize(bytes);
    return bytes;
}

struct Work {
    hal_u32 now, random, phase;
    hal_u8 wire[1500];
    hal_size length;
    hal_s16 mic[320];
    unsigned heard, sent;

    // Vary pitch, amplitude and noise. No device input or stored speech.
    void signal(hal_s16 *pcm, unsigned count, unsigned frame, bool noisy)
    {
        for (unsigned i = 0; i < count; ++i) {
            random = 1664525u * random + 1013904223u;
            phase += 390u + ((frame / 6u) % 8u) * 70u;
            int x = int(phase & 65535u);
            int tone = (x > 32767 ? 65535 - x : x) - 16384;
            int noise = int(random >> 16) - 32768;
            pcm[i] = hal_s16(noisy ? noise / 2 : tone * int(2 + frame % 7) / 10 + noise / 24);
        }
    }

    static int read(void *ctx, hal_s16 *pcm) {
        memcpy(pcm, static_cast<Work *>(ctx)->mic, 640);
        return HAL_OK;
    }
    static int write(void *ctx, const hal_s16 *pcm) {
        for (int i = 0; i < 320; ++i)
            if (pcm[i] > 8 || pcm[i] < -8) { ++static_cast<Work *>(ctx)->heard; break; }
        return HAL_OK;
    }
    static int send(void *ctx, const hal_addr *, const void *, hal_size length) {
        if (length) ++static_cast<Work *>(ctx)->sent;
        return HAL_OK;
    }
    static int receive(void *ctx, hal_addr *from, void *buf, hal_size capacity, hal_size *n) {
        Work *w = static_cast<Work *>(ctx);
        if (!w->length) return HAL_ERR_AGAIN;
        if (capacity < w->length) return HAL_ERR_NOMEM;
        memset(from, 0, sizeof(*from));
        memcpy(buf, w->wire, w->length);
        *n = w->length;
        w->length = 0;
        return HAL_OK;
    }
    static hal_u32 clock(void *ctx) { return static_cast<Work *>(ctx)->now; }
};

#define CHECK_OK(x) do { if ((x) != HAL_OK) return __LINE__; } while (0)
static int run(QTextStream &log, unsigned duration, bool stress)
{
    Work w;
    memset(&w, 0, sizeof(w));
    w.random = 1234567;
    // Keep the mock peer out of the endpoint heap and instruction totals.
    hal_u8 key[16] = {1}, salt[14] = {2};
    voip_opus_encoder *peer = 0;
    voip_srtp *peerTx = 0;
    hal_arena *arena = 0;
    hal_u8 *pool = new hal_u8[8192];
    CHECK_OK(hal_arena_init(&arena, pool, 8192));
    CHECK_OK(voip_opus_encoder_create(&peer, 16000, 24000));
    CHECK_OK(voip_srtp_create(&peerTx, arena, key, salt, VOIP_SRTP_DIRECTION_SEND));

    int base = heapBytes();
    call_media *m = new call_media;
    memset(m, 0, sizeof(*m));
    m->io.ctx = &w;
    m->io.audio_mic_read = Work::read;
    m->io.audio_spk_write = Work::write;
    m->io.udp_send = Work::send;
    m->io.udp_recv = Work::receive;
    m->io.now_ms = Work::clock;
    m->audio_ssrc = 1;
    m->ctrl.peer_audio_ssrc = 2;
    m->ctrl.peer_audio_pt = 111;
    m->initialized = m->ice.ready = m->ice.selected = m->ice_selected_seen = 1;
    m->ice.keepalive_next_ms = 60000;
    m->dtls_created = m->dtls_done = m->negotiated = m->media_started = 1;
    m->rtcp.next = 100;
    CHECK_OK(hal_arena_init(&m->arena, m->arena_storage.bytes, sizeof(m->arena_storage.bytes)));
    CHECK_OK(voip_opus_encoder_create(&m->encoder, 16000, 20000));
    CHECK_OK(voip_opus_decoder_create(&m->decoder, 16000));
    CHECK_OK(voip_jitter_create(&m->jitter, m->arena, m->decoder, 12, 4, 320));
    CHECK_OK(voip_srtp_create(&m->srtp_in, m->arena, key, salt, VOIP_SRTP_DIRECTION_RECEIVE));
    CHECK_OK(voip_srtcp_create(&m->rtcp.rx, m->arena, key, salt, VOIP_SRTP_DIRECTION_RECEIVE));
    key[0] = 3;
    CHECK_OK(voip_srtp_create(&m->srtp_out, m->arena, key, salt, VOIP_SRTP_DIRECTION_SEND));
    CHECK_OK(voip_srtcp_create(&m->rtcp.tx, m->arena, key, salt, VOIP_SRTP_DIRECTION_SEND));
    int allocated = heapBytes() - base;
    enum { WARM = 30, TICKS = 300 };
    unsigned counts[TICKS];
    unsigned seq = 0;
    unsigned checksum = 0;
    for (unsigned i = 0; i < WARM + TICKS; ++i) {
        w.now = i * 20u;
        if (stress && i % 25u == 13u) w.now += 20u;
        if (i % duration == 0) {
            hal_s16 input[960];
            hal_u8 plain[1400] = {0x80, 111};
            hal_size len = 0;
            w.signal(input, 320 * duration, i, stress);
            CHECK_OK(voip_opus_encode(peer, input, 320 * duration, plain + 12, sizeof(plain) - 12, &len));
            plain[2] = hal_u8(seq >> 8);
            plain[3] = hal_u8(seq);
            for (int j = 0; j < 4; ++j) plain[7-j] = hal_u8((i * 960u) >> (8 * j));
            plain[11] = 2;
            CHECK_OK(voip_srtp_protect_rtp(peerTx, plain, len + 12, w.wire, sizeof(w.wire), &w.length));
            if (stress && seq % 20 == 10) w.length = 0;
            ++seq;
        }
        w.signal(w.mic, 320, i, stress);
        const unsigned before = counter();
        const int rc = call_media_tick(m, w.now);
        const unsigned instructions = counter() - before;
        CHECK_OK(rc);
        if (instructions < 1000u || instructions > 50000000u) return __LINE__;
        if (i >= WARM) counts[i - WARM] = instructions;
        checksum += instructions;
    }
    int drift = heapBytes() - base - allocated;
    if (m->frames_sent != WARM + TICKS || w.heard < TICKS - 5 ||
        voip_jitter_decode_errors(m->jitter) || m->rtp_drops || !m->rtcp.sent || !checksum)
        return __LINE__;
    log << "case " << duration * 20 << " " << int(stress) << " " << allocated << " " << drift
        << " " << m->frames_sent << " " << m->rtp_received << " " << w.heard << " "
        << voip_jitter_plc_count(m->jitter) << " " << m->rtcp.sent << "\n";
    for (int i = 0; i < TICKS; ++i) log << counts[i] << (i + 1 == TICKS ? "\n" : " ");
    log.flush();
    call_media_destroy(m);
    delete m;
    voip_srtp_destroy(peerTx);
    voip_opus_encoder_destroy(peer);
    delete[] pool;
    return HAL_OK;
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QFile file(QLatin1String("C:/sg-x6-voice-profile.txt"));
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) return 1;
    QTextStream log(&file);
    log << "x6-v1 " << unsigned(sizeof(call_media)) << "\n";
    log.flush();
    const unsigned saved = counter();
    int rc = run(log, 3, false);
    if (!rc) rc = run(log, 1, false);
    if (!rc) rc = run(log, 3, true);
    asm volatile("mov r9, %0" :: "r"(saved) : "memory");
    log << "result " << rc << "\n";
    log.flush();
    return rc;
}
