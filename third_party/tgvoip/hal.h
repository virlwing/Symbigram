/*
 * hal.h - platform boundary for the Symbian Telegram VoIP client.
 *
 * Phase 1 interface. This header is valid C89 and includes only <stddef.h>.
 * Everything OS-specific (sockets, TLS engine, audio devices, clocks, RNG,
 * memory) is implemented behind these functions. The portable engine must not
 * include POSIX/Win32/Symbian/OpenSSL headers or call malloc/free directly.
 *
 * Threading model
 * ---------------
 * The engine is single-threaded and polled by its host. Network operations are
 * non-blocking unless stated otherwise. Only hal_tcp_open()/hal_tls_open()
 * may need to resolve a hostname, and hal_random() may block briefly.
 *
 * Audio callbacks live entirely inside the HAL. The engine calls the audio
 * functions from its own thread; the HAL synchronizes them with its capture
 * and playback callbacks. No engine or HAL function may allocate memory from
 * an audio callback.
 *
 * A note on TLS versus DTLS-SRTP
 * ------------------------------
 * hal_tls_* is a generic, reliable TLS-over-TCP byte stream, useful for
 * signaling transports that need standard TLS. It is NOT the media security
 * layer. DTLS-SRTP needs datagram semantics plus export of the SRTP keys and
 * peer fingerprint, so it is implemented inside the C89 media engine with
 * mbedtls on top of hal_udp_* (and hal_random/hal_now_ms). Do not try to make
 * hal_tls_* terminate DTLS.
 */

#ifndef TGVOIP_HAL_H
#define TGVOIP_HAL_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Basic types and result codes                                              */
/* ------------------------------------------------------------------------- */

typedef unsigned char  hal_u8;
typedef signed char    hal_s8;
typedef unsigned short hal_u16;
typedef signed short   hal_s16;
typedef unsigned int   hal_u32;
typedef signed int     hal_s32;
typedef size_t         hal_size;
typedef int            hal_bool;

#define HAL_FALSE 0
#define HAL_TRUE  1

#define HAL_OK               0
#define HAL_ERR_AGAIN      (-1) /* would block / no data / no full frame yet */
#define HAL_ERR_INVAL      (-2)
#define HAL_ERR_NOMEM      (-3)
#define HAL_ERR_IO         (-4)
#define HAL_ERR_CLOSED     (-5) /* peer closed the stream or handle is closed */
#define HAL_ERR_TIMEOUT    (-6)
#define HAL_ERR_UNSUPPORTED (-7)
#define HAL_ERR_AUDIO      (-8)

/* All int-returning functions return HAL_OK (zero) or a negative HAL_ERR_*. */

#define HAL_STATIC_ASSERT(name, cond) \
    typedef char hal_assert_##name[(cond) ? 1 : -1]

HAL_STATIC_ASSERT(hal_u32_is_4_bytes, sizeof(hal_u32) == 4);
HAL_STATIC_ASSERT(hal_u16_is_2_bytes, sizeof(hal_u16) == 2);
HAL_STATIC_ASSERT(hal_s16_is_2_bytes, sizeof(hal_s16) == 2);
HAL_STATIC_ASSERT(hal_s32_is_4_bytes, sizeof(hal_s32) == 4);

/* ------------------------------------------------------------------------- */
/* Entropy                                                                   */
/* ------------------------------------------------------------------------- */

/*
 * Fill buf with cryptographically secure random bytes. This feeds mbedtls
 * entropy/DRBG, the call's DH exponent, ICE credentials and SSRCs. It must be
 * backed by a real OS/hardware entropy source, never by rand() or a clock.
 * May block during device initialisation; never call it from an audio callback.
 */
int hal_random(void *buf, hal_size len);

/* ------------------------------------------------------------------------- */
/* Monotonic clock                                                           */
/* ------------------------------------------------------------------------- */

/*
 * Milliseconds from an unspecified monotonic epoch. Never goes backwards,
 * wraps modulo 2^32 (about 49.7 days), and is not a wall clock. The engine
 * compares wrap-safe differences, uses it for DTLS timers, retransmission and
 * jitter deadlines. Resolution: 1 ms. Safe to call from any thread.
 */
hal_u32 hal_now_ms(void);

/* ------------------------------------------------------------------------- */
/* Fixed-capacity memory arena                                               */
/* ------------------------------------------------------------------------- */

/* Opaque handle. The handle object itself lives inside the supplied storage. */
typedef struct hal_arena hal_arena;

/*
 * Initialise an arena in caller-owned storage (for Symbian: a static byte
 * array). The arena never grows and never calls the system heap. All
 * bookkeeping lives inside storage. On success *out points into storage.
 *
 * storage must be suitably aligned (8 bytes); bytes must be large enough for
 * bookkeeping plus allocations. A typical value will be 256-512 KiB.
 */
int hal_arena_init(hal_arena **out, void *storage, hal_size bytes);

/*
 * Allocate bytes aligned to alignment. alignment must be a non-zero power of
 * two; bytes == 0 is invalid. Allocations are guaranteed at least 8-byte
 * alignment; a backend may reject larger alignment requests. Returns NULL on
 * exhaustion/invalid arguments. No allocation may be performed from an audio
 * callback. Freed blocks are reused inside the arena; they are not returned
 * to the OS.
 */
void *hal_arena_alloc(hal_arena *arena, hal_size bytes, hal_size alignment);

/* ptr may be NULL. Every pointer must come from the same arena. */
void hal_arena_free(hal_arena *arena, void *ptr);

/*
 * Invalidate all allocations at once. Only legal after the call is completely
 * torn down and no pointer into the arena remains in use.
 */
void hal_arena_reset(hal_arena *arena);

/* ------------------------------------------------------------------------- */
/* Network addresses                                                         */
/* ------------------------------------------------------------------------- */

#define HAL_ADDR_IPV4 4u
#define HAL_ADDR_IPV6 6u

/*
 * ip[] holds the address in network byte order. For IPv4 only ip[0..3] are
 * meaningful and the rest must be zero. port is in host byte order. family is
 * HAL_ADDR_IPV4 or HAL_ADDR_IPV6.
 */
typedef struct hal_addr {
    hal_u16 family;
    hal_u16 port;
    hal_u8  ip[16];
} hal_addr;

/*
 * Write up to capacity local unicast interface addresses (port = 0) and set
 * *count to the number written. IPv4 and IPv6 entries may be mixed. The
 * current list is returned; there is no change notification in Phase 1.
 * Used by the ICE layer to generate host candidates.
 */
int hal_local_addrs(hal_addr *out, hal_size capacity, hal_size *count);

/* ------------------------------------------------------------------------- */
/* UDP                                                                       */
/* ------------------------------------------------------------------------- */

typedef struct hal_udp hal_udp;

/*
 * Bind a wildcard UDP socket on local_port (0 = OS-chosen ephemeral port).
 * Interface / IAP selection is a platform routing concern. The handle owns
 * all OS resources and preallocated buffers.
 */
int hal_udp_open(hal_udp **out, hal_u16 local_port);
void hal_udp_close(hal_udp *sock);

/* Report the bound local port. Needed to form host candidates. */
int hal_udp_local_port(const hal_udp *sock, hal_u16 *port);

/*
 * Queue one datagram. Returns HAL_OK only if the complete datagram was
 * accepted; HAL_ERR_AGAIN means it was not queued (real-time code should drop
 * it). Buffer contents need only be valid during the call.
 */
int hal_udp_send(hal_udp *sock, const hal_addr *dst,
                 const void *data, hal_size len);

/*
 * Receive one datagram without blocking. On HAL_OK, *len > 0 and src is the
 * sender. HAL_ERR_AGAIN means no datagram is pending. If the datagram is
 * larger than cap, it is truncated and *len == cap; the engine always supplies
 * a buffer large enough for the largest protocol packet (>= 2048 bytes).
 */
int hal_udp_recv(hal_udp *sock, hal_addr *src,
                 void *buf, hal_size cap, hal_size *len);

/* ------------------------------------------------------------------------- */
/* Reliable TCP stream (used with the engine's MTProto obfuscated2 codec)     */
/* ------------------------------------------------------------------------- */

typedef struct hal_tcp hal_tcp;

/*
 * Start connecting to host:port. host is a numeric IPv4/IPv6 literal or a
 * hostname. Name resolution may be blocking and happens here; host need only
 * be valid for the duration of this call. Connection establishment itself is
 * driven by hal_tcp_step().
 */
int hal_tcp_open(hal_tcp **out, const char *host, hal_u16 port);

/*
 * Advance a non-blocking connect. Returns HAL_OK when connected, HAL_ERR_AGAIN
 * while still in progress, or another negative error. send/recv are legal only
 * after HAL_OK.
 */
int hal_tcp_step(hal_tcp *sock);

/*
 * Non-blocking byte-stream I/O. On HAL_OK send accepts 1..len bytes and sets
 * *sent; a short write is possible. HAL_ERR_AGAIN with *sent == 0 means no
 * buffer space. recv returns HAL_OK with *got > 0 when bytes are available,
 * HAL_ERR_AGAIN when none are, and HAL_ERR_CLOSED on orderly EOF.
 */
int hal_tcp_send(hal_tcp *sock, const void *data, hal_size len, hal_size *sent);
int hal_tcp_recv(hal_tcp *sock, void *buf, hal_size cap, hal_size *got);

void hal_tcp_close(hal_tcp *sock);

/* ------------------------------------------------------------------------- */
/* Reliable TLS-over-TCP stream (signaling/proxy transports only)              */
/* ------------------------------------------------------------------------- */

typedef struct hal_tls hal_tls;

typedef struct hal_tls_config {
    const char *host;        /* connect address: numeric IP or DNS name */
    hal_u16     port;
    const char *server_name; /* SNI / certificate name; NULL means use host */
    const hal_u8 *ca_pem;    /* optional PEM trust roots; NULL = platform store */
    hal_size    ca_pem_len;
    hal_bool    insecure;    /* 1 disables peer verification; tests only */
} hal_tls_config;

/*
 * Begin a TCP+TLS connection. The HAL copies all config bytes during open, so
 * the caller may release them afterwards. Hostname resolution may block.
 * Use hal_tls_step() to drive TCP connect and the TLS handshake.
 *
 * This cannot perform Telegram "fake TLS" (which needs a custom ClientHello)
 * and cannot export DTLS-SRTP keys. It is for ordinary TLS streams.
 */
int hal_tls_open(hal_tls **out, const hal_tls_config *cfg);

/* HAL_OK = handshake complete; HAL_ERR_AGAIN = keep pumping; else error. */
int hal_tls_step(hal_tls *tls);

/* Same partial-write / short-read / EOF semantics as hal_tcp_send/recv. */
int hal_tls_send(hal_tls *tls, const void *data, hal_size len, hal_size *sent);
int hal_tls_recv(hal_tls *tls, void *buf, hal_size cap, hal_size *got);

void hal_tls_close(hal_tls *tls);

/* ------------------------------------------------------------------------- */
/* 20 ms PCM microphone / speaker ring buffers                               */
/* ------------------------------------------------------------------------- */

typedef struct hal_audio hal_audio;

typedef struct hal_audio_config {
    hal_u32 sample_rate;      /* HAL_AUDIO_RATE_8000 or HAL_AUDIO_RATE_16000 */
    hal_u32 frame_ms;         /* must be 20 */
    hal_u32 mic_ring_frames;  /* fixed capacity in 20 ms frames, 2..32 */
    hal_u32 spk_ring_frames;  /* fixed capacity in 20 ms frames, 2..32 */
} hal_audio_config;

#define HAL_AUDIO_RATE_8000  8000u
#define HAL_AUDIO_RATE_16000 16000u
#define HAL_AUDIO_FRAME_MS   20u

/*
 * Open and preallocate the mic and speaker rings. No audio flows until
 * hal_audio_start(). Frame length is sample_rate/1000*20 signed 16-bit mono
 * samples: 160 samples at 8 kHz, 320 samples at 16 kHz. The HAL delivers the
 * configured rate (resampling the device rate, if needed). PCM is signed
 * 16-bit in native byte order. The HAL chooses the voice audio route.
 *
 * Memory allocation must happen only in open (or earlier), never in the
 * per-frame read/write functions. start/stop may be called on a live engine
 * thread; close requires the stream to be stopped.
 */
int hal_audio_open(hal_audio **out, const hal_audio_config *cfg);
int hal_audio_start(hal_audio *audio);
void hal_audio_stop(hal_audio *audio);
void hal_audio_close(hal_audio *audio);

/*
 * Pop one complete captured 20 ms frame into frame[frame_samples].
 * Returns HAL_OK, or HAL_ERR_AGAIN if a whole frame is not available yet.
 * If the engine falls behind, the HAL drops the oldest complete frames and
 * keeps the newest, so the engine never receives a partial frame.
 */
int hal_audio_mic_read(hal_audio *audio, hal_s16 *frame);

/*
 * Push one complete 20 ms frame toward the speaker. Returns HAL_OK, or
 * HAL_ERR_AGAIN if there is not enough free space for a whole frame (the
 * engine drops that frame). Partial frames are never accepted. If playback
 * underruns, the device outputs silence, never stale samples.
 */
int hal_audio_spk_write(hal_audio *audio, const hal_s16 *frame);

#ifdef __cplusplus
}
#endif

#endif /* TGVOIP_HAL_H */
