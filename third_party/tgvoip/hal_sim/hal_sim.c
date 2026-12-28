/*
 * Single-threaded mock implementation of hal.h for protocol/harness tests.
 * No real sockets, clocks, audio devices, TLS or OS allocation are involved.
 */

#include "hal_sim.h"

#include <string.h>

/* ------------------------------------------------------------------------- */
/* State                                                                     */
/* ------------------------------------------------------------------------- */

static hal_u32 sim_now_ms;
static int sim_rng_fill_mode;
static hal_u8 sim_rng_fill_byte;
static hal_u32 sim_rng_state;

static void hal_sim_reset_udp(void);
static void hal_sim_reset_audio(void);

static hal_u32 sim_xorshift32(void)
{
    hal_u32 x;

    x = sim_rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    sim_rng_state = x;
    return x;
}

void hal_sim_reset(void)
{
    sim_now_ms = 0;
    sim_rng_fill_mode = 0;
    sim_rng_fill_byte = 0;
    sim_rng_state = 0x12345678u;
    hal_sim_reset_udp();
    hal_sim_reset_audio();
}

void hal_sim_set_now_ms(hal_u32 now_ms)
{
    sim_now_ms = now_ms;
}

void hal_sim_advance_ms(hal_u32 delta_ms)
{
    sim_now_ms += delta_ms;
}

void hal_sim_random_fill(hal_u8 value)
{
    sim_rng_fill_mode = 1;
    sim_rng_fill_byte = value;
}

void hal_sim_random_seed(hal_u32 seed)
{
    sim_rng_fill_mode = 0;
    sim_rng_state = seed == 0 ? 1u : seed;
}

int hal_random(void *buf, hal_size len)
{
    hal_u8 *p;
    hal_size i;
    hal_u32 x;

    if (buf == NULL && len != 0) {
        return HAL_ERR_INVAL;
    }
    p = (hal_u8 *)buf;
    if (sim_rng_fill_mode) {
        memset(p, (int)sim_rng_fill_byte, len);
        return HAL_OK;
    }
    x = 0;
    for (i = 0; i < len; i++) {
        if ((i & 3u) == 0) {
            x = sim_xorshift32();
        }
        p[i] = (hal_u8)((x >> (8u * (i & 3u))) & 0xffu);
    }
    return HAL_OK;
}

hal_u32 hal_now_ms(void)
{
    return sim_now_ms;
}

/* ------------------------------------------------------------------------- */
/* Fixed-capacity arena                                                      */
/* ------------------------------------------------------------------------- */

typedef struct sim_block {
    struct sim_block *next;
    hal_size size;
    int free_flag;
} sim_block;

struct hal_arena {
    sim_block *head;
    hal_u8 *storage;
    hal_size bytes;
};

static hal_size sim_block_header_size(void)
{
    return (sizeof(sim_block) + 7u) & ~((hal_size)7u);
}

static hal_size sim_arena_offset(void)
{
    return (sizeof(struct hal_arena) + 7u) & ~((hal_size)7u);
}

int hal_arena_init(hal_arena **out, void *storage, hal_size bytes)
{
    struct hal_arena *arena;
    sim_block *first;
    hal_size off;
    hal_size hdr;
    hal_size available;

    if (out == NULL || storage == NULL) {
        return HAL_ERR_INVAL;
    }
    *out = NULL;
    off = sim_arena_offset();
    hdr = sim_block_header_size();
    if (bytes < off + hdr + 8u) {
        return HAL_ERR_NOMEM;
    }

    arena = (struct hal_arena *)storage;
    arena->storage = (hal_u8 *)storage;
    arena->bytes = bytes;
    available = (bytes - off) & ~((hal_size)7u);
    first = (sim_block *)(arena->storage + off);
    first->next = NULL;
    first->size = available;
    first->free_flag = 1;
    arena->head = first;
    *out = arena;
    return HAL_OK;
}

void *hal_arena_alloc(hal_arena *arena, hal_size bytes, hal_size alignment)
{
    sim_block *b;
    sim_block *nb;
    hal_size hdr;
    hal_size rounded;
    hal_size total;

    if (arena == NULL || bytes == 0) {
        return NULL;
    }
    if (alignment == 0 || (alignment & (alignment - 1u)) != 0 ||
        alignment > 8u) {
        return NULL;
    }
    if (bytes > ((hal_size)-1) - 7u) {
        return NULL;
    }
    rounded = (bytes + 7u) & ~((hal_size)7u);
    hdr = sim_block_header_size();
    if (rounded > ((hal_size)-1) - hdr) {
        return NULL;
    }
    total = hdr + rounded;

    for (b = arena->head; b != NULL; b = b->next) {
        if (b->free_flag && b->size >= total) {
            if (b->size - total >= hdr + 8u) {
                nb = (sim_block *)((hal_u8 *)b + total);
                nb->next = b->next;
                nb->size = b->size - total;
                nb->free_flag = 1;
                b->next = nb;
                b->size = total;
            }
            b->free_flag = 0;
            return (void *)((hal_u8 *)b + hdr);
        }
    }
    return NULL;
}

void hal_arena_free(hal_arena *arena, void *ptr)
{
    sim_block *b;
    sim_block *prev;
    sim_block *cur;
    hal_size hdr;

    if (arena == NULL || ptr == NULL) {
        return;
    }
    hdr = sim_block_header_size();
    b = (sim_block *)((hal_u8 *)ptr - hdr);

    prev = NULL;
    cur = arena->head;
    while (cur != NULL && cur != b) {
        prev = cur;
        cur = cur->next;
    }
    if (cur == NULL) {
        return; /* not one of ours; ignore in the test backend */
    }

    b->free_flag = 1;
    while (b->next != NULL && b->next->free_flag) {
        b->size += b->next->size;
        b->next = b->next->next;
    }
    if (prev != NULL && prev->free_flag) {
        prev->size += b->size;
        prev->next = b->next;
    }
}

void hal_arena_reset(hal_arena *arena)
{
    hal_size off;
    hal_size available;
    sim_block *first;

    if (arena == NULL) {
        return;
    }
    off = sim_arena_offset();
    available = (arena->bytes - off) & ~((hal_size)7u);
    first = (sim_block *)(arena->storage + off);
    first->next = NULL;
    first->size = available;
    first->free_flag = 1;
    arena->head = first;
}

/* ------------------------------------------------------------------------- */
/* Addresses and fake UDP network                                            */
/* ------------------------------------------------------------------------- */

#define SIM_UDP_MAX      4
#define SIM_UDP_QUEUE    32
#define SIM_UDP_MAX_LEN  2048

typedef struct sim_packet {
    hal_addr src;
    hal_size len;
    hal_u8 data[SIM_UDP_MAX_LEN];
} sim_packet;

struct hal_udp {
    int used;
    hal_addr local;
    sim_packet queue[SIM_UDP_QUEUE];
    hal_u32 head;
    hal_u32 count;
};

static struct hal_udp sim_udp_slots[SIM_UDP_MAX];

static void hal_sim_reset_udp(void)
{
    memset(sim_udp_slots, 0, sizeof(sim_udp_slots));
}

static void sim_addr_ipv4(hal_addr *a, hal_u8 a1, hal_u8 a2,
                          hal_u8 a3, hal_u8 a4, hal_u16 port)
{
    memset(a, 0, sizeof(*a));
    a->family = HAL_ADDR_IPV4;
    a->port = port;
    a->ip[0] = a1;
    a->ip[1] = a2;
    a->ip[2] = a3;
    a->ip[3] = a4;
}

static int sim_addr_equal(const hal_addr *a, const hal_addr *b)
{
    if (a->family != b->family || a->port != b->port) {
        return 0;
    }
    if (a->family == HAL_ADDR_IPV4) {
        return memcmp(a->ip, b->ip, 4) == 0;
    }
    if (a->family == HAL_ADDR_IPV6) {
        return memcmp(a->ip, b->ip, 16) == 0;
    }
    return 0;
}

int hal_local_addrs(hal_addr *out, hal_size capacity, hal_size *count)
{
    if (count == NULL || (out == NULL && capacity != 0)) {
        return HAL_ERR_INVAL;
    }
    *count = 0;
    if (capacity >= 1) {
        sim_addr_ipv4(&out[0], 10, 0, 0, 1, 0);
        *count = 1;
    }
    if (capacity >= 2) {
        sim_addr_ipv4(&out[1], 10, 0, 1, 1, 0);
        *count = 2;
    }
    return HAL_OK;
}

int hal_udp_open(hal_udp **out, hal_u16 local_port)
{
    int i;

    if (out == NULL) {
        return HAL_ERR_INVAL;
    }
    *out = NULL;
    for (i = 0; i < SIM_UDP_MAX; i++) {
        if (!sim_udp_slots[i].used) {
            memset(&sim_udp_slots[i], 0, sizeof(sim_udp_slots[i]));
            sim_addr_ipv4(&sim_udp_slots[i].local, 10, 0, 0,
                          (hal_u8)(i + 1),
                          (hal_u16)(local_port == 0 ? 40000 + i : local_port));
            sim_udp_slots[i].used = 1;
            *out = &sim_udp_slots[i];
            return HAL_OK;
        }
    }
    return HAL_ERR_NOMEM;
}

void hal_udp_close(hal_udp *sock)
{
    if (sock != NULL) {
        sock->used = 0;
    }
}

int hal_udp_local_port(const hal_udp *sock, hal_u16 *port)
{
    if (sock == NULL || !sock->used || port == NULL) {
        return HAL_ERR_INVAL;
    }
    *port = sock->local.port;
    return HAL_OK;
}

int hal_sim_udp_addr(const hal_udp *sock, hal_addr *out)
{
    if (sock == NULL || !sock->used || out == NULL) {
        return HAL_ERR_INVAL;
    }
    *out = sock->local;
    return HAL_OK;
}

int hal_udp_send(hal_udp *sock, const hal_addr *dst,
                 const void *data, hal_size len)
{
    int i;

    if (sock == NULL || !sock->used || dst == NULL ||
        (data == NULL && len != 0)) {
        return HAL_ERR_INVAL;
    }
    if (len > SIM_UDP_MAX_LEN) {
        return HAL_ERR_NOMEM;
    }
    for (i = 0; i < SIM_UDP_MAX; i++) {
        if (sim_udp_slots[i].used &&
            sim_addr_equal(&sim_udp_slots[i].local, dst)) {
            sim_packet *p;
            hal_u32 tail;

            if (sim_udp_slots[i].count == SIM_UDP_QUEUE) {
                return HAL_ERR_AGAIN;
            }
            tail = (sim_udp_slots[i].head + sim_udp_slots[i].count) %
                   SIM_UDP_QUEUE;
            p = &sim_udp_slots[i].queue[tail];
            p->src = sock->local;
            p->len = len;
            if (len != 0) {
                memcpy(p->data, data, len);
            }
            sim_udp_slots[i].count++;
            return HAL_OK;
        }
    }
    return HAL_OK; /* no such endpoint: model an uninteresting network drop */
}

int hal_udp_recv(hal_udp *sock, hal_addr *src,
                 void *buf, hal_size cap, hal_size *len)
{
    sim_packet *p;

    if (sock == NULL || !sock->used || src == NULL || buf == NULL ||
        len == NULL) {
        return HAL_ERR_INVAL;
    }
    *len = 0;
    if (sock->count == 0) {
        return HAL_ERR_AGAIN;
    }
    p = &sock->queue[sock->head];
    *src = p->src;
    *len = p->len < cap ? p->len : cap;
    if (*len != 0) {
        memcpy(buf, p->data, *len);
    }
    sock->head = (sock->head + 1u) % SIM_UDP_QUEUE;
    sock->count--;
    return HAL_OK;
}

/* ------------------------------------------------------------------------- */
/* 20 ms audio rings                                                         */
/* ------------------------------------------------------------------------- */

#define SIM_AUDIO_POOL        2
#define SIM_AUDIO_MAX_RING    32
#define SIM_AUDIO_MAX_SAMPLES 320

struct hal_audio {
    int used;
    int started;
    hal_audio_config cfg;
    hal_u32 frame_samples;
    hal_s16 mic[SIM_AUDIO_MAX_RING * SIM_AUDIO_MAX_SAMPLES];
    hal_s16 spk[SIM_AUDIO_MAX_RING * SIM_AUDIO_MAX_SAMPLES];
    hal_u32 mic_head;
    hal_u32 mic_count;
    hal_u32 spk_head;
    hal_u32 spk_count;
};

static struct hal_audio sim_audio_slots[SIM_AUDIO_POOL];

static void hal_sim_reset_audio(void)
{
    memset(sim_audio_slots, 0, sizeof(sim_audio_slots));
}

static int sim_audio_config_ok(const hal_audio_config *cfg)
{
    if (cfg == NULL) {
        return 0;
    }
    if (cfg->sample_rate != HAL_AUDIO_RATE_8000 &&
        cfg->sample_rate != HAL_AUDIO_RATE_16000) {
        return 0;
    }
    if (cfg->frame_ms != HAL_AUDIO_FRAME_MS) {
        return 0;
    }
    if (cfg->mic_ring_frames < 2 || cfg->mic_ring_frames > SIM_AUDIO_MAX_RING ||
        cfg->spk_ring_frames < 2 || cfg->spk_ring_frames > SIM_AUDIO_MAX_RING) {
        return 0;
    }
    return 1;
}

int hal_audio_open(hal_audio **out, const hal_audio_config *cfg)
{
    int i;

    if (out == NULL || !sim_audio_config_ok(cfg)) {
        return HAL_ERR_INVAL;
    }
    *out = NULL;
    for (i = 0; i < SIM_AUDIO_POOL; i++) {
        if (!sim_audio_slots[i].used) {
            memset(&sim_audio_slots[i], 0, sizeof(sim_audio_slots[i]));
            sim_audio_slots[i].used = 1;
            sim_audio_slots[i].cfg = *cfg;
            sim_audio_slots[i].frame_samples =
                (cfg->sample_rate / 1000u) * cfg->frame_ms;
            if (sim_audio_slots[i].frame_samples > SIM_AUDIO_MAX_SAMPLES) {
                sim_audio_slots[i].used = 0;
                return HAL_ERR_INVAL;
            }
            *out = &sim_audio_slots[i];
            return HAL_OK;
        }
    }
    return HAL_ERR_NOMEM;
}

int hal_audio_start(hal_audio *audio)
{
    if (audio == NULL || !audio->used) {
        return HAL_ERR_INVAL;
    }
    audio->started = 1;
    return HAL_OK;
}

void hal_audio_stop(hal_audio *audio)
{
    if (audio != NULL && audio->used) {
        audio->started = 0;
    }
}

void hal_audio_close(hal_audio *audio)
{
    if (audio != NULL && audio->used) {
        audio->used = 0;
        audio->started = 0;
    }
}

int hal_audio_mic_read(hal_audio *audio, hal_s16 *frame)
{
    hal_u32 off;

    if (audio == NULL || !audio->used || !audio->started || frame == NULL) {
        return HAL_ERR_INVAL;
    }
    if (audio->mic_count == 0) {
        return HAL_ERR_AGAIN;
    }
    off = audio->mic_head * audio->frame_samples;
    memcpy(frame, audio->mic + off,
           (hal_size)audio->frame_samples * sizeof(hal_s16));
    audio->mic_head = (audio->mic_head + 1u) % audio->cfg.mic_ring_frames;
    audio->mic_count--;
    return HAL_OK;
}

int hal_audio_spk_write(hal_audio *audio, const hal_s16 *frame)
{
    hal_u32 tail;
    hal_u32 off;

    if (audio == NULL || !audio->used || !audio->started || frame == NULL) {
        return HAL_ERR_INVAL;
    }
    if (audio->spk_count >= audio->cfg.spk_ring_frames) {
        return HAL_ERR_AGAIN;
    }
    tail = (audio->spk_head + audio->spk_count) % audio->cfg.spk_ring_frames;
    off = tail * audio->frame_samples;
    memcpy(audio->spk + off, frame,
           (hal_size)audio->frame_samples * sizeof(hal_s16));
    audio->spk_count++;
    return HAL_OK;
}

int hal_sim_audio_push_mic(hal_audio *audio, const hal_s16 *frame)
{
    hal_u32 tail;
    hal_u32 off;

    if (audio == NULL || !audio->used || !audio->started || frame == NULL) {
        return HAL_ERR_INVAL;
    }
    if (audio->mic_count == audio->cfg.mic_ring_frames) {
        /* Keep the newest audio: discard the oldest complete frame. */
        audio->mic_head = (audio->mic_head + 1u) % audio->cfg.mic_ring_frames;
        audio->mic_count--;
    }
    tail = (audio->mic_head + audio->mic_count) % audio->cfg.mic_ring_frames;
    off = tail * audio->frame_samples;
    memcpy(audio->mic + off, frame,
           (hal_size)audio->frame_samples * sizeof(hal_s16));
    audio->mic_count++;
    return HAL_OK;
}

int hal_sim_audio_pop_spk(hal_audio *audio, hal_s16 *frame)
{
    hal_u32 off;

    if (audio == NULL || !audio->used || !audio->started || frame == NULL) {
        return HAL_ERR_INVAL;
    }
    if (audio->spk_count == 0) {
        return HAL_ERR_AGAIN; /* real backend would emit silence */
    }
    off = audio->spk_head * audio->frame_samples;
    memcpy(frame, audio->spk + off,
           (hal_size)audio->frame_samples * sizeof(hal_s16));
    audio->spk_head = (audio->spk_head + 1u) % audio->cfg.spk_ring_frames;
    audio->spk_count--;
    return HAL_OK;
}

hal_u32 hal_sim_audio_mic_frames(const hal_audio *audio)
{
    if (audio == NULL || !audio->used) {
        return 0;
    }
    return audio->mic_count;
}

hal_u32 hal_sim_audio_spk_frames(const hal_audio *audio)
{
    if (audio == NULL || !audio->used) {
        return 0;
    }
    return audio->spk_count;
}

/* ------------------------------------------------------------------------- */
/* TCP/TLS are not simulated yet                                             */
/* ------------------------------------------------------------------------- */

int hal_tcp_open(hal_tcp **out, const char *host, hal_u16 port)
{
    (void)host;
    (void)port;
    if (out != NULL) {
        *out = NULL;
    }
    return HAL_ERR_UNSUPPORTED;
}

int hal_tcp_step(hal_tcp *sock)
{
    (void)sock;
    return HAL_ERR_UNSUPPORTED;
}

int hal_tcp_send(hal_tcp *sock, const void *data, hal_size len, hal_size *sent)
{
    (void)sock;
    (void)data;
    (void)len;
    if (sent != NULL) {
        *sent = 0;
    }
    return HAL_ERR_UNSUPPORTED;
}

int hal_tcp_recv(hal_tcp *sock, void *buf, hal_size cap, hal_size *got)
{
    (void)sock;
    (void)buf;
    (void)cap;
    if (got != NULL) {
        *got = 0;
    }
    return HAL_ERR_UNSUPPORTED;
}

void hal_tcp_close(hal_tcp *sock)
{
    (void)sock;
}

int hal_tls_open(hal_tls **out, const hal_tls_config *cfg)
{
    (void)cfg;
    if (out != NULL) {
        *out = NULL;
    }
    return HAL_ERR_UNSUPPORTED;
}

int hal_tls_step(hal_tls *tls)
{
    (void)tls;
    return HAL_ERR_UNSUPPORTED;
}

int hal_tls_send(hal_tls *tls, const void *data, hal_size len, hal_size *sent)
{
    (void)tls;
    (void)data;
    (void)len;
    if (sent != NULL) {
        *sent = 0;
    }
    return HAL_ERR_UNSUPPORTED;
}

int hal_tls_recv(hal_tls *tls, void *buf, hal_size cap, hal_size *got)
{
    (void)tls;
    (void)buf;
    (void)cap;
    if (got != NULL) {
        *got = 0;
    }
    return HAL_ERR_UNSUPPORTED;
}

void hal_tls_close(hal_tls *tls)
{
    (void)tls;
}
