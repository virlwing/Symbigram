/* SPDX-License-Identifier: GPL-3.0-or-later
 * UDP TURN, classic long-term credentials (RFC 5766), Send/Data indications.
 * A single outstanding transaction keeps retransmits byte-identical.
 */
#include "turn_internal.h"
#include "mbedtls_compat.h"
#include <string.h>

#define ALLOCATE 3u
#define REFRESH 4u
#define PERMISSION 8u
#define DUE(now, at) ((hal_s32)((now) - (at)) >= 0)
#define COOKIE 0x2112a442u

static unsigned int u16(const hal_u8 *p)
{
    return ((unsigned int)p[0] << 8) | p[1];
}
static hal_u32 u32(const hal_u8 *p)
{
    return ((hal_u32)u16(p) << 16) | u16(p + 2);
}
static void put16(hal_u8 *p, unsigned int x)
{
    p[0] = (hal_u8)(x >> 8);
    p[1] = (hal_u8)x;
}
static void put32(hal_u8 *p, hal_u32 x)
{
    put16(p, x >> 16);
    put16(p + 2, x & 65535u);
}
static int same_ip(const hal_addr *a, const hal_addr *b)
{
    return a->family == HAL_ADDR_IPV4 && b->family == HAL_ADDR_IPV4
        && memcmp(a->ip, b->ip, 4u) == 0;
}
static int begin(hal_u8 *p, unsigned int method)
{
    put16(p, method);
    put16(p + 2, 0u);
    put32(p + 4, COOKIE);
    return hal_random(p + 8, 12u);
}
/* Maximum control message: header + 8 peers + bounded credentials + MAC
 * < 1024 bytes. Indications carry at most 2048 + 36 bytes. */
static void attr(hal_u8 *p, unsigned int type, const void *data, hal_size n)
{
    unsigned int pos = u16(p + 2);
    unsigned int padded = (unsigned int)((n + 3u) & ~3u);
    put16(p + 20 + pos, type);
    put16(p + 22 + pos, (unsigned int)n);
    memcpy(p + 24 + pos, data, n);
    memset(p + 24 + pos + n, 0, padded - n);
    put16(p + 2, pos + 4u + padded);
}
static void peer_attr(hal_u8 *p, const hal_addr *a)
{
    hal_u8 v[8];
    put16(v, 1u);
    put16(v + 2, a->port ^ 0x2112u);
    put32(v + 4, u32(a->ip) ^ COOKIE);
    attr(p, 0x12u, v, 8u);
}
static int address(hal_addr *a, const hal_u8 *v, unsigned int n)
{
    if (n != 8u || u16(v) != 1u) return 0;
    memset(a, 0, sizeof(*a));
    a->family = HAL_ADDR_IPV4;
    a->port = (hal_u16)(u16(v + 2) ^ 0x2112u);
    put32(a->ip, u32(v + 4) ^ COOKIE);
    return a->port && u32(a->ip);
}
static int mac(turn_udp *t, hal_u8 *p, unsigned int end, hal_u8 *digest)
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    unsigned int saved = u16(p + 2);
    int rc;
    if (!md) return 0;
    put16(p + 2, end + 4u);
    rc = mbedtls_md_hmac(md, t->key, 16u, p, end, digest);
    put16(p + 2, saved);
    return rc == 0;
}
static int derive(turn_udp *t)
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_MD5);
    char s[384];
    if (!md) return 0;
    strcpy(s, t->user);
    strcat(s, ":");
    strcat(s, t->realm);
    strcat(s, ":");
    strcat(s, t->password);
    return mbedtls_md(md, (const unsigned char *)s, strlen(s), t->key) == 0;
}

int call_media_set_turn_server(call_media *m, const hal_addr *server,
                               const char *user, const char *password)
{
    turn_udp *t;
    if (!m || !m->initialized || !server || !server->port ||
        server->family != HAL_ADDR_IPV4 || !u32(server->ip) ||
        !user || !*user || !password || !*password ||
        strlen(user) >= 128u || strlen(password) >= 128u ||
        m->turn.enabled || m->ice_remote_set || !strcmp(user, "reflector"))
        return HAL_ERR_INVAL;
    t = &m->turn;
    t->server = *server;
    strcpy(t->user, user);
    strcpy(t->password, password);
    t->ice = m->ice;
    t->ice.relay_checks = 1;
    t->enabled = 1;
    return HAL_OK;
}

static int request(turn_udp *t, unsigned int method, int closing)
{
    hal_u8 *p = t->request;
    hal_u8 v[20];
    unsigned int i;
    if (begin(p, method) != HAL_OK) return 0;
    memcpy(t->tx, p + 8, 12u);
    if (method == PERMISSION) {
        t->pending = t->ice.check_count;
        for (i = 0; i < t->pending; ++i)
            peer_attr(p, &t->ice.checks[i].remote);
    } else {
        if (method == ALLOCATE) {
            put32(v, 0x11000000u);
            attr(p, 0x19u, v, 4u);
        }
        put32(v, closing ? 0u : 600u);
        attr(p, 0x0du, v, 4u);
    }
    if (t->authenticated) {
        attr(p, 6u, t->user, strlen(t->user));
        attr(p, 0x14u, t->realm, strlen(t->realm));
        attr(p, 0x15u, t->nonce, strlen(t->nonce));
        if (!mac(t, p, 20u + u16(p + 2), v)) return 0;
        attr(p, 8u, v, 20u);
    }
    t->size = 20u + u16(p + 2);
    t->method = method;
    t->attempts = 0;
    return 1;
}

static int allowed(turn_udp *t, const hal_addr *a)
{
    unsigned int i;
    for (i = 0; i < t->permitted; ++i)
        if (same_ip(a, &t->ice.checks[i].remote)) return 1;
    return 0;
}

int turn_send(void *ctx, const hal_addr *peer, const void *data, hal_size len)
{
    call_media *m = (call_media *)ctx;
    turn_udp *t = &m->turn;
    if (!allowed(t, peer)) return HAL_OK;
    if (len > CALL_MEDIA_MAX_DTLS_PACKET) return HAL_ERR_INVAL;
    if (begin(t->wire, 0x16u) != HAL_OK) return HAL_ERR_IO;
    peer_attr(t->wire, peer);
    attr(t->wire, 0x13u, data, len);
    return m->io.udp_send(m->io.ctx, &t->server, t->wire, 20u + u16(t->wire + 2));
}

/* Return 0 for ordinary UDP, 1 for consumed server traffic, 2 for a peer
 * datagram. Binding responses may share the configured TURN address. */
int turn_receive(call_media *m, hal_addr *from, hal_u8 *p, hal_size *len)
{
    turn_udp *t = &m->turn;
    unsigned int type, i, n, code = 0, body = 0, bytes = 0, j;
    int verified = 0, have_addr = 0, mapped = 0;
    hal_u32 lifetime = 0, now = m->io.now_ms(m->io.ctx);
    hal_addr a, map;
    char realm[128], nonce[256];
    hal_u8 digest[20];
    if (!t->enabled || !same_ip(from, &t->server) || from->port != t->server.port)
        return 0;
    if (*len >= 20u && u16(p) == 0x101u) return 0;
    if (t->failed || *len < 20u || u16(p + 2) + 20u != *len ||
        u32(p + 4) != COOKIE || (*len & 3u)) return 1;
    type = u16(p);
    if (type != 0x17u && (!t->method || memcmp(t->tx, p + 8, 12u) ||
        (type != (0x100u | t->method) && type != (0x110u | t->method)))) return 1;
    memset(&a, 0, sizeof(a));
    realm[0] = nonce[0] = 0;
    for (i = 20u; i + 4u <= *len; i += 4u + ((n + 3u) & ~3u)) {
        hal_u8 *v = p + i + 4;
        n = u16(p + i + 2);
        if (i + 4u + n > *len) return 1;
        switch (u16(p + i)) {
        case 8:
            if (n != 20u || !t->authenticated || !mac(t, p, i, digest)) return 1;
            j = 0;
            for (n = 0; n < 20u; ++n) j |= digest[n] ^ v[n];
            if (j) return 1;
            verified = 1;
            break;
        case 9: if (n >= 4u) code = (v[2] & 7u) * 100u + v[3]; break;
        case 0x0d: if (n == 4u) lifetime = u32(v); break;
        case 0x14:
            if (n >= sizeof(realm) || memchr(v, 0, n)) return 1;
            memcpy(realm, v, n); realm[n] = 0; break;
        case 0x15:
            if (n >= sizeof(nonce) || memchr(v, 0, n)) return 1;
            memcpy(nonce, v, n); nonce[n] = 0; break;
        case 0x12: if (type == 0x17u) have_addr = address(&a, v, n); break;
        case 0x16: if (type == 0x103u) have_addr = address(&a, v, n); break;
        case 0x20: mapped = address(&map, v, n); break;
        case 0x13: body = i + 4u; bytes = n; break;
        }
        if (verified) break; /* Never interpret attributes after integrity. */
    }
    if (type == 0x17u) {
        if (!have_addr || !allowed(t, &a) || !bytes || bytes > CALL_MEDIA_MAX_DTLS_PACKET)
            return 1;
        memmove(p, p + body, bytes);
        *len = bytes;
        *from = a;
        return 2;
    }
    if (type & 0x10u) {
        if ((!t->authenticated && code == 401u && realm[0]) ||
            (t->authenticated && verified && code == 438u &&
             (!realm[0] || !strcmp(realm, t->realm)))) {
            if (!nonce[0] || ++t->challenges > 3u) return 1;
            if (!t->authenticated) strcpy(t->realm, realm);
            strcpy(t->nonce, nonce);
            t->authenticated = 1;
            if (!derive(t) || !request(t, t->method, 0)) t->failed = 1;
        } else if (verified) t->failed = 1;
        return 1;
    }
    if (!verified) return 1;
    if (t->method == PERMISSION) {
        t->permitted = t->pending;
        t->renew = now + 240000u;
        t->permission_expiry = now + 300000u;
    } else {
        if (!lifetime || lifetime > 2147483u) return 1;
        if (t->method == ALLOCATE) {
            if (!have_addr || !mapped || ice_candidate_host(&t->ice.local, "3", &a) != HAL_OK)
                return 1;
            strcpy(t->ice.local.type, "relay");
            t->ice.local.priority = ice_candidate_priority(ICE_CANDIDATE_TYPE_RELAY,
                                                          ICE_LOCAL_PREFERENCE, 1);
            t->allocated = 1;
        }
        t->refresh = now + lifetime * 500u;
        t->expiry = now + lifetime * 1000u;
    }
    t->method = t->challenges = 0;
    return 1;
}

int turn_poll(call_media *m, hal_u32 now)
{
    turn_udp *t = &m->turn;
    unsigned int method = 0;
    int rc;
    if (!t->enabled || (m->ice_selected_seen && !t->selected)) return HAL_OK;
    if (t->failed || (t->allocated && DUE(now, t->expiry)) ||
        (t->permitted && DUE(now, t->permission_expiry))) goto failed;
    if (t->allocated && !t->advertised && m->ctrl.local_setup_sent) {
        char sdp[256];
        hal_size n;
        if (ice_candidate_format(&t->ice.local, sdp, sizeof(sdp), &n) != HAL_OK)
            goto failed;
        rc = call_controller_add_candidate(&m->ctrl, sdp);
        if (rc != HAL_OK) return rc;
        t->advertised = 1;
    }
    if (!t->method) {
        if (!t->allocated) method = ALLOCATE;
        else if (t->ice.check_count > t->permitted ||
                 (t->permitted && DUE(now, t->renew))) method = PERMISSION;
        else if (DUE(now, t->refresh)) method = REFRESH;
        if (method && !request(t, method, 0)) goto failed;
    }
    if (t->method && (!t->attempts || DUE(now, t->retry))) {
        if (t->attempts >= 6u) goto failed;
        rc = m->io.udp_send(m->io.ctx, &t->server, t->request, t->size);
        if (rc != HAL_OK && rc != HAL_ERR_AGAIN) goto failed;
        t->retry = now + (500u << t->attempts);
        t->attempts++;
    }
    if (t->permitted && t->permitted == t->ice.check_count) {
        if (!t->waiting) {
            t->waiting = 1;
            t->started = now;
        }
        if (t->selected || DUE(now, t->started + 800u))
            return ice_agent_poll(&t->ice, now, turn_send, m);
    }
    return HAL_OK;
failed:
    t->failed = 1;
    return t->selected ? HAL_ERR_TIMEOUT : HAL_OK;
}

void turn_close(call_media *m)
{
    turn_udp *t = &m->turn;
    volatile hal_u8 *p = (volatile hal_u8 *)t;
    hal_size n = sizeof(*t);
    if (t->allocated && request(t, REFRESH, 1))
        (void)m->io.udp_send(m->io.ctx, &t->server, t->request, t->size);
    while (n--) *p++ = 0;
}
