/* SPDX-License-Identifier: GPL-3.0-or-later
 * tgcalls v2 random-tag UDP reflector. Tags are little endian on the
 * reference clients. Lengths and the hello query ID are big endian.
 * The synthetic host never goes to DNS or to the direct ICE checklist.
 */
#include "call_media.h"
#include <string.h>

static hal_u32 tag_number(const hal_u8 *p)
{
    return p[0] | ((hal_u32)p[1] << 8) | ((hal_u32)p[2] << 16) | ((hal_u32)p[3] << 24);
}
static void decimal(char *s, hal_u32 value)
{
    char reverse[10];
    int n = 0;
    do {
        reverse[n++] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value);
    s += strlen(s);
    while (n) *s++ = reverse[--n];
    *s = 0;
}

int call_media_set_reflector(call_media *m, const hal_addr *server,
                             unsigned int id, const hal_u8 peer_tag[16])
{
    reflector_port *r;
    int i;
    if (!m || !m->initialized || m->ice_remote_set || !id || id > 255u ||
        !server || server->family != HAL_ADDR_IPV4 || !server->port ||
        !peer_tag || !tag_number(server->ip)) return HAL_ERR_INVAL;
    if (m->reflector_count >= CALL_MAX_REFLECTORS) return HAL_ERR_NOMEM;
    for (i = 0; i < m->reflector_count; ++i) {
        r = &m->reflectors[i];
        if (r->id == id || (server->port == r->server.port &&
            !memcmp(server->ip, r->server.ip, 4u))) return HAL_ERR_INVAL;
    }
    r = &m->reflectors[m->reflector_count];
    if (hal_random(r->tag+12, 4u) != HAL_OK || !tag_number(r->tag+12)) return HAL_ERR_IO;
    memcpy(r->tag, peer_tag, 12u);
    r->server = *server;
    r->id = id;
    r->ice = m->ice;
    r->ice.relay_checks = 1;
    r->ice.local.addr = *server;
    r->ice.local.priority = ice_candidate_priority(ICE_CANDIDATE_TYPE_RELAY,
                                                   ICE_LOCAL_PREFERENCE, 1);
    strcpy(r->ice.local.type, "relay");
    ++m->reflector_count;
    return HAL_OK;
}

int reflector_candidate(reflector_port *r, const char *sdp)
{
    const char *name = strstr(sdp, " reflector-");
    const char *p;
    char prefix[20] = " reflector-";
    char tmp[CALL_MEDIA_MAX_CANDIDATE_LEN + 1u];
    hal_u32 tag = 0;
    hal_size len;
    ice_candidate c;
    if (!name || !r->id || strlen(sdp) > CALL_MEDIA_MAX_CANDIDATE_LEN)
        return HAL_ERR_INVAL;
    decimal(prefix, r->id);
    strcat(prefix, "-");
    if (strncmp(name, prefix, strlen(prefix))) return HAL_ERR_INVAL;
    p = name + strlen(prefix);
    while (*p >= '0' && *p <= '9') {
        unsigned int d = (unsigned int)(*p++ - '0');
        if (tag > (0xffffffffu - d) / 10u) return HAL_ERR_INVAL;
        tag = tag * 10u + d;
    }
    if (!tag || strncmp(p, ".reflector ", 11u)) return HAL_ERR_INVAL;
    /* Reuse strict SDP field validation, replacing only the synthetic name.
     * The sole remote address on this private checklist is the relay. */
    len = (hal_size)(name - sdp);
    memcpy(tmp, sdp, len);
    strcpy(tmp+len, " 127.0.0.1");
    strcat(tmp, p+10);
    if (ice_candidate_parse(tmp, &c) != HAL_OK || c.component != 1 ||
        strcmp(c.type, "relay") || c.addr.port != r->server.port) return HAL_ERR_INVAL;
    c.addr = r->server;
    /* Different peer interfaces may advertise different tags on one
     * reflector. Keep the checks independent even though the IP is shared. */
    if (ice_agent_add_tagged_candidate(&r->ice, &c, tag) != HAL_OK) return HAL_ERR_INVAL;
    r->have_peer = 1;
    return HAL_OK;
}

static int find_server(const call_media *m, const hal_addr *addr)
{
    int i;
    for (i = 0; i < m->reflector_count; ++i) {
        const hal_addr *server = &m->reflectors[i].server;
        if (addr->family == server->family && addr->port == server->port &&
            !memcmp(addr->ip, server->ip, 4u)) return i;
    }
    return -1;
}

int reflector_send(void *ctx, const hal_addr *to, const void *data, hal_size n)
{
    call_media *m = (call_media *)ctx;
    int slot = find_server(m, to);
    unsigned int i;
    reflector_port *r;
    hal_u8 *p = m->reflector_wire;
    hal_size padded = (n+3u) & ~3u;
    if (slot < 0) return HAL_ERR_INVAL;
    r = &m->reflectors[slot];
    if (r->failed || !r->have_peer || n > CALL_MEDIA_MAX_DTLS_PACKET) return HAL_ERR_INVAL;
    /* A lost registration reply must not deadlock a matched peer. Before
     * registration only the ICE checklist can send connectivity checks. */
    if (!r->ready && (!r->advertised || !ice_stun_is_message((const hal_u8 *)data, n)))
        return HAL_ERR_INVAL;
    memcpy(p, r->tag, 12u);
    if (!r->ice.packet_tag) return HAL_ERR_INVAL;
    for (i = 0; i < 4u; ++i)
        p[12+i] = (hal_u8)(r->ice.packet_tag >> (8u*i));
    memcpy(p+16, r->tag+12, 4u);
    p[20] = p[21] = 0;
    p[22] = (hal_u8)(n >> 8);
    p[23] = (hal_u8)n;
    memcpy(p+24, data, n);
    memset(p+24+n, 0, padded-n);
    {
        int rc = m->io.udp_send(m->io.ctx, &r->server, p, 24u+padded);
        if (rc == HAL_OK && !r->ice.selected && ice_stun_is_message(p+24, n) &&
            p[24] == 0 && p[25] == 1)
            ++r->checks_sent;
        return rc;
    }
}

/* 0 unrelated, 1 consumed, 3 + slot for an unwrapped datagram. */
int reflector_receive(call_media *m, const hal_addr *from, hal_u8 *p, hal_size *n)
{
    int slot = find_server(m, from);
    reflector_port *r;
    hal_size size;
    unsigned int i;
    if (slot < 0) return 0;
    r = &m->reflectors[slot];
    ++r->incoming;
    if (r->failed) return 1;
    if (*n < 24u) { ++r->malformed; return 1; }
    if (memcmp(p, r->tag, 16u)) { ++r->other_tag; return 1; }
    if (*n >= 28u) {
        for (i = 16u; i < 28u && p[i] == 255u; ++i) {}
        if (i == 28u) {
            ++r->hello_replies;
            if (!r->ready && r->advertised && !r->ice.selected)
                for (i = 0; i < r->ice.check_count; ++i) r->ice.checks[i].attempts = 0;
            r->ready = 1;
            return 1;
        }
    }
    size = ((hal_size)p[22] << 8) + p[23];
    if (p[20] || p[21] || !size || size > CALL_MEDIA_MAX_DTLS_PACKET ||
        *n != 24u + ((size+3u) & ~3u)) {
        ++r->malformed;
        return 1;
    }
    for (i = 0; i < r->ice.check_count; ++i)
        if (r->ice.checks[i].tag == tag_number(p+16)) break;
    if (i == r->ice.check_count ||
        (r->ice.selected && r->ice.packet_tag != r->ice.checks[i].tag)) {
        ++r->other_tag;
        return 1;
    }
    if (!r->ice.selected && !ice_stun_is_message(p+24, size)) {
        ++r->pre_ice;
        return 1;
    }
    r->ice.packet_tag = r->ice.checks[i].tag;
    ++r->framed_packets;
    memmove(p, p+24, size);
    *n = size;
    return REFLECTOR_ROUTE_BASE + slot;
}

static int poll_one(call_media *m, int slot, hal_u32 now)
{
    reflector_port *r = &m->reflectors[slot];
    int rc;
    if (!r->id || r->failed || (m->ice_selected_seen && !r->ice.selected)) return HAL_OK;
    if (!r->attempts || (hal_s32)(now-r->next) >= 0) {
        hal_u8 hello[40];
        if (!r->ready && r->attempts >= 20u) {
            r->failed = 1;
            return HAL_OK;
        }
        memcpy(hello, r->tag, 16u);
        memset(hello+16, 255, 16u);
        hello[28] = 254;
        memset(hello+32, 0, 8u);
        hello[39] = 123;
        rc = m->io.udp_send(m->io.ctx, &r->server, hello, sizeof(hello));
        if (rc == HAL_OK) ++r->hello_sent;
        if (rc != HAL_OK && rc != HAL_ERR_AGAIN && r->ice.selected) return rc;
        r->attempts++;
        r->next = now + (r->ready ? 10000u : 500u);
    }
    /* Only advertise a provisional path when authenticated signaling
     * already supplied a matching peer candidate for this server. */
    if (!r->advertised && m->ctrl.local_setup_sent &&
        (r->ready || (r->have_peer && r->hello_sent >= 3u))) {
        char line[128] = "candidate:";
        decimal(line, 4u + (unsigned int)slot);
        strcat(line, " 1 udp ");
        decimal(line, r->ice.local.priority);
        strcat(line, " reflector-");
        decimal(line, r->id);
        strcat(line, "-");
        decimal(line, tag_number(r->tag+12));
        strcat(line, ".reflector ");
        decimal(line, r->server.port);
        strcat(line, " typ relay");
        rc = call_controller_add_candidate(&m->ctrl, line);
        if (rc != HAL_OK) return rc;
        r->advertised = 1;
        r->check_at = now + (m->relay_only ? 0u : 900u) + 160u * (unsigned int)slot;
    }
    if (r->advertised && r->have_peer && (hal_s32)(now-r->check_at) >= 0) {
        rc = ice_agent_poll(&r->ice, now, reflector_send, m);
        if (!r->ice.selected && rc == HAL_ERR_IO) {
            r->failed = 1;
            return HAL_OK;
        }
        return rc;
    }
    return HAL_OK;
}

int reflector_poll(call_media *m, hal_u32 now)
{
    int i;
    for (i = 0; i < m->reflector_count; ++i) {
        int rc = poll_one(m, i, now);
        if (rc != HAL_OK) return rc;
    }
    return HAL_OK;
}
