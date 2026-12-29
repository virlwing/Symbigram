/* Minimal host-candidate ICE agent. Strict C89, no allocation. */
#include "ice_agent.h"

#include <string.h>

static int fits(const char *s, hal_size max_len)
{
    return (s != NULL && s[0] != '\0' && strlen(s) <= max_len) ? 1 : 0;
}

static int addr_equal(const hal_addr *a, const hal_addr *b)
{
    return a->family == b->family && a->port == b->port
        && memcmp(a->ip, b->ip, sizeof(a->ip)) == 0;
}

static int stun_send(ice_agent_send_fn send_cb, void *user, const hal_addr *to,
                     const hal_u8 *packet, hal_size len)
{
    if (send_cb == NULL) return HAL_ERR_INVAL;
    return send_cb(user, to, packet, len);
}

int ice_agent_init(ice_agent *a, const ice_agent_config *cfg)
{
    if (a == NULL) return HAL_ERR_INVAL;
    memset(a, 0, sizeof(*a));
    if (cfg == NULL || !fits(cfg->local_ufrag, 64u) || !fits(cfg->local_pwd, 128u)
        || strcmp(cfg->local.transport, "udp") != 0 || cfg->local.addr.family != HAL_ADDR_IPV4)
        return HAL_ERR_INVAL;
    strcpy(a->local_ufrag, cfg->local_ufrag);
    strcpy(a->local_pwd, cfg->local_pwd);
    memcpy(a->tiebreaker, cfg->tiebreaker, sizeof(a->tiebreaker));
    a->local = cfg->local;
    a->controlling = cfg->controlling ? 1 : 0;
    a->ready = 1;
    return HAL_OK;
}

int ice_agent_set_remote(ice_agent *a, const char *ufrag, const char *pwd)
{
    if (a == NULL || !a->ready || !fits(ufrag, 64u) || !fits(pwd, 128u))
        return HAL_ERR_INVAL;
    strcpy(a->remote_ufrag, ufrag);
    strcpy(a->remote_pwd, pwd);
    a->remote_known = 1;
    return HAL_OK;
}

int ice_agent_add_remote_candidate(ice_agent *a, const ice_candidate *remote)
{
    return ice_agent_add_tagged_candidate(a, remote, 0u);
}

int ice_agent_add_tagged_candidate(ice_agent *a, const ice_candidate *remote, hal_u32 tag)
{
    ice_agent_check *check;
    unsigned int i;

    if (a == NULL || !a->ready || remote == NULL
        || remote->addr.family != HAL_ADDR_IPV4 || strcmp(remote->transport, "udp") != 0)
        return HAL_ERR_INVAL;
    for (i = 0u; i < a->check_count; i++) {
        if (a->checks[i].tag == tag && addr_equal(&a->checks[i].remote, &remote->addr)) return HAL_OK;
    }
    if (a->check_count >= ICE_AGENT_MAX_REMOTE) return HAL_ERR_NOMEM;
    check = &a->checks[a->check_count];
    memset(check, 0, sizeof(*check));
    check->remote = remote->addr;
    check->tag = tag;
    a->check_count++;
    return HAL_OK;
}

static int send_keepalive(ice_agent *a, hal_u32 now_ms,
                          ice_agent_send_fn send_cb, void *user)
{
    ice_stun_request req;
    hal_u8 packet[ICE_STUN_MAX_MESSAGE];
    hal_size packet_len;
    char username[140];
    int rc;

    if (!a->selected || !a->remote_known || send_cb == NULL) return HAL_OK;
    strcpy(username, a->remote_ufrag);
    strcat(username, ":");
    strcat(username, a->local_ufrag);
    memset(&req, 0, sizeof(req));
    rc = hal_random(req.transaction, sizeof(req.transaction));
    if (rc != HAL_OK) return rc;
    req.username = username;
    req.password = a->remote_pwd;
    req.priority = a->local.priority;
    memcpy(req.tiebreaker, a->tiebreaker, sizeof(req.tiebreaker));
    req.controlling = a->controlling;
    req.use_candidate = 0;
    rc = ice_stun_build_request(&req, packet, sizeof(packet), &packet_len);
    if (rc != HAL_OK) return rc;
    rc = send_cb(user, &a->selected_remote, packet, packet_len);
    if (rc != HAL_OK) return rc;
    a->keepalive_next_ms = now_ms + ICE_AGENT_KEEPALIVE_MS;
    return HAL_OK;
}

int ice_agent_poll(ice_agent *a, hal_u32 now_ms, ice_agent_send_fn send_cb,
                   void *user)
{
    unsigned int i;
    char username[140];

    if (a == NULL || !a->ready) return HAL_ERR_INVAL;
    if (a->selected) {
        if (send_cb != NULL && (a->keepalive_next_ms == 0u
                                || (hal_s32)(now_ms - a->keepalive_next_ms) >= 0))
            return send_keepalive(a, now_ms, send_cb, user);
        return HAL_OK;
    }
    if ((!a->controlling && !a->relay_checks) || !a->remote_known || send_cb == NULL)
        return HAL_OK;

    for (i = 0u; i < a->check_count; i++) {
        ice_agent_check *check = &a->checks[i];
        ice_stun_request req;
        hal_u8 packet[ICE_STUN_MAX_MESSAGE];
        hal_size packet_len;
        int rc;

        /* A relay can answer registration well before the peer is ready.
         * Preserve fast initial checks, then probe at most once per second
         * through the remaining setup window. */
        unsigned int limit = a->relay_checks ? 18u : ICE_AGENT_MAX_ATTEMPTS;
        if (check->valid || check->attempts >= limit) continue;
        if (check->attempts != 0u && (hal_s32)(now_ms - check->next_ms) < 0) continue;

        if (!check->have_tx) {
            rc = hal_random(check->tx, sizeof(check->tx));
            if (rc != HAL_OK) return rc;
            check->have_tx = 1;
        }
        strcpy(username, a->remote_ufrag);
        strcat(username, ":");
        strcat(username, a->local_ufrag);
        memset(&req, 0, sizeof(req));
        memcpy(req.transaction, check->tx, sizeof(req.transaction));
        req.username = username;
        req.password = a->remote_pwd;
        req.priority = a->local.priority;
        memcpy(req.tiebreaker, a->tiebreaker, sizeof(req.tiebreaker));
        req.controlling = a->controlling;
        req.use_candidate = a->controlling;
        rc = ice_stun_build_request(&req, packet, sizeof(packet), &packet_len);
        if (rc != HAL_OK) return rc;
        a->packet_tag = check->tag;
        rc = stun_send(send_cb, user, &check->remote, packet, packet_len);
        if (rc != HAL_OK) return rc;
        check->attempts++;
        check->next_ms = now_ms + (a->relay_checks && check->attempts >= 4u
                                   ? 1000u : ICE_AGENT_RTO_MS);
    }
    return HAL_OK;
}

int ice_agent_handle_datagram(ice_agent *a, const hal_addr *from,
                              const hal_u8 *data, hal_size len, hal_u32 now_ms,
                              ice_agent_send_fn send_cb, void *user)
{
    ice_stun_message msg;
    unsigned int i;
    char expected[140];
    int rc;

    if (a == NULL || !a->ready || from == NULL || data == NULL) return HAL_ERR_INVAL;
    if (!ice_stun_is_message(data, len)) return HAL_ERR_UNSUPPORTED;
    rc = ice_stun_parse(data, len, &msg);
    if (rc != HAL_OK) return rc;

    if (msg.is_request) {
        if (!a->remote_known || send_cb == NULL || !msg.has_username
            || !msg.has_integrity || !msg.has_fingerprint)
            return HAL_ERR_INVAL;
        strcpy(expected, a->local_ufrag);
        strcat(expected, ":");
        strcat(expected, a->remote_ufrag);
        if (strcmp(expected, msg.username) != 0) return HAL_ERR_INVAL;
        if (ice_stun_verify(data, len, a->local_pwd) != HAL_OK) return HAL_ERR_INVAL;
        {
            hal_u8 response[ICE_STUN_MAX_MESSAGE];
            hal_size response_len;
            rc = ice_stun_build_response(msg.transaction, from, a->local_pwd,
                                         response, sizeof(response), &response_len);
            if (rc != HAL_OK) return rc;
            rc = stun_send(send_cb, user, from, response, response_len);
            if (rc != HAL_OK) return rc;
        }
        ++a->requests;
        if (msg.use_candidate && !a->controlling && msg.has_role && msg.controlling) {
            a->selected = 1;
            a->selected_remote = *from;
        }
        return HAL_OK;
    }

    if (!msg.is_success || !a->remote_known || send_cb == NULL)
        return HAL_ERR_INVAL;
    if (ice_stun_verify(data, len, a->remote_pwd) != HAL_OK) return HAL_ERR_INVAL;
    for (i = 0u; i < a->check_count; i++) {
        ice_agent_check *check = &a->checks[i];
        if (check->have_tx && check->tag == a->packet_tag && addr_equal(&check->remote, from) &&
            memcmp(check->tx, msg.transaction, ICE_STUN_TX_LEN) == 0) {
            ++a->successes;
            check->valid = 1;
            if (a->controlling) {
                a->selected = 1;
                a->selected_remote = *from;
            }
            (void)now_ms;
            return HAL_OK;
        }
    }
    return HAL_ERR_INVAL;
}

int ice_agent_is_selected(const ice_agent *a, hal_addr *remote_out)
{
    if (a == NULL || !a->selected) return 0;
    if (remote_out != NULL) *remote_out = a->selected_remote;
    return 1;
}
