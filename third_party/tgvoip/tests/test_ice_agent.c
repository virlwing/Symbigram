/* Minimal ICE agent tests over an in-memory packet transport. */
#include "ice_agent.h"
#include "hal_sim.h"

#include <stdio.h>
#include <string.h>

static int checks_run;
static int checks_failed;

static void check(int ok, const char *message, int line)
{
    checks_run++;
    if (!ok) {
        checks_failed++;
        fprintf(stderr, "FAIL (line %d): %s\n", line, message);
    }
}

#define CHECK(cond, msg) check((cond) ? 1 : 0, (msg), __LINE__)
#define QMAX 8

typedef struct test_ep {
    ice_agent agent;
    ice_candidate local;
    hal_u8 packets[QMAX][ICE_STUN_MAX_MESSAGE];
    hal_addr dests[QMAX];
    hal_size lens[QMAX];
    int count;
    int overflow;
} test_ep;

static int queue_send(void *user, const hal_addr *to, const void *data, hal_size len)
{
    test_ep *e = (test_ep *)user;
    if (e->count >= QMAX || len > ICE_STUN_MAX_MESSAGE) {
        e->overflow = 1;
        return HAL_ERR_NOMEM;
    }
    memcpy(e->packets[e->count], data, len);
    e->dests[e->count] = *to;
    e->lens[e->count] = len;
    e->count++;
    return HAL_OK;
}

static void make_addr(hal_addr *a, int last, hal_u16 port)
{
    memset(a, 0, sizeof(*a));
    a->family = HAL_ADDR_IPV4;
    a->ip[0] = 10u; a->ip[1] = 0u; a->ip[2] = 0u; a->ip[3] = (hal_u8)last;
    a->port = port;
}

static int init_ep(test_ep *e, int controlling, const char *ufrag, const char *pwd,
                   int last, hal_u16 port, hal_u8 tie)
{
    ice_agent_config cfg;
    hal_addr addr;

    memset(e, 0, sizeof(*e));
    make_addr(&addr, last, port);
    if (ice_candidate_host(&e->local, "1", &addr) != HAL_OK) return HAL_ERR_INVAL;
    memset(&cfg, 0, sizeof(cfg));
    cfg.controlling = controlling;
    cfg.local_ufrag = ufrag;
    cfg.local_pwd = pwd;
    memset(cfg.tiebreaker, tie, sizeof(cfg.tiebreaker));
    cfg.local = e->local;
    return ice_agent_init(&e->agent, &cfg);
}

static int deliver(test_ep *from, test_ep *to, hal_u32 now)
{
    int i;
    int rc;

    for (i = 0; i < from->count; i++) {
        rc = ice_agent_handle_datagram(&to->agent, &from->local.addr,
                                       from->packets[i], from->lens[i], now,
                                       queue_send, to);
        if (rc != HAL_OK) return rc;
    }
    from->count = 0;
    return HAL_OK;
}

int main(void)
{
    test_ep a;
    test_ep b;
    test_ep c;
    test_ep d;
    test_ep e;
    hal_addr selected;
    hal_u8 badtx[ICE_STUN_TX_LEN];
    ice_stun_request badreq;
    hal_u8 badpkt[ICE_STUN_MAX_MESSAGE];
    hal_size badlen;
    ice_stun_message keepmsg;
    int i;

    hal_sim_reset();
    CHECK(init_ep(&a, 1, "aU", "aPwd", 1, 40000u, 0x11u) == HAL_OK, "init controlling A");
    CHECK(init_ep(&b, 0, "bU", "bPwd", 2, 40001u, 0x22u) == HAL_OK, "init controlled B");
    CHECK(ice_agent_set_remote(&a.agent, "bU", "bPwd") == HAL_OK
          && ice_agent_set_remote(&b.agent, "aU", "aPwd") == HAL_OK, "remote credentials");
    CHECK(ice_agent_add_remote_candidate(&a.agent, &b.local) == HAL_OK
          && ice_agent_add_remote_candidate(&b.agent, &a.local) == HAL_OK,
          "add remote candidates");
    CHECK(ice_agent_poll(&b.agent, 1000u, queue_send, &b) == HAL_OK && b.count == 0,
          "controlled agent sends no checks");
    CHECK(ice_agent_poll(&a.agent, 1000u, queue_send, &a) == HAL_OK && a.count == 1,
          "controlling agent sends one check");
    CHECK(ice_agent_is_selected(&a.agent, NULL) == 0, "A not selected before response");
    CHECK(deliver(&a, &b, 1000u) == HAL_OK && b.count == 1, "B answers with one success");
    CHECK(ice_agent_is_selected(&b.agent, &selected) == 1
          && selected.port == a.local.addr.port
          && selected.ip[3] == a.local.addr.ip[3], "B selected A");
    CHECK(deliver(&b, &a, 1000u) == HAL_OK && a.count == 0, "A accepts B success");
    CHECK(ice_agent_is_selected(&a.agent, &selected) == 1
          && selected.port == b.local.addr.port
          && selected.ip[3] == b.local.addr.ip[3], "A selected B");
    CHECK(!a.overflow && !b.overflow, "queues did not overflow");

    /* After nomination both sides keep the NAT mapping alive with a STUN
     * Binding request; no new check is generated within 5 seconds. */
    CHECK(ice_agent_poll(&a.agent, 2000u, queue_send, &a) == HAL_OK && a.count == 1,
          "A sends one keepalive after selection");
    CHECK(a.count == 1 && ice_stun_parse(a.packets[0], a.lens[0], &keepmsg) == HAL_OK
          && keepmsg.is_request && !keepmsg.use_candidate && keepmsg.has_username
          && keepmsg.has_integrity && keepmsg.has_fingerprint,
          "keepalive is an authenticated Binding request without nomination");
    CHECK(ice_agent_poll(&a.agent, 6999u, queue_send, &a) == HAL_OK && a.count == 1,
          "no keepalive before the 5 s interval");
    CHECK(ice_agent_poll(&a.agent, 7000u, queue_send, &a) == HAL_OK && a.count == 2,
          "next keepalive after 5 s");
    CHECK(ice_agent_handle_datagram(&b.agent, &a.local.addr, a.packets[0], a.lens[0],
                                    2000u, queue_send, &b) == HAL_OK && b.count == 1,
          "controlled peer answers the keepalive");

    /* Retransmission is timer-driven and uses the same pending check. */
    hal_sim_reset();
    CHECK(init_ep(&c, 1, "cU", "cPwd", 3, 40002u, 0x33u) == HAL_OK
          && init_ep(&d, 0, "dU", "dPwd", 4, 40003u, 0x44u) == HAL_OK, "init second pair");
    CHECK(ice_agent_set_remote(&c.agent, "dU", "dPwd") == HAL_OK
          && ice_agent_add_remote_candidate(&c.agent, &d.local) == HAL_OK,
          "second pair remote setup");
    CHECK(ice_agent_poll(&c.agent, 1000u, queue_send, &c) == HAL_OK && c.count == 1,
          "first check");
    CHECK(ice_agent_poll(&c.agent, 1050u, queue_send, &c) == HAL_OK && c.count == 1,
          "no check before RTO");
    CHECK(ice_agent_poll(&c.agent, 1100u, queue_send, &c) == HAL_OK && c.count == 2,
          "retransmit after RTO");

    /* Both tags share an IP and port. A valid reply on the other tag
     * cannot select the wrong interface. Controlled probes never nominate. */
    CHECK(init_ep(&c, 1, "cU", "cPwd", 3, 40002u, 0x33u) == HAL_OK &&
          init_ep(&d, 0, "dU", "dPwd", 4, 40003u, 0x44u) == HAL_OK &&
          ice_agent_set_remote(&c.agent, "dU", "dPwd") == HAL_OK &&
          ice_agent_set_remote(&d.agent, "cU", "cPwd") == HAL_OK,
          "init relay endpoints");
    c.agent.relay_checks = d.agent.relay_checks = 1;
    CHECK(ice_agent_add_tagged_candidate(&c.agent, &d.local, 11) == HAL_OK &&
          ice_agent_add_tagged_candidate(&c.agent, &d.local, 22) == HAL_OK &&
          ice_agent_add_tagged_candidate(&d.agent, &c.local, 33) == HAL_OK,
          "two tags share one relay address");
    CHECK(ice_agent_poll(&d.agent, 0, queue_send, &d) == HAL_OK && d.count == 1 &&
          ice_stun_parse(d.packets[0], d.lens[0], &keepmsg) == HAL_OK &&
          !keepmsg.use_candidate && !keepmsg.controlling, "controlled relay probe");
    c.agent.packet_tag = 11;
    CHECK(deliver(&d, &c, 10) == HAL_OK && deliver(&c, &d, 20) == HAL_OK &&
          !c.agent.selected && !d.agent.selected && d.agent.successes == 1,
          "controlled success alone never selects");
    CHECK(ice_agent_poll(&c.agent, 30, queue_send, &c) == HAL_OK && c.count == 2,
          "probe both interfaces independently");
    CHECK(ice_agent_handle_datagram(&d.agent, &c.local.addr, c.packets[0], c.lens[0],
          40, queue_send, &d) == HAL_OK && d.count == 1 && d.agent.selected,
          "controlling nomination selects at controlled end");
    CHECK(c.agent.packet_tag == 22 && ice_agent_handle_datagram(&c.agent, &d.local.addr,
          d.packets[0], d.lens[0], 50, queue_send, &c) == HAL_ERR_INVAL && !c.agent.selected,
          "reject a valid reply carried on the wrong tag");
    c.agent.packet_tag = 11;
    CHECK(deliver(&d, &c, 60) == HAL_OK && c.agent.selected && c.agent.successes == 1,
          "same reply selects its actual tag");

    /* A request with bad integrity must be dropped without a reply. */
    hal_sim_reset();
    CHECK(init_ep(&e, 0, "eU", "ePwd", 5, 40004u, 0x55u) == HAL_OK, "init controlled E");
    CHECK(ice_agent_set_remote(&e.agent, "aU", "aPwd") == HAL_OK, "E remote credentials");
    memcpy(badtx, "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c", sizeof(badtx));
    memset(&badreq, 0, sizeof(badreq));
    memcpy(badreq.transaction, badtx, sizeof(badtx));
    badreq.username = "eU:aU";
    badreq.password = "wrongPwd";
    badreq.priority = 100u;
    badreq.controlling = 1;
    badreq.use_candidate = 1;
    CHECK(ice_stun_build_request(&badreq, badpkt, sizeof(badpkt), &badlen) == HAL_OK,
          "build bad-integrity request");
    CHECK(ice_agent_handle_datagram(&e.agent, &a.local.addr, badpkt, badlen, 1000u,
                                    queue_send, &e) != HAL_OK && e.count == 0,
          "bad integrity request dropped");
    CHECK(ice_agent_is_selected(&e.agent, NULL) == 0, "bad request does not select");
    /* Non-STUN datagrams are reported for demultiplexing to DTLS. */
    for (i = 0; i < 8; i++) badpkt[i] = 0x16u;
    CHECK(ice_agent_handle_datagram(&e.agent, &a.local.addr, badpkt, 8u, 1000u,
                                    queue_send, &e) == HAL_ERR_UNSUPPORTED,
          "non-STUN datagram reported as unsupported");

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d ICE-agent checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d ICE-agent checks\n", checks_run);
    return 0;
}
