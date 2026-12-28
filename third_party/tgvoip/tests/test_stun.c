/*
 * ICE candidate/STUN tests.  The request and response fixtures are Pion stun
 * output (v3.1.6), so the attribute order, SHA-1 HMAC, CRC32 fingerprint and
 * XOR-MAPPED-ADDRESS encoding are checked against an independent stack.
 */
#include "ice_stun.h"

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

#define REQUEST_HEX "000100542112a4429bc3f46a0754cef152165bde0006001763616c6c656555667261673a63616c6c657255667261670000250000802a00080102030405060708002400047e7f1eff000800141b009fffe2a54ec9bbe97bd8a4061598ed166a7180280004772c29d8"
#define RESPONSE_HEX "0101002c2112a4429bc3f46a0754cef152165bde002000080001e242e112a643000800142f45ddf786c396deb0fe33b6f09eca35ad36309280280004493fe16f"

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *hex, hal_u8 *out, hal_size cap)
{
    hal_size n = 0u;
    int hi;
    int lo;

    while (hex[0] != '\0') {
        if (hex[1] == '\0') return -1;
        hi = hex_value(hex[0]);
        lo = hex_value(hex[1]);
        if (hi < 0 || lo < 0 || n >= cap) return -1;
        out[n++] = (hal_u8)((hi << 4) | lo);
        hex += 2;
    }
    return (int)n;
}

static int parse_candidate(const char *sdp, ice_candidate *c)
{
    return ice_candidate_parse(sdp, c);
}

int main(void)
{
    hal_u8 request[ICE_STUN_MAX_MESSAGE];
    hal_u8 response[ICE_STUN_MAX_MESSAGE];
    hal_u8 built[ICE_STUN_MAX_MESSAGE];
    hal_u8 tampered[ICE_STUN_MAX_MESSAGE];
    hal_u8 tx[ICE_STUN_TX_LEN];
    hal_size request_len;
    hal_size response_len;
    hal_size built_len;
    ice_stun_request req;
    ice_stun_message parsed;
    ice_candidate candidate;
    ice_candidate local;
    ice_candidate reparsed;
    hal_addr mapped;
    hal_addr host;
    char formatted[ICE_CANDIDATE_MAX_LEN + 1u];
    char expected[ICE_CANDIDATE_MAX_LEN + 1u];
    hal_size formatted_len;
    int n;

    hex_decode("9bc3f46a0754cef152165bde", tx, sizeof(tx));
    request_len = (hal_size)hex_decode(REQUEST_HEX, request, sizeof(request));
    response_len = (hal_size)hex_decode(RESPONSE_HEX, response, sizeof(response));
    CHECK(request_len == 104u && response_len == 64u, "Pion fixture lengths");

    memset(&req, 0, sizeof(req));
    memcpy(req.transaction, tx, sizeof(tx));
    req.username = "calleeUfrag:callerUfrag";
    req.password = "sharedPwd";
    req.priority = 2122260223u;
    memcpy(req.tiebreaker, "\x01\x02\x03\x04\x05\x06\x07\x08", 8u);
    req.controlling = 1;
    req.use_candidate = 1;
    CHECK(ice_stun_build_request(&req, built, sizeof(built), &built_len) == HAL_OK,
          "build request");
    CHECK(built_len == request_len && memcmp(built, request, request_len) == 0,
          "request matches Pion bytes");
    CHECK(ice_stun_parse(request, request_len, &parsed) == HAL_OK && parsed.is_request
          && !parsed.is_success, "parse request");
    CHECK(strcmp(parsed.username, "calleeUfrag:callerUfrag") == 0, "username");
    CHECK(parsed.priority == 2122260223u && parsed.has_priority, "priority");
    CHECK(parsed.has_role && parsed.controlling && parsed.tiebreaker[0] == 1
          && parsed.tiebreaker[7] == 8, "controlling tiebreaker");
    CHECK(parsed.use_candidate, "use-candidate");
    CHECK(parsed.has_integrity && parsed.has_fingerprint, "integrity and fingerprint present");
    CHECK(memcmp(parsed.transaction, tx, sizeof(tx)) == 0, "transaction id");
    CHECK(ice_stun_verify(request, request_len, "sharedPwd") == HAL_OK, "request verifies");
    CHECK(ice_stun_verify(request, request_len, "wrongPwd") != HAL_OK, "wrong password rejected");

    memcpy(tampered, request, request_len);
    tampered[request_len - 1u] ^= 0x01u;
    CHECK(ice_stun_verify(tampered, request_len, "sharedPwd") != HAL_OK, "tampered fingerprint rejected");

    memset(&mapped, 0, sizeof(mapped));
    mapped.family = HAL_ADDR_IPV4;
    mapped.ip[0] = 192u; mapped.ip[1] = 0u; mapped.ip[2] = 2u; mapped.ip[3] = 1u;
    mapped.port = 50000u;
    CHECK(ice_stun_build_response(tx, &mapped, "sharedPwd", built, sizeof(built), &built_len)
          == HAL_OK && built_len == response_len
          && memcmp(built, response, response_len) == 0, "response matches Pion bytes");
    CHECK(ice_stun_parse(response, response_len, &parsed) == HAL_OK && parsed.is_success
          && parsed.has_xor_mapped, "parse response");
    CHECK(parsed.xor_mapped.family == HAL_ADDR_IPV4 && parsed.xor_mapped.port == 50000u
          && parsed.xor_mapped.ip[0] == 192u && parsed.xor_mapped.ip[3] == 1u,
          "xor-mapped address");
    CHECK(ice_stun_verify(response, response_len, "sharedPwd") == HAL_OK, "response verifies");

    req.controlling = 0;
    req.use_candidate = 0;
    CHECK(ice_stun_build_request(&req, built, sizeof(built), &built_len) == HAL_OK
          && ice_stun_parse(built, built_len, &parsed) == HAL_OK
          && parsed.has_role && !parsed.controlling && !parsed.use_candidate,
          "controlled request without use-candidate");
    CHECK(ice_stun_verify(built, built_len, "sharedPwd") == HAL_OK, "controlled request verifies");

    CHECK(parse_candidate("candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host", &candidate)
          == HAL_OK, "parse host candidate");
    CHECK(strcmp(candidate.foundation, "1") == 0 && candidate.component == 1
          && strcmp(candidate.transport, "udp") == 0 && candidate.priority == 2122260223u
          && strcmp(candidate.type, "host") == 0 && candidate.addr.port == 50000u
          && candidate.addr.ip[0] == 192u, "host candidate fields");
    CHECK(parse_candidate("candidate:2 1 udp 1686052607 198.51.100.7 3478 typ srflx raddr 10.0.0.2 rport 50000",
          &candidate) == HAL_OK && strcmp(candidate.type, "srflx") == 0
          && candidate.addr.port == 3478u, "srflx candidate with extensions");
    CHECK(parse_candidate("a=candidate:3 1 udp 1 192.0.2.9 9000 typ host", &candidate) == HAL_OK,
          "a= prefixed candidate");
    CHECK(parse_candidate("candidate:1 1 tcp 1 192.0.2.1 50000 typ host", &candidate) != HAL_OK,
          "non-UDP candidate rejected");
    CHECK(parse_candidate("candidate:1 1 udp 1 2001:db8::1 50000 typ host", &candidate)
          == HAL_ERR_UNSUPPORTED, "IPv6 candidate deferred");
    CHECK(parse_candidate("candidate:1 1 udp 1 reflector-1-x.reflector 50000 typ relay", &candidate)
          == HAL_ERR_UNSUPPORTED, "reflector hostname deferred");

    memset(&host, 0, sizeof(host));
    host.family = HAL_ADDR_IPV4;
    host.port = 50000u;
    host.ip[0] = 192u; host.ip[1] = 0u; host.ip[2] = 2u; host.ip[3] = 10u;
    CHECK(ice_candidate_host(&local, "1", &host) == HAL_OK, "build host candidate");
    CHECK(strcmp(local.type, "host") == 0 && strcmp(local.transport, "udp") == 0
          && local.component == 1 && local.priority
             == ice_candidate_priority(ICE_CANDIDATE_TYPE_HOST, ICE_LOCAL_PREFERENCE, 1),
          "host candidate fields");
    CHECK(local.priority == 0x7effffffu, "host priority formula");
    CHECK(ice_candidate_format(&local, formatted, sizeof(formatted), &formatted_len) == HAL_OK,
          "format host candidate");
    n = sprintf(expected, "candidate:1 1 udp %lu 192.0.2.10 50000 typ host",
                (unsigned long)local.priority);
    CHECK(n > 0 && strcmp(formatted, expected) == 0, "formatted candidate text");
    CHECK(parse_candidate(formatted, &reparsed) == HAL_OK
          && strcmp(reparsed.foundation, local.foundation) == 0
          && reparsed.priority == local.priority && reparsed.addr.port == 50000u
          && reparsed.addr.ip[3] == 10u, "formatted candidate reparses");

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d ICE/STUN checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d ICE candidate/STUN checks\n", checks_run);
    return 0;
}
