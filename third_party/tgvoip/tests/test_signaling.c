/* tgcalls V2 JSON signaling codec tests against gotd fixtures. */
#include "call_signaling.h"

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

static char expected_initial[2048];
static char expected_candidates[2048];
static char expected_media[2048];
static char expected_negotiate[2048];

static void load_fixtures(const char *path)
{
    FILE *f;
    char line[4096];
    char *eq;

    f = fopen(path, "r");
    if (f == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        checks_failed++;
        return;
    }
    while (fgets(line, sizeof(line), f) != NULL) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
        eq = strchr(line, '=');
        if (eq == NULL) continue;
        *eq = '\0';
        if (strcmp(line, "initial") == 0) strcpy(expected_initial, eq + 1);
        else if (strcmp(line, "candidates") == 0) strcpy(expected_candidates, eq + 1);
        else if (strcmp(line, "media") == 0) strcpy(expected_media, eq + 1);
        else if (strcmp(line, "negotiate") == 0) strcpy(expected_negotiate, eq + 1);
    }
    fclose(f);
}

static int parse_ok(const char *json, call_signal_message *m)
{
    int rc = call_signal_parse(json, (hal_size)strlen(json), m);
    return rc == HAL_OK;
}

int main(int argc, char **argv)
{
    char buf[4096];
    char small[16];
    char escaped_initial[2048];
    call_signal_message m;
    call_signal_message m2;
    const char *candidates[2];
    const char *unknown = "{\"@type\":\"SomethingNew\",\"x\":1}";
    const char *broken = "{\"@type\":\"InitialSetup\"";
    const char *no_type = "{\"ufrag\":\"x\",\"pwd\":\"y\"}";
    const char *no_fp = "{\"@type\":\"InitialSetup\",\"ufrag\":\"x\",\"pwd\":\"y\",\"fingerprints\":[]}";
    const char *with_escapes = "{\"@type\":\"InitialSetup\",\"ufrag\":\"u\\\"x\",\"pwd\":\"p\\\\y\",\"fingerprints\":[{\"hash\":\"sha-256\",\"setup\":\"actpass\",\"fingerprint\":\"AA:BB\"}]}";
    char long_sdp[CALL_SIGNAL_MAX_SDP + 2];
    const char *long_cand[1];
    hal_size out_len = 0;

    load_fixtures((argc > 1) ? argv[1] : "tests/vectors/signaling_golden.txt");

    /* Builders must produce byte-for-byte the gotd reference JSON. */
    CHECK(call_signal_build_initial_setup("ufrag-X", "pwd-X", "sha-256", "actpass",
                                          "AA:BB:CC", HAL_FALSE, buf, sizeof(buf), &out_len) == HAL_OK,
          "build InitialSetup");
    CHECK(strcmp(buf, expected_initial) == 0 && out_len == strlen(expected_initial),
          "InitialSetup matches gotd bytes");
    CHECK(parse_ok(buf, &m) && m.kind == CALL_SIGNAL_KIND_INITIAL_SETUP, "parse InitialSetup");
    CHECK(strcmp(m.u.initial.ufrag, "ufrag-X") == 0, "ufrag");
    CHECK(strcmp(m.u.initial.pwd, "pwd-X") == 0, "pwd");
    CHECK(m.u.initial.renomination == 0, "renomination");
    CHECK(m.u.initial.fingerprint_count == 1, "fingerprint count");
    CHECK(strcmp(m.u.initial.fingerprints[0].hash, "sha-256") == 0, "fingerprint hash");
    CHECK(strcmp(m.u.initial.fingerprints[0].setup, "actpass") == 0, "fingerprint setup");
    CHECK(strcmp(m.u.initial.fingerprints[0].fingerprint, "AA:BB:CC") == 0, "fingerprint value");

    candidates[0] = "candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host";
    candidates[1] = "candidate:2 1 udp 2122260223 2001:db8::1 50001 typ host";
    CHECK(call_signal_build_candidates(candidates, 2u, buf, sizeof(buf), &out_len) == HAL_OK,
          "build Candidates");
    CHECK(strcmp(buf, expected_candidates) == 0 && out_len == strlen(expected_candidates),
          "Candidates matches gotd bytes");
    CHECK(parse_ok(buf, &m) && m.kind == CALL_SIGNAL_KIND_CANDIDATES, "parse Candidates");
    CHECK(m.u.candidates.count == 2, "candidate count");
    CHECK(strcmp(m.u.candidates.sdp[0], candidates[0]) == 0, "candidate 0");
    CHECK(strcmp(m.u.candidates.sdp[1], candidates[1]) == 0, "candidate 1");

    CHECK(call_signal_build_media_state(HAL_TRUE, HAL_FALSE, "inactive", 0, "inactive",
                                        buf, sizeof(buf), &out_len) == HAL_OK,
          "build MediaState");
    CHECK(strcmp(buf, expected_media) == 0 && out_len == strlen(expected_media),
          "MediaState matches gotd bytes");
    CHECK(parse_ok(buf, &m) && m.kind == CALL_SIGNAL_KIND_MEDIA_STATE, "parse MediaState");
    CHECK(m.u.media.muted == 1 && m.u.media.low_battery == 0, "MediaState bools");
    CHECK(strcmp(m.u.media.video_state, "inactive") == 0, "MediaState video");
    CHECK(m.u.media.video_rotation == 0, "MediaState rotation");
    CHECK(strcmp(m.u.media.screencast_state, "inactive") == 0, "MediaState screencast");

    CHECK(call_signal_build_negotiate("12345", 1111u, 2222u, buf, sizeof(buf), &out_len)
          == HAL_OK, "build NegotiateChannels");
    CHECK(strcmp(buf, expected_negotiate) == 0 && out_len == strlen(expected_negotiate),
          "NegotiateChannels matches gotd bytes");
    CHECK(parse_ok(buf, &m) && m.kind == CALL_SIGNAL_KIND_NEGOTIATE_CHANNELS,
          "parse NegotiateChannels");
    CHECK(strcmp(m.u.negotiate.exchange_id, "12345") == 0, "negotiate exchange id");
    CHECK(m.u.negotiate.content_count == 2, "content count");
    CHECK(strcmp(m.u.negotiate.contents[0].type, "audio") == 0
          && m.u.negotiate.contents[0].ssrc == 1111u, "audio content");
    CHECK(m.u.negotiate.contents[0].payload_count == 1, "audio payload count");
    CHECK(m.u.negotiate.contents[0].payloads[0].id == 111
          && strcmp(m.u.negotiate.contents[0].payloads[0].name, "opus") == 0, "opus payload");
    CHECK(m.u.negotiate.contents[0].payloads[0].clockrate == 48000
          && m.u.negotiate.contents[0].payloads[0].channels == 2, "opus rates");
    CHECK(m.u.negotiate.contents[0].payloads[0].feedback_count == 1
          && strcmp(m.u.negotiate.contents[0].payloads[0].feedback[0].type, "transport-cc") == 0
          && m.u.negotiate.contents[0].payloads[0].feedback[0].subtype[0] == '\0',
          "audio feedback");
    CHECK(m.u.negotiate.contents[0].payloads[0].minptime == 10
          && m.u.negotiate.contents[0].payloads[0].useinbandfec == 1, "opus fmtp");
    CHECK(strcmp(m.u.negotiate.contents[1].type, "video") == 0
          && m.u.negotiate.contents[1].ssrc == 2222u, "video content");
    CHECK(m.u.negotiate.contents[1].payload_count == 1
          && m.u.negotiate.contents[1].payloads[0].id == 100
          && strcmp(m.u.negotiate.contents[1].payloads[0].name, "VP8") == 0, "VP8 payload");
    CHECK(m.u.negotiate.contents[1].payloads[0].feedback_count == 5, "video feedback count");
    CHECK(strcmp(m.u.negotiate.contents[1].payloads[0].feedback[2].type, "ccm") == 0
          && strcmp(m.u.negotiate.contents[1].payloads[0].feedback[2].subtype, "fir") == 0,
          "video ccm/fir");
    CHECK(strcmp(m.u.negotiate.contents[1].payloads[0].feedback[4].type, "nack") == 0
          && strcmp(m.u.negotiate.contents[1].payloads[0].feedback[4].subtype, "pli") == 0,
          "video nack/pli");

    CHECK(call_signal_build_audio_answer("47", 3333u, 109, buf, sizeof(buf), &out_len) == HAL_OK
          && parse_ok(buf, &m) && m.u.negotiate.content_count == 1
          && !strcmp(m.u.negotiate.exchange_id, "47")
          && m.u.negotiate.contents[0].ssrc == 3333u
          && m.u.negotiate.contents[0].payloads[0].id == 109, "echo peer audio IDs");
    CHECK(call_signal_build_audio_answer("47", 3333u, 128, buf, sizeof(buf), &out_len)
          == HAL_ERR_INVAL, "invalid dynamic payload");
    CHECK(parse_ok("{\"@type\":\"NegotiateChannels\",\"exchangeId\":\"47\",\"contents\":["
                   "{\"type\":\"audio\",\"ssrc\":\"3333\",\"payloadTypes\":["
                   "{\"id\":0,\"name\":\"PCMU\",\"clockrate\":8000},"
                   "{\"id\":8,\"name\":\"PCMA\",\"clockrate\":8000},"
                   "{\"id\":109,\"name\":\"OPUS\",\"clockrate\":48000,\"channels\":2}]}]}", &m)
          && call_signal_is_opus(&m.u.negotiate.contents[0].payloads[0]),
          "retain Opus beyond first two codecs");

    /* The reference JSON itself must decode to the same values. */
    CHECK(parse_ok(expected_initial, &m2) && m2.u.initial.fingerprint_count == 1,
          "decode fixture InitialSetup");
    CHECK(parse_ok(expected_candidates, &m2) && m2.u.candidates.count == 2,
          "decode fixture Candidates");
    CHECK(parse_ok(expected_negotiate, &m2) && m2.u.negotiate.content_count == 2,
          "decode fixture NegotiateChannels");

    /* JSON escaping round-trip, unknown type, malformed inputs and limits. */
    CHECK(call_signal_build_initial_setup("u\"x", "p\\y", "sha-256", "actpass",
                                          "AA:BB", HAL_FALSE, escaped_initial,
                                          sizeof(escaped_initial), NULL) == HAL_OK,
          "build escaped InitialSetup");
    CHECK(parse_ok(escaped_initial, &m) && strcmp(m.u.initial.ufrag, "u\"x") == 0
          && strcmp(m.u.initial.pwd, "p\\y") == 0, "escaped strings round-trip");
    CHECK(parse_ok(with_escapes, &m) && strcmp(m.u.initial.ufrag, "u\"x") == 0
          && strcmp(m.u.initial.pwd, "p\\y") == 0, "parse reference escapes");
    CHECK(call_signal_parse(unknown, (hal_size)strlen(unknown), &m) == HAL_OK
          && m.kind == CALL_SIGNAL_KIND_UNKNOWN, "unknown type is ignored");
    CHECK(call_signal_parse(broken, (hal_size)strlen(broken), &m) != HAL_OK, "broken JSON rejected");
    CHECK(call_signal_parse(no_type, (hal_size)strlen(no_type), &m) != HAL_OK, "missing @type rejected");
    CHECK(call_signal_parse(no_fp, (hal_size)strlen(no_fp), &m) != HAL_OK, "no fingerprint rejected");
    CHECK(call_signal_parse("[]", 2u, &m) != HAL_OK, "non-object rejected");
    CHECK(call_signal_build_candidates(candidates, 2u, small, sizeof(small), &out_len)
          != HAL_OK, "small output buffer rejected");
    memset(long_sdp, 'a', CALL_SIGNAL_MAX_SDP + 1u);
    long_sdp[CALL_SIGNAL_MAX_SDP + 1u] = '\0';
    long_cand[0] = long_sdp;
    CHECK(call_signal_build_candidates(long_cand, 1u, buf, sizeof(buf), &out_len) != HAL_OK,
          "overlong candidate rejected");

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d signaling checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d signaling checks against gotd fixtures and edge cases\n", checks_run);
    return 0;
}
