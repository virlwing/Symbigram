/*
 * tgcalls V2 JSON control messages.  Strict C89; jsmn is compiled into this
 * translation unit with its static API and parent links.
 */
#include "call_signaling.h"

#define JSMN_STATIC
#define JSMN_PARENT_LINKS
#define JSMN_STRICT
#include "../third_party/jsmn/jsmn.h"

#include <string.h>

/* ------------------------------------------------------------------------- */
/* Small checked JSON writer                                                 */
/* ------------------------------------------------------------------------- */

typedef struct js_writer {
    char *buf;
    hal_size cap;
    hal_size len;
    int ok;
} js_writer;

static void jw_init(js_writer *w, char *buf, hal_size cap)
{
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->ok = (buf != NULL && cap > 0) ? 1 : 0;
    if (w->ok) buf[0] = '\0';
}

static void jw_mem(js_writer *w, const char *s, hal_size n)
{
    if (!w->ok) return;
    if (n >= w->cap || w->len > w->cap - 1u - n) {
        w->ok = 0;
        return;
    }
    memcpy(w->buf + w->len, s, n);
    w->len += n;
    w->buf[w->len] = '\0';
}

static void jw_lit(js_writer *w, const char *s)
{
    jw_mem(w, s, (hal_size)strlen(s));
}

static void jw_char(js_writer *w, char c)
{
    jw_mem(w, &c, 1u);
}

static void jw_u32(js_writer *w, hal_u32 v)
{
    char tmp[11];
    int n;

    n = 0;
    do {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v != 0u);
    while (n > 0) jw_char(w, tmp[--n]);
}

static void jw_i32(js_writer *w, int v)
{
    if (v < 0) {
        jw_char(w, '-');
        jw_u32(w, (hal_u32)(-v));
    } else {
        jw_u32(w, (hal_u32)v);
    }
}

static void jw_bool(js_writer *w, hal_bool v)
{
    jw_lit(w, v ? "true" : "false");
}

/* Escape quotes, backslash and controls.  Non-ASCII bytes are passed through
 * as UTF-8, which JSON permits. */
static void jw_str(js_writer *w, const char *s)
{
    const unsigned char *p;
    char hex[6];

    jw_char(w, '"');
    p = (const unsigned char *)s;
    while (*p != 0) {
        unsigned char c = *p++;
        if (c == '"' || c == '\\') {
            jw_char(w, '\\');
            jw_char(w, (char)c);
        } else if (c == '\b') {
            jw_lit(w, "\\b");
        } else if (c == '\f') {
            jw_lit(w, "\\f");
        } else if (c == '\n') {
            jw_lit(w, "\\n");
        } else if (c == '\r') {
            jw_lit(w, "\\r");
        } else if (c == '\t') {
            jw_lit(w, "\\t");
        } else if (c < 0x20u) {
            hex[0] = '\\';
            hex[1] = 'u';
            hex[2] = '0';
            hex[3] = '0';
            hex[4] = (char)((c >> 4) < 10u ? ('0' + (c >> 4)) : ('a' + (c >> 4) - 10u));
            hex[5] = (char)((c & 15u) < 10u ? ('0' + (c & 15u)) : ('a' + (c & 15u) - 10u));
            jw_mem(w, hex, 6u);
        } else {
            jw_char(w, (char)c);
        }
    }
    jw_char(w, '"');
}

static int jw_done(js_writer *w, hal_size *out_len)
{
    if (!w->ok) return HAL_ERR_INVAL;
    if (out_len != NULL) *out_len = w->len;
    return HAL_OK;
}

static int text_fits(const char *s, hal_size max_len_without_nul)
{
    return (s != NULL && strlen(s) <= max_len_without_nul) ? 1 : 0;
}

static int nonempty_fits(const char *s, hal_size max_len_without_nul)
{
    return (text_fits(s, max_len_without_nul) && s[0] != '\0') ? 1 : 0;
}

/* ------------------------------------------------------------------------- */
/* JSON token helpers                                                        */
/* ------------------------------------------------------------------------- */

typedef struct js_doc {
    const char *js;
    jsmntok_t *tokens;
    int count;
    int len;
} js_doc;

static int tok_is(const js_doc *d, int i, jsmntype_t type)
{
    return (i >= 0 && i < d->count && d->tokens[i].type == type) ? 1 : 0;
}

static int tok_equals(const js_doc *d, int i, const char *s)
{
    int n;
    int k;

    if (!tok_is(d, i, JSMN_STRING)) return 0;
    n = d->tokens[i].end - d->tokens[i].start;
    if (n != (int)strlen(s)) return 0;
    for (k = 0; k < n; k++) {
        if (d->js[d->tokens[i].start + k] != s[k]) return 0;
    }
    return 1;
}

/* Index of the value token for a key of an object, or -1. */
static int js_value(const js_doc *d, int object, const char *key)
{
    int i;

    if (!tok_is(d, object, JSMN_OBJECT)) return -1;
    for (i = object + 1; i < d->count; i++) {
        if (d->tokens[i].parent == object && d->tokens[i].type == JSMN_STRING
            && tok_equals(d, i, key)) {
            return (i + 1 < d->count) ? i + 1 : -1;
        }
    }
    return -1;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Copy a JSON string token, unescaping standard escapes and BMP \uXXXX. */
static int copy_tok_string(const js_doc *d, int i, char *out, hal_size cap)
{
    int p;
    int e;
    int n;

    if (cap == 0u || !tok_is(d, i, JSMN_STRING)) return HAL_ERR_INVAL;
    p = d->tokens[i].start;
    e = d->tokens[i].end;
    n = 0;
    while (p < e) {
        unsigned char c = (unsigned char)d->js[p++];
        if (c == '\\') {
            if (p >= e) return HAL_ERR_INVAL;
            c = (unsigned char)d->js[p++];
            if (c == '"' || c == '\\' || c == '/') {
                /* literal */
            } else if (c == 'b') c = '\b';
            else if (c == 'f') c = '\f';
            else if (c == 'n') c = '\n';
            else if (c == 'r') c = '\r';
            else if (c == 't') c = '\t';
            else if (c == 'u') {
                unsigned int cp = 0u;
                int k;
                unsigned char enc[3];

                if (p + 4 > e) return HAL_ERR_INVAL;
                for (k = 0; k < 4; k++) {
                    int v = hex_digit(d->js[p + k]);
                    if (v < 0) return HAL_ERR_INVAL;
                    cp = (cp << 4) | (unsigned int)v;
                }
                p += 4;
                if (cp == 0u || (cp >= 0xd800u && cp <= 0xdfffu)) return HAL_ERR_INVAL;
                if (cp <= 0x7fu) {
                    enc[0] = (unsigned char)cp;
                    n++;
                    if ((hal_size)n >= cap) return HAL_ERR_INVAL;
                    out[n - 1] = (char)enc[0];
                } else if (cp <= 0x7ffu) {
                    enc[0] = (unsigned char)(0xc0u | (cp >> 6));
                    enc[1] = (unsigned char)(0x80u | (cp & 0x3fu));
                    n += 2;
                    if ((hal_size)n >= cap) return HAL_ERR_INVAL;
                    out[n - 2] = (char)enc[0];
                    out[n - 1] = (char)enc[1];
                } else {
                    enc[0] = (unsigned char)(0xe0u | (cp >> 12));
                    enc[1] = (unsigned char)(0x80u | ((cp >> 6) & 0x3fu));
                    enc[2] = (unsigned char)(0x80u | (cp & 0x3fu));
                    n += 3;
                    if ((hal_size)n >= cap) return HAL_ERR_INVAL;
                    out[n - 3] = (char)enc[0];
                    out[n - 2] = (char)enc[1];
                    out[n - 1] = (char)enc[2];
                }
                continue;
            } else {
                return HAL_ERR_INVAL;
            }
        } else if (c < 0x20u) {
            return HAL_ERR_INVAL;
        }
        n++;
        if ((hal_size)n >= cap) return HAL_ERR_INVAL;
        out[n - 1] = (char)c;
    }
    out[n] = '\0';
    return HAL_OK;
}

static int optional_string(js_doc *d, int object, const char *key, char *out,
                           hal_size cap, const char *fallback)
{
    int v = js_value(d, object, key);

    if (v < 0) {
        if (fallback == NULL || !text_fits(fallback, cap - 1u)) return HAL_ERR_INVAL;
        strcpy(out, fallback);
        return HAL_OK;
    }
    return copy_tok_string(d, v, out, cap);
}

static int required_string(js_doc *d, int object, const char *key, char *out, hal_size cap)
{
    int v = js_value(d, object, key);

    if (v < 0) return HAL_ERR_INVAL;
    return copy_tok_string(d, v, out, cap);
}

static int parse_i32_token(const js_doc *d, int i, int *out)
{
    int p;
    int neg = 0;
    hal_u32 v = 0u;

    if (!tok_is(d, i, JSMN_PRIMITIVE)) return HAL_ERR_INVAL;
    p = d->tokens[i].start;
    if (p < d->tokens[i].end && d->js[p] == '-') {
        neg = 1;
        p++;
    }
    if (p >= d->tokens[i].end) return HAL_ERR_INVAL;
    while (p < d->tokens[i].end) {
        char c = d->js[p++];
        if (c < '0' || c > '9') return HAL_ERR_INVAL;
        if (v > 214748364u) return HAL_ERR_INVAL;
        v = v * 10u + (hal_u32)(c - '0');
        if (v > 2147483647u) return HAL_ERR_INVAL;
    }
    *out = neg ? -(int)v : (int)v;
    return HAL_OK;
}

static int optional_i32(js_doc *d, int object, const char *key, int fallback, int *out)
{
    int v = js_value(d, object, key);

    if (v < 0) {
        *out = fallback;
        return HAL_OK;
    }
    return parse_i32_token(d, v, out);
}

static int parse_bool_token(const js_doc *d, int i, int *out)
{
    if (!tok_is(d, i, JSMN_PRIMITIVE)) return HAL_ERR_INVAL;
    if (d->tokens[i].end - d->tokens[i].start == 4
        && memcmp(d->js + d->tokens[i].start, "true", 4) == 0) {
        *out = 1;
        return HAL_OK;
    }
    if (d->tokens[i].end - d->tokens[i].start == 5
        && memcmp(d->js + d->tokens[i].start, "false", 5) == 0) {
        *out = 0;
        return HAL_OK;
    }
    return HAL_ERR_INVAL;
}

static int optional_bool(js_doc *d, int object, const char *key, int fallback, int *out)
{
    int v = js_value(d, object, key);

    if (v < 0) {
        *out = fallback;
        return HAL_OK;
    }
    return parse_bool_token(d, v, out);
}

static int parse_u32_string(const char *s, hal_u32 *out)
{
    hal_u32 v = 0u;
    const char *p = s;

    if (*p == '\0') return HAL_ERR_INVAL;
    while (*p != '\0') {
        if (*p < '0' || *p > '9') return HAL_ERR_INVAL;
        if (v > 429496729u) return HAL_ERR_INVAL;
        v = v * 10u + (hal_u32)(*p - '0');
        if (v > 4294967295u) return HAL_ERR_INVAL;
        p++;
    }
    *out = v;
    return HAL_OK;
}

/* ------------------------------------------------------------------------- */
/* Message decoders                                                          */
/* ------------------------------------------------------------------------- */

static int parse_initial_setup(js_doc *d, int root, call_signal_initial_setup *msg)
{
    int v;
    int i;
    int n = 0;

    if (required_string(d, root, "ufrag", msg->ufrag, sizeof(msg->ufrag)) != HAL_OK)
        return HAL_ERR_INVAL;
    if (required_string(d, root, "pwd", msg->pwd, sizeof(msg->pwd)) != HAL_OK)
        return HAL_ERR_INVAL;
    if (optional_bool(d, root, "renomination", 0, &msg->renomination) != HAL_OK)
        return HAL_ERR_INVAL;
    v = js_value(d, root, "fingerprints");
    if (!tok_is(d, v, JSMN_ARRAY) || d->tokens[v].size <= 0) return HAL_ERR_INVAL;
    if ((hal_size)d->tokens[v].size > CALL_SIGNAL_MAX_FINGERPRINTS) return HAL_ERR_INVAL;
    for (i = v + 1; i < d->count; i++) {
        int object;
        if (d->tokens[i].parent != v) continue;
        object = i;
        if (!tok_is(d, object, JSMN_OBJECT)) return HAL_ERR_INVAL;
        if (n >= (int)CALL_SIGNAL_MAX_FINGERPRINTS) return HAL_ERR_INVAL;
        if (required_string(d, object, "hash", msg->fingerprints[n].hash,
                            sizeof(msg->fingerprints[n].hash)) != HAL_OK)
            return HAL_ERR_INVAL;
        if (required_string(d, object, "setup", msg->fingerprints[n].setup,
                            sizeof(msg->fingerprints[n].setup)) != HAL_OK)
            return HAL_ERR_INVAL;
        if (required_string(d, object, "fingerprint", msg->fingerprints[n].fingerprint,
                            sizeof(msg->fingerprints[n].fingerprint)) != HAL_OK)
            return HAL_ERR_INVAL;
        n++;
    }
    if (n == 0) return HAL_ERR_INVAL;
    msg->fingerprint_count = n;
    return HAL_OK;
}

static int parse_candidates(js_doc *d, int root, call_signal_candidates *msg)
{
    int v = js_value(d, root, "candidates");
    int i;
    int n = 0;
    int object;

    if (!tok_is(d, v, JSMN_ARRAY)) return HAL_ERR_INVAL;
    if ((hal_size)d->tokens[v].size > CALL_SIGNAL_MAX_CANDIDATES) return HAL_ERR_INVAL;
    for (i = v + 1; i < d->count; i++) {
        if (d->tokens[i].parent != v) continue;
        object = i;
        if (!tok_is(d, object, JSMN_OBJECT)) return HAL_ERR_INVAL;
        if (n >= (int)CALL_SIGNAL_MAX_CANDIDATES) return HAL_ERR_INVAL;
        if (required_string(d, object, "sdpString", msg->sdp[n],
                            sizeof(msg->sdp[n])) != HAL_OK)
            return HAL_ERR_INVAL;
        n++;
    }
    msg->count = n;
    return HAL_OK;
}

static int parse_media_state(js_doc *d, int root, call_signal_media_state *msg)
{
    if (optional_bool(d, root, "muted", 0, &msg->muted) != HAL_OK) return HAL_ERR_INVAL;
    if (optional_bool(d, root, "lowBattery", 0, &msg->low_battery) != HAL_OK)
        return HAL_ERR_INVAL;
    if (optional_string(d, root, "videoState", msg->video_state, sizeof(msg->video_state),
                        "") != HAL_OK)
        return HAL_ERR_INVAL;
    if (optional_i32(d, root, "videoRotation", 0, &msg->video_rotation) != HAL_OK)
        return HAL_ERR_INVAL;
    if (optional_string(d, root, "screencastState", msg->screencast_state,
                        sizeof(msg->screencast_state), "") != HAL_OK)
        return HAL_ERR_INVAL;
    return HAL_OK;
}

static int parse_payload_type(js_doc *d, int object, call_signal_payload_type *p)
{
    int v;
    int i;
    int n;

    if (optional_i32(d, object, "id", -1, &p->id) != HAL_OK || p->id < 0)
        return HAL_ERR_INVAL;
    if (required_string(d, object, "name", p->name, sizeof(p->name)) != HAL_OK)
        return HAL_ERR_INVAL;
    if (optional_i32(d, object, "clockrate", 0, &p->clockrate) != HAL_OK
        || p->clockrate <= 0)
        return HAL_ERR_INVAL;
    if (optional_i32(d, object, "channels", 1, &p->channels) != HAL_OK
        || p->channels <= 0)
        return HAL_ERR_INVAL;

    v = js_value(d, object, "feedbackTypes");
    if (v >= 0) {
        if (!tok_is(d, v, JSMN_ARRAY)
            || (hal_size)d->tokens[v].size > CALL_SIGNAL_MAX_FEEDBACK_TYPES)
            return HAL_ERR_INVAL;
        n = 0;
        for (i = v + 1; i < d->count; i++) {
            int fb_object;
            if (d->tokens[i].parent != v) continue;
            fb_object = i;
            if (!tok_is(d, fb_object, JSMN_OBJECT)) return HAL_ERR_INVAL;
            if (n >= (int)CALL_SIGNAL_MAX_FEEDBACK_TYPES) return HAL_ERR_INVAL;
            if (required_string(d, fb_object, "type", p->feedback[n].type,
                                sizeof(p->feedback[n].type)) != HAL_OK)
                return HAL_ERR_INVAL;
            if (optional_string(d, fb_object, "subtype", p->feedback[n].subtype,
                                sizeof(p->feedback[n].subtype), "") != HAL_OK)
                return HAL_ERR_INVAL;
            n++;
        }
        p->feedback_count = n;
    }

    v = js_value(d, object, "parameters");
    if (v >= 0) {
        int pv;
        char param[16];
        hal_u32 value;
        if (!tok_is(d, v, JSMN_OBJECT)) return HAL_ERR_INVAL;
        pv = js_value(d, v, "minptime");
        if (pv >= 0) {
            if (copy_tok_string(d, pv, param, sizeof(param)) != HAL_OK
                || parse_u32_string(param, &value) != HAL_OK)
                return HAL_ERR_INVAL;
            p->minptime = (int)value;
        }
        pv = js_value(d, v, "useinbandfec");
        if (pv >= 0) {
            if (copy_tok_string(d, pv, param, sizeof(param)) != HAL_OK
                || parse_u32_string(param, &value) != HAL_OK)
                return HAL_ERR_INVAL;
            p->useinbandfec = (int)value;
        }
    }
    return HAL_OK;
}

int call_signal_is_opus(const call_signal_payload_type *pt)
{
    return pt && pt->id >= 96 && pt->id <= 127 && pt->clockrate == 48000
        && (pt->channels == 1 || pt->channels == 2)
        && (!strcmp(pt->name, "opus") || !strcmp(pt->name, "Opus")
            || !strcmp(pt->name, "OPUS"));
}

static int parse_negotiate(js_doc *d, int root, call_signal_negotiate_channels *msg)
{
    int v;
    int i;
    int n = 0;
    int object;

    if (required_string(d, root, "exchangeId", msg->exchange_id,
                        sizeof(msg->exchange_id)) != HAL_OK)
        return HAL_ERR_INVAL;
    v = js_value(d, root, "contents");
    if (!tok_is(d, v, JSMN_ARRAY) || d->tokens[v].size <= 0
        || (hal_size)d->tokens[v].size > CALL_SIGNAL_MAX_CONTENTS)
        return HAL_ERR_INVAL;

    for (i = v + 1; i < d->count; i++) {
        call_signal_content *c;
        int ptv;
        int pcount = 0;
        int k;

        if (d->tokens[i].parent != v) continue;
        object = i;
        if (!tok_is(d, object, JSMN_OBJECT)) return HAL_ERR_INVAL;
        if (n >= (int)CALL_SIGNAL_MAX_CONTENTS) return HAL_ERR_INVAL;
        c = &msg->contents[n];
        if (required_string(d, object, "type", c->type, sizeof(c->type)) != HAL_OK
            || c->type[0] == '\0')
            return HAL_ERR_INVAL;
        ptv = js_value(d, object, "ssrc");
        if (ptv < 0) return HAL_ERR_INVAL;
        {
            char ssrc_text[16];
            if (copy_tok_string(d, ptv, ssrc_text, sizeof(ssrc_text)) != HAL_OK
                || parse_u32_string(ssrc_text, &c->ssrc) != HAL_OK)
                return HAL_ERR_INVAL;
        }

        ptv = js_value(d, object, "payloadTypes");
        if (!tok_is(d, ptv, JSMN_ARRAY) || d->tokens[ptv].size <= 0)
            return HAL_ERR_INVAL;
        for (k = ptv + 1; k < d->count; k++) {
            int pt_object;
            if (d->tokens[k].parent != ptv) continue;
            pt_object = k;
            if (!tok_is(d, pt_object, JSMN_OBJECT)) return HAL_ERR_INVAL;
            /* Desktop may list other codecs first. Keep storage bounded
             * while still validating entries beyond the two saved slots. */
            if (pcount >= (int)CALL_SIGNAL_MAX_PAYLOAD_TYPES) {
                call_signal_payload_type extra;
                memset(&extra, 0, sizeof(extra));
                if (parse_payload_type(d, pt_object, &extra) != HAL_OK)
                    return HAL_ERR_INVAL;
                if (call_signal_is_opus(&extra) && !call_signal_is_opus(&c->payloads[0]))
                    c->payloads[0] = extra;
                continue;
            }
            if (parse_payload_type(d, pt_object, &c->payloads[pcount]) != HAL_OK)
                return HAL_ERR_INVAL;
            pcount++;
        }
        if (pcount == 0) return HAL_ERR_INVAL;
        c->payload_count = pcount;
        n++;
    }
    if (n == 0) return HAL_ERR_INVAL;
    msg->content_count = n;
    return HAL_OK;
}

int call_signal_parse(const char *json, hal_size len, call_signal_message *out)
{
    jsmntok_t tokens[CALL_SIGNAL_MAX_TOKENS];
    jsmn_parser parser;
    js_doc d;
    int count;
    int type_token;
    int rc;

    if (json == NULL || out == NULL || len == 0u) return HAL_ERR_INVAL;
    memset(out, 0, sizeof(*out));
    jsmn_init(&parser);
    count = jsmn_parse(&parser, json, (size_t)len, tokens, CALL_SIGNAL_MAX_TOKENS);
    if (count <= 0) return HAL_ERR_INVAL;
    d.js = json;
    d.tokens = tokens;
    d.count = count;
    d.len = (int)len;
    if (tokens[0].type != JSMN_OBJECT) return HAL_ERR_INVAL;
    type_token = js_value(&d, 0, "@type");
    if (!tok_is(&d, type_token, JSMN_STRING)) return HAL_ERR_INVAL;

    if (tok_equals(&d, type_token, "InitialSetup")) {
        out->kind = CALL_SIGNAL_KIND_INITIAL_SETUP;
        rc = parse_initial_setup(&d, 0, &out->u.initial);
    } else if (tok_equals(&d, type_token, "Candidates")) {
        out->kind = CALL_SIGNAL_KIND_CANDIDATES;
        rc = parse_candidates(&d, 0, &out->u.candidates);
    } else if (tok_equals(&d, type_token, "MediaState")) {
        out->kind = CALL_SIGNAL_KIND_MEDIA_STATE;
        rc = parse_media_state(&d, 0, &out->u.media);
    } else if (tok_equals(&d, type_token, "NegotiateChannels")) {
        out->kind = CALL_SIGNAL_KIND_NEGOTIATE_CHANNELS;
        rc = parse_negotiate(&d, 0, &out->u.negotiate);
    } else {
        out->kind = CALL_SIGNAL_KIND_UNKNOWN;
        return HAL_OK;
    }
    if (rc != HAL_OK) {
        memset(out, 0, sizeof(*out));
        return HAL_ERR_INVAL;
    }
    return HAL_OK;
}

int call_signal_fingerprint_sha256(const char *text, hal_u8 out[32])
{
    const char *p = text;
    int n = 0;

    if (text == NULL || out == NULL || text[0] == '\0') return HAL_ERR_INVAL;
    while (*p != '\0') {
        int hi = hex_digit(p[0]);
        int lo = (p[0] != '\0' && p[1] != '\0') ? hex_digit(p[1]) : -1;
        if (hi < 0 || lo < 0 || n >= 32) return HAL_ERR_INVAL;
        out[n++] = (hal_u8)((hi << 4) | lo);
        p += 2;
        if (*p == ':') {
            p++;
            if (*p == '\0') return HAL_ERR_INVAL;
        } else if (*p != '\0') {
            return HAL_ERR_INVAL;
        }
    }
    return n == 32 ? HAL_OK : HAL_ERR_INVAL;
}

/* ------------------------------------------------------------------------- */
/* Builders                                                                  */
/* ------------------------------------------------------------------------- */

int call_signal_build_initial_setup(const char *ufrag, const char *pwd,
                                    const char *hash, const char *setup,
                                    const char *fingerprint,
                                    hal_bool renomination,
                                    char *out, hal_size cap, hal_size *out_len)
{
    js_writer w;

    if (!nonempty_fits(ufrag, 64u) || !nonempty_fits(pwd, 128u)
        || !nonempty_fits(hash, 23u) || !nonempty_fits(setup, 15u)
        || !nonempty_fits(fingerprint, 119u))
        return HAL_ERR_INVAL;
    jw_init(&w, out, cap);
    jw_lit(&w, "{\"@type\":\"InitialSetup\",\"ufrag\":");
    jw_str(&w, ufrag);
    jw_lit(&w, ",\"pwd\":");
    jw_str(&w, pwd);
    jw_lit(&w, ",\"renomination\":");
    jw_bool(&w, renomination);
    jw_lit(&w, ",\"fingerprints\":[{\"hash\":");
    jw_str(&w, hash);
    jw_lit(&w, ",\"setup\":");
    jw_str(&w, setup);
    jw_lit(&w, ",\"fingerprint\":");
    jw_str(&w, fingerprint);
    jw_lit(&w, "}]}");
    return jw_done(&w, out_len);
}

int call_signal_build_candidates(const char *const *sdp, hal_size count,
                                 char *out, hal_size cap, hal_size *out_len)
{
    js_writer w;
    hal_size i;

    if (sdp == NULL || count == 0u || count > CALL_SIGNAL_MAX_CANDIDATES)
        return HAL_ERR_INVAL;
    for (i = 0u; i < count; i++) {
        if (!nonempty_fits(sdp[i], CALL_SIGNAL_MAX_SDP)) return HAL_ERR_INVAL;
    }
    jw_init(&w, out, cap);
    jw_lit(&w, "{\"@type\":\"Candidates\",\"candidates\":[");
    for (i = 0u; i < count; i++) {
        if (i != 0u) jw_char(&w, ',');
        jw_lit(&w, "{\"sdpString\":");
        jw_str(&w, sdp[i]);
        jw_char(&w, '}');
    }
    jw_lit(&w, "]}");
    return jw_done(&w, out_len);
}

int call_signal_build_media_state(hal_bool muted, hal_bool low_battery,
                                  const char *video_state, int video_rotation,
                                  const char *screencast_state,
                                  char *out, hal_size cap, hal_size *out_len)
{
    js_writer w;

    if (!text_fits(video_state, 31u) || !text_fits(screencast_state, 31u))
        return HAL_ERR_INVAL;
    jw_init(&w, out, cap);
    jw_lit(&w, "{\"@type\":\"MediaState\",\"muted\":");
    jw_bool(&w, muted);
    jw_lit(&w, ",\"lowBattery\":");
    jw_bool(&w, low_battery);
    jw_lit(&w, ",\"videoState\":");
    jw_str(&w, video_state);
    jw_lit(&w, ",\"videoRotation\":");
    jw_i32(&w, video_rotation);
    jw_lit(&w, ",\"screencastState\":");
    jw_str(&w, screencast_state);
    jw_char(&w, '}');
    return jw_done(&w, out_len);
}

static void jw_feedback(js_writer *w, const char *type, const char *subtype)
{
    jw_lit(w, "{\"type\":");
    jw_str(w, type);
    jw_lit(w, ",\"subtype\":");
    jw_str(w, subtype);
    jw_char(w, '}');
}

static void jw_rtp_extensions(js_writer *w)
{
    jw_lit(w, "[{\"id\":2,\"uri\":\"http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\"},"
               "{\"id\":3,\"uri\":\"http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\"}]");
}

static int build_channels(const char *exchange_id, int pt,
                                hal_u32 audio_ssrc, hal_u32 video_ssrc,
                                char *out, hal_size cap, hal_size *out_len)
{
    js_writer w;

    if (!nonempty_fits(exchange_id, 23u) || audio_ssrc == 0u || pt < 96 || pt > 127
        || video_ssrc == 4294967295u)
        return HAL_ERR_INVAL;
    jw_init(&w, out, cap);
    jw_lit(&w, "{\"@type\":\"NegotiateChannels\",\"exchangeId\":");
    jw_str(&w, exchange_id);
    jw_lit(&w, ",\"contents\":[{\"type\":\"audio\",\"ssrc\":\"");
    jw_u32(&w, audio_ssrc);
    jw_lit(&w, "\",\"payloadTypes\":[{\"id\":");
    jw_u32(&w, (hal_u32)pt);
    jw_lit(&w, ",\"name\":\"opus\",\"clockrate\":48000,"
               "\"channels\":2,\"feedbackTypes\":[");
    jw_feedback(&w, "transport-cc", "");
    jw_lit(&w, "],\"parameters\":{\"minptime\":\"10\",\"useinbandfec\":\"1\"}}],"
               "\"rtpExtensions\":");
    jw_rtp_extensions(&w);
    if (!video_ssrc) {
        jw_lit(&w, "}]}");
        return jw_done(&w, out_len);
    }
    jw_lit(&w, "},{\"type\":\"video\",\"ssrc\":\"");
    jw_u32(&w, video_ssrc);
    jw_lit(&w, "\",\"ssrcGroups\":[{\"semantics\":\"FID\",\"ssrcs\":[\"");
    jw_u32(&w, video_ssrc);
    jw_lit(&w, "\",\"");
    jw_u32(&w, video_ssrc + 1u);
    jw_lit(&w, "\"]}],\"payloadTypes\":[{\"id\":100,\"name\":\"VP8\",\"clockrate\":90000,"
               "\"feedbackTypes\":[");
    jw_feedback(&w, "goog-remb", "");
    jw_char(&w, ',');
    jw_feedback(&w, "transport-cc", "");
    jw_char(&w, ',');
    jw_feedback(&w, "ccm", "fir");
    jw_char(&w, ',');
    jw_feedback(&w, "nack", "");
    jw_char(&w, ',');
    jw_feedback(&w, "nack", "pli");
    jw_lit(&w, "]}],\"rtpExtensions\":");
    jw_rtp_extensions(&w);
    jw_lit(&w, "}]}");
    return jw_done(&w, out_len);
}

int call_signal_build_negotiate(const char *exchange_id,
                                hal_u32 audio_ssrc, hal_u32 video_ssrc,
                                char *out, hal_size cap, hal_size *out_len)
{
    if (!video_ssrc) return HAL_ERR_INVAL;
    return build_channels(exchange_id, 111, audio_ssrc, video_ssrc, out, cap, out_len);
}

int call_signal_build_audio_answer(const char *exchange_id, hal_u32 ssrc, int pt,
                                   char *out, hal_size cap, hal_size *out_len)
{
    return build_channels(exchange_id, pt, ssrc, 0u, out, cap, out_len);
}
