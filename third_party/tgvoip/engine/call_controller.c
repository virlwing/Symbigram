/* tgcalls V2 call-setup controller. Strict C89, no allocation. */
#include "call_controller.h"

#include <string.h>

typedef struct rx_context {
    call_controller *ctrl;
    int got_initial;
    int got_negotiate;
    int got_answer;
    int got_media;
    char remote_exchange[24];
} rx_context;

static int fits(const char *s, hal_size max_len)
{
    return (s != NULL && strlen(s) <= max_len) ? 1 : 0;
}

static int nonempty_fits(const char *s, hal_size max_len)
{
    return (fits(s, max_len) && s[0] != '\0') ? 1 : 0;
}

static int make_exchange_id(char out[24])
{
    hal_u8 b[4];
    hal_u32 v;
    char tmp[11];
    int n;
    int rc;

    rc = hal_random(b, sizeof(b));
    if (rc != HAL_OK) return rc;
    v = (((hal_u32)b[0] << 24) | ((hal_u32)b[1] << 16) | ((hal_u32)b[2] << 8)
         | (hal_u32)b[3]) & 0x7fffffffu;
    if (v == 0u) v = 1u;
    n = 0;
    do {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v != 0u);
    while (n > 0) *out++ = tmp[--n];
    *out = '\0';
    return HAL_OK;
}

static int send_json(call_controller *c, const char *json, hal_size json_len)
{
    hal_u8 packet[CALL_CONTROL_MAX_PAYLOAD + 16u];
    hal_size packet_len;
    int rc;

    if (!c->ready || c->emit_packet == NULL) return HAL_ERR_INVAL;
    rc = call_control_send_message(&c->control, json, json_len, packet,
                                   sizeof(packet), &packet_len);
    if (rc != HAL_OK) return rc;
    return c->emit_packet(c->user, packet, packet_len);
}

static int send_initial_setup(call_controller *c)
{
    char json[2048];
    hal_size len;
    int rc;

    rc = call_signal_build_initial_setup(c->local_ufrag, c->local_pwd,
                                         c->local_fp_hash, c->local_setup,
                                         c->local_fp, HAL_FALSE, json, sizeof(json), &len);
    if (rc != HAL_OK) return rc;
    rc = send_json(c, json, len);
    if (rc == HAL_OK) c->local_setup_sent = 1;
    return rc;
}

static int send_negotiate(call_controller *c, const char *answer_to)
{
    char json[2048];
    hal_size len;
    int rc;

    if (answer_to)
        rc = call_signal_build_audio_answer(answer_to, c->peer_audio_ssrc,
                                             c->peer_audio_pt, json, sizeof(json), &len);
    else
        rc = call_signal_build_negotiate(c->exchange_id, c->audio_ssrc, c->video_ssrc,
                                         json, sizeof(json), &len);
    if (rc != HAL_OK) return rc;
    return send_json(c, json, len);
}

static int send_pending_acks(call_controller *c)
{
    hal_u8 packet[CALL_CONTROL_MAX_PACKET + 16u];
    hal_size packet_len;
    int rc;

    if (call_control_pending_acks(&c->control) == 0u) return HAL_OK;
    rc = call_control_send_acks(&c->control, packet, sizeof(packet), &packet_len);
    if (rc != HAL_OK) return rc;
    if (packet_len == 0u) return HAL_OK;
    if (c->emit_packet == NULL) return HAL_ERR_INVAL;
    return c->emit_packet(c->user, packet, packet_len);
}

static void on_json(void *user, const hal_u8 *payload, hal_size len)
{
    rx_context *ctx = (rx_context *)user;
    call_controller *c = ctx->ctrl;
    call_signal_message msg;
    int i;

    if (call_signal_parse((const char *)payload, len, &msg) != HAL_OK) return;
    switch (msg.kind) {
    case CALL_SIGNAL_KIND_INITIAL_SETUP:
        if (!c->remote_setup_known) {
            strcpy(c->remote_ufrag, msg.u.initial.ufrag);
            strcpy(c->remote_pwd, msg.u.initial.pwd);
            strcpy(c->remote_fp_hash, msg.u.initial.fingerprints[0].hash);
            strcpy(c->remote_setup, msg.u.initial.fingerprints[0].setup);
            strcpy(c->remote_fp, msg.u.initial.fingerprints[0].fingerprint);
            c->remote_setup_known = 1;
            ctx->got_initial = 1;
        }
        break;
    case CALL_SIGNAL_KIND_CANDIDATES:
        if (c->event != NULL) {
            for (i = 0; i < msg.u.candidates.count; i++) {
                c->event(c->user, CALL_CONTROLLER_EVENT_REMOTE_CANDIDATE,
                         msg.u.candidates.sdp[i]);
            }
        }
        break;
    case CALL_SIGNAL_KIND_MEDIA_STATE:
        c->remote_media = msg.u.media;
        c->remote_media_known = 1;
        ctx->got_media = 1;
        break;
    case CALL_SIGNAL_KIND_NEGOTIATE_CHANNELS:
        /* A tgcalls answer echoes our SSRC. The peer advertises its own
         * stream in a separate exchange, sometimes after media starts. */
        for (i = 0; i < msg.u.negotiate.content_count; i++) {
            const call_signal_content *content = &msg.u.negotiate.contents[i];
            int answer = c->offer_sent && !strcmp(msg.u.negotiate.exchange_id, c->exchange_id);
            int j;
            if (!content->ssrc) continue;
            if (!strcmp(content->type, "video") && !answer && !c->peer_video_ssrc)
                c->peer_video_ssrc = content->ssrc;
            if (strcmp(content->type, "audio")) continue;
            for (j = 0; j < content->payload_count; j++) {
                const call_signal_payload_type *pt = &content->payloads[j];
                if (!call_signal_is_opus(pt)) continue;
                if (answer) ctx->got_answer = 1;
                if (content->ssrc == c->audio_ssrc || content->ssrc == c->video_ssrc
                    || content->ssrc == c->video_ssrc + 1u) continue;
                /* Also accept legacy peers that put their own SSRC in the
                 * answer. Never replace an established inbound stream. */
                if (c->peer_audio_ssrc && c->peer_audio_ssrc != content->ssrc) continue;
                if (!c->peer_audio_ssrc || !answer) {
                    c->peer_audio_ssrc = content->ssrc;
                    c->peer_audio_pt = pt->id;
                }
                if (!answer) {
                    strcpy(ctx->remote_exchange, msg.u.negotiate.exchange_id);
                    ctx->got_negotiate = 1;
                }
                break;
            }
        }
        break;
    default:
        break;
    }
}

int call_controller_init(call_controller *c, const call_controller_config *cfg)
{
    int rc;

    if (c == NULL) return HAL_ERR_INVAL;
    memset(c, 0, sizeof(*c));
    if (cfg == NULL || cfg->key == NULL || cfg->emit_packet == NULL
        || cfg->audio_ssrc == 0u || cfg->video_ssrc == 0u
        || cfg->video_ssrc == 4294967295u
        || !nonempty_fits(cfg->local_ufrag, 64u)
        || !nonempty_fits(cfg->local_pwd, 128u)
        || !nonempty_fits(cfg->local_fingerprint_hash, 23u)
        || !nonempty_fits(cfg->local_fingerprint, 119u))
        return HAL_ERR_INVAL;

    strcpy(c->local_ufrag, cfg->local_ufrag);
    strcpy(c->local_pwd, cfg->local_pwd);
    strcpy(c->local_fp_hash, cfg->local_fingerprint_hash);
    strcpy(c->local_fp, cfg->local_fingerprint);
    strcpy(c->local_setup, cfg->is_caller ? "actpass" : "passive");
    c->is_caller = cfg->is_caller ? 1 : 0;
    c->audio_ssrc = cfg->audio_ssrc;
    c->video_ssrc = cfg->video_ssrc;
    c->emit_packet = cfg->emit_packet;
    c->event = cfg->event;
    c->user = cfg->user;
    rc = make_exchange_id(c->exchange_id);
    if (rc != HAL_OK) return rc;
    call_control_init(&c->control, cfg->key,
                      cfg->is_caller ? HAL_TRUE : HAL_FALSE);
    c->ready = 1;
    return HAL_OK;
}

int call_controller_start(call_controller *c)
{
    if (c == NULL || !c->ready) return HAL_ERR_INVAL;
    if (!c->is_caller || c->local_setup_sent) return HAL_OK;
    return send_initial_setup(c);
}

int call_controller_add_candidate(call_controller *c, const char *sdp)
{
    const char *candidates[1];
    char json[2048];
    hal_size len;
    int rc;

    if (c == NULL || !c->ready) return HAL_ERR_INVAL;
    candidates[0] = sdp;
    rc = call_signal_build_candidates(candidates, 1u, json, sizeof(json), &len);
    if (rc != HAL_OK) return rc;
    return send_json(c, json, len);
}

int call_controller_set_media_ready(call_controller *c)
{
    int rc;

    if (c == NULL || !c->ready) return HAL_ERR_INVAL;
    if (c->offer_sent) return HAL_OK;
    if (!c->remote_setup_known) return HAL_ERR_INVAL;

    if (c->have_pending_remote_offer) {
        rc = send_negotiate(c, c->pending_exchange_id);
        if (rc != HAL_OK) return rc;
    }
    rc = send_negotiate(c, NULL);
    if (rc != HAL_OK) return rc;
    c->offer_sent = 1;
    if (c->have_pending_remote_offer) {
        c->have_pending_remote_offer = 0;
        c->negotiated = 1;
        if (c->event != NULL) c->event(c->user, CALL_CONTROLLER_EVENT_NEGOTIATED, NULL);
    }
    return HAL_OK;
}

int call_controller_handle_packet(call_controller *c, const void *packet,
                                  hal_size packet_len)
{
    rx_context ctx;
    int rc;

    if (c == NULL || !c->ready) return HAL_ERR_INVAL;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ctrl = c;
    rc = call_control_receive(&c->control, packet, packet_len, on_json, &ctx, NULL);
    if (rc != HAL_OK) return rc;

    if (ctx.got_initial) {
        if (!c->is_caller && !c->local_setup_sent) {
            rc = send_initial_setup(c);
            if (rc != HAL_OK) return rc;
        }
        if (c->event != NULL) c->event(c->user, CALL_CONTROLLER_EVENT_REMOTE_SETUP, NULL);
    }
    if (ctx.got_media && c->event != NULL)
        c->event(c->user, CALL_CONTROLLER_EVENT_REMOTE_MEDIA_STATE, &c->remote_media);

    if (ctx.got_negotiate) {
        if (!c->offer_sent) {
            strcpy(c->pending_exchange_id, ctx.remote_exchange);
            c->have_pending_remote_offer = 1;
        } else {
            rc = send_negotiate(c, ctx.remote_exchange);
            if (rc != HAL_OK) return rc;
        }
    }
    if (c->offer_sent && !c->negotiated && (ctx.got_answer || ctx.got_negotiate)) {
        c->negotiated = 1;
        if (c->event != NULL)
            c->event(c->user, CALL_CONTROLLER_EVENT_NEGOTIATED, NULL);
    }
    return send_pending_acks(c);
}
