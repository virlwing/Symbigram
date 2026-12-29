#include "srtp.h"
#include "mbedtls_compat.h"

#include <string.h>

#define SRTP_KDF_LABEL_ENCRYPTION 0x00u
#define SRTP_KDF_LABEL_AUTH       0x01u
#define SRTP_KDF_LABEL_SALT       0x02u

struct voip_srtp {
    mbedtls_aes_context ctr_aes;
    mbedtls_md_context_t hmac;
    hal_u8 session_salt[VOIP_SRTP_MASTER_SALT_LEN];
    hal_u8 auth_key[20];
    int direction, control;

    int seen_any;
    hal_u32 roc;
    hal_u16 highest_seq;
    hal_u32 replay_w0;
    hal_u32 replay_w1;
};

typedef struct srtp_rtp_info {
    hal_size header_len;
    hal_u16 seq;
    hal_u32 ssrc;
} srtp_rtp_info;

static int map_md_result(int ret)
{
    if (ret == 0) {
        return HAL_OK;
    }
    if (ret == MBEDTLS_ERR_MD_ALLOC_FAILED) {
        return HAL_ERR_NOMEM;
    }
    return HAL_ERR_IO;
}

static void write_be32(hal_u8 *p, hal_u32 v)
{
    p[0] = (hal_u8)((v >> 24) & 0xffu);
    p[1] = (hal_u8)((v >> 16) & 0xffu);
    p[2] = (hal_u8)((v >> 8) & 0xffu);
    p[3] = (hal_u8)(v & 0xffu);
}

static hal_u16 read_be16(const hal_u8 *p)
{
    return (hal_u16)(((hal_u16)p[0] << 8) | (hal_u16)p[1]);
}

static hal_u32 read_be32(const hal_u8 *p)
{
    return ((hal_u32)p[0] << 24) | ((hal_u32)p[1] << 16) |
           ((hal_u32)p[2] << 8) | (hal_u32)p[3];
}

/*
 * RFC 3711 section 4.3.1 AES-CM PRF, kdr = 0. Labels: 0 encryption key,
 * 1 authentication key, 2 salt. The master salt occupies prfIn[0..13], the
 * label is XORed into byte 7 and AES-ECB is run with counters 0,1,... in the
 * last two bytes.
 */
static int srtp_kdf(const hal_u8 master_key[VOIP_SRTP_MASTER_KEY_LEN],
                    const hal_u8 master_salt[VOIP_SRTP_MASTER_SALT_LEN],
                    hal_u8 label, hal_u8 *out, hal_size out_len)
{
    mbedtls_aes_context aes;
    hal_u8 in[16];
    hal_u8 block[16];
    hal_size produced;
    hal_u32 counter;
    int ret;

    memset(in, 0, sizeof(in));
    memcpy(in, master_salt, VOIP_SRTP_MASTER_SALT_LEN);
    in[7] = (hal_u8)(in[7] ^ label);
    produced = 0;
    counter = 0;

    mbedtls_aes_init(&aes);
    ret = mbedtls_aes_setkey_enc(&aes, master_key,
                                 VOIP_SRTP_MASTER_KEY_LEN * 8u);
    if (ret != 0) {
        mbedtls_aes_free(&aes);
        return HAL_ERR_IO;
    }

    while (produced < out_len) {
        hal_size take;

        in[14] = (hal_u8)((counter >> 8) & 0xffu);
        in[15] = (hal_u8)(counter & 0xffu);
        ret = mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, in, block);
        if (ret != 0) {
            mbedtls_aes_free(&aes);
            mbedtls_platform_zeroize(block, sizeof(block));
            mbedtls_platform_zeroize(in, sizeof(in));
            return HAL_ERR_IO;
        }
        take = out_len - produced;
        if (take > 16u) {
            take = 16u;
        }
        memcpy(out + produced, block, take);
        produced += take;
        counter++;
    }

    mbedtls_aes_free(&aes);
    mbedtls_platform_zeroize(block, sizeof(block));
    mbedtls_platform_zeroize(in, sizeof(in));
    return HAL_OK;
}

static int create_context(voip_srtp **out, hal_arena *arena,
                     const hal_u8 master_key[VOIP_SRTP_MASTER_KEY_LEN],
                     const hal_u8 master_salt[VOIP_SRTP_MASTER_SALT_LEN],
                     int direction, int control)
{
    voip_srtp *s;
    hal_u8 session_key[VOIP_SRTP_MASTER_KEY_LEN];
    const mbedtls_md_info_t *info;
    int ret;
    int rc;

    if (out == NULL) {
        return HAL_ERR_INVAL;
    }
    *out = NULL;
    if (arena == NULL || master_key == NULL || master_salt == NULL) {
        return HAL_ERR_INVAL;
    }
    if (direction != VOIP_SRTP_DIRECTION_SEND &&
        direction != VOIP_SRTP_DIRECTION_RECEIVE) {
        return HAL_ERR_INVAL;
    }

    s = (voip_srtp *)hal_arena_alloc(arena, sizeof(*s), 8);
    if (s == NULL) {
        return HAL_ERR_NOMEM;
    }
    memset(s, 0, sizeof(*s));
    s->direction = direction;
    s->control = control;
    memset(session_key, 0, sizeof(session_key));

    mbedtls_aes_init(&s->ctr_aes);
    mbedtls_md_init(&s->hmac);
    rc = HAL_OK;

    rc = srtp_kdf(master_key, master_salt, (hal_u8)(SRTP_KDF_LABEL_ENCRYPTION + (control ? 3u : 0u)),
                  session_key, sizeof(session_key));
    if (rc != HAL_OK) {
        goto fail;
    }
    rc = srtp_kdf(master_key, master_salt, (hal_u8)(SRTP_KDF_LABEL_SALT + (control ? 3u : 0u)),
                  s->session_salt, sizeof(s->session_salt));
    if (rc != HAL_OK) {
        goto fail;
    }
    rc = srtp_kdf(master_key, master_salt, (hal_u8)(SRTP_KDF_LABEL_AUTH + (control ? 3u : 0u)),
                  s->auth_key, sizeof(s->auth_key));
    if (rc != HAL_OK) {
        goto fail;
    }

    ret = mbedtls_aes_setkey_enc(&s->ctr_aes, session_key,
                                 VOIP_SRTP_MASTER_KEY_LEN * 8u);
    if (ret != 0) {
        rc = HAL_ERR_IO;
        goto fail;
    }

    info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    if (info == NULL) {
        rc = HAL_ERR_IO;
        goto fail;
    }
    ret = mbedtls_md_setup(&s->hmac, info, 1);
    if (ret != 0) {
        rc = map_md_result(ret);
        goto fail;
    }

    *out = s;
    mbedtls_platform_zeroize(session_key, sizeof(session_key));
    return HAL_OK;

fail:
    mbedtls_platform_zeroize(session_key, sizeof(session_key));
    mbedtls_md_free(&s->hmac);
    mbedtls_aes_free(&s->ctr_aes);
    mbedtls_platform_zeroize(s, sizeof(*s));
    hal_arena_free(arena, s);
    return rc;
}

void voip_srtp_destroy(voip_srtp *srtp)
{
    if (srtp == NULL) {
        return;
    }
    mbedtls_md_free(&srtp->hmac);
    mbedtls_aes_free(&srtp->ctr_aes);
    mbedtls_platform_zeroize(srtp, sizeof(*srtp));
}

static int srtp_parse_rtp(const hal_u8 *pkt, hal_size len, srtp_rtp_info *info)
{
    hal_u8 b0;
    hal_size header_len;
    hal_size words;
    hal_size ext_len;

    if (pkt == NULL || info == NULL || len < 12) {
        return HAL_ERR_INVAL;
    }
    b0 = pkt[0];
    if ((b0 >> 6) != 2u) {
        return HAL_ERR_INVAL;
    }
    header_len = 12u + 4u * (hal_size)(b0 & 0x0fu);
    if (header_len > len) {
        return HAL_ERR_INVAL;
    }
    if ((b0 & 0x10u) != 0) {
        if (header_len + 4u > len) {
            return HAL_ERR_INVAL;
        }
        words = read_be16(pkt + header_len + 2);
        ext_len = 4u + 4u * words;
        if (ext_len > len - header_len) {
            return HAL_ERR_INVAL;
        }
        header_len += ext_len;
    }

    info->header_len = header_len;
    info->seq = read_be16(pkt + 2);
    info->ssrc = read_be32(pkt + 8);
    return HAL_OK;
}

/*
 * RFC 3550/3711 rollover estimate based on the highest index processed so far.
 * This mirrors Pion srtp's nextRolloverCount() for kdr=0/ROC-in-band-unused.
 * *diff is the signed distance from the current highest 16-bit sequence.
 */
static void srtp_guess_roc(const voip_srtp *ctx, hal_u16 seq,
                           hal_u32 *guess_roc, hal_s32 *diff)
{
    hal_u32 local_roc;
    hal_s32 local_seq;
    hal_s32 s;
    hal_u32 roc;
    hal_s32 d;

    if (!ctx->seen_any) {
        *guess_roc = 0;
        *diff = 0;
        return;
    }

    local_roc = ctx->roc;
    local_seq = (hal_s32)ctx->highest_seq;
    s = (hal_s32)seq;
    roc = local_roc;
    d = 0;

    if (local_roc > 0 || local_seq > 32768) {
        if (local_seq < 32768) {
            if (s - local_seq > 32768) {
                roc = local_roc - 1u;
                d = s - local_seq - 65536;
            } else {
                d = s - local_seq;
            }
        } else {
            if (local_seq - 32768 > s) {
                roc = local_roc + 1u;
                d = s - local_seq + 65536;
            } else {
                d = s - local_seq;
            }
        }
    } else {
        d = s - local_seq;
    }

    *guess_roc = roc;
    *diff = d;
}

static void srtp_shift_window(voip_srtp *ctx, hal_u32 distance)
{
    hal_u32 w0;
    hal_u32 w1;

    w0 = ctx->replay_w0;
    w1 = ctx->replay_w1;
    if (distance >= 64u) {
        w0 = 0;
        w1 = 0;
    } else if (distance >= 32u) {
        w1 = w0 << (distance - 32u);
        w0 = 0;
    } else {
        w1 = (w1 << distance) | (w0 >> (32u - distance));
        w0 = w0 << distance;
    }
    ctx->replay_w0 = w0;
    ctx->replay_w1 = w1;
}

static int srtp_replay_allowed(const voip_srtp *ctx, hal_s32 diff)
{
    hal_u32 offset;
    hal_u32 word;
    hal_u32 bit;

    if (!ctx->seen_any || diff > 0) {
        return 1;
    }
    offset = (hal_u32)(-diff);
    if (offset >= VOIP_SRTP_REPLAY_WINDOW) {
        return 0;
    }
    if (offset < 32u) {
        word = ctx->replay_w0;
        bit = offset;
    } else {
        word = ctx->replay_w1;
        bit = offset - 32u;
    }
    return ((word >> bit) & 1u) == 0u;
}

static void srtp_receive_state_update(voip_srtp *ctx, hal_u16 seq,
                                      hal_u32 guess_roc, hal_s32 diff)
{
    hal_u32 offset;

    if (!ctx->seen_any) {
        ctx->seen_any = 1;
        ctx->roc = guess_roc;
        ctx->highest_seq = seq;
        ctx->replay_w0 = 1u;
        ctx->replay_w1 = 0;
        return;
    }
    if (diff > 0) {
        srtp_shift_window(ctx, (hal_u32)diff);
        ctx->roc = guess_roc;
        ctx->highest_seq = seq;
        ctx->replay_w0 |= 1u;
        return;
    }
    offset = (hal_u32)(-diff);
    if (offset < 32u) {
        ctx->replay_w0 |= ((hal_u32)1u << offset);
    } else if (offset < 64u) {
        ctx->replay_w1 |= ((hal_u32)1u << (offset - 32u));
    }
}

static int srtp_ctr_xor(voip_srtp *ctx, hal_u32 ssrc, hal_u32 roc,
                        hal_u16 seq, const hal_u8 *in, hal_size len,
                        hal_u8 *out)
{
    hal_u8 counter[16];
    hal_u8 stream_block[16];
    hal_size nc_off;
    int ret;

    memcpy(counter, ctx->session_salt, VOIP_SRTP_MASTER_SALT_LEN);
    counter[14] = 0;
    counter[15] = 0;
    counter[4] = (hal_u8)(counter[4] ^ (hal_u8)((ssrc >> 24) & 0xffu));
    counter[5] = (hal_u8)(counter[5] ^ (hal_u8)((ssrc >> 16) & 0xffu));
    counter[6] = (hal_u8)(counter[6] ^ (hal_u8)((ssrc >> 8) & 0xffu));
    counter[7] = (hal_u8)(counter[7] ^ (hal_u8)(ssrc & 0xffu));
    counter[8] = (hal_u8)(counter[8] ^ (hal_u8)((roc >> 24) & 0xffu));
    counter[9] = (hal_u8)(counter[9] ^ (hal_u8)((roc >> 16) & 0xffu));
    counter[10] = (hal_u8)(counter[10] ^ (hal_u8)((roc >> 8) & 0xffu));
    counter[11] = (hal_u8)(counter[11] ^ (hal_u8)(roc & 0xffu));
    counter[12] = (hal_u8)(counter[12] ^ (hal_u8)((seq >> 8) & 0xffu));
    counter[13] = (hal_u8)(counter[13] ^ (hal_u8)(seq & 0xffu));

    nc_off = 0;
    memset(stream_block, 0, sizeof(stream_block));
    ret = mbedtls_aes_crypt_ctr(&ctx->ctr_aes, (size_t)len, &nc_off,
                                counter, stream_block, in, out);
    mbedtls_platform_zeroize(counter, sizeof(counter));
    mbedtls_platform_zeroize(stream_block, sizeof(stream_block));
    return ret == 0 ? HAL_OK : HAL_ERR_IO;
}

static int srtp_auth_tag(voip_srtp *ctx, const hal_u8 *authed,
                         hal_size authed_len, hal_u32 roc,
                         hal_u8 tag[VOIP_SRTP_AUTH_TAG_LEN])
{
    hal_u8 roc_bytes[4];
    hal_u8 mac[20];
    int ret;

    write_be32(roc_bytes, roc);
    ret = mbedtls_md_hmac_starts(&ctx->hmac, ctx->auth_key,
                                 sizeof(ctx->auth_key));
    if (ret == 0) {
        ret = mbedtls_md_hmac_update(&ctx->hmac, authed, (size_t)authed_len);
    }
    if (ret == 0 && !ctx->control) {
        ret = mbedtls_md_hmac_update(&ctx->hmac, roc_bytes, sizeof(roc_bytes));
    }
    if (ret == 0) {
        ret = mbedtls_md_hmac_finish(&ctx->hmac, mac);
    }
    mbedtls_platform_zeroize(roc_bytes, sizeof(roc_bytes));
    if (ret != 0) {
        mbedtls_platform_zeroize(mac, sizeof(mac));
        return HAL_ERR_IO;
    }
    memcpy(tag, mac, VOIP_SRTP_AUTH_TAG_LEN);
    mbedtls_platform_zeroize(mac, sizeof(mac));
    return HAL_OK;
}

static int srtp_tags_equal(const hal_u8 *a, const hal_u8 *b, hal_size len)
{
    hal_u8 diff;
    hal_size i;

    diff = 0;
    for (i = 0; i < len; i++) {
        diff = (hal_u8)(diff | (a[i] ^ b[i]));
    }
    return diff == 0;
}

int voip_srtp_protect_rtp(voip_srtp *srtp,
                          const hal_u8 *rtp, hal_size rtp_len,
                          hal_u8 *out, hal_size out_cap, hal_size *out_len)
{
    srtp_rtp_info info;
    hal_u32 guess_roc;
    hal_s32 diff;
    hal_size payload_len;
    int rc;

    if (out_len == NULL) {
        return HAL_ERR_INVAL;
    }
    *out_len = 0;
    if (srtp == NULL || rtp == NULL || out == NULL ||
        srtp->control || srtp->direction != VOIP_SRTP_DIRECTION_SEND) {
        return HAL_ERR_INVAL;
    }
    if (rtp_len > ((hal_size)-1) - VOIP_SRTP_AUTH_TAG_LEN ||
        out_cap < rtp_len + VOIP_SRTP_AUTH_TAG_LEN) {
        return HAL_ERR_NOMEM;
    }
    rc = srtp_parse_rtp(rtp, rtp_len, &info);
    if (rc != HAL_OK) {
        return rc;
    }

    payload_len = rtp_len - info.header_len;
    srtp_guess_roc(srtp, info.seq, &guess_roc, &diff);

    memcpy(out, rtp, info.header_len);
    if (payload_len != 0) {
        rc = srtp_ctr_xor(srtp, info.ssrc, guess_roc, info.seq,
                          rtp + info.header_len, payload_len,
                          out + info.header_len);
        if (rc != HAL_OK) {
            return rc;
        }
    }
    rc = srtp_auth_tag(srtp, out, rtp_len, guess_roc, out + rtp_len);
    if (rc != HAL_OK) {
        return rc;
    }

    if (!srtp->seen_any) {
        srtp->seen_any = 1;
        srtp->roc = guess_roc;
        srtp->highest_seq = info.seq;
    } else if (diff > 0) {
        srtp->roc = guess_roc;
        srtp->highest_seq = info.seq;
    }

    *out_len = rtp_len + VOIP_SRTP_AUTH_TAG_LEN;
    return HAL_OK;
}

int voip_srtp_unprotect_rtp(voip_srtp *srtp,
                            const hal_u8 *srtp_pkt, hal_size srtp_len,
                            hal_u8 *out, hal_size out_cap, hal_size *out_len)
{
    srtp_rtp_info info;
    hal_u32 guess_roc;
    hal_s32 diff;
    hal_size plain_len;
    hal_size payload_len;
    hal_u8 expected_tag[VOIP_SRTP_AUTH_TAG_LEN];
    int rc;

    if (out_len == NULL) {
        return HAL_ERR_INVAL;
    }
    *out_len = 0;
    if (srtp == NULL || srtp_pkt == NULL || out == NULL ||
        srtp->control || srtp->direction != VOIP_SRTP_DIRECTION_RECEIVE) {
        return HAL_ERR_INVAL;
    }
    if (srtp_len < VOIP_SRTP_AUTH_TAG_LEN) {
        return HAL_ERR_INVAL;
    }
    plain_len = srtp_len - VOIP_SRTP_AUTH_TAG_LEN;
    if (out_cap < plain_len) {
        return HAL_ERR_NOMEM;
    }
    rc = srtp_parse_rtp(srtp_pkt, plain_len, &info);
    if (rc != HAL_OK) {
        return rc;
    }

    srtp_guess_roc(srtp, info.seq, &guess_roc, &diff);
    if (!srtp_replay_allowed(srtp, diff)) {
        return HAL_ERR_INVAL;
    }

    rc = srtp_auth_tag(srtp, srtp_pkt, plain_len, guess_roc, expected_tag);
    if (rc != HAL_OK) {
        return rc;
    }
    if (!srtp_tags_equal(expected_tag, srtp_pkt + plain_len,
                         VOIP_SRTP_AUTH_TAG_LEN)) {
        mbedtls_platform_zeroize(expected_tag, sizeof(expected_tag));
        return HAL_ERR_INVAL;
    }
    mbedtls_platform_zeroize(expected_tag, sizeof(expected_tag));

    payload_len = plain_len - info.header_len;
    memcpy(out, srtp_pkt, info.header_len);
    if (payload_len != 0) {
        rc = srtp_ctr_xor(srtp, info.ssrc, guess_roc, info.seq,
                          srtp_pkt + info.header_len, payload_len,
                          out + info.header_len);
        if (rc != HAL_OK) {
            return rc;
        }
    }

    srtp_receive_state_update(srtp, info.seq, guess_roc, diff);
    *out_len = plain_len;
    return HAL_OK;
}

int voip_srtp_create(voip_srtp **out, hal_arena *arena,
                     const hal_u8 key[VOIP_SRTP_MASTER_KEY_LEN],
                     const hal_u8 salt[VOIP_SRTP_MASTER_SALT_LEN], int direction)
{
    return create_context(out, arena, key, salt, direction, 0);
}

int voip_srtcp_create(voip_srtp **out, hal_arena *arena,
                      const hal_u8 *key, const hal_u8 *salt, int direction)
{
    return create_context(out, arena, key, salt, direction, 1);
}

/* The first eight octets are clear. The explicit E/index word is covered by
 * the MAC, with no implicit ROC suffix. Split the 31-bit index for AES-CM. */
int voip_srtcp_protect(voip_srtp *c, const hal_u8 *in, hal_size n,
                       hal_u8 *out, hal_size cap, hal_size *written)
{
    hal_u32 index;
    if (!written) return HAL_ERR_INVAL;
    *written = 0;
    if (!c || !c->control || c->direction != VOIP_SRTP_DIRECTION_SEND ||
        !in || !out || n < 8u || (n & 3u) || n > 65520u ||
        (in[0] >> 6) != 2u || c->roc > 0x7fffffffu) return HAL_ERR_INVAL;
    if (cap < n + 14u) return HAL_ERR_NOMEM;
    index = c->roc;
    memcpy(out, in, 8u);
    if (srtp_ctr_xor(c, read_be32(in+4), index >> 16, (hal_u16)index,
                     in+8, n-8u, out+8) != HAL_OK) return HAL_ERR_IO;
    write_be32(out+n, 0x80000000u | index);
    if (srtp_auth_tag(c, out, n+4u, 0, out+n+4) != HAL_OK) return HAL_ERR_IO;
    c->roc++;
    *written = n + 14u;
    return HAL_OK;
}

int voip_srtcp_unprotect(voip_srtp *c, const hal_u8 *in, hal_size n,
                         hal_u8 *out, hal_size cap, hal_size *written)
{
    hal_u8 tag[VOIP_SRTP_AUTH_TAG_LEN];
    hal_u32 index;
    hal_s32 diff;
    if (!written) return HAL_ERR_INVAL;
    *written = 0;
    if (!c || !c->control || c->direction != VOIP_SRTP_DIRECTION_RECEIVE ||
        !in || !out || n < 22u || n > 65534u || (in[0] >> 6) != 2u)
        return HAL_ERR_INVAL;
    n -= 14u;
    if ((n & 3u) || cap < n || !(in[n] & 128u)) return HAL_ERR_INVAL;
    index = read_be32(in+n) & 0x7fffffffu;
    diff = (hal_s32)index - (hal_s32)c->roc;
    if (!srtp_replay_allowed(c, diff) ||
        srtp_auth_tag(c, in, n+4u, 0, tag) != HAL_OK ||
        !srtp_tags_equal(tag, in+n+4, sizeof(tag))) return HAL_ERR_INVAL;
    memcpy(out, in, 8u);
    if (srtp_ctr_xor(c, read_be32(in+4), index >> 16, (hal_u16)index,
                     in+8, n-8u, out+8) != HAL_OK) return HAL_ERR_IO;
    srtp_receive_state_update(c, 0, index, diff);
    *written = n;
    return HAL_OK;
}
