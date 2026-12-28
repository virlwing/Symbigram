#include "call_crypto.h"
#include "mbedtls_compat.h"

#include <string.h>

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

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

static int map_mpi_result(int ret)
{
    if (ret == 0) {
        return HAL_OK;
    }
    if (ret == MBEDTLS_ERR_MPI_ALLOC_FAILED) {
        return HAL_ERR_NOMEM;
    }
    return HAL_ERR_IO;
}

static int ct_equal_16(const hal_u8 *a, const hal_u8 *b)
{
    hal_u8 diff;
    int i;

    diff = 0;
    for (i = 0; i < 16; i++) {
        diff = (hal_u8)(diff | (a[i] ^ b[i]));
    }
    return diff == 0;
}

static void write_be32(hal_u8 *p, hal_u32 v)
{
    p[0] = (hal_u8)((v >> 24) & 0xffu);
    p[1] = (hal_u8)((v >> 16) & 0xffu);
    p[2] = (hal_u8)((v >> 8) & 0xffu);
    p[3] = (hal_u8)(v & 0xffu);
}

static int sha256_two_parts(const hal_u8 *a, hal_size alen,
                            const hal_u8 *b, hal_size blen,
                            hal_u8 out[32])
{
    const mbedtls_md_info_t *info;
    mbedtls_md_context_t ctx;
    int ret;

    info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (info == NULL) {
        return HAL_ERR_IO;
    }

    mbedtls_md_init(&ctx);
    ret = mbedtls_md_setup(&ctx, info, 0);
    if (ret == 0) {
        ret = mbedtls_md_starts(&ctx);
    }
    if (ret == 0 && alen != 0) {
        ret = mbedtls_md_update(&ctx, a, alen);
    }
    if (ret == 0 && blen != 0) {
        ret = mbedtls_md_update(&ctx, b, blen);
    }
    if (ret == 0) {
        ret = mbedtls_md_finish(&ctx, out);
    }
    mbedtls_md_free(&ctx);

    if (ret != 0) {
        mbedtls_platform_zeroize(out, 32);
        return map_md_result(ret);
    }
    return HAL_OK;
}

static int aes_ctr_xor(const hal_u8 aes_key[32], const hal_u8 iv[16],
                       const hal_u8 *in, hal_size len, hal_u8 *out)
{
    mbedtls_aes_context aes;
    hal_u8 counter[16];
    hal_u8 stream_block[16];
    hal_size nc_off;
    int ret;

    memcpy(counter, iv, 16);
    memset(stream_block, 0, sizeof(stream_block));
    nc_off = 0;

    mbedtls_aes_init(&aes);
    ret = mbedtls_aes_setkey_enc(&aes, aes_key, 256);
    if (ret == 0) {
        ret = mbedtls_aes_crypt_ctr(&aes, len, &nc_off,
                                    counter, stream_block,
                                    in, out);
    }
    mbedtls_aes_free(&aes);
    mbedtls_platform_zeroize(counter, sizeof(counter));
    mbedtls_platform_zeroize(stream_block, sizeof(stream_block));

    return ret == 0 ? HAL_OK : HAL_ERR_IO;
}

/*
 * tgcalls PrepareAesKeyIv. x is 128 or 136. key[] is the 256-byte call key.
 */
static int sig_derive_aes_key_iv(const hal_u8 key[CALL_KEY_SIZE],
                                 const hal_u8 msg_key[CALL_SIG_MSG_KEY_SIZE],
                                 int x,
                                 hal_u8 aes_key[32],
                                 hal_u8 iv[16])
{
    hal_u8 sha_a[32];
    hal_u8 sha_b[32];
    int rc;

    rc = sha256_two_parts(msg_key, CALL_SIG_MSG_KEY_SIZE, key + x, 36, sha_a);
    if (rc != HAL_OK) {
        return rc;
    }
    rc = sha256_two_parts(key + 40 + x, 36, msg_key, CALL_SIG_MSG_KEY_SIZE, sha_b);
    if (rc != HAL_OK) {
        mbedtls_platform_zeroize(sha_a, sizeof(sha_a));
        return rc;
    }

    memcpy(aes_key, sha_a, 8);
    memcpy(aes_key + 8, sha_b + 8, 16);
    memcpy(aes_key + 24, sha_a + 24, 8);

    memcpy(iv, sha_b, 4);
    memcpy(iv + 4, sha_a + 8, 8);
    memcpy(iv + 12, sha_b + 24, 4);

    mbedtls_platform_zeroize(sha_a, sizeof(sha_a));
    mbedtls_platform_zeroize(sha_b, sizeof(sha_b));
    return HAL_OK;
}

static int sig_message_key(const hal_u8 key[CALL_KEY_SIZE],
                           int x,
                           const hal_u8 *body, hal_size body_len,
                           hal_u8 msg_key[CALL_SIG_MSG_KEY_SIZE])
{
    hal_u8 hash[32];
    int rc;

    rc = sha256_two_parts(key + 88 + x, 32, body, body_len, hash);
    if (rc != HAL_OK) {
        return rc;
    }
    memcpy(msg_key, hash + 8, CALL_SIG_MSG_KEY_SIZE);
    mbedtls_platform_zeroize(hash, sizeof(hash));
    return HAL_OK;
}

/* ------------------------------------------------------------------------- */
/* DH                                                                        */
/* ------------------------------------------------------------------------- */

static int dh_group_basic_check(const call_dh_group *group)
{
    if (group == NULL || group->p == NULL) {
        return 0;
    }
    if (group->p_len != CALL_KEY_SIZE) {
        return 0;
    }
    if ((group->p[0] & 0x80u) == 0) {
        return 0; /* not a 2048-bit modulus */
    }
    if (group->g < 2u || group->g > 7u) {
        return 0;
    }
    return 1;
}

/*
 * 1 if margin < v < p-margin, 0 if out of range, -1 on MPI error.
 * Telegram call DH uses margin = 2^(2048-64) for the 2048-bit group.
 */
static int dh_check_value(const mbedtls_mpi *v, const mbedtls_mpi *p)
{
    mbedtls_mpi margin;
    mbedtls_mpi upper;
    int ret;

    mbedtls_mpi_init(&margin);
    mbedtls_mpi_init(&upper);

    ret = mbedtls_mpi_lset(&margin, 1);
    if (ret == 0) {
        ret = mbedtls_mpi_shift_l(&margin, (size_t)(CALL_KEY_SIZE * 8u - 64u));
    }
    if (ret == 0) {
        ret = mbedtls_mpi_sub_mpi(&upper, p, &margin);
    }

    if (ret != 0) {
        mbedtls_mpi_free(&margin);
        mbedtls_mpi_free(&upper);
        return -1;
    }

    if (mbedtls_mpi_cmp_mpi(v, &margin) <= 0 ||
        mbedtls_mpi_cmp_mpi(v, &upper) >= 0) {
        ret = 0;
    } else {
        ret = 1;
    }

    mbedtls_mpi_free(&margin);
    mbedtls_mpi_free(&upper);
    return ret;
}

int call_dh_generate(const call_dh_group *group,
                     const hal_u8 *server_random,
                     hal_size server_random_len,
                     call_dh_secret *secret)
{
    mbedtls_mpi p;
    mbedtls_mpi g;
    mbedtls_mpi r;
    mbedtls_mpi pub;
    mbedtls_mpi pm3;
    hal_u8 rnd[CALL_KEY_SIZE];
    int i;
    int rc;
    int valid;

    if (!dh_group_basic_check(group) || secret == NULL) {
        return HAL_ERR_INVAL;
    }
    if (server_random == NULL && server_random_len != 0) {
        return HAL_ERR_INVAL;
    }
    if (server_random != NULL && server_random_len != CALL_KEY_SIZE) {
        return HAL_ERR_INVAL;
    }

    memset(secret, 0, sizeof(*secret));
    memset(rnd, 0, sizeof(rnd));
    mbedtls_mpi_init(&p);
    mbedtls_mpi_init(&g);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&pub);
    mbedtls_mpi_init(&pm3);

    rc = map_mpi_result(mbedtls_mpi_read_binary(&p, group->p, group->p_len));
    if (rc != HAL_OK) {
        goto cleanup;
    }
    rc = map_mpi_result(mbedtls_mpi_lset(&g, (mbedtls_mpi_sint)group->g));
    if (rc != HAL_OK) {
        goto cleanup;
    }

    valid = 0;
    for (i = 0; i < 16; i++) {
        int rr;

        rr = hal_random(rnd, sizeof(rnd));
        if (rr != HAL_OK) {
            rc = HAL_ERR_IO;
            goto cleanup;
        }
        if (server_random != NULL) {
            int j;
            for (j = 0; j < (int)CALL_KEY_SIZE; j++) {
                rnd[j] = (hal_u8)(rnd[j] ^ server_random[j]);
            }
        }

        rc = map_mpi_result(mbedtls_mpi_read_binary(&r, rnd, CALL_KEY_SIZE));
        if (rc != HAL_OK) {
            goto cleanup;
        }
        rc = map_mpi_result(mbedtls_mpi_sub_int(&pm3, &p, 3));
        if (rc != HAL_OK) {
            goto cleanup;
        }
        rc = map_mpi_result(mbedtls_mpi_mod_mpi(&r, &r, &pm3));
        if (rc != HAL_OK) {
            goto cleanup;
        }
        rc = map_mpi_result(mbedtls_mpi_add_int(&r, &r, 2));
        if (rc != HAL_OK) {
            goto cleanup;
        }
        rc = map_mpi_result(mbedtls_mpi_exp_mod(&pub, &g, &r, &p, NULL));
        if (rc != HAL_OK) {
            goto cleanup;
        }

        valid = dh_check_value(&pub, &p);
        if (valid < 0) {
            rc = HAL_ERR_IO;
            goto cleanup;
        }
        if (valid > 0) {
            break;
        }
        rc = HAL_OK;
    }

    if (valid <= 0) {
        rc = HAL_ERR_IO;
        goto cleanup;
    }

    rc = map_mpi_result(mbedtls_mpi_write_binary(&r, secret->exp, CALL_KEY_SIZE));
    if (rc != HAL_OK) {
        goto cleanup;
    }
    rc = map_mpi_result(mbedtls_mpi_write_binary(&pub, secret->pub, CALL_KEY_SIZE));
    if (rc != HAL_OK) {
        goto cleanup;
    }

    rc = HAL_OK;

cleanup:
    if (rc != HAL_OK) {
        memset(secret, 0, sizeof(*secret));
    }
    mbedtls_platform_zeroize(rnd, sizeof(rnd));
    mbedtls_mpi_free(&p);
    mbedtls_mpi_free(&g);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&pub);
    mbedtls_mpi_free(&pm3);
    return rc;
}

int call_key_fingerprint(const hal_u8 key[CALL_KEY_SIZE],
                         hal_u8 fingerprint_le[CALL_KEY_FINGERPRINT_SIZE])
{
    const mbedtls_md_info_t *info;
    hal_u8 digest[20];
    int ret;

    if (key == NULL || fingerprint_le == NULL) {
        return HAL_ERR_INVAL;
    }
    info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    if (info == NULL) {
        return HAL_ERR_IO;
    }
    ret = mbedtls_md(info, key, CALL_KEY_SIZE, digest);
    if (ret != 0) {
        return map_md_result(ret);
    }
    memcpy(fingerprint_le, digest + 12, CALL_KEY_FINGERPRINT_SIZE);
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return HAL_OK;
}

int call_dh_compute_key(const call_dh_group *group,
                        const call_dh_secret *secret,
                        const hal_u8 *peer_public,
                        hal_size peer_public_len,
                        hal_u8 shared_key[CALL_KEY_SIZE],
                        hal_u8 fingerprint_le[CALL_KEY_FINGERPRINT_SIZE])
{
    mbedtls_mpi p;
    mbedtls_mpi exp;
    mbedtls_mpi peer;
    mbedtls_mpi shared;
    int rc;
    int valid;

    if (!dh_group_basic_check(group) || secret == NULL ||
        shared_key == NULL || peer_public == NULL ||
        peer_public_len == 0 || peer_public_len > CALL_KEY_SIZE) {
        return HAL_ERR_INVAL;
    }

    memset(shared_key, 0, CALL_KEY_SIZE);
    if (fingerprint_le != NULL) {
        memset(fingerprint_le, 0, CALL_KEY_FINGERPRINT_SIZE);
    }

    mbedtls_mpi_init(&p);
    mbedtls_mpi_init(&exp);
    mbedtls_mpi_init(&peer);
    mbedtls_mpi_init(&shared);

    rc = map_mpi_result(mbedtls_mpi_read_binary(&p, group->p, group->p_len));
    if (rc != HAL_OK) {
        goto cleanup;
    }
    rc = map_mpi_result(mbedtls_mpi_read_binary(&exp, secret->exp, CALL_KEY_SIZE));
    if (rc != HAL_OK) {
        goto cleanup;
    }
    rc = map_mpi_result(mbedtls_mpi_read_binary(&peer, peer_public, peer_public_len));
    if (rc != HAL_OK) {
        goto cleanup;
    }

    valid = dh_check_value(&peer, &p);
    if (valid < 0) {
        rc = HAL_ERR_IO;
        goto cleanup;
    }
    if (valid == 0) {
        rc = HAL_ERR_INVAL;
        goto cleanup;
    }

    rc = map_mpi_result(mbedtls_mpi_exp_mod(&shared, &peer, &exp, &p, NULL));
    if (rc != HAL_OK) {
        goto cleanup;
    }
    rc = map_mpi_result(mbedtls_mpi_write_binary(&shared, shared_key, CALL_KEY_SIZE));
    if (rc != HAL_OK) {
        goto cleanup;
    }

    if (fingerprint_le != NULL) {
        rc = call_key_fingerprint(shared_key, fingerprint_le);
        if (rc != HAL_OK) {
            goto cleanup;
        }
    }
    rc = HAL_OK;

cleanup:
    if (rc != HAL_OK) {
        memset(shared_key, 0, CALL_KEY_SIZE);
        if (fingerprint_le != NULL) {
            memset(fingerprint_le, 0, CALL_KEY_FINGERPRINT_SIZE);
        }
    }
    mbedtls_mpi_free(&p);
    mbedtls_mpi_free(&exp);
    mbedtls_mpi_free(&peer);
    mbedtls_mpi_free(&shared);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* V2 EncryptedConnection plaintext builders                                 */
/* ------------------------------------------------------------------------- */

int call_sig_build_message_body(hal_u32 seq,
                                const void *payload,
                                hal_size payload_len,
                                hal_u8 *body_out,
                                hal_size body_cap,
                                hal_size *body_len)
{
    hal_size need;

    if (body_out == NULL || body_len == NULL ||
        (payload == NULL && payload_len != 0)) {
        return HAL_ERR_INVAL;
    }
    *body_len = 0;
    if (payload_len > (hal_size)0xffffffffu) {
        return HAL_ERR_INVAL;
    }
    if (body_cap < 9 || payload_len > body_cap - 9) {
        return HAL_ERR_NOMEM;
    }
    need = 9 + payload_len;

    write_be32(body_out, seq);
    body_out[4] = CALL_SIG_TAG_CUSTOM;
    write_be32(body_out + 5, (hal_u32)payload_len);
    if (payload_len != 0) {
        memcpy(body_out + 9, payload, payload_len);
    }
    *body_len = need;
    return HAL_OK;
}

int call_sig_build_acks_body(hal_u32 head_seq,
                             const hal_u32 *ack_seqs,
                             hal_size ack_count,
                             hal_u8 *body_out,
                             hal_size body_cap,
                             hal_size *body_len)
{
    hal_size need;
    hal_size i;
    hal_u8 *p;

    if (body_out == NULL || ack_seqs == NULL || body_len == NULL ||
        ack_count == 0) {
        return HAL_ERR_INVAL;
    }
    *body_len = 0;
    if (ack_count > (((hal_size)-1) - 5) / 5) {
        return HAL_ERR_INVAL;
    }
    need = 5 + ack_count * 5;
    if (body_cap < need) {
        return HAL_ERR_NOMEM;
    }

    write_be32(body_out, head_seq);
    body_out[4] = CALL_SIG_TAG_EMPTY;
    p = body_out + 5;
    for (i = 0; i < ack_count; i++) {
        write_be32(p, ack_seqs[i]);
        p[4] = CALL_SIG_TAG_ACK;
        p += 5;
    }
    *body_len = need;
    return HAL_OK;
}

/* ------------------------------------------------------------------------- */
/* V2 EncryptedConnection packet crypto                                      */
/* ------------------------------------------------------------------------- */

int call_sig_encrypt_packet(const hal_u8 key[CALL_KEY_SIZE],
                            hal_bool local_is_caller,
                            const hal_u8 *body,
                            hal_size body_len,
                            hal_u8 *packet_out,
                            hal_size packet_cap,
                            hal_size *packet_len)
{
    hal_u8 msg_key[CALL_SIG_MSG_KEY_SIZE];
    hal_u8 aes_key[32];
    hal_u8 iv[16];
    int x;
    int rc;

    if (key == NULL || body == NULL || packet_out == NULL ||
        packet_len == NULL) {
        return HAL_ERR_INVAL;
    }
    *packet_len = 0;
    if (body_len < 1) {
        return HAL_ERR_INVAL;
    }
    if (packet_cap < CALL_SIG_MSG_KEY_SIZE ||
        body_len > packet_cap - CALL_SIG_MSG_KEY_SIZE) {
        return HAL_ERR_NOMEM;
    }

    x = local_is_caller ? 128 : 136;
    rc = sig_message_key(key, x, body, body_len, msg_key);
    if (rc != HAL_OK) {
        goto cleanup;
    }
    rc = sig_derive_aes_key_iv(key, msg_key, x, aes_key, iv);
    if (rc != HAL_OK) {
        goto cleanup;
    }

    memcpy(packet_out, msg_key, CALL_SIG_MSG_KEY_SIZE);
    rc = aes_ctr_xor(aes_key, iv, body, body_len,
                     packet_out + CALL_SIG_MSG_KEY_SIZE);
    if (rc != HAL_OK) {
        goto cleanup;
    }
    *packet_len = CALL_SIG_MSG_KEY_SIZE + body_len;
    rc = HAL_OK;

cleanup:
    mbedtls_platform_zeroize(msg_key, sizeof(msg_key));
    mbedtls_platform_zeroize(aes_key, sizeof(aes_key));
    mbedtls_platform_zeroize(iv, sizeof(iv));
    if (rc != HAL_OK) {
        *packet_len = 0;
    }
    return rc;
}

int call_sig_decrypt_packet(const hal_u8 key[CALL_KEY_SIZE],
                            hal_bool local_is_caller,
                            const hal_u8 *packet,
                            hal_size packet_len,
                            hal_u8 *body_out,
                            hal_size body_cap,
                            hal_size *body_len)
{
    hal_u8 msg_key[CALL_SIG_MSG_KEY_SIZE];
    hal_u8 expected_msg_key[CALL_SIG_MSG_KEY_SIZE];
    hal_u8 aes_key[32];
    hal_u8 iv[16];
    hal_size blen;
    int x;
    int rc;

    if (key == NULL || packet == NULL || body_out == NULL ||
        body_len == NULL) {
        return HAL_ERR_INVAL;
    }
    *body_len = 0;
    if (packet_len < 21 || packet_len < CALL_SIG_MSG_KEY_SIZE + 5) {
        return HAL_ERR_INVAL;
    }
    blen = packet_len - CALL_SIG_MSG_KEY_SIZE;
    if (body_cap < blen) {
        return HAL_ERR_NOMEM;
    }

    memcpy(msg_key, packet, CALL_SIG_MSG_KEY_SIZE);
    x = local_is_caller ? 136 : 128;
    rc = sig_derive_aes_key_iv(key, msg_key, x, aes_key, iv);
    if (rc != HAL_OK) {
        goto cleanup;
    }
    rc = aes_ctr_xor(aes_key, iv, packet + CALL_SIG_MSG_KEY_SIZE, blen, body_out);
    if (rc != HAL_OK) {
        goto cleanup;
    }
    rc = sig_message_key(key, x, body_out, blen, expected_msg_key);
    if (rc != HAL_OK) {
        goto cleanup;
    }
    if (!ct_equal_16(msg_key, expected_msg_key)) {
        mbedtls_platform_zeroize(body_out, blen);
        rc = HAL_ERR_INVAL;
        goto cleanup;
    }
    *body_len = blen;
    rc = HAL_OK;

cleanup:
    if (rc != HAL_OK) {
        *body_len = 0;
    }
    mbedtls_platform_zeroize(msg_key, sizeof(msg_key));
    mbedtls_platform_zeroize(expected_msg_key, sizeof(expected_msg_key));
    mbedtls_platform_zeroize(aes_key, sizeof(aes_key));
    mbedtls_platform_zeroize(iv, sizeof(iv));
    return rc;
}
