#include "dtls_srtp.h"
#include "mbedtls_compat.h"

#include <string.h>

struct voip_dtls {
    mbedtls_ssl_config conf;
    mbedtls_ssl_context ssl;
    mbedtls_x509_crt cert;
    mbedtls_pk_context pk;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ssl_cookie_ctx cookie;

    voip_dtls_io io;
    int role;
    int ready;
    int established;
    int failed_rc;
    int last_tls_error;

    /* DTLS retransmission timer, driven by io.now_ms(). */
    hal_u32 timer_start_ms;
    hal_u32 timer_int_ms;
    hal_u32 timer_fin_ms;

    hal_size peer_transport_id_len;
    hal_u8 peer_transport_id[255];

    int has_expected_fp;
    hal_u8 expected_fp[VOIP_DTLS_FINGERPRINT_SHA256_LEN];
    hal_u8 local_fp[VOIP_DTLS_FINGERPRINT_SHA256_LEN];
    hal_u8 peer_fp[VOIP_DTLS_FINGERPRINT_SHA256_LEN];
    int peer_fp_valid;

    int export_captured;
    hal_u8 master_secret[48];
    hal_u8 randbytes[64];
    mbedtls_tls_prf_types prf_type;
    hal_u8 srtp_keying[VOIP_DTLS_SRTP_KEYING_LEN];
};

/* WebRTC's mandatory DTLS 1.2 cipher suite for ECDSA certificates. */
static const int dtls_ciphersuites[] = {
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    0
};

/* Only the SRTP profile implemented by engine/srtp.c. */
static const mbedtls_ssl_srtp_profile dtls_srtp_profiles[] = {
    MBEDTLS_TLS_SRTP_AES128_CM_HMAC_SHA1_80,
    MBEDTLS_TLS_SRTP_UNSET
};

static int dtls_entropy_cb(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    if (hal_random(out, (hal_size)len) != HAL_OK) {
        return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    }
    return 0;
}

/*
 * WebRTC does not chain-verify DTLS certificates: it pins the SHA-256
 * fingerprint through the MTProto-protected signaling channel. Return 0 here
 * and perform the mandatory fingerprint comparison after the handshake.
 */
static int dtls_verify_accept(void *ctx, mbedtls_x509_crt *crt,
                              int depth, uint32_t *flags)
{
    (void)ctx;
    (void)crt;
    (void)depth;
    (void)flags;
    return 0;
}

static void dtls_timer_set(void *ctx, uint32_t int_ms, uint32_t fin_ms)
{
    voip_dtls *d;

    d = (voip_dtls *)ctx;
    d->timer_int_ms = (hal_u32)int_ms;
    d->timer_fin_ms = (hal_u32)fin_ms;
    if (fin_ms != 0) {
        d->timer_start_ms = d->io.now_ms(d->io.ctx);
    }
}

static int dtls_timer_get(void *ctx)
{
    voip_dtls *d;
    hal_u32 elapsed;

    d = (voip_dtls *)ctx;
    if (d->timer_fin_ms == 0) {
        return -1;
    }
    elapsed = d->io.now_ms(d->io.ctx) - d->timer_start_ms;
    if (elapsed >= d->timer_fin_ms) {
        return 2;
    }
    if (elapsed >= d->timer_int_ms) {
        return 1;
    }
    return 0;
}

static int dtls_bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    voip_dtls *d;
    int rc;

    d = (voip_dtls *)ctx;
    rc = d->io.send(d->io.ctx, buf, (hal_size)len);
    if (rc == HAL_ERR_AGAIN) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    if (rc != HAL_OK) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    return (int)len;
}

static int dtls_bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    voip_dtls *d;
    hal_size got;
    int rc;

    d = (voip_dtls *)ctx;
    got = 0;
    rc = d->io.recv(d->io.ctx, buf, (hal_size)len, &got);
    if (rc == HAL_ERR_AGAIN) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    if (rc != HAL_OK || got == 0) {
        return got == 0 && rc == HAL_OK ? MBEDTLS_ERR_SSL_WANT_READ :
                                          MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    return (int)got;
}

static void dtls_export_cb(void *p_expkey,
                           mbedtls_ssl_key_export_type secret_type,
                           const unsigned char *secret,
                           size_t secret_len,
                           const unsigned char client_random[32],
                           const unsigned char server_random[32],
                           mbedtls_tls_prf_types tls_prf_type)
{
    voip_dtls *d;

    d = (voip_dtls *)p_expkey;
    if (secret_type != MBEDTLS_SSL_KEY_EXPORT_TLS12_MASTER_SECRET) {
        return;
    }
    if (secret_len != sizeof(d->master_secret)) {
        return;
    }
    memcpy(d->master_secret, secret, sizeof(d->master_secret));
    memcpy(d->randbytes, client_random, 32);
    memcpy(d->randbytes + 32, server_random, 32);
    d->prf_type = tls_prf_type;
    d->export_captured = 1;
}

static int dtls_sha256(const unsigned char *data, hal_size len,
                       hal_u8 out[VOIP_DTLS_FINGERPRINT_SHA256_LEN])
{
    const mbedtls_md_info_t *info;
    int ret;

    info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (info == NULL) {
        return HAL_ERR_IO;
    }
    ret = mbedtls_md(info, data, (size_t)len, out);
    if (ret != 0) {
        return HAL_ERR_IO;
    }
    return HAL_OK;
}

static int dtls_ct_equal(const hal_u8 *a, const hal_u8 *b, hal_size len)
{
    hal_u8 diff;
    hal_size i;

    diff = 0;
    for (i = 0; i < len; i++) {
        diff = (hal_u8)(diff | (a[i] ^ b[i]));
    }
    return diff == 0;
}

int voip_dtls_create(voip_dtls **out, hal_arena *arena,
                     const voip_dtls_config *cfg)
{
    voip_dtls *d;
    int ret;
    int rc;

    if (out == NULL) {
        return HAL_ERR_INVAL;
    }
    *out = NULL;
    if (arena == NULL || cfg == NULL) {
        return HAL_ERR_INVAL;
    }
    if (cfg->role != VOIP_DTLS_ROLE_CLIENT &&
        cfg->role != VOIP_DTLS_ROLE_SERVER) {
        return HAL_ERR_INVAL;
    }
    if (cfg->cert_pem == NULL || cfg->cert_pem_len == 0 ||
        cfg->key_pem == NULL || cfg->key_pem_len == 0) {
        return HAL_ERR_INVAL;
    }
    if (cfg->io.send == NULL || cfg->io.recv == NULL ||
        cfg->io.now_ms == NULL) {
        return HAL_ERR_INVAL;
    }
    if (cfg->expected_peer_fingerprint_len != 0 &&
        (cfg->expected_peer_fingerprint == NULL ||
         cfg->expected_peer_fingerprint_len !=
             VOIP_DTLS_FINGERPRINT_SHA256_LEN)) {
        return HAL_ERR_INVAL;
    }
    if (cfg->expected_peer_fingerprint_len == 0 &&
        cfg->expected_peer_fingerprint != NULL) {
        return HAL_ERR_INVAL;
    }
    if (cfg->role == VOIP_DTLS_ROLE_SERVER &&
        (cfg->peer_transport_id == NULL || cfg->peer_transport_id_len == 0 ||
         cfg->peer_transport_id_len > 255u)) {
        return HAL_ERR_INVAL;
    }

    d = (voip_dtls *)hal_arena_alloc(arena, sizeof(*d), 8);
    if (d == NULL) {
        return HAL_ERR_NOMEM;
    }
    memset(d, 0, sizeof(*d));
    d->io = cfg->io;
    d->role = cfg->role;
    if (cfg->role == VOIP_DTLS_ROLE_SERVER) {
        d->peer_transport_id_len = cfg->peer_transport_id_len;
        memcpy(d->peer_transport_id, cfg->peer_transport_id,
               cfg->peer_transport_id_len);
    }

    mbedtls_ssl_config_init(&d->conf);
    mbedtls_ssl_init(&d->ssl);
    mbedtls_x509_crt_init(&d->cert);
    mbedtls_pk_init(&d->pk);
    mbedtls_ctr_drbg_init(&d->drbg);
    mbedtls_ssl_cookie_init(&d->cookie);

    rc = HAL_OK;
    if (cfg->expected_peer_fingerprint_len != 0) {
        memcpy(d->expected_fp, cfg->expected_peer_fingerprint,
               VOIP_DTLS_FINGERPRINT_SHA256_LEN);
        d->has_expected_fp = 1;
    }

    ret = mbedtls_ctr_drbg_seed(&d->drbg, dtls_entropy_cb, NULL,
                                (const unsigned char *)"tgvoip-dtls",
                                sizeof("tgvoip-dtls") - 1);
    if (ret != 0) {
        rc = HAL_ERR_IO;
        goto fail;
    }
    ret = mbedtls_x509_crt_parse(&d->cert,
                                 (const unsigned char *)cfg->cert_pem,
                                 (size_t)cfg->cert_pem_len);
    if (ret != 0) {
        rc = HAL_ERR_IO;
        goto fail;
    }
    ret = mbedtls_pk_parse_key(&d->pk,
                               (const unsigned char *)cfg->key_pem,
                               (size_t)cfg->key_pem_len,
                               NULL, 0, mbedtls_ctr_drbg_random, &d->drbg);
    if (ret != 0) {
        rc = HAL_ERR_IO;
        goto fail;
    }

    rc = dtls_sha256(d->cert.raw.p, (hal_size)d->cert.raw.len, d->local_fp);
    if (rc != HAL_OK) {
        goto fail;
    }

    ret = mbedtls_ssl_config_defaults(
        &d->conf,
        cfg->role == VOIP_DTLS_ROLE_CLIENT ? MBEDTLS_SSL_IS_CLIENT :
                                             MBEDTLS_SSL_IS_SERVER,
        MBEDTLS_SSL_TRANSPORT_DATAGRAM,
        MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        rc = HAL_ERR_IO;
        goto fail;
    }
    if (cfg->role == VOIP_DTLS_ROLE_SERVER) {
        ret = mbedtls_ssl_cookie_setup(&d->cookie, mbedtls_ctr_drbg_random,
                                       &d->drbg);
        if (ret != 0) {
            rc = HAL_ERR_IO;
            goto fail;
        }
        mbedtls_ssl_conf_dtls_cookies(&d->conf,
                                      mbedtls_ssl_cookie_write,
                                      mbedtls_ssl_cookie_check,
                                      &d->cookie);
    }

    mbedtls_ssl_conf_rng(&d->conf, mbedtls_ctr_drbg_random, &d->drbg);
    /*
     * WebRTC has no PKI here, so mbedtls chain verification is not usable.
     * OPTIONAL still sends/requests certificates on both sides (unlike NONE),
     * avoids requiring a CA chain or hostname, and lets our callback accept
     * the self-signed cert. The call fails later unless the peer certificate
     * exists and its SHA-256 fingerprint matches call signaling.
     */
    mbedtls_ssl_conf_authmode(&d->conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
    mbedtls_ssl_conf_verify(&d->conf, dtls_verify_accept, NULL);
    mbedtls_ssl_conf_min_tls_version(&d->conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&d->conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_ciphersuites(&d->conf, dtls_ciphersuites);

    ret = mbedtls_ssl_conf_own_cert(&d->conf, &d->cert, &d->pk);
    if (ret != 0) {
        rc = HAL_ERR_IO;
        goto fail;
    }
    ret = mbedtls_ssl_conf_dtls_srtp_protection_profiles(
        &d->conf, dtls_srtp_profiles);
    if (ret != 0) {
        rc = HAL_ERR_IO;
        goto fail;
    }
    ret = mbedtls_ssl_setup(&d->ssl, &d->conf);
    if (ret != 0) {
        rc = HAL_ERR_IO;
        goto fail;
    }

    mbedtls_ssl_set_bio(&d->ssl, d, dtls_bio_send, dtls_bio_recv, NULL);
    mbedtls_ssl_set_timer_cb(&d->ssl, d, dtls_timer_set, dtls_timer_get);
    mbedtls_ssl_set_export_keys_cb(&d->ssl, dtls_export_cb, d);
    if (cfg->role == VOIP_DTLS_ROLE_SERVER) {
        ret = mbedtls_ssl_set_client_transport_id(
            &d->ssl, d->peer_transport_id, (size_t)d->peer_transport_id_len);
        if (ret != 0) {
            rc = HAL_ERR_IO;
            goto fail;
        }
    }

    d->ready = 1;
    *out = d;
    return HAL_OK;

fail:
    mbedtls_ssl_free(&d->ssl);
    mbedtls_ssl_config_free(&d->conf);
    mbedtls_x509_crt_free(&d->cert);
    mbedtls_pk_free(&d->pk);
    mbedtls_ctr_drbg_free(&d->drbg);
    mbedtls_ssl_cookie_free(&d->cookie);
    mbedtls_platform_zeroize(d, sizeof(*d));
    hal_arena_free(arena, d);
    return rc;
}

void voip_dtls_destroy(voip_dtls *dtls)
{
    if (dtls == NULL) {
        return;
    }
    mbedtls_ssl_free(&dtls->ssl);
    mbedtls_ssl_config_free(&dtls->conf);
    mbedtls_x509_crt_free(&dtls->cert);
    mbedtls_pk_free(&dtls->pk);
    mbedtls_ctr_drbg_free(&dtls->drbg);
    mbedtls_ssl_cookie_free(&dtls->cookie);
    mbedtls_platform_zeroize(dtls, sizeof(*dtls));
}

static int dtls_finalize(voip_dtls *d)
{
    mbedtls_dtls_srtp_info info;
    const mbedtls_x509_crt *peer;
    int ret;
    int rc;

    memset(&info, 0, sizeof(info));
    mbedtls_ssl_get_dtls_srtp_negotiation_result(&d->ssl, &info);
    if (info.chosen_dtls_srtp_profile !=
        MBEDTLS_TLS_SRTP_AES128_CM_HMAC_SHA1_80) {
        return HAL_ERR_INVAL;
    }
    if (!d->export_captured) {
        return HAL_ERR_IO;
    }

    ret = mbedtls_ssl_tls_prf(d->prf_type,
                              d->master_secret, sizeof(d->master_secret),
                              "EXTRACTOR-dtls_srtp",
                              d->randbytes, sizeof(d->randbytes),
                              d->srtp_keying, sizeof(d->srtp_keying));
    if (ret != 0) {
        d->last_tls_error = ret;
        return HAL_ERR_IO;
    }

    peer = mbedtls_ssl_get_peer_cert(&d->ssl);
    if (peer == NULL) {
        return HAL_ERR_IO;
    }
    rc = dtls_sha256(peer->raw.p, (hal_size)peer->raw.len, d->peer_fp);
    if (rc != HAL_OK) {
        return rc;
    }
    if (d->has_expected_fp &&
        !dtls_ct_equal(d->peer_fp, d->expected_fp,
                       VOIP_DTLS_FINGERPRINT_SHA256_LEN)) {
        return HAL_ERR_INVAL;
    }

    d->peer_fp_valid = 1;
    d->established = 1;
    return HAL_OK;
}

int voip_dtls_poll(voip_dtls *dtls)
{
    int ret;
    int rc;

    if (dtls == NULL || !dtls->ready) {
        return HAL_ERR_INVAL;
    }
    if (dtls->established) {
        return HAL_OK;
    }
    if (dtls->failed_rc != HAL_OK) {
        return dtls->failed_rc;
    }

    ret = mbedtls_ssl_handshake(&dtls->ssl);
    if (ret == 0) {
        rc = dtls_finalize(dtls);
        if (rc != HAL_OK) {
            dtls->failed_rc = rc;
        }
        return rc;
    }
    if (ret == MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED) {
        /*
         * DTLS cookie round-trip: mbedtls sent HelloVerifyRequest and returns
         * this value. Reset the handshake state, bind the peer id again and
         * wait for the client's ClientHello carrying the cookie.
         */
        ret = mbedtls_ssl_session_reset(&dtls->ssl);
        if (ret != 0) {
            dtls->last_tls_error = ret;
            dtls->failed_rc = HAL_ERR_IO;
            return dtls->failed_rc;
        }
        mbedtls_ssl_set_bio(&dtls->ssl, dtls, dtls_bio_send, dtls_bio_recv,
                            NULL);
        mbedtls_ssl_set_timer_cb(&dtls->ssl, dtls,
                                 dtls_timer_set, dtls_timer_get);
        mbedtls_ssl_set_export_keys_cb(&dtls->ssl, dtls_export_cb, dtls);
        ret = mbedtls_ssl_set_client_transport_id(
            &dtls->ssl, dtls->peer_transport_id,
            (size_t)dtls->peer_transport_id_len);
        if (ret != 0) {
            dtls->last_tls_error = ret;
            dtls->failed_rc = HAL_ERR_IO;
            return dtls->failed_rc;
        }
        return HAL_ERR_AGAIN;
    }
    if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
        ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
        return HAL_ERR_AGAIN;
    }

    dtls->last_tls_error = ret;
    dtls->failed_rc = HAL_ERR_IO;
    return dtls->failed_rc;
}

int voip_dtls_local_fingerprint_sha256(
    const voip_dtls *dtls,
    hal_u8 out[VOIP_DTLS_FINGERPRINT_SHA256_LEN])
{
    if (dtls == NULL || out == NULL || !dtls->ready) {
        return HAL_ERR_INVAL;
    }
    memcpy(out, dtls->local_fp, VOIP_DTLS_FINGERPRINT_SHA256_LEN);
    return HAL_OK;
}

int voip_dtls_peer_fingerprint_sha256(
    const voip_dtls *dtls,
    hal_u8 out[VOIP_DTLS_FINGERPRINT_SHA256_LEN])
{
    if (dtls == NULL || out == NULL || !dtls->ready) {
        return HAL_ERR_INVAL;
    }
    if (!dtls->peer_fp_valid) {
        return HAL_ERR_AGAIN;
    }
    memcpy(out, dtls->peer_fp, VOIP_DTLS_FINGERPRINT_SHA256_LEN);
    return HAL_OK;
}

int voip_dtls_export_srtp(const voip_dtls *dtls,
                          hal_u8 keying[VOIP_DTLS_SRTP_KEYING_LEN])
{
    if (dtls == NULL || keying == NULL || !dtls->ready) {
        return HAL_ERR_INVAL;
    }
    if (!dtls->established) {
        return HAL_ERR_AGAIN;
    }
    memcpy(keying, dtls->srtp_keying, VOIP_DTLS_SRTP_KEYING_LEN);
    return HAL_OK;
}

int voip_dtls_last_tls_error(const voip_dtls *dtls)
{
    return dtls == NULL ? 0 : dtls->last_tls_error;
}
