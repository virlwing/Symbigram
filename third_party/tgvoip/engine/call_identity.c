/* Per-call ECDSA P-256 certificate identity. Strict C89. */
#include "call_identity.h"
#include "mbedtls_compat.h"

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecp.h>
#include <mbedtls/sha256.h>
#include <mbedtls/x509_crt.h>

#include <string.h>

static const char identity_personalization[] = "symbigram-call-identity";

static int identity_entropy_cb(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    if (hal_random(out, (hal_size)len) != HAL_OK)
        return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    return 0;
}

static int identity_error(int rc)
{
    if (rc == 0) return HAL_OK;
    if (rc == MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED) return HAL_ERR_IO;
    if (rc == MBEDTLS_ERR_X509_BUFFER_TOO_SMALL) return HAL_ERR_NOMEM;
    if (rc == MBEDTLS_ERR_PK_ALLOC_FAILED) return HAL_ERR_NOMEM;
    return HAL_ERR_IO;
}

int call_identity_generate(char *cert_pem, hal_size cert_cap, hal_size *cert_len,
                           char *key_pem, hal_size key_cap, hal_size *key_len,
                           hal_u8 fingerprint[CALL_IDENTITY_FINGERPRINT_LEN])
{
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_context key;
    mbedtls_x509write_cert writer;
    mbedtls_x509_crt parsed;
    unsigned char serial[16];
    int rc;
    int result;
    hal_size used;

    if (cert_pem == NULL || key_pem == NULL || cert_len == NULL
        || key_len == NULL || fingerprint == NULL || cert_cap == 0u
        || key_cap == 0u)
        return HAL_ERR_INVAL;

    *cert_len = 0u;
    *key_len = 0u;
    memset(fingerprint, 0, CALL_IDENTITY_FINGERPRINT_LEN);

    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_pk_init(&key);
    mbedtls_x509write_crt_init(&writer);
    mbedtls_x509_crt_init(&parsed);

    rc = mbedtls_ctr_drbg_seed(&drbg, identity_entropy_cb, NULL,
                               (const unsigned char *)identity_personalization,
                               sizeof(identity_personalization) - 1u);
    if (rc != 0) {
        result = identity_error(rc);
        goto cleanup;
    }

    rc = mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if (rc != 0) {
        result = identity_error(rc);
        goto cleanup;
    }
    rc = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key),
                             mbedtls_ctr_drbg_random, &drbg);
    if (rc != 0) {
        result = identity_error(rc);
        goto cleanup;
    }

    rc = mbedtls_ctr_drbg_random(&drbg, serial, sizeof(serial));
    if (rc != 0) {
        result = identity_error(rc);
        goto cleanup;
    }
    serial[0] = (unsigned char)((serial[0] & 0x7fu) | 0x01u);

    mbedtls_x509write_crt_set_version(&writer, MBEDTLS_X509_CRT_VERSION_3);
    rc = mbedtls_x509write_crt_set_serial_raw(&writer, serial, sizeof(serial));
    if (rc != 0) {
        result = identity_error(rc);
        goto cleanup;
    }
    rc = mbedtls_x509write_crt_set_subject_name(&writer, "CN=Symbigram Call");
    if (rc != 0) {
        result = identity_error(rc);
        goto cleanup;
    }
    rc = mbedtls_x509write_crt_set_issuer_name(&writer, "CN=Symbigram Call");
    if (rc != 0) {
        result = identity_error(rc);
        goto cleanup;
    }
    rc = mbedtls_x509write_crt_set_validity(&writer, "20250101000000",
                                            "20350101000000");
    if (rc != 0) {
        result = identity_error(rc);
        goto cleanup;
    }
    mbedtls_x509write_crt_set_subject_key(&writer, &key);
    mbedtls_x509write_crt_set_issuer_key(&writer, &key);
    mbedtls_x509write_crt_set_md_alg(&writer, MBEDTLS_MD_SHA256);
    rc = mbedtls_x509write_crt_set_basic_constraints(&writer, 0, -1);
    if (rc != 0) {
        result = identity_error(rc);
        goto cleanup;
    }
    rc = mbedtls_x509write_crt_set_key_usage(&writer,
                                              MBEDTLS_X509_KU_DIGITAL_SIGNATURE);
    if (rc != 0) {
        result = identity_error(rc);
        goto cleanup;
    }

    rc = mbedtls_x509write_crt_pem(&writer, (unsigned char *)cert_pem,
                                   (size_t)cert_cap, mbedtls_ctr_drbg_random,
                                   &drbg);
    if (rc != 0) {
        result = identity_error(rc);
        goto cleanup;
    }
    used = (hal_size)strlen(cert_pem);
    if (used == 0u || used >= cert_cap) {
        result = HAL_ERR_IO;
        goto cleanup;
    }
    *cert_len = used;

    rc = mbedtls_pk_write_key_pem(&key, (unsigned char *)key_pem,
                                  (size_t)key_cap);
    if (rc != 0) {
        *cert_len = 0u;
        result = identity_error(rc);
        goto cleanup;
    }
    used = (hal_size)strlen(key_pem);
    if (used == 0u || used >= key_cap) {
        *cert_len = 0u;
        result = HAL_ERR_IO;
        goto cleanup;
    }
    *key_len = used;

    rc = mbedtls_x509_crt_parse(&parsed, (const unsigned char *)cert_pem,
                                strlen(cert_pem) + 1u);
    if (rc != 0 || parsed.raw.len == 0u) {
        *cert_len = 0u;
        *key_len = 0u;
        result = HAL_ERR_IO;
        goto cleanup;
    }
    rc = mbedtls_sha256(parsed.raw.p, parsed.raw.len, fingerprint, 0);
    if (rc != 0) {
        *cert_len = 0u;
        *key_len = 0u;
        memset(fingerprint, 0, CALL_IDENTITY_FINGERPRINT_LEN);
        result = HAL_ERR_IO;
        goto cleanup;
    }
    result = HAL_OK;

cleanup:
    mbedtls_x509_crt_free(&parsed);
    mbedtls_x509write_crt_free(&writer);
    mbedtls_pk_free(&key);
    mbedtls_ctr_drbg_free(&drbg);
    return result;
}
