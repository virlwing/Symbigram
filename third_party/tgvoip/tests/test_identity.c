/* Per-call certificate identity tests. */
#include "call_identity.h"
#include "hal_sim.h"
#include "mbedtls_compat.h"

#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>
#include <mbedtls/x509_crt.h>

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

static void hex_fp(const hal_u8 fp[32], char *out)
{
    static const char digits[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) {
        out[i * 2] = digits[fp[i] >> 4];
        out[i * 2 + 1] = digits[fp[i] & 15];
    }
    out[64] = '\0';
}

int main(void)
{
    char cert[4096];
    char key[2048];
    hal_size cert_len = 0;
    hal_size key_len = 0;
    hal_u8 fp[32];
    mbedtls_x509_crt parsed;
    mbedtls_pk_context parsed_key;
    unsigned char digest[32];
    char fp_text[65];
    char cert2[4096];
    char key2[2048];
    hal_size cert2_len = 0;
    hal_size key2_len = 0;
    hal_u8 fp2[32];
    int rc;

    hal_sim_reset();
    rc = call_identity_generate(cert, sizeof(cert), &cert_len,
                                key, sizeof(key), &key_len, fp);
    CHECK(rc == HAL_OK, "identity generation succeeds");
    CHECK(cert_len > 500u && cert_len < sizeof(cert), "certificate PEM length is plausible");
    CHECK(key_len > 100u && key_len < sizeof(key), "private key PEM length is plausible");
    CHECK(strstr(cert, "-----BEGIN CERTIFICATE-----") != NULL
          && strstr(cert, "-----END CERTIFICATE-----") != NULL,
          "certificate is PEM");
    CHECK(strstr(key, "PRIVATE KEY-----") != NULL, "key is PEM");
    CHECK(cert_len < sizeof(cert) && cert[cert_len] == '\0', "certificate is NUL terminated");
    CHECK(key_len < sizeof(key) && key[key_len] == '\0', "key is NUL terminated");

    mbedtls_x509_crt_init(&parsed);
    rc = mbedtls_x509_crt_parse(&parsed, (const unsigned char *)cert, cert_len + 1u);
    CHECK(rc == 0 && parsed.raw.len > 0u, "certificate parses as X.509");

    mbedtls_pk_init(&parsed_key);
    rc = mbedtls_pk_parse_key(&parsed_key, (const unsigned char *)key,
                              key_len + 1u, NULL, 0, NULL, NULL);
    CHECK(rc == 0 && mbedtls_pk_get_type(&parsed_key) == MBEDTLS_PK_ECKEY,
          "private key parses as EC");
    CHECK(mbedtls_pk_get_bitlen(&parsed_key) == 256u, "key is P-256");

    rc = mbedtls_sha256(parsed.raw.p, parsed.raw.len, digest, 0);
    CHECK(rc == 0 && memcmp(digest, fp, 32) == 0,
          "fingerprint is SHA-256 of certificate DER");
    hex_fp(fp, fp_text);
    CHECK(strlen(fp_text) == 64u, "fingerprint hex is 64 characters");

    rc = call_identity_generate(cert2, sizeof(cert2), &cert2_len,
                                key2, sizeof(key2), &key2_len, fp2);
    CHECK(rc == HAL_OK && cert2_len > 0u && key2_len > 0u,
          "second identity generation succeeds");
    CHECK(memcmp(fp, fp2, 32) != 0, "two calls get different identities");
    CHECK(strcmp(cert, cert2) != 0, "certificates differ between calls");

    rc = call_identity_generate(NULL, sizeof(cert), &cert_len,
                                key, sizeof(key), &key_len, fp);
    CHECK(rc == HAL_ERR_INVAL, "null certificate buffer rejected");
    rc = call_identity_generate(cert, 0u, &cert_len,
                                key, sizeof(key), &key_len, fp);
    CHECK(rc == HAL_ERR_INVAL, "zero certificate capacity rejected");

    mbedtls_pk_free(&parsed_key);
    mbedtls_x509_crt_free(&parsed);

    if (checks_failed != 0) {
        fprintf(stderr, "%d of %d identity checks failed\n", checks_failed, checks_run);
        return 1;
    }
    printf("PASS: %d call-identity checks\n", checks_run);
    return 0;
}
