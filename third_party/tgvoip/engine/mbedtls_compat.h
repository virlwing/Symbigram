/*
 * internal: include the mbedtls headers our C89 translation units need.
 *
 * mbedtls 3.6 headers contain "static inline" helpers, which strict C89 does
 * not know. GCC/Clang accept the __inline__ spelling. This shim is confined to
 * engine .c files and to the mbedtls dependency; our own code never uses
 * inline, and the HAL does not see mbedtls types.
 *
 * The Symbian toolchain may need the equivalent of -Dinline=__inline__ or its
 * own C99-header compatibility setting. That is a build-system detail; the
 * algorithm code stays C89.
 */

#ifndef TGVOIP_MBEDTLS_COMPAT_H
#define TGVOIP_MBEDTLS_COMPAT_H

/*
 * Keep third-party header warnings (C99 comments, trailing enum commas) from
 * breaking our -std=c89 -pedantic -Werror gate. This applies only while this
 * wrapper header is being processed.
 */
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC system_header
#endif

#if !defined(__cplusplus) && \
    (!defined(__STDC_VERSION__) || (__STDC_VERSION__ < 199901L))
#ifndef inline
#define TGVOIP_NEEDED_INLINE_COMPAT 1
#define inline __inline__
#endif
#endif

/*
 * Allow use of the documented fields of mbedtls's negotiation-result structs
 * (for example dtls_srtp_info.chosen_dtls_srtp_profile) without depending on
 * an extra mbedtls config define in every translation unit. ABI unchanged.
 */
#ifndef MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif

#include <mbedtls/aes.h>
#include <mbedtls/bignum.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <mbedtls/ssl_cookie.h>
#include <mbedtls/x509_crt.h>

#ifdef TGVOIP_NEEDED_INLINE_COMPAT
#undef inline
#undef TGVOIP_NEEDED_INLINE_COMPAT
#endif

#endif /* TGVOIP_MBEDTLS_COMPAT_H */
