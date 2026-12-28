/*
 * internal: Opus public headers for our C89 translation units.
 * The system_header pragma keeps third-party header warnings from breaking the
 * strict C89 warning gate.
 */

#ifndef TGVOIP_OPUS_COMPAT_H
#define TGVOIP_OPUS_COMPAT_H

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC system_header
#endif

#include <opus.h>

#endif /* TGVOIP_OPUS_COMPAT_H */
