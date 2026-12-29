# Telegram VoIP - Phase 2 verification harness

Status as of 2026-12-28: the Phase 2 simulation harness is implemented and
verified on macOS arm64. No Symbian C++ has been written yet. This README is
the build/run guide and the honest status/limits report; the original design
is in `ARCHITECTURE.md`.

The harness proves the pieces that can be verified without a phone or a live
MTProto session: strict-C89 call crypto, the DTLS-SRTP handshake/key export,
SRTP packet protection, fixed-point Opus and the jitter buffer. The Symbigram
findings are in `SYMBIGRAM.md`.

## Build and test

Requirements:

- CMake >= 3.20 and a C compiler.
- Network access for the first configure, to fetch pinned mbedtls and Opus
  unless local source trees are supplied.
- Go and git only when regenerating reference vectors; normal builds and tests
  do not use Go.

```
cmake -S . -B build -G "Unix Makefiles"
cmake --build build -j 8
ctest --test-dir build --output-on-failure
```

The build pins:

- mbedtls `v3.6.8` (its `framework` submodule is fetched recursively)
- Opus `v1.5.2`, built with `OPUS_FIXED_POINT=ON` and
  `OPUS_ENABLE_FLOAT_API=OFF`

To use already-downloaded source trees instead of FetchContent:

```
cmake -S . -B build \
  -DMBEDTLS_SOURCE_DIR=/path/to/mbedtls-v3.6.8 \
  -DOPUS_SOURCE_DIR=/path/to/opus-v1.5.2
```

`-DTGVOIP_BUILD_OPUS=OFF` builds the crypto/DTLS/SRTP tests without Opus.

Our C89 targets compile with `-std=c90` (CMake C_STANDARD 90, extensions off),
`-Wall -Wextra -pedantic -Werror`. mbedtls and Opus are built as third-party
libraries; their headers are isolated behind `engine/mbedtls_compat.h` and
`engine/opus_compat.h`.

A clean configure through FetchContent (no local source overrides) was built
and all fourteen tests passed on macOS before this status was written.

## What is implemented

| Area | Files | Verification |
|---|---|---|
| HAL boundary | `hal.h` | Compiles as C89 and is also C++98-includable; includes only `<stddef.h>` |
| Fake HAL | `hal_sim/hal_sim.c`, `.h` | In-memory UDP network, deterministic clock/RNG, 20 ms PCM rings, arena; TCP/TLS stubs return `HAL_ERR_UNSUPPORTED` |
| tgcalls-V2 call crypto | `engine/call_crypto.c`, `.h` | DH, key fingerprint, AES-256-CTR signaling packets, message/ack body builders |
| tgcalls-V2 JSON control messages | `engine/call_signaling.c`, `.h` | Byte-exact InitialSetup/Candidates/MediaState/NegotiateChannels against gotd, plus parser and edge cases; 52 checks |
| stateful control channel | `engine/call_control.c`, `.h` | gotd-exact sequences/acks, chaining, replay window, message callbacks; 46 checks |
| call-setup controller | `engine/call_controller.c`, `.h` | V2 InitialSetup/Candidates/NegotiateChannels state machine for both roles, ACK draining; 51 checks |
| ICE candidates / STUN Binding | `engine/ice_stun.c`, `.h` | Pion-exact Binding request/response, HMAC-SHA1 integrity, CRC32 fingerprint, XOR-MAPPED-ADDRESS, IPv4 candidate parser; 32 checks |
| host-candidate ICE agent | `engine/ice_agent.c`, `.h` | controlling checks, lite controlled responses, USE-CANDIDATE selection, retransmission, auth rejection, post-nomination STUN keepalives; 28 checks |
| per-call certificate identity | `engine/call_identity.c`, `.h` | runtime ECDSA P-256 key and self-signed X.509 certificate, SHA-256 fingerprint; 17 checks |
| call-media session | `engine/call_media.c`, `.h` | full controller + ICE + DTLS-SRTP + SRTP/RTP + Opus + jitter session with host callbacks, STUN, TURN, UDP ReflectorPort and encrypted reports; 107 checks |
| V2-to-DTLS call stack | `tests/test_call_stack.c` | signaling -> ICE nomination -> DTLS-SRTP; runtime-generated identities, fingerprints from V2 JSON, keying agreement; 31 checks |
| DTLS-SRTP handshake | `engine/dtls_srtp.c`, `.h` | mbedtls DTLS 1.2, mutual ECDSA P-256 certificates, SHA-256 fingerprint check, `use_srtp` Aes128CmHmacSha1_80, key export |
| SRTP | `engine/srtp.c`, `.h` | RTP and RTCP protection, separate keys and 64-packet replay windows |
| Opus | `engine/opus_codec.c`, `.h` | Mono 8/16 kHz, 20 ms, complexity 0, in-band FEC, no DTX, PLC |
| Jitter buffer | `engine/voip_jitter.c`, `.h` | Reordering, loss/PLC, duplicate/late drops, starvation/resume, fixed target depth |
| End-to-end media | `tests/test_media.c` | PCM rings + Opus + RTP + SRTP + fake UDP + jitter, both directions |

### Test results

Commands run from this directory:

```
./build/test_vectors tests/vectors/golden.txt
./build/test_signaling tests/vectors/signaling_golden.txt
./build/test_control tests/vectors/golden.txt
./build/test_controller
./build/test_stun
./build/test_identity
./build/test_call_media
./build/test_ice_agent
./build/test_call_stack tests/certs
./build/test_dtls tests/certs
./build/test_srtp tests/vectors/srtp_golden.txt
./build/test_opus
./build/test_jitter
./build/test_media
```

Observed output:

```
PASS: 28 checks against tests/vectors/golden.txt
PASS: 52 signaling checks against gotd fixtures and edge cases
PASS: 46 stateful control-channel checks
PASS: 51 call-controller checks
PASS: 32 ICE candidate/STUN checks
PASS: 17 call-identity checks
PASS: 107 call-media checks
PASS: 28 ICE-agent checks
PASS: 31 call-stack integration checks
PASS: 42 DTLS-SRTP loopback checks
PASS: 29 SRTP checks against tests/vectors/srtp_golden.txt
  8000 Hz: 100 frames, average 29.5 encoded bytes, decoded mean |x| 3687
  16000 Hz: 100 frames, average 36.1 encoded bytes, decoded mean |x| 5207
PASS: 14 fixed-point Opus checks
PASS: 41 jitter-buffer checks
  decoded mean |x|: A speaker (B's tone) 2896, B speaker (A's tone) 5364
PASS: 23 end-to-end media checks
```

That is 541 harness assertions, all passing. CTest reports 14/14 tests passed.
The counts are assertion counts, not code-coverage numbers.

What the tests actually establish:

- **DH and V2 crypto match the reference.** `tests/vectors/golden.txt` is
  generated inside a pinned checkout of gotd/td v0.180.0 using its own
  `dhConfig` and `signalingEncryption` functions. The C implementation
  reproduces both DH public values, the shared key, the SHA-1-derived
  fingerprint, both message bodies, the ack body and all three encrypted
  packets. Wrong direction, wrong key, tampered packet and short-packet cases
  are rejected.
- **DTLS-SRTP handshake works between two endpoints** over the fake UDP path.
  Both ends complete mbedtls DTLS 1.2 with the server cookie exchange, export
  identical 60-byte SRTP keying material for Aes128CmHmacSha1_80, and reject a
  wrong expected peer fingerprint. The same test splits the exported keying
  material into client/server directions, protects RTP, sends it over UDP and
  opens it at the other endpoint.
- **SRTP matches Pion.** `tests/vectors/srtp_golden.txt` comes from
  github.com/pion/srtp/v3 v3.0.12 (the version pinned by gotd v0.180.0). The
  test covers six packets including a jump to `0xfffe`, the
  `0xffff -> 0x0000` rollover, and a packet with CSRCs plus an RTP header
  extension. Replay, tampered tags/ciphertext, late and out-of-order handling
  are exercised.
- **Opus is actually fixed-point.** CMake's generated flags contain
  `-DFIXED_POINT=1 -DDISABLE_FLOAT_API`; all interactions use the integer PCM
  API. Both 8 kHz and 16 kHz encode/decode and PLC run successfully.
- **The media path is joined up.** Two fake endpoints push synthesized tones
  into their microphones, encode Opus, protect RTP with SRTP, send through the
  fake UDP network, reorder through the jitter buffers and decode to each
  other's speakers. The two tones differ in amplitude, and the decoded speaker
  energies retain that difference. This does not establish audio quality, only
  that the pipeline preserves and routes a real encoded stream.

The host was an Apple A18 Pro Mac (arm64), Apple Clang 21.0.0, CMake 4.4.3.
This is a functional proof only; no performance claim applies to the X6's
434 MHz ARM11.

## Reproducing the reference vectors

The golden files are checked in so builds and tests need no Go. To regenerate
them from the references:

```
./scripts/gen_gotd_vectors.sh
```

The script shallow-clones gotd/td at tag `v0.180.0` into a temporary directory,
copies two generator tests from `tools/` into its `telegram/calls` package,
runs them, and writes:

- `tests/vectors/golden.txt` (gotd DH and V2 EncryptedConnection)
- `tests/vectors/srtp_golden.txt` (Pion SRTP)

Requirements are git, Go and network access. The temporary gotd checkout is
removed on exit. The generator tests are `tools/gotd_vectors_test.go` and
`tools/gotd_srtp_vectors_test.go`.

`tests/certs/` contains test-only self-signed ECDSA P-256 certificates and
their private keys. Do not use these keys outside the harness.

## Known limitations and deferred work

These are the gaps between the harness and a usable X6 client. They are not
hidden behind the green tests.

1. **No Symbian code or real-hardware measurements.** No `RSocket`/audio
   wrapper, no ARM11 timings for DH, P-256, DTLS, SRTP or Opus, and no memory
   high-water measurement. The host is macOS; Linux has not yet been run in CI
   or a container.
2. **No live Telegram signaling.** The harness stops at the call-specific
   crypto. It does not implement phone.requestCall/acceptCall/confirmCall or
   sendSignalingData flows or the Symbigram-side call bridge. The V2 JSON
   parser/writer, stateful EncryptedConnection and call-setup controller are
   present and tested; the live media controller still has to be driven by them.
   DH group safe-prime validation is also not implemented yet; the
   C code checks the 2048-bit shape, generator range and peer-value range, while
   the reference fixtures use the RFC 3526 safe prime. Production must validate
   the server-supplied group as the official clients do.
3. **Limited relay support.** The session gathers IPv4 host, STUN and
   TURN candidates. Configure one UDP server with `call_media_set_turn_server`
   after init and before start. The classic long-term credential flow uses
   Allocate, CreatePermission, Refresh and Send/Data indications. Each local
   path has separate ICE transactions. The caller gives direct checks an
   800 ms head start after permissions arrive. The selected path is fixed
   for the call. A two-endpoint simulator blocks direct packets and tests
   relay-only audio. A second fixture tests the random-tag UDP reflector,
   retries, synthetic candidate mapping and relay-only mode. No live relay, ICE restart,
   channel binding, IPv6 or TCP/TLS relay has been validated here.
4. **No official-client or Pion DTLS interop test yet.** DTLS is mbedtls to
   mbedtls, and SRTP is checked against Pion's golden packets. Pion/WebRTC
   DTLS interop and Telegram-network interop must be tested before trusting
   the handshake for real calls.
5. **Certificate provisioning is test-only.** The harness loads checked-in
   PEM certificates. A production client needs to generate or provision an
   ECDSA P-256 key and self-signed certificate securely, and must make the
   expected peer fingerprint mandatory (the API currently allows NULL for
   bring-up).
6. **SRTP and control reports.** AES128_CM_HMAC_SHA1_80 only, one audio
   SSRC per context. SRTCP uses separate KDF labels and an explicit 31-bit
   index. The index-1 fixture in tests/test_srtp.c matches Pion v3.0.12.
   The voice session sends compound SR or RR with SDES CNAME and uses
   relative NTP time. Feedback such as transport-cc, full RTCP bandwidth
   scheduling, MKI, GCM and RTP header-extension encryption are absent.
7. **Jitter buffer is Phase-2 simple.** One Opus packet per 20 ms frame, no
   DTX/zero-length packets, fixed target depth, no adaptive delay and no
   long-underrun resynchronisation. The call controller must decide when to
   reset/renegotiate.
8. **Allocator integration is partial.** SRTP and jitter objects are allocated
   from `hal_arena`. mbedtls still uses its own default calloc/free hooks in
   this build, and Opus creates its encoder/decoder state through libopus's
   allocator. Per-frame codec and SRTP paths are intended to be allocation-free.
   Before the Phase 3 "no heap in the call path" claim, mbedtls's platform
   allocator and libopus's state allocation need to be routed to a fixed arena
   (or pre-created). This was not wired into the harness because two endpoints
   share one process here and mbedtls's runtime allocator hook is global.
9. **No echo cancellation.** The X6 path has no WebRTC-style AEC in this
   harness; loudspeaker echo is a separate product risk.

## Dependencies and references

- mbedtls v3.6.8: <https://github.com/Mbed-TLS/mbedtls>
- Opus v1.5.2: <https://github.com/xiph/opus>
- gotd v0.180.0: <https://github.com/gotd/td> (fixture generator only)
- Pion SRTP v3.0.12: <https://github.com/pion/srtp> (fixture generator only)
- Symbigram: <https://github.com/Symnok/Symbigram>

The existing Symbigram client and how it could supply the MTProto side are
assessed in `SYMBIGRAM.md`.
