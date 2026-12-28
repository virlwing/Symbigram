# Phase 1 - HAL boundary and call architecture

Status: design, no Symbian C++ yet.

> **Phase 2 update (2026-12-28):** the verification harness described at the
> end of this document now exists and passes 170 assertions. See `README.md`
> for build/test commands, measured functional results and current
> limitations. Symbigram, a Symbian MTProto client suggested during the work,
> is assessed separately in `SYMBIGRAM.md`. This document remains the Phase 1
> design rationale and target architecture.

## 1. Verdict first

The proposed separation is sound, and the media/protocol engine is realistic to
build and test on Linux in C89. The hard parts are not the HAL or Opus. They are:

1. Reimplementing the right subset of Telegram's current call stack (tgcalls V2)
   instead of the retired libtgvoip stack.
2. NAT traversal. Modern calls use ICE and, when a direct path fails, Telegram's
   proprietary UDP reflector ("ReflectorPort"), which is not RFC TURN. A
   direct/STUN-only stack will fail for many mobile users.
3. Doing DTLS 1.2, SRTP, DH and P-256 on a 434 MHz ARM11 without hardware AES,
   and measuring that before promising quality settings.

The most important discovery is that there is a current, readable, non-WebRTC
reference for the signaling half: the Go `calls` package in `gotd/td`. It
implements the tgcalls V2 signaling protocol (DH, AES-CTR control channel, JSON
messages) and drives Pion WebRTC for media. It is a direct source of test
vectors and protocol behavior. It does not implement Telegram's custom relay,
so it is a reference for signaling and direct connectivity, not a complete
replacement for the tgcalls transport.

## 2. What the current protocol actually looks like

This updates a few assumptions in the original brief.

| Topic | Reality (checked December 2026) |
|---|---|
| Old VoIP stack | libtgvoip no longer interoperates with current Telegram apps; official apps dropped it in 2022 (per telega.el issue #631). Do not target libtgvoip. |
| Current media | tgcalls. 1:1 calls negotiate ICE/DTLS/SRTP. Newer tgcalls has V3 signaling; V2 is sequenced, uncompressed JSON over an encrypted channel. |
| Signaling path | MTProto RPCs `phone.requestCall`, `phone.acceptCall`, `phone.confirmCall`, updates `updatePhoneCall`, and opaque control bytes via `phone.sendSignalingData` / `updatePhoneCallSignalingData`. |
| Call setup crypto | A fresh 2048-bit DH per call gives a 256-byte shared key K. K is used for the encrypted control channel, not directly as the media key. |
| Control channel | tgcalls `EncryptedConnection`: `[16-byte msg_key][AES-256-CTR body]`, SHA-256-derived msg_key/AES key/IV, sequence numbers and acks, direction-dependent offsets. JSON types include `InitialSetup`, `Candidates`, `NegotiateChannels`, `MediaState`. |
| Media keys | Exchanged inside the K-protected control channel: ICE ufrag/pwd and DTLS certificate fingerprint. DTLS-SRTP itself exports the SRTP keys. K never becomes the SRTP key. |
| Relay | Telegram's ReflectorPort carries packets through Telegram reflectors using a peer tag in custom framing. It is not standard TURN. Standard STUN/TURN endpoints may also be present in `phoneConnectionWebrtc`; they do not replace ReflectorPort for every network. |
| TLS | The normal MTProto API transport is obfuscated2 over TCP, not a standard TLS session. Real TLS is relevant for some proxies/gateways. DTLS-SRTP media runs over UDP inside the media engine. A generic `hal_tls` cannot terminate DTLS-SRTP because SRTP keys and fingerprints must be exported. |
| mbedtls | mbedtls can negotiate the DTLS `use_srtp` extension and perform the DTLS handshake. Its documentation says the application must use the extended key exporter for RFC 5764 section 4.2 and pass the resulting keys to an SRTP stack. mbedtls does not provide the SRTP packet-protection layer. We implement RFC 3711 SRTP using mbedtls AES/SHA primitives. |

The V2 protocol selectors matter. gotd advertises library versions `"9.0.0"`
and `"8.0.0"`, and layers 65-92, specifically so the peer chooses V2. Versions
such as `"12.0.0"`+ choose V3 (gzip and SCTP-tunneled signaling), which is a
different framing. Do not advertise a version whose framing we do not implement.

## 3. Architecture map

`hal.h` is the only OS boundary for the whole client. The media engine itself
needs UDP, RNG, time, audio, and the arena from it. The MTProto layer uses the
same HAL for its TCP/TLS transport. DTLS-SRTP is deliberately not a HAL TLS
service: it is part of the portable media engine and uses `hal_udp` through
mbedtls BIO/timer callbacks.

```
  Symbian C++ shell (Phase 3)                    Linux verification harness
  UI, active objects, RConnection/RSocket,        test main loop, virtual UDP,
  CMdaAudioInputStream/OutputStream,              fake clock, fake/real audio
  RRandomSession, static arenas
               \                                      /
                +-------------- C ABI ---------------+
                                |
                 Pure C89 protocol/media library
   +---------------------------------------------------------------+
   | MTProto client/signaling modules                             |
   |   TL codec, MTProto transport (obfuscated2 over hal_tcp),    |
   |   auth key, DC migration, updates, phone.* RPCs              |
   |   optional hal_tls for TLS-fronted proxies/gateways          |
   |                              |                               |
   |          call handoff: K, role, endpoints, opaque updates    |
   |                              v                               |
   | Call controller                                              |
   |   DH key validation/fingerprint (mbedtls bignum + SHA-1)    |
   |   tgcalls V2 EncryptedConnection (AES-256-CTR + SHA-256)    |
   |   JSON control messages, sequencing/acks                    |
   |                              |                               |
   |                              v                               |
   | Media engine                                                 |
   |   ICE-lite / STUN candidate checks and nomination            |
   |   endpoint/relay transport: ReflectorPort + TURN/STUN       |
   |   DTLS 1.2 via mbedtls (client/server, use_srtp, fingerprint)|
   |   SRTP/RTP/RTCP (own SRTP using mbedtls AES/SHA)            |
   |   Opus fixed-point encode/decode, packet loss concealment    |
   |   adaptive jitter buffer -> 20 ms PCM                        |
   +---------------------------------------------------------------+
                                |
                   hal.h (only platform interface)
                                |
   +----------------------------+----------------------------+
   | Linux HAL backend          | Symbian HAL backend (later) |
   | BSD sockets / chosen TLS   | RSocket, RConnection, ...   |
   | dummy or host audio        | audio streams, RRandom      |
   +----------------------------+----------------------------+
```

### Ownership and threading

- The C89 library is passive and single-threaded. The host calls an engine tick
  (target: every 5-10 ms on Symbian via a CActive/CTimer-like wrapper, driven
  from a dedicated worker thread, not the UI thread). The engine never calls
  blocking OS APIs for UDP, TLS or audio.
- Audio capture/playback callbacks belong entirely to the HAL. They only move
  complete 20 ms frames into/out of preallocated rings. The engine thread is
  the only reader of mic rings and writer of speaker rings.
- DH, ECDSA and DTLS handshakes are CPU sinks. On a 434 MHz ARM11 they must not
  run on the Symbian UI thread. The design keeps them in the engine thread;
  start audio only after the media handshake, and benchmark/chunk expensive
  bignum operations if call setup blocks too long.

## 4. Handoff from MTProto signaling to the media engine

The MTProto layer owns TL/MTProto transport, authorization, DC selection and
the `phone.*` RPCs. It does not own ICE, DTLS, SRTP, RTP or Opus. The reference
implementation puts the per-call DH inside the calls module. That is also my
recommendation, because DH output, key fingerprint and control-channel
derivation form one protocol unit. If the existing MTProto layer already
performs this DH and exposes the validated K, the handoff can be at that point
instead; the C ABI then takes K and the call protocol parameters. Either way,
K protects the control channel only and never becomes the media key.

Handoff inputs (logical, not a final C ABI yet; K is supplied toward the call
controller, or derived inside it if it owns the DH step):

- call identity/peer, direction (caller or callee), and negotiated call
  protocol (library versions, layers, udp_p2p/udp_reflector flags);
- the 256-byte DH shared key K after validating the peer public value and the
  64-bit fingerprint (low 64 bits of SHA-1(K), little-endian in the TL
  `confirmCall`);
- the server-provided connection list: `phoneConnectionWebrtc` entries with
  IPv4/IPv6, port, stun/turn flags, TURN username/password, plus legacy
  `phoneConnection` reflector entries with their peer tags;
- an adapter callback for outbound `phone.sendSignalingData`, and inbound
  opaque bytes from `updatePhoneCallSignalingData`.

Outputs back to MTProto/UI: outgoing TL requests (request/accept/confirm/discard,
sendSignalingData), state and end-reason events.

### Setup flow (caller and callee)

```
MTProto (already done / in parallel)      Call controller (C89) + media engine
------------------------------------      -------------------------------------
requestCall(g_a_hash)                     derive DH key K from g_a, g_b
acceptCall(g_b)                           validate g_b, compute K, fingerprint
confirmCall(g_a_or_b, fingerprint)        build V2 EncryptedConnection from K
                                          caller sends InitialSetup
phone.sendSignalingData(...)  <-------->  opaque V2 JSON records, acked
                                          ICE checks / DTLS handshake over UDP
                                          DTLS export -> SRTP keys
                                          NegotiateChannels -> SSRCs/codecs
                                          RTP/Opus media
```

Reference role assignment in tgcalls V2 (as mirrored by gotd):

| | Caller | Callee |
|---|---|---|
| ICE role | controlling | controlled |
| DTLS role | client | server |
| `InitialSetup` setup field | `actpass` | `passive` |
| Outgoing control-channel offset | 128 | 136 |

The caller's first `InitialSetup` carries its ICE ufrag/pwd and DTLS
fingerprint. The callee may have already sent `Candidates`; the engine must
buffer those until `InitialSetup` arrives. `Candidates` are SDP candidate
strings. After DTLS is up, both sides exchange `NegotiateChannels` with SSRCs
and payload types and then media can flow. The V2 JSON returned by the tgcalls
reference offers Opus as payload type 111, clockrate 48000, channels 2, with
`transport-cc` feedback for audio. Our HAL audio path is mono 8/16 kHz, but RTP
Opus timestamps always use the 48 kHz clock (20 ms = 960 ticks). Decode stereo
to mono if the peer sends stereo. Whether we can advertise `channels: 2` while
sending mono Opus must be verified against an official client early.

## 5. Media security and data path

1. **DTLS 1.2** between the two peers over the ICE-selected UDP path. WebRTC
   uses self-signed ECDSA P-256 certificates and SHA-256 fingerprints. The
   fingerprint is exchanged inside the K-protected control channel, binding
   DTLS authentication to the MTProto-authenticated peer. Implement the
   documented active/passive roles from the signaling `setup` field.
2. **mbedtls** performs the handshake and negotiates `use_srtp`. Export the
   SRTP master keys using the DTLS-SRTP exporter (RFC 5764 section 4.2) and
   verify the negotiated profile. The SRTP profile set must match the peer.
   Plan for SRTP_AES128_CM_HMAC_SHA1_80 first; AEAD_AES_128_GCM can be added
   only if the peer selects/needs it and CPU permits. This is a per-packet
   crypto path, so profile choice matters on ARM11.
3. **SRTP is ours.** Per RFC 3711 derive session keys from the exported master
   keys, build the per-packet IV/counter and authentication tag, protect RTP,
   and unprotect with replay protection. Use mbedtls AES/SHA primitives. Do not
   invent a custom media cipher.
4. **RTP/RTCP** with Opus payload type 111. Maintain SSRC, sequence numbers,
   timestamps, marker bits, RTCP sender/receiver reports and whatever feedback
   the negotiated offer requires. Implement enough RTCP to remain compatible;
   transport-cc is the one to test first since tgcalls advertises it.
5. **Opus**: libopus built with `--enable-fixed-point`, 20 ms frames, mono,
   low complexity. Start at 8 kHz capture/playback, since narrowband plus
   complexity 0 is the safe CPU target; try 16 kHz only after profiling. Opus
   internally uses 48 kHz, so this is an input/output-rate choice for the
   codec, not an RTP clock-rate change. Use in-band FEC and Opus PLC/downmix as
   supported by the selected encoder configuration.
6. **Jitter buffer**: fixed-capacity ring, playout delay adaptive within a
   bounded range (likely 2-8 frames initially), sequence reordering, duplicate
   and late-packet drops, Opus PLC for gaps, DTX/comfort noise policy. No heap
   allocation in the packet path.
7. **Concealment/quality**: the X6/S60v5 audio path has no WebRTC-class AEC to
   reuse. Earpiece use is the realistic starting point; loudspeaker calls may
   echo badly. AEC is a separate CPU/product risk, not a Phase 1 dependency.

## 6. ICE, STUN, TURN and the relay gap

The reference gotd implementation gathers host and server-reflexive ICE
candidates using Pion, includes STUN/TURN servers from
`phoneConnectionWebrtc` if present, and adds public STUN fallback servers. It
explicitly skips Telegram relay candidates that use hostnames like
`reflector-<id>-<tag>.reflector`, because those are served by tgcalls'
`ReflectorPort`, not RFC TURN. Its documentation therefore warns that calls
need a usable direct path.

For the X6 client, a direct-only implementation is not good enough as a final
product:

- Wi-Fi behind a consumer NAT works with host/srflx candidates often enough.
- Mobile/carrier NATs and restrictive networks often need the relay.
- Implementing ReflectorPort means talking to the reflector endpoints, adding
  the peer tag framing, and plugging that transport into ICE as a relay path.
  This is protocol work that must be ported from the tgcalls sources and
  tested against real reflectors. gotd issue #1757 tracks the same missing
  feature; it is a useful description of the scope.

The minimal ICE needed here is not the same as porting all of Pion. Assume a
small ICE agent: local host candidates from `hal_local_addrs` plus the bound
port, STUN binding requests/responses for srflx, remote candidate parsing from
SDP strings, connectivity checks for both controlling and controlled roles,
nomination, keepalives, and demultiplexing STUN/DTLS/RTP on the same UDP
5-tuple. "ICE-lite" alone (controlling/controlled roles, nomination) must match
what tgcalls expects. Test the exact candidate types and role behavior against
an official peer, not only against our own engine.

`hal.h` therefore exposes local interface addresses and the bound local port,
which were missing from the original HAL list. Without those, host candidate
generation is not possible.

## 7. HAL decisions and why they differ from the brief

The Phase 1 header covers the requested UDP send/recv, TLS send/recv, 20 ms PCM
rings, monotonic milliseconds and a fixed-capacity arena. Three additions are
necessary rather than nice-to-have:

- **`hal_random`**: DH exponents, ICE credentials, SSRCs, DTLS entropy all need
  a CSPRNG. There is no portable fallback in C89.
- **`hal_local_addrs` + `hal_udp_local_port`**: required for ICE host
  candidates.
- **`hal_tcp`**: the standard MTProto transport is obfuscated2 over TCP, not
  TLS. The obfuscation/AES-CTR layer stays in pure C89 over the raw stream.
  `hal_tls` remains as requested for TLS-fronted signaling/proxy paths, but is
  explicitly not the media DTLS layer and cannot provide Telegram fake-TLS.

Other boundary choices:

- **Non-blocking stepping.** `hal_tcp_step` and `hal_tls_step` let the host
  poll TCP connect and TLS handshake from the same engine tick as media. The
  only potentially blocking calls are name resolution in open and CSPRNG
  initialization.
- **Complete-frame audio rings.** The engine never sees a partial playback
  frame. Overflow drops oldest mic frames; underrun outputs silence. Both
  rings are fixed at open and the HAL owns synchronization with device
  callbacks. This is what keeps the 20 ms callback path allocation-free and
  lock-light.
- **One arena per call.** All call-scoped objects, codec state, DTLS context,
  ICE state and buffers come from a caller-supplied static arena. mbedtls is
  configured to use the arena for calloc/free. At call end everything is
  reset. The engine never calls the Symbian heap; the arena size is a measured
  budget, with 256-512 KiB a reasonable first target, not a guarantee.
- **No `hal_sleep` or select.** The host drives ticks; Linux uses a test main
  loop, Symbian uses a timer/active-object wrapper. mbedtls DTLS timers read
  `hal_now_ms`.
- **No DNS API in the media path.** Call endpoints from signaling are IP
  literals. If we need hostname STUN/reflector endpoints, resolve them in the
  platform layer or supply numeric fallbacks; do not add resolution to the
  10 ms media tick.

### Phase 1 compile check

`hal.h` was syntax-checked with:

```
cc -x c -std=c89 -Wall -Wextra -pedantic -Werror -fsyntax-only -I telegram-voip
```

It includes only `<stddef.h>`, uses only C89 declarations/comments and has
compile-time size checks for the fixed-width integer aliases.

## 8. Feasibility by area

| Area | Assessment | Main uncertainty / next proof |
|---|---|---|
| HAL split and Linux verification | High confidence | Write a mock network/clock/audio HAL and run two engines back-to-back; prove no OS calls in engine objects. |
| DH + V2 control channel + JSON | High confidence, moderate size | gotd gives exact algorithms and message shapes; port with fixed-buffer JSON and compare vectors against a Go harness. |
| DTLS handshake with mbedtls on Symbian | Medium-high | The mbedtls-symbian fork exists, but confirm its version has working DTLS 1.2, ECDSA P-256 certificates, `use_srtp` negotiation and the extended exporter. Benchmark the handshake. |
| SRTP | Medium | Not supplied by mbedtls. Implement RFC 3711 with mbedtls AES/SHA, test against known vectors/Pion, measure per-packet CPU. |
| ICE/STUN + direct calls | Medium | A small ICE agent is feasible; exact Pion/tgcalls behavior needs interop tests. |
| Relay (ReflectorPort) | Medium-low, largest scope risk | Not in gotd. Port from tgcalls sources; test both peers behind restrictive NATs. Without this, mobile-network reliability is poor. |
| Opus/CPU on 434 MHz | Plausible but unproven | Benchmark fixed-point Opus 8 kHz mono, complexity 0, 20 ms on the real ARM11; then try 16 kHz. Measure with DTLS/SRTP and DMA-style audio rings running. |
| Memory | Likely fine | Instrument arena high-water mark plus mbedtls and Opus state. Avoid multi-frame 48 kHz stereo buffers. |
| Symbian wrapper | Medium | RSocket/RConnection non-blocking wrappers, audio stream callback quirks, IAP selection, Leave-to-error trapping, thread scheduling. Do after Linux engine is stable. |
| Protocol longevity | Ongoing risk | V2 still needs to be accepted by the peer. Official clients currently keep compatibility paths, but V3 is already in use. Never pin to only what our own test peer does; retest with official clients. |

Rust is not recommended for this target. A `no_std` + `alloc` custom ARMv6
Symbian target with a flat ABI would require an unofficial toolchain target,
build-std, panic/ABI integration and FFI wrappers around libopus and mbedtls,
while adding substantial risk and no protocol benefit. C89 is the pragmatic
choice because mbedtls and libopus are C and Symbian's C/C++ toolchains can
build them. Use C89 for our code and treat mbedtls/libopus as separately built
vendor libraries.

## 9. Suggested proof order

1. **Linux simulation first.** Implement mock HAL (two UDP endpoints on a
   virtual network, fake clock, fake 20 ms audio source/sink). Port DH, control
   channel record crypto and JSON from the gotd/tgcalls behavior. Cross-check
   packets with a small Go program using the gotd calls package.
2. **Media loopback.** Add STUN/ICE host candidates, mbedtls DTLS handshake
   with `use_srtp`, own SRTP, RTP/Opus loopback and a jitter/PLC test harness
   with packet loss and reordering. Verify with Pion's DTLS/SRTP by using
   gotd/Pion as the peer, not only our own implementation.
3. **Real Telegram network test early.** Use test accounts and official
   clients. Validate DH against the live API, V2 version negotiation, the
   control-channel JSON, ICE roles and Opus payload type. Add ReflectorPort
   and test behind NATs before optimizing the UI.
4. **Performance proof on ARM11.** Cross-compile mbedtls/libopus for the real
   target or a comparable ARMv6 environment and measure: 2048-bit DH,
   P-256 ECDHE/ECDSA, DTLS handshake, SRTP per packet, Opus encode/decode at
   8/16 kHz, and jitter-buffer operations. Choose encoder settings from data.
5. **Phase 3 Symbian wrapper.** Wrap the C HAL with RSocket/RConnection,
   audio streams, RRandomSession and C++ timer/thread plumbing. No C++11, STL,
   exceptions or RTTI; trap all Leave() at the boundary; static arena and audio
   rings only; no allocation in the 20 ms path.

## 10. Open decisions to settle before Phase 2

- Does a working Symbian MTProto client (login, TL, updates, phone.* RPCs)
  already exist, or is that part of this project? If it does not exist, it is
  larger than the media engine and should be planned as its own workstream.
- Which mbedtls version and configuration will the Symbian build use, and does
  it expose the DTLS exporter and ECDSA certificate generation we need?
- Which SRTP profile and Opus payload-type parameters does the chosen peer
  accept in a real call? Test with official clients, not only gotd.
- Is ReflectorPort in scope for the first usable release? For a phone on
  carrier Wi-Fi/mobile networks, the answer probably has to be yes.
- Is loudspeaker use required? If yes, budget for echo control separately.

## References

- gotd/td `telegram/calls` package documentation and source (V2 signaling,
  DH, EncryptedConnection, JSON message types, Pion media):
  <https://pkg.go.dev/github.com/gotd/td/telegram/calls>,
  <https://github.com/gotd/td/tree/main/telegram/calls>,
  <https://github.com/gotd/td/blob/main/telegram/calls/signaling.go>,
  <https://github.com/gotd/td/blob/main/telegram/calls/negotiation.go>,
  <https://github.com/gotd/td/blob/main/telegram/calls/dh.go>,
  <https://github.com/gotd/td/blob/main/telegram/calls/connection.go>.
- gotd issue on Telegram reflector relay support:
  <https://github.com/gotd/td/issues/1757>.
- gotd/td calls package note that it skips custom reflector relay candidates
  and implements tgcalls V2 signaling only.
- mbedtls configuration note: `MBEDTLS_SSL_DTLS_SRTP` negotiates `use_srtp`;
  application must export keys with the extended key exporter and supply an
  SRTP stack:
  <https://mbed-tls.readthedocs.io/projects/api/en/v2.28.10/api/file/config_8h/>.
- shinovon/mbedtls-symbian port: <https://github.com/shinovon/mbedtls-symbian>.
- telega.el issue #631 (libtgvoip incompatibility with current Telegram apps):
  <https://github.com/zevlg/telega.el/issues/631>.
- TelegramMessenger/tgcalls (ReflectorPort and current V2/V3 implementations):
  <https://github.com/TelegramMessenger/tgcalls>.
