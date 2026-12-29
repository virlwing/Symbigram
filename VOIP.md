# Voice-call and S60v5 port status

This tree is based on Symbigram upstream `ff60a9e` and adds call signaling plus a second,
S60 5th Edition frontend for the Nokia X6-00. The C89 media engine is vendored under
`third_party/tgvoip/` and is compiled and linked into the S60 target; its media loop is not
yet driven by the app. This document records what is actually in this tree.

## Implemented

- `src/core/phonecall.h/.cpp` - one call's 2048-bit DH handshake, g_a/g_b,
  SHA-256(g_a) commitment, 256-byte shared key, and the low-64-bit SHA-1 key
  fingerprint in little-endian TL order. DH parameters come from the same
  validated `messages.getDhConfig` answer the secret-chat code uses.
- `src/core/tgapi.h/.cpp` - builders for `phone.requestCall`,
  `phone.acceptCall`, `phone.confirmCall`, `phone.receivedCall`,
  `phone.discardCall` and `phone.sendSignalingData`, plus
  `phoneCallProtocol` with `flags = 3` (udp_p2p + udp_reflector),
  layers 65..92 and library versions 9.0.0/8.0.0.
- `src/core/telegramsession.*` - one-call state machine:
  - outgoing `phoneCallWaiting`/`phoneCallAccepted`/final `phoneCall`;
  - incoming `phoneCallRequested`, `receivedCall`, accept, decline;
  - SHA-256 g_a check and fingerprint check on both ends;
  - `updatePhoneCall` and `updatePhoneCallSignalingData`;
  - discard reasons (hangup/busy), disconnect cleanup, delayed DH config;
  - a cancel before `requestCall` returns its id remembered and discarded when
    the waiting call arrives;
  - `callStateChanged`, `incomingCall`, `callSignalingData`, `callEnded`.
- `src/core/callsignaling.h/.cpp` - the tgcalls V2 EncryptedConnection channel:
  sequenced message bodies (0x7f custom records), empty/ack records (0xfe,
  0xff), the direction-dependent AES-256-CTR key/IV KDF, constant-time
  `msg_key` verification and bounded replay memory. The session creates it
  from the 256-byte call key once the fingerprint checks pass, decrypts and
  acknowledges `updatePhoneCallSignalingData`, and exposes
  `sendCallSignalingData(payload)` for the future media layer. The S60 target compiles
  `src/core/callsignaling_s60.cpp` instead: its backend is the C89 `call_control` module
  (AES-CTR, sequence, replay window, explicit ACKs), while desktop/CLI keep the original
  C++ implementation.
- `src/app/appcontroller.*` - shared call properties and actions used by both
  frontends, background incoming-call alert, and a bounded S60 startup fallback
  for environments where Qt's Symbian network-session open never completes.
- `qml/CallPage.qml`, `qml/ChatPage.qml`, `qml/main.qml` - the existing Belle
  QML frontend's call page and menu entry.
- `src/s60/*` and `SymbigramS60.pro` - the S60v5 Qt Widgets frontend:
  - Discofi-style Chats / Calls / Settings tabs, flat list rows, chevrons and
    a two-key softkey bar, light and dark themes;
  - phone-number login, chat list, plain-text message history, send, join,
    read marking, folders and secret-chat accept/discard through the same
    `AppController` and models as the QML app;
  - incoming/outgoing call screen with Answer, Decline and End call;
  - no Qt Quick or QtDeclarative dependency.
- S60v5-specific build guards:
  - Pigler is disabled (the normal tone/vibration/global-query notifier remains);
  - address-book import is disabled because the S60v5 `cntdb.h` is rejected by
    GCCE 4.4.1;
  - `RAllocator::Size()/MaxLength()` is guarded for S60v5.
- `third_party/tgvoip/` - the C89 media-engine prototype is now vendored:
  call crypto, DTLS-SRTP, SRTP, fixed-point Opus, jitter buffer, the simulated
  HAL, the tgcalls V2 JSON control-message codec, the stateful encrypted
  control channel, the V2 InitialSetup/Candidates/NegotiateChannels setup
  controller, ICE candidate/STUN Binding message codecs and a minimal
  host-candidate ICE agent, with a two-endpoint V2-to-ICE-to-DTLS integration
  test. It has a host test suite and is now linked into the S60 target; the QML/CLI
  targets do not link it. `src/symbian/halsymbian.cpp` supplies the Symbian HAL pieces
  the engine needs: secure RNG, monotonic time, the fixed arena, IPv4 local addresses and
  UDP over `QUdpSocket`, plus 20 ms mono microphone/speaker rings over MDA audio streams
  (16 kHz or 8 kHz, preallocated, no per-frame heap use). TCP and TLS remain explicit
  `HAL_ERR_UNSUPPORTED` stubs. No call loop drives UDP or audio yet.

The call protocol is audio-only: the video flag is zero in `requestCall` and
`discardCall`. Advertised layers 65..92 are the tgcalls V2 range.

## Verified

- `symbigram-cli selftest` passes: 177 checks, including 12 **phone calls**
  checks (key agreement, commitment and fingerprint rejection,
  incoming/outgoing states, protocol flags/layers and requestCall/confirmCall/
  discardCall wire format) and 12 **call signaling** checks against gotd/td
  v0.180.0 fixtures.
- The original Qt 4.7.4/QML GUI target still compiles and links.
- The S60 target compiles and links with the Qt 4.7.3 S60v5 GCCE kit, including the
  vendored C89 engine, mbedtls 3.6.8 and the Symbian HAL. The final GCCE `UREL` link
  returned 0; the link includes call_crypto, call_control, call_controller, call_signaling,
  ice_stun, ice_agent, dtls_srtp, srtp, opus_codec, voip_jitter, halsymbian and the mbedtls
  SSL/crypto objects.
- S60-specific toolchain work: the vendored mbedtls has 85 C99 for-loop declarations
  rewritten to C89, uses no variadic diagnostic macros, and disables TLS 1.3/PSA/network/
  filesystem/platform-entropy modules it does not need. It supplies `mbedtls_ms_time` and
  `mbedtls_platform_zeroize` from the HAL. `third_party/tgvoip/engine/hal.h` forwards to the
  VoIP HAL because the Symbian SDK also ships an unrelated `epoc32/include/hal.h`; the
  app-side AES source was renamed `src/core/aesctr.cpp` so it no longer collides with
  mbedtls `aes.c` as `aes.o`. All 80 active mbedtls sources also passed a cpp.exe
  preflight under the project include paths before the link.
- The vendored C89 engine's host suite passes 14/14 tests / 455 checks, including
  52 checks for tgcalls V2 InitialSetup, Candidates, MediaState and
  NegotiateChannels JSON, 17 for runtime-generated ECDSA P-256 call identities, 28 for the call-media session (controller, ICE, optional STUN server-reflexive gathering, DTLS-SRTP, SRTP/RTP, Opus and jitter over host callbacks), 46 for the stateful control channel (gotd-exact
  sequences/acks, chaining, replay and forged packets), 51 for the two-role
  call-setup controller (setup/candidates/negotiation, remote-offer-first path,
  SSRC capture and ACK draining), 32 for Pion-exact ICE STUN Binding messages,
  HMAC/fingerprint verification and IPv4 candidate parsing, and 28 for two
  host-candidate ICE agents completing checks/nomination, retransmission and
  post-nomination keepalives over an in-memory link,
  and 31 for the full V2-signaling -> ICE -> DTLS-SRTP call stack with
  runtime-generated identities, fingerprints learned through the signaling and
  matching SRTP key export.
- The self-signed `Symbigram_1.0.162.sis` installs on the EKA2L1 Nokia X6-00
  (RM-559, S60v5) and launches. The startup screen paints with the custom
  softkey bar and no native S60 panes.
- EKA2L1 does not complete Qt's network-session open, so the app uses the
  20-second S60 startup fallback there. When the phone login fields appear,
  EKA2L1's patched S60 virtual-keyboard plugin (`avkonfep.dll`) raises an
  access violation. Sign-in, the chat list, message view, settings and call
  screen therefore remain untested in the emulator; this is an emulator
  limitation rather than a result from a real X6.
- No live Telegram sign-in or call was performed for this release: the tree
  still contains dummy API credentials. The MTProto/call core is covered by
  the CLI self-test above.

## Not implemented yet

1. **Live media validation.** The C89 `engine/call_media.c` session is host-tested
   end-to-end (runtime identity, controller, ICE, DTLS-SRTP, SRTP/RTP, Opus and
   jitter). The S60 `CallMediaBridge` opens HAL UDP/audio and drives it from a 20 ms
   `QTimer`; on an established S60 call `TelegramSession` hands it the V2 packets
   and uses it instead of `CallSignaling` when it can start, otherwise it falls back
   to signaling-only mode. The bridge compiles and links, and the SIS installs and
   launches, but a **live call has not been placed**: EKA2L1 blocks at login and no
   real X6/account was available. Telegram-provided IPv4 STUN servers are used for
   server-reflexive candidates when present; TURN and Telegram ReflectorPort are not
   implemented.
2. **Call audio I/O.** The HAL rings are driven by the bridge in that path, and the
   S60 Options menu now exposes **Mute** when media is active (captured PCM becomes
   silence in the continuing RTP stream, with a muted status line). No live call has
   exercised it. Microphone/earpiece route selection, AEC, proximity handling and
   interruption/background behavior are still absent. The call screen shows audio as
   connected only when the media loop is active.
3. **S60 UI feature coverage.** Message bodies are plain text with media
   labels; attachments, rich text/links, emoji artwork and media playback are
   not rendered. QR login is not exposed on S60; the app uses phone login.
   Only a subset of settings/folder/chat actions is exposed.
4. **On-phone validation.** The X6 build has not been signed in with a real
   account or measured for 128 MB RAM / long-session stability.

## Next sensible steps

- Validate the already-compiled S60 `CallMediaBridge` on a real call: complete
  login, place a call to a second account, check audio both ways, and measure CPU,
  memory and latency on the X6. Then add TURN/ReflectorPort connectivity and RTCP.
- Exercise the S60 frontend on a real X6 or an emulator with working S60v5
  virtual-keyboard support, then measure memory against the 128 MB device.
- Render attachments and rich message text in the S60 delegates.
