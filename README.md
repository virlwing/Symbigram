# Symbigram

A Telegram client for Symbian S^3 / Anna / Belle, ported from
[Lumigram](../../Lumigram) / [LumigramPlus](../../LumigramPlus) for Windows Phone 8.1.
Qt 4.7.4 / Qt Quick 1.1, the same shell as JasmineKICQ, SimpleVKM-Symbian and SimpleOKM-Symbian.

There is also a separate **Nokia X6-00 / S60 5th Edition** target in
`SymbigramS60.pro`. It uses the same Telegram core but a lightweight
Discofi-style Qt Widgets frontend, so it builds for the S60v5 Qt 4.7.3 kit
without Qt Quick. The X6 target provides phone-number sign-in,
chats, messages, settings and incoming/outgoing call controls; voice uses the C89 media engine with Opus audio and encrypted RTP.

The S60v5 frontend's visual language is inspired by
[Discofi](https://github.com/gtrxAC/Discofi) by gtrxAC (MIT); it is a Qt Widgets
implementation, not a port of Discofi's J2ME code.

By default Symbigram connects directly to Telegram over MTProto 2.0.
On S60v5, tap **Proxy** before entering a phone number or open **Settings →
Connection and proxy**. Choose SOCKS5 (standard passwords only on loopback) or
MTProto (hex or base64url secret), enter a hostname or IPv4 address and port,
then tap **Save**. Tap a field to target it with the on-screen keys. Select
**Direct** and save to disable the proxy while retaining the saved details.

Only use trusted proxies. Symbigram masks proxy passwords and MTProto secrets
and encrypts them on disk. Opening the updated app migrates saved credentials.
The host, port and username remain visible. Protect the whole emulator profile,
since it contains both the app’s private key file and its settings. Old backups
may still contain plaintext. Settings → Call proxy controls voice separately.
Use the [updated Mac helper](tools/arm_voice/README.md#use-the-mac-as-the-proxy)
for pairing over trusted Wi-Fi.
A registered Telegram API ID and hash are still required.

Symbigram needs no server of its own. The authorisation key is generated on the phone by Diffie-Hellman and never leaves it.

What it does: sign-in by QR code (scan from a signed-in Telegram) or by phone number and the
code Telegram sends, plus the two-step verification password when the account has one; the
token / phone migration to the account's datacenter is handled. The chat list with unread counts, mute marks and pinned chats,
message history with older pages, sending text with delivery and read marks, replies and
forwards shown as such, groups and channels (with sender names), typing notifications both
ways, presence ("last seen"), finding people by @username, phone number or name, mute /
clear history / delete messages, and Symbian notifications (discreet popup, vibration, the
"new messages" query) for messages that arrive while another app is in front - muted chats
stay quiet. Attachments are shown as notes ("[photo]", "[voice message 0:12]", "[file: ...]"),
not downloaded. English, Russian and Ukrainian.

Symbigram installer also published in the Anna/Belle app store, Wunderland Store:
https://ovi.wunderwungiel.pl/item/708 (as of 17 October 2026 the version there is 1.0.79).

## Layout

- `src/core/` - the protocol, pure QtCore + QtNetwork, shared with the desktop harness:
  - `tl*` - TL serialisation; `tlobject` walks the generated schema table
    (`tlschema_data.cpp`, layer 228, from `tools/generate-schema.py`) so no parser is written by hand.
  - `bigint`, `sha2`, `aesctr` (AES-256 IGE + CTR), `random`, `inflate` - what Qt 4.7 does not provide.
  - `telegramservers` (RSA keys, datacenters), `dh` (pq factoring, safe-prime checks),
    `authkeyhandshake` (the DH exchange, heavy arithmetic in a thread), `mtprotosession`
    (MTProto 2.0 encryption), `mtprototransport` (intermediate framing over QTcpSocket),
    `mtprotoclient` (requests, containers, salts, clock, pings, updates).
  - `tgapi` (request builders, response readers, the users/chats cache), `srp` (two-step
    verification), `qrcode` (the QR encoder), `telegramsession` (login flow, dialogs,
    history, sending, the update stream with pts tracking, the stored session),
    `callsignaling` (V2 encrypted control channel) and, on S60,
    `callmediabridge` (the Qt/Symbian wrapper around the engine `call_media` session).
- `src/app/` - `AppController` (network session, reconnection, settings, notifications),
  `ChatsModel`, `MessagesModel`, `Notifier`, `QrImageProvider`.
- `qml/` - Login (QR / password), Chats, Chat, Settings, About pages.
- `src/s60/` - the S60v5 Qt Widgets shell: tab/list UI, message and chat delegates,
  phone login, call screen and softkeys. It binds to the same `AppController` and
  models as the QML target.
- `third_party/tgvoip/` - the strict-C89 media-engine prototype: call crypto,
  DTLS-SRTP, SRTP, fixed-point Opus, jitter buffer, tgcalls V2 JSON control
  messages, the stateful encrypted control channel, the V2 call-setup
  controller, ICE/STUN Binding messages and candidates, a minimal host-candidate
  ICE agent, a V2-to-ICE-to-DTLS integration test, a simulated HAL and host
  tests. It is vendored and linked into the S60 target, and the S60
  `CallSignaling` uses its C89 `call_control` channel. The QML/CLI targets do
  not link it. The S60 target has a Qt/Symbian bridge (`src/core/callmediabridge.*`)
  that opens UDP/audio and drives the engine session; live-call validation remains.
- `tools/symbigram-cli/` - console harness: crypto self test, QR dump, and a live session
  driven by commands from `sgm-cmd.txt`; the way the protocol was verified against Telegram.

## Credentials

Copy `credentials.cfg.template` to `credentials.cfg` and fill in your `api_id` / `api_hash`
from https://my.telegram.org. qmake turns it into `src/core/tgcredentials.h` (both gitignored).

## Building

Phone: `build-symbian.cmd` (bumps the patch version, builds ARMv5 release, packages
`Symbigram_<ver>.sis` for Belle and `Symbigram_installer_<ver>.sis` for Anna/S^3).

S60 5th Edition / Nokia X6-00: use a Qt 4.7.3 S60v5 kit with
`SymbigramS60.pro`, for example:

    qmake SymbigramS60.pro -spec symbian-abld CONFIG+=release
    bldmake bldfiles
    ABLD.BAT build gcce urel

The resulting SIS depends on Qt 4.7.3 for S60v5; it does not bundle the Qt
runtime. The build kit's S60v5 base may need `aknnotify.lib` copied from a newer
Symbian base (the library is present on the phone). The shipped S60 target does
not compile Pigler, Qt Quick or the QtDeclarative module, and address-book import
is disabled because the S60v5 `cntdb.h` is rejected by GCCE 4.4.1. It also builds
and links the vendored C89 engine and mbedtls 3.6.8. Two S60 build details are worth
knowing: `third_party/tgvoip/engine/hal.h` forwards to the VoIP HAL because Symbian's SDK
has its own unrelated `epoc32/include/hal.h`, and the app's AES implementation lives in
`src/core/aesctr.cpp` to avoid an `aes.o` collision with mbedtls's `aes.c`.

Desktop (Qt 4.7.4 MinGW from the Qt SDK, which ships the Symbian components):

    mkdir build-desktop && cd build-desktop
    qmake ../Symbigram.pro -spec win32-g++ CONFIG+=release && mingw32-make

Harness: the same with `tools/symbigram-cli/symbigram-cli.pro`; `symbigram-cli selftest`,
`symbigram-cli run` (writes the QR code to `qr.png`; then `dialogs`, `history <n>`,
`send <n|self> <text>`, `find <query>`, `password <pw>`, `logout`, `quit` in `sgm-cmd.txt`).

Environment for desktop testing: `SGM_DATA_DIR` (where `session.dat` lives), `SGM_LOG_FILE`
(qDebug and QML errors to a file), `SGM_SHOT_DIR` (main.qml walks the pages and saves
screenshots). After changing QML in the shadow build delete `release/qrc_qml.cpp` before
`mingw32-make`.

Translations: `lupdate -extensions qml,cpp,h -no-obsolete src qml -ts translations/*.ts`
(the Simulator kit's lupdate), `python tools/translate.py`, then `lrelease translations/*.ts`.

## Notes

- The app encrypts `session.dat` and `secretchats.dat` on disk. Keep the account
  storage key and these files together in a protected backup. See the
  [migration notes](tools/arm_voice/README.md#account-storage).
- A 2048-bit modular exponentiation takes ~50 ms on a PC and a good deal longer on the phone;
  the handshake (once per datacenter) and the SRP proof run in worker threads.
- Telegram's servers are reached over plain TCP on port 443 (MTProto is its own encryption);
  where they are blocked, so is this client.

## Development

This code was written with the assistance of [Claude Code](https://claude.com/claude-code),
Anthropic's agentic coding tool.

Telegram channel and discussion group: https://t.me/symbigram_news_channel
