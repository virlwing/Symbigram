# Symbigram for the Nokia X6

This fork targets the Nokia X6-00 running Symbian S60 5th Edition and Qt 4.7.3.
It builds on [Symnok/Symbigram](https://github.com/Symnok/Symbigram)
at commit `ff60a9e`. The original client was ported from Lumigram and
LumigramPlus for Windows Phone 8.1. The Qt Widgets interface takes visual
inspiration from [Discofi](https://github.com/gtrxAC/Discofi) by gtrxAC.

## Features

- Sign in with a phone number and a Telegram code. Two-step verification is supported.
- Read chats, send messages and use the Calls and Settings tabs.
- Make and receive voice calls with Opus, encrypted audio, and Telegram relay support.
- Check the live heap monitor and the last call's audio and relay counters.

This is an experimental S60v5 client. The main device used for testing is the
X6-00 profile in EKA2L1. A physical X6 still needs testing for CPU usage,
audio routing and long calls. [Voice development notes](VOIP.md) describe
the implementation and known limitations.

## Connections and saved accounts

Use **Proxy** on the sign-in page or **Settings → Connection and proxy**
for messages and signaling. Use **Settings → Call proxy** separately for
voice. Standard SOCKS5 passwords are restricted to loopback. For a Mac on
trusted Wi-Fi, start `python3 tools/call_proxy.py` and use the new pairing
code. See [proxy setup](tools/arm_voice/README.md#use-the-mac-as-the-proxy).

On first use the app migrates existing session and secret-chat files to
authenticated encrypted storage. Protect the entire emulator profile and
keep its private account key with its data when restoring a backup.
Earlier backups can contain unencrypted credentials.
[Storage and signing notes](tools/arm_voice/README.md) describe the separate keys.

## Build and test

1. Copy `credentials.cfg.template` to `credentials.cfg`. Supply your own API ID
   and hash from [Telegram](https://my.telegram.org). The local config and
   generated header are ignored by Git.
2. For the native Mac build, use the [ARM build instructions](tools/arm_voice/README.md#rebuild).
   That workflow requires the external SDK, pinned SIS template and a private
   signing identity. Keep signing keys outside the repository.
3. For an S60v5 SDK build, use the Qt 4.7.3 kit with `SymbigramS60.pro`.

```sh
qmake SymbigramS60.pro -spec symbian-abld CONFIG+=release
bldmake bldfiles
ABLD.BAT build gcce urel
```

Install Qt 4.7.3 on the device separately. Some S60v5 SDKs need
`aknnotify.lib` from a newer Symbian base. The X6 target uses native Symbian
network and sound services. It does not require Qt Quick.

Run the offline checks from the repository root.

```sh
python3 -B tools/test_call_proxy.py
node tools/arm_voice/test_x6_simulator.js
cmake -S third_party/tgvoip -B build-voice
cmake --build build-voice
ctest --test-dir build-voice --output-on-failure
```

The CMake tests use mbed TLS and fixed-point Opus. Set `MBEDTLS_SOURCE_DIR`
and `OPUS_SOURCE_DIR` for an offline build with existing dependency sources.

## Source and license

The upstream Telegram core, models, notifications and translations remain in
`src/core`, `src/app` and `translations`. The X6 interface and native device
code live in `src/s60` and `src/symbian`. `third_party/tgvoip` contains the
C89 media engine and simulation tests. `tools/symbigram-cli` keeps the
desktop protocol harness. Earlier frontends and add-ons remain in Git history.

Symbigram is distributed under [GPL-3.0-or-later](LICENSE). Retain the authors'
copyright notices and the license notices in `licenses` and `third_party`.
The upstream project credits [Claude Code](https://claude.com/claude-code)
for development assistance.
