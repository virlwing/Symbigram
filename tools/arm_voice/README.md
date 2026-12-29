Run `python3 tools/arm_voice/rebuild.py` from the repository root
on the configured Mac. The script prints a private build directory and the
signed SIS path. It uses Clang ARMv5TE, a build-only SDK header overlay,
Qt 4.7 host tools, rust-lld, the local Symbian SDK and OpenSSL. Wine's local
socket restriction remains in effect. No installed headers are edited.

This path targets the 1.0.162 test profile. The manifest in `arm_voice/s60v5.json`
captures the SDK build's source list, flags, import library order and E32
header. Engine C sources come from `symbigram/tgvoip.pri`. Update the manifest
for project changes outside that list. Packaging verifies the earlier engine
test SIS and reuses its unchanged resources and metadata with the newly built
EXE and local test certificate. Keep the template and local signing inputs
available. This is a local test build only.

## Native TCP login test on X6

The prior login build stalled on Send code. Skipping QNetworkSession alone
still stalled inside the Qt socket path. S60 now uses asynchronous RSocket
operations for numeric IPv4 endpoints, including the default Telegram DCs.
Named proxy hosts still use Qt. Phone login has a 35-second connection
timeout and a disconnect returns control without automatically requesting
another code.

On EKA2L1 c41ac5764 a diagnostic build with the auth.sendCode call removed
completed the MTProto handshake after pressing Send code with synthetic input.
The form recovered and Quit worked. The installed normal build uses the same
transport object, includes auth.sendCode and launched to the login screen.
Code delivery, sign-in and physical hardware remain unverified.

Local package `Symbigram_1.0.162-native-tcp-signed.sis` SHA-256
`f737fd3c8ce799aaf8b20b6aba84c811ad39ea92bf9bfa27159352f1e127291b`.

## Earlier signed-out X6 startup test

The S60 phone form now opens before network setup. Only a locally validated
phone request starts the bearer session on a fresh signed-out launch. A
stored signed-in session retains the previous network startup path.

On EKA2L1 c41ac5764 (X6-00 RM-559), the login form appeared twice. The
phone field accepted a digit, Send code rejected that invalid input locally,
and Quit returned to the launcher. No access violation was logged during
these checks. Valid-number submission, server connectivity and authenticated
startup remain untested. The earlier network fault could still occur there.

- Local package `Symbigram_1.0.162-login-test-signed.sis` SHA-256
  `f590d483b89cf9983d94a9bbe2ee1fb977a6868e30fd544e578db18cd9503e89`
- Build and installed EXE SHA-256
  `20a0d1c8d1f69df8122ee979cde4b8cb21d4c8d0a689baf310a8ce3434df86a9`

## Previous voice test

- Tested `../emulation/software/Symbigram_1.0.162-voice-test-signed.sis` (SHA-256
  `894a3abd07e779c308619f95ccf36c041a9e52ea69f5d7103ceb7ef8107f6abb`).
- EKA2L1 c41ac5764 installed it over the same UID on the X6-00 RM-559.
  Installed and built EXE SHA-256 matched
  `a2e29fbdd9b245035f5d7d7b52264f88cf692e6941ade81ed026be7bd98421ec`.
- An early build crashed at 0x8010. The image writer now relocates the
  linker-generated RunThread veneer. The corrected app painted “Starting
  Symbigram...” and “Connecting to Telegram”. The emulator logged a read
  and write fault at 0x9E14970 after loading avkonfep.dll. Login and live
  voice were not verified.

## X6 heap monitor

Settings > Live heap monitor toggles the footer. It defaults to on. Every
three seconds while visible outside the proxy editor, the UI samples
Symbian User::AllocSize on the main thread. Peak is the largest sample since
launch. Short spikes, separate heaps, graphics server allocations, code and
stacks can be missed. This is not a phone-wide RAM measurement.

For a quick comparison, start signed in with the same account and proxy,
scroll the Chats list four times, switch to Calls and let the reading settle.
Check that avatars render, the monitor toggles and the connection stays online.
For deployment, repeat on hardware with media downloads and an active call.

## X6 voice through SOCKS5

Settings → Call proxy is independent of the Telegram connection. Keep MTProto
for messages and call signaling. Select SOCKS5 for voice only. The server
must accept SOCKS5 UDP ASSOCIATE and return an IPv4 address. The X6 must be
able to send UDP to that address. The Test button opens the association
without saving or calling anyone. It does not test Telegram relay reachability.
Tap Save for future calls. A proxied call uses relay candidates only and
ends on proxy failure. Choose Direct and Save to disable the proxy.

### Use the Mac as the proxy

1. Use trusted Wi-Fi shared with the X6. The Mac needs a working route to
   Telegram UDP. If using a VPN on the Mac, it must allow local network
   access. The helper uses the Mac's current routing and does not enforce
   use of a VPN. The phone itself needs no VPN.
2. From the repository root run `python3 tools/call_proxy.py`. Enter the
   phone's Wi-Fi IPv4 address when prompted. For EKA2L1 on this Mac press
   Enter instead. The helper listens on the selected interface on TCP 1080
   and allocates a UDP port per association. Do not forward router ports.
3. Enter the printed server, port, username and temporary password in Call
   proxy. Tap Test, then Save. Leave the helper running during calls.
   The test session normally closes with zero packets. A call should show
   sent and received packets when its session closes.
4. Ctrl+C stops the helper. On restart it generates a new password, so
   update the phone before the next call. SOCKS5 username/password travels
   in clear text and the app saves it in local settings. Never reuse an
   account password. The helper allows only the selected client's IP,
   UDP to public IPv4 destinations, and replies from contacted endpoints.

### Local regression checks

Run `python3 -B tools/test_call_proxy.py` for the helper protocol tests.
For the S60 loopback test, use a disposable source copy with
`tools/arm_voice/callproxy_smoke.cpp` in place of `src/s60/main_s60.cpp`.
Rebuild, install on the emulator and run once. Check C:/sgptest.txt for
PASS, then reinstall the normal build. This exercises native TCP, password
authentication, wildcard relay resolution, SOCKS5 UDP framing, fragment
rejection, and shutdown without direct fallback. It never calls a contact.
