## Private SIS signing

On the build Mac, run `python3 tools/arm_voice/signing.py` once in the repository
root to create an RSA signing identity. The default directory is
`../.symbigram-signing`. To use a different owner-only folder outside Git, set
`SG_SIGNING_DIR` to an absolute path before generating and building. Generation
refuses to replace an existing directory. Back up this folder securely. Its
private key is protected by file permissions, with no passphrase. Never share it.

The old key and passphrase remain in Git history. Retire them. The packaging
script checks the pinned template against its original embedded certificate,
then replaces the certificate and signature and verifies the result. The
self-signed certificate uses SHA-256. The S60 SIS controller uses RSA/SHA-1
for compatibility. Treat the resulting installer as a local test build.

## Rebuild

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
   update the phone before the next call. Use the new username `x6-pair`
   and the 32-character temporary code. Update the helper and app together.
   The helper allows only the selected client's IP, UDP to public IPv4
   destinations, and replies from contacted endpoints.

The helper uses private SOCKS5 method 0x80. Fresh 32-byte challenges from
each side and HMAC-SHA256 authenticate the client and the UDP relay reply.
The pairing code stays off the wire. This authenticates the association,
but the SOCKS headers still expose routing information. Standard password
authentication is limited to `127.0.0.1` on both voice and chat connections.
Remote passwordless SOCKS5 and MTProto for chat remain available.

### Account storage

Session and secret-chat records use ChaCha20-Poly1305 with distinct record
labels. `account-v1.key` lives under the app's private SID directory on C.
Keep this key and the app data together when backing up the emulator.
The SIS signing identity is independent of the account key. A full copy
of the emulator profile can include both the encrypted data and its key.

The first successful launch upgrades a valid legacy save in place. The
app writes encrypted data to a temporary file, flushes it, then replaces
the original. On Symbian, an interrupted rename leaves a `.previous`
file that is restored on startup when the main file is missing. Failed
authentication blocks reconnection to avoid overwriting the saved login.
Check free space before migration. Older backups can contain plaintext.

### Saved proxy credentials

Both proxy forms use ChaCha20-Poly1305 from the bundled mbed TLS library.
A random 32-byte key lives under the Symbian app’s private SID directory on C.
The secret or password is bound to its proxy group, type, user and endpoint.
The app migrates legacy settings on load, retaining enabled states. A missing
key or failed authentication requires re-entering the credential. Protect the
entire emulator profile and any previous copies. A copy of the settings alone
cannot decrypt the credentials. A copy of the whole profile includes the key.

To test on EKA2L1, substitute `tools/arm_voice/proxyvault_smoke.cpp` for
`src/s60/main_s60.cpp` in a private diagnostic build. Install the diagnostic
and launch it twice. The test uses a separate INI file and synthetic account records.
Check `C:/sg-vault-test.txt` for PASS 2/2, then reinstall the normal signed
SIS. The diagnostic tests legacy upgrades, non-ASCII passwords, tamper
rejection, changed hosts, fresh nonces, removal, recovery after interrupted replacement and cross-process reads.

### Local regression checks

Run `python3 -B tools/test_call_proxy.py` for the helper protocol tests.
For the S60 loopback test, use a disposable source copy with
`tools/arm_voice/callproxy_smoke.cpp` in place of `src/s60/main_s60.cpp`.
Rebuild, install on the emulator and run once. Check C:/sgptest.txt for
PASS, then reinstall the normal build. This exercises native TCP, paired
authentication, rejection of remote plaintext credentials, wildcard relay resolution, SOCKS5 UDP framing, fragment
rejection, and shutdown without direct fallback. It never calls a contact.

## X6 voice performance simulation

Open [x6_simulator.html](x6_simulator.html) in a browser. It works offline and
includes two-way audio measurements from the X6-00 RM-559 emulator on 29 Dec
2026, using the media engine from commit 11fd6f7. The trace contains integer
counts only. Repeating the three scenarios gave byte-identical trace files.

Each scenario uses 30 warmup calls to the media loop followed by 300 measured
calls at a nominal 20 ms cadence. Both ends use generated PCM and local test
keys. The endpoint sends 20 ms Opus packets. The simulated peer sends 60 or
20 ms packets. The stress case uses noise, drops every twentieth incoming
packet and delays one callback in 25 by a block before catching up. Packet
totals and heap growth include warmup. Timing statistics exclude it.

| Input | Mean ARM slots | 95th percentile | Maximum |
| --- | ---: | ---: | ---: |
| 60 ms | 638,421 | 864,528 | 1,039,835 |
| 20 ms | 629,828 | 680,282 | 805,875 |
| 60 ms with loss and delays | 664,880 | 858,902 | 1,106,708 |

The benchmark reserves R9 in the ARMv5TE C sources and adds a flag-preserving
counter increment per straight-line block. Predicated instructions count as
slots even when their condition is false. Counter increments and any extra
branches around literal pools are excluded. Reserving a register can change
code generation. The measured region is one call_media_tick, including the
codec, jitter buffer, SRTP and outgoing SRTCP. The synthetic peer runs outside
that region. System imports, compiler runtime helpers, C++ callbacks, audio
drivers, physical networking, relays, Qt and call setup are outside the count.

At 434 MHz, each 20 ms interval has 8,680,000 cycles. The simulator multiplies
the measured slots by the selected cycles per instruction to estimate demand.
The selected CPU share limits the time available in each interval. Both are
sensitivity inputs. A slow callback can consume buffered audio slack, so
counting callbacks above budget cannot predict the number of audible gaps.

The 241,552-byte endpoint heap delta includes the full call_media structure
and its fixed arena. It excludes the generated peer, real audio device rings,
stack, executable, shared libraries and connection setup. The second sample
checks net growth over 6.6 simulated seconds. Neither sample is a peak or a
long-duration leak test.

### Repeating the measurement

1. Keep the regular signed SIS available for restoration. The diagnostic
   package uses the same UID and temporarily replaces the installed app.
   Use the test emulator with no active call.
2. On the configured build Mac run `python3 tools/arm_voice/profile_x6.py`.
   Install the printed SIS on the emulated X6 and start Symbigram. The test
   runs without signing in, using a microphone or contacting a network, then
   exits to the launcher. Keep the diagnostic SIS local.
3. Choose **Load a local benchmark** in the HTML simulator and select
   `~/Library/Application Support/EKA2L1/data/drives/c/sg-x6-voice-profile.txt`.
   The simulator accepts complete successful runs only. A nonzero result
   identifies the failed check by line number in x6_workload.cpp.
4. Reinstall the original regular SIS. Keep generated binaries and credentials
   out of Git.

Run `node tools/arm_voice/test_x6_simulator.js` to verify the embedded data,
CPU arithmetic, scenario selection, reset behavior and incomplete trace handling.
