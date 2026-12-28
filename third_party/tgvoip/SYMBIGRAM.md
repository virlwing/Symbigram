# Symbigram assessment

Checked 2026-12-28 against the `main` branch of
<https://github.com/Symnok/Symbigram> at commit
`ff60a9e193b45f0fcccbcf4a0b77ee103bf4bf17`.

## What it is

Symbigram is a real, live-tested Telegram client for Symbian^3 / Anna / Belle,
written in C++ with Qt 4.7.4 and Qt Quick 1.1. It is GPL-3.0-or-later. Its
README says it speaks MTProto 2.0 directly to Telegram's datacenters and has
been verified against Telegram with a desktop CLI harness.

Relevant assets in the repository:

- `src/core/`: TL serialisation with a generated schema table (layer 228,
  regenerated from `tools/generate-schema.py`), bigint, SHA-2, AES-256-IGE,
  random, DH/auth-key handshake, MTProto 2.0 session and transport, request
  and update handling, login (QR and phone), dialogs, history and messaging.
- `tools/symbigram-cli/`: a console harness shared with the phone build; it
  was used to exercise a real account.
- `third_party/opus/` plus `src/core/opusvoice.cpp`: bundled Opus and Ogg
  encode/decode for voice messages, and Symbian audio-stream usage in the app.
- `src/app/`: the Qt Quick application shell, notifications and audio IO.

It therefore removes a major unknown from the original project: a working
MTProto stack on Symbian is proven to exist. It is, however, a Symbian^3-era
Qt application, not an S60v5/Nokia X6 application.

## What it does not have

A search of `src/` for call-specific names (`phone.requestCall`,
`phone.acceptCall`, `phone.confirmCall`, `phone.sendSignalingData`,
`phoneCall`, `voip`, `DTLS`, `SRTP`, ICE) found no call implementation. The
only audio code present is the Opus/Ogg voice-message path. There is no:

- per-call DH or tgcalls V2 EncryptedConnection;
- ICE/STUN, Telegram ReflectorPort or TURN transport;
- DTLS-SRTP handshake, SRTP packet protection, RTP/RTCP call media;
- call FSM, mute/hangup flow, audio routing for a live call or AEC.

So Symbigram can potentially supply the MTProto/login/update/signaling
foundation, but essentially every item in this project's call media engine is
still new work.

## Integration options

1. **Use Symbigram's MTProto/TL core as the signaling host (fastest path to a
   full client, if licensing and platform allow it).**
   Generate or add the `phone.requestCall`, `phone.acceptCall`,
   `phone.confirmCall`, `phone.sendSignalingData` and phone-call update
   objects; implement the call-side adapter that drives those RPCs; then feed
   the C89 media engine with the call key, endpoints and update payloads. The
   desktop/CLI harness is useful for live interoperability testing.

   Costs/risks: Symbigram is GPL-3.0-or-later, so a distributed combined work
   must be GPL-compatible (get explicit agreement on that). Its protocol core
   is Qt C++, not strict C89; using it violates the original "all protocol
   logic in C89" rule unless that rule is relaxed for the signaling host. The
   existing Qt Quick UI targets Symbian^3/Anna/Belle with Qt 4.7.4, while the
   X6 is S60v5/Symbian^1; the shell's compatibility and memory use on the X6
   are unproven. Qt 4.7.4 for S60v5 may exist, but it has not been checked
   here.

2. **Use Symbigram as a reference only and keep a new C89 stack
   (lowest architectural risk).**
   Continue this harness, add a C89 MTProto adapter for the phone.* calls and
   control channel, and implement ICE/ReflectorPort. Symbigram is still useful
   as a worked example of MTProto transport, DH session setup and a Symbian
   audio/Opus build, and its desktop CLI could be used alongside as a live
   reference peer.

3. **Port the core to S60v5 without the UI.**
   Its `src/core` is documented as QtCore + QtNetwork only, so in principle it
   could be compiled as a signaling component for an X6-specific shell. That
   requires a Qt 4.7.4 S60v5 toolchain, validation of the core on the X6, and
   acceptance of the GPL and C++/Qt dependency. This has not been tried.

## Recommendation

Treat Symbigram as a proven signaling foundation and a license-sensitive
reuse decision, not as a drop-in phone-call implementation. The C89 media
engine/harness built here is useful in all three options.

If reusing it is acceptable, the next practical step would be to add the
phone.* RPCs to Symbigram's TL generation and use its desktop harness with a
test account to capture real live phone.call updates. Those captures would
replace the gotd fixtures as the authoritative end-to-end signaling test while
the media engine stays C89. If the combined work must remain proprietary or
strictly C89, use Symbigram only as documentation/reference and build the
signaling adapter separately.

## Sources

- Repository and README: <https://github.com/Symnok/Symbigram>
- README claims about the MTProto core and desktop harness (checked 2026-12-28)
- `src/core/opusvoice.cpp`, `tools/symbigram-cli/`, `Symbigram.pro` in that
  repository
