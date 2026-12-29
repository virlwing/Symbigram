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
