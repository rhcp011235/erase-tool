# Validation record

Both native macOS and Windows x64 cross-builds compile and link in Release mode with `-Wall -Wextra -Werror` (macOS CommonCrypto deprecation warnings excluded). These flags are set by the build itself (the `RECOVERY_WERROR` option, on by default) and enforced in CI, so a warning fails the build on every platform rather than scrolling past. Turning them on surfaced and fixed a latent format-truncation in the Windows GUI status log, which had been copying the full device-reported BasicConfig into a buffer too small to hold it. Test assertions are explicitly enabled in Release builds.

Validated offline:

- CTest protocol suite: integer/TLV encoding, OPACK references, ACL/SDU framing, channel credit state, SHA-512/HMAC vectors, ChaCha20 and Poly1305 vectors.
- CTest session suite: multiple messages, nonce progression, replay rejection, altered ciphertext/header rejection.
- CTest recovery suite: request structure and profile gate. It does not execute an erase.
- CTest recovery-flow suite: authenticated simulated responses, single EACS request, profile mismatch, success/failure/unknown outcomes.
- All four suites pass on macOS with AddressSanitizer and UndefinedBehaviorSanitizer (`-fno-sanitize-recover=all`, so a finding fails the run); CI re-runs this build on every push.
- The recovery suite directly exercises BasicConfig decoding: a matching response, a response for a different transaction, a wrong message type, a response missing a required field, and malformed bytes, plus the `recovery_profile.raw` dump that preserves device-reported flags no client gates on.
- Independent Python oracle: 216 full-width arithmetic and alias cases, five exponentiation cases.
- Independent Python SRP server: shared secret and proof calculations, full M1 to M4 exchange, altered M4 rejection.
- Independent Python cryptography comparison: 40 ChaCha20-Poly1305 cases and tag-tamper rejection.

Validated live, against a real iPhone, more than once:

- Discovery: the recovery advertisement (Apple company ID, AD type 0x0F, subtype 0x25) shows up correctly on macOS's CoreBluetooth scan, filtered out from everything else nearby.
- Connecting to the device inside the same scan session it was discovered in, which matters because the BLE address rotates between advertising bursts and a remembered address from an earlier scan simply stops working.
- Full Pair-Setup (SRP-6a, M1 through M4), including the six digit code prompt and verification.
- The resulting ChaCha20-Poly1305 encrypted session.
- Reading BasicConfig and getting back a consistent set of fields on repeat connections.
- The same BasicConfig read, independently, from the Android client.

Not yet established:

- Sending the actual erase command (NeRDCommandEACS) and seeing what it does. The device's own status response reports two different flags related to this, both false, and nothing checks the second one, so the real-world effect of sending it anyway is unknown without doing it, which isn't something to find out by trial and error on a real device.
- Any of this on Windows against real WinUSB Bluetooth hardware. The Windows build has only been cross-compiled and checked for compile correctness; there is no Windows machine or compatible USB Bluetooth adapter to test the HCI/USB layer against.
- Intel Mac execution. The macOS build is universal (arm64 and x86_64) but has only actually been run on Apple Silicon.
- Behavior across different iOS versions or device models. Everything here was tested against one specific phone.

Static analysis and transport review are ongoing, particularly Windows controller flow control and disconnect handling, and whatever edge cases show up once this gets tried against other devices.
