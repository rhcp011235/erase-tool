# Erase Tool

This is a from-scratch reimplementation of the Bluetooth "nearby device" recovery flow that lets you factory-reset a locked-out iPhone from another device over BLE, no cable or Apple ID needed, confirmed with a six digit code shown on the phone's own screen.

I didn't know this feature existed until I found a Windows tool that does it and started picking it apart. What follows is the result of decompiling that tool, cross-checking it against an Android app that does the same thing, and then rebuilding the whole protocol stack from first principles in C, with native clients for macOS, Windows, and Android. All three have been run against a real iPhone and the pairing and status-check parts work end to end. The actual erase command is implemented but I have deliberately not fired it, more on that below.

## How to get a phone into the right state

The feature is not the normal "connect to a computer" recovery mode screen. That one only talks over USB and has nothing to do with Bluetooth. The screen you actually want shows up from the lock screen when a device has been locked out of its passcode long enough to offer "Erase iPhone," with no network connection available (turn on Airplane Mode first, otherwise it just does the erase online and never turns the Bluetooth radio on).

Separately, if the phone is already sitting in the classic DFU/recovery-mode screen (the one with the cable and a computer icon), there's a less obvious path in: tap the side button about ten times and a screen with two overlapping phone icons shows up. That's the one that starts advertising over BLE. A six digit code appears on screen once a nearby device actually starts the pairing handshake with it, not before, and it will only stay up for a second or two if the connecting side then fails (for example because it has nowhere to put the code), so the three apps here are written to hold the code prompt open rather than drop the connection immediately.

## What's actually confirmed, and what isn't

Confirmed live, more than once, against a real device:

- Discovery: the right devices show up with manufacturer data matching Apple company ID, advertisement type 0x0F, subtype 0x25.
- The BLE address rotates between advertising bursts. All three clients scan and connect inside one continuous session rather than remembering an address from an earlier scan, otherwise the connection attempt just times out against a stale address.
- The full pairing handshake (SRP-6a with a 3072 bit group, HKDF-SHA512, ChaCha20-Poly1305 for the session) completes and produces a session the device accepts.
- Reading the device's status (BasicConfig in the protocol) works and returns a consistent, repeatable set of fields across macOS, Windows's protocol logic, and Android, run independently against the same phone.

Not confirmed, on purpose:

- The actual erase command. The status response includes a field called NeRDSupportsEACS which is false on the phone I tested with, and the Windows tool this was reverse engineered from sends the erase command anyway regardless of that flag. There's also a second field, NeRDEraseEnabled, also false, that none of the tools involved (this one, the original Windows tool, or the Android app it was cross-checked against) appear to check before sending. I don't know what either flag actually gates without sending the command and finding out, and that's not a reversible way to find out. If you choose to test this yourself, that's your call to make on your own device, but every client here requires an explicit confirmation before it will send it.
- The Windows client only exists as cross-compiled binaries checked with mingw. There's no Windows machine or WinUSB Bluetooth adapter available to actually run it against hardware, so the BLE/USB transport layer on that platform is unverified in practice even though it mirrors the macOS code that has been tested.

## Supported devices

This is a reimplementation of the same "nearby device" flow Apple ships as **Restore your iPhone or iPad with a nearby device**. Per [Apple's own support page](https://support.apple.com/en-us/121133), the feature works on the devices below, and the device standing in as the nearby helper needs **iOS 18 / iPadOS 18 or later**. That list is Apple's, not a per-device claim from here.

What's actually been exercised is one real iPhone (model and iOS not pinned down) and no iPad at all — but on that phone the whole flow short of the wipe is confirmed working: discovery, the full pairing handshake, and the status read. The erase command runs over that same verified session, so if it gets that far it should go through; it just hasn't been fired, so it's untested rather than unproven. See the confirmed/not-confirmed section above for the detail.

**iPhone**

- iPhone Duo
- iPhone 18 Pro Max
- iPhone 18 Pro
- iPhone 17 models
- iPhone Air
- iPhone 16e
- iPhone 16 models
- iPhone 15 Pro models

**iPad Pro**

- iPad Pro (M4 and M5) models
- iPad Pro 12.9-inch (5th–6th generation)
- iPad Pro 11-inch (3rd–4th generation)

**iPad Air**

- iPad Air (M2, M3, and M4) models
- iPad Air (5th generation)

**iPad mini and iPad**

- iPad mini (A17 Pro)
- iPad (A16)

## Layout

- `src/` is the shared protocol core (SRP, OPACK encoding, ChaCha20-Poly1305, framing) plus a transport implementation per platform: CoreBluetooth for macOS, raw HCI over a WinUSB Bluetooth adapter for Windows.
- `android/` is a small native Android app using the same protocol logic, reimplemented in Java against the platform's own BLE and crypto APIs rather than linking the C core.
- `tests/` are offline unit tests: encoding, crypto vectors, session replay/tamper rejection, the recovery message flow against simulated responses. They don't touch real hardware.
- `tools/` has a few Python scripts used to cross-check the crypto against independent implementations while building this.

## Building

### macOS

```
cmake -S . -B build-mac -DCMAKE_BUILD_TYPE=Release
cmake --build build-mac
ctest --test-dir build-mac --output-on-failure
```

This builds three things: `recovery_scan` (a scan-only diagnostic tool, useful if you're trying to figure out why a device isn't showing up), `recovery_cli` (scan/config/erase from the terminal), and `recovery_gui`, a small native window with a device list, a status badge, and a log.

### Windows

Cross-build from macOS with mingw, or natively with a C11 compiler and the Windows SDK:

```
cmake -S . -B build-win -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_C_COMPILER=x86_64-w64-mingw32-gcc -DCMAKE_BUILD_TYPE=Release
cmake --build build-win
```

You'll need a dedicated USB Bluetooth adapter with its driver swapped to WinUSB (Zadig is the usual way to do that), since this talks raw HCI rather than going through the normal Windows Bluetooth stack.

### Android

```
cd android
gradle :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Needs a JDK between 17 and 21. Newer JDKs break the Android Gradle Plugin's jlink step with an unrelated looking error about `core-for-system-modules.jar`. `minSdk` is 29, because the L2CAP socket API this depends on (`BluetoothDevice.createInsecureL2capChannel`) didn't exist before that.

## Usage

Both CLIs support the same three commands. `scan` just lists candidates. `config` pairs and reads status only, nothing destructive. `erase` requires an explicit `--confirm-erase` flag on top of that, prints a warning naming the target, and then actually sends the command.

```
recovery_cli scan [seconds]
recovery_cli config auto
recovery_cli erase auto --confirm-erase
```

`auto` means connect to whatever matching device the scan finds first, which is what you want given the address rotation mentioned above. You can still pass an explicit address if you already have one, but it needs to be fresh.

The GUI apps do the same thing with buttons instead: Scan, Pair + Check, and a separate Erase button behind a confirmation dialog.

## A note on what this is for

I own the phone I tested this against and used it in exactly the state the feature is meant for, locked out with no network. This is not a tool for getting into someone else's device, and the pairing step requires reading a code off the target phone's own screen, so it's not something that works silently or at a distance on a device you don't have physical access to.

## Credits

The initial idea and the first public description of this flow came from [dreampiggy/nearby-recovery-eacs](https://github.com/dreampiggy/nearby-recovery-eacs). That work is what pointed the way here, and cross-checking against it is a big part of why the protocol details in this reimplementation can be trusted. Thanks to them for doing the groundwork and publishing it openly — this clean-room rebuild would have been a lot harder to get right without it.
