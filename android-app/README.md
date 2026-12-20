# L2TPv3 Android Client

An Android L2TPv3 (Ethernet pseudowire) client. The heavy lifting — the
RFC 3931 control channel, Ethernet pseudowire, TUN/TAP bridging — lives in
the shared Rust core (`../l2tpv3-linux`, `../l2tpv3-android`). Android only
provides the TUN interface and the screen.

## Architecture

```
┌───────────────────── Android app (Kotlin) ─────────────────────┐
│  MainActivity  ──>  L2tpVpnService  ──(VpnService.Builder)──>  TUN fd
│        │                  │                                        │
│        │                  │ NativeBridge.startTunnel(fd, ...)      │ IPC
│        │                  ▼                                        │
│        │        Rust core (libl2tpv3_android.so, via JNI)          │
│        │        ┌─────────────────────────────────────┐           │
│        └────────│  l2tpv3-android (JNI bridge)        │───────────►
│                 │  l2tpv3-linux (engine + TUN adapter)│
│                 └─────────────────────────────────────┘
└───────────────────────────────────────────────────────────┘
```

* `L2tpVpnService` creates the TUN interface via `VpnService` (the only
  supported way on non-rooted Android) and hands the file descriptor to Rust.
* The Rust core bridges IP ↔ Ethernet (`tun_adapter.rs`) and runs the L2TPv3
  engine over it — the same code path the desktop client uses.
* `MainActivity` is a small native UI (host/port/IP/MAC + Connect).

## Status / notes

* The **tunnel path is complete and mirrors the desktop client** (which is
  verified with `ping` in both directions).
* The **UI is currently a native (Kotlin/XML) screen**, not "full Rust". A
  Slint UI in Rust was the original goal; wiring Slint onto Android (winit
  backend + a Kotlin-hosted surface) is the next step and could not be
  validated on-device from this environment. The engine/JNI boundary is
  independent of the UI, so swapping in a Slint frontend does not affect the
  tunnel logic.
* Local IP is `10.0.0.2` by default; the server side runs the desktop server
  (`l2tpv3-server`) with `l2tp0 = 10.0.0.1/24`. The tunnel subnet routed into
  the VPN is `10.0.0.0/24` (see `L2tpVpnService`).

## Build & run

### CI (GitHub Actions)

Push to `master`/`main` (or run the workflow manually). The workflow
(`.github/workflows/build-android.yml`):

1. Sets up JDK 17 + Android SDK/NDK,
2. Builds the Rust core for all ABIs with `cargo-ndk` into `app/src/main/jniLibs`,
3. Assembles the APK (`gradle assembleDebug`),
4. Uploads it as an artifact (`l2tpv3-debug-apk`).

Download the APK from the workflow run and install it.

### Locally (requires Android SDK + NDK + cargo-ndk)

```bash
cargo install cargo-ndk
cd l2tpv3-android
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -t x86 \
  -o ../android-app/app/src/main/jniLibs build --release
cd ../android-app
gradle assembleDebug   # or use the Android Studio "Run" button
```

### On the device

1. Install the APK.
2. Open the app, enter the server address/port and the local tunnel IP/MAC,
   tap **Connect**, and grant the VPN permission when prompted.
3. Your traffic to `10.0.0.0/24` now traverses the L2TP pseudowire.
