# Android side

Goal: **aptX Adaptive and aptX Lossless** on **Snapdragon / Exynos / MTK**
Android phones, without vendor encoder binaries on non-Qualcomm devices.
Both codecs are targets on every target platform; the encoder is this
repo's `crates/aptx-r3` (payload bit-exact vs vendor; framing in progress).

## Deliverable: ONE LSPosed module APK (librepods pattern) — no Magisk module

**Decision: the deliverable is a single LSPosed (Xposed) module APK — the
librepods shape: the APK carries `META-INF/xposed/module.prop` +
`java_init.list`, the hooks and the encoder JNI library live inside it, and
it is enabled in LSPosed Manager scoped to `com.android.bluetooth`.**

We do **not** ship a Magisk module. Magisk/KernelSU + LSPosed on the device
are *prerequisites of the user's environment*, not our artifact — exactly
like librepods, which distributes an APK and nothing else.

Why (evidence-based):

1. **Runtime behaviour, not files.** The codec-table walk happens inside the
   `com.android.bluetooth` process (`libbluetooth_jni.so` on Samsung/QTI
   builds). Overriding capability bytes and redirecting encoder callbacks
   requires in-process inline hooks. librepods' `a2dp_aaceld_hook.cpp`
   (commit `3d13e5e`, read 2026-12-21) does exactly this: it overrides the
   Opus-family capability/rate/channel/bitrate/encoder-interface helpers to
   describe a vendor codec and return their own encoder; the stack negotiates
   and streams without knowing. LSPosed (Zygote injection) provides Java +
   native hooking of that shape.
2. **Offset scanning survives OTA; pinned binary patches don't.** The
   alternative — plain Magisk file replacement — is the Shizuka route
   (`danteemperial-hue/aptx-adaptive-s23ultra`): one hardcoded hook table in
   `tools/inputs.py`, prologue validation (`paciasp`/`bti`), `--force` gate,
   and every firmware build moves the offsets. librepods instead scans for
   instruction patterns at runtime (`RadareOffsetFinder.kt`), which keeps
   working across firmware updates as long as the patterns survive. Across
   Samsung Exynos/Snapdragon and MTK fleets, scanning wins.
3. **No system-partition modification**: no AVB/dm-verity surgery, clean
   uninstall, fast iteration.
4. **librepods is the working shape to mirror**: Xposed module descriptor
   (`META-INF/xposed/module.prop`, `java_init.list`), native cpp hooks, and
   module↔app communication (`XposedRemotePref*`). GPL-3.0 ⇒ **mechanism
   reference only; no code copied into this repo.**

Device-side stack (user environment, not our artifact):

```
Magisk / KernelSU / APatch  (root + Zygisk)   ← prerequisite
        └─ Zygisk → LSPosed                    ← prerequisite
                └─ aptXL module APK             ← OUR deliverable (one APK)
                        ├─ Kotlin: scope = com.android.bluetooth, hook table
                        │          (pattern-scanned offsets), prefs bridge
                        └─ native: codec-table override + encoder callbacks
                                   → JNI → bundled encoder lib (aarch64)
```

The encoder is linked into the APK as a JNI `.so` (`libaptxforge_enc.so`),
built from this repo's `crates/aptx-r3` via `crates/aptx-android-jni` — no
separate installation step.

## Encoder backend

`libaptxforge_enc.so` is built from the Rust `jni` crate entry points in
`crates/aptx-android-jni` (`Java_io_github_yukarikaname_aptxforge_EncoderBridge_*`),
calling the in-repo Rust encoder (`crates/aptx-r3`) directly: pure Rust,
`no_std`, allocation-free core ⇒ builds for Android arm64-v8a / x86_64 via
`android/scripts/build-encoder.sh` without NDK friction. The Java/Kotlin path
never goes through a generic C ABI or a C++ JNI shim; `crates/aptx-enc-ffi`
remains only for a native C++ hook layer that must call the encoder
in-process. Numeric tables are caller-injected from a user-supplied vendor
library (see root `README.md` §"Vendor material policy").

Lossless/ULL: covered by the same v3 encoder track (`crates/aptx-r3`;
`docs/ARCHITECTURE.md` §5). The v3 API surface (`aptX3Encode_*`) and config
table names (`g_aSelectConfig_ULL`, `g_aSelectConfig_Lossless_48`) are
documented in `docs/ARCHITECTURE.md` §5.1; payload parity is locked under
QEMU, framing completion is in progress.

## Negotiation values

19-octet service capability, QTI vendor `0xD7000000` / codec `0xAD00`
(aptX Adaptive), `0x0200` (aptX LL), 668-octet coded packets,
first-match-wins selection, Q2Q-bit inversion. Transcribed from ADK 6.4
`apps/libs/a2dp/*`.

## Per-OEM hook-target research plan

| Target | Stack lib | Status | Notes |
|---|---|---|---|
| Samsung (Exynos **and** Snapdragon) | `libbluetooth_jni.so` | designed, not implemented | Shizuka proves the aptX gate is software (`isSupportedCodecSs` hardcoded false; Seh HAL rejects codec type 9); S23U port gives a known hook-site shape for SM-S918B |
| QTI reference | `libbluetooth_qti.so` | field map traced on alioth | Snapdragon devices may already run Adaptive when un-gated; stack-side gate map in "First field map" below |
| MTK | `libbluetooth.so` (varies) | unknown — needs device + disassembly session | No public RE notes found as of 2026-12-21 [gap] |

Research method per target (follows librepods/Shizuka):

1. Pull the stack lib from the device build.
2. Locate the codec-table walk + capability/encoder-interface helpers by
   pattern (symbol strings, known instruction shapes).
3. Encode hook sites as *pattern signatures* (not addresses) so the module
   can rescan per firmware build.
4. Validate on temporary root first (DFRoot/KernelSU), per Shizuka's safety
   convention.

### First field map: Redmi alioth (2026-12-27)

Device: Redmi K40 Gaming (alioth, SD870/kona), MIUI V816.0.10.0.TKHCNXM
(Android 13 / API 33), KernelSU **temporary root** (owner's device — never
reboot under temporary root). BT on; no A2DP device connected at recon time.
All libs pulled to `.scratch/device-alioth/` (gitignored; proprietary — never
committed).

**The gate, located.** Framework-level capability list lacks Adaptive while
the stack has it:

| prop | value |
|---|---|
| `persist.bluetooth.a2dp_offload.cap` (framework) | `sbc-aac-aptx-aptxhd-ldac-lhdc` — **no adaptive** |
| `persist.vendor.btstack.a2dp_offload_cap` (stack) | `…-aptxadaptiver2-…` ✓ |
| `persist.vendor.qcom.bluetooth.a2dp_offload_cap` | `…-aptxadaptiver2` ✓ |
| `persist.vendor.qcom.bluetooth.aptxadaptiver2_1_support` | `false` |

**Stack libs:** `/system_ext/lib64/libbluetooth_qti.so` (6.98 MB, stripped —
main target; **exports the full FDK-AAC encoder API** `FDKaacEnc_*` /
`Get_AacEncoder`, so the librepods-style codec-slot machinery exists here),
`/system/lib64/libbluetooth_qti_jni.so`, `/vendor/lib64/liba2dpoffload.so`
(strings `APTX`, `APTX_AD`, `configure_aptx_enc_format`),
`libbluetooth_audio_session_qti{,_2_1}.so`,
`hw/android.hardware.bluetooth.audio@2.0-impl.so`,
`hw/android.hardware.bluetooth@1.0-impl-qti.so`.

**Hotspots in `libbluetooth_qti.so`** (vaddr = file offset; stripped, so
anchors are string xrefs — pattern-scan signatures to be derived from these
regions):

| addr | what |
|---|---|
| `0x46ec2c` | property-gate fn: `property_get(…aac_vbr_ctl.enable,…"false")` @`0x46eca4`; **`property_get("persist.vendor.qcom.bluetooth.aptxadaptiver2_2_support", …, "false")` @`0x46ede8`**; on `"true"` → sets global byte `[0x6a54b4] = 1` @`0x46ee40` |
| `0x479ca0` | **Adaptive codec registration**: registers display name `"aptX-adaptive"` (str @`0x28f03`, 13 B) as type 6 via helper @`0x467778`; **ORs capability bit `0x4` into codec-struct words `[+0x4e4]` / `[+0x518]`** @`0x479f34-48`; calls name-lookup **@`0x47a1b8`** with `"aptxadaptiver2"` (str @`0x2b54b`) |
| `0x47a2f8` | second `"aptxadaptiver2"` consumer (v2.1/v2.2 variant selector, presumed) |
| `0x47941c` | `A2DP_ParseInfoAptxAdaptive` referrer (str @`0x34223`) |
| `0x46e22c` | `A2DP_GetTrackSampleRate` helper family (str @`0x2b36e`) |

**Gate closed-loop (traced).** `[0x6a54b4]` has exactly one reader: a BTI
accessor family at `0x46f548/0x46f558/0x46f568` (getters for flags
`0x6a54b0/0x6a54b4/0x6a54b8`), and the callers are the Adaptive functions
themselves — `0x479d48`+`0x47a65c` read the r2_2 gate (`0x4b4`),
`0x479ea8`+`0x47a714` read `0x4b0`, `0x479f00` reads `0x4b8`. So the
stack-side gate is: property → flag → registration fn reads flag → builds
the Adaptive codec config (capability OR + name registration + lookup).
None of these are dynsym-exported (stripped) — hook sites must be
pattern-signature based, anchored on the string xrefs above.

**Two-sided gate plan (emerging):**

1. **Stack side** (`libbluetooth_qti.so`, in the `com.android.bluetooth`
   process): force the gate — hook accessor `0x46f558` (return 1) and/or
   force the capability bits at the OR site `0x479f34-48`; signature anchors
   = the `aptxadaptiver2`/`aptX-adaptive` string xrefs.
2. **Framework side**: `persist.bluetooth.a2dp_offload.cap` lacks adaptive —
   cheapest probe first: **set the persist property** (we have root) and
   bounce BT, watching whether Adaptive appears in the capability list; if
   the parser rejects the token, hook the framework's cap-list reader
   (MIUI Bluetooth APK / `libbluetooth_qti_jni.so`) instead.
3. **Lossless** (no vendor stack carries it): supply our encoder through the
   codec-slot/encoder-interface helpers — the FDK-AAC exports in the same
   library prove the slot machinery exists.

**Framework-side hook chain (decoded 2026-12-27 from `Bluetooth.apk`
classes.dex via `dexdump`, no native offset needed):**

| Method (Java, `com.android.bluetooth.*`) | Role |
|---|---|
| `AdapterProperties.updateSocFeatureSupport(byte[])` | sets `mSplitA2DPSourceAPTXADAPTIVE` from `byte[2] & 0x40` |
| `AdapterService.isSplitA2DPSourceAPTXADAPTIVE()` | `socName == "cherokee"` special case, else reads the `AdapterProperties` boolean |
| `Vendor.init()` / `Vendor.getA2apOffloadCapability()` | `a2dpOffloadCap` from native `getA2apOffloadCapabilityNative()` (`persist.bluetooth.a2dp_offload.cap`) |
| `A2dpCodecConfig.assignCodecConfigPriorities()` | enables Adaptive priority only if `isSplitA2DPSourceAPTXADAPTIVE()` is true **and** the cap string contains `"aptxadaptiver2"`; otherwise logs `"Disable Aptx Adaptive. Entry not present in offload property"` and sets priority `-1` |

`AptxForgeModule.kt` therefore installs **three Java-layer hook methods**
(class/method resolved at runtime, optional on each firmware):
`AdapterService.isSplitA2DPSourceAPTXADAPTIVE` + `AdapterProperties.isSplitA2DPSourceAPTXADAPTIVE`
-> `true`, and `Vendor.getA2apOffloadCapability` -> append `aptxadaptiver2`
when missing. These names are AOSP Fluoride family, not QTI native offsets.

**On-device validation (alioth, 2026-12-27, temporary root):** after
installing the debug APK (`adb install -r`), enabling the LSPosed module
and `com.android.bluetooth` scope, and restarting only the Bluetooth
process (`am force-stop` + `cmd bluetooth_manager enable`), LSPosed
reported `systemServerRequested=true` / `installedModules=1` /
`enabledModuleStates=1`. Logcat from the Bluetooth process:

```
aptXL: loaded: process=com.android.bluetooth
aptXL: hooked ...AdapterService.isSplitA2DPSourceAPTXADAPTIVE() -> true
aptXL: hooked ...AdapterProperties.isSplitA2DPSourceAPTXADAPTIVE() -> true
aptXL: hooked ...Vendor.getA2apOffloadCapability() -> +aptxadaptiver2
aptXL: Java hooks installed: 3/3
a2dp_codec: createCodec: codec aptX-adaptive
a2dp_vendor_aptx_adaptive: init: APTX-Adaptive enabled in HW mode
a2dp_codec: init: updated aptX-adaptive codec priority to 9001
```

(Note: the soft reboot was required once because built-in Zygisk had
injected system_server before `lspd` started; `ksud soft-reboot` keeps
the temporary root alive.)

Next RE steps: (1) convert the native QTI gate regions into pattern
signatures as a fallback adapter and wire the JNI encoder bridge; (2)
verify actual A2DP connection negotiation with an Adaptive-capable sink.

## Testing safety

- Never flash/write hardware as part of development (owner rule).
- Temporary-root validation before any persistent module install.
- One build per OEM/firmware during research; offsets/patterns are recorded
  per build, never assumed portable.

## Hook API: libxposed/api (the modern Xposed API)

**Decision: the module is written against [`libxposed/api`][libxposed-api]
(`io.github.libxposed:api`, Apache-2.0) — the type-safe replacement for the
legacy XposedBridge API. This is exactly what librepods uses** (its
`gradle/libs.versions.toml` pins `io.github.libxposed:api` +
`libxposed-service` at 101.0.0; entry class `me.kavishdevar.librepods.utils.
KotlinModule`).

[libxposed-api]: https://github.com/libxposed/api

Concrete shape (verified against libxposed/api README + librepods sources,
2026-12-21):

- Dependency: `compileOnly("io.github.libxposed:api:102.0.0")` (Maven
  Central; librepods pins 101.0.0 — we start at 102, current at fetch time).
- Entry point: a class extending `io.github.libxposed.api.XposedModule`,
  registered in `META-INF/xposed/java_init.list` (same descriptor mechanism
  as librepods — one line per entry class).
- `META-INF/xposed/module.prop`: `minApiVersion` / `targetApiVersion` /
  `staticScope=true` / `autoHotReload=true` (fields per libxposed/example;
  our values: min 101, target 102).
- Modern-API descriptor set (LSPosed wiki, "Develop Xposed Modules Using
  Modern Xposed API"): Java entry `META-INF/xposed/java_init.list`, native
  entry `META-INF/xposed/native_init.list`, scope
  `META-INF/xposed/scope.list` (one package per line — our list is just
  `com.android.bluetooth`), module name = `android:label`, description =
  `android:description` (no legacy `assets/xposed_init` or `<meta-data>`).
- R8/ProGuard rules (from the API README, required when minifying):
  `-dontwarn io.github.libxposed.annotation.**`,
  `-adaptresourcefilecontents META-INF/xposed/java_init.list`, and
  `-keep … public class * extends io.github.libxposed.api.XposedModule`.
- Module↔app IPC: `io.github.libxposed:service` (librepods'
  `XposedRemotePref*` classes ride on it) — adopted only if/when a companion
  app becomes necessary; the encoder path itself needs no IPC.
- Companion libs if needed: [libxposed/helper] (dev kit),
  [libxposed/example] (reference module).
- minSdk 26 (API requirement).

Native side (codec-table walk in `libbluetooth_jni.so`): libxposed/api covers
Java-method hooking; the native inline-hook layer follows the librepods
pattern (bundled C++ in the APK, JNI-loaded). Which exact native primitives
(SandHook vs hand-rolled trampolines) is decided in the first device session
against the real stack lib — [gap] until then.

[libxposed/helper]: https://github.com/libxposed/helper
[libxposed/example]: https://github.com/libxposed/example

## libxposed/helper — not a dependency

[libxposed/helper] (Apache-2.0, v100.0.1) is a Java-layer development kit on
top of the modern API: `HookBuilder` / `Reflector` locate classes, methods
and fields through runtime **dex analysis** (matchers like `firstMethod`,
`methods`, `classes`, `fields`, plus exact/prefix string matchers). We do
not use it, for now:

- It is **not on Maven Central** (`io/github/libxposed/helper/
  maven-metadata.xml` → 404; its build publishes to Sonatype staging and
  GitHub Packages only) and pins `api:100` — two generations behind the
  `102.0.0` we compile against.
- Our primary hook targets are **native** (the codec-table walk in
  `libbluetooth_jni.so`); helper cannot hook native code.
- Its dex analysis runs inside `com.android.bluetooth`, a process we want
  to keep cheap to start.

The module depends only on `io.github.libxposed:api` (`compileOnly`). If
Java-layer hooking becomes the painful part later, re-evaluate helper (or a
small in-repo reflection helper) against the API version then in use.

[libxposed/helper]: https://github.com/libxposed/helper

## Module skeleton (this tree)

`android/` is a Gradle project: AGP 9.5.3, Gradle 9.9.3, Kotlin built into
AGP (no separate Kotlin plugin), `jvmToolchain(17)`, compileSdk/targetSdk
36, minSdk 26 (the libxposed/api floor), arm64-v8a only.

- **Why Java 17**: AGP 9 accepts it, D8/R8 desugar Java 17 language features
  down to minSdk 26, and nothing in the module needs newer bytecode. The
  official libxposed example uses 21 (targeting API 37); bump
  `compileOptions` + `jvmToolchain` together when a real need appears.
- **Why minSdk 26**: it is libxposed/api's floor and covers Android 8.0+
  devices from the aptX Adaptive era. Raising it only shrinks coverage.

```
android/
  settings.gradle.kts / build.gradle.kts / gradle.properties
  gradle/libs.versions.toml        AGP 9.5.3, io.github.libxposed:api:102.0.0
  gradle/wrapper/                  Gradle 9.9.3
  app/
    build.gradle.kts               app module: compileOnly(api), CMake libaptxforge.so
    proguard-rules.pro             API README R8 rules + JNI keep rule for NativeBridge
    src/main/AndroidManifest.xml   label/description only (no activity)
    src/main/res/values/strings.xml
    src/main/resources/META-INF/xposed/
      module.prop                  minApiVersion=101 targetApiVersion=102
                                   staticScope=true autoHotReload=true
      java_init.list               io.github.yukarikaname.aptxforge.AptxForgeModule
      scope.list                   com.android.bluetooth
    src/main/kotlin/io/github/yukarikaname/aptxforge/
      AptxForgeModule.kt           XposedModule entry: logs framework info, loads bridges
      NativeBridge.kt              System.loadLibrary("aptxforge") + probe()
      EncoderBridge.kt             System.loadLibrary("aptxforge_enc") + probe/abi/caps
    src/main/cpp/
      CMakeLists.txt               target aptxforge (SHARED)
      native_bridge.cpp            JNI_OnLoad + probe() — placeholder for codec-table hooks
    src/main/jniLibs/<abi>/        gitignored: staged libaptxforge_enc.so (Rust JNI)
  local.properties                 gitignored: sdk.dir, cmake.dir (host paths)
```

The module currently installs **0 hook sites** — deliberately. A hook has to
be derived from a real stack library (pattern-scanned, validated on
temporary root), not guessed.

### Build

    ./android/scripts/build-encoder.sh   # Rust JNI lib → jniLibs/arm64-v8a
    cd android
    ./gradlew :app:assembleDebug     # → app/build/outputs/apk/debug/app-debug.apk

Needs JDK 17+ on `PATH`, Android SDK platform 36 + build-tools 36.0.0 + NDK
29.0.14206865, and CMake ≥ 3.22.1 (SDK CMake, or `cmake.dir` in the
gitignored `local.properties` pointing at a prefix that contains
`bin/cmake`).

Setup (machine-independent — point the environment at your own SDK):

    export JAVA_HOME=<path-to-jdk-17-or-newer>
    export ANDROID_HOME=<path-to-android-sdk>   # contains platforms/, ndk/, …
    cd android && ./gradlew assembleDebug

- `android/local.properties` (gitignored) holds the per-machine `sdk.dir`
  (and optionally `cmake.dir` pointing at a prefix containing `bin/cmake`).
  Gradle reads `sdk.dir` from there; `scripts/build-encoder.sh` resolves the
  NDK from `sdk.dir/ndk/<version>` (or `ANDROID_NDK_HOME` / `ANDROID_HOME`).
- Install missing SDK packages with `sdkmanager` (command-line tools), no
  Studio needed:
  `sdkmanager --sdk_root="$ANDROID_HOME" "platforms;android-36" "build-tools;36.0.0" "ndk;29.0.14206865"`
- Gradle 9.9.3 + AGP 9.5.3 resolve from google()/mavenCentral() on first
  build.

### Verified on the skeleton (2026-12-21)

- `:app:assembleDebug` → 893 KB APK; `:app:assembleRelease` (R8 +
  resource shrinking) → 36 KB unsigned APK.
- APK carries `META-INF/xposed/{java_init.list,module.prop,scope.list}`,
  `lib/arm64-v8a/libaptxforge.so`, and **no** libxposed classes
  (`compileOnly`); `aapt2 dump badging`: label `aptXL`, targetSdk 36,
  native-code `arm64-v8a`.
- R8 renames the entry and `-adaptresourcefilecontents` rewrites
  `java_init.list` to match (observed: entry obfuscated to `a` and the list
  rewritten to `a`); `NativeBridge.probe` survives by the JNI keep rule.

### Re-verified after the SDK move (2026-12-27)

- Fresh checkout state (stale `sdk.dir` repointed to the local SDK,
  platform-36 + NDK r29 reinstalled via sdkmanager): debug APK
  rebuilds clean — `BUILD SUCCESSFUL`, 893 KB `app-debug.apk` carrying
  `classes.dex`, `lib/arm64-v8a/libaptxforge.so` (NDK r29/CMake build)
  and all three `META-INF/xposed` descriptors.
- `android analyze` (CLI): package `io.github.yukarikaname.aptxforge`,
  versionName 0.1.0, **no declared permissions** (correct for an Xposed
  module), AGP 9.5.3, D8-enabled dex.
- Rust side pre-verified for the encoder wiring: `cargo build -p aptx-r3
  --target aarch64-linux-android` succeeds (the crate is `no_std` core-only;
  the FFI crate + CMake↔cargo integration is the next increment).

### Encoder JNI boundary (Rust `jni` crate)

`crates/aptx-android-jni` is the Android boundary proper: Kotlin
`EncoderBridge` declares `external fun` methods and the Rust cdylib
`libaptxforge_enc.so` exports the matching `Java_..._EncoderBridge_*`
symbols directly (no generic C-ABI crate or C++ JNI shim on this path).
v1 surface (honest scope — probe only, no encode bit is claimed):

```
EncoderBridge.probe(): String      /* "aptxforge-enc 0.1.0 (abi=1, ...)" */
EncoderBridge.abiVersion(): Int    /* = 1 */
EncoderBridge.capabilities(): Int  /* bit0 = CAP_PROBE */
```

Build the Android `.so` (NDK r29 clang, minSdk 26) and stage it under
`android/app/src/main/jniLibs/<abi>/`:

    ./android/scripts/build-encoder.sh
    # → target/aarch64-linux-android/release/libaptxforge_enc.so
    # → android/app/src/main/jniLibs/arm64-v8a/libaptxforge_enc.so

`crates/aptx-enc-ffi` remains the C-ABI boundary crate for a native C++
hook layer (`aptxforge_abi_version` / `aptxforge_capabilities` /
`aptxforge_info`); `aptx-r3` stays `#![no_std]` +
`#![forbid(unsafe_code)]`, with `unsafe` confined to the boundary crates.
Gradle packaging of the JNI `.so` into the APK wires in with the FIRST real
entry point (a probe-only `.so` in the APK adds size, not function).
