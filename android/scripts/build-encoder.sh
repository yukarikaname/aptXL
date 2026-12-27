#!/bin/sh
# Cross-compile the Rust JNI encoder backend (crates/aptx-android-jni) for
# Android with the NDK's clang/llvm-ar, and stage the .so for Gradle packaging.
#
# Output:
#   target/<triple>/release/libaptxforge_enc.so
#   android/app/src/main/jniLibs/<abi>/libaptxforge_enc.so   (gitignored)
#
# Env:
#   ANDROID_NDK_HOME | ANDROID_NDK_ROOT   NDK root (explicit; wins over all)
#   ANDROID_HOME | ANDROID_SDK_ROOT       SDK root — used to locate the latest
#                                         ndk/<version> when the NDK vars are
#                                         unset. The gitignored
#                                         android/local.properties `sdk.dir` is
#                                         checked first, then the standard
#                                         macOS/Linux SDK locations.
#   ANDROID_ABI       arm64-v8a (default) | x86_64
#   ANDROID_ABI_API   API level suffix (default 26 = the module minSdk)
set -eu

REPO=$(cd "$(dirname "$0")/../.." && pwd)

# Print the highest-versioned ndk/<dir> under an SDK root (portable: major
# versions compared numerically, no sort -V dependency), or nothing.
latest_ndk() {
    [ -d "$1/ndk" ] || return 0
    best=""
    for d in "$1"/ndk/*/; do
        [ -d "$d" ] || continue
        d=${d%/}
        if [ -z "$best" ]; then
            best=$d
        else
            bm=${best##*/}; bm=${bm%%.*}
            dm=${d##*/};  dm=${dm%%.*}
            if [ "$dm" -gt "$bm" ] 2>/dev/null; then best=$d; fi
        fi
    done
    if [ -n "$best" ]; then echo "$best"; fi
    return 0
}

# Resolve the NDK root: explicit env vars first, then sdk.dir / SDK roots.
# No machine-specific default — error out with instructions if nothing found.
NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ]; then
    LP="$REPO/android/local.properties"
    if [ -f "$LP" ]; then
        SDK=$(sed -n 's/^sdk[.]dir[[:space:]]*=[[:space:]]*//p' "$LP" | tail -n1)
        if [ -n "$SDK" ]; then NDK=$(latest_ndk "$SDK"); fi
    fi
fi
if [ -z "$NDK" ]; then
    for SDK in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" \
               "$HOME/Library/Android/sdk" "$HOME/Android/Sdk"; do
        if [ -n "$SDK" ]; then
            NDK=$(latest_ndk "$SDK")
            if [ -n "$NDK" ]; then break; fi
        fi
    done
fi
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
    echo "error: Android NDK not found." >&2
    echo "  Set ANDROID_NDK_HOME (or ANDROID_NDK_ROOT) to your NDK root, or" >&2
    echo "  install the NDK and set ANDROID_HOME / android sdk.dir." >&2
    exit 1
fi
API="${ANDROID_ABI_API:-26}"
ABI="${ANDROID_ABI:-arm64-v8a}"

case "$ABI" in
    arm64-v8a) TRIPLE=aarch64-linux-android; UP=AARCH64_LINUX_ANDROID ;;
    x86_64)    TRIPLE=x86_64-linux-android;  UP=X86_64_LINUX_ANDROID ;;
    *) echo "unsupported ANDROID_ABI: $ABI" >&2; exit 1 ;;
esac

# Locate the NDK's prebuilt toolchain for this host.
case "$(uname -s)" in
    Darwin) HOST=darwin-x86_64 ;;  # Apple-silicon hosts use this same dir name
    Linux)  HOST=linux-x86_64 ;;
    *) echo "unsupported host: $(uname -s)" >&2; exit 1 ;;
esac
BIN="$NDK/toolchains/llvm/prebuilt/$HOST/bin"
if [ ! -x "$BIN/${TRIPLE}${API}-clang" ]; then
    # Fall back to scanning for any prebuilt that has the linker.
    for d in "$NDK"/toolchains/llvm/prebuilt/*/bin; do
        if [ -x "$d/${TRIPLE}${API}-clang" ]; then BIN="$d"; break; fi
    done
fi
if [ ! -x "$BIN/${TRIPLE}${API}-clang" ]; then
    echo "no ${TRIPLE}${API}-clang under $NDK" >&2
    exit 1
fi

eval "export CARGO_TARGET_${UP}_LINKER=\"\$BIN/${TRIPLE}${API}-clang\""
eval "export CARGO_TARGET_${UP}_AR=\"\$BIN/llvm-ar\""

cd "$REPO"
cargo build -p aptx-android-jni --target "$TRIPLE" --release "$@"
LIB="target/$TRIPLE/release/libaptxforge_enc.so"
mkdir -p "android/app/src/main/jniLibs/$ABI"
cp "$LIB" "android/app/src/main/jniLibs/$ABI/libaptxforge_enc.so"
echo "output: $LIB"
echo "staged: android/app/src/main/jniLibs/$ABI/libaptxforge_enc.so"
