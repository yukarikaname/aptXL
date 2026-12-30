#!/bin/sh
# The on-device self-test for the encoder .so — build, push, run
# through app_process on the connected device, verify the packet.
#
# Prereqs: the device connected (adb), ANDROID_HOME, JAVA_HOME, the
# encoder built + staged (android/scripts/build-encoder.sh).
#
# Expected: SELFTEST_PASS (the vendor capture packet for the planted
# ramp, byte-exact, through the real JNI surface on the real device).
set -eu

REPO=$(cd "$(dirname "$0")/../.." && pwd)
ADB="${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb"
[ -x "$ADB" ] || ADB=adb

SERIAL=${ANDROID_SERIAL:-}
if [ -z "$SERIAL" ]; then
    # the wireless-pairing case registers two transports for one
    # device — pick the first "device" line's serial
    SERIAL=$("$ADB" devices | awk 'NR>1 && $2=="device" {print $1; exit}')
fi
[ -n "$SERIAL" ] || { echo "no device — ANDROID_SERIAL unset and adb devices empty" >&2; exit 1; }
ADB="$ADB -s $SERIAL"

SO="$REPO/android/app/src/main/jniLibs/arm64-v8a/libaptxforge_enc.so"
[ -f "$SO" ] || { echo "missing $SO — run build-encoder.sh first" >&2; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# 1. Compile the self-test (pure Java — no android.jar needed).
# Use JAVA_HOME's javac (NOT the PATH javac — a JDK 27 on PATH emits
# class-file major version 71, which the build-tools d8 rejects);
# --release 11 keeps the bytecode at major version 55 for every d8.
JAVAC="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
"$JAVAC" --release 11 -d "$WORK/classes" "$REPO/android/selftest/io/github/yukarikaname/aptxforge/EncoderBridge.java"

# 2. Dex it (d8 from the build-tools).
BT=$(ls -d "${ANDROID_HOME:-$HOME/Library/Android/sdk}"/build-tools/* 2>/dev/null | tail -1)
[ -n "$BT" ] || { echo "no build-tools under ANDROID_HOME" >&2; exit 1; }
"$BT/d8" --release --output "$WORK" "$WORK/classes/io/github/yukarikaname/aptxforge/EncoderBridge.class"
# d8 names the output classes.dex
[ -f "$WORK/classes.dex" ] || { echo "d8 produced no classes.dex" >&2; exit 1; }

# 3. Push + run through app_process.
$ADB push "$WORK/classes.dex" /data/local/tmp/adx-selftest.dex >/dev/null
$ADB push "$SO" /data/local/tmp/libaptxforge_enc.so >/dev/null
OUT=$($ADB shell "CLASSPATH=/data/local/tmp/adx-selftest.dex app_process /system/bin io.github.yukarikaname.aptxforge.EncoderBridge" 2>&1)
echo "$OUT"

echo "$OUT" | grep -q "SELFTEST_PASS" || { echo "SELFTEST FAILED" >&2; exit 1; }
echo "device self-test: PASS"