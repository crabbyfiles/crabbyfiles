#!/bin/sh
# Manual debug APK assembly (no Gradle wrapper in repo):
# aapt2 + kotlinc + d8 + zipalign + apksigner.
# Native .so files come from android/browser/build-rust.sh
# into src/main/jniLibs/.
#
# Usage:
#   ANDROID_SDK=$HOME/workspace/android-sdk \
#   DEBUG_KEYSTORE=/path/debug.keystore \
#   android/browser/build-debug-apk.sh [output.apk]
# Defaults: ANDROID_SDK=$HOME/workspace/android-sdk,
# keystore $HOME/workspace/android-browser-apk/debug.keystore,
# output ./crabby-browser-debug.apk
#
# kotlin-stdlib MUST be dexed in: kotlinc does not bundle it,
# and an APK without it crashes at startup with
# NoClassDefFoundError: kotlin/jvm/internal/Intrinsics.
# This script passes kotlin-stdlib.jar to d8 and then
# verifies the class is present in the dex, failing loudly.
set -eu
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$REPO/android/browser/src/main"
SDK="${ANDROID_SDK:-$HOME/workspace/android-sdk}"
BT="$SDK/build-tools/34.0.0"
AJ="$SDK/platforms/android-34/android.jar"
KOTLINC="$SDK/kotlinc/bin/kotlinc"
STDLIB="$SDK/kotlinc/lib/kotlin-stdlib.jar"
KEYSTORE="${DEBUG_KEYSTORE:-$HOME/workspace/android-browser-apk/debug.keystore}"
OUT="${1:-$REPO/crabby-browser-debug.apk}"
export JAVA_HOME="${JAVA_HOME:-$SDK/jdk17}"
export PATH="$JAVA_HOME/bin:$PATH"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/classes" "$WORK/dex" "$WORK/compiled" \
    "$WORK/lib/arm64-v8a" "$WORK/lib/x86_64"

for f in "$AJ" "$STDLIB" "$KEYSTORE" \
    "$SRC/jniLibs/arm64-v8a/libcrabby_browser_jni.so" \
    "$SRC/jniLibs/x86_64/libcrabby_browser_jni.so"; do
    [ -f "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

# Manifest: repo manifest + package/version/sdk injected for
# aapt2 (Gradle normally supplies these from build.gradle.kts:
# versionCode 8, versionName 0.5.0, minSdk 26, targetSdk 34).
python3 - "$SRC/AndroidManifest.xml" "$WORK/AndroidManifest.xml" <<'PY'
import sys
src = open(sys.argv[1]).read()
src = src.replace(
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android">',
    '<manifest package="com.crabbyfiles.browser" '
    'android:versionCode="8" android:versionName="0.5.0" '
    'xmlns:android="http://schemas.android.com/apk/res/android">\n'
    '    <uses-sdk android:minSdkVersion="26" '
    'android:targetSdkVersion="34" />',
    1,
)
open(sys.argv[2], "w").write(src)
PY

"$BT/aapt2" compile --dir "$SRC/res" -o "$WORK/compiled/res.zip"
"$BT/aapt2" link -o "$WORK/base.apk" -I "$AJ" \
    --manifest "$WORK/AndroidManifest.xml" "$WORK/compiled/res.zip"
# Servo fallback (scoped Browser exception): own engine is
# default. SERVO_AAR=/path/servo-aarch64-android.aar bundles
# official Servo (MPL-2.0) as fallback; without it a compile
# stub is dexed and fallback reports unavailable (own-only).
SERVO_AAR="${SERVO_AAR:-$HOME/workspace/servo-browser-prototype/downloads/servo-aarch64-android.aar}"
SERVO_CP=""; SERVO_DEX=""
if [ -f "$SERVO_AAR" ]; then
    mkdir -p "$WORK/servo-aar"
    (cd "$WORK/servo-aar" && unzip -oq "$SERVO_AAR")
    SERVO_CP=":$WORK/servo-aar/classes.jar"
    SERVO_DEX="$WORK/servo-aar/classes.jar"
    echo "SERVO_FALLBACK_BUNDLED $SERVO_AAR"
else
    echo "SERVO_FALLBACK_STUB own-engine-only build"
fi
mkdir -p "$WORK/javaclasses"
if [ -n "$SERVO_DEX" ]; then
    "$JAVA_HOME/bin/javac" -encoding UTF-8 -source 17 -target 17 \
        -classpath "$AJ$SERVO_CP" -d "$WORK/javaclasses" \
        $(find "$SRC/java" -name '*.java' | sort)
else
    "$JAVA_HOME/bin/javac" -encoding UTF-8 -source 17 -target 17 \
        -classpath "$AJ" -d "$WORK/javaclasses" \
        $(find "$SRC/java" -name '*.java' | sort) \
        $(find "$REPO/android/browser/servo-stub" -name '*.java' | sort)
fi
(cd "$WORK/javaclasses" && "$JAVA_HOME/bin/jar" cf "$WORK/java.jar" .)
# shellcheck disable=SC2046
"$KOTLINC" -classpath "$AJ:$WORK/java.jar" -d "$WORK/classes.jar" \
    $(find "$SRC/java" -name '*.kt' | sort)
# kotlin-stdlib.jar is an input, not just a classpath entry:
# d8 must dex it or the app crashes on launch (Intrinsics).
# shellcheck disable=SC2086
"$BT/d8" --lib "$AJ" --min-api 26 --output "$WORK/dex" \
    "$WORK/classes.jar" "$WORK/java.jar" "$STDLIB" $SERVO_DEX
# Guard: prove kotlin-stdlib landed in the dex.
if ! "$BT/dexdump" "$WORK/dex/classes.dex" 2>/dev/null \
    | grep -q 'Lkotlin/jvm/internal/Intrinsics;'; then
    # Multi-dex: check every dex file.
    found=0
    for dex in "$WORK/dex"/*.dex; do
        if "$BT/dexdump" "$dex" 2>/dev/null \
            | grep -q 'Lkotlin/jvm/internal/Intrinsics;'; then
            found=1
        fi
    done
    [ "$found" = 1 ] || {
        echo "FATAL: kotlin/jvm/internal/Intrinsics not in dex" >&2
        exit 1
    }
fi
echo "KOTLIN_STDLIB_IN_DEX_OK"
cp "$WORK/base.apk" "$WORK/unsigned.apk"
cd "$WORK/dex" && zip -q "$WORK/unsigned.apk" ./*.dex
cp "$SRC/jniLibs/arm64-v8a/libcrabby_browser_jni.so" "$WORK/lib/arm64-v8a/"
cp "$SRC/jniLibs/x86_64/libcrabby_browser_jni.so" "$WORK/lib/x86_64/"
cd "$WORK" && zip -q -0 "$WORK/unsigned.apk" \
    lib/arm64-v8a/libcrabby_browser_jni.so \
    lib/x86_64/libcrabby_browser_jni.so
if [ -n "$SERVO_DEX" ]; then
    cp "$WORK/servo-aar/jni/arm64-v8a/"*.so "$WORK/lib/arm64-v8a/"
    cd "$WORK" && zip -q -0 "$WORK/unsigned.apk" \
        lib/arm64-v8a/libservoshell.so \
        lib/arm64-v8a/libc++_shared.so
fi
"$BT/zipalign" -f -p 16 "$WORK/unsigned.apk" "$WORK/aligned.apk"
"$BT/apksigner" sign --ks "$KEYSTORE" \
    --ks-pass pass:android --key-pass pass:android \
    --out "$OUT" "$WORK/aligned.apk"
"$BT/apksigner" verify "$OUT" && echo SIGN_OK
"$BT/zipalign" -c -p 16 "$OUT" && echo ALIGN_OK
ls -lh "$OUT"
sha256sum "$OUT"
unzip -l "$OUT"
