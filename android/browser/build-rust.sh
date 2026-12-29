#!/bin/sh
# Build the Rust engine .so for each Android ABI into jniLibs/.
# Requires: rustup targets aarch64-linux-android + x86_64-linux-android,
# ANDROID_NDK_HOME pointing at an NDK (r26+).
set -eu
cd "$(dirname "$0")/../.."
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to your NDK path}"
# NDK prebuilt host dir varies by OS/arch; detect instead of assuming.
case "$(uname -s)" in
    Linux)  HOST_OS=linux ;;
    Darwin) HOST_OS=darwin ;;
    *) echo "unsupported host OS: $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
    x86_64|amd64)   HOST_ARCH=x86_64 ;;
    arm64|aarch64)  HOST_ARCH=arm64 ;;
    *) echo "unsupported host arch: $(uname -m)" >&2; exit 1 ;;
esac
TOOLCHAIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/${HOST_OS}-${HOST_ARCH}/bin"
if [ ! -d "$TOOLCHAIN" ]; then
    echo "NDK toolchain not found: $TOOLCHAIN" >&2
    exit 1
fi
API=26
build() {
    target="$1"; abi="$2"; clang_prefix="$3"; linker_var="$4"
    # env(1) sets the computed CARGO_TARGET_*_LINKER name; a bare
    # VAR=$(...) prefix assignment with a computed name is invalid sh.
    # --profile android-jni: panic=unwind so the JNI catch_unwind
    # boundary works (workspace release is panic=abort, which
    # turned any parser panic into an app-process abort).
    # max-page-size=16384: 16 KB page-size Android 15+ devices
    # refuse/crash 4 KB-aligned native libraries.
    env "CC=$TOOLCHAIN/${clang_prefix}${API}-clang" \
        "$linker_var=$TOOLCHAIN/${clang_prefix}${API}-clang" \
        RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
        cargo build --profile android-jni -p crabby-browser-jni --target "$target"
    mkdir -p "android/browser/src/main/jniLibs/$abi"
    cp "target/$target/android-jni/libcrabby_browser_jni.so" \
        "android/browser/src/main/jniLibs/$abi/"
    # Strip is size-only; a trimmed NDK without llvm-objcopy must
    # not fail the build after a successful compile.
    "$TOOLCHAIN/llvm-strip" "android/browser/src/main/jniLibs/$abi/libcrabby_browser_jni.so" \
        || echo "warning: llvm-strip failed for $abi (unstripped .so kept)" >&2
}
build aarch64-linux-android arm64-v8a aarch64-linux-android \
    CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER
build x86_64-linux-android x86_64 x86_64-linux-android \
    CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER
echo "Rust engine built for arm64-v8a + x86_64"
