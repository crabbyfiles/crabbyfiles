#!/bin/sh
# Build the Rust engine .so for each Android ABI into jniLibs/.
# Requires: rustup targets aarch64-linux-android + x86_64-linux-android,
# ANDROID_NDK_HOME pointing at an NDK (r26+).
set -eu
cd "$(dirname "$0")/../.."
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to your NDK path}"
TOOLCHAIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
API=26
build() {
    target="$1"; abi="$2"; clang_prefix="$3"
    CC="$TOOLCHAIN/${clang_prefix}${API}-clang" \
    CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_LINKER="$TOOLCHAIN/${clang_prefix}${API}-clang" \
        cargo build --release -p crabby-browser-jni --target "$target"
    mkdir -p "android/browser/src/main/jniLibs/$abi"
    cp "target/$target/release/libcrabby_browser_jni.so" \
        "android/browser/src/main/jniLibs/$abi/"
    "$TOOLCHAIN/llvm-strip" "android/browser/src/main/jniLibs/$abi/libcrabby_browser_jni.so"
}
build aarch64-linux-android arm64-v8a aarch64-linux-android
build x86_64-linux-android x86_64 x86_64-linux-android
echo "Rust engine built for arm64-v8a + x86_64"
