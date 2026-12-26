# Crabby Browser — Android

First Android app of the Crabby suite (Browser is the Android
priority). Kotlin shell, pure-Rust engine, no WebView.

- **Shell:** framework Activity + Material theme, Material You
  dynamic colors on Android 12+, regular black dark surfaces.
  No AndroidX, no third-party dependencies at all.
- **Engine:** `crates/crabby-browser-jni` runs the desktop
  browser's own HTML parser (`engine::parse_html`) over JNI and
  returns a reader extraction (title, text blocks, links).
- **Honest limit:** reader slice first. JavaScript and full CSS
  layout are not on Android yet; the app says so in its UI.
- **Features in this slice:** omnibox (URL or search), tabs,
  back/forward, bookmarks, history (on-device only), share,
  open http/https links and shared text from other apps,
  bounded fetch (2 MiB cap, redirect limit, total deadline,
  http/https allowlist, public-to-private redirect and
  https-to-http downgrade blocked, intent/shared-text
  confirmation for LAN/cleartext/search).
- **Privacy:** no telemetry, no account, no phone-home.
  Permissions: INTERNET only. History/bookmarks are excluded
  from Android backup.

## Build

```sh
rustup target add aarch64-linux-android x86_64-linux-android
export ANDROID_NDK_HOME=/path/to/ndk   # r26+
android/browser/build-rust.sh          # .so per ABI into jniLibs/
cd android && ./gradlew :browser:assembleDebug
```

Distribution: F-Droid (builds from source) + direct APK from
crabbyfiles.com. Play Store later (account/fee is a maintainer
decision). The release signing keystore is maintainer-held and
never lives in this repo; debug APKs use the standard debug key
and are labelled as such.
