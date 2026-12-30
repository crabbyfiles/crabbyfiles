# Crabby Browser — Android

First Android app of the Crabby suite (Browser is the Android
priority). Kotlin shell, pure-Rust engine, no WebView.

- **Shell:** framework Activity + Material theme, Material You
  dynamic colors on Android 12+, regular black dark surfaces.
  No AndroidX, no third-party dependencies at all.
- **Engine:** `crates/crabby-browser-jni` runs the desktop
  browser's own HTML parser (`engine::parse_html`) and bounded
  mobile JavaScript slice (`js::run_document_scripts_mobile`)
  over JNI and returns a reader extraction (title, text blocks,
  links, script report) from the DOM after scripts run.
- **JavaScript slice (0.3.0):** inline classic scripts plus
  external classic scripts the shell fetches under its own
  redirect/LAN/cleartext policy, in document order, shared
  globals, DOMContentLoaded/load + bounded timer/microtask
  drain, console capture shown in the reader. Caps: 24
  scripts, 256 KiB per script, 1 MiB total, 1M interpreter
  steps per script, 1.5 s script deadline, shared 30 s load
  deadline.
  CSP (meta + header) and SRI are enforced; one script
  failing never stops later scripts.
- **Rendering surface:** `PageView` paints an engine display
  list (CBDL1, see `DISPLAY_LIST.md`) on Canvas — rects,
  real-font text runs, inline/URL images, link hit regions,
  touch scroll + fling, viewport-width/DPR handling, image
  fetch/decode/cache under the same redirect/LAN/cleartext
  policy (mixed-content images refused). Reader mode is the
  fallback and a menu toggle. Engine layout is not wired yet,
  so real pages use reader mode; menu → "Rendering demo
  (fixture)" proves paint/scroll/tap without the engine.
- **Honest limits:** scripts get no JS-initiated network
  (`fetch`/dynamic `import()` reject), no storage, cookies,
  service worker, dialogs, history or navigation; module
  scripts are skipped and counted. Full CSS layout is not on Android yet (rendering
  surface + protocol are; engine layout is the next slice); the app says so in its UI.
  Sites that need modules, fetch-driven rendering, or layout
  will still show partial/no readable text.
- **Features in this slice:** omnibox (URL or search), tabs,
  back/forward, bookmarks, history (on-device only), share,
  open http/https links and shared text from other apps,
  bounded fetch (2 MiB page cap, redirect limit, total
  deadline shared with script fetches, http/https allowlist,
  public-to-private redirect and https-to-http downgrade
  blocked, private script targets only for private pages,
  intent/shared-text confirmation for LAN/cleartext/search).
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

Manual (non-Gradle) packaging must dex `kotlin-stdlib.jar`
alongside the app classes and verify the resulting dex contains
`kotlin/jvm/internal/Intrinsics` before signing: a 0.3.0 APK
packaged without it crashed on every launch
(`NoClassDefFoundError`, Razr 2026-12-30).

Distribution: F-Droid (builds from source) + direct APK from
crabbyfiles.com. Play Store later (account/fee is a maintainer
decision). The release signing keystore is maintainer-held and
never lives in this repo; debug APKs use the standard debug key
and are labelled as such.
