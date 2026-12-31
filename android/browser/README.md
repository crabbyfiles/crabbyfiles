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
  fallback and a menu toggle. Menu → "Rendering demo
  (fixture)" proves paint/scroll/tap/controls without the
  engine.
- **Interactivity (shell side):** display-list **v2** adds
  op tag 8, `ControlRegion` — hit geometry + state for form
  controls (`u32 nodeId`, `u8 kind` button/text/password/
  email/tel/number/search/url/textarea/checkbox/radio/select,
  `u8 flags` disabled/checked, lp-text value/label/name,
  `u16` option count + lp-text options for select; caps:
  2,000 controls, 4,096-char value/label, 128 options of
  512 chars; duplicate nodeIds and tag 8 in a v1 list are
  rejected whole). Later regions win hit-testing across
  links and controls. Tapping a text field focuses it (focus
  ring, blinking caret, keyboard via a hidden 1dp editor,
  typed echo painted over the field, password masked);
  buttons show a pressed flash and dispatch click;
  checkbox/radio toggle locally with radio-group exclusivity;
  select opens an option picker. Pending state lives in
  `FormState` as nodeId-keyed overrides, reconciled against
  every repaint (engine paint is authoritative).
- **Page session (assumed native interface):** the shell
  tries a live engine session first and falls back to
  one-shot rendering, then reader, when the symbols are
  absent or refuse — never a crash. All JNI calls are
  `ByteArray -> ByteArray?` on `NativeEngine` (null =
  refused/absent/nothing-due): `nativeSessionOpen` (same
  CBJS1 envelope + f32 viewport + f32 DPR + u8 dark as
  `nativeDisplayList`), `nativeSessionClick` (u64 sessionId,
  u32 nodeId, f32 cssX, f32 cssY), `nativeSessionSetValue`
  (u64, u32, lp-text value, u8 checked 0/1/255=n/a;
  debounced 300 ms while typing, flushed before click/
  Enter/blur), `nativeSessionTick` (u64, i64 elapsedMs;
  null = nothing due), `nativeSessionResize` (u64, f32
  viewport, f32 DPR, u8 dark), `nativeSessionClose` (u64).
  Every response is `CBSS1`: magic, u32 version=1, u64
  sessionId, i64 nextTimerDelayMs (-1 = no timers), lp-bytes
  display list (empty = no repaint), lp-text navigateUrl
  (empty = stay; otherwise the shell navigates through its
  normal link policy, LAN/cleartext confirmation included).
  Session calls run on one background thread in order;
  repaints keep scroll position; the timer loop asks for
  due timers only while the page is visible. Without a
  session, controls still focus/type/toggle/pick locally and
  button taps say so once instead of pretending to run
  script. `DISPLAY_LIST.md` still needs the v2/session
  sections when this integrates.
- **Honest limits:** scripts get no JS-initiated network
  (`fetch`/dynamic `import()` reject), no storage, cookies,
  service worker, dialogs, history or navigation; module
  scripts are skipped and counted. Sites that need modules
  or fetch-driven rendering will still show partial/no
  readable text. Caret is end-of-text only (no tap-to-place
  or selection in page fields yet); textarea echo is
  single-line painted.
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
