# Crabby Browser — Android

First Android app of the Crabby suite (Browser is the Android
priority). Kotlin shell, own pure-Rust engine by default, no WebView.
Servo (MPL-2.0, some C dependencies) is fallback only for
JS-heavy sites (AUTO) or explicit menu toggle — scoped
Browser exception, not pure Rust while Servo ships. Suite
claim stays scoped: 19 apps pure Rust on own UI engine;
Browser embeds Servo fallback for real-web compatibility
while own engine matures. No telemetry.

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
- **Interactivity (live page session, 0.5.0):** the shell
  tries a live engine session first and falls back to
  one-shot rendering, then reader, when the symbols are
  absent (`UnsatisfiedLinkError` caught) or refuse — never
  a crash. All JNI calls are `ByteArray -> ByteArray?` on
  `NativeEngine` (null = refused/absent), integers
  big-endian, `lp` = u32 length + UTF-8: `nativeSessionLoad`
  (same CBJS1 envelope + f32 cssWidth + f32 DPR + u8 dark
  as `nativeDisplayList`), `nativeSessionRender` (u64 id +
  viewport trailer), `nativeSessionClick` (u64 id + f32 x +
  f32 y, document CSS px — the engine hit-tests),
  `nativeSessionDispatch` (u64 + lp event + lp pathCsv +
  lp key + u8 hasValue [+ lp value]), `nativeSessionSetInput`
  (u64 + lp pathCsv, empty = focused, + lp value + u8 mode
  0 none / 1 input / 2 input+change / 3 change),
  `nativeSessionTick` (u64), `nativeSessionClose` (u64 ->
  "ok"). Every non-close response is a CBSS1 frame:
  `"CBSS1" | u32 header_len | header | CBDL1 tail`, header =
  sanitized `key\tvalue\n` lines (session, repaint —
  0 = tail empty, keep previous list — title, url,
  next_timer_ms, pending_timers, listeners,
  default_prevented, scripts on load, hit_kind/hit_path/
  hit_href/hit_value/hit_checked/hit_disabled/hit_tag/
  hit_id, focus_path/focus_kind/focus_value, repeated
  console/error). The engine emits CBDL1 v1 lists (no
  tag-8 control regions): taps dispatch click by
  coordinates and repaint when `repaint=1`; a link click
  that was not `preventDefault`-ed returns `hit_href` and
  the shell navigates it through its normal link policy
  (LAN/cleartext confirmation included); text focus opens
  the keyboard with `focus_value`, typing syncs via
  debounced (200 ms) set-input mode 1 and the repaint
  paints the value, Enter sends keydown + set-input
  mode 2, blur/tap-away sends mode 3; checkbox/radio/
  button/select taps are engine click dispatch + repaint;
  the timer loop ticks at `next_timer_ms` while visible.
  Session calls run on one background thread in order;
  repaints keep scroll position. Known gaps: `focus_kind`
  does not distinguish password/email/tel/number (plain
  text keyboard), no select option picker in session mode
  (tap dispatches click only), no local typed-echo overlay
  (echo is the debounced repaint), caret is end-of-text.
- **Fixture interactivity:** display-list **v2** adds op
  tag 8, `ControlRegion` (hit geometry + state for form
  controls), used by the local rendering-demo fixture:
  text focus with typed echo (password masked), pressed
  flash, checkbox/radio toggles with radio-group
  exclusivity, select picker, state in `FormState`
  nodeId-keyed overrides reconciled on repaint. The
  parser stays tolerant of v2; engine lists are v1.
- **Honest limits:** scripts get no JS-initiated network
  (`fetch`/dynamic `import()` reject), no storage, cookies,
  service worker, dialogs, history or navigation; module
  scripts are skipped and counted. Sites that need modules
  or fetch-driven rendering will still show partial/no
  readable text.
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
