# Crabby Browser — modern-site matrix

Honest live-site results from the own Rust engine (default build,
own JS subset; Boa feature off). Method: release binary,
`--render out.png --page live --width 1600 --height 1000 <url>`
(real fetch + parse + script run + layout + paint, screenshot
inspected), plus `--once <url>` for load status. No synthetic
passes: a page counts as working only if its real content is
readable in the screenshot.

## 2026-12-29 (main 4e352affb)

| Site | TLS/fetch | Content | Layout | Scripts (own JS subset) | Verdict |
|---|---|---|---|---|---|
| example.com | OK | Paragraph readable; page has no heading | Centered text at top; `padding:25vh` not honored | 0 ran, 1 failed (`/s.js`: TypeError undefined is not a function) | Works for reading |
| en.wikipedia.org/wiki/Web_browser | OK | Article present below chrome | Broken: sidebar/nav expanded full-width above article, logo images are placeholders, orange buttons | 0 ran, 5 skipped (non-JS/over cap) | Readable after scrolling; not faithful |
| news.ycombinator.com | OK | All 30 stories + points/comments readable | Table layout collapsed to inline flow; orange header background missing | 1 ran | Readable; not faithful |
| github.com/crabbyfiles/crabbyfiles | OK but slow: 110 s render (serial subresource fetches), earlier runs exceeded 180 s | Repo content present below global nav | Broken: global nav/menus expanded, images load, repo UI far below fold | 0 ran, 6 failed (TypeError), 7 skipped | Barely usable; speed + layout are the blockers |
| youtube.com (JS-heavy) | OK | Skeleton placeholders only, no titles/thumbnails | Skeleton grid renders | 31 ran, 10 failed (TypeError undefined is not a function), 2 skipped | Does not work: no content, no video (no MSE/codecs) |

## What this means

- Static/document sites (example, HN, Wikipedia text) load over
  real TLS and are readable. That part is real.
- Modern app sites (GitHub, YouTube) do not work yet: layout
  (flex/grid/positioning subset, collapsed/hidden menus not
  honored), JS APIs (first failure is consistently
  `TypeError: undefined is not a function`), and media
  (MSE/H.264/VP9/AV1, EME unavailable) are the gaps.
- Subresource loading was serial with no total budget, so a
  modern page could stall first paint for minutes. A 25 s
  total subresource budget now applies per navigation
  (`CRABBY_BROWSER_SUBRESOURCE_BUDGET_MS`, 0 = unlimited);
  past it, remaining CSS/fonts/scripts/images (including
  module imports, JS fetch, workers and dynamic scripts)
  fail by name, and in-flight fetches are capped by the
  remaining budget: socket timeouts refresh to the time
  left before every read/write (plain, TLS handshake and
  records, proxy CONNECT), so a drip-then-stall peer
  blocks only until the deadline, not for the timeout
  captured at connect. Two honest limits: DNS resolution
  is gated before it starts but the resolver call itself
  cannot be capped, so a slow resolver can overshoot;
  and this is a load-phase budget -- post-load runtime
  work (timers, event handlers) runs after the guard
  drops, so later JS fetches are ungated. The deadline
  starts after the main document fetch+parse, so
  navigation time before that is uncounted. Honest limit: a GitHub re-render with the budget
  still exceeded 120 s — script/layout CPU on the huge DOM,
  not only fetches, is a remaining blocker.

## Android

Android is a reader slice (Kotlin shell + Rust JNI reader
extraction, no JS/CSS layout yet), gated in PR #1553. On-device
report 2026-12-26 was "sites do not open" / app keeps stopping.
Root causes found 2026-12-29 and fixed on that branch:
workspace release `panic=abort` defeated the JNI
`catch_unwind` boundary (any parser panic aborted the app
process), reader extraction ran on the UI thread, native-load
failures were only caught as `UnsatisfiedLinkError`, the
shipped `.so` was stale relative to the Kotlin shell, and it
was 4 KB-aligned (16 KB page-size devices). Device retest is
still owed; headless APK proof is not a device pass.
