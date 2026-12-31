# Display-list protocol v1 (CBDL1) — engine → Android shell

The contract between the Rust engine (layout) and the Kotlin
shell (paint). The engine lays a page out in **CSS pixels**
for the viewport width the shell reports and returns a flat,
paint-ordered op list. The shell (`PageView`) paints it on an
Android Canvas scaled by density (DPR), owns touch scrolling,
fling, link hit-testing and image fetch/decode/cache. No
WebView. Reader mode stays as the fallback: any failure here
(null, refusal, parse reject) shows the reader, never a blank
or half-painted page.

Shell reference implementation: `DisplayList.kt` (parser +
writer + fixture), `PageView.kt` (paint/touch), `PageImages.kt`
(image policy/cache). The fixture (menu → "Rendering demo
(fixture)") proves paint/scroll/tap with no engine.

## Request (shell → engine, JNI)

`NativeEngine.nativeDisplayList(ByteArray) -> ByteArray?`
(JNI symbol `Java_com_crabbyfiles_browser_NativeEngine_nativeDisplayList`).
Input is the existing CBJS1 envelope (page URL, security
headers, HTML, external scripts — same bytes as
`nativeReaderWithScripts`, scripts run first so DOM mutations
are laid out), followed by:

| field | type | meaning |
|---|---|---|
| viewportCssWidth | f32 BE | layout width in CSS px = view width px / density |
| devicePixelRatio | f32 BE | density (e.g. 2.625); for image-size hints |
| dark | u8 | 1 if the shell is in dark mode (default colors) |

Return `null` to refuse (no layout yet, unsupported page,
over caps) — the shell falls back to reader mode. An older
`.so` without the symbol is also handled (shell catches the
link error and falls back).

## Response (engine → shell): CBDL1

All integers big-endian, floats IEEE-754 f32. `lp` = u32
length + raw bytes; text is UTF-8. Colors are ARGB u32.

Header:

| field | type |
|---|---|
| magic `"CBDL1"` | 5 bytes |
| version | u32 = 1 |
| docWidthCss, docHeightCss | f32, f32 (height = full scroll height) |
| backgroundArgb | u32 |
| opCount | u32 |
| title | lp-text |
| finalUrl | lp-text |

Ops, in paint order (later = on top), each `u8 tag` + fields:

| tag | op | fields |
|---|---|---|
| 1 | Rect | f32 x, y, w, h, radiusCss; u32 fillArgb; u32 strokeArgb; f32 strokeWidthCss. Alpha 0 = skip that part. |
| 2 | Text | f32 x, baselineY, sizeCss; u32 colorArgb; u8 family (0 sans, 1 serif, 2 mono); u16 weight (100–900); u8 flags (bit0 italic, bit1 underline); i32 linkIndex (-1 = none, else index into LinkRegion ops in order); lp-text. One line per run; engine owns line breaking and positioning, shell paints with real platform fonts at `sizeCss × density`. |
| 3 | ImageUrl | f32 x, y, w, h; lp-text url (http/https only); lp-text alt. Shell fetches under its redirect/LAN/cleartext policy (below), decodes bounded, caches in memory; placeholder + alt until loaded. |
| 4 | ImageBytes | f32 x, y, w, h; lp-bytes image; lp-text alt. For `data:` images the engine already has. Shell decodes bounded inline. |
| 5 | LinkRegion | f32 x, y, w, h; lp-text href (absolute). Hit region only, never painted except the pressed flash. Later regions win hit-testing. Shell confirms before opening private/cleartext targets, same as reader links. |
| 6 | ClipPush | f32 x, y, w, h. Rectangular clip, nestable. |
| 7 | ClipPop | — |

## Coordinates, viewport, DPR

- Origin top-left of the document; y grows down; scroll is
  vertical only in v1. The engine must lay out to
  `viewportCssWidth` (docWidthCss should equal it); horizontal
  overflow is clipped by the shell.
- The shell paints `devicePx = cssPx × density` and reports
  `viewportCssWidth = widthPx / density`, so text is crisp at
  any DPR and layout matches paint exactly.
- Font scale (accessibility) is **not** applied to rendered
  text in v1, matching browser behavior; reader mode remains
  the large-text path. Known gap.
- There is no fixed/sticky layer in v1: `position: fixed`
  boxes are emitted as ordinary ops at their scroll-0
  viewport position (engine resolves them against a nominal
  viewport height of 1.9×width, since the request carries no
  height) and scroll with the document. A pinned layer
  requires a version bump with a new op.
- On viewport-width change (rotation) a live session
  re-lays-out via `nativeSessionRender`; one-shot pages
  keep the list they were laid out for until navigation.

## Image policy (shell-enforced, engine cannot widen it)

- Fetch reuses the page/script `fetchBytes`: http/https
  allowlist on the initial URL and every redirect hop,
  public→private redirect blocked, https→http downgrade
  blocked, byte cap, deadline.
- Private/LAN image targets only when the page itself is
  private/local. Cleartext http images on an https page are
  refused (mixed content) without fetching.
- Caps: 2 MiB per image, 64 fetched images per page, decode
  refuses >8192 px per side or >16 Mpx and samples toward the
  painted size. Memory LruCache only (~1/8 heap, ≤32 MiB);
  no disk cache, nothing persists.

## Caps and fail-closed parsing

The shell rejects the **whole** list (→ reader fallback) on:
truncation, trailing bytes, unknown tag, unbalanced clips
(depth > 32), non-finite/out-of-range coordinates
(|coord| > 1,000,000 CSS px, doc > 200,000 CSS px), text run
> 4096 chars, > 20,000 ops, > 2,000 links, inline image
> 2 MiB (8 MiB total), total list > 8 MiB, non-http(s) image
URL, empty href, bad family/weight. Nothing is clamped
silently. Engine workers: stay inside these caps or return
null; partial lists are never painted.

## Versioning

`version` must be 1. New op tags require a version bump:
v1 shells reject unknown tags by design. Additive fields go
in new ops, not appended to existing ones.

## Page session (CBSS1) — interactive rendered mode

The engine can keep a loaded page alive (DOM, JS globals,
listeners, timers) so taps and timers repaint. JNI entry
points on `NativeEngine`, all `ByteArray -> ByteArray?`
(null = refused/absent; absent symbols in an older `.so`
are caught shell-side and fall back session -> one-shot
`nativeDisplayList` -> reader). Integers big-endian,
`lp` = u32 length + UTF-8, ids u64:

| entry | input |
|---|---|
| `nativeSessionLoad` | CBJS1 envelope + f32 cssWidth + f32 dpr + u8 dark (same bytes as `nativeDisplayList`) |
| `nativeSessionRender` | u64 id + 9-byte viewport trailer |
| `nativeSessionClick` | u64 id + f32 x + f32 y (document CSS px) |
| `nativeSessionDispatch` | u64 id + lp event + lp pathCsv + lp key + u8 hasValue [+ lp value] |
| `nativeSessionSetInput` | u64 id + lp pathCsv (empty = focused) + lp value + u8 mode (0 none, 1 input, 2 input+change, 3 change) |
| `nativeSessionTick` | u64 id |
| `nativeSessionClose` | u64 id, returns `"ok"` |

Every non-close response is a CBSS1 frame:
`"CBSS1" | u32 header_len | header | CBDL1 tail`. The
header is sanitized `key\tvalue\n` lines: `session`,
`repaint` (0 = tail empty, shell keeps the previous
list), `title`, `url`, `next_timer_ms` (-1 = none;
otherwise tick in that many ms), `pending_timers`,
`listeners`, `default_prevented`, `scripts`
(`ran,failed,skipped`, load frame only), `hit_kind`,
`hit_path` (comma-joined child-index DOM path),
`hit_href` (set only for a link click that was not
`preventDefault`-ed — the shell navigates it through its
normal link policy), `hit_value`, `hit_checked`,
`hit_disabled`, `hit_tag`, `hit_id`, `focus_path`,
`focus_kind`, `focus_value`, and repeated `console` /
`error` lines from this interaction.

Session tails are CBDL1 **v1** lists: the engine emits
no tag-8 control regions. Interactivity is driven by
click-by-coordinates plus the hit/focus header fields
(tap -> click -> repaint tail; text focus -> keyboard
with `focus_value`, debounced set-input mode 1 while
typing, mode 2 on Enter, mode 3 on blur; timer loop
from `next_timer_ms`). The shell parser also accepts
v2 tag-8 `ControlRegion` ops, which only the local
fixture produces today. Known session gaps:
`focus_kind` does not distinguish password/email/tel/
number, no select option picker, no fixed/sticky layer
(see above), inline-element clicks target the nearest
laid-out block ancestor.
