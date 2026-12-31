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
- On viewport-width change (rotation) the shell currently
  repaints the existing list (fixture re-lays-out itself);
  engine re-layout on rotation is owed with the layout slice.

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
