# Android rendered mode: engine survey + CBDL1 slice

Worker-1 slice for real page rendering on Android Browser.
Base: PR #1553 head `bfe2670` (mobile JS 0.3.0). Shell
contract: CBDL1 in `android/browser/DISPLAY_LIST.md`
(shell worker's branch; request = CBJS1 envelope + f32
viewportCssWidth + f32 DPR + u8 dark, response = CBDL1 ops
Rect/Text/ImageUrl/ImageBytes/LinkRegion/ClipPush/ClipPop).

## Survey: what the desktop engine already had

The desktop engine (`crates/crabby-browser/src/engine.rs`,
~28k lines) is a full own-Rust browser core, not a reader
extractor. Reused as-is, no new code:

- HTML parser + DOM (`parse_html`, `Document`, `Element`),
  entities, `<base>`, meta CSP/referrer, title.
- CSS: `parse_css`, selectors (type/class/id/attribute/
  descendant/child/sibling/pseudo incl. `:link`), cascade
  with specificity + `!important` + layers, inheritance,
  custom properties, `@media` (width, prefers-color-scheme,
  resolution), `@import`, colors (hex/rgb/hsl/hwb/named),
  backgrounds, borders/radius, fonts, display
  block/inline/inline-block/flex/grid/table, float/clear,
  position static/relative/absolute/fixed/sticky,
  overflow clipping/scroll boxes, transforms/animations
  (sampled only with the animation clock; static layout
  uses base values).
- Layout: `layout_document(doc, viewport_width, zoom,
  measure)` returns a z-sorted paint list (`Paint::Fill /
  Border / Text / Image / Control`, each with optional
  ancestor clip), link hit regions (`Layout::links` with
  resolved absolute URLs), document height/width, body
  background, anchors, element rects. Text wrapping, line
  breaking, headings/lists/tables, `text-align`, margins/
  padding/width all live here.
- External stylesheets: `Document::load_external_stylesheets`
  fetches `<link rel=stylesheet>` + `@import` through the
  engine's own subresource fetch (own TLS; CSP style-src,
  SRI, nosniff, mixed-content and private-host guards;
  16 sheets, 512 KiB each, import depth 4), preserving
  document order with inline `<style>`.
- Mobile JS: `run_document_scripts_mobile` (already on
  Android) mutates the DOM before extraction; rendered
  mode runs it before layout, then
  `refresh_inline_stylesheets` picks up script-inserted
  `<style>` while preserving fetched external sheets.

The one engine gap: `Paint::Image` carried decoded pixels
or nothing, never the URL — a shell that fetches/decodes
images itself (Android) had nothing to fetch. Fixed by
adding `url: Option<String>` to `Paint::Image` and
`AtomicKind::Image`, filled from the existing
`image_url_for` (srcset winner or src, resolved, `data:`
verbatim). One constructor site; desktop paint unchanged.

## What this slice adds

`src/display_list.rs` (~conversion + pipeline, zero deps):

1. `display_list_envelope`: splits the 9-byte trailer,
   validates viewport (120–4000 CSS px, DPR 0.5–8, dark
   0/1; anything else refuses → reader fallback), parses
   the CBJS1 envelope with the existing bounds-checked
   parser.
2. Pipeline: parse → response security headers → external
   CSS fetch (8 s total deadline; http/https pages only)
   → bounded mobile JS → refresh inline sheets → media
   env (width, nominal height = 1.9×width, dark, DPR as
   resolution) → `layout_document_viewport` (same nominal
   height) at zoom 1 → CBDL1.
3. Conversion: Fill→Rect, Border→stroked Rect,
   Text→Text (family sans/serif/mono from authored stack,
   weight 400/700, italic/underline flags, linkIndex into
   deduped LinkRegion ops), Image→ImageUrl (http/https)
   or ImageBytes (`data:image`, base64/percent decoded,
   2 MiB each / 8 MiB total) or placeholder Rect+alt,
   Control→bordered box + label/value text (checkbox/
   radio/progress/meter/select shapes included), ancestor
   clips→ClipPush/Pop (depth 1, balanced), body
   background (authored, else white / #121212 dark).
4. Caps enforced by truncation inside the shell parser's
   limits: ≤20,000 ops (paint budget reserves room for
   link regions), ≤2,000 links, ≤200,000 CSS px height
   (later ops dropped), text runs split at 4,000 chars,
   title/alt/href byte-truncated to shell caps, non-finite
   coords skipped, ≤8 MiB total. No paint at all → `None`
   (reader fallback), never a blank page.
5. JNI `Java_com_crabbyfiles_browser_NativeEngine_nativeDisplayList`
   with the same catch_unwind panic boundary as every
   other entry point.

Font metrics: layout measures with `measure_text`, Roboto's
per-character advances (rounded to 0.01em) plus a 1.5%
safety factor, bold +2%, combining marks zero, CJK/emoji
1em — matching the shell's `Typeface.SANS_SERIF` paint.
The measure callback carries no family, so the engine
special-cases what it knows from style: monospace measures
at its exact 0.6em advance, serif-category stacks scale
1.03×. Runs can still paint a percent or two off their
laid-out width (serif/custom faces, kerning, ligatures);
the safety factor biases wrapping early instead of
overlapping the next run. Text-run coalescing in the
converter only joins words across a plausible single-space
gap (≤0.55em) and never inserts a space before closing
punctuation, so wide gaps (cell padding, flex gaps,
justification) keep each word at its exact layout x.

Layout fidelity notes: tables use auto layout (column
min/max-content, `<col>`/cell width hints, colspan/rowspan
grid placement, cellpadding/cellspacing, presentational
table width, `<center>` centering) instead of equal
columns; flex/grid items are forced to their allocation
and flex shrink floors at min-content, with `display:none`
subtrees excluded from intrinsic sizing; images resolve
percentage CSS/attribute widths against the containing
block and keep aspect from the attribute pair (16:9
default ratio) before the shell decodes; words wider than
the line break at character boundaries (preferring URL
punctuation) instead of painting over neighbours; layout
uses the same nominal viewport height (1.9×width) as the
media env, so `vh` and fixed-bottom offsets agree.

## Honest gaps

- External CSS is fetched by Rust, not the shell. The
  engine fetch enforces CSP/mixed-content/private-host
  rules, but it is a second network policy next to the
  shell's redirect/LAN/cleartext policy for page/scripts/
  images. Follow-up: shell stylesheet plan (like the
  script plan) so all fetching is shell-owned; until then
  this is what makes external-CSS pages (Wikipedia, HN)
  render recognizably at all.
- Images: no intrinsic size until the shell decodes, so
  images without CSS/attribute dimensions lay out in a
  240×135 box and may reflow-wrong (painted into the box);
  CSS/attribute-sized images keep their attribute aspect
  ratio. No background-image ops (engine paints
  backgrounds as fills only), no SVG rasterization in the
  shell path beyond what Android decodes.
- Form controls are painted, not interactive, in rendered
  mode v1. No text input, no submit.
- `position: fixed` paints at its scroll-0 viewport
  position (resolved against the nominal 1.9×width height)
  and scrolls with the document — CBDL1 has no fixed
  layer; sticky likewise static. A fixed layer needs a
  protocol version bump.
- No 980px legacy viewport scaling or text autosizing:
  non-responsive desktop pages reflow at device width and
  may clip horizontally (shell clips overflow).
- Viewport height is nominal (1.9×width): `vh` units and
  fixed-bottom placement are approximate until the
  protocol carries height.
- Webfonts are not loaded on Android (fallback stacks);
  CSS animations/transitions paint at base values.
- Rotation re-layout: shell must re-call with the new
  width (protocol note); engine side is stateless per call.
- Proof level: unit fixtures (example/HN/Wikipedia-like,
  CSS subset, JS mutation, dark/media, caps/hostile) +
  Android `.so` build with exported symbol. No device
  proof yet — Razr rendering is the integrator's gate.
