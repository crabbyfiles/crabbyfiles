# OCR Feasibility

Status: research only, 2026-12-14. No OCR code exists yet; this document
decides how (and whether) to build it under CrabbyFiles' constraints:
pure Rust on our own UI engine with audited pure-Rust crypto
(ADR 0002) — no C, no frameworks, no bundled native libraries,
and no new third-party crates without that ADR's justification,
allowlist, and audit bar; identical look and
behavior on Windows, Linux, and macOS, low resource use.

## Why OCR at all

One user-facing feature: **content search over images**. Today
`content:` search tokenizes text/code/markdown files into the persistent
index (`crates/core/src/index.rs`). Screenshots, scanned receipts,
photos of whiteboards, and image-only PDFs are invisible to it. OCR
would feed recognized text into that same content index, so
`content:invoice` finds the scanned invoice. Secondary uses: text
selection/copy from image previews and Quick Look.

OCR is a search-quality feature, not a core explorer feature. Nothing
else on the roadmap depends on it, and it must never slow down folder
browsing or indexing of ordinary files.

## What we already have

More of the pipeline exists than expected:

- **Image decoding**: own PNG/JPEG/GIF/WebP/BMP/PPM decoders
  (`crates/render/src/image.rs`, `jpeg.rs`, `gif.rs`, `webp.rs`)
  producing RGBA `Image`s.
- **PDF rendering**: own renderer (`crates/render/src/pdf.rs`), so
  scanned PDF pages can be rasterized and OCR'd page by page.
- **Text engine**: own font parsing/shaping/rasterization
  (`crates/text/`) — relevant for generating synthetic training data
  and template glyphs (below).
- **Index integration point**: content documents already store token
  positions, excerpts, and snippets; OCR output is just another content
  document attached to the image file, keyed by mtime/size like the
  rest of the index.
- **Background work patterns**: parallel copy queue, async folder
  listing, incremental indexer with caps — OCR must follow the same
  model (background, cancellable, capped, persisted).

Missing: everything between pixels and text — preprocessing,
segmentation/detection, recognition, language models.

## Options

### A. Bundle or shell out to Tesseract

Tesseract is the obvious off-the-shelf engine (Apache-2.0, 100+
languages, good accuracy on clean scans).

**Verdict: rejected as a shipped component.** Bundling it means shipping
a large C++ binary plus per-language traineddata (several MB each) —
a direct violation of the no-dependencies-above-the-OS rule and of the
small-binary/low-resource identity. Shelling out to a user-installed
`tesseract` if present avoids bundling, but behavior then differs per
machine (present/absent, version, languages installed), which breaks
the identical-behavior promise and creates a support matrix we cannot
test. At most this could be an undocumented power-user escape hatch;
it should not be the plan of record.

### B. OS-native OCR APIs

Each desktop OS ships an on-device OCR engine we can call through the
platform layer we already own:

- **Windows**: `Windows.Media.Ocr` (WinRT). Good quality, many
  languages, on-device. Cost: WinRT activation/COM interop from raw
  Win32 — doable (we already hand-roll COM for shell integration),
  but the most fiddly of the three.
- **macOS**: Vision framework `VNRecognizeTextRequest` via the
  Objective-C runtime we already use for Cocoa. Good quality,
  on-device. Cost: moderate; untestable until we have a real Mac.
- **Linux**: no standard OS OCR API. This is the hole.

**Verdict: attractive but incomplete.** Zero shipped dependencies,
best-in-class quality for free, privacy-clean (on-device). But Linux —
a first-class platform for us — gets nothing, so native-only OCR makes
search results differ by OS. That is acceptable only if paired with
our own engine as the Linux path (option C/D), at which point we are
maintaining two engines and results still differ in quality.

### C. Our own classical OCR

The pre-neural pipeline, all std-only Rust:

1. Grayscale + binarization (Otsu global threshold; adaptive threshold
   for photos/shadows).
2. Deskew (projection-profile search over small angles).
3. Connected-component analysis; noise/speckle removal.
4. Line and word segmentation (projection profiles + component
   grouping).
5. Per-character classification: template matching against glyphs
   rendered by our own text engine from system fonts, and/or
   hand-crafted features (holes, endpoints, crossings, moments)
   with a small trained classifier.
6. Dictionary/language-model correction for word-level cleanup.

**Scope**: roughly 2,000–4,000 lines including tests. No training
infrastructure, no model files, tiny binary growth, fast (a screenshot
in tens of ms).

**Accuracy, honestly**: good on the cleanest cases — rendered
screenshots, crisp document scans, high-contrast print in common
fonts. Poor on photographs, perspective distortion, handwriting,
low-contrast or textured backgrounds, and scripts we don't template
(CJK, Arabic, Indic would each be a project). Character segmentation
is the fragile step: touching characters, ligatures, and proportional
fonts break naive splitting, which is exactly why the field moved to
neural sequence models. Expect "finds most words in clean images,"
not "transcribes documents." For search indexing that may be enough —
a query term only needs to be recognized once in the image — but
missed words are silent failures.

### D. Our own neural OCR

The modern architecture is detection + recognition: a text detector
(e.g. DBNet-style segmentation) finds text regions, then a sequence
recognizer (CRNN/CTC or a small transformer) reads each line without
explicit character segmentation. Building this ourselves means:

- **Inference engine**: own conv/matmul/attention kernels in std-only
  Rust. Feasible — we already hand-roll Vulkan compute and codecs —
  and quantization (int8) keeps it fast on CPU. Maybe 1,500–3,000
  lines for the runtime.
- **Model weights**: the hard part. Options:
  - *Train our own*: we can generate unlimited synthetic training
    data with our own text engine (render text in many fonts, sizes,
    backgrounds, distortions). But training needs an ML stack
    (offline, not shipped — allowed, since only the product is
    std-only) plus real labeled data for photos/scans, plus weeks of
    iteration to reach useful accuracy. Synthetic-only models
    generalize poorly to real photos.
  - *Adopt open weights* (e.g. PaddleOCR PP-OCR models, Apache-2.0;
    TrOCR, MIT): reimplement the architecture's inference ourselves
    and ship the weights (roughly 5–15 MB for detection+recognition).
    Accuracy is proven on day one. But shipped weights are a
    third-party artifact we cannot fully audit or retrain, they
    multiply binary size, and per-language models multiply it again.
    This sits uneasily with "entirely our own engine," even if the
    license permits it.
- **Languages**: each script family needs its own recognizer or a
  much larger multilingual model. Our UI ships 7 languages; OCR
  covering only Latin would be a visible gap for ja/ar users.

**Scope**: the largest option by far — a multi-week project with
ongoing model maintenance, and the only one that meaningfully grows
download size and idle/peak memory (model residency vs. our ~14 MB
idle story; would need lazy load/unload).

### E. Cloud OCR

**Verdict: rejected outright.** Sending users' images to a server
violates the privacy posture (see `docs/PRIVACY.md`), needs accounts/
keys/cost, and fails offline. Not considered further.

## Recommendation

**Defer OCR past the current release push; when built, build our own
classical engine (C) first, scoped to search indexing, and treat
neural (D) as a later, separately-decided project.**

Reasoning:

1. **Priority**: code signing, the fixed2 Windows retest, and
   real-hardware Mac/LAN validation block launch credibility. OCR
   blocks nothing.
2. **Fit**: classical OCR is the only option that is fully ours,
   std-only, identical on all three OSes, and small — matching the
   product's stated identity. Native APIs (B) are better quality but
   strand Linux and split behavior by platform; Tesseract (A) and
   cloud (E) violate hard constraints.
3. **Good-enough target**: the use case is search recall over
   screenshots and clean scans, not document transcription. Classical
   OCR with dictionary correction plausibly clears that bar; where it
   fails, it fails silently in search results rather than visibly in
   the UI — the safest place for an imperfect v1.
4. **Reversibility**: the index integration (below) is engine-agnostic.
   If classical accuracy proves insufficient in real use, a neural
   recognizer can replace the classifier stage later without changing
   storage, settings, or UI. The reverse order (neural first) spends
   the most before we know users want the feature.

### Proposed v1 shape (when scheduled)

- **Setting**: "Index text in images (OCR)" — off by default or
  on-with-caps decided at build time; per-folder exclusions respected
  like the rest of the indexer.
- **Pipeline**: background queue off the UI thread, lowest priority,
  cancellable; caps on image dimensions, file size, pages per PDF,
  and total OCR time per indexing pass; results persisted in the
  existing index format as content documents (mtime/size invalidation
  identical to text content).
- **Formats**: PNG/JPEG/WebP/BMP screenshots and photos; PDF pages
  only when the PDF has no extractable text layer.
- **Scripts**: Latin first (covers en/es/fr/de UI languages);
  Cyrillic second if template coverage allows; CJK/Arabic explicitly
  out of v1 scope and stated as such in the UI/docs — no silent
  half-support.
- **Quality gate before shipping**: a fixed test corpus (screenshots
  of our own UI in light/dark, synthetic documents in common fonts,
  a few real scans/photos) with word-recall measured per category;
  ship only if clean-image recall is high (target ≥90% of words on
  screenshots/clean scans) and indexing cost stays bounded
  (target ≤200 ms per typical screenshot, zero idle cost).
- **Privacy**: on-device only, no network, OCR text stored only in
  the local index; deleting the index deletes OCR text. Document in
  `docs/PRIVACY.md` when built.

### Explicitly not doing

- No bundled Tesseract, no required external tools.
- No cloud OCR, ever.
- No handwriting recognition.
- No OCR in the critical path of browsing, preview, or startup.

## Open questions for the owner

1. Is search-over-images a launch feature or a post-1.0 feature?
   (Recommendation above: post-1.0.)
2. If quality matters more than uniformity: accept OS-native OCR on
   Windows/macOS with our classical engine on Linux, knowing results
   differ by platform?
3. Acceptable download-size growth if a future neural model needs
   5–15 MB of weights?
