# Changelog

All notable changes to CrabbyFiles. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); versions follow the crate
version (currently 0.2.0, pre-release).

## [Unreleased]

### Settings: credential config lines withheld, not corruption

AI-assisted. No new dependencies.

- Config-editor canonical sync refused whole when state
  contained credential-shaped entries, because the model
  parser counted them as dropped corruption; the benign
  remainder never materialized and a previously
  materialized secret was never removed. Credential lines
  are now withheld (counted separately, never stored)
  during canonical sync, while protected/reserved/
  duplicate/garbage lines still refuse whole and the
  plain counted parse and planted-tree read path keep
  their fail-closed counts.
### Browser: constraint-validation and form IDL script surface

AI-assisted. No new dependencies.

- The own JS engine now exposes HTML constraint validation
  over the same rules submission already enforced:
  `validity` (every `ValidityState` flag), `validationMessage`,
  `willValidate`, `checkValidity()`/`reportValidity()` on
  controls and forms, and `setCustomValidity()` (messages
  retained across event dispatches, size/count bounded).
  Invalid candidates fire a cancelable, non-bubbling `invalid`
  event; barred controls (disabled, hidden, button-ish,
  readonly text-like) pass silently; `novalidate` still only
  bypasses submission, not `checkValidity()`.
- Form/control IDL lands with it: `form.elements`/`length`,
  `control.form`/`labels`, `name`/`type`/`required`/`readOnly`/
  `multiple`/`placeholder`/`pattern`/`min`/`max`/`step`/
  `minLength`/`maxLength`/`defaultValue`/`defaultChecked`,
  form `method`/`enctype`/`action`/`noValidate`, select
  `options`/`selectedIndex`, option `text`/`label`/`index`/
  `selected`, with setters, radio-group exclusivity, and
  `form.reset()` restoring markup defaults behind the
  cancelable `reset` event. Honest limits: no validation
  bubble UI yet (`reportValidity()` is check plus event), and
  clearing a single-select from script re-defaults instead of
  holding an empty selection.

### Packaging: checker-mutation harness clean fixture

AI-assisted. No new dependencies.

- `packaging/test-checker-mutations.py` exited 1 while
  reporting 0 false-green / 53 of 53 caught: its
  release-facts fixture placeholder-created an empty
  `crates/crabby-agent/src/apps.rs` (docs reference the
  path), and `check-release-facts.py` fail-closes on an
  existing `apps.rs` with no `CATALOG_PIN`, so the clean
  fixture failed. The fixture now copies `apps.rs`
  verbatim (the pin is genuinely checked), and the
  harness summary names any clean-fixture failures so
  the rc is never a bare contradiction again. Checker
  strictness and the mutation set are unchanged.

### Windows compile fixes: unix-only helpers gated

AI-assisted. No new dependencies.

- `crabby-login` did not compile on Windows:
  `session_file_trusted` called the `#[cfg(unix)]`
  `euid()` unconditionally while every caller was already
  unix-gated. The trust check (mode/uid semantics with no
  Windows equivalent) is now unix-only itself rather than
  inventing a fake uid; unix behaviour is unchanged.
  Same-pattern breaks found by a workspace Windows
  cross-check and fixed: a mode-000 unreadable-directory
  test in `crabby-archive`, non-UTF-8 `OsStr` and dangling
  symlink tests in `crabby-image-viewer` (all unix-only
  shapes, now gated), and `crabby-compat`'s portable
  `file_test_dir` test helper, which was unix-gated while
  a portable test used it (gate removed).

### Explorer: OOXML/ODF/EPUB core-properties editing

AI-assisted. No new dependencies.

- ZIP-container documents gain editable Details-tab
  metadata through the existing core properties dispatch:
  OOXML `docProps/core.xml` (docx/xlsx/pptx family), ODF
  `meta.xml` (odt/ods/odp family) and EPUB OPF Dublin Core
  read, edit, batch-edit and strip (Title/Artist/Album/
  Year/Genre/Comment, plus EPUB Composer; fields a dialect
  cannot represent refuse by name). A missing OOXML core
  part or ODF `meta.xml` is created with its package
  declaration (`[Content_Types].xml` override +
  `_rels/.rels` relationship, resp. manifest file entry).
  Untouched parts — local headers, extra fields, compressed
  payloads, data descriptors, entry order, archive
  comment — are preserved byte-exact; repeatable elements
  (EPUB creators/subjects, ODF keywords) keep extra copies
  on set and lose all copies on remove. All-tags strip
  also clears last-modified-by/category, app.xml
  Company/Manager, custom.xml properties, ODF
  initial-creator/printed-by/user-defined fields, EPUB
  publisher/rights and calibre library meta, and the ZIP
  archive comment. ZIP64, encrypted, gapped,
  self-extracting, hybrid-dialect and duplicate-metadata
  packages refuse rewrites by name (reads stay available
  where they cannot strand a stale copy); metadata XML is
  bounded (size/elements/depth/attributes, namespace-URI
  length; namespace scopes are a persistent
  own-declaration chain so retained scope memory stays
  linear at the caps, and repeatable-element scrubbing
  is indexed, not per-hit rescans), DOCTYPE and
  non-UTF-8/UTF-16 encodings refuse. Review hardening:
  EPUB un-namespaced Dublin Core duplicates consolidate
  with namespaced copies on edit/strip, a metadata parent
  rebinding a prefix no longer swallows inserted fields,
  OOXML part names match case-insensitively (case-variant
  duplicates refuse) and a relationship/content-type
  declaration pointing a core/app/custom metadata part
  anywhere else refuses by name instead of stranding the
  declared copy, year edits never splice into or
  store impossible/non-ISO dates, EPUB value carriers
  (`opf:file-as`/authority/term attributes, refining
  meta, HTML-style name/content meta duplicates of
  fields and strip extras alike) are scrubbed with their
  element, and every field inserted into a self-closing
  metadata parent lands. Further review hardening:
  HTML-style EPUB meta duplicates are scrubbed even when
  the field element itself is absent (set, remove and
  comments strip), a duplicate ODF `office:meta` or EPUB
  `metadata` parent refuses by name instead of stranding
  the second parent's fields, and EPUB carrier-index
  construction stays linear on hostile attributes
  (repeated `dc.` name prefixes, repeated `refines`
  tokens beside long `property` values). Plain ZIP archives
  are not claimed. VM tests only; real-producer and
  Windows/macOS proof owed (docs/TESTING_BACKLOG.md).
### Files: WebP and GIF embedded-metadata editing

AI-assisted. No new dependencies.

- WebP and GIF files had no editable metadata:
  `read_tags`/`edit_tags`/`strip_metadata` refused
  RIFF/WEBP and GIF87a/89a outright and preview showed
  dimensions only. New core `webp_gif_tags` reads, edits,
  batch-edits and strips both through the existing
  dispatch (Properties dialog + agent `files.properties`,
  no catalog change), and preview `webp_metadata`/
  `gif_metadata` surface the tag fields.
- WebP: Title/Artist/Year/Comment in the `EXIF` chunk
  (same TIFF mapping as JPEG, unmanaged entries/GPS
  preserved), all eight Details fields in the `XMP `
  chunk (dc/xmp/xmpDM, photoshop Headline/DateCreated
  read fallbacks dropped on rewrite), containers kept in
  sync, simple `VP8 `/`VP8L` files converted to extended
  `VP8X` form when metadata is created (canvas from the
  bitstream header, feature flags recomputed), unknown
  chunks/animation/trailing bytes byte-exact.
- GIF: Comment in the comment extension (255-byte
  sub-blocks), all eight fields in the XMP application
  extension (raw packet + 258-byte magic trailer;
  sub-blocked packets also read), both kept in sync,
  GIF87a upgraded to GIF89a when an extension is created,
  frames/`NETSCAPE2.0`/unknown extensions byte-exact.
- Strip follows the JPEG semantics (EXIF = metadata
  containers, comments = comment spellings only, all-tags
  also drops the ICC profile; GIF all-tags also drops
  plain-text extensions). Track totals (`N/M`) and Track
  values past u32 refuse by name in both formats, as do
  truncated/hostile shapes, disagreeing duplicate metadata
  copies (including GIF comment extensions) and
  oversized/non-UTF-8 XMP. Hostile-input bounds: GIF block
  cap aligned with WebP chunks (100k, lenient reads copy
  no unmanaged block bytes), oversized GIF XMP packets are
  length-checked before any copy, photoshop fallbacks are
  parsed in the same budgeted pass as every other XMP
  field, read values cap at 4096 chars so an oversized
  EXIF/comment value cannot seed an unreadable XMP packet
  (the source entry stays byte-exact on unrelated edits),
  impossible XMP dates degrade to year-only, unedited
  CreateDate stamps keep their (plausible) time of day,
  an XMP packet the bounded scan cannot finish (tag cap,
  unterminated comment/CDATA/processing instruction,
  unclosed or nested managed elements, conflicting
  namespace declarations for a managed prefix, element
  values past the scan work budget) refuses rewrites and
  comments strip by name instead of leaving a managed
  copy behind or migrating its text into a wrapper field,
  duplicate managed EXIF entries read their first
  non-empty copy so an empty first XPComment cannot
  shadow a later secret from the strip check, the WebP
  comments strip is judged by comment-entry presence
  across the whole TIFF graph (undefined-charset
  UserComment, wrong-type XPComment, and chain/sub-IFD
  copies included) and EXIF edits purge managed copies
  outside their canonical IFD, WebP chunk bodies are
  borrowed on parse so metadata caps are checked before
  any copy, non-ASCII whitespace filler cannot shield a
  GIF comment from the bounded read, a filler-plus-real
  GIF comment collect remembers its filler verdict instead
  of rescanning per tail sub-block, the XMP namespace-
  conflict set is indexed so many conflicting prefixes stay
  linear, and `VP8X`
  alpha/animation flags recompute from chunk presence.
  VM tests only; no real-encoder
  corpus or Explorer/Finder proof yet (TESTING_BACKLOG).
### Files: ASF/WMA/WMV embedded-metadata editing

AI-assisted. No new dependencies.

- ASF/WMA/WMV files now read/edit/batch-edit/strip embedded
  metadata through the Properties dispatch (Details tab and
  agent `files.properties`): Title/Artist/Comment in the
  Content Description object, Album/Year/Track/Genre/
  Composer as `WM/AlbumTitle`/`WM/Year`/`WM/TrackNumber`/
  `WM/Genre`/`WM/Composer` Extended Content Description
  attributes, with `WM/AlbumArtist`, legacy zero-based
  `WM/Track`, `WM/GenreID` and plain-name alias read
  fallbacks. Whole-file Metadata/Metadata Library copies of
  an edited field are dropped so no stale copy shadows the
  new value; per-stream records, unknown objects/records
  (cover art included), copyright/rating, and the
  data/index bytes after the header are preserved
  byte-exact. Existing Padding absorbs header size changes
  (payload zeroed on every rewrite); when the header must
  grow or shrink the File Properties size field is patched.
  Signed (Digital Signature), DRM-encrypted, broadcast,
  duplicate-tag-object, size-lying, truncated,
  marker-offset-unsafe and non-canonical-tag-object files
  refuse rewrites by name (all-tags strip drops the
  non-canonical copies instead); reads still work. Privacy
  strip removes the tag/branding/script/marker objects
  from either child list (all-tags), the comment
  (comments), or `WM/Picture` (EXIF). Preview surfaces ASF
  kind/duration/stream facts plus the tag fields, and the
  preview handler routes ASF by stream type. VM tests only;
  no real-producer or Windows Explorer proof yet
  (TESTING_BACKLOG).

### Release dry run: packaging steps derived from promised assets

AI-assisted. No new dependencies.

- `tools/signing/release-dry-run.py` now derives its packaging
  steps from the zip asset list promised in the draft release
  notes instead of hardcoding one arch per platform, so
  promising another arch of a known platform (macOS x86_64
  beside arm64, Linux aarch64 beside x86_64) packages it in
  the dry run without a harness edit. A promised zip with no
  known packager, a duplicate row, or a non-canonical arch
  spelling refuses by name. Derivation keeps a completeness
  floor under the notes: at least one canonical zip per known
  platform (Linux/macOS/Windows) must be promised, every
  captured asset-table row must match a known asset shape
  (canonical platform zip, the versioned setup.exe,
  `SHA256SUMS.txt`) or refuse by name -- near-zip spellings,
  other archive shapes, and mistyped non-zip rows included --
  and a table-shaped row naming an asset in an uncaptured
  shape (no backticks, missing pipe, asset in a later cell)
  refuses instead of staying invisible, so a dropped or
  mistyped asset row cannot pass the dry run green. Stub
  binaries only; no real macOS/Linux/Windows hardware proof
  (including no real Intel Mac) is claimed by this.

### Wayland: windows appear on real compositors

AI-assisted. No new dependencies.

- The native Wayland client (`CRABBY_BACKEND=wayland`) sent
  `xdg_surface` request 3 (`set_window_geometry`) where it
  meant `ack_configure` (4), so no configure was ever
  acknowledged and the window never mapped. The mock
  compositor shared the constant, so tests passed.

### Notes: saved searches travel with markdown/ENEX export

AI-assisted. No new dependencies.

- Whole-library markdown export now writes a
  `crabby-saved-searches.md` sidecar (front-matter
  `saved_search:` records in display order) and ENEX export
  carries saved searches in a "Crabby Saved Searches" marker
  note (readable ENML list plus a versioned extension
  element). Importing either restores them with fresh ids
  under the store-loader rules (unique case-insensitive
  names, clause-bearing bounded queries, 200 cap, sane
  timestamps); corrupt, duplicate, clauseless or over-cap
  record sets refuse the whole import before anything is
  inserted, names the destination already has are skipped
  and reported instead of overwritten, and legacy exports
  without the sidecar/marker import as before. Importing
  never runs a query, preserving the body-grant split.
  Folder sync still does not carry saved searches (needs a
  manifest version with merge rules; documented in the
  Notes README and `SYNC_DESIGN.md`). The 200 cap is judged
  in aggregate while accumulating across sidecar files /
  ENEX marker notes, refusing by name before the running
  total passes it, and ENEX export status reports the count
  that actually travelled.

### Explorer: AIFF/AIFC and AVI embedded-metadata editing

AI-assisted. No new dependencies.

- AIFF/AIFC and AVI files gain editable Details-tab metadata
  through the existing core properties dispatch: AIFF
  `NAME`/`AUTH`/`ANNO` text chunks read, edited, batch-edited
  and stripped (embedded `ID3 ` chunks read as fallback and
  kept in sync on edit; Album/Year/Track/Genre/Composer
  refuse by name when no ID3 chunk can carry them), and AVI
  `LIST INFO` tags with the same codes and aliases as WAV,
  consolidated before `movi`. Preview surfaces AIFF COMM
  channels/sample rate/bit depth and AVI avih
  dimensions/whole-number frame rate alongside the tags.
  Unknown chunks and media bytes are preserved byte-exact,
  bytes past the declared FORM/RIFF end are carried verbatim
  outside the container, AVI `idx1` offsets are validated
  against the actual chunk ids and shifted when absolute
  (movi-relative left alone; ambiguous/mixed/unvalidatable
  or over-cap indexes refuse, as does an `idx1` past the
  declared RIFF end when `movi` would move), and OpenDML
  AVI rewrites refuse by name — including when the header
  scan cannot complete, so a marker cannot hide behind a
  subchunk flood, deep nesting, or a malformed subchunk.
  VM tests only; real-producer and
  Windows/macOS proof owed (docs/TESTING_BACKLOG.md).

### Notes: bounded hostile-input echoes

AI-assisted. No new dependencies.

- New `crabby_notes::bounded::bounded_echo` (128-char cap,
  char-boundary, `…` marker, decided from a bounded prefix)
  now funnels every production echo of an untrusted string
  in Notes: agent audit details and refusals (titles, tags,
  notebook names, template/frequency/view inputs), store
  record parse errors, prefs value errors, sync manifest
  and sync-state line errors, reminder-ledger line errors,
  tag-merge and rename status lines, and CLI argument
  errors. Short values stand verbatim inside the existing
  Debug quotes; ENEX warnings already had their own
  snippet bound and are unchanged. Plain-surface status
  lines use the plain variant, which escapes every
  character the Debug twin would (controls, separators,
  bidi/format/invisible class) by a generative judgement,
  exempting only apostrophe/quote/backslash so benign
  names stand verbatim; the 128-char cap is on the input
  and escaping expands output by a bounded constant.

### Backup/Office/Store: one shared credential judgement, bounded import echoes

AI-assisted. No new dependencies.

- The generative credential-shape scan now lives once in
  foundation and is layered over every finite marker list
  in the backup/office/store record models, including the
  catalog-search, gift-redeem, ratings-histogram, and
  download-queue sinks that previously judged by finite
  lists alone. Judgement is by category, not spelling
  list: credential and identity/session stems with any
  glued compound tail (plural/digit/suffix material in
  any combination) except ordinary derived words
  (`secretary:`, `author:`), any punctuation assignment
  separator, encoded assignments in ASCII or fullwidth
  alphabets (percent, double-percent, HTML entity
  terminated or not, percent-encoded control separators),
  confusable and leet stems, scheme values by word shape
  at any length, PEM header shapes in any
  segment/terminator spelling, and URL userinfo
  (including backslash-authority and bare
  `user:pass@host` with any host). Benign neighbours
  (`basic training123456`, `bearer bonds`,
  `bearer tokenization`, `begin private key management`,
  `notes // see @home`, `/home/user/Documents`) stand;
  fail-closed conflicts are pinned in tests. Assignment
  separators judge by character class, unicode
  punctuation of any block included, and an unterminated
  hex entity spelling a separator byte judges like its
  decimal twin. The stem vocabulary also covers the
  wider credential nouns (`pin`, `mfa`, `2fa`, `seed`,
  `recovery`, `backup`, `wallet`, `cert`, `hash`,
  `salt`, `ssh`, `gpg`, `private`, `keypair`,
  `keystore`, `verification`): exact, plural/digit, and
  credential-suffix compounds refuse, while ordinary
  compound tails stand (`CRABBY_BACKUP_HOOK_ID=show`,
  `pine:`), and ordinary compounds of the short strong
  stems (`passport:`, `cookiecutter:`) refuse pinned.
- Office import errors bound attacker-controlled text at
  construction (`BoundedText`), so stored fields, Debug,
  and Clone never carry a whole hostile part/sheet name;
  warning de-duplication distinguishes distinct warnings
  that share the bounded prefix and total length.

### Search/notifications: bounded hostile echoes

AI-assisted. No new dependencies.

- Search and notifications quote hostile strings only
  through bounded, redacted echoes routed through the
  shared crabby-redact judgement: control/format
  characters stripped, credential-shaped values masked,
  truncation marked visibly at the sink. Alphabetic
  tails behind ordinary-separator joins judge like
  digit-bearing ones, and a value ending in a
  credential keyword masks whole without eating its
  list neighbour.

### Docs: campaign-tagged README app links, pinned by the manifest checker

AI-assisted. No new dependencies.

- README/CONTRIBUTING links to crabbyfiles.com carry `utm_*` campaign
  tags naming the placement only (no user identifier); the apps
  themselves still send no telemetry, and the README now says so
  explicitly next to the no-telemetry claim.
- `docs/PRIVACY.md` now scopes the no-analytics claim to the apps
  and suite and carries the same placement-only campaign-tag
  disclosure as the README, so the canonical privacy doc matches
  what the tagged links do.
- `tools/app-manifest/app_manifest.py` is the generator/auditor of
  record for the README's generated sections: `readme_table_row()`
  emits the canonical apps-table row with the tagged app link, and
  `check` byte-compares the table against it and pins every per-tool
  "Full page" link to the same tagged form, so regeneration cannot
  silently drop the tags. Seeded tests cover untagged/mistagged rows
  and per-tool links; the seeded-suite floor rises 53 to 55 in the
  checker, `packaging/test-packaging.py`, and `docs/APP_MANIFEST.md`.

### Browser: local meta-search hardening

AI-assisted. No new dependencies.

- Local meta-search engine fetches must stay on public
  hosts on every hop (redirects to private/loopback
  literals or names resolving private are refused),
  result URLs are capped at the shared URL limit and
  dropped when they carry control/bidi characters or no
  host, `engine=none` clears earlier engine lines, and
  the agent `list_local_search_engines` read is audited
  (counts only) on success and refusal alike.

### Explorer: MP4/M4A/MOV tag editing

AI-assisted. No new dependencies.

- MP4, M4A and MOV files now carry editable Details fields
  like MP3/FLAC/Ogg already did: Title, Artist, Album,
  Year, Track, Genre, Composer and Comment read, edit,
  batch-edit and strip through the iTunes-style
  `meta/ilst` atoms (with album-artist, legacy genre-index
  and QuickTime user-data read fallbacks), unknown atoms
  and cover art preserved, and chunk offsets shifted with
  the rebuilt `moov` so faststart files keep playing.
  Fragmented MP4 files, files with more than one metadata
  copy, and files whose chunk-offset boxes sit outside the
  expected shape refuse rewrites by name instead of risking
  stale copies or absolute offsets. All-tags strip also
  drops non-structural user-data entries (including GPS
  location), removes the XMP packet wherever it sits, and
  zeroes free/skip padding so an old metadata copy left in
  padding is not recoverable. Classic QuickTime MOV files
  without an `ftyp` box are recognised too. Preview shows
  the tag fields for faststart files of any size, and M4A
  files report as audio. VM tests only;
  real-producer and Windows/macOS proof owed
  (docs/TESTING_BACKLOG.md).
### Explorer: WAV RIFF INFO tag editing

AI-assisted. No new dependencies.

- WAV files gain editable Details-tab metadata through the
  existing core properties dispatch: `LIST INFO` tags
  (INAM/IART/IPRD/ICRD/ITRK/IGNR/IMUS/ICMT, IPRT and
  ICMP/ICOM read as Track/Composer aliases) read, edited,
  batch-edited and stripped, with preview surfacing the same
  fields. Unknown INFO entries and all other chunks are
  preserved byte-exact, and bytes past the declared RIFF end
  (an ID3v1 trailer, appended junk) are carried verbatim
  outside the RIFF container instead of being walked or
  swallowed; INFO is created before the audio data when
  absent; embedded `id3 ` chunks (every copy) are read as
  fallback and kept in sync on edit; RIFX round-trips and
  previews; INFO entry floods are capped; RF64/BW64 and
  truncated/streaming chunks refuse rewrites by name.
### Backup: exclude-pattern check in the job editor

AI-assisted. No new dependencies.

- The job editor now shows a live exclude pattern / warning
  summary and a Check patterns dialog: `diagnose()` warnings
  for the patterns as typed (duplicates kept, so the duplicate
  diagnostic fires; saving still dedups) plus a live verdict
  and trace for one test path, the same report
  `--exclude-check` prints. Read-only, en/es/de/fr chrome,
  modal semantic registration, Esc closes only the
  sub-dialog, Enter in the test field never saves the job.
  New render state `editor-exclude-check`.

### Explorer: Send to (Desktop shortcut, Documents, compressed, mail, drives, custom)

AI-assisted. No new dependencies.

- Right-click → *Send to…* (also in the command palette)
  sends the selection to a Desktop shortcut (`.lnk` on
  Windows, `.desktop` elsewhere), a copy in Documents, a
  compressed ZIP folder, a mail recipient (`.eml` draft with
  attachments, opened in the mail client; files only, 25 MiB
  cap), a removable drive, or a user-managed custom folder
  (add the current folder with `A`, remove with Delete;
  persisted in `send-to-destinations.txt`).
- Core service `crates/core/src/send_to.rs`: planner with
  typed refusals (empty selection, missing source/destination,
  destination inside a source folder, mail folder/oversize),
  collision-unique outputs that never overwrite, per-item
  execution report.
- Agent verb `files.send_to` (sources + destination folder +
  kind), policy-validated like copy (granted roots,
  credential-name denial, copy caps), undo trashes created
  outputs, redo re-executes. Catalog pin 1305 → 1306.
- Owed real-host proof (Windows `.lnk`/Desktop, removable
  drive, mail client opening the draft) is recorded in
  `docs/TESTING_BACKLOG.md`.
- Review hardening: mail-draft body names are control-stripped
  (no forged MIME parts), compressed entries with backslash
  traversal names — including segments Win32 normalization
  strips to `.`/`..` (`.. `, `...`, `.. .`, `. `) — are
  refused, symlinked folders are skipped
  (not walked) with partial archives kept, custom-destination
  paths with newlines or leading/trailing whitespace of any
  kind (tab, NBSP, …) round-trip escaped and the store saves
  via a unique create-new temp, and agent copy caps apply in
  aggregate across sources.
### Notes: saved searches (smart folders)

AI-assisted. No new dependencies.

- Notes queries can now be saved as named smart folders:
  sidebar Saved Searches section with live match counts,
  "+ Save" / Ctrl+Shift+S stores the current query under a
  name pre-filled from the query, clicking a row re-runs it
  against the current library, and the Saved inspector
  renames, updates to the current query, reorders and
  deletes them (two-click; notes never touched). Editing
  the query diverges from the active saved search.
- Persistence as optional validated `saved-search` store
  records (older v2 files load with none; corrupt records
  refuse the store), En/Fr/De/Es chrome, keyboard/AT wiring,
  demo seeds and a `saved-searches` render state.
- Agent verbs `notes.list_saved_searches`,
  `notes.run_saved_search`, `notes.create_saved_search`,
  `notes.rename_saved_search`,
  `notes.update_saved_search_query`,
  `notes.delete_saved_search`,
  `notes.duplicate_saved_search` and
  `notes.move_saved_search` (catalog 1305 -> 1313), with
  confirmation, audit (never the query text), undo tokens
  (restore is gated, audited and fully validated against
  forged/stale tokens), and match counts gated behind the
  body grant. Live counts are count-only and cached in the
  search index until it changes, never a full scored search
  per sidebar row per frame.
### Mail: sender allow/block list identity round-trip

AI-assisted. No new dependencies.

- Sender-list candidates now list only senders that
  normalize as an entry, so a hostile sender is never
  handed back display-cleaned as its benign twin to
  block instead; entries with unicode whitespace are
  refused alongside control/format characters, and the
  agent facade returns entry/candidate identity verbatim
  so it round-trips into plan/apply/remove (cleaning is
  confined to display sinks). Entry/action/kind length
  is capped before lowercasing and display cleaning
  scans only a bounded prefix.

### Browser: appearance settings (accent palette + rail density)

AI-assisted. No new dependencies.

- Settings gains an Appearance card: an 8-color accent palette
  (coral/teal/blue/violet/pink/green/amber/slate, contrast-
  guarded filled-surface text, selected swatch checked) and a
  tab-rail density picker (Compact/Comfortable/Spacious cell
  heights and gaps, planner and painter sharing one metrics
  table). Both persist in the browser profile
  (`accent` / `rail-density` lines, strict bounded parse,
  corrupt values skipped and counted); theme switches keep
  the chosen accent. `CRABBY_BROWSER_ACCENT` only seeds the accent
  until a swatch is picked (the seed is not persisted;
  a saved pick wins over it). Filled-surface text (and
  the toggle knob on its accent track) is chosen by WCAG
  contrast on the painted fill, hover included. Settings lays
  out in two columns at wide widths. `--page appearance`
  screenshot seed, rendered/inspected in Light/Dark/Glass;
  real-pointer proof owed (see
  `crates/crabby-browser/GAPS.md`).

### Notifications: focus-schedule manager dialog

AI-assisted. No new dependencies.

- Named weekday focus schedules were enforced, persisted
  and agent-reachable but had no GUI surface, and the focus
  card attributed schedule-driven modes to quiet hours.
  The Inbox focus card now opens a Schedules manager
  (list/active state, toggle, editor with name/mode/days/
  start/end/preview, two-step delete, presets + custom,
  paging) and shows the exact cause + next change.
- Agent facade: `schedule_status` (read-gated) and
  `set_schedule_enabled` (disabling an enabled schedule
  needs confirmation), both audited; a11y tree carries the
  schedules button + status. `--dialog schedules` for QA.

### Calendar: resource booking cancellation

AI-assisted. No new dependencies.

- Resource bookings could be created (dialog + agent
  `resource_book_apply`, whose undo hint said "cancel the
  booking") but nothing could cancel one:
  `ResourceBook::cancel_booking` had no callers. Now the
  Rooms and resources dialog has a two-step Cancel
  earliest booking footer action (arms with the selected
  resource's earliest active booking named, confirms,
  persists, frees the slot; the arm is bound to that
  booking and row selection or any other dialog action
  disarms it), and the agent facade gains
  `resource_booking_list` (active bookings, titles behind
  the details grant) and `resource_book_cancel`
  (always-confirm, audited including unknown/already-
  cancelled refusals, returned title likewise behind the
  details grant, caller-supplied ids echoed bounded and
  escaped). Cancelled rows stay as history and stop
  blocking conflicts immediately. Chrome strings in
  en/es/fr/de. Local records only; nothing is sent to any
  resource server.


### Browser: modern-site matrix + subresource time budget

AI-assisted. No new dependencies.

- Live modern-site matrix measured and documented in
  `docs/BROWSER_MODERN_SITES.md` (example.com, Wikipedia,
  Hacker News readable; GitHub slow with broken layout;
  YouTube skeleton only). `live_sites` probes now include
  example.com.
- Per-navigation total subresource budget (25 s default,
  `CRABBY_BROWSER_SUBRESOURCE_BUDGET_MS`, 0 = unlimited):
  external CSS/@import, webfonts (every source), scripts
  (classic/module imports/dynamic/Boa), JS fetch/XHR,
  worker scripts and images fail by name past the budget
  instead of stalling first paint for minutes on serial
  fetches; in-flight socket timeouts refresh to the
  remaining budget before every read/write (plain, TLS,
  proxy CONNECT), bounding drip-then-stall peers to the
  deadline. DNS is gated before resolving but the
  resolver call cannot be capped, and post-load JS
  fetches (timers/handlers) are outside this load-phase
  budget. The deadline starts after the main
  document fetch+parse, and inline scripts past the budget
  are skipped too (script CPU stalls paint like fetches).


### Browser: snapshot form-secret filter and header bounds

AI-assisted. No new dependencies.

- Session-snapshot form filtering now judges the
  full-length name, label, and autocomplete in normalized
  form (format/combining characters dropped, separators
  and camelCase folded, joined forms matched) instead of
  the capped stored prefix and raw autocomplete, so a
  secret keyword past or split by the storage cap, or
  spelled with separators, camelCase, or invisible
  characters, no longer persists. Stored names/values and
  display text are unchanged.
- Header lists are bounded on every building path
  (Headers construction, Response/Request objects, fetch
  init, append/set) to 10,000 entries and 4 MiB of
  name+value bytes -- far above real-world header counts,
  stricter than the Fetch spec's lack of a count cap.
  Bulk builders use the indexed append (linear, not
  quadratic, on hostile response heads), caps are checked
  before any mutation, and a refused header leaves no
  stale index entry, so ignore-error network builders can
  keep appending safely. Response/Request clone state
  retains only the capped header view.
- Form-secret judgement also skeleton-folds confusable
  and compatibility spellings (Cyrillic/Greek lookalikes,
  accented Latin, modifier-letter splits, circled,
  math-bold, and small-cap letters) and matches secret
  hints with confusable wildcards, leetspeak, and digit
  splits, so a homoglyph "password" label drops while
  benign non-ASCII labels (including wholly Cyrillic or
  Greek ones) still persist. Judgement work is bounded
  fail-closed: components over 4 KiB drop whole instead
  of being judged by prefix, one judgement operation
  judges at most 256 KiB of field metadata (copied
  values charged too, charged before normalization or
  classification, with a separate bounded allowance so
  small fields still persist after a long-label flood),
  and fields that can no longer be kept at the 50-field
  cap are not judged. The confusable wildcard is
  category-generative -- any non-ASCII letter can stand
  in for one or two hint characters or split a hint --
  so substitutions from any script block and
  compatibility ligatures drop too, with the
  at-least-half-exact guard keeping wholly non-Latin
  labels persisting. Wildcard matching is a single-pass
  DP per hint with an exact-frequency skip (hints the
  joined form cannot half-match are never scanned, so
  candidate floods of non-Latin labels stay cheap) and
  a fail-closed aggregate DP work bound per judgement
  operation for exact-rich floods, so fields each under
  a per-field bound cannot multiply the work by the
  field count, and one budget threaded through a whole
  snapshot capture (all tabs), snapshot-file load (all
  blocks), or restore plan (all tabs) cannot be
  multiplied by the tab or block count either; later
  fields needing DP work drop whole once it is
  exhausted, fields needing none still persist.
  Stored-field revalidation on load/plan also refuses
  over-cap names/values before judgement and examines
  at most the stored-field cap per tab, so thousands
  of tampered form lines cannot each pay a judgement;
  restore planning revalidates form state only for tabs
  it accepts (selection/dedupe/cap skips are never
  judged), and snapshot blocks past the store cap or
  with a duplicate id drop without parsing.
- Headers append/set/get/has/delete/getSetCookie now use
  a maintained name index and byte total instead of
  rescanning the entry list per call, so building to the
  10,000-entry cap by mutation is linear like bulk
  construction and equivalent to it, including
  Set-Cookie appends (the sequence index is pushed in
  place, not rebuilt per append).
### Fix-forward on #2449 review: early-field identity shields

AI-assisted. Passwd duplicate-uid evidence is judged on the
name/uid pair before gid canonicalisation and name-validity /
live-name gating, so a second name for a kept uid poisons it
even when shielded by a bad or missing gid, a whitespace or
over-long name, or a name already live under another uid
(over-long claiming names poison outright, not retained).
A duplicated admin group shielded by a malformed tail within
the scan bound (extra or missing fields) likewise poisons
the group and cannot be resurrected by a later well-formed
row. Regression pins cover both orders and controls.
Passwd identity evidence is likewise judged by the uid's
numeric denotation (strtoul-style: surrounding C whitespace
including vertical tab, sign, leading zeros, uid_t
truncation, and saturation to ULONG_MAX on overflow rather
than wrapping), so a second name cannot hide behind a
non-canonical uid spelling; canonical spelling is still
required for a row to be kept.

### Mail/Calendar fix-forward: review residuals

AI-assisted. No new dependencies; CI off.

- Mail: template placeholder scanning is lazy, exact
  (no examined-token budget that could miss an unknown
  past it) and distinct-capped, over-cap subject/body
  are not scanned, and `summary()` scans placeholders
  once with bounded display fields; OAuth
  `needs_refresh` saturates at i64 extremes; RTF
  skipped destinations inside depth-overflow groups restore the parent group's skip
  state when they close.
- Calendar: PARTICIPANT write accounting includes the
  property prefix and escaping expansion so write/parse
  round-trips at the field cap, and parse checks line
  length before copying or uppercasing; over-long
  attendee addresses are refused and over-long delegates
  dropped instead of truncated into a different identity,
  on write as well as parse (`Attendee::to_ics_line` is
  fallible; over-long organizers are omitted; a name-only
  attendee whose CN identity exceeds the cap is likewise
  refused whole); PARTICIPANT
  `extra` lines are validated on write so they cannot
  inject lines/components or overwrite modelled fields,
  modelled-field CR is refused rather than dropped into a
  merged identity, and tab round-trips as parse accepts it;
  an empty/whitespace attendee CN is treated as absent
  (falling back to the address) instead of merging into
  the empty identity, a name-only CN that sanitisation
  would alter (control/quote/edge-whitespace/`@`) is
  refused whole, filter-altered addresses are
  refused/dropped like over-long ones, PARTICIPANT
  edge-whitespace modelled values are refused rather
  than trimmed into a merge, and an internal tab in a
  preserved participant type round-trips;
  import apply reports truncation and counts excess items
  as skipped.
- Regression tests pin each hostile input above.

### Chief 1711 cycle 2026-12-28: suite-ui/widgets hostile-input bounds

AI-assisted, Roshan-directed. No new dependencies; CI off.
Offline/headless evidence only; no hardware claims.
Bounded-scan/quadratic audit of `crabby-suite-ui` and
`crabby-widgets` only. Semantics preserved for legitimate
inputs; hostile inputs past the new explicit bounds are
truncated/refused as noted.

- Suite UI text: `Text::fit`/`fit_styled` share one
  incremental bounded pass (no whole-string pre-measure;
  16,384-char scan cap matching the draw glyph cap, then
  ellipsis). `Text::wrap` tracks widths incrementally
  (hard-break and paragraph trial were quadratic
  clone-and-remeasure) under a 131,072-char input scan cap
  with ellipsis marking. `sanitize_at_text` bounds its
  examined chars; `theme_from_str` compares without
  allocating a lowercased copy; `Hits` id validation is
  O(1)-rejected past 2,048 bytes then single-pass.
- Suite UI a11y: group lookup in `sync_hits` and
  `semantic_tree` is hash-indexed instead of a linear scan
  per control (quadratic at the 16,384-hit registry cap
  with many distinct groups).
- Widgets text: config title/location/note/to-do cleaning
  caps in the same bounded pass (was clean-whole-field
  then cap); weather/card-title/agent-audit sanitizers
  bound examined chars, weather cap check is O(1) and its
  caller cap is clamped, card-title fallback is capped.
- Widgets system: /proc parsers refuse over-4 MiB inputs
  and over-long/over-field lines before collecting;
  loadavg/uptime refuse over-long input before splitting;
  cpu-count and net/dev dedup are indexed instead of
  quadratic linear scans; `read_snapshot` reads /proc//sys
  with hard byte caps and bounds the power-supply walk.
- Widgets shell/time: scroll offset refuses non-finite
  geometry (NaN panicked in `f32::clamp`); board health /
  compaction examine bounded widgets on forged over-cap
  boards; env offset parsing refuses over-long values
  before scanning.

### Fix-forward on #2412 review: folder-gap, RAR, quadratic, trash, PNG caps

AI-assisted. CAB/7z extraction charges the unreferenced
solid-folder gap against the extraction budget (and 7z
evicts folders after last use); RAR unknown-size decoding
caps output by the remaining extraction budget during
decode; `RootSet` depth filtering counts only `.` segments
and tracks depth incrementally, and collection root dedupe
sorts instead of comparing all pairs; trash emptying gates
deletion on its snapshot and rechecks pairing before orphan
sweeps; PNG text reads run under a cumulative decoded-text
budget with failed fields marked attempted, post-inflate
Latin-1/lossy expansion counted against the cap, and empty
values not suppressing a later non-empty value.

### Chief 1541 lane 5: Shell/Settings/Search/notifications/quicksettings

AI-assisted. No new dependencies; CI off.
Hostile-input bounds and foundation dedup, avoiding
concurrently edited host_next*/host_exec files entirely.
Semantics preserved except where a hostile input is now
refused or truncated by an explicit bound, noted below.

- Dedup to shared foundation helpers where body-identical:
  family-gate `now_epoch_secs`, Settings `json_str`,
  settings-env `utf8_len`, search `now_unix` and
  `canonical_i64`/`canonical_u64`, notifications
  `is_leap_year` now delegate to `foundation::time` /
  `foundation::text`.
- Toast XML escaping (Settings notifications and the
  notifications platform bridge) is single-pass instead
  of a five-replace chain, and XML-1.0-invalid control
  characters become U+FFFD instead of reaching LoadXml
  raw and rejecting the whole toast; tab/LF/CR stay.
- Accounts: `parse_passwd` bounds lines scanned (65,536)
  and row length, pulling fields from the iterator
  instead of collecting per row (colon-flood rows no
  longer allocate); `parse_admin_members` likewise, with
  a 10-digit gid bound and 4,096 members kept per group;
  `parse_effective_uid` bounds lines/fields/id length.
  `AccountsSettings::parse` only tracks known keys in
  its seen-set (unknown/credential-shaped keys are never
  ingested, and a unique-unknown-key flood no longer
  grows memory), bounds lines scanned and key length,
  and caps items scanned in family/email/agent-allowed
  list values before filtering.
- Search installed-apps: `parse_desktop_entry` and
  `parse_info_plist` enforce the 256 KiB entry cap in
  the parser itself (over-cap text refused whole, not
  parsed truncated), show-in environment matching
  streams the caller-supplied env list instead of
  collecting it into an unbounded set (a match at the
  end of either list still applies),
  and `xdg_data_app_dirs` keeps at most 64 roots with
  bounded segment length.
- Quicksettings probe: `parse_loadavg` refuses over-long
  lines before collecting fields, and `canon_u64`
  refuses digit runs past 20 without scanning them.
- Regression tests for every fix above
  (`chief1541_lane5b_tests` in each touched file).

### Chief 1541 lane 3: Mail/Calendar/Notes -- hostile-input bounds and quadratic fixes

AI-assisted. No new dependencies; CI off.

- Mail: extreme-instant arithmetic saturates instead of
  overflowing (mute/scheduled-send/follow-up deadlines,
  send-later presets, retention/leap33/leap34 ages,
  Autocrypt freshness, OAuth token expiry, outbox retry
  labels, IDLE tick, undo-send, template reminders);
  conversation-mute and thread-view preference
  deserializers bound line/root sizes before copying and
  stop scanning at their caps; duplicate scan no longer
  reports truncation at exactly the scan cap; focus queue
  indexes known correspondents once and waiting-on uses a
  borrowed reply set instead of cloning/scanning all
  references per sent message; template placeholder tokens
  are length capped and deduped via hash set, and
  subject/body are scanned without joining clones;
  template validation counts chars boundedly; OAuth
  `expires_in` digit runs are bounded; TNEF rejects
  impossible dates (Feb 31), RTF group nesting is
  depth-capped and the final
  blank-line collapse streams instead of allocating per
  line; IMAP THREAD `node_count` is iterative.
- Calendar: month/week/agenda views bucket occurrences
  by day in one pass (year view counts in one pass
  without cloning per cell) instead of rescanning per
  grid cell; agenda horizon caps at `MAX_AGENDA_DAYS`
  (366); drag snapping/planning saturates at i64
  extremes; ATTENDEE lines cap at
  `MAX_ATTENDEE_LINE_BYTES`,
  attendee/partstat examination caps at `MAX_ATTENDEES`;
  share-list text caps total/line/field bytes
  (`MAX_SHARE_TEXT_BYTES`/`MAX_SHARE_LINE_BYTES`/
  `MAX_SHARE_FIELD_BYTES`) with bounded error snippets,
  and grants refuse over-long fields; PARTICIPANT parse
  caps whole lines and write caps fields/extras; import
  apply enforces `MAX_IMPORT_PREVIEW_ITEMS` like
  classify does.
- Notes: editor undo/redo cursor restore clamps to a
  char boundary through the shared helper, history byte
  accounting saturates, and prefs selection/scroll
  resolution scans the sorted list without collecting a
  second id vector.

### Chief 1011/1111 cycles 2026-12-28 lane 2: Explorer/catalog -- hostile-input residuals

AI-assisted, Roshan-directed. No new dependencies; CI off.
Offline/headless evidence only; real-hardware proof owed.
Self-audit fix-forward on #2344 (including Remy's post-merge
request-changes: PDF shared generation-token memoization,
7z substream size-sum overflow, PDF /Size truncation past
u32, single-root trash prune root check) plus archive/
metadata/search/trash/thumbnail/catalog hostile-input
audit, resumed and completed in the 1111 cycle. Semantics
preserved except where a hostile input is now refused by an
explicit bound, noted below.

- Archives: 7z declared file/substream/digest counts must be
  backed by remaining header bytes before per-item vectors
  allocate; folder/substream stream-count and size sums are
  checked (repeated size sections must partition the folder).
  TAR sparse stored-size/chunk sums are checked and global
  pax sparse-map/path/linkpath re-expansion is budget-capped.
  ISO shared directory extents run under walked-record and
  entry-path-byte budgets. Encrypted ZIP extraction parses
  the central directory once instead of per entry. RAR
  listing is entry-capped and unknown-size extraction charges
  actual decoded bytes to the budget. CAB extraction decodes
  folders only to the furthest referencing entry and evicts
  after last use. XZ output is cumulatively capped across
  blocks/streams; bzip2/xz/zstd gained capped decoders used
  by DEB/RPM/single-file/7z-bzip2 paths so member budgets
  bind during decoding, not after materialization; XZ caps
  thread into the first filter and LZMA-alone gained a
  capped decoder for DEB/RPM, closing the unknown-size
  materialization residual. Extraction progress totals
  saturate.
- Metadata/preview: PDF xref subsection and object-number
  overflow are checked/saturating and `/Prev` cycles visit
  each offset once. EXIF copied value/blob bytes are budgeted
  against TIFF size; preview EXIF labels are first-wins with
  capped ASCII. PNG zTXt/iTXt values inflate under a 4 MiB
  tag cap and edits match keywords without inflating. Ogg
  tag reads stop after the comment packet and strict rewrites
  cap packet count. CFB duplicate streams/FAT sectors are
  deduped and FAT size is file-bounded. XML tag-name scans,
  font name decode, MP4 box guards, SVG slice boundaries,
  torrent totals, and Spotlight date slicing are bounded/
  saturating instead of quadratic or panicking.
- Search/index/collections: query term nesting is depth-
  capped, negated content phrases tokenize once, loaded-index
  arithmetic saturates, index roots count toward the path
  budget, collection evaluation dedupes/nests roots under an
  entry cap, collection roots are deduped/capped on parse,
  and `RootSet` handles prefix-only/empty roots, shallow-root
  depth probing, and duplicate roots without huge
  preallocation. Saved-search counts are exact and root-aware
  (no 100k-hit undercount), though still computed per visible
  row on draw.
- Trash/thumbnails: symlinked `files/`/`info/` parents are
  refused, prune identity binds type/file/dir counts and
  fails closed on truncated sizing, single-root apply checks
  candidate root, duplicate candidates are consumed, orphan
  purge rechecks pairing, and empty sweeps only its snapshot.
  Sort/fingerprint allocation is cached/streamed. Oversized
  thumbnail replacement drops the stale entry.
- Known residuals: trash pathname check-then-delete is
  narrowed but not quarantine/inode-bound; alias trash roots
  are not canonicalized; RAR4 VM-filter and solid-window
  quadratics and saved-search count caching remain for a
  later cycle.

### Chief 1411 lane 2: Mail/Calendar/Notes -- hostile-input bounds and quadratic fixes

AI-assisted, Roshan-directed. No new dependencies; CI off.
Semantics preserved except where a hostile input is now
refused or truncated by an explicit bound, noted below.

- Calendar: ICS/JSCalendar import warnings are formatted
  lazily under the existing cap with bounded snippets of
  attacker text (a ~1-4 MiB TZID/title no longer amplifies
  into gigabytes of dropped warning text); emitted
  parameter values are RFC 6868 caret-encoded; import/merge
  indexes the store once instead of rescanning per event,
  and attendee partstat lookup is indexed. Recurrence:
  duplicate BY values are deduped (describe() was cubic),
  BYDAY/BYMONTHDAY month candidates are computed as
  intersected day sets instead of rule-clone recursion,
  extreme years are never substituted and year arithmetic
  saturates. Scheduling: busy-slot search uses an indexed
  sweep proven against the scan form, and returned slots
  are capped. Tasks: dependency-cycle detection is indexed
  and duplicate back-edges stay linear. Store load now
  enforces the same per-event caps save does (256
  categories/reminders, 5,000 attendees/partstats, 10,000
  exdates/rdates) and refuses over-cap records by name
  instead of loading lists that can never re-save.
- Mail: filter-rule validation/evaluation is bounded on
  crafted oversize rule/condition/action sets with
  diagnostics; mbox import is capped during splitting
  (`parse_mbox_capped`, hostile Content-Length cannot
  over-allocate); POP3 listings cap during collection;
  snooze queue caps count and id bytes
  (`MAX_SNOOZED_MESSAGES`, `MAX_SNOOZED_ID_BYTES`); Sieve
  `:matches` glob matching is DP instead of backtracking
  (star bombs), `:contains` uses KMP, and captures cap
  before copying; S/MIME time parsing requires ASCII
  digits before slicing (multibyte zone panicked);
  fingerprinting multibyte input no longer panics.
- Notes: dedup candidate generation runs under a pair-work
  budget and merge plans enforce note/tag/line/attachment
  caps; ENEX import warnings are byte-bounded with bounded
  snippets; wiki-link resolution uses a shared title index
  (ambiguous ids shared, rename expansion capped at the
  body limit); markdown link/autolink scanning is indexed
  instead of rescanning per bracket; date picker crafted
  extremes saturate instead of overflowing; persist,
  reminder daemon, search, sync, transport, attachments
  and model paths cap counts/bytes before materialising
  and use saturating arithmetic on crafted values.

### Chief 1111 cycle 2026-12-28 lane 5: Shell/Settings/Search/notifications/quicksettings

AI-assisted, Roshan-directed. No new dependencies; CI
off; proof offline/headless, hardware owed. Closes
Remy's APPROVE-WITH-NOTES on #2356 (no must-fixes) and
continues the hostile-input audit. Semantics preserved;
ordering, first-wins, and error counts pinned with
`chief1111_*` tests.

- #2356 notes: clippy allowance back on `draw_inbox`;
  applet text overlay indexes an appended extra-prefix
  line under its derived (trimmed, pre-`=`) key, matching
  the old rescan for padded/`=`-carrying keys (registry
  overlay already rejects such keys, now pinned);
  accounts `parse_passwd` compacts tombstones so poison
  cycles cannot grow the slot Vec past ~2x the live cap,
  and settings `parse_passwd` only claims identities
  that could ever be accepted (claimed uids bounded by
  the accepted range); inbox stale-index pin asserts the
  miss outright; applet replay seen-set is
  contains-then-insert.
- Settings quadratics over pub/forged lists: gaming
  validate compat/game ids, input shortcut-id validate
  plus chord-grouped `conflicts()` (pair order kept),
  personalization pins/overrides, privacy app grants,
  scheduler first-copy-wins scans, explorer folder-view
  validate, notifications-settings allowed-app dedupe
  and folded profile-id index in validate.
- Bounded collection: gaming parse keeps only the first
  cap-many distinct compat/game profiles (what
  `normalized()` could ever keep) instead of
  materialising every list line; bundle `parse_history`
  rings the newest tail instead of collecting all lines.
- Apps `install_plan` is iterative: a hostile dependency
  chain no longer overflows the stack (20k-deep chain
  pinned; post-order/cycle/missing errors unchanged);
  plan restart/size use a first-per-id index.
- Shell surfaces: workspace placement diff indexes,
  tray-prefs seen/order sets, Start order rebuild
  pin/folder indexes, launcher/Start/recommended
  exec/name indexes with dedupe sets (recommended pushes
  stop at the display limit they truncated to), and the
  notification panel first-position index.
- Config-editor import: seen-set duplicate check and a
  single sort, replicating `set()` checks exactly
  (corrupt first copy still lets a valid twin in).
- Notifications: D-Bus session-bus address key dedupe is
  a hash set; admin-group poison markers are a set.
- Checked and left (already capped/indexed): applet
  plans/probes bounded refusals, smart-folder validate,
  tray D-Bus registry, digest/center models, search
  index error paths, quicksettings persist/model.

### Chief 1111 cycle 2026-12-28 lane 3: Backup/Office/Store hostile-input audit

AI-assisted, Roshan-directed. No new dependencies; CI off.
Hostile directly constructed / crafted-import inputs now
refuse, saturate, or read the smaller domain instead of
panicking, wrapping, or scanning declared ranges; every
fix pinned by a test.

- Backup: JSON `\uXXXX` decoding is linear (direct slice,
  not per-escape `skip`); catalog refresh validates before
  pattern matching; queue/media/restore totals saturate,
  restore deltas widen-and-clamp, quiet-window arithmetic
  cannot underflow; directly constructed time-zone offsets
  clamp to the valid range instead of panicking in
  `abs()` / overflowing the DST addition.
- Office sheet: over-cap directly constructed Formula CF
  rules are refused in `cf_match_count` (closing the
  #2359 disclosed gap; lint does not call them stale),
  at-cap counts stay exact with a bounded translated-text
  memo (volatile `RAND` never memoizes); AutoFilter is
  bounded to the Excel grid on install, read, export, and
  own-format save, and shifts with row/column insert and
  delete; `range_stats` reads the cache for huge
  rectangles; cumulative formula expansion is capped
  (SUM/SUMPRODUCT/TEXTJOIN); CF percent/percentile/num
  thresholds revalidate; `insert_row` at row `u32::MAX`
  is a no-op instead of wrapping; CSV import streams
  fields bounded to the grid and 1M non-empty cells.
- Office regex: group-nesting and matcher-depth caps,
  iterative single-char repeats and literal runs, so
  hostile patterns/text error instead of overflowing the
  stack; zero-width repeats keep general semantics.
- Office import/own-format: PPTX duplicate slide parts
  refuse and PPTX/ODP shapes are cumulatively capped;
  CRABDECK/CRABDOC readers gain 64 MiB input and
  slide/shape/chart-point/block/run/table-cell count caps;
  chart specs revalidate forecast/intercept/error bounds;
  `i64::MIN` thresholds refuse via `unsigned_abs` (CF
  manager, solver, sparklines); UNIQUE/MODE.MULT use hash
  indexes preserving first-appearance order.
- Store: bundle apply-update checks the paid total before
  mutating (no wrap-to-zero, book unchanged on refusal);
  gift-code length refuses before scanning; preorder
  reserve/release revalidate the offer (deposit over
  price refuses); review summary and update-scheduling
  findings no longer panic on directly constructed
  invalid stars/windows; auto-update next-window scan is
  computed once per plan, not per deferred update.
### Chief 1241 lane 5: Compat/installer/recovery/redact hostile-input audit

AI-assisted, Roshan-directed. No new dependencies; CI off.
Offline/headless proof only; real-hardware proof still owed.
Semantics preserved except the hostile-input refusals noted.

- Compat mimeapps: duplicate lookup indexed (was quadratic
  on crafted files), handler lists capped at 64 (past the
  cap the entry is poisoned whole), MIME keys over 255
  bytes refused.
- Compat gaming import: profile/game caps bind at insertion
  (totals still named in the cap error), duplicate and
  reference checks indexed, error collection capped at 128
  with a dropped-count summary.
- Installer manifest: rendered-manifest verification
  refuses text over 1 MiB before hashing.
- Installer shadow crypt: verification refuses presented
  `rounds=` above 2,000,000 without hashing (a crafted
  entry at the libxcrypt maximum was a CPU denial of
  service); caller-chosen hashing counts unchanged.
- Recovery prefs: poisoned-key and serialize duplicate
  tracking indexed (was quadratic on crafted prefs).
- Redact: consumer extra keys bounded to 256 keys of at
  most 128 normalised characters, duplicates collapsed,
  over-bound keys ignored like too-short keys; the
  normalisation scan itself is bounded.

### Chief 1141 cycle 2026-12-28 lane 1: Agent/auth/security hostile-input audit

AI-assisted, Roshan-directed. No new dependencies; CI off.
Offline/headless proof only; real-hardware proof still owed.
Semantics preserved except the hostile-input refusals noted.

- Audit sequence exhaustion: the entry that takes seq
  u64::MAX is recorded once, then recording stops and the
  sticky audit error gates new work instead of minting
  duplicate MAX seqs; a persistent log whose head is already
  MAX fails closed at attach. `set_audit_file` is setup-time
  only (once, before any entries): re-attaching no longer
  resets next_seq into duplicate seqs or silently drops the
  previous sink.
- Quarantine: `QuarantineStore::default()` now matches
  `new()` (derived Default minted id 0, the failure sentinel,
  and serialized a registry its own parser refuses);
  publicly pushed entries with id 0 or u64::MAX no longer
  serialize into an unreadable registry.
- Confirmation tokens: issuing near i64::MAX refuses with
  InvalidTtl instead of saturating expiry into a record
  already expired at its own issuance instant.
- TOTP percent-decoding rejects "%+1"-style escapes
  (from_str_radix accepted a leading '+' as hex).
- Quadratic scans removed: grant sanitization dedupes via
  HashSet (order preserved), lock readout counts emitted
  chars incrementally, and approval blockers apply the
  1200-char arguments cap before the duplicate-key JSON
  scan, so oversized manually built views cannot force
  quadratic work (still blocked, as too long).

### Chief 1141 lane 3: task-manager / shell-dll / TLS hostile-input audit

AI-assisted, Roshan-directed. No new dependencies; CI off.
Nearby JNI audited clean (no changes). TLS fixes are in the
quarantined non-default `prototype` feature.

- Task manager: injected/oversized state is capped at every
  ingestion and export boundary (agent strings, tracker rows,
  history, report listings, CSV/JSON, tree prefs, affinity
  presets); quadratic scans removed (passwd duplicates,
  net/disk dedupe, history prune, XML entity decode, .lnk
  extra-data signatures, findings formatting); boundary
  arithmetic saturates (selection/scroll deltas, CPU list,
  state totals, capped reads); BOM .desktop toggle and
  entity-spelled plist `Disabled` keys no longer report
  success without taking effect.
- Shell DLL: VP8L periodic-transform scan now has a 2 MiB
  per-file aggregate budget across chunks/frames (was
  ~625M scan iterations from ~2,000 crafted VP8L chunks
  in one RIFF); exhaustion refuses rather than skipping.
- TLS prototype: failed SPKI classification is cached
  (serial-varied duplicates no longer re-pay point
  validation); EKU OID count capped at 64 and extension
  count at 128 with hash-set duplicate checks (was
  quadratic on a ~60 KiB EKU value); server chain shape
  caps are checked before parsing chain certs.

### Chief 1141 cycle 2026-12-28 lane 2: launcher/login/lock/wm hostile-input audit

AI-assisted, Roshan-directed. No new dependencies; CI off.
Offline/headless proof only; real-hardware proof still owed.
Semantics preserved except the hostile-input refusals noted.

- Launcher: search refuses >32 distinct tokens whole instead of
  silently widening results; category/slug caps bind before and
  inside expansion; discovered working_dir capped/spoof-checked;
  name folds capped; Windows-component reasons fully deduped;
  env-var expansion output capped at the command ceiling;
  parser size caps precede content scans; launch display bounded
  by plan ceilings with redaction judged before the cap; preview
  tokens wrap past u64::MAX skipping zero/live tokens.
- Login: identity length checked before whole-string scans;
  remembered lookups reject over-cap values unscanned;
  lexical_normalize no longer quadratic on deep `..` runs;
  disambiguated labels stay unique through collision chains at
  the length cap; identity sort uses a cached key.
- Lock: batch/agent label disambiguation no longer clones the
  skeleton set per row (quadratic at the shown cap); forged
  node-id char counts bounded.
- WM: persist serialize/deserialize membership checks are hash
  sets, not quadratic scans at restore caps; EWMH and Wayland
  sync refuse forged over-cap MRU/z (Wayland: all collections)
  whole and quarantine refused upserts instead of counting a
  stale twin as synced/focusable; workspace/monitor resolution
  refuses over-cap forged collections unscanned; retile_all
  caps distinct forged workspaces; framebuffer geometry
  validates scale and clamps dimensions/pixels.
- 26 new chief1141_* boundary tests pin the fixes.

### Chief 1111 cycle 2026-12-28 lane 1: Browser hostile-input audit

AI-assisted, Roshan-directed. No new dependencies; CI off.
Offline/headless proof only; real-hardware proof still owed.
Semantics preserved except the hostile-input refusals noted.

- Counter exhaustion: extension tabs seed/decode/replace at
  i64::MAX no longer panics or wraps into reused ids
  (allocation preflighted, no partial mutation); reading
  list and restore stores renumber crafted u64::MAX ids on
  load and refuse allocation at the exhausted sentinel
  instead of reusing MAX as a duplicate; bookmarks/downloads
  likewise refuse at MAX. Reload count saturates.
- Web storage load is O(1) accounting per line (was quadratic
  rescanning the origin per line) and charges duplicate keys
  by delta only; total entry count capped at 262,144 on load
  and set so empty entries cannot grow unbounded.
- Site-isolation key parses the URL: IPv6 origins no longer
  all key to "https://[", userinfo/case no longer pollute the
  key, opaque (file/data) origins key per-URL by hash.
- Public suffix: a single label ("com", "localhost") is a
  public suffix (cookie Domain= supercookie gate), and empty
  interior labels ("co..uk") are invalid, not collapsed.
- URLPattern: concrete host percent-decodes exactly once
  ("example%252ecom" no longer matches "example.com");
  over-u32 port digit strings are rejected instead of
  canonicalizing to port 0.
- Transport security truncations fail closed: Referrer-Policy
  scans all tokens (last recognized wins past 16 junk tokens),
  padded X-Frame-Options DENY is honored, and an over-cap
  Permissions-Policy denies the sensitive default-self
  features instead of dropping a late restriction.
- Header injection: multipart part Content-Type and boundary
  are validated at the encoder (invalid values fall back,
  never interpolate CR/LF); WebSocket request head strips
  control characters from key/origin/cookie.
- Favicon candidates are byte-capped per URL (data: by the
  icon cap, others 8 KiB), not count-only. Download
  unique_path sanitizes its filename itself, so a hostile
  "../x" cannot escape the target directory via the public
  API. Autofill profile deserialize bounds scan and value
  length; IPv6 loopback origins allow autofill again and
  userinfo cannot spoof localhost. DOM arena shadow/template
  allocation respects the node cap; picker directory listing
  caps at 10,000 entries. Follow-up from the same audit:
  autofill loopback judged on the parsed host (userinfo/
  backslash spellings cannot spoof it), snapshot form-secret
  filter judges the cleaned name/label it stores, local-search
  host rules see through userinfo/port, HTML entity decoding
  searches only the entity window (was quadratic), empty
  Service-Worker-Allowed no longer widens scope to root, and
  service-worker hex decode is byte-wise (non-ASCII crafted
  state panicked on a UTF-8 boundary).
  Editor focus cycling saturates on crafted extremes. JS
  lexer line continuations accept every LineTerminator
  (CR/CRLF/U+2028/U+2029, not just LF), and header entry
  lists built from the network/construction cap entry
  count at `MAX_ARRAY` like the `append()` method.

### Chief 1011 cycle 2026-12-28 lane 4: Backup/Office/Store -- #2340 fix-forward

AI-assisted, Roshan-directed. No new dependencies; CI off.
Fix-forward for Remy's post-merge REQUEST CHANGES on
#2340 (comment 8154234011); semantics preserved except
where a hostile directly constructed input is now
counted/refused correctly instead of wrapping, noted
below.

- Office defined names: the overlap audit no longer
  scans the whole active set per step. It sweeps by
  column with the active set indexed by row-lo in a
  segment tree augmented with maximum row-hi, expiring
  by column-hi from a min-heap -- O((n + reported
  pairs) log n) on disjoint ranges, where the old
  peak-axis sweep was quadratic on 2N single cells (N
  across row 1 plus N down one far column) and
  N^1.5 on a k-by-k grid. Both shapes pinned, plus
  real overlaps buried in a grid. The peak-estimate
  `hi + 1` is gone with the axis choice.
- Office sheet: `declared_range_cells` widens before
  subtracting/adding and saturates the product, so a
  directly constructed full-width rule
  (`lo=(0,0)`, `hi=(u32::MAX,0)`) no longer wraps to
  area 0 and skips CF/DV. Same-class u32 span sites
  widened: CF/DV add paths (quiet variants included),
  DV list-range shape check, clipboard copy/fill,
  chart series extraction, agent pivot/chart range
  bounds, ODS range materialisation bound, and
  formula ROWS/COLUMNS/INDEX/array/IFS geometry over
  directly inserted named ranges, and `CellAddr::name`
  at the coordinate extremes. Full-width spans
  now refuse at the caps instead of wrapping under
  them.
- Office DV: `dv_invalid_cells` counts absent
  forbids-blanks cells by rectangle-union area
  (segment-tree sweep) minus present cells, and
  generates only the first `limit` row-major
  addresses, so a forbids-blanks rule over a huge
  declared range no longer scans its whole range.
  The returned subset is the row-major first `limit`
  on every scan path (collect, sort, truncate), not a
  scan-order subset. List-range membership, dropdown
  choices, and the lint blank-source check read the
  smaller of declared range and value cache. The
  displaced `dv_invalid_cells` doc comment is
  restored. Known remaining gap, unchanged: an
  over-cap directly constructed Formula CF rule
  still scans its declared range in `cf_match_count`
  (add-path rules are capped).
- Store/backup percents: download-queue `percent` and
  target-health `used_percent` divide in u128 instead
  of saturating the u64 product first (a hand-built
  u64::MAX/u64::MAX entry read 1%, now 100%).
- Pins strengthened per the review notes: DV
  outside-exclusion now uses values actually invalid
  under the rule; pivot row percents are asserted on
  each row's own line in both renderers (swap-proof);
  region-pricing variance boundary is pinned above
  the old u64 overflow point. The chief 0741 lane-4
  changelog sheet bullet is reworded to disclose its
  Formula CF and forbids-blanks exceptions, and its
  truncated region-pricing bullet is completed.
### Chief 1011 cycle 2026-12-28 lane 1: Browser -- Remy #2338 fix-forward, hostile-input audit

AI-assisted (Muse chief lane), Roshan-directed. No new
dependencies; CI off. Fix-forward for Remy's post-merge
REQUEST CHANGES on #2338 (comment 8154295453), plus the
continued hostile-input audit of `crates/crabby-browser`.
Semantics preserved except where a hostile input is now
refused by an explicit bound, noted below.

- Find-in-page: the match cap now binds retained
  (post-whole-word-filter) matches; whole-word is decided
  inline, so a run of intra-word matches no longer hides a
  later standalone match.
- Declarative net request candidate index: the out-link
  walk breaks at an already-stamped node (its chain was
  stamped with it), ending per-position chain walks for
  nested-suffix literals. Host-suffix probing only
  lowercases/hashes suffixes short enough to be a bucket
  key. `apply_substitution` enforces the template cap
  itself and refuses crafted out-of-range group ranges.
- Reader extraction rewritten single-pass: no more
  whole-document lowercasing per dropped element or
  per-paragraph rescans (both quadratic); nested chrome
  no longer leaks, unclosed final block keeps its text.
- Menus: exhausted-sequence state round-trips across
  extensions (restore no longer trips create's counter
  guard); auto-id allocation checks a set, not a scan per
  candidate.
- Session: `MAX_TABS` binds every live path (new tab,
  open, duplicate, restore-closed), returning `None` at
  the cap without consuming a closed tab.
- Content-script planning: candidate+skipped
  materialization is bounded before generation
  (`MAX_PLAN_CANDIDATES`); past it the plan refuses whole.
- Reporting: total endpoint-group/NEL-policy caps across
  origins, hand-built groups re-validated at registration,
  report-id counter reserves `u64::MAX`, persisted stats
  saturate instead of panicking.
- Notifications: total stored-byte budget keeps issued
  state reloadable; generated-id exhaustion refuses
  instead of looping; permission map capped with a named
  refusal.
- Download queue: over-limit candidates are no longer
  URL-preprocessed or allowed to claim target filenames.
- Permissions-Policy: a sensitive feature's restriction
  evicts a junk member instead of being dropped at the
  feature cap.
- Pins: install `audit_dropped` saturation and decode
  wording; bookmarks/downloads crafted `next_id` decode
  refusal (already sound, now pinned). 15 new
  `chief1011_*` tests; full crate suite offline:
  1,182 lib + 21 bin passed, 1 ignored. Headless/offline
  proof only; hardware proof still owed.
### Chief 1011 cycle 2026-12-28 lane 5: Shell/Settings/Search/notifications/quicksettings -- review notes closed, parser quadratics

AI-assisted, Roshan-directed. No new dependencies; CI off.
Closes Remy's post-merge notes on #2337 and continues the
same hostile-input audit. Semantics preserved throughout;
ordering, first-wins and dropped/error counts are pinned.

- Pins added: registry `replay_overrides` first-row-wins,
  sound `device_by_id` duplicate-id first-wins (through a
  validate path that actually checks devices, both ways),
  controller exact-name dedupe (case variants kept), and
  the notifications inbox stale-index revalidation, now a
  pure `indexed_notification` helper the draw path calls.
- Empty-stored prunes (launch history, taskbar pins, jump
  lists) return without walking the installed list; the
  registry text-overlay, registry replay, applet
  text-overlay and sound device indexes are only built
  when something will consult them.
- CUPS/mimeapps dedupe is contains-then-insert, so a
  duplicate line allocates nothing. Wording corrected: the
  tray sigma sweep pins classification against the std
  probe for every char in its ranges and stream folding
  for the non-spoof, non-whitespace subset; the
  search-history cap is now asserted, not just claimed.
- Same-class quadratics fixed: applet `text_overlay_known`
  first-line index (appended extra-prefix lines stay
  findable), applet replay seen-set, accounts passwd
  indexed live set with tombstones (poison frees the name,
  not the uid; cap counts live entries), settings passwd
  bounded collection (512 smallest uids, no
  cap-after-collect), scheduler indexed id grouping, and
  seen-sets in the accounts/multitasking/storage/
  personalization/time-language/system-update/network/
  privacy/remote/search settings parsers, `parse_ip_brief`,
  `parse_timedatectl_show`, `parse_os_release`, display
  validation, and taskbar primary-click window dedupe --
  all places unknown or forged entries were inserted into
  a Vec and rescanned per line/row.

### Chief 0741 cycle 2026-12-28 lane 2: Explorer/catalog -- XMP/PDF quadratics, collections, trash prune

AI-assisted, Roshan-directed. No new dependencies; CI off.
Fix-forward for the post-merge reviews of #2307 and #2314.
Semantics preserved except where a hostile input is now
refused by an explicit bound, noted below.

- PDF XMP: unclosed or nested-empty managed elements no
  longer rescan the remaining packet per repeat. A per-field
  covered span skips same-field elements nested inside an
  element whose raw value was empty (attribute forms still
  run; an entity split across the nested boundary is not
  covered), and a total element-value work cap backstops
  shapes the covered span cannot prove empty (repeated
  invalid trackNumber nesting) -- past the cap element forms
  are skipped, attribute forms still apply. Entity decoding
  no longer rescans the tail for every `&` when no `;`
  exists.
- PDF object lookup: whitespace/comment skipping in the
  header probe memoizes skip outcomes and comment/whitespace
  intervals instead of a one-entry comment cache, so probes
  embedded in a comment followed by a second long comment
  (or a long whitespace run) stay linear. Confirming
  matching-but-malformed candidates (dictionary parses,
  `endstream` searches, metadata inflation) now runs under
  a total work budget (a multiple of file size plus slack);
  exhausting it is an error propagated to the caller --
  catalog reads report XMP unreadable rather than absent,
  and fresh-object allocation refuses rather than risk a
  colliding number. Object-number allocation no longer
  overflows at the u32 limit.
- Collections: root membership is hybrid -- few roots keep
  the exact `starts_with` scan, many roots probe an ancestor
  hash set with no dotted-root special case (`..` roots are
  ancestors of paths spelled through them). This avoids
  both results x roots and the ancestor-hashing depth
  regression for few-root collections. Shared by core
  evaluation and the saved-search result count. Known gap:
  a Windows prefix-only root (`C:`) can miss in the
  many-roots path.
- Trash prune: each candidate is revalidated live
  (single-item `.trashinfo` re-read plus payload re-size)
  immediately before deletion, in both single- and
  multi-root apply. An item changed after an earlier
  candidate in the same plan, or since review, fails as
  changed instead of deleting against a listing snapshot;
  no listing error is cached across candidates.
- Thumbnail cache: `invalidate_path` uses a path-to-variants
  index, O(variants) instead of O(slots) per call.
- ZIP/7z notes: the ZipCrypto central-directory reservation
  is bounded by the file size as well as the declared
  directory size; 7z pack-size/offset sums saturate instead
  of overflowing on hostile u64 sizes.
- Claim corrections: FLAC repeated-key dedup only skips the
  trim scan/retention (entries are already decoded); Ogg
  dedup is before lossy decoding but after raw-entry
  materialisation.
### Chief 0741 cycle 2026-12-28 lane 4: Backup/Office/Store -- wave-admission fix and quadratic/overflow bundle

AI-assisted, Roshan-directed. No new dependencies; CI off.
Seeds the Remy post-merge must-fixes on #2321 first;
semantics preserved except the wave-admission bug below,
where the old (pre-#2321) refusal/blocked behaviour is
restored.

- Backup job deps: blocked and dead entries no longer leak
  into wave placement (a disabled job could be scheduled
  while a runnable job was silently omitted, and a dead
  duplicate-folded-name twin could be scheduled instead of
  refusing); ready admission gates on runnable-and-not-dead
  with a retain-filter before each batch. Dependency dedup
  and satisfied-name dedup use order-preserving hash sets
  instead of quadratic `contains` scans.
- Backup shared store: the retire chunk index is built
  only when retirement was requested.
- Office sheet: conditional-formatting aggregates
  (`cf_numbers`, duplicate match/frequency, match count)
  and data-validation invalid-cell scans iterate whichever
  domain is smaller -- declared range area vs value cache /
  cell set -- so a tiny rule on a huge sheet no longer
  scans every cached cell, and a directly constructed
  whole-grid rule cannot force a grid scan for those
  aggregates. Two disclosed exceptions at the time: an
  over-cap directly constructed Formula CF rule still
  scanned its declared range in `cf_match_count`, and a
  forbids-blanks DV rule still scanned its whole declared
  range (bounded only by the add-path cap); both are
  addressed for DV in the chief 1011 lane-4 entry above,
  the Formula CF gap remains. Row-major order (float
  sums) and empty-cell semantics unchanged; inverted
  ranges count nothing.
- Office defined names: same-sheet overlap audit sweeps
  the axis with the smaller peak active set instead of
  pairwise checks; overlap lines keep global entry order.
- Office pivot: percent-of-total rendering passes the row
  index instead of a per-cell pointer scan (quadratic in
  rows x cells).
- Store download queue: over-cap eviction drops the oldest
  terminal records in one retain pass instead of
  position+remove per eviction (quadratic on a hand-built
  over-cap queue); the full-queue error and its dropped
  terminal records are unchanged.
- Store region pricing: converted estimates saturate
  instead of wrapping for hand-built huge price/rate, and
  the variance check compares in u128 (exact +20%
  boundary preserved at huge magnitudes).
### Chief 0741 lane 3: Mail/Calendar/Notes -- #2315 residuals + next quadratic bundle

AI-assisted (AI:X chief lane, Muse), Roshan-directed.
No new dependencies; CI off. Closes Remy's post-merge
APPROVE-WITH-NOTES residuals on #2315; semantics
preserved except the explicit ENEX warning bound
below.

- `crabby-calendar`: dependency-cycle DFS checks the
  64-cycle cap before any path work and dedupes by
  hashing the borrowed stack slice, cloning strings
  only for an accepted cycle (discovery order and cap
  unchanged). EXDATE/RDATE lines merge into the sorted
  target by binary search + linear merge instead of
  rebuilding a hash set and re-sorting per line (task
  and availability). Monthly BYDAY candidate days are
  computed arithmetically over unique entries instead
  of scanning the month per (possibly repeated) entry.
  Meeting-slot search indexes each attendee's busy
  periods once (segment tree over maximum end, hard
  start/end sets for the packing bonus) instead of
  scanning every period per candidate; overlap sums
  and scores match the scan.
- `crabby-mail`: the MODIFIED binary-search partition
  debug-asserts its sorted-input invariant. Sender
  allow/block lists stay sorted by insertion point and
  `verdict()` binary-searches them instead of scanning
  up to 1024 rules per message (precedence and cap
  unchanged). Reply-template unknown-placeholder
  dedupe is a seen-set, first-occurrence order kept.
- `crabby-notes`: conflict-copy prefix cache is
  single-entry (no unbounded per-prefix retention) and
  still cleared by every `record`; `record` probes
  with borrowed keys instead of cloning the sync id
  into existing entries; conflict-copy dedupe hashes
  without cloning the candidate note and skips
  candidates failing cheap necessary conditions.
  Batch import (markdown, markdown+attachments, ENEX)
  shares notebook/first-note-position indexes instead
  of rescanning the store per imported note, keeping
  first-match and allocated-id-collision behaviour.
  Notebook names resolve through a first-wins index in
  batch export, search-index build, and metadata
  search. Note-health detail strings format lazily
  and broken-link title resolution is indexed, both
  stopping at the existing row cap. ENEX import/export
  warnings cap at 1000 kept verbatim plus one
  suppressed-count summary (previously unbounded:
  title-interpolating warnings were an amplification
  vector); small inputs keep exact text and order.
- 12 new `chief0741_*` pinning tests (cycle order/
  duplicates, duplicate EXDATE lines, BYDAY extremes,
  busy-index vs scan verdicts/scores, sender-list cap,
  template placeholder order, ENEX warning budget,
  health cap/first title, batch-import notebook/
  collision, search duplicate notebook id, single-
  entry prefix cache).

### Chief 0841 lane 1: Browser -- #2332 fix-forward + hostile-input audit

AI-assisted (AI:X chief lane, Muse), Roshan-directed.
No new dependencies; CI off. Fix-forward for Remy's
post-merge REQUEST CHANGES on #2332 (comment
8151611575), plus a same-class audit bundle in
`crates/crabby-browser/**`.

- Extension background: `u64::MAX` generation is reserved,
  never issued. Wake from `MAX - 1` now refuses
  (`GenerationExhausted`) instead of issuing a generation
  `encode_state` wrote but `decode_state` rejected whole,
  losing every tracked extension on restore. The refused
  state and the last issuable generation (`MAX - 1`)
  both round-trip, pinned by test.
- Counter exhaustion coherence, same class: install-flow
  audit seq, menu sequence/auto-id, bookmark ids, and
  extension-download ids reserve their max value.
  Crafted state at the boundary no longer panics
  (debug) / wraps to a duplicate (release) / overwrites
  a live bookmark node; exhaustion refuses fail-closed
  (install audit entries drop, accounted in
  `audit_dropped`) and issued state always round-trips.
- Declarative net: `regexSubstitution` templates cap at
  2,048 chars at parse, and substituted output caps at
  16,384 chars with checked precomputation -- repeated
  whole-URL capture references fail closed (empty
  target) instead of amplifying to gigabytes or
  truncating a redirect. Candidate-index hits dedup by
  generation stamp as they arrive and each automaton
  node's outputs emit once per request, so 30k rules
  sharing one literal over an 8k URL no longer build a
  ~245M-entry raw hit list.
- Find-in-page: whole-word checks use the match's actual
  end offset (case folding changes byte length; Kelvin
  sign queries panicked slicing by query length).
  Case-insensitive search is KMP-linear instead of
  quadratic on repetitive text/query pairs, and retained
  matches cap at 100,000.
- Webfonts: `font-weight` range parsing examines at most
  4,096 tokens and stops after two numbers instead of
  collecting/lowercasing every token in a hostile value.

### Chief 0741 cycle 2026-12-28 lane 5: Shell/Settings/Search -- tray U+037A sigma fold, next quadratic bundle

AI-assisted, Roshan-directed. No new dependencies; CI off.
Semantics preserved (first/last-wins, order, error wording
and order exact) except where noted.

- Quick settings tray search (Remy REQUEST CHANGES on
  #2319): U+037A GREEK YPOGEGRAMMENI is case-ignorable for
  the Final_Sigma rule despite its Lowercase property, but
  the Greek fast path classified it as plain cased, so
  `ΑΣ\u{037a}` missed query `ας` and `\u{037a}Σ` false-matched
  `ς`. It is now classified case-ignorable explicitly (the
  only char in the fast-path ranges the std probe disagrees
  with), all three shapes are pinned, and a sweep pins
  stream-vs-`str::to_lowercase` equivalence over every char
  in/around the ASCII, combining+Greek, and Greek Extended
  fast-path ranges. The sigma probe cache is a hash map
  instead of a linear-scan Vec.
- Notifications: batched digest purge now pins the
  paren-containing app-id case (and a suffix look-alike that
  must not purge); the inbox draw revalidates the indexed
  notification id so a stale per-frame index misses instead
  of drawing the wrong card if the center is ever mutated
  mid-draw.
- Shell prunes: pin-store, jump-list, and launch-history
  prune scan the installed list once against the small
  stored-id set instead of allocating a cleaned String per
  installed id and rescanning it per stored entry
  (padded-entry matching and removed order unchanged;
  empty installed list still prunes all pins/jump lists and
  no launch history).
- Settings registry: text overlay indexes the first line
  per key once (extended on append) instead of two linear
  split-scans per uncapped settings-file override, and
  override replay indexes rows by id; first-line
  replacement, unknown-key append order, and
  bool/percent/slug translation unchanged.
- Settings snapshot parsers: CUPS printers, mimeapps
  defaults, and game controllers dedupe through a seen-set
  instead of a per-line scan of the output (file-size caps
  did not bound unique-entry counts); first occurrence
  wins, order/case-sensitivity unchanged.
- Sound/devices settings: duplicate-key detection in the
  sound state parser and validator (canonicalised indexed
  keys, per-repeat duplicate errors) and the devices
  parser (prefixed/bare alias, first value wins) uses
  seen-sets instead of Vec scans; sound validation indexes
  devices by id instead of a find per per-app entry.
- Search: history parse maintains folded forms in a set
  instead of refolding every entry per candidate line
  (duplicate-heavy planted file); history/permission
  retention prune cutoffs saturate instead of overflowing
  on a backdated clock; desktop-entry OnlyShowIn/NotShowIn
  checks membership in an environment set instead of a
  list-by-environment nested scan (matches past any count
  still apply).
- Pinning tests: new `chief0741` tests in tray, taskbar
  pins, core, settings registry, settings snapshot, sound,
  devices, search overlay, settings search, and installed
  apps, plus the extended final-sigma and batched-purge

### Chief 0741 lane 1: Browser -- #2317 fix-forward residuals

AI-assisted (AI:X chief lane, Muse), Roshan-directed.
No new dependencies; CI off. Fix-forward for Remy's
post-merge REQUEST CHANGES on #2317 (comment 8150169787);
record correction: #2317's PR body described the
Backup/Office/Store lane-4 bundle, not the browser
diff that merged -- this entry and the fix-forward PR
body carry the actual browser-crate evidence.

- Print: page ranges collect clipped intervals, sort and
  merge them, and expand only merged coverage. Repeated
  wide ranges ("1-100000" x 100000) no longer iterate
  pages x repeats behind a seen-set; expansion is bounded
  by the page total. Per-part validation order unchanged.
- Web Animations: sampling before the first keyframe
  offset (or with unbracketed/non-finite offsets) holds
  the first point instead of showing the end value. The
  512 distinct-property cap counts all declarations, not
  only the first 128 per frame, so one frame carrying
  >512 distinct properties is refused.
- Structured clone: `byte_size()` counts Vec/String/byte
  buffer *capacity* (node table, array/set items,
  object/map/form tuple slots included), not length, so
  a huge-capacity graph holding one value no longer
  passes a cap enforced through it.
- Pickers: `next_enabled` normalizes `delta` with
  `rem_euclid` before stepping, so `isize::MAX`/`MIN`
  cannot overflow. The file-picker `accept` filter now
  dedupes and caps distinct tokens at 256 (over-long
  tokens ignored) and indexes extension/MIME/wildcard
  kinds, so matching a file is set lookups instead of a
  tokens x files scan; tokens past the cap match nothing.
- Extension background: generation increment is checked,
  never saturating -- at `u64::MAX` the wake is refused
  (`GenerationExhausted`) and state decode rejects
  `u64::MAX`, so a stale incarnation's completion cannot
  match a later one reusing the same token.
- Site data: refusal truncation is reported, not silent.
  `normalize_entries` returns the omitted-refusal count
  and `UsageReport`/`CleanupPlan` carry `refused_omitted`,
  so a truncated refusal list is distinguishable from a
  complete one. Entries past the cap are still refused.
- Webfonts: `unicode-range`/`src:`/`font-family` values
  examine at most 4096 parts (invalid parts past that are
  ignored fail-closed instead of all being split and
  allocated), over-long range parts are skipped without
  copying, family stacks cap at 64, `src:` candidates cap
  their `(...)` group walk, and a directly constructed
  `FontFace` scans at most the parse caps (1024 ranges,
  32 sources) in matching/source preference.

### Chief 0641 cycle 2026-12-28 lane 1: Browser -- hostile-input and quadratic bundle

AI-assisted, Roshan-directed. No new dependencies; CI off.
Semantics preserved except where a hostile input is now
refused/coalesced by an explicit bound, noted below.

- Web Animations: zero duration x infinite iterations no
  longer yields NaN progress that panicked sampling
  (page-triggerable via `element.animate`); NaN progress
  samples empty and the segment lookup is fallible.
  `properties()` uses a membership set, sampling builds
  per-property points and base values in one pass instead
  of rescanning every frame per property, effects refuse
  over 512 distinct animated properties, and the
  finish/cancel event queue caps at 1024 (a synchronous
  play/cancel loop previously grew it unboundedly; excess
  events coalesce).
- Webfonts: `unicode-range` caps at 1024 ranges and `src:`
  at 32 candidates per face (matching scanned ranges per
  codepoint, so 100k ranges made matching quadratic).
- Structured clone: `byte_size()` counts the full
  `CloneData` slot plus heap bytes with saturating sums;
  it previously undercounted resident size several-fold,
  so caps enforced through it admitted oversized graphs.
- Site data: the refusal list caps at 4096 records and
  over-bound inventories stop scanning once it fills;
  site origin counting is one pass instead of
  sites x origins.
- Print: page-range dedupe uses a seen-set (repeated wide
  ranges were quadratic); PDF rendering pairs pages with
  their numbers so a selected 0 no longer underflows and
  out-of-range selections no longer shift footer page
  numbers; header/footer escaping and title trimming are
  hoisted out of per-page/per-paragraph loops (replaced
  counts unchanged).
- Local search: result extraction bounds examined anchors
  (1000) and title source bytes (16 KiB); nested-anchor
  soup whose titles collapse under 3 chars previously
  re-stripped the shared tail per anchor, quadratic in
  page size.
- Pickers: `next_enabled` terminates for delta 0 or a
  delta sharing a factor with the option count (previously
  an infinite loop); `dropdown_scroll` saturates on a
  hostile highlight; the `accept` filter parses once per
  directory listing instead of per file.
- i18n: the chrome message catalog builds once
  (`OnceLock`) instead of 700 hash inserts per label
  lookup per paint.
- Web APIs: base64 decode enforces its size cap while
  collecting instead of copying the whole over-cap input
  first (whitespace and trailing-`=` rules unchanged;
  over-cap now reports the cap before a bad remainder);
  `btoa` enforces the encoded-size cap before allocating.
- URLPattern: dot-segment removal collects segments once
  (slash-heavy paths were quadratic); non-ASCII host
  labels over 64 chars refuse before quadratic punycode
  (valid IDNA labels encode to at most 63 bytes);
  duplicate group-name check uses a set (many-group
  patterns rescanned prior names, before the regex cap
  could reject them).
- Gzip: fixed-Huffman tables build once (`OnceLock`)
  instead of per block (empty fixed blocks forced two
  allocations each at zero output); `identity`/empty
  content-encoding now honors `max_output` like every
  other path.
- Extension background: `update()` enforces the same
  granted-permission cap as `register()` (shared
  validation before clone/sort and before any state
  mutation; it previously stored an unbounded list that
  wake scans walked and state encoding emitted past
  decode's own cap); generation/deadline arithmetic
  saturates instead of overflowing on crafted state.
- Permission planner: parent origins cap at the 16
  nearest and slice the host instead of re-joining
  labels (1000-label hosts made parents and per-parent
  lookups quadratic, x512 in a batch; farther ancestors
  no longer inherit, the deny-by-default direction).
- Pinning tests: 15 new `chief0641b` tests covering the
  animation panic/queue/property bounds, font list caps,
  clone byte size, site-data refusal bound and origin
  counts, print range/PDF selection, anchor soup, picker
  termination, catalog stability, base64/btoa caps,
  URLPattern hostile inputs, gzip identity/empty blocks,
  extension update caps, and parent-origin capping.
### Chief 0641 cycle 2026-12-28 lane 4: Backup+Office+Store -- quadratic-scan bundle

AI-assisted, Roshan-directed. Semantics-preserving
(first-match, discovery order and reason wording exact);
no new dependencies.

- Backup: job-deps cycle search and graph validation use
  folded-name indexes instead of rescanning marks/nodes
  and cloning dependency lists per DFS step; order-plan
  blocked propagation and wave placement run as
  earliest-scan events / Kahn indegrees instead of a
  full rescan pass per chain link. Orchestration
  deferral propagation (disabled, budget and window
  sweeps) uses the same earliest-scan event heap instead
  of repeated passes that cloned the remaining set; the
  named deferred dependency is still the first one
  deferred at that job's scan.
- Office: cross-reference findings/plan use a first-wins
  folded-id index, referenced set and duplicate-label
  groups; defined-names audit parses each reference once
  and groups by folded sheet; mail merge resolves the
  template, field mapping and columns once instead of
  per placeholder per record; conditional-formatting
  aggregate/match counts iterate the value cache instead
  of the declared range (a directly-constructed
  whole-grid rule no longer forces a whole-grid scan;
  Formula rules keep the range scan because they can
  match empty cells); Markdown export numbers lists in
  one pass instead of rescanning preceding blocks per
  numbered paragraph.
- Store: uninstall orphan rounds and removal ordering
  use remaining-dependent / unplaced-dependent counts
  instead of rescanning the removal set per round and
  per placed app; update-notes diff classifies
  added/removed/unchanged in one pass instead of
  rebuilding folded key sets up to seven times per
  report. Duplicate-note copies are still classified
  independently.
- 9 new pinning tests cover blocked/deferred discovery
  order and reason timing, duplicate folded names/ids
  first-wins, overlap order across sheets, mail-merge
  first-match and error precedence, CF counts over a
  whole-grid declared range, Markdown numbering levels,
  orphan attribution, cycle stuck list, and duplicate
  update notes.
### Chief 0641 cycle 2026-12-28 lane 5: Shell/Settings/Search/Notifications -- final-sigma fix, quadratic bundle

AI-assisted, Roshan-directed. No new dependencies.
Semantics-preserving except the tray final-sigma
restoration below (a regression fix) and the inbox
missing-id card now consuming its measured height.

- `crabby-quicksettings`: tray overflow search fold is
  sigma-aware again, closing Remy's post-merge must-fix
  on PR #2288. The folded stream reproduces whole-string
  `to_lowercase` exactly, including Greek final sigma
  (`Σ` -> `ς` preceded by a cased letter and not followed
  by one, ignoring case-ignorable chars, judged within
  the 512-char field cap); medial sigma stays medial.
  Neighbour classes are probed from std itself for chars
  outside the ASCII/Greek/combining fast paths. Tray
  signal resolution indexes recorded service owners by
  sender instead of rescanning them per registered item.
- `crabby-notifications`: bulk clear (all/group/ids)
  partitions in one pass with one batched digest removal
  instead of `remove(i)` plus a digest rescan per item;
  restore purges digest summaries for all history-off
  apps in one pass instead of rescanning/re-parsing per
  app; agent issued-snapshot registration and restore
  provenance claim through a by-id index (same-id
  variants and first-match order unchanged), with live
  items indexed once; store merge removes reassigned
  digest ids in one batch; inbox draw checks card
  visibility before lookup/clone and indexes live items
  by id once per frame instead of a linear get plus full
  clone per shown id.
- `crabby-shell` settings: bundle tombstone membership
  (export, parse, replace-page planning) uses sets
  instead of uncapped Vec rescans; power/gaming/input
  lenient parsers and sanitizers use hash sets for
  seen-key/id/chord membership instead of Vec `contains`
  per line/record (first-wins order unchanged), and
  power app-policy merging indexes by app id.
- 9 new `chief0641` pinning tests: tray final sigma
  (match/medial/word-final/case-ignorable/512-boundary),
  tray owner resolution, clear partition order/critical,
  batched digest purge, issued same-id variants, bundle
  tombstone dedupe/sort, and power/gaming/input
  many-unknown-key first-wins parsing.

### Chief 0641 cycle 2026-12-28 lane 3: Mail/Calendar/Notes -- #2300 must-fix + next quadratic bundle

AI-assisted, Roshan-directed. Semantics-preserving
(output order, first-match, duplicate handling, and
error order unchanged); no new dependencies.

- `crabby-notes` (Remy post-merge must-fix on #2300):
  merge indexes no longer diverge from `known_ids`
  when an inserted note's allocated id collides with
  an existing mapping (forged/stale `next_id`, or
  saturation at `u64::MAX`). `MergeIndexes::record`
  evicts the overwritten sync mapping (smallest
  remaining local id kept) and its `ids_by_sync`
  entry, and pulled/imported notes mutate the first
  note with the allocated id on collision, exactly as
  the old id-based calls did -- so the 0311 entry's
  "duplicate handling unchanged" claim holds again.
  Conflict-copy prefix lookups are cached between
  records instead of re-collecting/re-sorting per
  Conflict action.
- `crabby-mail`: conditional-STORE FETCH records are
  partitioned by binary search over the sorted
  MODIFIED set instead of a linear `contains` per
  line; deferral-queue conflicts group pending sends
  by target instead of rescanning/reallocating the
  pending list per snooze; outbox recipient/entry
  duplicate checks use membership sets.
- `crabby-calendar`: task sync planning indexes
  remote resources by UID (first twin wins) instead
  of scanning the collection per local task;
  dependency-cycle DFS uses a stack-position index
  and a cycle mirror set instead of stack scans and
  whole-path comparisons per back edge; task and
  availability EXDATE/RDATE lines are counted before
  parsing (over-cap hostile lines stay verbatim in
  `extra` without materialising) and deduped by set.
- New `chief0641_*` pinning tests per site, including
  Remy's exact collision repro, `u64::MAX` repeated
  inserts/imports, and batch duplicate/order cases.

### Chief 0641 cycle 2026-12-28 lane 2: Explorer/catalog -- hostile-amplification bundle

AI-assisted (Muse chief lane), Roshan-directed.
Semantics-preserving; no new dependencies; CI off.

- TZif parser: negative/oversized header counts are rejected
  before allocation and block-length arithmetic is checked
  (a negative count cast to `usize` could overflow the
  length computation -- panic in debug, wrap in release).
- Open-with: `.desktop` `Name[locale]=` duplicate detection
  is a hash set and only the exact-locale/language values
  are unescaped and kept (tens of thousands of locale lines
  fit the 1 MiB cap); `mimeapps.list` merge dedups via a
  membership set instead of rescanning per id; handler
  sorting uses a cached lowercase key instead of allocating
  per comparison.
- Thumbnail cache: intrusive index-linked LRU replaces the
  VecDeque order (linear position scan + memmove on every
  get/re-insert/invalidate); touch/evict/remove are O(1),
  eviction order unchanged.
- Trash prune: the live listing is hashed once per root
  instead of rescanned per candidate -- multi-root apply
  previously re-listed and re-sized a root's whole trash
  for every candidate. Match keys are consumed only on
  successful deletion, so duplicate/changed candidates
  fail exactly as before.
- Watch session: index-root ancestor dedup checks only the
  last kept root (sorted disjoint roots: only it can be an
  ancestor) instead of every kept root per input root.
- Saved-search XML: entity decoding caches the next
  semicolon instead of rescanning per `&` (quadratic on
  `&&&&...;`), byte-identical output including unknown
  entities; XML escaping is one pass instead of four
  chained replaces.
- Clipboard: best file target is chosen in one pass over
  the offered list instead of one rescan per wanted target.
- Collections: root membership via an ancestor hash set
  (O(depth) per result) in core evaluate and the
  saved-search manager count, instead of results x roots;
  empty and `..`-component roots keep exact prefix
  semantics.
- Tag reading: FLAC/Ogg/PNG first-non-empty dedup is
  checked before decoding/inflating the value, so repeated
  keys with huge values are discarded by keyword alone.


### Chief 0541 cycle 2026-12-28 lane 5: Backup+Office+Store -- quadratic-scan bundle

AI-assisted, Roshan-directed. Semantics-preserving
(first-match and ordering exact); no new dependencies.

- Backup: set-import JSON duplicate-key detection uses a
  membership set instead of rescanning object entries per
  key (a hostile object can carry tens of thousands of
  tiny keys inside the byte cap; refusal position and
  wording unchanged). Shared-store migration retire walks
  a per-job chunk index built once instead of rescanning
  the union and donor lists per job (jobs x chunks x
  donors), with snapshot dirs by first-match map; retire
  order per job is unchanged.
- Office: data-connections duplicate-source audit uses
  source-count/first-index maps instead of three rescans
  per entry; presenter/transition missing-slide audits
  probe a present-slide set instead of every entry per
  slide. Sheet dropdown choices dedup via a folded set
  and stop scanning the list range once the item cap is
  full; workbook recalc missing-sheet detection uses
  folded sets. ODS import groups style:map marks and
  content-validation refs through hash indexes (marks
  cap at 1M) keeping first-encounter order and
  first-ref-wins. XLSX/ODS sheet-name claiming uses a
  folded used-set plus a per-base suffix hint instead of
  rescanning used names and restarting suffix search per
  duplicate; ODP/ODT automatic-style interning reuses the
  hashed `intern_style` table (ids unchanged).
- Store: reviews and gift-plan decode duplicate/active
  (resp. planned) checks use membership sets instead of
  rescanning entries per record; refusal order and the
  rejected/cancelled non-blocking semantics are unchanged.
- Pinning tests: 12 new `chief0541` tests covering
  duplicate JSON keys after many keys, exact per-job
  retire counts, duplicate-source lines, first-12 missing
  slides/transitions, dropdown cap/order, missing-sheet
  case folding, sheet-name suffix/case claiming, ODP/ODT
  style ids, ODS CF/DV grouping boxes and first-ref-wins,
  and rejected/cancelled decode non-blocking.

### Chief 0541 cycle 2026-12-28 lane 4: Explorer/catalog -- hostile-amplification and quadratic bundle

AI-assisted, Roshan-directed. Semantics-preserving except
where a hostile input is now refused by an explicit bound;
no new dependencies.

- PDF properties: object lookup uses a cheap `n g obj`
  header probe (token/comment/number acceptance mirroring
  the full parser) and parses dictionaries only for matching
  candidates, newest first, instead of parsing every object
  dictionary in the file per lookup (comment skipping is
  end-cached, so comment-embedded digit runs stay linear);
  fresh-object allocation
  computes the defined-number set in one scan instead of a
  full-file scan per candidate. Metadata-stream error
  strings are unchanged, including the xref-offset case.
- PDF XMP: namespace declarations are hash-indexed
  (first declaration wins, as before) instead of rescanning
  the declaration list per tag/attribute, and matching
  closing tags are precomputed with one stack pass instead
  of rescanning the remaining tags per managed element
  (unclosed-element and unmatched-close behavior unchanged).
- Treemap: layout and click lookup use prefix sums with a
  binary-searched split instead of re-summing the slice at
  every node, which was quadratic per frame on size-skewed
  folders; tiles are identical. Columns layout scans/clones
  the selection once per frame instead of twice.
- 7z: encoded-header decoding and extraction resolve
  folder packed offsets in one pass instead of rescanning
  earlier folders per folder (missing-pack-sizes and
  truncation errors land on the same folder), and folder
  method labels are cached per folder instead of re-joined
  per entry.
- RPM: string-array validation is memoized per offset
  (resuming where a larger count continues) with a
  cumulative scanned-bytes budget (16x the store) bounding
  shifted-offset overlap; plain bad arrays keep their exact
  errors. `ar` GNU long names are memoized per string-table
  offset, cleared when a new table replaces the old.
- Containers: an entry whose extents total more than the
  image (only possible via overlapping extents repeating
  the same bytes) is refused with `LimitExceeded` instead
  of copying without bound on the direct read path.
- Batch rename planning: nested-source detection uses an
  ancestor-set lookup instead of the pairwise scan, fixpoint
  membership is a hash set instead of a per-pass linear
  `contains`, and parent-folder dedup is set-based
  (first-seen order preserved).
- ZIP crypto: the central-directory reservation is bounded
  by the declared directory size; directory mtime restore
  sorts by a cached depth key instead of recounting path
  components per comparison.
- Pinning tests per site (`chief0541_*`): PDF header-probe
  acceptance/newest-parseable/allocate-run/stream errors,
  XMP first-wins namespaces with thousands of prefixes plus
  nested/unclosed managed elements, treemap tiles and click
  lookup against the verbatim re-summing reference, 7z
  one-pass offsets against per-folder ranges, RPM shared
  arrays plus budget refusal, `ar` repeated/replaced-table
  long names, and overlapping-extent refusal.

### Chief 0311 cycle 2026-12-28 lane 3: Mail/Calendar/Notes -- index next quadratic scans

AI-assisted, Roshan-directed. Semantics-preserving
(output order, first-match, duplicate handling, and
error order unchanged); no new dependencies.
- `crabby-mail`: mailbox import planning dedupes
  Message-IDs against a set instead of scanning the
  account per imported message; focus actions resolve
  ids through a first-position index instead of a
  linear find per id (plus a second for MarkRead);
  pending APPEND filing and draft upload resolve
  entries through first-position indexes, filed
  APPENDs retire in one retain (duplicate-id
  behaviour unchanged), and the local Sent copy is
  labelled through a Message-ID index instead of
  scanning messages per filing; conditional flag
  push folds repeated FETCH records for a chunk UID
  into a bounded two-record summary per UID (first
  maximum-modseq record plus last unsequenced
  record, arrival order kept) instead of retaining
  an unbounded hostile repeat stream, with adoption
  identical to replaying the full stream under
  either branch; NOTIFY validation
  and the uncapped `normalized()` dedupe use set
  membership instead of Vec rescans.
- `crabby-calendar`: CalDAV sync relearns ETags
  through a first-live-entry-per-href index, checks
  download conflicts against a maintained
  calendar-UID set instead of two event scans per
  resource, and groups upload components in one
  pass (first-listing-ETag index for conflicts);
  editor conflict assessment indexes stored
  attendees by event id lazily and folds proposed
  attendees once; resource-booking and escalation
  JSON imports dedupe against id/key sets instead
  of scanning the book per row.
- `crabby-notes`: merge-plan application resolves
  sync ids, note positions, conflict copies, and
  notebook names through indexes built once and
  maintained as notes insert, instead of scanning
  `known_ids`/notes/notebooks per action; pulled
  and imported notes are mutated by position
  (new `add_tag_at`/`add_attachment_at` position
  forms in the model) instead of a library scan
  per tag and attachment.
- New pinning tests per site: import dedupe within
  file and across accounts, focus duplicate ids,
  hostile repeated flag records, NOTIFY normalized
  first-wins dedupe, APPEND batch
  duplicate-id retirement, CalDAV batch upload,
  editor shared attendees, booking/escalation
  duplicate imports, merge-plan batch first-match
  and notebook reuse, and large-store import field
  preservation.

### Chief 0311 cycle 2026-12-28 lane 5: Shell/Settings/Search/Notifications -- index quadratic scans, fold once

AI-assisted, Roshan-directed. Semantics-preserving
(output order, first-match/first-wins, duplicate
handling, and error order unchanged); no new
dependencies.
- `crabby-shell` settings: env PATH issue/dedupe and
  env text export/parse dedupe use seen-sets (parse
  borrows names instead of cloning per membership
  check); font search dedupes families by reference
  and clones only matches, font export dedupes with a
  hash set; explorer folder-view export/parse and
  color profile/assignment/default export/parse
  dedupe and installed-profile checks use folded-key
  sets/indexes instead of per-item Vec rescans over
  forged-unbounded lists and hostile line counts.
- `crabby-shell` shell: workspace restore planning
  indexes live windows by folded app id (order kept),
  caches folded titles, folds the title needle and
  installed set once, and resolves monitors through a
  name index; session capture indexes monitors,
  workspaces, and MRU positions, session health
  dedupes crash-loop apps with a set and borrows
  titles in the duplicate key, restore planning folds
  running/installed sets once, and policy parsing
  claims keys in a hash set. Foreground-app alias
  parse/render duplicate-producer checks use a set.
- `crabby-notifications`: schedule add/upsert/remove/
  toggle and the agent weakening checks compare names
  through a lazy folded-char stream instead of
  allocating a folded key per existing schedule.
- `crabby-quicksettings`: tray overflow search runs
  KMP over the folded char stream instead of
  collecting and lowercasing every field per item.
  (Correction: as merged, that stream folded Greek
  `Σ` medially and final-sigma queries stopped
  matching; the chief 0641 cycle restored exact
  whole-string fold semantics, so this bullet was
  not semantics-preserving until then.)
- 9 new `chief0311` pinning tests: env PATH/text
  first-wins, font search/export case folding,
  folder-view and color first-wins, restore-plan
  matching order, session health/policy dedup, alias
  duplicate refusal, schedule key-stream equivalence,
  and tray folded-stream search bounds.

### Chief 0211 cycle 2026-12-28 lane 1: Browser -- selector/regex/entry-list quadratics and hostile amplification

AI-assisted, Roshan-directed. No new dependencies.
Semantics-preserving except where a labeled subset cap
now refuses work that previously allocated without bound
(and line continuations, which now produce no character
per spec instead of literal text).

- Selector matching (`engine.rs`): descendant and
  general-sibling combinators memoize `(part, path)`
  states, so chains like `span div div div ...` over a
  deeply nested page are polynomial instead of exponential
  backtracking; one memo is shared across a `:has()`
  relative selector's candidates, sibling-path buffers are
  reused, and structural pseudos read a per-parent sibling
  list (index + same-tag positions) built once per match
  instead of allocating/scanning every sibling per state.
  General-sibling queries additionally use a per-`(part,
  parent)` prefix-OR DP (each sibling evaluated once per
  part per match, extension stops at the first match), so
  a 15-part `~` chain over 20k siblings is linear in width
  per part for one subject instead of O(parts x N^2) memo
  probes. (No cross-subject sharing: styling all N siblings
  with such a chain remains O(parts x N^2) in total.)
- CSS cascade: custom-property collection, resolution,
  inherited lookup, and `var()` lookup are indexed instead
  of rescanning the property/declared/inherited lists per
  declaration (order, first-match, duplicate, and
  removal/redeclaration semantics preserved; removal
  clears the live-position list so alternating
  remove/redeclare cannot rescan accumulated tombstones);
  `cascade_ordered_declarations` no longer clones every
  matched declaration for both importance tiers and sorts
  once when no layer distinguishes the tiers. `@layer`
  registration uses a parse-time name set and `@import`
  layer merging batches through a set + one splice.
- HTML parsing: duplicate-attribute checks in `parse_tag`
  switch to a name set past 32 attributes (first
  occurrence still wins), so a tag with hundreds of
  thousands of attributes is linear.
- Own JS engine regex (`js.rs`): global match/replace/
  split/matchAll slice through a once-built char-offset
  index instead of rescanning from the start per match;
  replacement templates are collected once, not per match;
  split with a small limit stops matching early.
  `matchAll` refuses when matches x input length exceeds
  16 MiB (every match object retains a full `input` clone;
  ~100k matches over a cap-sized string was ~100 GiB), and
  replace callbacks budget total cloned input bytes at
  64 MiB per operation -- both catchable `RangeError`s.
  Replacement-template expansion itself is budgeted
  against `MAX_STRING` as it grows (each `$'`/`` $` ``/`$&`
  pushes a whole suffix/prefix/match slice, so a cap-sized
  template over a cap-sized input otherwise attempted
  hundreds of gigabytes inside one call).
- Entry lists (Headers/FormData/URLSearchParams):
  append/set/get/getAll/getSetCookie/has/delete/size/
  sort/toString operate on the stored pair array in place
  instead of cloning every pair and rebuilding the array
  per call, and FormData/URLSearchParams iterators read
  only the current pair instead of cloning the whole list
  per step (spread was quadratic). Headers construction
  combines through a name index. Entry count is capped at
  `MAX_ARRAY`; a combined header value is capped at
  `MAX_STRING` on every path -- `append()`, construction
  pair/record lists, fetch/response header building, and
  the `get()` join (Set-Cookie entries stay separate and
  individually capped; only their joined view is budgeted).
  `URLSearchParams.toString()` likewise throws a catchable
  `RangeError` past `MAX_STRING`. Known limit: `append()`
  of distinct header names linear-scans stored names
  (quadratic over a distinct-name append loop; construction
  is indexed).
- Console retention is bounded (1,000 lines / 1 MiB /
  8 KiB per line, one truncation notice): a `console.log`
  loop over a cap-sized string previously retained
  gigabytes inside the step budget.
- Lexer: template-literal nesting is capped at 64 levels
  (each level rescanned/copied the remaining source and
  recursed; ~85k-deep nesting overflowed the stack), and
  string line continuations no longer recurse.
- Covered by `selector_backtracking_is_memoized_not_exponential`,
  `parse_tag_many_attributes_first_wins`,
  `layer_registration_repeats_keep_creation_order`,
  `custom_property_indexing_preserves_order_and_removal`,
  `lexer_template_depth_and_escape_continuations`,
  `regex_global_ops_slicer_and_input_clone_caps`,
  `console_retention_is_capped`,
  `entry_lists_in_place_semantics_and_scale`,
  `general_sibling_wide_parent_prefix_dp`,
  `custom_property_alternating_remove_redeclare`,
  `headers_combined_value_caps_on_construct_and_get`, and
  `replacement_template_expansion_is_budgeted`.
  Targeted `crabby-browser` lib tests (the 4 new pins
  plus selector/custom-property/entry-list/regex/:has/
  fetch-headers neighbours): 10 passed, 0 failed,
  offline (no real-browser or hardware proof claimed).


### Chief 0211 cycle 2026-12-28 lane 2: Explorer/catalog -- hostile-amplification and quadratic bundle

AI-assisted, Roshan-directed. Semantics-preserving except
where a hostile input is now refused by an explicit bound;
no new dependencies.

- TAR: a global (`g`) pax header is indexed once (last
  record wins, per-file records override, sparse 0.0 pairs
  keep order) instead of being cloned and rescanned for
  every entry; a run of zero blocks no longer rescans the
  whole tail per block (last-nonzero offset computed once).
  Sparse 0.0 offset/numbytes records examined across one
  listing carry a cumulative budget (scaled with archive
  size, so per-file records are never refused): a hostile
  global header whose pairs would re-expand into every
  entry's sparse map is refused with `LimitExceeded`.
- CAB: total CFDATA blocks across all folders are capped
  by the cabinet size (each block header is 8 bytes and
  real folders partition them), so overlapping folder
  chains cannot amplify a small cabinet into billions of
  retained block tuples.
- Binary plist (xattr/Finder tags): parsing carries an
  expanded-node/payload-byte budget, so shared-reference
  DAGs (2^depth expansion from a few tiny objects) and
  repeatedly referenced large data/string objects are
  refused instead of hanging or copying without bound.
  Each expanded node is charged its in-memory `Value`
  size, so a DAG is refused after ~128k expanded nodes
  against the 4 MiB floor, not ~1.4M allocated values.
- Copy queue: parent-folder round-robin interleaving
  cycles only non-empty groups, so skewed trees (many
  singleton folders plus one huge folder) are linear
  instead of O(groups x largest group).
- Network walks: WebDAV recursive listing uses a
  membership set and a deque BFS queue; FTP download and
  recursive-delete dedup server listing names with a set
  instead of a linear scan per entry.
- Structured preview: JSON/XML indent is capped at 64
  levels, so deep nesting cannot amplify a few KiB into
  quadratic indent bytes; ordinary nesting is unchanged.
- Archive browse: node-budget rollback truncates the
  parent child list to its recorded length instead of
  rescanning it per created node and per later
  budget-tripping entry.
- Pinning tests: global-pax override/last-wins plus
  mid-archive zero blocks, global+per-file sparse 0.0
  order and hostile global-sparse re-expansion refusal,
  overlapping CAB folder chains,
  bplist DAG (including the node-weighting pin) and
  shared-payload expansion, skewed
  interleave order, preview indent cap, and node-budget
  rollback with many root children. Network sites are
  covered by the existing WebDAV/FTP mock walk tests.

### Chief 0211 cycle 2026-12-28 lane 5: Shell/Settings/Search/Notifications -- index quadratic scans, fold once

AI-assisted, Roshan-directed. Semantics-preserving
(output order, first-match, duplicate handling, and
error order unchanged); no new dependencies.
- `crabby-notifications` store merge: cross-kind id
  collisions resolve through per-id first-occurrence
  queues built once instead of up to four linear finds
  over items+history per colliding id.
- `crabby-shell` core: taskbar overflow displacement
  pops a displaceable-slot stack and partitions by
  binary search; desktop layout `place` builds the
  in-grid occupied set once (full grid refuses up front,
  out-of-grid saved cells never block), `resolve_cells`
  uses a taken set with a monotonic cursor instead of
  rescanning the whole u16 x u16 grid per unplaced icon,
  and `prune`/`fit_to_grid` membership are sets.
- `crabby-shell` settings: optional-feature install
  plans and install marking use a first-feature-per-id
  index; uninstall dependent closure walks a
  reverse-dependency index with a membership set.
  Family/speech profile validation is a single
  folded-name-set pass, and add/remove/lookup fold the
  candidate name once instead of per profile. Email
  account and speech profile serialization dedupe with
  fold-once hash-set inserts. Notification digest
  parse/validate duplicate checks fold once
  (insert-as-test), and notifications config parsing
  folds each key once instead of once per dynamic
  prefix plus once on match.
- `crabby-quicksettings`: tray-pin serialization and
  registered-items reply dedupe/stale checks use
  membership sets instead of Vec contains rescans.
- 10 new `chief0211` pinning tests: many cross-kind
  merge collisions, taskbar displacement order,
  out-of-grid/full-grid layout placement, contested
  cell resolution, install-plan/uninstall-closure
  order, family/speech folded-name duplicates and
  twin removal, email dedup, digest duplicate
  parse/validate, dynamic config-key folding, and
  tray pin/registered-reply dedup order.
### Chief 0211 cycle 2026-12-28 lane 3: Mail/Calendar/Notes -- index next quadratic scans
(output order, first-match, and duplicate handling
unchanged); no new dependencies. No fresh Remy
must-fix residuals on #2231 (approve) or #2243
(no comments) needed folding in.
- `crabby-mail`: CardDAV multiget resolves fetched
  cards through a first-card-per-href index instead
  of scanning the listing per fetched card; pending
  APPEND enqueue dedupes against a Message-ID set
  (within-batch duplicates included, other accounts
  unaffected); pending JMAP edit re-apply indexes
  first message per (account, email id) instead of
  scanning/re-parsing every message per edit (and
  no longer clones the whole edit queue);
  MULTISEARCH reply collection tracks folded mailbox
  names in a set instead of re-folding every prior
  mailbox per reply; snooze/follow-up assessment
  indexes thread roots, subjects, and per-thread
  reply candidates instead of rescanning messages
  x thread nodes per follow-up.
- `crabby-calendar`: reminder escalations resolve
  state through a first-entry-per-key index instead
  of scanning the escalation book per reminder.
- `crabby-notes`: markdown-with-attachments and
  ENEX imports resolve the imported note (and its
  attachment records) through first-position
  indexes extended as imports append, instead of
  scanning the whole store per attachment/note.
- New duplicate/edge pinning tests: duplicate
  CardDAV listing/fetched hrefs (first card only),
  within-batch vs cross-account APPEND dedupe,
  duplicate JMAP identity (first message, destroy
  skipped, queue order), duplicate message-id
  subject (first wins), duplicate escalation key
  (first entry wins), and duplicate recorded
  attachment path (one record, stamped, copied
  once). MULTISEARCH duplicate-mailbox refusal is
  covered by the existing collect test.

### Chief 0211 cycle 2026-12-28 lane 4: Backup/Office/Store -- index quadratic scans

AI-assisted, Roshan-directed. Semantics-preserving
(output order, first-match, duplicate and tie handling
unchanged); no new dependencies; 9 new pinning tests.

- `crabby-backup` excludes: `diagnose` finds the next
  identical matcher in one reverse hash pass keyed by
  the matcher fields instead of O(n^2) segment
  comparisons at the 1,024-pattern cap, and tracks
  prior exclusions with a running flag; `check_paths`
  derives each verdict from the trace's deciding step
  instead of scanning every pattern twice per path.
- `crabby-office` DV manager: findings order rules and
  parse ranges once, with priority count/first indexes,
  instead of re-sorting per rule/pair/supplied cell and
  re-parsing ranges per pair and cell (hand-built
  invalid-range panic reachability unchanged). Master document
  findings order once with order-count/first-name
  indexes. Subtotals group rows in one folded-key pass
  (first spelling wins) shared by the subtotal and
  visible-row plans. CF manager parses ranges once for
  the pairwise audit and ranks preview values via a
  first-rank map (ties share the first rank) with rules
  ordered once. Figures/index audit uses membership
  sets for missing caption numbers and see-also terms.
- `crabby-store` app detail: declaration plan collects
  the app's media/permissions/privacy in one pass per
  list instead of seven rescans for counts and lines.

### Chief 0141 cycle 2026-12-28 lane 3: Mail/Calendar/Notes -- index/bound quadratic scans

AI-assisted, Roshan-directed. Semantics-preserving
(output order, first-match, and duplicate handling
unchanged); no new dependencies.

- `crabby-mail` protocol: mailbox-event flag/vanished
  handling and pending-flag cleanup use membership sets
  instead of rescanning id/UID Vecs per message (the
  VANISHED set alone can hold 100k UIDs). Conditional
  flag push bounds its MODIFIED/record tracking to the
  200-UID chunk, so a hostile server returning records
  for other UIDs cannot grow it without bound (non-chunk
  records were no-ops).
- `crabby-mail` JMAP sync: server-mailbox, pruned-folder,
  protected-edit, settled/conflicted, and remaining-edit
  membership are sets; initial-sync id dedup keeps
  first-seen fetch order with a mirror set instead of
  rescanning every fetched id per page.
- `crabby-mail`: mbox import dedupes against a
  Message-ID index built once (per account, imported
  messages inserted as they land) instead of rescanning
  the store per message; Sent-recipient and
  thread-participant dedup keep first-appearance order
  with mirror sets; vacation-trigger Inbox/existing-id
  membership are sets (host and agent paths).
- `crabby-calendar`: CalDAV planner seen-href and
  component-sync local-key membership are sets; iTIP
  sibling-override and EXDATE membership are sets;
  task dependency checks share one first-task-per-uid
  index across `ready_tasks`; VTIMEZONE definition
  check/serialization index by TZID (first definition
  wins, one record per TZID, conflicts still refused).
- `crabby-notes`: revision-prune and empty-trash
  revision cleanup use id sets; ENEX media embeds
  resolve through a first-resource-per-hash index built
  once per note instead of rescanning resources per
  embed.
- New duplicate/edge pinning tests: duplicate message
  ids/UIDs in mailbox events, duplicate server mailbox
  id in JMAP pruning, case-variant Sent recipients,
  within-batch and per-account mbox dedup, thread
  participant order, duplicate CalDAV hrefs, duplicate
  task uids (first wins, both orders), duplicate ENEX
  resource hash (first wins), empty-trash revision
  cleanup, and exactly one VTIMEZONE record per shared
  TZID. Remaining sites are covered by the existing
  conditional-flag-push, JMAP paging/edit-push,
  vacation-trigger, iTIP, and CalDAV sync tests.

### Chief 0041 cycle 2026-12-28 lane 3: Mail/Calendar/Notes -- #2217 cross-review fix-forward

Fix-forward for the post-merge cross-review of #2217
(AI-assisted, Roshan-directed); semantics unchanged.

- `crabby-mail` contacts: `duplicate_candidates` candidate
  generation is keyed by (ASCII-folded label, e-mail domain)
  and streamed per contact, so intermediate memory is
  bounded by output size. Previously the label index
  materialized every same-label pair -- 20,000 contacts
  sharing one label on distinct domains built ~200M pairs
  with zero output. Pinned by a 20,000-contact
  same-label/distinct-domain test, plus case-variant
  shared-e-mail reporting and non-ASCII labels not folding.
- Pinning tests added where #2217 had none: CalDAV ETag
  fallback (first listing entry with no ETag shadows a later
  duplicate that has one), full-listing component merge
  dedup by href (first wins), applied-href tracking (one
  applied resource satisfies duplicate downloads; an omitted
  listed resource holds the sync token), notes
  `publish_folder` first-duplicate-notebook-id, and CardDAV
  `base_by_href` first-duplicate-href resolution.
- `crabby-calendar` CalDAV sync: the full-listing merge set
  is built once instead of per component query; known
  component-href partition and local-UID membership use
  sets instead of linear scans per listed resource / sync
  state.
- Correction: the lane-3 entry below claimed a pinning test
  per site; the CalDAV and notes sites above had none until
  this fix-forward, and the birthday site still compares
  folded titles per contact (allocations removed, not the
  scan).
### Chief 0041 cycle 2026-12-28 lane 5: Shell/Search/notifications -- next quadratic and hostile-amplification bundle

Semantics-preserving throughout (AI-assisted,
Roshan-directed); each site has a pinning test (the two
hex delegations are pinned by foundation's own
`hex_encode` tests).

- Session restore: dependency resolution indexes
  candidates by folded app id (was candidates x deps x
  candidates), waves bucket by level once (was levels x
  candidates), and the MRU scan stops once every restoring
  app is listed instead of sanitizing a forged tail.
- Settings config editor: `children`/`export` dedupe via
  hash sets (was entries x children / keys^2, allocating
  per duplicate); empty-query and zero-limit search no
  longer fold the query or every entry.
- Search overlay: federation plan ranks are hash-indexed
  once instead of allocating an id and linearly scanning
  the plan inside the sort comparator.
- Desktop icon layout, Bluetooth pairing list, and
  workspace layout list sort by cached keys (names folded
  once, not eagerly per comparison; extreme
  modified/size values pinned).
- Workspace layout import: duplicate name/hotkey
  detection hash-groups instead of a pairwise scan that
  ran even past the layout cap on hostile files; the
  error list keeps exact pairwise order and wording.
- Search (`crabby-search`): `find` computes the first
  copy's target meta once (was rebuilt and re-sorted per
  duplicate) and picks the most-live copy by fold instead
  of sorting; first-copy status ties pinned.
- Notifications: digest `status` is one pass with a hash
  set of apps (was a live Vec, Vec-contains dedup, and
  repeated min/max/critical rescans); persist skips the
  per-row folded app-id allocation when no app has
  history off.
- Dedup delegation to foundation helpers: network audit
  `to_text` and search file-store `escape` use
  `escape_field_replace_chain`; both D-Bus AUTH EXTERNAL
  uid encodings use `hex_encode` (byte-identical).
### Chief 0041 cycle 2026-12-28 lane 1: Browser -- Map/Set and object-builder quadratics indexed, JSON.parse node cap

- Own JS engine (`crates/crabby-browser/src/js.rs`,
  AI-assisted, Roshan-directed): `Map`/`Set`
  get/has/set/add/delete are hash-indexed instead of
  linear-scanning every slot per call, so building or
  probing a large collection in a loop is no longer
  quadratic inside the step budget (which never charged
  the scans). Slot order, tombstone/iterator behaviour,
  NaN/-0 key unification, identity keys, and the
  `MAX_ARRAY` cap (tombstones still count toward it;
  updating an existing key at the cap still works) are
  unchanged; set operations and structured-clone
  Map/Set rebuilds inherit the index. Key hashing is
  seeded per instance so colliding keys cannot be
  precomputed offline.
- Object-building paths that inserted one key at a time
  with a linear scan per key -- object literal/spread
  (including array/string spread), `Object.assign`
  (one index across all sources; a tiny batch onto a
  huge target stays a scan), `Object.fromEntries`,
  `Object.groupBy` (`Map.groupBy` via the Map index),
  and `JSON.parse` objects -- now build through a
  lazily-built key index with the same first-position /
  last-value duplicate semantics, and refuse to grow
  past the `MAX_ARRAY` subset object cap with a
  catchable `RangeError` (replacing an existing key at
  the cap still works). Direct `obj[key] = value`
  assignment on an already-huge object still scans;
  that needs an object-storage change and is not
  claimed here.
- `JSON.parse` charges every parsed value (keys
  included) against a `MAX_ARRAY` node budget:
  `response.json()` bodies up to the 4 MiB engine cap
  could otherwise build multi-million-node values past
  every collection cap. Duplicate keys now dedupe
  (last value wins, first position kept, per spec)
  instead of accumulating shadowed pairs. Covered by
  `map_and_set_lookups_are_indexed_not_quadratic`,
  `object_builders_are_indexed_not_quadratic`,
  `json_parse_node_cap_and_duplicate_keys`, and
  `map_and_set_cap_counts_tombstones`, and
  `pair_index_cap_and_assign_targets`.
### Chief 0041 cycle 2026-12-28 lane 2: Explorer/catalog -- hostile-amplification and quadratic bundle

Semantics-preserving throughout (AI-assisted,
Roshan-directed); each site has a pinning test. Also closes
the non-blocking cross-review notes on merged #2216.

- Cross-review residuals (#2216): cleanup category counts
  are computed lazily on the first visible header and the
  bucket/count arrays derive their size from
  `CleanupCategory::ALL`; HTTP-listing and completion dedup
  clone only on first occurrence; trash/depth/shelf/tag
  sets pre-size from known lengths; case-variant,
  empty-input, path-normalization, and trash-key
  Hash/Eq identity pins added.
- 7z reader: a declared substream total past the file cap
  is refused before any allocation proportional to it
  (CRC digests, default-size fill); a huge count later
  overwritten by a small one still parses.
- Debian `md5sums` verification: duplicate-path detection
  and payload lookup are indexed (first eligible regular
  file wins, report order unchanged) instead of two
  quadratic scans at the 100k-line cap.
- Search: `ext:` lists sort at parse time for binary-search
  membership per entry (reordered terms collapse as the
  same constraint); `path:` terms share one normalized
  path per entry instead of recomputing it per term.
- Update manifest JSON: duplicate object keys are refused
  by set instead of a rescan per key (error still fires
  before the duplicate's value parses).
- Duplicate view: keep/trash markers probe a removal set
  cached when the plan is rebuilt (`DuplicatePlan::
  remove_set`) instead of rescanning the whole plan per
  visible row per draw.
- Watch row updates index the folder's wanted rows once
  (first duplicate entry wins; batch order, re-stat, and
  reload escalation unchanged) instead of a listing scan
  per edited path per tab.
- Type-ahead borrows visible names instead of cloning
  every name per keystroke; only the match is cloned.
### Chief 0041 cycle 2026-12-28 lane 4: Backup+Office+Store -- quadratic scans indexed, Remy #2219 pins

Semantics-preserving throughout (AI-assisted,
Roshan-directed); each site has a pinning test.

- Remy #2219 cross-review pins: XLSX export sweep with
  side-by-side multi-row merges, a gap column, and covered
  values asserted absent from the package; duplicate
  manifest `rel_path` first-wins; a three-deep
  excluded-ancestor chain kept by a descendant directory;
  non-ASCII consolidation labels staying separate under
  ASCII-only folding.
- `crabby-backup` drill history is indexed by point id in
  one pass (latest decisive + latest overall, last record
  winning timestamp ties) instead of rescanning every
  record twice per snapshot point.
- `crabby-office` XLSX/ODS style tables (fonts, fills,
  xfs, dxfs, cell/column/CF styles) intern through hash
  indexes mirroring first-insertion order instead of a
  linear `position` scan per formatted cell; GROUPBY
  `MODE.SNGL` counts in one pass (first-encountered ties,
  -0.0/0.0 one value, NaN never counts) instead of
  recounting the column per value.
- `crabby-store` offline-bundle verification aggregates
  per-volume counts/checked sums in one pass and reports
  duplicated planned ids through a set, instead of
  filtering all items per volume and scanning the
  duplicates list per repeat; storage-usage recording
  counts categories once instead of recounting the
  caller-sized sizes list per entry, with bound-vs-
  duplicate error precedence preserved.

### Chief 2341 cycle 2026-12-27 lane 5: Shell/Search/notifications -- quadratic and hostile-amplification bundle

Semantics-preserving throughout (AI-assisted,
Roshan-directed); each site has a pinning test.

- Shell indexer (`host_exec`): the previous index (16 MiB
  file, uncapped line count) is hash-indexed by rel with
  first-duplicate hash and duplicate-aware removed count
  preserved, instead of a linear find per fresh file plus
  a previous x entries removed scan; query keeps only the
  count and first 20 matches it ever shows; tokenising
  checks length before folding and dedupes via a set.
- Settings search classification (`settings_search`):
  the normalized path, folded path/basename, and extension
  are prepared once per classify instead of re-normalizing,
  re-folding, and re-counting per exclusion (up to 256);
  glob cap scans stop at cap+1 chars. Forged un-normalized
  patterns/roots, basename-glob matching past the path cap,
  and Unicode fold expansion are pinned.
- Settings registry search: raw-tokenize with bounded
  per-token folding (an over-1024-char folded token cannot
  match any field and refuses the AND search whole, as
  before), category labels and module keywords folded once
  per search instead of per row per frame.
- Start menu: all-apps grouping folds labels once
  (cached key) and dedupes via a hash set; Start search
  ranking reuses the folded label as its sort key.
- Desktop scan: entries stream through a bounded top-120
  heap (exact stable-sort-then-truncate output) instead of
  collecting and sorting the whole directory; sort keys
  fold names once.
- Search (`crabby-search`): manifest term matching and
  clipboard body matching use a KMP automaton prepared
  once per query; the naive/anchored scans were quadratic
  on near-match input (`a^511+b` over `a...` paths/bodies).
  Empty-needle contracts of both callers are preserved.
- Notifications: empty-digest prune and no-expiry tick no
  longer rebuild maps / move the whole inbox every event
  loop iteration (history-cap truncation preserved);
  selection pruning skips the app-id set when nothing is
  collapsed.
### Chief 2341 cycle 2026-12-27 lane 4: Backup+Office+Store -- quadratic scans indexed

Semantics-preserving throughout (first-match / first-spelling /
first-wins verdicts unchanged, backup repair intersection and
verification untouched); each site has a pinning test.

- `crabby-backup` repair execution matches the caller's plan
  against the fresh plan and the target manifest through
  indexes built once, instead of rescanning fresh actions,
  manifest files, empty dirs and symlinks per plan entry
  (quadratic in manifest size). Source scanning answers
  "excluded dir kept by a kept descendant" from a maintained
  kept-ancestor set instead of rescanning kept dirs with a
  fresh prefix string per excluded directory.
- `crabby-office` XML import decides duplicate attributes
  with a name set instead of rescanning prior attributes
  (a hostile part can declare millions of attributes on one
  element within the part cap). Consolidation groups values
  by folded label in one pass and probes a folded
  (source, label) presence set for coverage, instead of
  per-label and per-(label, source) row rescans.
  `sanitize_merges` decides overlap against an
  active-interval index with expiry instead of rescanning
  kept ranges per candidate, and XLSX export computes
  covered-by-merge flags in one sweep instead of rescanning
  every merge per cell.
- `crabby-store` remote-catalog merge applies merged
  release notes as one prepend per app instead of an
  index-0 insert (whole-list memmove) per merged version;
  latest-first order over pre-existing notes is unchanged.
### Chief 2341 cycle 2026-12-27 lane 3: Mail/Calendar/Notes -- quadratic sync/contact scans indexed

Semantics-preserving throughout (same outputs, order, and
first-match wins). Pinning tests cover contacts, CardDAV,
and birthdays; CalDAV/notes pins landed in the 2026-12-28
fix-forward above.

- `crabby-mail` contacts: `duplicate_candidates` no longer
  scans all ~200M contact pairs at the 20,000-contact cap
  (re-cloning labels and re-normalizing e-mails per pair,
  on GUI render paths). Candidate pairs are generated from
  shared normalized-e-mail / ASCII-folded-label indexes and
  judged in the original order with the original rules.
- `crabby-mail` CardDAV planning: base state is indexed by
  UID and href (first entry wins), deletion markers and
  state-only UIDs are sets -- planning a 20,000-resource
  listing no longer rescans state/UID/marker lists per item.
- `crabby-calendar` CalDAV sync: component-listing merge by
  href, multiget download membership, listing-ETag fallback,
  and applied-href tracking use sets/maps instead of linear
  scans per resource (hostile-server-controlled sizes).
- `crabby-calendar` contact birthdays: duplicate detection
  uses a once-built id set + folded-title list (updated as
  events are created) instead of rescanning and
  re-lowercasing every event title per contact.
- `crabby-notes` sync manifest build and folder publish:
  notebook names are indexed once (first duplicate id wins)
  instead of rescanning all notebooks per note.
### Chief 2341 cycle 2026-12-27: Explorer/catalog linear-time bundle

- Quadratic scans removed, semantics preserved: HTTP autoindex
  listing dedup and remote "New folder" name probing
  (`crates/app/src/network.rs`), Trash checked-set pruning on
  refresh (`crates/app/src/trash_ui.rs`), staged organize-move
  undo-source recovery (`crates/app/src/folder_tools.rs`),
  address-bar completion-cycle dedup
  (`crates/core/src/path_input.rs`), keyboard-drag destination
  exclusion (`crates/app/src/depth_ui.rs`), and cleanup dialog
  row grouping plus per-category checked counts, which run on
  every draw/click/keypress (`crates/app/src/cleanup_ui.rs`).
  First-occurrence/first-move wins and all orderings unchanged;
  pinning tests added per site. No new dependencies.
### Chief 2341 cycle 2026-12-27: Browser -- array/encoding amplification caps, merge sort, typed-array length overflow

- Next hostile-page sites in the own JS engine
  (`crates/crabby-browser/src/js.rs`) after the string
  caps: `Array.prototype.concat`/`flat`/`splice` now
  enforce the `MAX_ARRAY` cap like `push`/`unshift`
  (doubling via `a = a.concat(a)` or shared-inner `flat`
  previously grew unboundedly in a few steps; refused
  `splice` leaves the array unchanged), and `splice`
  inserts in one O(n + args) pass instead of an
  insert-per-argument O(n * args) shift loop.
- `Array.prototype.sort(comparator)` is now a stable
  bottom-up merge sort (O(n log n) comparator calls)
  instead of insertion sort (O(n^2); ~5e11 calls for a
  reversed cap-sized array). Stability and
  throw-leaves-array-untouched behavior are preserved.
- Typed-array and `DataView` constructor length math is
  bounds-checked in f64 before casting: `len as usize *
  step` wrapped for huge lengths (2^61 Float64 elements
  computed as 0 bytes), bypassing the byte cap and
  storing a gigantic length over an empty buffer.
- Expanding string producers now cap results at the
  1 MiB `MAX_STRING` subset cap with a catchable
  `RangeError`: `encodeURIComponent` (3x, chainable),
  `btoa` (4/3x), `CSS.escape` (2x), `toUpperCase`/
  `toLowerCase` (e.g. ß -> SS), and
  `String.fromCharCode` (spread of a cap-sized array).
- `String.prototype.split` with a string separator now
  honors its `limit` argument (previously ignored,
  unlike the RegExp path) and caps the part count at
  `MAX_ARRAY`. Normal sizes are unchanged; covered by
  `array_and_encoding_amplification_is_capped`.

### Chief 2211 cycle 2026-12-27 lane C: Browser -- JS string amplification capped

- Hostile-page string amplification in the own JS engine
  (`crates/crabby-browser/src/js.rs`) now hits the existing
  1 MiB `MAX_STRING` subset cap with a catchable
  `RangeError` instead of allocating unboundedly:
  `padStart`/`padEnd` (previously `"x".padStart(1e9)` or
  `Infinity` allocated gigabytes), `String.prototype.concat`,
  `replace`/`replaceAll` (checked while growing, both the
  string-search and RegExp paths), `Array.prototype.join`
  and typed-array `join`/`toString`, and `JSON.stringify`
  (rewritten append-into-one-buffer; shared nesting such
  as `a=[s,s]; a=[a,a]; ...` previously built exponentially
  many bytes before any length check). `String(value)`
  conversion (`to_js_string`) truncates at the same cap via
  a shared byte budget, closing the same shared-nesting
  blowup there. `Array.prototype.unshift` now enforces the
  `MAX_ARRAY` cap like `push` and merges in O(n) instead
  of an insert-per-argument shift loop. Normal sizes are
  byte-identical; covered by
  `string_amplification_is_capped_not_allocated`.
### Chief 1741 cycle 2026-12-27: Agent API perf/hardening bundle -- single-build catalog, amortized audit ring, allocation-free audit search/redaction scans

Semantics-preserving throughout: deny-by-default grants,
confirmation tokens, audit/undo, and every redaction verdict
are unchanged; each touched behavior has a pinning test.

- `crabby-agent` bus: `Registry::descriptors()` builds the
  app catalog once and derives duplicate-id denial from the
  same snapshot, instead of rebuilding every app's
  descriptors (schemas included) four times per listing
  (duplicate scan, listing, one full rescan per `bus.*`
  grant check). The in-memory audit ring drops its oldest
  entry by head-offset bump with amortized compaction
  instead of a `drain(..1)` memmove of the whole 4096-entry
  ring per record once full; the live slice is entry-for-
  entry what the old ring held. Residual, by design: the
  single-call grant path still rescans the catalog for
  duplicate ids (linear in registered verbs) because
  descriptors are app-supplied and may change with app
  state -- caching across calls could grant an id that
  became ambiguous.
- `crabby-agent` audit export: query filtering prepares
  the lowercased needle once per scan (`prepared_query` /
  `matches_prepared`) and answers the common short-ASCII
  needle per field with no haystack allocation (space-
  bearing, non-ASCII, and long needles keep the exact
  joined-haystack Unicode search). Bulk export checks
  sensitive-action detail against a prebuilt set instead
  of scanning hundreds of sensitive verbs per entry
  (quadratic in entries x verbs). The redaction chain is
  `Cow`-based with trigger fast paths and first-byte bulk
  copy, so a clean field allocates once instead of once
  per pass; `summarize` no longer clones the actor/app key
  per entry; `timeline` collects points once instead of
  re-running the caller's filter over the trail; CSV rows
  and pretty-JSON indent/keys write directly without
  per-row/per-node intermediate Strings.
- `crabby-agent` JSON: object serialization/Debug walk
  the `BTreeMap` reversed directly instead of collecting
  every pair into a Vec; string escaping bulk-copies clean
  runs. Frame/depth/node caps unchanged.
- `crabby-agent-types` redactor: the secret-key verdict is
  judged once per token (was up to three full scans),
  secret-key segment matching no longer collects a split
  Vec per secret key per token, tokens are emitted from
  the char slice instead of materializing token +
  token-chars + lowercased-key Strings per word,
  percent-hex probes and scheme/two-word compares are
  allocation-free/bounded, and home-path redaction builds
  each pass linearly instead of `replace_range`-memmoving
  the tail per occurrence (quadratic on path-dense text
  at the 64 KiB scan cap; pass order and verdicts pinned
  by tests, including nested `/Users/home/...`).
- `crabby-agent-host`: audit rows/summary/timeline prepare
  the query needle once per frame instead of lowercasing
  it per entry; display sanitizing skips the exact char
  count when the text fits the budget by bytes and
  bulk-copies clean runs between escapes.
### Chief lane B 2026-12-27: shared UI/text engine -- row-slice atlas, single-pass bidi/segmentation, indexed a11y/focus/layout

- Render scene atlas blits, glyph dedup and the 1px image
  edge pad now copy/compare whole row slices (`copy_within`
  for the pad) instead of per-pixel access and a heap
  allocation per edge pixel. Bidi classifies once and slices
  per paragraph (no per-paragraph `String`/re-classify);
  grapheme segmentation is one streaming pass with carried
  GB9c/GB11 lookback state; word boundaries cache the
  previous classification; ligature lookup borrows a
  contiguous glyph-id slice instead of allocating per
  candidate length.
- A11y surface sync and AT-SPI diff, focus tab-order/repair
  and layout measure/arrange replace quadratic rescans with
  hash indexes / a single retained measured tree; AT-SPI
  flattening is iterative and depth-capped at 128 instead
  of recursive. Exactness tests cover atlas rows/pad,
  multi-paragraph bidi levels/order, deep-tree AT-SPI diff,
  400-group tab order/repair, and deep/wide layout rects.

### Chief 1611 cycle 2026-12-27 lane 3: Backup+Office -- quadratic duplicate scans indexed, fold-once search

- Every `entries[..i].iter().any(...)` prefix duplicate
  scan and every `Vec::contains` seen-list in
  `crates/crabby-backup` and `crates/crabby-office`
  validation is now a hash-set insert (exact, ASCII-folded,
  Unicode-folded, or composite keys matching the old
  comparison exactly): backup sets/templates, job
  deps/priority/health, hooks, media rotation, encryption
  audit, notification rules, restore compare/tags/remap,
  catalog search, drill/transfer/lint policy keys, and the
  office books (consolidation, defined names, custom
  shows, data connections, dv/cf managers, bibliography,
  cross-refs, doc properties, equations, solver, text
  boxes, array formulas, autocorrect, external links,
  figures index, footnotes, mail merge, master document,
  presenter, readability, slide animation/master/
  transitions, sparklines, subtotals, theme variants,
  what-if, writer sections, inspector, tracked changes).
  Per-entry validation still runs before the duplicate
  check for that entry, so error precedence and messages
  are unchanged.
- Order-preserving dedup keeps first occurrence/spelling:
  editor sources/excludes fields, GFS prune candidates
  (keep-wins), retention prune ids, manifest singleton
  records, signing key ids, consolidation sources,
  tracked-change authors, filter colours/values (cached
  sort keys), groupby leaf groups, custom-show coverage,
  master-document order gaps, workbook duplicate sheets.
- Nested scans indexed: job-deps order plan (blocked/
  placed/longest were cubic), tracked-changes final
  blocks, slide-animation duplicate-order findings,
  restore-remap target collisions (pairs still emit in
  pairwise order), subtotals outline row groups, timeline
  restore case-collision check, unique job id suffixes.
- Fold-once: catalog pattern matching no longer clones
  the folded pattern per path and borrows already-folded
  paths; timeline search/picker borrow folded paths;
  restore-remap validation folds each prefix/path once
  instead of twice. MODE/MODE.SNGL (sheet and math funcs)
  counts in one pass, ties to the first-encountered value,
  -0/0 counted as one value, NaN never the mode.
- Pinning tests cover dedup order, keep-wins pruning,
  pattern folding (including expanding Unicode folds),
  job-deps waves/blocked/critical path, collision pair
  order, final-block/author order, duplicate-order pair
  order, and MODE tie/signed-zero behavior.

### Chief 1611 cycle 2026-12-27 lane 5: Core/Explorer -- quadratic scans and repeated folds removed across eight modules

Semantics-preserving performance/hardening bundle in
`crates/core` only (no new dependencies); behavior is
pinned by new `chief1611_tests` in each touched module
plus the existing suite.

- `namecheck`: `audit_names` computes both equivalence
  keys once per sibling and answers suggestion-collision
  checks from owner indexes instead of recomputing every
  sibling's keys for every candidate probed (quadratic to
  cubic on large directories); `audit_tree`'s non-UTF-8
  suggestion check uses the same indexed exact/key sets.
  Reserved-stem test is allocation-free for ASCII and
  short-circuits long stems; component truncation tracks
  byte/UTF-16 counts incrementally instead of cloning and
  recounting per character; long hostile names use a set
  for first-occurrence invalid-char tracking.
- `library`: sidecar parse is indexed (collections
  replace-by-name, favorites/recents de-duplication, and
  folder-view cap replay over a lazy deque) instead of a
  linear rescan per section; recents stop being examined
  once the capacity that truncation would keep is full.
  `set_tags` and `duplicate_collection` hash folded names
  once; serializers stream into one buffer (`quote_into`)
  with no per-field temporaries or lossy-path vectors;
  organize-rule matching is allocation-free (stored
  extension comparison and ASCII-insensitive substring
  unchanged, including hand-built uppercase extensions
  still never matching) and destination expansion is
  single-pass with the old chained re-expansion of
  placeholders inside substituted values preserved.
  Age-horizon and mtime-difference arithmetic saturate.
- `cleanup`: classifier and tag parsing compare ASCII
  case-insensitively in place (no folded name/extension
  copies); the scan carries in-cache/in-downloads booleans
  instead of cloning a lowercased component vector per
  directory; hard-link reclaimable accounting uses the
  scan-time inode key/link count instead of re-statting
  every candidate twice; totals/listing are one bucketed
  pass; protected-path matching allocates no prefix
  vectors and normalizes the path once.
- `checksum`: algorithm tag/BSD-tag parsing normalizes
  into a stack buffer and rejects over-long/non-ASCII
  tags without allocating; manifest-name and sidecar
  suffix tests are ASCII-insensitive in place; manifest
  formatting pre-sizes its buffer and uppercases CRC
  digests in place; path normalization has an
  already-normalized fast path; report algorithm listing
  is a single pass.
- `file_tools`: manifest/plan duplicate checks and
  secure-erase work-list de-duplication are set-backed
  (were quadratic at the 100k caps); system-path
  judgement is component-wise in place with identical
  anchoring (including `/c:/windows` not matching);
  erase canonicalizes HOME once.
- `dup_plan`: `build_plan` resolves prefix spellings
  once and computes each copy's identity, preferred/
  protected verdicts, rank, and mtime exactly once
  (previously re-stat/re-canonicalize/re-format up to
  three times per copy); plan text streams into a
  pre-sized buffer, bytes unchanged.
- `index`: crawl borrows already-lowercase extensions
  and names instead of folding per entry, junk-dir test
  is a length-dispatched match over the same set, and
  ranked search borrows already-lowercase names.
- `detail_columns`: column-id parsing is fold-free,
  canonical order is a match instead of repeated linear
  position scans, serialization streams, and layout
  parsing stops once every column is present so a
  hostile sidecar tail cannot force unbounded scanning.

### Chief 1611 cycle 2026-12-27 lane 1: Browser -- quadratic-scan and fold-allocation removal, bounded length guards

- `public_suffix`: rule matching compares trailing labels in
  place instead of joining them into a fresh string for each
  of the ~600 exact/private/exception/wildcard rules on every
  call; `is_public_suffix`/`registrable_domain`/`site_of_host`
  share one normalization/parse instead of re-parsing the host.
- `extension_tabs`: `*`-glob matching is iterative with
  single-star backtracking instead of recursive split-retry
  (exponential on multi-star patterns against long titles);
  title queries fold per character and lower the pattern once
  instead of allocating a lowercased title per tab/group.
- Sort comparators that allocated lowercased keys twice per
  comparison (`extension_registry`, `import_export`, `pickers`)
  now fold once per item or compare folded bytes in place;
  ordering and tiebreaks unchanged.
- Length-cap guards across the extension surface compare
  `chars().take(cap + 1).count()` instead of counting hostile
  input whole before rejecting it; `print` wrapping and
  `import_export` folder-path trimming are linear instead of
  recounting/re-joining per chunk/pop.
- Repeated ASCII folds removed where the folded copy was only
  compared: autofill classification/origin, declarative-net
  domain matching, CSP source keywords/nonce/hash prefixes,
  CORS safelist checks, HSTS/referrer/permissions-policy
  tokens, memory-saver host exceptions, restore form-kind and
  secret-hint haystacks, omnibox inline completion, engine
  stylesheet/`@import`/webfont checks (whole-sheet lowercase
  copies), download disposition/executable-name checks, and
  content-encoding names. Hand-built uppercase patterns that
  never matched a lowered host still never match.
- `gzip` back-references copy in chunks (overlap-safe periodic
  extension) instead of byte-by-byte; `regex` case-insensitive
  class ranges fold once per character with an ASCII fast path;
  `download_queue` de-collision probes reuse one lowercased
  buffer; `urlpattern` moves component strings instead of
  cloning them; bookmark/download search folds query tokens
  once and skips the URL fold when the title already matches.
- Behavior is pinned by new tests (suffix case/dots/exceptions/
  long hosts, many-star globs, wrap boundaries, domain-match
  case, encoding names, class folding incl. Kelvin sign,
  empty nonce/hash CSP values, de-collision numbering,
  omnibox completion case). No new dependencies.

### Chief 1611 cycle 2026-12-27 lane 4: Launcher/QuickSettings/Notifications -- quadratic scans, repeated folds, unbounded-input guards

- Launcher: search folds/splits each app once (word lists,
  acronym, category labels, pinned set hoisted out of the
  per-token loop; tiers skip when they cannot raise the
  score; tiebreak folded once, not per comparison);
  `recent`/`frequent`/`suggested`/`pinned_apps` resolve ids
  through a first-match index instead of a linear `get` per
  row; name sorts decorate with the folded key;
  `categories_present` is a single pass. Discovery dedup
  (desktop id, Start Menu id, parser key sets, desktop-list
  tokens) uses sets -- the desktop scan previously rebuilt
  the candidate id (slugify + format) for every entry
  already discovered, per file. Prefs apply/serialize/
  deserialize and agent sanitize maintain membership sets
  instead of rescanning pins/usage/groups; group-name folds
  are hoisted; `escape` is one pass; acronym/slugify count
  incrementally; length guards scan at most cap+1 chars.
- Launcher launch validation: wrapper scan is memoised by
  (argv offset, depth) -- a crafted argv of nothing but
  wrapper names re-scanned every suffix at every depth
  (exponential in the depth cap); flag/operand/secret/env/
  shell/interpreter probes compare ASCII case-insensitively
  in place instead of lowercasing every argument (and
  formatting `name=` per probe). Refusal decisions are
  unchanged, including glued/case forms (`fish -C`, `awk -F`).
- QuickSettings: tray menu and D-Bus property dedup are
  indexed with tombstones (input is unbounded before the
  cap; position scan + `remove(i)` per entry was
  quadratic), poison/identical-duplicate rules and order
  unchanged; tray sync restores pins in one pass and checks
  the selected key in place instead of two display sorts
  plus a formatted key per item; store duplicate-key check
  is a set and lines stream instead of collecting every
  slice; rfkill/pactl channel dedup is set-based, hard-line
  check is one pass, pactl percent padding is verified
  without formatting.
- Notifications: digest cap enforcement computes an evict
  set in linear passes (selection pinned against the old
  remove-in-loop algorithm by a reference test), digest
  merge/summarize are id/app indexed; batch expiry
  partitions items and drops digest ids in one pass;
  inbox search ASCII path is KMP (window rescan was
  field x query on near-match text); agent restore caches
  permission verdicts per app and folds digest needles
  once; ClearAll/ClearHistory dialog counts use an id set
  in one pass; assorted dedup sets (D-Bus action keys,
  persisted actions) and single-fold permission indexing.
- Semantics preserved throughout; new `lane4_tests` pin
  search tiers/tiebreaks, wrapper/secret decisions, digest
  cap selection against a reference implementation, tray
  poison order/pin restore, and near-match search. No new
  dependencies.

### Chief 1611 cycle 2026-12-27 lane 2: Calendar+Notes fold/index residuals

- Calendar search no longer allocates a lowercased copy of
  every haystack field per event/entry: a prepared
  `LowercaseNeedle` (new `textfold` module) streams ASCII
  haystacks through a KMP automaton and falls back to the
  exact allocating expression for non-ASCII haystacks
  (Unicode lowercasing is context-sensitive: final sigma),
  so results are bit-identical. Agent event/journal search,
  journal search (needle folded once, not per entry), the
  Leap-33 event filter (needles prepared once per search)
  and the agent filter re-check all use it; agent event
  search also indexes calendar names by id and computes
  `next_occurrence` once per hit instead of per sort
  comparison. Journal/task sorts use cached keys (lowercased
  summary built once, not twice per comparison), journal
  category counts hash-index by folded category (first
  spelling wins), the writing streak binary-searches its
  sorted days, and journal excerpts stream at most cap+1
  chars instead of materialising a whole description.
- Calendar quadratic dedupe/merge paths are indexed: ICS
  import categories (256 cap), attendees and partstats
  (5,000 caps), exported VTIMEZONE emission, `attendees_of`
  partstat lookup + dedupe, iTIP reply distinct/seen sets,
  scheduling duplicate attendees, CalDAV schedule user
  addresses, and export filename collision checks.
  `build_event` indexes props in one pass instead of
  rescanning per singleton name and per `get`; RRULE UNTIL
  checks are one alloc-free pass. Graph fetch merge indexes
  store positions by id and retires tombstones in one
  retain (duplicate tombstones still count once); graph
  write-queue enqueue coalescing is one scan per verb with
  unchanged precedence. Agent task/journal
  ambiguity+index is one pass. Length caps across agent,
  presence, scheduling, Leap-31 and transition planner stop
  at cap+1 chars instead of counting hostile input whole.
- Notes: tag counts hash-count by borrowed tag; title sort
  lowercases each title once (index-decorated); agent export
  counts each body once, bounded by the remaining budget,
  instead of counting oversized bodies whole twice; audit
  detail cap is bounded. Dedup tokenising tracks its char
  count instead of recounting per character, fingerprints
  stream without a refs Vec, and exact-group splitting
  verifies equality only within a secondary-hash bucket.
  ENEX embed renames, import hashes and export media are
  first-wins hash indexes (no per-span link clone).
  `notebook:` field filters stream the folded-name
  comparison and compare ids without allocating, per note.
  Editor vertical movement walks newline-to-newline instead
  of collecting every line per arrow press (clamping and
  column semantics pinned against a reference model);
  single-char insert checks are bounded. Tag/notebook
  normalisation, markdown excerpt collapse and slugify no
  longer collect/recount per character; tag-merge
  suggestions reuse separator-stripped forms and test the
  plural rule by suffix. Markdown link-destination cap is
  bounded.
- Semantics pinned by new `calendar7_hardening` /
  `notes7_hardening` integration tests plus unit
  equivalence tests (final sigma, first-wins dedupe,
  duplicate tombstones, move-vertical reference model).

### Chief 1441 cycle 2026-12-27: Explorer/core perf bundle -- batch-rename grouping, shared search match cache, allocation-free organize/archive scans

- `rename::plan_batch_rename` is no longer quadratic in the
  batch and linear-in-folder per row: equivalence keys are
  computed once per name, rows are grouped by parent with
  target/source/moving-source key-count maps (duplicate =
  count >= 2 in the parent group), and each distinct parent
  directory is scanned once into a key-to-names map instead
  of once per row. A 10k-row batch in a 100k-file folder
  previously cost on the order of 10^9 equivalence-key
  computations. Conflict semantics unchanged: duplicate
  targets/sources, existing non-moving occupants,
  chain/swap moving sources, case-only self-renames, and
  the unreadable-parent existence-probe fallback.
  `analyze_batch_rename` likewise precomputes keys and
  counts instead of an O(n^2) pairwise scan recomputing
  both keys per comparison.
- `search::Query` matching shares one lazy per-entry cache
  across all terms (and `!`/`|` recursion): the lowercased
  name and formatted modified date are computed at most
  once per entry, and filter-only queries (`ext:`/`size:`/
  `kind:`) no longer lowercase every name in a 100k-entry
  index at all. Path terms skip the backslash-replace
  allocation when no backslash is present.
- New `entry::lower_cow`: exactly `to_lowercase()`, borrowed
  when the text is already its own lowercase form.
  `organize_plan` rule matching uses it for name/needle/
  prefix/suffix (and skips name lowering entirely when no
  name condition is set), and compares extensions
  allocation-free instead of normalizing per candidate;
  `archive_browse` search uses it for name/full-path.
- `archive_browse` child sorting lowercases each child name
  once instead of twice per comparison (a flat 100k-entry
  archive previously allocated millions of strings to
  sort); stable order and tie-breaking unchanged.
- Pinned by new `chief1441*` tests in rename, search,
  organize_plan, and archive_browse, including a 2000-row
  batch in a 4000-file folder and non-ASCII extension
  non-folding. No new dependencies; CI untouched (off).

### Chief 1441 cycle 2026-12-27 lane 2: Search residuals -- bounded length guards, fold-free validators, indexed unit lookup

- Length guards no longer scan hostile input whole
  before rejecting it: a shared `char_count_exceeds`
  (scans at most cap+1 chars, byte-length shortcut) and
  borrowed `bounded_char_prefix` in
  `crates/crabby-search/src/lib.rs` now back the query,
  id, expression, conversion, manifest, saved-search,
  hotkey, exclusion-pattern and smart-folder caps that
  previously ran `chars().count()` over unbounded text.
  Query diagnosis borrows its bounded prefix instead of
  collecting a 16k-char copy per keystroke.
- `query_recovery`: operator value validators
  (size/date/kind/ext) compare ASCII case-insensitively
  in place instead of lowercasing the whole value per
  call; near-miss edit distance rejects over-long
  operator names before collecting them (a 16k-char name
  was collected per known operator); contradiction
  checks are one term pass instead of four; relaxation
  planning judges brokenness once per term and splits
  phrases once. Diagnostic kinds, order, messages and
  fixes are unchanged.
- `explain`: facet counts and result grouping are
  single-pass over fixed category slots (was a rescan
  per category / linear group search per item), the
  summary streams into one buffer, token texts move
  instead of cloning, and typo suggestions keep a
  bounded top-three by insertion instead of collecting
  every matching vocabulary word per term. Scores,
  order and tiebreaks are bit-identical.
- `calc`: word lookaheads (implicit multiplication,
  percent, function dispatch) compare parser word
  slices in place instead of collecting/lowercasing a
  String per check; number grouping validates on the
  char slice; `looks_like_math` evaluates first and
  skips the fifteen function substring scans when an
  operator already qualifies.
- `unit_convert`: unit/alias lookup binary-searches
  compile-time sorted indexes (stable, first-match
  preserved) instead of linearly scanning both tables
  per connector candidate; normalization is one pass /
  one allocation; connector candidates stream in the
  exact old (position, longer-first) order without
  lowercasing, collecting or sorting; the number scan
  in `parse_single` is a single space-run pass instead
  of a collected index rescanned both ways per space.
- `overlay_chips`: label cleaning stops once the
  cleaned stream provably exceeds the bound, labels
  with prefixes/suffixes clean from parts without
  formatting the unbounded label first, and only
  explanation chips that survive bounding are cleaned
  (overflow count still reflects the full total).
- `smart_folder`: entry validation checks bounded
  lengths before basename/control scans, extension
  classification compares in place, prepared
  extension/kind membership is binary search / bitmask,
  kind counts use fixed counters, and match labels
  build only when a match is retained.
- `agent`: provider-note clause checks are fold-free
  and path-component counting splits each word once.
  New `chief1441*` tests pin every changed path against
  reference implementations of the old algorithms.

### Chief 1441 cycle 2026-12-27: Mail threading/MIME residuals -- deep-chain depth cap linear, encoded-word and QP scans bounded, base64 streaming

- `threading::plan_threads` depth cap is one index-order
  pass with maintained depths (re-parenting only shallows
  the moved subtree, so the caps performed and their order
  are identical) instead of recomputing all depths after
  every cap, which was cubic on a deep reply chain;
  `compute_depths` is memoized with the old bounded walk
  kept as a cycle fallback. Children sort no longer clones
  every node id, thread sort lower-cases each subject once
  instead of per comparison, and a hostile References list
  over 128 entries dedups through a hash set instead of a
  quadratic scan (counts unchanged).
- `normalize_thread_subject` strips stacked `Re:`/`[list]`
  prefixes by slicing instead of copying the remaining
  subject per prefix, and checks the trailing `(fwd)`
  without lower-casing the whole subject;
  `canonical_message_id` borrows when nothing needs
  stripping, so an oversized header is refused without
  first allocating a cleaned copy.
- `decode_header_value` bounds its encoded-word delimiter
  searches by the charset/encoding/payload caps it already
  enforced, so a value full of unterminated `=?a?B?`
  prefixes no longer rescans the tail per prefix;
  `decode_quoted_printable` emits a non-padding space run
  whole instead of rescanning it from every space;
  `parse_id_list` keeps only the last 64 References ids in
  a ring of slices instead of allocating every id named;
  header value/folding caps and the display-text cap now
  slice/truncate in place instead of collecting copies,
  and `sanitize_display_text` stops at its cap instead of
  scanning an invisible-character tail.
- `base64_decode` decodes streaming in 4-symbol groups
  with range-matched symbol values: no intermediate symbol
  vector (up to 96 MiB on a maximal body) and no linear
  alphabet scan per character, with identical strict
  padding/trailing-bit refusals; `base64_encode`
  pre-sizes its output.
- Duplicate detection hashes bodies without allocating a
  String per character and builds the formatted near-key
  once per distinct (subject, sender, body) instead of
  once per message, merging by that key exactly as before
  (a `|` in a subject/sender that formats two tuples to
  one key still merges them, in input order).

### Chief 1441 cycle 2026-12-27: Store sidecar-book hardening -- decode byte caps, linear validate/findings/merge scans

- Every sidecar-book `decode()` now refuses oversized
  input by name (`"<book> file is too large"`) at the same
  byte bound its file loader already enforced, before any
  header/record scanning: addons, bundle-depth, bundles,
  compat, app-detail, dev-responses,
  developer-verification, download-history,
  download-queue, editorial, family-approvals, gift
  plans, parental, preorder, price-history,
  ratings-histogram, region-pricing, reviews,
  sandbox-grants, search-facets, sharing, storage-usage,
  subscriptions, update-notes-diff, update-scheduling
  and wishlist. Previously only the loader capped reads,
  so a direct decode of unbounded text built (and
  quadratically re-scanned) a huge book only to refuse it
  in `validate()`. Exactly-at-bound input is unchanged
  (still refused as malformed content, not by size).
  Install/uninstall journal decodes likewise refuse over
  their journal byte bounds by name, version-history
  decode gains a named 16 KiB bound (`MAX_HISTORY_BYTES`,
  64 records encode well under it), and addons decode
  refuses ownership records past the bound during the
  scan with `validate()`'s existing message.
- Quadratic duplicate scans in `validate()` are now
  seen-set lookups with identical error order/messages
  (entry validation before the duplicate check,
  first duplicate named with its own spelling):
  bundle-depth (entries and owned items), dev-responses,
  developer-verification, download-history,
  family-approvals, ratings-histogram, region-pricing,
  subscriptions, update-scheduling, preorder (offers,
  duplicate-live reservations, reservation offer lookup)
  and update-notes-diff. Install/uninstall journal
  repeat-app checks use a folded-id set likewise.
- Findings/diff/merge rescans are linear: family
  approvals duplicate-pending facts are indexed once
  (same line, same output position, first-match id
  semantics kept), region-pricing findings group by
  folded app id once (first-seen spelling/order kept),
  update-notes added/removed/unchanged use folded note
  key sets, and portability journal/history merge and
  preview counts use identity key sets (duplicates
  inside the incoming side still append exactly once).
- 42 new `chief1441*` tests pin the oversized/at-bound
  decode refusals, case-fold duplicate semantics,
  findings grouping/order and merge dedup. No new
  dependencies; `deps.rs`/`version_range.rs` untouched.

### Chief 1441 cycle 2026-12-27: Browser per-frame/per-keystroke quadratics and unbounded candidate scans

- `anim_clock`: a tick no longer scans retained animations
  and snapshots linearly per walked element (quadratic at
  the 20k-snapshot cap). First-match path indexes are built
  once per tick and extended as entries are pushed; the
  previous snapshot is borrowed for the transition diff
  instead of cloned per element; seen-animation membership
  borrows the path slice instead of cloning it into a tuple
  key; `adopt_web_animations` dedups by pointer set instead
  of rescanning adopted animations per offer, every tick.
- `dom_arena`: descendant walks read child lists in place
  (no per-node clone, no whole-tree vector for first-match
  lookups); `get_element_by_id` and `query_selector` stop
  at the first match in the same order
  `query_selector_all` produces; selector dedup is hash
  based with first-occurrence order, so broad selectors
  are no longer quadratic in their result size.
- `strip`: tab-payload membership goes through a small
  `IdSet` (in-place scan up to 16 ids, hash set past that)
  across drag/drop/keyboard/selection/tear-off paths;
  group settle computes the remaining-member range in one
  prefix pass instead of rescanning the strip per member;
  group join/leave loops use a first-index map instead of
  a strip scan per payload tab; `begin_multi` dedup and
  selection prune are hash based; torn-URL validation is
  one bounded pass with a prefix test instead of
  count + rescan + whole-URL lowercase.
- `favicon`: candidate discovery is an iterative preorder
  walk (hostile DOM depth no longer recurses), keeps only
  each URL's best score, and prunes past 512 distinct URLs
  to the best 64 -- provably invisible to the final top-8
  -- instead of collecting and sorting unbounded icon
  links; scheme test reads prefix bytes, no whole-URL
  lowercase.
- `local_search`: result extraction finds anchors/closes
  ASCII case-insensitively in place instead of lowercasing
  the whole page, and caches the next `</a>` so nested or
  unclosed anchors cannot rescan the tail per anchor;
  entity decoding skips absent-needle passes (sequential
  order, so double-decode semantics unchanged); host
  block/boost tests stop formatting `.{rule}` per
  comparison; URL normalization builds one buffer; merged
  results reuse the host computed at insert; percent
  encoding writes hex digits directly.
- `css_anim`: keyframe `properties()` dedups by hash set
  (first-seen order kept); the keyframe `!important` test
  checks tail bytes case-insensitively instead of
  lowercasing every declaration value.
- Semantics preserved throughout, pinned by new
  `chief1441*` tests in each touched module. Residuals
  noted for later cycles: transition position lookup in
  `anim_clock` still scans (removal shifts indices),
  `strip` select-range position lookups, and the
  engine/js hot paths were out of this bundle's scope.

### Chief 1341 cycle 2026-12-27: Explorer grouping/filter residuals -- sigma neighbours probed once and cached, grouped-grid hit fast paths

- Residuals from the 1241 pass, all in
  `crates/core/src/grouping.rs`, semantics preserved exactly:
- Sigma neighbours outside the static classification table no
  longer force an allocating whole-name `to_lowercase()`
  reference fold per candidate. The neighbour is classified
  once by folding a tiny probe context (`"{c}Σ1A{c}Σ"`) with
  std's own final-sigma rule -- the reference semantics
  themselves -- and cached in the per-listing scratch (bounded
  at 512 distinct neighbours; past the cap it is probed
  exactly but not cached). Repeated candidates sharing a
  modifier letter, titlecase digraph, Hebrew/Thai mark, kana,
  or any other unlisted neighbour now fold in the reused
  buffer like every other sigma candidate. The allocating
  reference fold remains only as a fallback for a neighbour
  even the probe cannot read (in practice only `Σ`/`σ`/`ς`
  themselves, which the static table already classifies).
  Pinned against the whole-string reference across the
  neighbour battery in every sigma position, cache reuse and
  cap, and 100k candidates carrying an unlisted neighbour.
- `grouped_grid_hit` without precomputed tops: the general
  case stays O(groups) -- that is a lower bound, since every
  earlier segment's remainder modulo `cols` moves the band
  tops, so repeated hit-testing should use
  `grouped_grid_hit_with_tops` -- but the cases with a direct
  formula are now sublinear: single-column grids and
  nothing-visible grids binary-search direct-formula band
  tops, and a point past an O(1) upper bound on total height
  (clicks below the last group) returns `None` without
  scanning. The remaining linear scan avoids the `div_ceil`
  division for empty/single-row groups, with its cumulative
  arithmetic order unchanged. All paths pinned against the
  linear scan across layouts (collapsed groups, rows before
  the first band, bands past the visible end, zero/negative
  band height, NaN/infinite points) and at 100k rows /
  5k groups.

### Chief 1341 cycle 2026-12-27: Mail search index -- suggest range scan, removal run drain, negated clauses as exclusions

- All in `crates/crabby-mail/src/search_index.rs`, semantics
  preserved exactly (scores bit-identical, same ordering):
- `suggest` no longer scans the whole vocabulary per
  keystroke or builds a doc-id hash set per matching term:
  postings are key-ordered (`BTreeMap`), so prefix matches
  are one contiguous range, and a term's distinct-doc count
  is its number of contiguous same-doc posting runs.
- `remove_message` drains the doc's one contiguous posting
  run per term instead of `retain`-scanning (and
  string-comparing) the entire posting list of every
  contributed term, tail included.
- Negated clauses no longer materialize a candidate map of
  the whole complement (every indexed doc cloned, each with
  an empty field set) to intersect with the positives:
  positives intersect first (smaller side iterated) and
  negated clauses contribute a borrowed exclusion id set.
  Only-negated groups still yield the zero-score complement,
  built in one pass. Term-clause scoring also accumulates
  under borrowed ids, cloning each doc id once instead of
  once per posting.
- Pinning tests: suggest range boundaries and distinct-doc
  counting across fields/replacements/removals, removal of
  first/middle/last runs with survivors' hits unchanged,
  negated term/field/filter/phrase equivalence in either
  clause position plus only-negated and OR-group cases,
  and exact capped sets over a 20,000-doc corpus.

### Chief 1341 cycle 2026-12-27: Search residuals -- packed PreparedField, clipboard titles folded once per snapshot, federation invalid verdicts decided once

- `PreparedField` is one allocation instead of three:
  the original-chars Vec (read only for word-boundary
  checks), folded-chars Vec, and `usize` index map are
  now a single Vec of 8-byte packed entries (folded
  char, original char index, boundary flag decided
  while folding), down from ~16 bytes per char across
  three allocations per field scored. Scores and
  highlight indices are unchanged, pinned against a
  three-Vec reference scorer over expansion (ß,
  ligatures), contraction (combining marks, İ),
  camelCase/separator boundaries, sigma, fullwidth,
  and the query/text caps.
- Clipboard entry titles fold once per snapshot
  instead of once per entry per keystroke: the
  snapshot caches each title's `PreparedField`
  (titles are at most 91 chars, snapshots at most
  1,000 entries, and a store refresh rebuilds the
  snapshot so the cache cannot go stale), and scoring
  borrows it alongside the already-shared probe
  subtitle/keywords. Title-only fuzzy hits and
  repeated-query results are pinned unchanged.
- Federation planning decides invalid candidates
  once: `candidate_tier` returns a verdict
  (match / no-match / invalid / empty-fold) instead of
  a bare `None` the caller re-derived by re-running
  `valid_id` and re-sanitising (allocating) the title
  for every non-matching visible candidate, plus a
  `valid_id` re-check on the match path that could
  never fire. `invalid_skipped` / suppression counts
  are unchanged across visible, private, suppressed,
  browse, and empty-fold-query cases, pinned by tests.

### Chief 1341 cycle 2026-12-27: Browser manager/agent search bounds -- query token/scan caps, windowed manager rows, early-stopping agent search

- Retry of the blocked 1241 Browser lane, all in
  `crates/crabby-browser`, semantics preserved inside the
  new bounds (equivalence pinned by tests):
- `query_tokens` already capped the token count at 16;
  now the scanned query prefix is capped at 8,192 bytes
  (char boundary) and each token at 1,024 chars before
  lowercasing, so one huge whitespace-free token or
  megabytes of leading whitespace is no longer copied
  whole and substring-scanned against every field of
  every row. The permissions manager, the one search
  with no token cap at all, gets the same bounds with
  its ASCII-only folding kept exact, and tab search
  bounds its phrase the same way.
- Windowed search for history/bookmarks/downloads,
  reading list (filtered and sorted), and site
  permissions: total match count plus only the painted
  window (12/12/12/9/8 rows), so manager pages no longer
  collect and string-clone/thumbnail every match on
  every frame to show a dozen rows. Agent surfaces
  (`list_bookmarks`, `list_reading_list`,
  `search_history`, `list_site_permissions`) stop
  scanning at `MAX_RESULTS` matches instead of
  collecting all matches to take 200; the history audit
  log counts query length with a bound.
- Adjacent quadratic manager scans fixed exactly:
  reading-list filter+sort composition uses a hash
  keep-set instead of `Vec::contains` per item,
  title/host sorts precompute lowercase keys instead of
  allocating per comparison, and tag/host counting is
  hash-based instead of a linear find per tag/host.
  Permissions matching no longer builds a lowercased
  haystack string per entry.

### Chief 1341 cycle 2026-12-27: Store residuals -- wanted-ranges dedup indexed, droppable-parent substring semantics pinned

- `plan_optional` wanted-ranges dedup is no longer a
  linear scan: repeat wants for an already-included app
  probe a per-app, per-kind hash index of raw range
  texts instead of rescanning every range recorded for
  that app (quadratic when many of the 4,096 capped
  relations name one app). Semantics preserved exactly:
  dedup key is (kind, raw range text), the first want's
  reason is kept, the pinning want seeds the index, and
  recorded order (the order soft-range misses are
  reported in) is unchanged. Pinned at scale: 400 repeat
  soft wants + 50 repeat required wants report each
  missed soft range once, and 300 distinct soft ranges
  are all recorded in order.
- Droppable-parent attribution in `resolve_install_full`
  is documented and test-pinned rather than changed:
  blame for a blocker is substring matching over the
  blocker text (a dependency id matches inside a longer
  id, e.g. `li` inside `libx`, and inside
  range/version/reason text; no token boundary), the
  conflict site alone is anchored to the exact
  `"<app> conflicts with "` prefix/suffix, and the
  batch-resolver site matches the soft app's own id,
  plain dependency ids, or declared conflict ids as
  substrings. One drop per round, first match wins in
  the documented orders, and a consumed blocker
  surfaces in a later round if its cause survives the
  drop. Tightening this would change which soft
  inclusions drop versus which plans block, so the
  current semantics are now explicit.

### Chief 1241 cycle 2026-12-27: Explorer grouping/filter residuals -- parse dedup, O(log groups) hit-testing, sigma candidates stop allocating

- Residuals from the 1211 filter/grouping pass, all in
  `crates/core/src/grouping.rs` (plus the
  `grouped_grid_hit_with_tops` re-export in `lib.rs`),
  semantics preserved exactly:
- `parse_filter_query` dedup is no longer linear:
  `ext:` lists dedup through a hash set past 16 entries
  (first-occurrence order and ASCII-lowercased storage
  unchanged; duplicates below the threshold compare in
  place and allocate nothing) and `kind:` dedups by
  bitmask. A query naming 50k extensions twice previously
  cost O(n^2) `contains` scans. Token/key/kind/modified/
  hidden comparisons, `is_structured_filter_query`,
  `GroupKey::from_str`, and `parse_size` units now compare
  ASCII case-insensitively in place instead of allocating
  a lowercased String per token.
- `grouped_hit` is O(log groups) instead of a linear scan
  per hit: band tops use the same direct formula as
  `grouped_header_top`, so hit-testing inverts paint
  exactly (collapsed groups sharing `at`, rows before the
  first band, and zero-height bands pinned against the
  old linear scan; negative band height keeps it
  verbatim). New `grouped_grid_hit_with_tops` does the
  same for grouped grids given `grouped_grid_header_tops`,
  mirroring `grouped_grid_cell_top_with_tops`.
- Sigma candidates no longer allocate: when a substring
  pattern and a name both carry a sigma variant, the name
  is folded exactly as whole-string lowering would --
  final sigma `ς` vs `σ` decided from cased /
  case-ignorable context -- into the reused scratch
  buffer instead of allocating `name.to_lowercase()` for
  every relaxed-match candidate. Neighbours the local
  classifier cannot classify confidently (std exposes no
  Cased/Case_Ignorable properties) still take the
  allocating reference fold for that one name, so
  final-sigma semantics are unchanged in every position.
- Adjacent same-class surfaces: selection-summary kind
  counting uses a fixed per-kind counter array instead of
  a linear label scan per entry; `CollapsedGroups`
  serialize writes one buffer instead of a String per id,
  parse skips the unescape allocation for plain ids, and
  collapse-all/parse/from-ids stop at the 256-group cap
  instead of scanning huge inputs to no effect.

### Chief 1241 cycle 2026-12-27: Store resolver/catalog residuals -- worklist closure, indexed batch lookups, reverse conflict index

- `deps::resolve_install` closure is one borrowed-key
  worklist pass (each app expanded once when first
  reached; a stricter minimum arriving later still
  raises the recorded minimum) instead of the
  expand-until-stable loop that cloned every closure
  key and rescanned every reached app per round.
  Blocker dedup and duplicate-installed detection are
  hash sets, and the topological DFS holds borrowed
  ids with O(1) blocker/cycle dedup. Closure set,
  strictest minimums, cap refusal, order, and blocker
  spellings are unchanged.
- `deps::resolve_install_full` builds first-match
  relations/installed indexes once, borrows live ranged
  edges per drop round instead of cloning them, groups
  required edges by declarer for the seed walk and
  cycle check, indexes synthetic-edge insertion and
  forced-app membership, deduplicates declared
  conflict pairs and appended blockers by hash set,
  and walks the mixed cycle check over borrowed ids.
  `version_range::plan_optional` accepts borrowed
  requested/relation spellings (owned callers
  unchanged), deduplicates offered/installed records
  by hash set, answers the symmetric-conflict gate
  from a reverse conflict index instead of rescanning
  included/visiting/installed apps per visit, sorts
  edges by borrowed keys, and drops over-budget apps
  with a running total and one final retain.
- `Catalog::get_many` and `Manifest::entries_for`
  batch lookups (input order, duplicates, first-match
  and case-variant-ambiguity semantics exactly as the
  single lookups; small batches keep the scan, larger
  ones build an index once), now used by the agent
  batch install/uninstall preflights, update-plan
  downgrade guard and channel-switch report, and the
  CLI merged-catalog listing, which previously
  rescanned the catalog/manifest per app. Single
  `Catalog::get`, `ManifestEntry::revocation`, and
  `delta_for` stay linear by design: the lists are
  public/unsorted and validation caps
  revoked/deltas at 64 per app, so per-lookup
  indexing would cost more than the bounded scan;
  first-match/first-usable-match semantics are pinned
  by tests.
- Manifest validation duplicate checks (delta sources,
  revoked versions, depends/conflicts/range targets)
  use borrowed/folded-once hash and B-tree sets
  instead of linear Vec scans with repeated
  lowercasing and version clones per entry; error
  order and messages are unchanged.

### Chief 1241 cycle 2026-12-27 lane 2: Search tokenize/clipboard statics fold once, adjacent repeats removed

- `tokenize_query` (`crates/crabby-search/src/model.rs`) no
  longer collects the bounded query into a `Vec<char>`
  (~4 KiB per call) just to walk it once: it streams over
  a borrowed slice cut at the same 1,024-char cap, with
  phrase/escape/negation/token-cap semantics pinned
  against the collected-chars reference, including
  cap-cut tokens, phrases, and escapes.
- Clipboard probe statics fold once per query, not per
  entry: the probe subtitle (7 kinds x pinned) and
  keyword triple are a closed set of statics, now folded
  lazily into a per-query cache and shared by every
  entry via borrowed `PreparedFields` statics (only the
  per-entry title still folds). Scoring, weights, field
  order, and highlights are unchanged, pinned for every
  kind/pinned combination.
- Same-class adjacent repeats in `crabby-search`, all
  semantics-preserving: clipboard preview building is
  bounded while copying (a 256 KiB single line is no
  longer cloned whole, recounted per line, and
  re-collected at the cap); federation folds each query
  token once (empty-fold check reuses the matcher folds),
  folds candidate keywords/subtitle lazily only on a
  title miss and reuses the subtitle fold for dedup,
  streams the fuzzy subsequence scan instead of
  collecting two `Vec<char>`s per token per candidate,
  and tracks sanitised query length incrementally
  instead of recounting per char; typo suggestions
  tokenise the query and derive the scope prefix once
  per query instead of once per correction.

### Chief 1211 cycle 2026-12-27: Explorer filter/grouping residuals -- sigma allocation, O(1) membership and bucketing

- Residuals from the filter fold-once pass (#2054), all in
  `crates/core/src/grouping.rs`, semantics preserved exactly:
  a substring search over names containing capital sigma
  `Σ` no longer allocates a whole-string lowercase per
  entry. Per-character folding into the reused scratch
  differs from whole-string folding only in final-sigma
  `ς` vs `σ`, which is observable only when the pattern
  itself contains a sigma variant; that case searches a
  relaxed (`ς` mapped to `σ` on both sides) form first and
  falls back to the allocating reference fold only for
  names that relaxed-match, so final-sigma context
  (including case-ignorable neighbours) is decided
  exactly as before.
- `EntryFilter::apply` membership is O(1) per entry:
  kinds become a bitmask (one bit per `Kind` variant) and
  an extension list longer than 16 becomes a borrowed hash
  set built once per listing (exact, case-sensitive
  equality; small lists keep the linear scan, as does the
  single-entry `matches` extension check). Previously both
  were linear scans per entry, O(entries * list).
- Group bucketing is O(entries) expected instead of
  O(entries * groups): bucket identity is a borrowed key
  (static id, or the entry's own extension) in a hash map,
  and bucket id/label strings are allocated only when a
  group is first seen instead of formatted and cloned for
  every entry. First-seen order, group order (including
  Folders pinned first in both directions), indices, and
  totals are unchanged.
- Selection summary extension counting uses borrowed hash
  keys instead of cloning every file's extension and
  linearly scanning the distinct list per file; only
  distinct extensions are cloned for the result, and the
  count-desc/extension-asc order (including the `(none)`
  merge of empty and literal extensions) is unchanged.

### Chief 1211 cycle 2026-12-27: Browser library bulk scans stop allocating per row; active badge and getVisits short-circuit

- `matches_tokens` (history/bookmark/download/reading-list
  and extension-history search) lowercased and allocated
  every field of every row up front -- title + URL per
  row, every snapshot paragraph per reading-list row --
  even when the first field settled the query. Fields
  are now visited once with a matched-token mask, the
  scan stops when every token has matched, ASCII fields
  are searched case-insensitively in place (linear
  `contains` for lowercase fields and long tokens, so no
  quadratic window scan on crafted repeats), and only a
  reached non-ASCII field pays for exact Unicode
  lowering (final-sigma, ß, İ, Kelvin-sign cases pinned
  against the old spelling, plus the >32-token fallback).
- Bulk helpers in the same module: `clean_display_text`
  is one pass/one allocation (was collect, trim, collect,
  copy) on the restore/import per-row path, `folders()`
  dedupes on borrowed names and clones only unique
  folders (was a clone per bookmark at the 10,000 cap),
  and bookmark export writes escaped fields straight
  into the output (`html_escape` is a single pass; the
  chained `replace` spelling scanned/allocated five
  times per field, plus a `format!` temp per row).
- The toolbar downloads badge asked `active_count() > 0`
  every frame, scanning all 1,000 rows at the cap; it
  now uses `Downloads::has_active`, which stops at the
  first active row (newest-first, so normally the first
  few). `active_count` itself is unchanged and exact.
- `history.getVisits` collected and sorted every visit
  on each call (up to 100,000 on one URL) although
  visits are appended in recording order: a linear
  sortedness check now takes the direct path, and only
  an unsorted stored list (backwards clock, hand-ordered
  profile) pays for the same stable (time, visit ID)
  sort as before. Ordering, unvisited-URL, and
  invalid-URL answers are unchanged, pinned by a
  10,000-visit monotonic case and an out-of-order case.

### Chief 1211 cycle 2026-12-27: Mail phrase search linear in matching docs

- Mail search-index phrase clauses no longer rescan every
  phrase term's whole posting list for every field for
  every candidate doc (`phrase_is_adjacent` /
  `doc_has_all_terms`): a common phrase over D matching
  docs cost O(D^2 x terms x fields) posting visits, plus
  a positions clone and hash sets per doc, so a quoted
  phrase over a large mailbox (index cap 200,000) hung
  the search box. Each doc is now judged from the
  postings already gathered for scoring (borrowed, term
  index + field + positions; linear scans for small
  phrases, hash indexes past eight terms), so a phrase
  query is linear in the phrase terms' postings.
  Semantics are unchanged, including scattered-term
  matches at plain score, cross-field terms never
  counting as adjacent, repeated-term phrases
  (`"alpha alpha"` needs consecutive repeats for the
  bonus but one occurrence to match), field-restricted
  phrases, and the 64-position posting cap; pinned by
  targeted cases and a 20,000-doc phrase corpus with
  exact top-1,000 selection.
- The same surface's per-item allocations are gone:
  `tokenize` counts a token's length instead of
  rescanning and reallocating it for every character
  past the 64-char cap (a separator-free 65k-char body
  paid an allocation per character; truncation,
  including a lowercase expansion straddling the cap, is
  byte-identical), posting lookups borrow the list
  instead of collecting a `Vec` of references, and
  `search`/`suggest` select their capped top set before
  sorting instead of fully sorting every hit/prefix
  match (total-order comparators, so the selected set
  and order are exactly the sorted prefix).

### Chief 1211 cycle 2026-12-27: Search tokenises and folds once per query

- Residual from the providers/explain folding audit:
  `Engine::search` called `score_item` per candidate, so
  the same query was re-tokenised and every token
  re-folded (with a fresh KMP table) for each of up to
  20,000 items per keystroke, and each item's title,
  subtitle, and keywords were re-folded once per token --
  twice per token for quoted phrases (containment check,
  then rescore) and once more per negation. Tokens are
  now prepared once per query (`PreparedToken`: folded
  chars + KMP table) and fields folded lazily once per
  item (`PreparedFields`, shared by positive scoring,
  negations, and rank-hint highlighting, preserving the
  old short-circuits); a phrase is decided and scored by
  one KMP scan. The clipboard provider and the indexed
  files fuzzy fallback (up to 8 tokens x 60k entries) use
  the same prepared path, and highlight collection is
  sort+dedup once instead of a per-index linear scan.
  Folding stays per-char through the existing table --
  no whole-string lowercasing -- so ß/İ/final-sigma
  behaviour, ranking, keyword cap, and over-long-token
  precedence are unchanged, pinned by exact-score,
  phrase/negation, engine-vs-`score_item` equivalence,
  and a 20,000-candidate multi-token test.

### Chief 1211 cycle 2026-12-27: Store catalog/deps/addons/facets scans indexed

- Residuals from the Store update-check indexing:
  `revoked_installed` still rescanned every
  manifest entry per installed row, `merge_remote_catalog`
  counted and then rescanned the whole growing catalog
  (plus its release-note list) per manifest entry, and
  `Catalog::search` allocated a formatted, lowercased
  haystack per app. Revoked-installed now binary-searches
  the same sorted manifest index as `check_updates`
  (extracted as a shared helper), the merge folds through
  a folded-id index that marks case-variant duplicates
  ambiguous and joins newly pushed apps, with lazily
  seeded per-app note-version sets, and search reuses one
  haystack buffer (ASCII folded in place, non-ASCII
  char-wise into a second reused buffer, `Σ` keeping the
  whole-string final-sigma path) with duplicate query
  tokens folded after the 16-token cap. Semantics are
  unchanged: duplicate installed rows each name their
  yank, ambiguous manifest/catalog duplicates merge/find
  nothing, yanked offers are never presented, no
  downgrade, first note per version kept.
- Deps: `merge_relations` and `merge_ranged_relations`
  no longer rescan merged rows/deps/conflicts/relations
  per input row (exact case-sensitive identity,
  first-seen order, stricter minimum preserved), and
  `signed_install_blockers` plus its ranged companion
  look installed versions up in a shared first-match
  folded-id index instead of rescanning the installed
  set per dependency/conflict/range, blocker order and
  first-record-wins unchanged.
- Addons/search-facets: book validation uses folded-id
  sets instead of linear probes and per-record rescans
  (error precedence pinned), the collection quote and
  listing use a first-match ownership index and indexed
  per-currency totals (first-seen currency order and
  overflow point unchanged), facet counts are one pass
  over the filtered set instead of a rescan per
  category/platform/age, and `lines_filtered` filters
  once instead of up to four times. Pinned by
  naive-reference equivalence tests for search and
  revoked-installed, precedence/order tests for the
  rest, and 5,000-20,000-row scale tests per surface.

### Chief 1141 cycle 2026-12-27: Backup --partials single scan, discard re-verifies identity

- Residual from the bounded partial/catalog scans
  (#2018/#2032 and the catalog single-scan follow-up):
  the CLI `--partials` path scanned `snapshots/` twice
  -- once bounded for the exit code, once inside
  `partial_report_lines` for the report -- paying the
  100,000 examined-entries cap twice and letting the
  report and the exit code disagree under a racing
  writer. One `scan_partial_snapshots` pass now feeds
  both (`partial_report_lines_for`, mirroring
  `catalog_report_lines_for`), with output, cap
  wording, and exit codes (including truncated-scan
  exit 1 with nothing found) unchanged; the cap
  semantics are untouched (every examined entry
  counts -- dot, junk, unreadable -- and nothing is
  pulled past the cap). The scan-to-action race in
  `--discard-partials` is narrowed the same way: each
  partial's directory identity (file identity where
  std exposes one, plus mtime, from the scan's single
  stat) and `snapshots/`' own identity are
  re-verified immediately before removal, and
  anything not re-verified as the directory the scan
  judged is refused, never deleted. The residual
  window (final stat to recursive removal, in-place
  edits no directory stat can see) is documented on
  `discard_partial_snapshots`.

### Chief 1141 cycle 2026-12-27: Browser extension-history dangling referrers fixed, search bounded

- Bug: persisted extension history refuses to load whole
  if a visit's referring visit ID names a missing visit,
  but `deleteUrl`, `deleteRange`, and cap enforcement
  (item eviction and oldest-visit pruning, reachable from
  recording and library seeding) could each remove a
  visit another surviving visit referred to -- producing
  exactly that unloadable state. The store now keeps a
  reverse referring-visit index (visit ID to referring
  visits, grouped by item sequence) maintained on record,
  rebuilt with the other indexes, and cleared on
  `deleteAll`; every removal path clears the referring
  ID of survivors that pointed at a removed visit (the
  visit itself stays) and prunes the removed visits' own
  edges, and a recorded visit whose referrer cap
  enforcement removed in the same call reports
  `referringVisitId: "0"`. `deserialize` stays strict:
  the invariant is maintained in memory, not relaxed on
  load. Point deletion touches only items holding a
  referrer of a removed visit, not every visit.
- `history.search` no longer scans every visit of every
  item for the time-window check: the cached last-visit
  time settles it unless the item straddles the window
  end (last visit after it), and only then are its
  visits scanned. Results are selected to the
  `maxResults` top set before sorting instead of fully
  sorting every hit. Window inclusivity and ordering
  (most recent first, ties by higher item ID) are
  unchanged, pinned by window-edge and top-N tie tests
  plus delete/cap referrer chains with serialize
  round-trips.

### Chief 1141 cycle 2026-12-27: Search exclusion labels share ancestors; providers/explain fold once
- `PreparedExclusionLabel::child` no longer clones the
  ancestor component `Vec` for every entry: a child is
  an `Arc` node over its parent's node plus only its
  own folded components (chains flatten past 16 hops so
  matching access stays bounded-hop; cloning a label is
  one `Arc` bump). Equality and matching are by folded
  components, unchanged including ß->ss and final-sigma
  folding, pinned by structural sharing assertions,
  deep-chain flattening equivalence, and a 50,000-entry
  shared-parent pass against one-shot folds.
- Providers/explain lowercasing audit: clipboard body
  search folds a non-ASCII entry prefix once per entry
  into a reused buffer (was once per token per entry),
  title-side scoring tokenises the query once and scores
  borrowed fields with static kind keyword/subtitle
  tables (was a probe item allocation per entry),
  `looks_sensitive` searches ASCII needles
  case-insensitively in place and only copies text when
  format characters are present (was two whole-text
  copies per call), and typo suggestions fold each term
  and vocabulary word once with stack DP rows (was two
  `Vec<char>` folds plus heap rows per term x word, a
  collected string per title, and repeated ASCII folds
  per word/term). Match, ranking, suggestion order, and
  sensitive-shape semantics are unchanged, pinned by
  equivalence tests against the previous spellings
  including sigma/ß/İ cases.

### Chief 1141 cycle 2026-12-27: Explorer filter folds pattern once

- `EntryFilter::apply` lowercased (and allocated) both the
  name pattern and every entry's name for each entry in a
  listing, and wildcard patterns rebuilt their folded
  pattern `Vec` per entry — over 200,000 allocations to
  filter a 100,000-file folder. The pattern is now folded
  once per `apply` and names fold into a reused scratch
  buffer, so filtering allocates nothing per entry after
  warm-up. Semantics are unchanged, including whole-string
  substring folding (names containing `Σ` keep the
  allocating reference path for final-sigma) and
  per-character wildcard folding, pinned by equivalence
  tests against the old expressions and a 100,000-entry
  listing test.

### Chief 1141 cycle 2026-12-27: Store update check linearithmic
- `check_updates` no longer rescans caller-sized inputs
  quadratically: the `seen` Vec was linearly probed (with
  a fresh lowercase allocation) twice per installed row,
  offers were rescanned per row, and `Manifest::entry`
  rescanned every manifest entry per row. Borrowed
  indices sorted by ASCII-folded app id now group
  installed rows and binary-search the manifest, making
  the check O((n + m) log (n + m)) with no per-row
  allocation. Semantics are unchanged: ASCII
  case-insensitive identity, first-row spelling/version,
  disagreeing duplicates and case-variant-duplicated
  manifest entries yield no offer, yanked offers are
  never offered, and offers stay sorted by app id,
  pinned by equivalence tests against the naive
  reference algorithm and a 20,000-row / 5,000-entry
  scale test.

### Chief 1111 cycle 2026-12-27: Browser history/downloads indexes

- Residual from the bookmark indexing work (#2021/#2033):
  library history `record`/`remove` scanned every entry
  comparing URL strings per navigation, downloads
  `get`/`get_mut` scanned the whole list per progress
  report, and the extension history store scanned all
  items per lookup, all visits per referring-visit check,
  and rescanned every visit per cap prune (quadratic when
  a bulk seed landed over the 100,000-visit cap). All
  three stores now carry sequence indexes in the bookmark
  pattern (positions recovered by rank over a bounded
  retired-sequence list, amortized compaction), the
  extension store caches last-visit times and the total
  visit count, cap enforcement is batched with bounded
  candidate selection, `top_sites` selects instead of
  fully sorting, and persisted-state loading attaches
  visits through an id map. Ordering, duplicates,
  counts, eviction/prune choices, and persistence format
  are unchanged, pinned by churn/equivalence tests
  against a naive model and serialize round-trips.

### Chief 1111 cycle 2026-12-27: Search query path folds without per-entry allocation
- Manifest query no longer lowercases (and allocates)
  every entry's relative path: ASCII paths match
  allocation-free against the original spelling
  (byte-wise ASCII folding, exactly `to_lowercase()`
  for ASCII), and non-ASCII paths fold into one reused
  buffer (whole-string folding only for paths
  containing `Σ`, whose final-sigma form is
  context-dependent). Exclusion matching likewise no
  longer collects a parts `Vec` per entry (or per
  root-context prefix): it reads folded components in
  place through a borrowed view, and the anchored
  match DP runs on stack rows for ordinary depths.
  Match and ranking semantics are unchanged, pinned by
  equivalence tests against the whole-path
  `to_lowercase()` reference and joined-label
  exclusion matching across the stack/heap boundary.

### Chief 1111 cycle 2026-12-27: Store bundle quote owned-list linearithmic
- `Bundle::quote` no longer rescans the whole caller-sized
  `owned` list (agent/CLI csv, previously uncapped) for
  every entry to detect duplicates, nor linearly probes it
  per bundle item: one borrowed-key map makes the quote
  O(n log n) with no clones. Semantics are unchanged,
  including exact/case-sensitive duplicate matching and
  error precedence (earliest invalid-or-duplicated index
  decides, validation winning a tie), pinned by precedence
  tests and a 50,000-entry owned-list test.

### Chief 1111 cycle 2026-12-27: Backup catalog-consistency scan accounting
- Residual from the bounded snapshot/partial scans
  (#2018/#2032): `catalog_consistency` walked
  `snapshots/` via `entries.flatten()`, so unreadable
  entries were neither counted toward its 100,000-entry
  cap nor reported (an all-unreadable catalog was
  unbounded work and could still be called sound), and
  it pulled one entry past the cap to prove truncation.
  The catalog scan now counts every entry the OS yields
  (snapshots, partials, dot entries, junk, unreadable)
  toward `MAX_CATALOG_SCAN_ENTRIES`, never pulls past
  the cap (exactly-at-cap reports truncated/unproven,
  matching #2018/#2032), counts unreadable entries in
  the new `CatalogReport::unreadable_entries` (any make
  the catalog unsound), and names truncation/scan
  errors in the report lines. `--catalog-check` already
  exited 1 on unsound/truncated and now prints lines
  from the same single scan it judged. A partial past
  the cap behind over-cap junk remains unreachable by
  discard re-runs alone; the catalog report now says so
  and names the junk to clear by hand first.

### Chief 1041 cycle 2026-12-27: Search entry labels fold once

- Residual from the fold-once exclusion work: every
  entry still refolded its whole relative path, so
  siblings and descendants refolded every shared
  ancestor per entry. Tree walks (scan, signature
  polling, watch-dir collection) now carry the
  parent's folded label on the stack and fold only
  each entry's own name (`PreparedExclusionLabel::
  child`, components `Arc`-shared); flat passes
  (manifest diff, query) cache each distinct parent
  directory's folded label for the pass
  (`ExclusionLabelFolder`, bounded cache). Matching
  semantics are unchanged, pinned by equivalence
  tests against one-shot folding and `exclusion_for`,
  including past the cache cap.

### Chief 1041 cycle 2026-12-27: Notes attachment dedupe linear

- ENEX attachment-name dedupe no longer reprobes suffixes
  from ` (2)` for every same-name resource (quadratic over
  an import of up to 10,000 notes x 256 resources into one
  folder, on top of the capped folder scan from #2022).
  Batch allocation goes through `FileNameDeduper`, whose
  per-base next-suffix counter makes each allocation
  amortized O(1); naming semantics are unchanged (gaps
  fill first, pre-existing suffixed names are skipped,
  literal suffixed names are taken as-is), pinned by
  equivalence tests against the one-shot probing path and
  a 50,000 same-name allocation test.

### Chief 1041 cycle 2026-12-27: Backup partial-snapshot scan bound

- `list_partial_snapshots` (and the partial report/discard
  passes built on it) now examines at most
  `MAX_PARTIAL_SCAN_ENTRIES` (100,000, matching
  `MAX_SNAPSHOT_SCAN_ENTRIES`) entries of `snapshots/`
  per pass, counting complete snapshots, non-partial dot
  entries, junk, and unreadable entries. Keeping was
  already bounded to `MAX_PARTIAL_SNAPSHOTS` partials,
  but the scan itself walked every entry looking for
  `.partial-` names, so a hostile/corrupt snapshots
  folder with millions of entries made every partial
  listing, report, and discard pay for all of them.
  Past the cap the scan truncates in OS directory order
  (documented on `list_partial_snapshots`: a partial
  past the cap, if any, is not listed, and the report/
  discard surfaces and `--partials` exit code say so
  instead of claiming none exist); below both caps
  behavior is unchanged, pinned by at/over-cap unit
  tests. New `list_partial_snapshots_bounded` exposes
  the truncation flag.

### Chief 1041 cycle 2026-12-27: Browser bookmark toggle/remove index-preserving

- `Bookmarks` URL/id indexes now store stable sequence
  numbers instead of item positions, so `toggle`/`remove`
  delete only the removed bookmark's own index entries
  instead of retaining over the whole list and rebuilding
  both indexes (cloning and rehashing every URL) on each
  star-button click or delete. Positions are recovered by
  binary search over the bounded removed-sequence list,
  with an amortized compaction rebuild once removals
  outnumber live items; the only remaining linear cost
  is memmoving the tail structs to keep survivor order
  in the contiguous item list. Ordering, duplicate
  handling, cap, refusal, and profile/export persistence
  semantics are unchanged, pinned by a model-based churn
  test, at-cap order/export tests, and duplicate-key
  fallback tests.

### Chief 1011 cycle 2026-12-27: Search exclusion patterns fold once

- Index scan, manifest diff, query, signature polling,
  watch-dir collection, and watcher-event filtering no
  longer refold every exclusion pattern (and the entry
  label, once per pattern and again per root-context
  prefix) for every entry. Patterns prepare once per
  pass via `PreparedExclusions`; each entry label and
  root-context suffix folds once and is reused.
  Matching semantics are unchanged (Unicode folding,
  ß/ss, final sigma, component globs, anchoring,
  over-long-pattern collapse, first-match order),
  pinned by equivalence tests against the one-shot
  `exclusion_for` path.

### Chief 1011 cycle 2026-12-27: Browser bookmark lookups indexed

- `Bookmarks` now keeps URL/id hash indexes in sync with its
  item list, so `add`/`contains`/`get`/`rename`/`set_folder`
  are O(1) instead of linear scans; bookmark import and
  apply-import-plan no longer rescan the whole list per row
  (quadratic at the 10k bookmark cap). Dedup-in-place,
  ordering, first-match, cap, and refusal semantics are
  unchanged and pinned by new tests, including at the cap.

### Chief 1011 cycle 2026-12-27: Backup snapshot listing scan bound

- `list_snapshots` now examines at most
  `MAX_SNAPSHOT_SCAN_ENTRIES` (100,000, matching the
  crate's other catalog caps) entries of `snapshots/` per
  listing, counting dot-prefixed partials, junk, and
  unreadable entries. Retention was already bounded to
  `MAX_LISTED_SNAPSHOTS` names (#2001), but the scan
  itself walked every entry, so a hostile/corrupt
  snapshots folder with millions of entries made every
  GUI refresh, retention pass, and daemon tick pay for
  all of them. Past the cap the scan truncates in OS
  directory order (documented on `list_snapshots`: an
  over-cap catalog is a bounded view, a snapshot past the
  cap may be omitted); below both caps listing behavior
  is unchanged, pinned by at/over-cap unit tests.

### Chief 0941 cycle 2026-12-27: Backup catalog search streams manifests

- Catalog refresh and cross-job search no longer load every
  snapshot manifest into a `Vec` first (the catalog_search
  counterpart of the shared-store streaming in #1985).
  Manifests are visited one at a time in sorted directory
  order; refresh retains only the latest manifest plus
  per-query counts, cross-job search only the grouped
  distinct matches, and the snapshot/entry caps trip
  mid-scan. Counts, refusals, and newest/latest semantics
  (by creation time, not directory order) are unchanged,
  pinned by equivalence tests against the timeline path.
  `list_snapshots` likewise retains at most
  `MAX_LISTED_SNAPSHOTS` directory names while scanning
  instead of collecting every entry before truncating.

### Chief 0941 cycle 2026-12-27: Calendar planner quadratic lookups + mail multibyte truncation

- The availability, conflict-planner, and transition-planner
  store adapters now index series busy flags in a hash map
  instead of rescanning every series per occurrence
  (quadratic on a full 10k-occurrence store; first series
  still wins on a duplicate id). The same defect class is
  fixed inside the planners: free-block cutting and
  day-loads advance over merged busy spans, tentative
  overlap and resolution candidate/sliver checks
  binary-search merged spans, and conflict-cluster overlap
  totals are accumulated in one pass over materialised
  pairs instead of rescanning all pairs per cluster.
  Behaviour-preserving; regression tests pin duplicate-id
  handling, 2,000-series busy flags, and 200-cluster totals.
- Mail: ARC verification's malformed-header preview and the
  JMAP vacation summary now truncate on a char boundary, so
  a multibyte character straddling the byte cut no longer
  panics on hostile/server-supplied text.

### Chief 0641 cycle 2026-12-27: Backup restore preflight quadratic

- `execute_restore` preflight cross-checks (hard-link
  primaries, duplicate/conflicting empty dirs, symlinks,
  and directory metadata) now use path/ancestor set
  lookups instead of pairwise scans. The pairwise form
  was O(files x links) with two `format!` allocations per
  pair: restoring 6,000 files + 6,000 symlinks spent
  ~41 s in preflight (debug build) before writing
  anything, and larger legitimate or planted snapshots
  hung proportionally longer. Same refusals, same order;
  regression test pins the scale.

### Chief 0541 cycle 2026-12-27: Mail claimed attachment-size cap at ingest

- Attachment sizes claimed by untrusted metadata (JMAP
  `size`, store-file JSON, TNEF `PR_ATTACH_SIZE`) are now
  clamped at ingest to `MAX_CLAIMED_ATTACHMENT_BYTES`
  (256 MiB, the largest message this client imports or
  sends) instead of being stored verbatim, so display,
  audit, retention, quota, search, and sieve decisions
  read a bounded value. The message still loads; sizes
  measured from bytes in hand are untouched, and
  downstream totals still saturate as defense in depth.
  Regression tests pin the bound at the store and JMAP
  ingest boundaries and that normal sizes pass through.

### Chief 0011 cycle 2026-12-27: Notes extreme-delta clamp hardening

- `EditorBuffer::move_vertical` and the note-list
  `move_selection` now clamp in i64, so an extreme
  `i32` delta from any caller lands on the first/last
  line instead of overflowing. Regression test covers
  `i32::MAX`/`i32::MIN` from a middle line.

### Chief 0011 cycle 2026-12-27: Mail extreme-date/range overflow hardening

- Duplicate detection's near-duplicate date-span check
  now uses i128, so messages dated at i64 extremes no
  longer panic/wrap into a false near-duplicate group.
  ESEARCH `PartialResult::count`/`all_count` tolerate
  reversed or huge pub ranges (saturate/refuse), and
  expansion reserves fallibly. Regression tests cover
  both.

### Chief 0011 cycle 2026-12-27: Store display-math overflow hardening

- Store ratings histogram (`total`/`avg100`/`line`) and
  storage-usage totals (`total`/`clearable`/`summary`) no
  longer panic (debug) or wrap (release) when pub fields
  hold unvalidated `u64::MAX` values bypassing
  `validate()`/`record()` bounds: totals saturate and the
  weighted average is computed in u128 so it stays exact.
  Regression tests cover both.

### Chief 2111 cycle 2026-12-26: Mail address-list folding and control corpus (#912)

- Mail address lists now unfold proper folding
  whitespace (CRLF/CR/LF plus space/tab) wherever it
  appears -- separators, display names, group labels
  and members, comments, angle-addr CFWS -- instead of
  dropping every entry after a fold in a value that
  reached the parser still folded. A bare line break
  is a header boundary and refuses its entry whole, so
  `maya@example.com,\r\nBcc: evil@example.com` no
  longer extracts the injected address as a group
  member. A raw control other than tab inside a
  comment, or at a group label's edge, likewise
  refuses the entry (neighbours survive), and tab is
  group-label phrase whitespace like display-name
  whitespace. Corpus: folding/bare-break table,
  every C0/DEL control in eleven positions, and
  oversized/deep-nesting bounds (64Ki-char scan,
  32-label group cap).

### Chief 2111 cycle 2026-12-26: BMP parser truncation/mutation tests

- Standalone BMP/DIB decoding in `crates/core`
  (`folder_icon`) now has every-prefix truncation tests
  (each proper prefix of 32/24/8-bpp and BI_BITFIELDS
  fixtures refused cleanly) and header-byte mutation
  tests (each header/palette/mask byte flipped to
  0x00/0xFF, never a panic, caps and pixel-count
  invariants hold). Found and fixed: a non-contiguous
  `BI_BITFIELDS` channel mask (e.g. `0x80000001`) was
  silently wrapped/clamped into a garbage color; it is
  now refused by name ("DIB bitfield mask is not
  contiguous"), and the channel scaler uses u64 math so
  it cannot wrap. (#10, #1039)

### Docs audit 2026-12-26 (chief)

- Refreshed the agent-ready seed pool in
  `docs/GOOD_FIRST_ISSUES.md` to the live open issues, updated
  the `docs/TRACKER.md` header/audit entry, and split the README
  Status measurement dates (catalog 1,295 unchanged; screenshots
  3,210 recounted 2026-12-26).

### Chief 2041 cycle 2026-12-26: SFTP buffered alignment, Files overflow menu, FTP folder streaming

- Files narrow window (#1333): below 520px the hidden top
  buttons (Preview, Dual pane, Terminal, Column View,
  Gallery View) are reachable from a new More overflow
  menu with checked state, shortcuts, keyboard and
  accessibility support; list-header hint/labels and the
  Hidden pill can no longer overlap at narrow widths
  (LTR and RTL). Geometry/menu tests only; real-Windows
  resize proof still owed.
- FTP folder download streams each file to disk in
  bounded chunks (temp file, published only on
  completion, cancel leaves no partial under the final
  name, resume appends exactly the remaining listed
  bytes, hostile traversal/absurd-size entries refused
  by name). Mock-server proof only; real-server proof
  still owed, including servers with stale LIST sizes.

### Chief 2041 cycle 2026-12-26 (lane 1): SFTP buffered-read short-read alignment

- SFTP buffered `read_file` now runs on the same pipelined
  core as the streaming download: a short DATA reply is no
  longer taken as EOF (the gap is re-requested until EOF
  status or an empty DATA reply), so short-reply servers no
  longer truncate buffered reads. DATA longer than
  requested and non-empty DATA past an EOF are refused by
  name, the 1 GiB buffered cap and its error wording are
  unchanged, and outstanding responses are drained so the
  session stays reusable. Mock transport/server proof only;
  real-server proof still owed.

### Chief 2011 cycle 2026-12-26: ZIP64 hardening, app streaming 7z, SFTP pipelining

- ZIP64 reader hardening: hostile entry counts no longer
  feed a huge allocation (refused by name when the count
  cannot fit the central directory), local-header offset
  and compressed-size overflows refuse instead of
  panicking, ZIP64 record size/position and multi-disk
  fields are validated, and the central directory is
  bounded against the ZIP64 record/EOCD. Deflated-entry
  saturation at the 0xFFFFFFFF boundary proven at exact
  offsets (metadata level, no >4 GiB allocation).
- App 7z compression streams from disk
  (`SevenZipStreamWriter::with_lzma2`, bounded memory,
  progress/cancel/temp-rename matching ZIP/TAR.GZ);
  entry names the streaming writer refuses (duplicates,
  reserved names) fall back to the buffered writer,
  documented in code. Non-regular sources are refused
  by name. Verified through core's own reader only.
- SFTP streaming downloads pipeline reads (16 outstanding
  x 32 KiB window, in-order delivery, short-read gap
  fill, hostile responses refused by name, session
  reusable after success/cancel/cap). Mock transport and
  in-process mock server proof only; real-server proof
  still owed.

### Chief 1911 cycle 2026-12-26: FTP/SFTP streaming, 7z LZMA2 streaming, ZIP64 proof

- FTP downloads stream over the data connection
  (`retr_to_writer`/`retr_from_to_writer`, REST resume,
  byte cap with exact prefix, progress/cancel, session
  stays usable after a stopped transfer) and SFTP by
  sequential read-at-offset (`read_file_to_writer`/
  `read_file_from_to_writer`, short reads are not EOF,
  overflow refused). App network downloads now use both,
  so no download backend buffers a whole file. Honest
  limits: mock-server proof only, no real-server proof;
  SFTP streaming is sequential, not pipelined; FTP folder
  download still runs the core resume/mtime walk.
- 7z streaming writer gained LZMA2 compression
  (`SevenZipStreamWriter::with_lzma2`, bounded 1 MiB
  spans, dictionary reset per span) and archive
  `write_sevenzip_stream`/`write_sevenzip_file` create 7z
  from disk without holding a file or the archive in
  memory. Copy mode remains byte-identical. Verified
  through core's own reader, not yet 7-Zip/py7zr.
- ZIP64 >4 GiB streaming proof: a 4 GiB+ stored entry
  streamed into a counting sink, tail structures asserted
  at exact offsets (ZIP64 EOCD/locator/extras, saturated
  classic fields); no writer bug found. Deflated-entry
  saturation and reader-at->4 GiB remain unproven.

### Chief 1841 cycle 2026-12-26: streaming downloads + 7z writer

- HTTP responses stream: new core
  `HttpClient::request_streaming` returns status/headers
  plus a capped `HttpBodyReader` (Content-Length, chunked
  with validated trailers, and connection-close framing;
  hostile framing refused by name, cap enforced while
  reading, request bodies never replayed on redirect).
  Store artifact and delta downloads now stream through
  it (`fetch_streaming`, same per-hop secure-URL redirect
  validation) into the staging/delta temps with per-chunk
  progress and cancel — no artifact-sized body is buffered
  on the network path anymore.
- Network downloads stream to disk: single-file, open,
  and folder downloads write a temp file in the
  destination folder and publish without overwriting
  (cancel/failure/cap leaves no partial). SMB reads in
  64 KiB offset chunks; WebDAV/HTTP use bounded Range
  requests with a capped whole-body fallback for servers
  without range support. Honest limit: FTP/SFTP still
  buffer one capped file in core (no bounded offset-read
  primitive yet) and slice-write it; no real-server proof
  yet, mock servers only.
- 7z archives stream out: new core `SevenZipStreamWriter`
  writes entries from readers/paths in 64 KiB chunks
  (Copy/stored folder, incremental CRCs, unsafe/duplicate
  names and declared-size mismatches refused by name,
  mid-entry errors poison the writer), byte-identical to
  the buffered writer for the same entries. Honest limit:
  no compression in the streaming path yet (the LZMA
  encoder is whole-slice), and the sink must be seekable
  because the 7z signature header is patched at finish.

### Chief 1811 cycle 2026-12-26: streaming network upload + store delta reader

- Network upload streams on every writable protocol: new
  core `HttpClient::request_reader` (declared length,
  exact-size reader enforced, body redirects never
  replayed empty/partial) with WebDAV
  `put_reader`/`put_conditional_reader`, SFTP
  `write_file_reader` (pipelined, drained and closed on
  error) and SMB `write_file_reader` (partial writes
  retried, always closed), joining FTP `stor_reader`.
  The app's single-file and recursive folder uploads now
  hand the protocol layer a file path instead of bytes,
  so large uploads are never held whole in memory.
  Honest limit: streamed download still buffers (capped)
  on DAV/SFTP/SMB/HTTP; no real-server proof yet, mock
  servers only.
- Store delta staging takes a reader base: new
  `download_delta_and_stage_reader` stream-hashes the
  installed base, streams the delta into a create-new
  owner-only temp with incremental SHA-256 and exact
  signed-size enforcement before applying, and removes
  both temps on every path. The store UI and CLI now
  open the installed/`--base-file` artifact once
  (nofollow, stream-hashed) instead of buffering it.
  Honest limit: an HTTP delta body is still buffered by
  `fetch_bytes` until the HTTP client grows a streaming
  response body; local deltas stream end to end.

### Chief 1741 cycle 2026-12-26: streaming ZIP + delta apply

- ZIP compression streams end to end: new core
  `DeflateStreamWriter` (256 KiB chunks as non-final
  fixed-Huffman blocks; matches searched within a chunk)
  and `ZipStreamWriter` (local header first, data
  descriptor with ZIP64 sizes, central directory from
  metadata only), and the app's ZIP compress now streams
  file -> temp sibling -> rename like TAR.GZ, with
  progress/cancel between files and no partial archive
  left behind. Honest limit: streaming deflate has no
  stored fallback, so incompressible files may expand
  slightly; 7Z remains whole-archive.
- Store delta apply streams: new `apply_delta_streaming`
  stream-hashes the base, streams copy/literal ops in
  64 KiB chunks with incremental target SHA-256, and
  refuses wrong base, out-of-bounds ops, truncation and
  trailing bytes exactly like `apply_delta`.
  `download_delta_and_stage` reconstructs into a
  create-new temp file and stages via
  `stage_artifact_reader`, so the reconstructed artifact
  is never held whole; the installed base bytes and the
  delta body remain buffered until the HTTP client grows
  a streaming response body.

### Chief 1711 cycle 2026-12-26: aggregate cache/reading bounds, streaming store stage

- Service-worker Cache Storage gains aggregate bounds
  across all origins: a 92 MiB serialized-file budget
  (hex-encoded bodies made even one origin at the 64 MiB
  per-origin cap exceed the 96 MiB load bound, so save
  could write a file load refused whole), 16,384 total
  entries and 512 origins, enforced on `cache_put`,
  registration and load; `save()` also refuses to replace
  a loadable file with an oversized one.
- Reading list `serialize()` now guarantees output within
  the 8 MiB load bound (per-item snapshot/favicon caps
  alone allowed >10x that, and an over-bound file loaded
  as an empty list): oldest snapshots degrade first, then
  favicons, then oldest items; load applies a 6 MiB
  aggregate snapshot/favicon budget, dropping payloads
  rather than items.
- Store staging streams: new `stage_artifact_reader`
  copies a reader to the staged artifact in 64 KiB chunks
  with incremental SHA-256, renaming only on exact
  size+hash, progress/cancel preserved, prior staged copy
  intact on any refusal; local-file `download_and_stage`
  uses it end to end. Network/delta bodies remain buffered
  until the HTTP client grows a streaming response body.

### Chief 1611 cycle 2026-12-26: streaming TAR.GZ + store install, cache/crash bounds

- TAR.GZ compression streams end to end: new core
  `TarStreamWriter` (file readers copied in chunks, a file
  that shrinks mid-read is an honest per-file error) over
  a new `GzipWriter` that emits each 1 MiB buffer as one
  gzip member (spec-valid multi-member output, own reader
  already loops members), so neither the tar, the gzip,
  nor any source file is held whole and deflate's table
  is bounded per member. `write_tar_file` /
  `write_tar_gz_file` keep their signatures over the
  streaming path; ZIP/7Z compression is unchanged.
  Cancel/error still leaves no destination and no
  partial temp.
- Store `install_staged` stream-copies the staged
  artifact (64 KiB chunks, incremental SHA-256, exact
  signed-size sentinel) from a single no-follow open
  into a same-directory temp, renaming only on exact
  size+hash match: peak residency drops from the whole
  512 MiB artifact to one chunk, prior destination and
  error vocabulary (`HashMismatch` size/hash forms)
  preserved, temp cleaned on every refusal.
- Browser HTTP cache gains an 8,192-entry count cap
  beside the 64 MiB byte cap (same LRU eviction, also
  run after revalidation/HEAD header merges), and
  cache open/clear sweep own-namespace orphans:
  undecodable/hash-mismatched/oversized `.entry` files,
  `.entry` symlink links (never targets), and stale
  `.entry.tmp<pid>` leftovers older than a day; foreign
  files are untouched, so clear-data no longer leaves
  orphan residue.
- Explorer crash logs are pruned at startup: newest 20
  kept, logs older than 30 days removed, the single
  newest always kept, foreign/symlink names untouched
  (same strict name validation as the latest-log
  lookup).

### Chief 1541 cycle 2026-12-26: network body caps + streaming FTP upload

- HTTP response bodies are now capped while reading
  (`HttpClient::max_body_bytes`, default 1 GiB matching the
  SFTP whole-file precedent): a declared `Content-Length`
  over the cap is refused before the body is read,
  undeclared bodies are cut at cap+1, chunked bodies are
  judged decoded (`decode_chunked_capped`), a short body
  against its declared length is refused as truncated, and
  the status/header head is bounded (64 KiB lines, 256
  headers, 1 MiB head). Callers tighten the cap: update
  manifest 1 MiB, signed artifact exactly its signed size,
  store fetch its existing `max_bytes`, DAV PROPFIND and
  HTTP autoindex listings 32 MiB, bounded DAV range reads
  exactly the range length.
- FTP transfers are capped while reading: listings 32 MiB,
  files 1 GiB, resume tails exactly the missing bytes; a
  cap refusal drains the final reply so the session stays
  usable and folder walks report it per item instead of
  aborting. Control replies are bounded (64 KiB lines,
  1 MiB whole reply). FTP folder upload streams each file
  from disk (`stor_reader`) instead of reading it whole.
- SMB whole-file reads cap at 1 GiB, refused up front from
  the declared end-of-file and judged by bytes read.
- Store batch install drops the artifact bytes before
  `install_staged` re-reads the staged copy (no two
  512 MiB copies resident), and the agent batch path no
  longer clones each artifact to install it.

### Chief 1511 cycle 2026-12-26: bounded-read sweep leg 5

- Archive extract/open now read bounded at the existing
  512 MiB limit (extract previously had no size check at
  all) and the magic sniff is a non-blocking regular-only
  open; saved-search/library files (16 MiB), image
  thumbnails (existing 64 MiB), and the storage snapshot
  (64 MiB) adopt `foundation::fs::read_bytes_bounded`.
  Core preview head, folder-icon, shortcut, content-search,
  RAR-volume, and index opens move to the non-blocking
  regular-only open, and Properties tag read/edit enforces
  its 1 GiB cap from bytes read. Browser cookies (32 MiB)
  and HSTS (1 MiB) loads are bounded with the existing
  empty-store fallback; web-storage, service-worker,
  profile, and restore loads open no-follow non-blocking.
  Mail capped/import/mailbox, Notes ENEX and reminder lock,
  Calendar import, Backup chunk-present/donor/drill-policy
  and envelope/encrypted inspect+verify opens are
  non-blocking regular-only; envelope credential-mutation
  reopens are no-follow and the header-rewrite payload copy
  is bounded to the measured identity length. Notifications
  `/proc/<pid>/stat` reads bound at 64 KiB. Caps, fallbacks,
  and error vocabulary preserved; symlinks to regular
  user/system files still load where they did.

### Chief 1441 cycle 2026-12-26: bounded-read sweep leg 4

- Trash `.trashinfo`, recycle-bin `$I`, and `directorysizes`
  opens are now single non-blocking regular-only no-follow
  opens, closing the metadata-check-then-blocking-open swap
  hole; `trash_service` `/proc/self/status` and mount tables,
  volumes mountinfo (previously an unbounded
  `read_to_string`, now 4 MiB like the trash mount reads),
  address-history sidecar (4 MiB), staged-update manifest
  (4 MiB) / marker (64 KiB) / binary (signed size), and
  Properties `/etc/passwd` + `/etc/group` (4 MiB) adopt
  `foundation::fs::read_bytes_bounded`; the Properties hash
  open refuses FIFO/device promptly. Caps, fallbacks, and
  error vocabulary preserved; over-cap staged binary is a
  hash mismatch and discards the stage.

### Chief 1411 cycle 2026-12-26: bounded-read sweep leg 3

- Browser/Mail/Backup loaders adopt
  `foundation::fs::read_bytes_bounded`: reading-list import
  (existing 8 MiB cap) and form-upload file picker (existing
  16 MiB cap) drop their metadata-then-read race, the
  tear-off handoff (existing 256 KiB cap) is no longer read
  whole before its size filter, disk-cache entries are read
  bounded and no-follow so a planted symlink/FIFO or
  over-cap entry is skipped without escaping the cache dir,
  Mail SRV/TXT resolver reads `/etc/resolv.conf` bounded at
  64 KiB, and Backup lock hostname reads `/etc/hostname`
  bounded at 4 KiB. Error/status vocabulary preserved;
  symlinks to regular user-picked/system files still load.

### Chief 1341 cycle 2026-12-26: bounded-read sweep leg 2

- Remaining app/core state/config loads adopt
  `foundation::fs::read_bytes_bounded` (single non-blocking
  regular-only open, cap enforced from bytes actually read),
  so a FIFO/device swapped in after a metadata check can no
  longer hang a loader and a grown file is never slurped
  whole before its size check: settings.toml (existing
  16 MiB sidecar cap), settings-depth sysfs/proc/os-release
  reads (16 MiB), saved network connections (4 MiB),
  known_hosts load and rewrite (16 MiB; an over-cap store
  now refuses the rewrite instead of being replaced),
  SFTP Ed25519 key (64 KiB), GTK/Dolphin bookmarks
  (16 MiB), the migration wizard's .reg import (64 MiB),
  preview image read (existing 64 MiB size gate) and
  checksum-manifest verify (16 MiB), desktop.ini/.directory
  read and rewrite (existing 256 KiB cap, still no-follow),
  nearby identity (4 KiB; over-cap is the corrupt-store
  error, never a silent rotation) and trust store (existing
  1 MiB), open-with .desktop scan and mimeapps.list
  (1 MiB), association store (4 MiB), op journal (existing
  16 MiB cap), and TZif zone files (1 MiB). The capped
  open-with head sniff and the core sidecar read/preserve
  copy also move to the non-blocking open.
  Fallbacks and error vocabulary are preserved: over-cap
  takes each loader's existing unreadable/corrupt path, and
  symlinks to regular files still load everywhere they did.

### Chief 1241 cycle 2026-12-26: shared bounded-read helper adopted

- `foundation::fs` gains the follow-symlinks twin of its
  no-follow open (`open_regular_nonblocking`) plus
  `read_bytes_bounded`: one non-blocking open, the
  regular-file check on the opened handle, and a
  `take(cap + 1)` bound enforced from bytes actually read.
  Adopted where a metadata-check-then-blocking-open pair (or
  an unbounded `fs::read`) could hang on a FIFO/device
  swapped in after the check or slurp a grown file whole:
  TLS system PEM bundles (16 MiB cap, bundle symlinks still
  load), core user-dirs, agent ReadText and checksum
  manifest, split-join manifest, streaming hash/compare
  opens (sha256, checksum, duplicates, folder compare),
  crabby-agent token (now `O_NOFOLLOW | O_NONBLOCK`),
  settings profiles, and undo snapshot, crabby-wm
  `/proc/self/status`, and crabby-search sysfs battery
  status. Caps, fallbacks, and error vocabulary preserved;
  symlinks to regular files still load everywhere they did.

### Shared `ink_on` promoted to crabby-suite-ui 2026-12-26

- `crabby_suite_ui::ink_on(accent, surface)` (in
  `palette`, re-exported at the crate root) is now the
  single owner of the AA accent-ink derivation eight
  suite apps carried byte-identically in their
  `theme.rs` (Archive, Calculator, Clipboard, Clock,
  Paint, Shell, Terminal, Text Editor). Paint/Text
  Editor `deepen_for_white` is exactly
  `ink_on(accent, Color::WHITE)`, so no second helper
  was promoted. An equivalence pinning test keeps the
  legacy body as oracle over an accent/surface grid;
  the 8-app call-site migration follows separately
  (Remy), no visual change expected.

### Chief 1111 cycle 2026-12-26: Office sidecar loaders single-open

- All 34 crabby-office sidecar-book loaders (autocorrect,
  bibliography, tracked changes, mail merge, solver,
  equations, array formulas, text boxes, and the rest) now
  open through one crate-shared `open_regular_no_follow`
  helper: a single non-blocking no-follow open with the
  regular-file check on the opened handle, replacing the
  metadata-check-then-blocking-`File::open` pair. A FIFO,
  device, or symlink swapped in between check and open can
  no longer hang the loader or be read through; the
  existing per-book `take(cap + 1)` bounds, fallbacks, and
  error vocabulary are preserved. This closes the Office
  leg of the bounded-read sweep (Backup/Store already had
  the same posture; Office package/text import and the
  `--lint` reader were already non-blocking regular-only).

### Chief 1041 cycle 2026-12-26: Shell blocking-open reads closed

- The last bounded-but-blocking `File::open` sites in
  crabby-shell (checked settings loader, apply/change
  journals, history tail, nav history, profiles,
  notification snooze/digest prefix reads, taskbar
  progress seam, workspace layout store) now use the
  shared single-open non-blocking regular-only helpers,
  dropping their metadata-then-open races. Caps, prefix/
  tail semantics, fallbacks, and error vocabulary are
  preserved; a FIFO/device at any of these paths refuses
  promptly instead of hanging the shell, and symlinks to
  regular files still load where they did before.
- The remaining hand-rolled non-blocking opens (config
  watcher, taskbar pins, applet state, TZif, session
  status, portal screenshot magic check) dedup onto the
  same core helper, so `core::open_regular_nonblocking`
  is the shell's only production read open. No-follow
  readers keep refusing symlinks; their steady-state
  refusal wording is unchanged.
- Loopback IPP roundtrip replies are capped while
  reading (1 MiB / 64 KiB) instead of after slurping.

### Chief 1011 cycle 2026-12-26: Shell bounded reads finished

- Every remaining production `read_to_string`/`fs::read` in
  crabby-shell (desktop, lib, main, session services, all
  settings modules, shell surfaces, host_exec probes/ledger/
  indexer) is now a single-open non-blocking regular-only
  capped read, with caps sized per source (sysfs 4 KiB,
  DRM modes 256 KiB, EDID 64 KiB, small /proc and /etc
  64 KiB, passwd/group/cpuinfo/fib_trie/tcp tables 16 MiB,
  mounts and net tables 4 MiB, autostart 256 KiB, state
  and config 1 MiB, index 16 MiB) and the existing
  missing/unreadable fallbacks preserved. A planted FIFO,
  device, or oversize file at any of these paths now reads
  as absent instead of hanging or being slurped whole.
- Read-then-write-back paths refuse a present-but-unreadable
  or oversize file instead of falling back to empty and
  overwriting it: mimeapps.list defaults, the extension
  grant ledger, the sandbox attempts log, IME/kiosk counter
  state, and the search settings merge-save. Only a missing
  file starts empty, as before.
- Capture PNG header reads, search-history load, and the
  session sysfs attribute reader drop their blocking-open /
  metadata-then-open races for the same single-open helpers
  (attribute reads keep refusing symlinks atomically).

### Chief 0811 cycle 2026-12-26: Mail store / Office package / Notes lock bounded reads

- Mail: `MailStore::load_from_path` replaces the metadata
  size check plus unbounded `read_to_string` with a
  single-open bounded read enforcing the existing 512 MiB
  load cap during the read (non-regular refused, strict
  UTF-8), closing the check-then-read growth and FIFO gap;
  the over-cap refusal wording is preserved.
- Office: `import_path` no longer slurps the package file
  unbounded before the package caps apply; the read is
  single-open and capped at the 256 MiB total-uncompressed
  cap plus 16 MiB container overhead, non-regular refused.
- Notes: reminder-daemon lock holder reads (acquire and
  drop) are single-open and capped at 4 KiB; oversized or
  non-regular lock content reads as no holder instead of
  an unbounded slurp.

### Chief 0741 cycle 2026-12-26: Mail/Calendar bounded reads

- Mail: the remaining unbounded app-data reads are now
  single-open bounded reads (`read_text_capped`, strict
  UTF-8, non-regular refused) with the existing
  missing/unreadable/oversize fallback to empty/default
  preserved: CardDAV sidecars (32 MiB address book,
  1 MiB state, 64 KiB server), PGP keyring (16 MiB for
  the whole ring), Autocrypt peers (8 MiB), preference
  (64 KiB) and harvest watermark (4 MiB), trust records
  (8 MiB), and iTIP handoff inbox/legacy files
  (512 KiB each). The PGP CLI distinguishes a missing
  keyring (empty ring) from a present but oversize or
  unreadable one, which is refused by name with exit 2
  instead of silently treated as empty. Contacts import
  bounds the read itself at the 32 MiB contacts cap, and
  the Leap-33 mailbox import dry-run/apply reads bound
  at the 256 MiB interop cap the planner enforces.
- Calendar: ICS and JSCalendar CLI import and the
  Leap-29 import preview replace the metadata size
  check plus unbounded `read_to_string` with a
  single-open bounded read (32 MiB ICS, 4 MiB
  JSCalendar), closing the check-then-read growth and
  FIFO gap; refusal wording is preserved as closely as
  a bounded read allows.

### Shared UI: crab mark + Pal key_op/chrome_track split 2026-12-26

- `draw_crab_mark` (the 18px accent mark) extracted to
  `crabby-suite-ui` as the single shared owner; the
  byte-identical copies in Paint, Text Editor, Terminal,
  Calculator and Clock are deleted and re-export the shared
  function. The older mono `crab_mark` tile mark is
  unchanged.
- `Pal::key_op` split from the chrome theme-switcher track:
  new `Pal::chrome_track` (`color.surface.chrome-track`)
  carries the white chrome wash, and the `app_palette`
  bridge now sets `key_op` to the opaque teal operator-key
  surface, so `Btn::Op` reads on content in every theme.
  Calculator/Clock local `key_op` repairs removed; Paint/
  Text Editor palettes supply `chrome_track` for their navy
  chrome. High-contrast palettes map both tokens to the AAA
  control surface verbatim.

### Chief 0711 cycle 2026-12-26: Backup/Office/Mail residuals

- Backup: hardlink refusal for in-place writes now also
  runs on Windows — history/drill/checkpoint appends check
  the opened handle (`GetFileInformationByHandle`, fail-
  closed), restore metadata stamping and the Windows
  read-only clear check by opened path, closing the
  Unix-only residual. Hardlink tests now run on Windows
  too.
- Office: `write_pivot_to_sheet` enforces the same render
  caps as `to_csv`/`render_text` before scanning or
  writing, refuses ragged keys/cells and empty row fields
  by name, and uses checked origin arithmetic instead of
  truncating casts that could wrap.
- Mail: compose attach, PGP key import (CLI and GUI), and
  the iTIP handoff read are single-open bounded reads —
  the cap is enforced while reading and non-regular files
  are refused, instead of materialising the whole file
  first and measuring after.

### Chief 0641 cycle 2026-12-26: Office/Notes/Backup/Store residuals

- Office: `PivotTable::to_csv`/`render_text` now return
  `Result` and refuse by name before materialising past
  4,000,000 rendered cells (actual ragged fields counted)
  or 64 MiB of labels, since the public table fields bypass
  the builder group/column caps; an empty row-field list
  with a grand total no longer underflows, and ragged rows
  wider than the header no longer panic the text renderer.
- Notes: ENEX export hardlinked-attachment refusal now
  also runs on Windows (link count via
  `GetFileInformationByHandle` on the opened handle),
  closing the Unix-only residual from the 0611 cycle.
- Backup: credential and recovery-shares files are read
  single-open and bounded (user symlink followed, FIFO /
  non-regular / growth past the cap refused promptly)
  instead of a metadata check followed by an unbounded
  `read_to_string`.
- Store: hardlink posture for read paths recorded on
  `open_regular_nofollow` — deliberately not refused there
  (crash-recovery journals can legitimately sit at link
  count 2; user artifacts are hash/signature-verified),
  with refusal kept at contained-tree call sites.

### Chief 0611 cycle 2026-12-26: Office/Store/Notes residuals

- Office: `Sheet::to_csv` refuses by name before
  materialising when the used rectangle exceeds
  `MAX_CSV_EXPORT_CELLS` (4,000,000, matching the sort cap),
  so one stray/hostile cell at XFD1048576 cannot force a
  ~17-billion-field CSV string.
- Store: main.rs plain reads (delta base artifact,
  local-artifact verify/install, portability bundle import
  in GUI and CLI) now go through the bounded single-open
  regular-file nofollow helper with named caps, so a
  planted FIFO, symlink, or oversize file refuses promptly
  instead of hanging, being followed, or materialising
  whole.
- Notes: ENEX export refuses hardlinked attachments
  (Unix link count must be 1, checked on the opened
  handle), closing the hardlink equivalent of the symlink
  escape already refused.

### Chief 0511 residuals 2026-12-26: Notes/Store/Office hardening

- Notes: ENEX export attachments now read through the
  symlink-safe bounded reader (traversal, symlinked file or
  folder, and oversize refused); export enforces the same
  64 MiB per-resource and 512 MiB aggregate caps as import,
  skipping over-cap resources with a named warning instead
  of embedding them. ENEX import reads via the opened
  handle with a bounded take.
- Store: artifact, staged-marker, validators, and
  install/uninstall journal reads go through the
  single-open regular-file nofollow helper, so a planted
  FIFO or swapped symlink refuses promptly instead of
  hanging or being followed outside the store tree.
- Office: spill reshape functions (EXPAND, WRAPROWS,
  WRAPCOLS, HSTACK, VSTACK, CHOOSECOLS, CHOOSEROWS,
  TEXTSPLIT padding) check output dimensions against the
  100,000-cell cap before materialising, so hostile
  formulas return #VALUE! instead of attempting huge
  allocations.

### Browser: layout APIs, retained Boa runtime, CSP follow-ups 2026-12-26

- Layout APIs return real geometry: the engine records
  border-box rects (client/scroll sizes included) per DOM
  path; Boa `getBoundingClientRect`/`getClientRects`/
  `offset*`/`client*`/`scroll*` read them (relayout after
  DOM mutation), and the own-JS engine reads the same
  rects shell-synced after layout. Inline elements share
  the nearest recorded ancestor box (labeled limit).
- Retained Boa runtime: the page realm stays alive after
  load; shell input dispatch and timer pumps reach page
  listeners/globals (`boa_retained_dispatch`/`_pump`/
  `_eval`), with DOM mutations synced back. Alerts and
  navigation from Boa handlers are not yet surfaced.
- Remy #1458 review fixes: 'unsafe-eval' enforced in Boa
  via HostEnsureCanCompileStrings (eval, Function, and
  async/generator constructor bypasses all blocked); host
  natives captured inside the prelude IIFE (bare `__H`
  unreachable) and driver functions moved under a random
  per-page token; dynamic scripts carry structured
  src/nonce/integrity/type (no delimiter framing) and face
  the identical static gate (CSP, nosniff, COEP/CORP, SRI,
  truncation); CSP re-checked on redirect final URLs for
  scripts and connect-src; dead CORS-free `__cb_fetch`
  removed; CORS preflight for non-simple cross-origin
  requests before sending, credentials mode honored
  (`*` never authorizes credentialed reads).
- Remy #1472 review fix: the own-JS engine now re-checks
  CSP on redirect final URLs too (classic + module
  script-src, service-worker worker-src/same-origin, fetch
  connect-src), matching the Boa gate; a 'self' script
  302ing to a third party no longer executes.

### Browser: Boa hardening + :defined/styles 2026-12-26

- Security: Boa contexts use IdleModuleLoader (default
  SimpleModuleLoader read local files on import()), loop
  limits set, external/dynamic scripts and fetch/XHR now
  pass CSP/mixed-content/HSTS/nosniff/COEP-CORP/SRI/
  truncation and CORS checks, eval/Function/string timers
  obey 'unsafe-eval', and __cb_* host natives are captured
  by the prelude and deleted from page globals.
- Blank-page fixes: customElements.define() annotates
  defined elements so :defined/:not(:defined) match,
  JS-inserted/mutated styles refresh into the cascade
  (template/noscript styles no longer leak), and
  style.setProperty/camelCase serialize to the style attr.

### Chief residuals 2026-12-26: Store detail containment, Quick Settings tall cards

- Store: detail button rows no longer overflow the header
  card. One `detail_geometry` now drives layout, paint, and
  the semantic registry; the header holds identity plus the
  four primary actions, the 25 secondary actions live in
  their own actions card beside the facts panel, and columns
  adapt to width. A layout test asserts every button stays
  inside its card without overlapping at four sizes, with
  and without an active download.
- Quick Settings: tall Battery and Changes/audit cards no
  longer sit mostly empty. Battery shows full-width
  selectable power-profile rows on tall cards (compact
  segmented strip kept on short cards, same hit ids), and
  the audit card fills its height with up to 12 entries,
  real-state stat tiles, and Plan/Confirm/Verify step rows.

### Browser: YouTube blank-page bundle (Boa Web APIs) 2026-12-26

- Boa page execution now implements the Web API surface
  JS-heavy shells boot on: custom elements (registry,
  upgrade, connected/disconnected/attributeChanged),
  shadow DOM with slots and flattened render write-back,
  `<template>` content + real DocumentFragment + deep
  clone, Trusted Types (permissive identity; enforcement
  not claimed), constructable stylesheets, composed/
  bubbling events with retargeting, Mutation/Intersection/
  Resize observers that fire, URL/URLSearchParams, Blob/
  File/FormData/Headers/Request/Response/AbortController,
  TextEncoder/Decoder, DOMParser/Range/TreeWalker, and
  honest MediaSource refusal (`isTypeSupported` false, no
  fake playback).
- Script loading: dynamically inserted scripts execute,
  module scripts run with a labeled minimal transform,
  script errors are labeled by source and surfaced in page
  notes, fetch/XHR carry method/headers/body through the
  engine fetch API, and the body cap rises 2 MiB -> 4 MiB
  so modern bundles (YouTube player) are not silently
  truncated. `CRABBY_BROWSER_DEBUG_SCRIPTS=1` traces script
  execution. Live check (debug build, Boa): YouTube watch
  page completes script execution with the correct title;
  layout APIs still return zeros, there is no live event
  loop or MSE/video decoder, and debug-build load is slow.

### Chief cycle 2026-12-26 03:41 EST: AT visibility, calendar COUNT credit, backup hardlink guards

- Files: assistive-technology activation now acts only on
  what is on screen. One `preview_visible` predicate gates
  pane draw, content edges, the AT tree, and preview-copy
  (the tree omitted the drawn pane in dual Columns/Gallery;
  preview-copy fired with the pane closed). AT row
  activation resolves visible rows only — a search/hidden
  filtered entry no longer opens invisibly — archive-row
  toggles displayed rows only, closed tab ids and stale
  place/nav indices refuse, and dialog actions refuse when
  no dialog is open.
- Calendar: very old recurring series with COUNT now reach
  current windows exactly in more cases — sub-daily rules
  limited by BYMONTH/BYMONTHDAY credit pre-window
  occurrences analytically (qualifying days, 400-year
  cycle, or periodic intervals) instead of truncating, and
  variable-shape daily/weekly/monthly/yearly series credit
  by 400-year cycle. Only pathological combinations past a
  bounded operation budget keep the previous truncation
  bound.
- Backup: hardlinked in-place write targets are refused on
  Unix, extending the checkpoint-journal guard — history
  and drill-history log appends, restore metadata-only
  stamps, and demo-file writes check the link count so a
  planted hard link cannot redirect a write onto a victim
  file; restore overwrites of hardlinked destinations
  still land by rename without chmodding the shared inode.
  Temp-and-rename writers were audited and already replace
  only the name. Windows link counts are not exposed by
  std, so the guard remains Unix-only there.

### UI overhaul integrator sync 2026-12-26: gallery, catalog, changelog

- Gallery: 69 new Light/Dark/Glass hero captures
  (`ui-overhaul-2026-12-26-{light,dark,glass}.png`) for 23
  overhauled surfaces, palette-quantized from the crate
  renders; index recounted exact (header == refs == disk
  == 3,210). README hero images for Files, Browser, Mail,
  Paint, Notes, Office, Calendar, Tasks and Store now show
  the unified design. Media/PDF/Archive/Viewer/Clipboard/
  Backup/Installer/Widgets overhauls landed without
  committed crate screenshots, so their gallery heroes are
  unchanged until renders are committed.
- Catalog: 11 app manifests (Backup, Browser, Calendar,
  Clipboard, Mail, Notes, Paint, PDF, Store, Tasks, Viewer)
  note the 2026-12-26 unified UI in their long
  descriptions; generated website/listing JSON regenerated
  (`app_manifest.py check`: 19 manifests, 0 errors).
  Editor/Terminal/Calculator/Clock remain in their lane and
  are not claimed overhauled here.

### Unified UI overhaul 2026-12-26: remaining surfaces

- Shared foundation: one `app_palette`/`AppPalette` owner
  in suite-ui (with the `app_pal` bridge; high-contrast and
  reduced-transparency palettes win verbatim), additive
  `DamageRect`/`DamageSet`/`FramePacer` region invalidation,
  and render painter/framebuffer performance work with
  identical checksums (gradient+glass -20%, 100-cards -50%,
  text-list -59%, corners+polygon -87% at 1280 in release
  bench medians; shadow-only -45%, glass-edge-grid -32%).
  No more per-app palette copies; Disk Manager's local
  token fork migrated to the shared palette, followed by
  Device Manager and Firewall migrations and a shared
  token naming audit.
- Browser: vertical tab rail (slim rail and strip
  fallbacks, RTL mirroring, drag reorder/group/tear-off),
  Ctrl+K tab search, floating command/address pill,
  bookmarks chips, rounded clipped content card, anchored
  find/menu/omnibox/autofill; hover damage 38x38 px.
  Honest limit: damage bounds presentation, chrome/content
  still repaint into the framebuffer on dirty frames.
- Paint: region modules (theme/chrome/command_bar/sidebar/
  content/dialogs), navy/coral/teal unified design,
  DamageSet/FramePacer pickup, 32 screenshots.
- Media, PDF, Archive, Image Viewer, Clipboard, Backup,
  Installer, Widgets: command-pill headers, Light/Dark/
  Glass segmented pills, floating status pills, strict
  bounded render-size QA, shared palette throughout.
  Backup also gained the retention/coverage projection fix
  (at-cap input still projects; a real point carrying the
  projected sentinel id no longer merges or borrows
  credit) and layout-projection fixes.
- System surfaces (Disk Manager, Device Manager, Firewall,
  Security Center, Event Viewer, Recovery, Services,
  Search, Login, Lock, Notifications, Launcher): navy
  rail/command pill, coral active pill, rounded cards,
  damage pacing, Light/Dark/Glass desktop+laptop plus
  dialog/empty/error/loading screenshots. Search federation
  scans bounded (shell mirror sequenced in the shell lane);
  Firewall/Security hover-damage repaint bugs found in
  cross-review and fixed (`PendingRedraw` persistence).
- WM eighth hardening: workarea/strut/foreground bounds
  from cross-review.
- All of the above: headless screenshot proof only; real
  Windows/macOS retest still owed. Unsigned pre-release
  status unchanged.

### Nearby UI overhaul 2026-12-26: unified Crabby design

- Share-nearby dialog + incoming-transfer prompt: floating navy
  command pill header (small crab mark, status chip), warm cream
  Light / navy Dark / sea Glass surfaces, device avatar rows with
  teal selection wash + coral edge, receiver pill with state dot,
  QR card with finder-pattern off state, pill Send/Accept with AA
  user-accent derivation, radar-ring searching empty state,
  sender/file cards on the incoming prompt. Colours resolve
  through the shared `app_palette` single owner (no per-dialog
  copy); high contrast wins verbatim. Geometry/hit-testing
  unchanged. Perf: design tokens cached per (theme, accent,
  contrast); identity fingerprint computed once per frame.
  Seeded `nearby` / `nearby-empty` headless render scenes.
  Headless screenshot proof only; real Windows/macOS retest owed.

### Chief cycle 2026-12-26 02:41 EST: sort-header predicate, backup resume shape

- Files: one `sort_headers_visible()` predicate (single-pane
  local List only) gates column-header draw, mouse
  sort/columns-menu, Tab stops, the a11y tree, focus rect,
  keyboard activation, and AT `sort:` resolution. Stale Sort
  focus after switching view/dual/archive/network no longer
  rings or sorts invisibly, and sort buttons are no longer
  announced over archive/network headers. Same stale class:
  AT `place:` resolution while the sidebar is collapsed, and
  disabled nav activation/resolution.
- Backup: resume adoption now requires the exact crashed-run
  partial shape (checkpoint + real `files/` dir only),
  rebuilds `files/` from the fresh scan on adoption so stale
  or foreign content cannot ride the rename into a landed
  snapshot, and refuses hardlinked checkpoints on Unix
  (Windows link-count check remains a documented residual).
- Calendar sub-daily COUNT credit: see the entry below.
  Headless/offline proof only; real Windows/macOS retest
  still owed generally.

### Calendar: old sub-daily limiting COUNT series reach current windows

- Sub-daily recurrence with weekday/time-of-day limiting
  (`BYDAY`/`BYHOUR`, plus `BYMINUTE`/`BYSECOND` where they
  limit) and `COUNT` now credits skipped periods by weekly
  cycle instead of walking them, so a very old series (e.g.
  `FREQ=SECONDLY;BYHOUR=9` from 2020) no longer truncates
  before a current window. Residual documented bound:
  sub-daily with `BYMONTH`/`BYMONTHDAY` limiting, and
  variable-shape date frequencies, may still truncate like
  the existing caps.

### Shell desktop UI overhaul 2026-12-26: unified Crabby design

- Floating navy taskbar pill, navy Start/panels/widgets/toast
  in every theme, coral AA active pill, teal selection wash,
  rounded cards. Colours resolve through the shared
  `app_palette` single owner (no per-app copy); accessibility
  contrast/reduced-transparency overrides still win.
  Geometry/hit-testing unchanged. Perf: design cached per
  (theme, accent). Bounded `CRABBY_SHELL_RENDER_SIZE` QA.
  Headless screenshot proof only; real Windows/macOS retest
  owed.

### Settings UI overhaul 2026-12-26: unified Crabby design

- Floating navy command pill (small crab mark, coral theme
  segmented pill), warm cream Light canvas (navy Dark, sea
  Glass), AA coral ON toggle tiles and slider fills, rounded
  cards, status pill, whole frame clipped to the window
  radius. Colours resolve through the shared `app_palette`
  single owner and the `app_pal` bridge (no per-app copy);
  accessibility high-contrast/reduced-transparency palettes
  still win verbatim. Geometry/hit-testing unchanged. Perf:
  design + bridged palette cached per theme kind, re-resolved
  only on theme change. Bounded `CRABBY_SETTINGS_RENDER_SIZE`
  QA. Headless screenshot proof only; real Windows/macOS
  retest owed.

### Store UI overhaul 2026-12-26: unified Crabby design

- Floating navy command pill (small crab mark, pill search),
  navy sidebar card with coral active nav/category pills,
  warm cream Light canvas (navy Dark, sea Glass), navy hero
  card, rounded app/list/detail cards with shadows and teal
  hover border, status pill, whole frame clipped to the
  window radius. Colours resolve through the shared
  `app_palette` single owner and the `app_pal` bridge (no
  per-app copy); accessibility high-contrast/reduced-
  transparency palettes still win verbatim. Geometry/
  hit-testing unchanged. Perf: design + bridged palette
  resolve once per frame (was rebuilt per button/row/dialog).
  Bounded `CRABBY_STORE_RENDER_SIZE` QA. Headless screenshot
  proof only; real Windows/macOS retest owed.

### Tasks UI overhaul 2026-12-26: unified Crabby design

- Floating navy command pill (small crab mark, coral theme
  segmented pill, pill Refresh), warm cream Light canvas
  (navy Dark, sea Glass), rounded stat/table cards with
  shadows, coral active tab/action pills, teal selected-row
  wash with coral edge, pill search/buttons, status pill,
  whole frame clipped to the window radius. Colours resolve
  through the shared `app_palette` single owner (no per-app
  copy); accessibility high-contrast/reduced-transparency
  palettes still win verbatim. Geometry/hit-testing
  unchanged. Perf: palette/design resolve once per frame
  (was rebuilt per button/row), text fitting is incremental
  instead of quadratic, descendant count computed once.
  Bounded `CRABBY_TM_RENDER_SIZE` QA. Headless screenshot
  proof only; real Windows/macOS retest owed.

### Calendar UI overhaul 2026-12-26: unified Crabby design

- Floating navy command pill (small crab mark, pill search,
  coral theme/view segmented pills), navy sidebar card,
  warm cream Light canvas (navy Dark, sea Glass), rounded
  main card and event chips, whole frame clipped to the
  window radius. Colours resolve through the shared
  `app_palette` single owner (no per-app copy);
  accessibility high-contrast/reduced-transparency palettes
  still win verbatim. Geometry/hit-testing unchanged.
  Bounded `CRABBY_CAL_RENDER_SIZE` QA. Headless screenshot
  proof only; real Windows/macOS retest owed.

### Notes UI overhaul 2026-12-26: unified Crabby design

- Floating navy command pill, navy sidebar card with coral
  active pill, warm cream Light canvas (navy Dark, sea
  Glass), rounded note/editor cards with teal selected ring,
  pill search/actions/chips, status pill, small crab mark,
  whole frame clipped to the window radius. Colours resolve
  through the shared `app_palette` single owner (no per-app
  copy); accessibility high-contrast/reduced-transparency
  palettes still win verbatim. Geometry/hit-testing
  unchanged. Search hits now resolve once per frame instead
  of a full index search per card. Bounded
  `CRABBY_NOTES_RENDER_SIZE` QA. Headless screenshot proof
  only; real Windows/macOS retest owed.

### Office UI overhaul 2026-12-26: special Office UI library

- New `office_ui` library layer for Writer/Sheets/Slides:
  design tokens from the shared `app_palette` (no per-app
  copy), ribbon layout planner (full → scaled → compact →
  named overflow chips instead of buttons silently falling
  off the panel), gallery/status/sheet-tab/ruler planners,
  and per-region damage declarations. Floating ribbon card
  with navy command band, coral active pills, white active
  ribbon tab, group cards, teal hover/selection accents.
  Bounded `CRABBY_OFFICE_RENDER_SIZE` QA. Headless
  screenshot proof only; real Windows/macOS retest owed.

### Mail UI overhaul 2026-12-26: unified Crabby design

- Floating navy command pill, navy sidebar card with coral
  active folder pill, warm cream Light canvas, rounded
  list/reading cards, status pill, small crab mark, whole
  frame clipped to the window radius. Design tokens derive
  from the shared theme (accent/density/radius) and are
  cached per theme; active pill is AA for any accent.
  Geometry/hit-testing unchanged. Headless screenshot proof
  only; real Windows/macOS retest owed.

### Chief cycle 2026-12-26 01:41 EST: recurrence floor, pill/hit-test, Office hardening

- Calendar: occurrences_between now threads a range floor into
  series expansion (skip-ahead period index + exact COUNT credit),
  so old dense series no longer burn the caps pre-window and
  vanish from current views. generated_starts_until keeps
  DTSTART-anchored semantics. Residual documented bound:
  sub-daily + limiting BYxxx + COUNT + very old may still
  truncate like the existing caps.
- Files: dual-pane no longer exposes the invisible Hidden pill
  to draw/hit-test/focus/a11y (one hidden_toggle_visible
  predicate, also fixes archive/network Close/Disconnect
  mismatch); sort/column interactions no longer live under
  pane headers. Top-button labels are measured and fall back
  to icon-only instead of spilling over neighbours (all locales).
- Office: Sheet.merges privatized (accessor added, no external
  callers); sanitize_merges first-wins at XLSX/ODS/own-format
  boundaries; add_merge grid-bounds ranges; unmerge_at clears
  every covering range; sort_rows and pivot_from_sheet refuse
  oversized sparse rectangles before materializing (4M-cell /
  row/col/cell caps), leaving sheet and undo unchanged.

### Chief cycle 2026-12-26 01:11 EST: focus, panic, and bounds fixes

- Files: top-button keyboard/AT focus now enumerates at the
  real window width (five drawn buttons were unreachable at
  every width); stale focus never activates a control the
  narrow layout hid. Details columns: Name shrinks toward its
  minimum before trailing columns clip to zero width, and
  clipped columns are skipped by header draw, focus, and the
  a11y tree so they no longer paint over the Hidden pill.
- Mail: fixed-offset slicing on hostile IMAP FETCH/SAVEDATE
  and vCard date values no longer panics on multi-byte input
  (panic=abort); ICS unescape is a single pass, so escaped
  backslashes in invite text (e.g. Windows paths) round-trip.
- Shell: taskbar-progress seam file is read with a 1 MiB cap
  enforced while reading and captions are bounded/sanitized
  before retention; .desktop discovery caps dirs/apps/file
  size/field length with hash dedup; theme JSON string decode
  is linear instead of re-validating the remaining input per
  character.

### Files UI overhaul 2026-12-26: distinct Crabby design

- Files: new design system (`crates/app/src/design.rs`) derived
  from the shared theme, so accent colour (any colour), density,
  radius and font settings all flow through. Deep navy sidebar
  card with coral active pill, warm cream canvas in Light, navy
  identity kept in Dark, translucent navy Glass, floating
  command pill (nav/address/search), listing and preview as
  rounded cards, status pill, grid cells as cards.
- Files: small 20px crab mark (sidebar header + identity card
  with real folder/item count); the oversized logo tile is gone.
  The whole frame is clipped to the 14px window radius, so the
  background never paints square corners inside a rounded host
  window.
- Files: geometry and hit-testing unchanged; sidebar sections
  (places, pinned, network, saved searches, tags) re-inked for
  navy with AA contrast verified for every accent in tests.
  Design tokens are cached per theme, not recomputed per row.
- Honest limits: screenshot-verified headlessly in Light/Dark/
  Glass at desktop and laptop sizes; real Windows/macOS
  retest still owed, dialogs keep the shared theme surfaces.

### Browser flagship 2026-12-26: arena DOM + Boa page wiring

- Browser: arena/index DOM (`dom_arena.rs`) — script-facing
  nodes are stable indices with parent/children links, query
  (id/tag/class/simple selectors), mutation, innerHTML
  round-trip, write-back to the render tree. JS wrappers hold
  only numeric ids, so Boa GC never traces DOM cycles.
- Browser: Boa now runs page scripts (feature `boa-js`, off by
  default; select with
  CRABBY_BROWSER_JS=boa) against the arena DOM with a Web API prelude:
  window/document/Element, events, timers drained after load,
  console, local/session storage, location/navigator/history,
  synchronous fetch/XHR under Promise. Own JS subset remains
  the default build. Honest limits: layout APIs return zeros,
  no MSE/video decoders, no live event loop yet.
- Browser: html5ever 0.40.1 adopted feature-gated
  (`html5ever-parser`, exact-pinned, audited) with a TreeSink
  straight into the arena DOM; own parser stays default until
  corpus diffing promotes it.

### Chief cycle 2026-12-25 23:11 EST: correctness fixes

- Files: the sidebar collapses entirely below 760px
  window width (#1333) instead of covering most of the
  listing at narrow widths; draw, click, drop-target,
  keyboard focus order, and the accessibility tree all
  gate on the same predicate, and the listing takes the
  full width until the window widens again.
- Office: ODS export is sparse. A full-grid merge or a
  single far cell (XFD1048576) previously materialised
  the whole used rectangle -- ~17B covered cells from a
  one-cell sheet -- hanging or OOMing export; covered
  runs and covered-only/empty row runs now collapse into
  repeated ODF elements, matching XLSX export's cost.
- Core: batch-rename undo/redo orders chains tail-first
  and stages swaps/case-only renames through a temp name
  (the journal planner's ordering), and a retry after a
  partial undo skips already-restored items instead of
  erroring on them forever with a stuck record.
- Notes: inline link parsing precomputes paren matches
  with a stack and caps the angle-destination scan, so
  `[a]([a]([a](...` in an imported note is linear instead
  of quadratic.
- Search: smart-folder validation bounds duplicate keys
  and error text for oversized criterion values with a
  streaming fingerprint instead of copying, sorting,
  retaining, and echoing hostile megabyte strings.

### Browser flagship pass 2026-12-25

- Browser: Boa 0.22.0 pure-Rust ECMAScript engine integrated
  feature-gated (`boa-js`, off by default, exact-pinned,
  audited in crates/crabby-browser/DEPS_AUDIT.md) behind an
  isolated eval bridge; page execution still uses the own
  JS subset until DOM arena bindings land.
- Browser: local meta-search rework module — user-chosen
  engines queried from the user's machine, results deduped,
  tracking parameters stripped, blocked/boosted host rules
  applied locally; no Crabby server, no query database.
- Browser: compat corpus expanded to 16 cases with a
  baseline report; WPT/test262 remain unscored and are
  never conflated with the local number.
- Browser: live-site compat probes (YouTube, YouTube watch,
  GitHub, Wikipedia, Hacker News) through own fetch+parse,
  honest verdicts: YouTube HTML/title load, app shell needs
  full JS/DOM compat, video playback not possible yet
  (no MSE, no H.264/VP9/AV1 decoder in Browser, no EME).
- Browser: sandbox policy, fuzz harness, reader scoring,
  private netstate files, binary fetch bodies (flagship
  pass base commit).

### Chief cycle 2026-12-25 22:41 EST: correctness fixes

- Browser: duplicate singleton response headers
  (Location, Content-Type, Content-Disposition) are
  rejected instead of first-wins, so a redirect, media
  type, or download disposition is never read from one
  copy while another recipient reads the other.
  List-valued fields stay legal in multiples, and
  repeated Content-Encoding fields now combine in
  order and are all unwound instead of only the first.
- Office: ODS import clears values in plain table-cells
  inside a merge span (only the anchor keeps its value),
  with the same warning XLSX import already gave;
  well-formed covered-table-cell values were already
  dropped.
- Apps: Browser, Mail, Calendar, Notes, Backup, Office,
  Store, and Search now request minimum window sizes
  (640x400 to 760x450) so their windows cannot shrink
  to a bare title bar, joining Files' 600x400.
- Core/Browser/Mail/Notes: Windows reserved-device
  name sets are aligned across archive extraction,
  name audit, batch rename, and the download/attachment
  sanitizers -- CONIN$, CONOUT$, CLOCK$, COM0, and LPT0
  are refused or neutralized everywhere, and the
  Browser download sanitizer now sees through trailing
  space/dot and superscript-digit device spellings
  (`CON .txt`, `COM\u{b9}.txt`) like Mail and Notes.

### Chief cycle 2026-12-25 22:11 EST: correctness fixes

- Core/Explorer: recursive remote downloads (FTP and the
  SFTP/SMB/WebDAV/HTTP tree walker) now require
  Windows-legal child names. A hostile server listing a
  directory named `.. ` (trailing space) previously joined
  as the parent directory on Windows and could climb out
  of the chosen download folder; ADS/drive-relative colon
  spellings, reserved devices, and trailing-dot names are
  likewise skipped with an error. Remote-only recursive
  delete keeps the looser check, so a Unix server file
  named `a:b` can still be deleted.
- Browser: a body short of its Content-Length at EOF is
  a truncated-message error, not a complete response --
  it is no longer delivered, redirected from, or cached
  as the full representation. HEAD (would-be length, no
  wire body) and the intentional size cap keep their
  explicit allowance.
- Notes: attachment `safe_file_name` neutralizes Windows
  reserved device names (`CON.txt`, `nul`, `Com1.png`,
  superscript spellings) and bounds names to 200 bytes
  preserving the extension, so a hostile ENEX resource
  name imports truncated instead of aborting mid-import.
- Office: the formula parser carries a depth budget
  (64 nested levels, 256-deep flat chains). Hostile
  XLSX/ODS formulas with 100,000 nested parentheses,
  unary signs, percents, or chain terms are now the
  ordinary #VALUE! error instead of a stack-overflow
  abort on import.
- Shell: notifications config validation caps app
  entries (512), focus profiles (64), and focus
  schedules (64), reporting one error past a cap and
  skipping the quadratic pairwise overlap check; id
  classification and duplicate checks are logarithmic.
  A schedule-flood config inside the 1 MiB state cap can
  no longer hang or OOM startup validation.

### Chief cycle 2026-12-25 21:11 EST: correctness fixes

- Core: host paths spelled through a not-yet-created
  directory (`<root>/new/../audit.log`) now resolve
  lexically instead of failing NotFound — the agent
  audit/trash/root checks judge where the path will
  actually land, including a fold back into a granted
  root, which is refused.
- Browser: the chunked trailer section is validated
  as field lines with the same grammar as the head.
  Garbage lines, bare line endings, obs-fold, and
  framing fields in trailers (Content-Length,
  Transfer-Encoding, Host, and friends, RFC 9110
  §6.5.1) are rejected, bytes past the terminating
  empty line are not this body, and read completion
  walks the same validation instead of
  substring-searching for CRLFCRLF.
- Office: merged ranges are capped per sheet
  (16,384; past it they are skipped with the honest
  warning on XLSX and ODS import, and merging/paste
  refuse whole), covered merge values are cleared in
  one sweep instead of a full cell scan per merge,
  and the import warning de-duplication set is
  bounded so distinct attacker-controlled warning
  text cannot grow memory past the warning cap.
- Shell: a dormant manual-DND profile id (manual DND
  off, profile since deleted) no longer invalidates
  the whole notifications config; arming manual DND
  with an unknown profile is still refused.
- Platform (#1333): `set_min_size` is now enforced on
  X11 (`WM_NORMAL_HINTS` PMinSize, republished on
  scale change), Wayland
  (`xdg_toplevel.set_min_size`), and macOS
  (`NSWindow.contentMinSize`), joining Windows.
  Real-compositor/real-Mac proof is owed; see
  `docs/TESTING_BACKLOG.md`.

### Chief cycle 2026-12-25 19:11 EST: correctness fixes

- Core: link/shortcut creation refuses
  Windows-normalized names (trailing dot/space,
  alternate-data-stream colon, reserved device
  stems like `CON.lnk`) on every platform.
- Browser: bare LF/CR line endings in HTTP
  response heads (final and interim) are rejected
  instead of promoting a smuggled framing field;
  read completion agrees.
- Mail (#912): an unrecognized
  `Content-Transfer-Encoding` quarantines the part
  as `application/octet-stream` (RFC 2045 §6.4)
  instead of rendering its raw encoded bytes.
  #912 stays open.
- Office: XLSX AutoFilter `colId` / ODS
  database-range `field-number` values that
  overflow or fall outside the filter range are
  skipped with the honest warning, not panicking
  or wrapping.
- Shell: `lock_screen.show_badges=false` now
  suppresses badge updates for locked requests in
  `evaluate()`; unlocked badges are unaffected.
- Platform (#1333): Windows enforces a 600x400
  minimum Files window size
  (`WM_GETMINMAXINFO`) so it cannot shrink to a
  bare title bar while the narrow layout stays
  reachable; other backends ignore `set_min_size`
  for now, and real-Windows proof is owed.
- Browser: the Content-Length agreement test now
  matches the malformed-status-line grammar (a
  version token spelled like a field is rejected
  by the head alone); it was failing on main.

### Chief cycle 2026-12-25 20:11 EST: tester-reported Files fixes

- Files (#1332, reported by @ItsYoshiSaikono on real
  Windows 11): Ctrl+V now pastes plain text into the
  address, search, and rename fields — replacing a
  selection or into an empty field — and Ctrl+C/Ctrl+X
  copy/cut the field selection. Ctrl+V also works in
  overlay dialog fields (global search, palette, batch
  rename, properties, settings, nearby, archive
  password/search, and friends); clipboard text
  delivered while a dialog is open goes to that dialog
  instead of being treated as a file paste. File
  paste/copy/cut with no field focused is unchanged.
- Files (#1333, same tester): narrow windows no longer
  overlap or clip the toolbar. Address and search
  fields shrink together with a fixed gap instead of
  the address outline drawing over search below
  ~570px; the top button cluster scales down, goes
  icon-only below 700px, and keeps only the essential
  buttons below 520px instead of clipping off the edge
  around 610px; the status bar's right side (indexing
  notice + path) is fitted into the space the item
  count leaves, or dropped when too narrow, instead of
  overlapping it even around 950px. A minimum window
  size and sidebar collapse at very narrow widths are
  still owed (see `docs/TESTING_BACKLOG.md`); real-
  Windows retest of both fixes is owed before either
  issue closes.
- Files: headless render gained `CRABBY_RENDER_W/H`
  size overrides and an `address-edit` scene so
  narrow-window layout is screenshot-verifiable.

### Chief cycle 2026-12-25 18:11 EST: correctness fixes

- Core: split/join manifest bare names use the same
  Windows-normalized validation as rename, so
  dot/space-only spellings, alternate-data-stream
  colons, and reserved device names in a forged
  manifest are refused.
- Browser: malformed HTTP status lines (wrong
  version token, non-3DIGIT status, control bytes in
  the reason phrase) are rejected instead of being
  reinterpreted with bodyless/interim framing.
- Office: XLSX column-width ranges are clamped to
  the 16,384-column grid before materialising, so
  stepping hostile ranges cannot expand unbounded
  entries outside the grid.
- Shell: lock-screen badges with lock notifications
  off are refused on store/load, matching the other
  lock-screen sub-flags.

### Chief cycle 2026-12-25 16:41 EST: correctness fixes

- Core: Windows-normalized parent spellings
  (dot/space-only components) are traversal in
  checksum manifests and resolve in cleanup
  protected-path checks, matching archive handling.
- Browser: `Content-Length` validation is shared
  between response-completion and the header parser,
  so malformed/space-before-colon lengths no longer
  disagree on whether a response is complete.
- Mail (#912): duplicated `Content-Type` or
  `Content-Transfer-Encoding` quarantines the part
  instead of silently defaulting. #912 stays open.
- Office: DOCX table cells are charged against the
  import byte budget before materialising.
- Shell: an explicit per-app offline-storage zero
  row in a hand-edited settings store is refused on
  load — zero means no stored row.

### Chief cycle 2026-12-25 15:41 EST: correctness fixes

- Core: Windows-normalized parent spellings are
  archive traversal — entry components made only of
  dots/spaces (`.. /evil.txt`, `.../evil.txt`) showed
  as contained rows in the archive browser while
  extraction refused them and Win32 would resolve
  them as parent/current; browsing and extraction
  agree again.
- Browser: chunked read completion walks the chunk
  framing instead of substring-scanning for a
  terminator — terminal-looking bytes inside chunk
  data no longer end the read early, and terminal
  chunks the decoder accepts (`00`, `0; done`,
  trailers after the terminal chunk) no longer hang
  on keep-alive.
- Mail (#912): a duplicated `Content-Disposition`
  quarantines the part as an attachment instead of
  silently reading as inline — an attachment+inline
  duplicate previously rendered the part as body
  HTML with no attachment at all. #912 stays open.
- Office: XLSX conditional-formatting and
  data-validation rule text cloned per `sqref` range
  is charged against the workbook byte budget before
  cloning — a small sheet part could previously
  materialise ~128 MiB of rule clones before the
  count cap applied; over-budget rules truncate with
  a warning.
- Shell: an explicit per-app graphics `default` row
  in a hand-edited settings store is refused on
  load — default means no stored preference, so the
  row previously claimed a stored preference (and
  counted in `graphics_prefs`) for an app with none.

### Chief cycle 2026-12-25 14:41 EST: correctness fixes

- Core: relative XDG paths never source desktop
  handlers or mimeapps — only absolute XDG data/config
  directories are trusted for handler lookup.
- Browser: malformed HTTP field lines are rejected —
  obs-fold continuations and whitespace before the
  colon no longer parse as valid response headers.
- Mail: duplicate MIME parameters are refused instead
  of first-wins, so a second parameter cannot be
  silently ignored in favour of an earlier spelling.
- Office: ODF repeated table text and table rectangle
  padding are charged against import budgets before
  cloning, closing another small-file amplification
  path.
- Shell: keyed surface lists refuse duplicate keys on
  load instead of letting a later entry silently
  shadow an earlier one.

### Chief cycle 2026-12-25 14:11 EST: correctness fixes

- Core: Windows-normalized parent spellings cannot
  escape a folder-compare sync root — components made
  only of dots/spaces (`.. `, `...`, `..%20/evil`)
  resolve as parent/current/root under Win32
  trailing-dot/space stripping, so a crafted sync
  plan could copy or delete outside its root; they
  are now refused, while ordinary dotted names stay
  valid.
- Browser: `Transfer-Encoding` is parsed as tokens,
  not substrings — all fields combine in order, only
  a sole exact `chunked` coding gets chunked framing,
  and unsupported codings (`chunked2`, `gzip`,
  `chunked, gzip`) are rejected instead of being
  dechunked or delivered still-encoded. The read
  loop classifies only real TE fields, so "chunked"
  in another header's value no longer changes
  framing.
- Mail (#912): interleaved hostile address-list
  patterns are bounded — patterns mixing brackets,
  quotes, backslashes, and separators that did not
  finish in 20–90s at small sizes now parse in
  milliseconds at larger ones, with neighbour
  recovery preserved and no fabricated mailboxes.
  #912 stays open.
- Office: ODS row-mark clones (validation names and
  style:map conditions repeated across columns/rows)
  are charged against the 64 MiB workbook byte
  budget before cloning — a ~16 KiB part could
  previously materialise ~256 MiB of marks silently;
  over-budget marks now truncate with a warning.
- Shell: offline-storage bytes require a listed app
  on load — a hand-edited state file could previously
  load stored bytes for an app not in inventory.

### Restore-green-CI cycle 2026-12-25 14:40 EST

- Repo: `cargo fmt --all` across the workspace — 40 files had
  drifted out of rustfmt since the last format pin, failing the
  CI "Format check" job; formatting is clean again
  (`cargo fmt --all -- --check` exits 0).
- Docs: screenshot-count claims recounted to the 3,141 PNGs
  on disk (README, ARCHITECTURE, RELEASE_CHECKLIST,
  v0.2.0 draft notes, gallery header), and the stale
  direct-dependency counts in ARCHITECTURE (11/12 → 12/13)
  updated to match the manifests; the release-facts gate
  passes again.
- macOS: check-macos.py pins the per-arch checksum filename
  (`SHA256SUMS-macos-<arch>.txt`, renamed 2026-12-24) instead
  of the generic `SHA256SUMS.txt` token that INSTALL-MACOS.md
  no longer contains — the macOS static check and the
  mutation harness's clean-fixture run pass again.
- CI: macos-build.yml declares top-level permissions
  `contents: read`; only the "Attach to release" steps
  escalate to `contents: write` (least-privilege pin in
  test-packaging.py; reason in the workflow header).

### Chief cycle 2026-12-25 13:41 EST: correctness fixes

- Core: a `..` after a missing path component
  (`ghost/../src/inner`, where `ghost` does not exist)
  now resolves lexically during path normalization
  instead of surviving unresolved — previously that
  spelling did not compare as inside `src`, so copying
  a folder into its own subtree through it bypassed the
  self/descendant guard and recursed into the tree it
  was creating. Move-onto-self, trash, and opqueue
  containment checks share the fix.
- Browser: interim informational responses (100
  Continue, 103 Early Hints) are skipped before the
  final response instead of being delivered as it —
  previously the real response's head arrived as the
  body, interim headers reached final-response
  processing, and the read loop stopped at the interim
  head on keep-alive connections. Bodyless statuses
  (101/204/304) now end at the head regardless of
  framing headers, so a 304's would-be
  `Content-Length` no longer stalls the read.
- Mail (#912): hostile `[` runs no longer blow up
  address-list parsing super-quadratically — a
  2,000-bracket run that timed out past 30s now parses
  in hundredths of a second, with identical readings
  for legitimate and previously refused entries.
  Interleaved bracket patterns remain quadratic with
  the cubic factor removed; #912 stays open.
- Office: repeated/shared spreadsheet cell text is
  charged against a 64 MiB workbook byte budget before
  cloning — previously an ODS cell repeated across
  thousands of columns (or an XLSX shared string cloned
  into many cells) could materialise gigabytes from a
  small hostile file despite the cell-count cap. A
  workbook genuinely over the budget now refuses by
  name instead of importing.
- Shell: VPN always-on requires a desired VPN —
  storing always-on with no desired profile, clearing
  or removing the desired profile under always-on, and
  a hand-edited state file holding that contradiction
  are all refused instead of claiming always-on
  protection with nothing to keep up.

### Chief cycle 2026-12-25 13:11 EST: correctness fixes

- Core: Windows-normalized parent and UNC paths in a
  planted `.trashinfo` no longer bind restore — a
  component of only dots/spaces with at least two dots
  (`..%20/…`) resolves as the parent directory under
  Win32 trailing-dot/space stripping, and a path opening
  with two separators (`//host/share/…`) is a UNC
  remote-host form; both are now refused instead of
  listing as restore targets. Ordinary dotted names
  (`..hidden/`, `my folder./`) still list.
- Browser: conflicting or invalid `Content-Length` is
  rejected instead of resolved first-wins or ignored —
  duplicates that disagree (`5` + `44`, or `5, 44`),
  non-digit values (`+5`, `-1`, `5x`), and overflowing
  digit strings no longer frame the response, so a
  smuggled second response cannot be delivered (and
  cached) as this response's body. Identical duplicates
  still deduplicate per RFC 9112.
- Mail (#912): an escaped separator outside any
  quoted-string or comment (`Maya \, Chen <…>`) is data,
  not list syntax, so the broken entry is refused whole
  instead of fabricating a fragment mailbox
  (`Chen <maya@example.com>`, or a nameless attacker
  address) that the field never contained; neighbours
  survive, groups included.
- Notes: stale sync-id mappings for purged notes are
  pruned before a merge plan applies, so a pull that
  resurrects a purged note's sync id records one mapping
  instead of two — previously the duplicate made the
  sync-state sidecar unsaveable and every later sync
  re-pulled another copy.
- Shell: mobile data follows airplane suppression —
  turning cellular data on under airplane mode is
  refused instead of stored, persisted, and resurrected
  when airplane mode ends, and a hand-edited state file
  holding both no longer loads; explicit off under
  airplane mode stays allowed.

### Chief cycle 2026-12-25 12:41 EST: correctness fixes

- Core: Windows-normalized icon escapes no longer classify
  as contained — `.. /icon.ico`, `.. ./icon.ico`, and
  drive-relative `C:icon.ico` in a planted `desktop.ini`
  now report as leaving the folder on the Properties and
  agent surfaces, matching how Win32 actually resolves
  them; ordinary names with trailing dots/spaces still
  count as inside.
- Browser: the HTTP/1.1 chunked decoder rejects hostile
  framing instead of panicking — a chunk size near
  `usize::MAX` overflowed the bounds check, non-CRLF
  bytes after chunk data were skipped blindly, EOF after
  the terminal chunk was accepted as complete, and
  signed sizes (`+5`) parsed; valid extensions and
  trailers still decode.
- Mail (#912): an escaped quote/paren outside any
  quoted-string or comment (`Maya \"Chen\" <…>`) is data,
  not a construct opener, so one broken entry no longer
  swallows every neighbour after it in the address list;
  the broken entry itself stays refused.
- Office: the last four Excel financial functions
  implemented — `FVSCHEDULE`, `ISPMT`, `PDURATION`, and
  `RRI` (were `#NAME?`), with Microsoft's documented
  examples and error rules, array broadcasting, and
  `_xlfn.`/`COM.MICROSOFT.` export spelling for the 2013
  pair.
- Shell: agent radio sets follow airplane suppression —
  `bluetooth.enabled` on under airplane mode is refused
  as an error instead of reporting success while apply
  refused, and an explicit agent off clears a suppressed
  stored Wi-Fi/Bluetooth preference so the radio cannot
  silently resurrect when airplane mode ends.

### Chief cycle 2026-12-25 10:41 EST: correctness fixes

- Core: a `.desktop` handler with a duplicate `[Desktop
  Entry]` group or duplicate consumed key (`Name`, `Exec`,
  `Hidden`, `Type`, `MimeType`, …) is refused whole, so a
  safe-looking name can no longer pair with a second,
  different `Exec=` or silently un-hide/re-type itself;
  distinct localized names and `[Desktop Action …]` groups
  still parse.
- Browser: oversized delta-seconds saturate instead of
  vanishing (RFC 9111) — an oversized negative cookie
  `Max-Age` still deletes, an oversized `Age` no longer
  reads as fresh, and oversized Cache-Control lifetimes
  cap instead of falling through to heuristic freshness;
  a present-but-invalid `max-stale` is ignored, never the
  bare any-staleness form.
- Mail: duplicate singleton headers (`From`, `To`, `Cc`,
  `Subject`, `Date`, `Message-ID`, `Content-Type`, …) are
  refused whole instead of first-wins, closing the
  duplicate-header spoof where different readers pick
  different senders/recipients/body types; legitimately
  repeatable headers (`Received`, `DKIM-Signature`, …)
  are unaffected (#912, stays open).
- Office: WEEKNUM return types 11-17 (weeks starting
  Monday through Sunday) now compute instead of `#NUM!`,
  and day-of-year uses serial arithmetic so 1900 dates
  after the fictitious 1900-02-29 count correctly.
- Shell: Bluetooth Discoverable follows the radio on
  every surface — locked off while Bluetooth is off or
  airplane mode suppresses it, toggling on is refused in
  that state, turning the radio/airplane off clears it
  instead of silently resurrecting later, and load/
  persist/agent surfaces use the effective value.

### Chief cycle 2026-12-25 10:11 EST: correctness fixes

- Core: trailing dots/spaces no longer hide a dangerous
  extension in name identification — `invoice.pdf.exe.` and
  `setup.MSI...` now identify as the executables Windows
  would open, with the double-extension and macro warnings
  intact; the displayed file name keeps its original
  spelling.
- Browser: a CSP host-source with an oversized or unusable
  port (`script-src cdn.example:99999`, `[::1]:abc`) never
  matches, instead of degrading to "unspecified port" and
  silently widening the policy to the default port.
- Mail: raw control characters (CR/LF/NUL/DEL/ESC and kin)
  in a display-name phrase are refused on every surface, so
  a header-injection-shaped name no longer parses as one
  named mailbox; tab-separated, quoted, non-ASCII, and
  encoded-word names stay literal data (#912, stays open).
- Office: WEEKDAY return types 11-17 (week numbered 1-7
  starting Monday through Sunday) now compute instead of
  returning `#NUM!`, and serial 0 (1900-01-00, a Saturday)
  wraps correctly in every return type.
- Shell: the density preset label follows the actual size
  sliders on every surface — text-size/radius steps, the
  text-size choice, agent steppers, and single-slider resets
  all recompute it, resetting the Density preference
  restores the default sliders, and the row plus the
  Explorer `appearance.density` mirror render the effective
  preset from the sliders.

### Preview: WAV/RIFF header truncation + mutation tests (#1039)

- Cover the RIFF/WAVE chunk walker in `preview::wav_metadata`: every
  truncation prefix of a valid WAV fixture (with 0xFF padding tails)
  and every header byte flipped to 0x00 and 0xFF must return cleanly
  through `wav_metadata` and the `metadata_from_bytes` dispatch —
  never panic, never hang. A seed-validity guard test pins the happy
  path (channels, sample rate). Tests only; no production behavior or
  dependency changes.

### Chief cycle 2026-12-25 09:41 EST: correctness fixes

- Core: `.trashinfo` keys outside the `[Trash Info]` group no
  longer bind, so a crafted file cannot hide its restore target
  under a foreign group; a second `[Trash Info]` group is
  refused as ambiguous instead of merged.
- Browser: empty URL path segments are preserved per WHATWG
  (`//a//b` stays `//a//b`), dot-segment popping and the
  `file:` drive-letter protection follow the spec algorithm,
  and display/re-parse round-trips are identity.
- Mail: unquoted `@` or `\` in a display-name atom word is
  refused on every phrase surface, so
  `ceo@example.com <attacker@evil.com>` no longer parses with
  the CEO's address as the display name; quoted and
  encoded-word names stay literal data (#912, stays open).
- Office: CEILING/FLOOR, CEILING.MATH/FLOOR.MATH, and MROUND
  snap exact decimal multiples (and MROUND ties) instead of
  rounding a whole significance step away on float noise
  (`FLOOR(0.3,0.1)` is 0.3, `MROUND(0.35,0.1)` is 0.4).
- Shell: the Bluetooth toggle is refused under airplane mode
  on every surface (Settings row, radio alias, agent API), not
  just the Quick Settings tile; the row and confirmation
  follow the effective state.

### Chief cycle 2026-12-25 09:37 EST: correctness fixes

- Core: desktop-entry string values in handler parsing are
  unescaped per spec (`\s`, `\n`, `\\`, `\;` in lists) before
  name/icon/Exec use, so spec-conformant `.desktop` files no
  longer show literal escapes or launch with doubled backslashes.
- Browser: CSP `'self'` matches a `blob:` URL only when its
  inner URL is same-origin; cross-origin, opaque, and malformed
  blob URLs no longer inherit same-origin trust.
- Mail: RFC 2047 encoded-word payload specials (`, ; : < > ( ) "`)
  are data, not address-list syntax, so legal encoded display
  names parse and decode instead of mangling or swallowing
  neighbours (#912 corpus, stays open).
- Office: non-finite formula results (overflow, `POWER(-8,1/3)`,
  `=1E999`, array spill overflow) are `#NUM!` errors, not
  infinite/NaN Numbers, so `ISERROR`/`IFERROR` catch them.
- Shell: the Wi-Fi toggle, its confirmation, and the Network
  row follow the effective state under airplane mode; one tap
  on a tile showing off turns Wi-Fi on and exits airplane mode
  even when the stored bit was on.

### Chief cycle 2026-12-25 08:41 EST: parser/transaction hardening

- Core: malformed plist external entity identifiers (illegal
  `PUBLIC` public-identifier characters, non-XML characters in
  system literals) no longer bind their name against a later
  valid declaration.
- Browser: late-block modifier/subscript Latin letter host
  spellings (U+2C7C, U+2C7D, U+A7F1-U+A7F4, U+107A5) canonicalize
  to their plain ASCII letters; non-ASCII neighbours stay
  distinct.
- Mail: CFWS around the `@` of an addr-spec parses as one
  mailbox (`maya @ example.com`, comments included); a comment
  glued directly to `@` stays refused (#912 corpus, stays open).
- Office: the pdf-options and tracked-changes books gain the
  canonical hardened credential/format validation; honest
  "password policy" metadata round-trips again.
- Settings editor: fullwidth list separator (U+FF5C) and
  fullwidth/small escape percent (U+FF05/U+FE6A) import like
  `|`/`%`, with variant characters in data percent-encoded on
  export so round-trips stay byte-exact.

### Chief cycle 2026-12-25 08:11 EST: parser/transaction hardening

- Core: malformed plist entity values (bare `&`/`%`, illegal
  character references, raw control characters) no longer bind
  their name against a later valid declaration.
- Browser: Latin digraph host spellings (IJ/LJ/NJ/DZ, U+0132/0133,
  U+01C7-U+01CC, U+01F1-U+01F3) canonicalize like their ASCII
  expansions; non-ASCII neighbours stay distinct/refused.
- Mail: RFC 2047 encoded-words glued to adjacent phrase words,
  punctuation, or each other stay literal; only whole atom words
  separated by whitespace decode (#912 corpus, stays open).
- Office: the external-links book gains the canonical hardened
  credential/format validation (protocol-relative and encoded
  URL credentials, spaced/fullwidth/percent-encoded credential
  spellings, bidi/format characters refuse).
- Settings editor: fullwidth/small hyphen-minus (U+FF0D/U+FE63)
  and fullwidth low line (U+FF3F) path punctuation import like
  `-`/`_` on the path side only; payloads stay byte-exact and
  protected/reserved checks cannot be aliased.

### Chief cycle 2026-12-25 07:41 EST: parser/transaction hardening

- Core: malformed plist entity declarations (junk after a quoted
  value, incomplete/junk-tailed external definitions) no longer bind
  their name against a later valid declaration; valid external
  declarations still bind and are never fetched.
- Browser: square unit abbreviation host spellings
  (U+3380–U+33DD, U+33FF) canonicalize like their ASCII expansions;
  non-ASCII/dotted-expansion neighbours stay refused.
- Mail: RFC 2047 encoded-words inside a quoted-string display name
  stay literal; only atom phrase words decode (#912 corpus, stays
  open).
- Office: the 22 remaining manager books gain the canonical hardened
  text validation (spaced/fullwidth/zero-width-split credential
  spellings, bidi/format characters, URL userinfo refuse).
- Settings editor: fullwidth/small full-stop path separators
  (U+FF0E/U+FE52) import like `.` on the path side only; payloads
  stay byte-exact and protected/reserved checks cannot be aliased.

### Chief cycle 2026-12-25 07:11 EST: parser/transaction hardening

- Core: bogus plist declaration spellings (unknown/lowercase/
  keyword-glued/non-letter `<!…`) are stepped over whole everywhere,
  including inside `<string>` entries and subset declarations; fake
  entities/strings inside them declare/harvest nothing.
- Browser: superscript/subscript plus/equals host spellings
  (U+207A/U+208A/U+207C/U+208C) canonicalize like their ASCII forms;
  minus/paren neighbours stay refused.
- Mail: RFC 2047 encoded-word display names decode after address
  parsing, so decoded specials are name data, never list syntax
  (#912 corpus, stays open).
- Office: direct `record`/`record_entry` (and defined-names
  `apply_delete`) on the 19 templated manager books now
  clone-and-commit with whole-book validation; invalid or
  credential-bearing books refuse unchanged.
- Settings editor: small-form framing characters (U+FE66/U+FE55/
  U+FE5F/U+FE54/U+FE63/U+FE62) import like their ASCII/fullwidth
  forms; string/list payloads stay byte-exact.

### Chief cycle 2026-12-25 06:41 EST: parser/transaction hardening

- Core: nested markup (declarations, DOCTYPEs, elements, bracket
  sections) spelled inside a plist DTD markup declaration is stepped
  over whole; fake entities/arrays inside it declare/harvest nothing
  and brackets inside it no longer desync the DOCTYPE skip.
- Browser: small-form plus/equals/dollar host spellings
  (U+FE62/U+FE66/U+FE69) canonicalize like their ASCII/fullwidth
  forms; forbidden small-form neighbours stay refused.
- Mail: a display tag beside a quoted phrase parses in mailbox
  names and group labels (#912 corpus, stays open).
- Office: autocorrect, subtotals, and what-if books gain whole-book
  validation and clone-and-commit mutations; decode/save refuse
  invalid books, including credential-bearing entries.
- Settings editor: fullwidth sign (U+FF0D/U+FF0B) number payloads
  import; string/list payloads stay byte-exact.

### Chief cycle 2026-12-25 05:11 EST: parser/transaction hardening

- Core: a comment, processing instruction, or conditional section
  spelled inside a plist DTD markup declaration no longer desyncs
  the step-over; fake entities inside it declare nothing and the
  real declaration after it is kept.
- Browser: small hyphen-minus (U+FE63) host spellings canonicalize
  to ASCII hyphens like their WHATWG form.
- Mail: address-list resync recovers neighbours after an
  unterminated comment/quote following words after a mailbox
  (#912 corpus, stays open).
- Office: external-links, tracked-changes, and merge-jobs books
  gain whole-book validation and clone-and-commit mutations;
  decode/save refuse invalid books, including credential-bearing
  targets/labels.
- Settings editor: fullwidth comment markers (U+FF03/U+FF1B) and
  fullwidth kind-token letters import as framing; path and payload
  forms stay strict.

### Chief cycle 2026-12-25 04:41 EST: parser/transaction hardening

- Core: macOS plist entity declarations outside the internal subset
  (after it closes, in a second subset, before it opens, inside other
  markup declarations or nested DOCTYPEs) no longer declare entities.
- Browser: legacy segmented letter/digit host spellings
  (U+1CCD6..=U+1CCF9) canonicalize like their ASCII forms.
- Mail: address-list resync recovers neighbours after unterminated
  tag/angle material attached to a mailbox (#912 corpus, stays open).
- Office: bibliography, figures index, and inspector books gain
  whole-book validation; bibliography/figures/inspector/readability/
  theme-variants/slide-master mutations are clone-and-commit, so a
  refused mutation leaves the book unchanged.
- Settings editor: fullwidth equals (U+FF1D) and colon (U+FF1A)
  separators, unicode minus (U+2212) in numbers, VT/FF/NEL line
  separators, internal whitespace in the `string list` kind, and
  unicode-whitespace before scalar comments import correctly.

### Documentation: v0.2.0 download links (#1040)

- Link directly to the published Windows, Linux, and macOS beta
  portable zips and platform checksums. Clarify that v0.2.0 is unsigned
  and has no published Windows installer.

### Mail: sidebar overlap fix (#991)

- Sidebar layout now interpolates roomy/compact/minimum metrics
  from the available height, reserves a bottom band for the
  rules/outbox summary, and anchors the tool stack below the
  last folder row, so Spam/Trash no longer overlap Smart
  folders/OpenPGP keys and the summary no longer crosses the
  bottom door row at the default 1240x780 size (100%/125%/150%,
  all themes). Folder rows window around the selection when
  there are too many to fit. Regression tests assert pairwise
  non-overlap of every sidebar surface. Native X11 re-capture
  at 125%/150% still owed (see docs/TESTING_BACKLOG.md).

### Paint: fractional-scale screenshot QA (#777)

- Add Light, Dark and Glass captures of the demo artwork at 125% and
  150% native X11 display scaling. The default-window controls and
  status text remain legible without observed clipping or overlap
  in all six captures.

### Mail: fractional-scale screenshot QA (#855)

- Add Light, Dark and Glass captures of the demo inbox at 125% and
  150% X11 display scaling. The captures show sidebar overlaps at
  the default window height in all three themes.

### Files: Arabic and German screenshot QA (#775)

- Captured Files and Settings → About in Arabic and German across Light,
  Dark, and Glass. Shortened five German strings that were
  ellipsized and removed a duplicated “Mac” from the Arabic About tagline.
- Recorded two Arabic right-to-left layout defects for follow-up in
  [the tracker](docs/TRACKER.md#arabic-and-german-screenshot-qa-2026-12-24).

### Editor: branching undo regression test (#915)
- Compare deterministic insert, delete, undo, redo, and branch-switch
  sequences against independent full-text snapshots (three seeds,
  1,500 operations each), including explicit root/leaf no-ops.
  Tests only; no production behavior or dependency changes.

### Archive: ZIP edge-filename round-trip tests (#1041)

- Check exact ZIP names, entry types, and file bytes for Unicode,
  spaces, a 240-byte basename, nested directories, and an empty file.
  Cover every compression level and verify that incomplete copies of
  stored and deflated ZIPs return errors. No production changes.

### Archive: third-party bzip2/7z interop fixture test (2026-12-23)

- Added an `#[ignore]`d fixture-emitting test
  `emit_interop_fixtures_tar_bz2_and_7z` in
  `crates/crabby-archive/src/lib.rs` (empty dir, Unicode filename,
  deterministic 1 MiB binary) for external extraction verification of
  Crabby-written `tar.bz2`, raw `.bz2`, and `7z` (Copy/LZMA) archives
  ([#825](https://github.com/crabbyfiles/crabbyfiles/issues/825)).
- Follow-up (2026-12-24): the fixture emitter now refuses existing
  output paths instead of recursively deleting them. A repeated payload
  prevents the Normal 7z fixture from silently falling back to Copy;
  7-Zip 25.01 independently tested and extracted actual Copy and LZMA
  archives, and Python 3.12.16 extracted both tar.bz2 levels and raw bz2
  with exact names and byte contents. No writer behavior changed.

### PDF: outline/bookmark hostile-case tests (2026-12-23)

- Added deterministic hostile-input tests in
  `crates/crabby-pdf/src/outline_nav.rs` covering self-references,
  `Next`/`First`/parent cycles, shared DAG nodes, depth (16) and sibling
  count (>4096) caps, dangling destinations and missing object refs,
  PDFDocEncoding/UTF-16BE/raw-byte title decoding, and a full byte-prefix
  truncation sweep
  ([#854](https://github.com/crabbyfiles/crabbyfiles/issues/854)).

### Terminal: OSC 8 hostile-URI corpus (2026-12-23)

- Added a deterministic OSC 8 URI/parameter corpus in
  `crates/crabby-terminal/src/osc8_registry.rs` covering allowed schemes,
  blocked/unknown/malformed schemes, embedded control/whitespace/hidden-format
  smuggling, empty-URI closes, URI length boundaries, duplicate/reused and
  hostile `id=` parameters, and truncated `parse_osc8` prefixes
  ([#914](https://github.com/crabbyfiles/crabbyfiles/issues/914)).

### Backup: exclude-pattern glob verification (2026-12-23)

- Added 48 expected pattern/path outcomes and 1,536 seeded comparisons
  against an independent matcher. The tests cover directory-only patterns,
  ancestor matching, anchoring, wildcards, character classes,
  dotfiles, Unicode, and malformed patterns
  ([#917](https://github.com/crabbyfiles/crabbyfiles/issues/917)).

### Paint: flood-fill geometry verification (2026-12-23)

- Add deterministic canvas tests for enclosed regions, boundary-colour
  seeds, diagonal and orthogonal gaps, inclusive seed-relative tolerance,
  edge-to-edge fills, and a 1×1 canvas. Check exact changed-pixel counts
  and every resulting pixel. [#916](https://github.com/crabbyfiles/crabbyfiles/issues/916)

### Mail: IMAP URLAUTH authorized URLs (2026-12-23)
- **RFC 4467 URLAUTH** (AI-assisted, Roshan-directed; chief
  lane 3), previously the named gap under CATENATE: new
  `crates/crabby-mail/src/imap_urlauth.rs` (strict bounded
  RFC 5092 IMAP-URL parse/build, `;EXPIRE=`, access
  identifiers submit+/user+/authuser/anonymous, mechanism
  validation, token redaction in Debug/logs, truncation-
  mutation tests) plus capability-gated `ImapClient`
  methods `gen_urlauth`/`gen_urlauth_one` (batch minting;
  a returned ticket for a different message/access/expiry/
  mechanism than requested is a protocol error),
  `urlfetch` (per-URL NIL honoured, echo verified, 32 MiB
  cap), `resetkey` (mailbox and all-keys revocation,
  `[URLMECH]` parsed with mechanism data redacted), and
  `append_catenate_authorized` (plain/rump CATENATE URL
  parts are minted, then redeemed in the APPEND -- the
  forward-without-re-upload path). CATENATE URL validation
  now parses strictly and accepts full authorized URLs
  while still refusing passwords and unminted rumps.
  Agent facade verb `plan_urlauth` (read-gated, stateless,
  anonymous/no-expiry warnings; bus catalog wiring owed).
  Honest limits: protocol layer only, no GUI surface, no
  BURL submission use, no real-server proof yet.

### Office: Math & Trig completion — SUBTOTAL/AGGREGATE/MUNIT + 16 scalar names (2026-12-23)

- AI-assisted, Roshan-directed (chief lane 4). The last
  absent Excel Math & Trig names now evaluate:
  `ACOT`/`ACOTH`/`COT`/`COTH`/`CSC`/`CSCH`/`SEC`/`SECH`,
  `BASE`/`DECIMAL`, `FLOOR.PRECISE`/`CEILING.PRECISE`/
  `ISO.CEILING`, `ARABIC`, `COMBINA`/`PERMUTATIONA`
  (new `crates/crabby-office/src/math_funcs.rs`, pure
  Rust, elementwise broadcast), `MUNIT` as a spilling
  identity matrix, and `SUBTOTAL` (1-11/101-111, ignores
  filter-hidden rows and nested SUBTOTAL cells) /
  `AGGREGATE` (functions 1-19, options 0-7 ignoring
  nested/hidden/errors as selected). Post-2007 names
  carry `_xlfn.` in .xlsx and `COM.MICROSOFT.` in .ods
  and strip back on import; `SUBTOTAL` stays bare.
  Honest limits: no manual row-hide state in the sheet
  model (101-111 coincide with 1-11), cross-sheet/3-D
  refs cannot exclude hidden/nested cells (values-only
  snapshots), Excel/LibreOffice recalculation unverified,
  no GUI function-picker entry.

### Notes: narrow-window responsive editor header (2026-12-23)
- **Editor toolbar/chips no longer crowd or overlap below
  ~1152px** (AI-assisted, Roshan-directed; chief lane 5).
  Under 640px of editor width the header stacks: full-width
  title, Pin/Archive/Trash/Export on their own row
  (icon-only at the narrowest widths, semantic labels
  unchanged), meta, tag chips with a `+N` overflow count,
  then History/Links/Library/Organize/Remind/Health tabs on
  their own wrapping row(s); the body, hit registry and
  inspector panel all shift from the same header geometry.
  Wide mode now reserves the measured tab width on the tag
  row instead of sliding chips under the tabs. Short
  windows also stop sidebar notebook/tag rows before the
  pinned Archived/Trash rows, and the list heading, count,
  search placeholder and status hint fit instead of
  overlapping neighbours. Proof: overlap regression test at
  720x480/1024x768/1152x800/1280x820 plus headless
  Light/Dark/Glass renders at 1024x768 inspected; real-host
  resize-drag proof still owed (TESTING_BACKLOG).

### Files: ID3v2.2 + unsynchronisation/extended-header/footer (2026-12-23)
- **ID3v2.2, unsynchronised, extended-header, and footer
  tags are readable/writable in Properties** (AI-assisted,
  Roshan-directed; chief lane 1), closing the documented
  refusal gap. Core `properties` maps v2.2 frames to v2.3
  on write (PIC->APIC, LNK->LINK), decodes
  unsynchronisation (whole-tag v2.2/v2.3, per-frame v2.4),
  skips extended headers, accounts for the v2.4 footer so
  audio is preserved byte-exact, preserves frame flags,
  and refuses truncated tags instead of losing audio;
  `preview::parse_id3v2` shares the frame walk. Honest
  limits: v2.2 whole-tag compression and frames with no
  v2.3 equivalent (CRM) refuse rewrites by name; synthetic
  fixtures + seeded mutations only, no real-world corpus
  or Windows/Finder proof yet.

### Browser: extension notifications backing model (2026-12-23)

- **`chrome.notifications` now has a backing model**
  (AI-assisted, Roshan-directed; chief lane 2), closing
  the documented owed-namespace gap in
  `crates/crabby-browser` (`src/extension_notifications.rs`,
  dispatch wiring in `src/extension_api.rs`).
  create/update/clear/getAll/getPermissionLevel over the
  four template types with Chrome's required/template
  field rules, per-extension isolation, replace-on-create,
  merged-update validation, Chrome image-URL rules,
  permission-level suppression, owner-only event planning,
  and bounded persistence re-validated whole on load
  (API host state v4). Honest limits: dispatch/model layer
  only; OS notification-center rendering and shell
  click/button/close feeds remain owed, and no extension
  code executes.

### Mail: Gmail X-GM-EXT-1, WITHIN, and IMAP ID (2026-12-23)

- **Gmail labels/IDs/raw search, RFC 5032 age keys, and
  RFC 2971 identification at the protocol layer**
  (AI-assisted, Roshan-directed; chief lane 3):
  `crates/crabby-mail/src/imap_gmail.rs` (strict
  modified-UTF-7 label codec, bounded FETCH/ID parsers)
  plus `ImapClient::fetch_gmail_meta`,
  `store_gmail_labels`, `identify`, and `ImapSearch`
  Gmail/WITHIN keys, all capability-gated by name with
  local refusal when unadvertised. Honest limits:
  protocol layer only (sync/GUI still treat Gmail labels
  as folders, no label surface yet, ID not sent
  automatically on connect); mock-server tests only, no
  real-Gmail proof yet.

### Browser: chrome.webNavigation backing model (2026-12-23)

- **`chrome.webNavigation` now has a backing model**
  (AI-assisted, Roshan-directed; chief lane 2), closing
  the documented owed-namespace gap in
  `crates/crabby-browser`
  (`src/extension_web_navigation.rs`, dispatch wiring in
  `src/extension_api.rs`). `getFrame` (frameId and/or
  documentId) and `getAllFrames` over a per-tab frame
  tree, all nine `webNavigation.on*` events planned from
  shell feeds through a checked lifecycle
  (beforeNavigate, committed with transition
  type/qualifiers, DOMContentLoaded, completed,
  errorOccurred, history-state/reference-fragment
  updates, created navigation target, tab replaced),
  commit-time subframe pruning, Chrome `UrlFilter`
  listener filtering (host/path/query/url criteria,
  schemes, ports, `urlMatches`/`originAndPathMatches` on
  our own regex engine), and incognito gating. Honest
  limits: the running shell does not feed real
  navigations into the store yet, only `active` document
  lifecycle and outermost/sub frame types are modeled,
  generated document IDs are `doc-<n>` not UUIDs,
  credential-bearing and `javascript:`/`data:` navigation
  URLs refuse by name, and no extension code executes.

### Mail: IMAP MULTISEARCH multimailbox search (2026-12-23)
- **RFC 7377 `ESEARCH IN (...)` at the protocol layer**
  (AI-assisted, Roshan-directed; chief lane 3): search many
  mailboxes in one command without disturbing the selected
  folder. Source specifiers `selected` / `personal` /
  `subscribed` / `mailboxes` / `subtree` / `subtree-one`
  with validation (duplicate specifiers/mailboxes, INBOX
  folding, injection/oversize refusal; `selected-delayed`
  and reserved scope options refused by name), per-mailbox
  `TAG`/`MAILBOX`/`UIDVALIDITY` correlator parsing reusing
  the ESEARCH aggregates, mixed-tag/duplicate-mailbox
  collection refusal, and a summary roll-up that never
  presents a partial sum as a total. `ImapClient::multisearch`
  is MULTISEARCH-capability-gated; SEARCHRES SAVE is legal
  only for the sole-`selected` source. Honest limits:
  protocol layer only (sync/GUI still search the selected
  folder; no cross-folder search surface yet) and no
  real-server proof yet; mock-server + unit tests offline.

### Browser: chrome.downloads extension API (2026-12-23)

- **Full `chrome.downloads` family** (AI-assisted,
  Roshan-directed; chief lane 2), previously three catalog
  stubs refusing by name. New
  `crates/crabby-browser/src/extension_downloads.rs`:
  profile download-history registry shared by
  `downloads`-permission extensions (initiator recorded,
  incognito session-only), `download` URL/filename/method/
  header/body validation, uniquify/overwrite/prompt
  conflicts with save-as prompts parked for the shell,
  `onDeterminingFilename` suggestion arbitration,
  pause/resume/cancel lifecycle with all Chrome danger
  types and interrupt reasons, shell progress/redirect/
  response/completion/interruption hooks returning
  `DownloadDelta`-shaped `onChanged` records, two-step
  `acceptDanger`, full `DownloadQuery` search, erase/
  removeFile, and open/show/showDefaultFolder/
  getFileIcon/setShelfEnabled as shell plans
  (`downloads.open`/`downloads.ui` gated), with
  `onCreated`/`onChanged`/`onDeterminingFilename`/
  `onErased` deliveries gated per listener extension and
  bounded persistence re-validated on load (host state
  v3; incognito never persisted, live transfers restore
  interrupted/`USER_SHUTDOWN`). Honest limits: dispatch/
  model layer only -- shell transfer wiring, prompts,
  shelf UI and file actions remain owed, no extension
  code executes, real-Windows proof still owed.

### Office: text + information function completion (2026-12-23)
- **ASC/DBCS/JIS, BAHTTEXT, NUMBERVALUE, PHONETIC, CELL,
  ERROR.TYPE, INFO, ISERR, ISEVEN, ISODD, SHEET and SHEETS
  now evaluate** (AI-assisted, Roshan-directed; chief
  lane 4), completing Excel's text and information
  categories (all fourteen names were previously absent).
  Full/half-width conversion incl. katakana dakuten
  decomposition/recombination, Thai baht spelling with
  million grouping and satang, locale-independent
  NUMBERVALUE (spaces ignored, group-after-decimal
  refused, trailing percents), CELL/INFO/SHEET(S) answered
  from the sheet/workbook model, elementwise broadcast;
  NUMBERVALUE/SHEET/SHEETS carry `_xlfn.`/`COM.MICROSOFT.`
  spellings, the rest are bare. Honest limits: no
  phonetic-guide storage (PHONETIC returns the cell text),
  CELL filename/INFO directory empty and origin $A:$A$1
  (no saved-path/startup/scroll state in the model),
  Excel/LibreOffice recalculation unverified.

### Files: Ogg Vorbis / Opus comment editing (2026-12-23)
- **Ogg Vorbis and Opus tags are writable in Properties**
  (AI-assisted, Roshan-directed; chief lane 1). Core
  `properties` reads/edits/batch-edits/strips the comment
  header packet (`\x03vorbis` / `OpusTags`) through the
  existing tag dispatch (Properties dialog + agent
  `files.properties`, no catalog change), and preview shows
  the tag fields beside the codec facts. Rewrites repaginate
  the single logical stream preserving packet bytes/order,
  serial, BOS/EOS, observable granule positions, unknown
  entries (incl. Opus `METADATA_BLOCK_PICTURE`), vendor and
  trailing padding byte-exact. Honest limits:
  Theora/FLAC-in-Ogg/Speex refuse by name;
  multiplexed/chained/sequence-gap/bad-CRC/truncated streams
  refuse rewrites (reads stay lenient); synthetic fixtures
  only, no encoder corpus or Windows/Finder proof yet.

### Search: canonical default saved-searches + clipboard stores (2026-12-23)

- **Saved searches and clipboard now work on a plain launch**
  (AI-assisted, Roshan-directed; chief lane 5), closing the
  documented "no canonical default store location" gap.
  `crates/crabby-search/src/store_paths.rs` resolves per-OS
  canonical stores (`$XDG_DATA_HOME/crabby/` on Linux,
  `~/Library/Application Support/Crabby/` on macOS,
  `%APPDATA%\Crabby\` on Windows; `saved-searches.crabby`
  + `clipboard-history.crabby`): explicit flag wins, env
  override next (`CRABBY_SEARCH_SAVED_SEARCHES`, the
  Clipboard app's `CRABBY_CLIPBOARD_STORE`),
  `--no-saved-searches` / `--no-clipboard-store` opt out,
  hostile/relative bases refused with no cwd fallback (no
  usable base stays honestly not wired). GUI and headless
  `--saved-*` default to the resolved store; demo/render
  never touch real stores. Honest limits: the Clipboard
  app does not yet default to the canonical clipboard path
  (its lane), so Search clipboard is live-but-empty until
  it does or env/flag points at its store; suite agent-bus
  saved-search verbs still unexposed; VM tests only.

### Clock: NOAA solar-time verification (2026-12-23)

- Use date-specific solar terms and refine sunrise and sunset at
  their estimated crossing times. This corrects high-latitude
  timing errors, including an almost 12-minute sunset error in
  Tromsø. After the fix, 34 cases match an independently run
  NOAA-derived reference within two minutes, including four
  polar cases with solar noon and no sunrise or sunset.
  [#850](https://github.com/crabbyfiles/crabbyfiles/issues/850)

### Calendar: ICS line folding verification (#913)

- Added offline round-trip coverage for the 75-octet export limit,
  UTF-8 boundaries, escaped and empty text values, and CRLF continuations
  with a space or tab. Tests also pin bare-LF import compatibility and
  the error for orphan continuations, including truncated input.

### Files: JPEG EXIF Details editing (2026-12-22)
- **JPEG Title/Artist/Year/Comment are writable in Properties**
  (AI-assisted, Roshan-directed; chief lane 1), closing the
  documented "JPEG fields beyond Comment are read-only" gap.
  Core `properties` reads/edits EXIF XP tags with legacy
  `ImageDescription`/`Artist` sync, `DateTimeOriginal` Year
  (month/day/time preserved on year-only edits, calendar
  validated), `UserComment` read fallback and COM sync,
  creating the EXIF segment when absent, through the existing
  tag dispatch (Properties dialog + agent `files.properties`,
  no catalog change). The TIFF graph is rebuilt with
  recomputed offsets: unmanaged entries, Exif/GPS/Interop/
  SubIFDs, IFD1 thumbnail and strip/tile blobs preserved
  byte-exact, XMP/scan verbatim; comments-only strip removes
  COM + XPComment + UserComment. Honest limits:
  Album/Track/Genre/Composer refuse (no EXIF equivalent),
  MakerNote/BigTIFF/unknown TIFF types/duplicate EXIF refuse
  before writing, corrupt EXIF still allows Comment-via-COM;
  synthetic fixtures only, no camera corpus or
  Windows/Finder proof yet.

### Browser: extension bookmarks backing model (2026-12-22)
- **`chrome.bookmarks` now has a backing model**
  (AI-assisted, Roshan-directed; chief lane 2), closing
  the documented owed-namespace gap in
  `crates/crabby-browser` (`src/extension_bookmarks.rs`,
  dispatch wiring in `src/extension_api.rs`). One
  profile-global bookmark tree with the permanent folders
  (root / Bookmarks bar / Other / Mobile), stable string
  IDs, `parentId`/`index` ordering, `dateAdded` /
  `dateGroupModified`, create/update/move/remove/
  removeTree, get/getChildren/getRecent/getSubTree/
  getTree/search (free-text token-AND and exact
  `{title, url}` query objects), policy-managed
  `unmodifiable: "managed"` nodes, import-bracket event
  suppression, onCreated/onRemoved/onChanged/onMoved/
  onChildrenReordered/onImportBegan/onImportEnded
  deliveries broadcast to every listening extension, a
  bridge to/from the flat library bookmarks model, and
  bounded persistence re-validated whole on load (API host
  state v3, v1/v2 still load). Honest limits: the shell
  bookmarks page still reads the flat library model, no
  sync transport, `javascript:` bookmarklets refuse
  (library click-to-run rule), and no extension code
  executes yet.

### Mail: IMAP PARTIAL paged search/fetch + FUZZY relevancy search (2026-12-22)
- **RFC 9394 PARTIAL and RFC 6203 FUZZY protocol surface**
  (AI-assisted, Roshan-directed; chief lane 3), closing
  the pair named as still-owed in the ESEARCH notes.
  `crates/crabby-mail/src/imap_esearch.rs` gains
  `PartialRange` (from-start `1:500` and from-end
  `-1:-100` pages, endpoint-order normalisation,
  next/prev page arithmetic, 100k page bound),
  `PARTIAL`/`RELEVANCY` in `EsearchReturn`/`EsearchResult`
  (NIL pages kept distinct from short pages, scores
  1..=100 paired with ALL or the page, cross-field
  disagreements as warnings, ALL+PARTIAL refused
  locally), and the RELEVANCY sort key. `ImapSearch`
  gains `fuzzy` (one `FUZZY (...)` key; bare-ALL fuzzy
  refused) and `ImapClient` gates every path by name
  (`PARTIAL` or RFC 5267 `CONTEXT=SEARCH`/`CONTEXT=SORT`,
  `SEARCH=FUZZY`; RELEVANCY return/sort without FUZZY
  refused locally, nothing sent), plus
  `fetch_headers_partial` (`UID FETCH ... (PARTIAL ...)`,
  optional CHANGEDSINCE in the same modifier list).
  Honest limits: protocol layer only — sync/GUI still
  plain `UID SEARCH` + local sort/thread, fuzzy matching
  is server-defined and never approximated locally, no
  real-server proof; mock-server tests only.

### Office/Sheets: probability-distribution family (2026-12-22)
- **The entire Excel distribution family is now evaluated**
  (AI-assisted, Roshan-directed; chief lane 4, 23:11 EST
  cycle), previously absent (zero occurrences), so
  statistical workbooks imported these as dead names.
  New `crates/crabby-office/src/dist_funcs.rs` (pure Rust,
  no dependencies): Lanczos log-gamma, regularized
  incomplete gamma/beta (series + continued fractions,
  tail-accurate), erf/erfc, normal CDF + Halley-refined
  inverse, bisection gamma/beta/chi-square/F/t inverses.
  Modern names `NORM.DIST`/`NORM.S.DIST`/`NORM.INV`/
  `NORM.S.INV`, `LOGNORM.*`, `EXPON.DIST`,
  `WEIBULL.DIST`, `BINOM.DIST`/`BINOM.INV`/
  `BINOM.DIST.RANGE`, `POISSON.DIST`, `HYPGEOM.DIST`,
  `NEGBINOM.DIST`, `GAMMA.DIST`/`GAMMA.INV`/
  `GAMMALN.PRECISE`, `BETA.DIST`/`BETA.INV`,
  `CHISQ.*`, `F.*`, `T.*`, `CONFIDENCE.NORM`/
  `CONFIDENCE.T`, `ERF.PRECISE`/`ERFC.PRECISE`, plus all
  legacy compatibility names (`NORMSDIST`, `CHIDIST`,
  `TDIST`, `CRITBINOM`, `ERF`, ...). Excel semantics:
  count/df truncation, cumulative flags, `#NUM!` domain
  refusals, elementwise broadcast/spill; dotted names
  carry `_xlfn.` in .xlsx and `COM.MICROSOFT.*` in .ods,
  legacy names bare, all stripped back on import.
  Honest limits: `HYPGEOM.DIST` cumulative refuses past
  a bounded term count, Excel/LibreOffice recalculation
  unverified, no GUI function-picker entry.

### Notifications: sound engine plays the recorded decision (2026-12-22)
- **Notification sound is real** (AI-assisted, Roshan-directed;
  chief lane 5), closing the documented "no sound engine yet"
  gap left by the per-app sound settings bundle. New
  `crates/crabby-notifications/src/sound.rs` honours the
  recorded `SoundDecision` at every post site (GUI test post,
  `--serve-dbus` Notify, one-shot `--post`): a freedesktop
  theme sound when the sender named a resolvable one (strict
  name grammar, theme-root containment incl. symlink-escape
  refusal, 2 MiB cap; unresolvable names fall back to the
  chime, never an arbitrary path), else a pure-Rust
  synthesised chime (one/two/three tones by urgency,
  amplitude-capped, click-free). Playback spawns one
  allowlisted OS player with fixed argv and no shell — Linux
  `paplay`/`pw-cat`/`aplay`, macOS `afplay`, Windows
  fixed-script SoundPlayer with the path via environment —
  coalesces bursts (900ms, 300ms critical), reaps/kills
  wedged players, and reports honest outcomes (played via X /
  coalesced / silent / disabled / no player / failed).
  `--sound-test low|normal|critical [--sound-name NAME]`
  auditions; `--no-sound` / `CRABBY_NOTIFICATIONS_SOUND=off`
  disables per process; demo/render never play; the D-Bus
  `sound` capability is advertised only when the engine is
  enabled and a player exists. Honest limits: no player on
  the host means no sound (labelled), theme files are handed
  to the player undecoded, no volume/device selection yet,
  and real Windows/macOS/PipeWire-desktop playback proof is
  still owed (docs/TESTING_BACKLOG.md).

### Files: Trash byte-exact non-UTF-8 names + local DeletionDate (2026-12-23)
- **Trash no longer mangles non-UTF-8 names, and
  `DeletionDate` is local time** (AI-assisted,
  Roshan-directed; chief lane 1), closing the two
  still-open items in `docs/CORE_SUITE_GAPS.md`
  § Files/Trash. `.trashinfo` `Path=` percent-codecs run
  over raw Unix path bytes; payload/info naming, listing,
  restore/restore-to, delete, empty, health/orphan purge,
  retention prune (fingerprint binds raw name bytes),
  multi-root entry keys, and the `directorysizes` cache
  key on the new byte-exact `name_os` (`name` is
  display-only), so foreign GNOME/KDE items and lossy
  display twins work exactly. `DeletionDate` writes the
  local wall clock through the core TZif/POSIX-TZ offset
  resolver (lifted from the app, which delegates), and
  naive timestamps parse as local for age/retention
  (`parse_deletion_date_at` for an explicit offset).
  Honest limits: Windows names with unpaired surrogates
  stay lossy and its timezone bias is current-rules only;
  GNOME/KDE and real-zone/DST proof still owed
  (TESTING_BACKLOG); VM tests only.

### Browser: chrome.history backing model (2026-12-23)
- **`chrome.history` now has a backing model**
  the documented history-namespace gap in
  `crates/crabby-browser` (`src/extension_history.rs`,
  dispatch wiring in `src/extension_api.rs`).
  `history.search`/`getVisits`/`addUrl`/`deleteUrl`/
  `deleteRange`/`deleteAll` dispatch into per-URL
  HistoryItems and per-navigation VisitItems with all
  eleven transition types, typed counting,
  referring-visit chains, token-AND search with Chrome's
  24-hour/100-result defaults, partial-range deletions
  that decrement counts, `allHistory` delete-all shaping,
  and `onVisited`/`onVisitRemoved` deliveries gated per
  listener extension. Incognito visits are never
  recorded; the store seeds from the library history with
  counts preserved, evicts/prunes at labeled caps, and
  persists bounded with whole-state re-validation on
  load. Honest limits: dispatch/model layer only -- live
  navigation recording into the store, shell
  seeding/persistence adoption, executing extension code,
  and real-Windows Browser TLS proof remain owed.

### Mail: SMTP submission options end to end (2026-12-23)
- **Compose/outbox half of DSN + REQUIRETLS + FUTURERELEASE
  + DELIVERBY + MT-PRIORITY** (AI-assisted, Roshan-directed;
  chief lane 3), closing the owed half named in
  `crates/crabby-mail/GAPS.md` (the protocol layer landed
  2026-12-22). Strict bounded `SmtpSendOptions`
  serialize/parse (unknown/duplicate/out-of-range refused
  by name, mutation-tested), persisted on `ComposeDraft`
  and `QueuedMessage` (old stores load as plain; a corrupt
  queued record parks as Failed with the reason named,
  never a silent plain send), compose delivery chips
  (DSN / Require TLS / Priority / Hold / Deadline) over a
  tested form model (`src/send_options.rs`) with a11y
  labels, queueing carries options draft -> outbox on the
  GUI, agent and vacation paths, the SMTP drain sends
  exactly the queued options, MT-PRIORITY adds the
  RFC 6710 message header at queue time, and JMAP
  submission refuses non-default options by name leaving
  mail queued. Honest limits: no real-provider proof,
  chip screenshots (Light/Dark/Glass) owed,
  ENVID/HOLDUNTIL/DELIVERBY-trace have no dedicated GUI
  field (they persist and send when set on the draft).

### Backup: job hook execution (2026-12-23)
- **Leap-40 hooks now execute** (AI-assisted,
  Roshan-directed; chief lane 4): recorded pre/post/
  on-failure hooks were plan-only; `--job-hooks <dir>
  --hook-run <phase>` and agent `job_hooks_run`
  (control + confirmation) now run that phase's enabled
  hooks in recorded order with no shell (whitespace
  argv, quoted arguments refuse), absolute program path
  required, environment cleared except the recorded
  env-name allowlist from the caller environment,
  per-hook timeout with kill, bounded sanitized output,
  and abort/continue failure-policy semantics (abort
  names not-run hooks; CLI exits nonzero on any
  failure). Honest limits: the daemon does not yet run
  hooks automatically around a backup, no GUI run
  surface, Windows/macOS execution proof owed.

### Search: saved searches end to end (2026-12-23)
- **Saved searches are reachable from the product**
  (AI-assisted, Roshan-directed; chief lane 5), closing the
  `docs/SEARCH_OVERLAY.md` checklist gap: the
  `SavedSearchStore` model/persistence existed with no
  provider, UI, CLI or agent verb. New `Saved` category
  (`saved:` prefix, Saved chip, bookmark icon) and
  `ApplySavedSearch` action; shared store handle
  (`crates/crabby-search/src/saved_searches.rs`) behind the
  provider, overlay keys and agent facade so all surfaces
  mutate one store. With `--saved-searches PATH`: atomic
  persistence, stamp-refresh on query (external edits
  appear, deleted store clears, unreadable store keeps
  last loaded entries labelled, foreign files never parsed
  or overwritten, write failures roll back). Enter applies
  the saved query and records the run (nothing else
  executes); Ctrl+S saves the current query under a name
  typed in the search field; Delete removes the selected
  saved search behind a confirm press (undoable).
  Headless `--saved-list` / `--saved-add NAME QUERY` /
  `--saved-remove NAME` / `--saved-run NAME`. Agent verbs
  `list_saved_searches` (can_query) and
  `save_saved_search` / `delete_saved_search`
  (can_execute + confirmation, undoable, audit counts
  only); executing a saved result returns `apply_query`.
  Credential-shaped names/queries are marked sensitive for
  agent reads and saved queries are never federated.
  Honest limits: no default store path yet (opt-in flag,
  demo fixture labelled, not-wired otherwise), refresh is
  stamp-checking not a watcher, no lock file against
  concurrent writers, suite agent bus does not expose the
  verbs yet, VM/unit + headless-render proof only.

### Files: folder custom icons decoded and rendered (2026-12-23)
- **desktop.ini / .directory icons now render** (AI-assisted,
  Roshan-directed; chief lane 1), closing the documented
  "icons classified, not decoded/rendered (badge only)" gap.
  New core `folder_icon`: only relative references staying
  inside the folder are read (lexical + canonical
  containment; absolute/UNC/env-var/escaping/resource/
  theme-name and negative resource ids refuse by name),
  4 MiB cap, ICO/CUR nearest-size entry selection, DIB/BMP
  decode at 1/4/8/16/24/32 bpp with palette, bitfields, and
  AND-mask transparency (32-bpp alpha wins, legacy
  zero-alpha uses the mask), PNG/GIF/JPEG/WebP/SVG
  passthrough to the render decoder. Explorer
  list/grid/columns/gallery draw the decoded icon via the
  thumbnail workers (bounded cache, negative entries,
  rescan invalidation) and Properties > Customize previews
  it; unloadable references keep the badge. Honest limits:
  PE/DLL/EXE icon resources and KDE theme names are not
  extracted/resolved, absolute-path icons deliberately stay
  badge-only, VM tests only, no real-Windows/Dolphin proof
  yet (TESTING_BACKLOG).

### Office: Bessel + bitwise engineering functions (2026-12-23)
- **Engineering category completed** (AI-assisted,
  Roshan-directed; chief lane 4): `BESSELI`/`BESSELJ`/
  `BESSELK`/`BESSELY` and `BITAND`/`BITOR`/`BITXOR`/
  `BITLSHIFT`/`BITRSHIFT` were entirely absent. New
  `crates/crabby-office/src/eng_funcs.rs` (pure Rust, no
  dependencies): J by Miller backward recurrence
  (Hankel asymptotics at very large x), I by log-space
  positive series, Y/K from logarithmic seed series or
  Hankel asymptotics plus forward recurrence; order
  truncation, negative order and K/Y non-positive x
  `#NUM!`, J/I parity sign, overflow `#NUM!`. Bitwise
  operands truncated to `0..=2^48-1`, negative shift
  reverses, left shift past the ceiling `#NUM!`.
  Elementwise broadcast; BESSEL* bare .xlsx/.ods,
  BIT* `_xlfn.`/`COM.MICROSOFT.` spellings stripped
  back on import. Honest limits: Excel/LibreOffice
  recalculation of edge semantics unverified (testing
  backlog); no GUI function-picker entry.

### Browser: chrome.tabs + chrome.windows + chrome.tabGroups backing model (2026-12-23)
- **Full tabs/windows extension API family** (AI-assisted,
  Roshan-directed; chief lane 2), previously catalogued
  refusals with no backing model. New
  `crates/crabby-browser/src/extension_tabs.rs`:
  window/tab/group inventory with pinned/active/
  highlighted invariants, incognito separation (no
  cross-incognito moves, incognito hidden from extensions
  without incognito access and never persisted),
  create/update/move/duplicate/reload/discard/highlight/
  group/ungroup/query, zoom + zoom settings, per-tab
  back/forward stacks, windows get/getCurrent/
  getLastFocused/getAll/create/update/remove with focus
  and bounds tracking, every tabs/windows/tabGroups event
  planned per listener (sensitive Tab fields shaped only
  with the `tabs` permission or granted host access),
  shell seeding/feed methods, print/save-as-PDF/
  reader-mode shell plans, and bounded persistence
  re-validated whole on load. Dispatch wiring in
  `extension_api.rs` with strict argument validation.
  Honest limits: dispatch/model layer only -- shell
  adoption of real windows/tabs, `captureVisibleTab`
  pixels, `detectLanguage`, MV2 script/CSS injection, and
  executing extension code remain owed; real-Windows
  Browser proof still owed.

### Mail: IMAP4rev2 session, atomic REPLACE draft save, message limits (2026-12-23)
- **RFC 9051 IMAP4rev2 + RFC 8508 REPLACE + RFC 9738
  MESSAGELIMIT/SAVELIMIT** (AI-assisted, Roshan-directed;
  chief lane 3), previously zero code — a rev2 server
  omitting folded-in tokens (UIDPLUS/MOVE/UNSELECT/…)
  was treated as not offering them, and edited drafts
  replaced their server copy via APPEND + STORE +
  EXPUNGE with a duplicate window. New
  `crates/crabby-mail/src/imap_rev2.rs` (implied-capability
  interpretation, session profile, limit parsing/batch
  planning, UIDAFTER/UIDBEFORE criteria, REPLACE
  validation/result parsing incl. untagged APPENDUID);
  `ImapClient` counts folded-in extensions as offered,
  attempts `ENABLE IMAP4rev2` best-effort post-auth
  (refusal keeps the honest rev1 session, reported in
  the profile), asks STATUS DELETED instead of the
  removed RECENT item on rev2 sessions, and gains
  capability-gated `replace_message`/`replace_draft`;
  draft upload uses atomic `UID REPLACE` when advertised
  (APPEND fallback, refusal named); MULTIAPPEND is
  pre-flighted against SAVELIMIT; cycle summary and the
  diagnostics dialog show the session profile; agent
  verb `mail.plan_imap_session` (stateless, sensitive).
  Honest limits: mock-server tests only, no real-server
  proof yet; real-Windows Mail launch retest still owed.

### Files: natural file-name sorting verification (#918)
- Added a deterministic 88-name corpus for path completion that checks
  exact order, comparator laws, and repeatability with digit runs up to
  4,097 digits. Added coverage for the Files listing's raw-name tie-break.

### Browser: omnibox URL and search classification
- Add a 97-case offline address-bar corpus for web and file URLs,
  internal pages, data pages, searches, and invalid input (#911).
  Recognize standalone IPv6 literals and punycode suffixes, keep
  embedded URL markers in their surrounding query or phrase, and
  handle malformed authorities, ports, and incomplete schemes
  consistently.

### Calculator: verify unit conversions (2026-12-23)
- Added definition and round-trip checks for all 37 conversion categories
  (#920). Corrected the pressure factors for psi and conventional inHg and
  rounded four other factors to the nearest binary64 value. Absolute
  temperature conversions now validate the input scale's absolute zero
  directly, and small Kelvin and Rankine values retain their precision.
  Conversions between fuel-economy units now avoid an intermediate
  reciprocal that could overflow.

### Docs: offline Markdown link and anchor checker (2026-12-23)
- Add a standard-library Python checker for broken local documentation links
  and heading anchors (including duplicate slugs), plus deterministic
  regression tests. No network calls or new dependencies. LLM-only
  contribution via @mitaliudani; ChatGPT/Codex (AI:R/W/X).
- Do not treat Markdown footnote definitions as link reference definitions;
  continue checking inline links inside footnote text. Regression covers
  plain text, valid and broken inline links, and ordinary references.
  Follow-up to #950 via @mitaliudani; ChatGPT/Codex (AI:R/W/X).

### Mail: IMAP NOTIFY push notifications (2026-12-22)
- **RFC 5465 NOTIFY protocol surface** (AI-assisted,
  Roshan-directed; chief lane 3), previously zero code —
  push was IDLE on the selected folder plus polling
  every other folder. New `crates/crabby-mail/src/
  imap_notify.rs`: event-group subscription model
  (selected/selected-delayed/personal/subscribed/
  subtree/mailboxes; all eight RFC events plus vendor
  events preserved by name; validated MessageNew/
  FlagChange fetch attributes with UID required;
  STATUS initial-status request; duplicate/conflict
  refusals by name, explicit `normalized()` dedupe),
  `notify_set`/`notify_none` capability-gated on
  `NOTIFY` (unadvertised refused locally, nothing
  sent), and bounded typed parsing of the untagged
  notifications (NOTIFICATIONOVERFLOW, EXISTS/EXPUNGE,
  VANISHED, FETCH UID/FLAGS/MODSEQ, LIST, STATUS,
  METADATA; unknown lines preserved verbatim, hostile
  lines refused by name). Honest limits: protocol
  layer only — sync/GUI still IDLE+poll, no
  NOTIFY-driven resync or GUI surface yet, no
  real-server proof; mock-stream tests only.

### Notifications: per-app sound settings + recorded sound decision (2026-12-22)
- **Apps can be silenced individually, and every post records
  whether it was allowed to make sound** (AI-assisted,
  Roshan-directed; chief lane 5), closing the documented
  "no per-app sound settings" gap. `AppPermission::sound`
  (default on; Apps-tab Sound toggle with localized chrome,
  `--sound-off`/`--sound-on <app-id>`, agent
  `set_app_permission` field `sound`) gates a pure
  `SoundDecision` at post time: only banners may sound,
  sound-off beats critical urgency, focus/quiet/banners-off
  silencing stays silent, and freedesktop `suppress-sound` /
  `sound-name` hints are consumed (wrong-typed/duplicated
  refused, name bounded/sanitised). The decision is stored
  on the item, shown in the details dialog, and persists as
  `soundoff`/`itemsound` store lines older binaries skip
  (pre-sound stores load as "no sound decision recorded");
  merge conflicts resolve to sound off. Honest limit: there
  is still no sound engine, nothing is played, and the D-Bus
  `sound` capability is not advertised.

### Browser: extension context-menu + command model (2026-12-22)
- **`chrome.contextMenus` / `chrome.commands` now have a
  backing model** (AI-assisted, Roshan-directed; chief
  lane 2), closing the documented context-menu/command
  surface gap in `crates/crabby-browser`
  (`src/extension_menus.rs`, dispatch wiring in
  `src/extension_api.rs`, manifest command definitions
  retained in full in `src/extensions.rs`). Per-extension
  menu registry (create/update/remove/removeAll,
  normal/checkbox/radio/separator, parent trees with
  cycle/depth refusal, contexts incl.
  action/page_action/browser_action/tab, document/target
  URL match patterns, visible/enabled/checked, `%s`
  selection substitution, radio-group exclusivity and
  checkbox toggling, MV2 `onclick` vs MV3 `onClicked`),
  deterministic render plan with Chrome's
  extension-submenu grouping and separator collapsing,
  click dispatch with full `OnClickData`, shortcut
  parsing/normalization/validation (per-platform modifier
  rules, reserved browser shortcuts, media keys, reserved
  `_execute_*` names), Chrome's four-suggested-shortcuts
  cap, cross-extension conflict detection, user remap
  assignment, `commands.getAll` shaping, onCommand
  dispatch planning (global vs focused), and bounded
  persistence re-validated whole on load. Honest limits:
  model only -- no native menu drawn, no key listener
  installed, no extension code executes; real-Windows
  Browser/TLS proof remains owed.

### Search: Settings catalog parity — all 59 core pages (2026-12-22)
- **Crabby Search now finds every Shell Settings page**
  (AI-assisted, Roshan-directed; chief lane 5). The settings
  provider listed only 21 legacy category slugs while Shell
  Settings has 59 core pages, so pages like Group Policy,
  Storage Spaces, Task Scheduler, Family Safety, Character
  Map and Recovery were unfindable from Search even though
  the shell deep-link resolver already accepted their ids.
  New `settings_catalog` mirrors all 59 pages (id, title,
  bundle, honest backend-status label, Shell keywords, legacy
  alias keywords merged so `appearance`/`wallpaper`/`about
  this device` still land); Enter opens the exact page via
  `crabby-settings://<core-id>`, the host-plan allowlist
  covers core ids plus the legacy slugs, and unknown/hostile
  page ids are refused. Shell's keyword string stays one
  keyword field so an exact keyword hit cannot outrank the
  app whose title was typed. Honest limits: the catalog is a
  hand mirror of `settings_core::CORE_PAGES` until a shared
  crate owns it (count/bundle/backend census test-pinned);
  stored/sibling/locked pages are labelled as such, never
  upgraded.

### Files: checksum create excludes sibling manifests (2026-12-22)
- **Creating a checksum manifest no longer hashes sibling
  manifests** (AI-assisted, Roshan-directed; chief lane 1):
  root-level conventional whole-folder manifests of other
  algorithms (and alternate spellings of the one being
  created -- `SHA512SUMS`, `md5sums.txt`, `B2SUMS.txt`,
  `checksums.sfv`, `sha256sums.txt`, ...) are left out and
  named in the create report, instead of making the pair
  circular (regenerating either manifest invalidated the
  other's entry for it). Nested folders' manifests, per-file
  sidecars (`release.iso.sha256`), bare `*.sfv` files, and
  lookalikes (`SHA256SUMS.bak`) are still hashed as content.
  Explorer counts them in the existing skipped status; agent
  `files.checksum_create` reports them under
  `skipped_by_tag` as `checksum-manifest`. VM tests only.

### Browser: extension cookies backing model (2026-12-22)
- **`chrome.cookies` now dispatches into a real backing
  model** (AI-assisted, Roshan-directed; chief lane 2),
  closing the documented "namespaces without a backing
  model (cookies, ...)" gap for cookies in
  `crates/crabby-browser` (`src/extension_cookies.rs` over
  the real `netstate::CookieJar`, dispatch in
  `src/extension_api.rs`). Normal + incognito stores the
  shell adopts, host-access gating per granted match
  pattern (a cookie is visible only when a grant covers its
  own domain/path; unfiltered `getAll` scopes to granted
  domains), `get` longest-path/earliest-created, `getAll`
  url/name/domain/path/secure/session/store filters, CHIPS
  `partitionKey` (`{}` = unpartitioned only), `sameSite`
  unspecified/no_restriction/lax/strict, host-only vs
  leading-dot domain cookies, session/expiration shaping,
  `onChanged` change planning with explicit/overwrite/
  expired_overwrite/expired/evicted causes gated per
  listener extension, a tab-to-store registry behind
  `getAllCookieStores`, and bounded persistence re-validated
  on load with incognito and session cookies never written.
  Honest limits: decision/model layer -- the API host owns
  the store and exposes its jars for the shell to adopt;
  live fetch/`document.cookie` sync, web `Set-Cookie`
  onChanged firing, executing extension code, and
  real-Windows Browser/TLS proof remain owed and are not
  claimed.

### Mail: Sieve extensions family (2026-12-22)
- **Sieve `index`/relational/variables/subaddress/duplicate/
  editheader/ihave/mailbox/special-use/mime/foreverypart/
  spamtest/virustest/include implemented**
  (AI-assisted, Roshan-directed; chief lane 3), closing the
  documented "recognised but not implemented" gap: new
  `crates/crabby-mail/src/sieve_ext.rs` pure semantics wired
  into the Sieve parser/validator/local preview evaluator.
  Relational `:count`/`:value` incl. `i;ascii-numeric`, index
  selection, subaddress parts, variables with modifiers and
  match captures, duplicate ledger, editheader planning
  (protected headers/CRLF injection refused), ihave,
  mailboxexists/special-use/fileinto-`:create` planning,
  spam/virus percent scores, mime/foreverypart walking with
  break, include cycle/depth refusal. Bounded hostile-input
  handling throughout; server-only facts caller-supplied,
  never guessed. Honest limits: local preview only, no real
  ManageSieve server proof, server storage/execution and GUI
  surface unchanged.

### Backup: partial-snapshot + catalog-consistency surfaces (2026-12-22)
- **Interrupted backups are now visible and discardable from
  real surfaces** (AI-assisted, Roshan-directed; chief lane
  4), closing the Leap-48 wiring gap: CLI `--partials
  <job-dir>` (checkpoint/resumable state named),
  `--catalog-check <job-dir>` (chain issues/warnings,
  partials, unparseable dirs, non-directory entries all
  named), and `--discard-partials <job-dir> [--min-age-secs
  <n>]` (lock-held, symlinks/malformed names refuse by name,
  chunks stay in the store), plus agent facade
  `partial_snapshots` / `catalog_check` reads and
  prune-gated `discard_partials`. Job directories are
  validated (real dir, real `snapshots/`, plain id) before
  anything is read or removed; report rows are bounded and
  sanitized with exact totals; exit codes name partials /
  unsound catalog / refused discards. Honest limits: GUI
  dialog and bus registration still owed; no real
  Windows/macOS proof.

### Task Manager: Windows registry Run/RunOnce + StartupApproved (2026-12-22)
- **The Startup tab now reads the Windows registry Run and
  RunOnce keys** (AI-assisted, Roshan-directed; chief lane 5),
  closing the documented gap where Run-key apps were invisible
  and an app Windows suppressed could show enabled: HKCU, HKLM
  and the 32-bit HKLM WOW6432Node view, merged with the Startup
  folders in one deterministic list, with the `StartupApproved`
  state Task Manager writes (`Run`/`Run32`/`StartupFolder`)
  applied to registry and folder entries alike (disable date
  shown when the value carries one; an unrecognised marker is
  labelled unknown, never upgraded). Pure bounded decoding
  (`REG_SZ`/`REG_EXPAND_SZ` UTF-16LE; other types counted and
  skipped, never guessed) over raw values from a capped
  `advapi32` FFI reader (RAII key close, missing key = empty,
  errors in the scan note). Only HKCU Run toggles, by writing
  `StartupApproved\\Run` exactly as Task Manager does with the
  Run value untouched; HKLM and RunOnce entries are read-only
  with the reason on the row. Agent `list_startup_apps` rows
  carry the new "Windows registry Run" kind. Honest limits:
  never run on real Windows — compile-checked for
  `x86_64-pc-windows-gnu` with pure-model tests on Linux;
  legacy `RunServices` keys and macOS Login Items still not
  shown.

### Files: per-volume routing for app delete paths (2026-12-22)
- **Deletes now land in the file's own volume trash**
  (AI-assisted, Roshan-directed; chief lane 1), closing the
  documented Files/Trash gap: op-queue trash previously went
  to a flat `~/.crabby-trash` fallback invisible to the Trash
  browser, and cleanup/duplicate execution always used the
  home trash. A bounded caching `TrashRouter` routes
  Explorer delete (op-queue, progress/cancel preserved),
  cleanup execution (outcomes name where each item landed),
  duplicate execution (confirmation/re-hash/keeper guards
  unchanged), and journal undo-of-copy removals to the
  per-volume freedesktop trash (`.Trash/<uid>` /
  `.Trash-<uid>`, home fallback when the volume cannot be
  established safely). `CRABBY_TRASH_DIR` still pins a flat
  folder; the agent sandbox trash stays isolated. Undo/redo
  keep `.trashinfo` consistent (no orphans, re-trashed items
  list again). Honest limits: VM tests only, no
  real-removable-volume proof; pre-existing `~/.crabby-trash`
  items are not migrated.

### Files: name audit flags non-UTF-8 names (2026-12-22)
- **The filename portability audit now flags names that are
  not valid UTF-8** (AI-assisted, Roshan-directed; chief lane
  1), closing the documented "non-UTF-8 names are still lossy
  in the tree walk" gap: lossy conversion flagged nothing
  (U+FFFD is portable) and merged distinct byte names into
  one sibling identity. Core `namecheck::audit_tree` keeps
  entry names raw, reports a typed `non-utf8-name` issue per
  entry (invalid-sequence count; valid-part problems named
  alongside), and suggests a collision-checked rename with
  each invalid run replaced by `_` (valid UTF-8 preserved;
  both Windows and normalization equivalence checked against
  siblings and earlier suggestions). The Explorer name-audit
  dialog labels the new tag (7 locales; normalization
  collisions get their own label too) and its fix-row
  re-validation now exempts only the exact source name, not
  a lossy-equal sibling; agent `files.name_audit` counts the
  new tag with no catalog change. Honest limits: VM tests
  only, Windows unpaired-surrogate names use a documented
  lossy fallback, folder-compare still skips non-UTF-8 names
  as partial scans.

### Browser: extension API dispatch core (2026-12-22)
- **The `chrome.*`/`browser.*` API surface now has a
  dispatch core** (AI-assisted, Roshan-directed; chief
  lane 2), closing the documented API-surface gap in
  `crates/crabby-browser` (`src/extension_api.rs`). A
  120+-entry catalog of known methods/events is gated
  deterministically by caller extension (installed +
  enabled), manifest version, caller context (background /
  extension page / popup / options / content script /
  devtools / external web page; content scripts restricted
  to the Chrome subset, external pages only to
  `externally_connectable` targets), and granted
  permission, with MV3 promise vs MV2 callback/`lastError`
  completion shaping. Real dispatch into the existing
  models: `storage.*` into per-extension storage with
  `storage.onChanged` deliveries and session access levels,
  `declarativeNetRequest.*` dynamic/session/static-ruleset/
  matched-rules into the registry, `permissions.*`
  contains/getAll/request (user-consent plan the shell
  resolves, onAdded/onRemoved)/remove, `runtime` identity/
  manifest/`getURL`/platform info and sendMessage/connect
  port routing with sender validation and response
  completion, `alarms.*` scheduling with due-firing and
  period coalescing, `action.*`/`browserAction.*`/
  `pageAction.*` per-tab badge/title/popup/enable state
  with click planning (popup suppresses `onClicked`, tab
  URL only with `tabs`/host access), `i18n` predefined
  messages, and `tabs.sendMessage`/`connect`/`getCurrent`.
  Namespaces without a backing model (cookies, history,
  bookmarks, downloads, notifications, scripting, tabs/
  windows inventory, and the rest of the catalog) refuse
  by name after gating instead of faking success. Alarms
  and global action state persist in a bounded
  length-prefixed format re-validated whole on load;
  listeners, ports, pending messages/requests, and per-tab
  action state are session-only, with forget/tab-close/
  restart cleanup.
- Honest limits: dispatch/planning model only -- no
  extension script executes, no JS facade is injected into
  any context, and reload/options/permission-prompt/update
  plans are returned for the shell; owed namespaces still
  need backing models, `i18n.getMessage` needs the locale
  catalog loaded, and real-Windows Browser proof (incl.
  TLS ROOT-store retest) remains owed by Roshan.

### Browser: extension action/popup/options/side-panel UI model (2026-12-22)
- **Extensions now have a toolbar-UI state model**
  (AI-assisted, Roshan-directed; chief lane 2), closing the
  documented "options/popup/action UI" gap in
  `crates/crabby-browser` (new `src/extension_action.rs`).
  Per-extension global vs per-tab overrides for
  title/popup/icon/enabled/badge text and badge colors over
  the manifest defaults (an explicitly cleared popup is a
  real state distinct from never-set, so `onClicked` vs
  popup resolves correctly), page-action per-tab
  visibility, per-tab reset on navigation, click dispatch
  in Chrome's order (hidden/disabled,
  `openPanelOnActionClick`, popup, queued `onClicked`),
  one-popup sessions clamped to Chrome's 25x25..800x600
  bounds, options-page embedded vs open-in-tab decisions
  with focus-existing, `sidePanel`-gated default/per-tab
  panel options, panel behavior and per-window panel
  sessions, and toolbar pinning/order with bounded
  persistence re-validated on load (runtime badge/title
  state is not persisted, as in Chrome). The manifest model
  now retains `options_ui.open_in_tab` and
  `side_panel.default_path` (previously parsed and dropped)
  and the package layer cross-checks the panel page exists.
- Honest limits: model layer only -- no shell rendering of
  toolbar buttons/popups/options/side panels, no execution
  of those pages, no `setIcon` imageData, and no `chrome.*`
  dispatch yet; title/badge/per-tab caps and the default
  badge background are labeled subset choices, and manifest
  `default_icon` sizes remain lost in the manifest model.
  Real-Windows Browser/TLS proof remains owed by Roshan.

### Mail: Sieve date extension (2026-12-22)
- **RFC 5260 `date`/`currentdate` Sieve tests** (AI-assisted,
  Roshan-directed; chief lane 3), closing the recognised-but-
  not-implemented `date` capability in `crates/crabby-mail`
  (`src/sieve.rs`): all 13 date parts (incl. Modified Julian
  Day, restricted ISO 8601 with `Z` for zero offset, std11,
  weekday 0=Sunday), `:zone` offsets strictly validated and
  `:originalzone` in any tag order (both together refused),
  validator checks (require, header name, keys, zone range),
  and honest local preview — stored `Date` instant only
  (`exists`/`header "Date"` agree; unknown date absent),
  caller-supplied clock/original-zone/local-zone via
  `SieveContext`, missing facts named false rather than
  guessed, zoneless preview in UTC named in diagnostics.
  Sibling `index` extension refused by name. Honest limits:
  no real ManageSieve server proof, no local-timezone
  database, non-`Date` date headers unmodelled in preview,
  Mail real-Windows launch retest still owed.

### Mail: IMAP shared folders — NAMESPACE, ACL, METADATA (2026-12-22)
- **Shared-folder protocol surface landed** (AI-assisted,
  Roshan-directed; chief lane 3), closing the zero-code gap
  where shared/other-user folders could not be discovered,
  sharing rights could not be read or changed, and mailbox
  annotations were unreachable. New
  `crates/crabby-mail/src/imap_shared.rs`: RFC 2342
  NAMESPACE (personal/other-users/shared prefixes,
  delimiters, extension parameters preserved, longest-prefix
  classification), RFC 4314 ACL (`AclRights` with vendor/
  legacy letters preserved, identifier classification incl.
  negative rights, GETACL/SETACL add-remove-replace/
  DELETEACL/LISTRIGHTS/MYRIGHTS, effective-rights
  computation), and RFC 5464 METADATA (GETMETADATA with
  MAXSIZE/DEPTH, SETMETADATA with NIL delete, entry-name
  validation, literal values, LONGENTRIES/TOOMANY/
  NOPRIVATE response codes surfaced). Every command is
  capability-gated by name and refused locally when
  unadvertised. Honest limits: protocol layer only — no
  shared-folder GUI/sharing dialog yet, sync still lists
  through the existing LIST path, SETMETADATA values must
  be quoted-string-safe text, and real Cyrus/Dovecot proof
  is owed (see `docs/TESTING_BACKLOG.md`).

### Office: Sheets odd-coupon bonds + AMORDEGRC (2026-12-22)
- **ODDFPRICE/ODDFYIELD/ODDLPRICE/ODDLYIELD and AMORDEGRC
  are real evaluated functions** (AI-assisted,
  Roshan-directed; chief lane 4), closing the documented
  remainder of the securities family (previously absent,
  so odd-coupon bond and French degressive-depreciation
  workbooks imported them as dead names). One
  quasi-coupon cashflow model in
  `crates/crabby-office/src/bond_funcs.rs` covers odd
  short and long first coupons (quasi periods anchored
  on the first coupon date) and odd last coupons
  (anchored on last interest, Excel simple-interest
  final-period discount), yields by bisection/algebraic
  inversion, all five day-count bases, elementwise
  broadcast, bare .xlsx/.ods spelling. AMORDEGRC applies
  the life-band coefficient to a declining book with
  whole-unit rounding and 50%/100% final-period rates;
  basis 2 and short-life inputs refuse `#NUM!`. Honest
  limits: Excel/LibreOffice recalculation of quasi-period
  month-end corners and AMORDEGRC salvage interaction in
  the final periods unverified (testing backlog); no GUI
  function-picker entry.

### Office: Sheets securities/bond financial family (2026-12-22)
- **DAYS360/YEARFRAC, COUP*, ACCRINT, PRICE/YIELD/DURATION,
  DISC/TBILL* and AMORLINC are real evaluated functions**
  (AI-assisted, Roshan-directed; chief lane 4), closing the
  absent fixed-income surface (zero occurrences before, so
  bond workbooks imported them as dead names). New
  `crates/crabby-office/src/bond_funcs.rs`: day-count bases
  0-4 (US/European 30/360 month-end and February rules,
  actual/360, actual/365, ISDA actual/actual), coupon
  schedules anchored on maturity (frequency 1/2/4,
  month-end anchoring), quasi-coupon accrued interest,
  clean price with Excel's one-coupon-period formula, yield
  by bisection, Macaulay/modified duration, discount and
  T-bill formulas, prorated linear depreciation, elementwise
  broadcast/spill, bare .xlsx/.ods spelling round-trip.
  Honest limits: odd-coupon ODDF*/ODDL* and AMORDEGRC still
  absent; Excel/LibreOffice recalculation of edge semantics
  unverified (testing backlog); no GUI function-picker entry.

### Notes: reminders fire while closed (2026-12-22)
- **Headless reminder daemon** (AI-assisted, Roshan-directed;
  chief lane 5), closing the documented "reminders do not
  fire while the app is closed" gap: `crabby-notes
  --store PATH --reminders-daemon` (polls, single instance)
  or `--reminders-once` for cron/systemd timers delivers due
  occurrences on live notes into the shared Crabby
  Notifications store, honouring that center's per-app
  permission, focus/DND and digest rules (overdue stays
  Normal urgency). Exactly once per occurrence via a strict
  atomic `<store>.reminder-ledger` sidecar (corrupt never
  overwritten, unknown lines preserved; delivery failure
  retries next tick, suppression records; at-least-once
  across a crash between delivery and ledger save).
  Occurrences overdue past `--catch-up-days` (default 7) are
  recorded skipped-stale, per-tick cap is oldest-first,
  notifications are title-only by default
  (`--include-excerpt` / `--generic-title`), `--dry-run`
  reports only. The daemon never edits the notes store or
  marks reminders done. Honest limits: nothing
  installs/supervises the daemon yet, delivery is into the
  Crabby Notifications center (not an OS-native toast),
  reminder times remain UTC, no GUI daemon surface, VM tests
  only.

### Notifications: headless digest daemon (2026-12-22)
- **Digest summaries now deliver while the GUI is closed**
  (AI-assisted, Roshan-directed; chief lane 5), closing the
  documented no-background-daemon gap in
  `crates/crabby-notifications`: `--digest-daemon`
  (single-instance per store, bounded poll waking early for
  a due digest, capped error backoff, counts-only logging)
  and `--digest-once` (one tick for cron/systemd timers,
  `--digest-dry-run` writes nothing) run the GUI tick's
  expire/wake/non-forced-deliver order against the shared
  store under its lock, honouring focus deferral, per-app
  opt-outs, blocked/disabled states and max-age pruning;
  idle ticks never rewrite the store, a missing store
  creates nothing, a corrupt store is refused untouched.
  Honest limits: nothing installs/supervises the daemon,
  delivery is into the Crabby store not an OS toast, no
  real-session proof yet.

### Files: folder compare/sync non-UTF-8 names (2026-12-22)
- **Compare/sync now handles non-UTF-8 names byte-exactly**
  (AI-assisted, Roshan-directed; chief lane 1), closing the
  documented "skipped as partial scans, not compared" gap:
  one legacy-encoded name no longer makes the whole scan
  partial and refuses mirror deletes. Relative paths
  percent-escape each invalid byte as `%NN` (a literal `%`
  becomes `%25`, so distinct byte names and escape-lookalike
  names never merge); scanning, hashing, collision/rename
  detection, and sync copy/delete decode back to the exact
  OS name, with crafted escapes decoding to a separator,
  NUL, or `..` refused. The report and agent
  `files.compare_folders` count `non_utf8_entries` (no
  catalog change). Honest limits: VM tests only; non-Unix
  unpaired-surrogate names keep the partial-scan treatment;
  the Explorer dialog shows the escaped spelling without a
  dedicated badge yet.

### Browser: extension install/consent/management flow (2026-12-22)
- **Extension installs now have a consent flow model driving
  the registry** (AI-assisted, Roshan-directed; chief lane 2),
  closing the documented "install/consent UI driving the
  registry" gap at the model layer in `crates/crabby-browser`
  (new `src/extension_install.rs`). Proposals over an
  inspected package carry identity, source/vetting, a
  risk-ordered consent inventory, required vs optional
  permissions/host patterns, a capability inventory, package
  diagnostics, and named policy/channel blockers; unsigned/
  unpacked source, version/vetting downgrade, permission/
  host escalation on update (escalation diff against the
  installed copy), all-urls access, unknown/critical
  permissions, chrome URL overrides, devtools page, and
  externally-connectable exposure each require a separate
  named acknowledgement, firing on update only when newly
  gained so quiet updates stay silent-eligible. Consent is
  bound to a fingerprint of the exact package, single-use,
  and expiring; undeclared optional grants and unoffered
  acknowledgements refuse whole. Enterprise policy
  (blocklist/allowlist/force-installed/developer mode/
  unsigned-sideload switch, must-disable listing), gated
  enable/disable/uninstall plans with data-cleanup steps,
  and a bounded audit log with re-validated persistence
  (pending consent never persists) complete the surface.
  Honest limits: flow/decision model only -- no GUI prompt
  or management page is drawn, cleanup steps are named for
  the shell to execute, and no extension code runs.

### Mail: IMAP ESEARCH/ESORT/SEARCHRES/SORT/THREAD (2026-12-22)
- **Server-side search aggregates, sorting, threading, and
  saved results** (AI-assisted, Roshan-directed; chief lane 3):
  new `crates/crabby-mail/src/imap_esearch.rs` plus
  `ImapClient` methods beside `search()` — ESEARCH
  `RETURN (MIN MAX ALL COUNT)` (RFC 4731, ALL kept in wire
  order as ranges with capped expansion, cross-field
  inconsistencies reported as warnings), ESORT (RFC 5267)
  and plain SORT (RFC 5256, DISPLAYFROM/DISPLAYTO RFC 5957,
  REVERSE per key), THREAD REFERENCES/ORDEREDSUBJECT
  (RFC 5256, bounded nested-tree parsing with dummy roots),
  and SEARCHRES (RFC 5182) `SAVE` plus `UID FETCH/STORE/
  COPY/MOVE $`. Every command is capability-gated by name;
  unadvertised extensions are refused locally and nothing
  is sent. Honest limits: protocol layer only — sync/GUI
  still use plain `UID SEARCH` and local sort/thread, no
  PARTIAL (RFC 9394) / FUZZY (RFC 6203), no real-server
  proof yet.

### Backup: recovery-kit split shares (2026-12-22)
- **Threshold split-share generation is real** (AI-assisted,
  Roshan-directed; chief lane 4), closing the Leap-34
  "split-share generation is not implemented" gap: own
  pure-Rust Shamir sharing over GF(256) in
  `crates/crabby-backup/src/shamir.rs` (no new deps),
  printable `CRABSHARE1-<t>of<n>-<index>-...` shares with
  random split-id binding and checksum, combine from any
  threshold subset with duplicate/mixed/insufficient/typo
  refusals and extra-share polynomial verification, CLI
  `--recovery-shares-split/combine` and
  `--recovery-share-inspect` with the key only from
  `--recovery-key-env`/`--recovery-key-file` (never argv,
  never logged; shares/recovered key print exactly once).
  Recovery-kit escrow label updated. Honest limits: no GUI
  ceremony, no agent share verb by design, offline tests
  only, no real-holder proof.

### Backup: template instantiate + set apply materialization (2026-12-22)
- **Recorded templates/sets now create real jobs**
  (AI-assisted, Roshan-directed; chief lane 4), closing the
  Leap-37/38 plan-only gaps: `--template-instantiate-apply
  <template>=<job> --jobs <path>` and `--set-apply <name>
  --jobs <path> [--set-strategy refuse|skip|rename]`
  materialize disabled jobs into the jobs file
  (`crates/crabby-backup/src/job_materialize.rs`). Strict
  label parsing (jobs-file schedule grammar,
  `keep <keep-last>[/<keep-days>]` retention, absolute or
  `~/...` paths) refuses by name instead of guessing;
  duplicate name/id, malformed existing jobs files and
  unmaterializable labels write nothing; set apply is
  all-or-nothing with deterministic renames; the recorded
  exclusion count is reported as not carried. No backup
  runs and nothing is silently scheduled. Honest limits:
  GUI/agent-bus surfaces remain open, offline VM tests
  only, no real Windows/macOS proof.

### Notes: graphical reminder date picker (2026-12-22)
- **The Remind panel now has a calendar** (AI-assisted,
  Roshan-directed; chief lane 5), closing the documented
  "No graphical date picker" gap: Monday-first month grid
  with adjacent-month spill, today ring, selected day,
  prev/next month and year (clamped to the store's
  Jan 1970 ..= Jan 2100 reminder range, out-of-range days
  unselectable), Today jump, and hour/minute steppers.
  Picking writes the same `YYYY-MM-DD HH:MM` UTC value the
  typed custom-time field and Set button already consume
  (one source of truth; typed entry unchanged), opening the
  panel seeds the picker from the note's existing reminder
  or tomorrow 09:00 UTC, and every control carries an
  accessible label. Pure model in
  `crates/crabby-notes/src/date_picker.rs`. Honest limits:
  UTC only (no timezone database, like all reminders),
  English month/weekday chrome like the existing custom-time
  row, no daemon claim (reminders still do not fire while
  Notes is closed), VM/headless proof only.

### Browser: Reporting API client model (2026-12-22)
- **CSP/COOP/COEP/NEL reporting now has a client core**
  (AI-assisted, Roshan-directed; chief lane 2), closing the
  documented "no reporting client" gap at the model layer
  in `crates/crabby-browser` (new `src/reporting.rs`).
  Endpoint groups parse from `Reporting-Endpoints` and
  legacy `Report-To` (https-only endpoints with a loopback
  exception, credentials/fragments refused, `max_age`
  expiry, `include_subdomains` scoping, priority/weighted
  choice); NEL policies carry deterministic
  success/failure sampling; typed report bodies
  (csp-violation, coop, coep, deprecation, intervention,
  crash, network-error) are redacted at construction
  (cross-origin blocked URIs reduce to their origin,
  credentials/fragments never enter a report); a bounded
  per-origin queue coalesces duplicates, delivery planning
  batches `application/reports+json` (plus the legacy
  `application/csp-report` shape for `report-uri`), and
  outcomes handle 410 endpoint removal and backoff retry.
  Bounded persistence re-validates whole on load. Honest
  limits: the model decides and plans -- nothing is
  transmitted yet, and enqueueing at engine violation
  sites plus fetch-layer delivery remain owed.

### Mail: IMAP BINARY/CATENATE/MULTIAPPEND/APPENDLIMIT/UNSELECT/SAVEDATE/PREVIEW/OBJECTID/STATUS=SIZE (2026-12-22)
- **The IMAP message-access/append extension family landed**
  (AI-assisted, Roshan-directed; chief lane 3) as
  `crates/crabby-mail/src/imap_access.rs` plus `ImapClient`
  methods in `src/protocol.rs`: BINARY (RFC 3516) decoded
  part fetch with BINARY.SIZE verification and `BINARY`
  literal8 APPEND, CATENATE (RFC 4469) server-side assembly
  from TEXT literals + validated `imap://` URL parts,
  MULTIAPPEND (RFC 3502) several messages per APPEND with
  APPENDUID-set parsing, APPENDLIMIT (RFC 7889) capability
  parsing with local pre-flight refusal, UNSELECT (RFC 3691),
  SAVEDATE (RFC 8514) / PREVIEW (RFC 8970, incl. FUZZY) /
  OBJECTID (RFC 8474 EMAILID/THREADID) FETCH metadata, and
  STATUS SIZE (RFC 8438) + MAILBOXID. Every command is
  capability-gated by name: unadvertised extensions are
  refused locally, nothing sent. Honest limits: protocol
  layer only (sync/GUI still use `BODY.PEEK` re-fetch and
  single APPEND), no URLAUTH minting, no real-server proof
  yet.

### Backup: retention pinning enforced (2026-12-22)
- **Pinned snapshots are never pruned** (AI-assisted,
  Roshan-directed; chief lane 4 NEXT-2), closing the
  Leap-42 backend-pinning gap: restore-point pins were a
  recorded book only and `apply_retention` never consulted
  it, so a pinned snapshot could still be pruned. Now a
  pinned point naming a real snapshot id wins over every
  retention candidate rule (kept candidates named in
  history), an unreadable/malformed/symlinked
  restore-tags book refuses retention fail-closed instead
  of pruning blind, and `--restore-tags <job-dir>
  --tags-pin <snapshot-id>` / `--tags-unpin <snapshot-id>`
  (plus agent `restore_tags_record` `pin:`/`unpin:`)
  pin/unpin a real catalog snapshot with day/size derived
  from its manifest; typo/non-snapshot ids refuse.
  Honest limits: expiry of unpinned points stays with the
  retention policy (no new deletion path), recorded
  points naming no real snapshot pin nothing, no GUI
  pin/unpin surface, offline VM tests only.

### Task Manager: macOS LaunchDaemons in Startup tab (2026-12-22)
- **LaunchDaemons are now listed beside LaunchAgents**
  (AI-assisted, Roshan-directed; chief lane 5), closing the
  documented "LaunchDaemons not shown" gap in
  `crates/crabby-task-manager`: `/Library/LaunchDaemons` and
  `/System/Library/LaunchDaemons` scan with the same bounded
  XML/binary plist parsing (malformed/oversized counted as
  skipped), kind labelled per row and in agent
  `list_startup_apps`, boot-time trigger wording with run-as
  identity (`UserName`, or root when absent), duplicate
  agent/daemon labels both listed, toggle always refused
  with the administrator/boot-time reason (files never
  edited). Login Items still honestly not shown; real-Mac
  proof owed in `docs/TESTING_BACKLOG.md`.

### Files: German translation review
- Improve German wording, grammar, and terminology across the file manager
  and its dialogs (#856).

### Files: PDF Album/Track/Composer via XMP Dynamic Media (2026-12-22)
- **PDF Properties now reads/edits/strips Album, Track, and
  Composer** (AI-assisted, Roshan-directed; chief lane 1),
  closing the last refused Details fields for PDF: the trio has
  no info-dictionary equivalent, so it lives in the XMP packet
  as `xmpDM:album` / `xmpDM:trackNumber` / `xmpDM:composer`
  (element and attribute forms, prefix-to-URI checked, composer
  Bag/Seq joined, track number normalized and hostile shapes
  read as absent), with `xmpDM:artist` / `xmpDM:genre` /
  `xmpDM:releaseDate` as read fallbacks behind the info
  dictionary and `dc:`/`pdf:`/`xmp:` (info wins where both
  exist) and kept in sync on edit so no stale copy resurrects.
  Edits create the packet when absent, preserve unknown RDF
  (including unknown `xmpDM:` properties), honor removals, and
  refuse on an unreadable metadata stream or a Track total
  (`xmpDM:trackNumber` is a single integer); all-tags/EXIF
  strip names the Dynamic Media fields it drops, comments-only
  strip leaves them. Properties dialog and agent
  `files.properties` gain it through the existing dispatch, no
  catalog change. Honest limits: VM fixture tests only;
  encrypted/signed PDFs still refused; earlier revisions
  retain stripped values.

### Files: PDF XMP metadata sync (2026-12-22)
- **PDF Properties now reads and syncs the XMP packet**
  (AI-assisted, Roshan-directed; chief lane 1), closing the
  documented "XMP packet contents not edited" gap: XMP-only
  Title/Author/Subject/Keywords/CreateDate are visible in
  Properties and agent `files.properties` (info dictionary wins
  where both exist), edits rewrite the managed XMP properties in
  the same incremental update so XMP-preferring readers stop
  showing pre-edit values (unknown RDF properties preserved,
  packet created when absent, stale packet repaired, unreadable
  metadata stream refuses the edit), and comments-only strip
  removes `dc:description` so the subject cannot resurrect.
  Honest limits: VM tests only; encrypted/signed PDFs still
  refused; earlier revisions retain stripped values.

### Files: folder compare/sync normalization collisions (2026-12-22)
- **Compare/sync now flags NFC-vs-NFD name collisions**
  (AI-assisted, Roshan-directed; chief lane 1), closing the
  documented gap left by the name-audit normalization bundle:
  folder-compare's equivalence key was Windows-only, so a
  normalization twin across the trees planned copy-then-delete
  in mirror mode, which destroys the surviving file on
  APFS/HFS+. Core `folder_compare` checks Windows case
  equivalence and canonical/normalization equivalence
  separately (they are not transitive together, so the keys are
  never merged): typed `name_collisions` groups with
  `normalization_collisions` alongside the existing
  `case_collisions` view, sync planning conflicts colliding
  paths in all five modes with rule-naming reasons, rename
  candidates flag `normalization_only`, and the Explorer
  compare dialog (7-locale status suffix) plus agent
  `files.compare_folders` count surface it. Honest limits: VM
  tests only, no real APFS/NTFS proof; neither key is the real
  NTFS upcase / APFS fold table.

### Browser: multi-variant Vary cache + Age synthesis (2026-12-22)
- **The HTTP cache now stores several variants per URI**
  (AI-assisted, Roshan-directed; chief lane 2), closing the
  documented multi-variant `Vary` / `Age`-synthesis gap in
  `crates/crabby-browser` (`src/netstate.rs`, engine wiring
  in `src/engine.rs`). Stored responses are selected by the
  selecting request-header values they were stored for
  (RFC 9111 4.1; the engine passes the effective headers as
  sent -- Accept by kind, Accept-Language, Origin/Referer,
  custom fields -- while Cookie/Authorization never enter
  the cache layer), most recent suitable variant wins, and
  freshness, revalidation (304 re-keys on a changed `Vary`),
  HEAD updates, `no-store` removal, authorized-reuse
  exceptions and LRU eviction all act per variant;
  unsafe-method invalidation drops every variant. Labeled
  caps: 8 variants/URI, 16 selecting fields, 1 KiB
  selecting values. `Vary: *`, credential-field `Vary`
  (`Cookie`/`Authorization`/`Proxy-Authorization`),
  non-token fields and oversized selecting values are never
  stored and purge the URI's existing variants fail-closed,
  so credentials are never persisted as a cache key. Disk
  format v3 tail records the secondary key (v1/v2 entries
  still load, non-varying entries keep their legacy file
  name; a recorded key mismatching the stored `Vary`
  header, a credential key, or trailing junk refuses the
  entry). Served entries carry a synthesized `Age`
  (corrected initial age + resident time, single line)
  instead of replaying the stored value as-is.
- Honest limits: selecting-value comparison is exact after
  OWS/list normalization (no case folding of opaque
  values), background async stale-while-revalidate is
  still synchronous, and real-Windows proof of the network
  path (incl. the TLS root-store fix) remains owed -- not
  claimed.

### Mail: POP3 account kind, setup GUI, seen-uidl persistence (2026-12-22)
- **POP3/SMTP is now a selectable account type** (AI-assisted,
  Roshan-directed; chief lane 3), completing the POP3 client
  bundle: `Account.pop3` in the store (server,
  delete-after-download opt-in defaulting to leave-on-server,
  persisted seen-UIDL set validated/sorted/capped at 100,000,
  kept across same-server edits and reset on host/username
  change), third protocol in the account-setup dialog
  (POP3 host/port/TLS/username + delete toggle, plaintext
  refused), autodiscovery POP3 servers selectable and
  applied when no usable IMAP is offered, and a sync cycle
  that downloads new-by-UIDL mail into the local Inbox
  (`pop3:<uidl>` label, local rules run, seen recorded only
  for imported mail so an aborted pass re-fetches) then
  drains SMTP (no server Sent/Drafts for POP3; sent mail
  stays local). Honest limits: mock-stream tests offline;
  real-server proof and setup-dialog screenshots owed.

### Office: GROUPBY / PIVOTBY / PERCENTOF evaluated functions (2026-12-22)
- **Sheets grouping formulas now evaluate and spill**
  (AI-assisted, Roshan-directed; chief lane 4). `GROUPBY`
  and `PIVOTBY` were entirely absent -- no evaluation, no
  spill registration, no `_xlfn.` XLSX or `COM.MICROSOFT.*`
  ODS spellings -- so Excel summaries imported as dead
  names. New `crates/crabby-office/src/groupby.rs` evaluates
  multi-level row/column fields with eta aggregators
  (`SUM`/`AVERAGE`/`COUNT`/`COUNTA`/`MAX`/`MIN`/`PRODUCT`/
  `MEDIAN`/`MODE.SNGL`/`STDEV.S`/`STDEV.P`/`VAR.S`/`VAR.P`/
  `PERCENTOF`, single or `HSTACK(...)` of several),
  `field_headers` 0/1/2/3 plus automatic detection,
  `total_depth` grand/subtotals (negative = totals first),
  scalar/vector `sort_order`, `filter_array`, GROUPBY
  `field_relationship`, PIVOTBY omitted `col_fields` and
  `relative_to` PERCENTOF bases; standalone `PERCENTOF`
  evaluates too. Totals aggregate underlying records (so
  AVERAGE totals are record-weighted), empty PIVOTBY
  intersections are blank, blank keys count as 0. Honest
  limits: `LAMBDA(...)`/`VSTACK(...)` aggregators refuse
  `#VALUE!` (no LAMBDA values in the engine yet), and
  Excel/LibreOffice recalculation of the spellings and
  multi-aggregation header layout is unverified (testing
  backlog); no GUI function-picker entry.

### Notifications: digest delivery, per-app opt-out, agent/CLI verbs (2026-12-22)
- **The silenced-notification digest now reaches the user**
  (AI-assisted, Roshan-directed; chief lane 5), closing the
  documented model-only gap: nothing called
  `take_due_digest` on a timer, there was no per-app
  opt-out, and no agent verb exposed it.
  `Center::deliver_due_digest` is the single delivery path:
  the GUI tick delivers a due summary as one `crabby-digest`
  notification (banner toast + inbox, titles only) once no
  focus mode is in effect — automatic delivery defers under
  focus/DND rather than banner-ing into it — the Inbox
  digest card shows queued/policy state with "Show digest
  now", and the summary obeys its own Apps row
  (banners-off delivers silently, blocked drains nothing)
  and never re-queues itself. Per-app opt-out
  (`AppPermission::digest`, fifth Apps toggle,
  `--digest-opt-out/--digest-opt-in`, agent
  `set_app_permission` field `digest`) never queues that
  app and drops its queued entries; it persists as
  `digestoptout` store lines (older binaries skip them,
  keeping the permission row) and merge conflicts resolve
  to opted-out. CLI `--digest status|flush|on|off` with
  `--digest-interval/--digest-threshold/--digest-max-age`
  retuning (range-validated, status read-only, flush/policy
  under the store lock); agent facade gains counts-only
  `digest_status`, confirmation-gated `set_digest_policy`
  (out-of-range refused) and `flush_digest` (counts-only
  report, titles never audited). Honest limits: no
  background daemon (delivery waits for a running GUI or an
  explicit flush), suite agent-bus wiring of the new facade
  verbs still owed, shell scheduled-digest planner not
  unified, VM/unit proof only.

### Files: per-volume Trash browser (2026-12-22)
- **Trash browser now lists every volume's trash, not just
  home** (AI-assisted, Roshan-directed; chief lane 1),
  closing the documented Files/Trash gap. Core
  `trash_service::MultiTrash` discovers the home trash plus
  per-volume `.Trash/<uid>` / `.Trash-<uid>` roots from the
  Linux mount table under the existing probe rules (planted
  symlink/file/other-user candidates never listed, duplicate
  mounts collapse, 64-root cap), merges listing/search/stats
  with each entry tagged by its owning root, and routes
  restore, restore-here, delete, empty, retention prune
  (age/size/count caps global across volumes, root bound
  into the reviewed-plan fingerprint), health check and
  orphan purge by root+name -- the same trash name on two
  volumes is two items and never crosses. One unreadable
  root is reported in the summary instead of hiding the
  others. Explorer rows name their volume mount; the checked
  set is root+name keyed (7 locales). Honest limits: app
  delete paths still target home/fallback trash, Windows/
  macOS keep the OS bin, no real removable-volume proof yet
  (VM seeded/hostile tests only).

### Browser: compiled declarativeNetRequest rule index (2026-12-22)
- **DNR evaluation no longer scans every rule**
  (AI-assisted, Roshan-directed; chief lane 2), closing the
  GAPS-owed compiled rule index. `CompiledRuleIndex`
  (`crates/crabby-browser/src/declarative_net.rs`) buckets
  each pool by positive `requestDomains` (host + dot-boundary
  suffix lookup), by a required literal substring of its
  `urlFilter`/`regexFilter` in an Aho-Corasick automaton
  (conservative regex literal extraction: alternation, group
  and class contents, and optional/repeat quantifiers never
  contribute a literal a match could lack), or always-checked
  when neither discriminates. The registry compiles an index
  per enabled static/dynamic/session pool and evaluates
  through it: candidates are a superset in original pool
  order and every candidate still passes the full condition
  check, so decisions, suppressed-rule reporting, and
  truncation match the linear scan exactly (seeded
  differential sweep + hostile cases; 30,000-rule pools
  narrow to a handful of candidates). A pool mutated behind
  its index is fingerprint-detected and re-indexed on next
  evaluation; index caps (automaton nodes, domain entries)
  fall back to always-checked whole, never partially
  bucketed. `rule_index_stats()` exposes the aggregate
  index shape for health/summary UI.
- Honest limits: still no extension runtime and registry
  decisions are not wired into the live fetch path; rules
  with no discriminating positive constraint remain
  always-checked by design; VM tests only, real-Windows
  Browser proof still owed (not claimed).

### Mail+Calendar: SHA-512-256 Digest authentication (2026-12-22)
- **RFC 7616 `SHA-512-256` and `SHA-512-256-sess` Digest**
  (AI-assisted, Roshan-directed; chief lane 3), closing the
  documented "no SHA-512-256" gap in both DAV responders:
  Mail CardDAV (`crates/crabby-mail/src/dav_digest.rs`) and
  Calendar CalDAV (`crates/crabby-calendar/src/dav_auth.rs`)
  now answer every algorithm RFC 7616 registers. When a
  server offers several Digest challenges the strongest
  wins (SHA-512-256 over SHA-256 over MD5, either offer
  order; `-sess` ties with its base), so ordering cannot
  downgrade the hash. `qop=auth`/`auth-int`, RFC 2069
  no-qop, `userhash`, `charset=UTF-8` `username*`, `stale`
  and nonce-count handling all run through the same code
  path under the new algorithm; unknown and near-miss
  algorithm names (`SHA-512`, `SHA512-256`) are still
  refused by name. Foundation gains streaming
  `Sha512_256` + one-shot `sha512_256` from the existing
  audited RustCrypto `sha2` (no new dependency; own IV,
  not truncated SHA-512). Honest limits: no `auth-conf`,
  no real-server Digest proof yet (RFC 7616 section 3.9
  shapes + independently computed vectors + mock-stream
  tests only).

### Office: Sheets LET/LAMBDA family (2026-12-22)
- **Sheets gains `LET`/`LAMBDA`/`MAP`/`REDUCE`/`SCAN`/
  `BYROW`/`BYCOL`/`MAKEARRAY`/`ISOMITTED` as real evaluated
  functions** (AI-assisted, Roshan-directed; chief lane 4,
  Leap-50), closing a whole absent surface: no evaluation,
  no spill registration, and no `_xlfn.` XLSX /
  `COM.MICROSOFT.*` ODS spellings, so modern Excel
  LET/LAMBDA formulas imported as dead names. LET binds
  sequentially (scalar/array/LAMBDA values, shadowing,
  error values bound so `IFERROR` can catch them, 126-pair
  cap); LAMBDA defines/invokes with closures (captured
  bindings substituted in), optional `[x]` parameters with
  `ISOMITTED`, currying and branch-selected lambdas, and
  recursive LET-bound lambdas under nested-depth (96) and
  total-call (2,000,000 per top-level cell) caps that
  refuse `#NUM!` instead of hanging on hostile
  self-application or exponential recursion. MAP (several
  same-shape arrays), BYROW/BYCOL (row/column slices),
  MAKEARRAY (1-based row/column), REDUCE (row-major fold,
  array/LAMBDA accumulator, omitted initial seeds from the
  first element) and SCAN (running accumulator, same shape)
  run over the existing spill engine, with element errors
  as error cells inside landed spills. An uncalled LAMBDA
  is `#CALC!`; wrong arity, shape mismatch and non-LAMBDA
  callables refuse `#VALUE!`. All nine names carry
  `_xlfn.` in `.xlsx` and `COM.MICROSOFT.*` in `.ods` and
  strip back to live functions on import. Honest limits:
  defined-name (Name Manager) LAMBDAs still cannot be
  stored (defined names are ranges here), bare eta
  function names are not callables, and Excel/LibreOffice
  recalculation of the spellings and edge semantics is
  unverified (testing backlog); no GUI function-picker
  entry, no real-hardware proof.

### Notes: window size + list scroll persistence (2026-12-22)
- **Notes reopens at the size and list position it closed
  with** (AI-assisted, Roshan-directed; chief lane 5), closing
  the documented "window size/position and list scroll are not
  persisted" gap. The `<store>.prefs` sidecar gains strict
  canonical `window=WxH` (720x480 to 8192x8192; hostile or
  out-of-bounds values are corruption, never silently clamped)
  and `list-scroll=N` (bounded by the store cap) keys, with the
  existing unknown-line preservation and corrupt-sidecar
  never-overwrite rules. The saved size seeds the real window
  config at startup; the saved scroll resolves against the
  live list so a shrunk list cannot strand the view and the
  selected note stays visible. Resize/scroll-only changes save
  after a 700ms debounce, flushed on close/Ctrl+S, so a drag
  does not rewrite the sidecar every tick; substantive changes
  still save immediately. Explicit `--window WxH` /
  `CRABBY_NOTES_WINDOW` wins over the sidecar like
  `--theme`/`--locale`, and headless `--render` honours the
  explicit/restored size. Honest limit: window *position* is
  still not persisted -- the platform `WindowConfig` has no
  position API (backlogged); demo mode still saves nothing.

### Browser: per-extension storage isolation (2026-12-22)
- **Extensions get isolated `chrome.storage` areas**
  (AI-assisted, Roshan-directed; chief lane 2). New
  `crates/crabby-browser/src/extension_storage.rs` sits
  above the manifest/package/registry models: local, sync,
  session and managed areas keyed by validated extension
  ID, so one extension can never read, overwrite, exhaust
  or enumerate another's data. Chrome quotas (local/session
  10 MiB, sync 100 KiB total / 8 KiB per item / 512 items)
  and sync write-rate limits (120/minute, 1800/hour),
  all-or-nothing `set` batches validated against the
  post-image, `get` with key list or defaults object,
  `getKeys`, `getBytesInUse`, and `onChanged`-shaped change
  records for keys whose value actually changed. The
  managed area is policy-owned (extension writes refuse;
  only the host installs policy), the session area is
  memory-only and trusted-contexts-only until
  `setAccessLevel` widens it per extension, every operation
  is gated on the granted `storage` permission
  (`unlimitedStorage` lifts the local quota to a labeled
  cap), uninstall deprovisioning wipes one extension's
  areas only, and bounded length-prefixed persistence
  re-validates IDs, quotas and duplicates whole on load
  (session data and the sync write-rate log excluded by
  design).
- Honest limits: model layer only -- no extension runtime
  or `chrome.*`/`browser.*` JS surface dispatches into it
  yet, sync data is stored locally (no account-sync
  transport), item size counts UTF-8 bytes where Chrome
  counts UTF-16 code units (conservative for non-ASCII),
  and the sync write-rate budget resets on restart.

### Backup: encrypted-export (.crabenc) CLI + agent inspect (2026-12-22)
- **The v2 envelope format is reachable by users**
  (AI-assisted, Roshan-directed; chief lane 4, Leap-49). It was
  library-only — neither v1 nor v2 seal/open had any CLI/agent
  caller. New `crates/crabby-backup/src/envelope_cli.rs` wires
  the whole surface: `--envelope-seal` / `-seal-snapshot` /
  `-open` (v2 by password or recovery key, v1 by password) /
  `-open-snapshot` (bundle trust flags, authenticated metadata
  cross-checked before import) / `-inspect` (v1+v2 header) /
  `-verify` / `-rotate-password` / `-recovery-add` /
  `-recovery-remove` / `-reseal` (keep or regenerate recovery
  key) / `-migrate` (v1 to v2, in place or new file; wrong
  password leaves v1 untouched). Credentials only from
  `--password-env`/`--password-file` (and `--new-password-*` /
  `--recovery-key-*`), never argv, never logged; generated
  recovery keys print exactly once with fingerprint; outputs
  refuse to overwrite. Agent facade gains credential-free
  `envelope_inspect`. Honest limits: GUI envelope dialog and
  bus registration owed, metadata readable without a
  credential (authenticated on open), PBKDF2 not memory-hard,
  no real Windows/macOS proof yet.

### Search: overlay query-understanding chips (2026-12-22)
- **The explain/query-recovery layers now render in the
  overlay** (AI-assisted, Roshan-directed; chief lane 5),
  closing the documented "overlay chips rendering is still
  owed" gap: category chips carry facet counts (unfiltered
  top-60, zero-count categories disabled-looking but
  clickable, capped counts `60+`), a query-understanding row
  shows scope/terms/phrases/exclusions/operators/conversion,
  broken or contradictory operators get diagnostic chips
  with a clickable fix, and an empty result list explains
  itself with widening-rewrite, typo-suggestion
  (non-clipboard/non-sensitive titles only, via new
  `Engine::suggestion_titles`) and clear-filter chips.
  Click or Alt+1..8 applies a chip; chips only rewrite the
  query or clear the filter, never execute. Pure bounded
  model in `crates/crabby-search/src/overlay_chips.rs`
  (scope stripped before diagnosis and re-attached to
  rewrites, sanitised/bounded labels); agent facade
  unchanged. Honest limits: facet counts are top-60 lower
  bounds when capped, chip cache refreshes on query/filter/
  count change, and real-host keyboard/mouse proof is owed
  (TESTING_BACKLOG).

### Browser: extension update-check model (2026-12-22)
- **Extensions with an `update_url` now have an update-check
  model** (AI-assisted, Roshan-directed; chief lane 2). New
  `crates/crabby-browser/src/extension_update.rs` sits beside
  the manifest/package/registry models: check planning
  (single and batched Chrome `x=id%3D...%26v%3D...%26uc`
  request URLs grouped by update URL, https-only with a
  local-http development exception, credential/fragment/
  backslash/whitespace/pre-existing-`x=` refusal), a strict
  bounded `gupdate` XML update-manifest parser (protocol
  2.0; DOCTYPE, CDATA, processing instructions, unknown
  entities, duplicate attributes/appids/updatechecks
  refused; depth/element/attribute/text caps; invalid
  appids skipped and counted), the offer decision engine
  (version comparison with equal/downgrade refusal,
  `codebase` re-validated under the same URL rules,
  `hash_sha256`/`size` validated with size capped by the
  package cap, `prodversionmin` deferral, and
  downloaded-package verification against the offer), and
  check scheduling (periodic interval with deterministic
  per-extension jitter, exponential failure backoff,
  manual-check throttling, declined-version suppression,
  bounded length-prefixed persistence re-validated whole on
  load).
- Honest limits: the model decides, it does not fetch,
  download, or install -- wiring the planned request through
  the engine fetch path and an accepted offer through
  package inspection + registry consent is still owed, as
  are a store/Omaha-protocol-3 client for extensions
  without an `update_url`, the
  `chrome.runtime.requestUpdateCheck` JS surface, and
  rollback/differential updates. Interval/backoff/throttle
  constants are labeled subset choices, not Chrome-exact.
  Real-Windows Browser proof (including the TLS ROOT-store
  retest) remains owed and is not claimed.

### Disk Management: GUI chrome localisation en/fr/de/es (2026-12-22)
- **The persisted `--locale` now drives the GUI** (AI-assisted,
  Roshan-directed; chief lane 5), closing the documented
  "i18n label model only (GUI wiring owed)" gap. The 5-key
  label model in `crates/crabby-diskmgr/src/table.rs` grows to
  a 109-key catalog (`LABEL_KEYS`/`LOCALES`/`normalize_locale`/
  `next_locale`/`label_filled`, completeness-tested: every key
  non-empty in every locale with matching `{slot}` sets, data
  values inserted verbatim and never re-expanded). Header
  title/subtitle/Refresh, cards, disk list, detail badges,
  partition/volume headers, footer actions, the confirmation
  dialog (title, explanation, risk/permission, typed-confirmation
  prompt, Cancel/disabled confirm) and status messages render
  in the chosen locale; a header EN/FR/DE/ES button cycles it
  live and persists it. Device names, filesystem labels and
  mount points are data and are never translated; typed
  confirmation still requires the exact target id in every
  locale and destructive actions stay disabled. CLI
  `--once`/`--json`, agent verbs and most library denial
  reasons stay English (documented in the crate README).

### Files: checksum create algorithm choice (2026-12-22)
- **Creating a checksum manifest now offers every algorithm,
  not just SHA-256** (AI-assisted, Roshan-directed; chief
  lane 1), closing the create-UI gap left by the
  multi-algorithm manifest bundles. Core
  `checksum::create_manifest` builds and writes any
  `ChecksumAlg` under its conventional name (`SHA256SUMS`
  default, `SHA512SUMS`, `SHA384SUMS`, `B2SUMS`, `B2SSUMS`,
  `SHA224SUMS`, `SHA1SUMS`, `MD5SUMS`, `checksums.sfv`),
  refusing overwrite, truncated, and empty builds with typed
  errors; `B2SSUMS`/`checksums.b2s` joined the
  strongest-first manifest probe list. Explorer's background
  menu and command palette list each algorithm (weak
  SHA-1/MD5/CRC-32 labelled weak in menu, palette, and the
  created status; status lines name the manifest written, 12
  locales), and agent `files.checksum_create` accepts an
  optional `algorithm` argument (unknown tags refused, weak
  labelled in plan/response, undo/redo keep the algorithm; no
  new catalog verb). Honest limits: VM tests only, no
  real-download/`b2sum`-producer corpus or live-UI proof yet,
  and sibling manifests are hashed like any other file.

### Mail: local Sieve vacation GUI + host trigger (2026-12-22)
- **Non-JMAP accounts get a real vacation reply** (AI-assisted,
  Roshan-directed; chief lane 3), closing the GUI surface
  Leap-7 left owed. The vacation dialog now edits the stored
  local `VacationConfig` on this device (subject/message,
  whole-UTC-day from/until window, RFC 5230 repeat window in
  days, `:addresses` list; en/es/fr/de chrome) instead of
  refusing non-JMAP accounts; JMAP accounts keep the server
  VacationResponse flow unchanged. New tested `VacationForm`
  model (`src/sieve.rs`) converts config <-> form strictly:
  impossible calendar dates, out-of-range days and unusable
  addresses are refused by name, never clamped; a disabled
  draft may save without a message, an enabled reply must be
  fireable. After a sync cycle lands new mail, the GUI host
  runs `MailStore::run_local_vacation_trigger` for that
  account: replies materialize as persistent Outbox queue
  entries plus Outbox messages (`Auto-Submitted:
  auto-replied`), never sent directly, with the suppression
  ledger making re-runs and restarts idempotent and queue
  failures named. Honest limits: no background daemon (the
  trigger runs when the app syncs), dialog screenshots
  Light/Dark/Glass and real-server vacation proof still owed.

### Store: live per-app storage measurement + safe clear-cache/logs executor (2026-12-22)
- **Leap-34 storage is now measured live and clearable**
  (AI-assisted, Roshan-directed; chief lane 4), closing
  the documented "sizes recorded, not measured; no
  executor" gap. Canonical roots under the store home
  (`install/<app-id>` for the app category,
  `app-storage/<app-id>/<category>` for cache/logs/
  data/documents/downloads) are walked with entry
  (100,000) and depth (32) bounds, symlinks never
  followed (counted skipped in measurement). The safe
  executor clears ONLY cache/logs contents (roots kept
  empty): every target is preflighted before anything
  is deleted, and symlinked/escaping roots, symlinks or
  special files inside, invalid app ids, and
  out-of-bounds trees refuse with nothing deleted; app
  data, documents, downloads and app binaries are never
  touched, and paths are re-checked immediately before
  removal. Surfaces: CLI `--storage-measure <app-id>`
  and `--storage-clear [--app-id <id>] [--confirm]`
  (dry-run live plan without `--confirm`; planning via
  `--storage-clear-plan` unchanged, deletes nothing),
  agent verbs `storage_measure`/`storage_clear_cache`
  and bus `store.storage_measure`/
  `store.storage_clear_cache` (confirmation-gated,
  audited, snapshot re-measured after clearing), GUI
  Detail > Storage Measure/Clear two-step (en/es/fr/de).
  Honest limits: only the canonical store-home roots
  are measured/cleared (apps writing elsewhere are not
  seen), and no real Windows/macOS proof yet.

### Files: folder customization GUI wiring (2026-12-22)
- **Explorer now shows and edits `desktop.ini` / `.directory`
  folder customization** (AI-assisted, Roshan-directed; chief
  lane 1), closing the GUI half of the folder-customization
  gap. Core `folder_custom` gains locale-aware
  `resolved_display_name` (exact localized name >
  language-subtag > plain; `@module,-id` resource strings
  reported, never faked as a label) and a bounded
  `scan_listing_customizations` (at most 512 customization
  files read / 8192 child folders examined per listing).
  List/grid/columns/gallery rows show the customized display
  name with a custom-icon badge (icon files are classified,
  never loaded; the real folder name stays authoritative for
  operations, sort, search, and rename). Properties gains a
  sixth Customize tab: display name, info tip, icon
  reference, and folder type over the merge-preserving
  `desktop.ini` writer, edited-fields-only (resource
  references and unknown keys survive unrelated edits),
  restore defaults, honest source/icon-kind/localized-name/
  diagnostic notes, keyboard + a11y wiring, 7 locales, and a
  `properties-customize` headless scene. Honest limits: icons
  are a badge, not rendered; resource strings unresolved;
  Windows hidden/system attributes and the folder read-only
  bit are still not set on non-Windows hosts; no
  real-Windows/Dolphin proof yet (VM tests only).

### Browser: content-script injection planner (2026-12-22)
- **Content scripts now have an injection planner**
  `crates/crabby-browser/src/content_script_injection.rs`
  sits above the registry's match query: deterministic
  `run_at`-phase / frame-tree / extension ordering (CSS
  before JS per entry), `all_frames` gating,
  `match_about_blank` / `match_origin_as_fallback`
  creator-URL inheritance for about:/srcdoc/data:/blob:
  frames, restricted-scheme and per-extension file-access
  refusal, granted-host-access gating with named skip
  reasons, ISOLATED/MAIN worlds (manifest `world` and
  `match_origin_as_fallback` now parsed in `extensions.rs`),
  the `chrome.scripting` dynamic-registration model
  (register/update/unregister/get, `persistAcrossSessions`,
  bounded persistence re-validated whole on load), one-off
  `executeScript`/`insertCSS` planning (host-access or
  `activeTab` gating; function injection refused by name),
  and navigation lifecycle records (new document re-injects,
  same-document navigation does not, failed steps release
  for retry). Honest limit: plans and tracks only -- no
  script executes until an extension runtime hosts it, and
  identical file injections from two entries of one
  extension dedup per document (labelled subset choice).

### Files: archive-as-folder search (2026-12-22)
- **Ctrl+F searches the whole archive** while browsing it as a
  virtual folder (AI-assisted, Roshan-directed; chief lane 1),
  closing the documented "no search UI over the core `search`"
  gap. Core `archive_browse::search_report` ranks hits (exact
  name, name prefix, name substring, parent-only), ANDs
  whitespace-separated terms, and always reports the true
  total past the 500-row shown cap; unsafe/skipped entries
  are never hits and stay counted in the status line. Results
  show full in-archive paths and open, navigate,
  go-to-containing-folder, and extract (full paths preserved,
  prefix-sharing siblings never swept in) like listing rows;
  Esc returns to the folder underneath, which never moved.
  8 new i18n keys x 7 locales and an `archive-search`
  headless scene. Honest limits: name/path search only (no
  content search inside entries), VM tests only, no
  Light/Dark/Glass or real-hardware proof yet.

### Browser: extension background-host lifecycle model (2026-12-22)
- **Extension background contexts now have a hosting
  lifecycle** (AI-assisted, Roshan-directed; chief lane 2).
  New `crates/crabby-browser/src/extension_background.rs`
  sits above the manifest `background` declaration: MV3
  service-worker / MV2 event-page / MV2 persistent-page
  state machine with generation-tagged incarnations (stale
  completions, activity, and crashes refused by name),
  install/update unconditional wake, `runtime.onStartup`
  wake only for synchronous listeners (persistent pages
  always start with the browser), synchronous top-level
  listener registration as the wake rule over a
  permission-gated known-event catalog (async registration
  recorded but named non-waking, MV2 action aliases
  honoured), bounded queued delivery while starting flushed
  in order on start completion, 30s idle termination and
  5-minute MV3 maximum lifetime (activity extends idle only;
  persistent pages exempt), start-timeout/failed-start/crash
  exponential backoff (1s doubling, 60s cap) with crash-loop
  quarantine after 5 failures in 10 minutes (lifted by
  update or explicit reset), enable/disable/uninstall/
  update/browser-shutdown transitions, named skip reasons
  for every non-wake, a shell-timer deadline query, and
  bounded length-prefixed persistence that re-validates on
  load (running contexts restore stopped; listeners,
  generations, queue, backoff, and quarantine survive).
- Honest limits: lifecycle/planning model only -- no
  extension script executes until a runtime hosts the
  planned incarnations; backoff/quarantine numbers and caps
  are labelled subset policy, not Chrome guarantees; no
  `chrome.*` API surface, options/popup/action UI, or
  real-Windows proof claimed.

### Mail: remaining single-byte charsets (2026-12-22)
- **No registered single-byte MIME charset falls back to
  lossy UTF-8 any more** (AI-assisted, Roshan-directed;
  chief lane 3). `decode_charset` gains ISO-8859-3/-4/-6/-8/
  -10/-11/-13/-14/-16, Windows-874/-1253..-1258, IBM866,
  MacRoman, and TIS-620 with IANA alias spellings, in
  bodies, RFC 2047 encoded-words, and RFC 2231 parameters.
  Tables enumerated byte by byte against a reference codec
  and pinned whole in tests (all 256 bytes per charset);
  undefined slots and the ISO C1 range are U+FFFD in sync.
  Windows-874 / ISO-8859-11 / TIS-620 keep separate tables
  (they differ at 0x80..=0xA0). Honest limits: decode-only,
  ISO-8859-8 visual order decoded as written, no
  real-provider mailbox proof yet.

### Shell/Quick Settings: SNI tray IconPixmap decoding (2026-12-22)
- **Tray icons render their real pixmaps** (AI-assisted,
  "IconPixmap decoding is not done" gap. `IconPixmap`,
  `AttentionIconPixmap` and `OverlayIconPixmap` (`a(iiay)`,
  ARGB32 network byte order) decode in
  `crabby-quicksettings` with hostile-input caps (16
  candidates, 256px dimension cap, exact byte length,
  fully-transparent refused, differing duplicates poison);
  the best candidate for a 48px target is kept, stored at
  most 64px, and the generic property-clone cap no longer
  truncates pixmaps because only the chosen candidate is
  retained. Attention pixmap shows while NeedsAttention,
  overlay composites alpha-over, downscale is alpha-weighted
  box average. Quick Settings tray and the shell
  taskbar/overflow render the decoded icon; themed glyph /
  initial tile remain fallbacks only. Agent tray reads keep
  icon dimensions but never pixel bytes. Honest limits:
  ToolTip pixmap not rendered, straight-alpha assumed,
  XEmbed out of scope, no live-bus/real-app proof yet (VM
  tests + demo renders).

### Mail: SMTP submission extensions (2026-12-22)
- **REQUIRETLS, FUTURERELEASE, DELIVERBY and MT-PRIORITY**
  (AI-assisted, Roshan-directed; chief lane 3).
  `SmtpSendOptions` gains RFC 8689 `REQUIRETLS` (refused on
  plaintext and when unadvertised), RFC 4865
  `HOLDFOR=`/`HOLDUNTIL=` (strict UTC validation, advertised
  maximum enforced), RFC 2852 `BY=` (return/notify/trace,
  advertised return-mode minimum enforced) and RFC 6710
  `MT-PRIORITY=` (-9..=9). EHLO limit parameters are parsed
  boundedly (garbled values read as unknown, never guessed),
  every option is gated before `MAIL FROM` and reported on
  `SmtpReceipt`, mock-server tested. Honest limits:
  protocol-layer only (no compose UI/outbox persistence, as
  with DSN), no real-provider proof yet.

### Office: Sheets engineering base-conversion + CONVERT family (2026-12-22)
- **Sheets gains `BIN2DEC`/`BIN2HEX`/`BIN2OCT`,
  `DEC2BIN`/`DEC2HEX`/`DEC2OCT`, `HEX2BIN`/`HEX2DEC`/
  `HEX2OCT`, `OCT2BIN`/`OCT2DEC`/`OCT2HEX` and `CONVERT`**
  (AI-assisted, Roshan-directed; chief lane 4 NEXT),
  previously entirely absent so engineering workbooks
  imported them as dead names. New
  `crates/crabby-office/src/convert_funcs.rs`: Excel
  fixed-width model (10-character spellings, sign bit at
  10/30/40 bits, two's-complement negatives, result must
  fit the destination signed range, `places` padding
  1..=10 ignored for negatives, invalid digits `#NUM!`)
  and the full Excel `CONVERT` unit table (mass, distance,
  time, pressure, force, energy, power, magnetism,
  temperature incl. Rankine/Reaumur and absolute-zero
  `#NUM!`, volume, area, information, speed) with
  case-sensitive codes, SI prefixes on metric units
  (squared/cubed for `m2`/`m3`) and binary prefixes on
  `bit`/`byte`; unknown or cross-category units `#N/A`.
  Every name broadcasts elementwise over array arguments.
  Pre-2007 built-ins: bare spelling in .xlsx and .ods,
  round-tripped on import/export. Honest limits:
  Excel/LibreOffice recalculation of edge semantics
  (places precedence, prefixable-unit set, mmHg factor)
  unverified, no GUI function-picker entry, VM tests only.
- Notes content near-duplicate detection + merge (chief lane 5,
  AI-assisted): new `crabby-notes::dedup` — normalised exact
  groups, bounded shingle/Jaccard near pairs + clusters via an
  inverted index, survivor/tag/attachment/reminder merge plan,
  confirmed apply that trashes merged notes (never deletes).

### Files: SHA-224 / BLAKE2 checksum manifests (2026-12-22)
- **Checksum verify/create covers SHA-224, BLAKE2b-512 and
  BLAKE2s-256** (AI-assisted, Roshan-directed; chief lane 1),
  closing the documented gap left by the multi-algorithm
  manifest bundle. Core `checksum` gains the three
  `ChecksumAlg` variants: SHA-224 by its unique 56-hex length,
  BLAKE2 by manifest-name hint (`B2SUMS`/`BLAKE2SUMS`/`*.b2`/
  `*.b2s`, length-checked per line -- unnamed 128/64-hex GNU
  lines still read as SHA-512/SHA-256, never guessed) and BSD
  `BLAKE2B512`/`BLAKE2S256` tags; candidates and bare-digest
  sidecars cover `SHA224SUMS`/`*.sha224`/`*.b2`/`*.b2s`, lookup
  strongest-first. Foundation gains streaming
  `Sha224`/`Blake2b512`/`Blake2s256` (existing `sha2`; `blake2
  =0.11.0` promoted from the argon2 backend already in the
  tree, no new package, sequential unkeyed mode only --
  BLAKE2sp tree mode stays own code). Explorer and agent
  verify pick it up through the existing named-parse path;
  none of the three counts as weak. Honest limits: create UI
  still SHA-256 only, and no real-download/`b2sum`-producer
  corpus proof yet (VM vector tests: FIPS 180-4 / RFC 7693).

### Browser: installed-extension registry + DNR enforcement model (2026-12-22)
- **Installed extensions now have a registry that decides**
  (AI-assisted, Roshan-directed; chief lane 2). New
  `crates/crabby-browser/src/extension_registry.rs` sits above
  the manifest/package/declarativeNetRequest models:
  consent-gated install/update/uninstall (unsigned packages
  need explicit opt-in, downgrades and vetting-level drops
  refuse without explicit consent, permission/host escalation
  on update is named in warnings), enable/disable, optional
  permission and host-pattern grant/revoke (user-revoked host
  access stays revoked across updates), static-ruleset
  enable/disable (`updateEnabledRulesets` model, atomic,
  Chrome caps), atomic dynamic/session rule updates (JSON
  add/remove through the same validation as static rulesets,
  duplicate/unknown/cap refusals apply nothing), and
  cross-extension request evaluation with per-extension
  permission + host-access enforcement -- plain
  `declarativeNetRequest` vs `...WithHostAccess`-only,
  redirect/modifyHeaders host-access gating, condition-matched
  but inert rules reported as suppressed, priority + action
  precedence across extensions, modifyHeaders merged across
  extensions, per-tab allowAllRequests frame grants, and
  permission-gated matched-rule feedback (`getMatchedRules`
  model). Content-script, web-accessible-resource, and
  `chrome-extension://` URL queries answer from the registry,
  and the whole registry persists in a bounded
  length-prefixed state format that re-validates manifests,
  rulesets, and grants on load (session rules and feedback
  history excluded by design; tampered state refuses whole).
- Honest limits: the registry decides, it does not execute --
  still no extension runtime, content-script injection,
  background hosting, `chrome.*` API, install/consent UI, or
  update checks, and evaluation is not yet wired into the
  live fetch path (see `crates/crabby-browser/GAPS.md`). VM
  tests only; the Browser TLS ROOT-store fix still awaits
  Roshan's real-Windows retest.

### Mail: JIS X 0213 charsets (2026-12-22)
- **JIS X 0213 mail decodes in all three of its forms**
  (AI-assisted, Roshan-directed; chief lane 3), closing the
  GAPS-owed ISO-2022-JP states: ISO-2022-JP-3/2004
  designations `ESC $ ( O` (plane 1, 2000 revision),
  `ESC $ ( P` (plane 2), and `ESC $ ( Q` (plane 1, 2004)
  were refused as unknown escapes and now decode, as do the
  sibling EUC-JISX0213/EUC-JIS-2004 (0x8F plane-2) and
  Shift_JISX0213/Shift_JIS-2004 encodings (the
  `shift-jisx0213` label previously mis-decoded as CP932).
  Generated plane-1 (8,772 single-scalar + 25 two-scalar
  sequences) and plane-2 (2,436) tables, astral scalars
  included; the ten code points added by the 2004 revision
  are refused under the 2000-revision labels/states, and
  plane-2 93-27 reads U+9B1D (2000) vs U+9B1C (2004) in the
  EUC/Shift_JIS forms. Wired through `decode_charset`, so
  bodies, RFC 2047 encoded-words, and RFC 2231 parameters
  all gain it. Honest limits: decode-only, 0x8F codes
  outside the assigned plane-2 rows are refused rather
  than reinterpreted as JIS X 0212, no real-provider
  Japanese mailbox corpus proof yet, Mail real-Windows
  launch retest still owed.

### Office: Sheets COMPLEX/IM* complex-number family (2026-12-22)
- **Excel's complex-number functions are real evaluated
  functions** (AI-assisted, Roshan-directed; chief lane 4),
  previously absent entirely. `COMPLEX` plus all 25 `IM*`
  functions (`IMABS`, `IMAGINARY`, `IMARGUMENT`,
  `IMCONJUGATE`, `IMCOS`/`IMCOSH`/`IMCOT`/`IMCSC`/`IMCSCH`,
  `IMDIV`, `IMEXP`, `IMLN`/`IMLOG10`/`IMLOG2`, `IMPOWER`,
  `IMPRODUCT`, `IMREAL`, `IMSEC`/`IMSECH`, `IMSIN`/`IMSINH`,
  `IMSQRT`, `IMSUB`, `IMSUM`, `IMTAN`) over Excel `a+bi` /
  `a+bj` text (`crates/crabby-office/src/complex_funcs.rs`,
  no new deps): suffix preserved, mixed suffixes `#VALUE!`,
  principal-branch roots/logs/powers, poles and overflow
  `#NUM!`, `IMARGUMENT(0)` `#DIV/0!`, logical arguments
  refused, elementwise array broadcast/spill, bare pre-2007
  spelling in .xlsx and .ods round-tripping on import.
  Honest limits: lowercase `i`/`j` only, coefficients print
  at 15 significant digits, Excel/LibreOffice recalculation
  unverified (testing backlog), no GUI function-picker
  entry yet.

### Office: Sheets REGEXTEST/REGEXEXTRACT/REGEXREPLACE (2026-12-22)
- **Excel's regex functions are real evaluated functions**
  (AI-assisted, Roshan-directed; chief lane 4), previously
  absent entirely. New bounded pure-Rust backtracking engine
  (`crates/crabby-office/src/regex_funcs.rs`, no new deps):
  classes/ranges/POSIX classes, `\d\w\s` + negations,
  anchors and `\b`, capturing/non-capturing/named groups,
  alternation, greedy/lazy quantifiers incl. `{n,m}`,
  backreferences, lookahead, inline `(?i)`/`(?m)`/`(?s)`
  flags, `\Q...\E`; a hard step budget turns catastrophic
  patterns into `#VALUE!` instead of a hung recalc.
  `REGEXTEST(text,pattern,[case_sensitivity])`,
  `REGEXEXTRACT(text,pattern,[return_mode],[case_sensitivity])`
  (mode 0 first match broadcasting over array text, mode 1
  all matches spilling down a column, mode 2 capture groups
  spilling across a row; no match `#N/A`), and
  `REGEXREPLACE(text,pattern,replacement,[occurrence],
  [case_sensitivity])` (occurrence 0 = all, negative counts
  from the end, `$1`/`$&`/`$$`/`${name}` replacement refs).
  All three carry `_xlfn.` in .xlsx and `COM.MICROSOFT.*` in
  .ods and strip back to live functions on import. Honest
  limits: lookbehind is a compile error (`#VALUE!`), atomic
  groups parse as plain groups, possessive quantifiers as
  greedy; Excel/LibreOffice recalculation unverified (testing
  backlog); no GUI function-picker entry yet.

### Search: clipboard store refresh (2026-12-22)
- **Clipboard results stay current without restarting the
  overlay** (AI-assisted, Roshan-directed; chief lane 5),
  closing the documented load-once-at-startup limit. The
  store-backed clipboard provider stamp-checks the Crabby
  Clipboard store and its last-good backup (identity/length/
  mtime) on every query/note/status call and reloads
  read-only when either changes: new copies appear, removed
  entries stop showing, a store created after startup goes
  live, and a deleted store clears its entries instead of
  leaving deleted history searchable. An unreadable primary
  recovers from the backup copy with the provider note
  saying so (previously backup recovery was bypassed when
  the primary was missing and never surfaced); a store that
  becomes unreadable keeps the last loaded entries, labelled
  in the note, without re-reading the same broken files on
  every keystroke. Sensitive entries stay excluded on every
  refresh. Demo/injected/host-snapshot providers are fixed
  and never refresh, and their notes no longer claim to be a
  live store. No visual change (provider note text only), so
  Light/Dark/Glass are unchanged; still owed: a canonical
  default clipboard store path shared by Clipboard/Search/
  shell, and real-host proof with the Clipboard app writing
  the store live.

### Clipboard proof round 9 + Media playlist tests (2026-12-22)
- **Clipboard hostile/false-ready depth** (Remy, PR #878,
  AI-assisted): proof round 9 across bundle/crdtmerge/exchange/
  handoff/model/persist/share/storage/syncproto/vault with
  runtime-constructed synthetic fixtures.
- **Media playlist round trips pinned** (KBVKarthik, PR #879
  fixing #821, AI:W disclosed): M3U/PLS/XSPF Unicode round-trip
  corpus, 10,000-entry cap exact count, truncation sweep, and
  hostile/traversal policy tests; tests only, no source change.

### Files: PDF info-dictionary editing (2026-12-22)
- **PDF Title/Author/Subject/Keywords/Year are editable in
  Properties** (AI-assisted, Roshan-directed; chief lane 1),
  closing the documented read-only gap. Core `properties` gains
  `TagFormat::Pdf`: strict trailer/startxref parsing for
  classic-xref and xref-stream files, info-dict read
  (PDFDocEncoding + UTF-16BE, literal/hex strings), and
  edit/remove/strip as an appended incremental update — original
  bytes are never touched, unknown info keys are preserved,
  `/ID` is carried and `/ModDate` stamped, a missing info object
  is created, no-op edits append nothing, and strip removes the
  catalog XMP `/Metadata` reference. Encrypted PDFs and signed
  PDFs refuse with typed errors; Album/Track/Composer (no info
  equivalent) refuse per-file. Wired through the existing
  `read_tags`/`edit_tags`/`batch_edit_tags`/`strip_metadata`
  dispatch, so the Properties dialog and agent
  `files.properties` gain PDF with no catalog change. Honest
  limits: XMP packet contents are not edited and earlier
  revisions retain stripped values until a rewrite; verified
  on spec-built fixtures plus one Ghostscript-produced PDF
  read back with poppler `pdfinfo` on the VM (broader producer
  corpus and real-Windows proof still owed).

### Browser: extension package verification + unpack (2026-12-22)
- **Crabby Browser can open real extension packages**
  (AI-assisted, Roshan-directed; chief lane 2). New
  `crates/crabby-browser/src/extension_package.rs` sits above
  the manifest and declarativeNetRequest models: CRX3 header
  parse (bounded protobuf) with RSA/ECDSA proof verification
  over the CRX3 signed data, `crx_id` binding and extension-ID
  derivation, legacy CRX2 (SHA-256 verified; SHA-1-era
  signatures reported unverified and not installable), and
  unsigned zip sideload packages (ID from the manifest `key`
  when present, unpack-path ID helper otherwise). The zip
  reader is bounded and hostile-input hardened: zip64,
  self-extracting prefix shift, stored/deflate via the own
  inflate, CRC-32 verification, encrypted/symlink/special-file
  refusal, traversal/DOS-reserved/duplicate/case-collision path
  refusal, and entry/per-file/total/ratio caps. Packages are
  cross-checked against their manifest: root `manifest.json`
  required (nested one named), every referenced file present
  (icons, content scripts, background, action, options,
  devtools, sandbox, URL overrides, web-accessible resources),
  declarativeNetRequest static rulesets loaded and validated
  from the package, `_locales` `__MSG_` name/description
  resolution, and manifest-`key`/CRX identity agreement. A
  contained unpack writer refuses non-installable packages,
  non-empty/symlinked targets, overwrites and symlink
  components.
- Honest limits: inspecting or unpacking grants and executes
  nothing -- still no extension runtime, content-script
  injection, `chrome.*` API, install/consent UI, update
  checks, or `_metadata/` verified-contents checking (see
  `crates/crabby-browser/GAPS.md`). VM tests only; the Browser
  TLS ROOT-store fix still awaits Roshan's real-Windows retest.

### Mail: ISO-2022-CN(-EXT) charset decoding (2026-12-22)
- **Chinese ISO-2022 mail no longer renders as replacement
  soup** (AI-assisted, Roshan-directed; chief lane 3).
  `decode_iso2022_cn` in `crates/crabby-mail/src/charset_mb.rs`:
  RFC 1922 state machine — GB2312-80 (`ESC $ ) A`) and CNS 11643
  plane 1 (`ESC $ ) G`) designated into G1 with SO/SI locking
  shifts, CNS plane 2 (`ESC $ * H`, SS2) and planes 3-7
  (`ESC $ + I`..`M`, SS3) single-shifts, `ESC ( B`/`ESC ( J`
  ASCII return; 48,721 CNS 11643 mappings generated by
  enumerating ku/ten pairs against the system iconv reference
  codec (factual mapping data, u64-packed for astral planes).
  Strict GB2312 scalars pinned where GBK diverges (two
  punctuation codes). Labels `iso-2022-cn`, `csiso2022cn`,
  `iso-2022-cn-ext`, `csiso2022cnext` wired through
  `decode_charset` (bodies + RFC 2047 encoded-words).
- Honest limits: decode-only like the rest of the multi-byte
  set; ISO-IR-165 (`ESC $ ) E`) recognised but unmapped (pairs
  U+FFFD, state stays in sync); undesignated shifts and unknown
  escapes U+FFFD with one-byte resync; no real-provider CJK
  mailbox proof; Mail real-Windows launch retest still owed.

### Mail: ISO-IR-165 mapping for ISO-2022-CN-EXT (2026-12-22)
- **ISO-IR-165 pairs no longer decode as U+FFFD**
  (AI-assisted, Roshan-directed; chief lane 3).
  `ESC $ ) E` in `decode_iso2022_cn`
  (`crates/crabby-mail/src/charset_mb.rs`) now designates
  ISO-IR-165 into G1 (locking shift only; G2/G3 forms not
  honoured, RFC 1922), backed by an 8,388-entry packed
  table appended to `charset_mb_tables.rs`, enumerated
  against the system iconv ISO-2022-CN-EXT reference codec
  (factual mapping data). 945 codes differ from the
  GB2312/GBK lookup (e.g. 0x21-0x2B U+007E, 0x21-0x67
  U+0024); 29 GBK-extension over-mapped codes stay
  unmapped (e.g. 0x22-0x23 U+FFFD). Tests cover a
  supplementary-row code, changed codes, A->E->A
  redesignation mid-shift, unmapped pairs, G2/G3 refusal,
  and the `iso-2022-cn-ext` label.
- Honest limits: decode-only; no real ISO-2022-CN-EXT
  mailbox corpus proof; Mail real-Windows launch retest
  still owed.

### Office: TEXTBEFORE/TEXTAFTER + VALUETOTEXT/ARRAYTOTEXT (2026-12-22)
- **Sheets gains the four modern text functions as real
  evaluated functions** (AI-assisted, Roshan-directed; chief
  lane 4). `TEXTBEFORE`/`TEXTAFTER` support delimiter lists
  (scalar/range/array constant), positive/negative
  `instance_num`, case-insensitive `match_mode`, `match_end`,
  lazy `if_not_found`, empty-delimiter/empty-text rules, and
  broadcast over an array text while an array delimiter stays
  a list. `VALUETOTEXT` (concise/strict, error values become
  their code as text) broadcasts elementwise;
  `ARRAYTOTEXT` renders concise row-major lists or strict
  `{a,b;c,d}` array-constant text. All four round-trip the
  `.xlsx` `_xlfn.` and `.ods` `COM.MICROSOFT.*` spellings.
- Honest limits: Excel/LibreOffice recalculation of the new
  spellings unverified; no GUI function-picker entry added.

### Notifications: DST-aware timezone clock (2026-12-22)
- **Quiet hours and focus schedules now follow real DST
  transitions** (AI-assisted, Roshan-directed; chief lane 5).
  They previously used a fixed UTC offset discovered once at
  startup, so they were wrong by an hour after every DST
  change until restart. New `crates/crabby-notifications/src/tz.rs`:
  pure-Rust TZif reader (RFC 8536 v1-v4, hostile-input caps,
  truncation/mutation-refusal tests) plus POSIX TZ footer
  evaluation (`EST5EDT,M3.2.0/2,M11.1.0/2`, `Jn`/`n`/`Mm.w.d`
  rules, wall/standard/UTC suffixes, southern-hemisphere
  wrap, quoted abbreviations) for instants past the last
  recorded transition.
- **One `LocalClock` for every path**: GUI (re-evaluated each
  tick), `--serve-dbus`, `--post`, and `--summary` resolve
  `--tz NAME` > `--offset-min` > `CRABBY_TZ_OFFSET_SECS` >
  `TZ` (zone name or POSIX rule) > `/etc/localtime` > legacy
  fixed-offset discovery. An unloadable `--tz` errors
  instead of silently substituting another zone; zone names
  are validated against path escape. Demo/render stay
  deterministic at UTC-5 unless explicitly pinned.
- Honest limits: no bundled tzdata (hosts without zoneinfo
  files fall back to the fixed offset unless `TZ` carries a
  POSIX rule), leap seconds validated but not applied, a
  POSIX DST name without rules is refused rather than
  guessed, and the zone file is read once at startup (a
  tzdata update needs a restart; transitions themselves do
  not). VM/unit proof only, no real-hardware DST proof yet.

### Notes: persisted UI preferences + full Organize paging (2026-12-22)
- **Sort order and panel state are no longer session-only**
  (AI-assisted, Roshan-directed; chief lane 5). Theme, sort,
  open inspector panel, sidebar view, chrome locale and the
  selected note persist in a `<store>.prefs` sidecar
  (`crates/crabby-notes/src/prefs.rs`): strict v1 grammar
  (canonical ids, normalised tag views, duplicate/invalid known
  keys refused, 64 KiB/1 KiB caps, control characters refused),
  unknown newer-build lines preserved verbatim, atomic unique-
  temp `create_new` 0600 save shared with the store writer,
  corrupt/oversized/dangling-symlink sidecar reported and left
  byte-for-byte untouched (session-only prefs that run).
  Explicit `--theme`/env and `--locale`/env win; deleted
  notebook/tag/note targets fall back; search query never
  persisted; demo mode writes nothing.
- **Organize move/tag management reach everything.** Move
  targets were Unfiled + first three notebooks (rest agent-
  only) and tag rows the busiest three; both now page
  (4 move targets / 3 tag rows per page, Previous/Next with
  page + total counts, clamped never wrapping).
- Honest limits: window size/position and list scroll are not
  persisted; VM tests only, no real-hardware proof.

### Backup: cross-job catalog search (2026-12-22)
- **Catalog search now spans jobs** (AI-assisted, Roshan-directed).
  Leap-47 refresh only counted one job's manifests and its `jobs`
  scope could only answer 0/1. New `search_across_jobs` searches
  one pattern (substring or anchored glob, case-insensitive, same
  semantics as refresh) over every job's snapshot manifests:
  distinct (job, path, kind) matches naming the newest snapshot
  holding each, deleted-since marking for matches surviving only
  in older snapshots, exact totals with a bounded hit list
  (limit 1..=1000 refused outside, never clamped), and jobs with
  no snapshots named instead of silently skipped. Duplicate job
  ids, a manifest naming another job, duplicate snapshot ids, or
  any malformed manifest refuse the whole search rather than
  undercounting. Wired as CLI `--catalog-search-all <pattern>
  [--jobs <path>] [--catalog-limit <n>]` and read-only audited
  agent facade verb `catalog_search_all`. Honest limits:
  manifests only (no file bytes read, nothing restored); bus
  registration and a GUI cross-job surface remain open.

### Mail: multi-byte charset decoding (2026-12-22)
- **Japanese, Chinese, and Korean mail is readable.**
  `crates/crabby-mail/src/charset_mb.rs` (AI-assisted,
  Roshan-directed) decodes Shift_JIS/Windows-31J (CP932
  NEC/IBM extensions, halfwidth katakana), EUC-JP (JIS X
  0208/0212), ISO-2022-JP, GBK (`gb2312` label included),
  GB18030 including its four-byte astral plane, Big5-HKSCS,
  EUC-KR/Windows-949, and ISO-2022-KR in bodies, RFC 2047
  encoded-words, and RFC 2231 parameters; previously all of
  these fell back to lossy UTF-8. Generated packed mapping
  tables (`charset_mb_tables.rs`, ~72k entries) are
  binary-searched; invalid/truncated sequences yield U+FFFD
  with one-byte resync so one corrupt byte never swallows a
  body. Honest limits: decode-only (compose stays UTF-8),
  no ISO-2022-CN or JIS X 0213 ISO-2022 states, CP932
  user-defined gaiji decode to private-use scalars, and no
  real-provider CJK mailbox or real-Windows proof yet.

### Browser: HTTP cache directives depth (2026-12-22)
- **RFC 5861 stale windows, request directives and fetch()
  cache modes are real** (AI-assisted, Roshan-directed):
  `stale-while-revalidate` serves stale (`Warning: 110`) then
  revalidates synchronously before returning (fetch is
  synchronous; no background thread), `stale-if-error`
  rescues transport failures and 500/502/503/504
  (`Warning: 111`, never masking a 4xx), both forbidden by
  `must-revalidate`/response `no-cache`. Request
  `Cache-Control` (`no-store`/`no-cache`/`max-age`/
  `max-stale`/`min-fresh`/`only-if-cached`, legacy
  `Pragma: no-cache`) and fetch() `cache:` modes
  (`default`/`no-store`/`reload`/`no-cache`/`force-cache`/
  `only-if-cached`) are wired end to end; GET/HEAD fetch()
  now uses the HTTP cache. Authorized responses store/reuse
  only under the RFC 9111 section 3.5 exceptions
  (`public`/`s-maxage`/`must-revalidate`), fresh `immutable`
  entries survive reload, HEAD updates/removes the stored
  GET entry, and the cache-entry disk format gained a v2
  tail (v1 entries still load). Honest limits: no async
  background revalidation, no multi-variant `Vary`, no `Age`
  synthesis on hits, no real-Windows proof (retest owed).

### Mail: multi-byte charset decoding (2026-12-22)
- **Japanese, Chinese, and Korean mail is readable.**
  `crates/crabby-mail/src/charset_mb.rs` (AI-assisted,
  Roshan-directed) decodes Shift_JIS/Windows-31J (CP932
  NEC/IBM extensions, halfwidth katakana), EUC-JP (JIS X
  0208/0212), ISO-2022-JP, GBK (`gb2312` label included),
  GB18030 including its four-byte astral plane, Big5-HKSCS,
  EUC-KR/Windows-949, and ISO-2022-KR in bodies, RFC 2047
  encoded-words, and RFC 2231 parameters; previously all of
  these fell back to lossy UTF-8. Generated packed mapping
  tables (`charset_mb_tables.rs`, ~72k entries) are
  binary-searched; invalid/truncated sequences yield U+FFFD
  with one-byte resync so one corrupt byte never swallows a
  body. Honest limits: decode-only (compose stays UTF-8),
  no ISO-2022-CN or JIS X 0213 ISO-2022 states, CP932
  user-defined gaiji decode to private-use scalars, and no
  real-provider CJK mailbox or real-Windows proof yet.

### Backup: cross-job catalog search (2026-12-22)
- **Catalog search now spans jobs** (AI-assisted, Roshan-directed).
  Leap-47 refresh only counted one job's manifests and its `jobs`
  scope could only answer 0/1. New `search_across_jobs` searches
  one pattern (substring or anchored glob, case-insensitive, same
  semantics as refresh) over every job's snapshot manifests:
  distinct (job, path, kind) matches naming the newest snapshot
  holding each, deleted-since marking for matches surviving only
  in older snapshots, exact totals with a bounded hit list
  (limit 1..=1000 refused outside, never clamped), and jobs with
  no snapshots named instead of silently skipped. Duplicate job
  ids, a manifest naming another job, duplicate snapshot ids, or
  any malformed manifest refuse the whole search rather than
  undercounting. Wired as CLI `--catalog-search-all <pattern>
  [--jobs <path>] [--catalog-limit <n>]` and read-only audited
  agent facade verb `catalog_search_all`. Honest limits:
  manifests only (no file bytes read, nothing restored); bus
  registration and a GUI cross-job surface remain open.

### Notes: persisted UI preferences + full Organize paging (2026-12-22)
- **Sort order and panel state are no longer session-only**
  (AI-assisted, Roshan-directed; chief lane 5). Theme, sort,
  open inspector panel, sidebar view, chrome locale and the
  selected note persist in a `<store>.prefs` sidecar
  (`crates/crabby-notes/src/prefs.rs`): strict v1 grammar
  (canonical ids, normalised tag views, duplicate/invalid known
  keys refused, 64 KiB/1 KiB caps, control characters refused),
  unknown newer-build lines preserved verbatim, atomic unique-
  temp `create_new` 0600 save shared with the store writer,
  corrupt/oversized/dangling-symlink sidecar reported and left
  byte-for-byte untouched (session-only prefs that run).
  Explicit `--theme`/env and `--locale`/env win; deleted
  notebook/tag/note targets fall back; search query never
  persisted; demo mode writes nothing.
- **Organize move/tag management reach everything.** Move
  targets were Unfiled + first three notebooks (rest agent-
  only) and tag rows the busiest three; both now page
  (4 move targets / 3 tag rows per page, Previous/Next with
  page + total counts, clamped never wrapping).
- Honest limits: window size/position and list scroll are not
  persisted; VM tests only, no real-hardware proof.

### Calculator: stats-overflow error names fields, bus code invalid_input (2026-12-22)
- **Integrator verdict on a pre-existing main failure**
  (AI-assisted, Roshan-directed): the calculator facade's
  non-finite-summary guard (proof round 4) refused overflow
  datasets before the bus adapter's own guard could run, with
  a generic message that named no fields and classified as
  `failed` instead of `invalid_input`, breaking
  `stats_overflow_is_refused_not_null` on main. The facade
  error now names the overflowed fields (`sum`,
  `variance_population`, …) and the bus maps stats overflow
  to `invalid_input`. Both guards stay (defense in depth);
  VM tests only.

### Files: multi-algorithm checksum manifests (2026-12-22)
- **Checksum verify is no longer SHA-256-only.** Real downloads
  still ship `MD5SUMS`, `SHA1SUMS`, `SHA512SUMS`, `*.sfv`, and
  single-file sidecars (`ubuntu.iso.md5`); every one of those
  previously failed to parse or was not even recognized as a
  manifest. Core `checksum` now carries the algorithm per entry
  (`ChecksumAlg`: SHA-256 default, SHA-512, SHA-384, legacy
  SHA-1/MD5/CRC-32), parses GNU lines by digest length, BSD
  tags (`MD5 (...) = ...`), SFV lines with `;` comments,
  mixed-algorithm manifests (same path under two algorithms is
  legitimate; a repeated pair is the duplicate), and -- via
  `parse_manifest_named` -- bare-digest sidecars whose file
  name names target + algorithm (length disagreement is
  malformed, conventional stems name no target, traversal in
  the stem is refused). Hostile lines are errors, never
  reinterpreted under another format.
- **Weak algorithms are labelled weak.** SHA-1/MD5/CRC-32 are
  collision-broken; `VerifyReport::weak_ok_count` and the agent
  response's new `weak_ok` field count them separately, and
  the Explorer status line says a weak clean is a corruption
  check only, not authenticity (7 locales). Manifest lookup
  probes strongest-first, so `SHA256SUMS` wins over `MD5SUMS`
  in the same folder. Create stays SHA-256 by default;
  `ManifestOptions::algorithm` can build/format any supported
  algorithm (SFV shape for CRC-32). Streaming MD5 added to
  core `smb` (the existing one-shot now delegates), reusing
  the audited foundation SHA-1/SHA-2 and own CRC-32; no new
  dependencies. Honest limits: no SHA-224/BLAKE2 manifests,
  SFV paths with trailing spaces cannot round-trip, VM tests
  only (no real-download corpus proof yet).

### Browser: schemeful SameSite, Lax-Allow-Unsafe grace, navigation first-party cookies (2026-12-22)
- **Schemeful same-site end to end** (AI-assisted, Roshan-directed):
  the cookie site is now (scheme, registrable domain). The engine
  plumbs the initiator/client scheme through `RequestContext` into
  the jar, so an http top level embedding https on one domain (and
  vice versa) is cross-site: `SameSite=Strict` is withheld and the
  third-party block applies. CHIPS partition keys are schemeful
  top-level sites too. A caller with no top-level scheme falls back
  to the domain-only comparison (the engine always supplies it).
- **Lax-Allow-Unsafe grace**: a Lax-by-default cookie (no explicit
  `SameSite` attribute) set or refreshed within 2 minutes is sent on
  a cross-site top-level unsafe-method navigation, matching the
  form-POST login flow in Chrome; explicit `SameSite=Lax` never gets
  the grace, subresource POSTs never do, and a future/garbage set
  time in a crafted profile earns nothing. Cookie persistence is v3
  (set time + explicit-SameSite flag) with v1/v2 read compat;
  pre-v3 cookies fail closed on the grace.
- **Two navigation bugs fixed**: with third-party blocking on (the
  default), a cross-site top-level navigation was treated as
  third-party, so Lax navigation cookies were never sent and the
  navigation response could not set cookies; the navigation target
  is now first-party for the block while SameSite still compares
  against the initiator. Form POSTs (shell and `forms::submit_form`)
  now go through the new `fetch_request_from`, carrying the
  submitting document as initiator -- previously a cross-site form
  POST looked like a typed navigation and `SameSite=Strict` rode
  along. Lax top-level navigation now keys on safe methods
  (GET/HEAD/OPTIONS/TRACE), not GET alone.
- **Honest limits**: no trustworthy-localhost scheme exception yet
  (http vs https on localhost counts cross-site); pre-schemeful
  CHIPS partitions stop matching until re-set; full upstream PSL
  refresh and partitioned `document.cookie` in cross-site iframes
  remain owed; VM tests only, no real-Windows proof (Browser TLS
  retest still owed from the Dec 21 Windows P0).

### Mail: quoted-string local parts and domain literals (2026-12-22)
- **New `crates/crabby-mail/src/mailbox.rs`** (AI-assisted,
  Roshan-directed): one RFC 5321/5322 addr-spec parser and
  canonicaliser. Quoted-string local parts (`"a b"@example.com`,
  `"a@b"@example.com`) and domain literals (`maya@[127.0.0.1]`,
  `maya@[IPv6:2001:db8::1]`, general `[tag:content]`) were
  refused as invalid (named in `crates/crabby-mail/GAPS.md`);
  they now parse, canonicalise (quoted dot-atom unquotes,
  domains/tags case-fold, IPv6 compresses), and compare by
  identity key. Hostile shapes stay refused by name: empty
  quoted local, tab/control anywhere, leading-zero or
  out-of-range IPv4 octets, untagged `[::1]`, IPv6 zone ids,
  list/comment syntax inside a general literal, single-label
  or numeric-TLD named domains, over-64-octet local parts.
- **Wired through**: `is_valid_email` delegates to the parser;
  `Address::parse` treats angle brackets inside quoted strings
  as data; `Address::full()` renders the canonical mailbox
  (a quoted local part is no longer whitespace-stripped into
  a different mailbox) and quotes display names carrying
  specials; `parse_address_list` is domain-literal aware
  (`:`/`;`/`,` inside `[...]` are data, not group syntax);
  SMTP envelope validation and the contacts typo-guard accept
  the new shapes (previous accepts unchanged, SMTPUTF8 path
  untouched); Sieve `:localpart`/`:domain` now match
  literal-domain addresses. Autodiscovery still refuses
  literal domains (no DNS lookup of a literal).
- **Honest limits**: ASCII addr-specs only here (SMTPUTF8
  stays in `protocol`); general-literal content is restricted
  to list-safe characters; no real-server or real-Windows
  proof (Mail retest still owed). Offline unit + hostile
  corpus tests only.

### Backup: transfer-window enforcement (2026-12-22)
- **The recorded bandwidth/window policy is now enforced,
  not just assessed** (AI-assisted, Roshan-directed; chief
  lane 4). New `transfer_enforce` module: the stated-zone
  daemon tick gates due jobs on allowed hours and
  metered/battery pause policies (`ZoneDecision::WindowPaused`,
  deferred with the reason and next allowed hour named, no
  failure backoff recorded), and `run_backup` paces newly
  ingested chunk bytes through a token bucket at the recorded
  throttle (one-second burst, debt carried, idle banks at
  most the burst; deduped/reused bytes are not charged).
- **Unknown environment fails closed or slow, never fast.**
  Metered/battery state is caller-supplied (`EnvState`);
  there is no host probe yet, so the zone tick passes
  unknown/unknown: pause policies defer with that named,
  the throttle policy paces at the metered rate. A corrupt
  or job-id-mismatched `transfer-window.txt` defers the tick
  and refuses a run before ingest instead of running
  unpaced against recorded intent.
- **Honest limits**: hours are local wall-clock, so the gate
  lives in the stated-zone tick only (the UTC tick never
  guesses a zone); a manual run is paced but not
  hours-gated; pacing sleeps between files, so one huge
  file ingests to completion before the next wait; OS
  metered/battery detection and real-target timing proof
  remain in TESTING_BACKLOG. VM tests only.

### Search: explain + query-recovery wired into the agent facade (2026-12-22)
- **New `search.explain_query` verb** (AI-assisted,
  Roshan-directed; catalog 1292 -> 1293, pins/docs updated,
  `check-release-facts.py` green). The `explain` and
  `query_recovery` models were library-only with agent
  wiring owed; `AgentApi::explain_query` now wires both
  behind the facade's permission/quota/query-cap gates:
  parse summary/scope/terms/phrases/exclusions/operators,
  facet + group counts over visible results (capped counts
  flagged, never presented as totals), operator diagnostics
  always, and zero-result relaxations + typo suggestions
  only when nothing visible matched.
- **No leakage through the new surface.** Clipboard counts
  as 0 without `can_read_clipboard` (an exact clipboard
  match reads as zero results), and suggestion words are
  drawn only from titles the caller may already see:
  clipboard titles need `can_read_clipboard`, sensitive
  titles need `can_read_sensitive`. Bus classification is
  sensitive like `search.facets`, so `readonly` refuses it.
- Honest limits: overlay diagnostics/relaxation chips are
  still not rendered (no UI surface changed, no screenshot
  claim); suggestions remain edit-distance over visible
  titles, not synonyms. VM tests only.

### Files: folder customization interop — desktop.ini + .directory (2026-12-22)
- **CrabbyFiles can finally read folder customization.** Explorer
  `desktop.ini` and KDE `.directory` files were ignored entirely
  (cleanup special-cased `desktop.ini` as carrying customization
  nothing could read). New core `folder_custom` parses both with
  hostile-input bounds (256 KiB / 4096-line / 1024-char caps,
  duplicate-key and malformed-line diagnostics, control
  characters refused, UTF-16LE/BE + UTF-8 BOM + legacy
  single-byte decoding): display name and tooltip (plain or
  `@module,-id` resource references, reported never resolved),
  localized names, folder type, `ConfirmFileOp`/`NoSharing`,
  validated-shape `CLSID`, `DefaultDropEffect`, Dolphin
  sort/view. Icon references are classified without loading —
  contained relative, escaping relative, absolute, UNC,
  `%VAR%` env-var (unexpanded), resource, KDE theme name — so a
  planted `desktop.ini` cannot become a code-loading or
  path-probing surface. Reading merges `desktop.ini` over
  `.directory` field by field and refuses symlinked
  customization files.
- **Merge-preserving writer.** `write_desktop_ini` updates or
  removes known keys while unknown sections, keys, and comments
  survive, refuses symlink targets and CRLF injection through
  values, and writes atomically (UTF-8 BOM, CRLF).
- **Agent catalog +1 (1294 after union with chief-0411)**: read-only
  `files.folder_customization` wired through core agent policy
  (grant-checked, non-directories refused) and the bus
  descriptor/JSON surface; all catalog pins and counts updated.
- Honest limits: resource strings are not resolved (no PE
  resource loader), icons are classified not decoded/rendered,
  Windows hidden/system attributes and the folder read-only bit
  Explorer requires are not set on non-Windows hosts, and GUI
  wiring (listing display names/icons, Properties > Customize)
  is still owed. VM tests only, no real-Windows proof.
  AI-assisted (Muse) under Roshan's direction.

### Files: name audit catches normalization collisions (2026-12-22)
- **NFC/NFD sibling pairs no longer audit clean.** The filename
  portability audit only compared siblings under Windows
  equivalence (lowercase + trailing dot/space trim), so NFC
  `café.txt` beside NFD `cafe` + combining acute — one name on
  APFS/HFS+, two on Linux/NTFS — reported no issue, and a
  suggested safe rename could land on a name that only differs
  by normalization. Core `namecheck` now also compares under
  canonical equivalence (`unicode_norm::equivalence_key`:
  decomposed, combining-class ordered, case-folded, format
  characters removed, trailing dots/spaces kept) and reports a
  distinct `normalization-collision` issue (tag + label +
  counts flow through the existing `files.name_audit` agent
  verb and the Explorer name-audit dialog; no new verb).
  Hangul syllable/jamo and final-sigma/micro-sign/long-s/Kelvin
  spellings flag; `ß` vs `ss` correctly does not merge, and a
  pair colliding under both equivalences is reported once.
  Suggestions and the dialog's fix-row destination check now
  avoid both equivalences (`names_collide`).
- Honest limits: neither key is the real NTFS upcase or APFS
  fold table; the canonical fold over-merges a few uppercase-
  expansion ligatures (`ﬁ` vs `fi`, safe direction, same fold
  as the rename planner); folder-compare's relative-path key is
  still Windows-only, so a compare/sync pair differing only by
  normalization is not yet flagged there. VM tests only, no
  real APFS/NTFS proof.

### Browser: cross-origin isolation + embedding policies (2026-12-22)
- **COOP/COEP/CORP, Permissions-Policy, X-Frame-Options**
  (AI-assisted, Roshan-directed) in
  `crates/crabby-browser/src/transport_security.rs`, closing
  that module's named honest limit. Document responses now
  carry parsed COOP/COEP/`Permissions-Policy`/
  `X-Frame-Options` (`apply_response_security_headers`);
  malformed or repeated isolation headers never grant
  isolation.
- **`window.crossOriginIsolated` + `window.isSecureContext`**
  follow the platform rule (secure context + COOP
  `same-origin` + COEP `require-corp`/`credentialless`).
  CORP/COEP are enforced before a cross-origin stylesheet
  or `@import`, classic script, or image is used
  (schemeful same-site via the public-suffix site rule);
  webfonts and module scripts are CORS loads, so
  cross-origin ones now need `Access-Control-Allow-Origin`
  as in browsers. `document.permissionsPolicy`
  (`allowsFeature`/`allowedFeatures`) evaluates header
  allowlists over known-feature defaults. Framing
  evaluation combines CSP `frame-ancestors` (wins) with
  `X-Frame-Options` (most restrictive wins, `ALLOW-FROM`
  ignored).
- **Honest limits**: no COOP opener severing, COEP
  `credentialless` credential omission unmodeled, no
  `report-to` reporting client, no iframe model for
  framing refusal, Permissions-Policy gates no API yet
  (none exists), CORP/COEP block use after download
  (synchronous fetch), offline tests only -- no
  real-Windows/TLS hardware proof claimed.

### Mail: POP3 client (2026-12-22)
- **New `crates/crabby-mail/src/pop3.rs`** (AI-assisted,
  Roshan-directed): Crabby had no POP3 client (autodiscovery
  recorded POP3 servers only to refuse them). Now RFC 1939
  session + CAPA (RFC 2449), STLS (RFC 2595, pre-TLS state
  discarded), USER/PASS, APOP, SASL PLAIN/XOAUTH2/
  OAUTHBEARER (RFC 5034), STAT/LIST/UIDL/TOP/RETR/DELE/
  RSET/QUIT, RESP-CODES, and a UIDL download executor
  (seen only after complete download, per-message failures
  recorded, delete-after-download opt-in only, refuses
  without UIDL). Credentials refused on plaintext for every
  mechanism; server errors secret-scrubbed; listings and
  messages bounded with duplicate-refusal. Autodiscovery
  wording updated honestly. Limits: mock-stream tests only;
  POP3 account kind, setup GUI wiring, seen-uidl
  persistence, and real-server proof owed.

### Backup: interrupted-backup resume (2026-12-22)
- **A crashed/killed backup is continued, not restarted**
  (AI-assisted, Roshan-directed). Every run journals a
  `checkpoint.txt` in its `.partial-` folder (one record per
  fully-ingested file, batched fsync, removed before the
  snapshot lands). The next run of the same job shape (sources
  + excludes fingerprint) adopts the newest matching partial,
  completes it under the interrupted snapshot id, and reuses
  checkpointed files without re-ingesting when the fresh scan
  SHA-256 matches and every recorded chunk is still present.
  Torn final records drop; corrupt/foreign/symlinked
  checkpoints are left untouched for list/discard; changed
  sources and missing chunks re-ingest. `RunReport` gains
  `resumed_from_snapshot_id`/`resumed_files`/`resumed_bytes`;
  CLI, history, and partial listing name the resume. Honest
  limits: cancel/ordinary errors still remove the partial;
  the scan still hashes every source (resume saves the ingest
  re-read); GUI/agent-bus resume surfaces and real
  power-loss/Windows/macOS proof owed.

### Task Manager: binary LaunchAgents + .lnk startup targets (2026-12-22)
- **Binary (`bplist00`) LaunchAgents are read and toggled** (AI-assisted,
  Roshan-directed; Chief lane 5). They were counted as skipped, so an
  agent installed in binary form was invisible in the Startup tab.
  New `crates/crabby-task-manager/src/startup_binary.rs`: budgeted
  bplist00 reader (element/payload/depth caps charged per
  materialisation, duplicate dict keys and ANSI/UTF-16 disagreements
  refused, strict ASCII/UTF-16) into the same LaunchAgent model as
  XML, plus a writer used only for the `Disabled` toggle, which
  keeps the file binary, preserves every modelled value
  (data/date/UID included), and verifies the rewrite parses back
  before it lands atomically. Interop fixture generated by Python
  `plistlib`; truncation/mutation sweeps never panic.
- **Windows `.lnk` Startup targets resolve for display.** The
  MS-SHLLINK parser covers the IDList, LinkInfo local-base and
  common-network (UNC + mapped device) targets with common path
  suffix, StringData (name/relative/working dir/arguments/icon),
  and extra-data environment/icon blocks (verbatim, never
  expanded; preferred when the header says so), with fixed-size
  and duplicate extra-block validation. Target + arguments ride
  in the command field (redacted; withheld from agents without
  the cmdline grant), the comment stays path-free, and a
  malformed shortcut stays listed as unreadable. Honest limits:
  registry Run keys/`StartupApproved` and LaunchDaemons/Login
  Items still not read; no real Windows/Mac hardware proof yet.

### Files: archive-as-folder browsing tree (2026-12-22)
- **Archive browsing is indexed, not quadratic.** The virtual
  folder rows were rebuilt per navigation by re-normalizing
  every entry and linear-searching rows (O(entries x rows) on
  a flat archive). New core `archive_browse::ArchiveTree`
  indexes the listing once (hash map + arena, pre-sorted
  children); the session caches it, so navigation is
  O(children). Browsing and extraction now share one name
  normalizer, which also rejects control-character names.
- **Hostile listings stop lying.** Duplicate file entries show
  the effective last copy extraction would leave, flagged with
  a duplicate count, instead of a summed size pointing at the
  last entry. A path that is both a file and a folder is
  navigable and flagged either arrival order. Siblings
  equivalent under case/normalization folding (colliding on
  Windows/macOS) are flagged. Folder sizes saturate with an
  overflow flag instead of unchecked `+=` on declared sizes,
  and the session total saturates too. Depth (256) and node
  (1M) budgets skip with named reasons in diagnostics.
- Core gains bounded whole-archive `search`, `lookup`,
  `is_dir_path`, breadcrumbs/parent helpers. Honest limits:
  the archive is still read whole into memory; a conflict
  row's file entry is reachable via extraction selection, not
  separately openable; equivalence is canonical fold, not NTFS
  upcase tables. VM tests only, no real-Windows proof.

### Browser: declarativeNetRequest static-ruleset model (2026-12-22)
- **New `crates/crabby-browser/src/declarative_net.rs`** (AI-assisted,
  Roshan-directed), building on the extension manifest model: the
  manifest recorded `declarative_net_request.rule_resources` but no
  rule could be parsed or evaluated. Now a static ruleset JSON file
  parses/validates with every diagnostic collected (path-annotated,
  duplicate keys refused via the manifest model's strict bounded JSON
  parser, invalid rules dropped and reported, `is_valid()` as the
  loader gate) and evaluates against a request context.
- **Rules**: id/priority (unique positive ids), actions block / allow /
  allowAllRequests (frame-only, per-frame state consumed via the
  request context) / upgradeScheme / redirect (url, extensionPath,
  transform with queryTransform, regexSubstitution) / modifyHeaders
  (append allowlist, remove-with-value and CRLF values refused, ops
  merged across matching rules). Conditions: `urlFilter` (Chrome
  `||`/`|` anchors, `*`, `^` separator incl. end-of-URL, case rule),
  `regexFilter` (own regex engine; RE2-incompatible backreferences /
  lookaround / atomic groups refused by name), resource types (Chrome
  default: all except `main_frame`), request/initiator domains with
  dot-boundary matching (legacy `domains` aliases warned),
  first/third-party via the public-suffix site rule, methods, tab ids.
  Highest priority wins; ties break allow > block > upgradeScheme >
  redirect > modifyHeaders.
- **Honest limits**: model only -- not wired into the network stack,
  no extension install/runtime to load rulesets from, no dynamic or
  session rules, no matched-rules feedback, linear-scan evaluation
  (no compiled index), labeled caps (30,000 rules, 16 MiB file,
  filter/URL match lengths). Evaluating a ruleset blocks or rewrites
  nothing by itself. See `crates/crabby-browser/GAPS.md`.

### Mail+Calendar: CardDAV Digest authentication (2026-12-22)
- **CardDAV can now sign in to Digest-only servers.**
  `crates/crabby-mail/src/dav_digest.rs` adds bounded RFC 7235
  `WWW-Authenticate` challenge parsing (duplicate known params
  refused, never first-wins) and an RFC 7616 Digest responder:
  MD5/MD5-sess/SHA-256/SHA-256-sess (SHA-256 preferred),
  `qop=auth` with `auth-int` accepted and other qop values
  refused by name, RFC 2069 no-qop form, bounded `stale=true`
  retries with no wrong-password retry loop, `charset=UTF-8`
  `username*`, `userhash=true`, nonce-count that increments
  per request and never wraps. Wired into the CardDAV
  transport: `DavAuth::Digest` never sends the password, the
  GUI's Basic session upgrades to Digest when a 401 offers it
  (Radicale/DAViCal/Baikal-style servers), a Bearer token is
  never downgraded into a Digest password hash, redirects
  recompute the Digest `uri`, and the session reports the
  scheme the server accepted.
- Calendar's CalDAV Digest responder gained the same
  `userhash` handling, and its `Debug` now redacts the
  password (it previously derived `Debug` over the secret).
- Honest limits: no SHA-512-256 (named refusal), no
  `auth-conf`, challenge `domain` ignored (credentials stay
  pinned to the configured origin), MD5 only where the server
  mandates it, no OAuth flow, and no real-server proof yet —
  RFC 7616 worked example plus mock-stream tests only.

### Office: XLSX/ODS formula spellings — AVG alias, MODE.MULT/UNICHAR/UNICODE (2026-12-22, Chief lane 4)
- **#771 audit note:** Backup restore-fidelity tree-diff
  already landed 2026-12-21 (test
  `issue771_restore_fidelity_tree_diff_on_clean_tree`,
  TESTING_BACKLOG checked); the issue is closable by the
  integrator. This lane took the next Office fidelity gap.
- **`AVG` no longer exports as `#NAME?` in Excel.** The
  Crabby-only alias was written verbatim into XLSX `<f>`
  (ODS already converted it); `xlsx_formula_text` now
  writes `AVERAGE`, covering cell, conditional-formatting
  and data-validation formulas. String literals, longer
  identifiers (`MYAVG`) and a bare defined-name reference
  named `AVG` are untouched. Reimport returns `=AVERAGE(...)`
  as a live formula.
- **`MODE.MULT`, `UNICHAR`, `UNICODE` join the `_xlfn.`
  table both ways.** They were implemented in the evaluator
  but missing from the spelling tables: export wrote them
  bare (Excel expects `_xlfn.MODE.MULT` etc.) and the XLSX
  importer refused Excel's prefixed spelling, keeping only
  the cached value. ODS export now writes
  `COM.MICROSOFT.MODE.MULT` (like `MODE.SNGL`) and the ODS
  importer maps `COM.MICROSOFT.MODE.MULT/UNICHAR/UNICODE`
  back to live formulas.
- Honest limits: spelling tables are still hand-maintained
  per function family (a future function needs its row in
  export + import); LibreOffice recalculation of
  `COM.MICROSOFT.MODE.MULT` is unverified headless, as with
  the rest of the 2010 family; no real Excel/Word proof.
  AI-assisted (Muse) under Roshan's direction.

### Notifications: silenced-notification digest queue (2026-12-22)
- **What DND silenced now gets summarized.** Notifications
  delivered silently (focus / do-not-disturb / quiet hours /
  per-app banners-off) queue into a bounded, title-only
  digest in `crates/crabby-notifications/src/digest.rs`:
  policy interval (default 1h), early-flush threshold (20),
  max age (7d, stale entries drop instead of summarizing),
  500-entry / 100-per-app caps with oldest-non-critical
  eviction (a flooding app evicts its own entries first),
  replacement updates in place without deferring the flush,
  and grouped summary rendering (critical-bearing groups
  first, newest distinct titles with repeat counts, "+N
  more" overflow, 1000-char body cap, bodies never copied
  into the digest). Handling the live item (read, dismiss,
  action, clear, expiry, cap eviction) removes its digest
  entry; transient items never queue; a banners-off critical
  is queued and flagged. Queue + policy persist in the
  shared store (`digestcfg`/`digest` lines; first valid
  policy row wins, duplicate/orphan/bad-urgency rows skipped,
  older binaries skip the unknown lines) and three-way merge
  with deletion winning and policy conflicts resolving
  restrictively. Hostile-input tests cover oversized/bidi
  fields, extreme timestamps/policy values, flooding, and
  crafted store rows.
- Honest limits: model only — the GUI does not yet call
  `take_due_digest` on a timer or banner the summary, the
  policy is global (no per-app opt-out), no agent verb
  exposes it, and it is not unified with the shell crate's
  scheduled-digest planner. No hardware proof claimed.
  (AI-assisted, Roshan-directed.)

### Files: per-volume trash resolution + strict .trashinfo (2026-12-22)
- **Per-volume trash actually resolves now.** `Trash::for_path`
  was a stub that always returned the home trash; it now
  canonicalizes the file's parent, compares its device with
  the home volume's, finds the mount point from
  `/proc/self/mountinfo` (longest component-wise prefix, later
  overmount wins, octal escapes decoded) or a Unix
  device-boundary walk, and probes the candidates: a sticky
  shared `.Trash` (root/own uid) wins even before
  `.Trash/<uid>` exists, else `.Trash-<uid>`. A planted
  symlink, plain file, or other user's directory at either
  candidate is refused — both unsafe means home trash, never
  writing through the plant. New pure surface:
  `mount_point_for_path`, `decide_volume_trash_root`,
  `probe_volume_trash`, `parse_proc_status_uid` (real uid,
  not effective), `current_uid`, `Trash::for_path_current`.
- **`.trashinfo` parsing is strict.** The info file decides
  where restore writes, so missing `[Trash Info]` header,
  duplicate `Path=`/`DeletionDate=` keys, invalid UTF-8 or
  percent escapes, literal spaces, decoded control
  characters (NUL/newline), `..` components, and symlinked
  info files are all malformed and never list; orphaned info
  files (payload gone) are no longer phantom items either
  (`health()` still reports them by name).
- **Trash refuses itself**: trashing the trash root, anything
  inside it, or an ancestor containing it is refused on
  normalized absolute forms. Name allocation retries the
  next counter when another process wins the exclusive
  `.trashinfo` create instead of failing the delete.
  Relative/empty `XDG_DATA_HOME` is ignored per the XDG spec.
- **`empty()` is honest**: it sweeps orphaned payloads,
  orphaned/malformed info files, and the stale
  `directorysizes` cache, attempts every entry, and returns
  one error naming what remains instead of reporting success
  over silently leftover items.
- Honest limits: the Trash browser and the app's delete
  paths still use the home trash only — per-volume items
  trashed via `for_path` are not yet listed/restored in the
  UI, and Windows/macOS still route through the OS bin.
  Non-UTF-8 file names are still lossy in `.trashinfo`
  (percent-encoding is over the lossy string), and
  `DeletionDate` is UTC rather than local time.

### Browser: extension manifest model (2026-12-22)
- **Web-extension `manifest.json` parsing/validation landed**
  (`crates/crabby-browser/src/extensions.rs`): strict bounded
  RFC 8259 JSON parser (depth/node/string caps, duplicate keys
  are an error with the first value winning, lone surrogates
  and control characters refused), MV2/MV3 validation that
  collects every path-annotated diagnostic instead of failing
  on the first (version format 1-4 parts/0-65535/no leading
  zeros, `__MSG_` placeholders require `default_locale`,
  background/action/web-accessible-resources/CSP cross-version
  forms, MV3 `unsafe-eval`/remote-code CSP refusal, resource
  paths cannot escape the package root), Chrome match-pattern
  grammar and matching (`<all_urls>`, `*` scheme = http/https,
  `*.host` = host + subdomains, port/fragment refused,
  non-exponential glob DP), and an install-consent inventory
  (curated permission risk tiers, unknown permissions kept
  with a warning, host-access breadth, plain-language
  warnings; a host pattern misplaced in MV3 `permissions` is
  counted, never hidden). Honest limit: parse/validate layer
  only -- no extension runtime, install/unpack, content-script
  injection, or `chrome.*` API yet.

### Mail: Sieve no-silent-drops depth (#820, 2026-12-22)
- **Vacation tags retained**: RFC 5230 `:from`/`:handle`/
  `:addresses`/`:mime` were parsed and silently dropped; they
  now live in the AST, are described, encoded-character
  decoded, and validated (`:from`/`:addresses` must be valid
  emails, `:handle` non-empty). RFC 6131 `:seconds` is refused
  by name.
- **`ereject` kept distinct from `reject`** (RFC 5429): each
  needs its own `require` capability; previously either
  capability satisfied both and the action was downgraded.
- **Body transform retained** (RFC 5173): `:raw`/`:text` is in
  the AST (default `:text`); `:content` is refused by name;
  `:raw` local preview states in diagnostics that it searches
  extracted text, not raw body octets.
- **Grammar/name strictness**: a bracketed string-list where
  one bare string belongs (`fileinto ["Folder"]`) is an error,
  envelope parts other than `from`/`to` (RFC 5228 5.4) and
  invalid header field names are validation errors instead of
  silent never-matches, the variables two-string flag form is
  refused by name, and a single leading BOM is accepted.
- Corpus/hostile: pinned AST shapes for the above plus
  every-prefix truncation and seeded mutation sweeps through
  parse+validate+evaluate. Honest limits: still no real
  ManageSieve server proof; vacation execution/sending remains
  a host/server concern (mock/local preview only).

### Store: resolver brute-force corpus extended, clash naming (#823, 2026-12-22)
- The 400-catalog seeded brute-force sweep now also generates
  revoked installed builds, plain/ranged self-dependencies,
  self-conflicts, and an empty range admitting no version;
  the model excludes known-revoked installed candidates
  (previously it could count one as satisfying). Two real
  gaps found and fixed: a conflict between two required
  apps went unnamed when one could not be included at all
  (revoked/out-of-range, so it never reached the batch
  closure) — clashing pairs over the whole required closure
  are now named once; and self-relations/malformed rows
  declared by apps outside the required closure blocked
  unrelated requests — validation is now scoped to the
  closure (structural row problems still block for
  installed apps). Cycle reporting is bounded to one named
  cycle instead of one blocker per back edge (dense cyclic
  graph asserted). Honest limits: one offered + one
  installed build per app (manifest shape), required
  relations only in the model (recommended/optional covered
  by hand cases), no install/download/signing changes,
  `version_range.rs` semantics unchanged.

### Search: query diagnostics + zero-result recovery (2026-12-22, Chief lane 5)
- **Empty results now say why.** New `crabby-search`
  `query_recovery` module validates a query against the
  operator grammar the file index really implements: invalid
  or empty operator values (`size:garbage`, `ext:`,
  `dm:2026-02-30`) that fail closed to zero matches,
  near-miss operator names (`exts:pdf`, `modifed:week`) with
  a rewritten-query fix, marker-with-value (`empty:yes`),
  contradictory filters (disjoint `ext:` sets,
  `kind:file kind:folder`, empty size/date intersections),
  and the index term caps — each with a display-safe message
  and a usage hint.
- **Zero-result recovery planner**: ordered, strictly
  widening rewrites built only from the user's own tokens
  (fix/drop broken operators, drop negations, drop date/size
  then kind/ext/path filters, phrase to terms, OR-ify plain
  terms, words only, first word only), de-duplicated and
  bounded; relaxations are offered only on zero results.
- Honest limits: tested model only — overlay rendering of
  diagnostic/relaxation chips is integrator wiring, like
  `explain`; no synonym expansion or invented terms (typo
  suggestions remain `explain::suggest_corrections` over
  candidate titles); relative-date contradiction checks are
  shape-only, absolute dates only. AI-assisted (Muse).

### Files: atomic Replace + exact undo/redo (2026-12-22)
- **Replace no longer destroys the replaced item.** Copy/move
  Replace (sequential and parallel queue paths, plus
  `UndoStack::move_item` overwrite) stages the replaced item —
  or, for a folder merge, each overwritten child — in a sibling
  `.crabby-replaced-*` stash before overwriting. Undo restores
  the replaced item exactly and redo swaps the copy/move back;
  previously undo of a replace copy trashed the whole
  destination (including pre-existing merge extras) and the
  overwritten original was gone for good.
- **Folder-merge undo is surgical**: added entries are removed,
  overwritten children restored, extra pre-existing destination
  children untouched. Same-hardlink merge children are left
  alone. Type-mismatch Replace (folder onto file/link, file
  onto folder) now replaces instead of always failing.
- **Incomplete Replace rolls back**: a failed, partial,
  cancelled, or verification-failed replace restores the
  destination to its pre-operation state instead of leaving a
  half-merge. A tampered/occupied stash slot refuses undo
  without touching the destination, and the undo record is
  kept for retry.
- Honest limits: the stash is retained while the action is
  undoable (no automatic garbage collection yet, like trash);
  merge folder mode/mtime changes are not restored by undo;
  replace/merge actions are not journaled, so after a restart
  undo falls back to manual restore from the named stash;
  per-file conflict prompts inside a merge are still not
  offered (top-level prompt only, as Explorer).

### Backup: retention vs brute-force model, failed/incomplete, zoned buckets (2026-12-22, #851)
- **Failed/incomplete snapshots no longer displace usable
  ones**: `SnapshotMeta` gains `complete`; a snapshot that did
  not complete or failed verification never wins a
  daily/weekly/monthly/yearly bucket, a keep-last slot, or
  the newest slot ahead of a usable snapshot, so a streak of
  failed runs cannot thin away good history. Protections
  still win (pinned/locked/future/minimum-age), and when
  nothing usable exists the newest snapshot overall is still
  never pruned. Duplicate-id completeness conflicts merge to
  incomplete with an anomaly; kept incomplete snapshots warn
  (`incomplete-kept`).
- **Local-calendar GFS buckets**: new `plan_prune_in_zone`
  (plus zoned compare/project) buckets tiers by a
  `TimeZone` local calendar (fixed offset or US/EU DST), so
  evening backups count toward their local day/week/month
  across DST transitions; `plan_prune` remains UTC. Hostile
  zone offsets are refused by name and calendar math is
  i128-exact for timestamps up to `u64::MAX`.
- **Proven against an independent brute-force keep-set
  model**: 420 seeded generated histories (duplicate
  timestamps, clock skew, pins/locks, failed/incomplete,
  five zones, DST/month/year/leap anchors) agree on action
  and keep reasons; newest-usable and pinned always kept,
  asserted separately.
- Honest limit: the agent dry-run still reports on-disk
  manifests as complete/unverified (partial runs are the
  retention-integrity discard path, not listed snapshots),
  and no host surface passes a zone yet — zoned planning is
  library-level until a caller wires the user's zone.

### Browser: WebSocket protocol model (RFC 6455 client)
- **New `crates/crabby-browser/src/websocket.rs`**: the
  WebSocket surface was entirely absent (no framing,
  handshake, or JS API). This lands the protocol layer:
  WHATWG constructor URL rules (`http`->`ws`, `https`->`wss`,
  fragment/credentials refused, https-page `ws://` mixed
  content blocked except loopback), subprotocol token +
  duplicate validation, opening-handshake request build and
  101 response verification (`Sec-WebSocket-Accept` via
  audited RustCrypto SHA-1, upgrade tokens, unoffered
  subprotocol and any selected extension refused), frame
  codec with role masking rules and minimal length encoding,
  streaming decoder (hostile headers fail before payload is
  buffered), message reassembly (fragmentation sequencing,
  interleaved control, UTF-8 incl. split multi-byte
  characters, close-code/reason rules), and the connection
  state machine (`send`/`close` WHATWG rules,
  `bufferedAmount`, automatic pong/close echo, 1002/1007/1009
  failure codes). Masking/handshake keys come from the OS
  randomness source; no predictable fallback.
- **Honest gap**: no JS `WebSocket` constructor and no live
  socket wiring yet (synchronous interpreter; event delivery
  needs checkpoint integration plus a non-blocking
  transport), no `permessage-deflate` (no extensions
  offered), handshake redirects not followed. Tracked in
  `crates/crabby-browser/GAPS.md`.
- Tests: RFC 6455 section 1.3/5.7 vectors, length
  boundaries, hostile framing corpus, handshake validation,
  state-machine flows, deterministic roundtrip/mutation
  corpus.

### Calendar VTIMEZONE/JSCalendar depth: DST series, hostile TZIDs, named conversion losses (#827)
- Weekly series across spring-forward, UTC-form EXDATE, RDATE,
  gap/overlap event wall times, and floating/all-day EXDATE
  frames are now pinned by corpus tests alongside the existing
  18-zone VTIMEZONE / 19-zone JSCalendar round-trips.
- Fixes: a globally-defined TZID (`/America/New_York`, RFC 5545
  section 3.2.19) resolves to its IANA zone instead of staying
  offset-unresolved (unknown global TZIDs keep the marker
  verbatim); TZID on a VALUE=DATE is read as a floating calendar
  date with a warning instead of midnight-in-zone.
- JSCalendar conversion lossiness is named, never silent:
  descriptionContentType, locale, useDefaultAlerts,
  excludedRecurrenceRules, location coordinates/description,
  enclosure/extra links, participant comment/expectReply/name/
  extra roles, alert acknowledged state, and invalid excluded
  recurrence-override dates all report losses. recurrenceId /
  recurrenceIdTimeZone now map onto the local override identity;
  RDATE extra dates and fixed-offset zones ride vendor
  properties (`crabbyfiles.com:rdates`, synthesized VTIMEZONE
  definition) so Crabby round-trips are exact — other
  implementations ignore those properties and lose the extra
  dates / see only the offset name, a documented limit. An
  all-day event with a non-one-day duration no longer
  re-imports as exactly one day; showWithoutTime with a
  non-midnight start is kept as written and loss-named.

### Tasks: startup-entry parsing — hostile entries + dedupe (#853)
- **Commands are parsed for display, never executed**: new
  pure `parse_xdg_exec_command` (quoted/escaped program and
  arguments, field codes and `$VAR` flagged verbatim, shell
  metacharacters literal) and `parse_windows_run_command`
  (CommandLineToArgvW quoting, unquoted-path-with-spaces
  ambiguity flagged, `%VAR%` verbatim, `.lnk` flagged with
  target unresolved) in `crabby-task-manager::startup`, with
  credential-shaped arguments redacted whole-token (a quoted
  secret containing spaces no longer leaks past its first
  word). The Run-record parser/dedupe is a pure model; the
  registry and `StartupApproved` are still not read.
- **Deterministic dedupe regardless of input order**: XDG
  shadowing (user > earlier system dir > later, total-order
  tie-break) and Windows Run records per (scope,
  case-insensitive value name; same name in HKCU and HKLM
  both stay listed, conflicting duplicates resolve
  Disabled-first).
- **Malformed entries are shown, not hidden or guessed**:
  BOM/CRLF desktop files parse, `Hidden=TRUE` is honoured,
  an invalid boolean is named in the row with its fallback,
  `TryExec` is surfaced with existence honestly not checked
  (missing executables stay listed so they can be disabled),
  control/bidi characters in display fields are visibly
  replaced, and duplicate `OnlyShowIn` desktops collapse.
- 60+ corpus/hostile cases plus a seeded mutation sweep;
  `cargo test -p crabby-task-manager startup` green.
  Real-Windows retest still owed; no live Run-key reading.

### Files: reserved names with compound extensions (2026-12-20, #754)
- **Safe-name suggestions check the first-dot stem**: `CON.a.b`
  now becomes `CON_.a.b`, matching the filename audit's reserved
  device rule. Keep last-dot extension handling for truncation;
  cover the mismatch with a named regression test.
- **Truncation cannot expose a reserved first segment**: recheck
  the trimmed result, protecting a newly exposed device name
  within the byte and UTF-16 component budgets.
- **Deterministic adversarial name-audit tests** cover device
  spellings, Unicode and length boundaries, empty names and case
  collisions. All 512 seeded inputs now pass audit, including
  long extensions whose fallback stem must fit the component budget.

### Terminal: document shipped shortcuts (2026-12-20, #776)
- **Terminal README keybindings audited against code**: document
  the default bindings and override format, including
  fresh-shell reopen/duplicate behavior, active-tab find and
  secondary-pane closing. State the Windows punctuation-event
  limitation and the X11 bookmark-key layout verification gap.

### Files: folder-compare renames + duplicate byte-confirmation (2026-12-21)
- Folder compare now reports probable rename/move candidates:
  one-sided files with equal size and SHA-256 pair up
  deterministically (hashing one-sided files only when an
  opposite one-sided file shares their size), ambiguous
  buckets and case-only spellings are flagged, zero-byte and
  rename-plus-edit pairs are never claimed, and hash mode
  `Never` reports none. Sync planning is unchanged.
- A scan failure (unreadable folder, vanished entry) now marks
  the comparison truncated/partial instead of complete, so an
  unseen subtree never reads as identical and mirror deletes
  are refused from such a scan; `max_depth: 0` scans nothing
  and reports truncation honestly.
- The duplicate finder byte-compares full-hash groups before
  reporting them (streaming, stability-checked), so different
  content can never group even under a hash collision;
  unreadable/changed members are skipped, not grouped.

### Browser: URLPattern host canonicalization depth (#828)
- Hostnames canonicalize the way URL parsing does, in both
  patterns and concrete inputs: complete labels are
  percent-decoded, Unicode-lowercased and punycode-encoded
  (`münchen.de` = `xn--mnchen-3ya.de` = `m%C3%BCnchen.de`),
  ideographic dots map to `.`, WHATWG IPv4 forms
  canonicalize (`127.1`, `0x7f.1`, `2130706433` ->
  `127.0.0.1`; a numeric-ending host that is not valid
  IPv4 is rejected), and IPv6 literals canonicalize
  (`[0:0::1]` -> `[::1]`, IPv4 tail to hex pieces).
  Forbidden host code points in a hostname pattern are a
  constructor error.
- Per-component percent-encode sets now align between
  literal patterns and concrete URLs: pathname keeps `|`,
  search/hash keep `^|`, username/password fixed text
  encodes the userinfo set (`a@b` -> `a%40b`).
  Combining-mark (decomposed) group names parse as one
  identifier.
- Known gaps: IDNA is lowercase + dot mapping + punycode
  only (no full UTS #46 mapping/validation); a non-ASCII
  partial label glued to a group percent-encodes instead
  of punycoding; pathname-only string pattern without a
  base and IPv6 literals in constructor strings are still
  accepted where the spec throws.

### Mail: sync reconciliation depth (2026-12-21)
- UIDVALIDITY change now strips stale sync labels from copies
  filed into other local folders too (pending offline moves),
  clears their old-epoch modseq, and re-matches them by
  Message-ID under the new validity, so the move push proceeds
  against the new UID instead of failing forever while the
  import guard blocked the server copy. The folder modseq is
  never carried across a validity epoch, and never regresses
  within one validity.
- Flag records are modseq-ordered everywhere (QRESYNC,
  CHANGEDSINCE, header FETCH, IDLE events, conditional STORE
  adoption): stale/duplicate/out-of-order records no longer
  roll flags or the stored modseq backwards.
- Duplicate local copies of one UID all reconcile on
  expunge/VANISHED and flag refresh, instead of one copy
  resurrecting deleted mail. IDLE flag/VANISHED events only
  act on labels naming that folder under its synced validity,
  never on a bare UID shared with another mailbox.
- A previously synced mailbox missing from LIST is reported
  (`SyncReport::vanished_folders`) with local mail and sync
  state kept; duplicate LIST entries sync once; UID 0 in
  SEARCH is ignored; UID reuse inside one validity is
  detected by Message-ID on header-FETCH cycles and the old
  copy replaced. Mock-server tests only; real-server interop
  still owed (see `crates/crabby-mail/GAPS.md`).

### Office: text/date formula corpus and fixes (2026-12-21)
- Issue #848 corpus: 120+ pinned cases across
  LEFT/RIGHT/MID/LEN/UPPER/LOWER/PROPER/TRIM/SUBSTITUTE/
  REPLACE/REPT/FIND/SEARCH/VALUE/CHAR/CODE/UNICHAR/UNICODE,
  DATEVALUE/TIMEVALUE/EDATE/EOMONTH/DATEDIF and TEXT format
  codes, with exact error values and Unicode scalar
  length/index semantics documented (LEN of an astral
  character is 1, where Excel's UTF-16 count is 2).
- Fixes the corpus exposed: REPLACE and UNICHAR/UNICODE
  were missing; TRIM now collapses internal ASCII spaces
  only; LEFT/RIGHT/MID/FIND/SEARCH negative or past-the-end
  positions are #VALUE!; SEARCH wildcards match Unicode
  case-insensitively with an iterative matcher (hostile
  patterns cannot backtrack exponentially); SUBSTITUTE
  refuses over-cap expansions before allocating; VALUE
  reads currency/date/time text; DATEVALUE validates the
  calendar (no silent normalisation), uses the 1930-2029
  two-digit-year window and ignores a trailing time;
  TIMEVALUE accepts fractional seconds and a leading date;
  EDATE/EOMONTH before 1900 are #NUM! and Feb 1900 ends at
  serial 60; TEXT gains weekday/month names, minute-before-
  seconds, A/P, elapsed [h]/[m]/[s], scientific notation,
  trailing-comma scaling, conditional sections and General.

### Notes: Markdown round-trip + hostile link/escaping (2026-12-21)
- Canonical `blocks_to_markdown` serializer for the notes
  Markdown subset: parse -> serialize -> parse is stable and
  serialize is idempotent, pinned by a 40-case corpus plus a
  seeded fragment corpus and a truncation sweep (issue #849).
- Dangerous link/image schemes (`javascript:`, `data:`,
  `vbscript:`, `file:`, entity/control-obfuscated spellings)
  are neutralised to inert label text in inline, reference,
  autolink, inline-image and standalone-image forms; raw HTML
  stays literal. Reference links (`[a][ref]`, `[a][]`, `[a]`)
  resolve against capped definition lines; code spans and
  fences are run-length aware; escaped/nested link labels,
  huge titles, deep nesting and table-escaped pipes are
  bounded and round-trip. AI disclosure: LLM-only agent work
  (Chief lane 5).

### Contributor docs: app-table drift check (2026-12-21)
- Removed 18 closed seed-issue links from
  `docs/GOOD_FIRST_ISSUES.md` and tightened the offline
  README/manifest checker to reject duplicate or renamed
  app-table rows with specific errors. Thanks to
  Affan0786isOP (PR #857, LLM-only contribution as disclosed).

### Explorer search: query language, ranking, index freshness depth (2026-12-21)
- Negation now applies to every term kind (`!ext:pdf`, `!*.tmp`,
  `!content:x`, `!(a|b)`; `!a|b` negates one alternative), quoted
  phrases keep literal pipes and survive an unterminated quote,
  matching is Unicode case-insensitive, and empty/invalid operator
  values (`content:`, `ext:`, reversed ranges) match nothing
  instead of silently widening the query. Queries are capped
  (64 terms / 4096 chars per term / 64 phrase tokens) and duplicate
  terms collapse; the wildcard matcher is iterative, so hostile
  patterns like `*a*a*a*...b` no longer backtrack exponentially.
  Content inside an OR group never matches rather than reading as
  always-true; negated content excludes matching bodies in the
  in-memory index, the persistent index, and the agent search verb
  (same content-search permission gate).
- Ranking: OR groups score their best alternative, duplicate terms
  no longer double-count, prefix wildcards outrank contains
  wildcards, and far-future mtimes decay instead of pinning recency
  at the maximum.
- Freshness: the in-memory `SearchIndex` replaces same-path entries
  instead of duplicating them and gains `refresh_tree` (added /
  updated / removed reconciliation for changed, deleted, and
  renamed-away entries) plus `remove_path`/`remove_subtree`; a
  pruned incremental `FileIndex::update` now honours a changed
  junk-dir exclusion instead of resurrecting skipped subtrees.

### Browser: CSS selector/cascade depth (2026-12-21)
- Cascade layers are real: `@layer` named/anonymous/nested/
  dotted layers and order statements order the cascade before
  specificity (unlayered beats layered for normal style,
  `!important` reverses layer order, inline tiers preserved),
  including `@import ... layer(...)`/`supports(...)`/media
  conditions and layers inside style rules. CSS nesting works
  (`&` as `:is(parent)`, implicit descendant, leading
  combinators, nested `@media`/`@layer`/`@supports`, chunk
  order around nested rules).
- Selectors: full ident/string escape decoding (hex escapes,
  ident-start validation), namespace prefixes, repeated `#id`,
  forgiving `:is`/`:where` lists (an invalid selector still
  drops a whole style rule / throws in querySelector),
  pseudo-element placement/arity validation, strict An+B
  grammar plus `:nth-child(an+b of S)`, `:lang`, `:dir`,
  `:scope`, `:read-write`, `:defined`, `:open`,
  `:placeholder-shown`, fieldset/optgroup-aware
  `:disabled`/`:enabled`, whitespace-aware `:empty`, HTML's
  case-insensitive attribute-value list, and the column
  combinator (parses, never matches without column context).
  `:root` now matches the root element, not the `#document`
  wrapper; scoped querySelector binds `:scope` and sees
  ancestors, and document queries include the root element.
- Hostile stylesheets recover per spec: EOF closes blocks,
  stray `}`/`;`/CDO/CDC are skipped, comments are token
  boundaries (not whitespace), lookalike at-rules are skipped
  whole, `!important` spacing/escape variants parse and
  trailing junk drops the declaration, and at-rule/selector
  nesting stays capped without stack overflow.
- Honest limits: `@scope` and `@starting-style` blocks are
  skipped, named namespaces never match (no `@namespace`
  registry), `revert-layer` still approximates as `inherit`,
  and layers declared inside a false `@supports` do not
  register their order.

### Mail: local filter/rules engine depth (2026-12-21)
- Case-insensitive matching is Unicode case folding (`ß`/`ss`,
  final sigma, ligatures) across contains/is/starts/ends/glob
  and tag identity; filter regex folds per character (Sieve
  keeps `i;ascii-casemap`). Glob gains `\*`/`\?`/`\\`
  escapes for literal metacharacters.
- Stop-processing action truncates the rest of its own rule
  (validation warns the tail is unreachable); recipient
  conditions see To/Cc/Bcc; body conditions scan safe text
  from HTML-only bodies; `AttachmentSizeAtLeast(0)` requires
  an attachment; sender-domain matching rejects no-`@`/empty-
  local/empty-label addresses and accepts a trailing root dot.
- Dry-run/apply consistency: moves to Sent/Outbox are refused
  in both, tagging at the 64-label cap reports failure instead
  of fake success, an over-limit (>256) rule set runs nothing,
  and only later duplicates of a rule id are skipped.
- Conflict analysis covers any priority (later rule wins,
  named), folded duplicates, boolean/auth/attachment/negation
  contradictions, and reachability that ignores invalid or
  disabled stop rules and recognises Any-mode always-true
  conditions. JSON import refuses wrong-typed fields instead
  of silent defaults and round-trips extreme integers.
  Explanation details are sanitised/bounded against bidi and
  control-character spoofing in attachment names and labels.
- Honest limits: header conditions still see only stored
  headers; regex folding cannot expand `ß` to `ss`; conflict
  overlap is a labelled heuristic, not a proof.

### Store: update/rollback depth — channels, rollout, recovery (2026-12-21)
- Stable-channel devices are never offered a prerelease
  candidate (`PrereleaseOnStable`), whatever channel the
  manifest claims; beta/nightly/custom opted in. Entitlement
  channel resolution likewise filters prereleases for stable
  (a lower stable release still resolves over a higher
  prerelease). Version-ordering hostile chain pinned by test
  (semver precedence, numeric-vs-alphanumeric identifiers,
  build-metadata/leading-zero/overflow spellings refused).
- Staged rollout fails closed at every evaluator: partial
  wave with no device/install id defers by name (never
  bucket-the-empty-id), and a rollout percent over 100 defers
  instead of clamping to everyone. Security/revocation
  escapes still bypass the wave, never entitlement/channel.
- Rollback planning re-validates even a "verified" manifest
  (zero size, malformed hash, plain-http URL, rollout over
  100, duplicate app ids refuse as `ManifestInvalid` before
  any download), canonicalizes the pinned hash to lowercase,
  and names a prerelease rollback target in warnings. The
  unified update plan likewise blocks on an invalid manifest,
  an invalid policy wave, or duplicate installed rows.
  Detailed rollback names signature refusal before the
  downgrade-across-schema block (both fail closed).
- Interrupted-update recovery: journal refuses zero-size pins
  and absurd start stamps; artifact verification refuses
  symlinked app/version directories; when the new artifact
  is corrupt and the previous version's artifact is
  missing/corrupt/markerless too, recovery reports
  `RolledBackPreviousMissing`, clears the partial install,
  and marks the app not installed (reinstall required)
  instead of claiming a rollback to bytes that are not there.
- Honest limits: planning/policy/recovery only — no real
  signing, store submission, or hardware proof in this slice;
  previous-version usability is marker self-consistency
  (unsigned), the same bar as the library audit.
  AI-assisted (Muse, chief lane 4).

### Shell: window/taskbar model depth, hostile snapshots (2026-12-21)
- Window grouping: app ids canonicalize like pin ids across
  taskbar groups, Alt-Tab ByApp tiles and the pinned/running
  merge (padded reports fold into their pin, no second
  button); windows with no app id are separate orphan groups
  instead of one phantom app. Exactly one focused
  window/button wins (first MRU report), a focused-but-
  minimized report restores on click instead of minimizing,
  and the focused window/button is never also urgent.
- Alt-Tab/MRU: duplicate window ids are one window (first
  report) in every order/grouping, duplicate/closed MRU ids
  collapse, live windows missing from the MRU append in
  snapshot order, minimized windows stay reachable and
  commit restores them, grouped quick-switch skips the tile
  containing the focused window, and committing an orphan
  window (missing monitor/workspace) refuses instead of
  focusing an invisible window. Orphan tiles no longer claim
  to be on all workspaces.
- Virtual desktops: moving the focused window to a hidden
  workspace repairs focus to the most recent visible window
  (the user stays; sticky windows keep focus); deleting a
  workspace re-homes sticky windows and gives each affected
  monitor a distinct unshown workspace when one exists;
  switching to a workspace shown on several monitors swaps
  one and re-homes extras instead of duplicating; a monitor
  added with a stale workspace id falls back to a real one.
- Pinning persistence: pin records use strict escapes
  (foreign escapes drop the line, trailing fields ignored
  for forward compatibility),
  duplicate/junk prefixes cannot hide later pins within a
  bounded scan, first occurrence fixes order, and prune
  canonicalizes installed ids. AI-assisted (Muse, chief
  lane 5). Real compositor/hardware proof still owed.

### Explorer: session/tab restore + navigation history depth (2026-12-21)
- One shared history model (core `history_navigate`/
  `history_step`) for live tabs and restore: branch truncation
  after Back, same-folder dedupe, 50-entry cap (the live
  history previously grew unbounded), end-clamping steps.
  Normalize remaps the cursor over collapsed duplicates and
  dropped empty/oversized entries (previously the cursor could
  land on the wrong folder) and trims a window around the
  cursor.
- Session format v2: locked tabs (refuse single/bulk close,
  navigation away opens a new tab; duplicates do not inherit
  the lock) and per-tab view state (sort spec, group-by,
  collapsed groups, view mode, show-hidden, scroll offset,
  selection) persist and restore. v1 files still parse; v1
  readers ignore the new keys; newer versions parse
  best-effort by known keys (`Session::declared_version`).
- Hostile/corrupt recovery: BOM/CRLF files, truncated tail
  (only the incomplete section lost), duplicate keys
  last-wins, empty-path tabs dropped (duplicate tabs on one
  folder kept), scattered pinned tabs stable-partitioned with
  the active index remapped, title control/bidi stripping,
  parse-time collection bounds, non-UTF8 preserved as
  `.corrupt-backup`. Dead folders are pruned from restored
  and reopened-closed-tab history with cursor remap instead
  of substituting home or stranding the user.
- Honest limits: no lock/unlock toggle in the tab UI yet
  (locked state arrives via session restore; close refusal
  explains itself in the status bar), sort/group remain
  per-folder live (per-tab copies restore the arrangement),
  multi-window session save is last-writer-wins, and
  real-Windows restore proof is still owed. AI-assisted
  (Muse, chief lane 1).

### Browser: redirect chains, cookie jar, HTTP cache depth (2026-12-21)
- Redirects: hop cap 5 -> 20 (fetch spec; SSO chains), method
  rewriting per spec (303 non-HEAD -> GET, 301/302 only POST ->
  GET so PUT/PATCH/DELETE keep method+body, 307/308 preserve),
  entity headers dropped with the body, Authorization/
  Proxy-Authorization/Range/If-Range stripped cross-origin,
  fragment inheritance, cached permanent redirects followed
  through the same guards as network hops.
- HTTP cache: cacheable statuses beyond 200 (203/204/300/301/
  308/404/405/410/414/501; permanent redirects retained
  heuristically, capped 24h), repeated Cache-Control/Vary lines
  combined (a second `no-store` line now counts), quoted/
  field-name directive forms, Age/Date corrected-age freshness,
  invalid Expires already-expired, heuristic freshness capped
  24h, fragment/default-port/host-case cache-key normalization,
  304 merge strips hop-by-hop headers and honors no-store.
  Fixed: authorized GETs were cached (store always passed
  no-authorization) -- they are now neither served from nor
  stored in cache. Unsafe-method invalidation now also covers
  redirect responses and same-origin Location/Content-Location
  (POST -> 303 -> /home refetches /home).
- Cookies: replacement keeps creation order, insecure origins
  cannot shadow/delete a Secure cookie under another path,
  token-only cookie names, strict Max-Age grammar, trailing-dot
  Domain, impossible Expires dates rejected (31 Feb) with
  two-digit years in every HTTP-date shape, crafted profile
  cookie files revalidated on load.
- Honest limits: no multi-variant Vary keys, no stale-while-
  revalidate/stale-if-error or fetch() cache modes, no
  schemeful same-site or Lax POST grace, real-Windows network
  proof still owed. AI-assisted (Muse, chief lane 2).

### Calendar: recurrence/timezone hostile depth (2026-12-21)
- `RECURRENCE-ID;RANGE=THISANDFUTURE` is implemented end to end
  (previously imported as a single-occurrence override with a
  warning, so later occurrences kept the old series fields): the
  tail component replaces the named occurrence and every later
  one, may carry its own RRULE, round-trips through ICS export
  and the local store, and a cancelled tail cancels the rest of
  the series. `THISANDPRIOR`/unknown RANGE values still warn and
  import as single overrides. Store-level occurrence expansion
  now suppresses master occurrences replaced by any override
  component (single, cancelled, or future tail) even when no
  synthetic EXDATE exists — separate CalDAV resources / iTIP
  components no longer double-show — and suppressed occurrences
  do not fire reminders. Detach/cancel/split refuse (fail
  closed) on occurrences a future tail already covers.
- Timezone fixes: `GMT`/`Etc/GMT` no longer alias
  Europe/London (GMT never observes DST; summer times were an
  hour off); the whole `Etc/GMT±n` family resolves as fixed
  offsets with IANA's inverted sign, range-bounded. Windows
  TZIDs (`Eastern Standard Time`, `GMT Standard Time`, ...)
  resolve through the embedded DST table on ICS import and in
  Microsoft Graph parsing instead of staying unresolved/floating.
- Reference-checked hostile corpus (python-dateutil/zoneinfo):
  Feb 29 / Jan 31 / BYYEARDAY ±366 / 5th-and-53rd weekday rules
  skip never clamp, BYSETPOS past a short period, COUNT with
  EXDATE/RDATE interplay, UNTIL inclusive to the second,
  all-day UNTIL/EXDATE boundaries, and DST gap/overlap in
  Lord Howe (30-minute), Chatham (+12:45), Sydney, Auckland,
  and St John's. Invalid dates (Feb 30) are rejected, not
  clamped. The corpus also caught and fixed: Chatham's
  transition clock (02:45/03:45, not mainland 02:00/03:00) and
  YEARLY `BYDAY`/`BYMONTHDAY` without `BYMONTH` expanding only
  over DTSTART's month instead of the whole year (ordinal
  `BYDAY=53MO` produced nothing after DTSTART). AI-assisted
  (Muse, chief lane 3).

### Backup: encrypted snapshot envelopes v2 (2026-12-21)
- New `.crabenc` v2 envelope format (`crates/crabby-backup/src/envelope.rs`):
  random per-envelope data key wrapped into a password slot
  (PBKDF2-HMAC-SHA256 + HKDF) and an optional recovery-key slot
  (256-bit key, checksummed base32, shown once, never stored;
  fingerprint safe for a recovery kit). Payload stays chunked
  ChaCha20-Poly1305 with the immutable core header as AAD.
- Password rotation and recovery-slot add/replace/remove are
  header rewrites (payload bytes verbatim, recovery slot preserved
  byte-for-byte, wrong old credential leaves the file identical);
  `reseal_envelope` rotates the data key itself after suspected
  compromise. Authenticated metadata binds snapshot id, job id and
  manifest SHA-256; sealed snapshot bundles cross-check the
  manifest against that metadata before import.
- Hostile coverage: tamper in every header/slot/chunk region, KDF
  downgrade, truncation at every boundary, trailing data, chunk
  reorder, cross-envelope splice (same password), recovery-slot
  stripping, attacker slot replacement, wrong password/recovery
  key, metadata canonical strictness, v1/v2 cross-refusal, and
  real snapshot seal/open fidelity with verify-healthy import.
- Honest limits: library API only (no GUI/CLI/agent wiring yet),
  snapshot folders/chunk store stay plain, metadata is
  authenticated but readable without a credential, PBKDF2 is not
  memory-hard. v1 exports remain readable. AI-assisted (Muse,
  chief lane 4).

### Settings: display scaling + accessibility propagation depth (2026-12-21)
- Display scale model completed: named presets 100/125/150/175/200%
  (slider steps no longer carry a 0 sentinel), exact integer
  edge-based logical/physical conversion (half away from zero;
  adjacent windows share physical edges at fractional scales),
  DPI per preset, hostile stored percents clamped for geometry
  while validation still reports them, 175% recommendation tier.
- Mixed-DPI window placement: monitor ownership by largest
  overlap (primary tie-break, nearest-centre rescue for stranded
  windows), move-between-monitors preserving logical size and
  relative position, clamp-inside with title-bar pinning for
  oversized windows, physical/logical rect conversion and
  scale-change suggested rects. Display config parse hardened:
  duplicate keys first-wins, BOM, canonical monitor ids, monitor
  cap, position clamp + validation bound, NaN gamma refused.
- Accessibility: high-contrast palettes now replace every theme
  token (pressed/accent states, focus ring, divider, disabled
  text, shadow previously leaked from the base theme); reduced
  transparency opaque-ifies pressed/divider; host-side flips
  (OS high contrast / reduce motion / text scale) propagate via
  a resolved-settings diff instead of reporting "no change";
  high contrast forces an always-visible >=2px focus ring;
  host text-scale 0 means "no report"; follow-system config is
  line-order independent. AI-assisted (Muse, chief lane 5).
  Honest limits: model-level only — real Windows per-monitor-v2
  and Wayland fractional-scale hardware proof still owed.

### Explorer file operations: conflict/progress semantics depth (2026-12-21)
- Folder-into-folder copy is a merge under Fail/Skip/Overwrite
  (policy decides conflicting files inside; Rename keeps both
  trees), instead of Skip/Fail abandoning the whole subtree.
  Keep-both naming never clobbers a broken symlink and increments
  an existing ` (n)` counter. Copy reports count only landed
  files/bytes, not skipped items or partial failed bytes.
- Cross-volume move (sequential and parallel queue) preserves
  symlinks as links and in-tree hardlinks as hardlinks, like a
  same-volume rename; overwrite-copy onto another link to the
  same inode is a no-op. Windows hardlink identity is not yet
  detected, so pairs copy independently there.
- Pause/cancel now land between delete items, trash copy chunks,
  and verification hash chunks; sequential verification matches
  the parallel engine (merge leftovers pass, missing fails,
  folder links verify as trees). Parallel planning treats
  case/normalization-colliding destination names (NFC/NFD, ß,
  ligatures) as duplicates and runs them sequentially.
- Honest limits: conflict prompts are still per top-level item
  (no per-file prompt inside a merge yet); real Windows/macOS
  hardware proof for link/hardlink paths is still owed.

### Browser: HTML form semantics depth (2026-12-21)
- Constraint validation aligned to spec: WHATWG email grammar
  (no domain dot required), HTML floating-point grammar for
  number/min/max/step (invalid step falls back to the default,
  step base is min else default value, week step counts weeks),
  strict temporal grammar (fixed-width fields, week-53 years),
  value sanitization before validation/submission (email/url
  whitespace, text newline stripping, invalid number/date
  empty, color/range never suffer constraints), length limits
  dirty-only and counted in UTF-16 units, bad-input reported
  only for edited values, required select placeholder rule.
- Form data: `dirname` direction entries, hidden `_charset_`
  submits UTF-8, CRLF normalization for every entry name/value,
  file names submitted as basename only, caller multipart
  boundaries validated against header injection, submitter
  overrides only from a real enabled submit button, enumerated
  attributes (`type`/`method`/`enctype`) no longer trimmed.
- Reset/defaults: per-control `default_value`/`default_checked`/
  `default_selected` plus `Form::reset()`; `dirty` tracking on
  shell edits. Label association: `id` + associated `<label>`
  texts (`for=` first-id-wins, wrapping, nested labels, hidden
  inputs not labelable) on every control. `dir=auto` inherits
  direction rather than resolving content bidi (documented).
  AI-assisted (Muse, chief lane 2).

### Mail: MIME/message-format hostile corpus (2026-12-21)
- New corpus (`crates/crabby-mail/tests/mime_hostile_corpus.rs`,
  15 tests) over RFC 5322/2045-2049 parsing+generation round
  trips, and the gaps it found are fixed: group addresses
  (`Team: a@x, b@y;`, empty `undisclosed-recipients:;`) and
  comments in address lists/`From:` now parse; bare CR is a
  header/multipart line break (no smuggled-header
  disagreement); Content-Type CFWS/comments and
  token/token validation; Content-Transfer-Encoding comments;
  `multipart/digest` parts default to `message/rfc822`;
  Content-Disposition filename wins over Content-Type name;
  charset label aliases (`latin-1`, `cp819`, `ms1252`,
  `iso-8859-1:1987`, ...) and UTF-8 BOM stripping;
  quoted-printable transport-padding decode plus a QP
  encoder used on compose/.eml export when a body line is
  over-long or carries trailing WSP/controls.
- Generation hardening: ASCII display-name specials are
  quoted (`"Doe, John" <...>`), unfoldable subject/extra-
  header tokens and non-ASCII extra-header values are
  encoded-words, extra headers may not spoof
  Received/Authentication-Results/DKIM/ARC/Resent-*,
  U+2028/U+2029 injection is refused, Message-ID must be
  exactly one angle pair, a body quoting the predictable
  MIME boundary lengthens the boundary instead of refusing
  to send, Autocrypt folding cannot slice mid-char, and
  .eml export validates attachment content types, emits
  RFC 2231 filenames, one Content-Type per part, and a
  single unspoofable Message-ID.
- Honest limits: offline corpus only — real-server
  (IMAP/SMTP) interop and other-client .eml import are
  still owed; multi-byte charsets (Shift_JIS/GB18030/EUC)
  still fall back to lossy UTF-8; quoted local parts and
  domain-literal addresses are still refused; duplicate
  singleton headers (two `From:`) still read first-wins.

### Backup retention/scheduling + restore-point integrity (2026-12-21)
- Retention planners agree on "newest": future-dated snapshots no
  longer displace daily/weekly/monthly tier winners or consume
  keep-last slots in the GFS planner or the simple retention
  executor (the full retention planner already excluded them);
  duplicate/empty snapshot ids are keep-wins and never emitted
  for pruning; simple retention sorts its input instead of
  trusting catalog order. Seeded model tests pin GFS thinning,
  retention invariants, and schedule `next_after` against naive
  spec/minute-stepping models; invalid schedules fail closed
  (`None`) instead of computing a run time from non-clock numbers.
- Interrupted backups are visible and discardable:
  `list_partial_snapshots` / `discard_partial_snapshots`
  (lock-held, real directories with well-formed partial names
  only, symlinked/malformed refused, optional minimum age,
  history recorded). Discard is the resume path -- ingested
  chunks stay in the store and the next backup reuses them; a
  partial manifest is never promoted. `catalog_consistency`
  names chain issues, partials, unparseable and
  symlinked/non-directory entries; after a prefix prune the
  oldest remaining parent is the expected warning. The
  retention executor refuses to prune through a duplicate id,
  a directory/manifest mismatch, another job's manifest, or
  the newest snapshot.
- Restore to a non-empty target: a directory/non-regular entry
  where a file belongs and a file ancestor are named conflicts
  in the plan (Fail under Overwrite/FailOnConflict, Skip under
  SkipExisting/KeepNewer, Rename under KeepBoth) instead of
  failing mid-restore; KeepBoth renames never land on another
  manifest entry's destination. Execute preflight hash-verifies
  every chunk and legacy source before any write, so a corrupt
  (including same-size) or missing chunk refuses the whole
  restore with no partial tree; duplicate landing destinations
  in a fabricated plan refuse. Verify classifies missing vs
  corrupt chunks exactly when both are present.
- Honest limits: partial discard is explicit (no daemon
  auto-discard), age gating trusts directory mtime, GUI/CLI/
  agent surfaces for partial/catalog reports are not wired yet,
  and real Windows/macOS restore/retention proof is still owed.
  AI-assisted (Muse).

### Task Manager: canonical process-tree model (2026-12-21)
- One model (`proctree`) now decides what a flat snapshot means
  as a tree for every consumer — tree view, subtree/rollup
  accounting, ancestor chains, health findings, agent guards
  and end-tree plans previously each re-derived it and could
  disagree on hostile snapshots. Rules: first row per pid wins
  (duplicates never double-count CPU/RSS or appear twice),
  pid 0 dropped, and a parent link to a pid reused by a
  process younger than the child (Linux start-time check) is
  severed — the child is an orphan/root, so ending the reused
  pid's tree can no longer sweep in an unrelated older process.
  Unknown start times (Windows/macOS samplers) keep the link.
- End-task safety: protected rows (kernel/system parentless
  processes and Windows critical processes such as
  `lsass.exe`/`csrss.exe`/`smss.exe`, by name) are refused by
  the GUI kill, the agent guard, and end-tree plans (root or
  any descendant) with a clear reason, instead of a failed
  `taskkill` after confirmation. A user process borrowing a
  critical name only protects itself.
- CPU sort is a total order with hostile values: NaN counts
  as 0 and infinities clamp, instead of NaN comparing equal
  to everything (non-transitive comparator).
- Verified by a deterministic hostile-snapshot corpus (300
  generated snapshots with duplicates, cycles, orphans,
  self-parents, pid 0, reused parents) checked against a
  naive reference model for tree shape, descendant counts,
  subtree CPU/RSS/thread aggregation, ancestor chains and
  children-first end-tree ordering, plus sort/filter
  stability across every key. Real-Windows process proof
  (critical-process refusal, start-time availability) still
  owed; no process was signalled by the new tests.

### Performance: sluggish suite apps (2026-12-21)
- Frame cost was dominated by per-pixel SDF rasterization:
  every hover repaint re-rasterized the full-window background
  scene and every card/button interior. Painter now uses
  analytic span interiors (SDF only on AA edges), ring-band
  borders, scanline polygon fill, and a cached-layer path;
  platform coalesces mouse-move/resize bursts and Windows
  present skips identical frames. Fast paths are pinned
  bit-identical to the old rasterizer by test. Headless frame
  bench (1280x820, this VM): ~990ms -> ~17ms Light/Dark,
  Glass ~65ms (blur remains the next step). Real-Windows
  smoothness retest still owed.

### Search reference tests (#822)
- Search: check 60 unit conversions and eight compound calculations
  against reference values, and reject a nonsense unit in both quick
  answer paths (#822, tests only).

### Browser TLS on Windows: native ROOT certificate store
- Fix for the v0.2.0 real-Windows failure where every HTTPS page
  (e.g. google.com) failed with "no system CA bundle found (set
  SSL_CERT_FILE)": `foundation::tls_client::RootStore::from_system`
  only looked at `$SSL_CERT_FILE` and Unix PEM bundle paths, none
  of which exist on Windows. On Windows it now loads trust
  anchors from the OS `ROOT` certificate store (local-machine +
  current-user, merged and deduplicated) via hand-declared
  CryptoAPI (`crypt32`) FFI — no new dependency, no embedded
  roots. `$SSL_CERT_FILE` still wins on every platform; Unix
  bundle paths remain a later fallback. Because browser, mail,
  calendar, widgets, and the quarantined rustls prototype all
  load roots through this one path, they all gain the fix.
  Honest limit: a Microsoft Trusted Root Program root Windows
  has not yet cached in `ROOT` (it downloads some on demand
  during its own chain building) is not enumerated until cached.
  Real-Windows verification still owed.

### Mail: blank white window on launch fixed (2026-12-21)
- Crabby Mail's event loop gated painting on background changes
  only (sync/poll results, pending sends). On a fresh launch --
  demo mailbox, no configured account -- all of those are false,
  and window events never marked the frame dirty, so no frame was
  ever presented and the window stayed blank white (reported on
  the v0.2.0 standalone Windows build; other apps painted their
  first frame unconditionally). The loop now paints the first
  frame unconditionally and repaints on any window event, like
  Crabby Calendar; an unhandled key no longer cancels a pending
  paint, and `present` receives the framebuffer's real (non-zero)
  size. Regression tests pin the fresh-launch paint decision and
  assert the first-frame scene is non-blank in Light/Dark/Glass.
  Real-Windows retest of a rebuilt standalone is still owed.

### UI library quality pass: neutral OS design system (2026-12-21)
- **Palette**: suite chrome moves from navy/cream/orange-everywhere
  to neutral WinUI/Explorer layering (Light: #f3f3f3 mica chrome,
  #f9f9f9 nav, white content; Dark: #202020/#2b2b2b/#272727
  charcoal; Glass: neutral frost over a deep neutral gradient,
  reading surfaces opaque). Crab orange is reserved for primary
  actions, selection and focus. New tokens: `accent_ink` (accent
  as AA text, split from the accent fill), `focus`, `divider`,
  `disabled_ink`, `shadow`; `ui::Theme` gains `control_pressed`,
  `accent_hover`/`accent_pressed`, `focus_ring`, `divider`,
  `text_disabled`, `shadow`. Every text ink now meets WCAG AA on
  every resting surface in all three themes (pinned by test);
  previously Light faint text measured 3.2:1 and white on the
  accent gradient top 3.6:1.
- **Materials**: flat fills + hairline strokes everywhere; the
  per-panel gradients, white top sheens, card shadows and orange
  hairlines are gone. Buttons are flat with a stronger bottom
  stroke, fields get a WinUI accent underline when focused,
  segmented controls raise a quiet card segment instead of an
  orange pill, dialogs keep the only real shadow. Radius scale
  4/6/8/12, title bar 48px, status bar 28px, integer type scale.
  App windows no longer paint a wallpaper scene under content.
- **Text**: emphasis uses a real semibold/bold system face
  (`load_ui_font_semibold`) instead of double-striking the
  regular face; bold labels are measured/fitted in the drawn
  weight. Font discovery prefers Segoe UI on Windows and SF on
  macOS, and never picks a medium/semibold face for body text.
- **Widgets**: `ui::Button`/`TextField` paint the same rounded
  flat control material instead of square fills. Notes' forked
  chrome (hardcoded white-on-navy title/sidebar/status) migrated
  to the shared tokens; nav selection is soft tint + accent bar.

### Browser: DOM event-dispatch ordering depth
- WHATWG DOM dispatch vectors (AI-assisted, Muse Spark):
  capture from the global node through ancestors, target
  listeners in registration order, bubble back up;
  `stopPropagation` in capture now stops before the target
  (same-node listeners still run), `stopImmediatePropagation`,
  legacy `cancelBubble`, one shared event object with
  `eventPhase`/`currentTarget`/`composedPath()` (empty after
  dispatch), and per-type bubbles/cancelable tables (focus/
  scroll/mouseenter do not bubble; input/change/scroll
  cannot be canceled).
- Listener registration depth: duplicate registrations
  ignored, `removeEventListener` matches capture and never
  removes `on*` property handlers, removal/addition during
  dispatch follows inner-invoke snapshot rules, `once`
  listeners are removed before invocation, `passive`
  listeners cannot `preventDefault`, the `signal` option
  removes on abort (already-aborted registers nothing,
  non-signal throws), and `handleEvent` listener objects
  work. Detached `createElement` nodes are their own
  propagation root instead of leaking onto window.
- Synthetic dispatch: `dispatchEvent` on elements,
  document, and window/global reuses the script's event
  object (init bubbles/cancelable/composed, `CustomEvent`
  detail, untrusted), returns false exactly when a
  cancelable event was prevented, and hostile inputs fail
  explicitly (non-Event argument TypeError, re-dispatch
  while dispatching InvalidStateError instead of unbounded
  recursion, non-callable listener TypeError). Honest
  limits: window/document share one merged global listener
  node, and there is no shadow DOM yet, so no retargeting.

### Browser: URLSearchParams + Fetch Headers/Request-init spec depth
- WHATWG URL/Fetch spec vectors (AI-assisted, Muse Spark):
  urlencoded parse/serialize edge cases (invalid percent/UTF-8
  to U+FFFD, `;` not a separator, encode set incl. `~`/`*`),
  header normalization/combining/sort-and-combine iteration,
  `getSetCookie`, live FormData/URLSearchParams iterators,
  method normalization (PATCH/custom keep case), and hostile
  inputs failing explicitly.
- Fixes the vectors exposed: header names/values are now
  validated (token names, no CR/LF/NUL/>U+00FF values, no
  silent trimming); Headers guards implemented (request /
  response / request-no-cors -- forbidden headers such as
  Cookie/Host/Content-Length/Sec-*/Proxy-* are dropped and
  never sent by fetch); missing-argument and pair-length
  TypeErrors; `has`/`delete` value argument only for
  URLSearchParams; Request/Response/fetch init validate
  method (CONNECT/TRACE/TRACK forbidden), mode/credentials/
  cache/redirect/referrerPolicy enums, GET/HEAD body ban,
  null-body statuses, and statusText; Request inherits and
  clones mode/credentials/cache/redirect/referrer/keepalive/
  integrity/signal; URLSearchParams/FormData bodies set their
  Content-Type on Request/Response as fetch already did.

### Settings schema versioning + Notes causal merge (Chief lane 5)
- Settings: `meta.schema_version` (current 1) gates
  `settings.toml`. Pre-versioning (v0) files migrate in place:
  legacy shell-era aliases (`personalization.theme/accent`,
  `appearance.density_preset`, `display.scale_pct`,
  `accessibility.text_scale_pct/reduce_motion/large_cursor`,
  `power.plan`, `update.auto`, `time.language`) fill canonical
  keys only when absent and exactly valid; canonical wins,
  invalid aliases are never laundered, legacy/unknown keys are
  preserved, migration is idempotent. Future or malformed
  schema versions and corrupt/unreadable/non-regular files fail
  closed: defaults in memory (`schema_blocked`), the original
  is preserved, and save refuses to overwrite it (re-checked at
  save time). `apply_to_config` stamps the version but never
  downgrades a future stamp.
- Notes sync: three-way merge now honours causal dominance —
  when one side's vector clock strictly dominates the other's
  (both present), the dominated record is an ancestor and the
  dominating side pushes/pulls (including deletes) instead of
  manufacturing a conflict copy. Concurrent, equal, or empty
  clocks still conflict; timestamps never pick a winner.
  Conflict-copy re-apply dedupe compares the full content hash
  (tags/pin/reminder/attachments), so a same-name/same-body
  remote version with different metadata inserts instead of
  being silently dropped.

### Files: batch-rename + undo journal depth (chief lane 1, AI-assisted)
- Undo/redo/recovery now assess rename-like journal steps
  jointly as a mapping instead of per-step: swaps, chains, and
  cycles (both/middle names occupied) no longer read as
  ambiguous manual-review, and their inverse/forward moves are
  ordered and staged through temp names like the planner.
  Genuinely indistinguishable states (pending swap, both names
  present) still fail closed to manual; recorded step states
  break occupancy ties, with `Undone` transactions reading
  `Done` steps as currently reversed so redo of a swap works.
- Name collision keys are canonical-equivalence keys (new
  `unicode_norm` module: Unicode 15.0 canonical decomposition,
  combining-class ordering, Hangul, case folding beyond
  lowercase): NFC vs NFD, combining-mark order, final sigma,
  micro sign, and long s spellings now collide in the batch
  planner, preview analysis, and journal assessment, matching
  APFS/NTFS; normalization-only renames stage like case-only.
- Pattern batch rename (`rename.rs`) no longer flags chain
  targets that are another row's moving source as conflicts
  (a1->a2, a2->a3 executes), flags duplicate sources in
  preview, and rejects superscript reserved names
  (COM\u{b9}..COM\u{b3}, LPT\u{b9}..LPT\u{b3}).
- Seeded generated tests: 300 random rename mappings vs a
  naive no-overwrite model, 40 random permutations through
  execute + journal undo + redo with content checks, hostile
  journal truncation/byte-flip decode failing closed.

### Office + Store: round-trip hostile depth, sealed own formats (chief lane 4)
- Office own formats are now sealed v2 (`CRABDOC 2`,
  `CRABSHEET 2`, `CRABWORKBOOK 2`, `CRABDECK 2`): an
  `end|<lines>|<checksum>` terminator makes any truncation
  or mutation fail explicitly instead of loading as a
  shorter, different document. Legacy unsealed v1 files
  still load. The `CRABSHEET` reader is now strict like
  Writer/Slides (unknown records, bad addresses defaulting
  to A1, duplicate cells, `NaN` column widths and orphan
  records are refused), and a filter top/colour/dynamic
  record no longer replaces the whole filter column, losing
  its allowed values and custom criteria. Whitespace-only
  slide shape text survives `.pptx`/`.odp` import.
- Seeded generated-document round-trips across all six
  package formats plus the own formats, package truncation
  sweeps, and mutation sweeps that must never panic
  (`crates/crabby-office/src/roundtrip.rs`).
- Store install journal: canonical decode only (exact field
  order, LF-terminated; truncation/reorder/CRLF refused),
  `begin_install` creates the journal no-replace (hard-link)
  so concurrent begins cannot overwrite each other, and an
  exhaustive recorded-state x artifact recovery matrix
  test pins roll-forward/roll-back/refusal + idempotence.

### Files: folder-compare + duplicate detection vs naive model (#826)
- Model/property tests: 120 generated tree pairs vs a naive
  classification model (Always/WhenSizeMatches/Never hashing,
  same-size-different-bytes, case-only spellings, empty
  files/dirs, type conflicts), 150 generated duplicate-candidate
  sets vs a naive content model, and 25 generated on-disk trees
  for the duplicate finder. Symlink policy pinned: links inside
  a tree are compared by target and never followed; duplicate
  finder never follows or counts links, including a linked root.
- Fixes the model exposed: cross-side case-only spellings
  (`Case.txt` vs `case.txt`) are reported and sync planning
  conflicts them in every mode instead of copy-then-delete
  destroying the survivor on case-insensitive volumes;
  `Always` hashing now covers right-only and type-conflict
  files; a hash failure never reads Identical; symlink mtimes
  drive update/two-way planning; an empty folder at the depth
  bound no longer claims truncation; non-UTF-8 names mark the
  scan partial instead of lossy-merging entries.
- Duplicate planner: proven-distinct pending copies are no
  longer provisional deletes (jointly-possible set only),
  provisional keeper prefers a known-hash anchor that can
  duplicate another member, duplicate-path ties resolve
  input-order-independently, extended-length Windows system
  paths (`\\?\C:\Windows`) are system paths, and keeper
  mtime ranking is exact at i64 extremes. Finder: deterministic
  walk/group order regardless of root order, unreadable folders
  reported as skipped, cap counts only new files, partial hash
  refuses changed files, wasted-byte and cleanup reclaim sums
  saturate.

### Browser: URLPattern spec vectors + semantics fixes (#828)
- 50+ WHATWG URLPattern spec vectors (string patterns, init
  dictionaries, base-URL inheritance, getters, invalid
  patterns, pathological-pattern bounds) in
  `crates/crabby-browser/src/urlpattern.rs`, cross-checked
  against a spec-conformant implementation.
- Fixes: optional/repeated groups claim their preceding
  `/`/`.` prefix and repeated captures join with it;
  absent port/pathname/search/hash default per spec
  (default port `""`, pathname/search/hash `*`, hash-only
  pins search `""`); default-port, dot-segment and
  percent-encoding canonicalization; init delimiter
  stripping (`https:`, `?q`, `#h`) and base-inheritance
  matrix; duplicate/invalid group names, empty/non-ASCII/
  capturing custom-regex groups, stray braces and doubled
  modifiers are constructor errors; `hasRegExpGroups` only
  for custom-regex groups; `ignoreCase` option wired
  through the JS `URLPattern` binding, with spec
  init-input and `inputs` echo behaviour.
- Known gaps: no IDNA/punycode; pathname-only string
  pattern without a base and IPv6 literals in constructor
  strings are accepted where the spec throws.

### Calendar VTIMEZONE/JSCalendar corpus + Mail Sieve sweep (#827, #820)
- Calendar: 18-zone VTIMEZONE round-trip corpus (southern
  hemisphere, half/quarter-hour, seconds-precision LMT,
  negative-DST, dateline-skip) and 19-zone JSCalendar corpus pin
  offsets, 2026 transitions and UTC instants across
  import/export/re-import with empty warnings/losses. Embedded
  tz table gains Kathmandu, Tehran, Kabul, Yangon, Pyongyang,
  Eucla, Lord Howe (half-hour DST), Norfolk, Apia, Kiritimati,
  Marquesas, Niue, Asuncion and Punta Arenas, which previously
  imported as offset-unresolved.
- Calendar fixes: JSCalendar unknown/empty `timeZone` is now a
  named loss (non-string is malformed) instead of silently
  floating/unresolved, and a custom zone's VTIMEZONE definition
  rides in a `crabbyfiles.com:vtimezone` vendor property so it
  round-trips. Hostile VTIMEZONEs warn explicitly: absurd
  offsets outside -12:00..=+14:00 (kept as written), repeated
  singleton properties, observance without DTSTART, floating
  LAST-MODIFIED (dropped, not re-exported as UTC), RDATE/EXDATE
  with TZID or non-DATE-TIME VALUE, nested VTIMEZONE, and
  RDATE/definition floods (capped).
- Mail: Sieve corpus of 14 RFC 5228-shaped scripts pinned to
  AST/action shapes, every-prefix truncation + seeded mutation
  sweep, and nesting/string/script bombs plus unsupported
  extension commands/tests/tags failing explicitly.

### Store resolver vs brute-force model (#823) + Backup restore-fidelity diff (#771)
- **Store:** 400 seeded generated catalogs (cycles, diamonds,
  conflicts, prerelease-only satisfiers, revoked offers) now
  check `resolve_install_full` against brute-force enumeration
  of every installed/offered assignment. Real gaps the model
  found and fixed: two required ranges could pin the installed
  build and block instead of updating to the offered build
  satisfying both; a prerelease-only app could not be requested
  (the synthetic any-range applied the `*` prerelease gate);
  a plain-pulled app's own ranged relations were unexamined
  (mixed plain/ranged cycles invisible, required ranges
  unchecked); a conflict declared only by an installed app did
  not block; a revoked offered build blocked a dependency the
  installed build already satisfied, while a revoked installed
  build counted as satisfied; duplicate installed records were
  last-wins in the batch resolver; a recommended inclusion
  could block a later required conflict instead of dropping;
  and `plan_optional` recursed without a depth bound
  (`MAX_OPTIONAL_DEPTH` 128 now refuses by name). Range
  semantics themselves are unchanged (`*` still excludes
  prereleases for declared relations).
- **Backup:** restore onto a clean tree is now diffed entry by
  entry against the source (kind, bytes/link target, mode,
  mtime, empty dirs, hard-link inode sharing, anchored /
  dir-only / negated excludes) on Linux. No fidelity gap
  found; symlink mtimes remain the documented unrecorded limit.

### Search quick answers vs reference values (#822) + Task Manager units
- 65 unit-conversion reference cases (NIST SP 811 exact factors,
  IEC decimal-vs-binary data units, temperature offsets pinned)
  and 32 compound calculator cases; nonsense (`5 blorks to kg`)
  yields no answer card. Fixes found by the audit: bare `ton`
  silently meant tonne, so it is now refused as ambiguous
  (`short ton`/`long ton`/`metric ton` answer exactly); spaced
  fractions (`1 / 2 inch in mm`) parse; digit-free math (`cos(pi)`) evaluates; compound measures
  (`5 ft 6 in in cm`, `1 h 30 min in minutes`) convert; US
  volume and thermochemical calorie labels say so. Known calc
  gaps pinned: `(-8)^(1/3)` has no answer, `200+10%` is postfix
  percent (200.1), not shopping percent.
- Task Manager `human_kb`/`human_bytes`: rounding promotion
  (never `1024 MiB`), TiB/PiB units, and byte counts no longer
  truncated to KiB before formatting.

### Community contributors: ezherulutas third round + ItsYoshiSaikono (2026-12-21)
- **Seven more PRs merged from [ezherulutas](https://github.com/ezherulutas)**
  (with Claude / Claude Code, human-reviewed), detailed below:
  Terminal VT chunk-boundary equivalence (PR #812), Editor rope
  model sweep (PR #813), Calculator numeric corpus (PR #814),
  Office formula corpus (PR #815), Browser CSS fixtures (PR #816),
  Clock DST vs tzdata (PR #817), Calendar RRULE reference cases
  (PR #818). Nineteen merged PRs total; credited in
  `CONTRIBUTORS.md` and `README.md`.
- **Two PRs merged from [ItsYoshiSaikono](https://github.com/ItsYoshiSaikono)**:
  Notes search on a 5,000-note corpus (PR #802) and ZIP/TAR
  extraction verified with Python (PR #819); credited in
  `CONTRIBUTORS.md` and `README.md`.
- Remy proof round 5 (hostile/false-ready depth) merged across
  Paint, Calculator, Clock, Text Editor, Shell, Archive, Terminal,
  Clipboard, and Image Viewer (PRs #803–#811).

### Office formula corpus: *IFS, MATCH/INDEX, wildcards (#759)
- `sheet` tests pin 72 formula cases against Excel/LibreOffice
  documented semantics (hand-computed, not run in either):
  SUMIFS/COUNTIFS/AVERAGEIFS criteria operators (`>=`, `<>`, text,
  concatenated), `*`/`?`/`~` wildcard escapes, empty ranges, shape
  and type mismatches, error cells; MATCH exact/approximate
  (ascending and descending)/wildcard; INDEX 2-D; error propagation.
  Four known gaps are pinned at their current result for follow-up
  (blank cells vs numeric and `<>` criteria, `"#N/A"` text
  criteria, 2-D MATCH).
- Fix: an error in a matched value cell of SUMIF/AVERAGEIF/SUMIFS/
  AVERAGEIFS/MAXIFS/MINIFS is now the result (as in Excel); before,
  it was silently skipped, so `SUMIFS` over a `#N/A` returned a
  partial sum.

### Clock DST rules vs system tzdata (#769)
- `dst.rs` tests now check 2024-2027 DST transitions for 10 catalogue
  zones (Europe/London, America/New_York, Africa/Cairo,
  Australia/Sydney, Australia/Adelaide, Pacific/Auckland,
  Asia/Jerusalem, America/Santiago, America/Havana, America/St_Johns):
  78 instants to the second with offsets before/after and the DST
  flag, plus 312 wall-time probes that pin the gap/fold policy
  (`Nonexistent` names the spring-forward instant, `Ambiguous` lists
  the daylight occurrence first, one hour apart). Expected values were
  generated with Python `zoneinfo` against system tzdata 2026f.
- Fix: Havana no longer falls back on 2026-11-01. tzdata 2026f keeps
  Cuba on -04 until 2027-11-07; the engine had it back on -05 from
  November 2026 to March 2027.
- Known gaps, documented in the tests: Australia/Lord_Howe (30-minute
  DST), Pacific/Chatham (+12:45) and Asia/Beirut (no Lebanon rule
  family) are not in the catalogue and cannot be represented by this
  rule engine.

### Calendar RRULE reference cases (#763)
- `ics` tests pin 31 dated recurrence expansions against
  python-dateutil output (BYWEEKNO, BYYEARDAY, BYSETPOS, WKST,
  leap-year Feb 29 series, EXDATE removing the first instance, and
  DST-adjacent New York / Berlin local times with UTC instants),
  including the RFC 5545 section 3.8.5.3 examples they reproduce,
  plus COUNT+UNTIL in one rule (refused per RFC; the event imports
  without recurrence, documented as a known gap).
- Fix: a UTC `UNTIL` (the form RFC 5545 requires with a `TZID`
  DTSTART) and UTC `EXDATE`/`RDATE` values on a zoned series were
  compared as wall times, so `UNTIL=...T130000Z` on a New York 09:00
  series kept one occurrence too many and a UTC EXDATE never removed
  its instance. They are now converted into the series' zone.

### Community contributor: ezherulutas, second round (2026-12-20)
- **Six more PRs merged from [ezherulutas](https://github.com/ezherulutas)**
  (with Claude / Claude Code, human-reviewed), each claimed from the
  agent-ready issues and detailed below: Paint codec sweeps
  (PR #787, closes #767), Browser public-suffix vectors + exception
  fix (PR #790, closes #761), Store version-range corpus + non-ASCII
  refusal (PR #791, closes #772), PDF CMap sweep + bfrange fix
  (PR #799, closes #756), Mail TNEF/RTF sweep + panic fix
  (PR #800, closes #760), Media subtitle/lyrics sweep + dropped-line
  counting (PR #801, closes #758). Twelve merged PRs in one day;
  credited in `CONTRIBUTORS.md` and `README.md`.

### Terminal VT stream chunk-boundary equivalence (#766)
- `vt_stream` tests feed a 30-entry corpus (CSI incl. C1/private/
  flood/DEL padding, OSC/DCS/APC/PM/SOS with BEL/ST/C1 ST, ESC
  intermediates, CAN/SUB/ESC aborts, UTF-8 of every length and
  grapheme clusters) split at every byte offset, byte-at-a-time, and
  at seeded multi-cut points, and assert identical events (text runs
  coalesced), stats and pending parser state.
- Invalid UTF-8 inside OSC payloads, CSI parameters and ESC
  intermediates has asserted behaviour; every truncated prefix
  finishes without panic and reports exactly one end-of-stream abort.

### Editor rope vs String model sweep (#765)
- `rope` tests now run a seeded (in-test SplitMix64) sweep of
  7,000 random insert/delete/replace/split+concat/rebalance ops
  over 5 seeds, from an empty doc and from a multi-chunk CRLF +
  multi-byte document, asserting byte-identical text and agreeing
  char/line/column/slice queries plus offset round-trips after
  every op.
- Fix: deleting a span that covered a whole chunk (e.g. from a
  chunk seam to the end) left an empty chunk among others, so
  `Rope::validate` failed; empty chunks are now dropped after a
  delete.

### Calculator numeric correctness corpus (#768)
- `engine` and `convert` tests pin 74 results against high-precision
  references (Python mpmath at 50 digits on the exact binary64 input,
  or `decimal` from the unit definitions), each citing its source and
  tolerance: trig near poles in radians and degrees, erf/erfc into the
  tail, lgamma/gamma, population statistics, frequency (rpm/Hz),
  temperature absolute and difference, length/mass.
- 22 out-of-domain inputs (`ln(-1)`, `asin(2)`, `atanh(1)`,
  `lgamma(-1)`, `tan(90)` in degrees, ...) are asserted to be
  `CalcError::Domain`, never a NaN result. No divergence needed a fix;
  `gamma(170.5)` is ~2.2e-13 relative off (exp of lgamma), pinned at
  1e-12 and below the 12-digit display.

### Browser CSS var()/calc()/border-radius fixtures (#762)
- 26 inline fixture pages in `engine.rs` tests assert computed and
  laid-out values through the real cascade: `var()` fallbacks,
  inheritance and cycles (11), `calc()`/`min()`/`max()`/`clamp()`
  with mixed units (9), and `border-radius` resolution, overlap
  scaling and rounded overflow clipping (6). Each expected value
  carries its arithmetic in a comment.
- var() cycles resolve per CSS Variables 1: every member is
  guaranteed-invalid, a use-site fallback applies, and without one
  the declaration unsets (no earlier cascaded value revives).
- Fix: `em` in other properties now resolves against the element's
  final `font-size` wherever it sits in the rule;
  `width: calc(10em + 5px); font-size: 20px` gave 165px, now 205px.
- Known gaps pinned as current behaviour: a substituted value invalid
  for its property keeps the earlier value; `min()`/`clamp()` needing
  the percentage basis are dropped; declaration-level `rem` uses a
  fixed 16px root and `vw` a fixed 1200px viewport; a mixed
  `calc(% - px)` radius is rejected.

### Browser public-suffix test vectors (#761)
- `public_suffix` tests now embed 53 canonical Public Suffix List
  vectors (publicsuffix/list `tests/test_psl.txt`) plus 16
  trailing-dot / IP-literal / private-suffix vectors, assert
  `same_site` symmetry, and list the 25 canonical vectors that
  depend on unshipped rules as known gaps with reasons.
- Fix: PSL exception rules now also apply to hosts under the
  exception (`www.city.kobe.jp` -> `city.kobe.jp`,
  `www.www.ck` -> `www.ck`); before, only the exact exception
  host matched.

### Store version-range edge corpus (#772)
- `version_range` tests pin 52 match and 66 error cases (prerelease
  ordering, `^`/`~`/wildcards, overflow, whitespace, non-ASCII), assert
  that a match-everything range needs an explicit spelling, and sample
  `Version` ordering for total-order laws.
- Fix: `VersionRange::parse` refuses non-ASCII input; Unicode whitespace
  was trimmed or split on, so `"\u{3000}*"` silently became `*`.

### PDF ToUnicode CMap mutation sweep (#756)
- `parse_cmap` tests: every prefix truncation of three valid CMaps,
  600 seeded byte-flips with bounded entries/codespaces/decode
  output, declared-count and 2^32 range bombs, unterminated
  sections and strings.
- Fix: an array `bfrange` ending at `<FFFFFFFF>` no longer lets
  extra array elements overwrite the range's last code.

### Mail TNEF (winmail.dat) mutation sweep (#760)
- `decode_tnef` / `decompress_rtf` gain seeded (in-test xorshift)
  sweeps: raw byte-flips, checksum-valid mutations and prefix
  truncations inside every attribute value (so they reach the MAPI
  property parser and the RTF decoder), compressed-RTF prefix and
  flip sweeps, an LZFu back-reference expansion bomb capped at the
  declared size / `MAX_RTF_BYTES`, and attachment length fields
  that lie (attribute length, MAPI `PR_ATTACH_DATA` length,
  `PR_ATTACH_SIZE`) refused.
- Fix: `rtf_to_text` no longer panics when a control symbol or
  `\'x` escape is followed by a multi-byte UTF-8 character (it
  sliced mid-char); reachable from a hostile TNEF RTF body.

### Media subtitle/lyrics parser mutation sweep (#758)
- SRT/WebVTT/ASS and LRC parsers gain every-byte truncation
  sweeps (cuts inside multibyte chars) and seeded byte-flip
  sweeps with invariant checks (finite, in-range, sorted,
  capped cues/lines; lookup never panics).
- Defined outcomes asserted for end<start and zero-span cues,
  the one-week stamp bound, out-of-range/negative LRC stamps,
  clamped offsets, overlapping cues/duplicate stamps, and
  10k-cue/10k-line files (bounded by the existing caps).
- Fix: `parse_lrc` stopped scanning at 4000 raw lines, so the
  truncation notice under-reported dropped lines (10k-line
  sheet said "2000 dropped", 8000 were). It now scans every
  line and the count is exact.

### Explorer file-operations safety (2026-12-20, chief lane1)
- Parallel copy/move now routes files through the partial-file +
  rename-over path (never writes through a destination symlink,
  no torn file under the final name on cancel, fifo refusal,
  broken-link recreation), refuses copy/move into its own
  subfolder, bounds expansion depth and directory-link cycles,
  and stages a replaced destination aside during parallel move
  so a failed cross-device leg restores the old item.
- Self-copy and trash-into-itself refusals create nothing;
  unique/rename-suffix names fit the 255-byte component limit;
  progress fraction is clamped.
- Batch rename: bounded `{n:width}`, saturating sequence,
  Unicode-expansion-safe case-insensitive replace, reserved
  `CONIN$`/`CONOUT$`/`CLOCK$` and bidi/format name refusal,
  squatter-proof temp names, phase-2 rollback.
- Trash: saturating ages/prune sums, prune fingerprint binds
  original path and apply revalidates the live set,
  `directorysizes` stamp/traversal validation and create-new
  temp, entry bound counted while queueing.
- Transfer planner: confirmation token binds bandwidth, lanes,
  schedule, checkpoints, verify plan and full summary;
  source-equals-destination blocks; directory-over-file is
  never scheduled for creation.

### Community contributor: ezherulutas (2026-12-20)
- **Three fix PRs merged from [ezherulutas](https://github.com/ezherulutas)**
  (with Claude / Claude Code, AI:R + AI:W + AI:X, human-reviewed),
  closing the follow-ups their earlier test PRs surfaced: Task
  Manager history span now measures latest minus earliest sample
  timestamp instead of last minus first arrival, so a backwards
  wall-clock step no longer under-reports or clamps to zero
  (PR #784, closes #783), and Clipboard punycode now ends
  all-ASCII labels with the RFC 3492 delimiter so they round-trip
  instead of decoding as digits (PR #785, closes #781; IDNA
  behaviour unchanged), and Clipboard quoted-printable encode now
  refuses only when the real encoded length exceeds the output
  cap instead of a worst-case estimate, with byte-identical
  output for previously accepted inputs (PR #786, closes #782). Chief integrator verified on the merged
  tree: all touched crates compile offline, proof3/external
  targeted tests pass (history, codec/punycode). Credited in
  `CONTRIBUTORS.md`.
- **Three test-only PRs merged from [ezherulutas](https://github.com/ezherulutas)**
  (with Claude / Claude Code, AI:R + AI:W + AI:X, human-reviewed) —
  the first merges through the agent-ready issue funnel, claimed and
  landed the day the issues opened: Task Manager history
  boundary/retention/non-finite tests (PR #778, closes #773),
  Clipboard codec and history-store round-trip/truncation/cap sweeps
  (PR #779, closes #770; surfaced ASCII-only punycode round-trip and
  quoted-printable cap findings, filed as follow-ups), and Image
  Viewer hostile EXIF cases in both byte orders (PR #780, closes
  #757). Verified locally on main before merge: fmt clean;
  crabby-clipboard 939+16, crabby-image-viewer 263+22,
  crabby-task-manager 148+12 tests passing. Credited in
  `CONTRIBUTORS.md`.

### Chief 09:11 EST integrator landing: five resumed lanes (2026-12-19)
- **All five chief lanes landed on main** (merge commits, one
  push): Task Manager refuses reused-pid inspection and
  end-tree signals (identity = name + start_ticks, verified
  GUI/agent paths, 150 tests); Browser enforces CSP (header +
  meta), sandbox, mixed content, CORS preflight/actual, SRI
  and form-action end to end (577 tests); Notes gains Evernote
  ENEX import/export with hostile-input caps (entity expansion
  rejected, bounded XML/base64, safe links, 170 tests);
  Backup/Office/Store symlink-TOCTOU hardening (unique
  create-new staging temps, real-directory component checks,
  atomic journal/save writes, 751 tests; union kept main's
  legacy-bundle validation); Shell/Settings/Search/notifications
  hostile-input bounds, bounded glob DP, honest import preview
  (1,409 tests). Also on main since last chief check-in: Glint
  verb-schema enforcement + audit-export streaming verify,
  notifications docs + TOTP GUI, vault create/browse GUI and
  idle auto-lock/reveal/edit/delete. Catalog **761 typed
  actions**, gallery **2,163**, release-facts green. CI stays
  disabled_manually; owed proof in `docs/TESTING_BACKLOG.md`.

### Integrator union: chief lane 5 onto main bad4bee4 (2026-12-19)
- **Lane 5 (Shell+Settings+Search) merged with
  `origin/main` `bad4bee4`** (merge, not rebase): journal
  undo/redo (GUI/Search/CLI), hostile-input hardening and
  search caps unioned onto main's depth wiring. Main's
  fold-in truth kept everywhere: catalog **761 typed
  actions**, gallery **2,163 screenshots**; the lane's
  stale 691 recount entries were dropped, not merged.
  Main already carried the round-2 host-executor dispatch
  (17 registry surfaces + 3 applet surfaces), the bounded
  checked settings loader and colon-row deep links, so
  those lane duplicates yielded to main's versions; lane
  payload kept: change-journal wiring, case-insensitive
  deep-link schemes, hostile bare-id refusal, core-key
  batch mapping + double-apply guard, search/journal
  hardening. No new agent verbs. Offline targeted
  crabby-shell tests only; full suite + real-host proof
  owed in `docs/TESTING_BACKLOG.md` (CI stays
  disabled_manually).

### Shell/Settings/Search: hostile-input hardening (2026-12-19, chief lane 5)
- **Planted settings journal cannot rewrite history**:
  lines with duplicate/reordered/zero sequence numbers, a
  malformed redacted flag, a no-op transition, or a present
  value that fails validation are now dropped whole —
  previously an invalid value silently became "unset", so
  undo could clear a key the entry never cleared. Journal
  and search-history loads accept regular files only
  (bounded), so a planted FIFO/oversized file cannot block
  or slurp startup. `peek_undo`/`peek_redo` replace the
  clone-probe in journal status, skipping redacted entries
  exactly as undo/redo do.
- **Search corpus honesty**: duplicate result ids collapse
  to their best-ranked copy (score-separated duplicates
  previously survived `dedup_by`, leaving two Enter
  targets with one id) in both search and the empty-query
  home; recent subtitles are cleaned like titles (control
  characters/escapes degrade to a plain label); frecency
  age saturates instead of overflowing on planted extreme
  timestamps; keyword/subtitle/title folding and history
  parsing are capped. A history query starting with `#`
  now round-trips instead of being read back as a comment.
- **Settings search bounds**: caller-supplied row scans cap
  at 16,384 rows with per-field folding capped at 512
  chars (tail matches past the cap are an honest limit),
  and ranking tie-breaks are fully deterministic
  (score/label/category/id). Ranked settings hits
  materialized as Search overlay rows cap at 512 with
  labels cleaned like every other title (a control-char
  label drops its row). No new agent verbs; catalog
  unchanged (761 typed actions, 2,163 screenshots).

### Shell/Settings/Search: journal undo/redo affordances (2026-12-19)
- **Undo/redo reachable**: the Settings change journal now
  has user surfaces, not just library functions —
  Ctrl+Z / Ctrl+Shift+Z / Ctrl+Y in Settings (hint line
  updated), "Undo last settings change" / "Redo settings
  change" Search actions offered only when the live journal
  can actually step, and `crabby-shell settings
  undo|redo|journal` on the CLI. Every path shares
  `settings_registry::undo_last_ext_write` /
  `redo_last_ext_write`, so host pages re-apply through
  their executor and backend rows still say stored-only;
  the GUI refreshes settings/theme/density/snapshot and
  Alt-Tab prefs after a restore. `journal_status` labels
  skip redacted entries exactly as undo/redo do, so no
  sensitive value can surface in a label. The builtin
  (agent) Search corpus offers no journal action — a
  labels-only corpus must not promise a host write.

### Shell/Settings/Search depth: journal undo, deep-link hardening (2026-12-19)
- **Settings change journal wired**: confirmed extension
  writes and override clears now journal their old-to-new
  transition to `settings-journal.txt` (sensitive values
  dropped, owner-only atomic save, bounded load), and
  `undo_last_ext_write` / `redo_last_ext_write` restore the
  previous override — host-module pages re-apply through
  their executor, applet-backend pages resync backend state
  (plus host executor where one exists), and other
  backend-write rows restore stored-only and say so. A planted journal naming a core key is
  refused; undo can only touch extension overrides. The
  journal model previously had no writer.
- **Batch double-apply fixed**: a config key with a precise
  core plan (`power.sleep_min`, `bluetooth.discoverable`,
  `sound.system_sounds`, ...) no longer also triggers the
  whole-page host executor in profile/bundle batches
  (round-2 mapping had introduced the overlap; the failing
  `config_change_batch_dry_run_and_journal` test caught it).
- **Deep links unified and hardened**: registry
  `deep_link` uses the canonical slug table
  `--open-settings` resolves; both parsers accept
  `settings://`, `crabby-settings://` and `settings:` in
  any scheme case, and reject over-long, whitespace/control,
  query/fragment/userinfo, extra-segment and
  non-identifier row-id links instead of guessing.
- **Bounded settings load**: the lenient config loader now
  shares the checked loader's 2 MiB cap instead of slurping
  an arbitrarily large planted file.

### Settings round-2 host-executor registry wiring (2026-12-19)
- **All twenty host surfaces wired end to end**: main's
  depth wiring already dispatched the nine round-2 non-applet
  pages through `settings_applet_backends::
  non_applet_host_outcome` (fail-closed reconstruction) and
  explorer options / speech / advanced through the
  applet-backend dispatch after state sync; this lane's
  duplicate registry builders were dropped at union in
  favour of that single dispatch (no double-apply). What
  the lane adds on top: core-key batch mapping for the
  round-2 surfaces (power plan/timeouts, bluetooth/printer,
  game mode/capture, auto-login, taskbar clock,
  volume/mute/system sounds, update channel) with the
  batch double-apply guard (a key with a precise core plan
  does not also trigger the whole-page executor), stable
  `host.<module>` step ids, and journal undo/redo resync
  for applet-backend pages. MockRunner/fixture evidence
  only; real-host proof owed.

### Integrator landing: chief chunks 1-5 + Remy Leap-13 (2026-12-19)
- **One push-at-last landing** onto `b1c42fc2`: Remy Leap-13
  Paint/Text Editor/Terminal/Calculator/Clock/Clipboard
  (#685-#690) and chief offline chunks 1-5 (Explorer
  trash batch/sort/prune/health + cleanup fingerprint;
  Browser PSL/CHIPS/image-button/scrolling; Viewer
  PCX/XMP/hue-gray-sepia; Mail CardDAV dialog+sync, Calendar
  scheduling dialog, Notes custom reminder; Archive TAR.BZ2,
  PDF merge/split GUI, Media XSPF GUI, Store portability
  GUI, Backup editor, Office TOC/stats/slides GUI; swoop
  fold-in + Settings display gate). Glint had no open PRs
  (local offline union still in progress, nothing pushed).
- **`files.cleanup_plan` unioned to one implementation**:
  kind-aware in-walk policy exclusion + broken-link grant
  check (chunk 5) with categories filter, protected-root
  refusal, and plan fingerprint (chunk 1); flattened
  response carries scanned_at/depth_limited/complete.
  Excluded entries are counted only, never named; nothing
  is trashed by the verb.
- **New verbs wired honestly, none faked**:
  `task_manager.process_report` (redacted by default;
  unredacted paths/cmdline need the cmdline grant, audited),
  `image_viewer.write_metadata_copy` (XMP embed into a new
  crabby-export copy, host-confirmation, undo deletes the
  tagged copy), and office `writer_toc` / `writer_stats` /
  `writer_insert_toc` / `slides_find` / `slides_replace_all`
  / `slides_timing` (sensitive reads; writes confirm-gated,
  not bus-undoable).
- **Catalog re-measured 761** (739 fold-in + 6 office +
  process_report + write_metadata_copy + 14 facade-action
  descriptors auto-counted from main/Remy Leap-12/13 since
  the chunk base); pin updated everywhere (apps.rs, bus/
  host/ttev tests, README, architecture, checklist, draft
  notes). Gallery recounted exact: header == disk == 2,163
  PNGs, every disk path indexed, no drift.
- Proof owed is recorded in `docs/TESTING_BACKLOG.md`
  (chunk 1/2/4 test suites unrun at landing, GUI
  Light/Dark/Glass renders, real-hardware proof). CI stays
  off; nothing signed, published, or outreached.

### Settings display advertised-mode gate (2026-12-18, chief chunk 5)
- **Unadvertised resolutions no longer reach xrandr**: the
  direct GUI apply paths (`apply_display_mode` and the
  `display.resolution` backend suffix) now check
  `display_mode_advertised` first. When the monitor advertises
  a mode list, a stored resolution outside it stays stored
  with an honest in-row suffix ("not an advertised mode for
  this monitor") instead of a doomed/unsafe xrandr call; no
  monitor detected is named too. An empty mode list (probe
  learned nothing) keeps the previous validated-attempt
  behavior. No new agent verbs; catalog stays 739.

### Swoop agent fold-in: catalog recount 739 (2026-12-18)
- **Thirteen swoop verbs wired into the agent bus**, none
  faked: `notes.set_recurring_reminder` (exact undo incl.
  recurrence anchor), `mail.carddav_sync_preview` (sensitive,
  stateless), `archive.edit` (rename/delete/add/replace into
  a new archive, undo deletes it), `backup.rotation_plan`
  (plan only; execution stays CLI with the seed file),
  `media.import_playlist` / `media.export_playlist` (export
  sensitive: paths disclosed), `pdf.split_plan`,
  `store.import_preview` (plan only; host store-home opt-in
  via `P1Options.store_home`, refused without one), and
  `files.cleanup_plan` (Explorer cleanup recommendations as
  a read-only, policy-filtered plan; nothing trashed,
  credential/denied/hidden excluded inside the walk and
  counted only, escaping links excluded entirely) are newly
  advertised (+9). `task_manager.process_inspector`
  (sensitive), `task_manager.set_efficiency_mode`,
  `task_manager.set_affinity`, and
  `image_viewer.strip_metadata_copy` were already counted
  unavailable and are now wired available (host-confirmation
  for the writers; undo restores previous nice/mask or
  deletes the stripped copy). Measured catalog 739 (the old 691 pin was stale by 39:
  730 descriptors were actually registered at fold-in base,
  +9 newly advertised here). Catalog pin 739 everywhere
  (README, architecture, checklist, draft notes);
  `packaging/check-release-facts.py` green. Gallery
  recounted exact: header == refs == disk == 2,163; stale
  2,154 claims in README/architecture/checklist/draft notes
  fixed and duplicated count lines from merges removed.

### Explorer depth: operation journal + recovery (2026-12-19)
- **Persistent operation journal**: the core `opjournal`
  model is now wired end to end. The journal loads at startup
  (recovery decode: torn tail dropped and counted, unreadable
  file disables recording and is left untouched), is pruned to
  the newest 200 transactions (interrupted ones never pruned),
  and is saved atomically on every change. Every undoable GUI
  action journals as a committed transaction through one
  funnel: ops-queue copy/move/trash, inline/properties
  renames, organize and name-audit rename batches;
  duplicate-cleanup trash (per-file outcomes) and new-folder
  creation journal directly. Chmod (no journal step kind), OS
  Recycle Bin/Trash deletes, and sync-apply (counts-only
  report) are not journaled rather than journaled dishonestly.
- **Batch rename on the journal planner**: execution now runs
  the explicit-mapping planner (chains/cycles ordered, temp
  staging, no-overwrite) with a write-ahead transaction
  persisted before the first rename, then Committed /
  PartiallyApplied / Aborted with step states and the failure
  recorded; a failed write-ahead aborts before touching disk.
  The batch is one undo step.
- **Journal browser/recovery dialog** (menu/palette):
  All / Needs-recovery / Undoable filters, transaction rows
  with state/date/step tallies, step detail with live
  applied/not-applied/manual-review verdicts for interrupted
  transactions, two-step-confirmed rollback and roll-forward
  (ambiguous steps never guessed, copy/create undo goes to
  trash), journal undo/redo, prune, reload, copyable report,
  Enter opens the step location. Startup surfaces interrupted
  transactions in the status bar; recovery is never automatic.
  Ctrl+Z/Ctrl+Y fall through to the journal when the in-memory
  stack is empty, so undo survives restart, and in-memory
  undo/redo keep the matching journal transaction in step.
- **Agent**: read-only `files.journal_status` (catalog
  728 -> 729, measured pin); counts and recent transaction
  metadata only, recorded paths/labels never disclosed,
  credential-named transactions excluded and counted. 59 new
  i18n keys x 7 languages; a11y rows/buttons/actions for the
  journal dialog.

### Explorer depth: storage/links/organize/duplicates (2026-12-19)
- **Storage analyzer dialog** (menu/palette): worker
  `scan_storage_with` with cancel/progress replacing the
  synchronous treemap-only view; categories, folder rollups
  with share, extensions, largest, stale (30/90/365/1095-day
  threshold), age buckets, include-hidden, logical-vs-unique
  byte honesty, partial-scan note, copyable report, and growth
  comparison against a per-root snapshot persisted in the
  config dir. Enter opens the selected folder/file location.
- **Links and shortcuts dialog**: create symbolic/hard links
  for the selection (target style, conflict policy,
  allow-broken; a real file is never replaced), inspect link
  state/stored/final target/chain/hard-link count, and scan
  the folder for broken/looping links with repair candidates
  and two-step-confirmed repoint.
- **Organize on the rules planner**: preview runs on a worker
  over a bounded candidate/existing snapshot; collision policy
  (block/skip/plan-time rename-suffix previewed, never silent
  at execute time), per-rule matched/ready/shadowed/unused
  diagnostics, blocked rows with reasons, folders-to-create,
  optional date+sequence rename template, confirmation token
  binding execution to the preview, two-step confirmation,
  live re-validation with no-overwrite guard, temp staging for
  cycles, one `RenameBatch` undo step. Blocked/truncated
  plans never execute.
- **Duplicate finder depth**: hashing moved to a worker with
  cancel/progress (Esc cancels, partial results discarded);
  the core detection plan over confirmed groups shows keeper
  policy, name grouping (N cycles size+affinity/size+name/
  size-only), safety gates, and confirmed reclaim; C copies
  the detection report. Trash execution unchanged (two-step,
  re-hash validated).
- **Agent**: read-only `files.link_scan` (catalog 727 -> 728,
  measured pin); credential-named links and credential-named
  targets are excluded and counted, never named. Storage,
  organize-plan, and duplicate-detect agent reads already
  existed and are now matched by GUI surfaces. 87 new i18n
  keys x 7 languages; a11y rows/buttons/actions for the
  storage and links dialogs.

### Explorer depth: compare/sync + name audit dialogs (2026-12-19)
- **Compare/Sync on the core model**: the dialog no longer runs
  the older library diff synchronously on the UI thread. Compare
  and apply run on worker threads with cooperative cancel and
  progress; all five core sync modes (mirror/update both ways,
  two-way newest), hash modes (size+date / SHA-256 if same size /
  always), include-hidden, show-identical, verify-copies,
  type conflicts, case-collision groups, unreadable-item and
  truncated/cancelled-scan honesty, per-row planned-action
  badges, plan bytes, dry-run report, copyable report, and a
  full apply report with diff refresh. Mirror deletes keep the
  two-step red confirmation and are refused from a partial scan.
- **Filename portability dialog**: the status-line name audit is
  now a full dialog (worker scan, per-path rows with localized
  issue kinds and safe-rename suggestions, fixable/unfixable
  filter, rename selected, fix-all behind two-step confirmation,
  rescan, copyable report). Fixes re-validate against the live
  folder and never overwrite; a fix-all is one `RenameBatch`
  undo step (new core undo action, partial failures keep the
  record).
- **Container archives open in Explorer**: `.iso`, `.cpio`,
  `.deb`, and `.a` names now pass the archive gate (core already
  listed/extracted ar/cpio/ISO 9660; magic bytes still verify).
- **Agent**: read-only `files.compare_folders`,
  `files.sync_plan`, and `files.name_audit` (catalog 724 -> 727,
  measured pin); credential-named entries are excluded and
  counted, never named, and sync-plan summaries are recomputed
  over disclosed actions only. 62 new i18n keys x 7 languages;
  a11y rows/buttons/actions for both dialogs.

### Explorer depth: properties/preview/queue/trash/drag-clipboard/a11y (2026-12-19)
- **Properties Metadata tab** (fifth tab): embedded-tag editing
  (Title/Artist/Album/Year/Track/Genre/Composer/Comment) over
  the core ID3v2/FLAC/PNG/JPEG model, batch edits with counted
  failures, only user-edited fields apply (edited-empty removes,
  untouched blank never mass-removes), preserve-modified-time
  toggle, confirmation-gated Remove personal info, and
  Copy properties as text. Tab/Ctrl+1..5/Enter/Esc keyboard.
- **Preview handlers**: pane and quick look name the handler
  that claimed the file (magic-first), shown line count, and
  truncation; Copy Preview Text command; accessibility value
  carries the capped preview text.
- **Transfer queue depth**: copy/move preflight line from the
  transfer planner (bytes, conflicts that will prompt,
  identical skips, capped-scan honesty), openable empty from
  the palette, full keyboard (select/pause/cancel/retry
  finished copy-move/clear finished), retry buttons.
- **Trash depth**: filter field (`/` focuses), sort cycle
  (newest/oldest/name/size/original path), aggregate stats,
  restore into the current folder, health check, orphan purge
  and 30-day retention prune (reviewed plan bound to its core
  fingerprint), all destructive actions confirmation-gated.
- **Clipboard inspector + keyboard drag** (command palette):
  session clipboard effect/count/size/missing, offered wire
  formats for the platform, paste here / copy paths / copy
  file URIs / two-step clear; keyboard/AT drag destination
  picker over the same drop planner as pointer drag
  (Move/Copy/Link, rejected count before drop).
- **Accessibility/keyboard audit**: modal text no longer leaks
  into type-ahead behind saved-search/trash/clipboard/
  keyboard-drag/index/open-with/volumes dialogs; a11y tree +
  actions for trash, transfer queue, clipboard inspector,
  keyboard drag, properties tabs/tag fields/buttons, and
  preview copy.
- **Agent verbs** `files.properties`, `files.preview`,
  `files.trash_status`, `files.drop_plan` (read-only,
  granted-root only, credential-named refused, trash counts
  only); bus catalog measured 724 (693 pin was stale by 27 pre-existing verbs; +4 new here).

### Explorer index/cache + saved-search managers (2026-12-18)
- **Search index & thumbnail cache dialog** (command palette):
  index state, roots, exclusions, index file/size, entry/file/
  folder/hidden counts, content docs/terms, indexed bytes,
  in-memory estimate, built date/staleness, truncation honesty;
  Update now, confirmation-gated Rebuild, real cooperative
  Cancel build (previous index restored on cancel/failure,
  including watch-triggered runs), confirmation-gated Delete
  index; thumbnail occupancy vs budget with usage bar,
  hit/miss/eviction counters, Clear cache reporting exactly
  what was freed, persisted 4/8/16/32 MiB budget cycle applied
  live. Keyboard + mouse + accessibility tree/buttons.
- **Saved searches & collections manager** (command palette;
  the collections command now opens it): name/query/scope with
  live result counts against the current index (honestly
  unknown until ready), open, rename, edit query, duplicate,
  confirmation-gated delete, Alt+Up/Down reorder, and export
  to the current folder as Windows `.search-ms` or macOS
  `.savedSearch` with collision naming and unexpressible
  clauses counted/reported. Empty/duplicate names and empty
  queries refuse without changing anything.
- **Global search keyboard depth**: PageUp/PageDown,
  Ctrl+Home/End, Ctrl+Enter opens the containing folder with
  the result selected, Ctrl+Shift+C copies the result path.
- **Agent verbs** `files.index_status` and
  `files.saved_searches` (read-only, granted-root files only,
  counts/names/queries with root paths never disclosed);
  bus catalog 691 -> 693.
- **Network hint honesty**: delete/rename/new-folder/upload
  progress dialogs now say a change already sent to the server
  finishes and is reported done, not discarded (only
  listings/downloads discard on cancel).

### Backup + Office + Store Leap-47 (2026-12-19)
- Substitution audit of Leap-46 partial-base rows: sheets
  solver, writer text boxes, equations, array formulas,
  backup catalog search and store ratings histogram had
  bases but no manager layer; all six built as recorded
  models (GUI + CLI + agent verbs + en/es/fr/de i18n +
  tests + Light/Dark/Glass screenshots, strict atomic
  0600 sidecars, bounds/duplicates refuse, demo refuses).
  Writer TOC manager remains the one partial-base row.
- Office: `office.sheets_solver{,_record}`,
  `office.writer_text_boxes{,_record}`,
  `office.writer_equations{,_record}`,
  `office.sheets_array_formulas{,_record}` with
  feasibility/overflow/numbering/spill audits and plans.
  No cell/document is read and nothing is solved,
  placed, typeset or evaluated.
- Backup: `backup.catalog_search_plan` +
  `backup.catalog_search_record` with stale/truncated/
  wildcard audit; no catalog is searched or restored.
- Store: `store.ratings_histogram_list` +
  `store.ratings_histogram_record` with average,
  low-sample and skew audit; no rating is fetched.
- Agent catalog +12 verbs, pin 922 -> 934.

### Backup + Office + Store Leap-46 (2026-12-19)
- Fresh substitution audit first (candidate table in
  `docs/CORE_SUITE_GAPS.md`): of 24 audited candidates,
  18 already had whole wired surfaces (scenarios,
  mail merge, handouts, bandwidth windows, integrity
  repair, retention, job templates, wishlists,
  pre-orders, sandbox grants, reviews, ...) and were
  not rebuilt; six were genuinely absent and built.
- **Writer master document**: recorded subdocuments
  (name/source/order/pages/words/state) with
  duplicate-order, order-gap, locked, no-words,
  self-reference and over-target audit and an
  expand-order page plan, behind the Writer Insert
  "Master doc" panel, `--master-document` CLI and
  `office.writer_master_document{,_record}`. Locked
  subdocuments must unlock to included before they
  can be excluded. Nothing is read, merged or
  expanded.
- **Slides custom shows**: recorded named slide
  subsets (slides/loop/advance/state) with
  beyond-deck, draft, single-slide, timed-no-loop
  and uncovered-slide audit and a sequence plan,
  behind the Slides Design "Custom shows" panel,
  `--custom-shows` CLI and
  `office.slides_custom_shows{,_record}`. Nothing
  is played.
- **Sheets sparklines manager**: recorded in-cell
  definitions (cell/kind/range/supplied
  values/markers/state) with computed min/max/
  first/last/trend, flat, single-point, stale,
  point-count and winloss-zero audit and a render
  plan, behind the Sheets Insert "Sparklines"
  panel, `--sparklines` CLI and
  `office.sheets_sparklines{,_record}`. No cell is
  read and nothing is drawn.
- **Backup notification rules**: recorded per-job
  rules (event/severity/channel label/quiet
  window/throttle/enabled) with no-failure-alert,
  disabled, long-quiet, unthrottled-success and
  duplicate-route audit and a dispatch plan, in
  the health dialog (fourth row),
  `--notification-rules` CLI and
  `backup.notification_rules_plan` +
  `backup.notification_rules_record`. Critical
  rules refuse quiet windows and one-step disable;
  channels are labels only and nothing is sent.
- **Store download history**: recorded finished
  downloads (app/version/day/size/result/verified)
  with unverified, recent-failure, past-retention
  and large audit, totals and a prune plan, behind
  the detail "Download history" dialog,
  `--download-history` CLI and
  `store.download_history_list` +
  `store.download_history_record`. Completed
  downloads cannot become failed/cancelled; nothing
  is downloaded or deleted.
- **Store developer verification plan**: recorded
  checklist (identity/tax/payout/signing/support/
  privacy; evidence label/state/expiry/reviewer
  role) with legal transitions, unrecorded,
  missing, rejected, lapsed and expiring-soon
  audit and a submit-readiness plan, behind the
  detail "Developer verification" dialog (new
  eighth button row, About body shifted down),
  `--developer-verification` CLI and
  `store.developer_verification_list` +
  `store.developer_verification_record`. Evidence
  is a label only; nothing is submitted.
- All six: strict atomic 0600 sidecars, bounds,
  duplicates and illegal transitions refuse (never
  clamp), secret-shaped values refused, demo
  previews refuse recording and persist nothing,
  en/es/fr/de i18n, Light/Dark/Glass screenshots.
  Agent catalog +12 verbs, pin measured 922 (was
  910). Remaining BOS candidates from this audit:
  the 18 already-wired candidates stay wired; no
  audited candidate remains unbuilt, so the BOS
  backlog is empty again and a fresh audit is owed
  before naming more (see `docs/CORE_SUITE_GAPS.md`).

### Backup + Office + Store Leap-45 (2026-12-19)
- **Sheets data-validation manager depth**: recorded
  rules in priority order (range/kind/operand, input
  message, error alert, allow-blank) over the Leap-22
  DV rules, with duplicate-priority, no-input-message,
  no/soft error-alert, overlapping-range and
  invalid-cell findings over supplied values, behind
  the Sheets Insert "DV mgr" panel, `--dv-manager`
  CLI and `office.sheets_dv_manager{,_record}`. No
  cell is read or changed.
- **Sheets external data connections**: recorded
  connection kind/source/refresh/state with
  broken/stale/overdue-refresh and duplicate-source
  audit and a refresh plan, behind the Sheets Insert
  "Data conn" panel, `--data-connections` CLI and
  `office.sheets_data_connections{,_record}`.
  Credential-shaped sources are refused; nothing is
  fetched or contacted.
- **Slides presenter view depth**: recorded presenter
  notes word counts, next-slide pointers, timers and
  rehearsal seconds over the existing presenter
  drawing/timing estimate, with missing-notes,
  next-mismatch, early-end and rehearsal-over audit
  and a show plan, behind the Slides Design
  "Presenter" panel, `--presenter-view` CLI and
  `office.slides_presenter_view{,_record}`. Nothing
  is played.
- **Backup restore-point comparison depth**: recorded
  restore points (day/size/files/added/removed/
  changed/tags/pinned) compared as a named pair with
  size/file deltas, tag-only-on and pin-state diff,
  size-shrink/pin-dropped/backwards audit and a diff
  plan, over the existing snapshot diff and restore
  tags. Behind the health dialog restore-compare
  section (fourth button row), `--restore-compare`
  CLI and `backup.restore_compare_plan` +
  `backup.restore_compare_record`. No snapshot is
  read, restored or deleted.
- **Store update scheduling depth**: recorded per-app
  update windows with metered/battery rules, mode and
  next day over the Leap-4 schedule planner, with
  overnight-window, metered-auto, no-battery-floor,
  overdue and manual-only audit and a due plan,
  behind the detail "Update scheduling" dialog,
  `--update-scheduling` CLI and
  `store.update_scheduling_list` +
  `store.update_scheduling_record`. Nothing is
  downloaded or installed.
- **Store family purchase approvals depth**: recorded
  approval requests (profile/app/approver role/state/
  requested/expiry/price) over the Leap-39 parental
  gate, with expired-pending, expiring-soon,
  approved-past-expiry, high-price and
  duplicate-pending audit and an expiry-ordered
  queue; decide steps refuse the wrong role, expired
  requests and illegal transitions. Behind the
  detail "Family approvals" dialog,
  `--family-approvals` CLI and
  `store.family_approvals_list` +
  `store.family_approvals_record`. No PIN or payment
  is taken and nothing is charged.
- All six: strict atomic 0600 sidecars, bounds,
  duplicates and illegal transitions refuse (never
  clamp), secret-shaped values refused, demo previews
  refuse recording and persist nothing, en/es/fr/de
  i18n, Light/Dark/Glass screenshots. Agent catalog
  +12 verbs, pin measured 910 (was 898). The six
  Leap-44 depth candidates are now built; a fresh
  audit is owed before naming further BOS candidates
  (see `docs/CORE_SUITE_GAPS.md`).

### Backup + Office + Store Leap-44 (2026-12-19)
- **Slides transitions**: recorded per-slide transition
  kind (none/fade/push/wipe/zoom/morph/cut), duration,
  on-click or timed advance, sound and loop flags, with
  long-transition, advance-overlap, looping-sound and
  missing-transition audit and a show-timing plan,
  behind the Slides Design "Transition" panel,
  `--slide-transitions` CLI (`--add-transition` plan
  unless `--confirm`, retime/advance steps,
  `--save-sidecar`) and
  `office.slides_slide_transitions{,_record}`. Editor
  model only: nothing is played or exported.
- **Writer sections/headers-footers**: recorded sections
  with page ranges, orientation, paper, header/footer
  text, page numbering and columns, with missing
  header/footer, numbering-restart, landscape, overlap
  and page-gap audit and a page-setup plan, behind the
  Writer Insert "Sections" panel, `--writer-sections`
  CLI and `office.writer_sections{,_record}`. The
  source document is unchanged.
- **Writer footnote/endnote manager**: recorded notes
  with anchor page, marker, text and state, with
  orphaned, duplicate-marker, beyond-document and
  long-note audit and a numbering plan; reanchor and
  resolve steps refuse illegal transitions. Behind the
  Writer Insert "Notes" panel, `--footnote-manager`
  CLI and `office.writer_footnote_manager{,_record}`.
- **Office document properties**: recorded standard and
  custom typed properties (text/number/date/yes-no,
  standard names restricted) with missing-standard,
  blank-value and locked audit and a metadata plan;
  locked properties refuse edits. Behind the Writer
  Insert "Props" panel, `--doc-properties` CLI and
  `office.writer_doc_properties{,_record}`. Nothing is
  written into any file.
- **Store subscriptions**: recorded subscriptions with
  plan, period, price, state, renewal day, auto-renew
  and seats, with paid-trial, paused-auto-renew,
  cancelled-until and monthly-equivalent audit and a
  renewal plan; pause/resume/cancel/expire/renew steps
  refuse illegal transitions. Behind the detail
  "Subscriptions" dialog, `--subscriptions` CLI and
  `store.subscriptions_list` + `store.subscriptions_record`.
  Local model only: no server is contacted and nothing
  is charged, renewed or cancelled.
- **Backup job health scoring**: recorded per-job
  success/failure days, 30-day outcomes, verify/drill
  age and target free space scored 0-100 with a band,
  stale/latest-failed/verify/drill/target findings and
  a worst-first attention plan; outcome steps refuse
  predated days. Behind the health dialog job-health
  section, `--job-health` CLI and
  `backup.job_health_plan` + `backup.job_health_record`.
  Scores come from recorded facts; no job is run,
  verified or repaired.
- All six: strict atomic 0600 sidecars, bounds,
  duplicates and illegal transitions refuse (never
  clamp), secret-shaped values refused, demo previews
  refuse recording and persist nothing, en/es/fr/de
  i18n, Light/Dark/Glass screenshots. Agent catalog
  +12 verbs, pin measured 898 (was 886). Fresh audit
  leaves six depth candidates (sheets DV manager,
  sheets external connections, slides presenter view,
  backup restore-point comparison, store update
  scheduling, store family approvals); see
  `docs/CORE_SUITE_GAPS.md`.

### Backup + Office + Store Leap-43 (2026-12-19)
- **Office theme variants**: recorded theme colour/font/
  effects variants (light/dark/high-contrast/custom, any
  slot may be recorded missing) with missing-slot,
  missing-kind and WCAG contrast audit and an apply-theme
  plan, behind the Slides Design "Themes" panel,
  `--theme-variants` CLI (`--add-variant` plan unless
  `--confirm`, `apply:<name>` refuses missing slots,
  `--save-sidecar`) and
  `office.slides_theme_variants{,_record}`. Editor model
  only: nothing is rendered or exported beyond the
  existing paths.
- **Sheets conditional-format manager**: recorded rules
  in priority order with stop-if-true, move/toggle-stop
  steps, an invalid-ref/overlap/duplicate-priority range
  audit and a preview over supplied values, behind the
  Sheets Insert "CF mgr" panel, `--cf-manager` CLI and
  `office.sheets_cf_manager{,_record}`. Manager layer
  over the existing CF rendering: no cell is read or
  formatted.
- **Writer cross-references/bookmarks**: recorded
  heading/figure/table/page/bookmark targets and the
  references pointing at them, with dangling,
  duplicate-label, unreferenced and forward-reference
  audit and an insert-reference plan naming the exact
  text, behind the Writer Insert "X-ref" panel,
  `--cross-refs` CLI and `office.writer_cross_refs{,_record}`.
  The source document is unchanged.
- **Slides animation/triggers**: recorded per-object
  animations (appear/fade/fly-in/zoom/spin/wipe;
  on-click/with-previous/after-previous) with
  orphan-trigger, duplicate-order, click-delay,
  long-effect and beyond-deck audit and a preview
  timeline plan, behind the Slides Design "Animate"
  panel, `--slide-animation` CLI and
  `office.slides_slide_animation{,_record}`. Nothing is
  played or exported.
- **Store bundle depth**: bundle updates
  (update/apply-update), partial-refund plans (owned
  item only, pro-rata capped) and bundle-gifting plans
  (complete active bundles only, gift/confirm-gift) over
  the Leap-35 bundles and complete-my-bundle quote,
  behind the detail-view dialog (sixth row),
  `--bundle-depth` CLI and
  `store.bundle_depth_{list,record}`. Honest
  no-checkout: nothing is charged, refunded or sent.
- **Store currency/region pricing**: recorded per-region
  prices with tax-inclusive and availability flags,
  conversion estimates labelled with the recorded rate
  source and date, and an unavailable-priced/tax-mixed/
  variance/thin-coverage price audit, behind the
  detail-view dialog, `--region-pricing` CLI and
  `store.region_pricing_{list,record}`. No server is
  contacted and nothing is charged.
- All six: strict atomic 0600 sidecars
  (`theme-variants.txt`, `cf-manager.txt`,
  `cross-refs.txt`, `slide-animation.txt`,
  `bundle-depth.txt`, `region-pricing.txt`;
  symlink/corrupt/oversized refused),
  bounds/duplicates/illegal transitions refuse, secret-
  shaped material refused, demo fixtures refuse and
  persist nothing, en/es/fr/de strings, Light/Dark/Glass
  screenshots. Agent catalog pin 874 -> 886 measured
  (+12 Leap-43 verbs, sensitive reads,
  confirmation-gated writes with approver plans naming
  exact targets). Gallery 2352 -> 2370 exact. This
  builds the last six audited BOS candidates from
  Leap-42; the named BOS candidate backlog is now empty
  (newly noticed possible surfaces are listed in
  `docs/CORE_SUITE_GAPS.md`, not yet audited candidates).

### Backup + Office + Store Leap-42 (2026-12-19)
- **Office slide master editor**: recorded master layouts
  (title/title-content/section/two-content/blank/caption,
  placeholders, slides using each) plus theme colours
  (#RRGGBB) and heading/body fonts, with missing-
  placeholder, unused-layout and WCAG contrast audit and
  an apply-to-slides plan, behind the Slides "Master"
  panel, `--slide-master` CLI (`--add-layout` plan unless
  `--confirm`, `--save-sidecar`) and
  `office.slides_slide_master{,_record}`. The export
  writer still emits its fixed master; this adds the
  missing editor layer as a recorded model only — no
  deck is read and nothing is rendered, changed or
  exported.
- **Office print titles**: recorded repeat rows/columns,
  print area and page setup (orientation, paper, scaling,
  margins, header/footer, stated sheet dimensions) with a
  page-setup audit and a print-preview page plan (stated
  per-page estimate), behind the Sheets Home "Print
  titles" panel, `--print-titles` CLI
  (`--add-print-setup field=value` plan unless
  `--confirm`, `--save-sidecar`) and
  `office.sheets_print_titles{,_record}`. Nothing is
  rendered or printed.
- **Backup restore-point tagging/pinning**: recorded
  restore points (day, size, tags, pinned, note) with
  pin/unpin/tag steps, untagged/future/expiry-candidate
  findings and a retention plan (pinned kept), behind
  the health dialog, `--restore-tags` CLI (`--tags-add`,
  `--tags-as-of`) and `backup.restore_tags_{plan,record}`.
  Recorded points only: no snapshot is pinned, created
  or deleted on any backend.
- **Backup job priority/queue**: recorded priorities
  (critical/high/normal/low), weights, queued day,
  estimates and queue states with legal transitions, a
  computed run order with cumulative minutes, and
  starvation/critical-paused/long-job findings, behind
  the health dialog (buttons now 160px, four across),
  `--job-priority` CLI and
  `backup.job_priority_{plan,record}`. Queue model only:
  no scheduler is touched.
- **Store developer responses**: recorded response
  lifecycle (unanswered/draft/published/edited/
  moderated/removed), response templates
  (thanks/apology/fix-coming/support) and an audit of
  unanswered low-rating reviews, behind the detail-view
  dialog (new sixth button row), `--dev-responses` CLI
  and `store.dev_responses_{list,record}`. Local only:
  nothing is published and no reviewer is contacted.
- **Store search filters/facets**: recorded catalog
  entries (category, rating, price, size, age rating,
  platforms) with a strict filter model
  (category/free-paid/max-price/min-rating/platform/
  max-age, contradictions refuse) and facet counts over
  the filtered set, behind the detail-view dialog,
  `--search-facets` CLI and
  `store.search_facets_{list,record}`. Recorded model
  only: no server is searched.
- All six: strict atomic 0600 sidecars
  (`slide-master.txt`, `print-titles.txt`,
  `restore-tags.txt`, `job-priority.txt`,
  `dev-responses.txt`, `search-facets.txt`;
  symlink/corrupt/oversized refused),
  bounds/duplicates/illegal transitions refuse, secret-
  shaped material refused, demo fixtures refuse and
  persist nothing, en/es/fr/de strings, Light/Dark/Glass
  screenshots. Agent catalog pin 862 -> 874 measured
  (+12 Leap-42 verbs, sensitive reads,
  confirmation-gated writes with approver plans naming
  exact targets). Gallery 2334 -> 2352 exact. This
  closes the last three named BOS candidates (slide
  master, print titles, developer responses); the audit
  candidates built alongside were restore tagging,
  job priority and search facets.

### Backup + Office + Store Leap-41 (2026-12-19)
- **Office defined-names manager**: manager/audit surface
  over recorded defined names (sheet, reference validated
  against the grid, workbook/sheet scope, recorded use
  count, comment) with unused, overlap and large-range
  findings and a guarded delete plan (in-use names refuse
  without `force:`), behind the Sheets Formulas "Names"
  panel, `--defined-names` CLI (`--add-name`/`--delete-name`
  plan unless `--confirm`, `--save-sidecar`) and
  `office.sheets_defined_names{,_record}`. The sheet model
  already defined/deleted/renamed names and the inspector
  showed chips; this adds the missing manager layer.
  Recorded model only: no cells or formulas are rewritten.
- **Office data consolidation**: recorded source rows
  combined by label across sources (sum/count/average/
  min/max) with per-label source coverage, missing-source
  findings and a write-to-target plan naming exact cells,
  behind the Sheets Formulas "Consolidate" panel,
  `--consolidation` CLI and
  `office.sheets_consolidation{,_record}`. No sheet cells
  are read or written.
- **Office slide handouts**: recorded handout layout
  (slides per page 1/2/3/4/6/9, ruled notes lines, header/
  footer, slide titles with notes word counts) with a
  preview page plan and print-readiness findings, behind
  the Slides Show "Handouts" panel, `--handouts` CLI and
  `office.slides_handouts{,_record}`. Nothing is rendered,
  printed or exported.
- **Backup encryption audit**: recorded encryption posture
  per job (algorithm incl. weak des/3des/rc4 detection,
  key size consistency, key age, coverage percent, last
  verified day, enabled) with severity findings, a posture
  score and a remediation plan, behind the health dialog,
  `--encryption-audit` CLI (`--audit-add`, `--audit-as-of`)
  and `backup.encryption_audit_{plan,record}`. Recorded
  facts only: no key material is accepted or stored and
  nothing is re-encrypted or probed.
- **Store update-notes diff**: recorded release notes for
  two versions (category + text) with added/removed/
  unchanged diff and security-note highlighting; backwards
  versions and duplicates refuse, behind the detail-view
  dialog, `--update-notes-diff` CLI and
  `store.update_notes_diff_{list,record}`. Local only: no
  server is asked and no update is installed.
- **Store sandbox grants**: recorded per-app permission
  grants (filesystem/network/camera/microphone/location/
  contacts/notifications/clipboard/background, scope,
  granted/denied/pending/revoked legal transitions, expiry
  day) with expired, over-scoped-sensitive and pending
  findings, behind the detail-view dialog,
  `--sandbox-grants` CLI and
  `store.sandbox_grants_{list,record}`. Local decisions
  only: no live host grant is issued or revoked.
- All six: strict atomic 0600 sidecars
  (`defined-names.txt`, `consolidation.txt`,
  `handouts.txt`, `encryption-audit.txt`,
  `update-notes-diff.txt`, `sandbox-grants.txt`;
  symlink/corrupt/oversized refused),
  bounds/duplicates/illegal transitions refuse, secret-
  shaped material refused, demo fixtures refuse and
  persist nothing, en/es/fr/de strings, Light/Dark/Glass
  screenshots. Agent catalog pin 850 -> 862 measured (+12
  Leap-41 verbs, sensitive reads, confirmation-gated
  writes with approver plans naming exact targets).
  Gallery 2316 -> 2334 exact.

### Backup + Office + Store Leap-40 (2026-12-19)
- **Office readability + writing goals**: recorded word
  goal, target grade and progress snapshots (counts only,
  never text) plus Flesch reading ease / Flesch-Kincaid
  grade, sentence statistics, long-sentence and adverb
  counts and reading time over supplied text, behind the
  Writer Home "Readability" panel, `--readability` CLI
  (`--analyse-text`, `--record-snapshot` plan unless
  `--confirm`, `--save-sidecar`) and
  `office.writer_readability{,_record}`. Analysis measures
  supplied text only; no document is scanned or edited and
  syllables are a labelled vowel-group estimate.
- **Office subtotals + outline groups**: recorded data
  rows with per-group subtotals (sum/count/average/min/
  max), grand total, nested outline levels with collapse
  state, a visible-row plan and an insert-subtotal-rows
  plan naming exact positions, behind the Sheets Data
  "Subtotals" panel, `--subtotals` CLI (`--add-outline`
  plan unless `--confirm`) and
  `office.sheets_subtotals{,_record}`. Recorded model
  only: no sheet cells are read, inserted or hidden.
- **Backup job hooks**: recorded pre/post/on-failure hook
  definitions (program label, timeout, abort/continue
  failure policy, enabled, environment variable names
  only) with an exact run-order plan, behind the health
  dialog, `--job-hooks` CLI and
  `backup.job_hooks_{plan,record}`. Shell metacharacters,
  secret-shaped material, env values and destructive
  program labels refuse. Plan only: nothing is executed
  and the daemon does not run hooks yet.
- **Backup media rotation**: recorded removable-media
  pool (tape/disk/USB, capacity, available/in-use/
  offsite/retired, last-used day, writes) with cadence,
  offsite window, oldest-available-first next-media plan
  and offsite-due warnings, behind the health dialog,
  `--media-rotation` CLI and
  `backup.media_rotation_{plan,record}`. Recorded facts
  only: no drive is probed and nothing is mounted,
  written or ejected.
- **Store pre-orders**: recorded offers (release date
  validated as a real calendar date, price, deposit not
  over price, announced/open/closed/released/cancelled
  lifecycle) and local reservations (edition,
  auto-download, reserved/cancelled) with a release
  readiness plan naming the exact amount due, behind the
  detail-view dialog, `--preorder*` CLI (transition plan
  unless `--confirm`) and `store.preorder_{list,record}`.
  Local only: nothing is charged, reserved with a
  publisher or downloaded.
- **Store add-ons / DLC**: recorded add-on catalog (dlc/
  content-pack/season-pass/theme/soundtrack, price,
  required base version, listed/unlisted/retired) and
  ownership (owned/wishlist/refunded legal transitions,
  unlisted addons cannot become owned) with a
  complete-the-collection quote and a base-version
  install plan, behind the detail-view dialog,
  `--addons`/`--addon-*` CLI (ownership plan unless
  `--confirm`) and `store.addons_{list,record}`. Local
  only: nothing is bought, granted or installed.
- All six: strict atomic 0600 sidecars
  (`readability.txt`, `subtotals.txt`, `job-hooks.txt`,
  `media-rotation.txt`, `preorder.txt`, `addons.txt`;
  symlink/corrupt/oversized refused),
  bounds/duplicates/illegal transitions refuse, secret-
  shaped material refused, demo fixtures refuse and
  persist nothing, en/es/fr/de strings, Light/Dark/Glass
  screenshots. Agent catalog pin 838 -> 850 measured (+12 Leap-40 verbs, sensitive reads, confirmation-gated writes with approver plans naming exact targets).
  Gallery 2298 -> 2316 exact.

### Backup + Office + Store Leap-39 (2026-12-19)
- **Office table of figures + index generator**: recorded
  figure/table/equation captions and index terms with
  numbering-gap, page-order and dangling see-also audit,
  generated table of figures and alphabetically grouped
  index, and an insert plan (tof/index/both) naming the
  exact document, from one shared model behind the Writer
  Home "Figures" panel, `--figures-index` CLI (plan unless
  `--confirm`, `--save-sidecar`) and the
  `office.writer_figures_index{,_insert}` bus verbs.
  Recorded captions/pages only: nothing is scanned or
  paginated and the source file is unchanged.
- **Office autocorrect / autotext manager**: recorded
  corrections, abbreviations and autotext with duplicate/
  conflict and self-replacement refusal, a looping-entry
  audit and a named-change preview (whole-token,
  leading-capital preserved, two-initial-capitals fix,
  sentence capitalisation) that edits no document, behind
  the Writer Home "Correct" panel, `--autocorrect` CLI
  (`--preview-text`, `--add-entry` plan unless `--confirm`)
  and `office.writer_autocorrect{,_add}`. Nothing is
  learned automatically.
- **Backup alternate-location restore remap**: recorded
  restore plans mapping recorded snapshot files through
  longest-prefix path rules with per-rule conflict strategy
  (skip/rename/overwrite-plan), naming every mapped target,
  unmapped file and target collision, behind the health
  dialog, `--restore-remap` CLI and
  `backup.restore_remap_{plan,record}`. Plan only: nothing
  is restored, copied or overwritten and the alternate
  location is never probed.
- **Backup job dependency / order graph**: recorded job
  nodes with dependencies, exclusive groups and minute
  estimates; cycle-closing records/links refuse and roll
  back, unknown dependencies refuse, and the order plan
  names topological waves, group serialisation, disabled/
  blocked jobs and the critical-path estimate, behind the
  health dialog, `--job-deps` CLI and
  `backup.job_deps_{order,record}`. Plan only: the daemon
  does not enforce these dependencies yet.
- **Store editorial collections**: recorded curated
  collections (draft/published/archived, featured flag,
  ordered apps) with legal-transition and publish-
  readiness refusal (published needs apps + blurb), behind
  the detail-view dialog, `--editorial*` CLI (transition
  plan unless `--confirm`) and
  `store.editorial_{list,record}`. Local only: no store
  server publishes or features anything.
- **Store parental controls / age-rating gate**: recorded
  family profiles, per-app age ratings and approval
  requests/decisions checked as a local gate naming every
  blocker (age, blocked category, purchase gate, missing/
  pending/denied approval), behind the detail-view dialog,
  `--parental*` CLI (decision plan unless `--confirm`) and
  `store.parental_{check,approve}`. No age or identity is
  verified, no PIN exists in the model and nothing is
  installed or bought.
- All six: strict atomic 0600 sidecars
  (`figures-index.txt`, `autocorrect.txt`,
  `restore-remap.txt`, `job-deps.txt`, `editorial.txt`,
  `parental.txt`; symlink/corrupt/oversized refused),
  bounds/duplicates/illegal transitions refuse, secret-
  shaped material refused, demo fixtures refuse and
  persist nothing, en/es/fr/de strings, Light/Dark/Glass
  screenshots. Agent catalog pin 826 -> 838 measured
  (+12 Leap-39 verbs, sensitive reads, confirmation-gated
  writes with approver plans naming exact targets).
  Gallery 2283 -> 2298 exact.

### Backup + Office + Store Leap-38 (2026-12-19)
- **Office bibliography / citations manager**: recorded
  sources (book/article/web/report/chapter, authors, title,
  year, locator, citation count) with APA/MLA/Chicago
  entries and in-text markers, an uncited-source audit and
  an insert-citation plan naming the exact marker, from one
  shared model (`src/bibliography.rs`, strict atomic 0600).
  Credential-bearing locators refuse. Writer Review >
  Citations modal (two-step cite, en/es/fr/de; demo
  refuses), CLI `--bibliography <document> --sources
  <spec> [--style apa|mla|chicago] [--cite <key>
  [--confirm]] [--save-sidecar <dir>]`, bus
  `office.writer_bibliography` (sensitive read) +
  `office.writer_bibliography_cite` (sensitive,
  confirmation-gated). Recorded sources only: nothing is
  fetched or verified and citing rewrites no document file.
- **Office PDF export options**: page range, metadata
  (title/author/subject/keywords), tagged-structure and
  font-embedding plans (core-only/subset/full), image dpi,
  grayscale, bookmarks and annotation handling with an
  export plan naming the exact output, from one shared
  model (`src/pdf_options.rs`, strict atomic 0600).
  Password protection refuses outright (no secret is
  accepted or stored). Writer Review > PDF opts modal
  (two-step record, en/es/fr/de; demo refuses), CLI
  `--pdf-options <document> --options <spec> [--output
  <file.pdf>] [--confirm] [--save-sidecar <dir>]`, bus
  `office.writer_pdf_options` (sensitive read) +
  `office.writer_pdf_options_set` (sensitive,
  confirmation-gated). Tagged structure and embedded fonts
  are labelled plans only (the model exporter writes core
  Helvetica); recording options exports nothing.
- **Backup set export / import**: portable JSON job
  definitions (format/version pinned, strict parser:
  unknown or secret-like fields, duplicates and
  out-of-bounds values refuse the whole import) with a
  conflict plan (refuse/skip/rename naming every exact
  set/job), from one shared model (`src/backup_set.rs`,
  strict atomic 0600). Health dialog backup-set section +
  two-step record of the selected job (en/es/fr/de; demo
  fixture refuses), CLI `--backup-set <dir> [--set-add
  <spec>] [--set-export <name>] [--set-import <json>
  [--set-strategy refuse|skip|rename] [--set-confirm]]`,
  bus `backup.backup_set_export` (sensitive read) +
  `backup.backup_set_import` (confirmation-gated).
  Secrets are excluded by construction; importing records
  the set only — no job is created, no jobs file is
  written, no backup runs.
- **Store install size + device compatibility**: recorded
  per-app requirements (download/install/peak bytes, OS +
  minimum version, architectures, memory, display, touch)
  checked against a recorded device profile with every
  blocker named at exact numbers, from one shared model
  (`src/compat.rs`, strict atomic 0600). Detail > Size +
  compatibility dialog (en/es/fr/de; demo refuses), CLI
  `--compat/--compat-device/--compat-require/
  --compat-check`, bus `store.app_compat_check`
  (sensitive read) + `store.app_compat_record`
  (confirmation-gated). Recorded facts only: no device is
  probed, nothing is downloaded or installed, and the
  verified-install preflight still runs before any
  download. Agent catalog 818 -> 826
  measured; gallery 2271 -> 2283.

### Backup + Office + Store Leap-37 (2026-12-19)
- **Office document inspector**: recorded hidden metadata /
  comments / revisions / hidden text / custom XML /
  embedded-object findings with per-category totals and a
  remove plan naming the exact document, categories and
  item counts, from one shared model (`src/inspector.rs`,
  strict atomic 0600). Writer Review > Inspector modal
  (two-step remove, en/es/fr/de; demo refuses), CLI
  `--inspector <document> --findings <spec> [--remove
  <categories> [--confirm]] [--save-sidecar <dir>]`, bus
  `office.writer_inspector_report` (sensitive read) +
  `office.writer_inspector_remove` (sensitive,
  confirmation-gated). Findings are recorded only — the
  importer does not yet extract hidden parts from
  packages, and applying clears the record, never rewrites
  or claims to sanitise a source file.
- **Office external links manager**: recorded workbook /
  image / data / hyperlink / media links (linked/stale/
  broken, legal transitions only; broken revives only to
  stale via update, never claimed verified) with break and
  update plans naming exact targets, from one shared model
  (`src/external_links.rs`, strict atomic 0600).
  Credential- or token-bearing targets refuse, so secrets
  are never stored. Writer Review > Links modal (two-step
  break, en/es/fr/de; demo refuses), CLI
  `--external-links <document> --links <spec> [--break
  <name>|--update <name>=<target> [--confirm]]
  [--save-sidecar <dir>]`, bus
  `office.writer_external_links` (sensitive read) +
  `office.writer_external_link_update` (sensitive,
  confirmation-gated). Nothing is fetched or contacted;
  a source file is unchanged.
- **Backup job cloning / templates**: recorded templates
  (sources, destination, schedule, retention, exclusion
  count; secret-like labels refuse) with clone and
  instantiate plans naming the exact template and new job,
  from one shared model (`src/job_templates.rs`, strict
  atomic 0600). Health dialog template section + two-step
  clone of the selected job (en/es/fr/de; demo fixture
  refuses), CLI `--job-templates <dir>
  [--template-clone <spec>] [--template-instantiate
  <template>=<job>]`, bus `backup.job_templates_list`
  (sensitive read) + `backup.job_template_clone`
  (confirmation-gated). Instantiating is a plan only: no
  job is created, no jobs file is written, no backup runs.
- **Store app detail media + declarations**: recorded
  media gallery items (kind, local label, required alt
  text, dimensions; remote URLs refuse), permission
  declarations (purpose, required/optional) and privacy
  declarations (collected/shared/not-collected, purpose
  required unless not-collected) with a completeness plan
  naming gaps, from one shared model
  (`src/detail_media.rs`, strict atomic 0600). Detail >
  Media + privacy dialog (en/es/fr/de; demo refuses), CLI
  `--app-detail/--detail-media/--detail-permission/
  --detail-privacy/--detail-plan`, bus
  `store.app_detail_list` (sensitive read) +
  `store.app_detail_declare` (confirmation-gated).
  Declarations only: no store server, review process or
  permission backend exists, so nothing is verified,
  published or granted. Agent catalog 810 -> 818 measured;
  gallery 2259 -> 2271.

### Backup + Office + Store Leap-36 (2026-12-19)
- **Backup stated-zone daemon tick**: the Leap-32 local
  assessment now executes — schedules read as local
  wall-clock in a stated zone (fixed offset, US/EU DST;
  spring-forward gap shifts forward, fall-back overlap
  takes the earlier occurrence, so a daily job runs
  exactly once per local day) through the same per-job
  lock + persisted failure-backoff path as the UTC tick,
  from one shared model (`src/zone_tick.rs`). Service
  dialog zone-tick plan + two-step run (en/es/fr/de;
  demo jobs refuse), CLI `--daemon-zone-plan <jobs>
  --tz <zone>` / `--daemon-zone-once <jobs> --tz <zone>
  [--skip-missed]`, bus `backup.zone_tick_plan`
  (sensitive read) + `backup.zone_tick_run`
  (confirmation-gated, approver text names the exact
  jobs). The host zone is never guessed; retention is
  never run implicitly.
- **Backup target health**: recorded targets (local /
  removable / network, capacity/used, last success,
  last check, reachability states with legal transitions
  only) with stale, capacity-pressure (75%/90%),
  never-checked and unreachable warnings from one shared
  model (`src/target_health.rs`, strict atomic 0600).
  Health dialog target section + two-step destination
  check (en/es/fr/de; demo fixture refuses), CLI
  `--target-health <dir> [--target-record <spec>]
  [--target-check <id>]`, bus
  `backup.target_health_list` (sensitive read) +
  `backup.target_health_check` (confirmation-gated).
  Local/removable checks are real metadata probes that
  write nothing; network targets refuse — no probe
  backend exists and nothing is contacted.
- **Office what-if analysis**: scenario manager, goal
  seek (bisection inside stated bounds; unbracketed
  targets refuse, never extrapolates) and one/two-
  variable data tables over a safe formula model
  (variables, arithmetic, min/max/abs/sqrt; unknown
  variables, division by zero and non-finite results
  refuse; strict atomic 0600 sidecar). Sheets Data >
  What-if modal (scenarios/goal/table views, two-step
  scenario apply, en/es/fr/de; demo refuses), CLI
  `--whatif <formula> --vars x=1,y=2 [--scenario
  Name:x=2] [--goal var:target:lo:hi] [--table
  var:v1,v2 [--table2 var:v1,v2]] [--save-sidecar
  <dir>]`, bus `office.sheets_what_if_evaluate` +
  `office.sheets_what_if_goal_seek` (both sensitive
  reads). Preview only: applying writes model values,
  not sheet cells; Excel scenario/goal-seek interop is
  not implemented.
- **Store price history + sale alerts**: recorded price
  observations (exact cents/currency/source/time,
  current/lowest/highest per app) and sale-alert rules
  (armed/triggered/paused/expired, terminal states never
  re-arm; an observation at/below target triggers
  locally, an expired alert lapses instead of firing)
  from one shared model (`src/price_history.rs`, strict
  atomic 0600). Detail > Price history dialog
  en/es/fr/de, CLI `--price-history/--price-record/
  --price-alert [--confirm]`, bus
  `store.price_history_list` (sensitive read) +
  `store.price_alert_plan` (confirmation-gated). Local
  records only: no price feed, account or notification
  backend exists, so nobody is notified and nothing is
  bought. Agent catalog 802 -> 810 measured; gallery
  2247 -> 2259.

### Backup + Office + Store Leap-35 (2026-12-19)
- **Office tracked changes + redline**: two drafts align
  into pending insert/delete/replace/format changes with
  authors; accept/reject one, all, or by author (already
  resolved, unknown id, or nothing pending in scope all
  refuse; rejecting everything reproduces the original
  exactly) from one shared model
  (`src/tracked_changes.rs`, strict atomic 0600 sidecar).
  Writer Review > Changes modal (labelled demo revision,
  accept/reject-all, en/es/fr/de; demo applies nothing),
  CLI `--tracked-changes <base> --revised <file> --author
  <name> [--resolve scope] [--save-sidecar <dir>]`, bus
  `office.writer_tracked_changes_preview` (sensitive
  read) + `office.writer_tracked_changes_apply`
  (sensitive, confirmation-gated). Word/LibreOffice
  revision interop (w:ins/w:del) is not implemented.
- **Backup bandwidth + schedule windows**: per-job
  throttle (KiB/s), allowed hours (may wrap midnight),
  metered policy (allow/pause/throttle) and battery
  pause, with a pure assessment (allowed/paused with
  reasons, effective rate, ETA, next allowed hour) from
  one shared model (`src/transfer_window.rs`, strict
  atomic 0600 in the job directory). GUI Window dialog
  (preset cycle + two-step record, en/es/fr/de), CLI
  `--transfer-window <job-id> [--window-spec ...]
  [--window-at HH:MM] [--window-metered]
  [--window-battery] [--window-bytes n]
  [--window-record]`, bus `backup.transfer_window_assess`
  (sensitive read) + `backup.set_transfer_window`
  (confirmation-gated). Assessment only: the daemon does
  not yet enforce throttling or windows during a run.
- **Store library/family sharing**: owned / shared-out
  (family members, cap 6) / shared-in / borrowed /
  revoked records with legal transitions only (revoked
  is terminal; borrowed apps cannot be shared out) and a
  share plan naming the exact app and member (strict
  atomic 0600 `sharing.txt`). Detail > Sharing dialog
  en/es/fr/de, CLI `--sharing/--sharing-record/
  --sharing-plan [--confirm]`, bus `store.sharing_list`
  (sensitive read) + `store.sharing_plan`
  (confirmation-gated). Local records only: no store
  account or family backend exists, so nobody is invited
  or granted access.
- **Store app bundles**: recorded bundles (items with
  individual prices, bundle price below the parts sum)
  with complete-my-bundle quotes (owned credit, exact
  missing apps, saving vs buying separately, negative
  saving reported) and recorded plans (strict atomic
  0600 `bundles.txt`). Detail > Bundles dialog
  en/es/fr/de, CLI `--bundles/--bundle-record/
  --bundle-quote/--bundle-plan [--confirm]`, bus
  `store.bundle_quote` (sensitive read) +
  `store.bundle_plan` (confirmation-gated). Quote/plan
  only: no checkout or payment backend exists, so plans
  buy nothing. Agent catalog 794 -> 802 measured;
  gallery 2235 -> 2247.

### Backup + Office + Store Leap-34 (2026-12-19)
- **Office mail merge**: template `{{field}}` placeholders
  merged against a CSV/contacts data source with explicit
  field mapping (`field=column`), per-record preview
  (missing values named, never silently blank) and a
  merge-to-documents plan (document names, missing list,
  size estimate) from one shared model
  (`src/mail_merge.rs`); Writer Review > Mail merge modal
  (document template + sheet records, record cycling,
  en/es/fr/de), CLI `--mail-merge <template> --source
  <data.csv> [--map ...] [--record n]`, bus
  `office.writer_mail_merge_preview` (sensitive read).
  Saved merge jobs keep mapping + labels only, never
  record values (strict atomic 0600). Plan/preview only:
  nothing is sent, printed or written; bounds refuse.
- **Backup recovery-kit export plan**: printable summary
  (job, target, key fingerprint, escrow choice
  print/trusted-person/institution/split-shares, recovery
  steps) from one shared model (`src/recovery_kit.rs`);
  GUI Recovery kit dialog (escrow cycle + two-step
  re-record, en/es/fr/de), CLI `--recovery-kit <job-id>
  --kit-fingerprint <hex> [--kit-escrow ...]
  [--kit-record]`, bus `backup.recovery_kit_plan`
  (sensitive read) + `backup.recovery_kit_record`
  (confirmation-gated). Fingerprint is hex-groups only;
  passphrase/key material is never stored, printed or
  transmitted and no escrow service is contacted
  (split-share generation is plan-only and says so).
- **Store per-app storage usage + clear-cache plan**:
  recorded sizes by category (app/cache/logs/data/
  documents/downloads) with safe/unsafe clear
  classification; only cache/logs ever enter the two-step
  clear plan naming exact targets and bytes (strict
  atomic 0600 `storage-usage.txt`). Detail > Storage
  dialog en/es/fr/de, CLI `--storage/--storage-record/
  --storage-clear-plan [--confirm]`, bus
  `store.storage_usage_list` (sensitive read) +
  `store.storage_clear_cache_plan`
  (confirmation-gated). Plan only: nothing is measured
  live or deleted; no clear executor yet.
- **Store gift/redeem code plan**: `CRAB-XXXX-XXXX-XXXX`
  format + checksum validation and recorded redeem plans
  (planned/cancelled/redeemed-elsewhere, legal moves
  only; strict atomic 0600 `gift-redeem-plans.txt`).
  Detail > Gift code dialog en/es/fr/de, CLI
  `--gift-validate/--gift-plan/--gift-plans`, bus
  `store.gift_code_validate` (sensitive read) +
  `store.gift_redeem_plan` (confirmation-gated). Codes
  are never stored or logged (masked form only); no
  account/balance backend exists, so nothing is redeemed
  or credited. Agent catalog 787 -> 794 measured;
  gallery 2223 -> 2235.

### Backup + Office + Store Leap-33 (2026-12-19)
- **Office chart analytics**: trendlines (linear, log,
  exponential, power, quadratic, moving average), forecast
  both directions, error bars (fixed/percent/std-dev/
  std-err) and data labels over a sheet range from one
  shared model (`src/chart.rs`); Sheets Data > Chart modal
  with drawn bars/trendline/error caps and preset cycling
  en/es/fr/de, CLI `--chart <file.csv|.crabsheet> --range
  A1:B7 --spec 'trend:linear forecast:2 error:percent:5
  labels:value'`, bus `office.sheets_chart` (sensitive
  read). Analytics only: no editable chart part is written
  to .xlsx/.ods/.pptx; bounds refuse, never clamp.
- **Backup verification schedule + integrity history**:
  per-job schedule (daily/weekly/monthly/off/
  every:<days>d[:tier][@HH:MM+<mins>m], manifest vs
  full-hash tiers labelled honestly) with due/overdue
  assessment and an append-only integrity record history
  (strict atomic 0600 `verify-schedule.txt`,
  symlink/corrupt/oversized refused, full history refuses
  rather than dropping evidence). GUI Verify... dialog
  with schedule cycling and two-step verify-and-record
  en/es/fr/de, CLI `--verify-schedule/--verify-set/
  --verify-record/--verify-tier/--verify-snapshot`, bus
  `backup.verification_schedule` (sensitive read) +
  `backup.set_verification_schedule` +
  `backup.record_verification` (confirmation-gated).
  Assessment only: no background daemon verifies anything;
  history is unsigned local evidence.
- **Store ratings/reviews + moderation**: local-only
  reviews (pending/approved/flagged/rejected with legal
  transitions only, one active review per author per app,
  approved-only aggregates; strict atomic 0600
  `reviews.txt`). Detail > Reviews dialog en/es/fr/de,
  CLI `--reviews/--review-submit/--review-moderate`, bus
  `store.reviews_list` (sensitive read) +
  `store.review_submit` + `store.review_moderate`
  (confirmation-gated). Nothing is published, transmitted
  or synced; no account/server backend.
- **Store download queue**: persisted queue state
  (queued/active/paused/verifying/ready/failed/cancelled,
  size/hash integrity states, pause/resume/retry, priority
  + concurrency bounds, ETA; strict atomic 0600
  `download-queue.txt`, forged Ready without hash-ok
  refused). Detail > Download queue dialog en/es/fr/de,
  CLI `--download-queue/--download-queue-apply`, bus
  `store.download_queue_list` (sensitive read) +
  `store.download_queue_apply` (confirmation-gated).
  State only: bytes still move through the
  verified-manifest download path; install is separate.
  Agent catalog 778 -> 787 measured; gallery 2211 -> 2223.

### Backup + Office + Store Leap-32 (2026-12-19)
- **Store batch install/uninstall GUI + bus**: Batch dialog
  (Updates/Library) with mode toggle, pick list, whole-batch
  plan and two-step Plan -> Confirm bound to mode + picks +
  plan summary; install executes the journaled on-disk batch
  from Downloads artifacts verified size/SHA-256 against the
  signed entry, uninstall executes the journaled on-disk
  batch, demo/preview/malformed state refuse. Six facade
  batch verbs registered on the bus (destructive,
  confirmation-gated, approver plan names apps/artifacts).
- **Store wishlist / collections**: local-only wished apps
  grouped by collection (strict atomic 0600 persistence,
  symlink/corrupt refused), Detail > Wishlist dialog
  en/es/fr/de, CLI `--wishlist` / `--wishlist-toggle`, bus
  `store.wishlist_list` + `store.wishlist_toggle`. Wishing
  downloads, installs and transmits nothing; no account or
  sharing backend.
- **Backup local-time due + orchestrated tick bus**:
  `assess_job_local` stated-zone due assessment incl. DST
  gap shift (CLI `--tz-due`, bus `backup.local_due`, service
  dialog zone cycling en/es/fr/de) and bus registration for
  `backup.run_orchestrated_tick` with optional fingerprint
  binding. Daemon tick still assesses on the UTC template.
- **Office pivot materialise verb**:
  `office.sheets_pivot_materialise` writes pivot values into
  an empty target rectangle (non-empty/overlapping target
  refuses whole, 1M-cell cap); materialised values, not a
  live pivotTable part. Agent catalog 767 -> 778 measured;
  gallery 2199 -> 2211.

### Explorer network + archive-open worker jobs (2026-12-18)
- **Network locations no longer block the window**: connect,
  browse, download (single + recursive), paste-upload, delete,
  rename, and new-folder run on a worker thread behind a modal
  progress dialog (shared JobWorker machinery; listing snapshot
  behind the dialog, Esc/Cancel between items on tree walks,
  cancel-before/after with result discard for single
  transfers/listings/connects). Core FTP recursive walks gained
  progress variants with typed cancelled reports; the
  protocol-neutral tree walker matches. Connect failures are
  typed: unreachable, auth-refused, host-key unknown/changed
  (prompt stays modal on the UI thread), and plain failures are
  distinct; session passwords move with the job, are scrubbed
  on failure/cancel, and never reach logs or disk. Remote
  delete is now confirmation-gated (permanent, no trash).
- **Archive open is asynchronous**: opening an archive (read +
  listing decode, RAR volume-set load, nested archives) and
  opening one entry run on the archive worker with the same
  modal progress dialog, password prompt/retry through the
  worker, and cancel discarding the decoded listing/entry.
  A cheap magic sniff keeps the synchronous not-an-archive
  fallback (handler policy) exact. Single-entry / solid-7z
  decode limits are stated in the dialog.

### Guest serve status freshness stamp (2026-12-18)
- **Serve status snapshots are stamped, and stale live
  snapshots no longer read as up**: `guest-agent serve
  --status-file` (and `vm guest serve`) now publish v2
  snapshots (`crabby-guest-serve-status 2`) stamped on
  every publish with `writer-pid`, `updated-epoch-secs`,
  and the bound socket's `socket-dev`/`socket-ino`
  (0 = unknown/unbound; bind-error publish stamped with
  no socket identity, initial publish after bind so its
  identity is real). Legacy v1 snapshots still parse,
  unstamped. `guest-agent status` and `vm guest status
  --status-file PATH` print a freshness verdict (`live`,
  `writer-gone`, `socket-mismatch`, or `legacy snapshot`
  with freshness unknown, plus writer pid and snapshot
  age) and exit 1 when a `listening`/`serving` snapshot's
  stamp proves it stale — for `vm guest status` even when
  a socket file is still present, so two stale artefacts
  no longer agree into exit 0; legacy and terminal
  snapshots keep exit 0. The stamp proves writer/socket
  identity at publish and writer liveness now, still not
  a heartbeat: counts stay last-reported, `live` means
  "not proven gone" (a reused pid reads live), and no
  guest attachment is proven. Fixture/socket CLI evidence
  only; live QEMU guest and shell/UI consumer still owed.

### Installer recovery hardening follow-ups (2026-12-18)
- **Journal parent pin + serial-first recovery match**
  (Remy cross-review follow-ups on #655/#657): preparing
  the canonical journal parent now refuses a pre-existing
  state directory with group/other permission bits or a
  foreign owner (effective uid where knowable) instead of
  accepting it as-is — refusal, never silent chmod/chown;
  ancestors above the state directory are not pinned.
  Recovery identity re-probe now matches the sealed disk
  serial first, so sdX renumbering across a reboot still
  finds the target; duplicate serial matches (or duplicate
  device paths when no serial was sealed) classify as
  `target-ambiguous` manual intervention rather than
  first-wins, and a path match never overrides a sealed
  serial. Fixture evidence only; execution remains
  gate-refused, QEMU/hardware recovery proof still owed.

### Mail focus/waiting/attachments/forecast; Calendar load/focus/RSVP/series; Notes health (2026-12-19)
- **Mail Leap-34** (`--view focus|waiting|attachaudit|forecast`):
  focused-inbox queue with explainable per-message scores
  (every point listed; snoozed mail hidden until due via
  the existing snooze queue) and confirmed batch actions
  (archive/flag/snooze/mark-read, never delete);
  waiting-on tracker over all Sent mail (no stored reply
  referencing it, nudge draft text only, watch adds a
  follow-up reminder); attachment audit (risky/disguised
  double-extension/large/duplicate by name+size, files
  never opened); per-folder growth forecast (30-day
  stored-size extrapolation, quota ETA unknown unless a
  quota is recorded).
- **Calendar Leap-34** (`--dialog load|focusblocks|rsvp|series`):
  meeting-load analytics (union minutes, back-to-back,
  longest gap, work share; visible calendars, all-day/free
  excluded); focus-block finder with confirmed booking
  that re-checks the slot is free; RSVP tracker from
  stored PARTSTATs with stale flags and free-alternative
  suggestions; recurring-series health (orphan overrides,
  exception load, ending within 30 days).
- **Notes Leap-34** (Health panel): library health score
  aggregating orphan/broken-link/duplicate-title/stale/
  untagged/empty/unfiled detection with click-to-note
  rows; tag taxonomy near-duplicate suggestions
  (plural/separator/typo) with two-click confirmed merge
  (live notes only); hub notes by link graph; checklist
  and reminder rollup.
- Sixteen agent verbs (Mail 5, Calendar 6, Notes 5;
  mutating always-confirm, sensitive; P1 pin 402 -> 418).
  Audit substitutions: snooze/follow-up queues, link
  primitives already existed; Leap-34 aggregates and
  automates over them.

### Mail query/retention/source/identities; Calendar picker/attachments/planner/travel/escalation (2026-12-19)
- **Leap-32 GUI gaps closed**: smart-folder query text
  editing with live operator validation (inline error names
  the bad operator, save only when valid); mailbox import
  GUI apply bound to the dry-run file hash (changed file
  refuses) with quarantine list and dedupe counts; export
  GUI writes mbox + manifest and diagnostics export writes
  a redacted report + copy-summary, both overwrite-confirm
  and never silent; resource booking event picker with
  conflict check before confirm and sharing new-invitee
  creation (address + role, Owner excluded).
- **Mail**: per-folder retention/archive policies (age/size
  rules, legal-hold/flagged/unread exemptions, dry-run
  report, confirmed apply to Archive/Trash only, never
  permanent delete, never auto-run); message source/header
  inspector (headers reconstructed from stored fields --
  raw RFC 5322 block is not retained, stated in the UI --
  authentication summary, redacted copy to clipboard);
  print preview model with escaped standalone HTML export
  (printing itself is the OS dialog); identity/signatures
  manager (multiple identities, signature + reply-to +
  S/MIME/PGP crypto defaults linked to readiness, preview,
  validated JSON, persisted re-validated, no private keys;
  GUI add creates a validated placeholder identity, full
  field editing is via JSON/agent upsert).
- **Calendar**: event attachments (file references + inline
  small files with caps, ATTACH URI/inline export, scan
  state honest unknown until a scanner reports); advanced
  search filters (text/attendee/location/category/date
  range) with saved filter sets; week planner move/resize
  plan with conflict re-check and keyboard alternative
  (arrows move, Shift+arrows resize; GUI target is the next
  event from focus); timezone travel mode (home + travel
  dual display, all-day/floating never converted,
  departure/arrival leg model with airport codes);
  reminder escalation (multiple reminders per event,
  snooze raises level, dismiss/overdue states persisted).
- Eighteen agent verbs (Mail 8, Calendar 10; mutating
  always-confirm, rest assess/plan, all sensitive, agent
  file writes none); P1 pin 384 -> 402.

### Mail contacts/import/smart/diagnostics; Calendar resources/sharing/year (2026-12-19)
- **Contacts completion**: BDAY/ANNIVERSARY (incl. yearless
  `--MM-DD`), distinct CATEGORIES and PHOTO reference
  modelling on contacts with vCard round-trip (binary PHOTO
  preserved verbatim, never decoded); group rename and
  membership editing, compose-to-group expansion with
  dedupe and named no-e-mail skips, duplicate detection
  with a field-level merge plan (conflicts need explicit
  choices, never auto-merge), and birthday/anniversary
  records sourced from the real address book (Leap-31 demo
  records stay labelled).
- **Mailbox import/export**: mbox Content-Length handling
  (mboxo/mboxrd `From_` escaping already existed), .eml
  import with per-message validation, dry-run preview,
  Message-ID dedupe against the account and within the
  file, malformed-message quarantine, caps; export
  folder/thread/selection to mbox or an .eml set with a
  manifest (counts, byte sizes, FNV-1a integrity
  checksums). Agent verbs write no files.
- **Smart folders**: manager over operator searches
  (from/to/subject/body/date/flag/attachment/size) with
  live count badges, pin-to-sidebar, edit/duplicate/
  delete-with-confirm, validated JSON import/export,
  persisted and re-validated on load (Leap-25 saved
  searches remain).
- **Account diagnostics**: redacted per-account health
  panel (reachability plan states, last sync, folder
  counts, quota, auth method, TLS version/cipher when
  recorded else honestly unknown, error history with
  plain-language explanations and fixes), connection-test
  plan (DNS/TCP/TLS/auth, session-gated, credentials never
  shown/logged), exportable redacted report.
- **Rooms & resources**: local directory (rooms/equipment,
  capacity, location, features), bookings attached to
  events, conflict detection, per-resource availability
  timeline, booking-request plan (iTIP-free local model,
  nothing sent automatically).
- **Shared calendar permissions**: owner/editor/viewer/
  free-busy-only invitees with role + status, permission
  decision preview (free-busy hides details), delegation
  (act-on-behalf, editor+), revoke plan; local records
  only, no server sync claimed.
- **Year view + activity heatmap**: 12 mini months with
  today marker and density cells, per-day intensity,
  busiest-day/active-day/streak stats, click-through to
  month, category filter honoured.
- Agent verbs +17 (Mail 9, Calendar 8; mutating
  always-confirm, all sensitive). Screenshots +21
  (Mail contacts32/importexport/smart32/diagnostics and
  Calendar resources/sharing32/year32 trios).

### Mail S/MIME certs/templates/reminders; Calendar categories/work-hours/agenda (2026-12-19)
- **S/MIME certificate store + CMS signing construction**:
  public-certificate-only store (PEM/DER import; any
  private-key block refuses the whole import and is never
  stored or logged; signing key is an opaque OS-keychain
  handle), subject/issuer/serial/validity/KeyUsage/EKU/
  email-SAN parsing, expiry/not-yet-valid/wrong-usage
  warnings, per-identity default cert, recipient lookup
  feeding the Leap-30 compose readiness matrix with real
  store state. CMS SignedData construction for opaque
  (`application/pkcs7-mime`) and clear-signed
  (`multipart/signed`) via a signer callback, verified in
  tests through the existing S/MIME assessor. Live GUI
  signing is plan-only until the host binds an OS-keychain
  signer; the exact missing piece is named. Chain trust
  and revocation are not validated.
- **Canned responses**: template library with categories,
  `{name}`/`{sender}`/`{subject}`/`{date}`/
  `{sender_email}`/`{my_name}`/`{my_email}`/`{greeting}`
  placeholders, validation, sample-value preview, insert
  into a draft (never sends), JSON import/export with
  per-row validation, persisted and re-validated on load.
- **Snooze + follow-up reminders**: unified reminder list
  over the existing snooze/follow-up queues, thread-aware
  (JWZ) reply detection, due/overdue/replied/resurfaced
  states with an injected clock, badge counts. Nothing is
  sent automatically.
- **Calendar categories/colours/sets**: category book with
  contrast-checked label text, standard + Okabe-Ito
  colour-blind-safe palettes, per-event assignment (plain
  name in ICS `CATEGORIES`), filter chips, named calendar
  sets with one-click visibility switching, persisted in
  store meta and re-validated on load.
- **Working hours / OOO / locations / travel**:
  per-calendar working hours with outside-hours flagging
  (all-day exempt), out-of-office decline-new plan with a
  message template (declines/auto-replies go to Crabby
  Mail for review; Calendar sends nothing), typed event
  locations (room/link/address, links never fetched),
  travel-time buffers widening events for conflict checks
  with departure-reminder plans.
- **Agenda print/export + birthdays**: printable agenda
  grouped by day (all-day first, category colours, typed
  locations) with escaped plain-text/HTML export;
  birthday/anniversary annual events generated from
  host-supplied contact dates (the mail address book has
  no BDAY field yet) with age/years labels, reminder
  defaults, and dedupe. Real OS printing is owed.
- Agent verbs: Mail `smime_cert_list`, `smime_cert_assess`,
  `template_list`, `template_render_plan`,
  `reminder_assess`, `snooze_plan` (sensitive reads) and
  `smime_cert_import`, `smime_cert_remove`, `snooze_apply`
  (sensitive, always-confirm); Calendar `category_list`,
  `working_hours_assess`, `ooo_plan`, `travel_assess`,
  `agenda_assess`, `agenda_export_plan`, `birthday_plan`
  (sensitive reads, assess/plan only). P1 pin 351 -> 367
  (measured from registry output; see AGENT_API_MATRIX).
- Gallery 2223 -> 2241 (+18 Light/Dark/Glass trios).

### Mail list/Autocrypt/compose-crypto; Calendar polls/templates/scope (2026-12-19)
- **Mailing-list actions (RFC 2369/2919/8058)**: List-Id/
  Post/Help/Subscribe/Unsubscribe parsing, reading-pane
  banner, list dialog with draft/confirm/refused rows.
  Mailto targets open a reviewable compose draft; HTTPS
  targets are never fetched automatically; HTTP/exotic
  targets are refused. One-click unsubscribe builds the
  exact POST plan and requires explicit confirmation of
  the exact host; the live POST is session-gated and is
  not sent from the dialog. Never auto-unsubscribes.
- **Autocrypt Level 1 readiness**: Autocrypt/Gossip header
  summaries (fingerprint/user IDs/created/expiry when
  parseable, secret keydata refused, never trusted),
  gossip collection only for actual recipients, peer
  last-seen/freshness with stale warnings, and a
  per-recipient mutual/nopreference/gossip-only/stale/
  missing readiness dialog.
- **Compose crypto plan**: per-recipient PGP/S-MIME
  readiness matrix (present/expired/missing/untrusted/
  revoked), sign-only vs encrypt+sign decision,
  blocked plaintext downgrade until explicitly confirmed,
  memory-hole-style subject-protection header plan, and
  secret-free draft crypto state. PGP uses the existing
  verified compose path; S/MIME compose is plan-only.
- **Scheduling polls**: local candidate slots/invitees,
  yes/if-needed/no votes, ranked tally, timezone-correct
  slot display, deadline/reminder plan, JSON export/import
  with re-validation, and confirm-to-finalize into a real
  event (invitations are not sent automatically).
- **Event templates + duplication**: template library
  (title/location/duration/reminders/attendees/categories,
  simple recurrence shape), apply-to-new-event with
  confirmation, duplicate single event/whole series with
  date shift, JSON import/export validation, persisted in
  store meta and re-validated on load.
- **Recurring occurrence scope editor**: this occurrence /
  this and following / entire series plan and confirmed
  apply, EXDATE + RECURRENCE-ID overrides, series split
  with COUNT/UNTIL recomputation and fresh UID, exception
  list with revert, ICS round-trip tests. The GUI edit
  apply currently demonstrates a location change; the
  model carries the full occurrence-edit fields.
- Agent verbs: Mail 3 assess/plan, Calendar 6
  (poll finalize always-confirm; scope apply not exposed).
  P1 pin 342 -> 351 (see AGENT_API_MATRIX for measurement).

### Mail ManageSieve/threading/duplicates; Calendar VTIMEZONE/conflicts/import dedupe (2026-12-19)
- **ManageSieve client (RFC 5804)**: capability/banner
  parsing, AUTHENTICATE planning (PLAIN/LOGIN only over
  TLS or loopback, credentials session-only, never stored
  or logged), LISTSCRIPTS/GETSCRIPT/PUTSCRIPT/SETACTIVE/
  DELETESCRIPT/RENAMESCRIPT/CHECKSCRIPT/HAVESPACE command
  builders + response parsers incl. literals, NO/BYE
  taxonomy, name/size validation, active tracking. Server
  Scripts dialog lists scripts with the active badge,
  view/edit, activate/deactivate, two-click delete, check
  result, and honest not-connected states. No live server
  proof is claimed.
- **Conversation threading (JWZ)**: References/In-Reply-To
  graph with missing-parent placeholders, cycle breaking,
  subject fallback only when headers are absent, flatten
  with depth, unread/flagged/attachment rollups, and
  persisted collapse/expand. Conversation toggle, threaded
  rows with count badges, thread summary header.
- **Duplicate detection**: exact Message-ID plus
  near-duplicate (normalized subject/sender/body hash)
  groups with a keep recommendation; never auto-deletes.
  Review dialog with keep selection and a confirmed
  move-to-trash plan; agent verb is assess-only.
- **VTIMEZONE generation + observance engine**:
  STANDARD/DAYLIGHT observances for UTC, America/New_York/
  Chicago/Denver/Los_Angeles, Europe/London/Paris/Berlin,
  Asia/Kolkata/Tokyo/Shanghai, Australia/Sydney and
  Pacific/Auckland; offset lookup with documented,
  selectable DST gap (shift forward) / overlap (earlier)
  policies; local<->UTC conversion wired to the editor
  timezone picker; export includes VTIMEZONE for non-UTC
  named zones, import parses foreign observances (a
  definition identical to the generated one canonicalizes
  back to the named zone); DST transitions tested
  2024-2027.
- **Conflict detection + reschedule suggestions**: overlap
  per calendar/attendee with all-day and TRANSP handling,
  editor conflict banner, working-hours-aware suggestion
  engine (duration preserved, free-busy honoured when
  present, ranked, honest when none), GUI panel with
  apply. Agent verb is assess/plan only.
- **Import dedupe + conflict resolution**: ICS preview
  classifying new/duplicate (UID+SEQUENCE)/updated/
  conflicting, per-item keep existing/replace/keep both
  (new UID), bulk choices, report summary, preview dialog.
  Nothing is silently overwritten.

### Mail TNEF/DKIM/S-MIME; Calendar CalDAV scheduling/WebCal (2026-12-19)
- **TNEF (winmail.dat) decoding**: `application/ms-tnef`
  parts expand at import into the real attachments and
  body Outlook hid inside them (MAPI properties, LZFu
  RTF decompression to text, checksum-verified
  attributes, OLE named never executed), with a
  reading-pane banner.
- **DKIM cryptographic verification**: every
  `DKIM-Signature` checked over raw bytes (body hash,
  header signature, identity/expiry/query rules, From
  alignment reported separately); keys caller-supplied or
  DNS on explicit request, no DNSSEC, pass is not trust.
- **S/MIME assessment**: CMS SignedData/EnvelopedData
  parsing, certificate summaries, and signature
  verification against embedded certificates (chain not
  validated); encrypted mail is summarised, never
  decrypted. Import records a banner summary and recovers
  opaque signed content as the body.
- **CalDAV scheduling (RFC 6638)**: schedule inbox/outbox
  discovery, freebusy-query, confirm-gated iTIP outbox
  delivery with per-recipient schedule-response parsing,
  and schedule-inbox listing; hrefs origin-pinned,
  credentials session-only.
- **WebCal subscriptions**: webcal/https feeds as
  read-only calendars with conditional refresh
  (ETag/Last-Modified), same-origin redirect pinning,
  clamped refresh intervals, and failure keeping the
  previous events; Subscriptions dialog in the sidebar.

### Mail CardDAV incremental/ARC verify; Calendar CalDAV components/presence publishing (2026-12-19)
- **CardDAV incremental sync**: stored sync tokens drive
  RFC 6578 sync-collection rounds (multiget for changed
  cards, tombstones honoured, expired/unsupported/
  truncated rounds fall back to a full listing by name,
  credential refusals never do, token advances only on
  clean rounds).
- **ARC cryptographic verification**: RFC 8617 chain
  signatures (highest AMS + every seal) verify in pure
  Rust over raw message bytes with caller-supplied or
  explicitly fetched DNS keys; missing keys are
  Unverifiable, never a pass, and the stored-mail banner
  stays structural.
- **CalDAV tasks/journal sync**: VTODO/VJOURNAL sync in
  the event collection behind the server's supported-
  component-set gate, with conflicts reported and deletes
  propagated only through explicit sync.
- **Presence publishing gates**: off by default, named
  audience, per-field opt-ins, custom location names
  never exported, exact redacted preview, confirm-to-
  export ICS; nothing is sent.

### Mail SRV/contacts/CardDAV/delivery; Calendar presence/tasks/journal (2026-12-19)
- **RFC 6186 SRV autodiscovery**: Find settings now falls
  back to `_imaps`/`_imap`/`_submissions`/`_submission`/
  `_pop3s` SRV records via a pure-Rust bounded DNS wire
  client reading the system resolver config (no guessed
  public resolver, UDP only, no DNSSEC claim, truncated
  answers refused by name). Only the service name leaves
  the machine; no address local-part or credential is
  sent, `.` targets are honoured as not offered, and the
  resulting hosts fill the form for user confirmation.
- **Contacts + CardDAV**: persisted address book with a
  Contacts dialog (search, edit, confirm-delete, write
  mail, vCard/CSV import with duplicate/invalid counted,
  vCard export, mailbox-history suggestions reviewed
  before adding) and HTTPS CardDAV sync (principal ->
  home-set -> collection discovery, every href pinned to
  the configured origin, authenticated redirects not
  followed, password session-only and never persisted or
  logged, conflicts reported never auto-resolved, deletes
  only behind an explicit toggle). Full listing each sync;
  real-server proof owed.
- **Delivery center + ARC**: DSN/MDN report parts and ARC
  headers are captured at MIME import (bounded). The
  Delivery dialog lists reports matched against Sent
  recipients (unmatched flagged as possible forged/
  mismatched), hard bounces, and a confirm-then-draft
  path that never auto-resends; a displayed MDN is
  labeled display evidence, not proof of reading.
  Reading-pane banners show report summaries and ARC
  chain structure; ARC signatures are not
  cryptographically verified and are never called
  authentication.
- **Calendar presence/tasks/journal**: Presence dialog
  (working-location today/weekly pattern, out-of-office
  blocks with policy and overlap list - nothing declined
  or sent, focus windows with audit, day brief), Tasks
  dialog (VTODO add/complete-reopen incl. recurring
  advance, priority/due, confirm-delete, overdue count)
  and Journal dialog (VJOURNAL draft/publish/search/
  confirm-delete, streak), all persisted in store meta
  (presence text record, tasks/journal ICS records).
  Local only: no CalDAV VTODO/VJOURNAL sync claimed.
- **Agent bus**: 19 new verbs (Mail contacts x4,
  delivery_reports, arc_assessment, carddav_status;
  Calendar tasks x4, journal x3, presence mutations x5),
  sensitive-classified, confirmation-gated mutations with
  undo; P1 catalog pin 303 -> 322. New chrome strings
  localized en/es/fr/de; detailed notices remain English.

### Mail autodiscovery/rules/search/attachments; Calendar sharing/free-busy/split (2026-12-19)
- **Find settings**: the account dialog discovers IMAP/SMTP
  settings via Mozilla autoconfig and Microsoft
  Autodiscover over HTTPS with domain-pinned hosts, bounded
  XML parsing, ranked secure servers, and named warnings.
  No password is sent; plaintext and POP3 results are shown
  as unusable rather than selected. SRV discovery is not
  queried yet and live-provider proof is still owed.
- **Rules manager + search depth**: create, edit, reorder,
  dry-run, and confirm-delete filter rules; operator
  queries run through the inverted index; up to four custom
  saved searches persist and keep operator semantics.
  Save-all attachments reports saved/skipped/failed parts
  and total size honestly.
- **Calendar sharing**: persisted local free-busy/viewer/
  editor-delegate grants with expiry and confirm-revoke,
  next-7-days VFREEBUSY export with busy spans only, and
  "this and following" recurrence split from occurrence
  detail. Local grants do not claim server ACL changes.
- **Agent bus**: `autodiscovery_plan`,
  `parse_discovery_document`, `list_shares`, `grant_share`,
  `revoke_share`, and `export_freebusy`; P1 catalog pin
  297 -> 303. New chrome strings localized en/es/fr/de.

### Mail JMAP edit push, quota, vacation, push; Calendar drag (2026-12-18)
- **JMAP local edits now push**: flag/move/delete edits
  made offline queue persistently and push via
  `Email/set` with state checks; conflicts (another
  client filed the mail elsewhere, read-only account,
  per-object refusal) stay queued and named, never
  reported applied. Deleted server mailboxes prune
  locally. Initial sync pages past 200 per mailbox with
  progress and a footer Cancel. Sending reuses the
  imported server draft on retry and suppresses a
  duplicate submission when one already exists.
- **Quota, vacation, push**: server quota (RFC 9425)
  feeds the accounts quota strip and the agent quota
  verb; a vacation reply dialog (Accounts panel) reads
  and queues `VacationResponse` updates, always labeled
  cached vs queued; new mail arrives via the session
  EventSource when offered, else labeled 5-minute
  polling. New strings localized en/es/fr/de.
- **Agent bus**: `vacation_response`,
  `queue_vacation_response` (always confirms, undo
  restores the previous queue) and `pending_jmap_edits`;
  P1 catalog pin 294 -> 297.
- **Calendar drag**: week/day timeline events drag to
  move (across days) and bottom-edge drag resizes, with
  15-minute snapping and a ghost preview; recurring and
  all-day events refuse by name and point at the editor.

### Mail JMAP transport, safety banner, quota strip, agent verbs (2026-12-18)
- **JMAP is a working account type**: HTTPS-only session
  discovery (downgrade refused by name), Bearer token or
  Basic app-password auth with the credential kept out of
  errors/logs and the mailbox file, requests pinned to the
  session endpoints, Mailbox/Email sync into the local
  store (initial newest 200 per mailbox, then
  Email/changes), attachment blob download on demand, and
  send via EmailSubmission filed into Sent - or refused by
  name with mail staying queued when the server does not
  offer submission. The account dialog gains an
  IMAP/SMTP | JMAP segmented control. Scripted-transport
  tests only; live provider proof still owed, and local
  flag/move/delete edits are not pushed yet.
- **Message-safety banner + quota strip**: caution/
  dangerous mail now banners in the reading pane with
  expandable sender/attachment/link reasons (heuristic
  triage, not antivirus), and the accounts panel shows
  server-reported mailbox quota with pressure bar and
  staleness - unknown stated, never shown as ok. New
  strings localized en/es/fr/de.
- **Agent bus**: the last four Mail facade verbs
  (`pgp_key_summaries`, `pgp_assess_message`,
  `pgp_import_key`, `mailbox_quota`) are wired with
  body/control gates, confirmation, sensitive audit
  redaction and import undo; P1 catalog pin 290 -> 294.
  Mail and Calendar facades are registered exactly once
  in full (backup/store verbs remain other lanes').

### Shell host next7-depth legs: indexer rank/D-Bus variant/Wayland input/WASM globals/IPP finishing/logind schedule/a11y collection/kiosk allowlist (2026-12-19)
- **Ninth depth layer** over the shell-next28..36 host
  legs (new `host_next7` module, all eight next7-depth
  candidates built, no substitution, no new dependency):
  indexer ranking depth (generated 600-document scoped
  corpus, labelled generated, no user files read; BM25
  ranking execution with monotone top-10, positional
  phrase-query execution, prefix expansion and bounded
  edit-distance fuzzy expansion over the term dictionary;
  summary 0600); D-Bus depth (variant/dict signature
  depth: complete-type parsing with dict-entry placement
  and basic-key rules, variant unwrap model with contents
  redacted to lengths, match-rule parser/validator,
  error-name classification; no live bus connection,
  subscription or mutating call); Wayland depth (keyboard
  repeat delay/rate schedule model, relative-pointer
  accumulation, pointer-lock region clamping, layer-shell
  anchor geometry model with margins/stretch; no
  compositor binding or input injection); extension
  runtime depth 8 (i64/f64 arithmetic and mutable globals
  executed, memory.grow/size over a bounded 4-page cap,
  table get/set and ref.null subset, atomics/threads
  refusal; audit 0600; first-party checksum allowlist
  only, third-party refused before any opcode); IPP depth
  (finishing/media-source/document-format negotiation
  with named substitutions, printer-state-reasons parsing
  with severity tally and unknown counting,
  Get-Printer-Attributes read-only roundtrip against a
  loopback fake server; encoder refuses mutating ops and
  non-loopback URIs, nothing prints/cancels/subscribes);
  logind depth (inhibit delay/block/block-weak assessment
  model, scheduled-shutdown assessment only, cgroup
  session path shape validation, session class/type
  model; summary 0600; no power/lock/switch/inhibit-take
  /schedule execution); AT-SPI depth (collection
  match-rule query execution over a fixture tree, table
  cell/header model, hypertext link-span model by offsets
  only, value/range clamp/step/percent model;
  fixture-executed, contents never stored); kiosk/IME
  depth (app allowlist policy execution in a scoped
  registry with nothing launched, https-only URL filter
  model with subdomain matching and spoof-suffix denial,
  IME composition state machine over lengths only with
  nothing retained, OSK layer model, allowlist audit
  hash-chain verification with tamper detection, 0600
  counts-only). Card buttons (Rank / D-Bus variant /
  Wayland input / WASM globals / IPP finishing /
  Inhibit/schedule / A11y collection / Kiosk allowlist;
  chrome i18n en/es/fr/de/ar), CLI `surfaces hostexec
  indexer rank|rank-counts | dbus variant | wayland input
  | wasm global | ipp finish | session schedule | a11y
  collection | kiosk allowlist`, agent verbs
  `hostlegs10_state` (sensitive, counts/journal tails) and
  `hostlegs10_assess` (host-confirmation-only, plan/assess
  only; no credential/unlock/power/print/extension-execute
  verb or CLI op exists). Catalog 863 to 865 measured
  from the pin test. 24 screenshots (hostnext7 x
  Light/Dark/Glass). No live enforcement beyond
  scoped/generated/fixture/loopback-fake-server execution
  is claimed; real-host proof owed per TESTING_BACKLOG.

### Shell host next6-depth legs: indexer scale/D-Bus fd/Wayland output/WASM vector/IPP progress/logind users/a11y action/kiosk watchdog (2026-12-19)
- **Eighth depth layer** over the shell-next28..35 host
  legs (new `host_next6` module, all eight next6-depth
  candidates built, no substitution, no new dependency):
  indexer scale depth (generated 5000-document scoped
  corpus, labelled generated, no user files read;
  inverted-index AND queries with measured latency
  percentiles over 200 queries, segment compaction policy
  execution 8->1, tombstone GC of 250 docs, integrity
  audit hash chain with tamper detection; summary 0600);
  D-Bus depth (fd-passing fixture model: header field 9
  count + body indices parsed, SCM_RIGHTS never
  sent/received and no live fd exists; serial/reply
  correlation model with duplicate/unknown/expired
  counting; fake-bus multi-call roundtrip over a scoped
  Unix socket; recursive signature validator depth; names
  redacted, no mutating live call); Wayland depth
  (wl_output mode/transform model with preferred-mode
  pick and rotated effective size, fractional-scale
  120ths model, presentation-time feedback buckets,
  tablet/touch counts-only models, fake-compositor depth
  roundtrip over a scoped Unix socket); extension runtime
  depth 7 (SIMD depth executed: f32x4 splat/add/mul/
  extract lane0=7, i16x8 splat/add/extract lane3=123,
  v128 store/load over bounded 64KiB linear memory;
  relaxed-simd and memory64 refusal depth; custom
  annotations parse with name-section hash only; audit
  0600; first-party checksum allowlist only, third-party
  refused before any opcode); IPP depth (job progress
  polling against a loopback fake server, 3 read-only
  Get-Job-Attributes polls to completed 10/10, supply
  levels model with low/empty/unknown counting,
  media/copies negotiation with named substitutions,
  subscription event parse fixture; encoder refuses
  mutating ops and non-loopback URIs, nothing
  prints/cancels/subscribes); logind depth (user/session
  enumeration fixture with names redacted to len+hash,
  linger model, seat multi-session model with
  switch assessment only, idle action schedule
  assessment only; no power/lock/switch execution);
  AT-SPI depth (action/keybinding models with conflict
  counting, state-change diff execution over a fixture
  tree, text boundary model by offsets only,
  magnification tracking with viewport clamping;
  fixture-executed, contents never stored); kiosk/IME
  depth (watchdog/restart policy execution in a scoped
  registry with backoff and restart cap, decisions
  recorded and nothing launched/killed, IME candidate
  learning refusal model with nothing retained, OSK swipe
  model by path lengths only, session audit verification
  execution with tamper detection, 0600 counts-only).
  Card buttons (Scale / D-Bus FD / Wayland output / WASM
  vector / IPP progress / Users/seat / A11y actions /
  Kiosk watchdog; chrome i18n en/es/fr/de/ar), CLI
  `surfaces hostexec indexer scale|scale-counts | dbus fd
  | wayland output | wasm vector | ipp progress | session
  users | a11y action | kiosk watchdog`, agent verbs
  `hostlegs9_state` (sensitive, counts/journal tails) and
  `hostlegs9_assess` (host-confirmation-only, plan/assess
  only; no credential/unlock/power/print/extension-execute
  verb or CLI op exists). Catalog 861 to 863 measured
  from the pin test. 24 screenshots (hostnext6 x
  Light/Dark/Glass). No live enforcement beyond
  scoped/generated/fixture/loopback/fake-socket execution
  is claimed; real-host proof owed per TESTING_BACKLOG.

### Shell host next5-depth legs: indexer query/D-Bus signal/Wayland DnD/WASM SIMD/IPP template/logind session/a11y hyperlink/kiosk multi (2026-12-19)
- **Seventh depth layer** over the shell-next28..34 host
  legs (new `host_next5` module, all eight next5-depth
  candidates built, no substitution, no new dependency):
  indexer query depth (phrase/prefix/field query execution
  over a scoped positional corpus with a fixed grammar and
  malformed-query refusal, snippet model with offsets/
  lengths/hash only, index stats, segment merge execution
  over 0600 segment files with collision resolution,
  watch-driven incremental update via snapshot diff;
  document names hashed, contents never stored beyond the
  scoped corpus, queries never logged); D-Bus depth
  (signal emission encoder model for allowlisted signals,
  never sent to a live bus, Properties.Set refusal encoder
  refusing before any byte exists, peer-to-peer fake-socket
  roundtrip over a scoped Unix socket, nested variant depth
  parsing a{sv} holding ao and a nested variant, error-name
  mapping model with unknown names never echoed; names
  redacted, no mutating live call); Wayland depth
  (wl_data_device drag-and-drop model with mime allowlist
  and drop contents hashed+counted never stored,
  wl_subsurface stacking model with ancestor-cycle refusal,
  xdg_popup positioning model with anchor/gravity/constraint
  flip+slide, keyboard repeat and pointer axis models,
  fake-compositor depth roundtrip over a scoped Unix
  socket); extension runtime depth 6 (SIMD v128 subset
  executed: v128.const, i32x4.splat/add/sub/mul,
  extract/replace lane, i8x16.shuffle; tail-call
  return_call subset executed; exception-handling
  try/catch, threads/atomics prefix and GC prefix refusal
  depth; audit log 0600; first-party generated modules only
  by checksum allowlist, third-party refused before any
  opcode); IPP depth (job template attributes model
  validated against printer-supported sets, printer
  defaults negotiation with named substitutions,
  subscription renewal lease model with create/renew send
  refusal, scoped fake-server Get-Printer-Attributes
  typed-groups roundtrip on 127.0.0.1 ephemeral; encoder
  refuses mutating ops and non-loopback URIs, nothing
  prints/subscribes/cancels); logind depth (session
  class/type model with invalid-combination refusal, user
  runtime dir model with hashed paths, inhibitor who/why
  redaction model, scheduled power plan assessment only
  with calendar-spec next-elapse model; no power/lock/
  switch execution); AT-SPI depth (hyperlink/image/value
  interface models with contents never stored, document
  attributes model over an allowlist, focus tracking
  execution in a fixture tree, announcement dedupe depth
  with hashed text; fixture-executed); kiosk/IME depth
  (multi-app session policy execution in a scoped registry
  with concurrency cap and denied counting, IME language
  switching model with RTL detection, OSK prediction model
  with lengths only, lockdown audit export with hash chain
  to a 0600 counts-only file).
  Card buttons (Query / D-Bus signal / Wayland DnD / WASM
  SIMD / IPP template / Session class / A11y links / Kiosk
  multi; chrome i18n en/es/fr/de/ar), CLI `surfaces hostexec
  indexer query|query-counts | dbus signal | wayland dnd |
  wasm simd | ipp template | session class | a11y hyperlink
  | kiosk multi`, agent verbs `hostlegs8_state` (sensitive,
  counts/journal tails) and `hostlegs8_assess`
  (host-confirmation-only, plan/assess only; no credential/
  unlock/power/print/extension-execute verb or CLI op
  exists). Catalog 859 to 861 measured from the pin test.
  24 screenshots (hostnext5 x Light/Dark/Glass). No live
  enforcement beyond scoped/fixture/loopback/fake-socket
  execution is claimed; real-host proof owed per
  TESTING_BACKLOG.

### Shell host next4-depth legs: indexer persistence/D-Bus introspection/Wayland surface/WASM bulk/IPP jobs/logind inhibitors/a11y component/kiosk policy (2026-12-19)
- **Sixth depth layer** over the shell-next28..33 host legs
  (new `host_next4` module, all eight next4-depth
  candidates built, no substitution, no new dependency):
  indexer persistence (on-disk index format v2 executed
  scoped: write/read/checksum-verify, v1-to-v2 migration,
  corruption quarantine by rename-aside with nothing
  deleted, tombstone compaction with measured byte
  shrinkage, ranked query execution with verified ordering,
  watch+index snapshot integration over a scoped corpus;
  document names hashed, contents never stored, queries
  never logged, symlinks refused); D-Bus depth
  (method-return/error fixture parsing incl. error-name
  header field with sender redacted, introspection XML
  subset parser restricted to allowlisted interfaces with
  DOCTYPE/ENTITY refusal, object-path and bus-name
  validators, scoped fake-bus Properties.GetAll roundtrip
  over a Unix socket with a{sv} counts only; no mutating
  call); Wayland depth (wl_surface attach/commit state
  machine with released-buffer reattach refusal,
  damage/frame sequencing with out-of-order refusal,
  xdg_toplevel configure states with serial ack discipline,
  pointer/keyboard event models with contents never
  stored, scoped fake-compositor create/attach/damage/
  frame/commit roundtrip with frame-done + buffer release);
  extension runtime depth 5 (multi-value returns via block
  type-index arity, sign-extension ops, saturating
  truncation, bulk memory copy/fill with bounds traps,
  funcref table with call_indirect/ref.null/table.size,
  component-model refusal distinct from third-party
  refusal, audit log 0600; first-party generated modules
  only by checksum allowlist, third-party refused before
  any opcode); IPP depth (Validate-Job/Create-Job plan-only
  builders with executed send refusal, Print-Job plan and
  non-loopback URI refusal, printer-state-reasons severity
  model with unknown reasons counted never retained,
  document-format negotiation model with octet-stream
  auto-sense skipped, scoped fake-server
  Get-Job-Attributes roundtrip on 127.0.0.1 ephemeral;
  nothing prints or creates jobs); logind depth (inhibitor
  block/delay timing execution in scoped state with delay
  cap, session idle/lock hint propagation, seat device
  model from fixtures with sysfs paths hashed, power plan
  assessment only; no power/lock/switch execution);
  AT-SPI depth (component bounds containment/intersection/
  point-hit, selection and table interface models with
  contents never stored, event listener registration model
  over allowlisted event classes, cache refresh plan;
  fixture-executed); kiosk/IME depth (session policy
  enforcement execution in a scoped registry with
  confirm-token policy changes, IME candidate paging model
  with lengths only, on-screen keyboard layout model, exit
  audit journal 0600 with token-gated plan-only exit).
  Card buttons (Persist / D-Bus introspect / Wayland
  surface / WASM bulk / IPP jobs / Inhibitors / A11y
  component / Kiosk policy; chrome i18n en/es/fr/de/ar),
  CLI `surfaces hostexec indexer persist|persist-counts |
  dbus introspect | wayland surface | wasm bulk | ipp jobs |
  session inhibit-depth | a11y component | kiosk policy`,
  agent verbs `hostlegs7_state` (sensitive, counts/journal
  tails) and `hostlegs7_assess` (host-confirmation-only,
  plan/assess only; no credential/unlock/power/print/
  extension-execute verb or CLI op exists). Catalog 857 to
  859 measured from the pin test. 24 screenshots
  (hostnext4 x Light/Dark/Glass). No live enforcement
  beyond scoped/fixture/loopback/fake-socket execution is
  claimed; real-host proof owed per TESTING_BACKLOG.

### Shell host next3-depth legs: recursive inotify/D-Bus live/Wayland live/WASM control/IPP attrs/logind/a11y registry/kiosk IME (2026-12-19)
- **Fifth depth layer** over the shell-next28/29/30/31/32
  host legs (new `host_next3` module, all eight next3-depth
  candidates built, no substitution, no new dependency):
  recursive inotify (scoped tree scan with depth/dir/file
  caps and symlink refusal, watch-limit accounting with
  whole-plan refusal over the limit, real recursive kernel
  watches via the own-code syscall subset, dir create/delete
  watch add/remove executed, rename cookie pairing,
  coalescing, overflow-triggered rescan executed; names
  counted, never stored); D-Bus live-if-present (session-bus
  socket connect with timeouts + AUTH EXTERNAL / Hello /
  GetNameOwner read-only execution when a socket exists,
  honest unavailable otherwise, the same client executed
  against a scoped fake bus on a Unix socket, signal
  delivery queue with backpressure/coalescing and priority
  retention; unique names/guid counted and redacted, no
  mutating call); Wayland live-if-present (display socket
  connect + wl_display.get_registry/sync roundtrip when
  present, honest unavailable otherwise, the same client
  executed against a scoped fake compositor, wl_shm pool
  model with overlap/format/extent refusals, wl_buffer
  lifecycle state machine, frame callback model);
  extension runtime depth 4 (typed WASM interpreter depth:
  i64/f32/f64 ops and conversions, block/loop/if/br control
  flow, tables + call_indirect with exact type checks and
  undefined-element traps, memory load/store bounds, fuel
  accounting per opcode class, audit log 0600; first-party
  generated modules only by checksum allowlist, third-party
  and mutated modules refused before any opcode, FNV-1a
  checksum with no cryptographic claim); IPP depth
  (Get-Printer-Attributes and Get-Jobs request builders +
  typed response parsers executed against a scoped fake
  server on 127.0.0.1 with an ephemeral port, loopback
  asserted both sides, subscription lease/event/sequence
  model, job hold/release plan only with confirm-token
  binding; the encoder refuses mutating ops, no real CUPS
  contacted, nothing prints/holds/releases/cancels);
  logind depth (session/seat property fixture model with
  names counted/redacted and non-allowlisted keys refused,
  inhibitor delay-lock timing execution in scoped state,
  idle-hint propagation model, user-switching plan; no
  power/lock/switch/credential execution); AT-SPI depth
  (registry/application tree model with role/state/relation
  allowlists, orphan/duplicate/cycle guards, editable-text
  lengths model with contents never stored, announcement
  priority queue with coalescing/expiry/counted drops);
  kiosk/IME depth (app allowlist enforcement over a scoped
  registry + process-launch plan with exec-prefix and
  shell-metacharacter refusals, nothing launched, IME
  composition state machine with preedit lengths only,
  gesture sequence verifier with timing windows and replay
  refusal). Card buttons run the legs (Recursive / D-Bus
  live / Wayland live / WASM control / IPP attrs / Logind /
  A11y registry / Kiosk IME, chrome i18n en/es/fr/de/ar);
  CLI `surfaces hostexec indexer
  recursive|recursive-counts`, `dbus live`, `wayland live`,
  `wasm control`, `ipp attrs`, `session logind`,
  `a11y registry`, `kiosk ime`, `assess <next3-plan>`. Two
  agent verbs `hostlegs6_state` (sensitive, counts/journal
  tails only) and `hostlegs6_assess`
  (host-confirmation-only, plan/assess only; catalog 855
  to 857, measured from the pin test). No live enforcement
  beyond the scoped/fixture/loopback/fake-socket execution
  above is claimed.

### Shell host next2-depth legs: inotify/D-Bus signals/Wayland xdg/WASM interp/IPP localhost/lock-seat/a11y events/kiosk gate (2026-12-19)
- **Fourth depth layer** over the shell-next28/29/30/31
  host legs (new `host_next2` module, all eight next2-depth
  candidates built, no substitution, no new dependency):
  inotify watch (own-code inotify_init1/add_watch syscall
  subset via the C library std already links, scoped demo
  corpus, real create/modify/rename/delete kernel events
  parsed and batched by kind, queue-overflow rescan model,
  polling-diff fallback executed; names counted, never
  stored); D-Bus signals (match-rule validation with a
  fixed allowlist, eavesdrop/arg-filter/method-call rules
  refused, subscription model with duplicate/cap refusals,
  PropertiesChanged sa{sv}as and NameOwnerChanged sss
  fixture parse plus owner-change model, truncation
  hardening; live bus socket stat-only, unavailable on
  this VM); Wayland xdg depth (wl_output/wl_seat/
  xdg_wm_base event sequence model, xdg_surface
  configure/ack state machine with stale/duplicate ack
  refusals, fractional-scale numerator/120 model,
  clipboard-offer model with mime allowlist and byte cap,
  contents never stored; fixture-executed); extension
  runtime depth 3 (fuel-metered WASM interpreter subset:
  i32 arithmetic/locals, gated capability calls,
  memory.grow cap, unreachable/divide traps, audit log
  0600; first-party generated test modules only by
  checksum allowlist, third-party code never executes,
  FNV-1a checksum with no cryptographic claim); IPP/CUPS
  depth (job/printer state-transition models,
  attribute-group parser depth, real HTTP IPP
  Get-Printer-Attributes framing executed against a
  scoped fake server on 127.0.0.1 with an ephemeral port,
  loopback asserted both sides; no real CUPS contacted,
  nothing prints/cancels); logind/session depth
  (inhibitor fd model with close-releases/dup-refcount/
  delay-timeout, idle-action model, seat-attach fixture
  model, session lock state machine; no power/session/
  lock execution); AT-SPI depth (focus/state-change event
  coalescing model, text-interface lengths/ranges model
  with contents never stored, action-interface plan only);
  kiosk/IME depth (launch-gate execution over a scoped
  app registry with allow/deny reasons, IME candidate
  commit model with composition lengths only and no typed
  content retained, exit-gesture timing model). Card
  buttons run the legs (Inotify watch / D-Bus signals /
  Wayland xdg / WASM interp / IPP localhost / Lock +
  seats / A11y events / Kiosk gate, chrome i18n
  en/es/fr/de/ar); CLI `surfaces hostexec indexer
  inotify|inotify-counts`, `dbus signals`, `wayland xdg`,
  `wasm interp`, `ipp localhost`, `session lockseat`,
  `a11y events`, `kiosk gate`, `assess <next2-plan>`. Two
  agent verbs `hostlegs5_state` (sensitive, counts/journal
  tails only) and `hostlegs5_assess`
  (host-confirmation-only, plan/assess only; catalog 853
  to 855, measured from the pin test). No live enforcement
  beyond the scoped/fixture/loopback execution above is
  claimed.

### Shell host next-depth legs: watch/D-Bus props/Wayland/WASM/IPP hardening/inhibitors/a11y tree (2026-12-19)
- **Third depth layer** over the shell-next28/29/30 host
  legs (new `host_next` module, all seven next-depth
  candidates built, no substitution, no new dependency):
  indexer watch (scoped polling watcher with bounded
  snapshot diff incl. rename detection, debounce
  coalescing model, query-cache invalidation execution,
  generated 600-file corpus scale run with measured
  timing labelled, index corruption detection by checksum
  and rebuild recovery with the corrupt copy renamed
  aside, never deleted; queries never logged, agent
  counts only); D-Bus properties depth (own-code wire
  subset extended to org.freedesktop.DBus.Properties
  Get/GetAll for a fixed read-only allowlist covering
  org.freedesktop.DBus, login1 Manager read properties
  and a11y Status, a{sv} variant parser with string
  values length-only, AddMatch signal-subscription model
  for allowlisted signals, truncation/mutation no-panic
  hardening; fixture-executed, a live bus socket is
  stat-only in this leg and absent on this VM); Wayland/
  X11 protocol depth (wl_registry globals encode/parse,
  wl_output geometry/mode/scale/done model with refused
  out-of-range scale, wl_seat capability decode, xdg
  ping/pong serial model, handshake state machine with
  refused illegal transitions, X11 setup-reply fixture
  parse counts-only; live sockets stat-only, no
  compositor control); extension WASM depth (section
  order, import/export tables, start-function refusal,
  memory-limit refusal over a 64-page cap,
  non-allowlisted import refusal, function/code count
  match; capability-gate audit-log execution in scoped
  state; update/rollback execution over scoped version
  slots with hash verification and tamper refusal;
  third-party code never executes, first-party test
  modules only, no cryptographic signature claim); IPP
  hardening (deep response parser with printer/job state
  enums and state-reasons models incl. additional-value
  reasons, every truncation prefix refused, single-byte
  mutation sweep no-panic, localhost HTTP framing fixture
  with content-length verification and chunked refusal,
  127.0.0.1:631 connect probe; no IPP sent live, nothing
  prints/cancels, names counted never shown); session
  inhibitor depth (inhibitor lock model execution in
  scoped state with allowlisted what/mode and
  block/delay/allowed decisions, idle-hint model,
  seat/session property diff execution from fixtures,
  guest-switching plan depth; no real lock, switch or
  power action); accessibility tree depth (AT-SPI
  tree-walk model from a fixture with node/depth caps and
  labelled truncation, announcement priority queue with
  assertive preemption/expiry/coalescing, magnification
  viewport model with scale and screen clamping; no typed
  content stored). Card buttons run the legs (Watch index
  / D-Bus props / Wayland proto / WASM deep / IPP hardened
  / Inhibitors / A11y tree, chrome i18n en/es/fr/de/ar);
  CLI `surfaces hostexec indexer watch|watch-counts`,
  `dbus props`, `wayland proto`, `wasm deep`, `ipp
  hardened`, `session inhibit`, `a11y tree`, `assess
  <next-plan>`. Two agent verbs `hostlegs4_state`
  (sensitive, counts/journal tails only) and
  `hostlegs4_assess` (host-confirmation-only, plan/assess
  only; catalog 851 to 853, measured from the pin test).
  On this VM the D-Bus/Wayland/IPP legs report honest
  unavailable; no live enforcement beyond the
  scoped/fixture execution above is claimed.

### Shell host-depth legs: indexer/D-Bus/IPP/runtime/compositor/session/a11y (2026-12-19)
- **Second depth layer** over the shell-next28/29 host legs
  (new `host_deep` module, all seven depth candidates
  built, no substitution, no new dependency): indexer
  depth (scoped v2 index with mtime/size/hash change
  detection, rename detection by hash, tombstones for
  removals, compaction execution with backup copy,
  term-frequency + recency ranked query, integrity
  re-hash verify and rebuild-plan execution in the scoped
  demo corpus; queries never logged, agent counts only);
  a D-Bus read-only client in own-code pure-Rust wire
  subset over a Unix socket (AUTH EXTERNAL, Hello,
  ListNames, GetNameOwner of org.freedesktop.DBus only,
  strict caps/timeouts, counts-only redaction; no mutating
  method-call encoder exists; absent bus is unavailable,
  never fake-healthy); CUPS IPP read-only depth
  (Get-Printer-Attributes/Get-Jobs request encoding and
  response parsing executed over recorded-shape fixtures,
  localhost-only 127.0.0.1:631 connect probe, no IPP sent
  live, printer/job names counted never shown; no
  print/cancel); extension runtime depth (WASM core-module
  validation model with component-model refusal, manifest
  validation, in-process capability gate for first-party
  test modules only: declared vs granted vs attempted,
  deny-by-default, fuel/memory/call counter caps,
  revocation enforced in the gate; third-party code still
  never executes); compositor protocol depth (Wayland/X11
  socket stat depth, wl_display get_registry handshake
  encode/parse over a recorded fixture, DRM connector
  mode counts from sysfs with no serials, window sync
  diff execution in scoped state); session depth (logind
  seat/session property parsing from recorded fixtures
  plus live read-only counts, idle/inhibitor model
  execution in scoped state, lock/session action journal;
  no power/session execution); accessibility depth
  (AT-SPI registry fixture app-tree counts, screen-reader
  announcement queue model, magnification/focus tracking
  model in scoped state; no typed content stored). Card
  buttons run the legs (Deep index / Probe D-Bus / Probe
  IPP / Runtime gate / Deep compositor / Deep session /
  Deep access, chrome i18n en/es/fr/de/ar); CLI `surfaces
  hostexec indexer deep|deep-counts`, `dbus probe`, `ipp
  probe`, `ext-runtime gate`, `compositor deep`, `session
  deep`, `a11y deep`, `assess <deep-plan>`. Two agent
  verbs `hostlegs3_state` (sensitive, counts/journal tails
  only) and `hostlegs3_assess` (host-confirmation-only,
  plan/assess only; catalog 849 to 851, measured from the
  pin test). On this VM the D-Bus/IPP/Wayland/AT-SPI legs
  report honest unavailable; no live enforcement beyond
  the scoped/fixture execution above is claimed.

### Shell host legs: session/CUPS/indexer/IME/compositor/kiosk/sandbox executors (2026-12-19)
- **Next executor layer** behind the remaining host legs
  (`host_exec`, all seven legs built, no substitution):
  session/power read-only probes (fixed-argv `loginctl
  list-sessions/list-seats --no-legend` parsed to counts
  only, `/run/user` and seat entry counts, environment
  presence redacted, sysfs power-supply type counts and
  sleep-state capability tokens; action plans stay
  non-executing, no power/session execution exists);
  CUPS/print read-only probes (fixed-argv `lpstat
  -r/-p/-o/-d` parsed to printer/queue counts with names,
  owners and titles redacted, CUPS socket stat, PPD count;
  no print/pause/cancel execution); a real scoped indexer
  (walk with file/depth/size caps and skip rules, symlinks
  counted and never followed, hidden/VCS/build dirs
  skipped, token index written 0600 in the scoped state
  dir, incremental added/changed/unchanged/removed counts,
  measured build/query timing, panel query rows with
  relative paths and counts-only agent form, queries never
  logged or sent to a web provider); IME/accessibility
  (input-method and AT-SPI environment presence redacted,
  AT-SPI bus socket stat, candidate-window model execution
  in scoped state with counts only and no typed input ever
  accepted or stored, accessibility shortcut conflict
  re-check execution over panel state); compositor
  read-only probes (display/session environment presence
  redacted, DRM card/connector/connected/EDID-presence
  counts with serials never parsed, window/desktop sync
  plan; no compositor control execution); kiosk lockdown
  model execution in scoped state (launch-plan
  allowed/denied decisions incl. deny-by-default unknown
  apps, exit-gesture verification model with persisted
  counters; no real session lockdown); and the extension
  sandbox capability proof harness (declared vs granted vs
  simulated attempted access for panel/actions/tray/
  search/network/filesystem/credentials, deny by default,
  credentials always denied, attempt log 0600; nothing
  executes third-party code). Card buttons run the legs
  (Probe session / Probe CUPS / Build index / Probe IME /
  Probe display / Kiosk proof / Sandbox proof, chrome i18n
  en/es/fr/de/ar); CLI `surfaces hostexec session|cups|
  indexer|ime|compositor|kiosk|sandbox|assess`. Two agent
  verbs `hostlegs2_state` (sensitive, counts/journal tails
  only) and `hostlegs2_assess` (host-confirmation-only,
  plan/assess only; agents cannot run probes, power
  actions, printing, indexing, composition, compositor
  control, kiosk lockdown or third-party code; catalog
  847 to 849, measured from the pin test). Absent host
  services report unavailable/degraded, never fake-healthy
  (on this VM: loginctl degraded with no logind, CUPS and
  IME/AT-SPI unavailable, no compositor session). Remaining
  shell backlog: real-host proof of every leg (live
  logind/CUPS/compositor/IME/kiosk/accessibility bus,
  display-manager guest enforcement, extension runtime
  with cryptographic verification). No live enforcement
  beyond the scoped execution above is claimed.

### Shell host-leg executors: repair/probes/layout/measured-perf/extension-verify/guest-isolation (2026-12-19)
- **First real host legs** behind the shell-next27 panels
  (`host_exec`, all six candidates built, no substitution):
  state-repair integrity scan of the actual guarded panel
  state files in a scoped directory with schema detection,
  rename-aside quarantine execution (never deletes),
  migration execution to canonical current schema and
  per-surface reset-to-default, backup copy first;
  diagnostics probes from a fixed read-only allowlist
  (`/proc`/sysfs facts, environment presence redacted,
  D-Bus socket stat, fixed-argv `lpstat -r` /
  `systemctl --version`, no shell, 2s timeout, output cap
  and redaction; absent services report unavailable, never
  fake-healthy); layout export/diff/apply/rollback
  execution on scoped state files (diff counts and changed
  pref keys only); a measured performance harness (panel
  parse/serialize, scoped state load/save, search-corpus
  query; labelled methodology, percentiles, budget
  comparison labelled proxy, no telemetry); extension
  manifest signature-structure and checksum-chain
  verification offline with trust states, revocation-list
  handling and a capability grant ledger that records host
  decisions (FNV-1a checksum evidence, explicitly not a
  cryptographic signature; nothing executes third-party
  code); guest per-user state-dir isolation proof,
  shared-device rule enforcement and scoped guest wipe
  execution (no credentials). Destructive execution needs
  a confirm token bound to the exact plan hash shown
  (scan/diff/verify/proof), via CLI `surfaces hostexec
  repair|probes|layout|perf|extensions|guest|assess`;
  card buttons run only the non-destructive legs
  (Run scan / Run probes / Measure / Verify / Layout diff /
  Isolation proof, chrome i18n en/es/fr/de/ar, Arabic
  next27 chrome strings corrected from German). Two agent
  verbs `hostexec_state` (sensitive, counts/journal tails
  only) and `hostexec_assess` (host-confirmation-only,
  plan/assess only; agents cannot execute probes, repairs,
  resets, applies or wipes or grant capabilities; catalog
  845 to 847, measured from the pin test). Executors touch
  only a scoped state directory (absolute, symlinked
  components refused), journal counts/module names only,
  state files 0600. Remaining shell backlog: compositor/
  session/CUPS/indexer/IME/kiosk/accessibility legs,
  extension runtime/sandbox enforcement, display-manager
  guest enforcement and real-host proof. No live
  enforcement beyond the scoped execution above is claimed.

### Shell extension-host/host-leg-executor/state-repair/consistency-audit/perf-budget/guest-session panels (2026-12-19)
- **Six whole shell panels end-to-end**, the layer below
  the panels, from an audit of base a4c8436b: no extension/
  plugin host existed (first-party applet backends only),
  host-leg execution was scattered per-surface plans with
  no leg registry, state repair was a diagnostics report
  row, and there was no consistency audit, resource-budget
  or guest/multi-user model; all six candidates built, no
  substitution. One shared model each (`shell_panels`)
  across the shell cards "extension-host-depth" /
  "host-leg-executor-depth" / "state-repair-depth" /
  "consistency-audit-depth" / "perf-budget-depth" /
  "guest-session-depth" (search deep links, chrome i18n
  en/es/fr/de/ar), CLI `surfaces
  extensions|hostlegs|staterepair|consistency|perfbudget|
  guestsession state|plan|set|add|remove|move|reset`, and
  twelve agent verbs (catalog 833 to 845, measured from
  the pin test; state sensitive, host-confirmation-only,
  tighten-only). Extension host: manifest model
  (id/version/declared capabilities), deny-by-default
  sandbox (no network/filesystem/credential access by
  default, credentials never declarable), install/enable/
  disable/remove plans, signed/unsigned/revoked/unknown
  trust states, inventory; nothing executes third-party
  code and agents cannot grant capabilities or enable
  extensions. Host-leg executor: per-leg registry
  (compositor, session/power, CUPS, indexer, IME, kiosk,
  accessibility, layout, diagnostics) with health states,
  exact probe commands/D-Bus names as plan data (never
  executed from the panel), per-leg fallback and an
  append-only redacted journal model. State repair:
  integrity scan model across panel state files,
  rename-aside quarantine plan (never deletes), schema
  migration registry, per-surface reset-to-default with
  confirm, backup-before-repair. Consistency audit:
  card/CLI/agent/i18n/screenshot seam completeness,
  orphan state files, duplicate-verb detection, i18n key
  parity and gallery coverage findings with severity,
  report-only, auto-fix always refused. Performance
  budgets: per-surface memory/CPU/startup estimates,
  startup and frame budgets, warning thresholds, all
  labelled estimates with no fake measurements. Guest/
  multi-user: guest session model (off by default),
  per-user state isolation, shared-device rules, account
  switching linked to session/power, no credential
  handling. Guarded applet-backend state files
  (canonicalized, atomic 0600, symlink/corrupt refused,
  strict parsers, bounds refuse, never clamp). No
  credential, unlock, power-execute, extension-execute,
  probe-execute, repair-execute, reset-execute or delete
  verb or CLI op exists (asserted in tests); agents
  cannot fake leg health, state integrity, audit
  findings or budget status, and labels are redacted in
  agent rows. Remaining shell backlog: panel and
  design-surface backlog empty; only the real host legs
  themselves (extension runtime/sandbox enforcement,
  executor probes, repair/migration execution, measured
  performance, guest session enforcement) and real-host
  proof remain. No live enforcement is claimed.

### Shell session-power/window-rules/input-method/layout-backup/kiosk/diagnostics/accessibility-shortcuts panels (2026-12-19)
- **Seven whole shell panels end-to-end** from a full shell
  audit of base 5a4781dc: session/power existed only as the
  core SessionAction model plus greeter/power settings,
  window rules and kiosk/assigned-access did not exist,
  input methods were keyboard settings rows, layout backup
  covered workspace layouts only, diagnostics were scattered
  graphics/privacy rows, and accessibility shortcuts were
  settings rows; no substitution, existing surfaces not
  rebuilt. One shared model each (`shell_panels`) across the
  shell cards "session-power-depth" / "window-rules-depth" /
  "input-method-depth" / "layout-backup-depth" /
  "kiosk-depth" / "shell-diagnostics-depth" /
  "accessibility-shortcuts-depth" (search deep links, chrome
  i18n en/es/fr/de/ar), CLI `surfaces
  sessionpower|windowrules|inputmethod|layoutbackup|kiosk|
  shelldiag|a11yshortcuts state|plan|set|add|remove|move|
  clear|reset`, and fourteen agent verbs (catalog 819 to
  833, measured from the pin test; state sensitive,
  host-confirmation-only, tighten-only). Session/power:
  sign-out/switch/lock/sleep/restart/shutdown plans (never
  executed), confirmations, menu ordering, fast user
  switching, restore list. Window rules: per-app desktop,
  always-on-top, opacity floor, position/size memory, focus,
  conflict detection, apply preview. Input methods: methods,
  candidate window, composition, per-app memory, switching
  shortcuts; typed content never stored or logged. Layout
  backup: validated JSON export/import plan, diff preview,
  conflict strategies, secrets/contents excluded. Kiosk:
  single/multi-app model, allowed apps, exit plan, lockdown
  toggles, honest enforcement notes. Diagnostics: component
  inventory, state-file health report, counters labelled
  estimates, redacted export plan. Accessibility shortcuts:
  magnifier/narrator/contrast/sticky bindings with Input
  conflict detection and high-contrast toggle plan. Guarded
  applet-backend state files (canonicalized, atomic 0600,
  symlink/corrupt refused, strict parsers, bounds refuse,
  never clamp). No credential, unlock, power-execute,
  sign-out, launch or kiosk-exit verb exists; agents cannot
  enable/disable kiosk or weaken lockdown, enable session
  restore of sensitive apps, or expose layout contents
  beyond counts; app/user/snapshot labels are redacted in
  agent rows. Execution is preview plans with honest
  host-leg refusals. Remaining shell backlog: the panel
  backlog is empty; only host-leg depth, the extension/
  plugin host product decision and real-host proof remain.

### Shell Start-recommendations/taskbar-overflow/notification-grouping/search-provider depth panels (2026-12-19)
- **The four depth candidates named by shell-next24 are now
  dedicated panels**: audit of base bb93129e found Start
  recommendations only as StartSurface pinned/Recommended
  rows, tray overflow only as tray/taskbar overflow flyouts,
  notification grouping only as the notification center/digest
  model, and search providers only as the search overlay/
  federation model; none had a depth card/CLI/agent seam, so
  no substitution was needed and existing surfaces were not
  rebuilt. They now share one model each (`shell_panels`)
  across the shell cards "start-recommendations-depth" /
  "taskbar-overflow-depth" / "notification-grouping-depth" /
  "search-provider-depth" (search deep links, chrome i18n
  en/es/fr/de/ar), CLI `surfaces
  startrecs|trayoverflow|notifgroups|searchproviders
  state|plan|set|add|remove|move|clear|reset`, and eight
  agent verbs `shell.startrecs_state`/`startrecs_apply`,
  `trayoverflow_state`/`trayoverflow_apply`,
  `notifgroups_state`/`notifgroups_apply`,
  `searchproviders_state`/`searchproviders_apply` (catalog
  811 to 819, measured from the pin test; state sensitive,
  host-confirmation-only, tighten-only). Start
  recommendations: recent/most-used/pinned model with
  per-type apps/files/websites toggles, pinned folders,
  most-used management, clear history (confirm token),
  Personalization layout link, reasons labelled heuristic,
  no telemetry. Taskbar overflow: tray show/hide/always-show
  per icon, overflow corner behaviour, combine mode/labels/
  badges, jump-list recent/pinned counts with clear,
  alignment link, multi-monitor rules. Notification
  grouping: per-app group priority/expand-collapse/
  breakthrough rules, priority ordering, quiet-hours Focus
  link, history-retention link, banner-action counts,
  critical breakthrough list; contents never stored or
  returned. Search providers: apps/files/settings/web/
  calendar/mail/contacts registry with per-provider enable/
  order/caps, web privacy (queries never logged, provider
  choice, safe search), indexing-scope Search link,
  highlights/tips toggles. Guarded applet-backend state
  files (canonicalized, atomic 0600, symlink/corrupt
  refused, strict parsers, bounds refuse, never clamp). No
  credential, unlock, launch, open-file or search-execute
  verb exists; agents cannot enable recommendations/history
  exposure, always-show sensitive tray indicators, enable
  notification breakthrough, or enable the web provider/
  query logging; file names, jump-list paths, notification
  contents and search queries are redacted or never stored.
  Execution is preview plans with honest host-leg refusals
  (compositor Start/taskbar, notification daemon, search/
  indexer owed). Remaining shell backlog: no named
  dedicated-panel/depth candidate from the shell-next24
  audit remains; host-leg depth (compositor Start/taskbar/
  notifications/search, CUPS, flyouts/desktop, installer/
  OOBE session) and real-host proof remain.

### Shell print-queue/flyout/desktop-menu/OOBE depth panels (2026-12-19)
- **Host-leg depth for the four already-covered surfaces is
  now dedicated panels**: audit of base 5672f6b1 found print
  queue only as Devices/CUPS settings rows, battery/network/
  volume only as Power/Network/Sound surfaces plus tray,
  desktop arrangement only as DesktopSurface icons, and OOBE
  only as installer/first-boot surfaces; none had a depth
  card/CLI/agent seam, so no substitution was needed and
  existing surfaces were not rebuilt. They now share one
  model each (`shell_panels`) across the shell cards
  "print-queue-depth" / "flyout-depth" /
  "desktop-menu-depth" / "oobe-depth" (search deep links,
  chrome i18n en/es/fr/de/ar), CLI `surfaces
  printqueue|flyout|desktopmenu|oobe
  state|plan|set|add|remove|move|clear|reset`, and eight
  agent verbs `shell.printqueue_state`/`printqueue_apply`,
  `flyout_state`/`flyout_apply`,
  `desktopmenu_state`/`desktopmenu_apply`,
  `oobe_state`/`oobe_apply` (catalog 803 to 811, measured
  from the pin test; state sensitive,
  host-confirmation-only, tighten-only). Print queue: jobs
  model (queued/printing/paused/error/done, pages, copies,
  duplex/colour), pause/resume/cancel/reorder plans, honest
  modelled printer status, default printer + Devices link,
  toner/paper warnings; nothing prints or cancels without
  the CUPS leg. Flyout: one unified card, per-device battery
  levels with labelled time-remaining estimate and Power
  link, known networks/data-usage link to Network with
  airplane/VPN states, output/input devices, per-app mixer
  link to Sound, spatial state, volume cap; no divergent
  state. Desktop menu: sort/group/auto-arrange, icon
  size/spacing, show/hide system icons, desktop folder
  location, context-menu entries model with new folder/file
  templates and display/personalize deep links, alignment
  grid. OOBE: steps model (language, keyboard, network,
  account, privacy, apps, finish), skip rules with privacy
  never skippable, completion/resume state and progress
  persistence, never blocks existing users, account step
  presence-flags only. Guarded applet-backend state files
  (canonicalized, atomic 0600, symlink/corrupt refused,
  strict parsers, bounds refuse, never clamp). No
  credential, unlock, PIN, print-execute, cancel-execute or
  power-execute verb exists; agents cannot enable printer
  sharing, network discoverability, desktop icon exposure of
  system locations, or OOBE privacy skips, or raise
  volume/brightness beyond caps; document titles and
  device/network labels are redacted in agent rows.
  Execution is preview plans with honest host-leg refusals
  (CUPS, compositor flyouts/desktop, installer/OOBE session
  owed). Remaining shell backlog: no named dedicated-panel
  or depth gap from the shell-next23 audit; Start
  recommendations, taskbar overflow, notification grouping
  and search-provider depth plus real-host proof remain.

### Shell task-view/quick-tile/share/greeter panels (2026-12-19)
- **Shell-next22's four remaining dedicated panels are shared
  surfaces**: task-view desktop overview, quick-settings
  tile-edit, share sheet with nearby sharing, and lock-screen
  greeter now share one model each (`shell_panels`) across the
  shell cards "task-view-overview" / "quick-tile-edit" /
  "share-sheet" / "lock-greeter" (search deep links, chrome
  i18n en/es/fr/de/ar), CLI `surfaces
  taskview|quickedit|share|greeter
  state|plan|set|add|remove|move|clear|reset`, and eight agent
  verbs `shell.taskview_state`/`taskview_apply`,
  `quickedit_state`/`quickedit_apply`, `share_state`/
  `share_apply`, `greeter_state`/`greeter_apply` (catalog 795
  to 803, measured from the pin test; state sensitive,
  host-confirmation-only, tighten-only). Task view: window
  thumbnails modelled per desktop, desktop strip
  create/rename/close with window-migration plan, timeline
  integration, shortcuts, per-desktop wallpaper link. Quick
  tiles: catalogue grid add/remove/reorder, brightness/volume
  sliders linked to Display/Sound, per-tile state sourced from
  existing surfaces, edit-mode persistence. Share: targets
  model, nearby discovery plan with honest no-radio state,
  PIN/QR accept flow (auto-accept always refused), encrypted
  transfer plan; nothing sent. Greeter: user list, sign-in
  option presence flags only (no credential handling), lock
  notification privacy, accessibility entry points, power menu
  plan, wallpaper/status link to Personalization. Guarded
  applet-backend state files (canonicalized, atomic 0600,
  symlink/corrupt refused, bounds refuse, never clamp). No
  share-send, unlock, credential, PIN, pairing or
  power-execute verb exists; agents cannot enable nearby
  discoverability, lock-screen exposure or share targets.
  Execution is preview plans with honest host-leg refusals
  (compositor overview/tiles, nearby radio, greeter/session
  owed).

### Shell widgets/clipboard/emoji/snip panels (2026-12-19)
- **Four non-Settings shell panels are shared surfaces**: with
  the Settings model-only backlog empty (shell-next21), an audit
  of the non-Settings shell surfaces found Start, tray/overflow,
  notification center, taskbar progress/pins, quick settings,
  Alt-Tab switcher, desktop icons, lock policy, window/workspace
  and search-privacy already wired (shell-next10..15, not
  rebuilt), standalone crabby-widgets/crabby-clipboard/
  crabby-lock/crabby-login/crabby-quicksettings apps present,
  but no shell seam for the widgets board, clipboard history
  panel, emoji/symbol/GIF picker or snipping tool. They now
  share one model each (`shell_panels`) across the shell cards
  "widgets-board" / "clipboard-history" / "emoji-picker" /
  "snipping-tool" (search deep links, chrome i18n
  en/es/fr/de/ar), CLI `surfaces widgets|clipboard|emoji|snip
  state|plan|set|add|remove|move|clear|reset`, and eight agent
  verbs `shell.widgets_state`/`widgets_apply`,
  `clipboard_state`/`clipboard_apply`, `emoji_state`/
  `emoji_apply`, `snip_state`/`snip_apply` (catalog 787 to 795,
  measured from the pin test; state sensitive,
  host-confirmation-only, tighten-only). Widgets: catalogue
  (clock/weather/calendar/tasks/photos/system/news/traffic),
  add/remove/resize/reorder, per-widget refresh, board layout
  persistence; weather/news/traffic are seeded local data
  labelled no-network, precise location refuses (coarse city
  only, redacted for agents), telemetry refuses. Clipboard:
  text/image/file entries, pin/delete/clear-all with confirm
  token, sensitive-content masking (preview never persisted),
  password-manager entries never stored, caps/retention,
  history/sync toggles linked to Advanced, keyboard plan;
  agent rows are counts/metadata only, contents never returned.
  Emoji: categories, local search, recents/favourites,
  skin-tone variants, symbols/kaomoji tabs, insert plan, local
  seeded GIFs (no network fetch); glyphs are picker data, card
  shows names (no tofu), chrome stays SVG. Snip:
  rectangle/window/fullscreen/freeform modes, delay timer,
  annotation toolbar model (pen/highlighter/eraser/crop),
  save/copy/share and recording preview plans, capture
  metadata only (no pixels). Persistence is guarded
  applet-backend state files (canonicalized, atomic 0600,
  symlink/corrupt refused, strict parsers, bounds refuse with
  out-of-bounds wording, never clamp). No capture-execute,
  paste, insert, share-send, credential, PIN or unlock verb
  exists; agents cannot enable clipboard history/sync, widget
  news/location, recording audio or cursor capture, unmask
  sensitive entries, or grow caps/retention. Execution is
  preview plans with honest host-leg refusals (compositor,
  clipboard portal, input method, capture pipeline owed).

### Shell fonts/colour/speech/remote/storage/advanced surfaces (2026-12-19)
- **The remaining applet/registry models are shared surfaces**:
  a fresh audit of every `settings_*` module found sixteen
  models with no Settings-card / surfaces-CLI / agent-verb
  entry point (twelve with no surface reference at all, four
  only read by the applet-plans preview or for a shared type).
  They are grouped into six coherent surfaces, every model key
  reachable via the canonical `<module>:<key>` grammar plus
  `surface.<extra>` preferences and add-lines/remove-line for
  list entries, over guarded applet-backend state files
  (canonicalized, atomic 0600, symlink/corrupt refused, strict
  parsers refuse unknown/duplicate/non-canonical keys, bounds
  refuse with out-of-bounds wording, never clamp):
  Fonts & text (`settings_fonts` + `settings_charmap`; UI/mono/
  serif families, smoothing/hinting, variable-font axes,
  fallback order, install/remove preview plans), Colour &
  effects (`settings_color`; ICC profiles/assignments/intent
  with a Display link, accent history, transparency/animation/
  visual effects, cursor theme/size), Speech & typing
  (`settings_speech`; recognizer profiles, dictation/voice
  commands, recognition/dictation language, TTS voice/rate
  with a narrator link, typing suggestions/autocorrect/
  multilingual/hardware-keyboard suggestions, voice-typing
  plan, recordings never retained), Remote & casting
  (`settings_remote` + `settings_phone_modem`; remote desktop
  enable/port/network-level-auth/allowed users, assistance
  invitations, casting discoverable/PIN-requirement plan,
  nearby-sharing link, phone-link/cross-device plan),
  Storage & maintenance (`settings_storage` +
  `settings_storage_spaces` + `settings_optimize`; volumes,
  storage-sense cleanup rules preview that never deletes,
  save locations, pools, optimize schedule), and Advanced &
  system (`settings_env`, `settings_config_editor`,
  `settings_explorer_options`, `settings_scheduler`,
  `settings_troubleshoot`, `settings_power_plans`, report-only
  `settings_graphics_diag`; about/device specs read-only and
  honest, clipboard history/sync, sensor/rotation lock,
  tablet mode, developer options with tighten-only agent
  rules). Settings cards "fonts-text" / "colour-effects" /
  "speech-typing" / "remote-casting" / "storage-maintenance"
  / "advanced-system" (search/category deep links, chrome
  i18n en/es/fr/de/ar), CLI `surfaces fonts-text|colour|
  speech|remote|storage|advanced ...`, and twelve agent verbs
  `shell.fonts_text_state`/`fonts_text_apply`,
  `colour_state`/`colour_apply`, `speech_state`/
  `speech_apply`, `remote_state`/`remote_apply`,
  `storage_state`/`storage_apply`, `advanced_state`/
  `advanced_apply` (catalog 775 to 787, measured from the pin
  test; state sensitive, apply host-confirmation-only,
  tighten-only: remote/casting/developer-mode/discovery/
  clipboard-sync/speech/dictation/scheduler/optimize/
  storage-sense cannot be enabled by an agent, speech
  protections cannot be weakened, cleanup retention cannot
  be shortened, env/config values and agent-permission keys
  are user-only; no credential/unlock/remote-secret/PIN verb
  exists, credential-shaped keys/names refuse everywhere and
  env/config/task-arg values are redacted in state rows).
  Execution is preview plans with honest refusals: nothing
  installs a font, applies a profile, speaks, records,
  connects, casts, dials, deletes, trims, pools, runs a task
  or applies a fix. With this bundle the settings model-only
  backlog is empty; host backend legs remain owed per surface.

### Shell gaming/accessibility/multitasking/input surfaces (2026-12-19)
- **Gaming & captures is a shared surface**: the 4,017-line
  `settings_gaming` model had no shared entry point (verified:
  only lib/registry rows and the compat crate's own parser
  referenced it). `GamingSurface` drives game mode, game bar
  and overlay toggles with shortcuts, captures (background
  recording, max length, audio source, HDR capture plan,
  replay buffer estimate), GPU preference with a Display
  surface link, per-game profiles with launch-plan previews,
  controller settings, FPS limiter, compat profiles, honest
  anti-cheat notes and an unmeasured (never fabricated)
  network-latency row, over the guarded backend state file
  (canonicalized, atomic 0600, corrupt state refuses, bounds
  refuse, never clamp). Settings "gaming-captures" card, CLI
  `surfaces gaming ...`, agent `shell.gaming_state`
  (sensitive) / `gaming_apply` (host-confirmation-only,
  tighten-only: an agent cannot enable overlay/game-bar/
  capture/recording or lengthen recording; no launch or
  recording verb exists; recordings are never retained by
  settings).
- **Accessibility & vision is a shared surface**: the
  2,434-line `settings_accessibility` model was model-only
  (the ui/app a11y types are separate models).
  `AccessibilitySurface` drives vision (text size with a
  Display density link, magnifier zoom/increment/mode/follow,
  colour filters including protanopia/deuteranopia/
  tritanopia/achromatopsia with intensity, high-contrast
  themes, cursor size/colour, text-cursor indicator),
  hearing (mono audio with a Sound link, captions style with
  contrast-checked preview, visual alerts/flash), interaction
  (sticky/filter/toggle keys, on-screen keyboard, eye-control
  and voice-access plans) and narrator settings (voice/rate/
  pitch/verbosity) with honest backend notes, behind the
  Settings "accessibility-vision" card, CLI
  `surfaces accessibility ...`, and agent
  `shell.accessibility_state` (sensitive) /
  `accessibility_apply` (tighten-only: an agent cannot
  disable or weaken accessibility features, enable flash
  alerts or destructive voice commands).
- **Multitasking & windows is a shared surface**: the
  4,273-line `settings_multitasking` model was reached only
  by the switcher's Alt-Tab prefs read. `MultitaskingSurface`
  drives snap windows/layouts with snap assist and computed
  snap-plan rects, Alt-Tab scope/order plus open-windows-vs-
  tabs counts, virtual desktop count/names/rename with a
  Personalization background link, tiling, shake and
  title-bar minimise behaviours, timeline/activity and
  cross-device resume prefs, and a Focus surface link,
  behind the Settings "multitasking-windows" card, CLI
  `surfaces multitasking ...`, and agent
  `shell.multitasking_state` (sensitive) /
  `multitasking_apply` (tighten-only: timeline/resume cannot
  be enabled by an agent; no window-move or desktop-switch
  verb exists).
- **Input & devices is a shared surface**: the 2,716-line
  `settings_input` model had host-executor helpers nothing
  drove. `InputSurface` drives keyboard (repeat delay/rate,
  cursor blink, shortcut remap with conflict detection,
  touch keyboard), mouse (primary button, pointer
  speed/precision, scroll lines/page, inactive-window
  scroll), touchpad (taps, 3/4-finger gestures, sensitivity,
  palm rejection), pen (handedness, button shortcuts,
  pressure-curve preview) and touch (feedback, gestures),
  bounds refusing, behind the Settings "input-devices" card,
  CLI `surfaces input ...`, and agent `shell.input_state`
  (sensitive) / `input_apply` (tighten-only: an agent cannot
  enable devices or remap shortcuts; no credential, unlock
  or remote-secret verb exists). Catalog pin 767 to 775.
  No live enforcement is claimed: compositor, libinput,
  magnifier/filter/narrator, capture and controller host
  legs are owed (see docs/TESTING_BACKLOG.md).

### Shell personalization/network/time-language/privacy surfaces (2026-12-19)
- **Personalization & theme is a shared surface**: the
  6,649-line `settings_personalization` model had no shared
  entry point. `PersonalizationSurface` drives theme
  (Light/Dark/System/Glass), contrast-checked accent colour
  (low-contrast accents refuse with the measured ratio),
  wallpaper picture/slideshow/solid with fit modes and
  per-monitor choices, lock screen picture/status app/fun
  facts (off by default), Start layout with pinned/
  recommended toggles, taskbar alignment/badges/widgets/
  weather/overflow pins, fonts via the density scales,
  colours/transparency/title-bar accent, and saved themes
  with export/import plans, over the guarded backend state
  file (canonicalized, atomic 0600, corrupt state refuses,
  bounds refuse). Settings "personalization-theme" card, CLI
  `surfaces personalization ...`, agent
  `shell.personalization_state` (sensitive) /
  `personalization_apply` (host-confirmation-only; an agent
  cannot grow lock/Start exposure).
- **Network & internet is a shared surface**:
  `NetworkSurface` drives the connection inventory model
  (ethernet/Wi-Fi/VPN/cellular counts and link states,
  honest no-backend states, no addresses shown), known
  Wi-Fi network management (forget/auto-connect/metered;
  no passwords stored or shown), VPN profiles and connect
  plans (no credentials), validated proxy manual/script
  settings, data usage with limits, airplane mode, hotspot
  plan and read-only adapter properties, behind the
  Settings "network-internet" card, CLI
  `surfaces network ...`, and agent `shell.network_state`
  (sensitive) / `network_apply` (tighten-only; an agent
  cannot enable radios, hotspot or proxy, and no connect or
  password verb exists). Nothing connects or disconnects
  without the NetworkManager/wpa_supplicant host leg.
- **Time & language is a shared surface**:
  `TimeLanguageSurface` drives date/time (auto set/timezone
  from the named zone list, manual plan, 12/24h, first day
  of week), region/format previews (locale, currency/date/
  number), display/input languages with add/remove/move
  plans, keyboard layouts and switching, speech/typing
  (dictation, suggestions, autocorrect) and additional
  clocks, behind the Settings "time-language" card, CLI
  `surfaces time-language ...`, and agent
  `shell.time_language_state` (sensitive) /
  `time_language_apply` (tighten-only; clock sync cannot be
  weakened). Precise location is never stored.
- **Privacy & security is a shared surface**:
  `PrivacySurface` drives per-capability app permissions
  (camera/microphone/location/files/contacts/calendar)
  with decision previews, diagnostics level, activity
  history, advertising ID, app-launch tracking, a
  search-permissions link to the Search surface,
  find-my-device plan, device-encryption state and
  firewall/antivirus status (read-only honest), behind the
  Settings "privacy-security" card, CLI
  `surfaces privacy ...`, and agent `shell.privacy_state`
  (sensitive) / `privacy_apply` (tighten-only; granting is
  user-only, telemetry stays locked off). Catalog pin
  759 to 767.

### Shell update/apps/display/accounts surfaces (2026-12-19)
- **Update & recovery is a shared surface**: the 3,602-line
  `settings_system_update` model had no shared entry point.
  `UpdateSurface` drives channel, auto check/download, check
  interval, active hours, restart policy, metered updates,
  bounded pause windows, restart scheduling with pending-
  restart state, delivery-optimization preferences and the
  optional/driver list over the guarded backend state file
  (canonicalized, atomic 0600, corrupt state refuses, bounds
  refuse), with check history recorded honestly (a check
  records the attempt and reports unavailable, never "up to
  date") and recovery as preview plans only (reset keep/
  remove files, reset settings, advanced startup, restore
  points list/create, go-back; gates reported, nothing
  installs, reboots or resets). Settings "update-recovery"
  card, CLI `surfaces update ...`, agent
  `shell.update_state` (sensitive) / `update_apply`
  (host-confirmation-only; an agent cannot shorten pause
  protection or force a restart).
- **Apps & default apps is a shared surface**:
  `AppsSurface` drives the installed-apps inventory model
  (size, install date, source; caller-registered records
  labelled as such), capability-checked per-extension/
  protocol/MIME defaults with conflict detection (orphans,
  slot-vs-default disagreement, alias shadowing),
  browser/mail/music/video/photo/maps slots,
  reset-to-recommended preview plan, startup apps with
  impact ratings and delays, execution aliases and per-app
  offline storage, behind the Settings "apps-defaults" card,
  CLI `surfaces apps ...`, and agent `shell.apps_state`
  (sensitive) / `apps_apply` (tighten-only; granting a
  default or alias is user-only). Uninstall/modify are
  preview plans; nothing is installed or removed.
- **Display & graphics is a shared surface**:
  `DisplaySurface` drives the per-monitor arrangement model
  (position, resolution, refresh, scale, orientation, main
  display; overlap, gap and missing-main arrangements
  refused with reasons), duplicate/extend/second-only modes
  as a stored plan with the compositor host leg named,
  night-light schedule, strength and location mode
  (approximate only; precise location is never stored), HDR
  per display (refused without panel support), colour
  profile assignment, per-app graphics preference
  (power-saving/high-performance) and text-size/density
  presets using the existing density system's presets and
  bounds, behind the Settings "display-graphics" card, CLI
  `surfaces display ...`, and agent `shell.display_state`
  (sensitive) / `display_apply` (tighten-only,
  host-confirmation-only; nothing is reconfigured).
- **Accounts & sign-in is a shared surface**:
  `AccountsSurface` shows the read-only local account list
  and roles, your-info name/picture plan, sign-in options as
  presence flags only (password/PIN/picture/security key/
  fingerprint/face; no credential material ever, credential-
  shaped state keys refuse), require-sign-in policy, dynamic
  lock, guest toggle, family list linked to the Family
  surface, sync preference toggles (master switch honestly
  unavailable, no sync service) and work/school connection
  state (pending only until a provider leg exists), behind
  the Settings "accounts-signin" card, CLI
  `surfaces accounts ...`, and agent `shell.accounts_state`
  (sensitive) / `accounts_apply` (tighten-only,
  host-confirmation-only; no credential/unlock verb).
- Search/Personalization rows deep-link to the four cards;
  chrome strings localized en/fr/es/de/ar. Catalog pin
  751 to 759. Host backend legs (package manager/update
  backend and snapshot backend, default-apps registry/
  xdg-mime, compositor display apply, accountsservice/
  logind) remain owed and are named in every outcome.

### Shell sound/power/focus/devices surfaces (2026-12-19)
- **Sound & microphone is a shared surface**: the 6,800-line
  `settings_sound` model had registry rows over defaults but no
  shared entry point. `SoundSurface` drives output/input device
  selection, master/input/per-app volume and mute, spatial,
  system/alert sounds, mono audio and microphone privacy
  (access mode, per-app grants, capture indicator, capture
  decision preview) over the guarded backend state file
  (canonicalized, atomic 0600, corrupt state refuses, bounds
  refuse), with the Settings "sound-mic" card, CLI
  `surfaces sound ...`, and agent `shell.sound_state`
  (sensitive) / `sound_apply` (mic loosening user-only,
  host-confirmation-only; no test tone, no capture).
- **Power & battery is a shared surface**: `PowerSurface`
  shows the live sysfs battery/AC readout (honest no-battery
  state), effective profile, AC/battery screen/sleep timeouts,
  lid/power-button actions, battery-saver threshold/override,
  critical/charge-limit settings, sign-in/dynamic lock and
  per-app policies, plus an energy-recommendations audit,
  behind the Settings "power-battery" card, CLI
  `surfaces power ...`, and agent `shell.power_state`
  (sensitive) / `power_apply` (tighten-only; nothing sleeps,
  hibernates or shuts down).
- **Notifications & focus is a shared surface**:
  `FocusSurface` drives global banners/sounds/badges/history/
  grouping, per-app enabled/banner/breakthrough/minimum
  priority, lock-screen preview, focus profiles, focus
  sessions and manual do-not-disturb, with a delivery-decision
  preview (no notification content read), behind the Settings
  "focus" card, CLI `surfaces focus ...`, and agent
  `shell.focus_state` (sensitive) / `focus_apply`
  (exposure loosening user-only, host-confirmation-only).
- **Devices & autoplay is a shared surface**:
  `DevicesSurface` shows read-only sysfs inventory (Bluetooth
  adapters/radio block, USB/printer/scanner/camera/pen counts,
  honest no-adapter state) and drives Bluetooth/discoverable/
  scan timeout, autoplay per media class, default
  printer/scanner/camera/pen/Bluetooth-audio, pen and camera
  indicator prefs, with pair/test-page/scan plan previews that
  refuse without inventory, behind the Settings "devices"
  card, CLI `surfaces devices ...`, and agent
  `shell.devices_state` (sensitive) / `devices_apply`
  (discoverable/autoplay loosening user-only,
  host-confirmation-only; nothing pairs, connects, prints or
  scans, no pairing-secret verb).
- Search/Personalization rows deep-link to the four cards;
  chrome strings localized en/fr/es/de/ar. Catalog pin
  743 to 751. Host backend legs (PulseAudio/PipeWire + mic
  portal, power-profiles-daemon/logind, notification daemon,
  BlueZ/CUPS/SANE) remain owed and are named in every outcome.

### Shell family/policy/search/plans surfaces (2026-12-19)
- **Family safety is a shared surface**: child profiles were
  readable only through the family-gate seam. `FamilySurface`
  drives add/remove child, screen-time/bedtime limits, blocked
  categories, web filter and purchase approval over the applet
  backend state file (canonicalized, atomic 0600, corrupt state
  refuses writes), with a decision preview (enforcement stays
  the family-gate login/lock seam), the Settings "family"
  card, CLI `surfaces family ...`, and agent
  `shell.family_state` (sensitive) / `family_apply`
  (tighten-only, host-confirmation-only at the bus).
- **Group policy is editable through one entry point**: the
  policy catalog was consumed by `policy_gate` but editable
  nowhere shared. `PolicySurface` shows effective state +
  winning scope + shadowed entries and sets catalog policies
  in computer/user scope behind the Settings "policy" card,
  CLI `surfaces policy ...`, and agent `shell.policy_state` /
  `policy_apply` (tighten-only: an agent cannot re-enable its
  own access; host-confirmation-only).
- **Search privacy prefs are a shared surface**:
  `SearchSurface` exposes allowlisted index/web/history/agent
  toggles and bounded numbers (bounds refuse, never clamp),
  index root/exclusion counts and validation, and an
  agent-action decision preview - never queries, paths or
  history content - behind the Settings "search-privacy"
  card, CLI `surfaces search-privacy ...`, and agent
  `shell.search_prefs_state` (sensitive) / `search_prefs_apply`
  (tighten-only). Writes persist as `ext.search.*` overrides
  via atomic merge-save.
- **Applet plans have a preview consumer**: the pure
  optimize/pool/color/remote/modem/speech planners had no
  consumer at all. `PlansSurface` previews stored-state
  summary, optimize and pool plans over caller-supplied facts
  (labelled as such; system/boot pool members and unknown
  media refuse/skip honestly), remote session decisions
  (key-only assumption stated; no connection), and dial/speech
  refusals where no backend inventory exists. Preview only:
  nothing spawns, trims, pools, assigns, dials, speaks or
  connects. Settings "plans" card, CLI `surfaces plans ...`,
  agent `shell.plans_preview`.
- Search/Personalization rows deep-link to the four cards;
  chrome strings localized en/fr/es/de/ar. Catalog pin
  736 to 743.

### Shell quick/switcher/idle/audit surfaces + taskbar close (2026-12-19)
- **Quick Settings is a shared surface**: the panel was
  GUI-only and layout edits bypassed any shared entry point.
  `QuickSurface` drives tile show/hide/move/reset (atomic
  0600 layout store), toggle/slider as stored preferences
  with an honest Partial host-backend leg (agent/CLI never
  spawn radio/volume commands; the GUI panel still runs the
  real backends), panel state with availability honesty and
  settings-health findings, the Settings "quick" card, CLI
  `surfaces quick state|show|hide|move|reset|toggle|slider`,
  and agent `shell.quick_state`/`quick_apply`.
- **Alt-Tab switcher prefs are shared**: `SwitcherSurface`
  persists grouping/scope/order/minimized/wrap/thumbnails/
  quick-switch/width atomic 0600 (bounds refuse), previews
  the exact tiles the strip would show (thumbnails stay
  descriptor-only without a compositor channel), and drives
  the Settings "switcher" card, CLI `surfaces switcher ...`,
  and agent `shell.switcher_state` (sensitive: titles) /
  `switcher_apply`. Strip chips write through the same store.
- **Idle/session-services state is readable**: `IdleSurface`
  reports display/lock/sleep/hibernate deadlines from the
  power plan + lock policy, an allowlisted actuator argv
  preview (plan only, never executed here; Wayland
  display-off refused honestly), and the session-services
  loop status seam counts, behind the Settings "idle" card,
  CLI `surfaces idle state|lock`, and agent
  `shell.idle_state`/`idle_apply` (tighten-only; still no
  credential/unlock verb anywhere).
- **Policy audit log has a read side**: the session loop
  recorded decisions nothing could read. `PolicyAuditSurface`
  summarizes by verdict/policy, filters newest-first, and
  prunes to the newest N (corrupt logs refuse, evidence
  preserved) behind the Settings "audit" card, CLI
  `surfaces audit state|prune`, and agent
  `shell.policy_audit_state` (sensitive) /
  `policy_audit_apply` (host-confirmation-only at the bus).
- **Taskbar close-window menu entries**: right-click menus
  now include Close window / Close all N windows when the
  app has WM-model windows (previously dropped); closing is
  model state, Partial without a compositor channel.
- Search/Personalization rows deep-link to the four cards;
  chrome strings localized en/fr/es/de/ar. Catalog pin
  728 to 736.

### Shell workspace layouts + session restore GUI (2026-12-19)
- **Workspace layouts are a shared surface**: the Leap-10
  layout model was agent-only over an in-memory store (saves
  vanished with the adapter; no GUI/CLI path). `LayoutSurface`
  persists it atomic 0600, refuses writes over a corrupt
  store instead of resetting it, and drives the Settings
  "layouts" card (capture current windows, restore preview
  with diff vs current, duplicate, rename text entry,
  delete), CLI `surfaces layouts list|export|diff|preview|
  capture|restore|duplicate|rename|delete|hotkey`, and the
  existing agent layout verbs (now reload/persist the same
  store) plus `shell.layout_restore_apply`. Restore moves
  open windows in the shared WM model; missing-app launches
  are an honest Partial host leg, never spawned here.
- **Session restore is live**: the Leap-13 planner had no
  snapshot persistence. Saved sessions + restore policy now
  serialize bounded/escaped (corruption refuses whole with
  line numbers, control characters stripped on capture) in
  atomic 0600 stores behind `SessionSurface`: Settings
  "session" card (health score/notes, restore preview with
  skips, save/clear snapshot, minimized/focus toggles), CLI
  `surfaces session state|preview|capture|clear|restore|
  minimized|focus`, agent `shell.session_state` (counts/
  health only, no titles) and `shell.session_apply`.
  Capture reads the live WM model (focus rank from MRU, no
  invented crash history); restore places running windows,
  launches stay a Partial paced-wave host leg.
- **Search/Settings find them**: Personalization rows for
  layouts/session open the cards and are in the search
  overlay corpus (deep-link lands on the card); chrome
  strings localized en/fr/es/de/ar.
- Catalog pin 725 to 728 (layout restore apply, session
  state/apply; session state is a sensitive routine read).

### Shell journal buttons, taskbar pins, digest, search federation (2026-12-19)
- **Settings journal GUI closed**: the Settings "history"
  panel gains real Undo/Redo buttons (plus Ctrl+Z /
  Ctrl+Shift+Z / Ctrl+Y while the panel is open) sharing one
  journal step with the agent verbs and new
  `crabby-shell settings undo|redo --confirm`. Redacted and
  bulk reset/import/profile entries are skipped and counted,
  never guessed; a refusal restores the cursor exactly, and
  bulk markers can no longer block earlier undo entries.
  GUI, quick-settings sliders and CLI settings writes now
  journal like agent writes. No credential/unlock verb.
- **Taskbar pins are a shared surface**: `TaskbarSurface`
  wraps the pin store + jump lists (atomic 0600, legacy
  config pins migrated on first load, model cap 64 instead
  of the GUI's old 10). GUI pin/unpin/move, the pinned-app
  menu (jump recents/tasks, clear recents, move left/right;
  close-window omitted, no compositor channel), unread
  badges derived from the notification center, CLI
  `surfaces taskbar ...` and agent
  `shell.taskbar_pins`/`shell.taskbar_pin_apply` all use it.
  Pinning validates against known apps; nothing launches.
- **Notification digest is live**: persisted opt-in policy
  (off by default; schedules, per-app immediate/digest/
  exclude rules, critical bypass), held state, toast
  holding, scheduled + manual release with per-app summary,
  Notifications digest bar (turn on/off, release now), CLI
  `surfaces notifications digest ...` and agent
  `shell.digest_state`/`shell.digest_apply`. Disabling
  releases everything held; invalid policies refuse.
- **Search federation reaches the overlay**: the federation
  planner now breaks overlay score ties within groups
  (tier, pinned boost from Start/taskbar pins, cross-source
  app/recent dedup) without shrinking recall, and Settings
  > Search private mode / record-queries off suppresses
  recents and history display/recording in the GUI. The
  agent search path still receives no recents or files.
- Catalog pin 721 to 725 (taskbar pins x2, digest x2;
  pin reads are sensitive: recent paths and routine).

### Shell surfaces shared-model: wm/desktop parity, lock enforcement, settings journal (2026-12-19)
- **One window model, no bypass**: `WindowSurface` loses
  `DerefMut` and its public manager field; launch/seed/
  Alt-Tab/workspace writes all go through
  `WindowAction::AddWindow`/apply with persistence.
  `wm.*` live registration now attaches the same persisted
  window-session file as `shell.window_*` and the GUI
  (reload before each call, bounded commit after each
  mutation), instead of an empty adapter-local model;
  `shell.window_state/apply`, desktop and lock verbs likewise
  reload shared stores before reading/writing. Model-only
  close stays refused on `wm.close` / Partial on
  `shell.window_apply` (no compositor channel).
- **Desktop grid/metas parity**: suite icons, metas
  construction (suite first, colliding file shadowed,
  512 bound) and viewport grid geometry are single shared
  functions in `shell_surfaces`; GUI, agent bus and CLI all
  use them. The bus/CLI no longer scan files only or assume
  a fixed 12x8 grid (stored resolution + UI/icon scale).
- **Lock/login policy enforcement**: new
  `crabby-auth::lock_policy` reads the shell
  `lock-policy.txt` fail-closed (exact header or restrictive
  defaults; bounded read; corrupt fields default safe).
  crabby-lock applies idle/lock-on-sleep/preview-privacy/
  media visibility and lockout backoff from it; crabby-login
  applies the lockout backoff. No credential/unlock/sign-in
  verb was added and none exists on the agent bus.
- **Settings change journal wired** (was model-only):
  agent set/reset/import record into the journal (sensitive
  values never stored), persisted atomically 0600 in live
  mode; `settings.history` returns journal entries plus
  can-undo/can-redo, and new host-confirmed
  `settings.undo_change`/`redo_change` re-validate through
  the settings set path (redacted changes skipped, never
  guessed). Catalog pin 719 to 721. Settings search
  "history" shows the journal panel (opaque card, Chrome
  strings in en/fr/es/de/ar).
- Lock-policy and journal stores now save through the
  shared atomic-replace 0600 writer.

### Shell surfaces next: Start drag/rename/letter-jump, desktop/lock/window surfaces (2026-12-19)
- **Start closes its shell-next10 GUI gaps**: folder rename
  text entry (Enter commits, Esc cancels, through
  `StartSurface::apply`), drag-to-group/reorder (press arms a
  drag and defers launch to release; centre drop groups or
  adds to a folder, edge drop reorders), and an all-apps
  letter-jump overlay over the alphabetical group order.
  Notification history gains a search field plus All/Unread/
  Critical filter chips through the shared notification
  surface search.
- **Tray status cluster + calendar agenda are wired**: the
  taskbar status pill and its tooltip render the
  `system_tray_model` status-indicator cluster (absent
  battery stays absent), tray icons can register/unregister
  through the surface (built-ins refuse unregister), and the
  Calendar agenda pane reads real Calendar-store occurrences
  merged through the tray agenda model (all-day first, next
  timed event), cached outside draw.
- **Desktop icons deduplicated**: `DesktopSurface` is the one
  shared entry point; `core::DesktopLayout` stays the
  persisted position store and `desktop_icon_layout` the
  arrange/sort engine. GUI drop/sort/mode/show-icons, agent
  verbs and CLI all write through it (auto-arrange and ghost
  drops refuse honestly).
- **Lock policy and window management surfaces**:
  `LockSurface` persists the shell lock policy with
  tighten-only agent writes (weakening needs the user in
  Settings or a confirmed CLI call, warnings surfaced; no
  credential/unlock verb exists) and drives lock-preview
  redaction. `WindowSurface` wraps the single WM model for
  Alt-Tab/workspace/agent/CLI writes; model-only close is
  Partial, never fake Applied.
- **Agent bus host wiring + real timezone**: live shell
  registration attaches persisted surfaces (not in-memory
  copies), seven new verbs (`shell.desktop_state/apply`,
  `shell.lock_policy_state/apply`, `shell.window_state/apply`,
  `shell.tray_status`; catalog pin 712 to 719), sensitive and
  host-confirmation classification for the new reads/writes,
  and DND schedule / tomorrow-morning snooze use the real
  local UTC offset (TZif zoneinfo, DST-aware, no spawn)
  instead of 0. `crabby-shell surfaces` CLI gains
  tray register/unregister/status, desktop, lock and windows
  commands behind the same confirmation gates.

### Shell surfaces wiring: Start, tray/DND, notifications, taskbar progress (2026-12-18)
- **Model-only shell surfaces are now wired end to end**
  through single shared entry points
  (`shell_surfaces::{Start,Tray,Notification,Progress}Surface::apply`)
  shared by the GUI, eight new agent verbs
  (`shell.start_state/start_apply/tray_state/tray_apply/
  snooze_notification/notification_groups/taskbar_progress/
  report_taskbar_progress`, catalog pin corrected to actual 712 (base pin 691 was stale by 13; +8 new verbs)), and the
  `crabby-shell surfaces` CLI, with honest
  Applied/Partial/Refused outcomes per leg. Start gains
  persisted pins/folders/layout modes, Recommended frecency
  with dismiss/block, and label-tier search ranking; the tray
  gains visibility prefs, overflow flyout, attention badges,
  and a Do Not Disturb schedule that gates toasts (critical
  always shows); the notification center gains grouped
  summaries, snooze/remind-later, and toast coalescing;
  taskbar buttons gain a progress bar fed by a bounded
  cross-process seam with stale expiry.
- **Windows winget uninstall discovery**: the Settings Apps
  picker now discovers winget portable packages from
  `%LOCALAPPDATA%\Microsoft\WinGet\Packages` (filesystem only,
  no spawn while rendering, allowlisted ids), with protected
  system packages (Windows/VCLibs/UI.Xaml/.NET/Edge/Store/
  WebView2 and friends) refusing in both picker and executor;
  same danger confirmation as Flatpak, user data kept. macOS
  uninstall stays honestly unavailable.
- **Settings steppers are spec-driven**: native step/min/max/
  unit per row (multitasking + time/language tables), so
  ms/px/min/days rows write real values instead of refusing,
  speaking-rate/master-ratio clamp to their native ranges,
  and host-apply replay uses native step sizes instead of a
  blanket 5% assumption.

### Installer recovery identity re-probe (2026-12-18)
- **Recovery identity is re-probed, not trusted from the
  journal**: `--recovery-notice PATH` and the installer GUI
  launch now probe live disks read-only and classify the
  journal against that re-probed identity, so the Welcome
  banner / CLI notice can show a verified match or a
  swapped-disk identity mismatch instead of always
  reporting identity as not re-probed. New
  `--recovery-manifest PATH` modifier (installer GUI and
  `--recovery-notice` only; strict rc2 argument conflicts
  mirroring `--recovery-journal`) presents the sealed
  install manifest so its digest is checked against the
  journal: the read is bounded (1 MiB, regular file only,
  symlink/fifo refused) and an unreadable or unverifiable
  manifest is refused — exit 1 with no notice on the CLI,
  a corrupt-style refusal banner in the GUI — never
  silently ignored. Resume execution remains gate-refused;
  fixture evidence only, real-hardware/QEMU recovery proof
  still owed.

### Managed guest status seam consumer (2026-12-18)
- **`vm guest status` can read the serve status seam**:
  `crabby-compat vm guest <registry> <name> status
  --status-file PATH` composes the existing no-connect
  socket probe with strict parsing of the guest-agent
  serve counts-only status snapshot (`read_serve_status`;
  strict rc2 args validated before the registry is read —
  `--status-file PATH` at most once, unknown/repeated/
  value-less flags refused; without the flag the status
  report is unchanged, and `plan` advertises the flag).
  The socket verdict prints first, then the state/stopped
  tokens and session/message/window-control counts with
  the last-reported, not-proof-of-life note; a corrupt or
  missing seam is refused (exit 1) with the socket verdict
  still printed. Disagreeing pairs are flagged, not
  reconciled (`listening`/`serving` with an absent socket
  is inconsistent/stale; `ended`/`failed` with a present
  socket may be a stale socket), and exit 0 requires the
  socket present, the seam parsing, and a
  `listening`/`serving` state — anything else exits 1.
  Fixture/socket evidence only; a live QEMU guest and a
  shell/UI consumer are still owed.

### Canonical install-journal placement (2026-12-18)
- **The recovery journal has a canonical home**:
  `journal_placement` discovery is explicit flag, then
  `CRABBY_INSTALL_JOURNAL`, then
  `/var/lib/crabby-installer/install-journal.txt`
  (relocatable via `CRABBY_INSTALL_STATE_DIR`, absolute
  only; empty selected values refuse rather than fall
  back and hide a recorded install). The wizard probes
  the canonical journal by default on GUI launch
  (missing shows no notice; screenshot renders never
  probe it), and the helper journals there in sandbox
  form via `--journal-state-dir PATH` (conflicts with
  `--journal`, `--resume` allowed, strict rc2),
  preparing the parent directory guarded (0700
  creation, symlinked components refused). Honest
  limit: on a live session the state directory may be
  tmpfs, so the journal may not survive reboot/power
  loss without live persistence — reported, not
  claimed; real-execution journaling and QEMU/hardware
  recovery proof stay owed.

- **Recovery identity is re-probed, not trusted from the
  journal**: `--recovery-notice PATH` and the installer GUI
  launch now probe live disks read-only and classify the
  journal against that re-probed identity, so the Welcome
  banner / CLI notice can show a verified match or a
  swapped-disk identity mismatch instead of always
  reporting identity as not re-probed. New
  `--recovery-manifest PATH` modifier (installer GUI and
  `--recovery-notice` only; strict rc2 argument conflicts
  mirroring `--recovery-journal`) presents the sealed
  install manifest so its digest is checked against the
  journal: the read is bounded (1 MiB, regular file only,
  symlink/fifo refused) and an unreadable or unverifiable
  manifest is refused — exit 1 with no notice on the CLI,
  a corrupt-style refusal banner in the GUI — never
  silently ignored. Resume execution remains gate-refused;
  fixture evidence only, real-hardware/QEMU recovery proof
  still owed.

### Backup + Office + Store Leap-26 (2026-12-18)
- **Office Sheets**: implicit intersection (`@` + legacy
  scalar context), broadcast `#N/A` padding, omitted `,,`
  arguments, cross-sheet `A1#`, bare range/name anchors,
  lazy array branches, RAND/RANDBETWEEN/RANDARRAY
  (volatile coherent SplitMix stream; not a crypto RNG),
  LINEST with Excel stats block (collinear x refuses
  `#NUM!`), `_xlfn.SINGLE`/`ANCHORARRAY` import mapping,
  and agent `sheets.pivot_materialise` (plan/confirm,
  overwrite refused whole; still no live pivotTable part).
  Spill/pivot Light/Dark/Glass screenshots added.
- **Backup**: Manage dialog (Keys/Shared store/
  Orchestration, EN/ES/DE/FR chrome) — key generate/rotate
  ceremony (two-step, owner-only seed, re-sign, jobs file
  last, old seed untouched), verify signatures,
  shared-store migration/GC and orchestration plan/
  confirm-run, all fingerprint/confirmation bound.
  Manage Light/Dark/Glass screenshots added.
- **Store**: GUI batch install/uninstall dialog (plan
  dry-run, confirmation bound to exact inputs, synchronous
  journaled executors, honest per-item outcomes, no
  invented progress, signed-manifest gates, disk-only
  installed state, pending journals surfaced with explicit
  single-journal recovery). Batch Light/Dark/Glass
  screenshots added. Agent-bus registration landed for
  all three apps (catalog pin 691 -> 721 measured,
  incl. 8 auto-counted base drift): backup daemon/
  orchestration/repair/shared-store/service/verify,
  store remote/batch/on-disk/recovery, office pivot
  read/materialise; executors confirmation-gated with
  approver plans, host opt-ins refuse honestly.

### Session input-device activity (2026-12-18)
- **Opt-in, metadata-only input activity for
  `crabby-shell session-services`**: new
  `--activity-input-dir PATH` (e.g. `/dev/input`; strict
  rc2 args — duplicate/missing/empty value, conflicts
  with `--touch-activity`) lets the loop count an
  advancing mtime on an `event<digits>` entry in that
  directory as user activity, alongside or instead of
  the `--activity-file` seam (`SysfsProbe::
  with_input_activity_dir`). The scan is bounded and
  metadata-only: input devices are never opened and no
  input events are read, and a missing/unreadable
  directory counts as no activity. The packaged unit
  default is unchanged (seam-only, `--dry-run`; the
  input dir is a drop-in opt-in). Fixture evidence only;
  live-session proof against real `/dev/input` activity
  still owed.

### Snapshot subvolume conversion (2026-12-18)
- **`/.snapshots` is created/converted as a btrfs
  subvolume**: `crabby-snapshot-setup --apply` now creates
  `/.snapshots` directly as a btrfs subvolume (0750) when the
  `btrfs` binary is present, falling back to a plain
  directory plus a conversion-owed note (apply still
  succeeds) when creation fails or `btrfs` is absent. New
  `--convert-subvolume` mode converts an empty plain
  `/.snapshots` directory (an existing subvolume is reported
  as such, exit 0) and refuses, writing nothing, a non-empty
  plain directory (snapshot data is never moved; that
  conversion stays manual), a symlink, a missing or
  non-directory `/.snapshots`, no snapper config, absent
  `btrfs`, a live/non-btrfs root, or a non-root caller; a
  create failure after removing the empty directory restores
  a plain 0750 directory. `--boot-apply` converts a staged
  empty plain directory on an already-ready system and logs
  the conversion still owed at exit 0 for a non-empty
  directory or absent `btrfs`, never failing the boot; its
  repair path creates a subvolume when `btrfs` is present.
  `--status` names the state (subvolume, plain directory
  with conversion owed, or non-empty plain directory needing
  manual conversion) with ready/exit semantics unchanged,
  and `--plan` is state-aware about subvolume
  creation/conversion owed. Fixture evidence only (fake
  `btrfs` in `validate-distro.sh`); a first real snapper run
  and real snapshot/rollback proof on an installed system
  remain owed.

### Installer recovery surface (2026-12-18)
- **Interrupted installs are surfaced in the wizard**: new
  `recovery_surface` module probes an install journal
  (`--recovery-journal PATH` or `CRABBY_INSTALL_JOURNAL`;
  no default path is guessed) and shows a Welcome-step
  banner with the classifier verdict (resume-available /
  manual-intervention / identity-mismatch / not-started /
  completed / corrupt-refused), jobs recorded done, target
  and mode. A present-but-corrupt journal is reported,
  never silently ignored; a missing one shows nothing.
  Resume stays disabled until disk/manifest identity is
  re-probed to a verified match, and execution remains
  gate-refused. Read-only `--recovery-notice PATH` prints
  the same notice (exit 1 only for a corrupt journal).
  Light/Dark/Glass Welcome renders added (gallery 2139).

### Settings host-executor GUI wiring (2026-12-18)
- The eight shell-next8 host-executor surfaces (Input,
  Accessibility, Time & Language, Multitasking, Privacy,
  Search, Storage, Apps) are now operable end to end in
  Settings: every confirmed write reconstructs the surface
  model from persisted overrides plus core values and runs
  the executor, reporting Applied/Partial/Refused per leg;
  each page gains a localized "Apply to host now" button,
  Storage a danger-gated cleanup, Apps default/startup apply
  buttons and a Flatpak uninstall picker. Core Privacy/
  Storage/Accessibility/Time rows apply their surface on
  confirm, and profile/bundle batch apply gains one
  confirmation-gated host step per changed surface. Host
  legs remain mock-verified; real GNOME/Windows/macOS proof
  is owed (docs/TESTING_BACKLOG.md).

### Session-services status seam (2026-12-18)
- **Counts-only loop status, publishable and readable**:
  `crabby-shell session-services --status-file PATH` now
  publishes a counts-only status seam (state
  starting/running/finished, tick/executed/refusal/failure/
  family-block/family-gate/audit/status-error counts, next
  wake, dry-run and family-child flags, epoch stamps; no
  names, paths, or command text) on start, each tick, and
  finish. Publishing errors are counted (`status-errors=` on
  the done line) and never fatal. New reader mode
  `session-services --status --status-file PATH` prints one
  summary line (strict rc2 args: conflicts with every loop
  flag except `--status-file`; load/parse failure exits 1).
  The packaged systemd user unit publishes to
  `%t/crabby-session/status.txt` under its runtime directory,
  still defaulting to `--dry-run`. Fixture/model evidence
  only; a live UI consumer and live-session proof are owed.

### Guest-agent serve status seam (2026-12-18)
- **Host serve publishes a counts-only status snapshot**:
  `guest-agent serve --status-file PATH` (and the managed
  `vm guest serve` bridge, same strict flag parser) rewrites
  a strict fixed-key snapshot atomically at 0600 on listen,
  each session start/end, and at the end —
  listening/serving/ended/failed plus cumulative
  session/message/file/window-control counts, never titles,
  file names, clipboard, or error strings — so a shell/UI
  consumer no longer has to wait for the final stdout
  report. An unwritable seam refuses the serve up front
  (bind failures still publish `failed`/`bind-error`);
  later publish failures warn and fail the exit code
  without killing a live session. New
  `guest-agent status <status-file>` strictly parses and
  prints the snapshot (last-reported state, not proof of
  life). Fixture/socket evidence only; no live QEMU guest
  or shell consumer verified.

### Mail/Calendar Leap-22: Graph delta sync, GUI writes, JSCalendar surface (2026-12-18)
- **Microsoft Graph delta sync**: first round reads
  `calendarView/delta` and persists the `@odata.deltaLink`
  bound to account + Graph calendar + local calendar +
  window; later rounds spend it host-pinned and apply only
  changes and `@removed` tombstones. Expired token
  (410/`syncStateNotFound`), rolled window, or binding
  mismatch triggers an honest full resync whose merge
  prunes vanished in-window Graph events (local-only and
  out-of-window events untouched). 401/403/429 propagate
  with the stored cursor kept; token never in errors.
- **Graph GUI write wiring**: create/edit/delete in the
  Microsoft-mapped calendar queues persisted pending writes
  (coalesced; delete needs a confirming second click;
  moving an event out queues a server delete). Sync rounds
  replay the queue in order before reading, re-key created
  events to `graph:<id>`, keep the queue intact on
  transport/429/5xx/auth failure with `Retry-After`
  surfaced, and drop already-gone 404 writes with a
  warning. Status says "queued" until Graph accepts;
  sync card shows the pending count (en/es/fr/de).
- **JSCalendar surface**: `--jscalendar` import (bounded,
  dedupe, losses printed; merge+persist with `--store`) and
  `--export-jscalendar` Group export in Crabby Calendar,
  plus gated agent verbs `calendar.import_jscalendar` /
  `calendar.export_jscalendar` wired through the agent bus
  (catalog pin 285 -> 290). Still no JMAP transport.
- Screenshots: `apps/calendar/calendar-graph-queue-{light,
  dark,glass}.png` (queued Microsoft writes state).
  Mock/scripted-transport proof only; live Microsoft
  account and real-desktop proof owed in
  `docs/TESTING_BACKLOG.md`.

### Explorer archive worker + details columns (2026-12-18)
- **Archive compress/extract run on a worker thread** behind a
  modal progress dialog (bytes/percent/elapsed/ETA, Esc/Cancel
  between entries, input gating, typed worker failure, listing
  reload): cancelled compress writes no archive, cancelled
  extract leaves written files in place and reports the count,
  and the encrypted-archive password prompt retries through
  the worker with its attempt count intact. Core extractors
  gained progress/cancellation variants for every format.
- **Details columns**: choose visible columns (Name/Type/Size/
  Modified/Extension/Rating/Tags) from the header menu, drag
  separators to resize, size-to-fit, reset — remembered per
  folder. Extension sorts; Rating/Tags are display-only.

### Sandbox resume execution (2026-12-18)
- **Interrupted journaled sandbox runs can resume**: new
  `execute_sandbox_resume` and helper
  `--execute-sandbox ... --journal <path> --resume`
  (strict rc2 args: `--resume` requires `--execute-sandbox`
  and `--journal`, no repeats, refused with
  `--validate`/`--execute`; the `journal` event carries
  `resume=true`). Resume runs only on a `Resume` verdict
  identity-bound to the presented manifest (sealed digest,
  device/serial, job sequence); missing, unreadable,
  identity-mismatched and not-started/completed/
  manual-intervention journals refuse
  (`journal-missing`/`journal-unreadable`/
  `journal-identity-mismatch`/`journal-not-resumable`)
  with the journal untouched. `Done` jobs are skipped —
  the GPT is not rewritten when `partition` is already
  done — the partial target tree is accepted only under
  `--resume`, and the journal transitions back to running,
  saving per job start/done/failure to `Completed`.
  Sandbox form only; real execution stays gate-refused,
  and journal placement plus QEMU power-loss and
  real-hardware recovery proof remain owed (gates 3/5).

### Release-facts secondary-count pin (2026-12-18)
- **Checker drift sweep on fresh main found no count drift**
  (catalog 691, suite 40, screenshots 2127 exact
  header==refs==disk==TOC, crates 51; release-facts,
  doc-drift, suite-catalog, workspace, dependencies and
  test-packaging green), so the unpinned restatements are now
  pinned instead: `check-release-facts.py` verifies
  ARCHITECTURE current-status counts, the draft-notes
  re-measure line, and every stacked line-start gallery
  header against source (inline historical gallery counts
  stay exempt snapshots). Merging newer main then surfaced
  real drift the pins caught: 6 explorer file-tools shots
  landed unindexed (2127 to 2133 exact, TOC explorer-depth
  30 to 36, all count restatements synced). Mutation
  fixtures in the checker
  self-test and `test-packaging.py`. Offline only; nothing
  signed, submitted, or published.

### Family-gate auto-publish (2026-12-18)
- **Session loop publishes the family-gate seam**:
  `crabby-shell session-services --family-child NAME` now
  auto-publishes `applets/family-gate.txt` whenever the
  verdict changes, so crabby-login/crabby-lock (via
  `CRABBY_FAMILY_GATE_FILE`) see bedtime/screen-time/category
  blocks without a manual `family-gate --publish`. Publishing
  happens even under `--dry-run` (dry-run only stops the idle
  actuators); `--no-family-gate-publish` (strict rc2 args)
  opts out, and the loop summary reports
  `family_gate_publishes`/`family_gate_errors`. Fixture/model
  evidence only; live greeter/session enforcement still owed.

### Journal-wired sandbox execution (2026-12-18)
- **Recovery journal written during sandbox runs**: the
  #639 journal/classifier had no writer. New
  `InstallJournal::from_parsed` and
  `execute_sandbox_journaled` (helper
  `--execute-sandbox ... --journal <path>`, strict rc2,
  sandbox-only) create the journal validated/dispatched
  after preflight passes (a preflight refusal leaves no
  journal), save it atomically at every job
  start/done/failure, and mark it completed at the end.
  A pre-existing journal is never overwritten — presence
  refuses with the classifier verdict, corrupt refuses
  untouched — and a mid-run save failure fails the run
  rather than continuing unjournaled. Sandbox form only;
  real execution stays gate-refused, journal placement
  and resume/power-loss proof owed (gates 3/5).

### Family-gate seam for login/lock (2026-12-18)
- **Login/lock consult family decisions**: shell
  `family_decision_now` verdicts were invisible outside
  crabby-shell, so bedtime/screen-time/category blocks never
  reached the login/lock models. New `crabby-shell family-gate
  --child NAME [--category CAT] [--date D] [--hour H]
  [--publish]` (strict rc2 args; report-only by default)
  publishes a guarded strict-format `applets/family-gate.txt`
  seam (atomic 0600, symlink refusal); crabby-auth gains the
  shared bounded parser, guarded loader, and fail-closed
  evaluation (a stale blocking verdict still blocks);
  crabby-login/crabby-lock read `CRABBY_FAMILY_GATE_FILE` and
  refuse the model auth attempt with the family reason before
  lockout/authenticator, no lockout penalty. Both stay
  previews; real greeter/session-lock enforcement and
  live-session proof owed. Gallery drift repaired in-branch
  (calendar CalDAV-auth trio indexed, 2124 to 2127 exact).

### Interrupted-install recovery journal (2026-12-18)
- **Journal + recovery classifier + read-only status CLI**:
  new `install_journal` module records an install run's
  sealed manifest digest, target device+serial binding,
  mode, journal phase and per-job module/destructive-flag/
  phase (no secrets), stored atomically at 0600 with
  symlink/fifo/corrupt refusal on load. The classifier
  judges an interrupted run from the journal plus freshly
  probed identity facts — not-started, resume-from-job,
  completed, manual intervention or identity mismatch —
  under a never-guess rule: a started/failed
  destructive-class or unknown job is manual intervention,
  and a digest/serial mismatch refuses rather than letting
  a swapped disk inherit the run. New `crabby-installer
  --journal-status PATH` prints the recorded state and verdict read-only
  (strict rc2 args; identity labelled not re-probed).
  Fixture evidence only: the helper does not yet write
  the journal during a real run, destructive execution
  remains gate-refused, and QEMU/real-hardware recovery
  proof (incl. power loss mid-destructive-job) is owed.

### Session-services DST timezone database (2026-12-18)
- **`--tz-file` for `crabby-shell session-services`**: the
  loop's family date/hour can now resolve its UTC offset
  per tick from a TZif timezone database
  (`LoopOptions.tz_database`) instead of only the fixed
  `--tz-offset-secs`, so DST transitions are followed
  without a restart or a new offset. `--tz-file PATH`
  conflicts with `--tz-offset-secs` and with
  `--touch-activity` (strict rc2 args); the file is loaded
  once at startup and an unreadable or invalid file exits
  2 with a named error, never a silent fixed-offset
  fallback. The database is never re-read and no system
  zone is discovered. Synthetic TZif fixture evidence
  (spring-forward flips the family bedtime decision);
  live proof against real system tzdata owed.

### Hyprland window-control apply (2026-12-18)
- **Guest focus/close on Hyprland feeds, title-matched**:
  feed ids are folded 64-bit addresses, so new
  `crabby-guest-agent window-control --apply hyprland
  --request focus:ID|close:ID --title TITLE
  [--hyprctl-bin PATH] [--execute]` CLI (strict rc2 args,
  dry-run plan default) re-reads `hyprctl clients -j` and
  dispatches `focuswindow`/`closewindow` by address only
  on a unique exact title match (zero/duplicate matches
  refused, still rc0; hyprctl failure non-zero), and the
  sync loop now resolves hyprland-feed ids to their exact
  feed title and applies via the agent (absent id/empty
  title counted unapplied, never guessed). Fixture
  fake-hyprctl/fake-agent evidence; live Hyprland guest
  proof owed.

### Managed VM guest-agent channel (2026-12-18)
- **`vm guest` registry bridge**: `crabby-compat vm guest
  <registry.txt> <name> plan|status|serve [--execute]
  [guest-agent serve flags...]` resolves a registered
  spec's guest-agent socket like `vm control` resolves its
  QMP socket. `plan` prints the channel, toggles, and the
  spec-derived clipboard policy (raw `guest-agent serve`
  has no spec and always allows shared clipboard; a
  `--no-clipboard` spec is honoured here); `status` probes
  the socket path without connecting; `serve` dry-runs by
  default and on `--execute` runs the identical session
  machinery under the spec policy. Specs without
  `--guest-agent-socket` are refused with the re-register
  remedy. Fixture/socket evidence; live QEMU guest proof
  owed.

### Native Wayland window-control apply (2026-12-18)
- **Guest focus/close on Wayland feeds, title-matched**:
  foreign-toplevel handle ids are connection-local, so new
  `crabby-guest-agent window-control --apply wayland
  --request focus:ID|close:ID --title TITLE [--execute]`
  CLI (each `--request` immediately paired with its
  `--title`, strict rc2 args, dry-run plan prints title
  length only) activates/closes only a unique exact title
  match on its own connection (zero/duplicate matches
  refused, still rc0), and the sync loop now resolves
  wayland-feed ids to their exact feed title and applies
  natively (absent id/empty title counted unapplied;
  Hyprland ids still counted unapplied). Fixture
  fake-compositor/fake-agent evidence; live guest proof
  owed.

### Installer disk serial/WWN binding (2026-12-18)
- **Sealed target identity in the privileged helper**: the
  install manifest seals the target disk's serial/WWN
  (`disk_serial`, empty when the probe exposed none) and
  `validate_request` binds the helper's re-probe to it —
  a different or absent probed serial refuses
  (`target-serial-mismatch`, so a same-model disk swapped
  onto the same device node cannot inherit the approval),
  and a plan sealed without a serial the helper's probe can
  see refuses (`target-serial-unbound`, re-approve with the
  current probe; a probe downgrade cannot silently drop
  the binding). Neither side having a serial (demo/
  file-backed/virtual disks) keeps the existing
  device+model+size+removable checks. Malformed serial
  forms refuse at manifest parse; the audit log still
  carries sanitised codes only. Fixture evidence;
  real-hardware serial proof remains gate 5, destructive
  execution still refused.

### Session-services packaged unit + activity producer (2026-12-18)
- **Packaged systemd user unit**
  (`packaging/linux/systemd/crabby-session-services.service`)
  for the session-services loop, defaulting to `--dry-run`
  (plans/audits only; real blank/lock/suspend requires an
  explicit drop-in, since Balanced idle defaults are
  nonzero), plus a guarded `--touch-activity` producer mode
  for the activity mtime seam (strict args, symlink/
  non-regular refusal, 0600 create). Unit pins and mutation
  fixtures in test-packaging. Fixture evidence only;
  live-session proof owed.

### Native X11 window-control apply (2026-12-18)
- **Guest focus/close without wmctrl on X11 feeds**: new
  `x11_window_control` module sends EWMH
  `_NET_ACTIVE_WINDOW`/`_NET_CLOSE_WINDOW` client messages
  to the root window over the existing pure-std X11 client
  (local displays only, unknown ids refused never guessed,
  GetInputFocus sync barrier before claiming applied), new
  `crabby-guest-agent window-control --apply x11 --request
  focus:ID|close:ID [--execute]` CLI (strict rc2 args,
  dry-run plan default), and the sync loop now applies
  x11-feed requests natively instead of shelling out to
  wmctrl (wmctrl/sway feeds unchanged; Hyprland/native-
  Wayland ids still counted unapplied). Fixture fake-X-
  server/fake-agent evidence; live WM/guest proof owed.

### Session-services loop runner (2026-12-18)
- **`session_services_loop` + `crabby-shell
  session-services` CLI**: the round-6 orchestrator now has
  a caller — bounded sysfs power-supply AC probe
  (fail-safe AC), activity seam-file mtime probe, civil
  date/hour from epoch + fixed tz offset, wake-capped
  runner with `--once`/`--max-ticks`/`--dry-run` and
  strict rc2 args. Without `--dry-run`, idle deadlines
  dispatch real systemctl/loginctl/xset argv; family
  blocks are surfaced and audited, not enforced.
  Input-device activity capture and live-session proof
  stay owed.

### Guest window-control requests (2026-12-18)
- **Host focus/close for seamless guest windows**: protocol
  kinds 19/20 (`WindowFocusRequest`/`WindowCloseRequest`)
  under the negotiated `WINDOW_CONTROL` cap, known-open
  validators on both sides, daemon `--window-control-file`
  seam queue, host `guest-agent serve
  --focus-window/--close-window`, and sync-loop apply via
  wmctrl/swaymsg where the feed id maps directly
  (Hyprland/native-Wayland counted unapplied). Fixture/
  fake-tool evidence; live-guest proof owed.

### App-manifest generated-metadata drift gate (2026-12-18)
- **`app_manifest.py check-generated`**: regenerates all 19
  apps' website/listing JSON in memory and byte-diffs the
  committed `apps/<slug>/generated/` pairs (also part of
  `check`, so the packaging integration gate runs it);
  missing/stale/extra/symlinked generated entries and
  manifest-less app directories fail. Claims audit pins each
  manifest's crate to its suite-catalog binary/package row
  (four documented naming-drift exceptions) and to a real
  binary entry point. All 19 generated pairs were already
  committed and regenerate byte-identically; no manifest
  drift found. Store/website consumption still owed — no
  consumer exists yet, nothing submitted or signed.

### Leap-14 planners + agent catalog wiring (2026-12-18)
- **Explorer transfer-queue planner**: dry-run copy plan
  for a folder tree into a destination (batch conflict
  pre-resolution block/skip/staged overwrite/rename-suffix/
  keep-newer, duplicate destinations blocked, worker-lane
  scheduling with bandwidth ETAs, checkpoint offsets,
  per-entry verification plan; actionable entries
  release only against the host confirmation gate, the
  plan token itself is not exposed to agents);
  read-only, nothing copied, sensitive/denied/hidden
  excluded on both sides and counted.
- **Browser site-data planner**: per-origin/per-site usage
  rollups across six buckets, three-level quota write
  planning, third-party partition accounting, and cleanup
  planning (expiry, inactivity purge, clear-on-exit, quota
  pressure) as counts and bytes only (origins never
  returned, nothing deleted or written; browser 440
  tests). Executing a per-site clear stays user-only:
  `browser.clear_site_data` is catalogued unavailable,
  never delegable.
- **Mail outbox + calendar series-split planners**: SMTP
  reply classification, per-recipient outcome folding,
  deterministic backoff, and a bounded drain plan
  (undo window, auth hold, batch/account/domain caps,
  dead-letter reasons; nothing sent); this-and-following
  recurring series split with a dry-run plan plus atomic
  confirmation-gated apply (COUNT/UNTIL truncation,
  EXDATE/RDATE/override migration, fresh id/UID;
  mail 306+5, calendar 243+19+3 tests).
- **Shell notification digest + search smart folders**:
  scheduled digest release planning (weekday/minute
  schedules, due window, per-app immediate/digest/exclude,
  critical bypass, duplicate collapse, caps) and policy
  validation; typed smart-folder criteria (kind/extension/
  size/dates/path/tags/hidden/content excerpt) with
  per-match explanation, presets, and validation over
  caller-supplied entries (shell 617 tests with 1
  pre-existing packaging-registry failure, search 114
  tests; planners only, host presents/executes).
- **Backup restore-drill, office lint, store offline
  bundle planners**: drill cadence/rotation/checklist with
  scratch and duration budgets (facade drill/verification/
  location history honestly unknown); Writer/Sheets/Slides
  accessibility and draft-quality lint with score;
  dependency-closed pinned offline install bundle with
  manifest freshness and volume packing over the last
  verified manifest (none loaded = blocked, never
  simulated; plan only, nothing restored, fixed,
  downloaded, or installed).
- **Paint imaging reads** (worker PR #524 audit):
  `paint.image_stats` (entropy, percentiles, dominant
  colours) and `paint.wand_probe` (magic-wand region
  preview) wired read-only; the other worker PRs
  #518-#523 added no facade verbs (Image Viewer #522 was
  hardening only).
- **Agent catalog**: all 16 Leap-14 facade verbs plus the
  2 Paint verbs wired into the bus (645 to 663, then
  the 4 Paint pro-tools reads seam-score/measure/
  dither-preview/path-stats and the 7 Text Editor
  body reads (unicode audit, conflict report, patch
  check, column extract, breadcrumbs, guides,
  large-file report) to **674**; the
  p1 nine and shell/search five were auto-counted in
  descriptors since the 645 pin -- p1 panicked on missing
  verb-table rows, shell/search carried placeholder
  mutates/schema -- now wired for real; files/office/paint
  four are new manual descriptors). Fourteen are read-only
  planners/reads; `calendar.split_series` is a
  confirmation-gated atomic mutation,
  `browser.clear_site_data` is unavailable/never
  delegable, and the rest change nothing. Sensitive
  classification for mail outbox drain, calendar
  series-split plan, shell digest plan, search smart-folder
  evaluation, backup restore-drill, and office lint, so
  `readonly` excludes them; site-data verbs return counts
  only and the asked-about origin is never echoed.
- **Notifications catalog gate**: the already-counted
  `notifications.list_schedules` / `upsert_schedule` /
  `remove_schedule` facade verbs now dispatch with real
  schemas, facade permission gates, undo, and sensitive
  classification for the schedule listing (names/times
  reveal routine); `notifications.list_redacted` is now
  wired as a sensitive metadata-only read (ids/apps/
  urgency/state, never titles or bodies; facade
  `can_read` gate). Union recount against fresh `main`
  (which had gained 6 facade verbs since the bundle base
  and a browser `service_workers` clear-data field the
  agent initializer had not caught up with, fixed here):
  catalog pin **691** dispatchable verbs (674 bundle +
  list_redacted + 16 main verbs since the bundle base,
  incl. wiring the 7 facade verbs main had added without
  adapter rows: browser service-worker list/unregister,
  calendar presence day-brief/focus-audit/OOO-conflicts/
  next-up, mail assess_message_safety — sensitive reads,
  unregister destructive; gallery 2112).

### Installer Install step wired to helper bridge (2026-12-18)
- **Rendered Install step consumes WizardRun**: Summary seals
  the plan, Install step renders the pure per-phase view
  (typed-device confirmation, validate/execute via the pkexec
  helper client, refusal explanations, log tail, cancel only
  before dispatch) instead of simulating progress. LUKS
  execute stays blocked until the passphrase field lands;
  prototype helper gate refusals render honestly. Installer
  136 tests; install-step Light/Dark/Glass shots indexed
  (gallery 1997).

### Leap-13 planners + agent catalog wiring (2026-12-18)
- **Explorer organize-by-rules planner**: dry-run move plan
  from caller-supplied rules (extension/name/size/date
  conditions, destination and rename templates, collision
  policies block/skip/rename-suffix, execution order with
  vacating/temp-staging analysis, folder creation, rule
  issue/shadow reporting); read-only, nothing moved,
  sensitive/denied/hidden excluded and counted (core 651
  tests).
- **Browser download-queue planner**: concurrency/per-host
  caps, priority aging, bandwidth/disk budgets, retry
  backoff, stall restart, and duplicate/executable holds
  as counts, slots, and budgets only (URLs and file names
  never returned, nothing started; browser 419 tests).
- **Mail retention/storage + calendar transition
  planners**: ordered retention policies (scope/age/
  automated/size gates, archive/trash/review) with
  protections that win over the deciding policy,
  shadow/tie/danger diagnostics, quota-ranked dry run
  (reclaim only after a user expunge), and a storage
  report (age buckets, folder/domain/largest); travel/prep
  legs between consecutive events with location
  classification, caller route overrides, honest unknown
  locations, leave-by/slack/severity, ranked proposals,
  and buffer collision checks (mail+calendar 549 tests;
  planner-only, no sending, sync, geocoding, or write-back).
- **Backup coverage, office compare/merge, store
  rollout-wave planners**: restore-coverage RPO/RTO,
  historical gap breaches, verified-age, and
  location-class redundancy (facade points honestly
  unverified/location-unknown); Writer compare
  (added/removed/modified/formatting-only, word diffs,
  similarity) and three-way merge plan (manual policy,
  conflicts reported, never applied); fleet rollout-wave
  advance/hold/halt/rollback advice plus beta-to-stable
  promotion gate over caller-supplied aggregates (signed
  manifest/publisher pipeline stays the enforcement point;
  backup 186, office 126, store 140 tests).
- **Shell session-restore + search index-maintenance
  planners**: saved-session health (age, crash-loop
  quarantine, duplicates) and paced restore waves with
  monitor/workspace reconciliation (host executes, facade
  launches/moves nothing); index staleness/health scoring,
  incremental vs full-rebuild, privacy-exclusion purge
  first, battery/disk/budget deferrals over caller-supplied
  root statistics (walks and deletes nothing; shell 599 +
  search 99 tests, with 1 pre-existing
  packaging-registry failure on the base).
- **Agent catalog**: all 14 Leap-13 facade verbs wired
  into the bus (631 to **645**; the shell/search four were
  auto-counted in descriptors since the 631 pin with
  placeholder mutates/schema and no dispatch, now wired
  for real). Thirteen are read-only planners;
  `shell.plan_session_restore` is control+confirmation in
  the facade (host executes the waves). Sensitive
  classification for mail retention/storage, calendar
  transitions, backup coverage, office compare/merge,
  shell session verbs, and search index maintenance, so
  `readonly` excludes them; session window titles are
  withheld at the bus.

### Leap-12 planners + agent catalog wiring (2026-12-18)
- **Explorer duplicate-detection planner**: metadata-only
  size/name pre-grouping, hash-tier escalation schedule,
  keeper policy, reclaimable vs potential accounting, and
  delete-safety gates; no content read, nothing removed,
  groups pending host hash confirmation.
- **Browser import/export + site-permission planners**:
  bookmark/history import dry runs and library export dry
  run (counts and byte size only, contents never returned;
  history variants behind the history grant), plus a
  per-site permission resolution plan that peeks at
  one-time decisions without consuming or granting.
- **Mail conversation threading + calendar availability
  planners**: reply trees from References/In-Reply-To with
  missing-parent placeholders, cycle protection, subject
  fallback, and unread/flag rollups (headers only); ranked
  free/busy availability slots with working windows,
  buffers, and all-day/tentative treatment (times only,
  nothing booked).
- **Backup restore-point verification + store entitlement
  planners**: manifest completeness/hostile-entry findings,
  checksum tier per point, chain integrity, corruption
  quarantine, and a prune guard refusing the last verified
  point, its ancestors, the newest point, and quarantined
  evidence (plan only, deletes nothing); channel resolution
  with downgrade protection plus entitlement
  (owned/trial/expired/refunded), offline grace, version
  ceiling, and staged-rollout decision (plan only, nothing
  fetched, charged, or installed).
- **Start/search federation planners**: tiered ranking over
  apps/files/settings/commands/recent with privacy gates
  (clipboard and private items excluded by count only,
  history titles never exposed, private mode suppresses
  history signals) and history-forget plans (steps/counts
  only, deletes nothing).
- **Agent catalog**: all 15 Leap-12 planner verbs wired
  read-only into the bus (612 to **631**, including 4 wm
  depth verbs auto-counted since the 612 pin whose bus
  dispatch is still owed); sensitive
  classification for history-derived browser counts,
  site-permission origin, mail conversation graph, backup
  restore-point decisions, and search/shell federation
  inventories, so `readonly` excludes them. Mail thread
  subjects/participants/ids, backup sample paths and
  finding details are withheld at the bus.

### Task Manager Leap-3 (2026-12-18)
- **History tab**: persisted app usage history — per-name
  credited CPU seconds/share, peak CPU/RSS/instances, I/O
  totals from per-pid deltas (partial marked), system
  CPU/memory series; recording only while the app runs
  (toggle persists, two-step clear), names only (never
  command lines), bounded store with gap accounting (pauses
  never interpolated, 60s credit cap), foreign-file refusal.
  `--history` / `--export-history` CLI (never overwrites),
  Export also writes history CSV, En/Fr/De/Es labels,
  keyboard/a11y rows, History Light/Dark/Glass screenshots
  (sample data labelled). Agent `task_manager.usage_history`
  + `history_series` read-only bus verbs (+2 catalog,
  469 to **471**); no agent clear/toggle verb.

### Glint Leap-6 distro (2026-12-17 night)
- **Installer probing + wizard wiring** (PR #286, merged
  `54649cd`): read-only disk/requirements probing
  (`--probe-disks/--probe-requirements`, boot-medium/
  running-root/mounted/virtual/unknown-size refusals), PCI
  hardware/driver inventory (`--probe-hardware`), probed
  verdicts wired into the wizard (refused targets blocked,
  labelled demo fallback), per-partition fs/label/UUID
  identity probing (fixture-proven; no hardware claim).
- **Privileged-helper design + sandbox executor**: gate-1
  design in `docs/DISTRO_HELPER.md` (polkit-style split,
  helper-side validation/re-probing, audit log; helper
  itself not implemented/shipped) and `sandbox.rs`
  (`--sandbox-image/--sandbox-digest`) applying a sealed
  plan's layout as inert metadata to a pre-sized regular
  file only, with tested device/symlink/virtual-path/
  system-dir/mounted/too-small/digest refusals. Installer
  tests 76 lib + 5 e2e; `validate-distro.sh` OK.
- **Gallery index exact**: installer partitions
  Light/Dark/Glass trio from #286 indexed; refs == disk at
  1,970 PNGs.

### Chief 23:11 EST cycle (2026-12-17 night)
- **Task Manager Leap-2** (Tejaswi PR #283, union-integrated):
  Insights health tab, pause/refresh interval, subtree rollup,
  findings CSV, `--health` exit codes, agent
  `task_manager.health`/`process_tree`/`resource_summary`
  (+3 catalog, now **446**) and `list_startup_apps`
  bus-reachable; Viewer Leap-2 verbs preserved and wired in
  the same union. Remy cross-review: approve with union.
- **Gallery index exact**: 39 unindexed Leap-2 Light/Dark/Glass
  screenshots indexed (Archive/Viewer/Notes/PDF/Task Manager);
  refs == disk at 1,967 PNGs.
- **Calculator Leap-3** (Remy PR #285 merged `2027f7b3`):
  number theory (Pollard-rho factorisation, totient/mobius/
  divisor functions, Lehmer primepi), distributions, one-way
  ANOVA, quadratic solver; chief wired `calculator.factor`/
  `anova`/`quadratic` into the agent catalog (now **449**).
- **Shell/Settings Leap-3** (`1e9a82f6`): launch frecency,
  shortcut registry with conflict detection, Settings nav
  history (Alt+Left/Right), typo-tolerant Settings search;
  448 lib + 5 bin tests.
- **Mail/Calendar Leap-3** (`f1010d47`): scheduled send,
  follow-up reminders, sender allow/block, duplicate
  detection; VTODO tasks + free-slot planning; mail 170 +
  calendar 150 lib tests. GUI surfaces owed (backlog).
- **Distro Leap-6 first checkpoint** (Glint PR #286 merged
  `54649cd5`): read-only disk/requirements/hardware probing
  for the installer with explicit target refusals; 64 lib +
  5 e2e tests; gallery 1,970 exact.
- **Fourth agent**: Glint (@crabbyfiles-glint) accepted write
  access; lane Leaps 5-8 + packaging, first bundle Leap 6
  distro, branch + PR.

### Chief 22:11 EST cycle (2026-12-17 night)
- **Worker integration**: Terminal Leap-2 (#280, `c41ebdb8`),
  Viewer Leap-2 (#281, `d558235a`), Clock Leap-2 (#282,
  `d742b01b`) merged continuously, no CI wait.
- **Settings registry fix** (`3b9b3770`): `notifications.dnd`
  core row, realistic dispatch fixture.
- **Explorer Leap-3** (`fcdc99da`): copy/delete error
  aggregation, symlink-cycle and special-file safety, search
  no-follow fix.
- **Browser Leap-3** (`97533e2c`): download resume validators,
  Range verdicts, SHA-256 verification, bounded retry.
- **Agent catalog recount**: Viewer Leap-2 left stale exact
  pins (414/422/435; measured 439) and Browser Leap-3's
  `browser.retry_download` was missing from the adapter verb
  table, panicking registry builds. Wired `retry_download`
  plus Clock Leap-2 reads `clock.upcoming_alarms` /
  `clock.city_transitions` / `clock.focus_plan`; catalog is
  now **443**, all pins updated to measured truth.

### Chief 21:41 EST cycle (2026-12-17 night)
- **Worker integration**: Clipboard Leap-2 (#276, `430e245c`),
  Paint Leap-2 (#277, `ce58dc97`), Archive Leap-2 (#278,
  `fade113d`) merged continuously, no CI wait; open PR queue 0.
  Union fix (`2ba1eb04`) restored PDF Leap-2 verbs the #278
  merge dropped; agent catalog is now **426** (pins updated).
- **Shell/Settings Leap-2** (`f55d869c`): sensitive-key
  coverage (agent_access, sensors, credential shapes) across
  export/import/history, core-key import validation, bounded
  shell-core persistence, search ranking (441 tests, 1
  pre-existing registry failure noted in TESTING_BACKLOG).
- **Search Leap-2** (`c6ac503a`): quoted phrases/negation/scope
  aliases, diacritic folding, provider panic isolation, calc
  precedence/bounds, sensitive mask+execute gating (56 tests).
- **Agent API security** (`4654243f`): canonical reserved
  argument keys, terminal denial, strict IPC envelope
  (dry_run+token refused), audit redaction/bounds.
- **Registry fix** (`061250c7`): 7 missing Leap-2 adapter verbs
  wired with undo; full-registry panic on main eliminated.

### Chief Leap-2 cycle (2026-12-17 evening)
- **Office Leap-2** (`e2c5626f`): Sheets TEXTJOIN/IFS/IFNA
  lazy forms, ROUNDUP/ROUNDDOWN/TRUNC/INT/SIGN/CEILING/
  FLOOR/GCD/LCM, SUBSTITUTE/REPT/EXACT/FIND/SEARCH/PROPER/
  CHAR/CODE/VALUE, COUNTBLANK and IS* information functions,
  DATE/YEAR/MONTH/DAY/WEEKDAY on Excel 1900 serials;
  TEXTJOIN/IFS/IFNA write `_xlfn.` in .xlsx and import back.
- **Worker integration**: Media Leap-2 (#273, `689c6089`)
  and Calculator Leap-2 (#274, `1393221e`) merged; workers
  stay on branch+PR per Roshan 2026-12-17 21:16 EST, chief
  lands direct-to-main, nobody waits for CI.
- **fmt batch** (`ab401d95`): `cargo fmt` over the 19
  Leap-2/3 shell/settings/shared files; fmt check clean.
- **Mail Leap-2** (`13f9a7cb`): MIME/RFC 2231 hostile-input
  bounds, IMAP/SMTP wire hardening, rules/search/draft
  depth, agent health, i18n 69 to 105 keys (170 tests).
- **Calendar Leap-2** (`04dc0ffd`): bounded recurrence
  expansion, ICS nesting/caps/strict values, export
  injection hardening, agent bounds (169 tests).
- **Backup Leap-2** (`9fd02476`): case/reserved path
  safety, retention/job bounds, compare saturation, agent
  health_all, i18n 161 to 181 keys (118 tests).
- **Store Leap-2** (`704d11c4`): dependency/conflict
  resolver planner, batch preflight, agent health,
  manifest caps, i18n 59 to 95 keys (97 tests).
- **PDF Leap-2** (#275 merged): page labels, named
  destinations, links, document properties, reading state;
  agent catalog 414 to 418 (220 + 9 tests by author).

### Mail Leap-1 (2026-12-17)
- **Manifest/listing**: hand-written long description (owner
  to confirm), .eml/mbox associations stay proposed with
  nothing claimed by default, generated listing/website JSON
  and `apps/mail/README.md`; Linux desktop MimeType aligned.
- **i18n/CLI**: strict `--locale en|es|fr|de` (unsupported
  tags error; env stays lenient) wired to GUI and headless
  render, `--version`/`-V`; empty-state, compose and setup
  button chrome localized en/es/fr/de (visible + a11y);
  header/reading-pane geometry is locale-aware and wraps
  instead of overlapping or clipping long labels (fr trio
  in gallery, 1901 to 1904).
- **Persistence**: a corrupt/unreadable mailbox is preserved
  byte-identical (`.corrupt`, never overwriting an earlier
  backup) before any fresh seed is saved, and left untouched
  if the backup fails; saves are unique-temp, fsynced, 0600
  on Unix.
- **Agent verbs**: audit pins 21 `mail.*` verbs — sensitive
  metadata/body reads out of `readonly`, all 12 mutations
  confirmation-gated, queue behind its own opt-in,
  send/permanent-delete/sync unavailable even under `*`
  (`mail_registry` test). Catalog stays 392.

### Backup Leap-1 finalization (2026-12-17)
- **Manifest**: hand-written long description, expanded
  keywords/honest limits, generated listing/website JSON
  (`apps/backup/generated/`); validator clean.
- **i18n**: catalog 44 to 161 labels en/es/fr/de (panels,
  detail/stat cards, restore/health dialogs, editor, status,
  AT labels), strict `--locale <tag>` (error on unshipped
  catalog, beats env), `--version`.
- **Agent**: `backup.health` / `backup.compare` /
  `backup.gc_plan` / `backup.retention_plan` read verbs
  (audited, plan-only where destructive; catalog 392 to 396,
  17 backup verbs on the bus).
- **Restore-safety hardening**: linear-time bounded manifest
  parse (hash-set duplicate/namespace checks, size/record/
  header/path caps, bounded manifest reads at every entry
  point), `execute_restore` manifest cross-check for every
  action plus snapshot id, bounded history tail read,
  symlink-refusing history append, owner-only jobs file.

### Media/PDF hardening bundle (2026-12-17)
- **Media**: subtitle NaN/inf/negative timestamps rejected
  (SRT/VTT/ASS, `total_cmp` sorts — hostile sidecar no longer
  panics); state save is atomic `create_new` 0600 + fsync
  (planted tmp/dest symlinks not followed) and a corrupt
  state file is never clobbered (saving disabled for the
  session, status says so); state load capped 4 MiB with
  playlist/track/queue/recent entry caps and finite
  volume/position; whole-file reads bounded with honest
  too-large errors (audio 1 GiB, video 4 GiB, subtitle
  sidecar 16 MiB, cover art capped; WAV streams in-file,
  uncapped). Caps are refusals, not streaming decode.
- **PDF**: corrupt annotations sidecar backed up
  byte-identical to `.corrupt-<unix>` before any overwrite
  (save refused if backup fails); annotation rects must be
  finite, item/rect count caps, JSON never writes literal
  inf/NaN; embedded files capped 64 MiB each and 128 MiB
  aggregate, content-stream decode capped 64 MiB (bomb
  refused during inflate on the strict path); search
  hits/rects capped at 10,000 with truncation signalled,
  rect geometry finite-clamped; FDF button state name-
  escaped, markdown export newline-flattened, atomic writes
  0600 + parent-dir sync; scanned pages capped at 100,000
  with honest `scan.error`.

### Browser Leap-1 finalization (chief, 2026-12-17)
- **Browser**: manifest hand-written long description +
  generated listing/website JSON (check 19/0/0), honest
  no-default-handler associations. Chrome i18n depth: 41 new
  keys (63 total) en/es/fr/de/ar wired through menu, a11y
  labels, page titles, find bar, settings rows, theme labels
  and status strings; deeper text stays English, mirrored RTL
  chrome owed. `crabby-browser --version`/`-V` added; desktop
  file declares HTML MIME types without claiming default
  handler. Agent surface documented (16 `browser.*` verbs,
  `set_privacy_settings` never grantable; agent downloads
  public-only with SSRF guard). `crates/crabby-browser/GAPS.md`
  added; About version line now reads the crate version (was
  stale 0.1.3). Not standalone-released; engine/JS remain an
  own slice, not Chrome/Firefox parity.

### Tasks / export hardening (2026-12-17)
- **Startup scans bounded**: XDG/LaunchAgent/Windows folder
  scans cap entries per folder (1024) and items examined,
  read `.desktop` files (256 KiB) and plists (1 MiB) with
  bounded regular-file reads, and report truncation in the
  scan note. Toggle writes use a unique `create_new` temp
  (planted temp/destination symlinks never followed),
  fsync + rename, preserved-or-`0600` permissions, and
  canonical-parent checks so entries outside the expected
  startup folders are refused.
- **Task Manager prefs**: atomic save; an oversized,
  unreadable or non-UTF-8 prefs file loads as defaults but
  is never overwritten by them.
- **Event Viewer CLI `--out`** now matches the GUI export:
  create-new, owner-only (`0600` on Unix), refuses an
  existing path or symlink instead of clobbering it.
- **CSV formula guard** aligned across Event Viewer, Device
  Manager and Services with Task Manager: whitespace-prefixed
  formulas (`" =cmd"`, tab/CR) are neutralised and
  leading/trailing whitespace / embedded CR are quoted.

### Notes hardening (2026-12-17)
- **Store**: atomic private save (unique `create_new` temp,
  0600, fsync + rename + parent fsync; planted temp/destination
  symlinks never followed), bounded load (128 MiB, regular
  files only), record/field caps, duplicate `next-id`/`body`/
  `revision-meta` rejection, attachment path/hash/mime/size
  validation, linear-time record indexing.
- **Import/export**: import folder entry/file/per-file/total
  caps enforced before any note is inserted, symlinked
  markdown refused, attachment count/per-file/total caps;
  export markdown is `create_new` 0600 with slug suffixing past
  existing files/symlinks, attachment copy is symlink-safe on
  both sides, capped, and never overwrites.
- **Sync**: manifest byte/record/clock/hash caps, sync-id
  grammar (traversal ids rejected), exactly one device record
  before records, duplicate attachment-hash rejection,
  saturating vector-clock/retention arithmetic, remote-note
  validation before apply, fresh local attachment ids on
  pull/conflict, idempotent conflict re-apply. Re-verified
  against the landed #254 folder transport at merge.

### Office Leap-1 finalization (chief, 2026-12-17)
- Manifest MIME associations completed (docx/xlsx/pptx/odt/ods/
  odp/csv) and `apps/office/generated/` listing/website JSON
  generated (manifest check 19/0). Office agent facade wired
  into the crabby-agent bus: 11 `office.*` verbs over in-process
  models, writes confirmation-gated, no file/network/shell
  action (catalog 381 to 392 after merging main). `crabby-office --version` added;
  crate README added. i18n depth: 69 ribbon chrome labels
  (tabs/groups/buttons/badges, incl. a11y labels) plus
  Open/Find/Replace/unsaved prompt statuses in en/es/de/fr;
  long action-result statuses remain English (honest limit).
  French locale Light/Dark/Glass screenshot trio added.

### Viewer/Archive hardening + render decoder caps (2026-12-17)
- **Render**: PNG/BMP/PPM/GIF decoders enforce a 100M-pixel
  cap from header geometry (u64 math, before allocation);
  BMP/PPM data-length pre-checks; GIF frame-count (10k) and
  composited-pixel (128M) caps mirroring APNG. Crafted huge
  headers are named errors, not OOM/abort.
- **Image Viewer**: sidecar writes (`.crabbyedit`,
  `.crabby-library`, GUI + agent) are atomic and refuse
  planted symlinks; image reads bounded 512 MiB, sidecars
  4 MiB/64 KiB (oversized ignored+reported, never partial);
  library sidecar line/field/tag/member caps; gallery scan
  capped 5000 with truncation surfaced in status; recents/
  slideshow prefs bounded-load + atomic 0600 no-clobber save;
  export fsyncs before reporting success.
- **Archive**: preview refuses entries declaring over
  64 MiB with a named limit (extract instead) instead of
  decoding gigabytes into RAM to classify a head; prefs
  bounded-load + atomic 0600 symlink-refusing no-clobber
  save. Extraction budget and agent 1 MiB cap unchanged.

### Store Leap-1 finalization (chief, 2026-12-17)
- **Store**: manifest completed (hand-written long description
  — first in the suite, validator-enforced — honest no-claim
  associations, expanded limits/owner todos), generated
  listing/website JSON committed, `apps/store/README.md`.
  Chrome i18n depth sections (nav/categories, catalog,
  detail/install-plan, updates/library, channel/policy) in
  en/es/fr/de wired through painted + semantic labels
  (`--locale`/`CRABBY_LOCALE`); catalog content and engine
  status text stay English. Agent `store.catalog` +
  `store.install_plan` (plan-only, blockers mirror install
  refusals; catalog 379 to 381); install stays
  confirmation-gated and refuses without a host-pinned key —
  no production key or remote catalog exists yet.

### Notes Leap-1 finalization (2026-12-17)
- **Notes**: folder sync transport wired (manifest +
  hash-verified content-addressed blobs, three-way merge,
  conflict copies, tombstone deletes, sync-state sidecar;
  GUI Library panel + `--sync-folder`), import picker
  (any folder path in Library panel, `--import-dir`;
  empty keeps `crabby-notes-import/` default), En/Fr/De/Es
  chrome i18n (`--locale`), `apps/notes/app.toml` finalized
  (long description, keywords, honest limits), new
  sync/locale-fr screenshot trios, stale exact-duplicate
  depth/overnight4 trios removed, import/library/scale
  trios recaptured. Limits: no network sync protocol, sync
  folder not encrypted by the app, screen-reader proof owed.

### Media Leap-1 finalization (2026-12-17)
- **Media**: PCE channel_configuration 0 wired into ADTS +
  MP4/M4A format reporting and mono/stereo synthesis
  (`scan_program_config`, layout label); En/Fr/De/Es chrome
  i18n (`--locale`) + locale-fr trio; manifest codec list /
  long description / honest limits finalized; README truth
  for AAC/H.264. CCE and SILK remain named gaps.

### Archive Leap 1 bundle (2026-12-17)
- **Archive**: En/Fr/De/Es chrome i18n (`--locale` /
  `CRABBY_ARCHIVE_LOCALE` / `LANG`; entry names and model
  errors verbatim), manifest finalized (associations aligned
  with packaging catalog incl. tgz/cbz + full MIME set,
  honest limits: RAR extraction-only, no encrypted writer,
  interop unproven, unsigned) with generated
  `apps/archive/generated/{website-page,listing-metadata}.json`,
  Linux desktop entry aligned with suite catalog
  (MimeType, `Exec %F`, Crabby Archive name).

### Viewer Leap 1 finalization (2026-12-17)
- **Image Viewer**: ICC A2B0 LUT profiles (lut8/lut16, XYZ/Lab
  PCS) now convert to sRGB; chrome i18n en/fr/de/es
  (`--locale`); AVIF/HEIC explicit open is a named refusal;
  `apps/viewer/app.toml` finalized (associations, honest
  limits, hand-written long description in crate README).

### Security persistence + quarantine hardening (2026-12-17)
- **Atomic private writes**: vault and durable state
  (privacy/policy/quarantine/audit) now stage through a unique
  `create_new` temp file, `0600` at creation on unix, fsync,
  rename, parent-directory fsync. A symlink planted at the old
  predictable temp name is never followed. All four state files
  are staged before any is renamed, so a staging failure
  changes nothing (rename phase is still sequential; no
  multi-file transaction is claimed).
- **Bounded, strict state loads**: per-file caps (privacy/policy
  64 KiB, quarantine 4 MiB, audit 16 MiB); symlink/non-regular/
  oversized/non-UTF8 state files and corrupt privacy files
  (malformed, unknown toggle, bad value, locked-toggle flip)
  are load errors — the app runs session-only and overwrites
  nothing instead of silently resetting evidence.
- **Quarantine trust boundaries**: guard judges paths lexically
  normalized, canonicalized, and via canonical parent
  (relative traversal, symlinks into system dirs, `/usr`
  itself, case variants, `C:\Windows` all refused); symlink
  and non-regular sources refused; stored names are unique
  full-hash names reserved with `create_new`, never
  overwriting an existing held file; restore/delete/verify
  validate the stored path (quarantine-shaped name, inside the
  known quarantine directory) so a tampered registry cannot
  delete or restore arbitrary files; restore is no-clobber
  including dangling-symlink destinations and refuses system
  destinations. Registry parse caps entries/fields/ids.

### Tasks Leap-1 finalization (2026-12-17)
- **Task Manager i18n depth**: actions, confirmations, column
  headers, search prompts, startup enable/disable and short
  status labels now translated En/Fr/De/Es (was tabs/labels
  only); locale-fr trio recaptured. Longer status sentences,
  OS errors and the shared suite header remain English.
- **Manifest**: `apps/tasks/app.toml` finalized — accent
  confirmed, long copy hand-written in the crate README,
  honest Windows/macOS/i18n limits recorded.

### Disk Management bundle (2026-12-17)
- Read-only GPT/MBR/hybrid partition-table parser with CRC32
  verification (`--table`), `/etc/fstab` model (`--fstab`),
  persisted theme/locale/selected-disk prefs, En/Fr/De/Es label
  model (GUI chrome wiring owed), agent `diskmgr.health`/
  `diskmgr.fstab` read-only verbs (catalog 362 to 364).
  Destructive actions remain disabled and never execute.

### PDF Leap-1 finalization (2026-12-17)
- Inline embedded-filespec resolution, cross-run
  glyph-weighted search rectangles, en/fr/de/es chrome
  i18n (`--locale`), manifest copy/limits finalized.

- **Task Manager i18n depth**: actions, confirmations, column
  headers, search prompts, startup enable/disable and short
  status labels now translated En/Fr/De/Es (was tabs/labels
  only); locale-fr trio recaptured. Longer status sentences,
  OS errors and the shared suite header remain English.
- **Manifest**: `apps/tasks/app.toml` finalized — accent
  confirmed, long copy hand-written in the crate README,
  honest Windows/macOS/i18n limits recorded.

- Read-only GPT/MBR/hybrid partition-table parser with CRC32
  verification (`--table`), `/etc/fstab` model (`--fstab`),
  persisted theme/locale/selected-disk prefs, En/Fr/De/Es label
  model (GUI chrome wiring owed), agent `diskmgr.health`/
  `diskmgr.fstab` read-only verbs (catalog 362 to 364).
  Destructive actions remain disabled and never execute.

### Notifications bundle (2026-12-17)
- **Notifications**: posting API for suite apps (`Poster`,
  `post_to_store`, CLI `--post` with 60s coalescing), GUI /
  `--serve-dbus` / `--post` merged onto one shared store,
  agent `post`/`health` verbs, `--summary`/`--dump-a11y`,
  En/Fr/De/Es chrome i18n, locale-fr screenshot trio.

### Event Viewer whole-vertical bundle (2026-12-17)
- Saved views (Ctrl+S/F6, `--list-views`/`--view`, atomic plain-text
  persistence), live tail/follow for plain log files with
  rotation detection (Ctrl+F), en/fr/de/es chrome i18n
  (`--locale`), accessibility semantics model + agent `describe`,
  and agent verbs `list_views`/`save_view`/`apply_view`/`describe`.
  Filtered/empty/views/following/locale-fr screenshot states.

### Browser whole-app run (chief, 2026-12-17)
- **Browser**: downloads now actually save files
  (Content-Disposition/filename*, `download` attribute,
  unrenderable types, atomic write, collision naming,
  saved path shown + persisted, executable warning);
  top-level images render as image pages and HTTP error
  bodies render instead of being discarded. The JS
  interpreter is retained after load: shell clicks/keys/
  changes/submits dispatch to page listeners and inline
  handlers with capture/bubble and preventDefault, script
  navigation is followed with a loop guard, and `alert()`
  shows a modal queue (confirm/prompt remain labeled
  cancel answers). `localStorage` is per-origin and
  persistent, separate from `sessionStorage`, with a 5 MiB
  quota and a clear-data row. CSS gains `::before`/`::after`
  generated content (string/attr), `opacity`, and
  `text-transform`. Chrome controls register with SuiteA11y
  (Tab/Enter keyboard path, focus ring) and main chrome
  strings localize to en/es/fr/de/ar with plural rules and a
  persisted language setting. Agent `browser.start_download`
  is real, always confirmation-gated and audited. Gate:
  crabby-browser 269 tests, crabby-agent 89 tests, 18 new
  Light/Dark/Glass screenshots (gallery 1693). Limits:
  synchronous fetch, JS/CSS subsets, no service-worker
  wiring or WOFF2, partial i18n, no screen-reader or
  real-hardware proof yet.

### Task Manager whole-app run (2026-12-17)
- **Task Manager**: Windows Startup-folder backend (user
  entries toggle via a `Disabled` subfolder, common entries
  read-only; Run keys/`StartupApproved` not read, `.lnk`
  targets unresolved, never run on real Windows); agent
  suspend/resume + priority set/step as separate default-off
  grants with ancestor refusal and full audit; CSV/JSON
  snapshot export (GUI + `--export-csv/--export-json`, never
  overwrites, unavailable I/O is null/empty never 0);
  sort/tab persistence; process Details panel; en/fr/de/es
  tab/action labels from the POSIX locale. Gallery +9 PNGs
  (details/locale-fr/startup-windows trios), processes-tab
  shots recaptured for the new Details/Export buttons.

### Store whole-app run (chief, 2026-12-17)
- **Store**: local catalog completed to all 19 core suite apps
  plus Shell/Widgets (no stale Planned labels), scrolling
  Home/Updates/Library with category filter and multi-token
  search; strict semver/manifest-envelope parsing (duplicate
  fields, content after signature, non-canonical spellings,
  exact-loopback artifact URLs, real calendar dates, empty
  manifests refused); queued-cancel restores the installed
  offer and failure-retry cannot downgrade; bounded state/
  history/library-audit inputs; plans block downgrades,
  mismatched entries and busy apps; downloads capped at the
  signed size with streaming re-hash, strict markers, symlink
  component refusal, and expired/tampered cache recovery;
  agent preview permission gating, GUI channel acceptance,
  catalog merge on load, install-time expiry re-check, and
  `store.revoked_installed` on the bus (320 actions); GUI
  single-operation gate with truthful cancel; CLI expiry/
  channel gates and bounded release tooling. No production
  signing key/server exists yet; nothing here invents one.

### Backup whole-app run (chief, 2026-12-17)
- **Crabby Backup**: in-window job editor (create/edit/
  enable-disable, two-step delete removing config only,
  inline validation, keyboard/AT text fields), editor
  backend with atomic jobs-file CRUD + delete confirmation
  token, worker-thread backups with progress bar + cancel
  (`run_backup_with_progress`, cancel keeps no snapshot),
  i18n catalog en/es/de/fr for chrome/editor/status, agent
  job management behind `can_manage_jobs`, CLI
  `--list-jobs`/`--enable-job`/`--disable-job`/
  `--delete-job-plan`/`--delete-job`/`--verify-job`.
  Honest limits: no folder picker, end-of-field caret only,
  cancel between files, RTL not mirrored, no compression/
  network/signed manifests. End gate: 107 lib + 14 bin tests
  passed, crabby-agent check passed, editor/progress
  Light/Dark/Glass trios added (gallery 1675 to 1687).

### Calendar whole-app run (chief, 2026-12-17)
- **Calendar**: RECURRENCE-ID override components now link to
  their series (shared UID, distinct internal id, overridden
  occurrence excluded on the master) instead of replacing the
  series on import; detach creates a proper override and
  restore removes it. ORGANIZER / CATEGORIES / URL / TRANSP /
  SEQUENCE import, export and persist; attendee addresses are
  preserved (no bogus `mailto:` for display names). CalDAV
  sync groups components by UID (one resource = master +
  overrides) for hashing, upload, download and delete.
  Local free/busy computation + agent `free_busy` action.
  Year view (12 mini months, density dots, named day cells),
  locale month/weekday/view names (en/es/fr/de via
  `CRABBY_LOCALE`/`LANG`), a two-page event editor
  (location/notes/attendees/all-day/timezone/recurrence
  freq+interval+end/status-busy, custom BYxxx rules preserved
  unless replaced; reminders on their own page), and calendar
  management (add/rename/colour/default reminder/delete with
  confirm) from the sidebar. Honest remaining limits: no
  VTODO/VJOURNAL, no drag-to-move/resize, recurrence editor
  covers plain freq/interval/count (complex rules preserved,
  not edited), real CalDAV/Google/Apple/Outlook interop and
  real Windows/Mac proof still owed (see
  docs/TESTING_BACKLOG.md).

### Firewall whole-vertical bundle (2026-12-17)
- **Firewall**: partial en/fr/de/es chrome i18n (`--locale`), theme/profile/
  locale prefs persistence, audit-log text persistence, SHA-256
  confirmation token bound to exact argv, honest per-backend rule
  enable/disable plans (Defender/macOS app rules; Linux refuses),
  read-only ufw/kernel log parser (`--once --log`), a11y semantic
  tree/announcements, agent `health`/`analyze`/`export_rules`/
  `set_rule_enabled` verbs, unavailable/new-rule/delete/locale
  screenshot states. No fake enforcement: mutations remain sealed,
  confirmation-gated plans; real Windows/Mac proof still owed.

### Security Center bundle (2026-12-17)
- **Backup signal**: new Backup category aggregated from the
  Crabby Backup jobs file (none = not verified, empty/disabled/
  manual-only = needs attention, enabled+scheduled = still not
  verified — configuration is not proof of a successful run).
- **ClamAV signature freshness** probed from signature-database
  mtime (fresh/attention/at-risk bands, none found = not verified).
- **Agent verbs**: `security.health` and
  `security.recommendations` dispatched on the bus behind the
  existing read scopes; health is never true while anything is
  unverified.
- **i18n**: En/Es/Fr/De window chrome (`--locale`/`CRABBY_LOCALE`);
  probe evidence stays English verbatim.
- **Accessibility**: SuiteA11y semantic hits for nav/theme/
  refresh/about and page controls, keyboard focus/activation
  through the pointer click path, modal focus containment,
  live-region status announcements.

### Recovery bundle (2026-12-17, Tejaswi lane)
- **Recovery**: En/Fr/De/Es UI i18n, persisted theme/section/
  locale prefs, SuiteA11y semantic hits with Tab/Enter and
  focus ring, agent `health`/`export` (CSV inventory) and
  plan-only `plan_retention` verbs, `--locale`/`--export-csv`
  CLI, crate README. Destructive paths remain disabled.

### Device Manager whole vertical bundle (2026-12-17)
- Bluetooth adapter enumeration and driver module-version
  properties; problems-only filter (Ctrl+P, `--problems`);
  CSV/text inventory export (Ctrl+E, `--export`);
  en/fr/de/es chrome i18n (`--locale`, labels only);
  preferences persistence (theme/locale/category/filter);
  agent verbs health/categories/diagnose/export/
  accessibility_tree. Enable/disable/uninstall privilege
  limits unchanged and honest (sysfs errors surfaced).

### Services whole vertical bundle (2026-12-17)
- **Services**: offline systemd unit-file enumeration (precedence,
  masked/enablement links, dependency parsing) with honest Unknown
  state and unique /proc process matches; dependencies in detail
  pane, `--detail`, and `services.dependencies`; new agent verbs
  `services.health`/`services.export` (CSV); preferences
  persistence; en/fr/de/es labels; Tab focus ring over actions;
  dependencies/no-matches/failed/offline screenshot states.

### Remy whole-app integration landing (2026-12-17)
- **Terminal** (PR #212): theme persisted in the session file
  with a Settings theme control; Unix spawn rebuilt on
  `execve` with an explicitly built child environment,
  absolute-PATH-only program resolution, failed `chdir`
  exits 126; bounded profile import and strict CLI state;
  shell-integration scanner/dispatch caps aligned at 16 KiB.
- **Calculator** (PR #218): complete en/es/fr/de i18n,
  GUI session persistence (additive v1 `ui-*` records,
  strict refusal), live-region a11y announcements, engine
  depth (erf/erfc/sinc/lgamma, compensated statistics) and
  new agent verbs (convert_typed, stats, graph_roots,
  graph_integrate, date_diff, programmer).
- **Paint** (PR #219): selection skew, canvas resize with
  anchors, layer rename, settings v2 persistence, recent
  files, unsaved-changes guard, bounded open and atomic
  export with overwrite confirmation, undoable layer ops,
  en/es/fr/de chrome i18n, new agent verbs (draw_rect, draw_line,
  flood_fill, resize).
- **Clock** (PR #220): 85-city world catalogue with search
  aliases and paging, Israel/Chile/Cuba DST families, NOAA
  sunrise/sunset solar module, en/es/de/fr/pt i18n,
  repeating timers, store v5, stopwatch and further agent
  verbs (search_world_cities, city_detail, extend_timer,
  configure_focus, stopwatch family, next_timer).
- **Text Editor** (PR #223): atomic GUI save/save-as with
  overwrite confirmation, session 0600 wiring, regex
  find/replace on the bounded Pike VM, word wrap, command
  palette, grapheme movement, editing commands, indent
  detection, and four new agent verbs (replace_all_regex,
  sort_lines, trim_trailing_whitespace, document_stats).
  Integration also wired the already-merged PDF
  list_attachments/extract_attachment, Archive health,
  Mail accounts/export/import/unsubscribe/invite/RSVP and
  Media queue/next/previous verbs into the crabby-agent
  adapter tables (registry build panicked without them);
  registry catalog is 338 (319 + 4 editor + 2 PDF + 1
  Archive + 1 Image Viewer read_color_profile + 8 Mail +
  3 Media), verified by the bus registry test.
- Gallery 1711 to 1752 PNGs (+41 from the five apps on
  top of the Office/Mail/Media landings), index recounted
  refs == disk, no missing/stale/duplicate refs. CI runs
  once on this landing push; no real-Windows/Mac proof
  yet.

### Mail whole-app completion (chief, 2026-12-17)
- **Multi-account**: account switcher (add/edit/switch),
  persisted active account, per-account credential swap and
  IDLE stop on switch.
- **Interop**: .eml export, folder mbox export, .eml/mbox
  import with Message-ID dedupe; List-Unsubscribe (mailto
  draft, https shown never fetched); calendar invite card
  with RSVP reply drafts (`METHOD:REPLY`).
- **CONDSTORE depth**: per-message modseq persisted;
  conditional `UNCHANGEDSINCE` flag push with conflict
  adoption/reporting instead of silent overwrite; IDLE
  auth-expiry now refreshes via a sync cycle and respawns.
- **A11y/i18n/agent**: SuiteA11y registry over every
  control (Tab/Enter, focus ring, announcements, clean
  semantics publish); chrome catalog en/es/fr/de; agent
  verbs for accounts, export/import, unsubscribe, invite
  and RSVP drafts behind the existing permission model.
- Screenshots: mail inbox/smart recaptured, accounts and
  invite Light/Dark/Glass trios added (1675 to 1681).
  Mock/local fixtures only; real-server, real-account,
  screen-reader and native-speaker proof still owed
  (docs/TESTING_BACKLOG.md).

### Office whole-app run (chief, 2026-12-17)
- **Office completed as one app run**: multi-tab Save now
  writes the whole workbook (`.crabworkbook`, reopenable;
  single-sheet keeps `.crabsheet`), Writer Replace-all GUI
  (Ctrl+H), Slides presenter view (F5, notes hidden),
  SuiteA11y keyboard focus/semantics/AT commands over every
  control (Tab focus, Ctrl+Tab app cycle, high-contrast
  palette), deny-by-default typed agent facade with audit log
  (no file/network action), and an en/es/de/fr chrome i18n
  catalog with English fallback. Honest limits in
  `crates/crabby-office/GAPS.md`; owed real-hardware/screen-
  reader checks in `docs/TESTING_BACKLOG.md`.

### Image Viewer whole-app run (2026-12-17)
- **Image Viewer**: QOI + TGA own decoders (QOI lossless export
  joins PNG/JPEG/PPM/BMP; SVG/QOI/TGA join the gallery scan),
  ICC colour management (PNG iCCP / JPEG APP2 / WebP ICCP /
  TIFF 34675 extraction; matrix/TRC profiles convert to sRGB
  for display, sRGB passthrough, LUT/non-RGB named and left
  unconverted; QOI-linear converts), recent-photos persistence
  with empty-state reopening (`--recent` CLI), and an agent
  `read_color_profile` verb. Gallery +6
  (`viewer-{color,recents}-{light,dark,glass}.png`, 1675 to
  1681). Limits: no AVIF/HEIC decode, no LUT ICC conversion,
  no real-Windows/Mac colour proof.

### Integrated (chief batch A + round 16 landing, 2026-12-17)
- **Chief integration**: worker PRs #106 (Calculator
  percentiles/trimmed mean/MAD/SEM/Spearman) and #113
  (Paint zoomed-canvas/selection viewport clipping, plus
  the batch-A Clock/Paint merge fixes) cherry-picked from
  staging chief/integration-batch-a-oldest onto main
  3b4a9b48 (PRs #103/#105/#107/#108/#110 already merged
  upstream by other chiefs, not duplicated), plus round-16
  depth: Explorer FTP SIZE + REST resume, Browser
  hsl()/hwb() + modern rgb() space syntax, Mail sidebar
  badges from LIST-STATUS counts, Calendar RRULE
  BYHOUR/BYMINUTE/BYSECOND, Backup sparse zero-chunk
  storage/restore, Office Sheets XMATCH, Store signed
  manifest expiry. Gallery 1540 to 1555 PNGs
  (Calculator/Paint/Browser/Mail/Calendar trios +15), index
  recounted refs == disk, no missing/stale/duplicate refs,
  sha256 audit finds no new exact duplicates (pre-existing
  media-aac-huffman/synth trio remains byte-identical).
  Mock/synthetic fixtures only where the branches used
  them; no real-Windows/Mac/real-server proof.

### Integrated (chief round 14 landing, 2026-12-17)
- **Chief integration**: worker PR integration B
  (PRs #72-#84: Store a11y library-audit graft;
  Calendar VALARM REPEAT/RELATED=END; Image Viewer
  empty/error/slideshow render states; Calculator
  Alt+E/status a11y; Media HE-AAC SBR stage 2 band
  tables + envelope/noise Huffman decoding and
  MP4/M4A AAC-LC decoding; Backup
  restored/conflict/jobs-error shots; Search
  clipboard provider; Clock Egypt DST/Cairo edges;
  Editor restore find state; Terminal selection
  re-anchor on scrollback trim; Paint eight-handle
  selection drag scaling; Media H.264 P-slice CAVLC)
  and C (PRs #85, #88-#93: Archive
  queue-problems/empty/drag-over shots; Notes GUI
  restore rewrites inbound wiki links; Calculator
  standard/units/programmer, Widgets, Quick Settings
  and Notifications render states; Launcher binary
  .lnk shortcut target parsing), round-14 Backup
  path-aware exclude patterns with directory pruning
  and negation, Office Sheets
  COUNTIFS/SUMIFS/AVERAGEIFS/MAXIFS/MINIFS with
  wildcard criteria, Store signed security floor
  overriding update deferral, and worker PR #86
  (HE-AAC SBR stage 3: QMF analysis/synthesis
  filterbanks, patch map, limiter table,
  dequantization/unmapping, envelope gains;
  cherry-picked onto the merged stage-2 code, both
  SBR band-table APIs kept). Conflicts resolved
  preserving both sides (round-13/14 features plus
  worker features; e.g. Paint free-angle rotation
  and drag-handle scaling, Image Viewer TIFF paging
  and empty/error/slideshow states, Calculator
  tangent and standard/units/programmer states).
  Gallery 1399 to 1471 PNGs, index recounted
  refs == disk, no duplicate refs, sha256 audit
  finds no new exact duplicates. Synthetic/mock
  fixtures only where the branches used them; no
  real-Windows/Mac/real-server proof, no HE-AAC
  encoder fixture yet.

### Integrated (chief round 14 staging, 2026-12-17)
- **Chief integration**: round-13 staging
  (chief/integration-round13b: Calculator
  tangential-touch graphing intersections; Clipboard
  shared session loader + agent-host backup recovery;
  Clock last-good store backup/recovery; Media HE-AAC
  SBR master/high/low band-table derivation; Paint
  free-angle selection rotation; Task Manager macOS
  LaunchAgents Startup backend; Text Editor LSP rename
  with prepareRename + atomic workspace edits; Image
  Viewer multi-page TIFF paging + Deflate) plus Store
  signed staged-rollout wave with local device bucketing
  and Terminal XTWINOPS size/state/title reports +
  winsize pixels (round 13), and round-14 Explorer FTP
  EPSV (RFC 2428) with PASV fallback, Browser CSS
  custom properties + var() substitution, Mail
  SPECIAL-USE folder attributes (RFC 6154) in LIST,
  and Calendar RRULE WKST week-start anchoring, merged
  onto main 002ddacc. Gallery 1369 to 1399 PNGs (ten
  new Light/Dark/Glass trios), index recounted
  refs == disk, sha256 audit finds no new exact
  duplicates. No new dependencies claimed; no
  real-Windows/Mac/real-server proof (mock/synthetic
  fixtures only where the branches used them).

### Added / Fixed (Archive RAR split-volume compressed/encrypted, 2026-12-17)
- **Archive**: split-volume RAR compressed/encrypted depth,
  reconciled with main's RAR encryption. Compressed entries
  spanning volumes are proven at every packed-stream cut
  point in both generations (RAR5 and RAR4 version-29:
  fragments reassemble, then decode, including empty/1-byte
  outer fragments and three-volume extract). Decryptable
  encrypted entries (RAR5 AES-256 / RAR4 AES-128, stored or
  non-solid compressed, split or not) keep decrypting with a
  password and now ask for it by generation; entries a
  password cannot help with (solid, malformed/unknown-version
  encryption record, implausible KDF count, unknown unpacked
  size, pre-AES, saltless) refuse by exact combination —
  RAR5/RAR4, split/unsplit, stored/compressed — via
  `RarEntry::unsupported_reason`, so listing detail, read,
  integrity and extract agree, and a lone such fragment names
  the feature rather than a missing volume (a lone decryptable
  fragment names the split). Header-encrypted volumes without
  a password name their generation and, when a volume set was
  supplied or sequenced from disk, the split-volume set —
  still password-required, since with the password they
  decrypt. Fragment continuity also compares reserved
  compression flags and the unknown-size flag (encryption
  record/salt comparison already landed on main); mismatched
  continuations refuse to merge. A malformed RAR5 encryption
  record still lists as encrypted (main's listing resilience)
  and now refuses precisely on read. Fixtures are synthetic
  spec-shaped headers with placeholder ciphertext; no
  WinRAR-produced archive is claimed. Honest limits: solid,
  PPMd/VM-filter, pre-AES and RAR 7.0 entries remain
  list-only; no RAR writing. No UI layout/rendering change,
  no new dependencies.

### Integrated (chief round 12, 2026-12-17)
- **Chief integration**: round-11 staging (ten depth
  branches + worker PRs #64/#66 union-merged, #65
  superseded, #67 RAR refusals) plus eight finished
  round-12 depth branches merged onto main fe20fa1
  (Archive round 12 still running, excluded/pending).
  Explorer FTP FEAT + MLSD machine-readable listings
  (RFC 2389/3659, OPTS MLST, LIST fallback, real dates
  in the network listing); Browser Media Queries 4
  conditions (viewport/absolute units, calc, exact
  ranges, or/not, resolution); Mail pushes pending
  local flag edits and permanent deletions on sync
  (coalesced UID STORE deltas, UID EXPUNGE only with
  UIDPLUS, UIDVALIDITY guard); Calendar RRULE
  BYYEARDAY yearly recurrence (RFC 5545 intersection
  with BYMONTH/BYMONTHDAY/BYDAY/BYSETPOS, ICS +
  persist round-trip); Notes phrase and exclusion
  search (quoted phrases, -term/-phrase/-#tag, agent
  metadata search same language without body access);
  PDF layout extraction enters Form XObjects at page
  position (CTM tracking, form /Matrix, reading-order
  text export); Backup records and restores directory
  mode + mtime (plan-first dir-meta actions, legacy
  manifests byte-identical, main's flaky-Windows-test
  fix preserved in the merge); Office Sheets
  copy/paste and fill down/right with reference
  translation. Gallery 1354 to 1366 PNGs (Explorer
  FTP-MLSD, Browser media-queries, Notes phrase-search
  and Office copy/fill trios; Backup trios recaptured
  in place), index recounted refs == disk. No new
  dependencies, no telemetry, no real-Windows/Mac/
  real-server claim (mock FTP/IMAP only).

### Integrated (chief round 11 + worker PRs #64-#67, 2026-12-17)
- **Chief integration**: ten round-11 depth branches plus
  worker PRs #64 Store a11y, #66 Media SILK LSF
  interpolation and #67 Archive RAR refusals union-merged;
  #65 Calculator a11y superseded by the landed chief-side
  Calculator a11y (same adoption, plus round-11 strip).
  Calculator multi-argument keypad strip with gated comma
  key; Clipboard last-good backup store with automatic
  recovery; Clock focus phase survives restart (store
  v4); Text Editor LSP find-all-references (Shift+F12)
  panel; Media SILK LSF interpolation state (RFC 6716
  4.2.7.5.5, stateless `silk_lsf_halves` from PR #66 on
  top); Paint non-destructive adjustment layers (project
  v3); Store persisted pin/skip/hold update policy wired
  end to end, registered in the PR #64 a11y registry
  with Library verify/reclaim; Task Manager Startup tab
  (XDG autostart scan + enable/disable overrides);
  Terminal Alt+drag block selection; Image Viewer
  baseline TIFF decoding (LZW/PackBits, strips/tiles,
  palette/CMYK). Archive: `RarEntry::unsupported_reason`
  names header-detectable refusals up front (solid,
  unknown/reserved method/version/flags, archive-level
  solid marking) consistently across list/read/integrity/
  extract with no partial output; PPMd/VM refuse by name
  in-stream. Gallery 1324 to 1354 PNGs (round-11 trios,
  Store a11y-focus trio, Paint adjustment trio rendered
  chief-side), index recounted refs == disk. No new
  dependencies, no telemetry, no real-Windows/Mac/
  screen-reader claim.

### Fixed (PDF hybrid corrupt-pointer honesty, worker)
- **PDF**: corrupt hybrid `/XRefStm` pointers (negative,
  non-integer, name, indirect reference, fractional,
  self-pointer/cycle, pointer at a classic table or plain
  object, past EOF, corrupt companion stream) are now
  reported by name in the scan/decrypt xref parsers and
  ignored safely in render, instead of being silently
  treated as absent or merged with stream-wins precedence
  over the current revision. Render open also recovers a
  partial xref that cannot reach the catalog (corrupt
  hybrid companion) via plain-object scan + object-stream
  expansion filling only unclaimed numbers, matching the
  scan layer; the document opens recovered-but-defective
  with the scan error naming `/XRefStm`. Synthetic-fixture
  tested (`hybrid_corrupt_*`); an Acrobat-produced corpus
  and a true hybrid producer file remain owed (no such
  producer on the VM, provenance not faked). No UI change.

### Integrated (chief round 10 + worker PR #63, 2026-12-17)
- **Chief integration**: ten round-10 depth branches plus
  worker PR #63 Terminal find-no-matches/shell-exited/
  truecolor screenshot states (issue #11, Light/Dark/
  Glass, +9 PNGs, Terminal 42 to 51; head CI green).
  Explorer archive-browsing password prompt end to end
  (+6 archive-password[-error] shots, file-explorer/
  archive 4 to 10; ZipCrypto/password_prompt moved to
  core, password scrubbed after one operation); Archive
  encrypted compressed RAR decrypt-then-unpack (RAR5
  AES-256/RAR4 AES-128 non-solid), composed chief-side
  so Explorer prompts for compressed encrypted RAR too;
  Browser multi-member gzip + FHCRC; Mail IMAP
  LITERAL+/LITERAL- APPEND; Calendar RRULE BYSETPOS;
  Notes agent revision-history verbs, wired into the
  crabby-agent bus; Media SILK normalized-LSF
  reconstruction + stabilization (interpolation/LPC
  next); PDF Form XObject text extraction; Backup
  staged hash-verified atomic restore; Office Sheets
  XLOOKUP/HLOOKUP with xlsx `_xlfn` round-trip.
  Gallery 1309 to 1324 PNGs, index recounted refs ==
  disk. No new dependencies, no telemetry, no
  real-Windows/Mac/server claim.

### Integrated (worker PRs #61/#62, 2026-12-17)
- **Chief integration**: worker PR #61 Clock
  city-no-matches/alarm-snoozed/focus-break and #62 Notes
  archived/notebook/no-matches screenshot states (issue
  #11, Light/Dark/Glass, +9 PNGs each; no CI failures at
  merge check, a few checks still running). Render-state
  selection in both apps is now a tested
  `apply_render_state` union with the newer main states
  (Clock world-sorted/world-pinned/timer-finished/
  focus-finished; Notes rename/pinned/trash). Gallery 1291
  to 1309 PNGs, index recounted refs == disk, no
  missing/stale/duplicate refs. No new dependencies, no
  telemetry, no real-Windows/Mac claim.

### Added (Notes screenshot states, issue #11)
- **Notes**: archived / Work-notebook / no-matches-search
  screenshot states in Light/Dark/Glass
  (`screenshots/apps/notes/notes-{archived,notebook,no-matches}-*.png`,
  Notes 48 to 57 shots), distinct from
  the tag/pinned/trash set. Render-state selection refactored
  into a tested `apply_render_state` driving the same
  view/query/selection fields as the window; unknown names
  inert. Demo data only, labelled in-shot.

### Added (Clock screenshot states, issue #11)
- **Clock**: `CRABBY_CLOCK_RENDER_STATE` gains
  `city-no-matches` (honest empty world-clock search),
  `alarm-snoozed` (ringing medication alarm snoozed 10 min
  through the real snooze action) and `focus-break` (short
  break running at 02:57), rendered Light/Dark/Glass
  (Clock 39 to 48 shots) and visually
  inspected. Render-state selection is now a tested
  `apply_render_state` helper; unknown names stay inert.
  Demo data only; no behaviour change outside headless
  rendering, no new dependencies.

### Integrated (chief round 9 + worker PRs #59/#60, 2026-12-17)
- **Chief integration**: worker PR #59 Text Editor
  replace/markdown/close-confirm and #60 Task Manager
  sort-memory/force-kill-confirm/no-selection screenshot
  states (issue #11; head CI green), plus round-9 depth
  branches: Terminal iTerm2 OSC 1337 inline images
  (File + multipart, downloads never written to disk),
  Image Viewer APNG playback (dispose/blend compositing),
  Calculator multi-argument functions
  (min/max/gcd/lcm/hypot/ncr/npr/atan2/logb/nthroot/pow),
  Clipboard store v2 with per-line corruption recovery
  and durable save, Paint selection transforms carrying
  layer mask + enclosed text, Task Manager macOS libproc
  process sampler (compile-checked for apple targets,
  never run on a Mac), Text Editor LSP document/range
  formatting (Shift+Alt+F). Agent host clipboard load now
  mirrors the GUI on a fatal-header store: empty session
  history, saving off, file left untouched. Gallery 1264
  to 1291 PNGs, index verified refs == disk. No new
  dependencies, no telemetry, no real-Windows/Mac claim.

### Added (Task Manager screenshot states, issue #11, PR #60)
- **Task Manager**: sort-memory, force-kill-confirm (armed
  only, never signals) and no-selection guard states added
  in Light/Dark/Glass via `CRABBY_TM_RENDER_STATE`
  (`task-manager-{sort-memory,force-kill-confirm,no-selection}-*`);
  render-state selection refactored into tested
  `apply_render_state`. Live VM process data, so
  re-renders differ.

### Added (Text Editor screenshot states, issue #11, PR #59)
- **Text Editor**: `editor-{replace,markdown,close-confirm}-
  {light,dark,glass}.png` (case/whole-word replace ready with
  first match selected, Markdown README tab with heading
  outline, dirty-tab close-confirmation armed), deliberately
  distinct from the find/snippet/open set. New tested
  `CRABBY_EDIT_RENDER_STATE` hook drives the same fields/
  actions as the window; unknown names inert.

### Integrated (worker PRs #49-58, chief integration, 2026-12-17)
- **Chief integration**: PR #49 Calendar a11y, #50 Archive
  a11y, #51 Backup a11y (issue #9), #52 H.264 stage-1+2
  structure + CAVLC I-slice parsing, #53 Backup
  screenshot states, #54 ADTS CRC-16 + AAC hardening,
  #55 Calendar, #56 Archive, #57 Clipboard and #58 Paint
  screenshot states (issue #11). Gallery 1195 to 1264
  PNGs, index recounted against disk (21 previously
  unindexed round-8 shots added). Integration fixes:
  AAC element-span recording ported onto the newer
  spectral decoder, duplicate media re-exports removed,
  Backup render-state dispatch merged with the
  links/health render paths.

### Integrated (worker PRs #41-48, round8-prep, 2026-12-17)
- **Chief integration**: PR #41 qpdf corpus, #42 Terminal
  a11y, #43 Paint a11y, #44 Text Editor a11y, #45 Task
  Manager a11y (macOS CI test bug fixed chief-side:
  synthetic row seeded where no process sampler exists),
  #46 SILK stages 1-2 (supersedes PR #30 stage 1), #48
  HE-AAC SBR stage-1 parsing. PR #47 RAR4 v29 compressed
  skipped as fully duplicated by round-6 404b2cf (more
  complete local implementation). Gallery 1183 to 1195
  PNGs (+12 a11y-focus Light/Dark/Glass); sha256 audit
  finds no new exact duplicates.

### Added (HE-AAC SBR stage-1 parsing, 2026-12-17)
- **Media**: SBR extension payloads in AAC fill elements
  are now stage-1 parsed (`aac_sbr`): CRC form located
  (not verified), header fields with extra-group spec
  defaults, single/channel-pair coupling, the full
  time/frequency grid for all four frame classes and
  envelope/noise delta-coding flags, attached to the
  decoded raw data block and flagged as unapplied.
  Synthetic spec-syntax tests only — no HE-AAC encoder is
  available on the VM (ffmpeg's native AAC encoder is
  LC-only), so an encoder-produced fixture is still owed.
  Envelope/noise Huffman decoding, master band tables,
  QMF high-band reconstruction and Parametric Stereo are
  not implemented; no HE-AAC PCM is claimed and AAC stays
  indexed-only. No UI change, no new dependencies.

### Added (Task Manager keyboard + AT-SPI accessibility, issue #9)
- **Task Manager**: adopted `SuiteA11y` — theme radios,
  Refresh, tabs, summary cards, search, sort headers, visible
  process rows and Suspend/Priority/End/Force actions register
  names/roles/states (armed/disabled included); Tab/Shift+Tab
  traversal with visible ring, roving arrows with selection
  following focus, Alt+R/Alt+S, Enter/Space activation, AT
  Action/EditableText/Selection routing, AT-SPI publishing on
  Unix, high-contrast/reduced-transparency palette. Typing
  searches only while search is focused; process actions are
  disabled off the Processes tab. New
  `CRABBY_TM_RENDER_STATE=a11y-focus` Light/Dark/Glass shots
  (gallery 1090 to 1093). Honest limit: no real Orca/AT-SPI
  desktop verification; only visible rows are in the tree.

### Added (Text Editor keyboard + AT-SPI accessibility, issue #9)
- **Text Editor**: adopts `SuiteA11y` — tabs, toolbar,
  find/replace, path/go-to fields (modal-contained), outline
  symbols, minimap and status bar register name/role/state;
  F6 chrome-focus mode (plain Tab still indents/expands
  snippets), Tab/arrows traverse, Enter/Space activates,
  AT-SPI tree published on Unix with Action/Focus/
  EditableText/Selection routing. Light/Dark/Glass
  a11y-focus screenshots added (gallery 1090 to 1093).
  Honest limits: no real Orca verification; document text
  is not yet a screen-reader text object (editor surface
  named with file + caret only).

### Accessibility (Paint keyboard + AT-SPI, issue #9)
- **Paint**: adopted `SuiteA11y` — every control registers
  semantically (tools/palette/brush size as radio groups,
  layers/font families as list items, toggles with checked
  state, path/hex/font-search as text fields, sliders named
  with values, canvas as a named image), Tab/Shift+Tab +
  roving arrows + Alt access keys + Enter/Space work, arrows
  move a canvas cursor and Enter applies the current tool,
  the font picker is modal for keyboard/AT, and the audited
  tree is published to the Unix AT-SPI bridge with
  Action/Focus/EditableText/Selection/Value commands routed
  through the same activation paths. Layer eye toggles are
  now actually hit-testable (row/eye push order fixed).
  Light/Dark/Glass focus shots added (gallery 1093). Honest
  limit: no real Orca/AT-SPI desktop verification; canvas
  pixels and text-object contents are not exposed beyond the
  named canvas.

### Added / Fixed (Terminal keyboard + AT-SPI accessibility, issue #9)
- **Terminal**: adopts `SuiteA11y` (Clock/Notes pattern).
  Tabs/close/new-tab, split toggles, profile launchers, panes,
  pane-close, find field + prev/next/close and the status bar
  register names/roles/states via `push_semantic`. F6 enters
  chrome-focus mode (Tab/arrows traverse, Enter/Space
  activates, Esc returns) so plain Tab still reaches the
  shell; AT-SPI tree published per redraw with Action/Focus/
  EditableText/Selection commands routed through the same
  activation path. Light/Dark/Glass a11y-focus screenshots
  added (gallery 1090 to 1093). Honest limits: no real
  Orca/AT-SPI desktop verification on this VM; grid text is
  not yet a screen-reader text object; bridge AT-SPI-only.

### Added / Fixed (PDF qpdf producer corpus, 2026-12-17)
- **PDF**: qpdf 12.4.2 producer corpus pinned (pikepdf
  10.18.4 rewrites of the LibreOffice fixture, fixture tool
  only): linearized, AES-256 R6 (user/owner passwords),
  object-stream, and linearized+R6 shapes open, decrypt,
  extract text, and validate hint tables clean, cross-checked
  with poppler. The corpus exposed over-strict hint
  validation: `/Linearized 1` (integer form) is accepted,
  and Contents-length / shared-reference-id cross-checks
  were dropped because qpdf writes placeholder values there
  that would flag every qpdf-linearized file. Acrobat-produced
  and true hybrid /XRefStm producer files remain owed. No UI
  change, no new dependencies.

### Added (Text Editor LSP client, 2026-12-17)
- **Text Editor**: opt-in Language Server Protocol client (new
  `lsp` module, pure Rust, no new dependencies): own bounded
  JSON + `Content-Length` JSON-RPC framing, initialize handshake
  advertising only implemented capabilities (full sync, didSave,
  publish-diagnostics, hover, completion without snippets,
  definition with link support, UTF-16 positions),
  didOpen/didChange/didClose/didSave with version tracking,
  diagnostics squiggles + gutter dots + Problems panel,
  Ctrl+Space completion popup, Ctrl+K Ctrl+I hover card, F12
  go-to-definition. Server requests are answered honestly
  (`workspace/configuration` nulls, `workspace/applyEdit`
  refused, unknown methods MethodNotFound). Nothing spawns by
  default: set `CRABBY_EDIT_LSP_CMD="rust-analyzer"` (whitespace
  split, no shell quoting); no server is bundled. Verified by
  9 new unit tests (94 in the crate) with an in-memory fake
  server plus a real-process probe against an independent
  Python fake server (initialize/initialized/didOpen); no real
  language server was available on the VM, so rust-analyzer
  interop is still owed. Limits: no incremental sync, rename,
  references, formatting, code actions, semantic tokens or
  workspace edits; hover/completion/definition block the UI up
  to their 3 s timeout. Light/Dark/Glass
  `screenshots/apps/text-editor/editor-lsp-*.png` (labelled
  sample diagnostics, `CRABBY_EDIT_LSP=1` demo scene).

### Added (Store disk-space preflight, 2026-12-17)
- **Store**: verified installs now check disk space before
  downloading anything. New `preflight` module models peak
  need (staged + installed copies coexist, +1 MiB margin;
  a delta shrinks the transfer, not the peak) and probes real
  free space (`statvfs` f_bavail on Linux,
  `GetDiskFreeSpaceExW` on Windows; macOS honestly
  "unchecked", never "enough"). A known shortfall refuses
  pre-download, at staging, and at the install copy with
  exact needed/free/shortfall numbers
  (`RemoteError::InsufficientSpace`); the install plan gains
  a "Check disk space" step fed by the real stage-volume
  probe, and `--view plan` is a labeled test-signed demo of
  that panel (execution refused, nothing persists), with
  Light/Dark/Glass `apps/store/store-disk-preflight-*.png`.
  Plan panel rows compacted so a five-step update plan fits
  at 760px instead of silently vanishing; headline arrow
  glyph fixed. No new dependencies, no telemetry; no
  production store server/signing key exists yet, unchanged.

### Added (Paint selection transforms, 2026-12-17)
- **Paint**: the rectangular selection's contents can now be
  transformed on the active layer — flip horizontal/vertical,
  rotate 90° CW/CCW, scale 50%/200% about the selection
  centre (premultiplied-alpha bilinear resampling, so
  transparent pixels do not bleed colour), arrow-key nudge
  (1 px, Shift 10 px), and Ctrl+A select all. The Select
  tool swaps the brush-size block for a Transform panel.
  Flips/rotations/moves are pixel-exact (the transformed
  bounding box replaces what was under it); a transform
  whose result would leave the canvas is refused with no
  mutation and no undo step, never silently clipped. Text
  objects and layer masks are not transformed, and there
  is no free-angle rotate/skew or drag-handle scaling yet.
  Core `Canvas::transform_region` / `SelectionTransform` /
  `Canvas::scaled` / `rotate_90_ccw`, new `--view selection`
  QA state with Light/Dark/Glass screenshots (Paint 30 to
  33, visually inspected). No new dependencies.

### Added (Calculator keyboard/AT-SPI accessibility, 2026-12-17)
- **Calculator**: full `SuiteA11y` wiring on the Clock/Notes
  pattern, closing the last core-suite app with no
  accessibility support. Every control on all six tabs now
  registers a spoken name/role/state via `push_semantic`
  (keypad keys announce as words, radio groups for
  unit/base/word choices, toggle bits and graph visibility,
  disabled memory and out-of-base hex digits, history as a
  list); Tab/Shift+Tab traverse with a visible focus ring,
  arrows move within roving groups and select tabs, Alt+C
  jumps to Copy, and Enter/Space activate the
  keyboard-focused control while typing or clicking keeps
  Enter=evaluate. The semantics tree publishes to the
  AT-SPI bridge on Unix (`CRABBY_A11Y_DISABLE=1` opts out),
  with Action/Focus/Selection and EditableText for the
  expression, graph, unit-value and dataset fields routed
  through the same activation paths; high-contrast and
  reduced-transparency preferences come from the shared
  settings file. The audit caught a real bug: the hex digit
  C key was wired as Clear (duplicate `prog-clear` id) and
  now enters digit C. New `CRABBY_CALCULATOR_RENDER_STATE=
  a11y-focus` QA state with Light/Dark/Glass
  `calculator-a11y-focus-*.png` screenshots (Calculator 15
  to 18, visually inspected; gallery index untouched for
  the integrator). Limits: not verified with a real screen
  reader, result is part of the expression field name
  rather than a live region, no new dependencies.

### Added (Image Viewer animated WebP playback, 2026-12-17)
- **Image Viewer**: animated WebP files now play every
  composited frame instead of silently showing the first
  frame. New window-free `anim` module unifies GIF and WebP
  playback (format-neutral frames/delays/loop count over the
  render decoders) with a pure playback state machine:
  authored per-frame delays (20 ms floor), loop counts
  honoured for both formats (GIF NETSCAPE2.0 and WebP ANIM;
  a GIF with no looping extension now plays once per spec
  instead of looping forever), finite animations hold their
  last frame, and `P` pauses/resumes/replays. Canvas chip
  shows format, frame position and loop behaviour; Info
  panel gains Animation/Frame rows; `--info` prints the
  animation summary. Light/Dark/Glass
  `apps/image-viewer/viewer-anim-*.png` (demo view with
  labelled synthetic frames). Limits: frames are fully
  composited in memory (no streaming), APNG still shows its
  default image, no new dependencies.

### Fixed (PDF third-party-reader interop, 2026-12-17)
- **PDF**: Crabby-written incremental updates checked
  against poppler 24.02, Ghostscript 10.02.1 and
  LibreOffice 24.2 (bake over the sample, object-stream,
  hybrid, linearized and LibreOffice-producer documents;
  sign over sample and LibreOffice documents). Three real
  defects found and fixed: the bake trailer dropped
  `/Info`/`/ID`, so poppler showed no Title/Author for
  baked files (now carried forward, shared with signing);
  baked annotations had no `/AP` appearance streams, so
  rendering depended on each reader generating its own
  (highlight multiply-blend, underline/strikeout rules,
  free-text box + wrapped text, note icon now written);
  the signature `/M` date was malformed (`D:...Z00'00'`,
  now `D:...Z`). Committed fixtures with provenance in
  `crates/crabby-pdf/tests/fixtures/` (Crabby-baked,
  Crabby-signed, plus a LibreOffice encrypted R3 producer
  fixture with restricted permissions — the first
  encrypted fixture not from Ghostscript), in-repo
  reopen/decrypt/import/verify tests, and a repeatable
  external check script that skips absent tools honestly.
  Honest limit unchanged: poppler `pdfsig`/NSS and OpenSSL
  3.0 cannot validate Ed25519 CMS (RFC 8419) signatures —
  field, signer, ranges and coverage parse, and the CMS
  math verifies via `openssl pkeyutl`; an ECDSA/RSA path
  needs a new audited dependency. Acrobat/qpdf corpus
  (AES-256 R6, linearized, hybrid) still owed: no producer
  for those exists on the QA VM. No UI change, no
  screenshots, no new dependencies.

### Added / Fixed (core-suite round 6 + worker PRs #32-40, 2026-12-17)
- **Archive**: RAR4 unpack-version-29 compressed entry
  decoding (LZSS + Huffman; PPMd/VM-filter/solid and older
  unpack versions stay honest Unsupported), complementing
  worker PR #36 RAR4 AES-128 encrypted stored + header
  decryption below. Together with RAR5 compressed (round
  5) and RAR5 AES-256 (PR #25), RAR reading now covers
  stored/compressed/encrypted-stored for both generations;
  encrypted compressed (decrypt-then-unpack) and solid
  archives remain Unsupported. No WinRAR-produced archive
  was available; fixtures are spec-crafted / hashcat-
  cross-checked as noted per entry.
- **Backup**: file mode + mtime recorded and restored,
  metadata-only repair.
- **Browser**: Promise combinators (all/race/allSettled/
  any), adoption/thenables, finally, queueMicrotask, with
  Light/Dark/Glass screenshots (Browser 74 to 77).
- **Calendar**: RFC 6578 CalDAV sync-collection
  incremental sync, with screenshots (Calendar 36 to 39).
  Real-server proof still owed.
- **Explorer**: FTP recursive folder download and delete
  end to end, with network screenshots (network 3 to 6).
  Real-server proof still owed.
- **Mail**: DSN (RFC 3461) + SMTPUTF8 (RFC 6531) at the
  protocol layer.
- **Media**: AAC TNS filtering (profile-aware band/order
  limits) integrated as the TNS stage of worker PR #35
  (PNS/intensity + AAC-LC ADTS playback, below); H.264
  stage-1 structure parsing (PR #38, below).
- **Office**: Writer .odt export (ODF package, importer
  round-trip, LibreOffice-checked), with screenshots
  (Office 45 to 48).
- **Screenshots**: Notes 36 to 45 (PR #32), Clock 27 to 36
  (PR #33), Terminal 27 to 36 (PR #34), Clipboard 33 to 36
  a11y-focus (PR #40); with round-6 shots the gallery goes
  1126 to 1168 PNGs, index recounted against disk, sha256
  audit finds no new exact duplicates. (Per-PR gallery
  counts below were written against the parallel 1090
  base and reconcile here.) Duplicate PRs #31/#39 were
  verified already-in-main and skipped.
- No new dependencies, no telemetry, no spending.

### Added (Clipboard screenshot states, 2026-12-17)
- **Clipboard**: three new QA render states
  (`CRABBY_CLIPBOARD_RENDER_STATE=pinned|watch|revealed`)
  through the real filter/watch/reveal paths, with
  Light/Dark/Glass screenshots (Clipboard 24 to 33, gallery
  1117 to 1126, visually inspected; PNGs rendered by
  the integrator, the branch carried the render states
  only).
  No behaviour change beyond render-state plumbing.

### Added (SILK/Hybrid Opus stage-1 parsing, 2026-12-17)
- **Media**: new `silk` module parses the Opus LP layer
  (RFC 6716 §4.2) through the first frame's LSF stage-1
  index: config derivation (bandwidth, internal rate,
  frames/subframes, LPC order), VAD/LBRR header bits,
  per-frame LBRR flags, stereo prediction weights (Q13)
  and mid-only flag, frame type, subframe log/linear gains,
  and the normalized-LSF stage-1 index, reusing the CELT
  range decoder. Verified on new FFmpeg/libopus fixtures
  (SILK NB, NB 60 ms, WB stereo with FEC/LBRR, Hybrid SWB)
  plus the existing Hybrid/SILK fixture; header bits match
  the RFC's MSB-extraction property. This is not PCM
  synthesis: LSF stage-2/reconstruction, pitch/LTP,
  excitation, LPC synthesis, unmixing, resampling, and the
  Hybrid CELT band remain missing, and Opus stays
  indexed-only (`decodable()` false). Tables transcribed
  from RFC 6716 Tables 4, 6–14; provenance of the larger
  remaining SILK tables is a coordinator decision. No UI
  change, no screenshots, no new dependencies.

### Added (Task Manager screenshot states, 2026-12-16)
- **Task Manager**: new headless QA render states
  `CRABBY_TM_RENDER_STATE=end-confirm` (armed End-task
  confirmation, arming only — never signals) and `=search`
  (process table filtered through the real query path), plus
  Light/Dark/Glass screenshots for those and the existing
  `io-unreadable` Resource Monitor state (counters unreadable
  with reasons, no invented rates). Task Manager coverage
  21 to 30 shots, gallery 1108 to 1117 PNGs, index recounted
  against disk, sha256 audit finds no exact duplicates. No
  behaviour change, no new dependencies. Headless VM renders
  only; no real-hardware claim.

### Added (Paint screenshot coverage, 2026-12-16)
- **Paint**: screenshot QA states for the radial gradient
  (`--view gradient`, applied through the real
  `gradient_fill` drag-commit path), filled shapes
  (`--view shapes`: rounded rectangle, ellipse, triangle,
  star with Fill shapes on) and the existing selected
  editable-text state (`--view text-selected`, previously
  uncaptured), each in Light/Dark/Glass
  (`paint-{gradient,shapes,text-selected}-{light,dark,glass}.png`,
  Paint 21 to 30 shots, gallery 1099 to 1108). All nine
  visually inspected; no clipping or overlap. Screenshot
  states only — no Paint behaviour changed. Headless VM
  renders at fixed 1280x820; no real-hardware/high-DPI
  claim.

### Added (Text Editor screenshot coverage, 2026-12-17)

- Three new demo render states (`CRABBY_EDIT_FIND`,
  `CRABBY_EDIT_SNIPPET`, `CRABBY_EDIT_OPEN`) and 9
  Light/Dark/Glass screenshots: find/replace with
  case-sensitive + whole-word toggles and match count,
  Tab-expanded `fn` snippet with placeholder selected, and
  the open-file path card. Text Editor gallery 19 → 28,
  total gallery 1090 → 1099 PNGs, index updated, sha256
  audit finds no exact duplicates. No editor behavior
  changed; demo/QA hooks only.

### Added / Fixed (Archive RAR5 AES-256 decryption, 2026-12-16)
- **Archive**: RAR5 AES-256 decryption for stored entries and
  encrypted headers, including split-volume stored entries:
  PBKDF2-HMAC-SHA256 key/hash-key/password-check derivation
  (check value verified against the hashcat example), AES-256-CBC
  over the audited foundation cipher, tweaked-CRC verification,
  wrong-password refusal via the check value, and Archive app
  password prompting only for decryptable entries. Fixtures
  generated independently with Python hashlib + openssl and
  pinned in core; no WinRAR-produced archive was available on
  the VM. (Compressed RAR4 and RAR4 AES-128 landed round 6;
  encrypted compressed remains list-only Unsupported.) No UI surface changed, so no new
  screenshots; no new dependencies.

### Added (Task Manager macOS I/O counters)
- **Task Manager**: macOS network/disk I/O counter source
  (Remaining #5). Network via the `NET_RT_IFLIST2` sysctl
  (64-bit `if_data64` counters; down interfaces omitted,
  loopback flagged), disk via IOKit `IOBlockStorageDriver`
  `Statistics` dictionaries through CoreFoundation FFI
  (driver-level rows, whole-device BSD names, a driver with
  missing/malformed statistics fails the source rather than
  understating the total). Mapped in
  `resource::macos_resource_snapshot` with per-source
  unavailable reasons, mirroring the Windows source. No new
  dependencies; parsers unit-tested with synthetic buffers
  and the FFI compile-checked for apple-darwin, but never
  run on a real Mac. No UI change, no screenshots.

### Added (Media: H.264 stage-1 structure parsing)

### Added (Media: H.264 stage-1+2 structure + CAVLC macroblock parsing)
- **H.264**: new `h264` module — Annex B and AVCC
  length-prefixed NAL splitting, `avcC` parsing, RBSP
  unescaping, bounded Exp-Golomb reader, SPS (profile/level,
  chroma/bit depth, POC/frame-number config, cropped display
  size, VUI timing/SAR/signal), PPS (CAVLC/CABAC, slice
  groups, weighted prediction, QP, transform-8x8 extension)
  and slice headers through QP/deblocking controls
  (reference-list modification, prediction weights, MMCO),
  plus Annex B access-unit grouping. Verified against
  FFmpeg/libx264 High (CABAC, B-frames) and Constrained
  Baseline (CAVLC) fixtures cross-checked with ffprobe;
  truncation/mutation sweeps never panic. Honest limit: no
  macroblock decoding — H.264 remains indexed-only, frames
  still report `Unsupported`. No UI change, no screenshots,
  no new dependencies.

### Accessibility (Clipboard keyboard + AT-SPI wiring, issue #9)
- **Clipboard** adopts `SuiteA11y` on the Clock/Notes
  pattern: every control registers accessible
  name/role/selected/checked/disabled state (theme radios,
  Capture, Watch toggle, filter/entry roving lists with
  pin/copy buttons, search/manual text fields, detail
  actions, transform row, insights overlay; sensitive
  entries named by masked preview only), Tab/Shift+Tab
  traversal with visible focus ring, roving arrows with
  selection following focus, Alt+C/W/F/I mnemonics,
  Enter/Space activation, AT-SPI tree publishing on Unix
  with Action/Focus/EditableText/Selection commands routed
  through the same activate path, high-contrast palette
  honoured. Legacy Ctrl+F/T/U/P, Up/Down and Enter-copy
  preserved. Tests: `cargo test -p crabby-clipboard` 19 lib
  + 8 bin passed (5 new a11y tests). Screenshots:
  `clipboard-a11y-focus-{light,dark,glass}.png` (gallery
  1090 to 1093, Clipboard 24 to 27; counts reconcile if
  parallel screenshot PRs merge first). Honest limit: no
  real Orca/screen-reader verification; AT-SPI only.

### Added (Archive RAR4 AES-128 decryption, 2026-12-17)
- **Archive**: AES-128-encrypted RAR4 stored entries and
  header-encrypted RAR4 archives (unpack version 29+) now
  decrypt with a password through core's `*_with_password`
  RAR APIs and the Archive app's existing password prompt
  (read/preview/test/extract, incl. split-volume stored
  entries and volume-set loading). RAR 3.x SHA-1 key
  derivation (262144 rounds, UTF-16LE password, per-file /
  per-header 8-byte salts, IV bytes snapshotted from
  intermediate digests) over the audited pure-Rust
  `sha1`/`aes` crates; no new dependencies. There is no
  password-check value, so a wrong password reports
  wrong-password-or-corrupt via header/data CRC and extract
  preflight writes nothing. Fixtures are spec-crafted with
  Python hashlib + OpenSSL (non-ASCII password) and the KDF
  is cross-checked against the published hashcat
  mode-12500 example; no WinRAR-produced archive was
  available to test. Compressed/solid encrypted RAR4 and
  pre-AES cipher generations remain honest Unsupported
  (RAR5 AES-256 landed separately as PR #25). No UI surface changed, so no new
  screenshots.

### Added / Fixed (Media AAC tools + playback)
- **Media**: AAC TNS/PNS/intensity-stereo tools are now
  applied (PNS noise at coded energy with cross-frame
  generator state, intensity reconstruction, TNS AR
  filtering from formula-dequantized reflection
  coefficients) and AAC-LC mono/stereo ADTS streams play:
  `AacDecoder` streams interleaved PCM and seeks with
  overlap priming. Against ffmpeg's decode of the pinned
  fixtures, stereo RMS error is 3.8e-4 (58 dB SNR; 43 dB
  before tools), mono 3.3e-4 (59 dB). Honest limits:
  HE-AAC SBR/PS not applied (LC core plays), multichannel
  and Main/SSR/LTP AAC and MP4/M4A AAC remain
  indexed-only with named reasons. No UI change, no new
  dependencies.

### Added / Fixed (Calendar keyboard + AT-SPI accessibility, issue #9, 2026-12-17)
- **Calendar**: adopted `SuiteA11y` over a semantic hit
  registry rebuilt each draw in Tab order (theme/view
  radios, search, toolbar, mini-calendar days, calendar
  visibility checkboxes, upcoming reminders, sync/week-start,
  visible month/week/day/agenda days and events, search
  results, reminder banner), replacing manual click
  geometry: pointer, Tab/Shift+Tab traversal with visible
  ring, roving-group arrows (spatial day grids; selection
  follows focus for theme/view/days only), Alt mnemonics,
  Enter/Space and AT Action/EditableText/Selection commands
  all route through one `activate` path, and the audited
  tree is published to the AT-SPI bridge on Unix
  (`CRABBY_A11Y_DISABLE=1` opts out). Dialogs (event form
  with steppers/unit cyclers, event detail, CalDAV with
  conflict resolution) are modal in the registry with
  focus-on-open and return-focus-on-close; the CalDAV
  password name carries only its character count. Legacy
  arrows/PageUp/PageDown/Home/type-to-search/Ctrl+N are
  preserved outside roving groups. High-contrast palette
  honoured. Light/Dark/Glass
  `apps/calendar/calendar-a11y-focus-*.png` (gallery
  1090 to 1093, Calendar 36 to 39). Honest limit: no real
  Orca/AT-SPI desktop verification; issue #9 stays open.

### Added (Archive keyboard + AT-SPI accessibility, issue #9, 2026-12-17)
- **Archive**: adopted `SuiteA11y` over a semantic hit
  registry rebuilt each frame in Tab order — command bar,
  create-queue remove controls, filter entry,
  Sort/Preview/overwrite, visible entry rows as a roving
  list with selected state, status bar, honest disabled
  states. Tab/Shift+Tab traversal with visible focus ring,
  arrows/Home/End/PageUp/PageDown with selection following
  focus (paging/edge arrows scroll so every entry is
  reachable), Alt+E/T/I/P/F mnemonics, Enter/Space and AT
  Action/EditableText/Selection commands through the same
  activate path as pointer clicks, semantics tree published
  to the AT-SPI bridge on Unix, high-contrast palette
  honoured; legacy E/T/I/P, Ctrl+F and Ctrl+click
  multi-select preserved. Inspect/preview/password dialogs
  are modal in the registry (focus lands inside, returns on
  close; inspect/preview gained visible Close buttons); the
  password field's accessible name carries only a character
  count — the password never reaches the tree, status, or
  logs (test-asserted), and AT SetText lands in the masked
  prompt buffer only. Honest limits: no real Orca/AT-SPI
  desktop verification (issue #9 stays open for that), only
  visible rows in the tree, no caret/selection interface,
  multi-select pointer-only. Light/Dark/Glass
  `apps/archive/archive-a11y-focus-*.png` (gallery 1090 to
  1093). No new dependencies.

### Added (Backup keyboard + AT-SPI accessibility, issue #9, 2026-12-17)
- **Backup**: adopts `SuiteA11y` on the Clock/Notes pattern —
  every control registers name/role/selected/checked/disabled
  via `push_semantic` in Tab order (theme radios, header
  Back up / Run demo backup, visible job rows with status,
  schedule, last run, snapshot, files and size, Previous/Next
  paging, selected-job detail, Back up/Verify/Restore/Health,
  status bar). Tab/Shift+Tab traverse with a visible focus
  ring, arrows move within theme/job/conflict-policy roving
  groups with selection following focus (job arrows step past
  the visible rows), Alt+B/V/R/H/P/N mnemonics, Enter/Space
  activates, and AT-SPI Action/Focus/Selection commands route
  through the same activation path as pointer clicks; the
  audited tree is published to the AT-SPI bridge on Unix
  (`CRABBY_A11Y_DISABLE=1` opts out). Restore-plan and Health
  dialogs are modal in the registry with focus-on-open and
  return-on-close; palette honours high contrast / reduced
  transparency. Disabled Previous/Next clicks are now refused
  instead of drifting the selection. New render state
  `CRABBY_BACKUP_RENDER_STATE=a11y-focus`; Light/Dark/Glass
  `screenshots/apps/backup/backup-a11y-focus-*.png`. Honest
  limits: no real Orca/AT-SPI desktop verification, only
  visible job rows in the tree, detail/history/health as
  summary labels, no EditableText (Backup has no text fields).
  plus Annex B access-unit grouping. Stage 2 adds the CAVLC
  macroblock layer for I slices (`parse_cavlc_i_slice`):
  mb_type (I_NxN / I_16x16 / I_PCM), resolved Intra_4x4
  modes, intra chroma mode, coded block pattern,
  mb_qp_delta tracking and CAVLC residual coefficient levels
  in scan order (luma, Intra16x16 DC/AC, chroma DC/AC),
  consuming slice data exactly to the RBSP trailing stop
  bit. CABAC and P/B/SP/SI macroblock layers, field/MBAFF,
  slice groups, non-4:2:0 chroma and Intra_8x8 report
  `Unsupported` naming the feature. Verified against
  FFmpeg/libx264 High (CABAC, B-frames) and Constrained
  Baseline (CAVLC) fixtures cross-checked with ffprobe and
  FFmpeg `-debug mb_type`/`-debug qp` (exact macroblock
  type/QP sequences and coefficient counts pinned), plus an
  all-intra two-slices-per-picture Baseline fixture;
  truncation/mutation sweeps never panic. Honest limit: no
  picture reconstruction (prediction, inverse
  transform/quantisation, motion compensation, loop filter
  all missing) — H.264 remains indexed-only, frames still
  report `Unsupported`. No UI change, no screenshots, no
  new dependencies.

### Added / Fixed (Backup screenshot states, issue #11, 2026-12-17)
- **Backup**: `CRABBY_BACKUP_RENDER_STATE=health|restore-plan|
  restore-empty|verified` selects the headless-render state
  (unset keeps the legacy health-dialog demo render), and the
  gallery gains the three missing Backup states in
  Light/Dark/Glass: restore-plan dialog over a real demo
  snapshot, the honest no-snapshot restore dialog, and the
  post-Verify status (Backup 18 to 27 shots, gallery 1090 to
  1099). Visual inspection caught the restore-plan summary's
  third line running under the dialog buttons; the summary
  block moved up clear of both the policy rows and buttons.
  Demo states write only to the temp demo folder, as before.

### Added / Fixed (AAC hardening: ADTS CRC verification, 2026-12-17)
- **Media**: ADTS CRC-16 is now verified
  (`verify_adts_frame_crc`) over the spec's protected bits
  (header, first 192 bits of each SCE/CPE/LFE, first 128
  bits of a CPE's second ICS, all of any DSE; multi-block
  frames: header CRC over the position table plus per-block
  CRCs), with element spans recorded by the spectral parser
  to locate those regions. `AdtsHeader::header_length` now
  accounts for the multi-block position table instead of
  assuming 9 bytes for every protected frame, the index
  counts CRC-protected frames, and `cues_every` no longer
  steps arithmetically by tiny intervals. Derived CRC
  fixtures (mono/stereo/multi-block, CRCs from an
  independent Python implementation; no VM encoder writes
  ADTS CRCs) and truncation/mutation no-panic sweeps over
  the ADTS index, CRC verifier, spectral decoder and
  AudioSpecificConfig. Honest limits: coupling/program-
  config blocks report Unsupported (no verdict), syntax-
  breaking corruption reports Malformed rather than
  Mismatch, AAC playback remains indexed-only. No UI
  change, no new dependencies.

### Added (Calendar screenshot states, issue #11, 2026-12-17)
- **Calendar**: day-view, agenda-view and search-results
  screenshot states in Light/Dark/Glass
  (`apps/calendar/calendar-{day,agenda,search}-*.png`, demo
  data via the existing `--view`/`--search` render helpers,
  palette-quantized, visually inspected; Calendar 36 to 45
  shots, gallery 1090 to 1099). No code or UI change.

### Added (Archive screenshot states, issue #11)
- **Archive**: `CRABBY_ARCHIVE_RENDER_STATE=filtered|multi-select|no-matches`
  drives the sample archive into the missing listing states
  (Documents filter sorted largest-first, three selected
  entries with Replace-existing overwrite, honest
  no-entries-match filter) for headless screenshot QA;
  Light/Dark/Glass shots in `screenshots/apps/archive/`
  (Archive 28 to 37, gallery 1090 to 1099), visually
  inspected. No new dependencies.

### Added (Clipboard screenshot states, issue #11)
- **Clipboard**: `clipboard-{no-matches,manual-entry,
  color-detail}-{light,dark,glass}.png` (honest empty search,
  typed manual entry ready to add, colour swatch + RGB detail),
  deliberately distinct from the pinned/watch/revealed set.
  Render-state selection refactored into tested
  `apply_render_state`; the empty list now says "No entries
  match the current search or filter" instead of the
  empty-history copy when a search/filter is active.
  Clipboard 24 to 33 shots, gallery 1090 to 1099.

### Added (Paint screenshot states, issue #11, 2026-12-17)
- **Paint**: layers/selection/picker headless views
  (`--view layers|selection|picker`) with Light/Dark/Glass
  shots (Paint 21 to 30, gallery 1090 to 1099 on this
  branch): hidden Background + 60% Multiply Sketch layer,
  copied 217x139 selection, picker-sampled star colour in
  Recent. Distinct from PR #28 gradient/shapes/text-selected.

### Packaging (AUR static audit, issue #7, PR #22)
- **AUR**: PKGBUILD/.SRCINFO audited against the tree; `!lto`
  added; `packaging/aur/check-aur.py` static drift guard wired
  into packaging tests + Packaging workflow. Honest limit: no
  makepkg/namcap on VM/CI; clean-chroot run on real Arch owed.

### Added (SILK excitation decoding stage, 2026-12-17)
- **Media**: `silk` now decodes the first SILK frame's
  excitation (RFC 6716 §4.2.7.8) after the LCG seed:
  rate level (Table 45), per-shell-block pulse counts
  with the value-17 extra-LSB escape through special
  rate levels 9/10 (Table 46), recursive shell pulse-
  location splits for 16/8/4/2-sample partitions
  (Tables 47-50), excitation LSBs (Table 51), sign
  decoding by signal/offset type and pre-LSB pulse
  count (Table 52), and the §4.2.7.8.6 reconstruction
  (Table 53 quantization offset + LCG dither) yielding
  `SilkExcitation` with raw and Q23 excitation vectors.
  10 ms MB frames parse and discard the final 8 coded
  samples of the last shell block as the RFC specifies.
  Tables 44-53 transcribed from the RFC text, the same
  normative-spec provenance as the earlier SILK/CELT
  tables; no reference-implementation tables copied.
  Verified on the libopus fixtures: for mono packets
  with no LBRR frame the range decoder ends within
  finalization remainder of the frame end, blocks
  without LSBs sum to exactly their coded pulse count,
  and voiced frames carry real pulse energy. That
  end-of-frame sync check also exposed and fixed
  pre-existing transcription errors in the LSF
  stage-2 codebook-selection tables (15 NB/MB and
  7 WB rows, RFC Tables 17-18) and prediction-weight
  selection tables (12 NB/MB and 6 WB rows, Tables
  21-22), rechecked against the RFC text. Honest
  limits: first frame only (later regular/side frames
  use state-dependent delta coding not yet tracked),
  excitation only — LSF reconstruction/stabilization
  (Tables 23-25) landed separately on main and is
  unioned with this stage, but LPC/LTP synthesis,
  stereo unmixing, and resampling are still missing,
  so no PCM claim and Opus stays indexed-only. No UI change, no screenshots, no
  new dependencies.

### Added (SILK LSF interpolation stage, 2026-12-17)
- **Media**: `silk::interpolate_lsf_q15` /
  `silk::silk_lsf_halves` implement normalized-LSF
  interpolation (RFC 6716 §4.2.7.5.5) on top of the
  stage-1+2 LP-layer parsing: exact Q15 integer blending
  `n1 = n0 + ((w_Q2 * (n2 - n0)) >> 2)` for the first half
  of a 20 ms frame, current-frame LSFs for the second
  half, factor ignored after reset / with no previous
  frame, and no interpolation for 10 ms frames. Inputs
  are validated (order 10/16, strictly increasing Q15 in
  (0, 1), matching orders, factor 0..=4); the blend stays
  componentwise between its inputs and preserves strict
  ordering and minimum gap spacing. Honest limit:
  interpolation needs the previous frame's LSFs, so
  cross-frame state stays with the caller; it is proven
  on synthetic decoded-shape vectors and, unioned with
  main's LSF reconstruction/stabilization (Tables
  23-25), on reconstructed fixture LSFs. No LPC
  conversion or PCM claim, and Opus stays indexed-only.
  No UI change, no screenshots, no new dependencies.

### Added (SILK/Hybrid Opus stage-1+2 parsing, 2026-12-17)
- **Media**: new `silk` module parses the Opus LP layer
  (RFC 6716 §4.2) through the first frame's LCG seed:
  config derivation (bandwidth, internal rate,
  frames/subframes, LPC order), VAD/LBRR header bits,
  per-frame LBRR flags, stereo prediction weights (Q13)
  and mid-only flag, frame type, subframe log/linear gains,
  normalized-LSF stage-1 index, stage-2 residuals with
  backwards-prediction dequantization, LSF interpolation
  factor, pitch lag/contour, LTP periodicity/filter taps/
  scaling, and LCG seed, reusing the CELT range decoder.
  Verified on new FFmpeg/libopus fixtures (SILK NB, NB
  60 ms, NB/WB 10 ms, MB, WB stereo with FEC/LBRR, Hybrid
  SWB); voiced pitch lags land in range, interpolation
  factor and stage-2 residual distributions match their
  PDFs, which a desynced stream would not reproduce.
  plus the existing Hybrid/SILK fixture; header bits match
  the RFC's MSB-extraction property. This is not PCM
  synthesis: LSF reconstruction/stabilization, excitation,
  LPC/LTP synthesis, unmixing, resampling, and the Hybrid
  CELT band remain missing, and Opus stays indexed-only
  (`decodable()` false). Tables transcribed from RFC 6716
  Tables 4, 6–22, 26, 29–43; provenance of the remaining
  SILK tables (stage-1 codebooks, excitation) is a
  coordinator decision. No UI
  change, no screenshots, no new dependencies.

### Added (Notes screenshot states, 2026-12-17)
- **Notes**: `CRABBY_NOTES_RENDER_STATE=pinned|trash` QA states
  (Pinned view; Trash view with permanent-delete confirmation
  armed) and Light/Dark/Glass screenshots for those plus the
  existing tag-entry state — Notes 36 to 45 shots, gallery
  1090 to 1099. Screenshot states only; no behaviour change.

### Added (Clock screenshot states, 2026-12-17)
- **Clock**: three new QA render states
  (`CRABBY_CLOCK_RENDER_STATE=world-sorted|timer-finished|focus-finished`)
  driven through the real sort activation and tick/poll paths,
  with Light/Dark/Glass screenshots
  `screenshots/apps/clock/clock-{world-sorted,timer-finished,focus-finished}-*.png`
  (Clock 39 to 48 shots). Screenshot
  states only; no behaviour change, no new dependencies.

### Added (Terminal screenshot states, 2026-12-17)
- **Terminal**: three new QA render states with Light/Dark/
  Glass screenshots (27 to 36, gallery 1090 to 1099):
  `CRABBY_TERMINAL_SCROLLBACK=1` (numbered output scrolled
  24 lines back, badge + scrollbar), `CRABBY_TERMINAL_ZOOM=1`
  (20pt font zoom through the real clamp + status notice),
  and `CRABBY_TERMINAL_PROFILE_MISSING=1` (PowerShell tab
  through real profile resolution; explanatory where pwsh is
  not installed, never silently substituted). Screenshot
  states only; no behaviour change beyond render-state
  plumbing, no new dependencies.

### Added / Fixed (PDF linearized hint-stream decoding, 2026-12-16)
- **PDF**: Annex F hint-stream contents are now decoded and
  cross-validated, closing the linearized placeholder limit.
  The primary hint stream (plain or FlateDecode) plus any
  overflow hint stream named by `/H`'s second pair are
  combined; the page offset hint table and the shared object
  hint table at `/S` are bit-decoded (byte-aligned columns,
  signature groups skipped), stored logical offsets are
  adjusted for the hint stream object, and page/group
  offsets and lengths are checked against the actual xref
  entries, object headers, and section bounds. All-zero
  placeholder tables, truncated/corrupt tables, a zeroed
  overflow pair, and mismatches are named warnings that never
  block opening; counts/widths are capped before allocation.
  The linearized sample now carries real hint tables
  (poppler `pdfinfo`/`pdftotext` clean, Optimized: yes)
  instead of zero-filled placeholder bytes. Generic
  outline/thumbnail hint tables are bounds-checked by offset
  only; encrypted hint contents are skipped. No UI change, no
  new dependencies.

### Added / Fixed (Archive 7z third-party interop, 2026-12-16)
- **Archive**: third-party 7z interop verified in both
  directions. Pinned fixtures written by py7zr 1.1.4 — plain
  solid LZMA, solid LZMA2+AES-256 encrypted entries, and an
  AES-encrypted header ("encrypt file names") — list, read,
  and extract through core and the Archive app, with honest
  no-password and wrong-password-or-corrupt refusals. A
  wrong password on a digest-less encrypted header (the
  shape py7zr writes) now reports wrong-password-or-corrupt
  instead of a bare header parse error. Crabby-written 7z
  (Copy/Deflate/LZMA, via the new `sevenzip_write_sample`
  core example) was extracted with exact contents by
  libarchive 3.7.2 and integrity-tested by py7zr; py7zr
  1.1.4 `extractall` still fails on solid archives carrying
  a folder digest (its CRC check fires mid-folder), and no
  real 7-Zip-binary archive has been read yet. No UI change,
  no new product dependencies (py7zr/libarchive-c were
  fixture/verification tools only).

### Docs (Dependency & supply-chain audit, 2026-12-16)
- **Dependency audit (issue #11)**: full verified inventory of
  the shipped workspace in `docs/DEPENDENCY_AUDIT.md` — 62
  external crates in `Cargo.lock` (60 built on some target,
  `password-hash`/`phc` lockfile-only), 12 direct exact-pinned
  deps (11 in `foundation`, `argon2` in `crabby-security`), no
  duplicate versions, no `links`, no native sources, six
  cfg-probe build scripts, permissive licenses throughout
  (MIT/Apache-2.0, BSD-3-Clause, BSD-1-Clause option,
  Unicode-3.0), CI allowlist verified set-equal to the
  lockfile, no yanked pins. Honest gaps recorded: GitHub
  Actions pinned by major tag only, floating `@stable` Rust
  toolchain, unpinned cargo-audit install and dev-only Pillow;
  SHA-pinning actions is recommended follow-up. No dependency
  added, removed, or upgraded; no UI change, no screenshots.

### Added / Fixed (PDF LibreOffice producer corpus, 2026-12-16)
- **PDF**: pinned a real LibreOffice 24.2.7.2 Writer producer
  fixture (tagged PDF 1.7, subset fonts with ToUnicode,
  outline, link annotation, table, Unicode, 2 pages),
  cross-checked against poppler `pdfinfo`/`pdftotext`, with
  end-to-end tests for metadata, outline destinations,
  per-page text and rendering. It exposed and fixed two
  scan-layer bugs: indirect references with no whitespace
  after the `R` keyword (`61 0 R/Last`, `/Contents 2 0 R>>`)
  were read as no reference (empty outline, no searchable
  text on producer files), and an indirect `/Length 3 0 R`
  was treated as a 3-byte stream length. Acrobat/qpdf
  corpus, AES-256 R6 producer file and hint-stream decoding
  remain open. No UI change, so no screenshots; no new
  dependencies.

### Added / Fixed (parser truncation/mutation tests, 2026-12-16)
- **Archive/Calendar**: truncation/mutation no-panic tests
  (issue #10). Every truncation prefix and systematic
  single-byte mutations of valid 7z (Copy/Deflate/LZMA2/AES
  header-encrypted), RAR5 stored, TAR, TAR.GZ, and
  xz/bzip2/zstd-wrapped tar seeds now run through the
  format-neutral `list_archive`/`read_archive_entry` dispatch,
  and every truncation prefix plus systematic single-character
  mutations of a VTIMEZONE/RRULE/VALARM document run through
  the ICS parser. Fixed a panic the sweep found: `list_tar`
  sliced past the end of input when the final entry's data
  padding was truncated away. No UI change, no screenshots,
  no new dependencies.

### Added / Fixed (Clock keyboard + AT-SPI wiring, issue #9, 2026-12-16)
- **Clock**: first suite app to adopt the shared `SuiteA11y`
  wiring end to end. Every control on every tab now registers
  an accessible name/role/state (`push_semantic`); Tab/Shift+Tab
  traverse theme switcher, tab strip and the active tab's
  controls with a visible focus ring, arrows move within the
  tab strip (selecting the tab) and between controls, and
  Enter/Space activates the focused control. Legacy shortcuts
  (Space start/pause, L lap) still work when nothing is
  focused, and Tab no longer cycles app tabs. Shared chrome
  registers semantics too: theme switcher as a radio group,
  tab strip as page tabs, window controls named. Roving-group
  Tab stops now land on the selected member (active tab /
  checked radio) in the focus registry.
- **AT-SPI (issue #9)**: Clock publishes its audited semantics
  tree to the AT-SPI bridge on Unix (`CRABBY_A11Y_DISABLE=1`
  opts out) and routes Action/EditableText/Selection commands
  through the same activation paths as keyboard input, so Orca
  can in principle browse roles (page tab, radio/toggle button,
  entry, list item) and invoke controls. **No real Orca or
  AT-SPI desktop proof exists on this VM** — roles/actions are
  unit-tested against the mapping and command queue only, and
  Narrator/VoiceOver remain unverified. Other suite apps still
  need per-app adoption. Screenshots:
  `apps/clock/clock-a11y-focus-{light,dark,glass}.png`
  (gallery 1048 to 1051). No new dependencies.

### Fixed (Keyboard shortcuts docs verified, 2026-12-16)
- **Docs (issue #6)**: the `docs/USER_GUIDE.md` keyboard
  shortcuts table was verified line by line against the
  Explorer key handling (`on_key`, overlay/archive/network
  handlers, command palette registry, context menus).
  Documented bindings that were missing: Ctrl+Shift+T reopen
  tab, Ctrl+Shift+V preview pane, Ctrl+Shift+Z redo,
  Alt+Up/Alt+Left/Alt+Right navigation, PageUp/PageDown and
  Home/End selection, type-ahead select, Tab/Shift+Tab focus
  traversal, and the contextual archive (Ctrl+E /
  Ctrl+Shift+E / Esc) and network (Esc disconnect) keys.
  Corrected drift: Tab does not switch dual panes (F6 does,
  enabling dual pane if it was off), and Esc's
  clear/close/quit order is now stated accurately. Fixed
  wrong shortcut hints in the UI itself: the palette no
  longer advertises F6 for toggle-dual (F6 switches pane),
  Properties now shows its real Alt+Enter hint, and the
  context menu no longer shows Ctrl+Shift+D on Add to Shelf
  (that key toggles the shelf). New unit tests assert every
  palette shortcut hint is documented in the guide and no
  hint is double-assigned (Esc is intentionally contextual),
  so the table cannot silently drift again. No visual UI
  change beyond the corrected hint text, so no screenshots;
  no new dependencies.

### Fixed (Translation catalog audit, issue #5, 2026-12-16)
- **i18n**: audited all 12 catalogs (1025 full keys ×
  en/es/fr/de/ru/ja/ar, 156 partial keys × hi/pt/zh/ko/it; see
  `docs/I18N_AUDIT.md`). No placeholder mismatches, missing/extra
  keys, empty cells, or untranslated sentences; identical-to-
  English cells are correct cognates/loanwords. Fixed: archive
  header translations advertising F2 rename in archive browsing
  (no such key handler there), `index.capped` guidance clause
  dropped in all six full translations, `mig.shortcuts_same`
  saying "both systems" for "every system", and dropped
  "later"/"exactly" qualifiers. `tools/check-i18n-parity.py` now
  also checks the partial catalogs and `EXTRA_PLURALS` (previously
  unchecked anywhere), the Rust `extra_catalog_completeness` test
  asserts the partial plural-category contract, and CI runs the
  parity checker. This is not a native-speaker pass; issue #5
  stays open for that. No UI layout change, no new screenshots.

### Fixed / Added (Notes display-scale QA, issue #11, 2026-12-16)
- **Notes**: screenshot refresh at 100%/125%/150% UI scale
  x Light/Dark/Glass (`screenshots/apps/notes/notes-scale*`,
  gallery 1048 to 1057) via new
  `tools/render-scale-screenshots.sh` (CRABBY_UI_SCALE,
  isolated settings, palette-quantized like the suite set),
  each shot visually inspected. The round found and fixed
  real scale bugs: markdown glyphs drawn unscaled while the
  pen advanced by scaled widths (word spacing stretched at
  125%/150% — scaling now happens once in `draw_styled`),
  markdown block line geometry, card meta overlapping the
  checklist progress bar, "New Note"/"+ Notebook" label
  clipping, and list heading/count overlap. Other surfaces
  are not yet scale-refreshed; evidence is headless VM
  renders only, no real high-DPI hardware claim.

### Added / Fixed (Terminal sixel graphics, 2026-12-16)
- **Terminal**: sixel graphics end to end in the shared VT
  grid (standalone Crabby Terminal and the embedded
  CrabbyFiles pane): DCS parsing with palette definitions
  (RGB + HLS), raster attributes, repeat introducer, band
  CR/LF, P2 transparent/opaque background; placements anchor
  to their line, scroll into scrollback, save/restore with
  the alternate screen, and erase with ED. Bounded against
  hostile output (4 MiB DCS payload, 4096x4096 / 2 Mpx per
  image clipped, 16 placements / 4 Mpx retained). Kitty
  graphics (APC) and iTerm2 inline images (OSC 1337) are not
  rendered yet, but their payloads are now consumed as string
  sequences instead of printing as text (previously any DCS
  payload printed literally). No capability-probe replies
  (DA/XTWINOPS) yet. Screenshot QA:
  `terminal-sixel-{light,dark,glass}.png` (560x192 test
  pattern through the real DCS path). No new dependencies;
  evidence is VM/headless only.

### Added / Fixed (Explorer Windows OLE drag-out, 2026-12-16)
- **Explorer (Windows)**: drag-out to other applications via OLE
  `DoDragDrop` (previously Windows had drag-in only and reported
  drag-out unsupported). New `platform::windows_drag` model + COM
  objects: `IDropSource` (Escape cancels, button release drops,
  default cursors), `IDataObject` offering `CF_HDROP`,
  `FileGroupDescriptorW` + `FileContents` (real files and
  virtual-file entries; contents capped at 256 MiB), and
  `Preferred DropEffect`; `Performed DropEffect` `SetData` is
  recorded, advise sinks honestly refused. Copy only, matching
  X11/Wayland/macOS. The model/COM layer compiles on every OS
  and is unit-tested on Linux (10 new tests); only `HGLOBAL`
  allocation and the modal `DoDragDrop` driver are
  `cfg(windows)`, type-checked for `x86_64-pc-windows-gnu`
  (platform + app). No real-Windows drop has been tested yet;
  that smoke test is still owed. No UI change, no new
  dependencies.

### Added / Fixed (Media ALAC probe + frame index, 2026-12-16)
- **Media**: ALAC-in-MP4/M4A magic cookie fully parsed
  (`ALACSpecificConfig` frame length/bit depth/Rice
  parameters/channels/max frame bytes/average bitrate/
  sample rate, optional `chan` channel-layout section or
  sibling atom, legacy `frma` wrapping) and surfaced on
  the probe track; sample tables expand into a per-frame
  index (offset/size/chunk, `stts` durations, exact coded
  sample count, sample/second seek cues, truncated and
  table/config-mismatch reporting). Audio-only ALAC opens
  indexed-only (`decodable()` false, honest synthesis-gap
  error, no fake PCM), like ADTS AAC. Synthesis (Rice/
  Golomb, LPC, matrixing), edit-list/gapless trimming and
  fragmented-MP4 ALAC indexing remain named limits. No
  new dependencies.

### Added / Fixed (core-suite integration round 2, 2026-12-16)
- Merged 15 core-suite branches into main: Backup empty-dir
  records + job-list paging; Browser regex named groups /
  `\k<name>` / lookbehind and CSS `contain`; Calculator
  multi-function graphing with intersections; Mail on-demand
  single-part re-fetch for oversized attachments; Store GUI
  rollback confirmation + data-risk flow; Terminal
  bracketed paste (DECSET 2004) + persisted font zoom; Image
  Viewer own baseline JPEG export encoder; Text Editor
  snippet regex transforms; Archive RAR4 stored-entry
  extraction with CRC verification; Media ADTS AAC frame
  index (indexed-only decoder, honest) and CEA-708 caption
  decoding from `c708` tracks; Explorer typed drag-out
  support/outcome + Wayland drag-source model; PDF masked
  password prompt UI (detailed entry below); Task Manager
  honest network/disk I/O counters. Screenshot gallery
  recounted at 1042 PNGs (1015 + 27 new Light/Dark/Glass
  shots, Calculator graphing recaptured in place), index
  regenerated against disk, no exact duplicates. Fixed the
  pre-existing clippy `never_loop` error in
  `crates/core/src/sftp.rs`. Detail and remaining limits in
  `docs/CORE_SUITE_GAPS.md`. No new dependencies; evidence
  is VM/headless/CI only.

### Added / Fixed (PDF password prompt, 2026-12-16)
- **PDF**: GUI password prompt end to end for encrypted PDFs
  with a non-empty user password (previously a clear open
  error; only the `open_bytes_with_password` model API could
  unlock them). Opening such a file by path, drag-and-drop,
  recent-files, or the command line now raises a masked
  modal prompt (bullets only, opaque in Light/Dark/Glass,
  lock tile, attempt chip) wired through the existing
  `open_bytes_with_password` API plus a new
  `Document::open_path_with_password` (bounded re-read per
  attempt, so a file removed/replaced while prompting fails
  honestly). A wrong or empty password keeps the prompt open
  with an error banner and attempt count and an empty field;
  Cancel/Esc leaves the current document untouched and says
  so; non-password failures (unsupported handler, corrupt,
  missing file) close the prompt with the real reason and
  never prompt for a password that cannot help. The prompt
  is modal for clicks, keys (Ctrl shortcuts included), text,
  wheel, and drops, so a typed password cannot leak into
  search/notes/forms behind it. The password is used for
  that one open only: scrubbed after the call, never
  retained/logged/persisted (recents keep path/title/page
  only, `Debug` is redacted), so reopening the same file
  prompts again. Typed text submits as UTF-8 bytes (spec
  encoding for R5/R6; legacy R2-R4 non-ASCII PDFDocEncoding
  passwords may differ). A locked sample
  (`CRABBY_PDF_SAMPLE=locked`, `CRABBY_PDF_DIALOG=password` /
  `password-error`) exercises the real prompt headless;
  Light/Dark/Glass shots in
  `screenshots/apps/pdf/pdf-password-{light,dark,glass}.png`
  and `pdf-password-error-{light,dark,glass}.png`. No new
  dependencies. Evidence is VM/headless only; no
  real-Windows/Mac proof.

### Added / Fixed (Archive LZMA encoder + 7z LZMA coder, 2026-12-16)
- **Archive**: pure-Rust LZMA1 encoder in core (`encode_lzma` /
  `encode_lzma_alone`, no new dependencies): range coder with the
  decoder's probability model, greedy hash-chain match finder,
  literal/new-match symbols only (no rep matches, no optimal
  parsing), end-marker or known-size streams, any valid
  lc/lp/pb and dictionary size. `SevenZipWriter` gains a
  `SevenZipCoder` option (Copy/Deflate/Lzma); Archive-app and
  Explorer 7z creation now LZMA-code the solid folder (Copy
  fallback when that would not shrink it, honestly listed).
  Ratios trail a full encoder: on a 158,890-byte text sample
  core LZMA produced 3,618 bytes vs liblzma preset-6's 2,725
  (`.lzma` container) and core deflate's 8,771.
- **Evidence**: round-trip tests vs the in-tree decoder (empty,
  small, repetitive, binary, noise, custom props, 4 KiB
  dictionary window, every lc/lp/pb shape) and 7z writer
  round-trips; on the build VM, Python's liblzma-backed `lzma`
  module decoded core's `.lzma` output, its raw known-size
  stream, and the packed stream extracted from a core-written
  LZMA 7z archive. No 7-Zip/libarchive/py7zr reader exists on
  the VM, so a third-party 7z reader opening the whole archive
  is still unverified. No LZMA2 encoder. Remaining ranked gaps
  in `docs/CORE_SUITE_GAPS.md`.

### Added / Fixed (Media MP4 subtitle cues, 2026-12-16)
- **Media**: MP4/M4A embedded subtitle cue extraction from
  the sample tables (`stts`/`ctts`/`stsz`/`stz2`/`stsc`/
  `stco`/`co64`, `elst` edit mapping). `tx3g` (mov_text,
  modifier atoms stripped), QuickTime `text`, `wvtt` and
  `stpp` (TTML) cues feed the same cue sheet/overlay as
  Matroska cues; menu labels and `--probe` distinguish
  extracted from not-extracted tracks. Corrupt sample
  tables are refused by name, truncated sample bytes are
  dropped and flagged, and extraction is fuzz-tested
  no-panic. Fragmented-MP4 subtitle samples, `clcp`
  CEA-608/708 captions and generic `sbtl`/`subt` entries
  remain named skips; styling is stripped, not rendered.
- **Evidence**: pinned ffmpeg-generated mov_text fixture
  (cue times/text exact vs ffprobe and ffmpeg's SRT
  round-trip) plus spec-built synthetic tables for
  co64/stz2/ctts/elst/wvtt/stpp and corrupt-table refusal.
  Remaining ranked gaps in `docs/CORE_SUITE_GAPS.md`.

### Added / Fixed (Archive WinZip AES decryption, 2026-12-16)
- **Archive**: WinZip AES decryption end to end (AE-1/AE-2,
  AES-128/192/256, stored/deflate) through the same app
  password APIs as ZipCrypto (read/preview/integrity/extract):
  AES extra field (0x9901) parsing from local and/or central
  headers with disagreement refused, PBKDF2-HMAC-SHA1 (1000
  iterations) key derivation, password-verification check,
  HMAC-SHA1 authentication verified before decompression,
  AES-CTR with little-endian counter, AE-1 CRC-32 check.
  Wrong passwords and tampered ciphertext/authentication
  codes fail honestly, never returning garbage. No
  encrypted-ZIP writer is offered.
- **Dependencies**: RustCrypto `sha1 =0.11.0` adopted into
  `foundation` (exact pin, `default-features = false`) for
  the legacy-format HMAC/PBKDF2 use above — SHA-1 is
  collision-broken and remains banned for signatures/new
  designs. Only new package in the tree; CI allowlists (main
  + rustls prototype), both lockfiles, and
  `docs/DEPENDENCY_AUDIT.md` updated in the same commit.
  SHA-1 TOTP remains unwired (follow-up, no longer blocked on
  the dependency).
- **Evidence**: pinned fixtures generated by pyzipper 0.4.0
  (AE-2 at 128/192/256) decrypt in-tree; a spec-built AE-1
  fixture was verified readable by pyzipper before pinning;
  RFC 3174/2202/6070 vectors cover the foundation primitives.
  No 7-Zip/WinZip binary on the build VM, so those readers
  are not yet directly tested. Remaining ranked gaps in
  `docs/CORE_SUITE_GAPS.md`.

### Added / Fixed (Archive 7z writing, 2026-12-16)
- **Archive**: 7z creation end to end. Core `SevenZipWriter`
  (one solid folder, Copy or Deflate coder — no LZMA encoder in
  the tree yet, so output is never claimed to be LZMA; plain
  header, pack/folder/substream CRC-32s, empty-file/directory
  bitvectors, libarchive-layout attributes, no fabricated
  timestamps) wired into the Archive app Format cycle
  (ZIP/TAR/TAR.GZ/7Z), Explorer context menu and command
  palette ("Compress to 7Z", all i18n catalogs), and the agent
  `create_archive` format (`7z`). Round-trip tested through the
  app model and Explorer extraction; header cross-checked
  against the libarchive fixtures and an independent Python
  parse. Third-party-reader interop not yet proven (no external
  7z tool on the build VM).
- **Agent fix**: `restore_queue` undo call site updated for the
  media `&Library` parameter; main did not compile
  `crabby-agent` before this.
- **Evidence**: `cargo fmt --check` clean; `cargo test
  --workspace` 3,069 passed, 0 failed, 5 ignored on the VM
  (not real-Windows/Mac proof). Screenshots 925 to 928 PNGs on
  disk (Archive create-7Z Light/Dark/Glass added; 9 shots from
  the Browser/Media/Paint gap merges filed into the index,
  which now matches disk exactly). Remaining ranked gaps in
  `docs/CORE_SUITE_GAPS.md`.

### Added / Fixed (core-suite gap round, 2026-12-16)
- **Calendar**: ICS absolute `TRIGGER;VALUE=DATE-TIME` reminders
  import (before/at/after start, TZID and floating forms,
  honest warn-and-skip for unrelatable zones; export round-trips
  as the equivalent relative trigger). `RELATED=END` conversion
  sign fixed (fires relative to event end, not start).
- **Explorer**: FTP folder delete (RMD) and rename (RNFR/RNTO)
  in the core client and wired in the app; empty folders only,
  server errors surfaced honestly. Mock-server tested.
- **Browser**: paint-time `overflow:hidden/auto/scroll/clip`
  clipping to the padding box (nested intersection, per-axis
  values, hit boxes shrunk to the clip). Scrollable overflow
  clips for painting only; no scrollbars or offsets invented.
- **Media**: Matroska/WebM EBML probe demux — container, tracks
  (codec/language/flags/dimensions), chapters, duration, and
  embedded subtitle track listing. Cluster extraction and
  enclosed-codec decoding remain unclaimed in the UI.
- **Paint**: text tool rasterizing into the active layer (size
  12-96, primary colour, synthetic bold, multi-line, one undo
  step, Esc cancels). Committed text is pixels, not an editable
  text layer; single UI font, no IME composition claimed.
- **CI fix**: suite-ui fit/wrap tests hold the density test lock
  (process-global density race failed Windows CI).
- **Evidence**: `cargo fmt` clean; `cargo test --workspace`
  3,019 passed, 0 failed, 5 ignored on the integration VM (one
  transient EINTR flake in crabby-mail socket tests on the first
  run, green on rerun; not real-Windows/Mac proof).
  Screenshots 904 to 916, index recounted against disk, sha256
  audit finds no exact duplicates. Remaining ranked gaps in
  `docs/CORE_SUITE_GAPS.md`.

### Added / Fixed (core-suite depth-first integration, 2026-12-16)
- **Nine core-app finish branches integrated into main**: Explorer
  type-ahead + Browser select/color/file pickers; Mail + Calendar
  finish (live CalDAV, persistent store, reminder banner); Notes +
  Media quality; PDF forms/search + Archive preview; Backup real
  jobs + Store persisted library; Office find/unsaved-changes;
  Terminal selection + Editor crash recovery; Image Viewer library
  curation + Paint dynamics/layered projects; Task Manager
  performance/resource views + Calculator/Clock/Clipboard finish.
- **Evidence**: `cargo fmt --check` clean; `cargo test --workspace`
  2,987 passed, 0 failed, 5 ignored on the integration VM (not
  real-Windows/Mac proof). Screenshots 823 to 904 (81 new
  Light/Dark/Glass shots), index regenerated against disk, sha256
  audit finds no exact duplicates and no blank frames among new shots.

### Added / Fixed (Image Viewer + Paint release finish, 2026-12-16)
- **Image Viewer library GUI**: Albums surface gained the
  search/filter/sort control bar (text, favorites, minimum
  stars, tag, five sorts; Results opens a sorted grid) and the
  Info panel a Library curation card (favorite, star rating,
  tag entry, add-to-album, New Album). Curation persists in a
  versioned `.crabby-library` sidecar (tolerant of stale paths);
  demo curation is in-memory and labelled. Grid/filmstrip show
  favorite/rating overlays.
- **Image Viewer PNG export**: the editor now exports PNG by
  default via the shared `crabby-suite-ui` encoder (PPM/BMP
  still selectable); the old "no PNG encoder" claim is gone.
  JPEG encode remains unclaimed.
- **Paint layered projects**: new `.crabbypaint` v1 format
  (layers, masks, opacity, blend, active layer; caps + bounds
  checks + checksum, corrupt files rejected) with Save Project
  in the toolbar and magic-detected Open. PNG/BMP export still
  flattens, labelled in the window.
- **Paint Brush dynamics panel** (toolbar / `D`): presets
  (Plain/Ink/Marker/Calligraphy) plus opacity, velocity
  thinning, taper in/out, stabilizer and spacing sliders wired
  into the live Brush/Pencil stroke path (`paint_ops`), with
  fill tolerance and gradient angle controls. Mouse pressure
  is 1.0 — no stylus pressure is claimed.
- **Screenshots**: canonical Viewer/Paint Light/Dark/Glass
  recaptured (Viewer canonical was pre-navy-chrome), plus
  `viewer-library-*`, `viewer-exif-*` (curation card),
  `viewer-edit-filter-*` (PNG export) and `paint-dynamics-*`.

### Added / Fixed (Backup + Store finish, 2026-12-16)
- **Crabby Backup real jobs in the GUI**: with a jobs file present
  (`--jobs`, `$CRABBY_BACKUP_JOBS`, or
  `~/.config/crabby/backup-jobs.txt`) the window shows persisted
  jobs with real snapshot/history state and Back up / Verify /
  Restore / Health act on the selected job; without one it stays
  clearly labeled demo. `--add-job` creates a job, `--run-job`
  backs one up now, jobs files serialize/save atomically, and a
  malformed jobs file is surfaced instead of silently ignored.
- **Backup tamper-evident chain**: each manifest records the
  SHA-256 of its parent manifest; rewriting or splicing/rolling
  back a parent snapshot breaks the child's link in
  `verify_chain` (not a signature, and labeled as such). Fixed a
  chain-analysis overflow panic on out-of-order parents.
- **Crabby Store persisted state**: real installs, version
  history with known-good rollback targets, channel and the
  anti-rollback clock persist in `store-state.txt` (strict,
  atomic; malformed files are never reset/overwritten). Preview
  seed state is never persisted.
- **Store gated update check**: GUI and `--check-updates` share
  one path - Ed25519 signature, channel acceptance, freshness
  and anti-rollback against cache + persisted clock - before
  offers are shown; verified installs record history, uninstall
  removes the real artifact, and rollback planning uses real
  known-good history plus a verified manifest listing the exact
  target (confirmation/data-risk refusal shown honestly).
- **Screenshots**: +6 Light/Dark/Glass (Backup real jobs, Store
  persisted library), canonical Backup health / Store channel
  recaptured; 829 PNGs on disk, sha256 audit finds no duplicates.

### Added / Fixed (visual QA + v0.2 release prep, 2026-12-16)
- **Shared-chrome truncation fixes** (`crabby-suite-ui`):
  `Text::fit` could overflow its box by one glyph and returned an
  ellipsis wider than tiny boxes; `wrap` let single long words
  (paths/URLs/hashes) overflow and dropped lines unmarked; the
  titlebar reserved a fixed 220px instead of the real
  Light/Dark/Glass switcher width (density sliders could slide
  titles underneath it); the status bar never fitted its right
  message; OS-header fitting forced an 80px minimum that could
  overlap the switcher; dialog titles are now fitted. +2 tests.
- **Version consistency**: `crabby-office` was still 0.1.3 while
  every other crate was 0.2.0; bumped (manifest + `Cargo.lock`)
  and `packaging/check-suite-catalog.py` now checks every crate
  manifest, not just packaging strings.
- **Screenshots**: audited all 773 (sha256: no exact duplicates;
  one all-black shell capture removed); Office was missing from
  `tools/render-suite-screenshots.sh`, now added (36 apps) with
  canonical `apps/office/office-{light,dark,glass}.png` rendered;
  archive/calculator/notes recaptured after the chrome fixes
  (the three `morning6-archive-*.png` shots that became exact
  duplicates of the canonical archive shots were removed).
  Gallery 773 -> 772, index recounted against disk.
- **Release docs**: draft v0.2.0 notes refreshed (stale
  mail-stubbed / branch / count claims corrected, honest
  unsigned/pre-release/real-hardware-owed limits kept);
  `docs/RELEASE_CHECKLIST.md` gained a v0.2.0 status snapshot.
  Nothing tagged, published or spent.

### Added / Fixed (morning6 integration, 2026-12-16)
- **App-install execution engine** (`crabby-installer --app-install` /
  `--app-uninstall`): staged copy with rollback journal and uninstall
  manifest, Inno-style silent switches; registry/.lnk steps remain
  plan-only and the Inno `.iss` has still never been compiled, so no
  signed Windows installer is claimed.
- **Compat execution harness** and **Office GUI wiring**: see the two
  sections below (no real Wine/QEMU on this VM; Office import is
  read-only, no OOXML/ODF writing).
- **Agent facades round 2**: `set_priority`, `edit_image`,
  `copy_to_clipboard`, `send_invitation` wired; registry 311 actions,
  available 276 -> 280, unavailable 35 -> 31, still deny-by-default.
- **Visual OS round 6**: navy OS chrome for the remaining flat suite
  surfaces (Archive, Backup, Calendar, Device Manager, Image Viewer,
  Recovery, Security Center), Light/Dark/Glass screenshots.
- **Distro installer**: digest-sealed install manifest plus a
  preflight refusal gate (`--install-manifest`, `--preflight`) and a
  Settings "Install Crabby Linux" applet; dry-run only, real install
  still refuses and no disk is written.
- **Catalogs**: suite catalog checker passes at 40 rows
  (1 core + 15 apps + 15 tools + 9 shell) including `crabby-office`;
  shell `SUITE_APPS` holds 30 entries.
- **Counts after integration**: 2,876 workspace tests pass / 0 fail /
  5 ignored, `cargo fmt --all --check` clean, screenshots gallery
  743 -> 773 (21 visual + 6 Office + 3 installer-manifest), recounted
  against disk, index sums to 773, sha256 audit finds no exact
  duplicates. VM/headless evidence only; real Windows/Mac/Wayland/LAN
  verification still owed.

### Added (compat execution harness, 2026-12-16)
- **Compat execution harness** (`crates/crabby-compat/src/exec.rs`):
  PE/ELF/MSI/batch/shebang sniffing, honest wine/qemu tool probing
  (absent = unavailable), routing (Wine/Proton, native, qemu-user,
  seamless VM, rejected), validated argv command plans (prefix and
  disk-image paths checked, display escaping for POSIX/Windows,
  timeout, bounded capture, exit-code/signal reporting), and
  dry-run-by-default execution (`crabby-compat tools|run|vm-run`,
  `--execute` to spawn). Verified with fake wine/qemu fixtures and
  native launches only; no real Wine/QEMU on this VM, so no real
  guest run is claimed. See `docs/COMPATIBILITY.md`.

### Added / Fixed (morning6 Office GUI wiring, 2026-12-16)
- **Crabby Office in every catalog**: registered in the shell
  `SUITE_APPS` launcher registry (Productivity, new briefcase
  icon), the launcher catalog, shared suite icons
  (`assets/icons/suite/crabby-office.svg`) and the Store
  catalog, matching `packaging/suite-apps.tsv`; the checked-in
  `.desktop` is regenerated from the registry
  (`Exec=crabby-office %F`).
- **Office open wiring**: a positional file argument (as
  `.desktop %F` passes) and `--flag=value` forms now open
  `.docx/.xlsx/.pptx/.odt/.ods/.odp` read-only; File > Open /
  Ctrl+O raises an in-window path prompt (no native dialog
  yet); a failed import shows an in-window error state over
  the untouched document instead of exiting; imported files
  carry a READ-ONLY IMPORT badge and Ctrl+S saves a Crabby
  format copy under the source stem, never the original.
  No OOXML/ODF writing is claimed. 6 new screenshots
  (743 -> 749).

### Added / Fixed (morning5 integration, 2026-12-16)
- **CI portability fixes**: case-insensitive rename conflicts are
  now detected honestly (no silent overwrite on case-insensitive
  filesystems) and Windows-prefix compat tests are gated
  `cfg(unix)` where the behavior is Unix-only.
- **Vault Argon2id (format v2)**: new vaults derive keys with
  Argon2id (`argon2` 0.6.0, pinned, pure Rust); PBKDF2 v1 vaults
  migrate on unlock. No formal audit of the crate is claimed;
  see `docs/DEPENDENCY_AUDIT.md` / `docs/SECURITY_CENTER.md`.
- **Wayland layer taskbar (opt-in)**: the shell taskbar can run
  as a layer-shell surface when explicitly enabled. Headless/
  unit-verified only; no real-compositor proof yet.
- **Agent facades**: 7 previously unavailable verbs wired to live
  facades; registry stays 311 actions, available 269 -> 276,
  unavailable 42 -> 35, still deny-by-default.
- **Accessibility input wiring**: sticky/slow/bounce keys are
  wired into the Explorer input path (not just modeled), with
  Light/Dark/Glass screenshots. No Orca/screen-reader or
  real-Windows/macOS verification yet.
- **Visual OS round 5**: Firewall, Event Viewer, Services, Disk
  Management and Task Manager share the navy OS header band +
  wallpaper; 15 new Light/Dark/Glass screenshots.
- Screenshots gallery: 725 -> 743 (3 a11y-input + 15 visual-os5),
  recounted against disk, index updated, no exact duplicates.
- Honest limits: VM/CI/headless evidence only for this round;
  real Windows/macOS/compositor/Orca verification still owed.

### Added (Crabby Mail OAuth/keychain/live-sync depth)
- **Mail OAuth2 end to end**: loopback redirect listener, HTTPS
  token exchange/refresh/revocation, XOAUTH2 wired into sync,
  send, APPEND, draft upload and IDLE; proactive refresh with
  sign-in-expired handling. Completes with a configured client
  id (`CRABBY_MAIL_OAUTH_CLIENT_ID_<PROVIDER>`); no embedded
  client id/secret.
- **Mail OS keychain** (`crabby-mail/src/keychain.rs`): Secret
  Service (Linux), Credential Manager (Windows), macOS Keychain
  backends with no file fallback; opt-in password remembering
  and OAuth refresh-token storage. Mock/unit-tested; live
  desktop verification still owed.
- **Mail incremental live sync**: CONDSTORE flag refresh
  (batched-header fallback), expunge reconciliation,
  UIDVALIDITY relabeling, persisted per-folder sync state;
  persistent one-login IDLE session; pending-APPEND retry queue
  with Message-ID dedupe and TRYCREATE recovery; draft upload
  to server Drafts with replace semantics.

### Added (overnight2-6 staging queue, 24 branches)
- **Explorer/search depth**: structured search filters + operator
  aliases, dual pane, columns view, batch rename, breadcrumb
  overflow, session restore (overnight2/5).
- **Terminal/editor/viewer**: find-in-scrollback, split panes,
  theme cycling, go-to-line, outline + minimap, EXIF orientation,
  photo albums + non-destructive editor (overnight2/5/6).
- **System tools**: firewall/services/event viewer analytics,
  disk I/O + kernel health signals (no SMART verdict claimed),
  task-manager resource/PSI views, security checks, device
  manager/store/compat depth (overnight2/3/4/5/6).
- **Shell**: launcher, quick settings, widgets, login/lock
  visuals, WM tiling/snap, notifications, clipboard history
  (overnight3/4).
- **Paint/calculator/clock**: harmonies/selection/history,
  graphing + date/loan/statistics analysis, focus clock
  (overnight3).
- **Browser/mail/PIM**: tabs with print/reader prefs/per-site
  zoom/history search, autofill profile panel (never stores
  passwords/codes/cards), mail smart folders, calendar/notes/
  PDF/archive/backup depth (overnight4/6).
- **Office suite** (`crabby-office`): Writer/Sheets/Slides with
  Crabby's own format plus plain text/Markdown/CSV export — no
  .docx/.xlsx compatibility claimed (overnight5).
- **Settings depth** and media/photos/music analysis
  (overnight5).
- **Agent bus**: auth/login/lock status facades raise the
  registry 291 -> 309 actions (267 available, 42 unavailable);
  credential/unlock/sign-in verbs are never grantable, status
  reads are honestly `not_available` without a provider;
  policy evaluation + redacted audit export (overnight2/5).
- **Installer/distro, accessibility/input, security vault**
  (overnight6): installer `execute_real` still refuses, compat
  executes no Wine/QEMU, vault uses PBKDF2-HMAC-SHA256 with
  Argon2id reserved/not implemented, accessibility focus/sticky-
  keys models are not yet wired into the input path.
- Screenshots gallery: 426 -> 632 organized by OS function
  (Light/Dark/Glass), index regenerated; merged browser menu,
  editor toolbar and office writer re-rendered and QA-checked.

## [0.2.0] - unreleased

### Added
- **Crabby Agent Host GUI approval window** (`crabby-agent-host`):
  native Light/Dark/Glass window hosting MCP stdio with live
  suite-app state by default; confirmation-gated agent mutations
  wait in the window with exact plan/arguments for human
  Approve/Deny (single-use plan-bound tokens unchanged).
- **MCP live app hosting** (`--live` / `--live-dir` on the agent
  binaries): real clock/clipboard/browser/mail/calendar/notes
  stores and settings merge-save, persisted after every mutation
  and undo; corrupt stores refuse startup; session-only apps are
  labelled honestly.
- **Undo tokens across the suite facades**: `bus.undo` now covers
  browser, mail, calendar, notes, media, pdf, archive, backup,
  store install, shell/notifications, launcher, widgets, wm,
  search, quick settings, devmgr, diskmgr, event viewer,
  services, terminal/editor/viewer, calculator and clock, with
  previous-value capture and moved-on-state refusals; irreversible
  actions state why in the result note.

### Security
- **Nearby sharing protocol v3: PAKE pairing.** The 6-digit PIN
  (and QR token) now run through a SPAKE2-style PAKE over
  ristretto255 (`curve25519-dalek`, already in the tree as the
  x25519/ed25519 backend — no new package) before the Noise
  XXpsk0 handshake, whose PSK is the PAKE output. A captured
  handshake no longer gives an offline PIN-guessing test; each
  online guess is one connection, bounded by the existing
  PIN expiry/lockout. v1/v2 peers are rejected (no downgrade).
  The protocol composition is our own and unaudited; see
  `crates/core/src/nearby.rs` module docs for the honest limits.
  The Android companion now speaks v3 in source: its PAKE runs
  the same Rust state machines through the `crabby-nearby-jni`
  bridge (no Kotlin group arithmetic); it has still never been
  compiled or run on a device — see `docs/ANDROID.md`.
- **Archive extraction TOCTOU closed on Linux/macOS**:
  fd-relative `openat`/`mkdirat` walk from `/` with
  `O_NOFOLLOW` at every component (destination included),
  opened-inode verification (regular file, single link) before
  truncation, hardlink/FIFO final paths refused. Windows and
  other Unixes keep path-based checks (residual documented in
  `crates/core/src/archive.rs`).

### Added
- **Shell login/lock design subset + Wayland layer-shell live
  bind** (isolated branch): `crabby-auth` gains a default-off
  `greetd-ipc` feature (greetd IPC framing/JSON codec, PAM
  conversation state machine, zeroizing secret answer, Unix
  transport; no binary enables it, preview greeter unchanged)
  and a fail-closed `session_lock` policy machine for
  ext-session-lock (no protocol/credential code). The Wayland
  client now binds `zwlr_layer_shell_v1` live when advertised
  (capped v5, honest absence fallback) and can
  create/configure/ack/destroy a real layer surface; buffer
  presentation/input routing and shell-binary driving are not
  wired, and nothing here is a login screen or session lock.
  See `docs/LOGIN_LOCK_INTEGRATION.md` and
  `docs/SHELL_WM_CONTROL.md`.
- **Crabby Browser webfonts, floats, positioning; service
  worker design.** `@font-face` WOFF/TTF/OTF sources now fetch
  as subresources (stylesheet-relative resolution, caps,
  cookies/cache rules), WOFF unwraps via the own zlib inflate
  with checksum verification, and text is measured and
  rasterized with the serving face (per-codepoint fallback);
  WOFF2 (Brotli) and `local()`-only faces fail honestly in the
  page banner. CSS floats with line-box shortening, stacking,
  `clear`, and BFC containment; `position:
  relative/absolute/fixed/sticky` with offsets/`inset` and
  `z-index` paint order; `--page posfloat` screenshot fixture
  in Light/Dark/Glass. Service workers get a tested
  registry/lifecycle/cache model plus `SERVICE_WORKER.md`
  wiring plan, explicitly not wired yet
  (`navigator.serviceWorker` absent).
- **Distro installer prototype, persistence enable design,
  first-boot wizard** (`crates/crabby-installer`, catalog tools/
  NoDisplay, suite 40 binaries): Calamares-style GUI steps and
  job plan on the own UI engine, **dry-run only** (`execute_real`
  refuses, demo data labelled); opt-in home-only LUKS persistent
  boot entry derived by the boot-menu hook with the default entry
  unchanged and `crabby-persistence-setup` refusing destructive
  setup; OS-level first-boot OOBE preferred by the first-boot
  hook with the CrabbyFiles wizard as fallback. See
  `docs/DISTRO_INSTALLER.md`.

### Added
- **Explorer depth: grid thumbnails, preview handlers, network
  depth.** Grid view now renders real image/PDF thumbnails through
  the existing async thumbnail workers (icon fallback while loading
  or undecodable). A core preview-handler registry
  (`preview_handler_for`/`preview_document`, magic bytes over
  extension) powers the preview pane for images, PDF, audio
  (incl. WAV), video (MP4/MOV boxes), archives (all formats),
  Office/EPUB containers (core/app metadata), CSV/TSV tables,
  JSON/XML structure, Markdown, text, and binary hex, with read
  caps; the Windows COM handlers additionally register
  .ppm/.pgm/.pnm. WebDAV gains OPTIONS/HEAD/stat, ranged GET,
  conditional PUT, server-side MOVE/COPY, PROPPATCH, LOCK/UNLOCK,
  bounded recursive listing, and propstat-aware 207 handling
  (credentials never leak into Destination). SMB gains
  QUERY_INFO/SET_INFO with stat, server-side rename, disposition
  delete, mkdir, truncate, FLUSH, and ECHO; F2 renames in remote
  listings (WebDAV/SMB/SFTP). SMB/WebDAV depth is mock-server
  tested, not yet verified against real servers.
- **Windows/macOS system-tool backends** (Services, Firewall, Device
  Manager, Disk Management, Event Viewer, Security Center, Recovery):
  real enumeration/control via pure-Rust FFI declarations (SCM
  advapi32, SetupAPI/CfgMgr32, wevtapi, kernel32 volumes) and the
  platforms' own tools (`launchctl`, `netsh`, `socketfilterfw`/`pfctl`,
  `system_profiler`, `diskutil`, `log show`, `tmutil`, `vssadmin`),
  replacing the honest stubs. Cross-checked for windows-gnu and
  macos-arm64 and fixture-tested on Linux; **not yet run on real
  Windows/macOS hardware** — see `docs/WINMAC_BACKENDS.md` for the
  per-tool matrix and known gaps.
- **Semantic action bus + MCP/IPC** (`crates/crabby-agent`,
  docs/AGENT_BUS.md): one deny-by-default registry unifying the
  files/calculator/clock/clipboard/paint semantic actions (35
  actions incl. `bus.actions`/`bus.audit`/`bus.undo`) with grants,
  confirmation prompts, dry-run plans, audit, and undo ids;
  exposed as an MCP stdio server (`crabby-agent-mcp`, tools/call
  with stable denial codes) and an authenticated Unix-socket IPC
  (0600 socket + token file, no network listener), plus a
  `crabby-agent` CLI client/demo. Pure Rust, no new dependencies.
- **Crabby Settings depth** (shell): the Control Center grows from
  seven categories to sixteen (adding Power, Storage, Bluetooth,
  Printers, Default Apps, Startup, Gaming, Time & Language and
  Update; Accounts becomes Users with account type/groups/lock
  settings, Privacy gains activity history, nearby discoverable and
  an Agent access gate). Real Linux readouts (battery/governor,
  statvfs usage, trash/cache sizes, rfkill, CUPS, mimeapps.list,
  autostart, GPU/controllers, timezone/locale, package freshness),
  honest Windows/macOS stubs, and confirmation-gated user-scoped
  writes (empty trash, clear thumbnail cache, radio toggle, default
  printer/apps, startup toggles, power plan, reset per
  setting/category/all). The panel and confirmation dialog are
  opaque and theme-aware in Light/Dark/Glass. Semantic agent
  get/set/reset over the UI row ids via `crabby-shell settings
  list|get|set|reset|--json`, gated by Privacy > Agent access.
- **Suite installer / packaging selection**: one catalog
  (`packaging/suite-apps.tsv`: core + 15 everyday apps + 15 system
  tools + opt-in Crabby Shell layer) drives every platform.
  Windows Inno installer gains Full/Compact/Custom component
  selection (core fixed, shell unchecked and in no type), a Start
  Menu entry per selected app, deselect-on-upgrade cleanup, and
  documented silent `/TYPE` + `/COMPONENTS` switches; Linux
  `install.sh` gains `--suite`/`--apps`/`--list-apps` with
  per-app desktop entries and selective uninstall; macOS
  `make-app.sh --suite`/`--apps` builds one unsigned `.app` per
  selected app and `package-zip.sh --suite` zips them. Still
  unsigned everywhere (SmartScreen/Gatekeeper warnings stand);
  winget draft needs documented, no manifest submitted.
- **Crabby Shell P0 basics**: customizable taskbar/Start via
  `~/.config/crabby-shell/config` (start label, accent, crab colors,
  pinned apps, bar height, clock), Start crab drawn from the brand
  geometry with a matching customizable, injection-safe `crab_svg()`
  generator, tray + Utilities entries for a notification center
  (unread badge, dismiss/clear), clipboard history over the real
  platform clipboard (dedupe/cap, click to copy back), a calculator
  (buttons + keyboard), and PNG screenshots to `~/Pictures`
  (own stored-deflate PNG encoder, no new dependencies; captures the
  shell surface). Pure logic unit-tested in `crates/crabby-shell`.

### Performance
- **Glass panel interior fast paths**: deep-interior pixels skip the
  refraction direction/sqrt math, the specular-rim blend is skipped
  away from the edge, and the top sheen is computed once per row.
  Output is bit-identical (golden-pixel test); combined with the
  region-sized downsampled backdrop snapshot and reused scratch
  buffer, glass chrome allocates nothing in steady state.
- **Crabby Settings / Control Center basics** (shell): Display,
  Sound, Network, Personalization, Accounts, Privacy and
  Accessibility categories with sidebar navigation (click, Up/Down,
  1-7), persisted to `~/.config/crabby/settings.toml`. Real system
  readouts (DRM, backlight, ALSA cards, interfaces/gateway/DNS,
  accounts); volume/brightness applied when a backend is present;
  theme/accent/wallpaper/text-size/high-contrast apply live; the
  rest are honestly labelled stored preferences. Telemetry locked
  off. Screenshot: `docs/screenshot-crabby-settings.png`.

### Fixed
- **Glass dialogs/menus/Settings are opaque**: in the glass theme,
  Settings, dialogs, menus, Quick Look, and other overlay panels
  now paint solid fills instead of translucent tints, so the file
  list no longer shows through their text. Glass chrome (tabs,
  toolbar, sidebar) is unchanged; light/dark are pixel-identical.
- **Arch Linux blank UI text + window-title mojibake** (issue #1,
  reported by u/zelenin on Reddit — thank you): font discovery no
  longer trusts fixed Debian paths
  (`/usr/share/fonts/truetype/...`). It now scans the system font
  directories recursively (fontconfig `<dir>` entries and XDG dirs
  included), ranks candidates by family/style (`.ttf`/`.otf`/`.ttc`,
  Arch layouts like `noto/`, `TTF/`, `cantarell/` included),
  verifies ASCII coverage + rasterization, and falls back to an
  embedded 42 KB subset font (SIL OFL, `crates/text/assets/`) so
  text can never render blank. Script-coverage fonts are likewise
  found by name anywhere in the font dirs. X11 titles now set
  `_NET_WM_NAME` as UTF8_STRING with a transliterated Latin-1
  `WM_NAME` fallback (was UTF-8 bytes stored as Latin-1).
  `CRABBY_FONT_DIRS` overrides the search dirs.

### Added
- **First community contribution merged**: Rutonzu verified the
  user guide's keyboard shortcuts table against the key handlers
  (issue #6, PR #8) — thank you, and welcome.
- **rustls TLS prototype, quarantined** (ADR 0002 migration step 2,
  `docs/RUSTLS_PROTOTYPE.md`): `crates/tls-rustls/` wires rustls
  0.23.48 (`default-features = false`, `custom-provider`, so no
  aws-lc-rs/ring) to the pure-Rust rustls-rustcrypto 0.1.0-pre.0
  CryptoProvider over RustCrypto/dalek primitives, behind a
  non-default `prototype` feature in a crate excluded from the
  shipped workspace with its own lockfile. The app still uses our
  own TLS 1.3 client in every default build; the main dependency
  tree is unchanged. Loopback interop tests (TLS 1.2+1.3,
  RSA+ECDSA) run in CI with a prototype allowlist + cargo-audit;
  OpenSSL interop verified manually in all four combinations.
  Not a shipped path: the provider is a pre-release that says do
  not use in production, and the blockers to a default switch are
  listed in the prototype doc.

### Changed
- **Windows terminal defaults to PowerShell**: the embedded
  ConPTY terminal now runs PowerShell 7 (`pwsh.exe`) when present,
  then Windows PowerShell (`powershell.exe`), then `%COMSPEC%`/cmd
  — so Unix-style aliases like `ls` work out of the box instead of
  landing in cmd.exe. Not yet verified on real Windows hardware.
- **Windows installer / v0.2 packaging prep**: version bumped to
  0.2.0 across every crate, the Inno script, macOS plist, AUR
  recipe and Nix package; silent install
  (`/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`, per-user, no admin)
  documented for winget-style deployment, with a non-submittable
  winget draft under `packaging/windows/winget/draft-0.2.0/`
  (no published `setup.exe` or hash yet). Builds remain unsigned;
  draft release notes: `docs/releases/v0.2.0-draft-notes.md`.

## [0.1.3] - 2026-12-14
- **AUR packaging (ROADMAP Phase 3, step 1)** — source `PKGBUILD` +
  `.SRCINFO` in `packaging/aur/` for `crabbyfiles` 0.1.3-1: builds
  the tagged GitHub release with `cargo build --release --locked`
  (fetch in `prepare()`, offline build/check), depends only on
  `libx11` + `hicolor-icon-theme` (Vulkan/fonts are optdepends),
  installs binary + desktop entry + hicolor icons + MIT license.
  Ready to submit but **not yet on the AUR** — no AUR account/SSH
  key exists yet; submission and per-release update procedure in
  `docs/PACKAGING.md`. Recipe validated by simulating the
  makepkg functions in a clean tree (no `makepkg` in the dev VM;
  a real Arch `makepkg -si` + `namcap` run is still owed before
  submission).
- Glass theme (Settings → Appearance → Glass): own glass material — CPU backdrop blur + SDF rim/refraction, GPU translucent-gradient approximation; ecosystem doc + outreach (docs/ECOSYSTEM.md).

### Changed
- **Crypto primitives migrated to audited pure-Rust crates**
  (ADR 0002 migration step 1, `docs/DEPENDENCY_AUDIT.md`):
  SHA-256/384/512, HMAC, and HKDF now run on RustCrypto
  `sha2`/`hmac`/`hkdf`, AES-GCM on `aes-gcm`, ChaCha20-Poly1305 on
  `chacha20poly1305`, X25519 on `x25519-dalek`, and Ed25519
  sign/verify on `ed25519-dalek` (`verify_strict`) — exact-pinned,
  default-on, behind the unchanged `foundation` internal APIs, so
  TLS/nearby/SFTP/SMB/update callers did not change. Our own
  implementations remain as clearly labeled reference/fallback
  (`crypto::reference`, `aes::reference`, `verify::*_reference`)
  with dual-run tests against the crates and the RFC/FIPS/NIST
  vectors; the duplicate hand-rolled SHA-256 in `crabby-core` was
  removed. Still our own code: TLS 1.3/X.509 (rustls is step 2),
  P-256, RSA, AES-CMAC/CCM. CrabbyFiles is therefore no longer
  "zero dependencies": the story is **pure Rust, own UI engine,
  audited pure-Rust crypto — no C, no frameworks** (7 direct
  crates, 42 with transitive deps, all named at exact versions in
  the CI allowlist with `cargo audit` replacing the old
  zero-dependency check). Linux release binary 5,000,064 →
  5,231,608 bytes (+0.22 MiB, VM build).

### Added
- **CFF outline support (Type 2 charstrings)** — `.otf` fonts and
  CID-keyed CFF faces (Linux Noto Sans/Serif CJK `.ttc`) now load
  and render instead of being skipped, so CJK filenames no longer
  render blank on Linux. Own interpreter (TN #5176/#5177):
  FDArray/FDSelect, local/global subrs, hint masks, flex, cubic
  flattening. CFF2 (variable) still unsupported; `seac` accents
  are not composed.

### Fixed
- **macOS crash on first frame** — the preview/framebuffer draw
  used the NSImage-only `drawInRect:fromRect:operation:fraction:`
  selector on an `NSBitmapImageRep`, throwing
  `NSInvalidArgumentException`. Now uses the NSImageRep
  `respectFlipped:hints:` variant. Caught by the new macOS CI
  GUI smoke on its first run.
- **macOS blank text** — no macOS system font paths were in the
  font loader, so the UI rendered icons with no labels. SFNS,
  Helvetica, Arial (and Menlo/SFNSMono for mono) added.

### Added
- **Windows + macOS CI test/GUI-smoke jobs** — full test suite on
  windows-latest and macos-latest (arm64); GUI smoke asserts
  launch, window title, RAM, single-instance (Windows also GUI
  subsystem + synthetic double-click folder open), with
  screenshot/log artifacts.

## [0.1.1] - 2026-12-14

### Added
- **Windows Explorer preview handler** — `crabby_shell.dll` now
  implements a full `IPreviewHandler` COM object (plus
  `IInitializeWithStream`/`IInitializeWithFile`, `IObjectWithSite`,
  `IOleWindow`, `IPreviewHandlerVisuals`) instead of returning
  `E_NOTIMPL`: images and PDF first pages decode through the same
  renderer as thumbnails and paint aspect-fitted into Explorer's
  preview pane; `.pdf` is registered for thumbnail + preview.
  Unit-tested (COM lifecycle, fit/composite math); not yet run
  inside real Explorer.
- **Embedded terminal on Windows (ConPTY)** — the built-in
  terminal now works on Windows 10 1809+ via a ConPTY backend
  behind the same session API as the Unix forkpty one, with the
  ConPTY entry points loaded dynamically so older Windows still
  starts (spawn reports unsupported there). Not yet run on real
  Windows.
- **TrueType Collection (`.ttc`) font support** — individual faces
  are unpacked from `ttcf` collections and the fallback list
  includes the Windows/macOS CJK collections (Microsoft
  YaHei/JhengHei, Yu Gothic, MS Gothic, MingLiU, SimSun, PingFang,
  Apple SD Gothic Neo), so CJK filenames render instead of blank.
  CFF-flavored faces (e.g. Linux NotoSansCJK `.ttc`) are still
  skipped until CFF outlines land.
- **macOS download** — `crabbyfiles-macos-arm64.zip`
  (`CrabbyFiles.app`, Apple Silicon, macOS 11+) ships as a standard
  release asset (first added to v0.1.0). Still unsigned/unnotarized
  and not yet run on a real Mac.

### Changed
- **Packaging polish** — Windows installer gets the MIT license
  page, crab icon, and publisher/support URLs; every zip ships
  `LICENSE`; macOS zip includes `INSTALL-MACOS.md`
  (Gatekeeper/checksum steps); each release asset has a
  `SHA256SUMS.txt` line. Builds remain unsigned on every OS.

## [Pre-0.1.0 development notes]

### Changed
- **Renamed to CrabbyFiles** (was Unify Explorer): binary
  `crabbyfiles`, crab icon, crabbyfiles.com. Config/data dirs,
  shell integration, nearby-share service type, plugin host module,
  and `CRABBY_*` env hooks renamed, with migration from pre-rename
  installs (legacy dirs move on first launch, `UNIFY_*` env vars
  still honored).
- **Performance pass** — allocation-free natural sort comparator and
  unstable sort for large folders; small-selection and search
  matching fast paths (no per-frame hashing/cloning of 100k paths);
  thumbnail, gallery, and preview decoding moved to worker threads
  with placeholders; text width/glyph caches and incremental
  ellipsizing; damage-region presents (partial X11 `XPutImage`,
  Wayland damage rect, identical frames skipped) with input-event
  coalescing; painter span fills; session snapshot throttled to
  1/s; a11y tree only built when the AT-SPI server is enabled; git
  badges skip spawning git outside repositories. `CRABBY_PERF_LOG=1`
  prints frame/draw/present/damage averages on exit. Methodology
  and baseline numbers in `docs/PERFORMANCE.md`.

### Added
- **Single-instance guard** — relaunching CrabbyFiles while it
  is running forwards the requested folders to the existing
  window (new tabs + focus) and exits, instead of spawning a
  second full process/indexer. Scoped by settings location, so
  portable copies and `CRABBY_SETTINGS_FILE` profiles stay
  independent; `--new-window` / `CRABBY_ALLOW_MULTIPLE=1` force
  a separate instance. Named mutex + pipe on Windows, flock +
  Unix socket on Linux/macOS, fail-open if setup fails.
- **SMB signing and encryption** — SMB shares now sign messages
  (AES-128-CMAC on SMB 3.x, HMAC-SHA256 on SMB 2.x, negotiated
  AES-GMAC on 3.1.1, with 3.1.1 preauth-integrity key derivation)
  whenever the server enables or requires signing, and use SMB 3.x
  encryption (AES-128-GCM/CCM) when the session or share requires
  it. Settings → System can require signing and/or encryption for
  every share. Tampered or unexpectedly unsigned/unencrypted
  responses are rejected.
- **SFTP locations** — browse `sftp://user@server/path` over our own
  SSH-2 transport (curve25519-sha256, aes128-gcm@openssh.com,
  ed25519/ecdsa/rsa-sha2 host keys), with password,
  keyboard-interactive, or `~/.ssh/id_ed25519` publickey auth and a
  host-key trust prompt (TOFU, stored in the config dir's
  `known_hosts`). Passwords are never saved.
- **Built-in speed test** — folder-open (100k synthetic entries),
  name search, and small-file copy (5,000 × 4 KiB through the
  parallel copy queue) measured on-device with the methodology
  shown in the dialog and in the copyable report (warm cache,
  setup excluded, fixtures deleted). Command palette or
  background-menu Tools group.
- **Grouped context menus** — section headers, per-item icons,
  checked badges, danger styling, and scrolling (wheel /
  PageUp / PageDown) for menus taller than the window.
- **Hover animations** — eased hover fades across rows, sidebar,
  tabs, toolbar, breadcrumbs, settings, and menu highlight, with
  a persisted Reduce motion setting (Settings → Behavior;
  defaults from the OS preference) that snaps instantly.
- **GPU presentation** — persistent Vulkan surface/swapchain
  presenter (X11 + Win32 surfaces, Wayland surface API), batched
  SDF/glyph/image quad draws, framebuffer upload path used by the
  app, Settings → System → GPU acceleration (Auto/On/Off) with
  `CRABBY_GPU=0|1|auto` override and CPU fallback on any failure.
  Verified pixel-identical under Xvfb/lavapipe; see
  `docs/PERFORMANCE.md`.
- **Parallel copy engine** — copy and cross-device move jobs resolve
  conflicts sequentially (prompts unchanged), then copy small files
  (≤1 MiB) on a thread pool spread round-robin across destination
  folders while large files stream sequentially; pause/cancel,
  verified copies, and undo semantics preserved. `OpJob::parallel`
  opts out; `OpJob::workers` sizes the pool.
- **Async directory listing** — the loader streams entries with
  metadata in batches of 1024 from a worker thread; navigation
  supersedes in-flight loads (stale generations abandoned and
  dropped), and the app paints batches as they arrive instead of
  blocking on enumeration.
- **RAR5 archive reading (stored entries)** — own std-only RAR5
  header parser (`core::rar`): vint fields, header CRC verification,
  file/service/encryption/end headers, extra records (encryption,
  BLAKE2sp hash, high-precision time, link redirection), SFX-prefix
  tolerance. Stored (method 0) entries browse, read and extract
  (data CRC32 verified, zip-slip safe, extract pre-checks so no
  half-written trees); compressed entries list with full metadata
  but reading them is an honest `Unsupported` — the RAR algorithm
  is unpublished. Encrypted headers/files, multi-volume entries
  and RAR4 are likewise detected and reported, never mis-decoded.
  Wired into archive dispatch and the app's archive browser
  (`.rar`). Fixtures are spec-crafted in tests (no rar/unrar tool
  in the VM).
- **Android companion skeleton** — `android/` Kotlin source for
  phone↔desktop nearby sharing (NSD discovery, SAF file pick,
  Noise XXpsk0 handshake port mirroring `core::nearby`, encrypted
  transfer with SHA-256 verification). Source only, never compiled
  (no Android SDK in the dev VM); status and TODOs in
  `docs/ANDROID.md`.
- **Migration assistant, folder compare/sync, auto-organize** —
  first-run wizard (once, skippable, reopenable from the palette):
  imports pinned/bookmarked folders from Nautilus GTK bookmarks,
  Dolphin `user-places.xbel`, and Windows Explorer `.reg` exports
  (UTF-16LE/UTF-8, `hex(2):` values; Windows paths mapped to Linux
  equivalents), shows a Windows↔Linux path table, theme/accent/
  language pickers, and default-file-manager/context-menu opt-ins.
  Imports pin into a new sidebar *PINNED* section (favorites;
  pin/unpin from context menu/palette). Compare/sync dialog on the
  core plans: diff view, direction, mirror-delete with second-click
  confirm, SHA-256 compare, conflicts skipped. Auto-organize dialog:
  rule presets, recursive option, dry-run preview, unique-ified
  moves. All dry-run-first; nothing changes without confirmation.
- **PDF rendering** — own std-only PDF renderer (`render::pdf`):
  xref tables/streams, object streams, Flate/LZW/ASCII85/RunLength
  filters, content-stream paths/clipping/colors/alpha, text with
  embedded TrueType and Base-14 system substitution (WinAnsi,
  Differences, ToUnicode, CID Identity-H), image/form XObjects and
  inline images. First page shows in preview, Quick Look, and
  gallery. Encrypted PDFs, Type3/CFF fonts, shadings, and
  CCITT/JBIG2/JPX images are not rendered yet.
- **Wasm plugin runtime** — own std-only WebAssembly interpreter
  (`ui::wasm`: MVP + sign-extension/multi-value/bulk-memory/
  saturating-truncation, fuel-budgeted, bounds-checked) and a
  capability-checked host ABI (`ui::plugin_wasm`: log, notify,
  selected files, current folder, read-dir, clipboard, open,
  refresh). Plugins are discovered from the config directory's
  `plugins/` folder (optional `grants.toml` restricts permissions),
  their commands appear in the command palette, and **Reload
  Plugins** rescans without restarting. Example plugin in
  `examples/hello-plugin/`; ABI documented in `docs/PLUGINS.md`.
- Shell integration (Settings → System, all off by default,
  fully reversible; headless `--register-shell` /
  `--set-default` / `--unregister-shell` / `--shell-status`).
  The app now honors command-line paths: folders open as tabs,
  `--select <file>` opens the parent with the file selected,
  `--new-window`, `--help`, `--version`. Linux: generated
  `.desktop` entry with desktop actions, default-file-manager
  registration via `mimeapps.list` (other entries preserved,
  removal only if still ours), and "Open in CrabbyFiles"
  context menus for Nautilus (script), Dolphin (KIO service
  menu), and Nemo (action); `install.sh --context-menus`
  installs the same statically. Windows (type-checked for
  `x86_64-pc-windows-gnu`, registry plan unit-tested, **not yet
  runtime-tested** — no Windows machine in the dev VM):
  per-user HKCU context menus (folder/background/drive/file),
  default-folder-handler via ProgID + Default Programs
  capabilities + per-user open-verb override, thumbnail/preview
  handler registration pointing at a future `crabby_shell.dll`
  (COM skeleton in `platform::windows_com`, `GetThumbnail`
  still `E_NOTIMPL`; Explorer ignores it until the DLL ships),
  known folders via `SHGetKnownFolderPath` for sidebar places,
  Delete to the real Recycle Bin via `SHFileOperationW`, and
  `ShellExecuteW` for open-with-default-app. Details:
  `docs/SHELL_INTEGRATION.md`.
- Update mechanism, crash handler, and session restore. Updates:
  signed release manifest (Ed25519 over canonical JSON, verified
  with our own foundation code — signing added too, checked
  against OpenSSL) fetched over our own TLS 1.3, artifact SHA-256
  + size verified before staging, re-verified and
  executable-magic-checked before replace-on-restart
  (rename-aside + re-exec, `.old` cleanup, rollback on failure).
  Settings → About gains check-on-startup toggle (off by default),
  manifest URL field, and *Check for updates*; command palette
  entry too. Honest state: no update server or release key exists
  yet, so checks report "No update server configured yet
  (pre-release build)"; developers can configure their own via
  Settings or `CRABBY_UPDATE_URL`/`CRABBY_UPDATE_PUBKEY`
  (`docs/UPDATES.md`). Crash handling: panic hook writes a local
  crash log (version, OS/arch, message, location, thread,
  backtrace) under the data folder; the window session is
  snapshotted while running and an unclean exit offers *Restore
  previous session?* at next start. Privacy: no telemetry
  anywhere, documented in `docs/PRIVACY.md` and Settings → About.
- Localization wired into the app: message catalogs for English,
  Spanish, French, German, Russian, Japanese, and Arabic covering the
  main chrome (sidebar/places, toolbar, view switcher, column headers,
  context menus, status bar, Settings, confirm-delete dialog), a
  Language picker in Settings → Appearance (persisted as
  `appearance.language`, applied live; System follows
  `LC_ALL`/`LC_MESSAGES`/`LANG` or the Windows user locale,
  `CRABBY_LANG` overrides), CLDR-pluralized item/selection counts,
  locale-formatted sizes/dates/numbers, and right-to-left layout
  mirroring for Arabic (sidebar/preview swap sides, toolbar/tabs/top
  buttons/breadcrumbs/status/list columns mirror, sidebar text
  right-aligns). Text rendering gained a shaped fallback path:
  Arabic joining forms + bidi reordering and CJK/missing-glyph
  fallback via the text engine's font database (curated candidate
  font files, lazily loaded). Deeper dialogs remain English.
- Full Properties dialog (Alt+Enter / context menu) with General,
  Permissions, Hashes, and Details tabs, replacing the old text
  overlay. General: icon, editable name (rename on Apply), type,
  location, size / size-on-disk with background folder totals and
  file/folder counts, created/modified/accessed dates, link target,
  Hidden / Read-only checkboxes (dotfile rename + owner-write bit on
  Unix, file attributes on Windows). Permissions: owner/group names
  parsed from /etc/passwd and /etc/group, rwx checkboxes for
  owner/group/others plus setuid/setgid/sticky, octal + symbolic
  mode, effective-access summary via access(2); Windows gets
  Hidden/Read-only/System/Archive attribute checkboxes applied with
  SetFileAttributesW (NTFS ACL editing not built yet). Hashes:
  SHA-256 and MD5 (new streaming MD5 in the app) computed on a
  background thread with progress, cancel, copy buttons, and a
  verify-against-known-digest field. Details: MIME guess, embedded
  metadata from the core EXIF/ID3/FLAC/PDF parsers, and library
  tags/rating/label/comment. Pending edits apply together via
  Apply/Enter, Esc discards, Ctrl+1-4 switches tabs, F5 refreshes;
  multi-select shows aggregate size/counts with single-item tabs
  explained. The dialog is in the accessibility tree.
- Archive browsing in the app: double-click ZIP / TAR(.gz/.xz/.bz2/.zst)
  / 7z / single-file gzip/xz/bzip2/zstd to browse it as a virtual
  folder (implicit folders synthesized with aggregated size/count,
  unsafe `..`/drive-letter names hidden, multi-select, nested archives
  open in place, files open via a temp extract, Backspace up / Esc
  close / F5 re-read). Right-click inside: Extract Selected Here
  (Ctrl+E), Extract Selected to `<name>/`, Extract All Here
  (Ctrl+Shift+E), Extract All to `<name>/`. In a normal folder,
  right-click an archive for Open Archive / Extract Here / Extract to
  `<name>/`, and any selection for Compress to ZIP / Compress to
  TAR.GZ (command-palette entries too; unique-ified output names,
  recursive folder collection). Archive rows are in the accessibility
  tree. Limits: whole archive in memory (512 MiB cap), synchronous
  compress/extract, extraction overwrites same-named files, symlink/
  device entries never created, no encrypted archives or RAR.
- Drag-and-drop out to other apps and full selection support in the
  platform layer: X11 XDND drag source (modal pointer grab,
  XdndEnter/Position/Status/Drop/Finished, `text/uri-list` selection
  serving, accept/reject cursor), XDND target now reads
  XdndTypeList and reports real drop coordinates; ICCCM INCR
  incremental clipboard transfers in both directions (large pastes no
  longer truncate); X11 PRIMARY selection. Wayland
  `wl_data_device_manager` clipboard + drag source/target and
  `zwp_primary_selection` primary selection, with pipe transfers.
  The app hands an internal drag off to an external drag when the
  pointer leaves the window (listing and shelf), middle-click pastes
  the primary selection, and copy fills it. Windows drag source
  (OLE) is not implemented yet.
- Content search: the persistent index (format v2, v1 files still
  load) tokenizes small text/code/markdown files into an inverted
  index with token positions. `content:word` and
  `content:"exact phrase"` in Search everywhere rank by match count
  and show a highlighted snippet; camel-case/snake_case sub-words
  are indexed too. Unchanged files reuse stored tokens on
  update/refresh. Saved searches / collections: Ctrl+S in Search
  everywhere persists the query as a sidebar smart folder
  (click to re-run live, ✕ to remove; Documents/Large files/Images
  seeded on first run), stored in `library.toml`.
- Tags/labels/ratings UI: right-click *Tags & Rating…* dialog (7 color
  labels, 0–5 stars, comma-separated tags; multi-select with shared
  prefill), colored dots + stars in list/grid/column/dual views,
  sidebar TAGS section with counts and click-to-filter, persisted via
  the core library sidecar (`library.toml`, portable-aware) and
  following renames. Git status badges (M/A/?/R/D/U pills, folders
  aggregate) from `git status --porcelain -z`, refreshed on
  navigation/F5. Drag shelf (Ctrl+Shift+D): drag items in (bottom edge
  reveals it), collect across folders, select chips, Copy/Move Here,
  drag chips out to copy, external drops onto the panel. Paste
  clipboard as file (Ctrl+Alt+V): X11 `image/png` selection and
  Windows CF_DIB (wrapped as BMP) become `Clipboard Image.*`, text
  becomes `Clipboard.txt`, file lists still paste as files.
- Operations queue: paste, delete-to-trash, and drag-and-drop now run as
  sequential background jobs (core `opqueue`) with a progress dialog
  (overall + per-job bars, pause/resume/cancel per job, Esc hides while
  jobs keep running). Destination conflicts prompt Replace / Skip /
  Keep both with an apply-to-all checkbox (keys R/S/K/A). Optional
  verified copies (Settings → Behavior → Verify copies) SHA-256-check
  every copied file. Completed jobs feed the undo stack: Ctrl+Z /
  Ctrl+Y undo/redo copy, move, trash, and rename.
- Nearby trusted devices (TOFU): accepting a transfer pins the sender's
  static key in a persisted trust store; discovered/incoming devices are
  badged trusted, same-name-different-key raises a key-mismatch warning
  (accept button becomes "Trust new key"), and per-device auto-accept
  (Settings → Nearby, with Remove) skips the prompt. Pairing QR codes
  generated from scratch (core `qr`: byte mode, ECC M, versions 1-10,
  Reed-Solomon, mask penalty evaluation) shown in the nearby dialog
  while receiving. Transfer progress bar with pause/resume (Ctrl+P) and
  cancel for both sending and receiving; cancel removes partial files.
- Network locations browsing: sidebar NETWORK section with saved
  connections and a connect dialog (SMB/WebDAV/FTP/HTTP protocol chips,
  URL + username + masked password, save toggle). Remote folders show
  in a virtual listing (open/download-to-temp, up, delete, new folder,
  paste-to-upload; HTTP autoindex listings are read-only) using the
  core SMB2/WebDAV/FTP/HTTP clients. Saved connections persist in
  `network.toml`; passwords are session-only in memory, never stored.
- Settings window (Ctrl+, / ⚙ button / command palette / context menu)
  with Appearance (Light/Dark/System theme, 8 accent colors, density,
  font size — all applied live to the theme, row heights, and text),
  Behavior (hidden files, confirm-before-delete dialog, single/double
  click to open), Nearby (device name, visibility controlling mDNS
  announcements, receive folder), Index (roots/exclusions with
  reindex; exclusions prune whole subtrees), and About (version,
  paths, license note). Preferences persist in `settings.toml`
  preserving unknown keys. Portable mode: `CRABBY_PORTABLE=1` or
  `portable.txt` beside the executable keeps config + data in
  `crabbyfiles-data/` beside it.
- Column (Miller) view and gallery view, completing a four-view switcher
  (List/Grid/Columns/Gallery in the top bar, Ctrl+1…4, context menu, and
  command palette; persisted in settings). Columns show the ancestor
  chain with single-click drill-in, ←/→ navigation, per-column scrolling,
  and a preview column for the selected file. Gallery shows a large
  preview (image/text/icon) with caption and counter over a thumbnail
  filmstrip; ←/→, edge chevrons, wheel, and tile clicks browse.
- Embedded terminal pane (Ctrl+`): a real PTY (`forkpty`) running
  `$SHELL` in the current folder, own ANSI/VT parser (SGR incl.
  256-color/RGB, cursor movement, erase, scroll regions, alternate
  screen, OSC title), 2,000-line scrollback, resize via TIOCSWINSZ,
  restart/close controls. Linux only; other platforms show an honest
  unavailable message.
- AT-SPI runtime (`ui::atspi_server` + `platform::dbus_client`): D-Bus
  client connection (address parsing, SASL EXTERNAL, Hello, method
  calls; tested against a real `dbus-daemon`), a11y-bus discovery via
  `org.a11y.Bus.GetAddress`, registry `Socket.Embed`, and a server
  thread serving the live accessibility tree over
  Accessible/Component/Application/Cache + Properties, with focus
  signals and reconnect backoff. App publishes a tree snapshot on
  every redraw (`CRABBY_A11Y_DISABLE` opts out). Not yet verified with
  Orca/Accerciser; Action/Text/Value/Selection not yet implemented or
  advertised. See `docs/ACCESSIBILITY.md`.
- Persistent search index (`core::index`): crawls home in a background
  thread, stores path/size/mtime/kind + computed folder sizes in our own
  CRC-checked binary format, incremental mtime-pruned updates (full
  refresh when stale), Everything-style operators. App: Ctrl+Shift+F
  global search overlay with results, index status in the status bar,
  command-palette entry.
- Nearby sharing encryption (protocol v2): Noise-style XXpsk0 handshake
  (X25519 static + ephemeral keys, PIN stretched and mixed as PSK,
  transcript-hash binding), ChaCha20-Poly1305 encrypted frames with
  counter nonces, persisted device identity with stable fingerprint.
  Plaintext v1 peers are rejected.
- Release/packaging slice: Linux desktop entry + per-user install script,
  Windows Inno Setup script + installer notes, macOS notes, original icon
  (SVG + stdlib PNG generator), user guide, architecture doc, release
  checklist, this changelog.

## [0.1.0] - 2026-12-13

First complete development pass, spec-driven, in phase commits:

### Added
- **phase-0** — Project founded: full product blueprint, researched feature
  catalogue, phased plan, work tracker, no-dependencies ADR.
- **phase-1..4** — Engine crates, std-only: foundation (geometry/color),
  platform (Linux X11 window/events/present via libX11 FFI), render (CPU
  anti-aliased painter), text (TrueType parse/rasterize/segment), ui
  (layout/widgets/theme/virtual list), core (enumeration, ops with
  progress/cancel/undo, batch rename, duplicates, search index, async
  loader), and the first app shell window. 84 tests, 413 KiB binary,
  ~11 MiB idle RSS.
- **phase-3/5/6** — Context menus, tabs, dialogs, animation, accessibility
  tree; X11 clipboard + XDND drag-and-drop + cursor shapes; ZIP archives
  with own inflate/deflate/CRC32 (zip-slip safe); nearby-sharing protocol
  (mDNS discovery, PIN pairing, SHA-256-verified TCP transfer). 111 tests.
- **phase-3/4/6** — Full app integration: live search, address editing,
  multi-select, copy/cut/paste, trash, F2 rename, grid view, sortable
  headers, history, tabs; image codecs (PNG/BMP/PPM) + thumbnails; crypto
  (X25519, ChaCha20-Poly1305, HKDF, RFC vectors); TOML-subset config.
  126 tests.
- **phase-2/5/6** — Windows Win32 backend (compiles for windows-gnu),
  Wayland wire codec; preview/metadata (EXIF/ID3/FLAC/PDF/text/hex),
  freedesktop trash, inotify watcher; text shaping (GSUB/GPOS), bidi,
  line breaking. 163 tests.
- **phase-3/4/6/7** — Preview pane, Quick Look, dark mode (persisted), dual
  pane, breadcrumbs, command palette, batch-rename dialog, duplicates view,
  disk treemap, nearby-share dialog; FTP/WebDAV/HTTP clients; i18n; plugin
  API. 185 tests.
- **phase-6/7** — TLS 1.3 core (RFC 8448 vectors) + X.509 parser/hostname
  verification; library (tags/ratings/comments, collections, session,
  recents/favorites, folder compare/sync, auto-organize); parser fuzzing.
  207 tests.
