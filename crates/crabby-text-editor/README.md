# Crabby Text Editor

Standalone tabbed editor on the Crabby UI engine (own
platform/render/text/theme crates, pure Rust, no frameworks,
no webview). Syntax highlighting, find/replace (plain and regex), undo/redo,
Ctrl+G go-to-line (`42` or `42:7`, clamped, with a toolbar
button), soft word wrap (Alt+Z), a Ctrl+Shift+P command palette,
Light/Dark/Glass themes (Theme button cycles all three);
the library half (`src/lib.rs`) is pure logic, unit-tested
headlessly, and `src/main.rs` is presentation + input.

```sh
cargo run -p crabby-text-editor -- [--locale en|es|fr|de] [FILE...]
```

- **Outline sidebar** (toolbar `Outline`, Ctrl+Shift+O): lexical
  symbol list — functions/types/impls/statics/consts (Rust),
  def/class/constants/lambdas (Python), function/class/
  interface/type/arrow consts and class methods (JS/TS), Go
  funcs/types/consts/vars, C/C++ functions (definitions and
  prototypes) and types, shell functions, Markdown headings
  (ATX + setext; fenced code and front matter skipped), TOML/
  YAML/JSON sections, CSS selectors and at-rule blocks, HTML
  title/headings and id landmarks. Comment lines never
  outline. Kind badge + line number per row, current symbol
  highlighted, click to jump, wheel scrolls. Line-shape
  based, not a parser — labelled as such in the UI. Bounded
  for hostile files: at most 8192 items, names sanitised
  (controls/bidi/zero-width stripped) and capped at 256
  chars, each line scanned only up to 8 KiB.
- **Minimap strip**: whole-file density bars (code/comment/heading
  colours), viewport box and caret marker; click or drag to scroll.
  Model: `src/outline.rs` (`Document::outline`, `minimap_rows`).
- Themes cycle Light → Dark → Glass (`Theme` button,
  `CRABBY_EDIT_THEME=light|dark|glass`). Unified Crabby
  look: navy tab/status chrome and outline rail, coral
  accent, teal secondary marks, floating command pill,
  small crab mark. Tokens resolve from the shared
  `crabby-suite-ui` AppPalette/density scale (`src/theme.rs`);
  accent is customizable via the shared `appearance.accent`
  setting, `--accent #rrggbb`, or
  `CRABBY_TEXT_EDITOR_ACCENT`. Glass keeps only chrome
  translucent — text surface and dialogs stay opaque.
  Screenshots: `screenshots/` (Light/Dark/Glass, desktop
  2560×1440 + laptop 1366×768); regenerate headlessly with
  `CRABBY_EDIT_DEMO=1 CRABBY_EDIT_THEME=<theme>
  CRABBY_EDIT_RENDER_SIZE=<WxH> CRABBY_EDIT_RENDER=out.png`
  plus `CRABBY_EDIT_RENDER_STATE=` for named states.
- **Multi-cursor** (`src/multicursor.rs`): Ctrl+Shift+D adds the
  next occurrence of the selection/word (wrapping; occurrences
  overlapping an existing selection are skipped), Ctrl+Shift+L
  selects all occurrences (adjacent occurrences stay separate
  selections), Ctrl+Alt+Up/Down adds a cursor above/below (a
  single-line selection spawns one over the same columns),
  Alt+click adds a caret (on a selection edge it merges into
  that selection), Esc collapses to the primary selection.
  Typing, Enter, Backspace/Delete and Left/Right/Up/Down apply
  at every cursor as one undo step — typed characters coalesce
  like single-cursor typing, vertical movement keeps per-cursor
  goal columns and steps over collapsed folds, and the primary
  cursor keeps its identity across edits. Extra
  selections/carets are painted and the status bar shows the
  cursor count. Occurrence search accepts multi-line
  selections (overlapping candidates skipped), movement and
  Backspace/Delete are grapheme-cluster-wise, and Enter
  copies each cursor line's indent (plus a level after
  `{`/`[`/`(`/`:`) like single-cursor Enter. Limit:
  primary-only jumps (Home/End, word move, PageUp/Down, Ctrl+A)
  drop the extra cursors instead of editing at stale offsets.
- **Code folding** (`src/folding.rs`): bracket blocks (`{}`,
  `[]`, `()`; strings/comments skipped, mismatched closers
  recover), comment blocks (runs of 3+ line comments, `/* … */`,
  `<!-- … -->`, Python docstrings), HTML/XML tag blocks (void
  elements skipped, quoted attributes honoured),
  Python/YAML/plain-text indentation (tab = 4 columns),
  Markdown headings (fenced code excluded), region markers
  (`#region`, `// region`, `<!-- #region -->`, `-- region`, …)
  and vim `{{{`/`}}}` markers.
  Ctrl+Shift+[ folds at the caret, Ctrl+Shift+] unfolds,
  Ctrl+Alt+[ / ] fold/unfold all, Ctrl+K chord (Ctrl+0 fold all,
  Ctrl+J unfold all, Ctrl+1–5 fold level, Ctrl+[ / ] recursive),
  gutter chevrons toggle, folded blocks show a `+N lines` chip.
  Fold state is per tab/file and persists in the session
  (remembered per path after closing, re-anchored by start-line
  fingerprint when lines move). Vertical caret movement steps
  over folded lines (selections still span hidden text); find,
  go-to-line and outline jumps unfold ancestors, and find /
  replace-all report how many matches sit in folded blocks
  instead of acting on them silently. Lexical, not a parser. The
  module also carries the minimap viewport/click mapping.
- **Snippets** (`src/snippets.rs`, `src/snippet_regex.rs`):
  VS Code body syntax (`$1`, `${1:default}` incl. nested
  placeholders, `${1|a,b|}` choices with `\,`/`\|` escapes,
  mirrors pre-filled with the placeholder's initial value,
  `$0`, `$TM_FILENAME`-style variables with defaults, escapes)
  and regex transforms (`${1/regex/format/flags}`,
  `${VAR/…/}`) on our own bounded Pike-VM regex subset —
  capture references, case modifiers, conditionals, inline
  `(?i)` flags; no lookahead/backreferences. A malformed or
  unsupported construct is kept literal with a warning, never
  mangled; body/expansion/tabstop/warning counts are capped so
  a hostile snippet pack cannot hang or flood the editor.
  Expansion is one-shot: mirrors and transforms use the
  placeholder's initial value and do not re-evaluate live
  while typing. Multi-line bodies re-indent to the caret line,
  tabstops shifted to match. Built-ins per language;
  type a prefix (`fn`, `impl`, `for`, `test`, `def`, …) and
  press Tab, then Tab through placeholders (mirrors are one
  stop, not visited per occurrence).
- **Encoding + line endings** (`src/encoding.rs`): BOM detection
  for UTF-8/UTF-16LE/BE/UTF-32LE/BE, BOM-less UTF-32/UTF-16
  NUL-pattern heuristics (short and truncated files included),
  mostly-valid UTF-8 with a few damaged bytes decoded as UTF-8
  with the damage flagged rather than whole-file Windows-1252
  mojibake, Windows-1252 fallback for legacy files (CJK
  encodings are not guessed). The detected encoding — including
  BOM *absence* — and LF/CRLF/CR ending are shown in the status
  bar and preserved on save: a UTF-16LE PowerShell script stays
  UTF-16LE+BOM and a BOM-less UTF-16 file does not gain a BOM.
  Repaired bytes (invalid sequences, unpaired surrogates,
  truncated final units) and unrepresentable characters are
  reported, never silent.

- **Session + recovery** (`src/session.rs`): theme, font size,
  outline visibility, open tabs (path, caret, scroll), recent
  files and the unsaved text of dirty tabs are kept in a
  per-user session file (atomic tmp+rename writes, refreshed
  every 10s while running and on quit) and restored on launch —
  a crash or accidental quit recovers unsaved buffers, clearly
  labelled "not yet saved to disk" (recovery is not autosave;
  the file on disk changes only when you save). Recovery copies
  cap at 2 MiB per tab and 16 MiB in total, tabs at 128, and
  the session file itself at 40 MiB in both directions, so a
  crafted or runaway file cannot make restore allocate or
  reopen files without bound. Control characters are escaped
  in the file, non-UTF-8 Unix paths round-trip losslessly, and
  only absolute config/home roots are honoured for the default
  location. `SessionState::save_to`/`load_from` provide an
  atomic owner-only (0600 on Unix) write and a capped read,
  and the GUI writes through `save_to`, so the session file
  is owner-only end to end. Tabs restore
  only when no files are
  named on the command line; settings/recent always restore.
  `CRABBY_EDIT_SESSION=<path>` relocates the file,
  `CRABBY_EDIT_SESSION=off` disables persistence. Collapsed folds
  restore per tab and per file path. The global find-bar state
  (open, query, replacement, case/whole-word options, and the
  current match when its offset is still a match in the restored
  tab) also restores — note that puts the search query and
  replacement text on disk in the per-user session file, where
  they can outlive the tab they were searched in (the same file
  already holds unsaved buffer text; `CRABBY_EDIT_SESSION=off`
  disables all persistence). Multi-cursor selection sets restore per tab (capped,
offsets clamped to the restored text). Undo history is
not restored.
- **Regex find/replace** (`.*` toggle in the find bar): the
  snippet-transform Pike-VM subset (no lookahead/backreferences;
  unsupported constructs are an error in the status bar, never a
  silent literal search). `^`/`$` are line anchors, `.` does not
  cross lines, the case toggle applies, whole-word is ignored.
  Replace expands `$0`/`$&`, `$1`–`$99`, `${name}`, `$$`, `` $` ``
  and `$'`; all expansions are computed before any edit, and
  match/step/expansion caps error honestly instead of hanging.
- **Word wrap** (`src/wrap.rs`, Wrap button / Alt+Z, persisted):
  word-boundary breaks (long words hard-break), tab-aware visual
  columns, segments partition the line exactly so caret/mouse
  mapping is a plain offset. Up/Down (and PageUp/PageDown)
  follow display rows with a preserved visual goal column;
  a short row clamps the landing to its end with upstream
  caret affinity, so the row's visual end is a real caret
  position and no wrapped position is skipped. Home/End go
  to the row edge first (End shows at the row end), clicks
  clamp to the clicked row, horizontal scrolling is off
  while wrap is on, and the scroll position tracks the
  segment within the first line so a line wrapping taller
  than the viewport scrolls its later rows into view (wheel
  scrolling still jumps by lines, not rows; multi-cursor
  Up/Down still moves by logical line).
- **Command palette** (Ctrl+Shift+P): subsequence-filtered
  command list (Up/Down/Enter/Esc, clickable, a11y-named rows)
  over sort lines asc/desc, join lines, move lines
  (Ctrl+Shift+Up/Down), upper/lower/title case, trim trailing
  whitespace, ensure final newline, go to matching bracket
  (Ctrl+Shift+\\; the pair is also boxed at the caret, strings
  and comments skipped), detected-indentation report, fold/
  unfold all, save all (Ctrl+Alt+S) and the existing actions.
  Every command is one undo step and a no-op command takes no
  undo step and does not dirty the buffer. The status bar shows
  detected indentation (tabs / N spaces / mixed) and wrap/regex
  state. Highlight spans, find matches, outline count and the
  matching bracket are cached by text hash, not recomputed per
  frame.
- **Selection & line transforms** (`src/transforms.rs`):
  Ctrl+Delete deletes the word after the caret (mirroring
  Ctrl+Backspace), Ctrl+L selects the line including its
  newline and extends a line at a time on repeat, and
  Shift+Alt+Right expands the selection outward — word →
  string content → string with quotes → bracket interior →
  brackets included → line(s) → paragraph → whole document
  (lexical, strings/comments masked), and Shift+Alt+Left
  shrinks back down the exact ladder the expansions climbed
  (the ladder is keyed to the text it was computed on, so
  editing or clicking away makes shrink refuse instead of
  selecting stale offsets). The command palette gains
  reverse lines, remove duplicate lines (first occurrence
  kept, exact match, blank lines dedupe like any other),
  convert indentation to spaces/tabs (leading whitespace of
  non-blank lines only, visual column preserved at the
  detected tab width, interior whitespace untouched),
  increment/decrement number (decimal, fraction and
  `0x`/`0b`/`0o` literals, padding/case preserved, every
  standalone number in a selection; identifier-embedded
  digits like `v2`/`1_000` and version strings like `1.2.3`
  are never touched, oversized tokens are skipped rather
  than rounded) and transpose characters (grapheme clusters
  move whole). Line commands act on the selected lines or
  the whole document, each is one undo step, and a no-op
  takes no undo step and does not dirty the buffer. The
  agent facade exposes the document-scoped forms as
  `reverse_lines`, `remove_duplicate_lines`,
  `convert_indentation`, `adjust_number` (at the caret) and
  `transpose_chars` (control grant + confirmation, audited
  counts only).
- **Save safety** (`src/save.rs`): GUI save, save-as and the
  agent facade share one atomic write (create_new temp in the
  same directory, synced, renamed over the destination;
  permissions preserved with the temp created owner-only when
  overwriting so restricted contents are never briefly
  default-readable, symlinks resolved and their target
  written atomically, dangling symlinks and read-only files
  refused) so a crash or write failure leaves the
  previous file intact. Save-as onto an existing file that is
  not the tab's own path — or onto a file open in another tab —
  needs a second Enter to confirm the overwrite (dangling
  symlinks count as existing); the confirmation is bound to
  the tab and normalized target and is cleared by Esc, path
  edits, tab switches and reopening the card, so a stale
  arming cannot confirm a later save-as. Save-all saves every
  dirty pathed tab and names failures and untitled tabs
  instead of inventing filenames; two dirty buffers on one
  path are refused as a set (left dirty, conflict named)
  rather than last-writer-wins clobbering each other.

- **External changes**: files changed on disk by another program
  are detected (mtime+size, checked every 2s); clean tabs reload
  in place keeping caret/scroll, dirty tabs warn once per change
  and keep your edits (Save overwrites).
- **Language server** (`src/lsp.rs`, opt-in via
  `CRABBY_EDIT_LSP_CMD="rust-analyzer"`; nothing spawned by
  default, no server bundled): diagnostics squiggles + Problems
  panel, Ctrl+Space completion, Ctrl+K Ctrl+I hover, F12 go to
  definition, Shift+F12 find all references (bottom panel with
  file:line + source preview per row, sorted/de-duplicated,
  Up/Down + Enter or click to jump, Esc closes), F2 rename
  symbol (prepareRename when the server offers it, modal prompt
  seeded with the placeholder; the returned WorkspaceEdit —
  `changes` or `documentChanges` — is validated against every
  affected file before any tab changes, closed files open as
  tabs, and every touched tab is left dirty/unsaved, one undo
  step each: rename never writes to disk by itself, and file
  create/rename/delete operations in an edit are refused by
  name), Ctrl+. code actions (quick fix/refactor/source for
  the selection or caret line, diagnostics in range sent as
  context, preferred action preselected, disabled actions
  shown with their reason and refused; the picked action's
  edit is validated like rename and lands in dirty tabs,
  then its command runs via `workspace/executeCommand` when
  the server offered it; code-action resolve is not
  advertised, so edits/commands must come back inline),
  semantic tokens (full-document, server legend remapped
  onto the standard types/modifiers, non-standard types
  dropped, painted over the lexical highlighting and
  refreshed debounced 600 ms after edits stop; stale tokens
  never paint over changed text), Shift+Alt+F format
  selection/document as one undo step. Document sync
  follows the server's declared kind:
  incremental servers (`textDocumentSync.change: 2`, static or
  dynamically registered) get single range edits computed by
  prefix/suffix diff, full-sync servers get the whole
  document, and sync-none servers get no change events. Only
  capabilities the server actually offers are used;
  code-action resolve and semantic-token range/delta
  requests are not implemented and not advertised.

- **Chrome i18n** (`src/strings.rs`): toolbar, find/replace
  card, command palette, path/go-to/rename cards,
  outline/problems/references panels, empty state and fixed
  status-bar labels in en/es/fr/de. Precedence `--locale` >
  `CRABBY_EDIT_LOCALE` > `CRABBY_LOCALE` > `CRABBY_LANG` >
  `LC_ALL` > `LANG` > en; regional tags (`fr_FR.UTF-8`)
  accepted, an invalid/missing `--locale` exits 2, env
  values are lenient. Status messages, document content and
  language names stay untranslated; native-speaker review
  is still owed. `CRABBY_EDIT_RENDER_STATE=locale-fr` renders
  the French demo scene for screenshot QA.
- **Modal keymaps, macros, grammar (Leap-9)**
  (`src/keymap.rs`, `src/macros.rs`, `src/grammar.rs`):
  pure-logic models, not yet GUI modes. The keymap planner
  translates Vim sequences (counts, registers, operators
  with motions/text objects, visual, insert, search and
  `:` commands) and Emacs chords (`C-x` prefix, kill/yank,
  `M-x`) into neutral action plans, reporting incomplete
  sequences and unsupported keys honestly; binding tables
  parse from text and are analysed for duplicates and
  prefix shadowing. The macro layer is a recorder state
  machine with coalescing and caps, a `crabby-macro 1`
  text library format, all-or-nothing playback expansion
  (nested invokes, cycle/depth/step guards), a pure
  apply-to-buffer simulator, an Emacs kill ring with
  yank-pop, Vim registers (uppercase appends, read-only
  registers refuse) and dot-repeat. The grammar checker
  is a high-precision heuristic table (article agreement,
  `could of`, pronoun/verb agreement, homophones in clear
  contexts, missing apostrophes, passive voice and
  wordiness as style) with positioned findings and
  suggestions; fenced/inline code is skipped. Agent verbs:
  `keymap_plan` and `macro_plan` (caller-supplied,
  `can_read`) and `grammar_check_tab` (body grant), all
  audited with counts only.
- **Merge, table ops, headings, edit plans (Leap-10)**
  (`src/merge3.rs`, `src/table_ops.rs`, `src/heading_ops.rs`,
  `src/multi_plan.rs`): pure-logic models, not yet GUI
  surfaces. Three-way merge diffs ours/theirs against a
  common base, applies non-overlapping hunks cleanly and
  emits standard conflict markers (optional diff3 base
  section, ours/theirs/union favour policies, shared edge
  lines hoisted out of conflicts). Table ops are the write
  side of CSV/TSV mode: row/column insert/delete/move,
  series fill, gap interpolation, filtering, group-by
  aggregation, pivot, key join, schema inference/validation
  and a spreadsheet formula evaluator (relative/`$`-locked
  refs, ranges, SUM/AVG/MIN/MAX/COUNT/ABS/ROUND/SQRT/IF)
  for computed columns. Heading ops work on Markdown
  structure outside fenced code: GitHub slugs, TOC
  generation/refresh between `<!-- toc -->` markers,
  section extract/move/promote/demote, dotted renumbering
  and structural diagnostics. Multi-cursor edit planning
  previews batch edits without applying them — template
  numbering (`$n`, padded, alpha, roman, case transforms),
  number increment (padding/hex preserved), surround
  toggle, caret alignment, case conversion — with
  validation, atomic apply and offset mapping. Agent verbs
  (all body grant, counts-only audit): `merge3_tabs`,
  `table_schema_tab`, `heading_report_tab`,
  `multi_plan_tab`.
- **Links, annotations, colours, concordance, a11y
  (Leap-11)** (`src/links.rs`, `src/annotations.rs`,
  `src/colors.rs`, `src/concordance.rs`, `src/a11y.rs`):
  pure-logic models, not yet GUI surfaces. The link audit
  extracts inline/image/reference/footnote/autolink/bare
  links outside code and flags undefined or unused
  references, duplicate definitions, unsafe schemes, empty
  targets, missing alt text and malformed percent-escapes,
  with a host census. The annotation index parses
  TODO/FIXME/HACK/BUG/NOTE/XXX markers in comments with
  owner, priority (`p0`–`p3` or bangs) and validated due
  dates, and renders an overdue-first triage list. The
  colour model parses hex/rgb/hsl/named literals (rejecting
  out-of-range components), converts between notations,
  computes WCAG luminance/contrast verdicts, composites
  alpha, scans documents for literals (named colours opt-in)
  and rewrites them to a chosen notation. The concordance
  computes word frequencies with type/hapax stats, n-grams
  that respect sentence boundaries, KWIC lines,
  collocations, dispersion and signed log-likelihood (G²)
  keyness against a reference text. The accessibility model
  verbalizes text at three verbosity levels (punctuation
  names, capital indication, number spelling), builds a
  screen-reader reading order over Markdown blocks, audits
  for missing alt text / vague link text / empty headings /
  shouting paragraphs / headerless tables, and announces
  caret, selection and severity-ordered diagnostics. Agent
  verbs (all body grant, counts-only audit):
  `link_audit_tab`, `annotation_report_tab`,
  `color_scan_tab`, `a11y_audit_tab`.
- **File-size cap**: open, session-restore and external-change
  reload read through a 32 MiB capped reader; a larger file
  is refused whole with an honest status, never truncated
  into a tab (the agent facade keeps its stricter 10 MiB
  open cap).

## Agent API

`src/agent.rs` is a semantic agent facade (suite pattern:
explicit permissions, confirmation, audit; library only, no
MCP/network transport). Default grant is read-only tab
metadata; document bodies and in-document search need the
separate `can_read_body` grant (audited with counts only —
audit details never carry body text, queries or
replacements, and the trail is capped with a dropped-entry
count). Editing is in-memory and undoable under
`can_control`; `replace_all` additionally needs
`can_read_body`, since its match count would otherwise be a
content oracle. Writing to disk needs the separate
`can_save` grant plus explicit confirmation on every call:
saves are atomic (temp file + rename, previous file intact
on failure), save-as never overwrites another existing file
(including through a dangling symlink), a save that would
write unrepresentable characters as `?` is refused, and
`rename_file` renames within the file's own directory only.
`format_document` is a conservative whitespace formatter.
`replace_all_regex` (control + body grants, counts-only audit),
`sort_lines`, `trim_trailing_whitespace`, `reverse_lines`,
`remove_duplicate_lines`, `convert_indentation`,
`adjust_number`, `transpose_chars` and `document_stats`
(line/word counts + detected indentation, body grant) cover the
palette commands agents may run; wrap/palette/theme settings
remain user-only.
Tabs, queries, inserts and document growth are capped.
`text_editor.health` is a read-only counts/flags verb (tab,
grant and audit counts, root counts, caps — no titles,
paths or content). Through the bus adapter, in-place
`save` is confined to the host write roots like save-as
and rename, undo snapshots are read with a 4 MiB cap
enforced during the read, and regex errors are generic so
pattern fragments never reach the audit trail or caller.
There is no delete/run/settings verb — see `actions()` for
the full catalog.
