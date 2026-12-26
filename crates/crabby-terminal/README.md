# Crabby Terminal

Standalone tabbed terminal on the Crabby UI engine (own
platform/render/text/theme crates, no frameworks, no new
dependencies). Phase 3 of the Crabby suite roadmap, built isolated
from CrabbyFiles so it can ship as its own utility.

![Crabby Terminal](../../docs/screenshot-crabby-terminal.png)

## Profiles

Every tab is **PowerShell** or **bash**, on every OS:

| Profile | Windows | Linux/macOS |
|---|---|---|
| PowerShell | `pwsh.exe` → `powershell.exe` | `pwsh` → `powershell` |
| bash | Git Bash → `bash.exe` → `wsl.exe` | `/bin/bash` → `/usr/bin/bash` → `bash` |

Default tab: PowerShell on Windows, bash elsewhere. A profile that
is not installed opens a tab explaining that (hollow status dot) —
it never silently substitutes another shell.

## Use

```sh
cargo run -p crabby-terminal -- [--profile powershell|bash] [--cwd DIR] [DIR]
```

Unknown options, a missing option value, an unknown profile
or a second directory argument are errors (exit 2 with
usage), never silently ignored. `--help` prints usage;
`--version` prints the crate version.

- `+ PowerShell` / `+ bash` buttons, `+` for the default profile
- Ctrl+Shift+T new tab · Ctrl+Shift+W close tab · Ctrl+Tab /
  Ctrl+Shift+Tab cycle · Alt+1..9 jump · click tab / × to switch/close.
  At most 64 tabs (each is a live PTY): opening another at the
  cap is refused before spawning, with a status-bar notice, and
  session restore likewise respawns at most 64. When tabs no
  longer fit, they shrink to a 104px minimum and then the tab
  bar windows between earlier/later overflow buttons (hidden
  counts in their accessible names); the `+` button always
  stays reachable and Ctrl+Tab still cycles every tab. OSC
  titles are sanitized at the display boundary (controls, bidi
  overrides/isolates, zero-width marks stripped, whitespace
  collapsed, 128-char cap) for the tab label, accessible
  names, pane headers and the OS window title, which follows
  the focused pane.
- **Tab lifecycle** (Leap-2): Ctrl+Shift+U reopens the most
  recently closed tab at its old index (16 remembered; fresh
  shell in the saved directory with its custom name — process
  and scrollback are not restored and the notice says so),
  Ctrl+Shift+D duplicates the focused pane as a new tab after
  the active one (same profile/directory, fresh shell, custom
  name not inherited), and Ctrl+Shift+R or double-clicking a
  tab renames it: a custom name OSC titles no longer override,
  empty clears it, and it persists in the session file
  (`custom-title` records older builds safely skip). A
  background tab that produces output (or rings a standalone
  BEL — OSC terminators and graphics payloads do not count)
  after its startup grace window shows an activity/bell badge
  on its tab and in its accessible name until visited.
- Shift+PageUp/Down and mouse wheel scroll scrollback (2,000 lines)
- Ctrl+Shift+F find in scrollback + live screen: smart-case by
  default (lowercase query = case-insensitive), Aa toggle /
  Alt+C cycles smart → match case → ignore case, W toggle /
  Alt+W matches whole words only (underscore/digits count as
  word characters), all matches highlighted, current match in
  Crabby orange, Enter/Shift+Enter/F3 step with wrap, `n of m`
  count, Esc closes; matches refresh as output streams without
  yanking the view. **Regex find** (`src/regex.rs`, `.*` toggle
  / Alt+R): a hand-rolled Thompson-NFA (Pike VM) engine — no
  backtracking, so `(a+)+$` cannot hang the find bar — with
  classes/POSIX classes, alternation, groups, greedy/lazy and
  counted repeats, anchors, `\b`, and `(?i)` flags. The case
  and whole-word toggles still apply (smart case keys off
  uppercase literals); empty matches are skipped; a pattern
  that cannot compile (backreferences, look-around and
  possessive quantifiers are honestly refused) shows its error
  in the find card instead of "No results". Pattern/repeat/
  compiled-size caps bound hostile input.
- Ctrl+Shift+L cycles Light/Dark/Glass chrome (the pane stays a
  dark terminal surface in every theme, like Windows Terminal).
  The choice is persisted in the session file and restored on
  start (the `CRABBY_TERMINAL_THEME` QA override wins when set).
  Chrome is the unified Crabby system shared with Paint/Text
  Editor: navy tab/status bands with an 18px crab mark, a
  floating command pill (split/settings/profile launchers),
  the pane as a rounded clipped card on the canvas surround,
  and dialogs opaque in Glass. The accent family
  (`appearance.accent` in the shared Crabby settings;
  `CRABBY_TERMINAL_ACCENT=coral|teal|navy|#rrggbb` QA
  override) and the shared density settings recolor/resize
  the chrome; a loaded `colors.conf` scheme still owns the
  pane. Screenshot QA: `CRABBY_TERMINAL_RENDER=out.png`
  (PNG via the shared encoder, PPM otherwise) with
  `CRABBY_TERMINAL_RENDER_SIZE=2560x1440`; the set in
  `screenshots/` is Light/Dark/Glass at desktop/laptop.
- **Selection + clipboard** (`src/selection.rs`): drag to select
  (stream selection over scrollback + live screen, highlight in
  the pane), **Alt+drag selects a rectangular block** — the same
  column span on every line, for lifting one column out of
  tabular output; short lines extract as empty rows so the
  rectangle's line count and alignment survive, and the status
  bar reports the block's lines × columns on release and on
  copy. Triple-click selects the whole line. Double-click selects a word/path/flag (POSIX and
  Windows paths, `user@host:path`, `--flag=value`, `$HOME/bin`;
  trailing sentence `.`/`:` trimmed), Ctrl+Shift+C copies to
  the OS clipboard, Ctrl+Shift+V pastes. Copy extraction is
  bounded (lines/columns/bytes caps far above grid size) so
  hostile coordinates cannot allocate without limit, and a
  paste warning fires for any newline that would submit a
  non-blank line, including a single trailing one.
  **Bracketed paste** (DECSET/DECRST 2004, tracked per pane by
  the VT grid): when the foreground program enabled it, the
  paste is wrapped in `ESC[200~` … `ESC[201~` so it is inserted
  literally — a multi-line paste does not run — and any
  embedded paste terminator in the clipboard is stripped so it
  cannot close the bracket early and have the rest executed as
  typing. With the mode off, paste is the safe plain fallback:
  control characters (incl. ESC) are stripped and newlines
  become Enter, with a status-bar warning when a multi-line
  paste will run command lines. A plain click only focuses
  the pane.
- **Ctrl+click opens links**: http/https in the browser, e-mail
  as mailto:, file paths with the OS default app (relative paths
  resolved against the pane's cwd; missing files report in the
  status bar instead of failing silently). Other schemes are
  refused.
- Ctrl+= / Ctrl+- / Ctrl+0 zoom the terminal font (9–28pt,
  clamped); grid, panes and selection follow. The size is
  persisted in the session file (saved on zoom and on close)
  and restored on start. The **Settings** button in the tab
  bar (or Ctrl+,) opens a settings panel with the current
  size and −/+/Reset controls (Esc closes; +/−/0 work while
  it is open) — the same clamp/persist/geometry path as the
  keyboard zoom, with accessible names/roles. The panel also
  carries the theme cycle button (same path as Ctrl+Shift+L);
  both settings persist in the session file, and the panel
  says so honestly.
- **Link detection** (`src/links.rs`): URLs (incl. bare `www.`,
  bracketed IPv6 hosts, bare `host:port/path` dev servers,
  Markdown-embedded links and scp-like git remotes), e-mail
  addresses (incl. `mailto:`) and file paths with `:line:col`
  or MSVC `(line,col)` (compiler errors, Windows drive, UNC
  and relative backslash paths) are underlined in the pane; the
  status bar counts visible links. OSC 8 explicit hyperlinks are
  parsed, and only http/https/mailto/file URIs are considered
  openable. Single-line links only (wrapped URLs are not joined).
- **Shell integration** (`src/shell_integration.rs`): OSC 133
  prompt/command/output/exit marks and OSC 7 cwd are scanned from
  PTY output per pane — gutter dots (green/red/accent) on prompt
  lines, last exit code in the status bar, Ctrl+Up/Down jumps
  between prompts, and the reported cwd follows the shell for
  session restore. Shells without integration simply show none
  of this. Ctrl+Shift+O copies the last finished command's
  output (or the running command's so far) using the OSC 133
  output range, and says so honestly when there are no marks;
  Ctrl+Shift+E exports the focused pane's transcript
  (scrollback + screen, trailing blanks trimmed, 4 MiB cap
  keeping the most recent lines) to a fresh owner-only
  `crabby-terminal-transcript-<unix-seconds>.txt` in the tab's
  directory — never overwriting an existing file. Scrollback
  can contain secrets; the export is plain text by design.
- **Profile import** (`src/profile_import.rs`):
  `crabby-terminal --import-profiles <file>` reads Windows
  Terminal `settings.json` (JSONC), `alacritty.toml` or
  `kitty.conf` (VS Code settings too) and prints importable
  profiles plus what was skipped and why (hidden/generated
  profiles, unset shell). The file is untrusted input: reads
  are bounded (4 MiB, regular files only), JSON nesting is
  depth-capped, profile/field counts are capped, and the
  printed report is stripped of control/bidi characters so a
  hostile config cannot inject escapes into your terminal.
- **Session persistence** (`src/persistence.rs`): on by default
  in the per-OS config dir (`~/.config/crabby-terminal/` on
  Linux, `%APPDATA%\CrabbyTerminal\` on Windows,
  `~/Library/Application Support/CrabbyTerminal/` on macOS);
  `CRABBY_TERMINAL_SESSION=<path>` relocates the file and
  `=off` disables it. Tabs/profiles/cwds, the active tab, the
  split layout and the font size are restored on start and
  saved on zoom/theme change/close through the atomic
  owner-only library path (temp file + rename, 0600 on Unix,
  bounded non-regular-refusing load). Layout, directories,
  font and theme only —
  running processes and scrollback cannot survive a restart
  and are not claimed to. Older session files without a
  `font-size` line restore at the default 13pt; out-of-range
  or non-finite sizes are clamped/defaulted.
- **Split panes** (two panes max, honest scope): `Split right` /
  `Split down` buttons or Alt+Shift+= / Alt+Shift+-; the second
  pane is its own PTY session in the active tab's profile. Click a
  pane or Alt+arrows to focus — arrows move only along the split
  axis and never wrap past the edge pane (unfocused pane dims,
  cursor only in the focused pane), drag the divider to resize
  (20–80% clamp; a corrupt/non-finite stored ratio sanitises to an
  even split), wheel scrolls the pane under the cursor, × in the
  pane header or Ctrl+Shift+X closes the pane. Layout model:
  `src/panes.rs` (directional focus, swap-sides mirroring). Tab
  model (`src/tabs.rs`): move/insert keep activation on the same
  tab; close-others/close-to-right return removed tabs in order.
- Real PTY per tab: `forkpty` on Linux/macOS, ConPTY on Windows
  (10 1809+; older Windows reports honestly). Background tabs keep
  draining output. ANSI/VT: SGR 256/RGB, cursor/erase, scroll
  regions, alternate screen, OSC title (sanitized tab label /
  window title follow it; see above).
- **Sixel graphics** (`DCS ... q`, in the shared VT grid so the
  embedded CrabbyFiles pane renders them too): palette
  definitions in RGB and HLS, raster attributes (declared size;
  pixels drawn 1:1, aspect ratio not rescaled), repeat
  introducer, graphics CR/LF bands, P2 transparent/opaque
  background. Images anchor to the line they were printed on,
  scroll into scrollback with the text, are saved/restored with
  the alternate screen, and are erased by ED (row granularity;
  EL and text overwrite do not erase). Cursor moves to the line
  below the image. Bounds: 4 MiB DCS payload (over-cap strings
  are consumed to ST and discarded), images clipped to
  4096x4096 / 2 Mpx, at most 16 placements / 4 Mpx retained
  (oldest evicted).
- **Kitty graphics** (`APC _ G`, same shared grid): transmit
  (`a=t`), transmit+display (`a=T`), place (`a=p`), delete
  (`a=d`, all selectors: all/id/number/range/cursor/cell/
  cell+z/column/row/z; uppercase frees the stored data),
  query (`a=q`); formats RGB (`f=24`), RGBA (`f=32`), PNG
  (`f=100`, own decoder, IHDR checked against the caps
  before decoding); chunked transfers (`m=1`); zlib
  compression (`o=z`, bounded inflate); image ids (`i=`) and
  terminal-assigned ids for image numbers (`I=`), placement
  ids (`p=`, reuse replaces), source rectangle (`x/y/w/h`),
  cell-box sizing (`c`/`r`, one alone preserves aspect),
  in-cell offset (`X`/`Y`), z-index (negative under text),
  cursor policy (`C`), quiet replies (`q=1`/`q=2`), and
  OK/error replies written back to the PTY (also primary/
  secondary DA and DSR, which graphics detection pairs with
  `a=q`). Placements scroll/erase/save with the alternate
  screen exactly like sixel. Bounds: 4 MiB per APC string,
  16 MiB chunked base64 / decoded payload, sixel's
  4096x4096 / 2 Mpx image caps, 32 stored images, shared
  16-placement / 4 Mpx budgets, display boxes up to
  1024x1024 cells. Not supported (honest `ENOTSUPPORTED`
  reply, never silence): file/temp-file/shared-memory
  transmission (`t=f/t/s` — terminal output must not name
  local files to read), Unicode placeholders (`U=1`),
  relative placements, animation (`a=f/a/c`).
- **XTWINOPS reports** (`CSI Ps t`, shared grid): 11 window
  state (not iconified), 14 text-area size in pixels, 16
  cell size in pixels, 18 text-area size in cells, 20/21
  icon label / window title (OSC title, controls stripped).
  Cell pixels are renderer-reported and follow font zoom in
  the standalone terminal (fixed metrics in the embedded
  pane); the PTY winsize pixel fields carry the same
  geometry on Unix (ConPTY has no pixel fields, XTWINOPS
  still answers). Window *manipulation* from program output
  (iconify/move/resize/raise/maximize, title stack) is not
  honoured, and position/whole-screen queries (13/15/19)
  stay silent rather than inventing numbers the grid does
  not know.
- **iTerm2 inline images** (OSC 1337, same shared grid):
  `File=<args>:<base64>` (BEL or ST terminated) and the
  multipart `MultipartFile=` / `FilePart=` / `FileEnd` form
  render on the sixel/kitty placement model (anchor, scroll
  into scrollback, alt-screen save/restore, ED erase, shared
  retention budget). `inline=1` displays; a download request
  (`inline` absent or `0`) is consumed and dropped — terminal
  output never writes a file, and `name=` is never used as a
  path. `width=`/`height=` accept cells (bare number), `Npx`,
  `N%` of the grid, or `auto`; one dimension given preserves
  aspect, both given fit inside the box unless
  `preserveAspectRatio=0` stretches, and an auto image wider
  than the line scales down to fit. `size=` must match the
  decoded payload. Raster formats only — PNG/JPEG/GIF/WebP/
  BMP/Netpbm via the render crate's own decoders (animated
  images show the first frame); PDF/SVG payloads are refused
  rather than handed to those decoders. Bounds: 4 MiB per OSC
  string (other OSCs keep a 512-byte cap), 16 MiB multipart
  base64, header dimensions checked against the shared
  4096x4096 / 2 Mpx caps before decoding. The protocol has
  no reply channel, so malformed/oversized payloads drop
  silently instead of printing.

- **Paste guard** (`src/paste_guard.rs`, Leap-3): clipboard
  text is analysed before the paste notice is shown —
  download-or-encoded-payload piped into a shell, recursive
  forced delete, device writes, fork bombs, an embedded
  bracketed-paste terminator, hidden/bidi unicode, embedded
  controls, auto-submitting lines, `sudo`, permissive
  `chmod`, history tampering. A suspicious paste names the
  pattern in the status bar (`paste warning: downloads piped
  into a shell · runs on paste`) instead of the generic
  multi-line note. The paste itself is still the sanitized
  one; the guard warns, it does not block or rewrite, and its
  heuristics are explainable patterns, not a sandbox.
- **Keybinding profiles** (`src/keybindings.rs`, Leap-3):
  chord parsing/canonicalisation (`shift+ctrl+t` →
  `Ctrl+Shift+T`, aliases like `option`/`cmd`/`pgup`), the
  default binding table mirroring the documented shortcuts
  (test-pinned against drift), conflict detection (duplicate
  chords, redundant entries, bindings that would steal
  shell keys like Ctrl+C), and an `action = chord` override
  parser (`action = none` unbinds) that reports every bad
  line. **Wired**: the event loop dispatches every shortcut
  through this table; `keybindings.conf` beside the session
  file (or `CRABBY_TERMINAL_KEYBINDINGS=<path>|off`) overrides
  chords (`action = chord`, `action = none` unbinds).
  Shell-reserved or colliding overrides are dropped with a
  status-bar report and the default kept, so a bad config
  cannot steal Ctrl+C or leave a chord ambiguous. Actions
  include split-right/down and the bookmark keys below.
- **Scrollback bookmarks + highlight spans**
  (`src/bookmarks.rs`, `src/search.rs`, Leap-3): a bounded,
  sorted bookmark set over absolute lines with sanitized
  labels, strict next/previous navigation with wrap, and
  shift/prune when scrollback drops lines (a bookmark never
  silently re-points at different output). Find matches merge
  into painted highlight spans (touching matches one run,
  current match flagged), with per-line span slicing,
  click-to-match lookup, and a match-density summary for a
  scrollbar strip. **Wired**: Ctrl+Shift+B bookmarks the
  focused pane's cursor/top line (label from the line text),
  Ctrl+Shift+] / Ctrl+Shift+[ jump next/previous with wrap,
  bookmarks paint as amber gutter marks + scrollbar ticks,
  re-anchor when scrollback trims, and count in the status
  bar. Find highlight spans remain library data (the find
  card paints matches directly).
- **Color schemes** (`src/color_scheme.rs`, Leap-3): parse
  `#rgb`/`#rrggbb`/`rgb()` colors and whole `key = color`
  schemes (other terminals' `color0`..`color15` spellings
  accepted, warnings collected, alpha flagged), WCAG
  luminance/contrast, whole-scheme validation at AA 4.5:1 by
  default (foreground, cursor, selection, all 16 ANSI), and
  least-change repair of failing colors by blending toward
  black/white. The built-in dark scheme's dim ANSI black is
  reported as the known failure it is. **Wired**:
  `colors.conf` beside the session file (or
  `CRABBY_TERMINAL_SCHEME=<path>|off`) loads through
  validation — a failing scheme is repaired to pass AA and
  the repair reported, never painted unreadable — and paints
  pane background, selection, cursor, and the 16 ANSI colors
  (grid palette slots remapped; truecolor/256-color program
  colors pass through exact). OSC 10/11 answers follow it.

- **Input/host protocol depth** (Leap-6): an incremental,
  split-chunk-safe mode tracker (`src/input.rs`) runs over
  PTY output per pane, so DEC private modes are actually
  honoured instead of silently ignored: mouse tracking
  (1000/1002/1003) with X10/UTF-8 (1005)/SGR (1006)/urxvt
  (1015)/SGR-pixels (1016) report encodings, focus reporting
  (1004, `CSI I`/`CSI O` only when asked), synchronised
  output (2026, render-deferral state machine with a 1s
  timeout so a dead program cannot freeze the pane),
  alternate-scroll, cursor/keypad application modes, and
  honest DECRQM answers for every tracked mode.
  **Kitty keyboard protocol** (`src/keyboard.rs`): flag
  push/pop/set/query stack (`CSI >`/`<`/`=`/`? … u`, query
  answered), report encoding with event types, alternate
  keys and associated text, functional-key table, strict
  bounded decoding; xterm **modifyOtherKeys** levels 1–2
  with query. `TabSession::send_key` uses the negotiated
  encoding for keys legacy cannot express (Ctrl+I no longer
  collapses to Tab once a program asks); plain text stays
  on the text path, functional keys keep legacy CSI forms,
  and key-release reporting now routes platform release
  events when the program negotiated event types (legacy
  programs never see a fake press). DECCKM application
  cursor keys (SS3) are honoured too.
  **Host OSC** (`src/host_osc.rs`): desktop notifications
  OSC 9 / 777 / 99 (kitty metadata + chunked title/body
  assembly, base64 payloads) sanitised at parse time and
  gated (unfocused-only by default, rate-limited, duplicates
  coalesced) before the window drains them; OSC 9;4
  progress; dynamic colours OSC 4/10/11/12/17/19 with X11
  colour specs, query responses (light/dark detection works)
  and 104/110/111/112 resets; OSC 22 pointer shapes.
  **Accessibility announcements** (`src/announce.rs`): a
  bounded live-region queue with politeness, coalescing
  with repeat counts, polite spacing, expiry and
  escape/bidi sanitising, fed by notifications today and
  ready for bell/command-finished/search events. Window
  **Window wiring done**: mouse press/drag/release/wheel
  (incl. middle/right) route to a pane whose program enabled
  tracking — Shift bypasses for selection, Ctrl+click still
  opens links, Alt+drag still block-selects; wheel falls to
  alternate-scroll cursor keys (1007 + alt screen), then
  scrollback. Focus in/out reports on window and pane focus
  changes. Notifications present in the status bar (tab-
  titled when from a background tab) through the policy
  gate; OSC 9;4 progress paints a bar on the tab and labels
  the status bar; OSC 22 pointer-shape changes are announced
  there; announcer output publishes as a live status
  semantic for the AT bridge. Still external: an OS
  notification-center bridge and a real screen-reader proof
  (no Orca on this VM) — the status bar is the honest
  surface until the platform layer grows one.

## Architecture / honest caveats

- The VT grid/parser is the CrabbyFiles embedded-terminal model,
  included by path (`src/lib.rs`) so there is one implementation
  while this crate stays isolated from the app crate. Follow-up:
  extract it to `crates/terminal-core` shared by both.
- The PTY layer (`src/session.rs`) is profile-aware (program+args),
  adapted from the embedded pane's fixed-shell spawn. Session
  hardening: geometry clamps to 1024x512 cells; PTY output is a
  bounded channel drained at most 1 MiB per poll, so a flooding
  program (`yes`) backpressures instead of growing memory or
  freezing a frame; input queues (4 MiB cap, paste truncated at
  1 MiB) behind a non-blocking Unix master, so typing/pasting
  into a child that stopped reading never stalls the UI
  (Windows ConPTY writes are still blocking — overlapped writer
  is future work). A scrolled-up viewport stays anchored to the
  same lines as output arrives and snaps to the live screen when
  scrollback is cleared; shell-integration marks re-anchor when
  scrollback trims. OSC scanning is linear-time under hostile
  output, carries sequences split across read chunks, and only
  adopts absolute, control-free OSC 7 cwds; OSC titles are
  control-stripped and capped before reaching tab labels.
  On Unix the child environment is built explicitly and
  handed to `execve` (TERM/COLORTERM forced for the child
  only; the app's own environment is never mutated, so
  parallel tab spawns cannot race it), bare program names
  resolve only through absolute PATH entries (a relative
  entry cannot let the tab's cwd choose the shell), a failed
  `chdir` exits instead of exec'ing in the wrong directory,
  and NUL-bearing program/args/cwd are refused. Modified
  keys encode xterm-style (Ctrl+Right = `CSI 1;5C`,
  Alt = ESC prefix); Meta combos stay with the app. A restored
  cwd that no longer exists falls back to its nearest existing
  ancestor instead of silently spawning elsewhere.
- Verified: unit tests (profiles incl. Windows candidate order,
  tab close/cycle semantics, missing-profile tab), a real bash PTY
  round-trip test, `x86_64-pc-windows-gnu` check, headless
  screenshot QA (`CRABBY_TERMINAL_DEMO=1
  CRABBY_TERMINAL_RENDER=out.ppm`). Not yet run on real Windows or
  a real Mac; PowerShell tab verified only in its not-installed
  state on this Linux VM (no `pwsh` here).
- Settings panel: font size, theme, cursor blink, and
  program notifications — all persisted in the session file
  (`cursor-blink off` / `notifications off` lines older
  builds skip) and restored on start; the panel has no inert
  controls. IME preedit paints underlined at the cursor and
  candidate lists surface in the status bar; commit arrives
  as text. Not yet: packaging/installer entry. Chrome is localized en/fr/de/es in
  `src/i18n.rs` (Leap-1): `--locale en|fr|de|es` (unsupported
  exits 2), else `CRABBY_TERMINAL_LOCALE`, `CRABBY_LOCALE`,
  `LC_ALL`, `LANG`. Shell output, profile names and engine
  diagnostics stay as written; native-speaker review owed.
  Standalone identity/manifest: `apps/terminal/app.toml`
  (hand-written long description, no file associations
  claimed, not yet standalone-released). Block selection
  is standalone-terminal only; the embedded CrabbyFiles pane
  still selects linearly. Selection uses absolute line
  coordinates and re-anchors when scrollback trims at its
  2,000-line cap: the highlight stays on the same text, a
  partial trim clamps it to the first retained line (copy then
  returns the retained suffix; a block keeps its column span),
  and it clears only when the whole selection was trimmed
  away. Typing, pasting, or switching tabs still clears it.

## Agent API

`src/agent.rs` is a semantic agent facade (suite pattern:
explicit permissions, confirmation, audit; library only, no
MCP/network transport). Default grant is read-only tab
metadata, plus `health` (counts/posture only — no titles,
paths or output). Screen text/titles/cwd need the separate
`can_read_output` grant on top of `can_read` (audited, counts
only in the audit; control and bidi/zero-width format
characters are stripped from returned titles/cwd/screen
text so hostile output cannot spoof the host). Opening a shell tab or
running a program needs the separate `can_execute` grant
plus explicit confirmation on every call, and spawning
refuses past 64 tabs; `run_argv` spawns one program directly
with an argv array (on Unix a bare name is pinned to the
executable PATH entry checked) — there is no shell-string or
keystroke-input verb, and shells/interpreters/exec-wrappers
(including `.com`/script-extension and versioned spellings)
are refused as the program. The audit trail is bounded at
1024 entries with a dropped count. `search_tab` (Leap-3)
searches a tab's scrollback + screen with the find bar's
engine (regex included) under the same output grant: bounded
hits with sanitized line text, total match count, query and
matched text never in the audit, bad patterns and over-long
queries as audited errors. See `actions()` for the
full catalog, including honestly unavailable verbs.
