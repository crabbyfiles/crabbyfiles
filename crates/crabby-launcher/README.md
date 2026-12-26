# Crabby Launcher

Standalone Start menu and suite app registry for the Crabby
suite: every Crabby app plus discovered installed apps, with
pinned / recent / frequent sections, categories, ranked
search, shell-free launching, and a customizable Start style
(Windows, Linux, or Crabby crab) — on the shared Crabby UI
engine (own platform/render/text/theme crates, pure Rust, no
frameworks, no webview, no new dependencies, no emojis; icons
are drawn vector glyphs).

The crate is intentionally standalone for now: it carries its
own empty `[workspace]` table so it builds without touching
the root workspace. Suite integration only needs to add
`crates/crabby-launcher` to the root members list (and drop
that table and this crate's `Cargo.lock`).

## Run

```sh
cargo run --manifest-path crates/crabby-launcher/Cargo.toml
cargo run --manifest-path crates/crabby-launcher/Cargo.toml -- --demo
cargo run --manifest-path crates/crabby-launcher/Cargo.toml -- --style crabby
cargo run --manifest-path crates/crabby-launcher/Cargo.toml -- --store ~/launcher.crabby
cargo run --manifest-path crates/crabby-launcher/Cargo.toml -- --theme glass --style windows --render out.png
```

Pins, usage history and the Start style persist only with
`--store PATH` (atomic write-temp-then-rename).

## Start styles

The default follows the host convention: Windows style on
Windows, Linux style elsewhere. The Crabby style is an
explicit choice. All three switch live in the window (toolbar
segmented control or F1/F2/F3) and share one registry:

- **Windows** — four-pane Start button; Pinned tile grid,
  Recommended (recent) list, alphabetical All apps list.
- **Linux** — app-grid Start button; category sidebar
  (Home/Pinned/Recent/Frequent + categories with counts) and
  an app grid.
- **Crabby** — crab Start button; hero band with suite
  counts, Pinned grid, Frequent row.

Search text overrides the section in every style; section
chips (Home, Pinned, Recent, Frequent, categories) filter the
grid. The detail strip shows the selected app's category,
source, description, exact command line, Pin/Unpin and
Launch. The taskbar strip previews the Start button glyph and
pinned icons; the Start button opens/closes the menu.

Keys: type to search, Enter launches the selection, arrows
move the selection, Esc clears the search (then closes the
menu), Tab cycles sections, F1/F2/F3 switch Start style.

## Registry and discovery

- **Suite catalog** (`registry`): all 28 known suite apps —
  CrabbyFiles, Task Manager, Terminal, Text Editor, Image
  Viewer, Browser, Mail, Calendar, Notes, Media, PDF Reader,
  Archive, Backup, Store, Device Manager, Disk Management,
  Event Viewer, Services, Firewall, Security Center,
  Recovery, Calculator, Clock, Paint, Clipboard, Settings
  (a Crabby Shell view, labelled as such), Crabby Shell and
  the Launcher itself. A completeness test pins the catalog
  against that known list.
- **Linux discovery** (`discover`): real scan of the XDG
  application directories; `.desktop` parsing with field-code
  removal, `NoDisplay`/`Hidden` handling, category mapping
  and `Terminal=true` support.
- **Windows discovery** (`discover` + `lnk`): Start Menu
  program folders from `APPDATA` / `ProgramData`. `.url`
  shortcuts and exported `.shortcut` fixtures are parsed for
  their target, and binary `.lnk` files are parsed with a
  pure-Rust Shell Link parser (header/CLSID validation,
  LinkInfo local/network target, StringData relative path /
  working directory / arguments / icon location, Unicode and
  ANSI forms; every offset bounds-checked, sizes capped,
  malformed files refused rather than guessed). Parsed
  entries show their real target in the detail strip and are
  launchable only when the shell-free spawner can run it
  directly (a local `.exe`/`.com`, environment variables
  expanded, relative paths resolved against the shortcut's
  folder, working directory honoured via `current_dir`).

Discovered entries never shadow a suite app of the same name.

## Launching

`launch::plan_for` validates an entry into an argv plan
(program + args, optional extras) and `launch::execute`
spawns it directly with `std::process::Command`. There is no
shell in the path, so metacharacters are inert data. Plans
refuse non-launchable entries, URL targets, and shell
programs carrying a command payload (`sh -c`, `cmd /c`, …).
Terminal apps wrap in `$TERMINAL -e` when set. In `--demo`
mode launches are dry runs that show the exact argv.

## Honest limits

- Binary `.lnk` targets **are parsed**, but only plain local
  programs launch from here. Document/folder, batch and
  installer targets, network-share targets, protocol targets,
  `RunAsUser` (elevation) shortcuts, advertised MSI
  (`HasDarwinID`) shortcuts and targets with unset environment
  variables are shown with their parsed target and the reason
  they are not spawned. ID-list-only shortcuts (no stored
  path) and malformed/oversized `.lnk` files are listed by
  name only. ANSI shortcut strings are decoded as
  Windows-1252 (the file does not record its code page), and
  ExtraData blocks are not decoded; the icon location is
  shown as text, not loaded as the app's icon.
- URL shortcuts open through the OS URL handler; the
  launcher does not spawn them directly.
- Discovered-app icons are category-tinted glyphs (or an
  initial letter), not the app's own icon file.
- The agent API is a library facade with permissions,
  confirmation and audit; it is not a network endpoint until
  a suite agent bus with caller authentication exists.

## Core (`src/lib.rs`)

- `registry` — suite catalog, categories, pinned/recent/
  frequent, ranked multi-token search.
- `discover` — `.desktop` and Start Menu parsing/discovery,
  demo fixtures parsed through the real parsers.
- `lnk` — defensive pure-Rust Shell Link (`.lnk`) binary
  parser; synthetic fixtures are built byte by byte in tests.
- `launch` — shell-free launch plans and executor.
- `persist` — Start style + pins + usage store, atomic save.
- `agent` — semantic facade: list/search/pinned/recent/
  frequent reads, launch (returns the argv plan) and pin
  behind permissions + confirmation, audit trail.
- `png` — dependency-free PNG writer for screenshot QA.

## Tests

```sh
cargo test --manifest-path crates/crabby-launcher/Cargo.toml
```

## UI overhaul (shared AppPalette)

Deep navy rail (small crab mark, coral-active sections with
counts, source list at the foot; collapses to section chips
below 1100px), command pill (accent dot cycling
coral/teal/navy, Light/Dark/Glass, Refresh re-discovers
installed apps live and honestly reports frozen demo data),
search + Start-style toolbar, navy taskbar preview strip and
footer status pill. All colours resolve from the shared
`AppPalette` (no local fork); density, FramePacer and
DamageSet hover damage are picked up from the shared UI
library, with `PendingRedraw` hoisted so hover can never
lose a full redraw. Registry lists (pinned/all/suggested/
discovered/frequent/categories/filtered) are cached per
generation instead of re-sorting/re-searching per frame.
Screenshot QA: `CRABBY_LAUNCHER_RENDER_SIZE=WxH`,
`CRABBY_LAUNCHER_STATE=empty|error|loading|dialog`
(render-only; dialog arms the launch confirmation and never
launches), `CRABBY_LAUNCHER_ACCENT=coral|teal|navy`.
Screenshots in `screenshots/` are real `--render --demo`
frames (demo labelled in-frame). Accent choice is not
persisted; loading is render-QA only (discovery is
synchronous).
