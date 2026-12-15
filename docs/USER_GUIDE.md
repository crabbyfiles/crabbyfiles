# CrabbyFiles — User Guide

CrabbyFiles is a file explorer that looks and behaves the same on Windows
and Linux, so switching systems doesn't mean relearning your file manager.
It is a single self-contained program: pure Rust on our own UI
engine, with audited pure-Rust cryptography — no C, no frameworks,
nothing else to install.

> Status: pre-release (0.1.3). The Linux build is the reference; the Windows
> backend compiles but is still being verified on real hardware. See
> `docs/ARCHITECTURE.md` for an honest status table.

## Getting around

- **Sidebar** — quick access to Home, Desktop, Documents, Downloads,
  Pictures, Music, Videos, and the system root/drive.
- **Toolbar** — Back, Forward, Up, Refresh; an editable address bar; and a
  search box that filters the current folder as you type.
- **Breadcrumbs** — click any segment of the path to jump there.
- **Tabs** — open folders in tabs, pin the ones you live in, reopen closed
  tabs, and pick up your session where you left off.
- **Dual pane** — two folders side by side for copy/move workflows.
- **Views** — four of them, switchable in the top bar (or Ctrl+1…4) and
  remembered between runs:
  - **List** — details with sortable Name/Type/Size/Modified headers.
  - **Grid** — icon tiles.
  - **Columns** (Miller) — one column per folder level; click a folder to
    drill in, ← goes back, and selecting a file shows its preview in the
    last column.
  - **Gallery** — a large preview with a filmstrip underneath; ←/→ (or the
    edge chevrons, or the mouse wheel) browses, double-click opens.
  Toggle hidden files from the header. Folders with 100,000 files stay
  scrollable — only visible rows are drawn.
- **Terminal** — Ctrl+` (or the *Term* button) opens a real shell in a
  bottom pane, starting in the current folder, with colors and scrollback
  (Shift+PageUp/PageDown or the wheel). Ctrl+` again hides it; the shell
  keeps running. Linux only for now.

## Working with files

- **Select** — click, Ctrl+click to toggle, Shift+click for a range,
  Ctrl+A for all. Arrow keys move the selection.
- **Open** — double-click or Enter.
- **Copy / cut / paste** — Ctrl+C, Ctrl+X, Ctrl+V (also in the right-click
  menu). Paste, delete, and drag-and-drop run as background jobs in a
  queue with a progress dialog (overall + per-job bars, pause/resume/
  cancel; Esc hides it while jobs keep running). If a destination file
  already exists you're asked: Replace, Skip, or Keep both, optionally
  applied to all remaining conflicts. Settings → Behavior → **Verify
  copies** SHA-256-checks every copied file.
- **Undo / redo** — Ctrl+Z / Ctrl+Y undoes copy, move, delete-to-trash,
  and rename.
- **Rename** — F2 for one file; **Batch Rename** (right-click) for patterns
  like `{name}`, `{n:04}`, `{date}` with a live preview.
- **Delete** — Del sends to the Trash/Recycle Bin, never straight to gone.
- **New folder** — Ctrl+Shift+N.
- **Preview** — a details/preview pane for images, text, media metadata
  (EXIF/ID3/FLAC), PDFs, and hex; **Space** opens Quick Look.
- **Archives** — double-click a ZIP, TAR (`.tar`, `.tar.gz`, `.tar.xz`,
  `.tar.bz2`, `.tar.zst`), 7z, RAR5, or single-file `.gz`/`.xz`/`.bz2`/`.zst`
  to browse it as a virtual folder: folders show aggregated sizes,
  Enter/double-click opens a folder or extracts a file to temp and
  opens it (nested archives open in place), Backspace goes up, Esc
  closes, F5 re-reads the archive. Right-click inside for *Extract
  Selected Here* (Ctrl+E), *Extract Selected to \<name\>/*, and
  *Extract All* variants (Ctrl+Shift+E). In a normal folder,
  right-click an archive for *Open Archive*, *Extract Here*, and
  *Extract to \<name\>/*; right-click any selection for *Compress to
  ZIP* or *Compress to TAR.GZ* (also in the command palette).
  Extraction overwrites same-named files; symlink/device entries are
  shown but never created. Archives are loaded into memory (512 MiB
  limit) and compress/extract run synchronously, so very large
  archives will pause the window. RAR5 archives browse and extract
  stored (uncompressed) entries; compressed RAR entries list but
  cannot be extracted yet, and encrypted archives / RAR4 are not
  supported.
- **Find duplicates** — size-then-hash duplicate finder (right-click menu).
- **Disk usage** — treemap view of what's eating space.
- **Tags, labels, ratings** — right-click → *Tags & Rating…* assigns a
  Finder-style color label, a 0–5 star rating, and comma-separated tags
  to the selection (multi-select works; the dialog prefills what the
  selection shares). Colored dots and stars show next to names in list,
  grid, column, and dual-pane views. The sidebar **TAGS** section lists
  every tag with its count — click one to filter the current folder to
  items carrying it, click again (or *All items*) to clear. Metadata
  persists in the library sidecar (`library.toml` in the data dir,
  portable-mode aware) and follows renames.
- **Properties** — Alt+Enter (or right-click → *Properties*) opens a
  tabbed dialog. **General**: rename in place, type, location, size and
  size-on-disk (folder totals compute in the background), created /
  modified / accessed dates, link target, and Hidden / Read-only
  checkboxes. **Permissions**: owner and group names, read/write/execute
  checkboxes for owner/group/others plus setuid/setgid/sticky, the
  octal and symbolic mode, and what you can actually do with the item
  (Windows shows file-attribute checkboxes instead; ACL editing is not
  built yet). **Hashes**: SHA-256 and MD5 computed in the background
  with progress and cancel, copy buttons, and a verify field that
  checks a pasted digest. **Details**: MIME type, embedded metadata
  (EXIF / ID3 / FLAC / PDF), and your tags, rating, label, and comment.
  Edits are pending until **Apply** (or Enter); Esc discards them.
  Ctrl+1–4 switches tabs inside the dialog. Multi-select shows totals;
  rename, permissions, and hashes apply to single items.
- **Git badges** — in a Git work tree, changed items get a status pill
  (**M** modified, **A** added, **?** untracked, **R** renamed, **D**
  deleted, **U** conflict); folders aggregate the most severe badge
  inside them. Refreshed on navigation and F5; needs `git` on PATH.
- **Drag shelf** — Ctrl+Shift+D toggles a shelf panel for collecting
  files across folders: drag items onto it (dragging to the bottom edge
  reveals it), right-click → *Add to Shelf*, or drop files from another
  app onto it. Click chips to select a subset, right-click a chip to
  remove it, then **Copy Here** / **Move Here** into the current folder —
  or drag chips back out onto the listing to copy them there.
- **Drag out to other apps** — drag selected files (or shelf chips)
  past the window edge and drop them into another application (XDND on
  X11, `wl_data_device` on Wayland); the cursor shows whether the
  target accepts. Dropping files *in* from other apps works the same
  way, including onto the shelf. Copying also fills the primary
  selection, and middle-click pastes it. Large clipboard payloads use
  incremental (INCR) transfers on X11.
- **Paste clipboard as file** — Ctrl+Alt+V (or right-click menu) writes
  the clipboard into the current folder: an image becomes
  `Clipboard Image.png` (`.jpg`/`.bmp`/… by type), plain text becomes
  `Clipboard.txt`. A copied file list still pastes as files.
- **Search** — instant filename search with operators, e.g. `ext:pdf`,
  `size:>10mb`, `dm:today`, `!exclude`, `a|b`.
- **Search everywhere** — Ctrl+Shift+F searches your whole home folder
  from a persistent index that builds in the background on first launch
  (watch the status bar) and updates incrementally after that. Folder
  sizes are indexed too, so `size:>1gb folder:` finds space hogs.
  Enter opens a folder or reveals a file in its parent.
- **Content search** — the index also tokenizes small text, code, and
  markdown files (up to 1 MiB each), so `content:word` and
  `content:"exact phrase"` search inside files, ranked by match count
  with a highlighted snippet under each result. Camel-case and
  snake_case names are split, so `content:query` finds
  `parseQueryString`. Combine freely: `ext:md content:"launch plan"`.
- **Saved searches / collections** — in Search everywhere, Ctrl+S
  saves the current query as a named collection in the sidebar
  *SAVED SEARCHES* section (a smart folder: it re-runs live against
  the index every time you open it). Click to open, ✕ on hover to
  remove. A few defaults (Documents, Large files, Images) are seeded
  on first run. Collections persist in `library.toml` alongside tags.
- **Network locations** — sidebar *NETWORK → Connect…* (or command
  palette) browses SMB shares (`smb://server/share`), WebDAV, FTP, and
  HTTP(S) directory listings in a virtual listing: Enter/double-click
  opens (files download to a temp folder first), Backspace goes up,
  Delete removes, Ctrl+Shift+N creates a folder, Ctrl+V uploads pasted
  local files, Esc disconnects. HTTP listings are read-only. Saved
  connections appear in the sidebar; **passwords are kept in memory for
  the session only and never written to disk**, so reconnecting after a
  restart asks again. SMB connections are signed whenever the server
  enables signing (including servers that require it) and encrypted
  when the session or share requires SMB 3.x encryption; the status
  line shows the dialect and signed/encrypted state. Settings →
  System can require SMB signing and/or encryption for every share,
  refusing connections that cannot do them.
- **Nearby sharing** — right-click → *Share Nearby…*: pick a nearby device,
  confirm the matching PIN on both ends, and transfer files over your
  local network at full speed, end-to-end encrypted. Works Windows↔Linux.
  While receiving, the dialog shows a **pairing QR code** (name, key
  fingerprint, PIN, address) the sender can scan instead of typing.
  Accepting a transfer **trusts that device's key** (trust on first use):
  trusted devices are badged in the list, can be allowed to **auto-accept**
  in Settings → Nearby, and if a known name ever presents a *different*
  key you get a loud key-mismatch warning. Transfers show progress with
  **Pause/Resume** (Ctrl+P) and **Cancel**; pausing holds the encrypted
  session, cancelling removes partial files.

- **Migration assistant** — on first run a four-step wizard helps you
  move in: (1) import bookmarked/pinned folders from Nautilus
  (`~/.config/gtk-3.0/bookmarks`), Dolphin (`user-places.xbel`), or a
  Windows Explorer `.reg` export you point it at (export the
  QuickAccess / User Shell Folders keys in regedit) — Windows paths
  are translated (`C:\Users\You\Documents` → `~/Documents`,
  `AppData\Roaming` → `~/.config`, other drives → `/media/you/D`);
  checked folders that exist are **pinned** in the sidebar *PINNED*
  section. (2) a Windows↔Linux path-equivalents table, (3) theme /
  accent / language, (4) optional default-file-manager and
  context-menu registration. Skip any time; reopen from the command
  palette (*Migration Assistant…*). Pin/unpin any folder later via
  right-click → *Pin / Unpin in Sidebar*.
- **Compare / sync folders** — right-click → *Compare / Sync
  Folders…* (or command palette; two selected folders, or current +
  dual pane, prefill the sides). The diff lists only-left / only-right
  / changed / same (optionally SHA-256 content comparison). Pick a
  direction (left→right, right→left, both ways), optionally *Delete
  extras (mirror)*, review the plan counts, then *Execute sync*.
  Deletes are permanent (not Trash) and need a second confirm click;
  both-ways conflicts are listed and skipped, never auto-resolved.
- **Auto-organize** — right-click a folder → *Auto-Organize Folder…*:
  toggle rule presets (Images → `Pictures/{year}`, Documents, Audio,
  Video, Archives, Installers, Code, Screenshots, old files, or
  by-extension), optionally recursive, *Preview plan* to see every
  move, then *Execute moves*. Collisions are unique-ified
  (`file (1).ext`), never overwritten; unmatched files are left alone.

## Keyboard shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+L` | Focus address bar (selects all) |
| `Ctrl+F` | Focus search (current folder) |
| `Ctrl+Shift+F` | Search everywhere (global index) |
| `Ctrl+S` (in Search everywhere) | Save search as collection |
| `Ctrl+T` / `Ctrl+W` | New tab / close tab |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | Next / previous tab |
| `Ctrl+Shift+P` | Command palette |
| `Ctrl+A` | Select all |
| `Ctrl+C` / `Ctrl+X` / `Ctrl+V` | Copy / cut / paste |
| `Ctrl+Shift+C` | Copy path |
| `Ctrl+Shift+N` | New folder |
| `Ctrl+H` | Show/hide hidden files |
| `F2` | Rename |
| `F5` | Refresh |
| `F6` | Switch pane (dual pane) |
| `Tab` / `Shift+Tab` | Cycle keyboard focus |
| `Space` | Quick Look |
| `Enter` | Open selection |
| `Backspace` | Up one folder |
| `Delete` | Move to Trash |
| `↑` / `↓` (`Shift` extends) | Move selection |
| `Ctrl+1` / `2` / `3` / `4` | List / Grid / Columns / Gallery view |
| `Ctrl+Shift+V` | Toggle preview pane |
| `Ctrl+`` | Toggle terminal pane |
| `Ctrl+,` | Settings |
| `Ctrl+Shift+D` | Toggle drag shelf |
| `Ctrl+Alt+V` | Paste clipboard as file |
| `Alt+Enter` | Properties dialog |
| `←` / `→` | Move selection (grid/gallery); back / drill in (columns) |
| `Esc` | Clear focus / clear search / close dialog / quit |
| `Ctrl+Z` / `Ctrl+Y` | Undo / redo file operation (text fields: text undo) |

In text fields: `Home`/`End`, `Shift`+arrows to select, `Ctrl+A` select all.

## Settings

Press **Ctrl+,** (or the ⚙ button, the command palette, or right-click →
*Settings…*). Changes apply immediately and save automatically:

- **Appearance** — Light / Dark / System theme (System follows your OS),
  accent color, density (Compact / Comfortable / Spacious), font size,
  preview pane, dual pane, and **language** (System, English, Español,
  Français, Deutsch, Русский, 日本語, العربية). The main interface —
  sidebar, toolbar, menus, status bar, Settings — is translated, counts
  pluralize correctly, and sizes/dates/numbers use your locale's format.
  Arabic also mirrors the layout right-to-left (sidebar on the right).
  Deeper dialogs (nearby, network, properties, …) are still English for
  now. `CRABBY_LANG=es` in the environment overrides for one run.
- **Behavior** — show hidden files, confirm before moving to trash,
  verify copies, open items with a single or double click, and
  **Reduce motion** (hover/highlight states change instantly instead
  of fading; defaults from your OS animation preference).
- **Speed test** — command palette → *Speed Test…* (or right-click
  empty space → Tools → *Speed Test…*) measures folder open with
  100,000 synthetic entries, name search, and small-file copy on
  your machine. Fixtures are created in a temp folder and deleted;
  the dialog explains the warm-cache methodology and can copy the
  results (with methodology) to the clipboard.
- **Nearby** — device name shown to nearby devices, visibility
  (Everyone / Trusted only / Hidden — only Everyone announces on the
  network; manual address + PIN / pairing QR always works), the folder
  received files land in (blank = the folder you're looking at), and the
  **trusted devices** list: per-device auto-accept toggle and Remove.
- **Index** — search-index roots and excluded folders (comma-separated,
  `~` = home; blank roots = home), with *Apply & reindex*.
- **System** — shell integration, all off by default and fully
  reversible: *Default file manager* (folders open in CrabbyFiles), *Context menus* ("Open in CrabbyFiles" in
  Nautilus/Dolphin/Nemo on Linux, Windows Explorer on Windows),
  and on Windows *Thumbnail + preview handlers* (Explorer
  thumbnails via `crabby_shell.dll` beside the exe, included in
  the installer/zip; the toggle is hidden if the DLL is
  missing, and the preview handler is not implemented yet). The same registration is available headlessly:
  `crabbyfiles --register-shell`, `--unregister-shell`,
  `--shell-status`. Details and exact files/registry keys:
  `docs/SHELL_INTEGRATION.md`. On Windows, Delete moves items to
  the real Recycle Bin. **GPU acceleration** (Auto / On / Off)
  presents frames through a Vulkan swapchain when a GPU/driver is
  available and falls back to CPU presentation otherwise;
  `CRABBY_GPU=0|1|auto` in the environment overrides for one run.
  Native Wayland sessions currently present on CPU (XWayland uses
  the GPU path).
- **About** — version, update controls (below), settings/data
  locations, portable-mode status, crash-log location.

## Plugins

Plugins are WebAssembly modules with a TOML manifest, run in a
built-in sandbox with capability permissions (a plugin can only do
what it declares and you grant). Install by copying a plugin folder
(`plugin.toml` + `plugin.wasm`) into
`~/.config/crabbyfiles/plugins/` (Windows:
`%APPDATA%\CrabbyFiles\plugins\`; portable mode:
`crabbyfiles-data/plugins/`), then run **Reload Plugins** from
the command palette. Plugin commands appear in the palette as
"<Plugin Name>: <Command>". A `grants.toml` in the plugins folder
can restrict each plugin's permissions. Full ABI and an example
plugin: `docs/PLUGINS.md` and `examples/hello-plugin/`.

## Updates, crashes, and privacy

- **Updates** — Settings → About has *Check for updates*, an opt-in
  *Check on startup* toggle (off by default), and the update-server
  (signed manifest) URL. Honest current state: **no update server
  exists yet** in pre-release builds, so checks say exactly that.
  When a server is configured, the manifest is fetched over HTTPS
  and must carry a valid Ed25519 signature from the key pinned in
  the app; the download must match the signed SHA-256 before it is
  staged, and it installs on restart (the old binary is kept as
  `.old` until the following start). Details: `docs/UPDATES.md`.
- **Crash recovery** — if CrabbyFiles ever exits uncleanly
  (crash, kill, power loss), the next start offers *Restore
  previous session?* with your tabs and panes. A crash log is
  written locally to the data folder's `crashes/` directory.
- **Privacy** — no telemetry, no analytics, no crash uploads.
  The network is used only for things you start: nearby sharing,
  network locations you connect to, and update checks you enabled.
  See `docs/PRIVACY.md`.

Settings live in `~/.config/crabbyfiles/settings.toml` on Linux
(`%APPDATA%\CrabbyFiles\settings.toml` on Windows); the search index
and other data live in `~/.local/share/crabbyfiles/`. Unknown keys in
the file are preserved.

**Portable mode:** put a `portable.txt` file beside the executable (or set
`CRABBY_PORTABLE=1`) and config + data move to a `crabbyfiles-data/`
folder beside the executable instead — handy for a USB stick.

## Install

- **Linux:** `cargo build --release && packaging/linux/install.sh`
  (installs to `~/.local`; `--uninstall` removes it;
  `--context-menus` also adds Nautilus/Dolphin/Nemo entries).
- **Windows:** see `packaging/windows/installer-notes.md`.
- **macOS:** not supported yet — see `packaging/macos-notes.md`.
