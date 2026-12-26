# Crabby Window Management

Tiling layouts, snap zones, workspaces (virtual desktops),
Alt-Tab MRU switcher, multi-monitor placement, focus policies
and a guarded semantic agent API for the Crabby suite — on the
shared Crabby UI engine (own platform/render/text/theme crates,
pure Rust, no frameworks, no webview, no new dependencies, no
emojis; icons are drawn vector shapes).

The crate is intentionally standalone for now: it carries its
own empty `[workspace]` table so it builds without touching the
root workspace. Suite integration only needs to add
`crates/crabby-wm` to the root members list (and drop that
table and this crate's `Cargo.lock`).

## Run

```sh
cargo run --manifest-path crates/crabby-wm/Cargo.toml
cargo run --manifest-path crates/crabby-wm/Cargo.toml -- --theme glass --view alttab
cargo run --manifest-path crates/crabby-wm/Cargo.toml -- --view overview --render out.png
cargo run --manifest-path crates/crabby-wm/Cargo.toml -- --wayland-list-windows
cargo run --manifest-path crates/crabby-wm/Cargo.toml -- --wayland-list-workspaces
```

## What's real, what's model

- **Real:** the geometry/state engine (integer layouts, state
  machine, MRU, focus policies, shortcut registry with conflict
  detection), the Linux host probe (session environment,
  `/sys/class/drm` outputs, compositor process scan), X11/EWMH
  window listing + gated control (`--list-windows`,
  `--control`), and Wayland window management:
  `zwlr_foreign_toplevel_manager_v1` toplevel enumeration
  (app_id, title, state, outputs) synced into the model,
  `ext-workspace-v1` workspace listing/activation, and gated
  activate/close/maximize/minimize/fullscreen requests
  (`--wayland-list-windows`, `--wayland-control`,
  `--wayland-list-workspaces`, `--wayland-activate-workspace`).
  On a Wayland session offering the zwlr global the GUI canvas
  shows the real toplevels, labelled as such in the status bar.
- **Model:** the canvas layout, and the windows wherever no
  real channel answers. GNOME/Mutter offers neither Wayland
  global, so those readouts honestly error there (KWin offers
  ext-workspace but not the zwlr toplevel manager); Win32 and
  macOS Accessibility remain unwired. The GUI lists real
  windows but does not drive control itself; control is CLI,
  dry-run by default. Proven against fixture byte streams and
  a fixture socket server, not yet against a live compositor.
- **Safety:** closing a window always requires confirmation —
  in the UI dialog, in the agent API (deny-by-default
  permissions, separate `can_close`, per-call confirmation,
  audit either way), and in both control CLIs (deny-by-default
  capability gate via `CRABBY_WM_EWMH_CONTROL` /
  `CRABBY_WM_WAYLAND_CONTROL`, `all` never includes close,
  per-call `--yes`/`--confirm`). There is no kill/force-close
  anywhere.

## Layout of the crate

- `src/model.rs` — geometry, BSP/grid/master-stack/floating
  layouts, snap zones + named snap layouts, drag-to-edge
  detection, workspaces, monitors, state machine, focus
  policies, directional focus, Alt-Tab session, demo desktop.
- `src/shortcuts.rs` — chord parse/format, registry, defaults.
- `src/probe.rs` — honest host readout + control-path notes.
- `src/shell.rs` — shell-depth layer: accessibility/focus-order
  tree (workspaces, monitors, windows in MRU order, task
  switcher), display-text sanitisation for app/persisted names,
  and identifier-free validation diagnostics. Hostile geometry
  and restored session state are clamped/repaired, never
  panicked on; titles are announced sanitised and capped, and
  window contents are never exposed.
- `src/agent.rs` — deny-by-default semantic agent API + bounded
  audit; read-gated accessibility tree/diagnostics, and a
  generic `attempt_action` dispatch that refuses every
  mutating/unknown verb (typed permission-gated methods only).
- `src/rules.rs` — window rules: app/title patterns (exact/
  contains/prefix/suffix/glob), per-field priority merge with
  provenance trace, once-rules, validation, apply-to-model.
- `src/placement.rs` — struts/work-area, placement strategies
  (centre/cascade/smart least-overlap/under-pointer), stacking
  layers + stable restack/raise/lower, focus-stealing
  prevention and focus fallback.
- `src/drag.rs` — interactive move/resize geometry: resize
  handles, size constraints (min/max/aspect/increments), drag
  threshold, edge resistance, magnetic snapping with guides,
  snap preview, titlebar reachability, off-screen rescue,
  keyboard move/resize.
- `src/ewmh.rs` / `src/ewmh_control.rs` — X11/EWMH read-only
  listing + model sync, and gated control requests.
- `src/foreground_wayland.rs` — foreground-app `app_id`
  producer (zwlr manager, ext-list fallback).
- `src/wayland_toplevels.rs` — Wayland window management:
  raw-wire zwlr foreign-toplevel enumeration/control and
  ext-workspace-v1 client subset, deny-by-default gate,
  model sync preserving workspace assignment by app_id/title.
- `src/main.rs` — GUI (tiling canvas, workspace overview,
  Alt-Tab overlay, opaque close-confirmation dialog; real
  Wayland toplevels when offered) + strict CLI.
- `src/persist.rs` — session save/restore with symlink/hardlink
  refusal, bounded restore with repair reporting, and
  save-time validation.
- `src/foreground.rs` — foreground-app identity seam:
  EWMH snapshot identity, strict render/parse, atomic publish.
- Suite chrome/palette and the PNG writer come from
  `crabby-suite-ui` (re-exported as `crabby_wm::png`), not
  local copies.
