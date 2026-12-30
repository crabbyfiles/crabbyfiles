# Crabby Settings / Control Panel — integration spec & QA

Status: **spec + QA contract**, written 2026-12-15 against the code in
`crates/crabby-shell/src/settings.rs` and `crates/crabby-shell/src/main.rs`
at that date. This document creates no code and changes no behaviour. It is
the contract that parallel `settings_*.rs` page modules, the shell
integrator, screenshot QA, and a future semantic agent API all build
against, so those pieces can land independently without redesigning each
other.

Scope rules inherited from the project and not negotiable here:

- **Pure Rust, own UI engine.** No webview, no C/framework settings toolkit,
  no new dependency without the ADR-0002 justification + pin + audit.
  System facts come from reading `/sys`, `/proc`, `/etc` directly or from
  already-approved pure-Rust crates; applying a setting may shell out to a
  system tool that is already the platform's own interface (`wpctl`,
  `pactl`) only where §8 permits it, and must degrade honestly when absent.
- **Honesty over coverage.** A row that does not change the real system
  must say so in its own description (§8). A smaller panel that tells the
  truth beats a Windows-sized panel of placebo toggles.
- **No telemetry, ever.** There is no telemetry preference to offer; the
  locked-off row is a statement of fact, not a setting (§8.4).
- **Local only.** Preferences live in a local TOML-subset file, parsed by
  `foundation::Config`. Nothing in Settings uploads anything.

Companion docs (do not duplicate their content here; link out):
`docs/AGENT_API.md` (file agent API this spec mirrors),
`docs/ACCESSIBILITY.md`, `docs/QA_MATRIX.md`,
`docs/DEVICE_MANAGER.md`, `docs/DISK_MANAGEMENT.md`,
`docs/FIREWALL.md`, `docs/SECURITY_CENTER.md`, `docs/SERVICES.md`,
`docs/EVENT_VIEWER.md`, `docs/UPDATES.md`, `docs/RECOVERY.md`,
`docs/SHELL_INTEGRATION.md`, `docs/PRIVACY.md`.


## 0. Current state (2026-12-19)

Counts below are regenerated from code, not hand-counted; the
2026-12-15 spec sections that follow are historical where they
disagree with this section.

- **16 core categories** (`Category::ALL`): Display, Sound,
  Network, Power, Storage, Bluetooth, Printers, Default Apps,
  Startup, Personalization, Gaming, Users, Time & Language,
  Update, Privacy, Accessibility.
- **36 registry extension modules** (`settings_registry::PAGES`)
  render rows under those categories, including Control Panel
  (61 applets: 8 Available, 9 Partial, 44 ModelOnly,
  0 NotImplemented; 24 admin + Credential Manager are
  confirmation-gated and danger-styled).
- **59 core pages** (`settings_core::CORE_PAGES`) in 11 bundles:
  1 Live, 49 Mixed, 3 Stored, 5 Sibling (Device Manager,
  Services, Security center, Firewall, Recovery — clicking one
  asks for confirmation, then launches the sibling program),
  1 Locked. Audit invariant: a Stored page whose module has a
  host or applet backend fails `audit_catalog()` and must be
  reclassified.
- **17 host-executor modules** (confirmed writes apply to the
  host): input, accessibility, time_language, multitasking,
  privacy_security, search, storage, apps, accounts, devices,
  display, gaming, notifications, personalization, power, sound,
  system_update.
- **16 applet file backends** (advanced, scheduler, optimize,
  troubleshooting, storage_spaces, policy, config_editor,
  color, fonts, charmap, remote, power_plans, phone_modem,
  family, explorer_options, speech); graphics_diag is
  report-only and its rows render "not probed" when no probe
  data exists, never zero counts.
- **Deep links** unify every emitted spelling through
  `settings_deeplink::parse_settings_deeplink`:
  `crabby-settings://<page>[/<row>]`,
  `settings://<category>/<row>` (registry/agent search),
  `settings:<slug>`, extension-module slugs (notifications
  lands under Sound, search under Startup — where the registry
  hosts them), core page ids (`system.display`), and colon row
  ids (`startup.entry:foo.desktop`).
- **CLI** (`crabby-shell settings ...`) is strict: exact arity
  per subcommand, extra positionals refused, `--confirm` at
  most once and only trailing where meaningful (a literal
  `--confirm` value stays settable), invalid `history` count is
  a usage error (exit 2). `settings applet-plan <module>` is
  the read-only plan/status surface for applet modules;
  absent inventory is explicit "not probed" and no helper or
  process is spawned.

---

## 1. Verified current state (2026-12-15, historical)

Everything in this section was read from the tree, not assumed. Re-verify
before quoting it after any settings change.

### 1.1 The seven categories

`Category::ALL` in `crates/crabby-shell/src/settings.rs` is exactly, in
sidebar order:

| # | Category | Rows | Persisted fields |
|---|----------|------|------------------|
| 1 | Display | 4 | `brightness_pct`, `night_light`, `display_scale_pct` |
| 2 | Sound | 4 | `volume_pct`, `muted`, `system_sounds` |
| 3 | Network | 5 | `wifi`, `airplane_mode` |
| 4 | Personalization | 4 | `theme`, `accent`, `wallpaper` |
| 5 | Accounts | 4 | `auto_login` |
| 6 | Privacy | 5 | `location`, `microphone`, `camera` |
| 7 | Accessibility | 4 | `text_scale_pct`, `high_contrast`, `reduce_motion`, `large_cursor` |

30 rows total, 19 persisted fields in `Settings`. Row kinds are only four:
`RowKind::Info`, `Toggle { on, locked }`, `Choice { options, selected }`,
`Stepper { label, frac }`. Interactions are `Action::Toggle`,
`Action::Choice(usize)`, `Action::Step(i32)` (±5 percentage points,
clamped 0–100). `apply()` returns `(Effect, String)` where
`Effect ∈ { None, Theme, Volume, Brightness }`; the shell
(`Shell::settings_action` in `main.rs`) performs the effect, appends
`(applied)` or a stored-reason to the status line, and saves.

Defaults: brightness 80, night light off, scale 100%, volume 60, unmuted,
system sounds on, Wi-Fi on, airplane off, theme `glass`, accent `orange`,
wallpaper `deep-sea`, auto-login off, location/microphone/camera off,
text 100%, high contrast / reduce motion / large cursor off.
Allowed values: `THEMES = [light, dark, glass]`,
`ACCENTS = [orange, blue, green, purple]`,
`WALLPAPERS = [deep-sea, sunset, forest, mono]`,
`DISPLAY_SCALES = [100, 125, 150]`, `TEXT_SCALES = [100, 115, 130]`.
Load clamps percentages, validates choices against the allowed lists, and
falls back to defaults on a missing/corrupt file — a hand-edited file can
never break startup. Keep that property in every new page module.

### 1.2 What is real today, row by row

Classification vocabulary is defined in §8.1; this is its first use.

| Row id | Class | Evidence |
|--------|-------|----------|
| `display.resolution` | Live-read | DRM connectors under `/sys/class/drm`, first mode line; "No DRM display detected" when none |
| `display.brightness` | Applied-if-writable | Writes `/sys/class/backlight/*/brightness`; status says `(applied)` or `(stored; backlight not writable)` |
| `display.scale` | Stored | "Stored for next session" — nothing consumes it yet |
| `display.night_light` | Stored | Warm filter pending compositor |
| `sound.output` | Live-read | `/proc/asound/cards` |
| `sound.volume`, `sound.muted` | Applied-if-backend | `wpctl` then `pactl`; else `(stored; no wpctl/pactl backend)`. Volume-up unmutes |
| `sound.system_sounds` | Stored | No consumer yet |
| `network.interfaces` | Live-read | `/sys/class/net` via `crate::net_interfaces()` |
| `network.gateway` | Live-read | `/proc/net/route` |
| `network.dns` | Live-read | `/etc/resolv.conf` |
| `network.wifi` | Stored | Radio control pending NetworkManager wiring |
| `network.airplane` | Stored | Turning it on forces `wifi = false` (see §1.4) |
| `personalization.theme` | **Broken — see §1.4** | Choice persists and sets `shell.theme`, but the panel ignores it |
| `personalization.accent` | Applied-now | `accent_color()` reads settings at draw time |
| `personalization.wallpaper` | Applied-now | `wallpaper_colors()` gradient at draw time |
| `personalization.device` | Live-read | Hostname |
| `accounts.current`, `accounts.home`, `accounts.others` | Live-read | `/etc/passwd` human users (uid 1000–59999, real shell), `$USER`/`$HOME` fallback |
| `accounts.auto_login` | Stored | Display-manager wiring pending |
| `privacy.telemetry` | Locked | Always off, toggle is a no-op with explanatory status |
| `privacy.location`, `privacy.microphone`, `privacy.camera` | Stored | Per-app prompts pending; **not enforced** |
| `privacy.storage` | Live-read (static fact) | Shows `~/.config/crabby/settings.toml` |
| `accessibility.text_scale` | Applied-now (Settings only) | Scales row label/description/value text in `draw_settings` |
| `accessibility.high_contrast` | Applied-now (Settings only) | Stronger card alpha + border in `draw_settings` |
| `accessibility.reduce_motion` | Stored | "Animations honor it as they land" |
| `accessibility.large_cursor` | Stored | Compositor cursor pending |

Live system facts are gathered once per category switch into `Snapshot`
(displays, backlight, audio cards, interfaces, gateway, DNS, hostname,
current user, accounts, memory, CPU count) and rendered as info rows plus
the device summary card under the rows. Parsers are pure functions with
unit tests (`parse_display_mode`, `backlight_pct`, `parse_asound_cards`,
`parse_resolv`, `parse_default_gateway`, `parse_passwd`) — the pattern
every new page module must follow (§10).

### 1.3 Navigation and entry points today

- Sidebar of 7 categories, mouse click to switch; snapshot refreshes on
  switch. Detail pane is a flat list of row cards; no sub-pages, no
  breadcrumb, no back/forward, no search field.
- Keyboard: `1`–`7` jumps to a category, `Up`/`Down` cycles categories
  (`Category::shifted`, wrapping), `Esc` leaves to Desktop. There is **no
  keyboard focus model for rows/controls** — toggles, choices and steppers
  are mouse-only today. That is an accessibility gap, not a design (§5.4).
- Entry points: Utilities grid ("Settings — Display, sound, network,
  privacy"), panel tab strip (Apps / Tasks / Settings / Utilities),
  `CRABBY_SHELL_VIEW=control|settings`.
- Deep link today is env-only: `CRABBY_SETTINGS_CATEGORY=<label>`
  (case-insensitive via `Category::from_name`, unknown → Display) and
  `CRABBY_SETTINGS_FILE=<path>` for an isolated preferences file.
  Headless QA render: `CRABBY_SHELL_RENDER=/path/out.ppm` (1280×800 PPM).
- Layout: `SettingsLayout` — 188px sidebar, rows 40–62px tall depending on
  count, unit-tested for non-overlap at 4–5 rows
  (`settings_layout_never_overlaps`). It assumes ≤5 rows per page and a
  wide panel; both assumptions break under §4 and must be revisited by the
  integrator, not by page modules.

### 1.4 Known defects / traps the integrator must fix, in priority order

1. **Light/Dark/Glass do not change the Settings panel.** `draw()` binds
   `let t = &shell.theme;` and then `let _ = t;`; `draw_panel` hard-codes a
   dark navy glass panel (`0x16,0x2c,0x47` at alpha 238) and
   `draw_settings` hard-codes `Color::WHITE` text and white-alpha cards.
   Selecting Light therefore changes nothing visible in Settings while the
   row copy claims "Applies to shell chrome now". Until the panel is
   theme-driven, that copy is false and §9 screenshot QA for Light/Dark
   **will fail by design** — that failure is the bug report. Fix: route
   panel/sidebar/row/text colours through `ui::Theme` tokens (§9.2); do not
   special-case Settings.
2. **`CRABBY_SETTINGS_FILE` is shared with CrabbyFiles, and the shell
   overwrites the whole file.** `crates/app/src/settings.rs`
   `settings_path()` honours the same env var (default
   `~/.config/crabbyfiles/settings.toml` on Linux) and preserves unknown
   keys. The shell's `Settings::save()` serializes only its own 19 keys
   (default `~/.config/crabby/settings.toml` — note `crabby` vs
   `crabbyfiles`). Point both at one file — exactly what screenshot/test
   harnesses do — and a shell save silently deletes every explorer
   preference in it. Fix before any new page ships: (a) shell save must
   merge into the existing `Config`, preserving unknown keys, like the
   app does; (b) decide one canonical directory (§11.2) and migrate;
   (c) add a regression test: save shell settings over a file containing
   an explorer key, assert the explorer key survives.
3. **Brightness stepper starts from the stored value, not the hardware.**
   The row displays the live backlight percent when a device exists, but
   `apply` steps `s.brightness_pct`, so the first `+`/`-` can jump from a
   stale stored value instead of from what is on screen. Fix: seed
   `brightness_pct` from `Snapshot::backlight` on load/refresh, or step
   from the displayed value. Same class of bug to check for volume: there
   is no readback of actual sink volume/mute, so the row shows preference,
   not reality, after any external change (`wpctl` in a terminal, media
   keys). Label it or read it back; do not present preference as state.
4. **Airplane mode is a one-way coupling.** Turning it on sets
   `wifi = false`; turning it off does not restore the previous Wi-Fi
   preference. Either remember and restore, or drop the coupling while
   both are Stored — a stored preference must not destroy another stored
   preference.
5. **Privacy toggles look like enforcement.** Location/microphone/camera
   default off, which reads as "blocked", but nothing enforces them.
   Copy already says "Stored; per-app prompts pending" — keep that, and
   never screenshot/market them as permission controls until a broker
   exists (§8.3).
6. **Accounts row cap.** `rows()` truncates Accounts to 5 rows
   (`v.truncate(5)`) — harmless today (4 rows), a silent data-loss trap
   for whoever adds a fifth. Remove when sub-pages land (§4).

---

## 2. Design principles

1. **Familiar first.** Someone arriving from Windows 11 Settings, macOS
   System Settings, or GNOME Settings should find the thing they want in
   the place they first look. Page names follow the most common of the
   three; §4 gives the mapping so naming debates end at the table.
2. **One page = one module = one owner.** Parallel workers never edit the
   same file (§10). The integrator alone edits the registry, sidebar, and
   layout.
3. **Every row is classified** (§8.1) and the classification is visible in
   copy, in search results, in the agent API, and in tests.
4. **Search and deep links are first-class**, not polish. Every page and
   every row has a stable id from day one, even before the search UI
   exists, because ids are cheap now and breaking later.
5. **Settings is a shell surface, not a second app.** It reuses the shell
   panel, theme tokens, text engine, and focus model. If a control cannot
   be drawn with the own UI engine, the control waits — no embedded
   toolkit panels.
6. **Dangerous things look dangerous and ask first.** Auto-login, account
   changes, network identity, security posture: confirm step, plain
   consequence copy, never a bare toggle (§8.5).

---

## 3. Information architecture overview

Target shape (phases in §12):

- **Home** — search field, device summary card (today's summary card,
  promoted), recently changed, and the category grid. Home is what
  Windows/macOS/GNOME all converged on; the current flat sidebar becomes
  Home's left rail on wide panels.
- **Categories** (sidebar, grouped): the existing seven keep their names
  and order at the top so muscle memory and `1`–`7` survive; new
  categories append below a divider, never insert above Accessibility.
- **Sub-pages** — a category may contain sub-pages (e.g. Network → Wi-Fi,
  Ethernet, VPN, Proxy). One level deep only; deeper structure is row
  groups with headings on the sub-page, matching all three reference OSes.
- **Row groups** — headed sections within a page (e.g. Display →
  "Brightness & colour", "Scale & layout", "Multiple displays").
- **External panels** — Device Manager, Disk Management, Firewall,
  Security Center, Services, Event Viewer, Updates, Recovery already exist
  as sibling crates/docs. Settings links to them as `External` rows; it
  does not reimplement them (§4.3).

---

## 4. Complete page tree vs Windows / macOS / Linux

### 4.1 How to read this table

- **Crabby page** — target page id (`settings.<page>`) and label.
- **Win / macOS / GNOME** — where the equivalent lives in Windows 11
  Settings, macOS System Settings (Ventura+), GNOME Settings. "—" means
  no direct equivalent. KDE Plasma System Settings is noted only where it
  is the better model.
- **Phase** — P0 = exists today (7 categories), P1 = next shell release,
  P2 = after compositor/backend work, EXT = external panel link.
- A page may exist in the tree before it has live backends; §8 governs
  what its rows may claim in the meantime. Pages marked P2 must not appear
  in the sidebar as empty shells — they appear when their first honest row
  (even Live-read) lands.

### 4.2 The tree

| Crabby page (id) | Contents (row groups) | Windows 11 | macOS | GNOME | Phase |
|---|---|---|---|---|---|
| Home (`settings.home`) | Search, device card, recent changes, category grid | Home | (sidebar top / Apple ID card) | (search + sidebar) | P1 |
| **Display** (`settings.display`) | Resolution & refresh (Live-read), brightness, night light, scale, orientation, multiple displays, HDR/colour profile | System → Display | Displays | Displays | **P0** (4 rows); sub-rows P1/P2 |
| **Sound** (`settings.sound`) | Output device, volume, mute, input device & level, system sounds, per-app volume | System → Sound | Sound | Sound | **P0**; input/per-app P1/P2 |
| **Network** (`settings.network`) | Interfaces, gateway, DNS (Live-read), Wi-Fi networks, Ethernet, VPN, proxy, airplane mode, data usage | Network & internet | Network / Wi-Fi | Network / Wi-Fi | **P0**; Wi-Fi list P1 (needs NM), VPN/proxy P2 |
| **Personalization** (`settings.personalization`) | Theme (Light/Dark/Glass), accent, wallpaper, lock screen, fonts, taskbar/Start, window behaviour | Personalization | Appearance / Wallpaper / Desktop & Dock | Appearance / Ubuntu Desktop | **P0**; lock/fonts P2 |
| **Accounts** (`settings.accounts`) | Current user, other users, auto-login, sign-in options (password/PIN), account picture | Accounts | Users & Groups | Users | **P0**; sign-in P2 (PAM) |
| **Privacy** (`settings.privacy`) | Telemetry (locked), location, microphone, camera, per-app permissions, activity history (none), diagnostics | Privacy & security | Privacy & Security | Privacy | **P0**; per-app P2 (broker) |
| **Accessibility** (`settings.accessibility`) | Text size, high contrast, reduce motion, large cursor, magnifier, screen reader, sticky/slow keys, captions | Accessibility | Accessibility | Accessibility | **P0**; input aids P2 |
| System (`settings.system`) | About (hostname, CPU, memory, OS build), device name edit, clipboard, notifications summary, power summary, storage summary, remote desktop | System → About etc. | General → About | About / System | P1 (mostly Live-read; reuses `Snapshot`) |
| Bluetooth & devices (`settings.devices`) | Bluetooth toggle & paired list, mouse, touchpad, keyboard layout & repeat, printers, USB | Bluetooth & devices | Bluetooth / Mouse / Trackpad / Keyboard / Printers | Bluetooth / Mouse & Touchpad / Keyboard / Printers | P1 Live-read, P2 control; printers EXT |
| Power & battery (`settings.power`) | Battery level/health (Live-read `/sys/class/power_supply`), screen-off timeout, sleep, power mode, lid action | System → Power & battery | Battery / Energy Saver | Power | P1 |
| Storage (`settings.storage`) | Volumes & free space summary, cleanup suggestions → Disk Management | System → Storage | General → Storage | (Disks app) | P1 summary, EXT detail |
| Apps (`settings.apps`) | Installed apps list (`.desktop` discovery already in shell), default apps, startup apps, app permissions summary | Apps | (Finder/Launchpad; defaults per-type) | Applications / Default Applications | P1 |
| Notifications (`settings.notifications`) | Do-not-disturb, per-app notification toggles, lock-screen notifications | System → Notifications | Notifications | Notifications | P1 (shell already has a notification center) |
| Time & language (`settings.time-language`) | Clock format, time zone (Live-read), date/time sync status, language, region formats, input sources | Time & language | General → Date & Time / Language & Region | Date & Time / Region & Language | P1 Live-read, P2 set |
| Security (`settings.security`) | Sign-in security, firewall status → Firewall, updates status → Updates, recovery → Recovery, encryption status | Privacy & security → Windows Security | Privacy & Security | Privacy → (security subpages) | P1 summary, EXT detail |
| Updates (`settings.updates`) | Version, check status, release channel → Updates panel | Windows Update | General → Software Update | (Software app) | EXT |
| Multitasking (`settings.multitasking`) | Window snapping/tiling, virtual desktops, Alt-Tab behaviour, focus follows mouse | System → Multitasking | Desktop & Dock / Mission Control | Multitasking | P2 (compositor) |
| Gaming (`settings.gaming`) / Input (`settings.input`) / Search page (`settings.search`) | Game mode, captures, controller, per-game profiles / mouse, touchpad, keyboard, pen / index roots, history, web-search privacy | Gaming / Bluetooth & devices → Mouse, Keyboard / Privacy → Search | (Game Mode) / Mouse, Trackpad, Keyboard / Spotlight | — / Mouse & Touchpad, Keyboard / Search | Modules exist (§10.5); sidebar placement P1, backends P2. Clipboard history stays a shell panel, do not duplicate |

Notes on deliberate divergences:

- **Personalization keeps its Windows name** (macOS splits it across
  Appearance/Wallpaper/Desktop & Dock; GNOME across Appearance/Desktop).
  Crabby's single page is already shipped; search synonyms (§5.3) cover
  "appearance", "wallpaper", "dark mode" so macOS/GNOME users still land
  here.
- **Privacy and Security stay separate pages** (Windows merged them;
  macOS merged them). Crabby Privacy is about data collection/permissions
  and carries the telemetry statement; Security is posture/status linking
  to the sibling security crates. Merging would bury the locked-telemetry
  row, which is a product statement.
- **No "Gaming", no account upsell, no ads/recommendations rows, no
  cloud-account sign-in page.** If a row exists to sell or nag, it does
  not ship. This is the anti-Windows-11-Settings clause and it is
  intentional.
- KDE's model is better than GNOME's for: keyboard/mouse detail, window
  rules, and session/startup. Where P2 work touches those, look at KDE
  first.

### 4.3 External panels (link, never duplicate)

| Settings row | Target | Rule |
|---|---|---|
| Storage → "Manage disks" | Disk Management (`docs/DISK_MANAGEMENT.md`) | Summary numbers must match the panel's; compute once, share the snapshot |
| Devices → "All devices" | Device Manager (`docs/DEVICE_MANAGER.md`) | Settings shows user devices; Device Manager shows hardware tree |
| Security → "Firewall" | Firewall (`docs/FIREWALL.md`) | Status read from the same source the panel writes |
| Security → "Security center" | Security Center (`docs/SECURITY_CENTER.md`) | One posture verdict, two surfaces, same code |
| System → "Services" | Services (`docs/SERVICES.md`) | No start/stop toggles inside Settings |
| System → "Event log" | Event Viewer (`docs/EVENT_VIEWER.md`) | Link only |
| Updates / Recovery rows | `docs/UPDATES.md`, `docs/RECOVERY.md` | Link only; never a second update checker |

External rows use the `External` class (§8.1), show a chevron/launch
affordance, and their deep link (§5.5) must work from search too.

### 4.4 Sub-page inventory for the existing seven (P1 targets)

So page-module authors know where their page grows:

- **Display**: `display` (main), `display.advanced` (refresh rate, colour
  profile, HDR — Live-read first), `display.night-light` (schedule,
  strength — only when compositor applies it).
- **Sound**: `sound` (main), `sound.input` (device, level meter),
  `sound.apps` (per-app volume — P2, PipeWire).
- **Network**: `network` (status), `network.wifi` (scan/join — P1 with
  NetworkManager), `network.ethernet`, `network.vpn`, `network.proxy`,
  `network.advanced` (DNS edit, MAC, metered — confirm-gated).
- **Personalization**: `personalization` (theme/accent/wallpaper),
  `personalization.taskbar` (position, pinned, clock — shell config
  already exists in `ShellConfig`; surface it here instead of a second
  config file), `personalization.lock` (P2).
- **Accounts**: `accounts` (main), `accounts.sign-in` (P2, PAM),
  `accounts.other` (add/remove user — P2, confirm + auth gated, §8.5).
- **Privacy**: `privacy` (main), `privacy.apps` (per-app matrix — P2
  broker), `privacy.activity` (states plainly: no history is kept).
- **Accessibility**: `accessibility` (main), `accessibility.vision`,
  `accessibility.hearing`, `accessibility.motor` (grouping follows
  macOS/GNOME; rows move, ids do not change).

Row ids are permanent. Moving a row to a sub-page keeps its id
(`privacy.microphone` stays `privacy.microphone` wherever it renders) so
deep links, search, agent grants, and tests never break on a reshuffle.

---

## 5. Navigation, search, deep links

### 5.1 Navigation model

- Sidebar (wide) / category grid on Home (narrow): grouped as
  **Device** (Display, Sound, Network, Bluetooth & devices, Power),
  **Personal** (Personalization, Accounts, Accessibility, Notifications,
  Time & language), **System** (System, Apps, Storage, Privacy, Security,
  Updates). The existing seven keep relative order inside their groups;
  number keys `1`–`7` keep mapping to them in today's order regardless of
  grouping, and the hint line must say so. New categories get no number
  key (or `8`/`9` only if the hint is updated in the same commit).
- Breadcrumb on sub-pages: `Settings › Network › Wi-Fi`; each crumb is a
  click target. Back/forward history stack per Settings session
  (`Alt+Left`/`Alt+Right`, mouse back/forward where available), restored
  scroll position per page.
- Opening Settings restores the last page **only** when opened from the
  generic entry points (Utilities, tab strip). A deep link (§5.5) always
  wins over restoration. First ever open → Home (P1) / Display (today).
- Narrow panel (< ~720px body width): sidebar collapses to a top category
  selector; rows stack label-over-control; choice segments wrap to a
  second line rather than truncating option labels. No horizontal
  scrolling, ever. `SettingsLayout` needs a narrow mode and layout tests
  at 480 / 720 / 1280 widths (§9.4).

### 5.2 Row/control taxonomy (extends today's four kinds)

Today: `Info`, `Toggle`, `Choice`, `Stepper`. Target additions, in the
order pages will need them — each lands with draw + hit-test + keyboard +
a11y semantics in one integrator change, never per-page:

| Kind | Use | Notes |
|---|---|---|
| `Nav` | Sub-page / external panel link | Chevron, whole row clickable, shows current-value summary on the right |
| `Slider` | Brightness, volume (replace stepper) | Drag + arrow keys, percent readout, steppers remain as +/- affordance for precision |
| `Button` | One-shot action ("Check for updates", "Forget network") | Destructive variant is red and confirm-gated |
| `Dropdown` | Long choice lists (time zone, language, output device) | `Choice` segments cap at 4 options; beyond that, dropdown |
| `Text` | Device name, DNS, proxy host | Inline validation, error copy under field, never save invalid silently |
| `Progress` | Storage/battery bars | Read-only; pairs with `Info` value |
| `List` | Wi-Fi networks, paired devices, installed apps | Row-in-row actions; empty state copy required |
| `Matrix` | Per-app permissions | P2; each cell is a toggle with app+permission a11y label |

No password fields in Settings v1. Sign-in options (P2) hand off to the
system auth agent; Settings never collects or stores a password, PIN, or
Wi-Fi passphrase in `settings.toml`. Wi-Fi join (P1) passes the passphrase
to NetworkManager and forgets it.

### 5.3 Search

- One search field, on Home and pinned atop the sidebar on every page
  (Windows/macOS pattern). `Ctrl+F` or `/` focuses it from anywhere in
  Settings; typing filters live; `Esc` clears then blurs.
- Index = every page + every row, built from the registry (§10.3), never
  hand-maintained. Indexed fields: page label, row label, row description,
  **synonyms** (per-row `keywords`: "dark mode" → theme, "wifi" →
  network.wifi, "brightness" → display.brightness, "wallpaper" →
  personalization.wallpaper, "mute" → sound.muted, "zoom" →
  accessibility.text_scale, "telemetry"/"tracking" → privacy.telemetry),
  and classification. Synonyms are part of the page module's contract and
  covered by a registry test: every row has ≥1 keyword or an explicit
  opt-out.
- Results show page breadcrumb + row label + classification badge
  (§8.2). Selecting a result navigates to the page, scrolls the row into
  view, and highlights it briefly (honouring reduce-motion: static
  outline, no pulse). Ranking: exact label > label prefix > keyword >
  description; ties by sidebar order. No result → "No settings match
  'xyz'" plus the three closest pages; never a blank pane.
- Search must find Stored/Locked rows too (telemetry is the most searched
  privacy term there is) — classification is shown, not used to hide.

### 5.4 Keyboard & focus (closing today's gap)

- `Tab`/`Shift+Tab` moves through sidebar → search → rows' controls in
  visual order; arrow keys move within sidebar and within choice/slider;
  `Space` toggles; `Enter` activates Nav/Button; `Home`/`End` jump in
  lists. Focus ring is theme-token driven and visible in all three
  themes + high contrast (§9).
- Existing bindings keep working: `1`–`7`, `Up`/`Down` category cycle
  **only when focus is in the sidebar** (today they fire globally in
  Control view; once rows are focusable, global `Up`/`Down` would fight
  sliders/lists — scope them and update the hint line in the same commit).
- Every control exposes a11y name/role/value per `docs/ACCESSIBILITY.md`
  (toggle = switch with on/off, choice = radio group, slider = slider
  with percent, locked toggle = switch, disabled, with reason).

### 5.5 Deep links

One canonical form, three transports:

```
crabby://settings/<page>[.<subpage>][#<row-id>]
crabby-shell --settings=<page>[.<subpage>][#<row-id>]
CRABBY_SETTINGS_CATEGORY=<page>            (existing env, kept working)
```

Examples: `crabby://settings/display#display.brightness`,
`crabby://settings/network.wifi`,
`crabby://settings/privacy#privacy.telemetry`,
`crabby://settings/personalization#personalization.theme`.

Rules:

- Page segment is the page id suffix (`display`, `network.wifi`), row
  anchor is the full permanent row id. Both case-insensitive on input,
  canonical lowercase on output.
- Unknown page → Home (or Display pre-Home) with status
  "Unknown settings page '<x>'"; unknown row on a known page → page opens,
  status "Setting '<x>' not found on this page". Never crash, never
  silently open the wrong page (today's env fallback to Display is the
  behaviour to replace once the CLI exists; keep env fallback for compat
  but log it in the status line).
- Deep links are how the rest of the shell talks to Settings: tray
  volume icon → `sound#sound.volume`, tray network → `network`, clock
  context menu → `time-language`, wallpaper right-click →
  `personalization#personalization.wallpaper`, battery indicator →
  `power`. Each such entry point is listed here when added; no ad-hoc
  `View::Control` + category pokes from new code.
- The agent API (§7) returns deep links in plan/response payloads so a
  human can verify what an agent changed in one click.
- Links never carry values. `crabby://settings/...` navigates only; it
  cannot set anything. A link that could flip a toggle would be a
  drive-by settings change from any app that can open a URL.

---

## 6. Persistence & config schema

### 6.1 Keys (current, verified)

```toml
[display]        brightness_pct, night_light, scale_pct
[sound]          volume_pct, muted, system_sounds
[network]        wifi, airplane_mode
[personalization] theme, accent, wallpaper
[accounts]       auto_login
[privacy]        location, microphone, camera
[accessibility]  text_scale_pct, high_contrast, reduce_motion, large_cursor
```

New page modules add keys under their page section
(`[power] screen_off_minutes`, `[notifications] do_not_disturb`, …).
Rules for every key, enforced by the module's `from_config`/`to_config`
pair and tests:

- Default + validation/clamp on load (today's `pick`/`pick_int`/`pct`
  pattern). Invalid → default, never panic, never propagate garbage to a
  backend.
- Key names are permanent once shipped; renaming = migration (§6.3).
- No secrets, no passphrases, no tokens in this file (§5.2). File is
  user-readable plain text by design; `privacy.storage` row says where
  it lives.
- Booleans that gate a capability default **off** (privacy pattern);
  booleans that enable a convenience may default on only if the
  convenience is already live (system sounds is the existing exception —
  it is Stored, so its default-on is a promise the backend must keep
  when it lands, or the default changes then).

### 6.2 File location & save semantics (fix list from §1.4)

- Canonical path decision needed from integrator: shell today
  `~/.config/crabby/settings.toml`, explorer
  `~/.config/crabbyfiles/settings.toml`. Recommendation: one directory,
  `~/.config/crabbyfiles/`, with shell keys in `shell-settings.toml`
  beside the explorer's `settings.toml` — separate files, shared
  directory, no merge hazards, `CRABBY_SETTINGS_FILE` overrides the
  explorer file only and a new `CRABBY_SHELL_SETTINGS_FILE` overrides the
  shell file. Until that lands, the merge-preserving save (§1.4.2) is
  mandatory and the `privacy.storage` row must show the **actual** path
  in use (including env override), not a hard-coded string.
- Save = write temp file in same directory + rename (atomic), preserving
  unknown keys and, where the TOML subset allows, comments. A failed save
  surfaces in the status line (today's behaviour — keep) and the in-memory
  value rolls back or is marked unsaved; it must not silently diverge
  from disk.
- Concurrent editors (user hand-editing, agent API §7, second shell
  instance): last-writer-wins per key via merge-on-save is acceptable v1;
  whole-file overwrite is not. Watch-and-reload is P2.
- Reset: per-page "Reset this page" (P1) and Privacy → "Reset all
  settings" (confirm-gated, lists what resets). Export/import = copy the
  TOML file; document that, don't build a wizard.

### 6.3 Migration

Any key rename/move ships with: load-old → write-new → keep-old-one-release
→ drop. A migration test with a fixture file from the previous release is
required. The `crabby` → `crabbyfiles` directory move, if adopted, follows
the explorer's existing `migrate_legacy_dirs_once` pattern.

---

## 7. Semantic agent API coverage

### 7.1 Where we are

`docs/AGENT_API.md` / `crates/core/src/agent.rs` cover **files only**
(List/Stat/Search/ReadText/Copy/Move/Rename/CreateDir/Trash/Undo/Redo).
There is **no settings surface** for agents today: an agent that wants to
change the theme must either drive the GUI or hand-edit TOML — both
exactly what the semantic API exists to prevent. This section is the spec
for closing that gap; it is not implemented by this document.

### 7.2 Proposed surface (mirrors the file API's model)

Same shape as the file API so hosts learn one pattern: policy grant →
typed request → `plan()` (validate + human description, no mutation) →
`execute()` (validate, apply, audit, undoable where meaningful).

```rust
// Proposed, in crabby-shell (settings_agent module) — not yet code.
pub enum SettingsRequest {
    ListPages,                                   // ids, labels, phases
    Search { query: String },                    // §5.3 index, same ranking
    GetPage { page: String },                    // rows + values + class
    Get { row: String },                         // one row, full detail
    Set { row: String, value: SettingsValue },   // toggle/choice/percent
    Reset { page: Option<String> },              // None = all (gated, §7.3)
    Undo, Redo,
}
pub enum SettingsValue { Bool(bool), Choice(String), Percent(u8) }
```

- `SettingsValue::Choice` takes the stable id (`"dark"`), never the
  display label or index — indices are a UI detail and reorder.
- Every row response carries: id, page, label, description,
  **classification** (§8.1), current value, allowed values/range, deep
  link (§5.5). An agent must be able to tell Stored from Applied without
  parsing prose, so classification is an enum in the API, not copy.
- `plan()` description example: "Set Theme to Dark (applies to shell
  chrome now)" vs "Turn Wi-Fi off (stored preference only; radio control
  not wired yet)". The honesty copy is generated from classification, so
  GUI, status line, and agent plan can never disagree.
- Execution reuses the exact `apply()` path the GUI uses (same validation,
  same `Effect`, same save). No second write path. If the shell is
  running, changes reflect live (theme/accent/wallpaper/text scale) or on
  next snapshot refresh; if it is not running, the file is updated and
  `Effect` is reported as `deferred` in the response — never claimed
  applied.
- Undo restores the previous value through the same path (including
  re-applying volume/brightness). Locked rows (`privacy.telemetry`) reject
  `Set` with a typed `Locked` error explaining why — the API must not
  offer a verb that pretends telemetry is negotiable.

### 7.3 Policy & safety (the part that matters)

- **Deny by default, grant per page, read ≠ write.**
  `SettingsPolicy::read_only([pages])`, `.allow_write([pages])`, mirroring
  `AgentPolicy` roots. No grant → `ListPages` shows only granted pages
  (an agent should not enumerate what it cannot touch).
- **Never agent-writable, regardless of grant** (human-only, §8.5):
  `accounts.auto_login`, any future sign-in/account-management row,
  `privacy.*` grants (an agent must not grant itself microphone/camera/
  location), network identity (DNS edit, VPN, proxy), security posture
  rows. These return `HumanOnly` with the deep link so the agent can ask
  the human to flip it. This list lives in the registry as a per-row
  `agent: Deny | ReadOnly | ReadWrite` field — decided when the row is
  authored, reviewed like code, default `ReadOnly`.
- **Snapshot redaction.** `GetPage` for Accounts/System returns hostname,
  current user, home path, other account names. Those are PII-adjacent:
  require the page grant, and support a policy flag `redact_identity`
  that replaces them with `"<redacted>"` for agents that only need, say,
  theme control. Audit log records row ids and outcomes, never values of
  identity rows.
- **Audit** JSON-lines, same format family as the file API
  (`seq`, `unix_time`, `actor`, `kind`, `row`, `outcome`, `detail`),
  stored outside any agent-writable location. Denials and dry runs are
  audited too.
- **Caps**: requests per session, search result count — same runaway-work
  reasoning as the file API. No raw-TOML verb, ever; the typed surface is
  the whole surface.
- **Coverage target**: every row in §4 that is `Info`/`Toggle`/`Choice`/
  `Stepper`/`Slider` is reachable via Get/Set subject to policy; `Nav`/
  `Button`/`List` actions (join Wi-Fi, forget device) are **out of scope**
  for v1 of the agent API and return `Unsupported` with a deep link.
  Registry test asserts: every row declares its agent class; no row is
  silently unreachable or silently writable.

---

## 8. Honest stub policy

This is the section that keeps Crabby Settings trustworthy while backends
catch up. It codifies what `settings.rs` already does informally
("rows that only persist a preference say 'stored'") and makes it
enforceable.

### 8.1 Classification (every row, exactly one)

| Class | Meaning | Copy requirement | Example |
|---|---|---|---|
| `Live` | Value read from the real system at snapshot time | Name the source ("From /etc/resolv.conf") | `network.dns` |
| `Applied` | Changing it changes the real system now | Say what it applies to | `personalization.accent` |
| `AppliedIfBackend` | Applies when backend/tool present, else stored | Status line must report which happened, every time | `sound.volume` |
| `Stored` | Preference persisted; nothing consumes it yet | Description contains "Stored" + what is pending | `network.wifi` |
| `External` | Opens another panel/app that owns the setting | Name the destination | Storage → Disk Management |
| `Locked` | Deliberately not changeable | Say why, permanently | `privacy.telemetry` |
| `Unavailable` | Hardware/backend absent on this machine | Say what is missing; row disabled, not hidden | Brightness on a desktop with no backlight (today: falls back to Stored copy — acceptable until `Unavailable` rendering lands) |

### 8.2 Rules

1. **No placebo controls.** A toggle that only writes TOML is `Stored`
   and labelled stored, or it does not ship. There is no third option
   where it looks live.
2. **Status line tells the truth after every interaction**, generated
   from classification: `"(applied)"`, `"(stored; <reason>)"`,
   `"(stored)"`. Today's `settings_action` pattern is the template;
   new effects extend it, never bypass it.
3. **Badges in search and agent API** carry the class (§5.3, §7.2). In
   the page itself, description copy carries it; a small "Stored" pill on
   the row is P1 polish, not a substitute for copy.
4. **Screenshots and marketing** may only show rows as they behave.
   A screenshot of Privacy toggles must not imply enforcement; release
   notes list Stored rows that became Applied as features, and never
   list a Stored row as a shipped capability.
5. **Promotion path**: when a backend lands, the same commit flips the
   class, updates copy, updates §1.2's table (or its successor), and adds
   the applied-path test. A row that is Applied in code but Stored in
   copy (or vice versa) is a bug of the same severity as a broken toggle.
6. **Empty/absent states are copy, not blanks**: "No DRM display
   detected", "No audio device detected", "None configured" — today's
   pattern. Every `Live` row defines its absent-state string in the
   module, tested with an empty snapshot.

### 8.3 Privacy-specific honesty

- Permission toggles (`privacy.location/microphone/camera`) are Stored
  until a permission broker mediates app access. Until then they are
  **preferences about the future**, default off, and copy must keep
  "per-app prompts pending" (or successor wording with the same meaning).
- Telemetry: locked off, no opt-in path, no "help improve Crabby"
  variant. If that ever changes it is a product decision with its own
  announcement, not a settings row quietly unlocking.
- `privacy.storage` shows the real file path (§6.2) and "local only,
  never uploaded" — both halves must stay true; if settings sync is ever
  proposed, this row and this policy are renegotiated first.

### 8.4 What "stored" must never become

Stored is a staging state with an owner and a pending-backend note, not a
graveyard. Each Stored row's module comment names the backend that will
apply it (compositor, NetworkManager, PipeWire, display manager, broker)
so §12 planning can group work by backend. A Stored row with no plausible
backend after two releases gets removed or reclassified `Locked`/
`Unavailable` with honest copy — it does not linger as decoration.

### 8.5 Confirm-gated & human-only rows

Confirm step (plain-language consequence + explicit confirm) required
for: auto-login on, reset all/page, forget network/device, DNS/proxy
edit, account add/remove, anything that can lock the user out or expose
the machine. Auto-login copy must state the security consequence
("anyone with physical access reaches your desktop without a password"),
not just "Stored; display-manager wiring pending" — fix when the row is
next touched, before the backend lands, so the warning precedes the
capability. These rows are also the agent API's human-only set (§7.3);
the two lists are one registry field, not two opinions.

---

## 9. Screenshot QA — Light / Dark / Glass

### 9.1 Current blocker (read first)

Per §1.4.1, the Settings panel currently renders identically (dark navy
glass, white text) in all three themes. The matrix below is therefore
both the acceptance test for the theme-token fix and the regression suite
after it. **Do not "fix" failing Light screenshots by adjusting the
checklist.** Expected results today: Glass ≈ pass, Dark ≈ pass-by-accident
(panel is dark), Light = fail. Record that baseline in the PR that wires
theme tokens, with before/after shots.

### 9.2 Theme contract the screenshots verify

- Panel, sidebar, row cards, text (primary/secondary), borders, focus
  ring, toggle off/on, choice segments, stepper/slider track+fill, badges
  all resolve from `ui::Theme` tokens for `Theme::light() / dark() /
  glass()`. No hard-coded `Color::WHITE`/navy in `draw_settings` or
  `draw_panel` after the fix (grep is part of QA).
- Accent colour composes with every theme: selected sidebar item, toggle
  on-state, choice selection, slider fill use the accent; text on accent
  stays readable for all 4 accents in all 3 themes.
- Glass is translucent over the wallpaper gradient: verify over all 4
  wallpapers, including the lightest (sunset) — text contrast is measured
  against the composited result, not the token.
- High contrast overrides in every theme: stronger card fill + border
  (today's alpha/border behaviour, tokenised), secondary text ≥ primary
  contrast floor.
- Text scale 130% in every theme: no clipped descenders, no row overlap,
  descriptions ellipsize rather than overflow (today's `text.fit`
  behaviour — verify, don't assume).

### 9.3 Capture recipe (deterministic, isolated)

```sh
# One shot: <theme> × <category>. Isolated prefs file per shot; never the
# developer's real settings. PPM → PNG with any converter (pure-Rust
# tooling preferred; conversion tool is not part of the product).
cat > /tmp/crabby-qa-settings.toml <<'EOF'
[personalization]
theme = "light"        # light | dark | glass
accent = "orange"
wallpaper = "deep-sea"
EOF
CRABBY_SHELL_VIEW=settings \
CRABBY_SETTINGS_CATEGORY=display \
CRABBY_SETTINGS_FILE=/tmp/crabby-qa-settings.toml \
CRABBY_SHELL_RENDER=/tmp/settings-light-display.ppm \
  cargo run -p crabby-shell
```

Caveats QA must handle, not discover: the render is 1280×800 PPM; the
device summary card and Accounts page show the **real hostname, username,
home path, CPU/memory** of the capture machine, and the desktop clock
shows real time — scrub or accept before publishing shots, and never
publish a shot with a real home path in release material. Snapshot-driven
rows (resolution, audio, interfaces, gateway, DNS) reflect the capture
machine; a VM shot will show VM hardware and possibly "No DRM display
detected" — label the environment in the QA report. Deterministic
snapshot seeding for QA (env-injected fixture snapshot) is a P1 integrator
task; until then, empty-state shots are captured by running where the
hardware is absent, and that environment is named in the report.

### 9.4 The checklist

Capture matrix (minimum): **7 categories × 3 themes** at 1280×800,
default accent/wallpaper, text 100%. Plus the variant rows below.
File naming: `docs/screenshot-settings-<theme>-<category>.png` for
published shots (existing `screenshot-crabby-settings.png`,
`screenshot-glass-settings.png`, `screenshot-settings-dark.png` predate
this scheme — rename or supersede when the matrix is first captured, in
one commit, updating references).

Per-shot checks (every cell of the matrix):

- [ ] Sidebar: all 7 categories legible, selected item clearly indicated
      by more than colour alone (fill + weight/indicator), initial-letter
      discs not clipped, hover state (where capturable) distinct from
      selected.
- [ ] Row cards: label + description fully legible, no overlap between
      text and control, no truncated label where space exists,
      ellipsized description ends with `…` not mid-glyph.
- [ ] Controls: toggle on/off/locked distinguishable at a glance (locked
      telemetry shows "Off" + visibly disabled); choice selected segment
      obvious; stepper bar fill matches percent label; info values
      right-aligned, not colliding with descriptions.
- [ ] Device summary card + hint/status line present, legible, not
      clipped by panel bottom; status line shows the §8.2 wording after
      an interaction shot (capture one per theme: change theme itself —
      the money shot).
- [ ] Contrast: primary text ≥ 4.5:1, secondary text ≥ 4.5:1 (aim;
      3:1 absolute floor for large text only), control boundaries ≥ 3:1
      against card, focus ring ≥ 3:1 against adjacent colours. Measure
      on composited pixels for Glass.
- [ ] No blank/tofu glyphs, no overlapping text, no beginner-made
      spacing — the project's standing visual bar applies to Settings
      first, since it is the surface users judge polish by.

Variant shots (each in all 3 themes unless noted):

- [ ] Accents ×4 on Personalization (selected states + sidebar).
- [ ] Wallpapers ×4 behind Glass Personalization (contrast over sunset
      is the risk case).
- [ ] High contrast on, Accessibility + Display.
- [ ] Text scale 130%, longest-description page (Privacy).
- [ ] Empty states: no DRM display, no audio device, no gateway/DNS,
      no other accounts (Accounts "None").
- [ ] Narrow panel 720px and 480px body widths (§5.1 collapse) once
      implemented; until then, record current breakage as the baseline.
- [ ] Search results + highlighted row (P1), deep-link landing highlight
      (P1), confirm dialog for auto-login/reset (when landed).
- [ ] i18n: longest-translation locale + RTL locale on Display/Privacy
      (existing `screenshot-i18n-ar-settings.png` /
      `screenshot-i18n-es.png` are the precedent; sidebar side flips in
      RTL, controls mirror, percent/values do not).
- [ ] Keyboard focus visible on sidebar, toggle, choice, stepper
      (once §5.4 lands; screenshot per theme).

Pass criteria: every matrix cell captured, checklist signed per theme
(not per shot — themes are the risk axis), contrast numbers recorded,
failures filed as issues with the shot attached. A theme that fails
contrast does not ship as a choice in `personalization.theme` until
fixed; offering Light while Light is unreadable is an §8 violation.

---

## 10. Integration instructions for `settings_*.rs` modules

For parallel workers each owning one page. The goal: N workers, N new
files, zero shared-file edits, one integrator commit that wires them.

### 10.1 File & ownership rules

- One page = one file: `crates/crabby-shell/src/settings_<page>.rs`
  (e.g. `settings_power.rs`, `settings_apps.rs`,
  `settings_time_language.rs`). Existing pages stay in `settings.rs`
  until the integrator splits them; **workers do not refactor
  `settings.rs`, `main.rs`, or `lib.rs`** — those are integrator-owned
  shared files. A worker's diff is exactly one new file (+ its tests
  inside it). If the contract below is insufficient, the worker reports
  the gap; they do not widen shared types unilaterally.
- Pure Rust, std + `foundation` only (same dependency surface as
  `settings.rs`). No new crate deps. Reading `/sys`/`/proc`/`/etc`
  directly is expected; shelling out follows §8/`AppliedIfBackend` rules
  and is declared in the module header.
- Module header comment states: page id, phase, classification of each
  row, backends pending, files/paths read. Honesty starts in the header.

### 10.2 The contract each module exposes

Build on the existing types (`Row`, `RowKind`, `Action`, `Effect`,
`Settings`, `Snapshot`, `Config`) — do not fork them. Each module
provides exactly:

```rust
//! settings_power.rs — Power & battery (settings.power), P1.
//! Rows: power.battery (Live), power.screen_off (Stored, compositor),
//! power.sleep (Stored, logind). Reads /sys/class/power_supply.

use crate::settings::{Action, Effect, Row, Settings, Snapshot};

pub const PAGE_ID: &str = "power";
pub const PAGE_LABEL: &str = "Power & battery";

/// Rows for this page. Pure: same (settings, snapshot) → same rows.
/// Absent hardware yields the module's empty-state copy, never a panic
/// and never an omitted row that search/deep-link expects to exist.
pub fn rows(s: &Settings, snap: &Snapshot) -> Vec<Row> { /* … */ }

/// Apply one interaction by row id. Return None if the id is not this
/// page's (integrator dispatch falls through). Locked/info rows return
/// Some((Effect::None, explanatory_status)).
pub fn apply(s: &mut Settings, id: &str, action: Action)
    -> Option<(Effect, String)> { /* … */ }

/// Search keywords per row id (§5.3), including synonyms.
pub const KEYWORDS: &[(&str, &[&str])] = &[
    ("power.battery", &["battery", "charge", "power"]),
    // …
];
```

Plus, inside the same file:

- **Config pair** if the page persists anything: field additions are
  proposed as a patch to `Settings` in the worker's report (integrator
  applies), with `from_config`/`to_config` logic supplied as free
  functions in the module (`load(&Config, &mut Settings)`,
  `store(&Settings, &mut Config)`) so the integrator wiring is
  mechanical. Validation/clamp/default per §6.1, with tests including
  corrupt-input fixtures.
- **Snapshot needs** declared, not taken: if the page needs system facts
  beyond today's `Snapshot`, the module defines its own
  `pub struct PageSnapshot` + `pub fn snapshot() -> PageSnapshot` with
  pure parsers (`parse_*` free functions over `&str`, unit-tested with
  fixture text — the `parse_passwd`/`parse_resolv` pattern). It does not
  edit the shared `Snapshot`. Integrator decides whether to fold it in.
- **Effects**: reuse `Effect::{None, Theme, Volume, Brightness}`. A page
  needing a new effect (e.g. `Effect::Power`) declares it in the report
  with the exact shell-side behaviour; integrator adds the variant and
  the `settings_action` arm. Workers never invent effect handling inside
  the module (no direct `Command` calls from `apply` — the shell owns
  side effects, as today with volume/brightness).
- **Classification & agent class per row**, as data the integrator can
  lift into the registry: a `pub const ROW_META: &[RowMeta]`-shaped table
  in the module (id, class §8.1, agent class §7.3, confirm-gated bool)
  until the shared registry type exists. If the shared type has landed by
  the time you read this, use it instead — check `settings.rs` first.
- **Tests in-file** (`#[cfg(test)]`): rows non-empty for default and
  empty snapshots; every row id unique and prefixed with the page id;
  apply() round-trips each control; locked rows are no-ops; corrupt
  config falls back; parsers handle fixture + garbage input. Target:
  `cargo test -p crabby-shell` green with the module included via a
  temporary `#[path]` harness locally, but the submitted diff does not
  touch `lib.rs`.

### 10.3 Integrator checklist (single wiring commit per batch)

1. `lib.rs`: `pub mod settings_<page>;` per module. `settings.rs`:
   add `Category` variants (append-only, §5.1 order), `Settings` fields,
   config load/store calls, registry entries (page, rows fn, apply fn,
   keywords, row meta). `main.rs`: dispatch `rows`/`apply` through the
   registry, new `Effect` arms, layout updates if row count/kinds exceed
   `SettingsLayout` assumptions.
2. Registry invariants as tests (fail the build, not a review comment):
   unique page ids, unique row ids, every row classified, every Stored
   row's description contains "Stored", every row has keywords or
   opt-out, every row declares agent class, deep-link parse/format
   round-trips for every page+row, `Category::from_name(label)` round-
   trips, sidebar order matches §5.1.
3. Update §1.2's table (or successor), hint line if bindings changed,
   `CHANGELOG.md`, and capture §9 matrix cells for new/changed pages.
4. Verify no shared-file edits snuck into worker diffs; verify
   `cargo fmt --check`, `cargo test -p crabby-shell`, full workspace
   tests, and the §9 screenshot pass for affected themes.
5. Merge order when batches collide: registry/types first, then pages in
   sidebar order, then search/deep-link/agent surfaces that consume the
   registry. Never merge a page whose rows render but whose
   classification/meta is missing.

### 10.4 Naming & id conventions

- Page ids: lowercase kebab (`time-language`), row ids:
  `<page>.<snake_case>` (`power.screen_off`), config sections:
  `[<page with underscores>]` (`[time_language]`). Existing ids are
  grandfathered exactly as-is (`network.airplane`, not
  `network.airplane_mode` — the config key differs from the row id today;
  new pages keep row id and config key aligned to avoid that trap).
- Labels are sentence case ("Night light", "Automatic login" — today's
  style). Descriptions are one short sentence, source or stored-reason
  included, no trailing period inconsistency within a page (today's copy
  mixes; new pages pick one and the integrator normalises on touch).

---

## 11. Functional QA & test plan (beyond screenshots)

- **Unit** (per module, §10.2): parsers, config clamp/fallback,
  apply() transitions incl. couplings (airplane/wifi), locked no-ops,
  empty-snapshot rows.
- **Registry** (integrator): §10.3.2 invariants.
- **Persistence**: round-trip all keys; unknown-key preservation
  (§1.4.2 regression); corrupt file → defaults; save failure surfaces;
  env-override path honoured and displayed.
- **Interaction**: mouse + keyboard parity for every control (§5.4);
  focus order; `1`–`7` regression; deep-link landings incl. unknown
  page/row; search ranking fixtures ("dark mode", "wifi", "telemetry",
  gibberish).
- **Backend honesty**: volume/brightness with backend present, absent,
  and failing — status line wording asserted in each case; external
  change readback (§1.4.3) once implemented.
- **Agent API** (when §7 lands): policy deny-by-default, human-only rows
  rejected with deep link, plan/execute parity with GUI apply, audit
  lines for completed/denied/dry-run, undo restores value + effect.
- **Manual/hardware** (named in QA report, never implied by CI):
  real backlight write, real PipeWire volume, Wi-Fi join, battery on a
  laptop, multi-display. CI/synthetic evidence is labelled as such —
  the project's standing rule.

---

## 12. Phasing & acceptance

| Phase | Ships | Acceptance gate |
|---|---|---|
| **P0 fixes** | Theme-token panel (§1.4.1), merge-preserving save (§1.4.2), brightness seeding (§1.4.3), airplane coupling (§1.4.4), auto-login warning copy (§8.5) | §9 matrix captured; Light readable; unknown-key test green |
| **P1** | Home + search + deep links (CLI/URI), keyboard focus model, System/Power/Apps/Notifications/Time & language pages (Live-read + Stored), Personalization → Taskbar sub-page, per-page reset, snapshot seeding for QA | Search/deep-link/focus tests; §9 variant shots; registry invariants in CI |
| **P1.5** | Agent settings API (§7) read + write for non-human-only rows | Policy/audit/undo tests; coverage registry test |
| **P2** | Backend wiring per Stored row (compositor: scale/night-light/cursor/motion; NetworkManager: Wi-Fi/VPN; PipeWire: input/per-app; broker: per-app privacy; PAM/display-manager: sign-in/auto-login), Bluetooth/devices control, Multitasking | Each row flips Stored → Applied with §8.2.5 same-commit rule + hardware evidence |

Definition of done for any Settings change: code + tests + classification
copy + registry/meta + §9 shots for affected themes/pages + changelog +
this doc's §1.2 updated if reality changed. "It compiles" is not done;
"it renders" is not done; done is honest, tested, and screenshot-verified
in Light, Dark, and Glass.

---

### 10.5 Reconciliation with the Batch B modules actually in the tree

Added after a tree check on 2026-12-15: fifteen page modules already
exist as untracked, unwired files —
`settings_accessibility.rs`, `settings_accounts.rs`, `settings_apps.rs`,
`settings_devices.rs`, `settings_display.rs`, `settings_gaming.rs`,
`settings_input.rs`, `settings_multitasking.rs`, `settings_network.rs`,
`settings_notifications.rs`, `settings_privacy_security.rs`,
`settings_search.rs`, `settings_storage.rs`,
`settings_system_update.rs`, `settings_time_language.rs` — each a large
standalone pure-`std` model (no shared-type imports, compiles/tests via
`rustc --test`, own honesty header). They are richer than §10.2's minimal
contract; the integrator adapts the contract to them, not vice versa.
Divergences to resolve in the wiring commit, explicitly:

1. **Persistence format split.** `settings.rs` uses foundation TOML;
   several modules (multitasking, search, …) define plain `key=value`
   text forms. Pick one on-disk format for shell settings (§6) and adapt
   the others at the boundary; two formats in one settings directory is
   a support bug waiting to happen. Unknown-key preservation (§1.4.2)
   must hold whichever wins.
2. **Page granularity differs from §4.** Privacy & Security are merged
   in `settings_privacy_security.rs` (this spec argued separate, §4.2 —
   if merged ships, the locked-telemetry row must remain top-of-page and
   deep-linkable as `privacy#privacy.telemetry` via alias); Gaming and
   Input exist as pages (this spec had Gaming unplanned and Input under
   Devices — both are fine as pages if their rows obey §8; add them to
   the sidebar grouping in §5.1 under Device); System/Update/Recovery/
   Remote Desktop/Clipboard/Multitasking share
   `settings_system_update.rs` while Multitasking also has its own
   module — one owner per row id, decide which.
3. **Search is two things.** `settings_search.rs` models the Search
   *settings page* (index roots, history, web-search privacy);
   §5.3 is search *within* Settings. Both are needed; do not let the
   page module's existence be mistaken for the settings search index,
   and give the page the id `settings.search` while the §5.3 index
   remains registry-generated.
4. **Agent permissions are per-module** (accounts, apps, gaming, input,
   multitasking, search, storage, time/language each model agent
   actions/permissions/audit). §7's central policy must become the
   single grant surface that *consumes* these per-module models —
   an agent must not face fifteen different permission dialects.
   Audit-log format unification is part of that work; "audit cannot be
   disabled" (time/language module) should become the global rule.
5. **Standalone models need adapters, not rewrites.** Each module's
   `rows`/`apply`-equivalent (names vary) gets a thin adapter in the
   registry mapping to shared `Row`/`Action`/`Effect` and §8.1
   classification. Where a module already returns typed stub errors
   (gaming's `StubError::NotImplemented`), map them to `Stored`/
   `Unavailable` status copy — never surface a raw error string as UI.

None of this invalidates §§4–9; it is the concrete merge list for the
integrator, and §10.3's checklist applies per module.

---

## 13. Open decisions (integrator / owner)

1. Canonical settings directory/file split (§6.2 recommendation:
   `~/.config/crabbyfiles/` + `shell-settings.toml`).
2. Home page in P1 vs keeping Display as landing page longer.
3. Whether `Effect` grows variants or becomes a small command enum as
   P2 backends land.
4. Agent API home: `crabby-shell` module vs `crates/core` beside the file
   agent (recommendation: shell, since `Settings`/`apply` live there;
   core stays file-only).
5. Snapshot seeding mechanism for deterministic QA (§9.3).
