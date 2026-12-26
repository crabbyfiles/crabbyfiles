# Crabby Lock

Lock-screen surface for the Crabby suite: clock/date, user
switching, masked PIN/password entry with lockout/backoff,
notification preview with privacy filtering, media controls,
battery/network status, auto-lock policy and accessibility
settings — on the shared Crabby UI engine (own
platform/render/text/theme crates, pure Rust, no frameworks, no
webview, no new dependencies, no emojis).

> **This does not lock your session.** It is a normal window: it
> does not grab input or cover other outputs. What changed: live
> mode now shows real feeds with source labels, an explicit
> logind lock *request* action is available (the system owns the
> real lock surface), and `--auth=unix-chkpwd` opts into real
> verification of the current user. Real session locking still
> belongs to the compositor / OS — see
> [`docs/LOCK_SCREEN.md`](../../docs/LOCK_SCREEN.md) for the
> Wayland `ext-session-lock`, X11, Windows and macOS paths.

## Modes

- **Live (default):** real feeds, refreshed periodically, each
  labelled with its source in the window:
  - users from `/etc/passwd` (uid 1000–59999, real login shell,
    capped/sanitised; `/etc/shadow` is never read, home paths
    are not retained; the current user is marked and selected);
  - battery from `/sys/class/power_supply` (`capacity`,
    `status`, energy/charge + power/current for a time
    estimate). No battery is an honest "No battery · AC power"
    state with no percentage — never a placeholder value;
  - network from `/proc/net/route` + `/proc/net/wireless` +
    `/sys/class/net/*/operstate` (Wi-Fi/Ethernet/offline, signal
    bars from link quality, VPN from tun/wg/tap/ppp interface
    presence). No SSID is shown: `/proc/net/wireless` does not
    provide one, so none is invented;
  - notifications from the Crabby Shell history file
    (`notifications.txt`, unread only, capped/hostile-safe
    parsing; privacy filter still applies, sensitive categories
    never show a body). The history file must be a regular,
    non-symlinked file owned by you (or root) and not
    group/world-writable, or it is refused as untrusted.
    Absent/refused history is an empty honest state;
  - media from MPRIS players on the session D-Bus
    (`org.mpris.MediaPlayer2.*`, `GetAll` player properties).
    Play/pause/next/previous and volume (only when the player
    reports a `Volume` property) drive the real player. No
    player is an honest empty state.
  Auth still fails closed by default (unavailable-backend stub;
  typed characters are discarded, length only).
- **`--auth=unix-chkpwd` (opt-in, live only):** real verification
  of the **current user only** via `/usr/sbin/unix_chkpwd`
  (argv array, no shell; secret + NUL on stdin; bounded wait;
  exit-code verdict; a missing helper fails closed as
  backend-unavailable). Selecting any other user is refused
  before the helper runs. Typed characters enter a capped secure
  buffer only in this mode — wiped on submit, clear, kind/user
  switch and drop, never in UI state beyond its length, not
  `mlock`ed. Cannot combine with `--demo`/`--state`/`--render`.
- **`--demo` / `--render`:** frozen clock, labelled sample
  users/notifications/media/battery/network, and a labelled demo
  auth stub that accepts any entry (its "Simulate reject" toggle
  previews lockout). Sample data appears only here.
- **Request system lock:** an explicit button asks logind to
  lock (`org.freedesktop.login1` `Session.Lock()`, falling back
  to `Manager.LockSessions()`), request-only semantics: the
  result is reported honestly and the window never claims it
  locked the session itself. In demo the request is not sent.

## Run

```sh
cargo run --manifest-path crates/crabby-lock/Cargo.toml
cargo run --manifest-path crates/crabby-lock/Cargo.toml -- --auth=unix-chkpwd
cargo run --manifest-path crates/crabby-lock/Cargo.toml -- --demo
cargo run --manifest-path crates/crabby-lock/Cargo.toml -- --theme glass --state pin --render out.png
```

States for QA: `locked`, `pin`, `password`, `lockout`,
`unlocked`, `error` (implies `--demo`).

## Window

Light, Dark and Glass themes (dialogs stay opaque in Glass),
on the shared `AppPalette` tokens (no local palette fork):
deep navy rail with section counts and feed sources, small
crab mark, command pill (accent coral/teal/navy via
`CRABBY_LOCK_ACCENT`, theme switch, feed refresh), footer
status pill, content capped and centred on desktop widths.
Hover repaints only the damaged region through the shared
density/FramePacer/DamageSet pacing; notification previews
are cached per feed generation + privacy. Screenshot QA:
`CRABBY_LOCK_RENDER_SIZE=WxH` (1000x720..3840x2160) and
render-only `CRABBY_LOCK_STATE=empty|error|loading|dialog`
force those states for `--render` only — they are refused
without `--render` so a live lock screen is never faked.
Bundled screenshots live in `screenshots/`
(`lock-<theme>-<size>-<state>.png`).
Left: clock/date, avatar and user switching, PIN pad or
password field, announcement line, unlock button with lockout
countdown. Right: notifications with a privacy cycle (hide
message text by default, hide all, or show content — sensitive
items never show a body), media session controls, system
status with feed source labels and the logind lock-request
button, auto-lock policy (idle timeout, suspend/lid, grace
period, media/user-switch toggles) and accessibility toggles
(large text, high contrast, reduce motion, announcements).
Tab switches user (when switching is allowed), Enter submits,
Escape clears/relocks. A typed entry left unchanged for 60
seconds is wiped. Settings-enforced policy fields refuse
toggles and are never written into prefs. User chips show the
first few accounts; duplicate/empty display names are
disambiguated in announcements and the accessibility tree.

Local offset discovery follows the Crabby Shell precedent:
`--offset-min`, else `CRABBY_TZ_OFFSET_SECS`, else
`date +%z` on Unix, else UTC — and the window labels which
source was used. `--now`/`--offset-min` are demo/QA-only and
refused in live mode; `--prefs` must be an absolute path; a
present-but-invalid `CRABBY_LOCK_THEME` or empty
`CRABBY_FAMILY_GATE_FILE` is an error, never a silent
fallback. Selecting another user in `--auth=unix-chkpwd`
mode is refused (current user only).

## Honest limits

- **Not a secure lock screen.** No compositor session lock, no
  input grab, no multi-output coverage. The logind action is a
  request; the OS owns the real surface and may refuse.
- `unix_chkpwd` verifies only the invoking user and only the
  password/PIN typed here; there is no direct PAM conversation
  (no expired-password change flow, smartcard, or fingerprint),
  and the secure buffer is wiped but not `mlock`ed.
- Lockout counters are in-memory and per user; production
  counters must live in the OS stack (PAM `faillock`, Windows
  account lockout) so they survive restart and user switching.
- Network has no SSID and no NetworkManager integration;
  battery is sysfs only (no UPower); media is MPRIS only (no
  SMTC/Now Playing).
- The agent API is read-only by construction: locked-state
  snapshot only, no unlock/switch/credential/policy action,
  notification count only. It is a library facade, not a
  network endpoint.
- No timezone database: fixed offsets, DST not applied.

## Core (`src/lib.rs`)

- `model` — users, notification privacy filter, media session,
  battery/network status (percent is `Option`: absent battery
  has none), length-only credential entry plus the opt-in
  `SecureEntry`/`SecureAuthenticator` pair, lockout/backoff
  policy and per-user controller, authenticator trait with
  unavailable + demo stubs, auto-lock policy decisions,
  accessibility settings. All state machines take `now` for
  deterministic tests.
- `live` — real feed parsers/readers (passwd, sysfs battery,
  /proc network, Crabby Shell notification history), MPRIS
  extraction/control over `platform::dbus_client`, the
  `unix_chkpwd` backend, and the logind lock request. Parsers
  are pure/injected-root and unit-tested.
- `agent` — read-only semantic facade with action catalogue
  and bounded, audited refusals; there is no unlock action.
  Read verbs: snapshot, accessibility tree, diagnostics.
  Mutating verbs are refused deny-by-default, confirmed or not.
- `shell` — accessibility/focus-order tree (notification
  count only, media state only, network kind only, credential
  node never reveals entry length), display-text sanitisation
  and validation diagnostics.
- `persist` — prefs load/save: corrupt/refused prefs fall
  back to secure defaults instead of disabling auto-lock;
  fd-relative, symlink-refusing writes on Linux/macOS.
- `time` — civil date/time conversion, fixed-offset
  formatting, offset discovery, countdown formatting.
- `png` — dependency-free PNG writer for screenshot QA.

## Tests

```sh
cargo test --offline -p crabby-lock
```

Includes lockout timing, entry masking, secure-buffer
wipe/cap/routing, privacy filtering, passwd/battery/network/
notification parsers, `unix_chkpwd` verdict mapping with a fake
helper (accept/reject/other-user/missing/timeout), MPRIS
`GetAll` extraction, and the agent API's no-unlock guarantee.
