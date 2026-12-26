# Crabby Login

Greeter / login screen for the Crabby suite: user list,
desktop-session picker, masked password/PIN entry with
lockout/backoff, power menu, language/keyboard picker and
accessibility options — on the shared Crabby UI engine (own
platform/render/text/theme crates, pure Rust, no frameworks, no
webview, no new dependencies, no emojis).

> **Preview by default; `--greetd` is the real greeter.** Without
> `--greetd` this is a normal window that does not log you in:
> sign-in fails closed (unavailable-backend stub), typed
> characters are discarded (length only), and power actions are
> planned/confirmed only. `--demo` uses a labelled stub that
> accepts any entry. With `--greetd` (requires `GREETD_SOCK`,
> refused honestly when absent) PAM prompts are relayed from
> greetd, answers come from a wiped secure buffer, and on
> success the selected session is started via greetd. See
> [`docs/LOGIN_SCREEN.md`](../../docs/LOGIN_SCREEN.md).

## Real readout, honest fallback

Outside `--demo`, the user list is a real read-only readout of
`/etc/passwd`, filtered like a display manager (uid 1000–60000,
real login shell; `/etc/shadow` is never read, home paths are
not retained). Sessions are discovered from
`/usr/local/share/{wayland-sessions,xsessions}` and
`/usr/share/{wayland-sessions,xsessions}` (`Name`/`Exec`/
`NoDisplay`/`Hidden` parsed). When a readout finds nothing — or
in `--demo` — labelled sample data is shown and the window's
source line says so; **greetd mode refuses to log in sample
users or start sample sessions**. `--real` forces the real
readout even for screenshots.

## greetd mode (`--greetd`)

- Enables `crabby-auth`'s `greetd-ipc` feature from this crate's
  `Cargo.toml`. `GREETD_SOCK` must be set (greetd sets it);
  absent/empty is an honest refusal, never a fake greeter.
  Cannot combine with `--demo`/`--state`/`--render`.
- Pressing Sign in validates the user/session (real, parseable
  `Exec`), family limits and lockout first, then
  `create_session(selected user)`. PAM `auth_message` prompts
  are relayed into the announcement line and entry kind:
  `secret` (masked), `visible` (shown, by definition), and
  `info`/`error` (shown, then acknowledged). Answers are posted
  from the secure buffer, which is wiped on submit, clear,
  user/session switch, cancel and drop (capped, not `mlock`ed).
- On PAM success, `start_session` is sent with the selected
  session's `Exec` parsed to argv — Desktop Entry field codes
  (`%f %F %u %U %i %c %k`, unknown codes) stripped, `%%` kept
  literal, quoting honoured, empty/hostile commands refused,
  never a shell — plus a minimal environment (`LANG` from the
  language picker, `XDG_SESSION_TYPE`). The greeter then exits.
- `cancel_session` is sent on user/session switch, Escape
  during a prompt, and window close. Auth failures feed the
  per-user lockout counters; protocol failures drop the
  connection so a retry reconnects cleanly.
- Power actions, after the existing deadline-bound
  confirmation, call logind `PowerOff`/`Reboot`/`Suspend` with
  `interactive=false`; refusals are reported honestly. In
  preview/demo they remain plan-only.

## Accessibility and keyboard (live mode)

Demo keeps screen-reader/OSK/magnifier/keyboard model-only; large-text, contrast, motion and announcements visibly apply in demo. In live mode (preview or greetd),
explicit user changes attempt the real thing with fixed-argv
allowlists and honest status:

- Screen reader: launches `orca --replace`; toggling off stops
  the child Crabby started.
- On-screen keyboard: launches `onboard`, falling back to
  `squeekboard`; off stops Crabby's child.
- Magnifier: `gsettings set
  org.gnome.desktop.a11y.applications
  screen-magnifier-enabled true/false`.
- Keyboard picker: applies via `setxkbmap` and reads back with
  `setxkbmap -query` (honest failure on pure Wayland or when
  the tool is missing). Language selection is passed as `LANG`
  to the session greetd starts; in preview it is stored for the
  next session, not applied to the running process.

## Run

```sh
cargo run --manifest-path crates/crabby-login/Cargo.toml
cargo run --manifest-path crates/crabby-login/Cargo.toml -- --demo
cargo run --manifest-path crates/crabby-login/Cargo.toml -- --greetd   # under greetd
cargo run --manifest-path crates/crabby-login/Cargo.toml -- --theme glass --state power --render out.png
```

States for QA: `greeter`, `password`, `pin`, `lockout`, `error`,
`power`, `signed-in` (implies `--demo`). `--render` never
clobbers: the destination must not exist, and `--real`
screenshots can contain real display names.

## Window

Light, Dark and Glass themes (credential field and dialogs stay
opaque in Glass). Left: clock/date, avatar initials, masked
entry, PIN pad or keyboard hint, announcement line, Sign in
button with lockout countdown. Right: user list, session
picker, language/keyboard steppers, accessibility toggles, and
the power menu — Sleep / Restart / Shut down open an opaque
confirmation (plan-only in preview, logind in greetd mode).
Tab/Shift+Tab switches user, Ctrl+Tab switches session,
Enter signs in/answers (and confirms a power dialog),
Escape clears, cancels the greetd conversation, or cancels
the power dialog.

## Honest limits

- Preview/demo do not log you in; only `--greetd` under a real
  greetd does. There is no direct PAM conversation in this
  crate (PAM lives inside greetd), and no Winlogon credential
  provider / loginwindow path yet.
- The secure buffer is wiped but not `mlock`ed; the greeter
  session setup (compositor, seat, recovery path) is greetd's
  and the deployment's responsibility.
- Lockout counters are in-memory and per user; production
  counters must live in the OS stack (PAM `faillock`, Windows
  account lockout).
- Language applies to the started session, not retroactively
  to the greeter process; keyboard application is X11
  (`setxkbmap`) and will honestly fail on pure Wayland.
- The agent API is read-only by construction: privacy-filtered
  snapshot only, no login/unlock/credential/switch/power
  action. It is a library facade, not a network endpoint.
- No timezone database: fixed offsets, DST not applied.
- Greeter UI text/date remain English and 12-hour by default
  regardless of selected locale; locale is passed to the
  started session as `LANG`. Caps Lock state is not sensed
  in greetd mode (the chip says `caps?`).

## Core (`src/lib.rs`)

- `model` — users, sessions, length-only credential entry plus
  the greetd-only `SecureEntry`, lockout/backoff, authenticator
  trait with unavailable + demo stubs, greeter controller,
  power plan/confirm state machine, locale/keyboard picker,
  accessibility settings. All state machines take `now` for
  deterministic tests.
- `discover` — `/etc/passwd` parsing/filtering and XDG
  session-directory discovery (pure parsers, unit-tested).
- `live` — greetd conversation driver over `crabby-auth`'s
  `greetd-ipc` client (fixture-tested over a socketpair),
  Desktop Entry `Exec` argv parsing, session environment,
  logind power, accessibility tool launching (allowlist), and
  `setxkbmap` apply/read-back.
- `agent` — read-only semantic facade with action catalogue
  and bounded, audited refusals; there is no login action.
  Read verbs: snapshot, accessibility tree, diagnostics.
  Mutating verbs are refused deny-by-default, confirmed or not.
- `shell` — accessibility/focus-order tree (credential node
  never reveals entry length), display-text sanitisation for
  hostile readout labels (control/bidi/zero-width stripped,
  length capped) and validation diagnostics. Discovery and
  prefs parsing are bounded and fail-safe: symlinked/huge
  session files are skipped, duplicate keys are first-wins,
  and power confirmations expire after 30 s.
- `time` — civil date/time conversion, fixed-offset
  formatting, offset discovery, countdown formatting.
- `png` — dependency-free PNG writer for screenshot QA.

## Tests

```sh
cargo test --offline -p crabby-login
```

Includes passwd filtering, desktop-session parsing/discovery,
Exec argv parsing (quotes/field codes/hostile), greetd
conversation handling against a fixture greetd (secret/visible/
info prompts, auth failure, cancel, start), secure-buffer
wipe/cap/routing, lockout timing and per-user isolation, entry
masking, power plan/confirm, locale cycling, a11y/xkb
allowlists, and the agent API's no-login guarantee.

## UI overhaul (shared AppPalette)

Navy rail (small crab mark, no tile), command pill
(accent dot cycles coral/teal/navy | Light/Dark/Glass),
footer status pill, content capped at 1720 and centred at
desktop widths. All colours resolve from the shared
`AppPalette` (no local fork); density, `FramePacer` and
`DamageSet` hover-damage are picked up from the shared UI
library, with pending full redraws hoisted outside the loop
so hover can never suppress a dialog/lockout frame.
Render QA env (strict, exit 2): `CRABBY_LOGIN_RENDER_SIZE=WxH`
(1000x720..3840x2160, render-only),
`CRABBY_LOGIN_STATE=empty|error|loading|dialog` (render-only;
dialog arms the power confirmation, never executes),
`CRABBY_LOGIN_ACCENT=coral|teal|navy`. Screenshots in
`screenshots/` are real `--render` frames, sample data
labelled in-frame; loading is render-QA only.
