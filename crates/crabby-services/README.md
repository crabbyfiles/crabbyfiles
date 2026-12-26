# Crabby Services

Standalone service manager on the Crabby UI engine. Pure Rust, no
new dependencies; the only external programs invoked are the
platform's own service tools, always with an argument vector and a
validated unit name. Nothing ever runs through sudo.

## Backends (honest state)

- **Linux systemd**: real via `systemctl list-units/list-unit-files/
  show` and `systemctl start|stop|restart|enable|disable|...`.
- **Linux offline** (no running systemd — container/rescue): unit
  files enumerated from `/etc`, `/run`, `/usr/local/lib`, `/usr/lib`,
  `/lib` `systemd/system` with systemd precedence; masked units
  (symlink to `/dev/null`), enablement links (`*.wants/`), and
  `[Unit]/[Service]/[Install]` parsing incl. dependencies. State is
  `Unknown` from files alone; a unique `/proc` cmdline match against
  `ExecStart` is labelled `proc-match`, never systemd state.
- **Linux SysV init**: `/etc/init.d` fallback when no unit files.
- **Windows SCM** (advapi32 FFI) and **macOS launchd** (`launchctl`):
  parsers fixture-tested, cross-checked, **not yet run on real
  Windows/macOS hardware** — OS errors surface verbatim.

Control actions go through a confirmation gate (GUI dialog or agent
`confirmed` flag), every attempt is audit-logged, and privilege
failures are reported, never escalated silently.

## GUI / CLI / agent

Search, state filters, detail pane (status, startup, PID, memory,
exec, unit file, Requires/Wants/After/Conflicts), Tab focus ring over
action buttons with Enter/Space to request (confirmation still
required), Light/Dark/Glass, labels in en/fr/de/es
(`--locale`, `CRABBY_SERVICES_LOCALE`), preferences persisted to
`~/.config/crabby-services/prefs.txt` (theme/filter/query/selection/locale; bounded load, atomic 0600 save). Unit-file parsing is bounded/sanitised, `Environment=` is never read, and credential-looking `ExecStart` arguments are redacted before display.

```
crabby-services [--theme light|dark|glass] [--locale en|fr|de|es]
crabby-services --once | --json | --export-csv
crabby-services --detail <id>          # incl. dependencies
crabby-services --render out.png [--demo] [--state dependencies|no-matches|failed|offline]
```

Agent verbs (bus): `services.list/get/actions_for/request_action`
plus `services.health`, `services.dependencies`, `services.export`.
Control is read-only by default in the facade; the live host grants
control with per-action confirmation.

## Limits

Offline listing cannot prove a service is stopped (only unique
/proc matches prove running).

System-admin depth (`src/units.rs` + `unitfiles`): `.socket`,
`.timer` and `.path` unit files parse alongside `.service`
(listen addresses, `OnCalendar`/monotonic schedules, path triggers,
triggered-unit defaults); template instances (`foo@bar.service`)
enumerate and templates instantiate with `%i/%I/%p/%n/%N` expansion
(plan/preview only); user-unit search paths and `--user` scope are
modelled; dependency-graph analysis reports missing deps, cycles,
conflicts and a deterministic start order; systemd timespans and an
`OnCalendar` subset compute next elapse in UTC (no timezone
database, labelled as such); journal tail is a validated
`journalctl` argv plan plus a redacting JSON parser, never executed
here. GUI/agent wiring for the new kinds and real systemd-host proof
are still owed. See `docs/TESTING_BACKLOG.md`.

## UI

Unified Crabby look from the shared `AppPalette` tokens (no
per-app palette fork): deep navy filter rail with counts, small
crab mark, command pill (accent dot cycles coral/teal/navy,
Light/Dark/Glass, Refresh), stat cards, search pill, service
table + detail pane, footer status pill. Shared density,
FramePacer and DamageSet: hover repaints only the damaged
region into a retained framebuffer; counts/visible rows are
cached between frames. Screenshots in `screenshots/`
(Light/Dark/Glass desktop + laptop, empty/error/loading/dialog;
demo data, labelled in-frame). Render QA env:
`CRABBY_SERVICES_RENDER_SIZE`, `CRABBY_SERVICES_STATE`
(render-only), `CRABBY_SERVICES_ACCENT`.
