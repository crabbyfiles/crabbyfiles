# Crabby Recovery

Restore points, backup status, startup repair, system reset and
recovery-drive planning on the Crabby UI engine. Pure Rust, no
external dependencies.

## Safety posture

Read-only scanning and gated plans only. Restore, reset,
recovery-drive writes and retention pruning are disabled by
construction: the model says so, the GUI shows so, and the agent
API denies them with an audit entry. Creating a restore point
stops at a reviewed plan (label + usable provider + admin
acknowledgement + typed phrase); execution needs a privileged
helper that does not exist yet. No provider commands
(Timeshift/snapper/btrfs/VSS/tmutil) are ever run.

## Surfaces

- GUI sections: Restore points, Backup status, Startup repair,
  System reset (disabled), Recovery drive. Keyboard: 1-5
  sections, arrows select points, F5/Ctrl+R refresh, Tab/Shift+Tab
  + Enter via SuiteA11y semantic hits (focus ring drawn).
- i18n: En/Fr/De/Es UI labels (`--locale`, `CRABBY_RECOVERY_LOCALE`,
  persisted pref). Provider/detail text stays English.
- Prefs: theme/section/locale persisted under
  `$XDG_STATE_HOME/crabby-recovery/prefs.txt`
  (`CRABBY_RECOVERY_PREFS` overrides); corruption-tolerant.
- CLI: `--once`, `--json`, `--export-csv`, `--render out.png`,
  `--demo` (sample data, labelled), `--theme`, `--section`,
  `--dialog create|drive|reset`.
- UI: shared `AppPalette` navy rail + command pill (accent
  coral/teal/navy, Light/Dark/Glass, Refresh), shared density,
  FramePacer/DamageSet hover damage with pending-full-redraw
  coalescing, derived readiness/retention/drive-plan cache.
  Render QA env: `CRABBY_RECOVERY_RENDER_SIZE`,
  `CRABBY_RECOVERY_STATE=empty|error|loading`,
  `CRABBY_RECOVERY_ACCENT` (strict-validated). Screenshots in
  `screenshots/` (Light/Dark/Glass desktop, laptop, states).
- Agent verbs: `recovery.summary/list/get/health/export`
  (Read), `recovery.plan_create/plan_drive/plan_retention`
  (Plan, plan-only). Execute/restore/reset/write are not
  registered and are denied if called directly.

## Honest limits

- No privileged helper: nothing destructive or creative runs.
- Windows/macOS provider parsing is fixture-tested, not proven
  on real Windows/Mac hardware.
- i18n covers UI labels, not provider detail strings.
- No real screen-reader verification yet.
