# Crabby Event Viewer

Standalone system log viewer on the Crabby UI engine. See
[`docs/EVENT_VIEWER.md`](../../docs/EVENT_VIEWER.md) for sources,
the gated-clear policy, the semantic agent API, honest platform
stubs, and workspace integration steps.

Exports (GUI and CLI `--out` alike) are create-new and
owner-only (`0600` on Unix): an existing output path,
including a symlink, is refused rather than overwritten,
since log exports can hold secrets. CSV export neutralises
spreadsheet formulas, including whitespace-prefixed ones.

```
cargo test --manifest-path crates/crabby-eventviewer/Cargo.toml
cargo run  --manifest-path crates/crabby-eventviewer/Cargo.toml -- --sample
```

Correlation depth (`src/correlation.rs`): message fingerprinting
(numbers/UUIDs/IPs/paths/hex collapse) groups recurring failures,
burst detection finds dense warning-or-worse windows, timeline
buckets summarise levels over time, and fixed-offset timestamp
formatting is arithmetic only (no DST/timezone-database claim).
Reports export as text/CSV with spreadsheet-formula guarding.
Events without epoch timestamps are counted and excluded from
time-window math, never silently placed.

UI overhaul: navy rail (sources + level toggles), command
pill (accent dot | Light/Dark/Glass | Refresh), shared
`AppPalette` tokens (no local fork), content capped at
1720 on desktop, cached visible/analytics derivation, and
shared FramePacer/DamageSet hover damage with pending full
redraws surviving coalesced hover. Screenshots in
`screenshots/` (Light/Dark/Glass desktop, laptop, and
empty/error/loading/dialog states; sample data, labelled
in-frame). Render QA env: `CRABBY_EV_RENDER_SIZE=WxH`,
`CRABBY_EV_ACCENT=coral|teal|navy`,
`CRABBY_EV_STATE=empty|error|loading` (render-only;
loading never claims async progress — reload is
synchronous).
