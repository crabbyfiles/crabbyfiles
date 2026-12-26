# Crabby Device Manager

Hardware devices grouped into Windows-Device-Manager-style
categories (Processors, Display, Network, Storage, USB, Input,
Audio, Power, System, Firmware, Other), with search, a
problems-only filter, a properties + diagnosis detail pane, and
confirmation-gated Enable / Disable / Uninstall / Rescan actions
backed by the semantic agent API in the library crate
(permission gating, mandatory confirmation for destructive
actions, audit log, undo where an inverse exists).

Linux enumeration is real (`/sys` PCI/USB/net/block/input/DRM/
sound/power/thermal/DMI, `/proc/cpuinfo`, ALSA cards); actions
write the documented sysfs control files and surface OS errors
verbatim. Windows (SetupAPI/CfgMgr32) and macOS
(`system_profiler` parsing) are parser-tested and
cross-checked, not yet run on real hardware; macOS actions are
not implemented and say so.

UI: unified navy/coral/teal tokens in one local place in
`src/main.rs` (`DevmgrTokens`, mirroring the merged Disk
overhaul; chief sequences the final palette decision), command
pill (locale | accent dot | Light/Dark/Glass | Refresh), search
toolbar with clickable problems toggle, stat cards, category
sidebar, device list, detail pane, status pill bar. Space /
radius / density come from the shared `crabby-suite-ui` density
metrics; redraws are coalesced with the shared `FramePacer`
(`motion.*`) and presented by `DamageSet` region from retained
framebuffers. Filtered rows, category/status/problem counts,
diagnosis and text measurements are cached (keyed by inventory
generation + filter), so frames do not re-probe or re-filter.

Limits: "Update driver" is not implemented on any platform
(no driver-store integration) and reports that instead of
pretending; a bound driver is reported as working, never "up
to date". Detail properties beyond the visible rows are
counted ("+N more"), not scrollable yet. Screen-reader proof
owed. The local navy token set is a deliberate fork from the
shared suite palette (whose Dark/Glass are neutral charcoal)
until chief's palette decision lands; swapping is one function
(`tokens_for`).

## Screenshots

`crates/crabby-devmgr/screenshots/` —
`device-<theme>-<size>-<state>.png`: Light/Dark/Glass at
2560×1440 (desktop) and 1366×768 (laptop), plus Dark desktop
empty/error/loading states. Regenerate with
`CRABBY_DEVMGR_RENDER_SIZE`, `CRABBY_DEVMGR_RENDER_STATE`,
`CRABBY_DEVMGR_ACCENT` (render refuses to overwrite; delete
first).
