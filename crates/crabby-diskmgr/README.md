# Crabby Disk Management

Disks, partitions and mounted volumes from `/proc/partitions`,
`/proc/mounts`, `/sys/block`, `/dev/disk/by-*` labels/UUIDs and
`statvfs` usage; Windows drive-letter volumes and macOS `diskutil`
models in `winmac` (parser-tested, real-hardware proof owed).

Bundle additions: read-only GPT/MBR/hybrid partition-table parser
with header/entry CRC32 verification and type-GUID names
(`--table <device-or-image>`, never writes), `/etc/fstab` model
(`--fstab`), persisted theme/locale/selected-disk preferences,
En/Fr/De/Es GUI chrome (109-key catalog in `table.rs`: header, cards, disk/partition/volume lists, footer actions, confirmation dialog, status line and window title; `--locale` or the header EN/FR/DE/ES button, persisted; device names, labels and mount points are data and never translated), agent list/actions/plan/execute API with identity-bound confirmation.

Safety: format/create/delete/resize are described, risk-labelled and
typed-confirmation-gated but DISABLED — they never execute, including
via the agent API. Mount/unmount go through `udisksctl`, filesystem check and
label change through UDisks2 D-Bus (polkit decides); system
mounts and shadowed/stacked mounts are refused.

Health/layout depth (`src/health.rs`): pure parsers for NVMe
SMART/Health log pages and ATA SMART attribute/threshold tables
with counter-driven assessments, GPT primary-vs-backup assessment
(512- and 4096-byte sectors, hybrid-MBR flag, plan-only recovery
verdict, never writes), and free-gap/1 MiB-alignment analysis.

Limits: no privileged SMART/NVMe ioctl is issued, so assessments
cover caller-supplied log bytes only, not a live drive verdict; no
LVM/RAID/ZFS pool model; GPT probe tries 512- and 4096-byte sectors; GUI chrome is localised en/fr/de/es
but CLI `--once`/`--json`, agent verbs and library denial
reasons (other than the disabled-destructive reason) stay
English; screen-reader proof owed.

## Screenshots

`crates/crabby-diskmgr/screenshots/` — Light/Dark/Glass at 2560×1440, Dark/Light laptop 1366×768, dialog and empty/error/loading states. Regenerate with `CRABBY_DISKMGR_RENDER_SIZE`, `CRABBY_DISKMGR_RENDER_STATE`, `CRABBY_DISKMGR_RENDER_DIALOG` (render refuses to overwrite; delete first).
