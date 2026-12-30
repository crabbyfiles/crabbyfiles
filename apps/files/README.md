# Crabby Files (Explorer) — Leap-1 finalization

Tier-1 flagship. Manifest: `app.toml` in this directory (schema:
`docs/APP_MANIFEST.md`); generated listing/website data under
`generated/` is produced by
`python3 tools/app-manifest/app_manifest.py generate files` and
must never be hand-edited. Validate all manifests with
`python3 tools/app-manifest/app_manifest.py check`.

Identity: package/binary id `crabby-files` (target), crate still
`crabbyfiles` in `crates/app` on `crates/core` — the rename is an
owner decision recorded in the manifest `[owner] todo`, because it
can break existing winget/Store identity. Icon master:
`assets/icons/suite/crabby-files.svg` (ico/icns/png size generation
still owed by the manifest pipeline). Accent `#E4572E` is a
proposal; the icon background does not match it yet.

Associations are proposed only (`inode/directory`,
`x-scheme-handler/file`, matching `packaging/linux/crabbyfiles.desktop`);
`default_for` is empty — Crabby Files claims no default-handler
role until the owner decides per platform.

Agent surface: `files.*` verbs in `crates/crabby-agent` over the
`crabby_core::agent` policy (granted roots, deny-by-default,
confirmation for mutations, undo tokens). `files.health` reports
grant counts/caps and audit/undo state without exposing root
paths.

Honest limits live in the manifest `[limits] honest_limits` and
owed verification in `docs/TESTING_BACKLOG.md` (Explorer section):
real-Windows/Mac/LAN proof, real FTP/SMB interop, signing.

Leap-2 depth (chief/explorer-leap2): move-overwrite staging (old
destination restored on failure/cancel, never destroyed first),
root/dotdot delete+trash guards, bounded undo history, freedesktop
trash traversal/crafted-info/symlink hardening, capped in-memory
search index + bounded content scan, hard-link-aware
`usage_report`, bounded/cancellable duplicate scan with partial
pre-hash and stable full hash (dialog reports partial scans),
path-free `Agent::health`, batch-rename footer/buttons localized.
No new agent verbs, so the agent catalog and gallery are unchanged.
