# Updates

How CrabbyFiles updates itself, and how a release is signed.

## Current state (honest)

**There is no update server and no release signing key yet.** The
pinned key (`UPDATE_PUBLIC_KEY` in `crates/core/src/update.rs`) is
`None` and the manifest URL setting is blank, so the app reports
"No update server configured yet (pre-release build)" instead of
pretending to check. The mechanism below is complete and tested;
it activates when a key + URL are configured.

Developers can run their own signed manifest today in a **debug
build**:

```sh
CRABBY_UPDATE_URL=https://example.com/crabbyfiles/manifest.json \
CRABBY_UPDATE_PUBKEY=<64 hex chars> \
crabbyfiles   # debug build only
```

In **release builds both environment overrides are inert** — a
pinned key that an env var can replace is not pinned, so a
launcher, shortcut, or parent process cannot repoint update trust
to its own key/server. A pinned key also always wins over an env
key in debug builds. The manifest URL in Settings → About stays
honored (it is user-typed configuration), but a URL alone is never
trusted without the pinned key.

## Trust model

1. The manifest is fetched over **HTTPS** with our own TLS 1.3
   stack. Plain HTTP is refused except to loopback (developer
   servers), including after redirects.
2. The manifest envelope carries an **Ed25519 signature** over the
   canonical JSON of the inner manifest, verified against a public
   key pinned in the binary. A compromised server/CDN cannot forge
   a release without the offline signing seed.
3. The downloaded artifact must match the **SHA-256 and size** in
   the signed manifest before it is staged, is re-hashed
   immediately before replacing the executable, and must look like
   an executable image (ELF/PE/Mach-O magic) or it is refused.
4. Nothing downloads or installs without the user asking:
   check-on-startup is off by default, the download is a button,
   and installing is "Restart now" or the next start.

## Manifest format

```json
{
  "manifest": {
    "version": "0.2.0",
    "notes": "Faster search and a pile of polish.",
    "published": "2026-12-20",
    "artifacts": [
      {
        "platform": "linux-x86_64",
        "url": "https://example.com/releases/0.2.0/crabbyfiles",
        "sha256": "<64 lowercase hex>",
        "size": 1565208
      },
      {
        "platform": "windows-x86_64",
        "url": "https://example.com/releases/0.2.0/crabbyfiles.exe",
        "sha256": "<64 lowercase hex>",
        "size": 1600000
      }
    ]
  },
  "signature": "<128 hex chars>"
}
```

- `platform` is `<os>-<arch>` as in Rust's `std::env::consts`
  (`linux-x86_64`, `windows-x86_64`, ...).
- The signature covers the **canonical JSON** of the inner
  `manifest` object: keys sorted, no whitespace, minimal string
  escaping, integers only (floats are rejected by the parser).
  Envelope key order and whitespace therefore don't matter.
- Versions compare as `MAJOR.MINOR.PATCH[-prerelease]`; a release
  outranks its prereleases. Downgrades are never offered.

## Install flow

1. Check (manual button, palette "Check for Updates", or the
   opt-in startup check) → dialog with version, size, notes.
2. Download → verified → staged at `<data>/updates/staged.bin`
   with a `staged.json` marker **and the signed manifest
   envelope** (`manifest.json`). The marker alone is never
   trusted: at startup/restart the envelope is re-verified
   against the pinned key, the version must be newer than the
   running one (anti-downgrade), the artifact must match this
   platform, and the marker must match the signed artifact
   exactly. A planted binary+marker pair, a tampered envelope,
   or a legacy unsigned stage is discarded, never applied.
   With no key configured, no staged update can apply.
3. "Restart now", or the next launch: the running executable is
   renamed to `<exe>.old` (allowed while running on Windows and
   Linux), the staged file moves into place, and the process
   re-executes. `<exe>.old` is removed on the following start.
   If the replace fails midway, the old binary is rolled back.

Limits: whole-artifact download in memory (256 MiB cap), no resume,
one artifact per platform (the raw executable, not an installer
package). Delta updates exist for the store manifest (below); the
core self-update manifest does not carry deltas yet.

## Signing a release

The signing seed is the crown jewel: generate it offline, keep it
off any server, back it up like a code-signing key. Only the
public half goes in the binary.

```rust
// foundation::verify — Ed25519 via ed25519-dalek, no external tools needed.
let seed: [u8; 32] = /* 32 random bytes from the OS RNG, offline */;
let public = foundation::verify::ed25519_public_key(&seed);
// Paste `public` into UPDATE_PUBLIC_KEY in crates/core/src/update.rs.

let manifest = crabby_core::Manifest { /* version, notes, artifacts */ };
let envelope = crabby_core::build_signed_manifest(&manifest, &seed);
// Publish `envelope` at the manifest URL over HTTPS.
```

Signing runs on `ed25519-dalek` (our own variable-time reference
implementation is kept labeled in `foundation::verify` for
dual-run tests, not used for signing). Keep the seed offline
regardless; signing is not exposed in the app. Key rotation: ship a release signed by the old key whose
binary pins the new key; there is no in-band rotation, by design.

## Crabby Store remote manifest

The store (`crates/crabby-store`) has the same trust model with its
own text manifest format: HTTPS fetch (plain HTTP loopback-only,
redirect hops re-validated before following so HTTPS cannot be
downgraded), Ed25519 verification against a pinned key
(`STORE_PUBLIC_KEY`, currently `None`), then artifact download
with size + SHA-256 verification before install staging. No
production store server or key exists yet, so the GUI says so and
downloads stay labeled simulated. Developers can run a fixture:

```sh
CRABBY_STORE_MANIFEST_URL=http://127.0.0.1:8080/manifest.txt \
CRABBY_STORE_PUBKEY=<64 hex chars> \
crabby-store   # debug build only; release env overrides are inert

crabby-store --check-remote https://example.com/manifest.txt --pubkey <64 hex>
crabby-store --download com.crabbyfiles.files \
  --manifest-url https://example.com/manifest.txt --pubkey <64 hex> \
  --stage-dir ./stage --install-dir ./install
```

Staging/install writes verified bytes under
`<root>/<app-id>/<version>/artifact.bin` and never executes an
installer. Key ceremony and the three kinds of signing
(Ed25519 manifest vs Authenticode vs Developer ID) are in
`docs/SIGNING.md` / `docs/SIGNING_CEREMONY.md`.

### Remote catalog, freshness, and the offline cache

A verified manifest is merged into the local catalog
(`merge_remote_catalog`): known apps take the manifest's
version, exact size, and release note; unknown apps are listed
with only what the manifest states (publisher/license "Not
stated in manifest" — never invented). Freshness is checked
separately from the signature, because a replayed old signed
manifest verifies perfectly: manifests older than the last one
accepted on the device (rollback) or dated more than an hour
ahead of the device clock are refused; stale manifests (over
30 days) load from the on-disk cache labeled stale for offline
browsing. The cache stores the exact signed bytes and
re-verifies on every load. `--check-remote --cache-dir <dir>`
runs the anti-rollback gate and updates the cache.

### Delta updates

Manifest entries may carry signed `delta:` lines: a binary
patch (`CRABDLT1`, rolling-hash block matching in
`crates/crabby-store/src/delta.rs`) from a specific installed
version+artifact-hash to the new artifact. The delta file's
own size + SHA-256 are pinned in the signed manifest; applying
re-verifies the base hash, bounds-checks every copy op, and
verifies the reconstructed target against the signed entry
before staging. Any mismatch falls back to the full verified
download — never a partial install. Deltas at or above 90% of
the full artifact are refused at manifest validation.

```sh
crabby-store --make-delta old.bin new.bin --out update.crabdlt \
  --app-id com.crabbyfiles.files --from-version 0.1.3 \
  --delta-url https://<host>/update.crabdlt   # prints manifest line
crabby-store --download com.crabbyfiles.files \
  --manifest-url https://<host>/manifest.txt --pubkey <64 hex> \
  --stage-dir ./stage --base-file ./installed/artifact.bin \
  --from-version 0.1.3
```

## Crash logs and session restore

Related reliability pieces, documented here because they share the
"what happens when things go wrong" story:

- A panic hook writes `<data>/crashes/crash-<unix>.log` (version,
  OS/arch, panic message + location, thread, backtrace). Local
  only, never uploaded — see `docs/PRIVACY.md`.
- The window session (tabs, dual pane, sort/view, selection) is
  snapshotted to `<data>/session.toml` while running. If the
  previous exit was unclean (crash/kill/power loss), startup
  offers "Restore previous session?" instead of silently losing
  the tabs.

## Distro update channel (Leap 6: Debian base wired, Crabby channel gated)

The installed Crabby Linux system needs two channels, kept
separate so neither can impersonate the other:

1. **Debian base**: stock Debian trixie security/updates suites
   only, verified by Debian's archive keyring already in the
   image. Crabby never re-signs or mirrors Debian packages.
   Wired: `build-iso.sh` builds with the security suite enabled
   and the image ships deb822 sources
   (`etc/apt/sources.list.d/crabby-debian.sources`) plus the
   user-initiated `crabby-update-check` status wrapper (`--status`
   parses deb822 stanzas as apt does — case-insensitive fields,
   continuation lines: per-suite presence in enabled stanzas,
   Signed-By naming an existing non-empty regular keyring file,
   main component, no `Trusted` bypass,
   Debian URIs only, duplicate fields malformed; incomplete
   channel exits 3; extra arguments refused). `--check`
   (package-list refresh) is gated root + installed-session like
   download, and every apt invocation (check, simulation,
   download, apply) is pinned to that one sources file
   (`-o Dir::Etc::sourcelist=... -o Dir::Etc::sourceparts=-`,
   unauthenticated/insecure repositories refused by `-o`
   overrides), so another `sources.list.d` stanza or an
   `apt.conf.d` setting cannot bypass the channel gate. The
   apply flow is
   `crabby-update` in the image: `--plan` (read-only channel
   status + parsed apt simulation), `--download` and `--apply`
   as separate explicit root steps. The simulation gate refuses
   the whole transaction on any downgrade, removal, or
   unauthenticated package; apply is refused in a live session
   (replace the ISO, keep persistence), refuses a kernel update
   with no distinct-version existing kernel in `/boot` to fall
   back to (symlinks and `*.dpkg-old` leftovers do not count),
   and requires `--i-understand-no-snapshot` when no snapshot
   tool (snapper/timeshift) is configured, so the missing
   rollback story is an explicit user decision, never a silent
   default. The simulation's exact `pkg=version` pins are what
   download/apply install (never a bare `upgrade` re-resolved
   at apply time): the pinned transaction is re-simulated
   first and refused if apt wants anything beyond the pins,
   `--download` records its pins and `--apply` refuses if the
   transaction changed since, and `--apply` takes the
   pre-update snapshot itself (`snapper -c root create --type
   pre` / `timeshift --create`), recording the snapshot id in
   the journal for `--rollback-plan`; a snapshot failure
   refuses the apply unless `--i-understand-no-snapshot` was
   given explicitly.
   Read-only `--status` reports channel, live/installed session,
   snapshot tool, kernel count, and the last-apply journal;
   `--rollback-plan` prints the exact manual snapper/timeshift
   rollback steps (executing nothing, referencing the recorded
   pre-update snapshot id when one exists) or refuses honestly
   when no snapshot tool exists. Apply writes a guarded journal
   entry (`/var/lib/crabby-update/last-apply.txt`, symlinked
   state dir or journal refused, `mktemp` in the state dir +
   fsync + rename) recording the transaction and snapshot id
   before apt runs; apt replaces the process, so the journal
   claims apply intent only, never apt's exit status.
2. **Crabby suite**: a Crabby apt repository carrying only
   `crabby-*` packages, signed by a dedicated offline key whose
   public half is pinned in the image at build time. No key
   exists yet; creating one, hosting the repo, and any spending
   are owner-gated (signing/release hard gate). Until then the
   image must state "no Crabby update channel" honestly instead
   of pointing at an unsigned or placeholder repo.

Rules: updates are user-initiated (check/download/apply are
separate explicit steps, mirroring the app updater above); a
failed signature, hash, or downgrade check refuses the whole
transaction; kernel/initrd updates keep the previous boot entry
until the new one boots successfully once; home-only persistence
is never touched by system updates; live-ISO users update by
replacing the ISO, keeping the persistence partition. Repo
hosting is still an open decision for owner/chief, recorded
here so the gate in DISTRO_INSTALLER.md (item 6) has a concrete
design to review.

Snapshot setup staging is `crabby-snapshot-setup` in the image
(`--status`, the default; `--plan`; `--apply`; `--boot-apply`,
run every boot by `crabby-snapshot-setup.service`, gated off
recovery/smoke boots). `--boot-apply` is the first-boot wiring:
on an installed btrfs root it stages the config once so
`crabby-update`'s snapshot gate can pass without the
`--i-understand-no-snapshot` override, on live/ext4/no-snapper
systems it logs a skip and exits 0 (never failing the boot),
later boots log already-ready and write nothing, and an
interrupted staging is completed without touching the existing
config. On an installed
btrfs root with snapper installed, `--apply` (root only) stages
the snapper `root` config (`SUBVOLUME="/"`, `FSTYPE="btrfs"`,
timeline creation on) and creates `/.snapshots`; `--plan`
reports would-proceed/would-refuse and writes nothing. Apply
refuses, writing nothing, in a live session (`boot=live`), on a
non-btrfs root, when snapper is absent, when a snapper config
already exists, or through symlinked path components. Timeshift
is only reported — ready when a valid
`/etc/timeshift/timeshift.json` (a JSON object carrying a
backup-device choice) and the timeshift binary are present,
otherwise "installed, not configured (backup device choice
required)" — because configuring it needs a backup-device
choice the tool must not invent. Readiness is a content check,
not a filename check: snapper counts as configured only when
the binary is present, the root config actually carries
`SUBVOLUME="/"` and `FSTYPE="btrfs"`, and `/.snapshots` exists
(`crabby-update` applies the same rule), and a relative or
symlinked `CRABBY_ROOT_PREFIX` fixture root is refused.
Converting an empty plain `/.snapshots` to a real btrfs
subvolume is shipped: `--convert-subvolume` does it explicitly
(root, installed system, staged config; a non-empty plain
directory is refused, never moved) and `--boot-apply` converts
opportunistically without ever failing the boot. This is
staging, not proof: a real snapshot + rollback on an installed
btrfs system is still owed (fixture-tested only), and
`--apply` prints that caveat rather than claiming rollback
works.
