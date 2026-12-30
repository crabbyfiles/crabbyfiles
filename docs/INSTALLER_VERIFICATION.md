# Installer verification: what is proven where

The Windows Inno Setup script (`packaging/windows/crabbyfiles.iss`)
has **never been compiled by ISCC in a run anyone has observed
green**, no `crabbyfiles-<version>-setup.exe` has been published,
and the installer is **unsigned** (no Authenticode certificate;
SmartScreen will warn). The distro installer
(`crates/crabby-installer`) is likewise a dry-run prototype. This
page is the honest ladder between "the script looks right" and
"a user can install this": each rung states what it proves and
what it does not. Do not promote a lower rung into a higher claim
in release notes, the README, or a winget submission.

## Rung 1 — Linux/CI static validation (runs anywhere)

```sh
python3 packaging/check-suite-catalog.py
python3 packaging/windows/validate-iss.py
python3 packaging/windows/test_validate_iss.py
python3 tools/signing/test_generate_sha256sums.py
python3 tools/signing/test_generate_winget.py
python3 packaging/test-packaging.py
```

- `check-suite-catalog.py`: `packaging/suite-apps.tsv` (40 rows)
  agrees with the workspace binary crates, the `.iss`
  components/files/icons/deselect sweep, the Linux suite
  `.desktop` files, and every repeated version string.
- `validate-iss.py`: `.iss` structure (known sections, `#define`
  expansion, entry parsing), `[Setup]` identity/version/scope/
  output naming, `LicenseFile`/`SetupIconFile` resolve to real
  repo files (ICO magic checked), every non-build `[Files]`
  `Source:` exists in the repo, build-output sources
  (`target/release/*.exe` + `crabby_shell.dll`) match the catalog
  exactly, Types/Components/Tasks cross-references resolve,
  `[Icons]`/`[Run]` targets are files `[Files]` installs, flag
  spelling per section, HKCU-only registry writes, `[Code]`
  begin/end balance and sweep entries naming real
  components/exes, and the silent-install contract below is
  documented in the `.iss` header with `skipifsilent` on the
  post-install launch. After building the suite, add
  `--require-binaries` to also require every build output to
  exist and be non-empty.
- The `test_*.py` files mutation-test the validators/generators
  themselves, so the guards are proven to fail on drift, not
  just to pass on the current tree.

Proves: the script is internally consistent and every repo file
it references exists. Does **not** prove: ISCC accepts the
script, the Pascal `[Code]` compiles or behaves, or anything
installs on Windows.

Known rung-1 failure at the time of writing (main `cedbd94`):
`crates/crabby-office` is a workspace binary with no
`suite-apps.tsv` row, so `check-suite-catalog.py`,
`validate-distro.sh`, and therefore `test-packaging.py` fail,
and `crabby-office.exe` would not ship in the Windows installer
or the distro ISO. `validate-iss.py` passes because the `.iss`
and the catalog agree with each other; cataloguing Office
(catalog row + `.iss` component/file/icon/sweep + Linux
`.desktop` + distro staging + count updates) is the fix, owned
by whoever integrates the Office crate into packaging.

## Rust app-install engine (executes files; not a Windows proof)

`crates/crabby-installer/src/app_install.rs` is a pure-Rust
app-install execution engine driven by the same
`packaging/suite-apps.tsv` catalog the `.iss` is checked
against, exposed as `crabby-installer --app-install --source
PAYLOAD_DIR --dest DIR [/VERYSILENT] [/TYPE=compact]
[/COMPONENTS=...] [/TASKS=...] [/DRYRUN]` and
`--app-uninstall --dest DIR`. It really executes: preflight
(missing/empty payload, source/dest overlap, traversal,
space, downgrade), staged copy with SHA-256 verification, a
rollback journal with backups (failure and crash recovery
restore the prior tree), the deselect sweep on upgrade,
uninstall-manifest generation, and manifest-exact uninstall
(user-added/user-modified files kept unless `/FORCE`). On
Linux it writes real `.desktop` shortcuts and removes them
on uninstall.

Honest limits: Windows registry entries and `.lnk`
shortcuts are **plan-as-data only**
(`PlannedNotApplied` in every report and in the uninstall
manifest) — there is no registry or Shell-Link writer in
the engine, on Windows or elsewhere, so the Inno
`[Registry]`/`[Icons]` path remains the only Windows
integration route. This engine does not compile the `.iss`,
does not produce `setup.exe`, and proves nothing about
ISCC, SmartScreen, or real Windows; rungs 2-3 below are
unchanged. The distro installer's disk `execute_real`
still always refuses.

## Rung 2 — Windows CI: ISCC compile + silent smoke (wired, unproven)

`.github/workflows/packaging.yml` job `windows-installer` runs
on `windows-latest`: installs Inno Setup if ISCC is absent, then
`pwsh packaging/windows/build-installer.ps1 -StubBinaries
-SmokeTest` — stub `where.exe` copies as every catalog exe + DLL,
ISCC compile, then silent Compact install/uninstall, default
(Full) install, named-components reinstall (deselect sweep),
Compact reinstall, silent uninstall, asserting files at each
step. The manual `workflow_dispatch` input `full_installer=true`
builds the real suite first and compiles the real (still
unsigned, unpublished) `setup.exe` as a 7-day artifact.

Proves (once a green run is actually observed): the `.iss`
compiles and the silent switches/component selection work with
stub (or, on dispatch, real) binaries on a hosted runner. Does
not prove: real binaries run, wizard flows, clean Windows 10/11
hardware, per-user vs all-users scope, `/TASKS` switches, or
SmartScreen behavior. Until that green run exists, rung 2 is
wiring, not evidence.

## Rung 3 — Real Windows + publish + signing (still owed)

In dependency order (detail in
`packaging/windows/installer-notes.md`):

1. Observe a green `windows-installer` CI run; run the
   `full_installer` dispatch and keep the artifact + its hash.
2. Install/upgrade/uninstall on clean Windows 10 and 11
   (hardware or VM): Full/Compact/Custom wizard, opt-in `shell`
   component shape, per-user vs all-users, `/TASKS`, silent
   commands below, `--unregister-shell` cleanup.
3. Publish `crabbyfiles-<version>-setup.exe` as a release asset
   with its `SHA256SUMS.txt` line (next section). Nothing is
   published today; do not fabricate the asset, URL, or hash.
4. Code signing (Authenticode for every exe, the DLL, and the
   installer) — blocked on the owner's spend decision (Azure
   Trusted Signing ~$9.99/mo not approved; SignPath declined
   for now). Unsigned until then; say so in release notes.
5. Only then regenerate the winget manifest from the published
   asset (below) and submit.

## Silent install / uninstall commands

Per-user by default, no admin prompt; the post-install launch
is `skipifsilent`, so silent installs never open the app. Add
`/LOG="<path>"` to any command to capture an Inno setup log for
debugging a failed silent run.

```bat
:: Full (default): core + 14 suite apps + 15 tools.
:: The opt-in Crabby Shell layer is NOT included.
crabbyfiles-<version>-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART

:: CrabbyFiles core only
crabbyfiles-<version>-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TYPE=compact

:: Exactly these components (include parent groups; core is
:: fixed and always installs). Add "shell" for the opt-in
:: Crabby Shell layer; it never installs unless named here.
crabbyfiles-<version>-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /COMPONENTS="core,apps,apps\terminal,tools,tools\task_manager"

:: Optional tasks (both off by default, including silently),
:: scope, and install directory:
crabbyfiles-<version>-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TASKS="desktopicon,folderassoc" /CURRENTUSER /DIR="C:\path"
:: /ALLUSERS instead of /CURRENTUSER forces all-users scope
:: (admin required); omit both for the per-user default.

:: Silent uninstall (path shown for the per-user default):
"%LocalAppData%\Programs\CrabbyFiles\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

Component names are the catalog ids from
`packaging/suite-apps.tsv` under `apps\` / `tools\` (hyphens
become underscores); the shell layer is the single `shell`
component. These switches are the winget/Scoop/Chocolatey
contract; `validate-iss.py` fails if they disappear from the
`.iss` header.

## SHA256SUMS.txt generation and verification

Generate the sums file from the exact assets being published —
never hand-copy hash lines from individual packaging scripts:

```sh
# every regular file in dist/ (sums file excludes itself):
tools/signing/generate-sha256sums.py --dir dist
# or named assets; --force regenerates an existing file:
tools/signing/generate-sha256sums.py --force \
  --out dist/SHA256SUMS.txt \
  dist/crabbyfiles-<version>-setup.exe \
  dist/crabbyfiles-<version>-windows-x64.zip
# verify a directory against its sums file (either tool):
tools/signing/generate-sha256sums.py --dir dist --check
tools/signing/verify-release.sh dist
```

The generator is deterministic (sorted by name, `<sha256>  <name>`
lines) and refuses an empty set, duplicate basenames, symlinks,
whitespace in asset names, listing the sums file in itself, and
overwriting without `--force`; `--check` rejects malformed,
duplicate, missing, extra, or mismatched entries. A matching
hash proves a download is the file that was published; it is
not code signing and does not silence SmartScreen.

## winget manifest: draft only, unsigned, unpublished

`packaging/windows/winget/draft-0.2.0/` is the three-file
manifest *shape* with `REPLACE_WITH_...` placeholder
`InstallerUrl`/`InstallerSha256` and a DO-NOT-SUBMIT / UNSIGNED /
UNPUBLISHED header in every file (pinned by
`test_validate_iss.py`). There is no published `setup.exe`, so
there is no real URL or hash to write down; any draft carrying
a real-looking one is fabricated. After rung 3 publishes the
asset, regenerate from that exact file and validate on Windows
before any `microsoft/winget-pkgs` PR:

```sh
tools/signing/generate-winget-manifest.py \
  --version <version> \
  --installer-file dist/crabbyfiles-<version>-setup.exe \
  --installer-url https://github.com/crabbyfiles/crabbyfiles/releases/download/v<version>/crabbyfiles-<version>-setup.exe \
  --sha256sums dist/SHA256SUMS.txt --repo-root . --out /tmp/winget-out
winget validate --manifest /tmp/winget-out
```

Then test-install the Full default and `--custom "/TYPE=compact"`
and confirm `ProductCode`/`DisplayVersion` from a real install.
Plan and blockers: `packaging/windows/winget/README.md`.
