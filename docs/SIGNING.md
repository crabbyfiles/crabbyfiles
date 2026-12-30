# Signing readiness

Three different signatures get conflated under "code signing".
They have different keys, different owners, and different blockers.
**Today CrabbyFiles has none of the three**, and release notes must
keep saying builds are unsigned until that changes. Nothing in
this document authorizes spending: every paid step needs the owner's
explicit approval first.

Run the read-only report any time:

```sh
tools/signing/check-signing-readiness.sh          # report
tools/signing/check-signing-readiness.sh --strict # exit 1 while anything is missing
tools/signing/verify-release.sh dist/v0.1.3       # SHA256SUMS.txt vs files
```

## 1. Ed25519 update/store manifest signing (ours, free, offline)

This is the signature the apps themselves verify before trusting a
manifest (`crabby_core::update`, `crabby_store::remote`). It needs
no certificate authority and no money — only an offline seed and
the discipline to keep it offline.

Current state: `UPDATE_PUBLIC_KEY` (`crates/core/src/update.rs`)
and `STORE_PUBLIC_KEY` (`crates/crabby-store/src/remote.rs`) are
both `None`, and both manifest URLs are empty. Update checks
therefore honestly report "not configured". The mechanism is
complete and tested against local fixtures; it activates when a
key is pinned and a manifest is published over HTTPS.

Key ceremony: full runbook in `docs/SIGNING_CEREMONY.md`
(rehearsal, two-person fingerprint read-back, backup
verification, rotation and compromise playbooks). Summary:

```sh
# Generate the seed. Refuses to overwrite; file is mode 0600 on Unix.
crabby-store --generate-signing-key ~/crabby-signing-seed.hex
# -> prints the public key. Pin ONLY that hex in the binary
#    (UPDATE_PUBLIC_KEY and/or STORE_PUBLIC_KEY), never the seed.

# Back the seed up like a code-signing key (encrypted, offline,
# two locations). Anyone holding it can sign manifests every
# installed copy will trust. Never commit it, never put it on a
# server, never paste it into CI logs or chat.

# Sign a store manifest (unsigned input has no signature line):
crabby-store --sign-manifest manifest-unsigned.txt \
  --seed-file ~/crabby-signing-seed.hex --out manifest.txt

# Verify what users will verify:
crabby-store --check-remote https://<host>/manifest.txt --pubkey <64 hex>
```

Manifest format, trust model, and the CrabbyFiles self-update
manifest (JSON envelope) are in `docs/UPDATES.md`. Decide before
the ceremony whether core updates and the store share one seed or
use separate seeds (separate limits blast radius; shared is one
backup to protect). Either way, rotation is: ship a release signed
by the old key whose binary pins the new key. There is no in-band
rotation, by design.

Blocker: a human decision to run the ceremony + a place to host
the signed manifest/artifacts over HTTPS. No spend required.

## 2. Windows Authenticode (SmartScreen)

This is what stops "Windows protected your PC" for the installer
and portable exe. It is unrelated to the Ed25519 manifest key.

Current state: unsigned. Options, in the order already decided:

1. **SignPath Foundation** (free for open source): applied and
   **declined on 2026-12-14 on visibility grounds** (needs more
   stars/community/external mentions; welcome to reapply). Plan:
   grow first, reapply later. Do not resubmit unchanged and expect
   a different answer; reapply when the visibility evidence is
   materially stronger.
2. **Azure Trusted Signing** (paid, Microsoft): previously quoted
   at $9.99/month; **the owner has not approved paying**, so this is
   parked. Before any purchase, re-verify current pricing,
   identity-validation requirements, and eligibility (region /
   organization vs individual) on Microsoft's site — do not rely
   on the old quote.
3. **Traditional OV/EV certificate** (paid, CA-issued): most
   expensive and slowest (hardware token / cloud HSM for EV);
   only if the first two fail and the owner approves the spend.

Readiness already in tree: the Inno Setup installer
(`packaging/windows/crabbyfiles.iss`) is per-user, silent-install
clean, and winget-shaped; `packaging/windows/installer-notes.md`
has the build/sign/verify checklist. When a signing identity
exists, sign in this order and verify each step: `crabbyfiles.exe`,
`crabby_shell.dll`, then the compiled `crabbyfiles-<version>-setup.exe`.

```powershell
Get-AuthenticodeSignature .\crabbyfiles-<version>-setup.exe
signtool verify /pa /v .\crabbyfiles-<version>-setup.exe
```

CI secret/variable names the readiness script looks for (values
never live in the repo): `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`,
`AZURE_CLIENT_SECRET`, `TRUSTED_SIGNING_ACCOUNT`,
`TRUSTED_SIGNING_CERT_PROFILE`, or `SIGNPATH_API_TOKEN`. Adding a
signing job to CI is a follow-up once an identity exists; do not
add a job that silently skips signing and still publishes.

Honest caveat: even signed, a brand-new identity has no SmartScreen
reputation; warnings fade with clean download volume, they do not
vanish on day one (EV historically short-circuits this; verify
current Microsoft policy before paying EV prices for that reason).

## 3. macOS Developer ID + notarization (Gatekeeper)

Current state: unsigned/unnotarized `.app`; users right-click →
Open (documented in `packaging/macos/INSTALL-MACOS.md`). Fixing
this requires a paid Apple Developer Program membership plus a
Mac (or macOS CI runner) with Xcode tools for `codesign` +
`notarytool`. Not approved, not started. Names the readiness
script checks: `APPLE_DEVELOPER_ID_CERT`, `APPLE_ID`,
`APPLE_TEAM_ID`, `APPLE_NOTARY_PASSWORD` (app-specific password /
API key, in CI secrets only).

```sh
codesign --verify --deep --strict CrabbyFiles.app
spctl --assess --type execute CrabbyFiles.app
```

## winget

winget does not require Authenticode signing, but submitting an
unsigned installer is a worse first impression, and today there is
no published `crabbyfiles-<version>-setup.exe` asset to point a
manifest at (releases ship portable zips). So: no committed winget
manifest, deliberately. Once the setup.exe is a real release asset:

```sh
tools/signing/generate-winget-manifest.py \
  --version <version> \
  --installer-file dist/crabbyfiles-<version>-setup.exe \
  --installer-url https://github.com/crabbyfiles/crabbyfiles/releases/download/v<version>/crabbyfiles-<version>-setup.exe \
  --sha256sums dist/SHA256SUMS.txt \
  --repo-root . \
  --out /tmp/winget-out
```

The generator computes `InstallerSha256` from the local file,
refuses non-PE files, non-https or filename-mismatched URLs, hash
mismatches against `SHA256SUMS.txt`, and version mismatches
against the repo. It never invents a URL or hash. Then
`winget validate`, test install/upgrade/uninstall, and PR to
`microsoft/winget-pkgs`. Full plan: `packaging/windows/winget/README.md`.

## Rules that do not bend

- No fabricated keys, URLs, hashes, or "placeholder" manifests —
  in code, docs, or package submissions.
- Seeds and signing credentials never enter the repo, logs, or
  chat; CI gets them as secrets, the readiness script prints
  presence only.
- No paid signing step without the owner's explicit spend approval.
- Until a signature exists, say "unsigned" plainly wherever users
  download (release notes, installer notes, store UI).
