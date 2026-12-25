# Per-app store/package listing prep — DO NOT SUBMIT anything here

Prep only. **Nothing in this directory has been submitted to any
store, no store account exists for CrabbyFiles, and no package name
has been registered or checked for availability on any channel.**
v0.2.0 (2026-12-19) is an **unsigned pre-release**: Windows
SmartScreen warns, macOS Gatekeeper warns (not notarized, and the
team has not run the apps on a real Mac), and several apps carry
honest limits in `apps/<slug>/generated/listing-metadata.json`.
Submitting unsigned first impressions to moderated stores is an
owner decision, not a default.

## What's here

- `release-assets-v0.2.0.json` — snapshot of the 85 v0.2.0 release
  assets (names, URLs, sizes) from `gh api`, with SHA-256 values
  copied from the release's own `SHA256SUMS*.txt` assets (82 of 85;
  the 3 checksum files have no self-hash). Spot-verified by hashing
  3 downloaded zips against the sums. Per-app zips:
  `crabby-<slug>-0.2.0-{windows-x64,linux-x86_64,macos-arm64,macos-x86_64}.zip`
  for the 19 apps; zip layout verified for editor (windows/linux:
  top folder + `<crate>.exe`/`<crate>` + LICENSE + README + svg) and
  files/clock/editor (macOS: `<Display>.app` bundle + INSTALL-MACOS.md).
  Other apps' internal layout is assumed, not verified.
- `generate-store-manifests.py` — offline, stdlib-only, deterministic
  generator. Reads `apps/*/generated/listing-metadata.json` + the
  snapshot; rewrites `generated/` wholesale.
- `generated/` — committed output so review needs no run:
  19 apps × (Scoop, Chocolatey, winget, Homebrew, Flathub metainfo,
  AUR `-bin`, AppImageHub) + 1 suite Snap. Every file carries a
  DO-NOT-SUBMIT marker; hashes are the verified snapshot values.
- `check-stores.py` — offline checker (parse, 19-app coverage,
  URL/hash agreement with snapshot, no live-listing claims,
  placeholders where unverified).

Already existing elsewhere, **not duplicated here**: winget suite
draft (`packaging/windows/winget/`, placeholder installer hash),
AUR suite source PKGBUILD (`packaging/aur/`), Nix
(`packaging/nix/`), MSIX + Microsoft Store listing
(`packaging/windows/msix/`, `packaging/windows/store-listing/`),
suite catalog (`packaging/suite-apps.tsv`).

## Channel matrix

| Channel | Prepped | Submission blockers (exact) |
|---|---|---|
| winget (per-app) | 3-file portable-zip manifests, verified hash | Decision: portable-zip manifests (prepped) vs per-app Inno installers (only suite `.iss` exists, never compiled). Files-app identifier collides with suite draft `RoshanKumarSingh.CrabbyFiles`; placeholder `CrabbyFilesApp` needs owner rename. Unsigned → SmartScreen; signing is Roshan's spend decision. Submit = PR to `microsoft/winget-pkgs` from an owner account; validation runs the installer. |
| Scoop | Bucket JSON per app, checkver/autoupdate | Needs a bucket repo (e.g. `crabbyfiles/scoop-bucket`) owned by the org; Extras-bucket inclusion is a separate upstream PR + criteria. Unsigned exe is normal for Scoop but still SmartScreens. Shim names use target package ids (`crabby-editor`) while exe is `crabby-text-editor.exe` — rename decision pending. |
| Chocolatey | nuspec + `chocolateyinstall.ps1` template | Chocolatey account (owner placeholder in nuspec), moderation queue + human review, VERIFICATION.txt/legal for zip-download packages, package must pass automated verification (installs on a test VM). Ids `crabby-<slug>` unchecked for collisions. No fee for community repo, but moderation is slow and unsigned binaries draw scrutiny. |
| Flathub | metainfo XML only | No Flatpak manifest exists: Flathub builds from source, so each app needs a manifest, pinned source, offline cargo vendoring, desktop file + icon install. App-id decision: `io.github.crabbyfiles.*` (prepped, needs org control) vs `com.crabbyfiles.*` (needs domain verification token on crabbyfiles.com). Flathub review PR per app (19 reviews), screenshots required, summary/description quality bar. X11/Wayland + portal behavior untested under Flatpak sandbox. |
| Snap | One suite `snapcraft.yaml` (19 app entries) | Snap Store account + name registration (`crabbyfiles` availability unchecked); strict confinement review, plugs justification; suite-zip internal layout unverified (160 MB asset not inspected) so `dump`/`organize` mapping is a template; snapcraft build never run. Per-app snaps = 19 registrations/reviews — deferred until suite snap clears. |
| AUR (per-app) | `crabby-<slug>-bin` PKGBUILD templates, verified hash | AUR account + SSH key (owner), name availability unchecked, `.desktop` entries missing (not in zips), icon layout verified for editor only. `-bin` naming avoids clashing with suite source package; AUR guidelines expect `-bin` to conflict/provide the source name (prepped). No fee. |
| AppImageHub | Listing YAML templates with placeholders | **No AppImage build exists** — nothing to list. Needs AppImage tooling in release pipeline, per-app `.desktop`/icon inside AppDir, hosted download URLs, screenshots. Listing is a PR to AppImageHub after real AppImages ship. |
| Homebrew tap | Per-app formulae from macOS zips (arm+intel, verified hashes) | Needs tap repo (`crabbyfiles/homebrew-crabbyfiles`). Formula-from-binary-zip vs cask decision: `.app` bundles are cask-shaped, but casks expect signed/notarized apps (Apple Developer account, $99/yr, notarization pipeline) or users hit Gatekeeper; formulae avoid cask audit but binary-only formulae would not pass homebrew-core (tap-only is fine). macOS never run on real hardware — test block only asserts the symlink exists. |

Microsoft Store / MSIX is covered by `packaging/windows/store-listing/`
+ `msix/`; blockers there (developer account fee, identity
reservation, signing) are not repeated here.

## Decisions needed from Roshan/Chief

1. **Signing first?** Windows (Azure Trusted Signing / SignPath /
   OV-EV cert) and Apple Developer + notarization are spend +
   identity decisions that gate winget/Chocolatey/Homebrew-cask/
   Microsoft Store quality. Prep assumes unsigned.
2. **Accounts**: which channels get owner accounts (Chocolatey,
   Snap, AUR, Flathub/GitHub org, Microsoft) and under whose name.
3. **Names/ids**: winget Files-app identifier, Flathub app-id
   scheme, Snap name, package-id renames already flagged in
   listing metadata (`crabby-text-editor` → `crabby-editor`, etc.)
   — registering a name freezes it.
4. **Channel order**: cheapest credible first moves are Scoop
   bucket + AUR `-bin` + Homebrew tap (self-hosted, no moderation,
   no fee); moderated stores after signing + real-hardware proof.
5. **Long descriptions/screenshots**: several apps have
   `long_description_status: owner-fill-in`; Flathub/AppImageHub
   need real screenshots per app.

## Regenerating for a future release

Re-snapshot assets + `SHA256SUMS*.txt` into a new
`release-assets-v<ver>.json`, point the generator at it, re-run,
then `python3 packaging/stores/check-stores.py`. Do not hand-edit
`generated/`.
