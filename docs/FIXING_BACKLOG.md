# Fixing backlog — every known phase, in one place

Updated: 2026-12-15. Plan-of-record for fixing/verifying what
exists, vs new features (`docs/ROADMAP.md`) and day-to-day state
(`docs/TRACKER.md`). A phase is done only when its **exit
evidence** exists (CI run, real-hardware screenshot, signed
artifact), not when code compiles. VM/CI/synthetic proof is
labelled as such, never upgraded to "works on real hardware"
without a human/community report.

Owner key: **agent** = repo/CI now; **owner** = a real machine,
account, money, or decision; **community** = tester with
hardware we do not own; **external** = third-party blocked.

## Phase 0 — CI and repo hygiene (agent, in progress)

Two 2026-12-15 runs looked like failures and were not code
failures, which burns trust in the signal:

- Run 49611618993 (main `03ff1c0`) attempt 1: `Build
  (macos-latest)` was never acquired by a hosted runner
  (macOS arm64 capacity). Other six jobs passed; attempt 2
  fully green. Fix with this file: Windows/macOS artifacts now
  upload from their test + GUI-smoke jobs (which already build
  the release binary), so CI requests **one** macOS runner per
  run instead of two; every job has a timeout. 7 jobs -> 5.
- Run 49614827702 (PR #8 `6002cf2`): `action_required` because
  the author is a first-time contributor from a fork. GitHub
  policy, not a failure; a maintainer approves the run. Never
  bypass with `pull_request_target`/auto-approval.
- Rapid pushes cancel superseded runs by design
  (`concurrency.cancel-in-progress`); cancelled on an older sha
  is expected. Judge the newest run only.
- Contributors wall: README avatar grid (contrib.rocks, from
  commit history) + `CONTRIBUTORS.md` for testers/reporters/
  translators/ecosystem credit. Update it in the PR that merges
  a first contribution; credit in `CHANGELOG.md`/release notes.
- Good-first ladder: `docs/GOOD_FIRST_ISSUES.md`; live #2
  (macOS), #3 (Wayland), #5 (translation), #6 (docs, Rutonzu,
  PR #8), #7 (Arch/AUR), #4 (Samba, help wanted). Keep 5-8
  unclaimed scoped issues open; when one is claimed, open the
  next seed item. `good first issue` only when a newcomer can
  finish it without holding the whole codebase in head.

Exit: green CI on merged workflow, 5 jobs, all three
`crabbyfiles-*` artifacts present; PR #8 CI approved and green
(or red for a real, named reason).

## Phase 1 — Visual quality (agent + owner verdict)

Bar: "almost like Windows File Explorer, not beginner-made".
Inconsistencies, overlapping text, blank/glyph icons are
defects, not taste.

- Sweep every surface at 100%/125%/150%, light/dark/glass:
  sidebar, toolbar, address bar, tabs, status bar, dialogs,
  settings, properties, menus, empty states. Screenshot-diff
  vs previous release; no clipped/overlapping text, no
  placeholder glyphs, aligned baselines/icon grid.
- Glass: dirty-rect skip next after region-sized downsampled
  backdrop snapshot; bit-identical output (golden-pixel tests),
  frame time measured on a large folder. Glass code is owned
  by the visual workstream — coordinate, don't edit in parallel.
- Icons: every common extension gets a real or deliberate
  generic icon; thumbnail fallback never a blank box.
- Text: CJK/RTL/emoji filenames, long-name truncation+tooltip,
  font fallback on Arch (issue #1 class), regression shots
  per platform.
- Refresh `docs/screenshot-*.png`, README, website images from
  the same build after the sweep.

Exit: dated screenshot set per theme/scale in the PR, the owner's
Windows verdict, no known overlap/blank-icon defects open.

## Phase 2 — Installer and first-run (decision gate first)

Windows/macOS ship zips; no guided install or default-explorer
registration; unsigned builds warn (SmartScreen/Gatekeeper).
Raised 2026-12-14 for discussion, no changes yet —
**no code until he picks the shape.**

- Windows: finish/verify `packaging/windows/crabbyfiles.iss`
  (per-user vs per-machine, shortcuts, clean uninstall,
  upgrade-in-place) or stay zip-only until signing (Phase 5).
- Default-explorer/shell integration: opt-in only, reversible,
  never hijack associations; document registry keys changed
  (`docs/SHELL_INTEGRATION.md`).
- macOS: `.app` via `packaging/macos/make-app.sh`, DMG vs zip,
  Gatekeeper instructions until notarization exists.
- Linux: per-user install (`docs/PACKAGING.md`), desktop entry
  + icon cache, XDG default file-manager opt-in.
- First-run wizard: keyboard-only completion, fresh profile on
  all three OSes, never blocks opening a folder from argv.

Exit: clean-machine install -> launch -> uninstall report per
OS, exact warning screens documented in the install guide.

## Phase 3 — Embedded terminal (decision gate first)

Terminal said `ls` unavailable under `cmd.exe` — correct for
cmd, wrong-feeling in an explorer. Discussion-only until
the owner picks behaviour.

- Shell selection: user's default (PowerShell vs cmd,
  `$SHELL`), explicit setting, sane fallback order.
- Verify `ls`/`dir`, `cd` following browsed folder (and
  optionally vice versa), Ctrl+C, resize, scrollback, Unicode,
  exit code, no console-window flash (GUI subsystem stays).
- Multi-line paste warning: decide and test.
- Pure-Rust/no-C: PTY stays in our platform layer.

Exit: scripted terminal smoke in CI per OS + human pass on
the owner's Windows PC.

## Phase 4 — Real-hardware testing (community + owner)

CI proves builds/tests/smoke on clean profiles, not Retina,
Gatekeeper, real LAN, real Wayland, or real Samba. These
reports are our scarcest resource, credited in
`CONTRIBUTORS.md`.

| Target | Ask | Issue |
|---|---|---|
| Real Mac | Retina/backing scale, Finder, Gatekeeper, IME | #2 |
| Wayland | sway/Hyprland/GNOME: cursor, fractional scaling, popups, IME, DnD | #3 |
| Samba/SMB | Real Samba + Windows share: auth/list/read/write/rename/large file/errors; no credentials in issues | #4 |
| Arch/AUR | `makepkg -si` + `namcap` on real Arch | #7 |
| LAN nearby | Two real machines: discover, PIN/QR accept, encrypted speed, wrong-PIN/timeout | open when tester volunteers |
| Windows | Tab `+` feel, double-click, indexer RAM 5 min on 2.18M-file profile, 125% DPI, Explorer interop | owner |
| Accessibility | Orca/AT-SPI roles+actions; Windows UIA pass | #9 |
| Translation | One of 7 catalogs per PR, native wording | #5 |

Report template: OS/version, build version+source, steps,
expected vs actual, screenshots. "Works" counts if it names
hardware+version — that is the evidence we lack.

Exit: one dated report per row linked from `docs/TRACKER.md`;
defects become their own issues.

## Phase 5 — Signing and release trust (owner + external)

Unsigned downloads warn on Windows/macOS: biggest install
friction, gated on money/visibility, not code.

- Windows: Azure Artifact Signing $9.99/mo (research done,
  purchase **not approved** — never spend without the owner) or
  SignPath Foundation (declined 2026-12-14 on visibility;
  reapply after growth — "grow first"). Until then install
  docs show exact SmartScreen steps honestly.
- macOS: Developer ID + notarization = paid account, the owner
  decision; until then document right-click-open. Never claim
  "signed" anywhere it is not.
- Meanwhile: SHA256SUMS per release, signed update metadata,
  version stamping that fails CI on mismatch (0.1.3 lockfile
  class of bug must not ship).
- crabbyfiles GitHub account: enroll 2FA by 2027-01-28 or
  lose GitHub.com access (human step).

Exit: downloaded release installs warning-free on clean
Windows (separately macOS), verified off the build machine.

## Phase 6 — Packaging ladder (agent + external)

Agreed order (`docs/ROADMAP.md`): AUR -> Nix -> Fedora ->
Debian, each only when the previous is submitted+maintained.

- AUR: recipe ready (`packaging/aur/` 0.1.3-1); blocked on
  registration reopening (daily watch), real Arch check (#7),
  account/SSH key (owner), first push (`docs/PACKAGING.md`).
- Nix: flake builds in CI; nixpkgs readiness (meta/license/
  update script) after a stable non-pre release.
- Fedora/Debian: COPR/PPA first; needs signed versioned
  tarballs + man page.
- winget/Homebrew only with signing or plainly-stated unsigned
  status. Distro ISO needs installer + de-branded boot menu
  before it is a product.

Exit per rung: a non-us user installs from that channel and
reports the version they got.

## Phase 7 — Crypto/TLS completion (agent)

- ADR 0002 step 2: rustls prototype quarantined behind flag,
  own lockfile/CI allowlist. Before default switch: clear
  `paste` advisory RUSTSEC-2024-0436, prove no C provider
  (`ring`/`aws-lc`/`cc`) in built tree, interop vs real servers.
- Remaining own-code primitives (RSA/ECDSA verify, CMAC/CCM
  constructions for SMB) migrate to audited pure-Rust crates or
  stay labelled reference with vector tests. (P-256 ECDH and the
  AES block cipher migrated 2026-12-16.) Claims stay
  "pure Rust, own UI engine, audited pure-Rust crypto, no
  C/frameworks".

Exit: CI allowlist + `cargo audit --deny warnings` green on
shipped lockfile, interop report per protocol.

## Release gate (every release)

1. Newest CI on release sha green, all artifacts present.
2. `docs/RELEASE_CHECKLIST.md` walked, version stamps in every
   lockfile/recipe.
3. Changelog credits contributors/testers by name and role.
4. Unsigned-warning wording accurate for this build.
5. Screenshots/README match shipped UI (Phase 1).
6. No release-note claim the evidence does not support —
   especially Mac/Wayland/Samba without a Phase 4 report.
