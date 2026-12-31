# Release checklist

Run top to bottom for every release. Nothing ships with an unchecked box
unless the exception is written next to it.

## v0.2.0 status snapshot (refreshed 2026-12-18, Leap 5 factual upkeep)

This snapshot predates publication. The unsigned v0.2.0 pre-release
shipped Windows x64 and Linux x86_64 portable zips on 2026-12-19.
The unsigned macOS beta (Apple Silicon and Intel) was added on
2026-12-24. Use the [current download links](../README.md#download)
for the published files; the checklist below records preparation
and does not imply that every planned asset shipped.

- [x] Version 0.2.0 consistent across all 52 crate manifests
      (51 workspace + quarantined tls-rustls), root `Cargo.lock`,
      Inno `.iss`, macOS `Info.plist`, AUR, Nix —
      `packaging/check-suite-catalog.py` green and now checks
      every crate manifest (`crabby-office` 0.1.3 slip fixed).
- [x] Screenshots: gallery index recounted exact against disk
      (3,238 PNGs on `main` at 2026-12-31 recount; recount at publish),
      sha256 audit = no exact duplicates, no blank frames;
      Light/Dark/Glass for explorer, suite apps (36 via
      `tools/render-suite-screenshots.sh`), shell and Settings.
- [x] Release facts drift-checked: README agent catalog count
      matches source (1295 typed actions), suite catalog 40 rows,
      draft notes describe current distro state honestly;
      `packaging/check-release-facts.py` guards the counts.
- [x] Draft release notes current and honest
      (`docs/releases/v0.2.0-draft-notes.md`): unsigned
      everywhere, macOS arm64-only/unnotarized, real-hardware
      verification owed (Windows, real Mac, Wayland compositor,
      LAN nearby sharing, real SMB/WebDAV/mail servers).
- [ ] Full `cargo test --workspace` + fmt/clippy + budgets on
      the actual release commit (record the actual count at
      publish; 2,878 was a historical count from an earlier prep
      snapshot, not an expected gate value; workspace rerun on
      the release commit still owed).
      (2026-12-31 partial, main `b5d1872e3`, workflows
      disabled: release/distro proof refresh offline —
      crabby-installer 353 lib + 33 GUI bin + 2 helper bin +
      17 integration passed; `packaging/test-packaging.py`
      all checks passed (release gate 1 passed, 4 manual);
      `packaging/distro/validate-distro.sh` OK;
      check-release-facts / check-suite-catalog (40 rows) /
      check-dependencies (197 shipped external) /
      check-workspace (51 members) OK; release dry-run green
      both modes (3 assets, `--with-setup` 4 assets, stub
      binaries, tamper refused). Full workspace test,
      QEMU ISO/LUKS green run, ISCC/MSIX/signing (Roshan),
      real `~/.local` + desktop-environment launch/icon and
      `cargo audit` still owed, so this box stays
      unchecked.
      2026-12-31 distro harness dry-run proof, main
      `ecb5252a6`, workflows disabled, offline/no ISO boot:
      `packaging/distro/validate-distro.sh` OK;
      `qemu-persistence-test.sh --dry-run` DRY-RUN OK
      (image construction only) and `--luks-dry-run` LUKS
      DRY-RUN OK (plan + fixture only, nothing encrypted,
      cryptsetup not run); `qemu-install-test.sh --dry-run`
      DRY-RUN OK (plan + 16 GiB sparse virtual-disk plumbing
      only); `qemu-powerloss-test.sh --dry-run` DRY-RUN OK
      (fixture/plumbing only, no power cut simulated).
      Green ISO/QEMU persistence/LUKS/install/power-loss
      runs, `execute_real`, guest journal writing, real-USB
      proof and `cargo audit` still owed, so this box stays
      unchecked.)
- [ ] ISCC compile + silent-install smoke, clean Windows 10/11
      install/upgrade/uninstall, real-Mac smoke (see sections
      below; none claimed from headless/CI evidence).
- [ ] Code signing decision (Authenticode/Developer ID not
      purchased; publishing unsigned is the owner's call), then
      tag/assets/SHA256SUMS/winget/AUR in that order.

## Version & docs
- [ ] Bump version in every `crates/*/Cargo.toml` (and both
      lockfiles, incl. `crates/tls-rustls/Cargo.lock`),
      `packaging/windows/crabbyfiles.iss` (`AppVersion`),
      `packaging/macos/make-app.sh` fallback (core/suite
      `Info.plist` versions are `__VERSION__` tokens substituted
      from Cargo; `check-macos.py` pins them),
      `packaging/aur/PKGBUILD` + `.SRCINFO`
      (`pkgver`, reset `pkgrel=1`) and
      `packaging/nix/package.nix` — they must all match
      (`python3 packaging/check-suite-catalog.py` checks the
      packaging subset). AUR `pkgver` pins tag `v<pkgver>`: do not
      push the recipe until that tag exists.
      Partial evidence 2026-12-31 (main `0b468ead4`, offline):
      all version surfaces verified consistent at `0.2.0` — 52
      crate `Cargo.toml` versions, `crabbyfiles.iss`
      `AppVersion`, AUR `PKGBUILD`/`.SRCINFO` `pkgver`
      (`pkgrel=1`), nix `package.nix`, and 52 `Cargo.lock`
      entries; `make-app.sh` derives its version from
      `crates/app/Cargo.toml` and refuses to guess, so no
      fallback value can drift; `check-suite-catalog.py` and
      `check-release-facts.py` OK. Box stays unchecked: the
      actual bump is a release decision, and nothing is
      tagged or submitted.
- [ ] Update `CHANGELOG.md` (move Unreleased → version + date).
- [ ] Update `docs/TRACKER.md` status table and log.
- [ ] README status/features still accurate; screenshots current
      (re-render suite apps Light/Dark/Glass with
      `tools/render-suite-screenshots.sh`, update the count/index
      in `screenshots/README.md`, spot-check the README hero
      shots). Draft release notes prepared (v0.2.0:
      `docs/releases/v0.2.0-draft-notes.md`) with the planned
      asset set and honest limits.
      (2026-12-31 partial, main `c235f8c61`: updates page +
      doc links re-proven and now gate-guarded —
      `site/check-updates.py` OK (feed/sitemap well-formed,
      3 dated articles anchors unique/descending, no emoji,
      feed links match HTML anchors, 19 app links ==
      generated paths) and `tools/check-doc-links.py` OK
      (local Markdown links/anchors valid), both wired into
      `packaging/test-packaging.py` with fixture mutations
      (renamed article anchor and broken local link fail);
      full test-packaging run green. Nothing submitted/
      signed/spent; live site deploy and outreach stay
      chief/Roshan, screenshots/README accuracy still owed,
      so this box stays unchecked.)
      (2026-12-31 partial, main `708140015`: two standalone
      suites that nothing ran are now gate-guarded —
      `tools/test_check_doc_links.py` 15/15 regressions and
      `packaging/guest-agent/test-guest-agent-proof46.py`
      29/29 hostile/false-ready checks, both wired into
      `packaging/test-packaging.py` with pass-marker checks;
      full test-packaging run green. Fixture/offline evidence
      only; live guest/VM proof, screenshots/README accuracy
      and live site deploy stay owed, box stays unchecked.)
      (2026-12-31 partial, main `c7bed86a0`: last unwired
      offline checkers now gate-guarded —
      `packaging/distro/check-persistence.py` passes both
      shipped templates (home-only union, explicit full
      union) and refuses an outside-home fixture path, and
      `tools/signing/test_release_dry_run.py` 6/6 regressions
      pass, both wired into `packaging/test-packaging.py`;
      full test-packaging run green. Nothing submitted/
      signed/spent; green ISO/QEMU/LUKS/USB runs, live update
      smoke, screenshots/README accuracy and live site deploy
      stay owed, box stays unchecked.)

## Quality gates
- [ ] `cargo test --workspace` green (record the count).
      (2026-12-31 partial, main `72c53d17b`: the one known
      pre-existing failure, crabby-pdf
      `crabby_filled_fixture_matches_generator_and_reparses`,
      is fixed. The checked-in fixture differed from the
      deterministic generator by exactly one byte (double
      space in `/TU (I agree)  /Kids`; remaining diff was
      the three xref/startxref offsets shifted by that
      byte), semantics identical. Fixture regenerated
      deliberately from `write_form_values`; full
      crabby-pdf suite green offline (387 lib + 39 bin +
      29 corpus + 4 hostile + 5 third-party = 464 passed,
      0 failed), poppler `pdfinfo` Title/Author,
      `Form: AcroForm`, 3 pages, `pdftotext` extracts
      "Ada Lovelace". Box stays unchecked until the full
      workspace count is recorded.)
      (2026-12-31 measured, main `0b04cc45b`, offline:
      full workspace count assembled per package group
      (51 packages, `CARGO_PROFILE_DEV_DEBUG=0`, `-j1`,
      test threads 1-4; a single `--workspace` invocation
      OOM-killed this VM at crabby-backup under parallel
      load): **32,631 passed, 20 failed, 12 ignored**.
      Not green; box stays unchecked. Failures:
      7 deterministic crabby-agent registry/schema tests
      (registry measured 1305 vs pinned 1295 in
      `suite_actions_and_registry_listing`,
      `session_readonly_excludes_sensitive_and_unavailable_never_grantable`,
      `editor_whole_app_verbs_are_dispatched_with_gates`,
      `mcp_listing_matches_registry_and_hides_client_confirmation_for_destructive`,
      `registry_lists_all_four_apps_with_honest_availability`;
      facade set mismatch in
      `every_facade_action_registered_exactly_once`;
      `mail.plan_imap_session` schema property
      `capabilities` collides with a reserved authority
      key in `every_verb_schema_is_well_formed_and_enforced`);
      10 perf-bound render pdf decoy-enumeration tests
      (proof201/215-223, time-bound panics under load at
      opt0; proof201 passes alone, the 9 decoy tests
      still fail filtered under load); 2 firewall timing
      tests and editor `proof19_sort_entries` pass alone
      (load flakes). Registry/schema fix and a green
      recount stay owed.)
- [ ] `cargo fmt --check` and clippy clean (zero warnings).
      (2026-12-31 partial, main `ac99c19f1`: fmt drift fixed
      mechanically, 84 hunks / 33 files, `cargo fmt --all --
      --check` clean after. Clippy 0.1.100 workspace
      `--all-targets` is not clean: two deny-level
      `never_loop` errors (compat `guest_agent_daemon.rs`
      fixed same day, semantics preserved; calendar
      `caldav_sync.rs:909` remains) and 6,861 warning
      diagnostics on a `--cap-lints warn` full run including
      cross-target duplicates — per-crate clippy cleanup
      still owed, so this box stays unchecked.
      2026-12-31 calendar crate: machine-applicable fixes
      applied in 20 files incl the `caldav_sync.rs`
      `never_loop` (single-probe block, semantics
      preserved); calendar diagnostics 148 -> 61 incl
      duplicates (88 -> 34 unique), remaining mostly
      `too_many_arguments`/`type_complexity` needing API
      decisions. Other crates still owed.
      2026-12-31 crabby-redact crate (audit-order next
      substantial, workspace audit main `6a2cfd723`:
      6,714 unique diagnostics): machine-applicable
      fixes in `crates/crabby-redact/src/lib.rs` only;
      redact diagnostics 19 -> 6 unique, remaining
      manual lints (`empty_line_after_doc_comments` x2,
      `explicit_counter_loop`, `if_same_then_else`,
      `needless_range_loop`, `question_mark`). Other
      crates still owed.
      2026-12-31 ui + crabby-task-manager crates
      (audit-order next, main `369ecd813`):
      machine-applicable fixes only, diff reviewed
      (ui `density.rs` doc_lazy_continuation machine
      hunk reverted — it corrupted doc text);
      ui diagnostics 22 -> 9 unique, task-manager
      22 -> 8 unique, remaining manual/API lints
      counted. Other crates still owed.
      2026-12-31 crabby-widgets + crabby-quicksettings
      crates (audit-order next, main `62a8988ee`,
      workspace 6,525 unique; crabby-launcher 20 held
      lane skipped): machine-applicable fixes only,
      diff reviewed; widgets diagnostics 21 -> 9
      unique, quicksettings 22 -> 16 unique,
      remaining manual/API lints counted. Other
      crates still owed.
      2026-12-31 crabby-auth + crabby-notes crates
      (audit-order next, main `25aa1d845`):
      machine-applicable fixes only, diff reviewed;
      auth diagnostics 24 -> 13 unique, notes
      26 -> 11 unique, remaining manual/API lints
      counted. Other crates still owed.
      2026-12-31 crabby-lock + crabby-wm crates
      (audit-order next, main `262b59219`, workspace
      6,629 unique; launcher held lane and devmgr
      held until #2549 skipped):
      machine-applicable fixes only, diff reviewed;
      lock diagnostics 26 -> 9 unique, wm
      27 -> 4 unique, remaining manual/API lints
      counted. Other crates still owed.
      2026-12-31 crabby-login + crabby-eventviewer
      crates (audit-order next, main `fdd0c6790`):
      machine-applicable fixes only, diff reviewed
      (login unused-import fix needed `app_palette`
      import moved into tests mod, same claimed file);
      login diagnostics 32 -> 11 unique, eventviewer
      33 -> 12 unique, remaining manual/API lints
      counted. Other crates still owed.
      2026-12-31 crabby-installer + platform crates
      (audit-order next, main `57e8528c6`, workspace
      6,547 unique; suite-ui visual-held, launcher
      held lane and devmgr held until #2549 skipped):
      machine-applicable fixes only, diff reviewed
      (platform `as_chunks` machine hunks needed the
      array deref restored in 3 spots — the raw
      suggestion did not compile); installer
      diagnostics 34 -> 13 unique, platform
      39 -> 19 unique, remaining manual/API lints
      counted. Other crates still owed.
      2026-12-31 crabby-diskmgr crate (audit-order
      next, main `5e5778962`, search held):
      machine-applicable fixes only, diff reviewed
      (health `map_entry` machine hunk did not
      compile — entry variable shadowed the SMART
      entry slice; rewritten as an explicit
      Occupied/Vacant match, same claimed file,
      first-wins preserved); diskmgr diagnostics
      43 -> 10 unique, remaining manual lints
      counted. Other crates still owed.
      2026-12-31 foundation crate (audit-order
      next, main `57c16f554`, workspace 6,474
      unique; suite-ui visual-held, launcher held
      lane, devmgr held until #2549, calendar done
      residual and search held skipped):
      machine-applicable fixes only, diff reviewed,
      `crates/foundation/src/text.rs` held until
      #2867 merges (its 1 machine diagnostic
      remains); foundation diagnostics 51 -> 17
      unique, remaining manual/API lints counted.
      Other crates still owed.
      2026-12-31 crabby-store crate (audit-order
      next, main `dd6c3c77d`, workspace 6,440
      unique; suite-ui visual-held, launcher held
      lane, devmgr/services held until #2549,
      calendar done residual and search held
      skipped): machine-applicable fixes only, diff
      reviewed; store diagnostics 62 -> 39 unique,
      remaining manual/API lints counted. Other
      crates still owed.
      2026-12-31 crabby-notifications crate
      (audit-order next, main `fc8cb2f8d`,
      workspace 6,417 unique; suite-ui
      visual-held, launcher held lane,
      devmgr/services held until #2549,
      calendar/store done residuals and search
      held skipped): machine-applicable fixes
      only, diff reviewed; notifications
      diagnostics 64 -> 27 unique, remaining
      manual/API lints counted. Other crates
      still owed.
      2026-12-31 text crate (audit-order next,
      main `8e18e728a`, workspace 6,380 unique;
      suite-ui visual-held, launcher held lane,
      devmgr/services held until #2549,
      calendar/store/notifications done residuals
      and search held skipped): machine-applicable
      fixes only, diff reviewed; text diagnostics
      65 -> 24 unique, remaining manual lints
      counted (`doc_lazy_continuation` x7,
      `question_mark` x6, `needless_range_loop` x5,
      `if_same_then_else` x3, `while_let_loop`,
      `manual_strip`, `assertions_on_constants`).
      Other crates still owed.
      2026-12-31 crabby-security crate (audit-order
      next, main `422dcc570`, workspace 6,339
      unique; suite-ui visual-held, launcher held
      lane, devmgr/services held until #2549,
      calendar/store/notifications/text done
      residuals, search held, backup held
      overlapping #2867 and firewall held for
      Tejaswi skipped): machine-applicable fixes
      only, diff reviewed (depth `derivable_impls`
      machine hunk reverted — derived `Default`
      would change `PersistedState` semantics:
      privacy/policy catalogs, quarantine
      `next_id`, audit header bytes); security
      diagnostics 94 -> 11 unique, remaining
      manual/API lints counted
      (`assertions_on_constants` x3,
      `if_same_then_else` x2, `dead_code`,
      `derivable_impls`, `explicit_counter_loop`,
      `type_complexity`, `too_many_arguments`,
      `large_enum_variant`). Other crates still
      owed.
      2026-12-31 crabby-pdf crate (audit-order
      next, main `72a90c545`, workspace 6,256
      unique; suite-ui visual-held, launcher held
      lane, devmgr/services held until #2549, done
      residuals, search/firewall/backup held
      skipped): machine-applicable fixes only, diff
      reviewed (decrypt `as_chunks` machine hunks
      needed `*chunk` deref in 2 spots — the raw
      `try_into` did not compile); pdf diagnostics
      96 -> 30 unique, remaining manual/API lints
      counted (`field_reassign_with_default` x9,
      `type_complexity` x8, `too_many_arguments`
      x5, plus 8 singletons). Other crates still
      owed.
      2026-12-31 crabby-agent crate (audit-order
      next, main `a35bd0ea8`, workspace 6,190
      unique; suite-ui visual-held, launcher held
      lane, devmgr/services held until #2549, done
      residuals, search/firewall/backup held
      skipped): machine-applicable fixes only, diff
      reviewed (mcp `question_mark` machine hunk
      dropped the notification comment; comment
      restored above the `?`, semantics preserved);
      agent diagnostics 107 -> 22 unique, 0
      machine-applicable remaining, remaining
      manual/API lints counted (`ptr_arg` x8,
      `field_reassign_with_default` x7,
      `match_single_binding` x3, `type_complexity`
      x2, `empty_line_after_doc_comments`,
      `too_many_arguments`). Other crates still
      owed.)
- [x] Parser fuzz suite passes (`crates/core/tests/fuzz_parsers.rs`).
      (2026-12-31, main `ac99c19f1`: 9/9 passed offline —
      archive/preview/config/sidecar parsers plus WAV and
      archive-dispatch truncation and single-byte-mutation
      sweeps, no panics.)
- [ ] No new external dependencies beyond the ADR 0002 allowlist
      (`Cargo.lock` holds the 51 workspace crates plus 197 external
      pure-Rust crates with transitive deps (62 in the default
      shipped tree, 135 optional Boa/html5ever) — 15 direct:
      12 in `foundation` + `argon2` in `crabby-security` +
      optional `boa_engine`/`html5ever` in `crabby-browser` — each
      exact-pinned, allowlisted in CI and covered by
      `cargo audit`; any addition updates the allowlist and
      `docs/DEPENDENCY_AUDIT.md` in the same commit).
      (2026-12-31 partial, main `768d041a6`: allowlist verified
      set-equal locally — 197 external in `Cargo.lock` = 197
      exact-version CI allowlist entries, 0 missing/stale, 15
      direct exact-pinned. `cargo-audit` is not installed on
      the audit VM and workflows are manual/off, so advisory
      status is owed from a real `cargo audit --deny warnings`
      run; this box stays unchecked until then.)
- [ ] Budgets re-measured: binary size, idle RSS, cold start, 100k-folder scroll.
      (2026-12-31 partial, main `5cc9669b1`, Xvfb: binary 11.8 MiB,
      idle RSS 53.5 MiB small folder / 79.6 MiB at 100k — over the
      ≤30 MiB target, see `docs/ARCHITECTURE.md`; font-mmap
      follow-up same day: idle RSS 53,768 kB -> ~35,600 kB
      (~34.7 MiB, still over target); framebuffer lever same
      day (tile-hash damage prev + X11 direct present):
      28,816/28,716/28,900 kB (~28.1 MiB, under the ≤30 MiB
      idle target); `--version` cold proxy 7-9 ms. Window
      settle + 100k scroll fps still owed on a real display,
      so this box stays unchecked.)
      (2026-12-31 re-measure, code main `bb79ee5f8` =
      `a15495b58` code-identical, Xvfb CPU presentation,
      100k fixture, 60 wheel + 60 Down synthetic X11 events
      x3, details in `docs/PERFORMANCE.md`: binary 11.8 MiB;
      idle RSS small 28,640 kB pass ≤30 MiB; window 11-142 ms
      pass ≤300 ms, settle 414 ms small / 813-1,955 ms at
      100k under load with 200 ms poll granularity, not
      proven headless; 100k RSS 54.7-56.7 MB (was 79.6 MiB);
      idle CPU ~0; scroll exactly 120 frames/120 events,
      draw_avg 1.07-3.61 ms, present_avg 8.1-16.5 ms is
      Xvfb pacing. Real-display settle/scroll fps still
      owed, so this box stays unchecked.)
      (2026-12-31 cold-start re-measure, code main
      `bb79ee5f8` = `3797cfdf6` code-identical, Xvfb,
      5-file folder, spawn-to-window 2 ms poll +
      CPU-quiescence settle 50 ms poll, x10 per mode,
      details in `docs/PERFORMANCE.md`: window 9-14 ms
      pass ≤300 ms both modes; settle 110-173 ms pass
      with index/nearby disabled, 361-516 ms default
      fresh HOME and 361-378 ms warm — background
      startup activity over the 300 ms budget, named.
      Real-display settle/scroll fps still owed, so this
      box stays unchecked.)
      (2026-12-31 cold-settle fix, Xvfb, same method:
      overage root-caused to index-root watching forcing
      a redraw for index-only plans from the app's own
      HOME writes; index-only plans no longer redraw,
      index work unchanged. Default fresh HOME settle
      x10 median 151 ms (8/10 at 151 ms, 303/506 ms load
      outliers) — pass ≤300 ms headless, details in
      `docs/PERFORMANCE.md`. Real-display settle/scroll
      fps still owed, so this box stays unchecked.)

## Linux
- [x] `cargo build --release` on a clean checkout.
      (2026-12-31: `git archive` of main `5cc9669b1`, no `.git`,
      offline release build of `crabbyfiles` in 6m14s, ELF x86-64
      12,342,232 B.)
- [x] `packaging/linux/package-zip.sh` from the release commit's
      binary; zip is `crabbyfiles-linux-x86_64.zip` containing the
      core binary + LICENSE/README (suite via
      `packaging/linux/install.sh --suite` from a checkout).
      (2026-12-31: zip 5,548,053 B, sha256
      `60a8767d15939fa8a8a46e12267096b1c9cd0797ced05590aba5fa80e2466fe2`;
      unzipped binary hash matches the built binary; core
      `install.sh` into a throwaway prefix + `--help`/`--version`
      0.2.0 + clean `--uninstall` also verified — suite install
      proven below; real desktop-entry launch/icon still owed.)
- [ ] `packaging/linux/install.sh` installs to `~/.local`; app launches from
      the desktop entry; icon shows at all sizes; `--uninstall` removes cleanly.
      (2026-12-31 partial, main `826060f15`: clean `git archive`
      tree, offline release build of all 42 workspace bins,
      `install.sh --suite=all` into a throwaway prefix — 40/40
      catalog binaries byte-identical to the built ones, 40
      desktop entries with Exec rewritten to the prefix, every
      Icon name resolves (32 scalable SVG + core PNG 16–512),
      manifest 40 rows, prefix 244M; `crabby-terminal` launched
      via its desktop Exec under Xvfb and stayed up; `--uninstall`
      left 0 files and reinstall + uninstall repeated clean.
      Real `~/.local` install and desktop-environment launch/icon
      rendering still owed, so this box stays unchecked.)
- [ ] Smoke test: navigate, search, copy/paste, trash, rename, tabs, dual
      pane, dark mode, nearby-share dialog.
      (2026-12-31 partial, main `bb79ee5f8`: crabbyfiles bin tests
      274 passed + 1 load flake
      (`nearby_net::tests::receiver_accept_prompt_roundtrip`,
      passes alone in 0.64s) covering navigate/search/copy-paste/
      trash/rename/tabs/dual-pane/dark-mode/nearby-share paths;
      release binary launched under Xvfb with a fresh HOME on a
      two-file folder, alive at 8s, RSS 29,724 kB, `--version`
      0.2.0. Hands-on smoke in a real desktop session still owed,
      so this box stays unchecked.)
- [ ] X11 session verified; Wayland session checked (note limitations).
      (2026-12-31 partial, main `bb79ee5f8`: platform lib tests
      213 passed; release binary presented under Xvfb (X11) and
      stayed up as above. Real X11 desktop session and any
      Wayland session check still owed, so this box stays
      unchecked.)

## Windows
- [ ] `cargo build --release` on Windows; app launches, navigates, copies.
- [ ] Inno Setup installer builds (`ISCC.exe packaging\windows\crabbyfiles.iss`,
      or `pwsh packaging/windows/build-installer.ps1`; CI stub
      compile + silent Compact/Full/components/sweep/uninstall
      smoke green, and the manual `full_installer=true` dispatch
      produced the real `crabbyfiles-<version>-setup.exe`).
      Never publish a stub-marker build — the script refuses.
- [ ] Install / upgrade / uninstall on clean Windows 10 and 11 VMs.
- [ ] Exe + installer code-signed; SmartScreen behavior checked.
- [ ] `.ico` embedded (exe resources + `SetupIconFile`).
      (2026-12-31 partial, main `04331fa82`: `assets/icons/
      crabbyfiles.ico` is a valid 7-entry 32bpp PNG ICO
      (16/24/32/48/64/128/256, entries byte-identical to the
      ladder PNGs per `assets/check-icons.py` OK) and
      `crabbyfiles.iss` `SetupIconFile` points at it
      (`validate-iss.py` OK, ISCC compile not proven). Gap
      found: no `build.rs`/resource embedding exists in
      `crates/`, so the exe-resource half is not implemented
      yet and stays owed, so this box stays unchecked.)

## macOS
- [ ] `packaging/macos/package-zip.sh` from the release commit's
      native (CI `macos-latest`) binary; zip contains
      `CrabbyFiles.app` (exec bit set, `.icns`, LICENSE) +
      `INSTALL-MACOS.md` + LICENSE.
- [ ] Architecture stated honestly (arm64-only until a universal
      build exists); minimum macOS version matches `Info.plist`
      and the binary's `LC_BUILD_VERSION`.
      (2026-12-31 partial, main `04331fa82`: `INSTALL-MACOS.md`
      states arm64-only / macOS 11 or newer and `Info.plist`
      `LSMinimumSystemVersion` is 11.0, matching
      (`packaging/macos/check-macos.py` OK, incl. suite plist
      agreement and arm64/x86_64-only package-zip gate).
      `LC_BUILD_VERSION` on a native binary still owed, so
      this box stays unchecked.)
- [ ] Developer ID signed + notarized, Gatekeeper checked on a
      clean Mac; until then release notes + `INSTALL-MACOS.md`
      state unsigned/unnotarized and the right-click-Open steps.
      (2026-12-31 partial, main `04331fa82`: `INSTALL-MACOS.md`
      and the v0.2.0 draft notes state unsigned/unnotarized
      with Gatekeeper right-click-Open steps, pinned by
      `check-macos.py` OK. Not tested on a real Mac;
      signing/notarization/Gatekeeper on a clean Mac still
      owed, so this box stays unchecked.)
- [ ] Smoke test on a real Mac (still outstanding as of v0.1.3:
      CI runs tests + GUI smoke on Apple Silicon, but the app has
      never launched on a real Mac).

## Cross-platform
- [ ] Nearby sharing between a real Windows and Linux machine (PIN match,
      file + folder transfer, wrong-PIN rejection).
      (2026-12-31 partial, main `c278fa65c`, workflows
      disabled, offline: crabby-core nearby lib tests 37
      passed, 0 failed — incl.
      `tcp_transfer_end_to_end_encrypted`,
      `tcp_transfer_wrong_pin_fails_handshake`,
      `pake_roundtrip_wrong_pin_and_token`,
      `transfer_pause_resume_and_progress` and
      `transfer_cancel_removes_partial`; crabbyfiles bin
      nearby_net tests 4 passed, 0 failed — incl.
      `receiver_accept_prompt_roundtrip` and
      `trusted_auto_accept_skips_prompt`. Loopback/fixture
      evidence only; PIN match and file + folder transfer
      between a real Windows and a real Linux machine on a
      LAN are still owed, so this box stays unchecked.)
- [ ] Settings persist across restarts on both OSes.
      (2026-12-31 partial, main `13f9620ed`, workflows
      disabled, offline: settings-filtered crabbyfiles bin
      tests 31 passed, 0 failed — incl.
      `settings_round_trip_through_config`,
      `keyboard_aids_settings_roundtrip_and_reach_input_path`,
      legacy v0 alias migration, oversized-settings
      blocked-and-preserved, portable detection and legacy
      dir migration. Fixture/offline evidence only; a real
      restart persistence check on Linux and on Windows is
      still owed (macOS not tested on a real Mac), so this
      box stays unchecked.)
- [x] License: MIT, `LICENSE` at repo root; include it in installers/zips.

## Updates & signing
- [ ] Release signing seed generated offline and backed up; only the
      public key is in the binary (`UPDATE_PUBLIC_KEY`).
- [ ] Manifest signed with `build_signed_manifest`, artifact SHA-256/size
      match the published binaries, manifest + artifacts served over HTTPS.
- [ ] Update path smoke-tested: previous version checks, downloads,
      verifies, restarts into the new version; tampered manifest refused.
      (2026-12-31 partial, main `6ab67367e`: crabby-core update
      module tests 6/6 passed offline — signed-manifest
      round-trip + tamper refusal, manifest validation, version
      ordering, canonical JSON/escapes, check-and-download over
      loopback, stage/verify/apply; test seed only, no real
      signing seed generated and nothing signed. Real seed
      ceremony/backup, HTTPS serving of manifest + artifacts,
      and a live previous-version update/restart smoke still
      owed, so this box stays unchecked.)
- [x] `docs/PRIVACY.md` still accurate (no new data leaves the machine
      without an opt-in documented there first).
      (2026-12-31, main `768d041a6`: audited against network
      surfaces in code — file-manager nearby/network-location/
      update paths as documented; suite section added for
      browser fetch/favicon, mail IMAP/SMTP/JMAP, calendar
      CalDAV (all user-initiated/user-configured servers only)
      and store local-catalog-only; no telemetry/analytics/
      crash-upload path found.)

## Publish
- [x] Offline publish-path dry run green on the release commit:
      `python3 tools/signing/release-dry-run.py` (add
      `--with-setup` when the installer asset ships) — stub
      binaries through all three package-zip scripts, exact
      draft-notes asset names in `dist/`, SHA256SUMS
      generate/verify round trip, tampered asset refused.
      (2026-12-31, main `768d041a6`: green both modes — 3
      assets + SHA256SUMS, `--with-setup` 4 assets, tamper
      refused, checkout untouched. Stub binaries only; rerun
      on the actual release commit at publish time.)
- [ ] Tag the release commit (`vX.Y.Z`) with clean git history.
- [ ] Attach binaries/installers + checksums (SHA-256) to the release.
- [ ] Push to GitHub (public repo: crabbyfiles/crabbyfiles).
- [ ] CI green on the release commit (fmt, tests, dependency
      allowlist + `cargo audit`, native
      Linux/Windows/macOS artifacts).
- [ ] GitHub Release: tag, per-OS artifacts matching the draft
      notes asset set (`crabbyfiles-<version>-windows-x64.zip` =
      exe + crabby_shell.dll + LICENSE/README/docs;
      `crabbyfiles-linux-x86_64.zip` = core binary +
      LICENSE/README; `crabbyfiles-macos-arm64.zip` = .app +
      INSTALL-MACOS.md + LICENSE;
      `crabbyfiles-<version>-setup.exe` only if the
      full-installer run succeeded), honest known-limits +
      unsigned-build note in release notes.
- [ ] `SHA256SUMS.txt` has one line per published asset, generated
      from the exact uploaded files with
      `tools/signing/generate-sha256sums.py --dir dist` (never
      hand-copied hash lines), verified with `--check` /
      `tools/signing/verify-release.sh dist`, and verification
      commands for each OS are in the release notes. See
      `docs/INSTALLER_VERIFICATION.md`.
- [ ] Signing status stated: unsigned until Authenticode/Developer ID
      certs exist; never imply signed when not.
- [ ] winget (first submission still pending): only after the
      setup.exe asset + `SHA256SUMS.txt` line are published,
      regenerate the manifest from that exact asset
      (`tools/signing/generate-winget-manifest.py`; the
      `packaging/windows/winget/draft-*/` placeholders must never
      be submitted), `winget validate` + test-install the Full
      default and `--custom "/TYPE=compact"`, confirm
      ProductCode/DisplayVersion, then PR to
      `microsoft/winget-pkgs` (see
      `packaging/windows/winget/README.md`).
      (2026-12-31 partial, main `04aca8d1f`: store-prep
      manifests re-proven and now gate-guarded —
      `packaging/stores/check-stores.py` OK (191 generated
      DO-NOT-SUBMIT files, 19 apps x 8 channels,
      hashes/URLs match the v0.2.0 snapshot) and wired into
      `packaging/test-packaging.py` with a fixture mutation
      (stripped DO NOT SUBMIT marker fails); full
      test-packaging run green. Nothing submitted/signed/
      spent; store accounts, submission and real channel
      review stay owed, so this box stays unchecked.)
      (2026-12-31 partial, main `6496d8c38`: winget
      manifest generator regressions re-proven and now
      gate-guarded — `tools/signing/test_generate_winget.py`
      19/19 offline cases pass (pinned as a packaging.yml
      step but executed by nothing locally while workflows
      are disabled) and wired into
      `packaging/test-packaging.py`, together with the four
      distro harness dry-runs (persistence, LUKS, install,
      power-loss; plan/fixture plumbing only, no ISO boot);
      full test-packaging run green. Nothing submitted/
      signed/spent; winget validate/test-install/submission,
      green ISO/QEMU/LUKS/USB runs, `execute_real` and guest
      journal stay owed, so this box stays unchecked.)
