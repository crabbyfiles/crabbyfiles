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
      (3,241 PNGs on `main` at 2027-01-01 recount, re-proven
      2027-01-02 on main `b29015486`: header == img refs ==
      disk == 3,241, 0 missing, 0 unreferenced; recount at publish),
      sha256 audit = no exact duplicates, no blank frames;
      Light/Dark/Glass for explorer, suite apps (36 via
      `tools/render-suite-screenshots.sh`), shell and Settings.
- [x] Release facts drift-checked: README agent catalog count
      stated as unreconciled against source — bus/host/ttev
      registries assert (1295 typed actions) while the facade
      catalog pin is 1,318 descriptors — suite catalog 40 rows,
      draft notes describe current distro state honestly;
      `packaging/check-release-facts.py` guards the counts.
- [x] Draft release notes current and honest
      (`docs/releases/v0.2.0-draft-notes.md`): unsigned
      everywhere, macOS arm64 + x86_64/unnotarized,
      real-hardware verification owed (Windows, real Mac,
      Wayland compositor, LAN nearby sharing, real
      SMB/WebDAV/mail servers).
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
      unchecked.
      2026-12-31 distro stage-suite real-binary proof, main
      `fc6ae39cf`, workflows disabled, offline/no ISO build
      or boot: offline release build of all workspace bins
      on current main, live-build `includes.chroot` profile
      copied to a throwaway tree (as `build-iso.sh` does),
      then `packaging/distro/stage-suite.sh` staged the real
      binaries (validate-distro stages stubs only).
      Measured staged tree 246M: 40/40 catalog binaries
      byte-identical to the built ones in
      `usr/local/bin` (48 execs staged incl. helpers),
      41 desktop entries, suite-manifest 92 lines
      (48 exec + 43 file + header) for `crabby-boot-smoke`,
      skel `mimeapps.list` mirrored byte-identical to
      `usr/share/applications`, shared icon plus 31 suite
      SVGs in the hicolor tree. Staged `crabbyfiles`
      launched from the staged tree under Xvfb 1280x800
      with a fresh HOME, alive at 4s, RSS 28,204 kB. No
      ISO build/boot claimed (no xorriso/qemu on this VM);
      green ISO/QEMU/LUKS/USB runs still owed, so this box
      stays unchecked.)
  - [x] Offline leg: proof refresh counts recorded,
        distro harness dry-runs green (install/
        persistence/LUKS/power-loss, plan/fixture only)
        and stage-suite staged 40/40 catalog binaries
        byte-identical with the staged binary launched
        under Xvfb — evidence: partials above
        (2026-12-31, mains `b5d1872e3`, `ecb5252a6`,
        `fc6ae39cf`). Remainder above stays unchecked
        (green full workspace + fmt/clippy + budgets on
        the actual release commit, QEMU ISO/LUKS green
        run, ISCC/MSIX/signing and `cargo audit` still
        owed).
- [ ] ISCC compile + silent-install smoke, clean Windows 10/11
      install/upgrade/uninstall, real-Mac smoke (see sections
      below; none claimed from headless/CI evidence).
- [ ] Code signing decision (Authenticode/Developer ID not
      purchased; publishing unsigned is the owner's call), then
      tag/assets/SHA256SUMS/winget/AUR in that order.
  - [x] Readiness leg: unsigned state is machine-checked,
        not asserted — `tools/signing/check-signing-readiness.sh`
        rc=0 report / rc=1 `--strict`, every production piece
        [missing], zero [ready] lines (2027-01-01 signing/packaging evidence bundle, base main `8ef17aee8`; NSS `signtool`
        false-positive fixed in the same bundle, 18/18
        readiness tests). Remainder above stays unchecked
        (the signing decision/purchase is Roshan's call;
        nothing signed, spent or submitted).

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
  - [x] Consistency leg: all version surfaces agree at
        0.2.0 (52 crate manifests, Inno `AppVersion`, AUR
        `pkgver`/`pkgrel=1`, Nix, macOS plist token) —
        evidence: partial above (2026-12-31, main
        `0b468ead4`), re-proven 2027-01-01 by
        check-suite-catalog / check-aur / check-nix /
        check-macos all OK at 0.2.0. Remainder above stays
        unchecked (the actual bump is a release decision;
        nothing tagged or submitted).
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
  - [x] Website/docs leg: updates page + doc links
        gate-guarded in `packaging/test-packaging.py`
        (`site/check-updates.py` and
        `tools/check-doc-links.py` pass, fixture mutations
        fail; last unwired offline checkers wired) —
        evidence: partials above (2026-12-31, mains
        `c235f8c61`, `708140015`, `c7bed86a0`). Remainder
        above stays unchecked (screenshot re-render
        Light/Dark/Glass, README hero spot-check and live
        site deploy still owed).
  - [x] Gallery/hero leg: gallery recount exact on current
        main `b29015486` (header == img refs == disk ==
        3,241, 0 missing, 0 unreferenced) and README hero
        spot-check (19 hero refs, 0 missing on disk; the
        Clock, Calculator and Paint Light/Dark/Glass trios
        re-rendered fresh from current main in this bundle
        and visually read) (2027-01-02 visual-QA/gate
        refresh). Remainder above stays unchecked (full
        suite-app Light/Dark/Glass re-render, README
        status/features accuracy and live site deploy
        still owed).
  - [x] Gallery refresh leg: Archive, Clipboard, Image
        Viewer, Terminal and Text Editor Light/Dark/Glass
        trios re-rendered fresh from current main
        `81490d77f` (15 PNGs refreshed in this bundle,
        visually read, card borders intact) and gallery
        count re-verified exact by
        `packaging/check-release-facts.py` (3,241
        screenshots, suite 40 rows, 52 crates) (2027-01-02
        end-card visual spot-check). Remainder above stays
        unchecked (full suite-app Light/Dark/Glass
        re-render, README status/features accuracy and live
        site deploy still owed).
  - [x] Gallery refresh leg: Media, PDF and Notes
        Light/Dark/Glass trios re-rendered fresh from
        current main `4c2d05baa` (9 PNGs refreshed in this
        bundle, visually read — Media Library demo catalog,
        PDF sample page 1 of 3 at 84%, Notes Welcome demo
        note) (2027-01-02 media/pdf/notes visual
        spot-check). Remainder above stays unchecked (full
        suite-app Light/Dark/Glass re-render, README
        status/features accuracy and live site deploy
        still owed).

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
  - [x] Linux offline leg: workspace count measured and
        recorded (32,631 passed, 20 failed, 12 ignored;
        not green) — evidence: partial above (2026-12-31,
        main `0b04cc45b`). Remainder above stays unchecked
        (a green `cargo test --workspace` run with the
        count recorded still owed; registry/schema fix
        chief-owned).
  - [x] Bounded recount leg: crabby-calculator lib 1,506
        passed and crabby-clock lib 1,582 passed, 0 failed,
        on current main `b29015486` (2027-01-02 visual-QA/
        gate refresh; crabby-paint lib did not finish inside
        the bounded run and is not claimed). Remainder above
        stays unchecked (full workspace green + count still
        owed; registry/schema fix chief-owned).
  - [x] Suite-ui recount leg: crabby-suite-ui lib 145
        passed, 0 failed, on current main `81490d77f`
        (2027-01-02 end-card visual spot-check; the five
        rendered apps' lib suites did not finish inside the
        bounded run and are not claimed). Remainder above
        stays unchecked (full workspace green + count still
        owed; registry/schema fix chief-owned).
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
  - [x] Linux offline leg: `cargo fmt --all -- --check`
        clean after mechanical drift fix — evidence:
        partial above (2026-12-31, main `ac99c19f1`),
        re-proven clean 2027-01-02 on main `b29015486`
        (rc=0). Remainder above stays unchecked (clippy
        zero warnings still owed; measured 2027-01-02 for
        crabby-clock + crabby-calculator + crabby-paint
        `--all-targets`: not clean — deny-level
        approx-constant errors in calculator (12) and
        paint (3), hundreds of warnings; per-crate cleanup
        in progress, counts in the partials above).
  - [x] Suite-ui clippy leg: `cargo clippy -p
        crabby-suite-ui --all-targets` measured on current
        main `81490d77f` — not clean (217 warning/error
        diagnostic lines) and `cargo fmt --all -- --check`
        re-proven clean rc=0 in the same run (2027-01-02
        end-card visual spot-check). Remainder above stays
        unchecked (clippy zero warnings still owed).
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
  - [x] Linux leg: allowlist set-equal 197 = 197 with 15
        direct exact-pinned — evidence: partial above
        (2026-12-31, main `768d041a6`), re-proven
        2027-01-01 by `packaging/check-dependencies.py` OK
        (197 shipped external, allowlists + audit counts in
        parity). Remainder above stays unchecked (real
        `cargo audit --deny warnings` still owed;
        cargo-audit not installed on this VM, workflows
        manual-only).
  - [x] Linux leg: shipped + prototype allowlists in parity
        on current main `053e8c0bb` —
        `packaging/check-dependencies.py` rc=0: "OK (197
        shipped external, 97 prototype external, allowlists
        + audit counts in parity)" (2027-01-02 packaging/
        gate bundle). Remainder above stays unchecked (real
        `cargo audit --deny warnings` still owed;
        cargo-audit not installed on this VM, workflows
        manual-only).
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
  - [x] Linux/Xvfb leg: budgets re-measured headless —
        binary 11.8 MiB, idle RSS ~28.1 MiB (under the
        30 MiB target), window 9-14 ms and settle
        median 151 ms default fresh HOME, 100k scroll
        120 frames/120 events — evidence: partials
        above (2026-12-31, mains `5cc9669b1`,
        `bb79ee5f8`). Remainder above stays unchecked
        (real-display settle/scroll fps still owed).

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
      (2026-12-31 suite launch sweep, main `76c435df3`: offline
      release build (`-j1`; `-j2` OOM-killed at crabby-agent-host
      LTO) of all 40 catalog binaries, each launched under Xvfb
      1280x800 with a fresh HOME, alive/RSS sampled at 4s —
      37/37 GUI apps alive, RSS 5,348 kB (crabby-wm) to
      36,544 kB (crabby-agent-host), median 13,692 kB;
      crabbyfiles 29,148 kB on CPU presentation (no Vulkan ICD);
      the 3 CLI entries probed with `--help` (crabby-agent-mcp
      rc=0, crabby-agent/crabby-compat rc=2 usage). No launch
      failures. Headless Xvfb only: real desktop-entry launch
      and icon rendering still owed, box stays unchecked.)
      (2026-12-31 desktop-entry launch, main `db663e9da`:
      offline release `crabbyfiles` rebuilt on current main,
      `install.sh --suite=all` into a throwaway prefix (40
      entries, 40 binaries; suite binaries from the sweep
      build, entry generation is binary-content independent),
      every entry launched through `gio launch` — glib's real
      freedesktop GDesktopAppInfo parser/spawner — under Xvfb
      1280x800, fresh HOME, `XDG_DATA_DIRS` at the prefix:
      37/37 GUI entries alive at 2.5s (RSS 5,504 kB crabby-wm
      to 36,520 kB crabby-agent-host; crabbyfiles 29,892 kB),
      core entry x3 spawn 16–54 ms, alive at 3s, RSS
      29,460–29,652 kB, CPU presentation (no Vulkan ICD). The
      3 CLI entries are `Terminal=true`/`NoDisplay=true`: GIO
      refused them with "Unable to find terminal" (correct
      behavior, no terminal emulator in this environment) and
      launched all 3 rc=0 once an `xterm` shim was on PATH,
      shim log showing the exact prefix Exec paths. Icons:
      core PNG 16–512 + scalable SVG and 32 suite SVGs present
      in the prefix hicolor tree, but the tree ships no
      `index.theme`, so `gtk-update-icon-cache` refuses it —
      a real desktop merges it with the system hicolor theme.
      Real `~/.local` install and desktop-environment icon
      rendering still owed, box stays unchecked.)
      (2027-01-01 installer-packaging evidence bundle, base
      main `7e1a04151`, stub binaries — file placement only;
      real-binary launch evidence is the 2026-12-31 records
      above. `install.sh` now ships `index.theme` in the
      installed hicolor tree (written only when none exists,
      removed on full uninstall only when byte-identical to
      the generated text, so a pre-existing shared
      `index.theme` survives install and uninstall; pinned
      in `packaging/test-packaging.py`), closing the
      icon-cache gap named above. Scratch-prefix runs,
      never real `~/.local`: `--suite=all --context-menus`
      installed 126 files / 40 desktop entries, strict
      keyfile parse 40/40 (Type/Name/Exec/Icon/Categories
      present, Exec target executable, Icon resolves in
      the tree; `desktop-file-validate` and python-gi are
      absent on this VM, so no desktop-file-validate claim),
      `gtk-update-icon-cache` on the installed hicolor tree
      rc=0 with `icon-theme.cache` created; `--uninstall`
      left 0 files, a second `--uninstall` rc=0 still 0
      files, reinstall clean, final uninstall 0 files.
      Prefix path with spaces: 40/40 entries, Exec quoted
      (`Exec="<prefix with spaces>/bin/crabbyfiles" %F`),
      icon cache rc=0, uninstall 0 files. Upgrade over an
      existing prefix (core+terminal, then `--suite=all`
      with a changed core binary): manifest union 40 rows,
      core binary replaced, 40/40 entries, uninstall x2
      0 files. Packaging validators full run, all rc=0:
      test-packaging (all checks passed),
      check-suite-catalog (40 rows), check-release-facts,
      check-dependencies (197 shipped external),
      check-workspace (51 members), aur/check-aur,
      nix/check-nix, macos/check-macos, stores/check-stores
      (191 files), linux/check-shell-integration,
      tools/check-doc-links, distro/validate-distro.sh.
      Real `~/.local` install and desktop-environment
      launch/icon rendering still owed, box stays
      unchecked.)
  - [x] Linux leg: throwaway-prefix suite install (40/40
        entries, icons incl. `index.theme`, icon cache
        builds), gio launch 37/37, uninstall 0 files,
        reinstall clean, spaces/upgrade/idempotent edges —
        evidence: partials above (2026-12-31, mains
        `826060f15`, `db663e9da`) and the 2027-01-01
        installer-packaging evidence bundle record.
        Remainder above stays unchecked (real `~/.local`
        install and desktop-environment launch/icon
        rendering still owed).
  - [x] Linux leg: core-only sandbox install on current
        main `053e8c0bb` (stub core binary — file placement
        only; real-binary launch evidence is the
        2026-12-31 records above): `CRABBY_PREFIX=<scratch>
        packaging/linux/install.sh <stub>` rc=0, 14 files
        installed — binary byte-identical and executable,
        `crabbyfiles.desktop` Exec rewritten to the prefix
        (incl. `--new-window` action), Icon=crabbyfiles,
        PNG icons 16/24/32/48/64/128/256/512 + scalable
        SVG + `index.theme` + built `icon-theme.cache`,
        manifest 1 row (`files`); installed stub
        `--help`/`--version` rc=0; `--uninstall` rc=0 left
        0 files, second `--uninstall` rc=0 still 0 files
        (2027-01-02 packaging/gate bundle). Remainder
        above stays unchecked (real `~/.local` install and
        desktop-environment launch/icon rendering still
        owed).
  - [x] Linux leg: installer refusals install nothing on
        current main `053e8c0bb`: relative `CRABBY_PREFIX`
        refused rc=1 ("must be an absolute path"); missing
        core binary refused rc=1 ("missing binaries,
        nothing installed") with 0 files in the fresh
        prefix (2027-01-02 packaging/gate bundle).
        Remainder above stays unchecked (real `~/.local`
        install and desktop-environment launch/icon
        rendering still owed).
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
      (2026-12-31 real-binary keyboard-smoke partial, main
      `51ba81bf8`: offline release `crabbyfiles` under Xvfb
      1280x800, fresh HOME, wizard suppressed, index disabled,
      three-file fixture, synthetic X11 key/button events via
      libX11 `XSendEvent`, filesystem assertions plus
      screenshot-hash frame changes, run twice with identical
      frame hashes: 9/9 actions passed both runs — launch
      alive (RSS 28,856 / 29,332 kB), Down navigation frame
      change, Ctrl+C/Ctrl+V created `alpha (1).txt` with
      identical content, F2 rename `alpha.txt` to
      `renamed.txt`, Delete moved it to
      `~/.local/share/Trash/files`, typing `beta` raised the
      Find chip and selected `beta.txt` (typeahead, not the
      search-box filter), Ctrl+T opened a second tab, and
      the Dual button turned dual pane on with both panes
      listing the fixture; alive at end. Dark mode and the
      nearby-share dialog were not exercised in this run,
      and hands-on smoke in a real desktop session is still
      owed, so this box stays unchecked.)
      (2026-12-31 dark-mode + nearby-dialog partial, main
      `e81b23239`: offline release `crabbyfiles` (cargo-fresh
      against this main; last code change `5cba6a9c0`) under
      Xvfb 1280x800, fresh HOME, wizard suppressed, index
      disabled, one-file fixture, screenshot mean luminance
      plus frame hashes, run twice: 9/9 checks passed both
      runs — light theme luminance 189.13 (RSS 28,600 /
      28,652 kB), dark theme via `settings.toml` luminance
      26.26 / 26.25, nearby-share dialog opened in-session
      with the receiver toggled on (`CRABBY_NEARBY_OPEN` /
      `CRABBY_NEARBY_RECEIVE`) changed the frame and the
      receiver was measured LISTENing on an ephemeral port
      via `ss` (46561 / 40433, RSS 28,788 / 28,852 kB),
      and Escape closed the dialog (luminance back to
      26.27 / 26.25, matching dark plain) with the app
      alive at end. No peer transfer was exercised, and
      hands-on smoke in a real desktop session plus a real
      LAN transfer are still owed, so this box stays
      unchecked.)
      (2026-12-31 file-ops depth partial, main `e87f2202e`:
      offline release `crabbyfiles` under Xvfb 1280x800,
      fresh HOME, wizard suppressed, index/nearby disabled,
      fixture `alpha.txt`/`beta.txt`/`sub`, synthetic X11
      `XSendEvent` keys, filesystem assertions, run twice
      with identical outcomes: 6/6 checks both runs —
      launch alive, typeahead-select `alpha.txt` + Ctrl+X,
      typeahead-select `sub` + Enter + Ctrl+V moved
      `alpha.txt` into `sub` (content SHA-256 prefix
      `c2856279ecf3` both runs), Ctrl+Z undid the move
      (`alpha.txt` back at the fixture root), Ctrl+Y redid
      it (`alpha.txt` back in `sub`), and Ctrl+Z +
      BackSpace + Ctrl+Shift+N created `New Folder` at the
      root, alive at end (RSS 29,760 / 29,728 kB).
      Hands-on smoke in a real desktop session is still
      owed, so this box stays unchecked.)
      (2026-12-31 search-box depth partial, main `d5b3de9a9`:
      offline release `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed, index/nearby
      disabled, three-file fixture
      (`alpha.txt`/`beta.txt`/`gamma.txt`), synthetic X11
      `XSendEvent` keys, raw-frame SHA-256 hashes, run twice:
      5/5 checks both runs — Ctrl+F focused the search field
      (frame changed), typing `beta` filtered the listing
      (frame changed again; distinct from the #3088
      typeahead Find chip), Ctrl+A + `zzz` showed the
      no-match state, three Backspaces cleared the query and
      restored the exact focused-field frame hash, and
      Escape cleared/refiltered back to the exact baseline
      frame hash, alive at end (RSS 28,812 / 29,004 kB).
      Hands-on smoke in a real desktop session is still
      owed, so this box stays unchecked.)
      (2026-12-31 paste-conflict depth partial, main
      `eb094e303`: offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby disabled, fixture
      `alpha.txt` (SOURCE-v1) plus `sub/alpha.txt`
      (DEST-OLD), synthetic X11 `XSendEvent` keys,
      filesystem assertions, run twice with identical
      outcomes: 5/5 checks both runs — Ctrl+C, navigate
      into `sub`, Ctrl+V raised the conflict dialog and
      K (Keep both) created `alpha (1).txt` with SOURCE-v1
      while `alpha.txt` stayed DEST-OLD; repeating the
      paste and answering R (Replace) made
      `sub/alpha.txt` SOURCE-v1 with the replaced
      DEST-OLD retained in a `.crabby-replaced-*` undo
      backup directory; after editing the source to
      SOURCE-v2, repeating the paste and answering S
      (Skip) left `sub/alpha.txt` at SOURCE-v1, alive at
      end (RSS 30,588 / 30,584 kB). Hands-on smoke in a
      real desktop session is still owed, so this box
      stays unchecked.)
      (2026-12-31 trash depth partial, main `61ec7fa85`:
      offline release `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed, index/nearby
      disabled, two-file fixture (`alpha.txt`/`beta.txt`),
      synthetic X11 `XSendEvent` keys, filesystem
      assertions, run twice with identical outcomes: 6/6
      checks both runs — typeahead-select `alpha.txt` +
      Delete moved it to `~/.local/share/Trash/files`,
      Escape + Ctrl+Shift+P palette "Open Trash" + Enter
      restored it to the original path with byte-identical
      content (SHA-256 prefix `c61262530c93` both runs)
      and emptied its trash entry, Delete again returned
      it to the trash, and reopening the trash browser and
      pressing E twice (arm + confirm Empty Trash) left
      the trash files directory empty, alive at end
      (RSS 29,864 / 29,928 kB). Hands-on smoke in a real
      desktop session is still owed, so this box stays
      unchecked.)
      (2026-12-31 archive round-trip partial, main
      `31fed9497`: offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby disabled, two-file
      fixture (`alpha.txt` 146,240 bytes / `beta.txt`),
      synthetic X11 `XSendEvent` keys and button events,
      filesystem assertions, run twice with identical
      outcomes: 7/7 checks both runs — typeahead-select
      `alpha.txt` + Ctrl+Shift+P palette "Compress to
      ZIP" created `alpha.zip` whose single `alpha.txt`
      entry was byte-identical to the source (SHA-256
      match), Delete removed the original, double-click
      opened the archive browser and Ctrl+Shift+E
      (Extract All Here) restored `alpha.txt`
      byte-identical, alive at end (RSS 31,220 /
      31,404 kB). Hands-on smoke in a real desktop
      session is still owed, so this box stays
      unchecked.)
      (2026-12-31 first-run wizard partial, main
      `e0ef240e2`: offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800, fresh HOME with
      the wizard NOT suppressed, index/nearby disabled,
      seeded GTK bookmark (`~/.config/gtk-3.0/bookmarks`)
      pointing at a fixture folder, synthetic X11
      `XSendEvent` keys, filesystem assertions plus
      screenshot-hash frame changes. Finish path run
      twice, 6/6 checks both runs: wizard frame shown on
      first launch, Enter through all 4 steps finished
      and changed the frame, `wizard_done = true`
      persisted in `~/.config/crabbyfiles/settings.toml`,
      the bookmarked folder was imported into
      `~/.local/share/crabbyfiles/library.toml` pinned
      favorites, and relaunch came up alive with no
      wizard frame (RSS 30,664 / 30,528 kB). Skip path
      once: Escape closed the wizard, `wizard_done =
      true` persisted, nothing was pinned, relaunch
      showed no wizard (RSS 28,960 kB). Hands-on smoke
      in a real desktop session is still owed, so this
      box stays unchecked.)
      (2026-12-31 view depth partial, main `617a13dc3`:
      offline release `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard suppressed,
      index/nearby disabled, fixture `alpha.txt`
      (300,000 bytes) / `beta.txt` / `.hidden.txt`,
      synthetic X11 `XSendEvent` keys, raw-frame
      SHA-256 hashes, run twice with identical hashes:
      9/9 checks both runs — Ctrl+H showed the hidden
      file (frame changed) and Ctrl+H again restored
      the exact baseline hash, palette "Toggle Preview
      Pane" changed the frame in both directions,
      palette "Grid View" changed the frame and
      "List View" changed it back (`view = "list"`
      persisted in `settings.toml`), and palette
      "Sort by Size" changed the frame with
      `sort_spec = "size:desc,folders=first"` persisted
      in `folder-views.toml`, alive at end (RSS
      29,632 / 29,436 kB). Gap named, not fixed here:
      the advertised Ctrl+Shift+V preview shortcut is
      shadowed by the earlier Ctrl+V paste arm in the
      key handler, so it pastes instead of toggling;
      the palette path works. Hands-on smoke in a
      real desktop session is still owed, so this box
      stays unchecked.)
      (2026-12-31 Ctrl+Shift+V fix partial, main
      `5e745278f`: the shadowing gap above is fixed —
      the Ctrl+Shift+V preview arm now precedes the
      plain Ctrl+V paste arm in `crates/app/src/main.rs`
      (Alt+V paste-as-file precedence preserved), with a
      key-routing regression test
      (`ctrl_shift_v_toggles_preview_not_paste`, passed).
      Real-binary proof: offline release `crabbyfiles`
      under Xvfb 1280x800, fresh HOME, wizard
      suppressed, alpha/beta fixture, synthetic X11
      `XSendEvent` keys, raw-frame SHA-256 hashes plus
      `settings.toml` assertions, run twice: 7/7 checks
      both runs — Ctrl+Shift+V closed the preview pane
      (frame changed, `preview_pane = false`
      persisted), Ctrl+Shift+V again reopened it (exact
      baseline frame hash restored, `preview_pane =
      true` persisted), plain Ctrl+V did not toggle
      the pane, alive at end (RSS 29,860 / 29,804 kB).
      Hands-on smoke in a real desktop session is
      still owed, so this box stays unchecked.)
      (2026-12-31 navigation-depth partial, main
      `bf52bb623`: offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby disabled,
      alpha/beta/sub fixture, synthetic X11
      `XSendEvent` keys, raw-frame SHA-256 hashes
      (whole frame plus an address-field crop) and
      on-disk assertions, run twice with identical
      hashes: 10/10 checks both runs — Ctrl+L focused
      the address field and Escape restored the exact
      root frame, Ctrl+L plus a typed subdir path and
      Enter navigated (frame changed) with the subdir
      persisted in `address-history.txt`, Alt+Left
      landed back on the root (address-field crop
      hash matched the initial root address; the
      whole frame differs only by the now-enabled
      forward affordance), Alt+Right returned the
      exact subdir frame, Alt+Up returned the exact
      root frame, a typed nonexistent path was
      refused (alive, no history entry) and Escape
      restored the root address, alive at end (RSS
      28,864 / 28,920 kB). Hands-on smoke in a real
      desktop session is still owed, so this box
      stays unchecked; the icon-cache `index.theme`
      gap named earlier also remains.)
      (2026-12-31 properties-depth partial, main
      `8fe765629`: offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby disabled,
      alpha/beta fixture (`alpha.txt` mode 0644),
      synthetic X11 `XSendEvent` keys and button
      events, raw-frame SHA-256 hashes and on-disk
      assertions, run twice: 8/8 checks both runs —
      Alt+Enter opened the Properties dialog (frame
      changed), Ctrl+2..Ctrl+6 rendered the
      Permissions/Hashes/Details/Metadata/Customize
      tabs as five distinct frames, Ctrl+1 returned
      to General, Ctrl+A plus a typed name and Enter
      renamed `alpha.txt` to `renamed.txt` on disk,
      clicking the others-write permission checkbox
      and pressing Enter applied mode 0644 -> 0646
      (verified via stat), and reopening, toggling
      the same checkbox, then Escape discarded the
      pending edit (mode stayed 0646), alive at end
      (RSS 29,880 / 29,752 kB). Hands-on smoke in a
      real desktop session is still owed, so this
      box stays unchecked; the icon-cache
      `index.theme` gap named earlier also remains.)
      (2026-12-31 real-binary pins/favorites-depth
      partial, main `0949c9662`: offline release
      `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed,
      index/nearby disabled, alpha/beta/sub fixture,
      synthetic X11 `XSendEvent` keys, raw-frame
      SHA-256 hashes and on-disk assertions, run
      twice with identical outcomes, 7/7 checks
      both runs — typeahead-selected `sub`, command
      palette "Pin / Unpin Folder in Sidebar"
      persisted a `[[favorite]]` entry for the
      subdir in `~/.local/share/crabbyfiles/
      library.toml` and changed the frame (pinned
      sidebar row), WM_DELETE close exited cleanly
      (rc 0, no restore prompt on relaunch),
      relaunch with `--select` retained the favorite
      on disk, repeating the palette command
      removed the `[[favorite]]` entry, alive at
      end (RSS 28,884 / 28,856 kB pinned,
      28,740 / 28,808 kB after relaunch). Hands-on
      smoke in a real desktop session is still
      owed, so this box stays unchecked; the
      icon-cache `index.theme` gap named earlier
      also remains.)
      (2026-12-31 real-binary session-restore-depth
      partial, main `5dfaa174c`: offline release
      `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed,
      index/nearby disabled, alpha/beta/sub fixture,
      synthetic X11 `XSendEvent` keys, raw-frame
      SHA-256 hashes and on-disk assertions, run
      twice with identical outcomes, 8/8 checks
      both runs — typeahead into `sub` plus Ctrl+T
      second tab persisted the subdir path in
      `~/.local/share/crabbyfiles/session.toml`,
      kill -9 left the `session.running` marker,
      relaunch raised the crash-restore prompt
      (frame distinct from pre-kill), Enter
      restored the session and cleared the prompt
      (RSS 28,820 / 28,880 kB), a second kill -9
      reproduced the identical prompt frame hash
      within each run, and Escape started fresh
      with the prompt gone, alive at end. Hands-on
      smoke in a real desktop session is still
      owed, so this box stays unchecked; the
      icon-cache `index.theme` gap named earlier
      also remains.)
      (2026-12-31 real-binary batch-rename-depth
      partial, main `02223b911`: offline release
      `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed,
      index/nearby disabled, alpha/beta/gamma
      fixture with distinct contents, synthetic
      X11 `XSendEvent` keys, raw-frame SHA-256
      hashes and on-disk assertions, run twice
      with identical outcomes, 8/8 checks both
      runs — Ctrl+A select-all changed the frame,
      command palette "Batch Rename Selected"
      opened the dialog, typing the pattern
      `item-{n}.{ext}` changed the preview frame,
      Enter renamed the three files to
      `item-1.txt`/`item-2.txt`/`item-3.txt` on
      disk with contents preserved in order,
      Ctrl+Z undid the batch as one step restoring
      the original names, reopening the dialog and
      pressing Escape left every name unchanged,
      alive at end (RSS 27,344 / 29,300 kB).
      Hands-on smoke in a real desktop session is
      still owed, so this box stays unchecked; the
      icon-cache `index.theme` gap named earlier
      also remains.)
      (2026-12-31 real-binary duplicates-depth
      partial, main `9fdea9be9`: offline release
      `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed,
      index/nearby disabled, fixture with two
      byte-identical 100,000-byte files (older
      `alpha.txt`, newer `alpha-copy.txt`) plus a
      different `beta.txt`, synthetic X11
      `XSendEvent` keys, raw-frame SHA-256 hashes
      and on-disk assertions, run twice with
      identical outcomes, 11/11 checks both runs
      — command palette "Find Duplicates in
      Folder" scanned and showed the results
      frame with nothing trashed, first Enter
      armed the cleanup confirmation (frame
      changed, still nothing trashed), Escape
      disarmed back to the exact scan frame,
      Enter twice executed: the older copy moved
      to `~/.local/share/Trash/files` with
      contents byte-identical, the newer keeper
      and `beta.txt` stayed in place with keeper
      contents byte-identical, alive at end
      (RSS 27,908 / 28,564 kB). Hands-on smoke
      in a real desktop session is still owed,
      so this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2026-12-31 real-binary auto-organize-depth
      partial, main `b7e2de453`: offline release
      `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed,
      index/nearby disabled, fixture with
      `photo.png`, `notes.txt`, and `song.mp3`
      (mtime set to 2024-06-01) plus an unmatched
      `keep.xyz`, synthetic X11 `XSendEvent`
      keys, raw-frame SHA-256 hashes and on-disk
      assertions, run twice with identical
      outcomes, 12/12 checks both runs
      — command palette "Auto-Organize Folder"
      opened the dialog (frame changed), Enter
      previewed the plan (frame changed, nothing
      moved), Enter armed the execute
      confirmation (frame changed, still nothing
      moved), Escape disarmed (frame changed,
      nothing moved), Enter re-armed and Enter
      executed: `photo.png` moved to
      `Pictures/2024/`, `notes.txt` to
      `Documents/`, and `song.mp3` to `Music/`,
      all byte-identical with originals gone,
      while unmatched `keep.xyz` stayed in place
      byte-identical; Escape closed the dialog
      and Ctrl+Z undid the organize, restoring
      every original in place byte-identical,
      alive at end (RSS 29,676 / 29,900 kB).
      Hands-on smoke in a real desktop session
      is still owed, so this box stays
      unchecked; the icon-cache `index.theme`
      gap named earlier also remains.)
      (2026-12-31 real-binary tags/rating-depth
      partial, main `4e4f1fd35`: offline release
      `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed,
      index/nearby/watch disabled, alpha/beta
      fixture, synthetic X11 `XSendEvent` keys
      and button events, raw-frame SHA-256
      hashes and on-disk assertions, run twice
      with identical outcomes, 10/10 checks both
      runs — typeahead-selected `alpha.txt`,
      command palette "Tags & Rating for
      Selected" opened the dialog, typed tags
      `work, urgent`, Ctrl+4 set the star
      rating, clicking the green color-label
      swatch changed the frame, Enter applied
      and `~/.local/share/crabbyfiles/library.toml`
      persisted `tags = ["work", "urgent"]`,
      `rating = 4`, and `color = "green"` for
      the file; reopening the dialog and typing
      then pressing Escape left the file on disk
      unchanged; reopening again, clearing the
      field with Ctrl+A + Delete, toggling the
      fourth star off, clicking the none swatch,
      and pressing Enter pruned the item from
      `library.toml` entirely, alive at end
      (RSS 29,404 / 29,604 kB). Hands-on smoke
      in a real desktop session is still owed,
      so this box stays unchecked; the
      icon-cache `index.theme` gap named
      earlier also remains.)
      (2026-12-31 real-binary shelf-depth
      partial, main `7a08a94c9`: offline release
      `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed,
      index/nearby/watch disabled, preview pane
      off, alpha/beta/sub fixture, synthetic
      X11 `XSendEvent` keys and button events,
      raw-frame SHA-256 hashes (whole frame
      plus shelf-region crop) and on-disk
      assertions, run twice with identical
      outcomes, 10/10 checks both runs
      — typeahead-selected `alpha.txt` plus
      Shift+Down included `beta.txt`, command
      palette "Add Selected to Shelf" opened
      the shelf (frame changed), re-adding the
      same selection left the shelf-region crop
      hash unchanged (dedupe), navigating into
      `sub` copied nothing yet, clicking
      "Copy Here" copied both files into `sub`
      byte-identical with originals intact,
      clicking "Clear" emptied the shelf
      (crop hash changed), and Ctrl+Shift+D
      toggled the shelf closed and back open,
      alive at end (RSS 29,684 / 29,352 kB).
      Hands-on smoke in a real desktop session
      is still owed, so this box stays
      unchecked; the icon-cache `index.theme`
      gap named earlier also remains.)
      (2026-12-31 real-binary
      checksum-manifest-depth partial, main
      `13a0bbac2`: offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800, fresh
      HOME, wizard suppressed,
      index/nearby/watch disabled, fixture with
      `alpha.txt` (100,000 bytes), `beta.txt`,
      `sub/gamma.txt`, a hidden file, and a
      symlink, synthetic X11 `XSendEvent` keys,
      raw-frame SHA-256 hashes and on-disk
      assertions, run twice with identical
      outcomes, 11/11 checks both runs
      — command palette "Create SHA256SUMS for
      Folder" wrote `SHA256SUMS` whose entries
      were exactly `alpha.txt`, `beta.txt`, and
      `sub/gamma.txt` with hashes matching the
      file bytes (hidden file and symlink
      skipped), external `sha256sum -c` passed,
      "Verify Folder Checksums" reported clean
      (frame changed), re-running create was
      refused with the manifest byte-unchanged,
      flipping one byte of `alpha.txt` made
      external `sha256sum -c` fail and verify
      report failure (frame distinct from both
      clean and refused frames), and restoring
      the byte made verify return the exact
      clean frame hash, alive at end (RSS
      28,028 / 29,040 kB). Hands-on smoke in a
      real desktop session is still owed, so
      this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2026-12-31 real-binary
      archive-formats-depth partial, main
      `9e8d0915f`: offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800, fresh
      HOME, wizard suppressed,
      index/nearby/watch disabled, fixture with
      `zalpha.txt` (140,000 bytes) and
      `zbeta.txt` (15,000 bytes), synthetic X11
      `XSendEvent` keys, raw-frame SHA-256
      hashes and on-disk assertions, run twice
      with identical outcomes, 11/11 checks
      both runs — Ctrl+A plus command palette
      "Compress Selected to TAR.GZ" wrote
      `Archive.tar.gz` whose entries were
      exactly `zalpha.txt` and `zbeta.txt` by
      external `tar -tzf`, and external
      `tar -xzf` extraction was byte-identical
      to the originals (SHA-256 match); with
      the TAR.GZ moved aside by the probe and
      the listing refreshed (F5), selecting
      both files and palette "Compress
      Selected to 7Z" wrote `Archive.7z` with
      the 7Z magic header, the originals were
      moved to Trash, palette "Open Selected
      Archive" opened the archive browser
      (frame changed), and palette "Extract
      All from Archive" restored both files
      byte-identical (SHA-256 match), alive at
      end (RSS 32,144 / 31,976 kB). Hands-on
      smoke in a real desktop session is still
      owed, so this box stays unchecked; the
      icon-cache `index.theme` gap named
      earlier also remains.)
      (2026-12-31 real-binary
      compare-sync-depth partial, main
      `c22f91731`: offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800, fresh
      HOME, wizard suppressed,
      index/nearby/watch disabled, fixture with
      `left/` and `right/` folders each holding
      an identical `shared.txt`, a `changed.txt`
      (newer/larger on the left, older on the
      right), and a one-sided file
      (`leftonly.txt` / `rightonly.txt`),
      synthetic X11 `XSendEvent` keys and button
      events, raw-frame SHA-256 hashes and
      on-disk assertions, run twice with
      identical outcomes, 12/12 checks both
      runs — typeahead-selected `left` plus
      Shift+Down included `right`, command
      palette "Compare / Sync Folders" opened
      the dialog (frame changed), Enter ran the
      compare (frame changed again), clicking
      Dry Run changed the frame and changed
      nothing on disk (every fixture file
      SHA-256-identical to before), clicking
      Execute in the default update
      left-to-right mode copied `changed.txt`
      and `leftonly.txt` to the right
      byte-identical (SHA-256 match) while
      `rightonly.txt` was preserved untouched
      (no deletes in update mode) and
      `shared.txt` stayed identical on both
      sides, Escape closed the dialog, alive at
      end (RSS 24,236 / 29,468 kB). Mirror
      delete confirmation and two-way mode
      were not exercised this run. Hands-on
      smoke in a real desktop session is still
      owed, so this box stays unchecked; the
      icon-cache `index.theme` gap named
      earlier also remains.)
      (2026-12-31 real-binary
      global-search/saved-collection-depth
      partial, main `e88e48110`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME, wizard
      suppressed, nearby/watch disabled,
      `CRABBY_INDEX_ROOT` at a fixture folder
      (`alpha.txt`, `alpha-notes.txt`,
      `beta.txt`, `sub/gamma.txt`), index
      build allowed to finish, synthetic X11
      `XSendEvent` keys, raw-frame SHA-256
      hashes and on-disk assertions, run
      twice with identical outcomes, 11/11
      checks both runs — Ctrl+Shift+F opened
      global search (frame changed), typing
      `alpha` showed the results surface
      (frame changed), Ctrl+A plus `zzzz`
      showed a distinct no-match frame,
      Ctrl+A plus `alpha` restored the exact
      results frame hash, Ctrl+S plus typing
      `AlphaDocs` plus Enter persisted a
      `[[collection]]` named `AlphaDocs` with
      query `alpha` and the fixture root in
      `~/.local/share/crabbyfiles/library.toml`
      (alongside the three seeded preset
      collections), Escape closed search,
      command palette "Saved Searches /
      Collections" opened the manager, Down
      three times to `AlphaDocs` plus Enter
      reopened its results (frame changed),
      Escape, reopening the manager and
      Delete armed the confirmation with the
      collection still on disk, Delete again
      removed `AlphaDocs` from `library.toml`
      while the seeded presets remained,
      alive at end (RSS 29,100 / 29,420 kB).
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2026-12-31 real-binary
      copy-path/paste-as-file-depth partial,
      main `10eece5b5`: offline release
      `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`
      fixture, synthetic X11 `XSendEvent`
      keys, external X CLIPBOARD selection
      read/write by the probe, raw-frame
      SHA-256 hashes and on-disk
      assertions, run twice with identical
      outcomes, 11/11 checks both runs —
      typeahead-selected `alpha.txt` plus
      Ctrl+Shift+C put the exact absolute
      path on the X CLIPBOARD selection
      (read back externally), Ctrl+A plus
      Ctrl+Shift+C put both absolute paths
      newline-joined on the selection, an
      externally owned prose clipboard plus
      Ctrl+Alt+V created `Clipboard.txt`
      with the exact prose bytes, pasting
      again created `Clipboard (1).txt`
      with the same exact bytes and left
      the first file unchanged, the fixture
      files stayed byte-identical, the
      frame changed, alive at end (RSS
      29,580 / 29,896 kB). Hands-on smoke
      in a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2026-12-31 real-binary
      storage-analyzer/treemap-depth
      partial, main `e8a81a069`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed,
      index/nearby/watch disabled, sized
      fixture (`big.bin` 300,000 bytes,
      `small.txt` 2,000 bytes,
      `sub/mid.bin` 50,000 bytes),
      synthetic X11 `XSendEvent` keys,
      raw-frame SHA-256 hashes and
      on-disk assertions, run twice with
      identical outcomes, 11/11 checks
      both runs — command palette
      "Storage analyzer" opened the
      dialog (frame changed), Enter ran
      the scan (results frame changed),
      S saved a snapshot under
      `~/.config/crabbyfiles/storage-snapshots/`
      whose root line named the fixture
      and whose totals recorded 3 files
      and at least 352,000 logical bytes,
      Right cycled the dialog tab (frame
      changed), Escape closed back to
      the exact baseline frame hash,
      command palette "Disk Usage
      Treemap" opened the treemap (frame
      changed), Escape restored the
      exact baseline frame hash again,
      alive at end (RSS 29,644 / 29,816
      kB). Hands-on smoke in a real
      desktop session is still owed, so
      this box stays unchecked; the
      icon-cache `index.theme` gap named
      earlier also remains.)
      (2026-12-31 real-binary
      operation-journal-depth partial,
      main `ccd62ad02`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, alpha/beta fixture,
      synthetic X11 `XSendEvent` keys,
      raw-frame SHA-256 hashes and
      on-disk assertions, run twice with
      identical outcomes, 12/12 checks
      both runs — typeahead-selected
      `alpha.txt` plus F2 renamed it to
      `renamed.txt` byte-identical, and
      `~/.local/share/crabbyfiles/operation-journal.txt`
      recorded the committed rename
      transaction (hex-encoded paths),
      command palette "Operation journal"
      opened the dialog (frame changed),
      Right cycled the All/Recovery/
      Undoable filters through three
      distinct frames back to the exact
      dialog frame, U armed the undo
      confirmation (frame changed, disk
      unchanged) and Escape disarmed it
      back to the exact dialog frame,
      U U executed the journal undo
      restoring `alpha.txt`
      byte-identical with the journal
      state recorded undone, Y Y
      executed the journal redo
      reapplying the rename with the
      journal state recorded redone,
      Escape closed, alive at end (RSS
      29,844 / 29,912 kB). Hands-on
      smoke in a real desktop session
      is still owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2026-12-31 real-binary
      embedded-terminal-depth partial,
      main `300ec91b5`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `SHELL=/bin/sh`,
      alpha/beta fixture, synthetic X11
      `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab)
      and on-disk assertions, run twice
      with identical outcomes, 10/10
      checks both runs — Ctrl+`
      opened the embedded terminal
      panel (frame changed), typing
      `touch made57.txt` in the PTY
      shell created the file in the
      fixture folder (terminal cwd is
      the browsed folder), `echo
      crabby57marker` changed the
      frame, `mkdir sub57` created the
      directory in the fixture,
      Ctrl+` closed the panel (frame
      changed), Ctrl+` reopened it
      (frame changed) and `touch
      made57b.txt` created that file
      too, alive at end (RSS 28,992 /
      28,828 kB). Frame hashes differ
      between runs (shell prompt), so
      outcomes, not hashes, are the
      identical part. Hands-on smoke
      in a real desktop session is
      still owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2026-12-31 real-binary
      links-depth partial, main
      `0d935fcd1`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, alpha/beta fixture plus
      a seeded broken symlink,
      synthetic X11 `XSendEvent` keys,
      raw-frame SHA-256 hashes and
      on-disk assertions, run twice
      with identical outcomes, 12/12
      checks both runs — typeahead
      selected `alpha.txt`, command
      palette "Links and shortcuts"
      opened the dialog (frame
      changed), clearing the suggested
      name and typing `link58.txt`
      plus Enter created a symlink
      whose stored target is the
      relative `alpha.txt` and whose
      content read through the link
      matched the source bytes,
      pressing Enter again with the
      same name created the
      unique-name `link58 (1).txt`
      link without replacing the
      first, Tab switched to Inspect
      (frame changed), Tab to Scan
      plus Enter ran the folder scan
      (frame changed) with the seeded
      broken link left in place,
      Escape closed the dialog, alive
      at end (RSS 29,608 / 30,020
      kB). Repair/repoint of the
      broken link was not exercised.
      Hands-on smoke in a real desktop
      session is still owed, so this
      box stays unchecked; the
      icon-cache `index.theme` gap
      named earlier also remains.)
      (2026-12-31 real-binary
      cleanup-recommendations-depth
      partial, main `7bd8e2673`:
      offline release `crabbyfiles`
      (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, fixture with keeper,
      `scratch.tmp`, `old.log`
      (mtime 2024-06-01), `empty.txt`,
      `empty-dir`, broken symlink,
      `Downloads/setup.msi`, and
      sparse 100 MiB `oldbig.bin`
      (mtime 2023-01-01), synthetic
      X11 `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab)
      and on-disk assertions, run
      twice with identical outcomes,
      15/15 checks both runs —
      command palette "Cleanup
      recommendations" scanned to a
      stable results frame and changed
      nothing on disk, Space toggled
      the Temporary category off and
      back on, N cleared all checks,
      A restored the preselected set,
      Enter armed the trash
      confirmation with nothing moved,
      Space disarmed by toggling the
      category off, Space rechecked
      it, Enter rearmed, and Enter
      executed: exactly the five
      preselected items (`scratch.tmp`,
      `old.log`, `empty.txt`,
      `empty-dir`, broken symlink)
      moved to Trash byte-identical
      (symlink target preserved),
      while the review-first Downloads
      installer and old-large file and
      the keeper remained in place and
      out of Trash, Escape closed,
      alive at end (RSS 29,632 /
      29,456 kB). Frame hashes differ
      between runs because the scratch
      path shown in the dialog
      differs; outcomes are the
      identical part. Hands-on smoke
      in a real desktop session is
      still owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2026-12-31 real-binary
      clipboard-inspector-depth
      partial, main `e5e1fdc1e`:
      offline release `crabbyfiles`
      (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha one.txt` /
      `beta.txt` / `sub` fixture,
      synthetic X11 `XSendEvent` keys,
      external X CLIPBOARD selection
      reads, raw-frame SHA-256 hashes
      (ffmpeg x11grab) and on-disk
      assertions, run twice with
      identical outcomes, 10/10
      checks both runs —
      typeahead-selected
      `alpha one.txt` plus Shift+Down
      included `beta.txt`, Ctrl+C
      copied both, command palette
      "Clipboard Inspector" opened
      the dialog (frame changed),
      C put the exact two absolute
      paths newline-joined on the
      X CLIPBOARD selection (read
      back externally), U replaced it
      with percent-encoded file URIs
      (`alpha%20one.txt`, CRLF
      joined, read back externally),
      X armed the clear confirmation
      (frame changed, selection
      unchanged), X again cleared
      the selection to empty and the
      offer with it, Escape closed,
      reopening showed the distinct
      empty state, Escape closed,
      fixture files byte-identical,
      alive at end (RSS 29,296 /
      29,336 kB). Frame hashes differ
      between runs because the
      scratch path shown in the
      dialog differs; outcomes are
      the identical part. This closes
      the Clipboard Inspector surface
      the copy-path partial named not
      exercised. Hands-on smoke in a
      real desktop session is still
      owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2026-12-31 real-binary
      quick-look-depth partial, main
      `4bc83639d`: offline release
      `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh
      HOME, wizard suppressed,
      index/nearby/watch disabled,
      `alpha.txt` / `beta.png`
      (320x240 generated PNG) /
      `gamma.txt` fixture, synthetic
      X11 `XSendEvent` keys,
      raw-frame SHA-256 hashes
      (ffmpeg x11grab, grayscale)
      and on-disk assertions, run
      twice with identical outcomes,
      13/13 checks both runs —
      baseline frame stable across
      two captures, typeahead-
      selected `alpha.txt` plus
      Space opened the Quick Look
      overlay (frame changed, mean
      luminance 186.6 to 150.5 from
      the dark scrim), Right moved
      to the `beta.png` image
      preview (distinct frame),
      Right again to the
      `gamma.txt` text preview
      (distinct frame), Left
      returned the exact `beta.png`
      frame hash, Left again the
      exact `alpha.txt` Quick Look
      frame hash, Escape closed
      restoring the exact baseline
      frame hash, Space reopened the
      exact Quick Look frame, Space
      closed it with luminance back
      at baseline (the closing frame
      itself differs from baseline,
      and a following Escape
      restored the exact baseline
      hash), fixture files
      byte-identical, alive at end
      (RSS 32,024 / 31,532 kB).
      Frame hashes differ between
      runs because the scratch path
      shown in the window differs;
      outcomes are the identical
      part. Hands-on smoke in a
      real desktop session is still
      owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2026-12-31 real-binary
      column-view-depth partial, main
      `ac4169268`: offline release
      `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh
      HOME, wizard suppressed,
      index/nearby/watch disabled,
      `alpha.txt` / `beta.txt` /
      `sub/inner.txt` fixture,
      synthetic X11 `XSendEvent`
      keys, raw-frame SHA-256
      hashes (ffmpeg x11grab,
      grayscale) and on-disk
      assertions, run twice with
      identical outcomes, 10/10
      checks both runs — command
      palette "Column View (Miller)"
      switched the listing (frame
      changed from baseline) and
      persisted `view = "columns"`
      in `settings.toml`,
      typeahead-selected `sub`
      (frame changed), Right moved
      into the subdir column
      (distinct frame; a following
      Enter left that exact frame
      unchanged), Left moved back
      (distinct frame), command
      palette "List View" restored
      the list listing (distinct
      frame) and persisted
      `view = "list"`, fixture
      files byte-identical, alive
      at end (RSS 28,780 /
      28,812 kB). Frame hashes
      differ between runs because
      the scratch path shown in the
      window differs; outcomes are
      the identical part. Hands-on
      smoke in a real desktop
      session is still owed, so
      this box stays unchecked; the
      icon-cache `index.theme` gap
      named earlier also remains.)
      (2026-12-31 real-binary
      gallery-view-depth partial,
      main `c2510eda5`: offline
      release `crabbyfiles`
      (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard
      suppressed,
      index/nearby/watch disabled,
      `alpha.txt` / `beta.png` /
      `gamma.png` fixture (320x240
      generated PNGs), synthetic
      X11 `XSendEvent` keys,
      raw-frame SHA-256 hashes
      (ffmpeg x11grab, grayscale)
      and on-disk assertions, run
      twice with identical
      outcomes, 11/11 checks both
      runs — baseline frame stable
      across two captures,
      typeahead-selected `beta.png`
      plus Ctrl+4 switched to
      gallery view (frame changed)
      and persisted
      `view = "gallery"` in
      `settings.toml`, Right moved
      to the next image (distinct
      frame), Left moved back
      (distinct from both the
      initial gallery frame and
      the next-image frame, as
      measured), Right again
      restored the exact
      next-image frame hash,
      Ctrl+1 restored the list
      listing (distinct frame) and
      persisted `view = "list"`,
      fixture files
      byte-identical, alive at end
      (RSS 37,828 / 37,800 kB).
      Frame hashes differ between
      runs because the scratch
      path shown in the window
      differs; outcomes are the
      identical part. Hands-on
      smoke in a real desktop
      session is still owed, so
      this box stays unchecked; the
      icon-cache `index.theme` gap
      named earlier also remains.)
      (2026-12-31 real-binary
      dual-pane-depth partial,
      main `46bf77fb0`: offline
      release `crabbyfiles`
      (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard
      suppressed,
      index/nearby/watch disabled,
      `alpha.txt` / `beta.txt` /
      `sub/inner.txt` fixture,
      synthetic X11 `XSendEvent`
      keys, raw-frame SHA-256
      hashes (ffmpeg x11grab,
      grayscale) and on-disk
      assertions, run twice with
      identical outcomes, 10/10
      checks both runs — command
      palette "Toggle Dual Pane"
      switched the listing (frame
      changed) and persisted
      `dual_pane = true` in
      `settings.toml`, F6 switched
      the active pane (frame
      changed), typeahead plus
      Enter navigated the second
      pane into `sub` (frame
      changed), F6 back plus
      typeahead-selected
      `alpha.txt` and Ctrl+C, F6
      to the second pane and
      Ctrl+V pasted `alpha.txt`
      into `sub` byte-identical
      with the source intact,
      palette toggle off changed
      the frame and persisted
      `dual_pane = false`, alive
      at end (RSS 30,108 /
      30,120 kB). Frame hashes
      differ between runs because
      the scratch path shown in
      the window differs; outcomes
      are the identical part.
      Hands-on smoke in a real
      desktop session is still
      owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named
      earlier also remains.)
      (2026-12-31 real-binary
      name-audit-depth partial,
      main `67521ed3e`: offline
      release `crabbyfiles`
      (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard
      suppressed,
      index/nearby/watch disabled,
      fixture with `CON.txt`
      (reserved device name),
      `trailing. ` (trailing dot
      and space), ` leading.txt`
      (leading space),
      `bad:name.txt` (invalid
      character) and a clean
      `keeper.txt`, synthetic X11
      `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg
      x11grab, grayscale),
      external X CLIPBOARD
      selection reads and on-disk
      assertions, run twice with
      identical outcomes, 12/12
      checks both runs — command
      palette "Check Filename
      Portability in Folder"
      scanned and opened the
      dialog (frame changed) with
      nothing renamed, Tab cycled
      the All/Fixable/Unfixable
      filters through distinct
      frames, C copied the report
      and the external selection
      read back `scanned 5` with
      the leading-space,
      reserved-device and
      invalid-char issues and
      their suggestions, F armed
      fix-all (frame changed) with
      nothing renamed while armed,
      F again executed: the four
      problem names became
      `CON_.txt`, `trailing`,
      `leading.txt` and
      `bad_name.txt` with every
      file's contents preserved
      byte-identical and
      `keeper.txt` intact, Escape
      closed, alive at end (RSS
      26,512 / 29,280 kB). Frame
      hashes differ between runs
      because the scratch path
      shown in the window differs;
      outcomes are the identical
      part. Hands-on smoke in a
      real desktop session is
      still owed, so this box
      stays unchecked; the
      icon-cache `index.theme` gap
      named earlier also remains.)
      (2026-12-31 real-binary
      transfer-queue-depth partial,
      main `7527741c1`: offline
      release `crabbyfiles`
      (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard
      suppressed,
      index/nearby/watch disabled,
      `alpha.txt`/`beta.txt`/
      `sub/inner.txt` fixture,
      synthetic X11 `XSendEvent`
      keys, raw-frame SHA-256
      hashes (ffmpeg x11grab,
      grayscale) and on-disk
      assertions, run twice with
      identical outcomes, 11/11
      checks both runs — baseline
      frame stable across two
      captures, command palette
      "Transfer Queue" opened the
      empty-state dialog (frame
      changed) and Escape restored
      the exact baseline frame
      hash, typeahead-selected
      `alpha.txt` plus Ctrl+C,
      navigated into `sub`, and
      Ctrl+V copied it there
      byte-identical with the ops
      dialog frame shown, the
      destination was deleted
      externally and R (retry) in
      the queue recopied it
      byte-identical, X cleared
      the finished jobs and closed
      the dialog (frame changed;
      correction to the claim,
      which expected an empty
      state — clearing finished
      jobs closes the dialog),
      reopening "Transfer Queue"
      from the palette showed the
      empty state again, Escape
      closed it, source intact,
      alive at end (RSS 30,204 /
      30,288 kB). Pause/cancel of
      an in-flight job was not
      exercised. Frame hashes
      differ between runs because
      the scratch path shown in
      the window differs; outcomes
      are the identical part.
      Hands-on smoke in a real
      desktop session is still
      owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named
      earlier also remains.)
      (2026-12-31 real-binary
      this-pc-volumes-depth
      partial, main `b8cdb6e73`:
      offline release
      `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh
      HOME, wizard suppressed,
      index/nearby/watch disabled,
      `alpha.txt`/`beta.txt`
      fixture, synthetic X11
      `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg
      x11grab, grayscale) and
      on-disk assertions, run
      twice with identical
      outcomes, 11/11 checks both
      runs — command palette
      "This PC (drives)" opened
      the volumes dialog (frame
      changed), Down/Up left the
      frame unchanged (single
      enumerated volume on this
      VM, selection clamped; the
      claim expected selection
      movement), E changed the
      frame with the
      eject/unmount arm or
      refusal note and nothing
      was unmounted (confirm
      never pressed), Escape
      closed the dialog restoring
      the exact baseline frame
      hash, reopening the dialog
      and pressing Enter opened
      the selected volume's mount
      point (frame changed; the
      opened frame hash was
      identical across both
      runs), Alt+Left returned
      toward the fixture (frame
      changed), fixture files
      byte-identical, alive at
      end (RSS 28,756 / 29,096
      kB). Eject/unmount of a
      real removable volume was
      not exercised. Frame hashes
      differ between runs because
      the scratch path shown in
      the window differs;
      outcomes are the identical
      part. Hands-on smoke in a
      real desktop session is
      still owed, so this box
      stays unchecked; the
      icon-cache `index.theme` gap
      named earlier also remains.)
      (2026-12-31 real-binary keyboard-
      drag-depth partial, main
      `528abe0eb`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`/`
      gamma.txt`/`sub` fixture,
      synthetic X11 `XSendEvent` keys,
      raw-frame SHA-256 hashes (ffmpeg
      x11grab, grayscale) and on-disk
      assertions, run twice with
      identical outcomes, 12/12 checks
      both runs — baseline frame stable
      across two captures, typeahead-
      selected `alpha.txt`, command
      palette "Drag Selection with
      Keyboard" opened the destination
      dialog (frame changed), Escape
      cancelled with nothing dropped,
      reopening, Down/Down to `sub`, Tab
      cycled the effect from Move to
      Copy (frame changed) and Enter
      dropped `alpha.txt` into `sub`
      byte-identical with the source
      intact, `beta.txt` with the L link
      effect dropped a symlink in `sub`
      resolving to the source bytes with
      the source intact, `gamma.txt`
      with the default Move effect
      dropped into `sub` byte-identical
      with the source gone,
      `sub/inner.txt` untouched, alive
      at end (RSS 29,904 / 30,032 kB).
      Pointer drag itself was not
      exercised. Frame hashes differ
      between runs because the scratch
      path shown in the window differs;
      outcomes are the identical part.
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2026-12-31 real-binary copy-
      preview-text-depth partial, main
      `3e6d0a4c2`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`
      text fixture with distinct marker
      lines, synthetic X11 `XSendEvent`
      keys, external X CLIPBOARD
      selection reads, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk
      assertions, run twice with
      identical outcomes, 11/11 checks
      both runs — baseline frame stable
      across two captures, typeahead-
      selected `alpha.txt`, preview
      allowed to load, command palette
      "Copy Preview Text" put the
      preview text on the X CLIPBOARD
      selection read back externally
      (`Handler: Text`, both alpha
      marker lines, then Type/Size/
      Extension/Format/Encoding/
      Modified/Path fields, no beta
      marker), typeahead-selected
      `beta.txt` and copying again
      replaced the selection with the
      beta handler/marker lines/fields
      and no alpha marker, fixture
      files byte-identical, alive at
      end (RSS 28,908 / 29,272 kB).
      Frame hashes differ between runs
      because the scratch path shown in
      the window differs; outcomes are
      the identical part. Hands-on
      smoke in a real desktop session
      is still owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2026-12-31 real-binary speed-
      test-depth partial, main
      `d53ca7bec`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`
      fixture, synthetic X11 `XSendEvent`
      keys, external X CLIPBOARD
      selection reads, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk
      assertions, run twice with
      identical outcomes, 14/14 checks
      both runs — baseline frame stable
      across two captures, command
      palette query `speed` opened the
      Speed Test dialog, Enter ran the
      bounded fixture
      (`CRABBY_SPEEDTEST_ENTRIES=10000`,
      `CRABBY_SPEEDTEST_COPY_FILES=1000`),
      the report frame stabilized, and
      C copied the measured report to
      the X CLIPBOARD selection read
      back externally. Measured run 1 /
      run 2: folder open 10,000 entries
      in 58.1 / 76.9 ms median of 3
      (best 54.9 / 48.9 ms; 172,176 /
      130,104 entries/s), search
      `file-0050` over 10,000 names in
      312 / 310 µs median of 21 (100
      matches; about 32.0M names/s),
      small-file copy 1,000 x 4 KiB in
      50 folders in 157.0 / 112.5 ms
      (6,371 / 8,889 files/s; 24.9 /
      34.7 MiB/s; 8 workers), fixture
      setup 185.3 / 214.8 ms and total
      535.1 / 550.4 ms. The copied
      methodology states warm cache,
      synthetic temp fixtures deleted
      after, enumerate+metadata+sort
      before first paint, same-volume
      parallel copy with no fsync and
      verification after timing; these
      are not cold-disk or cross-app
      comparable numbers. Escape closed
      the dialog restoring the exact
      baseline frame hash, fixture
      files byte-identical, alive at
      end (RSS 32,748 / 33,704 kB).
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2026-12-31 real-binary index-
      cache-depth partial, main
      `674606d94`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, nearby/watch
      disabled, index bounded to the
      fixture via `CRABBY_INDEX_ROOT`
      with `CRABBY_INDEX_FILE` in
      scratch, `alpha.txt`/`beta.txt`/
      `sub/inner.txt` fixture,
      synthetic X11 `XSendEvent` keys,
      raw-frame SHA-256 hashes (ffmpeg
      x11grab, grayscale) and on-disk
      assertions, run twice with
      identical outcomes, 13/13 checks
      both runs — background index
      built the scratch index file
      (1,967 bytes both runs),
      baseline frame stable across two
      captures, command palette
      "Search Index & Thumbnail Cache"
      opened the dialog, B cycled the
      thumbnail budget 16 to 32 MiB
      persisted as
      `thumb_budget_mb = 32` in
      settings, T cleared thumbnails
      (note frame changed), R armed
      the rebuild confirmation, and
      Escape closed restoring the
      exact baseline frame hash;
      reopening and pressing R twice
      rebuilt the index (scratch index
      file rewritten, mtime advanced)
      and Escape again restored the
      exact baseline frame hash,
      fixture files byte-identical,
      alive at end (RSS 26,028 /
      29,312 kB). Frame hashes differ
      between runs because the scratch
      path shown in the window
      differs; outcomes are the
      identical part. Cancel of a
      long build and delete-index were
      not exercised. Hands-on smoke in
      a real desktop session is still
      owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2026-12-31 listing-refresh-depth
      proof, main `5c638157f`: offline
      release `crabbyfiles`
      (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`
      fixture, synthetic X11
      `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk
      assertions, run twice with
      identical outcomes, 12/12 checks
      both runs — baseline frame
      stable across two captures,
      external create of `gamma.txt`
      left the frame unchanged with
      watch disabled, F5 refresh
      changed the frame listing it,
      external delete of `beta.txt`
      again left the frame unchanged,
      command palette "Refresh"
      changed the frame, external
      rename `gamma.txt` to
      `delta.txt` plus F5 changed the
      frame, Ctrl+A select-all
      changed the frame, `alpha.txt`
      and `delta.txt` byte-identical,
      `beta.txt` gone, alive at end
      (RSS 25,496 / 28,708 kB). Frame
      hashes differ between runs
      because the scratch path shown
      in the window differs; outcomes
      are the identical part. Watcher
      auto-refresh was disabled for
      this proof and was not
      exercised. Hands-on smoke in a
      real desktop session is still
      owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2026-12-31 reduce-motion-depth
      proof, main `765bc60b4`: offline
      release `crabbyfiles`
      (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`
      fixture, synthetic X11
      `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk
      assertions, run twice with
      identical outcomes, 11/11 checks
      both runs — baseline frame
      stable across two captures, no
      `reduce_motion` line in the
      scratch settings file before the
      first toggle, command palette
      "Toggle Reduce Motion" changed
      the frame (status note) and
      persisted `reduce_motion = true`,
      toggling again flipped the
      persisted value to `false`,
      clean WM_DELETE exit rc0,
      relaunch retained `false`, and
      toggling after relaunch flipped
      back to `true`, proving the
      retained value was loaded;
      fixture byte-identical, alive at
      end (RSS 28,972 / 29,196 kB).
      Frame hashes differ between runs
      because the scratch path shown
      in the window differs; outcomes
      are the identical part. Hover
      fade behaviour itself was not
      measured, only the toggle,
      persistence, and relaunch load.
      Hands-on smoke in a real
      desktop session is still owed,
      so this box stays unchecked; the
      icon-cache `index.theme` gap
      named earlier also remains.)
      (2026-12-31 settings-dialog-depth
      proof, main `efe4dd8a1`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`
      fixture, synthetic X11 `XSendEvent`
      keys, raw-frame SHA-256 hashes (ffmpeg
      x11grab, grayscale) and on-disk
      assertions, run twice with identical
      outcomes, 14/14 checks both runs —
      baseline frame stable across two
      captures, no `settings.toml` in the
      scratch HOME before opening, command
      palette "Settings" opened the dialog
      (frame changed), Tab and Down
      navigation each changed the frame,
      Escape closed restoring the exact
      baseline frame hash, reopening
      reproduced the exact first dialog
      frame hash, Escape again restored the
      exact baseline, fixture byte-
      identical, alive at end (RSS 28,892 /
      28,788 kB). Correction to the claim:
      opening the dialog writes a default
      `settings.toml` (theme = "system",
      view = "list"); no setting was changed
      by the probe and the file was byte-
      unchanged across the reopen. Frame
      hashes differ between runs because the
      scratch path shown in the window
      differs; outcomes are the identical
      part. Changing any setting value was
      not exercised. Hands-on smoke in a
      real desktop session is still owed, so
      this box stays unchecked; the icon-
      cache `index.theme` gap named earlier
      also remains.)
      (2027-01-01 network-connect-dialog-depth
      proof, main `d8752e57a`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`
      fixture, synthetic X11 `XSendEvent`
      keys, raw-frame SHA-256 hashes (ffmpeg
      x11grab, grayscale) and on-disk
      assertions, run twice with identical
      outcomes, 10/10 checks both runs —
      baseline frame stable across two
      captures, command palette "Connect to
      Network Location" opened the dialog
      (frame changed), typing a host string
      changed the frame, Escape cancelled
      restoring the exact baseline frame
      hash with no connection attempted,
      reopening changed the frame again,
      second Escape restored the exact
      baseline, fixture byte-identical,
      alive at end (RSS 27,832 / 27,948
      kB). Frame hashes differ between runs
      because the scratch path shown in the
      window differs; outcomes are the
      identical part. Actually connecting
      to a network location was not
      exercised and the LAN box stays
      unchecked. Hands-on smoke in a real
      desktop session is still owed, so
      this box stays unchecked; the icon-
      cache `index.theme` gap named earlier
      also remains.)
      (2027-01-01 migration-assistant-depth
      proof, main `37fa71cd0`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`/`sub`
      fixture with a seeded GTK bookmark
      candidate for `sub`, synthetic X11
      `XSendEvent` keys, raw-frame SHA-256
      hashes (ffmpeg x11grab, grayscale)
      and on-disk assertions, run twice
      with identical outcomes, 12/12 checks
      both runs — baseline frame stable
      across two captures, command palette
      "Migration Assistant" opened the
      dialog (frame changed), Tab toggled
      the registry-export field focus
      (frame changed) and Tab again
      restored the exact dialog frame,
      Enter advanced to the next step
      (frame changed), Escape closed the
      dialog without importing (seeded
      candidate absent from any
      `library.toml` favorites), reopening
      changed the frame again, second
      Escape restored the exact post-close
      frame, fixture byte-identical, alive
      at end (RSS 28,804 / 28,792 kB).
      Correction to the claim recorded:
      Escape does not restore the original
      baseline frame (post-close status
      state differs); the exact-restore
      measured is second Escape to the
      first post-close frame. Frame hashes
      differ between runs because the
      scratch path shown in the window
      differs; outcomes are the identical
      part. Completing the assistant and
      importing candidates were not
      exercised. Hands-on smoke in a real
      desktop session is still owed, so
      this box stays unchecked; the icon-
      cache `index.theme` gap named earlier
      also remains.)
      (2027-01-01 reload-plugins-depth
      proof, main `ed0b451a6`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`
      fixture, bounded scratch
      `CRABBY_PLUGINS_DIR` seeded with one
      broken `plugin.toml` manifest,
      synthetic X11 `XSendEvent` keys,
      raw-frame SHA-256 hashes (ffmpeg
      x11grab, grayscale) and on-disk
      assertions, run twice with identical
      outcomes, 10/10 checks both runs —
      baseline frame stable across two
      captures, command palette "Reload
      Plugins" opened (frame changed) and
      Enter reloaded with the broken
      manifest present (status frame
      changed from baseline), removing the
      broken manifest externally and
      reloading again changed the frame
      from the broken-reload frame, a
      second clean reload reproduced the
      exact clean-reload frame hash
      (idempotent), plugins dir empty,
      fixture byte-identical, alive at end
      (RSS 25,780 / 28,552 kB). Frame
      hashes differ between runs because
      the scratch path shown in the window
      differs; outcomes are the identical
      part. Loading or invoking a valid
      plugin was not exercised. Hands-on
      smoke in a real desktop session is
      still owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 group-by-depth proof,
      main `b7181ffc`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.md`/`sub`
      mixed-type fixture, synthetic X11
      `XSendEvent` right-click and keys,
      raw-frame SHA-256 hashes (ffmpeg
      x11grab, grayscale) and on-disk
      assertions, run twice with identical
      outcomes, 9/9 checks both runs —
      baseline frame stable across two
      captures, context-menu Group by Type
      changed the frame, Collapse all
      groups changed it again, Expand all
      groups restored the exact grouped
      frame hash, Group by None restored
      the exact baseline frame hash,
      fixture byte-identical, alive at end
      (RSS 29,244 / 29,452 kB). Frame
      hashes differ between runs because
      the scratch path shown in the window
      differs; outcomes are the identical
      part. Other group keys were not
      exercised. Hands-on smoke in a real
      desktop session is still owed, so
      this box stays unchecked; the
      icon-cache `index.theme` gap named
      earlier also remains.)
      (2027-01-01 sort-depth proof, main
      `8bdf55c52`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`/
      `gamma.txt` fixture with distinct
      contents and mtimes (2020/2024/
      2022), synthetic X11 `XSendEvent`
      keys, raw-frame SHA-256 hashes
      (ffmpeg x11grab, grayscale) and
      on-disk assertions, run twice with
      identical outcomes, 9/9 checks both
      runs — baseline frame stable across
      two captures, command palette
      (Ctrl+Shift+P) opened (frame
      changed), "Sort by Modified Date"
      changed the frame and persisted
      `sort_spec = "modified:desc,
      folders=first"` in `session.toml`,
      "Sort by Name" changed the frame
      from the modified-sort frame,
      restored the exact baseline frame
      hash, and persisted `sort_spec =
      "name:asc,folders=first"`, fixture
      byte-identical, alive at end (RSS
      29,048 / 28,656 kB). Frame hashes
      differ between runs because the
      scratch path shown in the window
      differs; outcomes are the identical
      part. Sort by size was measured
      earlier; other sort keys and column-
      header clicks were not exercised
      here. Hands-on smoke in a real
      desktop session is still owed, so
      this box stays unchecked; the
      icon-cache `index.theme` gap named
      earlier also remains.)
      (2027-01-01 extract-selected-depth
      proof, main `39f95d1df`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby/
      watch disabled, seeded `bundle.zip`
      fixture with two entries
      (`alpha.txt`, `beta.txt`, distinct
      marker bytes), synthetic X11
      `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk assertions,
      run twice with identical outcomes,
      10/10 checks both runs — baseline
      frame stable across two captures,
      typeahead plus Enter opened the
      archive browser (frame changed),
      Down selected the `beta.txt` row
      (frame changed), Ctrl+E (Extract
      Selected from Archive) extracted
      `beta.txt` beside the archive
      byte-identical to its entry while
      `alpha.txt` was not extracted, the
      ZIP itself stayed byte-identical,
      Escape closed the archive (frame
      changed), alive at end (RSS 30,056
      / 30,004 kB). Frame hashes differ
      between runs because the scratch
      path shown in the window differs;
      outcomes are the identical part.
      Extract-all and extract-to-folder
      were measured earlier; multi-row
      selection was not exercised here.
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2027-01-01 extract-here/to-folder-depth
      proof, main `731257011`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby/
      watch disabled, seeded `bundle.zip`
      fixture with two entries
      (`alpha.txt`, `beta.txt`, distinct
      marker bytes), synthetic X11
      `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk assertions,
      run twice with identical outcomes,
      12/12 checks both runs — baseline
      frame stable across two captures,
      typeahead selected the archive,
      command palette Extract Archive
      Here extracted both entries beside
      the archive byte-identical to their
      entries with the ZIP unchanged and
      the frame changed, then command
      palette Extract Archive to Folder
      created the `bundle` folder holding
      both entries byte-identical, ZIP
      still byte-identical, alive at end
      (RSS 29,988 / 30,036 kB). Frame
      hashes differ between runs because
      the scratch path shown in the
      window differs; outcomes are the
      identical part. Nested-entry paths
      and overwrite conflicts were not
      exercised here. Hands-on smoke in
      a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 tabs-depth proof, main
      `d51875d76`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`/
      `sub/inner.txt` fixture, synthetic
      X11 `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk assertions,
      run twice with identical outcomes,
      9/9 checks both runs — baseline
      frame stable across two captures,
      Ctrl+T opened a second tab (frame
      changed), typeahead plus Enter
      navigated that tab into `sub`
      (frame changed), Ctrl+Tab switched
      back to the first tab (frame
      distinct from `sub`), Ctrl+Tab
      again switched forward (frame
      distinct from both the first tab
      and the initial `sub` navigation
      frame), Ctrl+W closed the second
      tab (frame changed), Ctrl+Shift+T
      reopened it restoring the exact
      switch-forward frame hash, fixture
      byte-identical, alive at end (RSS
      28,568 / 28,628 kB). Frame hashes
      differ between runs because the
      scratch path shown in the window
      differs; outcomes are the identical
      part. Tab pinning/locking and
      pointer tab clicks were not
      exercised here. Hands-on smoke in
      a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 checksum-algorithms-depth
      proof, main `7172ae23c`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`
      fixture with distinct marker bytes,
      synthetic X11 `XSendEvent` keys,
      raw-frame SHA-256 hashes (ffmpeg
      x11grab, grayscale) and on-disk
      assertions, run twice with identical
      outcomes, 12/12 checks both runs —
      baseline frame stable across two
      captures, command palette "Create
      SHA512SUMS for Folder (SHA-512)"
      wrote `SHA512SUMS` with exactly 2
      entries and external `sha512sum -c`
      passed both, "Create MD5SUMS for
      Folder (MD5)" (weak-algorithm note
      shown) wrote `MD5SUMS` with
      exactly 2 entries and external
      `md5sum -c` passed both, "Create
      B2SUMS for Folder (BLAKE2b-512)"
      wrote `B2SUMS` with exactly 2
      entries and external `b2sum -c`
      passed both, fixture byte-identical,
      alive at end (RSS 28,884 / 28,916
      kB). Frame hashes differ between
      runs because the scratch path shown
      in the window differs; outcomes are
      the identical part. SHA-384,
      BLAKE2s-256, SHA-224, SHA-1 and
      CRC-32/SFV manifest creation were
      not exercised here. Hands-on smoke
      in a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 checksum-remaining-
      algorithms-depth proof, main
      `f51821950`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha.txt`/`beta.txt`
      fixture with distinct marker bytes,
      synthetic X11 `XSendEvent` keys,
      raw-frame SHA-256 hashes (ffmpeg
      x11grab, grayscale) and on-disk
      assertions, run twice with identical
      outcomes, 8/8 checks both runs —
      baseline frame stable across two
      captures, command palette created
      `SHA384SUMS`, `B2SSUMS`
      (BLAKE2s-256), `SHA224SUMS`,
      `SHA1SUMS` and `checksums.sfv`
      (CRC-32), each with exactly 2
      entries, and every entry verified
      externally against Python
      `hashlib`/`binascii` digests of the
      fixture bytes, fixture
      byte-identical, alive at end (RSS
      26,532 / 28,808 kB). With #3120 and
      #3164, all nine checksum algorithms
      are now measured end to end on the
      real binary. Frame hashes differ
      between runs because the scratch
      path shown in the window differs;
      outcomes are the identical part.
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2027-01-01 sort-size-depth proof,
      main `d4d2eeb0c`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha.txt` (3,000 B)/
      `beta.txt` (90,000 B)/`gamma.txt`
      (40,000 B) fixture, synthetic X11
      `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk assertions,
      run twice with identical outcomes,
      9/9 checks both runs — baseline
      frame stable across two captures,
      command palette (Ctrl+Shift+P)
      opened (frame changed), "Sort by
      Size" changed the frame and
      persisted `sort_spec = "size:desc,
      folders=first"` in
      `folder-views.toml` (correction to
      the claim, which named
      `session.toml`), "Sort by Name"
      changed the frame from the
      size-sort frame, restored the exact
      baseline frame hash, and pruned the
      folder-view entry back to header
      only (name:asc is the default),
      fixture byte-identical, alive at
      end (RSS 29,084 / 29,112 kB).
      Frame hashes differ between runs
      because the scratch path shown in
      the window differs; outcomes are
      the identical part. Other sort keys
      and column-header clicks were not
      exercised here. Hands-on smoke in
      a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 archive-nested-extract-depth
      proof, main `1e8254765`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed,
      index/nearby/watch disabled, seeded
      `bundle.zip` with `alpha.txt` and
      nested `sub/inner.txt` entries
      (distinct marker bytes), synthetic
      X11 `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk assertions,
      run twice with identical outcomes,
      10/10 checks both runs — baseline
      frame stable across two captures,
      command palette (Ctrl+Shift+P)
      opened (frame changed), "Extract
      Archive Here" wrote `alpha.txt` and
      `sub/inner.txt` beside the archive,
      both byte-identical to their
      entries, ZIP byte-identical, frame
      changed; then "Extract Archive to
      Folder" created `bundle/` holding
      `alpha.txt` and nested
      `sub/inner.txt`, both
      byte-identical, ZIP still
      byte-identical, alive at end (RSS
      29,568 / 29,828 kB). This closes
      the nested-entry gap named in
      #3161; overwrite conflicts were not
      exercised here. Frame hashes differ
      between runs because the scratch
      path shown in the window differs;
      outcomes are the identical part.
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2027-01-01 archive-extract-
      overwrite-depth proof, main
      `f7d9e113c`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index disabled, seeded
      `bundle.zip` with `alpha.txt` and
      `beta.txt` entries beside an
      existing longer `alpha.txt` with
      old content, synthetic X11
      `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk assertions,
      run twice with identical outcomes,
      9/9 checks both runs — baseline
      frame stable across two captures,
      command palette (Ctrl+Shift+P)
      opened (frame changed), "Extract
      Archive Here" overwrote the
      existing `alpha.txt` with no
      prompt, byte-identical to the
      entry with the old longer tail
      gone, created `beta.txt`
      byte-identical, ZIP byte-identical,
      frame changed, alive at end (RSS
      25,848 / 30,076 kB). This closes
      the overwrite-conflict gap named
      in #3161/#3168; extract-to-folder
      onto an existing folder was not
      exercised here. Frame hashes differ
      between runs because the scratch
      path shown in the window differs;
      outcomes are the identical part.
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2027-01-01 archive-extract-to-
      existing-folder-depth proof, main
      `0b0610a76`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, seeded `bundle.zip` with
      `alpha.txt` and `beta.txt` entries
      beside an existing `bundle/` folder
      holding a longer stale `alpha.txt`
      and `keeper.txt`, synthetic X11
      `XSendEvent` keys, raw-frame SHA-256
      hashes (ffmpeg x11grab, grayscale)
      and on-disk assertions, run twice
      with identical outcomes, 9/9 checks
      both runs — baseline frame stable
      across two captures, command palette
      (Ctrl+Shift+P) opened (frame
      changed), "Extract Archive to
      Folder" did not overwrite the
      existing folder: it created
      uniquified `bundle (2)/` holding
      `alpha.txt` and `beta.txt` byte-
      identical to their entries, the
      existing `bundle/alpha.txt` stale
      content and `keeper.txt` were
      untouched, ZIP byte-identical, frame
      changed, alive at end (RSS 29,828 /
      29,812 kB). This closes the extract-
      to-folder-onto-existing-folder gap
      named in #3169 and corrects the
      claim's overwrite expectation: the
      measured behavior is uniquification,
      not overwrite. Frame hashes differ
      between runs because the scratch
      path shown in the window differs;
      outcomes are the identical part.
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 compare-mirror-delete-
      depth proof, main `1dae8d97a`:
      offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800,
      fresh HOME, wizard suppressed,
      index/nearby/watch disabled,
      left/right scratch fixture (shared
      identical, changed newer-left,
      leftonly, rightonly extra),
      synthetic X11 `XSendEvent`
      keys+button, raw-frame SHA-256
      hashes (ffmpeg x11grab, grayscale)
      and on-disk assertions, run twice
      with identical outcomes, 11/11
      checks both runs — baseline frame
      stable across two captures,
      command palette Compare / Sync
      Folders dialog opened, Enter ran
      the compare (frame changed),
      Mirror L>R mode segment click
      changed the frame with disk
      unchanged, Ctrl+Enter armed the
      delete confirmation with nothing
      applied yet (extra still present,
      changed still old, leftonly not
      copied), Ctrl+Enter again
      confirmed: rightonly extra
      deleted, changed and leftonly
      copied byte-identical, shared and
      the whole left side unchanged,
      Escape closed the dialog, alive at
      end (RSS 29,496 / 29,448 kB).
      This closes the mirror-delete gap
      named in #3123; two-way mode was
      not exercised here. Frame hashes
      differ between runs because the
      scratch path shown in the window
      differs; outcomes are the
      identical part. Hands-on smoke in
      a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 compare-two-way-depth
      proof, main `8807d2803`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed,
      index/nearby/watch disabled,
      left/right scratch fixture (shared
      identical, left-newer changed,
      right-newer changed, leftonly,
      rightonly), synthetic X11
      `XSendEvent` keys+button, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk assertions,
      run twice with identical outcomes,
      12/12 checks both runs — baseline
      frame stable across two captures,
      command palette opened, Compare /
      Sync Folders dialog opened, Enter
      ran the compare (frame changed),
      Two-way newest mode segment click
      changed the frame with disk
      unchanged, Ctrl+Enter executed:
      left-newer and right-newer files
      both converged to the newest
      content byte-identical on both
      sides, leftonly copied right and
      rightonly copied left
      byte-identical, shared untouched,
      five files per side, nothing
      deleted, alive at end (RSS 29,544 /
      29,424 kB). This closes the two-way
      gap named in #3172. Frame hashes
      differ between runs because the
      scratch path shown in the window
      differs; outcomes are the
      identical part. Hands-on smoke in
      a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 watcher-auto-refresh
      proof, main `3d9d9c6c0`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby
      disabled but watcher enabled (no
      `CRABBY_WATCH_DISABLE`),
      `alpha.txt`/`beta.txt` scratch
      fixture, no synthetic input at all,
      raw-frame SHA-256 hashes (ffmpeg
      x11grab, grayscale) and on-disk
      assertions, run twice with identical
      outcomes, 11/11 checks both runs —
      baseline frame stable across two
      captures, external create of
      `gamma.txt` changed the frame with
      no keypress (~0.7 s to first changed
      frame at 0.4 s poll granularity) and
      settled, external delete of
      `beta.txt` changed the frame with no
      keypress and settled, external
      rename `gamma.txt` to `delta.txt`
      changed the frame with no keypress,
      alpha and delta contents
      byte-identical, beta gone, alive at
      end (RSS 28,608 / 28,852 kB). This
      closes the watcher auto-refresh gap
      named in #3149. Frame hashes differ
      between runs because the scratch
      path shown in the window differs;
      outcomes are the identical part.
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2027-01-01 column-header-sort-
      depth proof, main `b03b92c1d`:
      offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800,
      fresh HOME, wizard suppressed,
      index/nearby/watch disabled,
      `alpha.txt` (3,000 B)/`beta.txt`
      (90,000 B)/`gamma.txt` (40,000 B)
      fixture, synthetic X11
      `XSendEvent` button clicks on the
      Size and Name column headers,
      raw-frame SHA-256 hashes (ffmpeg
      x11grab, grayscale) and on-disk
      assertions, run twice with identical
      outcomes, 9/9 checks both runs —
      baseline frame stable across two
      captures, Size header click changed
      the frame and persisted
      `sort_spec = "size:asc,name:asc,
      folders=first"` in
      `folder-views.toml`, a second Size
      header click changed the frame
      again and toggled the persisted
      spec to `"size:desc,name:asc,
      folders=first"`, then the Name
      header click changed the frame and
      persisted `"name:asc,size:desc,
      folders=first"` (name order
      restored as primary; the frame did
      not return to the exact baseline
      hash because Size remains as the
      secondary level), fixture
      byte-identical, alive at end (RSS
      28,712 / 28,636 kB). This closes
      the column-header-click gap named
      in the sort-size-depth proof
      (#3167). Frame hashes differ
      between runs because the scratch
      path shown in the window differs;
      outcomes are the identical part.
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2027-01-01 file-tools split/join-
      depth proof, main `bbc737c92`:
      offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800,
      fresh HOME, wizard suppressed,
      index/nearby/watch disabled,
      patterned `payload.bin` fixture
      (26,226,745 B), synthetic X11
      `XSendEvent` keys and button
      clicks, raw-frame SHA-256 hashes
      (ffmpeg x11grab, grayscale) and
      on-disk assertions, run twice with
      identical outcomes, 11/11 checks
      both runs — baseline frame stable
      across two captures, context menu
      opened, File tools dialog opened
      on the Split tab, the 10 MB chip
      click changed the frame, Enter
      split the file into
      `payload.bin.001`/`002` (10 MiB
      each) and `payload.bin.003`
      (5,255,225 B) plus the
      `payload.bin.crabby-split` hash
      manifest, part concatenation
      byte-identical to the original
      pattern and the original untouched;
      then, with the original renamed
      aside in the scratch fixture and
      the listing refreshed, File tools
      on a part landed on the Join tab
      and Enter rejoined `payload.bin`
      byte-identical to the original
      pattern, alive at end (RSS 30,644 /
      31,176 kB). Secure-erase and
      attributes tabs were not exercised.
      Frame hashes differ between runs
      because the scratch path shown in
      the window differs; outcomes are
      the identical part. Hands-on smoke
      in a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 file-tools attributes
      stamp/verify-depth proof, main
      `25bf2c460`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, `alpha.txt` marker
      fixture (248,000 B) plus keeper,
      synthetic X11 `XSendEvent` keys
      and button clicks, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk/xattr
      assertions, run twice with
      identical outcomes, 13/13 checks
      both runs — baseline frame stable
      across two captures, context menu
      opened, File tools dialog opened
      on the Split tab, `4` switched to
      the Attributes tab (frame
      changed), no stamp present
      before, the primary action button
      stamped the file and external
      `os.getxattr` read
      `user.checksum.sha256` exactly
      equal to the external SHA-256 of
      the contents with the content
      unchanged, the secondary Verify
      button changed the frame (match),
      a one-byte external tamper in the
      scratch fixture made Verify show
      a distinct frame (mismatch), and
      restoring the byte made Verify
      show a frame distinct from the
      mismatch frame again (not the
      exact first match frame, as
      measured), content restored
      byte-identical, keeper untouched,
      alive at end (RSS 30,532 / 30,244
      kB). This closes the
      attributes-tab gap named in the
      split/join proof (#3178);
      secure-erase was not exercised.
      Frame hashes differ between runs
      because the scratch path shown in
      the window differs; outcomes are
      the identical part. Hands-on smoke
      in a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 file-tools secure-erase
      depth proof, main `cad9894f3`:
      offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800,
      fresh HOME, wizard suppressed,
      index/nearby/watch disabled,
      `alpha.txt` marker fixture
      (248,000 B) plus `keeper.txt`,
      synthetic X11 `XSendEvent` keys
      and button clicks, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk assertions,
      run twice with identical outcomes,
      14/14 checks both runs — baseline
      frame stable across two captures,
      context menu opened, File tools
      dialog opened on the Split tab,
      `3` switched to the Secure Erase
      tab (frame changed, default
      1-pass preset selected), alpha
      present before arming, first
      Enter armed the two-step confirm
      (frame changed, alpha still
      present on disk), second Enter
      ran the erase: alpha gone from
      disk externally, dialog closed
      (frame changed) and settled
      stable, keeper byte-identical,
      fixture contained only
      `keeper.txt`, alive at end (RSS
      30,456 / 30,492 kB). This closes
      the secure-erase gap named in the
      attributes proof (#3179); the
      3-pass (DoD) and 7-pass presets
      were not exercised, default
      1-pass only. Scratch file on this
      VM filesystem only — no SSD, TRIM
      or physical-media erasure claim.
      Frame hashes differ between runs
      because the scratch path shown in
      the window differs; outcomes are
      the identical part. Hands-on smoke
      in a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 archive multi-select
      extract depth proof, main
      `2285442e4`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, seeded `bundle.zip`
      scratch fixture holding
      `alpha.txt` (124,000 B),
      `beta.txt` (120,000 B) and
      `gamma.txt` (124,000 B) marker
      entries, synthetic X11
      `XSendEvent` keys with modifier
      state, raw-frame SHA-256 hashes
      (ffmpeg x11grab, grayscale) and
      on-disk assertions, run twice
      with identical outcomes, 13/13
      checks both runs — baseline
      frame stable across two
      captures, typeahead changed the
      frame, Enter opened the archive
      browser (frame changed), Down
      then Up set the selection anchor
      on alpha (frame changed),
      Shift+Down extended the
      selection to alpha+beta (frame
      changed), Ctrl+E extracted
      exactly the two selected entries
      beside the archive,
      byte-identical to the seeded
      contents, gamma withheld (not
      on disk), ZIP byte-identical,
      frame changed after extraction,
      Escape closed the archive
      browser (frame changed), alive
      at end (RSS 30,292 / 30,416
      kB). This closes the multi-row
      archive selection gap named in
      the extract-selected proof
      (#3160). Ctrl+click toggling
      and Ctrl+A select-all in the
      archive browser were not
      exercised. Frame hashes differ
      between runs because the
      scratch path shown in the window
      differs; outcomes are the
      identical part. Hands-on smoke
      in a real desktop session is
      still owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2027-01-01 archive select-all/
      toggle extract depth proof, main
      `7b2e2f2d8`: offline release
      `crabbyfiles` (cargo-fresh) under
      Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch
      disabled, seeded `bundle.zip`
      scratch fixture holding
      `alpha.txt`, `beta.txt` and
      `gamma.txt` marker entries
      (104,000 B each), synthetic X11
      `XSendEvent` keys and button
      with modifier state, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk
      assertions, run twice with
      identical outcomes, 13/13
      checks both runs — baseline
      frame stable across two
      captures, typeahead changed the
      frame, Enter opened the archive
      browser (frame changed), Ctrl+A
      select-all changed the frame,
      Ctrl+click on the beta row
      toggled it off (frame changed),
      Ctrl+E extracted exactly alpha
      and gamma beside the archive,
      byte-identical to the seeded
      contents, beta withheld (not on
      disk), ZIP byte-identical,
      frame changed after extraction,
      Escape closed the archive
      browser (frame changed), alive
      at end (RSS 29,776 / 29,936
      kB). This closes the Ctrl+A
      select-all and Ctrl+click
      toggling gaps named in the
      archive multi-select proof
      (#3182). Frame hashes differ
      between runs because the
      scratch path shown in the window
      differs; outcomes are the
      identical part. Hands-on smoke
      in a real desktop session is
      still owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2027-01-01 group-by remaining-
      keys depth proof, main
      `4439731c2`: offline release
      `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh
      HOME, wizard suppressed,
      index/nearby/watch disabled,
      mixed scratch fixture
      (`apple.txt` 100 B/2020,
      `banana.md` 5,000 B/2023,
      `cherry.txt` 200,000 B/2026,
      `date.png` 50,000 B/2025,
      `egg.md` 900,000 B/2024,
      extensionless `fig` 3,000
      B/2022, plus `sub/keeper.txt`),
      synthetic X11 `XSendEvent`
      right-click and keys (End/Up/
      Enter through the background
      context menu), raw-frame
      SHA-256 hashes (ffmpeg
      x11grab, grayscale) and
      on-disk assertions, run twice
      with identical outcomes, 10/10
      checks both runs — baseline
      frame stable across two
      captures, Group by Name, Size,
      Date modified and Extension
      each changed the frame, the
      four grouped frames were
      pairwise distinct, and each
      persisted its key
      (`group_by = "name"` / `"size"`
      / `"modified"` / `"extension"`)
      in `folder-views.toml`, Group
      by None restored the exact
      baseline frame hash, fixture
      byte-identical, alive at end
      (RSS 29,528 / 29,488 kB). This
      closes the other-group-keys
      gap named in the group-by-
      depth proof (#3158; Type was
      already measured there). Frame
      hashes differ between runs
      because the scratch path shown
      in the window differs;
      outcomes are the identical
      part. Hands-on smoke in a real
      desktop session is still owed,
      so this box stays unchecked;
      the icon-cache `index.theme`
      gap named earlier also
      remains.)
      (2027-01-01 settings-value-
      change-depth proof, main
      `45a4a4beb`: offline release
      `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh
      HOME, wizard suppressed,
      index/nearby/watch disabled,
      `alpha.txt` 104,000 B /
      `beta.txt` 84,000 B marker
      scratch fixture, synthetic
      X11 `XSendEvent` keys and
      button click, raw-frame
      SHA-256 hashes (ffmpeg
      x11grab, grayscale) and
      on-disk assertions, run twice
      with identical outcomes, 14/14
      checks both runs — baseline
      frame stable across two
      captures, command palette
      "Settings" opened the dialog
      (frame changed), Down moved
      Appearance to Behavior (frame
      changed), no `settings.toml`
      existed in the scratch HOME
      before the first toggle, a
      layout-derived click on the
      Confirm-delete toggle changed
      the frame and wrote
      `settings.toml` with
      `[behavior] confirm_delete =
      true`, clicking again changed
      the frame back, restored the
      exact Behavior-section frame
      hash and persisted
      `confirm_delete = false`,
      Escape closed the dialog,
      fixture byte-identical, alive
      at end (RSS 28,996 / 28,904
      kB). This closes the
      changing-any-setting-value gap
      named in the settings-dialog-
      depth proof (#3153). Frame
      hashes differ between runs
      because the scratch path shown
      in the window differs;
      outcomes are the identical
      part. Hands-on smoke in a real
      desktop session is still owed,
      so this box stays unchecked;
      the icon-cache `index.theme`
      gap named earlier also
      remains.)
      (2027-01-01 index-delete-depth proof, main
      `93528e7f9`: offline release `crabbyfiles`
      (cargo-fresh) under Xvfb 1280x800, fresh
      HOME, wizard suppressed, nearby/watch
      disabled, index bounded to the scratch
      fixture via `CRABBY_INDEX_ROOT` with
      `CRABBY_INDEX_FILE` in scratch,
      `alpha.txt`/`beta.txt`/`sub/inner.txt`
      marker fixture, synthetic X11 `XSendEvent`
      keys and button clicks, raw-frame SHA-256
      hashes (ffmpeg x11grab, grayscale) and
      on-disk assertions, run twice with identical
      outcomes, 12/12 checks both runs —
      background index built the scratch index
      file (3,897 bytes both runs), baseline frame
      stable across two captures, command palette
      "Search Index" opened the Search Index &
      Thumbnail Cache dialog (frame changed), a
      layout-derived click on the Delete index
      button armed the confirmation (frame
      changed) with the scratch index file still
      on disk, a second click deleted the scratch
      index file (externally asserted gone, frame
      changed again), Escape closed the dialog,
      fixture byte-identical, alive at end (RSS
      41,280 / 41,136 kB, index resident). This
      closes the delete-index gap named in the
      index-cache-depth proof (#3148); cancel of a
      long build was not exercised. Frame hashes
      differ between runs because the scratch path
      shown in the window differs; outcomes are
      the identical part. Hands-on smoke in a real
      desktop session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 broken-link-repair-depth
      proof, main `56449d4ef`: offline release
      `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed,
      index/nearby/watch disabled, scratch
      fixture with keeper `alpha.txt` (84,000
      B), real `moved/target.txt` (104,000 B),
      and `link.txt` symlink to the missing
      `gone/target.txt`, synthetic X11
      `XSendEvent` keys and button clicks,
      raw-frame SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk assertions, run
      twice with identical outcomes, 14/14
      checks both runs — baseline frame stable,
      command palette "Links and shortcuts"
      opened the dialog on the Scan tab (a Scan
      segment click changed nothing, as
      measured), Enter ran the folder scan
      (frame changed) with the broken link
      still pointing at `gone/target.txt`
      externally asserted, a layout-derived
      click on Find repair candidates listed
      the `moved/target.txt` candidate (frame
      changed), a Repoint to candidate click
      armed the confirmation (frame changed)
      with the link still pointing at the
      missing target, a second Repoint click
      repointed it (frame changed) so the
      stored target is the relative
      `moved/target.txt` and the content read
      through the link is byte-identical to
      `moved/target.txt`, keeper byte-identical,
      Escape closed the dialog, alive at end
      (RSS 29,372 / 29,308 kB). This closes
      the repair/repoint gap named in the
      links-depth proof (#3129). Frame hashes
      differ between runs because the scratch
      path shown in the window differs;
      outcomes are the identical part. Hands-on
      smoke in a real desktop session is still
      owed, so this box stays unchecked; the
      icon-cache `index.theme` gap named
      earlier also remains.)
      (2027-01-01 migration-import-depth
      proof, main `4d838b780`: offline release
      `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed,
      index/nearby/watch disabled, scratch
      fixture `alpha.txt`/`beta.txt` plus an
      `importme/` folder, with seeded GTK
      bookmarks in the scratch HOME pointing
      at `importme`, synthetic X11
      `XSendEvent` keys and button clicks,
      raw-frame SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk assertions, run
      twice with identical outcomes, 14/14
      checks both runs — baseline frame stable,
      no `library.toml` before the import,
      Ctrl+Shift+P command palette opened
      (frame changed), typing "Migration
      Assistant" changed the frame, Enter
      opened the migration dialog on step 1
      with the seeded candidate (frame
      changed), layout-derived Next clicks
      advanced through steps 2, 3 and 4 (frame
      changed each), a Finish click closed the
      dialog (frame changed, settled frame
      stable), `library.toml` externally
      contains the `importme` favorite,
      `wizard_done = true` persisted in
      settings, fixture byte-identical, alive
      at end (RSS 30,364 / 30,408 kB). This
      closes the completing/importing gap
      named in the migration-assistant proof
      (#3155). Frame hashes differ between
      runs because the scratch path shown in
      the window differs; outcomes are the
      identical part. Hands-on smoke in a real
      desktop session is still owed, so this
      box stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 pointer-drag-depth proof,
      main `1e7404609`: offline release
      `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed,
      index/nearby/watch disabled, scratch
      fixture `alpha.txt` 104,000 B /
      `beta.txt` 84,000 B plus
      `sub/keeper.txt`, synthetic X11
      `XSendEvent` button press, motion steps
      and release (layout-derived row
      coordinates), raw-frame SHA-256 hashes
      (ffmpeg x11grab, grayscale) and on-disk
      assertions, two launches per run (move
      and copy), run twice with identical
      outcomes, 20/20 checks both runs —
      baseline frame stable, press on the
      alpha row and motion onto the `sub`
      folder row changed the frame (drag
      hover), release moved alpha into `sub`
      byte-identical with the source gone,
      beta and keeper untouched, settled
      frame stable; in the copy launch the
      same drag with Ctrl held in the motion
      and release state copied alpha into
      `sub` byte-identical with the source
      intact, alive at end (RSS 29,344 /
      29,556 kB run 1, 29,360 / 29,340 kB
      run 2). Measured correction to the
      claim: a second drag in the same
      session did not activate under
      synthetic events in either order, so
      move and copy were measured in
      separate fresh launches; a second
      in-session drag and Alt-drag link were
      not exercised. This closes the
      pointer-drag gap named in the
      keyboard-drag proof (#3145). Frame
      hashes differ between runs because the
      scratch path shown in the window
      differs; outcomes are the identical
      part. Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 pointer-tab-clicks-depth
      proof, main `fbf1c6d0e`: offline release
      `crabbyfiles` (cargo-fresh) under Xvfb
      1280x800, fresh HOME, wizard suppressed,
      index/nearby/watch disabled, scratch
      fixture `alpha.txt` 104,000 B /
      `beta.txt` 84,000 B plus
      `sub/inner.txt`, synthetic X11
      `XSendEvent` button clicks at
      layout-derived tab-strip coordinates
      plus typeahead keys, raw-frame SHA-256
      hashes (ffmpeg x11grab, grayscale) and
      on-disk assertions, run twice with
      identical outcomes, 12/12 checks both
      runs — baseline frame stable, a click
      on the "+" new-tab button changed the
      frame, typeahead plus Enter navigated
      the second tab into `sub` (frame
      changed), a click on the first tab
      changed the frame back, a click on the
      second tab changed the frame again
      (distinct from both the first-tab and
      baseline frames; measured correction:
      it did not reproduce the exact
      navigated frame, focus state differs),
      a click on the second tab's close
      button changed the frame and restored
      the exact baseline frame hash, settled
      frame stable, fixture byte-identical,
      alive at end (RSS 29,160 / 29,312 kB).
      This closes the pointer tab clicks gap
      named in the tabs proof (#3162); tab
      pinning/locking were not exercised (no
      UI entry found read-only; the state is
      session-restore only). Frame hashes
      differ between runs because the scratch
      path shown in the window differs;
      outcomes are the identical part.
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 valid-plugin-invoke-depth
      proof, main `110246e0d`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby/watch
      disabled, scratch fixture
      `alpha.txt`/`beta.txt` plus a scratch
      `CRABBY_PLUGINS_DIR` holding a
      hand-assembled minimal wasm plugin
      (manifest permissions `ui.notify` +
      `clipboard.write`, scratch
      `grants.toml` pre-seeded granting
      both, `command_hello` imports
      `crabby.notify` and
      `crabby.set_clipboard`), synthetic
      X11 `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale), external X CLIPBOARD
      readback and on-disk assertions, run
      twice with identical outcomes, 12/12
      checks both runs — baseline frame
      stable, command palette opened,
      typing the Reload Plugins filter and
      Enter executed the reload (frame
      changed, distinct from the baseline
      frame as measured), palette reopened,
      typing "Probe Plugin: Hello" and
      Enter invoked the plugin command
      (frame changed, distinct from both
      baseline and reload frames), the
      plugin's `set_clipboard` marker
      `probe-clipboard-marker` was read
      back externally from the X CLIPBOARD
      selection, proving the granted host
      call executed, a second invoke
      reproduced the exact first invoke
      frame hash, fixture and plugin files
      byte-identical, alive at end (RSS
      29,276 / 29,052 kB). This closes the
      loading/invoking a valid plugin gap
      named in the reload-plugins proof
      (#3157); the consent prompt itself
      was not exercised (the grant was
      pre-seeded in the scratch plugins
      dir). Frame hashes differ between
      runs because the scratch path shown
      in the window differs; outcomes are
      the identical part. Hands-on smoke
      in a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 network-connect-loopback-depth
      proof, main `429d21071`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby/watch
      disabled, scratch fixture
      `alpha.txt`/`beta.txt` plus a
      loopback-only WebDAV server in the
      scratch probe serving a PROPFIND
      multistatus with `remotefile.txt` and
      `remotedir/` entries, synthetic X11
      `XSendEvent` keys, raw-frame SHA-256
      hashes (ffmpeg x11grab, grayscale),
      server-side request recording and
      on-disk assertions, run twice with
      identical outcomes, 13/13 checks
      both runs — baseline frame stable,
      command palette opened, typing
      "Connect to Network Location" and
      Enter opened the dialog, typing
      `dav://127.0.0.1:<port>/dav/` changed
      the frame, Enter actually connected:
      the server externally recorded
      `PROPFIND /dav/ HTTP/1.1` with
      `Depth: 1`, the remote listing frame
      was distinct from baseline, dialog
      and typed frames, the saved
      connection persisted externally in
      scratch HOME
      `.config/crabbyfiles/network.toml`,
      Down selection changed the frame, F5
      refresh issued a second PROPFIND
      recorded by the server and settled
      distinct from baseline, Escape
      disconnected (frame changed), fixture
      byte-identical, alive at end (RSS
      24,256 / 29,396 kB). This closes the
      actually-connecting gap named in the
      network-connect-dialog proof
      (#3154); loopback WebDAV only, so
      the LAN box stays unchecked and real
      LAN/SMB/SFTP servers remain owed.
      Frame hashes differ between runs
      because the scratch path shown in
      the window differs; outcomes are the
      identical part. Hands-on smoke in a
      real desktop session is still owed,
      so this box stays unchecked; the
      icon-cache `index.theme` gap named
      earlier also remains.)
      (2027-01-01 transfer-pause-cancel-depth
      proof, main `e84de9272`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby/watch
      disabled, scratch fixture with two
      payload folders of 2,000 marker files
      each (262,144 bytes per file) plus
      `sub`/`sub2` destinations, synthetic
      X11 `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and external on-disk file
      counts, run twice with identical
      outcomes, 11/11 checks both runs —
      baseline frame stable, Ctrl+C on
      `payload`, navigate into `sub`,
      Ctrl+V started the copy job with the
      transfer queue shown, `p` paused it
      in flight: destination count held
      stable and partial over 1.5 s
      (277 files run 1, 177 run 2; the
      exact partial count is timing, the
      stability is the outcome), paused
      frame distinct from baseline, `p`
      resumed and the copy completed
      2,000/2,000 files with sampled bytes
      identical and source intact; then a
      second job copied `payload2` into
      `sub2` and `c` cancelled it in
      flight: destination count held stable
      and partial (687 files run 1, 341
      run 2 — a partial destination remains
      on disk after cancel, named honestly),
      source intact, cancel frame distinct
      from baseline, alive at end (RSS
      32,932 / 33,024 kB). This closes the
      pause/cancel of an in-flight transfer
      job gap named in the transfer-queue
      proof (#3141). Frame hashes differ
      between runs because the scratch path
      shown in the window differs; outcomes
      are the identical part. Hands-on smoke
      in a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 index-cancel-build-depth
      proof, main `4caff7b17`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed, nearby/watch
      disabled, index bounded to scratch
      via `CRABBY_INDEX_ROOT`/
      `CRABBY_INDEX_FILE` over a scratch
      tree of 200,001 entries (250 dirs x
      800 hardlinked 4,096-byte files plus
      seed), synthetic X11 `XSendEvent`
      keys, raw-frame SHA-256 hashes
      (ffmpeg x11grab, grayscale) and
      external index-file hash/size
      assertions, run twice with identical
      outcomes, 13/13 checks both runs —
      initial background index built
      15,216,710 bytes both runs, baseline
      frame stable, palette Search Index
      dialog opened, `r` armed rebuild,
      second `r` started the crawl
      (building frame distinct), `c`
      cancelled it in flight: cancel frame
      distinct and settled stable, and the
      previous index file was preserved
      byte-identical (external SHA-256
      unchanged, same 15,216,710 bytes);
      control `r`/`r` rebuild then ran to
      completion (fresh index mtime,
      same 15,216,710-byte size, dialog
      frame restored), fixture
      byte-identical, alive at end (RSS
      76,484 / 76,372 kB with the
      200k-entry index resident). This
      closes the cancel of a long index
      build gap named in the index-cache
      (#3148) and index-delete (#3187)
      proofs. Frame hashes differ between
      runs because the scratch path shown
      in the window differs; outcomes are
      the identical part. Hands-on smoke
      in a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 alt-drag-link-depth
      proof, main `1d11150a2`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed,
      index/nearby/watch disabled, scratch
      fixture `alpha.txt` 104,000 B /
      `beta.txt` 84,000 B plus
      `sub/keeper.txt`, synthetic X11
      `XSendEvent` button press, motion
      steps and release with Alt held in
      the press, motion and release state
      (layout-derived row coordinates),
      raw-frame SHA-256 hashes (ffmpeg
      x11grab, grayscale) and on-disk
      assertions, run twice with
      identical outcomes, 12/12 checks
      both runs — baseline frame stable,
      press on the alpha row and motion
      onto the `sub` folder row changed
      the frame (drag hover), release
      created `sub/alpha.txt` as a
      symlink with the relative target
      `../alpha.txt` (read back
      externally) resolving to the source
      bytes, source intact and not a
      link, beta and keeper untouched,
      settled frame stable and distinct
      from baseline, alive at end (RSS
      29,724 / 29,840 kB). This closes
      the Alt-drag link gap named in the
      pointer-drag proof (#3190); a
      second in-session drag remains
      unexercised under synthetic events.
      Frame hashes differ between runs
      because the scratch path shown in
      the window differs; outcomes are
      the identical part. Hands-on smoke
      in a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 open-with-handler-depth
      proof, main `97cef7fd4`: offline
      release `crabbyfiles` (cargo-fresh)
      under Xvfb 1280x800, fresh HOME,
      wizard suppressed,
      index/nearby/watch disabled, scratch
      fixture `alpha.txt` 104,000 B /
      `beta.txt` 84,000 B plus one scratch
      `.desktop` handler (MimeType
      `text/plain`, Exec a scratch
      recorder script) isolated via
      scratch `XDG_DATA_HOME` /
      `XDG_DATA_DIRS` / `XDG_CONFIG_HOME`
      / `XDG_CONFIG_DIRS`, synthetic X11
      `XSendEvent` keys, raw-frame
      SHA-256 hashes (ffmpeg x11grab,
      grayscale) and on-disk assertions,
      run twice with identical outcomes,
      16/16 checks both runs — no
      `associations.txt` before,
      typeahead-selected `alpha.txt`,
      baseline frame stable, command
      palette opened, typing "open with"
      changed the frame, Enter opened the
      Open with dialog (frame distinct
      from baseline, palette and typed
      frames), Down moved to the
      system-default row (frame changed),
      Up restored the exact dialog frame
      on the recorder row, Space toggled
      always-use on (frame changed), off
      (exact dialog frame) and on again
      (exact always-on frame), the
      handler had not launched before
      Enter, Enter launched the scratch
      recorder with exactly the alpha
      path in its externally read log
      (nothing outside scratch
      launched), `associations.txt` in
      scratch HOME persisted the
      `override "text/plain"
      "probe-recorder"` line, settled
      frame stable and distinct from the
      dialog, fixture byte-identical,
      alive at end (RSS 28,244 / 29,724
      kB). This closes the open-with
      depth left uncompleted earlier;
      plain text file only, so no
      warning or masquerade path was
      exercised. Frame hashes differ
      between runs because the scratch
      path shown in the window differs;
      outcomes are the identical part.
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2027-01-01 double-click-depth
      proof, main `bc5a34393`: offline
      release `crabbyfiles` (cargo-
      fresh) under Xvfb 1280x800,
      fresh HOME, wizard suppressed,
      index/nearby/watch disabled,
      scratch fixture `alpha.txt`
      117,000 B / `beta.txt` 96,000 B
      plus `sub/inner.txt` 99,000 B,
      synthetic X11 `XSendEvent`
      button clicks at layout-derived
      row coordinates (content top
      134, row height 40, folders
      first) and Alt+Left keys, raw-
      frame SHA-256 hashes (ffmpeg
      x11grab, grayscale) and on-disk
      assertions, run twice with
      identical outcomes, 10/10 checks
      both runs — baseline frame
      stable across two captures,
      single click on the alpha row
      selected it (frame changed), a
      second click on alpha after a
      0.9 s wait past the 650 ms
      double-click window did not open
      it (exact select frame), double-
      click on the `sub` folder row
      navigated in (frame distinct
      from baseline and select), in-
      sub frame settled stable,
      Alt+Left returned (frame
      distinct from in-sub), double-
      click on `sub` again navigated
      in again (frame distinct from
      the back frame), Alt+Left
      returned again, fixture byte-
      identical, alive at end (RSS
      29,520 / 29,456 kB). Pointer
      double-click folder navigation
      and the slow-click no-open guard
      are now measured; double-
      clicking a file was not
      exercised, since that would
      launch a handler and nothing
      outside scratch may launch.
      Frame hashes differ between runs
      because the scratch path shown
      in the window differs; outcomes
      are the identical part. Hands-on
      smoke in a real desktop session
      is still owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2027-01-01 context-menu-right-click-depth partial, main
      `6ea40ada7`: offline release `crabbyfiles` cargo-fresh
      under Xvfb 1280x800, fresh HOME, wizard suppressed,
      index/nearby/watch disabled, scratch fixture `alpha.txt`
      104,000 B / `beta.txt` 84,000 B + `sub/inner.txt` 97,500
      B, synthetic X11 `XSendEvent` button-3 clicks at layout-
      derived row coordinates (content top 134, row height 40,
      folders first) plus keys, raw-frame SHA-256 hashes
      (ffmpeg x11grab grayscale) and on-disk assertions, run
      twice with identical outcomes: 10/10 checks both runs —
      baseline stable, right-click on `alpha.txt` opened the
      context menu (frame distinct from baseline), Down moved
      menu selection (frame changed), Up restored the exact
      menu frame, Escape closed it (frame distinct from menu
      and baseline, since right-click had selected alpha —
      measured correction to the claim plan, which expected
      exact baseline), right-click alpha again reopened the
      exact menu frame, Escape restored the exact post-close
      frame, right-click on `sub` opened a distinct menu,
      Escape closed it (frame distinct from baseline, menu and
      prior post-close), settled stable at that exact frame,
      fixture byte-identical, alive at end (RSS 29,596 /
      29,544 kB). Pointer right-click context-menu
      open/select/close/reopen is now measured; executing a
      menu item by pointer click was not exercised. Frame
      hashes differ between runs because the scratch path
      shown in the window differs; outcomes are the identical
      part. Hands-on smoke in a real desktop session is still
      owed, so this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also remains.)
      (2027-01-01 context-menu-item-pointer-execution-depth
      partial, main `ee1879584`: offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch disabled, scratch fixture
      `alpha.txt` 104,000 B / `beta.txt` 84,000 B +
      `sub/inner.txt` 97,500 B, synthetic X11 `XSendEvent`
      button-3 + button-1 clicks at layout-derived row/menu
      coordinates (content top 134, row height 40, folders
      first; menu clamped to y=8, Copy Path row center y=212,
      Copy Name row center y=244), raw-frame SHA-256 hashes
      (ffmpeg x11grab grayscale), external X CLIPBOARD readback
      and on-disk assertions, run twice with identical
      outcomes: 10/10 checks both runs — baseline stable,
      right-click on `alpha.txt` opened the context menu
      (frame distinct from baseline), pointer click on the
      Copy Path row closed the menu (frame distinct from
      menu) and the X CLIPBOARD selection externally read
      back the exact alpha path, right-click on `beta.txt`
      reopened the menu (frame distinct from the closed
      frame), pointer click on the Copy Name row closed the
      menu (frame distinct from menu) and the clipboard
      externally read back exactly `beta.txt`, settled
      stable, fixture byte-identical, alive at end (RSS
      25,812 / 29,484 kB). Executing context-menu items by
      pointer click is now measured, closing the gap named
      in the right-click entry above. Frame hashes differ
      between runs because the scratch path shown in the
      window differs; outcomes are the identical part.
      Hands-on smoke in a real desktop session is still
      owed, so this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also remains.)
      (2027-01-01 breadcrumb-pointer-navigation-depth
      partial, main `26ee84bef`: offline release
      `crabbyfiles` cargo-fresh under Xvfb 1280x800, fresh
      HOME, wizard suppressed, index/nearby/watch disabled,
      scratch fixture `alpha.txt` 104,000 B / `beta.txt`
      84,000 B + `sub/inner.txt` 97,500 B starting in
      `sub`, synthetic X11 `XSendEvent` button-1 clicks at
      layout-derived breadcrumb segment coordinates
      (address rect x=182 y=49 h=36, segments from x=192
      h=26, segment centers calibrated from text clusters
      in the captured frame: parent `fixture` center x=372,
      current `sub` center x=427, both y=67), raw-frame
      SHA-256 hashes (ffmpeg x11grab grayscale) and
      on-disk assertions, run twice with identical
      outcomes: 10/10 checks both runs — baseline stable
      in `sub` with 5 breadcrumb segments, click on the
      parent `fixture` segment navigated up (frame
      distinct, 4 segments), double-click on the `sub`
      folder row navigated back in (frame distinct, 5
      segments restored), click on the current `sub`
      segment stayed put (exact frame), click on the
      parent segment again navigated up (frame distinct),
      settled stable, fixture byte-identical, alive at end
      (RSS 29,192 / 28,624 kB). Breadcrumb pointer
      navigation (parent/current) is now measured;
      breadcrumb-overflow ellipsis dropdown was not
      exercised. Frame hashes differ between runs because
      the scratch path shown differs; outcomes are the
      identical part. Hands-on smoke in a real desktop
      session is still owed, so this box stays unchecked;
      the icon-cache `index.theme` gap named earlier also
      remains.)
      (2027-01-01 breadcrumb-overflow-depth partial, main
      `22d801986`: offline release `crabbyfiles` cargo-fresh
      under Xvfb 1280x800, fresh HOME, wizard suppressed,
      index/nearby/watch disabled, deep nested scratch
      fixture (8 long-named ancestor folders,
      `alpha-ancestor-folder-01` through
      `hotel-current-folder-008`, marker file per level)
      starting in the deepest folder so the middle
      ancestors elide behind the breadcrumb ellipsis,
      synthetic X11 `XSendEvent` button-1 clicks at the
      layout-derived ellipsis pill (center x=248, y=67,
      calibrated from the captured frame) plus keys,
      raw-frame SHA-256 hashes (ffmpeg x11grab grayscale)
      and on-disk assertions, run twice with identical
      outcomes: 11/11 checks both runs — baseline stable
      in the deepest folder, ellipsis click opened the
      parent-folders dropdown (frame distinct), Down moved
      the selection (frame distinct), Up restored the
      exact dropdown frame, Escape closed it back to the
      exact baseline frame, ellipsis click reopened the
      exact dropdown frame, End + Enter navigated to the
      last elided ancestor (frame distinct from baseline
      and dropdown), settled stable, fixture
      byte-identical, alive at end (RSS 28,996 / 29,176
      kB). Breadcrumb-overflow ellipsis dropdown
      open/select/close/reopen/ancestor navigation is now
      measured, closing the gap named in the
      breadcrumb-pointer entry above. Frame hashes differ
      between runs because the scratch path shown differs;
      outcomes are the identical part. Hands-on smoke in a
      real desktop session is still owed, so this box
      stays unchecked; the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 scroll-wheel-pointer-depth partial, main
      `8e715f7e4`: offline release `crabbyfiles` cargo-fresh
      under Xvfb 1280x800, fresh HOME, wizard suppressed,
      index/nearby/watch disabled, scratch fixture with 60
      marker files so the list overflows the viewport,
      synthetic X11 `XSendEvent` button-5/button-4 wheel
      presses over the content area (x=700, y=400) plus a
      motion event, raw-frame SHA-256 hashes (ffmpeg
      x11grab grayscale) and on-disk assertions, run twice
      with identical outcomes: 11/11 checks both runs —
      baseline stable, one wheel-down scrolled the listing
      (frame distinct), three more wheel-down scrolled
      further (frame distinct again), one wheel-up stepped
      back (frame distinct), three more wheel-up restored
      the exact baseline frame, two extra wheel-up at the
      top stayed on the exact baseline frame (clamp), four
      wheel-down reproduced the exact scrolled frame, four
      wheel-up restored the exact baseline frame again,
      settled stable, fixture byte-identical, alive at end
      (RSS 24,724 / 28,512 kB). Scroll-wheel pointer
      down/up/top-clamp is now measured end to end on the
      real binary. Frame hashes differ between runs
      because the scratch path shown differs; outcomes are
      the identical part. Hands-on smoke in a real desktop
      session is still owed, so this box stays unchecked;
      the icon-cache `index.theme` gap named earlier also
      remains.)
      (2027-01-01 listing-pointer-selection-depth partial,
      main `8e2c3fa85`: offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch disabled, scratch
      fixture `alpha.txt` 104,000 B / `beta.txt` 84,000 B /
      `gamma.txt` 96,000 B / `delta.txt` 88,000 B +
      `sub/inner.txt`, synthetic X11 `XSendEvent` button-1
      clicks at layout-derived row coordinates (content top
      134, row height 40, folders first, name order
      alpha/beta/delta/gamma) with Shift/Ctrl modifiers,
      raw-frame SHA-256 hashes (ffmpeg x11grab grayscale),
      external X CLIPBOARD readback of Ctrl+Shift+C
      copy-path and on-disk assertions, run twice with
      identical outcomes: 13/13 checks both runs — baseline
      stable, plain click alpha selected (frame distinct),
      Shift+click delta extended the range (frame distinct)
      and clipboard externally read exactly the alpha, beta
      and delta paths, Ctrl+click beta toggled it out
      (frame distinct) and clipboard read exactly alpha +
      delta, Ctrl+click beta toggled it back in (frame
      distinct from toggle-out; not the exact range frame,
      cursor row differs) and clipboard read the full
      three-path range again, plain click gamma
      single-selected (frame distinct) and clipboard read
      exactly the gamma path, settled stable, fixture
      byte-identical, alive at end (RSS 29,696 / 30,064
      kB). Main-listing pointer range/toggle/single
      selection is now measured end to end on the real
      binary, closing the gap left by the archive-browser
      Ctrl+click entry above. Frame hashes differ between
      runs because the scratch path shown differs; outcomes
      are the identical part. Hands-on smoke in a real
      desktop session is still owed, so this box stays
      unchecked; the icon-cache `index.theme` gap named
      earlier also remains.)
      (2027-01-01 empty-area-selection-depth partial, main
      `6d22453cf`: offline release `crabbyfiles` cargo-fresh
      under Xvfb 1280x800, fresh HOME, wizard suppressed,
      index/nearby/watch disabled, scratch fixture
      `alpha.txt` 104,000 B / `beta.txt` 84,000 B /
      `gamma.txt` 96,000 B / `delta.txt` 88,000 B +
      `sub/inner.txt`, synthetic X11 `XSendEvent` button-1
      clicks and press/motion/release drags at
      layout-derived coordinates (content top 134, row
      height 40, folders first; empty area x=900, y=520),
      raw-frame SHA-256 hashes (ffmpeg x11grab grayscale),
      external X CLIPBOARD readback of Ctrl+Shift+C
      copy-path and on-disk assertions, run twice with
      identical outcomes: 12/12 checks both runs — baseline
      stable, click alpha selected (frame distinct) and
      clipboard externally read exactly the alpha path,
      press in the empty listing area cleared the selection
      (frame distinct) and copy-path then read back empty,
      drag from the empty area across the rows and release
      selected nothing (copy-path empty), click beta
      selected and clipboard read exactly the beta path,
      a second empty-area drag across all rows cleared and
      did not reselect (copy-path empty), settled stable,
      fixture byte-identical, alive at end (RSS 29,968 /
      30,004 kB). Correction to the original claim:
      rubber-band/marquee selection does not exist — drag
      starts only from an entry row, and an empty-area
      press clears instead; that absence is the named gap,
      not a measured marquee. Frame hashes differ between
      runs because the scratch path shown differs; outcomes
      are the identical part. Hands-on smoke in a real
      desktop session is still owed, so this box stays
      unchecked; the icon-cache `index.theme` gap named
      earlier also remains.)
      (2027-01-01 sidebar-pointer-navigation-depth partial,
      main `ddb38006b`: offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800, fresh scratch HOME
      seeded with Desktop/Documents/Downloads/Pictures/
      Music/Videos each holding one marker file
      (Documents 104,000 B / Downloads 84,000 B /
      Pictures 96,000 B), wizard suppressed,
      index/nearby/watch disabled, start in scratch
      fixture, synthetic X11 `XSendEvent` button-1 clicks
      at layout-derived sidebar place rows (sidebar width
      232, rows y=38+58+48+i*42, row height 36, x=110;
      Documents i=2, Downloads i=3, Pictures i=4),
      raw-frame SHA-256 hashes (ffmpeg x11grab grayscale),
      external X CLIPBOARD readback of Ctrl+Shift+C
      copy-path after clicking the marker row, and on-disk
      assertions, run twice with identical outcomes:
      11/11 checks both runs — baseline stable, Documents
      place click navigated (frame distinct, clipboard
      exactly the Documents marker path), Downloads place
      click navigated (frame distinct, clipboard exactly
      the Downloads marker path), Pictures place click
      navigated (frame distinct, clipboard exactly the
      Pictures marker path), Documents place click again
      returned (clipboard exactly the Documents marker
      path again), settled stable, fixture and markers
      byte-identical, alive at end (RSS 30,344 /
      30,220 kB). Frame hashes differ between runs because
      the scratch path shown differs; outcomes are the
      identical part. Hands-on smoke in a real desktop
      session is still owed, so this box stays unchecked;
      the icon-cache `index.theme` gap named earlier also
      remains.)
      (2027-01-01 toolbar-nav-pointer-depth partial, main
      `13ffe77da`: offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch disabled, scratch
      fixture alpha 104,000 B / beta 84,000 B +
      sub/inner 97,500 B, synthetic X11 `XSendEvent`
      button-1 clicks at layout-derived nav rects
      (x=14+i*40, width 32, y=38+13, height 32; centers
      Back x=30, Forward x=70, Up x=110, Refresh x=150,
      y=67) and listing rows (content top 134, row
      height 40, folders first), raw-frame SHA-256
      hashes (ffmpeg x11grab grayscale), external X
      CLIPBOARD readback of Ctrl+Shift+C copy-path, and
      on-disk assertions, run twice with identical
      outcomes: 15/15 checks both runs — baseline stable,
      double-click sub navigated in (frame distinct,
      clipboard exactly the inner path), Back click
      returned to fixture (frame distinct, clipboard
      exactly the alpha path), Forward click returned to
      sub (frame distinct, clipboard exactly the inner
      path), Up click returned to fixture (frame
      distinct, clipboard exactly the alpha path),
      external create of gamma 96,000 B with watch
      disabled left the frame unchanged, Refresh click
      listed gamma (frame distinct, clipboard exactly
      the gamma path after clicking its row), settled
      stable, fixture byte-identical, alive at end
      (RSS 30,368 / 29,900 kB). Frame hashes differ
      between runs because the scratch path shown
      differs; outcomes are the identical part. Hands-on
      smoke in a real desktop session is still owed, so
      this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also remains.)
      (2027-01-01 address-bar-pointer-edit-depth partial,
      main `83996c1be`: offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/watch disabled, scratch fixture
      alpha 104,000 B / beta 84,000 B + sub/inner
      97,500 B, synthetic X11 `XSendEvent` button-1
      clicks on the empty part of the layout-derived
      address rect (x=182, width 830 at 1280 wide,
      y=49, height 36; click x=950, y=67 beyond the
      breadcrumb segments) plus keys, raw-frame SHA-256
      hashes (ffmpeg x11grab grayscale), external X
      CLIPBOARD readback, and on-disk assertions, run
      twice with identical outcomes: 12/12 checks both
      runs — baseline stable, address click entered
      edit mode (frame distinct), Ctrl+A + typed sub
      path distinct, Enter navigated into sub (frame
      distinct, re-entering edit + Ctrl+A/Ctrl+C field
      copy read back exactly the sub path externally),
      address click entered edit again distinct, typed
      nonexistent scratch path distinct, Escape
      cancelled (distinct from edit frame, field copy
      again exactly the sub path, so still in sub),
      settled stable, fixture byte-identical, alive at
      end (RSS 28,980 / 29,412 kB). Correction to the
      claim plan: navigation was verified by address
      field copy, not row-click copy-path, because
      copy-path requires listing focus while the address
      field held focus. Frame hashes differ between
      runs because the scratch path shown differs;
      outcomes are the identical part. This closes the
      address-bar pointer edit-entry gap (breadcrumb
      pointer measured earlier, Ctrl+L keyboard
      measured earlier). Hands-on smoke in a real
      desktop session is still owed, so this box stays
      unchecked; the icon-cache `index.theme` gap named
      earlier also remains.)
      (2027-01-01 search-field-pointer-depth partial,
      main `39f082b4f`: offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch disabled, scratch
      fixture alpha 104,000 B / beta 84,000 B + sub/inner
      97,500 B, synthetic X11 `XSendEvent` button-1
      click in the layout-derived search rect (x=1028,
      width 236 at 1280 wide, y=49, height 36; click
      x=1146, y=67) plus keys, raw-frame SHA-256 hashes
      (ffmpeg x11grab grayscale), external X CLIPBOARD
      readback, and on-disk assertions, run twice with
      identical outcomes: 10/10 checks both runs —
      baseline stable, search click focused the field
      (frame distinct), typing "alpha" filtered the
      listing distinct, Ctrl+A/Ctrl+C field copy read
      back exactly "alpha" externally, Escape distinct
      from the filter frame, search click again plus
      typing "zzqq" no-match distinct, second Escape
      distinct from the no-match frame, settled stable,
      fixture byte-identical, alive at end (RSS 26,264 /
      29,128 kB). Correction to the claim plan: Escape
      does not restore the exact baseline frame in
      either run (distinct from baseline and from the
      focus frame), recorded as measured. Frame hashes
      differ between runs because the scratch path shown
      differs; outcomes are the identical part. This
      closes the search-field pointer entry gap (Ctrl+F
      keyboard filter and address-bar pointer measured
      earlier). Hands-on smoke in a real desktop session
      is still owed, so this box stays unchecked; the
      icon-cache `index.theme` gap named earlier also
      remains.)
      (2027-01-01 topbar-view-pointer-depth partial,
      main `721edb894`: offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800, fresh HOME, wizard
      suppressed, index/nearby/watch disabled, scratch
      fixture alpha 104,000 B / beta 84,000 B + sub/inner
      97,500 B, synthetic X11 `XSendEvent` button-1
      clicks on the top-bar view buttons (centers
      calibrated from the persisted view each click
      produced: List x=535, Grid x=634, Columns x=721,
      Gallery x=801, y=21), raw-frame SHA-256 hashes
      (ffmpeg x11grab grayscale), external settings.toml
      readback, and on-disk assertions, run twice with
      identical outcomes: 12/12 checks both runs —
      baseline stable, Grid click frame distinct with
      `view = "grid"` persisted, Columns click distinct
      with `view = "columns"`, Gallery click distinct
      with `view = "gallery"`, List click distinct with
      `view = "list"`, settled stable, fixture
      byte-identical, alive at end (RSS 28,760 /
      28,692 kB). Correction to the claim plan: the
      layout-derived centers landed one button over, so
      centers were calibrated from the persisted view
      and the calibrated centers recorded here. Frame
      hashes differ between runs because the scratch
      path shown differs; outcomes are the identical
      part. This closes the top-bar view-button pointer
      gap (keyboard view switches measured earlier).
      Hands-on smoke in a real desktop session is still
      owed, so this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also remains.)
      (2027-01-01 topbar-toggle-pointer-depth partial,
      main `82f23c981`: offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800 (window 1180x760),
      fresh HOME, wizard suppressed, index/nearby/watch
      disabled, scratch fixture alpha 104,000 B / beta
      84,000 B + sub/inner 97,500 B, synthetic X11
      `XSendEvent` button-1 clicks on the top-bar toggle
      buttons (centers offset from the view-button
      centers measured in the entry above and verified
      by the persisted state each click produced: Theme
      x=845, Preview x=931, Dual x=1013, y=21), raw-frame
      SHA-256 hashes (ffmpeg x11grab grayscale),
      external settings.toml readback, and on-disk
      assertions, run twice with identical outcomes:
      10/10 checks both runs — baseline stable, Theme
      click frame distinct with `theme = "dark"`
      persisted (no theme key before, seeded HOME),
      Preview click distinct with `preview_pane` true
      to false, Dual click distinct with `dual_pane`
      false to true, Dual click again distinct back to
      false, Preview click again distinct back to true,
      Theme click again distinct with `theme = "light"`
      persisted, settled stable, fixture byte-identical,
      alive at end (RSS 28,732 / 28,300 kB). Frame
      hashes differ between runs because the scratch
      path shown differs; outcomes are the identical
      part. This closes the top-bar Theme/Preview/Dual
      toggle pointer gap (view buttons measured in the
      entry above). Hands-on smoke in a real desktop
      session is still owed, so this box stays
      unchecked; the icon-cache `index.theme` gap named
      earlier also remains.)
      (2027-01-01 hidden-pill-pointer-depth partial,
      main `1fc27ed86`: offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800 (window 1180x760),
      fresh HOME, wizard suppressed, index/nearby/watch
      disabled, scratch fixture alpha 104,000 B / beta
      84,000 B / .hidden-marker 91,000 B + sub/inner
      97,500 B, synthetic X11 `XSendEvent` button-1
      clicks on the header Hidden-files pill (layout
      center x=822, y=115: content right 876 with the
      preview pane on, pill x 780..864, y 102..128),
      raw-frame SHA-256 hashes (ffmpeg x11grab
      grayscale), external settings.toml readback,
      external X CLIPBOARD readback of Ctrl+Shift+C
      copy-path, and on-disk assertions, run twice
      with identical outcomes: 11/11 checks both
      runs — baseline stable, no `show_hidden = true`
      before, pill click frame distinct with
      `show_hidden = true` persisted, dotfile row
      click plus copy-path clipboard exactly the
      .hidden-marker path, pill click again frame
      distinct from the on frame with
      `show_hidden = false` persisted, first file row
      copy-path clipboard exactly the alpha path
      (dotfile gone from the listing), settled stable,
      fixture byte-identical, alive at end (RSS
      30,068 / 29,928 kB). Frame hashes differ between
      runs because the scratch path shown differs;
      outcomes are the identical part. This closes
      the header Hidden-pill pointer gap (Ctrl+H
      keyboard toggle measured earlier). Hands-on
      smoke in a real desktop session is still owed,
      so this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also remains.)
      (2027-01-01 group-header-band-pointer-depth
      partial, main `d1d13f509`: offline release
      `crabbyfiles` cargo-fresh under Xvfb 1280x800,
      fresh HOME, wizard suppressed, index/nearby/watch
      disabled, scratch fixture alpha.txt 104,000 B /
      beta.txt 84,000 B / gamma.png 96,000 B /
      delta.png 88,000 B with `group_by = "type"`
      seeded in a scratch folder-views file (no
      palette Group-by command exists; context-menu
      grouping measured earlier), synthetic X11
      `XSendEvent` button-1 clicks on the first group
      header band (content top 134, band height 26,
      center y=147) and listing rows, raw-frame
      SHA-256 hashes (ffmpeg x11grab grayscale),
      external folder-views readback, external X
      CLIPBOARD readback of Ctrl+Shift+C copy-path,
      and on-disk assertions, run twice with
      identical outcomes: 12/12 checks both runs —
      grouped baseline stable, first row copy-path
      exactly the delta.png path (image group first),
      band click frame distinct with
      `collapsed = ["type:image"]` persisted, row
      under the collapsed band copy-path exactly the
      alpha.txt path (image rows hidden, text group
      untouched), band click again distinct with
      `collapsed = []` persisted, collapse and expand
      repeated distinct each time, settled stable,
      fixture byte-identical, alive at end (RSS
      29,956 / 29,772 kB). Frame hashes differ between
      runs because the scratch path shown differs;
      outcomes are the identical part. This closes
      the group header band pointer collapse/expand
      gap (group-by keys and collapse-all measured
      earlier via context menu). Hands-on smoke in a
      real desktop session is still owed, so this box
      stays unchecked; the icon-cache `index.theme`
      gap named earlier also remains.)
      (2027-01-01 column-separator-resize-pointer-depth
      partial, main `b850e7308`: offline release
      `crabbyfiles` cargo-fresh under Xvfb 1280x800
      (window 1180x760), fresh HOME, wizard suppressed,
      index/nearby/watch disabled, scratch fixture
      alpha.txt 104,000 B / beta.txt 84,000 B +
      sub/inner.txt 97,500 B, synthetic X11
      `XSendEvent` button-1 press/release with
      `XWarpPointer` motion dragging the Size column
      header separator (press x=688, header band
      y=115, calibrated against the layout spans;
      content left 232, right 876 with the preview
      pane on), raw-frame SHA-256 hashes (ffmpeg
      x11grab grayscale), external folder-views
      readback, and on-disk assertions, run twice
      with identical outcomes: 11/11 checks both
      runs — baseline stable, no columns entry
      before, drag +40px frame distinct with
      `columns = "name:300,type:150,size:136,modified:150"`
      persisted and sort unchanged, drag back -40px
      frame distinct from the wider frame with the
      folder-view entry pruned entirely (default
      width 96 restored), wider again distinct with
      size:136 persisted again, settled stable,
      fixture byte-identical, alive at end (RSS
      27,564 / 27,556 kB). Frame hashes differ
      between runs because the scratch path shown
      differs; outcomes are the identical part. This
      closes the column header separator resize-drag
      pointer gap (column-header sort clicks measured
      earlier). Hands-on smoke in a real desktop
      session is still owed, so this box stays
      unchecked; the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 window-resize-sidebar-collapse-depth
      partial, main `6d93f29da`: offline release
      `crabbyfiles` cargo-fresh under Xvfb 1280x800
      (window 1180x760 at 0,0), fresh HOME, wizard
      suppressed, index/nearby/watch disabled, scratch
      fixture alpha.txt 104,000 B / beta.txt 84,000 B +
      sub/inner.txt 97,500 B, synthetic X11
      `XResizeWindow` plus `XSendEvent` button-1 row
      clicks and Ctrl+Shift+C, raw-frame SHA-256
      hashes (ffmpeg x11grab grayscale), external X
      CLIPBOARD readback of copy-path, external window
      geometry readback, and on-disk assertions, run
      twice with identical outcomes: 12/12 checks both
      runs — baseline stable at 1180x760, alpha row
      click copy-path exactly the alpha path, resize
      to 700x760 (below the 760px sidebar-collapse
      threshold) geometry confirmed and frame
      distinct, row click at x=200 (inside the former
      232px sidebar) copy-path exactly the alpha path
      again, proving the sidebar collapsed and the
      listing stayed usable, resize back to 1180x760
      geometry confirmed and frame distinct from the
      narrow frame, beta row click copy-path exactly
      the beta path, settled stable, fixture
      byte-identical, alive at end (RSS 29,932 /
      29,796 kB). Frame hashes differ between runs
      because the scratch path shown differs; outcomes
      are the identical part. This closes the window
      resize / sidebar collapse-restore gap (sidebar
      pointer navigation measured earlier at full
      width). Hands-on smoke in a real desktop session
      is still owed, so this box stays unchecked; the
      icon-cache `index.theme` gap named earlier also
      remains.)
      (2027-01-01 dual-pane-divider-drag-pointer-depth
      partial, main `9dade7f41`: offline release
      `crabbyfiles` cargo-fresh under Xvfb 1280x800
      (window 1180x760), fresh HOME, wizard suppressed,
      index/nearby/watch disabled, dual pane seeded on
      in a scratch settings file, scratch fixture
      alpha.txt 104,000 B / beta.txt 84,000 B +
      sub/inner.txt 97,500 B, synthetic X11
      `XSendEvent` button-1 press/motion/release drags
      of the pane divider (content 232..876 with the
      232px sidebar and 304px preview pane, divider
      x=554 at the default 0.5 split), raw-frame
      SHA-256 hashes (ffmpeg x11grab grayscale),
      external session-file readback of
      `dual_split_permille`, and on-disk assertions,
      run twice with identical outcomes: 11/11 checks
      both runs — baseline stable, drag 554->683
      frame distinct with `dual_split_permille = 700`
      persisted, drag 683->425 frame distinct from
      both wider and baseline with permille 300
      persisted, drag 425->554 frame distinct from
      narrower with permille 500 persisted, settled
      stable, fixture byte-identical, alive at end
      (RSS 19,844 / 20,028 kB). Frame hashes differ
      between runs because the scratch path shown
      differs; outcomes are the identical part. This
      closes the dual-pane divider drag pointer gap
      (dual-pane toggle/F6/copy-across measured
      earlier). Hands-on smoke in a real desktop
      session is still owed, so this box stays
      unchecked; the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 inline-rename-editing-depth
      partial, main `a5038ace8`: offline release
      `crabbyfiles` cargo-fresh under Xvfb 1280x800
      (window 1180x760), fresh HOME, wizard
      suppressed, index/nearby/watch disabled,
      scratch fixture alpha-report.txt 104,000 B /
      beta.txt 84,000 B + sub/inner.txt 97,500 B,
      synthetic X11 `XSendEvent` button-1 row clicks
      and key events, raw-frame SHA-256 hashes
      (ffmpeg x11grab grayscale) and on-disk
      assertions, run twice with identical outcomes:
      10/10 checks both runs — baseline stable, F2
      rename field distinct (name select-all on
      open), Home + typed `final-` prefix distinct,
      End + Backspace x4 + typed `-v2.txt` distinct,
      Escape cancelled with no rename on disk, same
      edit repeated and Enter committed
      `final-alpha-report-v2.txt` content
      byte-identical, then beta.txt F2 + Home +
      Delete x4 forward-delete + typed `gamma`
      committed `gamma.txt` byte-identical, keeper
      inner.txt untouched, alive at end (RSS 29,788
      / 29,984 kB). Correction to the claim: no
      word-delete exists in the rename field handler
      (Home/End/Backspace/Delete measured instead);
      frame hashes differ between runs because the
      scratch path shown differs, outcomes are the
      identical part. This closes the inline rename
      cursor-editing gap (basic F2 rename measured
      earlier). Hands-on smoke in a real desktop
      session is still owed, so this box stays
      unchecked; the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 listing-keyboard-navigation-depth
      partial, main `ae88a627c`: offline release
      `crabbyfiles` cargo-fresh under Xvfb 1280x800
      (window 1180x760), fresh HOME, wizard
      suppressed, index/nearby/watch disabled,
      scratch fixture of 60 marker files
      f00.txt..f59.txt (104,000 B each), synthetic
      X11 `XSendEvent` button-1 row click and key
      events, raw-frame SHA-256 hashes (ffmpeg
      x11grab grayscale), external X CLIPBOARD
      readback of Ctrl+Shift+C copy-path, and
      on-disk assertions, run twice with identical
      outcomes: 12/12 checks both runs — baseline
      stable, click selected f00.txt (copy-path
      exactly its path), PageDown jumped to
      f10.txt, PageDown again to f20.txt, PageUp
      back to f10.txt, End to f59.txt, Home back
      to f00.txt, Shift+PageDown extended the
      selection to exactly the 11 paths
      f00.txt..f10.txt, Shift+End extended to
      exactly all 60 paths, plain Home reset to
      f00.txt alone, fixture byte-identical, alive
      at end (RSS 29,928 / 30,296 kB). Frame
      hashes differ between runs because the
      scratch path shown differs; outcomes are the
      identical part. This closes the listing
      Page/Home/End keyboard-navigation gap
      (arrow/typeahead measured earlier).
      Hands-on smoke in a real desktop session is
      still owed, so this box stays unchecked;
      the icon-cache `index.theme` gap named
      earlier also remains.)
      (2027-01-01 grid-view-keyboard-navigation-depth
      partial, main `b9fdf5c0c`: offline release
      `crabbyfiles` cargo-fresh under Xvfb 1280x800
      (window 1180x760), fresh HOME, wizard
      suppressed, index/nearby/watch disabled, grid
      view seeded in a scratch settings file,
      scratch fixture of 12 marker files
      f00.txt..f11.txt (104,000 B each), synthetic
      X11 `XSendEvent` key events, raw-frame
      SHA-256 hashes (ffmpeg x11grab grayscale),
      external X CLIPBOARD readback of Ctrl+Shift+C
      copy-path after every key, and on-disk
      assertions, run twice with identical
      outcomes: 14/14 checks both runs — baseline
      stable, Home selected f00.txt, Right f01.txt,
      Right f02.txt, Down jumped one grid row
      (5 columns at this width) to f07.txt, Down
      clamped to f11.txt, Up back one row to
      f06.txt, Left f05.txt, End f11.txt, Right at
      the end clamped on f11.txt with an unchanged
      frame, Home f00.txt, Left at the start
      clamped on f00.txt with an unchanged frame,
      fixture byte-identical, alive at end
      (RSS 21,140 / 21,428 kB). Frame hashes differ
      between runs because the scratch path shown
      differs; outcomes are the identical part.
      This closes the grid-view 2D keyboard
      navigation gap (list/gallery/column arrows
      measured earlier). Hands-on smoke in a real
      desktop session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 typeahead-depth partial, main
      `a683aadee`: offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800 (window
      1180x760), fresh HOME, wizard suppressed,
      index/nearby/watch disabled, scratch fixture
      apple.txt 104,000 B / apricot.txt 96,000 B /
      avocado.txt 88,000 B / banana.txt 84,000 B /
      berry.txt 92,000 B, synthetic X11
      `XSendEvent` button-1 row click and key
      events, raw-frame SHA-256 hashes (ffmpeg
      x11grab grayscale), external X CLIPBOARD
      readback of Ctrl+Shift+C copy-path after
      every step, and on-disk assertions, run
      twice with identical outcomes: 15/15 checks
      both runs — baseline stable, click selected
      banana.txt (copy-path exactly its path),
      repeated `a` cycled apple.txt, apricot.txt,
      avocado.txt, then wrapped to apple.txt with
      pairwise-distinct frames, Escape dismissed
      the type-ahead chip (frame distinct), after
      a 1.2 s pause `ap` prefix selected
      apple.txt and continuing `r` narrowed to
      apricot.txt, after a pause `be` selected
      berry.txt, `zz` matched nothing and kept
      berry.txt selected with a distinct no-match
      chip frame, and after a further 1.2 s pause
      (past the 900 ms buffer window) `b` reset
      the buffer and cycled after berry.txt to
      banana.txt, fixture byte-identical, alive
      at end (RSS 27,368 / 30,244 kB). Frame
      hashes differ between runs because the
      scratch path shown differs; outcomes are the
      identical part. This closes the type-ahead
      prefix/cycle/no-match/escape/timeout gap
      (basic typeahead measured earlier).
      Hands-on smoke in a real desktop session is
      still owed, so this box stays unchecked;
      the icon-cache `index.theme` gap named
      earlier also remains.)
      (2027-01-01 command-palette-keyboard-depth
      partial, main `da013f0cb`: offline release
      `crabbyfiles` cargo-fresh under Xvfb
      1280x800 (window 1180x760), fresh HOME,
      wizard suppressed, index/nearby/watch
      disabled, scratch fixture alpha.txt
      104,000 B / beta.txt 84,000 B +
      sub/inner.txt 97,500 B, synthetic X11
      `XSendEvent` button-1 row click and key
      events, raw-frame SHA-256 hashes (ffmpeg
      x11grab grayscale), external X CLIPBOARD
      readback of Ctrl+Shift+C copy-path,
      external sort-spec readback, and on-disk
      assertions, run twice with identical
      outcomes: 17/17 checks both runs — baseline
      stable, click selected alpha.txt (copy-path
      exactly its path), Ctrl+Shift+P opened the
      palette (frame distinct), typing `sort`
      narrowed the list (frame distinct), Down
      moved the highlight (frame distinct), Enter
      executed the highlighted Sort by Size with
      `sort_spec = "size:desc,folders=first"`
      persisted, reopening and Down Down / Up Up
      produced distinct highlight frames and Enter
      executed Sort by Name again (sort-spec entry
      pruned back to the default), typing `zzqq`
      showed the no-match state (frame distinct)
      and Enter closed the palette executing
      nothing, and with the single match for
      `sort by size` Down and Up both clamped
      with the frame unchanged (correction to the
      claim: palette arrows clamp at the ends,
      they do not wrap) before Escape cancelled
      with the sort unchanged, settled stable,
      fixture byte-identical, alive at end (RSS
      29,824 / 29,324 kB). Frame hashes differ
      between runs because the scratch path shown
      differs; outcomes are the identical part.
      This closes the command-palette keyboard
      filter/move/no-match/escape/execute gap
      (palette commands measured earlier only as
      a route to other features). Hands-on smoke
      in a real desktop session is still owed, so
      this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 narrow-overflow-menu-pointer-depth
      partial, main `afb479e91`: offline release
      `crabbyfiles` cargo-fresh under Xvfb
      1280x800 (window 1180x760), fresh HOME,
      wizard suppressed, index/nearby/watch
      disabled, scratch fixture alpha.txt
      104,000 B / beta.txt 84,000 B +
      sub/inner.txt 97,500 B, synthetic X11
      `XResizeWindow` to 500x760 (below the
      520px overflow threshold) plus
      `XSendEvent` button-1 clicks with pointer
      warp/motion and an Escape key event,
      raw-frame SHA-256 hashes (ffmpeg x11grab
      grayscale), external settings.toml
      readback, and on-disk assertions, run
      twice with identical outcomes: 13/13
      checks both runs — baseline stable, narrow
      resize frame distinct, overflow (More)
      button click opened the menu (frame
      distinct), Escape dismissed it (frame
      distinct), reopening showed the menu
      again, clicking the Dual pane item closed
      the menu with `dual_pane = true`
      persisted, reopening and clicking the
      Preview pane item closed it with
      `preview_pane = false` persisted,
      reopening and clicking outside dismissed
      the menu (frame distinct), settled
      stable, fixture byte-identical, alive at
      end (RSS 29,012 / 29,012 kB). Frame
      hashes differ between runs because the
      scratch path shown differs; outcomes are
      the identical part. This closes the
      narrow-window overflow-menu pointer gap
      (the hidden top-button actions were
      measured earlier only as visible buttons
      at full width). Hands-on smoke in a real
      desktop session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 sidebar-tab-drop-pointer-depth
      partial, main `064cfcf09`: offline release
      `crabbyfiles` cargo-fresh under Xvfb
      1280x800 (window 1180x760), fresh HOME,
      wizard suppressed, index/nearby/watch
      disabled, scratch fixture alpha.txt
      104,000 B / beta.txt 84,000 B +
      sub/inner.txt 97,500 B with seeded
      scratch Places folders, synthetic X11
      `XSendEvent` button-1 drags with pointer
      warp/motion in separate fresh launches,
      raw-frame SHA-256 hashes (ffmpeg x11grab
      grayscale) and on-disk assertions, run
      twice with identical outcomes: 16/16
      checks both runs — sidebar baseline
      stable, dragging alpha.txt onto the
      Documents place (row center x=110, y=246)
      showed a distinct hover frame and release
      moved it into scratch Documents
      byte-identical with the source gone and
      beta/inner untouched; separately, a second
      tab was opened into sub, focus returned to
      the first tab, and dragging beta.txt onto
      the second tab (center x=314, y=21)
      showed a distinct hover frame and release
      moved it into sub byte-identical with the
      source gone and alpha/inner untouched,
      settled stable after each drop, alive at
      end (RSS 29,668 / 29,744 kB run 1,
      29,796 / 29,856 kB run 2). Correction
      measured during calibration: dwelling on
      Documents past the 700 ms spring-load
      delay opened it mid-drag and cancelled
      the drop, so the recorded runs released
      before that delay. Frame hashes differ
      between runs because the scratch path
      shown differs; outcomes are the identical
      part. This closes the sidebar-place and
      tab drop-target pointer gap (folder-entry
      drag measured earlier). Hands-on smoke in
      a real desktop session is still owed, so
      this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 dual-pane-cross-drag-pointer-depth
      partial, main `326270b2f`: offline release
      `crabbyfiles` cargo-fresh under Xvfb
      1280x800 (window 1180x760), fresh HOME,
      wizard suppressed, index/nearby/watch
      disabled, dual pane seeded on, scratch
      fixture alpha.txt 104,000 B / beta.txt
      84,000 B + sub/inner.txt 97,500 B,
      synthetic X11 `XSendEvent` button-1 drags
      with pointer warp/motion in separate fresh
      launches, raw-frame SHA-256 hashes (ffmpeg
      x11grab grayscale) and on-disk assertions,
      run twice with identical outcomes: 10/10
      checks in each of the move and Ctrl-copy
      launches both runs — baseline stable, pane
      B clicked active and navigated into sub via
      Ctrl+L typed path (frame distinct), F6 back
      to pane A, pressing alpha.txt and dragging
      across the divider onto pane B (700,300)
      showed a distinct hover frame, but release
      neither moved nor (with Ctrl held) copied
      it: alpha.txt stayed in the fixture
      byte-identical, no alpha.txt appeared in
      sub, beta/inner untouched, settled stable,
      alive at end (RSS 20,360 / 20,780 kB move,
      20,736 / 20,700 kB copy). Correction to
      the claim, measured honestly: cross-pane
      pointer drag does not transfer files today
      (a dual-pane press selects the row but
      starts no drag), so this names that gap
      rather than closing it; keyboard copy
      across panes was measured earlier. Frame
      hashes differ between runs because the
      scratch path shown differs; outcomes are
      the identical part. Hands-on smoke in a
      real desktop session is still owed, so
      this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 spring-loaded-folder-drag-
      pointer-depth partial, main `21c27fb17`:
      offline release `crabbyfiles` cargo-fresh
      under Xvfb 1280x800 (window 1180x760),
      fresh HOME, wizard suppressed,
      index/nearby/watch disabled, scratch
      fixture alpha.txt 104,000 B / beta.txt
      84,000 B + sub/inner.txt 97,500 B,
      synthetic X11 `XSendEvent` button-1 drag
      with pointer warp/motion, raw-frame
      SHA-256 hashes (ffmpeg x11grab
      grayscale) and on-disk assertions, run
      twice with identical outcomes: 11/11
      checks both runs — baseline stable,
      pressing alpha.txt and dragging onto the
      sub folder row showed a distinct hover
      frame, dwelling there with jitter motion
      past the 700 ms spring-load delay opened
      sub mid-drag (frame distinct from hover
      and baseline), no alpha.txt in sub and
      alpha.txt still in the fixture before
      release, but moving inside the opened
      folder and releasing transferred
      nothing: alpha.txt stayed in the fixture
      byte-identical, no alpha.txt appeared in
      sub, beta/inner untouched, settled
      stable, alive at end (RSS 29,616 /
      29,676 kB). Correction to the claim,
      measured honestly: spring-load opens the
      folder but navigation cancels the drag,
      so the drop cannot complete today; this
      names that gap rather than closing it
      (direct folder-entry drop measured
      earlier). Frame hashes differ between
      runs because the scratch path shown
      differs; outcomes are the identical
      part. Hands-on smoke in a real desktop
      session is still owed, so this box stays
      unchecked; the icon-cache `index.theme`
      gap named earlier also remains.)
      (2027-01-01 multi-file-pointer-drag-
      depth partial, main `3c3b640aa`: offline
      release `crabbyfiles` cargo-fresh under
      Xvfb 1280x800 (window 1180x760), fresh
      HOME, wizard suppressed, index/nearby/
      watch disabled, scratch fixture
      alpha.txt 104,000 B / beta.txt 84,000 B /
      gamma.txt 96,000 B + sub/inner.txt
      97,500 B, synthetic X11 `XSendEvent`
      button-1 clicks/drags with pointer
      warp/motion in separate fresh launches,
      raw-frame SHA-256 hashes (ffmpeg x11grab
      grayscale) and on-disk assertions, run
      twice with identical outcomes: 11/11
      checks in each of the move and copy
      launches, both runs — baseline stable,
      click alpha then Ctrl+click beta showed
      a distinct multi-selection frame, drag
      onto the sub folder row showed a
      distinct hover frame, release moved
      both alpha and beta into sub
      byte-identical with both sources gone,
      gamma/inner untouched, settled stable;
      in the copy launch the same selection
      copied both into sub byte-identical
      with both sources intact, alive at end
      (RSS 30,016 / 29,944 kB run 1, 29,816 /
      30,276 kB run 2). Correction to the
      claim, measured in calibration: a plain
      press on a selected row collapses the
      selection to that file and a Ctrl press
      toggles it off, so the recorded runs
      pressed with Shift (move) / Shift+Ctrl
      (copy), range-reselecting alpha..beta
      from the beta anchor, then plain / Ctrl
      motion and release; a plain-press
      multi-selection drag transferring the
      whole selection is not what happens
      today, named honestly. Frame hashes
      differ between runs because the scratch
      path shown differs; outcomes are the
      identical part. Hands-on smoke in a
      real desktop session is still owed, so
      this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 drag-cancel-pointer-depth
      partial, main `e5ce92055`: offline
      release `crabbyfiles` cargo-fresh under
      Xvfb 1280x800 (window 1180x760), fresh
      HOME, wizard suppressed, index/nearby/
      watch disabled, scratch fixture
      alpha.txt 104,000 B / beta.txt 84,000 B
      + sub/inner.txt 97,500 B, synthetic X11
      `XSendEvent` button-1 drags and an
      Escape key event with pointer
      warp/motion in separate fresh launches,
      raw-frame SHA-256 hashes (ffmpeg x11grab
      grayscale) and on-disk assertions, run
      twice with identical outcomes: 9/9
      checks in each of the escape and
      empty-release launches, both runs —
      baseline stable, dragging alpha showed a
      distinct drag frame, Escape mid-drag
      showed a distinct frame but did not
      cancel the drag: moving onto the sub
      folder row and releasing still moved
      alpha into sub byte-identical with the
      source gone, beta/inner untouched,
      settled stable; in the empty-release
      launch dragging alpha onto empty listing
      area (900,520) and releasing transferred
      nothing, alpha stayed byte-identical
      with no copy in sub, beta/inner
      untouched, settled stable, alive at end
      (RSS 29,860 / 29,348 kB run 1, 29,568 /
      29,564 kB run 2). A no-Escape control
      drag in calibration moved alpha the same
      way, so the Escape result is a measured
      gap, named honestly: pointer drags have
      no Escape cancel today (keyboard drag
      Escape cancel was measured earlier).
      Frame hashes differ between runs because
      the scratch path shown differs; outcomes
      are the identical part. Hands-on smoke
      in a real desktop session is still owed,
      so this box stays unchecked; the
      icon-cache `index.theme` gap named
      earlier also remains.)
      (2027-01-01 context-menu-action-pointer-
      depth partial, main `939cb0350`: offline
      release `crabbyfiles` cargo-fresh under
      Xvfb 1280x800 (window 1180x760), fresh
      HOME, wizard suppressed, index/nearby/
      watch disabled, scratch fixture
      alpha.txt 104,000 B / beta.txt 84,000 B
      + sub/inner.txt 97,500 B, synthetic X11
      `XSendEvent` button-3/button-1 clicks
      with pointer warp/motion and key events,
      raw-frame SHA-256 hashes (ffmpeg x11grab
      grayscale) and on-disk assertions, run
      twice with identical outcomes: 12/12
      checks both runs — baseline stable,
      right-click on the alpha row opened the
      entry menu distinct, clicking the Rename
      item (menu clamped y=8, item center
      y=300) opened the inline rename field
      distinct, Escape closed it distinct with
      no rename on disk; right-click on empty
      listing area (900,520) opened the
      background menu distinct, clicking the
      New Folder item (item center y=52)
      created `New Folder` on disk with the
      rename field active, typing `probe-dir`
      and Enter committed the rename,
      alpha/beta/inner byte-identical, settled
      stable, alive at end (RSS 29,736 /
      29,632 kB). Frame hashes differ between
      runs because the scratch path shown
      differs; outcomes are the identical part.
      Closes the context-menu action pointer
      gap beyond Copy Path/Name measured
      earlier. Hands-on smoke in a real
      desktop session is still owed, so this
      box stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 columns-menu-pointer-depth
      partial, main `703c7997c`: offline
      release `crabbyfiles` cargo-fresh under
      Xvfb 1280x800 (window 1180x760), fresh
      HOME, wizard suppressed, index/nearby/
      watch disabled, scratch fixture
      alpha.txt 104,000 B / beta.txt 84,000 B
      + sub/inner.txt 97,500 B, synthetic X11
      `XSendEvent` button-3/button-1 clicks
      with pointer warp/motion, raw-frame
      SHA-256 hashes (ffmpeg x11grab
      grayscale), external folder-views.toml
      readback and on-disk assertions, run
      twice with identical outcomes: 11/11
      checks both runs — baseline stable, no
      tags column persisted before,
      right-click on the list header (560,115)
      opened the choose-columns menu distinct,
      clicking the Tags item (center y=351)
      distinct with `columns =
      "name:300,type:150,size:96,modified:150,tags:160"`
      persisted in folder-views.toml,
      reopening the menu distinct, clicking
      the Reset item (center y=424) distinct
      with the folder-view entry pruned to the
      header only (default columns restored),
      settled stable, fixture byte-identical,
      alive at end (RSS 24,796 / 28,420 kB).
      Frame hashes differ between runs because
      the scratch path shown differs; outcomes
      are the identical part. Closes the
      choose-columns menu pointer gap
      (header sort/separator clicks measured
      earlier). Hands-on smoke in a real
      desktop session is still owed, so this
      box stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 gallery-pointer-step-depth
      partial, main `47bc5b3b5`: offline
      release `crabbyfiles` cargo-fresh under
      Xvfb 1280x800 (window 1180x760), fresh
      HOME with gallery view seeded in
      scratch settings, wizard suppressed,
      index/nearby/watch disabled, scratch
      fixture alpha.png / beta.png /
      gamma.png (320x240 generated PNGs,
      distinct colors), synthetic X11
      `XSendEvent` button-1 clicks with
      pointer warp/motion in the gallery
      main-area edge zones (left x=264,
      right x=1148, y=369), raw-frame
      SHA-256 hashes (ffmpeg x11grab
      grayscale) and on-disk assertions, run
      twice with identical outcomes: 10/10
      checks both runs — baseline stable,
      right-zone click stepped to the next
      image distinct, second right-zone
      click stepped again distinct, third
      right-zone click clamped at the last
      image with the exact frame unchanged,
      left-zone click stepped back distinct,
      second left-zone click stepped back
      again distinct, third left-zone click
      clamped at the first image with the
      exact frame unchanged, settled stable,
      fixture byte-identical, alive at end
      (RSS 37,972 / 37,992 kB). Frame hashes
      differ between runs because the
      scratch path shown differs; outcomes
      are the identical part. Closes the
      gallery pointer edge-zone stepping gap
      (keyboard stepping measured earlier).
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 sidebar-sections-pointer-
      depth partial, main `ef38d6b8e`: offline
      release `crabbyfiles` cargo-fresh under
      Xvfb 1280x800 (window 1180x760), fresh
      HOME with no place folders (Home +
      Computer places only, so the section
      rows fit), wizard suppressed, index
      bounded to the scratch fixture,
      nearby/watch disabled, scratch fixture
      alpha.txt 104,000 B / beta.txt 84,000 B
      + sub/inner.txt 97,500 B with a seeded
      scratch library.toml (favorite sub,
      AlphaDocs collection query alpha, alpha
      tagged work), synthetic X11 `XSendEvent`
      button-1 clicks with pointer warp/motion
      and key events, raw-frame SHA-256 hashes
      (ffmpeg x11grab grayscale), external
      X CLIPBOARD readback and on-disk
      assertions, run twice with identical
      outcomes: 12/12 checks both runs —
      baseline stable, TAGS row click
      (110,482) filtered distinct with the
      first row copy-path exactly the alpha
      path externally, All-items row click
      cleared distinct, PINNED row click
      (110,278) navigated distinct with the
      first row copy-path exactly the
      sub/inner path externally, Alt+Left
      back distinct, saved-search collection
      row click (110,414) opened distinct,
      Escape closed distinct, settled stable,
      fixture byte-identical, alive at end
      (RSS 30,316 / 30,332 kB). Frame hashes
      differ between runs because the scratch
      path shown differs; outcomes are the
      identical part. Closes the sidebar
      section-row pointer gap (Places rows
      measured earlier). Hands-on smoke in a
      real desktop session is still owed, so
      this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 real-binary
      shelf-chip-pointer-depth partial, main
      `985edbb34`: offline release
      `crabbyfiles` cargo-fresh under Xvfb
      1280x800 (window 1180x760), fresh HOME
      with preview pane seeded off, wizard
      suppressed, index/nearby/watch disabled,
      scratch fixture alpha.txt 104,000 B /
      beta.txt 84,000 B / gamma.txt 96,000 B
      + sub/inner.txt 97,500 B, synthetic X11
      `XSendEvent` button-1/button-3 clicks
      and drag with pointer warp/motion and
      key events, raw-frame SHA-256 hashes
      (ffmpeg x11grab grayscale) and on-disk
      assertions, run twice with identical
      outcomes: 12/12 checks in the chip/
      button launch and 8/8 in the drag-out
      launch, both runs — baseline stable,
      palette "Add Selected to Shelf" opened
      the shelf distinct, alpha chip click
      (311,627) toggled selection on distinct
      and off distinct from on, right-click
      on the beta chip (448,627) removed it
      distinct, double-click navigated into
      sub distinct, "Move Here" button click
      (996,583) moved alpha into sub
      byte-identical with the source gone and
      beta/gamma/inner untouched, close
      button click (1147,583) closed the
      shelf distinct, settled stable; in the
      separate launch, dragging the alpha
      chip onto the sub folder row (released
      before the 700 ms spring-load delay,
      whose dwell cancels the drag as
      measured earlier) copied alpha into sub
      byte-identical with the source intact,
      settled stable, alive at end (RSS
      29,184 / 29,544 kB run 1, 29,496 /
      29,988 kB run 2). Frame hashes differ
      between runs because the scratch path
      shown differs; outcomes are the
      identical part. Closes the shelf chip
      pointer gap (Copy Here/Clear buttons
      measured earlier). Hands-on smoke in a
      real desktop session is still owed, so
      this box stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 partial, main `cc0026d15`:
      grid-pointer-selection-depth partial: offline release
      `crabbyfiles` cargo-fresh under Xvfb
      1280x800 (window 1180x760), fresh HOME
      with grid view seeded and preview pane
      off, wizard suppressed, index/nearby/
      watch disabled, scratch fixture
      f00.txt..f05.txt 104,000 B each +
      sub/inner.txt 97,500 B, synthetic X11
      `XSendEvent` button-1 clicks with
      pointer warp/motion and key events,
      raw-frame SHA-256 hashes (ffmpeg
      x11grab grayscale), external X
      CLIPBOARD readback and on-disk
      assertions, run twice with identical
      outcomes: 12/12 checks both runs —
      baseline stable, plain click on the
      f00 cell (col 1) distinct with
      copy-path exactly the f00 path
      externally, Ctrl+click f02 (col 3)
      copy-path exactly f00+f02 paths,
      Ctrl+click f02 again toggled it out
      (copy-path f00 only), plain click f00
      re-anchored and Shift+click f03
      (col 4) copy-path exactly
      f00..f03 paths, double-click the sub
      folder cell (col 0) navigated in
      distinct, click inner copy-path
      exactly the sub/inner.txt path,
      Alt+Left back distinct, click f00
      copy-path exactly the f00 path again,
      fixture byte-identical, alive at end
      (RSS 19,760 / 19,876 kB). Frame
      hashes differ between runs because
      the scratch path shown differs;
      outcomes are the identical part.
      Calibration: shift-range anchors at
      the last Ctrl+click, so the recorded
      runs re-anchored with a plain click
      first. Closes the grid pointer
      selection gap (grid keyboard
      navigation measured earlier).
      Hands-on smoke in a real desktop
      session is still owed, so this box
      stays unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 partial, main `e1b4f1b97`:
      scrollbar-drag-pointer-depth partial:
      offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800
      (window 1180x760), fresh HOME with
      list view seeded and preview pane
      off, wizard suppressed, index/nearby/
      watch disabled, scratch fixture
      f00.txt..f59.txt 104,000 B each
      overflowing the viewport, synthetic
      X11 `XSendEvent` button-1 drag/click
      and button-4/5 wheel with pointer
      warp/motion and key events, raw-frame
      SHA-256 hashes (ffmpeg x11grab
      grayscale), external X CLIPBOARD
      readback and on-disk assertions, run
      twice with identical outcomes: 12/12
      checks both runs — baseline stable,
      top-row click copy-path exactly the
      f00 path externally, drag down the
      listing right edge (x=1160, y=200 to
      500) distinct but top row still f00
      by copy-path, track click at
      (1160,650) distinct but top row still
      f00, wheel-down x4 distinct with top
      row f04 by copy-path, wheel-up x4
      distinct with top row f00 again,
      fixture intact, alive at end (RSS
      28,976 / 29,224 kB). Frame hashes
      differ between runs because the
      scratch path shown differs; outcomes
      are the identical part. Correction to
      the claim, measured honestly: the
      list view draws no scrollbar thumb
      or track today, so edge drag/track
      click select rows and do not scroll;
      wheel and keyboard scrolling were
      measured earlier. This names that gap
      rather than closing it. Hands-on
      smoke in a real desktop session is
      still owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier also
      remains.)
      (2027-01-01 partial, main `98b0aed3e`:
      column-view-pointer-depth partial:
      offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800
      (window 1180x760), fresh HOME with
      columns view seeded and preview
      pane off, wizard suppressed, index/
      nearby/watch disabled, scratch
      fixture alpha.txt 104,000 B /
      beta.txt 84,000 B + sub/inner.txt
      97,500 B, synthetic X11
      `XSendEvent` button-1 clicks with
      pointer warp/motion and key events,
      raw-frame SHA-256 hashes (ffmpeg
      x11grab grayscale), external X
      CLIPBOARD readback and on-disk
      assertions, run twice with
      identical outcomes: 14/14 checks
      both runs — baseline stable, alpha
      file click in the deepest column
      distinct with copy-path exactly
      the alpha path externally, single
      click on the sub folder row drilled
      in distinct, inner file click
      distinct with copy-path exactly
      the sub/inner.txt path, parent-
      column alpha click distinct with
      copy-path exactly alpha again,
      beta click distinct with copy-path
      exactly beta, sub folder re-click
      drilled in distinct, inner
      copy-path exact again, fixture
      byte-identical, alive at end (RSS
      29,376 / 30,048 kB). Frame hashes
      differ between runs because the
      scratch path shown differs;
      outcomes are the identical part.
      Correction to the claim, measured
      honestly: folder drill-in is a
      single click, not double-click,
      and selecting a file in a parent
      column navigates back to that
      parent folder. Hands-on smoke in
      a real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 partial, main `04f7fbd6e`:
      send-to-depth partial: offline
      release `crabbyfiles` cargo-fresh
      under Xvfb 1280x800 (window
      1180x760), fresh HOME with list
      view seeded, preview pane off and
      scratch Desktop/Documents places,
      wizard suppressed, index/nearby/
      watch disabled, scratch fixture
      alpha.txt 104,000 B / beta.txt
      84,000 B + sub/inner.txt 97,500 B,
      synthetic X11 `XSendEvent`
      button-1 clicks with pointer
      warp/motion and key events,
      raw-frame SHA-256 hashes (ffmpeg
      x11grab grayscale), external X
      CLIPBOARD readback and on-disk
      assertions, run twice with
      identical outcomes: 19/19 checks
      both runs — baseline stable, alpha
      click distinct with copy-path
      exactly the alpha path externally,
      palette "Send selection to..."
      dialog distinct, Down to Documents
      distinct, Enter copied alpha into
      scratch Documents byte-identical
      with source intact and dialog
      closed distinct, reopen distinct,
      Enter on the default Desktop row
      created `alpha - Shortcut.txt.
      desktop` in scratch Desktop whose
      URL points at the alpha path
      externally, reopen with no custom
      store before, `A` added the
      current folder as a custom
      destination distinct with the
      fixture path persisted in scratch
      `send-to-destinations.txt`,
      Delete removed it distinct and
      from the store externally, reopen
      Down Down Enter created alpha.zip
      beside the source whose single
      alpha.txt entry is byte-identical
      (external zip read), fixture
      intact, alive at end (RSS 29,276 /
      29,308 kB). Frame hashes differ
      between runs because the scratch
      path shown differs; outcomes are
      the identical part. Mail-draft and
      removable-drive rows were not
      exercised. Hands-on smoke in a
      real desktop session is still
      owed, so this box stays unchecked;
      the icon-cache `index.theme` gap
      named earlier also remains.)
      (2027-01-01 partial, main `f0fa6131d`:
      send-to-refusal-depth partial:
      offline release `crabbyfiles`
      cargo-fresh under Xvfb 1280x800
      (window 1180x760), fresh HOME
      with list view seeded, preview
      pane off and scratch Desktop/
      Documents places, wizard
      suppressed, index/nearby/watch
      disabled, scratch fixture
      alpha.txt 104,000 B / big.bin
      27,264,000 B + sub/inner.txt
      97,500 B, seeded custom
      destination store pointing at a
      missing scratch folder, synthetic
      X11 `XSendEvent` button-1 clicks
      with pointer warp/motion and key
      events, raw-frame SHA-256 hashes
      (ffmpeg x11grab grayscale) and
      on-disk assertions, run twice
      with identical outcomes: 19/19
      checks both runs — baseline
      stable, sub folder click distinct,
      palette "Send selection to..."
      dialog distinct, Down Down Down
      to the Mail recipient row, Enter
      refused with an error banner
      distinct and the dialog stayed
      open, no .eml created and no
      Desktop shortcut created, Down
      to the missing custom row
      distinct, Enter refused distinct
      with the missing destination
      still absent, Escape closed the
      dialog distinct, big.bin click
      distinct, dialog reopened
      distinct, Down Down Down to Mail
      recipient, Enter refused
      distinct (attachments total
      27,264,000 bytes, over the
      26,214,400 byte mail limit) with
      no .eml created and no mail
      client opened, then Up Up to
      Documents and Enter recovered in
      the same dialog: big.bin copied
      into scratch Documents
      byte-identical (external
      SHA-256 match) with the source
      intact, alpha intact, alive at
      end (RSS 28,952 / 28,680 kB).
      Frame hashes differ between runs
      because the scratch path shown
      differs; outcomes are the
      identical part. This closes the
      send-to refusal/recovery gap
      (successful mail-draft opening
      and removable-drive rows remain
      unexercised). Hands-on smoke in
      a real desktop session is still
      owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
      (2027-01-01 partial, main
      `0914ee8e1`:
      file-double-click-launch-depth
      partial: offline release
      `crabbyfiles` cargo-fresh under
      Xvfb 1280x800 (window 1180x760),
      fresh HOME with list view
      seeded, preview pane off, wizard
      suppressed, index/nearby/watch
      disabled, scratch fixture
      alpha.txt 104,000 B / beta.txt
      84,000 B + sub/inner.txt 97,500
      B, one scratch `.desktop`
      handler (MimeType `text/plain`,
      Exec a scratch recorder script)
      isolated via scratch
      `XDG_DATA_HOME` /
      `XDG_DATA_DIRS` /
      `XDG_CONFIG_HOME` /
      `XDG_CONFIG_DIRS` with a seeded
      associations override for
      `text/plain`, synthetic X11
      `XSendEvent` button-1 clicks
      with pointer warp/motion,
      raw-frame SHA-256 hashes (ffmpeg
      x11grab grayscale) and on-disk
      assertions, run twice with
      identical outcomes: 11/11 checks
      both runs — baseline stable, no
      launch before, single click on
      the alpha row distinct with no
      launch, a second click after a
      0.9 s wait past the 650 ms
      double-click window restored the
      exact select frame with no
      launch, a pre-double single
      click still launched nothing,
      then a true double-click (two
      clicks 0.12 s apart) launched
      the scratch recorder exactly
      once with exactly the alpha path
      in its externally read log
      (nothing outside scratch
      launched), settled frame stable
      after launch, fixture
      byte-identical, alive at end
      (RSS 24,920 / 28,864 kB). Frame
      hashes differ between runs
      because the scratch path shown
      differs; outcomes are the
      identical part. This closes the
      file double-click launch gap
      named in the double-click-depth
      proof; plain text file only, so
      no warning or masquerade path
      was exercised. Hands-on smoke in
      a real desktop session is still
      owed, so this box stays
      unchecked; the icon-cache
      `index.theme` gap named earlier
      also remains.)
  - [x] Linux/Xvfb real-binary leg: full smoke surface
        driven on the real binary — navigate, search-box
        filter, copy/paste, trash, rename, tabs, dual
        pane, dark mode and nearby-share dialog —
        evidence: partials above (2026-12-31, mains
        `51ba81bf8` keyboard smoke, `e81b23239`
        dark-mode + nearby dialog, `d5b3de9a9`
        search-box depth). Remainder above stays
        unchecked (hands-on smoke in a real desktop
        session and a real LAN nearby transfer still
        owed).
- [ ] X11 session verified; Wayland session checked (note limitations).
      (2026-12-31 partial, main `bb79ee5f8`: platform lib tests
      213 passed; release binary presented under Xvfb (X11) and
      stayed up as above. Real X11 desktop session and any
      Wayland session check still owed, so this box stays
      unchecked.)
      (2026-12-31 partial, main `2a13500d9`: Wayland checked at
      protocol level on the real binary — no compositor exists
      on this VM, so a minimal Python Wayland server
      (wl_compositor/wl_shm/xdg_wm_base/wl_seat/wl_output over
      a Unix socket) stood in, named honestly as not a real
      compositor. `CRABBY_BACKEND=wayland` release binary,
      fresh HOME, wizard suppressed, index/nearby disabled,
      three-file fixture, run twice with identical frame
      hashes: registry handshake and binds completed, title
      `fixture — CrabbyFiles` and app_id `crabbyfiles` set,
      1180x760 configure acked, first frame presented via
      wl_shm ARGB8888 (hash `ecd6f3a4656a`, mean blue channel
      218.64), keyboard enter plus Down (evdev 108) produced a
      second frame (hash `06bee910457d`, mean blue 216.63,
      selection moved), RSS 31,152 / 31,188 kB. GPU
      presentation is unavailable on this backend (CPU shm
      only, as the binary itself reports). A real compositor
      session (Mutter/wlroots) and a real X11 desktop session
      are still owed, so this box stays unchecked.)
  - [x] Linux leg: X11 presented under Xvfb and Wayland
        checked at protocol level on the real binary
        against a minimal mock server (registry/binds,
        title/app_id, configure ack, wl_shm frame,
        keyboard-driven second frame) — evidence:
        partials above (2026-12-31, mains `bb79ee5f8`,
        `2a13500d9`). Remainder above stays unchecked
        (real X11 desktop session and real Wayland
        compositor session still owed; mock server is
        not a compositor).

## Windows
- [ ] `cargo build --release` on Windows; app launches, navigates, copies.
- [ ] Inno Setup installer builds (`ISCC.exe packaging\windows\crabbyfiles.iss`,
      or `pwsh packaging/windows/build-installer.ps1`; CI stub
      compile + silent Compact/Full/components/sweep/uninstall
      smoke green, and the manual `full_installer=true` dispatch
      produced the real `crabbyfiles-<version>-setup.exe`).
      Never publish a stub-marker build — the script refuses.
  - [x] Static leg only:
        `packaging/windows/validate-iss.py` OK and
        `SetupIconFile` pinned to the valid 7-entry
        `crabbyfiles.ico` — ISCC compile not proven —
        evidence: `.ico` partial below (2026-12-31, main
        `04331fa82`). Remainder above stays unchecked
        (ISCC compile, CI stub compile + silent
        Compact/Full/components/sweep/uninstall smoke and
        the manual `full_installer=true` dispatch
        producing the real setup exe still owed).
- [ ] Install / upgrade / uninstall on clean Windows 10 and 11 VMs.
- [ ] Exe + installer code-signed; SmartScreen behavior checked.
  - [x] Linux leg: Authenticode absence honestly reported —
        readiness checker no longer counts the POSIX NSS jar
        `signtool` (`/usr/bin/signtool`) as Windows SDK
        tooling, and all Azure/SignPath env names report
        [missing] (2027-01-01 signing/packaging evidence bundle, base main `8ef17aee8`). Remainder above stays unchecked
        (real Authenticode signing + SmartScreen check still
        owed, Roshan-gated spend).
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
  - [x] Linux leg: `crabbyfiles.ico` is a valid 7-entry
        32bpp PNG ICO and `SetupIconFile` points at it
        (`validate-iss.py` OK) — evidence: partial above
        (2026-12-31, main `04331fa82`). Remainder above
        stays unchecked (exe-resource embedding not
        implemented; ISCC compile still owed).

## macOS
- [ ] `packaging/macos/package-zip.sh` from the release commit's
      native (CI `macos-latest`) binary; zip contains
      `CrabbyFiles.app` (exec bit set, `.icns`, LICENSE) +
      `INSTALL-MACOS.md` + LICENSE.
  - [x] Offline stub leg: stub binaries run through
        `packaging/macos/package-zip.sh` in the offline
        publish-path dry run (exact draft-notes asset
        names, tamper refused), and
        `packaging/macos/check-macos.py` gate-pins
        package-zip to arm64/x86_64 only — evidence:
        Publish dry-run record below (2026-12-31, main
        `768d041a6`) and the check-macos gate. Remainder
        above stays unchecked (native CI `macos-latest`
        binary zip from the release commit still owed;
        a stub zip is not a native build).
- [ ] Architecture stated honestly (separate arm64 and x86_64
      zips, no universal build); minimum macOS version matches
      `Info.plist`
      and the binary's `LC_BUILD_VERSION`.
      (2026-12-31 partial, main `04331fa82`: `INSTALL-MACOS.md`
      states separate arm64/x86_64 zips (no universal build) /
      macOS 11 or newer and `Info.plist`
      `LSMinimumSystemVersion` is 11.0, matching
      (`packaging/macos/check-macos.py` OK, incl. suite plist
      agreement and arm64/x86_64-only package-zip gate).
      `LC_BUILD_VERSION` on a native binary still owed, so
      this box stays unchecked.)
  - [x] Docs leg: separate arm64 + x86_64 zips (no universal
        build) / macOS 11+ stated in `INSTALL-MACOS.md` and
        `Info.plist`
        `LSMinimumSystemVersion` 11.0 agree —
        evidence: partial above (2026-12-31, main
        `04331fa82`), re-proven 2027-01-01 by
        `packaging/macos/check-macos.py` OK. Remainder
        above stays unchecked (`LC_BUILD_VERSION` on a
        native binary still owed).
- [ ] Developer ID signed + notarized, Gatekeeper checked on a
      clean Mac; until then release notes + `INSTALL-MACOS.md`
      state unsigned/unnotarized and the right-click-Open steps.
      (2026-12-31 partial, main `04331fa82`: `INSTALL-MACOS.md`
      and the v0.2.0 draft notes state unsigned/unnotarized
      with Gatekeeper right-click-Open steps, pinned by
      `check-macos.py` OK. Not tested on a real Mac;
      signing/notarization/Gatekeeper on a clean Mac still
      owed, so this box stays unchecked.)
  - [x] Docs leg: unsigned/unnotarized status and
        Gatekeeper right-click-Open steps stated in
        `INSTALL-MACOS.md` and draft notes, pinned by
        check-macos — evidence: partial above (2026-12-31,
        main `04331fa82`), check-macos OK again
        2027-01-01. Remainder above stays unchecked
        (Developer ID signing, notarization and Gatekeeper
        on a clean Mac still owed, Roshan-gated).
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
      (2026-12-31 partial, main `dd703daa2`, workflows
      disabled: two-process nearby loopback transfer on the
      real release binary, run twice with identical
      outcomes — two crabbyfiles processes under Xvfb
      1280x800, separate fresh HOMEs, wizard suppressed,
      index disabled; receiver listening on
      127.0.0.1:47811 via the nearby env hooks, sender
      device seeded via `CRABBY_NEARBY_FAKE_DEVICE`,
      Down-selected a 1 MiB payload, opened Share Nearby
      from the command palette, typed the PIN, clicked
      Send, receiver Enter-accepted the incoming prompt.
      Payload arrived byte-identical both runs (1,048,576
      bytes, SHA-256 match; receiver RSS 29,376 / 29,596
      kB, sender 30,596 / 30,364 kB). Wrong-PIN runs x2:
      no payload in the receiver folder, both processes
      alive. Loopback only, one file, no folder transfer;
      real Windows + Linux LAN transfer is still owed, so
      this box stays unchecked.)
      (2026-12-31 partial, main `f00cf6e36`, workflows
      disabled: nearby multi-file loopback transfer on the
      real release binary, run twice with identical
      outcomes — two crabbyfiles processes under Xvfb
      1280x800, separate fresh HOMEs, wizard suppressed,
      index disabled; receiver listening on
      127.0.0.1:47812 via the nearby env hooks, sender
      device seeded via `CRABBY_NEARBY_FAKE_DEVICE`,
      Ctrl+A selected three files (300,000 + 1,300 +
      700,000 bytes) plus a subdir, opened Share Nearby
      from the command palette, Tabbed to the PIN field,
      typed the PIN, Enter sent, receiver Enter-accepted
      the incoming prompt. All three files arrived
      byte-identical both runs (SHA-256 match per file;
      receiver RSS 29,676 / 29,328 kB, sender 29,988 /
      30,064 kB). The selected folder and its inner file
      did not transfer — `open_nearby` filters out
      directories, so folder transfer is an unimplemented
      gap, named here and not fixed in this bundle.
      Loopback only; real Windows + Linux LAN transfer
      and folder transfer are still owed, so this box
      stays unchecked.)
  - [x] Linux/Xvfb real-binary leg: two-process loopback
        nearby transfer on the real binary — single-file
        and multi-file payloads byte-identical, PIN
        entry and accept prompt driven, wrong PIN
        refused with no payload — evidence: partials
        above (2026-12-31, mains `dd703daa2`,
        `f00cf6e36`). Remainder above stays unchecked
        (real Windows + Linux LAN transfer still owed;
        folder transfer unimplemented, named in the
        partial above).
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
      (2026-12-31 Linux real-process partial, main
      `33fb542a2`, offline release binary under Xvfb
      1280x800, fresh HOME, index/nearby disabled, ffmpeg
      x11grab screenshot mean luminance: default-theme run
      alive at 4s, RSS 28,568 kB, luminance 166.82, and no
      settings.toml is written on a default first run;
      after setting `[appearance] theme = "dark"` in
      `~/.config/crabbyfiles/settings.toml`, relaunch
      luminance 17.59 (RSS 28,684 kB) and a second restart
      again 17.59 (RSS 29,048 kB), with the dark value
      preserved unoverwritten in settings.toml after both
      restarts. Linux restart persistence is now measured
      on the real binary; Windows restart and a real Mac
      are still owed, so this box stays unchecked.)
  - [x] Linux/Xvfb real-binary leg: settings persist
        across real-binary restarts on Linux (dark theme
        in settings.toml honoured on relaunch and second
        restart, value preserved unoverwritten) —
        evidence: partial above (2026-12-31, main
        `33fb542a2`). Remainder above stays unchecked
        (Windows restart persistence and a real Mac
        still owed).
- [x] License: MIT, `LICENSE` at repo root; include it in installers/zips.

## Updates & signing
- [ ] Release signing seed generated offline and backed up; only the
      public key is in the binary (`UPDATE_PUBLIC_KEY`).
  - [x] Linux leg: unpinned state machine-checked —
        readiness checker reports `UPDATE_PUBLIC_KEY` and
        `STORE_PUBLIC_KEY` both None/[missing] and no seed
        file configured (2027-01-01 signing/packaging evidence bundle, base main `8ef17aee8`). Remainder above stays
        unchecked (offline key ceremony + backup still owed;
        no seed generated by this bundle).
- [ ] Manifest signed with `build_signed_manifest`, artifact SHA-256/size
      match the published binaries, manifest + artifacts served over HTTPS.
  - [x] Test-seed leg: signed-manifest round-trip +
        tamper refusal in the update module tests (6/6
        offline) and live loopback update/restart smoke
        on the real binary, test seed only, nothing
        signed — evidence: partials below (2026-12-31,
        mains `6ab67367e`, `dba099fe1`). Remainder above
        stays unchecked (real signing seed, artifact
        SHA-256/size matching the published binaries,
        and manifest + artifacts served over HTTPS still
        owed).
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
      (2026-12-31 partial, main `dba099fe1`: live update-path
      smoke on the real binary, run twice with identical
      outcomes — debug build (env update overrides are
      debug-only by design, inert in release), Xvfb 1280x800,
      fresh HOME, wizard suppressed, loopback HTTP manifest
      server, test seed only. Signed manifest v0.2.1, artifact
      = same binary with appended marker (SHA-256 differs,
      `--version` runs): startup check fetched the manifest,
      dialog Enter downloaded + staged (manifest.json,
      staged.bin, staged.json), restart-prompt Enter applied
      and re-executed — stderr `updated to 0.2.1, restarting`,
      exe SHA-256 `ca34b2ce…` → `221b1e81…` = artifact, alive
      after re-exec, RSS 40,664 / 43,072 kB debug. Tampered
      manifest (version edited after signing) refused both
      runs: manifest request only, no artifact request, no
      stage dir, exe SHA-256 unchanged, frame hash unchanged.
      Real seed ceremony/backup and HTTPS serving of manifest
      + artifacts still owed, so this box stays unchecked.)
      (2026-12-31 partial, main `25b5e4635`: update refusal
      depth on the real binary, each case run twice with
      identical outcomes — debug build (env update overrides
      are debug-only by design), Xvfb 1280x800, fresh HOME,
      wizard suppressed, index/nearby disabled, loopback HTTP
      manifest server, test seed only, manual check via
      `CRABBY_UPDATE_CHECK`. Corrupt artifact: signed manifest
      v0.2.1, 1 MiB artifact served with one byte flipped at
      the same size; manifest fetched at 0.11–0.13s, dialog
      Enter fetched the artifact at 2.41s, then hash-mismatch
      refusal both runs — stage dir empty, exe SHA-256
      unchanged, process alive, frame changed to the refusal
      surface, RSS 45,824 / 46,140 kB debug. Downgrade
      (signed v0.1.9) and equal-version (signed v0.2.0)
      manifests: manifest fetched only, no artifact request,
      stage empty, exe unchanged, frame stable, RSS
      44,732–45,132 kB debug. Real seed ceremony/backup and
      HTTPS serving still owed, so this box stays unchecked.)
  - [x] Linux leg: update module tests 6/6 offline,
        loopback live update/restart smoke and refusal
        depth on the real binary (test seed only, nothing
        signed) — evidence: partials above (2026-12-31,
        mains `6ab67367e`, `dba099fe1`, `25b5e4635`).
        Remainder above stays unchecked (real seed
        ceremony/backup and HTTPS serving of manifest +
        artifacts still owed, Roshan-gated).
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
      (2026-12-31 partial, main `46f278994`: reproducible-build
      check — offline release build of the `crabbyfiles` binary
      twice from clean target dirs, once from the worktree and
      once from a `git archive` copy at a different source path,
      produced byte-identical output (`cmp` clean, 12,343,584
      bytes, SHA-256
      `802fcb3b46b1551f0479e8a282965741227c9b0ce4aa660f0199fd927a4ee6e6`,
      also matching the earlier suite-sweep build). Same
      machine/toolchain only: 14 cargo-registry source paths
      under the builder's home are embedded as panic locations,
      so a different user/machine would differ until path
      remapping is configured. This box stays unchecked until
      sums are generated from actual published assets.)
      (2026-12-31 follow-up, main `3649c1153`: `trim-paths` is
      still unstable on cargo 1.100.1, so `Cargo.toml` is
      untouched; measured `RUSTFLAGS` remap instead — offline
      release build of `crabbyfiles` twice from clean target
      dirs, once from the worktree with the real `CARGO_HOME`
      and once from a `git archive` copy with a copied
      `CARGO_HOME` at a different path, both remapping builder
      home/source prefixes to canonical `/build-home` and
      `/build-src`. Byte-identical (`cmp` clean, 12,343,584
      bytes, SHA-256
      `a7d688ecf0d1166285f043a6f7c1f7d79c67a285de4bc809eb02a3b414add7c4`);
      embedded builder-home paths 14 before, 0 after (14
      canonical `/build-home` panic locations). Cross-user
      reproducibility therefore holds when release builds set
      the remap flags; wiring them into every release build
      entry point and sums from published assets remain owed,
      box stays unchecked.)
      (2026-12-31 follow-up, main `ccc0c3cb5`: remap flags now
      wired into every release entry point that runs
      `cargo build` — `packaging/windows/package-zip.sh`,
      `packaging/windows/package-zip.ps1`, and
      `packaging/distro/build-iso.sh` append the home/source
      remaps to caller `RUSTFLAGS` (Linux package-zip,
      make-app, and install only stage prebuilt binaries);
      `packaging/test-packaging.py` pins the wiring with a
      stripped-remap mutation. Measured through the wired
      flags: offline release `crabbyfiles` from a clean target
      dir reproduces the canonical SHA-256 `a7d688ec...`
      above byte-for-byte (12,343,584 bytes), embedded
      builder-home paths 0, canonical `/build-home` panic
      locations 14. Sums from published assets remain owed,
      box stays unchecked.)
  - [x] Linux leg: reproducible byte-identical rebuild
        (with remap flags wired into release entry points)
        and SHA256SUMS generator/verifier tooling proven
        in the offline publish dry run — evidence:
        partials above (2026-12-31, mains `46f278994`,
        `3649c1153`, `ccc0c3cb5`) and the checked dry-run
        item above. Remainder above stays unchecked (sums
        generated from actual published assets still owed;
        nothing published by this bundle).
  - [x] Linux leg: SHA256SUMS tooling re-proven —
        `test_generate_sha256sums.py` 14/14 and
        `test_verify_release.py` 28/28 pass, `release-gate`
        13/13 and `release-dry-run` 6/6 pass (2027-01-01 signing/packaging evidence bundle, base main `8ef17aee8`).
        Remainder above stays unchecked (sums generated
        from actual published assets still owed).
- [ ] Signing status stated: unsigned until Authenticode/Developer ID
      certs exist; never imply signed when not.
  - [x] Docs leg: unsigned status stated and drift-checked
        — `docs/SIGNING.md` and the v0.2.0 draft notes state
        unsigned/unnotarized plainly, `check-release-facts.py`
        rc=0, readiness report closes "Unsigned today"
        (2027-01-01 signing/packaging evidence bundle, base main `8ef17aee8`). Remainder above stays unchecked (restate at
        each publish until certs exist).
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
  - [x] Linux leg: winget placeholder honesty re-proven —
        `packaging/windows/winget/check-winget.py` rc=0
        (draft placeholders honest, static only),
        `test_generate_winget.py` rc=0, readiness checker
        reports the committed set [missing]/not submittable
        (2027-01-01 signing/packaging evidence bundle, base main `8ef17aee8`). Remainder above stays unchecked (published
        setup.exe asset, `winget validate`, test-install and
        submission still owed; nothing submitted).
