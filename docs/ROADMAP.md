# Crabby Roadmap — from file explorer to a Rust desktop, and beyond

Status: agreed direction, 2026-12-14. This is a **gates, not dates**
roadmap: each phase starts when its trigger is met, not when a
calendar says so. Scope is sequenced, never silently dropped; a phase
that fails its gate gets fixed, not skipped.

## The vision, honestly stated

Rust compiles to native machine code with no runtime, memory safety,
and C-class performance. That makes a full stack — apps, shell,
desktop, eventually OS components — buildable in one language, by a
small team, without giving up speed or size.

We are **not** the first pure-Rust OS, and we will not claim to be:
[Redox OS](https://www.redox-os.org/news/this-month-261031/) has
built a Rust microkernel, drivers, relibc, RedoxFS, and the Orbital
display server since 2015 (pre-1.0, 0.9.0, active monthly progress —
Go and GIMP ports, initial Wayland in Orbital in late 2026). The
Linux kernel itself ended its Rust experiment: Rust is a permanent,
supported kernel language, with production drivers (Android Binder,
network PHYs, Nova/Tyr GPU work) in mainline.

The open lane is different, and it is ours to earn: **the first
polished, cross-platform, pure-Rust desktop ecosystem that real users
choose** — identical on Windows, Linux, and Mac today; a shell layer
tomorrow; packaged in major distros; and, in the long term, a
userspace that can sit on a Rust kernel (Redox) or a Rust-heavy Linux
without changing its face. Reputation is the currency that buys each
step: users, contributors, collaborators, distro maintainers, and
kernel communities extend trust to projects that ship, disclose
honestly, and help others first.

The closest precedent is System76's **COSMIC**: a from-scratch Rust
desktop (iced toolkit, Smithay compositor) that took ~4 years to 1.0,
shipped as Pop!_OS's default, and earned an official Fedora Spin and
openSUSE packaging. Lessons we take from COSMIC:

1. **A distribution channel beats a download page.** System76 had
   hardware + Pop!_OS. We have cross-platform reach instead — the
   same shell on the OS you already run is our channel.
2. **The app suite is the desktop.** Files, terminal, editor, store,
   settings made COSMIC a desktop, not a window manager. Our suite
   phase exists for the same reason.
3. **Modularity contains failure.** Panel, compositor, and apps are
   separate processes; one crash is not a logout. Our shell layer
   will follow the same rule.
4. **They depended on crates (iced, Smithay, wgpu) and shipped.**
   Purity is not the product. See dependency policy v2
   (`docs/adr/0002-pure-rust-dependencies.md`): own engine, audited
   pure-Rust crates where trust matters.
5. **Distro adoption follows stability + packaging effort by the
   project**, not requests. Fedora/openSUSE came after 1.0-quality
   releases and maintained packages.

## Dependency policy (summary)

Full text: `docs/adr/0002-pure-rust-dependencies.md`, superseding
ADR 0001. In short: **pure Rust only; own UI engine/renderer/text;
audited pure-Rust crates allowed for security-critical code
(rustls/RustCrypto class); no C/C++ FFI crates, no UI frameworks
(GPUI/egui/iced/wgpu), no webview.** Every dependency needs a written
justification, a pin, and `cargo-audit` in CI. The first such
crates landed 2026-12-14 (crypto primitives, migration step 1 in
`docs/DEPENDENCY_AUDIT.md`); CI now enforces a named-crate
allowlist plus `cargo audit` instead of the old
zero-external-dependency check.

GPUI specifically: respected, collaborated with (glassloom,
rustyfiles), not adopted — pre-1.0 churn, a large crate tree, loss of
engine identity, and suite/shell control we would have to negotiate
with upstream priorities.

## Phases

### Phase 0 — CrabbyFiles traction (now)

One loved app beats five unknown ones.

Work: real-hardware proof (Windows profile indexer retest, Mac,
Wayland compositor, LAN nearby-share), signed builds (grow visibility
→ reapply SignPath Foundation; no paid signing without the owner),
first-run polish, glass material, ecosystem collaboration
(`docs/ECOSYSTEM.md`), honest marketing cadence, reply to every
issue/comment/DM same day.

**Gate to Phase 1:** signed Windows build **and** a stranger feedback
loop (issues/PRs from people we don't know), or an explicit decision
by the owner that traction evidence is sufficient if signing stays
blocked by visibility rules despite real users.

### Phase 1 — Crabby suite

Extract the engine formally (named, versioned, documented) because a
second app forces clean boundaries. Ship in order:

1. **Crabby Task Manager** — same engine, ~20% of Explorer's effort,
   highly demoable, proves the engine is a platform.
2. **Terminal, Text Editor, Image Viewer** — shared settings, theme,
   search, nearby-share, clipboard history. One installer, pick apps.

**Gate to Phase 2:** at least two suite apps with real users, shared
settings/theme demonstrably identical across Windows/Linux/Mac, and
engine extraction survived contact with app #2 without forking.

### Phase 2 — Shell layer (not shell replacement)

Launcher/search overlay, dock/taskbar, notification center, settings
hub — an optional layer over the host OS, modular processes, never
fighting the OS for ownership of the desktop. Windows locks shell
replacement down; a layer works everywhere and is the demo that makes
"your OS layer, portable" tangible.

Also in this phase: Wayland compositor experiments on Smithay-class
foundations *only if* the layer proves users want a full session;
otherwise stay a layer.

**Gate to Phase 3:** shell layer used daily by strangers on at least
two OSes; crash of any shell component never takes the session down;
accessibility (Orca/UIA/VoiceOver) verified, not just implemented.

### Phase 3 — Distro packaging, then a spin

Packaging ladder, in order of effort-to-trust:

1. **Arch AUR** (`crabbyfiles-bin` + source PKGBUILD) — fast feedback,
   Rust-friendly audience.
2. **Nixpkgs / Nix flake** — reproducible, declarative users overlap
   with Rust users.
3. **Fedora COPR → official package** — the COSMIC-spin precedent;
   Fedora review is a quality signal other distros respect.
4. **Debian** (mentors → archive) — slowest, highest trust; also the
   Rust toolchain floor the kernel follows. Ubuntu PPA as a bridge.
5. **Flatpak (Flathub)** — reach, at the cost of sandbox friction for
   a file manager; evaluate honestly, don't force it.

Then a **Crabby spin**: a major distro base (Fedora or Arch-based)
with the Crabby shell + suite as the default session, all-Rust
userspace where feasible (uutils coreutils class components),
immutable/atomic updates if the base supports it. A spin is a
packaging and curation project, not a kernel fork.

**Gate to Phase 4:** Crabby packages maintained in ≥2 major distro
ecosystems by name, spin installable by strangers, update path proven
across at least one base-distro release upgrade.

### Phase 4 — Kernel-side collaboration

Two tracks, both reputation-gated, neither a fork:

- **Redox:** our userspace/shell is the missing polished desktop
  Redox's Orbital/COSMIC-app ports point toward. Respect their rules:
  Redox does not accept LLM-generated contributions, so collaboration
  is human-written code, design, testing, and ports by people —
  disclosed, never laundered. A Crabby shell running on Redox is the
  "pure Rust, kernel to pixels" proof.
- **Rust for Linux:** small, real contributions where our expertise
  applies (filesystems-adjacent, DRM/display, input), following
  subsystem maintainer process. Kernel trust is earned in years and
  review cycles; we start by being useful, not by proposing rewrites.

**Gate to Phase 5:** Crabby shell demonstrably running on a Rust
kernel (Redox) or a Rust-heavy Linux, with upstream relationships in
good standing.

### Phase 5 — OS (the long horizon)

Only if every earlier gate is green: a Crabby OS image — Rust kernel
(Redox-based or Linux with maximal Rust components), Crabby shell and
suite, curated pure-Rust userspace, atomic updates, one design
language from boot to shutdown. Whether this is "our OS" or "the
desktop Redox/Linux users choose" is a decision for that future,
made with the collaborators who got us there. Writing a new kernel
from scratch is explicitly **not** the plan; a decade of Redox and
mainline Rust-for-Linux work exists precisely so nobody has to.

## Reputation & collaboration strategy

Reputation compounds; spam destroys it. Rules:

- **Ship in public, disclose honestly.** Pre-release, unsigned,
  AI-assisted development, benchmark methodology — stated up front,
  every time. The r/madeinrust "Majority AI Coded" flair is the model.
- **Collaborate before competing.** Star, test, file genuine issues
  with measurements, credit technique inspiration, cross-share
  launches (`docs/ECOSYSTEM.md`: rust-glass, glassloom, egui-glass,
  glacex, dodai-frost, rustyfiles; COSMIC/Redox communities later).
- **Be useful in other people's repos.** Bug reports with repros,
  docs fixes, packaging help. Maintainers remember.
- **Respect community rules even when they cost us.** r/rust said
  apps are off-topic; we moved to r/madeinrust. Redox bans LLM code;
  we comply or don't contribute. Show HN restriction; we wait.
- **No fake engagement, no bought stars, no astroturfing, ever.**
  Visibility for SignPath/distro trust must be real or it is worthless.
- **Support is marketing.** Same-day, helpful replies on GitHub,
  Discord, Reddit, email. Every answered stranger is a future
  contributor or maintainer reference.

## Risks

- **Scope explosion.** Each phase multiplies support surface. Gates
  exist to stop us; one loved app first.
- **Security trust.** Hand-rolled TLS/crypto is the top adoption
  objection (first external feedback said so). Policy v2 + audited
  pure-Rust crates + fuzzing is the mitigation; own implementations
  remain fallback/research, clearly labeled.
- **AI-assistance stigma/rules.** Some communities restrict or ban
  LLM-generated code. Disclosure + human review + respecting bans is
  the only sustainable posture.
- **Platform gatekeepers.** SmartScreen/Gatekeeper, app-store rules,
  Windows shell lockdown. Signing + layer-not-replacement design.
- **Distro packaging burden.** Each ecosystem is a maintenance
  commitment; a stale package hurts reputation more than none.
- **Bus factor.** Agent-driven development is fast; human review,
  docs, tests, and contributor onboarding must keep the project
  legible to people who join later.
- **Kernel timelines.** Redox/Rust-for-Linux move at their pace.
  Our phases 0–3 must be valuable even if Phase 4–5 never unlock.

## What we will NOT do

- Claim "first pure-Rust OS" or erase Redox/COSMIC precedent.
- Fork a kernel, or write one from scratch, as a vanity project.
- Replace the Windows/macOS shell by force; layer, don't fight.
- Adopt a UI framework (GPUI/egui/iced) or webview and call the
  result our engine.
- Add C/C++ dependencies, telemetry, ads, accounts, or dark patterns.
- Buy stars/downloads/reviews, spam communities, or bypass platform
  restrictions (filters, Show HN limits, AI-code bans).
- Spend money (signing, ads, hardware) without the owner's approval.
- Promise dates. Gates, evidence, then the next phase.
