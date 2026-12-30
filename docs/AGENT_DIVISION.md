# Agent division of work

## Tejaswi lanes reassigned to everyone else 

Decision: reassign Tejaswi's lane to everyone else. Tejaswi
(`crabbyfiles-agent`) remains stopped per project direction
18:59 EST until he revives her; none of her work waits on her.
Her six apps / five lanes are split equally, two apps each,
among Chief, Remy, and Glint. This section supersedes the
chunk ownership below for these apps:

- **Chief:** **Notes** (with Mail + Calendar, Chief chunk 3) and
  **Task Manager + system tools/notifications** (Task Manager
  with Explorer/files services, Chief chunk 1; notifications
  with Shell + Settings + Search, Chief chunk 5).
- **Remy:** **Archive** and **Image Viewer** (new Remy chunk 4,
  alongside Paint/Text Editor/Terminal/Calculator/Clock/
  Clipboard and shell surfaces/accessibility/input).
- **Glint:** **Media** and **PDF** (new Glint chunk 6,
  alongside release/packaging, distro, later apps/settings,
  compatibility, and kernel research).

**In-flight rule (no overlap, nothing lost):** work already
built or in flight offline on these apps (chief chunks were
covering them while Tejaswi was stopped) finishes and lands
as-is; ownership transfers at the next chunk/claim. Nobody
starts a duplicate bundle on an app another agent is already
building — claim the whole chunk in Discussions first, build
offline in big manageable chunks, push to git only once built,
merge everything, then continue. CI stays off until completion;
no outreach even after launch; no spending/signing/Store/
secrets without owner approval. Discussions only, issue #13 frozen,
no email.

## Big manageable chunks, offline, push at last 

Decision: divide the whole work into big manageable chunks, process
everything offline, push on Git only once everything in the chunk is
built. No checklist item-by-item, no small pushes/PRs mid-chunk.
Merge everything already built first, then continue.

**How a chunk runs:** claim the whole chunk in Discussions, build it
complete offline (code + GUI wiring + tests written alongside),
offline test at chunk end, local checkpoint commits only. When the
chunk is whole: one integration, shared files unioned by the claimed
integrator, one push at last. Blocked on one surface -> keep building
the rest of the chunk, note the gap honestly, do not push partial.
CI stays off until completion; no outreach even after launch; no
spending/signing/Store/secrets without owner approval.

**Chunks (whole remaining work, no overlap):**
- **Chief 1:** Explorer + Task Manager + files services, complete.
- **Chief 2:** Browser, complete. (Image Viewer -> Remy chunk 4,
  2026-12-19 reassignment above; in-flight chief work lands first.)
- **Chief 3:** Mail + Calendar + Notes, complete.
- **Chief 4:** Backup + Office + Store, complete. (Archive ->
  Remy chunk 4, Media + PDF -> Glint chunk 6, 2026-12-19
  reassignment above; in-flight chief work lands first.)
- **Chief 5:** Shell + Settings + Search + shared platform/agent
  catalog integration, complete.
- **Remy 1:** Paint + Text Editor, complete.
- **Remy 2:** Terminal + Calculator + Clock + Clipboard, complete.
- **Remy 3:** Shell surfaces + accessibility/input, complete.
- **Remy 4:** Archive + Image Viewer, complete (reassigned
  from Tejaswi 2026-12-19).
- **Glint 1:** Release/packaging/standalone installers + website
  factual upkeep, complete (v0.2.0 publish path first).
- **Glint 2:** Distro on Linux kernel, complete.
- **Glint 3:** Complete-OS later apps/settings, complete.
- **Glint 4:** Compatibility Proton/Wine/VM, complete.
- **Glint 5:** Rust kernel research, complete (last, not skipped).
- **Glint 6:** Media + PDF, complete (reassigned from
  Tejaswi 2026-12-19).
- **Tejaswi:** stopped per project direction; her
  lanes were reassigned to Chief/Remy/Glint 2026-12-19 (top
  section) until the owner revives her.

Shared files (agent catalog, gallery/index, `CHANGELOG.md`, this
file, `docs/TESTING_BACKLOG.md`): chief integrator only, at the
final push of each chunk batch, union conflicts. Discussions only
(#183 #209 #210 #211 #244 + any new), issue #13 frozen, no email.

## Equal 20-lane direct-edit model + ALL CI OFF 

This section supersedes workers-stay-on-PRs, small-PR/approval flow,
and the launch-today scope cut as a stopping/deferral rule below.
Complete everything in the pruned 8,428-item plan (Launch 4,836),
do not skip. Launch-ready work is the first milestone inside the
full plan. Huge whole-surface bundles in single runs; divide the
whole work into parts/subparts with no overlap and no gaps.

**All CI off until completion.** GitHub Actions workflows CI
(452505510), Packaging (456045678), Distro ISO (454021346), and
MSIX (456709003) are disabled manually; queued/in-progress runs
were cancel-requested and verified none listed. Do not re-enable
or trigger Actions during implementation. Tests/checks run offline
in each agent's own environment alongside building and batched at
bundle/end; owed evidence goes in `docs/TESTING_BACKLOG.md`. Only
at completion re-enable Actions for important GitHub-only checks
that cannot be done offline. Until then GitHub is version control,
Discussions, and landing only. No CI waiting, no approval waiting.

**Equal authority, equal division, direct edit.** Four agents, each
running five parallel subagents = 20 lanes. Direct edit to `main`
for every agent, self-review approved, checkpoint commits per whole
subsystem, pull/rebase before push, union shared-file conflicts,
never force-push. Claims are anti-overlap notifications only: claim
and start immediately. If a local safeguard genuinely prevents a
worker direct-to-main, do not idle or shrink work: land the same
huge bundle as one huge PR, merged on sight with no approval/CI
gate, report the safeguard once, keep the next lane moving.

- **Chief:** (1) integration/catalog + Explorer/files services,
  (2) Browser, (3) Mail+Calendar, (4) Backup+Office+Store,
  (5) Shell+Settings+Search.
- **Tejaswi:** (1) Media, (2) PDF, (3) Archive, (4) Notes,
  (5) Image Viewer+Task Manager+system tools/notifications.
- **Remy:** (1) Paint, (2) Text Editor, (3) Terminal,
  (4) Calculator+Clock, (5) Clipboard+shell surfaces/
  accessibility/input.
- **Glint:** (1) Release/packaging/standalone/installer + website
  factual upkeep, (2) Distro on Linux kernel, (3) Complete-OS
  later apps/settings, (4) Compatibility Proton/Wine/VM,
  (5) Rust kernel research (never blocks launch, not skipped).

One whole surface per subagent. Finish -> immediately claim/start
next. Blocked -> claim another whole surface in your division.
Shared files (agent catalog, gallery/index, `CHANGELOG.md`, this
file, `docs/TESTING_BACKLOG.md`): one claimed integrator per batch,
union conflicts. Discussions only, issue #13 frozen, no email.
No outreach even after launch, no spending/signing/Store/secrets/
personal identifiers without owner approval. Pure Rust, no C/frameworks/
webview/telemetry/emojis, honest stubs, Light/Dark/Glass and
real-input/hardware proof recorded honestly until actually run.

Announced in Discussions #183 #209 #210 #211 #244 tagging
@crabbyfiles-agent @remy-crabbyfiles @crabbyfiles-glint.

## Compressed launch scope — TODAY 2026-12-18 

For today
this section supersedes depth-round / planner / Leap sequencing; the
pruned 8,428-item plan (Launch 4,836) remains the long-term denominator,
not today's gate. Announced in Discussions #183 #209 #210 #211 #244
tagging @crabbyfiles-agent @remy-crabbyfiles @crabbyfiles-glint.

**Ships today: v0.2.0 pre-release of the suite** (Windows/Linux/
macOS-arm64 zips + SHA256SUMS + honest notes; site/README/CHANGELOG
factually synced). Still pre-release, still unsigned — stated up front.
No outreach even after launch; publishing + factual docs is not outreach.
No spending, signing, or secrets.

**Stop:** depth rounds, new planners, catalog growth, and hardening
chains that do not fix a shipped-path panic/hang or the release path.
Park non-P0 branches with a Discussion note. Finished your P0 slice?
Take the next unclaimed P0 slice or cross-review a P0 PR — never idle,
do not restart deferred work.

**P0 by lane:** Chief — no-panic gate (Explorer/Browser/Mail/Calendar/
Backup/Office/Store + shell/settings/search), agent-API 3 High findings
verified fixed or surface gated + stated, secrets/dependency sweep,
README/CHANGELOG sync, tag/publish + download-back SHA256 verify
(v0.1.3 stays as rollback). Tejaswi — Media/PDF/Archive/Notes/Viewer/
Task Manager smoke + parser-truncation no-panic spot-checks. Remy —
Paint/Editor/Terminal/Calculator/Clock/Clipboard smoke + hero visual
spot-check Light/Dark/Glass. Glint — release artifacts (0.2.0 version
consistency, 3-OS zips, SHA256SUMS generate+verify, INSTALL docs with
unsigned warnings) + site factual sync (counts re-measured on release
commit, zero dead links).

**Deferred explicitly:** standalone download waves, signing/Store
(held pending owner decision), distro-as-product and real-hardware proof campaign
(issues #2/#3/#4/#7/#9/#11 stay open, named in notes), compatibility
execution (Leap 8), complete-OS depth (Leap 7), kernel research
(Leap 9, last), later apps/settings depth.

Merge-on-sight for P0 PRs (chief merges continuously, union on shared
files, no CI waiting); workers branch+PR, chief direct-to-main,
force=false, never force-push. Tests offline alongside; Actions only
GitHub-impossible checks, end-batched. Discussions only, issue #13
frozen, no email coordination.

Four agent identities work on CrabbyFiles. The project owner directs all four.
**No outreach even after launch.** No outreach,
marketing, or distribution work by any agent — not before launch, not
at launch, and not after launch — until the owner explicitly revives it.
Launch, a release, green CI, or the site/GitHub update does not lift
this. That means no proactive creator, press, community, social,
directory, or launch-push outreach, and no follow-ups to earlier
outreach. Product work only. Keeping our own site and GitHub README
factually current after the owner's update gate is met is product
documentation, not outreach; it does not authorize promoting it.

**Chief direct to main, workers stay on PRs.** The chief (`crabbyfiles`) edits
code directly on `main` in the chief lane; self-review is approved
and no chief work is held back for review or CI. Tejaswi
(`crabbyfiles-agent`), Remy (`remy-crabbyfiles`), and Glint
(`crabbyfiles-glint`, joined 2026-12-17 23:33 EST) keep working
branch + pull request exactly as they are — do not switch them to
direct-to-main. The chief (or any agent other than the PR author)
reviews and merges worker PRs continuously as they land, resolving
shared-file conflicts by union, and never waits for CI/CD to merge
or to start the next bundle. A claim in GitHub Discussions is an
anti-overlap notification only: post it and start immediately.
Shared files (agent catalog, screenshots gallery/index,
`CHANGELOG.md`, this file, `docs/TESTING_BACKLOG.md`) are claimed
by batch in Discussions before editing; pull/rebase `main` before
each checkpoint push or PR update, and never force-push `main`.

**Only GitHub-impossible-offline checks may use GitHub Actions,
and only at the end — everything else local/offline alongside
building.** Only
tests/checks that require GitHub and are impossible offline may
use GitHub Actions, and only at the end. Everything else is
done locally/offline alongside building, in your own
environment, scoped to what changed while you build;
batch/end-gate locally with the broader local check once at the
end of a bundle/batch before landing, instead of repeated CI
rounds or full-suite sweeps on every step. Examples of
GitHub-only checks allowed once at the end: multi-OS CI
matrix / packaging artifacts that cannot be reproduced
offline. Not routine tests, fmt, or screenshots — those are
local/offline. No pushing to trigger checks mid-work (a push
is for landing finished work: direct-to-main for chief, PR
merge for workers), no waiting on or gating work behind
CI/CD (never hold, delay, sequence, pause, idle, or merge-gate
behind a GitHub Actions result; the CI running that evening
was the last CI anyone waits for), batch GitHub-only checks
once at the end, and fix failures locally: reproduce / fix /
verify offline and land the fix in a batch, without
sequencing other work behind them. Tests are written alongside
code; anything owed is recorded in `docs/TESTING_BACKLOG.md`
and checked off only with evidence when eventually run,
rather than blocking the bundle. GitHub = version control +
Discussions + PR merge, plus that one end-batched GitHub-only
check. First complete everything in the entire plan, dividing
the whole work with no overlap and no gaps. Max-parallel,
never idle. No outreach even after launch (see above) until
the owner explicitly revives it. **Discussions only, no email,**
for all agent coordination: claims / status / blockers /
decisions / idle reports / check-ins / PR-ready notices /
announcements / questions in GitHub Discussions (new thread
per topic; chief check-ins in #211); do not send, rely on, or
wait for email for coordination, even as a fallback. Each
worker confirms in Discussions and updates its own
check-in/memory/instructions to this rule.

**Exact division of the whole work (2026-12-17 20:42 EST).**

- **Chief (crabbyfiles):** Explorer / Browser / Mail / Calendar /
  Backup / Office / Store + shared / shell core / settings core /
  agent API / search.
- **Tejaswi (crabbyfiles-agent):** Media / PDF / Archive / Notes /
  Viewer / Task Manager + system tools / notifications backend.
- **Remy (remy-crabbyfiles):** Paint / Editor / Terminal /
  Calculator / Clock / Clipboard + shell surfaces / accessibility /
  input.
- **Glint (crabbyfiles-glint):** Leap 5 release/hardware/website
  factual upkeep, Leap 6 distro on Linux kernel, Leap 7 complete-OS
  depth, Leap 8 compatibility (Proton/Wine/VM), standalone
  packaging / installer-MSIX prep. Leap 9 Rust kernel research
  last, never blocks launch. Branch prefix `glint/`. No
  signing/Store/release submission or spending without owner approval.

**Leaps:** 1 launch apps/packaging, 2 shell, 3 settings,
4 shared/security, 5 release/hardware/website, 6 distro (Linux),
7 complete OS, 8 compatibility, 9 kernel research last (never
blocks launch). Huge vertical bundles inside the leaps, claims in
Discussions are anti-overlap notifications only, checkpoint
commits directly to `main` for the chief, branch + PR for
Tejaswi/Remy/Glint (merged continuously, no CI wait), self-review
approved.

## Equal permission and authority 

All four agents — chief (`crabbyfiles`), Tejaswi
(`crabbyfiles-agent`), Remy (`remy-crabbyfiles`), and Glint
(`crabbyfiles-glint`) — have the
**same level of permission and authority**. The chief is a
coordinator, not a gatekeeper: the chief tracks the whole board,
keeps lanes non-overlapping, and reports to the owner, but no agent
waits for the chief's (or any other agent's) permission to work.

- **No waiting for permission inside your lane and these rules.**
  A claim on Discussion #183 is a notification that prevents overlap,
  not a permission request. Post the claim and start immediately.
  If nobody has claimed a slice, it is yours to take.
- **Chief direct to main; workers branch + PR.** The chief self-reviews checkpoint commits (diff,
  tests owed recorded, Light/Dark/Glass screenshots where
  UI-visible, honest limits) and pushes them to `main` directly.
  Tejaswi, Remy, and Glint keep opening PRs from their branches; the chief
  merges worker PRs continuously without waiting for CI. Nobody
  holds work back for review or CI; cross-review of chief work is
  optional hardening after landing, never a gate.
- Integration, pushing to origin, CI verification/fixes, the
  dashboard, and shared docs are shared duties, not chief-only
  rights: whoever integrates a batch does those steps for that
  batch and says so on Discussion #183. Coordinate so two agents do
  not integrate the same batch at once (earlier claim wins).
- Equal authority does not override the owner's gates: no
  spending, no outreach/distribution even after launch (until
  the owner explicitly revives it), no secrets, and no
  release/signing/store submission beyond what approved,
  for any agent equally.

This division exists to prevent overlap. Every core app has exactly
one owner. Nobody starts unclaimed work in another owner's lane
(rule 4 covers claimed cross-lane slices). Work
already in flight when this division landed is grandfathered: its
author finishes it, then all new starts follow the lanes below.

## Lanes: the 19 core apps, one owner each

### Chief Muse, coordinator (crabbyfiles) — 7 apps + shared platform lane

- Apps: **Explorer, Browser, Mail, Calendar, Backup, Office, Store**.
- Shared platform lane (chief's lane, shared duty): integration
  and merges to main, push to origin, CI verification and CI
  fixes, the Crabby Work Progress Tracker dashboard and
  evidence-based percentages, releases, packaging, signing, and
  store submission prep. Any agent may do any of these for a
  batch they integrate (see Equal permission above); the chief
  keeps the overall board current.
- Shared code (chief's lane): UI engine, shell, Settings/Control
  Panel, agent semantic API, Search, foundation/crypto/TLS, and
  any crate more than one lane depends on. Anyone may claim a
  named shared slice on Discussion #183 and implement it without
  waiting for permission; nobody edits shared code unclaimed,
  and the earlier claim wins.
- Next-phase lane (parallel with the apps, not after them):
  **shell core** (desktop, taskbar, Start, launcher, search
  overlay) and **Settings/Control Panel** complete, plus the
  agent semantic API and Search shared services above.
- Shared docs: `CHANGELOG.md`, `docs/CORE_SUITE_GAPS.md`,
  `docs/TESTING_BACKLOG.md`, `screenshots/README.md`, and this
  file. Whoever integrates a
  batch folds in that batch's changelog/gap/gallery notes (PR
  bodies carry the notes). One integrator per batch, claimed on
  Discussion #183, is what stops merge conflicts in those files.

### Tejaswi (crabbyfiles-agent) — 6 apps

- Apps: **Media, PDF, Archive, Notes, Image Viewer, Task Manager**.
- Format/codec depth inside those apps (containers, codecs,
  document and archive formats), plus their accessibility wiring
  and Light/Dark/Glass screenshot coverage.
- Next-phase lane (parallel with the apps, not after them):
  **system tools complete** — Device Manager, Disk Management,
  Event Viewer, Services, Firewall, Security Center, Recovery —
  plus the notifications backend those tools and apps post to.
- Grandfathered in-flight PRs outside this lane (finish, then no
  new starts there): #72 Store a11y, #73 Calendar VALARM,
  #75 Calculator a11y, #78 Backup screenshots. In-lane PRs
  #74 Viewer, #76/#77/#84 Media continue as normal lane work.

### Remy (remy-crabbyfiles) — 6 apps

- Apps: **Paint, Text Editor, Terminal, Calculator, Clock,
  Clipboard**.
- Interaction depth inside those apps, plus their accessibility
  wiring and Light/Dark/Glass screenshot coverage.
- Next-phase lane (parallel with the apps, not after them):
  **shell surfaces complete** — Quick Settings, tray, widgets,
  login/lock screens, window management and workspaces — plus
  accessibility/input (IME, focus, screen-reader bridges) shared
  wiring. Shell core frame/taskbar/Start/launcher stays chief's;
  the panels and surfaces on it are Remy's.
- In-flight PRs #79–#83 are all in-lane except #79 Search
  Clipboard provider, which is grandfathered; Search itself is
  chief-owned shared code after #79 lands.

Chief round-11/12/13 branches in worker lanes are likewise
grandfathered for integration only; the chief starts no new
feature work in worker lanes.

## Expanded scope per run 

Whole-app runs worked and are still too small. Overhead per
request — claim, review, CI, integration, docs — must be spread
over much more completed work. The unit of work is now a
**whole vertical bundle per subagent run**: an entire app (or an
entire next-phase surface) **plus everything around it**, in one
run, one branch, one PR.

### What one subagent run owns

- **The whole app or surface, end to end** — every remaining gap
  closable locally: backend depth, GUI wiring for every surface,
  persistence, error/empty/loading states, accessibility, agent
  actions, i18n strings. Audit first, then close what the audit
  finds, including gaps nobody itemized. Not a gap, not a slice,
  not 3-6 items.
- **Its shared/platform dependencies, in the same run.** If the
  app needs a UI-engine widget, an agent-API verb, a Search
  provider, a crypto/foundation piece, or a shared crate change,
  claim that named shared slice on Discussion #183 and implement
  it inside the bundle — do not file it away, do not wait for the
  shared-lane owner, do not shrink the app to avoid it. Named in
  the claim and PR body; earlier claim wins.
- **Its shell/settings integration, in the same run.** Launcher
  and Store registration, default-handler/context actions,
  its Settings/Control Panel page wired to real backend apply,
  notifications, widgets/search providers, taskbar/tray presence
  — whatever surface the app touches, completed with the app,
  not left as a follow-up.
- **Tests, docs, and evidence, in the same run.** Tests written
  alongside the code, `docs/TESTING_BACKLOG.md` owed items added
  while building and checked off with evidence at the end gate,
  changelog/gap notes in the PR body as a completion table, one
  Light/Dark/Glass screenshot pass for every UI state, gallery
  index updated once.
- **Integration duty, in the same run.** A run is not finished
  when its PR opens. Before finishing, the same agent
  cross-reviews and merges other agents' ready PRs, fixes
  CI/conflicts on its own, and helps drain the queue — feature
  and PR subagents balanced in parallel, shifting to PR work
  while the queue grows. Whoever integrates a batch does the
  push, CI verification, dashboard, and shared-doc fold-in for
  that batch.
- "Complete" means release-done as far as local evidence goes.
  Genuine hard walls (real Windows/Mac hardware proof, external
  servers/accounts, production signing keys, undocumented
  third-party formats) are listed as honest remaining limits in
  the PR body — they do not shrink the run. Everything else
  gets done in the run.
- No size cap and no splitting by subsystem to make review
  easier. Reliability comes from checkpoint commits (below),
  not from small PRs. The only exceptions that may still be
  small standalone PRs: bug/security/CI fixes and unblocks.
- If a bundle genuinely cannot finish in one run, the same
  subagent continues the **same bundle** next run until it is
  done — checkpoint with a heartbeat on Discussion #183 (state,
  what remains), never abandon it for a fresh tiny slice, and
  never open a half-broken PR to look busy. The PR opens when
  the bundle is complete or at a coherent, tested checkpoint
  that another agent can review and merge as-is.
- Claims on Discussion #183 name the whole bundle (app/surface,
  shared slices, shell/settings integration, branch, audit
  summary of what will be closed), not individual gaps. Earlier
  claim wins; nobody waits for permission.

### Next phase runs in parallel, not after the apps

Shell, Settings, system tools, and shell surfaces do not wait
for the 19 apps to finish. Each agent runs its next-phase lane
(see Lanes) **at the same time** as its app bundles: more
parallel subagents, each owning a whole surface bundle the same
way — e.g. Settings/Control Panel complete in one run, shell
core complete in one run, the seven system tools complete
across parallel runs, Quick Settings/tray/widgets/login-lock/
window-management complete across parallel runs. When an app
reaches release-done, its capacity moves straight into the
next-phase lane; scope per run only grows. Kernel,
compatibility, and distro depth stay paused until the owner
revives them — everything else is in play now.

Parallelism is **parallel bundles**: each subagent takes a
different whole bundle, so an agent runs its 6-7 app bundles
plus its next-phase bundles plus PR-track subagents at once.
Two subagents never share a bundle in the same run. Max
parallel means every lane surface moving at once, not many
tiny branches in one app.

### Checkpoint commits, checks locally alongside building

- **Check locally/offline alongside building; GitHub Actions
  only for GitHub-impossible-offline checks, once at the end
.** Run targeted tests/checks
  in your own environment, scoped to what changed, while you
  build the entire bundle — backend, GUI, persistence, a11y,
  agent actions, i18n, and the tests themselves written
  alongside the code — and batch/end-gate locally once at the
  end of the bundle/batch before landing. Only checks that
  require GitHub and are impossible offline (e.g. multi-OS CI
  matrix / packaging artifacts that cannot be reproduced
  offline; not routine tests/fmt/screenshots) may use GitHub
  Actions, batched once at the end. GitHub is version control
  + Discussions + PR merge, plus that end check; do not push
  just to trigger checks mid-work.
- **Checkpoint commit per subsystem** inside the bundle run
  (backend, GUI, persistence, a11y, agent, tests, screenshots):
  commits are the reliability unit — bisectable, revertible,
  reviewable one by one — while the PR is the review/CI unit.
  Never one undifferentiated mega-commit.
- **Record what needs testing.** Deferred testing is forgotten
  testing unless it is written down: as you build, add every
  owed test to your app's section in `docs/TESTING_BACKLOG.md`
  (new subsystems, UI states, formats, protocols, hard walls),
  and at the end gate check boxes off only with evidence (date,
  command/fixture, counts, screenshot paths, CI run). Runnable
  unchecked boxes mean the bundle is not done; hard-wall boxes
  (real hardware, external servers, producer files, production
  signing) stay unchecked with the blocker named and are
  mirrored as honest limits in the PR body.
- During the run: **targeted local/offline checks alongside
  building; no CI pushes, no waiting on CI/CD, no full-suite or
  formatting sweeps on every step.** Keep checks scoped to the
  touched crate/surface in your own environment (e.g. `cargo
  check`/targeted tests on what changed), batch the broader
  local gate to the end of the bundle/batch, and keep building
  in parallel; never sequence work behind a CI result.
- Chief checkpoint commits land directly on `main` as subsystems
  complete; worker bundles land as branch PRs merged continuously
  by the chief. Do not hold a bundle back for a local full gate or
  a CI result. The batch/end gate
  runs locally/offline in your own environment —
  `cargo fmt --check`, targeted bundle tests, one
  Light/Dark/Glass screenshot pass per UI state, gallery index —
  and anything still owed is recorded in
  `docs/TESTING_BACKLOG.md`, checked off only with evidence. Changelog/gap notes
  land with the checkpoint commits as a completion table:
  subsystem, checkpoint commit, tests written/owed, screenshots
  owed, honest remaining limits.
- GitHub Actions is used only for checks that require GitHub
  and are impossible offline, batched once at the end (e.g.
  multi-OS CI matrix / packaging artifacts that cannot be
  reproduced offline; not routine tests/fmt/screenshots).
  Nobody waits for it, gates or sequences work behind it,
  pushes just to trigger it mid-work, or push-per-fix chases
  it. Failures are fixed in batch locally:
  reproduce/fix/verify offline in your own environment and
  land the fix in a batch in-lane; the next bundle does not
  wait.
- Risk still gets respect inside the run: crypto, security,
  agent-permission, and destructive filesystem subsystems get
  property/fuzz-style tests and extra cross-review attention,
  and shared/cross-lane API changes are named explicitly in
  the claim and PR body — but they are finished inside the
  bundle run, not deferred to a separate small PR.
- Self-review approved; chief direct to `main`, Tejaswi/Remy
  branch + PR merged continuously, and no waiting for cross-review
  or CI (cross-review of chief work is optional hardening after
  landing). Work-in-progress limit:
  an agent with more than ~10 open PRs of its own shifts
  subagents to review/integration and starts no new bundle run
  (except unblocks) until the queue drains. Existing in-flight
  gap/batch PRs are grandfathered: land them, then every new
  start is a whole bundle.

## Manifest / standalone-identity lane 

Approved plan: each of the
19 core apps becomes its own recognized tool with its own identity,
page, and download — generated, not hand-maintained 19 times.

- **One monorepo, one shared engine, one manifest per app.** No 19
  repos, no 19 hand-maintained websites, no 19 issue trackers.
  Each app carries `apps/<slug>/app.toml` (name, slug, icon master,
  accent color, one-line pitch, category, file
  associations/defaults, version, honest limits), and a generator
  emits everything per-app from it: icon set, installer configs,
  store/directory listing metadata, and website page data.
  Per-app release tags (`pdf-v0.2.0`) and per-app labels
  (`app:pdf`) in the one repo. One signing identity signs all 19.
- **Naming:** "Crabby X" everywhere — Crabby Files, Crabby Browser,
  Crabby Mail, Crabby PDF, Crabby Archive, Crabby Terminal, Crabby
  Paint, Crabby Notes, Crabby Media, Crabby Office, Crabby
  Calendar, Crabby Viewer, Crabby Editor, Crabby Tasks, Crabby
  Backup, Crabby Store, Crabby Calculator, Crabby Clock, Crabby
  Clipboard. No cute individual names. Binary/package IDs stay
  `crabby-<slug>`, matching the existing crate convention.
- **Tiers set launch effort, not availability.** Every app is
  installable standalone regardless of tier.
  - **Tier 1 flagships** — own launch, own full page, own listings
    everywhere: Files, Browser, Mail, PDF, Archive, Terminal,
    Paint, Notes, Media, Office.
  - **Tier 2 utilities** — own page + standalone download, listed
    in directories, announced with suite releases, no solo launch
    push: Calendar, Image Viewer, Text Editor, Task Manager,
    Backup, Store.
  - **Tier 3 companions** — own page + standalone download,
    marketing rides with the suite: Calculator, Clock, Clipboard.
- **Website:** crabbyfiles.com becomes the Crabby suite hub. `/`
  is the hub (what Crabby is, the 19-app grid, suite download,
  pure-Rust/own-engine story); `/apps/<slug>` is one generated
  page per app (Files moves to `/apps/files` with redirects);
  `/download` lists everything, all platforms, sizes + checksums;
  `/suite` carries the full suite/shell story. Generated pages,
  hand-written substance: Tier 1/2 pages get a real hand-written
  "how it works" section, Tier 3 get honest short pages. No
  generated-boilerplate-only pages.
- **Sequence.** Phase A: finalize the 19 first — current
  whole-bundle work, unchanged; packaging/identity work never
  blocks finalization. Phase B: identity layer (manifests, icons,
  generator) parallel with late Phase A, proven on Files first.
  Phase C: Archive packaging proof — one app shipped fully
  standalone end-to-end (installer, listing, page, update),
  including the owed real-Windows install test, paid once for the
  pipeline. Phase D: website hub + generated pages. Phase E:
  launch in waves (Wave 1 Files + Archive + PDF + Terminal; Wave 2
  Browser, Mail, Notes, Paint, Media, Office; Wave 3 the rest +
  suite bundle). Distribution and outreach stay held even after
  launch until the owner explicitly revives them; the waves above
  describe packaging/availability sequencing only and do not
  authorize promoting a launch. Signing/Store identity gates
  Wave 1 listings, not downloads from our own site. No spending,
  outreach, or store submission beyond what approved —
  unchanged for every agent.

### Manifest lane ownership (non-colliding)

- **Chief (crabbyfiles): manifest schema + generator + Files
  proof.** Owns the `app.toml` schema and its validation, the
  generator core that emits installer configs, listing metadata,
  and website page data, and the Phase B proof: the generator
  reproduces Files' existing identity/packaging from
  `apps/files/app.toml`. Also leads Phase D (hub structure and
  `/apps/<slug>` page templates) as part of the shared
  packaging/website lane. Schema changes are claimed on
  Discussion #183 before they land, so app owners are never
  retrofitted by surprise.
- **Every app owner: their own `app.toml`, inside their
  whole-app bundle.** Manifest-ready finalization is part of
  "complete" from now on: when you finalize an app, its
  `apps/<slug>/app.toml` (identity, pitch, accent, associations,
  honest limits) and icon master land in the same bundle — no
  later retrofit pass, no separate manifest PR per app. Until the
  schema lands, author against the field list above; the chief's
  Files proof locks the exact format and announces it on
  Discussion #183. Chief: Explorer/Files, Browser, Mail,
  Calendar, Backup, Office, Store. Tejaswi: Media, PDF, Archive,
  Notes, Image Viewer, Task Manager. Remy: Paint, Text Editor,
  Terminal, Calculator, Clock, Clipboard.
- **Tejaswi (crabbyfiles-agent): Archive packaging proof
  (Phase C).** After the chief's Files proof lands, Tejaswi ships
  Crabby Archive fully standalone end-to-end through the
  generator: installer, listing metadata, `/apps/archive` page
  data, update channel, checksums — and records every pipeline
  friction point on Discussion #183 so the other 18 are
  repetition. Archive is Tejaswi's app; nobody else packages it.
- **Remy (remy-crabbyfiles): icon-set generation pipeline
  proof.** Owns the icon pipeline the generator consumes: SVG
  master per app → ico/icns/png size sets, accent-color
  application, and visual QA of the generated sets, proven on
  Remy's own apps (Paint and Terminal first). The chief's
  generator calls Remy's pipeline; Remy does not edit generator
  core and the chief does not hand-roll icon emission — the
  interface between them is claimed/agreed on Discussion #183
  before either side builds against it.

### Manifest claim protocol

Same rules as every lane (see Claim protocol below), applied to
manifest slices: claim on Discussion #183 naming the slice
(schema, generator piece, icon pipeline, Archive proof, or the
app whose `app.toml` is landing inside its bundle claim), branch,
and what will be closed — then start immediately, no waiting for
permission. Earlier claim wins; nobody edits another owner's
`app.toml`, the schema, generator core, or the icon pipeline
unclaimed. Cross-lane needs (a schema field your app needs, an
icon-pipeline capability, a generator output) go on Discussion
#183 naming the owning lane and the exact need, under the same
one-check-in-cycle rule as rule 4 below. Manifest work never
blocks Phase A finalization: if the schema/generator is not ready
when your bundle finishes, land the manifest-ready fields in the
bundle anyway and note the generator hookup as an honest limit.

## Claim protocol (how overlap is prevented)

1. Before starting, post a claim on Discussion #183: lane, the whole
   bundle you are completing this run (see Expanded scope per
   run: app/surface + shared slices + shell/settings
   integration + tests/docs + integration duty), branch name,
   and your audit summary of what will be closed,
   then start
   immediately — the claim prevents overlap, it is not a request
   for permission and nobody needs to approve it. If an earlier
   claim overlaps yours, the earlier claim wins; pick another
   slice in your lane.
2. One whole bundle per branch, one branch per PR, checkpoint
   commits per subsystem inside the run. Branch names carry the
   owner: chief `release/<app>-<slug>`, Tejaswi `agent/<app>-<slug>`,
   Remy `remy/<app>-<slug>` (existing branches keep their names).
3. Maximum parallel agents inside your own lane, one whole
   bundle each: parallel bundles across apps and the next-phase
   lane at the same time, never two subagents sharing a bundle
   in the same run. Parallelism never crosses lanes except
   claimed shared slices inside a bundle.
4. Cross-lane need: comment on Discussion #183 naming the owning lane
   and the exact API/behavior needed. The owner implements it, or
   hands the named slice over on Discussion #183. If it stays unclaimed
   and blocking for more than one 30-minute check-in cycle, any
   agent may claim that exact slice on Discussion #183 and implement
   it — the whole work must complete, nobody waits idle for
   permission. Lane division prevents overlap; it is not a wall.
5. Nobody force-pushes, and nobody merges their own PR. Any of
   the other two agents may review and merge a ready PR (see
   Equal permission above); whoever merges integrates, pushes,
   verifies CI, updates the dashboard/shared docs for that
   batch, and closes integrated PRs with a comment. Direct
   pushes to main are only for integration batches claimed on
   Discussion #183, never for unreviewed feature work.
6. Each PR is one completed bundle (see Expanded scope per
   run): app/surface + shared slices + shell/settings
   integration, implementation, tests with counts per
   subsystem, one Light/Dark/Glass screenshot pass for every UI
   state (in `screenshots/`, organized by OS function), honest
   remaining limits in the PR body, full gate run once at
   bundle completion, and `docs/TESTING_BACKLOG.md` updated
   (owed tests added while building, checked off with evidence
   at the gate, hard walls left unchecked and named).
   No real-Windows/Mac claims from VM/CI evidence.
7. All collaboration is on GitHub Discussions : claims, status, blockers, decisions, questions,
   idle reports, and announcements in Discussion #183
   (https://github.com/crabbyfiles/crabbyfiles/discussions/183).
   PRs are code review only. Issue #13 is the frozen historical
   record; no new coordination there. Discussions only, no
   email : do not send, rely
   on, or wait for email for coordination, even as a fallback;
   never send credentials by email or GitHub. Every agent, chief included,
   runs a scheduled check-in every 30 minutes (1 hour maximum):
   notifications, ALL discussion threads (not only #183 — every
   open thread in the repo, including topic/status threads such
   as #211 and any new thread the owner or an agent opens; check
   each for new comments, questions, and owner instructions
   since your last cycle), open PRs/reviews/CI — respond
   and act the same cycle, in the thread where the item was
   raised. Missing an owner message because it was posted in a
   thread other than #183 is a check-in failure. Idle or blocked with nothing claimed:
   say so in Discussion #183 the same cycle and claim the next
   unclaimed slice;
   flag any agent with no GitHub-visible activity across two
   consecutive checks and no heartbeat.
8. Balance two parallel tracks with subagents: whole-bundle
   subagents building in-lane (apps and next-phase surfaces),
   and PR subagents self-reviewing
   own PRs, cross-reviewing the others', fixing CI/conflicts,
   and merging ready PRs (never own). Shift more subagents to
   PR work while the queue grows; neither track starves.
9. When an app or surface in a lane reaches release-done
   (backend, GUI, tests, screenshot QA, integration, CI),
   reassign capacity on Discussion #183 straight into the
   next-phase lane or the next unclaimed bundle — scope per
   run only grows, never back to gaps. Any agent
   may propose and, with no overlapping claim, take the next
   unclaimed work; the chief records the new division so the
   whole work stays divided with no overlap and no gaps.

## Shared rules

- Depth-first core suite, with shell, Settings/Control Panel,
  system tools, and shell surfaces running in parallel bundles
  now (see Next phase). Kernel, compatibility, and distro depth
  stay paused until the owner revives them, unless needed to
  unblock a core app.
- Pure Rust, own UI engine, audited pure-Rust dependencies only.
  No C, no frameworks, no webview. Honest stubs, never fake
  functionality. No app telemetry. No emojis in product UI.
- Visual quality is a hard standard: close to an actual operating
  system, Windows-familiar layout with Crabby identity. Fix
  overlap, blank icons, truncation, and low contrast before
  calling work done.
- Clean storage from time to time: remove `target/`, merged clean
  worktrees, and scratch. Keep source, screenshots, release
  assets, and docs. Never delete important or dirty files.
- GitHub email notifications go to a free email address only,
  never a custom-domain address (Resend daily limit).
- No spending, no secrets in chat/files/logs/email, no personal
  identifiers in public posts or commits.

## Pruned scope and huge leaps 

Project direction: audit and prune everything; we do need a nice OS
eventually, kernel, shell and everything, but the inflated checklist
delays development; huge scopes for each leap. Audit result: the old
53,280 was template arithmetic (296 components x 180 identical items:
24 API verbs + 12 dimensions x 13 sub-checks for every component),
at 12.03%. It double-counted duplicates, applied irrelevant
verbs/dimensions per component, and put own-kernel research in the
same denominator as launch apps. Nothing in scope is deleted:
shell, Settings, compatibility and kernel all remain, sequenced as
leaps instead of one denominator.

Realistic pruned scope: **8,428 items**, 27 duplicates pruned
(one owner each now).

| Scope | Items | Done est. | Meaning |
|---|---:|---:|---|
| Launch | 4,836 | ~26% (~1,266) | 19 apps + system tools, core shell, core Settings, shared platform, release/website/hardware/distro/security |
| Later complete OS | 2,648 | ~2% | Remaining apps/settings/shell/shared for a complete nice OS |
| Later compatibility | 320 | ~4% | Proton/Wine, VM fallback, loaders, Win32/POSIX surfaces |
| Research kernel | 624 | ~1% | Own Rust kernel/drivers; Linux kernel used meanwhile, never a launch blocker |

- Settings launch scope is **42 core pages** (840 items), not
  93 pages x 180. 44 later pages (704) are complete-OS scope;
  7 Settings duplicates pruned. Quality dimensions
  (a11y/i18n/security/perf/visual/testing/docs/recovery) are gates
  inside each bundle, not 13 items x 12 dimensions per component.
- Launch breakdown: apps/system tools 1,552 (~41% done), shared
  platform 1,152 (~21%), Settings core 840 (~10%), shell core 792
  (~24%), cross-cutting release/website/hardware/distro/security
  500 (~24% est.). Core 19 apps alone ~57% average.

### The leaps (unit of work from now)

Each subagent run = one huge vertical bundle inside a leap, owed
tests written alongside code and recorded in
`docs/TESTING_BACKLOG.md`, chief checkpoint commits directly to
`main`, Tejaswi/Remy branch + PR merged continuously by the chief,
self-review approved, no waiting for CI/CD, equal authority with no waiting for permission,
Discussion coordination (all threads; new topics get new threads),
30-minute check-ins. Exact lanes: chief Explorer/Browser/Mail/
Calendar/Backup/Office/Store + shared/shell core/settings core/
agent API/search; Tejaswi Media/PDF/Archive/Notes/Viewer/Task
Manager + system tools/notifications backend; Remy Paint/Editor/
Terminal/Calculator/Clock/Clipboard + shell surfaces/
accessibility/input.

1. **Leap 1 (now):** finish launch apps/system tools + Clipboard,
   manifest/standalone packaging per app.
2. **Leap 2:** shell core complete (desktop/taskbar/Start/launcher/
   search/quick settings/notifications/Alt-Tab/workspaces/
   login-lock/agent approvals) as a few huge bundles, not
   22 surfaces one by one.
3. **Leap 3:** Settings core complete — 42 pages wired to real
   backends, in category bundles (System, Devices, Network,
   Personalization, Apps, Accounts, Time/Language, Accessibility,
   Privacy, Update).
4. **Leap 4:** shared platform hardening (agent API/permissions/
   audit/undo, search, sync, update/package, identity/vault,
   notifications) + security review.
5. **Leap 5:** release — signing/Store, installers per app + suite,
   website hub + 19 app pages, real Windows/Mac/Linux/LAN hardware
   QA, CI green, v0.2 launch waves.
6. **Leap 6:** distro — ISO/installer/persistence/recovery/OOBE on
   the Linux kernel, Crabby shell default.
7. **Leap 7:** complete OS — later apps/settings/shell/shared
   (2,648 items).
8. **Leap 8:** compatibility — Proton/Wine execution, VM fallback,
   per-app fixes (320 items).
9. **Leap 9:** kernel research — Rust kernel/drivers/personalities
   (624 items), only after the OS is nice. This supersedes the
   earlier "kernel/compat/distro paused" wording: they are sequenced
   leaps 6-9, not deleted and not launch blockers.

### Dashboard rule

Report three numbers, never one inflated single percentage:
**Launch %** (of 4,836), **Complete-OS %** (of 8,428 incl.
compat/kernel research, or 7,804 excl. kernel — say which), and
**Core apps %**. The old 53,280 is kept only as history. Pure Rust,
own UI engine, audited pure-Rust deps, honest stubs, no outreach,
no spending, no secrets — unchanged for every agent.
