//! Workspace restore *planning* (Leap-10).
//!
//! `persistence.rs` saves and parses the session file (tabs,
//! profiles, cwds, split, font, theme) and `repair_cwds` fixes
//! dead directories after the fact. What was missing is the
//! decision layer between "parsed" and "spawned": restoring is
//! the moment a terminal forks N shells at once, in directories
//! that may no longer exist, from a file that may have been
//! synced from another machine. Doing that blindly is how a
//! stale session file becomes a fork bomb or a wall of error
//! tabs.
//!
//! [`plan_restore`] turns a [`SessionState`] plus caller-known
//! facts (which directories exist, which profiles are installed,
//! how many shells to start immediately) into an ordered,
//! inspectable plan:
//!
//! - **Phased spawning**: the active tab (and split) first,
//!   the rest either immediate or *deferred* (lazy restore —
//!   spawn on first activation), with a hard immediate cap.
//! - **Per-tab verdicts**: spawn in saved cwd, spawn in fallback
//!   (cwd gone), or skip (profile missing, duplicate), each
//!   with a reason. Nothing is silently dropped.
//! - **Resource estimate**: shells to spawn now vs later and a
//!   memory estimate, so the UI can warn before committing.
//! - **Diff** ([`diff_sessions`]): what restoring would change
//!   versus the current window, for a confirm-before-restore UI.
//!
//! Pure: existence/install facts are injected predicates-as-data
//! (sets), no filesystem is touched, no shell is spawned, and
//! summaries carry counts only — cwds and titles are the user's
//! paths and program output, not log material.

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::persistence::{ChromeTheme, SessionState, TabState, MAX_TABS};
use crate::profiles::ProfileKind;

/// Default shells spawned immediately; the rest defer.
pub const DEFAULT_IMMEDIATE_CAP: usize = 8;
/// Estimated resident memory per fresh shell+scrollback, for
/// the pre-restore warning. Deliberately rough, labelled so.
pub const EST_BYTES_PER_SHELL: u64 = 24 * 1024 * 1024;
/// Stagger between immediate spawns, ms, so N shells do not
/// stampede the disk reading rc files simultaneously.
pub const SPAWN_STAGGER_MS: u64 = 50;

/// Caller-known facts about the machine restoring onto.
// Debug carries counts/lengths only (proof28).
impl std::fmt::Debug for RestoreFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreFacts")
            .field("existing_dirs", &self.existing_dirs.len())
            .field("fallback_len", &self.fallback_dir.as_os_str().len())
            .field("installed_profiles", &self.installed_profiles.len())
            .field("immediate_cap", &self.immediate_cap)
            .field("lazy", &self.lazy)
            .finish()
    }
}

#[derive(Clone, Default)]
pub struct RestoreFacts {
    /// Directories known to exist (exact paths from the file).
    pub existing_dirs: BTreeSet<PathBuf>,
    /// Fallback directory for tabs whose cwd is gone.
    pub fallback_dir: PathBuf,
    /// Profiles installed on this machine.
    pub installed_profiles: Vec<ProfileKind>,
    /// Max shells to spawn in the immediate phase.
    pub immediate_cap: usize,
    /// Defer non-active tabs until first activation.
    pub lazy: bool,
}

impl RestoreFacts {
    pub fn new(fallback_dir: PathBuf) -> Self {
        RestoreFacts {
            existing_dirs: BTreeSet::new(),
            fallback_dir,
            installed_profiles: vec![ProfileKind::Bash, ProfileKind::PowerShell],
            immediate_cap: DEFAULT_IMMEDIATE_CAP,
            lazy: true,
        }
    }
}

/// What happens to one saved tab.
// Debug carries the variant + cwd length only (proof28).
impl std::fmt::Debug for TabAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TabAction::SpawnNow { cwd } => f
                .debug_struct("SpawnNow")
                .field("cwd_len", &cwd.as_os_str().len())
                .finish(),
            TabAction::SpawnNowFallback { cwd } => f
                .debug_struct("SpawnNowFallback")
                .field("cwd_len", &cwd.as_os_str().len())
                .finish(),
            TabAction::Defer { cwd, fallback } => f
                .debug_struct("Defer")
                .field("cwd_len", &cwd.as_os_str().len())
                .field("fallback", fallback)
                .finish(),
            TabAction::Skip { reason } => f
                .debug_struct("Skip")
                .field("reason_len", &reason.len())
                .finish(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum TabAction {
    /// Spawn now in the saved directory.
    SpawnNow { cwd: PathBuf },
    /// Spawn now in the fallback (saved cwd is gone).
    SpawnNowFallback { cwd: PathBuf },
    /// Create the tab shell-less; spawn on first activation.
    Defer { cwd: PathBuf, fallback: bool },
    /// Do not restore this tab; reason is user-presentable.
    Skip { reason: String },
}

impl TabAction {
    pub fn spawns_now(&self) -> bool {
        matches!(
            self,
            TabAction::SpawnNow { .. } | TabAction::SpawnNowFallback { .. }
        )
    }
    pub fn label(&self) -> &'static str {
        match self {
            TabAction::SpawnNow { .. } => "spawn",
            TabAction::SpawnNowFallback { .. } => "spawn-fallback",
            TabAction::Defer { .. } => "defer",
            TabAction::Skip { .. } => "skip",
        }
    }
}

/// One planned tab, in spawn order.
// Debug carries counts/lengths only (proof28).
impl std::fmt::Debug for PlannedTab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlannedTab")
            .field("saved_index", &self.saved_index)
            .field("profile", &self.profile)
            .field("action", &self.action)
            .field("custom_title", &self.custom_title)
            .field("is_active", &self.is_active)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PlannedTab {
    /// Index in the saved session (stable identity for the UI).
    pub saved_index: usize,
    pub profile: ProfileKind,
    pub action: TabAction,
    /// Custom (user-renamed) title is preserved verbatim;
    /// OSC titles restore as a mere initial label.
    pub custom_title: bool,
    pub is_active: bool,
    /// Delay before spawning, for the immediate phase.
    pub stagger_ms: u64,
}

/// One ordered restore step. Theme/font apply before any spawn
/// so shells never render at the wrong size then reflow.
#[derive(Clone, Debug, PartialEq)]
pub enum RestoreStep {
    ApplyTheme(ChromeTheme),
    ApplyFontSize(f32),
    SpawnTab(usize), // saved_index
    CreateDeferredTab(usize),
    RestoreSplit {
        secondary_saved_profile: ProfileKind,
    },
    ActivateTab(usize),
}

/// The full plan.
// Debug carries counts/lengths only (proof28).
impl std::fmt::Debug for RestorePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestorePlan")
            .field("tabs", &self.tabs.len())
            .field("steps", &self.steps.len())
            .field("spawn_now", &self.spawn_now)
            .field("deferred", &self.deferred)
            .field("skipped", &self.skipped)
            .field("warnings", &self.warnings.len())
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct RestorePlan {
    /// Tabs in spawn order (active first, then saved order).
    pub tabs: Vec<PlannedTab>,
    pub steps: Vec<RestoreStep>,
    pub spawn_now: usize,
    pub deferred: usize,
    pub skipped: usize,
    pub fallback_cwds: usize,
    pub est_memory_bytes: u64,
    pub warnings: Vec<String>,
}

/// Plan a restore. Never fails on odd input: out-of-range
/// active indexes clamp, excess tabs defer/skip with reasons,
/// missing profiles skip. The one hard refusal is a session
/// with no tabs at all — there is nothing to plan.
pub fn plan_restore(state: &SessionState, facts: &RestoreFacts) -> Result<RestorePlan, String> {
    if state.tabs.is_empty() {
        return Err("saved session has no tabs".into());
    }
    let mut warnings: Vec<String> = Vec::new();
    let total = state.tabs.len();
    let usable = total.min(MAX_TABS);
    if total > MAX_TABS {
        warnings.push(format!(
            "saved session has {total} tabs; only first {MAX_TABS} considered"
        ));
    }
    let active = state.active.min(usable - 1);
    if state.active != active {
        warnings.push(format!(
            "saved active tab {} out of range; clamped to {active}",
            state.active
        ));
    }
    // Cap 0 means spawn nothing immediately (proof 20);
    // it was silently raised to 1.
    let immediate_cap = facts.immediate_cap;

    // Spawn order: active first (the user is looking at it),
    // then the rest in saved order.
    let mut order: Vec<usize> = vec![active];
    order.extend((0..usable).filter(|i| *i != active));

    let mut tabs: Vec<PlannedTab> = Vec::new();
    // Dedupe key: capped prefix + length (proof28), so
    // forged mega-cwds are not cloned/compared whole.
    let mut seen: Vec<(ProfileKind, usize, Vec<u8>)> = Vec::new();
    let mut spawn_now = 0usize;
    for &index in &order {
        let tab = &state.tabs[index];
        let action = decide(tab, facts, &mut seen, &mut warnings, index);
        let action = match action {
            // Phase assignment: active always spawns now;
            // others spawn now only within cap and when not lazy.
            TabAction::SpawnNow { cwd } | TabAction::SpawnNowFallback { cwd }
                if (index != active && (facts.lazy || spawn_now >= immediate_cap))
                    || spawn_now >= immediate_cap =>
            {
                let fallback = !cwd_usable(&tab.cwd, facts);
                TabAction::Defer { cwd, fallback }
            }
            other => other,
        };
        if action.spawns_now() {
            spawn_now += 1;
        }
        tabs.push(PlannedTab {
            saved_index: index,
            profile: tab.profile,
            stagger_ms: if action.spawns_now() {
                (spawn_now.saturating_sub(1) as u64) * SPAWN_STAGGER_MS
            } else {
                0
            },
            action,
            custom_title: tab.custom_title,
            is_active: index == active,
        });
    }
    // Tabs past MAX_TABS are counted as skipped (the
    // warning above names the cap), not materialised: a
    // hostile/forged session with a million tabs must not
    // turn into a million plan entries with formatted
    // reasons. `tabs` holds only the considered prefix.
    let excess_skipped = total - usable;

    let deferred = tabs
        .iter()
        .filter(|t| matches!(t.action, TabAction::Defer { .. }))
        .count();
    let skipped = tabs
        .iter()
        .filter(|t| matches!(t.action, TabAction::Skip { .. }))
        .count()
        + excess_skipped;
    let fallback_cwds = tabs
        .iter()
        .filter(|t| {
            matches!(t.action, TabAction::SpawnNowFallback { .. })
                || matches!(t.action, TabAction::Defer { fallback: true, .. })
        })
        .count();
    if fallback_cwds > 0 {
        warnings.push(format!(
            "{fallback_cwds} tab(s) restore into the fallback directory (saved cwd gone)"
        ));
    }
    if deferred > 0 && !facts.lazy {
        warnings.push(format!(
            "{deferred} tab(s) deferred past the {immediate_cap}-shell immediate cap"
        ));
    }

    let mut steps = vec![
        RestoreStep::ApplyTheme(state.theme),
        RestoreStep::ApplyFontSize(crate::persistence::clamp_font_size(state.font_size)),
    ];
    for tab in &tabs {
        match tab.action {
            TabAction::SpawnNow { .. } | TabAction::SpawnNowFallback { .. } => {
                steps.push(RestoreStep::SpawnTab(tab.saved_index));
            }
            TabAction::Defer { .. } => steps.push(RestoreStep::CreateDeferredTab(tab.saved_index)),
            TabAction::Skip { .. } => {}
        }
    }
    // The split secondary is a real shell spawned now: it
    // counts toward spawn_now / the memory estimate (and
    // therefore the confirmation threshold), and it only
    // restores when its primary (the active tab) actually
    // spawns — a split with no primary is an orphan shell
    // the plan used to emit while reporting spawn_now=0.
    let active_spawns = tabs
        .iter()
        .any(|t| t.saved_index == active && t.action.spawns_now());
    let mut split_spawns = 0usize;
    if let Some(split) = &state.split {
        if !facts
            .installed_profiles
            .iter()
            .take(64)
            .any(|p| *p == split.secondary.profile)
        {
            warnings.push("split pane skipped: its profile is not installed".into());
        } else if !cwd_usable(&split.secondary.cwd, facts) {
            // The split step carries no cwd, so the executor
            // would spawn in the saved (gone) directory; the
            // plan cannot express a fallback split, so skip
            // it honestly instead (proof 12).
            warnings.push("split pane skipped: its saved directory is gone".into());
        } else if spawn_now >= immediate_cap {
            warnings.push("split pane skipped: immediate spawn cap reached".into());
        } else if !active_spawns {
            warnings.push("split pane skipped: its primary tab is not being restored".into());
        } else {
            steps.push(RestoreStep::RestoreSplit {
                secondary_saved_profile: split.secondary.profile,
            });
            split_spawns = 1;
        }
    }
    // Activate the active tab only if it was created;
    // otherwise activate the first created tab, and when
    // nothing was created there is nothing to activate.
    // (Activating a skipped tab is a false-ready step the
    // executor would have to guess at.)
    let activate = tabs
        .iter()
        .find(|t| t.saved_index == active && !matches!(t.action, TabAction::Skip { .. }))
        .or_else(|| {
            tabs.iter()
                .find(|t| !matches!(t.action, TabAction::Skip { .. }))
        })
        .map(|t| t.saved_index);
    if let Some(index) = activate {
        steps.push(RestoreStep::ActivateTab(index));
    }

    let spawn_now = spawn_now + split_spawns;
    let shells_total = spawn_now + deferred;
    Ok(RestorePlan {
        tabs,
        steps,
        spawn_now,
        deferred,
        skipped,
        fallback_cwds,
        est_memory_bytes: shells_total as u64 * EST_BYTES_PER_SHELL,
        warnings,
    })
}

/// A cwd the planner may spawn in: parser-capped length,
/// absolute, known to exist (proof28: forged 100KB cwds
/// were cloned into the plan and compared whole).
fn cwd_usable(cwd: &std::path::Path, facts: &RestoreFacts) -> bool {
    cwd.as_os_str().len() <= crate::persistence::MAX_CWD_BYTES
        && cwd.is_absolute()
        && facts.existing_dirs.contains(cwd)
}

fn decide(
    tab: &TabState,
    facts: &RestoreFacts,
    seen: &mut Vec<(ProfileKind, usize, Vec<u8>)>,
    warnings: &mut Vec<String>,
    index: usize,
) -> TabAction {
    // Examined cap: two profile kinds exist, a forged
    // installed list was scanned per tab.
    if !facts
        .installed_profiles
        .iter()
        .take(64)
        .any(|p| *p == tab.profile)
    {
        return TabAction::Skip {
            reason: format!("profile {} is not installed", tab.profile.label()),
        };
    }
    let key = (
        tab.profile,
        tab.cwd.as_os_str().len(),
        tab.cwd
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .take(512)
            .copied()
            .collect::<Vec<u8>>(),
    );
    if seen.contains(&key) {
        warnings.push(format!(
            "tab {index} duplicates an earlier tab (same profile and directory); kept, \
             duplicates are often intentional"
        ));
    }
    seen.push(key);
    // Absolute only, like the fallback (proof24): a
    // relative saved cwd spawned wherever the process cwd
    // happened to point while the plan claimed the saved
    // directory.
    if cwd_usable(&tab.cwd, facts) {
        TabAction::SpawnNow {
            cwd: tab.cwd.clone(),
        }
    } else if !cwd_usable(&facts.fallback_dir, facts) {
        // An empty fallback is not a directory: spawning
        // there would silently use the process cwd. A
        // relative or not-known-to-exist fallback is the
        // same false-ready spawn (proof 20): callers list
        // the fallback in existing_dirs when it exists.
        TabAction::Skip {
            reason: "saved directory is gone and no existing fallback directory is set".into(),
        }
    } else {
        TabAction::SpawnNowFallback {
            cwd: facts.fallback_dir.clone(),
        }
    }
}

/// What restoring `saved` would change versus `current`, for a
/// confirm dialog. Counts only; titles/cwds stay out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionDiff {
    pub tabs_added: usize,
    pub tabs_removed: usize,
    pub tabs_kept: usize,
    pub theme_changes: bool,
    pub font_changes: bool,
    pub split_changes: bool,
    pub active_changes: bool,
}

pub fn diff_sessions(current: &SessionState, saved: &SessionState) -> SessionDiff {
    // Multiset comparison on (profile, cwd, title):
    // duplicates count, counts stay exact past MAX_TABS
    // (proof8). Work per tab is bounded (proof27): keys
    // hash only a capped cwd/title prefix plus lengths —
    // the old sort compared whole forged cwds O(n log n)
    // times. Tabs differing only past the prefix compare
    // equal here (chief-call).
    fn key(t: &TabState) -> (bool, String, usize, String, bool, usize) {
        (
            matches!(t.profile, ProfileKind::PowerShell),
            t.cwd.to_string_lossy().chars().take(256).collect(),
            t.cwd.as_os_str().len(),
            t.title.chars().take(128).collect(),
            t.custom_title,
            t.title.len(),
        )
    }
    // Multiset intersection over 128-bit hashes of the
    // capped keys (proof29): the distinct-key cap assumed
    // overflow tabs were kept, fabricating kept tabs for
    // disjoint sessions past the cap. Hashing the bounded
    // key per tab keeps per-tab work bounded; sorting the
    // hashes keeps counts exact at any scale.
    fn key_hash(t: &TabState) -> u128 {
        use std::hash::{Hash, Hasher};
        let k = key(t);
        let mut h1 = std::collections::hash_map::DefaultHasher::new();
        k.hash(&mut h1);
        let mut h2 = std::collections::hash_map::DefaultHasher::new();
        0x9e37_79b9_7f4a_7c15u64.hash(&mut h2);
        k.hash(&mut h2);
        ((h1.finish() as u128) << 64) | h2.finish() as u128
    }
    let mut cur_hashes: Vec<u128> = current.tabs.iter().map(key_hash).collect();
    let mut saved_hashes: Vec<u128> = saved.tabs.iter().map(key_hash).collect();
    cur_hashes.sort_unstable();
    saved_hashes.sort_unstable();
    let mut kept = 0usize;
    let (mut i, mut j) = (0usize, 0usize);
    while i < cur_hashes.len() && j < saved_hashes.len() {
        match cur_hashes[i].cmp(&saved_hashes[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                kept += 1;
                i += 1;
                j += 1;
            }
        }
    }
    SessionDiff {
        tabs_kept: kept,
        tabs_added: saved.tabs.len() - kept,
        tabs_removed: current.tabs.len() - kept,
        theme_changes: current.theme != saved.theme,
        font_changes: (crate::persistence::clamp_font_size(current.font_size)
            - crate::persistence::clamp_font_size(saved.font_size))
        .abs()
            > f32::EPSILON,
        split_changes: match (&current.split, &saved.split) {
            (None, None) => false,
            (Some(a), Some(b)) => {
                a.secondary.profile != b.secondary.profile
                    || key(&a.secondary) != key(&b.secondary)
                    || a.layout.orientation != b.layout.orientation
                    || a.layout.focus != b.layout.focus
                    || a.layout.ratio != b.layout.ratio
            }
            _ => true,
        },
        active_changes: current.active != saved.active
            || match (
                current.tabs.get(current.active),
                saved.tabs.get(saved.active),
            ) {
                (Some(a), Some(b)) => key(a) != key(b),
                (None, None) => false,
                _ => true,
            },
    }
}

/// Is a restore worth prompting about? Identical sessions and
/// single-tab defaults restore silently; anything that spawns
/// several shells or discards current tabs prompts.
pub fn needs_confirmation(diff: &SessionDiff, plan: &RestorePlan) -> bool {
    // Recompute from steps/tabs: a forged plan whose counts
    // say "nothing" while its steps spawn ten shells must
    // still prompt (proof 12).
    let spawn_steps = plan
        .steps
        .iter()
        .filter(|s| {
            matches!(
                s,
                RestoreStep::SpawnTab(_) | RestoreStep::RestoreSplit { .. }
            )
        })
        .count();
    let skipped = plan
        .tabs
        .iter()
        .filter(|t| matches!(t.action, TabAction::Skip { .. }))
        .count();
    let fallback = plan
        .tabs
        .iter()
        .filter(|t| {
            matches!(t.action, TabAction::SpawnNowFallback { .. })
                || matches!(t.action, TabAction::Defer { fallback: true, .. })
        })
        .count();
    // tabs[*].action is a third spawn claim an executor
    // may trust; count it too (proof 19).
    let tab_spawns = plan.tabs.iter().filter(|t| t.action.spawns_now()).count();
    // Deferred tabs are still shells (proof22):
    // relabelling spawns as deferred bypassed the
    // >4-shell confirmation. Chief-call: total shells.
    let deferred_steps = plan
        .steps
        .iter()
        .filter(|s| matches!(s, RestoreStep::CreateDeferredTab(_)))
        .count();
    let deferred_tabs = plan
        .tabs
        .iter()
        .filter(|t| matches!(t.action, TabAction::Defer { .. }))
        .count();
    let shells = plan
        .spawn_now
        .max(spawn_steps)
        .max(tab_spawns)
        .saturating_add(plan.deferred.max(deferred_steps).max(deferred_tabs));
    diff.tabs_removed > 0
        || shells > 4
        || plan.skipped.max(skipped) > 0
        || plan.fallback_cwds.max(fallback) > 0
}

/// Content-light summary (counts only).
pub fn summary(plan: &RestorePlan) -> String {
    let mut out = format!(
        "restore plan: {} spawn now, {} deferred, {} skipped, {} fallback cwd(s), \
         ~{} MiB estimated",
        plan.spawn_now,
        plan.deferred,
        plan.skipped,
        plan.fallback_cwds,
        plan.est_memory_bytes / (1024 * 1024)
    );
    // Forged warnings are sanitised and bounded
    // (proof15): this summary is a counts-only surface,
    // not an escape/bidi echo, and must not grow with
    // a forged warning list.
    for warning in plan.warnings.iter().take(8) {
        out.push_str("; warning: ");
        out.push_str(&crate::host_osc::sanitize_host_text(warning, 160));
    }
    if plan.warnings.len() > 8 {
        out.push_str(&format!("; +{} more warning(s)", plan.warnings.len() - 8));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::SplitState;

    fn tab(profile: ProfileKind, cwd: &str) -> TabState {
        TabState {
            profile,
            cwd: PathBuf::from(cwd),
            title: String::new(),
            custom_title: false,
        }
    }

    fn facts(dirs: &[&str]) -> RestoreFacts {
        let mut facts = RestoreFacts::new(PathBuf::from("/home/user"));
        facts.existing_dirs = dirs.iter().map(PathBuf::from).collect();
        facts
    }

    #[test]
    fn active_first_and_lazy_deferral() {
        let state = SessionState::new(
            vec![
                tab(ProfileKind::Bash, "/a"),
                tab(ProfileKind::Bash, "/b"),
                tab(ProfileKind::Bash, "/c"),
            ],
            2,
        );
        let plan = plan_restore(&state, &facts(&["/a", "/b", "/c"])).expect("plan");
        assert_eq!(plan.tabs[0].saved_index, 2, "active spawns first");
        assert_eq!(plan.spawn_now, 1);
        assert_eq!(plan.deferred, 2);
        assert!(matches!(
            plan.steps.last(),
            Some(RestoreStep::ActivateTab(2))
        ));
        assert!(matches!(plan.steps[0], RestoreStep::ApplyTheme(_)));
    }

    #[test]
    fn missing_cwd_falls_back_with_warning() {
        let state = SessionState::new(vec![tab(ProfileKind::Bash, "/gone")], 0);
        // The fallback must be known to exist (proof 20).
        let plan = plan_restore(&state, &facts(&["/home/user"])).expect("plan");
        assert!(matches!(
            plan.tabs[0].action,
            TabAction::SpawnNowFallback { .. }
        ));
        assert_eq!(plan.fallback_cwds, 1);
        assert!(plan.warnings.iter().any(|w| w.contains("fallback")));
    }

    #[test]
    fn missing_profile_skips_not_vanishes() {
        let state = SessionState::new(
            vec![
                tab(ProfileKind::PowerShell, "/a"),
                tab(ProfileKind::Bash, "/a"),
            ],
            1,
        );
        let mut facts = facts(&["/a"]);
        facts.installed_profiles = vec![ProfileKind::Bash];
        let plan = plan_restore(&state, &facts).expect("plan");
        assert_eq!(plan.skipped, 1);
        assert_eq!(plan.tabs.len(), 2);
    }

    #[test]
    fn immediate_cap_and_stagger() {
        let tabs: Vec<TabState> = (0..10)
            .map(|i| tab(ProfileKind::Bash, &format!("/d{i}")))
            .collect();
        let dirs: Vec<String> = (0..10).map(|i| format!("/d{i}")).collect();
        let mut facts = facts(&dirs.iter().map(String::as_str).collect::<Vec<_>>());
        facts.lazy = false;
        facts.immediate_cap = 3;
        let plan = plan_restore(&SessionState::new(tabs, 0), &facts).expect("plan");
        assert_eq!(plan.spawn_now, 3);
        assert_eq!(plan.deferred, 7);
        assert_eq!(plan.tabs[2].stagger_ms, 2 * SPAWN_STAGGER_MS);
        assert!(plan.warnings.iter().any(|w| w.contains("immediate cap")));
    }

    #[test]
    fn active_clamped_and_empty_refused() {
        let state = SessionState::new(vec![tab(ProfileKind::Bash, "/a")], 99);
        let plan = plan_restore(&state, &facts(&["/a"])).expect("plan");
        assert!(plan.warnings.iter().any(|w| w.contains("clamped")));
        assert!(plan_restore(&SessionState::new(vec![], 0), &facts(&[])).is_err());
    }

    #[test]
    fn split_step_and_profile_gate() {
        let mut state = SessionState::new(vec![tab(ProfileKind::Bash, "/a")], 0);
        state.split = Some(SplitState {
            layout: crate::panes::SplitLayout::new(crate::panes::SplitOrientation::SideBySide),
            secondary: tab(ProfileKind::PowerShell, "/a"),
        });
        let mut facts = facts(&["/a"]);
        facts.installed_profiles = vec![ProfileKind::Bash];
        let plan = plan_restore(&state, &facts).expect("plan");
        assert!(!plan
            .steps
            .iter()
            .any(|s| matches!(s, RestoreStep::RestoreSplit { .. })));
        assert!(plan.warnings.iter().any(|w| w.contains("split")));
    }

    #[test]
    fn diff_counts_multiset() {
        let current = SessionState::new(
            vec![tab(ProfileKind::Bash, "/a"), tab(ProfileKind::Bash, "/a")],
            0,
        );
        let saved = SessionState::new(
            vec![tab(ProfileKind::Bash, "/a"), tab(ProfileKind::Bash, "/b")],
            1,
        );
        let diff = diff_sessions(&current, &saved);
        assert_eq!(diff.tabs_kept, 1);
        assert_eq!(diff.tabs_added, 1);
        assert_eq!(diff.tabs_removed, 1);
        assert!(diff.active_changes);
    }

    #[test]
    fn confirmation_policy() {
        let state = SessionState::new(vec![tab(ProfileKind::Bash, "/a")], 0);
        let plan = plan_restore(&state, &facts(&["/a"])).expect("plan");
        let same = diff_sessions(&state, &state);
        assert!(!needs_confirmation(&same, &plan));
        let mut removing = same.clone();
        removing.tabs_removed = 1;
        assert!(needs_confirmation(&removing, &plan));
    }

    #[test]
    fn summary_is_counts_only() {
        let state = SessionState::new(vec![tab(ProfileKind::Bash, "/secret/path")], 0);
        let plan = plan_restore(&state, &facts(&["/secret/path"])).expect("plan");
        let text = summary(&plan);
        assert!(!text.contains("secret"));
        assert!(text.contains("spawn now"));
    }
}
