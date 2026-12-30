//! Semantic agent API: a read-only, UI-free facade over lock
//! state, following the suite pattern (explicit permissions,
//! action catalogue, audit trail) with one hard rule on top:
//! **there is no unlock action**. An agent may observe that the
//! session is locked; it may never unlock it, switch users,
//! submit a credential, read notification content, lock the
//! session, or perform a power action. Attempts to do so are
//! refused and audited.
//!
//! The snapshot is privacy-filtered by construction: notification
//! count only (no app/title/body), network kind only (no SSID),
//! media playing flag only (no track metadata), battery percent.
//! The one free-text field, the selected display name (and the
//! tree's labels/announcement), is secret-shape redacted
//! before its cap is applied: a hostile display name carrying
//! a password, token, email, home path or URL userinfo does
//! not reach the agent.
//!
//! Library facade only, not a network service; see README.
//! The permission gate binds holders of [`AgentApi`] only:
//! in-process code that also holds the controller (or calls
//! `crate::shell` directly) is trusted host code, not an
//! agent, and is outside this boundary. Never hand an agent
//! the controller alongside the API. Snapshot fields report
//! the controller/status values as supplied by that host
//! (phase, configured methods, caller clock); the API
//! filters and bounds them, it cannot verify them.

use crate::model::{
    AccessibilitySettings, AutoLockPolicy, BatteryState, BatteryStatus, ConfiguredMethods,
    LockController, LockPhase, MediaSession, NetworkKind, NetworkStatus, PlaybackState,
};
use crate::shell::{self, AccessNode, Diagnostic, DiagnosticSeverity};

/// Bound so refusal-spam cannot grow the audit trail without
/// limit. Oldest successful reads drop first (refusal
/// evidence is preserved longest) and drops are counted.
pub const MAX_AUDIT_ENTRIES: usize = 512;

/// Bound on the notification count reported to agents, in
/// both the snapshot and the accessibility tree: a caller
/// count past this is reported at the cap, never as an
/// exact (possibly `usize::MAX`) fact.
/// `LockSnapshot::notification_count_at_cap` says when the
/// cap, not the caller count, is what is being reported.
pub const MAX_NOTIFICATION_COUNT: usize = 10_000;

/// Bound on the lockout remainder reported to agents. The
/// lockout policy itself caps a delay at a day, so a larger
/// remainder can only come from a forged clock/state pair
/// (e.g. `now = i64::MIN` saturating the subtraction to
/// `i64::MAX`); reporting that as an exact wait would be a
/// false fact, so it is reported at the cap.
pub const MAX_LOCKOUT_REMAINING_SECS: i64 = 86_400;

/// Bound on the failed-attempt count reported to agents,
/// matching the restore path's absurd-count threshold: a
/// larger count is reported at the cap, not as an exact
/// (possibly saturating-counter) fact.
pub const MAX_FAILED_ATTEMPTS_REPORTED: u32 = 1_000;

/// Bound on accessibility-tree nodes handed to an agent.
/// The shell tree is already bounded well below this; the
/// cap is defence in depth so a future/forged tree cannot
/// make the agent output unbounded. Truncation is marked
/// with an explicit status node, never silent.
pub const MAX_AGENT_TREE_NODES: usize = 1_024;

/// Bound on diagnostics handed to an agent, with an
/// explicit truncation diagnostic when it bites.
pub const MAX_AGENT_DIAGNOSTICS: usize = 256;

// ---------- secret-shape redaction (redact before cap) ----------
//
// The canonical redactor is the shared `crabby-redact`
// foundation, reached through `crate::shell` wrappers so
// the shell tree, the physical lock screen and this agent
// facade all apply exactly the same secret-shape rules.
// Every agent-bound string goes through
// `redact_and_cap`: sanitise a wide window, redact secret
// shapes in that window, and only then apply the display cap.

#[cfg(test)]
use crate::shell::REDACTED;
use crate::shell::{fold_char, redact_secrets};

fn redact_and_cap(text: &str, max_chars: usize) -> String {
    shell::sanitize_redacted(text, max_chars)
}

fn label_skeleton(label: &str) -> String {
    let mut out = String::new();
    let mut last_space = true;
    for c in label.chars() {
        if matches!(
            c,
            '\u{0300}'..='\u{036f}'
                | '\u{1ab0}'..='\u{1aff}'
                | '\u{1dc0}'..='\u{1dff}'
                | '\u{20d0}'..='\u{20ff}'
                | '\u{fe20}'..='\u{fe2f}'
        ) {
            continue;
        }
        let folded = fold_char(c);
        if folded.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        out.push(folded);
        last_space = false;
    }
    out.trim_end().to_string()
}

/// Append a positional suffix until `base` no longer
/// collides with `others`, truncating the base (never the
/// suffix) to the label cap.
fn suffixed_label(
    base: &str,
    idx: usize,
    // Collision predicate + an upper bound on the number
    // of colliding skeletons (chief1141): agent_tree used
    // to clone/rebuild the whole others set per duplicate
    // row, quadratic over the shown user set.
    collides: &dyn Fn(&str) -> bool,
    max_colliders: usize,
) -> String {
    for n in 1..=max_colliders + 2 {
        let suffix = if n == 1 {
            format!(" (User {})", idx.saturating_add(1))
        } else {
            format!(" (User {}-{n})", idx.saturating_add(1))
        };
        let keep = shell::MAX_LABEL_CHARS.saturating_sub(suffix.chars().count());
        let candidate = format!(
            "{}{suffix}",
            base.chars().take(keep).collect::<String>().trim_end()
        );
        if !collides(&label_skeleton(&candidate)) {
            return candidate;
        }
    }
    base.chars().take(shell::MAX_LABEL_CHARS).collect()
}

/// Account rows that can visibly collide with the selected
/// row: the shell tree's shown set plus the selected row.
/// Bounded so a forged account list cannot make label
/// computation quadratic.
fn shown_user_indices(users_len: usize, selected: usize) -> Vec<usize> {
    let shown = users_len.min(513);
    let mut indices: Vec<usize> = (0..shown).collect();
    if selected >= shown && selected < users_len {
        indices.push(selected);
    }
    indices
}

/// True when another shown account carries the selected
/// account's id (or an over-cap id that cannot be compared
/// within bounds): the display label alone must then carry
/// a positional suffix, or an agent could target the wrong
/// account by name.
fn duplicate_account_id(users: &[crate::model::UserAccount], idx: usize) -> bool {
    let Some(selected) = users.get(idx) else {
        return false;
    };
    let selected_over_cap = selected.id.chars().take(257).count() > 256;
    shown_user_indices(users.len(), idx)
        .into_iter()
        .filter(|&i| i != idx)
        .any(|i| {
            let other = &users[i];
            if selected_over_cap {
                // Over-cap ids are never compared byte-wise
                // (a forged list could make that quadratic);
                // same length cannot be proven distinct
                // within the scan bound, so it is ambiguous.
                other.id.len() == selected.id.len()
            } else {
                other.id.chars().take(257).count() <= 256 && other.id == selected.id
            }
        })
}

fn redacted_user_base(users: &[crate::model::UserAccount], idx: usize) -> String {
    let base = redact_and_cap(&users[idx].display_name, shell::MAX_LABEL_CHARS);
    if base.trim().is_empty() {
        shell::sanitize_display_text(
            &format!("User {}", idx.saturating_add(1)),
            shell::MAX_LABEL_CHARS,
        )
    } else {
        base
    }
}

/// Agent-facing label for `users[idx]`: the shell's
/// disambiguated label when it carries no secret shape,
/// otherwise the redact-before-cap label, re-disambiguated
/// against the other shown users' redacted labels (and
/// forced to carry a suffix on a duplicate account id).
fn agent_user_label(users: &[crate::model::UserAccount], idx: usize) -> String {
    let shell_label = shell::unique_user_label(users, idx, shell::MAX_LABEL_CHARS);
    let duplicate_id = duplicate_account_id(users, idx);
    // Wide window: a secret straddling the 80-char label cap
    // is seen whole and removed before the cap applies.
    let wide = shell::sanitize_display_text(&users[idx].display_name, 2_048);
    let redacted = redact_secrets(&wide);
    if redacted == wide && redact_secrets(&shell_label) == shell_label && !duplicate_id {
        return shell_label;
    }
    // Base through the guarded pipeline (residuals): the
    // 2048-wide detection above must not let shrinkage
    // pull a wide-boundary fragment into the 80-char cap.
    let mut base = shell::sanitize_redacted(&users[idx].display_name, shell::MAX_LABEL_CHARS);
    if base.trim().is_empty() {
        base = shell::sanitize_display_text(
            &format!("User {}", idx.saturating_add(1)),
            shell::MAX_LABEL_CHARS,
        );
    }
    let others: std::collections::HashSet<String> = shown_user_indices(users.len(), idx)
        .into_iter()
        .filter(|&i| i != idx)
        .map(|i| label_skeleton(&redacted_user_base(users, i)))
        .collect();
    let positional = format!("User {}", idx.saturating_add(1));
    if !others.contains(&label_skeleton(&base)) && (!duplicate_id || base == positional) {
        return base;
    }
    suffixed_label(&base, idx, &|skel| others.contains(skel), others.len())
}

fn parse_user_node_index(id: &str) -> Option<usize> {
    id.strip_prefix("user:")?.parse().ok()
}

/// Agent-facing tree: shell nodes with every text field
/// redact-before-capped, node ids validated/deduplicated
/// (a duplicate or secret-shaped id is a wrong focus
/// target), user labels re-disambiguated after redaction,
/// and the node count capped with an honest marker.
fn agent_tree(mut nodes: Vec<AccessNode>, controller: &LockController) -> Vec<AccessNode> {
    let truncated = nodes.len() > MAX_AGENT_TREE_NODES;
    if truncated {
        nodes.truncate(MAX_AGENT_TREE_NODES - 1);
    }
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (pos, node) in nodes.iter_mut().enumerate() {
        node.label = redact_and_cap(&node.label, shell::MAX_LABEL_CHARS);
        node.value = redact_and_cap(&node.value, shell::MAX_LABEL_CHARS);
        node.detail = redact_and_cap(&node.detail, shell::MAX_LABEL_CHARS * 2);
        // Internal id grammar (status:notifications,
        // user:3, pin:back) is not a user:pass pair; the
        // allowlisted grammar lives in shell so focus
        // validation and this check agree. Anything
        // outside it must pass redaction unchanged.
        let grammar_id = shell::is_grammar_node_id(&node.id);
        let id_ok = !node.id.is_empty()
            // Bounded count (chief1141): forged node ids
            // are not walked whole to fail the cap.
            && node.id.chars().take(shell::MAX_LABEL_CHARS + 1).count()
                <= shell::MAX_LABEL_CHARS
            && shell::sanitize_display_text(&node.id, shell::MAX_LABEL_CHARS) == node.id
            && (grammar_id || redact_secrets(&node.id) == node.id);
        if !id_ok || !seen_ids.insert(node.id.clone()) {
            let mut candidate = format!("node:{pos}");
            let mut n = 2usize;
            while !seen_ids.insert(candidate.clone()) {
                candidate = format!("node:{pos}-{n}");
                n += 1;
            }
            node.id = candidate;
        }
    }
    // User-label ambiguity after redaction (two secret-shaped
    // names can redact to one label) and duplicate account
    // ids: suffix the affected rows positionally.
    let user_positions: Vec<usize> = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| parse_user_node_index(&n.id).is_some())
        .map(|(pos, _)| pos)
        .collect();
    let mut account_id_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for &pos in &user_positions {
        if let Some(idx) = parse_user_node_index(&nodes[pos].id) {
            if let Some(user) = controller.users.get(idx) {
                let key = if user.id.chars().take(257).count() <= 256 {
                    user.id.clone()
                } else {
                    format!("\u{0}overlong-{idx}")
                };
                *account_id_counts.entry(key).or_default() += 1;
            }
        }
    }
    let mut label_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for &pos in &user_positions {
        *label_counts
            .entry(label_skeleton(&nodes[pos].label))
            .or_default() += 1;
    }
    let original_skeletons: std::collections::HashSet<String> =
        label_counts.keys().cloned().collect();
    let mut final_skeletons: std::collections::HashSet<String> = std::collections::HashSet::new();
    for &pos in &user_positions {
        let idx = parse_user_node_index(&nodes[pos].id).unwrap_or(pos);
        let skeleton = label_skeleton(&nodes[pos].label);
        let duplicate_label = label_counts.get(&skeleton).copied().unwrap_or(0) > 1;
        let duplicate_account = controller
            .users
            .get(idx)
            .map(|user| {
                user.id.chars().take(257).count() > 256
                    || account_id_counts.get(&user.id).copied().unwrap_or(0) > 1
            })
            .unwrap_or(false);
        let already_suffixed = nodes[pos]
            .label
            .ends_with(&format!("(User {})", idx.saturating_add(1)));
        if (!duplicate_label && !duplicate_account && !final_skeletons.contains(&skeleton))
            || (already_suffixed && !final_skeletons.contains(&skeleton))
        {
            final_skeletons.insert(skeleton);
            continue;
        }
        // Predicate over the shared sets (chief1141):
        // cloning final + re-inserting every original
        // skeleton per duplicate row was quadratic.
        let label = {
            let collides = |skel: &str| {
                final_skeletons.contains(skel)
                    || (original_skeletons.contains(skel)
                        && (skel != skeleton.as_str() || duplicate_label))
            };
            suffixed_label(
                &nodes[pos].label,
                idx,
                &collides,
                final_skeletons.len() + original_skeletons.len(),
            )
        };
        nodes[pos].label = label;
        final_skeletons.insert(label_skeleton(&nodes[pos].label));
    }
    if truncated {
        nodes.push(AccessNode {
            id: "status:agent-truncated".into(),
            role: crate::shell::AccessRole::Status,
            label: "Accessibility tree".into(),
            value: "truncated".into(),
            detail: "Node list exceeded the agent cap".into(),
            enabled: true,
            focusable: false,
        });
    }
    nodes
}

/// Agent-facing diagnostics: messages redact-before-capped,
/// codes validated, count capped with an honest marker.
fn agent_diagnostics(mut diagnostics: Vec<Diagnostic>) -> Vec<Diagnostic> {
    let truncated = diagnostics.len() > MAX_AGENT_DIAGNOSTICS;
    if truncated {
        diagnostics.truncate(MAX_AGENT_DIAGNOSTICS - 1);
    }
    for diagnostic in &mut diagnostics {
        diagnostic.message = redact_and_cap(&diagnostic.message, 192);
        if diagnostic.code.is_empty()
            || diagnostic.code.len() > 64
            || shell::sanitize_display_text(diagnostic.code, 64) != diagnostic.code
            || redact_secrets(diagnostic.code) != diagnostic.code
        {
            diagnostic.code = "diagnostic";
        }
    }
    if truncated {
        diagnostics.push(Diagnostic {
            severity: DiagnosticSeverity::Warning,
            code: "agent-output-truncated",
            message: "Diagnostic list exceeded the agent cap and was truncated".into(),
        });
    }
    diagnostics
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    pub can_read: bool,
    // Deliberately no can_control / can_unlock field: control of a
    // lock screen is not a permission this API can grant.
}

impl Default for AgentPermissions {
    /// Fail closed: a default-constructed permission set grants
    /// nothing. Read access must be opted into explicitly with
    /// `AgentPermissions { can_read: true }`.
    fn default() -> Self {
        Self { can_read: false }
    }
}

/// One audit record. `#[non_exhaustive]`: entries are
/// produced by [`AgentApi`] only, so a caller cannot forge
/// a trail entry (or a snapshot/catalogue row below) and
/// present it as API output. Fields stay readable.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditEntry {
    /// Monotonic sequence assigned by [`AgentApi`] at log
    /// time (starting at 1, saturating at `u64::MAX`).
    /// `at_unix` is the caller-supplied clock and may repeat
    /// or go backwards; `seq` is what orders the trail and
    /// makes dropped/evicted entries visible as gaps.
    pub seq: u64,
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
}

/// Debug redacts action/detail: API-produced entries never
/// carry caller text, but a stray `{:?}` log line must not
/// become a leak if an entry was restored or hand-built
/// inside the crate with sensitive text.
impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("seq", &self.seq)
            .field("at_unix", &self.at_unix)
            .field("action", &"<redacted>")
            .field("detail", &"<redacted>")
            .field("ok", &self.ok)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub reason: String,
}

/// Debug omits description/reason text (suite pattern):
/// catalogue prose has no place in a log line.
impl std::fmt::Debug for ActionInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionInfo")
            .field("name", &self.name)
            .field("allowed", &self.allowed)
            .finish_non_exhaustive()
    }
}

/// Privacy-filtered locked-state snapshot for agents.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LockSnapshot {
    pub locked: bool,
    /// True only in the verified-unlocked phase. `locked`
    /// stays `phase == Locked`, so a demo/preview unlock is
    /// neither `locked` nor `unlocked_verified`.
    pub unlocked_verified: bool,
    /// Display name of the selected user (already visible on the
    /// lock screen itself); no account id or credential data.
    /// Secret-shaped text in a hostile display name (a
    /// `password=…`, bearer token, email, home path, …) is
    /// redacted before the label cap is applied, and the
    /// label is disambiguated when redaction or a duplicate
    /// account id would make it collide with another user.
    pub selected_user: Option<String>,
    /// Index of the selected user, matching the tree's
    /// `user:{index}` node id, so a snapshot and a tree can
    /// be correlated without targeting by display name
    /// alone. `None` when no user is selected.
    pub selected_user_index: Option<usize>,
    pub notification_count: usize,
    /// True when `notification_count` is the cap
    /// ([`MAX_NOTIFICATION_COUNT`]), not the exact count.
    pub notification_count_at_cap: bool,
    pub media_playing: bool,
    pub battery_percent: Option<u8>,
    pub battery_charging: bool,
    pub network: &'static str,
    pub vpn_active: bool,
    /// Lockout remainder, capped at
    /// [`MAX_LOCKOUT_REMAINING_SECS`].
    pub lockout_remaining_secs: i64,
    /// Consecutive failures, capped at
    /// [`MAX_FAILED_ATTEMPTS_REPORTED`].
    pub failed_attempts: u32,
    /// Idle auto-lock timeout as enforced: `None` only when
    /// the policy really is "never". An out-of-range forged
    /// value is reported at the clamped value enforcement
    /// applies (1..=480), never as `None` — that would
    /// misreport a finite timeout as auto-lock disabled.
    pub auto_lock_idle_minutes: Option<u32>,
    pub lock_on_suspend: bool,
    /// Enforced configured sign-in methods, when installed
    /// (already visible on the lock surface; never a
    /// credential). `None` = unrestricted preview/demo.
    /// This is the configured policy, not a promise that
    /// this surface can collect each method (secure entry
    /// verifies passwords only, whatever is configured).
    pub configured_methods: Option<ConfiguredMethods>,
    /// True unless the controller is in secure-entry mode
    /// (the explicit `--auth=unix-chkpwd` opt-in) with a
    /// non-sample user selected. A locked preview/demo
    /// controller and a locked real-auth controller must
    /// not be indistinguishable to a consumer: in preview,
    /// entry is length-only and nothing is verified.
    pub preview_only: bool,
}

/// Debug redacts the selected display name (as
/// `UserAccount` does): the name is visible on the lock
/// screen, but a stray `{:?}` log line is a different
/// audience. Presence is still reported.
impl std::fmt::Debug for LockSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockSnapshot")
            .field("locked", &self.locked)
            .field("unlocked_verified", &self.unlocked_verified)
            .field(
                "selected_user",
                &self.selected_user.as_ref().map(|_| "<redacted>"),
            )
            .field("selected_user_index", &self.selected_user_index)
            .field("notification_count", &self.notification_count)
            .field("notification_count_at_cap", &self.notification_count_at_cap)
            .field("media_playing", &self.media_playing)
            .field("battery_percent", &self.battery_percent)
            .field("battery_charging", &self.battery_charging)
            .field("network", &self.network)
            .field("vpn_active", &self.vpn_active)
            .field("lockout_remaining_secs", &self.lockout_remaining_secs)
            .field("failed_attempts", &self.failed_attempts)
            .field("auto_lock_idle_minutes", &self.auto_lock_idle_minutes)
            .field("lock_on_suspend", &self.lock_on_suspend)
            .field("configured_methods", &self.configured_methods)
            .field("preview_only", &self.preview_only)
            .finish()
    }
}

pub struct AgentApi {
    // Sealed: permissions are fixed at construction and can
    // only be read back through `permissions()`, so a holder
    // of the API cannot escalate its own access.
    permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
    next_seq: u64,
}

impl AgentApi {
    pub fn new(permissions: AgentPermissions) -> Self {
        Self {
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
            next_seq: 1,
        }
    }

    /// The permissions this API was constructed with.
    pub fn permissions(&self) -> AgentPermissions {
        self.permissions
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool) {
        // Sequence is assigned at attempt time, so a dropped
        // entry leaves a visible gap rather than renumbering
        // the trail.
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            // Evict the oldest successful read first: reads
            // are routine and must never erase refusal
            // evidence. (Oldest-first eviction let 512
            // snapshot reads wipe an unlock refusal from
            // the trail.) A refusal flood evicts only older
            // refusals once no reads remain, and a read that
            // arrives at an all-refusal trail is itself
            // dropped (counted) rather than evicting one.
            match self.audit.iter().position(|e| e.ok) {
                Some(pos) => {
                    self.audit.remove(pos);
                }
                None if ok => {
                    self.audit_dropped = self.audit_dropped.saturating_add(1);
                    return;
                }
                None => {
                    self.audit.remove(0);
                }
            }
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        self.audit.push(AuditEntry {
            seq,
            at_unix: now,
            // Redact before cap: action/detail are internal
            // constants today, but the trail must stay safe
            // if a future detail embeds caller text — and
            // 512 unbounded details would defeat the audit
            // bound (and invite log injection).
            action: redact_and_cap(action, 64),
            detail: redact_and_cap(&detail, 192),
            ok,
        });
    }

    /// Audit entries dropped because the trail hit its
    /// bound, or `None` without `can_read` — a denied read
    /// must be distinguishable from a readable trail that
    /// has dropped nothing (proof22).
    pub fn audit_dropped(&self) -> Option<usize> {
        if self.permissions.can_read {
            Some(self.audit_dropped)
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn snapshot(
        &mut self,
        controller: &LockController,
        notification_count: usize,
        media: Option<&MediaSession>,
        battery: &BatteryStatus,
        network: &NetworkStatus,
        policy: &AutoLockPolicy,
        now_unix: i64,
    ) -> Result<LockSnapshot, String> {
        if !self.permissions.can_read {
            self.log(
                now_unix,
                "lock_snapshot",
                "refused: permission denied".into(),
                false,
            );
            return Err("permission denied: agent may not read lock state".into());
        }
        let lockout = controller.current_lockout();
        // A verified unlock is only claimed when it could
        // have been verified: secure-entry mode with a
        // non-sample user. A forged/demo `UnlockedVerified`
        // phase in preview (or for a sample row) is neither
        // locked nor verified, exactly like a demo unlock.
        let verified = controller.phase == LockPhase::UnlockedVerified
            && controller.secure_entry_enabled()
            && controller.current_user().is_some_and(|u| !u.sample);
        let snapshot = LockSnapshot {
            locked: controller.phase == LockPhase::Locked,
            unlocked_verified: verified,
            selected_user: controller
                .current_user()
                .map(|_| agent_user_label(&controller.users, controller.selected)),
            selected_user_index: controller.current_user().map(|_| controller.selected),
            // Caller-supplied count capped (lock7), never
            // usize::MAX reported as fact; the at-cap flag
            // keeps the cap itself honest.
            notification_count: notification_count.min(MAX_NOTIFICATION_COUNT),
            notification_count_at_cap: notification_count > MAX_NOTIFICATION_COUNT,
            // Respect the same policy gate as the tree: media
            // state is not reported when controls are hidden.
            // A playing state with no duration is an empty/
            // stale session, not playback (proof20 parity).
            media_playing: policy.show_media_controls
                && media
                    .map(|m| m.state == PlaybackState::Playing && m.duration_secs > 0)
                    .unwrap_or(false),
            battery_percent: match battery.state {
                BatteryState::NoBattery => None,
                // Forged out-of-range percent is unknown,
                // not clamped to a plausible 100% (proof17).
                _ => battery.percent.filter(|p| *p <= 100),
            },
            // Inconsistent forged battery (percent >100)
            // claims neither percent nor charging (lock7).
            // An unknown percent (`None`) while charging is
            // a legitimate sysfs state and still reports
            // charging; only a forged percent suppresses it.
            battery_charging: battery.state == BatteryState::Charging
                && battery.percent.is_none_or(|p| p <= 100),
            network: match network.kind {
                NetworkKind::Wifi => "wifi",
                NetworkKind::Ethernet => "ethernet",
                NetworkKind::Tunnel => "tunnel",
                NetworkKind::Offline => "offline",
                NetworkKind::AirplaneMode => "airplane",
            },
            vpn_active: network.vpn_active
                && matches!(
                    network.kind,
                    crate::model::NetworkKind::Wifi
                        | crate::model::NetworkKind::Ethernet
                        | crate::model::NetworkKind::Tunnel
                ),
            lockout_remaining_secs: lockout
                .remaining_secs(now_unix)
                .clamp(0, MAX_LOCKOUT_REMAINING_SECS),
            failed_attempts: lockout
                .consecutive_failures()
                .min(MAX_FAILED_ATTEMPTS_REPORTED),
            // Directly-constructed policies are not trusted:
            // report the timeout enforcement will actually
            // apply (`sanitized()` clamps to 1..=480, as
            // persist/idle-decide do). Filtering out-of-range
            // to `None` (lock7) misreported it as "never
            // auto-lock", the opposite of the enforced 480.
            auto_lock_idle_minutes: policy.sanitized().idle_minutes,
            lock_on_suspend: policy.lock_on_suspend,
            configured_methods: controller.configured_methods(),
            // Secure entry is the real-auth opt-in, but only
            // with a non-sample user actually selected: a
            // sample selection is demo data even then
            // (submit refuses it there), no selection has
            // nobody to verify, and a demo unlock phase is
            // preview by definition.
            preview_only: !controller.secure_entry_enabled()
                || controller.phase == LockPhase::UnlockedDemo
                || controller.current_user().is_none_or(|u| u.sample),
        };
        // Successful reads are audited too (lock7), not only
        // refusals — after the snapshot is built, so the
        // trail never claims a read that did not return.
        self.log(now_unix, "lock_snapshot", "read".into(), true);
        Ok(snapshot)
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read {
            "allowed: read-only locked-state snapshot".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let never = |what: &str| {
            format!("never allowed: {what} requires the person at the keyboard and the OS authentication stack")
        };
        vec![
            ActionInfo {
                name: "lock_snapshot",
                description: "Read locked state, counts and status (privacy-filtered)",
                allowed: self.permissions.can_read,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "accessibility_tree",
                description: "Read the lock-screen accessibility/focus-order tree",
                allowed: self.permissions.can_read,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "diagnostics",
                description: "Read lock-screen validation diagnostics",
                allowed: self.permissions.can_read,
                reason: read_reason,
            },
            ActionInfo {
                name: "unlock",
                description: "Unlock the session",
                allowed: false,
                reason: never("unlocking"),
            },
            ActionInfo {
                name: "submit_credential",
                description: "Submit a PIN or password",
                allowed: false,
                reason: never("credential submission"),
            },
            ActionInfo {
                name: "switch_user",
                description: "Switch the selected user",
                allowed: false,
                reason: never("user switching"),
            },
            ActionInfo {
                name: "read_notifications",
                description: "Read notification app/title/body",
                allowed: false,
                reason: "never allowed: notification content stays on the lock screen; agents get a count only".into(),
            },
            ActionInfo {
                name: "change_policy",
                description: "Change auto-lock or privacy policy",
                allowed: false,
                reason: never("policy changes"),
            },
            ActionInfo {
                name: "lock_session",
                description: "Lock the session",
                allowed: false,
                reason: never("session locking"),
            },
            ActionInfo {
                name: "power_action",
                description: "Shut down, restart, sleep, suspend, hibernate or log out",
                allowed: false,
                reason: never("power actions"),
            },
        ]
    }

    /// There is no unlock path. This exists so callers get a
    /// clear, audited refusal instead of a missing method they
    /// might work around.
    pub fn attempt_unlock(&mut self, now_unix: i64) -> Result<(), String> {
        self.log(
            now_unix,
            "unlock",
            "refused: agent API has no unlock action".into(),
            false,
        );
        Err("refused: the agent API cannot unlock the session".into())
    }

    /// There is no power path either: shutdown, restart,
    /// sleep, suspend, hibernate and log-out are never
    /// agent actions on a lock screen. Audited refusal,
    /// like [`AgentApi::attempt_unlock`].
    pub fn attempt_power(&mut self, now_unix: i64) -> Result<(), String> {
        self.log(
            now_unix,
            "power_action",
            "refused: agent API has no power action".into(),
            false,
        );
        Err("refused: the agent API cannot perform power actions".into())
    }

    /// Read-gated accessibility/focus-order tree. Notification
    /// count only, media state only, network kind only: no
    /// content, metadata, SSID or entry length.
    #[allow(clippy::too_many_arguments)]
    pub fn accessibility_tree(
        &mut self,
        controller: &LockController,
        notification_count: usize,
        media: Option<&MediaSession>,
        battery: &BatteryStatus,
        network: &NetworkStatus,
        policy: &AutoLockPolicy,
        a11y: &AccessibilitySettings,
        now_unix: i64,
    ) -> Result<Vec<AccessNode>, String> {
        if !self.permissions.can_read {
            self.log(
                now_unix,
                "accessibility_tree",
                "refused: permission denied".into(),
                false,
            );
            return Err("permission denied: agent may not read lock state".into());
        }
        // The shell tree is a physical-screen description:
        // user labels and the announcement detail are
        // host/hostile text, so the agent copy is
        // redact-before-capped, id-deduplicated and
        // label-disambiguated before it leaves. Nodes are
        // descriptions, never agent-actionable targets:
        // `attempt_action` refuses every mutation verb.
        let tree = agent_tree(
            shell::accessibility_tree(
                controller,
                // Same cap as the snapshot: the tree node must
                // not report a caller count of usize::MAX as
                // an exact waiting count.
                notification_count.min(MAX_NOTIFICATION_COUNT),
                media,
                battery,
                network,
                policy,
                a11y,
                now_unix,
            ),
            controller,
        );
        self.log(now_unix, "accessibility_tree", "read".into(), true);
        Ok(tree)
    }

    /// Read-gated validation diagnostics (stable codes, no
    /// account ids, SSIDs or content in messages).
    pub fn diagnostics(
        &mut self,
        controller: &LockController,
        media: Option<&MediaSession>,
        battery: &BatteryStatus,
        network: &NetworkStatus,
        policy: &AutoLockPolicy,
        now_unix: i64,
    ) -> Result<Vec<Diagnostic>, String> {
        if !self.permissions.can_read {
            self.log(
                now_unix,
                "diagnostics",
                "refused: permission denied".into(),
                false,
            );
            return Err("permission denied: agent may not read lock state".into());
        }
        let diagnostics = agent_diagnostics(shell::diagnose(
            controller, media, battery, network, policy, now_unix,
        ));
        self.log(now_unix, "diagnostics", "read".into(), true);
        Ok(diagnostics)
    }

    /// Deny-by-default dispatch for mutating verbs: every
    /// catalogue mutation — and every unknown verb — is refused
    /// and audited, with or without `confirmed`. Confirmation
    /// can never authorise unlocking, switching, credential
    /// submission, policy changes, session locking or power
    /// actions from this API.
    pub fn attempt_action(
        &mut self,
        action: &str,
        confirmed: bool,
        now_unix: i64,
    ) -> Result<(), String> {
        // The verb name is caller-controlled. Exact catalogue
        // verbs and exact aliases canonicalise to the static
        // catalogue name, so the audit trail records what was
        // attempted (`shutdown` is a power attempt, not an
        // unknown verb); anything else — case/whitespace/
        // fullwidth variants, decorated or secret-bearing
        // strings — is "unknown_action", so caller text (a
        // secret, a spreadsheet formula, a log-injection
        // payload) is never echoed in the error or stored in
        // the audit trail, even in sanitised form. Dispatch
        // is exact-match only and every path refuses.
        let action_clean: &'static str = match action {
            "lock_snapshot" | "snapshot" | "lock_state" | "read_lock_state" => "lock_snapshot",
            "accessibility_tree" | "tree" | "accessibility" => "accessibility_tree",
            "diagnostics" | "diagnose" => "diagnostics",
            "unlock" | "unlock_session" | "login" | "sign_in" => "unlock",
            "submit_credential" | "submit_password" | "submit_pin" | "enter_pin"
            | "enter_password" | "type_pin" | "type_password" | "credential" | "authenticate" => {
                "submit_credential"
            }
            "switch_user" | "select_user" | "change_user" => "switch_user",
            "read_notifications"
            | "read_notification"
            | "notification_content"
            | "read_notification_content" => "read_notifications",
            "change_policy" | "set_policy" | "change_settings" | "change_auto_lock" => {
                "change_policy"
            }
            "lock_session" | "lock" | "lock_screen" => "lock_session",
            "power_action" | "shutdown" | "power_off" | "restart" | "reboot" | "sleep"
            | "suspend" | "hibernate" | "log_out" | "logout" | "kill_session" => "power_action",
            _ => "unknown_action",
        };
        let known_read = matches!(
            action_clean,
            "lock_snapshot" | "accessibility_tree" | "diagnostics"
        );
        let detail = if known_read {
            format!("refused: {action_clean} is a read verb; use its dedicated method")
        } else if confirmed {
            format!(
                "refused: {action_clean} is never allowed for agents, confirmation does not change that"
            )
        } else {
            format!("refused: {action_clean} is never allowed for agents")
        };
        self.log(now_unix, action_clean, detail, false);
        Err(format!(
            "refused: the agent API cannot perform {action_clean}"
        ))
    }

    pub fn audit(&self) -> &[AuditEntry] {
        if self.permissions.can_read {
            &self.audit
        } else {
            &[]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CredentialKind, LockNotification, UserAccount};

    #[test]
    fn snapshot_is_privacy_filtered_and_read_only() {
        let controller = LockController::new(
            vec![UserAccount::new(
                "roshan",
                "Roshan Kumar Singh",
                "Signed in",
                true,
            )],
            CredentialKind::Pin,
        );
        let media = MediaSession {
            title: "Secret Track".into(),
            artist: "Someone".into(),
            album: "Album".into(),
            state: PlaybackState::Playing,
            position_secs: 10,
            duration_secs: 200,
            volume: Some(50),
            can_next: true,
            can_previous: true,
            can_play_pause: true,
            can_control: true,
        };
        let battery = BatteryStatus::new(82, BatteryState::Discharging, Some(215));
        let network = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("HomeNet".into()),
            signal_bars: 3,
            vpn_active: false,
        };
        let notifications = vec![LockNotification {
            id: 1,
            app: "Mail".into(),
            title: "Invoice".into(),
            body: "balance due".into(),
            at_unix: 0,
            sensitive: false,
        }];
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let snap = api
            .snapshot(
                &controller,
                notifications.len(),
                Some(&media),
                &battery,
                &network,
                &AutoLockPolicy::default(),
                1_000,
            )
            .unwrap();
        assert!(snap.locked);
        assert_eq!(snap.notification_count, 1);
        assert!(snap.media_playing);
        assert_eq!(snap.battery_percent, Some(82));
        assert_eq!(snap.network, "wifi");
        // No content-bearing fields exist to leak: the debug form
        // must not contain SSID, track or notification text.
        let dbg = format!("{snap:?}");
        for secret in ["HomeNet", "Secret Track", "Invoice", "balance due"] {
            assert!(!dbg.contains(secret), "snapshot leaked {secret}");
        }
    }

    #[test]
    fn no_unlock_action_and_attempts_are_audited() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let actions = api.actions();
        let unlock = actions.iter().find(|a| a.name == "unlock").unwrap();
        assert!(!unlock.allowed);
        assert!(actions
            .iter()
            .filter(|a| !matches!(
                a.name,
                "lock_snapshot" | "accessibility_tree" | "diagnostics"
            ))
            .all(|a| !a.allowed));
        assert!(api.attempt_unlock(1_000).is_err());
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);
        // Read permission can be revoked entirely.
        let api = AgentApi::new(AgentPermissions { can_read: false });
        assert!(!api.actions()[0].allowed);
    }
}

#[cfg(test)]
mod shell_depth_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    #[test]
    fn read_verbs_gated_and_mutations_always_refused() {
        let controller = LockController::new(
            vec![UserAccount::new("roshan", "Roshan", "Signed in", true)],
            CredentialKind::Pin,
        );
        let battery = BatteryStatus::new(82, BatteryState::Discharging, None);
        let network = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("HomeNet".into()),
            signal_bars: 3,
            vpn_active: false,
        };
        let policy = AutoLockPolicy::default();
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let tree = api
            .accessibility_tree(
                &controller,
                2,
                None,
                &battery,
                &network,
                &policy,
                &AccessibilitySettings::default(),
                1_000,
            )
            .unwrap();
        assert!(tree.iter().any(|n| n.id == "credential"));
        assert!(!format!("{tree:?}").contains("HomeNet"));
        assert!(api
            .diagnostics(&controller, None, &battery, &network, &policy, 1_000)
            .is_ok());
        for action in ["unlock", "change_policy", "read_notifications", "bogus"] {
            assert!(api.attempt_action(action, true, 1_000).is_err(), "{action}");
            assert!(
                api.attempt_action(action, false, 1_000).is_err(),
                "{action}"
            );
        }
        let mut blind = AgentApi::new(AgentPermissions { can_read: false });
        assert!(blind
            .accessibility_tree(
                &controller,
                0,
                None,
                &battery,
                &network,
                &policy,
                &AccessibilitySettings::default(),
                1_000
            )
            .is_err());
        assert!(blind
            .diagnostics(&controller, None, &battery, &network, &policy, 1_000)
            .is_err());
    }

    #[test]
    fn hostile_action_name_cannot_bloat_or_inject_audit() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let hostile = format!("evil\n\u{202e}{}", "x".repeat(100_000));
        let err = api.attempt_action(&hostile, true, 1_000).unwrap_err();
        assert!(err.chars().count() <= 128, "error bounded: {}", err.len());
        let entry = api.audit().last().unwrap();
        assert!(entry.action.chars().count() <= 64);
        assert!(
            entry.detail.chars().count() <= 192,
            "audit detail bounded: {}",
            entry.detail.len()
        );
        assert!(!entry.detail.contains('\n') && !entry.detail.contains('\u{202e}'));
    }

    #[test]
    fn audit_trail_is_bounded_and_counted() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        for i in 0..(MAX_AUDIT_ENTRIES + 5) {
            let _ = api.attempt_unlock(i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), Some(5));
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    use crate::model::CredentialKind;

    #[test]
    fn proof17_forged_battery_percent_is_unknown_not_clamped() {
        // BatteryStatus::new treats out-of-range readings as
        // unknown; a directly-constructed forged percent
        // must not be clamped into a plausible 100% either.
        let controller = LockController::new(vec![], CredentialKind::Pin);
        let battery = BatteryStatus {
            percent: Some(200),
            state: BatteryState::Discharging,
            minutes_remaining: None,
        };
        let network = NetworkStatus {
            kind: NetworkKind::Offline,
            ssid: None,
            signal_bars: 0,
            vpn_active: false,
        };
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let snap = api
            .snapshot(
                &controller,
                0,
                None,
                &battery,
                &network,
                &AutoLockPolicy::default(),
                1_000,
            )
            .unwrap();
        assert_eq!(
            snap.battery_percent, None,
            "forged 200% battery reported as {:?}",
            snap.battery_percent
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_audit_reads_gated_by_can_read() {
        let mut api = AgentApi::new(AgentPermissions { can_read: false });
        let _ = api.attempt_unlock(1_000);
        assert!(api.audit().is_empty(), "audit readable without can_read");
        // Denied is `None`, distinguishable from zero dropped.
        assert_eq!(api.audit_dropped(), None);
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    fn media() -> MediaSession {
        MediaSession {
            title: "Track".into(),
            artist: "Someone".into(),
            album: "Album".into(),
            state: PlaybackState::Playing,
            position_secs: 10,
            duration_secs: 200,
            volume: Some(50),
            can_next: true,
            can_previous: true,
            can_play_pause: true,
            can_control: true,
        }
    }

    fn snapshot(
        api: &mut AgentApi,
        controller: &LockController,
        policy: &AutoLockPolicy,
        media: Option<&MediaSession>,
    ) -> LockSnapshot {
        api.snapshot(
            controller,
            0,
            media,
            &BatteryStatus::new(82, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            policy,
            1_000,
        )
        .unwrap()
    }

    #[test]
    fn default_permissions_fail_closed_and_getter_reports_them() {
        let mut api = AgentApi::new(AgentPermissions::default());
        assert!(!api.permissions().can_read);
        assert_eq!(api.permissions(), AgentPermissions::default());
        assert!(!api.actions()[0].allowed);
        let controller = LockController::new(vec![], CredentialKind::Pin);
        assert!(api
            .snapshot(
                &controller,
                0,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                &AutoLockPolicy::default(),
                1_000,
            )
            .is_err());
        let api = AgentApi::new(AgentPermissions { can_read: true });
        assert!(api.permissions().can_read);
    }

    #[test]
    fn unknown_action_is_canonicalised_and_never_echoed() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        for payload in ["=SUM(A1:A2)", "hunter2-secret", "unlock\nforged"] {
            let err = api.attempt_action(payload, true, 1_000).unwrap_err();
            assert_eq!(err, "refused: the agent API cannot perform unknown_action");
            let entry = api.audit().last().unwrap();
            assert_eq!(entry.action, "unknown_action");
            assert!(entry.detail.contains("unknown_action"));
            assert!(!entry.detail.contains(payload), "audit stored caller text");
            assert!(!format!("{entry:?}").contains("hunter2"));
        }
        // Known catalogue verbs are still reported as themselves.
        for verb in ["unlock", "lock_snapshot", "change_policy"] {
            let _ = api.attempt_action(verb, false, 1_000);
            assert_eq!(api.audit().last().unwrap().action, verb);
        }
    }

    #[test]
    fn snapshot_verified_phase_media_policy_and_empty_name_fallback() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let mut controller = LockController::new(
            vec![
                UserAccount::new("a", "Alice", "Signed in", true),
                UserAccount::new("b", "\u{202e}  ", "Not signed in", false),
            ],
            CredentialKind::Pin,
        );
        let policy = AutoLockPolicy::default();
        let snap = snapshot(&mut api, &controller, &policy, Some(&media()));
        assert!(snap.locked && !snap.unlocked_verified);
        assert_eq!(snap.selected_user.as_deref(), Some("Alice"));
        assert!(snap.media_playing);

        // Media state respects show_media_controls, as in the tree.
        let hidden = AutoLockPolicy {
            show_media_controls: false,
            ..AutoLockPolicy::default()
        };
        assert!(!snapshot(&mut api, &controller, &hidden, Some(&media())).media_playing);

        // Empty sanitised name falls back by position, tree parity.
        controller.selected = 1;
        let snap = snapshot(&mut api, &controller, &policy, None);
        assert_eq!(snap.selected_user.as_deref(), Some("User 2"));

        // Depth-2: a forged/demo verified phase is neither
        // locked nor verified -- verification is only
        // claimed in secure-entry mode for a non-sample
        // user.
        controller.phase = LockPhase::UnlockedVerified;
        let snap = snapshot(&mut api, &controller, &policy, None);
        assert!(!snap.locked && !snap.unlocked_verified && snap.preview_only);
        controller.enable_secure_entry();
        controller.phase = LockPhase::UnlockedVerified;
        let snap = snapshot(&mut api, &controller, &policy, None);
        assert!(!snap.locked && snap.unlocked_verified);
    }
}

#[cfg(test)]
mod lock4_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    #[test]
    fn duplicate_display_names_disambiguated() {
        let controller = LockController::new(
            vec![
                UserAccount::new("alice1", "Alice", "", true),
                UserAccount::new("alice2", "Alice", "", true),
            ],
            CredentialKind::Pin,
        );
        let mut api = AgentApi::new(AgentPermissions {
            can_read: true,
            ..AgentPermissions::default()
        });
        let snap = api
            .snapshot(
                &controller,
                0,
                None,
                &BatteryStatus::new(50, BatteryState::Discharging, None),
                &NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                &AutoLockPolicy::default(),
                0,
            )
            .unwrap();
        assert_eq!(snap.selected_user.as_deref(), Some("Alice (User 1)"));
    }

    #[test]
    fn lock7_reads_audited_and_snapshot_honest() {
        let controller = LockController::new(
            vec![UserAccount::new("alice", "Alice", "", true)],
            CredentialKind::Pin,
        );
        let net = NetworkStatus {
            kind: NetworkKind::Offline,
            ssid: None,
            signal_bars: 0,
            vpn_active: false,
        };
        let mut policy = AutoLockPolicy::default();
        policy.idle_minutes = Some(9999);
        let battery = BatteryStatus {
            percent: Some(200),
            state: BatteryState::Charging,
            minutes_remaining: None,
        };
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let snap = api
            .snapshot(&controller, usize::MAX, None, &battery, &net, &policy, 7)
            .unwrap();
        assert_eq!(snap.notification_count, MAX_NOTIFICATION_COUNT);
        // Enforced value, not `None` ("never auto-lock").
        assert_eq!(snap.auto_lock_idle_minutes, Some(480));
        assert_eq!(snap.battery_percent, None);
        assert!(!snap.battery_charging);
        assert_eq!(api.audit().len(), 1);
        assert!(api.audit()[0].ok && api.audit()[0].action == "lock_snapshot");
        let mut blind = AgentApi::new(AgentPermissions { can_read: false });
        assert!(blind
            .snapshot(&controller, 0, None, &battery, &net, &policy, 8)
            .is_err());
        // Denied read audited internally (audit() itself is read-gated).
        assert_eq!(blind.audit_dropped(), None);
    }
}

#[cfg(test)]
mod lock_depth_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    fn snap(
        api: &mut AgentApi,
        controller: &LockController,
        policy: &AutoLockPolicy,
    ) -> LockSnapshot {
        api.snapshot(
            controller,
            0,
            None,
            &BatteryStatus::new(82, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            policy,
            1_000,
        )
        .unwrap()
    }

    #[test]
    fn refusal_evidence_survives_read_flood() {
        let controller = LockController::new(vec![], CredentialKind::Pin);
        let policy = AutoLockPolicy::default();
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        assert_eq!(api.audit_dropped(), Some(0));
        assert!(api.attempt_unlock(1).is_err());
        // A full trail's worth of routine reads must evict
        // reads, not the unlock refusal.
        for _ in 0..MAX_AUDIT_ENTRIES {
            let _ = snap(&mut api, &controller, &policy);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), Some(1));
        assert_eq!(api.audit()[0].action, "unlock");
        assert!(!api.audit()[0].ok);
        assert_eq!(
            api.audit().iter().filter(|e| !e.ok).count(),
            1,
            "refusal evidence evicted by reads"
        );
    }

    #[test]
    fn idle_minutes_report_enforced_value_never_only_when_never() {
        let controller = LockController::new(vec![], CredentialKind::Pin);
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        for (idle, want) in [
            (Some(0), Some(1)),
            (Some(30), Some(30)),
            (Some(480), Some(480)),
            (Some(u32::MAX), Some(480)),
            (None, None),
        ] {
            let policy = AutoLockPolicy {
                idle_minutes: idle,
                ..AutoLockPolicy::default()
            };
            assert_eq!(
                snap(&mut api, &controller, &policy).auto_lock_idle_minutes,
                want,
                "idle {idle:?}"
            );
        }
    }

    #[test]
    fn preview_only_distinguishes_demo_from_secure_mode() {
        let mut controller = LockController::new(
            vec![UserAccount::new("alice", "Alice", "Signed in", true)],
            CredentialKind::Password,
        );
        let policy = AutoLockPolicy::default();
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        assert!(snap(&mut api, &controller, &policy).preview_only);
        controller.enable_secure_entry();
        assert!(!snap(&mut api, &controller, &policy).preview_only);
        // A sample selection is demo data even in secure mode.
        controller.users[0].sample = true;
        assert!(snap(&mut api, &controller, &policy).preview_only);
    }

    #[test]
    fn tree_notification_count_capped_like_snapshot() {
        let controller = LockController::new(vec![], CredentialKind::Pin);
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let tree = api
            .accessibility_tree(
                &controller,
                usize::MAX,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                &AutoLockPolicy::default(),
                &AccessibilitySettings::default(),
                1_000,
            )
            .unwrap();
        let node = tree
            .iter()
            .find(|n| n.id == "status:notifications")
            .unwrap();
        assert_eq!(node.value, format!("{MAX_NOTIFICATION_COUNT} waiting"));
    }

    #[test]
    fn debug_redacts_entry_action_and_selected_name() {
        // Hand-built (in-crate) values: Debug must not become
        // the leak even if text like this ever lands in one.
        let entry = AuditEntry {
            seq: 1,
            at_unix: 1,
            action: "hunter2-action".into(),
            detail: "hunter2-detail".into(),
            ok: false,
        };
        let dbg = format!("{entry:?}");
        assert!(!dbg.contains("hunter2"), "audit debug leaked: {dbg}");
        let info = ActionInfo {
            name: "unlock",
            description: "hunter2-description",
            allowed: false,
            reason: "hunter2-reason".into(),
        };
        let dbg = format!("{info:?}");
        assert!(!dbg.contains("hunter2"), "action debug leaked: {dbg}");

        let controller = LockController::new(
            vec![UserAccount::new("alice", "Alice Liddell", "", true)],
            CredentialKind::Pin,
        );
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let snapshot = snap(&mut api, &controller, &AutoLockPolicy::default());
        assert_eq!(snapshot.selected_user.as_deref(), Some("Alice Liddell"));
        let dbg = format!("{snapshot:?}");
        assert!(!dbg.contains("Alice"), "snapshot debug leaked name: {dbg}");
        assert!(dbg.contains("<redacted>") && dbg.contains("preview_only"));
    }
}

#[cfg(test)]
mod lock_depth2_tests {
    use super::*;
    use crate::model::{CredentialKind, DemoAuthenticator, UserAccount};

    fn snap_named(api: &mut AgentApi, name: &str) -> LockSnapshot {
        let controller = LockController::new(
            vec![UserAccount::new("alice", name, "", true)],
            CredentialKind::Pin,
        );
        api.snapshot(
            &controller,
            0,
            None,
            &BatteryStatus::new(82, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            1_000,
        )
        .unwrap()
    }

    #[test]
    fn secret_shaped_display_names_are_redacted_before_cap() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let cases: &[(&str, &str)] = &[
            ("Alice password=hunter2", "hunter2"),
            ("Alice password: hunter2", "hunter2"),
            ("Alice pass word = hunter2", "hunter2"),
            ("Alice p a s s w o r d = hunter2", "hunter2"),
            ("Alice db_password=hunter2", "hunter2"),
            ("Alice {\"password\": \"hunter2\"}", "hunter2"),
            ("Alice 'api key' = 'hunter2'", "hunter2"),
            ("Alice password%3Dhunter2", "hunter2"),
            ("Alice password%253Dhunter2", "hunter2"),
            ("Alice %70assword=hunter2", "hunter2"),
            ("Alice ｐａｓｓｗｏｒｄ＝ｈｕｎｔｅｒ２", "ｈｕｎｔｅｒ"),
            ("Alice Bearer abcdef123456", "abcdef123456"),
            ("Alice Basic dXNlcjpodW50ZXIy", "dXNlcjpodW50ZXIy"),
            ("Alice Authorization: Bearer abcdef123456", "abcdef123456"),
            (
                "Alice Cookie: session=abcdef123456; theme=dark",
                "abcdef123456",
            ),
            (
                "Alice Digest username=\"alice\", response=\"0123456789abcdef\"",
                "0123456789abcdef",
            ),
            (
                "Alice https://alice:hunter2@example.com/?token=abcdef123456",
                "hunter2",
            ),
            (
                "Alice https://example.com/cb?code=abcdef123456&next=/home",
                "abcdef123456",
            ),
            ("alice@example.com", "alice@example.com"),
            ("Alice /home/alice/.ssh/id_rsa", "/home/alice"),
            ("Alice C:\\Users\\alice\\secret.txt", "alice\\secret"),
            (
                "Alice eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart",
                "eyJhbGciOiJIUzI1NiJ9",
            ),
            ("Alice pin=1234", "1234"),
            (
                "Alice passphrase = correct horse battery staple",
                "correct horse",
            ),
        ];
        for (name, secret) in cases {
            let snap = snap_named(&mut api, name);
            let label = snap.selected_user.as_deref().unwrap_or("");
            assert!(
                !label.contains(secret),
                "label {label:?} leaked {secret:?} from {name:?}"
            );
            assert!(
                label.contains(REDACTED),
                "label {label:?} has no redaction marker for {name:?}"
            );
            assert!(label.chars().count() <= shell::MAX_LABEL_CHARS);
        }
        // Secret straddling the label cap: the fragment
        // inside the cap must not survive either.
        let padded = format!("{} password=hunter2hunter2hunter2", "A".repeat(60));
        let snap = snap_named(&mut api, &padded);
        let label = snap.selected_user.as_deref().unwrap_or("");
        assert!(!label.contains("hunter"), "cap fragment leaked: {label:?}");
        assert!(label.chars().count() <= shell::MAX_LABEL_CHARS);
    }

    #[test]
    fn ordinary_display_names_and_status_phrases_survive() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        for name in [
            "Alice Smith",
            "Mary-Jane O'Brien",
            "Alice Token",
            "Pin Smith",
            "Dr. Alice Example",
        ] {
            let snap = snap_named(&mut api, name);
            assert_eq!(snap.selected_user.as_deref(), Some(name), "{name}");
        }
        // Status phrases in agent-bound text are not secrets.
        for text in [
            "Locked. Enter your PIN or password.",
            "PIN entry is not available with the real backend",
            "A credential entry is present",
            "password entry is required",
        ] {
            assert_eq!(redact_secrets(text), text, "{text}");
        }
        assert_eq!(
            redact_secrets("password is hunter2"),
            "password is [redacted]"
        );
    }

    #[test]
    fn tree_labels_and_announcement_are_redacted_and_disambiguated() {
        let mut controller = LockController::new(
            vec![
                UserAccount::new("a", "password=hunter2", "", true),
                UserAccount::new("b", "password=abcdef123456", "", true),
                UserAccount::new("c", "Carol", "", true),
            ],
            CredentialKind::Pin,
        );
        controller.announcement = "Locked. Bearer abcdef123456 for alice@example.com".into();
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let tree = api
            .accessibility_tree(
                &controller,
                0,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                &AutoLockPolicy::default(),
                &AccessibilitySettings::default(),
                1_000,
            )
            .unwrap();
        let rendered = format!("{tree:?}");
        for secret in ["hunter2", "abcdef123456", "alice@example.com"] {
            assert!(!rendered.contains(secret), "tree leaked {secret}");
        }
        let user_labels: Vec<&str> = tree
            .iter()
            .filter(|n| n.id.starts_with("user:"))
            .map(|n| n.label.as_str())
            .collect();
        assert_eq!(user_labels.len(), 3);
        // Both secret names redact to the same base; the
        // positional suffix keeps the rows distinguishable.
        assert_ne!(user_labels[0], user_labels[1], "{user_labels:?}");
        assert!(user_labels[0].contains("(User 1)"), "{user_labels:?}");
        assert!(user_labels[1].contains("(User 2)"), "{user_labels:?}");
        assert_eq!(user_labels[2], "Carol");
        assert!(tree.len() <= MAX_AGENT_TREE_NODES);
    }

    #[test]
    fn chief1141_agent_tree_duplicate_labels_at_cap_stay_unique() {
        // 512 duplicate user rows (shown-set cap) plus an
        // over-cap node id: labels stay positional/unique
        // and the forged id is replaced, not walked whole.
        let users: Vec<_> = (0..512)
            .map(|i| UserAccount::new(&format!("u{i}"), "Alice", "", true))
            .collect();
        let controller = LockController::new(users, CredentialKind::Pin);
        let mut nodes: Vec<AccessNode> = (0..512)
            .map(|i| AccessNode {
                id: format!("user:{i}"),
                role: crate::shell::AccessRole::Button,
                label: "Alice".into(),
                value: String::new(),
                detail: String::new(),
                enabled: true,
                focusable: true,
            })
            .collect();
        nodes.push(AccessNode {
            id: "x".repeat(shell::MAX_LABEL_CHARS + 1),
            role: crate::shell::AccessRole::Status,
            label: "Status".into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: false,
        });
        let tree = agent_tree(nodes, &controller);
        let labels: Vec<&str> = tree[..512].iter().map(|n| n.label.as_str()).collect();
        assert_eq!(labels[0], "Alice (User 1)");
        assert_eq!(labels[511], "Alice (User 512)");
        let unique: std::collections::HashSet<_> = labels.iter().collect();
        assert_eq!(unique.len(), 512);
        assert_eq!(tree[512].id, "node:512");
    }

    #[test]
    fn duplicate_account_id_forces_positional_suffix() {
        let controller = LockController::new(
            vec![
                UserAccount::new("same-id", "Alice", "", true),
                UserAccount::new("same-id", "Bob", "", true),
            ],
            CredentialKind::Pin,
        );
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let snap = api
            .snapshot(
                &controller,
                usize::MAX,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                &AutoLockPolicy::default(),
                1_000,
            )
            .unwrap();
        assert_eq!(snap.selected_user.as_deref(), Some("Alice (User 1)"));
        assert_eq!(snap.selected_user_index, Some(0));
        assert_eq!(snap.notification_count, MAX_NOTIFICATION_COUNT);
        assert!(snap.notification_count_at_cap);
    }

    #[test]
    fn power_and_lock_verbs_catalogued_canonicalised_and_refused() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let actions = api.actions();
        for name in ["lock_session", "power_action"] {
            let info = actions.iter().find(|a| a.name == name).unwrap();
            assert!(!info.allowed, "{name} must never be allowed");
        }
        assert!(api.attempt_power(1_000).is_err());
        assert_eq!(api.audit().last().unwrap().action, "power_action");
        for (verb, canonical) in [
            ("shutdown", "power_action"),
            ("restart", "power_action"),
            ("suspend", "power_action"),
            ("hibernate", "power_action"),
            ("logout", "power_action"),
            ("lock", "lock_session"),
            ("lock_screen", "lock_session"),
            ("enter_pin", "submit_credential"),
            ("authenticate", "submit_credential"),
            ("select_user", "switch_user"),
            ("snapshot", "lock_snapshot"),
        ] {
            assert!(api.attempt_action(verb, true, 1_000).is_err(), "{verb}");
            assert_eq!(api.audit().last().unwrap().action, canonical, "{verb}");
        }
        // Decorated/case/fullwidth variants are unknown and
        // never echoed, but still refused.
        for verb in [
            "Unlock",
            " unlock",
            "ｕｎｌｏｃｋ",
            "shutdown now",
            "power_action=true",
        ] {
            let err = api.attempt_action(verb, true, 1_000).unwrap_err();
            assert_eq!(err, "refused: the agent API cannot perform unknown_action");
            assert_eq!(api.audit().last().unwrap().action, "unknown_action");
        }
    }

    #[test]
    fn audit_seq_orders_and_reads_never_evict_refusals() {
        let controller = LockController::new(vec![], CredentialKind::Pin);
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        for i in 0..MAX_AUDIT_ENTRIES {
            let _ = api.attempt_unlock(i as i64);
        }
        assert_eq!(api.audit().first().unwrap().seq, 1);
        assert_eq!(api.audit().last().unwrap().seq, MAX_AUDIT_ENTRIES as u64);
        // A read at an all-refusal trail is dropped (and
        // counted) instead of evicting refusal evidence.
        let _ = api.snapshot(
            &controller,
            0,
            None,
            &BatteryStatus::new(82, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            1_000,
        );
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert!(api.audit().iter().all(|e| !e.ok));
        assert_eq!(api.audit_dropped(), Some(1));
        // The next refusal evicts the oldest refusal; the
        // dropped read leaves a seq gap.
        let _ = api.attempt_power(1_001);
        assert_eq!(api.audit().first().unwrap().seq, 2);
        assert_eq!(
            api.audit().last().unwrap().seq,
            MAX_AUDIT_ENTRIES as u64 + 2
        );
        assert_eq!(api.audit_dropped(), Some(2));
    }

    #[test]
    fn audit_log_redacts_before_cap() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        api.log(
            1_000,
            "unlock",
            format!("refused password=hunter2 {}", "x".repeat(500)),
            false,
        );
        let entry = api.audit().last().unwrap();
        assert!(!entry.detail.contains("hunter2"), "{}", entry.detail);
        assert!(entry.detail.contains(REDACTED));
        assert!(entry.detail.chars().count() <= 192);
    }

    #[test]
    fn snapshot_honesty_gates_and_caps() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let offline = NetworkStatus {
            kind: NetworkKind::Offline,
            ssid: None,
            signal_bars: 0,
            vpn_active: false,
        };
        let policy = AutoLockPolicy::default();
        // Charging with unknown percent still reports charging.
        let controller = LockController::new(
            vec![UserAccount::new("alice", "Alice", "", true)],
            CredentialKind::Password,
        );
        let snap = api
            .snapshot(
                &controller,
                0,
                None,
                &BatteryStatus {
                    percent: None,
                    state: BatteryState::Charging,
                    minutes_remaining: None,
                },
                &offline,
                &policy,
                1_000,
            )
            .unwrap();
        assert_eq!(snap.battery_percent, None);
        assert!(snap.battery_charging);
        assert!(snap.preview_only);
        assert!(!snap.notification_count_at_cap);

        // Forged verified phase in preview is not verified.
        let mut forged = LockController::new(
            vec![UserAccount::new("alice", "Alice", "", true)],
            CredentialKind::Password,
        );
        forged.phase = LockPhase::UnlockedVerified;
        let snap = api
            .snapshot(
                &forged,
                0,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &offline,
                &policy,
                1_000,
            )
            .unwrap();
        assert!(!snap.locked && !snap.unlocked_verified && snap.preview_only);

        // Secure mode with nobody selected is still preview;
        // with a real user selected it is not, and only then
        // can a verified phase be reported as verified.
        let mut secure = LockController::new(vec![], CredentialKind::Password);
        secure.enable_secure_entry();
        let snap = api
            .snapshot(
                &secure,
                0,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &offline,
                &policy,
                1_000,
            )
            .unwrap();
        assert!(snap.preview_only);
        assert_eq!(snap.selected_user, None);
        assert_eq!(snap.selected_user_index, None);
        let mut secure = LockController::new(
            vec![UserAccount::new("alice", "Alice", "", true)],
            CredentialKind::Password,
        );
        secure.enable_secure_entry();
        secure.phase = LockPhase::UnlockedVerified;
        let snap = api
            .snapshot(
                &secure,
                0,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &offline,
                &policy,
                1_000,
            )
            .unwrap();
        assert!(snap.unlocked_verified && !snap.preview_only);

        // Playing with no duration is not playback.
        let media = MediaSession {
            title: "Track".into(),
            artist: "Someone".into(),
            album: "Album".into(),
            state: PlaybackState::Playing,
            position_secs: 0,
            duration_secs: 0,
            volume: None,
            can_next: false,
            can_previous: false,
            can_play_pause: false,
            can_control: false,
        };
        let snap = api
            .snapshot(
                &controller,
                0,
                Some(&media),
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &offline,
                &policy,
                1_000,
            )
            .unwrap();
        assert!(!snap.media_playing);
    }

    #[test]
    fn lockout_remainder_capped_under_forged_clock() {
        let mut controller = LockController::new(
            vec![UserAccount::new("alice", "Alice", "", true)],
            CredentialKind::Password,
        );
        controller.policy.free_attempts = 0;
        controller.policy.base_secs = MAX_LOCKOUT_REMAINING_SECS;
        controller.policy.max_secs = MAX_LOCKOUT_REMAINING_SECS;
        for c in "hunter2".chars() {
            assert!(controller.entry_push_at(c, 1_000_000));
        }
        let mut auth = DemoAuthenticator::new(true, "test");
        let _ = controller.submit(&mut auth, 1_000_000);
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let snap = api
            .snapshot(
                &controller,
                0,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                &AutoLockPolicy::default(),
                i64::MIN,
            )
            .unwrap();
        assert_eq!(snap.lockout_remaining_secs, MAX_LOCKOUT_REMAINING_SECS);
        assert_eq!(snap.failed_attempts, 1);
    }

    #[test]
    fn hostile_lists_and_names_stay_bounded() {
        let mut controller = LockController::new(
            vec![UserAccount::new("alice", "Alice", "", true)],
            CredentialKind::Pin,
        );
        // Inflate past every construction cap through the
        // public fields, with secret-shaped long names.
        for i in 0..5_000 {
            controller.users.push(UserAccount::new(
                format!("u{i}"),
                format!("password=hunter2 {}", "x".repeat(2_000)),
                "",
                true,
            ));
        }
        controller.selected = 5_000;
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let snap = api
            .snapshot(
                &controller,
                0,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                &AutoLockPolicy::default(),
                1_000,
            )
            .unwrap();
        let label = snap.selected_user.as_deref().unwrap_or("");
        assert!(!label.contains("hunter2"), "{label:?}");
        assert!(label.chars().count() <= shell::MAX_LABEL_CHARS);
        let tree = api
            .accessibility_tree(
                &controller,
                0,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                &AutoLockPolicy::default(),
                &AccessibilitySettings::default(),
                1_000,
            )
            .unwrap();
        assert!(tree.len() <= MAX_AGENT_TREE_NODES, "{}", tree.len());
        assert!(!format!("{tree:?}").contains("hunter2"));
        let diagnostics = api
            .diagnostics(
                &controller,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                &AutoLockPolicy::default(),
                1_000,
            )
            .unwrap();
        assert!(diagnostics.len() <= MAX_AGENT_DIAGNOSTICS);
    }
}
