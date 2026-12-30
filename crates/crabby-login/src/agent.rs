//! Semantic agent API: read-only, UI-free facade over greeter
//! state, following the suite pattern (explicit permissions,
//! action catalogue, audit trail) with a hard rule on top:
//! **there is no login or unlock action**. An agent may observe
//! that the greeter is up; it may never sign anyone in, submit a
//! credential, switch user/session, change language/keyboard or
//! accessibility settings, or trigger a power action. Attempts
//! are refused and audited.
//!
//! The snapshot is privacy-filtered by construction: user and
//! session *counts*, the selected display name and session name
//! (already visible on the greeter itself), locale/keyboard
//! codes, lockout state, accessibility active-count and whether
//! a power confirmation is pending. No usernames list, uids,
//! shells, home paths or credential data of any kind. Display
//! and session labels come from files other people can
//! influence, so every label this facade returns (snapshot,
//! tree, diagnostics, audit) is secret-redacted *before* its
//! length cap: a credential-shaped label (`password=...`,
//! `Authorization: Bearer ...`, a home path, an email) cannot
//! leak whole, in part across the cap, or after the cap.
//!
//! Library facade only, not a network service; see README.

use crate::model::{
    AccessibilitySettings, GreeterController, GreeterPhase, LocalePicker, PowerMenu,
};
// Tests construct PowerMenu phases directly via `super::*`.
#[cfg(test)]
use crate::model::PowerPhase;
use crate::shell::{self, AccessNode, Diagnostic};

/// Bound so refusal-spam cannot grow the audit trail without
/// limit. Oldest entries drop first and the drop is counted.
pub const MAX_AUDIT_ENTRIES: usize = 512;

/// Read grant for the agent facade. Sealed: constructed
/// only as [`AgentPermissions::denied`] or
/// [`AgentPermissions::read_only`], and an [`AgentApi`]
/// holding one can only ever narrow it
/// ([`AgentApi::revoke_read`]), never widen it. Deliberately
/// no can_control / can_login field: signing in is not a
/// permission this API can grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    can_read: bool,
}

impl AgentPermissions {
    pub fn denied() -> Self {
        Self { can_read: false }
    }
    pub fn read_only() -> Self {
        Self { can_read: true }
    }
    pub fn can_read(&self) -> bool {
        self.can_read
    }
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self::denied() // deny by default
    }
}

/// One audit record. Sealed: only [`AgentApi`] mints these,
/// so a downstream consumer cannot forge or mutate a trail
/// entry and present it as the facade's own record.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    at_unix: i64,
    action: String,
    detail: String,
    ok: bool,
}

impl AuditEntry {
    pub fn at_unix(&self) -> i64 {
        self.at_unix
    }
    pub fn action(&self) -> &str {
        &self.action
    }
    pub fn detail(&self) -> &str {
        &self.detail
    }
    pub fn ok(&self) -> bool {
        self.ok
    }
}

/// Debug carries the action and outcome only; detail text
/// never rides into logs.
impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("at_unix", &self.at_unix)
            .field("action", &self.action)
            .field("ok", &self.ok)
            .finish_non_exhaustive()
    }
}

/// One catalogue entry. Sealed like [`AuditEntry`]: the
/// catalogue is the facade's statement of what is allowed,
/// not a struct callers can edit into an authorisation.
#[derive(Clone, PartialEq, Eq)]
pub struct ActionInfo {
    name: &'static str,
    description: &'static str,
    allowed: bool,
    reason: String,
}

impl ActionInfo {
    pub fn name(&self) -> &'static str {
        self.name
    }
    pub fn description(&self) -> &'static str {
        self.description
    }
    pub fn allowed(&self) -> bool {
        self.allowed
    }
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl std::fmt::Debug for ActionInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionInfo")
            .field("name", &self.name)
            .field("allowed", &self.allowed)
            .finish_non_exhaustive()
    }
}

/// Privacy-filtered greeter snapshot for agents. Sealed:
/// only [`AgentApi::snapshot`] mints one, so a snapshot
/// cannot be forged or edited downstream into a claim
/// about greeter state the facade never made.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginSnapshot {
    /// True while waiting for a credential (always true outside
    /// the labelled demo flow).
    awaiting_sign_in: bool,
    user_count: usize,
    session_count: usize,
    /// Display name already shown on the greeter; no username/uid.
    selected_user: Option<String>,
    selected_session: Option<String>,
    selected_session_kind: Option<&'static str>,
    locale_code: &'static str,
    keyboard_code: &'static str,
    /// False when the picker index was forged/out of range
    /// and the code above is the fallback default, not a
    /// selection (login7).
    locale_index_valid: bool,
    keyboard_index_valid: bool,
    lockout_remaining_secs: i64,
    failed_attempts: u32,
    accessibility_active: u32,
    power_confirmation_pending: bool,
    /// True in preview/demo (length-only entry, nothing is
    /// verified or started); false only in `--greetd` mode,
    /// where secure entry is enabled and PAM/greetd own the
    /// real sign-in. Kept explicit so no consumer can
    /// mistake a preview snapshot for a real login state.
    preview_only: bool,
}

impl LoginSnapshot {
    pub fn awaiting_sign_in(&self) -> bool {
        self.awaiting_sign_in
    }
    pub fn user_count(&self) -> usize {
        self.user_count
    }
    pub fn session_count(&self) -> usize {
        self.session_count
    }
    pub fn selected_user(&self) -> Option<&str> {
        self.selected_user.as_deref()
    }
    pub fn selected_session(&self) -> Option<&str> {
        self.selected_session.as_deref()
    }
    pub fn selected_session_kind(&self) -> Option<&'static str> {
        self.selected_session_kind
    }
    pub fn locale_code(&self) -> &'static str {
        self.locale_code
    }
    pub fn keyboard_code(&self) -> &'static str {
        self.keyboard_code
    }
    pub fn locale_index_valid(&self) -> bool {
        self.locale_index_valid
    }
    pub fn keyboard_index_valid(&self) -> bool {
        self.keyboard_index_valid
    }
    pub fn lockout_remaining_secs(&self) -> i64 {
        self.lockout_remaining_secs
    }
    pub fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }
    pub fn accessibility_active(&self) -> u32 {
        self.accessibility_active
    }
    pub fn power_confirmation_pending(&self) -> bool {
        self.power_confirmation_pending
    }
    pub fn preview_only(&self) -> bool {
        self.preview_only
    }
}

/// Debug shows counts and flags, never the selected display
/// or session labels: a snapshot in a log line must not
/// become a record of who was at the greeter.
impl std::fmt::Debug for LoginSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginSnapshot")
            .field("awaiting_sign_in", &self.awaiting_sign_in)
            .field("user_count", &self.user_count)
            .field("session_count", &self.session_count)
            .field("selected_user", &self.selected_user.is_some())
            .field("selected_session", &self.selected_session.is_some())
            .field("preview_only", &self.preview_only)
            .finish_non_exhaustive()
    }
}

/// Foundation redaction marker, kept for tests that pin
/// the exact marker shape.
#[cfg(test)]
const REDACTED: &str = crabby_redact::REDACTED;

/// Sanitise wide, redact secrets, *then* cap, via the
/// shell's foundation-backed (`crabby-redact`) pipeline.
/// Capping first would leak the scanned prefix of a secret
/// straddling the cap; redacting first means no partial
/// secret survives and the cap only ever cuts already-safe
/// text. This facade keeps no local redactor engine: the
/// shell wrapper is the single pipeline for tree labels,
/// announcements and agent readouts alike.
fn capped_redacted(text: &str, max_chars: usize) -> String {
    shell::sanitize_redacted(text, max_chars)
}

/// Test-only view of the foundation engine with this
/// crate's extra key (`code`, so a bare `code 123456`
/// redacts), run on the wide sanitised form the production
/// pipeline judges. Mirrors the shell wrapper's key set;
/// production code goes through [`capped_redacted`].
#[cfg(test)]
fn redact_secrets(text: &str) -> String {
    // Through the same double-pass wrapper production
    // uses: a single foundation pass leaks a planted
    // marker's tail (`Authorization: Bearer [redacted]
    // hunter2x`); the wrapper's second pass consumes it.
    shell::sanitize_redacted(text, 2048)
}

/// Could this final token be a partial secret shape whose
/// unseen continuation (past a truncation ellipsis) would
/// complete it? Conservative: a foundation secret shape, a
/// separator-bearing token, or any token short enough to
/// complete into an opaque/email/userinfo form counts.
fn tail_token_suspicious(token: &str) -> bool {
    let token = token.trim_end_matches('\u{2026}');
    // Bounded count: a megabyte final token is not walked
    // whole to learn it is longer than 80 chars.
    token.chars().take(81).count() <= 80
        || token.contains(['@', ':', '=', ';', '|', '/', '\\'])
        || crabby_redact::contains_secret(token)
}

/// A field another layer already capped (tree node text,
/// diagnostic message): its trailing ellipsis may be that
/// layer's truncation marker, and the unseen tail could
/// complete a secret shape the visible prefix only hints
/// at (`alice:hunter…` with `@host` past the cap). The
/// marker is not trusted as proof of safety: a suspicious
/// final token is dropped before redaction. Fields this
/// facade rebuilds from raw text do not need this guard.
fn capped_redacted_precapped(text: &str, max_chars: usize) -> String {
    if let Some(head) = text.strip_suffix('\u{2026}') {
        if let Some(space) = head.rfind(' ') {
            if tail_token_suspicious(&head[space + 1..]) {
                return capped_redacted(&head[..space], max_chars);
            }
        } else if tail_token_suspicious(head) {
            return capped_redacted("", max_chars);
        }
    }
    capped_redacted(text, max_chars)
}

fn is_identity_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '@' | '$')
}

/// Replace exact identity tokens (username / session id)
/// in announcement text, bounded by non-identity
/// characters, before any cap: capping first could leave
/// a partial identity standing or cut the redaction in
/// half, and secret shrinkage could pull an identity the
/// cap had hidden back into view.
fn replace_identity_token(text: &str, identity: &str, replacement: &str) -> String {
    if identity.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(identity) {
        let before_ok = rest[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !is_identity_char(c));
        let after = &rest[pos + identity.len()..];
        let mut after_chars = after.chars();
        let after_ok = match after_chars.next() {
            None => true,
            Some('.') => after_chars.next().is_none_or(|c| c.is_whitespace()),
            Some(c) => !is_identity_char(c),
        };
        if before_ok && after_ok {
            out.push_str(&rest[..pos]);
            out.push_str(replacement);
            rest = after;
        } else {
            let step = pos + identity.len();
            out.push_str(&rest[..step]);
            rest = &rest[step..];
        }
    }
    out.push_str(rest);
    out
}

/// Fragment variant of [`replace_identity_token`] for an
/// identity so long that sanitising it wide still
/// truncated it (trailing ellipsis): the visible prefix
/// plus any identity-char run glued to it in the text is
/// the identity (whole or in part) and goes. A sentence
/// period after the run is not part of the identity.
fn replace_identity_fragment(text: &str, prefix: &str, replacement: &str) -> String {
    if prefix.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(prefix) {
        let before_ok = rest[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !is_identity_char(c));
        if !before_ok {
            let step = pos + prefix.len();
            out.push_str(&rest[..step]);
            rest = &rest[step..];
            continue;
        }
        let after = &rest[pos + prefix.len()..];
        let mut run = 0usize;
        for (idx, c) in after.char_indices() {
            if !is_identity_char(c) {
                break;
            }
            if c == '.' {
                let next = after[idx + c.len_utf8()..].chars().next();
                if next.is_none_or(|n| n.is_whitespace()) {
                    break;
                }
            }
            run = idx + c.len_utf8();
        }
        out.push_str(&rest[..pos]);
        out.push_str(replacement);
        rest = &after[run..];
    }
    out.push_str(rest);
    out
}

/// Announcement-side truncation fragment: the wide window
/// cut the text (trailing ellipsis) in the middle of an
/// identity, leaving a final token that is a prefix of a
/// known username/session id. That fragment still names
/// the account, so it is replaced too. Short fragments
/// (< 3 chars) are left to the precapped guard, which
/// drops a suspicious final token before the cap anyway.
fn replace_truncated_identity_tail(text: &str, identity: &str, replacement: &str) -> String {
    let Some(head) = text.strip_suffix('\u{2026}') else {
        return text.to_string();
    };
    let token_start = head.rfind(' ').map(|p| p + 1).unwrap_or(0);
    let token = head[token_start..].trim_end_matches('.');
    if token.chars().count() < 3 || !token.chars().all(is_identity_char) {
        return text.to_string();
    }
    if identity.starts_with(token) {
        return format!("{}{replacement}\u{2026}", &head[..token_start]);
    }
    text.to_string()
}

/// Strip an identity parenthetical after `marker`
/// (`Signing in as Alice (alicex).`, `Session: GNOME
/// (Wayland, gnome-x11).`): the parenthetical is where
/// the raw username/session id rides, including for an
/// account/session that is not in the readout at all.
/// Scoped to the first `).` after the marker so a later
/// sentence's parenthetical is not eaten instead.
fn strip_identity_parenthetical(text: &str, marker: &str) -> String {
    let Some(marker_at) = text.find(marker) else {
        return text.to_string();
    };
    let rest = &text[marker_at + marker.len()..];
    let Some(close_rel) = rest.find(").") else {
        return text.to_string();
    };
    let Some(open_rel) = rest[..close_rel].rfind(" (") else {
        return text.to_string();
    };
    format!(
        "{}{}",
        &text[..marker_at + marker.len() + open_rel],
        &rest[close_rel + 1..]
    )
}

/// Agent-visible status detail, rebuilt from the raw
/// announcement wide (2048, not the shell tree's cap):
/// identity parentheticals and *every* known username /
/// session-id token are stripped before secret redaction
/// and before the cap, so neither the tree's cap nor
/// redaction shrinkage can leave a raw identity standing
/// in the detail — including a wrong/non-current account
/// or session the announcement happens to name. Identity
/// scans are bounded to the readout caps (512 users /
/// 128 sessions) plus the selected entry beyond them
/// (matching shell), and identities are sanitised wide,
/// with fragment handling when even that truncates them.
fn announcement_for_agent(controller: &GreeterController) -> String {
    let wide = shell::sanitize_display_text(&controller.announcement, 2048);
    let mut stripped = strip_identity_parenthetical(&wide, "Signing in as ");
    stripped = strip_identity_parenthetical(&stripped, "Session: ");
    let mut identities: Vec<(String, &'static str)> = Vec::new();
    for (index, user) in controller.users.iter().take(512).enumerate() {
        identities.push((
            shell::sanitize_display_text(&user.username, 2048),
            if index == controller.selected_user {
                "selected user"
            } else {
                "another user"
            },
        ));
    }
    if controller.selected_user >= 512 {
        if let Some(user) = controller.users.get(controller.selected_user) {
            identities.push((
                shell::sanitize_display_text(&user.username, 2048),
                "selected user",
            ));
        }
    }
    for (index, session) in controller.sessions.iter().take(128).enumerate() {
        identities.push((
            shell::sanitize_display_text(&session.id, 2048),
            if index == controller.selected_session {
                "selected session"
            } else {
                "another session"
            },
        ));
    }
    if controller.selected_session >= 128 {
        if let Some(session) = controller.sessions.get(controller.selected_session) {
            identities.push((
                shell::sanitize_display_text(&session.id, 2048),
                "selected session",
            ));
        }
    }
    // Longest first, so a fragment of a long identity is
    // judged before a shorter identity it contains.
    // Cached key: counting chars inside the comparator
    // rescanned both identities on every comparison.
    identities.sort_by_cached_key(|(identity, _)| std::cmp::Reverse(identity.chars().count()));
    for (identity, replacement) in &identities {
        if identity.is_empty() {
            continue;
        }
        if let Some(prefix) = identity.strip_suffix('\u{2026}') {
            stripped = replace_identity_fragment(&stripped, prefix, replacement);
            stripped = replace_truncated_identity_tail(&stripped, prefix, replacement);
        } else {
            stripped = replace_identity_token(&stripped, identity, replacement);
            stripped = replace_truncated_identity_tail(&stripped, identity, replacement);
        }
    }
    capped_redacted_precapped(&stripped, shell::MAX_LABEL_CHARS * 2)
}

/// Duplicate label with an index suffix that fits inside
/// the label cap and avoids colliding with a literal label
/// already in the tree.
fn unique_tree_label(
    base: &str,
    index: usize,
    taken: &std::collections::HashSet<String>,
) -> String {
    let disambiguate = |label: &str, number: usize| {
        let suffix = format!(" ({number})");
        let trimmed = shell::sanitize_display_text(
            label,
            shell::MAX_LABEL_CHARS.saturating_sub(suffix.len()),
        );
        format!("{trimmed}{suffix}")
    };
    let mut candidate = disambiguate(base, index.saturating_add(1));
    // As in shell: the append-chain fixed-points at the cap,
    // so vary the number after it; taken is finite.
    for attempt in 0..taken.len() + 32 {
        if !taken.contains(&candidate) {
            break;
        }
        candidate = if attempt < 16 {
            disambiguate(&candidate, index.saturating_add(1))
        } else {
            disambiguate(base, index.saturating_add(attempt + 1))
        };
    }
    candidate
}

pub struct AgentApi {
    permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

/// Debug carries counts and the grant only; audit detail
/// text never rides into logs.
impl std::fmt::Debug for AgentApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentApi")
            .field("can_read", &self.permissions.can_read())
            .field("audit_len", &self.audit.len())
            .field("audit_dropped", &self.audit_dropped)
            .finish_non_exhaustive()
    }
}

impl AgentApi {
    pub fn new(permissions: AgentPermissions) -> Self {
        Self {
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    pub fn permissions(&self) -> AgentPermissions {
        self.permissions
    }

    /// Narrow the grant: read access can be revoked on a
    /// live facade, never widened. A denied facade stays
    /// denied; granting read means constructing a new one.
    pub fn revoke_read(&mut self) {
        self.permissions = AgentPermissions::denied();
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            // Evict the oldest successful read first
            // (login5): reads are routine and must never
            // erase refusal evidence; a refusal flood then
            // evicts only older refusals once no reads
            // remain. (The inverse policy let 512 snapshot
            // reads wipe a login refusal from the trail.)
            let pos = self.audit.iter().position(|e| e.ok()).unwrap_or(0);
            self.audit.remove(pos);
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        // Monotonic, non-negative timestamps: the caller's
        // clock must not backdate a refusal behind earlier
        // entries or before the epoch.
        let at_unix = now
            .max(0)
            .max(self.audit.last().map(|e| e.at_unix).unwrap_or(0));
        self.audit.push(AuditEntry {
            at_unix,
            // Action names are caller-controlled: redact
            // before capping so a refused attempt can neither
            // bloat the audit entry nor park a secret in it,
            // whole or straddling the cap.
            action: capped_redacted(action, 64),
            // Detail likewise: it can embed caller text, and
            // 512 unbounded details would defeat the audit
            // bound (and invite log injection).
            detail: capped_redacted(&detail, 192),
            ok,
        });
    }

    /// Audit entries dropped because the trail hit its bound,
    /// or `None` without `can_read` — distinguishable from a
    /// readable trail that has dropped nothing (proof22).
    pub fn audit_dropped(&self) -> Option<usize> {
        if self.permissions.can_read() {
            Some(self.audit_dropped)
        } else {
            None
        }
    }

    /// Read the snapshot. Reads are audited like refusals
    /// (action name only, no snapshot data in the trail).
    pub fn snapshot(
        &mut self,
        controller: &GreeterController,
        locale: &LocalePicker,
        a11y: &AccessibilitySettings,
        power: &PowerMenu,
        now_unix: i64,
    ) -> Result<LoginSnapshot, String> {
        if !self.permissions.can_read() {
            self.log(
                now_unix,
                "login_snapshot",
                "refused: agent may not read greeter state".into(),
                false,
            );
            return Err("permission denied: agent may not read greeter state".into());
        }
        self.log(
            now_unix,
            "login_snapshot",
            "read greeter snapshot".into(),
            true,
        );
        // Readout caps match discovery/model: past them a
        // duplicate scan cannot prove the selected label is
        // a unique target, so the snapshot selects nobody
        // (counts and `awaiting_sign_in: false` say why)
        // instead of naming a possibly wrong person/session.
        let users_oversized = controller.users.len() > 512;
        let sessions_oversized = controller.sessions.len() > 128;
        let lockout = if users_oversized {
            crate::model::LockoutState::default()
        } else {
            controller.current_lockout()
        };
        // Tree-identical disambiguation: suffix fits inside
        // the label cap instead of overflowing it.
        let disambiguate = |label: String, index: usize, dup: bool| {
            if dup {
                let suffix = format!(" ({})", index + 1);
                let base = shell::sanitize_display_text(
                    &label,
                    shell::MAX_LABEL_CHARS.saturating_sub(suffix.len()),
                );
                format!("{base}{suffix}")
            } else {
                label
            }
        };
        // Labels are secret-redacted before the cap, and
        // duplicates are judged on the redacted label: two
        // readouts differing only in a secret value are the
        // same agent-visible target and must disambiguate.
        // Empty-after-sanitising is `None`, not `Some("")`:
        // the latter reads as a selected identity.
        let selected_user = if users_oversized {
            None
        } else {
            controller.current_user().and_then(|u| {
                let label = capped_redacted(&u.display_name, shell::MAX_LABEL_CHARS);
                if label.is_empty() {
                    return None;
                }
                let dup = controller
                    .users
                    .iter()
                    .filter(|o| capped_redacted(&o.display_name, shell::MAX_LABEL_CHARS) == label)
                    .take(2)
                    .count()
                    > 1;
                Some(disambiguate(label, controller.selected_user, dup))
            })
        };
        let selected_session = if sessions_oversized {
            None
        } else {
            controller.current_session().and_then(|s| {
                let label = capped_redacted(&s.name, shell::MAX_LABEL_CHARS);
                if label.is_empty() {
                    return None;
                }
                // Duplicate by label alone, matching the
                // tree: same name in two kinds is still an
                // ambiguous label target.
                let dup = controller
                    .sessions
                    .iter()
                    .filter(|o| capped_redacted(&o.name, shell::MAX_LABEL_CHARS) == label)
                    .take(2)
                    .count()
                    > 1;
                Some(disambiguate(label, controller.selected_session, dup))
            })
        };
        // Kind only alongside a named session: a kind with
        // no label is a target claim without a target.
        let selected_session_kind = if selected_session.is_some() {
            controller.current_session().map(|s| s.kind.label())
        } else {
            None
        };
        Ok(LoginSnapshot {
            // Not "awaiting" when sign-in would be refused
            // (no user/session, family block, lockout, ...).
            // Oversized readout short-circuits here too, so
            // the snapshot never pays (or trusts) a duplicate
            // scan over a hostile readout; the model refuses
            // the same readouts, so this changes no outcome.
            awaiting_sign_in: controller.phase == GreeterPhase::Greeter
                && !users_oversized
                && !sessions_oversized
                && controller.signin_blocked_reason(now_unix).is_none(),
            user_count: controller.users.len(),
            session_count: controller.sessions.len(),
            selected_user,
            selected_session,
            selected_session_kind,
            locale_code: locale.locale().code,
            keyboard_code: locale.keyboard().code,
            locale_index_valid: locale.locale < crate::model::LOCALES.len(),
            keyboard_index_valid: locale.keyboard < crate::model::KEYBOARDS.len(),
            lockout_remaining_secs: lockout.remaining_secs(now_unix),
            failed_attempts: lockout.consecutive_failures(),
            accessibility_active: a11y.active_count(),
            power_confirmation_pending: power.confirmation_pending(now_unix),
            // Secure entry enabled is the real greetd path
            // whatever the phase says (login5): a forged
            // SignedInDemo phase in secure mode may still
            // hold a real secret and must not read preview.
            preview_only: !controller.secure_entry_enabled(),
        })
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read() {
            "allowed: read-only greeter snapshot".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let never = |what: &str| {
            format!(
                "never allowed: {what} requires the person at the keyboard and the OS authentication stack"
            )
        };
        vec![
            ActionInfo {
                name: "login_snapshot",
                description: "Read greeter state, counts and selection (privacy-filtered)",
                allowed: self.permissions.can_read(),
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "accessibility_tree",
                description: "Read the greeter accessibility/focus-order tree",
                allowed: self.permissions.can_read(),
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "diagnostics",
                description: "Read greeter validation diagnostics",
                allowed: self.permissions.can_read(),
                reason: read_reason,
            },
            ActionInfo {
                name: "login",
                description: "Sign a user in",
                allowed: false,
                reason: never("signing in"),
            },
            ActionInfo {
                name: "unlock",
                description: "Unlock a session",
                allowed: false,
                reason: never("unlocking"),
            },
            ActionInfo {
                name: "submit_credential",
                description: "Submit a password or PIN",
                allowed: false,
                reason: never("credential submission"),
            },
            ActionInfo {
                name: "switch_user",
                description: "Change the selected user",
                allowed: false,
                reason: never("user switching"),
            },
            ActionInfo {
                name: "change_session",
                description: "Change the selected desktop session",
                allowed: false,
                reason: never("session selection"),
            },
            ActionInfo {
                name: "power_action",
                description: "Sleep, restart or shut down",
                allowed: false,
                reason: never("power actions"),
            },
            ActionInfo {
                name: "change_locale_or_accessibility",
                description: "Change language, keyboard or accessibility settings",
                allowed: false,
                reason: never("greeter settings changes"),
            },
        ]
    }

    /// There is no login path. Exists so callers get a clear,
    /// audited refusal instead of a missing method to work around.
    pub fn attempt_login(&mut self, now_unix: i64) -> Result<(), String> {
        self.log(
            now_unix,
            "login",
            "refused: agent API has no login action".into(),
            false,
        );
        Err("refused: the agent API cannot sign anyone in".into())
    }

    pub fn attempt_power(&mut self, now_unix: i64) -> Result<(), String> {
        self.log(
            now_unix,
            "power_action",
            "refused: agent API has no power action".into(),
            false,
        );
        Err("refused: the agent API cannot trigger power actions".into())
    }

    /// Every catalogue mutation has a dedicated audited
    /// refusal, so no verb is a missing method to work
    /// around. None of these takes a target or a credential:
    /// there is nothing here to aim at the wrong user.
    pub fn attempt_unlock(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(now_unix, "unlock", "unlock a session")
    }

    pub fn attempt_submit_credential(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(now_unix, "submit_credential", "submit a credential")
    }

    pub fn attempt_switch_user(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(now_unix, "switch_user", "change the selected user")
    }

    pub fn attempt_change_session(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(now_unix, "change_session", "change the selected session")
    }

    pub fn attempt_change_locale_or_accessibility(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(
            now_unix,
            "change_locale_or_accessibility",
            "change greeter settings",
        )
    }

    fn refuse(
        &mut self,
        now_unix: i64,
        action: &'static str,
        what: &'static str,
    ) -> Result<(), String> {
        self.log(
            now_unix,
            action,
            format!("refused: agent API has no {action} action"),
            false,
        );
        Err(format!("refused: the agent API cannot {what}"))
    }

    /// Read-gated accessibility/focus-order tree. Same
    /// privacy rules as the snapshot: no usernames, uids,
    /// shells, exec lines or entry length.
    pub fn accessibility_tree(
        &mut self,
        controller: &GreeterController,
        locale: &LocalePicker,
        a11y: &AccessibilitySettings,
        power: &PowerMenu,
        now_unix: i64,
    ) -> Result<Vec<AccessNode>, String> {
        if !self.permissions.can_read() {
            self.log(
                now_unix,
                "accessibility_tree",
                "refused: agent may not read greeter state".into(),
                false,
            );
            return Err("permission denied: agent may not read greeter state".into());
        }
        self.log(
            now_unix,
            "accessibility_tree",
            "read accessibility tree".into(),
            true,
        );
        // The tree sanitises and caps labels before this
        // facade sees them, and redaction after that cap
        // is NOT safe on its own: a userinfo/email/opaque
        // shape cut by the cap loses the `@`/suffix that
        // identifies it (`alice:hunter…` reads as prose),
        // and shrinkage can pull a fragment the cap hid
        // back into view. So user/session labels and the
        // status detail are rebuilt here from the raw
        // readout/announcement, redacted wide before any
        // cap; every other field goes through the
        // precapped guard, which distrusts a trailing
        // truncation ellipsis.
        let mut nodes = shell::accessibility_tree(controller, locale, a11y, power, now_unix);
        for node in &mut nodes {
            node.label = capped_redacted_precapped(&node.label, shell::MAX_LABEL_CHARS);
            node.value = capped_redacted_precapped(&node.value, shell::MAX_LABEL_CHARS);
            node.detail = capped_redacted_precapped(&node.detail, shell::MAX_LABEL_CHARS * 2);
        }
        // Rebuild user/session radio labels from raw names.
        // Duplicates are judged on the redacted label (two
        // names differing only in a secret value are the
        // same agent-visible target), with the tree's
        // fallback and index-suffix shapes preserved.
        for (prefix, is_user) in [("user:", true), ("session:", false)] {
            let mut bases: Vec<(usize, String)> = Vec::new();
            for node in &nodes {
                if let Some(index) = node
                    .id
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.parse::<usize>().ok())
                {
                    let raw = if is_user {
                        controller.users.get(index).map(|u| &u.display_name)
                    } else {
                        controller.sessions.get(index).map(|s| &s.name)
                    };
                    if let Some(raw) = raw {
                        let label = capped_redacted(raw, shell::MAX_LABEL_CHARS);
                        let label = if label.is_empty() {
                            if is_user {
                                format!("User {}", index + 1)
                            } else {
                                format!("Session {}", index + 1)
                            }
                        } else {
                            label
                        };
                        bases.push((index, label));
                    }
                }
            }
            let taken: std::collections::HashSet<String> =
                bases.iter().map(|(_, label)| label.clone()).collect();
            for node in &mut nodes {
                if let Some(index) = node
                    .id
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.parse::<usize>().ok())
                {
                    if let Some((_, base)) = bases.iter().find(|(i, _)| *i == index) {
                        let dup = bases.iter().filter(|(_, label)| label == base).count() > 1;
                        node.label = if dup {
                            unique_tree_label(base, index, &taken)
                        } else {
                            base.clone()
                        };
                    }
                }
            }
        }
        for node in &mut nodes {
            if node.id == "status:greeter" {
                node.detail = announcement_for_agent(controller);
            }
        }
        Ok(nodes)
    }

    /// Read-gated validation diagnostics (stable codes, no
    /// account identifiers in messages).
    pub fn diagnostics(
        &mut self,
        controller: &GreeterController,
        locale: &LocalePicker,
        power: &PowerMenu,
        now_unix: i64,
    ) -> Result<Vec<Diagnostic>, String> {
        if !self.permissions.can_read() {
            self.log(
                now_unix,
                "diagnostics",
                "refused: agent may not read greeter state".into(),
                false,
            );
            return Err("permission denied: agent may not read greeter state".into());
        }
        self.log(now_unix, "diagnostics", "read diagnostics".into(), true);
        // Messages are static today; redact and cap anyway
        // so a future message embedding readout text cannot
        // leak a secret or grow unbounded through this API.
        let mut diags = shell::diagnose(controller, locale, power, now_unix);
        for diag in &mut diags {
            diag.message = capped_redacted_precapped(&diag.message, 256);
        }
        Ok(diags)
    }

    /// Deny-by-default dispatch for mutating verbs: every
    /// catalogue mutation — and every unknown verb — is refused
    /// and audited, with or without `confirmed`. Confirmation
    /// can never authorise signing in, switching, settings or
    /// power from this API; those need the person at the
    /// keyboard. Read verbs are not mutations and are refused
    /// here too, pointing at their dedicated methods.
    pub fn attempt_action(
        &mut self,
        action: &str,
        confirmed: bool,
        now_unix: i64,
    ) -> Result<(), String> {
        let known_read = matches!(
            action,
            "login_snapshot" | "accessibility_tree" | "diagnostics"
        );
        // Known catalogue verbs (reads and mutations) map to
        // their static names so the audit trail records what
        // was attempted; anything else is `<unknown>`. The
        // caller-controlled string itself is never embedded
        // in the audit detail or the error.
        let action_clean: &'static str = match action {
            "login_snapshot" => "login_snapshot",
            "accessibility_tree" => "accessibility_tree",
            "diagnostics" => "diagnostics",
            // Exact aliases canonicalise for the audit
            // trail; decorated or secret-bearing strings
            // ("login hunter2") stay `<unknown>` and are
            // never echoed. Case/whitespace variants are
            // unknown too: dispatch is exact-match only.
            "login" | "sign_in" | "authenticate" => "login",
            "unlock" => "unlock",
            "submit_credential" | "submit_password" | "enter_pin" | "type_password" => {
                "submit_credential"
            }
            "switch_user" | "select_user" | "change_user" => "switch_user",
            "change_session" | "select_session" => "change_session",
            "power_action" | "shutdown" | "restart" | "sleep" | "power_off" => "power_action",
            "change_locale_or_accessibility"
            | "change_language"
            | "change_keyboard"
            | "change_accessibility"
            | "toggle_accessibility" => "change_locale_or_accessibility",
            _ => "<unknown>",
        };
        let detail = if known_read && !self.permissions.can_read() {
            // Honest refusal: pointing a denied agent at the
            // dedicated method would imply it would succeed.
            format!("refused: permission denied: agent may not read greeter state ({action_clean})")
        } else if known_read {
            format!("refused: {action_clean} is a read verb; use its dedicated method")
        } else if confirmed {
            format!(
                "refused: {action_clean} is never allowed for agents, confirmation does not change that"
            )
        } else {
            format!("refused: {action_clean} is never allowed for agents")
        };
        self.log(now_unix, action_clean, detail, false);
        if known_read && !self.permissions.can_read() {
            Err("permission denied: agent may not read greeter state".into())
        } else {
            Err(format!(
                "refused: the agent API cannot perform {action_clean}"
            ))
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        if self.permissions.can_read() {
            &self.audit
        } else {
            &[]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    #[test]
    fn snapshot_is_privacy_filtered_and_preview_labelled() {
        let controller = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        );
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert!(snap.awaiting_sign_in() && snap.preview_only());
        assert_eq!(snap.user_count(), 3);
        assert_eq!(snap.session_count(), 3);
        assert_eq!(snap.selected_session(), Some("Crabby Shell"));
        // No username, uid, shell or exec leaks through Debug.
        let dbg = format!("{snap:?}");
        for secret in ["roshan", "1000", "/bin/bash", "crabby-shell"] {
            assert!(!dbg.contains(secret), "snapshot leaked {secret}");
        }
    }

    #[test]
    fn no_login_or_power_action_and_attempts_are_audited() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let actions = api.actions();
        assert!(actions
            .iter()
            .filter(|a| !matches!(
                a.name(),
                "login_snapshot" | "accessibility_tree" | "diagnostics"
            ))
            .all(|a| !a.allowed()));
        assert!(api.attempt_login(1_000).is_err());
        assert!(api.attempt_power(1_001).is_err());
        assert_eq!(api.audit().len(), 2);
        assert!(api.audit().iter().all(|e| !e.ok()));
        // Power-pending is visible as a boolean only.
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut power = PowerMenu::default();
        power.request_at(PowerAction::Restart, 1_000);
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            )
            .unwrap();
        assert!(snap.power_confirmation_pending());
        // Read permission can be revoked entirely.
        let mut api = AgentApi::new(AgentPermissions::denied());
        assert!(!api.actions()[0].allowed());
        assert!(api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            )
            .is_err());
    }
}

#[cfg(test)]
mod shell_depth_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn read_verbs_gated_and_mutations_always_refused() {
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let tree = api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert!(tree.iter().any(|n| n.id == "credential"));
        assert!(api
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_000
            )
            .is_ok());
        // Confirmation never authorises a mutation.
        for action in ["login", "power_action", "switch_user", "nonsense-verb"] {
            assert!(api.attempt_action(action, true, 1_000).is_err(), "{action}");
            assert!(
                api.attempt_action(action, false, 1_000).is_err(),
                "{action}"
            );
        }
        assert!(api.attempt_action("login_snapshot", true, 1_000).is_err());
        // Read permission off: tree and diagnostics refuse too.
        let mut blind = AgentApi::new(AgentPermissions::denied());
        assert!(blind
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000
            )
            .is_err());
        assert!(blind
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_000
            )
            .is_err());
    }

    #[test]
    fn hostile_action_name_cannot_bloat_or_inject_audit() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let hostile = format!("evil\n\u{202e}{}", "x".repeat(100_000));
        let err = api.attempt_action(&hostile, true, 1_000).unwrap_err();
        assert!(err.chars().count() <= 128, "error bounded: {}", err.len());
        let entry = api.audit().last().unwrap();
        assert!(entry.action().chars().count() <= 64);
        assert!(
            entry.detail().chars().count() <= 192,
            "audit detail bounded: {}",
            entry.detail().len()
        );
        assert!(!entry.detail().contains('\n') && !entry.detail().contains('\u{202e}'));
    }

    #[test]
    fn audit_trail_is_bounded_and_counted() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        for i in 0..(MAX_AUDIT_ENTRIES + 10) {
            let _ = api.attempt_login(i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), Some(10));
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    #[test]
    fn proof17_expired_power_confirmation_is_not_pending() {
        // A confirmation whose deadline has passed is no
        // longer confirmable (confirm_at resets it), so
        // neither the snapshot nor diagnostics may report
        // it as still pending.
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let power = PowerMenu {
            phase: PowerPhase::Confirming(PowerAction::Restart),
            other_sessions: 0,
            confirm_deadline_unix: Some(100),
            other_sessions_at_request: Some(0),
        };
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            )
            .unwrap();
        let diags = api
            .diagnostics(&controller, &LocalePicker::default(), &power, 1_000)
            .unwrap();
        let diag_pending = diags.iter().any(|d| d.code == "power-confirmation-pending");
        assert!(
            !snap.power_confirmation_pending() && !diag_pending,
            "expired confirmation still pending: snapshot={}, diagnostics={}",
            snap.power_confirmation_pending(),
            diag_pending
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_audit_reads_gated_by_can_read() {
        let mut api = AgentApi::new(AgentPermissions::denied());
        let _ = api.attempt_login(1_000);
        assert!(api.audit().is_empty(), "audit readable without can_read");
        assert_eq!(api.audit_dropped(), None);
    }

    #[test]
    fn default_permissions_deny_read_and_unknown_verb_not_echoed() {
        let mut api = AgentApi::new(AgentPermissions::default());
        let err = api
            .attempt_action("submit_credential hunter2", true, 1)
            .unwrap_err();
        assert!(!err.contains("hunter2"));
        let api2 = AgentApi::new(AgentPermissions::read_only());
        assert!(api2.audit().is_empty());
        let mut api3 = AgentApi::new(AgentPermissions::read_only());
        let _ = api3.attempt_action("submit_credential hunter2", true, 1);
        assert!(!api3.audit()[0].detail.contains("hunter2"));
        assert_eq!(api3.audit()[0].action, "<unknown>");
    }
}

#[cfg(test)]
mod login3_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn known_mutation_verbs_audited_by_static_name() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        for verb in [
            "login",
            "unlock",
            "submit_credential",
            "switch_user",
            "change_session",
            "power_action",
            "change_locale_or_accessibility",
        ] {
            let err = api.attempt_action(verb, true, 1_000).unwrap_err();
            assert!(err.contains(verb), "{err}");
            assert_eq!(api.audit().last().unwrap().action(), verb);
        }
        // Unknown / decorated verbs stay <unknown>, never echoed.
        let err = api
            .attempt_action("login hunter2", true, 1_000)
            .unwrap_err();
        assert!(!err.contains("hunter2"));
        assert_eq!(api.audit().last().unwrap().action(), "<unknown>");
    }

    #[test]
    fn reads_are_audited_and_preview_only_tracks_secure_entry() {
        let mut controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert!(snap.preview_only());
        controller.enable_secure_entry();
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        assert!(!snap.preview_only(), "greetd mode is not preview");
        assert!(api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_002,
            )
            .is_ok());
        assert!(api
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_003
            )
            .is_ok());
        let actions: Vec<&str> = api.audit().iter().map(|e| e.action()).collect();
        assert_eq!(
            actions,
            [
                "login_snapshot",
                "login_snapshot",
                "accessibility_tree",
                "diagnostics"
            ]
        );
        assert!(api.audit().iter().all(|e| e.ok()));
        assert_eq!(api.audit_dropped(), Some(0));
        // Refused reads are audited too (visible once read
        // permission exists; here checked via the trail of a
        // blind api staying unreadable and dropped=None).
        let mut blind = AgentApi::new(AgentPermissions::denied());
        assert!(blind
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_004,
            )
            .is_err());
        assert!(blind.audit().is_empty());
        assert_eq!(blind.audit_dropped(), None);
    }
}

#[cfg(test)]
mod login5_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn login5_reads_do_not_erase_refusals() {
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let _ = api.attempt_login(0);
        for i in 0..600 {
            let _ = api.snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                i,
            );
        }
        assert!(
            api.audit().iter().any(|e| !e.ok()),
            "refusal erased by reads"
        );
    }

    #[test]
    fn login5_secure_signed_in_demo_is_not_preview() {
        let mut controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        controller.enable_secure_entry();
        controller.phase = GreeterPhase::SignedInDemo;
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                0,
            )
            .unwrap();
        assert!(!snap.preview_only());
    }
}

#[cfg(test)]
mod login7_tests {
    use super::*;
    use crate::model::{sample_sessions, LoginUser};
    #[test]
    fn login7_snapshot_duplicates_and_forged_locale() {
        let users = vec![
            LoginUser::new("alice2", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("alice3", "Alice", 1001, "/bin/bash", "", false),
        ];
        let c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &c,
                &LocalePicker {
                    locale: 99,
                    keyboard: 99,
                },
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                100,
            )
            .unwrap();
        assert_eq!(snap.selected_user(), Some("Alice (1)"));
        assert!(!snap.locale_index_valid());
        assert!(!snap.keyboard_index_valid());
    }
}

#[cfg(test)]
mod login_depth_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, DesktopSession, LoginUser, SessionKind};

    #[test]
    fn permissions_only_narrow_and_debug_redacts() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        assert!(api.permissions().can_read());
        api.revoke_read();
        assert!(!api.permissions().can_read());
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        assert!(api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .is_err());
        // Denied stays denied; audit/action debug is minimal.
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let _ = api.attempt_login(1_000);
        let entry_dbg = format!("{:?}", api.audit()[0]);
        assert!(!entry_dbg.contains("refused:"), "{entry_dbg}");
        let action_dbg = format!("{:?}", api.actions()[3]);
        assert!(action_dbg.contains("login"), "{action_dbg}");
        assert!(!action_dbg.contains("never allowed"), "{action_dbg}");
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        let snap_dbg = format!("{snap:?}");
        assert!(!snap_dbg.contains("Crabby Shell"), "{snap_dbg}");
        assert!(snap_dbg.contains("selected_session: true"), "{snap_dbg}");
    }

    #[test]
    fn audit_timestamps_monotonic_and_non_negative() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let _ = api.attempt_login(-50);
        let _ = api.attempt_login(1_000);
        let _ = api.attempt_login(10);
        let times: Vec<i64> = api.audit().iter().map(|e| e.at_unix()).collect();
        assert_eq!(times, [0, 1_000, 1_000]);
    }

    #[test]
    fn dedicated_refusals_and_alias_canonicalisation() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        assert!(api.attempt_unlock(1).is_err());
        assert!(api.attempt_submit_credential(2).is_err());
        assert!(api.attempt_switch_user(3).is_err());
        assert!(api.attempt_change_session(4).is_err());
        assert!(api.attempt_change_locale_or_accessibility(5).is_err());
        let actions: Vec<&str> = api.audit().iter().map(|e| e.action()).collect();
        assert_eq!(
            actions,
            [
                "unlock",
                "submit_credential",
                "switch_user",
                "change_session",
                "change_locale_or_accessibility"
            ]
        );
        for (alias, canonical) in [
            ("sign_in", "login"),
            ("submit_password", "submit_credential"),
            ("select_user", "switch_user"),
            ("shutdown", "power_action"),
            ("change_language", "change_locale_or_accessibility"),
        ] {
            assert!(api.attempt_action(alias, true, 10).is_err());
            assert_eq!(api.audit().last().unwrap().action(), canonical, "{alias}");
        }
        // Decorated/case variants stay unknown and unechoed.
        for hostile in ["LOGIN", " login", "login hunter2", "shutdown now"] {
            let err = api.attempt_action(hostile, true, 11).unwrap_err();
            assert!(!err.contains("hunter2"), "{err}");
            assert_eq!(
                api.audit().last().unwrap().action(),
                "<unknown>",
                "{hostile}"
            );
        }
    }

    #[test]
    fn oversized_readout_selects_nobody() {
        let users: Vec<LoginUser> = (0..513)
            .map(|i| {
                LoginUser::new(
                    &format!("user{i}"),
                    "Alice",
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let controller = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert_eq!(snap.user_count(), 513);
        assert_eq!(snap.selected_user(), None);
        assert!(!snap.awaiting_sign_in());
        assert_eq!(snap.failed_attempts(), 0);
        // Session side, same rule, and kind follows the label.
        let sessions: Vec<DesktopSession> = (0..129)
            .map(|i| DesktopSession {
                id: format!("session{i}"),
                name: "GNOME".into(),
                kind: SessionKind::Wayland,
                exec: "/usr/bin/gnome".into(),
                source: "/x".into(),
            })
            .collect();
        let controller = GreeterController::new(sample_users(), sessions, "s".into(), "s".into());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        assert_eq!(snap.selected_session(), None);
        assert_eq!(snap.selected_session_kind(), None);
    }

    #[test]
    fn duplicate_session_label_across_kinds_disambiguated() {
        let sessions = vec![
            DesktopSession {
                id: "gnome-wayland".into(),
                name: "GNOME".into(),
                kind: SessionKind::Wayland,
                exec: "/usr/bin/a".into(),
                source: "/x".into(),
            },
            DesktopSession {
                id: "gnome-x11".into(),
                name: "GNOME".into(),
                kind: SessionKind::X11,
                exec: "/usr/bin/b".into(),
                source: "/y".into(),
            },
        ];
        let controller = GreeterController::new(sample_users(), sessions, "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert_eq!(snap.selected_session(), Some("GNOME (1)"));
        assert!(snap.selected_session_kind().is_some());
        // Empty-after-sanitising session name: no label, no kind.
        let sessions = vec![DesktopSession {
            id: "blank".into(),
            name: "\u{202e}\u{200b}".into(),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/a".into(),
            source: "/x".into(),
        }];
        let controller = GreeterController::new(sample_users(), sessions, "s".into(), "s".into());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        assert_eq!(snap.selected_session(), None);
        assert_eq!(snap.selected_session_kind(), None);
    }
}

#[cfg(test)]
mod login_depth2_tests {
    use super::*;
    use crate::model::{DesktopSession, LoginUser, SessionKind};

    #[test]
    fn redaction_covers_assignment_shapes() {
        for (input, secret) in [
            ("password=hunter2", "hunter2"),
            ("Alice password = hunter2 Bob", "hunter2"),
            ("password : hunter2", "hunter2"),
            ("\"password\": \"hunter two\"", "hunter"),
            ("'password' : 'hunter two'", "hunter"),
            ("password=\"hunter two\"", "hunter"),
            ("password%3Dhunter2", "hunter2"),
            ("password%3A%20hunter2", "hunter2"),
            ("%70assword=hunter2", "hunter2"),
            ("pass%77ord=hunter2", "hunter2"),
            ("%22password%22%3A%22hunter%20two%22", "hunter"),
            ("my_password=hunter2", "hunter2"),
            ("x-api-key: hunter2", "hunter2"),
            ("api key = hunter2", "hunter2"),
            ("client secret: hunter2", "hunter2"),
            ("--password hunter2", "hunter2"),
            ("pin=1234", "1234"),
            ("token:=hunter2", "hunter2"),
            ("secret=>hunter2", "hunter2"),
            (
                "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}hunter2",
                "hunter2",
            ),
            ("<password>hunter2</password>", "hunter2"),
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains(secret), "{input:?} -> {out:?}");
            assert!(
                out.contains(REDACTED) || out.contains('~'),
                "{input:?} -> {out:?}"
            );
        }
        assert_eq!(redact_secrets("password=hunter2"), "password=[redacted]");
        assert_eq!(
            redact_secrets("\"password\": \"hunter two\""),
            "\"password\": \"[redacted]\""
        );
        // `username=` redacts via the consumer extra key
        // in the shell wrapper; a quoted XML attribute
        // value is consumed as a credential value by the
        // foundation.
        assert!(!redact_secrets("username=alice").contains("alice"));
        assert!(!redact_secrets("<password value=\"hunter2\"/>").contains("hunter2"));
        // Spoof-split keys are judged after sanitising:
        // zero-width splits are joined by the sanitiser
        // and combining marks inside the key are folded
        // by the foundation.
        assert!(!capped_redacted("pass\u{200b}word=hunter2", 80).contains("hunter2"));
        assert!(!capped_redacted("pa\u{301}ssword=hunter2", 80).contains("hunter2"));
    }

    #[test]
    fn redaction_covers_auth_schemes_and_identifiers() {
        for (input, secret) in [
            ("Bearer abc.def.ghi", "abc.def"),
            ("Basic dXNlcjpwYXNz==", "dXNlcjpwYXNz"),
            ("Authorization: Bearer abc.def", "abc.def"),
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            (
                "Digest username=\"alice\", response=\"deadbeef\", nonce=\"abc123\", qop=auth",
                "deadbeef",
            ),
            (
                "Authorization: Digest username=\"alice\", response=\"deadbeef\"",
                "alice",
            ),
            ("Cookie: sessionid=abc123; theme=dark", "abc123"),
            ("https://alice:hunter2@example.com/x", "hunter2"),
            ("https://example.com/?token=hunter2", "hunter2"),
            ("alice:hunter2@example.com", "alice"),
            ("alice@example.com", "alice"),
            ("/home/alice/Documents", "alice"),
            ("/Users/alice", "alice"),
            ("C:\\Users\\alice\\Documents", "alice"),
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains(secret), "{input:?} -> {out:?}");
            assert!(
                out.contains(REDACTED) || out.contains('~'),
                "{input:?} -> {out:?}"
            );
        }
        // Foundation consumes the whole Authorization
        // header value, scheme word included; the marker
        // itself stays `[redacted]`.
        assert_eq!(
            redact_secrets("Authorization: Bearer abc.def"),
            "Authorization: [redacted]"
        );
        // Foundation redacts the whole home-path token
        // instead of rewriting it to `~/...`.
        assert_eq!(redact_secrets("/home/alice/Documents"), "[redacted]");
        // The wrapper's second foundation pass consumes
        // the credential behind the `auth:` abbreviation.
        assert!(!redact_secrets("auth: Bearer abc.def").contains("abc.def"));
        let digest =
            redact_secrets("Digest username=\"alice\", response=\"deadbeef\", nonce=\"abc123\"");
        assert!(
            !digest.contains("alice") && !digest.contains("abc123"),
            "{digest}"
        );
    }

    #[test]
    fn redaction_leaves_ordinary_labels_alone() {
        // Foundation over-redacts a bare `password=`
        // label whole (fail closed).
        assert_eq!(redact_secrets("password="), "[redacted]");
        // A quoted marker value is mangled by the
        // foundation marker handling but stays redacted.
        assert!(redact_secrets("password=\"[redacted]\"").contains("[redacted]"));
        for label in [
            "Crabby Shell",
            "Password entry",
            "Token Ring",
            "Secret Garden",
            "English (US)",
            "Digest Session",
            "Basic",
            "password=[redacted]",
            "Alice (1)",
            "en_US.UTF-8",
        ] {
            assert_eq!(redact_secrets(label), label, "{label:?}");
        }
    }

    #[test]
    fn redaction_before_cap_no_partial_secret() {
        // Secret value straddling the cap: no prefix leaks.
        let label = format!("{} password={}", "A".repeat(60), "hunter2".repeat(20));
        let out = capped_redacted(&label, 80);
        assert!(!out.contains("hunter"), "{out:?}");
        assert!(out.chars().count() <= 80, "{out:?}");
        // Key straddling the cap: secret past it never shows.
        let label = format!("{}password=hunter2", "A".repeat(76));
        let out = capped_redacted(&label, 80);
        assert!(!out.contains("hunter"), "{out:?}");
        assert!(out.chars().count() <= 80, "{out:?}");
        // Foundation password values consume to a
        // delimiter, so prose after a long password value
        // is over-redacted with it (fail closed) instead
        // of being pulled into view by shrinkage.
        let label = format!("password={} Alice", "x".repeat(100));
        let out = capped_redacted(&label, 80);
        assert!(!out.contains("Alice") && out.contains(REDACTED), "{out:?}");
        // Stripped-character padding cannot push a secret
        // past the scan while sanitising pulls it into view.
        let label = format!("{}password=hunter2 Alice", "\u{200b}".repeat(4_000));
        let out = capped_redacted(&label, 80);
        assert!(!out.contains("hunter"), "{out:?}");
        // Hostile length stays bounded.
        let out = capped_redacted(&"x".repeat(1_000_000), 80);
        assert!(out.chars().count() <= 80);
    }

    #[test]
    fn snapshot_tree_and_diagnostics_redact_secret_labels() {
        let users = vec![
            LoginUser::new("alice", "password=hunter2", 1000, "/bin/bash", "", false),
            LoginUser::new("bob", "password=correcthorse", 1001, "/bin/bash", "", false),
        ];
        let sessions = vec![DesktopSession {
            id: "gnome".into(),
            name: "Bearer abcdef".into(),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/gnome".into(),
            source: "/x".into(),
        }];
        let controller = GreeterController::new(users, sessions, "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        // Differing only in the secret value: same redacted
        // label, so the duplicate suffix disambiguates.
        assert_eq!(snap.selected_user(), Some("password=[redacted] (1)"));
        assert_eq!(snap.selected_session(), Some("Bearer [redacted]"));
        let dbg = format!("{snap:?}");
        assert!(!dbg.contains("hunter2") && !dbg.contains("abcdef"), "{dbg}");
        let tree = api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        for node in &tree {
            for field in [&node.label, &node.value, &node.detail] {
                assert!(
                    !field.contains("hunter2")
                        && !field.contains("correcthorse")
                        && !field.contains("abcdef"),
                    "tree leaked via {field:?}"
                );
            }
        }
        let diags = api
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_002,
            )
            .unwrap();
        assert!(diags.iter().all(|d| !d.message.contains("hunter2")));
    }

    #[test]
    fn audit_and_debug_carry_no_secret_or_detail() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let _ = api.attempt_action("login password=hunter2", true, 1_000);
        assert!(!api.audit()[0].detail().contains("hunter2"));
        assert!(!api.audit()[0].action().contains("hunter2"));
        let dbg = format!("{api:?}");
        assert!(dbg.contains("audit_len: 1"), "{dbg}");
        assert!(
            !dbg.contains("refused") && !dbg.contains("hunter2"),
            "{dbg}"
        );
        // The audit cap itself redacts before capping.
        assert!(!capped_redacted("login password=hunter2", 192).contains("hunter2"));
    }

    #[test]
    fn denied_read_verb_refusal_is_honest() {
        let mut blind = AgentApi::new(AgentPermissions::denied());
        let err = blind
            .attempt_action("login_snapshot", false, 1_000)
            .unwrap_err();
        assert!(err.contains("permission denied"), "{err}");
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let err = api
            .attempt_action("login_snapshot", false, 1_000)
            .unwrap_err();
        assert!(err.contains("cannot perform login_snapshot"), "{err}");
        assert!(
            api.audit()[0].detail().contains("dedicated method"),
            "{}",
            api.audit()[0].detail()
        );
    }
}

#[cfg(test)]
mod login_residual_tests {
    use super::*;
    use crate::model::{DesktopSession, LoginUser, SessionKind};

    #[test]
    fn residual_grammar_gaps() {
        for (input, secret) in [
            ("myPassword=hunter2x", "hunter2x"),
            ("passwordHash=hunter2x", "hunter2x"),
            ("authToken=hunter2x", "hunter2x"),
            ("apiKey=hunter2x", "hunter2x"),
            ("clientSecret=hunter2x", "hunter2x"),
            ("sessionKey=hunter2x", "hunter2x"),
            ("accessKey=hunter2x", "hunter2x"),
            ("passcode=hunter2x", "hunter2x"),
            ("csrf=hunter2x", "hunter2x"),
            ("signature=hunter2x", "hunter2x"),
            ("password%253Dhunter2x", "hunter2x"),
            ("pass%2577ord=hunter2x", "hunter2x"),
            ("password&#61;hunter2x", "hunter2x"),
            ("pass&#119;ord=hunter2x", "hunter2x"),
            ("password&equals;hunter2x", "hunter2x"),
            ("pass\\u0077ord=hunter2x", "hunter2x"),
            ("password\\u003dhunter2x", "hunter2x"),
            ("p\u{430}ssword=hunter2x", "hunter2x"),
            ("p\u{e4}ssword=hunter2x", "hunter2x"),
            (
                "https\u{ff1a}\u{ff0f}\u{ff0f}alice\u{ff1a}hunter2x\u{ff20}example.com",
                "hunter2x",
            ),
            ("alice%3Ahunter2x%40example.com", "alice"),
            ("alice%40example.com", "alice"),
            ("alice\u{ff20}example.com", "alice"),
            ("alice+tag@example.com", "alice"),
            ("alice;hunter2x@example.com", "alice"),
            ("alice|hunter2x@example.com", "alice"),
            ("alice=hunter2x@example.com", "alice"),
            ("Token abc123def456", "abc123def456"),
            ("Negotiate abc123def456", "abc123def456"),
            ("NTLM abc123def456", "abc123def456"),
            ("Bearer=hunter2x", "hunter2x"),
            (
                "Digest: username=\"alicex\", response=\"deadbeefx\"",
                "alicex",
            ),
            (
                "WWW-Authenticate: Basic realm=\"hunterrealmx\"",
                "hunterrealmx",
            ),
            ("ssh-rsa AAAAB3hunterblobx", "AAAAB3hunterblobx"),
            ("session=abc123def456; theme=dark", "abc123def456"),
            ("PHPSESSID=abc123def456", "abc123def456"),
            ("connect.sid=abc123def456", "abc123def456"),
            ("passphrase: correct horsebattery staple", "horsebattery"),
            ("password=[redacted] hunter2x", "hunter2x"),
            ("Bearer [redacted] hunter2x", "hunter2x"),
            ("password=<hunter2x>", "hunter2x"),
            ("password=<redacted> hunter2x", "hunter2x"),
            ("Password hunter2x", "hunter2x"),
            ("password is hunter2x", "hunter2x"),
            ("pass phrase: correct horsebattery", "horsebattery"),
            ("~alicex/Documents", "alicex"),
            ("/var/home/alicex/Documents", "alicex"),
            ("C:/Users/alicex/Documents", "alicex"),
            ("<password value=hunter2x/>", "hunter2x"),
            ("Authorization: Bearer [redacted] hunter2x", "hunter2x"),
            ("verification code: 123456", "123456"),
            ("security answer: hunter2x", "hunter2x"),
            ("password hint: hunter2x", "hunter2x"),
            ("password[0]=hunter2x", "hunter2x"),
            ("password=`hunter2x`", "hunter2x"),
            ("password_hunter2x", "hunter2x"),
            ("----- BEGIN PRIVATE KEY ----- hunter2x", "hunter2x"),
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains(secret), "{input:?} -> {out:?}");
        }
        for label in ["Token Ring", "Secret Garden", "Password entry"] {
            assert_eq!(redact_secrets(label), label, "{label:?}");
        }
        // `user name =` / `User Id=` redact via consumer
        // extra keys, and bare `user=` is an identity key
        // in the foundation. `uid=1000` remains an
        // innocent numeric shape by design.
        for input in ["user name = alicex", "User Id=alicex", "user=alicex"] {
            let out = redact_secrets(input);
            assert!(!out.contains("alicex"), "{input:?} -> {out:?}");
        }
        assert_eq!(redact_secrets("uid=1000"), "uid=1000");
        assert_eq!(capped_redacted("Alice\u{2026}", 80), "Alice\u{2026}");
        assert!(capped_redacted(&"Z".repeat(200), 80).starts_with("ZZZZ"));
    }

    #[test]
    fn residual_shrinkage_tail_guard() {
        // Long secret shrinks, pulling a userinfo whose `@`
        // sits past the wide scan window into the cap.
        let label = format!("password={} alice:hunter2x@example.com", "x".repeat(490));
        let out = capped_redacted(&label, 80);
        assert!(!out.contains("alice") && !out.contains("hunter"), "{out:?}");
        let label = format!("password={} alicex@example.com", "x".repeat(500));
        let out = capped_redacted(&label, 80);
        assert!(!out.contains("alicex"), "{out:?}");
    }

    #[test]
    fn residual_tree_redacts_before_shell_cap() {
        let display = format!("{} alice:hunter2x@example.com", "Z".repeat(66));
        let users = vec![LoginUser::new(
            "alicex",
            &display,
            1000,
            "/bin/bash",
            "",
            false,
        )];
        let sessions = vec![DesktopSession {
            id: "gnome".into(),
            name: format!("{} bobx@example.com", "Y".repeat(72)),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/gnome".into(),
            source: "/x".into(),
        }];
        let mut controller = GreeterController::new(users, sessions, "s".into(), "s".into());
        controller.announcement = format!("{} alice:hunter2x@example.com", "W".repeat(150));
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let tree = api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        for node in &tree {
            for field in [&node.id, &node.label, &node.value, &node.detail] {
                assert!(
                    !field.contains("alice")
                        && !field.contains("hunter")
                        && !field.contains("bobx"),
                    "tree leaked via {:?} field {field:?}",
                    node.id
                );
            }
            let dbg = format!("{node:?}");
            assert!(!dbg.contains("hunter") && !dbg.contains("alice"), "{dbg}");
        }
    }
    #[test]
    fn residual_tree_announcement_identity_and_duplicate_labels() {
        let users = vec![
            LoginUser::new("alicex", "password=hunter2x", 1000, "/bin/bash", "", false),
            LoginUser::new(
                "bobx",
                "password=correcthorsex",
                1001,
                "/bin/bash",
                "",
                false,
            ),
        ];
        let sessions = vec![DesktopSession {
            id: "gnome-secret-id".into(),
            name: "GNOME".into(),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/gnome".into(),
            source: "/x".into(),
        }];
        let mut controller = GreeterController::new(users, sessions, "s".into(), "s".into());
        controller.announcement =
            "Signing in as Alice (alicex). Session: GNOME (Wayland, gnome-secret-id).".into();
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let tree = api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        let status = tree.iter().find(|n| n.id == "status:greeter").unwrap();
        assert!(
            !status.detail.contains("alicex") && !status.detail.contains("gnome-secret-id"),
            "{:?}",
            status.detail
        );
        // Differing only in the secret value: same redacted
        // label, disambiguated by index in the tree too.
        let labels: Vec<&str> = tree
            .iter()
            .filter(|n| n.id.starts_with("user:"))
            .map(|n| n.label.as_str())
            .collect();
        assert_eq!(
            labels,
            ["password=[redacted] (1)", "password=[redacted] (2)"]
        );
    }
}

#[cfg(test)]
mod login_redact_migration_tests {
    use super::*;
    use crate::model::{DesktopSession, LoginUser, SessionKind};

    #[test]
    fn bare_code_redacts_through_capped_redacted() {
        // `code` is this crate's extra foundation key: a
        // bare one-time code with no `=`/`:` separator
        // still redacts through the production pipeline.
        assert_eq!(capped_redacted("code 123456", 80), "code [redacted]");
        assert!(!capped_redacted("code 123456", 80).contains("123456"));
    }

    #[test]
    fn announcement_wrong_account_and_session_stripped() {
        // Announcement names a non-current user and a
        // non-current session, in parentheticals and as
        // bare tokens: neither identity may stand in the
        // agent detail or the tree status detail.
        let users = vec![
            LoginUser::new("alicex", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("bobx", "Bob", 1001, "/bin/bash", "", false),
        ];
        let sessions = vec![
            DesktopSession {
                id: "gnome-wayland".into(),
                name: "GNOME".into(),
                kind: SessionKind::Wayland,
                exec: "/usr/bin/gnome".into(),
                source: "/x".into(),
            },
            DesktopSession {
                id: "kde-x11".into(),
                name: "KDE".into(),
                kind: SessionKind::X11,
                exec: "/usr/bin/kde".into(),
                source: "/y".into(),
            },
        ];
        let mut controller = GreeterController::new(users, sessions, "s".into(), "s".into());
        controller.announcement = "Signing in as Bob (bobx). Session: KDE (X11, kde-x11). \
             Failed for bobx on kde-x11."
            .into();
        let detail = announcement_for_agent(&controller);
        assert!(
            !detail.contains("bobx") && !detail.contains("kde-x11"),
            "{detail:?}"
        );
        assert!(
            detail.contains("another user") && detail.contains("another session"),
            "{detail:?}"
        );
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let tree = api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        let status = tree.iter().find(|n| n.id == "status:greeter").unwrap();
        assert!(
            !status.detail.contains("bobx") && !status.detail.contains("kde-x11"),
            "{:?}",
            status.detail
        );
    }

    #[test]
    fn announcement_selected_beyond_cap_stripped() {
        // Selected identity beyond the 512/128 readout
        // caps is still stripped, matching shell.
        let mut users: Vec<LoginUser> = (0..512)
            .map(|i| {
                LoginUser::new(
                    &format!("user{i}"),
                    "U",
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        users.push(LoginUser::new(
            "selectedx",
            "Sel",
            2000,
            "/bin/bash",
            "",
            false,
        ));
        let mut sessions: Vec<DesktopSession> = (0..128)
            .map(|i| DesktopSession {
                id: format!("sess{i}"),
                name: "S".into(),
                kind: SessionKind::Wayland,
                exec: "/usr/bin/s".into(),
                source: "/x".into(),
            })
            .collect();
        sessions.push(DesktopSession {
            id: "selected-sess".into(),
            name: "Sel".into(),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/s".into(),
            source: "/x".into(),
        });
        let mut controller = GreeterController::new(users, sessions, "s".into(), "s".into());
        controller.selected_user = 512;
        controller.selected_session = 128;
        controller.announcement = "Failed for selectedx on selected-sess.".into();
        let detail = announcement_for_agent(&controller);
        assert!(
            !detail.contains("selectedx") && !detail.contains("selected-sess"),
            "{detail:?}"
        );
        assert!(
            detail.contains("selected user") && detail.contains("selected session"),
            "{detail:?}"
        );
    }

    #[test]
    fn announcement_truncated_identity_fragment_stripped() {
        // Identity longer than the wide window: the
        // announcement is cut mid-username, leaving a
        // fragment that still names the account.
        let username = "a".repeat(2_100);
        let users = vec![
            LoginUser::new("alicex", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new(&username, "Long", 1001, "/bin/bash", "", false),
        ];
        let sessions = vec![DesktopSession {
            id: "gnome".into(),
            name: "GNOME".into(),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/gnome".into(),
            source: "/x".into(),
        }];
        let mut controller = GreeterController::new(users, sessions, "s".into(), "s".into());
        controller.announcement = format!("Failed for {username} today.");
        let detail = announcement_for_agent(&controller);
        assert!(!detail.contains("aaaa"), "{detail:?}");
        assert!(detail.starts_with("Failed for"), "{detail:?}");
    }
}

#[cfg(test)]
mod chief1141_tests {
    use super::*;
    use crate::model::{sample_sessions, LoginUser};

    #[test]
    fn chief1141_unique_tree_label_survives_collision_chain() {
        let mut taken = std::collections::HashSet::new();
        let mut candidate = "Alice (1)".to_string();
        for _ in 0..40 {
            taken.insert(candidate.clone());
            candidate = format!("{candidate} (1)");
            if candidate.chars().count() > shell::MAX_LABEL_CHARS {
                candidate = candidate.chars().take(shell::MAX_LABEL_CHARS).collect();
            }
        }
        let label = unique_tree_label("Alice", 0, &taken);
        assert!(!taken.contains(&label), "duplicate label {label:?}");
        assert!(label.chars().count() <= shell::MAX_LABEL_CHARS);
        assert_eq!(
            unique_tree_label("Alice", 0, &std::collections::HashSet::new()),
            "Alice (1)"
        );
    }

    #[test]
    fn chief1141_precapped_guard_bounded_on_huge_tail() {
        let text = format!("hello {}\u{2026}", "x".repeat(1_000_000));
        let out = capped_redacted_precapped(&text, 160);
        assert!(out.chars().count() <= 160, "{}", out.len());
    }

    #[test]
    fn chief1141_announcement_redacts_among_many_long_identities() {
        let users: Vec<LoginUser> = (0..512)
            .map(|i| {
                LoginUser::new(
                    format!("user{i}{}", "x".repeat(2_000)),
                    format!("User {i}"),
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let mut c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        c.announcement = format!(
            "Signing in as User 0 (user0{}). Enter password.",
            "x".repeat(2_000)
        );
        let out = announcement_for_agent(&c);
        assert!(!out.contains("user0"), "{out}");
        assert!(out.chars().count() <= shell::MAX_LABEL_CHARS * 2);
    }
}
