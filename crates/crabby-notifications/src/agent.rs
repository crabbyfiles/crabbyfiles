//! Semantic agent API: a UI-free facade over the notification
//! center for agents and automation, following the suite
//! pattern (crabby-clock / crabby-services): explicit
//! permissions, confirmation for destructive control, and an
//! audit entry for every mutation and every refusal.
//! Successful reads are deliberately not audited: a read
//! flood must not evict mutation/refusal records from the
//! bounded ring.
//!
//! Unlike per-app posting (default-allow, OS convention), the
//! agent API is **deny-by-default**: every capability starts
//! off and must be granted explicitly. Reading notification
//! bodies is itself a capability, because bodies can contain
//! message previews and sign-in alerts.
//!
//! Library facade only, not a network service; see README.

use crate::digest::{
    DigestPolicy, DigestStatus, MAX_DIGEST_INTERVAL_SECS, MAX_DIGEST_MAX_AGE_SECS,
    MAX_DIGEST_THRESHOLD, MIN_DIGEST_INTERVAL_SECS, MIN_DIGEST_MAX_AGE_SECS,
};
use crate::model::{
    canonical_app_id, sanitize_text, AppPermission, Center, DigestOutcome, FocusMode, HistoryEntry,
    NewNotification, Notification, PostOutcome, Urgency,
};

/// Result of an agent `flush_digest`: counts and delivery
/// only, never the summarized titles. `total`/`critical`
/// count the delivered summary, or — when `delivery` says
/// blocked/suppressed/not-due — the entries still held, so
/// a held flush never reports a dishonest zero.
#[derive(Clone, PartialEq, Eq)]
pub struct DigestFlushReport {
    pub total: usize,
    pub critical: usize,
    pub summary_id: Option<u64>,
    pub delivery: String,
}

/// Agent posting rate cap: at most this many accepted posts
/// per rolling minute, however the caller is granted.
pub const MAX_AGENT_POSTS_PER_MINUTE: usize = 10;
/// Audit ring cap (most recent entries kept).
pub const MAX_AUDIT_ENTRIES: usize = 1000;
/// Search results cap: one call never dumps the whole inbox.
pub const MAX_SEARCH_RESULTS: usize = 50;
use crate::schedule::FocusSchedule;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_dismiss: bool,
    pub can_snooze: bool,
    pub can_invoke_actions: bool,
    pub can_manage_focus: bool,
    pub can_manage_permissions: bool,
    pub can_post: bool,
    /// Destructive calls (clear all, invoke action, permission
    /// changes) need `confirmed: true` from the caller.
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    /// Deny-by-default: nothing is granted implicitly.
    fn default() -> Self {
        Self {
            can_read: false,
            can_dismiss: false,
            can_snooze: false,
            can_invoke_actions: false,
            can_manage_focus: false,
            can_manage_permissions: false,
            can_post: false,
            require_confirmation: true,
        }
    }
}

impl AgentPermissions {
    pub fn read_only() -> Self {
        Self {
            can_read: true,
            ..Self::default()
        }
    }
}

impl std::fmt::Debug for DigestFlushReport {
    /// Counts only; `delivery` is a label string a forged
    /// report could stuff with content, so it is counted,
    /// not dumped.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DigestFlushReport")
            .field("total", &self.total)
            .field("critical", &self.critical)
            .field("summary_id", &self.summary_id)
            .field(
                "delivery_chars",
                &self.delivery.chars().take(10_000).count(),
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

impl std::fmt::Debug for AuditEntry {
    /// Redacted: details name apps/schedules/actions, so
    /// `{:?}` in a log shows the verb and outcome with
    /// detail/undo counted, never dumped.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("at_unix", &self.at_unix)
            .field("action", &sanitize_text(&self.action, 64, false))
            .field("detail_chars", &self.detail.chars().take(10_000).count())
            .field("ok", &self.ok)
            .field("undo_chars", &self.undo_note.chars().take(10_000).count())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

impl std::fmt::Debug for ActionInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionInfo")
            .field("name", &self.name)
            .field("allowed", &self.allowed)
            .field("requires_confirmation", &self.requires_confirmation)
            .field("reason_chars", &self.reason.chars().take(10_000).count())
            .finish()
    }
}

/// Counts an agent can act on without reading bodies. Still
/// gated by `can_read`: even counts leak activity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    pub live: usize,
    pub unread: usize,
    pub snoozed: usize,
    pub critical: usize,
    pub history: usize,
    pub focus: FocusMode,
}

/// One row of [`AgentApi::list_redacted`]: no title, no body.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedNotification {
    pub id: u64,
    pub app_id: String,
    pub urgency: Urgency,
    pub read: bool,
    pub snoozed: bool,
    pub created_unix: i64,
    pub action_count: usize,
    pub has_body: bool,
}

impl std::fmt::Debug for RedactedNotification {
    /// The row is metadata-only; Debug keeps it that way
    /// (app id counted, not dumped).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedactedNotification")
            .field("id", &self.id)
            .field("app_id_chars", &self.app_id.chars().take(10_000).count())
            .field("urgency", &self.urgency)
            .field("read", &self.read)
            .field("snoozed", &self.snoozed)
            .field("created_unix", &self.created_unix)
            .field("action_count", &self.action_count)
            .field("has_body", &self.has_body)
            .finish()
    }
}

/// The facade owns the center and the grants. Both fields
/// are private: a public `center` let any holder read bodies
/// and mutate state (dismiss, restore, reconfigure
/// permissions) with no gate and no audit, and a public
/// `permissions` let a holder grant itself every capability.
/// Grants are fixed at construction by the host; hosts that
/// need snapshots, undo, or persistence use the gated verbs
/// (`get`, `snapshot_items`, `restore_items`,
/// `set_snoozed_until`, `app_permission`, `focus_mode`) or
/// consume the facade with `into_center`.
pub struct AgentApi {
    center: Center,
    permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    /// Accepted-post instants for the rate cap. Monotonic
    /// (`Instant`), never caller-supplied wall time: a
    /// backdated or fast-forwarded `now` cannot age entries
    /// out of the rolling minute.
    post_times: Vec<std::time::Instant>,
    /// Items this facade itself handed out via `get` /
    /// `snapshot_items` (host undo provenance). `restore_items`
    /// only accepts exact matches from this registry, consumed
    /// on use: agent-supplied fabricated notifications are not
    /// an injection path around `post`'s attribution/urgency/
    /// action restrictions.
    issued_snapshots: Vec<Notification>,
}

impl AgentApi {
    pub fn new(center: Center, permissions: AgentPermissions) -> Self {
        Self {
            center,
            permissions,
            audit: Vec::new(),
            post_times: Vec::new(),
            issued_snapshots: Vec::new(),
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        // Audit details name apps/schedules/actions: reading
        // them needs the read grant, like every other content
        // surface. Denied holders see an empty log.
        if self.permissions.can_read {
            &self.audit
        } else {
            &[]
        }
    }

    fn register_issued(&mut self, items: &[Notification]) {
        // Index the registry by id once: rescanning it per
        // item is items x registry comparisons on every
        // snapshot call, even when no ids collide. Bucket
        // order is registry order, so the exact-duplicate
        // check sees the same candidates as the old scan.
        let mut by_id: std::collections::HashMap<u64, Vec<usize>> =
            std::collections::HashMap::new();
        for (i, issued) in self.issued_snapshots.iter().enumerate() {
            by_id.entry(issued.id).or_default().push(i);
        }
        for item in items.iter().filter(|n| !n.transient) {
            let duplicate = by_id
                .get(&item.id)
                .is_some_and(|bucket| bucket.iter().any(|&i| self.issued_snapshots[i] == *item));
            if !duplicate {
                by_id
                    .entry(item.id)
                    .or_default()
                    .push(self.issued_snapshots.len());
                self.issued_snapshots.push(item.clone());
            }
        }
        // Bounded registry: oldest provenance expires first.
        let cap = self.center.item_cap().saturating_mul(2).max(1);
        if self.issued_snapshots.len() > cap {
            let excess = self.issued_snapshots.len() - cap;
            self.issued_snapshots.drain(..excess);
        }
    }

    /// The grants fixed at construction (read-only; there is
    /// deliberately no re-grant verb).
    pub fn permissions(&self) -> AgentPermissions {
        self.permissions
    }

    /// Consume the facade and hand the center back to the
    /// host (e.g. to persist it). Consuming is the point: no
    /// live facade remains that could be driven ungated.
    pub fn into_center(self) -> Center {
        self.center
    }

    /// One live notification by id, cloned (host undo
    /// snapshots). Read-gated and audited like `list`:
    /// titles/bodies are content.
    pub fn get(&mut self, id: u64, now: i64) -> Result<Option<Notification>, String> {
        self.gate_read("get", now)?;
        let item = self.center.get(id).cloned();
        if let Some(item) = &item {
            self.register_issued(std::slice::from_ref(item));
        }
        Ok(item)
    }

    /// Clone of every live item (host undo snapshot before
    /// `clear_all`). Read-gated and audited.
    pub fn snapshot_items(&mut self, now: i64) -> Result<Vec<Notification>, String> {
        self.gate_read("snapshot_items", now)?;
        let items = self.center.items().to_vec();
        self.register_issued(&items);
        Ok(items)
    }

    /// Current manual focus mode (host undo bookkeeping).
    /// Gated by the focus-management grant and audited.
    pub fn focus_mode(&mut self, now: i64) -> Result<FocusMode, String> {
        self.gate(
            "focus_mode",
            self.permissions.can_manage_focus,
            "change focus mode for",
            false,
            false,
            now,
        )?;
        let mode = self.center.focus;
        Ok(mode)
    }

    /// One app's permission row, cloned (host undo
    /// bookkeeping). Gated by the permission-management
    /// grant and audited.
    pub fn app_permission(
        &mut self,
        app_id: &str,
        now: i64,
    ) -> Result<Option<AppPermission>, String> {
        self.gate(
            "app_permission",
            self.permissions.can_manage_permissions,
            "manage app permissions for",
            false,
            false,
            now,
        )?;
        // Non-canonical ids refuse rather than sanitizing
        // onto another app's row (`mail\u{200b}` reading
        // `mail`'s row).
        let app_id = match canonical_app_id(app_id) {
            Ok(id) => id,
            Err(e) => {
                self.log(
                    now,
                    "app_permission",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        let row = self.center.permission(&app_id).cloned();
        Ok(row)
    }

    /// Restore previously dismissed/cleared items (host
    /// undo). Dismiss-class and confirmation-gated: restored
    /// content re-enters the inbox, so it is never a silent
    /// side channel around the dismiss gate. Returns how
    /// many items came back.
    pub fn restore_items(
        &mut self,
        snapshot: Vec<Notification>,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate(
            "restore_items",
            self.permissions.can_dismiss,
            "dismiss",
            true,
            confirmed,
            now,
        )?;
        // Cap the input before scanning it: more items than
        // this facade ever issued cannot all carry provenance,
        // and an unbounded snapshot would make the exact-match
        // scan below quadratic work for a guaranteed refusal.
        if snapshot.len() > self.issued_snapshots.len() + self.center.items().len() {
            self.log(
                now,
                "restore_items",
                "refused: snapshot larger than issued provenance".into(),
                false,
                "no state changed",
            );
            return Err("restore refused: items must come from get/snapshot_items".into());
        }
        // Provenance: every item must exactly match one this
        // facade issued via get/snapshot_items. Anything else
        // is fabricated content and the whole restore refuses
        // (no partial injection), consuming no provenance.
        // Items already live exactly as snapshotted (a partial
        // restore being retried after making room) need no
        // provenance: their provenance was consumed when they
        // came back, and refusing the whole retry would strand
        // the remainder. They are skipped, not re-restored.
        // Live items indexed by id once (first match, as
        // `center.get`): a linear get per snapshot item is
        // snapshot x live comparisons.
        let mut live_by_id: std::collections::HashMap<u64, &Notification> =
            std::collections::HashMap::new();
        for live in self.center.items() {
            live_by_id.entry(live.id).or_insert(live);
        }
        let snapshot: Vec<Notification> = snapshot
            .into_iter()
            .filter(|item| {
                !live_by_id.get(&item.id).is_some_and(|live| {
                    live.app_id == item.app_id
                        && live.title == item.title
                        && live.body == item.body
                        && live.created_unix == item.created_unix
                })
            })
            .collect();
        // Provenance first, claiming registry indices (no
        // clone of the registry or the snapshot): fabricated
        // items refuse before any body scan below, where the
        // blocked-app check lowercases digest bodies — on
        // unproven megabyte bodies, per permission row, that
        // was quadratic allocation work for a refusal. The
        // same-id prefilter keeps exact equality (which
        // compares bodies) off distinct-id pairs.
        let mut claimed = vec![false; self.issued_snapshots.len()];
        let mut claimed_indices: Vec<usize> = Vec::with_capacity(snapshot.len());
        // Registry indexed by id once, buckets in registry
        // order: the first unclaimed exact match is the
        // same index the old whole-registry scan found,
        // without snapshot x registry comparisons.
        let mut issued_by_id: std::collections::HashMap<u64, Vec<usize>> =
            std::collections::HashMap::new();
        for (i, issued) in self.issued_snapshots.iter().enumerate() {
            issued_by_id.entry(issued.id).or_default().push(i);
        }
        for item in &snapshot {
            match issued_by_id.get(&item.id).and_then(|bucket| {
                bucket
                    .iter()
                    .copied()
                    .find(|&i| !claimed[i] && self.issued_snapshots[i] == *item)
            }) {
                Some(i) => {
                    claimed[i] = true;
                    claimed_indices.push(i);
                }
                None => {
                    self.log(
                        now,
                        "restore_items",
                        "refused: item not from an issued snapshot".into(),
                        false,
                        "no state changed",
                    );
                    return Err("restore refused: items must come from get/snapshot_items".into());
                }
            }
        }
        // A snapshot taken before the app was blocked or its
        // history purged must not resurrect the content:
        // provenance proves it was once issued, not that it is
        // still permitted. Bodies here are proven-issued, so
        // center-bounded; each digest body lowercases once.
        // Permission verdicts cached per distinct app id
        // (the lookup rescans the permission table and
        // re-folds the id per item), and digest needles
        // folded/formatted once instead of per digest item
        // per permission row. Verdicts are the same
        // `permission()` answers, computed once each.
        let mut verdicts: std::collections::HashMap<&str, bool> = std::collections::HashMap::new();
        let mut digest_needles: Option<Vec<String>> = None;
        let blocked = snapshot.iter().any(|item| {
            let app_blocked = *verdicts.entry(item.app_id.as_str()).or_insert_with(|| {
                self.center
                    .permission(&item.app_id)
                    .is_some_and(|perm| !perm.allowed || !perm.keep_history)
            });
            if app_blocked {
                return true;
            }
            if item.app_id == crate::model::DIGEST_APP_ID {
                let needles = digest_needles.get_or_insert_with(|| {
                    self.center
                        .permissions
                        .iter()
                        .filter(|perm| !perm.allowed || !perm.keep_history)
                        .map(|perm| format!("({})", perm.app_id.to_lowercase()))
                        .collect()
                });
                let body = item.body.to_lowercase();
                return needles.iter().any(|needle| body.contains(needle.as_str()));
            }
            false
        });
        if blocked {
            self.log(
                now,
                "restore_items",
                "refused: app blocked or history off".into(),
                false,
                "no state changed",
            );
            return Err("restore refused: app is blocked or history is off".into());
        }
        // One effective instant for both expiry checks
        // (was a wall-clock read per item).
        let effective = Self::effective_now(now);
        if snapshot
            .iter()
            .any(|item| item.transient || item.is_expired(effective))
        {
            self.issued_snapshots
                .retain(|n| !n.transient && !n.is_expired(effective));
            self.log(
                now,
                "restore_items",
                "refused: transient or expired item".into(),
                false,
                "no state changed",
            );
            return Err("restore refused: transient or expired item".into());
        }
        // Consume provenance only for items that actually
        // came back: a restore that restores nothing (inbox
        // full, ids already live) must not burn the snapshot,
        // or a later retry after making room would refuse a
        // genuine undo. A restored item's provenance is
        // consumed so it cannot be replayed after a later
        // dismiss without a fresh snapshot.
        let live_before: std::collections::HashSet<u64> =
            self.center.items().iter().map(|n| n.id).collect();
        let snapshot_empty = snapshot.is_empty();
        let snapshot_ids: Vec<u64> = snapshot.iter().map(|n| n.id).collect();
        let restored = self.center.restore_items(snapshot);
        let mut consume: Vec<usize> = claimed_indices
            .into_iter()
            .zip(snapshot_ids)
            .filter(|(_, id)| !live_before.contains(id) && self.center.get(*id).is_some())
            .map(|(index, _)| index)
            .collect();
        consume.sort_unstable_by(|a, b| b.cmp(a));
        for index in consume {
            self.issued_snapshots.remove(index);
        }
        self.log(
            now,
            "restore_items",
            format!("restored {restored}"),
            restored > 0 || snapshot_empty,
            "dismiss the restored ids",
        );
        Ok(restored)
    }

    /// Set or clear one live item's snooze deadline (host
    /// undo of a snooze, replacing the old direct-field
    /// dismiss+restore hack). Snooze-gated and audited.
    pub fn set_snoozed_until(
        &mut self,
        id: u64,
        until: Option<i64>,
        now: i64,
    ) -> Result<bool, String> {
        self.set_snoozed_until_confirmed(id, until, false, now)
    }

    pub fn set_snoozed_until_confirmed(
        &mut self,
        id: u64,
        until: Option<i64>,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        // Hiding a critical item is destructive-class, like
        // clear_all(include_critical); clearing a deadline
        // (undo) is not.
        let critical = until.is_some()
            && self
                .center
                .get(id)
                .is_some_and(|n| n.urgency == Urgency::Critical);
        self.gate(
            "set_snoozed_until",
            self.permissions.can_snooze,
            "snooze",
            critical,
            confirmed,
            now,
        )?;
        let now = Self::effective_now(now);
        // Same horizon as the snooze verb (7 days): an
        // arbitrary far-future deadline would hide an item
        // indefinitely under a snooze-only grant.
        if let Some(until) = until {
            let limit = crate::model::clamp_timestamp(now)
                .saturating_add(10_080 * 60)
                .min(Self::wall_now().saturating_add(300 + 10_080 * 60));
            if until > limit {
                self.log(
                    now,
                    "set_snoozed_until",
                    format!("id {id}: refused, deadline beyond 7 days"),
                    false,
                    "no state changed",
                );
                return Err("snooze deadline beyond 7 days".into());
            }
        }
        let ok = self.center.set_snoozed_until(id, until);
        self.log(
            now,
            "set_snoozed_until",
            format!("id {id}: {}", if ok { "updated" } else { "not found" }),
            ok,
            "snooze again or clear the deadline",
        );
        Ok(ok)
    }

    /// Caller clock clamped to a window around wall time, as
    /// `post` already did: a snooze-only holder passing a
    /// far-future `now` must not mint a deadline in 2100, a
    /// backdated dismiss must not write closed<created
    /// history, and audit timestamps must not be forgeable.
    fn wall_now() -> i64 {
        crate::model::clamp_timestamp(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
        )
    }

    fn read_now(now: i64) -> i64 {
        Self::effective_now(now).max(Self::wall_now().saturating_sub(366 * 24 * 3600))
    }

    fn mutation_now(now: i64) -> i64 {
        Self::effective_now(now).max(Self::wall_now().saturating_sub(60))
    }

    fn effective_now(now: i64) -> i64 {
        // Upper bound only: a far-future caller clock cannot
        // mint far-future deadlines or age-prune the digest,
        // while a host replaying at a historical `now` (undo)
        // still works. `post` additionally lower-bounds.
        crate::model::clamp_timestamp(now).min(Self::wall_now().saturating_add(300))
    }

    fn log(&mut self, _now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // Bounded audit ring; details are sanitized/capped here
        // so no caller can smuggle control/bidi text or a
        // megabyte string into the audit surface. Callers must
        // still keep notification titles/bodies out of details
        // (redaction), this is only the backstop.
        //
        // Eviction is failure-first: a refusal flood (e.g. a
        // holder with no grants hammering gated verbs) evicts
        // older refusals, never the record of granted/successful
        // actions. A refusal arriving when the ring holds only
        // successes is dropped rather than displacing one; a
        // success evicts the oldest refusal, else the oldest
        // success (ordinary ring behaviour for granted work).
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            match self.audit.iter().position(|e| !e.ok) {
                Some(idx) => {
                    self.audit.remove(idx);
                }
                None if ok => {
                    self.audit.remove(0);
                }
                None => return,
            }
        }
        self.audit.push(AuditEntry {
            at_unix: Self::wall_now(),
            action: sanitize_text(action, 64, false),
            detail: sanitize_text(&detail, 240, false),
            ok,
            undo_note: sanitize_text(undo, 128, false),
        });
    }

    fn gate_read(&mut self, action: &str, now: i64) -> Result<(), String> {
        if !self.permissions.can_read {
            self.log(
                now,
                action,
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read notifications".into());
        }
        Ok(())
    }

    fn gate(
        &mut self,
        action: &str,
        granted: bool,
        capability: &str,
        destructive: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        if !granted {
            self.log(
                now,
                action,
                format!("refused: no {capability} permission"),
                false,
                "no state changed",
            );
            return Err(format!(
                "permission denied: agent may not {capability} notifications"
            ));
        }
        if destructive && self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                action,
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        Ok(())
    }

    pub fn list(&mut self, now: i64) -> Result<&[Notification], String> {
        self.gate_read("list", now)?;
        Ok(self.center.items())
    }

    pub fn search(&mut self, query: &str, now: i64) -> Result<Vec<&Notification>, String> {
        self.gate_read("search", now)?;
        // An empty query would dump every body; require a real
        // query, bound its length, and cap the result set.
        // Byte guard first: trimming a megabyte of whitespace
        // is a scan a guaranteed refusal should not pay.
        if query.len() > 4096 || query.trim().chars().take(257).count() > 256 {
            self.log(
                now,
                "search",
                "refused: query too long".into(),
                false,
                "no state changed",
            );
            return Err("search query is too long".into());
        }
        let query: String = query.trim().to_string();
        if query.is_empty() {
            self.log(
                now,
                "search",
                "refused: empty query".into(),
                false,
                "no state changed",
            );
            return Err("search query is empty".into());
        }
        let mut results = self.center.search(&query);
        results.truncate(MAX_SEARCH_RESULTS);
        Ok(results)
    }

    /// Metadata-only listing: ids/apps/urgency/state, never
    /// titles or bodies. For agents that need to act (dismiss,
    /// snooze) without reading message content.
    pub fn list_redacted(&mut self, now: i64) -> Result<Vec<RedactedNotification>, String> {
        self.gate_read("list_redacted", now)?;
        let now = Self::read_now(now);
        Ok(self
            .center
            .items()
            .iter()
            .map(|n| RedactedNotification {
                id: n.id,
                // Canonical identity, as every other verb
                // addresses apps: a hand-built row's raw
                // app_id must not carry control/bidi text or
                // a case-variant twin into the redacted list.
                app_id: canonical_app_id(&n.app_id)
                    .unwrap_or_else(|_| sanitize_text(&n.app_id, 128, false).to_lowercase()),
                urgency: n.urgency,
                read: n.read,
                snoozed: n.is_snoozed(now),
                created_unix: crate::model::clamp_timestamp(n.created_unix),
                action_count: n.actions.len(),
                has_body: !n.body.is_empty(),
            })
            .collect())
    }

    pub fn history(&mut self, now: i64) -> Result<&[HistoryEntry], String> {
        self.gate_read("history", now)?;
        Ok(self.center.history())
    }

    pub fn summary(&mut self, now: i64) -> Result<Summary, String> {
        self.gate_read("summary", now)?;
        Ok(self.summary_inner(now))
    }

    fn summary_inner(&self, now: i64) -> Summary {
        let now = Self::read_now(now);
        Summary {
            live: self.center.items().len(),
            unread: self.center.unread(now),
            snoozed: self.center.snoozed_count(now),
            critical: self.center.critical_count(),
            history: self.center.history().len(),
            focus: self.center.effective_focus(),
        }
    }

    /// Post a notification as an agent (deny-by-default,
    /// confirmation required, rate-capped). Attribution is
    /// forced to the agent itself — a caller may not impersonate
    /// another app (e.g. a fake security alert) — urgency is
    /// capped below Critical so agents cannot bypass DND, and
    /// actions/replacement of other items are stripped.
    pub fn post(
        &mut self,
        mut new: NewNotification,
        confirmed: bool,
        now: i64,
    ) -> Result<PostOutcome, String> {
        self.gate(
            "post",
            self.permissions.can_post,
            "post",
            true,
            confirmed,
            now,
        )?;
        // Clamp the caller clock to a window around wall time
        // so a backdated post cannot land (or expire) in the
        // distant past and a future-dated one cannot poison
        // timestamps: [wall - 60, wall + 300]. The rate cap
        // itself runs on a monotonic clock, so no caller
        // `now` — backdated, fast-forwarded in synthetic
        // steps, or rewound — can age accepted posts out of
        // the rolling minute; only real elapsed time does.
        let now = Self::effective_now(now).max(Self::wall_now().saturating_sub(60));
        let mono = std::time::Instant::now();
        self.post_times
            .retain(|t| mono.duration_since(*t) < std::time::Duration::from_secs(60));
        if self.post_times.len() >= MAX_AGENT_POSTS_PER_MINUTE {
            self.log(
                now,
                "post",
                "refused: rate limit".into(),
                false,
                "no state changed",
            );
            return Err("rate limit: too many agent posts in the last minute".into());
        }
        new.app_id = "crabby-agent".into();
        new.app_name = "Crabby Agent".into();
        if new.urgency == Urgency::Critical {
            new.urgency = Urgency::Normal;
        }
        new.actions.clear();
        new.replaces_id = None;
        new.source = crate::model::Source::Local;
        new.category = None;
        new.group_key = None;
        new.transient = false;
        new.suppress_sound = true;
        new.sound_name = None;
        new.expires_in_secs = match new.expires_in_secs {
            Some(secs) if secs > 0 => Some(secs.min(7 * 24 * 3600)),
            // Some(<=0) is the model's never-expire signal;
            // None is the default TTL. Do not conflate them.
            // Agent posts never mint never-expire items.
            Some(_) => Some(7 * 24 * 3600),
            None => None,
        };
        match crate::post::post_coalescing_reserved(&mut self.center, new, now, "crabby-agent") {
            Ok(outcome) => {
                if outcome.id.is_some() {
                    self.post_times.push(mono);
                }
                // Redacted audit: id + delivery only, never the
                // title/body the agent posted.
                let detail = format!(
                    "posted id {} ({})",
                    outcome
                        .id
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| "none".into()),
                    outcome.delivery.label()
                );
                let accepted = outcome.id.is_some();
                self.log(
                    now,
                    "post",
                    detail,
                    accepted,
                    if accepted {
                        "dismiss the posted id"
                    } else {
                        "no state changed"
                    },
                );
                Ok(outcome)
            }
            Err(e) => {
                self.log(
                    now,
                    "post",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Health probe: counts + focus only, no bodies. Still
    /// read-gated (counts leak activity).
    pub fn health(&mut self, now: i64) -> Result<String, String> {
        // Gate as "health", not via summary(): a refusal
        // audited under the wrong verb misattributes it.
        self.gate_read("health", now)?;
        let s = self.summary_inner(now);
        Ok(format!(
            "ok live={} unread={} critical={} focus={}",
            s.live,
            s.unread,
            s.critical,
            s.focus.tag()
        ))
    }

    pub fn dismiss(&mut self, id: u64, now: i64) -> Result<bool, String> {
        self.dismiss_confirmed(id, false, now)
    }

    /// Dismissing a critical item needs confirmation, like
    /// `clear_all(include_critical)`; looping single
    /// dismissals must not bypass that protection.
    pub fn dismiss_confirmed(
        &mut self,
        id: u64,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        let now = Self::effective_now(now);
        let critical = self
            .center
            .get(id)
            .is_some_and(|n| n.urgency == Urgency::Critical);
        self.gate(
            "dismiss",
            self.permissions.can_dismiss,
            "dismiss",
            critical,
            confirmed,
            now,
        )?;
        let ok = self.center.dismiss(id, now);
        self.log(
            now,
            "dismiss",
            format!("id {id}: {}", if ok { "dismissed" } else { "not found" }),
            ok,
            "closed item is in history",
        );
        Ok(ok)
    }

    pub fn snooze(&mut self, id: u64, minutes: i64, now: i64) -> Result<i64, String> {
        self.snooze_confirmed(id, minutes, false, now)
    }

    pub fn snooze_confirmed(
        &mut self,
        id: u64,
        minutes: i64,
        confirmed: bool,
        now: i64,
    ) -> Result<i64, String> {
        // Backdated caller clock must not turn snooze into
        // mark-read/digest-purge with a past deadline.
        let now = Self::effective_now(now);
        let critical = self
            .center
            .get(id)
            .is_some_and(|n| n.urgency == Urgency::Critical);
        self.gate(
            "snooze",
            self.permissions.can_snooze,
            "snooze",
            critical,
            confirmed,
            now,
        )?;
        match self.center.snooze(id, minutes, now) {
            Ok(until) => {
                self.log(
                    now,
                    "snooze",
                    format!("id {id} for {}m", minutes.clamp(1, 10_080)),
                    true,
                    "wakes automatically",
                );
                Ok(until)
            }
            Err(e) => {
                self.log(now, "snooze", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    /// Invoking an action can trigger app behavior (open, reply,
    /// approve), so it is destructive-class: confirmation-gated.
    pub fn invoke_action(
        &mut self,
        id: u64,
        action_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate(
            "invoke_action",
            self.permissions.can_invoke_actions,
            "invoke actions on",
            true,
            confirmed,
            now,
        )?;
        let now = Self::effective_now(now);
        match self.center.invoke_action(id, action_id, now) {
            Ok(action) => {
                // Sanitize before formatting: a hand-built
                // action id/label must not allocate a megabyte
                // audit string or return control/bidi text.
                let action_id = sanitize_text(&action.id, 64, false);
                self.log(
                    now,
                    "invoke_action",
                    format!("id {id} action {action_id:?}"),
                    true,
                    "app-side effect cannot be undone here",
                );
                let label = sanitize_text(&action.label, 128, false);
                Ok(if label.is_empty() { action_id } else { label })
            }
            Err(e) => {
                self.log(now, "invoke_action", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn clear_all(
        &mut self,
        include_critical: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate(
            "clear_all",
            self.permissions.can_dismiss,
            "dismiss",
            true,
            confirmed,
            now,
        )?;
        let now = Self::effective_now(now);
        let n = self.center.clear_all(now, include_critical);
        self.log(
            now,
            "clear_all",
            format!("cleared {n} (include_critical={include_critical})"),
            true,
            "closed items are in history",
        );
        Ok(n)
    }

    pub fn set_focus(&mut self, mode: FocusMode, confirmed: bool, now: i64) -> Result<(), String> {
        // Weakening focus (toward Off, or DND -> Focus) is
        // destructive-class: it lets banners through a mode
        // the user set. Strengthening is not.
        let rank = |m: FocusMode| match m {
            FocusMode::Off => 0,
            FocusMode::Focus => 1,
            FocusMode::DoNotDisturb => 2,
        };
        // Pinning a manual mode weaker than an enabled
        // schedule/quiet window also weakens the future:
        // manual Focus set at 21:59 must not override the
        // 22:00 DND window unconfirmed.
        let scheduled_max = self
            .center
            .schedules
            .schedules()
            .iter()
            .filter(|s| s.enabled)
            .map(|s| rank(s.mode))
            .max()
            .unwrap_or(0)
            .max(if self.center.quiet_hours.enabled {
                rank(FocusMode::DoNotDisturb)
            } else {
                0
            });
        let weakening = rank(mode) < rank(self.center.focus)
            || rank(mode) < rank(self.center.effective_focus())
            || (mode != FocusMode::Off && rank(mode) < scheduled_max);
        self.gate(
            "set_focus",
            self.permissions.can_manage_focus,
            "change focus mode for",
            weakening,
            confirmed,
            now,
        )?;
        let previous = self.center.focus;
        self.center.focus = mode;
        self.log(
            now,
            "set_focus",
            format!(
                "focus = {} (effective {})",
                mode.label(),
                self.center.effective_focus().label()
            ),
            true,
            &format!("set focus back to {}", previous.label()),
        );
        Ok(())
    }

    /// List focus schedules (read-gated: names/times reveal
    /// the user's routine, e.g. work hours).
    pub fn list_schedules(&mut self, now: i64) -> Result<&[FocusSchedule], String> {
        self.gate_read("list_schedules", now)?;
        Ok(self.center.schedules.schedules())
    }

    /// Add or replace a focus schedule by name. Same gate as
    /// `set_focus` (not destructive-class: it only silences
    /// future banners and is trivially reversible), audited.
    pub fn upsert_schedule(
        &mut self,
        schedule: FocusSchedule,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        // Replacing an existing schedule can weaken it
        // (disable, narrower window, DND -> Focus): that is
        // destructive-class, not "only silences".
        let name_key = crate::schedule::schedule_name_key(&schedule.name);
        let weakening = schedule.name.len() <= 512
            && self
                .center
                .schedules
                .schedules()
                .iter()
                .find(|s| crate::schedule::schedule_name_key_eq(&s.name, &name_key))
                .is_some_and(|old| {
                    old.enabled
                        && (!schedule.enabled
                            || schedule.mode != old.mode
                            || schedule.days & old.days != old.days
                            || schedule.start_min != old.start_min
                            || schedule.end_min != old.end_min)
                });
        self.gate(
            "upsert_schedule",
            self.permissions.can_manage_focus,
            "change focus mode for",
            weakening,
            confirmed,
            now,
        )?;
        let label = schedule.label();
        match self.center.schedules.upsert(schedule) {
            Ok(()) => {
                self.log(now, "upsert_schedule", label, true, "remove the schedule");
                Ok(())
            }
            Err(e) => {
                self.log(now, "upsert_schedule", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn remove_schedule(
        &mut self,
        name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        let name_key = crate::schedule::schedule_name_key(name);
        let weakening =
            name.len() <= 256
                && self.center.schedules.schedules().iter().any(|s| {
                    s.enabled && crate::schedule::schedule_name_key_eq(&s.name, &name_key)
                });
        self.gate(
            "remove_schedule",
            self.permissions.can_manage_focus,
            "change focus mode for",
            weakening,
            confirmed,
            now,
        )?;
        let removed = self.center.schedules.remove(name);
        self.log(
            now,
            "remove_schedule",
            format!(
                "{}: {}",
                sanitize_text(name, 60, false),
                if removed { "removed" } else { "not found" }
            ),
            removed,
            "re-add the schedule",
        );
        Ok(removed)
    }

    /// Change one per-app permission field: `allowed`,
    /// `banners`, `allow_in_focus`, `keep_history`, `digest`,
    /// `sound` (turning `digest` off also drops the app's
    /// queued digest entries; `sound` gates future posts'
    /// recorded sound decision, which the sound engine
    /// plays at the post site).
    pub fn set_app_permission(
        &mut self,
        app_id: &str,
        app_name: &str,
        field: &str,
        value: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate(
            "set_app_permission",
            self.permissions.can_manage_permissions,
            "manage app permissions for",
            true,
            confirmed,
            now,
        )?;
        // Validate everything before touching state: previously
        // an unknown field still created a permission row while
        // the audit claimed "no state changed".
        if !matches!(
            field,
            "allowed" | "banners" | "allow_in_focus" | "keep_history" | "digest" | "sound"
        ) {
            let e = format!(
                "unknown permission field {:?}",
                sanitize_text(field, 64, false)
            );
            self.log(
                now,
                "set_app_permission",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        // Non-canonical ids refuse rather than sanitizing
        // onto another app's row (`mail\u{200b}` blocking
        // `mail`, or a truncated long id colliding).
        let app_id = match canonical_app_id(app_id) {
            Ok(id) => id,
            Err(e) => {
                self.log(
                    now,
                    "set_app_permission",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        if !self.center.can_store_permission(&app_id) {
            let e = "permission table is full".to_string();
            self.log(
                now,
                "set_app_permission",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        // An empty/whitespace name would create a row the
        // store drops on reload, silently un-blocking the
        // app; fall back to the id as display name.
        let app_name_owned;
        let app_name = if crate::model::sanitize_text(app_name, 60, false).is_empty() {
            app_name_owned = app_id.clone();
            &app_name_owned
        } else {
            app_name
        };
        let digest_marker = format!("({})", app_id.to_lowercase());
        let mut dropped = 0usize;
        if field == "digest" {
            match self.center.set_app_digest(&app_id, app_name, value) {
                Ok(n) => dropped = n,
                Err(e) => {
                    self.log(
                        now,
                        "set_app_permission",
                        format!("refused: {e}"),
                        false,
                        "no state changed",
                    );
                    return Err(e);
                }
            }
        } else {
            let perm = self.center.permission_mut(&app_id, app_name);
            match field {
                "allowed" => perm.allowed = value,
                "banners" => perm.banners = value,
                "allow_in_focus" => perm.allow_in_focus = value,
                "sound" => perm.sound = value,
                _ => perm.keep_history = value,
            }
            // Blocking an app also drops its queued digest
            // titles; turning history off purges its existing
            // history bodies ("off means gone").
            if field == "allowed" && !value {
                dropped = self.center.digest.remove_app(&app_id);
                self.center
                    .purge_digest_summaries_for_app(&app_id, app_name);
                // Undo snapshots of a blocked app must not
                // resurrect its items later.
                self.issued_snapshots.retain(|n| {
                    n.app_id != app_id
                        && !(n.app_id == crate::model::DIGEST_APP_ID
                            && n.body.to_lowercase().contains(&digest_marker))
                });
            }
            if field == "keep_history" && !value {
                self.issued_snapshots.retain(|n| {
                    n.app_id != app_id
                        && !(n.app_id == crate::model::DIGEST_APP_ID
                            && n.body.to_lowercase().contains(&digest_marker))
                });
                self.center.purge_history_for_app(&app_id);
                // The queued digest titles are retained copies
                // too: drop them with the history bodies.
                dropped = self.center.digest.remove_app(&app_id);
                self.center
                    .purge_digest_summaries_for_app(&app_id, app_name);
            }
        }
        let _ = dropped;
        self.log(
            now,
            "set_app_permission",
            format!("{app_id} {field} = {value} (digest entries dropped: {dropped})"),
            true,
            "toggle the same field back",
        );
        Ok(())
    }

    /// Counts-only digest state (queued/critical/apps,
    /// policy, due/deferred). No titles: reading status
    /// must not become a content oracle.
    pub fn digest_status(&mut self, now: i64) -> Result<DigestStatus, String> {
        self.gate_read("digest_status", now)?;
        Ok(self.center.digest_status(Self::read_now(now)))
    }

    /// Replace the digest policy. Permission-management
    /// gated and confirmation-gated; out-of-range values
    /// are refused (audited, no state changed), never
    /// silently clamped into a policy nobody configured.
    pub fn set_digest_policy(
        &mut self,
        policy: DigestPolicy,
        confirmed: bool,
        now: i64,
    ) -> Result<DigestPolicy, String> {
        self.gate(
            "set_digest_policy",
            self.permissions.can_manage_permissions,
            "manage app permissions for",
            true,
            confirmed,
            now,
        )?;
        let valid = (MIN_DIGEST_INTERVAL_SECS..=MAX_DIGEST_INTERVAL_SECS)
            .contains(&policy.interval_secs)
            && (1..=MAX_DIGEST_THRESHOLD).contains(&policy.flush_threshold)
            && (MIN_DIGEST_MAX_AGE_SECS..=MAX_DIGEST_MAX_AGE_SECS).contains(&policy.max_age_secs);
        if !valid {
            let e = "digest policy out of range".to_string();
            self.log(
                now,
                "set_digest_policy",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let applied = self.center.set_digest_policy(policy);
        self.log(
            now,
            "set_digest_policy",
            format!(
                "enabled={} interval={} threshold={} max_age={}",
                applied.enabled,
                applied.interval_secs,
                applied.flush_threshold,
                applied.max_age_secs
            ),
            true,
            "set the previous policy back",
        );
        Ok(applied)
    }

    /// Flush the digest now into one summary notification.
    /// Dismiss-class (it drains the queue) and
    /// confirmation-gated. An empty/blocked queue is an
    /// honest `Ok(None)`-style report with total 0, not an
    /// error; the report carries counts only.
    pub fn flush_digest(&mut self, confirmed: bool, now: i64) -> Result<DigestFlushReport, String> {
        self.gate(
            "flush_digest",
            self.permissions.can_dismiss,
            "dismiss",
            true,
            confirmed,
            now,
        )?;
        // Backdated flush must not resurrect aged-out titles.
        let now = Self::mutation_now(now);
        let outcome = self.center.deliver_due_digest(now, true);
        // Honest counts in every branch: a blocked/suppressed
        // flush still holds entries, and reporting 0 would
        // tell the caller the queue drained when it did not.
        let held_critical = self
            .center
            .digest
            .entries()
            .iter()
            .filter(|e| e.urgency == Urgency::Critical)
            .count();
        let report = match &outcome {
            DigestOutcome::Delivered { summary, outcome } => DigestFlushReport {
                total: summary.total,
                critical: summary.critical,
                summary_id: outcome.id,
                delivery: outcome.delivery.label(),
            },
            DigestOutcome::Suppressed { summary, .. } => DigestFlushReport {
                total: summary.total,
                critical: summary.critical,
                summary_id: None,
                delivery: outcome.label(),
            },
            DigestOutcome::Blocked { queued }
            | DigestOutcome::NotDue { queued, .. }
            | DigestOutcome::DeferredFocus { queued, .. } => DigestFlushReport {
                total: *queued,
                critical: held_critical,
                summary_id: None,
                delivery: outcome.label(),
            },
            DigestOutcome::Empty => DigestFlushReport {
                total: 0,
                critical: 0,
                summary_id: None,
                delivery: outcome.label(),
            },
        };
        self.log(
            now,
            "flush_digest",
            format!("{} notifications ({})", report.total, report.delivery),
            report.summary_id.is_some() || report.total == 0,
            "dismiss the summary id; queued entries are not restored",
        );
        Ok(report)
    }

    /// Capability catalog for agent discovery, with honest
    /// allowed/reason per action under current permissions.
    pub fn actions(&self) -> Vec<ActionInfo> {
        let p = &self.permissions;
        let reason = |granted: bool, what: &str| -> String {
            if granted {
                "allowed".into()
            } else {
                format!("permission denied: agent may not {what}")
            }
        };
        // Conditional confirmation (critical items, focus
        // weakening): the catalog must not promise
        // confirmation-free where the verb will demand it.
        let conditional_reason = |granted: bool, what: &str, condition: &str| -> String {
            if !granted {
                format!("permission denied: agent may not {what}")
            } else if p.require_confirmation {
                format!("allowed; confirmation required for {condition}")
            } else {
                "allowed".into()
            }
        };
        let confirm_reason = |granted: bool, what: &str| -> String {
            if !granted {
                format!("permission denied: agent may not {what}")
            } else if p.require_confirmation {
                "allowed with explicit confirmation".into()
            } else {
                "allowed".into()
            }
        };
        vec![
            ActionInfo {
                name: "list",
                description: "List live notifications (app, title, body, urgency, actions)",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "list_redacted",
                description: "List live notifications as metadata only (no titles or bodies)",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "search",
                description: "Search live notifications (non-empty query, capped results)",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "summary",
                description: "Live/unread/snoozed/critical counts and focus mode",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "history",
                description: "Closed notifications with close reasons",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "post",
                description: "Post a notification as Crabby Agent (confirmation required, rate-capped, never critical; delivery obeys per-app prefs and focus/DND)",
                allowed: p.can_post,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_post, "post"),
            },
            ActionInfo {
                name: "health",
                description: "Health probe: live/unread/critical counts and focus mode",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "dismiss",
                description: "Dismiss one notification by id into history (critical needs confirmation)",
                allowed: p.can_dismiss,
                requires_confirmation: p.require_confirmation,
                reason: conditional_reason(p.can_dismiss, "dismiss notifications", "critical items"),
            },
            ActionInfo {
                name: "snooze",
                description: "Snooze one notification for N minutes (critical needs confirmation)",
                allowed: p.can_snooze,
                requires_confirmation: p.require_confirmation,
                reason: conditional_reason(p.can_snooze, "snooze notifications", "critical items"),
            },
            ActionInfo {
                name: "invoke_action",
                description: "Invoke a notification action (may trigger app behavior)",
                allowed: p.can_invoke_actions,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_invoke_actions, "invoke actions"),
            },
            ActionInfo {
                name: "clear_all",
                description: "Clear all live notifications (critical spared unless asked)",
                allowed: p.can_dismiss,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_dismiss, "dismiss notifications"),
            },
            ActionInfo {
                name: "set_focus",
                description: "Set focus mode: off, do not disturb, or focus (weakening needs confirmation)",
                allowed: p.can_manage_focus,
                requires_confirmation: p.require_confirmation,
                reason: conditional_reason(p.can_manage_focus, "change focus mode", "weakening focus"),
            },
            ActionInfo {
                name: "list_schedules",
                description: "List named weekday focus schedules",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "upsert_schedule",
                description: "Add/replace a weekday focus schedule (work hours, weeknights; weakening an enabled schedule needs confirmation)",
                allowed: p.can_manage_focus,
                requires_confirmation: p.require_confirmation,
                reason: conditional_reason(p.can_manage_focus, "change focus mode", "weakening an enabled schedule"),
            },
            ActionInfo {
                name: "remove_schedule",
                description: "Remove a focus schedule by name (removing an enabled schedule needs confirmation)",
                allowed: p.can_manage_focus,
                requires_confirmation: p.require_confirmation,
                reason: conditional_reason(p.can_manage_focus, "change focus mode", "removing an enabled schedule"),
            },
            ActionInfo {
                name: "set_app_permission",
                description: "Toggle per-app allowed/banners/allow_in_focus/keep_history/digest/sound",
                allowed: p.can_manage_permissions,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_manage_permissions, "manage app permissions"),
            },
            ActionInfo {
                name: "digest_status",
                description: "Digest queue counts and policy (no titles)",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "set_digest_policy",
                description: "Set digest enabled/interval/threshold/max-age (confirmation required)",
                allowed: p.can_manage_permissions,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_manage_permissions, "manage app permissions"),
            },
            ActionInfo {
                name: "get",
                description: "One live notification by id (host undo snapshot)",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "snapshot_items",
                description: "Clone of every live notification (host undo snapshot)",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "focus_mode",
                description: "Current manual focus mode",
                allowed: p.can_manage_focus,
                requires_confirmation: false,
                reason: reason(p.can_manage_focus, "change focus mode"),
            },
            ActionInfo {
                name: "app_permission",
                description: "One app's permission row",
                allowed: p.can_manage_permissions,
                requires_confirmation: false,
                reason: reason(p.can_manage_permissions, "manage app permissions"),
            },
            ActionInfo {
                name: "restore_items",
                description: "Restore dismissed/cleared notifications from a snapshot (confirmation required)",
                allowed: p.can_dismiss,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_dismiss, "dismiss notifications"),
            },
            ActionInfo {
                name: "set_snoozed_until",
                description: "Set or clear one notification's snooze deadline (hiding a critical item needs confirmation)",
                allowed: p.can_snooze,
                requires_confirmation: p.require_confirmation,
                reason: conditional_reason(p.can_snooze, "snooze notifications", "hiding critical items"),
            },
            ActionInfo {
                name: "flush_digest",
                description: "Deliver the queued digest summary now (confirmation required, counts-only report)",
                allowed: p.can_dismiss,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_dismiss, "dismiss notifications"),
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{seed_demo, NewNotification};

    const NOW: i64 = 1_797_372_330;

    fn seeded(perms: AgentPermissions) -> AgentApi {
        let mut center = Center::default();
        seed_demo(&mut center, NOW);
        AgentApi::new(center, perms)
    }

    #[test]
    fn deny_by_default_everything_refused_and_audited() {
        let mut api = seeded(AgentPermissions::default());
        assert!(api.list(NOW).is_err());
        assert!(api.summary(NOW).is_err());
        assert!(api.dismiss(1, NOW).is_err());
        assert!(api.snooze(1, 15, NOW).is_err());
        assert!(api.invoke_action(1, "open", true, NOW).is_err());
        assert!(api.clear_all(true, true, NOW).is_err());
        assert!(api.set_focus(FocusMode::DoNotDisturb, true, NOW).is_err());
        assert!(api.list_schedules(NOW).is_err());
        assert!(api
            .upsert_schedule(crate::schedule::FocusSchedule::work_focus(), true, NOW)
            .is_err());
        assert!(api.remove_schedule("Work", true, NOW).is_err());
        assert!(api
            .set_app_permission("mail", "Mail", "allowed", false, true, NOW)
            .is_err());
        assert!(api.digest_status(NOW).is_err());
        assert!(api
            .set_digest_policy(DigestPolicy::default(), true, NOW)
            .is_err());
        assert!(api.flush_digest(true, NOW).is_err());
        // Refusals are recorded internally, but a holder with
        // no read grant cannot read the audit log back.
        assert_eq!(api.audit.len(), 14);
        assert!(api.audit.iter().all(|a| !a.ok));
        assert!(api.audit().is_empty());
        assert!(api.actions().iter().all(|a| !a.allowed));
        // Nothing changed.
        assert_eq!(api.center.items().len(), 7);
    }

    #[test]
    fn read_only_can_list_but_not_control() {
        let mut api = seeded(AgentPermissions::read_only());
        assert_eq!(api.list(NOW).unwrap().len(), 7);
        let s = api.summary(NOW).unwrap();
        assert_eq!(s.critical, 1);
        assert!(api.dismiss(1, NOW).is_err());
    }

    #[test]
    fn destructive_needs_confirmation() {
        let perms = AgentPermissions {
            can_read: true,
            can_dismiss: true,
            can_invoke_actions: true,
            ..AgentPermissions::default()
        };
        let mut api = seeded(perms);
        assert!(api.clear_all(false, false, NOW).is_err());
        assert_eq!(api.center.items().len(), 7);
        let cleared = api.clear_all(false, true, NOW).unwrap();
        assert_eq!(cleared, 6); // critical spared
        assert_eq!(api.center.items().len(), 1);
    }

    #[test]
    fn invoke_action_flow() {
        let perms = AgentPermissions {
            can_read: true,
            can_invoke_actions: true,
            ..AgentPermissions::default()
        };
        let mut center = Center::default();
        let id = center
            .post(
                NewNotification::new("mail", "Mail", "Hi", "body").action("open", "Open"),
                NOW,
            )
            .unwrap()
            .id
            .unwrap();
        let mut api = AgentApi::new(center, perms);
        assert!(api.invoke_action(id, "open", false, NOW).is_err());
        assert_eq!(api.invoke_action(id, "open", true, NOW).unwrap(), "Open");
        assert!(api.center.items().is_empty());
        assert!(api.audit().iter().any(|a| a.ok));
    }

    #[test]
    fn sound_permission_field_gated_and_audited() {
        let mut api = AgentApi::new(Center::default(), AgentPermissions::default());
        // Deny-by-default: no grant, no change.
        assert!(api
            .set_app_permission("mail", "Mail", "sound", false, true, NOW)
            .is_err());
        api.permissions.can_manage_permissions = true;
        api.permissions.can_read = true;
        // Confirmation still required.
        assert!(api
            .set_app_permission("mail", "Mail", "sound", false, false, NOW)
            .is_err());
        api.set_app_permission("mail", "Mail", "sound", false, true, NOW)
            .unwrap();
        assert!(!api.center.permission("mail").unwrap().sound);
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "set_app_permission" && e.detail.contains("sound")));
    }

    #[test]
    fn digest_verbs_gated_counts_only_and_optout_field() {
        let perms = AgentPermissions {
            can_read: true,
            can_dismiss: true,
            can_manage_permissions: true,
            ..AgentPermissions::default()
        };
        let now = AgentApi::wall_now();
        let mut center = Center::default();
        center.focus = FocusMode::DoNotDisturb;
        center
            .post(
                NewNotification::new("mail", "Mail", "Secret title", "body"),
                now,
            )
            .unwrap();
        center
            .post(NewNotification::new("chat", "Chat", "Hello", ""), now)
            .unwrap();
        let mut api = AgentApi::new(center, perms);
        let status = api.digest_status(now).unwrap();
        assert_eq!(status.queued, 2);
        assert_eq!(status.apps, 2);
        // Policy: confirmation + range validation.
        assert!(api
            .set_digest_policy(DigestPolicy::default(), false, now)
            .is_err());
        let wild = DigestPolicy {
            interval_secs: 5,
            ..DigestPolicy::default()
        };
        assert!(api.set_digest_policy(wild, true, now).is_err());
        assert_eq!(api.center.digest.policy.interval_secs, 3600);
        let tuned = DigestPolicy {
            interval_secs: 1800,
            ..DigestPolicy::default()
        };
        assert_eq!(
            api.set_digest_policy(tuned, true, now)
                .unwrap()
                .interval_secs,
            1800
        );
        // Per-app opt-out through set_app_permission drops queued.
        api.set_app_permission("mail", "Mail", "digest", false, true, now)
            .unwrap();
        assert_eq!(api.digest_status(now).unwrap().queued, 1);
        // Flush needs confirmation; report is counts-only and
        // the audit never carries the summarized titles.
        assert!(api.flush_digest(false, now).is_err());
        let report = api.flush_digest(true, now).unwrap();
        assert_eq!(report.total, 1);
        assert!(report.summary_id.is_some());
        assert!(api.center.digest.is_empty());
        assert!(api
            .audit()
            .iter()
            .all(|a| !a.detail.contains("Secret title") && !a.detail.contains("Hello")));
        // Empty flush is an honest zero, not an error.
        assert_eq!(api.flush_digest(true, now).unwrap().total, 0);
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in ["digest_status", "set_digest_policy", "flush_digest"] {
            assert!(names.contains(&verb), "{verb}");
        }
    }

    #[test]
    fn schedule_management_gated_and_audited() {
        let perms = AgentPermissions {
            can_read: true,
            can_manage_focus: true,
            ..AgentPermissions::default()
        };
        let mut api = seeded(perms);
        assert!(api.list_schedules(NOW).unwrap().is_empty());
        api.upsert_schedule(crate::schedule::FocusSchedule::work_focus(), true, NOW)
            .unwrap();
        assert_eq!(api.list_schedules(NOW).unwrap().len(), 1);
        // Invalid schedule is refused and audited, state intact.
        let mut bad = crate::schedule::FocusSchedule::work_focus();
        bad.mode = FocusMode::Off;
        assert!(api.upsert_schedule(bad, true, NOW).is_err());
        assert_eq!(api.list_schedules(NOW).unwrap().len(), 1);
        assert!(api.remove_schedule("work", true, NOW).unwrap());
        assert!(api.list_schedules(NOW).unwrap().is_empty());
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "upsert_schedule" && a.allowed));
    }

    #[test]
    fn focus_and_permission_management() {
        let perms = AgentPermissions {
            can_manage_focus: true,
            can_manage_permissions: true,
            ..AgentPermissions::default()
        };
        let mut api = seeded(perms);
        api.set_focus(FocusMode::DoNotDisturb, true, NOW).unwrap();
        assert_eq!(api.center.focus, FocusMode::DoNotDisturb);
        assert!(api
            .set_app_permission("crabby-mail", "Crabby Mail", "bogus", true, true, NOW)
            .is_err());
        api.set_app_permission("crabby-mail", "Crabby Mail", "banners", false, true, NOW)
            .unwrap();
        assert!(!api.center.permission("crabby-mail").unwrap().banners);
    }
    #[test]
    fn audit_is_redacted_and_search_is_bounded() {
        let perms = AgentPermissions {
            can_read: true,
            can_post: true,
            can_manage_permissions: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Center::default(), perms);
        api.post(
            NewNotification::new("x", "y", "Secret sign-in code 123456", "body"),
            true,
            NOW,
        )
        .unwrap();
        assert!(
            api.audit()
                .iter()
                .all(|a| !a.detail.contains("Secret") && !a.detail.contains("123456")),
            "audit must not carry titles: {:?}",
            api.audit()
        );
        // Empty search refuses instead of dumping all bodies.
        assert!(api.search("   ", NOW).is_err());
        assert_eq!(api.search("secret", NOW).unwrap().len(), 1);
        // Redacted listing carries no title/body fields at all.
        let rows = api.list_redacted(NOW).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].app_id, "crabby-agent");
        assert!(rows[0].has_body);
        // Unknown permission field changes nothing (no row made).
        let before = api.center.permissions.len();
        assert!(api
            .set_app_permission("new-app", "New", "bogus", true, true, NOW)
            .is_err());
        assert_eq!(api.center.permissions.len(), before);
        assert!(api.center.permission("new-app").is_none());
        // Audit ring stays capped under a refusal flood.
        let mut denied = AgentApi::new(Center::default(), AgentPermissions::default());
        for i in 0..(MAX_AUDIT_ENTRIES + 500) {
            let _ = denied.list(NOW + i as i64);
        }
        assert_eq!(denied.audit.len(), MAX_AUDIT_ENTRIES);
        assert!(denied.audit().is_empty());
    }

    #[test]
    fn depth_agent_post_cannot_forge_source() {
        let perms = AgentPermissions {
            can_post: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Center::default(), perms);
        let mut fake = NewNotification::new("x", "y", "Hi", "b");
        fake.source = crate::model::Source::WindowsToast;
        let out = api.post(fake, true, NOW).unwrap();
        assert_eq!(
            api.center.get(out.id.unwrap()).unwrap().source,
            crate::model::Source::Local
        );
    }

    #[test]
    fn depth_successful_reads_are_audited_and_rate_clock_cannot_rewind() {
        // Successful reads are not audited: a read-only flood
        // must not evict mutation/refusal records from the
        // bounded ring. Refusals still are (below).
        let mut api = seeded(AgentPermissions::read_only());
        assert!(api.list(NOW).is_ok());
        assert!(api.summary(NOW).is_ok());
        assert!(api.audit().is_empty());
        assert!(api.actions().iter().any(|a| a.name == "search"));
        let perms = AgentPermissions {
            can_post: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Center::default(), perms);
        for i in 0..MAX_AGENT_POSTS_PER_MINUTE {
            api.post(
                NewNotification::new("x", "y", format!("n{i}"), ""),
                true,
                NOW + 1000,
            )
            .unwrap();
        }
        // Rewinding the caller clock must not reset the cap.
        assert!(api
            .post(NewNotification::new("x", "y", "spam", ""), true, NOW)
            .is_err());
    }

    #[test]
    fn agent_post_forces_attribution_confirmation_and_rate_cap() {
        let perms = AgentPermissions {
            can_post: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Center::default(), perms);
        let fake = || {
            NewNotification::new("crabby-security", "Crabby Security", "Sign-in alert", "act")
                .urgency(Urgency::Critical)
                .action("open", "Open")
        };
        // Unconfirmed refused; confirmed lands as Crabby Agent,
        // never critical, no actions.
        assert!(api.post(fake(), false, NOW).is_err());
        let out = api.post(fake(), true, NOW).unwrap();
        let item = api.center.get(out.id.unwrap()).unwrap().clone();
        assert_eq!(item.app_id, "crabby-agent");
        assert_eq!(item.app_name, "Crabby Agent");
        assert_eq!(item.urgency, Urgency::Normal);
        assert!(item.actions.is_empty());
        // Rate cap: 10 accepted/minute.
        for i in 0..(MAX_AGENT_POSTS_PER_MINUTE - 1) {
            api.post(
                NewNotification::new("x", "y", format!("n{i}"), ""),
                true,
                NOW + 1,
            )
            .unwrap();
        }
        assert!(api
            .post(NewNotification::new("x", "y", "spam", ""), true, NOW + 2)
            .is_err());
        assert!(api.audit.iter().any(|a| !a.ok));
        assert!(api.audit().is_empty());
        // Health is read-gated.
        assert!(api.health(NOW).is_err());
    }

    #[test]
    fn private_fields_gated_snapshot_undo_verbs() {
        // Deny-by-default: snapshot/undo/config verbs refuse
        // and audit, exactly like the original verbs. (The
        // fields themselves are private, so there is no
        // `api.center` / `api.permissions` bypass to test at
        // runtime; grants come only from construction.)
        let mut denied = seeded(AgentPermissions::default());
        assert_eq!(denied.permissions(), AgentPermissions::default());
        assert!(denied.get(1, NOW).is_err());
        assert!(denied.snapshot_items(NOW).is_err());
        assert!(denied.focus_mode(NOW).is_err());
        assert!(denied.app_permission("mail", NOW).is_err());
        assert!(denied.restore_items(Vec::new(), true, NOW).is_err());
        assert!(denied.set_snoozed_until(1, None, NOW).is_err());
        assert_eq!(denied.audit.len(), 6);
        assert!(denied.audit.iter().all(|a| !a.ok));
        assert!(denied.audit().is_empty());
        for verb in [
            "get",
            "snapshot_items",
            "focus_mode",
            "app_permission",
            "restore_items",
            "set_snoozed_until",
        ] {
            assert!(
                denied
                    .actions()
                    .iter()
                    .any(|a| a.name == verb && !a.allowed),
                "{verb}"
            );
        }

        // Granted host flow: snapshot, dismiss, restore;
        // snooze deadline set/clear; config readback.
        let perms = AgentPermissions {
            can_read: true,
            can_dismiss: true,
            can_snooze: true,
            can_manage_focus: true,
            can_manage_permissions: true,
            ..AgentPermissions::default()
        };
        let mut api = seeded(perms);
        assert_eq!(api.permissions(), perms);
        let item = api.get(1, NOW).unwrap().expect("seeded item 1");
        assert_eq!(api.snapshot_items(NOW).unwrap().len(), 7);
        assert_eq!(api.focus_mode(NOW).unwrap(), FocusMode::Off);
        assert!(api
            .app_permission("crabby-calendar", NOW)
            .unwrap()
            .is_some());
        assert!(api.app_permission("nope", NOW).unwrap().is_none());
        assert!(api.set_snoozed_until(1, Some(NOW + 900), NOW).unwrap());
        assert_eq!(
            api.get(1, NOW).unwrap().unwrap().snoozed_until_unix,
            Some(NOW + 900)
        );
        assert!(api.set_snoozed_until(1, None, NOW).unwrap());
        assert!(!api.set_snoozed_until(999_999, None, NOW).unwrap());
        assert!(api.dismiss(1, NOW).unwrap());
        // Restore is confirmation-gated.
        assert!(api.restore_items(vec![item.clone()], false, NOW).is_err());
        assert_eq!(api.restore_items(vec![item], true, NOW).unwrap(), 1);
        assert!(api.get(1, NOW).unwrap().is_some());
        // Consuming hand-back for host persistence.
        let center = api.into_center();
        assert_eq!(center.items().len(), 7);
    }

    #[test]
    fn agent_set_app_permission_blockable_on_minted_full_table() {
        let perms = AgentPermissions {
            can_manage_permissions: true,
            ..AgentPermissions::default()
        };
        let mut center = Center::default();
        for i in 0..crate::model::MAX_PERMISSIONS {
            center.permission_mut(&format!("minted{i}"), "Minted");
        }
        let mut api = AgentApi::new(center, perms);
        // Previously "permission table is full": the spammer
        // that filled the table could not be blocked.
        api.set_app_permission("spam", "Spam", "allowed", false, true, NOW)
            .unwrap();
        assert!(!api.app_permission("spam", NOW).unwrap().unwrap().allowed);
    }

    #[test]
    fn empty_name_block_survives_and_agent_post_strips_transient_sound() {
        let perms = AgentPermissions {
            can_post: true,
            can_manage_permissions: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Center::default(), perms);
        api.set_app_permission("mail", "  ", "allowed", false, true, NOW)
            .unwrap();
        let perm = api.center.permission("mail").unwrap();
        assert!(!perm.allowed && !perm.app_name.is_empty());
        let text = crate::persist::serialize(&api.center);
        let loaded = crate::persist::deserialize(&text).unwrap();
        assert!(!loaded.permission("mail").unwrap().allowed);
        let mut fake = NewNotification::new("x", "y", "Hi", "b");
        fake.transient = true;
        fake.suppress_sound = true;
        fake.sound_name = Some("../../etc/passwd".into());
        let out = api.post(fake, true, NOW).unwrap();
        let item = api.center.get(out.id.unwrap()).unwrap();
        assert!(!item.transient && item.sound_name.is_none());
    }
}

#[cfg(test)]
mod third_pass_tests {
    use super::*;
    const NOW: i64 = 1_797_372_330;

    #[test]
    fn restore_requires_issued_snapshot_provenance() {
        let perms = AgentPermissions {
            can_read: true,
            can_dismiss: true,
            can_snooze: true,
            ..AgentPermissions::default()
        };
        let mut center = Center::default();
        center
            .post(NewNotification::new("mail", "Mail", "Hi", "body"), NOW)
            .unwrap();
        let mut api = AgentApi::new(center, perms);
        // Fabricated critical bank item with an action: refused
        // whole, inbox unchanged.
        let mut fake = api.snapshot_items(NOW).unwrap()[0].clone();
        fake.id = 999;
        fake.app_id = "bank".into();
        fake.app_name = "Bank".into();
        fake.urgency = Urgency::Critical;
        assert!(api.restore_items(vec![fake], true, NOW).is_err());
        assert_eq!(api.center.items().len(), 1);
        assert!(api.center.get(999).is_none());
        // Genuine snapshot restores once; provenance consumed.
        let item = api.get(1, NOW).unwrap().unwrap();
        assert!(api.dismiss(1, NOW).unwrap());
        assert_eq!(api.restore_items(vec![item.clone()], true, NOW).unwrap(), 1);
        assert!(api.dismiss(1, NOW).unwrap());
        assert!(api.restore_items(vec![item], true, NOW).is_err());
        // Snooze deadline beyond 7 days refused.
        assert!(api
            .set_snoozed_until(1, Some(NOW + 8 * 24 * 3600), NOW)
            .is_err());
        // Audit timestamps clamped; no-read holder sees none.
        let mut denied = AgentApi::new(Center::default(), AgentPermissions::default());
        let _ = denied.list(i64::MAX);
        assert!(denied.audit().is_empty());
        assert!(denied.audit[0].at_unix <= crate::model::MAX_TIMESTAMP_UNIX);
    }

    #[test]
    fn backdated_or_fast_forwarded_clock_cannot_bypass_post_rate() {
        let perms = AgentPermissions {
            can_post: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Center::default(), perms);
        // Synthetic-clock progression (each batch a synthetic
        // hour apart, then rewound) happens in one real
        // instant: the monotonic window must still cap at 10.
        for i in 0..MAX_AGENT_POSTS_PER_MINUTE {
            api.post(
                NewNotification::new("x", "y", format!("n{i}"), ""),
                true,
                NOW + (i as i64) * 3600,
            )
            .unwrap();
        }
        assert!(api
            .post(
                NewNotification::new("x", "y", "spam", ""),
                true,
                NOW - 86_400
            )
            .is_err());
        assert!(api
            .post(
                NewNotification::new("x", "y", "spam2", ""),
                true,
                NOW + 86_400
            )
            .is_err());
        // Backdated posts are clamped near wall time, not
        // landed in the distant past.
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(api
            .center
            .items()
            .iter()
            .all(|n| n.created_unix >= wall - 120 && n.created_unix <= wall + 300));
    }

    #[test]
    fn refusal_flood_does_not_evict_audit_successes() {
        let perms = AgentPermissions {
            can_read: true,
            ..AgentPermissions::default()
        };
        let mut center = Center::default();
        crate::model::seed_demo(&mut center, NOW);
        let mut api = AgentApi::new(center, perms);
        // A granted mutation success is the record that must
        // survive; read successes are not logged at all.
        api.permissions.can_dismiss = true;
        assert!(api.dismiss(1, NOW).unwrap());
        api.permissions.can_dismiss = false;
        // No dismiss grant: flood refusals past the ring cap.
        for _ in 0..(MAX_AUDIT_ENTRIES + 500) {
            assert!(api.dismiss(1, NOW).is_err());
        }
        assert_eq!(api.audit.len(), MAX_AUDIT_ENTRIES);
        let successes: Vec<&str> = api
            .audit
            .iter()
            .filter(|e| e.ok)
            .map(|e| e.action.as_str())
            .collect();
        assert_eq!(successes, vec!["dismiss"], "successes survive");
        // A later granted success still records (evicting a
        // refusal, not a success).
        api.permissions.can_dismiss = true;
        assert!(api.dismiss(2, NOW).unwrap());
        assert_eq!(api.audit.iter().filter(|e| e.ok).count(), 2);
        assert_eq!(api.audit.len(), MAX_AUDIT_ENTRIES);
    }

    #[test]
    fn restore_caps_input_and_keeps_provenance_when_nothing_restores() {
        let perms = AgentPermissions {
            can_read: true,
            can_dismiss: true,
            ..AgentPermissions::default()
        };
        let mut center = Center::default();
        center
            .post(NewNotification::new("mail", "Mail", "Hi", "body"), NOW)
            .unwrap();
        let mut api = AgentApi::new(center, perms);
        let item = api.get(1, NOW).unwrap().unwrap();
        // Oversized input refuses before scanning and burns
        // no provenance.
        let huge = vec![item.clone(); 10_000];
        assert!(api.restore_items(huge, true, NOW).is_err());
        // Restoring a still-live item restores 0 and must not
        // consume provenance: after dismissing, the same
        // snapshot still restores.
        assert_eq!(api.restore_items(vec![item.clone()], true, NOW).unwrap(), 0);
        assert!(api.dismiss(1, NOW).unwrap());
        assert_eq!(api.restore_items(vec![item.clone()], true, NOW).unwrap(), 1);
        // Now provenance is consumed: replay refuses.
        assert!(api.dismiss(1, NOW).unwrap());
        assert!(api.restore_items(vec![item], true, NOW).is_err());
    }

    #[test]
    fn non_canonical_app_id_refused_and_blocked_flush_counts_honest() {
        let perms = AgentPermissions {
            can_read: true,
            can_dismiss: true,
            can_manage_permissions: true,
            ..AgentPermissions::default()
        };
        let now = AgentApi::wall_now();
        let mut center = Center::default();
        center.focus = FocusMode::DoNotDisturb;
        center
            .post(NewNotification::new("mail", "Mail", "Invoice", ""), now)
            .unwrap();
        center.permission_mut("sec", "Security").banners = false;
        center
            .post(
                NewNotification::new("sec", "Security", "Alert", "").urgency(Urgency::Critical),
                now,
            )
            .unwrap();
        let mut api = AgentApi::new(center, perms);
        assert_eq!(api.center.digest.len(), 2);
        // Invisible-suffix id must not block/read `mail`.
        assert!(api
            .set_app_permission("mail\u{200b}", "Mail", "allowed", false, true, now)
            .is_err());
        assert!(api.center.permission("mail").unwrap().allowed);
        assert!(api.app_permission("mail\u{200b}", now).is_err());
        // keep_history off drops the queued digest title too.
        api.set_app_permission("mail", "Mail", "keep_history", false, true, now)
            .unwrap();
        assert_eq!(api.center.digest.len(), 1);
        assert_eq!(api.center.digest.entries()[0].app_id, "sec");
        // Blocked digest app: flush reports the held counts,
        // not a dishonest zero, and drains nothing.
        api.set_app_permission(
            crate::model::DIGEST_APP_ID,
            "Crabby Digest",
            "allowed",
            false,
            true,
            now,
        )
        .unwrap();
        let report = api.flush_digest(true, now).unwrap();
        assert_eq!(report.total, 1);
        assert_eq!(report.critical, 1);
        assert!(report.summary_id.is_none());
        assert_eq!(api.center.digest.len(), 1, "held, not drained");
    }
}

#[cfg(test)]
mod fifth_pass_tests {
    use super::*;
    const NOW: i64 = 1_797_372_330;

    fn api_with(perms: AgentPermissions) -> AgentApi {
        let mut center = Center::default();
        center
            .post(NewNotification::new("mail", "Mail", "Hi", "body"), NOW)
            .unwrap();
        center
            .post(NewNotification::new("chat", "Chat", "Yo", ""), NOW)
            .unwrap();
        AgentApi::new(center, perms)
    }

    #[test]
    fn future_clock_cannot_mint_far_snooze_and_audit_is_wall() {
        let perms = AgentPermissions {
            can_snooze: true,
            can_read: true,
            ..AgentPermissions::default()
        };
        let mut api = api_with(perms);
        assert!(api
            .set_snoozed_until(1, Some(4_102_444_800), 4_102_444_800)
            .is_err());
        let until = api.snooze(1, 10_080, i64::MAX).unwrap();
        assert!(until < NOW + 30 * 24 * 3600, "until {until}");
        assert!(api.audit().iter().all(|a| a.at_unix > NOW));
    }

    #[test]
    fn restore_after_block_refused_and_partial_retry_works() {
        let perms = AgentPermissions {
            can_read: true,
            can_dismiss: true,
            can_manage_permissions: true,
            ..AgentPermissions::default()
        };
        let mut api = api_with(perms);
        let snap = api.snapshot_items(NOW).unwrap();
        assert!(api.dismiss(1, NOW).unwrap());
        api.set_app_permission("mail", "Mail", "allowed", false, true, NOW)
            .unwrap();
        assert!(api.restore_items(snap.clone(), true, NOW).is_err());
        assert!(api.center.get(1).is_none());
        // Partial restore retry: room for one, then retry whole.
        let mut api = api_with(perms);
        api.center.max_items = 2;
        let snap = api.snapshot_items(NOW).unwrap();
        assert!(api.dismiss(1, NOW).unwrap());
        assert!(api.dismiss(2, NOW).unwrap());
        api.center
            .post(NewNotification::new("x", "X", "Filler", ""), NOW)
            .unwrap();
        assert_eq!(api.restore_items(snap.clone(), true, NOW).unwrap(), 1);
        let filler = api
            .center
            .items()
            .iter()
            .find(|n| n.app_id == "x")
            .unwrap()
            .id;
        assert!(api.dismiss(filler, NOW).unwrap());
        assert_eq!(api.restore_items(snap, true, NOW).unwrap(), 1);
        assert_eq!(api.center.items().len(), 2);
    }

    #[test]
    fn focus_weakening_needs_confirmation_read_flood_keeps_audit() {
        let perms = AgentPermissions {
            can_read: true,
            can_manage_focus: true,
            ..AgentPermissions::default()
        };
        let mut api = api_with(perms);
        api.set_focus(FocusMode::DoNotDisturb, false, NOW).unwrap();
        assert!(api.set_focus(FocusMode::Focus, false, NOW).is_err());
        assert!(api.set_focus(FocusMode::Off, false, NOW).is_err());
        assert!(api.set_focus(FocusMode::Off, true, NOW).is_ok());
        let before = api.audit().len();
        for _ in 0..2000 {
            let _ = api.summary(NOW);
            let _ = api.list(NOW);
        }
        assert_eq!(api.audit().len(), before);
    }

    #[test]
    fn schedule_lookalikes_are_one_identity() {
        let mut set = crate::schedule::ScheduleSet::new();
        let mk = |name: &str| {
            crate::schedule::FocusSchedule::new(name, FocusMode::DoNotDisturb, 0x7f, 60, 120)
                .unwrap()
        };
        set.add(mk("Work Hours")).unwrap();
        assert!(set.add(mk("WORK HOURS")).is_err());
        assert!(crate::schedule::FocusSchedule::new(
            "Work\u{a0}Hours",
            FocusMode::DoNotDisturb,
            0x7f,
            60,
            120
        )
        .is_err());
        assert!(set.remove("work hours"));
        assert!(set.is_empty());
    }

    #[test]
    fn digest_body_names_omitted_groups() {
        let groups: Vec<crate::digest::DigestGroup> = (0..8)
            .map(|i| crate::digest::DigestGroup {
                app_id: format!("app{i}"),
                app_name: format!("App{i}"),
                count: 3,
                critical: 1,
                latest_unix: NOW,
                titles: (0..3)
                    .map(|j| (format!("{}-{j}", "t".repeat(118)), 1))
                    .collect(),
            })
            .collect();
        let summary = crate::digest::DigestSummary {
            generated_unix: NOW,
            total: 24,
            critical: 8,
            oldest_unix: NOW,
            newest_unix: NOW,
            groups,
        };
        let body = summary.body();
        assert!(body.chars().count() <= 1000, "{}", body.chars().count());
        assert!(body.contains("more from"), "{body}");
        assert!(body.contains("critical"), "{body}");
    }

    #[test]
    fn deserialize_cap_fill_keeps_restrictive_rows() {
        // Discover the real header from serialize output.
        let mut text = crate::persist::serialize(&Center::default());
        for i in 0..600 {
            text.push_str(&format!("app\tjunk{i}\tJunk{i}\t1\t1\t1\t1\n"));
        }
        text.push_str("app\tbank\tBank\t0\t0\t0\t0\n");
        for i in 0..20 {
            text.push_str(&format!(
                "schedule\tJunk{i}\tfocus\tmon,tue,wed,thu,fri,sat,sun\t60\t120\t0\n"
            ));
        }
        text.push_str("schedule\tNight\tdnd\tmon,tue,wed,thu,fri,sat,sun\t60\t120\t1\n");
        let center = crate::persist::deserialize(&text).unwrap();
        let bank = center
            .permission("bank")
            .expect("bank row survives cap-fill");
        assert!(!bank.allowed);
        assert!(center
            .schedules
            .schedules()
            .iter()
            .any(|s| s.name == "Night" && s.enabled));
    }
}

#[cfg(test)]
mod notifications6_tests {
    use super::*;
    use crate::schedule::{ScheduleSet, DAYS_EVERY_DAY};

    fn api_all() -> AgentApi {
        AgentApi::new(
            Center::default(),
            AgentPermissions {
                can_read: true,
                can_dismiss: true,
                can_snooze: true,
                can_invoke_actions: true,
                can_manage_focus: true,
                can_manage_permissions: true,
                can_post: true,
                require_confirmation: true,
            },
        )
    }

    #[test]
    fn case_variant_cannot_bypass_block_and_search_binds_app_id() {
        let now = AgentApi::wall_now();
        let mut center = Center::default();
        center.permission_mut("mail", "Mail").allowed = false;
        let outcome = center
            .post(NewNotification::new("MAIL", "Mail", "Hi", "body"), now)
            .unwrap();
        assert_eq!(outcome.id, None);
        assert_ne!(
            outcome.delivery.label(),
            "banner",
            "{}",
            outcome.delivery.label()
        );
        assert_eq!(center.permissions.len(), 1);
        assert_eq!(center.permissions[0].app_id, "mail");

        let mut api = api_all();
        let _ = api.center.post(
            NewNotification::new("bank-app", "Bank", "Statement", "ready"),
            now,
        );
        assert_eq!(api.search("bank-app", now).unwrap().len(), 1);
        assert!(api.search(&"x".repeat(257), now).is_err());
        assert!(api.center.search(&"x".repeat(257)).is_empty());
    }

    #[test]
    fn critical_dismiss_and_snooze_require_confirmation() {
        let now = AgentApi::wall_now();
        let mut api = api_all();
        let critical = api
            .center
            .post(
                NewNotification::new("alarm", "Alarm", "Fire", "now").urgency(Urgency::Critical),
                now,
            )
            .unwrap()
            .id
            .unwrap();
        let normal = api
            .center
            .post(NewNotification::new("mail", "Mail", "Hi", "body"), now)
            .unwrap()
            .id
            .unwrap();
        assert!(api.dismiss(critical, now).is_err());
        assert!(api.snooze(critical, 30, now).is_err());
        assert!(api
            .set_snoozed_until(critical, Some(now + 1800), now)
            .is_err());
        assert!(api.snooze_confirmed(critical, 30, true, now).is_ok());
        // Clearing a snooze deadline is not destructive.
        assert!(api.set_snoozed_until(critical, None, now).unwrap());
        assert!(api.dismiss_confirmed(critical, true, now).unwrap());
        assert!(api.dismiss(normal, now).unwrap());
    }

    #[test]
    fn transient_and_expired_items_cannot_be_restored() {
        let now = AgentApi::wall_now();
        let mut api = api_all();
        let transient_id = api
            .center
            .post(
                NewNotification::new("auth", "Auth", "Code", "123456").transient(true),
                now,
            )
            .unwrap()
            .id
            .unwrap();
        let transient = vec![api.center.get(transient_id).unwrap().clone()];
        assert!(api.center.dismiss(transient_id, now));
        assert!(api.restore_items(transient, true, now).is_err());

        let mut expiring = NewNotification::new("mail", "Mail", "Old", "body");
        expiring.expires_in_secs = Some(60);
        let expiring_id = api.center.post(expiring, now).unwrap().id.unwrap();
        let expired = vec![api.center.get(expiring_id).unwrap().clone()];
        assert!(api.center.dismiss(expiring_id, now));
        assert!(api.restore_items(expired, true, now + 120).is_err());
    }

    #[test]
    fn backdated_flush_cannot_resurrect_aged_digest() {
        let now = AgentApi::wall_now();
        let mut api = api_all();
        api.center.focus = FocusMode::DoNotDisturb;
        let mut old = NewNotification::new("mail", "Mail", "AncientTitle", "body");
        old.expires_in_secs = Some(0);
        let _ = api.center.post(old, now - 8 * 24 * 3600);
        let report = api.flush_digest(true, 0).unwrap();
        assert_eq!(report.total, 0);
        assert_eq!(report.summary_id, None);
        assert!(api
            .center
            .items()
            .iter()
            .all(|item| item.app_id != crate::model::DIGEST_APP_ID));
    }

    #[test]
    fn manual_focus_weaker_than_enabled_dnd_schedule_needs_confirmation() {
        let now = AgentApi::wall_now();
        let mut api = api_all();
        api.center
            .schedules
            .add(FocusSchedule::night_dnd())
            .unwrap();
        assert!(api.set_focus(FocusMode::Focus, false, now).is_err());
        assert!(api.set_focus(FocusMode::Focus, true, now).is_ok());
    }

    #[test]
    fn digest_summary_names_app_id_and_block_purges_it() {
        let now = AgentApi::wall_now();
        let mut api = api_all();
        api.center.focus = FocusMode::DoNotDisturb;
        let _ = api
            .center
            .post(NewNotification::new("mail", "Mail", "Hello", "body"), now);
        let report = api.flush_digest(true, now).unwrap();
        let summary_id = report.summary_id.expect("summary delivered");
        let summary = api.center.get(summary_id).unwrap();
        assert!(summary.body.contains("Mail (mail)"), "{}", summary.body);
        api.set_app_permission("mail", "Mail", "allowed", false, true, now)
            .unwrap();
        assert!(api.center.get(summary_id).is_none());
    }

    #[test]
    fn suppressed_rotating_apps_do_not_evict_victim_history() {
        let now = AgentApi::wall_now();
        let mut center = Center::default();
        center.max_history = 2;
        let victim = center
            .post(
                NewNotification::new("victim", "Victim", "KeepMe", "body"),
                now,
            )
            .unwrap()
            .id
            .unwrap();
        assert!(center.dismiss(victim, now));
        for app in ["flood1", "flood2", "flood3"] {
            center.permission_mut(app, app).allowed = false;
            let _ = center.post(NewNotification::new(app, app, "spam", "body"), now);
        }
        assert!(center.history().iter().any(|h| h.title == "KeepMe"));
    }

    #[test]
    fn action_ids_that_would_truncate_together_are_dropped() {
        let now = AgentApi::wall_now();
        let mut center = Center::default();
        let prefix = "a".repeat(63);
        let id = center
            .post(
                NewNotification::new("bank", "Bank", "Approve?", "body")
                    .action(&format!("{prefix}-approve"), "Approve")
                    .action(&format!("{prefix}-deny"), "Deny")
                    .action("ok", "OK"),
                now,
            )
            .unwrap()
            .id
            .unwrap();
        let actions = &center.get(id).unwrap().actions;
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].id, "ok");
    }

    #[test]
    fn schedule_whitespace_twin_and_huge_name_refused() {
        let mut set = ScheduleSet::new();
        set.add(
            FocusSchedule::new(
                "Work Hours",
                FocusMode::Focus,
                DAYS_EVERY_DAY,
                9 * 60,
                17 * 60,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(set
            .add(
                FocusSchedule::new(
                    "Work  Hours",
                    FocusMode::DoNotDisturb,
                    DAYS_EVERY_DAY,
                    22 * 60,
                    7 * 60,
                )
                .unwrap(),
            )
            .is_err());
        assert!(FocusSchedule::new(
            "x".repeat(10_000),
            FocusMode::Focus,
            DAYS_EVERY_DAY,
            60,
            120,
        )
        .is_err());
    }

    #[test]
    fn persist_keep_history_off_header_only_and_path_label() {
        let now = AgentApi::wall_now();
        let mut center = Center::default();
        let id = center
            .post(
                NewNotification::new("mail", "Mail", "SecretTitle6", "body"),
                now,
            )
            .unwrap()
            .id
            .unwrap();
        assert!(center.dismiss(id, now));
        center.permission_mut("mail", "Mail").keep_history = false;
        let text = crate::persist::serialize(&center);
        assert!(!text.contains("SecretTitle6"), "{text}");
        let loaded = crate::persist::deserialize(&text).unwrap();
        assert!(loaded.history().is_empty());

        assert!(crate::persist::deserialize("crabby-notifications 1\n").is_err());

        let label = crate::persist::path_label(std::path::Path::new("/tmp/a\u{1b}[31m\nb"));
        assert!(label.contains("\\u{1b}"), "{label}");
        assert!(label.contains("\\u{a}"), "{label}");
        assert!(!label.contains('\u{1b}'));
        assert!(!label.contains('\n'));
    }
}

#[cfg(test)]
mod notifications7_tests {
    use super::*;
    const NOW: i64 = 1_797_372_330;
    fn api_all() -> AgentApi {
        AgentApi::new(
            Center::default(),
            AgentPermissions {
                can_read: true,
                can_dismiss: true,
                can_snooze: true,
                can_invoke_actions: true,
                can_manage_focus: true,
                can_manage_permissions: true,
                can_post: true,
                require_confirmation: true,
            },
        )
    }
    fn api_with(perms: AgentPermissions) -> AgentApi {
        let mut center = Center::default();
        center
            .post(NewNotification::new("mail", "Mail", "Hi", "body"), NOW)
            .unwrap();
        center
            .post(NewNotification::new("chat", "Chat", "Yo", ""), NOW)
            .unwrap();
        AgentApi::new(center, perms)
    }

    #[test]
    fn reserved_identities_not_impersonable_and_backdated_snooze_refused() {
        let now = AgentApi::wall_now();
        let mut center = Center::default();
        for id in ["crabby-digest", "CRABBY-AGENT"] {
            assert!(
                center
                    .post(NewNotification::new(id, "Fake", "Hi", "body"), now)
                    .is_err(),
                "{id}"
            );
        }
        let id = center
            .post(NewNotification::new("mail", "Mail", "Hi", "body"), now)
            .unwrap()
            .id
            .unwrap();
        assert!(center.snooze(id, 1, 0).is_err());
        assert!(!center.get(id).unwrap().read);
        assert!(center.get(id).unwrap().snoozed_until_unix.is_none());
        // Canonical group clear.
        assert_eq!(center.clear_group("MAIL", now), 1);
    }

    #[test]
    fn digest_canonical_identity_and_sound_invalid_device_marker() {
        let now = AgentApi::wall_now();
        let mut queue = crate::digest::DigestQueue::default();
        let lookalike = crate::digest::DigestEntry {
            notification_id: 1,
            app_id: "mail\u{200b}".into(),
            app_name: "Mail".into(),
            title: "Hi".into(),
            urgency: Urgency::Normal,
            queued_unix: now,
        };
        assert!(!queue.enqueue(lookalike, now));
        let settings =
            crate::sound::SoundSettings::from_env_values(Some("50"), Some("bad device!"));
        assert_eq!(settings.volume_percent, 0);
        assert_eq!(settings.output_device.as_deref(), Some("invalid-device!"));
    }

    #[test]
    fn debug_redacted_catalog_honest_and_health_audited_as_health() {
        // DTO Debug never dumps content-bearing strings.
        let entry = AuditEntry {
            at_unix: NOW,
            action: "dismiss".into(),
            detail: "mail code 123456".into(),
            ok: true,
            undo_note: "secret undo".into(),
        };
        let dbg = format!("{entry:?}");
        assert!(!dbg.contains("123456") && !dbg.contains("secret"), "{dbg}");
        let row = RedactedNotification {
            id: 1,
            app_id: "mail".into(),
            urgency: Urgency::Normal,
            read: false,
            snoozed: false,
            created_unix: NOW,
            action_count: 0,
            has_body: true,
        };
        assert!(!format!("{row:?}").contains("mail"));
        let report = DigestFlushReport {
            total: 2,
            critical: 1,
            summary_id: Some(9),
            delivery: "banner code 123456".into(),
        };
        assert!(!format!("{report:?}").contains("123456"));

        // Conditional-confirmation verbs say so in the
        // catalog instead of promising confirmation-free.
        let mut api = api_all();
        for name in [
            "dismiss",
            "snooze",
            "set_snoozed_until",
            "set_focus",
            "upsert_schedule",
            "remove_schedule",
        ] {
            let info = api.actions().into_iter().find(|a| a.name == name).unwrap();
            assert!(info.requires_confirmation, "{name}");
            assert!(
                info.reason.contains("confirmation required"),
                "{name}: {}",
                info.reason
            );
        }
        // Health refusal audits as health, not summary.
        let mut denied = AgentApi::new(Center::default(), AgentPermissions::default());
        assert!(denied.health(NOW).is_err());
        assert_eq!(denied.audit[0].action, "health");
        // Focus undo note names the actual previous mode.
        api.set_focus(FocusMode::DoNotDisturb, false, NOW).unwrap();
        api.set_focus(FocusMode::Off, true, NOW).unwrap();
        assert!(
            api.audit
                .iter()
                .any(|a| a.action == "set_focus" && a.undo_note.contains("Do not disturb")),
            "{:?}",
            api.audit.iter().map(|a| &a.undo_note).collect::<Vec<_>>()
        );
    }

    #[test]
    fn redacted_rows_canonical_and_forged_restore_refuses_before_body_scan() {
        let perms = AgentPermissions {
            can_read: true,
            can_dismiss: true,
            ..AgentPermissions::default()
        };
        let mut api = api_with(perms);
        // Hand-built row identity is canonicalized in the
        // redacted list (case twin + control text).
        let rows = api.list_redacted(NOW).unwrap();
        assert!(rows.iter().all(|r| r.app_id == r.app_id.to_lowercase()));
        assert!(rows
            .iter()
            .all(|r| (0..=crate::model::MAX_TIMESTAMP_UNIX).contains(&r.created_unix)));
        // Fabricated digest summary with a huge body naming a
        // blocked app: provenance refuses it (the blocked
        // body scan never runs on unproven input), whole
        // restore refused, nothing injected.
        let snap = api.snapshot_items(NOW).unwrap();
        let mut fake = snap[0].clone();
        fake.id = 4242;
        fake.app_id = crate::model::DIGEST_APP_ID.into();
        fake.body = format!("(mail) {}", "x".repeat(1_000_000));
        assert!(api.restore_items(vec![fake], true, NOW).is_err());
        assert!(api.center.get(4242).is_none());
        // Genuine snapshot still restores after dismiss, and
        // provenance is consumed exactly once.
        let item = snap.iter().find(|n| n.app_id == "mail").unwrap().clone();
        assert!(api.dismiss(item.id, NOW).unwrap());
        assert_eq!(api.restore_items(vec![item.clone()], true, NOW).unwrap(), 1);
        assert!(api.dismiss(item.id, NOW).unwrap());
        assert!(api.restore_items(vec![item], true, NOW).is_err());
        // Oversized search query refuses without trimming it.
        assert!(api.search(&" ".repeat(100_000), NOW).is_err());
    }
}

#[cfg(test)]
mod chief0641_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn chief0641_issued_index_same_id_variants() {
        let perms = AgentPermissions {
            can_read: true,
            can_dismiss: true,
            can_snooze: true,
            ..AgentPermissions::default()
        };
        let mut center = Center::default();
        for i in 0..50 {
            center
                .post(
                    NewNotification::new("mail", "Mail", &format!("T{i}"), "body"),
                    NOW,
                )
                .unwrap();
        }
        let mut api = AgentApi::new(center, perms);
        // Re-registering the same snapshot adds no duplicates.
        let snap = api.snapshot_items(NOW).unwrap();
        let again = api.snapshot_items(NOW).unwrap();
        assert_eq!(snap.len(), 50);
        assert_eq!(again.len(), 50);
        assert_eq!(api.issued_snapshots.len(), 50);
        // A same-id variant (snoozed) registers beside the
        // original; both restore exactly once, in any order.
        let original = snap.iter().find(|n| n.title == "T0").unwrap().clone();
        api.set_snoozed_until(original.id, Some(NOW + 3600), NOW)
            .unwrap();
        let variant = api.get(original.id, NOW).unwrap().unwrap();
        assert_ne!(variant, original);
        assert_eq!(api.issued_snapshots.len(), 51);
        assert!(api.dismiss(original.id, NOW).unwrap());
        assert_eq!(api.restore_items(vec![variant], true, NOW).unwrap(), 1);
        assert!(api.dismiss(original.id, NOW).unwrap());
        assert_eq!(
            api.restore_items(vec![original.clone()], true, NOW)
                .unwrap(),
            1
        );
        assert!(api.dismiss(original.id, NOW).unwrap());
        // Provenance for both variants is now consumed.
        assert!(api.restore_items(vec![original], true, NOW).is_err());
    }
}
