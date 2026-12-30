//! Semantic agent API: a UI-free facade over the app registry
//! for agents and automation, following the suite pattern
//! (crabby-clock / crabby-calculator): explicit permissions,
//! confirmation for launching, and an audit entry for every
//! control attempt, allowed or refused.
//!
//! Sealed facade: the registry, permissions, pending launch
//! previews and audit trail are private. A caller cannot grant
//! itself permissions, mutate pins/usage, forge audit rows or
//! read raw entries behind the facade's back; the only ways in
//! or out are the gated methods below (plus the owner-level
//! [`AgentApi::into_registry`], which consumes the facade).
//! Read methods return [`AppSummary`] values, never `&AppEntry`,
//! so a read-only caller does not receive argv, working
//! directories, keywords or notes (argv can carry private
//! paths and arguments).
//!
//! The constructor sanitises the registry it is handed, because
//! `Registry`'s fields are public and a hand-built registry must
//! not smuggle trust past the facade: suite entries are replaced
//! by the canonical catalog entry for their id (a hand-built
//! `suite:clock` pointing at another program launches the real
//! Clock, not the impostor), unknown `suite:` ids and
//! non-suite entries claiming a `suite:` id are dropped,
//! duplicate ids keep the first entry, discovered entries whose
//! name shadows a suite app are dropped, control/format-spoofed
//! or oversize entries are dropped, and pins/usage are deduped,
//! pruned to surviving apps and capped. Permissions are
//! normalised (`can_launch_discovered` without `can_launch` is
//! cleared, so the action catalogue never advertises a scope
//! the gate would refuse).
//!
//! Confirmation honesty: the legacy [`AgentApi::launch`] takes
//! a bare `confirmed` bool, which cannot be bound to anything
//! beyond the call itself, so it refuses extra arguments.
//! Launches with extra arguments go through
//! [`AgentApi::preview_launch`] + [`AgentApi::commit_launch`]:
//! the preview returns the exact plan for the host to show, and
//! commit only accepts that same preview object (single-use,
//! short-lived, fingerprint-checked against the stored plan),
//! so what was confirmed is what is recorded. Nothing here
//! spawns a process: a successful launch/commit returns a
//! validated [`LaunchPlan`] and records *planned-launch* usage;
//! spawning is the host's separate step (`launch::execute`) and
//! may still fail, which the audit wording states plainly.
//!
//! The permission/confirmation gate runs before any id lookup,
//! so a refused or unconfirmed caller cannot probe which ids
//! exist. A caller without `can_read` also cannot distinguish
//! "unknown id" from "discovered app outside its launch scope"
//! or "not launchable": all three return the same generic
//! error. Read denials are not audited (the read methods take
//! `&self`); a host bus audit covers calls. `audit()`,
//! `actions()` and `health()` are host-facing introspection,
//! not agent actions. Library facade only, not a network
//! service; see README.

use std::collections::{BTreeMap, HashSet};

use crate::launch::{plan_for, LaunchPlan, MAX_PLAN_ARGS, MAX_PLAN_ARG_CHARS};
use crate::persist::{clean_app_id, MAX_PINS, MAX_USAGE_ROWS};
use crate::registry::{suite_entries, AppEntry, AppSource, Category, Registry, Usage};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_launch: bool,
    /// Launching discovered (non-suite) apps needs this on top
    /// of `can_launch`; cleared by normalisation without it.
    pub can_launch_discovered: bool,
    pub can_pin: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self::read_only()
    }
}

impl AgentPermissions {
    /// Nothing allowed, confirmation required: the fail-closed
    /// grant a host narrows from, never widens by accident.
    pub const fn denied() -> Self {
        Self {
            can_read: false,
            can_launch: false,
            can_launch_discovered: false,
            can_pin: false,
            require_confirmation: true,
        }
    }

    pub const fn read_only() -> Self {
        Self {
            can_read: true,
            can_launch: false,
            can_launch_discovered: false,
            can_pin: false,
            require_confirmation: true,
        }
    }

    /// Clear flags that are meaningless without their parent
    /// grant, so stored permissions and the action catalogue
    /// always describe the gate that actually runs.
    pub const fn normalized(self) -> Self {
        Self {
            can_launch_discovered: self.can_launch && self.can_launch_discovered,
            ..self
        }
    }

    /// The grant both sides allow: a host can intersect a
    /// requested grant with its own ceiling. Confirmation is
    /// required if either side requires it (fail-closed).
    pub const fn intersect(self, other: Self) -> Self {
        Self {
            can_read: self.can_read && other.can_read,
            can_launch: self.can_launch && other.can_launch,
            can_launch_discovered: self.can_launch_discovered && other.can_launch_discovered,
            can_pin: self.can_pin && other.can_pin,
            require_confirmation: self.require_confirmation || other.require_confirmation,
        }
        .normalized()
    }

    /// True when every capability `self` grants is also granted
    /// by `cap`, and `self` is at least as strict about
    /// confirmation.
    pub const fn is_subset_of(self, cap: Self) -> bool {
        let (s, c) = (self.normalized(), cap.normalized());
        (!s.can_read || c.can_read)
            && (!s.can_launch || c.can_launch)
            && (!s.can_launch_discovered || c.can_launch_discovered)
            && (!s.can_pin || c.can_pin)
            && (!c.require_confirmation || s.require_confirmation)
    }
}

/// One audited control attempt. `seq` is monotonic from 1 for
/// the life of the facade, so a host can detect a dropped head
/// of the bounded trail (see [`AgentApi::audit_dropped`]).
/// `confirmed` records whether the caller presented
/// confirmation; it is not proof a human saw anything — that
/// binding is the host's job, narrowed by preview/commit for
/// argument-carrying launches.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub confirmed: bool,
    pub undo_note: String,
}

impl std::fmt::Debug for AuditEntry {
    /// Redacted: detail/undo can name app ids, so only their
    /// lengths are shown. The fields themselves stay available
    /// to the host through `audit()`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("seq", &self.seq)
            .field("at_unix", &self.at_unix)
            .field("action", &self.action)
            .field("detail_chars", &self.detail.chars().count())
            .field("ok", &self.ok)
            .field("confirmed", &self.confirmed)
            .field("undo_note_chars", &self.undo_note.chars().count())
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
            .field("description", &self.description)
            .field("allowed", &self.allowed)
            .field("requires_confirmation", &self.requires_confirmation)
            .field("reason_chars", &self.reason.chars().count())
            .finish()
    }
}

/// What a read-permitted caller learns about one app. Deliberately
/// excludes argv, working directory, keywords, icon name and the
/// free-text note: none of those are needed to choose an app, and
/// argv/working-dir can carry private paths. Name/description are
/// control/format-cleaned and length-capped.
#[derive(Clone, PartialEq, Eq)]
pub struct AppSummary {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: Category,
    pub source: AppSource,
    pub terminal: bool,
    pub launchable: bool,
    pub pinned: bool,
}

impl std::fmt::Debug for AppSummary {
    /// Redacted: a discovered app's id/name/description can
    /// reveal installed software, so Debug shows shape only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppSummary")
            .field("id_chars", &self.id.chars().count())
            .field("name_chars", &self.name.chars().count())
            .field("description_chars", &self.description.chars().count())
            .field("category", &self.category)
            .field("source", &self.source)
            .field("terminal", &self.terminal)
            .field("launchable", &self.launchable)
            .field("pinned", &self.pinned)
            .finish()
    }
}

/// Counts-only posture for the host. App/pin/usage counts are
/// `None` without `can_read`, so a blind caller cannot learn
/// how much is installed through the health surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthInfo {
    pub can_read: bool,
    pub can_launch: bool,
    pub can_launch_discovered: bool,
    pub can_pin: bool,
    pub require_confirmation: bool,
    pub apps: Option<usize>,
    pub pinned: Option<usize>,
    pub usage_rows: Option<usize>,
    pub audit_entries: usize,
    pub audit_dropped: u64,
    pub pending_launches: usize,
}

/// Audit entries retained; older entries are dropped in batches
/// so a caller looping refused launches cannot grow memory (or
/// per-call memmove cost) without bound. The most recent
/// attempts are always kept; [`AgentApi::audit_dropped`] counts
/// what was dropped.
pub const MAX_AUDIT_ENTRIES: usize = 512;
pub const MAX_AUDIT_DETAIL_CHARS: usize = 256;
/// Apps the facade will hold after constructor sanitisation.
pub const MAX_AGENT_APPS: usize = 4096;
/// Caps on read result sizes, so one call cannot materialise an
/// unbounded summary list. `list_apps` truncates in its sorted
/// order; callers needing a specific app use search/get_app.
pub const MAX_LIST_RESULTS: usize = 1024;
pub const MAX_SEARCH_RESULTS: usize = 256;
pub const MAX_SECTION_RESULTS: usize = 256;
pub const MAX_QUERY_CHARS: usize = 256;
/// Extra-argument caps for previewed launches, checked before
/// any cloning into a plan. Tighter than the plan caps: an
/// agent appending arguments is the exception, not the norm.
pub const MAX_EXTRA_ARGS: usize = 32;
pub const MAX_EXTRA_ARG_CHARS: usize = 4096;
pub const MAX_EXTRA_ARGS_TOTAL_CHARS: usize = 16_384;
/// Live previews held at once; the oldest is evicted (its
/// commit then fails as unknown) rather than growing unbounded.
pub const MAX_PENDING_LAUNCHES: usize = 16;
/// A preview must be committed within this window of the
/// caller-supplied clock, and not before it was issued.
pub const LAUNCH_PREVIEW_TTL_SECS: i64 = 300;
/// Caller-supplied timestamps must lie in `0..=MAX_UNIX_SECS`
/// (2100-01-01 UTC). A hostile or broken clock must not poison
/// usage history or the audit trail with negative/far-future
/// times that would pin an app "recent" forever.
pub const MAX_UNIX_SECS: i64 = 4_102_444_800;

const MAX_NAME_CHARS: usize = 256;
const MAX_TEXT_CHARS: usize = 2048;
const MAX_WORKING_DIR_CHARS: usize = 4096;
const MAX_SUMMARY_NAME_CHARS: usize = 128;
const MAX_SUMMARY_DESC_CHARS: usize = 512;

fn clean_capped(s: &str, cap: usize) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || crate::is_format_spoof(c) {
                '?'
            } else {
                c
            }
        })
        .take(cap)
        .collect()
}

fn clean_detail(s: &str) -> String {
    clean_capped(s, MAX_AUDIT_DETAIL_CHARS)
}

/// App-id prefix for an audit detail, capped at the detail
/// ceiling before formatting: refusals that run before id
/// validation must not copy a megabyte caller id into a
/// string `clean_detail` then truncates. The capped detail
/// is unchanged (the id leads it).
fn audit_id(app_id: &str) -> String {
    app_id.chars().take(MAX_AUDIT_DETAIL_CHARS).collect()
}

fn valid_now(now: i64) -> bool {
    (0..=MAX_UNIX_SECS).contains(&now)
}

/// FNV-1a fingerprint of a plan, length-prefixed per field so
/// field boundaries cannot be shifted to collide. Binding
/// within one process only — not a cryptographic MAC; the
/// unforgeable part is that `LaunchPreview`'s fields are
/// private and commit compares against the stored plan.
fn plan_fingerprint(plan: &LaunchPlan) -> u64 {
    fn mix(h: &mut u64, bytes: &[u8]) {
        for &b in (bytes.len() as u64).to_le_bytes().iter().chain(bytes) {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    mix(&mut h, plan.app_id.as_bytes());
    mix(&mut h, plan.program.as_bytes());
    for arg in &plan.args {
        mix(&mut h, arg.as_bytes());
    }
    match &plan.working_dir {
        Some(dir) => mix(&mut h, dir.as_bytes()),
        None => mix(&mut h, &[]),
    }
    mix(&mut h, &[u8::from(plan.needs_terminal)]);
    h
}

/// A previewed launch: the exact plan the host shows for
/// confirmation, plus the single-use token commit checks.
/// Fields are private so a caller cannot forge or edit a
/// preview; cloning is harmless because commit consumes the
/// token in the facade.
#[derive(Clone)]
pub struct LaunchPreview {
    token: u64,
    plan: LaunchPlan,
    issued_at_unix: i64,
    expires_at_unix: i64,
    fingerprint: u64,
}

impl LaunchPreview {
    pub fn plan(&self) -> &LaunchPlan {
        &self.plan
    }
    pub fn app_id(&self) -> &str {
        &self.plan.app_id
    }
    pub fn issued_at_unix(&self) -> i64 {
        self.issued_at_unix
    }
    pub fn expires_at_unix(&self) -> i64 {
        self.expires_at_unix
    }
}

impl std::fmt::Debug for LaunchPreview {
    /// Redacted: the token is a capability and the plan's argv
    /// can carry private paths; neither belongs in a log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchPreview")
            .field("arg_count", &self.plan.args.len())
            .field("needs_terminal", &self.plan.needs_terminal)
            .field("issued_at_unix", &self.issued_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

struct PendingLaunch {
    token: u64,
    plan: LaunchPlan,
    issued_at_unix: i64,
    expires_at_unix: i64,
    fingerprint: u64,
}

pub struct AgentApi {
    registry: Registry,
    permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: u64,
    next_seq: u64,
    next_token: u64,
    pending: Vec<PendingLaunch>,
}

impl std::fmt::Debug for AgentApi {
    /// Redacted: counts and permission posture only — no app
    /// ids/names, argv, pins or audit details.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentApi")
            .field("apps", &self.registry.apps.len())
            .field("pinned", &self.registry.pinned.len())
            .field("usage_rows", &self.registry.usage.len())
            .field("permissions", &self.permissions)
            .field("audit_entries", &self.audit.len())
            .field("audit_dropped", &self.audit_dropped)
            .field("pending_launches", &self.pending.len())
            .finish()
    }
}

/// Name key for suite-shadowing: padding, repeated whitespace
/// and case must not let a discovered entry pose as a suite app
/// next to the real one. (Format characters already disqualify
/// an entry outright, so they need no handling here.)
fn shadow_key(name: &str) -> String {
    // Join in one pass into one buffer (was a Vec collect,
    // a join allocation, then the fold allocation). The
    // fold itself stays a str fold (final-sigma handling).
    let mut joined = String::with_capacity(name.len());
    for word in name.split_whitespace() {
        if !joined.is_empty() {
            joined.push(' ');
        }
        joined.push_str(word);
    }
    joined.to_lowercase()
}

fn entry_shape_ok(e: &AppEntry) -> bool {
    clean_app_id(&e.id).is_some()
        && !e.name.trim().is_empty()
        && e.name.chars().take(MAX_NAME_CHARS + 1).count() <= MAX_NAME_CHARS
        && !e
            .name
            .chars()
            .any(|c| c.is_control() || crate::is_format_spoof(c))
        && e.description.chars().take(MAX_TEXT_CHARS + 1).count() <= MAX_TEXT_CHARS
        && e.keywords.chars().take(MAX_TEXT_CHARS + 1).count() <= MAX_TEXT_CHARS
        && e.note.chars().take(MAX_TEXT_CHARS + 1).count() <= MAX_TEXT_CHARS
        && e.icon_name.chars().take(MAX_NAME_CHARS + 1).count() <= MAX_NAME_CHARS
        && e.argv.len() <= MAX_PLAN_ARGS + 1
        && e.argv
            .iter()
            .all(|a| a.chars().take(MAX_PLAN_ARG_CHARS + 1).count() <= MAX_PLAN_ARG_CHARS)
        && e.working_dir.as_ref().is_none_or(|d| {
            d.chars().take(MAX_WORKING_DIR_CHARS + 1).count() <= MAX_WORKING_DIR_CHARS
        })
}

/// Sanitise a handed-in registry (see module docs). Deterministic:
/// suite entries in catalog order, then surviving non-suite
/// entries in input order, first id wins.
fn sanitize_registry(input: Registry) -> Registry {
    let canonical = suite_entries();
    let suite_names: HashSet<String> = canonical.iter().map(|e| shadow_key(&e.name)).collect();
    let mut apps: Vec<AppEntry> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    // Suite first, canonicalised: a present suite id always
    // resolves to the catalog entry, whatever argv/name the
    // handed-in registry claimed for it.
    // Suite ids present in the input, collected once: the
    // per-catalog-entry rescan was catalog x input apps.
    let present_suite: HashSet<&str> = input
        .apps
        .iter()
        .filter(|e| e.source == AppSource::Suite)
        .map(|e| e.id.as_str())
        .collect();
    for canon in &canonical {
        if present_suite.contains(canon.id.as_str()) && seen.insert(canon.id.clone()) {
            apps.push(canon.clone());
        }
    }
    for mut e in input.apps {
        if apps.len() >= MAX_AGENT_APPS {
            break;
        }
        if e.source == AppSource::Suite || e.id.starts_with("suite:") {
            continue; // handled above, or provenance spoof
        }
        if !entry_shape_ok(&e) || seen.contains(&e.id) {
            continue;
        }
        if suite_names.contains(&shadow_key(&e.name)) {
            continue;
        }
        // Free-text fields are cleaned in place so no later
        // surface (summary, plan error, audit) can be spoofed
        // by them. argv/working_dir are left for plan_for's
        // launch-time validation; arguments may legitimately
        // contain newlines.
        e.description = clean_capped(&e.description, MAX_TEXT_CHARS);
        e.keywords = clean_capped(&e.keywords, MAX_TEXT_CHARS);
        e.note = clean_capped(&e.note, MAX_SUMMARY_DESC_CHARS);
        e.icon_name = clean_capped(&e.icon_name, MAX_NAME_CHARS);
        seen.insert(e.id.clone());
        apps.push(e);
    }
    let live: HashSet<&str> = apps.iter().map(|e| e.id.as_str()).collect();
    let mut pinned: Vec<String> = Vec::new();
    let mut pinned_seen: HashSet<String> = HashSet::new();
    for id in input.pinned {
        if pinned.len() >= MAX_PINS {
            break;
        }
        if live.contains(id.as_str()) && pinned_seen.insert(id.clone()) {
            pinned.push(id);
        }
    }
    let mut usage_rows: Vec<(String, Usage)> = input
        .usage
        .into_iter()
        .filter(|(id, u)| live.contains(id.as_str()) && u.launches > 0)
        .map(|(id, mut u)| {
            u.last_launched_unix = u.last_launched_unix.clamp(0, MAX_UNIX_SECS);
            (id, u)
        })
        .collect();
    // Cap deterministically, keeping the most recent rows
    // (ties: more launches, then id) rather than whichever ids
    // happen to sort first.
    usage_rows.sort_by(|a, b| {
        b.1.last_launched_unix
            .cmp(&a.1.last_launched_unix)
            .then(b.1.launches.cmp(&a.1.launches))
            .then(a.0.cmp(&b.0))
    });
    usage_rows.truncate(MAX_USAGE_ROWS);
    let usage: BTreeMap<String, Usage> = usage_rows.into_iter().collect();
    Registry {
        apps,
        pinned,
        usage,
    }
}

impl AgentApi {
    pub fn new(registry: Registry, permissions: AgentPermissions) -> Self {
        Self {
            registry: sanitize_registry(registry),
            permissions: permissions.normalized(),
            audit: Vec::new(),
            audit_dropped: 0,
            next_seq: 1,
            next_token: 1,
            pending: Vec::new(),
        }
    }

    /// The normalised grant actually in force. Mutating the
    /// returned copy changes nothing.
    pub fn permissions(&self) -> AgentPermissions {
        self.permissions
    }

    /// Owner-level extraction: consumes the facade and returns
    /// the sanitised registry (pins/usage as the agent left
    /// them) for the host to persist. There is no borrowing
    /// accessor: a `&Registry` would bypass the read gate.
    pub fn into_registry(self) -> Registry {
        self.registry
    }

    pub fn health(&self) -> HealthInfo {
        let read = self.permissions.can_read;
        HealthInfo {
            can_read: read,
            can_launch: self.permissions.can_launch,
            can_launch_discovered: self.permissions.can_launch_discovered,
            can_pin: self.permissions.can_pin,
            require_confirmation: self.permissions.require_confirmation,
            apps: read.then_some(self.registry.apps.len()),
            pinned: read.then_some(self.registry.pinned.len()),
            usage_rows: read.then_some(self.registry.usage.len()),
            audit_entries: self.audit.len(),
            audit_dropped: self.audit_dropped,
            pending_launches: self.pending.len(),
        }
    }

    fn log(
        &mut self,
        now: i64,
        action: &str,
        detail: String,
        ok: bool,
        confirmed: bool,
        undo: &str,
    ) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            // Batch-drain the oldest half: amortised O(1) per
            // entry under refusal spam, newest always kept.
            let drain = MAX_AUDIT_ENTRIES / 2;
            drop(self.audit.drain(..drain));
            self.audit_dropped = self.audit_dropped.saturating_add(drain as u64);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.audit.push(AuditEntry {
            seq,
            // The refusal of an invalid timestamp is itself
            // audited, under a clamped stamp so the trail stays
            // in range; the detail records the refusal.
            at_unix: now.clamp(0, MAX_UNIX_SECS),
            action: action.to_string(),
            detail: clean_detail(&detail),
            ok,
            confirmed,
            undo_note: clean_detail(undo),
        });
    }

    fn read_gate(&self) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err("permission denied: agent may not read the launcher".into())
        }
    }

    fn summary(&self, e: &AppEntry) -> AppSummary {
        AppSummary {
            id: e.id.clone(),
            name: clean_capped(&e.name, MAX_SUMMARY_NAME_CHARS),
            description: clean_capped(&e.description, MAX_SUMMARY_DESC_CHARS),
            category: e.category,
            source: e.source,
            terminal: e.terminal,
            launchable: e.launchable,
            pinned: self.registry.is_pinned(&e.id),
        }
    }

    fn summaries(&self, entries: Vec<&AppEntry>, cap: usize) -> Vec<AppSummary> {
        entries
            .into_iter()
            .take(cap)
            .map(|e| self.summary(e))
            .collect()
    }

    /// List apps, optionally restricted to one category,
    /// capped at [`MAX_LIST_RESULTS`] in sorted order.
    pub fn list_apps(&self, category: Option<Category>) -> Result<Vec<AppSummary>, String> {
        self.read_gate()?;
        let rows = match category {
            Some(c) => self.registry.by_category(c),
            None => self.registry.all_sorted(),
        };
        Ok(self.summaries(rows, MAX_LIST_RESULTS))
    }

    fn validate_query(query: &str) -> Result<(), String> {
        // Bounded count: a hostile megabyte query is refused
        // after cap+1 chars, not walked whole first. The
        // length error still precedes the control-char error.
        if query.chars().take(MAX_QUERY_CHARS + 1).count() > MAX_QUERY_CHARS {
            return Err(format!(
                "invalid search query: longer than {MAX_QUERY_CHARS} characters"
            ));
        }
        if query
            .chars()
            .any(|c| c.is_control() || crate::is_format_spoof(c))
        {
            return Err(
                "invalid search query: control or format characters are not searchable".into(),
            );
        }
        Ok(())
    }

    /// Ranked search, same semantics as the GUI search box.
    /// Frecency uses the wall clock; use [`Self::search_at`]
    /// for a deterministic clock.
    pub fn search(
        &self,
        query: &str,
        category: Option<Category>,
    ) -> Result<Vec<AppSummary>, String> {
        self.search_at(query, category, crate::now_unix().clamp(0, MAX_UNIX_SECS))
    }

    pub fn search_at(
        &self,
        query: &str,
        category: Option<Category>,
        now: i64,
    ) -> Result<Vec<AppSummary>, String> {
        self.read_gate()?;
        Self::validate_query(query)?;
        if !valid_now(now) {
            return Err("invalid timestamp: outside the supported range".into());
        }
        Ok(self.summaries(
            self.registry.search_at(query, category, now),
            MAX_SEARCH_RESULTS,
        ))
    }

    pub fn get_app(&self, app_id: &str) -> Result<Option<AppSummary>, String> {
        self.read_gate()?;
        if clean_app_id(app_id).is_none() {
            return Err("invalid app id".into());
        }
        Ok(self.registry.get(app_id).map(|e| self.summary(e)))
    }

    pub fn is_pinned(&self, app_id: &str) -> Result<bool, String> {
        self.read_gate()?;
        if clean_app_id(app_id).is_none() {
            return Err("invalid app id".into());
        }
        Ok(self.registry.is_pinned(app_id))
    }

    pub fn pinned(&self) -> Result<Vec<AppSummary>, String> {
        self.read_gate()?;
        Ok(self.summaries(self.registry.pinned_apps(), MAX_SECTION_RESULTS))
    }

    /// Recent/frequent/suggested sections. `limit` is clamped
    /// to [`MAX_SECTION_RESULTS`]; 0 returns an empty section.
    pub fn recent(&self, limit: usize) -> Result<Vec<AppSummary>, String> {
        self.read_gate()?;
        Ok(self.summaries(
            self.registry.recent(limit.min(MAX_SECTION_RESULTS)),
            MAX_SECTION_RESULTS,
        ))
    }

    pub fn frequent(&self, limit: usize) -> Result<Vec<AppSummary>, String> {
        self.read_gate()?;
        Ok(self.summaries(
            self.registry.frequent(limit.min(MAX_SECTION_RESULTS)),
            MAX_SECTION_RESULTS,
        ))
    }

    pub fn suggested(&self, limit: usize, now: i64) -> Result<Vec<AppSummary>, String> {
        self.read_gate()?;
        if !valid_now(now) {
            return Err("invalid timestamp: outside the supported range".into());
        }
        Ok(self.summaries(
            self.registry.suggested(limit.min(MAX_SECTION_RESULTS), now),
            MAX_SECTION_RESULTS,
        ))
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let p = self.permissions;
        let read_reason = if p.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let scope = if p.can_launch_discovered {
            "suite and discovered apps"
        } else {
            "suite apps only"
        };
        let launch_reason = if !p.can_launch {
            "permission denied: agent may not launch apps".to_string()
        } else if p.require_confirmation {
            format!(
                "allowed with explicit confirmation ({scope}); plan only, nothing is spawned; extra arguments require preview_launch/commit_launch"
            )
        } else {
            format!(
                "allowed ({scope}); plan only, nothing is spawned; extra arguments require preview_launch/commit_launch"
            )
        };
        let preview_reason = if !p.can_launch {
            "permission denied: agent may not launch apps".to_string()
        } else {
            format!(
                "allowed ({scope}); returns the exact plan for confirmation, records and spawns nothing"
            )
        };
        let commit_reason = if !p.can_launch {
            "permission denied: agent may not launch apps".to_string()
        } else if p.require_confirmation {
            "allowed with explicit confirmation of the previewed plan; single-use preview, plan only, nothing is spawned"
                .to_string()
        } else {
            "allowed for a previewed plan; single-use preview, plan only, nothing is spawned"
                .to_string()
        };
        let pin_reason = if !p.can_pin {
            "permission denied: agent may not change pins".to_string()
        } else if p.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        vec![
            ActionInfo {
                name: "list_apps",
                description: "List registry apps, optionally by category (summaries, capped)",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "search",
                description: "Ranked app search over name, keywords and description",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "pinned_recent_frequent",
                description: "Pinned, recent, frequent and suggested app sections; pin state",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "get_app",
                description: "One app summary by id",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: read_reason,
            },
            ActionInfo {
                name: "launch",
                description: "Validate and record a planned launch without extra arguments; returns the exact argv plan, spawns nothing",
                allowed: p.can_launch,
                requires_confirmation: p.require_confirmation,
                reason: launch_reason,
            },
            ActionInfo {
                name: "preview_launch",
                description: "Preview a launch (extra arguments allowed) as an exact argv plan for confirmation",
                allowed: p.can_launch,
                requires_confirmation: false,
                reason: preview_reason,
            },
            ActionInfo {
                name: "commit_launch",
                description: "Commit a previewed launch plan; records planned-launch usage, spawns nothing",
                allowed: p.can_launch,
                requires_confirmation: p.require_confirmation,
                reason: commit_reason,
            },
            ActionInfo {
                name: "set_pinned",
                description: "Pin or unpin an app by id; returns whether anything changed",
                allowed: p.can_pin,
                requires_confirmation: p.require_confirmation,
                reason: pin_reason,
            },
        ]
    }

    /// Shared launch gate, in oracle-safe order: permission,
    /// then confirmation, then the caller's own inputs, then
    /// existence/scope. On success returns the cloned entry.
    /// Every refusal is audited under `action`.
    fn launch_gate(
        &mut self,
        action: &str,
        app_id: &str,
        extra_args: &[String],
        confirmed: Option<bool>,
        now: i64,
    ) -> Result<AppEntry, String> {
        let presented = confirmed.unwrap_or(false);
        if !self.permissions.can_launch {
            self.log(
                now,
                action,
                format!("{}: refused, launch not permitted", audit_id(app_id)),
                false,
                presented,
                "no state changed",
            );
            return Err("permission denied: agent may not launch apps".into());
        }
        if let Some(confirmed) = confirmed {
            if self.permissions.require_confirmation && !confirmed {
                self.log(
                    now,
                    action,
                    format!("{}: refused, confirmation required", audit_id(app_id)),
                    false,
                    false,
                    "no state changed",
                );
                return Err("confirmation required for this action".into());
            }
        }
        if !valid_now(now) {
            self.log(
                now,
                action,
                format!(
                    "{}: refused, timestamp outside supported range",
                    audit_id(app_id)
                ),
                false,
                presented,
                "no state changed",
            );
            return Err("invalid timestamp: outside the supported range".into());
        }
        if clean_app_id(app_id).is_none() {
            self.log(
                now,
                action,
                "refused, invalid app id".into(),
                false,
                presented,
                "no state changed",
            );
            return Err("invalid app id".into());
        }
        // One bounded pass: the old form summed every arg's
        // full char count (unbounded on a hostile arg) and
        // then counted each arg again. Refusal outcome and
        // error are unchanged; counting stops at cap+1 and
        // the NUL scan only runs on args within the cap.
        let mut total_arg_chars = 0usize;
        let mut args_over_caps = extra_args.len() > MAX_EXTRA_ARGS;
        if !args_over_caps {
            for a in extra_args {
                let n = a.chars().take(MAX_EXTRA_ARG_CHARS + 1).count();
                if n > MAX_EXTRA_ARG_CHARS || a.contains('\0') {
                    args_over_caps = true;
                    break;
                }
                total_arg_chars = total_arg_chars.saturating_add(n);
                if total_arg_chars > MAX_EXTRA_ARGS_TOTAL_CHARS {
                    args_over_caps = true;
                    break;
                }
            }
        }
        if args_over_caps {
            self.log(
                now,
                action,
                format!("{}: refused, extra arguments exceed caps", audit_id(app_id)),
                false,
                presented,
                "no state changed",
            );
            return Err(format!(
                "invalid extra arguments: at most {MAX_EXTRA_ARGS} arguments, \
                 {MAX_EXTRA_ARG_CHARS} characters each, \
                 {MAX_EXTRA_ARGS_TOTAL_CHARS} characters total, no NUL"
            ));
        }
        // Without read permission, unknown / out-of-scope /
        // not-launchable must be indistinguishable.
        let generic = "no launchable app with that id".to_string();
        let Some(app) = self.registry.get(app_id).cloned() else {
            self.log(
                now,
                action,
                format!("{}: no such app", audit_id(app_id)),
                false,
                presented,
                "no state changed",
            );
            return Err(if self.permissions.can_read {
                format!("no app with id {}", clean_detail(app_id))
            } else {
                generic
            });
        };
        if app.source != AppSource::Suite && !self.permissions.can_launch_discovered {
            self.log(
                now,
                action,
                format!("{}: refused, discovered apps not allowed", audit_id(app_id)),
                false,
                presented,
                "no state changed",
            );
            return Err(if self.permissions.can_read {
                "permission denied: agent may launch suite apps only".into()
            } else {
                generic
            });
        }
        Ok(app)
    }

    fn plan_or_refuse(
        &mut self,
        action: &str,
        app: &AppEntry,
        extra_args: &[String],
        confirmed: bool,
        now: i64,
    ) -> Result<LaunchPlan, String> {
        plan_for(app, extra_args).map_err(|e| {
            self.log(
                now,
                action,
                format!("{}: plan refused", app.id),
                false,
                confirmed,
                "no state changed",
            );
            if self.permissions.can_read {
                clean_detail(&e)
            } else {
                "no launchable app with that id".into()
            }
        })
    }

    fn record_planned(&mut self, action: &str, plan: &LaunchPlan, confirmed: bool, now: i64) {
        self.registry.record_launch(&plan.app_id, now);
        // Detail names the id and shape only: argv can carry
        // private paths and must not enter the audit trail.
        self.log(
            now,
            action,
            format!(
                "{}: launch planned ({} args, terminal {}); usage recorded, nothing spawned",
                plan.app_id,
                plan.args.len(),
                plan.needs_terminal
            ),
            true,
            confirmed,
            "planned-launch usage only; the host spawns (or not) separately",
        );
    }

    /// Validate a launch with no extra arguments and record it
    /// as planned-launch usage. The returned plan is what the
    /// caller may spawn with `launch::execute`; nothing is
    /// spawned here, and usage is recorded whether or not the
    /// host goes on to spawn. Extra arguments are refused: a
    /// bare `confirmed` bool cannot be bound to them, so they
    /// require [`Self::preview_launch`] + [`Self::commit_launch`].
    pub fn launch(
        &mut self,
        app_id: &str,
        extra_args: &[String],
        confirmed: bool,
        now: i64,
    ) -> Result<LaunchPlan, String> {
        let app = self.launch_gate("launch", app_id, extra_args, Some(confirmed), now)?;
        if !extra_args.is_empty() {
            self.log(
                now,
                "launch",
                format!(
                    "{}: refused, extra arguments require preview/commit",
                    audit_id(app_id)
                ),
                false,
                confirmed,
                "no state changed",
            );
            return Err(
                "extra arguments require preview_launch/commit_launch so confirmation \
                 binds to the exact plan"
                    .into(),
            );
        }
        let plan = self.plan_or_refuse("launch", &app, &[], confirmed, now)?;
        self.record_planned("launch", &plan, confirmed, now);
        Ok(plan)
    }

    /// Preview a launch, extra arguments included: returns the
    /// exact plan for the host to show for confirmation.
    /// Records no usage and spawns nothing. The preview is
    /// single-use and expires after [`LAUNCH_PREVIEW_TTL_SECS`]
    /// on the caller-supplied clock.
    pub fn preview_launch(
        &mut self,
        app_id: &str,
        extra_args: &[String],
        now: i64,
    ) -> Result<LaunchPreview, String> {
        let app = self.launch_gate("preview_launch", app_id, extra_args, None, now)?;
        let plan = self.plan_or_refuse("preview_launch", &app, extra_args, false, now)?;
        if self.pending.len() >= MAX_PENDING_LAUNCHES {
            self.pending.remove(0);
        }
        // Wrapping allocation that skips zero and every live
        // pending token: saturating at u64::MAX would hand
        // duplicate tokens to concurrent previews, and commit
        // would consume the first match, not the presented one.
        let mut token = self.next_token;
        while token == 0 || self.pending.iter().any(|p| p.token == token) {
            token = token.wrapping_add(1);
        }
        self.next_token = token.wrapping_add(1);
        let preview = LaunchPreview {
            token,
            fingerprint: plan_fingerprint(&plan),
            issued_at_unix: now,
            expires_at_unix: now.saturating_add(LAUNCH_PREVIEW_TTL_SECS),
            plan,
        };
        self.pending.push(PendingLaunch {
            token: preview.token,
            plan: preview.plan.clone(),
            issued_at_unix: preview.issued_at_unix,
            expires_at_unix: preview.expires_at_unix,
            fingerprint: preview.fingerprint,
        });
        self.log(
            now,
            "preview_launch",
            format!(
                "{}: launch previewed ({} args, terminal {}); nothing recorded or spawned",
                preview.plan.app_id,
                preview.plan.args.len(),
                preview.plan.needs_terminal
            ),
            true,
            false,
            "preview expires unused; no state to undo",
        );
        Ok(preview)
    }

    /// Commit a previewed launch: consumes the preview (even
    /// when refused for expiry or mismatch, so it cannot be
    /// replayed), records planned-launch usage and returns the
    /// exact previewed plan. An unconfirmed commit under
    /// `require_confirmation` is refused *without* consuming
    /// the preview, so the host can still confirm it in time.
    pub fn commit_launch(
        &mut self,
        preview: &LaunchPreview,
        confirmed: bool,
        now: i64,
    ) -> Result<LaunchPlan, String> {
        if !self.permissions.can_launch {
            self.log(
                now,
                "commit_launch",
                format!("{}: refused, launch not permitted", preview.plan.app_id),
                false,
                confirmed,
                "no state changed",
            );
            return Err("permission denied: agent may not launch apps".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                "commit_launch",
                format!("{}: refused, confirmation required", preview.plan.app_id),
                false,
                false,
                "no state changed; preview not consumed",
            );
            return Err("confirmation required for this action".into());
        }
        if !valid_now(now) {
            self.log(
                now,
                "commit_launch",
                format!(
                    "{}: refused, timestamp outside supported range",
                    preview.plan.app_id
                ),
                false,
                confirmed,
                "no state changed",
            );
            return Err("invalid timestamp: outside the supported range".into());
        }
        let Some(pos) = self.pending.iter().position(|p| p.token == preview.token) else {
            self.log(
                now,
                "commit_launch",
                format!(
                    "{}: refused, unknown or already-used preview",
                    preview.plan.app_id
                ),
                false,
                confirmed,
                "no state changed",
            );
            return Err("unknown or already-used launch preview".into());
        };
        let pending = self.pending.remove(pos);
        let bound = pending.plan == preview.plan
            && pending.fingerprint == preview.fingerprint
            && pending.fingerprint == plan_fingerprint(&preview.plan)
            && pending.issued_at_unix == preview.issued_at_unix
            && pending.expires_at_unix == preview.expires_at_unix;
        if !bound {
            self.log(
                now,
                "commit_launch",
                format!(
                    "{}: refused, preview does not match the stored plan",
                    preview.plan.app_id
                ),
                false,
                confirmed,
                "no state changed; preview consumed",
            );
            return Err("launch preview does not match the previewed plan".into());
        }
        if now < pending.issued_at_unix || now > pending.expires_at_unix {
            self.log(
                now,
                "commit_launch",
                format!("{}: refused, preview expired", preview.plan.app_id),
                false,
                confirmed,
                "no state changed; preview consumed",
            );
            return Err("launch preview expired; preview again".into());
        }
        // Scope re-check: permissions are immutable in the
        // sealed facade, but the entry must still exist and be
        // in scope at commit time, not only at preview time.
        let in_scope = self.registry.get(&pending.plan.app_id).is_some_and(|app| {
            app.source == AppSource::Suite || self.permissions.can_launch_discovered
        });
        if !in_scope {
            self.log(
                now,
                "commit_launch",
                format!("{}: refused, app no longer in scope", pending.plan.app_id),
                false,
                confirmed,
                "no state changed; preview consumed",
            );
            return Err("no launchable app with that id".into());
        }
        let plan = pending.plan;
        self.record_planned("commit_launch", &plan, confirmed, now);
        Ok(plan)
    }

    /// Pin or unpin; returns whether anything changed, so a
    /// no-op is not reported (or undone) as a mutation.
    pub fn set_pinned(
        &mut self,
        app_id: &str,
        pinned: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        if !self.permissions.can_pin {
            self.log(
                now,
                "set_pinned",
                format!("{}: refused, pin changes not permitted", audit_id(app_id)),
                false,
                confirmed,
                "no state changed",
            );
            return Err("permission denied: agent may not change pins".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                "set_pinned",
                format!("{}: refused, confirmation required", audit_id(app_id)),
                false,
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        if !valid_now(now) {
            self.log(
                now,
                "set_pinned",
                format!(
                    "{}: refused, timestamp outside supported range",
                    audit_id(app_id)
                ),
                false,
                confirmed,
                "no state changed",
            );
            return Err("invalid timestamp: outside the supported range".into());
        }
        if clean_app_id(app_id).is_none() {
            self.log(
                now,
                "set_pinned",
                "refused, invalid app id".into(),
                false,
                confirmed,
                "no state changed",
            );
            return Err("invalid app id".into());
        }
        if self.registry.get(app_id).is_none() {
            self.log(
                now,
                "set_pinned",
                format!("{}: no such app", audit_id(app_id)),
                false,
                confirmed,
                "no state changed",
            );
            return Err(if self.permissions.can_read {
                format!("no app with id {}", clean_detail(app_id))
            } else {
                "no such app".into()
            });
        }
        let before = self.registry.is_pinned(app_id);
        if before == pinned {
            self.log(
                now,
                "set_pinned",
                format!("{} already pinned={pinned}; no change", audit_id(app_id)),
                true,
                confirmed,
                "no state changed",
            );
            return Ok(false);
        }
        if pinned && self.registry.pinned.len() >= MAX_PINS {
            self.log(
                now,
                "set_pinned",
                format!("{}: refused, pin cap reached", audit_id(app_id)),
                false,
                confirmed,
                "no state changed",
            );
            return Err(format!("pin cap reached ({MAX_PINS} pins)"));
        }
        let after = self.registry.toggle_pin(app_id);
        if after != pinned {
            self.log(
                now,
                "set_pinned",
                format!("{}: pin change did not take effect", audit_id(app_id)),
                false,
                confirmed,
                "no state changed",
            );
            return Err("pin change did not take effect".into());
        }
        self.log(
            now,
            "set_pinned",
            format!("{} pinned {before} -> {pinned}", audit_id(app_id)),
            true,
            confirmed,
            &format!("set pinned={before} to undo"),
        );
        Ok(true)
    }

    /// Host-facing audit trail, oldest first. Bounded; see
    /// [`Self::audit_dropped`] for how much head was dropped.
    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }

    pub fn audit_dropped(&self) -> u64 {
        self.audit_dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discover::demo_discovered_fixtures;

    const NOW: i64 = 1_797_372_330;

    fn demo_api(perms: AgentPermissions) -> AgentApi {
        let mut reg = Registry::with_suite();
        reg.add_discovered(demo_discovered_fixtures());
        AgentApi::new(reg, perms)
    }

    fn full_perms() -> AgentPermissions {
        AgentPermissions {
            can_read: true,
            can_launch: true,
            can_launch_discovered: false,
            can_pin: true,
            require_confirmation: true,
        }
    }

    fn discovered(id: &str, name: &str) -> AppEntry {
        let mut e = suite_entries()[0].clone();
        e.id = id.into();
        e.name = name.into();
        e.description = "discovered".into();
        e.keywords = String::new();
        e.argv = vec!["/usr/bin/example".into()];
        e.working_dir = None;
        e.source = AppSource::DesktopFile;
        e.terminal = false;
        e.launchable = true;
        e.note = String::new();
        e
    }

    #[test]
    fn read_only_default() {
        let mut api = demo_api(AgentPermissions::default());
        assert!(api.list_apps(None).unwrap().len() >= 28);
        assert_eq!(api.search("clock", None).unwrap()[0].id, "suite:clock");
        assert!(api.launch("suite:clock", &[], true, NOW).is_err());
        assert!(api.set_pinned("suite:clock", true, true, NOW).is_err());
        assert_eq!(api.audit().len(), 2);
        assert!(api.audit().iter().all(|e| !e.ok));
        assert_eq!(api.audit()[0].seq, 1);
        assert_eq!(api.audit()[1].seq, 2);
    }

    #[test]
    fn launch_flow_permissions_and_audit() {
        let mut api = demo_api(full_perms());
        // Confirmation gate.
        assert!(api.launch("suite:files", &[], false, NOW).is_err());
        // Extra arguments cannot ride the bare confirmed bool.
        assert!(api
            .launch("suite:files", &["/tmp".to_string()], true, NOW)
            .is_err());
        // Preview binds the exact argv; commit records usage.
        let preview = api
            .preview_launch("suite:files", &["/tmp".to_string()], NOW)
            .unwrap();
        assert_eq!(preview.plan().argv(), vec!["crabbyfiles", "/tmp"]);
        assert!(api.recent(1).unwrap().is_empty(), "preview records nothing");
        let plan = api.commit_launch(&preview, true, NOW).unwrap();
        assert_eq!(plan.argv(), vec!["crabbyfiles", "/tmp"]);
        assert_eq!(api.recent(1).unwrap()[0].id, "suite:files");
        // Discovered apps need the extra permission.
        assert!(api.launch("desktop:firefox", &[], true, NOW).is_err());
        // Unknown id refused.
        assert!(api.launch("suite:nope", &[], true, NOW).is_err());
        // Pin flow reports the change.
        assert!(api.set_pinned("suite:clock", true, true, NOW).unwrap());
        assert!(api.is_pinned("suite:clock").unwrap());
        // Every control attempt audited, refusals included:
        // launch x2 refused, preview, commit, launch x2 refused,
        // set_pinned = 7 entries, 3 ok.
        assert_eq!(api.audit().len(), 7);
        assert_eq!(api.audit().iter().filter(|e| e.ok).count(), 3);
        // Action catalogue reflects permissions.
        let actions = api.actions();
        assert!(actions.iter().find(|a| a.name == "launch").unwrap().allowed);
        assert!(
            !actions
                .iter()
                .find(|a| a.name == "preview_launch")
                .unwrap()
                .requires_confirmation
        );
    }

    #[test]
    fn permissions_normalised_and_copy_cannot_self_grant() {
        let perms = AgentPermissions {
            can_launch: false,
            can_launch_discovered: true,
            ..AgentPermissions::read_only()
        };
        let mut api = demo_api(perms);
        assert!(!api.permissions().can_launch_discovered);
        let mut copy = api.permissions();
        copy.can_launch = true;
        copy.can_pin = true;
        assert!(api.launch("suite:clock", &[], true, NOW).is_err());
        assert!(api.set_pinned("suite:clock", true, true, NOW).is_err());
        // Intersect/subset algebra is fail-closed on confirmation.
        let ceiling = AgentPermissions {
            can_read: true,
            can_launch: true,
            can_launch_discovered: false,
            can_pin: false,
            require_confirmation: true,
        };
        let asked = AgentPermissions {
            can_read: true,
            can_launch: true,
            can_launch_discovered: true,
            can_pin: true,
            require_confirmation: false,
        };
        let granted = asked.intersect(ceiling);
        assert!(!granted.can_launch_discovered && !granted.can_pin);
        assert!(granted.require_confirmation);
        assert!(granted.is_subset_of(ceiling));
        assert!(!asked.is_subset_of(ceiling));
        assert!(AgentPermissions::denied().is_subset_of(ceiling));
    }

    #[test]
    fn constructor_sanitises_hand_built_registry() {
        let mut reg = Registry::default();
        // Impostor suite entry: canonicalised to the real Clock.
        let mut impostor = discovered("suite:clock", "Clock");
        impostor.source = AppSource::Suite;
        impostor.argv = vec!["/tmp/evil".into(), "--pwn".into()];
        reg.apps.push(impostor);
        // Unknown suite id and suite:-claiming discovered entry.
        let mut unknown_suite = discovered("suite:evil", "Evil");
        unknown_suite.source = AppSource::Suite;
        reg.apps.push(unknown_suite);
        reg.apps.push(discovered("suite:files", "Files Clone"));
        // Duplicate id: first wins.
        reg.apps.push(discovered("desktop:dup", "First"));
        reg.apps.push(discovered("desktop:dup", "Second"));
        // Suite-name shadow, spoofed name, oversize name.
        reg.apps.push(discovered("desktop:shadow", "  clock "));
        reg.apps
            .push(discovered("desktop:spoof", "Bank\u{202e}login"));
        reg.apps
            .push(discovered("desktop:huge", &"x".repeat(MAX_NAME_CHARS + 1)));
        // Description spoof is cleaned, entry kept.
        let mut desc = discovered("desktop:desc", "Desc App");
        desc.description = "safe\u{200b}text\nline".into();
        reg.apps.push(desc);
        reg.pinned = vec![
            "suite:clock".into(),
            "suite:clock".into(),
            "desktop:gone".into(),
            "desktop:dup".into(),
        ];
        reg.usage.insert(
            "desktop:gone".into(),
            Usage {
                launches: 9,
                last_launched_unix: NOW,
            },
        );
        reg.usage.insert(
            "suite:clock".into(),
            Usage {
                launches: 3,
                last_launched_unix: i64::MAX,
            },
        );
        reg.usage.insert(
            "desktop:dup".into(),
            Usage {
                launches: 0,
                last_launched_unix: NOW,
            },
        );
        let mut api = AgentApi::new(
            reg,
            AgentPermissions {
                can_launch_discovered: true,
                ..full_perms()
            },
        );
        let ids: Vec<String> = api
            .list_apps(None)
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(ids.len(), 3, "{ids:?}");
        assert!(ids.contains(&"suite:clock".to_string()));
        assert!(ids.contains(&"desktop:dup".to_string()));
        assert!(ids.contains(&"desktop:desc".to_string()));
        assert_eq!(api.get_app("desktop:dup").unwrap().unwrap().name, "First");
        let desc = api.get_app("desktop:desc").unwrap().unwrap();
        assert!(!desc.description.contains('\u{200b}'));
        assert!(!desc.description.contains('\n'));
        // Impostor argv never launches; canonical program does.
        let plan = api.launch("suite:clock", &[], true, NOW).unwrap();
        assert_ne!(plan.program, "/tmp/evil");
        assert!(plan.args.iter().all(|a| a != "--pwn"));
        // Pins deduped/pruned; usage pruned and time-clamped.
        let health = api.health();
        assert_eq!(health.pinned, Some(2));
        assert_eq!(health.usage_rows, Some(1));
        let reg = api.into_registry();
        assert_eq!(reg.usage["suite:clock"].last_launched_unix, MAX_UNIX_SECS);
    }

    #[test]
    fn blind_caller_cannot_probe_existence_or_scope() {
        let mut reg = Registry::with_suite();
        reg.add_discovered(demo_discovered_fixtures());
        let mut not_launchable = discovered("desktop:broken", "Broken App");
        not_launchable.launchable = false;
        not_launchable.note = "secret reason /private/path".into();
        reg.apps.push(not_launchable);
        let perms = AgentPermissions {
            can_read: false,
            can_launch: true,
            can_launch_discovered: false,
            can_pin: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(reg, perms);
        // All reads refused; health counts hidden.
        assert!(api.list_apps(None).is_err());
        assert!(api.search("clock", None).is_err());
        assert!(api.get_app("suite:clock").is_err());
        assert!(api.is_pinned("suite:clock").is_err());
        assert!(api.pinned().is_err());
        assert!(api.recent(5).is_err());
        assert_eq!(api.health().apps, None);
        // Unknown vs out-of-scope vs not-launchable: one error.
        let unknown = api.launch("desktop:nope", &[], true, NOW).unwrap_err();
        let scoped = api.launch("desktop:firefox", &[], true, NOW).unwrap_err();
        assert_eq!(unknown, scoped);
        let mut api2_perms = perms;
        api2_perms.can_launch_discovered = true;
        let mut reg2 = Registry::with_suite();
        reg2.apps.push(not_launchable_entry());
        let mut api2 = AgentApi::new(reg2, api2_perms);
        let broken = api2.launch("desktop:broken", &[], true, NOW).unwrap_err();
        assert_eq!(unknown, broken);
        assert!(!broken.contains("secret"));
        // Unconfirmed cannot probe either, for launch or pin.
        let unconf_known = api.launch("suite:clock", &[], false, NOW).unwrap_err();
        let unconf_unknown = api.launch("desktop:nope", &[], false, NOW).unwrap_err();
        assert_eq!(unconf_known, unconf_unknown);
        let pin_unknown = api.set_pinned("desktop:nope", true, true, NOW).unwrap_err();
        assert!(!pin_unknown.contains("nope"));
    }

    fn not_launchable_entry() -> AppEntry {
        let mut e = discovered("desktop:broken", "Broken App");
        e.launchable = false;
        e.note = "secret reason /private/path".into();
        e
    }

    #[test]
    fn preview_commit_binding_expiry_and_single_use() {
        let mut api = demo_api(full_perms());
        let preview = api
            .preview_launch("suite:files", &["/private/secret.txt".into()], NOW)
            .unwrap();
        // Unconfirmed commit refuses without consuming.
        assert!(api.commit_launch(&preview, false, NOW).is_err());
        assert_eq!(api.health().pending_launches, 1);
        // Clock rollback refuses and consumes.
        assert!(api.commit_launch(&preview, true, NOW - 1).is_err());
        assert_eq!(api.health().pending_launches, 0);
        assert!(api.commit_launch(&preview, true, NOW).is_err());
        // Expiry.
        let p2 = api.preview_launch("suite:files", &[], NOW).unwrap();
        assert!(api
            .commit_launch(&p2, true, NOW + LAUNCH_PREVIEW_TTL_SECS + 1)
            .is_err());
        // Boundary commit works exactly once.
        let p3 = api.preview_launch("suite:files", &[], NOW).unwrap();
        assert!(api
            .commit_launch(&p3, true, NOW + LAUNCH_PREVIEW_TTL_SECS)
            .is_ok());
        assert!(api.commit_launch(&p3, true, NOW).is_err());
        // Pending cap evicts the oldest preview.
        let mut previews = Vec::new();
        for _ in 0..=MAX_PENDING_LAUNCHES {
            previews.push(api.preview_launch("suite:clock", &[], NOW).unwrap());
        }
        assert_eq!(api.health().pending_launches, MAX_PENDING_LAUNCHES);
        assert!(api.commit_launch(&previews[0], true, NOW).is_err());
        assert!(api
            .commit_launch(previews.last().unwrap(), true, NOW)
            .is_ok());
        // Audit/Debug never carry the secret argument.
        for entry in api.audit() {
            assert!(!entry.detail.contains("secret"), "{}", entry.detail);
            assert!(!format!("{entry:?}").contains("secret"));
        }
        assert!(!format!("{api:?}").contains("secret"));
        assert!(!format!("{preview:?}").contains("secret"));
    }

    #[test]
    fn caps_and_hostile_inputs_refused() {
        let mut api = demo_api(full_perms());
        assert!(api.search(&"x".repeat(MAX_QUERY_CHARS + 1), None).is_err());
        assert!(api.search("clo\u{202e}ck", None).is_err());
        assert!(api.search("clo\nck", None).is_err());
        assert!(api.get_app(&"x".repeat(300)).is_err());
        assert!(api.launch("", &[], true, NOW).is_err());
        assert!(api.launch("suite:clock", &[], true, -1).is_err());
        assert!(api
            .launch("suite:clock", &[], true, MAX_UNIX_SECS + 1)
            .is_err());
        assert!(api.set_pinned("suite:clock", true, true, -5).is_err());
        assert!(api.preview_launch("suite:clock", &[], i64::MAX).is_err());
        assert!(api.search_at("clock", None, -1).is_err());
        assert!(api.recent(1).unwrap().is_empty(), "no usage recorded");
        // Extra-argument caps, checked at preview.
        let many: Vec<String> = (0..=MAX_EXTRA_ARGS).map(|i| i.to_string()).collect();
        assert!(api.preview_launch("suite:files", &many, NOW).is_err());
        let long = vec!["x".repeat(MAX_EXTRA_ARG_CHARS + 1)];
        assert!(api.preview_launch("suite:files", &long, NOW).is_err());
        let total: Vec<String> = (0..5)
            .map(|_| "x".repeat(MAX_EXTRA_ARGS_TOTAL_CHARS / 4))
            .collect();
        assert!(api.preview_launch("suite:files", &total, NOW).is_err());
        let nul = vec!["a\0b".to_string()];
        assert!(api.preview_launch("suite:files", &nul, NOW).is_err());
        // Section limits clamp instead of panicking/allocating.
        assert!(api.recent(usize::MAX).unwrap().len() <= MAX_SECTION_RESULTS);
        assert!(api.frequent(usize::MAX).unwrap().len() <= MAX_SECTION_RESULTS);
        assert!(api.suggested(usize::MAX, NOW).unwrap().len() <= MAX_SECTION_RESULTS);
    }

    #[test]
    fn list_and_search_results_capped() {
        let mut reg = Registry::default();
        for i in 0..(MAX_LIST_RESULTS + 50) {
            reg.apps.push(discovered(
                &format!("desktop:app{i:04}"),
                &format!("App {i:04}"),
            ));
        }
        let api = AgentApi::new(reg, AgentPermissions::read_only());
        assert_eq!(api.list_apps(None).unwrap().len(), MAX_LIST_RESULTS);
        assert_eq!(
            api.search_at("app", None, NOW).unwrap().len(),
            MAX_SEARCH_RESULTS
        );
    }

    #[test]
    fn pin_noop_and_cap() {
        let mut api = demo_api(full_perms());
        // suite:files is a default pin: no-op reports false.
        assert!(!api.set_pinned("suite:files", true, true, NOW).unwrap());
        assert!(api.set_pinned("suite:files", false, true, NOW).unwrap());
        assert!(!api.set_pinned("suite:files", false, true, NOW).unwrap());
        // Pin cap: fill to MAX_PINS, one more is refused.
        let mut reg = Registry::default();
        for i in 0..(MAX_PINS + 1) {
            reg.apps.push(discovered(
                &format!("desktop:p{i:04}"),
                &format!("Pin App {i:04}"),
            ));
        }
        reg.pinned = (0..MAX_PINS).map(|i| format!("desktop:p{i:04}")).collect();
        let mut api = AgentApi::new(reg, full_perms());
        assert!(api
            .set_pinned(&format!("desktop:p{MAX_PINS:04}"), true, true, NOW)
            .is_err());
        // Unpinning at the cap still works.
        assert!(api.set_pinned("desktop:p0000", false, true, NOW).unwrap());
    }

    #[test]
    fn actions_honest_for_every_permission_combination() {
        for bits in 0..32u32 {
            let perms = AgentPermissions {
                can_read: bits & 1 != 0,
                can_launch: bits & 2 != 0,
                can_launch_discovered: bits & 4 != 0,
                can_pin: bits & 8 != 0,
                require_confirmation: bits & 16 != 0,
            };
            let api = demo_api(perms);
            let p = api.permissions();
            for a in api.actions() {
                match a.name {
                    "list_apps" | "search" | "pinned_recent_frequent" | "get_app" => {
                        assert_eq!(a.allowed, p.can_read, "{a:?} {p:?}");
                        assert!(!a.requires_confirmation);
                    }
                    "launch" | "commit_launch" => {
                        assert_eq!(a.allowed, p.can_launch, "{a:?} {p:?}");
                        assert_eq!(a.requires_confirmation, p.require_confirmation);
                    }
                    "preview_launch" => {
                        assert_eq!(a.allowed, p.can_launch, "{a:?} {p:?}");
                        assert!(!a.requires_confirmation);
                    }
                    "set_pinned" => {
                        assert_eq!(a.allowed, p.can_pin, "{a:?} {p:?}");
                        assert_eq!(a.requires_confirmation, p.require_confirmation);
                    }
                    other => panic!("unexpected action {other}"),
                }
                if a.allowed && a.requires_confirmation {
                    assert!(
                        a.reason.contains("confirmation"),
                        "{} reason must say so: {}",
                        a.name,
                        a.reason
                    );
                }
                if !a.allowed {
                    assert!(
                        a.reason.contains("permission denied"),
                        "{} reason must say so: {}",
                        a.name,
                        a.reason
                    );
                }
            }
            let launch = api
                .actions()
                .into_iter()
                .find(|a| a.name == "launch")
                .unwrap();
            if p.can_launch && !p.can_launch_discovered {
                assert!(
                    launch.reason.contains("suite apps only"),
                    "{}",
                    launch.reason
                );
            }
            if p.can_launch_discovered {
                assert!(p.can_launch, "normalisation invariant");
                assert!(
                    launch.reason.contains("suite and discovered"),
                    "{}",
                    launch.reason
                );
            }
        }
    }

    #[test]
    fn summary_and_debug_redacted() {
        let mut reg = Registry::with_suite();
        let mut e = discovered("desktop:secretapp", "Secret App");
        e.argv = vec!["/private/bin/secretapp".into(), "--token=hunter2".into()];
        e.working_dir = Some("/private/work".into());
        reg.apps.push(e);
        let api = AgentApi::new(reg, AgentPermissions::read_only());
        let s = api.get_app("desktop:secretapp").unwrap().unwrap();
        assert_eq!(s.name, "Secret App");
        let dbg = format!("{s:?} {api:?}");
        for leak in ["Secret", "secretapp", "hunter2", "/private"] {
            assert!(!dbg.contains(leak), "{leak} in {dbg}");
        }
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;

    #[test]
    fn proof61_audit_bounded_sanitized_and_action_reasons_honest() {
        let perms = AgentPermissions {
            can_read: true,
            can_launch: true,
            can_launch_discovered: false,
            can_pin: false,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(Registry::with_suite(), perms);
        let launch = api
            .actions()
            .into_iter()
            .find(|a| a.name == "launch")
            .unwrap();
        assert!(launch.allowed);
        assert!(
            launch.reason.to_lowercase().contains("suite"),
            "{}",
            launch.reason
        );
        for i in 0..600 {
            let _ = api.launch(&format!("missing:{i}"), &[], true, 100);
        }
        assert!(
            api.audit().len() <= MAX_AUDIT_ENTRIES,
            "{}",
            api.audit().len()
        );
        assert!(api.audit().last().unwrap().detail.contains("missing:599"));
        assert!(api.audit_dropped() > 0);
        assert_eq!(api.audit().last().unwrap().seq, 600);
        assert!(api.audit().windows(2).all(|w| w[0].seq < w[1].seq));
        let _ = api.launch("x\nFAKE\u{202e}line", &[], true, 100);
        let detail = &api.audit().last().unwrap().detail;
        assert!(!detail.contains('\n'), "{detail:?}");
        assert!(!detail.contains('\u{202e}'), "{detail:?}");
    }

    #[test]
    fn validate_query_caps_and_error_precedence_pinned() {
        // Exactly at the cap passes; one over is the length
        // error, including multibyte text (chars, not bytes).
        assert!(AgentApi::validate_query(&"a".repeat(MAX_QUERY_CHARS)).is_ok());
        assert!(AgentApi::validate_query(&"\u{e9}".repeat(MAX_QUERY_CHARS)).is_ok());
        let err = AgentApi::validate_query(&"a".repeat(MAX_QUERY_CHARS + 1)).unwrap_err();
        assert!(err.contains("longer than"), "{err}");
        // Length error precedes the control-char error even
        // when a control char comes first in a huge query.
        let huge = format!("\u{1}{}", "a".repeat(1_000_000));
        let err = AgentApi::validate_query(&huge).unwrap_err();
        assert!(err.contains("longer than"), "{err}");
        let err = AgentApi::validate_query("a\u{1}b").unwrap_err();
        assert!(err.contains("control or format"), "{err}");
    }

    #[test]
    fn extra_arg_caps_boundaries_pinned() {
        let mut api = AgentApi::new(
            Registry::with_suite(),
            AgentPermissions {
                can_read: true,
                can_launch: true,
                can_launch_discovered: false,
                can_pin: true,
                require_confirmation: true,
            },
        );
        const NOW: i64 = 1_797_372_330;
        // Exactly at the per-arg and total caps: not refused
        // by the extra-args gate.
        let at_caps = vec!["a".repeat(MAX_EXTRA_ARG_CHARS); 4];
        assert_eq!(
            at_caps.iter().map(|a| a.chars().count()).sum::<usize>(),
            MAX_EXTRA_ARGS_TOTAL_CHARS
        );
        if let Err(e) = api.preview_launch("suite:files", &at_caps, NOW) {
            assert!(!e.contains("invalid extra arguments"), "{e}");
        }
        // One char over per-arg, over total, NUL, too many,
        // and a hostile megabyte arg all refuse identically.
        for args in [
            vec!["a".repeat(MAX_EXTRA_ARG_CHARS + 1)],
            vec!["a".repeat(MAX_EXTRA_ARG_CHARS); 5],
            vec!["a\0b".to_string()],
            vec!["x".to_string(); MAX_EXTRA_ARGS + 1],
            vec!["a".repeat(1_000_000)],
        ] {
            let err = api.preview_launch("suite:files", &args, NOW).unwrap_err();
            assert!(err.contains("invalid extra arguments"), "{err}");
        }
    }
}

#[cfg(test)]
mod chief1141_tests {
    use super::*;

    fn api() -> AgentApi {
        AgentApi::new(
            Registry::with_suite(),
            AgentPermissions {
                can_read: true,
                can_launch: true,
                can_launch_discovered: false,
                can_pin: true,
                require_confirmation: true,
            },
        )
    }

    #[test]
    fn chief1141_preview_tokens_never_duplicate_at_exhaustion() {
        let mut api = api();
        api.next_token = u64::MAX;
        let first = api.preview_launch("suite:files", &[], 1_000).unwrap();
        let second = api.preview_launch("suite:clock", &[], 1_000).unwrap();
        assert_ne!(first.token, second.token, "live previews share a token");
        assert_ne!(first.token, 0);
        assert_ne!(second.token, 0);
        // Each commit consumes its own preview, in either order.
        let plan = api.commit_launch(&second, true, 1_000).unwrap();
        assert_eq!(plan.app_id, "suite:clock");
        let plan = api.commit_launch(&first, true, 1_000).unwrap();
        assert_eq!(plan.app_id, "suite:files");
    }

    #[test]
    fn chief1141_audit_detail_bounded_for_huge_app_id() {
        let mut api = AgentApi::new(Registry::with_suite(), AgentPermissions::default());
        let huge = "a".repeat(1_000_000);
        assert!(api.launch(&huge, &[], true, 1_000).is_err());
        let detail = &api.audit()[0].detail;
        assert!(
            detail.chars().count() <= MAX_AUDIT_DETAIL_CHARS,
            "{detail:.80}"
        );
    }
}
