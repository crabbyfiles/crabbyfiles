//! Leap-14: notification digest planner (shell side).
//!
//! Distinct from the neighbours, deliberately:
//! - `notification_center_model` groups what is ALREADY in the
//!   center for display and coalesces toast bursts. It has no
//!   notion of *when* a batch should be released.
//! - `settings_notifications` decides, per incoming
//!   notification, banner/sound/badge delivery and owns focus
//!   (DND) profiles/schedules. It never batches: a notification
//!   is shown now or suppressed now.
//! - This module is the missing third decision: hold
//!   non-urgent notifications and release them as one scheduled
//!   digest (e.g. 08:00 and 18:00 on weekdays), the way mobile
//!   scheduled-summary features do, with per-app overrides.
//!
//! What the planner decides, purely and deterministically:
//! - Schedule arithmetic in caller-supplied local wall-clock
//!   terms (weekday + minute of day, Monday = bit 0, matching
//!   `settings_notifications`): next release, whether a release
//!   is due inside the due window, and per-item hold time. No
//!   timezone database; the host supplies local time.
//! - Classification of every item exactly once: deliver now
//!   (critical bypass, per-app immediate rule, or digest
//!   disabled), include in the due digest, hold for the next
//!   digest, or exclude with a counted reason (read, transient,
//!   expired, future-dated beyond skew, per-app exclude rule,
//!   duplicate collapsed, over a cap).
//! - Digest composition when due: per-app sections ordered by
//!   size then name, items urgency-then-newest, per-app and
//!   total caps with honest overflow counts, duplicate
//!   (same app + normalised title) collapse with a repeat
//!   count instead of fifty identical rows.
//!
//! Fail-closed: an invalid policy (bad minute, empty weekday
//! mask, duplicate schedule, zero/over-bound caps, invalid
//! per-app rule) produces no digest sections at all; eligible
//! non-critical items are held with reason `PolicyInvalid`
//! and the errors are reported, never silently repaired.
//! Critical items still bypass — holding a critical alert
//! behind a broken digest config would be the unsafe failure.
//!
//! Honest planner only: nothing here shows a banner, marks
//! anything read, mutates the store, or arms a timer. The host
//! executes the plan and arms one timer for
//! `next_release_in_secs`. Bodies are never copied into the
//! plan (ids, app, and truncated titles only), so a digest
//! plan cannot leak more than the center list already shows.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::settings_notifications::Weekday;
use crate::{Notification, Urgency};

pub const MAX_SCHEDULES: usize = 8;
pub const MAX_APP_RULES: usize = 256;
pub const MAX_ITEMS: usize = 4_096;
pub const MAX_DIGEST_ITEMS: usize = 200;
pub const MAX_PER_APP_ITEMS: usize = 50;
pub const MAX_APP_CHARS: usize = 128;
pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_SCHEDULE_ID_CHARS: usize = 64;
/// A release this many minutes in the past still counts as due
/// (the shell may have been asleep at the exact minute).
pub const DEFAULT_DUE_WINDOW_MINS: u32 = 30;
pub const MAX_DUE_WINDOW_MINS: u32 = 240;
/// Items dated further than this into the future are not
/// trusted into a digest (clock skew / hostile producer).
pub const MAX_FUTURE_SKEW_SECS: i64 = 300;
const MINUTES_PER_DAY: i64 = 1_440;

// ------------------------------------------------------------------ inputs

/// One scheduled release, local wall-clock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestSchedule {
    pub id: String,
    /// 0..=1439.
    pub minute_of_day: u16,
    /// Monday = bit 0 .. Sunday = bit 6; must be non-zero.
    pub weekday_mask: u8,
    pub enabled: bool,
}

impl DigestSchedule {
    pub fn new(id: &str, hour: u16, minute: u16, weekday_mask: u8) -> Self {
        Self {
            id: id.to_string(),
            // Invalid components stay invalid (proof24):
            // 1:90 must not normalise to 02:30.
            minute_of_day: if hour > 23 || minute > 59 {
                1_440
            } else {
                hour * 60 + minute
            },
            weekday_mask,
            enabled: true,
        }
    }
    pub fn label(&self) -> String {
        // A forged minute is not a time of day (proof34).
        if self.minute_of_day >= 1_440 {
            return "invalid".to_string();
        }
        format!(
            "{:02}:{:02}",
            self.minute_of_day / 60,
            self.minute_of_day % 60
        )
    }
}

/// Caller-supplied local clock: no timezone database here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DigestClock {
    pub now_unix: i64,
    pub weekday: Weekday,
    /// 0..=1439; values outside are a policy/clock error.
    pub minute_of_day: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppDigestMode {
    /// Never hold this app; deliver as it arrives.
    Immediate,
    /// Hold for the digest even if the global default changes.
    Digest,
    /// Never put this app in a digest and do not deliver it
    /// from the digest path either; it stays in the center
    /// only (the center/focus policy still governs banners).
    Exclude,
}

impl AppDigestMode {
    pub fn id(self) -> &'static str {
        match self {
            AppDigestMode::Immediate => "immediate",
            AppDigestMode::Digest => "digest",
            AppDigestMode::Exclude => "exclude",
        }
    }
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "immediate" => Some(AppDigestMode::Immediate),
            "digest" => Some(AppDigestMode::Digest),
            "exclude" => Some(AppDigestMode::Exclude),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppDigestRule {
    pub app: String,
    pub mode: AppDigestMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestPolicy {
    pub enabled: bool,
    pub schedules: Vec<DigestSchedule>,
    pub app_rules: Vec<AppDigestRule>,
    /// Critical notifications bypass the digest (default true;
    /// turning it off holds even critical items, which the
    /// plan summary calls out).
    pub critical_bypass: bool,
    pub include_read: bool,
    pub max_items: usize,
    pub max_per_app: usize,
    pub due_window_mins: u32,
}

impl Default for DigestPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            schedules: vec![
                DigestSchedule::new("morning", 8, 0, 0b0001_1111),
                DigestSchedule::new("evening", 18, 0, 0b0111_1111),
            ],
            app_rules: Vec::new(),
            critical_bypass: true,
            include_read: false,
            max_items: 50,
            max_per_app: 10,
            due_window_mins: DEFAULT_DUE_WINDOW_MINS,
        }
    }
}

// ------------------------------------------------------------------ outputs

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExcludeReason {
    Read,
    Transient,
    Expired,
    FutureDated,
    AppExcluded,
    DuplicateCollapsed,
    OverCap,
    PolicyInvalid,
    InvalidItem,
}

impl ExcludeReason {
    pub fn id(self) -> &'static str {
        match self {
            ExcludeReason::Read => "read",
            ExcludeReason::Transient => "transient",
            ExcludeReason::Expired => "expired",
            ExcludeReason::FutureDated => "future-dated",
            ExcludeReason::AppExcluded => "app-excluded",
            ExcludeReason::DuplicateCollapsed => "duplicate-collapsed",
            ExcludeReason::OverCap => "over-cap",
            ExcludeReason::PolicyInvalid => "policy-invalid",
            ExcludeReason::InvalidItem => "invalid-item",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestItem {
    pub id: u64,
    pub app: String,
    /// Truncated, control characters stripped. No body, ever.
    pub title: String,
    pub urgency: Urgency,
    pub created_unix: i64,
    /// Identical (app, normalised title) items folded into
    /// this row, not counting the row itself.
    pub repeats: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestSection {
    pub app: String,
    pub items: Vec<DigestItem>,
    /// Eligible items for this app that a cap kept out.
    pub overflow: usize,
}

impl DigestSection {
    pub fn summary(&self) -> String {
        // Forged counts saturate, never wrap (proof23).
        let n: usize = self.items.iter().fold(self.overflow, |acc, i| {
            acc.saturating_add(1usize.saturating_add(i.repeats))
        });
        if n == 1 {
            format!("{}: 1 notification", self.app)
        } else {
            format!("{}: {n} notifications", self.app)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldItem {
    pub id: u64,
    pub app: String,
    /// Seconds until the next scheduled release, if any
    /// enabled schedule exists.
    pub release_in_secs: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DigestPlan {
    pub valid: bool,
    pub errors: Vec<String>,
    /// A scheduled release is due inside the due window.
    pub due_now: bool,
    /// Schedule that made it due, when `due_now`.
    pub due_schedule: Option<String>,
    /// Seconds until the next release (None: no enabled
    /// schedule, digest disabled, or invalid policy/clock).
    pub next_release_in_secs: Option<i64>,
    /// Sections to present now; empty unless `due_now`.
    pub sections: Vec<DigestSection>,
    /// Ids the host should deliver immediately.
    pub deliver_now: Vec<u64>,
    pub held: Vec<HeldItem>,
    /// (reason, count) in a stable order, zero counts omitted.
    pub excluded: Vec<(ExcludeReason, usize)>,
    /// Input items beyond `MAX_ITEMS`, not classified.
    pub truncated_input: usize,
    pub critical_held: usize,
}

impl DigestPlan {
    pub fn digest_item_count(&self) -> usize {
        self.sections
            .iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.items.len()))
    }
    pub fn excluded_count(&self, reason: ExcludeReason) -> usize {
        self.excluded
            .iter()
            .find(|(r, _)| *r == reason)
            .map(|(_, n)| *n)
            .unwrap_or(0)
    }
    pub fn summary(&self) -> String {
        if !self.valid {
            return format!(
                "digest policy invalid ({} error(s)); {} item(s) held, {} critical delivered",
                self.errors.len(),
                self.held.len(),
                self.deliver_now.len()
            );
        }
        let mut s = if self.due_now {
            format!(
                "digest due: {} item(s) in {} section(s)",
                self.digest_item_count(),
                self.sections.len()
            )
        } else {
            match self.next_release_in_secs {
                Some(secs) => format!(
                    "digest not due: {} item(s) held, next release in {} min",
                    self.held.len(),
                    secs / 60
                ),
                None => format!(
                    "no digest scheduled: {} item(s) held, {} to deliver now",
                    self.held.len(),
                    self.deliver_now.len()
                ),
            }
        };
        if self.critical_held > 0 {
            s.push_str(&format!(
                "; WARNING {} critical item(s) held (critical_bypass off)",
                self.critical_held
            ));
        }
        s
    }
}

// ------------------------------------------------------------------ validation

fn clean_label(raw: &str, max_chars: usize) -> String {
    // Spoof chars strip like the center banners (proof34);
    // controls become spaces so words stay separated.
    raw.chars()
        .filter(|c| !crate::notification_center_model::is_spoof_char(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_chars)
        .collect()
}

impl DigestPolicy {
    /// Bounded escaped-line persistence (shell-next13 wiring):
    /// the planner was model-only; the surface store is this
    /// text, written atomically 0600 by the caller. Parsing is
    /// fail-closed: unknown/corrupt lines are skipped, values
    /// are clamped to the validated bounds, and a policy that
    /// still fails validation is reported by the planner, not
    /// silently repaired here.
    pub fn to_text(&self) -> String {
        fn esc(v: &str) -> String {
            // Every control char escapes as %XX (proof34), so
            // no raw escape/control byte reaches the store.
            let mut out = String::new();
            for c in v.chars() {
                if c == '%' {
                    out.push_str("%25");
                } else if c.is_control() {
                    out.push_str(&format!("%{:02X}", c as u32));
                } else {
                    out.push(c);
                }
            }
            out
        }
        let mut out = String::from("crabby-notification-digest\t1\n");
        out.push_str(&format!(
            "policy\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.enabled as u8,
            self.critical_bypass as u8,
            self.include_read as u8,
            self.max_items,
            self.max_per_app,
            self.due_window_mins
        ));
        if self.schedules.is_empty() {
            // Explicit marker: deliberate zero schedules must
            // round-trip, distinct from corrupt input where
            // defaults are restored.
            out.push_str("schedules\t0\n");
        }
        for sc in self.schedules.iter().take(MAX_SCHEDULES) {
            out.push_str(&format!(
                "schedule\t{}\t{}\t{}\t{}\n",
                esc(&sc.id),
                sc.minute_of_day,
                sc.weekday_mask,
                sc.enabled as u8
            ));
        }
        for rule in self.app_rules.iter().take(MAX_APP_RULES) {
            out.push_str(&format!("rule\t{}\t{}\n", esc(&rule.app), rule.mode.id()));
        }
        out
    }
    pub fn from_text(text: &str) -> DigestPolicy {
        // Strict unescape (proof34): only %XX for '%' or a
        // control char is an escape; anything else refuses
        // the row instead of being kept verbatim.
        fn unesc(v: &str) -> Option<String> {
            let bytes = v.as_bytes();
            let mut out = String::new();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' {
                    let hex = v.get(i + 1..i + 3)?;
                    let byte = u8::from_str_radix(hex, 16).ok()?;
                    let c = char::from(byte);
                    if c != '%' && !c.is_control() {
                        return None;
                    }
                    out.push(c);
                    i += 3;
                } else {
                    let c = v[i..].chars().next()?;
                    out.push(c);
                    i += c.len_utf8();
                }
            }
            Some(out)
        }
        // Canonical decimal only (proof34): "+50"/"050" refuse.
        fn canonical_usize(v: &str) -> Option<usize> {
            if v.is_empty()
                || !v.bytes().all(|b| b.is_ascii_digit())
                || (v.len() > 1 && v.starts_with('0'))
            {
                return None;
            }
            v.parse().ok()
        }
        let mut policy = DigestPolicy {
            enabled: false,
            schedules: Vec::new(),
            app_rules: Vec::new(),
            ..DigestPolicy::default()
        };
        // ASCII-folded identity sets for the schedule/rule
        // duplicate checks below: `eq_ignore_ascii_case`
        // equality is exactly equality of the ASCII-lowercase
        // forms, so the sets answer the old linear scans.
        let mut seen_schedule_ids: HashSet<String> = HashSet::new();
        let mut seen_rule_apps: HashSet<String> = HashSet::new();
        let mut policy_seen = false;
        let mut schedules_explicitly_empty = false;
        let mut saw_schedule_line = false;
        // Exact v1 header first (proof14): a 999/headerless
        // store applied its policy line anyway.
        let mut lines = text.lines();
        if lines.next() != Some("crabby-notification-digest\t1") {
            return DigestPolicy::surface_default();
        }
        // Junk must not crowd out the real policy (proof20,
        // proof34: relevant-looking junk counted too). Total
        // scan and per-line length stay bounded; accepted
        // rows are capped by their own limits below.
        for line in lines.take(100_000) {
            if line.len() > 4_096 {
                continue;
            }
            if line.split('\t').next() == Some("schedule") {
                saw_schedule_line = true;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["schedules", "0"] => {
                    schedules_explicitly_empty = true;
                }
                // First policy line wins: an appended duplicate
                // must not flip enabled/bypass/caps.
                ["policy", enabled, critical, read, max_items, max_per_app, due]
                    if !policy_seen =>
                {
                    policy_seen = true;
                    // Canonical booleans and in-range caps only
                    // (proof14): non-"1" silently became false
                    // and caps clamped instead of refusing.
                    let flag = |v: &str| match v {
                        "0" => Some(false),
                        "1" => Some(true),
                        _ => None,
                    };
                    let parsed = (
                        flag(enabled),
                        flag(critical),
                        flag(read),
                        canonical_usize(max_items).filter(|v| (1..=MAX_DIGEST_ITEMS).contains(v)),
                        canonical_usize(max_per_app)
                            .filter(|v| (1..=MAX_PER_APP_ITEMS).contains(v)),
                        canonical_usize(due)
                            .and_then(|v| u32::try_from(v).ok())
                            .filter(|v| *v <= MAX_DUE_WINDOW_MINS),
                    );
                    // max_per_app past max_items is invalid
                    // (proof32): refuse the policy line whole
                    // instead of keeping a policy validate()
                    // would flag.
                    let parsed = match parsed {
                        (Some(e), Some(c), Some(r), Some(mi), Some(mpa), Some(d)) if mpa <= mi => {
                            (Some(e), Some(c), Some(r), Some(mi), Some(mpa), Some(d))
                        }
                        _ => (None, None, None, None, None, None),
                    };
                    if let (Some(e), Some(c), Some(r), Some(mi), Some(mpa), Some(d)) = parsed {
                        policy.enabled = e;
                        policy.critical_bypass = c;
                        policy.include_read = r;
                        policy.max_items = mi;
                        policy.max_per_app = mpa;
                        policy.due_window_mins = d;
                    }
                }
                ["schedule", id, minute, mask, enabled]
                    if policy.schedules.len() < MAX_SCHEDULES =>
                {
                    let parsed = (
                        canonical_usize(minute).filter(|v| *v < 1440),
                        canonical_usize(mask).filter(|v| (1..=0x7f).contains(v)),
                        unesc(id),
                    );
                    if let (Some(minute), Some(mask), Some(id)) = parsed {
                        // Canonical identity (proof34): trimmed,
                        // no control/spoof chars, trimmed
                        // case-insensitive duplicates refuse.
                        let id = id.trim().to_string();
                        // Fold once + insert-as-test (chief0211):
                        // contains+insert folded the id twice.
                        // The insert still runs only after every
                        // earlier check passes (&& short-circuit).
                        if !id.is_empty()
                            && id.chars().count() <= MAX_SCHEDULE_ID_CHARS
                            && !id.chars().any(|c| {
                                c.is_control() || crate::notification_center_model::is_spoof_char(c)
                            })
                            && matches!(*enabled, "0" | "1")
                            && seen_schedule_ids.insert(id.to_ascii_lowercase())
                        {
                            policy.schedules.push(DigestSchedule {
                                id,
                                minute_of_day: minute as u16,
                                weekday_mask: mask as u8,
                                enabled: *enabled == "1",
                            });
                        }
                    }
                }
                ["rule", app, mode] if policy.app_rules.len() < MAX_APP_RULES => {
                    if let (Some(app), Some(mode)) = (unesc(app), AppDigestMode::from_id(mode)) {
                        // Trimmed case-insensitive identity
                        // (proof32/proof34), matching validate();
                        // escaped control chars round-trip by
                        // design and stay legal, spoof chars do
                        // not.
                        let app = app.trim().to_string();
                        if !app.is_empty()
                            && app.chars().count() <= MAX_APP_CHARS
                            && !app
                                .chars()
                                .any(crate::notification_center_model::is_spoof_char)
                            && seen_rule_apps.insert(app.to_ascii_lowercase())
                        {
                            policy.app_rules.push(AppDigestRule { app, mode });
                        }
                    }
                }
                _ => {}
            }
        }
        // The explicit-empty marker wins over schedule
        // lines in either order (proof32): a contradiction
        // never resurrects releases the marker cancelled.
        if schedules_explicitly_empty {
            policy.schedules.clear();
        } else if policy.schedules.is_empty() && !saw_schedule_line {
            // Only a file with no schedule lines at all (legacy
            // policy-only store) restores defaults; schedule
            // lines that all refused stay empty (proof34)
            // instead of resurrecting default releases.
            policy.schedules = DigestPolicy::default().schedules;
        }
        policy
    }
    /// Surface default before the user opts in: schedules are
    /// the planner defaults, holding is off.
    pub fn surface_default() -> DigestPolicy {
        DigestPolicy {
            enabled: false,
            ..DigestPolicy::default()
        }
    }
}

pub fn digest_policy_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("notification-digest.txt")
}

/// All policy/clock problems at once, so a settings UI can
/// show them together. Empty = valid.
pub fn validate_digest_policy(policy: &DigestPolicy, clock: &DigestClock) -> Vec<String> {
    let mut errors = Vec::new();
    if clock.minute_of_day >= 1_440 {
        errors.push(format!(
            "clock minute_of_day {} is out of range 0..1440",
            clock.minute_of_day
        ));
    }
    if policy.schedules.len() > MAX_SCHEDULES {
        errors.push(format!(
            "too many schedules: {} (max {MAX_SCHEDULES})",
            policy.schedules.len()
        ));
    }
    if policy.app_rules.len() > MAX_APP_RULES {
        errors.push(format!(
            "too many app rules: {} (max {MAX_APP_RULES})",
            policy.app_rules.len()
        ));
    }
    // ASCII-folded seen sets: `eq_ignore_ascii_case`
    // equality is exactly equality of the ASCII-lowercase
    // forms. Only ids/apps that pass the earlier checks are
    // inserted, as before.
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut seen_slots: HashSet<(u16, u8)> = HashSet::new();
    for s in &policy.schedules {
        let id = s.id.trim();
        if id.is_empty() || id.chars().count() > MAX_SCHEDULE_ID_CHARS {
            errors.push(format!("schedule id {id:?} is empty or too long"));
        } else if s.id != id {
            errors.push(format!("schedule id {:?} is padded", s.id));
        } else if id
            .chars()
            .any(|c| c.is_control() || crate::notification_center_model::is_spoof_char(c))
        {
            errors.push(format!(
                "schedule id {id:?} contains control or spoof characters"
            ));
        } else if !seen_ids.insert(id.to_ascii_lowercase()) {
            // Insert-as-test folds once (chief0211); a
            // duplicate still reports and stays in the set,
            // exactly as contains+insert behaved.
            errors.push(format!("duplicate schedule id {id:?}"));
        }
        if s.minute_of_day >= 1_440 {
            errors.push(format!(
                "schedule {id:?} minute_of_day {} is out of range 0..1440",
                s.minute_of_day
            ));
        }
        if s.weekday_mask == 0 || s.weekday_mask & !0b0111_1111 != 0 {
            errors.push(format!(
                "schedule {id:?} weekday_mask {:#010b} must select 1-7 weekdays",
                s.weekday_mask
            ));
        }
        if s.enabled {
            let slot = (s.minute_of_day, s.weekday_mask);
            if !seen_slots.insert(slot) {
                errors.push(format!(
                    "schedule {id:?} duplicates another enabled release slot"
                ));
            }
        }
    }
    let mut seen_apps: HashSet<String> = HashSet::new();
    for r in &policy.app_rules {
        let app = r.app.trim();
        if app.is_empty() || app.chars().count() > MAX_APP_CHARS {
            errors.push(format!("app rule {app:?} is empty or too long"));
        } else if r.app != app {
            errors.push(format!("app rule {:?} is padded", r.app));
        } else if app
            .chars()
            .any(crate::notification_center_model::is_spoof_char)
        {
            // Escaped control chars in an app name round-trip
            // by design (proof32) and stay legal; invisible
            // spoof chars never do (proof34).
            errors.push(format!("app rule {app:?} contains spoof characters"));
        } else if !seen_apps.insert(app.to_ascii_lowercase()) {
            errors.push(format!("duplicate app rule for {app:?}"));
        }
    }
    if policy.max_items == 0 || policy.max_items > MAX_DIGEST_ITEMS {
        errors.push(format!(
            "max_items {} is out of range 1..={MAX_DIGEST_ITEMS}",
            policy.max_items
        ));
    }
    if policy.max_per_app == 0 || policy.max_per_app > MAX_PER_APP_ITEMS {
        errors.push(format!(
            "max_per_app {} is out of range 1..={MAX_PER_APP_ITEMS}",
            policy.max_per_app
        ));
    }
    if policy.max_per_app > policy.max_items {
        errors.push("max_per_app exceeds max_items".to_string());
    }
    if policy.due_window_mins > MAX_DUE_WINDOW_MINS {
        errors.push(format!(
            "due_window_mins {} exceeds {MAX_DUE_WINDOW_MINS}",
            policy.due_window_mins
        ));
    }
    errors
}

// ------------------------------------------------------------------ schedule math

fn mask_has(mask: u8, weekday_index: usize) -> bool {
    mask & (1u8 << (weekday_index % 7)) != 0
}

/// Seconds until the next enabled release strictly after the
/// current minute, plus that schedule's id. A release in the
/// current minute is "due", not "next" (see `due_schedule`).
pub fn next_release(policy: &DigestPolicy, clock: &DigestClock) -> Option<(i64, String)> {
    // Schedule math validates the whole policy (proof24).
    if !policy.enabled
        || clock.minute_of_day >= 1_440
        || !validate_digest_policy(policy, clock).is_empty()
    {
        return None;
    }
    let today = clock.weekday.index();
    let now_min = i64::from(clock.minute_of_day);
    let mut best: Option<(i64, String)> = None;
    for s in policy.schedules.iter().filter(|s| s.enabled) {
        if s.minute_of_day >= 1_440 || s.weekday_mask == 0 {
            continue;
        }
        for offset in 0..8i64 {
            if !mask_has(s.weekday_mask, today + offset as usize) {
                continue;
            }
            let diff_mins = offset * MINUTES_PER_DAY + i64::from(s.minute_of_day) - now_min;
            if diff_mins <= 0 {
                continue;
            }
            let secs = diff_mins * 60;
            // Ties break by schedule id (proof34), like
            // due_schedule, not by list order.
            if best
                .as_ref()
                .is_none_or(|(b, bid)| secs < *b || (secs == *b && s.id < *bid))
            {
                best = Some((secs, s.id.clone()));
            }
            break; // first future occurrence of this schedule
        }
    }
    best
}

/// The schedule whose release fell inside
/// `[now - due_window, now]`, most recent first; ties break
/// by schedule id so the result is deterministic.
pub fn due_schedule(policy: &DigestPolicy, clock: &DigestClock) -> Option<String> {
    if !policy.enabled
        || clock.minute_of_day >= 1_440
        || !validate_digest_policy(policy, clock).is_empty()
    {
        return None;
    }
    let today = clock.weekday.index();
    let now_min = i64::from(clock.minute_of_day);
    let window = i64::from(policy.due_window_mins.min(MAX_DUE_WINDOW_MINS));
    let mut best: Option<(i64, String)> = None; // (minutes ago, id)
    for s in policy.schedules.iter().filter(|s| s.enabled) {
        if s.minute_of_day >= 1_440 || s.weekday_mask == 0 {
            continue;
        }
        for back in 0..8i64 {
            let weekday = (today + 7 - (back as usize % 7)) % 7;
            if !mask_has(s.weekday_mask, weekday) {
                continue;
            }
            let ago = back * MINUTES_PER_DAY + now_min - i64::from(s.minute_of_day);
            if ago < 0 {
                continue;
            }
            if ago <= window {
                let cand = (ago, s.id.clone());
                let better = match &best {
                    None => true,
                    Some((b_ago, b_id)) => ago < *b_ago || (ago == *b_ago && cand.1 < *b_id),
                };
                if better {
                    best = Some(cand);
                }
            }
            break; // most recent occurrence of this schedule
        }
    }
    best.map(|(_, id)| id)
}

// ------------------------------------------------------------------ planner

fn urgency_rank(u: Urgency) -> u8 {
    match u {
        Urgency::Critical => 2,
        Urgency::Normal => 1,
        Urgency::Low => 0,
    }
}

fn normalised_title(title: &str) -> String {
    clean_label(title, MAX_TITLE_CHARS).to_ascii_lowercase()
}

/// Plan one digest decision over the center's items. Every
/// input item (up to `MAX_ITEMS`) is classified exactly once
/// across `sections` / `deliver_now` / `held` / `excluded`
/// (collapsed duplicates count under `DuplicateCollapsed` and
/// also appear as `repeats` on the surviving row).
pub fn plan_notification_digest(
    items: &[Notification],
    policy: &DigestPolicy,
    clock: &DigestClock,
) -> DigestPlan {
    let errors = validate_digest_policy(policy, clock);
    let valid = errors.is_empty();
    let truncated_input = items.len().saturating_sub(MAX_ITEMS);
    let items = &items[..items.len().min(MAX_ITEMS)];

    let due = if valid {
        due_schedule(policy, clock)
    } else {
        None
    };
    let next = if valid {
        next_release(policy, clock).map(|(secs, _)| secs)
    } else {
        None
    };

    let mut plan = DigestPlan {
        valid,
        errors,
        due_now: due.is_some(),
        due_schedule: due,
        next_release_in_secs: next,
        truncated_input,
        ..DigestPlan::default()
    };
    let mut excluded: BTreeMap<&'static str, (ExcludeReason, usize)> = BTreeMap::new();
    let bump = |reason: ExcludeReason, excluded: &mut BTreeMap<_, _>| {
        excluded.entry(reason.id()).or_insert((reason, 0)).1 += 1;
    };
    let bump_n = |reason: ExcludeReason,
                  n: usize,
                  excluded: &mut BTreeMap<&'static str, (ExcludeReason, usize)>| {
        let entry = excluded.entry(reason.id()).or_insert((reason, 0));
        entry.1 = entry.1.saturating_add(n);
    };

    // First app rule per ASCII-folded trimmed app name:
    // the old per-item linear find returned the first rule
    // whose trimmed app eq_ignore_ascii_case-matched, which
    // is exactly this map's first-inserted entry.
    let mut rule_by_app: HashMap<String, AppDigestMode> = HashMap::new();
    for r in &policy.app_rules {
        rule_by_app
            .entry(r.app.trim().to_ascii_lowercase())
            .or_insert(r.mode);
    }
    // Eligible digest candidates, before collapse/caps.
    let mut candidates: Vec<&Notification> = Vec::new();
    let mut seen_ids: HashSet<u64> = HashSet::new();
    for n in items {
        let app = n.app.trim();
        // Blank/spoof-only app or title is invalid (proof34):
        // a digest row must say something.
        if app.is_empty()
            || app.chars().count() > MAX_APP_CHARS
            || clean_label(app, MAX_APP_CHARS).is_empty()
            || clean_label(&n.title, MAX_TITLE_CHARS).is_empty()
        {
            bump(ExcludeReason::InvalidItem, &mut excluded);
            continue;
        }
        if n.transient {
            bump(ExcludeReason::Transient, &mut excluded);
            continue;
        }
        if let Some(exp_ms) = n.expires_at_ms {
            if exp_ms <= clock.now_unix.saturating_mul(1_000) {
                bump(ExcludeReason::Expired, &mut excluded);
                continue;
            }
        }
        if n.created_unix > clock.now_unix.saturating_add(MAX_FUTURE_SKEW_SECS) {
            bump(ExcludeReason::FutureDated, &mut excluded);
            continue;
        }
        if n.read && !policy.include_read {
            bump(ExcludeReason::Read, &mut excluded);
            continue;
        }
        // Duplicate ids collapse first-wins among classifiable
        // items (proof24/proof34): an excluded replay (read,
        // transient, expired, future, invalid) must not block
        // a later live copy of the same id.
        if !seen_ids.insert(n.id) {
            bump(ExcludeReason::DuplicateCollapsed, &mut excluded);
            continue;
        }
        let rule = rule_by_app.get(&app.to_ascii_lowercase()).copied();
        if rule == Some(AppDigestMode::Exclude) {
            bump(ExcludeReason::AppExcluded, &mut excluded);
            continue;
        }
        // Read items are never re-delivered now (proof34),
        // even with include_read: they belong in the digest
        // body, not back on the banner path.
        let critical_bypass = n.urgency == Urgency::Critical && policy.critical_bypass;
        if !n.read && (critical_bypass || rule == Some(AppDigestMode::Immediate)) {
            plan.deliver_now.push(n.id);
            continue;
        }
        if !n.read && !policy.enabled && rule != Some(AppDigestMode::Digest) {
            plan.deliver_now.push(n.id);
            continue;
        }
        if !valid {
            // Fail closed: no digest is composed from a broken
            // policy, and held items say why.
            bump(ExcludeReason::PolicyInvalid, &mut excluded);
            plan.held.push(HeldItem {
                id: n.id,
                app: clean_label(app, MAX_APP_CHARS),
                release_in_secs: None,
            });
            if n.urgency == Urgency::Critical {
                plan.critical_held += 1;
            }
            continue;
        }
        candidates.push(n);
    }

    if valid && !plan.due_now {
        for n in candidates {
            if n.urgency == Urgency::Critical {
                plan.critical_held += 1;
            }
            plan.held.push(HeldItem {
                id: n.id,
                app: clean_label(n.app.trim(), MAX_APP_CHARS),
                release_in_secs: next,
            });
        }
    } else if valid && plan.due_now {
        // Collapse duplicates, keeping the newest copy.
        candidates.sort_by(|a, b| {
            b.created_unix
                .cmp(&a.created_unix)
                .then_with(|| b.id.cmp(&a.id))
        });
        let mut rows: Vec<DigestItem> = Vec::new();
        let mut row_index: HashMap<(String, String), usize> = HashMap::new();
        for n in candidates {
            let app = clean_label(n.app.trim(), MAX_APP_CHARS);
            let key = (app.to_ascii_lowercase(), normalised_title(&n.title));
            if let Some(&idx) = row_index.get(&key) {
                rows[idx].repeats += 1;
                bump(ExcludeReason::DuplicateCollapsed, &mut excluded);
                continue;
            }
            row_index.insert(key, rows.len());
            rows.push(DigestItem {
                id: n.id,
                app,
                title: clean_label(&n.title, MAX_TITLE_CHARS),
                urgency: n.urgency,
                created_unix: n.created_unix,
                repeats: 0,
            });
        }
        // Order rows urgency-then-newest, then apply caps
        // per app and in total; overflow is counted, and
        // over-cap rows are reported, not silently dropped.
        rows.sort_by(|a, b| {
            urgency_rank(b.urgency)
                .cmp(&urgency_rank(a.urgency))
                .then_with(|| b.created_unix.cmp(&a.created_unix))
                .then_with(|| a.app.cmp(&b.app))
                .then_with(|| b.id.cmp(&a.id))
        });
        let mut sections: Vec<DigestSection> = Vec::new();
        // First section per ASCII-folded app name, exactly
        // the old eq_ignore_ascii_case position scan.
        let mut section_by_app: HashMap<String, usize> = HashMap::new();
        let mut total = 0usize;
        for row in rows {
            let folded_app = row.app.to_ascii_lowercase();
            let idx = match section_by_app.get(&folded_app) {
                Some(&i) => i,
                None => {
                    section_by_app.insert(folded_app, sections.len());
                    sections.push(DigestSection {
                        app: row.app.clone(),
                        items: Vec::new(),
                        overflow: 0,
                    });
                    sections.len() - 1
                }
            };
            if total >= policy.max_items || sections[idx].items.len() >= policy.max_per_app {
                // Collapsed repeats count too (proof34): an
                // over-cap row of 1+repeats is that many
                // notifications kept out, not one.
                let kept_out = 1usize.saturating_add(row.repeats);
                sections[idx].overflow = sections[idx].overflow.saturating_add(kept_out);
                bump_n(ExcludeReason::OverCap, kept_out, &mut excluded);
                continue;
            }
            if row.urgency == Urgency::Critical && !policy.critical_bypass {
                // Due digest containing a held critical (bypass
                // off) still counts as critical-held until the
                // host actually presents it. A read critical in
                // the digest (include_read, bypass on) is not
                // held back from anyone (proof34).
                plan.critical_held += 1;
            }
            sections[idx].items.push(row);
            total += 1;
        }
        sections.retain(|s| !s.items.is_empty() || s.overflow > 0);
        // Cached key: each section's count is summed once,
        // not per comparison. Count descending, then app
        // ascending, stable among full ties, as before.
        sections.sort_by_cached_key(|s| {
            let count = s.items.iter().fold(s.overflow, |acc, i| {
                acc.saturating_add(1usize.saturating_add(i.repeats))
            });
            (std::cmp::Reverse(count), s.app.clone())
        });
        plan.sections = sections;
    }

    // Stable reason order for display/tests.
    const ORDER: [ExcludeReason; 9] = [
        ExcludeReason::Read,
        ExcludeReason::Transient,
        ExcludeReason::Expired,
        ExcludeReason::FutureDated,
        ExcludeReason::AppExcluded,
        ExcludeReason::DuplicateCollapsed,
        ExcludeReason::OverCap,
        ExcludeReason::PolicyInvalid,
        ExcludeReason::InvalidItem,
    ];
    plan.excluded = ORDER
        .iter()
        .filter_map(|r| excluded.get(r.id()).copied())
        .collect();
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_notifications::{EVERY_DAY_MASK, WEEKDAYS_MASK, WEEKEND_MASK};

    const NOW: i64 = 1_700_000_000;

    fn notif(id: u64, app: &str, title: &str, urgency: Urgency, created: i64) -> Notification {
        Notification::new(id, app, title, "body that must not leak", urgency, created)
    }

    fn clock(weekday: Weekday, hour: u16, minute: u16) -> DigestClock {
        DigestClock {
            now_unix: NOW,
            weekday,
            minute_of_day: hour * 60 + minute,
        }
    }

    fn policy() -> DigestPolicy {
        DigestPolicy {
            schedules: vec![DigestSchedule::new("morning", 8, 0, WEEKDAYS_MASK)],
            ..DigestPolicy::default()
        }
    }

    #[test]
    fn default_policy_is_valid_and_next_release_is_tomorrow_morning() {
        let p = DigestPolicy::default();
        // Monday 09:00: morning (weekday 08:00) passed, evening
        // 18:00 today is next.
        let c = clock(Weekday::Monday, 9, 0);
        assert!(validate_digest_policy(&p, &c).is_empty());
        assert_eq!(next_release(&p, &c), Some((9 * 3600, "evening".into())));
    }

    #[test]
    fn next_release_wraps_over_weekend() {
        let p = policy();
        // Friday 09:00 -> Monday 08:00 = 2d 23h.
        let c = clock(Weekday::Friday, 9, 0);
        assert_eq!(
            next_release(&p, &c).map(|(s, _)| s),
            Some((2 * 24 + 23) * 3600)
        );
        // Saturday: no weekday release today/tomorrow.
        let c = clock(Weekday::Saturday, 7, 0);
        assert_eq!(
            next_release(&p, &c).map(|(s, _)| s),
            Some((2 * 24 + 1) * 3600)
        );
    }

    #[test]
    fn due_window_includes_recent_release_and_yesterday() {
        let mut p = policy();
        p.due_window_mins = 30;
        assert_eq!(
            due_schedule(&p, &clock(Weekday::Monday, 8, 0)).as_deref(),
            Some("morning")
        );
        assert_eq!(
            due_schedule(&p, &clock(Weekday::Monday, 8, 30)).as_deref(),
            Some("morning")
        );
        assert_eq!(due_schedule(&p, &clock(Weekday::Monday, 8, 31)), None);
        assert_eq!(due_schedule(&p, &clock(Weekday::Monday, 7, 59)), None);
        // Late-night schedule due just after midnight: Sunday
        // 23:50 release, Monday 00:10 is 20 minutes later.
        p.schedules = vec![DigestSchedule::new("night", 23, 50, WEEKEND_MASK)];
        assert_eq!(
            due_schedule(&p, &clock(Weekday::Monday, 0, 10)).as_deref(),
            Some("night")
        );
    }

    #[test]
    fn disabled_schedule_and_disabled_policy_never_due() {
        let mut p = policy();
        p.schedules[0].enabled = false;
        assert_eq!(due_schedule(&p, &clock(Weekday::Monday, 8, 0)), None);
        assert_eq!(next_release(&p, &clock(Weekday::Monday, 7, 0)), None);
        let mut p = policy();
        p.enabled = false;
        assert_eq!(due_schedule(&p, &clock(Weekday::Monday, 8, 0)), None);
        assert_eq!(next_release(&p, &clock(Weekday::Monday, 7, 0)), None);
    }

    #[test]
    fn held_when_not_due_with_release_time() {
        let items = vec![
            notif(1, "Mail", "Hello", Urgency::Normal, NOW - 60),
            notif(2, "Chat", "Ping", Urgency::Low, NOW - 30),
        ];
        let plan = plan_notification_digest(&items, &policy(), &clock(Weekday::Monday, 7, 0));
        assert!(plan.valid && !plan.due_now);
        assert_eq!(plan.held.len(), 2);
        assert_eq!(plan.held[0].release_in_secs, Some(3600));
        assert_eq!(plan.next_release_in_secs, Some(3600));
        assert!(plan.sections.is_empty() && plan.deliver_now.is_empty());
        assert!(plan.summary().contains("next release in 60 min"));
    }

    #[test]
    fn due_digest_groups_collapses_and_orders() {
        let items = vec![
            notif(1, "Mail", "Invoice", Urgency::Normal, NOW - 300),
            notif(2, "Mail", "invoice", Urgency::Normal, NOW - 200),
            notif(3, "Mail", "Invoice", Urgency::Normal, NOW - 100),
            notif(4, "Chat", "Standup moved", Urgency::Normal, NOW - 50),
            notif(5, "News", "Headline", Urgency::Low, NOW - 10),
        ];
        let plan = plan_notification_digest(&items, &policy(), &clock(Weekday::Monday, 8, 5));
        assert!(plan.due_now);
        assert_eq!(plan.due_schedule.as_deref(), Some("morning"));
        assert_eq!(plan.sections.len(), 3);
        // Mail first (3 notifications after collapse), then
        // Chat/News by name.
        assert_eq!(plan.sections[0].app, "Mail");
        assert_eq!(plan.sections[0].items.len(), 1);
        assert_eq!(plan.sections[0].items[0].id, 3, "newest copy survives");
        assert_eq!(plan.sections[0].items[0].repeats, 2);
        assert_eq!(plan.sections[0].summary(), "Mail: 3 notifications");
        assert_eq!(plan.excluded_count(ExcludeReason::DuplicateCollapsed), 2);
        assert!(plan.held.is_empty());
        // Bodies never enter the plan.
        assert!(!format!("{plan:?}").contains("must not leak"));
    }

    #[test]
    fn critical_bypasses_and_app_rules_route() {
        let mut p = policy();
        p.app_rules = vec![
            AppDigestRule {
                app: "Pager".into(),
                mode: AppDigestMode::Immediate,
            },
            AppDigestRule {
                app: "Ads".into(),
                mode: AppDigestMode::Exclude,
            },
        ];
        let items = vec![
            notif(1, "Bank", "Fraud alert", Urgency::Critical, NOW - 10),
            notif(2, "pager", "On call", Urgency::Normal, NOW - 10),
            notif(3, "Ads", "Sale", Urgency::Low, NOW - 10),
            notif(4, "Mail", "Hello", Urgency::Normal, NOW - 10),
        ];
        let plan = plan_notification_digest(&items, &p, &clock(Weekday::Monday, 7, 0));
        assert_eq!(plan.deliver_now, vec![1, 2], "case-insensitive app rule");
        assert_eq!(plan.excluded_count(ExcludeReason::AppExcluded), 1);
        assert_eq!(plan.held.len(), 1);
        assert_eq!(plan.critical_held, 0);
    }

    #[test]
    fn critical_held_only_when_bypass_off_and_summary_warns() {
        let mut p = policy();
        p.critical_bypass = false;
        let items = vec![notif(1, "Bank", "Alert", Urgency::Critical, NOW - 10)];
        let plan = plan_notification_digest(&items, &p, &clock(Weekday::Monday, 7, 0));
        assert_eq!(plan.critical_held, 1);
        assert!(plan.deliver_now.is_empty());
        assert!(plan.summary().contains("WARNING"));
    }

    #[test]
    fn read_transient_expired_future_and_invalid_excluded_with_reasons() {
        let mut read = notif(1, "Mail", "Old", Urgency::Normal, NOW - 10);
        read.read = true;
        let mut transient = notif(2, "Mail", "Temp", Urgency::Normal, NOW - 10);
        transient.transient = true;
        let mut expired = notif(3, "Mail", "Gone", Urgency::Normal, NOW - 10);
        expired.expires_at_ms = Some(NOW * 1000);
        let future = notif(4, "Mail", "Tomorrow", Urgency::Normal, NOW + 3600);
        let invalid = notif(5, "  ", "No app", Urgency::Normal, NOW - 10);
        let ok = notif(6, "Mail", "Fine", Urgency::Normal, NOW - 10);
        // Slight future skew is tolerated.
        let skewed = notif(7, "Mail", "Skew", Urgency::Normal, NOW + 60);
        let items = vec![read, transient, expired, future, invalid, ok, skewed];
        let plan = plan_notification_digest(&items, &policy(), &clock(Weekday::Monday, 8, 0));
        assert_eq!(plan.excluded_count(ExcludeReason::Read), 1);
        assert_eq!(plan.excluded_count(ExcludeReason::Transient), 1);
        assert_eq!(plan.excluded_count(ExcludeReason::Expired), 1);
        assert_eq!(plan.excluded_count(ExcludeReason::FutureDated), 1);
        assert_eq!(plan.excluded_count(ExcludeReason::InvalidItem), 1);
        assert_eq!(plan.digest_item_count(), 2);
        // include_read flips exactly the read item.
        let mut p = policy();
        p.include_read = true;
        let plan = plan_notification_digest(&items, &p, &clock(Weekday::Monday, 8, 0));
        assert_eq!(plan.excluded_count(ExcludeReason::Read), 0);
        assert_eq!(plan.digest_item_count(), 3);
    }

    #[test]
    fn caps_overflow_is_counted_per_app_and_total() {
        let mut p = policy();
        p.max_items = 3;
        p.max_per_app = 2;
        let items: Vec<_> = (0..5)
            .map(|i| {
                notif(
                    i,
                    if i < 4 { "Mail" } else { "Chat" },
                    &format!("Item {i}"),
                    Urgency::Normal,
                    NOW - i as i64,
                )
            })
            .collect();
        let plan = plan_notification_digest(&items, &p, &clock(Weekday::Monday, 8, 0));
        assert_eq!(plan.digest_item_count(), 3);
        assert_eq!(plan.excluded_count(ExcludeReason::OverCap), 2);
        let mail = plan.sections.iter().find(|s| s.app == "Mail").unwrap();
        assert_eq!(mail.items.len(), 2);
        assert_eq!(mail.overflow, 2);
    }

    #[test]
    fn invalid_policy_fails_closed_but_critical_still_delivers() {
        let mut p = policy();
        p.schedules.push(DigestSchedule {
            id: "morning".into(), // duplicate id
            minute_of_day: 1500,  // out of range
            weekday_mask: 0,      // selects nothing
            enabled: true,
        });
        p.max_items = 0;
        let items = vec![
            notif(1, "Mail", "Hello", Urgency::Normal, NOW - 10),
            notif(2, "Bank", "Alert", Urgency::Critical, NOW - 10),
        ];
        let plan = plan_notification_digest(&items, &p, &clock(Weekday::Monday, 8, 0));
        assert!(!plan.valid);
        assert!(plan.errors.len() >= 4, "{:?}", plan.errors);
        assert!(!plan.due_now && plan.sections.is_empty());
        assert_eq!(plan.deliver_now, vec![2]);
        assert_eq!(plan.held.len(), 1);
        assert_eq!(plan.held[0].release_in_secs, None);
        assert_eq!(plan.excluded_count(ExcludeReason::PolicyInvalid), 1);
        assert_eq!(plan.next_release_in_secs, None);
    }

    #[test]
    fn validation_catches_each_bad_field() {
        let c = clock(Weekday::Monday, 8, 0);
        let mut p = policy();
        p.max_per_app = 60; // over bound and over max_items
        p.due_window_mins = 999;
        p.app_rules = vec![
            AppDigestRule {
                app: "Mail".into(),
                mode: AppDigestMode::Digest,
            },
            AppDigestRule {
                app: "mail".into(),
                mode: AppDigestMode::Immediate,
            },
            AppDigestRule {
                app: "".into(),
                mode: AppDigestMode::Exclude,
            },
        ];
        let errors = validate_digest_policy(&p, &c);
        assert!(
            errors.iter().any(|e| e.contains("max_per_app")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("due_window")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("duplicate app rule")),
            "{errors:?}"
        );
        // Bad clock is an error too, not a panic.
        let bad_clock = DigestClock {
            minute_of_day: 1440,
            ..c
        };
        assert!(!validate_digest_policy(&policy(), &bad_clock).is_empty());
        // Duplicate enabled slot under different ids.
        let mut p = policy();
        p.schedules
            .push(DigestSchedule::new("also-morning", 8, 0, WEEKDAYS_MASK));
        assert!(validate_digest_policy(&p, &c)
            .iter()
            .any(|e| e.contains("duplicates another enabled")));
        // Same slot disabled is fine.
        p.schedules[1].enabled = false;
        assert!(validate_digest_policy(&p, &c).is_empty());
    }

    #[test]
    fn digest_disabled_delivers_now_unless_app_forces_digest() {
        let mut p = policy();
        p.enabled = false;
        p.app_rules = vec![AppDigestRule {
            app: "News".into(),
            mode: AppDigestMode::Digest,
        }];
        let items = vec![
            notif(1, "Mail", "Hello", Urgency::Normal, NOW - 10),
            notif(2, "News", "Headline", Urgency::Low, NOW - 10),
        ];
        let plan = plan_notification_digest(&items, &p, &clock(Weekday::Monday, 8, 0));
        assert_eq!(plan.deliver_now, vec![1]);
        assert_eq!(
            plan.held.len(),
            1,
            "forced-digest app held, no schedule armed"
        );
        assert_eq!(plan.held[0].release_in_secs, None);
        assert!(!plan.due_now);
    }

    #[test]
    fn titles_and_apps_are_sanitised_and_bounded() {
        let long_title = format!("Hi\nthere\t{}", "x".repeat(500));
        let items = vec![notif(1, "Mail", &long_title, Urgency::Normal, NOW - 10)];
        let plan = plan_notification_digest(&items, &policy(), &clock(Weekday::Monday, 8, 0));
        let item = &plan.sections[0].items[0];
        assert!(item.title.chars().count() <= MAX_TITLE_CHARS);
        assert!(!item.title.chars().any(|c| c.is_control()));
    }

    #[test]
    fn input_is_bounded_and_truncation_reported() {
        let items: Vec<_> = (0..(MAX_ITEMS as u64 + 5))
            .map(|i| notif(i, "Mail", &format!("T{i}"), Urgency::Low, NOW - 10))
            .collect();
        let plan = plan_notification_digest(&items, &policy(), &clock(Weekday::Monday, 7, 0));
        assert_eq!(plan.truncated_input, 5);
        assert_eq!(plan.held.len(), MAX_ITEMS);
    }

    #[test]
    fn every_day_schedule_and_mode_ids_round_trip() {
        let mut p = policy();
        p.schedules = vec![DigestSchedule::new("daily", 9, 30, EVERY_DAY_MASK)];
        assert_eq!(p.schedules[0].label(), "09:30");
        assert_eq!(
            next_release(&p, &clock(Weekday::Sunday, 10, 0)).map(|(s, _)| s),
            Some(23 * 3600 + 30 * 60)
        );
        for mode in [
            AppDigestMode::Immediate,
            AppDigestMode::Digest,
            AppDigestMode::Exclude,
        ] {
            assert_eq!(AppDigestMode::from_id(mode.id()), Some(mode));
        }
        assert_eq!(AppDigestMode::from_id("bogus"), None);
    }

    #[test]
    fn empty_input_is_a_quiet_valid_plan() {
        let plan = plan_notification_digest(&[], &policy(), &clock(Weekday::Monday, 8, 0));
        assert!(plan.valid && plan.due_now);
        assert_eq!(plan.digest_item_count(), 0);
        assert!(plan.excluded.is_empty());
    }

    #[test]
    fn digest_policy_text_round_trip_and_corrupt_lines() {
        let mut policy = DigestPolicy::surface_default();
        assert!(!policy.enabled);
        policy.enabled = true;
        policy.app_rules.push(AppDigestRule {
            app: "Mail\tApp".into(),
            mode: AppDigestMode::Immediate,
        });
        let back = DigestPolicy::from_text(&policy.to_text());
        assert_eq!(back, policy);
        // Headerless/out-of-range store: safe default, no
        // clamp-repair (proof14).
        let corrupt = DigestPolicy::from_text(
            "garbage\nschedule\t\t9999\t0\t1\nrule\t\timmediate\npolicy\t1\t1\t0\t99999\t999\t9999\n",
        );
        assert!(!corrupt.enabled);
        assert_eq!(corrupt.max_items, DigestPolicy::default().max_items);
        assert!(!corrupt.schedules.is_empty(), "defaults restored");
        assert!(corrupt.app_rules.is_empty());
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_empty_schedules_round_trip_and_duplicate_policy_first_wins() {
        let mut policy = DigestPolicy::surface_default();
        policy.enabled = true;
        policy.schedules = Vec::new();
        let back = DigestPolicy::from_text(&policy.to_text());
        assert!(
            back.schedules.is_empty(),
            "deliberate empty schedules resurrected"
        );
        let dup = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t0\t0\t0\t10\t5\t60\npolicy\t1\t1\t1\t10\t5\t60\n",
        );
        assert!(
            !dup.enabled && !dup.critical_bypass,
            "appended policy line won"
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_digest_header_booleans_caps_and_mask_not_repaired() {
        // Wrong version header: nothing applies.
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t999\npolicy\t1\t0\t1\t10\t5\t60\n",
        );
        assert!(!p.enabled, "999 header applied: {p:?}");
        // Non-canonical booleans / out-of-range caps: policy line refused whole.
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t2\ttrue\tyes\t99999\t0\t999999\n",
        );
        assert!(
            !p.enabled && p.max_items <= MAX_DIGEST_ITEMS && p.max_per_app >= 1,
            "{p:?}"
        );
        assert_eq!(
            p.max_items,
            DigestPolicy::default().max_items,
            "cap clamped instead of refused: {p:?}"
        );
        // Mask bits above 0x7f and non-canonical schedule enabled: row refused.
        let p = DigestPolicy::from_text("crabby-notification-digest\t1\npolicy\t1\t1\t0\t10\t5\t60\nschedules\t0\nschedule\tbad\t480\t129\t1\nschedule\tok\t480\t31\t2\n");
        assert!(
            p.schedules.is_empty(),
            "mask/enabled repaired: {:?}",
            p.schedules
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_digest_junk_prefix_does_not_crowd_out_policy() {
        let mut text = String::from("crabby-notification-digest\t1\n");
        for i in 0..400 {
            text.push_str(&format!("junk{i}\n"));
        }
        text.push_str("policy\t1\t1\t0\t50\t10\t30\nschedule\tcustom\t600\t127\t1\n");
        let p = DigestPolicy::from_text(&text);
        assert!(p.enabled, "policy crowded out by junk prefix");
        assert_eq!(p.schedules.len(), 1);
        assert_eq!(p.schedules[0].id, "custom");
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_digest_summary_count_saturates() {
        let section = DigestSection {
            app: "Mail".into(),
            items: vec![DigestItem {
                id: 1,
                app: "Mail".into(),
                title: "Hi".into(),
                urgency: Urgency::Normal,
                created_unix: 0,
                repeats: usize::MAX,
            }],
            overflow: usize::MAX,
        };
        assert!(
            section.summary().contains(&usize::MAX.to_string()),
            "digest count wrapped: {}",
            section.summary()
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    fn proof24_clock() -> DigestClock {
        DigestClock {
            now_unix: 1_000_000,
            weekday: Weekday::Monday,
            minute_of_day: 9 * 60,
        }
    }
    #[test]
    fn proof24_schedule_math_validates_and_dup_ids_collapse() {
        assert!(
            DigestSchedule::new("x", 1, 90, 0b1_1111).minute_of_day >= 1_440,
            "1:90 normalised to 02:30"
        );
        assert!(DigestSchedule::new("x", 24, 0, 0b1_1111).minute_of_day >= 1_440);
        let mut p = DigestPolicy::default();
        p.schedules = vec![DigestSchedule::new("morning", 8, 0, 0xFF)];
        p.due_window_mins = 9_999;
        assert_eq!(
            next_release(&p, &proof24_clock()),
            None,
            "mask 0xFF treated as every day"
        );
        assert_eq!(
            due_schedule(&p, &proof24_clock()),
            None,
            "huge due window clamped"
        );
        // Duplicate notification ids appear once.
        let p = DigestPolicy::default();
        let items = vec![
            Notification::new(7, "Mail", "Hi", "b", Urgency::Critical, 999_000),
            Notification::new(7, "Mail", "Hi again", "b", Urgency::Critical, 999_100),
        ];
        let plan = plan_notification_digest(&items, &p, &proof24_clock());
        assert_eq!(plan.deliver_now, vec![7], "duplicate id delivered twice");
    }
}

#[cfg(test)]
mod proof32_tests {
    use super::*;

    #[test]
    fn proof32_digest_explicit_empty_schedules_not_overridden() {
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t1\t0\t0\t10\t5\t60\nschedules\t0\nschedule\tcustom\t600\t127\t1\n",
        );
        assert!(
            p.schedules.is_empty(),
            "schedule line overrode the explicit empty marker: {:?}",
            p.schedules
        );
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t1\t0\t0\t10\t5\t60\nschedule\tcustom\t600\t127\t1\nschedules\t0\n",
        );
        assert!(
            p.schedules.is_empty(),
            "explicit empty marker after schedules ignored: {:?}",
            p.schedules
        );
    }

    #[test]
    fn proof32_digest_case_duplicate_rules_and_incoherent_caps_not_kept() {
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t1\t0\t0\t2\t5\t60\nschedule\tbad%09id\t600\t127\t1\nrule\tMail\timmediate\nrule\tmail\tdigest\nrule\tbad%0Aapp\timmediate\n",
        );
        assert_eq!(
            p.app_rules.len(),
            2,
            "case-duplicate app rule kept: {:?}",
            p.app_rules
        );
        assert!(
            p.max_per_app <= p.max_items,
            "max_per_app > max_items kept: {p:?}"
        );
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    const NOW: i64 = 1_700_000_000;
    fn clock() -> DigestClock {
        DigestClock {
            now_unix: NOW,
            weekday: Weekday::Monday,
            minute_of_day: 8 * 60,
        }
    }
    fn policy() -> DigestPolicy {
        DigestPolicy {
            schedules: vec![DigestSchedule::new("morning", 8, 0, 0b0001_1111)],
            ..DigestPolicy::default()
        }
    }
    fn item(id: u64, app: &str, title: &str, urgency: Urgency) -> Notification {
        Notification::new(id, app, title, "body", urgency, NOW - 10)
    }
    #[test]
    fn proof34_digest_spoof_text_and_blank_title_not_presented() {
        let items = vec![
            item(1, "Mail\u{202e}evil", "Hi\u{200b} there", Urgency::Normal),
            item(2, "Chat", "\u{202e}\u{200b}", Urgency::Normal),
            item(3, "\u{202e}", "Hello", Urgency::Normal),
        ];
        let plan = plan_notification_digest(&items, &policy(), &clock());
        assert_eq!(plan.digest_item_count(), 1, "{plan:?}");
        let section = &plan.sections[0];
        assert!(
            !section.app.contains('\u{202e}') && !section.items[0].title.contains('\u{200b}'),
            "spoof chars in digest: {section:?}"
        );
        assert_eq!(
            plan.excluded_count(ExcludeReason::InvalidItem),
            2,
            "blank/spoof rows not counted invalid: {plan:?}"
        );
    }
    #[test]
    fn proof34_digest_over_cap_repeats_counted_honestly() {
        let mut p = policy();
        p.max_items = 1;
        p.max_per_app = 1;
        let mut items = Vec::new();
        for id in 1..=3 {
            items.push(item(id, "Mail", "Invoice", Urgency::Normal));
        }
        for id in 4..=6 {
            let mut v = item(id, "Chat", "Ping", Urgency::Normal);
            v.created_unix = NOW - 100;
            items.push(v);
        }
        let plan = plan_notification_digest(&items, &p, &clock());
        assert_eq!(plan.digest_item_count(), 1);
        assert_eq!(
            plan.excluded_count(ExcludeReason::OverCap),
            3,
            "collapsed repeats vanished from over-cap count: {plan:?}"
        );
        let chat = plan.sections.iter().find(|s| s.app == "Chat").unwrap();
        assert_eq!(chat.summary(), "Chat: 3 notifications");
    }
    #[test]
    fn proof34_digest_from_text_canonical_numbers_and_identities() {
        // Non-canonical numbers refuse the policy line whole.
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t1\t1\t0\t+50\t010\t30\n",
        );
        assert!(!p.enabled, "non-canonical caps accepted: {p:?}");
        // Padded duplicate identities do not both survive into
        // a policy validate() then rejects; control-char
        // schedule ids are refused, while an escaped-tab app
        // rule (round-trip contract) stays valid.
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t1\t1\t0\t50\t10\t30\nschedule\tmorning\t480\t31\t1\nschedule\t morning \t600\t31\t1\nschedule\tbad%09id\t700\t31\t1\nrule\tMail\timmediate\nrule\t mail \tdigest\nrule\tMail%09App\timmediate\n",
        );
        assert_eq!(p.schedules.len(), 1, "{:?}", p.schedules);
        assert_eq!(p.app_rules.len(), 2, "{:?}", p.app_rules);
        assert!(
            validate_digest_policy(&p, &clock()).is_empty(),
            "loaded policy invalid: {:?}",
            validate_digest_policy(&p, &clock())
        );
    }
    #[test]
    fn proof34_digest_invalid_schedules_do_not_resurrect_defaults() {
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t1\t1\t0\t50\t10\t30\nschedule\tbroken\t480\t0\t1\n",
        );
        assert!(
            p.schedules.is_empty(),
            "default releases resurrected: {:?}",
            p.schedules
        );
        // Relevant-looking junk must not crowd out the real
        // policy/schedule later in the file.
        let mut text = String::from("crabby-notification-digest\t1\n");
        for i in 0..400 {
            text.push_str(&format!("rule\tjunk{i}\tbogus-mode\n"));
        }
        text.push_str("policy\t1\t1\t0\t50\t10\t30\nschedule\tcustom\t600\t127\t1\n");
        let p = DigestPolicy::from_text(&text);
        assert!(p.enabled, "policy crowded out by junk rules");
        assert_eq!(p.schedules.len(), 1);
        assert_eq!(p.schedules[0].id, "custom");
    }
    #[test]
    fn proof34_digest_label_and_validate_spoof_identity() {
        let forged = DigestSchedule {
            id: "x".into(),
            minute_of_day: 1500,
            weekday_mask: 31,
            enabled: true,
        };
        assert_eq!(
            forged.label(),
            "invalid",
            "forged minute labelled as a time"
        );
        let mut p = policy();
        p.schedules[0].id = "morn\u{202e}ing".into();
        p.app_rules.push(AppDigestRule {
            app: "Ma\u{200b}il".into(),
            mode: AppDigestMode::Immediate,
        });
        let errors = validate_digest_policy(&p, &clock());
        assert!(errors.len() >= 2, "spoof identities valid: {errors:?}");
    }
    #[test]
    fn proof34_digest_read_first_duplicate_does_not_block_critical() {
        let mut read = item(7, "Mail", "old", Urgency::Normal);
        read.read = true;
        let critical = item(7, "Bank", "alert", Urgency::Critical);
        let plan = plan_notification_digest(&[read, critical], &policy(), &clock());
        assert_eq!(
            plan.deliver_now,
            vec![7],
            "read replay blocked critical: {plan:?}"
        );
        // include_read must not re-deliver a read critical now.
        let mut p = policy();
        p.include_read = true;
        let mut read_critical = item(8, "Bank", "alert", Urgency::Critical);
        read_critical.read = true;
        let plan = plan_notification_digest(&[read_critical], &p, &clock());
        assert!(
            plan.deliver_now.is_empty(),
            "read critical re-delivered: {plan:?}"
        );
    }
    #[test]
    fn proof34_digest_next_release_tie_breaks_by_id() {
        // Both fire Monday 09:00 (different masks, so no
        // duplicate-slot error); list order must not decide.
        let mut p = policy();
        p.schedules = vec![
            DigestSchedule::new("zeta", 9, 0, 0b0000_0011),
            DigestSchedule::new("alpha", 9, 0, 0b0000_0001),
        ];
        assert_eq!(
            next_release(&p, &clock()),
            Some((3600, "alpha".to_string())),
            "tie broke by list order, not id"
        );
    }
}

#[cfg(test)]
mod chief2141_lane3_tests {
    use super::*;
    use crate::settings_notifications::{Weekday, WEEKDAYS_MASK};

    const NOW: i64 = 1_700_000_000;

    fn notif(id: u64, app: &str, title: &str, created: i64) -> Notification {
        Notification::new(id, app, title, "body", Urgency::Normal, created)
    }
    fn clock() -> DigestClock {
        DigestClock {
            now_unix: NOW,
            weekday: Weekday::Monday,
            minute_of_day: 8 * 60 + 5,
        }
    }
    fn policy() -> DigestPolicy {
        DigestPolicy {
            schedules: vec![DigestSchedule::new("morning", 8, 0, WEEKDAYS_MASK)],
            ..DigestPolicy::default()
        }
    }

    #[test]
    fn duplicate_case_variants_rejected_first_wins() {
        let mut p = policy();
        p.schedules
            .push(DigestSchedule::new("MORNING", 9, 0, WEEKDAYS_MASK));
        p.app_rules = vec![
            AppDigestRule {
                app: "Mail".into(),
                mode: AppDigestMode::Immediate,
            },
            AppDigestRule {
                app: "MAIL".into(),
                mode: AppDigestMode::Exclude,
            },
        ];
        let errors = validate_digest_policy(&p, &clock());
        assert!(
            errors.iter().any(|e| e.contains("duplicate schedule id")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("duplicate app rule")),
            "{errors:?}"
        );
        // The planner's rule lookup is first-rule-wins even
        // for a (separately invalid) duplicate rule list:
        // Immediate delivers, Exclude would have excluded.
        let plan = plan_notification_digest(&[notif(1, "mail", "Hi", NOW - 10)], &p, &clock());
        assert_eq!(plan.deliver_now, [1]);
        assert_eq!(plan.excluded_count(ExcludeReason::AppExcluded), 0);

        // A padded first entry is invalid on its own and is
        // not remembered as seen, so the clean case variant
        // after it is not also a duplicate.
        let mut p = policy();
        p.app_rules = vec![
            AppDigestRule {
                app: " Mail".into(),
                mode: AppDigestMode::Immediate,
            },
            AppDigestRule {
                app: "mail".into(),
                mode: AppDigestMode::Exclude,
            },
        ];
        let errors = validate_digest_policy(&p, &clock());
        assert!(errors.iter().any(|e| e.contains("padded")), "{errors:?}");
        assert!(
            !errors.iter().any(|e| e.contains("duplicate app rule")),
            "{errors:?}"
        );
    }

    #[test]
    fn from_text_duplicate_case_variants_first_wins() {
        let text = "crabby-notification-digest\t1\n\
                    policy\t1\t1\t0\t50\t10\t30\n\
                    schedule\tMorning\t480\t31\t1\n\
                    schedule\tMORNING\t540\t31\t1\n\
                    rule\tMail\timmediate\n\
                    rule\tMAIL\texclude\n";
        let p = DigestPolicy::from_text(text);
        assert_eq!(p.schedules.len(), 1);
        assert_eq!(p.schedules[0].minute_of_day, 480);
        assert_eq!(p.app_rules.len(), 1);
        assert_eq!(p.app_rules[0].mode, AppDigestMode::Immediate);
    }

    #[test]
    fn sections_merge_case_variants_keeping_first_app_spelling() {
        let items = vec![
            notif(1, "Mail", "Alpha", NOW - 10),
            notif(2, "MAIL", "Beta", NOW - 20),
            notif(3, "mail", "Gamma", NOW - 30),
        ];
        let plan = plan_notification_digest(&items, &policy(), &clock());
        assert_eq!(plan.sections.len(), 1);
        assert_eq!(plan.sections[0].app, "Mail");
        let titles: Vec<&str> = plan.sections[0]
            .items
            .iter()
            .map(|i| i.title.as_str())
            .collect();
        assert_eq!(titles, ["Alpha", "Beta", "Gamma"]);
    }

    #[test]
    fn section_order_by_count_with_repeats_overflow_and_name_ties() {
        // Repeats count: Alpha has one row with two repeats
        // (3 notifications) and leads Beta/Chat (2 each,
        // name order on the tie).
        let items = vec![
            notif(1, "Alpha", "Same", NOW - 10),
            notif(2, "Alpha", "same", NOW - 20),
            notif(3, "Alpha", "SAME", NOW - 30),
            notif(4, "Chat", "One", NOW - 10),
            notif(5, "Chat", "Two", NOW - 20),
            notif(6, "Beta", "One", NOW - 10),
            notif(7, "Beta", "Two", NOW - 20),
        ];
        let plan = plan_notification_digest(&items, &policy(), &clock());
        let apps: Vec<&str> = plan.sections.iter().map(|s| s.app.as_str()).collect();
        assert_eq!(apps, ["Alpha", "Beta", "Chat"]);
        assert_eq!(plan.sections[0].items[0].repeats, 2);

        // Overflow counts too: Zed keeps 1 row and overflows
        // 2 (count 3), ahead of Alpha's 1 + 1 (count 2),
        // despite the name order.
        let mut p = policy();
        p.max_per_app = 1;
        let items = vec![
            notif(1, "Zed", "One", NOW - 10),
            notif(2, "Zed", "Two", NOW - 20),
            notif(3, "Zed", "Three", NOW - 30),
            notif(4, "Alpha", "One", NOW - 10),
            notif(5, "Alpha", "Two", NOW - 20),
        ];
        let plan = plan_notification_digest(&items, &p, &clock());
        let apps: Vec<&str> = plan.sections.iter().map(|s| s.app.as_str()).collect();
        assert_eq!(apps, ["Zed", "Alpha"]);
        assert_eq!(plan.sections[0].overflow, 2);
        assert_eq!(plan.sections[1].overflow, 1);
    }

    #[test]
    fn chief0211_digest_duplicate_fold_semantics() {
        // Case-variant duplicate schedule/rule rows: first
        // wins, later rows refuse (parse) / report (validate).
        let text = "crabby-notification-digest\t1\n\
                    schedule\tMorning\t480\t31\t1\n\
                    schedule\tMORNING\t540\t31\t1\n\
                    rule\tMail\tdigest\n\
                    rule\tMAIL\timmediate\n";
        let p = DigestPolicy::from_text(text);
        assert_eq!(p.schedules.len(), 1);
        assert_eq!(p.schedules[0].id, "Morning");
        assert_eq!(p.app_rules.len(), 1);
        assert_eq!(p.app_rules[0].app, "Mail");
        let mut forged = p.clone();
        forged
            .schedules
            .push(DigestSchedule::new("morning", 9, 0, WEEKDAYS_MASK));
        forged.app_rules.push(AppDigestRule {
            app: "mail".into(),
            mode: AppDigestMode::Immediate,
        });
        let errors = validate_digest_policy(&forged, &clock());
        assert!(
            errors.iter().any(|e| e.contains("duplicate schedule id")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("duplicate app rule")),
            "{errors:?}"
        );
    }
}
