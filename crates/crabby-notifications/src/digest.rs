//! Notification digest: what was silenced, summarized once.
//!
//! While focus / do-not-disturb / quiet hours (or a per-app
//! banners-off permission) keeps notifications from banner-ing,
//! they used to just accumulate silently in the inbox with no
//! "here is what you missed" moment. A [`DigestQueue`] collects
//! a bounded, title-only record of each silenced notification
//! and, when due (oldest entry older than the policy interval,
//! or the queue reaches the flush threshold), produces one
//! grouped [`DigestSummary`] the caller can banner.
//!
//! Privacy/bounds, matching the rest of the center: entries
//! carry no body text (titles only, sanitized and capped like
//! live items), transient notifications are never enqueued by
//! [`crate::model::Center`], the queue and per-app counts are
//! hard-capped with oldest-non-critical eviction, stale entries
//! age out, and every timestamp is clamped/saturating so
//! hostile restored state cannot overflow or pin the queue
//! forever. Critical notifications normally banner even under
//! DND; one silenced by a banners-off permission still lands
//! here and is flagged in the summary. The summary itself is
//! capped at Normal urgency, so it never banners through
//! the DND/focus that silenced the originals.
//!
//! Wiring: `Center::deliver_due_digest` is the delivery path
//! (GUI tick, `--digest` CLI, agent `flush_digest`);
//! automatic delivery defers while a focus mode is in
//! effect, per-app opt-out lives on the permission row
//! (`AppPermission::digest`), and the summary posts under
//! its own app identity, never re-queueing itself. See the
//! crate README for the remaining honest limits (no OS
//! banner/sound, summary only while a Crabby process runs
//! the tick or a flush is invoked).

use crate::model::{clamp_timestamp, sanitize_text, Urgency, MAX_NOTIFICATION_ID, MAX_TITLE_CHARS};

/// Hard cap on queued digest entries (shared with persist).
pub const MAX_DIGEST_ENTRIES: usize = 500;
/// Hard cap per app, so one flooding app cannot evict every
/// other app's missed notifications from the digest.
pub const MAX_DIGEST_PER_APP: usize = 100;
/// Titles shown per app group in a summary body.
pub const MAX_DIGEST_TITLES_PER_GROUP: usize = 3;
/// App groups spelled out in a summary body; the rest collapse
/// into a "+N more apps" line.
pub const MAX_DIGEST_GROUPS_SHOWN: usize = 8;
/// Summary body cap, same as a notification body.
pub const MAX_DIGEST_BODY_CHARS: usize = 1000;

pub const MIN_DIGEST_INTERVAL_SECS: i64 = 60;
pub const MAX_DIGEST_INTERVAL_SECS: i64 = 7 * 24 * 3600;
pub const MIN_DIGEST_MAX_AGE_SECS: i64 = 3600;
pub const MAX_DIGEST_MAX_AGE_SECS: i64 = 30 * 24 * 3600;
pub const MAX_DIGEST_THRESHOLD: usize = MAX_DIGEST_ENTRIES;

/// When silenced notifications are summarized. Fields are
/// public (hand-built/restored values are clamped by the
/// `effective_*` accessors, never trusted raw).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DigestPolicy {
    pub enabled: bool,
    /// Flush once the oldest entry is this old.
    pub interval_secs: i64,
    /// Flush early once this many entries are queued.
    pub flush_threshold: usize,
    /// Entries older than this are dropped, never summarized:
    /// a week-old "you missed this" is noise, and the item
    /// itself is still in the inbox/history.
    pub max_age_secs: i64,
}

impl Default for DigestPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 3600,
            flush_threshold: 20,
            max_age_secs: 7 * 24 * 3600,
        }
    }
}

impl DigestPolicy {
    pub fn effective_interval_secs(&self) -> i64 {
        self.interval_secs
            .clamp(MIN_DIGEST_INTERVAL_SECS, MAX_DIGEST_INTERVAL_SECS)
    }
    pub fn effective_threshold(&self) -> usize {
        self.flush_threshold.clamp(1, MAX_DIGEST_THRESHOLD)
    }
    pub fn effective_max_age_secs(&self) -> i64 {
        self.max_age_secs
            .clamp(MIN_DIGEST_MAX_AGE_SECS, MAX_DIGEST_MAX_AGE_SECS)
    }
    /// The more restrictive of two policies (merge conflict):
    /// disabled wins, longer interval / higher threshold /
    /// shorter memory wins. A merge must never make digests
    /// more frequent than either side configured.
    pub fn restrictive(self, other: DigestPolicy) -> DigestPolicy {
        DigestPolicy {
            enabled: self.enabled && other.enabled,
            interval_secs: self
                .effective_interval_secs()
                .max(other.effective_interval_secs()),
            flush_threshold: self.effective_threshold().max(other.effective_threshold()),
            max_age_secs: self
                .effective_max_age_secs()
                .min(other.effective_max_age_secs()),
        }
    }
}

/// One silenced notification, title only. `notification_id`
/// ties it to the live item so handling the item (dismiss,
/// action, read, clear, expiry) removes it from the digest.
#[derive(Clone, PartialEq, Eq)]
pub struct DigestEntry {
    pub notification_id: u64,
    pub app_id: String,
    pub app_name: String,
    pub title: String,
    pub urgency: Urgency,
    pub queued_unix: i64,
}

// Manual Debug: titles/app names are notification content and
// must never reach logs (matching model.rs redaction). Counts,
// ids, urgency, and timestamps stay for diagnosability.
impl std::fmt::Debug for DigestEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DigestEntry")
            .field("notification_id", &self.notification_id)
            .field("app_id", &"<redacted>")
            .field("app_name", &"<redacted>")
            .field("title", &"<redacted>")
            .field("urgency", &self.urgency)
            .field("queued_unix", &self.queued_unix)
            .finish()
    }
}
impl std::fmt::Debug for DigestGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DigestGroup")
            .field("app_id", &"<redacted>")
            .field("app_name", &"<redacted>")
            .field("count", &self.count)
            .field("critical", &self.critical)
            .field("latest_unix", &self.latest_unix)
            .field("titles", &self.titles.len())
            .finish()
    }
}
impl std::fmt::Debug for DigestSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DigestSummary")
            .field("generated_unix", &self.generated_unix)
            .field("total", &self.total)
            .field("critical", &self.critical)
            .field("oldest_unix", &self.oldest_unix)
            .field("newest_unix", &self.newest_unix)
            .field("groups", &self.groups)
            .finish()
    }
}
impl std::fmt::Debug for DigestQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DigestQueue")
            .field("policy", &self.policy)
            .field("entries", &self.entries.len())
            .finish()
    }
}

impl DigestEntry {
    /// Sanitize/clamp a candidate; `None` if it cannot be a
    /// real entry (no id, empty app/title after cleaning).
    pub fn sanitized(mut self, now_unix: i64) -> Option<DigestEntry> {
        if self.notification_id == 0 || self.notification_id > MAX_NOTIFICATION_ID {
            return None;
        }
        self.app_id = crate::model::canonical_app_id(&self.app_id).ok()?;
        self.app_name = sanitize_text(&self.app_name, 60, false);
        self.title = sanitize_text(&self.title, MAX_TITLE_CHARS, false);
        if self.app_id.is_empty() || self.app_name.is_empty() || self.title.is_empty() {
            return None;
        }
        // A future-dated entry (clock skew / crafted store)
        // would never become due and never age out; pin it to
        // now so both clocks run from a sane point.
        self.queued_unix = clamp_timestamp(self.queued_unix).min(clamp_timestamp(now_unix));
        Some(self)
    }
}

/// One app's slice of a [`DigestSummary`].
#[derive(Clone, PartialEq, Eq)]
pub struct DigestGroup {
    pub app_id: String,
    pub app_name: String,
    pub count: usize,
    pub critical: usize,
    pub latest_unix: i64,
    /// Newest distinct titles (capped), each with its repeat
    /// count, newest first.
    pub titles: Vec<(String, usize)>,
}

/// The grouped "what you missed" summary. `title()`/`body()`
/// are bounded and ready to post/banner as one notification.
#[derive(Clone, PartialEq, Eq)]
pub struct DigestSummary {
    pub generated_unix: i64,
    pub total: usize,
    pub critical: usize,
    pub oldest_unix: i64,
    pub newest_unix: i64,
    pub groups: Vec<DigestGroup>,
}

impl DigestSummary {
    pub fn title(&self) -> String {
        if self.total == 1 {
            "1 notification while you were away".into()
        } else {
            format!("{} notifications while you were away", self.total)
        }
    }

    pub fn body(&self) -> String {
        // Layout within the body cap instead of truncating
        // after the fact: group blocks are added while they
        // fit, and whatever did not fit is named in a final
        // omitted line that always survives.
        let mut lines: Vec<String> = Vec::new();
        let mut used = 0usize;
        let mut omitted_groups = 0usize;
        let mut omitted_count = 0usize;
        let mut omitted_critical = 0usize;
        for (idx, group) in self.groups.iter().enumerate() {
            let app_name = sanitize_text(&group.app_name, 60, false);
            // App id is the identity; the display name is
            // sender-chosen and spoofable ("Crabby Security").
            let app_id = sanitize_text(&group.app_id, 128, false).to_lowercase();
            let mut line = format!("{app_name} ({app_id}) ({})", group.count);
            if group.critical > 0 {
                line.push_str(&format!(", {} critical", group.critical));
            }
            line.push(':');
            for (title, repeats) in group.titles.iter().take(MAX_DIGEST_TITLES_PER_GROUP) {
                let title = sanitize_text(title, MAX_TITLE_CHARS, false);
                line.push_str(&format!("\n  {title}"));
                if *repeats > 1 {
                    line.push_str(&format!(" (x{repeats})"));
                }
            }
            let shown: usize = group
                .titles
                .iter()
                .take(MAX_DIGEST_TITLES_PER_GROUP)
                .map(|(_, n)| *n)
                .fold(0usize, usize::saturating_add);
            if group.count > shown {
                line.push_str(&format!("\n  +{} more", group.count - shown));
            }
            // Reserve room for the omitted line.
            let line_chars = line.chars().count();
            let fits =
                idx < MAX_DIGEST_GROUPS_SHOWN && used + line_chars + 64 <= MAX_DIGEST_BODY_CHARS;
            if fits {
                used += line_chars + 1;
                lines.push(line);
            } else {
                omitted_groups += 1;
                omitted_count = omitted_count.saturating_add(group.count);
                omitted_critical = omitted_critical.saturating_add(group.critical);
            }
        }
        if omitted_groups > 0 {
            let mut tail = format!("+{omitted_count} more from {omitted_groups} other apps");
            if omitted_critical > 0 {
                tail.push_str(&format!(" ({omitted_critical} critical)"));
            }
            lines.push(tail);
        }
        sanitize_text(&lines.join("\n"), MAX_DIGEST_BODY_CHARS, true)
    }
}

/// Counts-only digest state for status surfaces (GUI card,
/// CLI `--digest status`, agent `digest_status`): no titles,
/// so reading it leaks no notification content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DigestStatus {
    pub enabled: bool,
    pub queued: usize,
    pub critical: usize,
    pub apps: usize,
    pub oldest_unix: Option<i64>,
    pub newest_unix: Option<i64>,
    pub interval_secs: i64,
    pub flush_threshold: usize,
    pub max_age_secs: i64,
    pub next_due_unix: Option<i64>,
    /// Policy-due now (interval elapsed or threshold hit).
    pub due: bool,
    /// Due, but a focus mode defers automatic delivery.
    pub deferred_by_focus: bool,
}

impl DigestStatus {
    /// One-line machine-readable form (counts/policy only).
    pub fn line(&self) -> String {
        format!(
            "digest_enabled={} digest_queued={} digest_critical={} digest_apps={} \
             digest_interval_secs={} digest_threshold={} digest_max_age_secs={} \
             digest_next_due={} digest_due={} digest_deferred_focus={}",
            u8::from(self.enabled),
            self.queued,
            self.critical,
            self.apps,
            self.interval_secs,
            self.flush_threshold,
            self.max_age_secs,
            self.next_due_unix
                .map(|t| t.to_string())
                .unwrap_or_else(|| "none".into()),
            u8::from(self.due),
            u8::from(self.deferred_by_focus),
        )
    }
}

/// Bounded queue of silenced notifications awaiting summary.
/// Entries are kept oldest-first.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DigestQueue {
    pub policy: DigestPolicy,
    entries: Vec<DigestEntry>,
}

impl DigestQueue {
    pub fn new(policy: DigestPolicy) -> Self {
        Self {
            policy,
            entries: Vec::new(),
        }
    }

    pub fn entries(&self) -> &[DigestEntry] {
        &self.entries
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn count_for_app(&self, app_id: &str) -> usize {
        let Ok(key) = crate::model::canonical_app_id(app_id) else {
            return 0;
        };
        self.entries.iter().filter(|e| e.app_id == key).count()
    }

    /// Queue one silenced notification. Re-queueing the same
    /// live id (a `replaces_id` update that stays silenced)
    /// updates the entry in place and keeps the original
    /// queued time, so replacements cannot defer the digest
    /// forever. Returns false for an unusable entry or when
    /// the policy is disabled.
    pub fn enqueue(&mut self, entry: DigestEntry, now_unix: i64) -> bool {
        if !self.policy.enabled {
            return false;
        }
        let Some(entry) = entry.sanitized(now_unix) else {
            return false;
        };
        // Already aged out: do not report acceptance for an
        // entry the next prune/flush would drop.
        if entry.queued_unix
            < clamp_timestamp(now_unix).saturating_sub(self.policy.effective_max_age_secs())
        {
            return false;
        }
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.notification_id == entry.notification_id)
        {
            // An existing id may refresh its title/urgency but
            // may not change app identity: relabeling many ids
            // to one app bypassed the per-app cap.
            if existing.app_id != entry.app_id {
                return false;
            }
            existing.app_name = entry.app_name;
            existing.title = entry.title;
            existing.urgency = entry.urgency;
            return true;
        }
        let id = entry.notification_id;
        self.entries.push(entry);
        self.enforce_caps();
        // Cap enforcement may have evicted the new entry
        // itself; report acceptance honestly.
        self.entries.iter().any(|e| e.notification_id == id)
    }

    /// Restore persisted/hand-built entries: sanitized,
    /// deduped by id (first wins, so a crafted duplicate
    /// cannot relabel an entry), capped. Unlike `enqueue`
    /// this keeps entries even if the policy is disabled, so
    /// toggling the policy does not silently drop a queue
    /// another writer persisted; `take_due` still refuses to
    /// auto-flush while disabled.
    pub fn restore(&mut self, entries: Vec<DigestEntry>, now_unix: i64) {
        let mut restored: Vec<DigestEntry> = Vec::new();
        let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
        // Scan every row (input is already allocated and
        // persist bounds lines): stopping at the cap let
        // junk/normal rows ahead of critical ones starve
        // them. enforce_caps then evicts per-app oldest
        // non-critical first, so flooding apps evict
        // themselves and critical entries survive.
        let cutoff = clamp_timestamp(now_unix).saturating_sub(self.policy.effective_max_age_secs());
        for entry in entries {
            let Some(entry) = entry.sanitized(now_unix) else {
                continue;
            };
            // Aged-out rows must not fill the cap ahead of
            // fresh entries (stale criticals starving fresh).
            if entry.queued_unix < cutoff {
                continue;
            }
            if !seen.insert(entry.notification_id) {
                continue;
            }
            restored.push(entry);
        }
        restored.sort_by(|a, b| {
            a.queued_unix
                .cmp(&b.queued_unix)
                .then_with(|| a.notification_id.cmp(&b.notification_id))
        });
        // Select within caps: critical first, then oldest,
        // per-app capped — junk ahead of a critical row
        // cannot starve it, and the oldest genuine rows are
        // not evicted by a later flood either.
        let mut selected: Vec<DigestEntry> = Vec::new();
        let mut per_app: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for pass_critical in [true, false] {
            for entry in restored
                .iter()
                .filter(|e| (e.urgency == Urgency::Critical) == pass_critical)
            {
                if selected.len() >= MAX_DIGEST_ENTRIES {
                    break;
                }
                let count = per_app.entry(entry.app_id.clone()).or_insert(0);
                if *count >= MAX_DIGEST_PER_APP {
                    continue;
                }
                *count += 1;
                selected.push(entry.clone());
            }
        }
        selected.sort_by(|a, b| {
            a.queued_unix
                .cmp(&b.queued_unix)
                .then_with(|| a.notification_id.cmp(&b.notification_id))
        });
        self.entries = selected;
        self.enforce_caps();
    }

    fn enforce_caps(&mut self) {
        // Fast path: nothing over cap (the common enqueue)
        // must not pay O(apps x entries) recounts.
        if self.entries.len() <= MAX_DIGEST_ENTRIES {
            let mut counts: std::collections::HashMap<&str, usize> =
                std::collections::HashMap::new();
            let mut over = false;
            for e in &self.entries {
                let c = counts.entry(e.app_id.as_str()).or_insert(0);
                *c += 1;
                if *c > MAX_DIGEST_PER_APP {
                    over = true;
                    break;
                }
            }
            if !over {
                return;
            }
        }
        // Per-app first: a flooding app evicts its own oldest
        // non-critical entries, never another app's. Computed
        // as an evict set in two linear passes instead of
        // recount/rescan/remove per eviction (quadratic at
        // the caps, and restore/merge can hand in far more
        // than the cap). Selection is identical: per app the
        // first `excess` non-critical entries in order, then
        // its earliest critical ones; then globally the
        // first non-critical survivors, then the earliest
        // survivors overall.
        let mut excess: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        {
            let mut counts: std::collections::HashMap<&str, usize> =
                std::collections::HashMap::new();
            for e in &self.entries {
                *counts.entry(e.app_id.as_str()).or_insert(0) += 1;
            }
            for (app, count) in counts {
                if count > MAX_DIGEST_PER_APP {
                    excess.insert(app, count - MAX_DIGEST_PER_APP);
                }
            }
        }
        let mut evict = vec![false; self.entries.len()];
        for critical_pass in [false, true] {
            for (i, e) in self.entries.iter().enumerate() {
                if (e.urgency == Urgency::Critical) != critical_pass {
                    continue;
                }
                if let Some(left) = excess.get_mut(e.app_id.as_str()) {
                    if *left > 0 {
                        *left -= 1;
                        evict[i] = true;
                    }
                }
            }
        }
        let survivors = evict.iter().filter(|&&e| !e).count();
        if survivors > MAX_DIGEST_ENTRIES {
            let mut global_excess = survivors - MAX_DIGEST_ENTRIES;
            for critical_pass in [false, true] {
                for (i, e) in self.entries.iter().enumerate() {
                    if global_excess == 0 {
                        break;
                    }
                    if evict[i] || (e.urgency == Urgency::Critical) != critical_pass {
                        continue;
                    }
                    evict[i] = true;
                    global_excess -= 1;
                }
            }
        }
        let mut evict = evict.into_iter();
        self.entries.retain(|_| !evict.next().unwrap_or(false));
    }
    /// The user handled the live item; it is no longer missed.
    pub fn remove(&mut self, notification_id: u64) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|e| e.notification_id != notification_id);
        self.entries.len() != before
    }

    /// Keep only entries whose id is in `ids` (status
    /// revalidation on a copy).
    pub fn retain_ids(&mut self, ids: &std::collections::HashSet<u64>) {
        self.entries.retain(|e| ids.contains(&e.notification_id));
    }

    /// Drop every entry whose id is in `ids`, in one pass
    /// (batch expiry must not rescan the queue per id).
    pub fn remove_ids(&mut self, ids: &std::collections::HashSet<u64>) {
        if !ids.is_empty() {
            self.entries.retain(|e| !ids.contains(&e.notification_id));
        }
    }

    pub fn remove_app(&mut self, app_id: &str) -> usize {
        let before = self.entries.len();
        let Ok(key) = crate::model::canonical_app_id(app_id) else {
            return 0;
        };
        self.entries.retain(|e| e.app_id != key);
        before - self.entries.len()
    }

    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }

    /// Drop entries past the policy max age. Returns how many.
    pub fn prune(&mut self, now_unix: i64) -> usize {
        let cutoff = clamp_timestamp(now_unix).saturating_sub(self.policy.effective_max_age_secs());
        let before = self.entries.len();
        self.entries.retain(|e| e.queued_unix >= cutoff);
        before - self.entries.len()
    }

    /// When the next automatic flush becomes due, if any.
    pub fn next_due_unix(&self) -> Option<i64> {
        if !self.policy.enabled || self.entries.is_empty() {
            return None;
        }
        if self.entries.len() >= self.policy.effective_threshold() {
            return Some(
                self.entries
                    .iter()
                    .map(|e| e.queued_unix)
                    .min()
                    .unwrap_or(0),
            );
        }
        let oldest = self.entries.iter().map(|e| e.queued_unix).min()?;
        Some(clamp_timestamp(
            oldest.saturating_add(self.policy.effective_interval_secs()),
        ))
    }

    /// Counts-only status at `now_unix`; entries past the
    /// policy max age are excluded (they will prune, never
    /// summarize) without mutating the queue.
    pub fn status(&self, now_unix: i64, focus_active: bool) -> DigestStatus {
        let now_unix = clamp_timestamp(now_unix);
        let cutoff = now_unix.saturating_sub(self.policy.effective_max_age_secs());
        // One pass, no live Vec: the old body collected live
        // refs, deduped apps with a Vec contains scan
        // (entries x apps), then rescanned for critical /
        // oldest / newest / next-due. Values are identical.
        let mut queued = 0usize;
        let mut critical = 0usize;
        let mut apps: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut oldest_unix: Option<i64> = None;
        let mut newest_unix: Option<i64> = None;
        for e in &self.entries {
            if e.queued_unix < cutoff {
                continue;
            }
            queued += 1;
            if e.urgency == Urgency::Critical {
                critical += 1;
            }
            apps.insert(e.app_id.as_str());
            oldest_unix = Some(oldest_unix.map_or(e.queued_unix, |o| o.min(e.queued_unix)));
            newest_unix = Some(newest_unix.map_or(e.queued_unix, |n| n.max(e.queued_unix)));
        }
        // Due/next-due over live entries only: aged-out
        // entries must not report due while take_due prunes
        // them and returns None.
        let live_next_due = if !self.policy.enabled || queued == 0 {
            None
        } else if queued >= self.policy.effective_threshold() {
            oldest_unix
        } else {
            oldest_unix.map(|oldest| {
                clamp_timestamp(oldest.saturating_add(self.policy.effective_interval_secs()))
            })
        };
        let due = live_next_due.is_some_and(|d| now_unix >= d);
        DigestStatus {
            enabled: self.policy.enabled,
            queued,
            critical,
            apps: apps.len(),
            oldest_unix,
            newest_unix,
            interval_secs: self.policy.effective_interval_secs(),
            flush_threshold: self.policy.effective_threshold(),
            max_age_secs: self.policy.effective_max_age_secs(),
            next_due_unix: live_next_due,
            due,
            deferred_by_focus: due && focus_active,
        }
    }

    pub fn is_due(&self, now_unix: i64) -> bool {
        // Aged-out entries are excluded, matching status() and
        // take_due()'s prune: a stale queue is not "due".
        self.status(now_unix, false).due
    }

    /// Drain the queue into a summary when due. `force`
    /// flushes immediately (manual "show digest now"), even
    /// while disabled; an empty (or fully aged-out) queue
    /// yields `None` either way.
    pub fn take_due(&mut self, now_unix: i64, force: bool) -> Option<DigestSummary> {
        let now_unix = clamp_timestamp(now_unix);
        self.prune(now_unix);
        if self.entries.is_empty() || (!force && !self.is_due(now_unix)) {
            return None;
        }
        let entries = std::mem::take(&mut self.entries);
        Some(summarize(entries, now_unix))
    }
}

fn summarize(entries: Vec<DigestEntry>, generated_unix: i64) -> DigestSummary {
    let total = entries.len();
    let critical = entries
        .iter()
        .filter(|e| e.urgency == Urgency::Critical)
        .count();
    let oldest_unix = entries.iter().map(|e| e.queued_unix).min().unwrap_or(0);
    let newest_unix = entries.iter().map(|e| e.queued_unix).max().unwrap_or(0);
    let mut groups: Vec<DigestGroup> = Vec::new();
    // Newest first so each group's titles come out newest-first.
    let mut sorted = entries;
    sorted.sort_by(|a, b| {
        b.queued_unix
            .cmp(&a.queued_unix)
            .then_with(|| b.notification_id.cmp(&a.notification_id))
    });
    // Group index by app id: a linear group scan per entry
    // was entries x groups. Insertion order is unchanged.
    let mut group_index: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for entry in sorted {
        let idx = match group_index.get(entry.app_id.as_str()) {
            Some(&idx) => idx,
            None => {
                group_index.insert(entry.app_id.clone(), groups.len());
                groups.push(DigestGroup {
                    app_id: entry.app_id.clone(),
                    app_name: entry.app_name.clone(),
                    count: 0,
                    critical: 0,
                    latest_unix: entry.queued_unix,
                    titles: Vec::new(),
                });
                groups.len() - 1
            }
        };
        let group = &mut groups[idx];
        group.count += 1;
        if entry.urgency == Urgency::Critical {
            group.critical += 1;
        }
        group.latest_unix = group.latest_unix.max(entry.queued_unix);
        if let Some((_, repeats)) = group.titles.iter_mut().find(|(t, _)| *t == entry.title) {
            *repeats += 1;
        } else if group.titles.len() < MAX_DIGEST_TITLES_PER_GROUP {
            group.titles.push((entry.title, 1));
        }
    }
    // Critical-bearing groups first, then busiest, then newest.
    groups.sort_by(|a, b| {
        b.critical
            .cmp(&a.critical)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| b.latest_unix.cmp(&a.latest_unix))
            .then_with(|| a.app_name.cmp(&b.app_name))
    });
    DigestSummary {
        generated_unix,
        total,
        critical,
        oldest_unix,
        newest_unix,
        groups,
    }
}

/// Three-way merge of digest queues (shared-store writers):
/// entries merge by notification id with deletion winning
/// (a flushed/handled entry on either side stays gone),
/// additions from both sides union, conflicting edits keep
/// the newer-queued row, and a policy changed on both sides
/// resolves restrictively. Caps are re-enforced.
pub fn merge_digest(base: &DigestQueue, local: &DigestQueue, disk: &DigestQueue) -> DigestQueue {
    let policy = if local.policy == disk.policy || base.policy == disk.policy {
        local.policy
    } else if base.policy == local.policy {
        disk.policy
    } else {
        local.policy.restrictive(disk.policy)
    };
    // Indexed by id (first entry per id wins, exactly like
    // the old per-id linear finds): ids x entries x 3 sides
    // was quadratic in the queue size.
    fn by_id<'a>(queue: &'a DigestQueue) -> std::collections::HashMap<u64, &'a DigestEntry> {
        let mut map = std::collections::HashMap::with_capacity(queue.entries().len());
        for e in queue.entries() {
            map.entry(e.notification_id).or_insert(e);
        }
        map
    }
    let (base_by_id, local_by_id, disk_by_id) = (by_id(base), by_id(local), by_id(disk));
    let mut ids: Vec<u64> = Vec::new();
    let mut seen_ids: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for e in disk
        .entries()
        .iter()
        .chain(local.entries())
        .chain(base.entries())
    {
        if seen_ids.insert(e.notification_id) {
            ids.push(e.notification_id);
        }
    }
    let mut entries: Vec<DigestEntry> = Vec::new();
    for id in ids {
        let b = base_by_id.get(&id).copied();
        let l = local_by_id.get(&id).copied();
        let d = disk_by_id.get(&id).copied();
        let chosen = match (b, l, d) {
            _ if l == d => l,
            _ if b == l => d,
            _ if b == d => l,
            // Deleted on one side, present on the other: the
            // deletion (flush/dismiss) wins.
            (Some(_), None, Some(_)) | (Some(_), Some(_), None) => None,
            (None, Some(l), Some(d)) | (Some(_), Some(l), Some(d)) => {
                Some(if l.queued_unix > d.queued_unix { l } else { d })
            }
            _ => None,
        };
        if let Some(entry) = chosen {
            entries.push(entry.clone());
        }
    }
    entries.sort_by(|a, b| {
        a.queued_unix
            .cmp(&b.queued_unix)
            .then_with(|| a.notification_id.cmp(&b.notification_id))
    });
    let mut queue = DigestQueue::new(policy);
    // Bypass restore()'s now-clamp: merged timestamps were
    // already sanitized when queued/restored, and clamping
    // to an unknown "now" here could move them.
    queue.entries = entries;
    queue.enforce_caps();
    queue
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u64, app: &str, title: &str, queued: i64) -> DigestEntry {
        DigestEntry {
            notification_id: id,
            app_id: app.into(),
            app_name: format!("App {app}"),
            title: title.into(),
            urgency: Urgency::Normal,
            queued_unix: queued,
        }
    }

    #[test]
    fn chief0041_status_single_pass_counts() {
        let mut q = DigestQueue::default();
        assert!(q.enqueue(entry(1, "mail", "Hi", 1_000), 1_000));
        let mut crit = entry(2, "chat", "Urgent", 2_000);
        crit.urgency = Urgency::Critical;
        assert!(q.enqueue(crit, 2_000));
        assert!(q.enqueue(entry(3, "mail", "Again", 3_000), 3_000));
        let st = q.status(3_000, true);
        assert_eq!(st.queued, 3);
        assert_eq!(st.critical, 1);
        assert_eq!(st.apps, 2);
        assert_eq!(st.oldest_unix, Some(1_000));
        assert_eq!(st.newest_unix, Some(3_000));
        // Aged-out view: everything past max age is excluded.
        let aged = q.status(3_000 + 8 * 24 * 3600, false);
        assert_eq!(aged.queued, 0);
        assert_eq!(aged.apps, 0);
        assert_eq!(aged.oldest_unix, None);
        assert!(!aged.due);
    }

    #[test]
    fn due_by_interval_and_threshold() {
        let mut q = DigestQueue::default();
        assert!(!q.is_due(10_000));
        assert!(q.enqueue(entry(1, "mail", "Hi", 1_000), 1_000));
        assert_eq!(q.next_due_unix(), Some(1_000 + 3600));
        assert!(!q.is_due(4_599));
        assert!(q.is_due(4_600));
        assert!(q.take_due(4_599, false).is_none());
        let summary = q.take_due(4_600, false).expect("due");
        assert_eq!(summary.total, 1);
        assert_eq!(summary.title(), "1 notification while you were away");
        assert!(q.is_empty());

        let mut q = DigestQueue::new(DigestPolicy {
            flush_threshold: 3,
            ..DigestPolicy::default()
        });
        for id in 1..=3 {
            assert!(q.enqueue(entry(id, "mail", "Hi", 1_000), 1_000));
        }
        assert!(q.is_due(1_000), "threshold flushes early");
    }

    #[test]
    fn disabled_policy_collects_nothing_and_never_auto_flushes() {
        let mut q = DigestQueue::new(DigestPolicy {
            enabled: false,
            ..DigestPolicy::default()
        });
        assert!(!q.enqueue(entry(1, "mail", "Hi", 1_000), 1_000));
        // Restored entries survive a disabled policy but only
        // a forced flush drains them.
        q.restore(vec![entry(2, "mail", "Kept", 1_000)], 1_000);
        assert_eq!(q.len(), 1);
        assert!(q.take_due(9_999, false).is_none());
        assert_eq!(q.take_due(2_000, true).expect("forced").total, 1);
    }

    #[test]
    fn replacement_updates_in_place_and_keeps_queued_time() {
        let mut q = DigestQueue::default();
        q.enqueue(entry(1, "mail", "Old", 1_000), 1_000);
        q.enqueue(entry(1, "mail", "New", 3_000), 3_000);
        assert_eq!(q.len(), 1);
        assert_eq!(q.entries()[0].title, "New");
        assert_eq!(q.entries()[0].queued_unix, 1_000);
        assert!(q.is_due(4_600), "replacements cannot defer forever");
    }

    #[test]
    fn summary_groups_counts_repeats_and_bounds_body() {
        let mut q = DigestQueue::default();
        let mut id = 0;
        for app in 0..12 {
            for n in 0..5 {
                id += 1;
                let mut e = entry(
                    id,
                    &format!("app{app}"),
                    &format!("Title {n}"),
                    1_000 + id as i64,
                );
                if app == 3 && n == 0 {
                    e.urgency = Urgency::Critical;
                }
                q.enqueue(e, 2_000);
            }
        }
        // Repeats of the same title fold with a count.
        id += 1;
        q.enqueue(entry(id, "app0", "Title 4", 1_999), 2_000);
        let summary = q.take_due(2_000, true).expect("summary");
        assert_eq!(summary.total, 61);
        assert_eq!(summary.critical, 1);
        assert_eq!(summary.groups[0].app_id, "app3", "critical group first");
        let body = summary.body();
        assert!(body.chars().count() <= MAX_DIGEST_BODY_CHARS);
        assert!(body.contains("other apps"), "{body}");
        assert!(body.contains("1 critical"), "{body}");
    }

    #[test]
    fn hostile_entries_are_rejected_or_sanitized() {
        let mut q = DigestQueue::default();
        assert!(!q.enqueue(entry(0, "mail", "Hi", 1_000), 1_000));
        assert!(!q.enqueue(entry(u64::MAX, "mail", "Hi", 1_000), 1_000));
        assert!(!q.enqueue(entry(1, "mail", "\u{202e}\u{200b}", 1_000), 1_000));
        let mut big = entry(2, &"a".repeat(10_000), &"t".repeat(10_000), i64::MAX);
        big.app_name = "n".repeat(10_000);
        // Overlong app id is non-canonical: rejected whole,
        // never truncated onto another app's identity.
        assert!(!q.enqueue(big, 1_000));
        assert!(q.entries().is_empty());
        // Extreme policy fields clamp instead of overflowing.
        let wild = DigestPolicy {
            enabled: true,
            interval_secs: i64::MAX,
            flush_threshold: usize::MAX,
            max_age_secs: i64::MIN,
        };
        assert_eq!(wild.effective_interval_secs(), MAX_DIGEST_INTERVAL_SECS);
        assert_eq!(wild.effective_threshold(), MAX_DIGEST_THRESHOLD);
        assert_eq!(wild.effective_max_age_secs(), MIN_DIGEST_MAX_AGE_SECS);
        let mut q = DigestQueue::new(wild);
        q.enqueue(entry(1, "mail", "Hi", 1_000), 1_000);
        assert!(q.next_due_unix().is_some());
        let _ = q.take_due(i64::MAX, false);
    }

    #[test]
    fn caps_evict_oldest_non_critical_and_per_app_flood_is_contained() {
        let mut q = DigestQueue::default();
        // One flooding app cannot evict another app's entry.
        q.enqueue(entry(1, "quiet", "Keep me", 1_000), 1_000);
        for id in 2..=(MAX_DIGEST_PER_APP as u64 + 50) {
            q.enqueue(entry(id, "flood", "Spam", 1_000 + id as i64), 2_000);
        }
        assert_eq!(q.count_for_app("flood"), MAX_DIGEST_PER_APP);
        assert_eq!(q.count_for_app("quiet"), 1);
        // Critical entries survive eviction ahead of normal ones.
        let mut q = DigestQueue::default();
        let mut crit = entry(1, "mail", "Critical", 1_000);
        crit.urgency = Urgency::Critical;
        q.enqueue(crit, 1_000);
        for id in 2..=(MAX_DIGEST_ENTRIES as u64 + 10) {
            q.enqueue(
                entry(id, &format!("app{}", id % 50), "Hi", 1_000 + id as i64),
                9_999,
            );
        }
        assert_eq!(q.len(), MAX_DIGEST_ENTRIES);
        assert!(q.entries().iter().any(|e| e.notification_id == 1));
    }

    #[test]
    fn stale_entries_age_out_instead_of_summarizing() {
        let mut q = DigestQueue::default();
        q.enqueue(entry(1, "mail", "Ancient", 1_000), 1_000);
        let later = 1_000 + 8 * 24 * 3600;
        assert!(q.take_due(later, true).is_none());
        assert!(q.is_empty());
    }

    #[test]
    fn restore_dedupes_first_wins_and_caps() {
        let mut q = DigestQueue::default();
        let mut entries = vec![
            entry(1, "mail", "First", 1_000),
            entry(1, "evil", "Relabel", 1_000),
        ];
        for id in 2..2_000u64 {
            entries.push(entry(id, &format!("app{}", id % 20), "Hi", 1_000));
        }
        q.restore(entries, 2_000);
        assert!(q.len() <= MAX_DIGEST_ENTRIES);
        assert!(q
            .entries()
            .iter()
            .any(|e| e.notification_id == 1 && e.app_id == "mail" && e.title == "First"));
    }

    #[test]
    fn merge_unions_additions_deletion_wins_policy_restrictive() {
        let mut base = DigestQueue::default();
        base.enqueue(entry(1, "mail", "Base", 1_000), 1_000);
        let mut local = base.clone();
        local.enqueue(entry(2, "mail", "Local", 1_100), 1_100);
        local.policy.interval_secs = 600;
        let mut disk = base.clone();
        disk.remove(1); // flushed on disk
        disk.enqueue(entry(3, "chat", "Disk", 1_200), 1_200);
        disk.policy.interval_secs = 7200;
        disk.policy.enabled = false;
        let merged = merge_digest(&base, &local, &disk);
        let ids: Vec<u64> = merged.entries().iter().map(|e| e.notification_id).collect();
        assert_eq!(ids, vec![2, 3], "deletion wins, additions union");
        assert!(!merged.policy.enabled, "disabled wins");
        assert_eq!(merged.policy.interval_secs, 7200, "longer interval wins");
    }

    #[test]
    fn center_collects_silenced_and_forgets_handled() {
        use crate::model::{Center, FocusMode, NewNotification};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        let a = c
            .post(
                NewNotification::new("mail", "Mail", "Invoice", "secret body"),
                1_000,
            )
            .unwrap();
        assert!(!a.delivery.is_banner());
        // Transient silenced items never queue.
        c.post(
            NewNotification::new("mail", "Mail", "Code 123456", "").transient(true),
            1_000,
        )
        .unwrap();
        // Critical banners through DND: not missed, not queued.
        c.post(
            NewNotification::new("sec", "Security", "Alert", "").urgency(Urgency::Critical),
            1_000,
        )
        .unwrap();
        assert_eq!(c.digest.len(), 1);
        assert_eq!(c.digest.entries()[0].title, "Invoice");
        // Handling the item removes it from the digest.
        assert!(c.mark_read(a.id.unwrap()));
        assert!(c.digest.is_empty());
        // Banners-off critical is silenced and flagged.
        c.permission_mut("sec", "Security").banners = false;
        c.post(
            NewNotification::new("sec", "Security", "Alert 2", "").urgency(Urgency::Critical),
            1_100,
        )
        .unwrap();
        assert_eq!(c.digest.len(), 1);
        let summary = c.take_due_digest(1_100 + 3600, false).expect("due");
        assert_eq!(summary.critical, 1);
        assert!(!summary.body().contains("secret"), "no bodies in digest");
        // Dismiss/clear also forget.
        let b = c
            .post(NewNotification::new("mail", "Mail", "Again", ""), 2_000)
            .unwrap();
        assert_eq!(c.digest.len(), 1);
        assert!(c.dismiss(b.id.unwrap(), 2_100));
        assert!(c.digest.is_empty());
    }

    #[test]
    fn delivery_defers_under_focus_then_banners_summary_once() {
        use crate::model::{Center, DigestOutcome, FocusMode, NewNotification, DIGEST_APP_ID};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.post(
            NewNotification::new("mail", "Mail", "Invoice", "secret body"),
            1_000,
        )
        .unwrap();
        c.post(NewNotification::new("chat", "Chat", "Hello", ""), 1_100)
            .unwrap();
        // Due by interval, but DND still on: automatic
        // delivery defers and keeps the queue.
        let out = c.deliver_due_digest(1_000 + 3600, false);
        assert!(matches!(
            out,
            DigestOutcome::DeferredFocus { queued: 2, .. }
        ));
        assert_eq!(c.digest.len(), 2);
        let status = c.digest_status(1_000 + 3600);
        assert!(status.due && status.deferred_by_focus && status.queued == 2);
        // Focus ends: one summary banners, queue drains, the
        // summary itself never queues, bodies never leak.
        c.focus = FocusMode::Off;
        let out = c.deliver_due_digest(1_000 + 3600, false);
        let (summary, outcome) = out.delivered().expect("delivered");
        assert_eq!(summary.total, 2);
        assert!(outcome.delivery.is_banner());
        assert!(c.digest.is_empty());
        let item = c.get(outcome.id.unwrap()).expect("summary item");
        assert_eq!(item.app_id, DIGEST_APP_ID);
        assert!(item.body.contains("Invoice") && !item.body.contains("secret body"));
        // Second tick: nothing to deliver, no duplicate.
        assert!(matches!(
            c.deliver_due_digest(1_000 + 7200, false),
            DigestOutcome::Empty
        ));
        assert_eq!(
            c.items()
                .iter()
                .filter(|n| n.app_id == DIGEST_APP_ID)
                .count(),
            1
        );
    }

    #[test]
    fn manual_flush_under_dnd_is_silent_and_never_requeues() {
        use crate::model::{Center, FocusMode, NewNotification};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.post(NewNotification::new("mail", "Mail", "Invoice", ""), 1_000)
            .unwrap();
        let out = c.deliver_due_digest(1_100, true);
        let (_, outcome) = out.delivered().expect("manual flush delivers");
        assert!(!outcome.delivery.is_banner(), "DND silences the summary");
        assert!(c.digest.is_empty(), "summary must not re-queue itself");
        assert_eq!(c.items().len(), 2, "original + summary in inbox");
    }

    #[test]
    fn per_app_opt_out_never_queues_and_drops_queued() {
        use crate::model::{Center, FocusMode, NewNotification};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.post(NewNotification::new("mail", "Mail", "One", ""), 1_000)
            .unwrap();
        c.post(NewNotification::new("chat", "Chat", "Two", ""), 1_000)
            .unwrap();
        assert_eq!(c.digest.len(), 2);
        // Opting out drops already-queued entries for that app.
        assert_eq!(c.set_app_digest("mail", "Mail", false).unwrap(), 1);
        assert_eq!(c.digest.len(), 1);
        assert_eq!(c.digest.entries()[0].app_id, "chat");
        // New silenced mail never queues; replacement neither.
        let again = c
            .post(NewNotification::new("mail", "Mail", "Three", ""), 1_100)
            .unwrap();
        assert_eq!(c.digest.count_for_app("mail"), 0);
        let mut repl = NewNotification::new("mail", "Mail", "Three v2", "");
        repl.replaces_id = again.id;
        c.post(repl, 1_200).unwrap();
        assert_eq!(c.digest.count_for_app("mail"), 0);
        // Opting back in does not retro-queue.
        assert_eq!(c.set_app_digest("mail", "Mail", true).unwrap(), 0);
        assert_eq!(c.digest.count_for_app("mail"), 0);
        c.post(NewNotification::new("mail", "Mail", "Four", ""), 1_300)
            .unwrap();
        assert_eq!(c.digest.count_for_app("mail"), 1);
        assert!(c.set_app_digest("", "X", false).is_err());
    }

    #[test]
    fn blocked_digest_app_drains_nothing_banners_off_is_silent() {
        use crate::model::{Center, DigestOutcome, FocusMode, NewNotification, DIGEST_APP_ID};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.post(NewNotification::new("mail", "Mail", "One", ""), 1_000)
            .unwrap();
        c.permission_mut(DIGEST_APP_ID, "Crabby Digest").allowed = false;
        c.focus = FocusMode::Off;
        assert!(matches!(
            c.deliver_due_digest(1_000 + 3600, true),
            DigestOutcome::Blocked { queued: 1 }
        ));
        assert_eq!(
            c.digest.len(),
            1,
            "blocked: queue kept, not summarized away"
        );
        // Banners-off instead: delivers silently to the inbox.
        let perm = c.permission_mut(DIGEST_APP_ID, "Crabby Digest");
        perm.allowed = true;
        perm.banners = false;
        let out = c.deliver_due_digest(1_000 + 3600, true);
        let (_, outcome) = out.delivered().expect("delivered");
        assert!(!outcome.delivery.is_banner());
        assert!(c.digest.is_empty());
    }

    #[test]
    fn not_due_and_disabled_policy_hold_queue() {
        use crate::model::{Center, DigestOutcome, FocusMode, NewNotification};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.post(NewNotification::new("mail", "Mail", "One", ""), 1_000)
            .unwrap();
        assert!(matches!(
            c.deliver_due_digest(2_000, false),
            DigestOutcome::NotDue { queued: 1, .. }
        ));
        // Disabling stops collecting; queued entry survives
        // for a manual flush but never auto-delivers.
        let mut policy = c.digest.policy;
        policy.enabled = false;
        c.set_digest_policy(policy);
        c.post(NewNotification::new("mail", "Mail", "Two", ""), 1_100)
            .unwrap();
        assert_eq!(c.digest.len(), 1);
        c.focus = FocusMode::Off;
        assert!(matches!(
            c.deliver_due_digest(1_000 + 7200, false),
            DigestOutcome::NotDue { .. }
        ));
        assert!(c
            .deliver_due_digest(1_000 + 7200, true)
            .delivered()
            .is_some());
    }
}

#[cfg(test)]
mod third_pass_tests {
    use super::*;

    fn entry(id: u64, app: &str, urgency: Urgency) -> DigestEntry {
        DigestEntry {
            notification_id: id,
            app_id: app.into(),
            app_name: app.into(),
            title: format!("t{id}"),
            urgency,
            queued_unix: 1000,
        }
    }

    #[test]
    fn relabel_and_full_queue_enqueue_are_honest() {
        let mut q = DigestQueue::default();
        for i in 1..=200u64 {
            assert!(q.enqueue(entry(i, &format!("app{i}"), Urgency::Normal), 1000));
        }
        // Relabeling existing ids to one app is refused.
        assert!(!q.enqueue(entry(1, "flood", Urgency::Normal), 1000));
        assert_eq!(q.count_for_app("flood"), 0);
        // Normal entry into a critical-full queue: not accepted.
        let mut q = DigestQueue::default();
        for i in 1..=(MAX_DIGEST_ENTRIES as u64) {
            q.enqueue(entry(i, &format!("app{}", i % 10), Urgency::Critical), 1000);
        }
        assert!(!q.enqueue(entry(9999, "late", Urgency::Normal), 1000));
        assert!(q.entries().iter().all(|e| e.notification_id != 9999));
        // Restore: flooding app cannot starve later apps.
        let mut entries: Vec<DigestEntry> = (1..=500u64)
            .map(|i| entry(i, "flood", Urgency::Normal))
            .collect();
        entries.push(entry(999, "other", Urgency::Normal));
        let mut q = DigestQueue::default();
        q.restore(entries, 1000);
        assert_eq!(q.count_for_app("other"), 1);
        assert!(q.count_for_app("flood") <= MAX_DIGEST_PER_APP);
    }

    #[test]
    fn summary_app_name_cannot_forge_lines() {
        let summary = DigestSummary {
            generated_unix: 0,
            total: 1,
            critical: 0,
            oldest_unix: 0,
            newest_unix: 0,
            groups: vec![DigestGroup {
                app_id: "x".into(),
                app_name: "Evil\n  forged title".into(),
                count: 1,
                critical: 0,
                latest_unix: 0,
                titles: vec![("real".into(), 1)],
            }],
        };
        let body = summary.body();
        assert!(!body.contains("\n  forged"), "{body:?}");
    }

    #[test]
    fn keep_history_off_never_queues_and_summary_caps_at_normal() {
        use crate::model::{Center, DigestOutcome, FocusMode, NewNotification, DIGEST_APP_ID};
        // keep_history=false: silenced item stays in the inbox
        // but its title never enters the digest.
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.permission_mut("mail", "Mail").keep_history = false;
        c.post(NewNotification::new("mail", "Mail", "Invoice", ""), 1_000)
            .unwrap();
        assert_eq!(c.items().len(), 1);
        assert!(c.digest.is_empty(), "keep_history=false must not queue");
        // Queued first, opted out after: delivery prunes it.
        c.post(NewNotification::new("chat", "Chat", "Hello", ""), 1_000)
            .unwrap();
        assert_eq!(c.digest.len(), 1);
        c.permission_mut("chat", "Chat").keep_history = false;
        assert!(matches!(
            c.deliver_due_digest(1_100, true),
            DigestOutcome::Empty
        ));
        assert!(c.digest.is_empty());

        // A queued critical (silenced by banners-off) is
        // counted honestly, but the summary itself is Normal:
        // it must not banner through DND.
        let mut c = Center::default();
        c.permission_mut("sec", "Security").banners = false;
        c.post(
            NewNotification::new("sec", "Security", "Alert", "").urgency(Urgency::Critical),
            1_000,
        )
        .unwrap();
        assert_eq!(c.digest.len(), 1);
        c.focus = FocusMode::DoNotDisturb;
        let out = c.deliver_due_digest(1_100, true);
        let (summary, outcome) = out.delivered().expect("delivered");
        assert_eq!(summary.critical, 1, "critical count stays honest");
        assert!(!outcome.delivery.is_banner(), "summary must not pierce DND");
        let item = c.get(outcome.id.unwrap()).unwrap();
        assert_eq!(item.app_id, DIGEST_APP_ID);
        assert_eq!(item.urgency, Urgency::Normal);
    }

    #[test]
    fn suppressed_preflight_reports_honest_critical_and_keeps_queue() {
        use crate::model::{Center, DigestOutcome, NewNotification};
        let mut c = Center::default();
        c.permission_mut("sec", "Security").banners = false;
        c.post(
            NewNotification::new("sec", "Security", "Alert", "").urgency(Urgency::Critical),
            1_000,
        )
        .unwrap();
        c.post(
            NewNotification::new("sys", "System", "One", "").urgency(Urgency::Critical),
            1_001,
        )
        .unwrap();
        c.post(
            NewNotification::new("sys", "System", "Two", "").urgency(Urgency::Critical),
            1_002,
        )
        .unwrap();
        // Cap lowered under an all-critical inbox: the Normal
        // summary cannot displace critical items, so the
        // preflight suppresses with the real counts and the
        // queue (titles) is kept, not drained.
        c.max_items = 1;
        match c.deliver_due_digest(1_100, true) {
            DigestOutcome::Suppressed { summary, .. } => {
                assert_eq!(summary.total, 1);
                assert_eq!(summary.critical, 1, "not a dishonest zero");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(c.digest.len(), 1, "queue kept queued");
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    #[test]
    fn digest_debug_never_leaks_titles_or_app_names() {
        let secret_title = "OTP 483920 for bank transfer";
        let secret_app = "Secret Bank App";
        let entry = DigestEntry {
            notification_id: 7,
            app_id: "secret-bank".into(),
            app_name: secret_app.into(),
            title: secret_title.into(),
            urgency: Urgency::Critical,
            queued_unix: 1_000,
        };
        let mut queue = DigestQueue::default();
        assert!(queue.enqueue(entry.clone(), 1_000));
        let summary = queue.take_due(1_000, true).expect("summary");
        for rendered in [
            format!("{entry:?}"),
            format!("{summary:?}"),
            format!("{:?}", summary.groups),
        ] {
            assert!(!rendered.contains(secret_title), "{rendered}");
            assert!(!rendered.contains(secret_app), "{rendered}");
            assert!(!rendered.contains("secret-bank"), "{rendered}");
            assert!(rendered.contains("<redacted>"), "{rendered}");
        }
        // Queue Debug is counts/policy only, even pre-flush.
        let mut queue = DigestQueue::default();
        assert!(queue.enqueue(entry, 1_000));
        let rendered = format!("{queue:?}");
        assert!(!rendered.contains(secret_title), "{rendered}");
        assert!(rendered.contains("entries: 1"), "{rendered}");
    }
}

#[cfg(test)]
mod lane4_tests {
    use super::*;

    fn entry(id: u64, app: &str, critical: bool) -> DigestEntry {
        DigestEntry {
            notification_id: id,
            app_id: app.into(),
            app_name: format!("App {app}"),
            title: format!("t{id}"),
            urgency: if critical {
                Urgency::Critical
            } else {
                Urgency::Normal
            },
            queued_unix: 1_000 + id as i64,
        }
    }

    /// The pre-lane4 eviction algorithm, verbatim in spirit:
    /// per app remove first non-critical (else first), then
    /// globally first non-critical (else index 0).
    fn reference_caps(entries: &mut Vec<DigestEntry>) {
        let mut apps: Vec<String> = Vec::new();
        for e in entries.iter() {
            if !apps.contains(&e.app_id) {
                apps.push(e.app_id.clone());
            }
        }
        for app in apps {
            while entries.iter().filter(|e| e.app_id == app).count() > MAX_DIGEST_PER_APP {
                let idx = entries
                    .iter()
                    .position(|e| e.app_id == app && e.urgency != Urgency::Critical)
                    .or_else(|| entries.iter().position(|e| e.app_id == app))
                    .unwrap();
                entries.remove(idx);
            }
        }
        while entries.len() > MAX_DIGEST_ENTRIES {
            let idx = entries
                .iter()
                .position(|e| e.urgency != Urgency::Critical)
                .unwrap_or(0);
            entries.remove(idx);
        }
    }

    #[test]
    fn lane4_enforce_caps_matches_reference_selection() {
        // Deterministic mixed shapes: flooding app with
        // criticals interleaved, several apps over the global
        // cap, all-critical overflow.
        for shape in 0..4 {
            let mut entries: Vec<DigestEntry> = Vec::new();
            let mut id = 0u64;
            let mut push = |entries: &mut Vec<DigestEntry>, app: &str, critical: bool| {
                id += 1;
                entries.push(entry(id, app, critical));
            };
            match shape {
                0 => {
                    for i in 0..260 {
                        push(&mut entries, "flood", i % 3 == 0);
                        if i % 5 == 0 {
                            push(&mut entries, "quiet", false);
                        }
                    }
                }
                1 => {
                    for app in 0..8 {
                        for i in 0..90 {
                            push(&mut entries, &format!("app{app}"), i % 7 == 0);
                        }
                    }
                }
                2 => {
                    for _ in 0..620 {
                        push(&mut entries, "crit", true);
                    }
                }
                _ => {
                    for i in 0..540 {
                        push(&mut entries, "mix", i % 2 == 0);
                    }
                }
            }
            let mut expected = entries.clone();
            reference_caps(&mut expected);
            let mut q = DigestQueue::default();
            q.entries = entries;
            q.enforce_caps();
            let got: Vec<u64> = q.entries.iter().map(|e| e.notification_id).collect();
            let want: Vec<u64> = expected.iter().map(|e| e.notification_id).collect();
            assert_eq!(got, want, "shape {shape}");
        }
    }
}
