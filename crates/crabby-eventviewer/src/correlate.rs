//! Event correlation planner: burst incidents, error/recovery and
//! warn-escalation pairing, per-provider health scoring, and a small
//! custom-view query language with a parser, predicate compiler and
//! `explain()` rendering.
//!
//! This complements `analytics` (rollups/histograms/sorting),
//! `saved_views` (persisted filter presets) and `correlation`
//! (fingerprint grouping/timeline buckets): those count and group,
//! this module relates events to each other over time and plans
//! ad-hoc views. Pure std, read-only, no telemetry.
//!
//! Time honesty: every time-based analysis uses `Event::sort_key`
//! as epoch seconds and only for events with a plausible
//! epoch `sort_key` (after 1971-04, before 2100; see `known_time`).
//! Events without a known time are excluded from window math and
//! counted in the report (`excluded_unknown_time`), never silently
//! treated as happening "now" or at the epoch. Callers supply
//! `now_key` explicitly; nothing here reads the wall clock, so
//! every result is deterministic for a given input.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use crate::{Event, Level};

// ---------- shared helpers ----------

/// Canonical provider identity used by every analysis in this
/// module: sanitized (ESC/bidi/control neutralised), whitespace
/// runs collapsed, Unicode-lowercased. `None` when the event
/// carries no provider, so pairing code can refuse to relate
/// anonymous events to each other. One canonical form means
/// `SSHD`, ` sshd ` and `sshd` are the same provider in bursts,
/// pairing, escalation and health alike.
/// Streaming hash of the canonical provider form (whitespace
/// runs collapsed, trimmed, Unicode-lowercased, control/format
/// chars kept as position-sensitive markers). Hashing the raw
/// spelling instead split one long provider by case/whitespace
/// (`AAAA…` vs `aaaa…` past the cap were different providers),
/// and hashing only the invisible chars merged providers whose
/// invisible chars sat in different places.
fn canonical_provider_hash(provider: &str) -> (u64, bool, usize) {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    let mut started = false;
    let mut pending_space = false;
    let mut has_invisible = false;
    let mut trimmed_chars = 0usize;
    let mut seen_non_ws = false;
    let mut trailing_ws = 0usize;
    for c in provider.chars() {
        if c.is_whitespace() {
            if seen_non_ws {
                trailing_ws += 1;
            }
            if started {
                pending_space = true;
            }
            continue;
        }
        seen_non_ws = true;
        trimmed_chars += trailing_ws + 1;
        trailing_ws = 0;
        if pending_space {
            mix(b" ");
            pending_space = false;
        }
        started = true;
        if crate::is_format_spoof_char(c) || c.is_control() {
            has_invisible = true;
            mix(&[0xff]);
            mix(&(c as u32).to_le_bytes());
        } else {
            let mut buf = [0u8; 4];
            for lower in c.to_lowercase() {
                mix(lower.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    (hash, has_invisible, trimmed_chars)
}

pub(crate) fn provider_key(provider: &str) -> Option<String> {
    // Bounded: collapse/sanitize only a prefix; hash the full
    // canonical form streaming so providers differing past the
    // cap (or only by invisible format chars) do not merge,
    // without collecting a multi-MiB provider per event.
    let (hash, has_invisible, trimmed_chars) = canonical_provider_hash(provider);
    let prefix: String = provider.chars().take(2048).collect();
    let joined_raw = prefix.split_whitespace().collect::<Vec<_>>().join(" ");
    let cleaned = crate::sanitize_log_text(&joined_raw, 1024);
    let joined = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if joined.is_empty() {
        None
    } else {
        let mut key = joined.to_lowercase();
        if trimmed_chars > 1024 || has_invisible {
            key.push_str(&format!("#{hash:016x}"));
        }
        Some(key)
    }
}

/// Grouping key that also covers the anonymous bucket.
pub(crate) fn provider_group_key(provider: &str) -> String {
    provider_key(provider).unwrap_or_else(|| "\u{0}unknown".to_string())
}

/// Display name for a provider: sanitized, whitespace-collapsed,
/// credential-redacted, capped. The cap suffix hashes the
/// canonical form, so case/whitespace spellings of one long
/// provider display identically.
pub(crate) fn provider_display(provider: &str) -> String {
    // Redact before cap over a scan window past the cap:
    // prefixing at 1024 chars and joining whitespace first
    // could split a quoted credential at the prefix edge.
    let redacted = crate::correlation::redact_capped(provider, 256);
    let joined = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    if joined.is_empty() {
        "(unknown)".to_string()
    } else {
        let (hash, _, trimmed_chars) = canonical_provider_hash(provider);
        if trimmed_chars > 256 {
            format!("{joined}#{hash:016x}")
        } else if joined == "(unknown)" {
            "(unknown) (named provider)".to_string()
        } else {
            joined
        }
    }
}

/// Distinct canonical keys can share one display string after
/// redaction/sanitising (`password=a` and `password=b` both
/// display as `password=<redacted>`). Append a key hash to
/// every colliding display so report rows stay distinguishable
/// instead of presenting two providers under one name.
pub(crate) fn disambiguate_display(key: &str, display: &str, colliding: bool) -> String {
    if !colliding {
        return display.to_string();
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{display}#{hash:016x}")
}

/// Track which display names are shared by more than one
/// canonical key, for [`disambiguate_display`]. Only the first
/// key per display plus a collision flag are kept: collecting
/// every key in a `Vec` and membership-scanning it per row was
/// quadratic when many distinct providers redact to one display
/// (`password=<redacted>` for every secret), which a crafted log
/// reaches well inside the 200k-event analysis cap.
pub(crate) type DisplayCollisions = BTreeMap<String, (String, bool)>;

pub(crate) fn note_display_key(map: &mut DisplayCollisions, display: &str, key: &str) {
    match map.get_mut(display) {
        None => {
            map.insert(display.to_string(), (key.to_string(), false));
        }
        Some((first, colliding)) => {
            if first != key {
                *colliding = true;
            }
        }
    }
}

pub(crate) fn display_collides(map: &DisplayCollisions, display: &str) -> bool {
    map.get(display).is_some_and(|(_, colliding)| *colliding)
}

/// Text safe for `Debug`/summary sinks: credential-redacted,
/// control/bidi-neutralised, capped. Public structs carry
/// public text fields, so a crafted value must not leak through
/// a derived `Debug` or a summary just because the producing
/// analysis would have redacted it.
pub(crate) fn debug_text(s: &str) -> String {
    crate::correlation::redact_capped(s, 256)
}

/// Cap slice helper: last 200k in input order, same policy
/// everywhere; returns (slice, dropped).
fn capped(events: &[Event]) -> (&[Event], usize) {
    let dropped = events.len().saturating_sub(200_000);
    (&events[dropped..], dropped)
}

/// Plausible-epoch check for `sort_key`: after 1971-04 and
/// before 2100-01-01. The `<= 0` unknown-time sentinel and absurd
/// far-future/monotonic-nanosecond keys are excluded from
/// window math and counted, never treated as real instants.
fn known_time(sort_key: i64) -> bool {
    sort_key > 40_000_000 && sort_key < 4_102_444_800
}

/// Events sorted oldest-first by (sort_key, id): the canonical
/// order every analysis below walks.
fn sorted_refs<'a>(events: &'a [Event]) -> Vec<&'a Event> {
    let mut refs: Vec<&Event> = events.iter().collect();
    refs.sort_by(|a, b| a.sort_key.cmp(&b.sort_key).then_with(|| a.id.cmp(&b.id)));
    refs
}

// ---------- burst incidents ----------

/// Burst-detection configuration: at least `threshold` events at
/// `min_level` or above inside any `window_secs`-second window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BurstConfig {
    pub window_secs: i64,
    pub threshold: usize,
    pub min_level: Level,
}

impl Default for BurstConfig {
    fn default() -> Self {
        BurstConfig {
            window_secs: 300,
            threshold: 5,
            min_level: Level::Error,
        }
    }
}

impl BurstConfig {
    /// Why this config cannot run, if it cannot. Invalid configs
    /// produce an empty report carrying this reason instead of a
    /// silently clamped, different analysis.
    pub fn validate(&self) -> Option<String> {
        if self.window_secs <= 0 {
            Some(format!(
                "burst window must be positive, got {}s",
                self.window_secs
            ))
        } else if self.threshold == 0 {
            Some("burst threshold must be at least 1".to_string())
        } else {
            None
        }
    }
}

/// One merged burst incident: a maximal run of overlapping hot
/// windows (see [`detect_incidents`]).
#[derive(Clone, PartialEq)]
pub struct BurstIncident {
    pub start_key: i64,
    pub end_key: i64,
    /// Events at/above the configured level inside the incident.
    pub event_count: usize,
    pub error_count: usize,
    pub critical_count: usize,
    pub peak_level: Level,
    /// Largest number of eligible events in any single
    /// `window_secs` window inside the incident.
    pub peak_window_count: usize,
    /// `peak_window_count` scaled to a per-minute rate:
    /// `peak_window_count * 60 / window_secs`. An extrapolation of
    /// the densest window, not an observed minute.
    pub peak_rate_per_min: f64,
    /// Providers involved, busiest first (name breaks ties).
    pub provider_counts: Vec<(String, usize)>,
    /// Ids of the eligible events, oldest first.
    pub event_ids: Vec<u64>,
}

impl fmt::Debug for BurstIncident {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let providers: Vec<(String, usize)> = self
            .provider_counts
            .iter()
            .take(20)
            .map(|(p, n)| (debug_text(p), *n))
            .collect();
        f.debug_struct("BurstIncident")
            .field("start_key", &self.start_key)
            .field("end_key", &self.end_key)
            .field("event_count", &self.event_count)
            .field("error_count", &self.error_count)
            .field("critical_count", &self.critical_count)
            .field("peak_level", &self.peak_level)
            .field("peak_window_count", &self.peak_window_count)
            .field("peak_rate_per_min", &self.peak_rate_per_min)
            .field("provider_counts", &providers)
            .field("provider_counts_len", &self.provider_counts.len())
            .field(
                "event_ids",
                &&self.event_ids[..self.event_ids.len().min(20)],
            )
            .field("event_ids_len", &self.event_ids.len())
            .finish()
    }
}

impl BurstIncident {
    pub fn duration_secs(&self) -> i64 {
        self.end_key.saturating_sub(self.start_key)
    }

    pub fn providers(&self) -> Vec<&str> {
        self.provider_counts
            .iter()
            .map(|(p, _)| p.as_str())
            .collect()
    }

    pub fn summary(&self) -> String {
        format!(
            "incident {}..{}: {} events ({} critical), peak {:.1}/min, providers {}",
            self.start_key,
            self.end_key,
            self.event_count,
            self.critical_count,
            self.peak_rate_per_min,
            {
                let shown: Vec<String> = self
                    .providers()
                    .iter()
                    .take(10)
                    .map(|p| debug_text(p))
                    .collect();
                let mut text = shown.join(", ");
                if self.provider_counts.len() > 10 {
                    text.push_str(&format!(
                        ", \u{2026}(+{} more providers)",
                        self.provider_counts.len() - 10
                    ));
                }
                text
            }
        )
    }
}

#[derive(Clone, Default, PartialEq)]
pub struct BurstReport {
    pub incidents: Vec<BurstIncident>,
    /// Events at/above `min_level` with a known time: the pool the
    /// sliding window actually ran over.
    pub considered: usize,
    /// Events at/above `min_level` excluded for `sort_key <= 0`.
    pub excluded_unknown_time: usize,
    /// Events below `min_level` (not burst material by definition).
    pub excluded_below_level: usize,
    /// Set when the config was invalid and nothing ran.
    pub config_error: Option<String>,
    pub dropped_events: usize,
}

impl fmt::Debug for BurstReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BurstReport")
            .field(
                "incidents",
                &&self.incidents[..self.incidents.len().min(20)],
            )
            .field("incidents_len", &self.incidents.len())
            .field("considered", &self.considered)
            .field("excluded_unknown_time", &self.excluded_unknown_time)
            .field("excluded_below_level", &self.excluded_below_level)
            .field(
                "config_error",
                &self.config_error.as_deref().map(debug_text),
            )
            .field("dropped_events", &self.dropped_events)
            .finish()
    }
}

/// Detect burst incidents with a sliding window over `sort_key`.
///
/// A window `[t, t + window_secs]` (inclusive) holding at least
/// `threshold` eligible events is "hot". Hot windows that share at
/// least one event merge into a single incident spanning from the
/// first hot window's first event to the last hot window's last
/// event, so a sustained storm is one incident, not one per
/// window. Two hot windows separated by even one non-hot gap (no
/// shared event) stay separate incidents.
pub fn detect_incidents(events: &[Event], config: &BurstConfig) -> BurstReport {
    let (events, dropped_events) = capped(events);
    let mut report = BurstReport {
        dropped_events,
        ..Default::default()
    };
    // Classify and count even when the config is invalid: an
    // early return left considered+excluded+dropped short of
    // the input size, so the report did not account for every
    // event it was handed. No incidents run on a bad config.
    report.config_error = config.validate();
    let mut points: Vec<&Event> = Vec::new();
    for e in events {
        if e.level < config.min_level {
            report.excluded_below_level += 1;
        } else if !known_time(e.sort_key) {
            report.excluded_unknown_time += 1;
        } else {
            points.push(e);
        }
    }
    report.considered = points.len();
    if report.config_error.is_none() {
        points.sort_by(|a, b| a.sort_key.cmp(&b.sort_key).then_with(|| a.id.cmp(&b.id)));
        report.incidents = incidents_from_points(&points, config);
    }
    report
}

/// Core sliding-window merge over pre-filtered, time-sorted points.
/// Shared with health scoring, which pre-filters to its window.
fn incidents_from_points(points: &[&Event], config: &BurstConfig) -> Vec<BurstIncident> {
    incidents_from_points_keyed(points, config)
        .into_iter()
        .map(|(incident, _)| incident)
        .collect()
}

/// As above, also returning each incident's canonical provider
/// group keys (deduped), so health burst attribution counts an
/// incident once per provider even when the incident spelled the
/// provider with different case/whitespace.
fn incidents_from_points_keyed(
    points: &[&Event],
    config: &BurstConfig,
) -> Vec<(BurstIncident, Vec<(String, usize)>)> {
    // Hot windows as (first index, last index, count).
    let mut hot: Vec<(usize, usize)> = Vec::new();
    let mut j = 0usize;
    for i in 0..points.len() {
        if j < i {
            j = i;
        }
        while j + 1 < points.len()
            && points[j + 1].sort_key.saturating_sub(points[i].sort_key) <= config.window_secs
        {
            j += 1;
        }
        if j + 1 - i >= config.threshold {
            hot.push((i, j));
        }
    }
    // Merge hot windows sharing at least one event index.
    let mut merged: Vec<(usize, usize, usize)> = Vec::new(); // start, end, peak count
    for (start, end) in hot {
        let count = end + 1 - start;
        match merged.last_mut() {
            Some((_, cur_end, peak)) if start <= *cur_end => {
                *cur_end = (*cur_end).max(end);
                *peak = (*peak).max(count);
            }
            _ => merged.push((start, end, count)),
        }
    }
    merged
        .into_iter()
        .map(|(start, end, peak)| {
            let slice = &points[start..=end];
            // Aggregate by canonical key; display is the smallest
            // spelling variant so output is input-order independent.
            let mut providers: BTreeMap<String, (String, usize)> = BTreeMap::new();
            for e in slice {
                let key = provider_group_key(&e.provider);
                let display = provider_display(&e.provider);
                let entry = providers.entry(key).or_insert_with(|| (display.clone(), 0));
                if display < entry.0 {
                    entry.0 = display;
                }
                entry.1 += 1;
            }
            let keys: Vec<(String, usize)> = providers
                .iter()
                .map(|(k, (_, n))| (k.clone(), *n))
                .collect();
            let mut display_freq: BTreeMap<&str, usize> = BTreeMap::new();
            for (display, _) in providers.values() {
                *display_freq.entry(display.as_str()).or_default() += 1;
            }
            let mut provider_counts: Vec<(String, usize)> = providers
                .iter()
                .map(|(k, (display, n))| {
                    (
                        disambiguate_display(
                            k,
                            display,
                            display_freq.get(display.as_str()).copied().unwrap_or(0) > 1,
                        ),
                        *n,
                    )
                })
                .collect();
            provider_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            (
                BurstIncident {
                    start_key: slice[0].sort_key,
                    end_key: slice[slice.len() - 1].sort_key,
                    event_count: slice.len(),
                    error_count: slice.iter().filter(|e| e.level == Level::Error).count(),
                    critical_count: slice.iter().filter(|e| e.level == Level::Critical).count(),
                    peak_level: slice
                        .iter()
                        .map(|e| e.level)
                        .max()
                        .unwrap_or(config.min_level),
                    peak_window_count: peak,
                    peak_rate_per_min: peak as f64 * 60.0 / config.window_secs as f64,
                    provider_counts,
                    event_ids: slice.iter().map(|e| e.id).collect(),
                },
                keys,
            )
        })
        .collect()
}

// ---------- error -> recovery pairing ----------

/// An Error/Critical paired with the first later Info from the same
/// provider inside the horizon.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryPair {
    pub provider: String,
    pub error_id: u64,
    pub recovery_id: u64,
    pub error_key: i64,
    pub recovery_key: i64,
    pub duration_secs: i64,
    pub error_level: Level,
}

/// An Error/Critical no same-provider Info recovered in time.
#[derive(Clone, PartialEq, Eq)]
pub struct UnrecoveredError {
    pub provider: String,
    pub event_id: u64,
    pub key: i64,
    pub level: Level,
    pub message: String,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub recovered: Vec<RecoveryPair>,
    pub unrecovered: Vec<UnrecoveredError>,
    pub errors_considered: usize,
    pub infos_considered: usize,
    /// Error/Info events excluded for `sort_key <= 0`.
    pub excluded_unknown_time: usize,
    /// Error/Info events excluded for having no provider: an
    /// anonymous Info cannot be attributed to an anonymous error.
    pub excluded_no_provider: usize,
    /// Set when the horizon was invalid (non-positive): nothing
    /// could recover, and the report says why instead of looking
    /// like a genuine no-recovery result.
    pub config_error: Option<String>,
    pub dropped_events: usize,
}

impl fmt::Debug for RecoveryPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryPair")
            .field("provider", &debug_text(&self.provider))
            .field("error_id", &self.error_id)
            .field("recovery_id", &self.recovery_id)
            .field("error_key", &self.error_key)
            .field("recovery_key", &self.recovery_key)
            .field("duration_secs", &self.duration_secs)
            .field("error_level", &self.error_level)
            .finish()
    }
}

impl fmt::Debug for UnrecoveredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnrecoveredError")
            .field("provider", &debug_text(&self.provider))
            .field("event_id", &self.event_id)
            .field("key", &self.key)
            .field("level", &self.level)
            .field("message", &debug_text(&self.message))
            .finish()
    }
}

impl fmt::Debug for RecoveryReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryReport")
            .field(
                "recovered",
                &&self.recovered[..self.recovered.len().min(20)],
            )
            .field("recovered_len", &self.recovered.len())
            .field(
                "unrecovered",
                &&self.unrecovered[..self.unrecovered.len().min(20)],
            )
            .field("unrecovered_len", &self.unrecovered.len())
            .field("errors_considered", &self.errors_considered)
            .field("infos_considered", &self.infos_considered)
            .field("excluded_unknown_time", &self.excluded_unknown_time)
            .field("excluded_no_provider", &self.excluded_no_provider)
            .field(
                "config_error",
                &self.config_error.as_deref().map(debug_text),
            )
            .field("dropped_events", &self.dropped_events)
            .finish()
    }
}

impl RecoveryReport {
    /// Mean recovery duration; `None` when nothing recovered (a
    /// zero would invent instant recoveries).
    pub fn mean_recovery_secs(&self) -> Option<f64> {
        if self.recovered.is_empty() {
            None
        } else {
            Some(
                self.recovered
                    .iter()
                    .map(|p| p.duration_secs as f64)
                    .sum::<f64>()
                    / self.recovered.len() as f64,
            )
        }
    }
}

/// Pair errors with recoveries, per provider.
///
/// Semantics, deliberately simple and deterministic: events walk
/// oldest-first; each Error/Critical joins its provider's queue;
/// each Info from that provider recovers the *earliest* queued
/// error whose age at the Info is within `horizon_secs`
/// (inclusive), consuming both. Errors already older than the
/// horizon when an Info arrives expire as unrecovered, and the
/// Info may still recover a newer queued error. Warn/Debug never
/// recover anything. A non-positive horizon recovers nothing
/// (every considered error is unrecovered) rather than guessing.
pub fn pair_recoveries(events: &[Event], horizon_secs: i64) -> RecoveryReport {
    let (events, dropped_events) = capped(events);
    let mut report = RecoveryReport {
        dropped_events,
        config_error: (horizon_secs <= 0)
            .then(|| format!("recovery horizon must be positive, got {horizon_secs}s")),
        ..Default::default()
    };
    let mut queues: BTreeMap<String, VecDeque<&Event>> = BTreeMap::new();
    let mut recovered: Vec<(String, RecoveryPair)> = Vec::new();
    let mut unrecovered: Vec<(String, UnrecoveredError)> = Vec::new();
    let push_unrecovered = |list: &mut Vec<(String, UnrecoveredError)>, e: &Event| {
        list.push((
            provider_group_key(&e.provider),
            UnrecoveredError {
                provider: provider_display(&e.provider),
                event_id: e.id,
                key: e.sort_key,
                level: e.level,
                // Capped, sanitized, redacted fingerprint: the raw
                // message may carry secrets/ESC and unbounded length.
                message: crate::sanitize_log_text(
                    &crate::correlation::fingerprint(&e.message),
                    300,
                ),
            },
        ));
    };
    for e in sorted_refs(events) {
        let relevant = e.level >= Level::Error || e.level == Level::Info;
        if !relevant {
            continue;
        }
        if !known_time(e.sort_key) {
            report.excluded_unknown_time += 1;
            continue;
        }
        let Some(key) = provider_key(&e.provider) else {
            report.excluded_no_provider += 1;
            continue;
        };
        if e.level >= Level::Error {
            report.errors_considered += 1;
            queues.entry(key).or_default().push_back(e);
        } else {
            report.infos_considered += 1;
            if horizon_secs <= 0 {
                continue;
            }
            let Some(queue) = queues.get_mut(&key) else {
                continue;
            };
            // Expire errors this Info arrived too late for; a newer
            // queued error may still be inside the horizon.
            while let Some(front) = queue.front() {
                if e.sort_key.saturating_sub(front.sort_key) > horizon_secs {
                    let expired = queue.pop_front().expect("front checked");
                    push_unrecovered(&mut unrecovered, expired);
                } else {
                    break;
                }
            }
            if queue.front().is_some_and(|e0| e0.sort_key >= e.sort_key) {
                // Same-timestamp order is ambiguous: do not pair.
            } else if let Some(error) = queue.pop_front() {
                recovered.push((
                    key.clone(),
                    RecoveryPair {
                        provider: provider_display(&error.provider),
                        error_id: error.id,
                        recovery_id: e.id,
                        error_key: error.sort_key,
                        recovery_key: e.sort_key,
                        duration_secs: e.sort_key.saturating_sub(error.sort_key),
                        error_level: error.level,
                    },
                ));
            }
        }
    }
    for queue in queues.into_values() {
        for e in queue {
            push_unrecovered(&mut unrecovered, e);
        }
    }
    recovered.sort_by(|a, b| {
        a.1.error_key
            .cmp(&b.1.error_key)
            .then(a.1.error_id.cmp(&b.1.error_id))
    });
    unrecovered.sort_by(|a, b| a.1.key.cmp(&b.1.key).then(a.1.event_id.cmp(&b.1.event_id)));
    // One display name must not stand for two providers.
    let mut display_keys = DisplayCollisions::new();
    for (key, display) in recovered
        .iter()
        .map(|(k, r)| (k, &r.provider))
        .chain(unrecovered.iter().map(|(k, r)| (k, &r.provider)))
    {
        note_display_key(&mut display_keys, display, key);
    }
    let colliding = |display: &str| display_collides(&display_keys, display);
    report.recovered = recovered
        .into_iter()
        .map(|(key, mut row)| {
            row.provider = disambiguate_display(&key, &row.provider, colliding(&row.provider));
            row
        })
        .collect();
    report.unrecovered = unrecovered
        .into_iter()
        .map(|(key, mut row)| {
            row.provider = disambiguate_display(&key, &row.provider, colliding(&row.provider));
            row
        })
        .collect();
    report
}

// ---------- warn -> error escalation ----------

/// A Warn followed by an Error/Critical from the same provider
/// inside the window: the warning was a precursor, not noise.
#[derive(Clone, PartialEq, Eq)]
pub struct Escalation {
    pub provider: String,
    pub warn_id: u64,
    pub error_id: u64,
    pub warn_key: i64,
    pub error_key: i64,
    pub gap_secs: i64,
    pub error_level: Level,
    /// Unused same-provider warns inside the window when the error
    /// landed, including the paired one: a chain-length hint.
    pub warns_in_window: usize,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct EscalationReport {
    pub escalations: Vec<Escalation>,
    pub warns_considered: usize,
    pub errors_considered: usize,
    pub excluded_unknown_time: usize,
    pub excluded_no_provider: usize,
    /// Set when the window was invalid (non-positive).
    pub config_error: Option<String>,
    pub dropped_events: usize,
}

impl fmt::Debug for Escalation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Escalation")
            .field("provider", &debug_text(&self.provider))
            .field("warn_id", &self.warn_id)
            .field("error_id", &self.error_id)
            .field("warn_key", &self.warn_key)
            .field("error_key", &self.error_key)
            .field("gap_secs", &self.gap_secs)
            .field("error_level", &self.error_level)
            .field("warns_in_window", &self.warns_in_window)
            .finish()
    }
}

impl fmt::Debug for EscalationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EscalationReport")
            .field(
                "escalations",
                &&self.escalations[..self.escalations.len().min(20)],
            )
            .field("escalations_len", &self.escalations.len())
            .field("warns_considered", &self.warns_considered)
            .field("errors_considered", &self.errors_considered)
            .field("excluded_unknown_time", &self.excluded_unknown_time)
            .field("excluded_no_provider", &self.excluded_no_provider)
            .field(
                "config_error",
                &self.config_error.as_deref().map(debug_text),
            )
            .field("dropped_events", &self.dropped_events)
            .finish()
    }
}

/// Find warn-escalation chains. Each Error/Critical pairs with the
/// most recent still-unused Warn from the same provider at most
/// `window_secs` earlier (inclusive); that warn is consumed, older
/// warns remain available for later errors. A warn after the error
/// never pairs backwards. Non-positive window finds nothing.
pub fn find_escalations(events: &[Event], window_secs: i64) -> EscalationReport {
    let (events, dropped_events) = capped(events);
    let mut report = EscalationReport {
        dropped_events,
        config_error: (window_secs <= 0)
            .then(|| format!("escalation window must be positive, got {window_secs}s")),
        ..Default::default()
    };
    // VecDeque per provider: expiry pops from the front and
    // pairing pops the most recent from the back, both O(1).
    // A Vec with drain(..expired) shifted the whole list on
    // every error — quadratic when warns expire gradually.
    let mut warns: BTreeMap<String, VecDeque<&Event>> = BTreeMap::new();
    let mut escalations: Vec<(String, Escalation)> = Vec::new();
    for e in sorted_refs(events) {
        let relevant = e.level == Level::Warn || e.level >= Level::Error;
        if !relevant {
            continue;
        }
        if !known_time(e.sort_key) {
            report.excluded_unknown_time += 1;
            continue;
        }
        let Some(key) = provider_key(&e.provider) else {
            report.excluded_no_provider += 1;
            continue;
        };
        if e.level == Level::Warn {
            report.warns_considered += 1;
            warns.entry(key).or_default().push_back(e);
        } else {
            report.errors_considered += 1;
            if window_secs <= 0 {
                continue;
            }
            let Some(list) = warns.get_mut(&key) else {
                continue;
            };
            while let Some(front) = list.front() {
                if e.sort_key.saturating_sub(front.sort_key) > window_secs {
                    list.pop_front();
                } else {
                    break;
                }
            }
            // Same-timestamp warns are ambiguous for this error
            // and stay queued for a later one; they must not
            // block pairing with an unambiguous earlier warn
            // (the old back-of-queue check did exactly that).
            let mut same_time: Vec<&Event> = Vec::new();
            while list.back().is_some_and(|w| w.sort_key >= e.sort_key) {
                same_time.push(list.pop_back().expect("back checked"));
            }
            let paired = list.pop_back();
            // Strictly-before warns only: same-time warns are
            // not counted as precursors of this error.
            let warns_in_window = list.len() + 1;
            for warn in same_time.into_iter().rev() {
                list.push_back(warn);
            }
            if let Some(warn) = paired {
                escalations.push((
                    key.clone(),
                    Escalation {
                        provider: provider_display(&e.provider),
                        warn_id: warn.id,
                        error_id: e.id,
                        warn_key: warn.sort_key,
                        error_key: e.sort_key,
                        gap_secs: e.sort_key.saturating_sub(warn.sort_key),
                        error_level: e.level,
                        warns_in_window,
                    },
                ));
            }
        }
    }
    escalations.sort_by(|a, b| {
        a.1.error_key
            .cmp(&b.1.error_key)
            .then(a.1.error_id.cmp(&b.1.error_id))
    });
    let mut display_keys = DisplayCollisions::new();
    for (key, row) in &escalations {
        note_display_key(&mut display_keys, &row.provider, key);
    }
    report.escalations = escalations
        .into_iter()
        .map(|(key, mut row)| {
            let colliding = display_collides(&display_keys, &row.provider);
            row.provider = disambiguate_display(&key, &row.provider, colliding);
            row
        })
        .collect();
    report
}

// ---------- provider health scoring ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthConfig {
    /// Scoring window ending at the caller-supplied `now_key`.
    pub window_secs: i64,
    pub burst: BurstConfig,
}

impl Default for HealthConfig {
    fn default() -> Self {
        HealthConfig {
            window_secs: 7 * 86_400,
            burst: BurstConfig::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HealthGrade {
    Critical,
    Poor,
    Fair,
    Good,
    Excellent,
}

impl HealthGrade {
    pub fn label(self) -> &'static str {
        match self {
            HealthGrade::Critical => "Critical",
            HealthGrade::Poor => "Poor",
            HealthGrade::Fair => "Fair",
            HealthGrade::Good => "Good",
            HealthGrade::Excellent => "Excellent",
        }
    }

    /// Grade bands over the 0..=100 score (see [`provider_health`]
    /// for the formula): 90+ Excellent, 75+ Good, 55+ Fair,
    /// 35+ Poor, below that Critical.
    pub fn from_score(score: f64) -> HealthGrade {
        // NaN is not a score: it grades Critical rather than
        // falling through the bands by accident.
        if score.is_nan() {
            HealthGrade::Critical
        } else if score >= 90.0 {
            HealthGrade::Excellent
        } else if score >= 75.0 {
            HealthGrade::Good
        } else if score >= 55.0 {
            HealthGrade::Fair
        } else if score >= 35.0 {
            HealthGrade::Poor
        } else {
            HealthGrade::Critical
        }
    }
}

/// One provider's health over the scoring window. Every input to
/// the score is exposed as a field; there is no hidden term.
#[derive(Clone, PartialEq)]
pub struct ProviderHealth {
    pub provider: String,
    pub total: usize,
    pub infos: usize,
    pub warnings: usize,
    /// Error + Critical.
    pub errors: usize,
    pub criticals: usize,
    /// `errors / total` in the window.
    pub error_ratio: f64,
    /// Burst incidents (per `HealthConfig::burst`) inside the
    /// window that involved this provider.
    pub burst_count: usize,
    pub last_error_key: Option<i64>,
    /// `now_key - last_error_key`; `None` when no error in window.
    pub last_error_age_secs: Option<i64>,
    // Score components, each a penalty subtracted from 100.
    pub ratio_penalty: f64,
    pub critical_penalty: f64,
    pub burst_penalty: f64,
    pub recency_penalty: f64,
    /// `clamp(100 - penalties, 0, 100)`.
    pub score: f64,
    pub grade: HealthGrade,
}

impl fmt::Debug for ProviderHealth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderHealth")
            .field("provider", &debug_text(&self.provider))
            .field("total", &self.total)
            .field("infos", &self.infos)
            .field("warnings", &self.warnings)
            .field("errors", &self.errors)
            .field("criticals", &self.criticals)
            .field("error_ratio", &self.error_ratio)
            .field("burst_count", &self.burst_count)
            .field("last_error_key", &self.last_error_key)
            .field("last_error_age_secs", &self.last_error_age_secs)
            .field("ratio_penalty", &self.ratio_penalty)
            .field("critical_penalty", &self.critical_penalty)
            .field("burst_penalty", &self.burst_penalty)
            .field("recency_penalty", &self.recency_penalty)
            .field("score", &self.score)
            .field("grade", &self.grade)
            .finish()
    }
}

impl ProviderHealth {
    pub fn summary(&self) -> String {
        format!(
            "{}: {} ({:.0}/100), {}/{} errors ({:.0}%), {} bursts, last error {}",
            debug_text(&self.provider),
            self.grade.label(),
            self.score,
            self.errors,
            self.total,
            self.error_ratio * 100.0,
            self.burst_count,
            match self.last_error_age_secs {
                Some(age) => format!("{age}s ago"),
                None => "none in window".to_string(),
            }
        )
    }
}

#[derive(Clone, Default, PartialEq)]
pub struct ProviderHealthReport {
    /// Worst score first (errors, then name, break ties): triage
    /// order, not alphabetical.
    pub providers: Vec<ProviderHealth>,
    pub now_key: i64,
    pub window_secs: i64,
    pub excluded_unknown_time: usize,
    /// Known-time events outside `(now - window, now]`, including
    /// future-dated ones.
    pub excluded_outside_window: usize,
    /// Set when the config was invalid (non-positive window,
    /// non-positive `now_key`, or an invalid burst sub-config).
    /// Burst counts are zero in the burst-config case and the
    /// scores must be read with that caveat, stated here.
    pub config_error: Option<String>,
    pub dropped_events: usize,
}

impl fmt::Debug for ProviderHealthReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderHealthReport")
            .field(
                "providers",
                &&self.providers[..self.providers.len().min(20)],
            )
            .field("providers_len", &self.providers.len())
            .field("now_key", &self.now_key)
            .field("window_secs", &self.window_secs)
            .field("excluded_unknown_time", &self.excluded_unknown_time)
            .field("excluded_outside_window", &self.excluded_outside_window)
            .field(
                "config_error",
                &self.config_error.as_deref().map(debug_text),
            )
            .field("dropped_events", &self.dropped_events)
            .finish()
    }
}

/// Score every provider over `(now_key - window_secs, now_key]`.
///
/// Formula (all terms exposed on [`ProviderHealth`]):
/// `score = clamp(100 - ratio_penalty - critical_penalty
/// - burst_penalty - recency_penalty, 0, 100)` where
/// - `ratio_penalty = 50 * errors / total`,
/// - `critical_penalty = min(15, 3 * criticals)`,
/// - `burst_penalty = min(20, 10 * burst_count)`,
/// - `recency_penalty` is 15 if the last error is under an hour
///   old, 8 under a day, 3 under a week, else 0.
///
/// A provider seen only outside the window (or only with unknown
/// times) does not appear; the exclusions are counted on the
/// report. Anonymous events group under `(unknown)`. A
/// non-positive window scores nobody.
pub fn provider_health(
    events: &[Event],
    now_key: i64,
    config: &HealthConfig,
) -> ProviderHealthReport {
    let (events, dropped_events) = capped(events);
    let mut report = ProviderHealthReport {
        now_key,
        window_secs: config.window_secs,
        dropped_events,
        ..Default::default()
    };
    if config.window_secs <= 0 || !known_time(now_key) {
        report.config_error = Some(if config.window_secs <= 0 {
            format!(
                "health window must be positive, got {}s",
                config.window_secs
            )
        } else {
            format!("health now_key must be a plausible epoch, got {now_key}")
        });
        report.excluded_unknown_time = events.iter().filter(|e| !known_time(e.sort_key)).count();
        report.excluded_outside_window = events.len() - report.excluded_unknown_time;
        return report;
    }
    if let Some(err) = config.burst.validate() {
        report.config_error = Some(format!("invalid burst config: {err}"));
    }
    let from = now_key.saturating_sub(config.window_secs);
    let mut in_window: Vec<&Event> = Vec::new();
    for e in events {
        if !known_time(e.sort_key) {
            report.excluded_unknown_time += 1;
        } else if e.sort_key <= from || e.sort_key > now_key {
            report.excluded_outside_window += 1;
        } else {
            in_window.push(e);
        }
    }
    // Bursts inside the window only, reusing the incident core.
    let mut burst_points: Vec<&Event> = in_window
        .iter()
        .copied()
        .filter(|e| e.level >= config.burst.min_level)
        .collect();
    burst_points.sort_by(|a, b| a.sort_key.cmp(&b.sort_key).then_with(|| a.id.cmp(&b.id)));
    let incidents = if config.burst.validate().is_none() {
        incidents_from_points_keyed(&burst_points, &config.burst)
    } else {
        Vec::new()
    };
    let mut bursts_by_provider: BTreeMap<String, usize> = BTreeMap::new();
    for (_incident, keys) in &incidents {
        // Keys are canonical and deduped per incident: one
        // incident counts once per provider however its events
        // spelled the provider name.
        for (key, count) in keys {
            // Attribution: only providers contributing at least
            // half the threshold are burst-penalised; mere
            // participation in another provider's burst is not.
            if count * 2 >= config.burst.threshold {
                *bursts_by_provider.entry(key.clone()).or_default() += 1;
            }
        }
    }

    #[derive(Default)]
    struct Acc {
        display: String,
        total: usize,
        infos: usize,
        warnings: usize,
        errors: usize,
        criticals: usize,
        last_error_key: Option<i64>,
    }
    let mut accs: BTreeMap<String, Acc> = BTreeMap::new();
    for e in &in_window {
        let display = provider_display(&e.provider);
        let acc = accs
            .entry(provider_group_key(&e.provider))
            .or_insert_with(|| Acc {
                display: display.clone(),
                ..Default::default()
            });
        if display < acc.display {
            acc.display = display;
        }
        acc.total += 1;
        match e.level {
            Level::Info => acc.infos += 1,
            Level::Warn => acc.warnings += 1,
            Level::Error => acc.errors += 1,
            Level::Critical => {
                acc.errors += 1;
                acc.criticals += 1;
            }
            Level::Debug => {}
        }
        if e.level >= Level::Error {
            acc.last_error_key = Some(acc.last_error_key.map_or(e.sort_key, |k| k.max(e.sort_key)));
        }
    }
    let keyed_providers: Vec<(String, ProviderHealth)> = accs
        .into_iter()
        .map(|(key, acc)| {
            let error_ratio = if acc.total == 0 {
                0.0
            } else {
                acc.errors as f64 / acc.total as f64
            };
            let burst_count = bursts_by_provider.get(&key).copied().unwrap_or(0);
            let last_error_age_secs = acc.last_error_key.map(|k| now_key.saturating_sub(k));
            let ratio_penalty = 50.0 * error_ratio;
            let critical_penalty = (3.0 * acc.criticals as f64).min(15.0);
            let burst_penalty = (10.0 * burst_count as f64).min(20.0);
            let recency_penalty = match last_error_age_secs {
                Some(age) if age < 3_600 => 15.0,
                Some(age) if age < 86_400 => 8.0,
                Some(age) if age < 604_800 => 3.0,
                _ => 0.0,
            };
            let score =
                (100.0 - ratio_penalty - critical_penalty - burst_penalty - recency_penalty)
                    .clamp(0.0, 100.0);
            (
                key,
                ProviderHealth {
                    provider: acc.display,
                    total: acc.total,
                    infos: acc.infos,
                    warnings: acc.warnings,
                    errors: acc.errors,
                    criticals: acc.criticals,
                    error_ratio,
                    burst_count,
                    last_error_key: acc.last_error_key,
                    last_error_age_secs,
                    ratio_penalty,
                    critical_penalty,
                    burst_penalty,
                    recency_penalty,
                    score,
                    grade: HealthGrade::from_score(score),
                },
            )
        })
        .collect();
    let mut display_keys = DisplayCollisions::new();
    for (key, row) in &keyed_providers {
        note_display_key(&mut display_keys, &row.provider, key);
    }
    let mut providers: Vec<ProviderHealth> = keyed_providers
        .into_iter()
        .map(|(key, mut row)| {
            let colliding = display_collides(&display_keys, &row.provider);
            row.provider = disambiguate_display(&key, &row.provider, colliding);
            row
        })
        .collect();
    providers.sort_by(|a, b| {
        a.score
            .partial_cmp(&b.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.errors.cmp(&a.errors))
            .then_with(|| a.provider.cmp(&b.provider))
    });
    report.providers = providers;
    report
}

// ---------- custom-view query language ----------

/// Longest accepted query text; longer input is a parse error,
/// never truncated into a different query.
pub const MAX_QUERY_LEN: usize = 4096;
/// Deepest `NOT`/parenthesis nesting accepted.
pub const MAX_QUERY_DEPTH: usize = 64;
/// Most leaf terms accepted in one query. This also bounds the
/// depth of flat `AND`/`OR` chains (left-nested trees), so
/// matching/explaining/dropping a parsed query cannot recurse
/// without limit.
pub const MAX_QUERY_TERMS: usize = 128;
/// Evaluation recursion bound: flat AND/OR chains of
/// MAX_QUERY_TERMS leaves nest that deep, plus NOT/paren nesting.
const MAX_EVAL_DEPTH: usize = MAX_QUERY_TERMS + MAX_QUERY_DEPTH + 8;

/// Comparison operators for ordered fields (`level`, `pid`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

impl CmpOp {
    pub fn label(self) -> &'static str {
        match self {
            CmpOp::Eq => "=",
            CmpOp::Ne => "!=",
            CmpOp::Gt => ">",
            CmpOp::Ge => ">=",
            CmpOp::Lt => "<",
            CmpOp::Le => "<=",
        }
    }

    pub fn apply<T: Ord>(self, lhs: T, rhs: T) -> bool {
        match self {
            CmpOp::Eq => lhs == rhs,
            CmpOp::Ne => lhs != rhs,
            CmpOp::Gt => lhs > rhs,
            CmpOp::Ge => lhs >= rhs,
            CmpOp::Lt => lhs < rhs,
            CmpOp::Le => lhs <= rhs,
        }
    }

    fn parse(s: &str) -> Option<CmpOp> {
        Some(match s {
            "=" => CmpOp::Eq,
            "!=" => CmpOp::Ne,
            ">" => CmpOp::Gt,
            ">=" => CmpOp::Ge,
            "<" => CmpOp::Lt,
            "<=" => CmpOp::Le,
            _ => return None,
        })
    }
}

/// Operators for text fields (`provider`, `source`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextOp {
    /// Case-insensitive exact match.
    Eq,
    /// Case-insensitive exact non-match.
    Ne,
    /// Case-insensitive substring (`~=`).
    Contains,
}

/// A text needle with no visible content (empty, whitespace,
/// control or format chars only). Blank terms are invalid, not
/// merely false: `provider!=""` / `provider~=""` /
/// `contains=""` otherwise match (nearly) every event, and a
/// plain `false` under `NOT` (or `NOT (blank AND x)`) inverts
/// into match-all. So a blank term poisons any expression
/// containing it -- the whole view matches nothing, like the
/// too-deep guard. The parser rejects blank values too; this
/// guards direct construction, which the public enum allows.
pub(crate) fn blank_needle(value: &str) -> bool {
    value
        .chars()
        .all(|c| c.is_whitespace() || c.is_control() || crate::is_format_spoof_char(c))
}

impl TextOp {
    pub fn label(self) -> &'static str {
        match self {
            TextOp::Eq => "=",
            TextOp::Ne => "!=",
            TextOp::Contains => "~=",
        }
    }

    fn matches(self, haystack: &str, needle: &str) -> bool {
        if blank_needle(needle) {
            return false;
        }
        match self {
            // Canonical identity: padded / whitespace-collapsed /
            // Unicode-folded spellings match the grouped provider.
            TextOp::Eq => provider_key(haystack) == provider_key(needle),
            TextOp::Ne => provider_key(haystack) != provider_key(needle),
            TextOp::Contains => {
                let h = provider_display(haystack).to_lowercase();
                let n = needle.trim().to_lowercase();
                h.contains(&n)
            }
        }
    }
}

/// ASCII case-insensitive substring search with no allocation:
/// the haystack is compared in place, never lowercased per event.
/// (Non-ASCII bytes compare exactly; needles are pre-lowercased
/// once per bulk evaluation, see `CompiledView::evaluate`.)
pub(crate) fn kmp_table(needle: &str) -> Vec<usize> {
    let n = needle.as_bytes();
    let lower = |b: u8| b.to_ascii_lowercase();
    let mut lps = vec![0usize; n.len()];
    let mut len = 0usize;
    for i in 1..n.len() {
        while len > 0 && lower(n[i]) != lower(n[len]) {
            len = lps[len - 1];
        }
        if lower(n[i]) == lower(n[len]) {
            len += 1;
        }
        lps[i] = len;
    }
    lps
}

pub(crate) fn ascii_ci_contains_lps(haystack: &str, needle: &str, lps: &[usize]) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    let lower = |b: u8| b.to_ascii_lowercase();
    let mut j = 0usize;
    for &b in h {
        while j > 0 && lower(b) != lower(n[j]) {
            j = lps[j - 1];
        }
        if lower(b) == lower(n[j]) {
            j += 1;
            if j == n.len() {
                return true;
            }
        }
    }
    false
}

pub(crate) fn ascii_ci_contains(haystack: &str, needle: &str) -> bool {
    // KMP: windows().any(eq) was O(haystack x needle) per term
    // on adversarial aaaa...b needles.
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    let lower = |b: u8| b.to_ascii_lowercase();
    let mut lps = vec![0usize; n.len()];
    let mut len = 0usize;
    for i in 1..n.len() {
        while len > 0 && lower(n[i]) != lower(n[len]) {
            len = lps[len - 1];
        }
        if lower(n[i]) == lower(n[len]) {
            len += 1;
        }
        lps[i] = len;
    }
    let mut j = 0usize;
    for &b in h {
        while j > 0 && lower(b) != lower(n[j]) {
            j = lps[j - 1];
        }
        if lower(b) == lower(n[j]) {
            j += 1;
            if j == n.len() {
                return true;
            }
        }
    }
    false
}

/// One leaf predicate of a view query.
#[derive(Clone, PartialEq, Eq)]
pub enum ViewTerm {
    Provider {
        op: TextOp,
        value: String,
    },
    Source {
        op: TextOp,
        value: String,
    },
    /// ASCII case-insensitive substring over message, provider
    /// and source (non-ASCII compares exactly). `negated` is
    /// the `contains!=` form.
    Contains {
        value: String,
        negated: bool,
    },
    Level {
        op: CmpOp,
        level: Level,
    },
    /// Events without a pid match no pid predicate, including
    /// `!=`: unknown is not asserted to differ.
    Pid {
        op: CmpOp,
        value: u32,
    },
    /// `sort_key` in `(now - secs, now]`; unknown/future times
    /// never match.
    Last {
        secs: i64,
    },
}

/// Query text values are user secrets as often as not
/// (`contains=hunter2`): `Debug` redacts them. `explain()` and
/// `source_text` retain the exact query by design;
/// `explain_redacted()` is the shareable rendering.
impl fmt::Debug for ViewTerm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ViewTerm::Provider { op, .. } => f
                .debug_struct("Provider")
                .field("op", op)
                .field("value", &"<redacted>")
                .finish(),
            ViewTerm::Source { op, .. } => f
                .debug_struct("Source")
                .field("op", op)
                .field("value", &"<redacted>")
                .finish(),
            ViewTerm::Contains { negated, .. } => f
                .debug_struct("Contains")
                .field("value", &"<redacted>")
                .field("negated", negated)
                .finish(),
            ViewTerm::Level { op, level } => f
                .debug_struct("Level")
                .field("op", op)
                .field("level", level)
                .finish(),
            ViewTerm::Pid { op, value } => f
                .debug_struct("Pid")
                .field("op", op)
                .field("value", value)
                .finish(),
            ViewTerm::Last { secs } => f.debug_struct("Last").field("secs", secs).finish(),
        }
    }
}

impl ViewTerm {
    /// Invalid blank text needle (see `blank_needle`): poisons
    /// any containing expression rather than evaluating false,
    /// which `NOT` would invert into match-all.
    fn is_blank(&self) -> bool {
        match self {
            ViewTerm::Provider { value, .. }
            | ViewTerm::Source { value, .. }
            | ViewTerm::Contains { value, .. } => blank_needle(value),
            _ => false,
        }
    }

    pub fn matches(&self, event: &Event, now_key: i64) -> bool {
        match self {
            ViewTerm::Provider { op, value } => op.matches(&event.provider, value),
            ViewTerm::Source { op, value } => op.matches(&event.source, value),
            ViewTerm::Contains { value, negated } => {
                if blank_needle(value) {
                    return false;
                }
                let hit = ascii_ci_contains(&event.message, value)
                    || ascii_ci_contains(&event.provider, value)
                    || ascii_ci_contains(&event.source, value);
                hit != *negated
            }
            ViewTerm::Level { op, level } => op.apply(event.level, *level),
            ViewTerm::Pid { op, value } => event.pid.is_some_and(|pid| op.apply(pid, *value)),
            ViewTerm::Last { secs } => {
                known_time(event.sort_key)
                    && event.sort_key > now_key.saturating_sub(*secs)
                    && event.sort_key <= now_key
            }
        }
    }

    fn explain(&self, now_key: i64) -> String {
        match self {
            ViewTerm::Provider { op, value } => {
                format!("provider {} {}", op.label(), quote_value(value))
            }
            ViewTerm::Source { op, value } => {
                format!("source {} {}", op.label(), quote_value(value))
            }
            ViewTerm::Contains { value, negated } => format!(
                "contains {} {}",
                if *negated { "!=" } else { "=" },
                quote_value(value)
            ),
            ViewTerm::Level { op, level } => {
                // Canonical query spelling (warn, not warning) so
                // explain() output parses back to the same term.
                let name = match level {
                    Level::Debug => "debug",
                    Level::Info => "info",
                    Level::Warn => "warn",
                    Level::Error => "error",
                    Level::Critical => "critical",
                };
                format!("level {} {name}", op.label())
            }
            ViewTerm::Pid { op, value } => format!("pid {} {value}", op.label()),
            ViewTerm::Last { secs } => format!(
                "last {} (sort_key > {} and <= {now_key})",
                format_duration(*secs),
                now_key.saturating_sub(*secs)
            ),
        }
    }
}

fn quote_value(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            // ESC/bidi/other controls are escaped as \u{...}
            // (the lexer accepts that form, so explain() output
            // parses back) instead of reaching a terminal raw.
            other if crate::sanitize_log_text(&other.to_string(), 1) != other.to_string() => {
                out.push_str(&format!("\\u{{{:x}}}", other as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// `86400 -> "1d"`, `3600 -> "1h"`, otherwise seconds.
pub fn format_duration(secs: i64) -> String {
    for (unit_secs, unit) in [(604_800, "w"), (86_400, "d"), (3_600, "h"), (60, "m")] {
        if secs > 0 && secs % unit_secs == 0 {
            return format!("{}{unit}", secs / unit_secs);
        }
    }
    format!("{secs}s")
}

/// Parsed view-query AST. `AND` binds tighter than `OR`; `NOT`
/// tightest; parentheses override.
#[derive(Clone, PartialEq, Eq)]
pub enum ViewExpr {
    Term(ViewTerm),
    And(Box<ViewExpr>, Box<ViewExpr>),
    Or(Box<ViewExpr>, Box<ViewExpr>),
    Not(Box<ViewExpr>),
}

impl fmt::Debug for ViewExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn go(e: &ViewExpr, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
            if depth > MAX_EVAL_DEPTH {
                return f.write_str("<too deep>");
            }
            match e {
                ViewExpr::Term(t) => write!(f, "Term({t:?})"),
                ViewExpr::And(a, b) => {
                    f.write_str("And(")?;
                    go(a, f, depth + 1)?;
                    f.write_str(", ")?;
                    go(b, f, depth + 1)?;
                    f.write_str(")")
                }
                ViewExpr::Or(a, b) => {
                    f.write_str("Or(")?;
                    go(a, f, depth + 1)?;
                    f.write_str(", ")?;
                    go(b, f, depth + 1)?;
                    f.write_str(")")
                }
                ViewExpr::Not(i) => {
                    f.write_str("Not(")?;
                    go(i, f, depth + 1)?;
                    f.write_str(")")
                }
            }
        }
        go(self, f, 0)
    }
}

impl ViewExpr {
    pub fn matches(&self, event: &Event, now_key: i64) -> bool {
        fn go(e: &ViewExpr, event: &Event, now: i64, depth: usize) -> Option<bool> {
            if depth > MAX_EVAL_DEPTH {
                return None;
            }
            match e {
                // Blank is invalid (None), not false: NOT must
                // not invert it into match-all.
                ViewExpr::Term(t) if t.is_blank() => None,
                ViewExpr::Term(t) => Some(t.matches(event, now)),
                // Both sides always evaluate: short-circuiting
                // would let `matching OR blank` (or a too-deep
                // branch) slip past the poison depending on
                // operand order.
                ViewExpr::And(a, b) => {
                    let a = go(a, event, now, depth + 1)?;
                    let b = go(b, event, now, depth + 1)?;
                    Some(a && b)
                }
                ViewExpr::Or(a, b) => {
                    let a = go(a, event, now, depth + 1)?;
                    let b = go(b, event, now, depth + 1)?;
                    Some(a || b)
                }
                ViewExpr::Not(i) => Some(!go(i, event, now, depth + 1)?),
            }
        }
        // Too-deep / blank-containing is false at the root,
        // never negated into true.
        go(self, event, now_key, 0).unwrap_or(false)
    }

    /// Fully parenthesised rendering, so precedence is visible
    /// rather than implied.
    pub fn explain(&self, now_key: i64) -> String {
        fn go(e: &ViewExpr, now: i64, depth: usize) -> String {
            if depth > MAX_EVAL_DEPTH {
                return "<too deep>".into();
            }
            match e {
                ViewExpr::Term(t) => t.explain(now),
                ViewExpr::And(a, b) => {
                    format!("({} AND {})", go(a, now, depth + 1), go(b, now, depth + 1))
                }
                ViewExpr::Or(a, b) => {
                    format!("({} OR {})", go(a, now, depth + 1), go(b, now, depth + 1))
                }
                ViewExpr::Not(i) => format!("(NOT {})", go(i, now, depth + 1)),
            }
        }
        go(self, now_key, 0)
    }
}

/// A precise parse failure: byte `position` into the query text
/// plus the reason. Unknown fields/operators are always errors,
/// never silently ignored.
#[derive(Clone, PartialEq, Eq)]
pub struct QueryParseError {
    pub position: usize,
    pub message: String,
}

impl fmt::Debug for QueryParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueryParseError")
            .field("position", &self.position)
            .field("message", &debug_text(&self.message))
            .finish()
    }
}

impl fmt::Display for QueryParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The message is a public field: a crafted one must not
        // drive a terminal or leak through an error sink.
        write!(
            f,
            "query error at byte {}: {}",
            self.position,
            debug_text(&self.message)
        )
    }
}

impl std::error::Error for QueryParseError {}

fn parse_err(position: usize, message: impl Into<String>) -> QueryParseError {
    QueryParseError {
        position,
        message: message.into(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Word(String),
    Quoted(String),
    Op(String),
}

#[derive(Clone, Debug)]
struct Lexed {
    tok: Tok,
    pos: usize,
}

fn lex(input: &str) -> Result<Vec<Lexed>, QueryParseError> {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = input[i..].chars().next().expect("i on char boundary");
        match c {
            c if c.is_whitespace() => i += c.len_utf8(),
            '(' => {
                out.push(Lexed {
                    tok: Tok::LParen,
                    pos: i,
                });
                i += 1;
            }
            ')' => {
                out.push(Lexed {
                    tok: Tok::RParen,
                    pos: i,
                });
                i += 1;
            }
            '"' => {
                let start = i;
                i += 1;
                let mut value = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = input[i..].chars().next().expect("i on char boundary");
                    match ch {
                        '"' => {
                            closed = true;
                            i += 1;
                            break;
                        }
                        '\\' => {
                            let esc_pos = i;
                            i += 1;
                            let Some(esc) = input[i..].chars().next() else {
                                break;
                            };
                            match esc {
                                '"' => value.push('"'),
                                '\\' => value.push('\\'),
                                'n' => value.push('\n'),
                                't' => value.push('\t'),
                                'r' => value.push('\r'),
                                'u' => {
                                    // \u{XXXX} form quote_value emits
                                    // for control/bidi chars.
                                    let rest = &input[i + 1..];
                                    let Some(hex) = rest
                                        .strip_prefix('{')
                                        .and_then(|r| r.split_once('}'))
                                        .and_then(|(hex, _)| {
                                            (!hex.is_empty()
                                                && hex.len() <= 6
                                                && hex.bytes().all(|b| b.is_ascii_hexdigit()))
                                            .then_some(hex)
                                        })
                                    else {
                                        return Err(parse_err(
                                            esc_pos,
                                            "malformed \\u{...} escape in quoted value",
                                        ));
                                    };
                                    let Some(ch) =
                                        u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                                    else {
                                        return Err(parse_err(
                                            esc_pos,
                                            "invalid \\u{...} escape in quoted value",
                                        ));
                                    };
                                    value.push(ch);
                                    i += 1 + 1 + hex.len() + 1;
                                    continue;
                                }
                                other => {
                                    return Err(parse_err(
                                        esc_pos,
                                        format!("unknown escape \\{other:?} in quoted value"),
                                    ))
                                }
                            }
                            i += esc.len_utf8();
                        }
                        other => {
                            value.push(other);
                            i += other.len_utf8();
                        }
                    }
                }
                if !closed {
                    return Err(parse_err(start, "unterminated quoted value"));
                }
                out.push(Lexed {
                    tok: Tok::Quoted(value),
                    pos: start,
                });
            }
            '=' | '<' | '>' | '!' | '~' => {
                let start = i;
                let two = input.get(i..i + 2).unwrap_or("");
                if ["!=", "~=", ">=", "<="].contains(&two) {
                    out.push(Lexed {
                        tok: Tok::Op(two.to_string()),
                        pos: start,
                    });
                    i += 2;
                } else if matches!(c, '=' | '<' | '>') {
                    out.push(Lexed {
                        tok: Tok::Op(c.to_string()),
                        pos: start,
                    });
                    i += 1;
                } else {
                    return Err(parse_err(
                        start,
                        format!("expected {c}= (operators are =, !=, ~=, >, >=, <, <=)"),
                    ));
                }
            }
            _ => {
                let start = i;
                while i < bytes.len() {
                    let ch = input[i..].chars().next().expect("i on char boundary");
                    if ch.is_whitespace()
                        || matches!(ch, '(' | ')' | '"' | '=' | '<' | '>' | '!' | '~')
                    {
                        break;
                    }
                    i += ch.len_utf8();
                }
                let word = &input[start..i];
                let tok = match word.to_ascii_uppercase().as_str() {
                    "AND" => Tok::And,
                    "OR" => Tok::Or,
                    "NOT" => Tok::Not,
                    _ => Tok::Word(word.to_string()),
                };
                out.push(Lexed { tok, pos: start });
            }
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Lexed>,
    next: usize,
    input_len: usize,
    terms: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Lexed> {
        self.toks.get(self.next)
    }

    fn bump(&mut self) -> Option<Lexed> {
        let tok = self.toks.get(self.next).cloned();
        if tok.is_some() {
            self.next += 1;
        }
        tok
    }

    fn err_here(&self, message: impl Into<String>) -> QueryParseError {
        parse_err(self.peek().map_or(self.input_len, |t| t.pos), message)
    }

    fn parse_or(&mut self, depth: usize) -> Result<ViewExpr, QueryParseError> {
        let mut left = self.parse_and(depth)?;
        while matches!(self.peek().map(|t| &t.tok), Some(Tok::Or)) {
            self.bump();
            let right = self.parse_and(depth)?;
            left = ViewExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize) -> Result<ViewExpr, QueryParseError> {
        let mut left = self.parse_unary(depth)?;
        loop {
            match self.peek().map(|t| &t.tok) {
                Some(Tok::And) => {
                    self.bump();
                    let right = self.parse_unary(depth)?;
                    left = ViewExpr::And(Box::new(left), Box::new(right));
                }
                // Juxtaposition is implicit AND: `level>=error
                // provider=sshd` means both.
                Some(Tok::LParen) | Some(Tok::Not) | Some(Tok::Word(_)) => {
                    let right = self.parse_unary(depth)?;
                    left = ViewExpr::And(Box::new(left), Box::new(right));
                }
                _ => break,
            }
        }
        Ok(left)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<ViewExpr, QueryParseError> {
        if depth > MAX_QUERY_DEPTH {
            return Err(self.err_here(format!("query nested deeper than {MAX_QUERY_DEPTH} levels")));
        }
        match self.peek().map(|t| t.tok.clone()) {
            Some(Tok::Not) => {
                self.bump();
                Ok(ViewExpr::Not(Box::new(self.parse_unary(depth + 1)?)))
            }
            Some(Tok::LParen) => {
                let open_pos = self.peek().map_or(self.input_len, |t| t.pos);
                self.bump();
                let inner = self.parse_or(depth + 1)?;
                match self.bump() {
                    Some(Lexed {
                        tok: Tok::RParen, ..
                    }) => Ok(inner),
                    _ => Err(parse_err(
                        open_pos,
                        "unbalanced parenthesis: no closing ) for this (",
                    )),
                }
            }
            Some(Tok::Word(_)) => Ok(ViewExpr::Term(self.parse_term()?)),
            Some(_) => Err(self.err_here("expected a term, NOT, or (")),
            None => Err(self.err_here("expected a term but the query ended")),
        }
    }

    fn parse_term(&mut self) -> Result<ViewTerm, QueryParseError> {
        self.terms += 1;
        if self.terms > MAX_QUERY_TERMS {
            return Err(self.err_here(format!("query has more than {MAX_QUERY_TERMS} terms")));
        }
        let field_tok = self.bump().expect("parse_unary saw a word");
        let Tok::Word(field_raw) = field_tok.tok else {
            unreachable!("parse_term only called on a word");
        };
        let field = field_raw.to_ascii_lowercase();
        let _ = &field_raw;
        const FIELDS: [&str; 6] = ["provider", "source", "contains", "level", "pid", "last"];
        if !FIELDS.contains(&field.as_str()) {
            return Err(parse_err(
                field_tok.pos,
                format!("unknown field (known fields: {})", FIELDS.join(", ")),
            ));
        }
        let op_tok = match self.bump() {
            Some(
                t @ Lexed {
                    tok: Tok::Op(_), ..
                },
            ) => t,
            Some(other) => {
                return Err(parse_err(
                    other.pos,
                    format!("expected an operator after field {field:?}"),
                ))
            }
            None => {
                return Err(parse_err(
                    self.input_len,
                    format!("expected an operator after field {field:?} but the query ended"),
                ))
            }
        };
        let Tok::Op(op) = op_tok.tok.clone() else {
            unreachable!("matched Op above");
        };
        let (value, value_pos) = match self.bump() {
            Some(Lexed {
                tok: Tok::Word(w),
                pos,
            }) => (w, pos),
            Some(Lexed {
                tok: Tok::Quoted(w),
                pos,
            }) => (w, pos),
            Some(other) => {
                return Err(parse_err(
                    other.pos,
                    format!("expected a value after {field}{op}"),
                ))
            }
            None => {
                return Err(parse_err(
                    self.input_len,
                    format!("expected a value after {field}{op} but the query ended"),
                ))
            }
        };
        let bad_op = |allowed: &str| {
            parse_err(
                op_tok.pos,
                format!("operator {op} is not allowed for field {field:?} (use {allowed})"),
            )
        };
        match field.as_str() {
            "provider" | "source" => {
                let text_op = match op.as_str() {
                    "=" => TextOp::Eq,
                    "!=" => TextOp::Ne,
                    "~=" => TextOp::Contains,
                    _ => return Err(bad_op("=, !=, ~=")),
                };
                // A value of only whitespace/control/format
                // chars canonicalises to a replacement glyph,
                // not to nothing, so check the raw value too.
                let blank = value
                    .chars()
                    .all(|c| c.is_whitespace() || c.is_control() || crate::is_format_spoof_char(c));
                if value.is_empty() || blank {
                    return Err(parse_err(
                        value_pos,
                        format!("{field} value must not be empty"),
                    ));
                }
                Ok(if field == "provider" {
                    ViewTerm::Provider { op: text_op, value }
                } else {
                    ViewTerm::Source { op: text_op, value }
                })
            }
            "contains" => {
                let negated = match op.as_str() {
                    "=" => false,
                    "!=" => true,
                    _ => return Err(bad_op("=, !=")),
                };
                if blank_needle(&value) {
                    return Err(parse_err(value_pos, "contains value must not be empty"));
                }
                Ok(ViewTerm::Contains { value, negated })
            }
            "level" => {
                let Some(cmp) = CmpOp::parse(&op) else {
                    return Err(bad_op("=, !=, >, >=, <, <="));
                };
                let level = match value.to_ascii_lowercase().as_str() {
                    "debug" => Level::Debug,
                    "info" => Level::Info,
                    "warn" => Level::Warn,
                    "error" => Level::Error,
                    "critical" => Level::Critical,
                    _ => {
                        return Err(parse_err(
                            value_pos,
                            "unknown level (use debug, info, warn, error, critical)",
                        ))
                    }
                };
                Ok(ViewTerm::Level { op: cmp, level })
            }
            "pid" => {
                let Some(cmp) = CmpOp::parse(&op) else {
                    return Err(bad_op("=, !=, >, >=, <, <="));
                };
                let Some(pid) = crate::canonical_pid(&value) else {
                    return Err(parse_err(
                        value_pos,
                        "pid value is not a canonical non-negative integer",
                    ));
                };
                Ok(ViewTerm::Pid {
                    op: cmp,
                    value: pid,
                })
            }
            "last" => {
                if op != "=" {
                    return Err(bad_op("="));
                }
                Ok(ViewTerm::Last {
                    secs: parse_duration(&value, value_pos)?,
                })
            }
            _ => unreachable!("field validated above"),
        }
    }
}

/// `30s`, `15m`, `24h`, `7d`, `2w`. A unit is required so `last=24`
/// can never be silently read as seconds or hours.
fn parse_duration(value: &str, pos: usize) -> Result<i64, QueryParseError> {
    let split = value
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(value.len());
    let (number, unit) = value.split_at(split);
    let unit_secs: i64 = match unit.to_ascii_lowercase().as_str() {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        "w" => 604_800,
        "" => {
            return Err(parse_err(
                pos,
                "duration needs a unit: s, m, h, d or w (for example 24h)".to_string(),
            ))
        }
        _other => {
            return Err(parse_err(
                pos,
                "unknown duration unit (use s, m, h, d or w)".to_string(),
            ))
        }
    };
    let Ok(n) = number.parse::<i64>() else {
        return Err(parse_err(
            pos,
            "duration does not start with a number".to_string(),
        ));
    };
    if n <= 0 {
        return Err(parse_err(pos, "duration must be positive"));
    }
    let secs = n
        .checked_mul(unit_secs)
        .ok_or_else(|| parse_err(pos, "duration is too large".to_string()))?;
    // Ten years is beyond any log retention this viewer plans for;
    // larger values are typos, not views.
    if secs > 315_576_000 {
        return Err(parse_err(
            pos,
            "duration exceeds the 10-year maximum".to_string(),
        ));
    }
    Ok(secs)
}

/// A parsed query bound to the `now_key` its `last=` terms resolve
/// against: the compiled predicate plus its source for display.
#[derive(Clone, PartialEq, Eq)]
pub struct CompiledView {
    pub expr: ViewExpr,
    pub now_key: i64,
    pub source_text: String,
}

impl fmt::Debug for CompiledView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // source_text is the exact user query and may carry a
        // secret term value; Debug shows the redacted explain.
        f.debug_struct("CompiledView")
            .field("expr", &self.expr)
            .field("now_key", &self.now_key)
            .field("source_text", &"<redacted>")
            .finish()
    }
}

/// Result of [`CompiledView::evaluate_report`]: matches plus
/// the analysis-cap accounting `evaluate` cannot express.
pub struct QueryEvaluation<'a> {
    pub matches: Vec<&'a Event>,
    /// Events actually evaluated (at most 200,000).
    pub considered: usize,
    /// Events dropped by the cap (the earliest in input order).
    pub dropped_events: usize,
    pub truncated: bool,
}

impl fmt::Debug for QueryEvaluation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never Debug the matched events themselves: their
        // messages/raw lines may carry secrets.
        f.debug_struct("QueryEvaluation")
            .field("matches_len", &self.matches.len())
            .field("considered", &self.considered)
            .field("dropped_events", &self.dropped_events)
            .field("truncated", &self.truncated)
            .finish()
    }
}

impl CompiledView {
    pub fn matches(&self, event: &Event) -> bool {
        self.expr.matches(event, self.now_key)
    }

    /// Matching events in input order (callers sort for display,
    /// e.g. with `analytics::sort_events`). At most the last
    /// 200,000 events in input order are evaluated; use
    /// [`CompiledView::evaluate_report`] when the caller must
    /// know whether the cap dropped anything.
    pub fn evaluate<'a>(&self, events: &'a [Event]) -> Vec<&'a Event> {
        self.evaluate_report(events).matches
    }

    /// [`CompiledView::evaluate`] with cap accounting: the
    /// 200,000-event analysis cap is reported, never silent.
    pub fn evaluate_report<'a>(&self, events: &'a [Event]) -> QueryEvaluation<'a> {
        let (compiled, contains_terms) = CompiledExpr::compile(&self.expr);
        let (events, dropped_events) = capped(events);
        let matches = events
            .iter()
            .filter(|e| compiled.matches(e, self.now_key, contains_terms))
            .collect();
        QueryEvaluation {
            matches,
            considered: events.len(),
            dropped_events,
            truncated: dropped_events > 0,
        }
    }

    pub fn explain(&self) -> String {
        self.expr.explain(self.now_key)
    }

    /// Explain with text term values redacted, safe to log/share.
    /// `explain()`/`source_text` retain exact user query text.
    pub fn explain_redacted(&self) -> String {
        fn go(e: &ViewExpr, now: i64, depth: usize) -> String {
            if depth > MAX_EVAL_DEPTH {
                return "<too deep>".into();
            }
            match e {
                ViewExpr::Term(t) => match t {
                    ViewTerm::Provider { op, .. } => {
                        format!("provider {} \"<redacted>\"", op.label())
                    }
                    ViewTerm::Source { op, .. } => {
                        format!("source {} \"<redacted>\"", op.label())
                    }
                    ViewTerm::Contains { negated, .. } => format!(
                        "contains {} \"<redacted>\"",
                        if *negated { "!=" } else { "=" }
                    ),
                    other => other.explain(now),
                },
                ViewExpr::And(a, b) => {
                    format!("({} AND {})", go(a, now, depth + 1), go(b, now, depth + 1))
                }
                ViewExpr::Or(a, b) => {
                    format!("({} OR {})", go(a, now, depth + 1), go(b, now, depth + 1))
                }
                ViewExpr::Not(i) => format!("(NOT {})", go(i, now, depth + 1)),
            }
        }
        go(&self.expr, self.now_key, 0)
    }
}

/// Predicate tree with text needles canonicalised once, for
/// bulk evaluation. The old form lowercased the needle with
/// ASCII-only folding and then recomputed both provider keys
/// (full-string scans plus allocations) for every event and
/// every term, and `provider~=` with a non-ASCII needle
/// disagreed between `evaluate` and `matches`.
enum CompiledExpr {
    Term(CompiledTerm),
    And(Box<CompiledExpr>, Box<CompiledExpr>),
    Or(Box<CompiledExpr>, Box<CompiledExpr>),
    Not(Box<CompiledExpr>),
}

enum CompiledTerm {
    Provider {
        op: TextOp,
        needle_key: Option<String>,
        needle_contains: String,
    },
    Source {
        op: TextOp,
        needle_key: Option<String>,
        needle_contains: String,
    },
    Contains {
        /// Index into the per-event result cache: a query that
        /// repeats one contains term 128 times scans each
        /// message once, not 128 times.
        id: usize,
        needle: String,
        lps: Vec<usize>,
        negated: bool,
    },
    TooDeep,
    /// Blank text needle: invalid, poisons the whole
    /// expression (None) so `NOT` cannot invert it into
    /// match-all.
    Blank,
    Level {
        op: CmpOp,
        level: Level,
    },
    Pid {
        op: CmpOp,
        value: u32,
    },
    Last {
        secs: i64,
    },
}

/// Per-event lazily computed provider/source identity, shared
/// by every term of one evaluation instead of recomputed (and
/// re-allocated) per term.
#[derive(Default)]
struct EvalContext {
    provider_key: Option<Option<String>>,
    source_key: Option<Option<String>>,
    provider_display_lower: Option<String>,
    source_display_lower: Option<String>,
    contains_cache: Vec<Option<bool>>,
}

impl EvalContext {
    fn text_matches(
        &mut self,
        provider: bool,
        event: &Event,
        op: TextOp,
        needle_key: &Option<String>,
        needle_contains: &str,
    ) -> bool {
        match op {
            TextOp::Eq | TextOp::Ne => {
                let slot = if provider {
                    &mut self.provider_key
                } else {
                    &mut self.source_key
                };
                let key = slot.get_or_insert_with(|| {
                    provider_key(if provider {
                        &event.provider
                    } else {
                        &event.source
                    })
                });
                if op == TextOp::Eq {
                    key == needle_key
                } else {
                    key != needle_key
                }
            }
            TextOp::Contains => {
                let slot = if provider {
                    &mut self.provider_display_lower
                } else {
                    &mut self.source_display_lower
                };
                let display = slot.get_or_insert_with(|| {
                    provider_display(if provider {
                        &event.provider
                    } else {
                        &event.source
                    })
                    .to_lowercase()
                });
                display.contains(needle_contains)
            }
        }
    }
}

impl CompiledExpr {
    /// Returns the tree and the number of contains terms (the
    /// per-event cache size).
    fn compile(expr: &ViewExpr) -> (CompiledExpr, usize) {
        // Identical needles share one cache slot.
        let mut contains_ids: BTreeMap<String, usize> = BTreeMap::new();
        let compiled = Self::compile_depth(expr, 0, &mut contains_ids);
        (compiled, contains_ids.len())
    }
    fn compile_depth(
        expr: &ViewExpr,
        depth: usize,
        contains_ids: &mut BTreeMap<String, usize>,
    ) -> CompiledExpr {
        if depth > MAX_EVAL_DEPTH {
            return CompiledExpr::Term(CompiledTerm::TooDeep);
        }
        match expr {
            ViewExpr::Term(term) => CompiledExpr::Term(match term {
                ViewTerm::Provider { value, .. } | ViewTerm::Source { value, .. }
                    if blank_needle(value) =>
                {
                    CompiledTerm::Blank
                }
                ViewTerm::Contains { value, .. } if blank_needle(value) => CompiledTerm::Blank,
                ViewTerm::Provider { op, value } => CompiledTerm::Provider {
                    op: *op,
                    needle_key: provider_key(value),
                    needle_contains: value.trim().to_lowercase(),
                },
                ViewTerm::Source { op, value } => CompiledTerm::Source {
                    op: *op,
                    needle_key: provider_key(value),
                    needle_contains: value.trim().to_lowercase(),
                },
                ViewTerm::Contains { value, negated } => {
                    let needle = value.to_ascii_lowercase();
                    let lps = kmp_table(&needle);
                    let next_id = contains_ids.len();
                    let id = *contains_ids.entry(needle.clone()).or_insert(next_id);
                    CompiledTerm::Contains {
                        id,
                        needle,
                        lps,
                        negated: *negated,
                    }
                }
                ViewTerm::Level { op, level } => CompiledTerm::Level {
                    op: *op,
                    level: *level,
                },
                ViewTerm::Pid { op, value } => CompiledTerm::Pid {
                    op: *op,
                    value: *value,
                },
                ViewTerm::Last { secs } => CompiledTerm::Last { secs: *secs },
            }),
            ViewExpr::And(a, b) => CompiledExpr::And(
                Box::new(CompiledExpr::compile_depth(a, depth + 1, contains_ids)),
                Box::new(CompiledExpr::compile_depth(b, depth + 1, contains_ids)),
            ),
            ViewExpr::Or(a, b) => CompiledExpr::Or(
                Box::new(CompiledExpr::compile_depth(a, depth + 1, contains_ids)),
                Box::new(CompiledExpr::compile_depth(b, depth + 1, contains_ids)),
            ),
            ViewExpr::Not(inner) => CompiledExpr::Not(Box::new(CompiledExpr::compile_depth(
                inner,
                depth + 1,
                contains_ids,
            ))),
        }
    }

    fn matches(&self, event: &Event, now_key: i64, contains_terms: usize) -> bool {
        let mut ctx = EvalContext {
            contains_cache: vec![None; contains_terms],
            ..Default::default()
        };
        self.matches_opt(event, now_key, &mut ctx).unwrap_or(false)
    }

    fn matches_opt(&self, event: &Event, now_key: i64, ctx: &mut EvalContext) -> Option<bool> {
        match self {
            CompiledExpr::Term(term) => Some(match term {
                CompiledTerm::Provider {
                    op,
                    needle_key,
                    needle_contains,
                } => ctx.text_matches(true, event, *op, needle_key, needle_contains),
                CompiledTerm::Source {
                    op,
                    needle_key,
                    needle_contains,
                } => ctx.text_matches(false, event, *op, needle_key, needle_contains),
                CompiledTerm::Contains {
                    id,
                    needle,
                    lps,
                    negated,
                } => {
                    let hit = match ctx.contains_cache.get(*id).copied().flatten() {
                        Some(hit) => hit,
                        None => {
                            let hit = ascii_ci_contains_lps(&event.message, needle, lps)
                                || ascii_ci_contains_lps(&event.provider, needle, lps)
                                || ascii_ci_contains_lps(&event.source, needle, lps);
                            if let Some(slot) = ctx.contains_cache.get_mut(*id) {
                                *slot = Some(hit);
                            }
                            hit
                        }
                    };
                    hit != *negated
                }
                CompiledTerm::TooDeep | CompiledTerm::Blank => return None,
                CompiledTerm::Level { op, level } => op.apply(event.level, *level),
                CompiledTerm::Pid { op, value } => {
                    event.pid.is_some_and(|pid| op.apply(pid, *value))
                }
                CompiledTerm::Last { secs } => {
                    known_time(event.sort_key)
                        && event.sort_key > now_key.saturating_sub(*secs)
                        && event.sort_key <= now_key
                }
            }),
            // Both sides always evaluate (see ViewExpr::matches):
            // a blank/too-deep branch poisons regardless of
            // operand order or a deciding sibling.
            CompiledExpr::And(a, b) => {
                let a = a.matches_opt(event, now_key, ctx)?;
                let b = b.matches_opt(event, now_key, ctx)?;
                Some(a && b)
            }
            CompiledExpr::Or(a, b) => {
                let a = a.matches_opt(event, now_key, ctx)?;
                let b = b.matches_opt(event, now_key, ctx)?;
                Some(a || b)
            }
            CompiledExpr::Not(inner) => Some(!inner.matches_opt(event, now_key, ctx)?),
        }
    }
}

/// Parse a custom-view query.
///
/// Grammar (keywords and field names case-insensitive):
/// ```text
/// expr  := or
/// or    := and (OR and)*
/// and   := unary ((AND)? unary)*        // juxtaposition = AND
/// unary := NOT unary | '(' expr ')' | term
/// term  := field op value
/// ```
/// Fields and operators:
/// - `provider=sshd`, `provider!=sshd`, `provider~=ssh`
///   (case-insensitive exact / substring)
/// - `source=journal`, `source!=…`, `source~=…`
/// - `contains=timeout`, `contains!=timeout` (message, provider
///   or source, case-insensitive substring)
/// - `level>=error`, `level=warn`, `level<error`, … (debug, info,
///   warn, error, critical)
/// - `pid=1234`, `pid>=1000`, … (no-pid events match nothing)
/// - `last=24h`, `last=7d`, `last=30m` (relative to `now_key`)
///
/// Values are bare words (no whitespace, parentheses or operator
/// characters) or double-quoted strings with `\"`, `\\`, `\n`,
/// `\t` escapes — quote values containing spaces or the words
/// AND/OR/NOT. Unknown fields, operators and levels are errors
/// with byte positions, never silently ignored.
pub fn parse_view_query(text: &str, now_key: i64) -> Result<CompiledView, QueryParseError> {
    if text.len() > MAX_QUERY_LEN {
        return Err(parse_err(
            MAX_QUERY_LEN,
            format!("query exceeds {MAX_QUERY_LEN} bytes"),
        ));
    }
    if text.trim().is_empty() {
        return Err(parse_err(0, "query is empty"));
    }
    let mut parser = Parser {
        toks: lex(text)?,
        next: 0,
        input_len: text.len(),
        terms: 0,
    };
    let expr = parser.parse_or(0)?;
    if let Some(extra) = parser.peek() {
        return Err(parse_err(
            extra.pos,
            "unexpected trailing input after a complete query",
        ));
    }
    fn has_last(e: &ViewExpr, depth: usize) -> bool {
        if depth > MAX_EVAL_DEPTH {
            return false;
        }
        match e {
            ViewExpr::Term(ViewTerm::Last { .. }) => true,
            ViewExpr::Term(_) => false,
            ViewExpr::And(a, b) | ViewExpr::Or(a, b) => {
                has_last(a, depth + 1) || has_last(b, depth + 1)
            }
            ViewExpr::Not(i) => has_last(i, depth + 1),
        }
    }
    if has_last(&expr, 0) && !known_time(now_key) {
        return Err(parse_err(
            0,
            "now_key must be a plausible epoch for last= terms",
        ));
    }
    Ok(CompiledView {
        expr,
        now_key,
        source_text: text.to_string(),
    })
}

// ---------- combined plan ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorrelationConfig {
    pub burst: BurstConfig,
    pub recovery_horizon_secs: i64,
    pub escalation_window_secs: i64,
    pub health: HealthConfig,
}

impl Default for CorrelationConfig {
    fn default() -> Self {
        CorrelationConfig {
            burst: BurstConfig::default(),
            recovery_horizon_secs: 3_600,
            escalation_window_secs: 1_800,
            health: HealthConfig::default(),
        }
    }
}

impl CorrelationConfig {
    /// Why this config cannot fully run, if it cannot. Each
    /// sub-report also carries its own `config_error`.
    pub fn validate(&self) -> Option<String> {
        if let Some(err) = self.burst.validate() {
            return Some(format!("burst: {err}"));
        }
        if self.recovery_horizon_secs <= 0 {
            return Some(format!(
                "recovery horizon must be positive, got {}s",
                self.recovery_horizon_secs
            ));
        }
        if self.escalation_window_secs <= 0 {
            return Some(format!(
                "escalation window must be positive, got {}s",
                self.escalation_window_secs
            ));
        }
        if self.health.window_secs <= 0 {
            return Some(format!(
                "health window must be positive, got {}s",
                self.health.window_secs
            ));
        }
        if let Some(err) = self.health.burst.validate() {
            return Some(format!("health burst: {err}"));
        }
        None
    }
}

/// Everything the correlation planner found, in one deterministic
/// bundle for a triage pane or agent summary.
#[derive(Clone, PartialEq)]
pub struct CorrelationPlan {
    pub considered: usize,
    pub dropped_events: usize,
    pub bursts: BurstReport,
    pub recoveries: RecoveryReport,
    pub escalations: EscalationReport,
    pub health: ProviderHealthReport,
}

impl fmt::Debug for CorrelationPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CorrelationPlan")
            .field("considered", &self.considered)
            .field("dropped_events", &self.dropped_events)
            .field("bursts", &self.bursts)
            .field("recoveries", &self.recoveries)
            .field("escalations", &self.escalations)
            .field("health", &self.health)
            .finish()
    }
}

impl CorrelationPlan {
    pub fn summary_text(&self) -> String {
        let mut out = format!(
            "{} burst incident(s) ({} unknown-time errors excluded), \
             {} recovered / {} unrecovered errors, {} warn escalation(s)\n",
            self.bursts.incidents.len(),
            self.bursts.excluded_unknown_time,
            self.recoveries.recovered.len(),
            self.recoveries.unrecovered.len(),
            self.escalations.escalations.len(),
        );
        let mut seen_errors: Vec<String> = Vec::new();
        for err in [
            self.bursts.config_error.as_deref(),
            self.recoveries.config_error.as_deref(),
            self.escalations.config_error.as_deref(),
            self.health.config_error.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            // The same invalid burst config can surface via
            // both the burst and health sub-reports; print it
            // once, redacted/sanitised like every summary sink.
            let err = debug_text(err);
            if !seen_errors.contains(&err) {
                seen_errors.push(err.clone());
                out.push_str(&format!("config error: {err}\n"));
            }
        }
        for incident in self.bursts.incidents.iter().take(100) {
            out.push_str(&format!("- {}\n", incident.summary()));
        }
        if self.bursts.incidents.len() > 100 {
            out.push_str(&format!(
                "… {} more incident(s) not shown\n",
                self.bursts.incidents.len() - 100
            ));
        }
        if self.dropped_events > 0 {
            out.push_str(&format!(
                "note: analysis capped at {} events; {} event(s) dropped by the cap (last-in-input-order selection)\n",
                self.considered, self.dropped_events
            ));
        }
        for provider in self.health.providers.iter().take(5) {
            out.push_str(&format!("- {}\n", provider.summary()));
        }
        if self.health.providers.len() > 5 {
            out.push_str(&format!(
                "\u{2026} {} more provider(s) not shown\n",
                self.health.providers.len() - 5
            ));
        }
        out
    }
}

/// Run every correlation analysis with one config. `now_key` only
/// anchors health scoring; bursts/pairing are relative between
/// events and need no clock.
pub fn plan_correlation(
    events: &[Event],
    now_key: i64,
    config: &CorrelationConfig,
) -> CorrelationPlan {
    // Shared analysis cap (see correlation::MAX_ANALYSED_EVENTS):
    // threshold-1 configs otherwise mint an incident per event
    // over unbounded input.
    let dropped_events = events.len().saturating_sub(200_000);
    let events = &events[dropped_events..];
    let mut bursts = detect_incidents(events, &config.burst);
    let mut recoveries = pair_recoveries(events, config.recovery_horizon_secs);
    let mut escalations = find_escalations(events, config.escalation_window_secs);
    let mut health = provider_health(events, now_key, &config.health);
    // Sub-reports ran on the pre-capped slice and would each
    // report dropped_events == 0; propagate the plan-level
    // drop so a sub-report read on its own is not dishonest.
    bursts.dropped_events += dropped_events;
    recoveries.dropped_events += dropped_events;
    escalations.dropped_events += dropped_events;
    health.dropped_events += dropped_events;
    CorrelationPlan {
        considered: events.len(),
        dropped_events,
        bursts,
        recoveries,
        escalations,
        health,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(id: u64, key: i64, level: Level, provider: &str, message: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: if key > 0 && key < 40_000_000 {
                key + 100_000_000
            } else {
                key
            },
            level,
            source: "journal".into(),
            provider: provider.into(),
            pid: None,
            message: message.into(),
            raw: message.into(),
        }
    }

    fn err(id: u64, key: i64, provider: &str) -> Event {
        ev(id, key, Level::Error, provider, "boom")
    }

    // ----- bursts -----

    #[test]
    fn burst_threshold_window_and_providers() {
        let events = vec![
            err(1, 1_000, "sshd"),
            err(2, 1_010, "sshd"),
            ev(3, 1_020, Level::Critical, "kernel", "panic"),
            err(4, 1_030, "sshd"),
            ev(5, 1_015, Level::Warn, "sshd", "retrying"),
        ];
        let config = BurstConfig {
            window_secs: 60,
            threshold: 3,
            min_level: Level::Error,
        };
        let report = detect_incidents(&events, &config);
        assert_eq!(report.considered, 4);
        assert_eq!(report.excluded_below_level, 1);
        assert_eq!(report.incidents.len(), 1);
        let incident = &report.incidents[0];
        assert_eq!(
            (incident.start_key, incident.end_key),
            (100_001_000, 100_001_030)
        );
        assert_eq!(incident.event_count, 4);
        assert_eq!(incident.critical_count, 1);
        assert_eq!(incident.error_count, 3);
        assert_eq!(incident.peak_level, Level::Critical);
        assert_eq!(incident.peak_window_count, 4);
        assert_eq!(incident.peak_rate_per_min, 4.0);
        assert_eq!(
            incident.provider_counts,
            [("sshd".to_string(), 3), ("kernel".to_string(), 1)]
        );
        assert_eq!(incident.event_ids, [1, 2, 3, 4]);
        assert_eq!(incident.duration_secs(), 30);
    }

    #[test]
    fn burst_window_edge_is_inclusive_and_threshold_exact() {
        let config = BurstConfig {
            window_secs: 60,
            threshold: 2,
            min_level: Level::Error,
        };
        // Exactly window_secs apart: inside.
        let inside = vec![err(1, 1_000, "a"), err(2, 1_060, "a")];
        assert_eq!(detect_incidents(&inside, &config).incidents.len(), 1);
        // One second further: outside, and no other window is hot.
        let outside = vec![err(1, 1_000, "a"), err(2, 1_061, "a")];
        assert!(detect_incidents(&outside, &config).incidents.is_empty());
        // Below threshold never bursts however dense.
        let config3 = BurstConfig {
            threshold: 3,
            ..config
        };
        assert!(detect_incidents(&inside, &config3).incidents.is_empty());
    }

    #[test]
    fn burst_overlapping_windows_merge_but_gaps_split() {
        let config = BurstConfig {
            window_secs: 60,
            threshold: 3,
            min_level: Level::Error,
        };
        // A chain: each hot window shares events with the next, so
        // the whole 120s storm is one incident with peak 3/window.
        let chain: Vec<Event> = [0, 30, 60, 90, 120]
            .iter()
            .enumerate()
            .map(|(i, off)| err(i as u64, 10_000 + off, "svc"))
            .collect();
        let report = detect_incidents(&chain, &config);
        assert_eq!(report.incidents.len(), 1);
        assert_eq!(report.incidents[0].event_count, 5);
        assert_eq!(report.incidents[0].peak_window_count, 3);
        // Two clusters with a quiet gap: two incidents.
        let mut two = chain.clone();
        two.extend(
            [10_000, 10_010, 10_020]
                .iter()
                .enumerate()
                .map(|(i, off)| err(100 + i as u64, 10_000 + off, "svc")),
        );
        let report = detect_incidents(&two, &config);
        assert_eq!(report.incidents.len(), 2);
        assert_eq!(report.incidents[1].event_count, 3);
    }

    #[test]
    fn burst_unknown_time_excluded_and_counted() {
        let events = vec![
            err(1, 0, "a"),
            err(2, -5, "a"),
            err(3, 1_000, "a"),
            ev(4, 0, Level::Info, "a", "fine"),
        ];
        let report = detect_incidents(&events, &BurstConfig::default());
        assert_eq!(report.excluded_unknown_time, 2);
        assert_eq!(report.excluded_below_level, 1);
        assert_eq!(report.considered, 1);
        assert!(report.incidents.is_empty());
    }

    #[test]
    fn burst_invalid_config_reports_reason() {
        let events = vec![err(1, 1_000, "a")];
        let bad_window = BurstConfig {
            window_secs: 0,
            ..BurstConfig::default()
        };
        let report = detect_incidents(&events, &bad_window);
        assert!(report.incidents.is_empty());
        assert!(report.config_error.unwrap().contains("window"));
        let bad_threshold = BurstConfig {
            threshold: 0,
            ..BurstConfig::default()
        };
        assert!(detect_incidents(&events, &bad_threshold)
            .config_error
            .unwrap()
            .contains("threshold"));
    }

    #[test]
    fn burst_threshold_one_and_unsorted_input() {
        let events = vec![err(2, 5_000, "b"), err(1, 1_000, ""), err(3, 9_000, "b")];
        let config = BurstConfig {
            window_secs: 60,
            threshold: 1,
            min_level: Level::Error,
        };
        let report = detect_incidents(&events, &config);
        assert_eq!(report.incidents.len(), 3);
        // Sorted by time despite input order; anonymous labelled.
        assert_eq!(report.incidents[0].event_ids, [1]);
        assert_eq!(report.incidents[0].providers(), ["(unknown)"]);
    }

    // ----- recovery pairing -----

    #[test]
    fn recovery_pairs_same_provider_with_duration() {
        let events = vec![
            err(1, 1_000, "sshd"),
            ev(2, 1_600, Level::Info, "SSHD", "recovered"),
            err(3, 1_100, "cron"),
            ev(4, 1_200, Level::Info, "other", "unrelated"),
        ];
        let report = pair_recoveries(&events, 3_600);
        assert_eq!(report.recovered.len(), 1);
        assert_eq!(report.recovered[0].error_id, 1);
        assert_eq!(report.recovered[0].recovery_id, 2);
        assert_eq!(report.recovered[0].duration_secs, 600);
        assert_eq!(report.unrecovered.len(), 1);
        assert_eq!(report.unrecovered[0].provider, "cron");
        assert_eq!(report.mean_recovery_secs(), Some(600.0));
    }

    #[test]
    fn recovery_is_fifo_and_info_is_consumed() {
        let events = vec![
            err(1, 100, "svc"),
            err(2, 200, "svc"),
            ev(3, 300, Level::Info, "svc", "back"),
        ];
        let report = pair_recoveries(&events, 10_000);
        // One Info recovers the earliest error only.
        assert_eq!(report.recovered.len(), 1);
        assert_eq!(report.recovered[0].error_id, 1);
        assert_eq!(report.unrecovered[0].event_id, 2);
        // A second Info recovers the second error.
        let mut events = events;
        events.push(ev(4, 450, Level::Info, "svc", "back again"));
        let report = pair_recoveries(&events, 10_000);
        assert_eq!(report.recovered.len(), 2);
        assert_eq!(report.recovered[1].duration_secs, 250);
        assert!(report.unrecovered.is_empty());
    }

    #[test]
    fn recovery_horizon_expiry_lets_newer_error_recover() {
        let events = vec![
            err(1, 100, "svc"),
            err(2, 3_000, "svc"),
            ev(3, 3_100, Level::Info, "svc", "back"),
        ];
        let report = pair_recoveries(&events, 1_000);
        assert_eq!(report.recovered.len(), 1);
        assert_eq!(report.recovered[0].error_id, 2);
        assert_eq!(report.unrecovered[0].event_id, 1);
        // Horizon edge is inclusive.
        let edge = vec![err(1, 100, "svc"), ev(2, 1_100, Level::Info, "svc", "back")];
        assert_eq!(pair_recoveries(&edge, 1_000).recovered.len(), 1);
        // Non-positive horizon recovers nothing.
        assert!(pair_recoveries(&edge, 0).recovered.is_empty());
        assert_eq!(pair_recoveries(&edge, 0).unrecovered.len(), 1);
    }

    #[test]
    fn recovery_exclusions_are_counted() {
        let events = vec![
            err(1, 0, "svc"),                            // unknown time
            err(2, 100, ""),                             // no provider
            ev(3, 200, Level::Info, "", "anonymous ok"), // no provider
            ev(4, 300, Level::Warn, "svc", "not a recovery"),
            err(5, 400, "svc"),
            ev(6, 500, Level::Debug, "svc", "not a recovery either"),
        ];
        let report = pair_recoveries(&events, 10_000);
        assert_eq!(report.excluded_unknown_time, 1);
        assert_eq!(report.excluded_no_provider, 2);
        assert_eq!(report.errors_considered, 1);
        assert_eq!(report.infos_considered, 0);
        assert_eq!(report.unrecovered.len(), 1);
        assert_eq!(report.mean_recovery_secs(), None);
    }

    // ----- escalation -----

    #[test]
    fn escalation_pairs_most_recent_warn_and_consumes_it() {
        let events = vec![
            ev(1, 100, Level::Warn, "svc", "slow"),
            ev(2, 200, Level::Warn, "svc", "slower"),
            err(3, 250, "svc"),
            err(4, 260, "svc"),
        ];
        let report = find_escalations(&events, 300);
        assert_eq!(report.escalations.len(), 2);
        assert_eq!(report.escalations[0].warn_id, 2);
        assert_eq!(report.escalations[0].gap_secs, 50);
        assert_eq!(report.escalations[0].warns_in_window, 2);
        // The older warn remains for the next error.
        assert_eq!(report.escalations[1].warn_id, 1);
        assert_eq!(report.escalations[1].warns_in_window, 1);
    }

    #[test]
    fn escalation_window_provider_and_direction() {
        let events = vec![
            ev(1, 100, Level::Warn, "svc", "slow"),
            err(2, 401, "svc"), // 301s later: outside a 300s window
            ev(3, 500, Level::Warn, "other", "slow"),
            err(4, 550, "svc"), // wrong provider's warn
            err(5, 600, "svc"),
            ev(6, 650, Level::Warn, "svc", "after the fact"),
        ];
        let report = find_escalations(&events, 300);
        assert!(report.escalations.is_empty(), "{report:?}");
        // Inclusive edge.
        let edge = vec![ev(1, 100, Level::Warn, "svc", "w"), err(2, 400, "svc")];
        assert_eq!(find_escalations(&edge, 300).escalations.len(), 1);
        assert!(find_escalations(&edge, 0).escalations.is_empty());
    }

    // ----- health -----

    #[test]
    fn health_scoring_formula_is_exposed_and_exact() {
        let now = 101_000_000;
        let mut events: Vec<Event> = (0..5)
            .map(|i| ev(i, now - 1_000 + i as i64, Level::Info, "good", "ok"))
            .collect();
        // bad: 5 infos + 4 errors + 1 critical inside 300s (a
        // burst at the default threshold), last error 100s ago.
        for i in 0..5u64 {
            events.push(ev(10 + i, now - 500 + i as i64, Level::Info, "bad", "ok"));
        }
        for i in 0..4u64 {
            events.push(err(20 + i, now - 104 + i as i64, "bad"));
        }
        events.push(ev(30, now - 100, Level::Critical, "bad", "panic"));
        let report = provider_health(&events, now, &HealthConfig::default());
        assert_eq!(report.providers.len(), 2);
        // Worst first.
        let bad = &report.providers[0];
        assert_eq!(bad.provider, "bad");
        assert_eq!((bad.total, bad.errors, bad.criticals), (10, 5, 1));
        assert_eq!(bad.error_ratio, 0.5);
        assert_eq!(bad.burst_count, 1);
        assert_eq!(bad.last_error_age_secs, Some(100));
        assert_eq!(bad.ratio_penalty, 25.0);
        assert_eq!(bad.critical_penalty, 3.0);
        assert_eq!(bad.burst_penalty, 10.0);
        assert_eq!(bad.recency_penalty, 15.0);
        assert_eq!(bad.score, 47.0);
        assert_eq!(bad.grade, HealthGrade::Poor);
        let good = &report.providers[1];
        assert_eq!(good.score, 100.0);
        assert_eq!(good.grade, HealthGrade::Excellent);
        assert_eq!(good.last_error_age_secs, None);
    }

    #[test]
    fn health_is_deterministic_regardless_of_input_order() {
        let now = 101_000_000;
        let events = vec![
            err(1, now - 10, "alpha"),
            ev(2, now - 20, Level::Info, "alpha", "ok"),
            ev(3, now - 30, Level::Warn, "beta", "hmm"),
            err(4, now - 40, "beta"),
            ev(5, now - 50, Level::Info, "", "anon"),
        ];
        let forward = provider_health(&events, now, &HealthConfig::default());
        let mut reversed = events.clone();
        reversed.reverse();
        let backward = provider_health(&reversed, now, &HealthConfig::default());
        assert_eq!(forward.providers, backward.providers);
        assert!(forward.providers.iter().any(|p| p.provider == "(unknown)"));
    }

    #[test]
    fn health_window_exclusions_counted() {
        let now = 101_000_000;
        let config = HealthConfig {
            window_secs: 3_600,
            ..HealthConfig::default()
        };
        let events = vec![
            ev(1, now - 3_600, Level::Info, "edge-out", "at boundary"),
            ev(2, now - 3_599, Level::Info, "in", "inside"),
            ev(3, now, Level::Info, "in", "at now"),
            ev(4, now + 60, Level::Info, "future", "clock skew"),
            ev(5, 0, Level::Info, "timeless", "no time"),
        ];
        let report = provider_health(&events, now, &config);
        assert_eq!(report.providers.len(), 1);
        assert_eq!(report.providers[0].provider, "in");
        assert_eq!(report.providers[0].total, 2);
        assert_eq!(report.excluded_outside_window, 2);
        assert_eq!(report.excluded_unknown_time, 1);
        // Non-positive window scores nobody but still counts.
        let zero = provider_health(
            &events,
            now,
            &HealthConfig {
                window_secs: 0,
                ..HealthConfig::default()
            },
        );
        assert!(zero.providers.is_empty());
        assert_eq!(zero.excluded_unknown_time, 1);
        assert_eq!(zero.excluded_outside_window, 4);
    }

    #[test]
    fn health_grade_bands_and_recency_tiers() {
        assert_eq!(HealthGrade::from_score(90.0), HealthGrade::Excellent);
        assert_eq!(HealthGrade::from_score(89.9), HealthGrade::Good);
        assert_eq!(HealthGrade::from_score(75.0), HealthGrade::Good);
        assert_eq!(HealthGrade::from_score(55.0), HealthGrade::Fair);
        assert_eq!(HealthGrade::from_score(35.0), HealthGrade::Poor);
        assert_eq!(HealthGrade::from_score(34.9), HealthGrade::Critical);
        let now = 110_000_000;
        // One error two days ago among many infos: recency tier 3.
        let mut events: Vec<Event> = (0..99)
            .map(|i| ev(i, now - 100, Level::Info, "svc", "ok"))
            .collect();
        events.push(err(200, now - 2 * 86_400, "svc"));
        let report = provider_health(&events, now, &HealthConfig::default());
        assert_eq!(report.providers[0].recency_penalty, 3.0);
        assert_eq!(report.providers[0].grade, HealthGrade::Excellent);
    }

    // ----- query language -----

    const NOW: i64 = 1_800_000_000;

    fn query_events_fixture() -> Vec<Event> {
        let mut a = ev(1, NOW - 60, Level::Info, "sshd", "Accepted publickey");
        a.pid = Some(1933);
        let mut b = ev(2, NOW - 120, Level::Error, "sshd", "Failed password");
        b.pid = Some(1934);
        let c = ev(3, NOW - 180, Level::Warn, "kernel", "thermal throttling");
        let mut d = ev(4, NOW - 90_000, Level::Critical, "kernel", "panic: timeout");
        d.source = "dmesg".into();
        vec![a, b, c, d]
    }

    fn ids(view: &CompiledView, events: &[Event]) -> Vec<u64> {
        view.evaluate(events).iter().map(|e| e.id).collect()
    }

    #[test]
    fn query_basic_terms_and_implicit_and() {
        let events = query_events_fixture();
        let view = parse_view_query("provider=sshd level>=error", NOW).unwrap();
        assert_eq!(ids(&view, &events), [2]);
        let view = parse_view_query("provider~=SSH", NOW).unwrap();
        assert_eq!(ids(&view, &events), [1, 2]);
        let view = parse_view_query("source=dmesg", NOW).unwrap();
        assert_eq!(ids(&view, &events), [4]);
        let view = parse_view_query("contains=THERMAL", NOW).unwrap();
        assert_eq!(ids(&view, &events), [3]);
        let view = parse_view_query("contains!=password AND provider=sshd", NOW).unwrap();
        assert_eq!(ids(&view, &events), [1]);
        let view = parse_view_query("level<warn", NOW).unwrap();
        assert_eq!(ids(&view, &events), [1]);
        let view = parse_view_query("level!=info AND provider=kernel", NOW).unwrap();
        assert_eq!(ids(&view, &events), [3, 4]);
    }

    #[test]
    fn query_precedence_not_and_parentheses() {
        let events = query_events_fixture();
        // AND binds tighter than OR.
        let view =
            parse_view_query("provider=sshd OR provider=kernel AND level>=error", NOW).unwrap();
        assert_eq!(ids(&view, &events), [1, 2, 4]);
        assert_eq!(
            view.explain(),
            "(provider = \"sshd\" OR (provider = \"kernel\" AND level >= error))"
        );
        // Parentheses override.
        let view =
            parse_view_query("(provider=sshd OR provider=kernel) AND level>=error", NOW).unwrap();
        assert_eq!(ids(&view, &events), [2, 4]);
        // NOT binds tightest, and negates groups.
        let view = parse_view_query("NOT provider=sshd", NOW).unwrap();
        assert_eq!(ids(&view, &events), [3, 4]);
        let view = parse_view_query("NOT (provider=sshd OR level=warn)", NOW).unwrap();
        assert_eq!(ids(&view, &events), [4]);
        assert_eq!(
            view.explain(),
            "(NOT (provider = \"sshd\" OR level = warn))"
        );
        // Keywords/fields are case-insensitive.
        let view = parse_view_query("Provider=sshd aNd Level>=Error", NOW).unwrap();
        assert_eq!(ids(&view, &events), [2]);
    }

    #[test]
    fn query_quoted_values_and_pid() {
        let events = query_events_fixture();
        let view = parse_view_query(r#"contains="failed password""#, NOW).unwrap();
        assert_eq!(ids(&view, &events), [2]);
        // A quoted keyword is a value, not an operator.
        let view = parse_view_query(r#"contains="AND""#, NOW).unwrap();
        assert!(ids(&view, &events).is_empty());
        let view = parse_view_query("pid=1933", NOW).unwrap();
        assert_eq!(ids(&view, &events), [1]);
        let view = parse_view_query("pid>=1933", NOW).unwrap();
        assert_eq!(ids(&view, &events), [1, 2]);
        // No-pid events match no pid predicate, even !=.
        let view = parse_view_query("pid!=1933", NOW).unwrap();
        assert_eq!(ids(&view, &events), [2]);
    }

    #[test]
    fn query_last_window_boundaries() {
        let events = vec![
            ev(1, NOW, Level::Info, "a", "now"),
            ev(2, NOW - 86_399, Level::Info, "a", "inside"),
            ev(3, NOW - 86_400, Level::Info, "a", "at boundary, excluded"),
            ev(4, NOW + 1, Level::Info, "a", "future"),
            ev(5, 0, Level::Info, "a", "unknown time"),
        ];
        let view = parse_view_query("last=24h", NOW).unwrap();
        assert_eq!(ids(&view, &events), [1, 2]);
        assert_eq!(
            view.explain(),
            format!("last 1d (sort_key > {} and <= {NOW})", NOW - 86_400)
        );
        let view = parse_view_query("last=7d AND level>=warn", NOW).unwrap();
        assert!(ids(&view, &events).is_empty());
        assert_eq!(format_duration(604_800), "1w");
        assert_eq!(format_duration(90), "90s");
    }

    #[test]
    fn query_evaluate_preserves_input_order() {
        let mut events = query_events_fixture();
        events.reverse();
        let view = parse_view_query("level>=warn", NOW).unwrap();
        assert_eq!(ids(&view, &events), [4, 3, 2]);
    }

    #[test]
    fn query_parse_errors_are_precise() {
        // Unknown field: position of the field, known fields listed.
        let err = parse_view_query("host=web1", NOW).unwrap_err();
        assert_eq!(err.position, 0);
        assert!(err.message.contains("unknown field"), "{err}");
        assert!(err.message.contains("provider"), "{err}");
        // Unknown level at the value position.
        let err = parse_view_query("level>=severe", NOW).unwrap_err();
        assert_eq!(err.position, 7);
        assert!(err.message.contains("unknown level"), "{err}");
        // Operator not allowed for the field.
        let err = parse_view_query("contains~=x", NOW).unwrap_err();
        assert_eq!(err.position, 8);
        assert!(err.message.contains("not allowed"), "{err}");
        let err = parse_view_query("last>=24h", NOW).unwrap_err();
        assert!(err.message.contains("not allowed"), "{err}");
        // Missing value / operator.
        assert!(parse_view_query("provider=", NOW)
            .unwrap_err()
            .message
            .contains("expected a value"));
        assert!(parse_view_query("provider", NOW)
            .unwrap_err()
            .message
            .contains("expected an operator"));
        // A keyword cannot be a bare value.
        assert!(parse_view_query("provider=AND", NOW).is_err());
        // Unbalanced and trailing input.
        let err = parse_view_query("(provider=sshd", NOW).unwrap_err();
        assert_eq!(err.position, 0);
        assert!(err.message.contains("unbalanced"), "{err}");
        let err = parse_view_query("provider=sshd)", NOW).unwrap_err();
        assert!(err.message.contains("trailing"), "{err}");
        // Empty query and lone operator characters.
        assert!(parse_view_query("   ", NOW)
            .unwrap_err()
            .message
            .contains("empty"));
        assert!(parse_view_query("provider!sshd", NOW).is_err());
        assert!(parse_view_query("AND provider=sshd", NOW).is_err());
        // Unterminated quote points at the opening quote.
        let err = parse_view_query(r#"contains="oops"#, NOW).unwrap_err();
        assert_eq!(err.position, 9);
        assert!(err.message.contains("unterminated"), "{err}");
        // Bad pid.
        assert!(parse_view_query("pid=abc", NOW)
            .unwrap_err()
            .message
            .contains("pid"));
    }

    #[test]
    fn query_duration_validation() {
        for (text, needle) in [
            ("last=24", "needs a unit"),
            ("last=0h", "positive"),
            ("last=3y", "unknown duration unit"),
            ("last=h", "does not start with a number"),
            ("last=9999w", "10-year"),
        ] {
            let err = parse_view_query(text, NOW).unwrap_err();
            assert!(err.message.contains(needle), "{text}: {err}");
        }
        for text in ["last=30s", "last=15m", "last=24h", "last=7d", "last=2w"] {
            assert!(parse_view_query(text, NOW).is_ok(), "{text}");
        }
    }

    #[test]
    fn query_depth_and_length_caps() {
        let deep = format!("{}provider=sshd", "NOT ".repeat(MAX_QUERY_DEPTH + 5));
        let err = parse_view_query(&deep, NOW).unwrap_err();
        assert!(err.message.contains("nested deeper"), "{err}");
        let long = format!("contains={}", "x".repeat(MAX_QUERY_LEN));
        assert!(parse_view_query(&long, NOW)
            .unwrap_err()
            .message
            .contains("exceeds"));
        // Reasonable nesting still parses.
        assert!(parse_view_query("NOT NOT (provider=sshd)", NOW).is_ok());
    }

    // ----- combined plan -----

    #[test]
    fn plan_combines_analyses_and_summarises() {
        let now = 102_000_000;
        let mut events: Vec<Event> = (0..6)
            .map(|i| err(i, now - 600 + i as i64 * 10, "svc"))
            .collect();
        events.push(ev(10, now - 60, Level::Info, "svc", "recovered"));
        events.push(ev(11, now - 700, Level::Warn, "svc", "getting slow"));
        let plan = plan_correlation(&events, now, &CorrelationConfig::default());
        assert_eq!(plan.bursts.incidents.len(), 1);
        assert_eq!(plan.recoveries.recovered.len(), 1);
        assert_eq!(plan.recoveries.unrecovered.len(), 5);
        assert_eq!(plan.escalations.escalations.len(), 1);
        assert_eq!(plan.health.providers.len(), 1);
        let summary = plan.summary_text();
        assert!(summary.contains("1 burst incident(s)"), "{summary}");
        assert!(summary.contains("svc"), "{summary}");
        // Empty input is an honest empty plan, not a panic.
        let empty = plan_correlation(&[], now, &CorrelationConfig::default());
        assert!(empty.bursts.incidents.is_empty());
        assert!(empty.health.providers.is_empty());
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    fn ev(id: u64, key: i64, level: Level, provider: &str, message: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: if key > 0 && key < 40_000_000 {
                key + 100_000_000
            } else {
                key
            },
            level,
            source: "journal".into(),
            provider: provider.into(),
            pid: None,
            message: message.into(),
            raw: message.into(),
        }
    }

    #[test]
    fn escalation_gradual_expiry_stays_correct() {
        // Warns expire one by one between errors (the old
        // drain(..expired) shape); pairing must stay exact.
        let mut events = Vec::new();
        for i in 0..100i64 {
            events.push(ev(
                i as u64 * 2,
                1_000 + i * 100,
                Level::Warn,
                "svc",
                "slow",
            ));
            events.push(ev(
                i as u64 * 2 + 1,
                1_050 + i * 100,
                Level::Error,
                "svc",
                "boom",
            ));
        }
        let report = find_escalations(&events, 60);
        assert_eq!(report.escalations.len(), 100);
        assert!(report.escalations.iter().all(|e| e.gap_secs == 50));
    }

    #[test]
    fn invalid_configs_surface() {
        let events = vec![ev(1, 1_000, Level::Error, "svc", "boom")];
        assert!(pair_recoveries(&events, 0).config_error.is_some());
        assert!(pair_recoveries(&events, 60).config_error.is_none());
        assert!(find_escalations(&events, -1).config_error.is_some());
        let health = provider_health(
            &events,
            100_002_000,
            &HealthConfig {
                window_secs: 0,
                ..HealthConfig::default()
            },
        );
        assert!(health.config_error.is_some());
        let health = provider_health(
            &events,
            100_002_000,
            &HealthConfig {
                burst: BurstConfig {
                    window_secs: 0,
                    ..BurstConfig::default()
                },
                ..HealthConfig::default()
            },
        );
        assert!(health.config_error.unwrap().contains("burst"));
        let config = CorrelationConfig {
            recovery_horizon_secs: 0,
            ..CorrelationConfig::default()
        };
        assert!(config.validate().unwrap().contains("recovery"));
        let plan = plan_correlation(&events, 100_002_000, &config);
        assert!(
            plan.summary_text().contains("config error"),
            "{}",
            plan.summary_text()
        );
    }

    #[test]
    fn provider_canonical_key_and_health_burst_dedupe() {
        // Same provider spelled three ways: one health entry,
        // one incident provider count, burst counted once.
        let now = 101_000_000;
        let spellings = ["SSHD", " sshd ", "sshd", "Sshd", "SSHD "];
        let events: Vec<Event> = spellings
            .iter()
            .enumerate()
            .map(|(i, p)| ev(i as u64, now - 100 + i as i64, Level::Error, p, "boom"))
            .collect();
        let incidents = detect_incidents(&events, &BurstConfig::default());
        assert_eq!(incidents.incidents.len(), 1);
        assert_eq!(incidents.incidents[0].provider_counts.len(), 1);
        assert_eq!(incidents.incidents[0].provider_counts[0].1, 5);
        let health = provider_health(&events, now, &HealthConfig::default());
        assert_eq!(health.providers.len(), 1);
        assert_eq!(health.providers[0].total, 5);
        assert_eq!(health.providers[0].burst_count, 1);
    }

    #[test]
    fn unrecovered_message_redacted_capped_sanitized() {
        let msg = format!("login password=hunter2 \u{1b}[31m {}", "x".repeat(5_000));
        let events = vec![ev(1, 1_000, Level::Error, "svc", &msg)];
        let report = pair_recoveries(&events, 3_600);
        let m = &report.unrecovered[0].message;
        assert!(!m.contains("hunter2"), "{m}");
        assert!(!m.contains('\u{1b}'), "{m:?}");
        assert!(m.chars().count() <= 300);
    }

    #[test]
    fn absurd_sort_key_is_unknown_time() {
        let events = vec![
            ev(1, i64::MAX, Level::Error, "svc", "boom"),
            ev(2, -1, Level::Error, "svc", "boom"),
        ];
        let report = detect_incidents(&events, &BurstConfig::default());
        assert_eq!(report.excluded_unknown_time, 2);
        assert_eq!(report.considered, 0);
    }

    #[test]
    fn query_contains_ascii_ci_and_term_cap() {
        let events = vec![
            ev(1, 1_000, Level::Info, "SSHD", "Accepted PublicKey"),
            ev(2, 1_001, Level::Info, "cron", "job done"),
        ];
        let view = parse_view_query("contains=PUBLICKEY", 2_000).unwrap();
        assert_eq!(view.evaluate(&events).len(), 1);
        assert!(view.matches(&events[0]) && !view.matches(&events[1]));
        let view = parse_view_query("provider~=SSH", 2_000).unwrap();
        assert_eq!(view.evaluate(&events).len(), 1);
        // Flat OR chain: term cap bounds tree depth.
        let ok = vec!["provider=sshd"; MAX_QUERY_TERMS].join(" OR ");
        assert!(parse_view_query(&ok, 2_000).is_ok());
        let too_many = vec!["provider=sshd"; MAX_QUERY_TERMS + 1].join(" OR ");
        let err = parse_view_query(&too_many, 2_000).unwrap_err();
        assert!(err.message.contains("terms"), "{err}");
    }

    #[test]
    fn quote_value_escapes_controls_and_roundtrips() {
        let view = parse_view_query("contains=\"a\\u{1b}b\\u{202e}c\\r\"", 2_000).unwrap();
        let explained = view.explain();
        assert!(!explained.contains('\u{1b}'), "{explained:?}");
        assert!(!explained.contains('\u{202e}'), "{explained:?}");
        assert!(!explained.contains('\r'), "{explained:?}");
        assert!(explained.contains("\\u{1b}"), "{explained}");
        // explain() output parses back to the same query.
        let reparsed = parse_view_query(&explained, 2_000).unwrap();
        assert_eq!(reparsed.expr, view.expr);
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    fn ev(id: u64, key: i64, level: Level, provider: &str, message: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: if key > 0 && key < 40_000_000 {
                key + 100_000_000
            } else {
                key
            },
            level,
            source: "journal".into(),
            provider: provider.into(),
            pid: None,
            message: message.into(),
            raw: message.into(),
        }
    }

    #[test]
    fn escalation_same_time_warn_does_not_block_earlier_warn() {
        // Warns at t-100 and at the error's own timestamp: the
        // same-time warn is ambiguous, the earlier one is not.
        let events = vec![
            ev(1, 1_000, Level::Warn, "svc", "slow"),
            ev(2, 1_100, Level::Warn, "svc", "slower"),
            ev(3, 1_100, Level::Error, "svc", "boom"),
            ev(4, 1_150, Level::Error, "svc", "boom again"),
        ];
        let report = find_escalations(&events, 300);
        assert_eq!(report.escalations.len(), 2, "{report:?}");
        assert_eq!(report.escalations[0].warn_id, 1);
        assert_eq!(report.escalations[0].gap_secs, 100);
        assert_eq!(report.escalations[0].warns_in_window, 1);
        // The same-time warn remains for the later error.
        assert_eq!(report.escalations[1].warn_id, 2);
        assert_eq!(report.escalations[1].gap_secs, 50);
    }

    #[test]
    fn burst_invalid_config_still_accounts_for_every_event() {
        let events = vec![
            ev(1, 1_000, Level::Error, "svc", "boom"),
            ev(2, 0, Level::Error, "svc", "timeless"),
            ev(3, 1_000, Level::Info, "svc", "ok"),
        ];
        let report = detect_incidents(
            &events,
            &BurstConfig {
                window_secs: 0,
                ..BurstConfig::default()
            },
        );
        assert!(report.config_error.is_some());
        assert!(report.incidents.is_empty());
        assert_eq!(
            report.considered
                + report.excluded_unknown_time
                + report.excluded_below_level
                + report.dropped_events,
            events.len()
        );
    }

    #[test]
    fn long_provider_case_and_whitespace_spellings_are_one_provider() {
        let a = format!("{} tail", "A".repeat(1_100));
        let b = format!("{}  tail", "a".repeat(1_100));
        assert_eq!(provider_key(&a), provider_key(&b));
        assert_eq!(provider_display(&a).len(), provider_display(&b).len());
        // Invisible-char placement still distinguishes.
        assert_ne!(provider_key("a\u{200b}bc"), provider_key("ab\u{200b}c"));
    }

    #[test]
    fn colliding_provider_displays_are_disambiguated() {
        // Both redact to `password=<redacted>`; rows must not
        // present two providers under one name.
        let now = 101_000_000;
        let events = vec![
            ev(1, now - 10, Level::Error, "password=alpha", "boom"),
            ev(2, now - 9, Level::Error, "password=bravo", "boom"),
            ev(3, now - 8, Level::Error, "password=alpha", "boom"),
            ev(4, now - 7, Level::Error, "password=bravo", "boom"),
            ev(5, now - 6, Level::Error, "password=alpha", "boom"),
        ];
        let bursts = detect_incidents(&events, &BurstConfig::default());
        let names: Vec<&str> = bursts.incidents[0].providers();
        assert_eq!(names.len(), 2);
        assert_ne!(names[0], names[1], "{names:?}");
        assert!(names
            .iter()
            .all(|n| !n.contains("alpha") && !n.contains("bravo")));
        let health = provider_health(&events, now, &HealthConfig::default());
        assert_eq!(health.providers.len(), 2);
        assert_ne!(health.providers[0].provider, health.providers[1].provider);
        let recovery = pair_recoveries(&events, 3_600);
        let mut providers: Vec<&str> = recovery
            .unrecovered
            .iter()
            .map(|r| r.provider.as_str())
            .collect();
        providers.sort_unstable();
        providers.dedup();
        assert_eq!(providers.len(), 2, "{providers:?}");
    }

    #[test]
    fn query_blank_provider_value_is_an_error_not_match_all() {
        assert!(parse_view_query("provider~=\"   \"", 1_800_000_000).is_err());
        assert!(parse_view_query("provider=\"   \"", 1_800_000_000).is_err());
        assert!(parse_view_query("source!=\"\u{200b}\"", 1_800_000_000).is_err());
        // Unknown-field errors do not echo the field text.
        let err = parse_view_query("hunter2secret=x", 1_800_000_000).unwrap_err();
        assert!(!err.message.contains("hunter2secret"), "{err}");
        assert!(!format!("{err:?}").contains("hunter2secret"));
    }

    #[test]
    fn query_unicode_contains_agrees_between_evaluate_and_matches() {
        let events = vec![ev(1, 1_000, Level::Info, "Ärger", "boom")];
        let view = parse_view_query("provider~=ÄRG", 1_800_000_000).unwrap();
        assert!(view.matches(&events[0]));
        assert_eq!(view.evaluate(&events).len(), 1);
        let view = parse_view_query("last=24H", 1_800_000_000).unwrap();
        assert_eq!(view.explain(), view.explain());
    }

    #[test]
    fn debug_never_prints_query_or_provider_secrets() {
        let view = parse_view_query("contains=hunter2secret", 1_800_000_000).unwrap();
        let dbg = format!("{view:?} {:?} {:?}", view.expr, view.expr.clone());
        assert!(!dbg.contains("hunter2secret"), "{dbg}");
        let events = vec![ev(1, 1_000, Level::Error, "password=hunter2secret", "boom")];
        let plan = plan_correlation(&events, 100_002_000, &CorrelationConfig::default());
        let dbg = format!("{plan:?}");
        assert!(!dbg.contains("hunter2secret"), "{dbg}");
        assert!(!plan.summary_text().contains("hunter2secret"));
    }

    #[test]
    fn evaluate_report_discloses_the_cap() {
        let events: Vec<Event> = (0..200_001u64)
            .map(|i| ev(i, 1_000, Level::Info, "svc", "ok"))
            .collect();
        let view = parse_view_query("provider=svc", 1_800_000_000).unwrap();
        let report = view.evaluate_report(&events);
        assert_eq!(report.considered, 200_000);
        assert_eq!(report.dropped_events, 1);
        assert!(report.truncated);
        assert_eq!(report.matches.len(), 200_000);
        assert!(!format!("{report:?}").contains("svc"));
    }

    #[test]
    fn plan_propagates_cap_drop_to_sub_reports() {
        let events: Vec<Event> = (0..200_001u64)
            .map(|i| ev(i, 1_000, Level::Error, "svc", "boom"))
            .collect();
        let plan = plan_correlation(&events, 100_002_000, &CorrelationConfig::default());
        assert_eq!(plan.dropped_events, 1);
        assert_eq!(plan.bursts.dropped_events, 1);
        assert_eq!(plan.recoveries.dropped_events, 1);
        assert_eq!(plan.escalations.dropped_events, 1);
        assert_eq!(plan.health.dropped_events, 1);
    }

    #[test]
    fn health_grade_nan_is_critical() {
        assert_eq!(HealthGrade::from_score(f64::NAN), HealthGrade::Critical);
    }
}

#[cfg(test)]
mod mustfix_tests {
    use super::*;

    fn ev() -> Event {
        Event {
            id: 1,
            time: String::new(),
            sort_key: 100_000_000,
            level: Level::Info,
            source: "journal".into(),
            provider: "sshd".into(),
            pid: None,
            message: "hello world".into(),
            raw: "hello world".into(),
        }
    }

    #[test]
    fn blank_view_terms_fail_closed() {
        let e = ev();
        for value in ["", " ", "  \t ", "\u{200b}", "\u{1b}"] {
            for op in [TextOp::Eq, TextOp::Ne, TextOp::Contains] {
                assert!(
                    !ViewTerm::Provider {
                        op,
                        value: value.into()
                    }
                    .matches(&e, 100_000_000),
                    "provider {op:?} {value:?}"
                );
                assert!(
                    !ViewTerm::Source {
                        op,
                        value: value.into()
                    }
                    .matches(&e, 100_000_000),
                    "source {op:?} {value:?}"
                );
            }
            for negated in [false, true] {
                assert!(
                    !ViewTerm::Contains {
                        value: value.into(),
                        negated
                    }
                    .matches(&e, 100_000_000),
                    "contains negated={negated} {value:?}"
                );
            }
            // Compiled evaluation (evaluate_report) agrees.
            let view = CompiledView {
                expr: ViewExpr::Term(ViewTerm::Contains {
                    value: value.into(),
                    negated: true,
                }),
                now_key: 100_000_000,
                source_text: String::new(),
            };
            assert!(view.evaluate(std::slice::from_ref(&e)).is_empty());
            let view = CompiledView {
                expr: ViewExpr::Term(ViewTerm::Provider {
                    op: TextOp::Ne,
                    value: value.into(),
                }),
                now_key: 100_000_000,
                source_text: String::new(),
            };
            assert!(view.evaluate(std::slice::from_ref(&e)).is_empty());
        }
        // Parser rejects blank contains like blank provider.
        assert!(parse_view_query("contains=\" \"", 100_000_000).is_err());
        assert!(parse_view_query("contains!=\"\"", 100_000_000).is_err());
        // Non-blank terms still match.
        assert!(ViewTerm::Contains {
            value: "hello".into(),
            negated: false
        }
        .matches(&e, 100_000_000));
    }

    #[test]
    fn blank_term_not_composition_never_match_all() {
        // A blank term is invalid, not false: NOT (and any
        // composition that would invert or bypass it) must not
        // widen the view to match-all. The whole expression
        // containing a blank term matches nothing.
        let e = ev();
        let blank = || {
            ViewExpr::Term(ViewTerm::Contains {
                value: " ".into(),
                negated: false,
            })
        };
        let blank_provider_ne = || {
            ViewExpr::Term(ViewTerm::Provider {
                op: TextOp::Ne,
                value: String::new(),
            })
        };
        let matching = || {
            ViewExpr::Term(ViewTerm::Contains {
                value: "hello".into(),
                negated: false,
            })
        };
        let absent = || {
            ViewExpr::Term(ViewTerm::Contains {
                value: "absent".into(),
                negated: false,
            })
        };
        let not = |x: ViewExpr| ViewExpr::Not(Box::new(x));
        let and = |a: ViewExpr, b: ViewExpr| ViewExpr::And(Box::new(a), Box::new(b));
        let or = |a: ViewExpr, b: ViewExpr| ViewExpr::Or(Box::new(a), Box::new(b));
        for (label, expr) in [
            ("NOT blank", not(blank())),
            ("NOT blank provider!=", not(blank_provider_ne())),
            ("NOT NOT blank", not(not(blank()))),
            ("NOT (blank AND matching)", not(and(blank(), matching()))),
            ("NOT (matching AND blank)", not(and(matching(), blank()))),
            ("NOT (blank OR absent)", not(or(blank(), absent()))),
            ("matching OR NOT blank", or(matching(), not(blank()))),
            ("NOT blank OR matching", or(not(blank()), matching())),
            ("matching AND NOT blank", and(matching(), not(blank()))),
            // Poison regardless of a deciding sibling / order.
            ("matching OR blank", or(matching(), blank())),
            ("blank OR matching", or(blank(), matching())),
        ] {
            assert!(!expr.matches(&e, 100_000_000), "{label} must not match");
            let view = CompiledView {
                expr,
                now_key: 100_000_000,
                source_text: String::new(),
            };
            assert!(
                view.evaluate(std::slice::from_ref(&e)).is_empty(),
                "compiled {label} must not match"
            );
        }
        // Non-blank composition is unaffected.
        assert!(not(absent()).matches(&e, 100_000_000));
        assert!(or(matching(), absent()).matches(&e, 100_000_000));
        assert!(and(matching(), not(absent())).matches(&e, 100_000_000));
        assert!(!not(matching()).matches(&e, 100_000_000));
    }
}

#[cfg(test)]
mod overnight1228_tests {
    use super::*;

    fn ev(id: u64, key: i64, level: Level, provider: String) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: key + 100_000_000,
            level,
            source: "journal".into(),
            provider,
            pid: None,
            message: "boom".into(),
            raw: String::new(),
        }
    }

    #[test]
    fn display_collision_tracking_first_key_and_flag() {
        let mut map = DisplayCollisions::new();
        note_display_key(&mut map, "svc", "svc");
        note_display_key(&mut map, "svc", "svc");
        assert!(!display_collides(&map, "svc"));
        note_display_key(&mut map, "svc", "other");
        assert!(display_collides(&map, "svc"));
        assert!(!display_collides(&map, "absent"));
        // Only first key + flag are retained, however many follow.
        for i in 0..10_000 {
            note_display_key(&mut map, "svc", &format!("k{i}"));
        }
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn many_redacted_colliding_providers_stay_distinct() {
        // Every provider redacts to the same display; the
        // collision bookkeeping must not scan all prior keys
        // per row, and rows must stay distinguishable.
        let n = 20_000u64;
        let events: Vec<Event> = (0..n)
            .map(|i| {
                ev(
                    i,
                    1_000 + i as i64,
                    Level::Error,
                    format!("password=secret{i}"),
                )
            })
            .collect();
        let report = pair_recoveries(&events, 3_600);
        assert_eq!(report.unrecovered.len(), n as usize);
        let mut displays: Vec<&str> = report
            .unrecovered
            .iter()
            .map(|r| r.provider.as_str())
            .collect();
        assert!(displays.iter().all(|d| d.starts_with("password=")));
        assert!(displays.iter().all(|d| !d.contains("secret")));
        displays.sort_unstable();
        displays.dedup();
        assert_eq!(displays.len(), n as usize);
    }
}
