//! Event correlation: fingerprinting, burst detection, timeline
//! buckets and fixed-offset time formatting.
//!
//! Pure analysis over already-loaded events. Timestamps use each
//! event's `sort_key` (epoch seconds when the source provided one);
//! events without a plausible epoch are counted but excluded from
//! time-window math, and the report says how many. Fixed-offset
//! formatting is not a timezone database: no DST rules are modelled,
//! so callers must label the offset they pass.

use std::collections::BTreeMap;

use crate::{civil_from_days, Event, Level};

/// Hard cap on fingerprint length, in bytes.
const MAX_FINGERPRINT: usize = 512;

/// Longest prefix of `s` of at most `max` bytes that ends on a
/// char boundary.
fn truncate_to(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Normalise a message into a fingerprint template: numbers, hex
/// blobs, UUIDs, IPs and paths collapse to placeholders so the same
/// recurring failure groups together despite varying details.
/// Output is capped at [`MAX_FINGERPRINT`] bytes.
pub fn fingerprint(message: &str) -> String {
    let mut out = String::with_capacity(message.len().min(MAX_FINGERPRINT));
    for token in message.split_whitespace().take(128) {
        if out.len() >= MAX_FINGERPRINT {
            break;
        }
        let separator = usize::from(!out.is_empty());
        let remaining = MAX_FINGERPRINT - out.len() - separator;
        if remaining == 0 {
            break;
        }
        // Enforce the cap during token processing, not just on
        // the output: a single huge token is truncated to a
        // bounded prefix before fingerprint_token allocates /
        // scans it, and the resulting piece is truncated to the
        // remaining budget (placeholders like `<n>` can expand).
        let piece = fingerprint_token(truncate_to(token, MAX_FINGERPRINT));
        if separator == 1 {
            out.push(' ');
        }
        out.push_str(truncate_to(&piece, remaining));
    }
    debug_assert!(out.len() <= MAX_FINGERPRINT);
    out
}

fn fingerprint_token(token: &str) -> String {
    let core = token.trim_matches(|c: char| matches!(c, ',' | ';' | ':' | '(' | ')' | '[' | ']'));
    let lower = core.to_ascii_lowercase();
    // UUID
    if core.len() == 36
        && core.chars().filter(|c| *c == '-').count() == 4
        && core.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        return "<uuid>".into();
    }
    // IPv4 (optionally :port)
    let ip_part = core.split(':').next().unwrap_or(core);
    let octets: Vec<&str> = ip_part.split('.').collect();
    if octets.len() == 4
        && octets
            .iter()
            .all(|o| !o.is_empty() && o.len() <= 3 && o.chars().all(|c| c.is_ascii_digit()))
    {
        return "<ip>".into();
    }
    if core.starts_with('/') && core.len() > 1 {
        return "<path>".into();
    }
    if lower.starts_with("0x")
        && lower.len() > 2
        && lower[2..].chars().all(|c| c.is_ascii_hexdigit())
    {
        return "<hex>".into();
    }
    // key=value keeps the key, collapses the value. Sensitive
    // keys collapse regardless of charset: password=hunter2 /
    // token=abc123 previously leaked most of the secret into
    // exported fingerprints.
    if let Some((k, v)) = core.split_once('=') {
        let kl = k.to_ascii_lowercase();
        let sensitive = [
            "password",
            "passwd",
            "pwd",
            "token",
            "secret",
            "api_key",
            "apikey",
            "auth",
            "credential",
            "session",
            "cookie",
            "private",
            "key",
        ]
        .iter()
        .any(|s| kl.contains(s));
        if sensitive && !v.is_empty() {
            return format!("{k}=<redacted>");
        }
        if !v.is_empty()
            && v.chars()
                .all(|c| c.is_ascii_digit() || (c.is_ascii_hexdigit() && v.len() >= 8))
        {
            return format!("{k}=<n>");
        }
        // Long opaque values collapse too.
        if v.len() >= 24 && !v.contains(char::is_whitespace) {
            return format!("{k}=<opaque>");
        }
    }
    // Bare long opaque token (no key=): collapse.
    if core.len() >= 32
        && core
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '/' | '='))
        && core.chars().any(|c| c.is_ascii_digit())
        && core.chars().any(|c| c.is_ascii_alphabetic())
    {
        return "<opaque>".into();
    }
    // Replace digit runs inside the token.
    let mut out = String::with_capacity(core.len());
    let mut in_digits = false;
    for c in core.chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                out.push_str("<n>");
                in_digits = true;
            }
        } else {
            out.push(c);
            in_digits = false;
        }
    }
    out.to_ascii_lowercase()
}

#[derive(Clone, Debug, PartialEq)]
pub struct EventGroup {
    pub fingerprint: String,
    pub provider: String,
    pub count: usize,
    pub max_level: Level,
    pub first_seen: Option<i64>,
    pub last_seen: Option<i64>,
    pub example: String,
}

impl EventGroup {
    pub fn span_secs(&self) -> Option<i64> {
        match (self.first_seen, self.last_seen) {
            (Some(a), Some(b)) => Some(b.saturating_sub(a)),
            _ => None,
        }
    }
    /// Events per hour over the observed span; `None` for a single
    /// instant (a rate would be invented).
    pub fn per_hour(&self) -> Option<f64> {
        let span = self.span_secs()?;
        (span > 0).then(|| self.count as f64 * 3600.0 / span as f64)
    }
}

fn plausible_epoch(sort_key: i64) -> Option<i64> {
    // 2000-01-01 .. 2100-01-01; load-index/monotonic keys fall out.
    (946_684_800..4_102_444_800)
        .contains(&sort_key)
        .then_some(sort_key)
}

/// Group events by (provider, fingerprint), most frequent first
/// (ties: more severe, then fingerprint for determinism).
pub fn group_events(events: &[Event]) -> Vec<EventGroup> {
    let mut map: BTreeMap<(String, String), EventGroup> = BTreeMap::new();
    for e in events.iter().take(200_000) {
        let fp = fingerprint(&e.message);
        let key = (e.provider.clone(), fp.clone());
        let g = map.entry(key).or_insert_with(|| EventGroup {
            fingerprint: fp,
            provider: e.provider.clone(),
            count: 0,
            max_level: e.level,
            first_seen: None,
            last_seen: None,
            // Example is exported in summaries: sanitized + capped,
            // never raw control/bidi/secret-bearing text verbatim.
            example: crate::sanitize_log_text(&fingerprint(&e.message), 300),
        });
        g.count += 1;
        g.max_level = g.max_level.max(e.level);
        if let Some(t) = plausible_epoch(e.sort_key) {
            g.first_seen = Some(g.first_seen.map_or(t, |f| f.min(t)));
            g.last_seen = Some(g.last_seen.map_or(t, |l| l.max(t)));
        }
    }
    let mut out: Vec<EventGroup> = map.into_values().collect();
    out.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.max_level.cmp(&a.max_level))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Burst {
    pub start: i64,
    pub end: i64,
    pub count: usize,
    pub peak_level: Level,
}

/// Detect bursts: maximal windows of `window_secs` holding at least
/// `min_count` events at `min_level` or above. Overlapping windows
/// merge. Only epoch-timestamped events participate.
pub fn detect_bursts(
    events: &[Event],
    window_secs: i64,
    min_count: usize,
    min_level: Level,
) -> Vec<Burst> {
    if window_secs <= 0 || min_count == 0 {
        return Vec::new();
    }
    let mut points: Vec<(i64, Level)> = events
        .iter()
        .filter(|e| e.level >= min_level)
        .filter_map(|e| plausible_epoch(e.sort_key).map(|t| (t, e.level)))
        .collect();
    points.sort_by_key(|(t, _)| *t);
    let mut bursts: Vec<Burst> = Vec::new();
    let mut i = 0;
    // Two-pointer: j only moves forward. Rescanning j from i per
    // point was O(n^2) when min_count exceeded the window size.
    let mut j = 0usize;
    while i < points.len() {
        if j < i {
            j = i;
        }
        while j + 1 < points.len() && points[j + 1].0 - points[i].0 <= window_secs {
            j += 1;
        }
        if j + 1 - i >= min_count {
            // Grow the burst while the next point keeps a dense window.
            let mut end_idx = j;
            while end_idx + 1 < points.len()
                && points[end_idx + 1].0 - points[end_idx + 1 - (min_count - 1)].0 <= window_secs
            {
                end_idx += 1;
            }
            bursts.push(Burst {
                start: points[i].0,
                end: points[end_idx].0,
                count: end_idx + 1 - i,
                peak_level: points[i..=end_idx]
                    .iter()
                    .map(|(_, l)| *l)
                    .max()
                    .unwrap_or(min_level),
            });
            i = end_idx + 1;
        } else {
            i += 1;
        }
    }
    bursts
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineBucket {
    pub start: i64,
    pub counts: [usize; 5],
}

impl TimelineBucket {
    pub fn total(&self) -> usize {
        self.counts.iter().sum()
    }
    pub fn errors(&self) -> usize {
        self.counts[Level::Error as usize] + self.counts[Level::Critical as usize]
    }
}

/// Bucket epoch-timestamped events into fixed-width timeline cells
/// aligned to the epoch. Returns (buckets, untimestamped_count).
pub fn timeline(events: &[Event], bucket_secs: i64) -> (Vec<TimelineBucket>, usize) {
    if bucket_secs <= 0 {
        return (Vec::new(), events.len());
    }
    let mut map: BTreeMap<i64, [usize; 5]> = BTreeMap::new();
    let mut untimestamped = 0usize;
    for e in events.iter().take(200_000) {
        match plausible_epoch(e.sort_key) {
            Some(t) => {
                let start = t.div_euclid(bucket_secs) * bucket_secs;
                if map.len() < 10_000 || map.contains_key(&start) {
                    map.entry(start).or_default()[e.level as usize] += 1;
                }
            }
            None => untimestamped += 1,
        }
    }
    (
        map.into_iter()
            .map(|(start, counts)| TimelineBucket { start, counts })
            .collect(),
        untimestamped,
    )
}

#[derive(Clone, Debug, PartialEq)]
pub struct CorrelationReport {
    pub total: usize,
    pub untimestamped: usize,
    pub groups: Vec<EventGroup>,
    pub bursts: Vec<Burst>,
    pub provider_counts: Vec<(String, usize, usize)>, // (provider, total, errors+)
}

pub fn correlate(events: &[Event]) -> CorrelationReport {
    let groups = group_events(events);
    let bursts = detect_bursts(events, 300, 10, Level::Warn);
    let mut providers: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for e in events {
        let entry = providers.entry(e.provider.clone()).or_default();
        entry.0 += 1;
        if e.level >= Level::Error {
            entry.1 += 1;
        }
    }
    let mut provider_counts: Vec<(String, usize, usize)> = providers
        .into_iter()
        .map(|(p, (t, err))| (p, t, err))
        .collect();
    provider_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    CorrelationReport {
        total: events.len(),
        untimestamped: events
            .iter()
            .filter(|e| plausible_epoch(e.sort_key).is_none())
            .count(),
        groups,
        bursts,
        provider_counts,
    }
}

fn csv_cell(s: &str) -> String {
    // Spreadsheet formula-injection guard plus RFC 4180 quoting.
    // Leading spaces/tabs do not disarm a formula in common
    // spreadsheets (" =cmd" still evaluates), so probe past them.
    let probe = s.trim_start_matches([' ', '\t']);
    let guarded = if s.starts_with(['=', '+', '-', '@', '\t', '\r'])
        || probe.starts_with(['=', '+', '-', '@'])
    {
        format!("'{s}")
    } else {
        s.to_string()
    };
    // A bare '\r' also forces quoting: unquoted it can be read
    // as a row terminator, splitting one cell into two rows.
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

impl CorrelationReport {
    pub fn summary_text(&self, top: usize) -> String {
        let mut out = format!(
            "{} events ({} without epoch timestamps), {} distinct fingerprints, {} bursts\n",
            self.total,
            self.untimestamped,
            self.groups.len(),
            self.bursts.len()
        );
        for g in self.groups.iter().take(top) {
            out.push_str(&format!(
                "- {}x [{}] {}: {}\n",
                g.count,
                g.max_level.label(),
                if g.provider.is_empty() {
                    "(no provider)"
                } else {
                    &g.provider
                },
                g.fingerprint
            ));
        }
        for b in &self.bursts {
            out.push_str(&format!(
                "burst: {} events at {}+ between {} and {}\n",
                b.count,
                b.peak_level.label(),
                format_epoch_offset(b.start, 0, "UTC").unwrap_or_default(),
                format_epoch_offset(b.end, 0, "UTC").unwrap_or_default()
            ));
        }
        out
    }

    pub fn groups_csv(&self) -> String {
        let mut out = String::from("provider,fingerprint,count,max_level,first_seen,last_seen\n");
        for g in &self.groups {
            out.push_str(&format!(
                "{},{},{},{},{},{}\n",
                csv_cell(&g.provider),
                csv_cell(&g.fingerprint),
                g.count,
                g.max_level.label(),
                g.first_seen.map(|t| t.to_string()).unwrap_or_default(),
                g.last_seen.map(|t| t.to_string()).unwrap_or_default()
            ));
        }
        out
    }
}

/// Format epoch seconds at a fixed UTC offset (`offset_minutes` in
/// -720..=840) with a caller-supplied label such as `UTC-05:00`.
/// This is arithmetic only — no DST/timezone-database claim.
pub fn format_epoch_offset(secs: i64, offset_minutes: i32, label: &str) -> Option<String> {
    if !(-720..=840).contains(&offset_minutes) {
        return None;
    }
    let label: String = label.chars().filter(|c| !c.is_control()).take(32).collect();
    let shifted = secs.checked_add(offset_minutes as i64 * 60)?;
    let days = shifted.div_euclid(86_400);
    let tod = shifted.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    Some(format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} {label}",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    ))
}

/// `UTC+HH:MM` / `UTC-HH:MM` label for a fixed offset.
pub fn offset_label(offset_minutes: i32) -> Option<String> {
    if !(-720..=840).contains(&offset_minutes) {
        return None;
    }
    if offset_minutes == 0 {
        return Some("UTC".into());
    }
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let abs = offset_minutes.abs();
    Some(format!("UTC{sign}{:02}:{:02}", abs / 60, abs % 60))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(id: u64, t: i64, level: Level, provider: &str, message: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: t,
            level,
            source: "journal".into(),
            provider: provider.into(),
            pid: None,
            message: message.into(),
            raw: message.into(),
        }
    }

    const T0: i64 = 1_766_000_000; // 2025-12-17-ish epoch

    #[test]
    fn fingerprints_collapse_varying_details() {
        assert_eq!(
            fingerprint("Connection from 192.168.1.10 port 51234 failed after 3 retries"),
            fingerprint("connection from 10.0.0.2 port 22 failed after 9 retries")
        );
        assert_eq!(
            fingerprint("req 550e8400-e29b-41d4-a716-446655440000 done in /var/log/app.log"),
            "req <uuid> done in <path>"
        );
        assert!(
            fingerprint("code=0xdeadbeef").contains("<hex>")
                || fingerprint("code=0xdeadbeef").contains("<n>")
        );
        assert_ne!(fingerprint("disk full"), fingerprint("disk ok"));
    }

    #[test]
    fn grouping_counts_span_and_rate() {
        let events = vec![
            ev(1, T0, Level::Error, "sshd", "auth failed for user 1001"),
            ev(
                2,
                T0 + 3600,
                Level::Error,
                "sshd",
                "auth failed for user 1002",
            ),
            ev(
                3,
                T0 + 7200,
                Level::Critical,
                "sshd",
                "auth failed for user 1003",
            ),
            ev(4, 5, Level::Info, "cron", "job done"), // no epoch
        ];
        let groups = group_events(&events);
        assert_eq!(groups[0].count, 3);
        assert_eq!(groups[0].max_level, Level::Critical);
        assert_eq!(groups[0].span_secs(), Some(7200));
        assert_eq!(groups[0].per_hour(), Some(1.5));
        let report = correlate(&events);
        assert_eq!(report.untimestamped, 1);
        assert!(report.summary_text(5).contains("3x"));
        assert!(report.groups_csv().starts_with("provider,fingerprint"));
    }

    #[test]
    fn bursts_detected_and_merged() {
        let mut events: Vec<Event> = (0..15)
            .map(|i| ev(i, T0 + i as i64 * 10, Level::Warn, "app", "retrying"))
            .collect();
        events.push(ev(100, T0 + 100_000, Level::Error, "app", "lonely"));
        let bursts = detect_bursts(&events, 300, 10, Level::Warn);
        assert_eq!(bursts.len(), 1);
        assert_eq!(bursts[0].count, 15);
        assert!(detect_bursts(&events, 300, 10, Level::Error).is_empty());
        assert!(detect_bursts(&events, 0, 10, Level::Warn).is_empty());
    }

    #[test]
    fn timeline_buckets() {
        let events = vec![
            ev(1, T0, Level::Info, "a", "x"),
            ev(2, T0 + 60, Level::Error, "a", "y"),
            ev(3, T0 + 7200, Level::Critical, "a", "z"),
            ev(4, 1, Level::Info, "a", "no epoch"),
        ];
        let (buckets, untimestamped) = timeline(&events, 3600);
        assert_eq!(untimestamped, 1);
        assert_eq!(buckets.iter().map(|b| b.total()).sum::<usize>(), 3);
        assert_eq!(buckets.iter().map(|b| b.errors()).sum::<usize>(), 2);
    }

    #[test]
    fn fixed_offset_formatting() {
        // 2026-12-18 16:25:52 UTC == 11:25:52 at UTC-05:00.
        let secs = days_from_civil(2026, 12, 18) * 86_400 + 16 * 3600 + 25 * 60 + 52;
        assert_eq!(
            format_epoch_offset(secs, -300, "UTC-05:00").unwrap(),
            "2026-12-18 11:25:52 UTC-05:00"
        );
        assert_eq!(offset_label(-300).unwrap(), "UTC-05:00");
        assert_eq!(offset_label(330).unwrap(), "UTC+05:30");
        assert_eq!(offset_label(0).unwrap(), "UTC");
        assert!(format_epoch_offset(secs, 9999, "x").is_none());
        // Day rollover backwards.
        let midnight = days_from_civil(2026, 1, 1) * 86_400;
        assert!(format_epoch_offset(midnight, -60, "UTC-01:00")
            .unwrap()
            .starts_with("2025-12-31 23:00:00"));
    }

    #[test]
    fn csv_formula_guard() {
        let events = vec![ev(1, T0, Level::Info, "=cmd", "hello, \"world\"")];
        let csv = correlate(&events).groups_csv();
        assert!(csv.contains("'=cmd"), "{csv}");
        assert!(csv.contains("\"hello \"\"world\"\"\""), "{csv}");
    }

    #[test]
    fn fingerprint_single_huge_token_capped_during_processing() {
        // One token far past the cap: output is at most 512
        // bytes (previously the whole token was processed and
        // returned, the >512 check only breaking afterwards).
        let fp = fingerprint(&"a".repeat(100_000));
        assert_eq!(fp.len(), 512);
        // Multi-byte token: cap lands on a char boundary.
        let fp = fingerprint(&"€".repeat(100_000));
        assert!(fp.len() <= 512, "{}", fp.len());
        assert!(fp.chars().all(|c| c == '€'));
        // Huge digit run still collapses to the placeholder.
        assert_eq!(fingerprint(&"9".repeat(100_000)), "<n>");
        // Many tokens likewise stay within the cap, separator
        // included.
        let fp = fingerprint(&"word ".repeat(10_000));
        assert!(fp.len() <= 512, "{}", fp.len());
        // Ordinary messages are unchanged.
        assert_eq!(fingerprint("disk full"), "disk full");
    }

    #[test]
    fn csv_cr_quoted_and_leading_space_formula_guarded() {
        // Bare '\r' must be quoted, not read as a row break.
        assert_eq!(csv_cell("a\rb"), "\"a\rb\"");
        assert_eq!(csv_cell("\r"), "\"'\r\"");
        // Leading space/tab does not disarm a formula.
        assert_eq!(csv_cell(" =cmd"), "' =cmd");
        assert_eq!(csv_cell("  +cmd"), "'  +cmd");
        assert_eq!(csv_cell("\t@cmd"), "'\t@cmd");
        assert_eq!(csv_cell(" -cmd"), "' -cmd");
        // Plain cells are untouched.
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell(" spaced"), " spaced");
        // End-to-end through groups_csv: provider with a
        // leading-space formula and an embedded '\r'.
        let events = vec![ev(1, T0, Level::Info, " =cmd", "boom")];
        let csv = correlate(&events).groups_csv();
        assert!(csv.contains("' =cmd"), "{csv}");
        let events = vec![ev(1, T0, Level::Info, "a\rb", "boom")];
        let csv = correlate(&events).groups_csv();
        assert!(csv.contains("\"a\rb\""), "{csv}");
    }
}

/// Days since 1970-01-01 for a civil date.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}
