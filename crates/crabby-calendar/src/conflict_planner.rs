//! Calendar Leap-11: cross-calendar conflict audit and
//! resolution planning for the user's *own* calendars.
//!
//! What already existed: Leap-9 multi-attendee free/busy and
//! meeting-slot search ([`crate::scheduling`]), a proposed-event
//! double-booking check ([`crate::sharing::find_conflicts`]),
//! and a single-user working-hours free-slot finder
//! ([`crate::tasks::find_free_slots`]). None of those answer
//! "where am I double-booked across my calendars this week,
//! how bad is it, and what is the least-disruptive fix?".
//!
//! This module does, purely over occurrence intervals:
//!
//! * [`audit_conflicts`] — overlap pairs and connected
//!   clusters (with peak concurrency, cross-calendar flags and
//!   severity), double-booked and merged-busy minutes,
//!   outside-working-hours events, and per-calendar load.
//! * [`day_loads`] — per-day free/busy inside working hours:
//!   busy minutes, longest free block, small-gap fragmentation,
//!   utilization.
//! * [`suggest_resolutions`] — ranked fixes for one conflicted
//!   occurrence: move to a free working-hours slot (buffered,
//!   granularity-aligned, scored by displacement / same-day /
//!   same-time-of-day / fragmentation), shrink from the head
//!   or tail when that clears the overlap, or decline when the
//!   event is tentative. [`apply_resolution`] re-audits the
//!   result so a suggestion is never claimed clean unchecked.
//!
//! Honest limits: planning only — nothing here edits the
//! store, sends iTIP, or contacts a server; applying a move is
//! the existing `update_event` agent verb / GUI edit, and a
//! recurring occurrence move is a plan for that occurrence
//! (series splitting stays with [`crate::exceptions`]). Times
//! are the store's wall-clock occurrence times, exactly as
//! `find_conflicts` compares them; cross-zone occurrences are
//! compared as stored, not re-based.

use crate::datetime::{Date, DateTime, Weekday};
use crate::model::{CalendarStore, EventStatus};
use crate::tasks::WorkingHours;
use std::collections::{BTreeMap, HashMap};

/// Most occurrences one audit/planning call considers.
pub const MAX_PLANNER_EVENTS: usize = 10_000;
/// Most overlap pairs materialised (10k mutually overlapping
/// events would otherwise build ~50M pairs).
pub const MAX_AUDIT_PAIRS: usize = 100_000;
/// Widest window one audit covers (days).
pub const MAX_PLANNER_WINDOW_DAYS: i64 = 366;
/// Most alternative slots one resolution search returns.
pub const MAX_ALTERNATIVES: usize = 20;
/// Largest buffer kept around a moved event (minutes).
pub const MAX_PLANNER_BUFFER_MINUTES: u32 = 12 * 60;

/// One occurrence as the planner sees it. `movable: false`
/// pins an event (e.g. a flight): it still conflicts, but
/// resolutions move the *other* event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannerEvent {
    pub event_id: String,
    pub calendar_id: String,
    pub title: String,
    pub start: DateTime,
    pub end: DateTime,
    pub all_day: bool,
    pub busy: bool,
    pub status: EventStatus,
    pub movable: bool,
}

impl PlannerEvent {
    pub fn minutes(&self) -> i64 {
        self.start.seconds_until(self.end) / 60
    }
    fn valid(&self) -> bool {
        self.end > self.start && !self.event_id.is_empty() && self.title.len() <= 4_096
    }
    /// Counts toward conflicts under `config`.
    fn blocking(&self, config: &ConflictPlannerConfig) -> bool {
        self.valid()
            && self.busy
            && self.status != EventStatus::Cancelled
            && (config.include_all_day || !self.all_day)
            && (config.include_tentative || self.status != EventStatus::Tentative)
    }
}

/// Occurrences in `[from, to)` as planner events, with busy /
/// status taken from their series. Bounded like the store
/// query it wraps; invalid spans are dropped by the audit and
/// counted there, not hidden here.
pub fn planner_events_from_store(
    store: &CalendarStore,
    from: DateTime,
    to: DateTime,
) -> Vec<PlannerEvent> {
    if to <= from || from.seconds_until(to) > MAX_PLANNER_WINDOW_DAYS * 86_400 {
        return Vec::new();
    }
    // Index series busy flags once instead of a per-occurrence
    // linear scan of `store.events` (quadratic on a full
    // store). First series wins on a duplicate id, matching
    // the old `iter().find(...)`.
    let mut busy_by_id: HashMap<&str, bool> = HashMap::with_capacity(store.events.len());
    for series in &store.events {
        busy_by_id.entry(series.id.as_str()).or_insert(series.busy);
    }
    store
        .occurrences_between(from, to)
        .into_iter()
        .take(MAX_PLANNER_EVENTS)
        .map(|occ| {
            let busy = busy_by_id
                .get(occ.event_id.as_str())
                .copied()
                .unwrap_or(true);
            PlannerEvent {
                event_id: occ.event_id,
                calendar_id: occ.calendar_id,
                title: occ.title,
                start: occ.start,
                end: occ.end,
                all_day: occ.all_day,
                busy,
                status: occ.status,
                movable: true,
            }
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictPlannerConfig {
    pub working_hours: WorkingHours,
    pub include_all_day: bool,
    /// Tentative events count as conflicts (default true: a
    /// pencilled-in event still double-books the hour).
    pub include_tentative: bool,
    /// Free minutes kept either side of a moved event.
    pub buffer_minutes: u32,
    /// Candidate starts align to this grid (minutes, 1..=120).
    pub granularity_minutes: u32,
    /// Days from the event's day to search for alternatives.
    pub search_days: u32,
    pub max_alternatives: usize,
    /// Shortest event a shrink resolution may leave.
    pub min_duration_minutes: u32,
}

impl Default for ConflictPlannerConfig {
    fn default() -> Self {
        ConflictPlannerConfig {
            working_hours: WorkingHours::default(),
            include_all_day: false,
            include_tentative: true,
            buffer_minutes: 0,
            granularity_minutes: 15,
            search_days: 7,
            max_alternatives: 5,
            min_duration_minutes: 15,
        }
    }
}

impl ConflictPlannerConfig {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = self.working_hours.validate();
        if self.buffer_minutes > MAX_PLANNER_BUFFER_MINUTES {
            problems.push("buffer over 12 hours".into());
        }
        if self.granularity_minutes == 0 || self.granularity_minutes > 120 {
            problems.push("granularity must be 1..=120 minutes".into());
        }
        if self.search_days == 0 || self.search_days > 62 {
            problems.push("search days must be 1..=62".into());
        }
        if self.max_alternatives == 0 || self.max_alternatives > MAX_ALTERNATIVES {
            problems.push(format!("max alternatives must be 1..={MAX_ALTERNATIVES}"));
        }
        if self.min_duration_minutes == 0 || self.min_duration_minutes > 24 * 60 {
            problems.push("minimum duration must be 1..=1440 minutes".into());
        }
        problems
    }
}

fn weekday_index(date: Date) -> usize {
    match date.weekday() {
        Weekday::Mon => 0,
        Weekday::Tue => 1,
        Weekday::Wed => 2,
        Weekday::Thu => 3,
        Weekday::Fri => 4,
        Weekday::Sat => 5,
        Weekday::Sun => 6,
    }
}

/// The working window on `date`, when it is a working day.
fn working_window(hours: &WorkingHours, date: Date) -> Option<(DateTime, DateTime)> {
    if !hours.weekdays[weekday_index(date)] {
        return None;
    }
    Some((
        DateTime::midnight(date).add_minutes(i64::from(hours.start_minute)),
        DateTime::midnight(date).add_minutes(i64::from(hours.end_minute)),
    ))
}

fn overlap_minutes(a_start: DateTime, a_end: DateTime, b_start: DateTime, b_end: DateTime) -> i64 {
    let s = a_start.max(b_start);
    let e = a_end.min(b_end);
    if e > s {
        // Ceil: a sub-minute overlap is still a conflict,
        // never truncated to a clean zero.
        (s.seconds_until(e) + 59) / 60
    } else {
        0
    }
}

/// Merge `[start, end)` spans (touching spans merge).
fn merge_spans(mut spans: Vec<(DateTime, DateTime)>) -> Vec<(DateTime, DateTime)> {
    spans.retain(|(s, e)| e > s);
    spans.sort();
    let mut out: Vec<(DateTime, DateTime)> = Vec::new();
    for span in spans {
        match out.last_mut() {
            Some(last) if span.0 <= last.1 => {
                if span.1 > last.1 {
                    last.1 = span.1;
                }
            }
            _ => out.push(span),
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConflictSeverity {
    Minor,
    Moderate,
    Severe,
}

impl ConflictSeverity {
    pub fn label(self) -> &'static str {
        match self {
            ConflictSeverity::Minor => "minor",
            ConflictSeverity::Moderate => "moderate",
            ConflictSeverity::Severe => "severe",
        }
    }
}

/// One overlapping pair of blocking occurrences.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlapPair {
    pub a_event_id: String,
    pub a_start: DateTime,
    pub b_event_id: String,
    pub b_start: DateTime,
    pub overlap_minutes: i64,
    pub cross_calendar: bool,
    /// One event fully contains the other.
    pub containment: bool,
    pub severity: ConflictSeverity,
}

/// A connected set of mutually-overlapping occurrences (the
/// transitive closure a calendar UI would paint as one pile).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictCluster {
    /// `(event_id, occurrence start)` per member, time order.
    pub members: Vec<(String, DateTime)>,
    pub span_start: DateTime,
    pub span_end: DateTime,
    pub peak_concurrency: usize,
    /// Sum of pairwise overlaps inside the cluster.
    pub total_overlap_minutes: i64,
    pub cross_calendar: bool,
    pub severity: ConflictSeverity,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarLoad {
    pub calendar_id: String,
    pub event_count: usize,
    /// Merged busy minutes (overlaps counted once).
    pub busy_minutes: i64,
    /// Minutes this calendar's events overlap any other
    /// blocking event (pairwise, so a triple pile counts more).
    pub conflict_minutes: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConflictAudit {
    pub pairs: Vec<OverlapPair>,
    /// True when pair materialisation hit the cap (counts
    /// and clusters still cover every examined pair).
    pub pairs_truncated: bool,
    pub clusters: Vec<ConflictCluster>,
    /// Minutes covered by two or more blocking events.
    pub double_booked_minutes: i64,
    /// Minutes covered by at least one blocking event.
    pub busy_minutes: i64,
    /// Blocking events (partly) outside working hours:
    /// `(event_id, start, outside_minutes)`.
    pub outside_working_hours: Vec<(String, DateTime, i64)>,
    pub per_calendar: Vec<CalendarLoad>,
    /// Events considered / skipped as invalid or non-blocking.
    pub considered: usize,
    pub skipped: usize,
    pub warnings: Vec<String>,
}

impl ConflictAudit {
    pub fn is_clean(&self) -> bool {
        self.pairs.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} conflict pair(s) in {} cluster(s); {} double-booked minute(s) of {} busy; {} event(s) outside working hours",
            self.pairs.len(),
            self.clusters.len(),
            self.double_booked_minutes,
            self.busy_minutes,
            self.outside_working_hours.len()
        )
    }
}

fn severity(overlap: i64, peak: usize, any_tentative: bool) -> ConflictSeverity {
    if peak >= 3 || overlap >= 60 {
        ConflictSeverity::Severe
    } else if overlap >= 15 && !any_tentative {
        ConflictSeverity::Moderate
    } else {
        ConflictSeverity::Minor
    }
}

/// Audit occurrences for cross-calendar conflicts. Input order
/// does not matter; output is deterministic (time, then id).
/// More than [`MAX_PLANNER_EVENTS`] events are truncated with
/// a warning, never silently.
pub fn audit_conflicts(events: &[PlannerEvent], config: &ConflictPlannerConfig) -> ConflictAudit {
    let mut audit = ConflictAudit::default();
    let problems = config.validate();
    if !problems.is_empty() {
        audit.warnings = problems;
        audit.skipped = events.len();
        return audit;
    }
    let mut blocking: Vec<&PlannerEvent> = Vec::new();
    for event in events.iter().take(MAX_PLANNER_EVENTS) {
        if event.blocking(config) {
            blocking.push(event);
        } else {
            audit.skipped += 1;
        }
    }
    if events.len() > MAX_PLANNER_EVENTS {
        audit.warnings.push(format!(
            "truncated to {MAX_PLANNER_EVENTS} of {} events",
            events.len()
        ));
        audit.skipped += events.len() - MAX_PLANNER_EVENTS;
    }
    blocking.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then(a.end.cmp(&b.end))
            .then(a.event_id.cmp(&b.event_id))
    });
    audit.considered = blocking.len();

    // Pairs + union-find clusters in one sweep. Events are
    // start-sorted, so the inner scan stops at the first event
    // starting at/after this one ends.
    let n = blocking.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], i: usize) -> usize {
        foundation::checksum::union_find(parent, i)
    }
    let mut conflict_minutes: BTreeMap<String, i64> = BTreeMap::new();
    for i in 0..n {
        for j in (i + 1)..n {
            if blocking[j].start >= blocking[i].end {
                break;
            }
            // Same series overlapping itself (a recurring event
            // longer than its period) is still a real pile-up,
            // but the identical occurrence listed twice is not.
            if blocking[i].event_id == blocking[j].event_id
                && blocking[i].start == blocking[j].start
            {
                continue;
            }
            let overlap = overlap_minutes(
                blocking[i].start,
                blocking[i].end,
                blocking[j].start,
                blocking[j].end,
            );
            if overlap <= 0 {
                continue;
            }
            let any_tentative = blocking[i].status == EventStatus::Tentative
                || blocking[j].status == EventStatus::Tentative;
            if audit.pairs.len() < MAX_AUDIT_PAIRS {
                audit.pairs.push(OverlapPair {
                    a_event_id: blocking[i].event_id.clone(),
                    a_start: blocking[i].start,
                    b_event_id: blocking[j].event_id.clone(),
                    b_start: blocking[j].start,
                    overlap_minutes: overlap,
                    cross_calendar: blocking[i].calendar_id != blocking[j].calendar_id,
                    containment: (blocking[i].start <= blocking[j].start
                        && blocking[j].end <= blocking[i].end)
                        || (blocking[j].start <= blocking[i].start
                            && blocking[i].end <= blocking[j].end),
                    severity: severity(overlap, 2, any_tentative),
                });
            } else {
                audit.pairs_truncated = true;
            }
            *conflict_minutes
                .entry(blocking[i].calendar_id.clone())
                .or_default() += overlap;
            *conflict_minutes
                .entry(blocking[j].calendar_id.clone())
                .or_default() += overlap;
            let (ri, rj) = (find(&mut parent, i), find(&mut parent, j));
            if ri != rj {
                parent[rj] = ri;
            }
        }
    }

    // Clusters from union-find groups of size >= 2.
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..n {
        let root = find(&mut parent, i);
        groups.entry(root).or_default().push(i);
    }
    let cluster_groups: Vec<Vec<usize>> = groups.into_values().filter(|m| m.len() >= 2).collect();
    // Per-cluster pairwise overlap in one pass over the
    // materialised pairs (the old code rescanned every pair
    // for every cluster: clusters x up to 100k pairs). A member
    // key may appear in several clusters when identical
    // occurrences were listed twice; it then contributes to
    // each, exactly as the old per-cluster filter did. Only
    // materialised pairs count, so truncation behaviour is
    // unchanged.
    let mut clusters_of_key: HashMap<(&str, DateTime), Vec<usize>> = HashMap::new();
    for (cluster_idx, members) in cluster_groups.iter().enumerate() {
        for &i in members {
            let key = (blocking[i].event_id.as_str(), blocking[i].start);
            let entry = clusters_of_key.entry(key).or_default();
            if entry.last() != Some(&cluster_idx) {
                entry.push(cluster_idx);
            }
        }
    }
    let mut cluster_overlap = vec![0i64; cluster_groups.len()];
    for pair in &audit.pairs {
        let (Some(a_clusters), Some(b_clusters)) = (
            clusters_of_key.get(&(pair.a_event_id.as_str(), pair.a_start)),
            clusters_of_key.get(&(pair.b_event_id.as_str(), pair.b_start)),
        ) else {
            continue;
        };
        for &cluster_idx in a_clusters {
            if b_clusters.contains(&cluster_idx) {
                cluster_overlap[cluster_idx] += pair.overlap_minutes;
            }
        }
    }
    for (cluster_idx, members) in cluster_groups.into_iter().enumerate() {
        // Peak concurrency: sweep endpoints, ends before starts
        // at the same instant (touching is not overlapping).
        let mut points: Vec<(DateTime, i64)> = Vec::new();
        for &i in &members {
            points.push((blocking[i].start, 1));
            points.push((blocking[i].end, -1));
        }
        points.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let (mut current, mut peak) = (0i64, 0usize);
        for (_, delta) in points {
            current += delta;
            peak = peak.max(current.max(0) as usize);
        }
        let total_overlap: i64 = cluster_overlap[cluster_idx];
        let any_tentative = members
            .iter()
            .any(|&i| blocking[i].status == EventStatus::Tentative);
        let first_calendar = &blocking[members[0]].calendar_id;
        audit.clusters.push(ConflictCluster {
            members: members
                .iter()
                .map(|&i| (blocking[i].event_id.clone(), blocking[i].start))
                .collect(),
            span_start: members.iter().map(|&i| blocking[i].start).min().unwrap(),
            span_end: members.iter().map(|&i| blocking[i].end).max().unwrap(),
            peak_concurrency: peak,
            total_overlap_minutes: total_overlap,
            cross_calendar: members
                .iter()
                .any(|&i| &blocking[i].calendar_id != first_calendar),
            severity: severity(total_overlap, peak, any_tentative),
        });
    }
    audit.clusters.sort_by(|a, b| {
        a.span_start
            .cmp(&b.span_start)
            .then(a.span_end.cmp(&b.span_end))
    });

    // Busy / double-booked via endpoint sweep.
    let mut points: Vec<(DateTime, i64)> = Vec::new();
    for event in &blocking {
        points.push((event.start, 1));
        points.push((event.end, -1));
    }
    points.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let (mut current, mut prev) = (0i64, None::<DateTime>);
    for (at, delta) in points {
        if let Some(prev_at) = prev {
            let minutes = prev_at.seconds_until(at) / 60;
            if current >= 1 {
                audit.busy_minutes += minutes;
            }
            if current >= 2 {
                audit.double_booked_minutes += minutes;
            }
        }
        current += delta;
        prev = Some(at);
    }

    // Outside working hours (per local day the event touches,
    // bounded so a year-long event cannot loop forever).
    for event in &blocking {
        if event.all_day {
            continue;
        }
        let mut inside = 0i64;
        let mut date = event.start.date;
        for _ in 0..MAX_PLANNER_WINDOW_DAYS {
            if date > event.end.date {
                break;
            }
            if let Some((win_start, win_end)) = working_window(&config.working_hours, date) {
                inside += overlap_minutes(event.start, event.end, win_start, win_end);
            }
            date = date.add_days(1);
        }
        let outside = event.minutes() - inside;
        if outside > 0 {
            audit
                .outside_working_hours
                .push((event.event_id.clone(), event.start, outside));
        }
    }

    // Per-calendar load.
    let mut by_calendar: BTreeMap<String, (usize, Vec<(DateTime, DateTime)>)> = BTreeMap::new();
    for event in &blocking {
        let entry = by_calendar.entry(event.calendar_id.clone()).or_default();
        entry.0 += 1;
        entry.1.push((event.start, event.end));
    }
    audit.per_calendar = by_calendar
        .into_iter()
        .map(|(calendar_id, (event_count, spans))| CalendarLoad {
            conflict_minutes: conflict_minutes.get(&calendar_id).copied().unwrap_or(0),
            busy_minutes: merge_spans(spans)
                .iter()
                .map(|(s, e)| s.seconds_until(*e) / 60)
                .sum(),
            calendar_id,
            event_count,
        })
        .collect();
    audit
}

/// Free/busy shape of one working day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DayLoad {
    pub date: Date,
    pub working_minutes: i64,
    pub busy_minutes: i64,
    pub free_minutes: i64,
    pub longest_free_block_minutes: i64,
    /// Free gaps shorter than 30 minutes: fragmentation a
    /// planner can try to heal by moving one event.
    pub small_gaps: usize,
    /// Busy share of the working window, permille (0..=1000).
    pub utilization_permille: i64,
}

/// Per-working-day load in `[from, to)`. Non-working days are
/// omitted (they have no working window to be busy in).
pub fn day_loads(
    events: &[PlannerEvent],
    from: DateTime,
    to: DateTime,
    config: &ConflictPlannerConfig,
) -> Vec<DayLoad> {
    if to <= from || !config.validate().is_empty() {
        return Vec::new();
    }
    let busy = merge_spans(
        events
            .iter()
            .take(MAX_PLANNER_EVENTS)
            .filter(|e| e.blocking(config))
            .map(|e| (e.start.max(from), e.end.min(to)))
            .collect(),
    );
    let mut out = Vec::new();
    // Busy spans are merged/sorted and windows advance by day:
    // skip spans that ended before this window instead of
    // rescanning all of them for every day.
    let mut busy_start = 0usize;
    let mut date = from.date;
    for _ in 0..MAX_PLANNER_WINDOW_DAYS {
        if date > to.date {
            break;
        }
        if let Some((win_start, win_end)) = working_window(&config.working_hours, date) {
            let (win_start, win_end) = (win_start.max(from), win_end.min(to));
            if win_end > win_start {
                let working = win_start.seconds_until(win_end) / 60;
                let mut busy_minutes = 0i64;
                let mut longest_free = 0i64;
                let mut small_gaps = 0usize;
                let mut cursor = win_start;
                while busy_start < busy.len() && busy[busy_start].1 <= win_start {
                    busy_start += 1;
                }
                for (bs, be) in busy[busy_start..].iter().take_while(|(s, _)| *s < win_end) {
                    let gap_end = (*bs).min(win_end);
                    if gap_end > cursor {
                        let gap = cursor.seconds_until(gap_end) / 60;
                        longest_free = longest_free.max(gap);
                        if gap < 30 {
                            small_gaps += 1;
                        }
                    }
                    busy_minutes += overlap_minutes(*bs, *be, win_start, win_end);
                    if *be > cursor {
                        cursor = (*be).min(win_end);
                    }
                }
                if win_end > cursor {
                    let gap = cursor.seconds_until(win_end) / 60;
                    longest_free = longest_free.max(gap);
                    if gap < 30 {
                        small_gaps += 1;
                    }
                }
                out.push(DayLoad {
                    date,
                    working_minutes: working,
                    busy_minutes,
                    free_minutes: (working - busy_minutes).max(0),
                    longest_free_block_minutes: longest_free,
                    small_gaps,
                    utilization_permille: if working > 0 {
                        busy_minutes * 1_000 / working
                    } else {
                        0
                    },
                });
            }
        }
        date = date.add_days(1);
    }
    out
}

// ---------------- resolutions ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolutionKind {
    /// Move the occurrence, duration preserved.
    Move,
    /// Keep the start, end earlier (tail overlap cleared).
    ShrinkTail,
    /// Start later, keep the end (head overlap cleared).
    ShrinkHead,
    /// Tentative event: decline it instead of moving anything.
    DeclineTentative,
}

impl ResolutionKind {
    pub fn label(self) -> &'static str {
        match self {
            ResolutionKind::Move => "move",
            ResolutionKind::ShrinkTail => "shrink tail",
            ResolutionKind::ShrinkHead => "shrink head",
            ResolutionKind::DeclineTentative => "decline tentative",
        }
    }
}

/// One ranked fix. `score` is higher-is-better and only
/// comparable within one search; `rationale` says why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionSuggestion {
    pub kind: ResolutionKind,
    pub event_id: String,
    pub occurrence_start: DateTime,
    pub new_start: DateTime,
    pub new_end: DateTime,
    pub displacement_minutes: i64,
    pub same_day: bool,
    pub score: i64,
    pub rationale: Vec<String>,
}

impl ResolutionSuggestion {
    pub fn summary(&self) -> String {
        format!(
            "{} {} to {}..{} (displacement {}m, score {})",
            self.kind.label(),
            self.event_id,
            self.new_start,
            self.new_end,
            self.displacement_minutes,
            self.score
        )
    }
}

fn align_up(at: DateTime, granularity_minutes: u32) -> DateTime {
    let g = i64::from(granularity_minutes.max(1));
    let minutes = at.time.minutes_since_midnight();
    let aligned = (minutes + g - 1) / g * g;
    DateTime::midnight(at.date).add_minutes(aligned)
}

/// Ranked resolutions for the occurrence `(event_id, start)`.
/// `not_before` floors candidate starts (usually "now", so a
/// fix never proposes the past). Returns an empty list with no
/// error when the occurrence is not conflicted, is pinned, or
/// no slot fits — the audit says which; an `Err` is only for
/// an unknown occurrence or invalid config.
pub fn suggest_resolutions(
    events: &[PlannerEvent],
    event_id: &str,
    occurrence_start: DateTime,
    not_before: DateTime,
    config: &ConflictPlannerConfig,
) -> Result<Vec<ResolutionSuggestion>, String> {
    let problems = config.validate();
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    let target = events
        .iter()
        .find(|e| e.event_id == event_id && e.start == occurrence_start)
        .ok_or_else(|| format!("no occurrence {event_id} at {occurrence_start}"))?;
    if !target.blocking(config) || !target.movable {
        return Ok(Vec::new());
    }
    let others: Vec<&PlannerEvent> = events
        .iter()
        .take(MAX_PLANNER_EVENTS)
        .filter(|e| e.blocking(config))
        .filter(|e| !(e.event_id == event_id && e.start == occurrence_start))
        .collect();
    let conflicts: Vec<&&PlannerEvent> = others
        .iter()
        .filter(|e| overlap_minutes(target.start, target.end, e.start, e.end) > 0)
        .collect();
    if conflicts.is_empty() {
        return Ok(Vec::new());
    }
    let duration = target.minutes();
    let buffer = i64::from(config.buffer_minutes);
    let mut out: Vec<ResolutionSuggestion> = Vec::new();

    // Decline: only for a tentative target, and ranked first
    // (zero displacement for everyone else).
    if target.status == EventStatus::Tentative {
        out.push(ResolutionSuggestion {
            kind: ResolutionKind::DeclineTentative,
            event_id: event_id.to_string(),
            occurrence_start,
            new_start: target.start,
            new_end: target.end,
            displacement_minutes: 0,
            same_day: true,
            score: 10_000,
            rationale: vec![
                "event is tentative; declining clears the conflict without moving anything".into(),
            ],
        });
    }

    // Shrink options when one side's overlap can be trimmed
    // while leaving at least the minimum duration and clearing
    // every conflict.
    let min_duration = i64::from(config.min_duration_minutes);
    let earliest_conflict_start = conflicts.iter().map(|e| e.start).min().unwrap();
    let shrink_end = earliest_conflict_start.add_minutes(-buffer);
    if shrink_end > target.start
        && target.start.seconds_until(shrink_end) / 60 >= min_duration
        && others
            .iter()
            .all(|e| overlap_minutes(target.start, shrink_end, e.start, e.end) == 0)
    {
        out.push(ResolutionSuggestion {
            kind: ResolutionKind::ShrinkTail,
            event_id: event_id.to_string(),
            occurrence_start,
            new_start: target.start,
            new_end: shrink_end,
            displacement_minutes: 0,
            same_day: true,
            score: 9_000 - (duration - target.start.seconds_until(shrink_end) / 60),
            rationale: vec![format!(
                "ending at {shrink_end} clears the overlap and keeps the start"
            )],
        });
    }
    let latest_conflict_end = conflicts.iter().map(|e| e.end).max().unwrap();
    let shrink_start = latest_conflict_end.add_minutes(buffer);
    if shrink_start < target.end
        && shrink_start.seconds_until(target.end) / 60 >= min_duration
        && others
            .iter()
            .all(|e| overlap_minutes(shrink_start, target.end, e.start, e.end) == 0)
    {
        out.push(ResolutionSuggestion {
            kind: ResolutionKind::ShrinkHead,
            event_id: event_id.to_string(),
            occurrence_start,
            new_start: shrink_start,
            new_end: target.end,
            displacement_minutes: target.start.seconds_until(shrink_start) / 60,
            same_day: shrink_start.date == target.start.date,
            score: 9_000 - (duration - shrink_start.seconds_until(target.end) / 60),
            rationale: vec![format!(
                "starting at {shrink_start} clears the overlap and keeps the end"
            )],
        });
    }

    // Move options: free gaps inside working windows from the
    // event's day over `search_days`, against buffered busy
    // spans of every other blocking event.
    let busy = merge_spans(
        others
            .iter()
            .map(|e| (e.start.add_minutes(-buffer), e.end.add_minutes(buffer)))
            .collect(),
    );
    let mut candidates: Vec<DateTime> = Vec::new();
    for day_offset in 0..i64::from(config.search_days) {
        let date = target.start.date.add_days(day_offset);
        let Some((win_start, win_end)) = working_window(&config.working_hours, date) else {
            continue;
        };
        let floor = win_start.max(not_before);
        if win_end <= floor {
            continue;
        }
        // Free gaps in this window.
        let mut gaps: Vec<(DateTime, DateTime)> = Vec::new();
        let mut cursor = floor;
        // `busy` is merged/sorted: start at the first span
        // that can overlap this window.
        let first = busy.partition_point(|(_, e)| *e <= floor);
        for (bs, be) in busy[first..].iter().take_while(|(s, _)| *s < win_end) {
            if *bs > cursor {
                gaps.push((cursor, (*bs).min(win_end)));
            }
            if *be > cursor {
                cursor = (*be).min(win_end);
            }
        }
        if win_end > cursor {
            gaps.push((cursor, win_end));
        }
        for (gap_start, gap_end) in gaps {
            if gap_start.seconds_until(gap_end) / 60 < duration {
                continue;
            }
            // Candidate starts: earliest aligned, latest fit,
            // and the original time of day when it fits (the
            // "same time tomorrow" people actually pick).
            let earliest = align_up(gap_start, config.granularity_minutes);
            if earliest.add_minutes(duration) <= gap_end {
                candidates.push(earliest);
            }
            let latest = gap_end.add_minutes(-duration);
            let latest_aligned = {
                let g = i64::from(config.granularity_minutes.max(1));
                let minutes = latest.time.minutes_since_midnight() / g * g;
                DateTime::midnight(latest.date).add_minutes(minutes)
            };
            if latest_aligned >= gap_start && latest_aligned.add_minutes(duration) <= gap_end {
                candidates.push(latest_aligned);
            }
            let same_time = DateTime::new(date, target.start.time);
            if same_time >= gap_start && same_time.add_minutes(duration) <= gap_end {
                candidates.push(same_time);
            }
        }
    }
    candidates.sort();
    candidates.dedup();
    // Merged unbuffered spans of the other events, for the
    // per-candidate overlap re-check below (was a linear scan
    // of every other event per candidate).
    let others_busy = merge_spans(others.iter().map(|e| (e.start, e.end)).collect());
    for start in candidates {
        if start == target.start {
            continue;
        }
        let end = start.add_minutes(duration);
        // Belt and braces: re-check against unbuffered others.
        // Merged spans are disjoint, so only the first span
        // ending after `start` can overlap the candidate.
        let first = others_busy.partition_point(|(_, e)| *e <= start);
        if others_busy
            .get(first)
            .is_some_and(|(s, e)| overlap_minutes(start, end, *s, *e) > 0)
        {
            continue;
        }
        let displacement = target.start.seconds_until(start).abs() / 60;
        let same_day = start.date == target.start.date;
        let same_time_of_day = start.time == target.start.time;
        // Fragmentation: leaving a sliver (<30m) either side
        // inside the working window scores worse.
        let mut slivers = 0i64;
        if let Some((win_start, win_end)) = working_window(&config.working_hours, start.date) {
            // `busy` is merged/sorted: binary-search the
            // neighbouring spans instead of scanning all.
            let before_idx = busy.partition_point(|(_, e)| *e <= start.add_minutes(-buffer));
            let before_gap = if before_idx == 0 {
                win_start
            } else {
                busy[before_idx - 1].1
            };
            let after_idx = busy.partition_point(|(s, _)| *s < end.add_minutes(buffer));
            let after_gap = busy.get(after_idx).map(|(s, _)| *s).unwrap_or(win_end);
            let left = before_gap.seconds_until(start) / 60;
            let right = end.seconds_until(after_gap) / 60;
            if left > 0 && left < 30 {
                slivers += 1;
            }
            if right > 0 && right < 30 {
                slivers += 1;
            }
        }
        let mut score = 5_000 - displacement.min(4_000);
        let mut rationale = vec![format!(
            "free working-hours slot, displaced {displacement} minute(s)"
        )];
        if same_day {
            score += 500;
            rationale.push("same day".into());
        }
        if same_time_of_day {
            score += 250;
            rationale.push("same time of day".into());
        }
        if buffer > 0 {
            rationale.push(format!("keeps a {buffer}-minute buffer"));
        }
        if slivers > 0 {
            score -= 100 * slivers;
            rationale.push(format!("leaves {slivers} small gap(s)"));
        }
        out.push(ResolutionSuggestion {
            kind: ResolutionKind::Move,
            event_id: event_id.to_string(),
            occurrence_start,
            new_start: start,
            new_end: end,
            displacement_minutes: displacement,
            same_day,
            score,
            rationale,
        });
    }
    out.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.displacement_minutes.cmp(&b.displacement_minutes))
            .then(a.new_start.cmp(&b.new_start))
    });
    out.truncate(config.max_alternatives);
    Ok(out)
}

/// Apply a suggestion to a copy of `events` and re-audit: the
/// returned audit is the proof, and `remaining_for_event`
/// counts conflict pairs still involving the moved occurrence.
/// Declining marks the occurrence cancelled. The store is not
/// touched; this is the plan the GUI/agent confirms first.
pub fn apply_resolution(
    events: &[PlannerEvent],
    suggestion: &ResolutionSuggestion,
    config: &ConflictPlannerConfig,
) -> Result<(Vec<PlannerEvent>, ConflictAudit, usize), String> {
    let mut next: Vec<PlannerEvent> = events.to_vec();
    let target = next
        .iter_mut()
        .find(|e| e.event_id == suggestion.event_id && e.start == suggestion.occurrence_start)
        .ok_or_else(|| {
            format!(
                "no occurrence {} at {}",
                suggestion.event_id, suggestion.occurrence_start
            )
        })?;
    match suggestion.kind {
        ResolutionKind::DeclineTentative => {
            target.status = EventStatus::Cancelled;
        }
        _ => {
            target.start = suggestion.new_start;
            target.end = suggestion.new_end;
        }
    }
    let audit = audit_conflicts(&next, config);
    let remaining = audit
        .pairs
        .iter()
        .filter(|p| {
            (p.a_event_id == suggestion.event_id
                && (suggestion.kind == ResolutionKind::DeclineTentative
                    || p.a_start == suggestion.new_start))
                || (p.b_event_id == suggestion.event_id
                    && (suggestion.kind == ResolutionKind::DeclineTentative
                        || p.b_start == suggestion.new_start))
        })
        .count();
    Ok((next, audit, remaining))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::TimeOfDay;
    use crate::model::{Calendar, Event};

    fn dt(day: u32, hour: u32, minute: u32) -> DateTime {
        // December 2026: 21st is a Monday.
        DateTime::new(
            Date::new(2026, 12, day).unwrap(),
            TimeOfDay::new(hour, minute, 0).unwrap(),
        )
    }

    fn ev(id: &str, cal: &str, start: DateTime, end: DateTime) -> PlannerEvent {
        PlannerEvent {
            event_id: id.into(),
            calendar_id: cal.into(),
            title: format!("Event {id}"),
            start,
            end,
            all_day: false,
            busy: true,
            status: EventStatus::Confirmed,
            movable: true,
        }
    }

    #[test]
    fn audit_pairs_clusters_and_minutes() {
        let config = ConflictPlannerConfig::default();
        // Mon: A 9-10 (work), B 9:30-10:30 (personal, cross-cal),
        // C 10:15-11 (work, overlaps B only), D 13-14 clean,
        // E tentative 13:30-14:30 overlaps D, F cancelled ignored,
        // G transparent (busy=false) ignored, H all-day ignored.
        let mut events = vec![
            ev("a", "work", dt(21, 9, 0), dt(21, 10, 0)),
            ev("b", "personal", dt(21, 9, 30), dt(21, 10, 30)),
            ev("c", "work", dt(21, 10, 15), dt(21, 11, 0)),
            ev("d", "work", dt(21, 13, 0), dt(21, 14, 0)),
            ev("e", "work", dt(21, 13, 30), dt(21, 14, 30)),
            ev("f", "work", dt(21, 9, 0), dt(21, 12, 0)),
            ev("g", "work", dt(21, 9, 0), dt(21, 12, 0)),
            ev("h", "work", dt(21, 0, 0), dt(22, 0, 0)),
        ];
        events[4].status = EventStatus::Tentative;
        events[5].status = EventStatus::Cancelled;
        events[6].busy = false;
        events[7].all_day = true;
        let audit = audit_conflicts(&events, &config);
        assert_eq!(audit.considered, 5);
        assert_eq!(audit.skipped, 3);
        assert_eq!(audit.pairs.len(), 3); // a-b, b-c, d-e
        assert!(audit.pairs[0].cross_calendar);
        assert_eq!(audit.pairs[0].overlap_minutes, 30);
        assert_eq!(audit.clusters.len(), 2);
        let pile = &audit.clusters[0];
        assert_eq!(pile.members.len(), 3);
        assert_eq!(pile.peak_concurrency, 2);
        assert_eq!(pile.total_overlap_minutes, 45);
        assert!(pile.cross_calendar);
        // Double-booked: 9:30-10:00 + 10:15-10:30 + 13:30-14:00.
        assert_eq!(audit.double_booked_minutes, 75);
        // Busy merged: 9:00-11:00 + 13:00-14:30.
        assert_eq!(audit.busy_minutes, 210);
        assert!(audit.outside_working_hours.is_empty());
        let work = audit
            .per_calendar
            .iter()
            .find(|c| c.calendar_id == "work")
            .unwrap();
        assert_eq!(work.event_count, 4);
        assert_eq!(work.busy_minutes, 195); // a 60 + c 45 + d/e merged 90
                                            // Excluding tentative drops the d-e pair.
        let strict = ConflictPlannerConfig {
            include_tentative: false,
            ..config.clone()
        };
        assert_eq!(audit_conflicts(&events, &strict).pairs.len(), 2);
        // Touching events do not conflict; invalid spans skip.
        let touching = vec![
            ev("x", "work", dt(21, 9, 0), dt(21, 10, 0)),
            ev("y", "work", dt(21, 10, 0), dt(21, 11, 0)),
            ev("bad", "work", dt(21, 12, 0), dt(21, 11, 0)),
        ];
        let audit = audit_conflicts(&touching, &config);
        assert!(audit.is_clean());
        assert_eq!(audit.skipped, 1);
        // Outside working hours: 7:30-9:30 is 90m outside 9-17;
        // a Saturday event is entirely outside.
        let early = vec![
            ev("early", "work", dt(21, 7, 30), dt(21, 9, 30)),
            ev("sat", "work", dt(26, 10, 0), dt(26, 11, 0)),
        ];
        let audit = audit_conflicts(&early, &config);
        assert_eq!(audit.outside_working_hours.len(), 2);
        assert_eq!(audit.outside_working_hours[0].2, 90);
        assert_eq!(audit.outside_working_hours[1].2, 60);
        // Invalid config: warnings, nothing considered.
        let bad = ConflictPlannerConfig {
            granularity_minutes: 0,
            ..config
        };
        let audit = audit_conflicts(&events, &bad);
        assert_eq!(audit.considered, 0);
        assert!(!audit.warnings.is_empty());
    }

    #[test]
    fn day_loads_free_busy_shape() {
        let config = ConflictPlannerConfig::default();
        let events = vec![
            ev("a", "work", dt(21, 9, 0), dt(21, 10, 0)),
            ev("b", "work", dt(21, 10, 15), dt(21, 12, 0)),
            ev("c", "work", dt(22, 9, 0), dt(22, 17, 0)),
        ];
        let loads = day_loads(&events, dt(21, 0, 0), dt(27, 0, 0), &config);
        // Mon-Fri only (21..25), weekend omitted.
        assert_eq!(loads.len(), 5);
        let mon = &loads[0];
        assert_eq!(mon.working_minutes, 480);
        assert_eq!(mon.busy_minutes, 165);
        assert_eq!(mon.free_minutes, 315);
        assert_eq!(mon.longest_free_block_minutes, 300); // 12:00-17:00
        assert_eq!(mon.small_gaps, 1); // 10:00-10:15
        assert_eq!(mon.utilization_permille, 343);
        assert_eq!(loads[1].utilization_permille, 1_000);
        assert_eq!(loads[2].busy_minutes, 0);
        assert!(day_loads(&events, dt(22, 0, 0), dt(21, 0, 0), &config).is_empty());
    }

    #[test]
    fn resolutions_move_shrink_decline_and_apply() {
        let config = ConflictPlannerConfig::default();
        // A 9-10, B 9:30-10:30 conflict; rest of Monday free.
        let events = vec![
            ev("a", "work", dt(21, 9, 0), dt(21, 10, 0)),
            ev("b", "personal", dt(21, 9, 30), dt(21, 10, 30)),
        ];
        let suggestions =
            suggest_resolutions(&events, "b", dt(21, 9, 30), dt(21, 8, 0), &config).unwrap();
        assert!(!suggestions.is_empty());
        // Every suggestion, applied, leaves b conflict-free.
        for suggestion in &suggestions {
            let (_, audit, remaining) = apply_resolution(&events, suggestion, &config).unwrap();
            assert_eq!(remaining, 0, "{}", suggestion.summary());
            assert!(audit.is_clean(), "{}", suggestion.summary());
        }
        // A same-day move exists and scores above next-day moves.
        let moves: Vec<_> = suggestions
            .iter()
            .filter(|s| s.kind == ResolutionKind::Move)
            .collect();
        assert!(moves.iter().any(|s| s.same_day));
        assert!(moves.iter().all(|s| s.new_start >= dt(21, 8, 0)));
        // Shrink tail for a: ending 9:30 keeps 30m >= minimum.
        let for_a = suggest_resolutions(&events, "a", dt(21, 9, 0), dt(21, 8, 0), &config).unwrap();
        assert!(for_a
            .iter()
            .any(|s| s.kind == ResolutionKind::ShrinkTail && s.new_end == dt(21, 9, 30)));
        // Not-before in the afternoon: no past proposals.
        let later =
            suggest_resolutions(&events, "b", dt(21, 9, 30), dt(21, 15, 0), &config).unwrap();
        assert!(later
            .iter()
            .filter(|s| s.kind == ResolutionKind::Move)
            .all(|s| s.new_start >= dt(21, 15, 0)));
        // Tentative target: decline ranks first.
        let mut tentative = events.clone();
        tentative[1].status = EventStatus::Tentative;
        let suggestions =
            suggest_resolutions(&tentative, "b", dt(21, 9, 30), dt(21, 8, 0), &config).unwrap();
        assert_eq!(suggestions[0].kind, ResolutionKind::DeclineTentative);
        // Pinned and unconflicted targets: no suggestions.
        let mut pinned = events.clone();
        pinned[1].movable = false;
        assert!(
            suggest_resolutions(&pinned, "b", dt(21, 9, 30), dt(21, 8, 0), &config)
                .unwrap()
                .is_empty()
        );
        let clean = vec![ev("a", "work", dt(21, 9, 0), dt(21, 10, 0))];
        assert!(
            suggest_resolutions(&clean, "a", dt(21, 9, 0), dt(21, 8, 0), &config)
                .unwrap()
                .is_empty()
        );
        // Unknown occurrence and bad config are errors.
        assert!(suggest_resolutions(&events, "nope", dt(21, 9, 0), dt(21, 8, 0), &config).is_err());
        let bad = ConflictPlannerConfig {
            search_days: 0,
            ..config.clone()
        };
        assert!(suggest_resolutions(&events, "a", dt(21, 9, 0), dt(21, 8, 0), &bad).is_err());
        // Buffer is honoured: with 30m buffer, a same-day move
        // for b cannot start before 10:30 (a ends 10:00).
        let buffered = ConflictPlannerConfig {
            buffer_minutes: 30,
            ..config
        };
        let suggestions =
            suggest_resolutions(&events, "b", dt(21, 9, 30), dt(21, 8, 0), &buffered).unwrap();
        assert!(suggestions
            .iter()
            .filter(|s| s.kind == ResolutionKind::Move && s.same_day)
            .all(|s| s.new_start >= dt(21, 10, 30)));
    }

    #[test]
    fn audit_many_clusters_overlap_totals() {
        // 200 disjoint overlapping pairs on consecutive days:
        // every cluster total is its own pair's 30 minutes.
        let config = ConflictPlannerConfig::default();
        let mut events = Vec::new();
        for day in 0..200i64 {
            let base = dt(21, 9, 0).add_days(day);
            events.push(ev(&format!("a-{day}"), "work", base, base.add_minutes(60)));
            events.push(ev(
                &format!("b-{day}"),
                "home",
                base.add_minutes(30),
                base.add_minutes(90),
            ));
        }
        let audit = audit_conflicts(&events, &config);
        assert_eq!(audit.pairs.len(), 200);
        assert_eq!(audit.clusters.len(), 200);
        assert!(audit
            .clusters
            .iter()
            .all(|c| c.total_overlap_minutes == 30 && c.members.len() == 2));
        assert_eq!(audit.double_booked_minutes, 200 * 30);
    }

    #[test]
    fn planner_events_from_store_round_trip() {
        let mut store = CalendarStore::default();
        store
            .calendars
            .push(Calendar::new("work", "Work", "#2563EB"));
        store
            .calendars
            .push(Calendar::new("home", "Home", "#16A34A"));
        let mut a = Event::new("a", "work", "Standup", dt(21, 9, 0), dt(21, 10, 0));
        a.busy = true;
        let b = Event::new("b", "home", "Dentist", dt(21, 9, 30), dt(21, 10, 30));
        store.events.push(a);
        store.events.push(b);
        let events = planner_events_from_store(&store, dt(21, 0, 0), dt(22, 0, 0));
        assert_eq!(events.len(), 2);
        let audit = audit_conflicts(&events, &ConflictPlannerConfig::default());
        assert_eq!(audit.pairs.len(), 1);
        assert!(audit.pairs[0].cross_calendar);
        // Duplicate series id: the first series wins, as the
        // old linear `find` returned it.
        let mut dup_store = CalendarStore::default();
        dup_store
            .calendars
            .push(Calendar::new("work", "Work", "#2563EB"));
        let mut first = Event::new("dup", "work", "First", dt(21, 9, 0), dt(21, 10, 0));
        first.busy = false;
        let mut second = Event::new("dup", "work", "Second", dt(21, 11, 0), dt(21, 12, 0));
        second.busy = true;
        dup_store.events.push(first);
        dup_store.events.push(second);
        let dup_events = planner_events_from_store(&dup_store, dt(21, 0, 0), dt(22, 0, 0));
        assert_eq!(dup_events.len(), 2);
        assert!(dup_events.iter().all(|e| !e.busy));
        // Hostile window: empty, not a panic or a huge expansion.
        assert!(planner_events_from_store(&store, dt(22, 0, 0), dt(21, 0, 0)).is_empty());
        assert!(
            planner_events_from_store(&store, dt(21, 0, 0), dt(21, 0, 0).add_days(400)).is_empty()
        );
    }
}
