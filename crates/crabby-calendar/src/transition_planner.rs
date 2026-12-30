//! Calendar Leap-13: transition planner — travel and preparation
//! buffers between consecutive events.
//!
//! What already existed and is *not* duplicated here: conflict
//! audit/resolution ([`crate::conflict_planner`], overlapping
//! events and how to move them), availability slot search
//! ([`crate::availability`]), multi-attendee scheduling
//! ([`crate::scheduling`]), and reminders ([`crate::reminders`],
//! when to be pinged). None of those answer "can I physically get
//! from this event to the next one, when must I leave, and where
//! does the prep/travel time collide with the event before it?" —
//! a back-to-back pair in different places is not an overlap, so
//! the conflict audit correctly stays silent, yet the day is
//! still impossible.
//!
//! This module is that planner layer, pure and deterministic over
//! occurrence intervals plus their location strings:
//!
//! * [`classify_location`] — a location is virtual (meeting-link /
//!   phone keywords), home (matching the configured home label),
//!   physical (a normalized key), or unknown (empty). Matching is
//!   by normalized key, so "Office,  Room 2" and "office room 2"
//!   are the same place; it is string matching, not geocoding.
//! * [`plan_transitions`] — consecutive kept events form legs when
//!   the gap is within the configured horizon (a longer gap is an
//!   independent start, counted, not a leg). Each leg estimates
//!   travel (same-place, virtual, caller override for a location
//!   pair, configured default, or honestly *unknown* when a
//!   location is missing and no unknown-estimate is configured),
//!   adds the next event's prep time, and reports gap, required,
//!   slack, leave-by, and severity (comfortable / tight /
//!   impossible / unknown / overlap) with ranked proposals:
//!   shift the next event, shorten the previous, drop prep, or
//!   accept a stated late arrival. Prep and travel also become
//!   explicit buffer blocks, checked for collision with every
//!   other kept event; optional home departure/return buffers
//!   cover the first and last event of the window.
//! * [`validate_transition_config`] — out-of-range minutes,
//!   duplicate/conflicting route overrides, self-overrides, and
//!   empty home labels are diagnosed; planning clamps rather than
//!   panicking on hostile values.
//!
//! Honest limits, stated plainly: there is no geocoding, traffic,
//! transit timetable, or map lookup here — travel minutes are the
//! caller's estimates (defaults and per-pair overrides), and an
//! unknown location yields an unknown verdict unless the caller
//! supplies an estimate. Times are the stored wall-clock frame
//! the occurrence expansion already produced (the scheduling
//! convention); no timezone conversion is invented. Planning
//! only: nothing is moved, shortened, declined, or written back;
//! applying a proposal is the host's explicit edit.

use std::collections::{HashMap, HashSet};

use crate::datetime::DateTime;
use crate::model::{CalendarStore, EventStatus};
use crate::textfold::char_count_exceeds;

/// Most events one plan considers; extras are counted truncated.
pub const MAX_TRANSITION_EVENTS: usize = 10_000;
/// Most caller route overrides considered.
pub const MAX_TRAVEL_OVERRIDES: usize = 512;
/// Longest location string classified (chars); longer is cut for
/// keying and diagnosed through the report's invalid count only
/// when the event itself is unusable.
pub const MAX_LOCATION_CHARS: usize = 500;
/// Largest travel estimate accepted (minutes, one day).
pub const MAX_TRAVEL_MINUTES: u32 = 24 * 60;
/// Largest prep estimate accepted (minutes, half a day).
pub const MAX_PREP_MINUTES: u32 = 12 * 60;
/// Widest gap still treated as a transition leg (minutes, a week).
pub const MAX_TRANSITION_GAP_MINUTES: i64 = 7 * 24 * 60;
/// Longest travel-mode label on an override (chars).
pub const MAX_TRAVEL_MODE_CHARS: usize = 60;

/// What a location string means for travel purposes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LocationKind {
    /// Empty: travel cannot be estimated from the event alone.
    Unknown,
    /// Meeting link / phone / online: no physical travel.
    Virtual,
    /// The configured home label.
    Home,
    /// A physical place, keyed by its normalized string.
    Physical,
}

impl LocationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LocationKind::Unknown => "unknown",
            LocationKind::Virtual => "virtual",
            LocationKind::Home => "home",
            LocationKind::Physical => "physical",
        }
    }
}

/// A location string plus its normalized key and kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifiedLocation {
    pub raw: String,
    /// Normalized key: lowercase alphanumeric words, single spaces.
    pub key: String,
    pub kind: LocationKind,
}

/// Normalize a location for keying: lowercase, punctuation becomes
/// spaces, whitespace collapses. Bounded to
/// [`MAX_LOCATION_CHARS`] input chars.
pub fn normalize_location(raw: &str) -> String {
    let mut key = String::new();
    let mut last_space = true;
    for ch in raw.chars().take(MAX_LOCATION_CHARS) {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                key.push(lower);
            }
            last_space = false;
        } else if !last_space {
            key.push(' ');
            last_space = true;
        }
    }
    key.trim_end().to_string()
}

const VIRTUAL_WORDS: &[&str] = &[
    "zoom",
    "webex",
    "skype",
    "facetime",
    "virtual",
    "online",
    "phone",
    "telephone",
    "teams",
    "gotomeeting",
    "hangouts",
    "meet",
    "call",
    "video",
    "remote",
];

/// Classify `raw` against the optional home label. Virtual
/// detection is keyword-based (meeting services, phone/online
/// words, URLs) and deliberately conservative: a bare room name
/// stays physical.
pub fn classify_location(raw: &str, home_location: Option<&str>) -> ClassifiedLocation {
    let key = normalize_location(raw);
    let kind = if key.is_empty() {
        LocationKind::Unknown
    } else if home_location
        .map(normalize_location)
        .is_some_and(|home| !home.is_empty() && home == key)
        || key == "home"
    {
        LocationKind::Home
    } else if raw.contains("://")
        || key.starts_with("www ")
        || key.split(' ').any(|word| VIRTUAL_WORDS.contains(&word))
    {
        LocationKind::Virtual
    } else {
        LocationKind::Physical
    };
    ClassifiedLocation {
        raw: raw.trim().chars().take(MAX_LOCATION_CHARS).collect(),
        key,
        kind,
    }
}

/// One occurrence as the transition planner sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionEvent {
    pub event_id: String,
    pub calendar_id: String,
    pub title: String,
    pub location: String,
    pub start: DateTime,
    pub end: DateTime,
    pub all_day: bool,
    pub busy: bool,
    pub status: EventStatus,
    /// Per-event prep override; `None` uses the config default.
    pub prep_minutes: Option<u32>,
}

impl TransitionEvent {
    pub fn minutes(&self) -> i64 {
        self.start.seconds_until(self.end) / 60
    }
    fn valid(&self) -> bool {
        self.end > self.start && !self.event_id.is_empty()
    }
}

/// Occurrences in `[from, to)` as transition events, with busy /
/// status taken from their series (the conflict-planner
/// convention). Bounded; a hostile window yields an empty vec.
pub fn transition_events_from_store(
    store: &CalendarStore,
    from: DateTime,
    to: DateTime,
) -> Vec<TransitionEvent> {
    if to <= from || from.seconds_until(to) > 366 * 86_400 {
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
        .take(MAX_TRANSITION_EVENTS)
        .map(|occ| {
            let busy = busy_by_id
                .get(occ.event_id.as_str())
                .copied()
                .unwrap_or(true);
            TransitionEvent {
                event_id: occ.event_id,
                calendar_id: occ.calendar_id,
                title: occ.title,
                location: occ.location,
                start: occ.start,
                end: occ.end,
                all_day: occ.all_day,
                busy,
                status: occ.status,
                prep_minutes: None,
            }
        })
        .collect()
}

/// Caller-supplied travel estimate for one location pair. Matching
/// is by normalized key and symmetric (A-to-B also serves B-to-A);
/// the mode label is carried into reasons, never interpreted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TravelOverride {
    pub from_location: String,
    pub to_location: String,
    pub minutes: u32,
    pub mode: String,
}

impl TravelOverride {
    pub fn new(
        from_location: impl Into<String>,
        to_location: impl Into<String>,
        minutes: u32,
    ) -> TravelOverride {
        TravelOverride {
            from_location: from_location.into(),
            to_location: to_location.into(),
            minutes,
            mode: String::new(),
        }
    }
}

/// Planner inputs. All minutes are caller estimates; defaults are
/// stated here, not hidden in the algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionConfig {
    /// Prep minutes before an event with no per-event override.
    pub default_prep_minutes: u32,
    /// Minutes to change rooms at the same physical place.
    pub same_location_minutes: u32,
    /// Minutes to switch when either side is virtual.
    pub virtual_transition_minutes: u32,
    /// Travel estimate between two different physical places with
    /// no override.
    pub default_travel_minutes: u32,
    /// Estimate when a location is unknown; `None` (default) makes
    /// such legs honestly unknown instead of guessed.
    pub unknown_location_minutes: Option<u32>,
    /// Home label for classification and home legs.
    pub home_location: Option<String>,
    /// Emit departure/return buffers for the first/last event.
    pub include_home_legs: bool,
    /// Tentative events form legs (default true: pencilled-in
    /// still occupies the hour).
    pub include_tentative: bool,
    /// Slack at or below this many minutes is "tight".
    pub tight_slack_minutes: i64,
    /// Gaps wider than this are independent starts, not legs.
    pub max_gap_minutes: i64,
    pub overrides: Vec<TravelOverride>,
}

impl Default for TransitionConfig {
    fn default() -> Self {
        TransitionConfig {
            default_prep_minutes: 10,
            same_location_minutes: 5,
            virtual_transition_minutes: 2,
            default_travel_minutes: 30,
            unknown_location_minutes: None,
            home_location: None,
            include_home_legs: false,
            include_tentative: true,
            tight_slack_minutes: 10,
            max_gap_minutes: 12 * 60,
            overrides: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransitionSeverity {
    Error,
    Warning,
}

impl TransitionSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            TransitionSeverity::Error => "error",
            TransitionSeverity::Warning => "warning",
        }
    }
}

/// One config validation finding. Planning clamps out-of-range
/// values and ignores unusable overrides; diagnostics say so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionDiagnostic {
    pub severity: TransitionSeverity,
    pub code: &'static str,
    pub message: String,
}

impl TransitionDiagnostic {
    fn new(severity: TransitionSeverity, code: &'static str, message: String) -> Self {
        TransitionDiagnostic {
            severity,
            code,
            message,
        }
    }
    pub fn describe(&self) -> String {
        format!("[{}] {}", self.severity.as_str(), self.message)
    }
}

/// Validate a config without events: ranges, override sanity,
/// duplicate/conflicting routes.
pub fn validate_transition_config(config: &TransitionConfig) -> Vec<TransitionDiagnostic> {
    let mut out = Vec::new();
    let mut check_minutes = |name: &str, value: u32, max: u32| {
        if value > max {
            out.push(TransitionDiagnostic::new(
                TransitionSeverity::Error,
                "minutes_out_of_range",
                format!("{name} {value} exceeds {max} and is clamped in planning"),
            ));
        }
    };
    check_minutes(
        "default_prep_minutes",
        config.default_prep_minutes,
        MAX_PREP_MINUTES,
    );
    check_minutes(
        "same_location_minutes",
        config.same_location_minutes,
        MAX_TRAVEL_MINUTES,
    );
    check_minutes(
        "virtual_transition_minutes",
        config.virtual_transition_minutes,
        MAX_TRAVEL_MINUTES,
    );
    check_minutes(
        "default_travel_minutes",
        config.default_travel_minutes,
        MAX_TRAVEL_MINUTES,
    );
    if let Some(unknown) = config.unknown_location_minutes {
        check_minutes("unknown_location_minutes", unknown, MAX_TRAVEL_MINUTES);
    }
    if config.tight_slack_minutes < 0 {
        out.push(TransitionDiagnostic::new(
            TransitionSeverity::Warning,
            "negative_tight_slack",
            "tight_slack_minutes is negative; only impossible legs will be flagged".to_string(),
        ));
    }
    if config.max_gap_minutes <= 0 || config.max_gap_minutes > MAX_TRANSITION_GAP_MINUTES {
        out.push(TransitionDiagnostic::new(
            TransitionSeverity::Error,
            "gap_out_of_range",
            format!(
                "max_gap_minutes {} is outside 1..={MAX_TRANSITION_GAP_MINUTES} and is clamped",
                config.max_gap_minutes
            ),
        ));
    }
    if let Some(home) = &config.home_location {
        if normalize_location(home).is_empty() {
            out.push(TransitionDiagnostic::new(
                TransitionSeverity::Warning,
                "empty_home_location",
                "home_location is empty and classifies nothing as home".to_string(),
            ));
        }
    }
    if config.include_home_legs && config.home_location.is_none() {
        out.push(TransitionDiagnostic::new(
            TransitionSeverity::Warning,
            "home_legs_without_home",
            "include_home_legs is set but no home_location is configured; no home buffers \
             are emitted"
                .to_string(),
        ));
    }
    if config.overrides.len() > MAX_TRAVEL_OVERRIDES {
        out.push(TransitionDiagnostic::new(
            TransitionSeverity::Error,
            "too_many_overrides",
            format!(
                "{} overrides supplied, at most {MAX_TRAVEL_OVERRIDES} are considered",
                config.overrides.len()
            ),
        ));
    }
    let mut routes: HashMap<(String, String), u32> = HashMap::new();
    for route in config.overrides.iter().take(MAX_TRAVEL_OVERRIDES) {
        let from = normalize_location(&route.from_location);
        let to = normalize_location(&route.to_location);
        if from.is_empty() || to.is_empty() {
            out.push(TransitionDiagnostic::new(
                TransitionSeverity::Error,
                "override_empty_location",
                "a travel override names an empty location and is ignored".to_string(),
            ));
            continue;
        }
        if from == to {
            out.push(TransitionDiagnostic::new(
                TransitionSeverity::Warning,
                "override_same_location",
                format!(
                    "travel override for '{from}' to itself is ignored; \
                     same_location_minutes governs that case"
                ),
            ));
            continue;
        }
        if route.minutes > MAX_TRAVEL_MINUTES {
            out.push(TransitionDiagnostic::new(
                TransitionSeverity::Error,
                "override_minutes_out_of_range",
                format!(
                    "travel override '{from}' to '{to}' is {} minutes, over \
                     {MAX_TRAVEL_MINUTES}; clamped",
                    route.minutes
                ),
            ));
        }
        if char_count_exceeds(&route.mode, MAX_TRAVEL_MODE_CHARS) {
            out.push(TransitionDiagnostic::new(
                TransitionSeverity::Warning,
                "override_mode_too_long",
                format!("travel override '{from}' to '{to}' mode label is truncated in reasons"),
            ));
        }
        let pair = if from <= to {
            (from.clone(), to.clone())
        } else {
            (to.clone(), from.clone())
        };
        match routes.get(&pair) {
            Some(existing) if *existing != route.minutes => {
                out.push(TransitionDiagnostic::new(
                    TransitionSeverity::Warning,
                    "conflicting_override",
                    format!(
                        "conflicting travel overrides for '{}' and '{}': {} vs {} minutes; \
                         the first wins",
                        pair.0, pair.1, existing, route.minutes
                    ),
                ));
            }
            Some(_) => {
                out.push(TransitionDiagnostic::new(
                    TransitionSeverity::Warning,
                    "duplicate_override",
                    format!(
                        "duplicate travel override for '{}' and '{}'",
                        pair.0, pair.1
                    ),
                ));
            }
            None => {
                routes.insert(pair, route.minutes);
            }
        }
    }
    out
}

/// How a leg's travel estimate was derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TravelSource {
    SameLocation,
    Virtual,
    Override,
    Default,
    UnknownEstimate,
    Unknown,
}

impl TravelSource {
    pub fn as_str(self) -> &'static str {
        match self {
            TravelSource::SameLocation => "same-location",
            TravelSource::Virtual => "virtual",
            TravelSource::Override => "caller override",
            TravelSource::Default => "configured default",
            TravelSource::UnknownEstimate => "unknown-location estimate",
            TravelSource::Unknown => "unknown",
        }
    }
}

/// Leg verdict. `Unknown` means travel could not be estimated;
/// it is never silently treated as comfortable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LegSeverity {
    Comfortable,
    Tight,
    Impossible,
    Unknown,
    Overlap,
}

impl LegSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            LegSeverity::Comfortable => "comfortable",
            LegSeverity::Tight => "tight",
            LegSeverity::Impossible => "impossible",
            LegSeverity::Unknown => "unknown",
            LegSeverity::Overlap => "overlap",
        }
    }
}

/// A concrete fix for a leg, in minutes, described for a human.
/// Proposals are plans only; applying one is a host edit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProposalKind {
    LeaveBy,
    ShiftNextLater,
    ShortenPrevious,
    DropPrep,
    AcceptLateArrival,
    ConfirmLocation,
}

impl ProposalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ProposalKind::LeaveBy => "leave-by",
            ProposalKind::ShiftNextLater => "shift-next-later",
            ProposalKind::ShortenPrevious => "shorten-previous",
            ProposalKind::DropPrep => "drop-prep",
            ProposalKind::AcceptLateArrival => "accept-late-arrival",
            ProposalKind::ConfirmLocation => "confirm-location",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionProposal {
    pub kind: ProposalKind,
    pub minutes: i64,
    pub description: String,
}

/// One transition between consecutive kept events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionLeg {
    pub from_event_id: String,
    pub to_event_id: String,
    pub from_title: String,
    pub to_title: String,
    pub from_location: ClassifiedLocation,
    pub to_location: ClassifiedLocation,
    /// Minutes from the previous event's end to the next start;
    /// negative when the events overlap.
    pub gap_minutes: i64,
    pub travel_minutes: Option<u32>,
    pub travel_source: TravelSource,
    pub prep_minutes: u32,
    /// Travel + prep, when travel is known.
    pub required_minutes: Option<i64>,
    /// Gap - required; negative means the leg cannot be made.
    pub slack_minutes: Option<i64>,
    /// Latest departure from the previous location that still
    /// arrives prepped, when travel is known.
    pub leave_by: Option<DateTime>,
    pub severity: LegSeverity,
    pub reasons: Vec<String>,
    pub proposals: Vec<TransitionProposal>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BufferKind {
    Prep,
    Travel,
    TravelFromHome,
    TravelToHome,
}

impl BufferKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BufferKind::Prep => "prep",
            BufferKind::Travel => "travel",
            BufferKind::TravelFromHome => "travel-from-home",
            BufferKind::TravelToHome => "travel-to-home",
        }
    }
}

/// An explicit prep/travel block on the timeline, with any
/// collision against kept events stated in minutes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BufferBlock {
    pub event_id: String,
    pub title: String,
    pub kind: BufferKind,
    pub start: DateTime,
    pub end: DateTime,
    pub conflicts_with_event_id: Option<String>,
    pub conflict_minutes: i64,
    pub description: String,
}

/// Aggregate outcome; every skipped event is counted by reason.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransitionReport {
    pub events_considered: usize,
    pub events_truncated: usize,
    pub events_kept: usize,
    pub skipped_all_day: usize,
    pub skipped_cancelled: usize,
    pub skipped_transparent: usize,
    pub skipped_tentative: usize,
    pub invalid_events: usize,
    pub legs: usize,
    pub independent_gaps: usize,
    pub comfortable_legs: usize,
    pub tight_legs: usize,
    pub impossible_legs: usize,
    pub unknown_legs: usize,
    pub overlap_legs: usize,
    pub buffers: usize,
    pub buffer_conflicts: usize,
    pub home_buffers: usize,
    pub total_travel_minutes: i64,
    pub total_prep_minutes: i64,
    pub worst_slack_minutes: Option<i64>,
}

/// A full transition plan: legs, buffer blocks, diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionPlan {
    pub legs: Vec<TransitionLeg>,
    pub buffers: Vec<BufferBlock>,
    pub report: TransitionReport,
    pub diagnostics: Vec<TransitionDiagnostic>,
}

impl TransitionPlan {
    pub fn summary(&self) -> String {
        let r = &self.report;
        format!(
            "transition plan: {} leg(s) over {} event(s): {} comfortable, {} tight, \
             {} impossible, {} unknown, {} overlap; {} buffer(s), {} colliding; \
             nothing moved",
            r.legs,
            r.events_kept,
            r.comfortable_legs,
            r.tight_legs,
            r.impossible_legs,
            r.unknown_legs,
            r.overlap_legs,
            r.buffers,
            r.buffer_conflicts
        )
    }
    pub fn describe_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary()];
        for d in &self.diagnostics {
            lines.push(d.describe());
        }
        for leg in &self.legs {
            if leg.severity != LegSeverity::Comfortable {
                lines.push(format!(
                    "{} leg '{}' -> '{}': gap {} min, slack {}",
                    leg.severity.as_str(),
                    leg.from_title,
                    leg.to_title,
                    leg.gap_minutes,
                    leg.slack_minutes
                        .map(|s| format!("{s} min"))
                        .unwrap_or_else(|| "unknown".to_string())
                ));
            }
        }
        lines
    }
}

fn clamped(value: u32, max: u32) -> u32 {
    value.min(max)
}

/// Travel estimate between two classified locations.
fn estimate_travel(
    from: &ClassifiedLocation,
    to: &ClassifiedLocation,
    config: &TransitionConfig,
    routes: &HashMap<(String, String), (u32, String)>,
) -> (Option<u32>, TravelSource, Option<String>) {
    if from.kind == LocationKind::Virtual || to.kind == LocationKind::Virtual {
        return (
            Some(clamped(
                config.virtual_transition_minutes,
                MAX_TRAVEL_MINUTES,
            )),
            TravelSource::Virtual,
            None,
        );
    }
    if !from.key.is_empty() && from.key == to.key {
        return (
            Some(clamped(config.same_location_minutes, MAX_TRAVEL_MINUTES)),
            TravelSource::SameLocation,
            None,
        );
    }
    if from.kind == LocationKind::Unknown || to.kind == LocationKind::Unknown {
        return match config.unknown_location_minutes {
            Some(minutes) => (
                Some(clamped(minutes, MAX_TRAVEL_MINUTES)),
                TravelSource::UnknownEstimate,
                None,
            ),
            None => (None, TravelSource::Unknown, None),
        };
    }
    let pair = if from.key <= to.key {
        (from.key.clone(), to.key.clone())
    } else {
        (to.key.clone(), from.key.clone())
    };
    if let Some((minutes, mode)) = routes.get(&pair) {
        let mode = if mode.trim().is_empty() {
            None
        } else {
            Some(
                mode.trim()
                    .chars()
                    .take(MAX_TRAVEL_MODE_CHARS)
                    .collect::<String>(),
            )
        };
        return (
            Some(clamped(*minutes, MAX_TRAVEL_MINUTES)),
            TravelSource::Override,
            mode,
        );
    }
    (
        Some(clamped(config.default_travel_minutes, MAX_TRAVEL_MINUTES)),
        TravelSource::Default,
        None,
    )
}

fn proposals_for(
    severity: LegSeverity,
    slack: Option<i64>,
    prep_minutes: u32,
    previous_minutes: i64,
    leave_by: Option<DateTime>,
) -> Vec<TransitionProposal> {
    let mut out = Vec::new();
    match severity {
        LegSeverity::Comfortable => {
            if let Some(leave_by) = leave_by {
                out.push(TransitionProposal {
                    kind: ProposalKind::LeaveBy,
                    minutes: slack.unwrap_or(0),
                    description: format!("leave by {leave_by} at the latest"),
                });
            }
        }
        LegSeverity::Tight => {
            if let Some(leave_by) = leave_by {
                out.push(TransitionProposal {
                    kind: ProposalKind::LeaveBy,
                    minutes: slack.unwrap_or(0),
                    description: format!("tight: leave by {leave_by} sharp, no overrun room"),
                });
            }
            if prep_minutes > 0 {
                out.push(TransitionProposal {
                    kind: ProposalKind::DropPrep,
                    minutes: i64::from(prep_minutes),
                    description: format!("dropping prep buys {} minute(s) of slack", prep_minutes),
                });
            }
        }
        LegSeverity::Impossible | LegSeverity::Overlap => {
            let shortfall = -slack.unwrap_or(0);
            out.push(TransitionProposal {
                kind: ProposalKind::ShiftNextLater,
                minutes: shortfall,
                description: format!(
                    "shift the next event {shortfall} minute(s) later to make the leg"
                ),
            });
            if previous_minutes > shortfall {
                out.push(TransitionProposal {
                    kind: ProposalKind::ShortenPrevious,
                    minutes: shortfall,
                    description: format!("or end the previous event {shortfall} minute(s) early"),
                });
            }
            if prep_minutes > 0 && i64::from(prep_minutes) >= shortfall {
                out.push(TransitionProposal {
                    kind: ProposalKind::DropPrep,
                    minutes: i64::from(prep_minutes),
                    description: format!("or drop the {} minute(s) of prep entirely", prep_minutes),
                });
            }
            out.push(TransitionProposal {
                kind: ProposalKind::AcceptLateArrival,
                minutes: shortfall,
                description: format!(
                    "or accept arriving {shortfall} minute(s) late (prep included)"
                ),
            });
        }
        LegSeverity::Unknown => {
            out.push(TransitionProposal {
                kind: ProposalKind::ConfirmLocation,
                minutes: 0,
                description:
                    "confirm the missing location, or configure an unknown-location estimate"
                        .to_string(),
            });
        }
    }
    out
}

/// Plan transitions over `events`. Pure: inputs are not mutated
/// and nothing is written back anywhere.
pub fn plan_transitions(events: &[TransitionEvent], config: &TransitionConfig) -> TransitionPlan {
    let diagnostics = validate_transition_config(config);
    let max_gap = config.max_gap_minutes.clamp(1, MAX_TRANSITION_GAP_MINUTES);
    let home = config.home_location.as_deref();

    let mut routes: HashMap<(String, String), (u32, String)> = HashMap::new();
    for route in config.overrides.iter().take(MAX_TRAVEL_OVERRIDES) {
        let from = normalize_location(&route.from_location);
        let to = normalize_location(&route.to_location);
        if from.is_empty() || to.is_empty() || from == to {
            continue;
        }
        let pair = if from <= to { (from, to) } else { (to, from) };
        routes
            .entry(pair)
            .or_insert_with(|| (route.minutes, route.mode.clone()));
    }

    let considered = &events[..events.len().min(MAX_TRANSITION_EVENTS)];
    let mut report = TransitionReport {
        events_considered: considered.len(),
        events_truncated: events.len() - considered.len(),
        ..TransitionReport::default()
    };
    let mut kept: Vec<&TransitionEvent> = Vec::new();
    for event in considered {
        if !event.valid() {
            report.invalid_events += 1;
        } else if event.status == EventStatus::Cancelled {
            report.skipped_cancelled += 1;
        } else if event.all_day {
            report.skipped_all_day += 1;
        } else if !event.busy {
            report.skipped_transparent += 1;
        } else if event.status == EventStatus::Tentative && !config.include_tentative {
            report.skipped_tentative += 1;
        } else {
            kept.push(event);
        }
    }
    kept.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.event_id.cmp(&b.event_id))
    });
    report.events_kept = kept.len();
    let locations: Vec<ClassifiedLocation> = kept
        .iter()
        .map(|e| classify_location(&e.location, home))
        .collect();
    let prep_of = |event: &TransitionEvent| {
        clamped(
            event.prep_minutes.unwrap_or(config.default_prep_minutes),
            MAX_PREP_MINUTES,
        )
    };

    let mut legs: Vec<TransitionLeg> = Vec::new();
    let mut buffers: Vec<BufferBlock> = Vec::new();
    let mut seen_buffer_keys: HashSet<(String, BufferKind, DateTime)> = HashSet::new();
    let mut push_buffer = |buffers: &mut Vec<BufferBlock>,
                           event: &TransitionEvent,
                           kind: BufferKind,
                           start: DateTime,
                           end: DateTime,
                           description: String| {
        if end <= start {
            return;
        }
        if !seen_buffer_keys.insert((event.event_id.clone(), kind, start)) {
            return;
        }
        buffers.push(BufferBlock {
            event_id: event.event_id.clone(),
            title: event.title.clone(),
            kind,
            start,
            end,
            conflicts_with_event_id: None,
            conflict_minutes: 0,
            description,
        });
    };

    for (index, event) in kept.iter().enumerate() {
        let prep = prep_of(event);
        report.total_prep_minutes += i64::from(prep);
        if prep > 0 {
            push_buffer(
                &mut buffers,
                event,
                BufferKind::Prep,
                event.start.add_minutes(-i64::from(prep)),
                event.start,
                format!("{prep} minute(s) prep before '{}'", event.title),
            );
        }
        if index + 1 >= kept.len() {
            break;
        }
        let next = kept[index + 1];
        let gap = event.end.seconds_until(next.start) / 60;
        if gap > max_gap {
            report.independent_gaps += 1;
            continue;
        }
        let from_location = locations[index].clone();
        let to_location = locations[index + 1].clone();
        let (travel, source, mode) = estimate_travel(&from_location, &to_location, config, &routes);
        let next_prep = prep_of(next);
        let required = travel.map(|t| i64::from(t) + i64::from(next_prep));
        let slack = required.map(|r| gap - r);
        let leave_by = required.map(|r| next.start.add_minutes(-r));
        let severity = if gap < 0 {
            LegSeverity::Overlap
        } else if travel.is_none() {
            LegSeverity::Unknown
        } else if slack.is_some_and(|s| s < 0) {
            LegSeverity::Impossible
        } else if slack.is_some_and(|s| s <= config.tight_slack_minutes) {
            LegSeverity::Tight
        } else {
            LegSeverity::Comfortable
        };
        let mut reasons = vec![format!(
            "gap {gap} minute(s); '{}' ({}) -> '{}' ({})",
            from_location.raw,
            from_location.kind.as_str(),
            to_location.raw,
            to_location.kind.as_str()
        )];
        match travel {
            Some(minutes) => {
                reasons.push(format!(
                    "travel {minutes} minute(s) via {}{}; prep {next_prep} minute(s)",
                    source.as_str(),
                    mode.map(|m| format!(" ({m})")).unwrap_or_default()
                ));
                report.total_travel_minutes += i64::from(minutes);
                if minutes > 0 {
                    let travel_end = next.start.add_minutes(-i64::from(next_prep));
                    push_buffer(
                        &mut buffers,
                        next,
                        BufferKind::Travel,
                        travel_end.add_minutes(-i64::from(minutes)),
                        travel_end,
                        format!(
                            "{minutes} minute(s) travel to '{}' ({})",
                            next.title,
                            source.as_str()
                        ),
                    );
                }
            }
            None => reasons.push(
                "travel unknown: a location is empty and no unknown-location estimate \
                 is configured"
                    .to_string(),
            ),
        }
        match severity {
            LegSeverity::Comfortable => report.comfortable_legs += 1,
            LegSeverity::Tight => report.tight_legs += 1,
            LegSeverity::Impossible => report.impossible_legs += 1,
            LegSeverity::Unknown => report.unknown_legs += 1,
            LegSeverity::Overlap => report.overlap_legs += 1,
        }
        if let Some(s) = slack {
            report.worst_slack_minutes =
                Some(report.worst_slack_minutes.map_or(s, |worst| worst.min(s)));
        }
        legs.push(TransitionLeg {
            from_event_id: event.event_id.clone(),
            to_event_id: next.event_id.clone(),
            from_title: event.title.clone(),
            to_title: next.title.clone(),
            from_location,
            to_location,
            gap_minutes: gap,
            travel_minutes: travel,
            travel_source: source,
            prep_minutes: next_prep,
            required_minutes: required,
            slack_minutes: slack,
            leave_by,
            severity,
            reasons,
            proposals: proposals_for(severity, slack, next_prep, event.minutes(), leave_by),
        });
    }
    report.legs = legs.len();

    if config.include_home_legs {
        if let Some(home_label) = home.filter(|h| !normalize_location(h).is_empty()) {
            let home_location = classify_location(home_label, home);
            if let (Some(first), Some(first_location)) = (kept.first(), locations.first()) {
                if first_location.kind != LocationKind::Home {
                    let (travel, source, _) =
                        estimate_travel(&home_location, first_location, config, &routes);
                    if let Some(minutes) = travel.filter(|m| *m > 0) {
                        let end = first.start.add_minutes(-i64::from(prep_of(first)));
                        push_buffer(
                            &mut buffers,
                            first,
                            BufferKind::TravelFromHome,
                            end.add_minutes(-i64::from(minutes)),
                            end,
                            format!(
                                "{minutes} minute(s) from home to '{}' ({}); leave by {}",
                                first.title,
                                source.as_str(),
                                end.add_minutes(-i64::from(minutes))
                            ),
                        );
                        report.home_buffers += 1;
                        report.total_travel_minutes += i64::from(minutes);
                    }
                }
            }
            if let (Some(last), Some(last_location)) = (kept.last(), locations.last()) {
                if last_location.kind != LocationKind::Home {
                    let (travel, source, _) =
                        estimate_travel(last_location, &home_location, config, &routes);
                    if let Some(minutes) = travel.filter(|m| *m > 0) {
                        push_buffer(
                            &mut buffers,
                            last,
                            BufferKind::TravelToHome,
                            last.end,
                            last.end.add_minutes(i64::from(minutes)),
                            format!(
                                "{minutes} minute(s) home from '{}' ({})",
                                last.title,
                                source.as_str()
                            ),
                        );
                        report.home_buffers += 1;
                        report.total_travel_minutes += i64::from(minutes);
                    }
                }
            }
        }
    }

    // Buffer collisions against kept events other than the owner.
    for buffer in &mut buffers {
        let mut worst = 0i64;
        let mut worst_id: Option<String> = None;
        for event in &kept {
            if event.event_id == buffer.event_id && buffer.kind != BufferKind::TravelToHome {
                // Prep/travel-to-self ending at its own start cannot
                // collide with itself; travel-home starts at its end.
                continue;
            }
            let overlap_start = buffer.start.max(event.start);
            let overlap_end = buffer.end.min(event.end);
            if overlap_end > overlap_start {
                let minutes = overlap_start.seconds_until(overlap_end) / 60;
                if minutes > worst {
                    worst = minutes;
                    worst_id = Some(event.event_id.clone());
                }
            }
        }
        buffer.conflict_minutes = worst;
        buffer.conflicts_with_event_id = worst_id;
        if worst > 0 {
            report.buffer_conflicts += 1;
        }
    }
    buffers.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.event_id.cmp(&b.event_id))
    });
    report.buffers = buffers.len();

    TransitionPlan {
        legs,
        buffers,
        report,
        diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::Date;
    use crate::model::{Calendar, Event};

    fn dt(day: u32, hour: u32, minute: u32) -> DateTime {
        DateTime::at(Date::new(2026, 12, day).unwrap(), hour, minute)
    }

    fn event(id: &str, location: &str, start: DateTime, end: DateTime) -> TransitionEvent {
        TransitionEvent {
            event_id: id.into(),
            calendar_id: "work".into(),
            title: id.into(),
            location: location.into(),
            start,
            end,
            all_day: false,
            busy: true,
            status: EventStatus::Confirmed,
            prep_minutes: None,
        }
    }

    #[test]
    fn location_classification_and_normalization() {
        assert_eq!(normalize_location("  Office,  Room 2 "), "office room 2");
        assert_eq!(
            classify_location("https://zoom.us/j/123", None).kind,
            LocationKind::Virtual
        );
        assert_eq!(
            classify_location("Phone call", None).kind,
            LocationKind::Virtual
        );
        assert_eq!(classify_location("", None).kind, LocationKind::Unknown);
        assert_eq!(classify_location("Home", None).kind, LocationKind::Home);
        assert_eq!(
            classify_location("12 Elm St", Some("12 elm st.")).kind,
            LocationKind::Home
        );
        assert_eq!(
            classify_location("Callahan Building", None).kind,
            LocationKind::Physical
        );
    }

    #[test]
    fn comfortable_tight_and_impossible_legs() {
        let events = vec![
            event("a", "Office", dt(21, 9, 0), dt(21, 10, 0)),
            // 60 min gap, 30 travel + 10 prep = 20 slack: comfortable.
            event("b", "Client Site", dt(21, 11, 0), dt(21, 12, 0)),
            // 45 min gap, 40 required = 5 slack: tight.
            event("c", "Office", dt(21, 12, 45), dt(21, 13, 30)),
            // 0 min gap at a different place: impossible.
            event("d", "Airport", dt(21, 13, 30), dt(21, 14, 30)),
        ];
        let plan = plan_transitions(&events, &TransitionConfig::default());
        assert_eq!(plan.report.legs, 3);
        assert_eq!(plan.legs[0].severity, LegSeverity::Comfortable);
        assert_eq!(plan.legs[0].slack_minutes, Some(20));
        assert_eq!(plan.legs[0].leave_by, Some(dt(21, 10, 20)));
        assert_eq!(plan.legs[1].severity, LegSeverity::Tight);
        assert_eq!(plan.legs[2].severity, LegSeverity::Impossible);
        assert_eq!(plan.legs[2].slack_minutes, Some(-40));
        let kinds: Vec<ProposalKind> = plan.legs[2].proposals.iter().map(|p| p.kind).collect();
        assert!(kinds.contains(&ProposalKind::ShiftNextLater));
        assert!(kinds.contains(&ProposalKind::AcceptLateArrival));
        assert_eq!(plan.report.worst_slack_minutes, Some(-40));
        assert!(plan.summary().contains("nothing moved"));
    }

    #[test]
    fn same_place_virtual_and_override_estimates() {
        let mut config = TransitionConfig::default();
        config.overrides = vec![TravelOverride {
            mode: "train".into(),
            ..TravelOverride::new("Office", "Airport", 75)
        }];
        let events = vec![
            event("a", "Office, Room 2", dt(21, 9, 0), dt(21, 10, 0)),
            event("b", "office room 2", dt(21, 10, 30), dt(21, 11, 0)),
            event("c", "Zoom", dt(21, 11, 30), dt(21, 12, 0)),
            event("d", "Office", dt(21, 12, 30), dt(21, 13, 0)),
            event("e", "Airport", dt(21, 15, 0), dt(21, 16, 0)),
        ];
        let plan = plan_transitions(&events, &config);
        assert_eq!(plan.legs[0].travel_source, TravelSource::SameLocation);
        assert_eq!(plan.legs[0].travel_minutes, Some(5));
        assert_eq!(plan.legs[1].travel_source, TravelSource::Virtual);
        assert_eq!(plan.legs[1].travel_minutes, Some(2));
        // Virtual -> physical is still a virtual switch.
        assert_eq!(plan.legs[2].travel_source, TravelSource::Virtual);
        assert_eq!(plan.legs[3].travel_source, TravelSource::Override);
        assert_eq!(plan.legs[3].travel_minutes, Some(75));
        assert!(plan.legs[3].reasons.iter().any(|r| r.contains("train")));
        // Overrides are symmetric.
        let reversed = plan_transitions(
            &[
                event("e", "Airport", dt(21, 9, 0), dt(21, 10, 0)),
                event("d", "Office", dt(21, 12, 0), dt(21, 13, 0)),
            ],
            &config,
        );
        assert_eq!(reversed.legs[0].travel_minutes, Some(75));
    }

    #[test]
    fn unknown_location_is_honest_until_estimated() {
        let events = vec![
            event("a", "Office", dt(21, 9, 0), dt(21, 10, 0)),
            event("b", "", dt(21, 10, 5), dt(21, 11, 0)),
        ];
        let plan = plan_transitions(&events, &TransitionConfig::default());
        assert_eq!(plan.legs[0].severity, LegSeverity::Unknown);
        assert_eq!(plan.legs[0].travel_minutes, None);
        assert_eq!(plan.legs[0].slack_minutes, None);
        assert_eq!(
            plan.legs[0].proposals[0].kind,
            ProposalKind::ConfirmLocation
        );
        let mut config = TransitionConfig::default();
        config.unknown_location_minutes = Some(20);
        let plan = plan_transitions(&events, &config);
        assert_eq!(plan.legs[0].travel_source, TravelSource::UnknownEstimate);
        assert_eq!(plan.legs[0].severity, LegSeverity::Impossible);
    }

    #[test]
    fn overlap_skips_and_independent_gaps_are_counted() {
        let mut all_day = event("holiday", "", dt(21, 0, 0), dt(22, 0, 0));
        all_day.all_day = true;
        let mut cancelled = event("gone", "Office", dt(21, 9, 0), dt(21, 10, 0));
        cancelled.status = EventStatus::Cancelled;
        let mut transparent = event("fyi", "Office", dt(21, 9, 0), dt(21, 10, 0));
        transparent.busy = false;
        let mut tentative = event("maybe", "Office", dt(21, 9, 30), dt(21, 10, 30));
        tentative.status = EventStatus::Tentative;
        let events = vec![
            all_day,
            cancelled,
            transparent,
            event("a", "Office", dt(21, 9, 0), dt(21, 10, 0)),
            tentative,
            // Next day: gap beyond the 12h horizon, independent.
            event("b", "Office", dt(22, 9, 0), dt(22, 10, 0)),
            event("bad", "Office", dt(22, 11, 0), dt(22, 11, 0)),
        ];
        let mut config = TransitionConfig::default();
        config.include_tentative = false;
        let plan = plan_transitions(&events, &config);
        assert_eq!(plan.report.skipped_all_day, 1);
        assert_eq!(plan.report.skipped_cancelled, 1);
        assert_eq!(plan.report.skipped_transparent, 1);
        assert_eq!(plan.report.skipped_tentative, 1);
        assert_eq!(plan.report.invalid_events, 1);
        assert_eq!(plan.report.legs, 0);
        assert_eq!(plan.report.independent_gaps, 1);

        // With tentative included, the overlap leg is explicit.
        let plan = plan_transitions(&events, &TransitionConfig::default());
        assert_eq!(plan.report.overlap_legs, 1);
        assert_eq!(plan.legs[0].gap_minutes, -30);
        assert_eq!(plan.legs[0].severity, LegSeverity::Overlap);
    }

    #[test]
    fn buffers_collide_and_home_legs_are_emitted() {
        let mut config = TransitionConfig::default();
        config.home_location = Some("Home".into());
        config.include_home_legs = true;
        config.overrides = vec![TravelOverride::new("Home", "Office", 40)];
        let events = vec![
            event("a", "Office", dt(21, 9, 0), dt(21, 10, 0)),
            // Back-to-back elsewhere: travel+prep buffers run into a.
            event("b", "Client Site", dt(21, 10, 0), dt(21, 11, 0)),
        ];
        let plan = plan_transitions(&events, &config);
        assert_eq!(plan.report.home_buffers, 2);
        let from_home = plan
            .buffers
            .iter()
            .find(|b| b.kind == BufferKind::TravelFromHome)
            .unwrap();
        // 40 travel + 10 prep before 09:00: leave 08:10, arrive 08:50.
        assert_eq!(from_home.start, dt(21, 8, 10));
        assert_eq!(from_home.end, dt(21, 8, 50));
        assert!(from_home.description.contains("leave by"));
        let travel = plan
            .buffers
            .iter()
            .find(|b| b.kind == BufferKind::Travel && b.event_id == "b")
            .unwrap();
        assert_eq!(travel.conflicts_with_event_id.as_deref(), Some("a"));
        assert_eq!(travel.conflict_minutes, 30);
        assert!(plan.report.buffer_conflicts >= 1);
        let to_home = plan
            .buffers
            .iter()
            .find(|b| b.kind == BufferKind::TravelToHome)
            .unwrap();
        assert_eq!(to_home.start, dt(21, 11, 0));
    }

    #[test]
    fn per_event_prep_override_and_drop_prep_proposal() {
        let mut next = event("b", "Office", dt(21, 10, 20), dt(21, 11, 0));
        next.prep_minutes = Some(30);
        let events = vec![event("a", "Office", dt(21, 9, 0), dt(21, 10, 0)), next];
        let plan = plan_transitions(&events, &TransitionConfig::default());
        // Same place 5 + prep 30 = 35 required, 20 gap: short 15,
        // and dropping prep alone covers it.
        assert_eq!(plan.legs[0].prep_minutes, 30);
        assert_eq!(plan.legs[0].slack_minutes, Some(-15));
        assert!(plan.legs[0]
            .proposals
            .iter()
            .any(|p| p.kind == ProposalKind::DropPrep));
    }

    #[test]
    fn config_validation_and_clamping() {
        let mut config = TransitionConfig::default();
        config.default_prep_minutes = 99_999;
        config.max_gap_minutes = 999_999;
        config.include_home_legs = true;
        config.overrides = vec![
            TravelOverride::new("Office", "Airport", 60),
            TravelOverride::new("Airport", "Office", 90),
            TravelOverride::new("Office", "Office", 5),
            TravelOverride::new("", "Airport", 5),
        ];
        let codes: Vec<&str> = validate_transition_config(&config)
            .iter()
            .map(|d| d.code)
            .collect();
        for expected in [
            "minutes_out_of_range",
            "gap_out_of_range",
            "home_legs_without_home",
            "conflicting_override",
            "override_same_location",
            "override_empty_location",
        ] {
            assert!(codes.contains(&expected), "missing {expected}: {codes:?}");
        }
        // Planning with the hostile config clamps, never panics,
        // and the first override wins.
        let plan = plan_transitions(
            &[
                event("a", "Office", dt(21, 9, 0), dt(21, 10, 0)),
                event("b", "Airport", dt(21, 12, 0), dt(21, 13, 0)),
            ],
            &config,
        );
        assert_eq!(plan.legs[0].travel_minutes, Some(60));
        assert_eq!(plan.legs[0].prep_minutes, MAX_PREP_MINUTES);
    }

    #[test]
    fn store_adapter_carries_location_and_busy() {
        let mut store = CalendarStore::default();
        store
            .calendars
            .push(Calendar::new("work", "Work", "#2563EB"));
        let mut a = Event::new("a", "work", "Standup", dt(21, 9, 0), dt(21, 10, 0));
        a.location = "Office".into();
        let mut b = Event::new("b", "work", "Client", dt(21, 10, 15), dt(21, 11, 0));
        b.location = "Client Site".into();
        b.busy = false;
        store.events.push(a);
        store.events.push(b);
        let events = transition_events_from_store(&store, dt(21, 0, 0), dt(22, 0, 0));
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|e| e.location == "Office" && e.busy));
        let plan = plan_transitions(&events, &TransitionConfig::default());
        // The transparent client event is skipped, so no leg.
        assert_eq!(plan.report.skipped_transparent, 1);
        assert_eq!(plan.report.legs, 0);
        assert!(transition_events_from_store(&store, dt(22, 0, 0), dt(21, 0, 0)).is_empty());
        // Duplicate series id: the first series wins, as the
        // old linear `find` returned it.
        let mut dup = Event::new("a", "work", "Duplicate", dt(21, 12, 0), dt(21, 13, 0));
        dup.busy = false;
        store.events.push(dup);
        let events = transition_events_from_store(&store, dt(21, 0, 0), dt(22, 0, 0));
        assert!(events.iter().filter(|e| e.event_id == "a").all(|e| e.busy));
    }
}
