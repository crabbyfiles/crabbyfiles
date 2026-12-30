//! RFC 9074 `VALARM` extensions: `ACKNOWLEDGED`, `PROXIMITY`,
//! and `RELATED-TO` (snooze) parsing/writing plus a delivery
//! planner, layered over the classic RFC 5545 alarm fields.
//!
//! Honest scope: library/planner surface only. Alarms are
//! modelled, written back with escaping/folding, and planned
//! against acknowledgement and location state the host supplies.
//! Nothing here fires an OS notification, tracks location, or
//! proves CalDAV server support for RFC 9074. Two safety rules
//! are structural, not policy: an acknowledged alarm never
//! re-fires, and a proximity alarm never fires on time alone
//! (unknown location state means wait, never guess). Unknown
//! properties and unknown `PROXIMITY`/`RELTYPE` values are
//! preserved verbatim, not dropped or invented.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MAX_ALARM_EXT_BYTES: usize = 1024 * 1024;
pub const MAX_EXTENDED_ALARMS: usize = 1024;
pub const MAX_ALARM_FIELD_BYTES: usize = 8 * 1024;
/// Snooze chains deeper than this are treated as malformed
/// (a runaway client can mint RELATED-TO cycles; planning must
/// terminate).
pub const MAX_SNOOZE_DEPTH: usize = 32;
/// Most unknown properties / relations retained per alarm.
/// Preservation is best-effort (as in `participant`): past
/// the cap extra lines are dropped, so one VALARM filled
/// with `X:y` lines cannot retain hundreds of thousands
/// of strings from a 1 MiB fragment or re-emit them.
pub const MAX_ALARM_PRESERVED_PER_ALARM: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlarmExtError {
    TooLarge,
    TooMany,
    FieldTooLarge,
    ControlCharacter,
    UnterminatedComponent,
}

impl fmt::Display for AlarmExtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AlarmExtError::TooLarge => {
                write!(f, "alarm input exceeds {MAX_ALARM_EXT_BYTES} bytes")
            }
            AlarmExtError::TooMany => write!(f, "more than {MAX_EXTENDED_ALARMS} alarms"),
            AlarmExtError::FieldTooLarge => {
                write!(f, "alarm field exceeds {MAX_ALARM_FIELD_BYTES} bytes")
            }
            AlarmExtError::ControlCharacter => {
                write!(f, "alarm input contains control characters")
            }
            AlarmExtError::UnterminatedComponent => write!(f, "VALARM component not terminated"),
        }
    }
}
impl std::error::Error for AlarmExtError {}
pub type AlarmExtResult<T> = Result<T, AlarmExtError>;

/// RFC 9074 section 5 `PROXIMITY` values; anything else is
/// preserved as `Other` and never fires (we cannot know what
/// location transition it means).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proximity {
    Arrive,
    Depart,
    Other(String),
}

impl Proximity {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "ARRIVE" => Self::Arrive,
            "DEPART" => Self::Depart,
            other => Self::Other(other.to_string()),
        }
    }
    pub fn as_str(&self) -> &str {
        match self {
            Self::Arrive => "ARRIVE",
            Self::Depart => "DEPART",
            Self::Other(s) => s,
        }
    }
    pub fn label(&self) -> String {
        match self {
            Self::Arrive => "on arrival".to_string(),
            Self::Depart => "on departure".to_string(),
            Self::Other(s) => format!("on proximity ({s})"),
        }
    }
}

/// One `RELATED-TO` link. RFC 9074 section 6 registers
/// `RELTYPE=SNOOZE` (this alarm snoozes the referenced one);
/// other reltypes are preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmRelation {
    pub reltype: String,
    pub uid: String,
}

impl AlarmRelation {
    pub fn is_snooze(&self) -> bool {
        self.reltype.eq_ignore_ascii_case("SNOOZE")
    }
}

/// One `VALARM` with its RFC 9074 extensions. Classic fields are
/// kept as written (`trigger` includes its parameters' value
/// only; full parameter fidelity for TRIGGER stays with `ics`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExtendedAlarm {
    pub uid: Option<String>,
    pub action: String,
    pub trigger: Option<String>,
    pub description: Option<String>,
    pub summary: Option<String>,
    /// RFC 9074 section 4: UTC DATE-TIME the user acknowledged
    /// this alarm, kept verbatim. Presence suppresses delivery.
    pub acknowledged: Option<String>,
    pub proximity: Option<Proximity>,
    pub related_to: Vec<AlarmRelation>,
    pub repeat: Option<String>,
    pub duration: Option<String>,
    /// Unknown properties, verbatim `NAME;PARAMS:value` lines.
    pub unknown_properties: Vec<String>,
}

impl ExtendedAlarm {
    pub fn is_acknowledged(&self) -> bool {
        self.acknowledged.is_some()
    }
    /// The UID this alarm snoozes, if it is a snooze alarm.
    pub fn snoozes(&self) -> Option<&str> {
        self.related_to
            .iter()
            .find(|r| r.is_snooze())
            .map(|r| r.uid.as_str())
    }
    pub fn label(&self) -> String {
        let base = self
            .summary
            .as_deref()
            .or(self.description.as_deref())
            .unwrap_or("reminder");
        match &self.proximity {
            Some(p) => format!("{base} ({})", p.label()),
            None => base.to_string(),
        }
    }
}

fn unfold(raw: &str) -> AlarmExtResult<Vec<String>> {
    if raw.len() > MAX_ALARM_EXT_BYTES {
        return Err(AlarmExtError::TooLarge);
    }
    if raw
        .chars()
        .any(|c| c.is_control() && c != '\r' && c != '\n' && c != '\t')
    {
        return Err(AlarmExtError::ControlCharacter);
    }
    let mut lines: Vec<String> = Vec::new();
    for line in raw.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = lines.last_mut() {
                last.push_str(&line[1..]);
                continue;
            }
        }
        lines.push(line.trim_end_matches('\r').to_string());
    }
    Ok(lines)
}

use crate::ics::unescape_text;

fn escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            other => out.push(other),
        }
    }
    out
}

/// Split `NAME;PARAM=value;PARAM=value:value` into name, params,
/// value. The value may itself contain `:` and `;`.
fn split_property(line: &str) -> Option<(String, Vec<(String, String)>, String)> {
    let (head, value) = line.split_once(':')?;
    let mut parts = head.split(';');
    let name = parts.next()?.trim().to_ascii_uppercase();
    let params = parts
        .filter_map(|p| {
            p.split_once('=')
                .map(|(k, v)| (k.trim().to_ascii_uppercase(), v.trim().to_string()))
        })
        .collect();
    Some((name, params, value.to_string()))
}

/// Parse every `VALARM` component in an ICS document (or a bare
/// VALARM fragment). Alarms nested anywhere are collected in
/// document order; other components are skipped, not errors.
pub fn parse_extended_alarms(raw: &str) -> AlarmExtResult<Vec<ExtendedAlarm>> {
    let lines = unfold(raw)?;
    let mut alarms = Vec::new();
    let mut current: Option<ExtendedAlarm> = None;
    for line in &lines {
        let upper = line.trim().to_ascii_uppercase();
        if upper == "BEGIN:VALARM" {
            if current.is_some() {
                return Err(AlarmExtError::UnterminatedComponent);
            }
            if alarms.len() >= MAX_EXTENDED_ALARMS {
                return Err(AlarmExtError::TooMany);
            }
            current = Some(ExtendedAlarm::default());
            continue;
        }
        if upper == "END:VALARM" {
            let alarm = current.take().ok_or(AlarmExtError::UnterminatedComponent)?;
            alarms.push(alarm);
            continue;
        }
        let Some(alarm) = current.as_mut() else {
            continue;
        };
        if line.len() > MAX_ALARM_FIELD_BYTES {
            return Err(AlarmExtError::FieldTooLarge);
        }
        let Some((name, params, value)) = split_property(line.trim()) else {
            if alarm.unknown_properties.len() < MAX_ALARM_PRESERVED_PER_ALARM {
                alarm.unknown_properties.push(line.trim().to_string());
            }
            continue;
        };
        match name.as_str() {
            "UID" => alarm.uid = Some(value.trim().to_string()),
            "ACTION" => alarm.action = value.trim().to_ascii_uppercase(),
            "TRIGGER" => alarm.trigger = Some(value.trim().to_string()),
            "DESCRIPTION" => alarm.description = Some(unescape_text(value.trim())),
            "SUMMARY" => alarm.summary = Some(unescape_text(value.trim())),
            "ACKNOWLEDGED" => alarm.acknowledged = Some(value.trim().to_string()),
            "PROXIMITY" => alarm.proximity = Some(Proximity::parse(&value)),
            "RELATED-TO" => {
                let reltype = params
                    .iter()
                    .find(|(k, _)| k == "RELTYPE")
                    .map(|(_, v)| v.to_ascii_uppercase())
                    .unwrap_or_else(|| "PARENT".to_string());
                if alarm.related_to.len() < MAX_ALARM_PRESERVED_PER_ALARM {
                    alarm.related_to.push(AlarmRelation {
                        reltype,
                        uid: value.trim().to_string(),
                    });
                }
            }
            "REPEAT" => alarm.repeat = Some(value.trim().to_string()),
            "DURATION" => alarm.duration = Some(value.trim().to_string()),
            _ => {
                let upper = line.trim().to_ascii_uppercase();
                if !upper.starts_with("BEGIN:")
                    && !upper.starts_with("END:")
                    && alarm.unknown_properties.len() < MAX_ALARM_PRESERVED_PER_ALARM
                {
                    alarm.unknown_properties.push(line.trim().to_string());
                }
            }
        }
    }
    if current.is_some() {
        return Err(AlarmExtError::UnterminatedComponent);
    }
    Ok(alarms)
}

fn fold_line(line: &str, out: &mut String) {
    // Fold at 75 octets on char boundaries (RFC 5545 3.1):
    // foundation's greedy 75/74-octet fold is the same split.
    foundation::text::fold_line(line, out)
}

/// Serialize one alarm back to a `VALARM` component, preserving
/// unknown properties verbatim. Field values are escaped so a
/// stored description cannot inject ICS lines.
/// Token fields (ACTION, RELTYPE): alphanumerics and `-`
/// only, so stored data cannot inject parameters/lines.
fn safe_token(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect()
}

/// Raw value fields (TRIGGER, REPEAT, ...): strip controls
/// and structural separators that could break the line.
fn safe_value(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, ';' | ',' | ':'))
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn write_extended_alarm(alarm: &ExtendedAlarm) -> String {
    let mut out = String::new();
    fold_line("BEGIN:VALARM", &mut out);
    if let Some(uid) = &alarm.uid {
        fold_line(&format!("UID:{}", escape_text(uid)), &mut out);
    }
    if !alarm.action.is_empty() {
        fold_line(&format!("ACTION:{}", safe_token(&alarm.action)), &mut out);
    }
    if let Some(trigger) = &alarm.trigger {
        fold_line(&format!("TRIGGER:{}", safe_value(trigger)), &mut out);
    }
    if let Some(description) = &alarm.description {
        fold_line(
            &format!("DESCRIPTION:{}", escape_text(description)),
            &mut out,
        );
    }
    if let Some(summary) = &alarm.summary {
        fold_line(&format!("SUMMARY:{}", escape_text(summary)), &mut out);
    }
    if let Some(acknowledged) = &alarm.acknowledged {
        fold_line(
            &format!("ACKNOWLEDGED:{}", safe_value(acknowledged)),
            &mut out,
        );
    }
    if let Some(proximity) = &alarm.proximity {
        fold_line(&format!("PROXIMITY:{}", proximity.as_str()), &mut out);
    }
    for relation in &alarm.related_to {
        fold_line(
            &format!(
                "RELATED-TO;RELTYPE={}:{}",
                safe_token(&relation.reltype),
                escape_text(&relation.uid)
            ),
            &mut out,
        );
    }
    if let Some(repeat) = &alarm.repeat {
        fold_line(&format!("REPEAT:{}", safe_value(repeat)), &mut out);
    }
    if let Some(duration) = &alarm.duration {
        fold_line(&format!("DURATION:{}", safe_value(duration)), &mut out);
    }
    for unknown in &alarm.unknown_properties {
        // Unknown properties are preserved, never as
        // structure: BEGIN/END lines and control-bearing
        // lines are dropped, not emitted.
        let upper = unknown.trim().to_ascii_uppercase();
        if upper.starts_with("BEGIN:") || upper.starts_with("END:") {
            continue;
        }
        if unknown.chars().any(|c| c.is_control()) {
            continue;
        }
        fold_line(unknown, &mut out);
    }
    fold_line("END:VALARM", &mut out);
    out
}

/// Location state as known by the host. `Unknown` is the honest
/// default when no location source is wired: proximity alarms
/// wait rather than fire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LocationState {
    #[default]
    Unknown,
    Arrived,
    Departed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlarmDecision {
    /// Time-triggered and due (host asserted due-ness), not
    /// acknowledged, no proximity gate: deliver now.
    Deliver,
    /// Acknowledged (in the document or by the host): never
    /// re-fire, even if still listed as due.
    SuppressAcknowledged,
    /// Proximity gate not yet satisfied (or location unknown).
    AwaitProximity { wanted: Proximity },
    /// Proximity transition observed: deliver now.
    DeliverProximity,
    /// A snooze of this alarm exists and is itself pending:
    /// this instance stays quiet until the snooze resolves.
    SnoozedBy { snooze_uid: String },
    /// Not due yet, or a snooze whose parent is unknown/gone.
    Wait,
    /// Structurally unusable (duplicate UID, snooze cycle,
    /// unknown proximity): surfaced, never fired.
    Invalid { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmPlanEntry {
    pub uid: Option<String>,
    pub label: String,
    pub decision: AlarmDecision,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlarmDeliveryPlan {
    pub entries: Vec<AlarmPlanEntry>,
    pub warnings: Vec<String>,
}

impl AlarmDeliveryPlan {
    pub fn deliverable(&self) -> impl Iterator<Item = &AlarmPlanEntry> {
        self.entries.iter().filter(|e| {
            matches!(
                e.decision,
                AlarmDecision::Deliver | AlarmDecision::DeliverProximity
            )
        })
    }
}

/// Plan delivery for a set of alarms.
///
/// `due_uids` is the host's time-based due set (trigger math
/// stays with `model`/`reminders`); `acknowledged_uids` adds
/// host-side acknowledgements on top of in-document
/// `ACKNOWLEDGED`. Rules, in order: duplicate UIDs are invalid;
/// acknowledged suppresses everything; a pending snooze quiets
/// its parent; proximity gates on location state and never on
/// time; snooze cycles and over-deep chains are invalid.
pub fn plan_alarm_delivery(
    alarms: &[ExtendedAlarm],
    due_uids: &BTreeSet<String>,
    acknowledged_uids: &BTreeSet<String>,
    location: LocationState,
) -> AlarmDeliveryPlan {
    let mut plan = AlarmDeliveryPlan::default();
    let mut by_uid: BTreeMap<&str, &ExtendedAlarm> = BTreeMap::new();
    let mut duplicate_uids: BTreeSet<&str> = BTreeSet::new();
    for alarm in alarms {
        if let Some(uid) = alarm.uid.as_deref() {
            if by_uid.contains_key(uid) {
                duplicate_uids.insert(uid);
            } else {
                by_uid.insert(uid, alarm);
            }
        }
    }
    // Parent UID -> snooze alarm that quiets it (first wins).
    let mut snoozed_by: BTreeMap<&str, &ExtendedAlarm> = BTreeMap::new();
    for alarm in alarms {
        if let Some(parent) = alarm.snoozes() {
            snoozed_by.entry(parent).or_insert(alarm);
        }
    }
    for alarm in alarms {
        let decision = decide(
            alarm,
            &by_uid,
            &duplicate_uids,
            &snoozed_by,
            due_uids,
            acknowledged_uids,
            location,
            &mut plan.warnings,
        );
        plan.entries.push(AlarmPlanEntry {
            uid: alarm.uid.clone(),
            label: alarm.label(),
            decision,
        });
    }
    plan
}

#[allow(clippy::too_many_arguments)]
fn decide(
    alarm: &ExtendedAlarm,
    by_uid: &BTreeMap<&str, &ExtendedAlarm>,
    duplicate_uids: &BTreeSet<&str>,
    snoozed_by: &BTreeMap<&str, &ExtendedAlarm>,
    due_uids: &BTreeSet<String>,
    acknowledged_uids: &BTreeSet<String>,
    location: LocationState,
    warnings: &mut Vec<String>,
) -> AlarmDecision {
    if let Some(uid) = alarm.uid.as_deref() {
        if duplicate_uids.contains(uid) {
            return AlarmDecision::Invalid {
                reason: format!("duplicate alarm UID {uid}"),
            };
        }
    }
    let acknowledged = alarm.is_acknowledged()
        || alarm
            .uid
            .as_deref()
            .is_some_and(|uid| acknowledged_uids.contains(uid));
    if acknowledged {
        return AlarmDecision::SuppressAcknowledged;
    }
    // Snooze-chain sanity: walk parents, detect cycles/depth.
    if let Some(parent) = alarm.snoozes() {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut cursor = Some(parent);
        let mut depth = 0usize;
        while let Some(uid) = cursor {
            depth += 1;
            if depth > MAX_SNOOZE_DEPTH || !seen.insert(uid) {
                return AlarmDecision::Invalid {
                    reason: "snooze chain cycle or too deep".to_string(),
                };
            }
            cursor = by_uid.get(uid).and_then(|a| a.snoozes());
        }
        if !by_uid.contains_key(parent) {
            warnings.push(format!(
                "snooze alarm references unknown parent {parent}; waiting"
            ));
            return AlarmDecision::Wait;
        }
    }
    // A pending (unacknowledged) snooze quiets its parent.
    if let Some(uid) = alarm.uid.as_deref() {
        if let Some(snooze) = snoozed_by.get(uid) {
            let snooze_acknowledged = snooze.is_acknowledged()
                || snooze
                    .uid
                    .as_deref()
                    .is_some_and(|u| acknowledged_uids.contains(u));
            if !snooze_acknowledged {
                return AlarmDecision::SnoozedBy {
                    snooze_uid: snooze.uid.clone().unwrap_or_default(),
                };
            }
        }
    }
    if let Some(proximity) = &alarm.proximity {
        return match (proximity, location) {
            (Proximity::Arrive, LocationState::Arrived)
            | (Proximity::Depart, LocationState::Departed) => AlarmDecision::DeliverProximity,
            (Proximity::Other(v), _) => AlarmDecision::Invalid {
                reason: format!("unknown PROXIMITY value {v}; never fires"),
            },
            (wanted, _) => AlarmDecision::AwaitProximity {
                wanted: wanted.clone(),
            },
        };
    }
    let due = alarm
        .uid
        .as_deref()
        .is_some_and(|uid| due_uids.contains(uid));
    if due {
        AlarmDecision::Deliver
    } else {
        AlarmDecision::Wait
    }
}

/// Build the snooze alarm for `parent`: a new alarm related to
/// the parent with `RELTYPE=SNOOZE`, same action/description,
/// trigger left for the host's trigger math (`trigger` as
/// written, e.g. a DATE-TIME or duration). Refuses to snooze an
/// acknowledged alarm (nothing to snooze) or one without a UID
/// (the relation would dangle).
pub fn build_snooze_alarm(
    parent: &ExtendedAlarm,
    new_uid: &str,
    trigger: &str,
) -> Option<ExtendedAlarm> {
    let parent_uid = parent.uid.as_deref()?;
    if parent.is_acknowledged() || new_uid.trim().is_empty() || trigger.trim().is_empty() {
        return None;
    }
    Some(ExtendedAlarm {
        uid: Some(new_uid.trim().to_string()),
        action: if parent.action.is_empty() {
            "DISPLAY".to_string()
        } else {
            parent.action.clone()
        },
        trigger: Some(trigger.trim().to_string()),
        description: parent.description.clone(),
        summary: parent.summary.clone(),
        acknowledged: None,
        proximity: None,
        related_to: vec![AlarmRelation {
            reltype: "SNOOZE".to_string(),
            uid: parent_uid.to_string(),
        }],
        repeat: None,
        duration: None,
        unknown_properties: Vec::new(),
    })
}

/// Stamp an acknowledgement (RFC 9074 section 4) onto an alarm.
/// The timestamp is host-supplied UTC DATE-TIME text; shape is
/// checked (`YYYYMMDDTHHMMSSZ`) so a local-time string cannot
/// silently masquerade as UTC.
pub fn acknowledge_alarm(alarm: &mut ExtendedAlarm, utc_timestamp: &str) -> bool {
    let ts = utc_timestamp.trim();
    let shape_ok = ts.len() == 16
        && ts.as_bytes()[8] == b'T'
        && ts.ends_with('Z')
        && ts
            .chars()
            .enumerate()
            .all(|(i, c)| i == 8 || i == 15 || c.is_ascii_digit());
    if !shape_ok {
        return false;
    }
    alarm.acknowledged = Some(ts.to_string());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:event-1\r\nSUMMARY:Flight\r\nBEGIN:VALARM\r\nUID:alarm-1\r\nACTION:DISPLAY\r\nTRIGGER:-PT30M\r\nDESCRIPTION:Leave soon\r\nEND:VALARM\r\nBEGIN:VALARM\r\nUID:alarm-2\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nDESCRIPTION:Gate\\, now\r\nACKNOWLEDGED:20261218T120000Z\r\nX-CUSTOM;X-P=1:keep-me\r\nEND:VALARM\r\nBEGIN:VALARM\r\nUID:alarm-3\r\nACTION:DISPLAY\r\nDESCRIPTION:Buy milk\r\nPROXIMITY:ARRIVE\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    fn uids(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_extensions_and_preserves_unknown() {
        let alarms = parse_extended_alarms(DOC).unwrap();
        assert_eq!(alarms.len(), 3);
        assert!(!alarms[0].is_acknowledged());
        assert!(alarms[1].is_acknowledged());
        assert_eq!(alarms[1].description.as_deref(), Some("Gate, now"));
        assert_eq!(alarms[1].unknown_properties, ["X-CUSTOM;X-P=1:keep-me"]);
        assert_eq!(alarms[2].proximity, Some(Proximity::Arrive));
        assert!(alarms[2].label().contains("on arrival"));
    }

    #[test]
    fn round_trip_preserves_extensions() {
        let alarms = parse_extended_alarms(DOC).unwrap();
        for alarm in &alarms {
            let written = write_extended_alarm(alarm);
            let reparsed = parse_extended_alarms(&written).unwrap();
            assert_eq!(reparsed.len(), 1);
            assert_eq!(&reparsed[0], alarm);
        }
    }

    #[test]
    fn acknowledged_never_refires_even_when_due() {
        let alarms = parse_extended_alarms(DOC).unwrap();
        let plan = plan_alarm_delivery(
            &alarms,
            &uids(&["alarm-1", "alarm-2", "alarm-3"]),
            &uids(&[]),
            LocationState::Unknown,
        );
        assert_eq!(plan.entries[0].decision, AlarmDecision::Deliver);
        assert_eq!(
            plan.entries[1].decision,
            AlarmDecision::SuppressAcknowledged
        );
        // Proximity waits on unknown location despite being due.
        assert_eq!(
            plan.entries[2].decision,
            AlarmDecision::AwaitProximity {
                wanted: Proximity::Arrive
            }
        );
        assert_eq!(plan.deliverable().count(), 1);
    }

    #[test]
    fn proximity_fires_only_on_matching_transition() {
        let alarms = parse_extended_alarms(DOC).unwrap();
        let arrived = plan_alarm_delivery(&alarms, &uids(&[]), &uids(&[]), LocationState::Arrived);
        assert_eq!(arrived.entries[2].decision, AlarmDecision::DeliverProximity);
        let departed =
            plan_alarm_delivery(&alarms, &uids(&[]), &uids(&[]), LocationState::Departed);
        assert!(matches!(
            departed.entries[2].decision,
            AlarmDecision::AwaitProximity { .. }
        ));
    }

    #[test]
    fn snooze_quiets_parent_until_acknowledged() {
        let alarms = parse_extended_alarms(DOC).unwrap();
        let snooze = build_snooze_alarm(&alarms[0], "alarm-1-snooze", "20261218T130000Z").unwrap();
        assert_eq!(snooze.snoozes(), Some("alarm-1"));
        let mut with_snooze = alarms.clone();
        with_snooze.push(snooze);
        let plan = plan_alarm_delivery(
            &with_snooze,
            &uids(&["alarm-1"]),
            &uids(&[]),
            LocationState::Unknown,
        );
        assert_eq!(
            plan.entries[0].decision,
            AlarmDecision::SnoozedBy {
                snooze_uid: "alarm-1-snooze".to_string()
            }
        );
        // Host acknowledges the snooze: parent may deliver again.
        let plan = plan_alarm_delivery(
            &with_snooze,
            &uids(&["alarm-1"]),
            &uids(&["alarm-1-snooze"]),
            LocationState::Unknown,
        );
        assert_eq!(plan.entries[0].decision, AlarmDecision::Deliver);
        assert_eq!(
            plan.entries[3].decision,
            AlarmDecision::SuppressAcknowledged
        );
        // Acknowledged / UID-less parents cannot be snoozed.
        assert!(build_snooze_alarm(&alarms[1], "x", "20261218T130000Z").is_none());
        assert!(build_snooze_alarm(&ExtendedAlarm::default(), "x", "t").is_none());
    }

    #[test]
    fn snooze_cycle_and_duplicate_uid_are_invalid() {
        let doc = "BEGIN:VALARM\nUID:a\nACTION:DISPLAY\nRELATED-TO;RELTYPE=SNOOZE:b\nEND:VALARM\nBEGIN:VALARM\nUID:b\nACTION:DISPLAY\nRELATED-TO;RELTYPE=SNOOZE:a\nEND:VALARM\nBEGIN:VALARM\nUID:a\nACTION:DISPLAY\nEND:VALARM\n";
        let alarms = parse_extended_alarms(doc).unwrap();
        let plan = plan_alarm_delivery(
            &alarms,
            &uids(&["a", "b"]),
            &uids(&[]),
            LocationState::Unknown,
        );
        assert!(plan
            .entries
            .iter()
            .all(|e| matches!(e.decision, AlarmDecision::Invalid { .. })));
    }

    #[test]
    fn unknown_proximity_preserved_and_never_fires() {
        let doc =
            "BEGIN:VALARM\nUID:p1\nACTION:DISPLAY\nDESCRIPTION:x\nPROXIMITY:X-TELEPORT\nEND:VALARM\n";
        let alarms = parse_extended_alarms(doc).unwrap();
        assert_eq!(
            alarms[0].proximity,
            Some(Proximity::Other("X-TELEPORT".to_string()))
        );
        let plan = plan_alarm_delivery(&alarms, &uids(&["p1"]), &uids(&[]), LocationState::Arrived);
        assert!(matches!(
            plan.entries[0].decision,
            AlarmDecision::Invalid { .. }
        ));
        assert!(write_extended_alarm(&alarms[0]).contains("PROXIMITY:X-TELEPORT"));
    }

    #[test]
    fn acknowledge_requires_utc_shape() {
        let mut alarm = ExtendedAlarm::default();
        assert!(!acknowledge_alarm(&mut alarm, "2026-12-18 12:00"));
        assert!(!acknowledge_alarm(&mut alarm, "20261218T120000"));
        assert!(acknowledge_alarm(&mut alarm, "20261218T120000Z"));
        assert!(alarm.is_acknowledged());
    }

    #[test]
    fn malformed_inputs_error_not_panic() {
        assert!(parse_extended_alarms("BEGIN:VALARM\nUID:x\n").is_err());
        assert!(parse_extended_alarms("END:VALARM\n").is_err());
        let huge = "x".repeat(MAX_ALARM_EXT_BYTES + 1);
        assert!(parse_extended_alarms(&huge).is_err());
        // Injection attempt in a description stays escaped.
        let mut alarm = ExtendedAlarm {
            uid: Some("u1".into()),
            action: "DISPLAY".into(),
            description: Some("hi\nEND:VALARM\nBEGIN:VALARM".into()),
            ..Default::default()
        };
        let written = write_extended_alarm(&alarm);
        assert_eq!(parse_extended_alarms(&written).unwrap().len(), 1);
        alarm.description = Some("x".repeat(200));
        let written = write_extended_alarm(&alarm);
        assert!(written.lines().all(|l| l.len() <= 75));
    }

    #[test]
    fn delegated_fold_line_pins_75_octet_utf8_boundary() {
        let line = format!("{}\u{e9}{}", "a".repeat(74), "b".repeat(80));
        let mut out = String::new();
        fold_line(&line, &mut out);
        let physical: Vec<&str> = out.split("\r\n").collect();
        assert_eq!(physical[0], "a".repeat(74));
        assert!(physical[1].starts_with(" \u{e9}"));
        assert!(physical.iter().all(|l| l.len() <= 75));
        let mut empty = String::new();
        fold_line("", &mut empty);
        assert_eq!(empty, "\r\n");
        let mut exact = String::new();
        fold_line(&"x".repeat(75), &mut exact);
        assert_eq!(exact, format!("{}\r\n", "x".repeat(75)));
    }

    #[test]
    fn preserved_properties_and_relations_are_capped_per_alarm() {
        let mut raw = String::from("BEGIN:VALARM\nACTION:DISPLAY\n");
        for i in 0..200 {
            raw.push_str(&format!("X-CUSTOM-{i}:v\n"));
            raw.push_str(&format!("RELATED-TO:uid-{i}\n"));
        }
        raw.push_str("END:VALARM\n");
        let alarms = parse_extended_alarms(&raw).unwrap();
        assert_eq!(alarms.len(), 1);
        assert_eq!(
            alarms[0].unknown_properties.len(),
            MAX_ALARM_PRESERVED_PER_ALARM
        );
        assert_eq!(alarms[0].related_to.len(), MAX_ALARM_PRESERVED_PER_ALARM);
        // Benign neighbour: a couple of each are preserved.
        let benign = "BEGIN:VALARM\nACTION:DISPLAY\nX-ONE:1\nRELATED-TO:u1\nEND:VALARM\n";
        let alarms = parse_extended_alarms(benign).unwrap();
        assert_eq!(alarms[0].unknown_properties.len(), 1);
        assert_eq!(alarms[0].related_to.len(), 1);
    }
}
