//! RFC 9073 `PARTICIPANT` components: bounded parse/write plus a
//! reconciliation planner against classic `ATTENDEE` lines.
//!
//! Honest scope: library/planner surface only. Participants are
//! modelled, written back with escaping/folding, and matched to
//! attendees by calendar address / e-mail so a GUI can show one
//! roster instead of duplicates. Nothing here sends invitations,
//! loads images, or proves CalDAV server support for RFC 9073;
//! unknown participant types and properties are preserved, not
//! dropped or invented.

use std::collections::BTreeSet;
use std::fmt;

pub const MAX_PARTICIPANT_BYTES: usize = 1024 * 1024;
pub const MAX_PARTICIPANTS_PER_EVENT: usize = 512;
pub const MAX_PARTICIPANT_FIELD_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParticipantError {
    TooLarge,
    TooMany,
    FieldTooLarge,
    ControlCharacter,
    EdgeWhitespace,
    InvalidExtraLine,
    MissingUid,
    UnterminatedComponent,
}

impl fmt::Display for ParticipantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParticipantError::TooLarge => {
                write!(f, "participant input exceeds {MAX_PARTICIPANT_BYTES} bytes")
            }
            ParticipantError::TooMany => {
                write!(f, "more than {MAX_PARTICIPANTS_PER_EVENT} participants")
            }
            ParticipantError::FieldTooLarge => {
                write!(
                    f,
                    "participant field exceeds {MAX_PARTICIPANT_FIELD_BYTES} bytes"
                )
            }
            ParticipantError::ControlCharacter => {
                write!(f, "participant input contains control characters")
            }
            ParticipantError::EdgeWhitespace => {
                write!(f, "participant field has edge whitespace parse would trim")
            }
            ParticipantError::InvalidExtraLine => {
                write!(f, "participant extra line is not a safe unknown property")
            }
            ParticipantError::MissingUid => write!(f, "PARTICIPANT component missing UID"),
            ParticipantError::UnterminatedComponent => {
                write!(f, "PARTICIPANT component not terminated")
            }
        }
    }
}
impl std::error::Error for ParticipantError {}
pub type ParticipantResult<T> = Result<T, ParticipantError>;

/// RFC 9073 PARTICIPANT-TYPE values we recognise; anything else is
/// preserved verbatim as `Other` (registries grow; dropping a type
/// would lose information on round-trip).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParticipantType {
    Active,
    Passive,
    Sponsor,
    Contact,
    BookingContact,
    EmergencyContact,
    PublicityContact,
    PlannerContact,
    Performer,
    Speaker,
    Other(String),
}

impl ParticipantType {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "ACTIVE" => Self::Active,
            "PASSIVE" => Self::Passive,
            "SPONSOR" => Self::Sponsor,
            "CONTACT" => Self::Contact,
            "BOOKING-CONTACT" => Self::BookingContact,
            "EMERGENCY-CONTACT" => Self::EmergencyContact,
            "PUBLICITY-CONTACT" => Self::PublicityContact,
            "PLANNER-CONTACT" => Self::PlannerContact,
            "PERFORMER" => Self::Performer,
            "SPEAKER" => Self::Speaker,
            other => Self::Other(other.to_string()),
        }
    }
    pub fn as_str(&self) -> &str {
        match self {
            Self::Active => "ACTIVE",
            Self::Passive => "PASSIVE",
            Self::Sponsor => "SPONSOR",
            Self::Contact => "CONTACT",
            Self::BookingContact => "BOOKING-CONTACT",
            Self::EmergencyContact => "EMERGENCY-CONTACT",
            Self::PublicityContact => "PUBLICITY-CONTACT",
            Self::PlannerContact => "PLANNER-CONTACT",
            Self::Performer => "PERFORMER",
            Self::Speaker => "SPEAKER",
            Self::Other(s) => s,
        }
    }
    /// Contacts/sponsors are listed for information; they are not
    /// expected to RSVP like active attendees.
    pub fn expects_rsvp(&self) -> bool {
        matches!(self, Self::Active | Self::Performer | Self::Speaker)
    }
    pub fn label(&self) -> &'static str {
        match self {
            Self::Active => "participant",
            Self::Passive => "passive participant",
            Self::Sponsor => "sponsor",
            Self::Contact => "contact",
            Self::BookingContact => "booking contact",
            Self::EmergencyContact => "emergency contact",
            Self::PublicityContact => "publicity contact",
            Self::PlannerContact => "planner contact",
            Self::Performer => "performer",
            Self::Speaker => "speaker",
            Self::Other(_) => "participant",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Participant {
    pub uid: String,
    pub participant_type: Option<ParticipantType>,
    pub calendar_address: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub summary: Option<String>,
    pub location: Option<String>,
    pub geo: Option<String>,
    pub color: Option<String>,
    pub image: Option<String>,
    pub contact: Option<String>,
    pub url: Option<String>,
    pub status: Option<String>,
    pub created: Option<String>,
    pub dtstamp: Option<String>,
    pub last_modified: Option<String>,
    pub sequence: Option<u32>,
    /// Unknown `NAME:value` lines, preserved for round-trip.
    pub extra: Vec<String>,
}

impl Participant {
    /// Display label that never leaks a raw calendar-address URI:
    /// name first, then the address part of the e-mail, then type.
    pub fn display_label(&self) -> String {
        if let Some(name) = self.name.as_deref().filter(|n| !n.trim().is_empty()) {
            return name.trim().to_string();
        }
        if let Some(email) = self.email.as_deref().filter(|e| !e.trim().is_empty()) {
            return email.trim().to_string();
        }
        match &self.participant_type {
            Some(t) => t.label().to_string(),
            None => "participant".to_string(),
        }
    }

    /// Normalised match keys (calendar address and e-mail, with
    /// `mailto:` stripped, lowercased) for attendee reconciliation.
    pub fn match_keys(&self) -> Vec<String> {
        let mut keys = Vec::new();
        for raw in [&self.calendar_address, &self.email] {
            if let Some(v) = raw {
                let k = normalize_address(v);
                if !k.is_empty() && !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
        keys
    }

    pub fn expects_rsvp(&self) -> bool {
        self.participant_type
            .as_ref()
            .map(|t| t.expects_rsvp())
            .unwrap_or(true)
    }
}

pub fn normalize_address(raw: &str) -> String {
    let v = raw.trim().trim_matches('"');
    let v = v
        .strip_prefix("mailto:")
        .or_else(|| v.strip_prefix("MAILTO:"))
        .unwrap_or(v);
    v.trim().to_ascii_lowercase()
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

/// Fold a content line at 75 octets without splitting a UTF-8
/// character (continuation lines start with one space).
fn fold_line(line: &str) -> String {
    // Foundation's fold appends the terminating CRLF this
    // wrapper's callers add themselves; strip exactly that.
    let mut out = String::new();
    foundation::text::fold_line(line, &mut out);
    out.truncate(out.len() - 2);
    out
}

/// Unfold ICS text into logical lines, checking length
/// before copying: a logical line past the field cap is
/// represented as `None` (its bytes are never cloned, and
/// continuations of it are consumed without storing), so
/// the caller can refuse it inside a component and skip it
/// outside one. Physical segments are borrowed slices of
/// the input; only in-cap logical lines are materialized.
fn unfold(raw: &str) -> Vec<Option<String>> {
    let mut lines: Vec<Option<String>> = Vec::new();
    for line in raw.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if (line.starts_with(' ') || line.starts_with('\t')) && !lines.is_empty() {
            if let Some(last) = lines.last_mut().unwrap() {
                if last.len() + (line.len() - 1) > MAX_PARTICIPANT_FIELD_BYTES {
                    *lines.last_mut().unwrap() = None;
                } else {
                    last.push_str(&line[1..]);
                }
            }
        } else if !line.is_empty() {
            if line.len() > MAX_PARTICIPANT_FIELD_BYTES {
                lines.push(None);
            } else {
                lines.push(Some(line.to_string()));
            }
        }
    }
    lines
}

/// Parse every `BEGIN:PARTICIPANT` … `END:PARTICIPANT` component in
/// an ICS document (or fragment). Components without a UID are an
/// error: RFC 9073 requires one, and inventing one would break
/// cross-references from `PARTICIPANT` property values elsewhere.
pub fn parse_participants(raw: &str) -> ParticipantResult<Vec<Participant>> {
    if raw.len() > MAX_PARTICIPANT_BYTES {
        return Err(ParticipantError::TooLarge);
    }
    if raw
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(ParticipantError::ControlCharacter);
    }
    let mut out: Vec<Participant> = Vec::new();
    let mut current: Option<Participant> = None;
    for line in unfold(raw) {
        // Over-cap logical line: refused inside a component,
        // skipped outside one; its bytes were never copied.
        let Some(line) = line else {
            if current.is_some() {
                return Err(ParticipantError::FieldTooLarge);
            }
            continue;
        };
        if line.eq_ignore_ascii_case("BEGIN:PARTICIPANT") {
            if current.is_some() {
                return Err(ParticipantError::UnterminatedComponent);
            }
            if out.len() >= MAX_PARTICIPANTS_PER_EVENT {
                return Err(ParticipantError::TooMany);
            }
            current = Some(Participant::default());
            continue;
        }
        if line.eq_ignore_ascii_case("END:PARTICIPANT") {
            let p = current
                .take()
                .ok_or(ParticipantError::UnterminatedComponent)?;
            if p.uid.trim().is_empty() {
                return Err(ParticipantError::MissingUid);
            }
            out.push(p);
            continue;
        }
        let Some(p) = current.as_mut() else { continue };
        // A CR that survived unfold is bare (not a line
        // ending): storing it would produce a value write
        // refuses, so refuse it here instead.
        if line.contains('\r') {
            return Err(ParticipantError::ControlCharacter);
        }
        // The whole-line cap was enforced in unfold, before
        // any copying or uppercasing (the property name
        // below is bounded by it).
        // Split NAME;PARAMS:value — params are not modelled here,
        // except that the raw line is preserved for unknown names.
        let Some((name_params, value)) = line.split_once(':') else {
            continue;
        };
        if value.len() > MAX_PARTICIPANT_FIELD_BYTES {
            return Err(ParticipantError::FieldTooLarge);
        }
        let name = name_params
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        let text = unescape_text(value.trim());
        match name.as_str() {
            "UID" => p.uid = text,
            "PARTICIPANT-TYPE" => {
                // Unescaping can manufacture controls or
                // separators (`X\nY`, `X\;Y`) that write
                // refuses raw; refuse at parse so
                // parse-then-write holds. Internal tab is
                // accepted and round-trips.
                if text
                    .chars()
                    .any(|c| (c.is_control() && c != '\t') || matches!(c, ':' | ';'))
                {
                    return Err(ParticipantError::ControlCharacter);
                }
                p.participant_type = Some(ParticipantType::parse(&text));
            }
            "CALENDAR-ADDRESS" => p.calendar_address = Some(text),
            "EMAIL" => p.email = Some(text),
            "NAME" => p.name = Some(text),
            "DESCRIPTION" => p.description = Some(text),
            "SUMMARY" => p.summary = Some(text),
            "LOCATION" => p.location = Some(text),
            "GEO" => p.geo = Some(text),
            "COLOR" => p.color = Some(text),
            "IMAGE" => p.image = Some(text),
            "CONTACT" => p.contact = Some(text),
            "URL" => p.url = Some(text),
            "STATUS" => p.status = Some(text),
            "CREATED" => p.created = Some(text),
            "DTSTAMP" => p.dtstamp = Some(text),
            "LAST-MODIFIED" => p.last_modified = Some(text),
            "SEQUENCE" => p.sequence = text.trim().parse::<u32>().ok(),
            _ => {
                if p.extra.len() < 64 {
                    p.extra.push(line.clone());
                }
            }
        }
    }
    if current.is_some() {
        return Err(ParticipantError::UnterminatedComponent);
    }
    Ok(out)
}

/// Modelled/structural property names an `extra` line may
/// not carry: emitting one raw would overwrite the modelled
/// field (or break the component) on round-trip.
const MODELLED_PROPERTIES: [&str; 19] = [
    "BEGIN",
    "END",
    "UID",
    "PARTICIPANT-TYPE",
    "CALENDAR-ADDRESS",
    "EMAIL",
    "NAME",
    "DESCRIPTION",
    "SUMMARY",
    "LOCATION",
    "GEO",
    "COLOR",
    "IMAGE",
    "CONTACT",
    "URL",
    "STATUS",
    "CREATED",
    "DTSTAMP",
    "LAST-MODIFIED",
];

/// An `extra` line is emitted raw, so it must be exactly one
/// unknown property line: no CR/LF/control characters other
/// than tab (line injection), no leading whitespace
/// (continuation), a
/// `NAME[;PARAMS]:value` shape with a token name, and not a
/// modelled or structural name in any case.
fn valid_extra_line(extra: &str) -> bool {
    // Tab is allowed inside the line, as parse allows it;
    // a leading tab is a continuation and CR/LF/other
    // controls would inject or break the component.
    if extra.is_empty()
        || extra.starts_with([' ', '\t'])
        || extra.chars().any(|c| c.is_control() && c != '\t')
    {
        return false;
    }
    let Some((name_params, _value)) = extra.split_once(':') else {
        return false;
    };
    let name = name_params.split(';').next().unwrap_or("");
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !MODELLED_PROPERTIES
            .iter()
            .any(|m| name.eq_ignore_ascii_case(m))
        && !name.eq_ignore_ascii_case("SEQUENCE")
}

/// Write one participant component with CRLF line endings, escaped
/// text values, and 75-octet folding.
pub fn write_participant(p: &Participant) -> ParticipantResult<String> {
    if p.uid.trim().is_empty() {
        return Err(ParticipantError::MissingUid);
    }
    // Mirror the parse caps on write, accounting for the
    // emitted line as parse sees it: "NAME:" prefix plus
    // escaping expansion. A field of exactly the cap, or
    // one whose commas/semicolons double it, would emit a
    // line parse then refuses, breaking round-trip.
    fn escaped_len(value: &str) -> usize {
        value
            .chars()
            .map(|c| match c {
                '\\' | ';' | ',' | '\n' => 2,
                '\r' => 0,
                other => other.len_utf8(),
            })
            .sum()
    }
    let fields: [(&str, Option<&str>); 16] = [
        ("UID", Some(p.uid.as_str())),
        ("CALENDAR-ADDRESS", p.calendar_address.as_deref()),
        ("EMAIL", p.email.as_deref()),
        ("NAME", p.name.as_deref()),
        ("SUMMARY", p.summary.as_deref()),
        ("DESCRIPTION", p.description.as_deref()),
        ("LOCATION", p.location.as_deref()),
        ("GEO", p.geo.as_deref()),
        ("COLOR", p.color.as_deref()),
        ("IMAGE", p.image.as_deref()),
        ("CONTACT", p.contact.as_deref()),
        ("URL", p.url.as_deref()),
        ("STATUS", p.status.as_deref()),
        ("CREATED", p.created.as_deref()),
        ("DTSTAMP", p.dtstamp.as_deref()),
        ("LAST-MODIFIED", p.last_modified.as_deref()),
    ];
    let type_text = p.participant_type.as_ref().map(|t| t.as_str());
    if fields.into_iter().any(|(name, value)| {
        value.is_some_and(|v| name.len() + 1 + escaped_len(v) > MAX_PARTICIPANT_FIELD_BYTES)
    }) || type_text
        .is_some_and(|t| "PARTICIPANT-TYPE".len() + 1 + t.len() > MAX_PARTICIPANT_FIELD_BYTES)
        || p.extra.len() > 64
        || p.extra
            .iter()
            .any(|e| e.len() > MAX_PARTICIPANT_FIELD_BYTES)
    {
        return Err(ParticipantError::FieldTooLarge);
    }
    if p.extra.iter().any(|e| !valid_extra_line(e)) {
        return Err(ParticipantError::InvalidExtraLine);
    }
    // Parse trims each modelled value, so edge whitespace
    // (space/tab/unicode) would silently merge "\tp-1"
    // into "p-1" on round-trip; refuse it on write. Edge
    // LF is exempt: it is escaped, so parse never trims
    // it and it round-trips.
    fn edge_whitespace(v: &str) -> bool {
        let mut chars = v.chars();
        let first = chars.next();
        let last = v.chars().next_back();
        [first, last]
            .into_iter()
            .flatten()
            .any(|c| c.is_whitespace() && c != '\n')
    }
    if fields
        .into_iter()
        .any(|(_, value)| value.is_some_and(edge_whitespace))
        || type_text.is_some_and(edge_whitespace)
    {
        return Err(ParticipantError::EdgeWhitespace);
    }
    // Modelled values are escaped, but a raw control
    // character (or one inside a preserved participant
    // type) would emit a line parse refuses; refuse here.
    // CR is refused too: escape_text would drop it, so
    // "p-1\rX" and "p-1X" would merge into one identity.
    // Internal tab and LF survive (tab raw, LF escaped),
    // as parse accepts both, so they round-trip — in a
    // preserved participant type as well as modelled
    // fields. A preserved type must also be canonical:
    // parse uppercases and maps known names, so a
    // hand-built Other("x-custom")/Other("ACTIVE") would
    // re-read as a different variant.
    let type_noncanonical = match &p.participant_type {
        Some(ParticipantType::Other(s)) => {
            ParticipantType::parse(s) != ParticipantType::Other(s.clone())
        }
        _ => false,
    };
    if type_noncanonical
        || type_text.is_some_and(|t| {
            t.chars()
                .any(|c| (c.is_control() && c != '\t') || matches!(c, ':' | ';'))
        })
        || fields.into_iter().any(|(_, value)| {
            value.is_some_and(|v| {
                v.chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
            })
        })
    {
        return Err(ParticipantError::ControlCharacter);
    }
    let mut lines: Vec<String> = vec!["BEGIN:PARTICIPANT".to_string()];
    fn push(lines: &mut Vec<String>, name: &str, value: &str) {
        lines.push(format!("{name}:{}", escape_text(value)));
    }
    push(&mut lines, "UID", &p.uid);
    if let Some(t) = &p.participant_type {
        lines.push(format!("PARTICIPANT-TYPE:{}", t.as_str()));
    }
    if let Some(v) = &p.calendar_address {
        push(&mut lines, "CALENDAR-ADDRESS", v);
    }
    if let Some(v) = &p.email {
        push(&mut lines, "EMAIL", v);
    }
    if let Some(v) = &p.name {
        push(&mut lines, "NAME", v);
    }
    if let Some(v) = &p.summary {
        push(&mut lines, "SUMMARY", v);
    }
    if let Some(v) = &p.description {
        push(&mut lines, "DESCRIPTION", v);
    }
    if let Some(v) = &p.location {
        push(&mut lines, "LOCATION", v);
    }
    if let Some(v) = &p.geo {
        push(&mut lines, "GEO", v);
    }
    if let Some(v) = &p.color {
        push(&mut lines, "COLOR", v);
    }
    if let Some(v) = &p.image {
        push(&mut lines, "IMAGE", v);
    }
    if let Some(v) = &p.contact {
        push(&mut lines, "CONTACT", v);
    }
    if let Some(v) = &p.url {
        push(&mut lines, "URL", v);
    }
    if let Some(v) = &p.status {
        push(&mut lines, "STATUS", v);
    }
    if let Some(v) = &p.created {
        push(&mut lines, "CREATED", v);
    }
    if let Some(v) = &p.dtstamp {
        push(&mut lines, "DTSTAMP", v);
    }
    if let Some(v) = &p.last_modified {
        push(&mut lines, "LAST-MODIFIED", v);
    }
    if let Some(seq) = p.sequence {
        lines.push(format!("SEQUENCE:{seq}"));
    }
    for extra in &p.extra {
        lines.push(extra.clone());
    }
    lines.push("END:PARTICIPANT".to_string());
    let mut out = String::new();
    for line in &lines {
        out.push_str(&fold_line(line));
        out.push_str("\r\n");
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterEntryKind {
    /// Participant matched an ATTENDEE line: show once, merged.
    MatchedAttendee,
    /// Participant with no ATTENDEE line (contact/sponsor/etc.).
    ParticipantOnly,
    /// ATTENDEE line with no PARTICIPANT component.
    AttendeeOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterEntry {
    pub label: String,
    pub kind: RosterEntryKind,
    pub participant_uid: Option<String>,
    pub expects_rsvp: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RosterPlan {
    pub entries: Vec<RosterEntry>,
    pub duplicates_removed: usize,
    pub warnings: Vec<String>,
}

/// Reconcile participants with classic attendee addresses into one
/// de-duplicated roster. Duplicate participant UIDs and duplicate
/// match keys are reported, never silently merged into a wrong
/// person: the first occurrence wins and the rest are counted.
pub fn plan_roster(participants: &[Participant], attendee_addresses: &[&str]) -> RosterPlan {
    let mut plan = RosterPlan::default();
    let attendee_keys: BTreeSet<String> = attendee_addresses
        .iter()
        .map(|a| normalize_address(a))
        .filter(|a| !a.is_empty())
        .collect();
    let mut seen_uids: BTreeSet<String> = BTreeSet::new();
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
    let mut matched_attendees: BTreeSet<String> = BTreeSet::new();
    for p in participants {
        if !seen_uids.insert(p.uid.clone()) {
            plan.duplicates_removed += 1;
            plan.warnings
                .push(format!("duplicate participant UID {}", p.uid));
            continue;
        }
        let keys = p.match_keys();
        if keys.iter().any(|k| seen_keys.contains(k)) {
            plan.duplicates_removed += 1;
            plan.warnings.push(format!(
                "duplicate participant address for {}",
                p.display_label()
            ));
            continue;
        }
        for k in &keys {
            seen_keys.insert(k.clone());
        }
        let matched: Vec<&String> = keys.iter().filter(|k| attendee_keys.contains(*k)).collect();
        for k in &matched {
            matched_attendees.insert((*k).clone());
        }
        let warning = if keys.is_empty() {
            Some("participant has no calendar address or e-mail".to_string())
        } else {
            None
        };
        if let Some(w) = &warning {
            plan.warnings.push(format!("{}: {w}", p.display_label()));
        }
        plan.entries.push(RosterEntry {
            label: p.display_label(),
            kind: if matched.is_empty() {
                RosterEntryKind::ParticipantOnly
            } else {
                RosterEntryKind::MatchedAttendee
            },
            participant_uid: Some(p.uid.clone()),
            expects_rsvp: p.expects_rsvp(),
            warning,
        });
    }
    for addr in attendee_addresses {
        let key = normalize_address(addr);
        if key.is_empty() || matched_attendees.contains(&key) {
            continue;
        }
        if !seen_keys.insert(key.clone()) {
            plan.duplicates_removed += 1;
            continue;
        }
        plan.entries.push(RosterEntry {
            label: key,
            kind: RosterEntryKind::AttendeeOnly,
            participant_uid: None,
            expects_rsvp: true,
            warning: None,
        });
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "BEGIN:VEVENT\r\nUID:event-1\r\nATTENDEE;CN=Ada:mailto:ada@example.com\r\nBEGIN:PARTICIPANT\r\nUID:p-ada\r\nPARTICIPANT-TYPE:ACTIVE\r\nCALENDAR-ADDRESS:mailto:ada@example.com\r\nNAME:Ada Lovelace\r\nEMAIL:ada@example.com\r\nEND:PARTICIPANT\r\nBEGIN:PARTICIPANT\r\nUID:p-venue\r\nPARTICIPANT-TYPE:BOOKING-CONTACT\r\nNAME:Venue Desk\\, Hall B\r\nEMAIL:desk@venue.example\r\nX-CUSTOM-THING:kept\r\nEND:PARTICIPANT\r\nEND:VEVENT\r\n";

    #[test]
    fn parses_participants_inside_event() {
        let ps = parse_participants(SAMPLE).unwrap();
        assert_eq!(ps.len(), 2);
        assert_eq!(ps[0].participant_type, Some(ParticipantType::Active));
        assert_eq!(ps[1].name.as_deref(), Some("Venue Desk, Hall B"));
        assert_eq!(ps[1].extra, vec!["X-CUSTOM-THING:kept".to_string()]);
        assert!(ps[0].expects_rsvp());
        assert!(!ps[1].expects_rsvp());
    }

    #[test]
    fn roster_merges_attendee_and_keeps_contacts() {
        let ps = parse_participants(SAMPLE).unwrap();
        let plan = plan_roster(&ps, &["mailto:ada@example.com", "grace@example.com"]);
        assert_eq!(plan.entries.len(), 3);
        assert_eq!(plan.entries[0].kind, RosterEntryKind::MatchedAttendee);
        assert_eq!(plan.entries[1].kind, RosterEntryKind::ParticipantOnly);
        assert_eq!(plan.entries[2].kind, RosterEntryKind::AttendeeOnly);
        assert_eq!(plan.duplicates_removed, 0);
    }

    #[test]
    fn roster_dedupes_uid_and_address_with_warnings() {
        let ps = parse_participants(SAMPLE).unwrap();
        let mut dup = ps.clone();
        dup.push(ps[0].clone());
        let mut same_addr = ps[0].clone();
        same_addr.uid = "p-other".to_string();
        dup.push(same_addr);
        let plan = plan_roster(&dup, &[]);
        assert_eq!(plan.duplicates_removed, 2);
        assert_eq!(plan.warnings.len(), 2);
        assert_eq!(plan.entries.len(), 2);
    }

    #[test]
    fn write_round_trips_and_folds() {
        let p = Participant {
            uid: "p-1".to_string(),
            participant_type: Some(ParticipantType::Speaker),
            name: Some("A very long speaker name that will definitely exceed seventy-five octets in one line".to_string()),
            email: Some("speaker@example.com".to_string()),
            description: Some("line one\nline; two".to_string()),
            sequence: Some(3),
            ..Default::default()
        };
        let written = write_participant(&p).unwrap();
        assert!(written.contains("\r\n "));
        let back = parse_participants(&written).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].name, p.name);
        assert_eq!(back[0].description, p.description);
        assert_eq!(back[0].sequence, Some(3));
    }

    #[test]
    fn unknown_type_preserved_and_label_safe() {
        let raw = "BEGIN:PARTICIPANT\nUID:p-x\nPARTICIPANT-TYPE:X-FUTURE-ROLE\nCALENDAR-ADDRESS:https://example.com/cal/secret-token\nEND:PARTICIPANT\n";
        let ps = parse_participants(raw).unwrap();
        assert_eq!(
            ps[0].participant_type,
            Some(ParticipantType::Other("X-FUTURE-ROLE".to_string()))
        );
        // Label must not leak the raw calendar-address URI.
        assert!(!ps[0].display_label().contains("secret-token"));
        let written = write_participant(&ps[0]).unwrap();
        assert!(written.contains("PARTICIPANT-TYPE:X-FUTURE-ROLE"));
    }

    #[test]
    fn missing_uid_and_unterminated_are_errors() {
        assert_eq!(
            parse_participants("BEGIN:PARTICIPANT\nNAME:No Uid\nEND:PARTICIPANT\n"),
            Err(ParticipantError::MissingUid)
        );
        assert_eq!(
            parse_participants("BEGIN:PARTICIPANT\nUID:p-1\n"),
            Err(ParticipantError::UnterminatedComponent)
        );
        assert!(write_participant(&Participant::default()).is_err());
    }

    #[test]
    fn participant_without_address_warns_in_roster() {
        let raw = "BEGIN:PARTICIPANT\nUID:p-anon\nPARTICIPANT-TYPE:SPONSOR\nNAME:Anonymous Sponsor\nEND:PARTICIPANT\n";
        let ps = parse_participants(raw).unwrap();
        let plan = plan_roster(&ps, &[]);
        assert_eq!(plan.entries.len(), 1);
        assert!(plan.entries[0].warning.is_some());
        assert!(!plan.entries[0].expects_rsvp);
    }

    #[test]
    fn delegated_fold_line_pins_75_octet_utf8_boundary() {
        assert_eq!(fold_line(""), "");
        assert_eq!(fold_line(&"x".repeat(75)), "x".repeat(75));
        let line = format!("{}\u{e9}{}", "a".repeat(74), "b".repeat(80));
        let folded = fold_line(&line);
        let physical: Vec<&str> = folded.split("\r\n").collect();
        assert_eq!(physical[0], "a".repeat(74));
        assert!(physical[1].starts_with(" \u{e9}"));
        assert!(physical.iter().all(|l| l.len() <= 75));
        assert!(!folded.ends_with("\r\n"));
    }

    #[test]
    fn extra_lines_cannot_inject_or_overwrite() {
        let base = Participant {
            uid: "p-1".into(),
            name: Some("Ada".into()),
            ..Default::default()
        };
        for extra in [
            // Second component smuggled in one extra.
            "X-A:1\r\nEND:PARTICIPANT\r\nBEGIN:PARTICIPANT\r\nUID:p-2",
            "X-A:1\nUID:p-2",
            // Modelled/structural names overwrite or break.
            "UID:p-2",
            "uid:p-2",
            "NAME:mallory",
            "END:PARTICIPANT",
            "BEGIN:PARTICIPANT",
            "SEQUENCE:99",
            "EMAIL;X=1:mallory@example.com",
            // Continuation, control, and non-property shapes.
            " X-A:1",
            "X-A:1\u{1}",
            "X-A",
            ":value",
            "X A:1",
            "",
        ] {
            let p = Participant {
                extra: vec![extra.to_string()],
                ..base.clone()
            };
            assert_eq!(
                write_participant(&p),
                Err(ParticipantError::InvalidExtraLine),
                "{extra:?}"
            );
        }
        // A genuine unknown property still round-trips.
        let p = Participant {
            extra: vec!["X-CUSTOM-THING;X-P=1:kept".into()],
            ..base.clone()
        };
        let written = write_participant(&p).unwrap();
        let back = parse_participants(&written).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].uid, "p-1");
        assert_eq!(back[0].extra, p.extra);
        // Control characters in modelled fields / preserved
        // type are refused on write, not emitted raw.
        let p = Participant {
            name: Some("Ada\u{1}Lovelace".into()),
            ..base.clone()
        };
        assert_eq!(
            write_participant(&p),
            Err(ParticipantError::ControlCharacter)
        );
        let p = Participant {
            participant_type: Some(ParticipantType::Other("X\r\nUID:p-2".into())),
            ..base.clone()
        };
        assert_eq!(
            write_participant(&p),
            Err(ParticipantError::ControlCharacter)
        );
        // CR in a modelled field is refused, not dropped:
        // "p-1\rX" must not serialize byte-identical to
        // "p-1X" (silent identity merge), in uid or name.
        for p in [
            Participant {
                uid: "p-1\rX".into(),
                ..base.clone()
            },
            Participant {
                name: Some("Ada\rL".into()),
                ..base.clone()
            },
        ] {
            assert_eq!(
                write_participant(&p),
                Err(ParticipantError::ControlCharacter)
            );
        }
        // Tab is accepted by parse, so write keeps it and
        // it round-trips, in modelled fields and in an
        // extra value alike.
        let p = Participant {
            name: Some("Ada\tL".into()),
            extra: vec!["X-NOTE:one\ttwo".into()],
            ..base
        };
        let written = write_participant(&p).unwrap();
        let back = parse_participants(&written).unwrap();
        assert_eq!(back[0].name.as_deref(), Some("Ada\tL"));
        assert_eq!(back[0].extra, p.extra);
        // Parse-then-write with a tab also round-trips.
        let parsed = parse_participants(
            "BEGIN:PARTICIPANT\r\nUID:p-1\r\nNAME:Ada\tL\r\nEND:PARTICIPANT\r\n",
        )
        .unwrap();
        let rewritten = write_participant(&parsed[0]).unwrap();
        assert_eq!(parse_participants(&rewritten).unwrap(), parsed);
    }

    #[test]
    fn edge_whitespace_and_tab_type_round_trip() {
        let base = Participant {
            uid: "p-1".into(),
            ..Default::default()
        };
        // Edge tab/space in modelled values would be
        // trimmed by parse, merging "\tp-1" into "p-1";
        // write refuses instead, uid and name alike.
        for p in [
            Participant {
                uid: "\tp-1".into(),
                ..base.clone()
            },
            Participant {
                uid: "p-1\t".into(),
                ..base.clone()
            },
            Participant {
                uid: " p-1".into(),
                ..base.clone()
            },
            Participant {
                name: Some("\tAda".into()),
                ..base.clone()
            },
            Participant {
                name: Some("Ada ".into()),
                ..base.clone()
            },
            Participant {
                name: Some(" ".into()),
                ..base.clone()
            },
        ] {
            assert_eq!(
                write_participant(&p),
                Err(ParticipantError::EdgeWhitespace),
                "{p:?}"
            );
        }
        // Internal tab in a preserved participant type
        // round-trips, parse-then-write included.
        let parsed = parse_participants(
            "BEGIN:PARTICIPANT\r\nUID:p-1\r\nPARTICIPANT-TYPE:X\tY\r\nEND:PARTICIPANT\r\n",
        )
        .unwrap();
        assert_eq!(
            parsed[0].participant_type,
            Some(ParticipantType::Other("X\tY".into()))
        );
        let rewritten = write_participant(&parsed[0]).unwrap();
        assert_eq!(parse_participants(&rewritten).unwrap(), parsed);
        // Bare CR inside a component is refused at parse,
        // in the type and in a modelled field alike, not
        // stored for write to refuse later.
        for raw in [
            "BEGIN:PARTICIPANT\r\nUID:p-1\r\nPARTICIPANT-TYPE:X\rY\r\nEND:PARTICIPANT\r\n",
            "BEGIN:PARTICIPANT\r\nUID:p-1\rX\r\nEND:PARTICIPANT\r\n",
        ] {
            assert_eq!(
                parse_participants(raw),
                Err(ParticipantError::ControlCharacter),
                "{raw:?}"
            );
        }
        // A non-canonical preserved type would re-read as
        // a different variant; write refuses it.
        for t in ["x-custom", "ACTIVE"] {
            let p = Participant {
                participant_type: Some(ParticipantType::Other(t.into())),
                ..base.clone()
            };
            assert_eq!(
                write_participant(&p),
                Err(ParticipantError::ControlCharacter),
                "{t:?}"
            );
        }
    }

    #[test]
    fn overlong_lines_and_write_fields_refused() {
        // A megabyte property name is refused by the line
        // cap, not cloned into an uppercase String.
        let raw = format!(
            "BEGIN:PARTICIPANT\nUID:p-1\n{}:x\nEND:PARTICIPANT\n",
            "X".repeat(MAX_PARTICIPANT_FIELD_BYTES + 1)
        );
        assert_eq!(
            parse_participants(&raw),
            Err(ParticipantError::FieldTooLarge)
        );
        // Write mirrors the parse caps.
        let p = Participant {
            uid: "p-1".into(),
            name: Some("n".repeat(MAX_PARTICIPANT_FIELD_BYTES + 1)),
            ..Default::default()
        };
        assert_eq!(write_participant(&p), Err(ParticipantError::FieldTooLarge));
        let p = Participant {
            uid: "p-1".into(),
            extra: vec!["X-A:1".into(); 65],
            ..Default::default()
        };
        assert_eq!(write_participant(&p), Err(ParticipantError::FieldTooLarge));
    }

    #[test]
    fn write_parse_round_trip_at_the_cap() {
        // Exactly-cap field: "NAME:" + 8192 would emit a
        // line parse refuses, so write refuses it too.
        let p = Participant {
            uid: "p-1".into(),
            name: Some("n".repeat(MAX_PARTICIPANT_FIELD_BYTES)),
            ..Default::default()
        };
        assert_eq!(write_participant(&p), Err(ParticipantError::FieldTooLarge));
        // Escaping expansion counts: 5000 commas escape to
        // 10000 bytes.
        let p = Participant {
            uid: "p-1".into(),
            name: Some(",".repeat(5_000)),
            ..Default::default()
        };
        assert_eq!(write_participant(&p), Err(ParticipantError::FieldTooLarge));
        // Largest name that fits with prefix round-trips.
        let name = "n".repeat(MAX_PARTICIPANT_FIELD_BYTES - "NAME:".len());
        let p = Participant {
            uid: "p-1".into(),
            name: Some(name.clone()),
            ..Default::default()
        };
        let written = write_participant(&p).unwrap();
        let back = parse_participants(&written).unwrap();
        assert_eq!(back[0].name.as_deref(), Some(name.as_str()));
        // Escaped commas at the boundary round-trip too.
        let name = ",".repeat((MAX_PARTICIPANT_FIELD_BYTES - "NAME:".len()) / 2);
        let p = Participant {
            uid: "p-1".into(),
            name: Some(name.clone()),
            ..Default::default()
        };
        let written = write_participant(&p).unwrap();
        let back = parse_participants(&written).unwrap();
        assert_eq!(back[0].name.as_deref(), Some(name.as_str()));
        // An over-cap line outside a component is skipped,
        // inside one refused (length checked before copy).
        let raw = format!(
            "DESCRIPTION:{}\nBEGIN:PARTICIPANT\nUID:p-1\nEND:PARTICIPANT\n",
            "x".repeat(100_000)
        );
        assert_eq!(parse_participants(&raw).unwrap().len(), 1);
        let raw = format!(
            "BEGIN:PARTICIPANT\nUID:p-1\nNAME:{}\nEND:PARTICIPANT\n",
            "x".repeat(100_000)
        );
        assert_eq!(
            parse_participants(&raw),
            Err(ParticipantError::FieldTooLarge)
        );
    }
}
