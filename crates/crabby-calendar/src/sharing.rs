//! Calendar Leap-4: attendees with RSVP state, calendar
//! sharing permissions, privacy redaction, VFREEBUSY export,
//! and double-booking conflict detection.
//!
//! Until now `Event::attendees` was a `Vec<String>` and the ICS
//! reader threw away every `ATTENDEE` parameter (`PARTSTAT`,
//! `ROLE`, `CUTYPE`, `RSVP`, `CN`), so the app could list who
//! was invited but not who accepted, who declined, or who the
//! chair is — and there was no model at all for sharing a
//! calendar with another person at a chosen permission level,
//! or for answering "am I free then?" to someone who must not
//! see event titles.
//!
//! This module is the model layer for all of that, local and
//! deterministic: parse/format full `ATTENDEE` lines, RSVP
//! transitions with an iTIP `METHOD:REPLY` document builder
//! (the caller sends it; nothing here pretends it was sent),
//! response tallies, a sharing grant model with capability
//! checks, redaction of events for free/busy-only viewers,
//! RFC 5545 `VFREEBUSY` generation from the store's merged
//! busy spans, and conflict detection for a proposed event
//! against existing occurrences. It deliberately does not
//! change `Event::attendees` storage: [`attendees_of`] lifts
//! the stored strings into the rich model, and rich attendees
//! serialize back to plain addresses for the existing store.

use crate::datetime::DateTime;
use crate::ics::escape_text;
use crate::model::{CalendarStore, Event, EventStatus};

pub const MAX_ATTENDEES: usize = 5_000;
/// Examination budget for [`attendees_of`] /
/// [`store_attendee_states`]: junk (over-long, duplicate)
/// entries are filtered during the scan so they cannot
/// evict valid attendees the way taking the first
/// `MAX_ATTENDEES` entries before filtering did, but the
/// scan is capped so a hand-built event with millions of
/// entries is never walked whole. Tradeoff: valid entries
/// past 10x the kept cap are not recovered.
pub const MAX_ATTENDEES_EXAMINED: usize = 50_000;
/// Per-address byte bound in [`attendees_of`] /
/// [`store_attendee_states`], checked before any clone or
/// lowercasing: a legitimate address is at most
/// `MAX_TEXT` (512) chars, i.e. 2048 UTF-8 bytes, and
/// anything longer is refused whole by the ICS writer
/// anyway. Over-long entries are skipped, never truncated
/// into a different person.
pub const MAX_ATTENDEE_ADDRESS_BYTES: usize = 2_048;
pub const MAX_SHARE_GRANTS: usize = 512;
/// Longest ATTENDEE content line parsed; longer lines are
/// refused whole rather than split into unbounded params.
pub const MAX_ATTENDEE_LINE_BYTES: usize = 8 * 1024;
/// Bounds for the share-list text format: total size, one
/// line, and the calendar-id / grantee fields.
pub const MAX_SHARE_TEXT_BYTES: usize = 256 * 1024;
pub const MAX_SHARE_LINE_BYTES: usize = 2 * 1024;
pub const MAX_SHARE_FIELD_BYTES: usize = 512;
const MAX_TEXT: usize = 512;

/// RFC 5545 `PARTSTAT` for a `VEVENT` attendee.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PartStat {
    #[default]
    NeedsAction,
    Accepted,
    Declined,
    Tentative,
    Delegated,
}

impl PartStat {
    pub fn ics_name(self) -> &'static str {
        match self {
            PartStat::NeedsAction => "NEEDS-ACTION",
            PartStat::Accepted => "ACCEPTED",
            PartStat::Declined => "DECLINED",
            PartStat::Tentative => "TENTATIVE",
            PartStat::Delegated => "DELEGATED",
        }
    }
    pub fn from_ics(value: &str) -> Option<PartStat> {
        match value.trim().to_ascii_uppercase().as_str() {
            "NEEDS-ACTION" => Some(PartStat::NeedsAction),
            "ACCEPTED" => Some(PartStat::Accepted),
            "DECLINED" => Some(PartStat::Declined),
            "TENTATIVE" => Some(PartStat::Tentative),
            "DELEGATED" => Some(PartStat::Delegated),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PartStat::NeedsAction => "No reply yet",
            PartStat::Accepted => "Accepted",
            PartStat::Declined => "Declined",
            PartStat::Tentative => "Tentative",
            PartStat::Delegated => "Delegated",
        }
    }
}

/// RFC 5545 `ROLE`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AttendeeRole {
    Chair,
    #[default]
    Required,
    Optional,
    NonParticipant,
}

impl AttendeeRole {
    pub fn ics_name(self) -> &'static str {
        match self {
            AttendeeRole::Chair => "CHAIR",
            AttendeeRole::Required => "REQ-PARTICIPANT",
            AttendeeRole::Optional => "OPT-PARTICIPANT",
            AttendeeRole::NonParticipant => "NON-PARTICIPANT",
        }
    }
    pub fn from_ics(value: &str) -> Option<AttendeeRole> {
        match value.trim().to_ascii_uppercase().as_str() {
            "CHAIR" => Some(AttendeeRole::Chair),
            "REQ-PARTICIPANT" => Some(AttendeeRole::Required),
            "OPT-PARTICIPANT" => Some(AttendeeRole::Optional),
            "NON-PARTICIPANT" => Some(AttendeeRole::NonParticipant),
            _ => None,
        }
    }
}

/// RFC 5545 `CUTYPE`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CutType {
    #[default]
    Individual,
    Group,
    Resource,
    Room,
    Unknown,
}

impl CutType {
    pub fn ics_name(self) -> &'static str {
        match self {
            CutType::Individual => "INDIVIDUAL",
            CutType::Group => "GROUP",
            CutType::Resource => "RESOURCE",
            CutType::Room => "ROOM",
            CutType::Unknown => "UNKNOWN",
        }
    }
    pub fn from_ics(value: &str) -> Option<CutType> {
        match value.trim().to_ascii_uppercase().as_str() {
            "INDIVIDUAL" => Some(CutType::Individual),
            "GROUP" => Some(CutType::Group),
            "RESOURCE" => Some(CutType::Resource),
            "ROOM" => Some(CutType::Room),
            "UNKNOWN" => Some(CutType::Unknown),
            _ => None,
        }
    }
}

/// One attendee with full invitation state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attendee {
    /// Mail address (no `mailto:`), or a bare display name for
    /// name-only attendees imported from other clients.
    pub address: String,
    pub display_name: Option<String>,
    pub partstat: PartStat,
    pub role: AttendeeRole,
    pub cutype: CutType,
    /// `RSVP=TRUE`: the organizer asked for a reply.
    pub rsvp_requested: bool,
    /// `DELEGATED-TO` address when partstat is Delegated.
    pub delegated_to: Option<String>,
}

impl Attendee {
    pub fn new(address: impl Into<String>) -> Attendee {
        Attendee {
            address: address.into(),
            display_name: None,
            partstat: PartStat::NeedsAction,
            role: AttendeeRole::Required,
            cutype: CutType::Individual,
            rsvp_requested: true,
            delegated_to: None,
        }
    }

    pub fn display(&self) -> &str {
        self.display_name.as_deref().unwrap_or(&self.address)
    }

    /// Same person? Address compare is case-insensitive and
    /// ignores a `mailto:` prefix on either side.
    pub fn is(&self, who: &str) -> bool {
        normalize_address(&self.address) == normalize_address(who)
    }

    /// Serialize as one (unfolded) `ATTENDEE` content line.
    /// `None` when the address is over-long: writing it
    /// truncated would name a different person, so write
    /// refuses whole like parse does. An over-long
    /// `DELEGATED-TO` is dropped, also like parse.
    pub fn to_ics_line(&self) -> Option<String> {
        // An empty/whitespace-only CN carries no identity:
        // emitting it would make parse recover an empty
        // address and merge every such attendee. Treat it
        // as absent everywhere.
        let display_name = self
            .display_name
            .as_deref()
            .filter(|name| !name.trim().is_empty());
        // Name-only identity: parse recovers the person
        // from CN (the display name when present, else the
        // address), so anything write/parse would alter in
        // that CN — truncation past the cap, filtered
        // controls, a rewritten quote, trimmed edge
        // whitespace, or an `@` that re-reads as a mail
        // address — merges distinct people. Refuse whole.
        // For an email attendee CN is display only and
        // sanitisation stays.
        let name_only_cn = if self.address.contains('@') {
            if sanitize_addr(&self.address).is_none() {
                return None;
            }
            None
        } else {
            let cn = display_name.unwrap_or(&self.address);
            if !cn_identity_faithful(cn) {
                return None;
            }
            Some(cn)
        };
        let mut line = String::from("ATTENDEE");
        if let Some(cn) = name_only_cn.or(display_name) {
            line.push_str(&format!(";CN={}", param_value(cn)));
        }
        if self.cutype != CutType::Individual {
            line.push_str(&format!(";CUTYPE={}", self.cutype.ics_name()));
        }
        if self.role != AttendeeRole::Required {
            line.push_str(&format!(";ROLE={}", self.role.ics_name()));
        }
        line.push_str(&format!(";PARTSTAT={}", self.partstat.ics_name()));
        if self.rsvp_requested {
            line.push_str(";RSVP=TRUE");
        }
        if let Some(to) = self.delegated_to.as_deref().and_then(sanitize_addr) {
            line.push_str(&format!(";DELEGATED-TO=\"mailto:{to}\""));
        }
        if self.address.contains('@') {
            // Checked above; `?` keeps the refusal total.
            line.push_str(&format!(":mailto:{}", sanitize_addr(&self.address)?));
        } else {
            // Name-only attendee: the name is in CN (above),
            // empty value, matching the existing writer's
            // convention.
            line.push(':');
        }
        Some(line)
    }
}

fn normalize_address(addr: &str) -> String {
    addr.trim()
        .trim_start_matches("mailto:")
        .trim_start_matches("MAILTO:")
        .trim()
        .to_ascii_lowercase()
}

/// Sanitised address, or `None` when it exceeds the cap
/// or carries a character sanitisation would filter:
/// truncating or filtering an identity would silently
/// name a different person (and merge distinct addresses
/// sharing a prefix, or differing only in filtered
/// characters), so such addresses are refused whole.
/// Case, surrounding whitespace, and a `mailto:` prefix
/// are canonicalised, as address comparison already
/// treats them as the same person.
fn sanitize_addr(addr: &str) -> Option<String> {
    let clean = normalize_address(addr);
    if clean
        .chars()
        .any(|c| c.is_control() || matches!(c, ' ' | '"' | ';' | ':' | ','))
    {
        return None;
    }
    (clean.chars().take(MAX_TEXT + 1).count() <= MAX_TEXT).then_some(clean)
}

/// Would a name-only CN survive write + parse unchanged?
/// `param_value` filters controls, rewrites `"` and
/// truncates at the cap; parse trims edge whitespace; an
/// `@` re-reads as a mail address on the next write.
/// Any of those alterations merges distinct identities,
/// so the caller refuses whole instead.
fn cn_identity_faithful(cn: &str) -> bool {
    !cn.trim().is_empty()
        && cn.trim() == cn
        && cn.chars().take(MAX_TEXT + 1).count() <= MAX_TEXT
        && !cn.chars().any(|c| c.is_control() || matches!(c, '"' | '@'))
}

/// Quote a parameter value when it contains `:` `;` `,` or `"`.
fn param_value(value: &str) -> String {
    let clean: String = value
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT)
        .collect();
    if clean.contains([':', ';', ',', '"']) {
        format!("\"{}\"", clean.replace('"', "'"))
    } else {
        clean
    }
}

/// Parse one `ATTENDEE` content line (already unfolded) into
/// the rich model. Unknown parameters are ignored; a line
/// with neither an address nor a CN is `None`.
pub fn parse_attendee_line(line: &str) -> Option<Attendee> {
    if line.len() > MAX_ATTENDEE_LINE_BYTES {
        return None;
    }
    let (head, value) = split_unquoted_colon(line)?;
    let mut parts = split_unquoted(head, ';').into_iter();
    let name = parts.next()?;
    if !name.eq_ignore_ascii_case("ATTENDEE") {
        return None;
    }
    let mut attendee = Attendee::new("");
    attendee.rsvp_requested = false;
    for param in parts {
        let Some((key, raw)) = param.split_once('=') else {
            continue;
        };
        let raw = raw.trim().trim_matches('"').trim();
        match key.trim().to_ascii_uppercase().as_str() {
            // An empty/whitespace-only CN is absent, not an
            // identity: storing it would recover an empty
            // address below and merge every such attendee.
            "CN" if !raw.is_empty() => attendee.display_name = Some(raw.to_string()),
            "PARTSTAT" => {
                if let Some(p) = PartStat::from_ics(raw) {
                    attendee.partstat = p;
                }
            }
            "ROLE" => {
                if let Some(r) = AttendeeRole::from_ics(raw) {
                    attendee.role = r;
                }
            }
            "CUTYPE" => {
                if let Some(c) = CutType::from_ics(raw) {
                    attendee.cutype = c;
                }
            }
            "RSVP" => attendee.rsvp_requested = raw.eq_ignore_ascii_case("TRUE"),
            "DELEGATED-TO" => {
                // An over-long or filter-altered delegate
                // is dropped, not truncated/filtered into
                // a different person. (CN truncation for
                // an email attendee is display-only.)
                attendee.delegated_to = sanitize_addr(raw);
            }
            _ => {}
        }
    }
    // Refuse an over-long or filter-altered address whole
    // rather than store a truncated/filtered, different
    // identity (distinct long addresses sharing a prefix
    // would also dedupe into one person). The same
    // judgement write applies, so parse-then-write holds.
    let addr = normalize_address(value);
    if addr.contains('@') {
        attendee.address = sanitize_addr(&addr)?;
        // Email CN is display only: truncate at the cap.
        if let Some(cn) = &mut attendee.display_name {
            *cn = cn.chars().take(MAX_TEXT).collect();
        }
    } else if let Some(cn) = &attendee.display_name {
        // Name-only: CN is the identity, so it must be
        // faithful whole — an over-long/control/quote/`@`
        // CN is refused, not truncated into a merge.
        if !cn_identity_faithful(cn) {
            return None;
        }
        attendee.address = cn.clone();
    } else if !addr.is_empty() {
        if !cn_identity_faithful(&addr) {
            return None;
        }
        attendee.address = addr;
    } else {
        return None;
    }
    if attendee.display_name.as_deref() == Some(attendee.address.as_str()) {
        attendee.display_name = None;
    }
    Some(attendee)
}

fn split_unquoted_colon(line: &str) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => return Some((&line[..i], &line[i + 1..])),
            _ => {}
        }
    }
    None
}

fn split_unquoted(text: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut start = 0;
    for (i, ch) in text.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c == sep && !in_quotes => {
                out.push(&text[start..i]);
                start = i + sep.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&text[start..]);
    out
}

/// Lift an event's stored attendee strings into the rich
/// model (all NeedsAction — the store does not persist
/// PARTSTAT yet, and this says so rather than inventing
/// replies). Dedupes case-insensitively, caps the list.
pub fn attendees_of(event: &Event) -> Vec<Attendee> {
    // Indexed lookups: the previous form rescanned the
    // partstat list per attendee and rescanned the output
    // (re-normalising both addresses per comparison) for
    // dedupe -- quadratic at the 5,000-attendee cap.
    let mut partstat_by_addr: std::collections::HashMap<String, PartStat> =
        std::collections::HashMap::new();
    // Filter during the scan within the examined budget:
    // over-long addresses/partstats are skipped before any
    // clone or lowercasing, duplicates do not consume the
    // kept cap, and the scan stops once it fills.
    // Unparseable partstats (and NEEDS-ACTION, which is
    // absence of state) are filtered too, so a junk entry
    // cannot evict the valid RSVP behind it, and both
    // sides key by the same normalize_address identity
    // (trim/mailto/case) the dedupe uses.
    for (addr, partstat) in event.attendee_partstats.iter().take(MAX_ATTENDEES_EXAMINED) {
        if partstat_by_addr.len() >= MAX_ATTENDEES {
            break;
        }
        if addr.len() > MAX_ATTENDEE_ADDRESS_BYTES || partstat.len() > 64 {
            continue;
        }
        let Some(parsed) = PartStat::from_ics(partstat) else {
            continue;
        };
        if parsed == PartStat::NeedsAction {
            continue;
        }
        partstat_by_addr
            .entry(normalize_address(addr))
            .or_insert(parsed);
    }
    let mut out: Vec<Attendee> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for raw in event.attendees.iter().take(MAX_ATTENDEES_EXAMINED) {
        if out.len() >= MAX_ATTENDEES {
            break;
        }
        if raw.len() > MAX_ATTENDEE_ADDRESS_BYTES {
            continue;
        }
        if !seen.insert(normalize_address(raw)) {
            continue;
        }
        let mut attendee = Attendee::new(raw.clone());
        // Leap-15: durable RSVP state stored on the event.
        if let Some(partstat) = partstat_by_addr.get(&normalize_address(raw)) {
            attendee.partstat = *partstat;
        }
        out.push(attendee);
    }
    out
}

/// Write rich attendee RSVP states back onto the event's
/// durable storage (Leap-15). NEEDS-ACTION entries are
/// dropped (absence means needs-action).
pub fn store_attendee_states(event: &mut Event, attendees: &[Attendee]) {
    // One filter-during-scan pass within the examined
    // budget: over-long addresses are skipped before
    // cloning (never truncated into a different person,
    // matching the ICS writer's refusal) and do not evict
    // valid attendees; duplicates by the same
    // normalize_address identity attendees_of dedupes by
    // are filtered during the scan too, so a duplicate
    // flood cannot consume the kept cap. A later
    // duplicate carrying a partstat still records it
    // (first recorded state wins) against the kept
    // address form. The partstat side is derived from
    // the same kept set so the two lists cannot disagree
    // about who was kept.
    let mut kept_attendees: Vec<String> = Vec::new();
    let mut kept_partstats: Vec<(String, String)> = Vec::new();
    let mut kept_index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut stated: std::collections::HashSet<String> = std::collections::HashSet::new();
    for attendee in attendees.iter().take(MAX_ATTENDEES_EXAMINED) {
        if attendee.address.len() > MAX_ATTENDEE_ADDRESS_BYTES {
            continue;
        }
        let identity = normalize_address(&attendee.address);
        if let Some(&index) = kept_index.get(&identity) {
            if attendee.partstat != PartStat::NeedsAction && stated.insert(identity) {
                kept_partstats.push((
                    kept_attendees[index].clone(),
                    attendee.partstat.ics_name().to_string(),
                ));
            }
            continue;
        }
        if kept_attendees.len() >= MAX_ATTENDEES {
            break;
        }
        if attendee.partstat != PartStat::NeedsAction {
            stated.insert(identity.clone());
            kept_partstats.push((
                attendee.address.clone(),
                attendee.partstat.ics_name().to_string(),
            ));
        }
        kept_index.insert(identity, kept_attendees.len());
        kept_attendees.push(attendee.address.clone());
    }
    event.attendees = kept_attendees;
    event.attendee_partstats = kept_partstats;
}

/// Response tally for the event detail surface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RsvpTally {
    pub accepted: usize,
    pub declined: usize,
    pub tentative: usize,
    pub delegated: usize,
    pub awaiting: usize,
    /// Required attendees still awaiting — the ones that block
    /// "everyone confirmed".
    pub required_awaiting: usize,
}

impl RsvpTally {
    pub fn total(&self) -> usize {
        self.accepted + self.declined + self.tentative + self.delegated + self.awaiting
    }
    pub fn all_required_responded(&self) -> bool {
        self.required_awaiting == 0
    }
    pub fn summary(&self) -> String {
        format!(
            "{} accepted, {} declined, {} tentative, {} awaiting reply",
            self.accepted, self.declined, self.tentative, self.awaiting
        )
    }
}

pub fn rsvp_tally(attendees: &[Attendee]) -> RsvpTally {
    let mut tally = RsvpTally::default();
    for attendee in attendees {
        match attendee.partstat {
            PartStat::Accepted => tally.accepted += 1,
            PartStat::Declined => tally.declined += 1,
            PartStat::Tentative => tally.tentative += 1,
            PartStat::Delegated => tally.delegated += 1,
            PartStat::NeedsAction => {
                tally.awaiting += 1;
                if attendee.role == AttendeeRole::Required || attendee.role == AttendeeRole::Chair {
                    tally.required_awaiting += 1;
                }
            }
        }
    }
    tally
}

/// Apply an RSVP to a rich attendee list. Returns the updated
/// attendee, or `None` when `who` is not on the list (a reply
/// from a stranger is surfaced, never silently added).
/// Delegating requires a delegate address.
pub fn apply_rsvp(
    attendees: &mut [Attendee],
    who: &str,
    partstat: PartStat,
    delegated_to: Option<&str>,
) -> Option<Attendee> {
    if partstat == PartStat::Delegated && delegated_to.is_none_or(|d| !d.contains('@')) {
        return None;
    }
    let attendee = attendees.iter_mut().find(|a| a.is(who))?;
    attendee.partstat = partstat;
    attendee.delegated_to = if partstat == PartStat::Delegated {
        delegated_to.map(normalize_address)
    } else {
        None
    };
    Some(attendee.clone())
}

fn fold_line(line: &str, out: &mut String) {
    foundation::text::fold_line(line, out)
}

fn utc_stamp(dt: DateTime) -> String {
    foundation::time::utc_stamp(
        dt.date.year,
        dt.date.month,
        dt.date.day,
        dt.time.hour,
        dt.time.minute,
        dt.time.second,
    )
}

/// Build an iTIP `METHOD:REPLY` document for one attendee's
/// RSVP (RFC 5546 §3.2.3). The caller sends it (mail/CalDAV);
/// building it is not sending it. `dtstamp_utc` is supplied so
/// the output is deterministic in tests.
pub fn build_rsvp_reply(
    event: &Event,
    attendee: &Attendee,
    comment: Option<&str>,
    dtstamp_utc: DateTime,
) -> String {
    let mut out = String::new();
    let mut push = |line: String| fold_line(&line, &mut out);
    push("BEGIN:VCALENDAR".into());
    push("VERSION:2.0".into());
    push("PRODID:-//Crabby//Calendar//EN".into());
    push("METHOD:REPLY".into());
    push("BEGIN:VEVENT".into());
    push(format!("UID:{}", escape_text(event.uid())));
    if let Some(rid) = event.recurrence_id {
        // An instance reply must name the instance; without
        // RECURRENCE-ID the organizer records it against the
        // whole series.
        use crate::datetime::TzKind;
        match event.recurrence_id_timezone.kind {
            TzKind::Utc => push(format!("RECURRENCE-ID:{}", utc_stamp(rid))),
            TzKind::Floating => push(format!(
                "RECURRENCE-ID:{}",
                utc_stamp(rid).trim_end_matches('Z')
            )),
            _ => push(format!(
                "RECURRENCE-ID;TZID={}:{}",
                event.recurrence_id_timezone.id,
                utc_stamp(rid).trim_end_matches('Z')
            )),
        }
    }
    push(format!("DTSTAMP:{}", utc_stamp(dtstamp_utc)));
    push(format!("DTSTART:{}", utc_stamp(event.start)));
    push(format!("DTEND:{}", utc_stamp(event.end)));
    push(format!("SEQUENCE:{}", event.sequence));
    push(format!("SUMMARY:{}", escape_text(&event.title)));
    if let Some(organizer) =
        sanitize_addr(&event.organizer).filter(|_| event.organizer.contains('@'))
    {
        push(format!("ORGANIZER:mailto:{organizer}"));
    }
    // An over-long attendee address is omitted rather than
    // written truncated as a different person.
    if let Some(line) = attendee.to_ics_line() {
        push(line);
    }
    if let Some(comment) = comment.filter(|c| !c.trim().is_empty()) {
        push(format!(
            "COMMENT:{}",
            escape_text(&comment.chars().take(1_000).collect::<String>())
        ));
    }
    push("END:VEVENT".into());
    push("END:VCALENDAR".into());
    out
}

// ---------------- sharing ----------------

/// What a sharee may do with a calendar. Ordered: each level
/// includes the ones below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SharePermission {
    /// Busy spans only, no titles (VFREEBUSY).
    FreeBusyOnly,
    /// See event details, cannot change anything.
    Viewer,
    /// Create/edit/delete events.
    Editor,
    /// Everything, including re-sharing and deleting the
    /// calendar. The owner's own level.
    Owner,
}

impl SharePermission {
    pub fn label(self) -> &'static str {
        match self {
            SharePermission::FreeBusyOnly => "See free/busy only",
            SharePermission::Viewer => "View events",
            SharePermission::Editor => "Edit events",
            SharePermission::Owner => "Owner",
        }
    }
    pub fn can_see_details(self) -> bool {
        self >= SharePermission::Viewer
    }
    pub fn can_edit(self) -> bool {
        self >= SharePermission::Editor
    }
    pub fn can_reshare(self) -> bool {
        self >= SharePermission::Owner
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareGrant {
    pub calendar_id: String,
    /// Who the calendar is shared with (address).
    pub grantee: String,
    pub permission: SharePermission,
    pub granted_at_unix: i64,
    /// `None` = until revoked.
    pub expires_at_unix: Option<i64>,
}

impl ShareGrant {
    pub fn is_active(&self, now_unix: i64) -> bool {
        self.expires_at_unix
            .map(|expiry| expiry > now_unix)
            .unwrap_or(true)
    }
}

/// All grants for the local calendars. Local model: the sync
/// layer enforces these on the server (CalDAV ACLs); here they
/// decide what this client shows/exports to whom.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShareList {
    grants: Vec<ShareGrant>,
}

impl ShareList {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn grants(&self) -> &[ShareGrant] {
        &self.grants
    }

    /// Grant (or update) a share. Refuses bad addresses,
    /// already-expired grants, and a full list.
    pub fn grant(
        &mut self,
        calendar_id: &str,
        grantee: &str,
        permission: SharePermission,
        now_unix: i64,
        expires_at_unix: Option<i64>,
    ) -> bool {
        if calendar_id.len() > MAX_SHARE_FIELD_BYTES || grantee.len() > MAX_SHARE_FIELD_BYTES {
            return false;
        }
        let grantee = normalize_address(grantee);
        // Owner is never a local grant (ownership transfer is
        // a server/account operation); refuse here so every
        // caller inherits the rule, not just grant_share.
        if permission == SharePermission::Owner
            || calendar_id.trim().is_empty()
            || !grantee.contains('@')
            || expires_at_unix.is_some_and(|e| e <= now_unix)
        {
            return false;
        }
        if let Some(existing) = self
            .grants
            .iter_mut()
            .find(|g| g.calendar_id == calendar_id && g.grantee == grantee)
        {
            existing.permission = permission;
            existing.expires_at_unix = expires_at_unix;
            return true;
        }
        if self.grants.len() >= MAX_SHARE_GRANTS {
            return false;
        }
        self.grants.push(ShareGrant {
            calendar_id: calendar_id.to_string(),
            grantee,
            permission,
            granted_at_unix: now_unix,
            expires_at_unix,
        });
        true
    }

    pub fn revoke(&mut self, calendar_id: &str, grantee: &str) -> bool {
        let grantee = normalize_address(grantee);
        let before = self.grants.len();
        self.grants
            .retain(|g| !(g.calendar_id == calendar_id && g.grantee == grantee));
        self.grants.len() != before
    }

    /// Effective permission for `who` on a calendar at `now`,
    /// `None` when not shared with them (or the grant expired).
    pub fn permission_for(
        &self,
        calendar_id: &str,
        who: &str,
        now_unix: i64,
    ) -> Option<SharePermission> {
        let who = normalize_address(who);
        self.grants
            .iter()
            .filter(|g| g.calendar_id == calendar_id && g.grantee == who && g.is_active(now_unix))
            .map(|g| g.permission)
            .max()
    }

    pub fn grants_for_calendar(&self, calendar_id: &str) -> Vec<&ShareGrant> {
        self.grants
            .iter()
            .filter(|g| g.calendar_id == calendar_id)
            .collect()
    }
}

impl SharePermission {
    pub fn name(self) -> &'static str {
        match self {
            SharePermission::FreeBusyOnly => "freebusy",
            SharePermission::Viewer => "viewer",
            SharePermission::Editor => "editor",
            SharePermission::Owner => "owner",
        }
    }
    pub fn parse(value: &str) -> Option<SharePermission> {
        match value.trim().to_ascii_lowercase().as_str() {
            "freebusy" | "free-busy" | "free_busy" => Some(SharePermission::FreeBusyOnly),
            "viewer" | "view" => Some(SharePermission::Viewer),
            "editor" | "edit" | "delegate" => Some(SharePermission::Editor),
            "owner" => Some(SharePermission::Owner),
            _ => None,
        }
    }
    /// Next grantable level in the GUI cycle. Owner is
    /// deliberately not grantable from the sharing dialog:
    /// transferring ownership is a server/account operation,
    /// not a local grant, and offering it locally would
    /// pretend a transfer happened.
    pub fn next_grantable(self) -> SharePermission {
        match self {
            SharePermission::FreeBusyOnly => SharePermission::Viewer,
            SharePermission::Viewer => SharePermission::Editor,
            _ => SharePermission::FreeBusyOnly,
        }
    }
}

impl ShareList {
    /// Leap-25 persistence: versioned, bounded, strict
    /// line format (`crabby-shares 1`), one grant per line:
    /// calendar-id, grantee, permission, granted, expires
    /// (`-` = until revoked), tab-separated with backslash
    /// escaping. Unknown lines are an error, never silently
    /// dropped - a share grant must not vanish quietly.
    pub fn to_text(&self) -> String {
        fn esc(v: &str) -> String {
            v.replace('\\', "\\\\")
                .replace('\t', "\\t")
                .replace('\n', "\\n")
        }
        let mut out = String::from("crabby-shares 1\n");
        for g in &self.grants {
            out.push_str(&format!(
                "grant\t{}\t{}\t{}\t{}\t{}\n",
                esc(&g.calendar_id),
                esc(&g.grantee),
                g.permission.name(),
                g.granted_at_unix,
                g.expires_at_unix
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "-".into()),
            ));
        }
        out
    }

    pub fn from_text(text: &str) -> Result<ShareList, String> {
        if text.len() > MAX_SHARE_TEXT_BYTES {
            return Err(format!("shares text exceeds {MAX_SHARE_TEXT_BYTES} bytes"));
        }
        fn unesc(v: &str) -> Result<String, String> {
            let mut out = String::new();
            let mut chars = v.chars();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    match chars.next() {
                        Some('\\') => out.push('\\'),
                        Some('t') => out.push('\t'),
                        Some('n') => out.push('\n'),
                        other => return Err(format!("bad escape in shares: {other:?}")),
                    }
                } else {
                    out.push(ch);
                }
            }
            Ok(out)
        }
        let mut lines = text.lines();
        match lines.next() {
            Some("crabby-shares 1") => {}
            // Bounded snippet: never echo a hostile header
            // whole into an error/log.
            other => {
                return Err(format!(
                    "bad shares header: {:?}",
                    other.map(|h| h.chars().take(80).collect::<String>())
                ))
            }
        }
        let mut list = ShareList::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            if line.len() > MAX_SHARE_LINE_BYTES {
                return Err(format!("shares line exceeds {MAX_SHARE_LINE_BYTES} bytes"));
            }
            // splitn caps the field Vec: a line of tabs must
            // not materialise unbounded fields.
            let fields: Vec<&str> = line.splitn(7, '\t').collect();
            if fields.len() != 6 || fields[0] != "grant" {
                return Err(format!(
                    "bad shares line: {}",
                    line.chars().take(80).collect::<String>()
                ));
            }
            if list.grants.len() >= MAX_SHARE_GRANTS {
                return Err("too many share grants".into());
            }
            let permission = SharePermission::parse(fields[3]).ok_or_else(|| {
                format!(
                    "bad share permission {:?}",
                    fields[3].chars().take(80).collect::<String>()
                )
            })?;
            let granted_at_unix: i64 = fields[4]
                .parse()
                .map_err(|_| "bad granted time".to_string())?;
            let expires_at_unix = if fields[5] == "-" {
                None
            } else {
                Some(
                    fields[5]
                        .parse::<i64>()
                        .map_err(|_| "bad expiry time".to_string())?,
                )
            };
            let calendar_id = unesc(fields[1])?;
            let grantee = normalize_address(&unesc(fields[2])?);
            if calendar_id.len() > MAX_SHARE_FIELD_BYTES || grantee.len() > MAX_SHARE_FIELD_BYTES {
                return Err(format!(
                    "share grant field exceeds {MAX_SHARE_FIELD_BYTES} bytes"
                ));
            }
            if calendar_id.trim().is_empty() || !grantee.contains('@') {
                return Err("share grant with empty calendar or bad grantee".into());
            }
            if list
                .grants
                .iter()
                .any(|g| g.calendar_id == calendar_id && g.grantee == grantee)
            {
                return Err(format!(
                    "duplicate share grant for {}",
                    grantee.chars().take(80).collect::<String>()
                ));
            }
            list.grants.push(ShareGrant {
                calendar_id,
                grantee,
                permission,
                granted_at_unix,
                expires_at_unix,
            });
        }
        Ok(list)
    }

    /// Grants whose expiry has passed (kept, shown as
    /// expired, never silently deleted).
    pub fn expired(&self, now_unix: i64) -> Vec<&ShareGrant> {
        self.grants
            .iter()
            .filter(|g| !g.is_active(now_unix))
            .collect()
    }
}

/// An event as a given permission level may see it. Below
/// Viewer, everything but the busy span is redacted — title
/// becomes "Busy", description/location/attendees/organizer
/// are dropped, never merely hidden by the UI.
pub fn redact_event(event: &Event, permission: SharePermission) -> Event {
    if permission.can_see_details() {
        return event.clone();
    }
    let mut redacted = event.clone();
    redacted.title = "Busy".into();
    redacted.description = String::new();
    redacted.location = String::new();
    redacted.attendees = Vec::new();
    redacted.attendee_partstats = Vec::new();
    redacted.organizer = String::new();
    redacted.categories = Vec::new();
    redacted.url = String::new();
    redacted.reminders = Vec::new();
    redacted
}

/// RFC 5545 `VFREEBUSY` document for a range, from the store's
/// merged busy spans (transparent/cancelled events excluded by
/// `free_busy`). This is the answer a FreeBusyOnly sharee gets.
pub fn write_freebusy(
    store: &CalendarStore,
    owner_address: &str,
    range_start: DateTime,
    range_end: DateTime,
    dtstamp_utc: DateTime,
) -> String {
    let mut out = String::new();
    let mut push = |line: String| fold_line(&line, &mut out);
    push("BEGIN:VCALENDAR".into());
    push("VERSION:2.0".into());
    push("PRODID:-//Crabby//Calendar//EN".into());
    push("METHOD:PUBLISH".into());
    push("BEGIN:VFREEBUSY".into());
    push(format!("DTSTAMP:{}", utc_stamp(dtstamp_utc)));
    push(format!("DTSTART:{}", utc_stamp(range_start)));
    push(format!("DTEND:{}", utc_stamp(range_end)));
    if let Some(owner) = sanitize_addr(owner_address).filter(|_| owner_address.contains('@')) {
        push(format!("ORGANIZER:mailto:{owner}"));
    }
    for (start, end) in store.free_busy(range_start, range_end) {
        push(format!(
            "FREEBUSY;FBTYPE=BUSY:{}/{}",
            utc_stamp(start),
            utc_stamp(end)
        ));
    }
    push("END:VFREEBUSY".into());
    push("END:VCALENDAR".into());
    out
}

// ---------------- conflicts ----------------

/// One existing occurrence a proposed event would clash with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub event_id: String,
    pub title: String,
    pub start: DateTime,
    pub end: DateTime,
    /// Overlap length in minutes.
    pub overlap_minutes: i64,
}

/// Double-booking check: which busy, non-cancelled occurrences
/// in the store overlap `[start, end)`. `exclude_event_id`
/// skips the event being edited (its own occurrences are not
/// conflicts with itself). All-day events conflict only when
/// `include_all_day` — a birthday should not block a meeting
/// unless the user says so.
pub fn find_conflicts(
    store: &CalendarStore,
    start: DateTime,
    end: DateTime,
    exclude_event_id: Option<&str>,
    include_all_day: bool,
) -> Vec<Conflict> {
    if end <= start {
        return Vec::new();
    }
    let mut conflicts: Vec<Conflict> = store
        .occurrences_between(start, end)
        .into_iter()
        .filter(|occ| {
            Some(occ.event_id.as_str()) != exclude_event_id
                && occ.status != EventStatus::Cancelled
                && (include_all_day || !occ.all_day)
                && occ.start < end
                && start < occ.end
                && store
                    .events
                    .iter()
                    .find(|e| e.id == occ.event_id)
                    .map(|e| e.busy)
                    .unwrap_or(true)
        })
        .map(|occ| {
            let overlap_start = occ.start.max(start);
            let overlap_end = occ.end.min(end);
            Conflict {
                event_id: occ.event_id,
                title: occ.title,
                start: occ.start,
                end: occ.end,
                overlap_minutes: overlap_start.seconds_until(overlap_end).max(0) / 60,
            }
        })
        .collect();
    conflicts.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.title.cmp(&b.title)));
    conflicts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::{Date, TimeOfDay};
    use crate::model::Calendar;

    fn dt(y: i32, m: u32, d: u32, h: u32, min: u32) -> DateTime {
        DateTime::new(
            Date::new(y, m, d).unwrap(),
            TimeOfDay::new(h, min, 0).unwrap(),
        )
    }

    #[test]
    fn attendee_line_roundtrip_with_params() {
        let line = "ATTENDEE;CN=\"Doe; Jane\";CUTYPE=ROOM;ROLE=OPT-PARTICIPANT;\
                    PARTSTAT=TENTATIVE;RSVP=TRUE:mailto:Jane@Example.com";
        let attendee = parse_attendee_line(line).unwrap();
        assert_eq!(attendee.address, "jane@example.com");
        assert_eq!(attendee.display_name.as_deref(), Some("Doe; Jane"));
        assert_eq!(attendee.cutype, CutType::Room);
        assert_eq!(attendee.role, AttendeeRole::Optional);
        assert_eq!(attendee.partstat, PartStat::Tentative);
        assert!(attendee.rsvp_requested);
        let back = parse_attendee_line(&attendee.to_ics_line().unwrap()).unwrap();
        assert_eq!(back, attendee);
        assert!(parse_attendee_line("ATTENDEE:").is_none());
        assert!(parse_attendee_line("ORGANIZER:mailto:a@b.example").is_none());
    }

    #[test]
    fn attendee_write_refuses_overlong_identity() {
        // 500-char local part + long domain: parse refuses
        // this whole, so write must not truncate it into a
        // different, parseable person.
        let long = format!("{}@example.com.evil.example", "a".repeat(500));
        assert!(Attendee::new(long).to_ics_line().is_none());
        // Distinct long addresses sharing a prefix must not
        // serialize to byte-identical lines.
        let a = Attendee::new(format!("{}@example.com.aaa", "a".repeat(500)));
        let b = Attendee::new(format!("{}@example.com.bbb", "a".repeat(500)));
        assert!(a.to_ics_line().is_none() && b.to_ics_line().is_none());
        // Exactly at the cap writes and round-trips whole.
        let exact = format!(
            "{}@example.com",
            "a".repeat(MAX_TEXT - "@example.com".len())
        );
        let line = Attendee::new(exact.clone()).to_ics_line().unwrap();
        assert_eq!(parse_attendee_line(&line).unwrap().address, exact);
        // Name-only identity lives in CN: an over-long
        // display name must refuse whole, not truncate
        // into a merged identity, whether the bare
        // addresses differ or match.
        for address in ["alice", "bob"] {
            let mut a = Attendee::new(address);
            a.display_name = Some(format!("{}A", "x".repeat(600)));
            let mut b = Attendee::new(address);
            b.display_name = Some(format!("{}B", "x".repeat(600)));
            assert!(a.to_ics_line().is_none() && b.to_ics_line().is_none());
        }
        // Exactly at the cap, a name-only CN writes and
        // round-trips as the recovered identity; one past
        // refuses. An email attendee's over-long CN is
        // display-only and still writes (truncated).
        let mut named = Attendee::new("alice");
        named.display_name = Some("n".repeat(MAX_TEXT));
        let line = named.to_ics_line().unwrap();
        assert_eq!(
            parse_attendee_line(&line).unwrap().address,
            "n".repeat(MAX_TEXT)
        );
        named.display_name = Some("n".repeat(MAX_TEXT + 1));
        assert!(named.to_ics_line().is_none());
        let mut emailed = Attendee::new("alice@example.com");
        emailed.display_name = Some("n".repeat(MAX_TEXT + 100));
        let line = emailed.to_ics_line().unwrap();
        assert_eq!(
            parse_attendee_line(&line).unwrap().address,
            "alice@example.com"
        );
        // Over-long delegate is dropped, attendee kept.
        let mut attendee = Attendee::new("me@example.com");
        attendee.delegated_to = Some(format!("{}@example.com", "d".repeat(600)));
        let line = attendee.to_ics_line().unwrap();
        assert!(!line.contains("DELEGATED-TO"), "{line}");
        assert!(parse_attendee_line(&line).unwrap().delegated_to.is_none());
        // Over-long organizer is omitted, not truncated, in
        // both documents that emit one.
        let mut event = Event::new(
            "e1",
            "cal",
            "Planning",
            dt(2026, 12, 20, 9, 0),
            dt(2026, 12, 20, 10, 0),
        );
        event.organizer = format!("{}@example.com", "o".repeat(600));
        let doc = build_rsvp_reply(
            &event,
            &Attendee::new("me@example.com"),
            None,
            dt(2026, 12, 18, 12, 0),
        );
        assert!(!doc.contains("ORGANIZER"), "{doc}");
        let store = CalendarStore::default();
        let doc = write_freebusy(
            &store,
            &event.organizer,
            dt(2026, 12, 20, 0, 0),
            dt(2026, 12, 21, 0, 0),
            dt(2026, 12, 18, 12, 0),
        );
        assert!(!doc.contains("ORGANIZER"), "{doc}");
    }

    #[test]
    fn attendee_name_only_cn_identity_not_altered() {
        // Empty/whitespace CN is absent: write falls back
        // to the address CN and parse recovers the person,
        // instead of merging into the empty identity.
        for empty in ["", " ", "\t"] {
            let mut attendee = Attendee::new("alice");
            attendee.display_name = Some(empty.to_string());
            let line = attendee.to_ics_line().unwrap();
            assert!(!line.contains("CN=;") && !line.contains("CN=:"), "{line}");
            assert_eq!(parse_attendee_line(&line).unwrap().address, "alice");
        }
        // Parse likewise: empty CN falls back to the value,
        // and with no value there is no attendee at all.
        assert_eq!(
            parse_attendee_line("ATTENDEE;CN=:alice").unwrap().address,
            "alice"
        );
        assert_eq!(
            parse_attendee_line("ATTENDEE;CN= :alice").unwrap().address,
            "alice"
        );
        assert!(parse_attendee_line("ATTENDEE;CN=:").is_none());
        assert!(parse_attendee_line("ATTENDEE;CN= :").is_none());
        // CN sanitisation must not merge distinct
        // name-only identities: control, quote, edge
        // whitespace, and `@` shapes refuse whole on
        // write, whether they arrive via display_name or
        // a bare address.
        for altered in ["a\u{1}b", "A\"B", " alice", "alice ", "\talice", "a@b"] {
            let mut attendee = Attendee::new("alice");
            attendee.display_name = Some(altered.to_string());
            assert!(attendee.to_ics_line().is_none(), "{altered:?}");
            // A bare `a@b` is an email attendee, not
            // name-only, so it writes as one.
            if altered != "a@b" {
                assert!(
                    Attendee::new(altered).to_ics_line().is_none(),
                    "{altered:?}"
                );
            }
        }
        // The unaltered neighbours still round-trip,
        // including quoted separators in the name.
        for name in ["alice", "Alice Smith", "Doe; Jane", "a:b", "a,b"] {
            let line = Attendee::new(name).to_ics_line().unwrap();
            assert_eq!(parse_attendee_line(&line).unwrap().address, name);
        }
        // Parse refuses a name-only CN it would have to
        // truncate or alter, instead of storing a merge.
        let long_cn = format!("ATTENDEE;CN={}:", "x".repeat(MAX_TEXT + 1));
        assert!(parse_attendee_line(&long_cn).is_none());
        assert!(parse_attendee_line("ATTENDEE;CN=a\u{1}b:").is_none());
        // Filtered-character addresses refuse/drop/omit
        // rather than serialize as a different person:
        // attendee whole, delegate dropped.
        assert!(Attendee::new("a b@example.com").to_ics_line().is_none());
        assert!(parse_attendee_line("ATTENDEE:mailto:a b@example.com").is_none());
        let mut attendee = Attendee::new("me@example.com");
        attendee.delegated_to = Some("a b@example.com".to_string());
        let line = attendee.to_ics_line().unwrap();
        assert!(!line.contains("DELEGATED-TO"), "{line}");
        let parsed = parse_attendee_line(
            "ATTENDEE;DELEGATED-TO=\"mailto:a b@example.com\":mailto:me@example.com",
        )
        .unwrap();
        assert!(parsed.delegated_to.is_none());
    }

    #[test]
    fn rsvp_tally_and_apply() {
        let mut attendees = vec![
            Attendee::new("a@example.com"),
            Attendee::new("b@example.com"),
            Attendee::new("c@example.com"),
        ];
        attendees[2].role = AttendeeRole::Optional;
        assert!(apply_rsvp(&mut attendees, "A@example.com", PartStat::Accepted, None).is_some());
        // Stranger replies are not silently added.
        assert!(apply_rsvp(&mut attendees, "x@example.com", PartStat::Accepted, None).is_none());
        // Delegation needs a delegate.
        assert!(apply_rsvp(&mut attendees, "b@example.com", PartStat::Delegated, None).is_none());
        assert!(apply_rsvp(
            &mut attendees,
            "b@example.com",
            PartStat::Delegated,
            Some("d@example.com")
        )
        .is_some());
        let tally = rsvp_tally(&attendees);
        assert_eq!(tally.accepted, 1);
        assert_eq!(tally.delegated, 1);
        assert_eq!(tally.awaiting, 1);
        assert_eq!(tally.required_awaiting, 0);
        assert!(tally.all_required_responded());
    }

    #[test]
    fn rsvp_reply_document() {
        let mut event = Event::new(
            "e1",
            "cal",
            "Planning",
            dt(2026, 12, 20, 9, 0),
            dt(2026, 12, 20, 10, 0),
        );
        event.organizer = "boss@example.com".into();
        let mut attendee = Attendee::new("me@example.com");
        attendee.partstat = PartStat::Accepted;
        let doc = build_rsvp_reply(
            &event,
            &attendee,
            Some("See you there"),
            dt(2026, 12, 18, 12, 0),
        );
        assert!(doc.contains("METHOD:REPLY\r\n"));
        assert!(doc.contains("UID:e1\r\n"));
        assert!(doc.contains("PARTSTAT=ACCEPTED"));
        assert!(doc.contains("COMMENT:See you there"));
        assert!(doc.contains("ORGANIZER:mailto:boss@example.com"));
    }

    #[test]
    fn sharing_permissions_and_redaction() {
        let mut shares = ShareList::new();
        assert!(shares.grant("cal", "Sam@Example.com", SharePermission::Viewer, 100, None));
        assert!(shares.grant(
            "cal",
            "pat@example.com",
            SharePermission::FreeBusyOnly,
            100,
            Some(200)
        ));
        assert!(!shares.grant("cal", "not-an-address", SharePermission::Viewer, 100, None));
        assert_eq!(
            shares.permission_for("cal", "sam@example.com", 150),
            Some(SharePermission::Viewer)
        );
        assert_eq!(
            shares.permission_for("cal", "pat@example.com", 250),
            None,
            "expired"
        );
        assert!(SharePermission::Editor.can_edit());
        assert!(!SharePermission::Viewer.can_edit());
        assert!(!SharePermission::FreeBusyOnly.can_see_details());

        let mut event = Event::new(
            "e1",
            "cal",
            "Therapy",
            dt(2026, 12, 20, 9, 0),
            dt(2026, 12, 20, 10, 0),
        );
        event.location = "Clinic".into();
        event.attendees = vec!["doc@example.com".into()];
        let redacted = redact_event(&event, SharePermission::FreeBusyOnly);
        assert_eq!(redacted.title, "Busy");
        assert!(redacted.location.is_empty());
        assert!(redacted.attendees.is_empty());
        assert_eq!(
            redact_event(&event, SharePermission::Viewer).title,
            "Therapy"
        );
        assert!(shares.revoke("cal", "sam@example.com"));
    }

    fn store_with_events() -> CalendarStore {
        let mut store = CalendarStore::default();
        store
            .calendars
            .push(Calendar::new("cal", "Work", "#3366cc"));
        let mut standup = Event::new(
            "s",
            "cal",
            "Standup",
            dt(2026, 12, 20, 9, 0),
            dt(2026, 12, 20, 9, 30),
        );
        standup.attendees = vec!["a@example.com".into(), "A@example.com".into()];
        store.events.push(standup);
        let mut focus = Event::new(
            "f",
            "cal",
            "Focus",
            dt(2026, 12, 20, 10, 0),
            dt(2026, 12, 20, 11, 0),
        );
        focus.busy = false; // transparent: never a conflict
        store.events.push(focus);
        store.events.push(Event::all_day(
            "b",
            "cal",
            "Birthday",
            Date::new(2026, 12, 20).unwrap(),
            1,
        ));
        store
    }

    #[test]
    fn freebusy_and_conflicts() {
        let store = store_with_events();
        let doc = write_freebusy(
            &store,
            "me@example.com",
            dt(2026, 12, 20, 0, 0),
            dt(2026, 12, 21, 0, 0),
            dt(2026, 12, 18, 12, 0),
        );
        assert!(doc.contains("BEGIN:VFREEBUSY"));
        // The all-day Birthday is busy, so spans merge to the day.
        assert!(
            doc.contains("FREEBUSY;FBTYPE=BUSY:20261220T000000Z/20261221T000000Z"),
            "{doc}"
        );
        // Transparent Focus block must not appear as busy.
        assert!(!doc.contains("T100000Z/20261220T110000Z"));

        let conflicts = find_conflicts(
            &store,
            dt(2026, 12, 20, 9, 15),
            dt(2026, 12, 20, 10, 15),
            None,
            false,
        );
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].title, "Standup");
        assert_eq!(conflicts[0].overlap_minutes, 15);
        // Editing the standup itself: no self-conflict.
        assert!(find_conflicts(
            &store,
            dt(2026, 12, 20, 9, 15),
            dt(2026, 12, 20, 9, 45),
            Some("s"),
            false
        )
        .is_empty());
        // All-day included only on request.
        let with_all_day = find_conflicts(
            &store,
            dt(2026, 12, 20, 12, 0),
            dt(2026, 12, 20, 13, 0),
            None,
            true,
        );
        assert_eq!(with_all_day.len(), 1);
        assert_eq!(with_all_day[0].title, "Birthday");
    }

    #[test]
    fn attendees_of_dedupes() {
        let store = store_with_events();
        let attendees = attendees_of(&store.events[0]);
        assert_eq!(attendees.len(), 1);
        assert_eq!(attendees[0].partstat, PartStat::NeedsAction);
    }

    #[test]
    fn attendees_junk_does_not_evict_valid_within_budget() {
        let mut event = Event::new(
            "e",
            "cal",
            "Big",
            dt(2026, 12, 20, 9, 0),
            dt(2026, 12, 20, 10, 0),
        );
        // More over-long + duplicate entries than the kept
        // cap, then valid attendees (one with a partstat
        // recorded after junk partstat entries).
        event.attendees = vec!["x".repeat(MAX_ATTENDEE_ADDRESS_BYTES + 1); MAX_ATTENDEES + 10];
        event
            .attendees
            .extend(vec!["dup@example.com".into(); MAX_ATTENDEES + 10]);
        event.attendees.push("ok@example.com".into());
        event.attendee_partstats = vec![
            (
                "y".repeat(MAX_ATTENDEE_ADDRESS_BYTES + 1),
                "ACCEPTED".into()
            );
            MAX_ATTENDEES + 10
        ];
        event
            .attendee_partstats
            .push(("ok@example.com".into(), "ACCEPTED".into()));
        let attendees = attendees_of(&event);
        assert_eq!(attendees.len(), 2);
        let ok = attendees
            .iter()
            .find(|a| a.address == "ok@example.com")
            .unwrap();
        assert_eq!(ok.partstat, PartStat::Accepted);
        // Past the examined budget the scan stops
        // (documented tradeoff).
        event.attendees = vec!["dup@example.com".into(); MAX_ATTENDEES_EXAMINED];
        event.attendees.push("ok@example.com".into());
        event.attendee_partstats.clear();
        let attendees = attendees_of(&event);
        assert_eq!(attendees.len(), 1);
        // store_attendee_states: over-long skipped, valid kept.
        let mut rich: Vec<Attendee> = (0..MAX_ATTENDEES + 10)
            .map(|_| Attendee::new("x".repeat(MAX_ATTENDEE_ADDRESS_BYTES + 1)))
            .collect();
        let mut ok = Attendee::new("ok@example.com");
        ok.partstat = PartStat::Accepted;
        rich.push(ok);
        store_attendee_states(&mut event, &rich);
        assert_eq!(event.attendees, vec!["ok@example.com".to_string()]);
        assert_eq!(
            event.attendee_partstats,
            vec![("ok@example.com".to_string(), "ACCEPTED".to_string())]
        );
    }

    #[test]
    fn attendee_store_dedupes_and_partstat_identity_normalises() {
        let mut event = Event::new(
            "e",
            "cal",
            "Big",
            dt(2026, 12, 20, 9, 0),
            dt(2026, 12, 20, 10, 0),
        );
        // Duplicate flood past the kept cap, then a later
        // duplicate carrying the partstat, then a valid
        // attendee: neither the flood nor the duplicate may
        // evict ok, and dup's RSVP must survive.
        let mut rich: Vec<Attendee> = (0..MAX_ATTENDEES + 10)
            .map(|_| Attendee::new("dup@example.com"))
            .collect();
        let mut dup_rsvp = Attendee::new(" mailto:DUP@example.com ");
        dup_rsvp.partstat = PartStat::Accepted;
        rich.push(dup_rsvp);
        let mut ok = Attendee::new("ok@example.com");
        ok.partstat = PartStat::Declined;
        rich.push(ok);
        store_attendee_states(&mut event, &rich);
        assert_eq!(
            event.attendees,
            vec!["dup@example.com".to_string(), "ok@example.com".to_string()]
        );
        assert_eq!(
            event.attendee_partstats,
            vec![
                ("dup@example.com".to_string(), "ACCEPTED".to_string()),
                ("ok@example.com".to_string(), "DECLINED".to_string())
            ]
        );
        // Junk partstat first must not block the valid RSVP,
        // and mailto/whitespace/case variants are one
        // identity on both sides.
        event.attendees = vec!["ok@example.com".into(), " mailto:two@example.com ".into()];
        event.attendee_partstats = vec![
            ("ok@example.com".into(), "JUNK".into()),
            (" mailto:OK@example.com ".into(), "ACCEPTED".into()),
            ("two@example.com".into(), "DECLINED".into()),
        ];
        let attendees = attendees_of(&event);
        assert_eq!(attendees.len(), 2);
        assert_eq!(attendees[0].partstat, PartStat::Accepted);
        assert_eq!(attendees[1].partstat, PartStat::Declined);
    }

    #[test]
    fn share_list_text_round_trips_and_rejects_corruption() {
        let mut list = ShareList::new();
        assert!(list.grant(
            "work",
            "Maya@Example.com",
            SharePermission::Editor,
            100,
            None
        ));
        assert!(list.grant(
            "work",
            "sam@example.com",
            SharePermission::FreeBusyOnly,
            110,
            Some(200),
        ));
        let restored = ShareList::from_text(&list.to_text()).unwrap();
        assert_eq!(restored, list);
        assert_eq!(restored.expired(250).len(), 1);
        assert!(ShareList::from_text("crabby-shares 1\ngrant\twork\tmaya@example.com\teditor\t100\t-\ngrant\twork\tmaya@example.com\tviewer\t101\t-\n").is_err());
        assert!(ShareList::from_text("crabby-shares 1\nunknown\tline\n").is_err());
        assert_eq!(
            SharePermission::parse("delegate"),
            Some(SharePermission::Editor)
        );
        assert_eq!(
            SharePermission::Editor.next_grantable(),
            SharePermission::FreeBusyOnly
        );
    }

    #[test]
    fn hostile_share_text_and_attendee_lines_bounded() {
        // Over-long ATTENDEE line refused whole.
        let long = format!("ATTENDEE;CN={}:mailto:a@example.com", "x".repeat(9_000));
        assert!(parse_attendee_line(&long).is_none());
        // An over-long address is refused whole, not
        // truncated into a different identity; same for an
        // over-long delegate (the attendee itself stays).
        let line = format!(
            "ATTENDEE:mailto:{}@example.com.evil.example",
            "a".repeat(500)
        );
        assert!(parse_attendee_line(&line).is_none());
        let line = format!(
            "ATTENDEE;DELEGATED-TO=\"mailto:{}@example.com\":mailto:a@example.com",
            "d".repeat(600)
        );
        let attendee = parse_attendee_line(&line).unwrap();
        assert_eq!(attendee.address, "a@example.com");
        assert!(attendee.delegated_to.is_none());
        // Exactly at the cap is kept whole.
        let exact = format!("{}@example.com", "a".repeat(MAX_TEXT - 12));
        let line = format!("ATTENDEE:mailto:{exact}");
        assert_eq!(parse_attendee_line(&line).unwrap().address, exact);
        // Share text: total/line/field caps, bounded errors.
        assert!(ShareList::from_text(&"x".repeat(MAX_SHARE_TEXT_BYTES + 1)).is_err());
        let bad_header = "x".repeat(5_000);
        let err = ShareList::from_text(&bad_header).unwrap_err();
        assert!(err.len() < 200, "{err}");
        let long_line = format!(
            "crabby-shares 1\ngrant\t{}\ta@example.com\tviewer\t1\t-\n",
            "c".repeat(3_000)
        );
        assert!(ShareList::from_text(&long_line).is_err());
        let long_field = format!(
            "crabby-shares 1\ngrant\t{}\ta@example.com\tviewer\t1\t-\n",
            "c".repeat(MAX_SHARE_FIELD_BYTES + 1)
        );
        assert!(ShareList::from_text(&long_field).is_err());
        // Grant refuses over-long fields before copying.
        let mut list = ShareList::new();
        assert!(!list.grant(
            &"c".repeat(MAX_SHARE_FIELD_BYTES + 1),
            "a@example.com",
            SharePermission::Viewer,
            0,
            None
        ));
        assert!(list.grants().is_empty());
    }
}
