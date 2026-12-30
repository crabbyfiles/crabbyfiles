//! Calendar metadata and conference links (RFC 7986 new
//! iCalendar properties, RFC 7986 section 5.11 `CONFERENCE`).
//!
//! Crabby Calendar imported events but dropped everything a
//! publisher says about the calendar itself: `NAME`,
//! `DESCRIPTION`, `REFRESH-INTERVAL`, `SOURCE`, `COLOR` and
//! `IMAGE` on the `VCALENDAR`, and the `CONFERENCE` join links
//! on events (the "Join meeting" button every other client
//! shows). `X-WR-CALNAME` was the only survivor. This module
//! gives those properties a real, bounded model:
//!
//! - parse/write of the `VCALENDAR` metadata block (with
//!   `X-WR-CALNAME`/`X-WR-CALDESC` as read fallbacks, never
//!   written back), language tags preserved, unknown properties
//!   kept verbatim in `extra`;
//! - `COLOR` validation/normalisation (hex `#RGB`/`#RRGGBB`/
//!   `#RRGGBBAA` and a CSS colour-name subset) and applying the
//!   result to a local [`Calendar`]'s `color_hex`;
//! - subscription planning from `SOURCE` + `REFRESH-INTERVAL`:
//!   `webcal:` normalises to `https:`, credential-bearing and
//!   non-http(s) sources are refused, refresh intervals are
//!   clamped and backed off after failures — a plan, never a
//!   fetch (the host owns the network);
//! - `IMAGE` descriptors (badge/thumbnail/full-size) with an
//!   honest display plan: remote images are never fetched by
//!   this crate, `data:` images are size-estimated and capped;
//! - `CONFERENCE` entries per event with `FEATURE`/`LABEL`
//!   parameters, URI safety assessment (script/data/file
//!   schemes and embedded credentials refused or flagged), and
//!   a join planner that picks the best entry (video over
//!   audio over chat) without ever auto-joining.
//!
//! Honest limits: library model only — no GUI join button, no
//! subscription fetcher, no image loading, and the CSS colour
//! table is a common-name subset (unknown names are preserved
//! verbatim but do not normalise). Times in metadata
//! (`LAST-MODIFIED`) are kept as written; no timezone
//! conversion is claimed.

use crate::ics::{escape_text, parse_ics_duration, unescape_text};
use crate::model::Calendar;

/// Largest document scanned for metadata (bytes).
pub const MAX_META_BYTES: usize = 32 * 1024 * 1024;
/// Longest single metadata text field kept (chars).
pub const MAX_META_TEXT_CHARS: usize = 4_096;
/// Most `IMAGE` entries kept.
pub const MAX_META_IMAGES: usize = 16;
/// Most `CONFERENCE` entries kept per event.
pub const MAX_CONFERENCES_PER_EVENT: usize = 32;
/// Most events with conferences kept from one document.
pub const MAX_CONFERENCE_EVENTS: usize = 10_000;
/// Most unknown metadata lines preserved.
pub const MAX_META_EXTRA_LINES: usize = 64;
/// Refresh intervals are clamped into this range (seconds):
/// publishers asking for seconds-level polling are not obeyed,
/// and a year-long interval is not trusted either.
pub const MIN_REFRESH_SECS: i64 = 300;
pub const MAX_REFRESH_SECS: i64 = 7 * 24 * 3600;
/// Largest inline `data:` image the display plan accepts
/// (estimated decoded bytes).
pub const MAX_INLINE_IMAGE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetaError {
    TooLarge,
    Malformed(String),
}

impl std::fmt::Display for MetaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MetaError::TooLarge => write!(f, "calendar document over {MAX_META_BYTES} bytes"),
            MetaError::Malformed(m) => write!(f, "malformed calendar metadata: {m}"),
        }
    }
}

impl std::error::Error for MetaError {}

pub type MetaResult<T> = Result<T, MetaError>;

fn clamp_text(s: &str) -> String {
    s.trim().chars().take(MAX_META_TEXT_CHARS).collect()
}

/// `IMAGE;DISPLAY=...` role (RFC 7986 section 5.9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ImageDisplay {
    #[default]
    Badge,
    Thumbnail,
    FullSize,
    Other,
}

impl ImageDisplay {
    pub fn ics_name(self) -> &'static str {
        match self {
            ImageDisplay::Badge => "BADGE",
            ImageDisplay::Thumbnail => "THUMBNAIL",
            ImageDisplay::FullSize => "FULLSIZE",
            ImageDisplay::Other => "BADGE",
        }
    }
    fn from_ics(s: &str) -> ImageDisplay {
        match s.trim().to_ascii_uppercase().as_str() {
            "THUMBNAIL" => ImageDisplay::Thumbnail,
            "FULLSIZE" => ImageDisplay::FullSize,
            "BADGE" => ImageDisplay::Badge,
            _ => ImageDisplay::Other,
        }
    }
}

/// One `IMAGE` property.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarImage {
    pub uri: String,
    pub display: ImageDisplay,
    /// `FMTTYPE` as written (e.g. `image/png`), may be empty.
    pub format_type: String,
    /// `ALTREP` text alternative, may be empty.
    pub alt_text: String,
}

/// How the host may show an image. Remote images are a
/// placeholder decision for the host — this crate never loads
/// them, so a hostile calendar cannot make us fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImagePlan {
    /// Inline `data:` image within the size cap.
    Inline { estimated_bytes: usize },
    /// Remote URI; host decides (default: do not fetch).
    Remote { host: String },
    /// Refused, with the reason.
    Refused(String),
}

impl CalendarImage {
    pub fn plan(&self) -> ImagePlan {
        let uri = self.uri.trim();
        if let Some(data) = uri.strip_prefix("data:") {
            let payload = data.rsplit(',').next().unwrap_or("");
            // Base64 expands 3 bytes to 4 chars; percent-encoded
            // data is at most its own length.
            let estimated = if data.contains(";base64") {
                payload.len() / 4 * 3
            } else {
                payload.len()
            };
            if estimated > MAX_INLINE_IMAGE_BYTES {
                return ImagePlan::Refused(format!(
                    "inline image about {estimated} bytes, over the {MAX_INLINE_IMAGE_BYTES} cap"
                ));
            }
            let mime_ok = self.format_type.is_empty()
                || self.format_type.to_ascii_lowercase().starts_with("image/");
            if !mime_ok {
                return ImagePlan::Refused(format!(
                    "declared type {} is not an image",
                    self.format_type
                ));
            }
            return ImagePlan::Inline {
                estimated_bytes: estimated,
            };
        }
        match uri_host(uri) {
            Some(host) if uri.starts_with("https://") => ImagePlan::Remote { host },
            _ => ImagePlan::Refused("only https or data: images are planned".into()),
        }
    }
}

/// The `VCALENDAR`-level metadata block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CalendarMeta {
    pub name: String,
    pub name_language: String,
    pub description: String,
    pub description_language: String,
    /// `UID` of the calendar object itself (RFC 7986 5.3).
    pub uid: String,
    /// `LAST-MODIFIED` as written, never converted.
    pub last_modified: String,
    /// `URL` of the calendar (RFC 7986 5.5).
    pub url: String,
    /// `SOURCE` subscription URI as written (RFC 7986 5.7).
    pub source: String,
    /// `REFRESH-INTERVAL` in seconds, as published (unclamped).
    pub refresh_interval_secs: Option<i64>,
    /// `COLOR` as written (RFC 7986 5.9).
    pub color: String,
    pub images: Vec<CalendarImage>,
    /// `CATEGORIES` on the calendar object.
    pub categories: Vec<String>,
    /// Unknown VCALENDAR properties, verbatim.
    pub extra: Vec<String>,
}

impl CalendarMeta {
    pub fn is_empty(&self) -> bool {
        self.name.is_empty()
            && self.description.is_empty()
            && self.uid.is_empty()
            && self.source.is_empty()
            && self.color.is_empty()
            && self.images.is_empty()
            && self.refresh_interval_secs.is_none()
    }

    /// Normalised `#rrggbb` for `COLOR`, when it is a hex value
    /// or a known CSS name. `None` = preserved but unusable.
    pub fn color_hex(&self) -> Option<String> {
        normalize_color(&self.color)
    }

    /// Apply name/colour onto a local calendar. Only non-empty,
    /// usable values overwrite; returns what changed.
    pub fn apply_to(&self, calendar: &mut Calendar) -> Vec<String> {
        let mut changed = Vec::new();
        if !self.name.is_empty() && calendar.name != self.name {
            calendar.name = self.name.clone();
            changed.push("name".into());
        }
        if let Some(hex) = self.color_hex() {
            if calendar.color_hex != hex {
                calendar.color_hex = hex;
                changed.push("color".into());
            }
        }
        changed
    }

    /// Structural problems, empty when usable.
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if !self.color.is_empty() && self.color_hex().is_none() {
            problems.push(format!("unrecognised COLOR value: {}", self.color));
        }
        if let Some(secs) = self.refresh_interval_secs {
            if secs <= 0 {
                problems.push("REFRESH-INTERVAL is not positive".into());
            }
        }
        if !self.source.is_empty() {
            if let Err(reason) = normalize_source(&self.source) {
                problems.push(format!("SOURCE unusable: {reason}"));
            }
        }
        if self.images.len() > MAX_META_IMAGES {
            problems.push(format!("more than {MAX_META_IMAGES} images"));
        }
        problems
    }
}

/// Normalise a `COLOR` value to `#rrggbb`. Accepts `#RGB`,
/// `#RRGGBB`, `#RRGGBBAA` (alpha dropped, documented) and a
/// common CSS colour-name subset.
pub fn normalize_color(value: &str) -> Option<String> {
    let v = value.trim().to_ascii_lowercase();
    if let Some(hex) = v.strip_prefix('#') {
        if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        return match hex.len() {
            3 => Some(format!(
                "#{}{}{}{}{}{}",
                &hex[0..1],
                &hex[0..1],
                &hex[1..2],
                &hex[1..2],
                &hex[2..3],
                &hex[2..3]
            )),
            6 => Some(format!("#{hex}")),
            8 => Some(format!("#{}", &hex[..6])),
            _ => None,
        };
    }
    css_color_name(&v).map(|hex| hex.to_string())
}

/// Common CSS colour names (subset of the CSS3 table; unknown
/// names are preserved verbatim by the parser but do not
/// normalise — see module docs).
fn css_color_name(name: &str) -> Option<&'static str> {
    Some(match name {
        "black" => "#000000",
        "silver" => "#c0c0c0",
        "gray" | "grey" => "#808080",
        "white" => "#ffffff",
        "maroon" => "#800000",
        "red" => "#ff0000",
        "purple" => "#800080",
        "fuchsia" | "magenta" => "#ff00ff",
        "green" => "#008000",
        "lime" => "#00ff00",
        "olive" => "#808000",
        "yellow" => "#ffff00",
        "navy" => "#000080",
        "blue" => "#0000ff",
        "teal" => "#008080",
        "aqua" | "cyan" => "#00ffff",
        "orange" => "#ffa500",
        "aliceblue" => "#f0f8ff",
        "brown" => "#a52a2a",
        "coral" => "#ff7f50",
        "crimson" => "#dc143c",
        "darkblue" => "#00008b",
        "darkgray" | "darkgrey" => "#a9a9a9",
        "darkgreen" => "#006400",
        "darkorange" => "#ff8c00",
        "darkred" => "#8b0000",
        "gold" => "#ffd700",
        "hotpink" => "#ff69b4",
        "indigo" => "#4b0082",
        "ivory" => "#fffff0",
        "khaki" => "#f0e68c",
        "lavender" => "#e6e6fa",
        "lightblue" => "#add8e6",
        "lightgray" | "lightgrey" => "#d3d3d3",
        "lightgreen" => "#90ee90",
        "midnightblue" => "#191970",
        "pink" => "#ffc0cb",
        "plum" => "#dda0dd",
        "royalblue" => "#4169e1",
        "salmon" => "#fa8072",
        "seagreen" => "#2e8b57",
        "skyblue" => "#87ceeb",
        "slateblue" => "#6a5acd",
        "slategray" | "slategrey" => "#708090",
        "steelblue" => "#4682b4",
        "tomato" => "#ff6347",
        "turquoise" => "#40e0d0",
        "violet" => "#ee82ee",
        _ => return None,
    })
}

/// Host part of an absolute URI, when it has one.
pub fn uri_host(uri: &str) -> Option<String> {
    let rest = uri.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = host.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

fn uri_has_credentials(uri: &str) -> bool {
    match uri.split("://").nth(1) {
        Some(rest) => rest
            .split(['/', '?', '#'])
            .next()
            .is_some_and(|authority| authority.contains('@')),
        None => false,
    }
}

/// Normalise a subscription `SOURCE`: `webcal:` becomes
/// `https:`, plain `http:` is upgraded only when the caller
/// accepts it via `normalize_source` returning the https form
/// with the upgrade noted in the plan (see
/// [`plan_subscription`]). Credential-bearing, control-char and
/// non-web schemes are refused.
pub fn normalize_source(source: &str) -> Result<String, String> {
    let source = source.trim();
    if source.is_empty() || source.chars().any(|c| c.is_control() || c == ' ') {
        return Err("empty or contains spaces/controls".into());
    }
    if uri_has_credentials(source) {
        return Err("credentials in the source URL are refused".into());
    }
    let lower = source.to_ascii_lowercase();
    let normalized = if let Some(rest) = lower.strip_prefix("webcal://") {
        format!("https://{}", &source[source.len() - rest.len()..])
    } else if lower.starts_with("https://") {
        source.to_string()
    } else if lower.starts_with("http://") {
        // Kept as written; the plan flags the plaintext scheme
        // instead of silently rewriting a publisher's URL.
        source.to_string()
    } else {
        return Err("only https, http or webcal sources are planned".into());
    };
    if uri_host(&normalized).is_none() {
        return Err("source has no host".into());
    }
    Ok(normalized)
}

/// A subscription refresh plan: what to fetch, how often, and
/// the honest warnings. The host performs (or declines) it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionPlan {
    /// Normalised fetch URL (empty when refused).
    pub url: String,
    pub host: String,
    /// Clamped refresh interval actually planned.
    pub interval_secs: i64,
    /// Unix time of the next planned refresh.
    pub next_refresh_unix: i64,
    pub warnings: Vec<String>,
    /// Set when no fetch should happen at all.
    pub refused: Option<String>,
}

/// Plan the next subscription refresh. `consecutive_failures`
/// backs the interval off exponentially (capped), so a broken
/// publisher is not hammered at its requested rate.
pub fn plan_subscription(
    meta: &CalendarMeta,
    last_refresh_unix: i64,
    now_unix: i64,
    consecutive_failures: u32,
) -> SubscriptionPlan {
    let published = meta.refresh_interval_secs.unwrap_or(3600);
    let mut warnings = Vec::new();
    if published < MIN_REFRESH_SECS {
        warnings.push(format!(
            "publisher asked for {published}s refresh; clamped to {MIN_REFRESH_SECS}s"
        ));
    }
    if published > MAX_REFRESH_SECS {
        warnings.push(format!(
            "publisher asked for {published}s refresh; clamped to {MAX_REFRESH_SECS}s"
        ));
    }
    let base = published.clamp(MIN_REFRESH_SECS, MAX_REFRESH_SECS);
    let backoff = 1i64 << consecutive_failures.min(5);
    let interval = (base.saturating_mul(backoff)).min(MAX_REFRESH_SECS);
    if consecutive_failures > 0 {
        warnings.push(format!(
            "{consecutive_failures} consecutive failures; interval backed off to {interval}s"
        ));
    }
    match normalize_source(&meta.source) {
        Err(reason) => SubscriptionPlan {
            url: String::new(),
            host: String::new(),
            interval_secs: interval,
            next_refresh_unix: now_unix.saturating_add(interval),
            warnings,
            refused: Some(reason),
        },
        Ok(url) => {
            if url.starts_with("http://") {
                warnings.push(
                    "source is plaintext http; calendar contents would travel unencrypted".into(),
                );
            }
            let due = last_refresh_unix.saturating_add(interval);
            SubscriptionPlan {
                host: uri_host(&url).unwrap_or_default(),
                url,
                interval_secs: interval,
                next_refresh_unix: due.max(now_unix),
                warnings,
                refused: None,
            }
        }
    }
}

// ------------------------------------------------------------ conference

/// `CONFERENCE;FEATURE=` values (RFC 7986 section 5.11).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConferenceFeature {
    #[default]
    Unknown,
    Audio,
    Video,
    Chat,
    Screen,
    Moderator,
}

impl ConferenceFeature {
    pub fn ics_name(self) -> Option<&'static str> {
        match self {
            ConferenceFeature::Unknown => None,
            ConferenceFeature::Audio => Some("AUDIO"),
            ConferenceFeature::Video => Some("VIDEO"),
            ConferenceFeature::Chat => Some("CHAT"),
            ConferenceFeature::Screen => Some("SCREEN"),
            ConferenceFeature::Moderator => Some("MODERATOR"),
        }
    }
    fn from_ics(s: &str) -> ConferenceFeature {
        match s.trim().to_ascii_uppercase().as_str() {
            "AUDIO" => ConferenceFeature::Audio,
            "VIDEO" => ConferenceFeature::Video,
            "CHAT" => ConferenceFeature::Chat,
            "SCREEN" => ConferenceFeature::Screen,
            "MODERATOR" => ConferenceFeature::Moderator,
            _ => ConferenceFeature::Unknown,
        }
    }
    /// Join preference: video first, moderator links last (they
    /// are for the host, not attendees).
    fn rank(self) -> u8 {
        match self {
            ConferenceFeature::Video => 0,
            ConferenceFeature::Unknown => 1,
            ConferenceFeature::Audio => 2,
            ConferenceFeature::Screen => 3,
            ConferenceFeature::Chat => 4,
            ConferenceFeature::Moderator => 5,
        }
    }
}

/// One `CONFERENCE` property on an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conference {
    pub uri: String,
    pub feature: ConferenceFeature,
    /// `LABEL` parameter, may be empty.
    pub label: String,
}

/// Safety verdict for a conference URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConferenceSafety {
    /// https join link on `host`.
    Web { host: String },
    /// `tel:` / `sip:` dial-in.
    DialIn { scheme: String },
    /// Usable only with a warning (plaintext http, credentials).
    Caution(String),
    /// Never offer to open.
    Refused(String),
}

impl Conference {
    pub fn safety(&self) -> ConferenceSafety {
        let uri = self.uri.trim();
        if uri.is_empty() || uri.chars().any(|c| c.is_control() || c == ' ') {
            return ConferenceSafety::Refused("empty or malformed URI".into());
        }
        let lower = uri.to_ascii_lowercase();
        let scheme = lower.split(':').next().unwrap_or("");
        match scheme {
            "https" => {
                if uri_has_credentials(uri) {
                    ConferenceSafety::Caution(
                        "join link embeds credentials; treat it as a secret".into(),
                    )
                } else {
                    match uri_host(uri) {
                        Some(host) => ConferenceSafety::Web { host },
                        None => ConferenceSafety::Refused("https link without a host".into()),
                    }
                }
            }
            "http" => ConferenceSafety::Caution("join link is plaintext http".into()),
            "tel" | "sip" | "sips" => ConferenceSafety::DialIn {
                scheme: scheme.to_string(),
            },
            other => ConferenceSafety::Refused(format!(
                "scheme {other:?} is never offered as a join link"
            )),
        }
    }

    /// Display label: the `LABEL`, else the host, else the URI
    /// scheme. Never the raw URI (it may carry a passcode).
    pub fn display_label(&self) -> String {
        if !self.label.is_empty() {
            return self.label.clone();
        }
        match self.safety() {
            ConferenceSafety::Web { host } => format!("Join via {host}"),
            ConferenceSafety::DialIn { scheme } => format!("Dial in ({scheme})"),
            _ => "Conference link".into(),
        }
    }
}

/// Conferences found on one event.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventConferences {
    pub uid: String,
    pub summary: String,
    pub conferences: Vec<Conference>,
}

impl EventConferences {
    /// The entry a "Join" button should offer: safest first
    /// (web/dial-in before caution, refused never), then
    /// feature rank. `None` when nothing is offerable.
    pub fn join_choice(&self) -> Option<&Conference> {
        self.conferences
            .iter()
            .filter(|c| !matches!(c.safety(), ConferenceSafety::Refused(_)))
            .min_by_key(|c| {
                let safety_rank = match c.safety() {
                    ConferenceSafety::Web { .. } => 0u8,
                    ConferenceSafety::DialIn { .. } => 1,
                    ConferenceSafety::Caution(_) => 2,
                    ConferenceSafety::Refused(_) => 3,
                };
                (safety_rank, c.feature.rank())
            })
    }
}

/// Everything metadata-shaped in one document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DocumentMeta {
    pub calendar: CalendarMeta,
    pub events: Vec<EventConferences>,
}

// ---------------------------------------------------------------- parse

fn unfold(input: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw in input.lines() {
        let raw = raw.trim_end_matches('\r');
        if (raw.starts_with(' ') || raw.starts_with('\t')) && !lines.is_empty() {
            let last = lines.last_mut().expect("checked");
            last.push_str(&raw[1..]);
        } else {
            lines.push(raw.to_string());
        }
    }
    lines
}

/// Split `NAME;PARAM=value;PARAM2="a;b":value` respecting
/// quoted parameter values.
fn split_property(line: &str) -> Option<(String, Vec<(String, String)>, String)> {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut colon = None;
    for (i, b) in bytes.iter().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b':' if !in_quotes => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let colon = colon?;
    let (head, value) = (&line[..colon], &line[colon + 1..]);
    let mut segments: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for c in head.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            ';' if !in_quotes => {
                segments.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    segments.push(current);
    let name = segments.first()?.trim().to_ascii_uppercase();
    if name.is_empty() {
        return None;
    }
    let mut params = Vec::new();
    for segment in &segments[1..] {
        if let Some((k, v)) = segment.split_once('=') {
            let v = v.trim().trim_matches('"').to_string();
            params.push((k.trim().to_ascii_uppercase(), v));
        }
    }
    Some((name, params, value.to_string()))
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// Parse the metadata block and per-event conferences from an
/// iCalendar document (or a bare `VCALENDAR` fragment).
/// Bounded and no-panic; events themselves are not parsed here
/// (that is `ics`), only their `UID`/`SUMMARY`/`CONFERENCE`.
pub fn parse_document_meta(input: &str) -> MetaResult<DocumentMeta> {
    if input.len() > MAX_META_BYTES {
        return Err(MetaError::TooLarge);
    }
    let mut out = DocumentMeta::default();
    let mut component_stack: Vec<String> = Vec::new();
    let mut current_event: Option<EventConferences> = None;
    for line in unfold(input) {
        let Some((name, params, value)) = split_property(&line) else {
            continue;
        };
        match name.as_str() {
            "BEGIN" => {
                let comp = value.trim().to_ascii_uppercase();
                if comp == "VEVENT" {
                    current_event = Some(EventConferences::default());
                }
                if component_stack.len() < 16 {
                    component_stack.push(comp);
                }
                continue;
            }
            "END" => {
                let comp = value.trim().to_ascii_uppercase();
                if comp == "VEVENT" {
                    if let Some(event) = current_event.take() {
                        if !event.conferences.is_empty() && out.events.len() < MAX_CONFERENCE_EVENTS
                        {
                            out.events.push(event);
                        }
                    }
                }
                if component_stack.last() == Some(&comp) {
                    component_stack.pop();
                }
                continue;
            }
            _ => {}
        }
        let in_event = component_stack.last().is_some_and(|c| c == "VEVENT");
        let at_calendar_level = component_stack.last().is_none_or(|c| c == "VCALENDAR");
        if in_event {
            if let Some(event) = current_event.as_mut() {
                match name.as_str() {
                    "UID" => event.uid = clamp_text(&value),
                    "SUMMARY" => event.summary = clamp_text(&unescape_text(&value)),
                    "CONFERENCE" => {
                        if event.conferences.len() < MAX_CONFERENCES_PER_EVENT {
                            event.conferences.push(Conference {
                                uri: clamp_text(&value),
                                feature: param(&params, "FEATURE")
                                    .map(ConferenceFeature::from_ics)
                                    .unwrap_or_default(),
                                label: param(&params, "LABEL").map(clamp_text).unwrap_or_default(),
                            });
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }
        if !at_calendar_level {
            continue;
        }
        let meta = &mut out.calendar;
        match name.as_str() {
            "NAME" => {
                meta.name = clamp_text(&unescape_text(&value));
                meta.name_language = param(&params, "LANGUAGE")
                    .map(clamp_text)
                    .unwrap_or_default();
            }
            "X-WR-CALNAME" if meta.name.is_empty() => {
                meta.name = clamp_text(&unescape_text(&value));
            }
            "DESCRIPTION" => {
                meta.description = clamp_text(&unescape_text(&value));
                meta.description_language = param(&params, "LANGUAGE")
                    .map(clamp_text)
                    .unwrap_or_default();
            }
            "X-WR-CALDESC" if meta.description.is_empty() => {
                meta.description = clamp_text(&unescape_text(&value));
            }
            "UID" => meta.uid = clamp_text(&value),
            "LAST-MODIFIED" => meta.last_modified = clamp_text(&value),
            "URL" => meta.url = clamp_text(&value),
            "SOURCE" => meta.source = clamp_text(&value),
            "REFRESH-INTERVAL" => {
                meta.refresh_interval_secs = parse_ics_duration(value.trim());
            }
            "COLOR" => meta.color = clamp_text(&value),
            "CATEGORIES" => {
                meta.categories = value
                    .split(',')
                    .map(|c| clamp_text(&unescape_text(c)))
                    .filter(|c| !c.is_empty())
                    .take(64)
                    .collect();
            }
            "IMAGE" => {
                if meta.images.len() < MAX_META_IMAGES {
                    meta.images.push(CalendarImage {
                        uri: value.trim().chars().take(65_536).collect(),
                        display: param(&params, "DISPLAY")
                            .map(ImageDisplay::from_ics)
                            .unwrap_or_default(),
                        format_type: param(&params, "FMTTYPE")
                            .map(clamp_text)
                            .unwrap_or_default(),
                        alt_text: param(&params, "ALTREP").map(clamp_text).unwrap_or_default(),
                    });
                }
            }
            // Structural properties the writer re-emits itself.
            "VERSION" | "PRODID" | "CALSCALE" | "METHOD" => {}
            _ => {
                if meta.extra.len() < MAX_META_EXTRA_LINES {
                    let safe: String = line.chars().filter(|c| !c.is_control()).collect();
                    if !safe.is_empty() {
                        meta.extra.push(safe);
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Convenience: just the calendar-level metadata.
pub fn parse_calendar_meta(input: &str) -> MetaResult<CalendarMeta> {
    Ok(parse_document_meta(input)?.calendar)
}

fn fold_line(line: &str, out: &mut String) {
    // RFC 5545 folding: 75-octet lines, continuation starts
    // with one space. Never split a UTF-8 character. (The
    // local `cut > 0` guard could never fire: a char is at
    // most 4 bytes against a 74/75-octet budget.)
    foundation::text::fold_line(line, out)
}

fn format_duration(secs: i64) -> String {
    let sign = if secs < 0 { "-" } else { "" };
    let secs = secs.unsigned_abs();
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (hours, rem) = (rem / 3600, rem % 3600);
    let (mins, s) = (rem / 60, rem % 60);
    let mut out = format!("{sign}P");
    if days > 0 {
        out.push_str(&format!("{days}D"));
    }
    if hours > 0 || mins > 0 || s > 0 || days == 0 {
        out.push('T');
        if hours > 0 {
            out.push_str(&format!("{hours}H"));
        }
        if mins > 0 {
            out.push_str(&format!("{mins}M"));
        }
        if s > 0 || (hours == 0 && mins == 0) {
            out.push_str(&format!("{s}S"));
        }
    }
    out
}

/// Write the metadata block as `VCALENDAR` property lines
/// (folded, CRLF). The caller wraps them with
/// `BEGIN:VCALENDAR`/`VERSION`/`PRODID` and components.
pub fn write_calendar_meta(meta: &CalendarMeta) -> String {
    let mut out = String::new();
    let mut push = |line: String| fold_line(&line, &mut out);
    if !meta.name.is_empty() {
        let lang = if meta.name_language.is_empty() {
            String::new()
        } else {
            format!(";LANGUAGE={}", meta.name_language)
        };
        push(format!("NAME{lang}:{}", escape_text(&meta.name)));
    }
    if !meta.description.is_empty() {
        let lang = if meta.description_language.is_empty() {
            String::new()
        } else {
            format!(";LANGUAGE={}", meta.description_language)
        };
        push(format!(
            "DESCRIPTION{lang}:{}",
            escape_text(&meta.description)
        ));
    }
    if !meta.uid.is_empty() {
        push(format!("UID:{}", meta.uid));
    }
    if !meta.last_modified.is_empty() {
        push(format!("LAST-MODIFIED:{}", meta.last_modified));
    }
    if !meta.url.is_empty() {
        push(format!("URL:{}", meta.url));
    }
    if !meta.source.is_empty() {
        push(format!("SOURCE;VALUE=URI:{}", meta.source));
    }
    if let Some(secs) = meta.refresh_interval_secs {
        push(format!(
            "REFRESH-INTERVAL;VALUE=DURATION:{}",
            format_duration(secs)
        ));
    }
    if !meta.color.is_empty() {
        push(format!("COLOR:{}", meta.color));
    }
    if !meta.categories.is_empty() {
        let cats: Vec<String> = meta.categories.iter().map(|c| escape_text(c)).collect();
        push(format!("CATEGORIES:{}", cats.join(",")));
    }
    for image in &meta.images {
        let mut line = format!("IMAGE;DISPLAY={}", image.display.ics_name());
        if !image.format_type.is_empty() {
            line.push_str(&format!(";FMTTYPE={}", image.format_type));
        }
        if !image.alt_text.is_empty() {
            line.push_str(&format!(";ALTREP=\"{}\"", image.alt_text.replace('"', "'")));
        }
        line.push_str(&format!(";VALUE=URI:{}", image.uri));
        push(line);
    }
    for line in &meta.extra {
        let safe: String = line.chars().filter(|c| !c.is_control()).collect();
        let upper = safe.to_ascii_uppercase();
        if !safe.is_empty() && !upper.starts_with("BEGIN:") && !upper.starts_with("END:") {
            push(safe);
        }
    }
    out
}

/// Write one `CONFERENCE` property line (folded, CRLF).
pub fn write_conference(conf: &Conference) -> String {
    let mut line = String::from("CONFERENCE");
    if let Some(feature) = conf.feature.ics_name() {
        line.push_str(&format!(";FEATURE={feature}"));
    }
    if !conf.label.is_empty() {
        line.push_str(&format!(
            ";LABEL=\"{}\"",
            conf.label.replace('"', "'").replace(['\r', '\n'], " ")
        ));
    }
    line.push_str(&format!(";VALUE=URI:{}", conf.uri));
    let mut out = String::new();
    fold_line(&line, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//EN\r\n\
NAME;LANGUAGE=en:Team Holidays\r\n\
DESCRIPTION:Public holidays\\, observed\r\n\
UID:cal-123@example.com\r\n\
LAST-MODIFIED:20261201T120000Z\r\n\
URL:https://example.com/calendars/holidays\r\n\
SOURCE;VALUE=URI:webcal://example.com/holidays.ics\r\n\
REFRESH-INTERVAL;VALUE=DURATION:P1D\r\n\
COLOR:royalblue\r\n\
CATEGORIES:Holidays,Team\r\n\
IMAGE;DISPLAY=BADGE;FMTTYPE=image/png;VALUE=URI:https://example.com/badge.png\r\n\
X-CUSTOM-THING:kept\r\n\
BEGIN:VEVENT\r\nUID:ev-1\r\nSUMMARY:Planning\r\n\
CONFERENCE;FEATURE=VIDEO;LABEL=\"Video call\";VALUE=URI:https://meet.example.com/abc-def\r\n\
CONFERENCE;FEATURE=AUDIO;VALUE=URI:tel:+1-555-0100\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn parses_full_metadata_block() {
        let doc = parse_document_meta(DOC).unwrap();
        let meta = &doc.calendar;
        assert_eq!(meta.name, "Team Holidays");
        assert_eq!(meta.name_language, "en");
        assert_eq!(meta.description, "Public holidays, observed");
        assert_eq!(meta.uid, "cal-123@example.com");
        assert_eq!(meta.refresh_interval_secs, Some(86_400));
        assert_eq!(meta.color_hex().as_deref(), Some("#4169e1"));
        assert_eq!(meta.categories, vec!["Holidays", "Team"]);
        assert_eq!(meta.images.len(), 1);
        assert_eq!(meta.extra, vec!["X-CUSTOM-THING:kept"]);
        assert!(meta.validate().is_empty());
        assert_eq!(doc.events.len(), 1);
        assert_eq!(doc.events[0].conferences.len(), 2);
        let join = doc.events[0].join_choice().unwrap();
        assert_eq!(join.feature, ConferenceFeature::Video);
        assert_eq!(join.display_label(), "Video call");
    }

    #[test]
    fn x_wr_fallbacks_and_name_wins() {
        let doc = "BEGIN:VCALENDAR\r\nX-WR-CALNAME:Legacy Name\r\nX-WR-CALDESC:Legacy desc\r\nEND:VCALENDAR\r\n";
        let meta = parse_calendar_meta(doc).unwrap();
        assert_eq!(meta.name, "Legacy Name");
        assert_eq!(meta.description, "Legacy desc");
        let doc = "BEGIN:VCALENDAR\r\nX-WR-CALNAME:Legacy\r\nNAME:Modern\r\nEND:VCALENDAR\r\n";
        assert_eq!(parse_calendar_meta(doc).unwrap().name, "Modern");
        // Writing never emits the legacy names.
        let written = write_calendar_meta(&meta);
        assert!(written.contains("NAME:Legacy Name"));
        assert!(!written.contains("X-WR"));
    }

    #[test]
    fn color_normalisation() {
        assert_eq!(normalize_color("#F60").as_deref(), Some("#ff6600"));
        assert_eq!(normalize_color("#FF6600").as_deref(), Some("#ff6600"));
        assert_eq!(normalize_color("#ff660080").as_deref(), Some("#ff6600"));
        assert_eq!(normalize_color("Teal").as_deref(), Some("#008080"));
        assert_eq!(normalize_color("not-a-color"), None);
        assert_eq!(normalize_color("#12345"), None);
        assert_eq!(normalize_color(""), None);
    }

    #[test]
    fn apply_to_calendar_only_usable_values() {
        let mut cal = Calendar::new("c1", "Old", "#123456");
        let meta = CalendarMeta {
            name: "New Name".into(),
            color: "not-a-color".into(),
            ..CalendarMeta::default()
        };
        let changed = meta.apply_to(&mut cal);
        assert_eq!(changed, vec!["name"]);
        assert_eq!(cal.color_hex, "#123456");
    }

    #[test]
    fn subscription_planning_clamps_and_backs_off() {
        let meta = CalendarMeta {
            source: "webcal://example.com/holidays.ics".into(),
            refresh_interval_secs: Some(60),
            ..CalendarMeta::default()
        };
        let plan = plan_subscription(&meta, 1_000, 1_000, 0);
        assert_eq!(plan.url, "https://example.com/holidays.ics");
        assert_eq!(plan.host, "example.com");
        assert_eq!(plan.interval_secs, MIN_REFRESH_SECS);
        assert!(plan.refused.is_none());
        assert!(!plan.warnings.is_empty());
        let backed = plan_subscription(&meta, 1_000, 1_000, 3);
        assert_eq!(backed.interval_secs, MIN_REFRESH_SECS * 8);

        let hostile = CalendarMeta {
            source: "https://user:pass@example.com/x.ics".into(),
            ..CalendarMeta::default()
        };
        assert!(plan_subscription(&hostile, 0, 0, 0).refused.is_some());
        let script = CalendarMeta {
            source: "javascript:alert(1)".into(),
            ..CalendarMeta::default()
        };
        assert!(plan_subscription(&script, 0, 0, 0).refused.is_some());
        let plain = CalendarMeta {
            source: "http://example.com/x.ics".into(),
            refresh_interval_secs: Some(3600),
            ..CalendarMeta::default()
        };
        let plan = plan_subscription(&plain, 0, 0, 0);
        assert!(plan.refused.is_none());
        assert!(plan.warnings.iter().any(|w| w.contains("plaintext")));
    }

    #[test]
    fn conference_safety_and_join_choice() {
        let mk = |uri: &str, feature| Conference {
            uri: uri.into(),
            feature,
            label: String::new(),
        };
        assert!(matches!(
            mk("javascript:alert(1)", ConferenceFeature::Video).safety(),
            ConferenceSafety::Refused(_)
        ));
        assert!(matches!(
            mk("file:///etc/passwd", ConferenceFeature::Video).safety(),
            ConferenceSafety::Refused(_)
        ));
        assert!(matches!(
            mk(
                "https://user:pass@meet.example.com/x",
                ConferenceFeature::Video
            )
            .safety(),
            ConferenceSafety::Caution(_)
        ));
        let event = EventConferences {
            uid: "e1".into(),
            summary: "Sync".into(),
            conferences: vec![
                mk("https://meet.example.com/mod", ConferenceFeature::Moderator),
                mk("tel:+1-555-0100", ConferenceFeature::Audio),
                mk("https://meet.example.com/join", ConferenceFeature::Video),
            ],
        };
        assert_eq!(
            event.join_choice().unwrap().uri,
            "https://meet.example.com/join"
        );
        // Display labels never leak the raw URI/passcode.
        assert_eq!(
            mk(
                "https://meet.example.com/secret-code",
                ConferenceFeature::Video
            )
            .display_label(),
            "Join via meet.example.com"
        );
    }

    #[test]
    fn image_plans() {
        let remote = CalendarImage {
            uri: "https://example.com/badge.png".into(),
            display: ImageDisplay::Badge,
            format_type: "image/png".into(),
            alt_text: String::new(),
        };
        assert_eq!(
            remote.plan(),
            ImagePlan::Remote {
                host: "example.com".into()
            }
        );
        let inline = CalendarImage {
            uri: "data:image/png;base64,iVBORw0KGgo=".into(),
            ..remote.clone()
        };
        assert!(matches!(inline.plan(), ImagePlan::Inline { .. }));
        let huge = CalendarImage {
            uri: format!("data:image/png;base64,{}", "A".repeat(4_000_000)),
            ..remote.clone()
        };
        assert!(matches!(huge.plan(), ImagePlan::Refused(_)));
        let script = CalendarImage {
            uri: "javascript:alert(1)".into(),
            ..remote
        };
        assert!(matches!(script.plan(), ImagePlan::Refused(_)));
    }

    #[test]
    fn write_round_trip() {
        let doc = parse_document_meta(DOC).unwrap();
        let written = write_calendar_meta(&doc.calendar);
        let reparsed =
            parse_calendar_meta(&format!("BEGIN:VCALENDAR\r\n{written}END:VCALENDAR\r\n")).unwrap();
        assert_eq!(reparsed.name, doc.calendar.name);
        assert_eq!(reparsed.description, doc.calendar.description);
        assert_eq!(reparsed.source, doc.calendar.source);
        assert_eq!(
            reparsed.refresh_interval_secs,
            doc.calendar.refresh_interval_secs
        );
        assert_eq!(reparsed.color, doc.calendar.color);
        assert_eq!(reparsed.images, doc.calendar.images);
        assert_eq!(reparsed.extra, doc.calendar.extra);
        // Long lines fold at 75 octets.
        for line in written.lines() {
            assert!(line.len() <= 75, "unfolded line: {line}");
        }
        let conf = write_conference(&doc.events[0].conferences[0]);
        assert!(conf.contains("CONFERENCE;FEATURE=VIDEO"));
        assert!(conf.contains("LABEL=\"Video call\""));
    }

    #[test]
    fn hostile_extra_lines_cannot_inject_components() {
        let meta = CalendarMeta {
            name: "Safe".into(),
            extra: vec![
                "BEGIN:VEVENT".into(),
                "UID:injected".into(),
                "X-OK:1".into(),
            ],
            ..CalendarMeta::default()
        };
        let written = write_calendar_meta(&meta);
        assert!(!written.contains("BEGIN:VEVENT"));
        assert!(written.contains("X-OK:1"));
    }

    #[test]
    fn folded_and_quoted_params_parse() {
        // LABEL containing a semicolon inside quotes, folded URI.
        let doc = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:e9\r\n\
CONFERENCE;FEATURE=VIDEO;LABEL=\"Room; A\";VALUE=URI:https://meet.example.com/ver\r\n y-long-code\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n";
        let parsed = parse_document_meta(doc).unwrap();
        let conf = &parsed.events[0].conferences[0];
        assert_eq!(conf.label, "Room; A");
        assert_eq!(conf.uri, "https://meet.example.com/very-long-code");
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
}
