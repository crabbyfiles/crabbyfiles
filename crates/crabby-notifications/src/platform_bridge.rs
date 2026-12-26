//! Platform bridges: honest status + pure conversion code for
//! the three OS notification systems.
//!
//! - **Linux**: a freedesktop.org `org.freedesktop.Notifications`
//!   D-Bus server, **wired** in [`crate::dbus_server`] over
//!   Crabby's own pure-Rust D-Bus codec (no external crate).
//!   Owning the bus name is opt-in and polite (never replaces an
//!   incumbent daemon); the GUI center and server center are not
//!   merged yet, so `--serve-dbus` runs it headless.
//! - **Windows**: WinRT toast notifications need an AppUserModel
//!   ID, a Start-menu shortcut carrying it, and COM activation
//!   for button callbacks. The toast XML payload builder is
//!   real and tested; submission is a stub.
//! - **macOS**: `UNUserNotificationCenter` needs a signed app
//!   bundle and user authorization. The payload builder is
//!   real; scheduling is a stub.
//!
//! The GUI Platform tab renders [`all_bridges`] verbatim so the
//! stub state is visible in the product, not just in docs.

use crate::model::{sanitize_text, NewNotification, Notification, Source, Urgency};

/// Bounded prefix copy for untrusted bridge strings: at most
/// `max_chars` characters are ever cloned/scanned, however
/// large the sender's string was.
pub(crate) fn bounded(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeStatus {
    /// Designed, conversion code tested, transport not wired.
    StubNotWired,
    /// Transport wired; runs only when explicitly started.
    WiredOptIn,
}

impl BridgeStatus {
    pub fn label(self) -> &'static str {
        match self {
            BridgeStatus::StubNotWired => "STUB - NOT WIRED",
            BridgeStatus::WiredOptIn => "WIRED - OPT-IN",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeInfo {
    pub platform: &'static str,
    pub mechanism: &'static str,
    pub status: BridgeStatus,
    pub summary: &'static str,
    pub next_steps: &'static [&'static str],
}

pub fn all_bridges() -> Vec<BridgeInfo> {
    vec![
        BridgeInfo {
            platform: "Linux",
            mechanism: "D-Bus org.freedesktop.Notifications server",
            status: BridgeStatus::WiredOptIn,
            summary: "Notify/CloseNotification/GetCapabilities/GetServerInformation \
                      served over Crabby's own D-Bus codec with ActionInvoked and \
                      NotificationClosed signals. Opt-in: --serve-dbus owns the \
                      name politely and never replaces an incumbent daemon.",
            next_steps: &[
                "Merge the GUI center and the D-Bus server center",
                "Render banners from the server center in the shell",
                "Decode image-data / app-icon hints (not advertised yet)",
                "Resident + transient presentation polish",
            ],
        },
        BridgeInfo {
            platform: "Windows",
            mechanism: "WinRT toast (ToastNotificationManager)",
            status: BridgeStatus::StubNotWired,
            summary: "Toast XML payload generation is implemented and tested; \
                      nothing is submitted to Windows and no toast is mirrored in.",
            next_steps: &[
                "Register an AppUserModel ID via a Start-menu shortcut",
                "Submit toast XML through ToastNotificationManager (COM)",
                "Register a COM activator for button callbacks",
                "Mirror Action Center state back into history",
            ],
        },
        BridgeInfo {
            platform: "macOS",
            mechanism: "UNUserNotificationCenter",
            status: BridgeStatus::StubNotWired,
            summary: "Notification payload construction is implemented; nothing is \
                      scheduled with macOS and Notification Center is not read.",
            next_steps: &[
                "Ship inside a signed .app bundle with a bundle identifier",
                "Request user authorization (alert, badge, sound)",
                "Schedule UNNotificationRequest with category actions",
                "Handle delegate callbacks for action responses",
            ],
        },
    ]
}

// ---------------- Linux / freedesktop D-Bus ----------------

pub const DBUS_INTERFACE: &str = "org.freedesktop.Notifications";
pub const DBUS_OBJECT_PATH: &str = "/org/freedesktop/Notifications";
pub const SERVER_NAME: &str = "Crabby Notifications";
pub const SERVER_VENDOR: &str = "CrabbyFiles";
pub const SERVER_VERSION: &str = "0.2.0";
/// Spec version we target (Desktop Notifications Specification).
pub const SPEC_VERSION: &str = "1.2";

/// Capabilities `GetCapabilities` advertises (wired server).
/// Deliberately conservative: no `icon-static`, no markup
/// beyond plain body text until those are real. `sound` is
/// advertised only when the caller passes `sound: true` —
/// the sound engine is enabled and an allowlisted player
/// exists on this host (`SoundEngine::capability_honest`) —
/// because the spec's `sound` capability promises the
/// `sound-name` / `suppress-sound` hints are honoured with
/// actual playback.
pub fn dbus_capabilities(sound: bool) -> Vec<&'static str> {
    let mut caps = vec!["body", "actions", "persistence"];
    if sound {
        caps.push("sound");
    }
    caps
}

/// The `Notify` method arguments, already unmarshalled from the
/// wire: `(app_name, replaces_id, app_icon, summary, body,
/// actions, hints, expire_timeout)`. Actions arrive as flat
/// key/label pairs; hints we consume are urgency and category.
#[derive(Clone, Debug, Default)]
pub struct DBusNotifyParams {
    pub app_name: String,
    pub replaces_id: u32,
    pub app_icon: String,
    pub summary: String,
    pub body: String,
    pub action_pairs: Vec<String>,
    pub urgency_hint: Option<u8>,
    pub category_hint: Option<String>,
    /// Milliseconds; -1 = server default, 0 = never expires.
    pub expire_timeout_ms: i32,
}

/// Convert freedesktop Notify parameters into the center model.
/// Pure and tested; `dbus_server` calls this for each Notify.
pub fn dbus_notify_to_new(params: &DBusNotifyParams) -> NewNotification {
    // Every sender-controlled string is bounded before cloning:
    // the model caps stored fields, but conversion must not
    // first materialize megabyte copies of them.
    let app_name = bounded(&params.app_name, 256);
    let app_id = slugify_app_id(&app_name);
    let mut new = NewNotification::new(
        app_id,
        if app_name.trim().is_empty() {
            "Unknown app".to_string()
        } else {
            app_name
        },
        bounded(&params.summary, 512),
        strip_markup(&params.body),
    );
    new.urgency = params
        .urgency_hint
        .map(Urgency::from_dbus_byte)
        .unwrap_or(Urgency::Normal);
    new.category = params.category_hint.as_deref().map(|c| bounded(c, 256));
    new.source = Source::DBus;
    if params.replaces_id != 0 {
        new.replaces_id = Some(params.replaces_id as u64);
    }
    new.expires_in_secs = match params.expire_timeout_ms {
        -1 => None,   // server default TTL
        0 => Some(0), // never expires
        ms if ms > 0 => Some(((ms as i64) + 999) / 1000),
        // Below -1 is invalid per spec; the D-Bus dispatch
        // rejects it, direct callers get the server default
        // rather than a fabricated never-expires.
        _ => None,
    };
    // Flat pairs: [key, label, key, label, ...]; a dangling
    // final key without a label is dropped.
    // At most 5 action pairs survive the model; scan no more
    // than a few candidates, each bounded.
    for pair in params.action_pairs.chunks_exact(2).take(8) {
        new = new.action(&bounded(&pair[0], 128), &bounded(&pair[1], 128));
    }
    new
}

/// Strip the small HTML subset freedesktop bodies may carry
/// (`<b>`, `<i>`, `<u>`, `<a href>`, `<img>`) down to text.
/// We do not advertise `body-markup`, but senders send it
/// anyway; showing raw tags would be worse.
pub fn strip_markup(body: &str) -> String {
    // Bounded scan (stored bodies cap at 1000 chars) and a
    // single-pass entity decode: the old replace chain
    // double-decoded `&amp;lt;` into `<`, resurrecting markup
    // the sender had escaped. Only the documented tag subset
    // is markup: an unknown tag, a bare `<` in math text, or
    // an unterminated tag is sender text and survives whole
    // instead of swallowing the rest of the body.
    let chars: Vec<char> = body.chars().take(16_384).collect();
    let mut out = String::new();
    let mut out_chars = 0usize;
    // Precompute close-tag positions once: rescanning the
    // remainder for every unclosed tag was quadratic.
    let mut close_at: std::collections::HashMap<String, usize> = Default::default();
    for name in ["b", "i", "u", "a"] {
        let close: Vec<char> = format!("</{name}>").chars().collect();
        if let Some(pos) = chars
            .windows(close.len())
            .rposition(|w| w == close.as_slice())
        {
            close_at.insert(name.to_string(), pos);
        }
    }
    let mut i = 0usize;
    while i < chars.len() && out_chars < 8192 {
        match chars[i] {
            '<' => {
                // Try to recognise one known tag starting here.
                let mut j = i + 1;
                if chars.get(j) == Some(&'/') {
                    j += 1;
                }
                let name_start = j;
                while chars.get(j).is_some_and(|c| c.is_ascii_alphabetic()) {
                    j += 1;
                }
                let name: String = chars[name_start..j].iter().collect();
                let known = matches!(name.as_str(), "b" | "i" | "u" | "a" | "img");
                // Tag ends at the next '>' with no '<' inside;
                // after the name only '>', '/' or ASCII-space
                // attributes may follow.
                let mut k = j;
                let mut closed = false;
                if known && chars.get(j).is_some_and(|c| matches!(c, '>' | '/' | ' ')) {
                    while k < chars.len() && k - i <= 1024 {
                        match chars[k] {
                            '>' => {
                                closed = true;
                                break;
                            }
                            '<' => break,
                            _ => k += 1,
                        }
                    }
                }
                // Non-void tags must be paired: an unclosed
                // `<b>` is sender text, not markup to strip.
                // Only a closed tag can be paired; an
                // unterminated tag (or trailing '<') is text.
                // Indexing past it panicked on hostile bodies.
                let paired = closed
                    && (name == "img"
                        || chars.get(i + 1) == Some(&'/')
                        || close_at.get(&name).is_some_and(|&pos| pos > k));
                if closed && paired {
                    i = k + 1;
                } else {
                    out.push('<');
                    out_chars += 1;
                    i += 1;
                }
            }
            '&' => {
                // Entity: `&name;` / `&#65;` / `&#x42;`, bounded.
                let mut j = i + 1;
                while j < chars.len()
                    && j - i <= 10
                    && (chars[j].is_ascii_alphanumeric() || chars[j] == '#')
                {
                    j += 1;
                }
                let entity: String = chars[i + 1..j].iter().collect();
                let terminated = chars.get(j) == Some(&';') && !entity.is_empty();
                let decoded: Option<char> = if !terminated {
                    None
                } else {
                    match entity.as_str() {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        _ => {
                            let num = entity.strip_prefix('#').and_then(|rest| {
                                if let Some(hex) =
                                    rest.strip_prefix('x').or_else(|| rest.strip_prefix('X'))
                                {
                                    (!hex.is_empty()
                                        && hex.bytes().all(|b| b.is_ascii_hexdigit())
                                        && !(hex.len() > 1 && hex.starts_with('0')))
                                    .then(|| u32::from_str_radix(hex, 16).ok())
                                    .flatten()
                                } else {
                                    (!rest.is_empty()
                                        && rest.bytes().all(|b| b.is_ascii_digit())
                                        && !(rest.len() > 1 && rest.starts_with('0')))
                                    .then(|| rest.parse::<u32>().ok())
                                    .flatten()
                                }
                            });
                            // Never decode into a control/format
                            // character the sender could not have
                            // put in the body directly.
                            num.and_then(char::from_u32)
                                .filter(|c| sanitize_text(&c.to_string(), 1, true) == c.to_string())
                        }
                    }
                };
                match decoded {
                    Some(c) => {
                        out.push(c);
                        out_chars += 1;
                        i = j + 1;
                    }
                    None => {
                        out.push('&');
                        out_chars += 1;
                        i += 1;
                    }
                }
            }
            c => {
                out.push(c);
                out_chars += 1;
                i += 1;
            }
        }
    }
    out
}

pub fn slugify_app_id(app_name: &str) -> String {
    // A plain ASCII display name keeps its readable slug
    // (`GNOME Calendar!` -> `gnome-calendar`, `Firefox` ->
    // `firefox`): those ids are already persisted in permission
    // rows. The slug alone is lossy, though, so whenever it
    // would discard distinguishing input -- non-ASCII
    // alphanumerics anywhere in the name, truncation past the
    // 128-char id cap, or no ASCII slug at all for a non-blank
    // name -- suffix a 64-bit hash of the *full, untrimmed*
    // input. Hashing only a bounded prefix (or only 32 bits)
    // let distinct apps that differ late, or by hash collision,
    // share one permission row. The base is truncated to make
    // room for `-<16 hex>` inside the same 128-char cap.
    let has_non_ascii = app_name
        .chars()
        .any(|c| c.is_alphanumeric() && !c.is_ascii());
    let mut slug = String::new();
    // Would-be slug length past the cap: a name whose slug is
    // truncated must not collide with its own 128-char prefix.
    let mut slug_len = 0usize;
    let mut overflow = false;
    for ch in app_name.trim().chars() {
        let push = if ch.is_ascii_alphanumeric() {
            Some(ch.to_ascii_lowercase())
        } else if slug_len > 0 && !slug.ends_with('-') {
            // `slug` stops growing at the cap, so its last char
            // is only meaningful while `slug_len <= 128`; past
            // that every further char is overflow anyway.
            Some('-')
        } else {
            None
        };
        if let Some(c) = push {
            slug_len += 1;
            if slug_len > 128 {
                overflow = true;
            } else {
                slug.push(c);
            }
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() && app_name.trim().is_empty() {
        return "unknown-app".into();
    }
    if has_non_ascii || overflow || slug.is_empty() {
        // FNV-1a over every input byte plus the length, with a
        // splitmix64 finalizer so names differing only in a
        // late byte still avalanche across all 64 bits.
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in app_name.bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= app_name.len() as u64;
        hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        hash ^= hash >> 31;
        let base = if slug.is_empty() { "app" } else { &slug };
        let base: String = base.chars().take(111).collect();
        format!("{}-{:016x}", base.trim_matches('-'), hash)
    } else {
        slug
    }
}

/// Parse `DBUS_SESSION_BUS_ADDRESS` (`unix:path=/run/user/1000/bus`
/// or `unix:abstract=...,guid=...`). Returns the socket path or
/// abstract name for the transport to connect to.
pub fn parse_session_bus_address(addr: &str) -> Option<String> {
    if addr.len() > 4096
        // Whitespace is not part of the address grammar (a
        // space inside a value is percent-encoded): padded
        // `;`-parts or values are refused, not trimmed into
        // a socket the address did not canonically name.
        || addr.chars().any(|c| c.is_whitespace())
        || addr.chars().any(|c| {
            // Same extended set as the decoded-value check:
            // non-unix parts and key names never reach
            // pct_decode, so a narrower raw check let
            // U+061C/U+E0041 ride in on them.
            c.is_control() || (c as u32 & 0xffff) >= 0xfffe
                || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                    | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                    | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                    | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
                    | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                    | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
        })
    {
        return None;
    }
    // D-Bus address values are percent-escaped; decode strictly
    // so `%2C` in a path is a comma in the path, not a separator,
    // and a malformed escape is refused rather than passed on.
    fn pct_decode(v: &str) -> Option<String> {
        let bytes = v.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let hex = v.get(i + 1..i + 3)?;
                if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        let s = String::from_utf8(out).ok()?;
        // Decoded values get the same format-spoof refusal as
        // the raw address: %E2%80%AE must not smuggle a bidi
        // override into a socket path past the raw check.
        if s.chars().any(|c| {
            // Percent-decoded Unicode whitespace (NBSP, em
            // space, ...) is refused like raw whitespace; a
            // decoded plain space stays legal in a socket path
            // (`%20`), tabs/newlines are already controls.
            (c.is_whitespace() && c != ' ')
                || c.is_control()
                || (c as u32 & 0xffff) >= 0xfffe
                || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
        }) {
            return None;
        }
        Some(s)
    }
    // Every `;`-part must be a well-formed
    // `transport:key=value,...` address, not just the unix one
    // we pick: a malformed sibling part (`garbage`, `tcp:host`,
    // `tcp:host=%zz`, duplicate keys) means the address string
    // as a whole is not the canonical grammar, and guessing
    // which part the daemon meant is how a socket gets chosen
    // that the address did not name. Well-formed non-unix
    // parts are skipped (a later unix part may still serve).
    fn valid_name(name: &str) -> bool {
        // Transport and key names: lowercase ASCII, digits,
        // `-`/`_`/`.`; no percent-escapes, so an encoded
        // separator cannot smuggle a second key/transport in.
        !name.is_empty()
            && name.len() <= 64
            && name.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
            && !name.starts_with(['-', '_', '.'])
            && !name.ends_with(['-', '_', '.'])
    }
    let mut found: Option<String> = None;
    for part in addr.split(';') {
        if part.is_empty() {
            return None;
        }
        let (transport, rest) = part.split_once(':')?;
        if !valid_name(transport) || rest.is_empty() {
            return None;
        }
        let is_unix = transport == "unix";
        // Exactly one unix address, with exactly one of
        // path=/abstract= and no duplicate keys: two candidate
        // sockets is ambiguity, not a fallback list we guess.
        if is_unix && found.is_some() {
            return None;
        }
        let mut socket: Option<String> = None;
        let mut seen_keys: Vec<&str> = Vec::new();
        for kv in rest.split(',') {
            let (key, value) = kv.split_once('=')?;
            if !valid_name(key) || value.is_empty() || seen_keys.contains(&key) {
                return None;
            }
            seen_keys.push(key);
            match (is_unix, key) {
                (true, "path" | "abstract") => {
                    if socket.is_some() || value.len() > 1024 {
                        return None;
                    }
                    let decoded = pct_decode(value)?;
                    if decoded.is_empty() || decoded.len() > 1024 {
                        return None;
                    }
                    // Clean shape only: `//`, `.`/`..` components
                    // and a trailing slash are not the socket
                    // path the address claims to name.
                    let clean = !decoded.contains("//")
                        && !decoded.ends_with('/')
                        && decoded.split('/').all(|c| c != "." && c != "..");
                    if !clean {
                        return None;
                    }
                    socket = Some(if key == "path" {
                        if !decoded.starts_with('/') || decoded.len() <= 1 {
                            return None;
                        }
                        decoded
                    } else {
                        format!("@{decoded}")
                    });
                }
                // guid carries no socket but has a canonical
                // shape on every transport: exactly 32 hex
                // digits, unescaped.
                (_, "guid") => {
                    if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return None;
                    }
                }
                // Other keys (and every non-unix value) carry no
                // socket; their values still must be well-formed
                // escapes with no decoded whitespace/format.
                _ => {
                    pct_decode(value)?;
                }
            }
        }
        if is_unix {
            found = socket;
            if found.is_none() {
                return None;
            }
        }
    }
    found
}

/// Legacy handle kept for the Platform tab. The real server is
/// [`crate::dbus_server::NotificationServer`] +
/// `dbus_server::transport::connect_and_own` (Unix); `start`
/// here still fails so old callers cannot silently believe this
/// handle is listening.
pub struct DBusServer {
    pub bus_address: Option<String>,
}

impl DBusServer {
    pub fn from_env() -> Self {
        Self {
            bus_address: std::env::var("DBUS_SESSION_BUS_ADDRESS")
                .ok()
                .and_then(|a| parse_session_bus_address(&a)),
        }
    }

    pub fn start(&self) -> Result<(), String> {
        Err(
            "use crabby-notifications --serve-dbus (dbus_server module); \
             this legacy handle does not listen (see docs/SHELL_WM_CONTROL.md)"
                .into(),
        )
    }
}

// ---------------- Windows toast ----------------

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Build the WinRT toast XML payload for a notification.
/// Real, tested, and currently submitted nowhere.
pub fn windows_toast_xml(n: &Notification) -> String {
    let mut xml = String::new();
    xml.push_str("<toast>");
    xml.push_str("<visual><binding template=\"ToastGeneric\">");
    // Bounded/sanitized even for hand-built notifications.
    let title = sanitize_text(&n.title, crate::model::MAX_TITLE_CHARS, false);
    let title = if title.is_empty() {
        "Notification".to_string()
    } else {
        title
    };
    let body = sanitize_text(&n.body, crate::model::MAX_BODY_CHARS, true);
    xml.push_str(&format!("<text>{}</text>", xml_escape(&title)));
    if !body.is_empty() {
        xml.push_str(&format!("<text>{}</text>", xml_escape(&body)));
    }
    xml.push_str("</binding></visual>");
    if !n.actions.is_empty() {
        xml.push_str("<actions>");
        let mut seen_actions = std::collections::HashSet::new();
        for a in n.actions.iter().take(64) {
            let clean_id = sanitize_text(&a.id, 64, false);
            let clean_label = sanitize_text(&a.label, 40, false);
            if clean_id.is_empty() || clean_label.is_empty() || !seen_actions.insert(clean_id) {
                continue;
            }
            if seen_actions.len() > crate::model::MAX_ACTIONS {
                break;
            }
            // Percent-encode ':'/'%' in the action id so the
            // colon-delimited arguments stay unambiguous.
            let encoded = sanitize_text(&a.id, 64, false)
                .replace('%', "%25")
                .replace(':', "%3A");
            xml.push_str(&format!(
                "<action content=\"{}\" arguments=\"crabby-notifications:{}:{}\"/>",
                xml_escape(&sanitize_text(&a.label, 40, false)),
                n.id,
                xml_escape(&encoded)
            ));
        }
        xml.push_str("</actions>");
    }
    xml.push_str("</toast>");
    xml
}

pub fn windows_submit_toast(_n: &Notification) -> Result<(), String> {
    Err(
        "Windows toast submission is a stub: payload XML is generated, \
         but no AppUserModel ID / COM activator is registered yet"
            .into(),
    )
}

// ---------------- macOS ----------------

/// The fields a `UNMutableNotificationContent` would carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacPayload {
    pub identifier: String,
    pub title: String,
    pub body: String,
    pub category_identifier: String,
    /// Interruption level name: passive / active / timeSensitive.
    pub interruption_level: &'static str,
}

pub fn mac_payload(n: &Notification) -> MacPayload {
    MacPayload {
        identifier: if n.id == 0 {
            "crabby-notifications-unknown".to_string()
        } else {
            format!("crabby-notifications-{}", n.id)
        },
        title: {
            let t = sanitize_text(&n.title, crate::model::MAX_TITLE_CHARS, false);
            if t.is_empty() {
                "Notification".to_string()
            } else {
                t
            }
        },
        body: sanitize_text(&n.body, crate::model::MAX_BODY_CHARS, true),
        // Sender category is namespaced under crabby. so it
        // cannot collide with reserved/system categories.
        category_identifier: n
            .category
            .as_deref()
            .map(|c| sanitize_text(c, 100, false))
            .filter(|c| !c.is_empty())
            .map(|c| format!("crabby.{}", slugify_app_id(&c)))
            .filter(|c| c.len() > "crabby.".len())
            .unwrap_or_else(|| "crabby.default".into()),
        interruption_level: match n.urgency {
            Urgency::Low => "passive",
            Urgency::Normal => "active",
            Urgency::Critical => "timeSensitive",
        },
    }
}

pub fn mac_schedule(_n: &Notification) -> Result<(), String> {
    Err(
        "macOS scheduling is a stub: payload is constructed, but there is \
         no signed app bundle or UNUserNotificationCenter authorization yet"
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Center;

    fn sample_notification() -> Notification {
        let mut c = Center::default();
        let id = c
            .post(
                NewNotification::new("mail", "Mail", "Hi <there>", "Body & soul")
                    .action("open", "Open")
                    .urgency(Urgency::Critical),
                1000,
            )
            .unwrap()
            .id
            .unwrap();
        c.get(id).unwrap().clone()
    }

    #[test]
    fn bridges_labelled_honestly() {
        let bridges = all_bridges();
        assert_eq!(bridges.len(), 3);
        assert_eq!(bridges[0].status.label(), "WIRED - OPT-IN", "Linux D-Bus");
        assert!(bridges[1..]
            .iter()
            .all(|b| b.status.label() == "STUB - NOT WIRED"));
        assert!(DBusServer { bus_address: None }.start().is_err());
        let n = sample_notification();
        assert!(windows_submit_toast(&n).is_err());
        assert!(mac_schedule(&n).is_err());
    }

    #[test]
    fn dbus_notify_conversion() {
        let params = DBusNotifyParams {
            app_name: "Firefox".into(),
            replaces_id: 7,
            summary: "Download complete".into(),
            body: "<b>file.zip</b> &amp; done".into(),
            action_pairs: vec![
                "default".into(),
                "Open".into(),
                "show".into(),
                "Show in folder".into(),
                "dangling".into(),
            ],
            urgency_hint: Some(2),
            category_hint: Some("transfer.complete".into()),
            expire_timeout_ms: 5000,
            ..Default::default()
        };
        let new = dbus_notify_to_new(&params);
        assert_eq!(new.app_id, "firefox");
        assert_eq!(new.body, "file.zip & done");
        assert_eq!(new.urgency, Urgency::Critical);
        assert_eq!(new.replaces_id, Some(7));
        assert_eq!(new.expires_in_secs, Some(5));
        assert_eq!(new.actions.len(), 2);
        assert_eq!(new.source, Source::DBus);
    }

    #[test]
    fn dbus_expire_timeout_semantics() {
        let base = DBusNotifyParams {
            app_name: "App".into(),
            summary: "Hi".into(),
            ..Default::default()
        };
        let mut p = base.clone();
        p.expire_timeout_ms = -1;
        assert_eq!(dbus_notify_to_new(&p).expires_in_secs, None);
        p.expire_timeout_ms = 0;
        assert_eq!(dbus_notify_to_new(&p).expires_in_secs, Some(0));
        p.expire_timeout_ms = 1500;
        assert_eq!(dbus_notify_to_new(&p).expires_in_secs, Some(2));
    }

    #[test]
    fn bus_address_parsing() {
        assert_eq!(
            parse_session_bus_address("unix:path=/run/user/1000/bus"),
            Some("/run/user/1000/bus".into())
        );
        assert_eq!(
            parse_session_bus_address(
                "unix:abstract=/tmp/dbus-xyz,guid=0123456789abcdef0123456789abcdef"
            ),
            Some("@/tmp/dbus-xyz".into())
        );
        assert_eq!(parse_session_bus_address("tcp:host=localhost"), None);
        assert_eq!(slugify_app_id("GNOME Calendar!"), "gnome-calendar");
        assert_eq!(slugify_app_id("  "), "unknown-app");
    }

    #[test]
    fn markup_decode_is_single_pass_and_bounded() {
        assert_eq!(strip_markup("<b>hi</b> &amp; bye"), "hi & bye");
        // Escaped markup stays escaped text, never resurrected.
        assert_eq!(strip_markup("&amp;lt;b&amp;gt;"), "&lt;b&gt;");
        assert_eq!(strip_markup("a &unknown; b & c"), "a &unknown; b & c");
        let huge = "x".repeat(1_000_000);
        assert!(strip_markup(&huge).chars().count() <= 8192);
        assert!(slugify_app_id(&huge).len() <= 128);
        assert_eq!(parse_session_bus_address(&huge), None);
        // Hostile Notify params are bounded in conversion.
        let params = DBusNotifyParams {
            app_name: huge.clone(),
            summary: huge.clone(),
            body: huge.clone(),
            action_pairs: (0..10_000).map(|i| format!("k{i}")).collect(),
            category_hint: Some(huge),
            ..Default::default()
        };
        let new = dbus_notify_to_new(&params);
        assert!(new.app_name.chars().count() <= 256);
        assert!(new.title.chars().count() <= 512);
        assert!(new.body.chars().count() <= 8192);
        assert!(new.actions.len() <= 8);
    }

    #[test]
    fn windows_xml_escapes_and_actions() {
        let xml = windows_toast_xml(&sample_notification());
        assert!(xml.contains("Hi &lt;there&gt;"));
        assert!(xml.contains("Body &amp; soul"));
        assert!(xml.contains("content=\"Open\""));
        assert!(xml.contains("crabby-notifications:1:open"));
    }

    #[test]
    fn depth_non_ascii_app_identity_does_not_collide() {
        assert_ne!(slugify_app_id("邮件"), slugify_app_id("银行"));
        assert_ne!(slugify_app_id("Mail 邮件"), slugify_app_id("Mail 银行"));
        assert_eq!(slugify_app_id("Firefox"), "firefox");
        assert_eq!(parse_session_bus_address("unix:path="), None);
        assert_eq!(parse_session_bus_address("unix:abstract="), None);
    }

    #[test]
    fn proof75_bus_address_decoded_format_and_shape() {
        for bad in [
            "unix:path=/run/%E2%80%AEbus",
            "unix:path=/run/%E2%80%8Bbus",
            "unix:path=//run/bus",
            "unix:path=/run/../bus",
            "unix:path=/run/./bus",
            "unix:path=/run/bus/",
            "unix:abstract=foo/../bar",
            "unix:path=/run/bus,guid=%E2%80%AE",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
        assert_eq!(
            parse_session_bus_address("unix:path=/run/user/1000/bus"),
            Some("/run/user/1000/bus".into())
        );
    }

    #[test]
    fn mac_payload_levels() {
        let p = mac_payload(&sample_notification());
        assert_eq!(p.interruption_level, "timeSensitive");
        assert_eq!(p.identifier, "crabby-notifications-1");
    }

    #[test]
    fn proof53_bus_address_strict() {
        assert_eq!(
            parse_session_bus_address("unix:path=/run/user/1000/bus%2Cguid%3Dx"),
            Some("/run/user/1000/bus,guid=x".into())
        );
        assert_eq!(
            parse_session_bus_address(
                "unix:abstract=%2Ftmp%2Fdbus-xyz,guid=0123456789abcdef0123456789abcdef"
            ),
            Some("@/tmp/dbus-xyz".into())
        );
        for bad in [
            "unix:path=relative/bus",
            "unix:path=/run/bus,path=/other/bus",
            "unix:path=/run/bus,abstract=/tmp/x",
            "unix:path=/run/%zz/bus",
            "unix:path=/run/%2/bus",
            "unix:path=/run/bus\u{200b}",
            "unix:path=/run/bus\u{1}",
            "unix:path=/run/bus,",
            "unix:,path=/run/bus",
            "unix:path=/run/bus;unix:path=/other/bus",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
        // A later well-formed address after a non-unix one is fine.
        assert_eq!(
            parse_session_bus_address("tcp:host=localhost;unix:path=/run/bus"),
            Some("/run/bus".into())
        );
    }
    #[test]
    fn proof121_bus_address_padding_and_guid_shape() {
        // Whitespace padding is not part of the D-Bus address
        // grammar (a space in a value is percent-encoded);
        // padded parts/values are refused, not trimmed into a
        // socket the address did not canonically name.
        for bad in [
            " unix:path=/run/bus",
            "unix:path=/run/bus ",
            "tcp:host=localhost; unix:path=/run/bus",
            "unix:path=/run/bus; tcp:host=localhost",
            "unix:abstract= foo",
            "unix:path=/run/bus, guid=0123456789abcdef0123456789abcdef",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
        // Percent-encoded space in a path stays valid.
        assert_eq!(
            parse_session_bus_address("unix:path=/run/a%20b/bus"),
            Some("/run/a b/bus".into())
        );
        // guid is exactly 32 hex digits when present.
        assert_eq!(
            parse_session_bus_address("unix:path=/run/bus,guid=0123456789abcdef0123456789ABCDEF"),
            Some("/run/bus".into())
        );
        for bad in [
            "unix:path=/run/bus,guid=abc",
            "unix:path=/run/bus,guid=",
            "unix:path=/run/bus,guid=0123456789abcdef0123456789abcdeg",
            "unix:path=/run/bus,guid=0123456789abcdef0123456789abcdef0",
            "unix:path=/run/bus,guid=%30%31%32%33%34%35%36%37%38%39%61%62%63%64%65%66%30%31%32%33%34%35%36%37%38%39%61%62%63%64%65%66",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
    }
    #[test]
    fn proof93_bus_address_raw_extended_format_refused() {
        for bad in [
            "tcp:host=evil\u{61c};unix:path=/run/bus",
            "unix:path=/run/bus,guid\u{e0041}=abc",
            "unix:path=/run/bus,foo=bar\u{180b}",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof108_tests {
    use super::*;
    #[test]
    fn proof108_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters must not split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(
                parse_session_bus_address(&format!("unix:path=/tmp/a{c}b")).is_none(),
                "{c:?} accepted"
            );
        }
        assert!(
            parse_session_bus_address("unix:path=/tmp/a%F0%93%90%B0b").is_none(),
            "pct-decoded U+13430 accepted"
        );
    }
}

#[cfg(test)]
mod proof177_tests {
    use super::*;

    #[test]
    fn proof177_markup_known_tags_and_numeric_entities() {
        assert_eq!(strip_markup("<b>hi</b> &amp; bye"), "hi & bye");
        assert_eq!(strip_markup("<a href=\"https://x\">link</a>"), "link");
        // Unknown tags and a bare '<' are sender text, not markup
        // to swallow: math/comparison bodies must survive whole.
        assert_eq!(strip_markup("a < b > c"), "a < b > c");
        assert_eq!(
            strip_markup("<unknown>hi</unknown>"),
            "<unknown>hi</unknown>"
        );
        assert_eq!(strip_markup("<b>hi"), "<b>hi");
        assert_eq!(strip_markup("x <img src=\"y\""), "x <img src=\"y\"");
        // Numeric entities decode single-pass, but never into
        // control/format characters.
        assert_eq!(strip_markup("&#65;&#x42;"), "AB");
        assert_eq!(strip_markup("&amp;#65;"), "&#65;");
        assert_eq!(strip_markup("&#x202e;evil"), "&#x202e;evil");
        assert_eq!(strip_markup("&#0;"), "&#0;");
        assert_eq!(strip_markup("&#x110000;"), "&#x110000;");
    }

    #[test]
    fn strip_markup_unterminated_tag_is_text_not_panic() {
        for body in ["<", "<b", "<b ", "<a href=\"x\"", "x <", "</", "<i"] {
            assert_eq!(strip_markup(body), body, "{body:?}");
        }
        // Mutation sweep over tag-like bodies: never panics.
        let seed = "<b>hi</b> <a href=\"x\">y</a> &amp; <img src=z>";
        for i in 0..seed.len() {
            let _ = strip_markup(&seed[..i]);
        }
    }
}

#[cfg(test)]
mod slug_and_bus_hardening_tests {
    use super::*;

    #[test]
    fn slug_hash_covers_full_input_and_truncation() {
        // Readable ASCII slugs are unchanged (persisted ids).
        assert_eq!(slugify_app_id("GNOME Calendar!"), "gnome-calendar");
        assert_eq!(slugify_app_id("org.mozilla.firefox"), "org-mozilla-firefox");
        // Non-ASCII: 64-bit hash suffix (16 hex), total <= 128.
        let a = slugify_app_id("邮件");
        assert_eq!(a.len(), "app-".len() + 16, "{a}");
        assert_ne!(a, slugify_app_id("银行"));
        // Differing only after the old 512-char scan/hash bound.
        let prefix = "a".repeat(600);
        assert_ne!(
            slugify_app_id(&format!("{prefix} 邮件")),
            slugify_app_id(&format!("{prefix} 银行"))
        );
        // Long ASCII names sharing a 128-char slug prefix get a
        // hash suffix instead of truncating into one identity.
        let long_a = slugify_app_id(&format!("{}x", "a".repeat(200)));
        let long_b = slugify_app_id(&format!("{}y", "a".repeat(200)));
        assert_ne!(long_a, long_b);
        assert!(long_a.len() <= 128, "{long_a}");
        assert_ne!(long_a, "a".repeat(128));
        // Exactly-at-cap canonical slug stays bare; one more
        // slug char triggers the hash.
        assert_eq!(slugify_app_id(&"a".repeat(128)), "a".repeat(128));
        assert_ne!(slugify_app_id(&"a".repeat(129)), "a".repeat(128));
        // Symbol/emoji-only names are distinct, blank is not.
        assert_ne!(slugify_app_id("!!!"), slugify_app_id("???"));
        assert_ne!(slugify_app_id("😀"), slugify_app_id("🚀"));
        assert_eq!(slugify_app_id("  "), "unknown-app");
        // Stable across calls.
        assert_eq!(slugify_app_id("Mail 邮件"), slugify_app_id("Mail 邮件"));
    }

    #[test]
    fn bus_parser_rejects_malformed_non_unix_parts() {
        for bad in [
            "garbage;unix:path=/run/bus",
            "tcp:host;unix:path=/run/bus",
            "tcp:;unix:path=/run/bus",
            "tcp:=localhost;unix:path=/run/bus",
            "tcp:host=;unix:path=/run/bus",
            "tcp:host=%zz;unix:path=/run/bus",
            "tcp:host=a,host=b;unix:path=/run/bus",
            "tcp:host=a,;unix:path=/run/bus",
            "TCP:host=localhost;unix:path=/run/bus",
            "tcp%3Ahost=localhost;unix:path=/run/bus",
            "unix:path=/run/bus;garbage",
            "unix:path=/run/bus;tcp:port=abc,guid=xyz",
            "unix:path=/run/bus,foo%3Dbar=x",
            "unix:path=/run/bus,foo=",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
        // Well-formed non-unix siblings still skip.
        assert_eq!(
            parse_session_bus_address(
                "tcp:host=localhost,port=1234,family=ipv4;unix:path=/run/bus"
            ),
            Some("/run/bus".into())
        );
        assert_eq!(
            parse_session_bus_address(
                "nonce-tcp:host=localhost,noncefile=/run/nonce;unix:abstract=dbus-xyz"
            ),
            Some("@dbus-xyz".into())
        );
    }

    #[test]
    fn bus_parser_rejects_decoded_unicode_whitespace() {
        for bad in [
            "unix:path=/run/%C2%A0bus",      // NBSP
            "unix:path=/run/%E2%80%83bus",   // em space
            "unix:abstract=foo%E2%80%AFbar", // narrow NBSP
            "unix:path=/run/bus,foo=a%C2%A0b",
            "tcp:host=a%C2%A0b;unix:path=/run/bus",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
        // Percent-encoded plain space in a path stays legal.
        assert_eq!(
            parse_session_bus_address("unix:path=/run/a%20b/bus"),
            Some("/run/a b/bus".into())
        );
    }
}
