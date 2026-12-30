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
#[derive(Clone, Default)]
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

/// Redacted: Notify params carry sender message content
/// (summary/body/app name/icon), which must not ride into
/// logs via a derived `Debug`. Lengths and counts only.
impl std::fmt::Debug for DBusNotifyParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DBusNotifyParams")
            .field("app_name_len", &self.app_name.len())
            .field("replaces_id", &self.replaces_id)
            .field("app_icon_len", &self.app_icon.len())
            .field("summary_len", &self.summary.len())
            .field("body_len", &self.body.len())
            .field("action_pairs_len", &self.action_pairs.len())
            .field("urgency_hint", &self.urgency_hint)
            .field(
                "category_hint_len",
                &self.category_hint.as_ref().map(|c| c.len()),
            )
            .field("expire_timeout_ms", &self.expire_timeout_ms)
            .finish()
    }
}

/// Convert freedesktop Notify parameters into the center model.
/// Pure and tested; `dbus_server` calls this for each Notify.
pub fn dbus_notify_to_new(params: &DBusNotifyParams) -> NewNotification {
    // Every sender-controlled string is bounded before cloning:
    // the model caps stored fields, but conversion must not
    // first materialize megabyte copies of them.
    let app_name = bounded(&params.app_name, 256);
    // A name of pure whitespace/control/format characters is
    // no identity at all: slugifying it would mint a distinct
    // hash app id per invisible spelling, each with its own
    // permission row, for what displays as "Unknown app".
    let invisible_name = sanitize_text(&app_name, 256, false).trim().is_empty();
    let app_id = if invisible_name {
        "unknown-app".to_string()
    } else {
        slugify_app_id(&app_name)
    };
    let mut new = NewNotification::new(
        app_id,
        if invisible_name {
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
    new.category = params
        .category_hint
        .as_deref()
        .map(|c| bounded(c, 256))
        .filter(|c| !sanitize_text(c, 256, false).trim().is_empty());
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
    let mut seen_action_keys: Vec<String> = Vec::new();
    for pair in params.action_pairs.chunks_exact(2).take(8) {
        let key = bounded(&pair[0], 128);
        let label = bounded(&pair[1], 128);
        // Duplicate keys are ambiguous (which label/target
        // wins?) and an empty key/label pair can never be
        // invoked or shown: first key wins, empties drop.
        // The D-Bus dispatch rejects duplicates whole; direct
        // callers get the same first-wins resolution the
        // model would apply, made explicit here.
        if key.is_empty() || label.is_empty() || seen_action_keys.contains(&key) {
            continue;
        }
        seen_action_keys.push(key.clone());
        new = new.action(&key, &label);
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
        // Tag names are case-insensitive (`<B>hi</B>` is the
        // same markup); compare lowercased.
        if let Some(pos) = chars.windows(close.len()).rposition(|w| {
            w.iter()
                .zip(close.iter())
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
        }) {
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
                // Known names are at most 3 chars ("img"); a
                // longer alphabetic run is an unknown tag, so
                // scan/collect no more than 4 chars of it.
                while j - name_start < 4 && chars.get(j).is_some_and(|c| c.is_ascii_alphabetic()) {
                    j += 1;
                }
                let name: String = chars[name_start..j]
                    .iter()
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                let known = matches!(name.as_str(), "b" | "i" | "u" | "a" | "img");
                // Tag ends at the next '>' with no '<' inside;
                // after the name only '>', '/' or ASCII-space
                // attributes may follow.
                let mut k = j;
                let mut closed = false;
                if known && chars.get(j).is_some_and(|c| matches!(c, '>' | '/' | ' ')) {
                    // Quote-aware: a `>` inside an attribute
                    // value (`<a href="x>y">`) does not end
                    // the tag and leak the attribute tail as
                    // body text.
                    let mut quote: Option<char> = None;
                    while k < chars.len() && k - i <= 1024 {
                        match (quote, chars[k]) {
                            (Some(q), c) if c == q => quote = None,
                            (Some(_), _) => {}
                            (None, c @ ('"' | '\'')) => quote = Some(c),
                            (None, '>') => {
                                closed = true;
                                break;
                            }
                            (None, '<') => break,
                            (None, _) => {}
                        }
                        k += 1;
                    }
                }
                // Non-void tags must be paired: an unclosed
                // `<b>` is sender text, not markup to strip.
                // Only a closed tag can be paired; an
                // unterminated tag (or trailing '<') is text.
                // Indexing past it panicked on hostile bodies.
                // A self-closing known tag (`<b/>`) is void
                // markup, like `<img>`: it needs no pair.
                let self_closing = closed && k > i && chars[k - 1] == '/';
                let paired = closed
                    && (name == "img"
                        || self_closing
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
                            num.and_then(char::from_u32).filter(|c| {
                                // Plain space is the one character
                                // sanitize_text trims away; it is
                                // still a legitimate decode.
                                *c == ' ' || sanitize_text(&c.to_string(), 1, true) == c.to_string()
                            })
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
    // A separator at the cap is only pending: trailing
    // punctuation is trimmed from the slug, so `a`*128 + "!"
    // is still the canonical 128-char slug, not an overflow
    // identity. It becomes overflow only if another
    // alphanumeric follows it past the cap.
    let mut pending_sep = false;
    for ch in app_name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            if pending_sep {
                slug_len += 1;
                if slug_len <= 128 {
                    slug.push('-');
                }
                pending_sep = false;
            }
            slug_len += 1;
            if slug_len > 128 {
                overflow = true;
            } else {
                slug.push(ch.to_ascii_lowercase());
            }
        } else if slug_len > 0 && !pending_sep && !slug.ends_with('-') {
            pending_sep = true;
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
            // No consecutive separators (`a..b`, `a.-b`): not a
            // spelling any transport/key canonically uses.
            && !name
                .as_bytes()
                .windows(2)
                .any(|w| !w[0].is_ascii_alphanumeric() && !w[1].is_ascii_alphanumeric())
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
        // Hash set (chief1111): one address part carries
        // unbounded key=value pairs; the Vec scan was
        // quadratic in a hostile DBUS address.
        let mut seen_keys: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for kv in rest.split(',') {
            let (key, value) = kv.split_once('=')?;
            if !valid_name(key) || value.is_empty() || seen_keys.contains(&key) {
                return None;
            }
            seen_keys.insert(key);
            match (is_unix, key) {
                (true, "path" | "abstract") => {
                    if socket.is_some() || value.len() > 1024 {
                        return None;
                    }
                    let decoded = pct_decode(value)?;
                    // sockaddr_un holds at most 107 bytes of
                    // path/abstract name; a longer socket can
                    // never be connected to (and must never be
                    // truncated into a different one).
                    if decoded.is_empty() || decoded.len() > 107 {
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
                // A port, on any transport, has one canonical
                // shape: decimal u16, non-zero, no sign or
                // leading zeros. `tcp:port=abc` is a malformed
                // sibling part, not a part to skip past.
                (_, "port") => {
                    if value.is_empty()
                        || !value.bytes().all(|b| b.is_ascii_digit())
                        || (value.len() > 1 && value.starts_with('0'))
                        || value.parse::<u16>().ok().filter(|p| *p != 0).is_none()
                    {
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

/// Redacted: the socket path commonly embeds the username
/// (`/run/user/<uid>/bus`); presence only, never the path.
impl std::fmt::Debug for DBusServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DBusServer")
            .field("bus_address_present", &self.bus_address.is_some())
            .finish()
    }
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
    // Single pass, and XML-1.0-invalid characters
    // (controls, U+FFFE/U+FFFF) become U+FFFD (invalid
    // even as character references;
    // raw, they make the toast XML unparseable). Tab/LF/CR
    // are valid XML and pass through. Hand-built
    // notifications reach here without sanitize_text on
    // action labels, so the escaper itself must hold.
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                || matches!(c, '\u{fffe}' | '\u{ffff}') =>
            {
                out.push('\u{fffd}')
            }
            c => out.push(c),
        }
    }
    out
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
    // Id 0 is the suppressed/no-live-notification sentinel:
    // action arguments naming it would invoke against a
    // notification that does not exist (or, worse, whatever
    // later takes an id the callback parser maps 0 onto).
    if n.id != 0 && !n.actions.is_empty() {
        xml.push_str("<actions>");
        let mut seen_actions = std::collections::HashSet::new();
        for a in n.actions.iter().take(64) {
            if seen_actions.len() >= crate::model::MAX_ACTIONS {
                break;
            }
            let clean_id = sanitize_text(&a.id, 64, false);
            let clean_label = sanitize_text(&a.label, 40, false);
            // Action ids are identity: a sanitized/truncated
            // id would call back a different (or no) action,
            // so drop it rather than emit a wrong target.
            if clean_id.is_empty()
                || clean_id != a.id
                || clean_label.is_empty()
                || !seen_actions.insert(clean_id)
            {
                continue;
            }
            // Percent-encode every non-unreserved byte of the
            // action id so the colon-delimited arguments stay
            // unambiguous whatever the id contains (spaces,
            // slashes, query/fragment punctuation, ...).
            let mut encoded = String::new();
            for b in a.id.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    encoded.push(b as char);
                } else {
                    encoded.push_str(&format!("%{b:02X}"));
                }
            }
            xml.push_str(&format!(
                "<action content=\"{}\" arguments=\"crabby-notifications:{}:{}\"/>",
                xml_escape(&clean_label),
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
#[derive(Clone, PartialEq, Eq)]
pub struct MacPayload {
    pub identifier: String,
    pub title: String,
    pub body: String,
    pub category_identifier: String,
    /// Interruption level name: passive / active / timeSensitive.
    pub interruption_level: &'static str,
}

/// Redacted: title/body/category are message content and
/// must not ride into logs via a derived `Debug`.
impl std::fmt::Debug for MacPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacPayload")
            .field("identifier", &self.identifier)
            .field("title_len", &self.title.len())
            .field("body_len", &self.body.len())
            .field("category_identifier_len", &self.category_identifier.len())
            .field("interruption_level", &self.interruption_level)
            .finish()
    }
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
        // Sender category is namespaced under crabby.cat. so
        // it cannot collide with reserved/system categories
        // or with the no-category default: a sender category
        // literally named "default" is `crabby.cat.default`,
        // distinct from absent (`crabby.default`).
        category_identifier: n
            .category
            .as_deref()
            .map(|c| sanitize_text(c, 100, false))
            .filter(|c| !c.is_empty())
            .map(|c| format!("crabby.cat.{}", slugify_app_id(&c)))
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

#[cfg(test)]
mod depth2_bridge_hardening_tests {
    use super::*;

    fn notif(id: u64, actions: Vec<(&str, &str)>, category: Option<&str>) -> Notification {
        Notification {
            id,
            app_id: "mail".into(),
            app_name: "Mail".into(),
            title: "Secret title".into(),
            body: "Secret body".into(),
            urgency: Urgency::Normal,
            category: category.map(|c| c.to_string()),
            group_key: None,
            actions: actions
                .into_iter()
                .map(|(i, l)| crate::model::NotificationAction::new(i, l))
                .collect(),
            created_unix: 1000,
            expires_unix: None,
            read: false,
            snoozed_until_unix: None,
            source: Source::Local,
            transient: false,
            sound_name: None,
            sound: crate::model::SoundDecision::Silent("test".into()),
        }
    }

    #[test]
    fn debug_output_redacts_message_content() {
        let params = DBusNotifyParams {
            app_name: "Bank".into(),
            summary: "Secret summary".into(),
            body: "Secret body".into(),
            app_icon: "/home/alice/icon.png".into(),
            category_hint: Some("secret-category".into()),
            ..Default::default()
        };
        let dbg = format!("{params:?}");
        for secret in ["Bank", "Secret", "alice", "secret-category"] {
            assert!(!dbg.contains(secret), "{dbg}");
        }
        let payload = mac_payload(&notif(7, vec![], Some("secret-category")));
        let dbg = format!("{payload:?}");
        assert!(
            !dbg.contains("Secret") && !dbg.contains("secret-category"),
            "{dbg}"
        );
        let server = DBusServer {
            bus_address: Some("/run/user/1000/bus".into()),
        };
        assert!(!format!("{server:?}").contains("/run/user"));
    }

    #[test]
    fn markup_case_quotes_self_closing_and_space_entity() {
        assert_eq!(strip_markup("<B>hi</B> <I>x</i>"), "hi x");
        assert_eq!(strip_markup("<a href=\"x>y\">link</a>"), "link");
        assert_eq!(strip_markup("<a href='x>y'>link</a>"), "link");
        assert_eq!(strip_markup("<b/>hi"), "hi");
        assert_eq!(strip_markup("a&#32;b"), "a b");
        // Control entities still never decode.
        assert_eq!(strip_markup("a&#10;b&#0;c"), "a&#10;b&#0;c");
        // Unknown long tag names stay text, bounded scan.
        assert_eq!(strip_markup("<bold>hi</bold>"), "<bold>hi</bold>");
    }

    #[test]
    fn slug_trailing_separator_is_not_overflow() {
        let cap = "a".repeat(128);
        assert_eq!(slugify_app_id(&format!("{cap}!")), cap);
        assert_eq!(slugify_app_id(&format!("{cap} ")), cap);
        // A separator followed by more slug past the cap is.
        assert_ne!(slugify_app_id(&format!("{cap}!b")), cap);
        assert!(slugify_app_id(&format!("{cap}!b")).len() <= 128);
        assert_eq!(
            slugify_app_id(&format!("{}!b", "a".repeat(126))),
            format!("{}-b", "a".repeat(126))
        );
    }

    #[test]
    fn invisible_app_name_mints_no_identity() {
        for name in ["\u{200b}", "\u{1}\u{2}", " \u{feff} "] {
            let params = DBusNotifyParams {
                app_name: name.into(),
                summary: "Hi".into(),
                category_hint: Some("\u{200b}".into()),
                action_pairs: vec![
                    "open".into(),
                    "Open".into(),
                    "open".into(),
                    "Open again".into(),
                    "".into(),
                    "No key".into(),
                    "nolabel".into(),
                    "".into(),
                ],
                ..Default::default()
            };
            let new = dbus_notify_to_new(&params);
            assert_eq!(new.app_id, "unknown-app", "{name:?}");
            assert_eq!(new.app_name, "Unknown app");
            assert_eq!(new.category, None);
            assert_eq!(new.actions.len(), 1, "duplicate/empty actions dropped");
            assert_eq!(new.actions[0].label, "Open", "first duplicate wins");
        }
    }

    #[test]
    fn bus_address_port_name_and_socket_length_grammar() {
        for bad in [
            "tcp:host=localhost,port=abc;unix:path=/run/bus",
            "tcp:host=localhost,port=0;unix:path=/run/bus",
            "tcp:host=localhost,port=0123;unix:path=/run/bus",
            "tcp:host=localhost,port=65536;unix:path=/run/bus",
            "unix:path=/run/bus,foo..bar=x",
            "unix:path=/run/bus,foo.-bar=x",
            "nonce--tcp:host=localhost;unix:path=/run/bus",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
        assert_eq!(
            parse_session_bus_address("tcp:host=localhost,port=1234;unix:path=/run/bus"),
            Some("/run/bus".into())
        );
        // sockaddr_un limit: 107 bytes of path/abstract name.
        let long_path = format!("unix:path=/{}", "a".repeat(107));
        assert_eq!(parse_session_bus_address(&long_path), None);
        let max_path = format!("unix:path=/{}", "a".repeat(106));
        assert_eq!(
            parse_session_bus_address(&max_path).map(|p| p.len()),
            Some(107)
        );
        let long_abstract = format!("unix:abstract={}", "a".repeat(108));
        assert_eq!(parse_session_bus_address(&long_abstract), None);
    }

    #[test]
    fn windows_toast_no_live_id_and_exact_action_targets() {
        // Suppressed sentinel id: no action arguments at all.
        let xml = windows_toast_xml(&notif(0, vec![("open", "Open")], None));
        assert!(!xml.contains("<actions>"), "{xml}");
        // Truncation-colliding action ids drop, never emit a
        // callback naming a different action.
        let long_id = "a".repeat(100);
        let xml = windows_toast_xml(&notif(3, vec![(&long_id, "Long"), ("ok", "OK")], None));
        assert!(!xml.contains(&long_id[..64]), "{xml}");
        assert!(xml.contains("crabby-notifications:3:ok"), "{xml}");
        // Non-unreserved bytes are percent-encoded whole.
        let xml = windows_toast_xml(&notif(3, vec![("a b/c?d#e", "Go")], None));
        assert!(
            xml.contains("crabby-notifications:3:a%20b%2Fc%3Fd%23e"),
            "{xml}"
        );
    }

    #[test]
    fn mac_category_default_is_not_absent_category() {
        assert_eq!(
            mac_payload(&notif(1, vec![], None)).category_identifier,
            "crabby.default"
        );
        assert_eq!(
            mac_payload(&notif(1, vec![], Some("default"))).category_identifier,
            "crabby.cat.default"
        );
        assert_eq!(
            mac_payload(&notif(1, vec![], Some("im.received"))).category_identifier,
            "crabby.cat.im-received"
        );
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    #[test]
    fn chief1111_bus_address_many_keys_duplicate_refused() {
        let mut addr = String::from("unix:path=/run/user/1000/bus");
        for i in 0..300 {
            addr.push_str(&format!(",k{i}=v"));
        }
        assert_eq!(
            parse_session_bus_address(&addr).as_deref(),
            Some("/run/user/1000/bus")
        );
        addr.push_str(",k0=v2");
        assert_eq!(parse_session_bus_address(&addr), None);
    }
}

#[cfg(test)]
mod chief1541_lane5b_tests {
    use super::*;

    #[test]
    fn chief1541_xml_escape_invalid_controls_become_replacement() {
        assert_eq!(
            xml_escape("\u{1}\u{b}\u{7f}<&>\"'\t\n"),
            "\u{fffd}\u{fffd}\u{fffd}&lt;&amp;&gt;&quot;&apos;\t\n"
        );
        // U+FFFE/U+FFFF are not control characters but are
        // invalid XML 1.0 (BMP Char range ends at U+FFFD):
        // they must become U+FFFD too (Remy #2433).
        assert_eq!(xml_escape("a\u{fffe}b\u{ffff}c"), "a\u{fffd}b\u{fffd}c");
    }
}
