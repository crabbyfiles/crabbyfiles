//! Persistence: one tab-separated, backslash-escaped text file
//! for live items, history, per-app permissions and focus
//! settings. Same approach as crabby-clock's alarm store:
//! human-inspectable, zero dependencies, atomic
//! write-temp-then-rename. Malformed lines are skipped, never
//! fatal, so a hand-edited or truncated store still loads.
//!
//! Long-lived holders of a center (the GUI, `--serve-dbus`)
//! must not `load` once and later `save` blindly: that clobbers
//! every concurrent `--post`/GUI/server write made in between.
//! They use [`StoreSync`], which fingerprints the file,
//! three-way merges newer on-disk state into the local center
//! before any save, and fails closed (no save, local state
//! untouched) when the newer state is unreadable or corrupt.
//! Writers serialize on an advisory lock file
//! (`<store>.lock`, [`acquire_store_lock`]) held across the
//! whole fingerprint-check/merge/rename sequence, so the
//! former check-to-rename race window is closed between
//! cooperating writers. Honest limits: the lock is advisory
//! (a non-cooperating writer — an old binary, a hand edit —
//! can still rename underneath us between the fingerprint
//! re-check and our rename; that final window is a known
//! residual, not detected), it relies on
//! the filesystem honouring `flock`/`LockFileEx` (local
//! filesystems do; some network shares are best-effort), and
//! a same-user process that unlinks/recreates the lock file
//! can split the lock domain, so the lock is mutual
//! exclusion between cooperating Crabby writers, not a
//! security boundary against a hostile same-user process.

use std::path::{Path, PathBuf};

use crate::model::{
    clamp_timestamp, sanitize_text, AppPermission, Center, CloseReason, FocusMode, HistoryEntry,
    Notification, NotificationAction, QuietHours, SoundDecision, Source, Urgency,
    DEFAULT_MAX_HISTORY, DEFAULT_MAX_ITEMS, MAX_ACTIONS, MAX_BODY_CHARS, MAX_NOTIFICATION_ID,
    MAX_PERMISSIONS, MAX_TITLE_CHARS,
};

/// Hard cap on the shared store file; a hostile/corrupt store
/// must not be slurped unbounded into every poster/GUI.
pub const MAX_STORE_BYTES: u64 = 4 * 1024 * 1024;
/// Longest legitimate store line (escaped 1000-char body plus
/// every other capped field) is well under this; longer lines
/// are skipped without splitting/allocating their fields.
pub const MAX_STORE_LINE_BYTES: usize = 16 * 1024;
use crate::digest::{
    merge_digest, DigestEntry, DigestPolicy, DigestQueue, MAX_DIGEST_ENTRIES,
    MAX_DIGEST_INTERVAL_SECS, MAX_DIGEST_MAX_AGE_SECS, MAX_DIGEST_THRESHOLD,
    MIN_DIGEST_INTERVAL_SECS, MIN_DIGEST_MAX_AGE_SECS,
};
use crate::schedule::{days_tag, parse_days, FocusSchedule, ScheduleSet};

const HEADER: &str = "crabby-notifications 1";

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        // Action lists are comma-joined id=label pairs; escape
        // the separators so a label cannot inject phantom actions.
        .replace(',', "\\,")
        .replace('=', "\\=")
}

/// Strictly unescape at most `max_chars` output characters, so
/// a hostile multi-megabyte field is never fully materialized
/// just to be truncated by `sanitize_text` afterwards. Only
/// the escapes `esc` emits (`\\ \t \n \r \, \=`) decode: a
/// foreign escape (`ma\qil`) or trailing backslash is a forged
/// or corrupt field, never silently rewritten into another
/// app's identity. The whole field is validated even past the
/// output bound (lines are capped, so this stays cheap).
fn unesc_bounded(s: &str, max_chars: usize) -> Option<String> {
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' && !matches!(chars.next(), Some('\\' | 't' | 'n' | 'r' | ',' | '=')) {
            return None;
        }
    }
    let mut out = String::with_capacity(s.len().min(max_chars.saturating_mul(4)));
    let mut produced = 0usize;
    let mut chars = s.chars();
    while produced < max_chars {
        let Some(c) = chars.next() else { break };
        produced += 1;
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => out.push(other),
                None => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Strict-unescape then sanitize a stored text field; `None`
/// (foreign escape) skips the whole row at the caller.
fn clean(s: &str, bound: usize, max: usize, allow_newlines: bool) -> Option<String> {
    Some(sanitize_text(
        &unesc_bounded(s, bound)?,
        max,
        allow_newlines,
    ))
}

/// Identity fields must already be in writer form: a stored
/// app id/name that sanitize would rewrite (format-spoofed,
/// padded, oversized) is foreign, not repaired into another
/// app's identity.
fn clean_exact(s: &str, bound: usize, max: usize) -> Option<String> {
    let raw = unesc_bounded(s, bound)?;
    (sanitize_text(&raw, max, false) == raw).then_some(raw)
}

fn opt(v: &Option<String>) -> String {
    v.as_deref()
        .map(|v| esc(&sanitize_text(v, 128, false)))
        .unwrap_or_default()
}

/// Outer `None` = foreign escape (skip row); inner `None` =
/// legitimately absent optional field.
fn parse_opt(s: &str) -> Option<Option<String>> {
    if s.is_empty() {
        Some(None)
    } else {
        clean(s, 512, 128, false).map(|v| (!v.is_empty()).then_some(v))
    }
}

/// Canonical decimal as the writer emits it: optional `-`
/// (signed only, never `-0`), digits, no `+`, no leading zeros.
fn canonical_digits(s: &str, signed: bool) -> bool {
    let digits = if signed {
        match s.strip_prefix('-') {
            Some(rest) if rest != "0" => rest,
            Some(_) => return false,
            None => s,
        }
    } else {
        s
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits.len() == 1 || !digits.starts_with('0'))
}

fn parse_canon<T: std::str::FromStr>(s: &str) -> Option<T> {
    canonical_digits(s, false).then(|| s.parse().ok()).flatten()
}

/// Parse a persisted timestamp, clamped into the sane range;
/// `None`/garbage/non-canonical stays `None` for optional fields.
fn parse_ts(s: &str) -> Option<i64> {
    if !canonical_digits(s, true) {
        return None;
    }
    s.parse::<i64>().ok().map(clamp_timestamp)
}

/// Bounded, escaped path for error messages: raw paths from
/// env/CLI can carry terminal escapes/newlines (log forging)
/// or token-bearing filenames.
pub(crate) fn path_label(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::new();
    for c in raw.chars().take(160) {
        if c.is_control()
            || matches!(c, '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    if raw.chars().nth(160).is_some() {
        out.push('…');
    }
    out
}

fn reason_tag(r: &CloseReason) -> String {
    match r {
        CloseReason::Dismissed => "dismissed".into(),
        CloseReason::ClosedByCall => "closed-by-call".into(),
        CloseReason::Expired => "expired".into(),
        CloseReason::Cleared => "cleared".into(),
        CloseReason::Replaced => "replaced".into(),
        // Sanitize like every other serialized field: a
        // hand-grown reason must not make serialize() allocate
        // (or write) an unbounded/control-laden row.
        CloseReason::ActionInvoked(id) => {
            format!("action:{}", esc(&sanitize_text(id, 64, false)))
        }
        CloseReason::Suppressed(why) => {
            format!("suppressed:{}", esc(&sanitize_text(why, 128, false)))
        }
    }
}

/// `split_escaped` with a part cap: `None` as soon as more
/// than `max_parts` parts exist, so a comma-flooded action
/// field never materializes thousands of slices just to be
/// rejected for exceeding `MAX_ACTIONS`.
fn split_escaped_capped(s: &str, sep: char, max_parts: usize) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == sep {
            out.push(&s[start..i]);
            if out.len() >= max_parts {
                return None;
            }
            start = i + c.len_utf8();
        }
    }
    out.push(&s[start..]);
    Some(out)
}
fn split_once_escaped(s: &str, sep: char) -> Option<(&str, &str)> {
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == sep {
            return Some((&s[..i], &s[i + c.len_utf8()..]));
        }
    }
    None
}

fn parse_source(s: &str) -> Option<Source> {
    match s {
        "local" => Some(Source::Local),
        "dbus" => Some(Source::DBus),
        "windows" => Some(Source::WindowsToast),
        "macos" => Some(Source::MacToast),
        "demo" => Some(Source::Demo),
        _ => None,
    }
}
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

fn parse_reason(s: &str) -> Option<CloseReason> {
    // Unknown/empty reasons are forged or corrupt history, not
    // a dismissal: defaulting them fabricates how an item
    // closed. The row is skipped by the caller.
    if let Some(rest) = s.strip_prefix("action:") {
        let id = clean(rest, 256, 64, false)?;
        (!id.is_empty()).then_some(CloseReason::ActionInvoked(id))
    } else if let Some(rest) = s.strip_prefix("suppressed:") {
        let why = clean(rest, 512, 128, false)?;
        (!why.is_empty()).then_some(CloseReason::Suppressed(why))
    } else {
        match s {
            "dismissed" => Some(CloseReason::Dismissed),
            "expired" => Some(CloseReason::Expired),
            "cleared" => Some(CloseReason::Cleared),
            "closed-by-call" => Some(CloseReason::ClosedByCall),
            "replaced" => Some(CloseReason::Replaced),
            _ => None,
        }
    }
}

/// Lowercased app ids whose permission row says
/// `keep_history = false` (any duplicate row saying so wins:
/// retention is the restrictive direction). One set build
/// instead of a linear `permission()` scan per row, which
/// made serialize/validate quadratic in table size.
fn keep_history_off(center: &Center) -> std::collections::HashSet<String> {
    center
        .permissions
        .iter()
        .filter(|p| !p.keep_history)
        .map(|p| p.app_id.to_lowercase())
        .collect()
}

/// `history_off.contains(&app_id.to_lowercase())` without
/// allocating the folded id per row when no app has history
/// off (the common case): an empty set contains nothing.
fn history_off_contains(history_off: &std::collections::HashSet<String>, app_id: &str) -> bool {
    !history_off.is_empty() && history_off.contains(&app_id.to_lowercase())
}

pub fn serialize(center: &Center) -> String {
    let mut out = String::new();
    out.push_str(HEADER);
    out.push('\n');
    // An invalid hand-set quiet window must not poison the
    // whole focus row on reload (DND silently lost): write
    // the default window, keep the focus mode.
    let quiet = if center.quiet_hours.start_min >= 1440
        || center.quiet_hours.end_min >= 1440
        || center.quiet_hours.start_min == center.quiet_hours.end_min
    {
        QuietHours::default()
    } else {
        center.quiet_hours
    };
    out.push_str(&format!(
        "focus\t{}\t{}\t{}\t{}\n",
        center.focus.tag(),
        quiet.start_min,
        quiet.end_min,
        u8::from(quiet.enabled)
    ));
    // Focus schedules: `schedule` lines after `focus`. Older
    // stores have none; older binaries skip the unknown line
    // kind, so the format stays backward/forward compatible.
    for s in center.schedules.schedules().iter().take(16) {
        out.push_str(&format!(
            "schedule\t{}\t{}\t{}\t{}\t{}\t{}\n",
            esc(&sanitize_text(&s.name, 60, false)),
            s.mode.tag(),
            days_tag(s.days),
            s.start_min,
            s.end_min,
            u8::from(s.enabled)
        ));
    }
    // Digest policy + queue: `digestcfg`/`digest` lines.
    // Older binaries skip the unknown kinds; older stores
    // have none and load with the default policy, empty queue.
    // Title-only entries, capped like the loader accepts.
    let policy = center.digest.policy;
    let history_off = keep_history_off(center);
    out.push_str(&format!(
        "digestcfg\t{}\t{}\t{}\t{}\n",
        u8::from(policy.enabled),
        policy.effective_interval_secs(),
        policy.effective_threshold(),
        policy.effective_max_age_secs()
    ));
    // `keep_history = false` titles must not persist in the
    // digest queue either (closed-is-gone includes the
    // title-only copy); `prune_digest_to_live` drops them on
    // load/merge, and they are not written here in the first
    // place. Entries for apps with no row (crafted/hand-grown
    // center) keep the existing load-time prune as backstop.
    for e in center
        .digest
        .entries()
        .iter()
        .filter(|e| !history_off_contains(&history_off, &e.app_id))
        .take(MAX_DIGEST_ENTRIES)
    {
        out.push_str(&format!(
            "digest\t{}\t{}\t{}\t{}\t{}\t{}\n",
            e.notification_id,
            esc(&sanitize_text(&e.app_id, 128, false)),
            esc(&sanitize_text(&e.app_name, 60, false)),
            esc(&sanitize_text(&e.title, MAX_TITLE_CHARS, false)),
            e.urgency.dbus_byte(),
            clamp_timestamp(e.queued_unix)
        ));
    }
    // A hand-grown center can hold more rows than the store
    // cap (public field); when truncating, keep the most
    // restrictive rows so a blocked app is never the one
    // dropped on save, as in the merge path.
    let mut stored_permissions: Vec<&AppPermission> = center.permissions.iter().collect();
    if stored_permissions.len() > MAX_PERMISSIONS {
        stored_permissions.sort_by_key(|p| {
            (
                p.allowed,
                p.banners,
                p.allow_in_focus,
                p.keep_history,
                p.digest,
                p.sound,
            )
        });
        stored_permissions.truncate(MAX_PERMISSIONS);
    }
    for p in &stored_permissions {
        out.push_str(&format!(
            "app\t{}\t{}\t{}\t{}\t{}\t{}\n",
            esc(&sanitize_text(&p.app_id, 128, false)),
            esc(&sanitize_text(&p.app_name, 60, false)),
            u8::from(p.allowed),
            u8::from(p.banners),
            u8::from(p.allow_in_focus),
            u8::from(p.keep_history)
        ));
    }
    // Per-app digest opt-outs as their own line kind, so the
    // `app` row shape older binaries parse is unchanged (they
    // skip these lines and keep the permission row; the
    // opt-out itself is the only thing a downgrade loses).
    for p in &stored_permissions {
        if !p.digest {
            out.push_str(&format!(
                "digestoptout\t{}\n",
                esc(&sanitize_text(&p.app_id, 128, false))
            ));
        }
    }
    // Per-app sound-off rows, same own-line-kind pattern as
    // digest opt-outs: older binaries skip them and keep the
    // permission row (a downgrade loses only the sound-off).
    for p in &stored_permissions {
        if !p.sound {
            out.push_str(&format!(
                "soundoff\t{}\n",
                esc(&sanitize_text(&p.app_id, 128, false))
            ));
        }
    }
    // The store format itself is capped (deserialize enforces
    // the same counts): serializing a hand-grown center must
    // not produce a file `load` would then refuse.
    // Transient items are live-only: never written to the
    // shared store, so a merge/save cannot resurrect content
    // the sender asked not to persist.
    for n in center
        .items()
        .iter()
        .filter(|n| !n.transient)
        .take(DEFAULT_MAX_ITEMS)
    {
        let actions = n
            .actions
            .iter()
            .take(MAX_ACTIONS)
            .map(|a| {
                format!(
                    "{}={}",
                    esc(&sanitize_text(&a.id, 64, false)),
                    esc(&sanitize_text(&a.label, 40, false))
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        out.push_str(&format!(
            "item\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            n.id,
            esc(&sanitize_text(&n.app_id, 128, false)),
            esc(&sanitize_text(&n.app_name, 60, false)),
            esc(&sanitize_text(&n.title, MAX_TITLE_CHARS, false)),
            esc(&sanitize_text(&n.body, MAX_BODY_CHARS, true)),
            n.urgency.dbus_byte(),
            opt(&n.category),
            opt(&n.group_key),
            actions,
            n.created_unix,
            n.expires_unix.map(|t| t.to_string()).unwrap_or_default(),
            u8::from(n.read),
            n.snoozed_until_unix
                .map(|t| t.to_string())
                .unwrap_or_default(),
            n.source.tag()
        ));
    }
    // Recorded sound decisions for live items, own line kind
    // so the `item` row shape older binaries parse is
    // unchanged. Transient items are never written, sound
    // included. A decision nobody recorded (restored from a
    // pre-sound store) is not re-emitted as if it were real.
    for n in center
        .items()
        .iter()
        .filter(|n| !n.transient)
        .take(DEFAULT_MAX_ITEMS)
    {
        let (play, reason) = match &n.sound {
            SoundDecision::Play(_) => (1, String::new()),
            SoundDecision::Silent(why) if why == "no sound decision recorded" => continue,
            SoundDecision::Silent(why) => (0, esc(&sanitize_text(why, 128, false))),
        };
        out.push_str(&format!(
            "itemsound\t{}\t{}\t{}\t{}\n",
            n.id,
            play,
            opt(&n.sound_name),
            reason
        ));
    }
    for h in center
        .history()
        .iter()
        .filter(|h| !history_off_contains(&history_off, &h.app_id))
        .take(DEFAULT_MAX_HISTORY)
    {
        out.push_str(&format!(
            "hist\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            h.id,
            esc(&sanitize_text(&h.app_id, 128, false)),
            esc(&sanitize_text(&h.app_name, 60, false)),
            esc(&sanitize_text(&h.title, MAX_TITLE_CHARS, false)),
            esc(&sanitize_text(&h.body, MAX_BODY_CHARS, true)),
            h.urgency.dbus_byte(),
            h.created_unix,
            h.closed_unix,
            reason_tag(&h.reason),
            h.source.tag()
        ));
    }
    out
}

pub fn deserialize(text: &str) -> Result<Center, String> {
    // Same cap as `load`, enforced here too: direct callers
    // cannot hand us an unbounded string to split.
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(format!("store text exceeds {MAX_STORE_BYTES} byte cap"));
    }
    // Writer grammar is LF only: split on LF so a CRLF header
    // fails exact match and CRLF rows keep their CR and are
    // skipped as malformed instead of being repaired.
    let mut lines = text.split('\n');
    match lines.next() {
        Some(h) if h == HEADER => {}
        _ => return Err("not a crabby-notifications store (bad header)".into()),
    }
    let mut items = Vec::new();
    let mut history = Vec::new();
    let mut permissions: Vec<AppPermission> = Vec::new();
    let mut focus = FocusMode::Off;
    let mut quiet = QuietHours::default();
    let mut schedule_rows: Vec<FocusSchedule> = Vec::new();
    let mut seen_focus = false;
    let mut digest_policy = DigestPolicy::default();
    let mut seen_digestcfg = false;
    let mut digest_entries: Vec<DigestEntry> = Vec::new();
    // Hash indexes for every duplicate/lookup check below:
    // linear rescans made a 4,096-line hostile store
    // quadratic inside the store lock. App-keyed sets are
    // lowercased, matching canonical app identity, so a
    // case-variant row cannot evade a restrictive merge or
    // an opt-out/sound-off row.
    let mut digest_optouts: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut sound_offs: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut item_sounds: Vec<(u64, SoundDecision, Option<String>)> = Vec::new();
    let mut item_ids: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut history_ids: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut digest_ids: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut itemsound_ids: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut permission_index: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    // Legit stores have at most ~2,954 lines (every capped
    // kind full). A 4 MiB file of tiny lines is a CPU/
    // allocation wedge inside the store lock; refuse it
    // whole (fail closed) rather than truncating rows.
    const MAX_STORE_LINES: usize = 4096;
    let mut line_count = 0usize;
    for line in lines {
        line_count += 1;
        if line_count > MAX_STORE_LINES {
            return Err(format!(
                "store exceeds {MAX_STORE_LINES} line cap; refusing"
            ));
        }
        if line.len() > MAX_STORE_LINE_BYTES || line.is_empty() {
            continue; // hostile/corrupt line: skip, never split it
        }
        // Skip unknown kinds before allocating field vectors.
        let kind = line.split('\t').next().unwrap_or("");
        if !matches!(
            kind,
            "focus"
                | "schedule"
                | "digestcfg"
                | "digest"
                | "digestoptout"
                | "soundoff"
                | "itemsound"
                | "app"
                | "item"
                | "hist"
        ) {
            continue;
        }
        // Bounded field count: legit lines have at most 15.
        let f: Vec<&str> = line.split('\t').take(20).collect();
        match f.first().copied() {
            Some("focus") if f.len() == 5 && !seen_focus => {
                // First focus line wins; a later duplicate must
                // not turn DND off. Malformed/non-canonical rows
                // (alias mode tags, +/leading-zero minutes) are
                // skipped, so a forged first row cannot shadow
                // the genuine one either.
                let mode = match f[1] {
                    "off" => Some(FocusMode::Off),
                    "dnd" => Some(FocusMode::DoNotDisturb),
                    "focus" => Some(FocusMode::Focus),
                    _ => None,
                };
                if let (Some(mode), Some(start), Some(end), Some(enabled)) = (
                    mode,
                    parse_canon::<u16>(f[2]),
                    parse_canon::<u16>(f[3]),
                    parse_bool(f[4]),
                ) {
                    // Focus mode parses independently of quiet
                    // window validity: a corrupt window falls
                    // back to the default, DND itself survives.
                    seen_focus = true;
                    focus = mode;
                    if start < 1440 && end < 1440 && start != end {
                        quiet = QuietHours {
                            start_min: start,
                            end_min: end,
                            enabled,
                        };
                    }
                }
            }
            Some("schedule") if f.len() == 7 => {
                // Invalid rows (bad mode/days/times, duplicate
                // name, over cap) are skipped, never fatal,
                // like every other malformed line.
                let parsed = (|| {
                    let mode = match f[2] {
                        "dnd" => FocusMode::DoNotDisturb,
                        "focus" => FocusMode::Focus,
                        _ => return None,
                    };
                    let days = parse_days(f[3])?;
                    // Store rows carry days_tag form only; the
                    // lenient day-spec aliases are user input,
                    // not writer output.
                    if days_tag(days) != f[3] {
                        return None;
                    }
                    let start: u16 = parse_canon(f[4])?;
                    let end: u16 = parse_canon(f[5])?;
                    let mut schedule =
                        FocusSchedule::new(unesc_bounded(f[1], 256)?, mode, days, start, end)
                            .ok()?;
                    schedule.enabled = parse_bool(f[6])?;
                    Some(schedule)
                })();
                if let Some(schedule) = parsed {
                    schedule_rows.push(schedule);
                }
            }
            Some("digestcfg") if f.len() == 5 && !seen_digestcfg => {
                // First valid row wins (a later duplicate must
                // not re-enable a disabled digest); values must
                // be canonical and already inside the policy
                // ranges the writer emits, never clamped into
                // a policy nobody configured.
                let parsed = (|| {
                    let enabled = parse_bool(f[1])?;
                    let interval: i64 = parse_canon(f[2])?;
                    let threshold: usize = parse_canon(f[3])?;
                    let max_age: i64 = parse_canon(f[4])?;
                    ((MIN_DIGEST_INTERVAL_SECS..=MAX_DIGEST_INTERVAL_SECS).contains(&interval)
                        && (1..=MAX_DIGEST_THRESHOLD).contains(&threshold)
                        && (MIN_DIGEST_MAX_AGE_SECS..=MAX_DIGEST_MAX_AGE_SECS).contains(&max_age))
                    .then_some(DigestPolicy {
                        enabled,
                        interval_secs: interval,
                        flush_threshold: threshold,
                        max_age_secs: max_age,
                    })
                })();
                if let Some(policy) = parsed {
                    seen_digestcfg = true;
                    digest_policy = policy;
                }
            }
            Some("digest") if f.len() == 7 => {
                let parsed = (|| {
                    let id: u64 = parse_canon(f[1])?;
                    if id == 0 || id > MAX_NOTIFICATION_ID || digest_ids.contains(&id) {
                        return None;
                    }
                    let urgency_byte: u8 = parse_canon(f[5])?;
                    if urgency_byte > 2 {
                        return None;
                    }
                    let app_id = clean_exact(f[2], 512, 128)?;
                    let app_name = clean_exact(f[3], 256, 60)?;
                    let title = clean(f[4], 1024, MAX_TITLE_CHARS, false)?;
                    if app_id.is_empty() || app_name.is_empty() || title.is_empty() {
                        return None;
                    }
                    Some(DigestEntry {
                        notification_id: id,
                        app_id,
                        app_name,
                        title,
                        urgency: Urgency::from_dbus_byte(urgency_byte),
                        queued_unix: parse_ts(f[6])?,
                    })
                })();
                if let Some(entry) = parsed {
                    digest_ids.insert(entry.notification_id);
                    digest_entries.push(entry);
                }
            }
            Some("digestoptout") if f.len() == 2 => {
                // Applied to existing permission rows only,
                // after the whole file is read (line order is
                // not trusted): a crafted opt-out for an app
                // with no row creates nothing, and duplicates
                // collapse. Opting out is restrictive, so a
                // forged row can only suppress a summary.
                if let Some(app_id) = clean_exact(f[1], 512, 128) {
                    if !app_id.is_empty() {
                        digest_optouts.insert(app_id.to_lowercase());
                    }
                }
            }
            Some("soundoff") if f.len() == 2 => {
                // Same rules as digestoptout: existing rows
                // only, duplicates collapse, restrictive only
                // (a forged row can only silence an app).
                if let Some(app_id) = clean_exact(f[1], 512, 128) {
                    if !app_id.is_empty() {
                        sound_offs.insert(app_id.to_lowercase());
                    }
                }
            }
            Some("itemsound") if f.len() == 5 => {
                // Applied to existing live items only, first
                // row per id wins; malformed rows are skipped
                // and the item keeps the honest unrecorded
                // default. Play rows carry no reason, silent
                // rows must carry one: anything else is not
                // writer output.
                let parsed = (|| {
                    let id: u64 = parse_canon(f[1])?;
                    if id == 0 || id > MAX_NOTIFICATION_ID || itemsound_ids.contains(&id) {
                        return None;
                    }
                    // parse_opt already unescapes and bounds
                    // the name exactly like category/group.
                    let name = parse_opt(f[3])?.filter(|n| !n.is_empty());
                    let decision = match (parse_bool(f[2])?, f[4].is_empty()) {
                        (true, true) => SoundDecision::Play(name.clone()),
                        (false, false) => SoundDecision::Silent(clean_exact(f[4], 512, 128)?),
                        _ => return None,
                    };
                    if matches!(&decision, SoundDecision::Silent(why) if why.is_empty()) {
                        return None;
                    }
                    Some((id, decision, name))
                })();
                if let Some(row) = parsed {
                    itemsound_ids.insert(row.0);
                    item_sounds.push(row);
                }
            }
            Some("app") if f.len() == 7 => {
                let (Some(app_id), Some(app_name)) =
                    (clean_exact(f[1], 512, 128), clean_exact(f[2], 256, 60))
                else {
                    continue;
                };
                if app_id.is_empty() || app_name.is_empty() {
                    continue;
                }
                let (Some(allowed), Some(banners), Some(allow_in_focus), Some(keep_history)) = (
                    parse_bool(f[3]),
                    parse_bool(f[4]),
                    parse_bool(f[5]),
                    parse_bool(f[6]),
                ) else {
                    continue;
                };
                // Duplicate rows merge restrictively (AND every
                // grant): first-row-wins let row order silently
                // unblock an app.
                // Fold once for both probe and insert.
                let folded = app_id.to_lowercase();
                if let Some(&idx) = permission_index.get(&folded) {
                    let existing = &mut permissions[idx];
                    existing.allowed &= allowed;
                    existing.banners &= banners;
                    existing.allow_in_focus &= allow_in_focus;
                    existing.keep_history &= keep_history;
                } else {
                    permission_index.insert(folded, permissions.len());
                    permissions.push(AppPermission {
                        app_id,
                        app_name,
                        allowed,
                        banners,
                        allow_in_focus,
                        keep_history,
                        digest: true,
                        sound: true,
                    });
                }
            }
            Some("item") if f.len() == 15 => {
                // Actions judged whole: a malformed, duplicate,
                // foreign-escape or over-cap action list poisons
                // the item rather than loading a silently
                // reduced subset the sender never stored.
                let actions: Option<Vec<NotificationAction>> = if f[9].is_empty() {
                    Some(Vec::new())
                } else {
                    let pairs = split_escaped_capped(f[9], ',', MAX_ACTIONS);
                    if pairs.is_none() {
                        None
                    } else {
                        let pairs = pairs.unwrap();
                        let mut out: Vec<NotificationAction> = Vec::new();
                        let mut seen_action_ids: std::collections::HashSet<String> =
                            std::collections::HashSet::new();
                        let mut valid = true;
                        for pair in pairs {
                            let parsed = split_once_escaped(pair, '=').and_then(|(id, label)| {
                                let id = clean_exact(id, 256, 64)?;
                                let label = clean_exact(label, 256, 40)?;
                                (!id.is_empty() && !label.is_empty())
                                    .then(|| NotificationAction::new(id, label))
                            });
                            match parsed {
                                Some(a) if seen_action_ids.insert(a.id.clone()) => out.push(a),
                                _ => {
                                    valid = false;
                                    break;
                                }
                            }
                        }
                        valid.then_some(out)
                    }
                };
                let Some(actions) = actions else { continue };
                if let Some(id) = parse_canon::<u64>(f[1]) {
                    if id == 0 || id > MAX_NOTIFICATION_ID || item_ids.contains(&id) {
                        continue;
                    }
                    let (
                        Some(urgency_byte),
                        Some(source),
                        Some(read),
                        Some(created),
                        Some(app_id),
                        Some(app_name),
                        Some(title),
                        Some(body),
                        Some(category),
                        Some(group_key),
                    ) = (
                        parse_canon::<u8>(f[6]),
                        parse_source(f[14]),
                        parse_bool(f[12]),
                        parse_ts(f[10]),
                        clean_exact(f[2], 512, 128),
                        clean_exact(f[3], 256, 60),
                        clean(f[4], 1024, MAX_TITLE_CHARS, false),
                        clean(f[5], 8192, MAX_BODY_CHARS, true),
                        parse_opt(f[7]),
                        parse_opt(f[8]),
                    )
                    else {
                        continue;
                    };
                    if urgency_byte > 2
                        || app_id.is_empty()
                        || app_name.is_empty()
                        || title.is_empty()
                        || (!f[11].is_empty() && parse_ts(f[11]).is_none())
                        || parse_ts(f[11]).is_some_and(|exp| exp < created)
                        || (!f[13].is_empty() && parse_ts(f[13]).is_none())
                    {
                        continue;
                    }
                    item_ids.insert(id);
                    items.push(Notification {
                        id,
                        app_id,
                        app_name,
                        title,
                        body,
                        urgency: Urgency::from_dbus_byte(urgency_byte),
                        category,
                        group_key,
                        actions,
                        created_unix: created,
                        expires_unix: parse_ts(f[11]),
                        read,
                        snoozed_until_unix: parse_ts(f[13]),
                        source,
                        // Stored items are by definition not transient.
                        transient: false,
                        sound_name: None,
                        sound: SoundDecision::Silent("no sound decision recorded".into()),
                    });
                }
            }
            Some("hist") if f.len() == 11 => {
                if let Some(id) = parse_canon::<u64>(f[1]) {
                    if id == 0 || id > MAX_NOTIFICATION_ID || history_ids.contains(&id) {
                        continue;
                    }
                    let (
                        Some(urgency_byte),
                        Some(source),
                        Some(created),
                        Some(closed),
                        Some(app_id),
                        Some(app_name),
                        Some(title),
                        Some(body),
                        Some(reason),
                    ) = (
                        parse_canon::<u8>(f[6]),
                        parse_source(f[10]),
                        parse_ts(f[7]),
                        parse_ts(f[8]),
                        clean_exact(f[2], 512, 128),
                        clean_exact(f[3], 256, 60),
                        clean(f[4], 1024, MAX_TITLE_CHARS, false),
                        clean(f[5], 8192, MAX_BODY_CHARS, true),
                        parse_reason(f[9]),
                    )
                    else {
                        continue;
                    };
                    if urgency_byte > 2
                        || app_id.is_empty()
                        || app_name.is_empty()
                        || title.is_empty()
                        || closed < created
                    {
                        continue;
                    }
                    history_ids.insert(id);
                    history.push(HistoryEntry {
                        id,
                        app_id,
                        app_name,
                        title,
                        body,
                        urgency: Urgency::from_dbus_byte(urgency_byte),
                        created_unix: created,
                        closed_unix: closed,
                        reason,
                        source,
                    });
                }
            }
            _ => {} // skip malformed/unknown lines
        }
    }
    if !seen_focus {
        // Writer always emits focus; header-only/truncated
        // store must fail closed, not default DND off and
        // then overwrite.
        return Err("store is truncated (missing focus row); refusing".into());
    }
    for perm in permissions.iter_mut() {
        let key = perm.app_id.to_lowercase();
        if digest_optouts.contains(&key) {
            perm.digest = false;
        }
        if sound_offs.contains(&key) {
            perm.sound = false;
        }
    }
    let sound_by_id: std::collections::HashMap<u64, (SoundDecision, Option<String>)> = item_sounds
        .into_iter()
        .map(|(id, decision, name)| (id, (decision, name)))
        .collect();
    for item in items.iter_mut() {
        if let Some((decision, name)) = sound_by_id.get(&item.id) {
            item.sound = decision.clone();
            item.sound_name = name.clone();
        }
    }
    // Schedule selection after scanning every row: junk or
    // disabled rows ahead of a genuine DND schedule must not
    // fill the cap and drop it. Enabled first, DND before
    // Focus, file order within each class; duplicate names
    // merge to the more restrictive row.
    let mut schedules = ScheduleSet::new();
    let mut deduped_schedules: Vec<FocusSchedule> = Vec::new();
    let mut schedule_index: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for row in schedule_rows {
        let key = crate::schedule::schedule_name_key(&row.name);
        if let Some(&idx) = schedule_index.get(&key) {
            let existing = &mut deduped_schedules[idx];
            if existing.days == row.days
                && existing.start_min == row.start_min
                && existing.end_min == row.end_min
            {
                // Restrictive merge: enabled wins, DND wins.
                existing.enabled |= row.enabled;
                if row.mode == FocusMode::DoNotDisturb {
                    existing.mode = FocusMode::DoNotDisturb;
                }
            } else {
                // Different windows: keep both (renamed)
                // rather than inventing a Franken-schedule
                // that leaves one window uncovered.
                let mut renamed = row;
                for n in 2..=9 {
                    let suffix = format!(" ({n})");
                    let base: String = renamed
                        .name
                        .chars()
                        .take(60usize.saturating_sub(suffix.len()))
                        .collect();
                    renamed.name = format!("{base}{suffix}");
                    if !schedule_index
                        .contains_key(&crate::schedule::schedule_name_key(&renamed.name))
                    {
                        break;
                    }
                }
                schedule_index.insert(
                    crate::schedule::schedule_name_key(&renamed.name),
                    deduped_schedules.len(),
                );
                deduped_schedules.push(renamed);
            }
        } else {
            schedule_index.insert(key, deduped_schedules.len());
            deduped_schedules.push(row);
        }
    }
    deduped_schedules.sort_by_key(|r| (!r.enabled, r.mode != FocusMode::DoNotDisturb));
    for row in deduped_schedules {
        let _ = schedules.add(row);
    }
    // Transient rows are live-only and never written; a
    // crafted store row claiming transient must not load.
    items.retain(|n| !n.transient);
    let mut center = Center::default();
    center.restore(items, history, permissions, focus, quiet);
    center.schedules = schedules;
    center.digest = DigestQueue::new(digest_policy);
    // "Now" for the future-pin is the newest queued time
    // itself: loading must not move entries, only sanitize.
    let digest_now = digest_entries
        .iter()
        .map(|e| e.queued_unix)
        .max()
        .unwrap_or(0);
    center.digest.restore(digest_entries, digest_now);
    center.prune_digest_to_live();
    Ok(center)
}

/// Every existing component of `parent` must be a plain
/// directory (macOS canonical /tmp, /var, /etc links exempt),
/// so temp+rename cannot be redirected through a symlink.
#[cfg(unix)]
pub(crate) fn effective_uid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { geteuid() }
}

#[cfg(unix)]
pub(crate) fn effective_gid() -> u32 {
    extern "C" {
        fn getegid() -> u32;
    }
    // SAFETY: getegid takes no arguments and cannot fail.
    unsafe { getegid() }
}

pub(crate) fn check_parent_components(parent: &Path) -> Result<(), String> {
    let mut cur = std::path::PathBuf::new();
    for comp in parent.components() {
        cur.push(comp.as_os_str());
        let Ok(md) = std::fs::symlink_metadata(&cur) else {
            continue;
        };
        if md.file_type().is_symlink() {
            let exempt = matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc"))
                && std::fs::read_link(&cur)
                    .map(|t| {
                        matches!(
                            t.to_str(),
                            Some("private/tmp" | "private/var" | "private/etc")
                        )
                    })
                    .unwrap_or(false);
            if exempt {
                continue;
            }
            return Err(format!(
                "store directory component is a symlink: {}",
                path_label(&cur)
            ));
        }
        if !md.is_dir() {
            return Err(format!(
                "store directory component is not a directory: {}",
                path_label(&cur)
            ));
        }
        // An other-writable (non-sticky) component lets any
        // local user plant/replace the store, lock or temp
        // files. Sticky dirs (/tmp) keep rename protection.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let mode = md.permissions().mode();
            // Group/other-writable (non-sticky) components let
            // another local user plant/replace the store, and
            // a component owned by someone else (not root, not
            // us) is theirs to swap regardless of mode.
            // Group-writable is the umask-002 default for
            // user-private groups; only refuse when the group
            // is not our own (a genuinely shared directory).
            if mode & 0o1000 == 0
                && (mode & 0o002 != 0 || (mode & 0o020 != 0 && md.gid() != effective_gid()))
            {
                return Err(format!(
                    "store directory component is group/other-writable: {}",
                    path_label(&cur)
                ));
            }
            let uid = md.uid();
            if uid != 0 && uid != effective_uid() {
                return Err(format!(
                    "store directory component is owned by another user: {}",
                    path_label(&cur)
                ));
            }
        }
    }
    Ok(())
}

/// How long a writer waits for the store lock before failing
/// closed (no write) instead of overwriting. Holders keep the
/// lock for one load/merge/save (milliseconds, plus fsync),
/// so this is generous; a wedged or hostile holder surfaces
/// as an error, never as a silent clobber or an unbounded hang.
pub const STORE_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The advisory lock file beside a store: `<store>.lock`.
/// It is never read, renamed, or deleted by Crabby writers
/// (deleting it while a holder has it open would let a third
/// writer lock a fresh inode and split the lock domain); the
/// kernel releases the lock when the holder's handle closes,
/// including on process death, so a crash leaves no stale lock.
pub fn store_lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// RAII guard for the store lock; dropping it (closing the
/// handle) releases the lock.
pub struct StoreLock {
    _file: std::fs::File,
}

/// Acquire the exclusive store lock with [`STORE_LOCK_TIMEOUT`].
/// Create missing parent components 0700 on Unix (store
/// existence/size is private), checking components before
/// and after like the callers did with create_dir_all.
fn ensure_parent_dir(parent: &Path) -> Result<(), String> {
    check_parent_components(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut missing: Vec<PathBuf> = Vec::new();
        let mut cur = Some(parent);
        while let Some(dir) = cur {
            if dir.as_os_str().is_empty() || dir.exists() {
                break;
            }
            missing.push(dir.to_path_buf());
            cur = dir.parent();
        }
        for dir in missing.iter().rev() {
            match std::fs::DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Raced creation: verify this component
                    // before descending through it (a planted
                    // symlink must not be followed).
                    check_parent_components(dir)?;
                }
                Err(e) => {
                    return Err(format!("could not create {}: {e}", path_label(dir)));
                }
            }
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("could not create {}: {e}", path_label(parent)))?;
    check_parent_components(parent)
}

pub fn acquire_store_lock(path: &Path) -> Result<StoreLock, String> {
    acquire_store_lock_with_timeout(path, STORE_LOCK_TIMEOUT)
}

/// Acquire the exclusive store lock, waiting at most `timeout`
/// for a current holder. Fail-closed: on timeout, a symlinked
/// or non-regular lock file, or a symlinked store parent, this
/// errors and the caller must not write. The lock file is
/// created 0600 with no-follow/non-blocking opens (a planted
/// symlink or fifo is refused, never followed or blocked on),
/// and after locking we verify the path still names the inode
/// we locked, retrying if it was swapped underneath us.
pub fn acquire_store_lock_with_timeout(
    path: &Path,
    timeout: std::time::Duration,
) -> Result<StoreLock, String> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        ensure_parent_dir(parent)?;
    }
    let lock_path = store_lock_path(path);
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(std::time::Instant::now);
    loop {
        // Pre-checks (the no-follow open below closes the race
        // for the final component; these give precise errors).
        match std::fs::symlink_metadata(&lock_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "store lock {} is a symlink; refusing to follow it",
                    path_label(&lock_path)
                ));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(format!(
                    "store lock {} is not a regular file; refusing",
                    path_label(&lock_path)
                ));
            }
            _ => {}
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            // O_NOFOLLOW | O_NONBLOCK (same flag values as
            // `open_store_file`): never follow a planted
            // symlink, never block opening a planted fifo.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let flags = 0o400000 | 0o4000;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let flags = 0x0100 | 0x0004;
            opts.custom_flags(flags);
        }
        let file = opts
            .open(&lock_path)
            .map_err(|e| format!("open store lock {}: {e}", path_label(&lock_path)))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("stat store lock {}: {e}", path_label(&lock_path)))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if meta.permissions().mode() & 0o077 != 0 || meta.uid() != effective_uid() {
                return Err(format!(
                    "store lock {} is group/other-accessible or foreign-owned; refusing",
                    path_label(&lock_path)
                ));
            }
        }
        if !meta.is_file() {
            return Err(format!(
                "store lock {} is not a regular file; refusing",
                path_label(&lock_path)
            ));
        }
        match file.try_lock() {
            Ok(()) => {
                // The path must still name the inode we locked.
                // If it was unlinked/replaced while we waited, a
                // writer opening the new path would lock a
                // different inode and neither of us would exclude
                // the other; drop and retry on the current path.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let still_ours = std::fs::symlink_metadata(&lock_path)
                        .map(|m| {
                            !m.file_type().is_symlink()
                                && m.dev() == meta.dev()
                                && m.ino() == meta.ino()
                        })
                        .unwrap_or(false);
                    if !still_ours {
                        drop(file);
                        if std::time::Instant::now() >= deadline {
                            return Err(format!(
                                "store lock {} kept being replaced; retry",
                                path_label(&lock_path)
                            ));
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    }
                }
                return Ok(StoreLock { _file: file });
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                drop(file);
                if std::time::Instant::now() >= deadline {
                    return Err(format!(
                        "notification store {} is locked by another writer;                          not overwriting it (retry)",
                        path_label(&path)
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(format!("lock {}: {e}", path_label(&lock_path)));
            }
        }
    }
}

// Caps judge what serialize actually writes: transient
// items and `keep_history = false` history are live-only /
// already-gone and must not make an otherwise saveable
// center refuse (200 live + 1 transient wedged every save).
fn exceeds_store_caps(center: &Center) -> bool {
    let history_off = keep_history_off(center);
    center.items().iter().filter(|n| !n.transient).count() > DEFAULT_MAX_ITEMS
        || center
            .history()
            .iter()
            .filter(|h| !history_off_contains(&history_off, &h.app_id))
            .count()
            > DEFAULT_MAX_HISTORY
        || center.permissions.len() > MAX_PERMISSIONS
        || center.schedules.len() > 16
}

/// Save under the store lock. Serializes the rename against
/// cooperating writers; callers doing load-modify-save must
/// hold [`acquire_store_lock`] across the whole sequence and
/// use the locked path internally (as [`StoreSync::save`] and
/// `post_to_store` do), or a stale load can still overwrite a
/// newer store even though each individual rename is atomic.
pub fn save(center: &Center, path: &Path) -> Result<(), String> {
    // Refuse an unsaveable center before creating the parent
    // directory or lock file as a side effect.
    if exceeds_store_caps(center) {
        return Err(
            "center exceeds store format caps; refusing to save with silent truncation".into(),
        );
    }
    validate_saveable(center)?;
    check_existing_store_entry(path)?;
    let _lock = acquire_store_lock(path)?;
    save_locked(center, path)
}

/// An existing store entry must be the regular, owner-only
/// file `load` accepts. Rename would silently replace a
/// planted symlink/fifo/foreign file at the store path
/// (destroying the link, publishing into a name another
/// user planted); refuse instead, like `load` does. Absent
/// is fine (first save). Checked again in `save_locked`
/// under the lock; the pre-lock check in `save` only avoids
/// lock-file residue on an already-doomed save.
fn check_existing_store_entry(path: &Path) -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("stat {}: {e}", path_label(path))),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "store {} is a symlink or not a regular file; refusing to replace it",
            path_label(path)
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.permissions().mode() & 0o077 != 0 || meta.uid() != effective_uid() {
            return Err(format!(
                "store {} is group/other-accessible or foreign-owned; refusing",
                path_label(path)
            ));
        }
    }
    Ok(())
}

/// Rows `load` would silently drop must refuse the save
/// instead: success must imply round-trip.
fn validate_saveable(center: &Center) -> Result<(), String> {
    use crate::model::{sanitize_text, MAX_NOTIFICATION_ID};
    let history_off = keep_history_off(center);
    // Every field serialize sanitizes must already be in
    // sanitized form: otherwise save would silently rewrite
    // it (a spoofed permission app_id collapsing onto
    // another app's row, a truncated body/label/name) and
    // success would not imply round-trip. Rows serialize
    // deliberately omits (transient items, keep_history=false
    // history/digest) are exempt from field checks -- they
    // are not persisted -- but their ids still share the
    // center's id space, so uniqueness is judged for all.
    let exact = |value: &str, max: usize, newlines: bool| {
        !value.is_empty() && sanitize_text(value, max, newlines) == value
    };
    let exact_opt = |value: &Option<String>| value.as_deref().is_none_or(|v| exact(v, 128, false));
    let mut ids = std::collections::HashSet::new();
    for n in center.items() {
        if n.id == 0 || n.id > MAX_NOTIFICATION_ID || !ids.insert(n.id) {
            return Err("center has invalid/duplicate item ids; refusing to save".into());
        }
        if n.transient {
            continue;
        }
        if !exact(&n.app_id, 128, false)
            || n.app_id != n.app_id.to_lowercase()
            || !exact(&n.app_name, 60, false)
            || !exact(&n.title, crate::model::MAX_TITLE_CHARS, false)
            || sanitize_text(&n.body, crate::model::MAX_BODY_CHARS, true) != n.body
            || !exact_opt(&n.category)
            || !exact_opt(&n.group_key)
            || !exact_opt(&n.sound_name)
            || n.expires_unix.is_some_and(|exp| exp < n.created_unix)
        {
            return Err("center has an item load would drop; refusing to save".into());
        }
        if n.actions.len() > MAX_ACTIONS
            || n.created_unix != crate::model::clamp_timestamp(n.created_unix)
            || n.expires_unix.is_some_and(|t| {
                t != crate::model::clamp_timestamp(t)
                    || t > n.created_unix.saturating_add(365 * 24 * 3600)
            })
            // Snooze deadline past created+7d is legitimate
            // (snoozing an older item); only the timestamp
            // ceiling is invariant. The created-relative cap
            // wedged every save after such a snooze.
            || n.snoozed_until_unix
                .is_some_and(|t| t != crate::model::clamp_timestamp(t))
            // The itemsound row is the only sound record:
            // Play must name exactly `sound_name`, a Silent
            // reason must survive verbatim, and the
            // unrecorded sentinel writes no row at all, so a
            // sound_name beside it would vanish on reload.
            || match &n.sound {
                SoundDecision::Play(name) => name != &n.sound_name,
                SoundDecision::Silent(why) => {
                    !exact(why, 128, false)
                        || (why == "no sound decision recorded" && n.sound_name.is_some())
                }
            }
        {
            return Err("center has an item load would alter; refusing to save".into());
        }
        let mut action_ids = std::collections::HashSet::new();
        if n.actions.iter().any(|a| {
            !exact(&a.id, 64, false)
                || !exact(&a.label, 40, false)
                || !action_ids.insert(a.id.clone())
        }) {
            return Err("center has duplicate/invalid action ids; refusing to save".into());
        }
    }
    for h in center.history() {
        if h.id == 0 || h.id > MAX_NOTIFICATION_ID || !ids.insert(h.id) {
            return Err("center has invalid/duplicate history ids; refusing to save".into());
        }
        if history_off_contains(&history_off, &h.app_id) {
            continue; // serialize omits it; not persisted
        }
        if !exact(&h.app_id, 128, false)
            || h.app_id != h.app_id.to_lowercase()
            || !exact(&h.app_name, 60, false)
            || !exact(&h.title, crate::model::MAX_TITLE_CHARS, false)
            || sanitize_text(&h.body, crate::model::MAX_BODY_CHARS, true) != h.body
            || h.closed_unix < h.created_unix
            || h.created_unix != crate::model::clamp_timestamp(h.created_unix)
            || h.closed_unix != crate::model::clamp_timestamp(h.closed_unix)
            || match &h.reason {
                CloseReason::ActionInvoked(id) => {
                    id.is_empty() || sanitize_text(id, 64, false) != *id
                }
                CloseReason::Suppressed(why) => {
                    why.is_empty() || sanitize_text(why, 128, false) != *why
                }
                _ => false,
            }
        {
            return Err("center has a history row load would drop; refusing to save".into());
        }
    }
    let mut perm_ids = std::collections::HashSet::new();
    for perm in &center.permissions {
        if !exact(&perm.app_id, 128, false)
            || perm.app_id != perm.app_id.to_lowercase()
            || !exact(&perm.app_name, 60, false)
            || !perm_ids.insert(perm.app_id.clone())
        {
            return Err(
                "center has a permission row load would drop/merge; refusing to save".into(),
            );
        }
    }
    let mut schedule_keys = std::collections::HashSet::new();
    for schedule in center.schedules.schedules() {
        if schedule.validate().is_err()
            || sanitize_text(&schedule.name, 60, false) != schedule.name
            || !schedule_keys.insert(crate::schedule::schedule_name_key(&schedule.name))
        {
            return Err("center has an invalid/duplicate schedule; refusing to save".into());
        }
    }
    let mut digest_ids = std::collections::HashSet::new();
    if center.digest.len() > crate::digest::MAX_DIGEST_ENTRIES {
        return Err("center digest exceeds store cap; refusing to save".into());
    }
    for entry in center.digest.entries() {
        if history_off_contains(&history_off, &entry.app_id) {
            continue; // serialize omits it; not persisted
        }
        if entry.notification_id == 0
            || entry.notification_id > MAX_NOTIFICATION_ID
            || !digest_ids.insert(entry.notification_id)
            || entry.clone().sanitized(entry.queued_unix).as_ref() != Some(entry)
        {
            return Err("center has invalid/duplicate digest entries; refusing to save".into());
        }
    }
    if center.quiet_hours.start_min >= 1440
        || center.quiet_hours.end_min >= 1440
        || center.quiet_hours.start_min == center.quiet_hours.end_min
    {
        return Err("center has an invalid quiet window; refusing to save".into());
    }
    Ok(())
}

/// [`save`] with the store lock already held by the caller.
pub(crate) fn save_locked(center: &Center, path: &Path) -> Result<(), String> {
    use std::io::Write;
    // Never write a store `load` would refuse, and never
    // clobber the existing store with one: check before any
    // temp file is created.
    if exceeds_store_caps(center) {
        return Err(
            "center exceeds store format caps; refusing to save with silent truncation".into(),
        );
    }
    validate_saveable(center)?;
    check_existing_store_entry(path)?;
    let text = serialize(center);
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "serialized store exceeds {MAX_STORE_BYTES} byte cap; not writing {}",
            path_label(&path)
        ));
    }
    // Unique create_new temp (0600 on Unix) so a pre-planted
    // symlink at a predictable .tmp path cannot redirect the
    // write; rename replaces the store path itself.
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        ensure_parent_dir(parent)?;
    }
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "notifications".into());
    // Short hashed temp stem: a store filename near NAME_MAX
    // must still save, and the hash keeps one store's sweep
    // from touching another store's temp in the same dir.
    let stem_hash = fingerprint_bytes(stem.as_bytes()).1;
    // Sweep crash residue: a killed writer leaves a full copy
    // of the store in its temp file. Callers hold the store
    // lock, so no cooperating writer owns these names now.
    {
        // Bounded sweep (a store in a huge directory must not
        // make every save O(dir size) under the lock), exact
        // temp shape only (`.{hash}.tmp-{pid}-{nonce}-{n}`),
        // and relative stores sweep the cwd too.
        let dir = parent.unwrap_or_else(|| Path::new("."));
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten().take(4096) {
                let name = entry.file_name().to_string_lossy().into_owned();
                let is_ours = name
                    .strip_prefix(&format!(".{stem_hash:016x}.tmp-"))
                    .or_else(|| name.strip_prefix(&format!(".{stem}.tmp-")))
                    .is_some_and(|rest| {
                        let parts: Vec<&str> = rest.split('-').collect();
                        parts.len() == 3
                            && parts
                                .iter()
                                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                    });
                if is_ours {
                    // Only our own regular files: a planted
                    // symlink/dir/foreign file with a matching
                    // name is not crash residue to delete.
                    let owned_regular = entry
                        .metadata()
                        .map(|m| {
                            m.is_file() && {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::MetadataExt;
                                    m.uid() == effective_uid()
                                }
                                #[cfg(not(unix))]
                                {
                                    true
                                }
                            }
                        })
                        .unwrap_or(false)
                        && !entry.file_type().map(|t| t.is_symlink()).unwrap_or(true);
                    if owned_regular {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
        }
    }
    let nonce = {
        let mut buf = [0u8; 8];
        let random = std::fs::File::open("/dev/urandom")
            .and_then(|mut f| {
                use std::io::Read;
                f.read_exact(&mut buf)
            })
            .is_ok();
        if random {
            u64::from_le_bytes(buf) as u128
        } else {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        }
    };
    let mut last_err = String::new();
    for attempt in 0..64u32 {
        let tmp_name = format!(
            ".{stem_hash:016x}.tmp-{}-{nonce}-{attempt}",
            std::process::id()
        );
        let tmp = parent
            .map(|p| p.join(&tmp_name))
            .unwrap_or_else(|| tmp_name.into());
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                let write = file
                    .write_all(text.as_bytes())
                    .and_then(|()| file.sync_all());
                drop(file);
                if let Err(e) = write {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(format!("write {}: {e}", path_label(&tmp)));
                }
                std::fs::rename(&tmp, path).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    format!("rename to {}: {e}", path_label(&path))
                })?;
                #[cfg(unix)]
                if let Some(dir) = parent {
                    if let Ok(d) = std::fs::File::open(dir) {
                        let _ = d.sync_all();
                    }
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = e.to_string();
                continue;
            }
            Err(e) => return Err(format!("write {}: {e}", path_label(&tmp))),
        }
    }
    Err(format!("could not create temp store file: {last_err}"))
}

/// Why opening the store failed: genuinely absent (callers may
/// start empty) versus present-but-unreadable (fail closed;
/// never treat a dangling symlink, fifo, or permission error
/// as "no store" and then overwrite it).
enum StoreOpenError {
    Absent,
    Other(String),
}

fn open_store_file(path: &Path) -> Result<std::fs::File, StoreOpenError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        check_parent_components(parent).map_err(StoreOpenError::Other)?;
    }
    // Final-component symlink refused by name on every
    // platform (Windows has no O_NOFOLLOW below; the unix
    // no-follow open closes the race after this check).
    if std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(StoreOpenError::Other(format!(
            "store {} is a symlink; refusing to follow it",
            path_label(path)
        )));
    }
    // No-follow/non-blocking: a symlinked store is not read
    // through and a fifo refuses instead of blocking.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        options.custom_flags(flags);
    }
    let file = options.open(path).map_err(|e| {
        // A dangling symlink reports NotFound on some platforms
        // even with O_NOFOLLOW; only a path with no directory
        // entry at all counts as absent.
        if e.kind() == std::io::ErrorKind::NotFound && std::fs::symlink_metadata(path).is_err() {
            StoreOpenError::Absent
        } else {
            StoreOpenError::Other(format!("read {}: {e}", path_label(&path)))
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| StoreOpenError::Other(format!("read {}: {e}", path_label(&path))))?;
    if !meta.is_file() {
        return Err(StoreOpenError::Other(format!(
            "{} is not a regular file",
            path_label(&path)
        )));
    }
    // A group/other-writable store could have been planted or
    // edited by another local user; writer output is 0600.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // Writer output is 0600 and ours: a group/other-
        // readable store leaks bodies, a foreign-owned one
        // was planted. Refuse both instead of loading (and
        // later persisting) crafted state.
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(StoreOpenError::Other(format!(
                "{} is group/other-accessible; refusing",
                path_label(&path)
            )));
        }
        if meta.uid() != effective_uid() {
            return Err(StoreOpenError::Other(format!(
                "{} is owned by another user; refusing",
                path_label(&path)
            )));
        }
    }
    if meta.len() > MAX_STORE_BYTES {
        return Err(StoreOpenError::Other(format!(
            "store {} exceeds {MAX_STORE_BYTES} byte cap",
            path_label(&path)
        )));
    }
    Ok(file)
}

/// True when any directory entry (including a dangling
/// symlink) exists at `path`; `Path::exists` follows links
/// and would call a dangling symlink absent.
pub fn store_entry_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Load if present: `Ok(None)` only for a genuinely absent
/// store. Callers must use this instead of re-statting after
/// a load error, which misread symlinked/unsearchable
/// parents as "absent, start empty" and raced deletions.
pub fn load_if_present(path: &Path) -> Result<Option<Center>, String> {
    match load(path) {
        Ok(center) => Ok(Some(center)),
        Err(_) if store_absent(path) => Ok(None),
        Err(e) => Err(e),
    }
}

fn store_absent(path: &Path) -> bool {
    matches!(open_store_file(path), Err(StoreOpenError::Absent))
}

pub fn load(path: &Path) -> Result<Center, String> {
    use std::io::Read;
    let file = open_store_file(path).map_err(|e| match e {
        StoreOpenError::Absent => format!("read {}: no such file", path_label(&path)),
        StoreOpenError::Other(m) => m,
    })?;
    let mut text = String::new();
    file.take(MAX_STORE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("read {}: {e}", path_label(&path)))?;
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "store {} exceeds {MAX_STORE_BYTES} byte cap",
            path_label(&path)
        ));
    }
    deserialize(&text)
}

/// Content fingerprint of a store file: `(byte_len, FNV-1a)`.
/// Content, not mtime, so a same-mtime/same-length external
/// rewrite is still detected.
pub type StoreFingerprint = (u64, u64);

fn fingerprint_bytes(bytes: &[u8]) -> StoreFingerprint {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (bytes.len() as u64, hash)
}

/// Fingerprint the current store bytes. `Ok(None)` only when
/// the store is genuinely absent; a symlink, fifo, oversized,
/// or unreadable store is an error, never "absent".
pub fn store_fingerprint(path: &Path) -> Result<Option<StoreFingerprint>, String> {
    use std::io::Read;
    let file = match open_store_file(path) {
        Ok(f) => f,
        Err(StoreOpenError::Absent) => return Ok(None),
        Err(StoreOpenError::Other(m)) => return Err(m),
    };
    let mut buf = Vec::new();
    file.take(MAX_STORE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path_label(&path)))?;
    if buf.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "store {} exceeds {MAX_STORE_BYTES} byte cap",
            path_label(&path)
        ));
    }
    Ok(Some(fingerprint_bytes(&buf)))
}

fn stricter_focus(a: FocusMode, b: FocusMode) -> FocusMode {
    match (a, b) {
        (FocusMode::DoNotDisturb, _) | (_, FocusMode::DoNotDisturb) => FocusMode::DoNotDisturb,
        (FocusMode::Focus, _) | (_, FocusMode::Focus) => FocusMode::Focus,
        _ => FocusMode::Off,
    }
}

/// Generic three-way merge of keyed rows. Only-one-side-changed
/// takes that side (including its deletion); delete-vs-modify
/// deletes; both-changed-differently goes to `conflict`.
fn merge_keyed<T: Clone + PartialEq>(
    base: &[T],
    local: &[T],
    disk: &[T],
    key: impl Fn(&T) -> String,
    conflict: impl Fn(&T, &T) -> T,
) -> Vec<T> {
    // Precompute keys once into maps: key() allocates, and
    // rescanning per comparison made merge quadratic with an
    // allocation per step on hand-grown row sets.
    fn index<'a, T>(
        rows: &'a [T],
        key: &impl Fn(&T) -> String,
    ) -> std::collections::HashMap<String, &'a T> {
        let mut map = std::collections::HashMap::new();
        for row in rows {
            map.entry(key(row)).or_insert(row);
        }
        map
    }
    let (base_map, local_map, disk_map) =
        (index(base, &key), index(local, &key), index(disk, &key));
    let mut keys: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for row in disk.iter().chain(local.iter()).chain(base.iter()) {
        let k = key(row);
        if seen.insert(k.clone()) {
            keys.push(k);
        }
    }
    let mut out = Vec::new();
    for k in &keys {
        let (b, l, d) = (
            base_map.get(k).copied(),
            local_map.get(k).copied(),
            disk_map.get(k).copied(),
        );
        let chosen = match (b, l, d) {
            _ if l == d => l.cloned(),
            _ if b == l => d.cloned(),
            _ if b == d => l.cloned(),
            (Some(_), None, Some(_)) | (Some(_), Some(_), None) => None,
            (_, Some(l), Some(d)) => Some(conflict(l, d)),
            _ => None,
        };
        if let Some(row) = chosen {
            out.push(row);
        }
    }
    out
}

/// Three-way merge of two centers that both diverged from
/// `base` (the last state known to be on disk): `local` is
/// this process's center, `disk` is the newer file content.
/// Neither side's additions are dropped. Rules, chosen to fail
/// toward privacy/restriction on true conflicts:
/// - an item/history row deleted on one side stays deleted
///   even if the other side modified it;
/// - both sides adding different rows under the same id (both
///   allocated from the same base) keeps both: the disk row
///   keeps the id it was already published under, the local
///   row is reassigned a free id -- including the cross-kind
///   case (local live item vs disk history row, or mirror),
///   since items and history share one id space;
/// - both sides modifying one live item keeps the newer
///   content (disk on a tie), with read/snooze merged;
/// - permission conflicts merge restrictively (a block on
///   either side wins); focus conflicts take the stricter
///   mode; a schedule enabled on either side stays enabled.
/// Merged counts are capped to the store format (newest /
/// most restrictive rows kept), so the result always saves.
pub fn merge_centers(base: &Center, local: &Center, disk: &Center) -> Center {
    // Live items, with id-collision reassignment deferred
    // until history ids are known (one shared id space).
    // Hash-indexed by id (first row wins, as `find` did):
    // per-id linear rescans made merge quadratic on a full
    // inbox/history, inside the store lock.
    fn by_id<T>(rows: &[T], id: impl Fn(&T) -> u64) -> std::collections::HashMap<u64, &T> {
        let mut map = std::collections::HashMap::new();
        for row in rows {
            map.entry(id(row)).or_insert(row);
        }
        map
    }
    let (base_items, local_items, disk_items) = (
        by_id(base.items(), |n| n.id),
        by_id(local.items(), |n| n.id),
        by_id(disk.items(), |n| n.id),
    );
    let (base_history, local_history, disk_history) = (
        by_id(base.history(), |h| h.id),
        by_id(local.history(), |h| h.id),
        by_id(disk.history(), |h| h.id),
    );
    let mut items: Vec<Notification> = Vec::new();
    let mut reassign_items: Vec<Notification> = Vec::new();
    let mut ids: Vec<u64> = Vec::new();
    let mut seen_ids: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for n in disk.items().iter().chain(local.items()).chain(base.items()) {
        if seen_ids.insert(n.id) {
            ids.push(n.id);
        }
    }
    for id in ids {
        let b = base_items.get(&id).copied();
        let l = local_items.get(&id).copied();
        let d = disk_items.get(&id).copied();
        match (b, l, d) {
            _ if l == d => {
                if let Some(n) = l {
                    items.push(n.clone());
                }
            }
            _ if b == l => {
                if let Some(n) = d {
                    items.push(n.clone());
                }
            }
            _ if b == d => {
                if let Some(n) = l {
                    items.push(n.clone());
                }
            }
            (Some(_), None, Some(_)) | (Some(_), Some(_), None) => {}
            (None, Some(l), Some(d)) => {
                items.push(d.clone());
                reassign_items.push(l.clone());
            }
            (Some(_), Some(l), Some(d)) => {
                let mut chosen = if l.created_unix > d.created_unix {
                    l.clone()
                } else {
                    d.clone()
                };
                // Read/snooze merge regardless of which content
                // won: a newer edit on one side must not
                // un-read or un-snooze what the user already
                // handled on the other (module contract above).
                chosen.read = l.read || d.read;
                chosen.snoozed_until_unix = l.snoozed_until_unix.max(d.snoozed_until_unix);
                items.push(chosen);
            }
            _ => {}
        }
    }
    let mut history: Vec<HistoryEntry> = Vec::new();
    let mut reassign_history: Vec<HistoryEntry> = Vec::new();
    let mut hids: Vec<u64> = Vec::new();
    let mut seen_hids: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for h in disk
        .history()
        .iter()
        .chain(local.history())
        .chain(base.history())
    {
        if seen_hids.insert(h.id) {
            hids.push(h.id);
        }
    }
    for id in hids {
        let b = base_history.get(&id).copied();
        let l = local_history.get(&id).copied();
        let d = disk_history.get(&id).copied();
        match (b, l, d) {
            _ if l == d => {
                if let Some(h) = l {
                    history.push(h.clone());
                }
            }
            _ if b == l => {
                if let Some(h) = d {
                    history.push(h.clone());
                }
            }
            _ if b == d => {
                if let Some(h) = l {
                    history.push(h.clone());
                }
            }
            (Some(_), None, Some(_)) | (Some(_), Some(_), None) => {}
            (None, Some(l), Some(d)) => {
                history.push(d.clone());
                reassign_history.push(l.clone());
            }
            (Some(_), Some(_), Some(d)) => history.push(d.clone()),
            _ => {}
        }
    }
    // Reassign colliding local rows to free ids.
    let mut used: std::collections::HashSet<u64> = items
        .iter()
        .map(|n| n.id)
        .chain(history.iter().map(|h| h.id))
        .collect();
    // Reassigned ids go above every id in play (base/local/
    // disk/digest), never into a live reference's slot: a
    // digest entry for the old id must not end up pointing
    // at the disk row that kept it.
    let mut next_fresh = used
        .iter()
        .copied()
        .chain(base.digest.entries().iter().map(|e| e.notification_id))
        .chain(local.digest.entries().iter().map(|e| e.notification_id))
        .chain(disk.digest.entries().iter().map(|e| e.notification_id))
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let mut fresh_id = || {
        if next_fresh > crate::model::MAX_NOTIFICATION_ID {
            next_fresh = 1;
        }
        while used.contains(&next_fresh) {
            next_fresh = next_fresh.saturating_add(1);
            if next_fresh > crate::model::MAX_NOTIFICATION_ID {
                next_fresh = 1;
            }
        }
        let candidate = next_fresh;
        used.insert(candidate);
        next_fresh = next_fresh.saturating_add(1);
        candidate
    };
    let mut reassigned_old_ids: Vec<u64> = Vec::new();
    for mut n in reassign_items {
        reassigned_old_ids.push(n.id);
        n.id = fresh_id();
        items.push(n);
    }
    for mut h in reassign_history {
        reassigned_old_ids.push(h.id);
        h.id = fresh_id();
        history.push(h);
    }
    // Cross-kind collision: one side added a live item under
    // an id the other side allocated and already closed
    // into history (local posts id 2; disk posts and
    // dismisses id 2). Within-kind reassignment cannot see
    // it, and the merged center would carry the id twice --
    // restore drops the history copy and validate_saveable
    // refuses every save, wedging StoreSync. The disk row
    // keeps the published id; the local row is reassigned.
    // When neither/both rows are disk's (hand-grown input),
    // the live item keeps the id, as in restore.
    let history_id_set: std::collections::HashSet<u64> = history.iter().map(|h| h.id).collect();
    let cross_ids: Vec<u64> = items
        .iter()
        .map(|n| n.id)
        .filter(|id| history_id_set.contains(id))
        .collect();
    // Index first occurrences once (chief0211): each cross
    // id used to rescan items+history up to four times, so a
    // hostile merged store with many cross-kind collisions
    // cost O(cross * (items + history)). Queues per id keep
    // the old find-first semantics exactly, including
    // duplicate ids: the front entry is the one `find`
    // would return, and it leaves the queue only when its
    // id is reassigned (fresh ids never collide with an id
    // still queued: `used` holds every id in play).
    let mut item_queues: std::collections::HashMap<u64, std::collections::VecDeque<usize>> =
        std::collections::HashMap::new();
    for (i, n) in items.iter().enumerate() {
        if history_id_set.contains(&n.id) {
            item_queues.entry(n.id).or_default().push_back(i);
        }
    }
    let mut history_queues: std::collections::HashMap<u64, std::collections::VecDeque<usize>> =
        std::collections::HashMap::new();
    for (i, h) in history.iter().enumerate() {
        if item_queues.contains_key(&h.id) {
            history_queues.entry(h.id).or_default().push_back(i);
        }
    }
    for id in cross_ids {
        let item_idx = item_queues.get(&id).and_then(|q| q.front().copied());
        let history_idx = history_queues.get(&id).and_then(|q| q.front().copied());
        let item_is_disk =
            item_idx.is_some_and(|i| disk_items.get(&id).copied() == Some(&items[i]));
        let history_is_disk =
            history_idx.is_some_and(|i| disk_history.get(&id).copied() == Some(&history[i]));
        if history_is_disk && !item_is_disk {
            if let Some(i) = item_idx {
                if let Some(q) = item_queues.get_mut(&id) {
                    q.pop_front();
                }
                reassigned_old_ids.push(id);
                items[i].id = fresh_id();
            }
        } else if let Some(i) = history_idx {
            if let Some(q) = history_queues.get_mut(&id) {
                q.pop_front();
            }
            history[i].id = fresh_id();
        }
    }
    items.sort_by(|a, b| {
        b.created_unix
            .cmp(&a.created_unix)
            .then_with(|| b.id.cmp(&a.id))
    });
    if items.len() > DEFAULT_MAX_ITEMS {
        let mut kept: Vec<Notification> = Vec::new();
        for n in items.iter().filter(|n| n.urgency == Urgency::Critical) {
            if kept.len() >= DEFAULT_MAX_ITEMS {
                break;
            }
            kept.push(n.clone());
        }
        for n in items.iter().filter(|n| n.urgency != Urgency::Critical) {
            if kept.len() >= DEFAULT_MAX_ITEMS {
                break;
            }
            kept.push(n.clone());
        }
        kept.sort_by(|a, b| {
            b.created_unix
                .cmp(&a.created_unix)
                .then_with(|| b.id.cmp(&a.id))
        });
        items = kept;
    }
    history.sort_by(|a, b| {
        b.closed_unix
            .cmp(&a.closed_unix)
            .then_with(|| b.id.cmp(&a.id))
    });
    if history.len() > DEFAULT_MAX_HISTORY {
        let mut kept: Vec<HistoryEntry> = Vec::new();
        for h in history.iter().filter(|h| h.urgency == Urgency::Critical) {
            if kept.len() >= DEFAULT_MAX_HISTORY {
                break;
            }
            kept.push(h.clone());
        }
        for h in history.iter().filter(|h| h.urgency != Urgency::Critical) {
            if kept.len() >= DEFAULT_MAX_HISTORY {
                break;
            }
            kept.push(h.clone());
        }
        kept.sort_by(|a, b| {
            b.closed_unix
                .cmp(&a.closed_unix)
                .then_with(|| b.id.cmp(&a.id))
        });
        history = kept;
    }

    let mut permissions = merge_keyed(
        &base.permissions,
        &local.permissions,
        &disk.permissions,
        |p| p.app_id.to_lowercase(),
        |l, d| AppPermission {
            app_id: d.app_id.clone(),
            app_name: d.app_name.clone(),
            allowed: l.allowed && d.allowed,
            banners: l.banners && d.banners,
            allow_in_focus: l.allow_in_focus && d.allow_in_focus,
            keep_history: l.keep_history && d.keep_history,
            // An opt-out on either side wins a true conflict:
            // a merge must never re-include an app's titles
            // in a summary the user opted it out of.
            digest: l.digest && d.digest,
            // Sound off on either side wins a true conflict:
            // a merge must never un-silence an app.
            sound: l.sound && d.sound,
        },
    );
    if permissions.len() > MAX_PERMISSIONS {
        // Keep the most restrictive rows: dropping a blocked
        // row would silently unblock that app.
        permissions.sort_by_key(|p| {
            (
                p.allowed,
                p.banners,
                p.allow_in_focus,
                p.keep_history,
                p.digest,
                p.sound,
            )
        });
        permissions.truncate(MAX_PERMISSIONS);
    }
    permissions.sort_by(|a, b| {
        a.app_name
            .cmp(&b.app_name)
            .then_with(|| a.app_id.cmp(&b.app_id))
    });

    let focus = if local.focus == disk.focus || base.focus == disk.focus {
        local.focus
    } else if base.focus == local.focus {
        disk.focus
    } else {
        stricter_focus(local.focus, disk.focus)
    };
    let quiet = if local.quiet_hours == disk.quiet_hours || base.quiet_hours == disk.quiet_hours {
        local.quiet_hours
    } else if base.quiet_hours == local.quiet_hours {
        disk.quiet_hours
    } else if local.quiet_hours.enabled != disk.quiet_hours.enabled {
        // One side turned quiet hours on, the other changed
        // the window: the enabled side wins.
        if local.quiet_hours.enabled {
            local.quiet_hours
        } else {
            disk.quiet_hours
        }
    } else {
        disk.quiet_hours
    };
    // Different windows under one name keep both: rename
    // the disk row before keying so merge cannot invent a
    // Franken-schedule covering neither window fully.
    let disk_schedules: Vec<FocusSchedule> = disk
        .schedules
        .schedules()
        .iter()
        .map(|d| {
            let mut d = d.clone();
            if local.schedules.schedules().iter().any(|l| {
                crate::schedule::schedule_name_key(&l.name)
                    == crate::schedule::schedule_name_key(&d.name)
                    && (l.days != d.days || l.start_min != d.start_min || l.end_min != d.end_min)
            }) {
                // Rename to a suffix unused on either side:
                // landing on a genuine local "Work (2)" would
                // merge distinct windows and drop one.
                for n in 2..=99 {
                    let suffix = format!(" ({n})");
                    let base_name: String = d
                        .name
                        .chars()
                        .take(60usize.saturating_sub(suffix.len()))
                        .collect();
                    let candidate = format!("{base_name}{suffix}");
                    let key = crate::schedule::schedule_name_key(&candidate);
                    let taken = local
                        .schedules
                        .schedules()
                        .iter()
                        .chain(disk.schedules.schedules().iter())
                        .any(|s| crate::schedule::schedule_name_key(&s.name) == key);
                    if !taken {
                        d.name = candidate;
                        break;
                    }
                }
            }
            d
        })
        .collect();
    let schedules = merge_keyed(
        base.schedules.schedules(),
        local.schedules.schedules(),
        &disk_schedules,
        |s| crate::schedule::schedule_name_key(&s.name),
        |l, d| {
            let mut chosen = d.clone();
            chosen.enabled = l.enabled || d.enabled;
            chosen.mode = stricter_focus(l.mode, d.mode);
            if chosen.mode == FocusMode::Off {
                chosen.mode = d.mode;
            }
            chosen
        },
    );

    // Truncation keeps the most restrictive schedules:
    // enabled first, DND before Focus, so a merged enabled
    // DND window is never the one dropped past the cap.
    let mut schedules = schedules;
    schedules.sort_by(|a, b| {
        b.enabled
            .cmp(&a.enabled)
            .then_with(|| {
                let rank = |m: FocusMode| match m {
                    FocusMode::DoNotDisturb => 0,
                    FocusMode::Focus => 1,
                    FocusMode::Off => 2,
                };
                rank(a.mode).cmp(&rank(b.mode))
            })
            .then_with(|| a.name.cmp(&b.name))
    });
    let mut merged = local.clone();
    merged.restore(items, history, permissions, focus, quiet);
    let mut set = ScheduleSet::new();
    for schedule in schedules.into_iter().take(16) {
        let _ = set.add(schedule);
    }
    merged.schedules = set;
    merged.digest = merge_digest(&base.digest, &local.digest, &disk.digest);
    // Batched: digest.remove rescans the entry list per id.
    merged
        .digest
        .remove_ids(&reassigned_old_ids.iter().copied().collect());
    merged.prune_digest_to_live();
    merged
}

/// A shared store held by a long-lived process. Tracks the
/// last on-disk state (`base`) and its fingerprint so external
/// writes are merged in instead of clobbered, and corrupt
/// newer state fails closed instead of being overwritten.
pub struct StoreSync {
    path: PathBuf,
    base: Center,
    fingerprint: Option<StoreFingerprint>,
}

impl StoreSync {
    /// Open the store: absent starts empty, present-but-
    /// unreadable/corrupt is an error (never silently empty).
    pub fn open(path: &Path) -> Result<(Center, StoreSync), String> {
        // Consistent fingerprint+load pair: no cooperating
        // writer renames the store between the two reads.
        let _lock = acquire_store_lock(path)?;
        for _ in 0..3 {
            let fingerprint = store_fingerprint(path)?;
            let center = match fingerprint {
                None => Center::default(),
                Some(_) => load(path)?,
            };
            if store_fingerprint(path)? == fingerprint {
                let sync = StoreSync {
                    path: path.to_path_buf(),
                    base: center.clone(),
                    fingerprint,
                };
                return Ok((center, sync));
            }
        }
        Err("notification store kept changing while opening; retry".into())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// If the file changed since the last sync, three-way
    /// merge the newer disk state into `local` (preserving
    /// unsaved local edits) and return true. On unreadable or
    /// corrupt newer state, returns an error and leaves both
    /// `local` and the sync state untouched, so the caller
    /// must not save and can retry on the next cycle.
    pub fn reload_if_changed(&mut self, local: &mut Center) -> Result<bool, String> {
        let _lock = acquire_store_lock(&self.path)?;
        self.reload_if_changed_locked(local)
    }

    /// [`StoreSync::reload_if_changed`] with the lock held.
    fn reload_if_changed_locked(&mut self, local: &mut Center) -> Result<bool, String> {
        let fingerprint = store_fingerprint(&self.path)?;
        if fingerprint == self.fingerprint {
            return Ok(false);
        }
        let disk = match fingerprint {
            None => Center::default(),
            Some(_) => load(&self.path)?,
        };
        if store_fingerprint(&self.path)? != fingerprint {
            return Err("notification store changed while reloading; retry".into());
        }
        *local = merge_centers(&self.base, local, &disk);
        self.base = disk;
        self.fingerprint = fingerprint;
        Ok(true)
    }

    /// Merge any newer disk state, then save. Refuses (leaving
    /// the file untouched) when the newer state is unreadable
    /// or corrupt, or when the file keeps changing under us.
    pub fn save(&mut self, local: &mut Center) -> Result<(), String> {
        // One lock hold across merge + fingerprint re-check +
        // rename: the check-to-rename window a racing writer
        // used to slip through no longer exists for cooperating
        // writers. The retry loop remains as defence against
        // non-cooperating writers (old binary, hand edit).
        let _lock = acquire_store_lock(&self.path)?;
        for attempt in 0..3 {
            match self.reload_if_changed_locked(local) {
                Ok(_) => {}
                Err(e) if attempt < 2 && e.contains("changed while reloading") => {
                    continue;
                }
                Err(e) => return Err(e),
            }
            if store_fingerprint(&self.path)? != self.fingerprint {
                continue; // raced an external writer; merge again
            }
            save_locked(local, &self.path)?;
            let text = serialize(local);
            self.fingerprint = Some(fingerprint_bytes(text.as_bytes()));
            // Base is what actually landed on disk, not the
            // local center: transient items and serialize-
            // sanitized fields are absent from the file, and
            // keeping them in base made the next external
            // write look like a deletion of live-only items.
            self.base = deserialize(&text).unwrap_or_else(|_| local.clone());
            return Ok(());
        }
        Err("notification store kept changing under concurrent writers; retry".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{seed_demo, NewNotification, Urgency};

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn chief0041_history_off_contains_semantics() {
        let empty: std::collections::HashSet<String> = std::collections::HashSet::new();
        assert!(!history_off_contains(&empty, "Mail"));
        let off: std::collections::HashSet<String> = ["mail".to_string()].into_iter().collect();
        assert!(history_off_contains(&off, "MAIL"));
        assert!(history_off_contains(&off, "mail"));
        assert!(!history_off_contains(&off, "chat"));
    }

    #[test]
    fn roundtrip_demo_center() {
        let mut c = Center::default();
        seed_demo(&mut c, NOW);
        c.focus = FocusMode::Focus;
        c.quiet_hours.enabled = true;
        let text = serialize(&c);
        let back = deserialize(&text).unwrap();
        assert_eq!(back.items().len(), c.items().len());
        assert_eq!(back.history().len(), c.history().len());
        assert_eq!(back.focus, FocusMode::Focus);
        assert!(back.quiet_hours.enabled);
        assert_eq!(back.items()[0].title, c.items()[0].title);
        assert_eq!(
            back.permission("crabby-calendar").map(|p| p.allow_in_focus),
            Some(true)
        );
        let with_actions = back
            .items()
            .iter()
            .find(|n| n.app_id == "crabby-security")
            .unwrap();
        assert_eq!(with_actions.urgency, Urgency::Critical);
        assert_eq!(with_actions.actions.len(), 2);
    }

    #[test]
    fn snoozing_old_item_still_saves_and_roundtrips() {
        // Regression: snooze cap is a duration from the
        // snooze action, not created+7d. Snoozing an item
        // older than 7 days used to wedge every store save
        // (validate_saveable refused the deadline load
        // would have altered).
        let dir =
            std::env::temp_dir().join(format!("crabby-notify-oldsnooze-{}", std::process::id()));
        let store = dir.join("notifications.crabby");
        let mut c = Center::default();
        let mut new = NewNotification::new("mail", "Mail", "Old", "b");
        new.expires_in_secs = Some(0); // never expires
        let id = c.post(new, NOW - 30 * 24 * 3600).unwrap().id.unwrap();
        let until = c.snooze(id, 60, NOW).unwrap();
        assert_eq!(until, NOW + 3600);
        save(&c, &store).unwrap();
        let back = load(&store).unwrap();
        assert_eq!(back.items()[0].snoozed_until_unix, Some(until));
        // And a second save of the loaded center works too.
        save(&back, &store).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn schedules_roundtrip_and_bad_rows_skipped() {
        let mut c = Center::default();
        c.schedules
            .add(crate::schedule::FocusSchedule::work_focus())
            .unwrap();
        let mut night = crate::schedule::FocusSchedule::weeknight_dnd();
        night.enabled = false;
        c.schedules.add(night).unwrap();
        let back = deserialize(&serialize(&c)).unwrap();
        assert_eq!(back.schedules.schedules(), c.schedules.schedules());
        assert!(!back.schedules.schedules()[1].enabled);
        // Hand-edited garbage rows are skipped; the valid one loads.
        let text = format!(
            "{HEADER}\nfocus\toff\t1320\t420\t0\nschedule\tBad\toff\tmon\t60\t120\t1\n\
             schedule\tBad2\tfocus\tfunday\t60\t120\t1\n\
             schedule\tBad3\tfocus\tmon\t120\t120\t1\n\
             schedule\tGood\tdnd\tmon,tue,wed,thu,fri\t1320\t420\t1\n\
             schedule\tgood\tdnd\tmon,tue,wed,thu,fri\t1320\t420\t1\n"
        );
        let back = deserialize(&text).unwrap();
        assert_eq!(back.schedules.len(), 1);
        assert_eq!(back.schedules.schedules()[0].name, "Good");
        // A pre-schedule store (no schedule lines) still loads.
        let old = format!("{HEADER}\nfocus\toff\t1320\t420\t0\n");
        assert!(deserialize(&old).unwrap().schedules.is_empty());
    }

    #[test]
    fn escapes_tabs_and_newlines() {
        let mut c = Center::default();
        c.post(
            NewNotification::new("mail", "Mail", "a\tb", "line1\nline2 \\ end"),
            NOW,
        )
        .unwrap();
        let back = deserialize(&serialize(&c)).unwrap();
        // Titles are single-line: tab sanitised to a space.
        assert_eq!(back.items()[0].title, "a b");
        assert_eq!(back.items()[0].body, "line1\nline2 \\ end");
    }

    #[test]
    fn bad_header_rejected_malformed_lines_skipped() {
        assert!(deserialize("hello\n").is_err());
        let text = format!("{HEADER}\ngarbage line\nfocus\tdnd\t1320\t420\t1\nitem\tbroken\n");
        let c = deserialize(&text).unwrap();
        assert_eq!(c.focus, FocusMode::DoNotDisturb);
        assert!(c.items().is_empty());
    }
    #[test]
    fn hostile_store_fields_are_bounded_and_deduped() {
        let big = "x".repeat(5_000);
        let text = format!(
            "{HEADER}\nfocus\toff\t1320\t420\t0\n\
             app\tmail\tMail\t0\t1\t0\t1\n\
             app\tmail\tMail Again\t1\t1\t1\t1\n\
             app\t\tNo Id\t1\t1\t1\t1\n\
             item\t0\tapp\tApp\tZero id\tbody\t1\t\t\t\t{NOW}\t\t0\t\tlocal\n\
             item\t4294967296\tapp\tApp\tHuge id\tbody\t1\t\t\t\t{NOW}\t\t0\t\tlocal\n\
             item\t7\tapp\tApp\t{big}\t{big}\t2\t\t\t\t-999999999999\t999999999999\t0\t\tlocal\n\
             hist\t8\tapp\tApp\tOld\t{big}\t1\t-5\t999999999999\taction:{big}\tlocal\n"
        );
        let c = deserialize(&text).unwrap();
        // First permission row wins; blocked stays blocked.
        assert_eq!(c.permissions.len(), 1);
        assert!(!c.permission("mail").unwrap().allowed);
        assert_eq!(c.items().len(), 1);
        assert!(c.items()[0].title.chars().count() <= MAX_TITLE_CHARS);
        assert!(c.items()[0].body.chars().count() <= MAX_BODY_CHARS);
        assert_eq!(c.items()[0].created_unix, 0);
        assert_eq!(c.items()[0].expires_unix, Some(365 * 24 * 3600));
        assert_eq!(c.history().len(), 1);
        assert!(c.history()[0].reason.label().chars().count() <= 80);
        // Oversized whole-text input is refused outright.
        assert!(deserialize(&format!("{HEADER}\n{}", "y".repeat(5 * 1024 * 1024))).is_err());
    }

    #[test]
    fn truncation_and_mutation_sweep_never_panics() {
        let mut c = Center::default();
        seed_demo(&mut c, NOW);
        let text = serialize(&c);
        // Every truncation point on a char boundary.
        for end in (0..text.len()).step_by(37) {
            if text.is_char_boundary(end) {
                let _ = deserialize(&text[..end]);
            }
        }
        // Deterministic single-byte mutations across the file.
        let bytes = text.as_bytes();
        for i in (0..bytes.len()).step_by(53) {
            for replacement in [b'\t', b'\\', b'9', 0x7f] {
                let mut mutated = bytes.to_vec();
                mutated[i] = replacement;
                if let Ok(s) = std::str::from_utf8(&mutated) {
                    if let Ok(back) = deserialize(s) {
                        assert!(back.items().len() <= DEFAULT_MAX_ITEMS);
                        assert!(back.history().len() <= DEFAULT_MAX_HISTORY);
                        assert!(back.permissions.len() <= MAX_PERMISSIONS);
                    }
                }
            }
        }
    }

    #[test]
    fn depth_duplicate_focus_unknown_source_and_symlinks_fail_closed() {
        // Later duplicate focus line must not turn DND off.
        let text = format!("{HEADER}\nfocus\tdnd\t1320\t420\t1\nfocus\toff\t1320\t420\t0\n");
        assert_eq!(deserialize(&text).unwrap().focus, FocusMode::DoNotDisturb);
        // Unknown source provenance is dropped, never relabelled Local;
        // empty history rows are dropped too.
        let text = format!("{HEADER}\nfocus\toff\t1320\t420\t0\nitem\t1\tapp\tApp\tHi\tbody\t9\t\t\t\t{NOW}\t\t0\t\tevil-source\nhist\t2\t\t\t\tbody\t1\t{NOW}\t{NOW}\tdismissed\tlocal\nhist\t2\tapp\tApp\tOld\tbody\t1\t{NOW}\t{NOW}\tdismissed\tlocal\nhist\t2\tapp\tApp\tDup\tbody\t1\t{NOW}\t{NOW}\tdismissed\tlocal\n");
        let c = deserialize(&text).unwrap();
        assert!(c.items().is_empty(), "{:?}", c.items());
        assert_eq!(c.history().len(), 1);
        #[cfg(unix)]
        {
            let dir =
                std::env::temp_dir().join(format!("crabby-notify-depth-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("real")).unwrap();
            let store = dir.join("real/notifications.crabby");
            save(&Center::default(), &store).unwrap();
            let link = dir.join("link.crabby");
            std::os::unix::fs::symlink(&store, &link).unwrap();
            assert!(
                load(&link).is_err(),
                "symlinked store must not be read through"
            );
            std::os::unix::fs::symlink(dir.join("real"), dir.join("linkdir")).unwrap();
            assert!(save(&Center::default(), &dir.join("linkdir/other.crabby")).is_err());
            assert!(!dir.join("real/other.crabby").exists());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn depth_action_separators_roundtrip_and_save_refuses_truncation() {
        let mut c = Center::default();
        c.post(
            NewNotification::new("mail", "Mail", "Hi", "b").action("a,b", "x=y,z=w"),
            NOW,
        )
        .unwrap();
        let back = deserialize(&serialize(&c)).unwrap();
        assert_eq!(back.items()[0].actions.len(), 1);
        assert_eq!(back.items()[0].actions[0].id, "a,b");
        assert_eq!(back.items()[0].actions[0].label, "x=y,z=w");
        // Oversized center: save refuses instead of silently truncating.
        let mut big = Center::default();
        big.max_items = 10_000;
        for i in 0..(DEFAULT_MAX_ITEMS + 1) {
            big.post(
                NewNotification::new("mail", "Mail", format!("n{i}"), ""),
                NOW,
            )
            .unwrap();
        }
        let dir = std::env::temp_dir().join(format!("crabby-notify-trunc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("notifications.crabby");
        std::fs::write(&store, "keep").unwrap();
        assert!(save(&big, &store).is_err());
        assert_eq!(std::fs::read_to_string(&store).unwrap(), "keep");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_caps_counts_and_text_and_save_is_0600() {
        let mut text = format!("{HEADER}\nfocus\toff\t1320\t420\t0\n");
        for i in 0..(DEFAULT_MAX_ITEMS + 50) {
            text.push_str(&format!(
                "item\t{}\tapp\tApp\t{}\tbody\t1\t\t\t\t{NOW}\t\t0\t\tlocal\n",
                i + 1,
                "t".repeat(500)
            ));
        }
        let c = deserialize(&text).unwrap();
        assert_eq!(c.items().len(), DEFAULT_MAX_ITEMS);
        assert!(c.items()[0].title.chars().count() <= MAX_TITLE_CHARS);

        let dir =
            std::env::temp_dir().join(format!("crabby-notify-persist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("notifications.crabby");
        // Pre-planted predictable temp symlink must not be followed.
        #[cfg(unix)]
        {
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, "keep").unwrap();
            let _ = std::os::unix::fs::symlink(&victim, store.with_extension("tmp"));
            save(&c, &store).unwrap();
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&store).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        #[cfg(not(unix))]
        save(&c, &store).unwrap();
        assert_eq!(load(&store).unwrap().items().len(), DEFAULT_MAX_ITEMS);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[test]
    fn depth_store_sync_merges_external_writes_and_fails_closed_on_corrupt() {
        let dir = std::env::temp_dir().join(format!("crabby-notify-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("notifications.crabby");
        // Server/GUI opens first and holds its center.
        let (mut local, mut sync) = StoreSync::open(&store).unwrap();
        local
            .post(NewNotification::new("mail", "Mail", "Local", "b"), NOW)
            .unwrap();
        sync.save(&mut local).unwrap();
        // External writer (--post/GUI) adds one and blocks an app.
        let mut external = load(&store).unwrap();
        external
            .post(NewNotification::new("cal", "Cal", "External", "b"), NOW + 1)
            .unwrap();
        external.permission_mut("spam", "Spam").allowed = false;
        save(&external, &store).unwrap();
        // Unsaved local edit, then save: neither side is lost.
        assert!(local.mark_read(1));
        local.focus = FocusMode::Focus;
        sync.save(&mut local).unwrap();
        let on_disk = load(&store).unwrap();
        assert_eq!(on_disk.items().len(), 2, "external post not clobbered");
        assert!(on_disk.items().iter().any(|n| n.title == "External"));
        assert!(on_disk.get(1).unwrap().read, "local edit kept");
        assert_eq!(on_disk.focus, FocusMode::Focus);
        assert!(!on_disk.permission("spam").unwrap().allowed);
        // Reload path: external dismissal merges, local focus stays.
        let mut external = load(&store).unwrap();
        assert!(external.dismiss(2, NOW + 2));
        save(&external, &store).unwrap();
        assert!(sync.reload_if_changed(&mut local).unwrap());
        assert!(local.get(2).is_none(), "external dismissal merged");
        assert_eq!(local.focus, FocusMode::Focus);
        assert!(!sync.reload_if_changed(&mut local).unwrap());
        // Corrupt newer state: save and reload both fail closed,
        // file and local state untouched.
        std::fs::write(&store, "corrupt").unwrap();
        let before = local.items().len();
        assert!(sync.save(&mut local).is_err());
        assert!(sync.reload_if_changed(&mut local).is_err());
        assert_eq!(local.items().len(), before);
        assert_eq!(std::fs::read_to_string(&store).unwrap(), "corrupt");
        // Repair with the pre-corruption state: sync recovers.
        save(&on_disk, &store).unwrap();
        assert!(sync.reload_if_changed(&mut local).unwrap());
        sync.save(&mut local).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn depth_merge_id_collision_keeps_both_and_deletion_wins() {
        let mut base = Center::default();
        base.post(NewNotification::new("mail", "Mail", "Base", "b"), NOW)
            .unwrap();
        // Both sides allocate id 2 for different notifications.
        let mut local = base.clone();
        local
            .post(
                NewNotification::new("mail", "Mail", "Local two", "b"),
                NOW + 1,
            )
            .unwrap();
        let mut disk = base.clone();
        disk.post(NewNotification::new("cal", "Cal", "Disk two", "b"), NOW + 1)
            .unwrap();
        // Local dismisses base item; disk marks it read.
        assert!(local.dismiss(1, NOW + 2));
        assert!(disk.mark_read(1));
        let merged = merge_centers(&base, &local, &disk);
        let titles: Vec<&str> = merged.items().iter().map(|n| n.title.as_str()).collect();
        assert!(titles.contains(&"Local two"), "{titles:?}");
        assert!(titles.contains(&"Disk two"), "{titles:?}");
        assert!(!titles.contains(&"Base"), "deletion wins: {titles:?}");
        let ids: std::collections::HashSet<u64> = merged.items().iter().map(|n| n.id).collect();
        assert_eq!(ids.len(), merged.items().len(), "ids unique after merge");
        assert_eq!(
            merged.get(2).unwrap().title,
            "Disk two",
            "disk keeps its id"
        );
        assert!(
            merged.history().iter().any(|h| h.title == "Base"),
            "dismissal history merged"
        );
        // Permission conflict: block on either side wins.
        let mut l2 = base.clone();
        l2.permission_mut("spam", "Spam").allowed = true;
        let mut d2 = base.clone();
        d2.permission_mut("spam", "Spam").allowed = false;
        let merged = merge_centers(&base, &l2, &d2);
        assert!(!merged.permission("spam").unwrap().allowed);
        // Focus conflict: stricter wins.
        let mut l3 = base.clone();
        l3.focus = FocusMode::Focus;
        let mut d3 = base.clone();
        d3.focus = FocusMode::DoNotDisturb;
        assert_eq!(
            merge_centers(&base, &l3, &d3).focus,
            FocusMode::DoNotDisturb
        );
        // Dangling symlink is present-but-unreadable, not absent.
        #[cfg(unix)]
        {
            let dir =
                std::env::temp_dir().join(format!("crabby-notify-dangle-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let link = dir.join("notifications.crabby");
            std::os::unix::fs::symlink(dir.join("missing-target"), &link).unwrap();
            assert!(store_entry_exists(&link));
            assert!(store_fingerprint(&link).is_err());
            assert!(StoreSync::open(&link).is_err());
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "link itself untouched"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    #[test]
    fn depth_store_lock_excludes_writers_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!("crabby-notify-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("notifications.crabby");
        save(&Center::default(), &store).unwrap();
        assert!(
            store_lock_path(&store).exists(),
            "lock file created beside store"
        );
        // While the lock is held, a second acquisition times
        // out fail-closed instead of writing through.
        let held = acquire_store_lock(&store).unwrap();
        let err = acquire_store_lock_with_timeout(&store, std::time::Duration::from_millis(50))
            .err()
            .expect("second lock acquisition must fail while held");
        assert!(err.contains("locked by another writer"), "{err}");
        drop(held);
        // Released on drop: the next writer proceeds.
        let _again =
            acquire_store_lock_with_timeout(&store, std::time::Duration::from_millis(50)).unwrap();
        drop(_again);
        #[cfg(unix)]
        {
            // A planted symlink at the lock path is refused,
            // never followed onto its target.
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, "keep").unwrap();
            std::fs::remove_file(store_lock_path(&store)).unwrap();
            std::os::unix::fs::symlink(&victim, store_lock_path(&store)).unwrap();
            assert!(acquire_store_lock(&store).is_err());
            assert!(
                save(&Center::default(), &store).is_err(),
                "save fails closed"
            );
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
            std::fs::remove_file(store_lock_path(&store)).unwrap();
            // Lock file itself is 0600.
            let _lock = acquire_store_lock(&store).unwrap();
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(store_lock_path(&store))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn depth_concurrent_posters_and_sync_writers_lose_nothing() {
        // The former check-to-rename race: many writers doing
        // load-modify-save at once must all land, because the
        // lock is held across the whole sequence.
        let dir = std::env::temp_dir().join(format!("crabby-notify-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("notifications.crabby");
        save(&Center::default(), &store).unwrap();
        let mut handles = Vec::new();
        for i in 0..8 {
            let store = store.clone();
            handles.push(std::thread::spawn(move || {
                crate::post::post_to_store(
                    &store,
                    NewNotification::new(
                        format!("app{i}"),
                        format!("App {i}"),
                        format!("Post {i}"),
                        "b",
                    ),
                    NOW + i,
                )
                .unwrap()
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let center = load(&store).unwrap();
        assert_eq!(center.items().len(), 8, "every concurrent post landed");
        for i in 0..8 {
            assert!(
                center
                    .items()
                    .iter()
                    .any(|n| n.title == format!("Post {i}")),
                "post {i} lost"
            );
        }
        // A StoreSync holder racing posters merges instead of
        // clobbering, and its own edit survives too.
        let (mut local, mut sync) = StoreSync::open(&store).unwrap();
        let poster_store = store.clone();
        let poster = std::thread::spawn(move || {
            crate::post::post_to_store(
                &poster_store,
                NewNotification::new("late", "Late", "Late post", "b"),
                NOW + 100,
            )
            .unwrap()
        });
        local.focus = FocusMode::Focus;
        sync.save(&mut local).unwrap();
        poster.join().unwrap();
        // One more sync save merges the poster in if it landed
        // after ours; either way nothing is lost.
        sync.save(&mut local).unwrap();
        let center = load(&store).unwrap();
        assert_eq!(center.items().len(), 9);
        assert!(center.items().iter().any(|n| n.title == "Late post"));
        assert_eq!(center.focus, FocusMode::Focus);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof25_deserialize_rejects_forged_history_and_cross_id() {
        // item: id app name title body urg cat group actions created expires read snoozed source
        // hist: id app name title body urg created closed reason source
        let text = format!(
            "{HEADER}\nfocus\toff\t1320\t420\t0\n\
             item\t1\tmail\tMail\tLive\tbody\t1\t\t\t\t1000\t\t0\t\tlocal\n\
             item\t9\tmail\t\tNo App Name\tbody\t1\t\t\t\t1000\t\t0\t\tlocal\n\
             hist\t1\tmail\tMail\tLive Copy\tbody\t1\t900\t1000\tdismissed\tlocal\n\
             hist\t2\tmail\tMail\tForged\tbody\t1\t900\t1000\twhatever\tlocal\n\
             hist\t3\tmail\tMail\tEmpty Action\tbody\t1\t900\t1000\taction:\tlocal\n\
             hist\t4\tmail\tMail\tBackwards\tbody\t1\t1000\t900\tdismissed\tlocal\n\
             hist\t5\tmail\t\tNo App Name\tbody\t1\t900\t1000\tdismissed\tlocal\n\
             hist\t6\tmail\tMail\tReal\tbody\t1\t900\t1000\texpired\tlocal\n"
        );
        let c = deserialize(&text).unwrap();
        assert_eq!(c.items().len(), 1, "items: {:?}", c.items());
        assert_eq!(c.history().len(), 1, "history: {:?}", c.history());
        assert_eq!(c.history()[0].id, 6);
    }

    #[test]
    fn proof25_merge_both_modified_keeps_read_and_snooze() {
        let item = |title: &str, created: i64, read: bool, snoozed: Option<i64>| Notification {
            id: 1,
            app_id: "mail".into(),
            app_name: "Mail".into(),
            title: title.into(),
            body: "b".into(),
            urgency: Urgency::Normal,
            category: None,
            group_key: None,
            actions: Vec::new(),
            created_unix: created,
            expires_unix: None,
            read,
            snoozed_until_unix: snoozed,
            source: Source::Local,
            transient: false,
            sound_name: None,
            sound: SoundDecision::Silent("test".into()),
        };
        let center = |n: Notification| {
            let mut c = Center::default();
            c.restore(
                vec![n],
                Vec::new(),
                Vec::new(),
                FocusMode::Off,
                QuietHours::default(),
            );
            c
        };
        let base = center(item("Base", 100, false, None));
        let local = center(item("Local", 200, true, Some(9_999)));
        let disk = center(item("Disk", 300, false, None));
        let merged = merge_centers(&base, &local, &disk);
        assert_eq!(merged.items()[0].title, "Disk");
        assert!(merged.items()[0].read, "read state must merge");
        assert_eq!(merged.items()[0].snoozed_until_unix, Some(9_999));
    }

    #[test]
    fn proof35_strict_escapes_and_canonical_numerics() {
        // Only escapes esc() emits (\\ \t \n \r \, \=) decode; a
        // foreign escape must not rewrite an identity (ma\qil
        // becoming the blocked/allowed "mail" row), and numeric
        // fields are canonical decimal (no +/leading zeros).
        let text = format!(
            "{HEADER}\n\
             focus\tDND\t01320\t420\t1\n\
             focus\tfocus\t1320\t420\t1\n\
             schedule\tNi\\qght\tdnd\tmon\t1320\t420\t1\n\
             schedule\tNight\tdnd\tmon\t1320\t420\t1\n\
             app\tma\\qil\tMail\t0\t0\t0\t0\n\
             app\tmail\tMail\t1\t1\t0\t1\n\
             item\t1\tma\\qil\tMail\tHi\tb\t1\t\t\t\t1000\t\t0\t\tlocal\n\
             item\t2\tmail\tMail\tA\\,B\\=C\\\\D\tb\t1\t\t\topen=Open\t1000\t\t0\t\tlocal\n\
             item\t+3\tmail\tMail\tPlus\tb\t1\t\t\t\t1000\t\t0\t\tlocal\n\
             item\t004\tmail\tMail\tZeros\tb\t1\t\t\t\t1000\t\t0\t\tlocal\n\
             item\t5\tmail\tMail\tUrg\tb\t02\t\t\t\t1000\t\t0\t\tlocal\n\
             item\t6\tmail\tMail\tTs\tb\t1\t\t\t\t+1000\t\t0\t\tlocal\n\
             item\t7\tmail\tMail\tTrail\\\tb\t1\t\t\t\t1000\t\t0\t\tlocal\n\
             item\t8\tmail\tMail\tCat\tb\t1\tca\\qtegory\t\t\t1000\t\t0\t\tlocal\n\
             hist\t9\tmail\tMail\tH\tb\t1\t900\t1000\taction:op\\qen\tlocal\n\
             hist\t10\tmail\tMail\tH2\tb\t1\t900\t1000\texpired\tlocal\n"
        );
        let c = deserialize(&text).unwrap();
        assert_eq!(c.focus, FocusMode::Focus, "non-canonical focus row skipped");
        assert_eq!(c.schedules.len(), 1);
        assert_eq!(c.permissions.len(), 1);
        assert!(c.permission("mail").unwrap().allowed);
        assert_eq!(c.items().len(), 1, "items: {:?}", c.items());
        assert_eq!(c.items()[0].id, 2);
        assert_eq!(c.items()[0].title, "A,B=C\\D");
        assert_eq!(c.history().len(), 1);
        assert_eq!(c.history()[0].id, 10);
    }

    #[test]
    fn proof53_persist_coherence() {
        // expires before created, duplicate action ids, empty
        // app_name permission, duplicate schedule days.
        let text = concat!(
            "crabby-notifications 1\n",
            "focus\toff\t1320\t420\t0\n",
            "schedule\tWork\tfocus\tmon,mon\t540\t1020\t1\n",
            "schedule\tNight\tdnd\tmon,tue\t1320\t420\t1\n",
            "app\tmail\t\t1\t1\t0\t1\n",
            "app\tchat\tChat\t1\t1\t0\t1\n",
            "item\t1\tmail\tMail\tOld\tb\t1\t\t\topen=Open,open=Again\t1000\t900\t0\t\tlocal\n",
            "item\t2\tmail\tMail\tLive\tb\t1\t\t\topen=Open,close=Close\t1000\t2000\t0\t\tlocal\n",
        );
        let c = deserialize(text).unwrap();
        assert_eq!(c.schedules.len(), 1, "duplicate-days row must be skipped");
        assert_eq!(c.permissions.len(), 1, "empty app_name row skipped");
        assert_eq!(
            c.items().len(),
            1,
            "expires<created dropped: {:?}",
            c.items()
        );
        assert_eq!(c.items()[0].id, 2);
        assert_eq!(c.items()[0].actions.len(), 2, "unique actions kept whole");
        assert_eq!(c.items()[0].actions[0].label, "Open");
    }
}

#[cfg(test)]
mod proof141_tests {
    use super::*;
    const NOW: i64 = 1_797_372_330;
    fn item(actions: &str) -> String {
        format!("{HEADER}\nfocus\toff\t1320\t420\t0\nitem\t1\tmail\tMail\tHi\tbody\t1\t\t\t{actions}\t{NOW}\t\t0\t\tlocal\n")
    }
    #[test]
    fn proof141_store_schedule_canonical_and_crlf_refused() {
        // Writer emits days_tag form only; aliases/ranges/masks/
        // padded names in a store row are foreign, not repaired.
        for days in ["mon-fri", "31", "MON", "mon, tue", "weekdays", "tue,mon"] {
            let text = format!(
                "{HEADER}\nfocus\toff\t1320\t420\t0\nschedule\tWork\tfocus\t{days}\t540\t1020\t1\n"
            );
            assert!(deserialize(&text).unwrap().schedules.is_empty(), "{days:?}");
        }
        let text = format!(
            "{HEADER}\nfocus\toff\t1320\t420\t0\nschedule\t Work\tfocus\tmon,tue\t540\t1020\t1\n"
        );
        assert!(deserialize(&text).unwrap().schedules.is_empty());
        let text = format!(
            "{HEADER}\nfocus\toff\t1320\t420\t0\nschedule\tWork\tfocus\tmon,tue\t540\t1020\t1\n"
        );
        assert_eq!(deserialize(&text).unwrap().schedules.len(), 1);
        // CRLF is not the writer's LF grammar: header refused,
        // CRLF rows skipped rather than repaired.
        assert!(deserialize(&format!("{HEADER}\r\nfocus\tdnd\t1320\t420\t1\r\n")).is_err());
        let text = format!("{HEADER}\nfocus\tdnd\t1320\t420\t1\r\n");
        assert!(deserialize(&text).is_err());
        // Empty quiet window (start == end) is not a real
        // window, but it must not destroy the focus mode:
        // DND survives, quiet falls back to the default.
        let text = format!("{HEADER}\nfocus\tdnd\t1320\t1320\t1\n");
        let c = deserialize(&text).unwrap();
        assert_eq!(c.focus, FocusMode::DoNotDisturb);
        assert!(!c.quiet_hours.enabled);
    }
    #[test]
    fn proof141_actions_and_identity_judged_whole() {
        // Malformed/duplicate/oversized action lists poison the
        // item instead of loading a silently reduced subset.
        for actions in [
            "open=Open,broken",
            "open=Open,open=Again",
            "=Open",
            "open=",
            "a=1,b=2,c=3,d=4,e=5,f=6",
            "op\\qen=Open",
            " open=Open",
        ] {
            assert!(
                deserialize(&item(actions)).unwrap().items().is_empty(),
                "{actions:?}"
            );
        }
        let c = deserialize(&item("open=Open,snooze=Snooze")).unwrap();
        assert_eq!(c.items()[0].actions.len(), 2);
        // Format-spoofed / padded app identity must not be
        // sanitize-repaired into another app's row.
        for app in ["ma\u{200d}il", " mail", "mail ", "ma\u{202e}il"] {
            let text =
                format!("{HEADER}\nfocus\toff\t1320\t420\t0\napp\t{app}\tMail\t0\t1\t0\t1\n");
            assert!(
                deserialize(&text).unwrap().permissions.is_empty(),
                "{app:?}"
            );
            let text =
                format!("{HEADER}\nfocus\toff\t1320\t420\t0\nitem\t1\t{app}\tMail\tHi\tbody\t1\t\t\t\t{NOW}\t\t0\t\tlocal\n");
            assert!(deserialize(&text).unwrap().items().is_empty(), "{app:?}");
        }
    }

    #[test]
    fn digest_roundtrip_and_hostile_rows() {
        use crate::model::{FocusMode, NewNotification};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.digest.policy.interval_secs = 1800;
        c.post(NewNotification::new("mail", "Mail", "Invoice", "body"), NOW)
            .unwrap();
        assert_eq!(c.digest.len(), 1);
        let back = deserialize(&serialize(&c)).unwrap();
        assert_eq!(back.digest.len(), 1);
        assert_eq!(back.digest.entries()[0].title, "Invoice");
        assert_eq!(back.digest.policy.interval_secs, 1800);
        // Duplicate digestcfg cannot re-enable; out-of-range
        // policy and duplicate/orphan digest rows are skipped.
        let text = format!(
            "{HEADER}\nfocus\toff\t1320\t420\t0\n\
             digestcfg\t0\t3600\t20\t604800\n\
             digestcfg\t1\t60\t1\t3600\n\
             digestcfg\t1\t99999999\t20\t604800\n\
             item\t1\tmail\tMail\tHi\tbody\t1\t\t\t\t{NOW}\t\t0\t\tlocal\n\
             digest\t1\tmail\tMail\tHi\t1\t{NOW}\n\
             digest\t1\tevil\tEvil\tRelabel\t2\t{NOW}\n\
             digest\t99\tmail\tMail\tOrphan\t1\t{NOW}\n\
             digest\t2\tmail\tMail\tBad urgency\t9\t{NOW}\n"
        );
        let back = deserialize(&text).unwrap();
        assert!(!back.digest.policy.enabled, "first digestcfg wins");
        assert_eq!(back.digest.len(), 1);
        assert_eq!(back.digest.entries()[0].app_id, "mail");
        // Pre-digest store loads with default policy, empty queue.
        let old = format!("{HEADER}\nfocus\toff\t1320\t420\t0\n");
        let back = deserialize(&old).unwrap();
        assert!(back.digest.is_empty());
        assert!(back.digest.policy.enabled);
    }

    #[test]
    fn sound_roundtrip_hostile_rows_and_merge() {
        use crate::model::SoundDecision;
        let mut c = Center::default();
        let loud = c
            .post(
                crate::model::NewNotification::new("mail", "Mail", "Hi", "b")
                    .sound_name("message-new-instant"),
                NOW,
            )
            .unwrap();
        c.set_app_sound("chat", "Chat", false).unwrap();
        let quiet = c
            .post(
                crate::model::NewNotification::new("chat", "Chat", "Yo", "b"),
                NOW,
            )
            .unwrap();
        let text = serialize(&c);
        assert!(text.contains("soundoff\tchat\n"), "{text}");
        assert!(!text.contains("soundoff\tmail\n"));
        assert!(text.contains(&format!(
            "itemsound\t{}\t1\tmessage-new-instant\t\n",
            loud.id.unwrap()
        )));
        let back = deserialize(&text).unwrap();
        assert!(!back.permission("chat").unwrap().sound);
        assert!(back.permission("mail").unwrap().sound);
        assert_eq!(
            back.get(loud.id.unwrap()).unwrap().sound,
            SoundDecision::Play(Some("message-new-instant".into()))
        );
        assert!(matches!(
            back.get(quiet.id.unwrap()).unwrap().sound,
            SoundDecision::Silent(_)
        ));
        // Hostile rows: ghost/duplicate soundoff, duplicate
        // itemsound, play-with-reason, silent-without-reason,
        // unknown id, bad bool — all skipped, first wins.
        let hostile = format!(
            "{text}soundoff\tghost\nsoundoff\tchat\n\
             itemsound\t{}\t0\t\tforged\n\
             itemsound\t999\t1\tbell\t\n\
             itemsound\t{}\t1\tbell\treason\n",
            loud.id.unwrap(),
            quiet.id.unwrap()
        );
        let back = deserialize(&hostile).unwrap();
        assert!(back.permission("ghost").is_none());
        assert!(back.get(loud.id.unwrap()).unwrap().sound.should_play());
        assert!(matches!(
            back.get(quiet.id.unwrap()).unwrap().sound,
            SoundDecision::Silent(_)
        ));
        // Pre-sound store: items load unrecorded, never Play,
        // and re-serializing does not invent a decision row.
        let old: String = text
            .lines()
            .filter(|l| !l.starts_with("itemsound\t") && !l.starts_with("soundoff\t"))
            .map(|l| format!("{l}\n"))
            .collect();
        let back = deserialize(&old).unwrap();
        assert_eq!(
            back.get(loud.id.unwrap()).unwrap().sound,
            SoundDecision::Silent("no sound decision recorded".into())
        );
        assert!(!serialize(&back).contains("itemsound\t"));
        // Merge conflict: sound off on either side wins.
        let base = deserialize(&text).unwrap();
        let mut local = base.clone();
        local.set_app_sound("mail", "Mail", false).unwrap();
        let disk = base.clone();
        let merged = merge_centers(&base, &local, &disk);
        assert!(!merged.permission("mail").unwrap().sound);
    }

    #[test]
    fn digest_optout_roundtrip_hostile_rows_and_merge() {
        let mut c = Center::default();
        c.focus = crate::model::FocusMode::DoNotDisturb;
        c.post(
            crate::model::NewNotification::new("mail", "Mail", "One", ""),
            NOW,
        )
        .unwrap();
        c.post(
            crate::model::NewNotification::new("chat", "Chat", "Two", ""),
            NOW,
        )
        .unwrap();
        assert_eq!(c.set_app_digest("mail", "Mail", false).unwrap(), 1);
        let text = serialize(&c);
        assert!(text.contains("digestoptout\tmail\n"), "{text}");
        assert!(!text.contains("digestoptout\tchat"));
        let back = deserialize(&text).unwrap();
        assert!(!back.permission("mail").unwrap().digest);
        assert!(back.permission("chat").unwrap().digest);
        assert_eq!(back.digest.len(), 1, "opted-out entry stays out");
        // Crafted rows: opt-out for an app with no permission
        // row creates nothing; duplicates collapse; a queued
        // entry for an opted-out app is pruned on load.
        let crafted =
            format!("{text}digestoptout\tghost\ndigestoptout\tmail\ndigestoptout\tmail\n");
        let back = deserialize(&crafted).unwrap();
        assert!(back.permission("ghost").is_none());
        assert!(!back.permission("mail").unwrap().digest);
        // Merge conflict: opt-out on one side, other field
        // changed on the other, opt-out wins.
        let base = deserialize(&serialize(&{
            let mut b = Center::default();
            b.permission_mut("mail", "Mail");
            b
        }))
        .unwrap();
        let mut local = base.clone();
        local.set_app_digest("mail", "Mail", false).unwrap();
        let mut disk = base.clone();
        disk.permission_mut("mail", "Mail").banners = false;
        let merged = merge_centers(&base, &local, &disk);
        assert!(!merged.permission("mail").unwrap().digest);
        assert!(!merged.permission("mail").unwrap().banners);
    }

    #[test]
    fn merge_digest_flush_on_disk_not_resurrected() {
        use crate::model::{FocusMode, NewNotification};
        let mut base = Center::default();
        base.focus = FocusMode::DoNotDisturb;
        base.post(NewNotification::new("mail", "Mail", "Invoice", ""), NOW)
            .unwrap();
        let local = base.clone();
        let mut disk = base.clone();
        assert!(disk.take_due_digest(NOW, true).is_some());
        disk.post(NewNotification::new("chat", "Chat", "Ping", ""), NOW + 10)
            .unwrap();
        let merged = merge_centers(&base, &local, &disk);
        assert_eq!(merged.digest.len(), 1);
        assert_eq!(merged.digest.entries()[0].app_id, "chat");
    }

    #[test]
    fn forged_digest_row_rebuilt_from_live_item() {
        use crate::model::NewNotification;
        let mut c = Center::default();
        let out = c
            .post(NewNotification::new("mail", "Mail", "Real title", "b"), NOW)
            .unwrap();
        let id = out.id.unwrap();
        let text = format!(
            "{}\ndigest\t{id}\tother\tOther\tForged title\t2\t{}\n",
            serialize(&c),
            NOW + 999_999_999
        );
        let back = deserialize(&text).unwrap();
        for e in back.digest.entries() {
            assert_eq!(e.app_id, "mail");
            assert_eq!(e.title, "Real title");
            assert_ne!(e.urgency, Urgency::Critical);
            assert!(e.queued_unix <= NOW + 7 * 24 * 3600);
        }
    }
}

#[cfg(test)]
mod third_pass_tests {
    use super::*;
    use crate::model::NewNotification;
    const NOW: i64 = 1_797_372_330;

    fn temp_store(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-notif-third-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("notifications.crabby")
    }

    #[test]
    fn transient_item_survives_external_write_merge() {
        let store = temp_store("transient");
        let (mut center, mut sync) = StoreSync::open(&store).unwrap();
        let mut transient = NewNotification::new("otp", "OTP", "code 123456", "");
        transient.transient = true;
        center.post(transient, NOW).unwrap();
        sync.save(&mut center).unwrap();
        // External writer posts to the same store.
        let mut external = load(&store).unwrap();
        external
            .post(NewNotification::new("mail", "Mail", "Hi", ""), NOW + 1)
            .unwrap();
        save(&external, &store).unwrap();
        assert!(sync.reload_if_changed(&mut center).unwrap());
        assert!(
            center.items().iter().any(|n| n.app_id == "otp"),
            "live-only transient must not be merged away: {:?}",
            center.items()
        );
        assert!(center.items().iter().any(|n| n.app_id == "mail"));
        let _ = std::fs::remove_dir_all(store.parent().unwrap());
    }

    #[test]
    fn line_cap_and_duplicate_app_rows_and_temp_sweep() {
        let mut text = String::from(HEADER);
        text.push('\n');
        for _ in 0..5000 {
            text.push_str("x\n");
        }
        assert!(deserialize(&text).is_err());
        let text = format!("{HEADER}\nfocus\toff\t1320\t420\t0\napp\tmail\tMail\t1\t1\t1\t1\napp\tmail\tMail\t0\t1\t1\t1\n");
        let c = deserialize(&text).unwrap();
        assert!(!c.permission("mail").unwrap().allowed);
        // Crash-residue temp swept on save; long filename saves.
        let store = temp_store("sweep");
        let dir = store.parent().unwrap().to_path_buf();
        std::fs::write(dir.join(".notifications.crabby.tmp-1-2-0"), b"secret").unwrap();
        save(&Center::default(), &store).unwrap();
        assert!(!dir.join(".notifications.crabby.tmp-1-2-0").exists());
        let long = dir.join(format!("{}.crabby", "a".repeat(240)));
        save(&Center::default(), &long).unwrap();
        assert!(load(&long).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keep_history_off_digest_title_never_persists() {
        use crate::model::FocusMode;
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.post(
            NewNotification::new("mail", "Mail", "DigestSecretTitle", ""),
            NOW,
        )
        .unwrap();
        assert_eq!(c.digest.len(), 1);
        // Opting out after queueing: the title must not be
        // written to the store in a digest line, and a reload
        // must not resurrect it into the queue. (The live
        // inbox item itself still persists, as before.)
        c.permission_mut("mail", "Mail").keep_history = false;
        let text = serialize(&c);
        assert!(
            !text.lines().any(|l| l.starts_with("digest\t")),
            "no digest line for keep_history=false app: {text}"
        );
        let back = deserialize(&text).unwrap();
        assert!(back.digest.is_empty());
        assert!(!back.permission("mail").unwrap().keep_history);
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;
    use crate::model::NewNotification;
    const NOW: i64 = 1_797_372_330;

    fn temp_store(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-notif-depth2-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("notifications.crabby")
    }

    #[test]
    fn merge_cross_kind_id_collision_keeps_both_and_saves() {
        // Local posts id 1 (live); disk posts and dismisses
        // id 1 (history). Merged center must not carry id 1
        // twice (restore dropped history, save refused).
        let base = Center::default();
        let mut local = base.clone();
        local
            .post(NewNotification::new("mail", "Mail", "Local live", "b"), NOW)
            .unwrap();
        let mut disk = base.clone();
        let out = disk
            .post(NewNotification::new("cal", "Cal", "Disk gone", "b"), NOW)
            .unwrap();
        assert!(disk.dismiss(out.id.unwrap(), NOW + 1));
        let merged = merge_centers(&base, &local, &disk);
        assert_eq!(merged.items().len(), 1);
        assert_eq!(merged.history().len(), 1);
        assert_ne!(merged.items()[0].id, merged.history()[0].id);
        assert_eq!(merged.history()[0].id, 1, "disk row keeps published id");
        let back = deserialize(&serialize(&merged)).unwrap();
        assert_eq!(back.items().len(), 1);
        assert_eq!(back.history().len(), 1);
        let store = temp_store("cross");
        save(&merged, &store).unwrap();
        assert_eq!(load(&store).unwrap().history().len(), 1);
        let _ = std::fs::remove_dir_all(store.parent().unwrap());

        // Mirror: local history vs disk live item.
        let merged = merge_centers(&base, &disk, &local);
        assert_eq!(merged.items().len(), 1);
        assert_eq!(merged.history().len(), 1);
        assert_ne!(merged.items()[0].id, merged.history()[0].id);
        assert_eq!(merged.items()[0].id, 1, "disk live item keeps its id");
    }

    #[test]
    fn case_variant_rows_merge_restrictively_and_optouts_apply() {
        let text = format!(
            "{HEADER}\nfocus\toff\t1320\t420\t0\n\
             app\tMAIL\tMail\t1\t1\t1\t1\n\
             app\tmail\tMail\t0\t1\t1\t1\n\
             digestoptout\tMaIl\n\
             soundoff\tmail\n"
        );
        let c = deserialize(&text).unwrap();
        assert_eq!(c.permissions.len(), 1);
        let perm = c.permission("mail").unwrap();
        assert!(!perm.allowed, "case-variant duplicate must merge AND");
        assert!(!perm.digest, "case-variant opt-out must apply");
        assert!(!perm.sound, "case-variant sound-off must apply");
    }

    #[test]
    fn save_refuses_spoofed_permission_and_symlinked_store() {
        let store = temp_store("spoof");
        save(&Center::default(), &store).unwrap();
        let before = std::fs::read(&store).unwrap();
        let mut c = Center::default();
        c.permissions.push(AppPermission {
            app_id: "ma\u{200b}il".into(),
            app_name: "Mail".into(),
            allowed: false,
            banners: true,
            allow_in_focus: false,
            keep_history: true,
            digest: true,
            sound: true,
        });
        assert!(
            save(&c, &store).is_err(),
            "spoofed app_id must not save as mail"
        );
        assert_eq!(std::fs::read(&store).unwrap(), before);
        // Overlong display name would be truncated on write.
        c.permissions[0].app_id = "mail".into();
        c.permissions[0].app_name = "x".repeat(500);
        assert!(save(&c, &store).is_err());
        assert_eq!(std::fs::read(&store).unwrap(), before);
        #[cfg(unix)]
        {
            let link = store.parent().unwrap().join("link.crabby");
            std::os::unix::fs::symlink(&store, &link).unwrap();
            assert!(save(&Center::default(), &link).is_err());
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "link itself must survive a refused save"
            );
            assert_eq!(std::fs::read(&store).unwrap(), before);
        }
        let _ = std::fs::remove_dir_all(store.parent().unwrap());
    }

    #[test]
    fn transient_items_do_not_count_against_store_cap() {
        let mut c = Center::default();
        c.max_items = 10_000;
        for i in 0..DEFAULT_MAX_ITEMS {
            c.post(
                NewNotification::new("mail", "Mail", format!("n{i}"), ""),
                NOW,
            )
            .unwrap();
        }
        let mut transient = NewNotification::new("otp", "OTP", "code", "");
        transient.transient = true;
        c.post(transient, NOW).unwrap();
        let store = temp_store("transient-cap");
        save(&c, &store).unwrap();
        assert_eq!(load(&store).unwrap().items().len(), DEFAULT_MAX_ITEMS);
        let _ = std::fs::remove_dir_all(store.parent().unwrap());
    }

    #[test]
    fn bounded_reason_label_and_action_flood() {
        let reason = CloseReason::ActionInvoked("x".repeat(100_000));
        assert!(reason_tag(&reason).len() < 200);
        let label = path_label(Path::new(&"a".repeat(100_000)));
        assert!(label.chars().count() <= 161);
        // Comma-flooded action field: item skipped whole.
        let actions = "a=1,".repeat(2_000);
        let text = format!(
            "{HEADER}\nfocus\toff\t1320\t420\t0\nitem\t1\tmail\tMail\tHi\tb\t1\t\t\t{actions}\t{NOW}\t\t0\t\tlocal\n"
        );
        assert!(deserialize(&text).unwrap().items().is_empty());
        // Duplicate-heavy store near the line cap still loads
        // with first-valid-row semantics.
        let mut text = format!("{HEADER}\nfocus\toff\t1320\t420\t0\n");
        for _ in 0..2_000 {
            text.push_str(&format!(
                "item\t1\tmail\tMail\tHi\tb\t1\t\t\t\t{NOW}\t\t0\t\tlocal\n"
            ));
            text.push_str("digestoptout\tmail\n");
        }
        let c = deserialize(&text).unwrap();
        assert_eq!(c.items().len(), 1);
    }

    #[test]
    fn chief0211_merge_many_cross_kind_collisions() {
        // Every local live id collides with a disk history
        // id: disk history keeps its published ids, local
        // items are all reassigned to fresh unique ids, and
        // the merged center round-trips.
        let base = Center::default();
        let mut local = base.clone();
        let mut disk = base.clone();
        for i in 0..40 {
            local
                .post(
                    NewNotification::new("mail", "Mail", &format!("Local {i}"), "b"),
                    NOW,
                )
                .unwrap();
            let out = disk
                .post(
                    NewNotification::new("cal", "Cal", &format!("Disk {i}"), "b"),
                    NOW,
                )
                .unwrap();
            assert!(disk.dismiss(out.id.unwrap(), NOW + 1));
        }
        let merged = merge_centers(&base, &local, &disk);
        assert_eq!(merged.items().len(), 40);
        assert_eq!(merged.history().len(), 40);
        let item_ids: std::collections::HashSet<u64> =
            merged.items().iter().map(|n| n.id).collect();
        let history_ids: std::collections::HashSet<u64> =
            merged.history().iter().map(|h| h.id).collect();
        assert_eq!(item_ids.len(), 40, "reassigned ids unique");
        assert!(item_ids.is_disjoint(&history_ids), "no id carried twice");
        assert_eq!(
            history_ids,
            (1..=40).collect::<std::collections::HashSet<u64>>(),
            "disk history keeps published ids"
        );
        let back = deserialize(&serialize(&merged)).unwrap();
        assert_eq!(back.items().len(), 40);
        assert_eq!(back.history().len(), 40);
    }
}
