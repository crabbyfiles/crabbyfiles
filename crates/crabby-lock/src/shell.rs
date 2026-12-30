//! Shell-depth model for the lock screen: an accessibility /
//! focus-order tree, display-text sanitisation for hostile
//! model data, and validation diagnostics.
//!
//! Notification titles, media metadata and Wi-Fi SSIDs are
//! exactly the strings a lock screen must be careful with:
//! they are shown to whoever is physically present, but they
//! must not flow into announcements or the agent API beyond
//! the privacy policy. The tree therefore takes a notification
//! *count* and a privacy level — never notification content —
//! reports media as playing/paused with no track metadata, and
//! reports the network kind with no SSID.
//!
//! SECURITY: the tree is a read-only description only. The
//! credential node reports "empty" / "entered", never the exact
//! entry length, and no node offers an unlock, credential,
//! user-switch or policy action to an agent.

use crate::model::{
    AccessibilitySettings, AutoLockPolicy, BatteryState, BatteryStatus, EntryFeedback,
    LockController, LockPhase, MediaSession, NetworkKind, NetworkStatus, NotificationPrivacy,
    PlaybackState,
};

/// Longest label announced for any single lock-screen element.
pub const MAX_LABEL_CHARS: usize = 80;

/// Account-list bound for the tree/diagnostics: refuse to
/// build unbounded node lists or run quadratic duplicate
/// scans over a hostile account list.
const MAX_TREE_USERS: usize = 512;

/// Bound on nodes considered by focus navigation, so a
/// forged/restored node list cannot make stepping quadratic
/// or unbounded.
const MAX_FOCUS_NODES: usize = 4096;

// ---------- secret-shape redaction (redact before cap) ----------
//
// The canonical engine is the shared `crabby-redact`
// foundation (harvested from this crate's unified shell
// redactor and extended with the login/services/firewall/
// recovery/diskmgr semantics: entity/escape decoding,
// separator-joined and buried separators, `passcode`/`psk`
// keys, Digest context, bounded linear scans). The local
// engine is deleted; these wrappers keep the lock crate's
// public surface and single-line display semantics so the
// shell tree, physical display, retained error/reason text
// and agent facade all apply exactly the same rules.

/// Foundation redaction marker (`[redacted]`).
#[cfg(test)]
pub(crate) const REDACTED: &str = crabby_redact::REDACTED;

/// Character folding for label-skeleton comparison,
/// delegated to the foundation.
pub(crate) use crabby_redact::fold_char;

/// Redact secret shapes in already-sanitised text,
/// delegated to the foundation.
pub(crate) fn redact_secrets(text: &str) -> String {
    crabby_redact::redact_display_secrets(text)
}

/// Strip control characters, bidi overrides/isolates and
/// zero-width characters, collapse whitespace runs to one
/// space, and cap the result at `max_chars` characters
/// (with an ellipsis when truncated). Pure and total.
/// Delegated to the foundation sanitiser (identical
/// hostile-character set).
pub fn sanitize_display_text(text: &str, max_chars: usize) -> String {
    crabby_redact::sanitize_display_text(text, max_chars)
}

/// Redact secret-shaped values from already-sanitised text:
/// `password=…`, `db_password=…`, `x-api-key: …`, `Cookie: …`,
/// `passphrase = …`, `Bearer …`, URL/bare userinfo, emails,
/// home paths and opaque tokens become `[redacted]`. Bare
/// status words (`Password entry only`, `Secret Track`) are
/// not values and pass through.
pub fn redact_display_secrets(text: &str) -> String {
    crabby_redact::redact_display_secrets(text)
}

/// Hostile display text pipeline: sanitise wide, redact
/// secrets, then cap. Capping first could show the first
/// half of a secret that straddled the cap; redacting first
/// on a wide sanitised form means the cap only ever cuts
/// already-redacted text.
pub fn sanitize_redacted(text: &str, max_chars: usize) -> String {
    // Exact internal status copy (no interpolation, no
    // secret) that the foundation's buried-`auth` grammar
    // would otherwise eat whole. Exact-match only after
    // sanitisation: any appended/altered text goes through
    // full redaction, so this cannot shield a secret.
    const INTERNAL_STATUS: &[&str] = &[
        "unix_chkpwd auth requested but the current user is unknown",
        "unix_chkpwd auth requested but the current user is unknown; unlock fails closed.",
        "Demo auth stub: any entry is accepted. This does not lock your session.",
        "Live feeds - unix_chkpwd auth, not a secure session lock",
    ];
    let sanitised = crabby_redact::sanitize_display_text(text, usize::MAX / 4);
    if INTERNAL_STATUS.contains(&sanitised.as_str()) {
        return crabby_redact::sanitize_display_text(&sanitised, max_chars);
    }
    crabby_redact::sanitize_redacted(text, max_chars)
}

/// True when `text` is already a safe single-line label.
/// The length check counts at most `max_chars + 1`
/// characters, so a hostile megabyte label is rejected
/// without being walked in full. A planted marker in
/// credential position shielding a following secret is
/// not clean (foundation `contains_secret`).
pub fn is_clean_label(text: &str, max_chars: usize) -> bool {
    crabby_redact::Redactor::new().is_clean_label_capped(text, max_chars)
}

/// Disambiguated label for `users[idx]` (lock6): sanitised
/// display name, positional fallback for empty names, and
/// a positional suffix whenever the result would collide
/// with any other account's base label — including a
/// literal name that equals the generated fallback/suffix
/// ("User 2", "Alice (User 1)"). Suffix repeats until
/// unique; length stays within `max_chars` by truncating
/// the base, never the suffix.
fn base_user_label(users: &[crate::model::UserAccount], idx: usize, max_chars: usize) -> String {
    let label = sanitize_redacted(&users[idx].display_name, max_chars);
    if label.trim().is_empty() {
        // The positional fallback obeys the same cap as a
        // real name (lock8): a tiny cap or a huge index must
        // not produce an overlong label.
        sanitize_display_text(&format!("User {}", idx.saturating_add(1)), max_chars)
    } else {
        label
    }
}

/// Disambiguate `base` against the skeletons of the other
/// shown labels. Collision is by confusable skeleton, not
/// exact string (lock8): "Alice", "alice" and a Cyrillic
/// homoglyph twin are the same label to the person reading
/// the lock screen, so they must not announce identically.
fn disambiguated_label(
    base: &str,
    idx: usize,
    // Collision test as a predicate, not an owned set
    // (chief1141): the batch caller used to clone the whole
    // shown-skeleton set per row, quadratic allocation over
    // up to MAX_TREE_USERS rows. `other_count` is the exact
    // number of colliding skeletons, bounding suffix tries.
    collides: &dyn Fn(&str) -> bool,
    other_count: usize,
    max_chars: usize,
) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if !collides(&label_skeleton(base)) {
        return base.to_string();
    }
    for n in 1..=other_count + 1 {
        let suffix = if n == 1 {
            format!(" (User {})", idx.saturating_add(1))
        } else {
            format!(" (User {}-{n})", idx.saturating_add(1))
        };
        let candidate = if suffix.chars().count() <= max_chars {
            let keep = max_chars - suffix.chars().count();
            format!("{}{suffix}", base.chars().take(keep).collect::<String>())
        } else {
            // Cap smaller than the suffix itself (lock8):
            // keep the distinguishing index, drop the words,
            // and never exceed the cap.
            let compact = if n == 1 {
                format!("U{}", idx.saturating_add(1))
            } else {
                format!("U{}-{n}", idx.saturating_add(1))
            };
            compact.chars().take(max_chars).collect()
        };
        if !collides(&label_skeleton(&candidate)) {
            return candidate;
        }
    }
    base.chars().take(max_chars).collect()
}

pub(crate) fn unique_user_label(
    users: &[crate::model::UserAccount],
    idx: usize,
    max_chars: usize,
) -> String {
    // Bounded work (lock7): only the shown set (first
    // MAX_TREE_USERS+1) plus the selected row can collide
    // visibly; scanning/re-sanitising a forged 100k-row
    // list per label froze tree construction.
    if users.get(idx).is_none() {
        return sanitize_display_text(&format!("User {}", idx.saturating_add(1)), max_chars);
    }
    let shown = users.len().min(MAX_TREE_USERS + 1);
    let mut other_skeletons = std::collections::HashSet::new();
    for i in (0..shown).chain(std::iter::once(idx)) {
        if i != idx {
            other_skeletons.insert(label_skeleton(&base_user_label(users, i, max_chars)));
        }
    }
    disambiguated_label(
        &base_user_label(users, idx, max_chars),
        idx,
        &|skel| other_skeletons.contains(skel),
        other_skeletons.len(),
        max_chars,
    )
}

/// Batch form for tree construction (lock8): base labels
/// and skeletons are computed once for the shown set
/// instead of re-sanitising up to MAX_TREE_USERS names per
/// row (quadratic over hostile-length display names).
fn unique_user_labels(
    users: &[crate::model::UserAccount],
    indices: &[usize],
    max_chars: usize,
) -> Vec<String> {
    let bases: Vec<String> = indices
        .iter()
        .map(|&i| base_user_label(users, i, max_chars))
        .collect();
    let skeletons: Vec<String> = bases.iter().map(|b| label_skeleton(b)).collect();
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for skel in &skeletons {
        *counts.entry(skel.as_str()).or_default() += 1;
    }
    let all: std::collections::HashSet<String> = skeletons.iter().cloned().collect();
    indices
        .iter()
        .enumerate()
        .map(|(pos, &idx)| {
            // Others = every shown skeleton except this
            // row's own occurrence: a skeleton shared with
            // another row still counts as a collision.
            // Predicate over the shared set (chief1141):
            // cloning `all` per row was quadratic.
            let own = &skeletons[pos];
            let own_unique = counts[own.as_str()] <= 1;
            disambiguated_label(
                &bases[pos],
                idx,
                &|skel| all.contains(skel) && !(own_unique && skel == own.as_str()),
                all.len() - usize::from(own_unique),
                max_chars,
            )
        })
        .collect()
}

/// Confusable skeleton for duplicate-label diagnosis
/// (lock6): lowercase, strip combining marks, fold the
/// common Cyrillic/Greek homoglyphs. Two labels with the
/// same skeleton are visually indistinguishable even when
/// their exact strings differ.
fn label_skeleton(label: &str) -> String {
    label
        .chars()
        .filter(|c| {
            !matches!(c, '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
        })
        .map(|c| match c {
            // Fullwidth + math alphanumeric (lock7):
            // \u{ff21}lice / \u{1d400}lice are Alice visually.
            '\u{ff21}'..='\u{ff3a}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            '\u{ff41}'..='\u{ff5a}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            '\u{1d400}'..='\u{1d6a5}' => {
                let i = (c as u32 - 0x1d400) % 52;
                if i < 26 {
                    char::from_u32('A' as u32 + i).unwrap_or(c)
                } else {
                    char::from_u32('a' as u32 + i - 26).unwrap_or(c)
                }
            }
            // Fullwidth/math digits and circled letters
            // (lock8): "User ２" and "Ⓐlice" read as their
            // ASCII twins on the lock screen.
            '\u{ff10}'..='\u{ff19}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            '\u{1d7ce}'..='\u{1d7ff}' => {
                char::from_u32('0' as u32 + (c as u32 - 0x1d7ce) % 10).unwrap_or(c)
            }
            '\u{24b6}'..='\u{24cf}' => {
                char::from_u32('A' as u32 + (c as u32 - 0x24b6)).unwrap_or(c)
            }
            '\u{24d0}'..='\u{24e9}' => {
                char::from_u32('a' as u32 + (c as u32 - 0x24d0)).unwrap_or(c)
            }
            'а' | 'А' | 'α' | 'Α' => 'a',
            'е' | 'Е' | 'ε' | 'Ε' => 'e',
            'о' | 'О' | 'ο' | 'Ο' => 'o',
            'р' | 'Р' | 'ρ' | 'Ρ' => 'p',
            'с' | 'С' => 'c',
            'у' | 'У' => 'y',
            'х' | 'Х' | 'χ' | 'Χ' => 'x',
            'і' | 'І' | 'ι' | 'Ι' => 'i',
            'ѕ' | 'Ѕ' | 'ς' | 'σ' => 's',
            'к' | 'К' | 'κ' | 'Κ' => 'k',
            'м' | 'М' => 'm',
            'н' | 'Н' => 'h',
            'т' | 'Т' | 'τ' | 'Τ' => 't',
            'в' | 'В' => 'b',
            'ν' | 'Ν' => 'v',
            'υ' | 'Υ' => 'u',
            'ω' | 'Ω' => 'w',
            _ => c,
        })
        .collect::<String>()
        .to_lowercase()
}

/// True when `id` is a usable focus-node id: non-empty,
/// within the label cap, and already clean (no control,
/// bidi or invisible characters). Forged/restored node
/// lists may carry ids that must never be handed back as
/// a focus target.
/// Internal node-id grammar: an exact allowlist of the ids
/// this crate actually generates, exempt from the
/// secret-shape check, which would otherwise reject e.g.
/// `pin:back` as an explicit code value. Exactness is the
/// point: a prefix-plus-charset rule let a forged
/// `unlock:<segment>` or `credential:<segment>` id pass
/// agent-tree/focus validation verbatim, smuggling an
/// arbitrary lowercase/digit segment past redaction. Only
/// these forms are grammar, with exactly one segment after
/// the prefix: the eight generated `status:` ids, the five
/// generated `a11y:` ids, `pin:back`/`pin:clear` (never
/// `pin:<digits>` — a code, not a navigation id),
/// `user:<digits>`, and the agent tree's replacement
/// `node:<digits>` / `node:<digits>-<digits>`. The bare
/// `credential`/`unlock` ids are generated but are not
/// grammar; they stay valid via the clean-label path, and
/// their colon forms are never generated. Anything else
/// (a forged `password:hunter2`, `status:lock:extra`, ...)
/// is not grammar and must pass redaction unchanged.
/// Shared with the agent tree validation so both layers
/// agree.
pub(crate) fn is_grammar_node_id(id: &str) -> bool {
    let Some((first, seg)) = id.split_once(':') else {
        return false;
    };
    // Exactly one segment after the prefix.
    if seg.is_empty() || seg.contains(':') {
        return false;
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match first {
        "status" => matches!(
            seg,
            "lock"
                | "network"
                | "battery"
                | "notifications"
                | "media"
                | "auto-lock"
                | "users-truncated"
                | "agent-truncated"
        ),
        "a11y" => matches!(
            seg,
            "announcements"
                | "focus-credential-first"
                | "high-contrast"
                | "large-text"
                | "reduce-motion"
        ),
        "pin" => matches!(seg, "back" | "clear"),
        "user" => digits(seg),
        "node" => match seg.split_once('-') {
            Some((pos, n)) => digits(pos) && digits(n),
            None => digits(seg),
        },
        _ => false,
    }
}

fn is_valid_node_id(id: &str) -> bool {
    // Bounded count (chief1141): a forged megabyte id must
    // not be walked whole just to fail the cap.
    !id.is_empty()
        && id.chars().take(MAX_LABEL_CHARS + 1).count() <= MAX_LABEL_CHARS
        && sanitize_display_text(id, MAX_LABEL_CHARS) == id
        && (is_grammar_node_id(id) || is_clean_label(id, MAX_LABEL_CHARS))
}

// ---------- accessibility / focus-order tree ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessRole {
    Status,
    Radio,
    TextField,
    Button,
    Switch,
}

impl AccessRole {
    pub fn label(self) -> &'static str {
        match self {
            AccessRole::Status => "status",
            AccessRole::Radio => "radio button",
            AccessRole::TextField => "credential field",
            AccessRole::Button => "button",
            AccessRole::Switch => "switch",
        }
    }
}

/// One node of the lock-screen accessibility tree, in focus
/// order. Ids are indexes/kinds, never account ids or SSIDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessNode {
    pub id: String,
    pub role: AccessRole,
    pub label: String,
    pub value: String,
    pub detail: String,
    pub enabled: bool,
    pub focusable: bool,
}

impl AccessNode {
    pub fn announcement(&self) -> String {
        // Fields are public, so a forged/restored node may
        // carry unsanitised text: sanitise at announcement
        // time too, not only at tree construction.
        let label = sanitize_redacted(&self.label, MAX_LABEL_CHARS);
        let value = sanitize_redacted(&self.value, MAX_LABEL_CHARS);
        let detail = sanitize_redacted(&self.detail, MAX_LABEL_CHARS * 2);
        // Forged nodes may sanitise to empty fields: never
        // announce dangling separators (", button, ").
        let mut parts: Vec<String> = Vec::new();
        if !label.is_empty() {
            parts.push(label);
        }
        parts.push(self.role.label().to_string());
        if !value.is_empty() {
            parts.push(value);
        }
        let mut out = parts.join(", ");
        if !detail.is_empty() {
            out.push_str(". ");
            out.push_str(&detail);
        }
        if !self.enabled {
            out.push_str(". Unavailable");
        }
        out
    }
}

fn node(
    id: String,
    role: AccessRole,
    label: String,
    value: String,
    detail: String,
    enabled: bool,
    focusable: bool,
) -> AccessNode {
    AccessNode {
        id,
        role,
        label: sanitize_redacted(&label, MAX_LABEL_CHARS),
        value: sanitize_redacted(&value, MAX_LABEL_CHARS),
        detail: sanitize_redacted(&detail, MAX_LABEL_CHARS * 2),
        enabled,
        focusable,
    }
}

fn privacy_label(privacy: NotificationPrivacy) -> &'static str {
    match privacy {
        NotificationPrivacy::HideAll => "hidden",
        NotificationPrivacy::HideBody => "message text hidden",
        NotificationPrivacy::ShowAll => "content shown",
    }
}

fn network_kind_label(kind: NetworkKind) -> &'static str {
    match kind {
        NetworkKind::Wifi => "Wi-Fi",
        NetworkKind::Ethernet => "Ethernet",
        NetworkKind::Tunnel => "Tunnel",
        NetworkKind::Offline => "Offline",
        NetworkKind::AirplaneMode => "Airplane mode",
    }
}

/// Accessibility tree for the lock screen in focus order:
/// status, user radios (disabled with a reason when switching
/// is off), credential field, unlock button, notification
/// summary (count only), media state (no metadata), battery
/// and network status (no SSID), auto-lock policy summary and
/// accessibility switches.
#[allow(clippy::too_many_arguments)]
pub fn accessibility_tree(
    controller: &LockController,
    notification_count: usize,
    media: Option<&MediaSession>,
    battery: &BatteryStatus,
    network: &NetworkStatus,
    policy: &AutoLockPolicy,
    a11y: &AccessibilitySettings,
    now_unix: i64,
) -> Vec<AccessNode> {
    let feedback = controller.feedback(now_unix);
    let locked_out = matches!(feedback, EntryFeedback::LockedOut { .. });
    // Submit refusals the tree must not overstate (lock5):
    // family block, unconfigured kind, sample user under
    // secure entry.
    let family_blocked = controller.family_blocked_reason(now_unix).is_some();
    let method_refused = controller.method_refusal().is_some();
    let sample_secure =
        controller.secure_entry_enabled() && controller.current_user().is_some_and(|u| u.sample);
    let entry_refused = family_blocked || method_refused || sample_secure;
    let unlocked = controller.phase != LockPhase::Locked;
    let mut nodes = vec![node(
        "status:lock".into(),
        AccessRole::Status,
        "Lock screen".into(),
        if controller.phase == LockPhase::UnlockedVerified {
            "unlocked (verified)".into()
        } else if unlocked {
            "unlocked (demo)".into()
        } else if locked_out {
            "locked, too many attempts".into()
        } else {
            "locked".into()
        },
        // Sanitise by reference: the announcement may be
        // hostile-length, so never clone it in full first.
        sanitize_redacted(&controller.announcement, MAX_LABEL_CHARS * 2),
        true,
        false,
    )];
    // First MAX_TREE_USERS accounts, plus the selected
    // account when it sits beyond the cap: the person
    // unlocking must always be able to find themselves.
    let mut user_indices: Vec<usize> = (0..controller.users.len().min(MAX_TREE_USERS)).collect();
    if controller.selected >= MAX_TREE_USERS && controller.selected < controller.users.len() {
        user_indices.push(controller.selected);
    }
    let shown_users = user_indices.len();
    let user_labels = unique_user_labels(&controller.users, &user_indices, MAX_LABEL_CHARS);
    for (pos, i) in user_indices.into_iter().enumerate() {
        let user = &controller.users[i];
        let selected = i == controller.selected;
        nodes.push(node(
            format!("user:{i}"),
            AccessRole::Radio,
            user_labels[pos].clone(),
            if selected {
                "selected".into()
            } else {
                "not selected".into()
            },
            if user.sample {
                "Sample user (demo data)".into()
            } else if !policy.allow_user_switching && !selected {
                "User switching is turned off".into()
            } else if user.signed_in {
                "Signed in".into()
            } else {
                "Not signed in".into()
            },
            !unlocked && (policy.allow_user_switching || selected),
            true,
        ));
    }
    if shown_users < controller.users.len() {
        nodes.push(node(
            "status:users-truncated".into(),
            AccessRole::Status,
            "Users".into(),
            format!("showing {shown_users} of {}", controller.users.len()),
            "User list truncated".into(),
            true,
            false,
        ));
    }
    let credential_detail = match feedback {
        EntryFeedback::Ready => String::new(),
        EntryFeedback::WrongEntry {
            attempts_before_lockout,
            ..
        } => format!(
            "Last entry was incorrect. {attempts_before_lockout} attempt(s) before throttling"
        ),
        EntryFeedback::LockedOut { remaining_secs } => {
            format!("Locked out. Try again in {remaining_secs} seconds")
        }
    };
    nodes.push(node(
        "credential".into(),
        AccessRole::TextField,
        format!("{} entry", controller.entry.kind().label()),
        if controller.entry.is_empty() {
            "empty".into()
        } else {
            "entered".into()
        },
        credential_detail,
        !locked_out && !unlocked && !entry_refused && controller.current_user().is_some(),
        true,
    ));
    nodes.push(node(
        "unlock".into(),
        AccessRole::Button,
        "Unlock".into(),
        if controller.phase == LockPhase::UnlockedVerified {
            "already unlocked (verified)".into()
        } else if unlocked {
            "already unlocked (demo)".into()
        } else if locked_out {
            "locked out".into()
        } else if family_blocked {
            "blocked by family limits".into()
        } else if method_refused {
            "credential kind not configured".into()
        } else if sample_secure {
            "sample user".into()
        } else if controller.current_user().is_none() {
            "no user selected".into()
        } else if controller.entry.is_submittable() {
            "ready".into()
        } else {
            "enter a credential first".into()
        },
        "Preview only: this does not lock your session".into(),
        !locked_out
            && !unlocked
            && !entry_refused
            && controller.current_user().is_some()
            && controller.entry.is_submittable(),
        true,
    ));
    nodes.push(node(
        "status:notifications".into(),
        AccessRole::Status,
        "Notifications".into(),
        format!("{notification_count} waiting"),
        format!("Privacy: {}", privacy_label(policy.privacy)),
        true,
        false,
    ));
    if policy.show_media_controls {
        if let Some(media) = media {
            nodes.push(node(
                "status:media".into(),
                AccessRole::Status,
                "Media".into(),
                match media.state {
                    PlaybackState::Playing => "playing".into(),
                    PlaybackState::Paused => "paused".into(),
                    PlaybackState::Stopped => "stopped".into(),
                },
                // No title/artist/album: metadata stays on the
                // physical screen, out of announcements/agents.
                String::new(),
                true,
                false,
            ));
        }
    }
    nodes.push(node(
        "status:battery".into(),
        AccessRole::Status,
        "Battery".into(),
        match (battery.state, battery.percent) {
            (BatteryState::NoBattery, _) => "No battery, AC power".into(),
            // Forged >100% is unknown, not clamped (proof17).
            (_, Some(p)) if p <= 100 => format!("{p} percent"),
            (_, _) => "Battery unknown".into(),
        },
        if battery.is_low() {
            "Battery is low".into()
        } else {
            String::new()
        },
        true,
        false,
    ));
    nodes.push(node(
        "status:network".into(),
        AccessRole::Status,
        "Network".into(),
        network_kind_label(network.kind).into(),
        if network.vpn_active
            && matches!(
                network.kind,
                crate::model::NetworkKind::Wifi
                    | crate::model::NetworkKind::Ethernet
                    | crate::model::NetworkKind::Tunnel
            )
        {
            "VPN on".into()
        } else {
            String::new()
        },
        true,
        false,
    ));
    nodes.push(node(
        "status:auto-lock".into(),
        AccessRole::Status,
        "Auto-lock".into(),
        policy.idle_label(),
        format!(
            "Lock on suspend: {}. Grace: {}",
            if policy.lock_on_suspend { "on" } else { "off" },
            policy.grace_label()
        ),
        true,
        false,
    ));
    for (id, label, on) in [
        ("a11y:large-text", "Large text", a11y.large_text),
        ("a11y:high-contrast", "High contrast", a11y.high_contrast),
        ("a11y:reduce-motion", "Reduce motion", a11y.reduce_motion),
        ("a11y:announcements", "Announcements", a11y.announcements),
        (
            "a11y:focus-credential-first",
            "Focus credential first",
            a11y.focus_credential_first,
        ),
    ] {
        nodes.push(node(
            id.into(),
            AccessRole::Switch,
            label.into(),
            if on { "on".into() } else { "off".into() },
            String::new(),
            true,
            true,
        ));
    }
    nodes
}

/// Where focus lands when the lock screen appears: the
/// credential field (when `focus_credential_first` is on, the
/// default), else the first focusable node.
pub fn initial_focus(nodes: &[AccessNode], a11y: &AccessibilitySettings) -> Option<String> {
    if a11y.focus_credential_first
        && nodes
            .iter()
            .take(MAX_FOCUS_NODES)
            .any(|n| n.id == "credential" && n.focusable && n.enabled)
    {
        return Some("credential".to_string());
    }
    nodes
        .iter()
        .take(MAX_FOCUS_NODES)
        .find(|n| n.focusable && n.enabled && is_valid_node_id(&n.id))
        .map(|n| n.id.clone())
}

/// Next focusable node id after `current`, wrapping at both
/// ends. Unknown/non-focusable `current` starts from the first
/// (or last, backwards) focusable node.
pub fn next_focus(nodes: &[AccessNode], current: Option<&str>, forward: bool) -> Option<String> {
    // Duplicate ids (forged/restored node lists) collapse to
    // their first occurrence: stepping from "a" must reach the
    // next distinct node, not land on the second "a" and stick.
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let focusable: Vec<&AccessNode> = nodes
        .iter()
        .take(MAX_FOCUS_NODES)
        .filter(|n| n.focusable && n.enabled && is_valid_node_id(&n.id))
        .filter(|n| seen.insert(n.id.as_str()))
        .collect();
    if focusable.is_empty() {
        return None;
    }
    let pos = current.and_then(|id| focusable.iter().position(|n| n.id == id));
    let idx = match (pos, forward) {
        (Some(i), true) => (i + 1) % focusable.len(),
        (Some(0), false) => focusable.len() - 1,
        (Some(i), false) => i - 1,
        (None, true) => 0,
        (None, false) => focusable.len() - 1,
    };
    Some(focusable[idx].id.clone())
}

// ---------- validation diagnostics ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

impl DiagnosticSeverity {
    pub fn label(self) -> &'static str {
        match self {
            DiagnosticSeverity::Error => "error",
            DiagnosticSeverity::Warning => "warning",
            DiagnosticSeverity::Info => "info",
        }
    }
}

/// One validation finding. `code` is stable; `message` carries
/// no account ids, SSIDs or notification/media content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    pub code: &'static str,
    pub message: String,
}

fn diag(severity: DiagnosticSeverity, code: &'static str, message: String) -> Diagnostic {
    Diagnostic {
        severity,
        code,
        message,
    }
}

/// Validate lock state and policy: selection bounds, duplicate
/// accounts, policy values that would weaken or break
/// auto-lock, out-of-range status model data, lockout state.
/// Read-only.
#[allow(clippy::too_many_arguments)]
pub fn diagnose(
    controller: &LockController,
    media: Option<&MediaSession>,
    battery: &BatteryStatus,
    network: &NetworkStatus,
    policy: &AutoLockPolicy,
    now_unix: i64,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if controller.users.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "no-users",
            "No user accounts are available to unlock".into(),
        ));
    } else if controller.selected >= controller.users.len() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "selected-user-out-of-range",
            "Selected user index is out of range".into(),
        ));
    }
    // Duplicate/label checks scan past the tree cap
    // (proof21) but not without bound (lock4): a forged
    // million-user controller must not make diagnose
    // allocate unbounded sets. Past the scan cap the
    // check is honestly truncated, never clean-by-default.
    const MAX_DIAGNOSE_USERS: usize = 8192;
    if controller.users.len() > MAX_DIAGNOSE_USERS {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "duplicate-check-truncated",
            "Account list exceeds the duplicate-check cap; duplicates past it were not checked"
                .into(),
        ));
    }
    if controller.users.len() > MAX_TREE_USERS {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "too-many-users",
            "Account list exceeds the lock-screen tree cap".into(),
        ));
    }
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for user in controller.users.iter().take(MAX_DIAGNOSE_USERS) {
        if !seen.insert(user.id.as_str()) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-user-id",
                "Account list contains a duplicate user id".into(),
            ));
            break;
        }
    }
    // Duplicate display labels make accounts
    // indistinguishable on the lock screen (and to a screen
    // reader). Compare the sanitised label actually shown,
    // with the tree's positional fallback for empty names;
    // each label is bounded by the sanitize cap.
    let mut seen_labels: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (i, user) in controller.users.iter().take(MAX_DIAGNOSE_USERS).enumerate() {
        let label = sanitize_redacted(&user.display_name, MAX_LABEL_CHARS);
        let label = if label.trim().is_empty() {
            format!("User {}", i + 1)
        } else {
            label
        };
        if !seen_labels.insert(label_skeleton(&label)) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-display-label",
                "Account list contains duplicate display labels".into(),
            ));
            break;
        }
    }
    if controller
        .users
        .iter()
        .take(MAX_DIAGNOSE_USERS)
        .any(|u| !is_clean_label(&u.display_name, MAX_LABEL_CHARS))
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "unsanitised-label",
            "A user label needed sanitising before display".into(),
        ));
    }
    match policy.idle_minutes {
        None => out.push(diag(
            DiagnosticSeverity::Info,
            "auto-lock-never",
            "Idle auto-lock is turned off".into(),
        )),
        Some(0) => out.push(diag(
            DiagnosticSeverity::Error,
            "auto-lock-zero",
            "Idle auto-lock timeout is zero minutes".into(),
        )),
        Some(m) if m > 480 => out.push(diag(
            DiagnosticSeverity::Warning,
            "auto-lock-very-long",
            format!("Idle auto-lock timeout is {m} minutes"),
        )),
        _ => {}
    }
    if policy.grace_secs < 0 || policy.grace_secs > 300 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "grace-out-of-range",
            "Grace period is outside 0..=300 seconds and will be clamped".into(),
        ));
    }
    if let Some(mins) = policy.idle_minutes {
        if policy.grace_secs > i64::from(mins) * 60 {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "grace-exceeds-idle",
                "Grace period is longer than the idle timeout".into(),
            ));
        }
    }
    if !policy.lock_on_suspend {
        out.push(diag(
            DiagnosticSeverity::Info,
            "lock-on-suspend-off",
            "Session will not lock on suspend".into(),
        ));
    }
    if policy.privacy == NotificationPrivacy::ShowAll {
        out.push(diag(
            DiagnosticSeverity::Info,
            "notification-content-shown",
            "Notification content is shown on the lock screen".into(),
        ));
    }
    if battery.percent.map(|p| p > 100).unwrap_or(false) {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "battery-percent-out-of-range",
            "Battery percent is above 100 and is treated as unknown".into(),
        ));
    }
    if let Some(mins) = battery.minutes_remaining {
        if mins < 0 {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "battery-minutes-negative",
                "Battery time remaining is negative and will be clamped".into(),
            ));
        }
    }
    if network.signal_bars > 4 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "signal-bars-out-of-range",
            "Wi-Fi signal bars are above 4 and will be clamped".into(),
        ));
    }
    if network.kind != NetworkKind::Wifi && network.ssid.is_some() {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "ssid-without-wifi",
            "An SSID is set while the network kind is not Wi-Fi".into(),
        ));
    }
    if let Some(media) = media {
        if media.duration_secs < 0
            || media.position_secs < 0
            || media.position_secs > media.duration_secs.max(0)
            || media.volume.map(|v| v > 100).unwrap_or(false)
        {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "media-out-of-range",
                "Media position/duration/volume is out of range".into(),
            ));
        }
    }
    // Honest refusal state (lock8): a tree/diagnostic that
    // only reports lockout hides why entry is refused.
    // Messages stay generic: no gate reason text, no names.
    if controller.method_refusal().is_some() {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "method-not-configured",
            "The current credential kind is not configured for sign-in".into(),
        ));
    }
    if controller.family_blocked_reason(now_unix).is_some() {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "family-blocked",
            "Family limits currently block sign-in".into(),
        ));
    }
    // Parked secret residue (lock8): an entry that survives
    // unlock, identity loss, a refusal gate or lockout is
    // exactly what clear-on-transition exists to prevent;
    // name it instead of reporting the state healthy. The
    // message carries no entry length or content.
    let parked = !controller.entry.is_empty()
        && (controller.phase != LockPhase::Locked
            || controller.current_user().is_none()
            || controller.method_refusal().is_some()
            || controller.family_blocked_reason(now_unix).is_some()
            || matches!(
                controller.feedback(now_unix),
                EntryFeedback::LockedOut { .. }
            ));
    if parked {
        out.push(diag(
            DiagnosticSeverity::Error,
            "entry-parked",
            "A credential entry is present in a state that must not retain one".into(),
        ));
    }
    match controller.feedback(now_unix) {
        EntryFeedback::LockedOut { remaining_secs } => out.push(diag(
            DiagnosticSeverity::Warning,
            "lockout-active",
            format!("Selected user is locked out for {remaining_secs} more seconds"),
        )),
        EntryFeedback::WrongEntry { failures, .. } => out.push(diag(
            DiagnosticSeverity::Info,
            "recent-failures",
            format!("Selected user has {failures} consecutive failed attempt(s)"),
        )),
        EntryFeedback::Ready => {}
    }
    out
}

pub fn is_healthy(diagnostics: &[Diagnostic]) -> bool {
    !diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Error)
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_spoof_blocks_not_clean_labels() {
        for c in ['\u{180b}', '\u{fff9}', '\u{1bca0}', '\u{1d173}', '\u{206a}'] {
            assert!(!is_clean_label(&format!("a{c}b"), 80), "{c:?}");
        }
    }
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    fn controller() -> LockController {
        LockController::new(
            vec![
                UserAccount::new("roshan", "Roshan Kumar Singh", "Signed in", true),
                UserAccount::new("guest", "Guest", "Not signed in", false),
            ],
            CredentialKind::Pin,
        )
    }

    fn media() -> MediaSession {
        MediaSession {
            title: "Secret Track".into(),
            artist: "Someone".into(),
            album: "Album".into(),
            state: PlaybackState::Playing,
            position_secs: 10,
            duration_secs: 200,
            volume: Some(50),
            can_next: true,
            can_previous: true,
            can_play_pause: true,
            can_control: true,
        }
    }

    fn tree(c: &LockController, policy: &AutoLockPolicy) -> Vec<AccessNode> {
        accessibility_tree(
            c,
            3,
            Some(&media()),
            &BatteryStatus::new(82, BatteryState::Discharging, Some(215)),
            &NetworkStatus {
                kind: NetworkKind::Wifi,
                ssid: Some("HomeNet".into()),
                signal_bars: 3,
                vpn_active: true,
            },
            policy,
            &AccessibilitySettings::default(),
            1_000,
        )
    }

    #[test]
    fn sanitize_strips_hostile_label_characters() {
        assert_eq!(sanitize_display_text("  Guest\tUser\n", 80), "Guest User");
        assert_eq!(
            sanitize_display_text("a\u{202E}b\u{200B}c\u{1B}[31m", 80),
            "abc[31m"
        );
        let capped = sanitize_display_text(&"x".repeat(200), 10);
        assert_eq!(capped.chars().count(), 10);
        assert!(capped.ends_with('…'));
        assert!(is_clean_label("Guest", 80));
        assert!(!is_clean_label("a\u{2066}b", 80));
    }

    #[test]
    fn sanitize_scan_is_bounded_and_format_chars_stripped() {
        assert_eq!(
            sanitize_display_text("a\u{2060}b\u{00ad}c\u{180e}d\u{fe0f}e\u{e0041}f", 80),
            "abcdef"
        );
        let hostile = format!("{}x", "\u{202e}".repeat(100_000));
        assert_eq!(sanitize_display_text(&hostile, 80), "\u{2026}");
        let hostile = format!("{}x", " ".repeat(100_000));
        assert_eq!(sanitize_display_text(&hostile, 80), "\u{2026}");
    }

    #[test]
    fn tree_bounds_hostile_account_list_size() {
        let users: Vec<UserAccount> = (0..5000)
            .map(|i| UserAccount::new(format!("u{i}"), format!("User {i}"), "", true))
            .collect();
        let c = LockController::new(users, crate::model::CredentialKind::Pin);
        let tree = accessibility_tree(
            &c,
            0,
            None,
            &BatteryStatus::new(50, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            &AccessibilitySettings::default(),
            1_000,
        );
        assert!(tree.len() < 600, "tree bounded: {}", tree.len());
    }

    #[test]
    fn tree_is_privacy_filtered_and_focusable() {
        let mut c = controller();
        for d in "1234".chars() {
            c.entry.push(d);
        }
        let nodes = tree(&c, &AutoLockPolicy::default());
        assert_eq!(nodes[0].id, "status:lock");
        let credential = nodes.iter().find(|n| n.id == "credential").unwrap();
        assert_eq!(credential.value, "entered");
        let dbg = format!("{nodes:?}");
        for secret in ["HomeNet", "Secret Track", "Someone", "roshan"] {
            assert!(!dbg.contains(secret), "tree leaked {secret}");
        }
        let notifications = nodes
            .iter()
            .find(|n| n.id == "status:notifications")
            .unwrap();
        assert_eq!(notifications.value, "3 waiting");
        assert_eq!(
            initial_focus(&nodes, &AccessibilitySettings::default()).as_deref(),
            Some("credential")
        );
        let first = next_focus(&nodes, None, true).unwrap();
        assert_eq!(first, "user:0");
        let last = next_focus(&nodes, Some(&first), false).unwrap();
        assert_eq!(next_focus(&nodes, Some(&last), true).unwrap(), first);
        // Switching off: other user stays discoverable, disabled.
        let policy = AutoLockPolicy {
            allow_user_switching: false,
            ..AutoLockPolicy::default()
        };
        let nodes = tree(&c, &policy);
        let guest = nodes.iter().find(|n| n.id == "user:1").unwrap();
        assert!(!guest.enabled && guest.focusable);
        assert!(guest.announcement().contains("switching is turned off"));
    }

    #[test]
    fn diagnostics_flag_policy_and_model_problems() {
        let c = controller();
        let battery = BatteryStatus::new(82, BatteryState::Discharging, Some(215));
        let network = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("HomeNet".into()),
            signal_bars: 3,
            vpn_active: false,
        };
        let diags = diagnose(
            &c,
            Some(&media()),
            &battery,
            &network,
            &AutoLockPolicy::default(),
            1_000,
        );
        assert!(is_healthy(&diags));
        let bad_policy = AutoLockPolicy {
            idle_minutes: Some(0),
            grace_secs: 9999,
            lock_on_suspend: false,
            privacy: NotificationPrivacy::ShowAll,
            ..AutoLockPolicy::default()
        };
        let bad_battery = BatteryStatus {
            percent: Some(150),
            state: BatteryState::Discharging,
            minutes_remaining: Some(-5),
        };
        let bad_network = NetworkStatus {
            kind: NetworkKind::Offline,
            ssid: Some("HomeNet".into()),
            signal_bars: 9,
            vpn_active: false,
        };
        let mut bad_media = media();
        bad_media.position_secs = 999;
        let diags = diagnose(
            &c,
            Some(&bad_media),
            &bad_battery,
            &bad_network,
            &bad_policy,
            1_000,
        );
        assert!(!is_healthy(&diags));
        for code in [
            "auto-lock-zero",
            "grace-out-of-range",
            "lock-on-suspend-off",
            "notification-content-shown",
            "battery-percent-out-of-range",
            "battery-minutes-negative",
            "signal-bars-out-of-range",
            "ssid-without-wifi",
            "media-out-of-range",
        ] {
            assert!(diags.iter().any(|d| d.code == code), "missing {code}");
        }
        assert!(!format!("{diags:?}").contains("HomeNet"));
        let empty = LockController::new(vec![], CredentialKind::Pin);
        let diags = diagnose(
            &empty,
            None,
            &battery,
            &network,
            &AutoLockPolicy::default(),
            1_000,
        );
        assert!(diags.iter().any(|d| d.code == "no-users"));
    }
}

#[cfg(test)]
mod proof57_tests {
    use super::*;
    #[test]
    fn proof57_sanitize_invisible_operators() {
        assert_eq!(
            sanitize_display_text("a\u{2061}b\u{2064}c\u{2800}d\u{fff9}e\u{206a}f", 80),
            "abcdef"
        );
        assert!(!is_clean_label("a\u{2800}b", 80));
    }
    #[test]
    fn proof93_sanitize_extended_format_set() {
        assert_eq!(
            sanitize_display_text("a\u{180b}b\u{1bca0}c\u{1d173}d\u{e0000}e", 80),
            "abcde"
        );
        assert!(!is_clean_label("a\u{180c}b", 80));
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::*;
    #[test]
    fn proof6_invisible_operators_are_stripped() {
        assert_eq!(
            sanitize_display_text("Ros\u{2061}han\u{206a}\u{2064}", 64),
            "Roshan"
        );
        assert!(!is_clean_label("Ros\u{2061}han", 64));
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    fn node(id: &str) -> AccessNode {
        AccessNode {
            id: id.into(),
            role: AccessRole::Button,
            label: id.into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        }
    }
    #[test]
    fn proof9_next_focus_duplicate_ids_do_not_stick() {
        let nodes = vec![node("a"), node("a"), node("b")];
        assert_eq!(next_focus(&nodes, Some("a"), true).as_deref(), Some("b"));
        assert_eq!(next_focus(&nodes, Some("b"), true).as_deref(), Some("a"));
        assert_eq!(next_focus(&nodes, Some("a"), false).as_deref(), Some("b"));
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_braille_blank_not_clean_label() {
        assert_eq!(sanitize_display_text("a\u{2800}b", 80), "ab");
        assert!(!is_clean_label("a\u{2800}b", 80));
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};
    #[test]
    fn proof21_diagnose_duplicate_user_past_tree_cap_flagged() {
        let mut users: Vec<UserAccount> = (0..600)
            .map(|i| UserAccount::new(format!("u{i}"), format!("User {i}"), "", false))
            .collect();
        users[599].id = users[0].id.clone();
        let mut c = LockController::new(vec![], CredentialKind::Pin);
        c.users = users;
        let diags = diagnose(
            &c,
            None,
            &BatteryStatus::new(82, BatteryState::Discharging, Some(215)),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            1_000,
        );
        assert!(
            diags
                .iter()
                .any(|d| d.code == "duplicate-user-id" || d.code == "too-many-users"),
            "duplicate past the 512 cap diagnosed healthy: {diags:?}"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_sanitise_truncation_through_space_is_marked() {
        assert_eq!(sanitize_display_text("ab c", 2), "a\u{2026}");
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    fn node(id: &str) -> AccessNode {
        AccessNode {
            id: id.into(),
            role: AccessRole::Button,
            label: "Node".into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        }
    }

    fn tree(controller: &LockController) -> Vec<AccessNode> {
        accessibility_tree(
            controller,
            0,
            None,
            &BatteryStatus::new(50, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            &AccessibilitySettings::default(),
            1_000,
        )
    }

    fn diags(controller: &LockController) -> Vec<Diagnostic> {
        diagnose(
            controller,
            None,
            &BatteryStatus::new(50, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            1_000,
        )
    }

    #[test]
    fn sanitize_strips_format_marks_and_noncharacters() {
        for c in [
            '\u{0600}', '\u{0605}', '\u{06dd}', '\u{070f}', '\u{0890}', '\u{0891}', '\u{08e2}',
            '\u{fdd0}', '\u{fdef}', '\u{fffe}', '\u{ffff}',
        ] {
            assert_eq!(sanitize_display_text(&format!("a{c}b"), 80), "ab", "{c:?}");
            assert!(!is_clean_label(&format!("a{c}b"), 80), "{c:?}");
        }
    }

    #[test]
    fn is_clean_label_length_check_is_bounded() {
        assert!(is_clean_label(
            &"x".repeat(MAX_LABEL_CHARS),
            MAX_LABEL_CHARS
        ));
        assert!(!is_clean_label(
            &"x".repeat(MAX_LABEL_CHARS + 1),
            MAX_LABEL_CHARS
        ));
        assert!(!is_clean_label(&"x".repeat(100_000), MAX_LABEL_CHARS));
    }

    #[test]
    fn focus_skips_invalid_ids_and_caps_nodes_considered() {
        let nodes = vec![
            node("a\u{202e}b"),
            node(""),
            node(&"x".repeat(MAX_LABEL_CHARS + 1)),
            node("a"),
            node("b"),
        ];
        let a11y = AccessibilitySettings {
            focus_credential_first: false,
            ..AccessibilitySettings::default()
        };
        assert_eq!(initial_focus(&nodes, &a11y).as_deref(), Some("a"));
        assert_eq!(next_focus(&nodes, None, true).as_deref(), Some("a"));
        assert_eq!(next_focus(&nodes, Some("a"), true).as_deref(), Some("b"));

        let mut many: Vec<AccessNode> = (0..MAX_FOCUS_NODES)
            .map(|i| node(&format!("n{i}")))
            .collect();
        many.push(node("beyond-cap"));
        let last = format!("n{}", MAX_FOCUS_NODES - 1);
        assert_eq!(
            next_focus(&many, Some(&last), true).as_deref(),
            Some("n0"),
            "nodes past the focus cap must not be considered"
        );
    }

    #[test]
    fn unlock_node_disabled_with_no_user_selected() {
        let mut controller = LockController::new(vec![], CredentialKind::Pin);
        for d in "1234".chars() {
            controller.entry.push(d);
        }
        let nodes = tree(&controller);
        let unlock = nodes.iter().find(|n| n.id == "unlock").unwrap();
        assert!(!unlock.enabled);
        assert_eq!(unlock.value, "no user selected");
    }

    #[test]
    fn selected_user_beyond_cap_is_included_with_truncation_status() {
        let users: Vec<UserAccount> = (0..600)
            .map(|i| UserAccount::new(format!("u{i}"), format!("Name {i}"), "", true))
            .collect();
        let mut controller = LockController::new(vec![], CredentialKind::Pin);
        controller.users = users;
        controller.selected = 599;
        let nodes = tree(&controller);
        let selected = nodes.iter().find(|n| n.id == "user:599").unwrap();
        assert_eq!(selected.value, "selected");
        let truncated = nodes
            .iter()
            .find(|n| n.id == "status:users-truncated")
            .unwrap();
        assert_eq!(truncated.value, "showing 513 of 600");

        controller.selected = 0;
        let nodes = tree(&controller);
        assert!(nodes.iter().all(|n| n.id != "user:599"));
        let truncated = nodes
            .iter()
            .find(|n| n.id == "status:users-truncated")
            .unwrap();
        assert_eq!(truncated.value, "showing 512 of 600");
    }

    #[test]
    fn diagnostics_warn_on_duplicate_sanitised_display_labels() {
        let controller = LockController::new(
            vec![
                UserAccount::new("a", "Guest", "", false),
                UserAccount::new("b", "Guest\u{202e}", "", false),
            ],
            CredentialKind::Pin,
        );
        assert!(diags(&controller)
            .iter()
            .any(|d| d.code == "duplicate-display-label"));

        // Distinct labels, and distinct positional fallbacks
        // for empty names, do not warn.
        let controller = LockController::new(
            vec![
                UserAccount::new("a", "Alice", "", true),
                UserAccount::new("b", "\u{202e}", "", false),
                UserAccount::new("c", "  ", "", false),
            ],
            CredentialKind::Pin,
        );
        assert!(!diags(&controller)
            .iter()
            .any(|d| d.code == "duplicate-display-label"));

        // An empty name whose fallback collides with a real
        // label is a duplicate as displayed.
        let controller = LockController::new(
            vec![
                UserAccount::new("a", "User 2", "", true),
                UserAccount::new("b", "\u{202e}", "", false),
            ],
            CredentialKind::Pin,
        );
        assert!(diags(&controller)
            .iter()
            .any(|d| d.code == "duplicate-display-label"));
    }
}

#[cfg(test)]
mod lock4_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    #[test]
    fn sanitiser_cf_noncharacters_and_scan_cap() {
        assert_eq!(sanitize_display_text("Alice\u{1fffe}", 80), "Alice");
        assert_eq!(sanitize_display_text("a\u{110bd}b", 80), "ab");
        assert!(!is_clean_label("Alice\u{10ffff}", 80));
        let long = "x".repeat(9000);
        assert!(sanitize_display_text(&long, 10000).ends_with('\u{2026}'));
    }

    #[test]
    fn diagnose_cap_and_tree_truncation_honest() {
        let users: Vec<UserAccount> = (0..9000)
            .map(|i| UserAccount::new(format!("u{i}"), format!("User {i}"), "", true))
            .collect();
        let mut c = LockController::new(vec![], CredentialKind::Pin);
        c.users = users;
        let diags = diagnose(
            &c,
            None,
            &BatteryStatus::new(50, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            0,
        );
        assert!(diags.iter().any(|d| d.code == "duplicate-check-truncated"));
    }
}

#[cfg(test)]
mod lock6_tests {
    use super::*;
    use crate::model::{CredentialKind, LockController, UserAccount};

    fn user(id: &str, name: &str) -> UserAccount {
        UserAccount::new(id, name, "Signed in", true)
    }

    #[test]
    fn unique_labels_never_collide_with_literals() {
        let users = vec![user("a", "User 2"), user("b", "\u{202e} ")];
        assert_ne!(
            unique_user_label(&users, 0, 80),
            unique_user_label(&users, 1, 80)
        );
        let users = vec![
            user("a", "Alice"),
            user("b", "Alice"),
            user("c", "Alice (User 1)"),
        ];
        let labels: Vec<_> = (0..3).map(|i| unique_user_label(&users, i, 80)).collect();
        assert_ne!(labels[0], labels[1]);
        assert_ne!(labels[0], labels[2]);
        assert_ne!(labels[1], labels[2]);
    }

    #[test]
    fn private_use_stripped_and_homoglyph_duplicates_flagged() {
        assert_eq!(sanitize_display_text("Al\u{e000}ice", 80), "Alice");
        let c = LockController::new(
            vec![user("a", "Alice"), user("b", "Аlice")],
            CredentialKind::Password,
        );
        let diags = diagnose(
            &c,
            None,
            &crate::model::BatteryStatus::new(50, crate::model::BatteryState::Discharging, None),
            &crate::model::NetworkStatus {
                kind: crate::model::NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &crate::model::AutoLockPolicy::default(),
            0,
        );
        assert!(
            diags.iter().any(|d| d.code == "duplicate-display-label"),
            "{diags:?}"
        );
    }
}

#[cfg(test)]
mod lock8_tests {
    use super::*;
    use crate::model::{CredentialKind, LockController, LockPhase, UserAccount};

    fn user(id: &str, name: &str) -> UserAccount {
        UserAccount::new(id, name, "Signed in", true)
    }

    fn diags(c: &LockController) -> Vec<Diagnostic> {
        diagnose(
            c,
            None,
            &BatteryStatus::new(50, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            1_000,
        )
    }

    #[test]
    fn unique_label_cap_holds_for_tiny_caps_and_fallbacks() {
        let users = vec![user("a", "Alice"), user("b", "Alice")];
        for max in [0, 1, 4, 8, 12] {
            for i in 0..2 {
                let label = unique_user_label(&users, i, max);
                assert!(
                    label.chars().count() <= max,
                    "max {max} label {label:?} over cap"
                );
            }
        }
        let users = vec![user("a", "\u{202e}")];
        assert!(unique_user_label(&users, 0, 4).chars().count() <= 4);
        assert!(unique_user_label(&users, 999, 4).chars().count() <= 4);
    }

    #[test]
    fn unique_labels_disambiguate_confusable_twins() {
        // Case and homoglyph twins read identically; the
        // tree must not announce them identically.
        let users = vec![user("a", "Alice"), user("b", "alice"), user("c", "Аlice")];
        let labels: Vec<_> = (0..3).map(|i| unique_user_label(&users, i, 80)).collect();
        assert_ne!(labels[0], labels[1]);
        assert_ne!(labels[0], labels[2]);
        assert_ne!(labels[1], labels[2]);
        // Batch labels (tree path) agree and stay distinct.
        let batch = unique_user_labels(&users, &[0, 1, 2], 80);
        assert_eq!(batch, labels);
    }

    #[test]
    fn chief1141_batch_labels_at_shown_cap_match_single() {
        // Full shown set (MAX_TREE_USERS + 1 rows): duplicate
        // names, a literal name equal to row 0's generated
        // suffix, and one unique name. Batch labels must
        // match the single-row path exactly (the predicate
        // refactor must not change collision semantics).
        let mut users: Vec<_> = (0..MAX_TREE_USERS - 1)
            .map(|i| user(&format!("u{i}"), "Alice"))
            .collect();
        users.push(user("lit", "Alice (User 1)"));
        users.push(user("zed", "Zed"));
        assert_eq!(users.len(), MAX_TREE_USERS + 1);
        let indices: Vec<usize> = (0..users.len()).collect();
        let batch = unique_user_labels(&users, &indices, MAX_LABEL_CHARS);
        assert_eq!(batch.len(), users.len());
        // Row 0's first suffix is taken by the literal row.
        assert_eq!(batch[0], "Alice (User 1-2)");
        assert_eq!(batch[MAX_TREE_USERS - 1], "Alice (User 1)");
        assert_eq!(batch[MAX_TREE_USERS], "Zed");
        let unique: std::collections::HashSet<_> = batch.iter().collect();
        assert_eq!(unique.len(), batch.len(), "labels not unique");
        for &i in &[0usize, 1, MAX_TREE_USERS - 1, MAX_TREE_USERS] {
            assert_eq!(
                batch[i],
                unique_user_label(&users, i, MAX_LABEL_CHARS),
                "row {i}"
            );
        }
        assert!(batch.iter().all(|l| l.chars().count() <= MAX_LABEL_CHARS));
        // Over-cap node id fails the bounded count.
        assert!(!is_valid_node_id(&"x".repeat(MAX_LABEL_CHARS + 1)));
        assert!(is_valid_node_id("user:3"));
    }

    #[test]
    fn skeleton_folds_fullwidth_digits_and_circled_letters() {
        let c = LockController::new(
            vec![user("a", "User 2"), user("b", "User \u{ff12}")],
            CredentialKind::Pin,
        );
        assert!(diags(&c)
            .iter()
            .any(|d| d.code == "duplicate-display-label"));
        let c = LockController::new(
            vec![user("a", "Alice"), user("b", "\u{24d0}lice")],
            CredentialKind::Pin,
        );
        assert!(diags(&c)
            .iter()
            .any(|d| d.code == "duplicate-display-label"));
    }

    #[test]
    fn announcement_never_has_dangling_separators() {
        let node = AccessNode {
            id: "x".into(),
            role: AccessRole::Button,
            label: "\u{202e}".into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        };
        assert_eq!(node.announcement(), "button");
    }

    #[test]
    fn diagnose_flags_parked_entry_after_unlock() {
        let mut c = LockController::new(vec![user("a", "Alice")], CredentialKind::Pin);
        for d in "1234".chars() {
            c.entry.push(d);
        }
        // Entry while locked and ready is normal.
        assert!(!diags(&c).iter().any(|d| d.code == "entry-parked"));
        c.phase = LockPhase::UnlockedDemo;
        let found = diags(&c);
        assert!(found.iter().any(|d| d.code == "entry-parked"));
        assert!(!is_healthy(&found));
        assert!(!format!("{found:?}").contains("1234"));
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    #[test]
    fn redact_before_cap_never_shows_partial_secret() {
        // Secret straddling the cap: capped-first would show
        // "note password=hunt"; redact-first shows none of it.
        let out = sanitize_redacted("note password=hunter2hunter2 end", 24);
        assert!(!out.contains("hunter"), "{out}");
        assert!(out.chars().count() <= 24, "{out}");
        // Invisible split joins during wide sanitise, then
        // the joined key is matched and redacted.
        let out = sanitize_redacted("pass\u{200b}word=hunter2", 80);
        assert_eq!(out, "password=[redacted]");
        // Value as the next word, Bearer, and URL userinfo.
        assert_eq!(
            sanitize_redacted("token: abc123 Bearer xyz789", 80),
            "token: [redacted] Bearer [redacted]"
        );
        assert_eq!(
            sanitize_redacted("see https://user:pw@host.example/x", 80),
            "see https://[redacted]@host.example/x"
        );
        // Bare words are not values: normal labels unchanged.
        for clean in ["Password entry only", "Secret Track", "Alice Token"] {
            assert_eq!(sanitize_redacted(clean, 80), clean);
            assert!(is_clean_label(clean, 80), "{clean}");
        }
        assert!(!is_clean_label("password=hunter2", 80));
    }

    #[test]
    fn shell_redactor_matches_agent_strength() {
        // Remy residuals: the shell copy used to match only
        // exact keys, leaking every shape below to the tree,
        // announcement and physical display while the agent
        // facade caught them. One canonical engine now.
        let cases: &[(&str, &str)] = &[
            ("Bearer abcdef123456", "abcdef123456"),
            ("Bearer=abcdef123456", "abcdef123456"),
            ("bearer: abcdef123456", "abcdef123456"),
            ("password hunter2", "hunter2"),
            ("password is hunter2", "hunter2"),
            ("db_password=hunter2", "hunter2"),
            ("myPassword: hunter2", "hunter2"),
            ("x-api-key: abcdef123456", "abcdef123456"),
            ("X-Api-Key=abcdef123456", "abcdef123456"),
            ("Cookie: session=abcdef123456; theme=dark", "abcdef123456"),
            ("Set-Cookie: session=abcdef123456", "abcdef123456"),
            ("passphrase = correct horse battery staple", "correct horse"),
            ("token abcdef123456", "abcdef123456"),
            ("session_token=abcdef123456", "abcdef123456"),
            ("//alice:hunter2@example.com/x", "hunter2"),
            ("alice:hunter2@example.com", "hunter2"),
            ("https://alice;hunter2@example.com/x", "hunter2"),
            ("https://example.com/cb?token=abcdef123456", "abcdef123456"),
            ("Authorization: Basic dXNlcjpodW50ZXIy", "dXNlcjpodW50ZXIy"),
            (
                "Digest username=\"alice\", response=\"0123456789abcdef\"",
                "0123456789abcdef",
            ),
            ("{\"password\": \"hunter2\"}", "hunter2"),
            ("password%3Dhunter2", "hunter2"),
            ("alice@example.com", "alice@example.com"),
            ("alice;hunter2@example.com", "hunter2"),
            ("alice|hunter2@example.com", "hunter2"),
            ("alice=hunter2@example.com", "hunter2"),
            ("/mnt/alice:hunter2@example.com", "hunter2"),
            ("//alice@example.com/x", "alice"),
            ("//alice:hunter2", "hunter2"),
            ("password=<redacted> hunter2", "hunter2"),
            ("Bearer [hidden] abcdef123456", "abcdef123456"),
            ("token=[redacted]abcdef123456", "abcdef123456"),
            ("Cookie: <redacted> session=abcdef123456", "abcdef123456"),
            ("/home/alice/.ssh/id_rsa", "/home/alice"),
        ];
        for (text, secret) in cases {
            let out = sanitize_redacted(text, 80);
            assert!(
                !out.contains(secret),
                "{text:?} -> {out:?} leaked {secret:?}"
            );
            assert!(out.contains(REDACTED), "{text:?} -> {out:?} unmarked");
            assert!(!is_clean_label(text, 80), "{text:?} judged clean");
        }
        // Cap-straddling compound/header secrets: no fragment.
        for text in [
            format!("{} db_password=hunter2hunter2", "A".repeat(56)),
            format!("{} Cookie: session=abcdef123456", "A".repeat(56)),
            format!("{} Bearer abcdef123456", "A".repeat(60)),
        ] {
            let out = sanitize_redacted(&text, 80);
            assert!(!out.contains("hunter"), "{out}");
            assert!(!out.contains("abcdef"), "{out}");
            assert!(out.chars().count() <= 80, "{out}");
        }
        // Tiny cap still judges the whole shape (wide window
        // floor): the value never reaches a 4-char label.
        let out = sanitize_redacted("password=hunter2", 4);
        assert!(!out.contains("hunt"), "{out}");
        assert!(out.chars().count() <= 4, "{out}");
    }

    #[test]
    fn shrinkage_cannot_pull_wide_boundary_fragment() {
        // Email straddling the wide cap (640 at cap 80):
        // host cut, shape unmatched, shrinkage from the
        // password redaction would expose `alice@…`.
        let text = format!("password={}, alice@example.com", "x".repeat(622));
        let out = sanitize_redacted(&text, 80);
        assert!(!out.contains("alice@"), "{out}");
        assert!(out.chars().count() <= 80, "{out}");
        // Intact secret beyond the cap but inside wide:
        // pulled in by shrinkage only in redacted form.
        let text = format!("password={} alice@example.com", "x".repeat(100));
        let out = sanitize_redacted(&text, 80);
        assert!(!out.contains("alice@example.com"), "{out}");
        // Long single-token label still shows its prefix:
        // the guard must not blank it.
        let out = sanitize_redacted(&"a".repeat(2000), 80);
        assert_eq!(out.chars().count(), 80, "{out}");
        assert!(out.starts_with("aaaa"), "{out}");
        // Idempotent re-redaction over representative shapes.
        for text in [
            "db_password=hunter2pw",
            "Cookie: session=abcdef123456",
            "Bearer abcdef123456",
            "password=<redacted>",
        ] {
            let once = sanitize_redacted(text, 80);
            assert_eq!(sanitize_redacted(&once, 80), once, "{text}");
        }
        assert!(is_clean_label("password=[redacted]", 80));
        assert!(!is_clean_label("password=[hidden]", 80));
    }

    #[test]
    fn grammar_node_ids_valid_secret_ids_not() {
        for id in [
            "status:lock",
            "user:3",
            "a11y:large-text",
            "pin:back",
            "credential",
            "unlock",
        ] {
            assert!(is_valid_node_id(id), "{id}");
        }
        for id in [
            "password:hunter2",
            "pin:1234",
            "alice@example.com",
            "token:abcdef123456",
        ] {
            assert!(!is_valid_node_id(id), "{id}");
        }
        // Internal status prose survives implicit pairing.
        for text in [
            "No auth backend; unlock fails closed",
            "unix_chkpwd auth requested but the current user is unknown",
            "MPRIS: checking session bus",
            "session locked",
        ] {
            assert_eq!(sanitize_redacted(text, 160), text, "{text}");
        }
        // Explicit forms still redact.
        assert!(!sanitize_redacted("auth=backend123", 80).contains("backend123"));
        // Exact internal-status exemption cannot shield an
        // appended secret.
        assert!(!sanitize_redacted(
            "unix_chkpwd auth requested but the current user is unknown hunter2secret",
            160
        )
        .contains("hunter2secret"));
    }

    #[test]
    fn grammar_node_id_exact_allowlist_rejects_forged_segments() {
        // Every id form the code actually generates is
        // grammar (and therefore a valid node id).
        for id in [
            "status:lock",
            "status:network",
            "status:battery",
            "status:notifications",
            "status:media",
            "status:auto-lock",
            "status:users-truncated",
            "status:agent-truncated",
            "a11y:announcements",
            "a11y:focus-credential-first",
            "a11y:high-contrast",
            "a11y:large-text",
            "a11y:reduce-motion",
            "pin:back",
            "pin:clear",
            "user:0",
            "user:3",
            "user:599",
            "node:0",
            "node:5",
            "node:5-2",
        ] {
            assert!(is_grammar_node_id(id), "{id}");
            assert!(is_valid_node_id(id), "{id}");
        }
        // Bare credential/unlock are generated ids, valid via
        // the clean-label path, but their colon forms are
        // never generated and are not grammar.
        for id in ["credential", "unlock"] {
            assert!(!is_grammar_node_id(id), "{id}");
            assert!(is_valid_node_id(id), "{id}");
        }
        // Forged arbitrary segments are not grammar, whatever
        // the prefix: the old prefix-plus-charset rule let any
        // lowercase/digit/-/_ segment through verbatim.
        for id in [
            "unlock:hunter2",
            "credential:hunter2",
            "status:whatever",
            "status:lock:extra",
            "a11y:whatever",
            "pin:whatever",
            "pin:1",
            "pin:1234",
            "user:alice",
            "user:3:extra",
            "user:",
            "node:abc",
            "node:5-abc",
            "node:abc-2",
            "node:-5",
            "node:5-",
            "node:5-2-3",
            "node:5:2",
        ] {
            assert!(!is_grammar_node_id(id), "{id}");
        }
        // Secret-shaped forged segments must not survive as
        // valid node ids through either layer.
        for id in [
            "unlock:abcdef1234567890abcdef1234567890",
            "credential:abcdef1234567890abcdef1234567890",
            "status:abcdef1234567890abcdef1234567890",
            "a11y:abcdef1234567890abcdef1234567890",
            "pin:abcdef1234567890abcdef1234567890",
            "user:abcdef1234567890abcdef1234567890",
            "node:abcdef1234567890abcdef1234567890",
            "status:lock:abcdef1234567890abcdef1234567890",
        ] {
            assert!(!is_grammar_node_id(id), "{id}");
            assert!(!is_valid_node_id(id), "{id}");
        }
    }

    #[test]
    fn residuals2_passcode_psk_entity_separator_quadratic() {
        // Remy lock #1798 residuals, folded into the
        // crabby-redact migration: shapes the deleted local
        // engine leaked or handled quadratically.
        let cases: &[(&str, &str)] = &[
            ("passcode=hunter2", "hunter2"),
            ("psk=hunter2", "hunter2"),
            ("wifi psk: hunter2", "hunter2"),
            ("password&#61;hunter2", "hunter2"),
            ("pass&#119;ord=hunter2", "hunter2"),
            ("password&equals;hunter2", "hunter2"),
            ("password\\u003dhunter2", "hunter2"),
            ("pass\\u0077ord=hunter2", "hunter2"),
            ("password/hunter2", "hunter2"),
            ("password(hunter2)", "hunter2"),
            ("password|hunter2", "hunter2"),
            ("token[0]=abcdef123456", "abcdef123456"),
            ("Digest:response=0123456789abcdef", "0123456789abcdef"),
            (
                "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}hunter2",
                "hunter2",
            ),
        ];
        for (text, secret) in cases {
            let out = sanitize_redacted(text, 80);
            assert!(!out.contains(secret), "{text:?} -> {out:?} leaked");
            assert!(out.contains(REDACTED), "{text:?} -> {out:?} unmarked");
            assert!(!is_clean_label(text, 80), "{text:?} judged clean");
        }
        // Separator grammar: secret-key node ids are not
        // navigation grammar.
        for id in ["passcode:1234", "psk:hunter2", "password/hunter2"] {
            assert!(!is_valid_node_id(id), "{id}");
        }
        // Innocent prose joins survive.
        for clean in ["password-rotation", "secret.txt", "Passcode entry"] {
            assert_eq!(sanitize_redacted(clean, 80), clean, "{clean}");
        }
        // Quadratic floods stay bounded and capped.
        for text in [
            "a=".repeat(10_000),
            "/segment".repeat(5_000),
            format!("password={}", "x".repeat(100_000)),
            format!("{}password=hunter2", "x".repeat(5_000)),
        ] {
            let out = sanitize_redacted(&text, 80);
            assert!(out.chars().count() <= 80, "{}", out.chars().count());
            assert!(!out.contains("hunter2"), "{out}");
        }
    }

    #[test]
    fn forged_node_announcement_redacts_secrets() {
        let node = AccessNode {
            id: "x".into(),
            role: AccessRole::Status,
            label: "token=abc123".into(),
            value: String::new(),
            detail: "pin: 1234".into(),
            enabled: true,
            focusable: false,
        };
        let ann = node.announcement();
        assert!(!ann.contains("abc123"), "{ann}");
        assert!(!ann.contains("1234"), "{ann}");
    }
}
