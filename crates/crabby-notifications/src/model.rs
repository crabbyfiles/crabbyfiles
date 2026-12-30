//! Notification model: the UI-free core of Crabby Notifications.
//!
//! A [`Center`] owns live notifications, closed-notification
//! history, per-app permissions and the focus (do-not-disturb)
//! mode. Posting runs a delivery decision (banner, silent
//! history, or suppressed) from urgency + per-app permission +
//! focus mode + quiet hours. Grouping is by app, with an
//! optional per-notification thread key shown inside the group.
//!
//! Focus scheduling (named weekday windows, next-transition)
//! lives in [`crate::schedule`]; the single legacy quiet-hours
//! window below still works and combines with schedules.
//!
//! Times are Unix seconds supplied by the caller, so every rule
//! is deterministic and unit-testable. Critical notifications
//! never auto-expire (freedesktop convention); other urgencies
//! expire at their deadline or a default TTL.

use crate::digest::{DigestEntry, DigestPolicy, DigestQueue, DigestStatus, DigestSummary};
use crate::schedule::{weekday_minute_from_unix, ScheduleSet};

pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_BODY_CHARS: usize = 1000;
pub const MAX_ACTIONS: usize = 5;
pub const DEFAULT_TTL_SECS: i64 = 7 * 24 * 3600;
pub const DEFAULT_MAX_ITEMS: usize = 200;
pub const DEFAULT_MAX_HISTORY: usize = 500;
/// Hard ceiling for `Center::max_items` / `max_history`, however
/// a caller sets the public fields: the inbox/history can never
/// be grown into an unbounded store.
pub const MAX_ITEMS_CEILING: usize = 10_000;
/// Stored per-app permission rows cap (shared with persist).
pub const MAX_PERMISSIONS: usize = 512;
/// Ids stay inside the freedesktop uint32 space so D-Bus
/// replies/signals never truncate-collide.
pub const MAX_NOTIFICATION_ID: u64 = u32::MAX as u64;
/// Persisted/restored timestamps are clamped into
/// 1970..=2100; anything outside is hostile or corrupt and
/// would poison relative-label / expiry arithmetic.
pub const MAX_TIMESTAMP_UNIX: i64 = 4_102_444_800; // 2100-01-01 UTC
/// App identity the delivered digest summary posts under. It
/// gets a normal permission row (the user can banner-off or
/// block it in Apps), but it is never itself queued for a
/// digest: a silenced summary summarizing itself would loop.
pub const DIGEST_APP_ID: &str = "crabby-digest";
pub const DIGEST_APP_NAME: &str = "Crabby Digest";

pub(crate) fn clamp_timestamp(t: i64) -> i64 {
    t.clamp(0, MAX_TIMESTAMP_UNIX)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Urgency {
    Low,
    Normal,
    Critical,
}

impl Urgency {
    pub fn label(self) -> &'static str {
        match self {
            Urgency::Low => "Low",
            Urgency::Normal => "Normal",
            Urgency::Critical => "Critical",
        }
    }
    /// freedesktop `urgency` hint byte: 0 low, 1 normal, 2 critical.
    pub fn dbus_byte(self) -> u8 {
        match self {
            Urgency::Low => 0,
            Urgency::Normal => 1,
            Urgency::Critical => 2,
        }
    }
    pub fn from_dbus_byte(b: u8) -> Urgency {
        match b {
            0 => Urgency::Low,
            2 => Urgency::Critical,
            // Unknown bytes never escalate to critical.
            _ => Urgency::Normal,
        }
    }
    pub fn parse(s: &str) -> Option<Urgency> {
        // Bounded, allocation-free: hostile megabyte "urgency"
        // strings are rejected, never lowercased wholesale.
        if s.len() > 16 {
            return None;
        }
        if s.eq_ignore_ascii_case("low") {
            Some(Urgency::Low)
        } else if s.eq_ignore_ascii_case("normal") {
            Some(Urgency::Normal)
        } else if s.eq_ignore_ascii_case("critical") || s.eq_ignore_ascii_case("urgent") {
            Some(Urgency::Critical)
        } else {
            None
        }
    }
}

/// Where a notification entered the center. Bridge sources are
/// labelled so the UI never implies a platform path is wired
/// when it is only designed (see `platform_bridge`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Posted by a Crabby suite app / the center itself.
    Local,
    /// Arrived through the Linux D-Bus server (stub, not wired).
    DBus,
    /// Mirrored from a Windows toast (stub, not wired).
    WindowsToast,
    /// Mirrored from macOS Notification Center (stub, not wired).
    MacToast,
    /// Seeded demo data, always labelled in the UI.
    Demo,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Local => "Crabby app",
            Source::DBus => "D-Bus",
            Source::WindowsToast => "Windows toast (stub)",
            Source::MacToast => "macOS (stub)",
            Source::Demo => "Demo data",
        }
    }
    pub fn tag(self) -> &'static str {
        match self {
            Source::Local => "local",
            Source::DBus => "dbus",
            Source::WindowsToast => "windows",
            Source::MacToast => "macos",
            Source::Demo => "demo",
        }
    }
    pub fn from_tag(s: &str) -> Source {
        match s {
            "dbus" => Source::DBus,
            "windows" => Source::WindowsToast,
            "macos" => Source::MacToast,
            "demo" => Source::Demo,
            _ => Source::Local,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct NotificationAction {
    pub id: String,
    pub label: String,
}

impl NotificationAction {
    pub fn new(id: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
        }
    }
}

/// Input for [`Center::post`]. `expires_in_secs: None` uses the
/// default TTL; `Some(0)` (or negative) means "never expires"
/// for non-critical items, matching freedesktop
/// `expire_timeout = 0`.
#[derive(Clone)]
pub struct NewNotification {
    pub app_id: String,
    pub app_name: String,
    pub title: String,
    pub body: String,
    pub urgency: Urgency,
    pub category: Option<String>,
    pub group_key: Option<String>,
    pub actions: Vec<NotificationAction>,
    pub expires_in_secs: Option<i64>,
    pub source: Source,
    /// freedesktop `replaces_id`: update this live notification
    /// in place instead of stacking a new one.
    pub replaces_id: Option<u64>,
    /// freedesktop `transient` hint: show live only. Never
    /// written to the shared store and never kept in history
    /// after close/suppression (senders use it for content
    /// that must not linger, e.g. one-time codes).
    pub transient: bool,
    /// freedesktop `suppress-sound` hint: the sender asks for
    /// no sound even if the app's sound setting is on. The
    /// user's per-app setting and focus silencing still win
    /// over a sender that does *not* suppress.
    pub suppress_sound: bool,
    /// freedesktop `sound-name` hint: requested theme sound
    /// name (bounded/sanitised at post). Recorded with the
    /// sound decision; the sound engine honours it at the post site.
    pub sound_name: Option<String>,
}

impl NewNotification {
    pub fn new(
        app_id: impl Into<String>,
        app_name: impl Into<String>,
        title: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        Self {
            app_id: app_id.into(),
            app_name: app_name.into(),
            title: title.into(),
            body: body.into(),
            urgency: Urgency::Normal,
            category: None,
            group_key: None,
            actions: Vec::new(),
            expires_in_secs: None,
            source: Source::Local,
            replaces_id: None,
            transient: false,
            suppress_sound: false,
            sound_name: None,
        }
    }
    pub fn transient(mut self, transient: bool) -> Self {
        self.transient = transient;
        self
    }
    pub fn suppress_sound(mut self, suppress: bool) -> Self {
        self.suppress_sound = suppress;
        self
    }
    pub fn sound_name(mut self, name: &str) -> Self {
        // Bounded copy: names past the stored cap are dropped
        // whole at post (exact-or-drop), never truncated onto
        // another sound; copying megabytes only wastes memory.
        self.sound_name = Some(name.chars().take(512).collect());
        self
    }
    pub fn urgency(mut self, u: Urgency) -> Self {
        self.urgency = u;
        self
    }
    pub fn action(mut self, id: &str, label: &str) -> Self {
        // Builder-side cap too: at most MAX_ACTIONS survive
        // posting, so queueing thousands only wastes memory.
        if self.actions.len() < MAX_ACTIONS * 4 {
            // Bounded copies: an over-long id stays over the
            // stored cap after this cut, so sanitize_actions
            // still drops it instead of truncating it onto
            // another action's id.
            self.actions.push(NotificationAction::new(
                id.chars().take(256).collect::<String>(),
                label.chars().take(256).collect::<String>(),
            ));
        }
        self
    }
    pub fn group(mut self, key: &str) -> Self {
        self.group_key = Some(key.chars().take(512).collect());
        self
    }
    pub fn category(mut self, c: &str) -> Self {
        self.category = Some(c.chars().take(512).collect());
        self
    }
}

#[derive(Clone, PartialEq)]
pub struct Notification {
    pub id: u64,
    pub app_id: String,
    pub app_name: String,
    pub title: String,
    pub body: String,
    pub urgency: Urgency,
    pub category: Option<String>,
    pub group_key: Option<String>,
    pub actions: Vec<NotificationAction>,
    pub created_unix: i64,
    pub expires_unix: Option<i64>,
    pub read: bool,
    pub snoozed_until_unix: Option<i64>,
    pub source: Source,
    /// Live-only (freedesktop `transient`): excluded from the
    /// persisted store and from history on close.
    pub transient: bool,
    /// Requested theme sound name, if the sender named one.
    pub sound_name: Option<String>,
    /// Sound decision recorded at post time (see
    /// [`SoundDecision`]). Restored items from a store written
    /// before sound decisions existed carry
    /// `Silent("no sound decision recorded")`, never a
    /// fabricated play.
    pub sound: SoundDecision,
}

/// What the center decided about sound for one post. `Play`
/// means this post was allowed to make sound; the sound
/// engine (`crate::sound`) honours the decision at the post
/// site and reports its own outcome (played / coalesced /
/// no player), so the decision label itself never claims
/// anything was heard.
#[derive(Clone, PartialEq, Eq)]
pub enum SoundDecision {
    /// Bannered, per-app sound on, sender did not suppress.
    /// Carries the requested theme sound name, if any.
    Play(Option<String>),
    /// No sound, with the reason (blocked, banners off,
    /// focus/quiet silencing, per-app sound off, or sender
    /// `suppress-sound`).
    Silent(String),
}

impl SoundDecision {
    pub fn should_play(&self) -> bool {
        matches!(self, SoundDecision::Play(_))
    }
    pub fn label(&self) -> String {
        match self {
            SoundDecision::Play(Some(name)) => {
                format!("Sound allowed ({})", sanitize_text(name, 128, false))
            }
            SoundDecision::Play(None) => "Sound allowed".into(),
            SoundDecision::Silent(why) => {
                format!("No sound ({})", sanitize_text(why, 128, false))
            }
        }
    }
}

impl Notification {
    pub fn is_snoozed(&self, now_unix: i64) -> bool {
        self.snoozed_until_unix
            .map(|t| t > now_unix)
            .unwrap_or(false)
    }
    pub fn is_expired(&self, now_unix: i64) -> bool {
        // Critical items never auto-expire, even with a deadline.
        self.urgency != Urgency::Critical
            && self.expires_unix.map(|t| t <= now_unix).unwrap_or(false)
    }
}

/// Focus / do-not-disturb modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusMode {
    /// Everything banners (subject to per-app permission).
    Off,
    /// Only critical notifications banner; the rest land silently.
    DoNotDisturb,
    /// Critical plus apps the user allow-listed for focus.
    Focus,
}

impl FocusMode {
    pub fn label(self) -> &'static str {
        match self {
            FocusMode::Off => "Off",
            FocusMode::DoNotDisturb => "Do not disturb",
            FocusMode::Focus => "Focus",
        }
    }
    pub fn tag(self) -> &'static str {
        match self {
            FocusMode::Off => "off",
            FocusMode::DoNotDisturb => "dnd",
            FocusMode::Focus => "focus",
        }
    }
    pub fn parse(s: &str) -> Option<FocusMode> {
        if s.len() > 16 {
            return None;
        }
        if s.eq_ignore_ascii_case("off") || s.eq_ignore_ascii_case("none") {
            Some(FocusMode::Off)
        } else if s.eq_ignore_ascii_case("dnd")
            || s.eq_ignore_ascii_case("do-not-disturb")
            || s.eq_ignore_ascii_case("donotdisturb")
        {
            Some(FocusMode::DoNotDisturb)
        } else if s.eq_ignore_ascii_case("focus") {
            Some(FocusMode::Focus)
        } else {
            None
        }
    }
}

/// A daily quiet-hours window in local minutes-of-day. Wraps
/// midnight when `start > end` (e.g. 22:00-07:00). While active
/// it behaves like Do Not Disturb unless a stricter manual mode
/// is already on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuietHours {
    pub start_min: u16,
    pub end_min: u16,
    pub enabled: bool,
}

impl Default for QuietHours {
    fn default() -> Self {
        Self {
            start_min: 22 * 60,
            end_min: 7 * 60,
            enabled: false,
        }
    }
}

impl QuietHours {
    pub fn is_active(&self, minute_of_day: u16) -> bool {
        // Public fields may hold out-of-range minutes from a
        // hand-built/restored value; fail closed instead of
        // modulo-coercing them into a real window.
        if !self.enabled
            || self.start_min >= 1440
            || self.end_min >= 1440
            || minute_of_day >= 1440
            || self.start_min == self.end_min
        {
            return false;
        }
        let (start, end, m) = (self.start_min, self.end_min, minute_of_day);
        if start < end {
            m >= start && m < end
        } else {
            m >= start || m < end
        }
    }
    pub fn label(&self) -> String {
        // Out-of-range/equal minutes are invalid, never
        // modulo-repaired into a window nobody configured
        // (is_active already fails closed on them).
        if self.start_min >= 1440 || self.end_min >= 1440 || self.start_min == self.end_min {
            return "invalid".into();
        }
        let start = self.start_min;
        let end = self.end_min;
        format!(
            "{:02}:{:02}-{:02}:{:02}",
            start / 60,
            start % 60,
            end / 60,
            end % 60
        )
    }
}

/// Per-app permission row. Unknown apps get a default-allow row
/// created on first post (OS convention), which the user can
/// then tighten in the Apps tab. This is separate from the
/// agent API, which is deny-by-default.
#[derive(Clone, PartialEq, Eq)]
pub struct AppPermission {
    pub app_id: String,
    pub app_name: String,
    /// May post at all. Off = suppressed (still audited in history).
    pub allowed: bool,
    /// May show a banner/toast. Off = silent history only.
    pub banners: bool,
    /// May banner while Focus mode is on (critical always may).
    pub allow_in_focus: bool,
    /// Keep closed items in history. Off = closed means gone.
    pub keep_history: bool,
    /// Include silenced items in the grouped digest summary.
    /// Off = per-app digest opt-out: silenced items wait in
    /// the inbox only and are never summarized (titles of an
    /// app the user silenced need not reappear in a banner).
    pub digest: bool,
    /// May make sound when a notification banners. Off =
    /// banner/inbox only, never sound, critical included
    /// (the user's explicit per-app choice beats urgency).
    /// No sound engine plays anything yet; this gates the
    /// recorded [`SoundDecision`] a future engine honours.
    pub sound: bool,
}

impl AppPermission {
    /// True when every flag still holds its default-allow
    /// value: the row records no user choice, so it is the
    /// only kind of row a full permission table may evict to
    /// make room for an explicit new row (evicting a
    /// customized row could silently unblock a blocked app).
    pub fn is_pristine_default(&self) -> bool {
        self.allowed
            && self.banners
            && !self.allow_in_focus
            && self.keep_history
            && self.digest
            && self.sound
    }

    /// Restrictive stand-in for an unknown app posting while
    /// the permission table is full. Exhaustion must fail
    /// closed, not default-allow: a poster that minted
    /// `MAX_PERMISSIONS` app ids must not earn itself (or the
    /// next new app) an unblockable banner/sound/digest
    /// channel. The item still lands in the inbox/history so
    /// nothing is silently lost; it just cannot interrupt.
    pub(crate) fn overflow_silenced(app_id: &str, app_name: &str) -> Self {
        Self {
            app_id: app_id.into(),
            app_name: app_name.into(),
            allowed: true,
            banners: false,
            allow_in_focus: false,
            keep_history: true,
            digest: false,
            sound: false,
        }
    }

    pub fn new(app_id: &str, app_name: &str) -> Self {
        Self {
            app_id: app_id.into(),
            app_name: app_name.into(),
            allowed: true,
            banners: true,
            allow_in_focus: false,
            keep_history: true,
            digest: true,
            sound: true,
        }
    }
}

/// What happened to a posted notification.
#[derive(Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Show a banner/toast now.
    Banner,
    /// Stored in the inbox without interrupting.
    Silent(String),
    /// Refused by per-app permission; not stored live.
    Suppressed(String),
}

impl Delivery {
    pub fn label(&self) -> String {
        match self {
            Delivery::Banner => "Banner shown".into(),
            Delivery::Silent(why) => {
                format!("Delivered silently ({})", sanitize_text(why, 128, false))
            }
            Delivery::Suppressed(why) => {
                format!("Suppressed ({})", sanitize_text(why, 128, false))
            }
        }
    }
    pub fn is_banner(&self) -> bool {
        matches!(self, Delivery::Banner)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PostOutcome {
    /// Live id, or `None` when suppressed.
    pub id: Option<u64>,
    pub delivery: Delivery,
    pub replaced: bool,
    /// Sound decision for this post (same value stored on
    /// the live item; suppressed posts are always silent).
    pub sound: SoundDecision,
}

/// Result of [`Center::deliver_due_digest`]. Non-delivered
/// variants leave the queue intact (stale entries pruned).
#[derive(Clone, PartialEq, Eq)]
pub enum DigestOutcome {
    Empty,
    NotDue {
        queued: usize,
        next_due_unix: Option<i64>,
    },
    /// Due, but a focus mode is in effect; automatic
    /// delivery waits for it to end.
    DeferredFocus {
        queued: usize,
        next_due_unix: Option<i64>,
    },
    /// The user blocked the digest app; nothing drained.
    Blocked {
        queued: usize,
    },
    Delivered {
        summary: DigestSummary,
        outcome: PostOutcome,
    },
    /// Drained but the summary post itself was refused
    /// (defensive; see `deliver_due_digest`).
    Suppressed {
        summary: DigestSummary,
        why: String,
    },
}

impl DigestOutcome {
    pub fn delivered(&self) -> Option<(&DigestSummary, &PostOutcome)> {
        match self {
            DigestOutcome::Delivered { summary, outcome } => Some((summary, outcome)),
            _ => None,
        }
    }
    /// Short label for status lines / CLI output. Counts
    /// only, never titles.
    pub fn label(&self) -> String {
        match self {
            DigestOutcome::Empty => "digest empty".into(),
            DigestOutcome::NotDue { queued, .. } => format!("digest not due ({queued} queued)"),
            DigestOutcome::DeferredFocus { queued, .. } => {
                format!("digest deferred by focus ({queued} queued)")
            }
            DigestOutcome::Blocked { queued } => {
                format!("digest blocked in Apps ({queued} queued)")
            }
            DigestOutcome::Delivered { summary, outcome } => format!(
                "digest delivered ({} notifications, {})",
                summary.total,
                outcome.delivery.label()
            ),
            DigestOutcome::Suppressed { summary, why } => {
                format!(
                    "digest suppressed ({} notifications: {})",
                    summary.total,
                    sanitize_text(why, 128, false)
                )
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum CloseReason {
    Dismissed,
    /// `CloseNotification` D-Bus call from the owning app.
    ClosedByCall,
    Expired,
    Cleared,
    ActionInvoked(String),
    Suppressed(String),
    Replaced,
}

impl CloseReason {
    pub fn label(&self) -> String {
        match self {
            CloseReason::Dismissed => "Dismissed".into(),
            CloseReason::ClosedByCall => "Closed by app".into(),
            CloseReason::Expired => "Expired".into(),
            CloseReason::Cleared => "Cleared".into(),
            // Bounded/sanitized: a restored reason string is
            // untrusted text headed for UI/audit surfaces.
            CloseReason::ActionInvoked(id) => {
                format!("Action: {}", sanitize_text(id, 64, false))
            }
            CloseReason::Suppressed(why) => {
                format!("Suppressed: {}", sanitize_text(why, 128, false))
            }
            CloseReason::Replaced => "Replaced".into(),
        }
    }
    /// freedesktop `NotificationClosed` reason codes:
    /// 1 expired, 2 dismissed, 3 closed by call, 4 undefined.
    pub fn dbus_code(&self) -> u32 {
        match self {
            CloseReason::Expired => 1,
            CloseReason::Dismissed => 2,
            CloseReason::Cleared | CloseReason::ClosedByCall | CloseReason::ActionInvoked(_) => 3,
            CloseReason::Suppressed(_) | CloseReason::Replaced => 4,
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct HistoryEntry {
    pub id: u64,
    pub app_id: String,
    pub app_name: String,
    pub title: String,
    pub body: String,
    pub urgency: Urgency,
    pub created_unix: i64,
    pub closed_unix: i64,
    pub reason: CloseReason,
    pub source: Source,
}

/// One app group in the inbox.
#[derive(Clone, PartialEq)]
pub struct Group {
    pub app_id: String,
    pub app_name: String,
    pub notification_ids: Vec<u64>,
    pub unread: usize,
    pub critical: usize,
    pub latest_unix: i64,
}

impl Group {
    /// Ids shown in the inbox for this group: all of them, or
    /// just the newest when the group is collapsed (the rest
    /// sit behind a "+N more" pill in the UI).
    pub fn visible_ids(&self, collapsed: bool) -> &[u64] {
        if collapsed {
            &self.notification_ids[..1.min(self.notification_ids.len())]
        } else {
            &self.notification_ids
        }
    }
    /// How many notifications a collapsed group hides.
    pub fn hidden_count(&self, collapsed: bool) -> usize {
        self.notification_ids.len() - self.visible_ids(collapsed).len()
    }
}

// Manual `Debug` for every content-bearing type: derived
// Debug printed titles/bodies (transient one-time codes
// included), app names and reason strings into any log or
// panic message that formatted a value. Debug now carries
// shape/counts/flags only; content stays reachable through
// the fields themselves for callers that mean to show it.
impl std::fmt::Debug for NotificationAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationAction")
            .field("id", &"<redacted>")
            .field("label", &"<redacted>")
            .finish()
    }
}
impl std::fmt::Debug for NewNotification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewNotification")
            .field("app_id", &"<redacted>")
            .field("app_name", &"<redacted>")
            .field("title", &"<redacted>")
            .field("body", &"<redacted>")
            .field("urgency", &self.urgency)
            .field("actions", &self.actions.len())
            .field("source", &self.source)
            .field("replaces_id", &self.replaces_id)
            .field("transient", &self.transient)
            .field("suppress_sound", &self.suppress_sound)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for Notification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notification")
            .field("id", &self.id)
            .field("app_id", &"<redacted>")
            .field("title", &"<redacted>")
            .field("body", &"<redacted>")
            .field("urgency", &self.urgency)
            .field("actions", &self.actions.len())
            .field("created_unix", &self.created_unix)
            .field("expires_unix", &self.expires_unix)
            .field("read", &self.read)
            .field("snoozed_until_unix", &self.snoozed_until_unix)
            .field("source", &self.source)
            .field("transient", &self.transient)
            .field("sound", &self.sound)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for SoundDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SoundDecision::Play(_) => f.write_str("Play(<redacted>)"),
            SoundDecision::Silent(_) => f.write_str("Silent(<redacted>)"),
        }
    }
}
impl std::fmt::Debug for AppPermission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppPermission")
            .field("app_id", &"<redacted>")
            .field("app_name", &"<redacted>")
            .field("allowed", &self.allowed)
            .field("banners", &self.banners)
            .field("allow_in_focus", &self.allow_in_focus)
            .field("keep_history", &self.keep_history)
            .field("digest", &self.digest)
            .field("sound", &self.sound)
            .finish()
    }
}
impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Delivery::Banner => f.write_str("Banner"),
            Delivery::Silent(_) => f.write_str("Silent(<redacted>)"),
            Delivery::Suppressed(_) => f.write_str("Suppressed(<redacted>)"),
        }
    }
}
impl std::fmt::Debug for PostOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostOutcome")
            .field("id", &self.id)
            .field("delivery", &self.delivery)
            .field("replaced", &self.replaced)
            .field("sound", &self.sound)
            .finish()
    }
}
impl std::fmt::Debug for DigestOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Counts only: the summary carries titles/app names.
        match self {
            DigestOutcome::Empty => f.write_str("Empty"),
            DigestOutcome::NotDue {
                queued,
                next_due_unix,
            } => f
                .debug_struct("NotDue")
                .field("queued", queued)
                .field("next_due_unix", next_due_unix)
                .finish(),
            DigestOutcome::DeferredFocus {
                queued,
                next_due_unix,
            } => f
                .debug_struct("DeferredFocus")
                .field("queued", queued)
                .field("next_due_unix", next_due_unix)
                .finish(),
            DigestOutcome::Blocked { queued } => {
                f.debug_struct("Blocked").field("queued", queued).finish()
            }
            DigestOutcome::Delivered { summary, outcome } => f
                .debug_struct("Delivered")
                .field("total", &summary.total)
                .field("critical", &summary.critical)
                .field("outcome", outcome)
                .finish_non_exhaustive(),
            DigestOutcome::Suppressed { summary, .. } => f
                .debug_struct("Suppressed")
                .field("total", &summary.total)
                .field("critical", &summary.critical)
                .finish_non_exhaustive(),
        }
    }
}
impl std::fmt::Debug for CloseReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CloseReason::Dismissed => f.write_str("Dismissed"),
            CloseReason::ClosedByCall => f.write_str("ClosedByCall"),
            CloseReason::Expired => f.write_str("Expired"),
            CloseReason::Cleared => f.write_str("Cleared"),
            CloseReason::ActionInvoked(_) => f.write_str("ActionInvoked(<redacted>)"),
            CloseReason::Suppressed(_) => f.write_str("Suppressed(<redacted>)"),
            CloseReason::Replaced => f.write_str("Replaced"),
        }
    }
}
impl std::fmt::Debug for HistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryEntry")
            .field("id", &self.id)
            .field("app_id", &"<redacted>")
            .field("title", &"<redacted>")
            .field("body", &"<redacted>")
            .field("urgency", &self.urgency)
            .field("created_unix", &self.created_unix)
            .field("closed_unix", &self.closed_unix)
            .field("reason", &self.reason)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Group")
            .field("app_id", &"<redacted>")
            .field("app_name", &"<redacted>")
            .field("notification_ids", &self.notification_ids)
            .field("unread", &self.unread)
            .field("critical", &self.critical)
            .field("latest_unix", &self.latest_unix)
            .finish()
    }
}
impl std::fmt::Debug for Center {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Center")
            .field("items", &self.items.len())
            .field("history", &self.history.len())
            .field("permissions", &self.permissions.len())
            .field("focus", &self.focus)
            .field("quiet_hours", &self.quiet_hours)
            .field("schedules", &self.schedules.len())
            .field("digest_queued", &self.digest.len())
            .field("weekday", &self.weekday)
            .field("minute_of_day", &self.minute_of_day)
            .field("max_items", &self.max_items)
            .field("max_history", &self.max_history)
            .finish_non_exhaustive()
    }
}

/// Strip control and bidi-override characters (shell/a11y
/// spoofing) and cap length. Bodies may keep newlines/tabs;
/// single-line fields may not. Markup is never interpreted by
/// the center, so `<b>` etc. stay literal text.
pub fn sanitize_text(s: &str, max: usize, allow_newlines: bool) -> String {
    // Bound scan work on hostile oversized input too.
    let cleaned: String = s
        .chars()
        .take(max.saturating_mul(4).saturating_add(64))
        .filter_map(|c| match c {
            '\n' | '\t' if allow_newlines => Some(c),
            c if c.is_control() => Some(' '),
            c if (c as u32 & 0xffff) >= 0xfffe => None,
            '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
            // Invisible/tag characters used to smuggle hidden
            // text past readers and filters (soft hyphen, word
            // joiner, invisible operators, language/tag chars).
            | '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200d}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2060}'..='\u{206f}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{fffc}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}' => None,
            c => Some(c),
        })
        .collect();
    truncate_chars(&cleaned, max)
}

fn truncate_chars(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let t = s.trim();
    if t.chars().count() <= max {
        return t.to_string();
    }
    let mut out: String = t.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Canonical app identity for verbs that create or address a
/// permission row (`post`, `set_app_digest`, `set_app_sound`,
/// agent `set_app_permission`): surrounding whitespace is
/// trimmed (a normal caller slip), but anything sanitizing
/// would change beyond that trim — invisible/bidi/control
/// characters, or truncation past 128 chars — is rejected
/// instead of silently collapsing onto another app's row
/// (`"mail\u{200b}"` must not become `mail`, and two long ids
/// sharing a 127-char prefix must not collide on the
/// truncated form). Internal spaces survive: they sanitize
/// to themselves, so they are already canonical.
pub(crate) fn canonical_app_id(raw: &str) -> Result<String, String> {
    // Byte cap before trim/scan: a valid id is at most 128
    // chars (512 bytes) plus modest padding; a megabyte of
    // whitespace must not be scanned on every lookup.
    if raw.len() > 1024 {
        return Err("app id is not canonical (invisible/control characters or too long)".into());
    }
    let trimmed = raw.trim();
    let cleaned = sanitize_text(trimmed, 128, false);
    if cleaned.is_empty() {
        return Err("app id is empty".into());
    }
    if cleaned != trimmed {
        return Err("app id is not canonical (invisible/control characters or too long)".into());
    }
    // App identity is case-insensitive (reverse-DNS
    // convention): `MAIL` must not mint a fresh default-allow
    // row beside a blocked `mail`.
    Ok(cleaned.to_lowercase())
}

/// The identity-bearing head of a digest group header line,
/// or `None` for indented title lines. Headers are
/// `Name (app_id) (count)[, N critical]:` (legacy:
/// `Name (app_id):`); the colon may be missing on a
/// body-truncated final header. Stripping the optional
/// tails leaves a head ending in the `(app_id)` marker.
fn digest_header_head(line: &str) -> Option<&str> {
    if line.starts_with(char::is_whitespace) {
        return None; // title lines are indented
    }
    let head = line.strip_suffix(':').unwrap_or(line);
    // Optional ", N critical" tail.
    let head = match head.rsplit_once(", ") {
        Some((before, tail))
            if tail
                .strip_suffix(" critical")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) =>
        {
            before
        }
        _ => head,
    };
    // Optional " (count)" tail.
    let head = match head.rsplit_once(" (") {
        Some((before, tail))
            if tail
                .strip_suffix(')')
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) =>
        {
            before
        }
        _ => head,
    };
    Some(head)
}

/// Identity-bearing optional text (`category`, `group_key`,
/// `sound_name`): coalescing and sound lookup match on these
/// values, so sanitizing/truncating one onto another value
/// would hit the wrong target (two group keys sharing a
/// 127-char prefix coalescing into one item). Exact (modulo
/// surrounding whitespace) or dropped, like action ids.
pub(crate) fn canonical_opt_text(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    if raw.len() > 1024 {
        return None;
    }
    let cleaned = sanitize_text(raw, 128, false);
    (!cleaned.is_empty() && cleaned == raw.trim()).then_some(cleaned)
}

pub(crate) fn sanitize_actions(actions: Vec<NotificationAction>) -> Vec<NotificationAction> {
    let mut out: Vec<NotificationAction> = Vec::new();
    // Bound scan work: only the first few candidates can ever
    // survive the MAX_ACTIONS cap.
    for a in actions.into_iter().take(64) {
        let id = sanitize_text(&a.id, 64, false);
        let label = sanitize_text(&a.label, 40, false);
        // Action ids are identity: truncating/sanitizing one
        // onto another action's id makes invoke hit the wrong
        // target (approve vs deny sharing a 63-char prefix).
        if id != a.id || id.is_empty() || label.is_empty() || out.iter().any(|x| x.id == id) {
            continue;
        }
        out.push(NotificationAction { id, label });
        if out.len() >= MAX_ACTIONS {
            break;
        }
    }
    out
}

#[derive(Clone)]
pub struct Center {
    items: Vec<Notification>,   // newest first
    history: Vec<HistoryEntry>, // newest first
    pub permissions: Vec<AppPermission>,
    pub focus: FocusMode,
    pub quiet_hours: QuietHours,
    /// Named weekday focus windows (work hours, weeknights,
    /// ...). Combined with manual mode and quiet hours by
    /// [`Center::effective_focus_at`].
    pub schedules: ScheduleSet,
    /// Silenced notifications awaiting a grouped digest
    /// summary (see `crate::digest`). Fed by `post` whenever
    /// delivery is silent; drained by `take_due_digest`.
    pub digest: DigestQueue,
    /// Local minute-of-day used for quiet-hours/schedule
    /// decisions; the GUI updates it each tick (see
    /// [`Center::set_clock_from_unix`]), tests set it directly.
    pub minute_of_day: u16,
    /// Local weekday, 0 = Monday .. 6 = Sunday.
    pub weekday: u8,
    next_id: u64,
    pub max_items: usize,
    pub max_history: usize,
    /// Scratch row returned by `permission_mut` when the stored
    /// permission table is full: mutations land here and are
    /// dropped instead of growing the table (or evicting a real
    /// row, which could silently unblock a blocked app).
    overflow_permission: AppPermission,
}

impl Default for Center {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            history: Vec::new(),
            permissions: Vec::new(),
            focus: FocusMode::Off,
            quiet_hours: QuietHours::default(),
            schedules: ScheduleSet::new(),
            digest: DigestQueue::default(),
            minute_of_day: 12 * 60,
            weekday: 0,
            next_id: 1,
            max_items: DEFAULT_MAX_ITEMS,
            max_history: DEFAULT_MAX_HISTORY,
            overflow_permission: AppPermission::new("", ""),
        }
    }
}

fn sanitize_item_sound(item: &mut Notification) {
    item.sound_name = canonical_opt_text(item.sound_name.as_deref());
    item.sound = match std::mem::replace(&mut item.sound, SoundDecision::Play(None)) {
        SoundDecision::Play(name) => SoundDecision::Play(canonical_opt_text(name.as_deref())),
        SoundDecision::Silent(why) => {
            let why = sanitize_text(&why, 128, false);
            SoundDecision::Silent(if why.is_empty() {
                "silenced".into()
            } else {
                why
            })
        }
    };
}

impl Center {
    /// Effective inbox cap: caller-set `max_items` clamped into
    /// `1..=MAX_ITEMS_CEILING`.
    pub fn item_cap(&self) -> usize {
        self.max_items.clamp(1, MAX_ITEMS_CEILING)
    }
    /// Effective history cap, likewise clamped.
    pub fn history_cap(&self) -> usize {
        self.max_history.clamp(1, MAX_ITEMS_CEILING)
    }
    pub fn items(&self) -> &[Notification] {
        &self.items
    }
    pub fn history(&self) -> &[HistoryEntry] {
        &self.history
    }
    pub fn get(&self, id: u64) -> Option<&Notification> {
        self.items.iter().find(|n| n.id == id)
    }
    /// Restore previously dismissed/cleared notifications
    /// (agent undo): items whose id is not currently live are
    /// re-inserted in snapshot order; live items and history
    /// are untouched. Returns how many came back.
    pub fn restore_items(&mut self, snapshot: Vec<Notification>) -> usize {
        // A snapshot is untrusted input like any other: bound
        // its size, drop invalid/duplicate ids, and re-sanitize
        // every text field so a crafted snapshot cannot smuggle
        // oversized or bidi-spoofed content past `post`.
        // Snapshot order is newest-first (as `items()` yields).
        // Select the newest *valid* rows up to the room left:
        // truncating before validity filtering let invalid rows
        // evict valid ones, and reversing first restored the
        // oldest slice of an oversized snapshot. Scan is bounded
        // at 4x the cap so a hostile snapshot stays linear-ish.
        let room = self.item_cap().saturating_sub(self.items.len());
        if room == 0 {
            return 0;
        }
        let live_ids: std::collections::HashSet<u64> = self.items.iter().map(|n| n.id).collect();
        // One history index for the whole snapshot: a linear
        // history scan (and retain) per restored item was
        // quadratic at the item/history caps.
        let history_by_id: std::collections::HashMap<u64, &HistoryEntry> =
            self.history.iter().map(|h| (h.id, h)).collect();
        let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut chosen: Vec<Notification> = Vec::new();
        for mut item in snapshot.into_iter().take(self.item_cap().saturating_mul(4)) {
            if chosen.len() >= room {
                break;
            }
            if item.id == 0
                || item.id > MAX_NOTIFICATION_ID
                || live_ids.contains(&item.id)
                || !seen.insert(item.id)
            {
                continue;
            }
            // Transient content (one-time codes) is never
            // undoable: dismissing it must be final.
            if item.transient {
                continue;
            }
            let Ok(app_id) = canonical_app_id(&item.app_id) else {
                continue;
            };
            item.app_id = app_id;
            item.app_name = sanitize_text(&item.app_name, 60, false);
            item.title = sanitize_text(&item.title, MAX_TITLE_CHARS, false);
            item.body = sanitize_text(&item.body, MAX_BODY_CHARS, true);
            if item.app_name.is_empty() || item.title.is_empty() {
                continue;
            }
            item.category = canonical_opt_text(item.category.as_deref());
            item.group_key = canonical_opt_text(item.group_key.as_deref());
            sanitize_item_sound(&mut item);
            item.actions = sanitize_actions(std::mem::take(&mut item.actions));
            item.created_unix = clamp_timestamp(item.created_unix);
            item.expires_unix = item
                .expires_unix
                .map(|t| clamp_timestamp(t).min(item.created_unix.saturating_add(365 * 24 * 3600)));
            item.snoozed_until_unix = item.snoozed_until_unix.map(clamp_timestamp);
            if item.expires_unix.is_some_and(|exp| exp < item.created_unix) {
                continue;
            }
            // Blocked / history-off apps stay gone: undo must
            // not resurrect content the user purged or blocked
            // after the snapshot was taken.
            if self
                .permission(&item.app_id)
                .is_some_and(|perm| !perm.allowed || !perm.keep_history)
            {
                continue;
            }
            // A restored item must not carry a live Play sound
            // decision. The snooze deadline is only clamped to
            // the timestamp ceiling: the 7-day cap is a
            // duration from the snooze action (see `snooze`),
            // not from creation -- capping at created+7d made
            // snoozing an older item unsaveable.
            item.sound = SoundDecision::Silent("restored from history".into());
            item.sound_name = None;
            // Undo moves the item back out of history: one
            // shared id space, so the closed copy must go or
            // the id would duplicate when it closes again.
            // (Skipping history ids instead made restore a
            // no-op for exactly the dismissed/cleared items it
            // exists to bring back.) A snapshot reusing a
            // history id with different content is not an
            // undo, though: refuse it rather than resurrect a
            // forged item under a closed id.
            if item.transient && history_by_id.contains_key(&item.id) {
                // Transient items never enter history; a
                // transient snapshot reusing a history id is a
                // stale/forged version, not an undo.
                continue;
            }
            if let Some(closed) = history_by_id.get(&item.id) {
                if closed.app_id != item.app_id
                    || closed.app_name != item.app_name
                    || closed.title != item.title
                    || closed.body != item.body
                    || closed.urgency != item.urgency
                    || closed.created_unix != item.created_unix
                {
                    continue;
                }
            }
            chosen.push(item);
        }
        let restored = chosen.len();
        if restored > 0 {
            let chosen_ids: std::collections::HashSet<u64> = chosen.iter().map(|n| n.id).collect();
            self.history.retain(|h| !chosen_ids.contains(&h.id));
            // Chosen is newest-first, as is `items`: one
            // splice instead of insert(0) per item.
            chosen.append(&mut self.items);
            self.items = chosen;
        }
        restored
    }
    /// Set or clear one live item's snooze deadline directly
    /// (agent undo of a snooze). Returns false when the id is
    /// not live. The deadline is clamped like every restored
    /// timestamp.
    pub fn set_snoozed_until(&mut self, id: u64, until: Option<i64>) -> bool {
        match self.items.iter_mut().find(|n| n.id == id) {
            Some(item) => {
                // Past deadline is a wake, not a snooze: clear
                // it and keep the digest entry. No created+7d
                // cap: that wedged snoozing older items (the
                // deadline legitimately lands past it); the
                // agent facade bounds undo deadlines to
                // now+7d, and `snooze` caps its own duration.
                let until = until
                    .map(clamp_timestamp)
                    .filter(|t| *t > item.created_unix);
                item.snoozed_until_unix = until;
                if until.is_some() {
                    // Handled by snoozing: no longer "missed".
                    self.digest.remove(id);
                }
                true
            }
            None => false,
        }
    }

    pub fn unread(&self, now_unix: i64) -> usize {
        self.items
            .iter()
            .filter(|n| !n.read && !n.is_snoozed(now_unix))
            .count()
    }
    pub fn snoozed_count(&self, now_unix: i64) -> usize {
        self.items.iter().filter(|n| n.is_snoozed(now_unix)).count()
    }
    pub fn critical_count(&self) -> usize {
        self.items
            .iter()
            .filter(|n| n.urgency == Urgency::Critical)
            .count()
    }

    pub fn permission(&self, app_id: &str) -> Option<&AppPermission> {
        // Bounded lookup: a hostile megabyte id must not be
        // trimmed/lowercased whole (nor every stored row).
        if app_id.len() > 1024 {
            return None;
        }
        let trimmed = app_id.trim();
        if trimmed.chars().take(129).count() > 128 {
            return None;
        }
        let key = trimmed.to_lowercase();
        self.permissions
            .iter()
            .find(|p| p.app_id.eq_ignore_ascii_case(&key))
    }

    /// Whether an explicit permission row for `app_id` can be
    /// stored: the row exists, the table has room, or a
    /// pristine default row can be evicted to make room.
    /// Callers that configure permissions (GUI, agent API)
    /// check this instead of the raw table length, so a table
    /// filled with minted default rows never makes a new app
    /// unblockable.
    pub fn can_store_permission(&self, app_id: &str) -> bool {
        let Ok(app_id) = canonical_app_id(app_id) else {
            return false;
        };
        self.permission(&app_id).is_some()
            || self.permissions.len() < MAX_PERMISSIONS
            || self.evictable_permission().is_some()
    }

    /// Index of a pristine default row that may be evicted:
    /// never the digest app's row (its summary must stay
    /// configurable), preferring an app with no live items.
    fn evictable_permission(&self) -> Option<usize> {
        let pristine = |p: &AppPermission| p.is_pristine_default() && p.app_id != DIGEST_APP_ID;
        // Live-app set once: permissions x items was quadratic
        // at the caps (512 x 10,000 string compares).
        let live_apps: std::collections::HashSet<&str> =
            self.items.iter().map(|n| n.app_id.as_str()).collect();
        self.permissions
            .iter()
            .position(|p| pristine(p) && !live_apps.contains(p.app_id.as_str()))
            .or_else(|| self.permissions.iter().position(pristine))
    }
    pub fn permission_mut(&mut self, app_id: &str, app_name: &str) -> &mut AppPermission {
        // Inputs are sanitized/capped here so no caller (agent
        // API included) can store control/bidi text or megabyte
        // ids in the permission table.
        // Non-canonical ids (lookalikes, over-long) must not
        // sanitize onto another app's row; they land in the
        // overflow row. Empty display name falls back to the
        // id so the row survives a store round-trip instead
        // of being dropped (silently un-blocking the app).
        let Ok(app_id) = canonical_app_id(app_id) else {
            self.overflow_permission = AppPermission::overflow_silenced("", "");
            return &mut self.overflow_permission;
        };
        let app_name = sanitize_text(app_name, 60, false);
        let app_name = if app_name.is_empty() {
            app_id.clone()
        } else {
            app_name
        };
        if self.permission(&app_id).is_none() {
            if self.permissions.len() >= MAX_PERMISSIONS {
                // Explicit configuration wins over minted
                // default rows: evict one pristine row so the
                // caller can always block/tighten a new app.
                // Only when every row records a user choice
                // does the mutation land in the overflow row.
                // (Posting never evicts: `post` silences
                // unknown apps on a full table instead, so a
                // poster cannot churn other apps' rows.)
                match self.evictable_permission() {
                    Some(idx) => {
                        self.permissions.remove(idx);
                    }
                    None => {
                        self.overflow_permission =
                            AppPermission::overflow_silenced(&app_id, &app_name);
                        return &mut self.overflow_permission;
                    }
                }
            }
            self.permissions
                .push(AppPermission::new(&app_id, &app_name));
            self.permissions.sort_by(|a, b| a.app_name.cmp(&b.app_name));
        }
        // No expect: if the row somehow is not there, hand back
        // the overflow row instead of panicking.
        match self
            .permissions
            .iter_mut()
            // ASCII-case match like `permission()`: lowercasing
            // every row allocated per call, and Unicode folding
            // could land the mutation on a hand-pushed look-alike
            // row (e.g. Kelvin-sign id) instead of the canonical
            // row just inserted.
            .position(|p| p.app_id.eq_ignore_ascii_case(&app_id))
        {
            Some(idx) => &mut self.permissions[idx],
            None => {
                self.overflow_permission = AppPermission::new(&app_id, &app_name);
                &mut self.overflow_permission
            }
        }
    }

    /// Set the local clock used for schedule/quiet-hours
    /// decisions from Unix seconds and the local UTC offset
    /// in minutes (e.g. -300 for EST). DST handling is the
    /// caller's: pass the offset in force at `now_unix`.
    pub fn set_clock_from_unix(&mut self, now_unix: i64, offset_min: i32) {
        let (weekday, minute) = weekday_minute_from_unix(now_unix, offset_min);
        self.weekday = weekday;
        self.minute_of_day = minute;
    }

    /// Set the local clock from a [`crate::tz::LocalClock`]:
    /// a real timezone (offset in force at `now_unix`, DST
    /// included) or the legacy fixed offset. This is what
    /// the GUI, D-Bus server and `--post` use so quiet hours
    /// stay correct across a DST transition without a
    /// restart.
    pub fn set_clock(&mut self, now_unix: i64, clock: &crate::tz::LocalClock) {
        let (weekday, minute) = clock.weekday_minute_at(now_unix);
        self.weekday = weekday;
        self.minute_of_day = minute;
    }

    /// Effective focus mode at a weekday/minute. Precedence:
    /// a manual mode (anything but Off) wins outright, as
    /// before; otherwise the strictest active schedule wins
    /// (Do Not Disturb over Focus); otherwise legacy quiet
    /// hours raise Off to Do Not Disturb.
    pub fn effective_focus_at(&self, weekday: u8, minute: u16) -> FocusMode {
        if self.focus != FocusMode::Off {
            return self.focus;
        }
        if let Some(mode) = self.schedules.active_mode(weekday, minute) {
            return mode;
        }
        if self.quiet_hours.is_active(minute) {
            FocusMode::DoNotDisturb
        } else {
            FocusMode::Off
        }
    }

    /// Effective focus mode at the center's current clock.
    pub fn effective_focus(&self) -> FocusMode {
        self.effective_focus_at(self.weekday, self.minute_of_day)
    }

    /// Wall-clock minutes until the effective focus mode next
    /// changes on its own (schedule/quiet-hours boundary), and
    /// the mode it changes to. `None` when a manual mode is
    /// pinned on (it changes only when the user changes it)
    /// or when no enabled window ever changes the mode within
    /// a week. Lets the shell label "Focus until 17:00".
    ///
    /// This delta is in wall-clock minutes, NOT elapsed time:
    /// across a DST transition the two differ by the shift
    /// (a 22:00-07:00 quiet window is 9 wall hours but 8
    /// elapsed hours on the spring-forward night, 10 at
    /// fall-back), so a wake-up timer must use
    /// [`Center::next_focus_transition_at`] instead.
    pub fn next_focus_transition(&self) -> Option<(u32, FocusMode)> {
        if self.focus != FocusMode::Off {
            return None;
        }
        // An invalid hand-set clock must not be modulo-repaired
        // into a fabricated transition the center itself does
        // not consider active.
        if self.weekday > 6 || self.minute_of_day >= 1440 {
            return None;
        }
        let current = self.effective_focus();
        let start = u32::from(self.weekday) * 1440 + u32::from(self.minute_of_day);
        for delta in 1..=7 * 1440u32 {
            let t = start + delta;
            let mode = self.effective_focus_at(((t / 1440) % 7) as u8, (t % 1440) as u16);
            if mode != current {
                return Some((delta, mode));
            }
        }
        None
    }

    /// Exact Unix instant at which the effective focus mode
    /// next changes on its own, and the mode it changes to:
    /// the DST-correct counterpart of
    /// [`Center::next_focus_transition`] for scheduling a
    /// wake-up timer. Boundary wall times are converted
    /// through `clock`, so a boundary inside the
    /// spring-forward gap takes effect at the transition
    /// instant itself, a boundary in the repeated fall-back
    /// hour is honoured at both occurrences (the mode can
    /// flip off, back on at the transition, and off again),
    /// and elapsed time to the instant differs from the
    /// wall-clock delta by the DST shift. `None` under the
    /// same conditions as the wall-clock form, and for
    /// instants outside the exactly-representable civil
    /// range. The stored weekday/minute are ignored:
    /// `now_unix` + `clock` are authoritative.
    pub fn next_focus_transition_at(
        &self,
        now_unix: i64,
        clock: &crate::tz::LocalClock,
    ) -> Option<(i64, FocusMode)> {
        if self.focus != FocusMode::Off {
            return None;
        }
        // Keep every conversion below exact: outside this
        // range (year 0 ..= 9999) checked arithmetic would
        // start refusing candidates piecemeal, which could
        // report a later boundary as the next change.
        if !(-62_167_219_200..=253_402_300_799).contains(&now_unix) {
            return None;
        }
        // Boundary wall minutes of every window that can be
        // active. Invalid/disabled windows fail closed in
        // `is_active`, so their boundaries change nothing.
        let mut boundaries: Vec<u16> = Vec::new();
        let quiet = &self.quiet_hours;
        if quiet.enabled
            && quiet.start_min < 1440
            && quiet.end_min < 1440
            && quiet.start_min != quiet.end_min
        {
            boundaries.push(quiet.start_min);
            boundaries.push(quiet.end_min);
        }
        for s in self.schedules.schedules() {
            if s.enabled && s.validate().is_ok() {
                boundaries.push(s.start_min);
                boundaries.push(s.end_min);
            }
        }
        if boundaries.is_empty() {
            return None;
        }
        boundaries.sort_unstable();
        boundaries.dedup();
        let (weekday, minute) = clock.weekday_minute_at(now_unix);
        let current = self.effective_focus_at(weekday, minute);
        // The weekly wall pattern repeats every 7 wall days;
        // 8 elapsed days of horizon covers that plus a DST
        // shift either way, so a mode that ever changes is
        // found and one that never does returns `None`.
        let horizon = now_unix.saturating_add(8 * 86_400);
        let mut candidates = clock.transitions_between(now_unix, horizon);
        let first_day = clock.local_days_at(now_unix);
        for day_offset in 0..=8i64 {
            let day = first_day.saturating_add(day_offset);
            for &boundary in &boundaries {
                candidates.extend(clock.unix_instants_for_local(day, u32::from(boundary) * 60));
            }
        }
        candidates.retain(|t| *t > now_unix && *t <= horizon);
        candidates.sort_unstable();
        candidates.dedup();
        // The mode can only change at a candidate: between
        // offset transitions local time advances continuously
        // and crosses only boundary wall minutes, and at a
        // transition the wall clock jumps (skipping or
        // repeating minutes) exactly at that instant.
        for t in candidates {
            let (weekday, minute) = clock.weekday_minute_at(t);
            let mode = self.effective_focus_at(weekday, minute);
            if mode != current {
                return Some((t, mode));
            }
        }
        None
    }

    fn decide(&self, perm: &AppPermission, urgency: Urgency) -> Delivery {
        if !perm.allowed {
            return Delivery::Suppressed(format!(
                "{} is blocked in Apps",
                sanitize_text(&perm.app_name, 60, false)
            ));
        }
        if !perm.banners {
            return Delivery::Silent(format!(
                "banners off for {}",
                sanitize_text(&perm.app_name, 60, false)
            ));
        }
        match self.effective_focus() {
            FocusMode::Off => Delivery::Banner,
            FocusMode::DoNotDisturb => {
                if urgency == Urgency::Critical {
                    Delivery::Banner
                } else {
                    Delivery::Silent("do not disturb is on".into())
                }
            }
            FocusMode::Focus => {
                if urgency == Urgency::Critical || perm.allow_in_focus {
                    Delivery::Banner
                } else {
                    Delivery::Silent("focus mode is on".into())
                }
            }
        }
    }

    /// Sound decision for one post, from the delivery the
    /// banner rules already chose. Only a banner may make
    /// sound: anything focus/quiet/banners-off silenced is
    /// silent too (a digest summary is the one later chance
    /// to be noticed, and it posts as its own app with its
    /// own sound setting). Critical urgency banners through
    /// focus but never overrides the user's per-app sound
    /// off or the sender's `suppress-sound`.
    fn decide_sound(
        &self,
        perm: &AppPermission,
        delivery: &Delivery,
        suppress_sound: bool,
        sound_name: &Option<String>,
    ) -> SoundDecision {
        match delivery {
            Delivery::Suppressed(_) => SoundDecision::Silent(format!(
                "{} is blocked in Apps",
                sanitize_text(&perm.app_name, 60, false)
            )),
            Delivery::Silent(why) => SoundDecision::Silent(why.clone()),
            Delivery::Banner => {
                if !perm.sound {
                    SoundDecision::Silent(format!(
                        "sound off for {}",
                        sanitize_text(&perm.app_name, 60, false)
                    ))
                } else if suppress_sound {
                    SoundDecision::Silent("sender asked for no sound".into())
                } else {
                    SoundDecision::Play(sound_name.clone())
                }
            }
        }
    }

    /// Post a notification. Returns an error only for invalid
    /// input (empty title/app, non-canonical app id — see
    /// `canonical_app_id`); permission and focus outcomes
    /// are reported in [`PostOutcome::delivery`], never errors.
    pub fn post(&mut self, new: NewNotification, now_unix: i64) -> Result<PostOutcome, String> {
        self.post_inner(new, now_unix, None)
    }

    pub(crate) fn post_reserved(
        &mut self,
        new: NewNotification,
        now_unix: i64,
        reserved_id: &str,
    ) -> Result<PostOutcome, String> {
        self.post_inner(new, now_unix, Some(reserved_id))
    }

    fn post_inner(
        &mut self,
        new: NewNotification,
        now_unix: i64,
        reserved_id: Option<&str>,
    ) -> Result<PostOutcome, String> {
        let now_unix = clamp_timestamp(now_unix);
        // Reject non-canonical ids rather than sanitizing them
        // onto another app's permission row (see
        // `canonical_app_id`); no row/item is created.
        let app_id = canonical_app_id(&new.app_id)?;
        // Reserved system identities (digest summary, agent
        // facade) are not impersonable through the public
        // post path; only the owning internal path may use
        // its own id.
        if (app_id == DIGEST_APP_ID || app_id == "crabby-agent")
            && reserved_id != Some(app_id.as_str())
        {
            return Err("app id is reserved".into());
        }
        let app_name = sanitize_text(&new.app_name, 60, false);
        let title = sanitize_text(&new.title, MAX_TITLE_CHARS, false);
        if app_name.is_empty() {
            return Err("notification needs an app id and name".into());
        }
        if title.is_empty() {
            return Err("notification title is empty".into());
        }
        // Bound stored per-app prefs: a poster minting endless
        // app ids must not grow the store without limit. On a
        // full table an unknown app is silenced (inbox only,
        // no banner/sound/digest, critical included), never
        // default-allowed: exhaustion must not become an
        // unblockable interruption channel. The user/agent
        // can still create a real row for it afterwards;
        // `permission_mut` evicts a pristine minted row.
        let table_full_unknown =
            self.permission(&app_id).is_none() && self.permissions.len() >= MAX_PERMISSIONS;
        let perm = if table_full_unknown {
            AppPermission::overflow_silenced(&app_id, &app_name)
        } else {
            self.permission_mut(&app_id, &app_name).clone()
        };
        let delivery = if table_full_unknown {
            Delivery::Silent(
                "permission table is full; new apps are silenced until a row is freed".into(),
            )
        } else {
            self.decide(&perm, new.urgency)
        };
        let sound_name = canonical_opt_text(new.sound_name.as_deref());
        let sound = if table_full_unknown {
            SoundDecision::Silent(
                "permission table is full; new apps are silenced until a row is freed".into(),
            )
        } else {
            self.decide_sound(&perm, &delivery, new.suppress_sound, &sound_name)
        };
        let expires_unix = match new.expires_in_secs {
            None => Some(clamp_timestamp(now_unix.saturating_add(DEFAULT_TTL_SECS))),
            // Cap at a year and at the sane timestamp ceiling.
            Some(secs) if secs > 0 => Some(clamp_timestamp(
                now_unix.saturating_add(secs.min(365 * 24 * 3600)),
            )),
            Some(_) => None, // 0 / negative = never expires
        };
        let body = sanitize_text(&new.body, MAX_BODY_CHARS, true);
        let category = canonical_opt_text(new.category.as_deref());
        let group_key = canonical_opt_text(new.group_key.as_deref());
        let actions = sanitize_actions(new.actions);

        if let Delivery::Suppressed(why) = &delivery {
            // keep_history=false means closed is gone, including
            // suppressed: a blocked app must not retain bodies
            // in (or flood/evict) history it opted out of.
            // Transient likewise never enters history.
            if !perm.keep_history || new.transient {
                return Ok(PostOutcome {
                    id: None,
                    delivery,
                    replaced: false,
                    sound,
                });
            }
            let id = self.alloc_id();
            self.push_history_suppressed(HistoryEntry {
                id,
                app_id,
                app_name,
                title,
                body,
                urgency: new.urgency,
                created_unix: now_unix,
                closed_unix: now_unix,
                reason: CloseReason::Suppressed(why.clone()),
                source: new.source,
            });
            return Ok(PostOutcome {
                id: None,
                delivery,
                replaced: false,
                sound,
            });
        }

        // Replacement updates the live item in place (same id,
        // fresh content, unread again) per freedesktop rules.
        if let Some(rid) = new.replaces_id {
            // Only the owning app may replace its live item;
            // another poster naming the id gets a fresh item.
            if let Some(pos) = self
                .items
                .iter()
                .position(|n| n.id == rid && n.app_id == app_id)
            {
                // Fresh content is the newest item: move it to
                // the front so group visibility, list order and
                // cap eviction agree with its new created_unix.
                let mut moved = self.items.remove(pos);
                let existing = &mut moved;
                existing.app_id = app_id;
                existing.app_name = app_name;
                existing.title = title;
                existing.body = body;
                existing.urgency = new.urgency;
                existing.category = category.clone();
                existing.group_key = group_key.clone();
                existing.actions = actions;
                existing.created_unix = now_unix;
                existing.expires_unix = expires_unix;
                existing.read = false;
                existing.snoozed_until_unix = None;
                existing.source = new.source;
                existing.transient = new.transient;
                existing.sound_name = sound_name;
                existing.sound = sound.clone();
                self.items.insert(0, moved);
                self.sync_digest(rid, &delivery, new.transient, now_unix);
                return Ok(PostOutcome {
                    id: Some(rid),
                    delivery,
                    replaced: true,
                    sound,
                });
            }
        }

        // Make room BEFORE inserting, from existing items only.
        // Insert-then-enforce could evict the just-posted item
        // itself (the only non-critical in a critical-full
        // inbox) while still reporting Banner + a live id.
        while self.items.len() >= self.item_cap() {
            // Fairness: a flooding app evicts its own oldest
            // items before anyone else's unread mail.
            let idx = self
                .items
                .iter()
                .rposition(|n| n.app_id == app_id && n.read && n.urgency != Urgency::Critical)
                .or_else(|| {
                    self.items
                        .iter()
                        .rposition(|n| n.app_id == app_id && n.urgency != Urgency::Critical)
                })
                .or_else(|| {
                    self.items
                        .iter()
                        .rposition(|n| n.read && n.urgency != Urgency::Critical)
                })
                .or_else(|| {
                    self.items
                        .iter()
                        .rposition(|n| n.urgency != Urgency::Critical)
                })
                .or_else(|| {
                    // All-critical inbox: only a new critical may
                    // displace the oldest critical.
                    (new.urgency == Urgency::Critical).then(|| {
                        self.items
                            .iter()
                            .rposition(|n| n.app_id == app_id)
                            .unwrap_or_else(|| self.items.len().saturating_sub(1))
                    })
                });
            match idx {
                Some(idx) => {
                    let dropped = self.items.remove(idx);
                    self.digest.remove(dropped.id);
                    self.record_closed(dropped, now_unix, CloseReason::Expired);
                }
                None => {
                    let why = "inbox is full of critical notifications".to_string();
                    if perm.keep_history && !new.transient {
                        let id = self.alloc_id();
                        self.push_history_suppressed(HistoryEntry {
                            id,
                            app_id,
                            app_name,
                            title,
                            body,
                            urgency: new.urgency,
                            created_unix: now_unix,
                            closed_unix: now_unix,
                            reason: CloseReason::Suppressed(why.clone()),
                            source: new.source,
                        });
                    }
                    return Ok(PostOutcome {
                        id: None,
                        delivery: Delivery::Suppressed(why),
                        replaced: false,
                        sound: SoundDecision::Silent(
                            "inbox is full of critical notifications".into(),
                        ),
                    });
                }
            }
        }
        let id = self.alloc_id();
        self.items.insert(
            0,
            Notification {
                id,
                app_id,
                app_name,
                title,
                body,
                urgency: new.urgency,
                category,
                group_key,
                actions,
                created_unix: now_unix,
                expires_unix,
                read: false,
                snoozed_until_unix: None,
                source: new.source,
                transient: new.transient,
                sound_name,
                sound: sound.clone(),
            },
        );
        self.enforce_cap(now_unix);
        self.sync_digest(id, &delivery, new.transient, now_unix);
        Ok(PostOutcome {
            id: Some(id),
            delivery,
            replaced: false,
            sound,
        })
    }

    /// Keep the digest in step with a live item's delivery:
    /// silenced items queue for the summary, bannered items
    /// (including a replacement that escalates out of silence)
    /// leave it. Transient items never queue: their content
    /// must not linger anywhere, digest included. Neither do
    /// `keep_history = false` apps: closed-is-gone includes
    /// the title-only digest copy, which would otherwise
    /// re-banner (and persist) a title the user opted out of
    /// retaining.
    fn sync_digest(&mut self, id: u64, delivery: &Delivery, transient: bool, now_unix: i64) {
        if transient || delivery.is_banner() {
            self.digest.remove(id);
            return;
        }
        // Per-app opt-out (and the digest summary itself):
        // never queue, and drop any entry queued before the
        // opt-out was set.
        let opted_out = self.items.iter().find(|n| n.id == id).is_some_and(|n| {
            n.app_id == DIGEST_APP_ID
                || self
                    .permission(&n.app_id)
                    .is_some_and(|p| !p.digest || !p.keep_history)
                // Unknown app on a full table was silenced by
                // exhaustion, not by focus: its titles must not
                // reappear through the digest summary banner.
                || (self.permission(&n.app_id).is_none()
                    && self.permissions.len() >= MAX_PERMISSIONS)
        });
        if opted_out {
            self.digest.remove(id);
            return;
        }
        if let Some(n) = self.items.iter().find(|n| n.id == id) {
            let entry = DigestEntry {
                notification_id: id,
                app_id: n.app_id.clone(),
                app_name: n.app_name.clone(),
                title: n.title.clone(),
                urgency: n.urgency,
                queued_unix: now_unix,
            };
            self.digest.enqueue(entry, now_unix);
        }
    }

    /// Drain the digest into a grouped summary when due (or
    /// immediately with `force`) without delivering it.
    /// [`Center::deliver_due_digest`] is the wired path the
    /// GUI timer, CLI and agent use; this stays for callers
    /// that render the summary themselves.
    pub fn take_due_digest(&mut self, now_unix: i64, force: bool) -> Option<DigestSummary> {
        let now_unix = clamp_timestamp(now_unix);
        // Same revalidation as the deliver path: blocked /
        // opted-out / read / transient titles must not be
        // summarized through this door either.
        self.prune_digest_to_live_at(Some(now_unix));
        self.digest.take_due(now_unix, force)
    }

    /// First-row permission flags by lowercase app id, for
    /// bulk digest revalidation: `permission()` per entry
    /// (entries x items x permission rows) was quadratic at
    /// the caps. First row wins, matching `permission()`.
    fn permission_flags_by_app(&self) -> std::collections::HashMap<String, (bool, bool, bool)> {
        let mut map = std::collections::HashMap::new();
        for p in &self.permissions {
            if p.app_id.len() > 1024 {
                continue; // cannot match a canonical item id
            }
            map.entry(p.app_id.to_lowercase())
                .or_insert((p.allowed, p.digest, p.keep_history));
        }
        map
    }

    /// Counts-only digest state (no titles): queued/critical/
    /// apps, policy, next automatic due time, and whether an
    /// automatic flush would currently defer to focus mode.
    /// Stale entries past the policy max age are excluded
    /// from the counts without mutating the queue.
    pub fn digest_status(&self, now_unix: i64) -> DigestStatus {
        let now_unix = clamp_timestamp(now_unix);
        // Count only entries a flush would actually deliver:
        // state-stale rows (blocked/opted-out/read/gone) must
        // not report queued/due. Judged on a filtered copy;
        // the queue itself is not mutated by a status read.
        // Rebuild from live items (forged entry fields must
        // not count) and judge snooze against `now`.
        let mut filtered = self.digest.clone();
        filtered.retain_ids(&self.live_digest_ids_at(now_unix));
        let items_by_id: std::collections::HashMap<u64, &Notification> =
            self.items.iter().map(|n| (n.id, n)).collect();
        let rebuilt: Vec<DigestEntry> = filtered
            .entries()
            .iter()
            .filter_map(|e| {
                items_by_id.get(&e.notification_id).map(|item| DigestEntry {
                    notification_id: item.id,
                    app_id: item.app_id.clone(),
                    app_name: item.app_name.clone(),
                    title: item.title.clone(),
                    urgency: item.urgency,
                    queued_unix: e.queued_unix,
                })
            })
            .collect();
        let policy = filtered.policy;
        filtered = DigestQueue::new(policy);
        filtered.restore(rebuilt, now_unix);
        filtered.status(now_unix, self.effective_focus() != FocusMode::Off)
    }

    fn live_digest_ids_at(&self, now_unix: i64) -> std::collections::HashSet<u64> {
        let items_by_id: std::collections::HashMap<u64, &Notification> =
            self.items.iter().map(|n| (n.id, n)).collect();
        let flags = self.permission_flags_by_app();
        let table_full = self.permissions.len() >= MAX_PERMISSIONS;
        self.digest
            .entries()
            .iter()
            .filter(|e| {
                items_by_id.get(&e.notification_id).is_some_and(|item| {
                    !item.read
                        && !item.transient
                        && !item.is_snoozed(now_unix)
                        && !item.is_expired(now_unix)
                        && item.app_id != DIGEST_APP_ID
                        && match flags.get(item.app_id.as_str()) {
                            Some(&(allowed, digest, keep_history)) => {
                                allowed && digest && keep_history
                            }
                            None => !table_full,
                        }
                })
            })
            .map(|e| e.notification_id)
            .collect()
    }

    /// Replace the digest policy, storing the clamped
    /// effective values so what persists is what runs.
    /// Disabling stops collecting and automatic flushing; a
    /// queued digest is kept for a manual flush, not dropped.
    pub fn set_digest_policy(&mut self, policy: DigestPolicy) -> DigestPolicy {
        self.digest.policy = DigestPolicy {
            enabled: policy.enabled,
            interval_secs: policy.effective_interval_secs(),
            flush_threshold: policy.effective_threshold(),
            max_age_secs: policy.effective_max_age_secs(),
        };
        self.digest.policy
    }

    /// Set one app's digest opt-in/opt-out. Turning it off
    /// drops that app's already-queued entries (returns how
    /// many); turning it on does not retro-queue items that
    /// were silenced while opted out. Errors, changing
    /// nothing, on an empty id or a full permission table.
    pub fn set_app_digest(
        &mut self,
        app_id: &str,
        app_name: &str,
        enabled: bool,
    ) -> Result<usize, String> {
        let app_id = canonical_app_id(app_id)?;
        if !self.can_store_permission(&app_id) {
            return Err("permission table is full".into());
        }
        // Empty/whitespace display name falls back to the id:
        // a nameless row is dropped by the store on reload,
        // silently losing the opt-out.
        let app_name = if sanitize_text(app_name, 60, false).is_empty() {
            app_id.as_str()
        } else {
            app_name
        };
        self.permission_mut(&app_id, app_name).digest = enabled;
        Ok(if enabled {
            0
        } else {
            self.digest.remove_app(&app_id)
        })
    }

    /// Set one app's sound on/off. Applies to future posts
    /// only: live items keep the decision recorded when they
    /// posted (rewriting it would falsify what the user was
    /// or was not alerted with). Errors, changing nothing,
    /// on an empty id or a full permission table.
    pub fn set_app_sound(
        &mut self,
        app_id: &str,
        app_name: &str,
        enabled: bool,
    ) -> Result<(), String> {
        let app_id = canonical_app_id(app_id)?;
        if !self.can_store_permission(&app_id) {
            return Err("permission table is full".into());
        }
        // Empty-name fallback as in `set_app_digest`.
        let app_name = if sanitize_text(app_name, 60, false).is_empty() {
            app_id.as_str()
        } else {
            app_name
        };
        self.permission_mut(&app_id, app_name).sound = enabled;
        Ok(())
    }

    /// Deliver a due digest as one summary notification
    /// under [`DIGEST_APP_ID`]. Automatic delivery (`force`
    /// false) waits until the policy says due *and* no focus
    /// mode is in effect: banner-ing a "what you missed"
    /// summary into the do-not-disturb that silenced the
    /// originals would defeat it, so the queue holds (still
    /// ageing out) until focus ends. A manual flush drains
    /// immediately even under focus/disabled policy; the
    /// summary then obeys the digest app's own permission
    /// row and focus mode like any post (silent inbox under
    /// DND, banner when allowed), and never re-queues
    /// itself. If the user blocked the digest app outright,
    /// nothing drains: the entries stay queued (and age
    /// out) rather than being summarized into a suppression.
    pub fn deliver_due_digest(&mut self, now_unix: i64, force: bool) -> DigestOutcome {
        let now_unix = clamp_timestamp(now_unix);
        self.digest.prune(now_unix);
        // Revalidate against current permissions/state: an app
        // blocked or opted out after queueing (or an item since
        // read/snoozed/transient) must not have its title
        // bannered by the summary.
        self.prune_digest_to_live_at(Some(now_unix));
        if self.digest.is_empty() {
            return DigestOutcome::Empty;
        }
        if !force {
            if !self.digest.is_due(now_unix) {
                return DigestOutcome::NotDue {
                    queued: self.digest.len(),
                    next_due_unix: self.digest.next_due_unix(),
                };
            }
            if self.effective_focus() != FocusMode::Off {
                return DigestOutcome::DeferredFocus {
                    queued: self.digest.len(),
                    next_due_unix: self.digest.next_due_unix(),
                };
            }
        }
        if self.permission(DIGEST_APP_ID).is_some_and(|p| !p.allowed) {
            return DigestOutcome::Blocked {
                queued: self.digest.len(),
            };
        }
        // The summary posts as the digest app; on a full table
        // with no digest row it would be exhaustion-silenced
        // after the queue already drained. Claim its row first
        // (evicting a pristine minted row); if every row is a
        // user choice, keep the queue intact and say blocked.
        if self.permission(DIGEST_APP_ID).is_none() {
            if !self.can_store_permission(DIGEST_APP_ID) {
                return DigestOutcome::Blocked {
                    queued: self.digest.len(),
                };
            }
            self.permission_mut(DIGEST_APP_ID, DIGEST_APP_NAME);
        }
        // Preflight the summary post: the summary is capped
        // at Normal (below), so it cannot displace an
        // all-critical full inbox, and draining first would
        // lose the queued titles while reporting delivery.
        // Keep the queue intact instead, and report the real
        // critical count in the suppressed summary.
        let queued_critical = self
            .digest
            .entries()
            .iter()
            .filter(|e| e.urgency == Urgency::Critical)
            .count();
        // Simulate post's eviction: it must make room for the
        // summary from non-critical items only. An over-cap
        // inbox (cap lowered) can need more evictions than
        // exist.
        let evictions_needed = (self.items.len() + 1).saturating_sub(self.item_cap());
        let evictable = self
            .items
            .iter()
            .filter(|n| n.urgency != Urgency::Critical)
            .count();
        if evictions_needed > evictable {
            return DigestOutcome::Suppressed {
                summary: crate::digest::DigestSummary {
                    generated_unix: now_unix,
                    total: self.digest.len(),
                    critical: queued_critical,
                    oldest_unix: self
                        .digest
                        .entries()
                        .iter()
                        .map(|e| e.queued_unix)
                        .min()
                        .unwrap_or(now_unix),
                    newest_unix: self
                        .digest
                        .entries()
                        .iter()
                        .map(|e| e.queued_unix)
                        .max()
                        .unwrap_or(now_unix),
                    groups: Vec::new(),
                },
                why: "inbox is full of critical notifications; digest kept queued".into(),
            };
        }
        let Some(summary) = self.digest.take_due(now_unix, true) else {
            return DigestOutcome::Empty;
        };
        // Cap the summary at Normal even when it counts
        // critical entries: those were silenced by a
        // banners-off/blocked-style permission (critical
        // banners through DND on its own), and re-banner-ing
        // their titles as a Critical summary would punch
        // through the very DND/focus that silenced them and
        // displace real critical items from a full inbox.
        // The count stays honest in the summary body/report.
        let new = NewNotification::new(
            DIGEST_APP_ID,
            DIGEST_APP_NAME,
            summary.title(),
            summary.body(),
        )
        .urgency(Urgency::Normal)
        .category("digest");
        match self.post_reserved(new, now_unix, DIGEST_APP_ID) {
            Ok(outcome) if outcome.id.is_some() => DigestOutcome::Delivered { summary, outcome },
            Ok(outcome) => DigestOutcome::Suppressed {
                summary,
                why: outcome.delivery.label(),
            },
            // Title/app are constants and the body is bounded,
            // so post cannot refuse; keep the summary visible
            // to the caller rather than dropping it silently.
            Err(why) => DigestOutcome::Suppressed { summary, why },
        }
    }

    /// Drop digest entries whose live item is gone (restore /
    /// merge): summarizing a notification the inbox no longer
    /// holds would send the user looking for nothing.
    pub(crate) fn prune_digest_to_live(&mut self) {
        self.prune_digest_to_live_at(None);
    }

    pub(crate) fn prune_digest_to_live_at(&mut self, now_unix: Option<i64>) {
        // Empty queue: the rebuild below would build an
        // items-by-id map and permission flags (512 folds)
        // on every tick to produce the same empty queue.
        if self.digest.is_empty() {
            return;
        }
        // Rebuild each entry from its live item: a crafted
        // store row must not banner a forged title/app/urgency
        // for an item that was read, transient, or opted out.
        // Indexed lookups: entries x items x rows was
        // quadratic at the caps.
        let items_by_id: std::collections::HashMap<u64, &Notification> =
            self.items.iter().map(|n| (n.id, n)).collect();
        let flags = self.permission_flags_by_app();
        let table_full = self.permissions.len() >= MAX_PERMISSIONS;
        let kept: Vec<DigestEntry> = self
            .digest
            .entries()
            .iter()
            .filter_map(|e| {
                let item = items_by_id.get(&e.notification_id)?;
                let permitted = match flags.get(item.app_id.as_str()) {
                    Some(&(allowed, digest, keep_history)) => allowed && digest && keep_history,
                    None => !table_full,
                };
                if item.read
                    || item.transient
                    || match now_unix {
                        Some(now) => item.is_snoozed(now) || item.is_expired(now),
                        None => item.snoozed_until_unix.is_some(),
                    }
                    || item.app_id == DIGEST_APP_ID
                    || !permitted
                {
                    return None;
                }
                Some(DigestEntry {
                    notification_id: item.id,
                    app_id: item.app_id.clone(),
                    app_name: item.app_name.clone(),
                    title: item.title.clone(),
                    urgency: item.urgency,
                    // A queued time far after creation is a
                    // crafted pin; clamp it to creation.
                    queued_unix: e
                        .queued_unix
                        .min(item.created_unix.saturating_add(7 * 24 * 3600)),
                })
            })
            .collect();
        if kept != self.digest.entries() {
            let policy = self.digest.policy;
            self.digest = DigestQueue::new(policy);
            let now = kept.iter().map(|e| e.queued_unix).max().unwrap_or(0);
            self.digest.restore(kept, now);
        }
    }

    fn alloc_id(&mut self) -> u64 {
        // Stay in uint32 space and never hand out a live/history
        // id twice, even after restoring a store whose ids sit
        // at the ceiling: fall back to the smallest free id
        // (inbox+history are capped, so one always exists).
        if self.next_id >= 1
            && self.next_id <= MAX_NOTIFICATION_ID
            && !self.items.iter().any(|n| n.id == self.next_id)
            && !self.history.iter().any(|h| h.id == self.next_id)
        {
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            return id;
        }
        let used: std::collections::HashSet<u64> = self
            .items
            .iter()
            .map(|n| n.id)
            .chain(self.history.iter().map(|h| h.id))
            .collect();
        let mut candidate = 1u64;
        while used.contains(&candidate) {
            candidate += 1;
        }
        self.next_id = candidate.saturating_add(1);
        candidate
    }

    fn enforce_cap(&mut self, now_unix: i64) {
        while self.items.len() > self.item_cap() {
            // Drop oldest read non-critical first, then oldest
            // non-critical, then oldest overall (never the newest).
            // Fairness: evict from the most-represented app
            // first, so a flood displaces itself.
            let mut counts: std::collections::HashMap<&str, usize> =
                std::collections::HashMap::new();
            for n in &self.items {
                *counts.entry(n.app_id.as_str()).or_insert(0) += 1;
            }
            // Deterministic tie-break (app id order): HashMap
            // iteration order made equal-count eviction targets
            // vary between runs.
            let flood_app = counts
                .iter()
                .max_by(|(a_id, a_c), (b_id, b_c)| a_c.cmp(b_c).then_with(|| b_id.cmp(a_id)))
                .map(|(a, _)| (*a).to_string())
                .unwrap_or_default();
            let idx = self
                .items
                .iter()
                .rposition(|n| n.app_id == flood_app && n.read && n.urgency != Urgency::Critical)
                .or_else(|| {
                    self.items
                        .iter()
                        .rposition(|n| n.app_id == flood_app && n.urgency != Urgency::Critical)
                })
                .or_else(|| {
                    self.items
                        .iter()
                        .rposition(|n| n.read && n.urgency != Urgency::Critical)
                })
                .or_else(|| {
                    self.items
                        .iter()
                        .rposition(|n| n.urgency != Urgency::Critical)
                })
                .unwrap_or_else(|| self.items.len().saturating_sub(1));
            let dropped = self.items.remove(idx);
            self.digest.remove(dropped.id);
            self.record_closed(dropped, now_unix, CloseReason::Expired);
        }
    }

    fn record_closed(&mut self, n: Notification, now_unix: i64, reason: CloseReason) {
        if n.transient {
            return;
        }
        let keep = self
            .permission(&n.app_id)
            .map(|p| p.keep_history)
            .unwrap_or(true);
        if !keep {
            return;
        }
        self.push_history(HistoryEntry {
            id: n.id,
            app_id: n.app_id,
            app_name: n.app_name,
            title: n.title,
            body: n.body,
            urgency: n.urgency,
            created_unix: n.created_unix,
            closed_unix: now_unix.max(n.created_unix),
            reason,
            source: n.source,
        });
    }

    fn push_history(&mut self, entry: HistoryEntry) {
        self.push_history_inner(entry, false);
    }

    /// Suppressed posts must not evict other apps' history:
    /// rotating fresh app ids would otherwise flush the
    /// victim's closed notifications out of a full history.
    fn push_history_suppressed(&mut self, entry: HistoryEntry) {
        self.push_history_inner(entry, true);
    }

    fn push_history_inner(&mut self, mut entry: HistoryEntry, suppressed: bool) {
        entry.created_unix = clamp_timestamp(entry.created_unix);
        entry.closed_unix = clamp_timestamp(entry.closed_unix);
        // Fairness at cap: a flooding (e.g. blocked) app drops
        // its own oldest history before truncating other
        // apps' closed notifications.
        while self.history.len() >= self.history_cap() {
            match self.history.iter().rposition(|h| h.app_id == entry.app_id) {
                Some(idx) => {
                    self.history.remove(idx);
                }
                None => break,
            }
        }
        if suppressed && self.history.len() >= self.history_cap() {
            return;
        }
        self.history.insert(0, entry);
        self.history.truncate(self.history_cap());
    }

    /// Record a bulk close as one block. `closed` is in live
    /// (newest-first) order; inserting entries one by one at
    /// index 0 reversed them, so history truncation dropped
    /// the newest closed items instead of the oldest.
    fn record_closed_block(
        &mut self,
        closed: Vec<Notification>,
        now_unix: i64,
        reason: CloseReason,
    ) {
        let flags = self.permission_flags_by_app();
        let mut block: Vec<HistoryEntry> = Vec::new();
        for n in closed {
            if n.transient {
                continue;
            }
            // Indexed: a permission scan per closed item was
            // items x rows at the caps.
            let keep = flags
                .get(n.app_id.as_str())
                .map(|&(_, _, keep_history)| keep_history)
                .unwrap_or(true);
            if !keep {
                continue;
            }
            block.push(HistoryEntry {
                id: n.id,
                app_id: n.app_id,
                app_name: n.app_name,
                title: n.title,
                body: n.body,
                urgency: n.urgency,
                created_unix: clamp_timestamp(n.created_unix),
                closed_unix: clamp_timestamp(now_unix).max(clamp_timestamp(n.created_unix)),
                reason: reason.clone(),
                source: n.source,
            });
        }
        block.append(&mut self.history);
        block.truncate(self.history_cap());
        self.history = block;
    }

    fn close(&mut self, id: u64, now_unix: i64, reason: CloseReason) -> bool {
        if let Some(idx) = self.items.iter().position(|n| n.id == id) {
            let n = self.items.remove(idx);
            self.digest.remove(id);
            self.record_closed(n, now_unix, reason);
            true
        } else {
            false
        }
    }

    pub fn dismiss(&mut self, id: u64, now_unix: i64) -> bool {
        self.close(id, now_unix, CloseReason::Dismissed)
    }

    /// Close via the freedesktop `CloseNotification` call
    /// (reason code 3, distinct from user dismissal).
    pub fn close_by_call(&mut self, id: u64, now_unix: i64) -> bool {
        self.close(id, now_unix, CloseReason::ClosedByCall)
    }

    /// Invoke one of a notification's actions; closes the item
    /// into history. Errors if the id or action does not exist.
    pub fn invoke_action(
        &mut self,
        id: u64,
        action_id: &str,
        now_unix: i64,
    ) -> Result<NotificationAction, String> {
        let action = self
            .get(id)
            .ok_or_else(|| format!("no live notification with id {id}"))?
            .actions
            .iter()
            .find(|a| a.id == action_id)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "notification {id} has no action {:?}",
                    sanitize_text(action_id, 64, false)
                )
            })?;
        self.close(id, now_unix, CloseReason::ActionInvoked(action.id.clone()));
        Ok(action)
    }

    /// Clear every live item. Critical items survive unless
    /// `include_critical` is set (the GUI asks first).
    /// One-pass partition of live items into kept/closed,
    /// preserving original order in both, with a single
    /// batched digest removal. `remove(i)` per closed item
    /// plus a digest rescan per id were both quadratic at
    /// the item cap (same fix as `expire_due_ids`).
    fn partition_closed(&mut self, close: impl Fn(&Notification) -> bool) -> Vec<Notification> {
        if !self.items.iter().any(|n| close(n)) {
            return Vec::new();
        }
        let mut closed: Vec<Notification> = Vec::new();
        let mut kept: Vec<Notification> = Vec::with_capacity(self.items.len());
        for n in std::mem::take(&mut self.items) {
            if close(&n) {
                closed.push(n);
            } else {
                kept.push(n);
            }
        }
        self.items = kept;
        if !closed.is_empty() {
            let closed_ids: std::collections::HashSet<u64> = closed.iter().map(|n| n.id).collect();
            self.digest.remove_ids(&closed_ids);
        }
        closed
    }

    pub fn clear_all(&mut self, now_unix: i64, include_critical: bool) -> usize {
        let closed = self.partition_closed(|n| include_critical || n.urgency != Urgency::Critical);
        let cleared = closed.len();
        self.record_closed_block(closed, now_unix, CloseReason::Cleared);
        cleared
    }

    pub fn clear_group(&mut self, app_id: &str, now_unix: i64) -> usize {
        let Ok(app_id) = canonical_app_id(app_id) else {
            return 0;
        };
        let app_id = app_id.as_str();
        let closed = self.partition_closed(|n| n.app_id == app_id);
        let n = closed.len();
        self.record_closed_block(closed, now_unix, CloseReason::Cleared);
        n
    }

    /// Clear only the named live ids (GUI confirmation
    /// snapshot: items that arrived after the dialog opened
    /// are not cleared unseen).
    pub fn clear_ids(&mut self, ids: &[u64], now_unix: i64, include_critical: bool) -> usize {
        // Bounded membership set: only live ids can match, so
        // a hostile million-id slice must not allocate a
        // million-entry set. Scan the slice against the live
        // set and keep only actual matches.
        let want: std::collections::HashSet<u64> = if ids.len() > self.items.len().saturating_mul(4)
        {
            let live: std::collections::HashSet<u64> = self.items.iter().map(|n| n.id).collect();
            ids.iter().copied().filter(|id| live.contains(id)).collect()
        } else {
            ids.iter().copied().collect()
        };
        let closed = self.partition_closed(|n| {
            want.contains(&n.id) && (include_critical || n.urgency != Urgency::Critical)
        });
        let cleared = closed.len();
        self.record_closed_block(closed, now_unix, CloseReason::Cleared);
        cleared
    }

    /// Clear only the named history ids (confirmation snapshot).
    pub fn clear_history_ids(&mut self, ids: &[u64]) -> usize {
        let want: std::collections::HashSet<u64> = if ids.len()
            > self.history.len().saturating_mul(4)
        {
            let live: std::collections::HashSet<u64> = self.history.iter().map(|h| h.id).collect();
            ids.iter().copied().filter(|id| live.contains(id)).collect()
        } else {
            ids.iter().copied().collect()
        };
        let before = self.history.len();
        self.history.retain(|h| !want.contains(&h.id));
        before - self.history.len()
    }

    pub fn clear_history(&mut self) -> usize {
        let n = self.history.len();
        self.history.clear();
        n
    }

    /// Drop every history entry for one app (keep_history
    /// turned off: existing bodies go too, not just future
    /// ones). Returns how many were purged.
    pub fn purge_history_for_app(&mut self, app_id: &str) -> usize {
        // Canonical identity only: lowercasing a hostile
        // megabyte id (and every history row) allocated
        // without bound, and a look-alike id must not purge
        // another app's history.
        let Ok(key) = canonical_app_id(app_id) else {
            return 0;
        };
        let before = self.history.len();
        self.history.retain(|h| h.app_id != key);
        before - self.history.len()
    }

    /// Drop delivered digest summaries that embed `app_id`'s
    /// titles (block / keep-history-off): the summary is
    /// attributed to the digest app, so per-app purge cannot
    /// reach it by app_id alone. Whole-summary removal when
    /// the group marker (or legacy app name) is present.
    pub fn purge_digest_summaries_for_app(&mut self, app_id: &str, app_name: &str) -> usize {
        // Exact group-header provenance only: a caller-supplied
        // app name must not purge summaries mentioning another
        // app, and a title (indented) or a spoofed display name
        // mentioning `(victim)` is not provenance. Headers are
        // `Name (app_id) (count)[, N critical]:` (legacy:
        // `Name (app_id):`); parse the identity from the end
        // of a non-indented line, where the real app id sits,
        // instead of substring-matching the whole body (which
        // also lowercased every body per call).
        let _ = app_name;
        let Ok(app_id) = canonical_app_id(app_id) else {
            return 0;
        };
        let marker = format!("({app_id})");
        let hit = |body: &str| {
            body.lines()
                .filter_map(digest_header_head)
                .any(|head| head.ends_with(&marker))
        };
        let before = self.items.len() + self.history.len();
        self.items
            .retain(|n| n.app_id != DIGEST_APP_ID || !hit(&n.body));
        self.history
            .retain(|h| h.app_id != DIGEST_APP_ID || !hit(&h.body));
        before - (self.items.len() + self.history.len())
    }

    /// Batched form of [`Center::purge_digest_summaries_for_app`]
    /// for restore: purging per history-off app rescanned and
    /// re-parsed every item/history body once per app (up to
    /// the permission cap). One pass here; each header is
    /// parsed once and its trailing `(app_id)` marker checked
    /// against the set by trying each distinct id length, so
    /// ids containing `(` still match exactly as the
    /// single-app `ends_with` marker check does.
    pub(crate) fn purge_digest_summaries_for_apps(
        &mut self,
        app_ids: &std::collections::HashSet<String>,
    ) -> usize {
        let canonical: std::collections::HashSet<String> = app_ids
            .iter()
            .filter_map(|id| canonical_app_id(id).ok())
            .collect();
        if canonical.is_empty() {
            return 0;
        }
        let mut lengths: Vec<usize> = canonical.iter().map(|id| id.len()).collect();
        lengths.sort_unstable();
        lengths.dedup();
        let hit = |body: &str| {
            body.lines().filter_map(digest_header_head).any(|head| {
                head.ends_with(')')
                    && lengths.iter().any(|&len| {
                        head.len() >= len + 2
                            && head.as_bytes()[head.len() - len - 2] == b'('
                            && canonical.contains(&head[head.len() - len - 1..head.len() - 1])
                    })
            })
        };
        let before = self.items.len() + self.history.len();
        self.items
            .retain(|n| n.app_id != DIGEST_APP_ID || !hit(&n.body));
        self.history
            .retain(|h| h.app_id != DIGEST_APP_ID || !hit(&h.body));
        before - (self.items.len() + self.history.len())
    }

    /// Snooze for `minutes` (clamped 1..=10080). Snoozed items
    /// stay live but leave the unread count until they wake.
    pub fn snooze(&mut self, id: u64, minutes: i64, now_unix: i64) -> Result<i64, String> {
        let until = clamp_timestamp(
            clamp_timestamp(now_unix).saturating_add(minutes.clamp(1, 10_080) * 60),
        );
        let n = self
            .items
            .iter_mut()
            .find(|n| n.id == id)
            .ok_or_else(|| format!("no live notification with id {id}"))?;
        // Backdated clock: a deadline at/before creation is
        // not a snooze; refuse instead of marking read and
        // purging the digest entry as if handled.
        if (until <= n.created_unix || until <= clamp_timestamp(now_unix))
            && until < MAX_TIMESTAMP_UNIX
        {
            return Err("snooze deadline is not in the future".into());
        }
        n.snoozed_until_unix = Some(until);
        n.read = true;
        // Explicitly handled: not "missed" for the digest.
        self.digest.remove(id);
        Ok(until)
    }

    /// Wake snoozed items whose time has come; returns their ids.
    pub fn wake_due(&mut self, now_unix: i64) -> Vec<u64> {
        let mut woken = Vec::new();
        for n in &mut self.items {
            if let Some(until) = n.snoozed_until_unix {
                if until <= now_unix {
                    n.snoozed_until_unix = None;
                    n.read = false;
                    woken.push(n.id);
                }
            }
        }
        woken
    }

    /// Move expired items to history; returns how many.
    pub fn expire_due(&mut self, now_unix: i64) -> usize {
        self.expire_due_ids(now_unix).len()
    }

    /// Like [`Center::expire_due`] but returns the expired ids,
    /// so the D-Bus server can emit `NotificationClosed` per id.
    pub fn expire_due_ids(&mut self, now_unix: i64) -> Vec<u64> {
        // No-expiry tick (the common case, every event-loop
        // iteration): do not move the whole inbox through a
        // fresh Vec. History truncation to cap is preserved
        // exactly as the empty-closed path performed it.
        if !self.items.iter().any(|n| n.is_expired(now_unix)) {
            self.history.truncate(self.history_cap());
            return Vec::new();
        }
        // Partition in one pass: remove(i) per expired item
        // plus a digest rescan per id were both quadratic at
        // the item cap. Survivor and closed order are the
        // original item order, as before.
        let mut closed: Vec<Notification> = Vec::new();
        let mut kept: Vec<Notification> = Vec::with_capacity(self.items.len());
        for n in std::mem::take(&mut self.items) {
            if n.is_expired(now_unix) {
                closed.push(n);
            } else {
                kept.push(n);
            }
        }
        self.items = kept;
        if !closed.is_empty() {
            let closed_ids: std::collections::HashSet<u64> = closed.iter().map(|n| n.id).collect();
            self.digest.remove_ids(&closed_ids);
        }
        let ids: Vec<u64> = closed.iter().map(|n| n.id).collect();
        self.record_closed_block(closed, now_unix, CloseReason::Expired);
        ids
    }

    pub fn mark_read(&mut self, id: u64) -> bool {
        if let Some(n) = self.items.iter_mut().find(|n| n.id == id) {
            n.read = true;
            self.digest.remove(id);
            true
        } else {
            false
        }
    }

    pub fn mark_all_read(&mut self) -> usize {
        let mut n = 0;
        for item in &mut self.items {
            if !item.read {
                item.read = true;
                n += 1;
            }
        }
        // Everything was just seen in the inbox; nothing is
        // still "missed" for the digest to summarize.
        self.digest.clear();
        n
    }

    /// Inbox grouped by app, most recent group first; ids inside
    /// a group stay newest-first.
    pub fn groups(&self) -> Vec<Group> {
        // Indexed by app: a linear group scan per item was
        // items x groups (quadratic at the 10,000 cap).
        // Insertion order and the stable latest-first sort
        // are unchanged.
        let mut groups: Vec<Group> = Vec::new();
        let mut index: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for n in &self.items {
            let idx = match index.get(n.app_id.as_str()) {
                Some(&idx) => idx,
                None => {
                    index.insert(n.app_id.as_str(), groups.len());
                    groups.push(Group {
                        app_id: n.app_id.clone(),
                        app_name: n.app_name.clone(),
                        notification_ids: Vec::new(),
                        unread: 0,
                        critical: 0,
                        latest_unix: n.created_unix,
                    });
                    groups.len() - 1
                }
            };
            let g = &mut groups[idx];
            g.notification_ids.push(n.id);
            if !n.read && n.snoozed_until_unix.is_none() {
                g.unread += 1;
            }
            if n.urgency == Urgency::Critical {
                g.critical += 1;
            }
            g.latest_unix = g.latest_unix.max(n.created_unix);
        }
        groups.sort_by(|a, b| b.latest_unix.cmp(&a.latest_unix));
        groups
    }

    /// Case-insensitive substring search over app, title, body.
    /// Query and field scans are bounded: a hostile query or a
    /// hand-built oversized item cannot force unbounded
    /// lowercasing work per call.
    pub fn search<'a>(&'a self, query: &str) -> Vec<&'a Notification> {
        // Byte cap before trim: megabyte whitespace padding
        // must not be scanned per search.
        if query.len() > 4096 || query.trim().chars().take(257).count() > 256 {
            // Never silently truncate identity-bearing input:
            // a truncated phrase matching a different item is
            // a false-positive wrong target.
            return Vec::new();
        }
        let q: String = query.trim().to_lowercase();
        if q.is_empty() {
            return self.items.iter().collect();
        }
        // KMP failure table for the ASCII-folded query,
        // built once per search: the window rescan was
        // field x query on crafted near-match text
        // ("aaaa...ab" against "aaab"), per field per item.
        let q_folded: Vec<u8> = q.bytes().map(|b| b.to_ascii_lowercase()).collect();
        let mut fail = vec![0usize; q_folded.len()];
        {
            let mut k = 0usize;
            for i in 1..q_folded.len() {
                while k > 0 && q_folded[i] != q_folded[k] {
                    k = fail[k - 1];
                }
                if q_folded[i] == q_folded[k] {
                    k += 1;
                }
                fail[i] = k;
            }
        }
        fn bounded_contains(
            field: &str,
            q: &str,
            q_folded: &[u8],
            fail: &[usize],
            max_chars: usize,
        ) -> bool {
            // Byte end of the bounded char window.
            let end = field
                .char_indices()
                .nth(max_chars)
                .map(|(i, _)| i)
                .unwrap_or(field.len());
            let field = &field[..end];
            if field.is_ascii() && q.is_ascii() {
                // Allocation-free: lowercasing every field of
                // every item per search allocated ~4 strings
                // per item at the cap.
                if q_folded.is_empty() || field.len() < q_folded.len() {
                    return false;
                }
                let mut k = 0usize;
                for b in field.bytes() {
                    let b = b.to_ascii_lowercase();
                    while k > 0 && b != q_folded[k] {
                        k = fail[k - 1];
                    }
                    if b == q_folded[k] {
                        k += 1;
                        if k == q_folded.len() {
                            return true;
                        }
                    }
                }
                false
            } else {
                field.to_lowercase().contains(q)
            }
        }
        self.items
            .iter()
            .filter(|n| {
                bounded_contains(&n.app_id, &q, &q_folded, &fail, 128)
                    || bounded_contains(&n.app_name, &q, &q_folded, &fail, 128)
                    || bounded_contains(&n.title, &q, &q_folded, &fail, MAX_TITLE_CHARS + 64)
                    || bounded_contains(&n.body, &q, &q_folded, &fail, MAX_BODY_CHARS + 64)
            })
            .collect()
    }

    // -- persistence support (see persist.rs) --
    pub fn restore(
        &mut self,
        items: Vec<Notification>,
        history: Vec<HistoryEntry>,
        permissions: Vec<AppPermission>,
        focus: FocusMode,
        quiet_hours: QuietHours,
    ) {
        // Restore is a trust boundary (persist hands us parsed
        // file content): cap counts, drop invalid/duplicate
        // live ids and duplicate permission rows, re-sanitize
        // text, clamp timestamps. Persist already does most of
        // this; doing it here too keeps direct callers honest.
        // Bounded scans before any sanitize/dedupe/sort work,
        // mirroring restore_items: a hostile snapshot must not
        // make restore process (or allocate for) unbounded
        // rows. 4x the cap still lets valid/critical rows
        // behind a junk prefix survive; rows past the bound
        // are dropped, never partially repaired.
        let item_scan = self.item_cap().saturating_mul(4).saturating_add(64);
        let history_scan = self.history_cap().saturating_mul(4).saturating_add(64);
        let mut seen_ids = std::collections::HashSet::new();
        let mut items: Vec<Notification> = items
            .into_iter()
            .take(item_scan)
            .filter(|n| n.id >= 1 && n.id <= MAX_NOTIFICATION_ID && seen_ids.insert(n.id))
            .collect();
        for n in &mut items {
            // Canonical identity only: a lookalike id must
            // not collapse onto another app's row; case folds.
            n.app_id = canonical_app_id(&n.app_id).unwrap_or_default();
            n.app_name = sanitize_text(&n.app_name, 60, false);
            n.title = sanitize_text(&n.title, MAX_TITLE_CHARS, false);
            n.body = sanitize_text(&n.body, MAX_BODY_CHARS, true);
            sanitize_item_sound(n);
            n.actions = sanitize_actions(std::mem::take(&mut n.actions));
            n.category = canonical_opt_text(n.category.as_deref());
            n.group_key = canonical_opt_text(n.group_key.as_deref());
            n.created_unix = clamp_timestamp(n.created_unix);
            n.expires_unix = n
                .expires_unix
                .map(|t| clamp_timestamp(t).min(n.created_unix.saturating_add(365 * 24 * 3600)));
            // Snooze deadline: ceiling clamp only (see
            // restore_items -- created+7d wedged old items).
            n.snoozed_until_unix = n.snoozed_until_unix.map(clamp_timestamp);
        }
        items.retain(|n| {
            !n.app_id.is_empty()
                && !n.app_name.is_empty()
                && !n.title.is_empty()
                && n.expires_unix.is_none_or(|exp| exp >= n.created_unix)
        });
        if items.len() > self.item_cap() {
            // Critical rows survive cap-fill: junk normal rows
            // ahead of a critical one must not evict it.
            let cap = self.item_cap();
            let order: std::collections::HashMap<u64, usize> =
                items.iter().enumerate().map(|(i, n)| (n.id, i)).collect();
            let mut kept: Vec<Notification> = Vec::with_capacity(cap);
            for n in items.iter().filter(|n| n.urgency == Urgency::Critical) {
                if kept.len() >= cap {
                    break;
                }
                kept.push(n.clone());
            }
            for n in items.into_iter().filter(|n| n.urgency != Urgency::Critical) {
                if kept.len() >= cap {
                    break;
                }
                kept.push(n);
            }
            kept.sort_by_key(|n| order.get(&n.id).copied().unwrap_or(usize::MAX));
            items = kept;
        }
        let mut seen_hist = std::collections::HashSet::new();
        let mut history: Vec<HistoryEntry> = history
            .into_iter()
            .take(history_scan)
            .filter(|h| h.id >= 1 && h.id <= MAX_NOTIFICATION_ID && seen_hist.insert(h.id))
            .collect();
        for h in &mut history {
            h.app_id = canonical_app_id(&h.app_id).unwrap_or_default();
            h.app_name = sanitize_text(&h.app_name, 60, false);
            h.title = sanitize_text(&h.title, MAX_TITLE_CHARS, false);
            h.body = sanitize_text(&h.body, MAX_BODY_CHARS, true);
            h.created_unix = clamp_timestamp(h.created_unix);
            h.closed_unix = clamp_timestamp(h.closed_unix);
            h.reason = match std::mem::replace(&mut h.reason, CloseReason::Dismissed) {
                CloseReason::ActionInvoked(id) => {
                    CloseReason::ActionInvoked(sanitize_text(&id, 64, false))
                }
                CloseReason::Suppressed(why) => {
                    CloseReason::Suppressed(sanitize_text(&why, 128, false))
                }
                other => other,
            };
        }
        // One shared id space: a history row reusing a live
        // item's id would duplicate when that item closes and
        // shadow it in id lookups. Live wins; drop the copy.
        let live_ids: std::collections::HashSet<u64> = items.iter().map(|n| n.id).collect();
        history.retain(|h| {
            !h.app_id.is_empty()
                && !h.app_name.is_empty()
                && !h.title.is_empty()
                && h.closed_unix >= h.created_unix
                && match &h.reason {
                    CloseReason::ActionInvoked(id) => !id.is_empty(),
                    CloseReason::Suppressed(why) => !why.is_empty(),
                    _ => true,
                }
                && !live_ids.contains(&h.id)
        });
        if history.len() > self.history_cap() {
            let cap = self.history_cap();
            let order: std::collections::HashMap<u64, usize> =
                history.iter().enumerate().map(|(i, h)| (h.id, i)).collect();
            let mut kept: Vec<HistoryEntry> = Vec::with_capacity(cap);
            for h in history.iter().filter(|h| h.urgency == Urgency::Critical) {
                if kept.len() >= cap {
                    break;
                }
                kept.push(h.clone());
            }
            for h in history
                .into_iter()
                .filter(|h| h.urgency != Urgency::Critical)
            {
                if kept.len() >= cap {
                    break;
                }
                kept.push(h);
            }
            kept.sort_by_key(|h| order.get(&h.id).copied().unwrap_or(usize::MAX));
            history = kept;
        }
        let mut deduped: Vec<AppPermission> = Vec::new();
        let mut perm_index: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        // Dedupe before capping (bounded scan): duplicate or
        // empty rows must not consume slots and push a real
        // (possibly blocked) row past the cap. Duplicates merge
        // restrictively (AND every grant): first-row-wins let
        // row order silently unblock an app.
        for mut p in permissions
            .into_iter()
            .take(MAX_PERMISSIONS.saturating_mul(4).saturating_add(64))
        {
            p.app_id = canonical_app_id(&p.app_id).unwrap_or_default();
            p.app_name = sanitize_text(&p.app_name, 60, false);
            if p.app_id.is_empty() || p.app_name.is_empty() {
                continue;
            }
            if let Some(&idx) = perm_index.get(&p.app_id) {
                let existing = &mut deduped[idx];
                existing.allowed &= p.allowed;
                existing.banners &= p.banners;
                existing.allow_in_focus &= p.allow_in_focus;
                existing.keep_history &= p.keep_history;
                existing.digest &= p.digest;
                existing.sound &= p.sound;
            } else {
                perm_index.insert(p.app_id.clone(), deduped.len());
                deduped.push(p);
            }
        }
        if deduped.len() > MAX_PERMISSIONS {
            // Keep the most restrictive rows, as in the store
            // merge: dropping a blocked row would silently
            // unblock that app; pristine rows go first.
            // Rank by restrictive-choice count (privacy
            // restrictions first): lexicographic order dropped
            // an allowed-but-history-off row behind blocked
            // rows, recreating default retention on next post.
            deduped.sort_by_key(|p| {
                let restrictive = [
                    !p.allowed,
                    !p.banners,
                    !p.allow_in_focus,
                    !p.keep_history,
                    !p.digest,
                    !p.sound,
                ]
                .iter()
                .filter(|b| **b)
                .count();
                (
                    std::cmp::Reverse(restrictive),
                    p.keep_history,
                    p.digest,
                    p.allowed,
                )
            });
            deduped.truncate(MAX_PERMISSIONS);
            deduped.sort_by(|a, b| {
                a.app_name
                    .cmp(&b.app_name)
                    .then_with(|| a.app_id.cmp(&b.app_id))
            });
        }
        self.next_id = items
            .iter()
            .map(|n| n.id)
            .chain(history.iter().map(|h| h.id))
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        self.items = items;
        self.history = history;
        // Permissions land before the digest prune so opt-out
        // and exhaustion checks judge the restored rows, not
        // whatever the previous center held.
        self.permissions = deduped;
        // keep_history=false history is gone, even from a
        // crafted store; prior schedules/digest residue from
        // a reused center must not survive a restore.
        let off: std::collections::HashSet<String> = self
            .permissions
            .iter()
            .filter(|p| !p.keep_history)
            .map(|p| p.app_id.clone())
            .collect();
        self.history.retain(|h| !off.contains(&h.app_id));
        // Embedded digest summaries carry the same titles.
        self.purge_digest_summaries_for_apps(&off);
        self.schedules = ScheduleSet::new();
        let policy = self.digest.policy;
        self.digest = DigestQueue::new(policy);
        self.prune_digest_to_live();
        self.focus = focus;
        self.quiet_hours = if quiet_hours.start_min >= 1440
            || quiet_hours.end_min >= 1440
            || quiet_hours.start_min == quiet_hours.end_min
        {
            QuietHours::default()
        } else {
            quiet_hours
        };
    }
}

/// "just now", "5m ago", "2h ago", "3d ago", else a day count.
pub fn relative_label(now_unix: i64, then_unix: i64) -> String {
    let d = now_unix.saturating_sub(then_unix);
    if d < -45 {
        // A future timestamp (clock skew, restored store) is
        // not "just now"; label it as future, symmetric with
        // future_label.
        return future_label(now_unix, then_unix);
    }
    if d < 45 {
        "just now".into()
    } else if d < 3600 {
        format!("{}m ago", (d / 60).max(1))
    } else if d < 86_400 {
        format!("{}h ago", d / 3600)
    } else if d < 7 * 86_400 {
        format!("{}d ago", d / 86_400)
    } else {
        format!("{}w ago", d / (7 * 86_400))
    }
}

/// "in 15m", "in 2h", for snooze/expiry hints.
pub fn future_label(now_unix: i64, then_unix: i64) -> String {
    let d = then_unix.saturating_sub(now_unix);
    if d <= 0 {
        "now".into()
    } else if d < 3600 {
        format!("in {}m", (d / 60).max(1))
    } else if d < 86_400 {
        format!("in {}h", d / 3600)
    } else {
        format!("in {}d", d / 86_400)
    }
}

/// Deterministic demo seed shared by the GUI `--demo` mode and
/// tests. Clearly labelled demo data; never mixed with a real
/// store.
pub fn seed_demo(center: &mut Center, now_unix: i64) {
    let post = |c: &mut Center, new: NewNotification, ago: i64| {
        let _ = c.post(new, now_unix.saturating_sub(ago));
    };
    let mut mail = NewNotification::new(
        "crabby-mail",
        "Crabby Mail",
        "3 unread messages",
        "Latest from the release list: v0.1.4 checklist and the signed-build thread.",
    )
    .group("inbox")
    .action("open", "Open inbox")
    .action("mark-read", "Mark read");
    mail.source = Source::Demo;

    let mut mail2 = NewNotification::new(
        "crabby-mail",
        "Crabby Mail",
        "Build report ready",
        "Nightly matrix finished: Linux, Windows and macOS jobs all green.",
    )
    .group("inbox")
    .action("open", "Open");
    mail2.source = Source::Demo;

    let mut backup = NewNotification::new(
        "crabby-backup",
        "Crabby Backup",
        "Backup completed",
        "Home folder snapshot finished in 4m 12s. 1,284 files, 212 MB changed.",
    )
    .urgency(Urgency::Low)
    .action("details", "Details");
    backup.source = Source::Demo;

    let mut security = NewNotification::new(
        "crabby-security",
        "Crabby Security",
        "New sign-in needs review",
        "A new device signed in to your account. Review it before the session is trusted.",
    )
    .urgency(Urgency::Critical)
    .category("security")
    .action("review", "Review sign-in")
    .action("dismiss-device", "Not me");
    security.source = Source::Demo;

    let mut calendar = NewNotification::new(
        "crabby-calendar",
        "Crabby Calendar",
        "Design review in 30 minutes",
        "Weekly suite review with the shell team. Agenda is attached to the event.",
    )
    .action("join", "Join")
    .action("snooze-event", "Snooze");
    calendar.source = Source::Demo;

    let mut store = NewNotification::new(
        "crabby-store",
        "Crabby Store",
        "2 updates available",
        "Crabby Clock and Crabby Notes have updates ready to install.",
    )
    .urgency(Urgency::Low)
    .action("update", "Update all");
    store.source = Source::Demo;

    let mut files = NewNotification::new(
        "crabbyfiles",
        "CrabbyFiles",
        "Large copy finished",
        "Copied 5,000 files to Archive in 1.58s.",
    )
    .urgency(Urgency::Low);
    files.source = Source::Demo;

    // Post oldest-first so the inbox order is chronological.
    post(center, store, 7200);
    post(center, backup, 5400);
    post(center, mail2, 3600);
    post(center, security, 900);
    post(center, mail, 240);
    post(center, files, 180);
    post(center, calendar, 120);

    // Closed items so History shows varied reasons,
    // inserted oldest-first.
    let mut promo = NewNotification::new(
        "crabby-store",
        "Crabby Store",
        "Weekend sale ends soon",
        "Discounts on suite add-ons end Sunday.",
    )
    .urgency(Urgency::Low);
    promo.source = Source::Demo;
    promo.expires_in_secs = Some(60);
    let _ = center.post(promo, now_unix.saturating_sub(86_400));
    center.expire_due(now_unix.saturating_sub(86_300));
    if let Ok(out) = center.post(
        {
            let mut n = NewNotification::new(
                "crabby-clock",
                "Crabby Clock",
                "Timer finished",
                "Tea timer reached zero.",
            );
            n.source = Source::Demo;
            n
        },
        now_unix.saturating_sub(10_800),
    ) {
        if let Some(id) = out.id {
            center.dismiss(id, now_unix.saturating_sub(10_700));
        }
    }
    if let Ok(out) = center.post(
        {
            let mut n = NewNotification::new(
                "crabby-backup",
                "Crabby Backup",
                "Backup finished",
                "Weekly snapshot completed without errors.",
            )
            .action("details", "Details");
            n.source = Source::Demo;
            n
        },
        now_unix.saturating_sub(7_200),
    ) {
        if let Some(id) = out.id {
            let _ = center.invoke_action(id, "details", now_unix.saturating_sub(7_100));
        }
    }
    // Focus allow-list example: Calendar may banner in Focus.
    center
        .permission_mut("crabby-calendar", "Crabby Calendar")
        .allow_in_focus = true;
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    fn note(app: &str, title: &str) -> NewNotification {
        NewNotification::new(app, app, title, "body")
    }

    #[test]
    fn post_banner_and_unread() {
        let mut c = Center::default();
        let out = c.post(note("mail", "Hi"), NOW).unwrap();
        assert_eq!(out.delivery, Delivery::Banner);
        assert_eq!(c.unread(NOW), 1);
        assert!(c.mark_read(out.id.unwrap()));
        assert_eq!(c.unread(NOW), 0);
    }

    #[test]
    fn sound_decision_matrix() {
        let mut c = Center::default();
        // Default: banner + sound allowed, name recorded.
        let out = c
            .post(note("mail", "Hi").sound_name("message-new-instant"), NOW)
            .unwrap();
        assert_eq!(
            out.sound,
            SoundDecision::Play(Some("message-new-instant".into()))
        );
        assert_eq!(c.get(out.id.unwrap()).unwrap().sound, out.sound);
        assert_eq!(out.sound.label(), "Sound allowed (message-new-instant)");
        // Sender suppress-sound silences even a critical.
        let out = c
            .post(
                note("sec", "Alert")
                    .urgency(Urgency::Critical)
                    .suppress_sound(true),
                NOW,
            )
            .unwrap();
        assert_eq!(out.delivery, Delivery::Banner);
        assert!(matches!(out.sound, SoundDecision::Silent(_)));
        // Per-app sound off beats critical urgency, applies
        // to future posts only.
        c.set_app_sound("sec", "Sec", false).unwrap();
        let out = c
            .post(note("sec", "Alert 2").urgency(Urgency::Critical), NOW)
            .unwrap();
        assert_eq!(out.delivery, Delivery::Banner);
        assert_eq!(out.sound, SoundDecision::Silent("sound off for sec".into()));
        assert!(c.set_app_sound("  ", "X", true).is_err());
        // Focus silencing is silent; critical through DND
        // may sound when the app allows it.
        c.focus = FocusMode::DoNotDisturb;
        let out = c.post(note("mail", "Quiet"), NOW).unwrap();
        assert!(matches!(out.sound, SoundDecision::Silent(_)));
        let out = c
            .post(note("mail", "Loud").urgency(Urgency::Critical), NOW)
            .unwrap();
        assert!(out.sound.should_play());
        // Banners off and blocked are silent.
        c.focus = FocusMode::Off;
        c.permission_mut("chat", "Chat").banners = false;
        let out = c.post(note("chat", "Hi"), NOW).unwrap();
        assert!(matches!(out.sound, SoundDecision::Silent(_)));
        c.permission_mut("spam", "Spam").allowed = false;
        let out = c.post(note("spam", "Hi"), NOW).unwrap();
        assert!(matches!(out.sound, SoundDecision::Silent(_)));
        assert!(out.id.is_none());
        // Hostile sound name is bounded/sanitised, empty drops.
        let out = c
            .post(note("mail", "Named").sound_name("  \u{202e}bell\n"), NOW)
            .unwrap();
        assert_eq!(out.sound, SoundDecision::Play(None));
    }

    #[test]
    fn empty_title_rejected() {
        let mut c = Center::default();
        assert!(c.post(note("mail", "  "), NOW).is_err());
        assert!(c.items().is_empty());
    }

    #[test]
    fn dnd_silences_normal_but_not_critical() {
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        let n = c.post(note("mail", "Hi"), NOW).unwrap();
        assert!(matches!(n.delivery, Delivery::Silent(_)));
        let crit = c
            .post(note("sec", "Alert").urgency(Urgency::Critical), NOW)
            .unwrap();
        assert_eq!(crit.delivery, Delivery::Banner);
        // Silenced items are still in the inbox.
        assert_eq!(c.items().len(), 2);
    }

    #[test]
    fn focus_allows_allowlisted_app() {
        let mut c = Center::default();
        c.focus = FocusMode::Focus;
        c.permission_mut("cal", "Cal").allow_in_focus = true;
        assert_eq!(
            c.post(note("cal", "Soon"), NOW).unwrap().delivery,
            Delivery::Banner
        );
        assert!(matches!(
            c.post(note("mail", "Hi"), NOW).unwrap().delivery,
            Delivery::Silent(_)
        ));
    }

    #[test]
    fn blocked_app_suppressed_and_audited() {
        let mut c = Center::default();
        c.permission_mut("spam", "Spam").allowed = false;
        let out = c.post(note("spam", "Buy now"), NOW).unwrap();
        assert!(out.id.is_none());
        assert!(matches!(out.delivery, Delivery::Suppressed(_)));
        assert!(c.items().is_empty());
        assert_eq!(c.history().len(), 1);
        assert!(matches!(c.history()[0].reason, CloseReason::Suppressed(_)));
    }

    #[test]
    fn banners_off_is_silent() {
        let mut c = Center::default();
        c.permission_mut("mail", "Mail").banners = false;
        let out = c.post(note("mail", "Hi"), NOW).unwrap();
        assert!(matches!(out.delivery, Delivery::Silent(_)));
        assert_eq!(c.items().len(), 1);
    }

    #[test]
    fn quiet_hours_wrap_midnight() {
        let q = QuietHours {
            start_min: 22 * 60,
            end_min: 7 * 60,
            enabled: true,
        };
        assert!(q.is_active(23 * 60));
        assert!(q.is_active(3 * 60));
        assert!(!q.is_active(12 * 60));
        assert!(!q.is_active(7 * 60));
        let mut c = Center::default();
        c.quiet_hours = q;
        c.minute_of_day = 23 * 60 + 30;
        assert_eq!(c.effective_focus(), FocusMode::DoNotDisturb);
        // Manual Focus wins over quiet hours.
        c.focus = FocusMode::Focus;
        assert_eq!(c.effective_focus(), FocusMode::Focus);
    }

    #[test]
    fn replaces_updates_in_place() {
        let mut c = Center::default();
        let first = c
            .post(note("dl", "Downloading 10%"), NOW)
            .unwrap()
            .id
            .unwrap();
        let mut update = note("dl", "Downloading 90%");
        update.replaces_id = Some(first);
        let out = c.post(update, NOW + 60).unwrap();
        assert!(out.replaced);
        assert_eq!(out.id, Some(first));
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.items()[0].title, "Downloading 90%");
    }

    #[test]
    fn expiry_and_critical_never_expires() {
        let mut c = Center::default();
        let mut short = note("mail", "Short");
        short.expires_in_secs = Some(60);
        c.post(short, NOW).unwrap();
        let mut crit = note("sec", "Alert").urgency(Urgency::Critical);
        crit.expires_in_secs = Some(60);
        c.post(crit, NOW).unwrap();
        let mut never = note("mail", "Never");
        never.expires_in_secs = Some(0);
        c.post(never, NOW).unwrap();
        assert_eq!(c.expire_due(NOW + 61), 1);
        assert_eq!(c.items().len(), 2);
        assert_eq!(c.history()[0].reason, CloseReason::Expired);
    }

    #[test]
    fn snooze_wake_cycle() {
        let mut c = Center::default();
        let id = c.post(note("mail", "Hi"), NOW).unwrap().id.unwrap();
        let until = c.snooze(id, 15, NOW).unwrap();
        assert_eq!(until, NOW + 900);
        assert_eq!(c.unread(NOW), 0);
        assert_eq!(c.snoozed_count(NOW), 1);
        assert!(c.wake_due(NOW + 899).is_empty());
        assert_eq!(c.wake_due(NOW + 900), vec![id]);
        assert_eq!(c.unread(NOW + 900), 1);
        assert!(c.snooze(9999, 15, NOW).is_err());
    }

    #[test]
    fn invoke_action_closes_to_history() {
        let mut c = Center::default();
        let id = c
            .post(note("mail", "Hi").action("open", "Open"), NOW)
            .unwrap()
            .id
            .unwrap();
        assert!(c.invoke_action(id, "nope", NOW).is_err());
        let a = c.invoke_action(id, "open", NOW + 5).unwrap();
        assert_eq!(a.label, "Open");
        assert!(c.items().is_empty());
        assert_eq!(
            c.history()[0].reason,
            CloseReason::ActionInvoked("open".into())
        );
    }

    #[test]
    fn clear_all_spares_critical_unless_asked() {
        let mut c = Center::default();
        c.post(note("mail", "Hi"), NOW).unwrap();
        c.post(note("sec", "Alert").urgency(Urgency::Critical), NOW)
            .unwrap();
        assert_eq!(c.clear_all(NOW, false), 1);
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.clear_all(NOW, true), 1);
        assert!(c.items().is_empty());
        assert_eq!(c.history().len(), 2);
    }

    #[test]
    fn grouping_by_app_newest_first() {
        let mut c = Center::default();
        c.post(note("mail", "One"), NOW).unwrap();
        c.post(note("cal", "Soon"), NOW + 10).unwrap();
        c.post(note("mail", "Two"), NOW + 20).unwrap();
        let groups = c.groups();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].app_id, "mail");
        assert_eq!(groups[0].notification_ids.len(), 2);
        assert_eq!(groups[0].unread, 2);
        assert_eq!(c.clear_group("mail", NOW + 30), 2);
        assert_eq!(c.items().len(), 1);
    }

    #[test]
    fn collapsed_group_shows_newest_and_counts_hidden() {
        let mut c = Center::default();
        c.post(note("mail", "One"), NOW).unwrap();
        c.post(note("mail", "Two"), NOW + 10).unwrap();
        c.post(note("mail", "Three"), NOW + 20).unwrap();
        let groups = c.groups();
        let g = &groups[0];
        assert_eq!(g.visible_ids(false).len(), 3);
        assert_eq!(g.hidden_count(false), 0);
        assert_eq!(g.visible_ids(true).len(), 1);
        assert_eq!(g.hidden_count(true), 2);
        // The visible one is the newest.
        assert_eq!(c.get(g.visible_ids(true)[0]).unwrap().title, "Three");
    }

    #[test]
    fn cap_drops_oldest_read_first() {
        let mut c = Center::default();
        c.max_items = 2;
        let a = c.post(note("mail", "A"), NOW).unwrap().id.unwrap();
        c.post(note("mail", "B"), NOW + 1).unwrap();
        c.mark_read(a);
        c.post(note("mail", "C"), NOW + 2).unwrap();
        let titles: Vec<&str> = c.items().iter().map(|n| n.title.as_str()).collect();
        assert_eq!(titles, vec!["C", "B"]);
    }

    #[test]
    fn keep_history_off_drops_closed() {
        let mut c = Center::default();
        c.permission_mut("mail", "Mail").keep_history = false;
        let id = c.post(note("mail", "Hi"), NOW).unwrap().id.unwrap();
        assert!(c.dismiss(id, NOW));
        assert!(c.history().is_empty());
    }

    #[test]
    fn sanitizes_long_text_and_actions() {
        let mut c = Center::default();
        let long = "x".repeat(2000);
        let mut n = NewNotification::new("mail", "Mail", long.clone(), long);
        for i in 0..9 {
            n = n.action(&format!("a{i}"), "Go");
        }
        n = n.action("a0", "Duplicate");
        let id = c.post(n, NOW).unwrap().id.unwrap();
        let item = c.get(id).unwrap();
        assert_eq!(item.title.chars().count(), MAX_TITLE_CHARS);
        assert_eq!(item.body.chars().count(), MAX_BODY_CHARS);
        assert_eq!(item.actions.len(), MAX_ACTIONS);
    }

    #[test]
    fn search_and_labels() {
        let mut c = Center::default();
        seed_demo(&mut c, NOW);
        assert!(!c.search("backup").is_empty());
        assert!(c.search("zzzz").is_empty());
        assert_eq!(relative_label(NOW, NOW - 10), "just now");
        assert_eq!(relative_label(NOW, NOW - 300), "5m ago");
        assert_eq!(relative_label(NOW, NOW - 7200), "2h ago");
        assert_eq!(future_label(NOW, NOW + 900), "in 15m");
        assert_eq!(Urgency::from_dbus_byte(2), Urgency::Critical);
        assert_eq!(Urgency::Critical.dbus_byte(), 2);
        assert_eq!(FocusMode::parse("dnd"), Some(FocusMode::DoNotDisturb));
    }

    #[test]
    fn schedules_drive_delivery_and_precedence() {
        use crate::schedule::FocusSchedule;
        let mut c = Center::default();
        c.schedules.add(FocusSchedule::work_focus()).unwrap();
        // Tuesday 10:00: scheduled Focus silences normal mail,
        // critical still banners.
        c.weekday = 1;
        c.minute_of_day = 10 * 60;
        assert_eq!(c.effective_focus(), FocusMode::Focus);
        assert!(matches!(
            c.post(note("mail", "Hi"), NOW).unwrap().delivery,
            Delivery::Silent(_)
        ));
        assert_eq!(
            c.post(note("sec", "Alert").urgency(Urgency::Critical), NOW)
                .unwrap()
                .delivery,
            Delivery::Banner
        );
        // Saturday 10:00: no window, banners flow.
        c.weekday = 5;
        assert_eq!(c.effective_focus(), FocusMode::Off);
        assert_eq!(
            c.post(note("mail", "Hi"), NOW).unwrap().delivery,
            Delivery::Banner
        );
        // Manual mode still wins over a schedule.
        c.weekday = 1;
        c.focus = FocusMode::DoNotDisturb;
        assert_eq!(c.effective_focus(), FocusMode::DoNotDisturb);
        assert_eq!(c.next_focus_transition(), None);
    }

    #[test]
    fn next_transition_combines_schedule_and_quiet_hours() {
        use crate::schedule::FocusSchedule;
        let mut c = Center::default();
        c.schedules.add(FocusSchedule::work_focus()).unwrap();
        c.quiet_hours = QuietHours {
            start_min: 22 * 60,
            end_min: 7 * 60,
            enabled: true,
        };
        // Wed 16:30 Focus -> Off at 17:00.
        c.weekday = 2;
        c.minute_of_day = 16 * 60 + 30;
        assert_eq!(c.next_focus_transition(), Some((30, FocusMode::Off)));
        // Wed 21:00 Off -> quiet-hours DND at 22:00.
        c.minute_of_day = 21 * 60;
        assert_eq!(
            c.next_focus_transition(),
            Some((60, FocusMode::DoNotDisturb))
        );
        // Clock conversion: Tue 2026-12-15 22:05 UTC at UTC-5
        // is Tue 17:05, just after work Focus ends.
        c.set_clock_from_unix(1_797_372_330, -300);
        assert_eq!((c.weekday, c.minute_of_day), (1, 17 * 60 + 5));
        assert_eq!(c.effective_focus(), FocusMode::Off);
    }

    #[test]
    fn next_transition_at_is_dst_exact() {
        use crate::schedule::FocusSchedule;
        use crate::tz::{days_from_civil, LocalClock, TimeZone};
        let clock =
            LocalClock::Zone(TimeZone::from_posix_rule("EST5EDT,M3.2.0/2,M11.1.0/2").unwrap());
        let mut c = Center::default();
        c.quiet_hours = QuietHours {
            start_min: 22 * 60,
            end_min: 7 * 60,
            enabled: true,
        };
        // Spring forward: Sat 2026-03-07 22:00 EST
        // (= Mar 8 03:00Z) quiet ends Sun 07:00 EDT
        // (= 11:00Z): 8 elapsed hours, not the 9 wall hours
        // `next_focus_transition` reports. A wake-up timer
        // built on the wall delta would fire an hour late.
        let now = days_from_civil(2026, 3, 8) * 86_400 + 3 * 3600;
        c.set_clock(now, &clock);
        assert_eq!(c.next_focus_transition(), Some((540, FocusMode::Off)));
        assert_eq!(
            c.next_focus_transition_at(now, &clock),
            Some((
                days_from_civil(2026, 3, 8) * 86_400 + 11 * 3600,
                FocusMode::Off
            ))
        );
        // Fall back: Sat 2026-10-31 22:00 EDT (= Nov 1
        // 02:00Z) quiet ends Sun 07:00 EST (= 12:00Z):
        // 10 elapsed hours.
        let now = days_from_civil(2026, 11, 1) * 86_400 + 2 * 3600;
        assert_eq!(
            c.next_focus_transition_at(now, &clock),
            Some((
                days_from_civil(2026, 11, 1) * 86_400 + 12 * 3600,
                FocusMode::Off
            ))
        );
        // Boundary inside the spring gap: a Sunday
        // 00:00-02:30 DND window; 02:30 never occurs, so the
        // mode flips at the 07:00Z transition instant when
        // the wall clock jumps 02:00 EST -> 03:00 EDT.
        let mut c = Center::default();
        c.schedules
            .add(FocusSchedule::new("Sun early", FocusMode::DoNotDisturb, 1 << 6, 0, 150).unwrap())
            .unwrap();
        let now = days_from_civil(2026, 3, 8) * 86_400 + 6 * 3600; // 01:00 EST
        assert_eq!(
            c.next_focus_transition_at(now, &clock),
            Some((
                days_from_civil(2026, 3, 8) * 86_400 + 7 * 3600,
                FocusMode::Off
            ))
        );
        // Repeated fall-back hour: quiet 00:00-01:30 flips
        // off at 01:30 EDT (05:30Z), back on when the clock
        // falls back to 01:00 EST (06:00Z), and off again at
        // 01:30 EST (06:30Z). Each step must be found from
        // the previous one.
        let mut c = Center::default();
        c.quiet_hours = QuietHours {
            start_min: 0,
            end_min: 90,
            enabled: true,
        };
        let day = days_from_civil(2026, 11, 1) * 86_400;
        assert_eq!(
            c.next_focus_transition_at(day + 4 * 3600 + 1800, &clock), // 00:30 EDT
            Some((day + 5 * 3600 + 1800, FocusMode::Off))
        );
        assert_eq!(
            c.next_focus_transition_at(day + 5 * 3600 + 2700, &clock), // 01:45 EDT
            Some((day + 6 * 3600, FocusMode::DoNotDisturb))
        );
        assert_eq!(
            c.next_focus_transition_at(day + 6 * 3600 + 900, &clock), // 01:15 EST
            Some((day + 6 * 3600 + 1800, FocusMode::Off))
        );
        // Fixed-offset parity and the `None` conditions.
        let fixed = LocalClock::FixedOffsetMin(-300);
        let mut c = Center::default();
        c.schedules.add(FocusSchedule::work_focus()).unwrap();
        // Wed 2026-12-16 16:30 EST = 21:30Z -> Off 17:00 EST.
        let now = days_from_civil(2026, 12, 16) * 86_400 + 21 * 3600 + 1800;
        assert_eq!(
            c.next_focus_transition_at(now, &fixed),
            Some((now + 1800, FocusMode::Off))
        );
        c.focus = FocusMode::Focus;
        assert_eq!(c.next_focus_transition_at(now, &fixed), None);
        assert_eq!(
            Center::default().next_focus_transition_at(now, &fixed),
            None
        );
        // Extreme instants refuse instead of panicking or
        // saturating into a fabricated boundary.
        let mut c = Center::default();
        c.schedules.add(FocusSchedule::work_focus()).unwrap();
        assert_eq!(c.next_focus_transition_at(i64::MAX, &clock), None);
        assert_eq!(c.next_focus_transition_at(i64::MIN, &clock), None);
    }

    #[test]
    fn demo_seed_shape() {
        let mut c = Center::default();
        seed_demo(&mut c, NOW);
        assert_eq!(c.items().len(), 7);
        assert_eq!(c.critical_count(), 1);
        assert_eq!(c.history().len(), 3);
        assert!(c.groups().len() >= 5);
        assert!(c
            .permission("crabby-calendar")
            .map(|p| p.allow_in_focus)
            .unwrap_or(false));
    }
    #[test]
    fn post_sanitizes_controls_bidi_and_bounds_fields() {
        let mut c = Center::default();
        let mut new = NewNotification::new(
            "appevil",
            "App\nName",
            "Hi\u{202e} there\u{7}",
            "<b>bold</b>\nline2",
        );
        new.category = Some("x".repeat(500));
        new.expires_in_secs = Some(i64::MAX);
        let out = c.post(new, NOW).unwrap();
        let item = c.get(out.id.unwrap()).unwrap();
        assert!(!item.app_id.contains('\u{202e}'));
        assert!(!item.title.contains('\u{202e}') && !item.title.contains('\u{7}'));
        assert_eq!(item.body, "<b>bold</b>\nline2"); // markup literal
                                                     // Identity-bearing category is exact-or-drop, never
                                                     // truncated onto another category.
        assert_eq!(item.category, None);
        assert_eq!(item.expires_unix, Some(NOW + 365 * 24 * 3600));
    }

    #[test]
    fn extreme_times_and_labels_do_not_overflow() {
        let mut c = Center::default();
        let id = c
            .post(note("mail", "Hi"), i64::MAX - 10)
            .unwrap()
            .id
            .unwrap();
        // Snooze near i64::MAX clamps to the sane ceiling.
        assert_eq!(
            c.snooze(id, i64::MAX, i64::MAX - 10).unwrap(),
            MAX_TIMESTAMP_UNIX
        );
        assert_eq!(relative_label(i64::MAX, i64::MIN).contains("w ago"), true);
        assert_eq!(future_label(i64::MIN, i64::MAX).contains("in "), true);
        // Far-future is labelled future, never "just now".
        assert!(relative_label(i64::MIN, i64::MAX).starts_with("in "));
        // Oversized parse inputs are rejected, not allocated.
        assert_eq!(Urgency::parse(&"x".repeat(100_000)), None);
        assert_eq!(FocusMode::parse(&"x".repeat(100_000)), None);
        // Tag/invisible smuggling characters are stripped.
        let cleaned = sanitize_text("a\u{e0041}b\u{2060}c\u{00ad}d", 120, false);
        assert_eq!(cleaned, "abcd");
    }

    #[test]
    fn restore_and_restore_items_bound_hostile_snapshots() {
        let hostile = |id: u64| Notification {
            id,
            app_id: "app".into(),
            app_name: "App".into(),
            title: "t".repeat(5000),
            body: "b".repeat(5000),
            urgency: Urgency::Normal,
            category: Some("c".repeat(500)),
            group_key: None,
            actions: (0..50)
                .map(|i| NotificationAction::new(format!("a{i}"), "L"))
                .collect(),
            created_unix: i64::MIN,
            expires_unix: Some(i64::MAX),
            read: false,
            snoozed_until_unix: None,
            source: Source::Local,
            transient: false,
            sound_name: None,
            sound: SoundDecision::Silent("test".into()),
        };
        let mut c = Center::default();
        c.max_items = usize::MAX; // public field cannot unbound us
        assert_eq!(c.item_cap(), MAX_ITEMS_CEILING);
        let restored = c.restore_items(vec![hostile(1), hostile(1), hostile(0), hostile(u64::MAX)]);
        assert_eq!(restored, 1);
        let item = &c.items()[0];
        assert!(item.title.chars().count() <= MAX_TITLE_CHARS);
        assert!(item.body.chars().count() <= MAX_BODY_CHARS);
        assert_eq!(item.actions.len(), MAX_ACTIONS);
        assert_eq!(item.created_unix, 0);
        assert_eq!(item.expires_unix, Some(365 * 24 * 3600));
        // Permission table is capped; overflow rows are dropped,
        // never evicting a stored (possibly blocked) app.
        let mut c2 = Center::default();
        c2.permission_mut("blocked", "Blocked").allowed = false;
        for i in 0..(MAX_PERMISSIONS + 50) {
            c2.permission_mut(&format!("app{i}"), "App").allowed = false;
        }
        assert_eq!(c2.permissions.len(), MAX_PERMISSIONS);
        assert!(!c2.permission("blocked").unwrap().allowed);
    }

    #[test]
    fn permission_table_exhaustion_silences_new_apps_and_stays_blockable() {
        // A poster mints MAX_PERMISSIONS default rows.
        let mut c = Center::default();
        for i in 0..MAX_PERMISSIONS {
            c.permission_mut(&format!("minted{i}"), "Minted");
        }
        assert_eq!(c.permissions.len(), MAX_PERMISSIONS);
        // The next new app, even critical, cannot banner,
        // sound, or ride the digest summary: exhaustion fails
        // closed, but the item still lands in the inbox.
        let out = c
            .post(
                NewNotification::new("spam", "Spam", "Buy now", "body").urgency(Urgency::Critical),
                NOW,
            )
            .unwrap();
        assert!(
            matches!(out.delivery, Delivery::Silent(ref why) if why.contains("permission table is full"))
        );
        assert!(matches!(out.sound, SoundDecision::Silent(_)));
        assert!(out.id.is_some());
        assert!(c.digest.is_empty(), "overflow app queued for digest");
        assert!(c.permission("spam").is_none());
        // Explicit configuration still works: blocking spam
        // evicts one pristine minted row instead of erroring.
        assert!(c.can_store_permission("spam"));
        c.permission_mut("spam", "Spam").allowed = false;
        assert_eq!(c.permissions.len(), MAX_PERMISSIONS);
        let out = c
            .post(NewNotification::new("spam", "Spam", "Again", ""), NOW)
            .unwrap();
        assert!(matches!(out.delivery, Delivery::Suppressed(_)));
        // Digest/sound configuration for another new app also
        // succeeds by eviction.
        c.set_app_digest("chat", "Chat", false).unwrap();
        assert!(!c.permission("chat").unwrap().digest);
        c.set_app_sound("mail", "Mail", false).unwrap();
        assert!(!c.permission("mail").unwrap().sound);
        // Posting alone never evicts: a further unknown app is
        // still exhaustion-silenced, rows untouched.
        let before: Vec<String> = c.permissions.iter().map(|p| p.app_id.clone()).collect();
        let out = c
            .post(NewNotification::new("newcomer", "New", "Hi", ""), NOW)
            .unwrap();
        assert!(matches!(out.delivery, Delivery::Silent(_)));
        assert_eq!(
            before,
            c.permissions
                .iter()
                .map(|p| p.app_id.clone())
                .collect::<Vec<_>>()
        );

        // When every row is a user choice, nothing is evicted
        // and configuration honestly errors; posting still
        // fails closed rather than default-allowing.
        let mut full = Center::default();
        for i in 0..MAX_PERMISSIONS {
            full.permission_mut(&format!("app{i}"), "App").banners = false;
        }
        assert!(!full.can_store_permission("spam"));
        assert!(full.set_app_sound("spam", "Spam", false).is_err());
        assert!(full.set_app_digest("spam", "Spam", false).is_err());
        let out = full
            .post(
                NewNotification::new("spam", "Spam", "Buy now", "").urgency(Urgency::Critical),
                NOW,
            )
            .unwrap();
        assert!(matches!(out.delivery, Delivery::Silent(_)));
        assert_eq!(full.permissions.len(), MAX_PERMISSIONS);
        assert!(full.permission("app0").is_some());

        // Digest summary on a minted-full table claims its
        // row by eviction and still banners; it is not
        // exhaustion-silenced after draining the queue.
        let mut d = Center::default();
        d.focus = FocusMode::DoNotDisturb;
        d.post(NewNotification::new("mail", "Mail", "Hello", ""), NOW)
            .unwrap();
        for i in 0..MAX_PERMISSIONS {
            d.permission_mut(&format!("minted{i}"), "Minted");
        }
        d.focus = FocusMode::Off;
        match d.deliver_due_digest(NOW, true) {
            DigestOutcome::Delivered { outcome, .. } => {
                assert!(outcome.delivery.is_banner(), "{:?}", outcome.delivery)
            }
            other => panic!("expected delivered digest, got {other:?}"),
        }
        assert!(d.permission(DIGEST_APP_ID).is_some());
    }

    #[test]
    fn depth_ids_never_collide_and_post_times_are_clamped() {
        let mut c = Center::default();
        let snap = Notification {
            id: 1,
            app_id: "mail".into(),
            app_name: "Mail".into(),
            title: "Old".into(),
            body: String::new(),
            urgency: Urgency::Normal,
            category: None,
            group_key: None,
            actions: vec![],
            created_unix: NOW,
            expires_unix: None,
            read: false,
            snoozed_until_unix: None,
            source: Source::Local,
            transient: false,
            sound_name: None,
            sound: SoundDecision::Silent("test".into()),
        };
        assert_eq!(c.restore_items(vec![snap]), 1);
        let out = c.post(note("mail", "New"), NOW).unwrap();
        assert_ne!(out.id, Some(1));
        let mut ids: Vec<u64> = c.items().iter().map(|n| n.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), c.items().len());
        let mut c2 = Center::default();
        let id = c2.post(note("mail", "Hi"), i64::MAX).unwrap().id.unwrap();
        let item = c2.get(id).unwrap();
        assert_eq!(item.created_unix, MAX_TIMESTAMP_UNIX);
        assert!(item.expires_unix.is_some_and(|t| t <= MAX_TIMESTAMP_UNIX));
        assert_eq!(
            Urgency::from_dbus_byte(9),
            Urgency::Normal,
            "unknown urgency must not escalate to critical"
        );
    }

    #[test]
    fn replace_only_by_owning_app() {
        let mut c = Center::default();
        let first = c
            .post(NewNotification::new("mail", "Mail", "Hi", "b"), NOW)
            .unwrap();
        let mut hijack = NewNotification::new("evil", "Evil", "Pwned", "b");
        hijack.replaces_id = first.id;
        let second = c.post(hijack, NOW + 1).unwrap();
        assert_ne!(second.id, first.id);
        assert!(!second.replaced);
        assert_eq!(c.get(first.id.unwrap()).unwrap().title, "Hi");
    }

    #[test]
    fn proof25_relative_label_future_not_just_now() {
        assert_eq!(relative_label(1_000, 1_000 + 86_400), "in 1d");
        assert_eq!(relative_label(1_000, 1_000 + 3_600), "in 1h");
        assert_eq!(relative_label(1_000, 990), "just now");
    }

    #[test]
    fn proof25_cap_eviction_never_drops_just_posted_as_banner() {
        let mut c = Center::default();
        c.max_items = 1;
        let crit = c
            .post(
                NewNotification::new("sys", "Sys", "Disk failing", "b").urgency(Urgency::Critical),
                NOW,
            )
            .unwrap();
        let normal = c
            .post(NewNotification::new("mail", "Mail", "Hi", "b"), NOW + 1)
            .unwrap();
        // Inbox is full of critical items: the normal post must
        // not report Banner + a live id for an item cap
        // eviction immediately dropped.
        assert_eq!(normal.id, None);
        assert!(matches!(normal.delivery, Delivery::Suppressed(_)));
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.items()[0].id, crit.id.unwrap());
        // A new critical does make room (oldest critical closes).
        let crit2 = c
            .post(
                NewNotification::new("sys", "Sys", "Fire", "b").urgency(Urgency::Critical),
                NOW + 2,
            )
            .unwrap();
        assert!(crit2.id.is_some());
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.items()[0].title, "Fire");
    }

    #[test]
    fn proof25_suppressed_post_honours_keep_history_off() {
        let mut c = Center::default();
        {
            let perm = c.permission_mut("spam", "Spam");
            perm.allowed = false;
            perm.keep_history = false;
        }
        let out = c
            .post(NewNotification::new("spam", "Spam", "Buy now", "body"), NOW)
            .unwrap();
        assert!(matches!(out.delivery, Delivery::Suppressed(_)));
        assert!(c.history().is_empty(), "keep_history=false means gone");
    }

    #[test]
    fn proof35_sanitize_strips_invisible_fillers() {
        for c in [
            '\u{034f}', '\u{115f}', '\u{1160}', '\u{17b4}', '\u{17b5}', '\u{3164}', '\u{ffa0}',
            '\u{2800}',
        ] {
            assert_eq!(
                sanitize_text(&format!("ma{c}il"), 128, false),
                "mail",
                "{c:?}"
            );
        }
    }
    #[test]
    fn proof75_restore_coherence() {
        let item = |id: u64| Notification {
            id,
            app_id: "mail".into(),
            app_name: "Mail".into(),
            title: "Hi".into(),
            body: String::new(),
            urgency: Urgency::Normal,
            category: None,
            group_key: None,
            actions: vec![],
            created_unix: 1_000,
            expires_unix: None,
            read: false,
            snoozed_until_unix: None,
            source: Source::Local,
            transient: false,
            sound_name: None,
            sound: SoundDecision::Silent("test".into()),
        };
        let hist = |id: u64| HistoryEntry {
            id,
            app_id: "mail".into(),
            app_name: "Mail".into(),
            title: "Old".into(),
            body: String::new(),
            urgency: Urgency::Normal,
            created_unix: 900,
            closed_unix: 950,
            reason: CloseReason::Dismissed,
            source: Source::Local,
        };
        let mut bad_item = item(1);
        bad_item.expires_unix = Some(500);
        let mut bad_hist = hist(2);
        bad_hist.closed_unix = 100;
        let mut nameless_hist = hist(3);
        nameless_hist.app_name = "\u{200b}".into();
        let mut empty_reason = hist(4);
        empty_reason.reason = CloseReason::ActionInvoked("\u{202e}".into());
        let mut c = Center::default();
        c.restore(
            vec![bad_item, item(5)],
            vec![bad_hist, nameless_hist, empty_reason, hist(6)],
            vec![AppPermission::new("ghost", "\u{200b}")],
            FocusMode::Off,
            QuietHours::default(),
        );
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.items()[0].id, 5);
        assert_eq!(c.history().len(), 1);
        assert_eq!(c.history()[0].id, 6);
        assert!(c.permissions.is_empty(), "nameless permission row kept");
        let mut collide = item(6);
        collide.title = "Zombie".into();
        let mut nameless = item(7);
        nameless.app_name = "\u{2060}".into();
        let mut backwards = item(8);
        backwards.expires_unix = Some(1);
        assert_eq!(c.restore_items(vec![collide, nameless, backwards]), 0);
        assert_eq!(c.items().len(), 1);
    }

    #[test]
    fn proof63_quiet_hours_out_of_range_never_active() {
        let q = QuietHours {
            start_min: 22 * 60,
            end_min: 7 * 60,
            enabled: true,
        };
        assert!(q.is_active(23 * 60));
        assert!(!q.is_active(1440 + 23 * 60), "minute wraps into window");
        let bad = QuietHours {
            start_min: 1440 + 22 * 60,
            end_min: 7 * 60,
            enabled: true,
        };
        assert!(!bad.is_active(23 * 60), "hand-built start wraps");
        let bad = QuietHours {
            start_min: 22 * 60,
            end_min: 1440 + 7 * 60,
            enabled: true,
        };
        assert!(!bad.is_active(3 * 60), "hand-built end wraps");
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
            assert_eq!(
                sanitize_text(&format!("a{c}b"), 80, false),
                "ab",
                "{c:?} kept"
            );
        }
    }
}

#[cfg(test)]
mod proof177_tests {
    use super::*;
    use crate::schedule::{days_label, FocusSchedule};

    #[test]
    fn proof177_invalid_quiet_and_schedule_never_labelled_valid() {
        let bad = QuietHours {
            start_min: 2040,
            end_min: 420,
            enabled: true,
        };
        assert!(!bad.is_active(600));
        assert_eq!(bad.label(), "invalid");
        let same = QuietHours {
            start_min: 600,
            end_min: 600,
            enabled: true,
        };
        assert_eq!(same.label(), "invalid");
        // Restore normalizes an invalid quiet window to disabled
        // defaults instead of carrying a modulo-repaired window.
        let mut center = Center::default();
        center.restore(Vec::new(), Vec::new(), Vec::new(), FocusMode::Off, bad);
        assert!(!center.quiet_hours.enabled);
        assert_eq!(center.quiet_hours.label(), "22:00-07:00");

        let mut sched = FocusSchedule::work_focus();
        sched.start_min = 2040;
        assert!(sched.label().contains("invalid"), "{}", sched.label());
        assert_eq!(days_label(0x80), "No days");
        assert_eq!(days_label(0xFF), "Every day");
    }
}

#[cfg(test)]
mod third_pass_tests {
    use super::*;
    const NOW: i64 = 1_797_372_330;

    fn post(c: &mut Center, app: &str, title: &str, urgency: Urgency, at: i64) -> u64 {
        c.post(
            NewNotification::new(app, app, title, "body").urgency(urgency),
            at,
        )
        .unwrap()
        .id
        .unwrap()
    }

    #[test]
    fn blocked_or_snoozed_titles_never_banner_via_digest() {
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        let id = post(&mut c, "chat", "secret title", Urgency::Normal, NOW);
        assert_eq!(c.digest.len(), 1);
        c.permission_mut("chat", "chat").allowed = false;
        c.focus = FocusMode::Off;
        assert!(matches!(
            c.deliver_due_digest(NOW + 7200, true),
            DigestOutcome::Empty
        ));
        assert!(c.get(id).is_some());
        // Snoozing a silenced item removes it from the digest.
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        let id = post(&mut c, "chat", "later", Urgency::Normal, NOW);
        c.snooze(id, 60, NOW).unwrap();
        assert_eq!(c.digest.len(), 0);
    }

    #[test]
    fn digest_delivery_never_claims_delivered_without_summary() {
        // Full inbox, queued silenced item, cap lowered: the
        // summary either lands as a live item or the outcome
        // says suppressed -- never Delivered with no summary.
        let mut c = Center::default();
        c.max_items = 2;
        c.focus = FocusMode::DoNotDisturb;
        post(&mut c, "chat", "missed", Urgency::Normal, NOW);
        c.focus = FocusMode::Off;
        post(&mut c, "sys", "critical", Urgency::Critical, NOW + 1);
        c.max_items = 1;
        let outcome = c.deliver_due_digest(NOW + 7200, true);
        match &outcome {
            DigestOutcome::Delivered { outcome, .. } => {
                assert!(outcome.id.is_some());
                assert!(c.get(outcome.id.unwrap()).is_some());
            }
            DigestOutcome::Suppressed { .. } => {
                assert_eq!(c.digest.len(), 1, "queue kept, not drained");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn bulk_close_history_newest_first_and_replacement_front() {
        let mut c = Center::default();
        c.max_history = 2;
        let a = post(&mut c, "x", "A", Urgency::Normal, NOW);
        let b = post(&mut c, "x", "B", Urgency::Normal, NOW + 1);
        let d = post(&mut c, "x", "C", Urgency::Normal, NOW + 2);
        assert_eq!(c.clear_all(NOW + 3, true), 3);
        let hist: Vec<u64> = c.history().iter().map(|h| h.id).collect();
        assert_eq!(hist, vec![d, b], "newest kept, oldest truncated");
        let _ = a;
        // Replacement moves to front.
        let mut c = Center::default();
        let a = post(&mut c, "x", "A", Urgency::Normal, NOW);
        let _b = post(&mut c, "x", "B", Urgency::Normal, NOW + 1);
        let mut repl = NewNotification::new("x", "x", "A2", "body");
        repl.replaces_id = Some(a);
        c.post(repl, NOW + 2).unwrap();
        assert_eq!(c.items()[0].id, a);
        assert_eq!(c.items()[0].title, "A2");
    }

    #[test]
    fn restore_duplicate_permissions_restrictive_and_search_unicode() {
        let mut c = Center::default();
        let mut blocked = AppPermission::new("mail", "Mail");
        blocked.allowed = false;
        blocked.sound = false;
        c.restore(
            Vec::new(),
            Vec::new(),
            vec![AppPermission::new("mail", "Mail"), blocked],
            FocusMode::Off,
            QuietHours::default(),
        );
        let p = c.permission("mail").unwrap();
        assert!(!p.allowed && !p.sound);
        let mut c = Center::default();
        post(&mut c, "cafe", "café open", Urgency::Normal, NOW);
        assert_eq!(c.search("CAFÉ").len(), 1);
        c.weekday = 7;
        c.minute_of_day = 2040;
        assert!(c.next_focus_transition().is_none());
    }

    #[test]
    fn non_canonical_app_id_rejected_not_collapsed_onto_row() {
        let mut c = Center::default();
        // Invisible/bidi/control suffixes and truncation-length
        // ids must not sanitize onto another app's row.
        for bad in [
            "mail\u{200b}".to_string(),
            "mail\u{202e}".to_string(),
            "ma\til".to_string(),
            "a".repeat(129),
            format!("{}b", "a".repeat(128)),
        ] {
            assert!(
                c.post(NewNotification::new(&bad, "Mail", "Hi", ""), NOW)
                    .is_err(),
                "{bad:?}"
            );
            assert!(c.set_app_digest(&bad, "Mail", false).is_err(), "{bad:?}");
            assert!(c.set_app_sound(&bad, "Mail", false).is_err(), "{bad:?}");
        }
        assert!(c.items().is_empty());
        assert!(c.permission("mail").is_none(), "no collapsed row created");
        assert!(c.permissions.is_empty());
        // Surrounding whitespace trims (normal caller slip) and
        // internal spaces are already canonical.
        let out = c
            .post(NewNotification::new(" mail ", "Mail", "Hi", ""), NOW)
            .unwrap();
        assert_eq!(c.get(out.id.unwrap()).unwrap().app_id, "mail");
        assert!(c
            .post(NewNotification::new("my app", "My App", "Hi", ""), NOW)
            .is_ok());
        // Empty display name falls back to the id so the row
        // (and the opt-out) survives a store reload.
        c.set_app_digest("chat", "  ", false).unwrap();
        let row = c.permission("chat").unwrap();
        assert_eq!(row.app_name, "chat");
        assert!(!row.digest);
        c.set_app_sound("news", "", false).unwrap();
        let row = c.permission("news").unwrap();
        assert_eq!(row.app_name, "news");
        assert!(!row.sound);
    }
}

#[cfg(test)]
mod depth_hardening_tests {
    use super::*;
    const NOW: i64 = 1_797_372_330;

    #[test]
    fn debug_never_carries_content() {
        let mut c = Center::default();
        let mut n = NewNotification::new("bank", "Bank", "code 123456", "secret body")
            .transient(true)
            .action("approve", "Approve transfer");
        n.sound_name = Some("bell".into());
        let dbg = format!("{n:?}");
        assert!(!dbg.contains("123456") && !dbg.contains("secret"), "{dbg}");
        let out = c.post(n, NOW).unwrap();
        let item = c.get(out.id.unwrap()).unwrap();
        for dbg in [
            format!("{item:?}"),
            format!("{:?}", item.actions[0]),
            format!("{:?}", out),
            format!("{:?}", c.permission("bank").unwrap()),
            format!("{c:?}"),
            format!("{:?}", Delivery::Silent("bank secret".into())),
            format!("{:?}", SoundDecision::Play(Some("bell".into()))),
            format!("{:?}", CloseReason::ActionInvoked("approve".into())),
        ] {
            assert!(
                !dbg.contains("123456")
                    && !dbg.contains("secret")
                    && !dbg.contains("bank")
                    && !dbg.contains("bell")
                    && !dbg.contains("approve"),
                "{dbg}"
            );
        }
        c.dismiss(out.id.unwrap(), NOW + 1);
        // Transient: no history; post a normal item and check
        // history/group debug too.
        let out = c
            .post(NewNotification::new("bank", "Bank", "t2", "b2"), NOW)
            .unwrap();
        assert!(!format!("{:?}", c.groups()[0]).contains("bank"));
        c.dismiss(out.id.unwrap(), NOW + 1);
        assert!(!format!("{:?}", c.history()[0]).contains("t2"));
        // DigestOutcome debug is counts-only.
        let outcome = DigestOutcome::Suppressed {
            summary: crate::digest::DigestSummary {
                generated_unix: NOW,
                total: 1,
                critical: 0,
                oldest_unix: NOW,
                newest_unix: NOW,
                groups: Vec::new(),
            },
            why: "secret why".into(),
        };
        assert!(!format!("{outcome:?}").contains("secret"));
        assert!(!outcome.label().contains('\u{202e}'));
        let outcome = DigestOutcome::Suppressed {
            summary: crate::digest::DigestSummary {
                generated_unix: NOW,
                total: 1,
                critical: 0,
                oldest_unix: NOW,
                newest_unix: NOW,
                groups: Vec::new(),
            },
            why: format!("x\u{202e}{}", "y".repeat(500)),
        };
        assert!(outcome.label().chars().count() < 200);
    }

    #[test]
    fn identity_fields_exact_or_drop_not_truncated() {
        let mut c = Center::default();
        let long_a = format!("{}a", "g".repeat(200));
        let long_b = format!("{}b", "g".repeat(200));
        for key in [&long_a, &long_b] {
            let out = c
                .post(
                    NewNotification::new("mail", "Mail", "Hi", "").group(key),
                    NOW,
                )
                .unwrap();
            // Distinct long keys must not collapse onto one
            // truncated group identity.
            assert_eq!(c.get(out.id.unwrap()).unwrap().group_key, None);
        }
        let out = c
            .post(
                NewNotification::new("mail", "Mail", "Hi", "")
                    .group("inbox")
                    .category("email")
                    .sound_name("bell"),
                NOW,
            )
            .unwrap();
        let item = c.get(out.id.unwrap()).unwrap();
        assert_eq!(item.group_key.as_deref(), Some("inbox"));
        assert_eq!(item.category.as_deref(), Some("email"));
        assert_eq!(item.sound_name.as_deref(), Some("bell"));
        let out = c
            .post(
                NewNotification::new("mail", "Mail", "Hi", "")
                    .group("in\u{200b}box")
                    .sound_name(&"s".repeat(500)),
                NOW,
            )
            .unwrap();
        let item = c.get(out.id.unwrap()).unwrap();
        assert_eq!(item.group_key, None);
        assert_eq!(item.sound_name, None);
    }

    #[test]
    fn purge_paths_canonical_and_header_provenance() {
        let mut c = Center::default();
        // Digest summary whose title and a spoofed app name
        // mention (victim), plus a real victim group header.
        let spoof = NewNotification::new(
            DIGEST_APP_ID,
            DIGEST_APP_NAME,
            "summary",
            "Evil (victim) (attacker) (1):\n  see (victim) (9):\nMail (mail) (2), 1 critical:\n  hi",
        );
        c.post_reserved(spoof, NOW, DIGEST_APP_ID).unwrap();
        assert_eq!(c.purge_digest_summaries_for_app("victim", ""), 0);
        assert_eq!(c.items().len(), 1, "spoofed mention purged summary");
        assert_eq!(c.purge_digest_summaries_for_app("mail", ""), 1);
        assert!(c.items().is_empty());
        // Look-alike / oversized ids purge nothing.
        let out = c
            .post(NewNotification::new("mail", "Mail", "Hi", ""), NOW)
            .unwrap();
        c.dismiss(out.id.unwrap(), NOW + 1);
        assert_eq!(c.purge_history_for_app("mail\u{200b}"), 0);
        assert_eq!(c.purge_history_for_app(&"m".repeat(5000)), 0);
        assert_eq!(c.history().len(), 1);
        assert_eq!(c.purge_history_for_app(" MAIL "), 1);
    }

    #[test]
    fn clear_ids_huge_slice_and_group_unread() {
        let mut c = Center::default();
        let a = c
            .post(NewNotification::new("mail", "Mail", "A", ""), NOW)
            .unwrap()
            .id
            .unwrap();
        let crit = c
            .post(
                NewNotification::new("mail", "Mail", "C", "").urgency(Urgency::Critical),
                NOW,
            )
            .unwrap()
            .id
            .unwrap();
        // Snoozed-then-expired deadline: still unread in groups.
        c.snooze(a, 15, NOW).unwrap();
        c.wake_due(NOW + 3600);
        assert_eq!(c.groups()[0].unread, 2);
        let mut ids: Vec<u64> = (0..100_000).map(|i| 1_000_000 + i).collect();
        ids.push(a);
        ids.push(crit);
        ids.push(a);
        assert_eq!(c.clear_ids(&ids, NOW + 2, false), 1);
        assert!(c.get(crit).is_some(), "critical cleared without flag");
        assert_eq!(c.clear_history_ids(&ids), 1);
        assert!(c.history().is_empty());
    }

    #[test]
    fn restore_scan_bounded_and_snooze_pin_capped() {
        let item = |id: u64| Notification {
            id,
            app_id: "mail".into(),
            app_name: "Mail".into(),
            title: "Hi".into(),
            body: String::new(),
            urgency: Urgency::Normal,
            category: None,
            group_key: None,
            actions: vec![],
            created_unix: NOW,
            expires_unix: None,
            read: false,
            snoozed_until_unix: None,
            source: Source::Local,
            transient: false,
            sound_name: None,
            sound: SoundDecision::Silent("test".into()),
        };
        let mut c = Center::default();
        c.max_items = 2;
        // Scan bound is 4*2+64=72: a valid row past it is
        // dropped rather than processed, junk prefix or not.
        let mut rows: Vec<Notification> = (1..=200).map(item).collect();
        rows[199].title = "past bound".into();
        c.restore(
            rows,
            Vec::new(),
            Vec::new(),
            FocusMode::Off,
            QuietHours::default(),
        );
        assert_eq!(c.items().len(), 2);
        assert!(c.items().iter().all(|n| n.title == "Hi"));
        let id = c.items()[0].id;
        assert!(c.set_snoozed_until(id, Some(i64::MAX)));
        assert_eq!(
            c.get(id).unwrap().snoozed_until_unix,
            Some(MAX_TIMESTAMP_UNIX)
        );
        // Oversized lookup inputs are refused, not scanned.
        assert!(c.permission(&" ".repeat(5000)).is_none());
        assert!(c.search(&" ".repeat(5000)).is_empty());
        assert_eq!(c.search("hi").len(), 2);
        assert_eq!(c.search("HI").len(), 2);
    }

    #[test]
    fn digest_now_clamped() {
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.post(NewNotification::new("mail", "Mail", "Hi", ""), NOW)
            .unwrap();
        assert_eq!(c.digest.len(), 1);
        // Far-future now clamps to the timestamp ceiling:
        // the entry is expired there, so no summary is
        // generated with a wrapped/huge generated_unix.
        assert!(c.take_due_digest(i64::MAX, true).is_none());
        assert_eq!(c.digest_status(i64::MAX).queued, 0);
    }
}

#[cfg(test)]
mod lane4_tests {
    use super::*;

    #[test]
    fn lane4_search_near_match_and_case_unchanged() {
        let mut c = Center::default();
        let body = format!("{}b tail", "a".repeat(500));
        let _ = c.post(
            NewNotification::new("mail", "Mail", "Near match", &body),
            1_800_000_000,
        );
        // KMP path: long near-match prefix, real hit at the end.
        assert_eq!(c.search(&format!("{}b", "a".repeat(60))).len(), 1);
        assert!(c.search(&format!("{}c", "a".repeat(60))).is_empty());
        assert_eq!(c.search("NEAR MATCH").len(), 1);
        assert!(c.search("near  match").is_empty());
    }

    #[test]
    fn chief2341_tick_noops_preserve_state() {
        let mut c = Center::default();
        c.post(
            NewNotification::new("mail", "Mail", "Hi", ""),
            1_800_000_000,
        )
        .unwrap();
        // Nothing expired: items untouched, ids empty.
        assert!(c.expire_due_ids(1_800_000_100).is_empty());
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.items()[0].title, "Hi");
        // Empty digest delivers Empty without side effects.
        assert!(matches!(
            c.deliver_due_digest(1_800_000_100, false),
            DigestOutcome::Empty
        ));
        assert_eq!(c.items().len(), 1);
        // History over a lowered cap still truncates on a
        // no-expiry tick, as the old empty-closed path did.
        let id = c.items()[0].id;
        c.dismiss(id, 1_800_000_200);
        assert_eq!(c.history().len(), 1);
        c.max_history = 1;
        c.post(
            NewNotification::new("mail", "Mail", "Two", ""),
            1_800_000_300,
        )
        .unwrap();
        let id2 = c.items()[0].id;
        c.dismiss(id2, 1_800_000_400);
        assert!(c.history().len() <= 1, "{:?}", c.history().len());
        assert!(c.expire_due_ids(1_800_000_500).is_empty());
        assert!(c.history().len() <= 1);
    }
}

#[cfg(test)]
mod chief0641_tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn post(c: &mut Center, app: &str, title: &str, critical: bool) -> u64 {
        let mut n = NewNotification::new(app, app, title, "");
        if critical {
            n = n.urgency(Urgency::Critical);
        }
        c.post(n, NOW).unwrap().id.unwrap()
    }

    #[test]
    fn chief0641_clear_partition_order_and_critical() {
        let mut c = Center::default();
        post(&mut c, "mail", "A", false);
        post(&mut c, "chat", "B", true);
        post(&mut c, "mail", "C", false);
        post(&mut c, "chat", "D", false);
        // Items are newest-first: D, C, B, A.
        assert_eq!(c.clear_group("mail", NOW + 1), 2);
        let kept: Vec<&str> = c.items().iter().map(|n| n.title.as_str()).collect();
        assert_eq!(kept, ["D", "B"]);
        let hist: Vec<&str> = c.history().iter().map(|h| h.title.as_str()).collect();
        assert_eq!(hist, ["C", "A"]);
        // Critical survives clear_all without the flag.
        assert_eq!(c.clear_all(NOW + 2, false), 1);
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.items()[0].title, "B");
        assert_eq!(c.clear_all(NOW + 3, true), 1);
        assert!(c.items().is_empty());
        // Clearing nothing is a no-op.
        assert_eq!(c.clear_all(NOW + 4, true), 0);
        assert_eq!(c.clear_group("mail", NOW + 4), 0);
    }

    #[test]
    fn chief0641_purge_digest_summaries_batch() {
        let mut c = Center::default();
        let body = "Mail (mail) (2), 1 critical:\n  hi\nChat (chat) (1):\n  yo\nNews (news) (3):\n  see (mail) (9):";
        c.post_reserved(
            NewNotification::new(DIGEST_APP_ID, DIGEST_APP_NAME, "summary", body),
            NOW,
            DIGEST_APP_ID,
        )
        .unwrap();
        // Neither off app is in the summary headers: the
        // indented `(mail)` title mention is not provenance,
        // and `news` alone does not match the batch.
        let off: std::collections::HashSet<String> = ["victim".to_string()].into_iter().collect();
        assert_eq!(c.purge_digest_summaries_for_apps(&off), 0);
        assert_eq!(c.items().len(), 1);
        // One of several off apps in the headers purges it.
        let off: std::collections::HashSet<String> = ["victim".to_string(), "chat".to_string()]
            .into_iter()
            .collect();
        assert_eq!(c.purge_digest_summaries_for_apps(&off), 1);
        assert!(c.items().is_empty());
        // Invalid ids purge nothing.
        let off: std::collections::HashSet<String> =
            ["m\u{200b}ail".to_string()].into_iter().collect();
        assert_eq!(c.purge_digest_summaries_for_apps(&off), 0);
        // Paren-containing id: the batched length-slice check
        // matches the single-app `(id)` marker exactly,
        // including a suffix look-alike that must not purge.
        c.post_reserved(
            NewNotification::new(
                DIGEST_APP_ID,
                DIGEST_APP_NAME,
                "summary",
                "Odd (a(b) (1):\n  hi",
            ),
            NOW,
            DIGEST_APP_ID,
        )
        .unwrap();
        let off: std::collections::HashSet<String> = ["x(b".to_string()].into_iter().collect();
        assert_eq!(c.purge_digest_summaries_for_apps(&off), 0);
        assert_eq!(c.items().len(), 1);
        let off: std::collections::HashSet<String> = ["a(b".to_string()].into_iter().collect();
        assert_eq!(c.purge_digest_summaries_for_apps(&off), 1);
        assert!(c.items().is_empty());
    }
}
