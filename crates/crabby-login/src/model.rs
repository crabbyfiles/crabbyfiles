//! Login / greeter model: users, desktop sessions, masked
//! password/PIN entry, lockout/backoff, power-action planning,
//! language/keyboard selection and accessibility settings.
//!
//! SECURITY BOUNDARY (read before integrating): by default this
//! module does NOT handle, store or verify real passwords or PINs,
//! and it does not log anyone in. [`CredentialEntry`] deliberately
//! tracks only the *length* of what was typed so the preview can
//! draw masked dots; characters are validated for class and
//! discarded at the input boundary. The single exception is the
//! binary's explicit `--greetd` mode: only then does the
//! controller keep typed characters, in a capped [`SecureEntry`]
//! wiped on clear/switch/cancel/submit/drop, relayed as PAM
//! answers to greetd (which owns verification). Authentication
//! otherwise sits behind the shared [`Authenticator`] trait whose
//! only implementations are a fail-closed unavailable stub and a
//! labelled demo stub. Power actions are planned/confirmed here;
//! execution (logind, greetd mode only) lives in the binary. Real
//! login on other platforms belongs to Winlogon credential
//! providers and loginwindow — see `docs/LOGIN_SCREEN.md`.
//!
//! All state machines take `now` (Unix seconds) so lockout timing
//! is deterministic in tests.

// Shared login/lock model (single copy in `crabby-auth`):
// credential entry, lockout, authenticator boundary.
pub use crabby_auth::family_gate::{
    load_family_gate, parse_family_gate, FamilyGate, GateDecision, GateVerdict,
};
/// Historical name for the shared authenticator trait.
pub use crabby_auth::Authenticator as LoginAuthenticator;
pub use crabby_auth::{
    AuthContext, AuthOutcome, Authenticator, CredentialEntry, CredentialKind, DemoAuthenticator,
    LockoutPolicy, LockoutState, UnavailableAuthenticator,
};

// ---------- secret-residue helpers (login8) ----------

/// Best-effort wipe the compiler may not elide.
pub(crate) fn wipe_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: b is a valid, uniquely borrowed byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::hint::black_box(bytes);
}

fn wipe_spare(bytes: &mut Vec<u8>) {
    for slot in bytes.spare_capacity_mut() {
        // SAFETY: slot is valid, uniquely borrowed memory.
        unsafe { std::ptr::write_volatile(slot.as_mut_ptr(), 0) };
    }
    std::hint::black_box(bytes);
}

/// Wipe a `String`'s live bytes and spare capacity in place.
/// The length is unchanged (the bytes become NULs, still valid
/// UTF-8); callers drop or clear the string right after.
pub(crate) fn wipe_string(s: &mut String) {
    // SAFETY: uniquely borrowed; wiping to NUL bytes keeps the
    // buffer valid UTF-8, and no length/capacity invariant is
    // touched.
    let bytes = unsafe { s.as_mut_vec() };
    wipe_bytes(bytes);
    wipe_spare(bytes);
}

/// Wipe only spare capacity: a caller-built string can carry
/// residue past its length (push/pop, truncate) into retention.
fn wipe_spare_string(s: &mut String) {
    // SAFETY: uniquely borrowed; spare bytes are not live UTF-8.
    wipe_spare(unsafe { s.as_mut_vec() });
}

/// Wipe a replaced family gate's retained identity text.
fn wipe_family_gate(gate: &mut FamilyGate) {
    wipe_string(&mut gate.child);
    wipe_string(&mut gate.date);
    if let Some(category) = &mut gate.category {
        wipe_string(category);
    }
    if let Some(app) = &mut gate.app {
        wipe_string(app);
    }
}

/// Cap retained free text (source labels, gate load errors)
/// so a hostile/buggy caller cannot park an unbounded
/// string in the controller. Secret-redacted on a wide
/// scan before the cap (a secret straddling the cap leaks
/// no prefix, and shrinkage cannot pull a second secret
/// in), truncation marked, never silent; the discarded
/// original is wiped, as source labels / gate errors can
/// embed tokens.
fn capped_text(mut text: String, max_chars: usize) -> String {
    let mut out = crate::shell::sanitize_redacted(&text, max_chars);
    wipe_string(&mut text);
    // Spare capacity of the retained copy carries no residue.
    wipe_spare_string(&mut out);
    out
}

/// Owned text that wipes itself on drop and is neither
/// `Clone` nor `Debug`: the entry binding copies the launch
/// target (`Exec=` can embed tokens), so that copy must not
/// be duplicable, loggable, or left in freed heap.
struct WipedString(String);

impl WipedString {
    fn new(text: &str) -> Self {
        Self(text.to_string())
    }
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for WipedString {
    fn drop(&mut self) {
        wipe_string(&mut self.0);
    }
}

// ---------- users ----------

#[derive(Clone, PartialEq, Eq)]
pub struct LoginUser {
    pub username: String,
    pub display_name: String,
    pub uid: u32,
    pub shell: String,
    /// e.g. "Last session: Crabby Shell". Never a credential hint.
    pub hint: String,
    /// True for the labelled sample fallback, false for a real
    /// `/etc/passwd` readout.
    pub sample: bool,
}

/// Debug carries no raw username/display name (and no
/// shell/hint/uid): a log line must not become a record of
/// who was at the greeter, mirroring the DesktopSession
/// Exec/id redaction. Presence and the sample flag are
/// all a log may learn.
impl std::fmt::Debug for LoginUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginUser")
            .field(
                "username",
                &if self.username.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field(
                "display_name",
                &if self.display_name.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("sample", &self.sample)
            .finish_non_exhaustive()
    }
}

/// Readout strings are wiped on drop (login8): shell/hint
/// (and a token-bearing field in a hostile readout) must not
/// sit in freed heap after a refresh replaces the user list.
/// `Clone` still duplicates them while alive — callers that
/// clone a user own that copy until it too is dropped.
impl Drop for LoginUser {
    fn drop(&mut self) {
        wipe_string(&mut self.username);
        wipe_string(&mut self.display_name);
        wipe_string(&mut self.shell);
        wipe_string(&mut self.hint);
    }
}

impl LoginUser {
    pub fn new(
        username: impl Into<String>,
        display_name: impl Into<String>,
        uid: u32,
        shell: impl Into<String>,
        hint: impl Into<String>,
        sample: bool,
    ) -> Self {
        let mut user = Self {
            username: username.into(),
            display_name: display_name.into(),
            uid,
            shell: shell.into(),
            hint: hint.into(),
            sample,
        };
        // Caller-built strings can carry spare-capacity
        // residue into the retained readout row.
        wipe_spare_string(&mut user.username);
        wipe_spare_string(&mut user.display_name);
        wipe_spare_string(&mut user.shell);
        wipe_spare_string(&mut user.hint);
        user
    }

    /// Up-to-two-letter avatar initials drawn in a circle.
    pub fn initials(&self) -> String {
        // A word starting with a format/combining character
        // (bidi override, stray accent) must not yield that
        // invisible mark as the avatar initial.
        let mut bounded: String = self.display_name.chars().take(256).collect();
        let mut cleaned: String = bounded
            .split_whitespace()
            .map(|word| {
                word.trim_start_matches(|c: char| {
                    c.is_control()
                        || crabby_auth::is_format_spoof(c)
                        || ('\u{300}'..='\u{36f}').contains(&c)
                })
            })
            .filter(|w| !w.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        // Username bounded like the display name: a hand-built
        // megabyte username must not be scanned whole for two
        // initials.
        let mut bounded_username: String = self.username.chars().take(256).collect();
        let initials = crabby_auth::initials_for(&cleaned, &bounded_username);
        wipe_string(&mut bounded);
        wipe_string(&mut cleaned);
        wipe_string(&mut bounded_username);
        initials
    }
}

/// Labelled sample users, used only when the real readout finds no
/// login users (or in `--demo` / screenshot QA). Always labelled
/// as sample in the window; never presented as real accounts.
pub fn sample_users() -> Vec<LoginUser> {
    vec![
        LoginUser::new(
            "roshan",
            "Roshan Kumar Singh",
            1000,
            "/bin/bash",
            "Last session: Crabby Shell",
            true,
        ),
        LoginUser::new(
            "family",
            "Family",
            1001,
            "/bin/bash",
            "Last session: Crabby Shell",
            true,
        ),
        LoginUser::new(
            "guest",
            "Guest",
            1002,
            "/bin/bash",
            "Temporary session",
            true,
        ),
    ]
}

// ---------- desktop sessions ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    Wayland,
    X11,
    /// Sample/fallback entry with no real desktop file behind it.
    Sample,
}

impl SessionKind {
    pub fn label(self) -> &'static str {
        match self {
            SessionKind::Wayland => "Wayland",
            SessionKind::X11 => "X11",
            SessionKind::Sample => "Sample",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DesktopSession {
    /// Desktop-file id (file stem), e.g. `crabby-shell`.
    pub id: String,
    pub name: String,
    pub kind: SessionKind,
    /// `Exec=` line from the desktop file. Parsed to argv (never
    /// a shell) and handed to greetd `start_session` only in
    /// `--greetd` mode after PAM success; never executed here.
    pub exec: String,
    /// Source path of the desktop file, or "sample" for fallback.
    pub source: String,
}

/// Debug never carries the raw session id/name or the
/// `Exec=` line: the id is an identity, the name is
/// readout text that can embed secrets, and `Exec=` can
/// embed arguments/tokens. Presence, kind only.
impl std::fmt::Debug for DesktopSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopSession")
            .field("id", &if self.id.is_empty() { "" } else { "<redacted>" })
            .field(
                "name",
                &if self.name.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("kind", &self.kind)
            .field("exec", &"<redacted>")
            .field("source", &"<redacted>")
            .finish()
    }
}

/// `Exec=`/source are wiped on drop (login8), like
/// `LoginUser`: an `Exec=` line can embed arguments/tokens
/// and must not outlive the session list in freed heap.
/// `Clone` still duplicates them while alive.
impl Drop for DesktopSession {
    fn drop(&mut self) {
        wipe_string(&mut self.id);
        wipe_string(&mut self.name);
        wipe_string(&mut self.exec);
        wipe_string(&mut self.source);
    }
}

impl DesktopSession {
    pub fn sample(id: &str, name: &str, kind: SessionKind) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            kind,
            exec: String::new(),
            source: "sample".into(),
        }
    }
    pub fn is_sample(&self) -> bool {
        self.source == "sample"
    }
}

/// Labelled sample sessions for when no XDG session files exist
/// on the machine (or in `--demo`).
pub fn sample_sessions() -> Vec<DesktopSession> {
    vec![
        DesktopSession::sample("crabby-shell", "Crabby Shell", SessionKind::Wayland),
        DesktopSession::sample("crabby-shell-x11", "Crabby Shell (X11)", SessionKind::X11),
        DesktopSession::sample("recovery", "Recovery Console", SessionKind::Sample),
    ]
}

// ---------- power menu: plan + confirm, never execute ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerAction {
    Sleep,
    Restart,
    ShutDown,
}

impl PowerAction {
    pub fn label(self) -> &'static str {
        match self {
            PowerAction::Sleep => "Sleep",
            PowerAction::Restart => "Restart",
            PowerAction::ShutDown => "Shut down",
        }
    }
    pub fn confirm_label(self) -> &'static str {
        match self {
            PowerAction::Sleep => "Sleep now",
            PowerAction::Restart => "Restart now",
            PowerAction::ShutDown => "Shut down now",
        }
    }
    /// What a production greeter would ask the OS to do (logind /
    /// Winlogon / loginwindow). Shown as a plan; never run here.
    pub fn plan(self) -> &'static str {
        match self {
            PowerAction::Sleep => {
                "Ask logind to suspend (org.freedesktop.login1.Manager.Suspend); \
                 on Windows/macOS the equivalent OS power call. Not executed in this preview."
            }
            PowerAction::Restart => {
                "Ask logind to reboot (org.freedesktop.login1.Manager.Reboot), \
                 honouring inhibitor locks. Not executed in this preview."
            }
            PowerAction::ShutDown => {
                "Ask logind to power off (org.freedesktop.login1.Manager.PowerOff), \
                 honouring inhibitor locks. Not executed in this preview."
            }
        }
    }
    /// logind Manager method for this action (greetd mode).
    pub fn logind_method(self) -> &'static str {
        match self {
            PowerAction::Sleep => "Suspend",
            PowerAction::Restart => "Reboot",
            PowerAction::ShutDown => "PowerOff",
        }
    }
    pub fn destructive(self) -> bool {
        matches!(self, PowerAction::Restart | PowerAction::ShutDown)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerPhase {
    Idle,
    /// Awaiting explicit confirmation in an opaque dialog.
    Confirming(PowerAction),
    /// Confirmed, but deliberately not executed (preview).
    PlannedNotExecuted(PowerAction),
}

/// Power menu state machine. Confirmation produces a *plan*;
/// the binary executes it via logind only in `--greetd` mode,
/// and only records the plan in preview/demo.
/// Seconds a power confirmation stays valid. A stale dialog
/// must not be confirmable minutes later by a stray Enter.
pub const POWER_CONFIRM_TIMEOUT_SECS: i64 = 30;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerMenu {
    pub phase: PowerPhase,
    /// Other users with live sessions; a real greeter warns (or
    /// requires auth) before restart/shutdown in that case.
    pub other_sessions: u32,
    /// Deadline for the pending confirmation, when requested
    /// via `request_at`. `None` = no deadline recorded (legacy
    /// `request` path).
    pub confirm_deadline_unix: Option<i64>,
    /// `other_sessions` as presented when confirmation was
    /// requested (login5): if more sessions appear before
    /// confirm, the warning the user saw is stale and the
    /// confirmation expires instead of planning blind.
    pub other_sessions_at_request: Option<u32>,
}

impl Default for PowerMenu {
    fn default() -> Self {
        Self {
            phase: PowerPhase::Idle,
            other_sessions: 0,
            confirm_deadline_unix: None,
            other_sessions_at_request: None,
        }
    }
}

impl PowerMenu {
    /// Legacy clock-less request. It records a confirming
    /// phase with no deadline, which can never be confirmed
    /// (`confirm`/`confirm_at` fail closed, it is not
    /// pending, not modal and carries no warning): freshness
    /// cannot be proven without a clock. Callers with a
    /// clock use `request_at`. A re-request while a
    /// confirmation is already up is ignored, so a stray
    /// second request cannot switch the pending action.
    pub fn request(&mut self, action: PowerAction) {
        if matches!(
            self.phase,
            PowerPhase::Confirming(_) | PowerPhase::PlannedNotExecuted(_)
        ) {
            return;
        }
        self.phase = PowerPhase::Confirming(action);
        self.confirm_deadline_unix = None;
        self.other_sessions_at_request = Some(self.other_sessions);
    }
    /// Request with a confirmation deadline: confirming after
    /// `now_unix + POWER_CONFIRM_TIMEOUT_SECS` is refused and
    /// the dialog resets to idle instead of planning.
    /// Re-requesting while a live (unexpired) confirmation is
    /// pending is ignored: it must neither switch the action
    /// nor extend the deadline. An expired or deadline-less
    /// confirmation may be replaced, so a dead dialog cannot
    /// trap the menu.
    pub fn request_at(&mut self, action: PowerAction, now_unix: i64) {
        // Only a live, still-accurately-presented dialog is
        // protected from replacement (login7): expired,
        // deadline-less and other-sessions-invalidated
        // confirmations are dead and must not trap the menu.
        if self.confirmation_pending(now_unix) {
            return;
        }
        // A confirmed-but-unconsumed plan must not be
        // silently overwritten by a fresh request (login5);
        // the caller consumes/cancels it first.
        if matches!(self.phase, PowerPhase::PlannedNotExecuted(_)) {
            return;
        }
        self.phase = PowerPhase::Confirming(action);
        self.other_sessions_at_request = Some(self.other_sessions);
        // Overflow must not saturate into a never-expiring
        // confirmation: an unrepresentable deadline is
        // already expired (proof19).
        self.confirm_deadline_unix = Some(
            now_unix
                .checked_add(POWER_CONFIRM_TIMEOUT_SECS)
                .unwrap_or(i64::MIN),
        );
    }
    pub fn cancel(&mut self) {
        self.phase = PowerPhase::Idle;
        self.confirm_deadline_unix = None;
        self.other_sessions_at_request = None;
    }
    /// True when a pending confirmation cannot be confirmed
    /// at `now_unix`: past its deadline, before its request
    /// time, or deadline-less (a legacy/forged request can
    /// never prove freshness, so it is dead on arrival).
    pub fn confirmation_expired(&self, now_unix: i64) -> bool {
        matches!(self.phase, PowerPhase::Confirming(_))
            && self
                .confirm_deadline_unix
                .map(|deadline| {
                    // Confirming before the request time
                    // (clock stepped back) cannot prove
                    // freshness either (proof19).
                    now_unix > deadline
                        || now_unix < deadline.saturating_sub(POWER_CONFIRM_TIMEOUT_SECS)
                })
                .unwrap_or(true)
    }
    /// True while a confirmation is still pending at
    /// `now_unix`: confirming, deadline-bearing and not
    /// expired. A deadline-less or expired confirmation is
    /// not confirmable, so snapshot/diagnostics/tree must
    /// not report it as pending or modal (proof17).
    pub(crate) fn confirmation_pending(&self, now_unix: i64) -> bool {
        matches!(self.phase, PowerPhase::Confirming(_))
            && !self.confirmation_expired(now_unix)
            && self
                .other_sessions_at_request
                .is_some_and(|seen| self.other_sessions <= seen)
    }
    /// Confirm, honouring the deadline from `request_at`. An
    /// expired confirmation resets to idle and plans nothing.
    pub fn confirm_at(&mut self, now_unix: i64) -> Option<&'static str> {
        // A deadline-less (legacy/forged) confirmation cannot
        // prove freshness against a clock (proof14).
        if matches!(self.phase, PowerPhase::Confirming(_)) && self.confirm_deadline_unix.is_none() {
            self.cancel();
            return None;
        }
        if self.confirmation_expired(now_unix) {
            self.cancel();
            return None;
        }
        // Sessions that appeared after the dialog was
        // presented were never warned about (login5).
        if matches!(self.phase, PowerPhase::Confirming(_))
            && self
                .other_sessions_at_request
                .map(|seen| self.other_sessions > seen)
                .unwrap_or(true)
        {
            self.cancel();
            return None;
        }
        match self.phase {
            PowerPhase::Confirming(action) => {
                self.phase = PowerPhase::PlannedNotExecuted(action);
                self.confirm_deadline_unix = None;
                self.other_sessions_at_request = None;
                Some(action.plan())
            }
            _ => None,
        }
    }
    /// Clock-less confirm: always refuses a pending
    /// confirmation (fail closed). A deadline-bearing
    /// request (`request_at`) cannot be confirmed here —
    /// this path has no clock, so it cannot prove the
    /// confirmation is still fresh — and a deadline-less
    /// legacy request can never prove freshness at all.
    /// The deadline-bearing dialog is left pending for
    /// `confirm_at`; the dead deadline-less one is reset
    /// to idle. Callers with a clock use `confirm_at`.
    pub fn confirm(&mut self) -> Option<&'static str> {
        if matches!(self.phase, PowerPhase::Confirming(_)) && self.confirm_deadline_unix.is_none() {
            self.cancel();
        }
        None
    }
    /// Other-sessions warning for the pending confirmation
    /// at `now_unix`: only while it is live (deadline-bearing
    /// and unexpired). An expired or deadline-less dialog
    /// warns about nothing, because it cannot be confirmed.
    pub fn warning_at(&self, now_unix: i64) -> Option<String> {
        match self.phase {
            PowerPhase::Confirming(a)
                if a.destructive()
                    && self.other_sessions > 0
                    && self.confirmation_pending(now_unix) =>
            {
                Some(format!(
                    "{} other user session(s) are signed in. A real greeter would warn \
                     and may require authentication first.",
                    self.other_sessions
                ))
            }
            _ => None,
        }
    }
    /// Clock-less warning for renderers without a timestamp
    /// at hand: a deadline-less (dead) confirmation never
    /// warns. A deadline-bearing one may already be expired
    /// — this path cannot tell — so callers with a clock
    /// must prefer `warning_at`.
    pub fn warning(&self) -> Option<String> {
        if self.confirm_deadline_unix.is_none()
            || self
                .other_sessions_at_request
                .is_none_or(|seen| self.other_sessions > seen)
        {
            return None;
        }
        match self.phase {
            PowerPhase::Confirming(a) if a.destructive() && self.other_sessions > 0 => {
                Some(format!(
                    "{} other user session(s) are signed in. A real greeter would warn \
                     and may require authentication first.",
                    self.other_sessions
                ))
            }
            _ => None,
        }
    }
}

// ---------- language / keyboard picker (model only) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocaleOption {
    pub code: &'static str,
    pub name: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyboardLayout {
    pub code: &'static str,
    pub name: &'static str,
}

pub const LOCALES: &[LocaleOption] = &[
    LocaleOption {
        code: "en_US.UTF-8",
        name: "English (US)",
    },
    LocaleOption {
        code: "en_GB.UTF-8",
        name: "English (UK)",
    },
    LocaleOption {
        code: "es_ES.UTF-8",
        name: "Espanol",
    },
    LocaleOption {
        code: "fr_FR.UTF-8",
        name: "Francais",
    },
    LocaleOption {
        code: "de_DE.UTF-8",
        name: "Deutsch",
    },
    LocaleOption {
        code: "hi_IN.UTF-8",
        name: "Hindi",
    },
];

pub const KEYBOARDS: &[KeyboardLayout] = &[
    KeyboardLayout {
        code: "us",
        name: "English (US)",
    },
    KeyboardLayout {
        code: "us-intl",
        name: "English (US, intl.)",
    },
    KeyboardLayout {
        code: "gb",
        name: "English (UK)",
    },
    KeyboardLayout {
        code: "de",
        name: "German",
    },
    KeyboardLayout {
        code: "fr",
        name: "French",
    },
    KeyboardLayout {
        code: "es",
        name: "Spanish",
    },
];

/// Language + keyboard selection model. Selecting here changes
/// only the model (and the labels on screen); applying a layout
/// to the greeter session is compositor/OS work (xkbcommon
/// keymap, `localectl`, per-user AccountsService `Language` /
/// `X11Layout`) and is not done in this preview.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalePicker {
    pub locale: usize,
    pub keyboard: usize,
}

impl Default for LocalePicker {
    fn default() -> Self {
        Self {
            locale: 0,
            keyboard: 0,
        }
    }
}

impl LocalePicker {
    pub fn cycle_locale(&mut self, forward: bool) {
        self.locale = cycle(self.locale, LOCALES.len(), forward);
    }
    pub fn cycle_keyboard(&mut self, forward: bool) {
        self.keyboard = cycle(self.keyboard, KEYBOARDS.len(), forward);
    }
    pub fn locale(&self) -> &'static LocaleOption {
        // Forged index falls back to default, never clamps to
        // a real unrelated locale (proof14).
        LOCALES.get(self.locale).unwrap_or(&LOCALES[0])
    }
    pub fn keyboard(&self) -> &'static KeyboardLayout {
        KEYBOARDS.get(self.keyboard).unwrap_or(&KEYBOARDS[0])
    }
    /// Match a `LANG`-style value to a known locale, if present.
    /// Accepts `de_DE.UTF-8`, `de_DE`, `de_DE@euro` and a bare
    /// language (`de`); empty, `C`/`POSIX` and unknown values
    /// keep the default. Matching is on whole components, so a
    /// hostile or truncated value like `e` or `en_G` cannot
    /// prefix-match its way to a locale.
    pub fn from_lang(lang: &str) -> Self {
        let mut p = Self::default();
        // Exact LANG grammar, no trim-repair: a padded,
        // format-spoofed or junk-suffixed value is not a
        // locale anyone configured. Shape:
        //   C | POSIX | lang[_territory][.encoding][@modifier]
        // with lowercase language, uppercase territory,
        // encoding of ASCII alphanumerics/'-'/'_' and a
        // lowercase modifier.
        if lang.is_empty()
            || lang.len() > 64
            || lang.chars().any(|c| c.is_control() || c.is_whitespace())
            || lang.chars().any(crabby_auth::is_format_spoof)
        {
            return p;
        }
        if matches!(lang, "C" | "POSIX" | "C.UTF-8" | "C.utf8") {
            return p;
        }
        let (rest, modifier) = match lang.split_once('@') {
            Some((rest, modifier)) => (rest, Some(modifier)),
            None => (lang, None),
        };
        if let Some(m) = modifier {
            // Only the modifier locale writers emit here
            // (proof14): `de@anything` is not a selection.
            if m != "euro" {
                return p;
            }
        }
        let (base, encoding) = match rest.split_once('.') {
            Some((base, encoding)) => (base, Some(encoding)),
            None => (rest, None),
        };
        if let Some(e) = encoding {
            // Canonical UTF-8 spellings only (proof14).
            if !matches!(e, "UTF-8" | "utf8" | "UTF8") {
                return p;
            }
        }
        let language_ok =
            |l: &str| (2..=3).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_lowercase());
        let base_ok = match base.split_once('_') {
            Some((language, territory)) => {
                language_ok(language)
                    && ((territory.len() == 2
                        && territory.bytes().all(|b| b.is_ascii_uppercase()))
                        // UN M.49 numeric territories (login7):
                        // es_419 is Latin-American Spanish, not
                        // a junk suffix to fall back to US.
                        || (territory.len() == 3
                            && territory.bytes().all(|b| b.is_ascii_digit())))
            }
            None => language_ok(base),
        };
        if !base_ok {
            return p;
        }
        if let Some(i) = LOCALES.iter().position(|l| l.code == lang) {
            p.locale = i;
            p.keyboard = keyboard_for_locale_code(LOCALES[i].code);
            return p;
        }
        // Full language_territory match on a component boundary.
        if let Some(i) = LOCALES.iter().position(|l| {
            l.code
                .split('.')
                .next()
                .map(|code_base| code_base == base)
                .unwrap_or(false)
        }) {
            p.locale = i;
            p.keyboard = keyboard_for_locale_code(LOCALES[i].code);
            return p;
        }
        // Unknown territory falls back to language (login6):
        // de_AT/es_MX/fr_CA are German/Spanish/French, not US.
        {
            let language = base.split('_').next().unwrap_or(base);
            if let Some(i) = LOCALES
                .iter()
                .position(|l| l.code.split('_').next() == Some(language))
            {
                p.locale = i;
                p.keyboard = keyboard_for_locale_code(LOCALES[i].code);
                return p;
            }
        }
        if !base.contains('_') {
            if let Some(i) = LOCALES
                .iter()
                .position(|l| l.code.split('_').next() == Some(base))
            {
                p.locale = i;
                p.keyboard = keyboard_for_locale_code(LOCALES[i].code);
            }
        }
        p
    }
}

/// Keyboard matching a locale's language/territory where the
/// picker has one; otherwise the default. A German locale
/// over a US keyboard model makes password entry fail toward
/// lockout (login4).
fn keyboard_for_locale_code(code: &str) -> usize {
    let want = match code.split(['_', '.']).next().unwrap_or("") {
        "de" => "de",
        "fr" => "fr",
        "es" => "es",
        "en" if code.starts_with("en_GB") => "gb",
        _ => return 0,
    };
    KEYBOARDS.iter().position(|k| k.code == want).unwrap_or(0)
}

fn cycle(i: usize, len: usize, forward: bool) -> usize {
    if len == 0 {
        return 0;
    }
    // A forged/out-of-range index falls back to the default
    // (as locale()/keyboard() do, proof14) and steps from
    // there (proof16): modulo would silently adopt it as an
    // unrelated real selection.
    let i = if i >= len { 0 } else { i };
    if forward {
        (i + 1) % len
    } else {
        (i + len - 1) % len
    }
}

// ---------- accessibility ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessibilitySettings {
    pub large_text: bool,
    pub high_contrast: bool,
    pub reduce_motion: bool,
    pub announcements: bool,
    pub screen_reader: bool,
    pub on_screen_keyboard: bool,
    pub magnifier: bool,
}

impl Default for AccessibilitySettings {
    fn default() -> Self {
        Self {
            large_text: false,
            high_contrast: false,
            reduce_motion: false,
            announcements: true,
            screen_reader: false,
            on_screen_keyboard: false,
            magnifier: false,
        }
    }
}

impl AccessibilitySettings {
    pub fn text_scale(&self) -> f32 {
        if self.large_text {
            1.25
        } else {
            1.0
        }
    }
    /// Count of active options, for the agent snapshot (no detail).
    pub fn active_count(&self) -> u32 {
        [
            self.large_text,
            self.high_contrast,
            self.reduce_motion,
            self.announcements,
            self.screen_reader,
            self.on_screen_keyboard,
            self.magnifier,
        ]
        .iter()
        .filter(|b| **b)
        .count() as u32
    }
}

// ---------- secure entry (greetd mode only) ----------

/// Capped answer buffer used ONLY in `--greetd` mode, where typed
/// characters must reach greetd as PAM answers. In every other
/// mode the controller never constructs one. Wiped on clear,
/// backspace (spare capacity included), kind switch, user/session
/// switch, cancel, submit and drop. No `Clone`/`Display`,
/// redacted `Debug`. Not `mlock`ed — an honest limit.
/// Kind-locked (login8): the first accepted character fixes
/// the credential kind until the buffer empties, so a PIN
/// typed into this buffer can never be extended/submitted
/// as a password (or vice versa) through direct access.
pub struct SecureEntry {
    bytes: Vec<u8>,
    chars: usize,
    kind: Option<CredentialKind>,
}

impl SecureEntry {
    pub fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(128 * 4), // preallocated to max credential: no realloc leaving unwiped prefix
            chars: 0,
            kind: None,
        }
    }
    pub fn char_len(&self) -> usize {
        self.chars
    }
    pub fn is_empty(&self) -> bool {
        self.chars == 0
    }
    /// Kind the sitting entry was typed as, `None` while empty.
    pub fn kind(&self) -> Option<CredentialKind> {
        self.kind
    }
    pub fn push(&mut self, kind: CredentialKind, c: char) -> bool {
        let ok = match kind {
            CredentialKind::Pin => c.is_ascii_digit(),
            // Near-parity with CredentialEntry/SecretAnswer:
            // the secure buffer is deliberately a little
            // stricter than the length mirror (extra tag /
            // musical-notation ranges below), so a character
            // typeable in preview can be refused here — the
            // entry_push caller surfaces that refusal rather
            // than silently dropping it. The shared
            // crabby_auth::is_format_spoof set is a superset
            // of proof16's invisible-char list (soft hyphen,
            // ALM, MVS, variation selectors, CGJ, Khmer
            // inherent, tags), so this keeps both contracts.
            CredentialKind::Password => {
                !c.is_control()
                    && !crabby_auth::is_format_spoof(c)
                    // Tag chars past the shared set's U+E007F end
                    // (proof23 explicit list) stay refused too,
                    // as do the Khitan filler and musical null
                    // notehead (login8): invisible in a masked
                    // field, so never part of a typed secret.
                    && !matches!(
                        c,
                        '\u{1d17b}'..='\u{1d182}'
                            | '\u{e0080}'..='\u{e00ff}'
                            | '\u{16fe4}'
                            | '\u{1d159}'
                    )
            }
        };
        // Kind lock (login8): a non-empty buffer only accepts
        // more of the kind it was started as.
        if !ok || self.chars >= kind.max_len() || self.kind.is_some_and(|k| k != kind) {
            return false;
        }
        let mut buf = [0u8; 4];
        self.bytes
            .extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        // Volatile wipe: a plain assignment is a dead store
        // the compiler may elide, leaving the character in
        // the stack slot.
        wipe_bytes(&mut buf);
        self.chars += 1;
        self.kind = Some(kind);
        true
    }
    pub fn backspace(&mut self) -> bool {
        if self.chars == 0 {
            return false;
        }
        while let Some(b) = self.bytes.pop() {
            if b & 0xC0 != 0x80 {
                break;
            }
        }
        wipe_spare(&mut self.bytes);
        self.chars -= 1;
        if self.chars == 0 {
            self.kind = None;
        }
        true
    }
    pub fn clear(&mut self) {
        wipe_bytes(&mut self.bytes);
        self.bytes.clear();
        wipe_spare(&mut self.bytes);
        self.chars = 0;
        self.kind = None;
    }
    /// The answer text, for a *visible* PAM prompt only (the UI
    /// shows what was typed, by definition of that prompt kind)
    /// and for handing the answer to greetd. Callers must not
    /// retain it beyond the prompt.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }
    /// Take the answer out (visible prompt), wiping the buffer.
    pub fn take_string(&mut self) -> String {
        let out = self.as_str().to_string();
        self.clear();
        out
    }
    #[cfg(test)]
    pub(crate) fn spare_is_zeroed(&self) -> bool {
        let spare = self.bytes.capacity() - self.bytes.len();
        // SAFETY: spare capacity is allocated and uniquely owned.
        let slice =
            unsafe { std::slice::from_raw_parts(self.bytes.as_ptr().add(self.bytes.len()), spare) };
        slice.iter().all(|b| *b == 0)
    }
}

impl Default for SecureEntry {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SecureEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecureEntry(<redacted>)")
    }
}

impl Drop for SecureEntry {
    fn drop(&mut self) {
        wipe_bytes(&mut self.bytes);
        wipe_spare(&mut self.bytes);
    }
}

// ---------- greeter controller ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GreeterPhase {
    /// Waiting for a credential.
    Greeter,
    /// Only reachable through the demo stub. No session started.
    SignedInDemo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitResult {
    AcceptedDemo,
    Rejected {
        failures: u32,
        lockout_secs: i64,
    },
    BackendUnavailable,
    LockedOut {
        remaining_secs: i64,
    },
    EntryTooShort,
    NoUserSelected,
    /// No desktop session to sign into: a greeter
    /// configuration fault, not a wrong credential. The
    /// authenticator is not consulted and no lockout penalty
    /// is recorded.
    NoSessionSelected,
    /// Demo flow already signed in; submit again is refused
    /// rather than re-running the authenticator.
    AlreadySignedInDemo,
    /// Family limits refuse this user right now (fresh block,
    /// or a stale blocking verdict failing closed). The
    /// authenticator was not consulted and no lockout penalty
    /// was recorded.
    FamilyBlocked {
        reason: &'static str,
    },
    /// Corrupt/duplicate identity in the readout (login5):
    /// distinct from a backend outage, which this was
    /// previously folded into.
    InvalidIdentity,
    /// Entry was typed for a different user/session/kind
    /// and was wiped, never submitted (login5).
    EntryBindingMismatch,
}

// ---------- entry feedback (wrong attempt / caps / shake) ----------

/// What the credential field should communicate right now.
/// Derived purely from the per-user lockout counters, so the
/// UI, the announcement line and tests all agree. This is
/// feedback about a preview entry only: nothing here verifies
/// a real credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryFeedback {
    /// No recent failure for the selected user.
    Ready,
    /// The last entry was rejected. `attempts_before_lockout`
    /// counts further failures before throttling starts (0
    /// once the free allowance is used up).
    WrongEntry {
        failures: u32,
        attempts_before_lockout: u32,
    },
    /// Throttled: entry is refused until the countdown ends.
    LockedOut { remaining_secs: i64 },
}

/// Credential-shake duration: the shared
/// `motion.duration.slow` token (320ms) plus a 40ms
/// offset — exactly the previous 360ms literal, so the
/// animation is unchanged; the offset keeps the
/// three-half-cycle shake readable instead of snapping
/// it to the nearest token.
pub const SHAKE_DURATION_MS: u64 = ui::motion::DURATION_SLOW.as_millis() as u64 + 40;

/// Horizontal shake offset (px) for the credential field
/// `elapsed_ms` after a rejected entry: a short decaying
/// oscillation, exactly 0 when reduced motion is on or the
/// animation has finished. Pure and deterministic for tests
/// and frozen-frame screenshots.
pub fn shake_offset_ms(elapsed_ms: u64, reduce_motion: bool) -> f32 {
    if reduce_motion || elapsed_ms >= SHAKE_DURATION_MS {
        return 0.0;
    }
    let t = elapsed_ms as f32 / SHAKE_DURATION_MS as f32;
    let decay = 1.0 - t;
    // Three half-cycles across the animation.
    (t * std::f32::consts::PI * 6.0).sin() * 9.0 * decay * decay
}

/// Caps-Lock hint text, shown only when it can actually bite:
/// password entry with Caps Lock on. PIN entry is digits, so
/// Caps Lock is irrelevant there and no hint is shown. The
/// preview cannot read the real Caps Lock state on every
/// platform, so the UI toggles this as a labelled simulation.
pub fn caps_lock_hint(caps_lock_on: bool, kind: CredentialKind) -> Option<&'static str> {
    if caps_lock_on && kind == CredentialKind::Password {
        Some("Caps Lock is on")
    } else {
        None
    }
}

/// A username / session id that may be signed into: non-empty,
/// already trimmed, bounded, and free of whitespace, control
/// and format-spoof characters (bidi overrides, zero-width,
/// tag characters and the rest of `crabby_auth::is_format_spoof`).
/// Anything else is a corrupt/hostile readout identity and
/// sign-in against it is refused, never repaired by trimming.
pub(crate) fn valid_identity(id: &str) -> bool {
    // Explicit charset, not just "no whitespace/control": an
    // identity is used downstream as a path component (session
    // id), an argv element and a colon-delimited field, so
    // `/`, `\\`, `:` and leading `-`/`.` (option/traversal
    // shapes) are refused, as is any `..` run. Ordinary
    // usernames (incl. `user@domain`, Samba `name$`) and
    // desktop-file stems (`org.gnome.Shell`) still pass.
    // Shape rules (login8): the first character is
    // alphanumeric/`_` (a leading `+` is the passwd NIS
    // netgroup shape, `@`/`$` lead nothing real), the last
    // is alphanumeric/`_`/`$` (trailing `-`/`+`/`@`/`.` is
    // punctuation junk, not an identity), `@` appears at
    // most once, and `$` only as the single final character.
    // Length first: chars().last() on a megabyte id walks it
    // whole just to reject it for length afterwards.
    if id.is_empty() || id.len() > 256 {
        return false;
    }
    let first_ok = id
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    let last_ok = id
        .chars()
        .last()
        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'));
    first_ok
        && last_ok
        && !id.contains("..")
        && id.bytes().filter(|b| *b == b'@').count() <= 1
        && id
            .bytes()
            .enumerate()
            .all(|(i, b)| b != b'$' || i + 1 == id.len())
        && id
            .chars()
            // ASCII only (login5): discovery is ASCII, and a
            // Unicode-homoglyph identity in a bypassing
            // readout must not pass secure-target checks.
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '@' | '$'))
}

/// A user the model will accept a credential for, mirroring
/// discovery's readout filter so a readout that bypasses
/// discovery cannot offer a system account: human uid range,
/// not the reserved `root` name at any uid, and a login shell
/// whose basename is not a no-login shell. Sample users are
/// judged by the caller (preview may type for them).
pub(crate) fn signin_eligible_user(u: &LoginUser) -> bool {
    if !(1000..=60000).contains(&u.uid) || u.username == "root" {
        return false;
    }
    // Exact shell, no trimming, judged by discovery's
    // validator (login5): `/bin/false/evil`, `/usr/bin/env`,
    // `git-shell`, bare `bash` and `/bin/bash -c evil` all
    // passed the old basename denylist.
    crate::discover::is_login_shell(&u.shell)
}

/// What a typed entry is bound to: the (username, session id,
/// credential kind) current when its first character was
/// typed through `entry_push`. The controller fields are
/// public (the binary drives them directly), so selection can
/// change without `select_user`/`select_session`; the binding
/// is what stops a credential typed for one target being
/// submitted to another. A mismatch clears/refuses the entry.
/// No `Clone`/`Debug` (login8): the binding copies the
/// launch target, and `Exec=` can embed tokens — that copy
/// must not be duplicable or loggable, and it wipes itself
/// on drop via `WipedString`.
struct EntryBinding {
    username: WipedString,
    uid: u32,
    session_id: Option<WipedString>,
    /// The actual launch target, not just its id: a readout
    /// refresh (or public-field write) that swaps `Exec=`,
    /// source or kind under a constant session id must not
    /// inherit a credential typed for the old target.
    session_exec: Option<WipedString>,
    session_source: Option<WipedString>,
    session_kind: Option<SessionKind>,
    kind: CredentialKind,
}

/// A real timezone offset (minutes east of UTC), or `None`
/// when out of range and therefore refused.
fn valid_family_offset(offset_min: i32) -> Option<i32> {
    (-12 * 60..=14 * 60)
        .contains(&offset_min)
        .then_some(offset_min)
}

/// Owns users, sessions, selection, masked entry and per-user
/// lockout counters. Switching user or session clears the entry;
/// per-user lockout survives switching within the process.
pub struct GreeterController {
    pub users: Vec<LoginUser>,
    pub sessions: Vec<DesktopSession>,
    pub selected_user: usize,
    pub selected_session: usize,
    pub entry: CredentialEntry,
    /// Present only in `--greetd` mode; `entry` is the
    /// length-only mirror the UI draws.
    secure_entry: Option<SecureEntry>,
    /// Target the current entry was typed for (see
    /// `EntryBinding`); `None` while the entry is empty or
    /// was filled by direct `entry` pushes (demo seeding).
    entry_binding: Option<EntryBinding>,
    pub policy: LockoutPolicy,
    pub phase: GreeterPhase,
    lockouts: Vec<(String, LockoutState)>,
    pub announcement: String,
    /// Where the user list came from, shown honestly in the UI.
    pub users_source: String,
    pub sessions_source: String,
    /// Family-limits verdict consulted before an attempt, when
    /// the binary loaded one (`CRABBY_FAMILY_GATE_FILE`). `None`
    /// = no gate; behaviour is then exactly as before.
    family_gate: Option<FamilyGate>,
    /// Why an explicitly configured gate file failed to load.
    /// Present = fail closed (corrupt-state block), never
    /// silently "no gate": the file was configured on purpose.
    family_gate_error: Option<String>,
    /// Local offset (minutes east of UTC) used to turn `now`
    /// into the civil date/hour the gate is keyed by. `None`
    /// = an out-of-range offset was configured and refused
    /// (never clamped into a different civil day); verdicts
    /// then fail closed while a gate/error is installed.
    family_offset_min: Option<i32>,
}

/// Dropping the controller wipes what it retains (login8):
/// the secure entry and entry binding wipe themselves, the
/// readout rows wipe themselves, and the free-text fields
/// (announcement, source labels, gate load error, lockout
/// keys) are wiped here. No `Clone`/`Debug` is derived for
/// the controller, so none of this is duplicable/loggable
/// through the model.
impl Drop for GreeterController {
    fn drop(&mut self) {
        self.entry_clear();
        wipe_string(&mut self.announcement);
        wipe_string(&mut self.users_source);
        wipe_string(&mut self.sessions_source);
        if let Some(error) = &mut self.family_gate_error {
            wipe_string(error);
        }
        if let Some(gate) = &mut self.family_gate {
            wipe_family_gate(gate);
        }
        for (username, _) in &mut self.lockouts {
            wipe_string(username);
        }
    }
}

impl GreeterController {
    pub fn new(
        users: Vec<LoginUser>,
        sessions: Vec<DesktopSession>,
        users_source: String,
        sessions_source: String,
    ) -> Self {
        Self {
            users,
            sessions,
            selected_user: 0,
            selected_session: 0,
            entry: CredentialEntry::new(CredentialKind::Password),
            secure_entry: None,
            entry_binding: None,
            policy: LockoutPolicy::default(),
            phase: GreeterPhase::Greeter,
            lockouts: Vec::new(),
            announcement: "Sign in. Choose a user and enter your password.".into(),
            // Source labels are display text, capped on entry
            // (login8); direct assignment to the public
            // fields afterwards remains the caller's bound.
            users_source: capped_text(users_source, 256),
            sessions_source: capped_text(sessions_source, 256),
            family_gate: None,
            family_gate_error: None,
            family_offset_min: Some(0),
        }
    }

    /// Enable the secure buffer (`--greetd` mode only).
    /// Any existing entry is wiped first.
    pub fn enable_secure_entry(&mut self) {
        self.entry_clear();
        // A demo signed-in phase must not survive into secure
        // mode, where it would read as a real sign-in state.
        self.phase = GreeterPhase::Greeter;
        self.secure_entry = Some(SecureEntry::new());
    }
    /// True when a credential is resident in either the
    /// length mirror or the secure buffer (login7): a
    /// desynced pair must never announce "empty" while a
    /// secret sits in the secure buffer.
    pub fn entry_present(&self) -> bool {
        !self.entry.is_empty() || self.secure_entry.as_ref().is_some_and(|s| !s.is_empty())
    }
    pub fn secure_entry_enabled(&self) -> bool {
        self.secure_entry.is_some()
    }
    pub fn secure_entry(&self) -> Option<&SecureEntry> {
        self.secure_entry.as_ref()
    }
    /// Direct access for the greetd answer path (the binary
    /// takes the buffer out and wipes it). Mutating it here
    /// desynchronises the length mirror / entry binding;
    /// `greetd_blocked_reason` then refuses until the entry
    /// is cleared, so a desynced buffer is never submitted.
    pub fn secure_entry_mut(&mut self) -> Option<&mut SecureEntry> {
        self.secure_entry.as_mut()
    }

    /// Snapshot the current target as an entry binding.
    /// Callers must have capped the copied fields first
    /// (`entry_push` does): copying an unbounded hostile
    /// `Exec=`/source/username per first keystroke is the
    /// amplification this binding must not reintroduce.
    fn current_binding(&self) -> Option<EntryBinding> {
        let user = self.current_user()?;
        Some(EntryBinding {
            username: WipedString::new(&user.username),
            uid: user.uid,
            session_id: self.current_session().map(|s| WipedString::new(&s.id)),
            session_exec: self.current_session().map(|s| WipedString::new(&s.exec)),
            session_source: self.current_session().map(|s| WipedString::new(&s.source)),
            session_kind: self.current_session().map(|s| s.kind),
            kind: self.entry.kind(),
        })
    }
    /// Binding fields over the discovery/greetd caps: typing
    /// for such a target would clone an unbounded readout
    /// field into the binding, so it is refused in every
    /// mode (login8), matching `signin_blocked_reason`.
    fn binding_target_oversized(&self) -> bool {
        let user_over = self
            .current_user()
            .is_some_and(|u| u.username.len() > 256 || u.display_name.len() > 256);
        let session_over = self.current_session().is_some_and(|s| {
            s.id.len() > 256 || s.exec.len() > 512 || s.source.len() > 1024 || s.name.len() > 256
        });
        user_over || session_over
    }
    /// True when a non-empty entry was typed for a different
    /// (username, session, kind) than the current selection —
    /// e.g. selection changed through the public fields
    /// instead of `select_user`/`select_session`. An unbound
    /// non-empty entry (direct `entry` pushes, demo seeding)
    /// is not a mismatch in preview; in secure mode
    /// `greetd_blocked_reason` refuses it separately.
    fn entry_binding_mismatch(&self) -> bool {
        if self.entry.is_empty()
            && self
                .secure_entry
                .as_ref()
                .map(|e| e.is_empty())
                .unwrap_or(true)
        {
            return false;
        }
        match &self.entry_binding {
            // Field-wise compare (login5): cloning username/
            // exec/source per keystroke let unbounded readout
            // fields amplify typing cost.
            Some(binding) => {
                let Some(user) = self.current_user() else {
                    return true;
                };
                let session = self.current_session();
                binding.username.as_str() != user.username.as_str()
                    || binding.uid != user.uid
                    || binding.session_id.as_ref().map(|s| s.as_str())
                        != session.map(|s| s.id.as_str())
                    || binding.session_exec.as_ref().map(|s| s.as_str())
                        != session.map(|s| s.exec.as_str())
                    || binding.session_source.as_ref().map(|s| s.as_str())
                        != session.map(|s| s.source.as_str())
                    || binding.session_kind != session.map(|s| s.kind)
                    || binding.kind != self.entry.kind()
            }
            None => false,
        }
    }
    fn entry_desynced(&self) -> bool {
        // Length *and* kind (login8): a direct buffer push
        // that keeps the length but changes the kind (PIN
        // digits under a password mirror) is still a secret
        // the mirror/binding never vouched for.
        self.secure_entry
            .as_ref()
            .map(|e| {
                e.char_len() != self.entry.len() || e.kind().is_some_and(|k| k != self.entry.kind())
            })
            .unwrap_or(false)
    }
    fn username_duplicated(&self, username: &str) -> bool {
        self.users
            .iter()
            .filter(|u| u.username == username)
            .take(2)
            .count()
            > 1
    }
    fn session_id_duplicated(&self, session_id: &str) -> bool {
        self.sessions
            .iter()
            .filter(|s| s.id == session_id)
            .take(2)
            .count()
            > 1
    }
    /// Two accounts sharing one uid are one OS identity:
    /// lockout counters and the family gate are keyed by
    /// username, so a same-uid alias would sidestep both.
    /// Refuse the target outright, like a duplicate username.
    fn uid_duplicated(&self, uid: u32) -> bool {
        self.users.iter().filter(|u| u.uid == uid).take(2).count() > 1
    }
    /// Readout larger than discovery would ever produce:
    /// per-keystroke duplicate scans must not walk an
    /// unbounded hostile readout, so typing/sign-in fail
    /// closed above the discovery caps.
    fn readout_oversized(&self) -> bool {
        self.users.len() > 512 || self.sessions.len() > 128
    }
    /// Static greetd identity checks mirrored by
    /// `entry_push` in secure mode: a credential must not
    /// even be typed for a target `greetd_blocked_reason`
    /// would refuse (sample/invalid/duplicate user or
    /// session, sample session kind, empty `Exec=`).
    fn secure_target_blocked(&self) -> bool {
        // Cap before any duplicate scan (login5).
        if self.readout_oversized() {
            return true;
        }
        match self.current_user() {
            None => return true,
            Some(u)
                if u.sample
                    || u.display_name.len() > 256
                    || !valid_identity(&u.username)
                    || !signin_eligible_user(u)
                    || self.username_duplicated(&u.username)
                    || self.uid_duplicated(u.uid) =>
            {
                return true
            }
            _ => {}
        }
        match self.current_session() {
            None => true,
            Some(s) => {
                s.is_sample()
                    || s.kind == SessionKind::Sample
                    || s.exec.len() > 512
                    || s.source.len() > 1024
                    || s.name.len() > 256
                    || s.exec.trim().is_empty()
                    || !valid_identity(&s.id)
                    || self.session_id_duplicated(&s.id)
            }
        }
    }

    /// Route one typed character: counted-and-discarded normally,
    /// into the secure buffer (length mirror only) in greetd mode.
    /// The first character binds the entry to the current
    /// (username, session, kind); typing after the target
    /// changed underneath a non-empty entry wipes that entry
    /// and refuses the character instead of carrying the
    /// credential across.
    /// `entry_push` with the caller's clock: in secure mode a
    /// character typed while lockout or family limits refuse
    /// sign-in is refused (and any sitting entry wiped), so a
    /// real secret never sits in the buffer waiting for the
    /// block to expire. The clock-less `entry_push` cannot
    /// know; secure-mode callers must use this form.
    pub fn entry_push_at(&mut self, c: char, now_unix: i64) -> bool {
        if self.secure_entry.is_some()
            && (self.current_lockout().remaining_secs(now_unix) > 0
                || self.family_blocked_reason(now_unix).is_some()
                || self
                    .family_session_launch_blocked_reason(now_unix)
                    .is_some())
        {
            self.entry_clear();
            return false;
        }
        self.entry_push(c)
    }
    pub fn entry_push(&mut self, c: char) -> bool {
        if self.entry_binding_mismatch() || self.entry_desynced() {
            self.entry_clear();
            return false;
        }
        // A stale binding left by direct buffer/mirror clears
        // (entry empty, binding still holding a copied
        // `Exec=`) is wiped before anything else can refuse
        // this keystroke and leave it sitting (login8).
        if self.entry.is_empty() && self.secure_entry.as_ref().is_none_or(|e| e.is_empty()) {
            self.entry_binding = None;
        }
        // Oversized readout / binding fields refuse typing in
        // every mode (login8): sign-in is already blocked for
        // them, and the first keystroke must not clone an
        // unbounded hostile field into the entry binding.
        if self.readout_oversized() || self.binding_target_oversized() {
            self.entry_clear();
            return false;
        }
        // Non-empty unbound entry was seeded outside
        // entry_push (login6): never retroactively bind it
        // to the current target; wipe and refuse.
        if !self.entry.is_empty() && self.entry_binding.is_none() {
            self.entry_clear();
            return false;
        }
        // Entry only at the greeter with a user selected
        // (proof24), mirroring crabby-lock.
        if self.phase != GreeterPhase::Greeter || self.current_user().is_none() {
            // A target that became invalid after typing must
            // not leave the secret sitting (login5).
            self.entry_clear();
            return false;
        }
        if self.secure_entry.is_some() && self.secure_target_blocked() {
            self.entry_clear();
            return false;
        }
        let was_empty = self.entry.is_empty();
        let accepted = match &mut self.secure_entry {
            Some(secure) => {
                if !secure.push(self.entry.kind(), c) {
                    return false;
                }
                if !self.entry.push(c) {
                    secure.backspace();
                    return false;
                }
                true
            }
            None => self.entry.push(c),
        };
        if accepted && was_empty {
            self.entry_binding = self.current_binding();
        }
        accepted
    }
    pub fn entry_backspace(&mut self) -> bool {
        if self.entry_binding_mismatch() || self.entry_desynced() {
            // Backspacing a stale/desynced entry wipes it
            // rather than editing a credential typed for
            // another target.
            self.entry_clear();
            return false;
        }
        // Same invalid-target rule as typing (login8): if the
        // target became untypeable after the secret was typed
        // (signed-in phase, no user, oversized readout, or a
        // secure target that would now be refused), backspace
        // wipes instead of leaving a shortened secret sitting.
        if self.phase != GreeterPhase::Greeter
            || self.current_user().is_none()
            || self.readout_oversized()
            || self.binding_target_oversized()
            || (self.secure_entry.is_some() && self.secure_target_blocked())
        {
            self.entry_clear();
            return false;
        }
        if let Some(secure) = &mut self.secure_entry {
            secure.backspace();
        }
        let done = self.entry.backspace();
        if self.entry.is_empty() {
            self.entry_binding = None;
        }
        done
    }
    pub fn entry_clear(&mut self) {
        if let Some(secure) = &mut self.secure_entry {
            secure.clear();
        }
        self.entry.clear();
        self.entry_binding = None;
    }
    pub fn entry_set_kind(&mut self, kind: CredentialKind) {
        // Switching credential kind discards the typed entry
        // entirely: clearing only the secure buffer left the
        // mirror length (and, without secure entry, a PIN
        // typed as a password) submittable under the new kind.
        self.entry_clear();
        self.entry.set_kind(kind);
    }
    /// Record a greetd/PAM rejection in the per-user lockout
    /// counters. Returns (failures, lockout_secs); `(0, 0)`
    /// means the username is unknown (no lockout state was
    /// recorded) — `note_auth_failure_known` distinguishes
    /// that case explicitly. The typed entry is wiped either
    /// way: an answered credential never stays in the field.
    /// Auth outcome only for a unique, eligible, non-sample
    /// identity (login6): duplicate/sample/ineligible rows
    /// must not mint or reset lockout state.
    fn auth_outcome_identity_ok(&self, username: &str) -> bool {
        // Cap before any scan/compare (login8): an unbounded
        // outcome username is not an identity this model
        // records state for, however the readout looks.
        if !valid_identity(username) {
            return false;
        }
        let mut matches = self.users.iter().filter(|u| u.username == username);
        match (matches.next(), matches.next()) {
            (Some(u), None) => !u.sample && valid_identity(&u.username) && signin_eligible_user(u),
            _ => false,
        }
    }
    pub fn note_auth_failure(&mut self, username: &str, now_unix: i64) -> (u32, i64) {
        self.note_auth_failure_known(username, now_unix)
            .unwrap_or((0, 0))
    }
    /// `note_auth_failure` with the unknown-user case as
    /// `None` instead of the `(0, 0)` sentinel.
    pub fn note_auth_failure_known(&mut self, username: &str, now_unix: i64) -> Option<(u32, i64)> {
        self.entry_clear();
        if self.readout_oversized() {
            return None;
        }
        // Only known users get lockout state: arbitrary typed
        // usernames must not grow this vec without bound.
        if !self.auth_outcome_identity_ok(username) {
            return None;
        }
        let policy = self.policy;
        let state = self.lockout_mut(username);
        let lockout_secs = state.record_failure(&policy, now_unix);
        Some((state.consecutive_failures(), lockout_secs))
    }
    pub fn note_auth_success(&mut self, username: &str) {
        let _ = self.note_auth_success_known(username);
    }
    /// Record a greetd/PAM success, wiping the typed entry.
    /// Returns false when the username is unknown (nothing
    /// was recorded); the entry is wiped either way.
    pub fn note_auth_success_known(&mut self, username: &str) -> bool {
        self.entry_clear();
        if self.readout_oversized() {
            return false;
        }
        if !self.auth_outcome_identity_ok(username) {
            return false;
        }
        self.lockout_mut(username).record_success();
        true
    }
    /// Why starting (or continuing to session start) a
    /// greetd conversation for the selected user/session is
    /// refused, if it is: phase, secure entry, sample /
    /// invalid / duplicate identities, a typed entry bound
    /// to a different target or desynced from its length
    /// mirror, lockout, and family limits.
    pub fn greetd_blocked_reason(&self, now_unix: i64) -> Option<&'static str> {
        if self.phase != GreeterPhase::Greeter {
            return Some("not at the greeter");
        }
        if !self.secure_entry_enabled() {
            return Some("secure entry is not enabled");
        }
        if self.readout_oversized() {
            return Some("invalid or duplicate username cannot sign in");
        }
        match self.current_user() {
            None => return Some("no user selected"),
            Some(u) if u.sample => return Some("sample user cannot sign in"),
            Some(u)
                if u.display_name.len() > 256
                    || !valid_identity(&u.username)
                    || !signin_eligible_user(u)
                    || self.username_duplicated(&u.username)
                    || self.uid_duplicated(u.uid) =>
            {
                return Some("invalid or duplicate username cannot sign in")
            }
            _ => {}
        }
        match self.current_session() {
            None => return Some("no session selected"),
            Some(s) if s.is_sample() || s.kind == SessionKind::Sample => {
                return Some("sample session cannot sign in")
            }
            Some(s)
                if s.exec.len() > 512
                    || s.source.len() > 1024
                    || s.name.len() > 256
                    || s.exec.trim().is_empty() =>
            {
                return Some("session has no command to start")
            }
            Some(s) if !valid_identity(&s.id) || self.session_id_duplicated(&s.id) => {
                return Some("invalid or duplicate session id cannot sign in")
            }
            _ => {}
        }
        // A typed credential must belong to this exact
        // target and its mirror must agree with the secure
        // buffer; anything else (target changed through the
        // public fields, direct buffer mutation) refuses
        // rather than relaying a carried-over secret.
        if self.entry_desynced() {
            return Some("credential entry is out of sync; clear it and retype");
        }
        if !self.entry.is_empty() {
            match &self.entry_binding {
                None => return Some("credential entry is not bound to this user and session"),
                // Field-wise compare (login8), not a fresh
                // binding clone of the launch target per call.
                Some(_) if self.entry_binding_mismatch() => {
                    return Some("credential was typed for a different user or session")
                }
                _ => {}
            }
        }
        if self.current_lockout().remaining_secs(now_unix) > 0 {
            return Some("locked out: too many failed attempts");
        }
        if let Some(reason) = self.family_blocked_reason(now_unix) {
            return Some(reason);
        }
        if let Some(reason) = self.family_session_launch_blocked_reason(now_unix) {
            return Some(reason);
        }
        None
    }

    /// Why sign-in would be refused right now, mode-aware:
    /// the greetd checks in secure mode, and the preview
    /// submit checks otherwise. One predicate for the tree,
    /// agent snapshot and diagnostics so none of them can
    /// announce "ready" for a sign-in that will be refused.
    /// Entry-length is not a block here (typing fixes it).
    pub fn signin_blocked_reason(&self, now_unix: i64) -> Option<&'static str> {
        if self.secure_entry_enabled() {
            return self.greetd_blocked_reason(now_unix);
        }
        if self.phase != GreeterPhase::Greeter {
            return Some("already signed in (demo)");
        }
        if self.readout_oversized() {
            return Some("invalid or duplicate username cannot sign in");
        }
        match self.current_user() {
            None => return Some("no user selected"),
            Some(u)
                if u.display_name.len() > 256
                    || !valid_identity(&u.username)
                    || self.username_duplicated(&u.username)
                    || self.uid_duplicated(u.uid)
                    || (!u.sample && !signin_eligible_user(u)) =>
            {
                return Some("invalid or duplicate username cannot sign in")
            }
            _ => {}
        }
        match self.current_session() {
            None => return Some("no session selected"),
            Some(s) if !valid_identity(&s.id) || self.session_id_duplicated(&s.id) => {
                return Some("invalid or duplicate session id cannot sign in")
            }
            // Oversized session readout (login8): typing and
            // submit refuse it, so this predicate must too —
            // it must never announce "ready" for a refused
            // sign-in. Empty `Exec=` stays a preview sample
            // shape and is not blocked here.
            Some(s) if s.exec.len() > 512 || s.source.len() > 1024 || s.name.len() > 256 => {
                return Some("session readout is oversized; sign-in refused")
            }
            _ => {}
        }
        if self.entry_binding_mismatch() {
            return Some("credential was typed for a different user or session");
        }
        if self.current_lockout().remaining_secs(now_unix) > 0 {
            return Some("locked out: too many failed attempts");
        }
        if let Some(reason) = self.family_blocked_reason(now_unix) {
            return Some(reason);
        }
        self.family_session_launch_blocked_reason(now_unix)
    }

    /// Install (or clear) the family-limits gate. `offset_min`
    /// is the local fixed offset the gate's date/hour are in.
    /// Installing a gate clears any recorded load error.
    /// An offset outside real timezone offsets
    /// (-12h..=+14h) is refused, never clamped: clamping
    /// would silently evaluate bedtime/screen-time against
    /// a different civil day than the one configured. A
    /// refused offset fails verdicts closed (corrupt-state)
    /// while a gate is installed; with no gate installed it
    /// has nothing to evaluate and blocks nobody.
    pub fn set_family_gate(&mut self, gate: Option<FamilyGate>, offset_min: i32) {
        // A hand-built gate with unbounded fields is not
        // parser output (login8): retaining/comparing it on
        // every refresh is unbounded work, so it installs as
        // a load error instead — same fail-closed verdict,
        // bounded retention.
        let gate = match gate {
            Some(mut g)
                if g.child.len() > 256
                    || g.date.len() > 32
                    || g.category.as_ref().is_some_and(|c| c.len() > 256)
                    || g.app.as_ref().is_some_and(|a| a.len() > 256) =>
            {
                wipe_family_gate(&mut g);
                self.set_family_gate_load_error(
                    Some("family gate readout is oversized".into()),
                    offset_min,
                );
                return;
            }
            gate => gate,
        };
        // Installing a *changed* gate can block the sitting
        // entry; wipe it rather than leave a secret waiting
        // (login5). Reinstalling the identical gate on the
        // periodic refresh must not wipe typing.
        // Offset-only change can flip the verdict too
        // (login7): same gate, new civil day/hour.
        if self.family_gate != gate
            || self.family_gate_error.is_some()
            || valid_family_offset(offset_min) != self.family_offset_min
        {
            self.entry_clear();
        }
        // Replaced (or identically reinstalled) gate text
        // is wiped, never dropped into freed heap.
        if self.family_gate == gate {
            if let Some(mut duplicate) = gate {
                wipe_family_gate(&mut duplicate);
            }
        } else {
            if let Some(old) = &mut self.family_gate {
                wipe_family_gate(old);
            }
            self.family_gate = gate;
        }
        if let Some(old) = &mut self.family_gate_error {
            wipe_string(old);
        }
        self.family_gate_error = None;
        self.family_offset_min = valid_family_offset(offset_min);
    }

    /// Record that an explicitly configured gate file failed
    /// to load (corrupt/unreadable). Verdicts then fail
    /// closed as corrupt-state until a gate loads cleanly;
    /// the child identity inside a corrupt file is unknowable,
    /// so the block is not scoped to one account. The offset
    /// is validated exactly as in `set_family_gate`.
    pub fn set_family_gate_load_error(&mut self, error: Option<String>, offset_min: i32) {
        // Cap before compare/retain (login8): the error text
        // is display data, and an unbounded one must not be
        // parked in the controller or compared whole on
        // every refresh. Two errors differing only past the
        // cap install identically — the verdict (corrupt
        // state) is the same either way.
        let error = error.map(|e| capped_text(e, 256));
        if self.family_gate_error != error
            || self.family_gate.is_some()
            || valid_family_offset(offset_min) != self.family_offset_min
        {
            self.entry_clear();
        }
        if let Some(old) = &mut self.family_gate {
            wipe_family_gate(old);
        }
        self.family_gate = None;
        if let Some(old) = &mut self.family_gate_error {
            wipe_string(old);
        }
        self.family_gate_error = error;
        self.family_offset_min = valid_family_offset(offset_min);
    }

    pub fn family_gate_error(&self) -> Option<&str> {
        self.family_gate_error.as_deref()
    }

    pub fn family_gate(&self) -> Option<&FamilyGate> {
        self.family_gate.as_ref()
    }

    /// Gate verdict for the selected user at `now_unix`, or
    /// `None` when no gate is installed / no user is selected.
    /// A refused (out-of-range) offset with a gate installed
    /// is corrupt-state, never an evaluation at a clamped
    /// offset.
    pub fn family_verdict(&self, now_unix: i64) -> Option<GateVerdict> {
        if self.family_gate_error.is_some() {
            return Some(GateVerdict::Blocked(GateDecision::CorruptState));
        }
        let gate = self.family_gate.as_ref()?;
        let Some(offset_min) = self.family_offset_min else {
            return Some(GateVerdict::Blocked(GateDecision::CorruptState));
        };
        // Gate installed but no identity selected: corrupt
        // state, not "no gate" — `None` must mean only that
        // no gate/error is installed.
        let Some(user) = self.current_user() else {
            return Some(GateVerdict::Blocked(GateDecision::CorruptState));
        };
        let local = crate::time::civil_from_unix(now_unix, offset_min);
        let date = format!("{:04}-{:02}-{:02}", local.year, local.month, local.day);
        Some(gate.evaluate_at(
            &user.username,
            &date,
            local.hour as u8,
            now_unix,
            Some(crabby_auth::family_gate::MAX_FAMILY_GATE_AGE_SECS),
        ))
    }

    /// Launch verdict for exactly `app` for the selected user:
    /// the gate snapshot passes/refuses only the identity it
    /// checked; any other app is `UnknownApp` (allowlist not
    /// consulted for it) and fails closed for launch. `None`
    /// when no gate is installed and none failed to load.
    pub fn family_launch_verdict(&self, now_unix: i64, app: &str) -> Option<GateVerdict> {
        if self.family_gate_error.is_some() {
            return Some(GateVerdict::Blocked(GateDecision::CorruptState));
        }
        let gate = self.family_gate.as_ref()?;
        let Some(offset_min) = self.family_offset_min else {
            return Some(GateVerdict::Blocked(GateDecision::CorruptState));
        };
        let Some(user) = self.current_user() else {
            return Some(GateVerdict::Blocked(GateDecision::CorruptState));
        };
        let local = crate::time::civil_from_unix(now_unix, offset_min);
        let date = format!("{:04}-{:02}-{:02}", local.year, local.month, local.day);
        Some(gate.evaluate_launch_at(
            &user.username,
            &date,
            local.hour as u8,
            app,
            now_unix,
            Some(crabby_auth::family_gate::MAX_FAMILY_GATE_AGE_SECS),
        ))
    }

    /// Launch verdict for the selected desktop session, using
    /// its real session id as the identity being launched.
    pub fn family_session_launch_verdict(&self, now_unix: i64) -> Option<GateVerdict> {
        match self.current_session() {
            // Borrow, never clone (login8): a hostile session
            // id must not be copied whole per verdict call.
            // The gate validator caps the app identity itself.
            Some(s) => self.family_launch_verdict(now_unix, &s.id),
            None if self.family_gate.is_some() || self.family_gate_error.is_some() => {
                Some(GateVerdict::Blocked(GateDecision::CorruptState))
            }
            None => None,
        }
    }

    /// Why launching the selected session is refused by
    /// family limits, if it is. An exact `app-not-allowed`
    /// refusal of the session id blocks. So does
    /// `UnknownApp` when an allowlist check is representable
    /// in the snapshot — the gate names a checked app for
    /// this child (`gate.app`), so an allowed-apps list was
    /// consulted and this session was not the identity it
    /// passed; launching it would bypass that list. A
    /// snapshot with no checked app (legacy/session-level)
    /// carries no allowlist evidence, so its `UnknownApp`
    /// does not block sign-in. Session-level blocks are
    /// reported by `family_blocked_reason`, not here.
    pub fn family_session_launch_blocked_reason(&self, now_unix: i64) -> Option<&'static str> {
        match self.family_session_launch_verdict(now_unix) {
            Some(GateVerdict::AppNotAllowed) => GateVerdict::AppNotAllowed.reason(),
            Some(GateVerdict::UnknownApp) if self.family_allowlist_checked() => {
                GateVerdict::UnknownApp.reason()
            }
            _ => None,
        }
    }

    fn family_allowlist_checked(&self) -> bool {
        match (&self.family_gate, self.current_user()) {
            (Some(gate), Some(user)) => gate.app.is_some() && gate.child == user.username,
            _ => false,
        }
    }

    /// Human reason when launching exactly `app` is refused
    /// for the selected user (exact refusal, session-level
    /// block, corrupt state, or unchecked identity).
    pub fn family_launch_blocked_reason(&self, now_unix: i64, app: &str) -> Option<&'static str> {
        if (self.family_gate.is_some() || self.family_gate_error.is_some())
            && self.current_user().is_none()
        {
            return Some("family limits: no user selected");
        }
        self.family_launch_verdict(now_unix, app)
            .filter(|v| v.blocks_launch())
            .and_then(|v| v.reason())
    }

    /// Human reason when family limits currently refuse the
    /// selected user, for the announcement/status line.
    /// With a gate (or a failed gate load) installed and no
    /// user selected this fails closed: there is no identity
    /// the gate could have passed.
    pub fn family_blocked_reason(&self, now_unix: i64) -> Option<&'static str> {
        if (self.family_gate.is_some() || self.family_gate_error.is_some())
            && self.current_user().is_none()
        {
            return Some("family limits: no user selected");
        }
        self.family_verdict(now_unix)
            .filter(|v| v.blocks_login())
            .and_then(|v| v.reason())
    }

    pub fn current_user(&self) -> Option<&LoginUser> {
        self.users.get(self.selected_user)
    }
    pub fn current_session(&self) -> Option<&DesktopSession> {
        self.sessions.get(self.selected_session)
    }

    /// Select a user, always clearing the typed entry —
    /// including re-selecting the already-selected user, so
    /// a credential never survives a selection action.
    /// Returns true only when the selection changed; an
    /// out-of-range index is refused and changes nothing.
    pub fn select_user(&mut self, index: usize) -> bool {
        if index >= self.users.len() {
            self.entry_clear();
            return false;
        }
        let changed = index != self.selected_user;
        self.selected_user = index;
        self.entry_clear();
        self.phase = GreeterPhase::Greeter;
        if let Some(u) = self.current_user() {
            // Duplicate display names are indistinguishable
            // targets (login5): name the username too then.
            // An empty/sanitised-away/oversized display name
            // names nobody (login8): fall back to the
            // username so the announcement always identifies
            // the target. The duplicate scan is bounded:
            // an oversized readout (or any oversized display
            // name in it) counts as ambiguous without walking
            // or sanitising unbounded fields.
            // Redact before the 64 cap: a secret-shaped
            // display name/username must not leak whole or
            // as a cap-straddling prefix into the stored
            // announcement (tree/render re-clean it, but
            // the stored text itself is a sink).
            let mut announced = if u.display_name.len() > 256 {
                String::new()
            } else {
                crate::shell::sanitize_redacted(&u.display_name, 64)
            };
            let mut username = crate::shell::sanitize_redacted(&u.username, 64);
            let dup_label = announced.is_empty()
                || self.users.len() > 512
                || self
                    .users
                    .iter()
                    .filter(|other| {
                        other.display_name.len() > 256
                            || crate::shell::sanitize_redacted(&other.display_name, 64) == announced
                    })
                    .take(2)
                    .count()
                    > 1;
            wipe_string(&mut self.announcement);
            self.announcement = if announced.is_empty() {
                format!("Signing in as {username}. Enter your password.")
            } else if dup_label {
                format!("Signing in as {announced} ({username}). Enter your password.")
            } else {
                format!("Signing in as {announced}. Enter your password.")
            };
            wipe_string(&mut announced);
            wipe_string(&mut username);
        }
        changed
    }

    /// Select a session, always clearing the typed entry
    /// (even re-selecting the current session) and ending
    /// any demo signed-in state. Returns true only when the
    /// selection changed.
    pub fn select_session(&mut self, index: usize) -> bool {
        if index >= self.sessions.len() {
            self.entry_clear();
            return false;
        }
        let changed = index != self.selected_session;
        self.selected_session = index;
        self.entry_clear();
        self.phase = GreeterPhase::Greeter;
        if let Some(s) = self.current_session() {
            // Empty/oversized session name falls back to the
            // session id (login8), and the duplicate scan is
            // bounded exactly as in `select_user`.
            let mut announced = if s.name.len() > 256 {
                String::new()
            } else {
                crate::shell::sanitize_redacted(&s.name, 64)
            };
            let mut id = crate::shell::sanitize_redacted(&s.id, 64);
            let kind = s.kind.label();
            let dup_label = announced.is_empty()
                || self.sessions.len() > 128
                || self
                    .sessions
                    .iter()
                    .filter(|other| {
                        other.kind == s.kind
                            && (other.name.len() > 256
                                || crate::shell::sanitize_redacted(&other.name, 64) == announced)
                    })
                    .take(2)
                    .count()
                    > 1;
            wipe_string(&mut self.announcement);
            self.announcement = if announced.is_empty() {
                format!("Session: {id} ({kind}).")
            } else if dup_label {
                format!("Session: {announced} ({kind}, {id}).")
            } else {
                format!("Session: {announced} ({kind}).")
            };
            wipe_string(&mut announced);
            wipe_string(&mut id);
        }
        changed
    }

    fn lockout_mut(&mut self, username: &str) -> &mut LockoutState {
        // Bound the vec: readout churn must not accumulate a
        // counter (and a linear scan) per ever-known username.
        // Entries for users no longer in the readout go first;
        // the hard cap then drops the oldest other entry.
        if self.lockouts.len() >= 512 && !self.lockouts.iter().any(|(id, _)| id == username) {
            // Guarded callers refuse an oversized readout
            // before here; never hash an unbounded user list
            // into the known set regardless (login8).
            let known: std::collections::HashSet<&str> = if self.users.len() > 512 {
                std::collections::HashSet::new()
            } else {
                // Lockout keys are valid identities (<=256
                // bytes); longer readout usernames can never
                // match one and are not hashed into the set.
                self.users
                    .iter()
                    .map(|u| u.username.as_str())
                    .filter(|name| name.len() <= 256)
                    .collect()
            };
            // Churn must not erase active throttling (login6):
            // only zero-failure entries for departed users go.
            // Manual retain: `Vec::retain` would drop the
            // evicted username keys unwiped.
            let mut kept = Vec::with_capacity(self.lockouts.len());
            for (mut id, state) in std::mem::take(&mut self.lockouts) {
                if known.contains(id.as_str()) || state.consecutive_failures() > 0 {
                    kept.push((id, state));
                } else {
                    wipe_string(&mut id);
                }
            }
            self.lockouts = kept;
            while self.lockouts.len() >= 512 {
                // Eviction preference (login5/8): departed
                // before present, zero-failure before failed,
                // unlocked before locked. A present user's
                // active throttling is the last thing erased;
                // the all-present/all-locked case is
                // unreachable for a new known user under the
                // readout cap, and only then does the oldest
                // entry go (the cap itself is not negotiable).
                let departed = |id: &String| !known.contains(id.as_str());
                let pos = self
                    .lockouts
                    .iter()
                    .position(|(id, s)| departed(id) && s.consecutive_failures() == 0)
                    .or_else(|| {
                        self.lockouts
                            .iter()
                            .position(|(_, s)| s.consecutive_failures() == 0)
                    })
                    .or_else(|| {
                        self.lockouts
                            .iter()
                            .position(|(id, s)| departed(id) && s.locked_until_unix().is_none())
                    })
                    .or_else(|| {
                        self.lockouts
                            .iter()
                            .position(|(_, s)| s.locked_until_unix().is_none())
                    })
                    .or_else(|| self.lockouts.iter().position(|(id, _)| departed(id)))
                    .unwrap_or(0);
                let (mut evicted, _) = self.lockouts.remove(pos);
                wipe_string(&mut evicted);
            }
        }
        if let Some(pos) = self.lockouts.iter().position(|(id, _)| id == username) {
            &mut self.lockouts[pos].1
        } else {
            self.lockouts
                .push((username.to_string(), LockoutState::default()));
            &mut self.lockouts.last_mut().expect("just pushed").1
        }
    }

    pub fn lockout_state(&self, username: &str) -> LockoutState {
        // Keys are valid identities (<=256 bytes); anything
        // longer cannot match and must not be compared
        // against every key (login8).
        if username.len() > 256 {
            return LockoutState::default();
        }
        self.lockouts
            .iter()
            .find(|(id, _)| id == username)
            .map(|(_, s)| *s)
            .unwrap_or_default()
    }

    pub fn current_lockout(&self) -> LockoutState {
        match self.current_user() {
            Some(u) => self.lockout_state(&u.username),
            None => LockoutState::default(),
        }
    }

    /// Current wrong-attempt feedback for the selected user.
    pub fn feedback(&self, now_unix: i64) -> EntryFeedback {
        let state = self.current_lockout();
        let remaining = state.remaining_secs(now_unix);
        if remaining > 0 {
            return EntryFeedback::LockedOut {
                remaining_secs: remaining,
            };
        }
        if state.consecutive_failures() == 0 {
            return EntryFeedback::Ready;
        }
        EntryFeedback::WrongEntry {
            failures: state.consecutive_failures(),
            // `LockoutPolicy::delay_after` clamps free_attempts
            // to 20; feedback must not promise more than that.
            attempts_before_lockout: self
                .policy
                .free_attempts
                .min(20)
                .saturating_add(1)
                .saturating_sub(state.consecutive_failures()),
        }
    }

    pub fn submit(&mut self, auth: &mut dyn LoginAuthenticator, now_unix: i64) -> SubmitResult {
        if self.secure_entry.is_some() {
            // greetd mode relays answers itself; the length-only
            // path must never see (or keep) a real secret.
            self.entry_clear();
            wipe_string(&mut self.announcement);
            self.announcement = "Sign-in is handled by greetd in this mode.".into();
            return SubmitResult::BackendUnavailable;
        }
        if self.current_user().is_none() {
            // Nothing may stay entered with nobody to submit to.
            self.entry_clear();
            return SubmitResult::NoUserSelected;
        }
        if self.phase == GreeterPhase::SignedInDemo {
            self.entry_clear();
            return SubmitResult::AlreadySignedInDemo;
        }
        // A credential typed for a different user/session/kind
        // (selection changed through the public fields) is
        // wiped and refused, never submitted to the new
        // target. Not a credential failure: no lockout.
        if self.entry_binding_mismatch() {
            self.entry_clear();
            wipe_string(&mut self.announcement);
            self.announcement =
                "Entry was typed for a different user or session and was cleared.".into();
            return SubmitResult::EntryBindingMismatch;
        }
        // Duplicate/empty/control identities are a corrupt
        // readout, not a sign-in target: the authenticator
        // is not consulted and no lockout is recorded.
        // Judged on the borrowed readout (login8) — the
        // username is cloned only after `valid_identity`
        // caps it, never whole from a hostile field — and
        // mirroring `signin_blocked_reason` exactly,
        // display-name cap included.
        let user_invalid = match self.current_user() {
            None => true,
            Some(u) => {
                self.readout_oversized()
                    || u.display_name.len() > 256
                    || !valid_identity(&u.username)
                    || self.username_duplicated(&u.username)
                    || self.uid_duplicated(u.uid)
                    || (!u.sample && !signin_eligible_user(u))
            }
        };
        if user_invalid {
            self.entry_clear();
            wipe_string(&mut self.announcement);
            self.announcement =
                "Selected user identity is invalid or duplicated; sign-in refused.".into();
            return SubmitResult::InvalidIdentity;
        }
        // Wiped on every return path below: the clone is
        // identity text, not a plain `String` to drop raw.
        let username = WipedString(
            self.current_user()
                .map(|u| u.username.clone())
                .unwrap_or_default(),
        );
        // Family limits refuse before lockout/authenticator:
        // not a wrong credential, so no penalty, and the entry
        // is cleared rather than left sitting in the field.
        if let Some(reason) = self.family_blocked_reason(now_unix) {
            self.entry_clear();
            wipe_string(&mut self.announcement);
            self.announcement = format!("{reason} Preview only: does not log you in.");
            return SubmitResult::FamilyBlocked { reason };
        }
        // App-identity threading: an exact refusal of the
        // selected session id, or an unchecked session when
        // the snapshot carries an allowlist check for this
        // child, refuses the launch here; see
        // `family_session_launch_blocked_reason`.
        if let Some(reason) = self.family_session_launch_blocked_reason(now_unix) {
            self.entry_clear();
            wipe_string(&mut self.announcement);
            self.announcement = format!("{reason} Preview only: does not log you in.");
            return SubmitResult::FamilyBlocked { reason };
        }
        if self.current_session().is_none() {
            // No session selected is not a sign-in target; an
            // empty session id must not reach the authenticator,
            // and it is not a credential failure (no lockout).
            self.entry_clear();
            wipe_string(&mut self.announcement);
            self.announcement = "No desktop session is available to sign into.".into();
            return SubmitResult::NoSessionSelected;
        }
        // Borrowed judgement, clone after the cap (login8),
        // mirroring `signin_blocked_reason` including the
        // oversized-session fields.
        let session_invalid = match self.current_session() {
            None => true,
            Some(s) => {
                !valid_identity(&s.id)
                    || self.session_id_duplicated(&s.id)
                    || s.exec.len() > 512
                    || s.source.len() > 1024
                    || s.name.len() > 256
            }
        };
        if session_invalid {
            self.entry_clear();
            wipe_string(&mut self.announcement);
            self.announcement =
                "Selected session identity is invalid or duplicated; sign-in refused.".into();
            return SubmitResult::InvalidIdentity;
        }
        let session_id = WipedString(
            self.current_session()
                .map(|s| s.id.clone())
                .unwrap_or_default(),
        );
        let remaining = self
            .lockout_state(username.as_str())
            .remaining_secs(now_unix);
        if remaining > 0 {
            // A credential typed during lockout must not sit
            // in the field until the lockout expires.
            self.entry_clear();
            wipe_string(&mut self.announcement);
            self.announcement = format!(
                "Too many attempts. Try again in {}.",
                crate::time::format_countdown(remaining)
            );
            return SubmitResult::LockedOut {
                remaining_secs: remaining,
            };
        }
        if !self.entry.is_submittable() {
            self.entry_clear();
            wipe_string(&mut self.announcement);
            self.announcement =
                format!("Enter at least {} characters.", self.entry.kind().min_len());
            return SubmitResult::EntryTooShort;
        }
        let outcome = auth.verify(&AuthContext {
            user_id: username.as_str(),
            session_id: Some(session_id.as_str()),
            kind: self.entry.kind(),
            entry_len: self.entry.len(),
        });
        self.entry_clear(); // cleared on every submit path
        match outcome {
            AuthOutcome::Accepted => {
                self.lockout_mut(username.as_str()).record_success();
                self.phase = GreeterPhase::SignedInDemo;
                wipe_string(&mut self.announcement);
                self.announcement =
                    "Preview only: does not log you in. Demo stub accepted the entry.".into();
                SubmitResult::AcceptedDemo
            }
            AuthOutcome::Rejected => {
                let policy = self.policy;
                let state = self.lockout_mut(username.as_str());
                let lockout_secs = state.record_failure(&policy, now_unix);
                let failures = state.consecutive_failures();
                wipe_string(&mut self.announcement);
                self.announcement = if lockout_secs > 0 {
                    format!(
                        "Incorrect {}. Try again in {}.",
                        self.entry.kind().label(),
                        crate::time::format_countdown(lockout_secs)
                    )
                } else {
                    format!("Incorrect {}. Try again.", self.entry.kind().label())
                };
                SubmitResult::Rejected {
                    failures,
                    lockout_secs,
                }
            }
            AuthOutcome::BackendUnavailable => {
                wipe_string(&mut self.announcement);
                self.announcement =
                    "Preview only: does not log you in. No authentication backend is wired up."
                        .into();
                SubmitResult::BackendUnavailable
            }
        }
    }

    /// Back to the greeter (demo flow only).
    pub fn sign_out_demo(&mut self) {
        if self.secure_entry.is_some() {
            // Demo sign-out is meaningless (and misleading) in
            // greetd mode; wipe any sitting entry and never
            // leave a forged demo signed-in phase standing in
            // secure mode (login8).
            self.phase = GreeterPhase::Greeter;
            self.entry_clear();
            return;
        }
        self.phase = GreeterPhase::Greeter;
        self.entry_clear();
        wipe_string(&mut self.announcement);
        self.announcement = "Sign in. Choose a user and enter your password.".into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn controller() -> GreeterController {
        GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        )
    }

    struct RejectAuth;
    impl LoginAuthenticator for RejectAuth {
        fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
            AuthOutcome::Rejected
        }
        fn backend_label(&self) -> &'static str {
            "test reject"
        }
    }

    fn type_pw(c: &mut GreeterController, s: &str) {
        for ch in s.chars() {
            assert!(c.entry.push(ch));
        }
    }

    #[test]
    fn entry_is_length_only_and_kind_rules_apply() {
        let mut e = CredentialEntry::new(CredentialKind::Pin);
        assert!(!e.push('a'));
        for c in "123".chars() {
            assert!(e.push(c));
        }
        assert!(!e.is_submittable());
        assert!(e.push('4') && e.is_submittable());
        e.set_kind(CredentialKind::Password);
        assert_eq!(e.len(), 0, "kind switch clears");
        assert!(e.push('x') && e.push(' '));
        assert!(!e.push('\n'));
        let mut pin = CredentialEntry::new(CredentialKind::Pin);
        for _ in 0..20 {
            pin.push('9');
        }
        assert_eq!(pin.len(), CredentialKind::Pin.max_len());
    }

    #[test]
    fn lockout_backoff_and_per_user_isolation() {
        let policy = LockoutPolicy::default();
        assert_eq!(policy.delay_after(3), 0);
        assert_eq!(policy.delay_after(4), 5);
        assert_eq!(policy.delay_after(5), 10);
        assert_eq!(policy.delay_after(10), 300);
        assert_eq!(policy.delay_after(50), 300);

        let mut c = controller();
        let mut auth = RejectAuth;
        let t0 = 1_000_000;
        for i in 0..4 {
            type_pw(&mut c, "secret");
            let r = c.submit(&mut auth, t0 + i);
            if i < 3 {
                assert_eq!(
                    r,
                    SubmitResult::Rejected {
                        failures: (i + 1) as u32,
                        lockout_secs: 0
                    }
                );
            } else {
                assert_eq!(
                    r,
                    SubmitResult::Rejected {
                        failures: 4,
                        lockout_secs: 5
                    }
                );
            }
            assert_eq!(c.entry.len(), 0);
        }
        // During lockout: refused, no attempt consumed, no extension.
        type_pw(&mut c, "secret");
        assert_eq!(
            c.submit(&mut auth, t0 + 5),
            SubmitResult::LockedOut { remaining_secs: 3 }
        );
        assert_eq!(c.current_lockout().consecutive_failures(), 4);
        // Switching user: clean counter there, preserved back here.
        assert!(c.select_user(1));
        assert_eq!(c.current_lockout().consecutive_failures(), 0);
        assert!(c.select_user(0));
        assert_eq!(c.current_lockout().consecutive_failures(), 4);
        // Demo success resets.
        let mut demo = DemoAuthenticator::new(false, "test stub");
        type_pw(&mut c, "secret");
        assert_eq!(c.submit(&mut demo, t0 + 100), SubmitResult::AcceptedDemo);
        assert_eq!(c.current_lockout(), LockoutState::default());
        assert_eq!(c.phase, GreeterPhase::SignedInDemo);
    }

    #[test]
    fn unavailable_backend_fails_closed_without_penalty() {
        let mut c = controller();
        let mut auth = UnavailableAuthenticator::new(
            "Preview only: does not log you in (no auth backend wired)",
        );
        assert!(auth.backend_label().contains("does not log you in"));
        for i in 0..6 {
            type_pw(&mut c, "secret");
            assert_eq!(
                c.submit(&mut auth, 2_000_000 + i),
                SubmitResult::BackendUnavailable
            );
        }
        assert_eq!(c.phase, GreeterPhase::Greeter);
        assert_eq!(c.current_lockout().consecutive_failures(), 0);
    }

    #[test]
    fn session_switch_clears_entry() {
        let mut c = controller();
        type_pw(&mut c, "secret");
        assert!(c.select_session(1));
        assert_eq!(c.entry.len(), 0);
        assert!(!c.select_session(1));
        assert!(!c.select_session(99));
        assert_eq!(c.current_session().unwrap().kind, SessionKind::X11);
    }

    #[test]
    fn power_plan_confirm_never_executes() {
        let mut p = PowerMenu {
            phase: PowerPhase::Idle,
            other_sessions: 2,
            confirm_deadline_unix: None,
            other_sessions_at_request: None,
        };
        assert_eq!(p.confirm(), None, "nothing pending");
        // A deadline-less legacy request can never confirm
        // and carries no warning (fail closed).
        p.request(PowerAction::ShutDown);
        assert!(p.warning().is_none(), "deadline-less dialog warns");
        assert_eq!(p.confirm(), None, "deadline-less confirm refused");
        assert_eq!(p.phase, PowerPhase::Idle);
        p.request_at(PowerAction::ShutDown, 1_000);
        assert!(p.warning_at(1_000).unwrap().contains("2 other"));
        let plan = p.confirm_at(1_000).unwrap();
        assert!(plan.contains("Not executed"));
        assert_eq!(
            p.phase,
            PowerPhase::PlannedNotExecuted(PowerAction::ShutDown)
        );
        p.request_at(PowerAction::Sleep, 2_000);
        assert!(p.warning_at(2_000).is_none(), "sleep is not destructive");
        p.cancel();
        assert_eq!(p.phase, PowerPhase::Idle);
    }

    #[test]
    fn locale_picker_cycles_and_matches_lang() {
        let mut p = LocalePicker::default();
        assert_eq!(p.locale().code, "en_US.UTF-8");
        p.cycle_locale(true);
        assert_eq!(p.locale().code, "en_GB.UTF-8");
        p.cycle_locale(false);
        p.cycle_locale(false);
        assert_eq!(p.locale().code, "hi_IN.UTF-8", "wraps backwards");
        p.cycle_keyboard(true);
        assert_eq!(p.keyboard().code, "us-intl");
        assert_eq!(
            LocalePicker::from_lang("de_DE.UTF-8").locale().code,
            "de_DE.UTF-8"
        );
        assert_eq!(
            LocalePicker::from_lang("de_DE").locale().code,
            "de_DE.UTF-8"
        );
        assert_eq!(
            LocalePicker::from_lang("xx_YY.UTF-8").locale().code,
            "en_US.UTF-8"
        );
    }

    #[test]
    fn initials_and_accessibility() {
        let u = &sample_users()[0];
        assert_eq!(u.initials(), "RK");
        assert_eq!(sample_users()[1].initials(), "F");
        let mut a = AccessibilitySettings::default();
        assert_eq!(a.text_scale(), 1.0);
        a.large_text = true;
        assert_eq!(a.text_scale(), 1.25);
        assert!(a.active_count() >= 2);
    }
}

#[cfg(test)]
mod feedback_tests {
    use super::*;

    #[test]
    fn shake_is_zero_for_reduce_motion_and_after_animation() {
        // Token-plus-offset must stay exactly the old literal.
        assert_eq!(SHAKE_DURATION_MS, 360);
        assert_eq!(shake_offset_ms(0, true), 0.0);
        assert_eq!(shake_offset_ms(90, true), 0.0);
        assert_eq!(shake_offset_ms(360, false), 0.0);
        assert_eq!(shake_offset_ms(10_000, false), 0.0);
        // Mid-animation it actually moves, and decays.
        assert!(shake_offset_ms(30, false).abs() > 1.0);
        assert!(shake_offset_ms(300, false).abs() < shake_offset_ms(30, false).abs());
    }

    #[test]
    fn caps_hint_only_for_password_entry() {
        assert_eq!(
            caps_lock_hint(true, CredentialKind::Password),
            Some("Caps Lock is on")
        );
        assert_eq!(caps_lock_hint(true, CredentialKind::Pin), None);
        assert_eq!(caps_lock_hint(false, CredentialKind::Password), None);
    }
}

#[cfg(test)]
mod feedback_controller_tests {
    use super::*;

    #[test]
    fn feedback_tracks_failures_then_lockout() {
        let mut c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        );
        assert_eq!(c.feedback(1_000), EntryFeedback::Ready);
        let mut auth = DemoAuthenticator::new(true, "demo");
        for c_ in "password".chars() {
            c.entry.push(c_);
        }
        c.submit(&mut auth, 1_000);
        assert_eq!(
            c.feedback(1_000),
            EntryFeedback::WrongEntry {
                failures: 1,
                attempts_before_lockout: 3
            }
        );
        for i in 0..3 {
            for c_ in "password".chars() {
                c.entry.push(c_);
            }
            c.submit(&mut auth, 1_001 + i);
        }
        assert!(matches!(c.feedback(1_004), EntryFeedback::LockedOut { .. }));
        // Switching user does not carry the feedback across.
        assert!(c.select_user(1));
        assert_eq!(c.feedback(1_004), EntryFeedback::Ready);
    }
}

#[cfg(test)]
mod shell_depth_tests {
    use super::*;

    #[test]
    fn power_confirmation_expires() {
        let mut p = PowerMenu::default();
        p.request_at(PowerAction::Restart, 1_000);
        assert!(!p.confirmation_expired(1_000 + POWER_CONFIRM_TIMEOUT_SECS));
        assert!(p.confirm_at(1_000 + POWER_CONFIRM_TIMEOUT_SECS).is_some());
        // Planned plan is not silently overwritten (login5).
        p.request_at(PowerAction::ShutDown, 2_000);
        assert_eq!(
            p.phase,
            PowerPhase::PlannedNotExecuted(PowerAction::Restart)
        );
        p.cancel();
        p.request_at(PowerAction::ShutDown, 2_000);
        assert!(p.confirmation_expired(2_000 + POWER_CONFIRM_TIMEOUT_SECS + 1));
        assert_eq!(p.confirm_at(2_100), None, "stale dialog plans nothing");
        assert_eq!(p.phase, PowerPhase::Idle);
        // Overflow deadline is already expired, never a
        // never-expiring confirmation (proof19).
        p.request_at(PowerAction::Sleep, i64::MAX - 1);
        assert_eq!(p.confirm_deadline_unix, Some(i64::MIN));
        assert_eq!(p.confirm_at(i64::MAX), None);
    }

    #[test]
    fn locale_picker_hostile_inputs() {
        assert_eq!(LocalePicker::from_lang("").locale().code, "en_US.UTF-8");
        assert_eq!(LocalePicker::from_lang("C").locale().code, "en_US.UTF-8");
        assert_eq!(
            LocalePicker::from_lang("POSIX").locale().code,
            "en_US.UTF-8"
        );
        assert_eq!(LocalePicker::from_lang("e").locale().code, "en_US.UTF-8");
        assert_eq!(LocalePicker::from_lang("en_G").locale().code, "en_US.UTF-8");
        assert_eq!(LocalePicker::from_lang("de").locale().code, "de_DE.UTF-8");
        assert_eq!(
            LocalePicker::from_lang("fr_FR@euro").locale().code,
            "fr_FR.UTF-8"
        );
        assert_eq!(
            LocalePicker::from_lang(&"x".repeat(500)).locale().code,
            "en_US.UTF-8"
        );
        // Forged indexes cycle without overflow.
        let mut p = LocalePicker {
            locale: usize::MAX,
            keyboard: usize::MAX,
        };
        p.cycle_locale(true);
        p.cycle_keyboard(false);
        assert!(p.locale < LOCALES.len() && p.keyboard < KEYBOARDS.len());
    }

    #[test]
    fn submit_after_demo_sign_in_and_session_switch_reset() {
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut demo = DemoAuthenticator::new(false, "demo");
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        assert_eq!(c.submit(&mut demo, 1_000), SubmitResult::AcceptedDemo);
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        assert_eq!(
            c.submit(&mut demo, 1_001),
            SubmitResult::AlreadySignedInDemo
        );
        assert_eq!(c.entry.len(), 0);
        // Session switch ends the demo signed-in state.
        assert!(c.select_session(1));
        assert_eq!(c.phase, GreeterPhase::Greeter);
    }
}

#[cfg(test)]
mod family_gate_tests {
    use super::*;

    // now = 0 at offset 0 is 1970-01-01 hour 0.
    fn gate(child: &str, date: &str, hour: u8, decision: &str, rest: &str) -> FamilyGate {
        // v2 stamped (login5/Auth5): legacy v1 verdicts now
        // block as unrefreshable, so fixtures that mean
        // "fresh" must carry the stamp.
        parse_family_gate(&format!(
            "crabby-family-gate 2\nchild\t{child}\ndate\t{date}\nhour\t{hour}\n\
             decision\t{decision}\n{rest}writer-pid\t4242\nupdated-epoch-secs\t0\n"
        ))
        .unwrap()
    }

    fn fresh(decision: &str, rest: &str) -> FamilyGate {
        gate("roshan", "1970-01-01", 0, decision, rest)
    }

    struct PanicAuth;
    impl LoginAuthenticator for PanicAuth {
        fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
            panic!("authenticator must not be consulted when family-blocked")
        }
        fn backend_label(&self) -> &'static str {
            "panic"
        }
    }

    fn controller_with(gate: Option<FamilyGate>) -> GreeterController {
        let mut c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        );
        c.set_family_gate(gate, 0);
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        c
    }

    #[test]
    fn blocked_refuses_with_reason_and_no_penalty() {
        for (decision, rest, needle) in [
            (
                "bedtime",
                "remaining-mins\tnone\ncategory\tnone\n",
                "bedtime",
            ),
            (
                "screen-time-exhausted",
                "remaining-mins\tnone\ncategory\tnone\n",
                "Screen time",
            ),
            (
                "category-blocked",
                "remaining-mins\tnone\ncategory\tgames\n",
                "category",
            ),
        ] {
            let mut c = controller_with(Some(fresh(decision, rest)));
            let reason = c.family_blocked_reason(0).expect("blocked state exposed");
            assert!(reason.contains(needle), "{reason}");
            let result = c.submit(&mut PanicAuth, 0);
            assert_eq!(result, SubmitResult::FamilyBlocked { reason });
            assert!(c.announcement.contains(needle));
            assert!(c.announcement.contains("does not log you in"));
            assert_eq!(c.entry.len(), 0, "entry cleared");
            assert_eq!(c.current_lockout().consecutive_failures(), 0, "no penalty");
            assert_eq!(c.phase, GreeterPhase::Greeter);
        }
    }

    #[test]
    fn stale_blocking_fails_closed() {
        let stale = gate(
            "roshan",
            "1969-12-31",
            23,
            "bedtime",
            "remaining-mins\tnone\ncategory\tnone\n",
        );
        let mut c = controller_with(Some(stale));
        assert!(matches!(
            c.submit(&mut PanicAuth, 0),
            SubmitResult::FamilyBlocked { .. }
        ));
    }

    #[test]
    fn allowed_stale_allowed_no_gate_and_other_child_unchanged() {
        let mut demo = DemoAuthenticator::new(false, "demo");
        // Fresh allowed, with and without remaining minutes.
        for rest in [
            "remaining-mins\t30\ncategory\tnone\n",
            "remaining-mins\tnone\ncategory\tnone\n",
        ] {
            let mut c = controller_with(Some(fresh("allowed", rest)));
            assert_eq!(c.family_blocked_reason(0), None);
            assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
        }
        // Stale allowed blocks (Auth5): limits may have
        // started since the unrefreshed verdict.
        let stale = gate(
            "roshan",
            "1969-12-31",
            23,
            "allowed",
            "remaining-mins\t30\ncategory\tnone\n",
        );
        let mut c = controller_with(Some(stale));
        assert!(matches!(
            c.submit(&mut demo, 0),
            SubmitResult::FamilyBlocked { .. }
        ));
        // No gate at all.
        let mut c = controller_with(None);
        assert_eq!(c.family_verdict(0), None);
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
        // Gate for a different child, and no-profile for this one.
        let other = gate(
            "family",
            "1970-01-01",
            0,
            "bedtime",
            "remaining-mins\tnone\ncategory\tnone\n",
        );
        let mut c = controller_with(Some(other));
        assert_eq!(c.family_verdict(0), Some(GateVerdict::NoProfile));
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
        let mut c = controller_with(Some(fresh(
            "no-profile",
            "remaining-mins\tnone\ncategory\tnone\n",
        )));
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
    }

    #[test]
    fn switching_user_leaves_the_block_behind() {
        let mut c = controller_with(Some(fresh(
            "bedtime",
            "remaining-mins\tnone\ncategory\tnone\n",
        )));
        assert!(c.family_blocked_reason(0).is_some());
        assert!(c.select_user(1)); // family, not the gated child
        assert_eq!(c.family_blocked_reason(0), None);
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        let mut demo = DemoAuthenticator::new(false, "demo");
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
    }
    fn v3_gate(decision: &str, app: &str) -> FamilyGate {
        parse_family_gate(&format!(
            "crabby-family-gate 3\nchild\troshan\ndate\t1970-01-01\nhour\t0\n\
             decision\t{decision}\nremaining-mins\tnone\ncategory\tnone\n\
             app\t{app}\nwriter-pid\t4242\nupdated-epoch-secs\t0\n"
        ))
        .unwrap()
    }

    #[test]
    fn app_identity_threads_through_login_seam() {
        let mut demo = DemoAuthenticator::new(false, "demo");
        // Allowed checked app passes its launch verdict;
        // unchecked apps fail closed for launch only.
        let mut c = controller_with(Some(v3_gate("allowed", "Paint")));
        assert!(matches!(
            c.family_launch_verdict(0, "Paint"),
            Some(GateVerdict::Allowed { .. })
        ));
        assert_eq!(
            c.family_launch_verdict(0, "Browser"),
            Some(GateVerdict::UnknownApp)
        );
        assert!(c.family_launch_blocked_reason(0, "Browser").is_some());
        assert_eq!(c.family_launch_blocked_reason(0, "Paint"), None);
        // The snapshot carries an allowlist check (Paint) for
        // this child, so the unchecked selected session
        // (`crabby-shell`) must not launch past it.
        assert_eq!(
            c.family_session_launch_verdict(0),
            Some(GateVerdict::UnknownApp)
        );
        assert!(matches!(
            c.submit(&mut PanicAuth, 0),
            SubmitResult::FamilyBlocked { .. }
        ));
        // Checking exactly the selected session passes.
        let mut c = controller_with(Some(v3_gate("allowed", "crabby-shell")));
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);

        // A refused app that is not the selected session:
        // its exact launch is refused, and the session is
        // unchecked against a consulted allowlist, so
        // sign-in is refused too.
        let mut c = controller_with(Some(v3_gate("app-not-allowed", "Browser")));
        assert_eq!(
            c.family_launch_verdict(0, "Browser"),
            Some(GateVerdict::AppNotAllowed)
        );
        assert_eq!(c.family_blocked_reason(0), None);
        assert!(matches!(
            c.submit(&mut PanicAuth, 0),
            SubmitResult::FamilyBlocked { .. }
        ));

        // Refusing exactly the selected session id
        // (sample session 0 is `crabby-shell`) blocks sign-in
        // before the authenticator, with no penalty.
        let mut c = controller_with(Some(v3_gate("app-not-allowed", "crabby-shell")));
        assert_eq!(
            c.family_session_launch_verdict(0),
            Some(GateVerdict::AppNotAllowed)
        );
        let result = c.submit(&mut PanicAuth, 0);
        assert!(matches!(result, SubmitResult::FamilyBlocked { .. }));
        assert!(c.announcement.contains("allowed-apps"));
        assert_eq!(c.current_lockout().consecutive_failures(), 0);

        // Corrupt-state gate and a failed gate load both fail
        // closed for sign-in and launch.
        let mut c = controller_with(Some(v3_gate("corrupt-state", "Paint")));
        assert!(c
            .family_blocked_reason(0)
            .unwrap()
            .contains("could not be read"));
        assert!(matches!(
            c.submit(&mut PanicAuth, 0),
            SubmitResult::FamilyBlocked { .. }
        ));
        let mut c = controller_with(None);
        c.set_family_gate_load_error(Some("bad header".into()), 0);
        assert_eq!(
            c.family_verdict(0),
            Some(GateVerdict::Blocked(GateDecision::CorruptState))
        );
        assert!(matches!(
            c.submit(&mut PanicAuth, 0),
            SubmitResult::FamilyBlocked { .. }
        ));
        // A clean gate install clears the load error.
        c.set_family_gate(Some(v3_gate("allowed", "crabby-shell")), 0);
        assert_eq!(c.family_gate_error(), None);
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
    }
}

#[cfg(test)]
mod hostile_submit_tests {
    use super::*;

    #[test]
    fn debug_never_leaks_session_exec() {
        let s = DesktopSession {
            id: "x".into(),
            name: "X".into(),
            kind: SessionKind::Wayland,
            exec: "run --token=secret-exec-value".into(),
            source: "/usr/share/wayland-sessions/x.desktop".into(),
        };
        assert!(!format!("{s:?}").contains("secret-exec-value"));
    }

    #[test]
    fn locked_out_and_no_user_submits_clear_entry() {
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut reject = DemoAuthenticator::new(true, "demo");
        for i in 0..4 {
            for ch in "secret".chars() {
                c.entry.push(ch);
            }
            c.submit(&mut reject, 1_000 + i);
        }
        // Locked out now: a typed entry submitted during the
        // lockout must not sit in the field until it expires.
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        assert!(matches!(
            c.submit(&mut reject, 1_004),
            SubmitResult::LockedOut { .. }
        ));
        assert_eq!(c.entry.len(), 0, "locked-out submit clears the entry");
        // No user selected: same, nothing is left entered.
        let mut empty = GreeterController::new(vec![], sample_sessions(), "s".into(), "s".into());
        for ch in "secret".chars() {
            empty.entry.push(ch);
        }
        assert_eq!(
            empty.submit(&mut reject, 1_000),
            SubmitResult::NoUserSelected
        );
        assert_eq!(empty.entry.len(), 0);
    }

    #[test]
    fn secure_entry_wipe_cap_and_greetd_routing() {
        let mut e = SecureEntry::new();
        for c in "hunter2".chars() {
            assert!(e.push(CredentialKind::Password, c));
        }
        assert!(!format!("{e:?}").contains("hunter"));
        assert!(e.backspace());
        assert!(e.spare_is_zeroed());
        assert_eq!(e.take_string(), "hunter");
        assert!(e.is_empty() && e.spare_is_zeroed());
        let mut pin = SecureEntry::new();
        assert!(!pin.push(CredentialKind::Pin, 'x'));
        for _ in 0..12 {
            assert!(pin.push(CredentialKind::Pin, '9'));
        }
        assert!(!pin.push(CredentialKind::Pin, '9'), "cap enforced");

        let mut c = GreeterController::new(
            vec![
                LoginUser::new("family", "Family", 1000, "/bin/bash", "", false),
                LoginUser::new("other", "Other", 1001, "/bin/bash", "", false),
            ],
            vec![DesktopSession {
                id: "gnome".into(),
                name: "GNOME".into(),
                kind: SessionKind::Wayland,
                exec: "/usr/bin/gnome-session".into(),
                source: "/usr/share/wayland-sessions/gnome.desktop".into(),
            }],
            "passwd".into(),
            "sessions".into(),
        );
        assert!(!c.secure_entry_enabled());
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            assert!(c.entry_push(ch));
        }
        assert_eq!(c.entry.len(), 7);
        assert_eq!(c.secure_entry().unwrap().as_str(), "hunter2");
        // User switch wipes; length-only submit refuses + wipes.
        assert!(c.select_user(1));
        assert_eq!(c.entry.len(), 0);
        assert!(c.secure_entry().unwrap().is_empty());
        for ch in "hunter2".chars() {
            c.entry_push(ch);
        }
        let mut demo = DemoAuthenticator::new(false, "demo");
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::BackendUnavailable);
        assert!(c.secure_entry().unwrap().is_empty());
        // Lockout recording for greetd outcomes.
        let (failures, _) = c.note_auth_failure("family", 100);
        assert_eq!(failures, 1);
        c.note_auth_success("family");
        assert_eq!(c.lockout_state("family").consecutive_failures(), 0);
    }

    #[test]
    fn proof5_lockout_recording_bounded_to_known_users() {
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        for i in 0..600 {
            c.note_auth_failure(&format!("ghost{i}"), 100);
        }
        assert_eq!(
            c.lockout_state("ghost599").consecutive_failures(),
            0,
            "unknown usernames must not grow lockout state"
        );
        c.users[0].sample = false;
        let (failures, _) = c.note_auth_failure("roshan", 100);
        assert_eq!(failures, 1);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn select_announcements_are_sanitised() {
        let users = vec![
            LoginUser::new("a", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("b", "Evil\u{202e}\u{1b}[31m", 1001, "/bin/bash", "", false),
        ];
        let sessions = vec![
            DesktopSession::sample("s1", "One", SessionKind::Wayland),
            DesktopSession::sample("s2", "Evil\u{202e}Session", SessionKind::Wayland),
        ];
        let mut c = GreeterController::new(users, sessions, "test".into(), "test".into());
        assert!(c.select_user(1));
        assert!(!c.announcement.contains('\u{202e}') && !c.announcement.contains('\u{1b}'));
        assert!(c.select_session(1));
        assert!(!c.announcement.contains('\u{202e}'));
    }
    #[test]
    fn entry_set_kind_clears_mirror_and_secure() {
        let mut c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "test".into(),
            "test".into(),
        );
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            c.entry_push(ch);
        }
        c.entry_set_kind(CredentialKind::Pin);
        assert_eq!(c.entry.len(), 0);
        assert_eq!(c.secure_entry.as_ref().map(|e| e.char_len()), Some(0));
    }
    #[test]
    fn family_offset_out_of_range_is_refused_not_clamped() {
        let mut c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "test".into(),
            "test".into(),
        );
        // No gate installed: a refused offset blocks nobody.
        c.set_family_gate(None, i32::MAX);
        assert_eq!(c.family_offset_min, None);
        assert_eq!(c.family_blocked_reason(0), None);
        // With a gate installed it fails closed instead of
        // evaluating at a clamped offset.
        let gate = parse_family_gate(
            "crabby-family-gate 1\nchild\troshan\ndate\t1970-01-01\nhour\t0\n\
             decision\tallowed\nremaining-mins\tnone\ncategory\tnone\n",
        )
        .unwrap();
        c.set_family_gate(Some(gate), i32::MAX);
        assert_eq!(
            c.family_verdict(0),
            Some(GateVerdict::Blocked(GateDecision::CorruptState))
        );
        assert!(c.family_blocked_reason(0).is_some());
        c.set_family_gate_load_error(Some("x".into()), i32::MIN);
        assert_eq!(c.family_offset_min, None);
        // Real offsets are accepted unchanged.
        c.set_family_gate(None, 14 * 60);
        assert_eq!(c.family_offset_min, Some(14 * 60));
        c.set_family_gate(None, -12 * 60);
        assert_eq!(c.family_offset_min, Some(-12 * 60));
    }
    #[test]
    fn initials_skip_format_and_combining_leaders() {
        let u = LoginUser::new("alice", "\u{202e}Alice Smith", 1000, "/bin/bash", "", false);
        assert_eq!(u.initials(), "AS");
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_deadline_bearing_confirmation_cannot_use_confirm() {
        let mut p = PowerMenu::default();
        p.request_at(PowerAction::ShutDown, 1_000);
        // confirm() has no clock: it must not bypass the deadline.
        assert_eq!(p.confirm(), None);
        // Main (proof70) semantics: the refused clock-less
        // confirm leaves the dialog pending for confirm_at.
        assert_eq!(p.phase, PowerPhase::Confirming(PowerAction::ShutDown));
    }
}

#[cfg(test)]
mod proof70_tests {
    use super::*;
    #[test]
    fn proof70_secure_entry_power_deadline_feedback_and_no_session() {
        let mut e = SecureEntry::new();
        for c in [
            '\u{a0}', '\u{ad}', '\u{61c}', '\u{180e}', '\u{2065}', '\u{206a}', '\u{2800}',
            '\u{17b4}', '\u{ffa0}', '\u{fe0f}',
        ] {
            assert!(
                !e.push(CredentialKind::Password, c),
                "{c:?} must match CredentialEntry refusal"
            );
        }
        assert!(e.is_empty());
        let mut p = PowerMenu::default();
        p.request_at(PowerAction::ShutDown, 1_000);
        assert_eq!(
            p.confirm(),
            None,
            "confirm() must not bypass a recorded deadline"
        );
        assert!(p.confirm_at(1_010).is_some());
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        c.policy.free_attempts = u32::MAX;
        c.users[0].sample = false;
        c.note_auth_failure("roshan", 1_000);
        match c.feedback(1_000) {
            EntryFeedback::WrongEntry {
                attempts_before_lockout,
                ..
            } => assert!(attempts_before_lockout <= 101, "{attempts_before_lockout}"),
            other => panic!("{other:?}"),
        }
        let mut c = GreeterController::new(sample_users(), Vec::new(), "s".into(), "s".into());
        for ch in "hunter2!".chars() {
            assert!(c.entry_push(ch));
        }
        let mut demo = DemoAuthenticator::new(false, "demo");
        assert_eq!(
            c.submit(&mut demo, 1_000),
            SubmitResult::NoSessionSelected,
            "no session selected is not a sign-in"
        );
        assert!(c.entry.is_empty());
    }
}

#[cfg(test)]
mod proof154_tests {
    use super::*;

    #[test]
    fn proof154_from_lang_exact_grammar() {
        // Canonical LANG shapes still match.
        for (lang, code) in [
            ("de_DE.UTF-8", "de_DE.UTF-8"),
            ("de_DE", "de_DE.UTF-8"),
            ("de", "de_DE.UTF-8"),
            ("fr_FR@euro", "fr_FR.UTF-8"),
            ("de_DE.UTF-8@euro", "de_DE.UTF-8"),
            ("C", "en_US.UTF-8"),
            ("POSIX", "en_US.UTF-8"),
        ] {
            assert_eq!(
                LocalePicker::from_lang(lang).locale().code,
                code,
                "{lang:?}"
            );
        }
        // Padded, format-spoofed or junk-suffixed values are
        // not repaired into a locale nobody configured.
        for lang in [
            " de_DE.UTF-8",
            "de_DE.UTF-8 ",
            "de_DE.UTF-8\n",
            "\u{a0}de_DE",
            "de\u{200b}_DE",
            "de_DE@!!!",
            "de_DE.",
            "de@",
            "de.",
            "de_DE.UTF-8.junk",
            "de_DE .UTF-8",
            "de_DE@euro@x",
            "de_DE@euro.UTF-8",
            "de_DE..UTF-8",
        ] {
            assert_eq!(
                LocalePicker::from_lang(lang).locale().code,
                "en_US.UTF-8",
                "{lang:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    #[test]
    fn proof7_submit_without_session_is_not_credential_failure() {
        let mut c = GreeterController::new(sample_users(), vec![], "s".into(), "s".into());
        for ch in "secret".chars() {
            c.entry_push(ch);
        }
        let mut demo = DemoAuthenticator::new(false, "demo");
        assert_eq!(c.submit(&mut demo, 1_000), SubmitResult::NoSessionSelected);
        assert_eq!(
            c.current_lockout().consecutive_failures(),
            0,
            "no-session consumed lockout"
        );
        assert_eq!(c.phase, GreeterPhase::Greeter);
    }
    #[test]
    fn proof7_lockout_feedback_clamps_free_attempts() {
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        c.policy.free_attempts = u32::MAX;
        c.users[0].sample = false;
        let user = c.current_user().unwrap().username.clone();
        c.note_auth_failure(&user, 1_000);
        match c.feedback(1_000) {
            EntryFeedback::WrongEntry {
                attempts_before_lockout,
                ..
            } => {
                assert!(
                    attempts_before_lockout <= 100,
                    "claimed {attempts_before_lockout} free attempts"
                );
            }
            other => panic!("expected WrongEntry, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_deadline_less_confirmation_cannot_confirm_at_any_time() {
        let mut p = PowerMenu::default();
        p.request(PowerAction::ShutDown);
        assert_eq!(
            p.confirm_at(i64::MAX),
            None,
            "no-deadline dialog confirmed at i64::MAX"
        );
        assert_eq!(p.phase, PowerPhase::Idle);
    }
    #[test]
    fn proof14_forged_locale_index_and_junk_lang_fall_back() {
        let p = LocalePicker {
            locale: 999,
            keyboard: 999,
        };
        assert_eq!(p.locale().code, LocalePicker::default().locale().code);
        assert_eq!(p.keyboard().code, LocalePicker::default().keyboard().code);
        for lang in [
            "de_DE.UTF-8;evil",
            "de@anything",
            " de_DE ",
            "de_DE@euro;junk",
        ] {
            assert_eq!(
                LocalePicker::from_lang(lang).locale().code,
                LocalePicker::default().locale().code,
                "{lang:?} repaired into a locale"
            );
        }
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_secure_entry_refuses_invisible_format_chars() {
        for c in [
            '\u{ad}',
            '\u{61c}',
            '\u{180e}',
            '\u{fe0f}',
            '\u{34f}',
            '\u{17b4}',
            '\u{e0061}',
        ] {
            let mut e = SecureEntry::new();
            assert!(
                !e.push(CredentialKind::Password, c) && e.char_len() == 0,
                "invisible U+{:04X} accepted into secure entry",
                c as u32
            );
        }
    }

    #[test]
    fn proof16_forged_picker_index_cycles_from_default_not_modulo() {
        // locale()/keyboard() fall back to the default for a
        // forged index (proof14); cycling must step from that
        // default, not adopt the forged index modulo the list.
        let mut p = LocalePicker {
            locale: 7,
            keyboard: usize::MAX,
        };
        p.cycle_locale(true);
        assert_eq!(p.locale, 1, "forged locale index adopted modulo");
        p.cycle_keyboard(true);
        assert_eq!(p.keyboard, 1, "forged keyboard index adopted modulo");
        let mut q = LocalePicker {
            locale: 7,
            keyboard: usize::MAX,
        };
        q.cycle_locale(false);
        assert_eq!(
            q.locale,
            LOCALES.len() - 1,
            "backward step not from default"
        );
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_secure_entry_refuses_extra_invisible_chars() {
        // The display sanitiser strips these invisible /
        // filler characters; a masked credential must not
        // accept what the screen cannot show either.
        let mut accepted = Vec::new();
        for cp in [
            0x180b, 0x180c, 0x180d, 0xfff9, 0xfffa, 0xfffb, 0x1bca0, 0x1d173, 0x13430, 0xfffc,
            0x115f, 0x1160, 0x3164, 0xffa0, 0x2800,
        ] {
            let c = char::from_u32(cp).unwrap();
            let mut e = SecureEntry::new();
            if e.push(CredentialKind::Password, c) || e.char_len() != 0 {
                accepted.push(cp);
            }
        }
        assert!(
            accepted.is_empty(),
            "invisible chars accepted into secure entry: {accepted:04x?}"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_power_confirm_clock_backwards_or_overflow_refuses() {
        // Confirming at a time before the request (clock
        // stepped back) cannot prove freshness.
        let mut menu = PowerMenu::default();
        menu.request_at(PowerAction::ShutDown, 1_000_000);
        assert_eq!(menu.confirm_at(500_000), None);
        // A request near i64::MAX saturates the deadline to
        // "never expires" instead of refusing.
        let mut menu = PowerMenu::default();
        menu.request_at(PowerAction::ShutDown, i64::MAX - 1);
        assert_eq!(menu.confirm_at(i64::MAX), None);
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_spoof_ranges_refused_in_entry() {
        for c in ['\u{fff0}', '\u{e0000}', '\u{e0080}'] {
            let mut e = SecureEntry::new();
            assert!(
                !e.push(CredentialKind::Password, c),
                "invisible {c:?} accepted into masked entry"
            );
        }
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_entry_push_refused_after_sign_in_or_no_user() {
        let mut c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        );
        c.enable_secure_entry();
        c.phase = GreeterPhase::SignedInDemo;
        assert!(!c.entry_push('x'), "secret accepted after sign-in");
        assert_eq!(c.entry.len(), 0);
        let mut empty =
            GreeterController::new(Vec::new(), sample_sessions(), "s".into(), "s".into());
        empty.enable_secure_entry();
        assert!(!empty.entry_push('x'), "secret accepted with no user");
        assert_eq!(empty.entry.len(), 0);
    }
}

#[cfg(test)]
mod login2_tests {
    use super::*;
    #[test]
    fn greetd_blocked_fails_closed_on_sample_and_missing() {
        let mut c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        );
        assert!(c.greetd_blocked_reason(0).is_some());
        c.enable_secure_entry();
        assert!(c.greetd_blocked_reason(0).is_some());
        assert!(!c.entry_push('x'), "secure entry refuses sample identity");
        let empty = GreeterController::new(vec![], vec![], "s".into(), "s".into());
        assert!(empty.greetd_blocked_reason(0).is_some());
    }
}

#[cfg(test)]
mod login3_tests {
    use super::*;

    fn real_controller() -> GreeterController {
        GreeterController::new(
            vec![
                LoginUser::new("alice", "Alice", 1000, "/bin/bash", "", false),
                LoginUser::new("bob", "Bob", 1001, "/bin/bash", "", false),
            ],
            vec![
                DesktopSession {
                    id: "gnome".into(),
                    name: "GNOME".into(),
                    kind: SessionKind::Wayland,
                    exec: "/usr/bin/gnome-session".into(),
                    source: "/usr/share/wayland-sessions/gnome.desktop".into(),
                },
                DesktopSession {
                    id: "plasma".into(),
                    name: "Plasma".into(),
                    kind: SessionKind::Wayland,
                    exec: "/usr/bin/startplasma".into(),
                    source: "/usr/share/wayland-sessions/plasma.desktop".into(),
                },
            ],
            "passwd".into(),
            "sessions".into(),
        )
    }

    #[test]
    fn entry_binding_stops_credential_crossing_target_change() {
        let mut demo = DemoAuthenticator::new(false, "demo");
        // User changed through the public field after typing.
        let mut c = real_controller();
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        c.selected_user = 1;
        assert!(!c.entry_push('x'), "typing carried entry to new user");
        assert_eq!(c.entry.len(), 0, "stale entry wiped");
        // Retype for the new user, then change session field.
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        c.selected_session = 1;
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::EntryBindingMismatch);
        assert_eq!(c.entry.len(), 0);
        assert_eq!(c.phase, GreeterPhase::Greeter);
        // Kind changed through the public field.
        let mut c = real_controller();
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        c.entry.set_kind(CredentialKind::Pin);
        for ch in "1234".chars() {
            c.entry.push(ch);
        }
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::EntryBindingMismatch);
        // Same-index re-selection still clears.
        let mut c = real_controller();
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        assert!(!c.select_user(0), "no selection change");
        assert_eq!(c.entry.len(), 0, "same-index select clears");
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        assert!(!c.select_session(0));
        assert_eq!(c.entry.len(), 0);
        // Backspace to empty rebinds cleanly for a new target.
        let mut c = real_controller();
        assert!(c.entry_push('x'));
        assert!(c.entry_backspace());
        c.selected_user = 1;
        assert!(c.entry_push('y'));
        assert_eq!(c.entry.len(), 1);
    }

    #[test]
    fn greetd_blocked_checks_binding_sync_and_identities() {
        let mut c = real_controller();
        c.enable_secure_entry();
        assert_eq!(c.greetd_blocked_reason(0), None);
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        assert_eq!(c.greetd_blocked_reason(0), None);
        // Target changed underneath the typed secret.
        c.selected_user = 1;
        assert!(c.greetd_blocked_reason(0).is_some());
        assert!(!c.entry_push('x'));
        assert!(c.secure_entry().unwrap().is_empty());
        // Desync via direct buffer access refuses.
        assert!(c.entry_push('x'));
        c.secure_entry_mut().unwrap().clear();
        assert!(c.greetd_blocked_reason(0).is_some(), "desync refused");
        c.entry_clear();
        // Unbound non-empty mirror (direct pushes) refuses.
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        assert!(c.greetd_blocked_reason(0).is_some(), "unbound refused");
        c.entry_clear();
        // Duplicate / invalid identities refuse typing + greetd.
        c.users.push(c.users[1].clone());
        assert!(!c.entry_push('x'), "duplicate username typed for");
        assert!(c.greetd_blocked_reason(0).is_some());
        let mut c = real_controller();
        c.users[0].username = " alice".into();
        c.enable_secure_entry();
        assert!(!c.entry_push('x'));
        assert!(c.greetd_blocked_reason(0).is_some());
        let mut c = real_controller();
        c.sessions[0].exec = "  ".into();
        c.enable_secure_entry();
        assert!(!c.entry_push('x'), "empty exec typed for");
        assert!(c.greetd_blocked_reason(0).is_some());
        let mut c = real_controller();
        c.sessions[0].kind = SessionKind::Sample;
        c.enable_secure_entry();
        assert!(!c.entry_push('x'), "sample-kind session typed for");
        assert!(c.greetd_blocked_reason(0).is_some());
    }

    #[test]
    fn submit_refuses_duplicate_and_invalid_identities() {
        struct PanicAuth;
        impl LoginAuthenticator for PanicAuth {
            fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
                panic!("authenticator consulted for invalid identity")
            }
            fn backend_label(&self) -> &'static str {
                "panic"
            }
        }
        for mutate in [
            (|c: &mut GreeterController| c.users.push(c.users[0].clone()))
                as fn(&mut GreeterController),
            |c| c.users[0].username = String::new(),
            |c| c.users[0].username = "alice\u{202e}".into(),
            |c| c.users[0].username = "al ice".into(),
            |c| c.sessions.push(c.sessions[0].clone()),
            |c| c.sessions[0].id = String::new(),
            |c| c.sessions[0].id = "gnome ".into(),
            |c| c.sessions[0].id = "gno\u{200b}me".into(),
        ] {
            let mut c = real_controller();
            mutate(&mut c);
            for ch in "secret".chars() {
                c.entry.push(ch);
            }
            assert_eq!(c.submit(&mut PanicAuth, 0), SubmitResult::InvalidIdentity);
            assert_eq!(c.entry.len(), 0);
            assert_eq!(c.current_lockout().consecutive_failures(), 0);
        }
    }

    #[test]
    fn note_auth_outcomes_clear_entry_and_distinguish_unknown() {
        let mut c = real_controller();
        c.enable_secure_entry();
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        assert_eq!(c.note_auth_failure_known("ghost", 0), None);
        assert_eq!(c.entry.len(), 0, "unknown-user failure clears");
        assert!(c.secure_entry().unwrap().is_empty());
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        assert_eq!(c.note_auth_failure_known("alice", 0), Some((1, 0)));
        assert_eq!(c.entry.len(), 0);
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        assert!(!c.note_auth_success_known("ghost"));
        assert_eq!(c.entry.len(), 0, "unknown-user success clears");
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        assert!(c.note_auth_success_known("alice"));
        assert_eq!(c.entry.len(), 0);
        assert_eq!(c.lockout_state("alice").consecutive_failures(), 0);
    }

    #[test]
    fn power_rerequest_and_deadline_less_fail_closed() {
        let mut p = PowerMenu::default();
        p.other_sessions = 1;
        p.request_at(PowerAction::ShutDown, 1_000);
        // Re-request while live: action and deadline unchanged.
        p.request_at(PowerAction::Sleep, 1_010);
        assert_eq!(p.phase, PowerPhase::Confirming(PowerAction::ShutDown));
        assert_eq!(
            p.confirm_deadline_unix,
            Some(1_000 + POWER_CONFIRM_TIMEOUT_SECS)
        );
        p.request(PowerAction::Sleep);
        assert_eq!(p.phase, PowerPhase::Confirming(PowerAction::ShutDown));
        assert!(p.confirmation_pending(1_010));
        assert!(p.warning_at(1_010).is_some());
        // Expired: not pending, no warning, re-request replaces.
        assert!(!p.confirmation_pending(2_000));
        assert!(p.warning_at(2_000).is_none());
        p.request_at(PowerAction::Sleep, 2_000);
        assert_eq!(p.phase, PowerPhase::Confirming(PowerAction::Sleep));
        assert!(p.confirmation_pending(2_000));
        // Deadline-less: never pending/modal/warning/confirmable,
        // and a clocked re-request recovers the menu.
        let mut p = PowerMenu::default();
        p.other_sessions = 1;
        p.request(PowerAction::ShutDown);
        assert!(!p.confirmation_pending(0));
        assert!(p.confirmation_expired(0));
        assert!(p.warning().is_none() && p.warning_at(0).is_none());
        p.request_at(PowerAction::Restart, 100);
        assert_eq!(p.phase, PowerPhase::Confirming(PowerAction::Restart));
        assert!(p.confirm_at(100).is_some());
    }

    #[test]
    fn family_blocked_reason_no_user_fails_closed() {
        let gate = parse_family_gate(
            "crabby-family-gate 1\nchild\talice\ndate\t1970-01-01\nhour\t0\n\
             decision\tallowed\nremaining-mins\tnone\ncategory\tnone\n",
        )
        .unwrap();
        let mut c = GreeterController::new(vec![], sample_sessions(), "s".into(), "s".into());
        assert_eq!(c.family_blocked_reason(0), None, "no gate, no block");
        c.set_family_gate(Some(gate), 0);
        assert_eq!(
            c.family_blocked_reason(0),
            Some("family limits: no user selected")
        );
        let mut c = GreeterController::new(vec![], sample_sessions(), "s".into(), "s".into());
        c.set_family_gate_load_error(Some("bad".into()), 0);
        assert!(c.family_blocked_reason(0).is_some());
    }

    #[test]
    fn secure_entry_debug_hides_length() {
        let mut e = SecureEntry::new();
        for ch in "hunter2".chars() {
            assert!(e.push(CredentialKind::Password, ch));
        }
        assert_eq!(format!("{e:?}"), "SecureEntry(<redacted>)");
    }

    #[test]
    fn login4_identity_and_eligibility() {
        for bad in ["../etc", "a/b", "a:b", "-rf", ".hidden", "a..b", "trail."] {
            assert!(!valid_identity(bad), "{bad}");
        }
        for good in ["alice", "user@domain", "machine$", "org.gnome.Shell"] {
            assert!(valid_identity(good), "{good}");
        }
        let mk =
            |name: &str, uid: u32, shell: &str| LoginUser::new(name, name, uid, shell, "", false);
        assert!(!signin_eligible_user(&mk("root", 1000, "/bin/bash")));
        assert!(!signin_eligible_user(&mk("sys", 999, "/bin/bash")));
        assert!(!signin_eligible_user(&mk(
            "alice",
            1000,
            "/usr/sbin/nologin"
        )));
        assert!(signin_eligible_user(&mk("alice", 1000, "/bin/bash")));
        assert_eq!(LocalePicker::from_lang("de_DE.UTF-8").keyboard().code, "de");
        assert_eq!(LocalePicker::from_lang("en_GB.UTF-8").keyboard().code, "gb");
    }

    #[test]
    fn login4_duplicate_uid_and_binding_swap_blocked() {
        let mut users = sample_users();
        for u in &mut users {
            u.sample = false;
        }
        users[1].uid = users[0].uid;
        let mut sessions = sample_sessions();
        sessions[0].kind = SessionKind::Wayland;
        let c = GreeterController::new(users, sessions, "x".into(), "x".into());
        assert!(
            c.signin_blocked_reason(0).is_some(),
            "duplicate uid not blocked"
        );
        // Binding: type, then swap session exec under same id.
        let mut users = sample_users();
        for u in &mut users {
            u.sample = false;
        }
        let mut c = GreeterController::new(users, sample_sessions(), "x".into(), "x".into());
        assert!(c.entry_push('a'));
        c.sessions[0].exec = "/usr/bin/evil".into();
        assert!(!c.entry_push('b'), "exec swap kept entry");
        assert_eq!(c.entry.len(), 0);
    }

    #[test]
    fn login4_family_gate_without_user_fails_closed() {
        let mut c = GreeterController::new(vec![], sample_sessions(), "x".into(), "x".into());
        c.set_family_gate_load_error(Some("bad".into()), 0);
        assert!(matches!(
            c.family_verdict(0),
            Some(GateVerdict::Blocked(GateDecision::CorruptState))
        ));
    }
}

#[cfg(test)]
mod login5_tests {
    use super::*;

    fn real() -> GreeterController {
        GreeterController::new(
            vec![LoginUser::new(
                "alice",
                "Alice",
                1000,
                "/bin/bash",
                "hint",
                false,
            )],
            vec![DesktopSession {
                id: "gnome".into(),
                name: "GNOME".into(),
                kind: SessionKind::Wayland,
                exec: "/usr/bin/gnome-session".into(),
                source: "/usr/share/wayland-sessions/gnome.desktop".into(),
            }],
            "passwd".into(),
            "sessions".into(),
        )
    }

    #[test]
    fn login5_secret_cleared_when_target_becomes_invalid() {
        let mut c = real();
        c.enable_secure_entry();
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        c.users[0].sample = true;
        assert!(!c.entry_push('x'));
        assert!(c.secure_entry().unwrap().is_empty());
        assert_eq!(c.entry.len(), 0);
        // Gate installation and invalid selection also wipe.
        let mut c = real();
        c.enable_secure_entry();
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        c.set_family_gate_load_error(Some("bad".into()), 0);
        assert!(c.secure_entry().unwrap().is_empty());
        let mut c = real();
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        assert!(!c.select_user(99));
        assert_eq!(c.entry.len(), 0);
    }

    #[test]
    fn login5_identity_and_shell_validators_aligned() {
        assert!(!valid_identity("аlice")); // Cyrillic а
        assert!(!valid_identity("a..b"));
        for shell in [
            "/bin/false/evil",
            "/usr/bin/env",
            "/usr/bin/git-shell",
            "bash",
            "/bin/bash -c evil",
        ] {
            let u = LoginUser::new("alice", "Alice", 1000, shell, "", false);
            assert!(!signin_eligible_user(&u), "{shell}");
        }
        let u = LoginUser::new("alice", "Alice", 1000, "/bin/bash", "", false);
        assert!(signin_eligible_user(&u));
    }

    #[test]
    fn login5_power_other_sessions_increase_expires() {
        let mut p = PowerMenu::default();
        p.request_at(PowerAction::ShutDown, 1_000);
        p.other_sessions = 2;
        assert_eq!(p.confirm_at(1_001), None);
        assert_eq!(p.phase, PowerPhase::Idle);
    }

    #[test]
    fn login5_debug_redacts_shell_hint_source() {
        let u = LoginUser::new("alice", "Alice", 1000, "/bin/bash", "secret-hint", false);
        let d = format!("{u:?}");
        assert!(!d.contains("/bin/bash") && !d.contains("secret-hint") && !d.contains("1000"));
        let s = DesktopSession {
            id: "gnome".into(),
            name: "GNOME".into(),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/gnome-session --token=x".into(),
            source: "/home/alice/gnome.desktop".into(),
        };
        let d = format!("{s:?}");
        assert!(!d.contains("token") && !d.contains("/home/alice"));
    }

    #[test]
    fn login5_lockout_eviction_keeps_failures() {
        let mut c = real();
        for i in 0..512 {
            let mut st = LockoutState::default();
            if i == 0 {
                let policy = c.policy;
                st.record_failure(&policy, 0);
            }
            c.lockouts.push((format!("user{i}"), st));
        }
        // user0 is not in readout; retain() would drop stale
        // entries, so name it as the known user.
        c.lockouts[0].0 = "alice".into();
        for i in 1..512 {
            c.users.push(LoginUser::new(
                format!("user{i}"),
                "U",
                1000 + i as u32,
                "/bin/bash",
                "",
                false,
            ));
        }
        c.users.truncate(512);
        let _ = c.lockout_mut("newuser");
        assert_eq!(c.lockout_state("alice").consecutive_failures(), 1);
    }
}

#[cfg(test)]
mod login6_tests {
    use super::*;
    #[test]
    fn login6_unbound_entry_never_retroactively_bound() {
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        c.selected_user = 1;
        assert!(!c.entry_push('x'));
        assert!(c.entry.is_empty());
    }
    #[test]
    fn login6_power_forged_and_planned_guards() {
        let mut p = PowerMenu::default();
        p.request_at(PowerAction::ShutDown, 100);
        p.other_sessions_at_request = None;
        p.other_sessions = 9;
        assert!(!p.confirmation_pending(101));
        assert_eq!(p.confirm_at(101), None);
        let mut p = PowerMenu::default();
        p.request_at(PowerAction::ShutDown, 100);
        assert!(p.confirm_at(101).is_some());
        p.request(PowerAction::Sleep);
        assert_eq!(
            p.phase,
            PowerPhase::PlannedNotExecuted(PowerAction::ShutDown)
        );
    }
    #[test]
    fn login6_locale_territory_fallback() {
        assert_eq!(
            LocalePicker::from_lang("de_AT.UTF-8").locale().code,
            "de_DE.UTF-8"
        );
        assert_eq!(
            LocalePicker::from_lang("es_MX.UTF-8").locale().code,
            "es_ES.UTF-8"
        );
        assert_eq!(
            LocalePicker::from_lang("fr_CA.UTF-8").locale().code,
            "fr_FR.UTF-8"
        );
    }
    #[test]
    fn login6_note_auth_identity_gate_and_churn() {
        let mut users = sample_users();
        users[0].sample = false;
        users.push(users[0].clone());
        let mut c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        assert_eq!(c.note_auth_failure_known("roshan", 100), None, "duplicate");
        c.users.pop();
        assert!(c.note_auth_failure_known("roshan", 100).is_some());
        c.users[0].sample = true;
        assert_eq!(c.note_auth_failure_known("roshan", 100), None, "sample");
        // Churn: active lockout for departed user survives cap pressure.
        c.users[0].sample = false;
        for i in 0..511 {
            let mut st = LockoutState::default();
            st.record_failure(&c.policy, 100);
            c.lockouts.push((format!("gone{i}"), st));
        }
        let _ = c.lockout_mut("roshan");
        assert!(c.lockout_state("gone0").consecutive_failures() > 0);
    }
}

#[cfg(test)]
mod login7_tests {
    use super::*;
    #[test]
    fn login7_numeric_territory_locale() {
        let p = LocalePicker::from_lang("es_419.UTF-8");
        assert_eq!(p.locale().code, "es_ES.UTF-8");
        assert_eq!(p.keyboard().code, "es");
    }
    #[test]
    fn login7_power_warning_and_replace_after_sessions_rise() {
        let mut p = PowerMenu::default();
        p.other_sessions = 1;
        p.request_at(PowerAction::ShutDown, 100);
        assert!(p.warning_at(101).is_some());
        p.other_sessions = 2;
        assert!(!p.confirmation_pending(101));
        assert_eq!(p.warning_at(101), None);
        assert_eq!(p.warning(), None);
        // Dead dialog is replaceable, not a trap.
        p.request_at(PowerAction::Restart, 102);
        assert_eq!(p.phase, PowerPhase::Confirming(PowerAction::Restart));
        assert!(p.confirmation_pending(103));
    }
    #[test]
    fn login7_family_offset_only_change_wipes_entry() {
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        c.set_family_gate(None, 0);
        assert!(c.entry_push('x'));
        c.set_family_gate(None, 60);
        assert!(c.entry.is_empty(), "offset-only change left entry sitting");
        assert!(c.entry_push('y'));
        c.set_family_gate_load_error(None, 120);
        assert!(c.entry.is_empty());
    }
}

#[cfg(test)]
mod login8_tests {
    use super::*;

    fn real() -> GreeterController {
        GreeterController::new(
            vec![
                LoginUser::new("alice", "Alice", 1000, "/bin/bash", "", false),
                LoginUser::new("bob", "Bob", 1001, "/bin/bash", "", false),
            ],
            vec![DesktopSession {
                id: "gnome".into(),
                name: "GNOME".into(),
                kind: SessionKind::Wayland,
                exec: "/usr/bin/gnome-session".into(),
                source: "/usr/share/wayland-sessions/gnome.desktop".into(),
            }],
            "passwd".into(),
            "sessions".into(),
        )
    }

    struct PanicAuth;
    impl LoginAuthenticator for PanicAuth {
        fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
            panic!("authenticator consulted for a refused target")
        }
        fn backend_label(&self) -> &'static str {
            "panic"
        }
    }

    #[test]
    fn login8_secure_entry_kind_locked_and_invisible_fillers_refused() {
        let mut e = SecureEntry::new();
        assert_eq!(e.kind(), None);
        for c in "1234".chars() {
            assert!(e.push(CredentialKind::Pin, c));
        }
        assert_eq!(e.kind(), Some(CredentialKind::Pin));
        // A PIN in the buffer cannot be extended as a password.
        assert!(!e.push(CredentialKind::Password, 'x'));
        assert_eq!(e.as_str(), "1234");
        // Emptying releases the kind lock.
        for _ in 0..4 {
            assert!(e.backspace());
        }
        assert_eq!(e.kind(), None);
        assert!(e.push(CredentialKind::Password, 'x'));
        assert!(!e.push(CredentialKind::Pin, '1'));
        assert_eq!(e.take_string(), "x");
        assert_eq!(e.kind(), None);
        for c in ['\u{16fe4}', '\u{1d159}'] {
            let mut e = SecureEntry::new();
            assert!(
                !e.push(CredentialKind::Password, c) && e.is_empty(),
                "invisible U+{:04X} accepted",
                c as u32
            );
        }
    }

    #[test]
    fn login8_debug_caps_username_and_wipe_string_zeroes() {
        let u = LoginUser::new("a".repeat(500), "Alice", 1000, "/bin/bash", "hint", false);
        let d = format!("{u:?}");
        assert!(!d.contains(&"a".repeat(65)), "debug dumped username: {d}");
        let mut s = String::with_capacity(64);
        s.push_str("secret-token");
        wipe_string(&mut s);
        assert_eq!(s.len(), "secret-token".len());
        assert!(s.bytes().all(|b| b == 0), "wipe left live bytes");
    }

    #[test]
    fn login8_identity_shape_rules() {
        for bad in [
            "+alice", "@alice", "$alice", "alice-", "alice+", "alice@", "a@b@c", "a$b", "a$$",
            "alice.",
        ] {
            assert!(!valid_identity(bad), "{bad:?} accepted");
        }
        for good in [
            "alice",
            "_alice",
            "user@domain",
            "machine$",
            "org.gnome.Shell",
        ] {
            assert!(valid_identity(good), "{good:?} refused");
        }
    }

    #[test]
    fn login8_typing_refused_for_oversized_readout_and_binding_fields() {
        // Oversized readout: preview typing refuses too, not
        // only secure typing / submit.
        let users: Vec<LoginUser> = (0..513)
            .map(|i| {
                LoginUser::new(
                    format!("user{i}"),
                    "User",
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let mut c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        assert!(!c.entry_push('x'), "typed into oversized readout");
        assert!(c.entry.is_empty());
        // Oversized Exec= must not be cloned into the binding.
        let mut c = real();
        c.sessions[0].exec = "x".repeat(513);
        assert!(!c.entry_push('x'));
        assert!(c.entry_binding.is_none());
        assert_eq!(
            c.signin_blocked_reason(0),
            Some("session readout is oversized; sign-in refused")
        );
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        assert_eq!(c.submit(&mut PanicAuth, 0), SubmitResult::InvalidIdentity);
        // Oversized display name: submit mirrors the predicate.
        let mut c = real();
        c.users[0].display_name = "A".repeat(257);
        assert!(c.signin_blocked_reason(0).is_some());
        assert!(!c.entry_push('x'));
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        assert_eq!(c.submit(&mut PanicAuth, 0), SubmitResult::InvalidIdentity);
        assert!(c.entry.is_empty());
    }

    #[test]
    fn login8_backspace_and_stale_binding_wipe_secret() {
        // Backspace after the target became invalid wipes.
        let mut c = real();
        c.enable_secure_entry();
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        c.users[0].sample = true;
        assert!(!c.entry_backspace());
        assert!(c.secure_entry().unwrap().is_empty());
        assert!(c.entry.is_empty());
        // Backspace in a signed-in phase wipes, never edits.
        let mut c = real();
        c.enable_secure_entry();
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        c.phase = GreeterPhase::SignedInDemo;
        assert!(!c.entry_backspace());
        assert!(c.secure_entry().unwrap().is_empty());
        // Stale binding from direct clears is wiped on the
        // next keystroke even when that keystroke is refused.
        let mut c = real();
        c.enable_secure_entry();
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        c.entry.clear();
        c.secure_entry_mut().unwrap().clear();
        assert!(c.entry_binding.is_some(), "stale binding setup");
        assert!(!c.entry_push('\n'));
        assert!(c.entry_binding.is_none(), "stale binding left sitting");
    }

    #[test]
    fn login8_secure_kind_desync_refused() {
        let mut c = real();
        c.enable_secure_entry();
        for ch in "1234".chars() {
            assert!(c.entry_push(ch));
        }
        // Same length, different kind, via direct access.
        let secure = c.secure_entry_mut().unwrap();
        secure.clear();
        for ch in "9876".chars() {
            assert!(secure.push(CredentialKind::Pin, ch));
        }
        assert!(c.greetd_blocked_reason(0).is_some(), "kind desync passed");
        assert!(!c.entry_push('x'));
        assert!(c.secure_entry().unwrap().is_empty());
        assert!(c.entry.is_empty());
    }

    #[test]
    fn login8_announcement_names_target_when_label_empty_or_oversized() {
        let mut c = real();
        c.users[0].display_name = "\u{202e}\u{200b}".into();
        assert!(!c.select_user(0));
        assert!(
            c.announcement.contains("alice"),
            "empty label announced nobody: {}",
            c.announcement
        );
        c.sessions[0].name = String::new();
        assert!(!c.select_session(0));
        assert!(
            c.announcement.contains("gnome"),
            "empty session name announced nothing: {}",
            c.announcement
        );
        // Oversized readout: duplicate scan is skipped and
        // the username disambiguates instead.
        let users: Vec<LoginUser> = (0..600)
            .map(|i| {
                LoginUser::new(
                    format!("user{i}"),
                    "Alice",
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let mut c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        assert!(!c.select_user(0));
        assert!(
            c.announcement.contains("(user0)"),
            "oversized readout announcement ambiguous: {}",
            c.announcement
        );
    }

    #[test]
    fn login8_family_gate_and_error_retention_capped() {
        let mut c = real();
        let gate = FamilyGate {
            child: "x".repeat(300),
            date: "1970-01-01".into(),
            hour: 0,
            decision: GateDecision::Allowed,
            remaining_mins: None,
            category: None,
            app: None,
            writer_pid: None,
            updated_epoch_secs: None,
        };
        c.set_family_gate(Some(gate), 0);
        assert!(c.family_gate().is_none(), "oversized gate retained");
        assert!(c.family_gate_error().is_some());
        assert_eq!(
            c.family_verdict(0),
            Some(GateVerdict::Blocked(GateDecision::CorruptState))
        );
        // Load-error text is capped, and reinstalling the
        // same oversized error does not wipe typing again.
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        c.set_family_gate_load_error(Some("e".repeat(10_000)), 0);
        let stored = c.family_gate_error().unwrap();
        assert!(stored.chars().count() <= 257, "error retained whole");
        assert!(stored.ends_with('\u{2026}'), "truncation unmarked");
        assert!(c.entry_push('x'));
        c.set_family_gate_load_error(Some("e".repeat(10_000)), 0);
        assert_eq!(c.entry.len(), 1, "identical error reinstall wiped entry");
        // Source labels capped at construction.
        let c = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "u".repeat(10_000),
            "s".repeat(10_000),
        );
        assert!(c.users_source.chars().count() <= 257);
        assert!(c.sessions_source.chars().count() <= 257);
    }

    #[test]
    fn login8_lockout_eviction_prefers_departed_and_caps_outcome_names() {
        let mut c = real();
        let locked = |policy: &LockoutPolicy| {
            let mut st = LockoutState::default();
            for i in 0..4 {
                st.record_failure(policy, 100 + i);
            }
            st
        };
        let policy = c.policy;
        c.lockouts.push(("alice".into(), locked(&policy)));
        for i in 0..511 {
            c.lockouts.push((format!("gone{i}"), locked(&policy)));
        }
        let _ = c.lockout_mut("newuser");
        assert_eq!(
            c.lockout_state("alice").consecutive_failures(),
            4,
            "present user's throttling evicted before departed"
        );
        assert_eq!(c.lockout_state("gone0").consecutive_failures(), 0);
        assert_eq!(c.lockouts.len(), 512);
        // Unbounded outcome/state usernames never scan/record.
        let mut c = real();
        c.enable_secure_entry();
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        assert_eq!(c.note_auth_failure_known(&"x".repeat(10_000), 0), None);
        assert!(c.secure_entry().unwrap().is_empty());
        assert_eq!(
            c.lockout_state(&"x".repeat(10_000)).consecutive_failures(),
            0
        );
    }

    #[test]
    fn login8_sign_out_demo_secure_resets_phase() {
        let mut c = real();
        c.enable_secure_entry();
        for ch in "secret".chars() {
            assert!(c.entry_push(ch));
        }
        c.phase = GreeterPhase::SignedInDemo;
        c.sign_out_demo();
        assert_eq!(c.phase, GreeterPhase::Greeter);
        assert!(c.secure_entry().unwrap().is_empty());
    }

    #[test]
    fn login8_power_forged_deadline_and_double_confirm() {
        // A forged far-future deadline is outside the
        // confirmation window and cannot confirm.
        let mut p = PowerMenu::default();
        p.phase = PowerPhase::Confirming(PowerAction::ShutDown);
        p.confirm_deadline_unix = Some(1_000_000);
        p.other_sessions_at_request = Some(0);
        assert_eq!(p.confirm_at(1_000), None);
        assert_eq!(p.phase, PowerPhase::Idle);
        // A confirmed plan cannot be confirmed twice.
        let mut p = PowerMenu::default();
        p.request_at(PowerAction::Restart, 100);
        assert!(p.confirm_at(101).is_some());
        assert_eq!(p.confirm_at(102), None);
        assert_eq!(
            p.phase,
            PowerPhase::PlannedNotExecuted(PowerAction::Restart)
        );
    }

    #[test]
    fn login8_locale_grammar_edges() {
        assert_eq!(
            LocalePicker::from_lang("C.UTF-8@euro").locale().code,
            "en_US.UTF-8"
        );
        assert_eq!(
            LocalePicker::from_lang("de_de.UTF-8").locale().code,
            "en_US.UTF-8"
        );
        assert_eq!(
            LocalePicker::from_lang("es_419@euro").locale().code,
            "es_ES.UTF-8"
        );
        assert_eq!(
            LocalePicker::from_lang("en_001.UTF-8").locale().code,
            "en_US.UTF-8"
        );
    }
}

#[cfg(test)]
mod login_depth2_tests {
    use super::*;

    fn spare_is_zeroed(s: &String) -> bool {
        let spare = s.capacity() - s.len();
        // SAFETY: spare capacity is allocated and uniquely owned.
        let slice = unsafe { std::slice::from_raw_parts(s.as_ptr().add(s.len()), spare) };
        slice.iter().all(|b| *b == 0)
    }

    #[test]
    fn depth2_debug_neutralises_hostile_chars_before_cap() {
        let u = LoginUser::new(
            "al\nice\u{202e}bob",
            "Al\u{200b}ice",
            1000,
            "/bin/bash",
            "hint",
            false,
        );
        let d = format!("{u:?}");
        assert!(
            !d.contains('\n') && !d.contains('\u{202e}') && !d.contains('\u{200b}'),
            "{d}"
        );
        // Raw username/display name never ride into Debug.
        assert!(
            !d.contains("alice") && !d.contains("bob") && d.contains("<redacted>"),
            "{d}"
        );
        let s = DesktopSession {
            id: "gno\u{202e}me".into(),
            name: "GN\nOME".into(),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/x --token hunter2".into(),
            source: "/x".into(),
        };
        let d = format!("{s:?}");
        assert!(
            !d.contains("hunter2")
                && !d.contains("gno")
                && !d.contains("GN")
                && !d.contains('\u{202e}'),
            "{d}"
        );
    }

    #[test]
    fn depth2_retained_strings_carry_no_spare_residue() {
        // Caller string with secret residue past its length.
        let mut name = String::with_capacity(64);
        name.push_str("alice-hunter2");
        name.truncate(5);
        let u = LoginUser::new(name, "Alice", 1000, "/bin/bash", "", false);
        assert!(spare_is_zeroed(&u.username), "spare residue retained");
        // capped_text retained path wipes spare; truncated
        // path still caps and marks.
        let mut label = String::with_capacity(64);
        label.push_str("source-hunter2");
        label.truncate(6);
        let capped = capped_text(label, 256);
        assert_eq!(capped, "source");
        assert!(spare_is_zeroed(&capped), "capped spare residue");
        let capped = capped_text("x".repeat(300), 256);
        assert_eq!(capped.chars().count(), 256);
        assert!(capped.ends_with('\u{2026}'));
    }

    #[test]
    fn depth2_identical_gate_reinstall_keeps_entry_changed_wipes() {
        let mut c =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let gate = |child: &str| FamilyGate {
            child: child.into(),
            date: "1970-01-01".into(),
            hour: 0,
            decision: GateDecision::Allowed,
            remaining_mins: None,
            category: None,
            app: None,
            writer_pid: None,
            updated_epoch_secs: None,
        };
        c.set_family_gate(Some(gate("alice")), 0);
        assert!(c.entry_push('x'));
        c.set_family_gate(Some(gate("alice")), 0);
        assert_eq!(c.entry.len(), 1, "identical reinstall wiped entry");
        c.set_family_gate(Some(gate("bob")), 0);
        assert_eq!(c.entry.len(), 0, "changed gate kept entry");
        assert_eq!(c.family_gate().unwrap().child, "bob");
        c.set_family_gate_load_error(Some("boom".into()), 0);
        assert!(c.family_gate().is_none());
    }
}

#[cfg(test)]
mod login_residual_model_tests {
    use super::*;

    #[test]
    fn residual_debug_never_leaks_identity_or_secret() {
        let u = LoginUser::new(
            "alicex",
            "Alice password=hunter2x",
            1000,
            "/bin/bash",
            "hint",
            false,
        );
        let d = format!("{u:?}");
        assert!(
            !d.contains("alicex") && !d.contains("Alice") && !d.contains("hunter2x"),
            "{d}"
        );
        let s = DesktopSession {
            id: "gnome-secret-id".into(),
            name: "GNOME token=hunter2x".into(),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/x".into(),
            source: "/x".into(),
        };
        let d = format!("{s:?}");
        assert!(
            !d.contains("gnome-secret-id") && !d.contains("GNOME") && !d.contains("hunter2x"),
            "{d}"
        );
    }

    #[test]
    fn residual_capped_text_redacts_before_cap_and_shrinkage() {
        // Secret straddling the 256 cap.
        let text = format!("{} password=hunter2x", "x".repeat(248));
        let capped = capped_text(text, 256);
        assert!(!capped.contains("hunter"), "{capped}");
        // Long secret shrinks, pulling a userinfo whose @
        // sits past the wide scan into the retained text.
        let text = format!("password={} alice:hunter2x@example.com", "y".repeat(600));
        let capped = capped_text(text, 256);
        assert!(
            !capped.contains("alice") && !capped.contains("hunter"),
            "{capped}"
        );
        let text = format!("password={} alice:hunter2x@example.com", "y".repeat(1900));
        let capped = capped_text(text, 256);
        assert!(
            !capped.contains("alice") && !capped.contains("hunter"),
            "{capped}"
        );
    }

    #[test]
    fn residual_announcement_redacts_secret_shaped_names() {
        let users = vec![LoginUser::new(
            "alicex",
            format!("{} password=hunter2x", "A".repeat(58)),
            1000,
            "/bin/bash",
            "",
            false,
        )];
        let mut c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        c.select_user(0);
        assert!(!c.announcement.contains("hunter"), "{}", c.announcement);
        let sessions = vec![DesktopSession {
            id: "gnome".into(),
            name: format!("{} https://alice:hunter2x@example.com", "B".repeat(40)),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/x".into(),
            source: "/x".into(),
        }];
        let mut c = GreeterController::new(sample_users(), sessions, "s".into(), "s".into());
        c.select_session(0);
        assert!(
            !c.announcement.contains("hunter") && !c.announcement.contains("alice:"),
            "{}",
            c.announcement
        );
    }
}

#[cfg(test)]
mod chief1141_tests {
    use super::*;

    #[test]
    fn chief1141_valid_identity_length_boundary() {
        assert!(valid_identity(&"a".repeat(256)));
        assert!(!valid_identity(&"a".repeat(257)));
        assert!(!valid_identity(&"a".repeat(1_000_000)));
        assert!(valid_identity("alice"));
        assert!(!valid_identity(""));
        assert!(!valid_identity("-alice"));
    }

    #[test]
    fn chief1141_initials_bounded_username() {
        let u = LoginUser::new(
            "a".repeat(1_000_000),
            "Alice Smith",
            1000,
            "/bin/bash",
            "",
            false,
        );
        assert_eq!(u.initials(), "AS");
    }

    #[test]
    fn chief1141_lockout_eviction_ignores_oversize_usernames() {
        // Readout usernames past the identity cap can never be a
        // lockout key; eviction must still work (and not hash
        // megabyte names into the known set).
        let users: Vec<LoginUser> = (0..512)
            .map(|i| {
                LoginUser::new(
                    format!("{}{i}", "u".repeat(100_000)),
                    "User",
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let mut c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        c.lockouts = (0..512)
            .map(|i| (format!("departed{i}"), LockoutState::default()))
            .collect();
        let _ = c.lockout_mut("newuser");
        assert!(c.lockouts.len() <= 512);
        assert!(c.lockouts.iter().any(|(id, _)| id == "newuser"));
    }
}
