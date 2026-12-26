//! Shared authentication-surface model for Crabby Login
//! (`crabby-login`) and Crabby Lock (`crabby-lock`): masked
//! credential entry, lockout/backoff, the authenticator boundary,
//! notification privacy and avatar initials, plus the shared
//! clock/date helpers in [`time`].
//!
//! SECURITY BOUNDARY (read before integrating): with default
//! features this crate does NOT handle, store or verify real
//! passwords or PINs, and it neither logs anyone in nor locks
//! any session. [`CredentialEntry`] deliberately tracks only the
//! *length* of what was typed so previews can draw masked dots;
//! characters are validated for class and discarded at the input
//! boundary. There is no password buffer, hash, file or log in
//! the default build.
//!
//! Three design-implementation subsets sit beside that model,
//! neither wired into the preview binaries:
//! - [`session_lock`]: the fail-closed ext-session-lock policy
//!   machine (when a lock may be claimed / unlock may be sent).
//!   No protocol or credential code.
//! - [`passkey`]: WebAuthn/passkey ceremony options,
//!   authenticator-data and client-data parsing, COSE_Key
//!   parsing, assertion signature verification (ES256/EdDSA/
//!   RS256), credential registry with clone detection, and a
//!   fail-closed backend seam. No CTAP2/platform authenticator
//!   or attestation-statement verification yet; every ceremony
//!   returns `BackendUnavailable`, never success.
//! - `greetd` (default-off `greetd-ipc` feature, no shipped
//!   binary enables it): greetd IPC framing/codec, the PAM
//!   conversation state machine and a Unix-socket transport.
//!   Verification is PAM inside greetd; the module only relays
//!   prompts/answers. See its module docs and
//!   `docs/LOGIN_LOCK_INTEGRATION.md` for the review gates that
//!   still stand before a greeter binary may enable it.
//!
//! Pure Rust; the only dependency is the workspace `foundation` crate (signature verification primitives). All state machines take `now`
//! (Unix seconds) as a parameter so lockout timing is
//! deterministic in tests.

pub mod family_gate;
#[cfg(feature = "greetd-ipc")]
pub mod greetd;
pub mod lock_policy;
pub mod passkey;
pub mod session_lock;
pub mod time;

// ---------- avatar initials ----------

/// Up-to-two-letter avatar initials drawn in a circle, from the
/// display name, falling back to `fallback` (e.g. username), then
/// `"?"`.
/// Display-spoofing format characters (bidi overrides/isolates,
/// zero-width, BOM) never belong in names, credentials or prompts
/// shown on a login/lock surface.
pub fn is_format_spoof(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
        '\u{00a0}' | '\u{00ad}' | '\u{1680}' | '\u{034f}' | '\u{061c}'
        | '\u{0600}'..='\u{0605}' | '\u{06dd}' | '\u{070f}'
        | '\u{0890}' | '\u{0891}' | '\u{08e2}'
        | '\u{110bd}' | '\u{110cd}'
        | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
        | '\u{180b}'..='\u{180f}' | '\u{2000}'..='\u{200f}'
        | '\u{2028}' | '\u{2029}'
        | '\u{202a}'..='\u{202e}' | '\u{202f}' | '\u{205f}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3000}'
        | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
        | '\u{fff9}'..='\u{fffc}' | '\u{ffa0}'
        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e0fff}' | '\u{13430}'..='\u{1343f}' | '\u{13441}' | '\u{13442}'
        | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

pub fn initials_for(display_name: &str, fallback: &str) -> String {
    // Only alphanumeric initials: a display name starting with a
    // control/bidi/emoji character must not paint spoofing glyphs
    // into the avatar, and uppercase expansion is capped at one
    // scalar so initials stay at most two characters wide.
    let mut out = String::new();
    // Bounded scan: a hostile display name must not make the
    // avatar path walk megabytes looking for an initial. The
    // bound applies before split_whitespace, which would
    // otherwise walk a megabyte of leading whitespace whole.
    let bounded: String = display_name.chars().take(4096).collect();
    for word in bounded.split_whitespace().take(64) {
        if out.chars().count() >= 2 {
            break;
        }
        // The 4096-char bound above is the scan cap; a
        // separate small budget exhausted by leading
        // punctuation painted the fallback identity's
        // initial for a name that had its own later.
        let found = word.chars().find(|c| c.is_alphanumeric());
        if let Some(c) = found {
            if let Some(up) = c.to_uppercase().next() {
                out.push(up);
            }
        }
    }
    if out.is_empty() {
        if let Some(c) = fallback.chars().take(512).find(|c| c.is_alphanumeric()) {
            if let Some(up) = c.to_uppercase().next() {
                out.push(up);
            }
        }
    }
    if out.is_empty() {
        out.push('?');
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationPrivacy {
    /// App, title and body all shown (opt-in only).
    ShowAll,
    /// App and title shown, body replaced. The safe default for a
    /// lock screen that other people can see.
    HideBody,
    /// Only a count is shown; no app, title or body.
    HideAll,
}

impl NotificationPrivacy {
    pub fn label(self) -> &'static str {
        match self {
            NotificationPrivacy::ShowAll => "Show content",
            NotificationPrivacy::HideBody => "Hide message text",
            NotificationPrivacy::HideAll => "Hide all notifications",
        }
    }
    /// The lock-screen default: bodies hidden until the user opts in.
    pub fn safe_default() -> Self {
        NotificationPrivacy::HideBody
    }
    /// Cycle toward *more* privacy, never wrapping from the
    /// most private setting to the most exposing: one extra
    /// tap on a cycle button must not publish notification
    /// bodies. `ShowAll` is opt-in through settings, not a
    /// cycle step.
    pub fn next(self) -> Self {
        match self {
            NotificationPrivacy::ShowAll => NotificationPrivacy::HideBody,
            NotificationPrivacy::HideBody => NotificationPrivacy::HideAll,
            NotificationPrivacy::HideAll => NotificationPrivacy::HideAll,
        }
    }
}

// ---------- credential entry (length only, by design) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    Pin,
    Password,
}

impl CredentialKind {
    pub fn label(self) -> &'static str {
        match self {
            CredentialKind::Pin => "PIN",
            CredentialKind::Password => "Password",
        }
    }
    pub fn min_len(self) -> usize {
        match self {
            CredentialKind::Pin => 4,
            CredentialKind::Password => 1,
        }
    }
    pub fn max_len(self) -> usize {
        match self {
            CredentialKind::Pin => 12,
            CredentialKind::Password => 128,
        }
    }
    pub fn other(self) -> Self {
        match self {
            CredentialKind::Pin => CredentialKind::Password,
            CredentialKind::Password => CredentialKind::Pin,
        }
    }
}

/// Masked credential field model.
///
/// The typed characters are intentionally NOT retained: `push`
/// validates the character class (digits for a PIN, non-control
/// for a password) and increments a counter, then discards the
/// character. A production build must hand the real buffer to the
/// OS authentication stack over a zeroizing, locked-memory path
/// that this preview does not implement; see
/// `docs/LOCK_SCREEN.md`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialEntry {
    // Private: direct assignment would bypass set_kind's
    // clearing and reinterpret a PIN entry as a password (or
    // leave a 128-char password length in a PIN entry).
    kind: CredentialKind,
    len: usize,
}

impl CredentialEntry {
    pub fn new(kind: CredentialKind) -> Self {
        Self { kind, len: 0 }
    }
    pub fn kind(&self) -> CredentialKind {
        self.kind
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// Accept one typed character into the masked field. Returns
    /// false when the character class is wrong or the field is
    /// full. The character itself is never stored.
    pub fn push(&mut self, c: char) -> bool {
        let ok = match self.kind {
            CredentialKind::Pin => c.is_ascii_digit(),
            CredentialKind::Password => !c.is_control() && !is_format_spoof(c),
        };
        if !ok || self.len >= self.kind.max_len() {
            return false;
        }
        self.len += 1;
        true
    }
    pub fn backspace(&mut self) -> bool {
        if self.len == 0 {
            return false;
        }
        self.len -= 1;
        true
    }
    pub fn clear(&mut self) {
        self.len = 0;
    }
    /// Switching kind always clears the entry: a PIN must never be
    /// silently reinterpreted as a password or vice versa.
    pub fn set_kind(&mut self, kind: CredentialKind) {
        self.kind = kind;
        self.len = 0;
    }
    pub fn is_submittable(&self) -> bool {
        self.len >= self.kind.min_len()
    }
    /// Masked rendering: one dot per character, capped for layout.
    pub fn masked(&self) -> String {
        "●".repeat(self.len.min(24))
    }
}

// ---------- lockout / backoff ----------

/// Failed-attempt throttling. The first `free_attempts` failures
/// are unthrottled; each further failure locks entry for
/// `base_secs * 2^n`, capped at `max_secs`. This mirrors the
/// shape of PAM `faillock` / Windows account-lockout policy; in
/// production the OS stack owns the real counters (they must
/// survive process restart and user switching).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockoutPolicy {
    pub free_attempts: u32,
    pub base_secs: i64,
    pub max_secs: i64,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        Self {
            free_attempts: 3,
            base_secs: 5,
            max_secs: 300,
        }
    }
}

impl LockoutPolicy {
    /// Lockout duration after `failures` consecutive failures
    /// (0 while within the free allowance).
    pub fn delay_after(&self, failures: u32) -> i64 {
        // An absurd free allowance is a hostile/buggy policy
        // too: clamp it (as base/max are clamped below) so it
        // cannot disable lockout entirely. 20 matches the
        // lock-policy writer's max attempts; 100 unthrottled
        // guesses is 1% of a 4-digit PIN space per cycle.
        let free_attempts = self.free_attempts.min(20);
        if failures <= free_attempts {
            return 0;
        }
        // A hostile/buggy policy (non-positive or inverted bounds)
        // must fail closed with a real delay, never with zero or a
        // negative "lockout" that lets guessing continue.
        // Floor the cap too: a 1s cap is ~86k guesses/day, a
        // nonzero delay that throttles nothing meaningful.
        let cap = self.max_secs.clamp(5, 86_400);
        let n = failures - free_attempts - 1;
        // Base floor matches cap floor: first lockout is at
        // least 5s however the policy was hand-built.
        let mut delay = self.base_secs.clamp(5.min(cap), cap);
        for _ in 0..n.min(30) {
            delay = delay.saturating_mul(2);
            if delay >= cap {
                return cap;
            }
        }
        delay.min(cap)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LockoutState {
    // Private: a hand-built/deserialized state must go
    // through `restored`, which refuses shapes that would
    // silently reset throttling.
    consecutive_failures: u32,
    locked_until_unix: Option<i64>,
}

impl LockoutState {
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }
    pub fn locked_until_unix(&self) -> Option<i64> {
        self.locked_until_unix
    }
    /// Restore persisted state, fail-closed: absurd failure
    /// counts and lockout ends more than a day past `now`
    /// (or before the epoch) are not writer output and yield
    /// a locked state instead of a reset one.
    pub fn restored(
        consecutive_failures: u32,
        locked_until_unix: Option<i64>,
        now_unix: i64,
    ) -> Self {
        let sane_until =
            locked_until_unix.is_none_or(|u| (0..=now_unix.saturating_add(86_400)).contains(&u));
        if consecutive_failures > 1_000 || !sane_until {
            return Self {
                consecutive_failures: 1_000,
                locked_until_unix: Some(now_unix.saturating_add(300)),
            };
        }
        Self {
            consecutive_failures,
            locked_until_unix,
        }
    }
    pub fn remaining_secs(&self, now_unix: i64) -> i64 {
        self.locked_until_unix
            .map(|until| until.saturating_sub(now_unix).max(0))
            .unwrap_or(0)
    }
    pub fn is_locked_out(&self, now_unix: i64) -> bool {
        self.remaining_secs(now_unix) > 0
    }
    /// Record a rejected attempt. Attempts made while already
    /// locked out are refused by the controller before reaching
    /// here, so they never extend the lockout.
    pub fn record_failure(&mut self, policy: &LockoutPolicy, now_unix: i64) -> i64 {
        // Attempts during an active lockout neither count nor
        // extend it (enforced here, not left to the controller):
        // otherwise an attacker can keep a victim locked out
        // forever, and a buggy caller can inflate the counter.
        let remaining = self.remaining_secs(now_unix);
        if remaining > 0 {
            return remaining;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay = policy.delay_after(self.consecutive_failures);
        self.locked_until_unix = if delay > 0 {
            Some(now_unix.saturating_add(delay))
        } else {
            None
        };
        delay
    }
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.locked_until_unix = None;
    }
}

// ---------- authenticator boundary ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthOutcome {
    Accepted,
    Rejected,
    /// No OS authentication backend is wired up. This must never
    /// be treated as a wrong credential (no lockout penalty) and
    /// never as success (fail closed).
    BackendUnavailable,
}

/// What an authenticator is told about one attempt. Note what is
/// NOT here: the credential itself. This preview passes only the
/// entry length, because it never retains the credential. A
/// production backend replaces this trait with one that owns the
/// secure buffer and the PAM/greetd (Linux), Winlogon (Windows) or
/// loginwindow (macOS) conversation; it does not widen this one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthContext<'a> {
    pub user_id: &'a str,
    /// Desktop session being started (login) or `None` (lock:
    /// the session already exists).
    pub session_id: Option<&'a str>,
    pub kind: CredentialKind,
    pub entry_len: usize,
}

/// The seam where a real OS authentication stack plugs in.
pub trait Authenticator {
    fn verify(&mut self, ctx: &AuthContext<'_>) -> AuthOutcome;
    fn backend_label(&self) -> &'static str;
}

/// Default authenticator: no backend, always unavailable, fail
/// closed. This is what ships until a platform backend exists.
/// The label is surface-specific ("does not log you in" on the
/// greeter, "does not lock your session" on the lock screen) and
/// must stay honest wherever it is shown.
pub struct UnavailableAuthenticator {
    label: &'static str,
}

impl UnavailableAuthenticator {
    pub fn new(label: &'static str) -> Self {
        Self { label }
    }
}

impl Authenticator for UnavailableAuthenticator {
    fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
        AuthOutcome::BackendUnavailable
    }
    fn backend_label(&self) -> &'static str {
        // Not caller-trusted either: an unavailable stub
        // wired in with a real backend's name ("PAM (real)")
        // must still read as unavailable. Only labels that
        // lead with their honesty qualifier pass through.
        let lower = self.label.to_ascii_lowercase();
        if lower.starts_with("preview")
            || lower.starts_with("no ")
            || lower.starts_with("test stub")
            || lower.starts_with("unavailable")
        {
            self.label
        } else {
            "No authentication backend wired (stub)"
        }
    }
}

/// Demo-only authenticator for previewing the flow. It accepts any
/// submittable entry, or rejects everything when `reject_all` is
/// set (to preview lockout). It verifies nothing, must be labelled
/// as a demo wherever it appears, and must never ship as a real
/// backend (feature-gate it off in production builds).
pub struct DemoAuthenticator {
    pub reject_all: bool,
    label: &'static str,
}

impl DemoAuthenticator {
    pub fn new(reject_all: bool, label: &'static str) -> Self {
        Self { reject_all, label }
    }
}

impl Authenticator for DemoAuthenticator {
    fn verify(&mut self, ctx: &AuthContext<'_>) -> AuthOutcome {
        // Identities are exact: a padded or space-bearing
        // user/session id is a different identity, not one to
        // trim into acceptance on a login surface.
        let identity_ok = |s: &str| {
            !s.is_empty()
                && s.len() <= 256
                && !s
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || is_format_spoof(c))
        };
        if self.reject_all
            || !identity_ok(ctx.user_id)
            || ctx.session_id.is_some_and(|s| !identity_ok(s))
            || ctx.entry_len < ctx.kind.min_len()
            || ctx.entry_len > ctx.kind.max_len()
        {
            AuthOutcome::Rejected
        } else {
            AuthOutcome::Accepted
        }
    }
    fn backend_label(&self) -> &'static str {
        // The label is not caller-trusted: a demo wired in
        // with a real backend's name must still read as a
        // demo wherever it is shown. Merely containing the
        // substring is not enough ("Not a demo — real PAM",
        // "Democratic PAM"): the honesty qualifier must
        // lead the label.
        let lower = self.label.to_ascii_lowercase();
        let leads = ["demo", "preview"].iter().any(|word| {
            lower
                .strip_prefix(word)
                .is_some_and(|rest| rest.chars().next().is_none_or(|c| !c.is_alphanumeric()))
        });
        if leads {
            self.label
        } else {
            "DEMO authenticator (not a real backend)"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_is_length_only_and_kind_checked() {
        let mut e = CredentialEntry::new(CredentialKind::Pin);
        assert!(e.push('1'));
        assert!(!e.push('a'), "PIN rejects non-digits");
        assert_eq!(e.len(), 1);
        assert_eq!(e.masked(), "\u{25cf}");
        e.set_kind(CredentialKind::Password);
        assert!(e.is_empty(), "kind switch clears");
        assert!(!e.is_submittable());
        for c in "hunter2!".chars() {
            assert!(e.push(c));
        }
        assert!(e.is_submittable());
        assert!(!e.push('\n'), "control chars rejected");
    }

    #[test]
    fn lockout_backoff_is_saturating_and_capped() {
        let p = LockoutPolicy::default();
        assert_eq!(p.delay_after(0), 0);
        assert_eq!(p.delay_after(p.free_attempts), 0);
        let first = p.delay_after(p.free_attempts + 1);
        assert!(first > 0);
        assert!(p.delay_after(p.free_attempts + 2) > first);
        assert_eq!(p.delay_after(10_000), p.max_secs);
        let mut s = LockoutState::default();
        for i in 0..=p.free_attempts {
            s.record_failure(&p, 1_000 + i as i64);
        }
        assert!(s.is_locked_out(1_000 + p.free_attempts as i64));
        s.record_success();
        assert!(!s.is_locked_out(2_000));
        assert_eq!(s.consecutive_failures(), 0);
    }

    #[test]
    fn stubs_fail_closed_or_demo_labelled() {
        let ctx = AuthContext {
            user_id: "roshan",
            session_id: Some("crabby-shell"),
            kind: CredentialKind::Password,
            entry_len: 8,
        };
        let mut un = UnavailableAuthenticator::new("preview only");
        assert_eq!(un.verify(&ctx), AuthOutcome::BackendUnavailable);
        assert_eq!(un.backend_label(), "preview only");
        let mut demo = DemoAuthenticator::new(true, "demo");
        assert_eq!(demo.verify(&ctx), AuthOutcome::Rejected);
        demo.reject_all = false;
        assert_eq!(demo.verify(&ctx), AuthOutcome::Accepted);
    }

    #[test]
    fn hostile_policy_and_clock_fail_closed() {
        for policy in [
            LockoutPolicy {
                free_attempts: 0,
                base_secs: 0,
                max_secs: 0,
            },
            LockoutPolicy {
                free_attempts: 0,
                base_secs: -5,
                max_secs: -1,
            },
            LockoutPolicy {
                free_attempts: 1,
                base_secs: i64::MAX,
                max_secs: i64::MAX,
            },
            LockoutPolicy {
                free_attempts: 0,
                base_secs: 100,
                max_secs: 10,
            },
        ] {
            assert!(policy.delay_after(50) >= 1, "{policy:?}");
            assert!(policy.delay_after(50) <= 86_400, "{policy:?}");
        }
        let p = LockoutPolicy::default();
        let mut s = LockoutState {
            consecutive_failures: 9,
            locked_until_unix: Some(i64::MAX),
        };
        // Restored hostile state fails closed, never resets.
        let r = LockoutState::restored(u32::MAX, None, 1_000);
        assert!(r.is_locked_out(1_000));
        assert_eq!(
            LockoutState::restored(2, Some(900), 1_000).consecutive_failures(),
            2
        );
        assert_eq!(s.remaining_secs(i64::MIN), i64::MAX);
        // Failure during lockout does not extend or count.
        let before = s;
        assert!(s.record_failure(&p, 1_000) > 0);
        assert_eq!(s, before);
        // Overflow-safe lockout end.
        let mut s = LockoutState::default();
        for _ in 0..10 {
            s.record_failure(&p, i64::MAX - 10);
            s.locked_until_unix = None;
        }
        s.record_failure(&p, i64::MAX - 10);
        assert_eq!(s.locked_until_unix, Some(i64::MAX));
    }

    #[test]
    fn demo_never_accepts_unsubmittable_or_anonymous() {
        let mut demo = DemoAuthenticator::new(false, "demo");
        for ctx in [
            AuthContext {
                user_id: "",
                session_id: None,
                kind: CredentialKind::Password,
                entry_len: 8,
            },
            AuthContext {
                user_id: "u",
                session_id: None,
                kind: CredentialKind::Pin,
                entry_len: 3,
            },
            AuthContext {
                user_id: "u",
                session_id: None,
                kind: CredentialKind::Pin,
                entry_len: 99,
            },
            AuthContext {
                user_id: "  ",
                session_id: None,
                kind: CredentialKind::Password,
                entry_len: 8,
            },
        ] {
            assert_eq!(demo.verify(&ctx), AuthOutcome::Rejected);
        }
        // Bidi/zero-width spoofing chars are not credential input.
        let mut e = CredentialEntry::new(CredentialKind::Password);
        for c in ['\u{202e}', '\u{200b}', '\u{feff}', '\u{7f}'] {
            assert!(!e.push(c), "{c:?}");
        }
        assert_eq!(initials_for("\u{202e}evil Name", ""), "EN");
        assert_eq!(initials_for("ßeta", ""), "S");
        assert_eq!(
            NotificationPrivacy::safe_default(),
            NotificationPrivacy::HideBody
        );
    }

    #[test]
    fn hostile_free_attempts_and_demo_spoof_ids_fail_closed() {
        // An absurd free allowance must not disable lockout.
        let p = LockoutPolicy {
            free_attempts: u32::MAX,
            base_secs: 5,
            max_secs: 300,
        };
        assert!(p.delay_after(1_000) > 0);
        // Demo must not accept spoofing/control identity text.
        let mut demo = DemoAuthenticator::new(false, "demo");
        for ctx in [
            AuthContext {
                user_id: "evil\u{202e}",
                session_id: None,
                kind: CredentialKind::Password,
                entry_len: 8,
            },
            AuthContext {
                user_id: "user",
                session_id: Some("sess\u{1b}[2J"),
                kind: CredentialKind::Password,
                entry_len: 8,
            },
        ] {
            assert_eq!(demo.verify(&ctx), AuthOutcome::Rejected);
        }
    }

    #[test]
    fn privacy_and_initials() {
        assert_eq!(
            NotificationPrivacy::HideBody.next(),
            NotificationPrivacy::HideAll
        );
        assert_eq!(initials_for("Roshan Kumar Singh", "roshan"), "RK");
        assert_eq!(initials_for("", "roshan"), "R");
        assert_eq!(initials_for("", ""), "?");
    }
}

#[cfg(test)]
mod proof57_tests {
    use super::*;
    #[test]
    fn proof57_invisible_spoof_set_and_initials_scan() {
        for c in [
            '\u{17b4}',
            '\u{17b5}',
            '\u{2061}',
            '\u{2064}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2800}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0041}',
        ] {
            assert!(is_format_spoof(c), "{c:?} must be spoof kit");
            let mut e = CredentialEntry::new(CredentialKind::Password);
            assert!(!e.push(c), "{c:?} not credential input");
        }
        let mut demo = DemoAuthenticator::new(false, "demo");
        assert_eq!(
            demo.verify(&AuthContext {
                user_id: "user\u{2800}",
                session_id: None,
                kind: CredentialKind::Password,
                entry_len: 8
            }),
            AuthOutcome::Rejected
        );
        assert_eq!(initials_for("!!! ??? ### $$$ Roshan Kumar", ""), "RK");
    }
    #[test]
    fn proof93_format_spoof_extended_set() {
        for c in [
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
        ] {
            assert!(is_format_spoof(c), "{c:?} must be spoof kit");
            let mut e = CredentialEntry::new(CredentialKind::Password);
            assert!(!e.push(c), "{c:?} accepted as password char");
        }
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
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
            assert!(is_format_spoof(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_format_spoof('a')));
    }
    #[test]
    fn proof140_demo_identity_is_exact_not_padded() {
        let mut demo = DemoAuthenticator::new(false, "demo");
        let base = AuthContext {
            user_id: "alice",
            session_id: Some("crabby-shell"),
            kind: CredentialKind::Password,
            entry_len: 8,
        };
        assert_eq!(demo.verify(&base), AuthOutcome::Accepted);
        for user_id in [" alice", "alice ", "al ice", "\talice"] {
            assert_eq!(
                demo.verify(&AuthContext { user_id, ..base }),
                AuthOutcome::Rejected,
                "{user_id:?}"
            );
        }
        for session_id in [
            Some(" crabby-shell"),
            Some("crabby shell"),
            Some("crabby-shell "),
        ] {
            assert_eq!(
                demo.verify(&AuthContext { session_id, ..base }),
                AuthOutcome::Rejected,
                "{session_id:?}"
            );
        }
    }
}

#[cfg(test)]
mod auth3_tests {
    use super::*;

    #[test]
    fn auth3_remaining_format_spoof_set() {
        for c in [
            '\u{600}',
            '\u{605}',
            '\u{6dd}',
            '\u{70f}',
            '\u{890}',
            '\u{891}',
            '\u{8e2}',
            '\u{110bd}',
            '\u{110cd}',
            '\u{e0080}',
            '\u{e01f0}',
        ] {
            assert!(is_format_spoof(c), "{c:?} must be refused");
        }
        assert!(!is_format_spoof('a'));
    }
}

#[cfg(test)]
mod auth4_tests {
    use super::*;
    #[test]
    fn auth4_entry_kind_sealed_and_privacy_never_wraps_to_showall() {
        let mut e = CredentialEntry::new(CredentialKind::Pin);
        for c in "1234".chars() {
            assert!(e.push(c));
        }
        assert_eq!(e.kind(), CredentialKind::Pin);
        e.set_kind(CredentialKind::Password);
        assert!(e.is_empty() && e.kind() == CredentialKind::Password);
        assert_eq!(
            NotificationPrivacy::HideAll.next(),
            NotificationPrivacy::HideAll
        );
        assert_eq!(
            DemoAuthenticator::new(false, "Windows Hello").backend_label(),
            "DEMO authenticator (not a real backend)"
        );
        assert!(is_format_spoof('\u{13441}') && is_format_spoof('\u{13442}'));
        // Hostile policy floors are meaningful, not just nonzero.
        let p = LockoutPolicy {
            free_attempts: u32::MAX,
            base_secs: 1,
            max_secs: 1,
        };
        assert_eq!(p.delay_after(20), 0);
        assert!(p.delay_after(21) >= 5);
        // Bounded initials scan over whitespace flood.
        let flood = " ".repeat(1_000_000);
        assert_eq!(initials_for(&flood, "roshan"), "R");
    }
}

#[cfg(test)]
mod auth6_tests {
    use super::*;

    #[test]
    fn auth6_stub_labels_must_lead_with_honesty_qualifier() {
        assert_eq!(
            DemoAuthenticator::new(false, "Not a demo — real PAM backend").backend_label(),
            "DEMO authenticator (not a real backend)"
        );
        assert_eq!(
            DemoAuthenticator::new(false, "Democratic PAM").backend_label(),
            "DEMO authenticator (not a real backend)"
        );
        assert_eq!(
            DemoAuthenticator::new(false, "Demo stub: verifies nothing").backend_label(),
            "Demo stub: verifies nothing"
        );
        assert_eq!(
            DemoAuthenticator::new(false, "Preview only: does not log you in").backend_label(),
            "Preview only: does not log you in"
        );
        assert_eq!(
            UnavailableAuthenticator::new("PAM (real)").backend_label(),
            "No authentication backend wired (stub)"
        );
        assert_eq!(
            UnavailableAuthenticator::new("Preview only: does not log you in").backend_label(),
            "Preview only: does not log you in"
        );
    }
}

#[cfg(test)]
mod auth7_tests {
    use super::*;

    #[test]
    fn auth7_overflow_output_not_claimable_and_sender_only_hides_title() {
        let mut m =
            session_lock::SessionLockMachine::new(session_lock::LockBackend::ExtSessionLock);
        assert!(m.request_lock(0..64));
        for o in 0..64 {
            assert!(m.mark_output_covered(o));
        }
        m.on_compositor_locked();
        assert!(m.is_locked_claimable());
        m.on_output_added(64);
        for o in 0..64 {
            m.mark_output_covered(o);
        }
        assert!(!m.all_outputs_covered());
        assert!(!m.is_locked_claimable());
        assert_eq!(
            lock_policy::PreviewMode::ShowSenderOnly.notification_privacy(),
            NotificationPrivacy::HideAll
        );
    }
}
