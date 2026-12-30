//! Crabby Login core: greeter model (real `/etc/passwd` user
//! readout with display-manager filtering, XDG desktop-session
//! discovery, masked password/PIN entry with lockout/backoff,
//! power-menu plan+confirm, language/keyboard picker model,
//! accessibility settings) and a read-only semantic agent API
//! (no login/unlock action; agent-visible labels are
//! secret-redacted wide before their length caps, with a
//! shrinkage tail guard, and tree labels are rebuilt from
//! the raw readout rather than trusted after the tree's
//! own cap).
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`) is
//! a greeter preview window on the shared Crabby UI engine.
//!
//! SECURITY: by default this is a preview that does not log you
//! in: entry is length-only (characters discarded at the input
//! boundary), no session is started, power actions are planned
//! only, and the default authenticator fails closed while the
//! demo stub verifies nothing and is labelled everywhere. The
//! binary's explicit `--greetd` mode (requires `GREETD_SOCK`)
//! is the real greeter path: typed answers live in a wiped,
//! kind-locked secure buffer bound to the exact user/session
//! they were typed for, are relayed to greetd/PAM, and on
//! success the selected session's `Exec` argv is handed to greetd
//! `start_session`; power actions then go to logind after
//! confirmation. Live (non-demo) accessibility toggles launch
//! allowlisted tools and keyboard changes apply via
//! `setxkbmap`. Winlogon/loginwindow paths remain future work —
//! see `docs/LOGIN_SCREEN.md`.

pub mod agent;
pub mod discover;
pub mod live;
pub mod model;
pub mod persist;
pub mod shell;
pub use crabby_auth::time;
pub use crabby_suite_ui::png;

pub use agent::{ActionInfo, AgentApi, AgentPermissions, AuditEntry, LoginSnapshot};
pub use discover::{
    discover_sessions, discover_sessions_in, discover_sessions_in_with_status,
    discover_sessions_with_status, discover_users, discover_users_with_status, is_valid_session_id,
    is_valid_username, parse_desktop_session, parse_desktop_session_bytes, parse_passwd,
    parse_passwd_with_status, session_dirs, PasswdParseStatus, SessionDiscoveryStatus,
    UsersDiscoveryStatus,
};
pub use live::{
    a11y_command, apply_keyboard, build_session_env, logind_power, parse_exec_argv,
    parse_xkb_query, resolve_program, xkb_args, A11yLauncher, A11yTool, GreetdSession, GreetdStep,
    GreetdStream,
};
pub use model::{
    caps_lock_hint, sample_sessions, sample_users, shake_offset_ms, AccessibilitySettings,
    AuthOutcome, CredentialEntry, CredentialKind, DemoAuthenticator, DesktopSession, EntryFeedback,
    GreeterController, GreeterPhase, KeyboardLayout, LocaleOption, LocalePicker, LockoutPolicy,
    LockoutState, LoginAuthenticator, LoginUser, PowerAction, PowerMenu, PowerPhase, SecureEntry,
    SessionKind, SubmitResult, UnavailableAuthenticator, KEYBOARDS, LOCALES,
    POWER_CONFIRM_TIMEOUT_SECS, SHAKE_DURATION_MS,
};
pub use persist::{default_path, default_path_from, GreeterPrefs, PrefsLoadStatus};
pub use png::{encode_png_argb, encode_png_rgba};
pub use shell::{
    accessibility_tree, diagnose, initial_focus, is_clean_label, is_healthy, next_focus,
    sanitize_display_text, AccessNode, AccessRole, Diagnostic, DiagnosticSeverity, MAX_LABEL_CHARS,
};
pub use time::{
    civil_from_unix, discover_offset_min, format_countdown, format_date_long, format_time, Civil,
    OffsetSource,
};

/// Wall-clock Unix seconds, saturating instead of wrapping
/// for times beyond `i64::MAX` seconds (a wrapping cast
/// would turn a far-future clock into a negative time and
/// expire every lockout/deadline at once). Pre-epoch clocks
/// read as 0.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| saturating_unix_secs(d.as_secs()))
        .unwrap_or(0)
}

fn saturating_unix_secs(secs: u64) -> i64 {
    i64::try_from(secs).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::saturating_unix_secs;

    #[test]
    fn now_unix_cast_saturates() {
        assert_eq!(saturating_unix_secs(0), 0);
        assert_eq!(saturating_unix_secs(1), 1);
        assert_eq!(saturating_unix_secs(i64::MAX as u64 - 1), i64::MAX - 1);
        assert_eq!(saturating_unix_secs(i64::MAX as u64), i64::MAX);
        // One past the representable range saturates, never
        // wraps negative (which would expire every deadline).
        assert_eq!(saturating_unix_secs(i64::MAX as u64 + 1), i64::MAX);
        assert_eq!(saturating_unix_secs(u64::MAX), i64::MAX);
    }
}
