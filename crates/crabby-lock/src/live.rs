//! Live (non-demo) data feeds and the opt-in real-auth backend.
//!
//! Everything here reads real OS state and labels its source;
//! when a source is absent the result is an honest empty/unknown
//! state, never sample data dressed as real:
//!
//! - users from `/etc/passwd` (uid 1000..=59999, real login shell;
//!   `/etc/shadow` is never read, home paths are not retained);
//! - battery from `/sys/class/power_supply` (`capacity`, `status`,
//!   energy/charge + power/current for a time estimate);
//! - network from `/proc/net/route`, `/proc/net/wireless` and
//!   `/sys/class/net/*/operstate` (no SSID: `/proc/net/wireless`
//!   does not provide one, so none is invented);
//! - notifications from the Crabby Shell history file
//!   (`notifications.txt`, `crabby-shell-notifications 1` format),
//!   unread only, capped and parsed hostile-safe;
//! - media from MPRIS players on the session D-Bus;
//! - `--auth=unix-chkpwd`: verification of the *current* user via
//!   `/usr/sbin/unix_chkpwd` (argv only, secret + NUL on stdin).
//! - logind lock *request* (`Session.Lock()`, request-only: the
//!   OS owns the real lock surface; this never claims locked).
//!
//! All parsers are pure over text / injected roots so they are
//! unit-tested without touching the host.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use platform::dbus::Value;
#[cfg(unix)]
use platform::dbus_client::parse_bus_addresses;

/// D-Bus connection handle for the MPRIS/logind calls below.
/// On Unix this is the real `platform::dbus_client` connection;
/// elsewhere D-Bus is unavailable, so this is an opaque
/// placeholder that is never constructed (`session_bus` /
/// `system_bus` return `Err`) and every call taking one fails
/// with an honest unavailable error rather than faking success.
#[cfg(unix)]
pub use platform::dbus_client::Connection;
#[cfg(not(unix))]
pub struct Connection {
    _private: (),
}

use crate::model::{
    notification_is_sensitive, wipe_bytes, AuthContext, AuthOutcome, BatteryState, BatteryStatus,
    LockNotification, MediaSession, NetworkKind, NetworkStatus, PlaybackState, SecureAuthenticator,
    UserAccount,
};
use crate::shell::{sanitize_display_text, sanitize_redacted};

const MAX_PASSWD_BYTES: u64 = 1024 * 1024;
const MAX_USERS: usize = 512;
const MAX_NOTIFICATION_BYTES: u64 = 1024 * 1024;
const MAX_NOTIFICATIONS: usize = 20;
const MAX_SMALL_FILE_BYTES: u64 = 64 * 1024;
#[cfg(unix)]
const DBUS_TIMEOUT: Duration = Duration::from_millis(1500);

/// Bounded regular-file read: a fifo/device planted at a feed
/// path must refuse, never block the lock screen on open.
fn read_bounded(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    read_bounded_follow(path, max_bytes, true)
}

/// `follow=false` refuses a symlinked final component
/// (lock5): battery attribute files inside a real device
/// directory must not redirect the read outside the root.
fn read_bounded_follow(path: &Path, max_bytes: u64, follow: bool) -> std::io::Result<String> {
    read_bounded_file(open_bounded_file(path, follow)?, max_bytes)
}

/// Open a feed file without reading it, so a caller that
/// must trust the file (notification history) can `fstat`
/// the very descriptor it will read from instead of
/// trusting a path checked before a swap (lock-depth2).
fn open_bounded_file(path: &Path, follow: bool) -> std::io::Result<std::fs::File> {
    if !follow && std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "symlinked feed file refused",
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Per-OS O_NONBLOCK: a guessed flag value is a
        // different flag on some systems (illumos/solaris
        // O_NONBLOCK is 0x80, not the BSD 0x0004), so an
        // unlisted OS gets no flag rather than a wrong one.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let mut flags = 0o4000;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        let mut flags = 0x0004;
        #[cfg(any(target_os = "illumos", target_os = "solaris"))]
        let mut flags = 0x0080;
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly",
            target_os = "illumos",
            target_os = "solaris"
        )))]
        let mut flags = 0;
        if !follow {
            // Per-OS O_NOFOLLOW (lock6, mirroring persist):
            // BSD/illumos values differ and a guessed flag
            // is worse than the pre-check alone.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                flags |= 0o400000;
            }
            #[cfg(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "dragonfly"
            ))]
            {
                flags |= 0x0100;
            }
            #[cfg(any(target_os = "illumos", target_os = "solaris"))]
            {
                flags |= 0x20000;
            }
        }
        // On an unlisted OS no flag bits are ever set;
        // keep `mut` honest there too.
        let _ = &mut flags;
        options.custom_flags(flags);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

fn read_bounded_file(file: std::fs::File, max_bytes: u64) -> std::io::Result<String> {
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size cap",
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "file is not valid UTF-8")
    })
}

fn clean_error(e: &dyn std::fmt::Display) -> String {
    // Redact before capping (lock-depth2): sanitising first
    // could truncate a long digit run (a code, uid, or
    // account number echoed in an error) to a partial value
    // that is still most of the secret. Digit runs of 4+
    // are replaced whole; short runs (os error numbers)
    // stay useful.
    let raw = e.to_string();
    let mut redacted = String::with_capacity(raw.len().min(4096));
    let mut digits = String::new();
    for c in raw.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        if digits.len() >= 4 {
            redacted.push_str("<redacted>");
        } else {
            redacted.push_str(&digits);
        }
        digits.clear();
        redacted.push(c);
        if redacted.len() > 8192 {
            break;
        }
    }
    if digits.len() >= 4 {
        redacted.push_str("<redacted>");
    } else {
        redacted.push_str(&digits);
    }
    // Then secret-shape redaction (residuals): digit runs
    // alone left `password=…`/`Bearer …`/userinfo in an
    // echoed path/error untouched, partial at the cap.
    sanitize_redacted(&redacted, 160)
}

/// D-Bus errors are peer-controlled text: a fake player or
/// bus can echo track metadata (or anything else) in its
/// error message, and sanitising is not redaction. Report
/// only the error class, plus the remote error *name* when
/// it has canonical D-Bus name shape; the message body
/// never reaches a display sink (lock-depth2).
#[cfg(unix)]
fn clean_dbus_error(e: &platform::dbus_client::ClientError) -> String {
    use platform::dbus_client::ClientError;
    match e {
        ClientError::Timeout => "D-Bus call timed out".into(),
        ClientError::Closed => "D-Bus connection closed by peer".into(),
        ClientError::Auth(_) => "D-Bus authentication failed".into(),
        ClientError::InvalidAddress(_) => "invalid D-Bus address".into(),
        ClientError::Unsupported(_) => "unsupported D-Bus feature".into(),
        ClientError::Io(_) => "D-Bus I/O error".into(),
        ClientError::Codec(_) => "D-Bus codec error".into(),
        ClientError::Remote { name, .. } => {
            let canonical = name.len() <= 255
                && name.contains('.')
                && name.split('.').all(|el| {
                    !el.is_empty()
                        && el
                            .bytes()
                            .next()
                            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                        && el
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                });
            if canonical {
                format!("D-Bus error {name}")
            } else {
                "D-Bus remote error".into()
            }
        }
    }
}

// ---------- current user ----------

#[cfg(unix)]
pub fn current_uid() -> Option<u32> {
    extern "C" {
        fn getuid() -> u32;
    }
    // SAFETY: getuid takes no arguments and cannot fail.
    Some(unsafe { getuid() })
}
#[cfg(not(unix))]
pub fn current_uid() -> Option<u32> {
    None
}

// ---------- users from /etc/passwd ----------

fn is_valid_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .next()
            .map(|c| c.is_ascii_alphanumeric() || c == '_')
            .unwrap_or(false)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && name
            .chars()
            .last()
            .map(|c| c.is_ascii_alphanumeric() || c == '_')
            .unwrap_or(false)
}

fn is_login_shell(shell: &str) -> bool {
    if !shell.starts_with('/') || shell.len() > 256 {
        return false;
    }
    if shell.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let mut base = "";
    for component in shell.split('/').skip(1) {
        // Suffixed builds are the same wrapper (proof24,
        // mirroring crabby-login): env.static is env.
        // Repeated suffixes are the same wrapper (lock7):
        // env.static.static is env.
        let mut check = component;
        while let Some(stripped) = check.strip_suffix(".static") {
            check = stripped;
        }
        if component.is_empty()
            || component == "."
            || component == ".."
            || matches!(
                check,
                "nologin"
                    | "false"
                    | "true"
                    | "sync"
                    | "halt"
                    | "shutdown"
                    | "git-shell"
                    | "scponly"
                    | "rssh"
                    // env/loader/privilege wrappers (proof13,
                    // mirroring crabby-login's denylist).
                    | "env"
                    | "sudo"
                    | "sudo-rs"
                    | "run0"
                    | "sudoedit"
                    | "doas"
                    | "pkexec"
                    | "su"
                    | "runuser"
                    | "systemd-run"
                    | "nsenter"
                    | "unshare"
                    | "chroot"
                    | "capsh"
                    | "bwrap"
                    | "busybox"
                    | "toybox"
                    | "timeout"
                    | "setsid"
                    | "nice"
                    | "ionice"
                    | "stdbuf"
                    | "flock"
                    | "xargs"
                    | "find"
                    | "nohup"
                    | "taskset"
                    | "chrt"
                    // Exec/debug/sandbox wrappers (proof23),
                    // mirroring crabby-login.
                    | "script"
                    | "watch"
                    | "strace"
                    | "ltrace"
                    | "gdb"
                    | "valgrind"
                    | "fakeroot"
                    | "proot"
                    | "flatpak"
                    | "firejail"
                    | "systemd-nspawn"
                    | "busybox.static"
                    | "toybox.static"
                    | "ld.so"
            )
            || component.starts_with("ld-linux")
            || component.starts_with("ld.so.")
            || (component.starts_with("ld-") && component.contains(".so"))
        {
            return false;
        }
        base = component;
    }
    base.chars()
        .next()
        .map(|c| c.is_ascii_alphanumeric())
        .unwrap_or(false)
        && base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// Canonical passwd uid/gid spelling: plain decimal, no sign,
/// whitespace, leading zeros or overflow, and never the
/// `(uid_t)-1` sentinel. `"+1000"`/`"01000"` parse to 1000 in
/// Rust but are not the spelling other passwd readers resolve,
/// so accepting them could list/sign-in an identity the auth
/// stack sees differently (or not at all).
fn parse_canonical_id(s: &str) -> Option<u32> {
    if s.is_empty()
        || s.len() > 10
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse::<u32>().ok().filter(|v| *v != u32::MAX)
}

/// Parse `/etc/passwd` into lock-screen users: uid 1000..=59999
/// with a real login shell, capped, deduplicated, display names
/// sanitised. The current uid (when known) is marked signed in
/// and sorted first. Home paths are never retained.
pub fn parse_passwd_users(content: &str, current: Option<u32>) -> Vec<UserAccount> {
    if content.len() as u64 > MAX_PASSWD_BYTES {
        return Vec::new();
    }
    let mut rows: Vec<(u32, UserAccount)> = Vec::new();
    // First row for a name claims it, even when filtered
    // (nologin/system uid): NSS resolves the first row, so
    // a later same-name login row is a different identity
    // than the credential check would use. Same for a uid
    // (proof15): a locked/nologin first row for uid 1000
    // claims that uid, so a later valid row under another
    // name is not listed as the signed-in identity. Identity
    // signatures (excluding GECOS) plus poisoned names/uids
    // (proof171, login parity) additionally remove both rows
    // when a differing duplicate reaches validation.
    let mut claimed_names: HashSet<String> = HashSet::new();
    // First canonical uid claimed per name (lock-depth2):
    // a later same-name row under a different (or
    // non-canonical) uid is name-resolution ambiguity --
    // PAM/unix_chkpwd resolve by name, so the listed row
    // could be verified against another account. Such a
    // name is poisoned below in either row order, matching
    // `username_for_uid`, instead of first-row-wins when
    // the conflicting row happens to come second (e.g. a
    // login-range `root` listed before the real uid-0 row).
    let mut claimed_name_uid: HashMap<String, Option<u32>> = HashMap::new();
    let mut claimed_uids: HashSet<u32> = HashSet::new();
    type Sig = (String, String, u32, String, String, String);
    let mut sig_by_name: HashMap<String, Sig> = HashMap::new();
    let mut sig_by_uid: HashMap<u32, Sig> = HashMap::new();
    let mut poisoned_names: HashSet<String> = HashSet::new();
    let mut poisoned_uids: HashSet<u32> = HashSet::new();
    for line in content.split('\n') {
        // No trimming: passwd fields are exact, and a
        // whitespace-padded username/uid/shell is a different
        // (unresolvable) identity, not this user. The cap is
        // applied after sorting so filler rows cannot push
        // the current user out of the list.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Claim name and (canonical) uid independently, and
        // claim them BEFORE the overlong/field-count/`\r`
        // rejection (proof16 claim, main `\r` rejection):
        // padding the GECOS past the line cap, splicing the
        // field count, or CRLF-terminating the row must not
        // bypass proof15's first-row claim, since NSS still
        // resolves that first row; the row itself is never
        // listed. A duplicate-name row still claims its uid
        // and vice versa. A non-canonical uid claims no uid:
        // it is not the identity other passwd readers resolve
        // and must not shadow the canonical row. A canonical
        // uid with a non-canonical gid still claims the uid
        // (proof22) but the row itself is filtered below.
        // A duplicate is only carried through validation
        // below so a differing duplicate can poison both
        // rows (main); it is never itself added.
        let mut head = line.split(':');
        let username = head.next().unwrap_or("");
        let _passwd = head.next();
        // Uid claim depends only on the uid spelling
        // (proof22, mirroring crabby-login): a non-canonical
        // gid filters the row but does not surrender the uid
        // NSS resolves to this row.
        let canonical = head.next().and_then(parse_canonical_id);
        let gid_canonical = head.next().and_then(parse_canonical_id).is_some();
        let duplicate_name = !claimed_names.insert(username.to_string());
        match claimed_name_uid.get(username) {
            None => {
                claimed_name_uid.insert(username.to_string(), canonical);
            }
            Some(first) if *first != canonical => {
                poisoned_names.insert(username.to_string());
                if let Some(uid) = *first {
                    poisoned_uids.insert(uid);
                }
                if let Some(uid) = canonical {
                    poisoned_uids.insert(uid);
                }
            }
            _ => {}
        }
        let duplicate_uid = match canonical {
            Some(uid) => !claimed_uids.insert(uid),
            None => false,
        };
        if line.contains('\r') || line.chars().count() > 4096 {
            continue;
        }
        let f: Vec<&str> = line.split(':').collect();
        if f.len() != 7 {
            continue;
        }
        // Login parity: locked/passwordless rows and a non-clean
        // home are not sign-in targets, even for the current uid.
        if f[1].is_empty()
            || f[1].starts_with('!')
            || f[1].starts_with('*')
            || f[1]
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crabby_auth::is_format_spoof(c))
            || !f[5].starts_with('/')
            || f[5].len() > 256
            || f[5]
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crabby_auth::is_format_spoof(c))
            || f[5]
                .split('/')
                .skip(1)
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            continue;
        }
        // No trim-canonicalisation: " alice :x:+1000:...:/bin/bash "
        // is a malformed row, not alice. Fields are exact, and
        // uid/gid must be canonical decimal spellings.
        let Some(uid) = canonical else {
            continue;
        };
        if !gid_canonical {
            continue;
        }
        let shell = f[6];
        // Locked (`!`/`*`) or passwordless (empty) password
        // field is not a login-ready account (proof14).
        if f[1].is_empty() || f[1].starts_with('!') || f[1].starts_with('*') {
            continue;
        }
        if !is_valid_username(username) || !(1000..=59999).contains(&uid) || !is_login_shell(shell)
        {
            continue;
        }
        if poisoned_names.contains(username) || poisoned_uids.contains(&uid) {
            continue;
        }
        let signature = (
            username.to_string(),
            f[1].to_string(),
            uid,
            f[3].to_string(),
            f[5].to_string(),
            shell.to_string(),
        );
        // A differing duplicate name/uid is ambiguous identity
        // evidence: remove both rows instead of first-wins
        // marking one signed-in/current. Identical/GECOS-only
        // duplicates keep the first row.
        let prior = sig_by_name.get(username).or_else(|| sig_by_uid.get(&uid));
        if let Some(prior) = prior {
            if *prior == signature {
                continue;
            }
            poisoned_names.insert(prior.0.clone());
            poisoned_uids.insert(prior.2);
            poisoned_names.insert(username.to_string());
            poisoned_uids.insert(uid);
            continue;
        }
        if duplicate_name || duplicate_uid {
            // First row claimed this name/uid but was filtered
            // (no signature): the later login row is a
            // different identity than NSS resolves.
            continue;
        }
        sig_by_name.insert(username.to_string(), signature.clone());
        sig_by_uid.insert(uid, signature);
        let gecos = sanitize_redacted(f[4].split(',').next().unwrap_or(""), 64);
        let display = if gecos.is_empty() {
            username.to_string()
        } else {
            gecos
        };
        let is_current = current == Some(uid);
        rows.push((
            uid,
            UserAccount::new(
                username,
                display,
                if is_current {
                    "Current user".to_string()
                } else {
                    format!("uid {uid}")
                },
                is_current,
            ),
        ));
    }
    rows.retain(|(uid, u)| !poisoned_names.contains(&u.id) && !poisoned_uids.contains(uid));
    // GECOS is attacker-chosen display text (lock-depth2):
    // a display name that impersonates a reserved/system
    // identity, the current-user marker, or another listed
    // account's id would misdirect which account a person
    // at the lock screen believes they are unlocking.
    // Fall back to the account's own id for those rows.
    {
        let ids: HashSet<String> = rows.iter().map(|(_, u)| u.id.to_lowercase()).collect();
        for (_, u) in &mut rows {
            let display = u.display_name.to_lowercase();
            if display != u.id.to_lowercase()
                && (ids.contains(&display)
                    || matches!(
                        display.as_str(),
                        "root"
                            | "daemon"
                            | "nobody"
                            | "admin"
                            | "administrator"
                            | "system"
                            | "current user"
                            | "signed in"
                    ))
            {
                u.display_name = u.id.clone();
            }
        }
    }
    // Signatures retained the password field for duplicate
    // comparison; on a host whose passwd still carries a
    // hash there, that copy must not be dropped unwiped
    // (lock-depth2).
    for sig in sig_by_name.values_mut().chain(sig_by_uid.values_mut()) {
        wipe_bytes(unsafe { sig.1.as_bytes_mut() });
    }
    rows.sort_by(|a, b| {
        b.1.signed_in
            .cmp(&a.1.signed_in)
            .then(a.0.cmp(&b.0))
            .then(a.1.id.cmp(&b.1.id))
    });
    rows.truncate(MAX_USERS);
    rows.into_iter().map(|(_, u)| u).collect()
}

/// Username for a uid from passwd text (any uid: the current
/// user may be root in a greeter-like context).
pub fn username_for_uid(content: &str, uid: u32) -> Option<String> {
    if content.len() as u64 > MAX_PASSWD_BYTES {
        return None;
    }
    // Canonical resolution, shared with parse_passwd_users: for
    // a login-range uid the row must be the one the user list
    // would show (valid username, real login shell) — otherwise
    // the signed-in list and the auth identity can name
    // different accounts for the same uid. Two distinct such
    // names for one uid is ambiguous identity evidence: fail
    // closed, no first-wins. (A locked/nologin first row
    // claims the uid, proof15; a later nologin alias after a
    // valid first row does not create ambiguity. For
    // non-login uids like root there is no shell requirement.)
    // Scan every line (content is byte-bounded above): an
    // alias row past any line cap would otherwise hide the
    // ambiguity.
    let login_range = (1000..=59999).contains(&uid);
    let mut found: Option<&str> = None;
    let mut claimed = false;
    for line in content.split('\n') {
        // Same row eligibility as parse_passwd_users (char cap
        // only, main): an extra byte cap here hid a
        // multibyte-padded alias row, making UID ambiguity
        // order-dependent. An overlong or `\r` row is never
        // resolved itself, but as the first canonical row
        // for the uid it still claims it (proof16 claim,
        // extended to main's `\r` rejection below).
        let overlong = line.chars().count() > 4096;
        let has_cr = line.contains('\r');
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 3 || parse_canonical_id(f[2]) != Some(uid) {
            continue;
        }
        // Missing gid claims the uid too (proof23): this row
        // resolves to no identity, never to a later twin.
        if f.len() < 4 {
            return None;
        }
        // First row for the uid claims it even with a
        // non-canonical gid (proof22): it resolves to no
        // login identity, never to a later twin.
        if parse_canonical_id(f[3]).is_none() {
            return None;
        }
        if !claimed {
            claimed = true;
            // An overlong, `\r`-bearing, or wrong-field-count
            // first row still claims the uid (proof16): it is
            // the row NSS resolves, so no later row may be
            // resolved in its place.
            if overlong || has_cr || f.len() != 7 {
                return None;
            }
            // The first canonical row for this uid is the
            // identity NSS resolves (proof15): if it is not
            // a login-ready identity (invalid name, non-clean
            // home, or for a login-range uid a
            // locked/passwordless field or a non-login shell),
            // no later row under another name may be resolved
            // in its place.
            if !is_valid_username(f[0])
                || !f[5].starts_with('/')
                || f[1].is_empty()
                || f[1].starts_with('!')
                || f[1].starts_with('*')
                || (login_range && !is_login_shell(f[6]))
            {
                return None;
            }
        }
        // Ambiguity evidence must be a login-ready-shaped
        // alias (main: unlocked field, absolute home; a
        // locked/nologin alias after a valid first row does
        // not create ambiguity, matching the list's
        // poisoning rules) in a well-formed row (proof16:
        // not overlong/`\r`, exactly seven fields; the
        // field-count check also guards the f[5]/f[6]
        // indexing below).
        if !overlong
            && !has_cr
            && f.len() == 7
            && !f[1].is_empty()
            && !f[1].starts_with('!')
            && !f[1].starts_with('*')
            && f[5].starts_with('/')
            && is_valid_username(f[0])
            && (!login_range || is_login_shell(f[6]))
        {
            match found {
                Some(prev) if prev != f[0] => return None,
                _ => found = Some(f[0]),
            }
        }
    }
    let found = found?;
    // Name-based PAM/unix_chkpwd lookup resolves the FIRST
    // row with this name, whatever its uid (lock5): if any
    // other row claims the same name under a different (or
    // unparseable) uid, verifying by name could check a
    // different account's password — e.g. `root` uid 1000
    // listed before `root` uid 0 unlocking a root session.
    for line in content.split('\n') {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 3 && f[0] == found && parse_canonical_id(f[2]) != Some(uid) {
            return None;
        }
    }
    if login_range {
        // Must agree with the signed-in row the user list shows.
        return parse_passwd_users(content, Some(uid))
            .into_iter()
            .find(|u| u.signed_in && u.id == found)
            .map(|u| u.id);
    }
    Some(found.to_string())
}

/// Current username for auth identity: passwd resolution for
/// the real uid only. `$USER` is spoofable environment, never
/// an auth identity; it is consulted only when no uid is
/// known at all (non-Unix), and even then only validated.
fn current_username(
    content: Option<&str>,
    uid: Option<u32>,
    env_user: Option<&str>,
) -> Option<String> {
    match (content, uid) {
        (Some(content), Some(uid)) => username_for_uid(content, uid),
        (_, Some(_)) => None,
        // Exact $USER only: padded env is not an identity to
        // trim-launder into the current user.
        (_, None) => env_user
            .filter(|u| is_valid_username(u))
            .map(str::to_string),
    }
}

/// Real users + source label + current username (from getuid via
/// `/etc/passwd`, falling back to a validated `$USER`).
pub fn discover_users() -> (Vec<UserAccount>, String, Option<String>) {
    let uid = current_uid();
    match read_bounded(Path::new("/etc/passwd"), MAX_PASSWD_BYTES) {
        Ok(content) => {
            let users = parse_passwd_users(&content, uid);
            let current =
                current_username(Some(&content), uid, std::env::var("USER").ok().as_deref());
            // "shown": the list is capped, so the count is
            // not a claim about the whole file.
            let label = format!("/etc/passwd: {} login user(s) shown", users.len());
            (users, label, current)
        }
        Err(e) => (
            Vec::new(),
            format!("/etc/passwd unreadable: {}", clean_error(&e)),
            current_username(None, uid, std::env::var("USER").ok().as_deref()),
        ),
    }
}

// ---------- battery from /sys/class/power_supply ----------

/// Exact sysfs attribute spelling: the value, optionally with
/// the single trailing newline sysfs emits. Padded, CRLF or
/// doubled-newline text is not kernel output and must not be
/// trim-laundered into a state/percent/scope claim.
fn sysfs_exact(raw: &str) -> Option<&str> {
    let v = raw.strip_suffix('\n').unwrap_or(raw);
    if v.contains(['\n', '\r']) || v.trim() != v {
        return None;
    }
    Some(v)
}

pub fn parse_battery_state(status: &str) -> BatteryState {
    match sysfs_exact(status) {
        Some("Charging") => BatteryState::Charging,
        Some("Discharging") => BatteryState::Discharging,
        Some("Full") => BatteryState::Full,
        Some("Not charging") => BatteryState::NotCharging,
        _ => BatteryState::Unknown,
    }
}

/// Minutes to full/empty from energy (uWh/uW) or charge
/// (uAh/uA) counters. `None` when the counters needed for the
/// direction are missing, zero, or implausible.
#[allow(clippy::too_many_arguments)]
pub fn battery_minutes(
    state: BatteryState,
    energy_now: Option<i64>,
    energy_full: Option<i64>,
    power_now: Option<i64>,
    charge_now: Option<i64>,
    charge_full: Option<i64>,
    current_now: Option<i64>,
) -> Option<i64> {
    let estimate = |now: i64, full: i64, rate: i64| -> Option<i64> {
        if rate <= 0 || now < 0 || full <= 0 || now > full {
            return None;
        }
        let remaining = match state {
            BatteryState::Discharging => now,
            BatteryState::Charging => full.saturating_sub(now).max(0),
            _ => return None,
        };
        let mins = (remaining as i128 * 60) / rate as i128;
        // Sub-minute estimate from a nonzero charge is noise,
        // not "0 minutes left" (proof18).
        if mins == 0 && remaining > 0 {
            return None;
        }
        // Charging at full is contradictory state, not a
        // "0 min to full" estimate (proof19).
        if mins == 0 && remaining == 0 && state == BatteryState::Charging {
            return None;
        }
        // Range-check in i128: casting first could wrap a huge
        // counter/estimate into a plausible-looking small
        // minute count.
        if (0..=7 * 24 * 60).contains(&mins) {
            Some(mins as i64)
        } else {
            None
        }
    };
    if let (Some(now), Some(full), Some(rate)) = (energy_now, energy_full, power_now) {
        if let Some(m) = estimate(now, full, rate) {
            return Some(m);
        }
    }
    if let (Some(now), Some(full), Some(rate)) = (charge_now, charge_full, current_now) {
        return estimate(now, full, rate);
    }
    None
}

fn read_sys_i64(dir: &Path, name: &str) -> Option<i64> {
    // Canonical sysfs decimal only: `+64`/`064`/` 64` are not
    // spellings the kernel emits, so they mint no percent or
    // counter instead of being trim/parse-laundered.
    let raw = read_bounded_follow(&dir.join(name), 4096, false).ok()?;
    let v = sysfs_exact(&raw)?;
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) || (v.len() > 1 && v.starts_with('0'))
    {
        return None;
    }
    v.parse::<i64>().ok().filter(|v| *v >= 0)
}

/// Battery from a power-supply root (injectable for tests).
/// Absent battery is `NoBattery` with no percentage — never a
/// placeholder value.
pub fn read_battery_from(root: &Path) -> (BatteryStatus, String) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return (
            BatteryStatus::no_battery(),
            // The root path is caller/hostile text (it can
            // carry newlines or a home path): sanitise and
            // redact digit runs before it reaches a label.
            format!(
                "{} unavailable: no battery reported",
                clean_error(&root.display())
            ),
        );
    };
    // Canonical root once, not per symlinked entry.
    let canonical_root = std::fs::canonicalize(root).ok();
    // Filter-after-cap crowd-out (proof18): scan a large
    // bounded prefix so junk/peripheral entries cannot hide
    // the real battery; evaluation below filters by type.
    let mut dirs: Vec<PathBuf> = entries
        .take(65_536)
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    dirs.sort();
    // Evaluate every system battery and keep the most
    // informative: a peripheral (scope=Device) battery or a
    // first entry with unreadable capacity/state must not
    // shadow a real, readable system battery.
    let mut best: Option<(
        (bool, bool, bool, bool, bool, std::cmp::Reverse<i64>),
        BatteryStatus,
        String,
    )> = None;
    for dir in dirs {
        // A planted symlink must not redirect the battery read
        // outside the power-supply root. Real sysfs entries ARE
        // symlinks (/sys/class/power_supply/BAT0 ->
        // /sys/devices/...), so a link is honoured only when it
        // resolves inside the root or inside /sys itself.
        if std::fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_symlink()) {
            let inside = std::fs::canonicalize(&dir).is_ok_and(|target| {
                target.starts_with("/sys")
                    || canonical_root
                        .as_ref()
                        .is_some_and(|r| target.starts_with(r))
            });
            if !inside {
                continue;
            }
        }
        let kind = read_bounded_follow(&dir.join("type"), 4096, false).unwrap_or_default();
        if sysfs_exact(&kind) != Some("Battery") {
            continue;
        }
        // Only missing scope or exact System/Unknown are system
        // batteries; garbage scope must not shadow (proof19).
        // A present-but-non-canonical scope/present/status file
        // is spliced evidence: the candidate is not credible,
        // rather than padded values being trimmed into System
        // scope, present=1, or a discharging state. Only a
        // *missing* scope/present/status file is allowed (older
        // kernels, proof24): a present-but-unreadable file
        // (oversize, non-UTF8, fifo) is garbage evidence, not
        // absence, and must not claim a system battery.
        let scope = match read_bounded_follow(&dir.join("scope"), 4096, false) {
            Ok(raw) => match sysfs_exact(&raw) {
                Some(v @ ("System" | "Device" | "Unknown")) => v.to_string(),
                _ => continue,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(_) => continue,
        };
        if scope == "Device" {
            continue;
        }
        // Explicit system scope outranks missing scope:
        // treating absent scope as system let a lexicographically
        // first full peripheral-looking battery shadow the real
        // discharging system battery.
        let explicit_system = scope == "System";
        match read_bounded_follow(&dir.join("present"), 4096, false) {
            Ok(raw) => match sysfs_exact(&raw) {
                Some("1") => {}
                Some("0") => continue,
                _ => continue,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => continue,
        }
        // Read status once and judge that same text
        // (lock-depth2): validating one read and parsing a
        // second let a swapped file pass validation with
        // one state and report another. The redundant
        // second `present` re-read (weaker trim check) is
        // likewise gone; the exact check above stands.
        let status_raw = match read_bounded_follow(&dir.join("status"), 4096, false) {
            Ok(raw) => {
                if !matches!(
                    sysfs_exact(&raw),
                    Some("Charging" | "Discharging" | "Full" | "Not charging" | "Unknown")
                ) {
                    continue;
                }
                raw
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(_) => continue,
        };
        let name = dir
            .file_name()
            .map(|n| sanitize_redacted(&n.to_string_lossy(), 32))
            .unwrap_or_else(|| "battery".into());
        let state = parse_battery_state(&status_raw);
        let energy_now = read_sys_i64(&dir, "energy_now");
        let energy_full = read_sys_i64(&dir, "energy_full");
        let charge_now = read_sys_i64(&dir, "charge_now");
        let charge_full = read_sys_i64(&dir, "charge_full");
        let mut capacity = read_sys_i64(&dir, "capacity").filter(|c| (0..=100).contains(c));
        // Capacity/counter coherence (lock-depth2): a
        // spliced `capacity=100` beside energy counters at
        // 2% must not report full (or hide a low battery
        // from the ranking below). When a counter ratio
        // disagrees with capacity by more than rounding/
        // calibration slack, neither number is trusted as
        // the percent; minutes still come from the
        // counters' own ratio/rate.
        if let Some(cap) = capacity {
            let incoherent = [(energy_now, energy_full), (charge_now, charge_full)]
                .into_iter()
                .any(|(now, full)| match (now, full) {
                    (Some(now), Some(full)) if full > 0 && (0..=full).contains(&now) => {
                        let ratio = (now as i128 * 100) / full as i128;
                        (ratio - cap as i128).abs() > 15
                    }
                    _ => false,
                });
            if incoherent {
                capacity = None;
            }
        }
        let minutes = battery_minutes(
            state,
            energy_now,
            energy_full,
            read_sys_i64(&dir, "power_now"),
            charge_now,
            charge_full,
            read_sys_i64(&dir, "current_now"),
        );
        let status = BatteryStatus {
            percent: capacity.map(|p| p as u8),
            state,
            minutes_remaining: minutes,
        };
        // Explicit system scope outranks missing scope
        // (main); within a scope class a low discharging
        // battery outranks a full one (proof8): it is the
        // one draining toward shutdown. Then prefer
        // discharging, informative, known state, and finally
        // lowest charge, so a full battery cannot hide a
        // nearly-empty twin.
        let score = (
            explicit_system,
            status.is_low(),
            state == BatteryState::Discharging,
            capacity.is_some(),
            state != BatteryState::Unknown,
            std::cmp::Reverse(capacity.unwrap_or(101)),
        );
        if best.as_ref().is_none_or(|(b, _, _)| score > *b) {
            // Generic source label: with an injected root
            // the hardcoded /sys path was a false claim,
            // and echoing the root path leaks it.
            best = Some((score, status, format!("power_supply/{name}")));
        }
    }
    match best {
        Some((_, status, label)) => (status, label),
        None => (
            BatteryStatus::no_battery(),
            "power_supply: no battery".into(),
        ),
    }
}

pub fn read_battery() -> (BatteryStatus, String) {
    read_battery_from(Path::new("/sys/class/power_supply"))
}

// ---------- network from /proc + /sys/class/net ----------

/// Default-route interface from `/proc/net/route` text.
pub fn parse_default_route(content: &str) -> Option<String> {
    // Public parser cap parity with its file reader
    // (lock7): a multi-MB single line is not split whole.
    if content.len() > 1024 * 1024 {
        return None;
    }
    // Canonical kernel spellings only, judged whole: the exact
    // header, one row shape matching it, fixed-width uppercase
    // hex destination/gateway/flags/mask, canonical decimal
    // counters. A spliced row (short flags, lowercase gateway,
    // signed/leading-zero counters, extra trailing fields,
    // CRLF) is not a route the kernel printed.
    let canonical_u32 = |v: &str| -> Option<u32> {
        if v.is_empty()
            || v.len() > 10
            || !v.bytes().all(|b| b.is_ascii_digit())
            || (v.len() > 1 && v.starts_with('0'))
        {
            return None;
        }
        v.parse().ok()
    };
    let hex8 = |v: &str| {
        v.len() == 8
            && v.bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    };
    if content.contains('\r') {
        return None;
    }
    let mut lines = content.lines();
    let first = lines.next()?;
    let header: Vec<&str> = first
        .split(|c| c == ' ' || c == '\t')
        .filter(|f| !f.is_empty())
        .collect();
    let base = [
        "Iface",
        "Destination",
        "Gateway",
        "Flags",
        "RefCnt",
        "Use",
        "Metric",
        "Mask",
    ];
    let full = [
        "Iface",
        "Destination",
        "Gateway",
        "Flags",
        "RefCnt",
        "Use",
        "Metric",
        "Mask",
        "MTU",
        "Window",
        "IRTT",
    ];
    // A valid header is consumed; a headerless file whose
    // first line is itself a full-width canonical route row
    // keeps that row (proof9) instead of losing it as a
    // header. Anything else first is not /proc shape (main).
    let (header_len, first_row) = if header == base || header == full {
        (header.len(), None)
    } else if header.len() == full.len()
        && is_valid_iface(header[0])
        && hex8(header[1])
        && hex8(header[2])
        && header[3].len() == 4
        && hex8(header[7])
    {
        (full.len(), Some(first))
    } else {
        return None;
    };
    let mut best: Option<(u32, String)> = None;
    let mut ambiguous = false;
    // Scan well past a junk prefix (junk must not hide the
    // route), but bounded (proof9); every row still judged by
    // main's canonical kernel shape below.
    for line in first_row.into_iter().chain(lines).take(65_536) {
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line
            .split(|c| c == ' ' || c == '\t')
            .filter(|x| !x.is_empty())
            .take(64)
            .collect();
        if f.len() != header_len
            || !is_valid_iface(f[0])
            || !hex8(f[1])
            || !hex8(f[2])
            || f[3].len() != 4
            || !f[3]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
            || !hex8(f[7])
            || canonical_u32(f[4]).is_none()
            || canonical_u32(f[5]).is_none()
            || f[8..].iter().any(|v| canonical_u32(v).is_none())
        {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(f[3], 16) else {
            continue;
        };
        // Destination 0 with a non-zero mask is not a default
        // route, and a present-but-non-canonical metric is not
        // metric 0 and must not win lowest-metric selection.
        // RTF_REJECT (0x0200) actively refuses traffic and
        // RTF_HOST (0x0004) is a host route: neither is a
        // usable default route (proof24), however low its
        // metric.
        if f[1] == "00000000" && f[7] == "00000000" && flags & 0x1 != 0 && flags & 0x0204 == 0 {
            // Every present kernel field is canonical-checked
            // in the row guard above (proof23/main union: iface,
            // RefCnt/Use/MTU/Window/IRTT), so only the metric
            // remains to judge here.
            let Some(metric) = canonical_u32(f[6]) else {
                continue;
            };
            match &best {
                None => best = Some((metric, f[0].to_string())),
                Some((m, _)) if metric < *m => {
                    best = Some((metric, f[0].to_string()));
                    ambiguous = false;
                }
                // Equal-metric defaults via different ifaces are
                // ambiguous (ECMP/spliced): claim neither.
                Some((m, iface)) if metric == *m && iface != f[0] => ambiguous = true,
                _ => {}
            }
        }
    }
    if ambiguous {
        None
    } else {
        best.map(|(_, iface)| iface)
    }
}

fn is_valid_iface(name: &str) -> bool {
    // "." / ".." are path traversal when joined under
    // /sys/class/net (lock5), not interface names.
    !name.is_empty()
        && !name.bytes().all(|b| b == b'.')
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
}

/// Wireless link quality per interface from `/proc/net/wireless`.
/// The file carries no SSID, so none is ever produced here.
pub fn parse_wireless(content: &str) -> Vec<(String, f64)> {
    if content.len() > 1024 * 1024 {
        return Vec::new();
    }
    // Canonical /proc row judged whole: optional leading-space
    // alignment before the iface, then status (4 hex), link,
    // level, noise and discarded counters in kernel spellings.
    // `49..`, `.5`, `049.`, junk status/level/noise or signed
    // counters mint no signal claim.
    let canonical_int = |v: &str, signed: bool| -> bool {
        let digits = if signed {
            v.strip_prefix('-').unwrap_or(v)
        } else {
            v
        };
        !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && !(digits.len() > 1 && digits.starts_with('0'))
            && digits != "0"
            || v == "0"
    };
    let dotted = |v: &str, signed: bool| -> Option<f64> {
        let core = v.strip_suffix('.').unwrap_or(v);
        if core.contains('.') || !canonical_int(core, signed) {
            return None;
        }
        core.parse::<f64>().ok().filter(|x| x.is_finite())
    };
    if content.contains('\r') {
        return Vec::new();
    }
    let mut out: Vec<(String, f64)> = Vec::new();
    // Hash index/set, not Vec scans (lock-depth2): a
    // hostile wireless file with tens of thousands of
    // distinct ifaces made duplicate detection quadratic.
    let mut out_index: HashMap<String, usize> = HashMap::new();
    let mut conflicted: HashSet<String> = HashSet::new();
    // Junk lines must not crowd out the real iface row
    // (proof18): scan a large bounded prefix, keep only
    // valid rows.
    for line in content.lines().take(65_536) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        // Kernel right-aligns the iface with leading spaces;
        // tabs/Unicode padding or a space before the colon are
        // not that shape.
        let iface = iface.trim_start_matches(' ');
        if !is_valid_iface(iface) {
            continue;
        }
        let fields: Vec<&str> = rest
            .split(|c| c == ' ' || c == '\t')
            .filter(|x| !x.is_empty())
            .take(64)
            .collect();
        if fields.len() < 7
            || fields[0].len() != 4
            || !fields[0].bytes().all(|b| b.is_ascii_hexdigit())
            || dotted(fields[2], true).is_none()
            || dotted(fields[3], true).is_none()
            || fields[4..].iter().any(|v| !canonical_int(v, false))
        {
            continue;
        }
        if let Some(link) = dotted(fields[1], false) {
            // Link quality is 0..=70 or a percent; >100 is
            // incoherent, not full signal (proof18).
            if (0.0..=100.0).contains(&link) {
                match out_index.get(iface) {
                    // Conflicting duplicate rows drop the iface:
                    // the first row must not spoof full signal.
                    Some(&slot) if out[slot].1 != link => {
                        conflicted.insert(iface.to_string());
                    }
                    Some(_) => {}
                    None => {
                        out_index.insert(iface.to_string(), out.len());
                        out.push((iface.to_string(), link));
                    }
                }
            }
        }
    }
    out.retain(|(n, _)| !conflicted.contains(n));
    out
}

/// Link quality (usually 0..=70, sometimes a percentage) to bars.
pub fn signal_bars(link: f64) -> u8 {
    if !link.is_finite() || link <= 0.0 || link > 100.0 {
        return 0;
    }
    let frac = if link > 70.0 {
        (link / 100.0).min(1.0)
    } else {
        link / 70.0
    };
    ((frac * 4.0).round() as i64).clamp(0, 4) as u8
}

fn is_vpn_iface(name: &str) -> bool {
    // Prefix plus a boundary (digit, '-', '_' or end): "wg0"
    // is WireGuard, "wgate0"/"tunnel9" are just names.
    [
        "tun",
        "wg",
        "tap",
        "ppp",
        "tailscale",
        "vpn",
        "ovpn",
        "nordlynx",
        "utun",
        "ipsec",
        "wireguard",
        "proton",
        "mullvad",
    ]
    .iter()
    .any(|p| {
        name.strip_prefix(p).is_some_and(|rest| {
            rest.is_empty()
                || rest.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '_')
        })
    })
}

/// Combine route/wireless/operstate into a status. No default
/// route means offline, even if an interface is up.
pub fn network_status(
    route: &str,
    wireless: &str,
    operstates: &[(String, String)],
) -> NetworkStatus {
    let wifi = parse_wireless(wireless);
    let iface = parse_default_route(route);
    // "VPN on" is a privacy claim: it is only true when the
    // default route actually goes through the tunnel. A
    // tunnel interface merely being up while traffic routes
    // via Ethernet must not claim protection it is not giving.
    let vpn_active = iface.as_deref().is_some_and(is_vpn_iface);
    let offline = NetworkStatus {
        kind: NetworkKind::Offline,
        ssid: None,
        signal_bars: 0,
        vpn_active: false,
    };
    let Some(iface) = iface else {
        return offline;
    };
    // A default route via loopback is not connectivity
    // (proof21): lo's operstate is "unknown", which the check
    // below accepts, so it claimed Ethernet-online.
    if iface == "lo"
        || iface.starts_with("lo:")
        || (iface.len() > 2
            && iface.starts_with("lo")
            && iface[2..].bytes().all(|b| b.is_ascii_digit()))
    {
        return offline;
    }
    // Missing operstate (truncated listing, read failure) is
    // unknown, not online; present-and-down is offline.
    // Every operstate row for the iface must agree it is up:
    // a conflicting duplicate is unknown, not first-up online.
    let mut states = operstates
        .iter()
        .filter(|(name, _)| name == &iface)
        .map(|(_, state)| state.as_str());
    match states.next() {
        Some(state @ "up") if states.all(|s| s == state) => {}
        _ => return offline,
    }
    if let Some((_, link)) = wifi.iter().find(|(n, _)| *n == iface) {
        if *link <= 0.0 {
            // A wireless interface with no link is not Wi-Fi
            // connectivity.
            return offline;
        }
        return NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: None, // not readable from /proc; never invented
            signal_bars: signal_bars(*link),
            vpn_active,
        };
    }
    // A wl* interface absent from the wireless file is Wi-Fi
    // with unknown signal, not Ethernet; a tunnel default
    // route is likewise not Ethernet.
    if vpn_active {
        return NetworkStatus {
            kind: NetworkKind::Tunnel,
            ssid: None,
            signal_bars: 0,
            vpn_active,
        };
    }
    // Predictable Wi-Fi names only (lock-depth2): a bare
    // `wl` prefix also matches an Ethernet interface that
    // merely starts with those letters.
    if ["wlan", "wlp", "wlx"].iter().any(|p| {
        iface
            .strip_prefix(p)
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
    }) {
        return NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: None,
            signal_bars: 0,
            vpn_active,
        };
    }
    NetworkStatus {
        kind: NetworkKind::Ethernet,
        ssid: None,
        signal_bars: 0,
        vpn_active,
    }
}

pub fn read_network() -> (NetworkStatus, String) {
    // Route first (lock4): only the default-route
    // interface's operstate is ever used, so scanning
    // every veth/container interface each refresh was
    // pure UI-thread stall. A route read failure is
    // source-unavailable, not genuine offline.
    let route = match read_bounded(Path::new("/proc/net/route"), 1024 * 1024) {
        Ok(route) => route,
        Err(_) => {
            return (
                NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                "network source unavailable (/proc/net/route unreadable)".into(),
            );
        }
    };
    let (wireless, wireless_ok) =
        match read_bounded(Path::new("/proc/net/wireless"), MAX_SMALL_FILE_BYTES) {
            Ok(wireless) => (wireless, true),
            Err(_) => (String::new(), false),
        };
    let mut operstates = Vec::new();
    if let Some(iface) = parse_default_route(&route).filter(|n| is_valid_iface(n)) {
        // Final component no-follow: the iface directory
        // is a sysfs symlink, but `operstate` itself is a
        // regular attribute file, never a link to honour.
        let raw = read_bounded_follow(
            &Path::new("/sys/class/net").join(&iface).join("operstate"),
            4096,
            false,
        )
        .unwrap_or_default();
        let state = sysfs_exact(&raw).unwrap_or(&raw).to_string();
        operstates.push((iface, state));
    }
    let status = network_status(&route, &wireless, &operstates);
    // Honest partial source label: an unreadable wireless
    // file is not a source that was consulted.
    let label = if wireless_ok {
        "/proc/net/route + /proc/net/wireless + /sys/class/net"
    } else {
        "/proc/net/route + /sys/class/net (wireless source unavailable)"
    };
    (status, label.into())
}

// ---------- notifications from Crabby Shell history ----------

/// History-file path, mirroring Crabby Shell's own resolution:
/// `CRABBY_NOTIFICATIONS_FILE`, else
/// `$XDG_DATA_HOME/crabby-shell/notifications.txt`, else
/// `~/.local/share/crabby-shell/notifications.txt`.
pub fn notifications_path() -> PathBuf {
    // var_os, not var: a non-UTF-8 configured path is a
    // real path, not an unset variable silently falling
    // back to a different history file.
    notifications_path_from(
        std::env::var_os("CRABBY_NOTIFICATIONS_FILE")
            .as_deref()
            .map(Path::new),
        std::env::var_os("XDG_DATA_HOME").as_deref().map(Path::new),
        std::env::var_os("HOME").as_deref().map(Path::new),
    )
}

/// Path resolution with absolute-path discipline: a relative
/// env/XDG/HOME value would resolve against the lock
/// process's cwd, letting a planted relative history file be
/// read as the user's notifications. XDG also requires
/// absolute paths and says relative ones are ignored.
fn notifications_path_from(
    env_file: Option<&Path>,
    xdg_data: Option<&Path>,
    home: Option<&Path>,
) -> PathBuf {
    if let Some(p) = env_file.filter(|p| p.is_absolute()) {
        return p.to_path_buf();
    }
    let data = xdg_data
        .filter(|s| s.is_absolute())
        .map(Path::to_path_buf)
        .or_else(|| {
            home.filter(|h| h.is_absolute())
                .map(|h| h.join(".local/share"))
        })
        .unwrap_or_else(|| PathBuf::from("/nonexistent/.local/share"));
    data.join("crabby-shell").join("notifications.txt")
}

fn unescape_field(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len().min(4096));
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
        if out.len() > 8192 {
            return None;
        }
    }
    Some(out)
}

/// Parse `crabby-shell-notifications 1` history: header line,
/// then tab-separated
/// `id created urgency read resident app title body icon category actions`
/// with `\\`, `\n`, `\r`, `\t` escaping. Unread only (waiting),
/// newest first, capped, deduplicated, fields sanitised/capped.
/// Malformed rows are skipped, never guessed at.
pub fn parse_notifications(content: &str) -> Vec<LockNotification> {
    parse_notifications_at(content, crate::now_unix())
}

/// Wipe every content field of a notification that is
/// about to be dropped (duplicate, tombstone, cap tail).
fn wipe_note(n: &mut LockNotification) {
    wipe_bytes(unsafe { n.app.as_bytes_mut() });
    wipe_bytes(unsafe { n.title.as_bytes_mut() });
    wipe_bytes(unsafe { n.body.as_bytes_mut() });
}

/// As [`parse_notifications`], with an injected clock so
/// future-dated rows can be refused deterministically:
/// rows created beyond small clock skew are hostile/stale
/// and must not crowd real notifications out of the cap.
pub fn parse_notifications_at(content: &str, now_unix: i64) -> Vec<LockNotification> {
    if content.len() as u64 > MAX_NOTIFICATION_BYTES || content.contains('\r') {
        // LF writer grammar only: lines() stripping CR would
        // launder a CRLF history into writer shape.
        return Vec::new();
    }
    let mut lines = content.lines();
    if lines.next() != Some("crabby-shell-notifications 1") {
        return Vec::new();
    }
    let mut out: Vec<LockNotification> = Vec::new();
    // Ids claimed by a read row or shown unread row: a read
    // row suppresses an unread duplicate of the same id in
    // either order (history appends the read row after the
    // unread one, so suppression must also reach backwards),
    // and for unread duplicates the newest row wins. Hash
    // set/index, not Vec scans: rows are pub-input content,
    // so per-row linear search made parsing O(rows^2).
    let mut seen_ids: HashSet<u64> = HashSet::new();
    // Ids with a malformed duplicate row: its content could
    // not be classified, so the shown twin is sensitive
    // (proof23).
    let mut malformed_ids: HashSet<u64> = HashSet::new();
    let mut conflicted_ids: HashSet<u64> = HashSet::new();
    let mut out_index: HashMap<u64, usize> = HashMap::new();
    // Pre-scan every line (content is byte-bounded) for read-row
    // id claims: a read twin past the display cap, future-dated,
    // or with malformed urgency must still suppress its unread
    // twin. Conflicting read/unread evidence fails closed.
    let all_lines: Vec<&str> = lines.collect();
    let mut read_ids: HashSet<u64> = HashSet::new();
    for line in &all_lines {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() == 11 && f[3] == "1" {
            // Leading zeros alias the same id for a read
            // claim ("007" read suppresses unread 7): the
            // writer never emits them, but a spliced read
            // twin must fail closed, not resurrect content.
            let v = f[0];
            if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(id) = v.parse::<u64>() {
                    read_ids.insert(id);
                }
            }
        }
    }
    // Scan the whole byte-bounded file (proof6): a prefix cap
    // froze append-order history, hiding every newer row past
    // it. Hash sets/index keep this linear in file size, and
    // output is still truncated to MAX_NOTIFICATIONS below.
    for line in all_lines {
        if line.is_empty() {
            continue;
        }
        // Overlong lines fall through to the claim/marking
        // below before being refused: an overlong read twin
        // still suppresses its unread twin and an overlong
        // malformed twin still marks it sensitive. (The
        // whole content is byte-bounded above, and the
        // pre-scan already split every line.)
        let f: Vec<&str> = line.split('\t').collect();
        // A read row claims its id before any other
        // validation (length, urgency, timestamp): a
        // malformed read twin must not resurrect the unread
        // row on the lock screen.
        // Any read-flag spelling other than exact "0" claims
        // the id as read (proof23): "01"/" 1" is a malformed
        // read marker, not an unread row.
        if f.len() >= 4 && f[3] != "0" {
            // Digits only, leading zeros aliasing the same
            // id ("007" claims 7), as in the pre-scan.
            if !f[0].is_empty() && f[0].bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(id) = f[0].parse::<u64>() {
                    seen_ids.insert(id);
                    read_ids.insert(id);
                }
            }
        }
        // Any malformed duplicate of a shown id fails closed
        // (proof24): whichever field rejected it, its content
        // could not be classified, so the shown twin is
        // sensitive. The id is read leniently (digits only,
        // leading zeros alias the same id) for this marking.
        let alias_id = if !f[0].is_empty() && f[0].bytes().all(|b| b.is_ascii_digit()) {
            f[0].parse::<u64>().ok()
        } else {
            None
        };
        let mark_malformed = |malformed: &mut HashSet<u64>, out: &mut Vec<LockNotification>| {
            if let Some(id) = alias_id {
                malformed.insert(id);
                if let Some(&slot) = out_index.get(&id) {
                    out[slot].sensitive = true;
                }
            }
        };
        if line.len() > 16384 || f.len() != 11 {
            mark_malformed(&mut malformed_ids, &mut out);
            continue;
        }
        // Strict flag fields: urgency 0..=2, read/resident
        // exactly 0/1. Garbage is malformed, not unread:
        // malformed rows are skipped, not guessed into
        // unread lock-screen content.
        if !matches!(f[2], "0" | "1" | "2")
            || !matches!(f[3], "0" | "1")
            || !matches!(f[4], "0" | "1")
        {
            mark_malformed(&mut malformed_ids, &mut out);
            continue;
        }
        // Canonical spellings only: `+1`/`01` are not ids/times
        // the history writer emits.
        let canonical = |v: &str| {
            !v.is_empty()
                && v.len() <= 19
                && v.bytes().all(|b| b.is_ascii_digit())
                && !(v.len() > 1 && v.starts_with('0'))
        };
        if !canonical(f[0]) || !canonical(f[1]) {
            mark_malformed(&mut malformed_ids, &mut out);
            continue;
        }
        let (Ok(id), Ok(created)) = (f[0].parse::<u64>(), f[1].parse::<i64>()) else {
            // Canonical spelling but out of range (e.g. a
            // 19-digit timestamp past i64::MAX): malformed
            // like any other refused twin, so a shown twin
            // is marked sensitive, not left benign.
            mark_malformed(&mut malformed_ids, &mut out);
            continue;
        };
        // Created must be a plausible, not future-dated time.
        if created < 0 || created > now_unix.saturating_add(300) {
            mark_malformed(&mut malformed_ids, &mut out);
            continue;
        }
        // A read row claims its id before field validation: an
        // unread twin must not resurrect it on the lock screen.
        // Unread duplicates are resolved below (newest wins).
        if f[3] == "1" || read_ids.contains(&id) {
            seen_ids.insert(id);
            // A read row after its unread twin removes it: order
            // must not resurrect read content on the lock screen.
            // Tombstone, not Vec::remove + index rebuild (that
            // was O(rows^2) over hostile history): the slot and
            // its index stay, `read_ids` is the tombstone, and
            // the final retain drops it. No later row can
            // resurrect the id -- unread rows hit this branch
            // first, malformed marking on the tombstone is
            // discarded with it -- and the final sort keys
            // (created, id) are unique per id, so slot order
            // never affected output order or the cap.
            continue; // already read: not waiting on the lock screen
        }
        // Every field must unescape cleanly — including
        // category/icon/actions. A malformed category escape
        // previously defaulted to "" and failed sensitivity
        // open; now the row is malformed, full stop.
        let (
            Some(mut raw_app),
            Some(mut raw_title),
            Some(mut raw_body),
            Some(mut raw_icon),
            Some(mut category),
            Some(mut raw_actions),
        ) = (
            unescape_field(f[5]),
            unescape_field(f[6]),
            unescape_field(f[7]),
            unescape_field(f[8]),
            unescape_field(f[9]),
            unescape_field(f[10]),
        )
        else {
            malformed_ids.insert(id);
            if let Some(&slot) = out_index.get(&id) {
                out[slot].sensitive = true;
            }
            continue;
        };
        let mut app = sanitize_display_text(&raw_app, 64);
        let mut title = sanitize_display_text(&raw_title, 120);
        let mut body = sanitize_display_text(&raw_body, 240);
        // Sensitivity is judged on the content with the shared
        // normalising classifier (zero-width/homoglyph/leet/
        // spaced obfuscation and bare digit codes included),
        // not only the category an app chose.
        // Classify before the display cap bites
        // (lock-depth2, redact-before-cap): judging only
        // the sanitised 64/120/240-char prefixes let a code
        // straddling the cap boundary show as a partial
        // code under a non-sensitive flag. The raw fields
        // are judged over a bounded prefix window (content
        // past it cannot reach the capped display unless
        // sanitising collapses padding, which the
        // sanitised-field classification already covers).
        fn raw_window<'a>(v: &'a str) -> std::borrow::Cow<'a, str> {
            match v.char_indices().nth(2048) {
                Some((idx, _)) => std::borrow::Cow::Owned(v[..idx].to_string()),
                None => std::borrow::Cow::Borrowed(v),
            }
        }
        let mut windows = [
            raw_window(&raw_app),
            raw_window(&raw_title),
            raw_window(&raw_body),
        ];
        let sensitive = notification_is_sensitive(&app, &title, &body, &category)
            || notification_is_sensitive(&windows[0], &windows[1], &windows[2], "")
            || malformed_ids.contains(&id);
        // Store redacted (residuals): classification above
        // judged the raw/capped text first, so redaction
        // cannot weaken sensitivity detection; the retained
        // fields then carry no secret shape (`Bearer …`,
        // `Cookie: …`, userinfo) the classifier has no term
        // for, and no cap-straddling fragment. Wipe the
        // pre-redaction capped copies before replacing them.
        for field in [&mut app, &mut title, &mut body] {
            wipe_bytes(unsafe { field.as_bytes_mut() });
        }
        app = sanitize_redacted(&raw_app, 64);
        title = sanitize_redacted(&raw_title, 120);
        body = sanitize_redacted(&raw_body, 240);
        for window in &mut windows {
            if let std::borrow::Cow::Owned(text) = window {
                wipe_bytes(unsafe { text.as_bytes_mut() });
            }
        }
        // Raw unescaped copies (icon/actions/category
        // included) are wiped, never dropped with content
        // intact (lock-depth2).
        for raw in [
            &mut raw_app,
            &mut raw_title,
            &mut raw_body,
            &mut raw_icon,
            &mut category,
            &mut raw_actions,
        ] {
            wipe_bytes(unsafe { raw.as_bytes_mut() });
        }
        if title.is_empty() && body.is_empty() {
            // A blank twin still carries an unclassifiable
            // category/app (proof24): fail closed.
            for field in [&mut app, &mut title, &mut body] {
                wipe_bytes(unsafe { field.as_bytes_mut() });
            }
            mark_malformed(&mut malformed_ids, &mut out);
            continue; // nothing to show; a blank row is not a notification
        }
        let mut note = LockNotification {
            id,
            app,
            title,
            body,
            at_unix: created,
            sensitive,
        };
        if conflicted_ids.contains(&id) {
            wipe_note(&mut note);
            continue;
        }
        if let Some(&slot) = out_index.get(&id) {
            // Sensitivity ORs across duplicates whatever
            // their timestamps/order (proof15; proof14 was
            // equal timestamps): a benign newer/older twin
            // must not erase a sensitive row's classification,
            // even when the newer row wins display.
            let sensitive = out[slot].sensitive || note.sensitive;
            if created > out[slot].at_unix {
                // Wipe replaced body (lock7), never drop a
                // sensitive body unwiped.
                wipe_bytes(unsafe { out[slot].body.as_bytes_mut() });
                wipe_bytes(unsafe { out[slot].title.as_bytes_mut() });
                out[slot] = note;
                out[slot].sensitive = sensitive;
            } else if created == out[slot].at_unix
                && (note.app != out[slot].app
                    || note.title != out[slot].title
                    || note.body != out[slot].body
                    || note.sensitive != out[slot].sensitive)
                && !sensitive
            {
                // Equal-time conflicting duplicates are a splice:
                // drop the id rather than last-wins content.
                // (When either twin is sensitive, proof14 keeps
                // one row with sensitivity ORed instead of
                // dropping the sensitive classification.)
                // Tombstone as for read rows above:
                // `conflicted_ids` is checked before the
                // duplicate-slot handling, so no later row
                // resurrects the id, and the final retain
                // drops the slot. Index stays stable, so
                // parsing stays linear in file size.
                conflicted_ids.insert(id);
                wipe_note(&mut note);
            } else {
                out[slot].sensitive = sensitive;
                // Older/identical duplicate: its copy is
                // dropped wiped, not intact (lock-depth2).
                wipe_note(&mut note);
            }
        } else if seen_ids.contains(&id) {
            wipe_note(&mut note);
            continue; // a read row already claimed this id
        } else {
            seen_ids.insert(id);
            out_index.insert(id, out.len());
            out.push(note);
        }
    }
    // Wipe tombstoned bodies before retain drops them
    // (lock7): read/conflicted sensitive rows included.
    for n in &mut out {
        if read_ids.contains(&n.id) || conflicted_ids.contains(&n.id) {
            wipe_note(n);
        }
    }
    out.retain(|n| !read_ids.contains(&n.id) && !conflicted_ids.contains(&n.id));
    // A sensitive body is never rendered at any privacy
    // level, so do not retain it (lock5): classification
    // is done, and later logging/UI mistakes cannot leak
    // what was dropped here.
    for n in &mut out {
        if n.sensitive {
            wipe_bytes(unsafe { n.body.as_bytes_mut() });
            n.body.clear();
            n.body.shrink_to_fit();
        }
    }
    // Select the newest MAX before sorting (lock5): a
    // hostile history must not force a full sort of every
    // parsed row on each refresh.
    if out.len() > MAX_NOTIFICATIONS {
        out.select_nth_unstable_by(MAX_NOTIFICATIONS, |a, b| {
            b.at_unix.cmp(&a.at_unix).then(b.id.cmp(&a.id))
        });
        // Cap tail is dropped wiped (lock-depth2), not
        // with private text intact in freed buffers.
        for n in &mut out[MAX_NOTIFICATIONS..] {
            wipe_note(n);
        }
        out.truncate(MAX_NOTIFICATIONS);
    }
    out.sort_by(|a, b| b.at_unix.cmp(&a.at_unix).then(b.id.cmp(&a.id)));
    out
}

pub fn read_notifications() -> (Vec<LockNotification>, String) {
    read_notifications_from(&notifications_path())
}

/// History trust (lock6): the file is lock-screen content
/// from an env/XDG-directed path, so a symlinked,
/// other-owned, or group/world-writable history (planted
/// phishing notifications) is refused, as is a symlinked
/// or world-writable-non-sticky parent. Missing is the
/// ordinary no-history state.
fn read_notifications_from(path: &Path) -> (Vec<LockNotification>, String) {
    // Missing is the ordinary no-history state; present
    // but untrusted/unreadable is reported as refused,
    // not dressed as absence (lock-depth2 honest state).
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (Vec::new(), "no Crabby Shell notification history".into());
        }
        Err(_) => {
            return (
                Vec::new(),
                "Crabby Shell notification history refused (unreadable)".into(),
            );
        }
        Ok(md) if md.file_type().is_symlink() || !md.is_file() => {
            return (
                Vec::new(),
                "Crabby Shell notification history refused (untrusted)".into(),
            );
        }
        Ok(_) => {}
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(parent) = path.parent() {
            // Parent swap is the attack (lock7): a
            // group/world-writable or other-owned parent
            // lets another user replace the checked file
            // before open. Refuse; metadata error refuses
            // too (was silently trusted).
            let parent_trusted = match std::fs::symlink_metadata(parent) {
                Ok(pmd) => {
                    !pmd.file_type().is_symlink()
                        && pmd.is_dir()
                        && pmd.mode() & 0o022 == 0
                        && !current_uid().is_some_and(|uid| pmd.uid() != uid && pmd.uid() != 0)
                }
                Err(_) => false,
            };
            if !parent_trusted {
                return (
                    Vec::new(),
                    "Crabby Shell notification history refused (untrusted)".into(),
                );
            }
        }
    }
    // Open first, then trust-check the descriptor itself
    // (lock-depth2 fd trust): owner/mode are judged on
    // the very file that will be read, so a swap between
    // a path check and the read cannot substitute an
    // other-owned or writable history. O_NOFOLLOW in
    // `open_bounded_file` refuses a symlinked final
    // component at open time.
    let file = match open_bounded_file(path, false) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (Vec::new(), "no Crabby Shell notification history".into());
        }
        Err(_) => {
            return (
                Vec::new(),
                "Crabby Shell notification history refused (unreadable)".into(),
            );
        }
    };
    let fd_trusted = match file.metadata() {
        Ok(md) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                md.is_file()
                    && md.mode() & 0o022 == 0
                    && !current_uid().is_some_and(|uid| md.uid() != uid && md.uid() != 0)
            }
            #[cfg(not(unix))]
            {
                md.is_file()
            }
        }
        Err(_) => false,
    };
    if !fd_trusted {
        return (
            Vec::new(),
            "Crabby Shell notification history refused (untrusted)".into(),
        );
    }
    match read_bounded_file(file, MAX_NOTIFICATION_BYTES) {
        Ok(content) => {
            let items = parse_notifications(&content);
            let label = format!("Crabby Shell history ({} unread shown)", items.len());
            (items, label)
        }
        Err(_) => (
            Vec::new(),
            "Crabby Shell notification history refused (unreadable)".into(),
        ),
    }
}

// ---------- unix_chkpwd backend (opt-in) ----------

pub const UNIX_CHKPWD_PATH: &str = "/usr/sbin/unix_chkpwd";

/// Exit-code verdict. `unix_chkpwd` returns PAM codes: 0 is
/// success, 7 (`PAM_AUTH_ERR`) is a rejected credential;
/// 10 (`PAM_USER_UNKNOWN`) and anything else (timeout,
/// signal) is a backend failure — fail closed, no lockout
/// penalty for a check that was never the user's (lock7).
pub fn chkpwd_verdict(exit_code: Option<i32>) -> AuthOutcome {
    match exit_code {
        Some(0) => AuthOutcome::Accepted,
        Some(7) => AuthOutcome::Rejected,
        _ => AuthOutcome::BackendUnavailable,
    }
}

/// Verifies the current user only, via the setuid `unix_chkpwd`
/// helper: argv array (no shell), secret + NUL on stdin, bounded
/// wait, buffers wiped. A missing/unrunnable helper is
/// `BackendUnavailable`, never success.
pub struct UnixChkpwdAuthenticator {
    helper: PathBuf,
    current_user: String,
    timeout: Duration,
}

impl UnixChkpwdAuthenticator {
    pub fn new(current_user: String) -> Self {
        Self {
            helper: PathBuf::from(UNIX_CHKPWD_PATH),
            current_user,
            timeout: Duration::from_secs(10),
        }
    }
    /// Injectable helper path/timeout for tests. Crate-
    /// private (lock6): a public constructor accepting
    /// any helper path would send the real secret to it.
    #[cfg(test)]
    pub(crate) fn with_helper(helper: PathBuf, current_user: String, timeout: Duration) -> Self {
        Self {
            helper,
            current_user,
            timeout,
        }
    }
}

/// Production helper trust (lock4): the fixed system path
/// alone is not trust — a writable/symlinked/non-root
/// helper would receive the password and could accept
/// anything. Require root-owned regular file, executable,
/// not group/world-writable, setuid or setgid (distro
/// variants), under root-owned non-group/world-writable
/// parents. Injectable test helpers are exempt by design
/// (they never receive a real secret in tests).
fn production_helper_trusted(helper: &Path) -> bool {
    if helper != Path::new(UNIX_CHKPWD_PATH) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(md) = std::fs::symlink_metadata(helper) else {
            return false;
        };
        if !md.is_file()
            || md.file_type().is_symlink()
            || md.uid() != 0
            || md.mode() & 0o022 != 0
            || md.mode() & 0o111 == 0
            || md.mode() & 0o6000 == 0
        {
            return false;
        }
        // Parent chain: root-owned, not group/world
        // writable. A root-owned symlinked parent dir is
        // honoured only when its canonical target chain
        // is equally trusted (lock-depth2): usrmerged
        // layouts symlink /usr/sbin -> bin, and refusing
        // that made production auth unavailable there,
        // while a user-planted link still fails the
        // root-ownership checks on link and target.
        fn trusted_dir_chain(start: &Path, depth: usize) -> bool {
            use std::os::unix::fs::MetadataExt;
            if depth > 8 {
                return false;
            }
            let mut cur = Some(start);
            while let Some(dir) = cur {
                if dir.as_os_str().is_empty() {
                    break;
                }
                match std::fs::symlink_metadata(dir) {
                    Ok(md) if md.file_type().is_symlink() => {
                        if md.uid() != 0 {
                            return false;
                        }
                        let Ok(target) = std::fs::canonicalize(dir) else {
                            return false;
                        };
                        if !trusted_dir_chain(&target, depth + 1) {
                            return false;
                        }
                    }
                    Ok(md) => {
                        if !md.is_dir() || md.uid() != 0 || md.mode() & 0o022 != 0 {
                            return false;
                        }
                    }
                    Err(_) => return false,
                }
                cur = dir.parent();
            }
            true
        }
        match helper.parent() {
            Some(parent) => trusted_dir_chain(parent, 0),
            None => false,
        }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Bounded reap (lock-depth2): `Child::wait` after a kill
/// blocks without limit if the helper is stuck in
/// uninterruptible sleep, freezing the lock screen on a
/// check that has already failed closed. Poll for a short
/// grace, then abandon the zombie to process exit rather
/// than hang; the verdict is unaffected.
fn reap_bounded(child: &mut std::process::Child) {
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

impl SecureAuthenticator for UnixChkpwdAuthenticator {
    fn verify_secure(&mut self, ctx: &AuthContext<'_>, secret: &[u8]) -> AuthOutcome {
        // The helper can only verify the invoking user; refusing
        // anyone else here keeps a switched-to account from being
        // checked against the wrong password (or penalised).
        if ctx.kind != crate::model::CredentialKind::Password
            || ctx.user_id != self.current_user
            || !production_helper_trusted(&self.helper)
            || !self.helper.is_absolute()
            || !is_valid_username(&self.current_user)
            || secret.is_empty()
            || secret.len() > 1024
            || secret.contains(&0)
        {
            // A NUL in the secret would truncate it at the
            // helper's C-string read ("pw\0junk" verifying as
            // "pw"); an option-like username must never reach
            // the helper argv. Fail closed, no lockout penalty.
            return AuthOutcome::BackendUnavailable;
        }
        // The username reaches the helper as argv: an option-like
        // or malformed name, and an empty/NUL/control secret,
        // must never reach it (NUL would truncate the secret
        // the helper checks).
        let user_ok = !self.current_user.is_empty()
            && self.current_user.len() <= 32
            && self
                .current_user
                .chars()
                .next()
                .map(|c| c.is_ascii_alphanumeric() || c == '_')
                .unwrap_or(false)
            && self
                .current_user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !user_ok
            || secret.is_empty()
            || secret.len() > 1024
            // Tab is a legitimate password byte (lock7);
            // NUL/CR/LF/DEL/other controls still refuse.
            || secret
                .iter()
                .any(|b| *b == 0 || (*b != b'\t' && b.is_ascii_control()) || *b == 0x7f)
            || ctx.entry_len > 256
        {
            return AuthOutcome::BackendUnavailable;
        }
        let mut child = match std::process::Command::new(&self.helper)
            .current_dir("/")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .arg(&self.current_user)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(_) => return AuthOutcome::BackendUnavailable,
        };
        // Write secret + NUL from a thread so a helper that never
        // reads cannot deadlock us; the copy is wiped after.
        // The payload travels over a channel after the spawn
        // succeeds, so a spawn failure (thread::spawn would
        // panic; Builder::spawn returns the error) still
        // leaves the payload here to wipe, with the helper
        // killed and reaped and the verdict failing closed.
        // Capacity for the NUL up front (lock4): to_vec +
        // push reallocates and frees the secret-bearing
        // buffer unwiped.
        let mut payload = Vec::with_capacity(secret.len() + 1);
        payload.extend_from_slice(secret);
        payload.push(0);
        let mut stdin = child.stdin.take();
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let writer = match std::thread::Builder::new()
            .name("crabby-lock-chkpwd-writer".into())
            .spawn(move || {
                if let Ok(mut payload) = rx.recv() {
                    if let Some(mut pipe) = stdin.take() {
                        let _ = pipe.write_all(&payload);
                        let _ = pipe.flush();
                    }
                    wipe_bytes(&mut payload);
                }
            }) {
            Ok(writer) => writer,
            Err(_) => {
                wipe_bytes(&mut payload);
                let _ = child.kill();
                reap_bounded(&mut child);
                return AuthOutcome::BackendUnavailable;
            }
        };
        if let Err(std::sync::mpsc::SendError(mut payload)) = tx.send(payload) {
            // Writer died before receiving: wipe the returned
            // payload, kill+reap the helper, fail closed.
            wipe_bytes(&mut payload);
            let _ = child.kill();
            reap_bounded(&mut child);
            let _ = writer.join();
            return AuthOutcome::BackendUnavailable;
        }
        let deadline = std::time::Instant::now()
            .checked_add(self.timeout.min(Duration::from_secs(60)))
            .unwrap_or_else(std::time::Instant::now);
        let code = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.code(),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        reap_bounded(&mut child);
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    let _ = child.kill();
                    reap_bounded(&mut child);
                    break None;
                }
            }
        };
        let _ = writer.join();
        chkpwd_verdict(code)
    }
    fn backend_label(&self) -> &'static str {
        "unix_chkpwd (current user only)"
    }
}

// ---------- MPRIS media over the session bus ----------

fn dict_get<'a>(items: &'a [Value], key: &str) -> Option<&'a Value> {
    // Duplicate keys are ambiguous evidence, not first-wins:
    // a second PlaybackStatus/CanControl/title must not be
    // ignored into the first value's claim.
    let mut found: Option<&Value> = None;
    for item in items.iter() {
        if let Value::DictEntry(k, v) = item {
            if let Value::String(name) = k.as_ref() {
                if name == key {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(match v.as_ref() {
                        Value::Variant { value, .. } => value.as_ref(),
                        other => other,
                    });
                }
            }
        }
    }
    found
}

/// Capability boolean over every occurrence: a duplicate
/// `CanControl=true` must not hide a later `false`, and a
/// wrong-typed occurrence fails closed. `None` when absent.
fn capability_value(items: &[Value], key: &str) -> Option<bool> {
    let mut seen = false;
    for item in items {
        if let Value::DictEntry(k, v) = item {
            if matches!(k.as_ref(), Value::String(name) if name == key) {
                seen = true;
                let value = match v.as_ref() {
                    Value::Variant { value, .. } => value.as_ref(),
                    other => other,
                };
                if !matches!(value, Value::Bool(true)) {
                    return Some(false);
                }
            }
        }
    }
    seen.then_some(true)
}

fn as_str(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) => Some(sanitize_redacted(s, 160)),
        _ => None,
    }
}
fn as_i64(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Int64(n)) => Some(*n),
        Some(Value::UInt64(n)) => i64::try_from(*n).ok(),
        Some(Value::Int32(n)) => Some(*n as i64),
        Some(Value::UInt32(n)) => Some(*n as i64),
        _ => None,
    }
}

/// Extract a media session from an MPRIS `GetAll(Player)` reply
/// body. Missing metadata stays empty/`None`; nothing is filled
/// in from sample data.
pub fn extract_mpris(props_reply: &[Value], identity: Option<&str>) -> Option<MediaSession> {
    let items = match props_reply.first() {
        Some(Value::Array { items, .. }) => items,
        _ => return None,
    };
    // Bounded examination (lock-depth2): a real GetAll
    // reply carries a handful of properties; an unbounded
    // dict made every per-key scan below linear in a
    // hostile reply size, repeatedly.
    if items.len() > 512 {
        return None;
    }
    // Duplicate known keys are ambiguous evidence (proof14,
    // extending proof13 capability handling): first-wins
    // status/metadata/volume/position is not a session.
    let dup_known = |items: &[Value], keys: &[&str]| {
        keys.iter().any(|key| {
            items
                .iter()
                .filter(|item| {
                    matches!(item, Value::DictEntry(k, _) if matches!(k.as_ref(), Value::String(name) if name == key))
                })
                .count()
                > 1
        })
    };
    if dup_known(items, &["PlaybackStatus", "Metadata", "Position", "Volume"]) {
        return None;
    }
    // Missing/invalid status is not a session at all; never
    // fabricate "Stopped" for a player we could not read.
    // Exact status vocabulary, judged on the raw string:
    // sanitising first would trim/format-launder " Playing"
    // into a playing claim.
    let state = match dict_get(items, "PlaybackStatus") {
        Some(Value::String(s)) if s == "Playing" => PlaybackState::Playing,
        Some(Value::String(s)) if s == "Paused" => PlaybackState::Paused,
        Some(Value::String(s)) if s == "Stopped" => PlaybackState::Stopped,
        _ => return None,
    };
    let metadata = match dict_get(items, "Metadata") {
        Some(Value::Array { items, .. }) if items.len() <= 512 => items.as_slice(),
        // Absent metadata is an unknown-title session;
        // present-but-wrong-typed or oversized metadata
        // is a malformed reply, not a session.
        None => &[],
        _ => return None,
    };
    // Duplicate metadata keys poison that field only
    // (main, proof171): dict_get returns None for a
    // duplicated title/artist/album/length, so the field
    // reads as unknown rather than first-wins, while the
    // session itself stands.
    // Identity is the player's name, never a track title:
    // a missing title is "Unknown title", not fabricated
    // from the app name. (Identity is still accepted for
    // API compatibility but does not invent metadata.)
    let _ = identity;
    let title = as_str(dict_get(metadata, "xesam:title"))
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "Unknown title".into());
    let artist = match dict_get(metadata, "xesam:artist") {
        // Filter before capping (proof16): junk artists
        // must not crowd the real one out of the list.
        Some(Value::Array { items, .. }) => items
            .iter()
            // Bounded examination (lock7): 100k junk artists
            // must not stall extraction; 256 is far past the
            // proof16 crowd-out case.
            .take(256)
            .filter_map(|v| as_str(Some(v)))
            .filter(|a| !a.is_empty())
            .take(4)
            .collect::<Vec<_>>()
            .join(", "),
        other => as_str(other).unwrap_or_default(),
    };
    let artist = sanitize_redacted(&artist, 160);
    let album = as_str(dict_get(metadata, "xesam:album")).unwrap_or_default();
    // Out-of-range times are unknown (0), not clamped into
    // plausible facts: a hostile length of i64::MAX is not a
    // 7-day track, a negative position is not 0:00 of a real
    // track, and a position past the duration is stale.
    let plausible_secs = |us: i64| -> Option<i64> {
        (0..=7 * 24 * 3600 * 1_000_000)
            .contains(&us)
            .then_some(us / 1_000_000)
    };
    let duration_secs = as_i64(dict_get(metadata, "mpris:length"))
        .and_then(plausible_secs)
        .unwrap_or(0);
    let position_secs = as_i64(dict_get(items, "Position"))
        .and_then(plausible_secs)
        .filter(|pos| duration_secs == 0 || *pos <= duration_secs + 1)
        .unwrap_or(0);
    // Volume is 0.0..=1.0 in MPRIS; outside that it is not a
    // volume reading at all.
    let volume = match dict_get(items, "Volume") {
        Some(Value::Double(v)) if v.is_finite() && (0.0..=1.0).contains(v) => {
            Some((v * 100.0).round() as u8)
        }
        _ => None,
    };
    // Capabilities are granted only when advertised, and
    // CanControl=false (or a wrong-typed CanControl) disables
    // transport entirely; absent defaults true per MPRIS.
    let can_control = capability_value(items, "CanControl") != Some(false);
    let cap = |key: &str| can_control && capability_value(items, key) == Some(true);
    // PlayPause needs the transition away from the current
    // state: Playing needs CanPause, Paused/Stopped CanPlay.
    let can_play_pause = match state {
        PlaybackState::Playing => cap("CanPause"),
        PlaybackState::Paused | PlaybackState::Stopped => cap("CanPlay"),
    };
    Some(MediaSession {
        title,
        artist,
        album,
        state,
        position_secs,
        duration_secs,
        volume,
        // Missing capability is not ready: `cap` defaults
        // false and also honours CanControl=false.
        can_next: cap("CanGoNext"),
        can_previous: cap("CanGoPrevious"),
        can_play_pause,
        can_control,
    })
}

pub struct MprisPlayer {
    pub bus_name: String,
    pub session: MediaSession,
}

/// Find the best MPRIS player (playing first, then paused) and
/// read its properties. `Ok(None)` = no player on the bus.
#[cfg(not(unix))]
pub fn mpris_refresh(_conn: &mut Connection) -> Result<Option<MprisPlayer>, String> {
    Err("MPRIS unavailable: D-Bus session bus is Unix-only".into())
}

/// Per-call D-Bus timeout inside an overall deadline:
/// `min(DBUS_TIMEOUT, remaining)`, or `None` once the
/// deadline has passed (no further call is made).
#[cfg(unix)]
fn dbus_timeout_until(deadline: std::time::Instant, now: std::time::Instant) -> Option<Duration> {
    let remaining = deadline.checked_duration_since(now)?;
    if remaining.is_zero() {
        return None;
    }
    Some(DBUS_TIMEOUT.min(remaining))
}

#[cfg(unix)]
pub fn mpris_refresh(conn: &mut Connection) -> Result<Option<MprisPlayer>, String> {
    // One overall budget for the whole refresh, ListNames
    // included: hanging fake players must not freeze the
    // lock UI for sequential per-call timeouts.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let Some(timeout) = dbus_timeout_until(deadline, std::time::Instant::now()) else {
        return Err("MPRIS unavailable: D-Bus deadline exceeded".into());
    };
    let names = conn
        .call_timeout(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "ListNames",
            &[],
            timeout,
        )
        .map_err(|e| clean_dbus_error(&e))?;
    // A malformed ListNames reply is unavailable, not
    // "no player" (lock-depth2 honest partial state).
    let Some(Value::Array { items, .. }) = names.first() else {
        return Err("MPRIS unavailable: malformed ListNames reply".into());
    };
    // Filter/dedupe over the whole (already received) name
    // list before capping: unique :1.NNN names must not
    // crowd out the real player (proof18).
    let mut players: Vec<String> = Vec::new();
    {
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for item in items {
            if let Value::String(name) = item {
                if valid_mpris_bus_name(name) && seen.insert(name.as_str()) {
                    players.push(name.clone());
                }
            }
        }
    }
    players.sort();
    let total_players = players.len();
    players.truncate(64);
    let mut best: Option<MprisPlayer> = None;
    let mut queried = 0usize;
    for name in players {
        let Some(timeout) = dbus_timeout_until(deadline, std::time::Instant::now()) else {
            break;
        };
        if best
            .as_ref()
            .is_some_and(|b| b.session.state == PlaybackState::Playing)
        {
            break;
        }
        queried += 1;
        let props = conn.call_timeout(
            Some(&name),
            "/org/mpris/MediaPlayer2",
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &[Value::String("org.mpris.MediaPlayer2.Player".into())],
            timeout,
        );
        let Ok(props) = props else { continue };
        // No Identity Get: extract_mpris discards it (the
        // player's name is never track metadata), so the
        // call only burned deadline budget per player.
        let Some(session) = extract_mpris(&props, None) else {
            continue;
        };
        let rank = |s: PlaybackState| match s {
            PlaybackState::Playing => 0,
            PlaybackState::Paused => 1,
            PlaybackState::Stopped => 2,
        };
        if best
            .as_ref()
            .map(|b| rank(session.state) < rank(b.session.state))
            .unwrap_or(true)
        {
            best = Some(MprisPlayer {
                bus_name: name,
                session,
            });
        }
    }
    // Players existed but none was readable, or the
    // deadline/cap left some unqueried: that is
    // unavailable/partial, never a clean "no player"
    // (lock-depth2).
    if best.is_none() && total_players > 0 && queried < total_players {
        return Err("MPRIS unavailable: player scan incomplete".into());
    }
    if best.is_none() && total_players > 0 {
        return Err("MPRIS unavailable: no readable player".into());
    }
    Ok(best)
}

/// Canonical D-Bus unique name (`:1.42`): identifies one
/// connection, unlike a well-known name that a different
/// player can re-acquire after the original exits.
#[cfg(any(unix, test))]
fn valid_unique_bus_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(':') else {
        return false;
    };
    let mut parts = rest.split('.');
    let digit_run = |v: Option<&str>| {
        v.is_some_and(|v| !v.is_empty() && v.len() <= 10 && v.bytes().all(|b| b.is_ascii_digit()))
    };
    digit_run(parts.next()) && digit_run(parts.next()) && parts.next().is_none()
}

/// Resolve the player's *current* owner to its unique
/// name and re-read its session from that connection
/// (lock-depth2 wrong-target): capabilities captured at
/// refresh time must not authorise driving whoever owns
/// the well-known name now. Control/volume calls are
/// then addressed to the unique name, which cannot be
/// re-acquired by a different player.
#[cfg(unix)]
fn mpris_fresh_target(
    conn: &mut Connection,
    bus_name: &str,
    deadline: std::time::Instant,
) -> Result<(String, MediaSession), String> {
    let timeout = dbus_timeout_until(deadline, std::time::Instant::now())
        .ok_or("MPRIS unavailable: D-Bus deadline exceeded")?;
    let owner = conn
        .call_timeout(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "GetNameOwner",
            &[Value::String(bus_name.to_string())],
            timeout,
        )
        .map_err(|e| clean_dbus_error(&e))?;
    let unique = match owner.first() {
        Some(Value::String(name)) if valid_unique_bus_name(name) => name.clone(),
        _ => return Err("MPRIS unavailable: malformed GetNameOwner reply".into()),
    };
    let timeout = dbus_timeout_until(deadline, std::time::Instant::now())
        .ok_or("MPRIS unavailable: D-Bus deadline exceeded")?;
    let props = conn
        .call_timeout(
            Some(&unique),
            "/org/mpris/MediaPlayer2",
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &[Value::String("org.mpris.MediaPlayer2.Player".into())],
            timeout,
        )
        .map_err(|e| clean_dbus_error(&e))?;
    let session =
        extract_mpris(&props, None).ok_or("MPRIS unavailable: player session unreadable")?;
    Ok((unique, session))
}

fn valid_mpris_bus_name(name: &str) -> bool {
    name.len() <= 255
        && name.starts_with("org.mpris.MediaPlayer2.")
        && name["org.mpris.MediaPlayer2.".len()..]
            .split('.')
            .all(|el| {
                !el.is_empty()
                    && (el.as_bytes()[0].is_ascii_alphabetic() || el.as_bytes()[0] == b'_')
                    && el
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            })
}

/// Whether a transport method is advertised by this session.
pub fn mpris_control_allowed(session: &MediaSession, method: &str) -> bool {
    session.can_control
        && match method {
            "PlayPause" => session.can_play_pause,
            "Next" => session.can_next,
            "Previous" => session.can_previous,
            _ => false,
        }
}

/// Drive a player: `PlayPause` / `Next` / `Previous`. The
/// session that advertised the capability is required — a
/// bare bus name + method would bypass CanControl/Can*.
#[cfg(not(unix))]
pub fn mpris_control(
    _conn: &mut Connection,
    player: &MprisPlayer,
    method: &str,
) -> Result<(), String> {
    // Bus+session bound together (lock7): capabilities
    // from player A cannot authorise driving player B.
    if !valid_mpris_bus_name(&player.bus_name) || !mpris_control_allowed(&player.session, method) {
        return Err("refused: transport not advertised by this player".into());
    }
    Err("MPRIS unavailable: D-Bus session bus is Unix-only".into())
}
#[cfg(unix)]
pub fn mpris_control(
    conn: &mut Connection,
    player: &MprisPlayer,
    method: &str,
) -> Result<(), String> {
    if !valid_mpris_bus_name(&player.bus_name) || !mpris_control_allowed(&player.session, method) {
        return Err("refused: transport not advertised by this player".into());
    }
    // Revalidate against the current owner and address
    // its unique name (lock-depth2): the well-known name
    // may have been re-acquired by a different player
    // since refresh, whose capabilities were never read.
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let (unique, fresh) = mpris_fresh_target(conn, &player.bus_name, deadline)?;
    if !mpris_control_allowed(&fresh, method) {
        return Err("refused: transport not advertised by this player".into());
    }
    let timeout = dbus_timeout_until(deadline, std::time::Instant::now())
        .ok_or("MPRIS unavailable: D-Bus deadline exceeded")?;
    conn.call_timeout(
        Some(&unique),
        "/org/mpris/MediaPlayer2",
        Some("org.mpris.MediaPlayer2.Player"),
        method,
        &[],
        timeout,
    )
    .map(|_| ())
    .map_err(|e| clean_dbus_error(&e))
}

/// Set player volume (0..=100) via the `Volume` property.
/// Requires a controllable session that reported a volume.
#[cfg(not(unix))]
pub fn mpris_set_volume(
    _conn: &mut Connection,
    player: &MprisPlayer,
    percent: u8,
) -> Result<(), String> {
    if !valid_mpris_bus_name(&player.bus_name)
        || !player.session.can_control
        || player.session.volume.is_none()
        || percent > 100
    {
        return Err("refused: volume not controllable on this player".into());
    }
    Err("MPRIS unavailable: D-Bus session bus is Unix-only".into())
}
#[cfg(unix)]
pub fn mpris_set_volume(
    conn: &mut Connection,
    player: &MprisPlayer,
    percent: u8,
) -> Result<(), String> {
    if !valid_mpris_bus_name(&player.bus_name)
        || !player.session.can_control
        || player.session.volume.is_none()
        || percent > 100
    {
        return Err("refused: volume not controllable on this player".into());
    }
    // Same fresh-owner revalidation as transport control.
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let (unique, fresh) = mpris_fresh_target(conn, &player.bus_name, deadline)?;
    if !fresh.can_control || fresh.volume.is_none() {
        return Err("refused: volume not controllable on this player".into());
    }
    let value =
        Value::variant(Value::Double(percent as f64 / 100.0)).map_err(|e| clean_error(&e))?;
    let timeout = dbus_timeout_until(deadline, std::time::Instant::now())
        .ok_or("MPRIS unavailable: D-Bus deadline exceeded")?;
    conn.call_timeout(
        Some(&unique),
        "/org/mpris/MediaPlayer2",
        Some("org.freedesktop.DBus.Properties"),
        "Set",
        &[
            Value::String("org.mpris.MediaPlayer2.Player".into()),
            Value::String("Volume".into()),
            value,
        ],
        timeout,
    )
    .map(|_| ())
    .map_err(|e| clean_dbus_error(&e))
}

#[cfg(not(unix))]
pub fn session_bus() -> Result<Connection, String> {
    Err("D-Bus session bus unavailable on this platform (Unix-only)".into())
}
#[cfg(unix)]
pub fn session_bus() -> Result<Connection, String> {
    // Pin to the invoking user's runtime bus (lock7),
    // parity with system_bus: a spoofed
    // DBUS_SESSION_BUS_ADDRESS must not point MPRIS at a
    // fake bus with spoofed metadata/transport targets.
    let uid = current_uid().ok_or("session bus unavailable: no uid")?;
    let address = format!("unix:path=/run/user/{uid}/bus");
    let addresses = parse_bus_addresses(&address).map_err(|e| clean_dbus_error(&e))?;
    Connection::connect_any(&addresses).map_err(|e| clean_dbus_error(&e))
}

// ---------- logind lock request (request-only) ----------

#[cfg(not(unix))]
pub fn system_bus() -> Result<Connection, String> {
    Err("D-Bus system bus unavailable on this platform (Unix-only)".into())
}
#[cfg(unix)]
pub fn system_bus() -> Result<Connection, String> {
    // Fixed address: honoring DBUS_SYSTEM_BUS_ADDRESS would let
    // the lock-screen environment point logind calls at a fake
    // bus.
    let address = "unix:path=/run/dbus/system_bus_socket".to_string();
    let addresses = parse_bus_addresses(&address).map_err(|e| clean_dbus_error(&e))?;
    Connection::connect_any(&addresses).map_err(|e| clean_dbus_error(&e))
}

/// Ask logind to lock this session (`Session.Lock()`).
/// There is deliberately no `Manager.LockSessions()`
/// fallback: a failed per-session lookup must not widen
/// the request to every session. This is a *request*: the OS
/// owns the real lock surface, so the result is reported as a
/// request outcome and never as "session locked by Crabby".
#[cfg(not(unix))]
pub fn request_system_lock() -> Result<String, String> {
    Err("System lock request unavailable: logind is Unix-only; \
         no lock was requested."
        .into())
}
#[cfg(unix)]
pub fn request_system_lock() -> Result<String, String> {
    let mut conn = system_bus()?;
    let pid = std::process::id();
    let session_path = conn
        .call_timeout(
            Some("org.freedesktop.login1"),
            "/org/freedesktop/login1",
            Some("org.freedesktop.login1.Manager"),
            "GetSessionByPID",
            &[Value::UInt32(pid)],
            DBUS_TIMEOUT,
        )
        .ok()
        .and_then(|v| match v.first() {
            Some(Value::ObjectPath(p))
                if p.strip_prefix("/org/freedesktop/login1/session/")
                    .is_some_and(|rest| {
                        !rest.is_empty()
                            && !rest.contains('/')
                            && rest.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    }) =>
            {
                Some(p.clone())
            }
            _ => None,
        });
    if let Some(path) = session_path {
        conn.call_timeout(
            Some("org.freedesktop.login1"),
            &path,
            Some("org.freedesktop.login1.Session"),
            "Lock",
            &[],
            DBUS_TIMEOUT,
        )
        .map_err(|e| format!("logind refused the lock request: {}", clean_dbus_error(&e)))?;
        return Ok("Lock requested from the system (logind Session.Lock). \
             The system owns the lock surface; this window did not lock the session."
            .into());
    }
    // Fail closed: escalating a failed per-session lookup
    // to LockSessions would lock every session without the
    // user asking for that scope.
    Err(
        "System lock request unavailable: could not resolve this session via logind; \
         no lock was requested."
            .into(),
    )
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_filtered_passwd_row_shadows_later_identity() {
        let content = "alice:x:1000:1000:Alice:/home/alice:/usr/sbin/nologin\n\
                       alice:x:1001:1001:Alice:/home/alice:/bin/bash\n";
        assert!(parse_passwd_users(content, Some(1001)).is_empty());
        assert_eq!(username_for_uid(content, 1001), None);
    }

    #[test]
    fn proof8_malformed_read_row_still_suppresses_unread_twin() {
        let now = 1_700_000_000;
        let unread = format!("1\t{}\t1\t0\t0\tMail\tHello\tbody\t\t\t", now - 60);
        // Read twin with a future timestamp / bad urgency /
        // overlong line: each must still claim id 1.
        for read in [
            format!("1\t{}\t1\t1\t0\tMail\tHello\tbody\t\t\t", now + 10_000),
            format!("1\t{}\t9\t1\t0\tMail\tHello\tbody\t\t\t", now - 30),
            format!(
                "1\t{}\t1\t1\t0\tMail\t{}\tbody\t\t\t",
                now - 30,
                "x".repeat(20_000)
            ),
        ] {
            let content = format!("crabby-shell-notifications 1\n{unread}\n{read}\n");
            assert!(
                parse_notifications_at(&content, now).is_empty(),
                "{read:.60}"
            );
        }
    }

    #[test]
    fn proof8_low_discharging_battery_not_hidden_by_full_one() {
        let root = std::env::temp_dir().join(format!("crabby-lock-batt8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (dir, status, cap) in [("BAT0", "Full", "100"), ("BAT1", "Discharging", "5")] {
            let bat = root.join(dir);
            std::fs::create_dir_all(&bat).unwrap();
            for (name, value) in [
                ("type", "Battery"),
                ("present", "1"),
                ("status", status),
                ("capacity", cap),
            ] {
                std::fs::write(bat.join(name), value).unwrap();
            }
        }
        let (status, _label) = read_battery_from(&root);
        assert!(status.is_low(), "{status:?}");
        assert_eq!(status.percent, Some(5));
        let _ = std::fs::remove_dir_all(&root);
    }
    use super::*;
    use crate::model::CredentialKind;

    const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
roshan:x:1000:1000:Roshan Kumar Singh,,,:/home/roshan:/bin/bash
family:x:1001:1001:Family:/home/family:/usr/bin/fish
svc:x:1002:1002:Service:/srv/svc:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
edge:x:59999:59999:Edge:/home/edge:/bin/zsh
over:x:60000:60000:Over:/home/over:/bin/bash
bad name:x:1003:1003:Bad:/home/bad:/bin/bash
roshan:x:1000:1000:Dup:/home/roshan:/bin/bash
";

    #[test]
    fn passwd_users_filtered_capped_and_current_first() {
        let users = parse_passwd_users(PASSWD, Some(1001));
        let ids: Vec<&str> = users.iter().map(|u| u.id.as_str()).collect();
        assert_eq!(ids, ["family", "roshan", "edge"]);
        assert!(users[0].signed_in);
        assert_eq!(users[0].session_hint, "Current user");
        assert!(users.iter().all(|u| !u.sample));
        assert!(!format!("{users:?}").contains("/home/"));
        assert_eq!(username_for_uid(PASSWD, 1000).as_deref(), Some("roshan"));
        assert_eq!(username_for_uid(PASSWD, 4242), None);
        // A second name for the same uid is ambiguous identity
        // evidence (proof171): neither lists as signed-in.
        let alias = parse_passwd_users(
            "roshan:x:1000:1000:R:/home/r:/bin/bash\nalias:x:1000:1000:A:/home/a:/bin/bash\n",
            Some(1000),
        );
        assert!(alias.is_empty(), "{alias:?}");
    }

    #[test]
    fn passwd_uid_spelling_must_be_canonical() {
        // Non-canonical uid/gid spellings are not the identity
        // other passwd readers resolve: they must not list,
        // must not claim signed-in, and must not shadow the
        // canonical entry for the same uid.
        for bad in [
            "+1000",
            "01000",
            " 1000",
            "1000 ",
            "0001000",
            "4294967296",
            "99999999999999999999",
            "4294967295",
            "10_00",
            "0x3e8",
        ] {
            let text = format!("evil:x:{bad}:1000:E:/home/e:/bin/bash\n");
            assert!(
                parse_passwd_users(&text, Some(1000)).is_empty(),
                "uid {bad:?}"
            );
            assert_eq!(username_for_uid(&text, 1000), None, "uid {bad:?}");
        }
        for bad in ["+0", "00", " 0", "0 "] {
            let text = format!("evil:x:{bad}:0:E:/root:/bin/bash\n");
            assert_eq!(username_for_uid(&text, 0), None, "uid {bad:?}");
        }
        // Gid is part of the identity record: malformed gid
        // rejects the row instead of being ignored.
        for bad_gid in ["+1000", "01000", "garbage", "", "4294967295"] {
            let text = format!("roshan:x:1000:{bad_gid}:R:/home/r:/bin/bash\n");
            assert!(
                parse_passwd_users(&text, Some(1000)).is_empty(),
                "gid {bad_gid:?}"
            );
            assert_eq!(username_for_uid(&text, 1000), None, "gid {bad_gid:?}");
        }
        // Whitespace-trimmed username/shell are not canonical
        // passwd fields either.
        assert!(
            parse_passwd_users(" roshan:x:1000:1000:R:/home/r:/bin/bash\n", Some(1000)).is_empty()
        );
        assert!(
            parse_passwd_users("roshan:x:1000:1000:R:/home/r: /bin/bash\n", Some(1000)).is_empty()
        );
        // A non-canonical first row must not shadow the real
        // canonical row for the current uid.
        let text = "evil:x:+1000:1000:E:/home/e:/bin/bash\n\
                    roshan:x:1000:1000:R:/home/r:/bin/bash\n";
        let users = parse_passwd_users(text, Some(1000));
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].id, "roshan");
        assert!(users[0].signed_in);
        assert_eq!(username_for_uid(text, 1000).as_deref(), Some("roshan"));
        // Canonical edge uids still resolve.
        assert_eq!(username_for_uid(PASSWD, 0).as_deref(), Some("root"));
        assert_eq!(username_for_uid(PASSWD, 65534).as_deref(), Some("nobody"));
    }

    #[test]
    fn username_for_uid_ambiguous_or_oversize_fails_closed() {
        // Two distinct names claiming one uid: no first-wins
        // identity guess. The same name repeated is unambiguous.
        assert_eq!(
            username_for_uid(
                "evil:x:1000:1000:E:/home/e:/bin/bash\nroshan:x:1000:1000:R:/home/r:/bin/bash\n",
                1000
            ),
            None
        );
        assert_eq!(
            username_for_uid(
                "roshan:x:1000:1000:R:/home/r:/bin/bash\nroshan:x:1000:1000:R:/home/r:/bin/bash\n",
                1000
            )
            .as_deref(),
            Some("roshan")
        );
        // Oversize passwd text is refused, not scanned.
        let mut big = String::from("roshan:x:1000:1000:R:/home/r:/bin/bash\n");
        while big.len() <= 1024 * 1024 {
            big.push_str("# padding padding padding padding\n");
        }
        assert_eq!(username_for_uid(&big, 1000), None);
    }

    #[test]
    fn passwd_current_user_survives_user_cap() {
        // Filler rows must not push the current user out of
        // the capped list.
        let mut text = String::new();
        for i in 0..512u32 {
            text.push_str(&format!(
                "u{}:x:{}:{}:U:/home/u:/bin/bash\n",
                1000 + i,
                1000 + i,
                1000 + i
            ));
        }
        text.push_str("roshan:x:2000:2000:R:/home/r:/bin/bash\n");
        let users = parse_passwd_users(&text, Some(2000));
        assert_eq!(users.len(), 512);
        assert_eq!(users[0].id, "roshan");
        assert!(users[0].signed_in);
    }

    #[test]
    fn battery_states_and_time_estimates() {
        assert_eq!(parse_battery_state("Charging"), BatteryState::Charging);
        assert_eq!(
            parse_battery_state("Not charging"),
            BatteryState::NotCharging
        );
        assert_eq!(parse_battery_state("garbage"), BatteryState::Unknown);
        // 30 Wh left at 10 W discharging = 180 min.
        assert_eq!(
            battery_minutes(
                BatteryState::Discharging,
                Some(30_000_000),
                Some(50_000_000),
                Some(10_000_000),
                None,
                None,
                None
            ),
            Some(180)
        );
        // Charge counters: 2 Ah to full at 1 A = 120 min.
        assert_eq!(
            battery_minutes(
                BatteryState::Charging,
                None,
                None,
                None,
                Some(3_000_000),
                Some(5_000_000),
                Some(1_000_000)
            ),
            Some(120)
        );
        // Zero rate / full state: no invented estimate.
        assert_eq!(
            battery_minutes(
                BatteryState::Discharging,
                Some(1),
                Some(2),
                Some(0),
                None,
                None,
                None
            ),
            None
        );
        assert_eq!(
            battery_minutes(
                BatteryState::Full,
                Some(2),
                Some(2),
                Some(1),
                None,
                None,
                None
            ),
            None
        );
    }

    #[test]
    fn battery_from_sysfs_tree_and_absent_is_honest() {
        let root = std::env::temp_dir().join(format!("crabby-lock-batt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bat = root.join("BAT0");
        std::fs::create_dir_all(&bat).unwrap();
        for (name, value) in [
            ("type", "Battery"),
            ("present", "1"),
            ("status", "Discharging"),
            ("capacity", "64"),
            ("energy_now", "32000000"),
            ("energy_full", "50000000"),
            ("power_now", "16000000"),
        ] {
            std::fs::write(bat.join(name), value).unwrap();
        }
        let ac = root.join("AC");
        std::fs::create_dir_all(&ac).unwrap();
        std::fs::write(ac.join("type"), "Mains").unwrap();
        let (status, label) = read_battery_from(&root);
        assert_eq!(status.percent, Some(64));
        assert_eq!(status.minutes_remaining, Some(120));
        assert!(label.contains("BAT0"), "{label}");
        // Absent: no percentage, honest label.
        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let (status, _) = read_battery_from(&empty);
        assert_eq!(status, BatteryStatus::no_battery());
        assert_eq!(status.percent, None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn network_route_wireless_and_vpn() {
        let route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\n";
        let wireless = "Inter-| sta-|   Quality        |   Discarded packets\n\
                         face | tus | link level noise |  nwid  crypt   frag\n\
                         wlan0: 0000   49.  -61.  -256        0      0      0\n";
        let oper = vec![
            ("wlan0".to_string(), "up".to_string()),
            ("wg0".to_string(), "unknown".to_string()),
        ];
        let net = network_status(route, wireless, &oper);
        assert_eq!(net.kind, NetworkKind::Wifi);
        assert_eq!(net.ssid, None, "SSID is never invented");
        assert_eq!(net.signal_bars, 3);
        // wg0 is up but the default route is via wlan0: traffic
        // is not in the tunnel, so no VPN claim.
        assert!(!net.vpn_active);
        // Ethernet default route.
        let route_eth = "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 0101A8C0 0003 0 0 100 00000000\n";
        let net = network_status(route_eth, "", &[("eth0".into(), "up".into())]);
        assert_eq!(net.kind, NetworkKind::Ethernet);
        assert!(!net.vpn_active);
        // No default route: offline even with an interface up.
        let net = network_status(
            "Iface Destination Gateway Flags\neth0 0001A8C0 00000000 0001\n",
            "",
            &[("eth0".into(), "up".into())],
        );
        assert_eq!(net.kind, NetworkKind::Offline);
        assert_eq!(signal_bars(0.0), 0);
        assert_eq!(signal_bars(70.0), 4);
        assert_eq!(signal_bars(85.0), 3);
    }

    #[test]
    fn notifications_history_parse_hostile_safe() {
        let text = "crabby-shell-notifications 1\n\
            3\t300\t1\t0\t0\tMail\tHello\\tthere\tBody \\\\ text\t\t\t\n\
            2\t200\t1\t1\t0\tMail\tAlready read\tsecret\t\t\t\n\
            1\t100\t2\t0\t0\tAuth\tCode\t123456\t\tauth.otp\t\n\
            bogus row\n\
            3\t400\t1\t0\t0\tMail\tDuplicate id\tbody\t\t\t\n";
        let items = parse_notifications(text);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, 3);
        // Unread duplicates: the newest row for an id wins.
        assert_eq!(items[0].title, "Duplicate id");
        assert!(!items[0].sensitive);
        assert!(items[1].sensitive, "auth category marks sensitive");
        assert!(parse_notifications("nope\n").is_empty());
        assert!(parse_notifications("").is_empty());
    }

    fn ctx(user: &str) -> AuthContext<'_> {
        AuthContext {
            user_id: user,
            session_id: None,
            kind: CredentialKind::Password,
            entry_len: 4,
        }
    }

    #[test]
    fn chkpwd_verdict_mapping() {
        assert_eq!(chkpwd_verdict(Some(0)), AuthOutcome::Accepted);
        assert_eq!(chkpwd_verdict(Some(7)), AuthOutcome::Rejected);
        assert_eq!(chkpwd_verdict(Some(10)), AuthOutcome::BackendUnavailable);
        assert_eq!(chkpwd_verdict(Some(1)), AuthOutcome::BackendUnavailable);
        assert_eq!(chkpwd_verdict(None), AuthOutcome::BackendUnavailable);
    }

    #[cfg(unix)]
    #[test]
    fn chkpwd_fake_helper_accept_reject_missing_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-lock-chkpwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let helper = dir.join("unix_chkpwd");
        // Accepts only the exact secret+NUL on stdin for argv user.
        std::fs::write(
            &helper,
            "#!/bin/sh\n[ \"$1\" = \"roshan\" ] || exit 10\n\
             data=$(dd bs=1 count=5 2>/dev/null | od -An -tx1 | tr -d ' \\n')\n\
             [ \"$data\" = \"7061737300\" ] && exit 0\nexit 7\n",
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut auth = UnixChkpwdAuthenticator::with_helper(
            helper.clone(),
            "roshan".into(),
            Duration::from_secs(5),
        );
        assert_eq!(
            auth.verify_secure(&ctx("roshan"), b"pass"),
            AuthOutcome::Accepted
        );
        assert_eq!(
            auth.verify_secure(&ctx("roshan"), b"nope"),
            AuthOutcome::Rejected
        );
        // Another user is refused before the helper runs.
        assert_eq!(
            auth.verify_secure(&ctx("family"), b"pass"),
            AuthOutcome::BackendUnavailable
        );
        // Missing helper fails closed.
        let mut missing = UnixChkpwdAuthenticator::with_helper(
            dir.join("no-such-helper"),
            "roshan".into(),
            Duration::from_secs(1),
        );
        assert_eq!(
            missing.verify_secure(&ctx("roshan"), b"pass"),
            AuthOutcome::BackendUnavailable
        );
        // A hanging helper times out as unavailable.
        std::fs::write(&helper, "#!/bin/sh\nsleep 5\n").unwrap();
        let mut slow = UnixChkpwdAuthenticator::with_helper(
            helper,
            "roshan".into(),
            Duration::from_millis(200),
        );
        assert_eq!(
            slow.verify_secure(&ctx("roshan"), b"pass"),
            AuthOutcome::BackendUnavailable
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn dict(pairs: Vec<(&str, Value)>) -> Value {
        Value::Array {
            element: "{sv}".into(),
            items: pairs
                .into_iter()
                .map(|(k, v)| {
                    Value::DictEntry(
                        Box::new(Value::String(k.into())),
                        Box::new(Value::variant(v).unwrap()),
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn mpris_extraction_from_getall() {
        let metadata = dict(vec![
            ("xesam:title", Value::String("Song".into())),
            (
                "xesam:artist",
                Value::Array {
                    element: "s".into(),
                    items: vec![Value::String("A".into()), Value::String("B".into())],
                },
            ),
            ("xesam:album", Value::String("Album".into())),
            ("mpris:length", Value::Int64(214_000_000)),
        ]);
        let props = vec![dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("Metadata", metadata),
            ("Position", Value::Int64(84_000_000)),
            ("Volume", Value::Double(0.6)),
            ("CanGoNext", Value::Bool(true)),
            ("CanGoPrevious", Value::Bool(false)),
            ("CanPlay", Value::Bool(true)),
            ("CanPause", Value::Bool(true)),
        ])];
        let m = extract_mpris(&props, Some("Player")).unwrap();
        assert_eq!(m.title, "Song");
        assert_eq!(m.artist, "A, B");
        assert_eq!(m.duration_secs, 214);
        assert_eq!(m.position_secs, 84);
        assert_eq!(m.volume, Some(60));
        assert!(m.can_next && !m.can_previous && m.can_play_pause);
        // No Volume property: volume stays unknown, never invented.
        let props = vec![dict(vec![(
            "PlaybackStatus",
            Value::String("Paused".into()),
        )])];
        let m = extract_mpris(&props, Some("VLC")).unwrap();
        assert_eq!(m.volume, None);
        // Player identity is not a track title.
        assert_eq!(m.title, "Unknown title");
        assert_eq!(m.state, PlaybackState::Paused);
        assert!(extract_mpris(&[], None).is_none());
    }

    #[test]
    fn proof5_notifications_reject_garbage_read_flag_and_extra_fields() {
        let row = |read: &str, extra: &str| {
            format!(
            "crabby-shell-notifications 1\n1\t1000\t1\t{read}\t0\tMail\tTitle\tBody\t\t\t{extra}\n"
        )
        };
        assert_eq!(parse_notifications(&row("0", "")).len(), 1);
        assert!(parse_notifications(&row("garbage", "")).is_empty());
        assert!(parse_notifications(&row("2", "")).is_empty());
        assert!(
            parse_notifications(&row("0", "\textra")).is_empty(),
            "extra field"
        );
    }

    #[test]
    fn proof5_battery_minutes_never_wraps_and_down_iface_is_offline() {
        // remaining*60/rate chosen so the i128 quotient wraps i64 to 60.
        let mins = battery_minutes(
            BatteryState::Discharging,
            Some(i64::MAX / 2),
            Some(i64::MAX / 2),
            Some(1),
            None,
            None,
            None,
        );
        assert_eq!(mins, None);
        let route = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\neth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n";
        let status = network_status(route, "", &[("eth0".into(), "down".into())]);
        assert_eq!(
            status.kind,
            NetworkKind::Offline,
            "default route on down iface"
        );
    }

    #[test]
    fn proof5_chkpwd_refuses_option_user_and_nul_secret() {
        let mut auth = UnixChkpwdAuthenticator::with_helper(
            std::path::PathBuf::from("/bin/true"),
            "--help".into(),
            Duration::from_secs(1),
        );
        assert_eq!(
            auth.verify_secure(&ctx("--help"), b"secret"),
            AuthOutcome::BackendUnavailable
        );
        let mut auth = UnixChkpwdAuthenticator::with_helper(
            std::path::PathBuf::from("/bin/true"),
            "roshan".into(),
            Duration::from_secs(1),
        );
        assert_eq!(
            auth.verify_secure(&ctx("roshan"), b"sec\0ret"),
            AuthOutcome::BackendUnavailable
        );
        assert_eq!(
            auth.verify_secure(&ctx("roshan"), b""),
            AuthOutcome::BackendUnavailable
        );
    }

    #[test]
    fn proof5_mpris_missing_can_play_pause_is_not_ready() {
        let props = vec![dict(vec![(
            "PlaybackStatus",
            Value::String("Paused".into()),
        )])];
        let m = extract_mpris(&props, Some("VLC")).unwrap();
        assert!(
            !m.can_play_pause,
            "missing CanPlay/CanPause must not claim ready"
        );
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn battery_minutes_huge_counters_do_not_wrap() {
        // remaining*60/rate far beyond i64: casting i128 -> i64
        // before the range check wraps into a plausible value.
        for (now, full, rate) in [
            (i64::MAX / 2, i64::MAX / 2, 1),
            (i64::MAX, i64::MAX, 3),
            (4_000_000_000_000_000_000, 4_000_000_000_000_000_000, 7),
        ] {
            assert_eq!(
                battery_minutes(
                    BatteryState::Discharging,
                    Some(now),
                    Some(full),
                    Some(rate),
                    None,
                    None,
                    None,
                ),
                None,
                "now {now} full {full} rate {rate}"
            );
        }
        // Sane values still estimate.
        assert_eq!(
            battery_minutes(
                BatteryState::Discharging,
                Some(30_000_000),
                Some(60_000_000),
                Some(10_000_000),
                None,
                None,
                None,
            ),
            Some(180)
        );
    }

    #[test]
    fn notifications_sensitive_content_detected() {
        let content = "crabby-shell-notifications 1\n\
            1\t1700000000\t1\t0\t0\tMessages\tYour OTP is 123456\tDo not share\t\tchat\t\n\
            2\t1700000001\t1\t0\t0\tBank\tPassword reset\tUse code 998877\t\tchat\t\n\
            3\t1700000002\t1\t0\t0\tMail\tLunch tomorrow?\tSee you at noon\t\tchat\t\n";
        let items = parse_notifications(content);
        assert_eq!(items.len(), 3);
        let by_id = |id: u64| items.iter().find(|n| n.id == id).unwrap();
        assert!(by_id(1).sensitive, "OTP in title must be sensitive");
        assert!(by_id(2).sensitive, "password in title must be sensitive");
        assert!(!by_id(3).sensitive);
    }

    #[test]
    fn notifications_category_only_security_verification_sensitive() {
        // Regression: bare category terms must mark sensitive
        // even when title/body contain no "... code" phrase.
        let content = "crabby-shell-notifications 1\n\
            1\t1700000000\t1\t0\t0\tAccounts\tSign-in attempt\tApprove on your phone\t\tsecurity\t\n\
            2\t1700000001\t1\t0\t0\tAccounts\tConfirm it is you\tTap to continue\t\tverification\t\n\
            3\t1700000002\t1\t0\t0\tMail\tLunch tomorrow?\tSee you at noon\t\tchat\t\n";
        let items = parse_notifications(content);
        assert_eq!(items.len(), 3);
        let by_id = |id: u64| items.iter().find(|n| n.id == id).unwrap();
        assert!(by_id(1).sensitive, "security category alone is sensitive");
        assert!(
            by_id(2).sensitive,
            "verification category alone is sensitive"
        );
        assert!(!by_id(3).sensitive);
    }

    #[test]
    fn notifications_malformed_fields_skipped() {
        // read flag must be exactly 0/1, urgency/resident sane,
        // exactly 11 fields, created not absurd.
        let content = "crabby-shell-notifications 1\n\
            1\t1700000000\t1\t2\t0\tApp\tTitle\tBody\t\tchat\t\n\
            2\t1700000000\t9\t0\t0\tApp\tTitle\tBody\t\tchat\t\n\
            3\t-5\t1\t0\t0\tApp\tTitle\tBody\t\tchat\t\n\
            4\t1700000000\t1\t0\t0\tApp\tTitle\tBody\t\tchat\t\textra\n\
            5\t1700000000\t1\t0\t0\tApp\tGood\tBody\t\tchat\t\n";
        let items = parse_notifications(content);
        assert_eq!(
            items.iter().map(|n| n.id).collect::<Vec<_>>(),
            vec![5],
            "only the well-formed row survives: {items:?}"
        );
    }

    #[test]
    fn passwd_duplicate_uid_not_both_current() {
        let content = "\
alice:x:1000:1000:Alice:/home/alice:/bin/bash
mallory:x:1000:1000:Alice:/home/mallory:/bin/bash
bob:x:1001:1001:Bob:/home/bob:/bin/bash
";
        let users = parse_passwd_users(content, Some(1000));
        // Differing duplicate uid poisons both (proof171).
        assert_eq!(users.iter().filter(|u| u.signed_in).count(), 0);
        assert_eq!(users.len(), 1, "duplicate uid rows: {users:?}");
        assert_eq!(users[0].id, "bob");
    }

    #[test]
    fn mpris_extract_invalid_status_and_capabilities() {
        // No/invalid PlaybackStatus: no session, not "Stopped".
        let props = vec![dict_for_test(vec![(
            "Metadata",
            Value::dict(
                "s",
                "v",
                vec![(
                    Value::String("xesam:title".into()),
                    Value::variant(Value::String("Song".into())).unwrap(),
                )],
            ),
        )])];
        assert!(extract_mpris(&props, Some("Player")).is_none());
        let props = vec![dict_for_test(vec![(
            "PlaybackStatus",
            Value::String("Exploding".into()),
        )])];
        assert!(extract_mpris(&props, Some("Player")).is_none());
        // Missing CanPlay/CanPause must not default to allowed.
        let props = vec![dict_for_test(vec![
            ("PlaybackStatus", Value::String("Paused".into())),
            (
                "Metadata",
                Value::dict(
                    "s",
                    "v",
                    vec![(
                        Value::String("xesam:title".into()),
                        Value::variant(Value::String("Song".into())).unwrap(),
                    )],
                ),
            ),
        ])];
        let m = extract_mpris(&props, Some("Player")).unwrap();
        assert!(!m.can_play_pause, "capability granted by default");
        // CanControl=false disables transport even if Can* say yes.
        let props = vec![dict_for_test(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("CanControl", Value::Bool(false)),
            ("CanPlay", Value::Bool(true)),
            ("CanPause", Value::Bool(true)),
            ("CanGoNext", Value::Bool(true)),
            ("CanGoPrevious", Value::Bool(true)),
        ])];
        let m = extract_mpris(&props, Some("Player")).unwrap();
        assert!(!m.can_play_pause && !m.can_next && !m.can_previous);
    }

    fn dict_for_test(pairs: Vec<(&str, Value)>) -> Value {
        Value::dict(
            "s",
            "v",
            pairs
                .into_iter()
                .map(|(k, v)| (Value::String(k.to_string()), Value::variant(v).unwrap()))
                .collect(),
        )
    }

    #[test]
    fn mpris_position_without_duration_not_zeroed() {
        let props = vec![dict_for_test(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("Position", Value::Int64(84_000_000)),
        ])];
        let m = extract_mpris(&props, Some("Player")).unwrap();
        assert_eq!(m.position_secs, 84, "position clamped to missing duration");
        assert_eq!(m.duration_secs, 0);
    }

    #[test]
    fn network_vpn_and_route_metric() {
        // "wgate0" is not WireGuard; "wg0" is.
        let status = network_status(
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
             eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n",
            "",
            &[
                ("eth0".into(), "up".into()),
                ("wgate0".into(), "up".into()),
                ("tunnel9".into(), "up".into()),
            ],
        );
        assert!(!status.vpn_active, "prefix lookalikes counted as VPN");
        // Default route via the tunnel itself: VPN claim true.
        let status = network_status(
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
             wg0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n",
            "",
            &[("wg0".into(), "up".into())],
        );
        assert!(status.vpn_active);
        // Lowest metric default route wins, not the first line.
        let route = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
            eth0 00000000 0101A8C0 0003 0 0 600 00000000 0 0 0\n\
            wlan0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n";
        assert_eq!(parse_default_route(route).as_deref(), Some("wlan0"));
    }

    #[test]
    fn chkpwd_rejects_nul_secret_and_bad_user() {
        // A secret containing NUL would be truncated by the
        // helper's C-string read: "pw\0junk" must not verify as
        // "pw". Fail closed without invoking the helper.
        let mut auth = UnixChkpwdAuthenticator::with_helper(
            PathBuf::from("/bin/true"),
            "alice".into(),
            Duration::from_secs(1),
        );
        let ctx = AuthContext {
            user_id: "alice",
            session_id: None,
            kind: crate::model::CredentialKind::Password,
            entry_len: 4,
        };
        assert_eq!(
            auth.verify_secure(&ctx, b"pw\0junk"),
            AuthOutcome::BackendUnavailable
        );
        assert_eq!(
            auth.verify_secure(&ctx, b""),
            AuthOutcome::BackendUnavailable
        );
        // Option-like username must never reach the helper argv.
        let mut auth = UnixChkpwdAuthenticator::with_helper(
            PathBuf::from("/bin/true"),
            "--help".into(),
            Duration::from_secs(1),
        );
        let ctx = AuthContext {
            user_id: "--help",
            session_id: None,
            kind: crate::model::CredentialKind::Password,
            entry_len: 4,
        };
        assert_eq!(
            auth.verify_secure(&ctx, b"pw"),
            AuthOutcome::BackendUnavailable
        );
    }

    #[test]
    fn seeded_lock_parsers_invariants() {
        let mut s = 0x5eed_10ccu64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..2000 {
            let r = next();
            let now = (r % 4_000_000_000) as i64;
            let full = ((r >> 16) % 4_000_000_000) as i64;
            let rate = ((r >> 32) % 1_000_000) as i64;
            if let Some(mins) = battery_minutes(
                if r % 2 == 0 {
                    BatteryState::Charging
                } else {
                    BatteryState::Discharging
                },
                Some(now),
                Some(full),
                Some(rate),
                None,
                None,
                None,
            ) {
                assert!((0..=7 * 24 * 60).contains(&mins));
            }
            let bars = signal_bars((r % 2000) as f64 - 500.0);
            assert!(bars <= 4);
            let content = format!(
                "crabby-shell-notifications 1\n{}\t{}\t{}\t{}\t0\tApp{}\tTitle {}\tBody\t\tcat{}\t\n",
                r % 100,
                1_700_000_000 + (r % 100_000) as i64,
                r % 4,
                r % 2,
                r % 10,
                r % 10,
                r % 10,
            );
            let items = parse_notifications(&content);
            assert!(items.len() <= 20);
            for n in &items {
                assert!(n.title.chars().count() <= 120);
                assert!(n.at_unix >= 0);
            }
        }
    }
    #[test]
    fn proof16_notifications_duplicate_and_malformed_fields() {
        // First row for an id wins even when read: a second unread
        // twin must not resurrect it on the lock screen.
        let text = "crabby-shell-notifications 1\n1\t100\t1\t1\t0\tMail\tRead\tBody\t\tchat\t\n1\t200\t1\t0\t0\tMail\tUnread twin\tBody\t\tchat\t\n";
        assert!(parse_notifications(text).is_empty());
        // Non-canonical id/created and malformed escapes in any
        // field (incl. category/icon/actions) skip the row.
        for row in [
            "+1\t100\t1\t0\t0\tMail\tT\tB\t\tchat\t",
            "01\t100\t1\t0\t0\tMail\tT\tB\t\tchat\t",
            "1\t+100\t1\t0\t0\tMail\tT\tB\t\tchat\t",
            "1\t0100\t1\t0\t0\tMail\tT\tB\t\tchat\t",
            "1\t100\t1\t0\t0\tMail\tT\tB\t\\q\tchat\t",
            "1\t100\t1\t0\t0\tMail\tT\tB\t\t\\q\t",
            "1\t100\t1\t0\t0\tMail\tT\tB\t\tchat\t\\q",
        ] {
            let text = format!("crabby-shell-notifications 1\n{row}\n");
            assert!(parse_notifications(&text).is_empty(), "{row:?}");
        }
    }

    #[test]
    fn proof16_route_and_wireless_conflicts_are_unknown() {
        // Equal-metric default routes via different ifaces: ambiguous.
        let route = "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 0101A8C0 0003 0 0 100 00000000\nwlan0 00000000 0101A8C0 0003 0 0 100 00000000\n";
        assert_eq!(parse_default_route(route), None);
        // Non-canonical metric/flags are not kernel spellings.
        let route = "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 0101A8C0 +3 0 0 100 00000000\n";
        assert_eq!(parse_default_route(route), None);
        let route = "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 0101A8C0 0003 0 0 +100 00000000\n";
        assert_eq!(parse_default_route(route), None);
        // Conflicting duplicate wireless rows drop the iface rather
        // than letting the first spoof full signal.
        let wireless = "wlan0: 0000 70. -40. -256 0 0 0\nwlan0: 0000 1. -90. -256 0 0 0\n";
        assert!(
            parse_wireless(wireless).is_empty(),
            "{:?}",
            parse_wireless(wireless)
        );
        // Scientific-notation / signed link values are not /proc spellings.
        assert!(parse_wireless("wlan0: 0000 7e1 -40. -256 0 0 0\n").is_empty());
        assert!(parse_wireless("wlan0: 0000 +70. -40. -256 0 0 0\n").is_empty());
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    use crate::model::NotificationPrivacy;

    #[test]
    fn sensitivity_obfuscation_and_bare_codes() {
        for (title, body) in [
            ("pass\u{200b}word: 123456", ""),
            ("pаssword", ""), // Cyrillic а
            ("ｐａｓｓｗｏｒｄ", ""),
            ("p455w0rd", ""),
            ("0tp", ""),
            ("p a s s w o r d", ""),
            ("Your code is 123456", ""),
            ("Login PIN 123456", ""),
            ("Approve sign-in", ""),
            ("123456", ""),
            ("1 2 3 4 5 6", ""),
            ("Meeting", "Reset your credential"),
        ] {
            assert!(
                notification_is_sensitive("Mail", title, body, ""),
                "{title:?}/{body:?} must be sensitive"
            );
        }
        for (title, body) in [
            ("Author visit", "The codec shipped in 2026"),
            ("Shipping update", "Arrives Tuesday"),
            ("Invoice", "Balance due"),
        ] {
            assert!(
                !notification_is_sensitive("Mail", title, body, ""),
                "{title:?} must stay non-sensitive"
            );
        }
        // Category-only bare terms remain sensitive (proof fix).
        assert!(notification_is_sensitive(
            "Mail",
            "Sign-in attempt",
            "Approve on your phone",
            "security"
        ));
        assert!(notification_is_sensitive(
            "Mail",
            "Hello",
            "",
            "verification"
        ));
    }

    #[test]
    fn notifications_future_read_duplicate_and_bad_category() {
        let now = 1_700_000_000;
        let text = format!(
            "crabby-shell-notifications 1\n\
             1\t{}\t1\t0\t0\tMail\tFuture\tbody\t\t\t\n\
             2\t{}\t1\t1\t0\tMail\tRead\tbody\t\t\t\n\
             2\t{}\t1\t0\t0\tMail\tUnread duplicate\tbody\t\t\t\n\
             3\t{}\t1\t0\t0\tMail\tHello\tbody\t\tsecu\\x72ity\t\n\
             4\t{}\t1\t0\t0\tMail\tReal\tbody\t\t\t\n\
             4\t{}\t1\t0\t0\tMail\tReal updated\tbody\t\t\t\n",
            now + 100_000,
            now - 10,
            now - 5,
            now - 4,
            now - 30,
            now - 20,
        );
        let notes = parse_notifications_at(&text, now);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(notes[0].title, "Real updated", "newest duplicate wins");
        // Preview reclassifies even when the flag lies, and
        // hides a secret-carrying app field under HideBody.
        let forged = LockNotification {
            id: 9,
            app: "Your code is 123456".into(),
            title: "Hello".into(),
            body: "123456".into(),
            at_unix: now,
            sensitive: false,
        };
        let preview = crate::model::preview_notification(&forged, NotificationPrivacy::HideBody);
        assert_eq!(preview.app, None);
        assert_eq!(preview.title, None);
        assert_eq!(preview.body, None);
    }

    #[test]
    fn passwd_identity_canonical_and_env_not_trusted() {
        let content = "alice:x:1000:1000:Alice:/home/alice:/usr/sbin/nologin\n\
                       bob:x:1000:1000:Bob:/home/bob:/bin/bash\n\
                       carol:x:1001:1001:Carol:/home/carol:/bin/true\n\
                       dave:x:+1002:1002:Dave:/home/dave:/bin/bash\n";
        // proof15: alice's nologin first row claims uid 1000,
        // so bob's later valid row for that uid is neither
        // listed nor resolved as the signed-in identity
        // (supersedes the earlier bob-listed expectation).
        let users = parse_passwd_users(content, Some(1000));
        assert!(users.is_empty(), "{users:?}");
        assert_eq!(username_for_uid(content, 1000), None);
        // $USER never overrides a known uid.
        assert_eq!(
            current_username(Some(content), Some(4242), Some("alice")),
            None
        );
        assert_eq!(current_username(None, Some(1000), Some("alice")), None);
    }

    #[test]
    fn route_mask_metric_and_missing_operstate() {
        let header = "Iface Destination Gateway Flags RefCnt Use Metric Mask\n";
        // Non-zero mask: not a default route.
        assert_eq!(
            parse_default_route(&format!(
                "{header}eth0 00000000 0101A8C0 0003 0 0 100 FFFFFFFF\n"
            )),
            None
        );
        // Garbage metric must not win as metric 0.
        let route = format!(
            "{header}eth0 00000000 0101A8C0 0003 0 0 junk 00000000\n\
             wlan0 00000000 0101A8C0 0003 0 0 600 00000000\n"
        );
        assert_eq!(parse_default_route(&route).as_deref(), Some("wlan0"));
        // Missing operstate is offline, not online.
        let route = format!("{header}eth0 00000000 0101A8C0 0003 0 0 100 00000000\n");
        assert_eq!(network_status(&route, "", &[]).kind, NetworkKind::Offline);
        // Tunnel up but default via Ethernet: no VPN claim.
        let status = network_status(
            &route,
            "",
            &[("eth0".into(), "up".into()), ("wg0".into(), "up".into())],
        );
        assert_eq!(status.kind, NetworkKind::Ethernet);
        assert!(!status.vpn_active);
        // Wireless link 0 is offline; wl* without wireless rows
        // is Wi-Fi with unknown bars, not Ethernet.
        let wroute = format!("{header}wlan0 00000000 0101A8C0 0003 0 0 100 00000000\n");
        let wireless = "wlan0: 0000 0. -61. -256 0 0 0\n";
        assert_eq!(
            network_status(&wroute, wireless, &[("wlan0".into(), "up".into())]).kind,
            NetworkKind::Offline
        );
        assert_eq!(
            network_status(&wroute, "", &[("wlan0".into(), "up".into())]).kind,
            NetworkKind::Wifi
        );
    }

    #[test]
    fn notifications_path_requires_absolute_bases() {
        assert_eq!(
            notifications_path_from(
                Some(Path::new("relative.txt")),
                None,
                Some(Path::new("/home/u"))
            ),
            PathBuf::from("/home/u/.local/share/crabby-shell/notifications.txt")
        );
        assert_eq!(
            notifications_path_from(
                None,
                Some(Path::new("relative")),
                Some(Path::new("/home/u"))
            ),
            PathBuf::from("/home/u/.local/share/crabby-shell/notifications.txt")
        );
        assert_eq!(
            notifications_path_from(Some(Path::new("/tmp/n.txt")), None, None),
            PathBuf::from("/tmp/n.txt")
        );
    }

    fn mpris_props(state: &str, extra: Vec<(&str, Value)>) -> Vec<Value> {
        let mut entries = vec![
            (
                Value::String("PlaybackStatus".into()),
                Value::variant(Value::String(state.into())).unwrap(),
            ),
            (
                Value::String("Metadata".into()),
                Value::variant(Value::dict(
                    "s",
                    "v",
                    vec![(
                        Value::String("xesam:title".into()),
                        Value::variant(Value::String("Song".into())).unwrap(),
                    )],
                ))
                .unwrap(),
            ),
        ];
        for (k, v) in extra {
            entries.push((Value::String(k.into()), Value::variant(v).unwrap()));
        }
        vec![Value::dict("s", "v", entries)]
    }

    #[test]
    fn mpris_state_gated_play_pause_and_hostile_values() {
        // Playing + CanPlay but not CanPause: PlayPause refused.
        let m = extract_mpris(
            &mpris_props(
                "Playing",
                vec![
                    ("CanPlay", Value::Bool(true)),
                    ("CanPause", Value::Bool(false)),
                    ("Volume", Value::Double(2.0)),
                    ("Position", Value::Int64(-5_000_000)),
                ],
            ),
            Some(""),
        )
        .unwrap();
        assert!(!m.can_play_pause);
        assert_eq!(m.volume, None, "out-of-range volume is unknown");
        assert_eq!(m.position_secs, 0);
        assert!(!mpris_control_allowed(&m, "PlayPause"));
        // Wrong-typed CanControl disables everything.
        let m = extract_mpris(
            &mpris_props(
                "Paused",
                vec![
                    ("CanControl", Value::Int32(0)),
                    ("CanPlay", Value::Bool(true)),
                ],
            ),
            None,
        )
        .unwrap();
        assert!(!m.can_control && !m.can_play_pause);
        // No title + identity: title is not fabricated.
        let props = vec![Value::dict(
            "s",
            "v",
            vec![(
                Value::String("PlaybackStatus".into()),
                Value::variant(Value::String("Paused".into())).unwrap(),
            )],
        )];
        let m = extract_mpris(&props, Some("Spotify")).unwrap();
        assert_eq!(m.title, "Unknown title");
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_read_row_after_unread_suppresses_it() {
        let now = 1_700_000_000;
        // Natural append order: unread row first, read row later.
        let text = format!(
            "crabby-shell-notifications 1\n\
             7\t{}\t1\t0\t0\tMail\tSecret title\tbody\t\t\t\n\
             7\t{}\t1\t1\t0\tMail\tSecret title\tbody\t\t\t\n\
             8\t{}\t1\t0\t0\tMail\tKeep\tbody\t\t\t\n",
            now - 30,
            now - 20,
            now - 10
        );
        let notes = parse_notifications_at(&text, now);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(notes[0].id, 8);
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    #[test]
    fn proof29_read_twin_after_unread_suppresses_it() {
        let text = "crabby-shell-notifications 1\n1\t100\t1\t0\t0\tMail\tSecret\t123456\t\t\t\n1\t100\t1\t1\t0\tMail\tSecret\t123456\t\t\t\n2\t100\t1\t0\t0\tMail\tHi\tthere\t\t\t\n";
        let out = parse_notifications_at(text, 1000);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].id, 2);
    }

    #[test]
    fn proof29_passwd_padded_alias_ambiguity_order_independent() {
        let gecos = "é".repeat(2100);
        let alice = "alice:x:1000:1000:Alice:/home/alice:/bin/bash";
        let bob = format!("bob:x:1000:1000:{gecos}:/home/bob:/bin/bash");
        for text in [format!("{alice}\n{bob}\n"), format!("{bob}\n{alice}\n")] {
            assert_eq!(
                username_for_uid(&text, 1000),
                None,
                "two login names for one uid must fail closed in either order"
            );
        }
        assert_eq!(
            username_for_uid(&format!("{alice}\n"), 1000).as_deref(),
            Some("alice")
        );
    }

    #[test]
    fn proof29_battery_explicit_system_scope_outranks_missing_scope() {
        let root =
            std::env::temp_dir().join(format!("crabby-proof29-battery-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (name, scope, capacity, status) in [
            ("AAA_Battery", None, "100", "Full"),
            ("BAT1", Some("System"), "5", "Discharging"),
        ] {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("type"), "Battery").unwrap();
            if let Some(scope) = scope {
                std::fs::write(dir.join("scope"), scope).unwrap();
            }
            std::fs::write(dir.join("capacity"), capacity).unwrap();
            std::fs::write(dir.join("status"), status).unwrap();
        }
        let (status, _label) = read_battery_from(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(status.percent, Some(5), "{status:?}");
        assert!(status.is_low(), "{status:?}");
    }
}

#[cfg(test)]
mod proof134_tests {
    use super::*;

    #[test]
    fn proof134_sysfs_battery_exact_shapes() {
        // Pins: bare and single-trailing-newline sysfs spellings.
        assert_eq!(parse_battery_state("Charging"), BatteryState::Charging);
        assert_eq!(parse_battery_state("Charging\n"), BatteryState::Charging);
        assert_eq!(
            parse_battery_state("Not charging\n"),
            BatteryState::NotCharging
        );
        // Padded / doubled-newline / Unicode-space spellings are
        // not sysfs output and must not mint a state.
        for bad in [
            " Charging",
            "Charging ",
            "Charging\n\n",
            "Charging\r\n",
            "\tCharging\n",
            "Charging\u{a0}",
            "\u{a0}Charging",
            "charging",
        ] {
            assert_eq!(parse_battery_state(bad), BatteryState::Unknown, "{bad:?}");
        }
        // Non-canonical sysfs values mint no percent/state/type.
        let root = std::env::temp_dir().join(format!("crabby-lock-p134-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (name, ty, scope, capacity, status, present) in [
            ("BAT0", " Battery ", "System", "64", "Discharging", "1"),
            ("BAT1", "Battery", " System ", "64", "Discharging", "1"),
            ("BAT2", "Battery", "System", "+64", "Discharging", "1"),
            ("BAT3", "Battery", "System", "064", "Discharging", "1"),
            ("BAT4", "Battery", "System", " 64\n", "Discharging", "1"),
            ("BAT5", "Battery", "System", "64", " Discharging ", "1"),
            ("BAT6", "Battery", "System", "64", "Discharging", "01"),
        ] {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("type"), ty).unwrap();
            std::fs::write(dir.join("scope"), scope).unwrap();
            std::fs::write(dir.join("capacity"), capacity).unwrap();
            std::fs::write(dir.join("status"), status).unwrap();
            std::fs::write(dir.join("present"), present).unwrap();
        }
        let (status, _) = read_battery_from(&root);
        let _ = std::fs::remove_dir_all(&root);
        // BAT1 (padded scope) is not explicit-System, BAT2-4 mint
        // no capacity, BAT5 no state, BAT6 present is not
        // canonical 1/0 evidence; none may present 64% discharging.
        assert_ne!(status.percent, Some(64), "{status:?}");
    }

    #[test]
    fn proof134_route_wireless_operstate_canonical() {
        let header = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n";
        let good = format!("{header}eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n");
        assert_eq!(parse_default_route(&good).as_deref(), Some("eth0"));
        for row in [
            // Flags/gateway are fixed-width uppercase hex in /proc.
            "eth0 00000000 0101A8C0 3 0 0 100 00000000 0 0 0",
            "eth0 00000000 0101A8C0 00003 0 0 100 00000000 0 0 0",
            "eth0 00000000 101a8c0 0003 0 0 100 00000000 0 0 0",
            "eth0 00000000 0101A8C 0003 0 0 100 00000000 0 0 0",
            // RefCnt/Use/MTU/Window/IRTT canonical decimal.
            "eth0 00000000 0101A8C0 0003 +0 0 100 00000000 0 0 0",
            "eth0 00000000 0101A8C0 0003 0 00 100 00000000 0 0 0",
            "eth0 00000000 0101A8C0 0003 0 0 100 00000000 00 0 0",
            // Field count must match the header; trailing junk is
            // a spliced row, not this route.
            "eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0",
            "eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0 junk",
        ] {
            assert_eq!(
                parse_default_route(&format!("{header}{row}\n")),
                None,
                "{row:?}"
            );
        }
        // Missing/wrong header: first line is not silently skipped
        // into a route, and a route row is not a header.
        assert_eq!(
            parse_default_route("eth0 00000000 0101A8C0 0003 0 0 100 00000000\n"),
            None
        );
        assert_eq!(
            parse_default_route(&format!(
                "Iface Destination Gateway Flags\neth0 00000000 0101A8C0 0003 0 0 100 00000000\n"
            )),
            None
        );
        // CRLF is not /proc shape.
        assert_eq!(parse_default_route(&good.replace('\n', "\r\n")), None);
        // Wireless: canonical status/link/level/noise/counters.
        assert_eq!(
            parse_wireless(" wlan0: 0000   49.  -61.  -256        0      0      0\n"),
            vec![("wlan0".to_string(), 49.0)]
        );
        for bad in [
            "wlan0: 0000 49.. -61. -256 0 0 0\n",
            "wlan0: 0000 .5 -61. -256 0 0 0\n",
            "wlan0: 0000 049. -61. -256 0 0 0\n",
            "wlan0: junk 49. -61. -256 0 0 0\n",
            "wlan0: 0000 49. junk -256 0 0 0\n",
            "wlan0: 0000 49. -61. junk 0 0 0\n",
            "wlan0: 0000 49. -61. -256 +0 0 0\n",
            "wlan0 : 0000 49. -61. -256 0 0 0\n",
            "\twlan0: 0000 49. -61. -256 0 0 0\n",
            "wlan0: 0000 49.\n",
        ] {
            assert!(parse_wireless(bad).is_empty(), "{bad:?}");
        }
        // Operstate exact: padded is unknown, not online.
        for state in [" up", "up ", "up\n\n", "UP", "\u{a0}up"] {
            assert_eq!(
                network_status(&good, "", &[("eth0".into(), state.into())]).kind,
                NetworkKind::Offline,
                "{state:?}"
            );
        }
        assert_eq!(
            network_status(&good, "", &[("eth0".into(), "up".into())]).kind,
            NetworkKind::Ethernet
        );
    }
}

#[cfg(test)]
mod proof171_tests {
    use super::*;

    #[test]
    fn proof171_passwd_parity_duplicate_poison_and_env_exact() {
        // Locked/passwordless/traversing-home/CRLF rows are not
        // sign-in targets (login parity), even for current uid.
        let content = "\
good:x:1000:1000:Good:/home/good:/bin/bash\n\
locked:!:1001:1001:Locked:/home/locked:/bin/bash\n\
nopass::1002:1002:NP:/home/np:/bin/bash\n\
star:*:1003:1003:Star:/home/star:/bin/bash\n\
dotdot:x:1004:1004:DD:/home/../etc:/bin/bash\n\
crlf:x:1005:1005:CR:/home/cr:/bin/bash\r\n";
        let users = parse_passwd_users(content, Some(1001));
        assert_eq!(
            users.iter().map(|u| u.id.as_str()).collect::<Vec<_>>(),
            ["good"]
        );
        assert_eq!(username_for_uid(content, 1001), None);
        // Differing duplicate name/uid poisons both identities;
        // identical duplicate keeps one.
        let dup = "\
alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
alice:x:1001:1001:Alice2:/home/alice2:/bin/zsh\n\
bob:x:1002:1002:Bob:/home/bob:/bin/bash\n\
carol:x:1002:1002:Carol:/home/carol:/bin/bash\n\
dave:x:1003:1003:Dave:/home/dave:/bin/bash\n\
dave:x:1003:1003:Dave:/home/dave:/bin/bash\n";
        let users = parse_passwd_users(dup, Some(1000));
        assert_eq!(
            users.iter().map(|u| u.id.as_str()).collect::<Vec<_>>(),
            ["dave"]
        );
        // $USER fallback is exact, never trim-laundered.
        assert_eq!(
            current_username(None, None, Some("alice")).as_deref(),
            Some("alice")
        );
        for env in [" alice", "alice ", "\u{a0}alice", "alice\n"] {
            assert_eq!(current_username(None, None, Some(env)), None, "{env:?}");
        }
    }

    #[test]
    fn proof171_network_and_notifications_exact() {
        let route = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\neth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n";
        // Conflicting duplicate operstate is unknown, not first-up.
        assert_eq!(
            network_status(
                route,
                "",
                &[("eth0".into(), "up".into()), ("eth0".into(), "down".into())]
            )
            .kind,
            NetworkKind::Offline
        );
        assert_eq!(
            network_status(
                route,
                "",
                &[("eth0".into(), "up".into()), ("eth0".into(), "up".into())]
            )
            .kind,
            NetworkKind::Ethernet
        );
        // Wireless trailing fields are judged, not ignored junk.
        assert!(parse_wireless("wlan0: 0000 49. -61. -256 0 0 0 junk\n").is_empty());
        assert!(parse_wireless("wlan0: 0000 49. -61. -256 0 0 0 +1\n").is_empty());
        assert_eq!(
            parse_wireless("wlan0: 0000 49. -61. -256 0 0 0 0 0 0\n"),
            vec![("wlan0".to_string(), 49.0)]
        );
        // Notification history is LF writer grammar; CRLF refuses
        // whole instead of lines() laundering the last field.
        let row = "1\t100\t1\t0\t0\tMail\tHi\tthere\t\t\t\n";
        let lf = format!("crabby-shell-notifications 1\n{row}");
        assert_eq!(parse_notifications_at(&lf, 1000).len(), 1);
        assert!(parse_notifications_at(&lf.replace('\n', "\r\n"), 1000).is_empty());
        // Equal-time conflicting unread duplicates drop the id;
        // identical duplicate keeps one, newer still wins.
        let conflict = format!(
            "crabby-shell-notifications 1\n{row}1\t100\t1\t0\t0\tMail\tSpoofed\tthere\t\t\t\n2\t100\t1\t0\t0\tMail\tYo\tthere\t\t\t\n"
        );
        let out = parse_notifications_at(&conflict, 1000);
        assert_eq!(out.iter().map(|n| n.id).collect::<Vec<_>>(), [2]);
        let same = format!("crabby-shell-notifications 1\n{row}{row}");
        assert_eq!(parse_notifications_at(&same, 1000).len(), 1);
    }

    #[test]
    fn proof171_mpris_duplicate_and_exact_status() {
        let dict = |pairs: Vec<(&str, Value)>| {
            vec![Value::dict(
                "s",
                "v",
                pairs
                    .into_iter()
                    .map(|(k, v)| (Value::String(k.to_string()), Value::variant(v).unwrap()))
                    .collect(),
            )]
        };
        // Exact status vocabulary: padding/format is not Playing.
        for status in [" Playing", "Playing ", "\u{a0}Playing", "Play\u{200b}ing"] {
            assert!(
                extract_mpris(
                    &dict(vec![("PlaybackStatus", Value::String(status.into()))]),
                    None
                )
                .is_none(),
                "{status:?}"
            );
        }
        // Duplicate status is ambiguous evidence, not first-wins.
        assert!(extract_mpris(
            &dict(vec![
                ("PlaybackStatus", Value::String("Playing".into())),
                ("PlaybackStatus", Value::String("Stopped".into())),
            ]),
            None
        )
        .is_none());
        // Duplicate CanControl true/false must not grant control.
        let m = extract_mpris(
            &dict(vec![
                ("PlaybackStatus", Value::String("Paused".into())),
                ("CanControl", Value::Bool(true)),
                ("CanControl", Value::Bool(false)),
                ("CanPlay", Value::Bool(true)),
            ]),
            None,
        )
        .unwrap();
        assert!(!m.can_control && !m.can_play_pause);
        // Duplicate metadata title poisons that field only.
        let metadata = Value::dict(
            "s",
            "v",
            vec![
                (
                    Value::String("xesam:title".into()),
                    Value::variant(Value::String("Real".into())).unwrap(),
                ),
                (
                    Value::String("xesam:title".into()),
                    Value::variant(Value::String("Spoofed".into())).unwrap(),
                ),
            ],
        );
        let m = extract_mpris(
            &dict(vec![
                ("PlaybackStatus", Value::String("Paused".into())),
                ("Metadata", metadata),
            ]),
            None,
        )
        .unwrap();
        assert_eq!(m.title, "Unknown title");
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::*;
    #[test]
    fn proof6_read_row_beyond_line_cap_still_suppresses() {
        let now = 1_700_000_000i64;
        let mut text = String::from("crabby-shell-notifications 1\n");
        text.push_str(&format!(
            "7\t{}\t1\t0\t0\tMail\tSecret\tbody\t\t\t\n",
            now - 5000
        ));
        for i in 0..4095u64 {
            text.push_str(&format!(
                "{}\t{}\t1\t1\t0\tMail\tFiller\tbody\t\t\t\n",
                1000 + i,
                now - 4000
            ));
        }
        // Data line 4097: the read row for id 7, then a fresh
        // unread row. Neither may be frozen out by a prefix cap.
        text.push_str(&format!(
            "7\t{}\t1\t1\t0\tMail\tSecret\tbody\t\t\t\n",
            now - 20
        ));
        text.push_str(&format!(
            "99999\t{}\t1\t0\t0\tMail\tFresh\tbody\t\t\t\n",
            now - 10
        ));
        let notes = parse_notifications_at(&text, now);
        assert!(
            !notes.iter().any(|n| n.id == 7),
            "read row resurrects: {notes:?}"
        );
        assert!(
            notes.iter().any(|n| n.id == 99999),
            "newest row hidden: {notes:?}"
        );
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_default_route_junk_prefix_and_bad_gateway() {
        let header = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n";
        let route = "eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n";
        // Junk lines before the route must not hide it, and a
        // headerless file must not lose its first route.
        let mut junk = String::from(header);
        for i in 0..5000 {
            junk.push_str(&format!("junk{i} x x x x x x x\n"));
        }
        junk.push_str(route);
        assert_eq!(parse_default_route(&junk).as_deref(), Some("eth0"));
        assert_eq!(parse_default_route(route).as_deref(), Some("eth0"));
        // Non-hex gateway is not a kernel route row.
        let bad = format!("{header}eth0 00000000 ZZZZZZZZ 0003 0 0 100 00000000 0 0 0\n");
        assert_eq!(parse_default_route(&bad), None);
        // Oversize flags field must not wrap into "up".
        let big = format!("{header}eth0 00000000 0101A8C0 100000001 0 0 100 00000000 0 0 0\n");
        assert_eq!(parse_default_route(&big), None);
    }
    #[cfg(unix)]
    #[test]
    fn proof9_battery_symlinked_device_dir_skipped() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof9-lock-bat-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let victim = dir.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("type"), "Battery").unwrap();
        std::fs::write(victim.join("status"), "Discharging").unwrap();
        std::fs::write(victim.join("capacity"), "3").unwrap();
        let root = dir.join("power_supply");
        std::fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(&victim, root.join("BAT0")).unwrap();
        let (status, _) = read_battery_from(&root);
        assert_eq!(status.percent, None, "symlinked battery reported");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_sysfs_numbers_canonical() {
        let dir = std::env::temp_dir().join(format!("crabby-lock-proof11-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (text, want) in [
            ("73\n", Some(73)),
            ("+73\n", None),
            ("073\n", None),
            ("-0\n", None),
            (" 73\n", None),
            ("73 \n", None),
        ] {
            std::fs::write(dir.join("capacity"), text).unwrap();
            assert_eq!(read_sys_i64(&dir, "capacity"), want, "{text:?}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    fn dict(pairs: Vec<(&str, Value)>) -> Value {
        Value::dict(
            "s",
            "v",
            pairs
                .into_iter()
                .map(|(k, v)| (Value::String(k.into()), Value::variant(v).unwrap()))
                .collect(),
        )
    }

    #[test]
    fn proof13_mpris_duplicate_and_crowded_cancontrol_fails_closed() {
        // Duplicate CanControl: first true must not hide later false.
        let props = vec![dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("CanControl", Value::Bool(true)),
            ("CanControl", Value::Bool(false)),
            ("CanPlay", Value::Bool(true)),
            ("CanGoNext", Value::Bool(true)),
        ])];
        let m = extract_mpris(&props, None).expect("session");
        let dup_ok = !m.can_control && !m.can_play_pause && !m.can_next;
        // Junk entries crowding CanControl=false past the raw cap:
        // absent must not read as the MPRIS default true.
        let mut pairs: Vec<(String, Value)> = vec![
            ("PlaybackStatus".into(), Value::String("Playing".into())),
            ("CanPlay".into(), Value::Bool(true)),
        ];
        for i in 0..160 {
            pairs.push((format!("junk{i}"), Value::String("x".into())));
        }
        pairs.push(("CanControl".into(), Value::Bool(false)));
        let props = vec![Value::dict(
            "s",
            "v",
            pairs
                .into_iter()
                .map(|(k, v)| (Value::String(k), Value::variant(v).unwrap()))
                .collect(),
        )];
        let m = extract_mpris(&props, None).expect("session");
        assert!(dup_ok && !m.can_control, "dup_ok={dup_ok} crowded: {m:?}");
    }

    #[test]
    fn proof13_network_conflicting_operstate_and_wireless_spelling() {
        let route = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
            eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n";
        // Conflicting duplicate operstate rows: first up must not
        // claim online over a later down.
        let status = network_status(
            route,
            "",
            &[("eth0".into(), "up".into()), ("eth0".into(), "down".into())],
        );
        // Non-canonical wireless link spellings are not readings.
        let accepted: Vec<&str> = [
            "wlan0: 0 0070. -50. -256 0 0 0 0 0 0\n",
            "wlan0: 0 70... -50. -256 0 0 0 0 0 0\n",
        ]
        .into_iter()
        .filter(|t| !parse_wireless(t).is_empty())
        .collect();
        assert!(
            status.kind == NetworkKind::Offline && accepted.is_empty(),
            "{status:?} accepted wireless: {accepted:?}"
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_equal_timestamp_duplicate_keeps_sensitivity() {
        let text = "crabby-shell-notifications 1\n7\t1000\t1\t0\t0\tMail\tYour code is 123456\thello\t\t\t\n7\t1000\t1\t0\t0\tMail\tHi\thello\t\t\t\n";
        let notes = parse_notifications_at(text, 2000);
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].sensitive,
            "equal-ts duplicate erased sensitivity: {notes:?}"
        );
    }
    #[test]
    fn proof14_mpris_duplicate_status_and_nonexact_spelling_refused() {
        fn dict(pairs: Vec<(&str, Value)>) -> Value {
            Value::dict(
                "s",
                "v",
                pairs
                    .into_iter()
                    .map(|(k, v)| (Value::String(k.into()), Value::variant(v).unwrap()))
                    .collect(),
            )
        }
        let dup = vec![dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("PlaybackStatus", Value::String("Stopped".into())),
            ("CanPause", Value::Bool(true)),
        ])];
        assert!(
            extract_mpris(&dup, None).is_none(),
            "duplicate status first-wins"
        );
        for status in ["Play\u{200b}ing", " Playing "] {
            let props = vec![dict(vec![("PlaybackStatus", Value::String(status.into()))])];
            assert!(
                extract_mpris(&props, None).is_none(),
                "{status:?} sanitize-repaired into Playing"
            );
        }
    }
    #[test]
    fn proof14_locked_or_passwordless_passwd_not_listed() {
        for field in ["!", "*", "", "!!", "!$6$hash"] {
            let text = format!("alice:{field}:1000:1000:Alice:/home/alice:/bin/bash\n");
            assert!(
                parse_passwd_users(&text, None).is_empty(),
                "field {field:?} listed as login-ready"
            );
        }
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_locked_or_nologin_first_row_claims_uid() {
        // getpwuid/NSS resolves the first row for a uid: a
        // locked or nologin first row for uid 1000 must claim
        // that uid, so a later valid row under another name
        // is not listed or resolved as the signed-in identity.
        for first in [
            "alice:!:1000:1000:Alice:/home/alice:/usr/sbin/nologin\n",
            "alice:!:1000:1000:Alice:/home/alice:/bin/bash\n",
            "alice:x:1000:1000:Alice:/home/alice:/usr/sbin/nologin\n",
        ] {
            let text = format!("{first}mallory:x:1000:1000:Mallory:/home/mallory:/bin/bash\n");
            let listed: Vec<String> = parse_passwd_users(&text, Some(1000))
                .into_iter()
                .map(|u| u.id)
                .collect();
            assert!(
                listed.is_empty(),
                "second row for claimed uid listed: {listed:?} from {text:?}"
            );
            assert_eq!(
                username_for_uid(&text, 1000),
                None,
                "second row for claimed uid resolved: {text:?}"
            );
        }
    }
    #[test]
    fn proof15_duplicate_notification_different_timestamps_ors_sensitivity() {
        // Same id, conflicting content at different timestamps:
        // whichever row wins display, sensitivity must OR, in
        // either file order (cf. proof14 equal timestamps).
        let sensitive_old = "7\t1000\t1\t0\t0\tMail\tYour code is 123456\thello\t\t\t\n";
        let benign_new = "7\t2000\t1\t0\t0\tMail\tHi\thello\t\t\t\n";
        for rows in [
            format!("{sensitive_old}{benign_new}"),
            format!("{benign_new}{sensitive_old}"),
        ] {
            let text = format!("crabby-shell-notifications 1\n{rows}");
            let notes = parse_notifications_at(&text, 3000);
            assert_eq!(notes.len(), 1);
            assert!(
                notes[0].sensitive,
                "different-ts duplicate erased sensitivity: {rows:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof16b_tests {
    use super::*;

    #[test]
    fn proof16_overlong_first_passwd_row_still_claims_name_and_uid() {
        // Padding the GECOS past the line cap must not bypass
        // proof15's first-row claim: NSS still resolves the
        // first row, so a later row for that name/uid is a
        // different identity than the credential check uses.
        let pad = "x".repeat(5000);
        let by_uid = format!(
            "alice:!:1000:1000:{pad}:/home/alice:/usr/sbin/nologin\n\
             mallory:x:1000:1000:Mallory:/home/mallory:/bin/bash\n"
        );
        assert!(
            parse_passwd_users(&by_uid, Some(1000)).is_empty(),
            "overlong locked first row let a later uid row list"
        );
        assert_eq!(username_for_uid(&by_uid, 1000), None);
        let by_name = format!(
            "alice:!:1000:1000:{pad}:/home/alice:/usr/sbin/nologin\n\
             alice:x:1001:1001:Alice:/home/alice:/bin/bash\n"
        );
        assert!(
            parse_passwd_users(&by_name, Some(1001)).is_empty(),
            "overlong first row let a later same-name row list"
        );
    }

    #[test]
    fn proof16_mpris_artist_junk_cannot_crowd_out_real_artist() {
        fn dict(pairs: Vec<(&str, Value)>) -> Value {
            Value::Array {
                element: "{sv}".into(),
                items: pairs
                    .into_iter()
                    .map(|(k, v)| {
                        Value::DictEntry(
                            Box::new(Value::String(k.into())),
                            Box::new(Value::variant(v).unwrap()),
                        )
                    })
                    .collect(),
            }
        }
        let mut artists: Vec<Value> = (0..16).map(|_| Value::String(String::new())).collect();
        artists.push(Value::String("Real Artist".into()));
        let metadata = dict(vec![
            ("xesam:title", Value::String("Song".into())),
            (
                "xesam:artist",
                Value::Array {
                    element: "s".into(),
                    items: artists,
                },
            ),
        ]);
        let props = vec![dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("Metadata", metadata),
        ])];
        let m = extract_mpris(&props, Some("Player")).unwrap();
        assert_eq!(
            m.artist, "Real Artist",
            "junk artists crowded out the real one"
        );
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_wireless_junk_lines_do_not_crowd_out_real_iface() {
        let mut text = String::new();
        for i in 0..5000 {
            text.push_str(&format!("junk{i} not-a-reading\n"));
        }
        text.push_str("wl0: 0000 49. -60. -256 0 0 0 0 0 0\n");
        let rows = parse_wireless(&text);
        assert!(rows.iter().any(|(n, _)| n == "wl0"), "{rows:?}");
    }

    #[test]
    fn proof18_battery_junk_entries_do_not_crowd_out_real_battery() {
        let root = std::env::temp_dir().join(format!("crabby-lock-proof18-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // Real battery first: readdir order must not be what
        // saves it from the junk entries created after it.
        let bat = root.join("BAT0");
        std::fs::create_dir_all(&bat).unwrap();
        std::fs::write(bat.join("type"), "Battery\n").unwrap();
        std::fs::write(bat.join("status"), "Discharging\n").unwrap();
        std::fs::write(bat.join("capacity"), "5\n").unwrap();
        std::fs::write(bat.join("present"), "1\n").unwrap();
        for i in 0..3000 {
            let dir = root.join(format!("AC{i}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("type"), "Mains\n").unwrap();
        }
        let (status, _label) = read_battery_from(&root);
        assert_eq!(status.percent, Some(5), "real battery crowded out");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proof18_battery_minutes_zero_is_unknown_not_imminent() {
        // A nonzero charge draining to a sub-minute estimate
        // is noise, not "0 minutes left".
        assert_eq!(
            battery_minutes(
                BatteryState::Discharging,
                Some(1),
                Some(1_000_000),
                Some(1_000_000),
                None,
                None,
                None,
            ),
            None
        );
    }

    #[test]
    fn proof18_wireless_link_over_100_is_not_full_signal() {
        assert_eq!(signal_bars(1000.0), 0);
        let rows = parse_wireless("wl0: 0000 1000. -60. -256 0 0 0 0 0 0\n");
        assert!(rows.is_empty(), "{rows:?}");
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_battery_scope_garbage_peripheral_does_not_shadow_system() {
        let root = std::env::temp_dir().join(format!("crabby-lock-proof19-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // Peripheral with a non-canonical scope spelling: only
        // exact "Device" was excluded, so this low battery
        // shadowed the real system battery.
        let periph = root.join("AAA0");
        std::fs::create_dir_all(&periph).unwrap();
        std::fs::write(periph.join("type"), "Battery\n").unwrap();
        std::fs::write(periph.join("scope"), "device\n").unwrap();
        std::fs::write(periph.join("status"), "Discharging\n").unwrap();
        std::fs::write(periph.join("capacity"), "5\n").unwrap();
        let bat = root.join("BAT0");
        std::fs::create_dir_all(&bat).unwrap();
        std::fs::write(bat.join("type"), "Battery\n").unwrap();
        std::fs::write(bat.join("scope"), "System\n").unwrap();
        std::fs::write(bat.join("status"), "Discharging\n").unwrap();
        std::fs::write(bat.join("capacity"), "80\n").unwrap();
        let (status, _label) = read_battery_from(&root);
        assert_eq!(status.percent, Some(80), "peripheral shadowed system");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proof19_battery_minutes_charging_full_is_not_zero_to_full() {
        // Charging with now == full is contradictory state,
        // not a "0 min to full" estimate.
        assert_eq!(
            battery_minutes(
                BatteryState::Charging,
                Some(50_000_000),
                Some(50_000_000),
                Some(10_000_000),
                None,
                None,
                None,
            ),
            None
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_tunnel_default_route_is_not_ethernet() {
        let s = network_status(
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\nwg0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n",
            "", &[("wg0".into(), "up".into())]);
        assert!(s.vpn_active);
        assert_ne!(s.kind, NetworkKind::Ethernet, "tunnel labelled Ethernet");
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_loopback_default_route_is_not_ethernet_online() {
        let s = network_status(
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\nlo 00000000 00000000 0001 0 0 100 00000000 0 0 0\n",
            "",
            &[("lo".into(), "unknown".into())],
        );
        assert_eq!(
            s.kind,
            NetworkKind::Offline,
            "loopback default route claimed online: {s:?}"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_loopback_alias_default_route_is_offline() {
        for iface in ["lo:0", "lo0"] {
            let route = format!("Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n{iface} 00000000 00000000 0001 0 0 100 00000000 0 0 0\n");
            let s = network_status(&route, "", &[(iface.into(), "unknown".into())]);
            assert_eq!(s.kind, NetworkKind::Offline, "{iface} claimed online");
        }
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_three_field_passwd_row_claims_uid() {
        let text = "alice:x:1000\nbob:x:1000:1000:Bob:/home/bob:/bin/bash\n";
        assert_eq!(
            username_for_uid(text, 1000),
            None,
            "missing-gid first row surrendered the uid to a twin"
        );
        assert!(parse_passwd_users(text, None).iter().all(|u| u.id != "bob"));
        // Non-login uids have no signed-in agreement check to
        // save them: the missing-gid row must claim there too.
        let root = "alice:x:0\nroot:x:0:0:Root:/root:/bin/bash\n";
        assert_eq!(username_for_uid(root, 0), None);
    }
    #[test]
    fn proof23_notification_malformed_twins_fail_closed() {
        let head = "crabby-shell-notifications 1\n";
        let unread = "1\t100\t1\t0\t0\tMail\tHello\tbody\t\t\t\n";
        let read01 = "1\t101\t1\t01\t0\tMail\tHello\tbody\t\t\t\n";
        assert!(
            parse_notifications_at(&format!("{head}{unread}{read01}"), 200).is_empty(),
            "non-canonical read marker resurrected unread row"
        );
        let secret = format!("pass{}word 123456", "w");
        let benign = "1\t100\t1\t0\t0\tMail\tHello\tbody\t\t\t\n";
        let malformed = format!("1\t101\t1\t0\t0\tMail\t{secret}\tbody\t\tbad\\q\t\n");
        let items = parse_notifications_at(&format!("{head}{benign}{malformed}"), 200);
        assert_eq!(items.len(), 1);
        assert!(
            items[0].sensitive,
            "malformed sensitive twin left benign row non-sensitive"
        );
    }
    #[test]
    fn proof23_battery_present_garbage_is_not_present() {
        let root =
            std::env::temp_dir().join(format!("crabby-proof23-battery-{}", std::process::id()));
        let dir = root.join("BAT0");
        std::fs::create_dir_all(&dir).unwrap();
        for (k, v) in [
            ("type", "Battery"),
            ("status", "Discharging"),
            ("capacity", "50"),
            ("present", "garbage"),
        ] {
            std::fs::write(dir.join(k), v).unwrap();
        }
        let (status, _) = read_battery_from(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            status.state,
            crate::model::BatteryState::NoBattery,
            "garbage present treated as a present battery: {status:?}"
        );
    }
    #[test]
    fn proof23_default_route_garbage_fields_refused() {
        let text = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
                    eth0 00000000 0101A8C0 0003 garbage garbage 100 00000000 garbage 0 0\n";
        assert_eq!(parse_default_route(text), None);
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_notification_any_malformed_twin_fails_closed() {
        let head = "crabby-shell-notifications 1\n";
        let benign = "1\t100\t1\t0\t0\tMail\tHello\tbody\t\t\t\n";
        // Each twin is malformed in a different field than the
        // escape proof23 covered; every one must mark the shown
        // row sensitive (its content cannot be classified).
        for twin in [
            "1\t101\t9\t0\t0\tMail\tHello\tbody\t\t\t\n", // urgency
            "1\t101\t1\t0\t9\tMail\tHello\tbody\t\t\t\n", // resident
            "1\t999999\t1\t0\t0\tMail\tHello\tbody\t\t\t\n", // future
            "1\t101\t1\t0\t0\tMail\tHello\tbody\t\t\t\textra\n", // arity
            "1\t101\t1\t0\t0\tMail\t\t\t\tsecurity\t\n",  // blank, security cat
            "01\t101\t9\t0\t0\tMail\tHello\tbody\t\t\t\n", // aliased id
        ] {
            let items = parse_notifications_at(&format!("{head}{benign}{twin}"), 200);
            assert_eq!(items.len(), 1, "{twin:?}");
            assert!(
                items[0].sensitive,
                "malformed twin {twin:?} left row non-sensitive"
            );
        }
        // Malformed first, benign second: same fail-closed rule.
        let items = parse_notifications_at(
            &format!("{head}1\t101\t9\t0\t0\tMail\tHello\tbody\t\t\t\n{benign}"),
            200,
        );
        assert_eq!(items.len(), 1);
        assert!(
            items[0].sensitive,
            "malformed first row did not claim sensitivity"
        );
    }
    #[test]
    fn proof24_battery_unreadable_scope_or_present_is_not_missing() {
        for (key, bytes) in [
            ("present", vec![0xff, 0xfe]),
            (
                "scope",
                b"Device"
                    .iter()
                    .chain(b"x".repeat(5000).iter())
                    .copied()
                    .collect::<Vec<u8>>(),
            ),
        ] {
            let root = std::env::temp_dir().join(format!(
                "crabby-proof24-battery-{}-{key}",
                std::process::id()
            ));
            let dir = root.join("BAT0");
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&dir).unwrap();
            for (k, v) in [
                ("type", "Battery"),
                ("status", "Discharging"),
                ("capacity", "50"),
            ] {
                std::fs::write(dir.join(k), v).unwrap();
            }
            std::fs::write(dir.join(key), &bytes).unwrap();
            let (status, _) = read_battery_from(&root);
            let _ = std::fs::remove_dir_all(&root);
            assert_eq!(
                status.state,
                crate::model::BatteryState::NoBattery,
                "unreadable {key} treated as missing: {status:?}"
            );
        }
    }
    #[test]
    fn proof24_default_route_reject_and_host_flags_not_online() {
        for flags in ["0201", "0005", "0203"] {
            let text = format!(
                "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
                 eth0 00000000 0101A8C0 {flags} 0 0 100 00000000 0 0 0\n"
            );
            assert_eq!(
                parse_default_route(&text),
                None,
                "flags {flags} claimed a default route"
            );
        }
    }
    #[test]
    fn proof24_static_wrapper_login_shells_refused() {
        for shell in [
            "/usr/bin/env.static",
            "/usr/bin/sudo.static",
            "/usr/bin/script.static",
            "/usr/bin/timeout.static",
        ] {
            let text = format!("alice:x:1000:1000:Alice:/home/alice:{shell}\n");
            assert!(
                parse_passwd_users(&text, Some(1000)).is_empty(),
                "{shell} listed as a login shell"
            );
            assert_eq!(
                username_for_uid(&text, 1000),
                None,
                "{shell} claimed the uid"
            );
        }
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    fn row(id: &str, created: i64, read: &str, title: &str) -> String {
        format!("{id}\t{created}\t1\t{read}\t0\tMail\t{title}\tbody\t\t\t\n")
    }

    #[test]
    fn leading_zero_read_twin_claims_id_both_orders() {
        let head = "crabby-shell-notifications 1\n";
        let unread = row("7", 100, "0", "Hello");
        let read_alias = row("007", 101, "1", "Hello");
        for rows in [
            format!("{unread}{read_alias}"),
            format!("{read_alias}{unread}"),
        ] {
            assert!(
                parse_notifications_at(&format!("{head}{rows}"), 200).is_empty(),
                "007 read twin did not claim 7: {rows:?}"
            );
        }
    }

    #[test]
    fn overlong_twin_still_claims_read_and_malformed() {
        let head = "crabby-shell-notifications 1\n";
        let benign = row("7", 100, "0", "Hello");
        let pad = "x".repeat(20_000);
        // Overlong AND wrong arity, so neither the pre-scan
        // (11 fields) nor a length skip may drop the claim.
        let overlong_read = format!("7\t101\t1\t1\t0\tMail\t{pad}\tbody\t\t\t\textra\n");
        assert!(
            parse_notifications_at(&format!("{head}{benign}{overlong_read}"), 200).is_empty(),
            "overlong read twin resurrected unread row"
        );
        let overlong_malformed = format!("7\t101\t1\t0\t0\tMail\t{pad}\tbody\t\t\t\textra\n");
        for rows in [
            format!("{benign}{overlong_malformed}"),
            format!("{overlong_malformed}{benign}"),
        ] {
            let items = parse_notifications_at(&format!("{head}{rows}"), 200);
            assert_eq!(items.len(), 1);
            assert!(
                items[0].sensitive,
                "overlong malformed twin left row non-sensitive"
            );
        }
    }

    #[test]
    fn timestamp_overflow_twin_marks_sensitive_both_orders() {
        let head = "crabby-shell-notifications 1\n";
        let benign = row("7", 100, "0", "Hello");
        // 19 digits, canonical spelling, past i64::MAX.
        let overflow = "7\t9999999999999999999\t1\t0\t0\tMail\tHello\tbody\t\t\t\n";
        for rows in [format!("{benign}{overflow}"), format!("{overflow}{benign}")] {
            let items = parse_notifications_at(&format!("{head}{rows}"), 200);
            assert_eq!(items.len(), 1);
            assert!(
                items[0].sensitive,
                "timestamp-overflow twin left row non-sensitive"
            );
        }
    }

    #[test]
    fn tombstoned_read_and_conflict_ids_never_resurrect() {
        // Many ids with read/conflict removals interleaved:
        // the tombstone parse must give exactly the
        // remove-and-rebuild result (newest first, capped),
        // and later duplicates must not resurrect a
        // tombstoned id.
        let mut content = String::from("crabby-shell-notifications 1\n");
        for id in 1..=60u64 {
            content.push_str(&row(&id.to_string(), id as i64, "0", "Hello"));
        }
        for id in (1..=60u64).step_by(2) {
            content.push_str(&row(&id.to_string(), 100, "1", "Hello"));
        }
        for id in (10..=60u64).step_by(10) {
            // Equal-time conflicting benign duplicate.
            content.push_str(&row(&id.to_string(), id as i64, "0", "Other"));
        }
        for id in 1..=60u64 {
            // Newer duplicate trying to resurrect every id;
            // survivors just update, tombstones stay dead.
            content.push_str(&row(&id.to_string(), 200, "0", "Hello"));
        }
        let items = parse_notifications_at(&content, 300);
        let got: Vec<u64> = items.iter().map(|n| n.id).collect();
        let want: Vec<u64> = (1..=60u64)
            .filter(|id| id % 2 == 0 && id % 10 != 0)
            .rev()
            .take(20)
            .collect();
        assert_eq!(got, want);
    }

    #[cfg(unix)]
    #[test]
    fn notifications_path_honours_non_utf8_env_file() {
        use std::os::unix::ffi::OsStringExt;
        let path = std::ffi::OsString::from_vec(b"/tmp/history-\xff.txt".to_vec());
        assert_eq!(
            notifications_path_from(Some(Path::new(&path)), None, None),
            PathBuf::from(path)
        );
    }

    #[cfg(unix)]
    #[test]
    fn dbus_timeout_capped_by_remaining_deadline() {
        let now = std::time::Instant::now();
        assert_eq!(
            dbus_timeout_until(now + Duration::from_secs(3), now),
            Some(DBUS_TIMEOUT)
        );
        assert_eq!(
            dbus_timeout_until(now + Duration::from_millis(200), now),
            Some(Duration::from_millis(200))
        );
        assert_eq!(dbus_timeout_until(now, now), None);
        assert_eq!(
            dbus_timeout_until(now, now + Duration::from_millis(1)),
            None
        );
    }

    #[test]
    fn lock5_duplicate_passwd_name_other_uid_refused() {
        let content = "root:x:1000:1000::/home/root:/bin/bash\nroot:x:0:0::/root:/bin/bash\n";
        assert_eq!(username_for_uid(content, 0), None);
        let content = "alice:x:1000:1000::/home/alice:/bin/bash\nalice:x:0:0::/root:/bin/bash\n";
        assert_eq!(username_for_uid(content, 0), None);
        assert!(!is_valid_iface(".."));
        assert!(!is_valid_iface("."));
        assert!(is_valid_iface("eth0.100"));
    }

    #[test]
    fn lock5_sensitive_notification_body_not_retained() {
        let content = "crabby-shell-notifications 1\n1\t1700000000\t1\t0\t0\tApp\tYour code! 1234\tsecret body\t\tmsg\t\n";
        let items = parse_notifications_at(content, 1_700_000_100);
        assert_eq!(items.len(), 1);
        assert!(items[0].sensitive);
        assert!(items[0].body.is_empty(), "sensitive body retained");
    }
}

#[cfg(test)]
mod lock6_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn notification_history_trust_refuses_symlink_and_writable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-lock6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let real = dir.join("notifications.txt");
        std::fs::write(
            &real,
            "crabby-shell-notifications 1\n1\t100\t1\t0\t0\tMail\tHi\tBody\t\t\t\n",
        )
        .unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (items, _) = read_notifications_from(&real);
        assert_eq!(items.len(), 1, "trusted history loads");
        // Group/world-writable: planted phishing content.
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o666)).unwrap();
        let (items, label) = read_notifications_from(&real);
        assert!(items.is_empty() && label.contains("refused"), "{label}");
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let (items, _) = read_notifications_from(&link);
        assert!(items.is_empty(), "symlinked history refused");
        // Group-writable parent: swap attack (lock7).
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        let (items, _) = read_notifications_from(&real);
        assert!(items.is_empty(), "group-writable parent refused");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod lock_depth2_tests {
    use super::*;

    #[test]
    fn same_name_different_uid_poisons_list_in_either_order() {
        // Name-based PAM resolution ambiguity: a login-range
        // `root` must not list when a uid-0 `root` row exists,
        // whichever row comes first; same for a non-canonical
        // second uid spelling.
        for content in [
            "root:x:1000:1000::/home/root:/bin/bash\nroot:x:0:0::/root:/bin/bash\nalice:x:1001:1001:Alice:/home/alice:/bin/bash\n",
            "root:x:0:0::/root:/bin/bash\nroot:x:1000:1000::/home/root:/bin/bash\nalice:x:1001:1001:Alice:/home/alice:/bin/bash\n",
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\nalice:x:+1000:1000:Alice:/home/alice:/bin/bash\nbob:x:1001:1001:Bob:/home/bob:/bin/bash\n",
        ] {
            let users = parse_passwd_users(content, None);
            assert_eq!(users.len(), 1, "{content:?} -> {users:?}");
            assert!(users[0].id == "alice" || users[0].id == "bob");
        }
    }

    #[test]
    fn gecos_impersonation_falls_back_to_account_id() {
        let content = "alice:x:1000:1000:root:/home/alice:/bin/bash\n\
                       bob:x:1001:1001:alice:/home/bob:/bin/bash\n\
                       carol:x:1002:1002:Carol Danvers:/home/carol:/bin/bash\n";
        let users = parse_passwd_users(content, None);
        let display = |id: &str| {
            users
                .iter()
                .find(|u| u.id == id)
                .map(|u| u.display_name.as_str())
        };
        assert_eq!(display("alice"), Some("alice"));
        assert_eq!(display("bob"), Some("bob"));
        assert_eq!(display("carol"), Some("Carol Danvers"));
    }

    #[test]
    fn clean_error_redacts_digit_runs_before_cap() {
        let msg = format!("{} code 123456 tail", "x".repeat(150));
        let cleaned = clean_error(&msg);
        assert!(!cleaned.contains("123456"), "{cleaned}");
        assert!(!cleaned.contains("12345"), "partial code leaked: {cleaned}");
        // Short digit runs (os error numbers) stay readable.
        assert!(clean_error(&"failed (os error 13)").contains("13"));
    }

    #[cfg(unix)]
    #[test]
    fn dbus_remote_error_message_never_echoed() {
        let e = platform::dbus_client::ClientError::Remote {
            name: "org.example.PlayerError".into(),
            message: "secret track title 123456".into(),
        };
        assert_eq!(clean_dbus_error(&e), "D-Bus error org.example.PlayerError");
        let hostile = platform::dbus_client::ClientError::Remote {
            name: "not a name\n123456".into(),
            message: "secret".into(),
        };
        assert_eq!(clean_dbus_error(&hostile), "D-Bus remote error");
    }

    #[test]
    fn battery_capacity_incoherent_with_counters_is_unknown() {
        let root =
            std::env::temp_dir().join(format!("crabby-lock-depth2-batt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bat = root.join("BAT0");
        std::fs::create_dir_all(&bat).unwrap();
        for (name, value) in [
            ("type", "Battery"),
            ("present", "1"),
            ("status", "Discharging"),
            ("capacity", "100"),
            ("energy_now", "1000000"),
            ("energy_full", "50000000"),
            ("power_now", "10000000"),
        ] {
            std::fs::write(bat.join(name), value).unwrap();
        }
        let (status, label) = read_battery_from(&root);
        assert_eq!(status.percent, None, "spliced capacity trusted: {status:?}");
        assert!(label.contains("BAT0"), "{label}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wireless_many_ifaces_and_conflict_drop() {
        let mut content = String::new();
        for i in 0..5000 {
            content.push_str(&format!("wlan{i}: 0000 49. -61. -256 0 0 0\n"));
        }
        content.push_str("wlan7: 0000 70. -40. -256 0 0 0\n");
        let out = parse_wireless(&content);
        assert_eq!(out.len(), 4999);
        assert!(out.iter().all(|(n, _)| n != "wlan7"));
    }

    #[test]
    fn wifi_kind_requires_predictable_wifi_name() {
        let route = |iface: &str| {
            format!(
                "Iface Destination Gateway Flags RefCnt Use Metric Mask\n\
                 {iface} 00000000 0101A8C0 0003 0 0 100 00000000\n"
            )
        };
        let oper = |iface: &str| vec![(iface.to_string(), "up".to_string())];
        assert_eq!(
            network_status(&route("wllama0"), "", &oper("wllama0")).kind,
            NetworkKind::Ethernet
        );
        assert_eq!(
            network_status(&route("wlp3s0"), "", &oper("wlp3s0")).kind,
            NetworkKind::Wifi
        );
    }

    #[test]
    fn notification_code_straddling_display_cap_is_sensitive() {
        // Code/keyword sit past the 240-char body cap: judging
        // only the sanitised prefix missed them and could show
        // a partial code under a non-sensitive flag.
        let body = format!("{}verification code 123456", "hello ".repeat(45));
        let content =
            format!("crabby-shell-notifications 1\n1\t100\t1\t0\t0\tMail\tHello\t{body}\t\t\t\n");
        let items = parse_notifications_at(&content, 200);
        assert_eq!(items.len(), 1);
        assert!(items[0].sensitive, "cap-straddling code not sensitive");
        assert!(items[0].body.is_empty(), "sensitive body retained");
    }

    #[test]
    fn mpris_oversized_or_wrong_typed_metadata_refused() {
        let entry = |k: &str, v: Value| (Value::String(k.into()), Value::variant(v).unwrap());
        let mut entries = vec![entry("PlaybackStatus", Value::String("Playing".into()))];
        for i in 0..600 {
            entries.push(entry(&format!("Junk{i}"), Value::Int32(i)));
        }
        let props = vec![Value::dict("s", "v", entries)];
        assert!(
            extract_mpris(&props, None).is_none(),
            "oversized dict accepted"
        );
        let props = vec![Value::dict(
            "s",
            "v",
            vec![
                entry("PlaybackStatus", Value::String("Playing".into())),
                entry("Metadata", Value::String("not a dict".into())),
            ],
        )];
        assert!(
            extract_mpris(&props, None).is_none(),
            "wrong-typed metadata accepted"
        );
    }

    #[test]
    fn unique_bus_name_shape() {
        assert!(valid_unique_bus_name(":1.42"));
        assert!(!valid_unique_bus_name("org.mpris.MediaPlayer2.vlc"));
        assert!(!valid_unique_bus_name(":1."));
        assert!(!valid_unique_bus_name(":1.42.7"));
        assert!(!valid_unique_bus_name(":a.b"));
    }
}

#[cfg(test)]
mod residuals_tests {
    use super::*;

    #[test]
    fn clean_error_redacts_secret_shapes_before_cap() {
        for (msg, secret) in [
            (
                "/tmp/db_password=hunter2pw unavailable".to_string(),
                "hunter2pw",
            ),
            ("Bearer abcdef123456 refused".to_string(), "abcdef123456"),
            ("Cookie: session=abcdef123456".to_string(), "abcdef123456"),
            (
                format!("{} x-api-key=abcdef123456", "x ".repeat(70)),
                "abcdef123456",
            ),
        ] {
            let cleaned = clean_error(&msg);
            assert!(!cleaned.contains(secret), "{cleaned}");
            assert!(cleaned.chars().count() <= 160, "{cleaned}");
        }
    }

    #[test]
    fn notification_storage_redacted_classification_kept() {
        // Bearer/Cookie shapes have no classifier keyword:
        // stored fields must still carry no secret.
        let content = "crabby-shell-notifications 1\n\
            1\t100\t1\t0\t0\tMail\tBearer abcdef123456\tCookie: session=abcdef123456\t\t\t\n\
            2\t101\t1\t0\t0\tMail\tHello\tdb_password=hunter2pw\t\t\t\n";
        let items = parse_notifications_at(content, 200);
        assert_eq!(items.len(), 2);
        let rendered = format!(
            "{:?}",
            items
                .iter()
                .map(|n| (&n.app, &n.title, &n.body))
                .collect::<Vec<_>>()
        );
        assert!(!rendered.contains("abcdef123456"), "{rendered}");
        assert!(!rendered.contains("hunter2pw"), "{rendered}");
        // db_password body still classified sensitive (and
        // therefore wiped) — redaction did not weaken it.
        assert!(items.iter().any(|n| n.sensitive && n.body.is_empty()));
    }

    #[test]
    fn mpris_metadata_redacted_before_cap() {
        let entry = |k: &str, v: Value| (Value::String(k.into()), Value::variant(v).unwrap());
        let metadata = Value::dict(
            "s",
            "v",
            vec![
                entry("xesam:title", Value::String("Bearer abcdef123456".into())),
                entry(
                    "xesam:artist",
                    Value::String("Cookie: session=abcdef123456".into()),
                ),
                entry("xesam:album", Value::String("Secret Track".into())),
            ],
        );
        let props = vec![Value::dict(
            "s",
            "v",
            vec![
                entry("PlaybackStatus", Value::String("Playing".into())),
                entry("Metadata", metadata),
            ],
        )];
        let m = extract_mpris(&props, None).expect("session");
        assert!(!m.title.contains("abcdef123456"), "{}", m.title);
        assert!(!m.artist.contains("abcdef123456"), "{}", m.artist);
        assert_eq!(m.album, "Secret Track");
    }

    #[test]
    fn gecos_secret_shape_redacted_username_kept() {
        let content = "alice:x:1000:1000:db_password=hunter2pw:/home/alice:/bin/bash\n";
        let users = parse_passwd_users(content, None);
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].id, "alice");
        assert!(
            !users[0].display_name.contains("hunter2pw"),
            "{}",
            users[0].display_name
        );
    }
}
