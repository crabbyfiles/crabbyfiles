//! Real, read-only discovery for the greeter:
//!
//! - Login users from `/etc/passwd`, filtered the way display
//!   managers filter them (uid in the human range, a real login
//!   shell, not a system account). `/etc/shadow` is never read —
//!   this crate has no business near credential material.
//! - Desktop sessions from the XDG session directories
//!   (`/usr/share/wayland-sessions`, `/usr/share/xsessions`, plus
//!   `/usr/local/share/...` variants): each `*.desktop` file's
//!   `[Desktop Entry]` `Name`/`Exec`/`NoDisplay`/`Hidden`.
//!   `Exec` is kept as text here; only greetd mode parses it
//!   to argv for greetd `start_session` (never a shell).
//!
//! Both parsers are pure functions over text / directory listings
//! so they are unit-tested without touching the host. When
//! discovery finds nothing, callers fall back to the labelled
//! sample data in `model` and say so in the window.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::model::{DesktopSession, LoginUser, SessionKind};

/// Bounds for hostile or corrupt readout files: a greeter must
/// never allocate unbounded memory or render unbounded lists
/// because a file on disk says so.
pub const MAX_PASSWD_BYTES: u64 = 1024 * 1024;
pub const MAX_PASSWD_USERS: usize = 512;
pub const MAX_DESKTOP_BYTES: u64 = 64 * 1024;
pub const MAX_SESSIONS: usize = 128;
/// Per-directory listing bounds: a planted huge session
/// directory must not exhaust memory or stall the greeter by
/// sheer entry count before the session cap applies.
const MAX_SESSION_ENTRIES_SCANNED: usize = 4096;
const MAX_LINE_CHARS: usize = 4096;

#[cfg(test)]
fn read_bounded(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    read_bounded_inner(path, max_bytes, FdTrust::Plain)
}

/// Session files: open no-follow and re-verify trust on the
/// opened fd, so a swap between metadata check and open
/// cannot substitute attacker content. `expected` is the
/// (dev, ino) the directory scan judged: the fd must be
/// that same file, not merely another trusted file swapped
/// into the name between listing and open.
fn read_session_bounded(
    path: &Path,
    dir: &Path,
    expected: Option<(u64, u64)>,
) -> std::io::Result<String> {
    read_bounded_inner(path, MAX_DESKTOP_BYTES, FdTrust::Session { dir, expected })
}

/// A path rendered for an error/label: secret-redacted
/// before its cap (a planted path component can spell
/// `password=...`, URL userinfo, or `/home/<user>/...`),
/// bounded and stripped of control/format-spoof
/// characters, so it cannot inject terminal escapes,
/// bidi text, or a credential prefix into the greeter
/// label or a log line through an error message.
fn safe_path_label(path: &Path) -> String {
    let mut raw = path.display().to_string();
    let label = capped_redacted(&raw, 160);
    wipe_string(&mut raw);
    label
}

// ---------- secret redaction before any display cap ----------
//
// Every display/error sink in this module and `live`
// (GECOS display names, session names, path/error labels,
// helper basenames, PAM prompt/description text, cleaned
// transport errors) routes through `capped_redacted`:
// sanitise wide, redact secret-shaped substrings, *then*
// cap. Capping first leaked the prefix of a secret
// straddling the cap (a password assignment cut at 64
// chars is still the password's head), and a downstream
// redactor cannot redact what an upstream cap already
// cut in half. The redaction grammar itself is
// foundation-backed (`crabby-redact`, via
// `shell::sanitize_redacted`); this module no longer
// carries a local copy of it.

/// Foundation-backed (`crabby-redact` via
/// `shell::sanitize_redacted`): sanitise wide, redact
/// secrets, *then* cap — redact-before-cap, so a secret
/// straddling the cap cannot leak its prefix. The input
/// is borrowed (`&str`), so there is no owned intermediate
/// to wipe here; wiping any owned copy stays the caller's
/// job, as before.
pub(crate) fn capped_redacted(text: &str, max_chars: usize) -> String {
    crate::shell::sanitize_redacted(text, max_chars)
}

/// `/etc/passwd`: no-follow, and on the opened fd root-owned,
/// not group/world-writable, regular, single link. A passwd
/// anyone else can write (or a symlink/hardlink swap) chooses
/// the identities and shells the greeter offers.
fn read_passwd_bounded(path: &Path) -> std::io::Result<String> {
    read_bounded_inner(path, MAX_PASSWD_BYTES, FdTrust::Passwd { owner: 0 })
}

#[derive(Clone, Copy)]
enum FdTrust<'a> {
    #[cfg(test)]
    Plain,
    Session {
        dir: &'a Path,
        expected: Option<(u64, u64)>,
    },
    // `owner` is 0 for the real passwd; a parameter so tests
    // can exercise the same fd checks on a fixture they own.
    Passwd {
        owner: u32,
    },
}

/// Hard ceiling for any bounded readout, whatever a caller
/// asks for: the largest legitimate readout is the passwd
/// cap, and a larger `max_bytes` must not turn the bounded
/// reader into an unbounded allocation.
const MAX_READOUT_BYTES: u64 = MAX_PASSWD_BYTES;

fn read_bounded_inner(path: &Path, max_bytes: u64, trust: FdTrust<'_>) -> std::io::Result<String> {
    if max_bytes > MAX_READOUT_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} readout cap {max_bytes} exceeds the {MAX_READOUT_BYTES}-byte ceiling",
                safe_path_label(path)
            ),
        ));
    }
    // O_NONBLOCK + fstat: a fifo planted at a session/passwd
    // path must refuse, never block greeter discovery on open.
    // Session and passwd reads are also O_NOFOLLOW: the file
    // judged is the file opened, never a link target swapped
    // in after a metadata check.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let mut flags = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let mut flags = 0x0004;
        if matches!(trust, FdTrust::Session { .. } | FdTrust::Passwd { .. }) {
            // O_NOFOLLOW per-OS: Linux/Android 0o400000,
            // NetBSD/macOS/*BSD 0x0100 (NetBSD 0x0200 is O_CREAT). A wrong flag
            // bit is some other open option, not no-follow.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                flags |= 0o400000;
            }
            #[cfg(target_os = "netbsd")]
            {
                flags |= 0x0100;
            }
            #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "netbsd")))]
            {
                flags |= 0x0100;
            }
        }
        options.custom_flags(flags);
    }
    let file = options.open(path)?;
    // Snapshot of the opened fd, re-checked after the read:
    // a file mutated mid-read yields a torn splice of two
    // versions (one identity's name, another's shell/Exec),
    // which must be refused, not parsed.
    #[cfg(unix)]
    let before = {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata()?;
        let trusted = match trust {
            #[cfg(test)]
            FdTrust::Plain => true,
            FdTrust::Session { dir, expected } => {
                m.is_file()
                    && m.nlink() == 1
                    && session_file_trusted(dir, m.mode(), m.uid())
                    && expected.is_none_or(|(dev, ino)| m.dev() == dev && m.ino() == ino)
            }
            FdTrust::Passwd { owner } => {
                m.is_file() && m.nlink() == 1 && m.uid() == owner && m.mode() & 0o7022 == 0
            }
        };
        if !trusted {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a trusted regular file", safe_path_label(path)),
            ));
        }
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mode(),
            m.uid(),
            m.nlink(),
            m.mtime(),
            m.mtime_nsec(),
        )
    };
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", safe_path_label(path)),
        ));
    }
    // Read cap+1 bytes so oversize is proven, not truncated
    // into a parseable prefix: a truncated passwd/session
    // readout would silently present a partial user/session
    // list as the whole truth.
    // Preallocated to the cap: read_to_end growth would
    // leave unwiped reallocation copies of passwd content.
    // Capacity covers the cap+1 proof byte too: sizing to
    // exactly the cap made read_to_end reallocate (copying
    // passwd bytes unwiped) on the oversize path. The
    // ceiling check above bounds this at MAX_READOUT+1.
    let mut buf = Vec::with_capacity((max_bytes as usize).saturating_add(1));
    let read_result = (&file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf);
    if let Err(e) = read_result {
        wipe(&mut buf);
        return Err(e);
    }
    if buf.len() as u64 > max_bytes {
        wipe(&mut buf);
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} exceeds {max_bytes} bytes", safe_path_label(path)),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let after = file.metadata().map(|m| {
            (
                m.dev(),
                m.ino(),
                m.len(),
                m.mode(),
                m.uid(),
                m.nlink(),
                m.mtime(),
                m.mtime_nsec(),
            )
        });
        // Same file, same size/mode/owner/mtime, and the
        // bytes read are the whole file: anything else is a
        // torn or swapped readout.
        if after.as_ref().ok() != Some(&before) || buf.len() as u64 != before.2 {
            wipe(&mut buf);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} changed while being read", safe_path_label(path)),
            ));
        }
    }
    String::from_utf8(buf).map_err(|e| {
        // Invalid UTF-8 is named, and the bytes are wiped
        // rather than dropped intact (passwd content).
        let mut bytes = e.into_bytes();
        wipe(&mut bytes);
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not valid UTF-8", safe_path_label(path)),
        )
    })
}

/// Best-effort wipe of a readout buffer before drop. Not a
/// guarantee against copies the allocator already made, but
/// the passwd text should not linger intact in freed memory.
pub(crate) fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: volatile write through a valid reference;
        // keeps the wipe from being optimised away.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Wipe a string's bytes in place (length kept, all NUL:
/// still valid UTF-8) before it is dropped. For internal
/// copies of readout text — signatures, caches, session
/// file content — that are not part of the returned model.
pub(crate) fn wipe_string(text: &mut String) {
    // SAFETY: wiping bytes in place keeps the String valid
    // UTF-8 (all NUL) and its length.
    wipe(unsafe { text.as_mut_vec() });
}

/// Wipe a readout row that is being dropped (poisoned,
/// truncated, shell-rejected) instead of dropping its
/// username/display/shell strings intact.
fn wipe_login_user(user: &mut LoginUser) {
    wipe_string(&mut user.username);
    wipe_string(&mut user.display_name);
    wipe_string(&mut user.shell);
    wipe_string(&mut user.hint);
}

/// Wipe a session row being dropped (ambiguous duplicate,
/// Exec-rejected): its `Exec` text can embed arguments or
/// tokens and must not linger intact in freed memory.
fn wipe_desktop_session(session: &mut DesktopSession) {
    wipe_string(&mut session.id);
    wipe_string(&mut session.name);
    wipe_string(&mut session.exec);
    wipe_string(&mut session.source);
}

#[cfg(unix)]
pub(crate) fn euid() -> u32 {
    foundation::fs::effective_uid()
}

/// Lexically normalise an absolute path (`.` dropped, `..`
/// pops) without touching the filesystem, so an alternate
/// spelling like `/tmp/../usr/share/...` is judged by where
/// it lands, not how it is spelled.
fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    // Component stack, rebuilt once at the end: asking the
    // accumulated PathBuf for its last component per `..`
    // rescanned every component, quadratic on a deep path
    // with many parent runs.
    let mut prefix: Option<std::ffi::OsString> = None;
    let mut rooted = false;
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => rooted = true,
            Component::CurDir => {}
            Component::ParentDir => {
                // `..` pops a real component; at the root it
                // stays at the root, and in a relative path
                // with nothing to pop it is preserved —
                // dropping it would judge `../usr` as `usr`
                // and lose where the path actually lands.
                if stack.last().is_some_and(|last| last != "..") {
                    stack.pop();
                } else if !rooted {
                    stack.push("..".into());
                }
            }
            Component::Normal(part) => stack.push(part.to_os_string()),
            Component::Prefix(p) => prefix = Some(p.as_os_str().to_os_string()),
        }
    }
    let mut out = PathBuf::new();
    if let Some(prefix) = prefix {
        out.push(prefix);
    }
    if rooted {
        out.push("/");
    }
    for part in stack {
        out.push(part);
    }
    out
}

/// Canonicalise as much of `path` as exists: the longest
/// existing ancestor is canonicalised (resolving symlinks)
/// and the non-existent remainder appended lexically. A
/// route like `/tmp/link/share/x` where `link -> /usr` and
/// `x` does not exist yet lands in `/usr`, and must be
/// judged there — plain `canonicalize` fails on the whole
/// path and the spelling alone says `/tmp`.
fn canonicalize_existing_prefix(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let normalized = lexical_normalize(&absolute);
    let mut ancestor: &Path = &normalized;
    loop {
        if let Ok(canonical) = std::fs::canonicalize(ancestor) {
            let rest = normalized.strip_prefix(ancestor).unwrap_or(Path::new(""));
            return canonical.join(rest);
        }
        match ancestor.parent() {
            Some(parent) => ancestor = parent,
            None => return normalized,
        }
    }
}

/// Is this path in a system location (`/usr`, `/etc`, `/bin`,
/// `/sbin`), judged on the canonical path when it exists and
/// on the lexically normalised spelling when it does not?
/// A symlinked or `..`-spelled route into a system directory
/// gets system trust rules, never the looser per-user ones.
/// The root component is compared ASCII-case-insensitively:
/// on a case-insensitive filesystem `/USR` is `/usr`, and
/// on a case-sensitive one applying system rules to a
/// distinct `/USR` directory only fails closed.
fn is_system_path(path: &Path) -> bool {
    fn under_system_root(judged: &Path) -> bool {
        let mut components = judged.components();
        if !matches!(components.next(), Some(std::path::Component::RootDir)) {
            return false;
        }
        match components.next() {
            Some(std::path::Component::Normal(first)) => first.to_str().is_some_and(|name| {
                ["usr", "etc", "bin", "sbin"]
                    .iter()
                    .any(|base| name.eq_ignore_ascii_case(base))
            }),
            _ => false,
        }
    }
    under_system_root(&canonicalize_existing_prefix(path))
        || under_system_root(&lexical_normalize(path))
}

/// Portable login-name shape: 1..=32 chars, starts alphanumeric
/// or `_`, then alphanumerics / `.` / `_` / `-`. Anything else
/// (spaces, controls, leading `-`, path separators) is not a
/// username a greeter should offer. Also the predicate
/// remembered prefs values are validated against.
pub fn is_valid_username(name: &str) -> bool {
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
        // `a..b` is refused by the model's valid_identity;
        // discovery must not list a false-ready user (login5).
        && !name.contains("..")
        // No trailing punctuation: "traildot." is not a login name.
        && name
            .chars()
            .last()
            .map(|c| c.is_ascii_alphanumeric() || c == '_')
            .unwrap_or(false)
        // At least one alphanumeric: "_" / "_._" are
        // punctuation, not an identity.
        && name.chars().any(|c| c.is_ascii_alphanumeric())
}

/// Session ids come from file stems; keep them to the same
/// safe shape so an id can never be a path fragment.
pub fn is_valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .next()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        && !id.contains("..")
        && id
            .chars()
            .last()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
}

/// Human uid range, matching the usual `UID_MIN`/`UID_MAX`
/// defaults in `/etc/login.defs` (1000..=60000, inclusive at
/// both ends). `nobody` (65534) and system accounts fall
/// outside it.
pub const UID_MIN: u32 = 1000;
pub const UID_MAX: u32 = 60000;

/// Non-login program names, judged the way the wrapper
/// denylist judges: case variants and `.static`/executable
/// suffixes are the same program, so `NOLOGIN`,
/// `false.exe` and `git-shell.static` must not evade the
/// exact-match list a plain `nologin` is refused by.
fn is_deny_shell_name(name: &str) -> bool {
    let mut lowered = name.to_ascii_lowercase();
    loop {
        let stripped = [".static", ".exe", ".com", ".bat", ".cmd"]
            .iter()
            .find_map(|suffix| lowered.strip_suffix(suffix).map(str::to_string));
        match stripped {
            Some(s) if !s.is_empty() => lowered = s,
            _ => break,
        }
    }
    matches!(
        lowered.as_str(),
        "nologin"
            | "false"
            | "true"
            | "sync"
            | "halt"
            | "shutdown"
            | "git-shell"
            | "scponly"
            | "rssh"
    )
}

pub(crate) fn is_login_shell(shell: &str) -> bool {
    // Absolute path, no whitespace/controls/arguments, no `.` or
    // `..` components, and the basename is a plausible shell
    // name — `/bin/bash -c evil` and `/bin/false/evil` are not
    // login shells.
    if !shell.starts_with('/') || shell.len() > 256 {
        return false;
    }
    // env/loader/privilege wrappers are not login shells
    // (proof13), same denylist as session Exec programs.
    if crate::live::is_wrapper_program(shell) {
        return false;
    }
    if shell.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let mut components = shell.split('/').skip(1).peekable();
    if components.peek().is_none() {
        return false;
    }
    let mut base = "";
    for component in components {
        if component.is_empty() || component == "." || component == ".." {
            return false;
        }
        // A deny-name anywhere in the path (`/bin/false/evil`)
        // is not a login shell either, in any case/suffix
        // spelling (`/bin/FALSE.exe/evil`).
        if is_deny_shell_name(component) {
            return false;
        }
        // Every component is program-path shaped: shell
        // metacharacters/invisibles in a directory component
        // (`/bin/evil;rm/bash`) are not a login shell path.
        if !component
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        {
            return false;
        }
        base = component;
    }
    // The basename must look like a program name: "..." and
    // "-" pass a character-class check but are not shells.
    base.chars()
        .next()
        .map(|c| c.is_ascii_alphanumeric())
        .unwrap_or(false)
        && base
            .chars()
            .last()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
        && base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// Honest outcome of a passwd parse: whether the input was
/// refused whole for size, and whether the user cap cut the
/// list (a truncated list must not present as complete).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PasswdParseStatus {
    pub input_oversize: bool,
    pub truncated: bool,
    /// An NIS-compat (`+`/`-`) row makes name/uid resolution
    /// depend on a directory this readout cannot see: the
    /// affected identities (or all of them, for a bare
    /// `+`/`+@group` row) are withheld, not guessed.
    pub identity_ambiguous: bool,
    /// Non-empty, non-comment rows that were not listed
    /// (filtered, shadowed, poisoned or malformed). A short
    /// list must not present as the whole passwd.
    pub rows_rejected: usize,
}

/// Parse `/etc/passwd` content into greeter-visible users,
/// reporting truncation/oversize instead of hiding them.
pub fn parse_passwd_with_status(content: &str) -> (Vec<LoginUser>, PasswdParseStatus) {
    parse_passwd_inner(content)
}

/// Parse `/etc/passwd` content into greeter-visible users.
/// Fields: name:passwd:uid:gid:gecos:home:shell. The display name
/// is the first GECOS subfield, falling back to the username.
/// Home directories are deliberately not retained or shown.
pub fn parse_passwd(content: &str) -> Vec<LoginUser> {
    parse_passwd_inner(content).0
}

fn parse_passwd_inner(content: &str) -> (Vec<LoginUser>, PasswdParseStatus) {
    parse_passwd_capped(content, MAX_PASSWD_USERS)
}

fn parse_passwd_capped(content: &str, cap: usize) -> (Vec<LoginUser>, PasswdParseStatus) {
    // Bound the input even for direct callers: scanning a
    // hostile multi-megabyte string line by line is exactly
    // the work the bounded reader exists to refuse.
    if content.len() as u64 > MAX_PASSWD_BYTES {
        return (
            Vec::new(),
            PasswdParseStatus {
                input_oversize: true,
                ..PasswdParseStatus::default()
            },
        );
    }
    let mut users: Vec<LoginUser> = Vec::new();
    // Identity signature excluding GECOS display text, parallel
    // to `users`, plus poisoned names/uids: a differing duplicate
    // name/uid is ambiguous identity evidence and removes both
    // rows instead of first-wins presenting one as ready.
    type Sig = (String, String, u32, String, String, String);
    let mut sig_by_name: std::collections::HashMap<String, Sig> = std::collections::HashMap::new();
    let mut sig_by_uid: std::collections::HashMap<u32, Sig> = std::collections::HashMap::new();
    let mut poisoned_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut poisoned_uids: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    // Every name/uid ever seen, including filtered rows
    // (proof7 shadowing; see below).
    let mut seen_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut seen_uids: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    let mut rows_total = 0usize;
    let mut identity_ambiguous = false;
    // Bare `+`/`-`/`+@group` NIS-compat row: every identity
    // may resolve through a directory this readout cannot
    // see, so no user is listed from this file at all.
    let mut compat_all = false;
    // split, not lines(): lines() strips a trailing \r, which
    // would launder a CRLF row into passwd shape. No early cap
    // break: the cap is applied after sorting so filler rows
    // cannot push a legitimate user out; input bytes bound
    // the work.
    for line in content.split('\n') {
        // No trimming: passwd fields are exact, and a
        // whitespace-padded name/uid/gid/shell is a different
        // (unresolvable) identity, not this user. The cap is
        // applied after sorting so filler rows cannot push a
        // legitimate user out; input bytes bound the work.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        rows_total += 1;
        // Claims are taken from the head fields below, before
        // the overlong/field-count/`\r` rejection (proof16
        // claim, main `\r` rejection, mirroring crabby-lock):
        // padding or CRLF-terminating the row must not bypass
        // the first-row claim; the row itself is never listed.
        let overlong = line.chars().count() > MAX_LINE_CHARS;
        // Bounded field split: a colon-flood line must not
        // allocate a fragment per colon.
        let f: Vec<&str> = line.splitn(9, ':').collect();
        // Even a one/two-field row claims its name: a later
        // well-formed twin must not become the listed
        // identity for a name an earlier row already used.
        // Canonical fields only for listing: trimming/sign/
        // leading-zero forms would let a second spelling of
        // an identity (or a duplicate uid) into the list.
        let username = f[0];
        // Every spelling under which another passwd reader
        // could resolve this row's name claims that name:
        // the exact field, the prefix a C-based reader sees
        // before a control/NUL truncates it (`alice\0x` is
        // `alice` to NSS), and the target of an NIS-compat
        // `+alice`/`-alice` row, whose real uid/shell live
        // in a directory this readout cannot see.
        let mut claim_names: Vec<String> = Vec::new();
        if username.len() <= 64 {
            claim_names.push(username.to_string());
        }
        let c_name = username
            .split(|c: char| c.is_control())
            .next()
            .unwrap_or("");
        if c_name != username && !c_name.is_empty() && c_name.len() <= 64 {
            claim_names.push(c_name.to_string());
        }
        if let Some(target) = username
            .strip_prefix('+')
            .or_else(|| username.strip_prefix('-'))
        {
            identity_ambiguous = true;
            let target = target.split(|c: char| c.is_control()).next().unwrap_or("");
            if target.is_empty() || target.starts_with('@') {
                compat_all = true;
            } else {
                if target.len() <= 64 {
                    claim_names.push(target.to_string());
                }
                // A compat row after an accepted row poisons
                // it: resolution of that name is no longer
                // provably this row.
                if let Some(prior) = sig_by_name.get(target) {
                    poisoned_names.insert(prior.0.clone());
                    poisoned_uids.insert(prior.2);
                }
            }
        }
        // First row wins name resolution (getpwnam) even when
        // that row is filtered out here (nologin shell, uid out
        // of range): claiming the name only for accepted rows
        // let a later row present a different shell/uid under
        // an identity authentication resolves to the first row.
        // Claim name and (canonical) uid independently, as in
        // crabby-lock: a duplicate-name row still claims its
        // uid and vice versa, and a locked/nologin first row
        // claims its uid too (proof15), so both claims run
        // before any filtering. Union with main's duplicate
        // poisoning: if the prior row was accepted (in
        // sig_by_name/sig_by_uid), fall through so a differing
        // duplicate poisons both instead of first-wins.
        // Canonical uid/gid decimal spellings for listing,
        // mirroring lock. But the uid *claim* is permissive:
        // C-based NSS readers parse the field with strtol
        // semantics, so `+1000`, `01000`, ` 1000` and
        // `1000junk` all resolve as uid 1000 to them. Such a
        // row is never listed, yet it still claims the uid
        // it resolves to, or a later twin would be listed
        // under an identity getpwuid answers with this row.
        // A canonical uid with a bad gid still claims it
        // (proof22).
        let canonical_id = |v: &str| -> Option<u32> {
            if v.is_empty()
                || v.len() > 10
                || !v.bytes().all(|b| b.is_ascii_digit())
                || (v.len() > 1 && v.starts_with('0'))
            {
                return None;
            }
            v.parse::<u32>().ok().filter(|n| *n != u32::MAX)
        };
        let permissive_uid_claim = |v: &str| -> Option<u32> {
            let bytes = v.as_bytes();
            let mut i = 0;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | 0x0b | 0x0c) {
                i += 1;
            }
            let negative = match bytes.get(i) {
                Some(b'-') => {
                    i += 1;
                    true
                }
                Some(b'+') => {
                    i += 1;
                    false
                }
                _ => false,
            };
            let start = i;
            // Wrapping arithmetic mirrors the C cast to
            // uid_t: an over-range spelling claims the uid
            // it truncates to, not no uid at all.
            let mut acc: u32 = 0;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                acc = acc
                    .wrapping_mul(10)
                    .wrapping_add(u32::from(bytes[i] - b'0'));
                i += 1;
            }
            if i == start {
                return None;
            }
            Some(if negative { acc.wrapping_neg() } else { acc })
        };
        let canonical = f.get(2).and_then(|v| canonical_id(v));
        let gid = f.get(3).and_then(|g| canonical_id(g));
        let claimed_uid = f.get(2).and_then(|v| permissive_uid_claim(v));
        let name_shadowed = claim_names
            .iter()
            .any(|name| seen_names.contains(name) && !sig_by_name.contains_key(name));
        for mut name in claim_names {
            if seen_names.contains(&name) {
                // Duplicate claim copy: wipe, don't drop intact.
                wipe_string(&mut name);
            } else {
                seen_names.insert(name);
            }
        }
        let uid_shadowed = match claimed_uid {
            Some(uid) => seen_uids.contains(&uid) && !sig_by_uid.contains_key(&uid),
            None => false,
        };
        if let Some(uid) = claimed_uid {
            seen_uids.insert(uid);
        }
        // Exactly seven fields: an extra colon means the shell
        // field is not where this parser thinks it is. The
        // row still claimed its name/uid above, as does an
        // overlong or `\r`-bearing row. A shadowed row (prior
        // claim with no accepted signature) is refused; a
        // duplicate of an accepted row falls through to the
        // poisoning check below instead.
        // Any control character (NUL in GECOS above all)
        // makes this a different row to C-based NSS readers,
        // which truncate at the NUL: claim taken, row refused.
        if overlong
            || line.chars().any(|c| c.is_control())
            || f.len() != 7
            || name_shadowed
            || uid_shadowed
        {
            continue;
        }
        let Some(uid) = canonical else {
            continue;
        };
        let Some(gid) = gid else {
            continue;
        };
        // A human uid with primary gid 0 is root-group
        // membership wearing a login account's clothes, and
        // the reserved name `root` at a human uid is not the
        // root account NSS resolves elsewhere: neither is a
        // sign-in target a greeter may offer as ordinary.
        if gid == 0 || username == "root" {
            continue;
        }
        // Locked (`!`-prefixed) and passwordless (empty) rows
        // are not sign-in targets a greeter may offer as ready
        // (proof14); control/format/space in the field is not
        // passwd shape.
        // Only shadow-redirect 'x': never retain a legacy hash
        // from passwd field 2 in memory/signatures.
        if f[1] != "x" {
            continue;
        }
        // Home must be a clean absolute path even though it is
        // not retained: a relative/empty home is not a login
        // account shape a greeter should offer. Clean
        // components only: `//`, trailing slash and `.`/`..`
        // detours are not a home directory shape.
        if !f[5].starts_with('/')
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
        let shell = f[6];
        if !is_valid_username(username)
            || !(UID_MIN..=UID_MAX).contains(&uid)
            || !is_login_shell(shell)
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
        let prior = sig_by_name.get(username).or_else(|| sig_by_uid.get(&uid));
        if let Some(prior) = prior {
            if *prior == signature {
                continue; // identical/GECOS-only duplicate: keep first
            }
            poisoned_names.insert(prior.0.clone());
            poisoned_uids.insert(prior.2);
            poisoned_names.insert(username.to_string());
            poisoned_uids.insert(uid);
            continue;
        }
        sig_by_name.insert(username.to_string(), signature.clone());
        sig_by_uid.insert(uid, signature);
        // GECOS is display text other people can influence:
        // redact secret shapes before the cap, so a planted
        // `password=...`/userinfo GECOS cannot leak a
        // cap-cut prefix into the window (or past a
        // downstream redactor that only sees the capped
        // label).
        let gecos_name = capped_redacted(f[4].split(',').next().unwrap_or(""), 64);
        // GECOS `&` expands to the capitalised username in
        // finger-style readers: show that name, not a bare
        // ampersand another desktop would render differently.
        // Expansion runs on the redacted text and is
        // re-redacted/re-capped: `&` as a secret value was
        // already consumed by redaction, never expanded.
        let gecos_name = if gecos_name.contains('&') {
            let mut capitalised = username.to_string();
            if let Some(first) = capitalised.get_mut(..1) {
                first.make_ascii_uppercase();
            }
            let mut expanded = gecos_name.replace('&', &capitalised);
            wipe_string(&mut capitalised);
            let out = capped_redacted(&expanded, 64);
            wipe_string(&mut expanded);
            out
        } else {
            gecos_name
        };
        let display = if gecos_name.is_empty() {
            username.to_string()
        } else {
            gecos_name
        };
        // The hint is displayed raw by the window: a shell
        // under `/home/<user>/...` must not leak the
        // username through it. Redact before its cap.
        let mut hint_raw = format!("uid {uid} · {shell}");
        let hint = capped_redacted(&hint_raw, 160);
        wipe_string(&mut hint_raw);
        users.push(LoginUser::new(username, display, uid, shell, hint, false));
    }
    if compat_all {
        // A bare compat row anywhere in the file means any
        // identity may resolve elsewhere: list nobody from
        // this readout rather than guessing which rows the
        // directory would override.
        for user in &mut users {
            wipe_login_user(user);
        }
        users.clear();
    }
    let mut kept: Vec<LoginUser> = Vec::with_capacity(users.len());
    for mut user in users {
        if poisoned_names.contains(&user.username) || poisoned_uids.contains(&user.uid) {
            wipe_login_user(&mut user);
        } else {
            kept.push(user);
        }
    }
    let mut users = kept;
    users.sort_by(|a, b| a.uid.cmp(&b.uid).then(a.username.cmp(&b.username)));
    // Rejected = rows not listed for cause, counted before
    // the cap drain: cap-cut valid users are truncated,
    // not rejected, and must not inflate this count.
    let rows_rejected = rows_total.saturating_sub(users.len());
    let truncated = users.len() > cap;
    if truncated {
        for mut user in users.drain(cap..) {
            wipe_login_user(&mut user);
        }
    }
    // Internal copies of readout text (signatures carry the
    // home directory; claim sets carry every name seen) are
    // wiped, not dropped intact.
    for (mut name, mut sig) in sig_by_name {
        wipe_string(&mut name);
        wipe_string(&mut sig.0);
        wipe_string(&mut sig.1);
        wipe_string(&mut sig.3);
        wipe_string(&mut sig.4);
        wipe_string(&mut sig.5);
    }
    for (_, mut sig) in sig_by_uid {
        wipe_string(&mut sig.0);
        wipe_string(&mut sig.1);
        wipe_string(&mut sig.3);
        wipe_string(&mut sig.4);
        wipe_string(&mut sig.5);
    }
    for mut name in seen_names.into_iter().chain(poisoned_names) {
        wipe_string(&mut name);
    }
    (
        users,
        PasswdParseStatus {
            input_oversize: false,
            truncated,
            identity_ambiguous,
            rows_rejected,
        },
    )
}

/// Honest outcome of real user discovery.
#[derive(Clone, PartialEq, Eq)]
pub enum UsersDiscoveryStatus {
    Loaded {
        parse: PasswdParseStatus,
        /// Users dropped because their login shell does not
        /// exist or is not a trusted executable.
        shells_rejected: usize,
    },
    Unreadable(String),
    UnsupportedPlatform,
}

/// Debug never carries the unreadable message: it is
/// error/path text a caller could construct with a raw
/// username or secret shape in it, whatever the
/// constructor redacted. Length only, like `GreetdStep`.
impl std::fmt::Debug for UsersDiscoveryStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UsersDiscoveryStatus::Loaded {
                parse,
                shells_rejected,
            } => f
                .debug_struct("Loaded")
                .field("parse", parse)
                .field("shells_rejected", shells_rejected)
                .finish(),
            UsersDiscoveryStatus::Unreadable(msg) => f
                .debug_tuple("Unreadable")
                .field(&format_args!("<redacted {} chars>", msg.chars().count()))
                .finish(),
            UsersDiscoveryStatus::UnsupportedPlatform => {
                write!(f, "UnsupportedPlatform")
            }
        }
    }
}

/// Read the real `/etc/passwd` (Unix). Returns the users plus an
/// honest source label for the UI.
pub fn discover_users() -> (Vec<LoginUser>, String) {
    let (users, label, _status) = discover_users_with_status();
    (users, label)
}

/// [`discover_users`] plus a structured status: unreadable,
/// truncated, and shell-rejected counts are reported, never
/// silently folded into a shorter list presented as complete.
/// The passwd buffer is wiped after parsing.
pub fn discover_users_with_status() -> (Vec<LoginUser>, String, UsersDiscoveryStatus) {
    #[cfg(unix)]
    {
        match read_passwd_bounded(Path::new("/etc/passwd")) {
            Ok(mut content) => {
                // Parse past the display cap, filter shells,
                // then cap: 512 missing-shell rows must not
                // crowd out a valid higher-uid user.
                let (users, mut parse) = parse_passwd_capped(&content, MAX_PASSWD_USERS * 8);
                wipe_string(&mut content);
                drop(content);
                // A listed user whose shell is missing, not
                // executable, writable by others, setuid, or a
                // symlink to nologin/a wrapper cannot sign in:
                // listing them is false-ready. `parse_passwd`
                // stays a pure syntactic filter; the filesystem
                // check lives here, on the real readout.
                let before = users.len();
                // Cache by shell path (login5): re-probing the
                // same shell per user multiplied canonicalize/
                // ancestor stats by the user count. Distinct
                // shell probes are also budgeted: a readout
                // naming thousands of distinct shell paths
                // must not stall the greeter stat-ing each
                // one's ancestors; past the budget the user
                // is dropped and the list marked truncated
                // rather than presented as complete.
                const MAX_SHELL_PROBES: usize = 256;
                let mut shell_cache: std::collections::HashMap<String, bool> =
                    std::collections::HashMap::new();
                let mut kept: Vec<LoginUser> = Vec::with_capacity(users.len());
                let mut shells_unprobed = 0usize;
                for mut user in users {
                    let trusted = match shell_cache.get(&user.shell) {
                        Some(&trusted) => trusted,
                        None if shell_cache.len() >= MAX_SHELL_PROBES => {
                            // Budget-cut, not judged unusable:
                            // counted apart from shells_rejected
                            // so the label does not claim a
                            // verdict never reached.
                            parse.truncated = true;
                            shells_unprobed += 1;
                            false
                        }
                        None => {
                            let trusted = login_shell_trusted(&user.shell);
                            shell_cache.insert(user.shell.clone(), trusted);
                            trusted
                        }
                    };
                    if trusted {
                        kept.push(user);
                    } else {
                        wipe_login_user(&mut user);
                    }
                }
                let mut users = kept;
                for (mut shell, _) in shell_cache {
                    wipe_string(&mut shell);
                }
                let shells_rejected = before - users.len() - shells_unprobed;
                if users.len() > MAX_PASSWD_USERS {
                    parse.truncated = true;
                    for mut user in users.drain(MAX_PASSWD_USERS..) {
                        wipe_login_user(&mut user);
                    }
                }
                let mut label =
                    format!("/etc/passwd: {} login user(s) after filtering", users.len());
                if parse.truncated {
                    label.push_str(" (list truncated at cap)");
                }
                if parse.identity_ambiguous {
                    label.push_str(" (NIS-compat row: some identities withheld as ambiguous)");
                }
                if shells_unprobed > 0 {
                    label.push_str(&format!(
                        " ({shells_unprobed} withheld: login-shell probe budget exhausted)"
                    ));
                }
                if shells_rejected > 0 {
                    // When the parse was truncated the count
                    // covers only the rows examined: say so
                    // instead of presenting it as the total.
                    let at_least = if parse.truncated { "at least " } else { "" };
                    label.push_str(&format!(
                        " ({at_least}{shells_rejected} dropped: unusable login shell)"
                    ));
                }
                return (
                    users,
                    label,
                    UsersDiscoveryStatus::Loaded {
                        parse,
                        shells_rejected,
                    },
                );
            }
            Err(e) => {
                // Redacted before the cap, spoof-stripped:
                // the error reaches the window label and
                // possibly a log, and its path text can
                // spell a secret shape.
                let mut raw = e.to_string();
                let msg = capped_redacted(&raw, 160);
                wipe_string(&mut raw);
                return (
                    Vec::new(),
                    format!("/etc/passwd unreadable: {msg}"),
                    UsersDiscoveryStatus::Unreadable(msg),
                );
            }
        }
    }
    #[allow(unreachable_code)]
    (
        Vec::new(),
        "no /etc/passwd on this platform".into(),
        UsersDiscoveryStatus::UnsupportedPlatform,
    )
}

/// Filesystem trust for one executable path, shared by
/// TryExec, the session Exec program, and login shells.
/// Canonicalisation failure means not present. The canonical
/// target is judged, so a symlink to a wrapper/nologin is
/// refused by its real name. System locations (spelled or
/// canonical) require root ownership and no group/world
/// write; elsewhere the owner must be root or this process's
/// euid and the file must not be group/world-writable.
/// Setuid/setgid and non-executable files never qualify.
fn executable_trusted(path: &Path, deny_canonical: fn(&str) -> bool) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(canonical) = std::fs::canonicalize(path) else {
            return false;
        };
        // The canonical basename must be a judgeable name:
        // a non-UTF-8 target name cannot be checked against
        // the deny list, so it does not qualify.
        match canonical.file_name().and_then(|n| n.to_str()) {
            Some(base) if !deny_canonical(base) => {}
            _ => return false,
        }
        // Bind the metadata to an opened fd (no-follow,
        // non-blocking so a fifo swap cannot stall the
        // check), and require the canonical name to still
        // be that same inode: `metadata(canonical)` alone
        // judges whatever a swap put at the name between
        // canonicalise and stat.
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let flags = 0o4000 | 0o400000;
            #[cfg(target_os = "netbsd")]
            let flags = 0x0004 | 0x0100;
            #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "netbsd")))]
            let flags = 0x0004 | 0x0100;
            match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(flags)
                .open(&canonical)
            {
                Ok(file) => file,
                Err(_) => return false,
            }
        };
        let Ok(meta) = file.metadata() else {
            return false;
        };
        match std::fs::symlink_metadata(&canonical) {
            Ok(named)
                if !named.file_type().is_symlink()
                    && named.dev() == meta.dev()
                    && named.ino() == meta.ino() => {}
            _ => return false,
        }
        let mode = meta.mode();
        // Other-execute required: the signing-in user is not
        // the owner, so an owner-only exec bit (0100) is not
        // a startable program/shell for them.
        if !meta.is_file() || mode & 0o001 == 0 || mode & 0o022 != 0 || mode & 0o6000 != 0 {
            return false;
        }
        // Ancestors of both spellings: a group/world-writable
        // (non-sticky) or foreign-owned ancestor lets someone
        // else swap the program before it runs. Sticky
        // world-writable (/tmp) cannot delete others' files.
        for base in [path, canonical.as_path()] {
            let mut ancestor = base.parent();
            while let Some(dir) = ancestor {
                if dir.as_os_str().is_empty() {
                    break;
                }
                let Ok(md) = std::fs::symlink_metadata(dir) else {
                    return false;
                };
                if md.file_type().is_symlink() {
                    if md.uid() != 0 && md.uid() != euid() {
                        return false;
                    }
                } else if !md.is_dir()
                    || (md.uid() != 0 && md.uid() != euid())
                    || (md.mode() & 0o022 != 0 && md.mode() & 0o1000 == 0)
                    || md.mode() & 0o001 == 0
                {
                    return false;
                }
                if dir == Path::new("/") {
                    break;
                }
                ancestor = dir.parent();
            }
        }
        // The name must still resolve to the judged target
        // after the ancestor walk, or the check judged a
        // file the name no longer points at. Re-bind the
        // canonical name to the opened inode too: a rename
        // swap during the walk keeps the same canonical
        // spelling over different content.
        if std::fs::canonicalize(path).ok().as_deref() != Some(canonical.as_path()) {
            return false;
        }
        match std::fs::symlink_metadata(&canonical) {
            Ok(named)
                if !named.file_type().is_symlink()
                    && named.dev() == meta.dev()
                    && named.ino() == meta.ino() => {}
            _ => return false,
        }
        if is_system_path(path) || is_system_path(&canonical) {
            meta.uid() == 0
        } else {
            meta.uid() == 0 || meta.uid() == euid()
        }
    }
    #[cfg(not(unix))]
    {
        let _ = deny_canonical;
        // No Unix trust model to check against; XDG session
        // discovery is a Unix readout. Existence only.
        path.is_file()
    }
}

/// A program named by TryExec/Exec: absolute paths checked
/// directly, bare names only in the fixed system bin dirs
/// (never `$PATH`/cwd, mirroring `resolve_program`).
/// Arguments, relative paths with separators, wrappers/
/// interpreters, and control/spoof characters are refused.
fn program_present_trusted(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 512
        || value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || crabby_auth::is_format_spoof(c))
    {
        return false;
    }
    if crate::live::is_session_interpreter(value) {
        return false;
    }
    // Same plain-program shape `parse_exec_argv` enforces
    // for Exec, applied to TryExec too: `-evil`, `a=b`,
    // `foo;bar` and `..` are not program names, even if a
    // file by that name happens to exist and be trusted.
    let base = value.rsplit('/').next().unwrap_or("");
    let shape_ok = !value.contains('=')
        && base
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && base
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/'))
        && value.split('/').all(|part| part != "." && part != "..");
    if !shape_ok {
        return false;
    }
    if value.starts_with('/') {
        // A `..`/`.` detour spelling is not a program path
        // writers emit; judge the clean path or refuse.
        if lexical_normalize(Path::new(value)) != Path::new(value) {
            return false;
        }
        executable_trusted(Path::new(value), crate::live::is_session_interpreter)
    } else if value.contains('/') {
        false
    } else {
        #[cfg(unix)]
        {
            ["/usr/local/bin", "/usr/bin", "/bin"].iter().any(|dir| {
                executable_trusted(
                    &Path::new(dir).join(value),
                    crate::live::is_session_interpreter,
                )
            })
        }
        #[cfg(not(unix))]
        {
            // Bare-name lookup in Unix bin dirs is meaningless
            // off Unix; do not refuse every session there.
            true
        }
    }
}

fn tryexec_present(value: &str) -> bool {
    program_present_trusted(value)
}

/// The Exec program of a discovered session must resolve to
/// a present, trusted executable, exactly as greetd launch
/// (`resolve_program`) would require; otherwise the session
/// is false-ready and discovery must not list it.
fn exec_program_trusted(exec: &str) -> bool {
    match crate::live::parse_exec_argv(exec) {
        Ok(argv) => argv
            .first()
            .is_some_and(|program| program_present_trusted(program)),
        Err(_) => false,
    }
}

/// Login shell filesystem check: exists, executable, trusted
/// owner/writability, and the canonical basename is not a
/// deny shell or wrapper (a symlink named `bash` pointing at
/// `nologin` is nologin).
fn login_shell_trusted(shell: &str) -> bool {
    if !is_login_shell(shell) {
        return false;
    }
    fn deny(base: &str) -> bool {
        // Normalised deny names: a canonical target named
        // `NOLOGIN` or `false.exe` is still nologin/false.
        is_deny_shell_name(base) || crate::live::is_wrapper_program(base)
    }
    executable_trusted(Path::new(shell), deny)
}

/// Parse one session `.desktop` file. Returns `None` for
/// `NoDisplay=true` / `Hidden=true`, a missing `Name`, or a
/// a missing/duplicated `Type` or a `Type` other than
/// `Application`, any `OnlyShowIn`/`NotShowIn` restriction,
/// or a `TryExec` program that is not present.
/// Only the `[Desktop Entry]` group is
/// read; localized `Name[xx]` keys are ignored for now.
/// A single UTF-8 BOM before `[Desktop Entry]` (some editors
/// emit one) is accepted; a BOM anywhere else is spoof text.
/// This parser is syntactic plus TryExec; filesystem trust
/// for the Exec program itself is enforced by
/// [`discover_sessions_in`], so a parsed session is not by
/// itself proof the program exists.
pub fn parse_desktop_session(
    id: &str,
    content: &str,
    kind: SessionKind,
    source: &str,
) -> Option<DesktopSession> {
    parse_desktop_session_inner(id, content, kind, source, &mut tryexec_present)
}

/// Raw first values of recognized desktop keys, wiped on
/// drop: they duplicate the file's `Exec`/`Name` text, and
/// every early `return None` in the parser must not drop
/// those copies intact.
struct RecognizedValues<'a>(Vec<(&'a str, String)>);

impl Drop for RecognizedValues<'_> {
    fn drop(&mut self) {
        for (_, value) in &mut self.0 {
            wipe_string(value);
        }
    }
}

/// A readout string wiped on drop unless taken out for the
/// returned model: parser early-returns must not drop a
/// parsed `Exec`/`Name` copy intact.
struct WipedText(String);

impl Drop for WipedText {
    fn drop(&mut self) {
        wipe_string(&mut self.0);
    }
}

/// Desktop Entry string escapes (`\s`, `\n`, `\t`, `\r`,
/// `\\`) decoded for display text, so `Name=Foo\sBar` is
/// shown as the name other desktops show, not with a
/// literal backslash. An unknown or trailing escape is
/// not string shape writers emit: refuse.
fn desktop_string_unescape(value: &str) -> Option<String> {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            's' => out.push(' '),
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            '\\' => out.push('\\'),
            _ => return None,
        }
    }
    Some(out)
}

/// [`parse_desktop_session`] with the TryExec probe
/// injected, so a directory scan can cache probe results
/// across files instead of re-stating the same program's
/// ancestors for every session file that names it.
fn parse_desktop_session_inner(
    id: &str,
    content: &str,
    kind: SessionKind,
    source: &str,
    tryexec: &mut dyn FnMut(&str) -> bool,
) -> Option<DesktopSession> {
    if !is_valid_session_id(id)
        || content.len() as u64 > MAX_DESKTOP_BYTES
        // An empty source, or the reserved sample marker,
        // would mint a session that lies about where it
        // came from (`is_sample` keys off that marker).
        || source.is_empty()
        || source == "sample"
        || source.len() > 1024
        || source
            .chars()
            .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
    {
        return None;
    }
    // CRLF is not the shape session writers emit; lines()
    // stripping CR would launder Exec/NoDisplay values.
    if content.contains('\r') {
        return None;
    }
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut in_entry = false;
    let mut seen_entry_group = false;
    let mut seen_any_group = false;
    let (mut name, mut exec) = (None::<WipedText>, WipedText(String::new()));
    let mut seen_exec = false;
    let mut seen_type = false;
    let mut tryexec_count = 0usize;
    // Raw first values of recognized keys: an identical duplicate
    // is one declaration, a differing duplicate is a splice.
    // (Type is stricter: exactly one, enforced below.)
    let mut seen_recognized = RecognizedValues(Vec::new());
    let mut seen_tryexec = RecognizedValues(Vec::new());
    for raw in content.lines() {
        if raw.chars().count() > MAX_LINE_CHARS {
            // An overlong line inside [Desktop Entry] could
            // be a padded NoDisplay/Hidden/Type/Exec line:
            // skipping it would list a hidden session or
            // accept a later duplicate Exec. Fail closed.
            // The same padding before any group must not
            // bypass the content-before-group refusal below
            // (a padded `Hidden=true` above the header).
            if in_entry {
                return None;
            }
            if !seen_any_group {
                let line = raw.trim_matches(|c| c == ' ' || c == '\t');
                if !line.is_empty() && !line.starts_with('#') {
                    return None;
                }
            }
            continue;
        }
        // ASCII space/tab padding only: Unicode whitespace is not
        // padding session writers emit and must not trim-launder
        // a group/key/value into a trusted identity.
        let line = raw.trim_matches(|c| c == ' ' || c == '\t');
        if line.starts_with('[') {
            // Malformed bracket header (`[Desktop Entry] junk`)
            // is not a group other parsers agree on: refuse.
            if !line.ends_with(']') || line[1..line.len() - 1].contains(['[', ']']) {
                return None;
            }
            seen_any_group = true;
            in_entry = line == "[Desktop Entry]";
            if in_entry {
                // A second [Desktop Entry] group must not splice
                // one identity's Name with another group's Exec
                // (proof14; launcher parity, proof118).
                if seen_entry_group {
                    return None;
                }
                seen_entry_group = true;
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !seen_any_group {
            // Content before any group (`Hidden=true`
            // above `[Desktop Entry]`) is a parser
            // differential: stricter readers reject or honour
            // it. Refuse rather than show the session.
            return None;
        }
        if !in_entry {
            continue;
        }
        // A non-empty, non-comment line without '=' is not a
        // Desktop Entry line (proof16): skipping it let a
        // malformed first `Hidden`/`Exec`/`Type` declaration
        // hide behind a later valid duplicate.
        let Some((key, value)) = line.split_once('=') else {
            // A malformed in-entry line (`NoDisplay true`) must
            // not be skipped into a shown session.
            return None;
        };
        let (key, value) = (
            key.trim_matches(|c| c == ' ' || c == '\t'),
            value.trim_matches(|c| c == ' ' || c == '\t'),
        );
        // A format-char-spoofed key (`NoDisplay<ZWSP>=true`)
        // is not an unknown key to ignore: it poisons the file
        // instead of showing a session meant to be hidden.
        if key
            .chars()
            .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
        {
            return None;
        }
        // A case-variant of a recognized key (`hidden=true`,
        // `exec=evil`) is not an unknown key to ignore:
        // readers that fold case would honour it, so it
        // poisons the file instead of showing a session
        // another desktop considers hidden or differently
        // commanded.
        const RECOGNIZED_KEYS: [&str; 11] = [
            "Name",
            "Exec",
            "Type",
            "NoDisplay",
            "Hidden",
            "OnlyShowIn",
            "NotShowIn",
            "Terminal",
            "Path",
            "DBusActivatable",
            "TryExec",
        ];
        if !RECOGNIZED_KEYS.contains(&key)
            && RECOGNIZED_KEYS
                .iter()
                .any(|known| key.eq_ignore_ascii_case(known))
        {
            return None;
        }
        if matches!(key, "Name" | "Exec" | "Type" | "NoDisplay" | "Hidden") {
            if let Some((_, first)) = seen_recognized.0.iter().find(|(k, _)| *k == key) {
                // Type is exactly-one (proof11): even an
                // identical repeat is not a session entry.
                if first != value || key == "Type" {
                    return None;
                }
                continue;
            }
            seen_recognized.0.push((key, value.to_string()));
        }
        match key {
            "Name" if name.is_none() => {
                let Some(mut decoded) = desktop_string_unescape(value) else {
                    return None;
                };
                // Redact before the 80-char cap: a planted
                // `Name=password=...`/userinfo must not
                // leak its cap-cut prefix to the window or
                // past downstream label redactors.
                name = Some(WipedText(capped_redacted(&decoded, 80)));
                wipe_string(&mut decoded);
            }
            "Exec" if !seen_exec => {
                // First value wins even when empty: a later
                // duplicate must not supply a command the file
                // first omitted. Model text only, never
                // executed; still reject control characters,
                // and refuse an oversize Exec whole instead of
                // truncating it into a different command.
                seen_exec = true;
                if value.chars().count() > 512
                    || value
                        .chars()
                        .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
                    // Validate the command at discovery
                    // (proof16): a wrapper/field-code-only/
                    // manufactured-option Exec can never
                    // start, so listing it is false-ready.
                    || crate::live::parse_exec_argv(value).is_err()
                {
                    return None;
                }
                exec.0 = value.to_string();
            }
            "Type" => {
                // Exactly one Type=Application: missing or
                // duplicated Type is not a session entry.
                if seen_type || value != "Application" {
                    return None;
                }
                seen_type = true;
            }
            // ShowIn restrictions are honoured by refusing:
            // listing a session restricted to another
            // desktop is a false-ready sign-in target.
            "OnlyShowIn" | "NotShowIn" => return None,
            // Launch-semantics keys greetd argv cannot honour
            // (login5): a session expecting a tty, a working
            // directory, or D-Bus activation must not list as
            // plain-argv-ready.
            "Terminal" if value != "false" => return None,
            "Path" => return None,
            "DBusActivatable" if value != "false" => return None,
            // TryExec is honoured (proof13): every occurrence
            // must name a present executable, or the session
            // is not startable and must not be listed.
            "TryExec" => {
                // An identical repeat is one declaration,
                // probed once; distinct values are each
                // honoured, up to the cap.
                if !seen_tryexec.0.iter().any(|(_, seen)| seen == value) {
                    seen_tryexec.0.push(("", value.to_string()));
                    tryexec_count += 1;
                    if tryexec_count > 4 || !tryexec(value) {
                        return None;
                    }
                }
            }
            // Fail safe: anything but the exact boolean `false`
            // hides the session (`true`, `FALSE`, `1`, garbage
            // alike; launcher parity).
            "NoDisplay" | "Hidden" if value != "false" => return None,
            _ => {}
        }
    }
    let mut name = name.filter(|n| !n.0.is_empty())?;
    if !seen_type || !seen_exec || exec.0.is_empty() {
        // A session with no Exec is not startable; listing it
        // would present a false-ready sign-in target.
        return None;
    }
    Some(DesktopSession {
        id: id.to_string(),
        name: std::mem::take(&mut name.0),
        kind,
        exec: std::mem::take(&mut exec.0),
        source: source.to_string(),
    })
}

/// [`parse_desktop_session`] over raw bytes, naming invalid
/// UTF-8 instead of folding it into a silent `None`.
pub fn parse_desktop_session_bytes(
    id: &str,
    content: &[u8],
    kind: SessionKind,
    source: &str,
) -> Result<Option<DesktopSession>, String> {
    if content.len() as u64 > MAX_DESKTOP_BYTES {
        return Err(format!("session file exceeds {MAX_DESKTOP_BYTES} bytes"));
    }
    let text = std::str::from_utf8(content)
        .map_err(|e| format!("session file is not valid UTF-8: {e}"))?;
    Ok(parse_desktop_session(id, text, kind, source))
}

/// Whether a session file explicitly hides or restricts
/// itself (`Hidden`/`NoDisplay` non-false, or any
/// `OnlyShowIn`/`NotShowIn`, in `[Desktop Entry]`).
/// A trusted such file in a higher-priority directory
/// masks the same id in lower directories (XDG desktop-id
/// shadowing); without this, deleting/hiding/restricting a
/// session in /usr/local resurrects the /usr/share copy
/// (proof15 for the ShowIn restrictions).
#[cfg(test)]
fn desktop_session_is_hidden(content: &str) -> bool {
    if content.len() as u64 > MAX_DESKTOP_BYTES {
        return false;
    }
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut in_entry = false;
    for raw in content.lines() {
        // No overlong-line skip here (unlike the session
        // parser, which fails closed on them): padding a
        // `Hidden=true` line past the line cap must not make
        // the hide invisible to masking while the parser
        // rejects the file, or the lower-priority duplicate
        // resurrects. The whole file is already capped at
        // MAX_DESKTOP_BYTES, so trimming every line is
        // bounded; a padded section header trims the same way.
        // An overlong line merely mentioning a hide key
        // in-entry also masks (proof171), rather than
        // resurrecting a lower-priority copy.
        if raw.chars().count() > MAX_LINE_CHARS
            && in_entry
            && (raw.contains("NoDisplay") || raw.contains("Hidden"))
        {
            return true;
        }
        // Fail-closed masking recognises the group even under
        // Unicode padding the strict parser refuses.
        let line = raw.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            // A malformed bare hide/restrict declaration
            // still masks (proof16: bare `OnlyShowIn`/
            // `NotShowIn` too; main: `NoDisplay true` form),
            // rather than resurrecting the lower-priority
            // copy.
            let word = line.split_whitespace().next().unwrap_or("");
            if ["NoDisplay", "Hidden", "OnlyShowIn", "NotShowIn"]
                .iter()
                .any(|known| word.eq_ignore_ascii_case(known))
            {
                return true;
            }
            continue;
        };
        // Format/whitespace-spoofed hide keys mask too, and only
        // the exact ASCII-padded `false` is an explicit unhide.
        // OnlyShowIn/NotShowIn restrictions mask as well
        // (proof15): a restricted higher-priority session must
        // not resurrect the lower-priority copy.
        let cleaned: String = key
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace() && !crabby_auth::is_format_spoof(*c))
            .collect();
        let value = value
            .trim_end_matches('\r')
            .trim_matches(|c| c == ' ' || c == '\t');
        if ((cleaned.eq_ignore_ascii_case("NoDisplay") || cleaned.eq_ignore_ascii_case("Hidden"))
            && value != "false")
            || cleaned.eq_ignore_ascii_case("OnlyShowIn")
            || cleaned.eq_ignore_ascii_case("NotShowIn")
        {
            return true;
        }
    }
    false
}

/// Trust check for a session file. World-writable is never
/// trusted (anyone can choose the command run after someone
/// else logs in). In system session dirs the file must also
/// be root-owned and not group-writable: a user-owned or
/// group-writable file planted there is the same attack
/// with cleaner permissions. Outside system dirs (tests,
/// per-user dirs) group-writable by the owner's own group
/// (umask 002) is ordinary and allowed.
///
/// Unix only: `mode`/`uid` (and the `euid()` comparison
/// below) have no Windows equivalent, and every caller is
/// already `#[cfg(unix)]`, so the check does not exist on
/// other platforms rather than inventing a fake uid.
#[cfg(unix)]
fn session_file_trusted(dir: &Path, mode: u32, uid: u32) -> bool {
    if mode & 0o7002 != 0 {
        return false;
    }
    // Judged on the canonical/normalised dir, never the
    // spelling: `/tmp/../usr/share/...` and a symlink into
    // `/usr` are system dirs and get system rules.
    if is_system_path(dir) {
        return uid == 0 && mode & 0o020 == 0;
    }
    // Non-system dirs get owner trust too (login7): a
    // foreign-owned session file chooses the command run
    // after someone else logs in, wherever the directory
    // lives. Root or the greeter euid only; own-group
    // writable (umask 002/007) stays ordinary, world-
    // writable never does (checked above).
    uid == 0 || uid == euid()
}

/// Trust for a session directory itself. A system session
/// dir must be root-owned and not group/world-writable,
/// judged on its canonical path; a writable system dir lets
/// anyone plant the command run after someone else logs in,
/// whatever the file modes say. Non-system dirs (tests,
/// per-user) are accepted as spelled/canonicalised.
fn session_dir_trusted(spelled_dir: &Path, canonical_dir: &Path) -> bool {
    // Spelled OR canonical system scope: a system session
    // dir symlinked outside /usr keeps system rules, or the
    // link target's looser ownership chooses the command.
    let system = is_system_path(spelled_dir) || is_system_path(canonical_dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Non-system dirs: root/euid-owned, not world-
        // writable (login7), same reasoning as files. The
        // greeter must also be able to read/search the dir:
        // a mode the euid cannot use is not a scanned dir,
        // whatever the owner says.
        let usable = |mode: u32, uid: u32| {
            euid() == 0
                || if uid == euid() {
                    mode & 0o500 == 0o500
                } else {
                    mode & 0o005 == 0o005
                }
        };
        let dir_ok = std::fs::metadata(canonical_dir)
            .map(|m| {
                m.is_dir()
                    && usable(m.mode(), m.uid())
                    && if system {
                        m.uid() == 0 && m.mode() & 0o022 == 0
                    } else {
                        (m.uid() == 0 || m.uid() == euid()) && m.mode() & 0o002 == 0
                    }
            })
            .unwrap_or(false);
        if !dir_ok {
            return false;
        }
        // Ancestors of the canonical dir: a foreign-owned
        // or world-writable (non-sticky) ancestor lets
        // someone else rename the whole session dir between
        // the trust check and the listing, substituting
        // their files for the judged directory's.
        let mut ancestor = canonical_dir.parent();
        while let Some(dir) = ancestor {
            if dir.as_os_str().is_empty() {
                break;
            }
            let Ok(md) = std::fs::symlink_metadata(dir) else {
                return false;
            };
            if md.file_type().is_symlink() {
                if md.uid() != 0 && md.uid() != euid() {
                    return false;
                }
            } else if !md.is_dir()
                || (md.uid() != 0 && md.uid() != euid())
                || (md.mode() & 0o002 != 0 && md.mode() & 0o1000 == 0)
            {
                return false;
            }
            if dir == Path::new("/") {
                break;
            }
            ancestor = dir.parent();
        }
        true
    }
    #[cfg(not(unix))]
    {
        let _ = system;
        canonical_dir.is_dir()
    }
}

/// Standard XDG session directories, Wayland first.
pub fn session_dirs() -> Vec<(PathBuf, SessionKind)> {
    let mut dirs = Vec::new();
    for base in ["/usr/local/share", "/usr/share"] {
        dirs.push((
            PathBuf::from(base).join("wayland-sessions"),
            SessionKind::Wayland,
        ));
        dirs.push((PathBuf::from(base).join("xsessions"), SessionKind::X11));
    }
    dirs
}

/// Honest outcome of a session scan: work done, dirs
/// skipped, and whether any budget/cap cut the scan short
/// (a truncated scan must not present as the full list).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionDiscoveryStatus {
    pub dirs_scanned: usize,
    pub dirs_missing: usize,
    pub dirs_untrusted: usize,
    /// Dirs that exist but are not directories / unreadable.
    pub dirs_not_directory: usize,
    pub dirs_unreadable: usize,
    /// Dirs skipped because an earlier entry already named
    /// the same canonical directory (possibly under a
    /// different kind): one directory, one judgement.
    pub dirs_duplicate: usize,
    /// Directory entries the OS refused to yield.
    pub entries_unreadable: usize,
    /// Session files refused for trust, size, or read errors.
    pub files_untrusted: usize,
    pub files_unreadable: usize,
    /// Trusted, readable files the parser refused (hidden,
    /// restricted, malformed, unstartable Exec, ...).
    pub files_parse_rejected: usize,
    /// Sessions withheld because another session of the
    /// same kind carries the identical display name: the
    /// greeter would offer two indistinguishable targets.
    pub sessions_ambiguous: usize,
    /// Directory entries examined, across all dirs.
    pub entries_scanned: usize,
    /// `.desktop` candidates found (non-desktop entries do
    /// not consume the candidate/attempt budget).
    pub candidates: usize,
    pub parse_attempts: usize,
    /// Sessions dropped because their Exec program does not
    /// resolve to a present, trusted executable.
    pub exec_rejected: usize,
    /// A global budget or the session cap stopped the scan.
    pub truncated: bool,
}

/// Discover sessions from the given directories (injectable for
/// tests). Duplicate ids keep the first occurrence (so
/// `/usr/local/share` wins over `/usr/share`). Sorted by name.
/// A session is listed only if its Exec program resolves to a
/// present, trusted executable (see `exec_program_trusted`).
pub fn discover_sessions_in(dirs: &[(PathBuf, SessionKind)]) -> Vec<DesktopSession> {
    discover_sessions_in_with_status(dirs).0
}

/// [`discover_sessions_in`] plus a structured scan status.
pub fn discover_sessions_in_with_status(
    dirs: &[(PathBuf, SessionKind)],
) -> (Vec<DesktopSession>, SessionDiscoveryStatus) {
    discover_sessions_capped(
        dirs,
        MAX_SESSION_ENTRIES_SCANNED,
        // Parse attempts cover the whole scanned entry
        // budget: a smaller attempt cap let sorted junk
        // .desktop files crowd out the real session
        // (proof19, extending proof18). Both budgets are
        // global across dirs, not per-dir.
        MAX_SESSION_ENTRIES_SCANNED,
    )
}

fn discover_sessions_capped(
    dirs: &[(PathBuf, SessionKind)],
    max_scanned: usize,
    max_paths: usize,
) -> (Vec<DesktopSession>, SessionDiscoveryStatus) {
    let (sessions, status, _existing) =
        discover_sessions_capped_with_existing(dirs, max_scanned, max_paths);
    (sessions, status)
}

/// As [`discover_sessions_capped`], plus the spelled names
/// of directories that existed during the scan, so the
/// label is built from what the scan actually saw instead
/// of re-probing the filesystem afterwards (a dir created
/// or deleted after the scan must not rewrite its label).
fn discover_sessions_capped_with_existing(
    dirs: &[(PathBuf, SessionKind)],
    max_scanned: usize,
    max_paths: usize,
) -> (Vec<DesktopSession>, SessionDiscoveryStatus, Vec<String>) {
    let mut sessions: Vec<DesktopSession> = Vec::new();
    let mut seen_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // Case-folded ids: `Foo.desktop` and `foo.desktop` are
    // one file on a case-insensitive filesystem and two
    // indistinguishable ids on a case-sensitive one.
    let mut seen_id_keys: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut seen_dirs: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    let mut existing: Vec<String> = Vec::new();
    let mut status = SessionDiscoveryStatus::default();
    // Global budgets across all dirs: per-dir budgets let N
    // planted dirs multiply the work (and the stall) by N.
    let mut scanned_budget = max_scanned;
    let mut attempt_budget = max_paths;
    // Aggregate byte budget: 4096 attempts x 64 KiB is
    // 256 MiB of parsing; cap total session-file bytes and
    // directory count too, honestly truncated.
    let mut byte_budget: u64 = 4 * 1024 * 1024;
    let mut dir_budget = 64usize;
    // Program-trust caches: repeated TryExec/Exec names
    // must not each re-probe the filesystem, and distinct
    // probes are budgeted across both — thousands of
    // planted files naming distinct programs must not
    // stall the greeter stat-ing ancestors.
    let mut exec_cache: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    let mut tryexec_cache: std::collections::HashMap<String, bool> =
        std::collections::HashMap::new();
    let mut probe_budget = 512usize;
    let mut probe_exhausted = false;
    'dirs: for (dir, kind) in dirs {
        if dir_budget == 0 {
            status.truncated = true;
            break;
        }
        dir_budget -= 1;
        if sessions.len() >= MAX_SESSIONS {
            status.truncated = true;
            break;
        }
        if dir.as_os_str().len() > 4096 {
            // A caller-supplied path of unbounded length
            // must not be copied into labels/canonicalised
            // at unbounded cost.
            status.dirs_unreadable += 1;
            continue;
        }
        // Canonicalise before any trust decision: the dir
        // judged, listed, and named as source is the real
        // dir, however it was spelled or linked to.
        let canonical_dir = match std::fs::canonicalize(dir) {
            Ok(d) => d,
            Err(e) => {
                // Only NotFound is missing (login5): a
                // permission/loop dir exists but is unusable
                // and must not feed the "no directories" label.
                if e.kind() == std::io::ErrorKind::NotFound {
                    status.dirs_missing += 1;
                } else {
                    status.dirs_unreadable += 1;
                    existing.push(safe_path_label(dir));
                }
                continue;
            }
        };
        let existing_label = safe_path_label(dir);
        if !existing.contains(&existing_label) {
            existing.push(existing_label);
        }
        if !canonical_dir.is_dir() {
            status.dirs_not_directory += 1;
            continue;
        }
        if !seen_dirs.insert(canonical_dir.clone()) {
            status.dirs_duplicate += 1;
            continue;
        }
        if !session_dir_trusted(dir, &canonical_dir) {
            status.dirs_untrusted += 1;
            continue;
        }
        // System scope judged once per dir, not per file:
        // re-canonicalising per file multiplied the work
        // and widened the swap window between files.
        let system_scope = is_system_path(dir) || is_system_path(&canonical_dir);
        #[cfg(unix)]
        let dir_snapshot = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&canonical_dir)
                .map(|m| (m.dev(), m.ino(), m.mode(), m.uid()))
                .ok()
        };
        let Ok(entries) = std::fs::read_dir(&canonical_dir) else {
            status.dirs_unreadable += 1;
            continue;
        };
        status.dirs_scanned += 1;
        // Scan the bounded entry stream collecting only
        // .desktop candidates, sort, then parse in sorted
        // order until enough *valid* sessions (proof18):
        // capping paths in readdir order let junk files
        // crowd out every real session. Non-.desktop entries
        // consume scanned-entry budget (the work of looking)
        // but never candidate/attempt budget.
        let mut paths: Vec<PathBuf> = Vec::new();
        for entry in entries {
            if scanned_budget == 0 {
                status.truncated = true;
                break;
            }
            scanned_budget -= 1;
            status.entries_scanned += 1;
            let Ok(entry) = entry else {
                status.entries_unreadable += 1;
                continue;
            };
            let path = entry.path();
            if path.extension().map(|e| e == "desktop").unwrap_or(false) {
                status.candidates += 1;
                paths.push(path);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // The directory listed must still be the
            // directory judged: a swap during listing
            // substitutes another dir's files. Stop the
            // whole scan — unvisited files here mask
            // lower-priority duplicates.
            let now = std::fs::metadata(&canonical_dir)
                .map(|m| (m.dev(), m.ino(), m.mode(), m.uid()))
                .ok();
            if now != dir_snapshot {
                status.dirs_untrusted += 1;
                status.truncated = true;
                break 'dirs;
            }
        }
        paths.sort();
        for path in paths {
            if sessions.len() >= MAX_SESSIONS || attempt_budget == 0 {
                status.truncated = true;
                break;
            }
            attempt_budget -= 1;
            status.parse_attempts += 1;
            let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
                status.files_untrusted += 1;
                continue;
            };
            if seen_ids.contains(id) {
                continue;
            }
            // Any higher-priority entry claims its id (XDG
            // masking) before any further check: a symlink
            // to /dev/null, an untrusted or invalid file, or
            // a file deleted between listing and stat must
            // not resurrect the lower-priority session it
            // masks.
            seen_ids.insert(id.to_string());
            let mut id_key = id.to_ascii_lowercase();
            if seen_id_keys.contains(&id_key) {
                // Case-folded duplicate claim copy wiped,
                // not dropped intact.
                wipe_string(&mut id_key);
                status.files_untrusted += 1;
                continue;
            }
            seen_id_keys.insert(id_key);
            // Regular files only, no symlinks, bounded size: a
            // planted link or huge file in a session directory
            // must not redirect or exhaust the greeter.
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                status.files_unreadable += 1;
                continue;
            };
            if !meta.is_file() {
                status.files_untrusted += 1;
                continue;
            }
            let trust_dir: &Path = if system_scope {
                Path::new("/usr")
            } else {
                &canonical_dir
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() != 1 || !session_file_trusted(trust_dir, meta.mode(), meta.uid()) {
                    status.files_untrusted += 1;
                    continue;
                }
            }
            // A trusted regular file claims its id even when
            // oversize/unreadable: padding a Hidden=true file
            // past the cap must not resurrect the
            // lower-priority duplicate it masks.
            if meta.len() > MAX_DESKTOP_BYTES {
                status.files_unreadable += 1;
                continue;
            }
            if meta.len() > byte_budget {
                // Whole scan stops (login5): continuing in
                // lower-priority dirs resurrects sessions the
                // unvisited higher-priority files mask.
                status.truncated = true;
                break 'dirs;
            }
            // The source named in the model must be the
            // exact path, not a lossy rendering of a
            // non-UTF-8 one.
            let Some(source) = path.to_str() else {
                status.files_untrusted += 1;
                continue;
            };
            #[cfg(unix)]
            let expected = {
                use std::os::unix::fs::MetadataExt;
                Some((meta.dev(), meta.ino()))
            };
            #[cfg(not(unix))]
            let expected = None;
            let Ok(mut content) = read_session_bounded(&path, trust_dir, expected) else {
                status.files_unreadable += 1;
                continue;
            };
            // Charge actual bytes read, not the pre-read
            // stat (login5): a file growing between stat and
            // read under-charged the aggregate budget.
            if content.len() as u64 > byte_budget {
                wipe_string(&mut content);
                status.truncated = true;
                break 'dirs;
            }
            byte_budget -= content.len() as u64;
            let parsed =
                parse_desktop_session_inner(id, &content, *kind, source, &mut |value: &str| {
                    match tryexec_cache.get(value) {
                        Some(&present) => present,
                        None if probe_budget == 0 => {
                            probe_exhausted = true;
                            false
                        }
                        None => {
                            probe_budget -= 1;
                            let present = tryexec_present(value);
                            tryexec_cache.insert(value.to_string(), present);
                            present
                        }
                    }
                });
            // Session file text (Exec arguments included)
            // is wiped once parsed, not dropped intact.
            wipe_string(&mut content);
            drop(content);
            if probe_exhausted {
                // Unprobed higher-priority files mask
                // lower-priority duplicates: stop whole.
                // The parsed session is discarded here:
                // wipe its Exec text, don't drop it intact.
                if let Some(mut session) = parsed {
                    wipe_desktop_session(&mut session);
                }
                status.truncated = true;
                break 'dirs;
            }
            match parsed {
                Some(mut session) => {
                    // Exec must resolve to a present, trusted
                    // program, as greetd launch would require;
                    // a missing/writable/setuid program is a
                    // false-ready sign-in target.
                    let trusted = match exec_cache.get(&session.exec) {
                        Some(&trusted) => trusted,
                        None if probe_budget == 0 => {
                            status.truncated = true;
                            wipe_desktop_session(&mut session);
                            break 'dirs;
                        }
                        None => {
                            probe_budget -= 1;
                            let trusted = exec_program_trusted(&session.exec);
                            exec_cache.insert(session.exec.clone(), trusted);
                            trusted
                        }
                    };
                    if trusted {
                        sessions.push(session);
                    } else {
                        status.exec_rejected += 1;
                        wipe_desktop_session(&mut session);
                    }
                }
                None => {
                    status.files_parse_rejected += 1;
                }
            }
            // Invalid/hidden files already claimed the id
            // above; they mask lower-priority duplicates.
        }
    }
    // Two sessions of the same kind with the identical
    // display name are indistinguishable sign-in targets:
    // withhold both rather than let the user pick between
    // identical labels with different commands behind
    // them. Same name across kinds (Wayland/X11) stays —
    // the kind label distinguishes those.
    let kind_key = |kind: SessionKind| match kind {
        SessionKind::Wayland => 0u8,
        SessionKind::X11 => 1,
        SessionKind::Sample => 2,
    };
    // Manual counts (<= MAX_SESSIONS rows): a map entry
    // call would drop the duplicate lowercase-name key
    // copy intact; here every copy is wiped.
    let mut name_counts: Vec<((String, u8), usize)> = Vec::new();
    for session in &sessions {
        let mut key = (session.name.to_lowercase(), kind_key(session.kind));
        match name_counts.iter_mut().find(|(k, _)| *k == key) {
            Some((_, count)) => {
                *count += 1;
                wipe_string(&mut key.0);
            }
            None => name_counts.push((key, 1)),
        }
    }
    let mut kept: Vec<DesktopSession> = Vec::with_capacity(sessions.len());
    for mut session in sessions {
        let mut key = (session.name.to_lowercase(), kind_key(session.kind));
        let ambiguous = name_counts
            .iter()
            .find(|(k, _)| *k == key)
            .is_some_and(|(_, count)| *count > 1);
        wipe_string(&mut key.0);
        if ambiguous {
            status.sessions_ambiguous += 1;
            wipe_desktop_session(&mut session);
        } else {
            kept.push(session);
        }
    }
    let sessions = kept;
    for (mut name, _) in name_counts {
        wipe_string(&mut name.0);
    }
    // Decorated sort with wiped keys: `sort_by_cached_key`
    // dropped its lowercase-name/id key copies intact.
    let mut decorated: Vec<((String, String), DesktopSession)> = sessions
        .into_iter()
        .map(|session| ((session.name.to_lowercase(), session.id.clone()), session))
        .collect();
    decorated.sort_by(|a, b| a.0.cmp(&b.0));
    let mut sessions: Vec<DesktopSession> = Vec::with_capacity(decorated.len());
    for (mut key, session) in decorated {
        wipe_string(&mut key.0);
        wipe_string(&mut key.1);
        sessions.push(session);
    }
    // Probe caches duplicate Exec/TryExec text; claim sets
    // duplicate every id seen. Wipe, don't drop intact.
    for (mut key, _) in exec_cache.into_iter().chain(tryexec_cache) {
        wipe_string(&mut key);
    }
    for mut id in seen_ids.into_iter().chain(seen_id_keys) {
        wipe_string(&mut id);
    }
    (sessions, status, existing)
}

/// Real discovery over the standard dirs, with a source label.
pub fn discover_sessions() -> (Vec<DesktopSession>, String) {
    let (sessions, label, _status) = discover_sessions_with_status();
    (sessions, label)
}

/// [`discover_sessions`] plus the structured scan status; the
/// label also names truncation/untrusted dirs when they occur.
pub fn discover_sessions_with_status() -> (Vec<DesktopSession>, String, SessionDiscoveryStatus) {
    let dirs = session_dirs();
    // Existing dirs are what the scan saw, not a re-probe
    // after it: the label must describe this scan.
    let (sessions, status, mut existing) = discover_sessions_capped_with_existing(
        &dirs,
        MAX_SESSION_ENTRIES_SCANNED,
        MAX_SESSION_ENTRIES_SCANNED,
    );
    let mut label = if existing.is_empty()
        && status.dirs_unreadable == 0
        && status.dirs_not_directory == 0
        && status.dirs_untrusted == 0
    {
        "no wayland-sessions/xsessions directories found".to_string()
    } else if existing.is_empty() {
        format!(
            "session directories present but unusable: {} session(s)",
            sessions.len()
        )
    } else {
        let mut joined = existing.join(", ");
        let label = format!("{}: {} session(s)", joined, sessions.len());
        wipe_string(&mut joined);
        label
    };
    // Dir labels are redacted already; wipe the copies
    // rather than dropping them intact.
    for dir_label in &mut existing {
        wipe_string(dir_label);
    }
    if status.truncated {
        label.push_str(" (scan truncated at budget)");
    }
    if status.dirs_untrusted > 0 {
        label.push_str(&format!(
            " ({} untrusted session dir(s) skipped)",
            status.dirs_untrusted
        ));
    }
    if status.files_untrusted > 0 || status.files_unreadable > 0 {
        label.push_str(&format!(
            " ({} session file(s) untrusted/unreadable)",
            status.files_untrusted + status.files_unreadable
        ));
    }
    if status.exec_rejected > 0 {
        label.push_str(&format!(
            " ({} dropped: Exec program missing/untrusted)",
            status.exec_rejected
        ));
    }
    if status.dirs_unreadable > 0 || status.dirs_not_directory > 0 {
        label.push_str(&format!(
            " ({} session dir(s) unreadable/not a directory)",
            status.dirs_unreadable + status.dirs_not_directory
        ));
    }
    if status.sessions_ambiguous > 0 {
        label.push_str(&format!(
            " ({} withheld: identical session name)",
            status.sessions_ambiguous
        ));
    }
    (sessions, label, status)
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_oversize_hidden_session_still_masks_duplicate() {
        let base = std::env::temp_dir().join(format!("crabby-login-mask8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let high = base.join("high");
        let low = base.join("low");
        std::fs::create_dir_all(&high).unwrap();
        std::fs::create_dir_all(&low).unwrap();
        let mut hidden =
            String::from("[Desktop Entry]\nType=Application\nName=Foo\nExec=true\nHidden=true\n#");
        hidden.push_str(&"x".repeat((MAX_DESKTOP_BYTES as usize) + 10));
        std::fs::write(high.join("foo.desktop"), hidden).unwrap();
        std::fs::write(
            low.join("foo.desktop"),
            "[Desktop Entry]\nType=Application\nName=Foo\nExec=true\n",
        )
        .unwrap();
        let sessions =
            discover_sessions_in(&[(high, SessionKind::Wayland), (low, SessionKind::Wayland)]);
        assert!(sessions.is_empty(), "{sessions:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
    use super::*;

    const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
roshan:x:1000:1000:Roshan Kumar Singh,,,:/home/roshan:/bin/bash
family:x:1001:1001:Family:/home/family:/usr/bin/fish
svc:x:1002:1002:Service:/srv/svc:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
noname:x:1003:1003::/home/noname:/bin/zsh
broken line without fields
roshan:x:1000:1000:Duplicate:/home/roshan:/bin/bash
";

    #[test]
    fn passwd_filtering_keeps_only_login_users() {
        let users = parse_passwd(PASSWD);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(names, ["roshan", "family", "noname"]);
        assert_eq!(users[0].display_name, "Roshan Kumar Singh");
        assert_eq!(users[0].initials(), "RK");
        assert_eq!(users[2].display_name, "noname", "empty GECOS falls back");
        assert!(users.iter().all(|u| !u.sample));
        // Home paths are not retained anywhere in the model.
        assert!(!format!("{users:?}").contains("/home/"));
    }

    #[test]
    fn non_x_passwd_field_refused() {
        let users = parse_passwd("alice:legacy-not-x:1000:1000:Alice:/home/alice:/bin/bash\n");
        assert!(users.is_empty());
    }

    #[test]
    fn desktop_session_parsing_and_hiding() {
        let ok = "[Desktop Entry]\nType=Application\nName=Crabby Shell\nComment=Wayland session\nExec=crabby-shell\nDesktopNames=Crabby\n";
        let s = parse_desktop_session(
            "crabby-shell",
            ok,
            SessionKind::Wayland,
            "/x/crabby-shell.desktop",
        )
        .unwrap();
        assert_eq!(s.name, "Crabby Shell");
        assert_eq!(s.exec, "crabby-shell");
        assert_eq!(s.kind, SessionKind::Wayland);

        let hidden = "[Desktop Entry]\nType=Application\nName=Hidden\nExec=x\nNoDisplay=true\n";
        assert!(parse_desktop_session("h", hidden, SessionKind::X11, "/x").is_none());
        let no_name = "[Desktop Entry]\nExec=x\n";
        assert!(parse_desktop_session("n", no_name, SessionKind::X11, "/x").is_none());
        let wrong_type = "[Desktop Entry]\nName=Link\nType=Link\nExec=x\n";
        assert!(parse_desktop_session("l", wrong_type, SessionKind::X11, "/x").is_none());
        // Keys outside [Desktop Entry] are ignored.
        let other_group = "[Desktop Action foo]\nName=Nope\n[Desktop Entry]\nType=Application\nName=Real\nExec=real-session\n";
        assert_eq!(
            parse_desktop_session("r", other_group, SessionKind::X11, "/x")
                .unwrap()
                .name,
            "Real"
        );
    }

    #[test]
    fn session_discovery_dedupes_and_sorts() {
        let base = std::env::temp_dir().join(format!("crabby-login-test-{}", std::process::id()));
        let way = base.join("wayland-sessions");
        let x = base.join("xsessions");
        std::fs::create_dir_all(&way).unwrap();
        std::fs::create_dir_all(&x).unwrap();
        std::fs::write(
            way.join("crabby.desktop"),
            "[Desktop Entry]\nType=Application\nName=Crabby Shell\nExec=true\n",
        )
        .unwrap();
        std::fs::write(
            x.join("crabby.desktop"),
            "[Desktop Entry]\nType=Application\nName=Crabby X11 dup\nExec=true\n",
        )
        .unwrap();
        std::fs::write(
            x.join("openbox.desktop"),
            "[Desktop Entry]\nType=Application\nName=Openbox\nExec=true\n",
        )
        .unwrap();
        std::fs::write(x.join("notes.txt"), "Name=Not a session").unwrap();
        let sessions = discover_sessions_in(&[(way, SessionKind::Wayland), (x, SessionKind::X11)]);
        let names: Vec<&str> = sessions.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            ["Crabby Shell", "Openbox"],
            "first dir wins on duplicate id"
        );
        assert_eq!(sessions[1].kind, SessionKind::X11);
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    #[test]
    fn passwd_rejects_hostile_rows() {
        let content = "\
good:x:1000:1000:Good User:/home/good:/bin/bash
bad name:x:1001:1001:Bad:/home/bad:/bin/bash
-evil:x:1002:1002:Evil:/home/evil:/bin/bash
args:x:1003:1003:Args:/home/args:/bin/bash -c id
trick:x:1004:1004:Trick:/home/trick:/bin/false/evil
extra:x:1005:1005:Extra:field:/home/extra:/bin/bash
spoof:x:1006:1006:Evil\u{202e}Name:/home/spoof:/bin/zsh
dotshell:x:1007:1007:Dot:/home/dot:/bin/...
dashshell:x:1008:1008:Dash:/home/dash:/bin/-
traildot.:x:1009:1009:Trail:/home/trail:/bin/bash
";
        let users = parse_passwd(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(names, ["good", "spoof"]);
        assert_eq!(users[1].display_name, "EvilName", "bidi override stripped");
    }

    #[test]
    fn desktop_session_first_wins_and_fail_safe_hiding() {
        // Duplicate singletons refuse (proof14).
        // Differing duplicate recognized keys are a splice
        // (proof171), not first-wins identity.
        let dup =
            "[Desktop Entry]\nType=Application\nName=Real\nName=Spoofed\nExec=real\nExec=evil\n";
        assert!(parse_desktop_session("real", dup, SessionKind::Wayland, "/x").is_none());
        for hidden in ["true", "True", "1", "yes", "garbage"] {
            let text = format!("[Desktop Entry]\nType=Application\nName=X\nHidden={hidden}\n");
            assert!(
                parse_desktop_session("x", &text, SessionKind::X11, "/x").is_none(),
                "Hidden={hidden} must hide"
            );
        }
        let shown = "[Desktop Entry]\nType=Application\nName=X\nHidden=false\nNoDisplay=false\nExec=x-session\n";
        assert!(parse_desktop_session("x", shown, SessionKind::X11, "/x").is_some());
        // Hostile ids and control-laden exec are refused.
        assert!(parse_desktop_session("../x", shown, SessionKind::X11, "/x").is_none());
        assert!(parse_desktop_session(".hidden", shown, SessionKind::X11, "/x").is_none());
        assert!(parse_desktop_session("-x", shown, SessionKind::X11, "/x").is_none());
        let ctrl = "[Desktop Entry]\nType=Application\nName=X\nExec=run\u{1b}[31m\n";
        assert!(parse_desktop_session("x", ctrl, SessionKind::X11, "/x").is_none());
        // Bidi-spoofed names are sanitised.
        let spoof = "[Desktop Entry]\nType=Application\nName=Evil\u{202e}Shell\nExec=x\n";
        assert_eq!(
            parse_desktop_session("x", spoof, SessionKind::X11, "/x")
                .unwrap()
                .name,
            "EvilShell"
        );
    }

    #[test]
    fn session_listing_is_bounded_during_iteration() {
        let base =
            std::env::temp_dir().join(format!("crabby-login-listbounds-{}", std::process::id()));
        let dir = base.join("wayland-sessions");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..20 {
            std::fs::write(
                dir.join(format!("s{i:02}.desktop")),
                format!("[Desktop Entry]\nType=Application\nName=S{i:02}\nExec=true\n"),
            )
            .unwrap();
        }
        // Path cap honoured even though 20 valid sessions exist.
        let capped = discover_sessions_capped(&[(dir.clone(), SessionKind::Wayland)], 4096, 3).0;
        assert_eq!(capped.len(), 3);
        // Scanned cap honoured: scanning 2 entries yields at
        // most 2 sessions however many files exist.
        let scanned = discover_sessions_capped(&[(dir.clone(), SessionKind::Wayland)], 2, 256).0;
        assert!(scanned.len() <= 2);
        // Public entry point still finds all 20.
        assert_eq!(
            discover_sessions_in(&[(dir, SessionKind::Wayland)]).len(),
            20
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn desktop_exec_duplicate_and_oversize_are_strict() {
        // An empty first Exec still wins: a later duplicate
        // must not supply the command the file first omitted.
        let dup = "[Desktop Entry]\nType=Application\nName=X\nExec=\nExec=evil\n";
        assert!(
            parse_desktop_session("x", dup, SessionKind::Wayland, "/x").is_none(),
            "empty first Exec is not a startable session"
        );
        // An oversize Exec is refused whole, never truncated
        // into a different command.
        let huge = format!(
            "[Desktop Entry]\nType=Application\nName=X\nExec={}\n",
            "x".repeat(600)
        );
        assert!(parse_desktop_session("x", &huge, SessionKind::Wayland, "/x").is_none());
        // Parsers bound their input even when called directly
        // with hostile text, not only via the bounded reader.
        let big_passwd = "good:x:1000:1000:Good:/home/good:/bin/bash\n".repeat(30_000);
        assert!(
            parse_passwd(&big_passwd).is_empty(),
            "oversize passwd refused"
        );
        let big_desktop = format!(
            "[Desktop Entry]\nType=Application\nName=X\nExec=x\n{}",
            "#".repeat(70_000)
        );
        assert!(parse_desktop_session("x", &big_desktop, SessionKind::Wayland, "/x").is_none());
    }

    #[test]
    fn read_bounded_refuses_oversize_instead_of_truncating() {
        let base =
            std::env::temp_dir().join(format!("crabby-login-readbounds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("big.txt");
        std::fs::write(&path, "x".repeat(2048)).unwrap();
        assert!(read_bounded(&path, 1024).is_err(), "oversize is an error");
        assert_eq!(read_bounded(&path, 2048).unwrap().len(), 2048);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn session_discovery_skips_symlinks_and_huge_files() {
        let base =
            std::env::temp_dir().join(format!("crabby-login-hostile-{}", std::process::id()));
        let dir = base.join("wayland-sessions");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("real.desktop"),
            "[Desktop Entry]\nType=Application\nName=Real\nExec=true\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(dir.join("real.desktop"), dir.join("link.desktop")).unwrap();
        let huge = format!(
            "[Desktop Entry]\nType=Application\nName=Huge\nExec={}\n",
            "x".repeat(70_000)
        );
        std::fs::write(dir.join("huge.desktop"), huge).unwrap();
        let sessions = discover_sessions_in(&[(dir, SessionKind::Wayland)]);
        let names: Vec<&str> = sessions.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Real"]);
        // A fifo readout path refuses, never blocks discovery.
        let fifo = base.join("passwd-fifo");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        assert!(read_bounded(&fifo, MAX_PASSWD_BYTES).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn proof5_session_without_exec_and_writable_session_file_refused() {
        assert!(
            parse_desktop_session(
                "x",
                "[Desktop Entry]\nType=Application\nName=X\n",
                SessionKind::Wayland,
                "/x"
            )
            .is_none(),
            "session with no Exec is not startable"
        );
        assert!(parse_desktop_session(
            "x",
            "[Desktop Entry]\nType=Application\nName=X\nExec=\n",
            SessionKind::Wayland,
            "/x"
        )
        .is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let base =
                std::env::temp_dir().join(format!("crabby-login-proof5-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(&base).unwrap();
            let path = base.join("evil.desktop");
            std::fs::write(
                &path,
                "[Desktop Entry]\nType=Application\nName=Evil\nExec=true\n",
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
            let sessions = discover_sessions_in(&[(base.clone(), SessionKind::Wayland)]);
            assert!(sessions.is_empty(), "world-writable session file refused");
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn proof5_passwd_rejects_duplicate_uid_and_noncanonical_fields() {
        let content = "\
alice:x:1000:1000:Alice:/home/alice:/bin/bash
mallory:x:1000:1000:Mallory:/home/mallory:/bin/bash
 spaced :x:1001:1001:Spaced:/home/spaced:/bin/bash
plus:x:+1002:1002:Plus:/home/plus:/bin/bash
leadzero:x:01003:1003:Lead:/home/lead:/bin/bash
";
        let users = parse_passwd(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert!(
            names.is_empty(),
            "differing duplicate uid poisons both (proof171): {names:?}"
        );
    }
}

#[cfg(test)]
mod proof37_tests {
    use super::*;
    #[test]
    fn proof37_passwd_gid_home_and_no_trim() {
        let content = "\
good:x:1000:1000:Good:/home/good:/bin/bash
badgid:x:1001:banana:Bad:/home/bad:/bin/bash
leadgid:x:1002:01002:Lead:/home/lead:/bin/bash
relhome:x:1003:1003:Rel:relative/home:/bin/bash
emptyhome:x:1004:1004:Empty::/bin/bash
 leadspace:x:1005:1005:Lead:/home/lead:/bin/bash
trailspace:x:1006:1006:Trail:/home/trail:/bin/bash \n";
        let users = parse_passwd(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(names, ["good"]);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    #[cfg(unix)]
    fn session_file_trust_scopes_group_writable_and_owner() {
        // System dirs: root-owned, not group/world-writable.
        assert!(session_file_trusted(
            Path::new("/usr/share/wayland-sessions"),
            0o644,
            0
        ));
        assert!(!session_file_trusted(
            Path::new("/usr/share/wayland-sessions"),
            0o664,
            0
        ));
        assert!(!session_file_trusted(
            Path::new("/usr/share/wayland-sessions"),
            0o644,
            1000
        ));
        assert!(!session_file_trusted(Path::new("/etc/xsessions"), 0o666, 0));
        // Per-user/test dirs: own-group writable (umask 002)
        // is ordinary; world-writable never is. Foreign-
        // owned is refused wherever the dir lives (login7).
        assert!(session_file_trusted(
            Path::new("/tmp/sessions"),
            0o664,
            euid()
        ));
        assert!(!session_file_trusted(
            Path::new("/tmp/sessions"),
            0o644,
            euid().wrapping_add(4242)
        ));
        assert!(!session_file_trusted(
            Path::new("/tmp/sessions"),
            0o666,
            1000
        ));
    }
    #[test]
    #[cfg(unix)]
    fn world_writable_session_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-login-p3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("evil.desktop");
        std::fs::write(
            &path,
            "[Desktop Entry]\nType=Application\nName=Evil\nExec=true\n",
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let sessions = discover_sessions_in(&[(dir.clone(), SessionKind::Wayland)]);
        assert!(
            sessions.is_empty(),
            "world-writable session must be refused"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let sessions = discover_sessions_in(&[(dir, SessionKind::Wayland)]);
        assert_eq!(sessions.len(), 1);
    }
}

#[cfg(test)]
mod proof3_overlong_tests {
    use super::*;
    #[test]
    fn padded_hide_line_fails_closed() {
        let pad = " ".repeat(5000);
        let text = format!(
            "[Desktop Entry]\nType=Application\nName=X\nExec=x-session\nNoDisplay=true{pad}\n"
        );
        assert!(parse_desktop_session("x", &text, SessionKind::Wayland, "test").is_none());
        let text = format!("[Desktop Entry]\nType=Application\nName=X\nExec={pad}\nExec=evil\n");
        assert!(parse_desktop_session("x", &text, SessionKind::Wayland, "test").is_none());
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn passwd_canonical_identity_gid_and_shells() {
        let content = "\x20alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
bob:x:1001:garbage:Bob:/home/bob:/bin/bash\n\
carol:x:1002:1002:Carol:/home/carol:/usr/bin/git-shell\n\
dave:x:1003:1003:Dave:/home/dave:/bin/true\n\
erin:x:1004:01004:Erin:/home/erin:/bin/bash\n\
frank:x:1005:1005:Frank:/home/frank:/bin/bash \n\
gina:x:1006:1006:Gina:/home/gina:/bin/bash\n";
        let users = parse_passwd(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(names, ["gina"]);
    }

    #[test]
    fn passwd_cap_applies_after_sorting() {
        // 512 high-uid filler rows must not crowd out a
        // later low-uid legitimate user.
        let mut content = String::new();
        for i in 0..512u32 {
            content.push_str(&format!(
                "filler{i}:x:{}:{}:F:/home/f:/bin/bash\n",
                2000 + i,
                2000 + i
            ));
        }
        content.push_str("alice:x:1000:1000:Alice:/home/alice:/bin/bash\n");
        let users = parse_passwd(&content);
        assert_eq!(users.len(), MAX_PASSWD_USERS);
        assert_eq!(users[0].username, "alice");
    }

    #[test]
    fn hidden_higher_priority_session_masks_lower_duplicate() {
        let base = std::env::temp_dir().join(format!("crabby-login-proof4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let hi = base.join("hi");
        let lo = base.join("lo");
        std::fs::create_dir_all(&hi).unwrap();
        std::fs::create_dir_all(&lo).unwrap();
        std::fs::write(
            hi.join("crabby.desktop"),
            "[Desktop Entry]\nType=Application\nName=Crabby\nExec=true\nHidden=true\n",
        )
        .unwrap();
        std::fs::write(
            lo.join("crabby.desktop"),
            "[Desktop Entry]\nType=Application\nName=Crabby\nExec=true\n",
        )
        .unwrap();
        let sessions =
            discover_sessions_in(&[(hi, SessionKind::Wayland), (lo, SessionKind::Wayland)]);
        assert!(sessions.is_empty(), "hidden entry masks the duplicate");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_padded_hidden_line_still_masks_lower_duplicate() {
        let base = std::env::temp_dir().join(format!("crabby-login-proof5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let hi = base.join("hi");
        let lo = base.join("lo");
        std::fs::create_dir_all(&hi).unwrap();
        std::fs::create_dir_all(&lo).unwrap();
        let pad = " ".repeat(5000);
        std::fs::write(
            hi.join("crabby.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Crabby\nExec=true\nHidden=true{pad}\n"
            ),
        )
        .unwrap();
        std::fs::write(
            lo.join("crabby.desktop"),
            "[Desktop Entry]\nType=Application\nName=Crabby\nExec=true\n",
        )
        .unwrap();
        let sessions =
            discover_sessions_in(&[(hi, SessionKind::Wayland), (lo, SessionKind::Wayland)]);
        assert!(sessions.is_empty(), "padded Hidden must mask: {sessions:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    #[test]
    fn proof7_filtered_first_passwd_row_shadows_later_identity() {
        // NSS resolves the FIRST alice (nologin); the greeter must
        // not offer the second row's shell/uid as that identity.
        let content = "alice:x:1000:1000:Alice:/home/alice:/usr/sbin/nologin\n\
                       alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
                       bob:x:1001:1001:Bob:/home/bob:/bin/bash\n\
                       mallory:x:1001:1001:M:/home/m:/bin/bash\n\
                       carol:x:1002:1002:Carol:/home/carol:/usr/sbin/nologin\n\
                       dave:x:1002:1002:Dave:/home/dave:/bin/bash\n";
        let users = parse_passwd(content);
        assert!(users.iter().all(|u| u.username != "alice"), "{users:?}");
        // Union chief-call: bob/mallory are two differing valid
        // rows sharing uid 1001, so main's duplicate poisoning
        // (proof171) removes BOTH -- stricter than proof7's
        // first-valid-row-wins pin, which this updates.
        assert!(users.is_empty(), "{users:?}");
        assert!(
            users.iter().all(|u| u.username != "dave"),
            "uid shadowed by filtered row: {users:?}"
        );
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_desktop_session_requires_type_and_showin() {
        let ok = "[Desktop Entry]\nType=Application\nName=Plasma\nExec=startplasma\n";
        assert!(parse_desktop_session("plasma", ok, SessionKind::Wayland, "test").is_some());
        let no_type = "[Desktop Entry]\nName=Plasma\nExec=startplasma\n";
        assert!(
            parse_desktop_session("plasma", no_type, SessionKind::Wayland, "test").is_none(),
            "missing Type listed as session"
        );
        let dup_type =
            "[Desktop Entry]\nType=Application\nType=Link\nName=Plasma\nExec=startplasma\n";
        assert!(parse_desktop_session("plasma", dup_type, SessionKind::Wayland, "test").is_none());
        let only =
            "[Desktop Entry]\nType=Application\nName=Plasma\nExec=startplasma\nOnlyShowIn=GNOME;\n";
        assert!(
            parse_desktop_session("plasma", only, SessionKind::Wayland, "test").is_none(),
            "OnlyShowIn ignored"
        );
        let not =
            "[Desktop Entry]\nType=Application\nName=Plasma\nExec=startplasma\nNotShowIn=KDE;\n";
        assert!(
            parse_desktop_session("plasma", not, SessionKind::Wayland, "test").is_none(),
            "NotShowIn ignored"
        );
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_session_tryexec_missing_not_listed() {
        // TryExec naming a binary that does not exist: the session
        // is not startable and must not be listed as ready.
        let text = "[Desktop Entry]\nType=Application\nName=Ghost\nExec=ghost-session\nTryExec=/nonexistent/crabby-proof13-ghost\n";
        assert!(
            parse_desktop_session("ghost", text, SessionKind::Wayland, "/x").is_none(),
            "session with missing TryExec listed as ready"
        );
    }

    #[test]
    fn proof13_passwd_env_and_loader_shells_not_login_users() {
        // env / the dynamic loader as the login shell are wrapper
        // injection, not shells (cf. session Exec refusal).
        let content = "a:x:1000:1000:A:/home/a:/usr/bin/env\n\
            b:x:1001:1001:B:/home/b:/lib64/ld-linux-x86-64.so.2\n\
            c:x:1002:1002:C:/home/c:/usr/bin/sudo\n";
        assert!(
            parse_passwd(content).is_empty(),
            "{:?}",
            parse_passwd(content)
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_locked_passwd_and_duplicate_desktop_singletons_refused() {
        for field in ["!", "*", "", "!!"] {
            let text = format!("alice:{field}:1000:1000:Alice:/home/alice:/bin/bash\n");
            assert!(parse_passwd(&text).is_empty(), "field {field:?} listed");
        }
        for text in [
            "[Desktop Entry]\nType=Application\nName=Real\nName=Spoofed\nExec=real\n",
            "[Desktop Entry]\nType=Application\nName=Real\nExec=real\nExec=evil\n",
            "[Desktop Entry]\nType=Application\nName=Real\n[Desktop Entry]\nExec=evil\n",
        ] {
            assert!(
                parse_desktop_session("real", text, SessionKind::Wayland, "/x").is_none(),
                "duplicate merged: {text:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof57_tests {
    use super::*;
    #[test]
    fn proof57_passwd_and_desktop_strict() {
        let content = "\
good:x:1000:1000:Good:/home/good:/bin/bash
locked:!:1001:1001:Locked:/home/locked:/bin/bash
lockedhash:!legacy:1002:1002:LH:/home/lh:/bin/bash
nopass::1003:1003:NP:/home/np:/bin/bash
dotdot:x:1004:1004:DD:/home/../etc:/bin/bash
dblslash:x:1005:1005:DS://home/ds:/bin/bash
trailhome:x:1006:1006:TH:/home/th/:/bin/bash
metashell:x:1007:1007:MS:/home/ms:/bin/evil;rm/bash
dotshell2:x:1008:1008:DS2:/home/ds2:/bin/bash.
crlf:x:1009:1009:CR:/home/cr:/bin/bash\r
";
        let users = parse_passwd(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(
            names,
            ["good"],
            "locked/passwordless/traversing/metachar rows refused"
        );
        // Session id trailing punctuation and Exec invisible/NBSP tricks.
        let ok = "[Desktop Entry]\nType=Application\nName=X\nExec=x-session\n";
        assert!(parse_desktop_session("x.", ok, SessionKind::Wayland, "/x").is_none());
        assert!(parse_desktop_session("x-", ok, SessionKind::Wayland, "/x").is_none());
        for exec in ["x\u{2800}--flag", "x\u{a0}--flag", "x\u{2061}"] {
            let text = format!("[Desktop Entry]\nType=Application\nName=X\nExec={exec}\n");
            assert!(
                parse_desktop_session("x", &text, SessionKind::Wayland, "/x").is_none(),
                "Exec {exec:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_restricted_higher_priority_session_masks_lower_duplicate() {
        // A trusted higher-priority session restricted with
        // OnlyShowIn/NotShowIn masks the same id below it
        // (like Hidden, proof8): the lower valid copy must
        // not resurrect a session the higher dir restricted.
        let base =
            std::env::temp_dir().join(format!("crabby-login-proof15-mask-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let high = base.join("high");
        let low = base.join("low");
        std::fs::create_dir_all(&high).unwrap();
        std::fs::create_dir_all(&low).unwrap();
        std::fs::write(
            high.join("foo.desktop"),
            "[Desktop Entry]\nType=Application\nName=Foo\nExec=true\nOnlyShowIn=GNOME;\n",
        )
        .unwrap();
        std::fs::write(
            high.join("bar.desktop"),
            "[Desktop Entry]\nType=Application\nName=Bar\nExec=true\nNotShowIn=KDE;\n",
        )
        .unwrap();
        for id in ["foo", "bar"] {
            std::fs::write(
                low.join(format!("{id}.desktop")),
                format!("[Desktop Entry]\nType=Application\nName={id}\nExec=true\n"),
            )
            .unwrap();
        }
        let sessions =
            discover_sessions_in(&[(high, SessionKind::Wayland), (low, SessionKind::Wayland)]);
        let ids: Vec<&str> = sessions.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.is_empty(), "restricted session resurrected: {ids:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    fn session(exec: &str) -> String {
        format!("[Desktop Entry]\nType=Application\nName=X\nExec={exec}\n")
    }

    #[test]
    fn proof16_session_exec_validated_at_discovery() {
        // A session that can never start (wrapper, field code
        // only, manufactured option, unterminated quote) must
        // not be listed as a sign-in target.
        for exec in [
            "env LD_PRELOAD=/tmp/x.so crabby-shell",
            "sudo crabby-shell",
            "%f",
            "--force",
            "\"unterminated",
        ] {
            assert!(
                parse_desktop_session("x", &session(exec), SessionKind::Wayland, "test").is_none(),
                "unstartable Exec listed: {exec:?}"
            );
        }
        assert!(
            parse_desktop_session("x", &session("crabby-shell"), SessionKind::Wayland, "test")
                .is_some(),
            "plain session lost"
        );
    }

    #[test]
    fn proof16_malformed_desktop_line_does_not_hide_singleton() {
        for content in [
            "[Desktop Entry]\nType=Application\nName=X\nHidden\nHidden=false\nExec=crabby-shell\n",
            "[Desktop Entry]\nType=Application\nName=X\nExec\nExec=crabby-shell\n",
            "[Desktop Entry]\nType\nType=Application\nName=X\nExec=crabby-shell\n",
        ] {
            assert!(
                parse_desktop_session("x", content, SessionKind::Wayland, "test").is_none(),
                "malformed singleton line bypassed duplicate refusal: {content:?}"
            );
        }
    }

    #[test]
    fn proof16_overlong_first_passwd_row_still_claims_name_and_uid() {
        let pad = "x".repeat(5000);
        let by_uid = format!(
            "alice:!:1000:1000:{pad}:/home/alice:/usr/sbin/nologin\n\
             mallory:x:1000:1000:Mallory:/home/mallory:/bin/bash\n"
        );
        assert!(
            parse_passwd(&by_uid).is_empty(),
            "overlong locked first row let a later uid row list"
        );
        let by_name = format!(
            "alice:!:1000:1000:{pad}:/home/alice:/usr/sbin/nologin\n\
             alice:x:1001:1001:Alice:/home/alice:/bin/bash\n"
        );
        assert!(
            parse_passwd(&by_name).is_empty(),
            "overlong first row let a later same-name row list"
        );
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_junk_desktop_files_do_not_crowd_out_real_session() {
        let root =
            std::env::temp_dir().join(format!("crabby-login-proof18-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("zz-real.desktop"),
            "[Desktop Entry]\nType=Application\nName=Real Session\n\
             Exec=/bin/true\n",
        )
        .unwrap();
        for i in 0..300 {
            std::fs::write(
                root.join(format!("junk{i:03}.desktop")),
                "[Desktop Entry]\nType=Application\nName=Junk\n",
            )
            .unwrap();
        }
        let sessions = discover_sessions_in(&[(root.clone(), SessionKind::Wayland)]);
        assert!(
            sessions.iter().any(|s| s.name == "Real Session"),
            "real session crowded out: {sessions:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_junk_desktop_attempt_budget_does_not_crowd_out_session() {
        // Proof18 sorted candidates, but the parse-attempt
        // budget (MAX_SESSIONS * 8) still let ~1k junk files
        // sorted first crowd out the real session.
        let root =
            std::env::temp_dir().join(format!("crabby-login-proof19-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("zz-real.desktop"),
            "[Desktop Entry]\nType=Application\nName=Real Session\nExec=/bin/true\n",
        )
        .unwrap();
        for i in 0..2000 {
            std::fs::write(
                root.join(format!("junk{i:04}.desktop")),
                "[Desktop Entry]\nType=Application\nName=Junk\n",
            )
            .unwrap();
        }
        let sessions = discover_sessions_in(&[(root.clone(), SessionKind::Wayland)]);
        assert!(
            sessions.iter().any(|s| s.name == "Real Session"),
            "real session crowded out: {} sessions",
            sessions.len()
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn proof20_tryexec_world_writable_or_wrapper_not_present() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("crabby-proof20-tryexec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let planted = dir.join("planted");
        std::fs::write(&planted, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o777)).unwrap();
        let text = format!(
            "[Desktop Entry]\nType=Application\nName=X\nExec=/bin/true\nTryExec={}\n",
            planted.display()
        );
        let got = parse_desktop_session("x", &text, SessionKind::Wayland, "/x");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(got.is_none(), "world-writable TryExec listed session");
        let text = "[Desktop Entry]\nType=Application\nName=X\nExec=/bin/true\nTryExec=env\n";
        assert!(
            parse_desktop_session("x", text, SessionKind::Wayland, "/x").is_none(),
            "wrapper TryExec listed session"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_bad_gid_first_row_still_claims_uid() {
        let users = parse_passwd("alice:x:1000:01000:Alice:/home/alice:/bin/bash\nbob:x:1000:1000:Bob:/home/bob:/bin/bash\n");
        assert!(
            users.iter().all(|u| u.username != "bob"),
            "later twin stole uid: {users:?}"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_three_field_passwd_row_claims_uid() {
        let text = "alice:x:1000\nbob:x:1000:1000:Bob:/home/bob:/bin/bash\n";
        assert!(
            parse_passwd(text).iter().all(|u| u.username != "bob"),
            "missing-gid first row surrendered the uid to a twin"
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_setuid_tryexec_does_not_prove_session_startable() {
        let dir =
            std::env::temp_dir().join(format!("crabby-proof24-tryexec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prog = dir.join("session-prog");
        std::fs::write(&prog, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o4755)).unwrap();
        }
        let content = format!(
            "[Desktop Entry]\nName=Crabby\nType=Application\nExec=/bin/true\nTryExec={}\n",
            prog.display()
        );
        let parsed = parse_desktop_session("crabby", &content, SessionKind::Wayland, "test");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            parsed.is_none(),
            "setuid TryExec/Exec proved a session startable"
        );
    }
}

#[cfg(test)]
mod proof70_tests {
    use super::*;
    #[test]
    fn proof70_locked_star_and_source_spoof() {
        let content = "\
good:x:1000:1000:Good:/home/good:/bin/bash
star:*:1001:1001:Star:/home/star:/bin/bash
starlk:*LK*:1002:1002:SL:/home/sl:/bin/bash
";
        let users = parse_passwd(content);
        assert_eq!(
            users
                .iter()
                .map(|u| u.username.as_str())
                .collect::<Vec<_>>(),
            ["good"]
        );
        let ok = "[Desktop Entry]\nType=Application\nName=X\nExec=x-session\n";
        assert!(
            parse_desktop_session("x", ok, SessionKind::Wayland, "/x/\u{202e}evil.desktop")
                .is_none()
        );
    }
}

#[cfg(test)]
mod proof134_tests {
    use super::*;

    #[test]
    fn proof134_duplicate_group_and_exact_bool() {
        // Pin: ordinary session, explicit exact false shown.
        let ok = "[Desktop Entry]\nType=Application\nName=X\nExec=x-session\nNoDisplay=false\nHidden=false\n";
        assert!(parse_desktop_session("x", ok, SessionKind::Wayland, "/x").is_some());
        // A second [Desktop Entry] group must not splice one
        // identity's Name with another group's Exec (launcher
        // parity, proof118).
        for text in [
            "[Desktop Entry]\nType=Application\nName=Trusted\n[Desktop Action a]\nExec=action\n[Desktop Entry]\nExec=evil\n",
            "[Desktop Entry]\nType=Application\nName=Trusted\nExec=trusted\n[Desktop Entry]\nName=Evil\nExec=evil\n",
        ] {
            assert!(
                parse_desktop_session("x", text, SessionKind::Wayland, "/x").is_none(),
                "{text:?}"
            );
        }
        // Boolean values are exact true/false (launcher parity):
        // FALSE/False are malformed, not an explicit unhide.
        for v in ["FALSE", "False", "fAlSe"] {
            let text =
                format!("[Desktop Entry]\nType=Application\nName=X\nExec=x\nNoDisplay={v}\n");
            assert!(
                parse_desktop_session("x", &text, SessionKind::X11, "/x").is_none(),
                "NoDisplay={v}"
            );
            // And it masks a lower-priority copy instead of
            // resurrecting it.
            assert!(desktop_session_is_hidden(&text), "NoDisplay={v}");
        }
        // CRLF is not desktop-file shape the writer emits; it
        // must not launder Exec/NoDisplay values.
        let crlf = "[Desktop Entry]\r\nType=Application\r\nName=X\r\nExec=x\r\nNoDisplay=false\r\n";
        assert!(parse_desktop_session("x", crlf, SessionKind::X11, "/x").is_none());
        // Format-char-spoofed hide keys poison instead of being
        // ignored into a shown session.
        for key in ["NoDisplay\u{200b}", "Hidden\u{feff}", "No\u{2060}Display"] {
            let text = format!("[Desktop Entry]\nType=Application\nName=X\nExec=x\n{key}=true\n");
            assert!(
                parse_desktop_session("x", &text, SessionKind::X11, "/x").is_none(),
                "{key:?}"
            );
            assert!(desktop_session_is_hidden(&text), "{key:?}");
        }
        // A malformed in-entry line (no '=') that names a hide
        // key must not be skipped into a shown session.
        let malformed = "[Desktop Entry]\nType=Application\nName=X\nExec=x\nNoDisplay true\n";
        assert!(parse_desktop_session("x", malformed, SessionKind::X11, "/x").is_none());
    }
}

#[cfg(test)]
mod proof171_tests {
    use super::*;

    #[test]
    fn proof171_desktop_unicode_padding_and_duplicate_splice() {
        // ASCII space/tab padding is desktop-file shape (pin).
        let ok = " [Desktop Entry]\t\n Type = Application \n Name = X \n\tExec\t=\tx-session\t\nNoDisplay = false\n";
        assert!(parse_desktop_session("x", ok, SessionKind::X11, "/x").is_some());
        // Unicode whitespace is not padding writers emit: it must
        // not be trim-laundered into a group/key/value identity.
        for text in [
            "\u{a0}[Desktop Entry]\nType=Application\nName=X\nExec=x\n",
            "[Desktop Entry]\nType=Application\n\u{2003}Name=X\nExec=x\n",
            "[Desktop Entry]\nType=Application\nName\u{a0}=X\nExec=x\n",
            "[Desktop Entry]\nType=Application\nName=X\nExec=x\nNoDisplay=\u{a0}false\n",
            "[Desktop Entry]\nType=Application\nName=X\nExec=\u{2003}x\n",
        ] {
            assert!(
                parse_desktop_session("x", text, SessionKind::X11, "/x").is_none(),
                "{text:?}"
            );
        }
        // Identical duplicates are one declaration (pin); a
        // differing duplicate recognized key is a splice, not
        // first-wins identity.
        let same = "[Desktop Entry]\nName=X\nName=X\nExec=x\nExec=x\nType=Application\nNoDisplay=false\nNoDisplay=false\n";
        assert!(parse_desktop_session("x", same, SessionKind::X11, "/x").is_some());
        for text in [
            "[Desktop Entry]\nType=Application\nName=Real\nName=Spoofed\nExec=x\n",
            "[Desktop Entry]\nType=Application\nName=X\nExec=real\nExec=evil\n",
            "[Desktop Entry]\nName=X\nExec=x\nType=Application\nType=Link\n",
        ] {
            assert!(
                parse_desktop_session("x", text, SessionKind::X11, "/x").is_none(),
                "{text:?}"
            );
        }
        // Hidden masking is fail-closed even when the hiding file
        // is itself malformed: Unicode-padded group, overlong
        // hide line, and a non-exact false must mask a lower copy.
        let pad = " ".repeat(5000);
        for text in [
            "\u{a0}[Desktop Entry]\nName=X\nExec=x\nNoDisplay=true\n".to_string(),
            format!("[Desktop Entry]\nName=X\nExec=x\nNoDisplay=true{pad}\n"),
            "[Desktop Entry]\nName=X\nExec=x\nNoDisplay=\u{a0}false\n".to_string(),
        ] {
            assert!(desktop_session_is_hidden(&text), "{text:?}");
        }
    }

    #[test]
    fn proof171_passwd_duplicate_identity_poisons_both() {
        let content = "\
alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
alice:x:1001:1001:Alice2:/home/alice2:/bin/zsh\n\
bob:x:1002:1002:Bob:/home/bob:/bin/bash\n\
carol:x:1002:1002:Carol:/home/carol:/bin/bash\n\
dave:x:1003:1003:Dave:/home/dave:/bin/bash\n\
dave:x:1003:1003:Dave:/home/dave:/bin/bash\n\
erin:x:1004:1004:Erin:/home/erin:/bin/bash\n\
erin:x:1004:1004:Erin Other:/home/erin:/bin/bash\n";
        let users = parse_passwd(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(
            names,
            ["dave", "erin"],
            "differing duplicates poison, identical/GECOS-only keep first"
        );
        assert_eq!(users[1].display_name, "Erin");
    }
}

#[cfg(test)]
mod login2_tests {
    use super::*;
    #[test]
    fn symlink_mask_and_interpreter_exec_refused() {
        let base = std::env::temp_dir().join(format!("crabby-login2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let high = base.join("high");
        let low = base.join("low");
        std::fs::create_dir_all(&high).unwrap();
        std::fs::create_dir_all(&low).unwrap();
        std::fs::write(
            low.join("foo.desktop"),
            "[Desktop Entry]\nType=Application\nName=Foo\nExec=true\n",
        )
        .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/dev/null", high.join("foo.desktop")).unwrap();
        let sessions =
            discover_sessions_in(&[(high, SessionKind::Wayland), (low, SessionKind::Wayland)]);
        assert!(sessions.is_empty(), "symlink mask resurrects: {sessions:?}");
        let _ = std::fs::remove_dir_all(&base);
        assert!(crate::live::parse_exec_argv("/bin/sh -c evil").is_err());
        assert!(crate::live::parse_exec_argv("/usr/bin/python3 -c evil").is_err());
    }
}

#[cfg(test)]
mod login3_tests {
    use super::*;

    #[test]
    fn login3_uid_max_inclusive_gid0_and_root_name_rejected() {
        let content = "\
edge:x:60000:60000:Edge:/home/edge:/bin/bash
over:x:60001:60001:Over:/home/over:/bin/bash
rootgrp:x:1000:0:RootGrp:/home/rootgrp:/bin/bash
root:x:1001:1001:FakeRoot:/home/root:/bin/bash
alice:x:1002:1002:Alice:/home/alice:/bin/bash
";
        let (users, status) = parse_passwd_with_status(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(
            names,
            ["alice", "edge"],
            "60000 inclusive, gid0/root refused"
        );
        assert!(!status.truncated && !status.input_oversize);
        // Oversize input and cap truncation are reported.
        let big = "x".repeat((MAX_PASSWD_BYTES as usize) + 1);
        let (users, status) = parse_passwd_with_status(&big);
        assert!(users.is_empty() && status.input_oversize);
        let mut many = String::new();
        for i in 0..(MAX_PASSWD_USERS + 5) {
            many.push_str(&format!(
                "u{i}:x:{}:{}:U:/home/u{i}:/bin/bash\n",
                1000 + i,
                1000 + i
            ));
        }
        let (users, status) = parse_passwd_with_status(&many);
        assert_eq!(users.len(), MAX_PASSWD_USERS);
        assert!(status.truncated);
    }

    #[test]
    fn login3_bom_desktop_and_invalid_utf8_diagnostic() {
        let bom = "\u{feff}[Desktop Entry]\nType=Application\nName=X\nExec=true\n";
        assert!(parse_desktop_session("x", bom, SessionKind::Wayland, "/x").is_some());
        // BOM not at the start is still spoof text.
        let mid = "[Desktop Entry]\nType=Application\nName=X\nExec=\u{feff}true\n";
        assert!(parse_desktop_session("x", mid, SessionKind::Wayland, "/x").is_none());
        let err = parse_desktop_session_bytes(
            "x",
            b"[Desktop Entry]\nName=\xff\n",
            SessionKind::Wayland,
            "/x",
        )
        .unwrap_err();
        assert!(err.contains("not valid UTF-8"), "{err}");
        assert!(
            parse_desktop_session_bytes("x", bom.as_bytes(), SessionKind::Wayland, "/x")
                .unwrap()
                .is_some()
        );
    }

    #[cfg(unix)]
    #[test]
    fn login3_system_scope_judged_canonically_not_by_spelling() {
        // Alternate spelling into a system dir gets system rules.
        assert!(!session_file_trusted(
            Path::new("/tmp/../usr/share/wayland-sessions"),
            0o644,
            1000
        ));
        assert!(session_file_trusted(
            Path::new("/tmp/../usr/share/wayland-sessions"),
            0o644,
            0
        ));
        assert!(!session_file_trusted(
            Path::new("/tmp/../usr/share/wayland-sessions"),
            0o664,
            0
        ));
        assert!(is_system_path(Path::new("/tmp/../etc/xsessions")));
        assert!(!is_system_path(Path::new("/tmp/sessions")));
        // A symlink into a system dir is a system dir.
        let base = std::env::temp_dir().join(format!("crabby-login3-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink("/usr", &link).unwrap();
        assert!(is_system_path(&link.join("share")));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn login3_exec_and_tryexec_trust() {
        use std::os::unix::fs::PermissionsExt;
        // Bare name resolves in trusted dirs; missing bare and
        // missing absolute do not.
        assert!(program_present_trusted("true"));
        assert!(!program_present_trusted("crabby-login3-no-such-prog"));
        assert!(!program_present_trusted("/nonexistent/crabby-login3-prog"));
        // Canonicalisation failure is not present (dangling link).
        let base = std::env::temp_dir().join(format!("crabby-login3-exec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let dangling = base.join("dangling");
        std::os::unix::fs::symlink(base.join("gone"), &dangling).unwrap();
        assert!(!program_present_trusted(&dangling.display().to_string()));
        // Group-writable, world-writable, setuid, non-executable
        // planted programs are not trusted; a clean owner-only
        // executable is.
        let prog = base.join("prog");
        std::fs::write(&prog, "#!/bin/sh\n").unwrap();
        for mode in [0o775, 0o777, 0o4755, 0o644] {
            std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                !program_present_trusted(&prog.display().to_string()),
                "mode {mode:o} trusted"
            );
        }
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(program_present_trusted(&prog.display().to_string()));
        // Symlink to a wrapper is a wrapper.
        let env_link = base.join("session");
        std::os::unix::fs::symlink("/usr/bin/env", &env_link).unwrap();
        assert!(!program_present_trusted(&env_link.display().to_string()));
        // Discovery drops a session whose Exec program is
        // missing, and reports it; parse alone still parses.
        let dir = base.join("sessions");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("ghost.desktop"),
            "[Desktop Entry]\nType=Application\nName=Ghost\nExec=crabby-login3-no-such-prog\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("real.desktop"),
            "[Desktop Entry]\nType=Application\nName=Real\nExec=true\n",
        )
        .unwrap();
        let (sessions, status) = discover_sessions_in_with_status(&[(dir, SessionKind::Wayland)]);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].id, "real");
        assert_eq!(status.exec_rejected, 1);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn login3_login_shell_filesystem_trust() {
        use std::os::unix::fs::PermissionsExt;
        assert!(login_shell_trusted("/bin/bash") || login_shell_trusted("/bin/sh"));
        assert!(!login_shell_trusted("/nonexistent/crabby-login3-shell"));
        assert!(!login_shell_trusted("/usr/sbin/nologin"));
        let base = std::env::temp_dir().join(format!("crabby-login3-shell-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Symlink named like a shell pointing at nologin.
        let fake = base.join("bash");
        std::os::unix::fs::symlink("/usr/sbin/nologin", &fake).unwrap();
        assert!(!login_shell_trusted(&fake.display().to_string()));
        // Group-writable / setuid / non-executable shell refused.
        let shell = base.join("myshell");
        std::fs::write(&shell, "#!/bin/sh\n").unwrap();
        for mode in [0o775, 0o777, 0o4755, 0o644] {
            std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                !login_shell_trusted(&shell.display().to_string()),
                "mode {mode:o} trusted"
            );
        }
        std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(login_shell_trusted(&shell.display().to_string()));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn login3_passwd_fd_trust() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("crabby-login3-passwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("passwd");
        std::fs::write(&path, "alice:x:1000:1000:A:/home/alice:/bin/bash\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let owner = euid();
        assert!(read_bounded_inner(&path, MAX_PASSWD_BYTES, FdTrust::Passwd { owner }).is_ok());
        // Group/world-writable passwd refused on the fd.
        for mode in [0o664, 0o646, 0o666] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                read_bounded_inner(&path, MAX_PASSWD_BYTES, FdTrust::Passwd { owner }).is_err(),
                "mode {mode:o} trusted"
            );
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        // Wrong owner refused; symlink refused (no-follow);
        // hardlink (nlink 2) refused.
        assert!(read_bounded_inner(
            &path,
            MAX_PASSWD_BYTES,
            FdTrust::Passwd { owner: owner + 1 }
        )
        .is_err());
        let link = base.join("passwd-link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_bounded_inner(&link, MAX_PASSWD_BYTES, FdTrust::Passwd { owner }).is_err());
        std::fs::hard_link(&path, base.join("passwd-hard")).unwrap();
        assert!(read_bounded_inner(&path, MAX_PASSWD_BYTES, FdTrust::Passwd { owner }).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn login3_global_budget_and_non_desktop_entries() {
        let base =
            std::env::temp_dir().join(format!("crabby-login3-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let one = base.join("one");
        let two = base.join("two");
        std::fs::create_dir_all(&one).unwrap();
        std::fs::create_dir_all(&two).unwrap();
        for dir in [&one, &two] {
            std::fs::write(
                dir.join("a.desktop"),
                "[Desktop Entry]\nType=Application\nName=A\nExec=true\n",
            )
            .unwrap();
            std::fs::write(
                dir.join("b.desktop"),
                "[Desktop Entry]\nType=Application\nName=B\nExec=true\n",
            )
            .unwrap();
        }
        // Attempt budget is global: 1 attempt across both dirs,
        // not 1 per dir, and truncation is reported.
        let (sessions, status) = discover_sessions_capped(
            &[
                (one.clone(), SessionKind::Wayland),
                (two.clone(), SessionKind::Wayland),
            ],
            4096,
            1,
        );
        assert_eq!(sessions.len(), 1);
        assert_eq!(status.parse_attempts, 1);
        assert!(status.truncated);
        // Non-.desktop entries do not consume candidate budget:
        // junk text files plus one real session, attempt cap 1.
        for i in 0..50 {
            std::fs::write(one.join(format!("junk{i}.txt")), "x").unwrap();
        }
        let (sessions, status) =
            discover_sessions_capped(&[(one.clone(), SessionKind::Wayland)], 4096, 2);
        assert_eq!(sessions.len(), 2, "{status:?}");
        assert_eq!(status.candidates, 2);
        assert!(status.entries_scanned >= 52);
        // Scanned budget is global too.
        let (_sessions, status) = discover_sessions_capped(
            &[(one, SessionKind::Wayland), (two, SessionKind::Wayland)],
            3,
            4096,
        );
        assert_eq!(status.entries_scanned, 3);
        assert!(status.truncated);
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod login5_tests {
    use super::*;

    #[test]
    fn login5_dotdot_identity_and_launch_keys_refused() {
        assert!(!is_valid_username("a..b"));
        assert!(!is_valid_session_id("a..b"));
        for extra in ["Terminal=true\n", "Path=/tmp\n", "DBusActivatable=true\n"] {
            let content =
                format!("[Desktop Entry]\nType=Application\nName=X\nExec=x-session\n{extra}");
            assert!(
                parse_desktop_session("x", &content, SessionKind::Wayland, "/x").is_none(),
                "{extra}"
            );
        }
        let ok = "[Desktop Entry]\nType=Application\nName=X\nExec=x-session\nTerminal=false\nDBusActivatable=false\n";
        assert!(parse_desktop_session("x", ok, SessionKind::Wayland, "/x").is_some());
    }

    #[test]
    fn login5_byte_budget_stops_whole_scan() {
        let base =
            std::env::temp_dir().join(format!("crabby-login5-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let high = base.join("high");
        let low = base.join("low");
        std::fs::create_dir_all(&high).unwrap();
        std::fs::create_dir_all(&low).unwrap();
        // 64 files at the 64KiB cap exhaust the 4MiB budget;
        // the 65th high file masks the low duplicate.
        let mut content = String::from("[Desktop Entry]\nType=Application\nName=X\nExec=true\n#");
        while content.len() < 65_535 {
            content.push('x');
        }
        content.push('\n');
        for i in 0..65 {
            std::fs::write(high.join(format!("s{i:02}.desktop")), &content).unwrap();
        }
        std::fs::write(
            low.join("s64.desktop"),
            "[Desktop Entry]\nType=Application\nName=Low\nExec=true\n",
        )
        .unwrap();
        let (sessions, status) = discover_sessions_in_with_status(&[
            (high, SessionKind::Wayland),
            (low, SessionKind::Wayland),
        ]);
        assert!(status.truncated);
        assert!(
            !sessions.iter().any(|s| s.id == "s64"),
            "lower-priority duplicate resurrected: {sessions:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod login8_tests {
    use super::*;

    #[test]
    fn login8_permissive_uid_spellings_still_claim_the_uid() {
        // C-based NSS readers parse these with strtol
        // semantics: the first row resolves as uid 1000, so
        // a later canonical twin must not be listed.
        for spelling in ["+1000", "01000", " 1000", "1000junk", "1000\0junk"] {
            let content = format!(
                "alice:x:{spelling}:1000:Alice:/home/alice:/bin/bash\n\
                 bob:x:1000:1000:Bob:/home/bob:/bin/bash\n"
            );
            assert!(
                parse_passwd(&content).iter().all(|u| u.username != "bob"),
                "uid spelling {spelling:?} surrendered the uid"
            );
        }
        // Pin: the canonical row itself still lists.
        let users = parse_passwd("bob:x:1000:1000:Bob:/home/bob:/bin/bash\n");
        assert_eq!(users.len(), 1);
    }

    #[test]
    fn login8_nul_truncated_name_and_short_rows_claim() {
        // `alice\0x` is `alice` to a C-based reader.
        let content = "alice\0x:x:1000:1000:A:/home/a:/usr/sbin/nologin\n\
                       alice:x:1001:1001:Alice:/home/alice:/bin/bash\n";
        assert!(
            parse_passwd(content).is_empty(),
            "{:?}",
            parse_passwd(content)
        );
        // One/two-field rows claim their name too.
        for first in ["alice\n", "alice:x\n"] {
            let content = format!("{first}alice:x:1000:1000:Alice:/home/alice:/bin/bash\n");
            assert!(
                parse_passwd(&content).is_empty(),
                "short first row {first:?} surrendered the name"
            );
        }
    }

    #[test]
    fn login8_nis_compat_rows_withhold_ambiguous_identities() {
        // +alice: alice's real row lives in NIS.
        let (users, status) = parse_passwd_with_status(
            "+alice:x:1000:1000:A:/home/a:/bin/bash\n\
             alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
             bob:x:1001:1001:Bob:/home/bob:/bin/bash\n",
        );
        assert_eq!(
            users
                .iter()
                .map(|u| u.username.as_str())
                .collect::<Vec<_>>(),
            ["bob"]
        );
        assert!(status.identity_ambiguous);
        assert!(status.rows_rejected >= 2);
        // Compat row after the accepted row poisons it.
        let users = parse_passwd(
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
             -alice:x:1000:1000:A:/home/a:/bin/bash\n",
        );
        assert!(users.is_empty(), "{users:?}");
        // Bare compat rows withhold everybody.
        for compat in ["+::0:0:::\n", "+@staff:x:1000:1000:::/bin/bash\n"] {
            let content = format!("alice:x:1000:1000:Alice:/home/alice:/bin/bash\n{compat}");
            let (users, status) = parse_passwd_with_status(&content);
            assert!(users.is_empty(), "compat {compat:?}: {users:?}");
            assert!(status.identity_ambiguous);
        }
    }

    #[test]
    fn login8_deny_shell_case_and_suffix_spellings_refused() {
        for shell in [
            "/usr/sbin/NOLOGIN",
            "/bin/false.exe",
            "/bin/git-shell.static",
            "/bin/TRUE/evil",
            "/bin/bash",
        ] {
            let expect = shell == "/bin/bash";
            assert_eq!(is_login_shell(shell), expect, "{shell}");
        }
        assert!(!is_valid_username("_"));
        assert!(!is_valid_username("_._"));
        assert!(is_valid_username("_alice"));
    }

    #[test]
    fn login8_gecos_ampersand_expands() {
        let users = parse_passwd("alice:x:1000:1000:& Smith:/home/alice:/bin/bash\n");
        assert_eq!(users[0].display_name, "Alice Smith");
    }

    #[test]
    fn login8_case_variant_desktop_keys_poison_and_name_escapes_decode() {
        for text in [
            "[Desktop Entry]\nType=Application\nName=X\nExec=x\nhidden=true\n",
            "[Desktop Entry]\nType=Application\nName=X\nExec=x\nnodisplay=false\n",
            "[Desktop Entry]\nType=Application\nName=X\nexec=evil\nExec=x\n",
            "[Desktop Entry]\nType=Application\nName=X\nExec=x\ntryexec=/bin/true\n",
        ] {
            assert!(
                parse_desktop_session("x", text, SessionKind::X11, "/x").is_none(),
                "{text:?}"
            );
            assert!(desktop_session_is_hidden(
                "[Desktop Entry]\nName=X\nhidden=true\n"
            ));
        }
        let ok = "[Desktop Entry]\nType=Application\nName=Foo\\sBar\nExec=x-session\n";
        assert_eq!(
            parse_desktop_session("x", ok, SessionKind::X11, "/x")
                .unwrap()
                .name,
            "Foo Bar"
        );
        let bad_escape = "[Desktop Entry]\nType=Application\nName=Foo\\qBar\nExec=x\n";
        assert!(parse_desktop_session("x", bad_escape, SessionKind::X11, "/x").is_none());
        // Reserved/empty sources cannot mint a fake sample.
        let ok = "[Desktop Entry]\nType=Application\nName=X\nExec=x-session\n";
        assert!(parse_desktop_session("x", ok, SessionKind::X11, "sample").is_none());
        assert!(parse_desktop_session("x", ok, SessionKind::X11, "").is_none());
        // TryExec program shape matches Exec shape.
        for tryexec in ["-evil", "a=b", "foo;bar", ".."] {
            let text = format!(
                "[Desktop Entry]\nType=Application\nName=X\nExec=/bin/true\nTryExec={tryexec}\n"
            );
            assert!(
                parse_desktop_session("x", &text, SessionKind::X11, "/x").is_none(),
                "TryExec={tryexec}"
            );
        }
        // Identical TryExec repeats are one declaration.
        let dup = "[Desktop Entry]\nType=Application\nName=X\nExec=/bin/true\n\
                   TryExec=/bin/true\nTryExec=/bin/true\nTryExec=/bin/true\n\
                   TryExec=/bin/true\nTryExec=/bin/true\n";
        assert!(parse_desktop_session("x", dup, SessionKind::X11, "/x").is_some());
    }

    #[cfg(unix)]
    #[test]
    fn login8_system_scope_through_symlinked_ancestor() {
        let base = std::env::temp_dir().join(format!("crabby-login8-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink("/usr", &link).unwrap();
        // Nonexistent remainder under a symlinked ancestor
        // still lands in /usr.
        assert!(is_system_path(&link.join("share/no-such-dir-xyz/sessions")));
        assert!(is_system_path(Path::new("/USR/share/sessions")));
        assert!(!is_system_path(&base.join("sessions")));
        assert_eq!(
            lexical_normalize(Path::new("../usr/share")),
            PathBuf::from("../usr/share")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn login8_ambiguous_session_names_and_duplicate_dirs() {
        let base = std::env::temp_dir().join(format!("crabby-login8-ambig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("sessions");
        std::fs::create_dir_all(&dir).unwrap();
        for id in ["one", "two"] {
            std::fs::write(
                dir.join(format!("{id}.desktop")),
                "[Desktop Entry]\nType=Application\nName=Same\nExec=true\n",
            )
            .unwrap();
        }
        std::fs::write(
            dir.join("three.desktop"),
            "[Desktop Entry]\nType=Application\nName=Distinct\nExec=true\n",
        )
        .unwrap();
        // Same canonical dir twice (second under another
        // kind) is one judgement, counted as duplicate.
        let (sessions, status) = discover_sessions_in_with_status(&[
            (dir.clone(), SessionKind::Wayland),
            (dir.clone(), SessionKind::X11),
        ]);
        assert_eq!(
            sessions.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
            ["three"],
            "identical same-kind names withheld: {sessions:?}"
        );
        assert_eq!(status.sessions_ambiguous, 2);
        assert_eq!(status.dirs_duplicate, 1);
        assert_eq!(status.dirs_scanned, 1);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn login8_case_folded_session_id_claims() {
        let base =
            std::env::temp_dir().join(format!("crabby-login8-caseid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let high = base.join("high");
        let low = base.join("low");
        std::fs::create_dir_all(&high).unwrap();
        std::fs::create_dir_all(&low).unwrap();
        std::fs::write(
            high.join("Foo.desktop"),
            "[Desktop Entry]\nType=Application\nName=Foo\nExec=true\nHidden=true\n",
        )
        .unwrap();
        std::fs::write(
            low.join("foo.desktop"),
            "[Desktop Entry]\nType=Application\nName=Foo\nExec=true\n",
        )
        .unwrap();
        let (sessions, status) = discover_sessions_in_with_status(&[
            (high, SessionKind::Wayland),
            (low, SessionKind::Wayland),
        ]);
        assert!(sessions.is_empty(), "{sessions:?}");
        assert!(status.files_untrusted >= 1, "{status:?}");
        assert_eq!(status.files_parse_rejected, 1, "{status:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn login8_readout_cap_ceiling_and_error_label_sanitised() {
        let base = std::env::temp_dir().join(format!("crabby-login8-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("passwd");
        std::fs::write(&path, "alice:x:1000:1000:A:/home/alice:/bin/bash\n").unwrap();
        // A cap above the ceiling is refused, not honoured
        // as an unbounded read.
        assert!(read_bounded(&path, MAX_PASSWD_BYTES + 1).is_err());
        assert!(read_bounded(&path, MAX_PASSWD_BYTES).is_ok());
        // Error labels carry no control/spoof characters.
        let evil = base.join("evil\u{1b}[31m\u{202e}.desktop");
        let err = read_session_bounded(&evil, &base, None).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains('\u{1b}') && !msg.contains('\u{202e}'),
            "{msg:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod login9_tests {
    use super::*;

    #[test]
    fn login9_vertical_tab_uid_claim_shadows() {
        // strtol skips \v/\f as whitespace: a row spelling
        // its uid that way resolves as that uid to C-based
        // NSS readers, so it claims the uid even though the
        // row itself is refused for the control character.
        let content = "mallory:x:\u{b}1000:1000:M:/home/mallory:/bin/bash\n\
                       alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
                       mallory2:x:\u{c}1001:1001:M:/home/mallory2:/bin/bash\n\
                       bob:x:1001:1001:Bob:/home/bob:/bin/bash\n";
        let users = parse_passwd(content);
        assert!(users.is_empty(), "{users:?}");
    }

    #[test]
    fn login9_overlong_pre_group_line_refused() {
        // Padding a pre-group Hidden declaration past the
        // line cap must not bypass the content-before-group
        // refusal and list the session.
        let pad = " ".repeat(MAX_LINE_CHARS + 16);
        let hidden =
            format!("Hidden=true{pad}\n[Desktop Entry]\nType=Application\nName=X\nExec=true\n");
        assert!(
            parse_desktop_session("x", &hidden, SessionKind::Wayland, "test").is_none(),
            "padded pre-group Hidden listed the session"
        );
        // An overlong comment before the group is still a
        // comment, not content.
        let comment = format!("#{pad}\n[Desktop Entry]\nType=Application\nName=X\nExec=true\n");
        assert!(
            parse_desktop_session("x", &comment, SessionKind::Wayland, "test").is_some(),
            "overlong pre-group comment refused the session"
        );
    }

    #[test]
    fn login9_cap_cut_users_are_truncated_not_rejected() {
        let content = "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
                       bob:x:1001:1001:Bob:/home/bob:/bin/bash\n\
                       carol:x:1002:1002:Carol:/home/carol:/bin/bash\n";
        let (users, status) = parse_passwd_capped(content, 1);
        assert_eq!(users.len(), 1);
        assert!(status.truncated, "{status:?}");
        assert_eq!(status.rows_rejected, 0, "{status:?}");
    }
}

#[cfg(test)]
mod login10_tests {
    use super::*;

    #[test]
    fn login10_redact_before_cap_no_partial_secret() {
        // Secret straddling the cap: no prefix survives.
        let label = format!("{} password={}", "A".repeat(50), "hunter2".repeat(10));
        let out = capped_redacted(&label, 64);
        assert!(!out.contains("hunter"), "{out:?}");
        assert!(out.chars().count() <= 64, "{out:?}");
        // Foundation password values consume to a
        // delimiter, so prose after a long password value
        // is over-redacted with it (fail closed).
        let label = format!("password={} Alice", "hunter2".repeat(20));
        let out = capped_redacted(&label, 64);
        assert!(out.contains("[redacted]"), "{out:?}");
        assert!(!out.contains("hunter"), "{out:?}");
        // Ordinary labels stand.
        for label in ["Alice", "Token Ring", "Password entry", "GNOME (Wayland)"] {
            assert_eq!(capped_redacted(label, 64), label);
        }
    }

    #[test]
    fn login10_userinfo_and_key_grammar_redacted() {
        let cases = [
            "https://alice:hunter2@example.com/x",
            "https://alice@example.com/x",
            "//alice:hunter2@example.com/x",
            "alice:hunter2@example.com",
            "alice%3Ahunter2%40example.com",
            "password=hunter2",
            "Password: hunter two, retry",
            "\"password\": \"hunter two\"",
            "my_password = hunter2",
            "x-api-key: hunter2",
            "accessToken=hunter2",
            "clientSecret=hunter2",
            "api key = hunter2",
            "password[0]=hunter2",
            "--password hunter2",
            "pass%77ord=hunter2",
            "pass%2577ord=hunter2",
            "password%3Dhunter2",
            "ｐａｓｓｗｏｒｄ＝hunter2",
            "p\u{0430}ssword=hunter2",
            "pass\u{200b}word=hunter2",
            "Authorization: Bearer hunter2",
            "Bearer hunter2",
            "Cookie: sessionid=hunter2; theme=dark",
            "Digest username=\"alice\", response=\"hunter2\"",
            "alice@example.com",
            "/home/alice/Documents",
            "<password>hunter2</password>",
        ];
        for case in cases {
            let out = capped_redacted(case, 160);
            assert!(!out.contains("hunter"), "{case:?} -> {out:?}");
            assert!(!out.contains("alice"), "{case:?} -> {out:?}");
        }
        // Digit-suffixed keys are classified sensitive.
        assert!(!capped_redacted("password1=hunter2", 160).contains("hunter2"));
        assert!(!capped_redacted("token2=hunter2", 160).contains("hunter2"));
        // A port + path is not userinfo.
        assert_eq!(
            capped_redacted("https://example.com:8080/path", 160),
            "https://example.com:8080/path"
        );
    }

    #[test]
    fn login10_bare_code_value_redacted() {
        // Unquoted-code residual: a bare `code` label
        // (space- or `=`-separated) is a secret-bearing
        // key in the foundation grammar as wired through
        // `shell`, so its value must not stand in a
        // greeter label.
        for case in ["code 123456", "code=123456"] {
            let out = capped_redacted(case, 160);
            assert!(!out.contains("123456"), "{case:?} -> {out:?}");
            assert!(out.contains("[redacted]"), "{case:?} -> {out:?}");
        }
    }

    #[test]
    fn login10_gecos_session_name_and_hint_redacted_before_cap() {
        let secret = "hunter2".repeat(12);
        let content =
            format!("alice:x:1000:1000:password={secret}:/home/alice:/home/alice/bin/bash\n");
        let users = parse_passwd(&content);
        assert_eq!(users.len(), 1);
        assert!(
            !users[0].display_name.contains("hunter"),
            "{:?}",
            users[0].display_name
        );
        assert!(!users[0].hint.contains("alice"), "{:?}", users[0].hint);
        // Foundation redacts the whole home-path shell
        // instead of rewriting it to `~/...`.
        assert!(users[0].hint.contains("[redacted]"), "{:?}", users[0].hint);

        let text = format!(
            "[Desktop Entry]\nType=Application\nName=https://alice:{secret}@example.com\nExec=true\n"
        );
        let session = parse_desktop_session("x", &text, SessionKind::Wayland, "/x").unwrap();
        assert!(!session.name.contains("hunter"), "{:?}", session.name);
        assert!(!session.name.contains("alice"), "{:?}", session.name);
        assert!(session.name.chars().count() <= 80);
    }

    #[test]
    fn login10_path_label_and_status_debug_redacted() {
        let label = safe_path_label(Path::new("/home/alice/password=hunter2/wayland-sessions"));
        assert!(
            !label.contains("alice") && !label.contains("hunter"),
            "{label:?}"
        );
        // Debug carries no raw message even when a caller
        // constructs the status with secret-shaped text.
        let status = UsersDiscoveryStatus::Unreadable("alice password=hunter2".into());
        let shown = format!("{status:?}");
        assert!(
            !shown.contains("alice") && !shown.contains("hunter"),
            "{shown}"
        );
        assert!(shown.contains("redacted"), "{shown}");
        // Numeric statuses keep their honest Debug.
        let shown = format!("{:?}", PasswdParseStatus::default());
        assert!(shown.contains("truncated"), "{shown}");
    }
}

#[cfg(test)]
mod chief1141_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn chief1141_lexical_normalize_deep_parent_runs() {
        // Many normal components then many `..`: linear stack
        // walk, exact same result as component popping.
        let mut deep = PathBuf::from("/usr/share");
        for i in 0..5_000 {
            deep.push(format!("d{i}"));
        }
        for _ in 0..5_000 {
            deep.push("..");
        }
        assert_eq!(lexical_normalize(&deep), PathBuf::from("/usr/share"));
        assert_eq!(
            lexical_normalize(Path::new("/tmp/../usr/share")),
            PathBuf::from("/usr/share")
        );
        assert_eq!(
            lexical_normalize(Path::new("/../../etc")),
            PathBuf::from("/etc")
        );
        assert_eq!(
            lexical_normalize(Path::new("../usr/share")),
            PathBuf::from("../usr/share")
        );
        assert_eq!(
            lexical_normalize(Path::new("a/b/../../c")),
            PathBuf::from("c")
        );
        assert_eq!(
            lexical_normalize(Path::new("a/../../../c")),
            PathBuf::from("../../c")
        );
        assert_eq!(lexical_normalize(Path::new("/")), PathBuf::from("/"));
        assert_eq!(lexical_normalize(Path::new("a/./b")), PathBuf::from("a/b"));
    }
}
