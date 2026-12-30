//! Security Center depth: extra read-only probes (SSH server
//! config, SSH key permissions, passwordless sudo, writable PATH
//! entries) and durable state (privacy toggles, agent grants,
//! quarantine registry, hash-chained audit log) under a per-user
//! data directory.
//!
//! Same honesty contract as the rest of the crate: a probe that
//! cannot read its evidence says "not verified", never guesses.
//! Parsers are pure functions over config text so they are tested
//! without touching the host. Persistence writes atomically with
//! `0600` permissions on unix; a tampered audit log fails to load
//! loudly instead of being silently reset (resetting it would
//! destroy exactly the evidence the chain exists to preserve).

use std::path::{Path, PathBuf};

use crate::{AgentPolicy, AuditLog, Category, Check, PrivacySettings, QuarantineStore, Status};

/// Invisible/format characters that can split a keyword for a
/// human reader while the real parser sees a different token
/// (or rejects the file). Their presence in judged config text
/// bars a Protected claim.
fn format_char(c: char) -> bool {
    crate::is_format_char(c)
}

/// Evidence strings are displayed and logged; strip control /
/// bidi-format characters and keep them single-line so a
/// hostile path or config name cannot spoof the report.
fn sanitize_evidence(evidence: &str) -> String {
    let clean = crate::sanitize_display(evidence, 256);
    if clean.is_empty() {
        "evidence not named".to_string()
    } else {
        clean
    }
}

/// Same sanitization for paths in persistence errors: a state
/// directory name containing newlines or bidi controls must not
/// forge extra log lines or reorder the message.
fn sanitize_path_display(path: &Path) -> String {
    crate::sanitize_display(&path.to_string_lossy(), 256)
}

fn sanitize_error(error: &str) -> String {
    crate::sanitize_display(error, 512)
}

/// Effective uid of this process (unix). Ownership trust keys
/// off this, never off `$HOME`'s owner: `HOME` is
/// caller-controlled environment.
#[cfg(unix)]
fn effective_uid() -> u32 {
    foundation::fs::effective_uid()
}

/// Root or the effective user: the only owners whose files and
/// directories cannot be rewritten by another local user.
#[cfg(unix)]
fn trusted_owner(uid: u32) -> bool {
    uid == 0 || uid == effective_uid()
}

/// First writability/ownership problem among `path`'s
/// ancestors, or `None`. An ancestor another user owns, or
/// that is group/other-writable, lets that user replace the
/// entry below it — except a sticky-bit directory (like
/// `/tmp`) owned by a trusted user, where only the entry's
/// owner can remove it, provided the entry itself is
/// trusted-owned. `path` should be canonicalized by the
/// caller when symlink ancestors must be resolved first;
/// a symlink ancestor seen here is itself a problem.
#[cfg(unix)]
fn ancestor_problem(path: &Path) -> Option<String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut child = path.to_path_buf();
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let meta = match std::fs::symlink_metadata(ancestor) {
            Ok(m) => m,
            Err(_) => {
                return Some(format!(
                    "ancestor {} could not be stat-ed",
                    sanitize_path_display(ancestor)
                ));
            }
        };
        if meta.file_type().is_symlink() {
            return Some(format!(
                "ancestor {} is a symlink",
                sanitize_path_display(ancestor)
            ));
        }
        if !meta.is_dir() {
            return Some(format!(
                "ancestor {} is not a directory",
                sanitize_path_display(ancestor)
            ));
        }
        let mode = meta.permissions().mode();
        let writable = mode & 0o022 != 0;
        if writable {
            let sticky = mode & 0o1000 != 0;
            let child_trusted = std::fs::symlink_metadata(&child)
                .map(|m| trusted_owner(m.uid()))
                .unwrap_or(false);
            if !(sticky && trusted_owner(meta.uid()) && child_trusted) {
                return Some(format!(
                    "ancestor {} is group/other-writable (mode {:o}) without sticky-bit protection for a trusted-owned entry",
                    sanitize_path_display(ancestor),
                    mode & 0o7777
                ));
            }
        } else if !trusted_owner(meta.uid()) {
            return Some(format!(
                "ancestor {} is owned by uid {} (not root or you), so its owner can replace entries in it",
                sanitize_path_display(ancestor),
                meta.uid()
            ));
        }
        child = ancestor.to_path_buf();
    }
    None
}

// ------------------------------------------------------------ SSH server

/// Split one sshd directive line into keyword and raw value.
/// OpenSSH grammar: keyword, then whitespace and/or exactly
/// one `=`, then the value. A second `=` (`Key==no`,
/// `Key = = no`) is part of the value token, never trimmed
/// away — judging it as `no` would mint Protected from a
/// malformed directive sshd itself rejects/misreads.
fn sshd_split(line: &str) -> Option<(&str, &str)> {
    let idx = line.find(['=', ' ', '\t'])?;
    let (k, rest) = line.split_at(idx);
    let rest = rest.trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    Some((k, rest.trim_start_matches([' ', '\t'])))
}

fn sshd_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    // sshd_config: first obtained value wins; `Match` blocks end
    // the global section for our purposes. Keywords are
    // case-insensitive and may use `=` or whitespace.
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = match sshd_split(line) {
            Some(pair) => pair,
            None => continue,
        };
        if k.eq_ignore_ascii_case("match") {
            break;
        }
        if k.eq_ignore_ascii_case(key) {
            return Some(v.split_whitespace().next().unwrap_or(""));
        }
    }
    None
}

fn sshd_value_any<'a>(text: &'a str, keys: &[&str]) -> Option<&'a str> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = match sshd_split(line) {
            Some(pair) => pair,
            None => continue,
        };
        if k.eq_ignore_ascii_case("match") {
            break;
        }
        if keys.iter().any(|key| k.eq_ignore_ascii_case(key)) {
            return Some(v.split_whitespace().next().unwrap_or(""));
        }
    }
    None
}

/// Judge an sshd_config's global section. `None` text = file not
/// readable / not present; the caller decides which that was.
pub fn check_from_sshd_config(text: Option<&str>, evidence: &str) -> Check {
    let cat = Category::Account;
    if text.is_some_and(|t| t.len() > 1024 * 1024) {
        return Check::new(
            "ssh-server", cat, "SSH server", Status::Unknown,
            "The SSH server config exceeds the bounded parse limit, so remote sign-in settings are not verified.",
            sanitize_evidence(evidence), None,
        );
    }
    let Some(text) = text else {
        return Check::new(
            "ssh-server", cat, "SSH server", Status::Unknown,
            "No readable SSH server config was found, so remote sign-in settings are not verified. If you do not use SSH, confirm the server is off in system settings.",
            sanitize_evidence(evidence),
            Some("If SSH is unused, disable the SSH server; if used, prefer key-only sign-in.".into()),
        );
    };
    // An Include processed before these keys wins (first value
    // wins in sshd), and included files are not read here: any
    // Include in the global section makes the effective config
    // unverified rather than Protected.
    let has_include = text
        .lines()
        .take_while(|l| {
            !l.trim()
                .split(['=', ' ', '\t'])
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("match"))
        })
        .any(|l| {
            l.trim()
                .split(['=', ' ', '\t'])
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("include"))
        });
    if has_include {
        return Check::new(
            "ssh-server", cat, "SSH server", Status::Unknown,
            "The SSH server config includes other files (Include directive) whose settings take precedence and were not evaluated here, so remote sign-in settings are not verified.",
            sanitize_evidence(evidence),
            Some("Review the included sshd_config.d files, ideally key-only sign-in with PermitRootLogin prohibit-password.".into()),
        );
    }
    // A Match block can re-enable password auth per user/host;
    // its contents are not evaluated, so it bars Protected.
    let has_match = text.lines().any(|l| {
        l.trim()
            .split(['=', ' ', '\t'])
            .next()
            .is_some_and(|k| k.eq_ignore_ascii_case("match"))
    });
    // Relevant directives must be syntactically single-valued:
    // `PasswordAuthentication no extra`, a bare first occurrence,
    // or duplicates make the effective config unverified.
    // Alias spellings form one group: KbdInteractive + its
    // deprecated ChallengeResponse alias together are a
    // duplicate, not two independent settings.
    let relevant: &[&[&str]] = &[
        &["PermitRootLogin"],
        &["PasswordAuthentication"],
        &["PermitEmptyPasswords"],
        &[
            "KbdInteractiveAuthentication",
            "ChallengeResponseAuthentication",
        ],
        &["PubkeyAuthentication"],
        &["GSSAPIAuthentication"],
        &["HostbasedAuthentication"],
        &["KerberosAuthentication"],
        &["AuthenticationMethods"],
    ];
    let mut malformed_relevant = false;
    for keys in relevant {
        let mut seen = 0;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = sshd_split(line) else {
                if keys.iter().any(|key| line.eq_ignore_ascii_case(key)) {
                    malformed_relevant = true;
                }
                continue;
            };
            if k.eq_ignore_ascii_case("match") {
                break;
            }
            if keys.iter().any(|key| k.eq_ignore_ascii_case(key)) {
                seen += 1;
                if v.split_whitespace().count() != 1 {
                    malformed_relevant = true;
                }
            }
        }
        if seen > 1 {
            malformed_relevant = true;
        }
    }
    let root = sshd_value(text, "PermitRootLogin");
    let password = sshd_value(text, "PasswordAuthentication");
    let empty_pw = sshd_value(text, "PermitEmptyPasswords");
    // ChallengeResponseAuthentication is the deprecated alias
    // of KbdInteractiveAuthentication, not a separate setting:
    // whichever spelling appears first is the effective value,
    // so an early alias `yes` is not undone by a later `no`.
    let kbd = sshd_value_any(
        text,
        &[
            "KbdInteractiveAuthentication",
            "ChallengeResponseAuthentication",
        ],
    );
    let pubkey = sshd_value(text, "PubkeyAuthentication");
    // Alternate sign-in paths bypass the password/pubkey pair:
    // GSSAPI/hostbased/Kerberos, or an AuthenticationMethods
    // list naming anything but publickey alone.
    let alt_auth_off = [
        "GSSAPIAuthentication",
        "HostbasedAuthentication",
        "KerberosAuthentication",
    ]
    .iter()
    .all(|k| sshd_value(text, k).is_none_or(|v| v.eq_ignore_ascii_case("no")))
        && sshd_value(text, "AuthenticationMethods")
            .is_none_or(|v| v.eq_ignore_ascii_case("publickey"));
    let root_bad = matches!(root, Some(v) if v.eq_ignore_ascii_case("yes"));
    let empty_bad = matches!(empty_pw, Some(v) if v.eq_ignore_ascii_case("yes"));
    if root_bad || empty_bad {
        let what = if root_bad {
            "direct root sign-in over SSH is allowed"
        } else {
            "SSH allows empty passwords"
        };
        return Check::new(
            "ssh-server", cat, "SSH server", Status::AtRisk,
            format!("The SSH server config says {what}. Anyone who can reach this device can try to sign in as an administrator."),
            sanitize_evidence(evidence),
            Some("Set PermitRootLogin to prohibit-password (or no) and PermitEmptyPasswords to no, then restart sshd.".into()),
        );
    }
    // Keyboard-interactive via PAM is password sign-in by
    // another name even when PasswordAuthentication is off.
    if matches!(kbd, Some(v) if v.eq_ignore_ascii_case("yes"))
        && matches!(password, Some(v) if v.eq_ignore_ascii_case("no"))
    {
        return Check::new(
            "ssh-server", cat, "SSH server", Status::Attention,
            "SSH password sign-in is off but keyboard-interactive (PAM) sign-in is on, so the account password is still reachable from the network.",
            sanitize_evidence(evidence),
            Some("Set KbdInteractiveAuthentication no for key-only sign-in.".into()),
        );
    }
    if matches!(pubkey, Some(v) if v.eq_ignore_ascii_case("no"))
        && matches!(password, Some(v) if v.eq_ignore_ascii_case("no"))
    {
        return Check::new(
            "ssh-server", cat, "SSH server", Status::Attention,
            "SSH has both password and public-key sign-in disabled in this config; remote sign-in may be impossible or depend on another mechanism not evaluated here.",
            sanitize_evidence(evidence),
            Some("Enable PubkeyAuthentication for key-based sign-in.".into()),
        );
    }
    // Protected requires every password path explicitly off:
    // absent KbdInteractiveAuthentication defaults to yes on
    // common OpenSSH builds (PAM password by another name).
    // Directives that decide who may sign in, or run a command
    // at sign-in, are not evaluated here: an AuthorizedKeysCommand
    // or trusted CA can admit keys this check never saw, and a
    // nonstandard AuthorizedKeysFile moves the key list somewhere
    // unvouched. Their presence bars Protected.
    let standard_key_files = [".ssh/authorized_keys", ".ssh/authorized_keys2"];
    // Every token of every AuthorizedKeysFile occurrence must
    // be a standard path, exactly once: a second path (or a
    // second directive) is another key list never vouched for,
    // and first-token judging would call it standard.
    // PermitUserEnvironment likewise must be single-valued.
    // Unicode whitespace is not sshd grammar (space/tab only):
    // a NBSP-indented directive is malformed evidence, never
    // trim-repaired into the judged config.
    let directive_tokens = |key: &str| -> Vec<Vec<&str>> {
        let mut out = Vec::new();
        for line in text.lines() {
            let line = line.trim_matches([' ', '\t']);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = sshd_split(line) else {
                continue;
            };
            if k.eq_ignore_ascii_case("match") {
                break;
            }
            if k.eq_ignore_ascii_case(key) {
                out.push(v.split([' ', '\t']).filter(|t| !t.is_empty()).collect());
            }
        }
        out
    };
    let key_file_rows = directive_tokens("AuthorizedKeysFile");
    let key_files_unverified = key_file_rows.len() > 1
        || key_file_rows.iter().any(|tokens| {
            // Only two standard paths exist; more tokens is
            // unverified outright, and capping here keeps the
            // duplicate scan below off hostile 500k-token rows.
            tokens.len() > 2
                || tokens.is_empty()
                || tokens.iter().any(|t| {
                    !standard_key_files.contains(t)
                        && !standard_key_files.iter().any(|f| *t == format!("%h/{f}"))
                })
                || tokens
                    .iter()
                    .enumerate()
                    .any(|(i, t)| tokens[..i].contains(t))
        });
    let permit_env_rows = directive_tokens("PermitUserEnvironment");
    let auth_deciding_unverified = text.chars().any(format_char)
        || text
            .chars()
            .any(|c| c.is_whitespace() && !matches!(c, ' ' | '\t' | '\n' | '\r'))
        || key_files_unverified
        || permit_env_rows.len() > 1
        || permit_env_rows.iter().any(|tokens| tokens.len() != 1)
        || [
            "AuthorizedKeysCommand",
            "AuthorizedKeysCommandUser",
            "AuthorizedPrincipalsCommand",
            "AuthorizedPrincipalsCommandUser",
            "AuthorizedPrincipalsFile",
            "TrustedUserCAKeys",
            "ForceCommand",
        ]
        .iter()
        .any(|k| sshd_value(text, k).is_some())
        || matches!(sshd_value(text, "PermitUserEnvironment"), Some(v) if !v.eq_ignore_ascii_case("no"));
    let explicitly_key_only = !has_match
        && !auth_deciding_unverified
        && alt_auth_off
        && !malformed_relevant
        && matches!(password, Some(v) if v.eq_ignore_ascii_case("no"))
        && matches!(kbd, Some(v) if v.eq_ignore_ascii_case("no"))
        && matches!(empty_pw, Some(v) if v.eq_ignore_ascii_case("no"))
        && matches!(pubkey, Some(v) if v.eq_ignore_ascii_case("yes"))
        && matches!(root, Some(v) if ["no", "prohibit-password", "forced-commands-only"]
            .iter()
            .any(|ok| v.eq_ignore_ascii_case(ok)));
    match password {
        Some(v) if v.eq_ignore_ascii_case("no") && explicitly_key_only => Check::new(
            "ssh-server", cat, "SSH server", Status::Protected,
            "SSH password and keyboard-interactive sign-in are explicitly off, empty passwords are refused, public-key sign-in is on, and direct root password sign-in is not allowed.",
            sanitize_evidence(evidence), None,
        ),
        Some(v) if v.eq_ignore_ascii_case("no") => Check::new(
            "ssh-server", cat, "SSH server", Status::Attention,
            "SSH PasswordAuthentication is off, but key-only sign-in is not fully verified: keyboard-interactive, empty-password, public-key, root-login, Match-block, or directive syntax could still allow password sign-in or make the config invalid.",
            sanitize_evidence(evidence),
            Some("Set KbdInteractiveAuthentication no, PermitEmptyPasswords no, PubkeyAuthentication yes, and PermitRootLogin prohibit-password (or no); review any Match blocks.".into()),
        ),
        Some(v) if v.eq_ignore_ascii_case("yes") => Check::new(
            "ssh-server", cat, "SSH server", Status::Attention,
            "SSH accepts password sign-in, so the account password is reachable from the network. Key-only sign-in removes password guessing entirely.",
            sanitize_evidence(evidence),
            Some("Install an SSH key, then set PasswordAuthentication no.".into()),
        ),
        _ => Check::new(
            "ssh-server", cat, "SSH server", Status::Unknown,
            "The SSH config does not set PasswordAuthentication explicitly; the compiled-in default (usually yes) was not verified, so no claim is made.",
            sanitize_evidence(evidence),
            Some("Set PasswordAuthentication explicitly, ideally no with key sign-in.".into()),
        ),
    }
}

// ------------------------------------------------------------ SSH keys

/// Judge `~/.ssh` permissions from observed unix modes.
/// `dir_mode: None` = no `.ssh` directory (nothing to protect).
/// `private_keys` = (file name, mode) for files that look like
/// private keys (not `.pub`, not config/known_hosts).
pub fn check_from_ssh_key_perms(dir_mode: Option<u32>, private_keys: &[(String, u32)]) -> Check {
    check_from_ssh_key_perms_detailed(dir_mode, private_keys, &[])
}

/// As above, plus honest loose reasons observed by the probe
/// (foreign owner, writable ancestor, symlinked login file):
/// each reason states the actual problem instead of faking a
/// mode-bit finding the file does not have.
fn check_from_ssh_key_perms_detailed(
    dir_mode: Option<u32>,
    private_keys: &[(String, u32)],
    loose_reasons: &[String],
) -> Check {
    let cat = Category::Account;
    let Some(dir_mode) = dir_mode else {
        return Check::new(
            "ssh-keys", cat, "SSH keys", Status::Unknown,
            "No ~/.ssh directory was found, so there are no SSH keys to check. That is fine if you do not use SSH keys.",
            "~/.ssh absent".to_string(), None,
        );
    };
    // Type bits, when present, must say what the caller claims:
    // a regular-file mode is not a private directory, a symlink
    // mode is not a key file, and duplicate/empty/spoofed names
    // cannot vouch for distinct key files.
    let dir_type = dir_mode & 0o170000;
    let mut names: Vec<&str> = private_keys.iter().map(|(n, _)| n.as_str()).collect();
    names.sort_unstable();
    if (dir_type != 0 && dir_type != 0o040000)
        || names.windows(2).any(|w| w[0] == w[1])
        || private_keys.iter().any(|(name, mode)| {
            name.is_empty() || name.chars().any(format_char) || {
                let t = mode & 0o170000;
                t != 0 && t != 0o100000
            }
        })
    {
        return Check::new(
            "ssh-keys", cat, "SSH keys", Status::Unknown,
            "The observed ~/.ssh entries do not have the file types or distinct names expected of a key directory, so SSH key permissions are not verified.",
            "~/.ssh permission bits".to_string(), None,
        );
    }
    if private_keys.len() > 4096 {
        return Check::new(
            "ssh-keys", cat, "SSH keys", Status::Unknown,
            "More SSH key entries were supplied than the bounded probe verifies, so SSH key permissions are not verified.",
            "~/.ssh permission bits".to_string(), None,
        );
    }
    let loose_dir = dir_mode & 0o077 != 0;
    let loose_total = private_keys
        .iter()
        .filter(|(_, mode)| mode & 0o077 != 0)
        .count();
    let mut loose_keys: Vec<String> = private_keys
        .iter()
        .filter(|(_, mode)| mode & 0o077 != 0)
        .take(8)
        .map(|(name, mode)| {
            format!(
                "{} (mode {:o})",
                crate::sanitize_display(name, 64),
                mode & 0o777
            )
        })
        .collect();
    if loose_total > loose_keys.len() {
        loose_keys.push(format!("and {} more", loose_total - loose_keys.len()));
    }
    if loose_dir || !loose_keys.is_empty() || !loose_reasons.is_empty() {
        let mut parts = Vec::new();
        if loose_dir {
            parts.push(format!("~/.ssh itself is mode {:o}", dir_mode & 0o777));
        }
        if !loose_keys.is_empty() {
            parts.push(format!(
                "private key file(s) accessible by group/other: {}",
                loose_keys.join(", ")
            ));
        }
        parts.extend(loose_reasons.iter().take(8).cloned());
        if loose_reasons.len() > 8 {
            parts.push(format!("and {} more problem(s)", loose_reasons.len() - 8));
        }
        return Check::new(
            "ssh-keys", cat, "SSH keys", Status::AtRisk,
            format!("SSH key material or login-deciding files are exposed to other local users ({}). A copied private key signs in as you wherever it is accepted, and a writable authorized_keys/config decides who may sign in.", parts.join("; ")),
            "~/.ssh permission bits".to_string(),
            Some("chmod 700 ~/.ssh and chmod 600 on private key files; fix ownership/ancestors named above; rotate any key that was exposed.".into()),
        );
    }
    Check::new(
        "ssh-keys", cat, "SSH keys", Status::Protected,
        format!(
            "~/.ssh is private (mode {:o}) and {} private key file(s) are owner-only, with no ownership or ancestor problem observed. Key passphrases were not checked.",
            dir_mode & 0o777,
            private_keys.len()
        ),
        "~/.ssh permission bits".to_string(), None,
    )
}

/// A login-deciding file in `~/.ssh` (`config`,
/// `authorized_keys`, `known_hosts`) is loose when it is a
/// symlink (its target's directory writability is not vouched
/// for here), owned by someone else (they can rewrite it
/// whatever the mode says), or group/other-writable.
fn ssh_login_file_loose(is_symlink: bool, owner_matches: bool, mode: u32) -> bool {
    is_symlink || !owner_matches || mode & 0o022 != 0
}

#[cfg(unix)]
fn probe_ssh_keys() -> Check {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let unknown = |why: String| {
        Check::new(
            "ssh-keys",
            Category::Account,
            "SSH keys",
            Status::Unknown,
            why,
            "~/.ssh permission bits".to_string(),
            None,
        )
    };
    // HOME unset/relative: ownership cannot be established, so
    // this is unverified — never a synthetic AtRisk.
    let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
        return unknown(
            "HOME is not set, so SSH key ownership and permissions are not verified.".into(),
        );
    };
    let home = PathBuf::from(home);
    if !home.is_absolute() {
        return unknown(
            "HOME is not an absolute path, so SSH key ownership and permissions are not verified."
                .into(),
        );
    }
    match std::fs::symlink_metadata(&home) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return unknown(
                "The home directory is a symlink or not a directory, so SSH key permissions are not verified."
                    .into(),
            );
        }
        Ok(m) if !trusted_owner(m.uid()) => {
            return unknown(format!(
                "The home directory is owned by uid {} (not root or you), so SSH key ownership is not verified.",
                m.uid()
            ));
        }
        Ok(_) => {}
        Err(_) => {
            return unknown(
                "The home directory could not be stat-ed, so SSH key permissions are not verified."
                    .into(),
            );
        }
    }
    let dir = home.join(".ssh");
    // A symlinked or non-directory ~/.ssh is not vouched for:
    // its target owner controls authorized_keys regardless of mode.
    let dir_meta = match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return unknown(
                "~/.ssh is a symlink or not a directory, so SSH key permissions are not verified."
                    .into(),
            );
        }
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return check_from_ssh_key_perms(None, &[]);
        }
        Err(_) => {
            return unknown(
                "~/.ssh could not be stat-ed, so SSH key permissions are not verified.".into(),
            );
        }
    };
    let mut loose: Vec<String> = Vec::new();
    if !trusted_owner(dir_meta.uid()) {
        loose.push(format!(
            "~/.ssh is owned by uid {} (not root or you)",
            dir_meta.uid()
        ));
    }
    // Home mode/owner and every ancestor above ~/.ssh: a
    // group/other-writable or other-owned ancestor lets that
    // user replace ~/.ssh wholesale (sticky exception aside).
    if let Some(problem) = ancestor_problem(&dir) {
        loose.push(problem);
    }
    let mut keys = Vec::new();
    match std::fs::read_dir(&dir) {
        Ok(entries) => {
            let mut count = 0usize;
            for e in entries {
                count += 1;
                if count > 4096 {
                    return unknown(
                        "~/.ssh has too many entries to verify within the bounded probe.".into(),
                    );
                }
                let Ok(e) = e else {
                    return unknown("An entry in ~/.ssh could not be read, so SSH key permissions are not verified.".into());
                };
                let name = e.file_name().to_string_lossy().into_owned();
                let shown = crate::sanitize_display(&name, 64);
                // authorized_keys/config/known_hosts are not key
                // material, but write access to them is
                // login-equivalent (add a key / ProxyCommand /
                // forged host key). Judge symlink and owner as
                // well as mode, with the actual reason named.
                if matches!(
                    name.as_str(),
                    "config"
                        | "authorized_keys"
                        | "authorized_keys2"
                        | "known_hosts"
                        | "known_hosts2"
                        | "known_hosts.old"
                        | "environment"
                ) {
                    match std::fs::symlink_metadata(e.path()) {
                        Ok(m) if m.is_file() || m.file_type().is_symlink() => {
                            if ssh_login_file_loose(
                                m.file_type().is_symlink(),
                                trusted_owner(m.uid()),
                                m.permissions().mode(),
                            ) {
                                if m.file_type().is_symlink() {
                                    loose.push(format!(
                                        "{shown} is a symlink (its target's writability is not vouched for)"
                                    ));
                                } else if !trusted_owner(m.uid()) {
                                    loose.push(format!(
                                        "{shown} is owned by uid {} (not root or you)",
                                        m.uid()
                                    ));
                                } else {
                                    loose.push(format!(
                                        "{shown} is group/other-writable (mode {:o})",
                                        m.permissions().mode() & 0o777
                                    ));
                                }
                            }
                        }
                        Ok(_) => {
                            return unknown(format!(
                                "{shown} in ~/.ssh is not a regular file, so SSH key permissions are not verified."
                            ));
                        }
                        Err(_) => {
                            return unknown("A file in ~/.ssh could not be stat-ed, so SSH key permissions are not verified.".into());
                        }
                    }
                    continue;
                }
                if name.ends_with(".pub") {
                    // A `.pub` name is not proof of public
                    // material: sniff the header, and a private
                    // key hiding under a .pub name is judged as
                    // a private key below.
                    match std::fs::metadata(e.path()) {
                        Ok(m) if m.is_file() => {}
                        Ok(_) => {
                            return unknown(format!(
                                "{shown} in ~/.ssh is not a regular file, so SSH key permissions are not verified."
                            ));
                        }
                        Err(_) => {
                            return unknown("A file in ~/.ssh could not be stat-ed, so SSH key permissions are not verified.".into());
                        }
                    }
                    let head = {
                        // O_NONBLOCK: a FIFO swapped in after the
                        // stat cannot hang the sniff open; fstat
                        // re-checks the opened inode is a file.
                        let mut opts = std::fs::OpenOptions::new();
                        opts.read(true);
                        #[cfg(any(target_os = "linux", target_os = "android"))]
                        {
                            use std::os::unix::fs::OpenOptionsExt;
                            opts.custom_flags(0o4000);
                        }
                        #[cfg(any(target_os = "macos", target_os = "ios"))]
                        {
                            use std::os::unix::fs::OpenOptionsExt;
                            opts.custom_flags(0x0004);
                        }
                        opts.open(e.path()).and_then(|mut f| {
                            if !f.metadata().is_ok_and(|m| m.is_file()) {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "not a regular file",
                                ));
                            }
                            let mut buf = Vec::new();
                            f.by_ref().take(8192).read_to_end(&mut buf)?;
                            Ok(buf)
                        })
                    };
                    match head {
                        Ok(bytes) => {
                            let private_header = bytes
                                .windows(b"PRIVATE KEY-----".len())
                                .any(|w| w == b"PRIVATE KEY-----");
                            if !private_header {
                                continue;
                            }
                            loose.push(format!(
                                "{shown} contains a private-key header despite its .pub name"
                            ));
                        }
                        Err(_) => {
                            return unknown(format!(
                                "{shown} in ~/.ssh could not be read, so SSH key permissions are not verified."
                            ));
                        }
                    }
                }
                // Private-key candidate (including a sniffed .pub).
                let link_meta = match std::fs::symlink_metadata(e.path()) {
                    Ok(m) => m,
                    Err(_) => {
                        return unknown("A file in ~/.ssh could not be stat-ed, so SSH key permissions are not verified.".into());
                    }
                };
                if link_meta.is_dir() {
                    // config.d / key subdirectories can hold
                    // login-deciding files this probe does not
                    // read; do not vouch past them.
                    return unknown("~/.ssh contains a subdirectory whose contents were not verified, so SSH key permissions are not verified.".into());
                }
                let target = if link_meta.file_type().is_symlink() {
                    match std::fs::canonicalize(e.path()) {
                        Ok(target) => {
                            // A symlinked key is only as private
                            // as every ancestor of its target.
                            if let Some(problem) = ancestor_problem(&target) {
                                loose.push(format!("{shown} symlink target: {problem}"));
                            }
                            target
                        }
                        Err(_) => {
                            return unknown(format!(
                                "{shown} is a dangling symlink, so SSH key permissions are not verified."
                            ));
                        }
                    }
                } else {
                    e.path()
                };
                match std::fs::metadata(&target) {
                    Ok(m) if m.is_file() => {
                        if !trusted_owner(m.uid()) {
                            loose.push(format!(
                                "{shown} is owned by uid {} (not root or you)",
                                m.uid()
                            ));
                        }
                        keys.push((name, m.permissions().mode()));
                    }
                    Ok(_) => {
                        return unknown(format!(
                            "{shown} in ~/.ssh is not a regular file, so SSH key permissions are not verified."
                        ));
                    }
                    Err(_) => {
                        return unknown("A file in ~/.ssh could not be stat-ed, so SSH key permissions are not verified.".into());
                    }
                }
            }
        }
        Err(_) => {
            return unknown(
                "~/.ssh could not be listed, so SSH key permissions are not verified.".into(),
            );
        }
    }
    keys.sort();
    check_from_ssh_key_perms_detailed(Some(dir_meta.permissions().mode()), &keys, &loose)
}

// ------------------------------------------------------------ sudo

/// One surviving passwordless grant after last-match merging.
struct SudoGrant {
    principal: String,
    host: String,
    /// Normalized runas user the grant applies to (`root`
    /// when unspecified, sudo's default). A PASSWD spec for a
    /// different runas user must not cancel this grant.
    runas: String,
    /// Command tokens granted without a password; `all`
    /// dominates (a later PASSWD for one command does not
    /// cancel NOPASSWD for everything else).
    commands: Vec<String>,
    all: bool,
}

/// Strip an inline comment and quoted arguments from a sudoers
/// spec before tag scanning: `NOPASSWD:` inside a comment or a
/// quoted command argument is not a tag. Quoted segments become
/// a placeholder token so a quoted command still counts as a
/// command. A leading `#uid`/`#%gid` user spec is not a comment.
fn strip_sudo_noise(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    while let Some(c) = chars.next() {
        if escaped {
            if !in_single && !in_double {
                out.push(c);
            }
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            }
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                out.push_str(" quoted ");
            }
            '"' => {
                in_double = true;
                out.push_str(" quoted ");
            }
            '#' => {
                let at_start = out.trim().is_empty();
                let uid_spec = at_start
                    && chars
                        .peek()
                        .is_some_and(|next| next.is_ascii_digit() || *next == '%');
                if uid_spec {
                    out.push(c);
                } else if at_start || out.ends_with([' ', '\t']) {
                    break;
                } else {
                    out.push(c);
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// Tokenize a `Defaults` option list: whitespace/comma
/// separated outside quotes, quoted text kept (spaces inside
/// quotes become `\u{1}` so list values stay one token), and
/// spaced assignments (`key = value`, `key += value`) merged.
fn defaults_options(text: &str) -> Vec<String> {
    let mut raw: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for c in text.chars() {
        if escaped {
            cur.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            } else if c == ' ' || c == '\t' {
                cur.push('\u{1}');
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == ' ' || c == '\t' {
                cur.push('\u{1}');
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            ' ' | '\t' | ',' => {
                if !cur.is_empty() {
                    raw.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        raw.push(cur);
    }
    let mut options: Vec<String> = Vec::new();
    for token in raw {
        let merge = options.last().is_some_and(|prev: &String| {
            prev.ends_with('=') || token.starts_with('=') || token == "+="
        });
        if merge {
            if let Some(prev) = options.last_mut() {
                prev.push_str(&token);
                continue;
            }
        }
        options.push(token);
    }
    options
}

/// Dangerous `Defaults` options: settings that weaken sudo
/// authentication or command lookup without any NOPASSWD tag.
fn dangerous_defaults(line: &str, dangerous: &mut Vec<String>) {
    let rest = line.strip_prefix("Defaults").unwrap_or("");
    // Skip an optional scope (`Defaults:user`, `@host`, `>runas`,
    // `!command`) up to the first whitespace.
    let options_text = if rest.starts_with([':', '@', '>', '!']) {
        rest.split_once([' ', '\t']).map(|(_, o)| o).unwrap_or("")
    } else {
        rest
    };
    for option in defaults_options(options_text) {
        if option == "!authenticate" {
            dangerous.push("Defaults !authenticate (sudo never asks for a password)".into());
        } else if option == "!env_reset" {
            dangerous.push(
                "Defaults !env_reset (the caller's environment, including loader variables, reaches root commands)"
                    .into(),
            );
        } else if let Some(value) = option.strip_prefix("timestamp_timeout=") {
            if value.parse::<f64>().is_ok_and(|v| v < 0.0) {
                dangerous.push(format!(
                    "Defaults timestamp_timeout={} (the sudo timestamp never expires)",
                    crate::sanitize_display(value, 32)
                ));
            }
        } else if let Some(value) = option
            .strip_prefix("env_keep+=")
            .or_else(|| option.strip_prefix("env_keep="))
        {
            for var in value.split(['\u{1}', ' ', ',', ':']) {
                if var.starts_with("LD_") || var.starts_with("DYLD_") {
                    dangerous.push(format!(
                        "Defaults env_keep preserves {} (dynamic-loader injection into root commands)",
                        crate::sanitize_display(var, 64)
                    ));
                }
            }
        } else if let Some(value) = option.strip_prefix("secure_path=") {
            for component in value.split(':') {
                let writable = component.is_empty()
                    || component == "."
                    || !component.starts_with('/')
                    || ["/tmp", "/var/tmp", "/dev/shm", "/home/", "/Users/"]
                        .iter()
                        .any(|prefix| {
                            component == prefix.trim_end_matches('/')
                                || component.starts_with(prefix)
                        });
                if writable {
                    dangerous.push(format!(
                        "Defaults secure_path contains {} (relative or user-writable command directory)",
                        if component.is_empty() {
                            "(empty component = current directory)".to_string()
                        } else {
                            crate::sanitize_display(component, 128)
                        }
                    ));
                }
            }
        }
    }
}

/// Apply one flushed sudoers spec: NOPASSWD records a grant,
/// PASSWD removes the grant it covers (last-match), no tag is
/// ordinary passworded sudo and records nothing.
fn apply_sudo_spec(
    grants: &mut Vec<SudoGrant>,
    index: &mut std::collections::HashMap<(String, String, String), usize>,
    principal: &str,
    host: &str,
    runas: &str,
    tag: Option<bool>,
    commands: Vec<String>,
) {
    if commands.is_empty() {
        return;
    }
    // Indexed by (principal, host, runas): a hostile sudoers
    // with 100k distinct specs must not force a linear grant
    // scan (and per-command contains scan) per spec.
    let key = (principal.to_string(), host.to_string(), runas.to_string());
    match tag {
        Some(true) => {
            let all = commands.iter().any(|c| c == "ALL");
            match index.get(&key).copied() {
                Some(pos) => {
                    let grant = &mut grants[pos];
                    grant.all |= all;
                    let mut seen: std::collections::HashSet<String> =
                        grant.commands.iter().cloned().collect();
                    for command in commands {
                        if seen.insert(command.clone()) {
                            grant.commands.push(command);
                        }
                    }
                }
                None => {
                    index.insert(key, grants.len());
                    grants.push(SudoGrant {
                        principal: principal.to_string(),
                        host: host.to_string(),
                        runas: runas.to_string(),
                        commands,
                        all,
                    });
                }
            }
        }
        Some(false) => {
            if let Some(pos) = index.get(&key).copied() {
                if commands.iter().any(|c| c == "ALL") {
                    index.remove(&key);
                    grants.swap_remove(pos);
                    if pos < grants.len() {
                        // The element now at pos is the former last.
                        let cur = &grants[pos];
                        index.insert(
                            (cur.principal.clone(), cur.host.clone(), cur.runas.clone()),
                            pos,
                        );
                    }
                } else if !grants[pos].all {
                    let remove: std::collections::HashSet<&str> =
                        commands.iter().map(|c| c.as_str()).collect();
                    grants[pos]
                        .commands
                        .retain(|c| !remove.contains(c.as_str()));
                    if grants[pos].commands.is_empty() {
                        index.remove(&key);
                        grants.swap_remove(pos);
                        if pos < grants.len() {
                            let cur = &grants[pos];
                            index.insert(
                                (cur.principal.clone(), cur.host.clone(), cur.runas.clone()),
                                pos,
                            );
                        }
                    }
                }
            }
        }
        None => {}
    }
}

/// Judge sudoers text for passwordless grants. Comments and
/// quoted arguments do not count as tags; `Defaults` lines are
/// judged for dangerous options. Unreadable sudoers is the
/// common case unprivileged and is reported as not verified by
/// the caller.
pub fn check_from_sudoers(text: &str, evidence: &str) -> Check {
    check_from_sudoers_multi(&[text], evidence, false)
}

/// Parse each sudoers file separately — a line continuation
/// never crosses a file boundary — and merge grants in order,
/// so a later PASSWD spec for the same user/host overrides an
/// earlier NOPASSWD grant it covers (sudo's last-match rule,
/// approximated per principal/host/command).
fn check_from_sudoers_multi(texts: &[&str], evidence: &str, includedir_resolved: bool) -> Check {
    let cat = Category::Account;
    let total_len: usize = texts
        .iter()
        .map(|t| t.len())
        .fold(0usize, usize::saturating_add);
    if total_len > 4 * 1024 * 1024 {
        return Check::new(
            "sudo-nopasswd", cat, "Passwordless sudo", Status::Unknown,
            "The sudoers text exceeds the bounded parse limit, so passwordless grants past the cap are not verified.",
            sanitize_evidence(evidence), None,
        );
    }
    let total_lines: usize = texts
        .iter()
        .map(|t| t.lines().count())
        .fold(0usize, usize::saturating_add);
    if total_lines > 100_000 {
        return Check::new(
            "sudo-nopasswd", cat, "Passwordless sudo", Status::Unknown,
            "The sudoers text exceeds the bounded parse limit, so passwordless grants past the cap are not verified.",
            sanitize_evidence(evidence), None,
        );
    }
    let mut grants: Vec<SudoGrant> = Vec::new();
    let mut grant_index: std::collections::HashMap<(String, String, String), usize> =
        std::collections::HashMap::new();
    let mut dangerous: Vec<String> = Vec::new();
    let mut has_include = false;
    let mut incomplete = false;
    let format_bad = texts.iter().any(|text| {
        text.chars().any(|c| {
            (c != '\n' && format_char(c))
                || (c.is_whitespace() && !matches!(c, ' ' | '\t' | '\n' | '\r'))
        })
    });
    for text in texts {
        // Join line continuations within this file only.
        let mut logical: Vec<String> = Vec::new();
        for line in text.lines() {
            if let Some(prev) = logical.last_mut() {
                if prev.ends_with('\\') {
                    prev.pop();
                    prev.push_str(line.trim());
                    continue;
                }
            }
            logical.push(line.to_string());
        }
        if logical.last().is_some_and(|l| l.trim_end().ends_with('\\')) {
            // Continuation runs off the end of the file: the
            // spec is incomplete evidence, not verified absence.
            incomplete = true;
        }
        for line in &logical {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            // Include directives first: the legacy spelling starts
            // with '#', so checking comments first would swallow
            // `#include`/`#includedir` and report Protected over
            // grants that were never read. An includedir the
            // caller actually read and merged is resolved.
            let include_rest = line
                .strip_prefix('#')
                .or_else(|| line.strip_prefix('@'))
                .and_then(|rest| {
                    rest.strip_prefix("includedir")
                        .or_else(|| rest.strip_prefix("include"))
                });
            if let Some(rest) = include_rest {
                if rest.is_empty() || rest.starts_with([' ', '\t']) {
                    let path = rest.trim();
                    let resolved = includedir_resolved
                        && (path == "/etc/sudoers.d" || path == "/etc/sudoers.d/");
                    if !resolved {
                        has_include = true;
                    }
                    continue;
                }
            }
            if line.starts_with('#')
                && !line[1..].starts_with(|c: char| c.is_ascii_digit() || c == '%')
            {
                continue;
            }
            if line.starts_with("Defaults")
                && line["Defaults".len()..].starts_with([' ', '\t', ':', '@', '>', '!'])
            {
                dangerous_defaults(line, &mut dangerous);
                continue;
            }
            // User spec: principal and host from the left of
            // '=', tags and commands from the right, with
            // comments and quoted arguments stripped so a
            // NOPASSWD mention there is never a tag.
            let clean = strip_sudo_noise(line);
            let (left, right) = match clean.split_once('=') {
                Some((left, right)) => (left, right),
                None => (clean.as_str(), clean.as_str()),
            };
            let mut left_tokens = left.split_whitespace();
            let Some(principal) = left_tokens.next() else {
                continue;
            };
            if principal.starts_with("NOPASSWD") || principal.starts_with("PASSWD") {
                // A bare tag line is a fragment (e.g. the tail
                // of a continuation from another file), not a
                // user spec: incomplete evidence, not a grant.
                incomplete = true;
                continue;
            }
            let host = left_tokens.collect::<Vec<_>>().join(" ");
            // Colon-separated specs (`alice ALL = NOPASSWD: /bin/ls
            // : ALL = PASSWD: /bin/cat`) are separate host/command
            // specs: flush pending commands under the current
            // host/tag before a host change or tag change, or the
            // later PASSWD would hide the earlier NOPASSWD grant.
            let mut tag: Option<bool> = None;
            let mut cur_host = host;
            // Sudo's default runas user is root; an explicit
            // `(user)` / `(user:group)` list rebinds it. The
            // binding is part of the grant identity: PASSWD
            // for www-data does not cancel NOPASSWD for root.
            let mut cur_runas = "root".to_string();
            let mut pending: Vec<String> = Vec::new();
            let mut collecting_host: Option<Vec<String>> = None;
            let mut bare_tag: Option<bool> = None;
            for segment in right.split(',') {
                for raw_token in segment.split_whitespace() {
                    // Split `host=cmd`, `=cmd`, `host=` shapes at
                    // the spec boundary '=' (command arguments were
                    // already stripped of quotes; a bare '=' inside
                    // a command path is not valid sudoers).
                    let mut pieces: Vec<&str> = vec![raw_token];
                    if collecting_host.is_some() {
                        if let Some((a, b)) = raw_token.split_once('=') {
                            pieces = vec![a, "=", b];
                        }
                    }
                    for token in pieces {
                        if token.is_empty() {
                            continue;
                        }
                        if let Some(host_tokens) = &mut collecting_host {
                            if token == "=" {
                                cur_host = host_tokens.join(" ");
                                cur_runas = "root".to_string();
                                collecting_host = None;
                            } else {
                                host_tokens.push(token.to_string());
                            }
                            continue;
                        }
                        if token == ":" {
                            if let Some(new_tag) = bare_tag.take() {
                                if Some(new_tag) != tag {
                                    apply_sudo_spec(
                                        &mut grants,
                                        &mut grant_index,
                                        principal,
                                        &cur_host,
                                        &cur_runas,
                                        tag,
                                        std::mem::take(&mut pending),
                                    );
                                    tag = Some(new_tag);
                                }
                            } else {
                                apply_sudo_spec(
                                    &mut grants,
                                    &mut grant_index,
                                    principal,
                                    &cur_host,
                                    &cur_runas,
                                    tag,
                                    std::mem::take(&mut pending),
                                );
                                collecting_host = Some(Vec::new());
                            }
                            continue;
                        }
                        // Attached spec separator: `/bin/ls:` ends
                        // a spec, `:ALL` begins the next host list.
                        if let Some(command) = token.strip_suffix(':').filter(|c| c.contains('/')) {
                            pending.push(command.to_string());
                            apply_sudo_spec(
                                &mut grants,
                                &mut grant_index,
                                principal,
                                &cur_host,
                                &cur_runas,
                                tag,
                                std::mem::take(&mut pending),
                            );
                            collecting_host = Some(Vec::new());
                            continue;
                        }
                        if let Some(host_start) = token
                            .strip_prefix(':')
                            .filter(|h| !h.is_empty() && !h.contains('/'))
                        {
                            apply_sudo_spec(
                                &mut grants,
                                &mut grant_index,
                                principal,
                                &cur_host,
                                &cur_runas,
                                tag,
                                std::mem::take(&mut pending),
                            );
                            if let Some(host) = host_start.strip_suffix('=') {
                                cur_host = host.to_string();
                            } else {
                                collecting_host = Some(vec![host_start.to_string()]);
                            }
                            continue;
                        }
                        // Tag chains concatenate: NOEXEC:NOPASSWD:
                        // and SETENV:NOPASSWD:/bin/ls are valid
                        // sudoers. Consume every leading TAG:
                        // segment; the last auth tag wins, other
                        // tags are ignored, any remainder is the
                        // command.
                        let (new_tag, command): (Option<Option<bool>>, Option<&str>) = {
                            let mut rest = token;
                            let mut auth: Option<bool> = None;
                            let mut saw_tag = false;
                            while let Some((head, tail)) = rest.split_once(':') {
                                if head.is_empty()
                                    || !head.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
                                {
                                    break;
                                }
                                saw_tag = true;
                                match head {
                                    "NOPASSWD" => auth = Some(true),
                                    "PASSWD" => auth = Some(false),
                                    _ => {}
                                }
                                rest = tail;
                                if rest.is_empty() {
                                    break;
                                }
                            }
                            if saw_tag {
                                (auth.map(Some), (!rest.is_empty()).then_some(rest))
                            } else {
                                (None, None)
                            }
                        };
                        if new_tag.is_some() || command.is_some() {
                            if let Some(new_tag) = new_tag {
                                if new_tag != tag {
                                    apply_sudo_spec(
                                        &mut grants,
                                        &mut grant_index,
                                        principal,
                                        &cur_host,
                                        &cur_runas,
                                        tag,
                                        std::mem::take(&mut pending),
                                    );
                                    tag = new_tag;
                                }
                            }
                            if let Some(command) = command {
                                pending.push(command.to_string());
                            }
                            continue;
                        }
                        if token == "NOPASSWD" || token == "PASSWD" {
                            // Tag whose ':' is a separate token:
                            // the ':' branch applies it.
                            bare_tag = Some(token == "NOPASSWD");
                            continue;
                        }
                        if token.starts_with('(') {
                            // Runas list `(user)`, `(user:group)`,
                            // possibly with the tag attached:
                            // `(root)NOPASSWD:` — flush pending
                            // commands under the old binding first.
                            if let Some(close) = token.find(')') {
                                let inner = &token[1..close];
                                let user = inner.split(':').next().unwrap_or("");
                                if !user.is_empty() {
                                    apply_sudo_spec(
                                        &mut grants,
                                        &mut grant_index,
                                        principal,
                                        &cur_host,
                                        &cur_runas,
                                        tag,
                                        std::mem::take(&mut pending),
                                    );
                                    cur_runas = user.to_string();
                                }
                                let rest = &token[close + 1..];
                                if rest.is_empty() {
                                    continue;
                                }
                                // Attached tag chains parse exactly
                                // like bare ones: `(root)NOEXEC:
                                // NOPASSWD:/bin/ls` is a grant, not
                                // a token to drop. An unrecognized
                                // attached remainder is incomplete
                                // evidence, never silently discarded.
                                let mut chain = rest;
                                let mut saw_tag = false;
                                while let Some((head, tail)) = chain.split_once(':') {
                                    if head.is_empty()
                                        || !head
                                            .bytes()
                                            .all(|b| b.is_ascii_uppercase() || b == b'_')
                                    {
                                        break;
                                    }
                                    saw_tag = true;
                                    match head {
                                        "NOPASSWD" => tag = Some(true),
                                        "PASSWD" => tag = Some(false),
                                        "NOEXEC" | "EXEC" | "SETENV" | "NOSETENV" | "FOLLOW"
                                        | "NOFOLLOW" | "MAIL" | "NOMAIL" | "INTERCEPT"
                                        | "NOINTERCEPT" | "LOG_INPUT" | "NOLOG_INPUT"
                                        | "LOG_OUTPUT" | "NOLOG_OUTPUT" => {}
                                        _ => incomplete = true,
                                    }
                                    chain = tail;
                                    if chain.is_empty() {
                                        break;
                                    }
                                }
                                if saw_tag {
                                    if !chain.is_empty() {
                                        pending.push(chain.to_string());
                                    }
                                } else if chain.starts_with('/') || chain == "ALL" {
                                    pending.push(chain.to_string());
                                } else {
                                    incomplete = true;
                                }
                                continue;
                            }
                            continue;
                        }
                        if token.len() > 1
                            && token.ends_with(':')
                            && token[..token.len() - 1]
                                .chars()
                                .all(|c| c.is_ascii_uppercase() || c == '_')
                        {
                            continue; // other tag (NOEXEC:, ...)
                        }
                        if token == "=" {
                            incomplete = true;
                            continue;
                        }
                        pending.push(token.to_string());
                        if pending.len() > 4096 {
                            // Hostile command flood: bounded work,
                            // and past-cap grants are unverified.
                            incomplete = true;
                            pending.truncate(4096);
                        }
                    }
                }
                // Comma ends a command list but the tag carries to
                // the next segment; flush so a later tag/host in
                // the next segment cannot relabel these commands.
                apply_sudo_spec(
                    &mut grants,
                    &mut grant_index,
                    principal,
                    &cur_host,
                    &cur_runas,
                    tag,
                    std::mem::take(&mut pending),
                );
            }
            if collecting_host.is_some() {
                incomplete = true;
            }
        }
    }
    dangerous.sort();
    dangerous.dedup();
    if !grants.is_empty() || !dangerous.is_empty() {
        let mut parts: Vec<String> = Vec::new();
        if !grants.is_empty() {
            let mut who: Vec<String> = grants
                .iter()
                .map(|g| crate::sanitize_display(&g.principal, 64))
                .collect();
            who.sort();
            who.dedup();
            let who_total = who.len();
            who.truncate(8);
            if who_total > who.len() {
                who.push(format!("and {} more", who_total - who.len()));
            }
            parts.push(format!(
                "passwordless sudo is granted to: {} (any process running as that user can become root without a password prompt)",
                who.join(", ")
            ));
        }
        if !dangerous.is_empty() {
            let shown: Vec<&str> = dangerous.iter().take(8).map(|d| d.as_str()).collect();
            let suffix = if dangerous.len() > shown.len() {
                format!("; and {} more", dangerous.len() - shown.len())
            } else {
                String::new()
            };
            parts.push(format!(
                "dangerous sudo Defaults: {}{suffix}",
                shown.join("; ")
            ));
        }
        Check::new(
            "sudo-nopasswd", cat, "Passwordless sudo", Status::Attention,
            format!("Sudo configuration needs attention: {}.", parts.join("; ")),
            sanitize_evidence(evidence),
            Some("Remove NOPASSWD and dangerous Defaults unless this is a deliberate, scoped automation grant.".into()),
        )
    } else if format_bad {
        // A format/control character can split a tag for the
        // reader while sudo rejects (or reads differently) the
        // line: malformed evidence, not verified absence.
        Check::new(
            "sudo-nopasswd", cat, "Passwordless sudo", Status::Unknown,
            "The readable sudoers text contains invisible or control characters, so passwordless-sudo grants are not verified.",
            sanitize_evidence(evidence),
            Some("Review with sudo visudo and remove invisible characters.".into()),
        )
    } else if has_include {
        Check::new(
            "sudo-nopasswd", cat, "Passwordless sudo", Status::Unknown,
            "The readable sudoers text includes other files whose grants were not evaluated, so passwordless sudo is not verified.",
            sanitize_evidence(evidence),
            Some("Review included sudoers files with sudo visudo.".into()),
        )
    } else if incomplete {
        Check::new(
            "sudo-nopasswd", cat, "Passwordless sudo", Status::Unknown,
            "A sudoers spec ends in a line continuation at end of file, so passwordless-sudo grants are not verified.",
            sanitize_evidence(evidence),
            Some("Review with sudo visudo.".into()),
        )
    } else {
        Check::new(
            "sudo-nopasswd", cat, "Passwordless sudo", Status::Protected,
            "No passwordless sudo (NOPASSWD) grants or dangerous Defaults were found in the readable sudoers text. Included files under sudoers.d were checked only when readable.",
            sanitize_evidence(evidence), None,
        )
    }
}

/// Authority of a system config file (sshd_config, sudoers,
/// sudoers drop-ins): the file itself — following a symlink to
/// its target — must be a regular file owned by root and not
/// group/other-writable, under ancestors that are trusted-owned
/// and not group/other-writable (sticky exception aside). A
/// config another local user can rewrite cannot vouch for a
/// Protected claim, whatever its contents say. `None` = the
/// file is absent/unreadable (the caller already reports that
/// as unverified); `Some(reason)` = present but not authoritative.
#[cfg(unix)]
fn config_authority_problem(path: &Path) -> Option<String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let link_meta = std::fs::symlink_metadata(path).ok()?;
    let target = if link_meta.file_type().is_symlink() {
        match std::fs::canonicalize(path) {
            Ok(target) => target,
            Err(_) => {
                return Some(format!(
                    "{} is a symlink whose target could not be resolved",
                    sanitize_path_display(path)
                ));
            }
        }
    } else {
        path.to_path_buf()
    };
    let meta = match std::fs::metadata(&target) {
        Ok(m) => m,
        Err(_) => return None,
    };
    if !meta.is_file() {
        return Some(format!(
            "{} is not a regular file",
            sanitize_path_display(path)
        ));
    }
    if meta.uid() != 0 {
        return Some(format!(
            "{} is owned by uid {} (not root), so that user controls the config",
            sanitize_path_display(path),
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode();
    if mode & 0o022 != 0 {
        return Some(format!(
            "{} is group/other-writable (mode {:o})",
            sanitize_path_display(path),
            mode & 0o7777
        ));
    }
    // Ancestors of the canonical target: a writable or
    // other-owned directory above the config lets that user
    // swap the file the daemon reads.
    let canonical = std::fs::canonicalize(&target).unwrap_or(target);
    ancestor_problem(&canonical).map(|problem| {
        format!(
            "{} is not authoritative: {problem}",
            sanitize_path_display(path)
        )
    })
}

#[cfg(not(unix))]
fn config_authority_problem(_path: &Path) -> Option<String> {
    // No unix owner/mode model here; authority is not claimed
    // either way by these Linux-oriented probes.
    None
}

/// Cap a check whose config evidence is not authoritative:
/// Protected becomes Attention with the reason; an existing
/// finding stands, with the authority problem appended.
fn cap_for_authority(check: Check, problem: Option<String>) -> Check {
    let Some(problem) = problem else {
        return check;
    };
    match check.status {
        Status::Protected => Check::new(
            check.id,
            check.category,
            check.title,
            Status::Attention,
            format!(
                "{} However, the config is not authoritative: {problem}, so the settings above are not verified.",
                check.detail
            ),
            check.evidence,
            Some("Restore root ownership and remove group/other write access on the config and its directories.".into()),
        ),
        Status::Unknown => Check::new(
            check.id,
            check.category,
            check.title,
            Status::Unknown,
            format!("{} Config authority also failed: {problem}.", check.detail),
            check.evidence,
            check.recommendation,
        ),
        _ => Check::new(
            check.id,
            check.category,
            check.title,
            check.status,
            format!("{} Config authority also failed: {problem}.", check.detail),
            check.evidence,
            check.recommendation,
        ),
    }
}

/// Read a config file with identity binding: stat identity
/// (dev/ino/size/mtime) before and after the read must match,
/// and authority is checked on the same generation, so a
/// swap-in-attacker-text / swap-back-root-owned race cannot
/// pair attacker contents with authoritative metadata.
fn read_config_text(path: &Path, authority: &mut Option<String>) -> Option<String> {
    #[cfg(unix)]
    let identity = |path: &Path| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path)
            .ok()
            .map(|m| (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
    };
    #[cfg(unix)]
    let before = identity(path);
    let text = crate::read_probe_text(path)?;
    #[cfg(unix)]
    {
        if before.is_none() || identity(path) != before {
            *authority = authority.take().or_else(|| {
                Some(format!(
                    "{} changed while it was being read, so its contents are not verified",
                    sanitize_path_display(path)
                ))
            });
        }
    }
    *authority = authority.take().or_else(|| config_authority_problem(path));
    Some(text)
}

/// Splice drop-in texts into the main sudoers text at each
/// `@includedir /etc/sudoers.d` directive (sudo's actual
/// semantics: drop-ins are read where the directive sits, and
/// are inert when no directive names them). Returns `None`
/// when the main text has no such directive.
fn ordered_sudo_texts(main: &str, dropins: &[String]) -> Option<Vec<String>> {
    let is_includedir = |line: &str| {
        let line = line.trim();
        let Some(rest) = line
            .strip_prefix('#')
            .or_else(|| line.strip_prefix('@'))
            .and_then(|r| r.strip_prefix("includedir"))
        else {
            return false;
        };
        (rest.is_empty() || rest.starts_with([' ', '\t']))
            && matches!(rest.trim(), "/etc/sudoers.d" | "/etc/sudoers.d/")
    };
    if !main.lines().any(is_includedir) {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    let mut segment = String::new();
    for line in main.lines() {
        if is_includedir(line) {
            out.push(std::mem::take(&mut segment));
            out.extend(dropins.iter().cloned());
        } else {
            segment.push_str(line);
            segment.push('\n');
        }
    }
    out.push(segment);
    Some(out)
}

fn probe_sudo() -> Check {
    let mut authority: Option<String> = None;
    let Some(main) = read_config_text(Path::new("/etc/sudoers"), &mut authority) else {
        // Without the main file we cannot know whether drop-ins
        // are even included, so their grants prove nothing.
        return Check::new(
            "sudo-nopasswd", Category::Account, "Passwordless sudo", Status::Unknown,
            "sudoers is not readable without administrator rights, so passwordless-sudo grants are not verified.",
            "/etc/sudoers unreadable unprivileged".to_string(),
            Some("Review with sudo visudo / sudo grep -r NOPASSWD /etc/sudoers /etc/sudoers.d.".into()),
        );
    };
    if ordered_sudo_texts(&main, &[]).is_none() {
        // No @includedir names sudoers.d: drop-ins are inert
        // and must neither hide a main-file grant (merged last)
        // nor invent one.
        let check = check_from_sudoers_multi(&[&main], "/etc/sudoers", true);
        return cap_for_authority(check, authority);
    }
    let mut complete = true;
    let mut dropins: Vec<String> = Vec::new();
    // The drop-in directory itself must be authoritative: a
    // writable sudoers.d lets another user add a grant file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if let Ok(meta) = std::fs::metadata("/etc/sudoers.d") {
            if meta.uid() != 0 || meta.permissions().mode() & 0o022 != 0 {
                authority = authority.or_else(|| {
                    Some(format!(
                        "/etc/sudoers.d is owned by uid {} with mode {:o} (not root-owned and private)",
                        meta.uid(),
                        meta.permissions().mode() & 0o7777
                    ))
                });
            }
        }
    }
    match std::fs::read_dir("/etc/sudoers.d") {
        Ok(entries) => {
            let mut paths: Vec<PathBuf> = Vec::new();
            let mut count = 0usize;
            for e in entries {
                count += 1;
                if count > 256 {
                    complete = false;
                    break;
                }
                let Ok(e) = e else {
                    complete = false;
                    continue;
                };
                // sudo ignores names containing '.' or ending '~'.
                let name = e.file_name().to_string_lossy().into_owned();
                if name.contains('.') || name.ends_with('~') {
                    continue;
                }
                paths.push(e.path());
            }
            paths.sort();
            for path in paths {
                match read_config_text(&path, &mut authority) {
                    Some(t) => dropins.push(t),
                    None => complete = false,
                }
            }
        }
        Err(_) => complete = false,
    }
    // Splice drop-ins at the directive position: a PASSWD
    // drop-in read before a later main-file NOPASSWD does not
    // override it (last match wins in sudo).
    let texts = ordered_sudo_texts(&main, &dropins).unwrap_or_else(|| vec![main.clone()]);
    let refs: Vec<&str> = texts.iter().map(|t| t.as_str()).collect();
    let check = check_from_sudoers_multi(&refs, "/etc/sudoers (+ sudoers.d)", complete);
    let check = cap_for_authority(check, authority);
    if !complete && check.status == Status::Protected {
        return Check::new(
            "sudo-nopasswd", Category::Account, "Passwordless sudo", Status::Unknown,
            "Only part of the sudoers configuration was readable, so passwordless-sudo grants are not verified.",
            "/etc/sudoers (+ sudoers.d, incomplete)".to_string(),
            Some("Review with sudo visudo / sudo grep -r NOPASSWD /etc/sudoers /etc/sudoers.d.".into()),
        );
    }
    check
}

// ------------------------------------------------------------ PATH

/// Judge PATH entries from observed (entry, mode) pairs; `None`
/// mode = entry does not exist. World-writable or relative/empty
/// entries let another local user plant a command you will run.
/// Type bits, when present, must say directory: a regular file
/// (or symlink/fifo) mode is never a verified PATH directory.
pub fn check_from_path_entries(entries: &[(String, Option<u32>)]) -> Check {
    check_from_path_entries_detailed(entries, &[])
}

/// As above, plus honest bad reasons observed by the probe
/// (foreign owner, writable ancestor) stated as themselves,
/// not faked as mode bits on the entry.
fn check_from_path_entries_detailed(
    entries: &[(String, Option<u32>)],
    extra_bad: &[String],
) -> Check {
    let cat = Category::AppPermissions;
    let mut bad: Vec<String> = Vec::new();
    let mut seen_bad = std::collections::HashSet::new();
    for reason in extra_bad {
        if seen_bad.insert(reason.as_str()) {
            bad.push(crate::sanitize_display(reason, 256));
        }
    }
    let mut unknown = Vec::new();
    if entries.is_empty() {
        unknown.push("PATH is empty".to_string());
    }
    if entries.len() > 256 {
        unknown.push(format!(
            "PATH has {} entries, past the 256-entry verification cap",
            entries.len()
        ));
    }
    for (entry, mode) in entries.iter().take(256) {
        let shown = crate::sanitize_display(entry, 128);
        if entry.len() > 4096 {
            bad.push("oversized PATH entry (past the verification cap)".to_string());
        } else if entry.is_empty() || entry == "." {
            bad.push(format!("{shown:?} (current directory)"));
        } else if !entry.starts_with('/')
            || entry.starts_with("//")
            || (entry.len() > 1 && entry.ends_with('/'))
            || entry
                .split('/')
                .skip(1)
                .any(|c| c == "." || c == ".." || c.is_empty())
            || entry.chars().any(format_char)
        {
            bad.push(format!("{shown} (relative or unclean path)"));
        } else if let Some(mode) = mode {
            let type_bits = mode & 0o170000;
            if type_bits != 0 && type_bits != 0o040000 {
                unknown.push(format!(
                    "{shown} (not a directory, mode {:o})",
                    mode & 0o7777
                ));
            } else if mode & 0o022 != 0 {
                bad.push(format!(
                    "{shown} (group/world-writable, mode {:o})",
                    mode & 0o777
                ));
            }
        } else {
            unknown.push(format!("{shown} (does not exist)"));
        }
    }
    let cap_list = |items: &[String]| -> String {
        let shown: Vec<&str> = items.iter().take(8).map(|i| i.as_str()).collect();
        if items.len() > shown.len() {
            format!(
                "{}, and {} more",
                shown.join(", "),
                items.len() - shown.len()
            )
        } else {
            shown.join(", ")
        }
    };
    if bad.is_empty() && !unknown.is_empty() {
        Check::new(
            "path-writable", cat, "Command search path", Status::Attention,
            format!(
                "Some PATH entries could not be verified: {}. A directory created there later would be searched for commands.",
                cap_list(&unknown)
            ),
            "PATH entries + directory permission bits".to_string(),
            Some("Remove nonexistent or non-directory PATH entries.".into()),
        )
    } else if bad.is_empty() {
        Check::new(
            "path-writable", cat, "Command search path", Status::Protected,
            format!(
                "All {} PATH entries are absolute directories, none is group/world-writable in the observed modes, and no ownership or ancestor problem was observed, so other local users cannot plant commands ahead of system ones through these entries.",
                entries.len()
            ),
            "PATH entries + directory permission bits".to_string(), None,
        )
    } else {
        Check::new(
            "path-writable", cat, "Command search path", Status::AtRisk,
            format!(
                "Unsafe PATH entr{}: {}. A planted executable there runs with your rights when you type its name.",
                if bad.len() == 1 { "y" } else { "ies" },
                cap_list(&bad)
            ),
            "PATH entries + directory permission bits".to_string(),
            Some("Remove relative/current-directory PATH entries and chmod o-w world-writable PATH directories.".into()),
        )
    }
}

#[cfg(unix)]
fn probe_path() -> Check {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // PATH unset is not PATH empty: unset means the shell/system
    // default search path applies, which was not verified here;
    // empty (or an empty component) means current directory.
    let Some(path) = std::env::var_os("PATH") else {
        return Check::new(
            "path-writable",
            Category::AppPermissions,
            "Command search path",
            Status::Unknown,
            "PATH is not set, so the default command search path that applies instead is not verified (this is not treated as an empty/current-directory PATH).",
            "PATH unset".to_string(),
            None,
        );
    };
    let path = path.to_string_lossy().into_owned();
    let mut entries: Vec<(String, Option<u32>)> = Vec::new();
    let mut extra_bad: Vec<String> = Vec::new();
    for entry in path.split(':').take(257) {
        let shown = crate::sanitize_display(entry, 128);
        // Judge the PATH entry itself, not only its canonical
        // target: a symlink entry other-owned or under a
        // writable parent can be repointed away from the
        // trusted target it resolves to today.
        if let Ok(link_meta) = std::fs::symlink_metadata(entry) {
            if link_meta.file_type().is_symlink() && !trusted_owner(link_meta.uid()) {
                extra_bad.push(format!(
                    "{shown} (symlink owned by uid {}, not root or you, so it can be repointed)",
                    link_meta.uid()
                ));
            }
            if let Some(problem) = ancestor_problem(Path::new(entry)) {
                extra_bad.push(format!("{shown} ({problem})"));
            }
        }
        // Ownership keys off the effective uid, never $HOME:
        // HOME unset therefore cannot manufacture an AtRisk.
        let mode = match std::fs::canonicalize(entry) {
            Ok(target) => match std::fs::metadata(&target) {
                Ok(meta) => {
                    if meta.is_dir() {
                        if !trusted_owner(meta.uid()) {
                            extra_bad.push(format!(
                                "{shown} (owned by uid {}, not root or you, so its owner can plant commands in it)",
                                meta.uid()
                            ));
                        }
                        // Every ancestor of the canonical
                        // target: a writable/other-owned parent
                        // can swap the directory itself (sticky
                        // /tmp with a trusted-owned entry aside).
                        if let Some(problem) = ancestor_problem(&target) {
                            extra_bad.push(format!("{shown} ({problem})"));
                        }
                    }
                    Some(meta.permissions().mode())
                }
                Err(_) => None,
            },
            Err(_) => std::fs::symlink_metadata(entry)
                .ok()
                .map(|m| m.permissions().mode()),
        };
        entries.push((entry.to_string(), mode));
    }
    check_from_path_entries_detailed(&entries, &extra_bad)
}

/// Extra Linux probes. Other platforms keep their existing checks;
/// these concepts (sshd_config, sudoers, unix modes) are not
/// claimed there.
pub fn extra_checks_linux() -> Vec<Check> {
    let sshd_path = Path::new("/etc/ssh/sshd_config");
    let mut sshd_authority: Option<String> = None;
    let sshd = read_config_text(sshd_path, &mut sshd_authority);
    // Contents only vouch when the file is authoritative
    // (root-owned, not group/other-writable, symlink target and
    // ancestors checked). An Include still bars Protected in
    // the parser itself, since drop-ins are not merged here.
    let sshd_check = cap_for_authority(
        check_from_sshd_config(sshd.as_deref(), "/etc/ssh/sshd_config (global section)"),
        sshd.as_ref().and(sshd_authority),
    );
    vec![
        sshd_check,
        #[cfg(unix)]
        probe_ssh_keys(),
        probe_sudo(),
        #[cfg(unix)]
        probe_path(),
    ]
}

// ------------------------------------------------------------ persistence

/// Per-user state directory: `$CRABBY_SECURITY_HOME`, else
/// `$XDG_DATA_HOME/crabby-security`, else
/// `~/.local/share/crabby-security` (unix), `%APPDATA%` (Windows),
/// `~/Library/Application Support` (macOS). `None` when no home
/// can be determined — the app then runs session-only and says so.
pub fn state_dir() -> Option<PathBuf> {
    // Only clean absolute paths: a relative state dir would put
    // security state wherever the process happened to start.
    fn clean(p: PathBuf) -> Option<PathBuf> {
        // Absolute, no traversal, and never a system tree or
        // the filesystem root itself: an env var pointing at
        // /etc must not turn state saving into writing there.
        (p.is_absolute()
            && p.parent().is_some()
            && !crate::is_system_path(&p)
            && !p.components().any(|c| c == std::path::Component::ParentDir))
        .then_some(p)
    }
    if let Some(dir) = std::env::var_os("CRABBY_SECURITY_HOME") {
        if !dir.is_empty() {
            return clean(PathBuf::from(dir));
        }
    }
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .filter(|d| !d.is_empty())
            .and_then(|d| clean(PathBuf::from(d).join("crabby-security")))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .and_then(|h| {
                clean(PathBuf::from(h).join("Library/Application Support/crabby-security"))
            })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                if let Some(p) = clean(PathBuf::from(xdg).join("crabby-security")) {
                    return Some(p);
                }
            }
        }
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .and_then(|h| clean(PathBuf::from(h).join(".local/share/crabby-security")))
    }
}

#[derive(Clone)]
pub struct PersistedState {
    pub privacy: PrivacySettings,
    pub policy: AgentPolicy,
    pub quarantine: QuarantineStore,
    pub audit: AuditLog,
    /// Fingerprint of the on-disk generation this state was
    /// loaded from (the generation manifest text, or a
    /// synthesized legacy equivalent). `save` refuses when the
    /// on-disk generation no longer matches it, so a stale
    /// writer cannot roll back another writer's grants/privacy
    /// even when the audit chain alone would not notice.
    /// `None` (fresh/default state) carries no such claim.
    /// Struct-literal constructors must add
    /// `..Default::default()` (or preserve a loaded fingerprint)
    /// for this field.
    pub loaded_fingerprint: Option<String>,
}

impl std::fmt::Debug for PersistedState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Counts only: grants, quarantine paths, audit
        // targets and the generation fingerprint do not
        // belong in a Debug log line.
        f.debug_struct("PersistedState")
            .field(
                "privacy_toggles_on",
                &self.privacy.toggles().iter().filter(|t| t.enabled).count(),
            )
            .field("agent_scopes_granted", &self.policy.granted_count())
            .field("quarantine_entries", &self.quarantine.entries.len())
            .field("audit_entries", &self.audit.entries().len())
            .field("loaded_fingerprint_set", &self.loaded_fingerprint.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            privacy: PrivacySettings::new(),
            policy: AgentPolicy::new(),
            quarantine: QuarantineStore::new(),
            audit: AuditLog::new(),
            loaded_fingerprint: None,
        }
    }
}

/// Per-file load caps. Privacy/policy are a handful of lines;
/// the quarantine registry and audit log get generous but finite
/// room. A file over its cap is a load error, never a silent
/// reset — and because the app runs session-only on a load
/// error, an oversized/corrupt file is never overwritten.
const MAX_PRIVACY_BYTES: u64 = 64 * 1024;
const MAX_POLICY_BYTES: u64 = 64 * 1024;
const MAX_QUARANTINE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_AUDIT_BYTES: u64 = crate::MAX_AUDIT_SERIALIZED_BYTES as u64;

fn read_state_text(dir: &Path, name: &str, cap: u64) -> Result<Option<String>, String> {
    // A state file another user owns is planted evidence, even
    // inside a private directory (swap race, restored backup).
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::symlink_metadata(dir.join(name)) {
            if meta.uid() != effective_uid() {
                return Err(format!(
                    "{name} in {} is owned by uid {} (not you); refusing to load or overwrite it",
                    sanitize_path_display(dir),
                    meta.uid()
                ));
            }
        }
    }
    match crate::read_bounded(&dir.join(name), cap).map_err(|e| sanitize_error(&e))? {
        None => Ok(None),
        Some(bytes) => String::from_utf8(bytes).map(Some).map_err(|_| {
            format!(
                "{name} in {} is not valid UTF-8; refusing to load or overwrite it",
                sanitize_path_display(dir)
            )
        }),
    }
}

/// Strict privacy-file validation for load. `apply_serialized`
/// stays lenient for in-memory use, but a persisted file with a
/// malformed line, an unknown toggle id, a bad value, or an
/// attempt to flip a locked toggle is corrupt/tampered:
/// loading it leniently and saving later would silently destroy
/// the original. Refuse instead (the app then runs
/// session-only and overwrites nothing).
fn validate_privacy_text(state: &PersistedState, text: &str) -> Result<(), String> {
    // Exact writer grammar only (header, every toggle in
    // writer order, `id=0|1`, LF endings, one final LF): a
    // partial/padded/CRLF/reordered file was not written by
    // save(), and loading it leniently then saving would
    // silently destroy the original. Refuse instead.
    let corrupt = || {
        "corrupt privacy.txt (not exact writer grammar); refusing to load or overwrite it"
            .to_string()
    };
    let mut lines = text.split('\n');
    if lines.next() != Some("# crabby-security privacy v1") {
        return Err(corrupt());
    }
    for toggle in &state.privacy.toggles {
        let line = lines.next().ok_or_else(corrupt)?;
        let value = line
            .strip_prefix(toggle.id)
            .and_then(|rest| rest.strip_prefix('='))
            .ok_or_else(corrupt)?;
        let enabled = match value {
            "1" => true,
            "0" => false,
            _ => return Err(corrupt()),
        };
        if toggle.locked && enabled != toggle.enabled {
            return Err(
                "privacy.txt tries to flip a locked toggle; refusing to load or overwrite it"
                    .into(),
            );
        }
    }
    if lines.next() != Some("") || lines.next().is_some() {
        return Err(corrupt());
    }
    Ok(())
}

/// Generation manifest: hashes of every state file plus a
/// monotonic counter, written last on save. Load verifies it
/// when present, so a mixed generation (crash or tamper
/// part-way through the rename sequence, audit+head co-deleted,
/// one file rolled back) is refused instead of trusted.
/// Legacy state without a manifest still loads and gains one
/// on next save; deleting the manifest alone therefore
/// downgrades to legacy verification — it is a consistency
/// check, not a MAC, and is not claimed as one.
const MANIFEST_NAME: &str = "generation-manifest.txt";
const MAX_MANIFEST_BYTES: u64 = 4096;
/// State files in manifest order, with load caps.
const STATE_FILES: [(&str, u64); 5] = [
    ("privacy.txt", MAX_PRIVACY_BYTES),
    ("agent-policy.txt", MAX_POLICY_BYTES),
    ("quarantine.txt", MAX_QUARANTINE_BYTES),
    ("audit.txt", MAX_AUDIT_BYTES),
    ("audit-head.txt", 4096),
];

struct RawGeneration {
    texts: [Option<String>; 5],
    manifest: Option<String>,
}

fn read_raw_generation(dir: &Path) -> Result<RawGeneration, String> {
    let mut texts: [Option<String>; 5] = Default::default();
    for (slot, (name, cap)) in texts.iter_mut().zip(STATE_FILES) {
        *slot = read_state_text(dir, name, cap)?;
    }
    let manifest = read_state_text(dir, MANIFEST_NAME, MAX_MANIFEST_BYTES)?;
    Ok(RawGeneration { texts, manifest })
}

fn state_file_hash(text: Option<&str>) -> String {
    match text {
        None => "absent".to_string(),
        Some(text) => crate::hex(&foundation::crypto::sha256(text.as_bytes())),
    }
}

fn manifest_text(counter: u64, texts: &[Option<String>; 5]) -> String {
    let mut out = format!("# crabby-security generation v1\ncounter={counter}\n");
    for (text, (name, _)) in texts.iter().zip(STATE_FILES) {
        out.push_str(&format!("{name}={}\n", state_file_hash(text.as_deref())));
    }
    out
}

/// Strict manifest parse: exact writer grammar only. Returns
/// (counter, per-file hashes).
fn parse_manifest(text: &str) -> Result<(u64, Vec<String>), String> {
    let corrupt =
        || "corrupt generation-manifest.txt; refusing to load or overwrite it".to_string();
    let mut lines = text.split('\n');
    if lines.next() != Some("# crabby-security generation v1") {
        return Err(corrupt());
    }
    let counter: u64 = lines
        .next()
        .and_then(|line| line.strip_prefix("counter="))
        .and_then(crate::parse_u64_canonical)
        .ok_or_else(corrupt)?;
    let mut hashes = Vec::new();
    for (name, _) in STATE_FILES {
        let hash = lines
            .next()
            .and_then(|line| line.strip_prefix(name))
            .and_then(|rest| rest.strip_prefix('='))
            .ok_or_else(corrupt)?;
        if hash != "absent" && !(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())) {
            return Err(corrupt());
        }
        hashes.push(hash.to_string());
    }
    if lines.next() != Some("") || lines.next().is_some() {
        return Err(corrupt());
    }
    // Canonical reconstruction: no padded counts, reordered
    // files, or extra whitespace the writer never emits.
    let mut canonical = format!("# crabby-security generation v1\ncounter={counter}\n");
    for (hash, (name, _)) in hashes.iter().zip(STATE_FILES) {
        canonical.push_str(&format!("{name}={hash}\n"));
    }
    if canonical != text {
        return Err(corrupt());
    }
    Ok((counter, hashes))
}

/// Verify the manifest (when present) against the raw files.
/// Returns the generation counter, or `None` for legacy state.
fn verify_manifest(raw: &RawGeneration) -> Result<Option<u64>, String> {
    let Some(manifest) = &raw.manifest else {
        return Ok(None);
    };
    let (counter, hashes) = parse_manifest(manifest)?;
    for (text, (hash, (name, _))) in raw.texts.iter().zip(hashes.iter().zip(STATE_FILES)) {
        if state_file_hash(text.as_deref()) != *hash {
            return Err(format!(
                "generation manifest does not match {name} (mixed or tampered generation); refusing to load or overwrite it"
            ));
        }
    }
    Ok(Some(counter))
}

/// Opaque fingerprint of a raw generation: the manifest text
/// itself, or a synthesized counter-0 manifest for legacy /
/// absent state so stale-writer comparison still works.
fn generation_fingerprint(raw: &RawGeneration) -> String {
    match &raw.manifest {
        Some(manifest) => manifest.clone(),
        None => manifest_text(0, &raw.texts),
    }
}

/// Ancestors of the state directory must not be symlinks or
/// other-writable without the sticky bit: either lets another
/// local user redirect or replace the state directory.
/// (Group-writable ancestors are a residual: a group member
/// can swap the directory, but the replacement then fails the
/// owner/mode check below; group-writable homes are too common
/// to refuse outright.)
#[cfg(unix)]
fn verify_state_dir_ancestors(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut child = dir.to_path_buf();
    for ancestor in dir.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() || ancestor == Path::new(".") {
            continue;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "state directory ancestor {} is a symlink; refusing to load or write security state through it",
                        sanitize_path_display(ancestor)
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "state directory ancestor {} is not a directory; refusing to load or write security state there",
                        sanitize_path_display(ancestor)
                    ));
                }
                if meta.uid() != 0 && meta.uid() != effective_uid() {
                    return Err(format!(
                        "state directory ancestor {} is owned by uid {} (not root or you), so that user can substitute the state directory; refusing to load or write security state there",
                        sanitize_path_display(ancestor),
                        meta.uid()
                    ));
                }
                let mode = meta.permissions().mode();
                if mode & 0o002 != 0 {
                    let sticky = mode & 0o1000 != 0;
                    let child_trusted = std::fs::symlink_metadata(&child)
                        .map(|m| m.uid() == effective_uid() || m.uid() == 0)
                        .unwrap_or(true);
                    if !sticky || !child_trusted {
                        return Err(format!(
                            "state directory ancestor {} is other-writable without sticky-bit protection for your entry; refusing to load or write security state there",
                            sanitize_path_display(ancestor)
                        ));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "cannot stat state directory ancestor {}: {e}",
                    sanitize_path_display(ancestor)
                ));
            }
        }
        child = ancestor.to_path_buf();
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_state_dir_ancestors(_dir: &Path) -> Result<(), String> {
    // Windows ACL residual: owner/mode authority of the state
    // directory and its ancestors is not verified on Windows
    // (no ACL inspection in this build); the directory inherits
    // the profile ACL. Not claimed as verified there.
    Ok(())
}

/// Verify an existing state directory: real directory, owned
/// by the effective user, not group/other-writable (unix).
/// A planted group-writable shared directory must never load
/// grants. Returns whether the directory exists.
fn verify_state_dir(dir: &Path) -> Result<bool, String> {
    verify_state_dir_ancestors(dir)?;
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(format!(
                "cannot stat state directory {}: {e}",
                sanitize_path_display(dir)
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "state directory {} is not a real directory; refusing to load or write security state there",
            sanitize_path_display(dir)
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != effective_uid() {
            return Err(format!(
                "state directory {} is owned by uid {} (not you); refusing to load or write security state there",
                sanitize_path_display(dir),
                meta.uid()
            ));
        }
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(format!(
                "state directory {} is group/other-writable (mode {:o}); refusing to load or write security state there",
                sanitize_path_display(dir),
                mode & 0o7777
            ));
        }
    }
    Ok(true)
}

/// Prepare the state directory for save: verify an existing
/// one (tightening only a recognizably-designated
/// `crabby-security` directory's read/exec bits — never
/// chmod-ing an arbitrary pre-existing folder like $HOME, and
/// never "fixing" a group/other-writable planted directory,
/// which verification already refused), or create missing
/// components private (`0700` on unix) from birth.
fn prepare_state_dir(dir: &Path) -> Result<(), String> {
    if verify_state_dir(dir)? {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let designated = dir
                .file_name()
                .is_some_and(|n| n == "crabby-security" || n == "quarantine");
            if designated {
                let meta = std::fs::symlink_metadata(dir)
                    .map_err(|e| format!("cannot stat {}: {e}", sanitize_path_display(dir)))?;
                if meta.permissions().mode() & 0o077 != 0 {
                    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(
                        |e| format!("cannot make {} private: {e}", sanitize_path_display(dir)),
                    )?;
                }
            }
        }
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        // Create missing components one at a time, private from
        // birth; a component that appears meanwhile is
        // re-verified below rather than trusted.
        let mut chain: Vec<PathBuf> = dir
            .ancestors()
            .filter(|p| !p.as_os_str().is_empty() && *p != Path::new("."))
            .map(|p| p.to_path_buf())
            .collect();
        chain.reverse();
        for component in chain {
            match std::fs::DirBuilder::new().mode(0o700).create(&component) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(format!(
                        "cannot create {}: {e}",
                        sanitize_path_display(&component)
                    ));
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        // Windows: created with inherited ACLs (see the ACL
        // residual note in verify_state_dir_ancestors).
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", sanitize_path_display(dir)))?;
    }
    if !verify_state_dir(dir)? {
        return Err(format!(
            "state directory {} could not be created; refusing to write security state",
            sanitize_path_display(dir)
        ));
    }
    Ok(())
}

/// Exclusive save lock for [`PersistedState::save`]: a
/// `create_new` `.save.lock` file held across the
/// verify-then-rename sequence so two writers cannot
/// interleave generations (each passing the prefix check
/// against the same on-disk state, then renaming over each
/// other). A pre-existing lock — live writer or crash
/// leftover — refuses the save and is never stolen or
/// removed by the refused writer; the error names the file
/// so an operator can clear a proven-stale lock by hand.
/// The holder removes its own lock on drop, success or not.
struct SaveLock {
    path: PathBuf,
    #[cfg(unix)]
    identity: Option<(u64, u64)>,
}

impl SaveLock {
    fn acquire(dir: &Path) -> Result<Self, String> {
        use std::io::Write;
        let path = dir.join(".save.lock");
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(mut file) => {
                let _ = writeln!(file, "pid {}", std::process::id());
                #[cfg(unix)]
                let identity = {
                    use std::os::unix::fs::MetadataExt;
                    file.metadata().ok().map(|m| (m.dev(), m.ino()))
                };
                Ok(Self {
                    path,
                    #[cfg(unix)]
                    identity,
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
                "security state save lock {} already exists (another writer, or a stale lock from a crashed save); refusing to overwrite state until it is cleared",
                sanitize_path_display(&path)
            )),
            Err(e) => Err(format!(
                "cannot create security state save lock {}: {e}",
                sanitize_path_display(&path)
            )),
        }
    }
}

impl Drop for SaveLock {
    fn drop(&mut self) {
        // Remove only the lock we created: if an operator
        // cleared it and another writer acquired its own at
        // the same path, deleting by path would strip that
        // writer's exclusion mid-save.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let ours = match (self.identity, std::fs::metadata(&self.path)) {
                (Some((dev, ino)), Ok(m)) => m.dev() == dev && m.ino() == ino,
                _ => false,
            };
            if !ours {
                return;
            }
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

impl PersistedState {
    fn audit_head_text(&self) -> String {
        format!(
            "{} {}\n",
            self.audit.entries().len(),
            self.audit
                .entries()
                .last()
                .map(|e| e.hash.as_str())
                .unwrap_or("genesis")
        )
    }

    /// Serialized state files in manifest order.
    fn serialized_texts(&self) -> [Option<String>; 5] {
        [
            Some(self.privacy.serialize()),
            Some(self.policy.serialize()),
            Some(self.quarantine.serialize()),
            Some(self.audit.serialize()),
            Some(self.audit_head_text()),
        ]
    }

    /// Fingerprint the on-disk generation will have after a
    /// successful `save` of the current contents, when this
    /// state was loaded (so the next counter is known). Callers
    /// that construct a fresh `PersistedState` per save should
    /// capture this before saving and store it as the next
    /// save's `loaded_fingerprint`.
    pub fn fingerprint_after_save(&self) -> Option<String> {
        let loaded = self.loaded_fingerprint.as_deref()?;
        let (counter, _) = parse_manifest(loaded).ok()?;
        Some(manifest_text(
            counter.checked_add(1)?,
            &self.serialized_texts(),
        ))
    }

    /// Record that the current contents were just saved, so a
    /// further mutated save is judged against that generation
    /// rather than the originally loaded one. Call immediately
    /// after a successful `save`, before mutating.
    pub fn note_saved_generation(&mut self) {
        if let Some(fingerprint) = self.fingerprint_after_save() {
            self.loaded_fingerprint = Some(fingerprint);
        }
    }

    /// Load state from `dir`. The directory itself must be
    /// authoritative (owned by you, not group/other-writable,
    /// no symlink/other-writable-nonsticky ancestor on unix).
    /// Missing files = defaults for that piece. A present file
    /// that is oversized, a symlink, foreign-owned, not UTF-8,
    /// or corrupt (audit chain, quarantine registry, agent
    /// policy, or privacy — including unknown toggles and
    /// locked-toggle flips), or a generation manifest that does
    /// not match the files, is an error, never a silent reset:
    /// the caller runs session-only and overwrites nothing.
    /// Legacy state without a manifest loads and gains one on
    /// next save.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let exists = verify_state_dir(dir)?;
        let raw = if exists {
            read_raw_generation(dir)?
        } else {
            RawGeneration {
                texts: Default::default(),
                manifest: None,
            }
        };
        // Mixed/tampered generation (including audit+head
        // co-deleted under a present manifest) refuses here,
        // before any grant in the files is trusted.
        let _ = verify_manifest(&raw)?;
        let mut state = Self::default();
        if let Some(text) = &raw.texts[0] {
            validate_privacy_text(&state, text)?;
            state.privacy.apply_serialized(text);
        }
        if let Some(text) = &raw.texts[1] {
            state.policy = AgentPolicy::parse_serialized(text)?;
        }
        if let Some(text) = &raw.texts[2] {
            state.quarantine = QuarantineStore::parse(text)?;
        }
        // Remember where held bytes must live so
        // restore/delete/verify can refuse registry entries
        // pointing outside the quarantine directory.
        state.quarantine.quarantine_dir = Some(Self::quarantine_dir(dir));
        if let Some(text) = &raw.texts[3] {
            // AuditLog::parse verifies the hash chain.
            state.audit = AuditLog::parse(text).map_err(|e| {
                format!(
                    "audit log in {} failed verification: {}",
                    sanitize_path_display(dir),
                    sanitize_error(&e)
                )
            })?;
        }
        // Head anchor: the hash chain alone cannot detect tail
        // truncation (deleting the newest entries). The anchor
        // records (count, last hash) at save time; a mismatch is
        // tamper/corruption. Absent anchor with a non-empty log
        // refuses. This detects truncation by anything that does
        // not also rewrite the anchor; it is not a MAC and is not
        // claimed as one.
        let head_text = &raw.texts[4];
        if head_text.is_none() && !state.audit.entries().is_empty() {
            return Err(
                "audit log is present without its head anchor; refusing to load or overwrite it"
                    .into(),
            );
        }
        if let Some(head) = head_text {
            // Writer-canonical anchor only ("<count> <hash>\n",
            // canonical count): "+0 genesis" or extra whitespace
            // shapes were not written by save().
            let mut parts = head.split_whitespace();
            let count: usize = parts
                .next()
                .and_then(crate::parse_u64_canonical)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| "corrupt audit-head.txt; refusing to load".to_string())?;
            let hash = parts.next().unwrap_or("");
            if parts.next().is_some() || *head != format!("{count} {hash}\n") {
                return Err("corrupt audit-head.txt; refusing to load".into());
            }
            let actual_hash = state
                .audit
                .entries()
                .last()
                .map(|e| e.hash.as_str())
                .unwrap_or("genesis");
            if count != state.audit.entries().len() || hash != actual_hash {
                return Err(
                    "audit log does not match its head anchor (truncated or tampered); refusing to load or overwrite it"
                        .into(),
                );
            }
        }
        state.loaded_fingerprint = Some(generation_fingerprint(&raw));
        Ok(state)
    }

    /// Save all state files. Every file is first staged to a
    /// unique `create_new` `0600` temp (written + fsynced);
    /// only when all staged successfully are they renamed over
    /// the live files — policy, privacy, quarantine, audit,
    /// head, and the generation manifest last — then the
    /// directory is fsynced. A staging failure changes nothing
    /// on disk. A failure part-way through the renames leaves a
    /// mixed generation, which the manifest (still the old
    /// generation's, since it lands last) makes the next load
    /// refuse rather than trust. There is no multi-file
    /// transaction here and none is claimed.
    ///
    /// A writer that loaded its state refuses to save over a
    /// different on-disk generation (another writer saved, or
    /// files were tampered with, since load); reloading is the
    /// retry. Re-saving the exact generation already on disk
    /// is idempotent and allowed.
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        // Refuse to persist an incoherent generation the next
        // load would reject (public fields can smuggle a
        // non-delegable grant, a flipped locked toggle, or a
        // malformed quarantine entry past the mutators): saving
        // it would overwrite good state with unloadable state.
        {
            let defaults = Self::default();
            if self.privacy.toggles.len() != defaults.privacy.toggles.len() {
                return Err("refusing to save privacy state with missing/extra toggles".into());
            }
            validate_privacy_text(&defaults, &self.privacy.serialize())
                .map_err(|e| format!("refusing to save incoherent privacy state: {e}"))?;
            let mut scopes = Vec::new();
            for permission in &self.policy.permissions {
                if scopes.contains(&permission.scope) {
                    return Err("refusing to save agent policy with duplicate scopes".into());
                }
                scopes.push(permission.scope);
            }
            AgentPolicy::parse_serialized(&self.policy.serialize())
                .map_err(|e| format!("refusing to save incoherent agent policy: {e}"))?;
            self.quarantine
                .validate_serializable()
                .map_err(|e| format!("refusing to save incoherent quarantine registry: {e}"))?;
            QuarantineStore::parse(&self.quarantine.serialize())
                .map_err(|e| format!("refusing to save incoherent quarantine registry: {e}"))?;
            // Held bytes must live in this state dir's
            // quarantine directory: saving a registry pointing
            // elsewhere creates evidence load then refuses to
            // verify/restore/delete.
            let expected_qdir = Self::quarantine_dir(dir);
            for entry in &self.quarantine.entries {
                if entry.state != crate::QuarantineState::Held {
                    continue;
                }
                if let Some(stored) = &entry.stored_path {
                    let parent_ok = stored.parent().is_some_and(|parent| {
                        parent == expected_qdir
                            || std::fs::canonicalize(parent).ok().is_some_and(|canon| {
                                std::fs::canonicalize(&expected_qdir)
                                    .is_ok_and(|expected| canon == expected)
                            })
                    });
                    if !parent_ok {
                        return Err(format!(
                            "refusing to save quarantine registry: held entry {} stored outside {}",
                            entry.id,
                            sanitize_path_display(&expected_qdir)
                        ));
                    }
                }
            }
        }
        prepare_state_dir(dir)?;
        let _save_lock = SaveLock::acquire(dir)?;
        // Never clobber state this writer did not load: if the
        // on-disk generation fails verification, overwriting it
        // would destroy exactly the evidence load refuses to
        // reset; if its audit chain is not a prefix of ours,
        // another writer saved since we loaded and this save
        // would roll the audit (and grants/privacy) back; and
        // if the on-disk fingerprint differs from the loaded
        // one, the generation changed since load even when the
        // audit prefix still matches (e.g. a privacy-only save
        // by another writer). The save lock is held across
        // these checks and the renames below, so no cooperating
        // writer can interleave between verification and
        // replacement.
        let existing = Self::load(dir).map_err(|e| {
            format!(
                "existing security state failed verification ({}); refusing to overwrite it",
                sanitize_error(&e)
            )
        })?;
        {
            let on_disk: Vec<&str> = existing
                .audit
                .entries()
                .iter()
                .map(|e| e.hash.as_str())
                .collect();
            let ours: Vec<&str> = self
                .audit
                .entries()
                .iter()
                .map(|e| e.hash.as_str())
                .collect();
            if ours.len() < on_disk.len() || ours[..on_disk.len()] != on_disk[..] {
                return Err(
                    "security state on disk has audit entries this writer did not load; refusing to overwrite it (reload and retry)"
                        .into(),
                );
            }
        }
        let serialized = self.serialized_texts();
        let disk_fingerprint = existing.loaded_fingerprint.clone().unwrap_or_default();
        let counter = match &self.loaded_fingerprint {
            Some(loaded) => {
                let (loaded_counter, _) = parse_manifest(loaded).map_err(|_| {
                    "loaded generation fingerprint is corrupt; refusing to overwrite security state (reload and retry)"
                        .to_string()
                })?;
                let next = loaded_counter.checked_add(1).ok_or_else(|| {
                    "generation counter overflow; refusing to overwrite security state".to_string()
                })?;
                let intended = manifest_text(next, &serialized);
                if disk_fingerprint != *loaded && disk_fingerprint != intended {
                    return Err(
                        "security state on disk changed since this writer loaded it (stale writer); refusing to overwrite it (reload and retry)"
                            .into(),
                    );
                }
                next
            }
            // Fresh state carries no loaded claim: it may only
            // create state where none exists. Overwriting an
            // existing generation (counter past zero, or legacy
            // files present) without having loaded it would roll
            // back privacy/policy/quarantine the audit-prefix
            // check cannot see.
            None => {
                let empty_fingerprint = manifest_text(0, &[None, None, None, None, None]);
                if disk_fingerprint != empty_fingerprint {
                    return Err(
                        "security state already exists on disk and this writer did not load it; refusing to overwrite it (reload and retry)"
                            .into(),
                    );
                }
                let disk_counter = parse_manifest(&disk_fingerprint)
                    .map(|(counter, _)| counter)
                    .unwrap_or(0);
                disk_counter.checked_add(1).ok_or_else(|| {
                    "generation counter overflow; refusing to overwrite security state".to_string()
                })?
            }
        };
        // Refuse to persist a broken chain over good evidence.
        self.audit
            .verify()
            .map_err(|e| format!("refusing to save unverified audit log: {e}"))?;
        let manifest = manifest_text(counter, &serialized);
        // Rename order: policy/privacy/quarantine/audit/head,
        // manifest last, so an interrupted save is a mixed
        // generation the old manifest exposes on next load.
        let [privacy_text, policy_text, quarantine_text, audit_text, head_text] = serialized;
        let files: [(PathBuf, String, u64); 6] = [
            (
                dir.join("agent-policy.txt"),
                policy_text.unwrap_or_default(),
                MAX_POLICY_BYTES,
            ),
            (
                dir.join("privacy.txt"),
                privacy_text.unwrap_or_default(),
                MAX_PRIVACY_BYTES,
            ),
            (
                dir.join("quarantine.txt"),
                quarantine_text.unwrap_or_default(),
                MAX_QUARANTINE_BYTES,
            ),
            (
                dir.join("audit.txt"),
                audit_text.unwrap_or_default(),
                MAX_AUDIT_BYTES,
            ),
            (
                dir.join("audit-head.txt"),
                head_text.unwrap_or_default(),
                4096,
            ),
            (dir.join(MANIFEST_NAME), manifest, MAX_MANIFEST_BYTES),
        ];
        // Preflight load caps: never overwrite good state with a
        // generation the next load would reject as oversized.
        for (path, text, cap) in &files {
            if text.len() as u64 > *cap {
                return Err(format!(
                    "refusing to save {}: {} bytes exceeds the {cap}-byte load cap; prior state untouched",
                    sanitize_path_display(path),
                    text.len()
                ));
            }
        }
        if self.audit.entries().len() > crate::MAX_AUDIT_ENTRIES
            || self.quarantine.entries.len() > 100_000
        {
            return Err("refusing to save state past entry caps; prior state untouched".into());
        }
        let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
        for (path, text, _) in &files {
            match crate::stage_private_temp(path, text.as_bytes()) {
                Ok(tmp) => staged.push((tmp, path.clone())),
                Err(e) => {
                    for (tmp, _) in &staged {
                        let _ = std::fs::remove_file(tmp);
                    }
                    return Err(sanitize_error(&e));
                }
            }
        }
        let mut renamed = 0usize;
        for (tmp, path) in &staged {
            if let Err(e) = std::fs::rename(tmp, path) {
                for (tmp, _) in &staged[renamed..] {
                    let _ = std::fs::remove_file(tmp);
                }
                return Err(format!(
                    "cannot replace {}: {e} ({renamed} of {} state files already updated; the generation manifest was not updated, so next load refuses the mixed generation)",
                    sanitize_path_display(path),
                    staged.len()
                ));
            }
            renamed += 1;
        }
        crate::sync_parent_dir(&dir.join("privacy.txt")).map_err(|e| sanitize_error(&e))
    }

    /// Where quarantined bytes live: inside the state dir, not a
    /// shared temp folder other users can browse.
    pub fn quarantine_dir(dir: &Path) -> PathBuf {
        dir.join("quarantine")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AgentScope;

    #[test]
    fn sshd_config_judgements() {
        let hard = "Port 22\nPermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n";
        assert_eq!(
            check_from_sshd_config(Some(hard), "t").status,
            Status::Protected
        );
        let pw = "PasswordAuthentication yes\n";
        assert_eq!(
            check_from_sshd_config(Some(pw), "t").status,
            Status::Attention
        );
        let root = "PermitRootLogin yes\nPasswordAuthentication no\n";
        assert_eq!(
            check_from_sshd_config(Some(root), "t").status,
            Status::AtRisk
        );
        // A Match block can re-enable password auth per user;
        // it bars Protected even when globals are key-only.
        let tricky = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\nPermitRootLogin no\nMatch User bob\n  PasswordAuthentication yes\n";
        assert_eq!(
            check_from_sshd_config(Some(tricky), "t").status,
            Status::Attention
        );
        let unset = "Port 22\n";
        assert_eq!(
            check_from_sshd_config(Some(unset), "t").status,
            Status::Unknown
        );
        assert_eq!(check_from_sshd_config(None, "t").status, Status::Unknown);
    }

    #[test]
    fn ssh_key_and_path_and_sudo_judgements() {
        assert_eq!(
            check_from_ssh_key_perms(Some(0o700), &[("id_ed25519".into(), 0o600)]).status,
            Status::Protected
        );
        assert_eq!(
            check_from_ssh_key_perms(Some(0o755), &[]).status,
            Status::AtRisk
        );
        assert_eq!(
            check_from_ssh_key_perms(Some(0o700), &[("id_rsa".into(), 0o644)]).status,
            Status::AtRisk
        );
        assert_eq!(check_from_ssh_key_perms(None, &[]).status, Status::Unknown);

        let ok = vec![
            ("/usr/bin".to_string(), Some(0o755)),
            ("/home/u/.local/bin".to_string(), Some(0o700)),
        ];
        assert_eq!(check_from_path_entries(&ok).status, Status::Protected);
        for bad in [
            vec![(".".to_string(), Some(0o755))],
            vec![("bin".to_string(), Some(0o755))],
            vec![("/tmp/tools".to_string(), Some(0o777))],
            vec![("".to_string(), None)],
        ] {
            assert_eq!(
                check_from_path_entries(&bad).status,
                Status::AtRisk,
                "{bad:?}"
            );
        }

        assert_eq!(
            check_from_sudoers("root ALL=(ALL) ALL\n%sudo ALL=(ALL) ALL\n", "t").status,
            Status::Protected
        );
        let np = check_from_sudoers("alice ALL=(ALL) NOPASSWD: ALL\n", "t");
        assert_eq!(np.status, Status::Attention);
        assert!(np.detail.contains("alice"));
        // Comments mentioning NOPASSWD are not grants.
        assert_eq!(
            check_from_sudoers("# NOPASSWD: was removed\n", "t").status,
            Status::Protected
        );
    }

    #[test]
    fn persisted_state_roundtrip_and_tamper_refusal() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security-depth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Empty dir = defaults, deny-by-default.
        let state = PersistedState::load(&dir).unwrap();
        assert_eq!(state.policy.granted_count(), 0);

        let mut state = PersistedState::default();
        state.privacy.set("agent-api", true).unwrap();
        state
            .policy
            .set_granted(AgentScope::ReadStatus, true)
            .unwrap();
        assert!(state
            .audit
            .append_local("security.test", "target", "detail"));
        state.save(&dir).unwrap();

        let loaded = PersistedState::load(&dir).unwrap();
        assert!(loaded.privacy.get("agent-api").unwrap().enabled);
        // Locked promise survives persistence.
        assert!(!loaded.privacy.get("telemetry").unwrap().enabled);
        assert!(loaded.policy.is_granted(AgentScope::ReadStatus));
        assert_eq!(loaded.audit.entries().len(), 1);
        loaded.audit.verify().unwrap();

        // Tampering with the audit file is a load error, not a reset.
        let audit_path = dir.join("audit.txt");
        let text = std::fs::read_to_string(&audit_path).unwrap();
        std::fs::write(&audit_path, text.replace("detail", "forged")).unwrap();
        assert!(PersistedState::load(&dir).is_err());

        // A persisted non-delegable grant is refused on load.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::write(
            dir.join("agent-policy.txt"),
            "# crabby-security agent-policy v1\nsecurity.permissions.change=1\n",
        )
        .unwrap();
        assert!(PersistedState::load(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn persisted_state_planted_temp_symlinks_not_followed() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security-depth-tmp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"important").unwrap();
        // Plant symlinks at every predictable temp name the old
        // writer used, plus the destination names.
        for name in [
            "privacy.tmp",
            "agent-policy.tmp",
            "quarantine.tmp",
            "audit.tmp",
        ] {
            std::os::unix::fs::symlink(&victim, dir.join(name)).unwrap();
        }
        let mut state = PersistedState::default();
        state.privacy.set("agent-api", true).unwrap();
        state.save(&dir).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"important");
        for name in [
            "privacy.txt",
            "agent-policy.txt",
            "quarantine.txt",
            "audit.txt",
        ] {
            let md = std::fs::symlink_metadata(dir.join(name)).unwrap();
            assert!(md.is_file() && !md.file_type().is_symlink(), "{name}");
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(md.permissions().mode() & 0o777, 0o600, "{name}");
        }
        let loaded = PersistedState::load(&dir).unwrap();
        assert!(loaded.privacy.get("agent-api").unwrap().enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_state_oversized_and_corrupt_refused_not_clobbered() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security-depth-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        // Oversized privacy file: load error, bytes untouched.
        let big = vec![b'x'; (MAX_PRIVACY_BYTES + 1) as usize];
        std::fs::write(dir.join("privacy.txt"), &big).unwrap();
        assert!(PersistedState::load(&dir).is_err());
        assert_eq!(std::fs::read(dir.join("privacy.txt")).unwrap(), big);
        std::fs::remove_file(dir.join("privacy.txt")).unwrap();

        // Corrupt privacy variants: malformed, unknown toggle,
        // bad value, locked-toggle flip. Each is a load error
        // and the file is left exactly as found.
        for text in [
            "not-a-setting\n",
            "future-toggle=1\n",
            "agent-api=maybe\n",
            "telemetry=1\n",
            "audit-logging=0\n",
        ] {
            std::fs::write(dir.join("privacy.txt"), text).unwrap();
            assert!(PersistedState::load(&dir).is_err(), "{text:?}");
            assert_eq!(
                std::fs::read_to_string(dir.join("privacy.txt")).unwrap(),
                text
            );
        }
        std::fs::remove_file(dir.join("privacy.txt")).unwrap();

        // Oversized audit/quarantine/policy files likewise.
        for (name, cap) in [
            ("audit.txt", MAX_AUDIT_BYTES),
            ("quarantine.txt", MAX_QUARANTINE_BYTES),
            ("agent-policy.txt", MAX_POLICY_BYTES),
        ] {
            let big = vec![b'y'; (cap + 1) as usize];
            std::fs::write(dir.join(name), &big).unwrap();
            assert!(PersistedState::load(&dir).is_err(), "{name}");
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), big, "{name}");
            std::fs::remove_file(dir.join(name)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn persisted_state_symlink_state_file_refused() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security-depth-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let elsewhere = dir.join("elsewhere.txt");
        std::fs::write(&elsewhere, "agent-api=1\n").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("privacy.txt")).unwrap();
        assert!(PersistedState::load(&dir).is_err());
        assert_eq!(
            std::fs::read_to_string(&elsewhere).unwrap(),
            "agent-api=1\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    #[test]
    fn sshd_include_not_protected() {
        let text = "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nPermitRootLogin no\n";
        assert_eq!(
            check_from_sshd_config(Some(text), "ev").status,
            Status::Unknown
        );
    }

    #[test]
    fn sshd_kbd_interactive_is_password_path() {
        let text =
            "PasswordAuthentication no\nKbdInteractiveAuthentication yes\nPermitRootLogin no\n";
        assert_eq!(
            check_from_sshd_config(Some(text), "ev").status,
            Status::Attention
        );
    }

    #[test]
    fn sudoers_continuation_and_include() {
        let text = "alice ALL=(ALL) \\\n    NOPASSWD: ALL\n";
        assert_eq!(check_from_sudoers(text, "ev").status, Status::Attention);
        assert_eq!(
            check_from_sudoers("@includedir /etc/sudoers.d\n", "ev").status,
            Status::Unknown
        );
    }

    #[test]
    fn path_group_writable_and_missing() {
        let entries = vec![("/usr/bin".to_string(), Some(0o40775))];
        assert_eq!(check_from_path_entries(&entries).status, Status::AtRisk);
        let entries = vec![("/nope/bin".to_string(), None)];
        assert_eq!(check_from_path_entries(&entries).status, Status::Attention);
        assert_eq!(check_from_path_entries(&[]).status, Status::Attention);
    }

    #[test]
    fn audit_head_anchor_detects_truncation() {
        let dir = std::env::temp_dir().join(format!("crabby-depth-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut state = PersistedState::default();
        state
            .audit
            .append("a", "act", "t", &crate::Decision::Allow, "ok");
        state
            .audit
            .append("a", "act", "t", &crate::Decision::Allow, "ok2");
        state.save(&dir).unwrap();
        assert!(
            PersistedState::load(&dir).is_ok(),
            "{:?}",
            PersistedState::load(&dir).err()
        );
        // Truncate newest audit entry; anchor must catch it.
        let audit_path = dir.join("audit.txt");
        let text = std::fs::read_to_string(&audit_path).unwrap();
        let kept: Vec<&str> = text.lines().take(2).collect();
        std::fs::write(&audit_path, kept.join("\n") + "\n").unwrap();
        assert!(PersistedState::load(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sshd_absent_kbd_and_malformed_not_protected() {
        for text in [
            // KbdInteractive absent defaults to yes (PAM).
            "PasswordAuthentication no\nPermitRootLogin no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n",
            "PasswordAuthentication no extra\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\nPermitRootLogin no\n",
            "PasswordAuthentication\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\nPermitRootLogin no\n",
            "PasswordAuthentication no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\nPermitRootLogin no\n",
        ] {
            assert_ne!(
                check_from_sshd_config(Some(text), "ev").status,
                Status::Protected,
                "{text}"
            );
        }
    }

    #[test]
    fn sudo_defaults_no_authenticate_and_path_cap() {
        assert_eq!(
            check_from_sudoers("Defaults !authenticate\n", "ev").status,
            Status::Attention
        );
        assert_eq!(
            check_from_sudoers("Defaults:alice !authenticate\n", "ev").status,
            Status::Attention
        );
        let mut entries: Vec<(String, Option<u32>)> = (0..256)
            .map(|i| (format!("/usr/bin{i}"), Some(0o755)))
            .collect();
        entries.push(("/tmp/evil".into(), Some(0o777)));
        assert_ne!(check_from_path_entries(&entries).status, Status::Protected);
    }

    #[test]
    fn proof26_sshd_alias_first_wins_and_sudoers_hash_include() {
        // ChallengeResponseAuthentication is the deprecated alias
        // of KbdInteractiveAuthentication: first obtained wins, so
        // an early `yes` is not undone by a later `no` under the
        // modern name (and vice versa the pair is a duplicate).
        for text in [
            "ChallengeResponseAuthentication yes\nKbdInteractiveAuthentication no\nPasswordAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\nPermitRootLogin no\n",
            "KbdInteractiveAuthentication no\nChallengeResponseAuthentication no\nPasswordAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\nPermitRootLogin no\n",
        ] {
            assert_ne!(
                check_from_sshd_config(Some(text), "ev").status,
                Status::Protected,
                "{text}"
            );
        }
        // Legacy sudoers include directives start with '#', which
        // must not be swallowed as a comment.
        for text in [
            "#include /etc/sudoers.d/extra\nroot ALL=(ALL) ALL\n",
            "#includedir /etc/sudoers.d\nroot ALL=(ALL) ALL\n",
            "@include /etc/sudoers.d/extra\nroot ALL=(ALL) ALL\n",
        ] {
            assert_eq!(
                check_from_sudoers(text, "ev").status,
                Status::Unknown,
                "{text}"
            );
        }
        assert_eq!(
            check_from_sudoers("# NOPASSWD: was removed\nroot ALL=(ALL) ALL\n", "ev").status,
            Status::Protected
        );
    }

    #[test]
    fn proof26_ssh_login_files_symlink_or_foreign_owner_loose() {
        assert!(ssh_login_file_loose(true, true, 0o644));
        assert!(ssh_login_file_loose(false, false, 0o600));
        assert!(ssh_login_file_loose(false, true, 0o664));
        assert!(!ssh_login_file_loose(false, true, 0o644));
        assert!(!ssh_login_file_loose(false, true, 0o600));
    }

    #[test]
    fn proof26_persisted_save_refuses_stale_or_corrupt_clobber() {
        let dir =
            std::env::temp_dir().join(format!("crabby-proof26-clobber-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut first = PersistedState::default();
        assert!(first.audit.append_local("act", "t", "one"));
        first.save(&dir).unwrap();
        let mut stale = PersistedState::load(&dir).unwrap();
        let mut newer = PersistedState::load(&dir).unwrap();
        assert!(newer.audit.append_local("act", "t", "two"));
        newer.save(&dir).unwrap();
        // The stale writer must not roll the audit back to one
        // entry (or resurrect the grants/privacy it loaded).
        stale.privacy.set("agent-api", true).unwrap();
        assert!(stale.save(&dir).is_err(), "stale save must refuse");
        let loaded = PersistedState::load(&dir).unwrap();
        assert_eq!(loaded.audit.entries().len(), 2);
        assert!(!loaded.privacy.get("agent-api").unwrap().enabled);
        // Nor may a fresh default state overwrite corrupt state
        // that load would refuse: that destroys the evidence.
        std::fs::write(dir.join("privacy.txt"), "not-a-setting\n").unwrap();
        assert!(PersistedState::default().save(&dir).is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("privacy.txt")).unwrap(),
            "not-a-setting\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_anchor_deletion_refused() {
        let dir =
            std::env::temp_dir().join(format!("crabby-depth-anchor-del-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut state = PersistedState::default();
        assert!(state.audit.append_local("act", "t", "ok"));
        state.save(&dir).unwrap();
        std::fs::remove_file(dir.join("audit-head.txt")).unwrap();
        assert!(PersistedState::load(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof31_persisted_save_lock_refuses_concurrent_writer() {
        let dir = std::env::temp_dir().join(format!("crabby-proof31-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        // Another writer holds the save lock: this save must
        // refuse rather than interleave generations, and must
        // not steal/remove the other writer's lock.
        std::fs::write(dir.join(".save.lock"), "pid 999999\n").unwrap();
        let mut state = PersistedState::default();
        assert!(state.audit.append_local("act", "t", "one"));
        assert!(state.save(&dir).is_err(), "locked save must refuse");
        assert!(!dir.join("audit.txt").exists(), "nothing written");
        assert_eq!(
            std::fs::read_to_string(dir.join(".save.lock")).unwrap(),
            "pid 999999\n"
        );
        // Once released, save succeeds and cleans its own lock.
        std::fs::remove_file(dir.join(".save.lock")).unwrap();
        state.save(&dir).unwrap();
        assert!(!dir.join(".save.lock").exists(), "own lock removed");
        assert_eq!(PersistedState::load(&dir).unwrap().audit.entries().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof32_save_lock_drop_never_removes_replaced_lock() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security-proof32-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let lock = SaveLock::acquire(&dir).unwrap();
        // Operator clears our lock and another writer acquires
        // its own at the same path: our drop must not delete
        // the other writer's lock.
        std::fs::remove_file(dir.join(".save.lock")).unwrap();
        std::fs::write(dir.join(".save.lock"), "pid other\n").unwrap();
        drop(lock);
        assert_eq!(
            std::fs::read_to_string(dir.join(".save.lock")).unwrap(),
            "pid other\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof58_sudoers_nopasswd_tab_colon_is_grant() {
        assert_eq!(
            check_from_sudoers("alice ALL=(ALL) NOPASSWD\t: ALL\n", "t").status,
            Status::Attention
        );
    }
    #[test]
    fn proof58_sshd_alternate_auth_not_key_only_protected() {
        let hard = "PermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n";
        for extra in [
            "GSSAPIAuthentication yes\n",
            "HostbasedAuthentication yes\n",
            "AuthenticationMethods password\n",
            "AuthenticationMethods publickey,password\n",
        ] {
            assert_ne!(
                check_from_sshd_config(Some(&format!("{hard}{extra}")), "t").status,
                Status::Protected,
                "{extra}"
            );
        }
        assert_eq!(check_from_sshd_config(Some(&format!("{hard}GSSAPIAuthentication no\nHostbasedAuthentication no\nAuthenticationMethods publickey\n")), "t").status, Status::Protected);
    }
}

#[cfg(test)]
mod proof73_tests {
    use super::*;

    const HARD: &str = "PermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n";

    #[test]
    fn proof73_sshd_auth_deciding_directives_bar_protected() {
        // Directives that decide who may sign in (or run a command
        // at sign-in) are not evaluated here, so their presence
        // must bar a Protected claim over the password settings.
        for extra in [
            "AuthorizedKeysCommand /tmp/keys.sh\n",
            "AuthorizedKeysCommandUser nobody\n",
            "TrustedUserCAKeys /tmp/ca.pub\n",
            "AuthorizedPrincipalsFile /tmp/principals\n",
            "AuthorizedKeysFile /tmp/keys\n",
            "PermitUserEnvironment yes\n",
            "ForceCommand /tmp/forced\n",
        ] {
            assert_ne!(
                check_from_sshd_config(Some(&format!("{HARD}{extra}")), "t").status,
                Status::Protected,
                "{extra}"
            );
        }
        // The standard key file location stays Protected.
        assert_eq!(
            check_from_sshd_config(
                Some(&format!("{HARD}AuthorizedKeysFile .ssh/authorized_keys\n")),
                "t"
            )
            .status,
            Status::Protected
        );
    }

    #[test]
    fn proof73_sudoers_format_char_split_is_not_protected() {
        // A format character inside the tag makes the config
        // malformed for sudo; it must not read as verified
        // absence of passwordless grants.
        for text in [
            "alice ALL=(ALL) NOPASSWD\u{200b}: ALL\n",
            "alice ALL=(ALL) NOPASSWD\u{e0041}: ALL\n",
            "Defaults !auth\u{3164}enticate\n",
        ] {
            assert_ne!(
                check_from_sudoers(text, "t").status,
                Status::Protected,
                "{text:?}"
            );
        }
    }

    #[test]
    fn proof73_path_unclean_absolute_entries_are_not_protected() {
        for entry in [
            "//server/bin",
            "/usr/bin/",
            "/usr/./bin",
            "/usr/../bin",
            "/usr//bin",
            "/usr/bi\u{200b}n",
            "/usr/bin\u{3164}",
        ] {
            assert_ne!(
                check_from_path_entries(&[(entry.to_string(), Some(0o755))]).status,
                Status::Protected,
                "{entry:?}"
            );
        }
        assert_eq!(
            check_from_path_entries(&[("/usr/bin".to_string(), Some(0o755))]).status,
            Status::Protected
        );
    }

    #[test]
    fn proof73_ssh_key_type_bits_and_duplicate_names() {
        // A regular-file mode is not a private directory, and a
        // duplicated key name cannot vouch for two files.
        assert_ne!(
            check_from_ssh_key_perms(Some(0o100700), &[("id".into(), 0o600)]).status,
            Status::Protected
        );
        assert_ne!(
            check_from_ssh_key_perms(Some(0o700), &[("id".into(), 0o600), ("id".into(), 0o600)])
                .status,
            Status::Protected
        );
        assert_ne!(
            check_from_ssh_key_perms(Some(0o700), &[("".into(), 0o600)]).status,
            Status::Protected
        );
        // Real stat modes (with type bits) still pass.
        assert_eq!(
            check_from_ssh_key_perms(Some(0o40700), &[("id".into(), 0o100600)]).status,
            Status::Protected
        );
    }
}

#[cfg(test)]
mod proof87_tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-security-proof87-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    #[test]
    fn proof87_save_refuses_incoherent_self_state() {
        // Non-delegable grant smuggled into the public vec: save
        // must not persist a generation the next load rejects.
        let dir = temp_dir("policy");
        let mut state = PersistedState::default();
        state.policy.permissions.push(crate::AgentPermission {
            scope: crate::AgentScope::ChangePermissions,
            granted: true,
            expires_at_unix: None,
        });
        assert!(state.save(&dir).is_err());
        assert!(!dir.join("agent-policy.txt").exists());

        // Locked privacy toggle flipped via public fields.
        let dir = temp_dir("privacy");
        let mut state = PersistedState::default();
        state.privacy.toggles[0].enabled = true;
        assert!(state.save(&dir).is_err());
        assert!(!dir.join("privacy.txt").exists());

        // Quarantine entry the registry parser would reject.
        let dir = temp_dir("quarantine");
        let mut state = PersistedState::default();
        state.quarantine.entries.push(crate::QuarantineEntry {
            id: 1,
            original_path: PathBuf::from("/tmp/a"),
            stored_path: None,
            sha256: "not-a-hash".into(),
            size: 1,
            reason: "fixture".into(),
            quarantined_unix: 1,
            state: crate::QuarantineState::Held,
        });
        assert!(state.save(&dir).is_err());
        assert!(!dir.join("quarantine.txt").exists());
    }

    #[test]
    fn proof87_audit_head_noncanonical_count_refused() {
        let dir = temp_dir("head");
        let state = PersistedState::default();
        state.save(&dir).unwrap();
        std::fs::write(dir.join("audit-head.txt"), "+0 genesis\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.join("audit-head.txt"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        assert!(PersistedState::load(&dir).is_err());
    }
}

#[cfg(test)]
mod proof163_tests {
    use super::*;

    #[test]
    fn proof163_sshd_multi_token_and_unicode_ws_not_protected() {
        let hard = "Port 22\nPermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n";
        assert_eq!(
            check_from_sshd_config(Some(hard), "t").status,
            Status::Protected
        );
        for extra in [
            // Second AuthorizedKeysFile path is another key list
            // this check never vouched for; first-token-only
            // judging must not call it standard.
            "AuthorizedKeysFile .ssh/authorized_keys /tmp/evil_keys\n",
            "AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys\n",
            "AuthorizedKeysFile .ssh/authorized_keys\nAuthorizedKeysFile .ssh/authorized_keys2\n",
            // Extra token after a judged value: sshd rejects or
            // reads differently; not verified key-only.
            "PermitUserEnvironment no extra\n",
            "AuthorizedKeysCommand /bin/true extra\n",
            // Unicode whitespace is not sshd grammar; a NBSP-
            // indented directive must not be trim-repaired into
            // the judged config.
            "\u{a0}PermitUserEnvironment yes\n",
            "PermitUserEnvironment\u{a0}yes\n",
        ] {
            let text = format!("{hard}{extra}");
            assert_ne!(
                check_from_sshd_config(Some(&text), "t").status,
                Status::Protected,
                "{extra:?}"
            );
        }
        // The standard pair together remains standard.
        let pair = format!("{hard}AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2\n");
        assert_eq!(
            check_from_sshd_config(Some(&pair), "t").status,
            Status::Protected
        );
        // Sudoers: Unicode whitespace around an include makes
        // the evidence malformed, not verified absence.
        for text in [
            "#include\u{a0}/etc/sudoers.d/extra\nroot ALL=(ALL) ALL\n",
            "root ALL=(ALL) ALL\n\u{2003}alice ALL=(ALL) ALL\n",
        ] {
            assert_ne!(
                check_from_sudoers(text, "t").status,
                Status::Protected,
                "{text:?}"
            );
        }
    }

    #[test]
    fn proof163_privacy_file_exact_writer_grammar() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-security-proof163-privacy-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let good = PersistedState::default().privacy.serialize();
        let write_private = |text: &str| {
            std::fs::write(dir.join("privacy.txt"), text).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(
                    dir.join("privacy.txt"),
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
            }
        };
        write_private(&good);
        assert!(
            PersistedState::load(&dir).is_ok(),
            "{:?}",
            PersistedState::load(&dir).err()
        );
        let mut lines: Vec<&str> = good.lines().collect();
        lines.swap(1, 2);
        let reordered = format!("{}\n", lines.join("\n"));
        for bad in [
            good.replace('\n', "\r\n"),
            good.trim_end().to_string(),
            format!("{good}\n"),
            format!("# extra\n{good}"),
            good.replacen("crash-reports=0", "crash-reports = 0", 1),
            good.replacen("crash-reports=0\n", "", 1),
            reordered,
            "agent-api=1\n".to_string(),
        ] {
            write_private(&bad);
            assert!(PersistedState::load(&dir).is_err(), "{bad:?}");
            assert_eq!(
                std::fs::read_to_string(dir.join("privacy.txt")).unwrap(),
                bad
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[cfg(unix)]
    #[test]
    fn save_does_not_chmod_arbitrary_preexisting_dir() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("crabby-sec-state-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // Non-designated pre-existing dir (e.g. CRABBY_SECURITY_HOME=$HOME):
        // save must not chmod it 0700.
        let shared = base.join("shared-home");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        PersistedState::default().save(&shared).unwrap();
        assert_eq!(
            std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
            0o755
        );
        // Other-writable non-designated dir is refused.
        let open = base.join("open-home");
        std::fs::create_dir_all(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(PersistedState::default().save(&open).is_err());
        // Designated dir is tightened even when pre-existing.
        let designated = base.join("crabby-security");
        std::fs::create_dir_all(&designated).unwrap();
        std::fs::set_permissions(&designated, std::fs::Permissions::from_mode(0o755)).unwrap();
        PersistedState::default().save(&designated).unwrap();
        assert_eq!(
            std::fs::metadata(&designated).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod security3_tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-security-security3-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    #[test]
    fn sudo_defaults_dangerous_and_safe() {
        for text in [
            "Defaults timestamp_timeout=-1\nroot ALL=(ALL) ALL\n",
            "Defaults timestamp_timeout = -5\nroot ALL=(ALL) ALL\n",
            "Defaults env_keep += \"LD_PRELOAD\"\nroot ALL=(ALL) ALL\n",
            "Defaults env_keep=\"HOME DYLD_INSERT_LIBRARIES\"\nroot ALL=(ALL) ALL\n",
            "Defaults !env_reset\nroot ALL=(ALL) ALL\n",
            "Defaults secure_path=\"/usr/bin:relative/bin\"\nroot ALL=(ALL) ALL\n",
            "Defaults secure_path=\"/tmp/bin:/usr/bin\"\nroot ALL=(ALL) ALL\n",
            "Defaults secure_path=\"/home/alice/bin:/usr/bin\"\nroot ALL=(ALL) ALL\n",
            "Defaults secure_path=\":/usr/bin\"\nroot ALL=(ALL) ALL\n",
        ] {
            assert_eq!(
                check_from_sudoers(text, "t").status,
                Status::Attention,
                "{text}"
            );
        }
        let safe = "Defaults timestamp_timeout=5, env_reset\nDefaults env_keep=\"HOME EDITOR\"\nDefaults secure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\nroot ALL=(ALL) ALL\n";
        assert_eq!(check_from_sudoers(safe, "t").status, Status::Protected);
    }

    #[test]
    fn sudo_nopasswd_comment_quoted_and_last_match() {
        // Comment and quoted-argument mentions are not tags.
        for text in [
            "alice ALL=(ALL) ALL # NOPASSWD: ALL\n",
            "alice ALL=(ALL) /bin/echo \"NOPASSWD: ALL\"\n",
            "alice ALL=(ALL) /bin/echo 'NOPASSWD: ALL'\n",
        ] {
            assert_eq!(
                check_from_sudoers(text, "t").status,
                Status::Protected,
                "{text}"
            );
        }
        // Later PASSWD for the same user/host overrides.
        assert_eq!(
            check_from_sudoers(
                "alice ALL=(ALL) NOPASSWD: ALL\nalice ALL=(ALL) PASSWD: ALL\n",
                "t"
            )
            .status,
            Status::Protected
        );
        assert_eq!(
            check_from_sudoers(
                "alice ALL=(ALL) PASSWD: ALL\nalice ALL=(ALL) NOPASSWD: ALL\n",
                "t"
            )
            .status,
            Status::Attention
        );
        // Different host does not override; a specific PASSWD
        // does not cancel NOPASSWD: ALL, but does cancel the
        // same specific command.
        assert_eq!(
            check_from_sudoers(
                "alice host1=(ALL) NOPASSWD: ALL\nalice host2=(ALL) PASSWD: ALL\n",
                "t"
            )
            .status,
            Status::Attention
        );
        assert_eq!(
            check_from_sudoers(
                "alice ALL=(ALL) NOPASSWD: ALL\nalice ALL=(ALL) PASSWD: /bin/ls\n",
                "t"
            )
            .status,
            Status::Attention
        );
        assert_eq!(
            check_from_sudoers(
                "alice ALL=(ALL) NOPASSWD: /bin/ls\nalice ALL=(ALL) PASSWD: /bin/ls\n",
                "t"
            )
            .status,
            Status::Protected
        );
    }

    #[test]
    fn sudo_continuation_never_crosses_file_boundary() {
        // The continuation in file 1 must not join file 2's tag
        // into a grant; each file alone is incomplete evidence.
        let check =
            check_from_sudoers_multi(&["alice ALL=(ALL) \\\n", "NOPASSWD: ALL\n"], "t", false);
        assert_eq!(check.status, Status::Unknown, "{}", check.detail);
        // Within one file the same continuation is a grant.
        assert_eq!(
            check_from_sudoers("alice ALL=(ALL) \\\n    NOPASSWD: ALL\n", "t").status,
            Status::Attention
        );
        // Grants merge across files in order, last-match included.
        let merged = check_from_sudoers_multi(
            &[
                "alice ALL=(ALL) NOPASSWD: ALL\n",
                "alice ALL=(ALL) PASSWD: ALL\n",
            ],
            "t",
            false,
        );
        assert_eq!(merged.status, Status::Protected);
    }

    #[test]
    fn path_type_bits_and_honest_reasons() {
        // Regular-file mode is not a PATH directory.
        let c = check_from_path_entries(&[("/usr/bin".to_string(), Some(0o100755))]);
        assert_ne!(c.status, Status::Protected);
        assert!(c.detail.contains("not a directory"), "{}", c.detail);
        assert_eq!(
            check_from_path_entries(&[("/usr/bin".to_string(), Some(0o40755))]).status,
            Status::Protected
        );
        // Probe-observed reasons are stated as themselves.
        let c = check_from_ssh_key_perms_detailed(
            Some(0o700),
            &[("id_ed25519".into(), 0o600)],
            &["authorized_keys is owned by uid 1001 (not root or you)".to_string()],
        );
        assert_eq!(c.status, Status::AtRisk);
        assert!(c.detail.contains("owned by uid 1001"), "{}", c.detail);
        assert!(
            !c.detail.contains("readable by others: authorized_keys"),
            "{}",
            c.detail
        );
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_writability_and_sticky_exception() {
        use std::os::unix::fs::PermissionsExt;
        let base = temp_dir("ancestors");
        let tools = base.join("tools");
        let bin = tools.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&tools, std::fs::Permissions::from_mode(0o777)).unwrap();
        // Writable ancestor without sticky bit: problem.
        assert!(ancestor_problem(&bin).is_some());
        // Sticky other-writable ancestor with trusted-owned
        // entry: no problem from that ancestor.
        std::fs::set_permissions(&tools, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert_eq!(ancestor_problem(&tools), None);
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn config_authority_requires_root_owned_private_file() {
        if effective_uid() == 0 {
            return; // root-owned fixture would be authoritative
        }
        let base = temp_dir("authority");
        let config = base.join("sshd_config");
        std::fs::write(&config, "PasswordAuthentication no\n").unwrap();
        let problem = config_authority_problem(&config).expect("euid-owned config");
        assert!(problem.contains("not root"), "{problem}");
        // Symlink target is judged, not the link.
        let link = base.join("link_config");
        std::os::unix::fs::symlink(&config, &link).unwrap();
        assert!(config_authority_problem(&link).is_some());
        // Capping: Protected contents under a non-authoritative
        // config become Attention with the reason.
        let hard = "PermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n";
        let check = cap_for_authority(
            check_from_sshd_config(Some(hard), "t"),
            config_authority_problem(&config),
        );
        assert_eq!(check.status, Status::Attention);
        assert!(
            check.detail.contains("not authoritative"),
            "{}",
            check.detail
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn state_dir_group_writable_or_symlink_ancestor_refused() {
        use std::os::unix::fs::PermissionsExt;
        let base = temp_dir("statedir");
        let dir = base.join("crabby-security");
        let mut state = PersistedState::default();
        state
            .policy
            .set_granted(crate::AgentScope::ReadStatus, true)
            .unwrap();
        state.save(&dir).unwrap();
        assert!(PersistedState::load(&dir)
            .unwrap()
            .policy
            .is_granted(crate::AgentScope::ReadStatus));
        // Planted/shared group-writable directory must not load
        // grants, and save must not "fix" it by chmod.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(PersistedState::load(&dir).is_err());
        assert!(PersistedState::default().save(&dir).is_err());
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o775
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Symlink ancestor refused.
        let link = base.join("link");
        std::os::unix::fs::symlink(&base, &link).unwrap();
        assert!(PersistedState::load(&link.join("crabby-security")).is_err());
        // Other-writable non-sticky ancestor refused.
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(PersistedState::load(&dir).is_err());
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(PersistedState::load(&dir).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn generation_manifest_mixed_tampered_and_legacy() {
        let dir = temp_dir("manifest").join("crabby-security");
        let mut state = PersistedState::default();
        assert!(state.audit.append_local("act", "t", "one"));
        state.save(&dir).unwrap();
        assert!(dir.join(MANIFEST_NAME).exists());
        assert!(PersistedState::load(&dir).is_ok());
        // Tampering one file (still individually valid) breaks
        // the manifest match.
        let privacy = std::fs::read_to_string(dir.join("privacy.txt")).unwrap();
        std::fs::write(
            dir.join("privacy.txt"),
            privacy.replacen("agent-api=0", "agent-api=1", 1),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.join("privacy.txt"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        assert!(PersistedState::load(&dir).is_err());
        std::fs::write(dir.join("privacy.txt"), &privacy).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.join("privacy.txt"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        assert!(PersistedState::load(&dir).is_ok());
        // Audit + head co-deletion under a present manifest.
        std::fs::remove_file(dir.join("audit.txt")).unwrap();
        std::fs::remove_file(dir.join("audit-head.txt")).unwrap();
        assert!(PersistedState::load(&dir).is_err());
        // Legacy: no manifest loads, next save writes one.
        let legacy = temp_dir("legacy").join("crabby-security");
        PersistedState::default().save(&legacy).unwrap();
        std::fs::remove_file(legacy.join(MANIFEST_NAME)).unwrap();
        let loaded = PersistedState::load(&legacy).unwrap();
        loaded.save(&legacy).unwrap();
        assert!(legacy.join(MANIFEST_NAME).exists());
        assert!(PersistedState::load(&legacy).is_ok());
    }

    #[test]
    fn stale_writer_privacy_only_change_refused() {
        let dir = temp_dir("stale").join("crabby-security");
        PersistedState::default().save(&dir).unwrap();
        let mut stale = PersistedState::load(&dir).unwrap();
        let mut newer = PersistedState::load(&dir).unwrap();
        // Privacy-only save: audit chain unchanged, so only the
        // generation fingerprint can catch the stale writer.
        newer.privacy.set("agent-api", true).unwrap();
        newer.save(&dir).unwrap();
        stale
            .policy
            .set_granted(crate::AgentScope::ReadStatus, true)
            .unwrap();
        assert!(stale.save(&dir).is_err(), "stale save must refuse");
        let loaded = PersistedState::load(&dir).unwrap();
        assert!(loaded.privacy.get("agent-api").unwrap().enabled);
        assert!(!loaded.policy.is_granted(crate::AgentScope::ReadStatus));
        // Idempotent re-save of the same generation, then a
        // noted generation allows the next mutated save.
        let mut writer = PersistedState::load(&dir).unwrap();
        writer.privacy.set("crash-reports", true).unwrap();
        writer.save(&dir).unwrap();
        writer.save(&dir).unwrap();
        writer.note_saved_generation();
        writer.privacy.set("crash-reports", false).unwrap();
        writer.save(&dir).unwrap();
        assert!(PersistedState::load(&dir).is_ok());
    }

    #[test]
    fn evidence_and_error_paths_sanitized() {
        let check =
            check_from_sudoers("root ALL=(ALL) ALL\n", "evidence\nforged line\u{202e}spoof");
        assert!(!check.evidence.contains('\n'), "{:?}", check.evidence);
        assert!(!check.evidence.contains('\u{202e}'), "{:?}", check.evidence);
        let check = check_from_sshd_config(None, "a\rb\u{2066}c");
        assert!(!check.evidence.contains('\r'));
        assert!(!check.evidence.contains('\u{2066}'));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let base = temp_dir("sanitize");
            let dir = base.join("bad\nname\u{202e}");
            std::fs::create_dir_all(&dir).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
            let err = PersistedState::load(&dir).unwrap_err();
            assert!(!err.contains('\n'), "{err:?}");
            assert!(!err.contains('\u{202e}'), "{err:?}");
            let _ = std::fs::remove_dir_all(&base);
        }
    }
}

#[cfg(test)]
mod security4_tests {
    use super::*;

    #[test]
    fn sudoers_colon_specs_do_not_hide_nopasswd() {
        // Two host/command specs on one line: the later PASSWD
        // spec must not relabel the earlier NOPASSWD grant.
        let c = check_from_sudoers(
            "alice ALL = NOPASSWD: /bin/ls : ALL = PASSWD: /bin/cat\n",
            "test",
        );
        assert_eq!(c.status, Status::Attention, "{}", c.detail);
        // Reverse order: PASSWD first, NOPASSWD second host.
        let c = check_from_sudoers(
            "alice ALL = PASSWD: /bin/cat : otherhost = NOPASSWD: /bin/ls\n",
            "test",
        );
        assert_eq!(c.status, Status::Attention, "{}", c.detail);
        // PASSWD override for the same host still removes it.
        let c = check_from_sudoers(
            "alice ALL = NOPASSWD: /bin/ls\nalice ALL = PASSWD: /bin/ls\n",
            "test",
        );
        assert_eq!(c.status, Status::Protected, "{}", c.detail);
    }

    #[test]
    fn fresh_state_cannot_overwrite_existing_generation() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security4-fresh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut first = PersistedState::default();
        first.privacy.set("agent-api", true).unwrap();
        first.save(&dir).unwrap();
        // Fresh (never-loaded) state must not roll the
        // privacy-only generation back.
        assert!(PersistedState::default().save(&dir).is_err());
        let loaded = PersistedState::load(&dir).unwrap();
        assert!(loaded.privacy.get("agent-api").unwrap().enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod security5_tests {
    use super::*;

    #[test]
    fn sudo_tag_chains_and_includedir_position() {
        for text in [
            "alice ALL = NOEXEC:NOPASSWD: /bin/ls\n",
            "alice ALL = SETENV:NOPASSWD:/bin/ls\n",
        ] {
            assert_eq!(
                check_from_sudoers(text, "t").status,
                Status::Attention,
                "{text}"
            );
        }
        // Inert drop-in (no includedir) must not hide a grant.
        assert!(ordered_sudo_texts("alice ALL = NOPASSWD: /bin/ls\n", &[]).is_none());
        // Includedir at top: later main NOPASSWD wins over
        // drop-in PASSWD.
        let main = "@includedir /etc/sudoers.d\nalice ALL = NOPASSWD: /bin/ls\n";
        let dropins = vec!["alice ALL = PASSWD: /bin/ls\n".to_string()];
        let texts = ordered_sudo_texts(main, &dropins).unwrap();
        let refs: Vec<&str> = texts.iter().map(|t| t.as_str()).collect();
        assert_eq!(
            check_from_sudoers_multi(&refs, "t", true).status,
            Status::Attention
        );
        // Includedir at end: drop-in PASSWD overrides.
        let main2 = "alice ALL = NOPASSWD: /bin/ls\n@includedir /etc/sudoers.d\n";
        let texts2 = ordered_sudo_texts(main2, &dropins).unwrap();
        let refs2: Vec<&str> = texts2.iter().map(|t| t.as_str()).collect();
        assert_eq!(
            check_from_sudoers_multi(&refs2, "t", true).status,
            Status::Protected
        );
    }
}

#[cfg(test)]
mod security6_tests {
    use super::*;
    #[test]
    fn sudo_passwd_for_other_runas_does_not_cancel_root_grant() {
        let text = "alice ALL=(root) NOPASSWD: /bin/ls\nalice ALL=(www-data) PASSWD: /bin/ls\n";
        assert_eq!(
            check_from_sudoers(text, "sudoers").status,
            Status::Attention
        );
        // Same-runas PASSWD still cancels (last match).
        let text = "alice ALL=(root) NOPASSWD: /bin/ls\nalice ALL=(root) PASSWD: /bin/ls\n";
        assert_eq!(
            check_from_sudoers(text, "sudoers").status,
            Status::Protected
        );
        // Unspecified runas is root.
        let text = "alice ALL=NOPASSWD: /bin/ls\nalice ALL=(www-data) PASSWD: ALL\n";
        assert_eq!(
            check_from_sudoers(text, "sudoers").status,
            Status::Attention
        );
    }
}

#[cfg(test)]
mod security7_tests {
    use super::*;
    #[test]
    fn sshd_double_equals_never_protected_and_sudo_attached_chain() {
        let good = "PermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n";
        assert_eq!(
            check_from_sshd_config(Some(good), "sshd").status,
            Status::Protected
        );
        for bad in [
            good.replace("PasswordAuthentication no", "PasswordAuthentication==no"),
            good.replace("PasswordAuthentication no", "PasswordAuthentication = = no"),
            good.replace(
                "PermitRootLogin prohibit-password",
                "PermitRootLogin==prohibit-password",
            ),
        ] {
            assert_ne!(
                check_from_sshd_config(Some(&bad), "sshd").status,
                Status::Protected,
                "{bad}"
            );
        }
        // Single = with spaces is still canonical grammar.
        let spaced = good.replace("PasswordAuthentication no", "PasswordAuthentication = no");
        assert_eq!(
            check_from_sshd_config(Some(&spaced), "sshd").status,
            Status::Protected
        );
        for text in [
            "alice ALL=(root)NOEXEC:NOPASSWD:/bin/ls\n",
            "alice ALL=(root)SETENV:NOPASSWD:ALL\n",
        ] {
            assert_eq!(
                check_from_sudoers(text, "sudoers").status,
                Status::Attention,
                "{text}"
            );
        }
        assert_eq!(
            check_from_sudoers("alice ALL=(root)GARBAGE:/bin/ls\n", "sudoers").status,
            Status::Unknown
        );
    }
}

#[cfg(test)]
mod security_depth_hardening_tests {
    use super::*;

    #[test]
    fn persisted_state_debug_is_counts_only() {
        let mut state = PersistedState::default();
        assert!(state
            .audit
            .append_local("act", "/tmp/password=hunter2", "token=hunter2"));
        state.loaded_fingerprint = Some("fingerprint-hunter2".into());
        let debug = format!("{state:?}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(debug.contains("audit_entries"));
    }

    #[test]
    fn parser_lists_capped_with_honest_counts() {
        let keys: Vec<(String, u32)> = (0..20).map(|i| (format!("key{i}"), 0o644)).collect();
        let check = check_from_ssh_key_perms(Some(0o700), &keys);
        assert_eq!(check.status, Status::AtRisk);
        assert!(check.detail.contains("and 12 more"), "{}", check.detail);
        let many: Vec<(String, u32)> = (0..5000).map(|i| (format!("key{i}"), 0o600)).collect();
        assert_eq!(
            check_from_ssh_key_perms(Some(0o700), &many).status,
            Status::Unknown
        );
        let sudoers: String = (0..20)
            .map(|i| format!("user{i} ALL=(root) NOPASSWD: /bin/ls\n"))
            .collect();
        let check = check_from_sudoers(&sudoers, "sudoers");
        assert!(check.detail.contains("and 12 more"), "{}", check.detail);
        let entries: Vec<(String, Option<u32>)> = (0..20)
            .map(|i| (format!("/nonexistent-{i}"), None))
            .collect();
        let check = check_from_path_entries(&entries);
        assert!(check.detail.contains("and 12 more"), "{}", check.detail);
    }
}
