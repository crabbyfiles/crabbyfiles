//! Greeter remembered choices: last user, last session,
//! locale, keyboard and accessibility settings, persisted
//! across greeter restarts.
//!
//! A real greeter remembers who signed in last and with which
//! session/language; this preview rebuilt defaults every run.
//! This module stores exactly those non-credential choices.
//!
//! SECURITY: nothing here is a credential, a credential hint,
//! or derived from one. Usernames/session ids/locale codes
//! only, validated against the discovered lists on apply so a
//! stale or forged file cannot select a nonexistent user or
//! session (it falls back to defaults and says so).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Prefs files are tiny; anything larger is corrupt or forged
/// and parses as defaults instead of being read unbounded.
pub const MAX_PREFS_BYTES: u64 = 64 * 1024;
const MAX_VALUE_CHARS: usize = 128;
/// Path caps: a prefs path is a short config path, never a
/// hostile multi-kilobyte component chain. The file-name cap
/// leaves room for the `.<name>.tmp-<32 hex>` temp shape
/// inside the usual 255-byte component limit.
const MAX_PREFS_PATH_BYTES: usize = 4096;
const MAX_PREFS_PATH_COMPONENTS: usize = 64;
const MAX_PREFS_FILE_NAME_BYTES: usize = 200;

/// Directory components prefs must never be planted in or
/// read from, compared case-insensitively with trailing
/// dots/spaces stripped (Windows and case-insensitive
/// filesystems treat ` .SSH. ` spellings as the same dir).
/// Credential stores and key material live here; a greeter
/// prefs write has no business creating files beside them.
const SENSITIVE_COMPONENTS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".password-store",
    "keyrings",
    "keychains",
];

fn is_sensitive_component(part: &str) -> bool {
    let normalized = part.trim_end_matches(['.', ' ']).to_ascii_lowercase();
    SENSITIVE_COMPONENTS.contains(&normalized.as_str())
}

/// Basenames a prefs save must never replace, however the
/// path was spelled: replacing any of these with prefs
/// grammar is a wrong-target write, not a prefs save.
fn is_sensitive_file_name(name: &str) -> bool {
    let lower = name.trim_end_matches(['.', ' ']).to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "passwd"
            | "shadow"
            | "group"
            | "gshadow"
            | "sudoers"
            | "authorized_keys"
            | "authorized_keys2"
            | "known_hosts"
            | ".bashrc"
            | ".bash_profile"
            | ".profile"
            | ".zshrc"
            | ".env"
            | "credentials"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | ".netrc"
            | ".git-credentials"
            | ".npmrc"
            | ".pypirc"
            | ".dockercfg"
    ) || lower.starts_with("id_rsa.")
        || lower.starts_with("id_ed25519.")
        || lower.starts_with("id_ecdsa.")
        || lower.starts_with("id_dsa.")
        // Key material by extension: replacing a `.pem`/`.key`
        // with prefs grammar destroys it just as surely.
        || [".pem", ".key", ".p12", ".pfx", ".kdbx", ".keytab"]
            .iter()
            .any(|ext| lower.ends_with(ext))
}

/// Where greeter prefs live by default:
/// `$XDG_CONFIG_HOME/crabby/login-prefs.txt` or
/// `~/.config/crabby/login-prefs.txt` on Linux, Application Support
/// on macOS, `%APPDATA%\Crabby\` on Windows. Absolute bases
/// only; `None` when no usable base is known (prefs then stay
/// session-only rather than landing in the cwd).
pub fn default_path() -> Option<PathBuf> {
    default_path_from(
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
        std::env::var_os("APPDATA").map(PathBuf::from),
        std::env::consts::OS,
    )
}

/// Pure core of [`default_path`] (widgets pattern).
pub fn default_path_from(
    xdg_config_home: Option<PathBuf>,
    home: Option<PathBuf>,
    appdata: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    let usable = |p: &PathBuf| {
        // Non-UTF-8 bases are refused, never lossy-rebuilt
        // into a different directory (login7).
        let Some(text) = p.to_str() else {
            return false;
        };
        if text.is_empty() || text.len() > 1024 {
            return false;
        }
        if text
            .chars()
            .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
        {
            return false;
        }
        if os == "windows" {
            // Drive-absolute only: a UNC or device (`\\?\`,
            // `\\.\`) base would put greeter prefs on a
            // network share or device namespace another host
            // controls. Components must be plain Win32 names:
            // no alternate-data-stream `:` spellings, no
            // trailing dot/space aliases, no reserved device
            // names, no system or credential-store dirs.
            let b = text.as_bytes();
            let reserved = |part: &str| {
                let stem = part
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(['.', ' '])
                    .to_ascii_uppercase();
                matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                    || (stem.len() == 4
                        && (stem.starts_with("COM") || stem.starts_with("LPT"))
                        && stem.as_bytes()[3].is_ascii_digit())
            };
            b.len() > 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/')
                && text[3..].split(['\\', '/']).all(|part| {
                    !part.is_empty()
                        && part != "."
                        && part != ".."
                        && part.len() <= 255
                        && !part.contains(':')
                        && part.trim_end_matches(['.', ' ']) == part
                        && !reserved(part)
                        && !is_sensitive_component(part)
                        && !matches!(
                            part.to_ascii_lowercase().as_str(),
                            "windows"
                                | "system32"
                                | "syswow64"
                                | "program files"
                                | "program files (x86)"
                                | "programdata"
                        )
                })
        } else {
            // Clean absolute only: root, `//`, trailing slash
            // and `.`/`..` detours are not a home/config base.
            text.len() > 1
                && text.starts_with('/')
                && text.split('/').skip(1).all(|part| {
                    !part.is_empty() && part != "." && part != ".." && part.len() <= 255
                })
                // Staged/system bases are not a home (login6):
                // untrusted XDG/HOME must not plant prefs in
                // world-writable or system dirs. /var/lib/<user>
                // stays legal.
                && !["/tmp", "/var/tmp", "/dev/shm", "/etc", "/usr", "/bin", "/sbin", "/proc", "/sys", "/dev", "/var/www"]
                    .iter()
                    .any(|p| text == *p || text.starts_with(&format!("{p}/")))
                // Sensitive dot-dirs are not a prefs base
                // (login7): prefs creation must not land in
                // ~/.ssh or ~/.gnupg, under any case or
                // trailing-dot spelling of them either.
                && !text.split('/').any(is_sensitive_component)
        }
    };
    // One trailing slash on an otherwise clean base is
    // ordinary spelling, not a detour.
    let trim_base = |p: PathBuf| {
        // Trim on the original spelling only when it is
        // valid UTF-8 (login7); a non-UTF-8 base is left
        // untouched for `usable` to refuse, never rebuilt
        // from lossy text into a different directory.
        match p.to_str() {
            Some(text) if text.len() > 1 && text.ends_with('/') => {
                PathBuf::from(text.trim_end_matches('/'))
            }
            // A trailing backslash is a separator spelling on
            // Windows only; on Unix it is a filename byte and
            // trimming it would name a different directory.
            Some(text) if os == "windows" && text.len() > 3 && text.ends_with('\\') => {
                PathBuf::from(text.trim_end_matches('\\'))
            }
            _ => p,
        }
    };
    let xdg_config_home = xdg_config_home.map(trim_base);
    let home = home.map(trim_base);
    let appdata = appdata.map(trim_base);
    let dir = match os {
        "windows" => appdata.filter(|p| usable(p))?.join("Crabby"),
        "macos" => home
            .filter(|p| usable(p))?
            .join("Library/Application Support/Crabby"),
        _ => match xdg_config_home.filter(|p| usable(p)) {
            Some(x) => x.join("crabby"),
            None => home.filter(|p| usable(p))?.join(".config/crabby"),
        },
    };
    Some(dir.join("login-prefs.txt"))
}

/// Honest outcome of a prefs load. `load_from` folds every
/// non-`Loaded` outcome into defaults; this status says why,
/// so a forged/untrusted file is distinguishable from a
/// first run with no file at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrefsLoadStatus {
    Loaded,
    Missing,
    /// A parent component is a symlink/non-directory, or the
    /// final prefs directory is foreign-owned or
    /// group/world-writable.
    UntrustedParent,
    /// The file itself is a symlink, non-regular, foreign
    /// owned, group/world-writable, or multiply linked.
    UntrustedFile,
    Oversize,
    InvalidUtf8,
    /// Readable and trusted, but not exact writer grammar.
    InvalidFormat,
    /// OS error, by kind only: the error text and the path
    /// that produced it never ride along into logs or Debug
    /// output (a prefs path names the account's home).
    IoError(std::io::ErrorKind),
}

fn read_bounded(path: &Path) -> Result<String, PrefsLoadStatus> {
    // No-follow, non-blocking open: a symlinked prefs file is
    // not read through (save replaces it by rename, so load
    // must not trust a target save would never write), and a
    // fifo at the prefs path refuses instead of blocking on
    // open. Defaults cover every refusal.
    // Non-Unix has no O_NOFOLLOW in std: refuse a symlink or
    // non-regular entry by metadata before opening. The
    // check-to-open race remains on those platforms (a
    // swapped-in link could still be followed); the grammar,
    // size and parent checks still bound what loads.
    #[cfg(not(unix))]
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_symlink() || !md.is_file() => {
            return Err(PrefsLoadStatus::UntrustedFile);
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(PrefsLoadStatus::Missing);
        }
        Err(e) => return Err(PrefsLoadStatus::IoError(e.kind())),
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW | O_NONBLOCK raw values (no libc dep):
        // Linux/Android vs macOS/BSD, as in crabby-calendar.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        options.custom_flags(flags);
    }
    let file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PrefsLoadStatus::Missing
        } else if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            // O_NOFOLLOW on a symlink is ELOOP: that is the
            // documented UntrustedFile case, not a bare IO error.
            PrefsLoadStatus::UntrustedFile
        } else {
            PrefsLoadStatus::IoError(e.kind())
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| PrefsLoadStatus::IoError(e.kind()))?;
    if !meta.is_file() {
        return Err(PrefsLoadStatus::UntrustedFile);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // A group/world-writable or foreign-owned prefs file
        // can preselect the user/session/locale/keyboard in
        // the greeter; treat it as absent and load safe
        // defaults, mirroring lock prefs. Save writes exactly
        // 0600 owner-only, so any other mode — executable,
        // read-only, special bits — was not written by us.
        if meta.mode() & 0o7777 != 0o600
            || meta.uid() != crate::discover::euid()
            || meta.nlink() != 1
        {
            return Err(PrefsLoadStatus::UntrustedFile);
        }
    }
    if meta.len() > MAX_PREFS_BYTES {
        return Err(PrefsLoadStatus::Oversize);
    }
    // Read cap+1 bytes so oversize is proven, not truncated
    // into a parseable prefix: anything larger than the cap
    // is corrupt or forged and loads as defaults whole.
    // Pre-sized so growth reallocations never free an
    // unwiped copy of the prefs text.
    let mut buf = Vec::with_capacity((MAX_PREFS_BYTES + 1) as usize);
    if let Err(e) = file.take(MAX_PREFS_BYTES + 1).read_to_end(&mut buf) {
        crate::model::wipe_bytes(&mut buf);
        return Err(PrefsLoadStatus::IoError(e.kind()));
    }
    if buf.len() as u64 > MAX_PREFS_BYTES {
        crate::model::wipe_bytes(&mut buf);
        return Err(PrefsLoadStatus::Oversize);
    }
    String::from_utf8(buf).map_err(|e| {
        let mut bytes = e.into_bytes();
        crate::model::wipe_bytes(&mut bytes);
        PrefsLoadStatus::InvalidUtf8
    })
}

/// Every existing component of `parent` must be a plain
/// directory: `create_dir_all` plus temp+rename below a
/// symlinked component would land the prefs inside the link
/// target, not where the spelled path says. macOS's own
/// /tmp, /var and /etc links to their canonical /private
/// targets are exempt so state under a runner temp dir keeps
/// working.
fn check_parent_components(parent: &Path) -> std::io::Result<()> {
    let mut cur = std::path::PathBuf::new();
    let total = parent.components().count();
    for (i, comp) in parent.components().enumerate() {
        cur.push(comp.as_os_str());
        let md = match std::fs::symlink_metadata(&cur) {
            Ok(md) => md,
            // Not created yet; save creates it level by level.
            // Any other metadata failure (permission, loop) is
            // not "missing" and must not be read as first run.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if md.file_type().is_symlink() {
            if is_macos_canonical_link(&cur) {
                continue;
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "prefs directory component is a symlink",
            ));
        }
        if !md.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "prefs directory component is not a directory",
            ));
        }
        // Ancestor trust (login7): a group/world-writable
        // (non-sticky) or foreign-owned ancestor lets an
        // attacker pre-rename a stale trusted prefs dir
        // into place; final-dir checks alone cannot see
        // it. Sticky world-writable ancestors (/tmp) and
        // root/euid-owned ones are ordinary.
        // The final component is verify_final_dir's job
        // (and save tightens a loose designated dir);
        // ancestor trust applies above it.
        #[cfg(unix)]
        if i + 1 < total {
            use std::os::unix::fs::MetadataExt;
            let sticky = md.mode() & 0o1000 != 0;
            // World-writable non-sticky or foreign-owned.
            // Own-group writable (umask 002/007) is ordinary
            // for home/config ancestors.
            if (md.mode() & 0o002 != 0 && !sticky)
                || (md.uid() != 0 && md.uid() != crate::discover::euid())
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "prefs directory ancestor is foreign-owned or writable",
                ));
            }
        }
    }
    Ok(())
}

/// macOS's own /tmp, /var, /etc links to /private are exempt
/// from the symlink-component refusal — on macOS only. On
/// any other OS a `/tmp -> private/tmp` link is a planted
/// redirect and gets no exemption.
#[cfg(target_os = "macos")]
fn is_macos_canonical_link(path: &Path) -> bool {
    let Ok(target) = std::fs::read_link(path) else {
        return false;
    };
    matches!(
        (path.to_str(), target.to_str()),
        (Some("/tmp"), Some("private/tmp"))
            | (Some("/var"), Some("private/var"))
            | (Some("/etc"), Some("private/etc"))
    )
}

#[cfg(not(target_os = "macos"))]
fn is_macos_canonical_link(_path: &Path) -> bool {
    false
}

/// The final prefs directory must be ours: a plain directory
/// (not a symlink), owned by this process's euid, and not
/// group/world-writable. A writable or foreign-owned final
/// dir lets someone else swap the prefs file (or the temp)
/// between check and rename and preselect the greeter's
/// user/session. Ancestors are only checked for symlink/
/// non-directory components: `/tmp` (sticky, world-writable)
/// and a shared home are ordinary ancestors, so the residual
/// TOCTOU is an attacker who can already write an ancestor
/// and wins a race against the re-checks in `save_atomic`;
/// std has no openat/renameat to close it fully, and no new
/// dependency is taken for one.
fn verify_final_dir(dir: &Path) -> std::io::Result<()> {
    let md = std::fs::symlink_metadata(dir)?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "prefs directory is not a plain directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Owner rwx, no group/world write, no special bits:
        // a setgid final dir would group-own every temp, and
        // a dir the owner cannot fully use cannot be the
        // designated prefs dir save/load can trust.
        if md.uid() != crate::discover::euid()
            || md.mode() & 0o700 != 0o700
            || md.mode() & 0o7022 != 0
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "prefs directory is foreign-owned or group/world-writable",
            ));
        }
    }
    Ok(())
}

/// Random temp suffix: `/dev/urandom` on Unix, else a
/// time+pid+counter hash. No new dependency either way; the
/// create-new open is what makes a guessed name harmless,
/// randomness just keeps guesses from colliding/DoSing.
fn temp_suffix() -> String {
    #[cfg(unix)]
    {
        let mut bytes = [0u8; 16];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut bytes).is_ok() {
                let suffix: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                crate::model::wipe_bytes(&mut bytes);
                return suffix;
            }
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // SplitMix64 over time/pid/seq.
    let mut z = nanos
        ^ (std::process::id() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ seq.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    format!("{:016x}", z ^ (z >> 31))
}

/// Best-effort removal of stale temp files from crashed
/// saves: only our exact temp shape, plain regular files
/// (never symlinks), owner-only mode, older than `max_age`.
/// Bounded scan; a live save's fresh temp is never touched.
fn cleanup_stale_temps(dir: &Path, file_name: &str, max_age: std::time::Duration) {
    let prefix = format!(".{file_name}.tmp-");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.take(256) {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(suffix) = name.strip_prefix(&prefix) else {
            continue;
        };
        // Exact temp shape only: 32 hex (urandom) or 16 hex
        // (fallback). A prefix-matching user file survives.
        if !matches!(suffix.len(), 16 | 32)
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            continue;
        }
        let path = entry.path();
        let Ok(md) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !md.is_file() || md.file_type().is_symlink() || md.len() > MAX_PREFS_BYTES {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // Exactly the temp shape save creates: own uid,
            // mode 0600, single link. Anything else with a
            // temp-shaped name is not ours to delete.
            if md.uid() != crate::discover::euid() || md.mode() & 0o7777 != 0o600 || md.nlink() != 1
            {
                continue;
            }
        }
        let stale = md
            .modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age >= max_age);
        if stale {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// One path discipline for load and save: absolute, capped,
/// no `.`/`..` detours, a plain UTF-8 file name that is not
/// a sensitive basename, no credential-store component, and
/// a real parent directory (never the filesystem root, whose
/// ownership/mode save must never tighten or trust as a
/// prefs dir). Relative paths are cwd-dependent and can land
/// prefs in a tree the caller never named.
fn validate_prefs_path(path: &Path) -> bool {
    if !path.is_absolute() || path.as_os_str().len() > MAX_PREFS_PATH_BYTES {
        return false;
    }
    // components() normalises interior CurDir away; judge the
    // raw spelling so `/home/alice/./prefs` is refused too.
    if let Some(raw) = path.to_str() {
        // Writer shape only: no `//` (POSIX implementation-
        // defined / UNC spelling), empty interior segments,
        // or a trailing separator naming a directory.
        if raw.starts_with("//")
            || raw.ends_with('/')
            || raw
                .split('/')
                .skip(1)
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return false;
        }
        #[cfg(windows)]
        if raw.ends_with('\\')
            || raw
                .split('\\')
                .skip(1)
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return false;
        }
    }
    let mut components = 0usize;
    for comp in path.components() {
        components += 1;
        if components > MAX_PREFS_PATH_COMPONENTS {
            return false;
        }
        match comp {
            std::path::Component::RootDir => {}
            std::path::Component::Normal(part) => {
                let Some(part) = part.to_str() else {
                    return false;
                };
                if part.len() > 255
                    || part
                        .chars()
                        .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
                    || is_sensitive_component(part)
                {
                    return false;
                }
                #[cfg(windows)]
                {
                    // ADS `:` spellings, trailing dot/space
                    // aliases and reserved device names name
                    // a different file than spelled.
                    let stem = part
                        .split('.')
                        .next()
                        .unwrap_or("")
                        .trim_end_matches(['.', ' '])
                        .to_ascii_uppercase();
                    if part.contains(':')
                        || part.trim_end_matches(['.', ' ']) != part
                        || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                        || (stem.len() == 4
                            && (stem.starts_with("COM") || stem.starts_with("LPT"))
                            && stem.as_bytes()[3].is_ascii_digit())
                    {
                        return false;
                    }
                }
            }
            // Prefix (Windows drive) is the root spelling;
            // CurDir/ParentDir are detours, never writer paths.
            std::path::Component::Prefix(_) => {}
            std::path::Component::CurDir | std::path::Component::ParentDir => return false,
        }
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    if parent.as_os_str().is_empty()
        || !parent
            .components()
            .any(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    !name.is_empty()
        && name.len() <= MAX_PREFS_FILE_NAME_BYTES
        && name != "."
        && name != ".."
        && !is_sensitive_file_name(name)
}

/// Write via a fresh, exclusively-created temp file with a
/// random name in the same directory, then rename and fsync
/// the directory (fsync failure is reported, not swallowed:
/// the rename happened but durability is unproven). A
/// pre-planted symlink at any predictable temp path is never
/// followed, truncated, or removed; the temp is 0600 on
/// Unix. The final directory is verified (owner, mode, not
/// a symlink) before creation, after creation, and again
/// immediately before rename; a prefs directory we create
/// is 0700. Residual ancestor-swap TOCTOU: see
/// `verify_final_dir`.
pub(crate) fn save_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    if text.len() as u64 > MAX_PREFS_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "prefs text exceeds cap",
        ));
    }
    // Sealed to prefs: this helper writes exact writer
    // grammar only, so no caller can park arbitrary (or
    // secret) text on disk through the prefs path, and the
    // path itself passes the same discipline load applies.
    if !validate_prefs_path(path) || GreeterPrefs::deserialize_checked(text).is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "prefs path or text is not writer-shaped",
        ));
    }
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "prefs path has no parent")
    })?;
    check_parent_components(parent)?;
    let existed = match std::fs::symlink_metadata(parent) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    if !existed {
        // Create level by level, re-checking each prefix
        // before descending: recursive creation below a
        // component swapped for a symlink mid-create would
        // plant directories inside the link target before
        // any re-check could refuse. Ancestors are created
        // 0755, the final prefs dir 0700, both umask-bound
        // only downward (never group/world-writable).
        let mut cur = PathBuf::new();
        let total = parent.components().count();
        for (i, comp) in parent.components().enumerate() {
            cur.push(comp.as_os_str());
            if !matches!(comp, std::path::Component::Normal(_)) {
                continue;
            }
            match std::fs::symlink_metadata(&cur) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mode = if i + 1 == total { 0o700 } else { 0o755 };
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::DirBuilderExt;
                        match std::fs::DirBuilder::new().mode(mode).create(&cur) {
                            Ok(()) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                            Err(e) => return Err(e),
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = mode;
                        match std::fs::create_dir(&cur) {
                            Ok(()) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(e) => return Err(e),
            }
            // The level just created (or raced into place)
            // must be a plain directory before the next
            // level is created beneath it.
            check_parent_components(&cur)?;
        }
    }
    // Re-check after creation: a component swapped for a
    // symlink between the preflight and mkdir must not
    // redirect the temp+rename either.
    check_parent_components(parent)?;
    // The final prefs dir ends private (0700) whatever the
    // umask said — created by us, or pre-existing but owned
    // by us and group/world-writable (a 0770 dir from a
    // group umask is ordinary, and tightening our own prefs
    // dir is the fix, not refusing to save). Never chmod the
    // cwd or filesystem root for a bare/rooted filename:
    // those are verified as-is and refused if loose. A
    // foreign-owned dir fails verification below either way.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let md = std::fs::symlink_metadata(parent)?;
        // Tighten any owned designated prefs dir with group/
        // other bits (readable 0755 included), via an
        // O_NOFOLLOW fd so a swapped-in symlink's target is
        // never chmodded. Never the cwd or filesystem root.
        // Only a dir we created or the designated Crabby
        // prefs dir is tightened (login5): chmodding a
        // shared parent like ~/.config is a side effect
        // saving prefs must not have.
        let designated = parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("crabby"));
        // A dir we just created ends exactly 0700 whatever
        // the umask stripped; a pre-existing designated dir
        // is tightened when it carries group/other/special
        // bits. Shared parents are never chmodded (login6).
        let tighten = md.uid() == crate::discover::euid()
            && ((!existed && md.mode() & 0o7777 != 0o700)
                || (designated && md.mode() & 0o7077 != 0));
        if tighten && !md.file_type().is_symlink() {
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let flags = 0o400000 | 0o200000; // O_NOFOLLOW|O_DIRECTORY
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let flags = 0x0100 | 0x100000;
            let dir_file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(flags)
                .open(parent)?;
            dir_file.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(not(unix))]
    let _ = existed;
    verify_final_dir(parent)?;
    // Validated UTF-8 above; never lossy-rebuild the name
    // the temp/cleanup shape is derived from.
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("prefs")
        .to_string();
    cleanup_stale_temps(parent, &file_name, std::time::Duration::from_secs(3600));
    let mut last_err = None;
    for _attempt in 0..16u32 {
        let tmp_name = format!(".{file_name}.tmp-{}", temp_suffix());
        let tmp = parent.join(&tmp_name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&tmp) {
            Ok(mut file) => {
                // Creation mode is umask-subject (login5):
                // under umask 0400 a 0600 temp becomes 0200
                // and save would report success on a file
                // load cannot read. Force exact 0600.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
                        drop(file);
                        let _ = std::fs::remove_file(&tmp);
                        return Err(e);
                    }
                }
                // The temp we rename must be the file we
                // created: regular, single-linked, ours,
                // exactly 0600 on Unix. Anything else means
                // the directory was swapped under us.
                #[allow(unused_mut)]
                let mut temp_ok = file.metadata().is_ok_and(|md| md.is_file());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    temp_ok = temp_ok
                        && file.metadata().is_ok_and(|md| {
                            md.uid() == crate::discover::euid()
                                && md.mode() & 0o7777 == 0o600
                                && md.nlink() == 1
                        });
                }
                if !temp_ok {
                    drop(file);
                    let _ = std::fs::remove_file(&tmp);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "prefs temp file is not owner-only",
                    ));
                }
                let write_result = file
                    .write_all(text.as_bytes())
                    .and_then(|()| file.sync_all())
                    .and_then(|()| file.metadata())
                    .and_then(|md| {
                        if md.len() == text.len() as u64 {
                            Ok(())
                        } else {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::WriteZero,
                                "prefs temp file length mismatch",
                            ))
                        }
                    });
                drop(file);
                if let Err(e) = write_result {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                // Final re-verification immediately before the
                // rename lands the file.
                if let Err(e) =
                    check_parent_components(parent).and_then(|()| verify_final_dir(parent))
                {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                // Open the final dir O_NOFOLLOW before rename
                // and fsync that fd (login5): reopening by
                // path after rename could fsync a swapped-in
                // different directory and claim durability.
                #[cfg(unix)]
                let dir_fd = {
                    use std::os::unix::fs::OpenOptionsExt;
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    let flags = 0o400000 | 0o200000;
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    let flags = 0x0100 | 0x100000;
                    match std::fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(flags)
                        .open(parent)
                    {
                        Ok(f) => Some(f),
                        Err(e) => {
                            let _ = std::fs::remove_file(&tmp);
                            return Err(e);
                        }
                    }
                };
                // Never replace a foreign-owned, multiply
                // linked, or non-regular existing target: a
                // hardlink's other name would keep the old
                // prefs as residue, and a fifo/device at the
                // prefs path is not ours to unlink. A symlink
                // target is replaced itself, never followed.
                match std::fs::symlink_metadata(path) {
                    Ok(md) if !md.file_type().is_symlink() => {
                        #[allow(unused_mut)]
                        let mut target_ok = md.is_file();
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            target_ok =
                                target_ok && md.uid() == crate::discover::euid() && md.nlink() == 1;
                        }
                        if !target_ok {
                            let _ = std::fs::remove_file(&tmp);
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                "existing prefs target is not an owned regular file",
                            ));
                        }
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(e);
                    }
                }
                if let Err(e) = std::fs::rename(&tmp, path) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                #[cfg(unix)]
                {
                    if let Some(dir) = dir_fd {
                        dir.sync_all().map_err(|e| {
                            std::io::Error::new(
                                e.kind(),
                                "prefs written but directory fsync failed",
                            )
                        })?;
                    }
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AlreadyExists, "temp prefs file exists")
    }))
}

/// A remembered value is only kept when it is a plausible
/// identifier: non-empty, bounded, no control or invisible
/// format characters (bidi overrides, zero-width, word joiner
/// and friends are name-spoofing kit, not identifier text).
fn clean_value(raw: &str) -> Option<String> {
    // Cap before allocating the decoded copy: 128 chars is
    // at most 512 UTF-8 bytes, escaped or not.
    if raw.len() > MAX_VALUE_CHARS * 4 {
        return None;
    }
    let value = unesc(raw)?;
    // Same spoof set as the credential/identity surfaces:
    // a narrower local list remembered invisibles (braille
    // blank, Khmer inherent, Hangul filler, NBSP) as identity.
    // Proof20 gap: musical format controls U+1D17B..=U+1D182
    // are not yet in the shared set.
    let hostile = |c: char| {
        c.is_control()
            || crabby_auth::is_format_spoof(c)
            || matches!(c, '\u{1d17b}'..='\u{1d182}' | '\u{e0080}'..='\u{e00ff}')
    };
    // Identifiers are exact: padded or path-shaped values
    // are not remembered choices the writer emits (proof19).
    if value.is_empty()
        || value.trim() != value
        || value.chars().count() > MAX_VALUE_CHARS
        || value.chars().any(hostile)
        || value
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '\\')
    {
        let mut value = value;
        crate::model::wipe_string(&mut value);
        None
    } else {
        Some(value)
    }
}

use crate::model::{
    AccessibilitySettings, DesktopSession, LocalePicker, LoginUser, KEYBOARDS, LOCALES,
};

#[derive(Clone, Default, PartialEq, Eq)]
pub struct GreeterPrefs {
    pub last_user: Option<String>,
    pub last_session: Option<String>,
    pub locale_code: Option<String>,
    pub keyboard_code: Option<String>,
    pub accessibility: AccessibilitySettings,
}

/// Debug shows presence only, never the remembered values:
/// fields are public, so a value mistakenly assigned here
/// (or simply the last username) must not ride into logs.
impl std::fmt::Debug for GreeterPrefs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GreeterPrefs")
            .field("last_user", &self.last_user.is_some())
            .field("last_session", &self.last_session.is_some())
            .field("locale_code", &self.locale_code.is_some())
            .field("keyboard_code", &self.keyboard_code.is_some())
            .field("accessibility", &self.accessibility)
            .finish()
    }
}

/// Remembered identity text wipes on drop, like the model
/// readout rows: a replaced/dropped prefs value (fields are
/// public, a secret can be assigned by mistake) must not sit
/// in freed heap. `Clone` still duplicates while alive.
impl Drop for GreeterPrefs {
    fn drop(&mut self) {
        for field in [
            &mut self.last_user,
            &mut self.last_session,
            &mut self.locale_code,
            &mut self.keyboard_code,
        ] {
            if let Some(value) = field {
                crate::model::wipe_string(value);
            }
        }
    }
}

/// Single-pass escape: a `replace` chain frees unwiped
/// intermediate copies of the value.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            _ => out.push(c),
        }
    }
    out
}
/// Strict inverse of [`esc`]: only `%25`/`%09`/`%0A` decode.
/// `%2F`, lowercase `%0a`, `%zz`, or a stray `%` is not a
/// value this writer produced; preserving/decoding it would
/// remember a user/session identity nobody signed in with.
fn unesc(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            match (chars.next(), chars.next()) {
                (Some('2'), Some('5')) => out.push('%'),
                (Some('0'), Some('9')) => out.push('\t'),
                (Some('0'), Some('A')) => out.push('\n'),
                _ => {
                    crate::model::wipe_string(&mut out);
                    return None;
                }
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}
fn flag(b: bool) -> &'static str {
    if b {
        "1"
    } else {
        "0"
    }
}

impl GreeterPrefs {
    pub fn serialize(&self) -> String {
        let a = &self.accessibility;
        let mut out = String::from("crabby-greeter\t1\n");
        // Fields are public, so a directly-assigned oversize or
        // control-laden value must not produce an oversize or
        // line-injecting file: only values that would survive
        // `deserialize` are written at all.
        // Locale/keyboard are only written when the picker can
        // select them, matching what `deserialize` accepts.
        // Borrow, never clone, the public fields: a hostile
        // oversize assigned value must not be copied before
        // the length/predicate filters refuse it. Each
        // predicate checks length before scanning content.
        let locale = self
            .locale_code
            .as_deref()
            .filter(|c| LOCALES.iter().any(|l| l.code == *c));
        let keyboard = self
            .keyboard_code
            .as_deref()
            .filter(|c| KEYBOARDS.iter().any(|k| k.code == *c));
        // Remembered user/session must satisfy the same
        // username/session-id predicates discovery enforces:
        // a directly-assigned `../evil` or `bad name` is not
        // a choice this writer records.
        let user = self
            .last_user
            .as_deref()
            .filter(|u| crate::discover::is_valid_username(u));
        let session = self
            .last_session
            .as_deref()
            .filter(|id| crate::discover::is_valid_session_id(id));
        for (key, value) in [
            ("user", user),
            ("session", session),
            ("locale", locale),
            ("keyboard", keyboard),
        ] {
            if let Some(v) = value.filter(|v| v.len() <= MAX_VALUE_CHARS * 4) {
                let mut escaped = esc(v);
                let cleaned = clean_value(&escaped);
                crate::model::wipe_string(&mut escaped);
                if let Some(mut v) = cleaned {
                    let mut row_value = esc(&v);
                    out.push_str(key);
                    out.push('\t');
                    out.push_str(&row_value);
                    out.push('\n');
                    crate::model::wipe_string(&mut row_value);
                    crate::model::wipe_string(&mut v);
                }
            }
        }
        out.push_str(&format!(
            "a11y\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            flag(a.large_text),
            flag(a.high_contrast),
            flag(a.reduce_motion),
            flag(a.announcements),
            flag(a.screen_reader),
            flag(a.on_screen_keyboard),
            flag(a.magnifier)
        ));
        out
    }

    /// Exact writer grammar: header, the optional
    /// user/session/locale/keyboard rows in writer order (each
    /// at most once), then the a11y row, every row
    /// LF-terminated and nothing after. Locale/keyboard must
    /// be codes the picker can actually select. Any deviation
    /// — partial, CRLF, duplicated, reordered, padded or
    /// junk-tailed — loads defaults whole, so a forged file
    /// cannot preselect a user/session piecemeal.
    pub fn deserialize(text: &str) -> GreeterPrefs {
        Self::deserialize_checked(text).unwrap_or_default()
    }

    /// [`Self::deserialize`] distinguishing a valid file
    /// (including valid defaults) from invalid grammar.
    pub fn deserialize_checked(text: &str) -> Option<GreeterPrefs> {
        if text.len() as u64 > MAX_PREFS_BYTES || !text.ends_with('\n') || text.contains('\r') {
            return None;
        }
        // Count rows before collecting them: a cap-sized
        // file of bare newlines must not allocate a row
        // vector thousands of entries long to be refused.
        let rows = text.bytes().filter(|b| *b == b'\n').count();
        if !(2..=6).contains(&rows) {
            return None;
        }
        let lines: Vec<&str> = text[..text.len() - 1].split('\n').collect();
        if lines[0] != "crabby-greeter\t1" || lines.iter().any(|line| line.len() > 512) {
            return None;
        }
        let mut prefs = GreeterPrefs::default();
        // Optional rows in writer order; `next` is the earliest
        // optional key still allowed, so duplicates and
        // reorderings refuse whole.
        let keys = ["user", "session", "locale", "keyboard"];
        let mut next = 0usize;
        for line in &lines[1..lines.len() - 1] {
            let Some((key, raw)) = line.split_once('\t') else {
                return None;
            };
            if raw.contains('\t') {
                return None;
            }
            let Some(pos) = keys.iter().position(|k| *k == key) else {
                return None;
            };
            if pos < next {
                return None;
            }
            next = pos + 1;
            // Manual filter: `Option::filter` would drop a
            // non-canonical value unwiped.
            let mut value = match clean_value(raw) {
                Some(mut value) => {
                    let mut escaped = esc(&value);
                    let exact = escaped == raw;
                    crate::model::wipe_string(&mut escaped);
                    if !exact {
                        crate::model::wipe_string(&mut value);
                        return None;
                    }
                    value
                }
                None => return None,
            };
            match key {
                // Remembered values must pass the discovery
                // username/session-id predicates, not merely
                // be clean text: `100%sure`/`../evil` are not
                // identities a greeter preselects.
                "user" if crate::discover::is_valid_username(&value) => {
                    prefs.last_user = Some(value)
                }
                "session" if crate::discover::is_valid_session_id(&value) => {
                    prefs.last_session = Some(value)
                }
                "locale" if LOCALES.iter().any(|l| l.code == value) => {
                    prefs.locale_code = Some(value)
                }
                "keyboard" if KEYBOARDS.iter().any(|k| k.code == value) => {
                    prefs.keyboard_code = Some(value)
                }
                _ => {
                    crate::model::wipe_string(&mut value);
                    return None;
                }
            }
        }
        let a11y: Vec<&str> = lines[lines.len() - 1].split('\t').collect();
        if a11y.len() != 8
            || a11y[0] != "a11y"
            || a11y[1..].iter().any(|f| !matches!(*f, "0" | "1"))
        {
            return None;
        }
        let b = |i: usize| a11y[i] == "1";
        prefs.accessibility = AccessibilitySettings {
            large_text: b(1),
            high_contrast: b(2),
            reduce_motion: b(3),
            announcements: b(4),
            screen_reader: b(5),
            on_screen_keyboard: b(6),
            magnifier: b(7),
        };
        Some(prefs)
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if !validate_prefs_path(path) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "prefs path is not a trusted absolute prefs path",
            ));
        }
        let mut text = self.serialize();
        let result = save_atomic(path, &text);
        crate::model::wipe_string(&mut text);
        result
    }

    pub fn load_from(path: &Path) -> GreeterPrefs {
        Self::load_from_with_status(path).0
    }

    /// [`Self::load_from`] plus why defaults were used when
    /// they were: missing vs untrusted vs corrupt are
    /// different facts and must not fold into one silence.
    pub fn load_from_with_status(path: &Path) -> (GreeterPrefs, PrefsLoadStatus) {
        if !validate_prefs_path(path) {
            return (GreeterPrefs::default(), PrefsLoadStatus::UntrustedParent);
        }
        // Same parent discipline as save: a symlinked parent
        // component, or a foreign-owned/group/world-writable
        // final directory, means the file read is not where
        // the spelled path says, so defaults win. A missing
        // final directory is simply a first run.
        let Some(parent) = path.parent() else {
            return (GreeterPrefs::default(), PrefsLoadStatus::UntrustedParent);
        };
        if check_parent_components(parent).is_err() {
            return (GreeterPrefs::default(), PrefsLoadStatus::UntrustedParent);
        }
        match std::fs::symlink_metadata(parent) {
            Ok(_) => {
                if verify_final_dir(parent).is_err() {
                    return (GreeterPrefs::default(), PrefsLoadStatus::UntrustedParent);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return (GreeterPrefs::default(), PrefsLoadStatus::Missing);
            }
            Err(e) => {
                return (GreeterPrefs::default(), PrefsLoadStatus::IoError(e.kind()));
            }
        }
        let mut text = match read_bounded(path) {
            Ok(text) => text,
            Err(status) => return (GreeterPrefs::default(), status),
        };
        // Re-verify the parent after the read: a component
        // swapped during it means the bytes may not be from
        // where the spelled path says, however clean they
        // parse.
        if check_parent_components(parent).is_err() || verify_final_dir(parent).is_err() {
            crate::model::wipe_string(&mut text);
            return (GreeterPrefs::default(), PrefsLoadStatus::UntrustedParent);
        }
        let parsed = Self::deserialize_checked(&text);
        crate::model::wipe_string(&mut text);
        match parsed {
            Some(prefs) => (prefs, PrefsLoadStatus::Loaded),
            None => (GreeterPrefs::default(), PrefsLoadStatus::InvalidFormat),
        }
    }

    /// Index of the remembered user, honestly: `None` when
    /// the list is empty (0 would not be a valid index) or
    /// the remembered user no longer exists (selecting
    /// someone else silently is the caller's explicit
    /// choice, not this function's). No remembered user
    /// selects the first entry.
    pub fn user_index_opt(&self, users: &[LoginUser]) -> Option<usize> {
        if users.is_empty() {
            return None;
        }
        // Bounded scan: past the diagnostics cap uniqueness
        // cannot be proven without walking a hostile readout,
        // so a remembered name selects nobody.
        if self.last_user.is_some() && users.len() > 8192 {
            return None;
        }
        // Past the identity cap a remembered value can match
        // no valid readout row; select nobody without scanning
        // comparisons against every row.
        if self.last_user.as_deref().is_some_and(|n| n.len() > 256) {
            return None;
        }
        match &self.last_user {
            // Duplicate usernames are ambiguous (login5):
            // preselecting the first binds to a uid prefs
            // never recorded.
            Some(name) => {
                let mut hits = users
                    .iter()
                    .enumerate()
                    .filter(|(_, u)| &u.username == name);
                match (hits.next(), hits.next()) {
                    (Some((i, _)), None) => Some(i),
                    _ => None,
                }
            }
            None => Some(0),
        }
    }

    /// Index of the remembered user in the discovered list,
    /// or 0. Kept for existing callers: 0 is the documented
    /// fallback when the remembered user is gone, and is
    /// *not* a valid index when `users` is empty — callers
    /// that can see an empty list should use
    /// [`Self::user_index_opt`].
    pub fn user_index(&self, users: &[LoginUser]) -> usize {
        self.user_index_opt(users).unwrap_or(0)
    }
    pub fn remembered_user_missing(&self, users: &[LoginUser]) -> bool {
        match &self.last_user {
            // Same scan cap as `user_index_opt`: not found
            // within the cap reads as missing, never as a
            // reason to walk an unbounded readout.
            Some(name) => name.len() > 256 || !users.iter().take(8192).any(|u| &u.username == name),
            None => false,
        }
    }
    /// [`Self::user_index_opt`] for sessions.
    pub fn session_index_opt(&self, sessions: &[DesktopSession]) -> Option<usize> {
        if sessions.is_empty() {
            return None;
        }
        if self.last_session.is_some() && sessions.len() > 2048 {
            return None;
        }
        if self.last_session.as_deref().is_some_and(|n| n.len() > 256) {
            return None;
        }
        match &self.last_session {
            Some(id) => {
                let mut hits = sessions.iter().enumerate().filter(|(_, s)| &s.id == id);
                match (hits.next(), hits.next()) {
                    (Some((i, _)), None) => Some(i),
                    _ => None,
                }
            }
            None => Some(0),
        }
    }

    /// Session counterpart of [`Self::user_index`], with the
    /// same empty-list caveat.
    pub fn session_index(&self, sessions: &[DesktopSession]) -> usize {
        self.session_index_opt(sessions).unwrap_or(0)
    }
    pub fn remembered_session_missing(&self, sessions: &[DesktopSession]) -> bool {
        match &self.last_session {
            Some(id) => id.len() > 256 || !sessions.iter().take(2048).any(|s| &s.id == id),
            None => false,
        }
    }

    /// Locale/keyboard picker from remembered codes, falling
    /// back per-field to defaults for unknown codes.
    pub fn locale_picker(&self) -> LocalePicker {
        let mut picker = LocalePicker::default();
        if let Some(code) = &self.locale_code {
            if let Some(i) = LOCALES.iter().position(|l| l.code == code) {
                picker.locale = i;
            }
        }
        if let Some(code) = &self.keyboard_code {
            if let Some(i) = KEYBOARDS.iter().position(|k| k.code == code) {
                picker.keyboard = i;
            }
        }
        picker
    }

    /// Record a successful sign-in choice (called by the
    /// session backend after real authentication; the preview
    /// never calls this on its own).
    pub fn record_sign_in(&mut self, user: &str, session: &str, picker: LocalePicker) {
        // Atomic: validate both identifiers before mutating
        // anything, so a bogus user cannot leave the old
        // user paired with a new session/locale.
        if !crate::discover::is_valid_username(user)
            || !crate::discover::is_valid_session_id(session)
            // A forged picker index falls back to the default
            // code in `locale()`/`keyboard()`; recording that
            // fallback would remember a language nobody chose.
            || picker.locale >= LOCALES.len()
            || picker.keyboard >= KEYBOARDS.len()
        {
            return;
        }
        let mut escaped_user = esc(user);
        let mut escaped_session = esc(session);
        let cleaned = (clean_value(&escaped_user), clean_value(&escaped_session));
        crate::model::wipe_string(&mut escaped_user);
        crate::model::wipe_string(&mut escaped_session);
        let (user, session) = match cleaned {
            (Some(user), Some(session)) => (user, session),
            (mut user, mut session) => {
                if let Some(value) = &mut user {
                    crate::model::wipe_string(value);
                }
                if let Some(value) = &mut session {
                    crate::model::wipe_string(value);
                }
                return;
            }
        };
        for field in [
            &mut self.last_user,
            &mut self.last_session,
            &mut self.locale_code,
            &mut self.keyboard_code,
        ] {
            if let Some(old) = field {
                crate::model::wipe_string(old);
            }
        }
        self.last_user = Some(user);
        self.last_session = Some(session);
        self.locale_code = Some(picker.locale().code.to_string());
        self.keyboard_code = Some(picker.keyboard().code.to_string());
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_record_sign_in_is_atomic_and_clean_value_spoof() {
        let mut prefs = GreeterPrefs {
            last_user: Some("alice".into()),
            last_session: Some("old".into()),
            locale_code: None,
            keyboard_code: None,
            accessibility: AccessibilitySettings::default(),
        };
        let before = prefs.clone();
        prefs.record_sign_in("bad\u{202e}", "new-session", LocalePicker::default());
        assert_eq!(prefs, before);
        assert_eq!(
            GreeterPrefs::deserialize("crabby-greeter\t1\nuser\talice\u{206a}\n").last_user,
            None
        );
    }
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn prefs_round_trip_and_apply() {
        let users = sample_users();
        let sessions = sample_sessions();
        let mut prefs = GreeterPrefs::default();
        let mut picker = LocalePicker::default();
        picker.cycle_locale(true);
        picker.cycle_keyboard(true);
        prefs.record_sign_in(&users[0].username, &sessions[0].id, picker);
        prefs.accessibility.large_text = true;
        let back = GreeterPrefs::deserialize(&prefs.serialize());
        assert_eq!(back, prefs);
        assert_eq!(back.user_index(&users), 0);
        assert!(!back.remembered_user_missing(&users));
        assert_eq!(back.locale_picker(), picker);
    }

    #[test]
    fn stale_or_forged_prefs_fall_back_visibly() {
        let users = sample_users();
        let sessions = sample_sessions();
        let prefs = GreeterPrefs::deserialize(
            "crabby-greeter\t1\nuser\tghost\nsession\tno-such\nlocale\tde_DE.UTF-8\nkeyboard\tde\na11y\t0\t0\t0\t1\t0\t0\t0\n",
        );
        assert_eq!(prefs.user_index(&users), 0);
        assert!(prefs.remembered_user_missing(&users));
        assert!(prefs.remembered_session_missing(&sessions));
        assert_eq!(prefs.locale_picker().locale().code, "de_DE.UTF-8");
        // Unknown locale/keyboard codes are not writer grammar:
        // defaults whole, nothing preselected (proof154).
        assert_eq!(
            GreeterPrefs::deserialize(
                "crabby-greeter\t1\nuser\tghost\nlocale\txx_YY\na11y\t0\t0\t0\t1\t0\t0\t0\n"
            ),
            GreeterPrefs::default()
        );
        assert_eq!(GreeterPrefs::deserialize("junk"), GreeterPrefs::default());
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    #[test]
    fn forged_prefs_first_wins_and_values_are_bounded() {
        // Duplicated keys apply nothing: exact writer grammar
        // or defaults whole (proof154).
        let prefs = GreeterPrefs::deserialize(
            "crabby-greeter\t1\nuser\troshan\nuser\tghost\nsession\tbad%0Aname\nlocale\tde_DE.UTF-8\n",
        );
        assert_eq!(prefs, GreeterPrefs::default());
        let long = format!("crabby-greeter\t1\nuser\t{}\n", "x".repeat(500));
        assert_eq!(GreeterPrefs::deserialize(&long).last_user, None);
        // Garbage a11y flags keep defaults whole (announcements on).
        let prefs =
            GreeterPrefs::deserialize("crabby-greeter\t1\na11y\t1\t1\t1\tgarbage\t1\t1\t1\n");
        assert_eq!(prefs.accessibility, AccessibilitySettings::default());
        // Oversized input parses as defaults.
        let huge = format!("crabby-greeter\t1\nuser\troshan\n{}", "x".repeat(70_000));
        assert_eq!(GreeterPrefs::deserialize(&huge), GreeterPrefs::default());
    }

    #[cfg(unix)]
    #[test]
    fn save_never_follows_planted_temp_symlink() {
        let base = std::env::temp_dir().join(format!("crabby-login-prefs-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &base,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let victim = base.join("victim.txt");
        std::fs::write(&victim, "untouched").unwrap();
        let path = base.join("prefs.txt");
        // Plant symlinks at both the old predictable temp name
        // and the new pid-suffixed one.
        let _ = std::os::unix::fs::symlink(&victim, base.join("prefs.tmp"));
        let planted = base.join(format!(".prefs.txt.tmp{}", std::process::id()));
        let _ = std::os::unix::fs::symlink(&victim, &planted);
        let prefs = GreeterPrefs::default();
        // Unpredictable create-new temp: planted predictable
        // names are neither followed nor removed, save succeeds.
        prefs.save_to(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert!(planted.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(GreeterPrefs::load_from(&path), prefs);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn save_refuses_symlinked_parent_and_load_never_follows() {
        let base =
            std::env::temp_dir().join(format!("crabby-login-prefs-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &victim,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        std::fs::write(victim.join("keep.txt"), "untouched").unwrap();
        // Save through a symlinked parent component refuses and
        // creates nothing in the link target.
        let state = base.join("state");
        std::fs::create_dir_all(&state).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &state,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        std::os::unix::fs::symlink(&victim, state.join("crabby")).unwrap();
        let prefs = GreeterPrefs::default();
        assert!(prefs
            .save_to(&state.join("crabby").join("prefs.txt"))
            .is_err());
        assert!(!victim.join("prefs.txt").exists());
        assert_eq!(
            std::fs::read_to_string(victim.join("keep.txt")).unwrap(),
            "untouched"
        );
        // A symlinked prefs file is not read through on load:
        // valid prefs at the target still load as defaults.
        let target = victim.join("real-prefs.txt");
        let mut marked = GreeterPrefs::default();
        marked.last_user = Some("victim-user".into());
        marked.save_to(&target).unwrap();
        assert_eq!(GreeterPrefs::load_from(&target), marked);
        let link = base.join("prefs.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(GreeterPrefs::load_from(&link), GreeterPrefs::default());
        // A fifo at the prefs path refuses instead of blocking.
        let fifo = base.join("fifo-prefs.txt");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            assert_eq!(GreeterPrefs::load_from(&fifo), GreeterPrefs::default());
        }
        // An oversized prefs file loads as defaults whole,
        // never truncated into a parseable prefix; padding to
        // exactly the cap is not writer grammar either.
        let big = base.join("big-prefs.txt");
        let mut text = marked.serialize();
        text.push_str(&"#".repeat(MAX_PREFS_BYTES as usize + 1 - text.len()));
        std::fs::write(&big, &text).unwrap();
        assert_eq!(GreeterPrefs::load_from(&big), GreeterPrefs::default());
        text.truncate(MAX_PREFS_BYTES as usize);
        std::fs::write(&big, &text).unwrap();
        // Owner-only like save writes (0600): a group-writable
        // prefs file loads as defaults, so pin the fixture mode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(GreeterPrefs::load_from(&big), GreeterPrefs::default());
        // Plain parent still saves and loads.
        let plain = base.join("plain").join("prefs.txt");
        prefs.save_to(&plain).unwrap();
        assert_eq!(GreeterPrefs::load_from(&plain), prefs);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn duplicate_invalid_first_value_still_wins_and_format_chars_rejected() {
        // First value wins per key even when it is invalid: a
        // later appended line must not become the remembered
        // user just because the first line was oversize/garbled.
        let long = "x".repeat(500);
        let prefs = GreeterPrefs::deserialize(&format!(
            "crabby-greeter\t1\nuser\t{long}\nuser\tghost\nlocale\tbad%0A\nlocale\tde_DE.UTF-8\n"
        ));
        assert_eq!(prefs.last_user, None);
        assert_eq!(prefs.locale_code, None);
        // Bidi/zero-width format characters are not plausible
        // identifiers and are rejected whole.
        let prefs = GreeterPrefs::deserialize(
            "crabby-greeter\t1\nuser\tro\u{202e}shan\nsession\tcrabby\u{200b}shell\n",
        );
        assert_eq!(prefs.last_user, None);
        assert_eq!(prefs.last_session, None);
    }

    #[test]
    fn serialize_never_writes_oversize_or_control_values() {
        // Fields are public: a directly-assigned hostile value
        // must not produce an oversize or line-injecting file.
        let mut prefs = GreeterPrefs::default();
        prefs.last_user = Some("x".repeat(100_000));
        prefs.last_session = Some("a\ruser\tghost".into());
        prefs.locale_code = Some("de_DE.UTF-8".into());
        let text = prefs.serialize();
        assert!(text.len() < 1024, "serialize bounded: {}", text.len());
        let back = GreeterPrefs::deserialize(&text);
        assert_eq!(back.last_user, None);
        assert_eq!(back.last_session, None);
        assert_eq!(back.locale_code.as_deref(), Some("de_DE.UTF-8"));
    }

    #[test]
    fn default_path_absolute_bases_only() {
        assert_eq!(
            default_path_from(Some(PathBuf::from("/xdg")), None, None, "linux"),
            Some(PathBuf::from("/xdg/crabby/login-prefs.txt"))
        );
        assert_eq!(
            default_path_from(
                Some(PathBuf::from("relative")),
                Some(PathBuf::from("/home/u")),
                None,
                "linux"
            ),
            Some(PathBuf::from("/home/u/.config/crabby/login-prefs.txt"))
        );
        assert_eq!(
            default_path_from(
                Some(PathBuf::from("relative")),
                Some(PathBuf::from("relative")),
                None,
                "linux"
            ),
            None
        );
        assert_eq!(default_path_from(None, None, None, "linux"), None);
    }

    #[cfg(unix)]
    #[test]
    fn proof5_writable_prefs_file_loads_as_defaults() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("crabby-login-prefs-proof5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &dir,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let path = dir.join("prefs.txt");
        let prefs = GreeterPrefs {
            last_user: Some("mallory".into()),
            last_session: None,
            locale_code: None,
            keyboard_code: None,
            accessibility: AccessibilitySettings::default(),
        };
        prefs.save_to(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(GreeterPrefs::load_from(&path), GreeterPrefs::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof32_noncanonical_percent_escapes_rejected() {
        for raw in ["bad%2Fname", "bad%0aname", "bad%zzname", "trail%", "bad%2"] {
            let prefs = GreeterPrefs::deserialize(&format!("crabby-greeter\t1\nuser\t{raw}\n"));
            assert_eq!(prefs.last_user, None, "{raw}");
        }
        // Canonical %25 decodes, but the decoded value must
        // still pass the username predicate: `100%sure` is
        // not a login name, so defaults load whole.
        let prefs = GreeterPrefs::deserialize(
            "crabby-greeter\t1\nuser\t100%25sure\na11y\t0\t0\t0\t1\t0\t0\t0\n",
        );
        assert_eq!(prefs, GreeterPrefs::default());
    }
}

#[cfg(test)]
mod proof37_tests {
    use super::*;
    #[test]
    fn proof37_format_chars_and_edge_space_refused() {
        for bad in [
            "ro\u{206a}shan",
            "ro\u{034f}shan",
            "ro\u{061c}shan",
            " roshan",
            "roshan ",
        ] {
            let prefs = GreeterPrefs::deserialize(&format!("crabby-greeter\t1\nuser\t{bad}\n"));
            assert_eq!(prefs.last_user, None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof70_tests {
    use super::*;
    #[test]
    fn proof70_format_set_path_shape_and_group_writable() {
        for bad in [
            "ro\u{2800}shan",
            "ro\u{17b4}shan",
            "ro\u{ffa0}shan",
            "ro\u{a0}shan",
            "ro\u{115f}shan",
        ] {
            let prefs = GreeterPrefs::deserialize(&format!("crabby-greeter\t1\nuser\t{bad}\n"));
            assert_eq!(prefs.last_user, None, "{bad:?}");
        }
        for bad in ["/", "//etc", "/tmp/../etc", "/home/\u{202e}evil"] {
            assert_eq!(
                default_path_from(
                    Some(PathBuf::from(bad)),
                    Some(PathBuf::from("/home/u")),
                    None,
                    "linux"
                ),
                Some(PathBuf::from("/home/u/.config/crabby/login-prefs.txt")),
                "{bad:?}"
            );
        }
        // One trailing slash is ordinary spelling (login4).
        assert_eq!(
            default_path_from(Some(PathBuf::from("/home/u/.config/")), None, None, "linux"),
            Some(PathBuf::from("/home/u/.config/crabby/login-prefs.txt"))
        );
        assert_eq!(
            default_path_from(
                None,
                None,
                Some(PathBuf::from(r"\\server\share")),
                "windows"
            ),
            None
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir()
                .join(format!("crabby-login-prefs-proof70-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(
                &dir,
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
            )
            .unwrap();
            let path = dir.join("prefs.txt");
            let prefs = GreeterPrefs {
                last_user: Some("mallory".into()),
                last_session: None,
                locale_code: None,
                keyboard_code: None,
                accessibility: AccessibilitySettings::default(),
            };
            prefs.save_to(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
            assert_eq!(GreeterPrefs::load_from(&path), GreeterPrefs::default());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn load_refuses_group_writable_and_symlinked_parent() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("crabby-login-proof4-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &base,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let mut marked = GreeterPrefs::default();
        marked.last_user = Some("victim-user".into());
        // Group-writable prefs preselecting a user load as
        // defaults, mirroring lock prefs.
        let path = base.join("prefs.txt");
        marked.save_to(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert_eq!(GreeterPrefs::load_from(&path), GreeterPrefs::default());
        // Prefs beneath a symlinked parent component too.
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &real,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        marked.save_to(&real.join("prefs.txt")).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            GreeterPrefs::load_from(&link.join("prefs.txt")),
            GreeterPrefs::default()
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;
    #[test]
    fn proof10_greeter_prefs_junk_prefix_cannot_crowd_out() {
        let mut text = String::from("crabby-greeter\t1\n");
        for i in 0..500 {
            text.push_str(&format!("junk{i}\tx\n"));
        }
        text.push_str("user\talice\n");
        // Exact writer grammar: a junk prefix cannot crowd out
        // or preselect the remembered user; the file refuses
        // whole to defaults.
        assert_eq!(GreeterPrefs::deserialize(&text), GreeterPrefs::default());
        // The writer-shaped file still remembers alice.
        let good = "crabby-greeter\t1\nuser\talice\na11y\t0\t0\t0\t0\t0\t0\t0\n";
        assert_eq!(
            GreeterPrefs::deserialize(good).last_user.as_deref(),
            Some("alice")
        );
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_conflicting_duplicate_prefs_reset_key_to_default() {
        // Adapted to main's exact writer grammar (proof154),
        // which supersedes proof15 per-key reset: conflicting
        // (or identical) duplicates make the file
        // non-canonical, so defaults load whole and neither
        // an appended nor a prepended forged row can pick
        // the remembered user/session/locale/a11y state.
        for text in [
            "crabby-greeter\t1\nuser\talice\nuser\tbob\nsession\tplasma\nsession\tgnome\nlocale\tde_DE.UTF-8\nlocale\tfr_FR.UTF-8\na11y\t1\t0\t0\t0\t0\t0\t0\na11y\t0\t1\t0\t0\t0\t0\t0\n",
            "crabby-greeter\t1\nuser\talice\nuser\talice\n",
        ] {
            assert_eq!(
                GreeterPrefs::deserialize(text),
                GreeterPrefs::default(),
                "{text:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof154_tests {
    use super::*;

    fn remembered() -> String {
        "crabby-greeter\t1\nuser\troshan\nsession\tcrabby-shell\nlocale\tde_DE.UTF-8\nkeyboard\tde\na11y\t1\t0\t0\t1\t0\t0\t0\n".into()
    }

    #[test]
    fn proof154_greeter_prefs_exact_writer_grammar() {
        let prefs = GreeterPrefs::deserialize(&remembered());
        assert_eq!(prefs.last_user.as_deref(), Some("roshan"));
        assert_eq!(prefs.locale_code.as_deref(), Some("de_DE.UTF-8"));
        // Header + a11y alone is the writer's empty form.
        let empty = GreeterPrefs::deserialize("crabby-greeter\t1\na11y\t0\t0\t0\t1\t0\t0\t0\n");
        assert_eq!(empty.last_user, None);
        assert!(empty.accessibility.announcements);
        let good = remembered();
        for bad in [
            good.replace('\n', "\r\n"),
            good.trim_end_matches('\n').to_string(),
            format!("{good}user\tghost\n"),
            format!("{good}junk\n"),
            good.replace("user\troshan\n", "user\troshan\nuser\tghost\n"),
            good.replace(
                "user\troshan\nsession\tcrabby-shell\n",
                "session\tcrabby-shell\nuser\troshan\n",
            ),
            good.replace("a11y\t1\t0\t0\t1\t0\t0\t0\n", ""),
            good.replace("locale\tde_DE.UTF-8", "locale\txx_YY.UTF-8"),
            good.replace("keyboard\tde", "keyboard\tzz"),
            good.replace("user\troshan", "user\t roshan"),
            "crabby-greeter\t1\nuser\troshan\n".into(),
        ] {
            assert_eq!(
                GreeterPrefs::deserialize(&bad),
                GreeterPrefs::default(),
                "{bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_remembered_values_padded_or_traversal_are_dropped() {
        // Remembered identifiers are exact: a padded user, a
        // path-shaped session id and a padded locale are not
        // values the writer emits and must not be kept. Main's
        // exact writer grammar refuses the file whole (no a11y
        // row either), so even the clean keyboard row drops:
        // stricter than proof19's per-field drop.
        let prefs = GreeterPrefs::deserialize(
            "crabby-greeter\t1\nuser\t alice \nsession\t../evil\nlocale\t de_DE.UTF-8\nkeyboard\tus\n",
        );
        assert_eq!(prefs.last_user, None);
        assert_eq!(prefs.last_session, None);
        assert_eq!(prefs.locale_code, None);
        assert_eq!(prefs.keyboard_code, None);
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_remembered_invisible_suffix_dropped() {
        for bad in [
            "alice\u{e0100}",
            "alice\u{2800}",
            "alice\u{3164}",
            "alice\u{1d173}",
            "alice\u{fffc}",
        ] {
            let text = format!("crabby-greeter\t1\nuser\t{bad}\n");
            assert_eq!(
                GreeterPrefs::deserialize(&text).last_user,
                None,
                "{bad:?} kept"
            );
        }
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_prefs_spoof_ranges_not_remembered() {
        let prefs = GreeterPrefs::deserialize("crabby-greeter\t1\nuser\talice\u{fff0}\n");
        assert_eq!(prefs.last_user, None, "spoof-bearing user remembered");
    }
}

#[cfg(test)]
mod login3_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, LocalePicker};

    #[test]
    fn login3_remembered_values_use_identity_predicates() {
        for bad_user in [
            "bad name",
            "../evil",
            "-evil",
            "a/b",
            "100%sure",
            "traildot.",
        ] {
            let text = format!("crabby-greeter\t1\nuser\t{bad_user}\na11y\t0\t0\t0\t1\t0\t0\t0\n");
            assert_eq!(
                GreeterPrefs::deserialize(&text),
                GreeterPrefs::default(),
                "user {bad_user:?} remembered"
            );
        }
        for bad_session in ["../evil", "bad name", "-x", "x.", ".hidden"] {
            let text =
                format!("crabby-greeter\t1\nsession\t{bad_session}\na11y\t0\t0\t0\t1\t0\t0\t0\n");
            assert_eq!(
                GreeterPrefs::deserialize(&text),
                GreeterPrefs::default(),
                "session {bad_session:?} remembered"
            );
        }
        // Serialize drops predicate-failing assigned values.
        let mut prefs = GreeterPrefs::default();
        prefs.last_user = Some("../evil".into());
        prefs.last_session = Some("bad name".into());
        let back = GreeterPrefs::deserialize(&prefs.serialize());
        assert_eq!(back.last_user, None);
        assert_eq!(back.last_session, None);
        // record_sign_in refuses them atomically.
        let mut prefs = GreeterPrefs::default();
        prefs.record_sign_in("../evil", "crabby-shell", LocalePicker::default());
        assert_eq!(prefs.last_user, None);
        prefs.record_sign_in("alice", "bad name", LocalePicker::default());
        assert_eq!(prefs.last_user, None);
        prefs.record_sign_in("alice", "crabby-shell", LocalePicker::default());
        assert_eq!(prefs.last_user.as_deref(), Some("alice"));
    }

    #[test]
    fn login3_index_opt_empty_and_missing() {
        let users = sample_users();
        let sessions = sample_sessions();
        let mut prefs = GreeterPrefs::default();
        assert_eq!(prefs.user_index_opt(&[]), None);
        assert_eq!(prefs.session_index_opt(&[]), None);
        assert_eq!(prefs.user_index_opt(&users), Some(0));
        // Legacy fns saturate to documented 0 on empty.
        assert_eq!(prefs.user_index(&[]), 0);
        assert_eq!(prefs.session_index(&[]), 0);
        prefs.last_user = Some("ghost".into());
        prefs.last_session = Some("no-such".into());
        assert_eq!(prefs.user_index_opt(&users), None);
        assert_eq!(prefs.session_index_opt(&sessions), None);
        assert_eq!(prefs.user_index(&users), 0);
        prefs.last_user = Some(users[1].username.clone());
        assert_eq!(prefs.user_index_opt(&users), Some(1));
    }

    #[cfg(unix)]
    #[test]
    fn login3_final_dir_trust_and_created_dir_0700() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("crabby-login3-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &base,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Created prefs dir is 0700.
        let path = base.join("crabby").join("login-prefs.txt");
        let mut prefs = GreeterPrefs::default();
        prefs.last_user = Some("alice".into());
        prefs.save_to(&path).unwrap();
        let mode = std::fs::metadata(base.join("crabby"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "created prefs dir mode {mode:o}");
        let (loaded, status) = GreeterPrefs::load_from_with_status(&path);
        assert_eq!(status, PrefsLoadStatus::Loaded);
        assert_eq!(loaded.last_user.as_deref(), Some("alice"));
        // Group/world-writable final dir: load defaults with
        // UntrustedParent; save tightens our own dir to 0700
        // and then writes (group-umask dirs are ordinary).
        for mode in [0o775, 0o777, 0o757] {
            std::fs::set_permissions(base.join("crabby"), std::fs::Permissions::from_mode(mode))
                .unwrap();
            let (loaded, status) = GreeterPrefs::load_from_with_status(&path);
            assert_eq!(loaded, GreeterPrefs::default());
            assert_eq!(status, PrefsLoadStatus::UntrustedParent, "mode {mode:o}");
            prefs.save_to(&path).unwrap();
            let mode_after = std::fs::metadata(base.join("crabby"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode_after & 0o777, 0o700, "save did not tighten {mode:o}");
            assert_eq!(
                GreeterPrefs::load_from_with_status(&path).1,
                PrefsLoadStatus::Loaded
            );
        }
        std::fs::set_permissions(base.join("crabby"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        // Missing file/dir is Missing, not corruption.
        let (_p, status) =
            GreeterPrefs::load_from_with_status(&base.join("nope").join("login-prefs.txt"));
        assert_eq!(status, PrefsLoadStatus::Missing);
        let (_p, status) = GreeterPrefs::load_from_with_status(&base.join("absent.txt"));
        assert_eq!(status, PrefsLoadStatus::Missing);
        // Corrupt grammar and untrusted file are distinct.
        let corrupt = base.join("corrupt.txt");
        std::fs::write(&corrupt, "junk\n").unwrap();
        std::fs::set_permissions(&corrupt, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_p, status) = GreeterPrefs::load_from_with_status(&corrupt);
        assert_eq!(status, PrefsLoadStatus::InvalidFormat);
        std::fs::set_permissions(&corrupt, std::fs::Permissions::from_mode(0o666)).unwrap();
        let (_p, status) = GreeterPrefs::load_from_with_status(&corrupt);
        assert_eq!(status, PrefsLoadStatus::UntrustedFile);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn login3_stale_temp_cleanup_and_random_suffix() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("crabby-login3-temp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &base,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        // Random suffixes differ and are hex.
        let a = temp_suffix();
        let b = temp_suffix();
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()) && a.len() >= 16);
        // Stale own temp removed; symlink and fresh/other-mode
        // files with the same shape are not.
        let stale = base.join(".login-prefs.txt.tmp-deadbeefdeadbeef");
        std::fs::write(&stale, "old").unwrap();
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o600)).unwrap();
        let victim = base.join("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        let link = base.join(".login-prefs.txt.tmp-link");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let loose = base.join(".login-prefs.txt.tmp-loose");
        std::fs::write(&loose, "keep").unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).unwrap();
        let keep = base.join(".login-prefs.txt.tmp-keepme");
        std::fs::write(&keep, "user file").unwrap();
        cleanup_stale_temps(&base, "login-prefs.txt", std::time::Duration::ZERO);
        assert!(!stale.exists(), "stale temp kept");
        assert!(keep.exists(), "prefix-matching user file was deleted");
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert!(loose.exists(), "non-owner-only file removed");
        // A fresh temp survives the production max-age.
        let fresh = base.join(".login-prefs.txt.tmp-fresh");
        std::fs::write(&fresh, "live").unwrap();
        std::fs::set_permissions(&fresh, std::fs::Permissions::from_mode(0o600)).unwrap();
        cleanup_stale_temps(
            &base,
            "login-prefs.txt",
            std::time::Duration::from_secs(3600),
        );
        assert!(fresh.exists());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod login5_tests {
    use super::*;
    use crate::model::{DesktopSession, SessionKind};

    #[test]
    fn login5_remembered_duplicate_is_ambiguous() {
        let users = vec![
            LoginUser::new("alice", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("alice", "Alice2", 1001, "/bin/bash", "", false),
        ];
        let mut prefs = GreeterPrefs::default();
        prefs.last_user = Some("alice".into());
        assert_eq!(prefs.user_index_opt(&users), None);
        let sessions = vec![
            DesktopSession {
                id: "gnome".into(),
                name: "G".into(),
                kind: SessionKind::Wayland,
                exec: "/usr/bin/a".into(),
                source: "/x".into(),
            },
            DesktopSession {
                id: "gnome".into(),
                name: "G2".into(),
                kind: SessionKind::X11,
                exec: "/usr/bin/b".into(),
                source: "/y".into(),
            },
        ];
        prefs.last_session = Some("gnome".into());
        assert_eq!(prefs.session_index_opt(&sessions), None);
    }

    #[cfg(unix)]
    #[test]
    fn login5_special_bit_prefs_file_untrusted() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-login5-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &dir,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("login-prefs.txt");
        GreeterPrefs::default().save_to(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o4600)).unwrap();
        let (_, status) = GreeterPrefs::load_from_with_status(&path);
        assert_eq!(status, PrefsLoadStatus::UntrustedFile);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod login6_tests {
    use super::*;
    #[test]
    fn login6_staged_prefs_base_refused() {
        assert_eq!(
            default_path_from(
                Some(PathBuf::from("/tmp")),
                Some(PathBuf::from("/home/u")),
                None,
                "linux"
            ),
            Some(PathBuf::from("/home/u/.config/crabby/login-prefs.txt"))
        );
        assert_eq!(
            default_path_from(None, Some(PathBuf::from("/var/tmp")), None, "linux"),
            None
        );
        assert!(
            default_path_from(None, Some(PathBuf::from("/var/lib/greetd")), None, "linux")
                .is_some()
        );
    }
    #[cfg(unix)]
    #[test]
    fn login6_save_never_chmods_home_parent() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let base = std::env::temp_dir().join(format!("crabby-login6-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        GreeterPrefs::default()
            .save_to(&base.join("prefs.txt"))
            .unwrap();
        assert_eq!(std::fs::metadata(&base).unwrap().mode() & 0o777, 0o755);
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(GreeterPrefs::default()
            .save_to(&base.join("prefs.txt"))
            .is_err());
        assert_eq!(
            std::fs::metadata(&base).unwrap().mode() & 0o777,
            0o775,
            "chmodded on refuse"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod login7_tests {
    use super::*;
    #[test]
    fn login7_relative_and_detour_paths_refused() {
        let prefs = GreeterPrefs::default();
        assert!(prefs.save_to(Path::new("crabby/prefs.txt")).is_err());
        assert!(prefs
            .save_to(Path::new("/tmp/crabby/../../etc/prefs.txt"))
            .is_err());
        assert_eq!(
            GreeterPrefs::load_from_with_status(Path::new("prefs.txt")).1,
            PrefsLoadStatus::UntrustedParent
        );
    }
    #[test]
    fn login7_sensitive_and_non_utf8_bases_refused() {
        assert!(
            default_path_from(None, Some(PathBuf::from("/home/alice/.ssh")), None, "linux")
                .is_none()
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let bad = PathBuf::from(std::ffi::OsString::from_vec(b"/home/al\xffice/".to_vec()));
            assert!(default_path_from(None, Some(bad), None, "linux").is_none());
        }
    }
}

#[cfg(test)]
mod login_depth_tests {
    use super::*;

    #[test]
    fn debug_and_io_status_never_carry_values_or_paths() {
        let mut prefs = GreeterPrefs::default();
        prefs.last_user = Some("hunter2-secret".into());
        prefs.last_session = Some("session-secret".into());
        let dbg = format!("{prefs:?}");
        assert!(
            !dbg.contains("hunter2") && !dbg.contains("session-secret"),
            "{dbg}"
        );
        assert!(dbg.contains("last_user: true"), "{dbg}");
        let status = PrefsLoadStatus::IoError(std::io::ErrorKind::PermissionDenied);
        assert_eq!(format!("{status:?}"), "IoError(PermissionDenied)");
    }

    #[test]
    fn sensitive_paths_and_basenames_refused() {
        let prefs = GreeterPrefs::default();
        for bad in [
            "/home/alice/.ssh/login-prefs.txt",
            "/home/alice/.SSH./login-prefs.txt",
            "/home/alice/.config/crabby/authorized_keys",
            "/etc/passwd",
            "/home/alice/.bashrc",
            "/login-prefs.txt",
            "/home/alice/./login-prefs.txt",
            "/home/alice/crabby/.env",
        ] {
            assert!(prefs.save_to(Path::new(bad)).is_err(), "{bad}");
            assert_eq!(
                GreeterPrefs::load_from_with_status(Path::new(bad)).1,
                PrefsLoadStatus::UntrustedParent,
                "{bad}"
            );
        }
        // Deep and overlong paths refuse before any IO.
        let deep = format!("/{}/login-prefs.txt", "a/".repeat(80));
        assert!(prefs.save_to(Path::new(&deep)).is_err());
        let long_name = format!("/tmp/crabby/{}.txt", "x".repeat(250));
        assert!(prefs.save_to(Path::new(&long_name)).is_err());
    }

    #[test]
    fn default_path_windows_and_sensitive_spellings() {
        // Trailing backslash is ordinary Windows spelling.
        let win = default_path_from(
            None,
            None,
            Some(PathBuf::from(r"C:\Users\alice\AppData\Roaming\")),
            "windows",
        )
        .expect("trailing-backslash APPDATA is usable");
        assert!(win.to_string_lossy().contains("Roaming"), "{win:?}");
        assert!(win.ends_with("login-prefs.txt"), "{win:?}");
        for bad in [
            r"C:\Windows\System32",
            r"C:\Users\alice\.ssh",
            r"C:\Users\alice\AppData\Roaming:ads",
            r"C:\Users\CON\AppData\Roaming",
            r"C:\Users\alice.\AppData\Roaming",
            r"\\?\C:\Users\alice\AppData\Roaming",
        ] {
            assert_eq!(
                default_path_from(None, None, Some(PathBuf::from(bad)), "windows"),
                None,
                "{bad}"
            );
        }
        assert_eq!(
            default_path_from(
                None,
                Some(PathBuf::from("/home/alice/.KUBE")),
                None,
                "linux"
            ),
            None
        );
        assert_eq!(
            default_path_from(
                None,
                Some(PathBuf::from("/Users/alice/Library/Keychains")),
                None,
                "macos"
            ),
            None
        );
    }

    #[test]
    fn deserialize_row_count_and_line_caps() {
        let many_rows = "\n".repeat(60_000);
        assert_eq!(
            GreeterPrefs::deserialize(&many_rows),
            GreeterPrefs::default()
        );
        let long_line = format!(
            "crabby-greeter\t1\nuser\t{}\na11y\t0\t0\t0\t1\t0\t0\t0\n",
            "x".repeat(600)
        );
        assert_eq!(
            GreeterPrefs::deserialize(&long_line),
            GreeterPrefs::default()
        );
        assert_eq!(clean_value(&"x".repeat(10_000)), None);
    }

    #[test]
    fn record_sign_in_forged_picker_refused_atomically() {
        let mut prefs = GreeterPrefs::default();
        prefs.record_sign_in(
            "alice",
            "crabby-shell",
            LocalePicker {
                locale: 99,
                keyboard: 0,
            },
        );
        assert_eq!(prefs, GreeterPrefs::default());
        prefs.record_sign_in(
            "alice",
            "crabby-shell",
            LocalePicker {
                locale: 0,
                keyboard: usize::MAX,
            },
        );
        assert_eq!(prefs, GreeterPrefs::default());
    }

    #[cfg(unix)]
    #[test]
    fn save_atomic_sealed_to_grammar_and_owned_target() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("crabby-login-depth-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = base.join("login-prefs.txt");
        // Arbitrary/secret text cannot ride the prefs helper.
        assert!(save_atomic(&path, "hunter2\n").is_err());
        assert!(!path.exists());
        assert!(save_atomic(
            Path::new("relative/login-prefs.txt"),
            &GreeterPrefs::default().serialize()
        )
        .is_err());
        // A hardlinked existing target is never replaced:
        // the other name would keep the old prefs as residue.
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let other = base.join("other.txt");
        std::fs::hard_link(&path, &other).unwrap();
        assert!(GreeterPrefs::default().save_to(&path).is_err());
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "old");
        std::fs::remove_file(&other).unwrap();
        // Exact writer mode only on load: 0400/0700 are not
        // writer output even though owner-only.
        GreeterPrefs::default().save_to(&path).unwrap();
        for mode in [0o400, 0o700, 0o640] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                GreeterPrefs::load_from_with_status(&path).1,
                PrefsLoadStatus::UntrustedFile,
                "mode {mode:o}"
            );
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            GreeterPrefs::load_from_with_status(&path).1,
            PrefsLoadStatus::Loaded
        );
        // Error text never carries the path.
        let err = GreeterPrefs::default()
            .save_to(&base.join(".ssh").join("login-prefs.txt"))
            .unwrap_err();
        assert!(!err.to_string().contains("crabby-login-depth"), "{err}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn nested_creation_and_special_bit_final_dir() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let base =
            std::env::temp_dir().join(format!("crabby-login-depth-nested-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Level-by-level creation of a deep designated path.
        let path = base.join("a/b/crabby/login-prefs.txt");
        GreeterPrefs::default().save_to(&path).unwrap();
        assert_eq!(
            std::fs::metadata(base.join("a/b/crabby")).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            GreeterPrefs::load_from_with_status(&path).1,
            PrefsLoadStatus::Loaded
        );
        // A setgid designated dir is tightened to plain 0700
        // on save and refused on load until then.
        std::fs::set_permissions(
            base.join("a/b/crabby"),
            std::fs::Permissions::from_mode(0o2700),
        )
        .unwrap();
        assert_eq!(
            GreeterPrefs::load_from_with_status(&path).1,
            PrefsLoadStatus::UntrustedParent
        );
        GreeterPrefs::default().save_to(&path).unwrap();
        assert_eq!(
            std::fs::metadata(base.join("a/b/crabby")).unwrap().mode() & 0o7777,
            0o700
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod login_depth2_tests {
    use super::*;

    #[test]
    fn depth2_path_shape_and_key_material_refused() {
        let prefs = GreeterPrefs::default();
        for bad in [
            "//home/alice/crabby/login-prefs.txt",
            "/home/alice/crabby//login-prefs.txt",
            "/home/alice/crabby/login-prefs.txt/",
            "/home/alice/.netrc",
            "/home/alice/.git-credentials",
            "/home/alice/private.pem",
            "/home/alice/server.key",
            "/home/alice/vault.kdbx",
            "/home/alice/id_ecdsa.pub",
        ] {
            assert!(prefs.save_to(Path::new(bad)).is_err(), "{bad}");
            assert_eq!(
                GreeterPrefs::load_from_with_status(Path::new(bad)).1,
                PrefsLoadStatus::UntrustedParent,
                "{bad}"
            );
        }
        // Ordinary prefs names still validate (load: missing
        // parent is a first run, not a refusal).
        assert_eq!(
            GreeterPrefs::load_from_with_status(Path::new(
                "/nonexistent-crabby-depth2/crabby/login-prefs.txt"
            ))
            .1,
            PrefsLoadStatus::Missing
        );
    }

    #[test]
    fn depth2_esc_unesc_and_record_replace_round_trip() {
        assert_eq!(esc("a%b\tc\nd"), "a%25b%09c%0Ad");
        assert_eq!(unesc("a%25b%09c%0Ad").as_deref(), Some("a%b\tc\nd"));
        assert_eq!(unesc("a%2Fb"), None);
        let mut prefs = GreeterPrefs::default();
        prefs.record_sign_in("alice", "gnome", LocalePicker::default());
        assert_eq!(prefs.last_user.as_deref(), Some("alice"));
        prefs.record_sign_in("bob", "kde", LocalePicker::default());
        assert_eq!(prefs.last_user.as_deref(), Some("bob"));
        assert_eq!(prefs.last_session.as_deref(), Some("kde"));
        let back = GreeterPrefs::deserialize(&prefs.serialize());
        assert_eq!(back, prefs);
    }
}

#[cfg(test)]
mod login_residual_persist_tests {
    use super::*;

    #[test]
    fn residual_serialize_and_debug_never_carry_secret_shaped_values() {
        // Fields are public: a secret-shaped value assigned
        // by mistake must not reach the prefs file (the
        // username/session-id predicates refuse it) or a
        // Debug log line (presence only).
        let mut prefs = GreeterPrefs::default();
        prefs.last_user = Some("password=hunter2x".into());
        prefs.last_session = Some("gnome;token=hunter2x".into());
        prefs.locale_code = Some("hunter2x".into());
        let text = prefs.serialize();
        assert!(!text.contains("hunter2x"), "{text:?}");
        let dbg = format!("{prefs:?}");
        assert!(!dbg.contains("hunter2x"), "{dbg}");
        assert!(dbg.contains("last_user: true"), "{dbg}");
        // Load status Debug is kind-only, never a path.
        assert_eq!(
            format!(
                "{:?}",
                PrefsLoadStatus::IoError(std::io::ErrorKind::PermissionDenied)
            ),
            "IoError(PermissionDenied)"
        );
    }
}

#[cfg(test)]
mod chief1141_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn chief1141_remembered_lookup_oversize_value_selects_nobody() {
        let users = sample_users();
        let sessions = sample_sessions();
        let mut prefs = GreeterPrefs::default();
        // Boundary: a valid remembered name still resolves.
        prefs.last_user = Some(users[0].username.clone());
        assert_eq!(prefs.user_index_opt(&users), Some(0));
        assert!(!prefs.remembered_user_missing(&users));
        // Oversize remembered values (past any valid identity)
        // select nobody and read as missing, without scanning
        // comparisons against every readout row.
        prefs.last_user = Some("a".repeat(1_000_000));
        assert_eq!(prefs.user_index_opt(&users), None);
        assert!(prefs.remembered_user_missing(&users));
        prefs.last_session = Some(sessions[0].id.clone());
        assert_eq!(prefs.session_index_opt(&sessions), Some(0));
        assert!(!prefs.remembered_session_missing(&sessions));
        prefs.last_session = Some("s".repeat(1_000_000));
        assert_eq!(prefs.session_index_opt(&sessions), None);
        assert!(prefs.remembered_session_missing(&sessions));
    }
}
