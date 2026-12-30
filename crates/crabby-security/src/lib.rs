//! Crabby Security Center — model, read-only probes, scoring, file
//! hashing, quarantine, privacy toggles and the semantic agent API
//! (permissions + tamper-evident audit log).
//!
//! Honesty contract (the whole point of this tool):
//! - This is **not an antivirus**. It never claims a file or a system
//!   is "clean" or "protected" beyond what a named probe actually
//!   verified. Every check carries its evidence source.
//! - Anything that cannot be verified without privileges, a platform
//!   API we do not call yet, or a scan engine that is not installed
//!   is reported as [`Status::Unknown`] / [`Status::NotAvailable`],
//!   never silently upgraded to "protected".
//! - The only scan verdicts are: a real engine (ClamAV, when found on
//!   PATH) said so, or "not scanned". A SHA-256 hash identifies a
//!   file; it does not judge it.
//! - Probes are read-only. Nothing here changes firewall rules,
//!   system settings or other apps' permissions. Privacy toggles and
//!   agent permissions are a model for Crabby apps until a system
//!   backend is wired up, and they say so.
//!
//! Pure Rust, no new dependencies: hashing reuses `foundation`'s
//! audited SHA-256 (ADR 0002).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

mod depth;
pub mod i18n;
pub mod totp;
pub mod totp_gui;
pub mod totp_verify;
pub mod vault;
pub mod vault_gui;
mod winmac;
pub use depth::{
    check_from_path_entries, check_from_ssh_key_perms, check_from_sshd_config, check_from_sudoers,
    extra_checks_linux, state_dir, PersistedState,
};
pub use winmac::{
    check_from_bitlocker_status, check_from_csrutil, check_from_defender_status,
    check_from_fdesetup, check_from_hotfix, check_from_netsh_profiles, check_from_socketfilterfw,
    check_from_softwareupdate_history, check_from_spctl, latest_hotfix_epoch,
};

pub fn now_unix() -> u64 {
    foundation::time::now_unix_u64()
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Short, human-checkable form of a hash: first 12 + last 8 hex chars.
pub fn short_hash(h: &str) -> String {
    // Char-boundary safe and bounded: only the head/tail are
    // collected, never the whole hostile string.
    let head: Vec<char> = h.chars().take(25).collect();
    if head.len() <= 24 {
        return h.to_string();
    }
    let head: String = head[..12].iter().collect();
    let tail: String = h
        .chars()
        .rev()
        .take(8)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

/// Strip control/format characters and cap length for any
/// peer/system-supplied text that will be displayed or logged
/// (hostnames, usernames, tool output, file names).
/// Invisible/format characters that can split or spoof a
/// keyword, identity, or label for a human reader while a real
/// parser sees a different token. One shared set for every
/// parser/identity check in the crate: a narrower local list is
/// how a spoof spelling slips past one surface (proof87).
pub(crate) fn is_invisible_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

/// Format/control characters in judged config text (tab/newline/
/// carriage return are ordinary config whitespace, not spoofing).
pub(crate) fn is_format_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) || is_invisible_format_char(c)
}

pub fn sanitize_display(text: &str, max_chars: usize) -> String {
    // Total output (including the truncation ellipsis) never
    // exceeds `max_chars`. The scan itself is bounded too: a
    // hostile string of millions of format characters before
    // any printable text must not make a 64-char display cap
    // do unbounded work. Past the scan bound the result is
    // honestly marked truncated rather than repaired.
    let scan_limit = max_chars.saturating_mul(8).saturating_add(1024);
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(scan_limit).collect();
    let has_more = chars.next().is_some();
    let truncated = has_more
        || prefix
            .chars()
            .filter(|c| !c.is_control() && !is_invisible_format_char(*c))
            .take(max_chars.saturating_add(1))
            .count()
            > max_chars;
    let keep = if truncated {
        max_chars.saturating_sub(1)
    } else {
        max_chars
    };
    let mut out: String = prefix
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_format_char(*c))
        .take(keep)
        .collect();
    if truncated && max_chars > 0 {
        out.push('…');
    }
    out
}

/// Display-clean one field at construction: control/format
/// characters are removed (a format-split keyword must
/// rejoin so redaction sees it), controls become spaces.
fn clean_check_field(text: &str, max_chars: usize) -> String {
    let mapped: String = text
        .chars()
        .take(max_chars.saturating_mul(8).saturating_add(1024))
        .filter(|c| !is_invisible_format_char(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    sanitize_display(mapped.trim(), max_chars)
}

/// Bounded read of a small system config/probe file. `None` on
/// any failure, non-regular file, or oversize — probes report
/// Unknown rather than ballooning on a hostile file.
pub(crate) fn read_probe_text(path: &Path) -> Option<String> {
    // Probe data (system config/sysfs), not trusted state:
    // bounded size and regular file only. Symlinks are followed
    // (system config commonly is one) and group-writable files
    // are read but never trusted for a Protected claim alone
    // where the parser can cross-check.
    use std::io::Read;
    let md = std::fs::metadata(path).ok()?;
    if !md.is_file() || md.len() > 1024 * 1024 {
        return None;
    }
    // O_NONBLOCK: a FIFO swapped in after the stat cannot hang
    // the open; fstat then re-checks the opened inode is the
    // regular file the stat described.
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o4000); // O_NONBLOCK
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0004); // O_NONBLOCK
    }
    let mut f = opts.open(path).ok()?;
    let opened = f.metadata().ok()?;
    if !opened.is_file() || opened.len() > 1024 * 1024 {
        return None;
    }
    let mut bytes = Vec::new();
    f.by_ref()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 1024 * 1024 {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Open a regular file without ever blocking on a FIFO/device
/// swapped in after a stat: O_NONBLOCK on unix, then fstat the
/// opened inode. `nofollow` also refuses a final symlink.
pub(crate) fn open_regular_nonblock(path: &Path, nofollow: bool) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(if nofollow { 0o400_000 | 0o4000 } else { 0o4000 });
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(if nofollow { 0x0100 | 0x0004 } else { 0x0004 });
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    let _ = nofollow;
    let f = opts.open(path)?;
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    Ok(f)
}

/// Evidence strings are displayed/logged: single-line, no
/// bidi/format spoofing, never empty.
/// Path text for errors/evidence: single-line, format-safe,
/// capped. A hostile file name must not forge log lines or
/// reorder an error message.
pub(crate) fn display_path(path: &Path) -> String {
    sanitize_display(&path.to_string_lossy(), 256)
}

pub(crate) fn sanitize_evidence(evidence: &str) -> String {
    let clean = sanitize_display(evidence, 256);
    if clean.is_empty() {
        "evidence not named".to_string()
    } else {
        clean
    }
}

/// Run a probe/scan tool with a hard timeout and bounded output,
/// empty environment (no LD_PRELOAD/PATH inheritance into a
/// security tool), stdin closed. Returns (stdout, exit code).
pub(crate) fn run_bounded(
    prog: &Path,
    args: &[&str],
    extra_arg: Option<&Path>,
    timeout_secs: u64,
) -> Result<(String, Option<i32>), String> {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(extra) = extra_arg {
        cmd.arg(extra);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("could not run {}: {e}", display_path(&prog)))?;
    // Drain BOTH pipes on threads, retaining a cap but discarding
    // past it: a tool spewing stderr (or >1MiB stdout) must never
    // block on a full pipe and false-timeout.
    fn drain<R: std::io::Read + Send + 'static>(
        pipe: Option<R>,
        cap: usize,
    ) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut truncated = false;
            if let Some(mut pipe) = pipe {
                let mut chunk = [0u8; 8192];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            let room = cap.saturating_sub(kept.len());
                            if room > 0 {
                                kept.extend_from_slice(&chunk[..n.min(room)]);
                            }
                            if n > room {
                                truncated = true;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            let _ = tx.send((kept, truncated));
        });
        rx
    }
    let reader = drain(child.stdout.take(), 1024 * 1024);
    let err_reader = drain(child.stderr.take(), 64 * 1024);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.max(1));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Do not join drain threads: a grandchild can
                    // inherit the pipes and hold them forever.
                    // Detached threads retain only capped bytes.
                    return Err(format!(
                        "{} timed out after {timeout_secs}s",
                        display_path(&prog)
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => return Err(format!("could not wait for {}: {e}", display_path(&prog))),
        }
    };
    // Pipe EOF gets a short grace past child exit; a grandchild
    // holding stdout open must not hang the probe or let a
    // partial prefix be parsed as complete output.
    let grace = std::time::Duration::from_secs(2);
    let (stdout, truncated) = reader.recv_timeout(grace).map_err(|_| {
        format!(
            "{} left its output pipe open after exiting; output not trusted",
            display_path(&prog)
        )
    })?;
    let _ = err_reader.recv_timeout(grace);
    if truncated {
        return Err(format!(
            "{} produced more than the bounded output cap; truncated output is not parsed as complete",
            display_path(&prog)
        ));
    }
    Ok((String::from_utf8_lossy(&stdout).into_owned(), status.code()))
}

// ------------------------------------------------------------ private file I/O
//
// Shared by the vault (`vault::save_sealed`) and durable state
// (`depth::PersistedState`). The pattern that matters: the temp
// file name is unpredictable *and* created with `create_new`, so
// a symlink planted at a guessed temp path is never followed
// (the old predictable `<name>.tmp` + `File::create` wrote
// through such a link and then renamed the link itself over the
// target). Mode is `0600` from creation on unix, not chmodded
// after the bytes are already on disk.

static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn unique_temp_path(path: &Path) -> PathBuf {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().chars().take(64).collect::<String>())
        .unwrap_or_else(|| "state".to_string());
    let n = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    parent.join(format!(".{name}.tmp-{}-{n}-{nanos}", std::process::id()))
}

/// Existing path prefixes of `dir`, shallow to deep. A missing
/// shallow component does not stop the walk: deeper prefixes
/// are still listed (they can only exist via `..` spellings,
/// which the caller normalizes away first where it matters).
fn path_prefixes(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        cur.push(comp.as_os_str());
        out.push(cur.clone());
    }
    if out.is_empty() {
        out.push(PathBuf::from("."));
    }
    out
}

/// macOS system links (`/tmp` -> `/private/tmp`, …) are the one
/// symlink-component exemption: they are OS-owned and every
/// temp/state path on macOS passes through them.
fn is_exempt_system_link(dir: &Path) -> bool {
    matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
        && std::fs::canonicalize(dir)
            .map(|c| c.starts_with("/private/"))
            .unwrap_or(false)
}

/// Validate one existing directory component of a private-state
/// path: real directory (no symlink), and on unix not
/// other-writable unless sticky (the `/tmp` shape, where other
/// users cannot rename our entries). Group-writable alone is
/// tolerated (common private-home umasks; files are `0600`).
fn check_dir_component(dir: &Path) -> Result<(), String> {
    let md = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("cannot stat {}: {e}", display_path(&dir)))?;
    if md.file_type().is_symlink() {
        if is_exempt_system_link(dir) {
            return Ok(());
        }
        return Err(format!(
            "{} is a symlink; refusing to use it as a private-state directory component",
            display_path(&dir)
        ));
    }
    if !md.is_dir() {
        return Err(format!("{} is not a directory", display_path(&dir)));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = md.permissions().mode();
        if mode & 0o002 != 0 && mode & 0o1000 == 0 {
            return Err(format!(
                "{} is other-writable; refusing to store private state under it",
                display_path(&dir)
            ));
        }
    }
    Ok(())
}

/// Create `path`'s parent directories if needed, one component
/// at a time. Every existing component must be a real
/// directory (symlink components are refused, macOS system
/// links exempt) and not other-writable (sticky excepted);
/// `create_dir_all` through a planted symlink is exactly the
/// redirect this refuses. Directories we create are `0700` on
/// unix. Returns the parent directory (`.` for a bare name).
/// Residual: a component swapped for a symlink between check
/// and create is caught by the post-create re-check of the
/// final parent, but a same-user attacker racing individual
/// intermediate components is out of scope (they already run
/// as the owner).
pub(crate) fn ensure_parent_dir(path: &Path) -> Result<PathBuf, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    for prefix in path_prefixes(&parent) {
        match std::fs::symlink_metadata(&prefix) {
            Ok(_) => check_dir_component(&prefix)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&prefix) {
                    Ok(()) => check_dir_component(&prefix)?,
                    // Lost a create race: whoever won must still
                    // pass the same component checks.
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        check_dir_component(&prefix)?
                    }
                    Err(e) => {
                        return Err(format!("cannot create {}: {e}", display_path(&prefix)));
                    }
                }
            }
            Err(e) => return Err(format!("cannot stat {}: {e}", display_path(&prefix))),
        }
    }
    Ok(parent)
}

/// Stage `bytes` in a unique `create_new` temp file beside
/// `path`, `0600` at creation on unix, written and fsynced.
/// Nothing at `path` changes until [`commit_staged`]. On error
/// the temp file is removed.
pub(crate) fn stage_private_temp(path: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    use std::io::Write;
    ensure_parent_dir(path)?;
    let mut last_err = None;
    for _ in 0..16 {
        let tmp = unique_temp_path(path);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                let result = file
                    .write_all(bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|e| format!("cannot write {}: {e}", display_path(&tmp)));
                drop(file);
                match result {
                    Ok(()) => return Ok(tmp),
                    Err(e) => {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(e);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => {
                return Err(format!("cannot create {}: {e}", display_path(&tmp)));
            }
        }
    }
    Err(format!(
        "cannot create a unique temp file beside {}: {}",
        display_path(&path),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

pub(crate) fn sync_parent_dir(path: &Path) -> Result<(), String> {
    #[cfg(not(unix))]
    let _ = path;
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let dir = std::fs::File::open(&parent)
            .map_err(|e| format!("cannot open {} for sync: {e}", display_path(&parent)))?;
        dir.sync_all()
            .map_err(|e| format!("cannot sync {}: {e}", display_path(&parent)))?;
    }
    Ok(())
}

/// Rename a staged temp over `path` (replacing a destination
/// symlink itself, never following it) and fsync the parent
/// directory so the rename is durable.
pub(crate) fn commit_staged(tmp: &Path, path: &Path) -> Result<(), String> {
    // Sync the directory before the rename too, so the staged
    // temp's directory entry is durable before it becomes the
    // live name; a failure here means nothing was committed.
    sync_parent_dir(path)?;
    std::fs::rename(tmp, path)
        .map_err(|e| format!("cannot replace {}: {e}", display_path(&path)))?;
    // Past the rename the new content IS committed. A sync
    // failure now is reported distinctly — still an error (the
    // rename may not survive a crash), but callers must not
    // treat it as "nothing was written" and retry blindly or
    // roll back over the committed file.
    sync_parent_dir(path).map_err(|e| {
        format!(
            "committed {} but the parent directory sync failed ({e}); the new content is in place but may not survive a crash",
            display_path(&path)
        )
    })
}

/// Atomically write `bytes` to `path` with private permissions:
/// unique `create_new` temp (`0600` at creation on unix), fsync,
/// rename, parent-directory fsync. A crash mid-write leaves the
/// previous file intact; a planted temp symlink is never
/// followed because the temp name is unpredictable and
/// `create_new` refuses any pre-existing path.
pub(crate) fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = stage_private_temp(path, bytes)?;
    if let Err(e) = commit_staged(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Read a whole file with a hard size cap. `Ok(None)` = the file
/// does not exist. A present file that is a symlink, not a
/// regular file, larger than `cap`, or unreadable is an error —
/// callers must not silently fall back to defaults and later
/// overwrite evidence they could not read.
pub(crate) fn read_bounded(path: &Path, cap: u64) -> Result<Option<Vec<u8>>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat {}: {e}", display_path(&path))),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "{} is not a regular file; refusing to read it as security state",
            display_path(&path)
        ));
    }
    if meta.len() > cap {
        return Err(format!(
            "{} is {} bytes, over the {cap}-byte limit; refusing to load or overwrite it",
            display_path(&path),
            meta.len()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    // O_NOFOLLOW: no symlink swap after stat. O_NONBLOCK: a
    // FIFO swapped in after the stat cannot block the open.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o400_000 | 0o4000); // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", display_path(&path)))?;
    // fstat the opened handle, not the path: every trust check
    // below judges the inode whose bytes will actually be read,
    // so a stat-to-open swap cannot substitute a different file
    // that merely shares the name.
    let opened = file
        .metadata()
        .map_err(|e| format!("cannot inspect opened {}: {e}", display_path(&path)))?;
    if !opened.is_file() {
        return Err(format!(
            "{} is not a regular file; refusing to read it as security state",
            display_path(&path)
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Security state is owner-only by construction (0600,
        // single link, owned by the effective user). Anything
        // else — group/other-readable or -writable, hardlinked
        // to a name elsewhere, owned by another user — was not
        // written by this app and is not trusted or overwritten.
        if opened.uid() != effective_uid() {
            return Err(format!(
                "{} is owned by uid {}, not the effective user; refusing to trust it as security state",
                display_path(&path),
                opened.uid()
            ));
        }
        if opened.mode() & 0o077 != 0 {
            return Err(format!(
                "{} is group/other-accessible (mode {:o}); refusing to trust it as security state",
                display_path(&path),
                opened.mode() & 0o777
            ));
        }
        if opened.nlink() != 1 {
            return Err(format!(
                "{} has {} hard links; refusing to read it as security state",
                display_path(&path),
                opened.nlink()
            ));
        }
    }
    if opened.len() > cap {
        return Err(format!(
            "{} is {} bytes, over the {cap}-byte limit; refusing to load or overwrite it",
            display_path(&path),
            opened.len()
        ));
    }
    let mut buf = Vec::new();
    // `take(cap + 1)` bounds memory even if the file grows
    // between the fstat above and the read.
    file.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", display_path(&path)))?;
    if buf.len() as u64 > cap {
        return Err(format!(
            "{} grew past the {cap}-byte limit while reading; refusing it",
            display_path(&path)
        ));
    }
    Ok(Some(buf))
}

// ------------------------------------------------------------------ status

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// A named probe verified the protection is in place.
    Protected,
    /// Something is missing, stale or only partly configured.
    Attention,
    /// A verified bad state (e.g. running as root, autologin on).
    AtRisk,
    /// Could not verify (needs privileges / platform API / engine).
    Unknown,
    /// The concept does not apply or no backend exists yet.
    NotAvailable,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Protected => "Protected",
            Status::Attention => "Needs attention",
            Status::AtRisk => "At risk",
            Status::Unknown => "Not verified",
            Status::NotAvailable => "Not available",
        }
    }
    /// Score points earned, or `None` when the check must not count
    /// for or against the user because we could not verify it.
    pub fn points(self) -> Option<f32> {
        match self {
            Status::Protected => Some(1.0),
            Status::Attention => Some(0.5),
            Status::AtRisk => Some(0.0),
            Status::Unknown | Status::NotAvailable => None,
        }
    }
    /// Sort key for recommendations: worst first.
    pub fn severity(self) -> u8 {
        match self {
            Status::AtRisk => 0,
            Status::Attention => 1,
            Status::Unknown => 2,
            Status::NotAvailable => 3,
            Status::Protected => 4,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Firewall,
    Updates,
    DiskEncryption,
    Account,
    AppPermissions,
    AgentApi,
    MalwareScan,
    KernelHardening,
    Backup,
}

impl Category {
    pub const ALL: [Category; 9] = [
        Category::Firewall,
        Category::Updates,
        Category::DiskEncryption,
        Category::Account,
        Category::AppPermissions,
        Category::AgentApi,
        Category::MalwareScan,
        Category::KernelHardening,
        Category::Backup,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Category::Firewall => "Firewall",
            Category::Updates => "System updates",
            Category::DiskEncryption => "Disk encryption",
            Category::Account => "Account sign-in",
            Category::AppPermissions => "App permissions",
            Category::AgentApi => "Agent API access",
            Category::MalwareScan => "Malware scanning",
            Category::KernelHardening => "Kernel hardening",
            Category::Backup => "Backup",
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Category::Firewall => "firewall",
            Category::Updates => "updates",
            Category::DiskEncryption => "disk-encryption",
            Category::Account => "account",
            Category::AppPermissions => "app-permissions",
            Category::AgentApi => "agent-api",
            Category::MalwareScan => "malware-scan",
            Category::KernelHardening => "kernel-hardening",
            Category::Backup => "backup",
        }
    }
    /// Relative weight in the overall score.
    pub fn weight(self) -> f32 {
        match self {
            Category::Firewall => 3.0,
            Category::Updates => 3.0,
            Category::DiskEncryption => 2.0,
            Category::Account => 2.0,
            Category::AppPermissions => 1.5,
            Category::AgentApi => 1.5,
            Category::MalwareScan => 2.0,
            Category::KernelHardening => 2.0,
            Category::Backup => 2.0,
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct Check {
    pub id: &'static str,
    pub category: Category,
    pub title: String,
    pub status: Status,
    /// What we found, in plain language.
    pub detail: String,
    /// Where the finding came from (file, command, config). Always
    /// named, so a claim can be checked by hand.
    pub evidence: String,
    /// Concrete next step, when there is one.
    pub recommendation: Option<String>,
}

impl Check {
    pub fn new(
        id: &'static str,
        category: Category,
        title: impl Into<String>,
        status: Status,
        detail: impl Into<String>,
        evidence: impl Into<String>,
        recommendation: Option<String>,
    ) -> Self {
        // Fields are display/log/API text, often carrying
        // peer/system-supplied names: cap and clean them at
        // construction so no probe (or publicly constructed
        // engine/report) can mint an unbounded or
        // format-spoofed check. Empty fields get honest
        // placeholders instead of blank claims.
        let title = clean_check_field(&title.into(), 128);
        let detail = clean_check_field(&detail.into(), 2048);
        Self {
            id,
            category,
            title: if title.is_empty() {
                "Untitled check".into()
            } else {
                title
            },
            status,
            detail: if detail.is_empty() {
                "No detail recorded.".into()
            } else {
                detail
            },
            evidence: sanitize_evidence(&evidence.into()),
            recommendation: recommendation
                .map(|r| clean_check_field(&r, 512))
                .filter(|r| !r.is_empty()),
        }
    }
}

impl std::fmt::Debug for Check {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Detail/evidence can carry paths and command lines:
        // Debug output is a log surface, so redact and cap.
        f.debug_struct("Check")
            .field("id", &self.id)
            .field("category", &self.category)
            .field("title", &cap_redacted(&self.title, 128))
            .field("status", &self.status)
            .field("detail", &cap_redacted(&self.detail, 256))
            .field("evidence", &cap_redacted(&self.evidence, 128))
            .field(
                "recommendation",
                &self.recommendation.as_deref().map(|r| cap_redacted(r, 256)),
            )
            .finish()
    }
}

// ------------------------------------------------------------------ scoring

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Score {
    /// 0..=100 over the checks we could actually verify. The
    /// value alone never mints a grade or a healthy verdict:
    /// `grade()` / `healthy()` also require completeness (see
    /// `missing_categories`), so one Protected check scoring 100
    /// over itself is not a Strong, healthy system.
    pub value: u32,
    pub protected: usize,
    pub attention: usize,
    pub at_risk: usize,
    pub unverified: usize,
    pub total: usize,
    /// Expected categories (of [`Category::ALL`]) with no check
    /// at all in the scored set. A missing category is an
    /// unexamined part of the system, not a passing one.
    pub missing_categories: usize,
}

impl Score {
    /// Public fields can be hand-assembled into counts no real
    /// check set produces; such a score must not mint a grade,
    /// a healthy verdict, or a confident summary.
    fn coherent(&self) -> bool {
        self.value <= 100
            && self.missing_categories <= Category::ALL.len()
            && self
                .protected
                .checked_add(self.attention)
                .and_then(|n| n.checked_add(self.at_risk))
                .and_then(|n| n.checked_add(self.unverified))
                == Some(self.total)
    }
    pub fn grade(&self) -> &'static str {
        if !self.coherent()
            || self.total == 0
            || self.unverified > self.total / 2
            || self.missing_categories > Category::ALL.len() / 2
        {
            // More than half unverified or unexamined: a letter
            // grade would be a lie.
            return "Incomplete";
        }
        // Any unverified check, any missing category, or any
        // verified AtRisk finding caps the grade below
        // Strong/Good: 1 protected + 1 unknown (or 8 protected
        // + 1 at risk) is not a strong system.
        if self.unverified > 0 || self.missing_categories > 0 || self.at_risk > 0 {
            return match self.value.min(100) {
                55..=100 => "Fair",
                35..=54 => "Weak",
                _ => "At risk",
            };
        }
        match self.value.min(100) {
            90..=100 => "Strong",
            75..=89 => "Good",
            55..=74 => "Fair",
            35..=54 => "Weak",
            _ => "At risk",
        }
    }
    /// Healthy only when the picture is complete (every expected
    /// category present) and every check verified Protected.
    pub fn healthy(&self) -> bool {
        self.coherent()
            && self.total > 0
            && self.missing_categories == 0
            && self.attention == 0
            && self.at_risk == 0
            && self.unverified == 0
            && self.protected == self.total
    }
    pub fn summary(&self) -> String {
        if !self.coherent() {
            return "score counts are inconsistent; no summary is claimed".into();
        }
        let base = format!(
            "{} of {} checks verified protected, {} need attention, {} at risk, {} not verified",
            self.protected, self.total, self.attention, self.at_risk, self.unverified
        );
        if self.missing_categories > 0 {
            format!(
                "{base}, {} of {} categories not checked",
                self.missing_categories,
                Category::ALL.len()
            )
        } else {
            base
        }
    }
}

/// Weighted, category-normalized score (see below). Unknown /
/// not-available checks are excluded from
/// the denominator (we do not punish or reward what we cannot see),
/// but they are counted and can force an "Incomplete" grade.
/// Categories with no check at all are counted in
/// `missing_categories` and likewise cap the grade and bar a
/// healthy verdict: an incomplete report must not mint Strong.
pub fn score_checks(checks: &[Check]) -> Score {
    // Duplicate (id, category) rows are one check, worst status
    // wins: repeating a Protected row must not dilute an AtRisk
    // finding into a Strong grade.
    // Hash-indexed dedupe: a linear scan is quadratic on a
    // hostile/duplicated check list.
    let mut deduped: Vec<&Check> = Vec::new();
    let mut index: std::collections::HashMap<(&'static str, Category), usize> =
        std::collections::HashMap::new();
    for c in checks {
        match index.get(&(c.id, c.category)) {
            Some(&i) => {
                if c.status.severity() < deduped[i].status.severity() {
                    deduped[i] = c;
                }
            }
            None => {
                index.insert((c.id, c.category), deduped.len());
                deduped.push(c);
            }
        }
    }
    let (mut earned, mut possible) = (0.0f32, 0.0f32);
    let mut s = Score {
        value: 0,
        protected: 0,
        attention: 0,
        at_risk: 0,
        unverified: 0,
        total: deduped.len(),
        missing_categories: Category::ALL
            .iter()
            .filter(|cat| !deduped.iter().any(|c| c.category == **cat))
            .count(),
    };
    // Category-normalized scoring: each category contributes at
    // most its weight, split across its verified checks. Without
    // this, a category with many easy Protected checks (or a
    // hostile/duplicated report) dilutes one AtRisk category
    // into a high score; with it, ten Protected account checks
    // still cannot outvote a dead firewall.
    let mut per_category: std::collections::HashMap<Category, (f32, usize)> =
        std::collections::HashMap::new();
    for c in deduped {
        match c.status {
            Status::Protected => s.protected += 1,
            Status::Attention => s.attention += 1,
            Status::AtRisk => s.at_risk += 1,
            Status::Unknown | Status::NotAvailable => s.unverified += 1,
        }
        if let Some(p) = c.status.points() {
            let entry = per_category.entry(c.category).or_insert((0.0, 0));
            entry.0 += p;
            entry.1 += 1;
        }
    }
    for (cat, (points, verified)) in per_category {
        earned += (points / verified as f32) * cat.weight();
        possible += cat.weight();
    }
    s.value = if possible > 0.0 {
        (earned / possible * 100.0).round() as u32
    } else {
        0
    };
    s
}

#[derive(Clone, PartialEq)]
pub struct Recommendation {
    pub priority: u8, // 0 = do first
    pub category: Category,
    pub title: String,
    pub action: String,
}

impl std::fmt::Debug for Recommendation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recommendation")
            .field("priority", &self.priority)
            .field("category", &self.category)
            .field("title", &cap_redacted(&self.title, 128))
            .field("action", &cap_redacted(&self.action, 256))
            .finish()
    }
}

/// Recommendations are derived only from checks that carry one,
/// worst-first, deduplicated by action text.
pub fn recommendations(checks: &[Check]) -> Vec<Recommendation> {
    recommendations_limited(checks, usize::MAX).0
}

/// As [`recommendations`], materializing at most `limit`
/// entries while still counting every distinct action, so an
/// API payload cap does not require cloning a hostile
/// report's every recommendation first. Dedupe borrows the
/// action text instead of cloning it into the seen set.
fn recommendations_limited(checks: &[Check], limit: usize) -> (Vec<Recommendation>, usize) {
    let mut out: Vec<Recommendation> = Vec::new();
    let mut total = 0usize;
    let mut sorted: Vec<&Check> = checks
        .iter()
        .filter(|c| {
            c.recommendation
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty())
                && c.status != Status::Protected
        })
        .collect();
    sorted.sort_by_key(|c| (c.status.severity(), c.category));
    let mut seen = std::collections::HashSet::new();
    for c in sorted {
        let action = c.recommendation.as_deref().unwrap_or_default();
        if !seen.insert(action) {
            continue;
        }
        total += 1;
        if out.len() < limit {
            out.push(Recommendation {
                priority: c.status.severity(),
                category: c.category,
                title: clean_check_field(&c.title, 128),
                action: clean_check_field(action, 512),
            });
        }
    }
    (out, total)
}

#[derive(Clone)]
pub struct ProtectionReport {
    pub checks: Vec<Check>,
    pub score: Score,
    pub generated_unix: u64,
    pub os: String,
    pub hostname: String,
}

impl std::fmt::Debug for ProtectionReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Counts and the recomputed score only: the full check
        // list (paths, evidence) and hostname do not belong in
        // a Debug log line.
        f.debug_struct("ProtectionReport")
            .field("checks", &self.checks.len())
            .field("score", &score_checks(&self.checks))
            .field("generated_unix", &self.generated_unix)
            .field("os", &cap_redacted(&self.os, 64))
            .finish_non_exhaustive()
    }
}

impl ProtectionReport {
    /// Score recomputed from the checks as they stand now:
    /// the public `score` field can go stale (or be forged)
    /// when the public `checks` vec is mutated after
    /// construction.
    pub fn verified_score(&self) -> Score {
        score_checks(&self.checks)
    }
    pub fn from_checks(checks: Vec<Check>) -> Self {
        let score = score_checks(&checks);
        Self {
            checks,
            score,
            generated_unix: now_unix(),
            os: std::env::consts::OS.to_string(),
            hostname: hostname(),
        }
    }
    pub fn category_status(&self, cat: Category) -> Status {
        // Worst status wins, except NotAvailable: it means "no
        // backend for this check", so it must not mask a sibling
        // check that was actually verified (or even attempted).
        // NotAvailable is reported only when the category has no
        // check at all, or every check in it is NotAvailable.
        let mut worst: Option<Status> = None;
        for c in self
            .checks
            .iter()
            .filter(|c| c.category == cat && c.status != Status::NotAvailable)
        {
            worst = Some(match worst {
                None => c.status,
                Some(w) if c.status.severity() < w.severity() => c.status,
                Some(w) => w,
            });
        }
        worst.unwrap_or(Status::NotAvailable)
    }
    pub fn recommendations(&self) -> Vec<Recommendation> {
        recommendations(&self.checks)
    }
}

pub fn hostname() -> String {
    let raw = read_trim("/etc/hostname")
        .or_else(|| read_trim("/proc/sys/kernel/hostname"))
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "this device".into());
    let clean = sanitize_display(raw.trim(), 64);
    if clean.is_empty() {
        "this device".into()
    } else {
        clean
    }
}

// ------------------------------------------------------------------ probes
//
// Read-only, unprivileged, best-effort. A probe that cannot verify
// returns Unknown with the reason — that is a feature, not a failure.

/// Effective uid of this process (unix). Trust decisions key
/// off this, never off `$HOME`'s owner: `HOME` is
/// caller-controlled environment, so pointing it at an
/// attacker-owned directory must not make that directory (or a
/// binary in it) trusted.
#[cfg(unix)]
fn effective_uid() -> u32 {
    foundation::fs::effective_uid()
}

/// A PATH directory or tool binary is trusted only when owned
/// by root or by the effective user running this process.
#[cfg(unix)]
fn trusted_owner(uid: u32, euid: u32) -> bool {
    uid == 0 || uid == euid
}

/// Every ancestor of `start` (lexical, as named) is a
/// trusted-owned directory that is not group/other-writable
/// without sticky protection. A writable/other-owned ancestor
/// lets that user swap the entry below it wholesale.
#[cfg(unix)]
fn trusted_ancestor_chain(start: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    start.ancestors().skip(1).all(|a| {
        std::fs::symlink_metadata(a).is_ok_and(|m| {
            m.is_dir()
                && trusted_owner(m.uid(), effective_uid())
                && (m.permissions().mode() & 0o022 == 0 || m.permissions().mode() & 0o1000 != 0)
        })
    })
}

pub fn find_in_path(name: &str) -> Option<PathBuf> {
    // Bare program names only, absolute PATH entries only: an
    // empty/relative entry means "current directory", which is
    // how a planted `clamscan` in a download folder gets run.
    if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." {
        return None;
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path).take(256) {
        if !dir.is_absolute() {
            continue;
        }
        #[cfg(unix)]
        {
            // A mode-0755 binary in a group/other-writable or
            // other-owned PATH directory is plantable/replaceable
            // by that owner; do not run it as a security tool.
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let Ok(md) = std::fs::metadata(&dir) else {
                continue;
            };
            if !md.is_dir()
                || md.permissions().mode() & 0o022 != 0
                || !trusted_owner(md.uid(), effective_uid())
            {
                continue;
            }
            // Ancestors too: a trusted 0755 dir under an
            // other-owned/other-writable parent can be swapped
            // wholesale, binary included. Lexical ancestors are
            // checked as named (a symlink ancestor's owner can
            // repoint it) and canonical ancestors as resolved.
            if !trusted_ancestor_chain(&dir)
                || !std::fs::canonicalize(&dir).is_ok_and(|c| trusted_ancestor_chain(&c))
            {
                continue;
            }
        }
        let cand = dir.join(name);
        if is_executable(&cand) {
            return Some(cand);
        }
        #[cfg(windows)]
        {
            let cand = dir.join(format!("{name}.exe"));
            if is_executable(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

fn is_executable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // Owned by root/euid and not group/other-writable: a
        // binary another local user owns or can replace must
        // not be trusted as a security tool, even in a trusted
        // directory. `metadata` follows symlinks, so a link to
        // a trusted target still works while a link to an
        // other-owned target is judged by the target.
        std::fs::metadata(p)
            .map(|m| {
                m.is_file()
                    && trusted_owner(m.uid(), effective_uid())
                    && m.permissions().mode() & 0o111 != 0
                    && m.permissions().mode() & 0o022 == 0
            })
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

fn read_trim(path: &str) -> Option<String> {
    read_probe_text(Path::new(path))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn file_age_days(path: &str) -> Option<u64> {
    let m = std::fs::metadata(path).ok()?;
    let t = m.modified().ok()?;
    SystemTime::now()
        .duration_since(t)
        .ok()
        .map(|d| d.as_secs() / 86_400)
}

/// Parse `KEY=value` config text (ufw.conf, os-release, ...).
pub fn parse_kv(text: &str, key: &str) -> Option<String> {
    if text.len() > 4 * 1024 * 1024 {
        // Oversized config is unverified, not absent: return a
        // poisoned value no exact comparison accepts, while a
        // non-empty check (autologin user) still fires.
        return Some("\u{fffd}oversized-config".into());
    }
    // Last assignment wins (shell/config semantics): returning
    // the first would let an early ENABLED=yes mask a later no.
    let mut found = None;
    // No line cap: an assignment past an arbitrary cap is still
    // the effective value (last wins), and ignoring it let an
    // early ENABLED=yes mask a later no. Callers bound the file
    // size; scanning lines allocates only for matches.
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        // Only the canonical `export ` prefix is stripped
        // cleanly; `export<TAB>KEY=` is a non-canonical
        // assignment (below), not an unrelated line.
        let (line, export_noncanonical) = if let Some(rest) = line.strip_prefix("export ") {
            (rest, false)
        } else if let Some(rest) = line
            .strip_prefix("export")
            .filter(|r| r.starts_with(|c: char| c.is_whitespace()))
        {
            (rest.trim_start(), true)
        } else {
            (line, false)
        };
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            // A key that only matches after stripping
            // control/format characters (BOM, ZWSP, ...) is a
            // non-canonical assignment: ignoring it let an
            // early ENABLED=yes mask a later no, and accepting
            // it would mint a value the real parser never saw.
            // It poisons the result like a spoofed value.
            let key_noncanonical = export_noncanonical || k != key;
            let key_matches = k == key
                || (key_noncanonical
                    && k.chars()
                        .filter(|c| !c.is_control() && !is_invisible_format_char(*c))
                        .collect::<String>()
                        == key);
            if key_matches {
                let v = v.trim();
                let v = if v.len() >= 2
                    && ((v.starts_with('"') && v.ends_with('"'))
                        || (v.starts_with('\'') && v.ends_with('\'')))
                {
                    &v[1..v.len() - 1]
                } else {
                    v.split(" #").next().unwrap_or(v).trim()
                };
                // A value carrying control/format characters is
                // not the canonical value it sanitizes into
                // ("y<ZWSP>es" is not ENABLED=yes to ufw/gdm):
                // mark it so exact comparisons fail while a
                // non-empty check (autologin user) still fires.
                found = Some(
                    if key_noncanonical
                        || v.chars()
                            .any(|c| c.is_control() || is_invisible_format_char(c))
                    {
                        format!("\u{fffd}{}", sanitize_display(v, 255))
                    } else {
                        sanitize_display(v, 256)
                    },
                );
            }
        }
    }
    found
}

#[allow(unreachable_code, unused_variables)]
fn probe_firewall() -> Check {
    let cat = Category::Firewall;
    #[cfg(windows)]
    {
        return winmac::probe_firewall_windows();
    }
    #[cfg(target_os = "macos")]
    {
        return winmac::probe_firewall_macos();
    }
    if std::env::consts::OS != "linux" {
        return Check::new(
            "firewall",
            cat,
            "Firewall",
            Status::Unknown,
            format!(
                "Firewall state is not probed on {} yet; check the system firewall settings.",
                std::env::consts::OS
            ),
            "no platform probe in this build",
            Some("Open the system firewall settings and confirm it is on.".into()),
        );
    }
    // ufw records its enable state in a world-readable config file.
    if let Some(conf) = read_probe_text(Path::new("/etc/ufw/ufw.conf")) {
        return match parse_kv(&conf, "ENABLED").as_deref() {
            Some("yes") => Check::new(
                "firewall", cat, "Firewall (ufw)", Status::Attention,
                "ufw is configured enabled. Whether it is running and its rules/default policy were not inspected (that needs administrator rights), so filtering is not claimed verified.",
                "/etc/ufw/ufw.conf: ENABLED=yes", None,
            ),
            _ => Check::new(
                "firewall", cat, "Firewall (ufw)", Status::Attention,
                "ufw is installed but not enabled, so inbound connections are not filtered by it.",
                "/etc/ufw/ufw.conf: ENABLED is not yes",
                Some("Enable the firewall: sudo ufw enable (review rules first).".into()),
            ),
        };
    }
    let tools: Vec<&str> = ["firewall-cmd", "nft", "iptables"]
        .into_iter()
        .filter(|t| find_in_path(t).is_some())
        .collect();
    if tools.is_empty() {
        Check::new(
            "firewall",
            cat,
            "Firewall",
            Status::Attention,
            "No firewall tool (ufw, firewalld, nftables, iptables) was found on this system.",
            "PATH lookup for ufw/firewall-cmd/nft/iptables",
            Some("Install and enable a firewall, e.g. ufw or firewalld.".into()),
        )
    } else {
        Check::new(
            "firewall", cat, "Firewall", Status::Unknown,
            format!(
                "{} installed, but reading the active ruleset needs administrator rights, so filtering is not verified.",
                tools.join(", ")
            ),
            "PATH lookup; ruleset not read (unprivileged probe)",
            Some("Verify rules with administrator rights, e.g. sudo nft list ruleset.".into()),
        )
    }
}

/// `APT::Periodic::Unattended-Upgrade "1";` in apt.conf syntax.
/// Exact key lines only: a commented-out line, a mention inside
/// another key/value, or `Unattended-Upgrade::…` sub-keys must
/// not read as enabled. Last exact assignment wins (apt.conf
/// semantics); `//` and `#` comment lines are ignored.
fn unattended_upgrades_enabled(text: &str) -> bool {
    let mut enabled = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("//") || line.starts_with('#') {
            continue;
        }
        // Strip a trailing // comment only outside the quoted
        // value: the exact-shape check below rejects anything
        // with extra tokens, so a value containing // fails
        // closed instead of being comment-stripped into "1".
        let Some(rest) = line.strip_prefix("APT::Periodic::Unattended-Upgrade") else {
            continue;
        };
        let rest = rest.trim();
        // Exact shape: `"0";` or `"1";` and nothing else.
        match rest {
            "\"1\";" => enabled = true,
            "\"0\";" => enabled = false,
            _ => {}
        }
    }
    enabled
}

#[allow(unreachable_code, unused_variables)]
fn probe_updates() -> Check {
    let cat = Category::Updates;
    #[cfg(windows)]
    {
        return winmac::probe_updates_windows();
    }
    #[cfg(target_os = "macos")]
    {
        return winmac::probe_updates_macos();
    }
    if std::env::consts::OS != "linux" {
        return Check::new(
            "updates",
            cat,
            "System updates",
            Status::Unknown,
            format!(
                "Update state is not probed on {} yet.",
                std::env::consts::OS
            ),
            "no platform probe in this build",
            Some("Check the system update settings and install pending updates.".into()),
        );
    }
    if Path::new("/var/run/reboot-required").exists() {
        return Check::new(
            "updates",
            cat,
            "System updates",
            Status::Attention,
            "An installed update needs a restart to take effect.",
            "/var/run/reboot-required exists",
            Some("Restart the device to finish applying updates.".into()),
        );
    }
    let stamp = "/var/lib/apt/periodic/update-success-stamp";
    if let Some(days) = file_age_days(stamp) {
        let auto = read_probe_text(Path::new("/etc/apt/apt.conf.d/20auto-upgrades"))
            .map(|t| unattended_upgrades_enabled(&t))
            .unwrap_or(false);
        return if days <= 7 {
            Check::new(
                "updates", cat, "System updates", Status::Attention,
                format!(
                    "Package lists refreshed {days} day(s) ago{}. Pending packages were not counted.",
                    if auto { "; automatic updates are configured" } else { "" }
                ),
                format!("{stamp} age"),
                None,
            )
        } else {
            Check::new(
                "updates", cat, "System updates", Status::Attention,
                format!("Package lists were last refreshed {days} days ago; security fixes may be waiting unseen."),
                format!("{stamp} age"),
                Some("Run a system update check now.".into()),
            )
        };
    }
    let mgrs: Vec<&str> = ["apt-get", "dnf", "pacman", "zypper", "apk"]
        .into_iter()
        .filter(|t| find_in_path(t).is_some())
        .collect();
    if mgrs.is_empty() {
        Check::new(
            "updates",
            cat,
            "System updates",
            Status::Unknown,
            "No known package manager was found, so update freshness is not verified.",
            "PATH lookup for apt/dnf/pacman/zypper/apk",
            Some("Check for system updates in your distribution's updater.".into()),
        )
    } else {
        Check::new(
            "updates",
            cat,
            "System updates",
            Status::Unknown,
            format!(
                "{} is present, but last-update time is not probed for it yet.",
                mgrs.join(", ")
            ),
            "PATH lookup only",
            Some("Check for system updates in your distribution's updater.".into()),
        )
    }
}

/// True when any device-mapper volume is a LUKS/crypt target.
pub fn crypt_volumes(sys_block: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(sys_block) {
        for e in entries.take(4096).flatten() {
            let uuid = e.path().join("dm/uuid");
            if let Some(u) = read_probe_text(&uuid) {
                if u.trim_start().starts_with("CRYPT-") {
                    let name = read_trim(&e.path().join("dm/name").to_string_lossy())
                        .unwrap_or_else(|| e.file_name().to_string_lossy().into_owned());
                    out.push(sanitize_display(&name, 64));
                    if out.len() >= 64 {
                        break;
                    }
                }
            }
        }
    }
    out.sort();
    out
}

#[allow(unreachable_code, unused_variables)]
fn probe_disk_encryption() -> Check {
    let cat = Category::DiskEncryption;
    #[cfg(windows)]
    {
        return winmac::probe_encryption_windows();
    }
    #[cfg(target_os = "macos")]
    {
        return winmac::probe_encryption_macos();
    }
    if std::env::consts::OS != "linux" {
        let tool = if std::env::consts::OS == "windows" {
            "BitLocker"
        } else {
            "FileVault"
        };
        return Check::new(
            "disk-encryption",
            cat,
            "Disk encryption",
            Status::Unknown,
            format!(
                "{tool} state is not probed on {} yet.",
                std::env::consts::OS
            ),
            "no platform probe in this build",
            Some(format!("Confirm {tool} is on in system settings.")),
        );
    }
    let vols = crypt_volumes(Path::new("/sys/block"));
    if vols.is_empty() {
        Check::new(
            "disk-encryption", cat, "Disk encryption", Status::Attention,
            "No LUKS-encrypted volume was detected. If this disk is removed, its files can be read elsewhere.",
            "/sys/block/*/dm/uuid: no CRYPT- targets",
            Some("Enable full-disk encryption (LUKS) — usually chosen at install time; back up first.".into()),
        )
    } else {
        Check::new(
            "disk-encryption", cat, "Disk encryption", Status::Attention,
            format!("Encrypted volume(s) present: {}. Whether the root and every data volume are covered was not verified, so this is not claimed protected.", vols.join(", ")),
            "/sys/block/*/dm/uuid: CRYPT- target(s)",
            None,
        )
    }
}

/// Map a uid to a username via /etc/passwd text. Pure, tested.
pub fn user_for_uid(passwd: &str, uid: u32) -> Option<String> {
    if passwd.len() > 4 * 1024 * 1024 {
        return None;
    }
    // Strict passwd shape: exactly 7 fields, canonical uid, and
    // a name without control/format spoofing. A duplicate uid
    // with a different name is ambiguous identity, not
    // first-wins; a malformed record for this uid bars the claim
    // rather than letting a later clean line vouch for it.
    let mut found: Option<String> = None;
    for line in passwd.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split(':').collect();
        if f.len() != 7 {
            // Only a record claiming this uid can poison it; a
            // malformed unrelated line must not hide every user.
            if f.get(2).and_then(|v| v.parse::<u32>().ok()) == Some(uid) {
                return None;
            }
            continue;
        }
        let (name, uid_field) = (f[0], f[2]);
        let canonical_uid = !uid_field.is_empty()
            && uid_field.bytes().all(|b| b.is_ascii_digit())
            && (uid_field.len() == 1 || !uid_field.starts_with('0'));
        if !canonical_uid {
            if uid_field.parse::<u32>().ok() == Some(uid) {
                return None;
            }
            continue;
        }
        if uid_field.parse::<u32>().ok() != Some(uid) {
            continue;
        }
        if name.is_empty()
            || name.len() > 64
            || name
                .chars()
                .any(|c| c.is_control() || is_invisible_format_char(c) || c.is_whitespace())
        {
            return None;
        }
        match &found {
            Some(prev) if prev != name => return None,
            Some(_) => {}
            None => found = Some(name.to_string()),
        }
    }
    found
}

/// Where a username claim came from. The environment fallback
/// (`$USER`/`$USERNAME`) is caller-controlled text: it must
/// never be presented as an effective-uid fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(unix, allow(dead_code))] // Environment is the non-unix fallback
enum UserSource {
    EffectiveUid,
    Environment,
}

fn current_user_with_source() -> (String, UserSource) {
    // Unix: the effective uid is the ground truth for rights,
    // whether or not /proc is mounted to spell it out.
    #[cfg(unix)]
    {
        let uid = effective_uid();
        if uid == 0 {
            return ("root".into(), UserSource::EffectiveUid);
        }
        if let Some(passwd) = read_probe_text(Path::new("/etc/passwd")) {
            if let Some(name) = user_for_uid(&passwd, uid) {
                return (name, UserSource::EffectiveUid);
            }
        }
        return (format!("uid {uid}"), UserSource::EffectiveUid);
    }
    #[cfg(not(unix))]
    {
        if let Some(status) = read_probe_text(Path::new("/proc/self/status")) {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let uid = rest
                        .split_whitespace()
                        .nth(1)
                        .and_then(|v| v.parse::<u32>().ok());
                    if let Some(uid) = uid {
                        if uid == 0 {
                            return ("root".into(), UserSource::EffectiveUid);
                        }
                        if let Some(passwd) = read_probe_text(Path::new("/etc/passwd")) {
                            if let Some(name) = user_for_uid(&passwd, uid) {
                                return (name, UserSource::EffectiveUid);
                            }
                        }
                        return (format!("uid {uid}"), UserSource::EffectiveUid);
                    }
                }
            }
        }
        let env_user = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "unknown".into());
        let clean = sanitize_display(env_user.trim(), 64);
        (
            if clean.is_empty() {
                "unknown".into()
            } else {
                clean
            },
            UserSource::Environment,
        )
    }
}

/// Effective user, from the kernel where possible — `$USER` alone
/// lies (unset under sudo/containers, stale after `su`).
pub fn current_user() -> String {
    current_user_with_source().0
}

/// Value of `key` inside the named INI section only (section
/// match is case-insensitive; `section` may end in `:*` to
/// match a family like LightDM's `[Seat:*]` / `[Seat:seat0]`).
/// A key in the wrong section — or before any section — does
/// not count: display-manager configs reuse key names across
/// sections with different meanings.
fn ini_section_value(text: &str, section: &str, key: &str) -> Option<String> {
    let mut in_section = false;
    let mut section_text = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
            let name = &trimmed[1..trimmed.len() - 1];
            in_section = if let Some(prefix) = section.strip_suffix('*') {
                name.to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
            } else {
                name.eq_ignore_ascii_case(section)
            };
            continue;
        }
        if in_section {
            section_text.push_str(line);
            section_text.push('\n');
        }
    }
    parse_kv(&section_text, key)
}

fn probe_account() -> Check {
    let cat = Category::Account;
    let (user, source) = current_user_with_source();
    // Root is judged by the effective uid where the platform
    // exposes it — never by a `$USER=root` environment claim,
    // and never cleared by a `$USER=alice` claim either.
    #[cfg(unix)]
    let is_root = effective_uid() == 0;
    #[cfg(not(unix))]
    let is_root = source == UserSource::EffectiveUid && user == "root";
    if is_root {
        return Check::new(
            "account", cat, "Account sign-in", Status::AtRisk,
            "You are signed in as root. Every app runs with full system rights; one mistake or exploit owns the machine.",
            "effective uid 0",
            Some("Use a normal account, not root.".into()),
        );
    }
    // Autologin configs that are world-readable on common
    // distros, judged section-aware: the same key in another
    // section (or a comment) is not an autologin setting.
    let gdm = ["/etc/gdm3/custom.conf", "/etc/gdm/custom.conf"]
        .iter()
        .any(|path| {
            read_probe_text(Path::new(path)).is_some_and(|t| {
                ini_section_value(&t, "daemon", "AutomaticLoginEnable")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            })
        });
    let lightdm = read_probe_text(Path::new("/etc/lightdm/lightdm.conf")).is_some_and(|t| {
        ini_section_value(&t, "Seat:*", "autologin-user").is_some_and(|v| !v.trim().is_empty())
    });
    let sddm = read_probe_text(Path::new("/etc/sddm.conf")).is_some_and(|t| {
        ini_section_value(&t, "Autologin", "User").is_some_and(|v| !v.trim().is_empty())
    });
    let autologin = gdm || lightdm || sddm;
    if autologin {
        return Check::new(
            "account", cat, "Account sign-in", Status::AtRisk,
            format!("Automatic sign-in appears enabled for this device, so anyone with physical access reaches {user}'s session."),
            "display-manager config (gdm/lightdm/sddm autologin section)",
            Some("Turn off automatic sign-in and require a password at boot.".into()),
        );
    }
    // Evidence honesty: only claim an effective-uid fact when
    // that is actually where the name came from. An environment
    // fallback cannot even establish "not root".
    let (detail, evidence) = match source {
        UserSource::EffectiveUid => (
            format!("Signed in as {user} (not root) and no autologin config was found. Password strength, screen-lock timeout and second factors cannot be verified unprivileged."),
            "effective uid; gdm/lightdm/sddm config scan".to_string(),
        ),
        UserSource::Environment => (
            format!("The environment names the user as {user}, but the effective uid could not be read on this platform, so neither the identity nor non-root status is verified. No autologin config was found. Password strength, screen-lock timeout and second factors cannot be verified unprivileged."),
            "USER/USERNAME environment (unverified); gdm/lightdm/sddm config scan".to_string(),
        ),
    };
    Check::new(
        "account",
        cat,
        "Account sign-in",
        Status::Unknown,
        detail,
        evidence,
        Some(
            "Confirm a strong password, a short screen-lock timeout, and two-factor where offered."
                .into(),
        ),
    )
}

/// Directory entry count with an honesty cap: returns
/// `(count, capped)` where `capped` means the true count is
/// larger than reported — callers must say "at least N", never
/// present the cap as an exact count.
fn count_dir_capped(path: &Path) -> (usize, bool) {
    const CAP: usize = 10_000;
    match std::fs::read_dir(path) {
        Ok(entries) => {
            let n = entries.take(CAP + 1).count();
            (n.min(CAP), n > CAP)
        }
        Err(_) => (0, false),
    }
}

fn probe_app_permissions() -> Check {
    let cat = Category::AppPermissions;
    if std::env::consts::OS != "linux" {
        return Check::new(
            "app-permissions",
            cat,
            "App permissions",
            Status::Unknown,
            format!(
                "Per-app permission state is not probed on {} yet.",
                std::env::consts::OS
            ),
            "no platform probe in this build",
            Some(
                "Review camera, microphone and location access in system privacy settings.".into(),
            ),
        );
    }
    let flatpak = find_in_path("flatpak").is_some();
    let snap = find_in_path("snap").is_some();
    let home = std::env::var("HOME").unwrap_or_default();
    let (user_apps, user_capped) = if Path::new(&home).is_absolute() {
        count_dir_capped(&Path::new(&home).join(".local/share/flatpak/app"))
    } else {
        (0, false)
    };
    let (system_apps, system_capped) = count_dir_capped(Path::new("/var/lib/flatpak/app"));
    let flatpak_apps = user_apps + system_apps;
    let flatpak_capped = user_capped || system_capped;
    if flatpak || snap {
        let mut runtimes = Vec::new();
        if flatpak {
            runtimes.push(if flatpak_capped {
                format!("Flatpak (at least {flatpak_apps} app(s) found; count capped)")
            } else {
                format!("Flatpak ({flatpak_apps} app(s) found)")
            });
        }
        if snap {
            runtimes.push("Snap".into());
        }
        Check::new(
            "app-permissions", cat, "App permissions", Status::Unknown,
            format!(
                "Sandboxed app runtimes present: {}. Individual grants (files, camera, microphone) were not enumerated yet, so no app is declared safe here.",
                runtimes.join(", ")
            ),
            "PATH + flatpak app directories",
            Some("Review per-app grants, e.g. flatpak permission-list / a permissions manager.".into()),
        )
    } else {
        Check::new(
            "app-permissions", cat, "App permissions", Status::Attention,
            "No sandboxed app runtime (Flatpak/Snap) found; regular apps run with your full user rights.",
            "PATH lookup for flatpak/snap",
            Some("Prefer sandboxed installs; review app grants.".into()),
        )
    }
}

fn probe_agent_api(policy: &AgentPolicy, agent_api_enabled: bool) -> Check {
    // Expired grants are not live access and must not be counted
    // as granted (nor a manually-inserted non-delegable grant).
    let now = now_unix() as i64;
    let granted = AgentScope::ALL
        .into_iter()
        .filter(|s| s.delegable() && policy.is_granted_at(*s, now))
        .count();
    let write_granted = AgentScope::ALL
        .into_iter()
        .filter(|s| s.delegable() && s.is_write() && policy.is_granted_at(*s, now))
        .count();
    let (status, detail) = if !agent_api_enabled {
        // Grants are dormant while the master toggle is off:
        // saying "write scopes are granted" without that fact
        // overstates live access; hiding the grants entirely
        // would understate what turning it on would enable.
        (
            Status::Protected,
            if granted == 0 {
                "Agent API is off in Privacy and no agent scopes are granted. Agents cannot read security status or act.".into()
            } else {
                format!(
                    "Agent API is off in Privacy, so {granted} granted scope(s) ({write_granted} write) are dormant and every agent request is denied until you turn it on."
                )
            },
        )
    } else if write_granted > 0 {
        (
            Status::Attention,
            format!(
                "Agent API is on and {write_granted} write scope(s) are granted to agents. Writes still require your confirmation, and every decision is audit-logged."
            ),
        )
    } else if granted > 0 {
        (
            Status::Protected,
            format!("Agent API is on; {granted} read-only scope(s) granted to agents, no write access. Every agent decision is audit-logged."),
        )
    } else {
        (
            Status::Protected,
            "Agent API is on but no agent scopes are granted. Agents cannot read security status or act until you grant a scope.".into(),
        )
    };
    Check::new(
        "agent-api",
        Category::AgentApi,
        "Agent API access",
        status,
        detail,
        "Crabby agent policy + Privacy agent-api toggle (this app's model)",
        if agent_api_enabled && write_granted > 0 {
            Some("Review granted agent write scopes in the Agent API tab.".into())
        } else {
            None
        },
    )
}

#[cfg(not(windows))]
fn probe_malware_scan(engine: &ScanEngine) -> Check {
    match engine {
        ScanEngine::ClamAv { path, version } => Check::new(
            "malware-scan",
            Category::MalwareScan,
            "Malware scanning",
            Status::Unknown,
            format!(
                "ClamAV is installed ({version}). Crabby can run it on files you choose, but no scheduled or real-time scanning is verified, and signatures may be stale."
            ),
            format!("{} --version", display_path(&path)),
            Some("Keep ClamAV signatures updated (freshclam) and scan downloads before opening them.".into()),
        ),
        ScanEngine::Unavailable => Check::new(
            "malware-scan",
            Category::MalwareScan,
            "Malware scanning",
            Status::Attention,
            "No scan engine found (ClamAV not on PATH). Not an antivirus: hash/quarantine only, never \"clean\".",
            "PATH lookup for clamdscan/clamscan",
            Some("Install ClamAV or your platform antivirus.".into()),
        ),
    }
}

/// Backup signal, aggregated from the Crabby Backup jobs file
/// (the same file `crabby-backup` reads). Honest limits: the jobs
/// file proves configuration, not a successful run — run history
/// lives in each destination's history log, which this probe does
/// not read, so a configured schedule is `Unknown` (not verified),
/// never `Protected`. No file at all is also `Unknown` with a
/// recommendation, because backups may exist outside Crabby.
pub fn backup_check_from_jobs(text: Option<&str>, evidence: &str) -> Check {
    let Some(text) = text else {
        return Check::new(
            "backup",
            Category::Backup,
            "Backup",
            Status::Unknown,
            "No Crabby Backup jobs file was found, so no backup schedule is verified here. Backups made outside Crabby are not visible to this probe.",
            sanitize_evidence(evidence),
            Some("Set up a scheduled backup job in Crabby Backup, or verify your existing backup runs.".into()),
        );
    };
    let (mut jobs, mut enabled, mut scheduled) = (0usize, 0usize, 0usize);
    let mut cur_enabled = true;
    let mut cur_scheduled = false;
    let flush = |jobs: &mut usize,
                 enabled: &mut usize,
                 scheduled: &mut usize,
                 e: bool,
                 s: bool,
                 started: bool| {
        if started {
            *jobs += 1;
            if e {
                *enabled += 1;
                if s {
                    *scheduled += 1;
                }
            }
        }
    };
    // Strictness matters for honesty: `crabby-backup` rejects the
    // whole file on a malformed schedule/enabled/job line, so a
    // file it would refuse must not read here as "scheduled jobs
    // configured". Tracked keys are validated with the same
    // grammar; anything malformed flags the file invalid.
    fn valid_hm(s: &str) -> bool {
        let Some((h, m)) = s.split_once(':') else {
            return false;
        };
        // Same grammar as crabby-backup (H:MM or HH:MM), but no
        // signs: "+1:02" parses as u8 there too, yet no writer
        // emits it, so treat it as a hand-edited file to flag.
        (1..=2).contains(&h.len())
            && (1..=2).contains(&m.len())
            && h.bytes().all(|b| b.is_ascii_digit())
            && m.bytes().all(|b| b.is_ascii_digit())
            && matches!((h.parse::<u8>(), m.parse::<u8>()), (Ok(h), Ok(m)) if h < 24 && m < 60)
    }
    let mut started = false;
    let mut invalid = false;
    let mut seen_jobs: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_schedule = false;
    let mut seen_enabled = false;
    let mut seen_destination = false;
    let mut seen_name = false;
    let mut seen_source = false;
    let mut seen_retention = false;
    let mut cur_has_destination = false;
    let mut cur_has_source = false;
    if text.len() > 4 * 1024 * 1024 {
        // Do not parse an oversized file at all: the bounded
        // verdict is the same Attention the malformed path
        // gives, without unbounded line work.
        return Check::new("backup", Category::Backup, "Backup", Status::Attention,
            "The Crabby Backup jobs file exceeds the bounded parse limit, so no backup schedule is verified from it.",
            sanitize_evidence(evidence),
            Some("Open Crabby Backup and fix the jobs file, then re-check.".into()));
    }
    if text.chars().any(is_format_char) {
        invalid = true;
    }
    for (line_no, line) in text.lines().enumerate() {
        if line_no >= 100_000 {
            // Evidence past the cap is unread, not absent: a
            // malformed tail must not leave a scheduled claim.
            invalid = true;
            break;
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("job ") {
            let id = rest.trim();
            if id.is_empty()
                || id.len() > 128
                || id.contains(char::is_whitespace)
                || seen_jobs.contains(id)
            {
                invalid = true;
                continue;
            }
            if started && (!cur_has_destination || !cur_has_source) {
                invalid = true; // destination-less/source-less jobs back up nothing
            }
            seen_jobs.insert(id.to_string());
            seen_schedule = false;
            seen_enabled = false;
            seen_destination = false;
            seen_name = false;
            seen_source = false;
            seen_retention = false;
            cur_has_destination = false;
            cur_has_source = false;
            flush(
                &mut jobs,
                &mut enabled,
                &mut scheduled,
                cur_enabled,
                cur_scheduled,
                started,
            );
            started = true;
            cur_enabled = true;
            cur_scheduled = false;
        } else if let Some(rest) = line.strip_prefix("schedule ") {
            if !started || seen_schedule {
                invalid = true;
                continue;
            }
            seen_schedule = true;
            let parts: Vec<&str> = rest.split_whitespace().collect();
            match parts.as_slice() {
                ["manual"] => cur_scheduled = false,
                ["hourly"] => cur_scheduled = true,
                ["daily", hm] if valid_hm(hm) => cur_scheduled = true,
                ["weekly", d, hm]
                    if d.len() == 1
                        && d.bytes().all(|b| b.is_ascii_digit())
                        && d.parse::<u8>().map(|d| d < 7).unwrap_or(false)
                        && valid_hm(hm) =>
                {
                    cur_scheduled = true
                }
                _ => invalid = true,
            }
        } else if let Some(rest) = line.strip_prefix("enabled ") {
            if !started || seen_enabled {
                invalid = true;
                continue;
            }
            seen_enabled = true;
            match rest.trim() {
                "true" => cur_enabled = true,
                "false" => cur_enabled = false,
                _ => invalid = true,
            }
        } else if started && line.starts_with("destination ") {
            if seen_destination || line["destination ".len()..].trim().is_empty() {
                invalid = true;
            }
            seen_destination = true;
            cur_has_destination = true;
        } else if started
            && ["name ", "source ", "destination ", "retention ", "exclude "]
                .iter()
                .any(|k| line.starts_with(k))
        {
            // Other keys crabby-backup defines; values are not
            // judged here, but an empty value is a malformed job
            // (a source-less job backs up nothing on schedule).
            if line
                .split_once(' ')
                .is_none_or(|(_, v)| v.trim().is_empty())
            {
                invalid = true;
            }
            // Singleton keys: a duplicate name/source/retention
            // is a file crabby-backup's writer never emits.
            // `exclude` legitimately repeats.
            let seen = if line.starts_with("name ") {
                Some(&mut seen_name)
            } else if line.starts_with("source ") {
                cur_has_source = true;
                Some(&mut seen_source)
            } else if line.starts_with("retention ") {
                Some(&mut seen_retention)
            } else {
                None
            };
            if let Some(seen) = seen {
                if *seen {
                    invalid = true;
                }
                *seen = true;
            }
        } else {
            // A line neither we nor the backup grammar understand
            // means the file would be rejected there; do not read
            // it here as a verified schedule.
            invalid = true;
        }
    }
    if started && (!cur_has_destination || !cur_has_source) {
        invalid = true;
    }
    flush(
        &mut jobs,
        &mut enabled,
        &mut scheduled,
        cur_enabled,
        cur_scheduled,
        started,
    );
    if invalid {
        Check::new("backup", Category::Backup, "Backup", Status::Attention,
            "The Crabby Backup jobs file contains entries Crabby Backup would reject (malformed job/schedule/enabled line), so no backup schedule is verified from it.",
            sanitize_evidence(evidence),
            Some("Open Crabby Backup and fix the jobs file, then re-check.".into()))
    } else if jobs == 0 {
        Check::new("backup", Category::Backup, "Backup", Status::Attention,
            "The Crabby Backup jobs file exists but defines no jobs, so nothing is scheduled to be backed up.",
            sanitize_evidence(evidence),
            Some("Create a backup job in Crabby Backup.".into()))
    } else if enabled == 0 {
        Check::new(
            "backup",
            Category::Backup,
            "Backup",
            Status::Attention,
            format!("{jobs} backup job(s) are defined but every one is disabled."),
            sanitize_evidence(evidence),
            Some("Enable a backup job in Crabby Backup.".into()),
        )
    } else if scheduled == 0 {
        Check::new("backup", Category::Backup, "Backup", Status::Attention,
            format!("{enabled} of {jobs} backup job(s) are enabled, but all are manual-only, so no recurring backup is verified."),
            sanitize_evidence(evidence),
            Some("Give a backup job an hourly, daily or weekly schedule.".into()))
    } else {
        Check::new("backup", Category::Backup, "Backup", Status::Unknown,
            format!("{scheduled} enabled, scheduled backup job(s) are configured ({enabled} enabled of {jobs} defined). Configuration is not proof of a successful run: run history is not read by this probe, so backup success is not verified here."),
            sanitize_evidence(evidence),
            Some("Check the last successful run in Crabby Backup history.".into()))
    }
}

fn backup_jobs_path() -> Option<PathBuf> {
    backup_jobs_path_from(
        std::env::var_os("CRABBY_BACKUP_JOBS"),
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("APPDATA"),
        std::env::var_os("HOME"),
    )
}

/// Absolute bases only (proof36): a relative env/XDG/HOME
/// value resolves against the security app's cwd, letting a
/// planted `backup-jobs.txt` report scheduled backups that
/// do not exist. Same discipline as firewall/lock paths.
fn backup_jobs_path_from(
    env: Option<std::ffi::OsString>,
    xdg: Option<std::ffi::OsString>,
    appdata: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    let abs = |v: Option<std::ffi::OsString>| {
        v.filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    if let Some(p) = abs(env) {
        return Some(p);
    }
    if let Some(x) = abs(xdg) {
        return Some(x.join("crabby").join("backup-jobs.txt"));
    }
    if let Some(a) = abs(appdata) {
        return Some(a.join("Crabby").join("backup-jobs.txt"));
    }
    abs(home).map(|h| h.join(".config").join("crabby").join("backup-jobs.txt"))
}

fn probe_backup() -> Check {
    match backup_jobs_path() {
        Some(path) => {
            // Bounded, regular-file-only read (same 4 MiB cap as
            // crabby-backup's loader): a hostile/runaway file, a
            // FIFO/device, or non-UTF8 bytes must neither hang nor
            // balloon this probe, and "exists but unreadable" must
            // not be misreported as "no jobs file found".
            use std::io::Read;
            const MAX_JOBS_BYTES: u64 = 4 * 1024 * 1024;
            let evidence = display_path(&path).to_string();
            let unreadable = |why: &str| {
                Check::new(
                    "backup",
                    Category::Backup,
                    "Backup",
                    Status::Unknown,
                    format!(
                        "The Crabby Backup jobs file exists but {why}, so no backup schedule is verified here."
                    ),
                    sanitize_evidence(&evidence),
                    Some("Check the jobs file in Crabby Backup, then re-check.".into()),
                )
            };
            match std::fs::metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    backup_check_from_jobs(None, &evidence)
                }
                Err(_) => unreadable("could not be inspected"),
                Ok(m) if !m.is_file() => unreadable("is not a regular file"),
                Ok(m) if m.len() > MAX_JOBS_BYTES => {
                    unreadable("is larger than the 4 MiB jobs-file limit")
                }
                Ok(_) => match open_regular_nonblock(&path, false) {
                    Ok(f) => {
                        let mut buf = Vec::new();
                        match f.take(MAX_JOBS_BYTES + 1).read_to_end(&mut buf) {
                            Ok(_) if buf.len() as u64 > MAX_JOBS_BYTES => {
                                unreadable("is larger than the 4 MiB jobs-file limit")
                            }
                            Ok(_) => match String::from_utf8(buf) {
                                Ok(text) => backup_check_from_jobs(Some(&text), &evidence),
                                Err(_) => unreadable("is not valid UTF-8 text"),
                            },
                            Err(_) => unreadable("could not be read"),
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        backup_check_from_jobs(None, &evidence)
                    }
                    Err(_) => unreadable("could not be opened"),
                },
            }
        }
        None => backup_check_from_jobs(
            None,
            "no config directory known (CRABBY_BACKUP_JOBS/XDG_CONFIG_HOME/APPDATA/HOME unset)",
        ),
    }
}

/// ClamAV signature freshness from the newest signature database
/// file's mtime. Fresh signatures alone never make the device
/// "protected" — the malware-scan check stays `Unknown` because
/// no scheduled/real-time scanning is verified — but stale
/// signatures are a verified, actionable weakness.
pub fn clamav_freshness_check(age_days: Option<u64>, evidence: &str) -> Check {
    match age_days {
        None => Check::new("clamav-signatures", Category::MalwareScan,
            "ClamAV signature freshness", Status::Unknown,
            "No ClamAV signature database file was found in the standard locations, so signature freshness is not verified.",
            sanitize_evidence(evidence),
            Some("Run freshclam (or your package manager's ClamAV update) so signatures exist and stay current.".into())),
        Some(d) if d <= 2 => Check::new("clamav-signatures", Category::MalwareScan,
            "ClamAV signature freshness", Status::Protected,
            format!("The deciding ClamAV signature database (daily if present, else main) is {d} day(s) old."),
            sanitize_evidence(evidence), None),
        Some(d) if d <= 7 => Check::new("clamav-signatures", Category::MalwareScan,
            "ClamAV signature freshness", Status::Attention,
            format!("The deciding ClamAV signature database (daily if present, else main) is {d} days old; signatures should update daily."),
            sanitize_evidence(evidence),
            Some("Run freshclam to update ClamAV signatures.".into())),
        Some(d) => Check::new("clamav-signatures", Category::MalwareScan,
            "ClamAV signature freshness", Status::AtRisk,
            format!("The deciding ClamAV signature database (daily if present, else main) is {d} days old; scans are missing weeks of known malware."),
            sanitize_evidence(evidence),
            Some("Run freshclam now and check why signature updates stopped.".into())),
    }
}

/// Could this file actually be a ClamAV signature database?
/// A freshly `touch`ed empty `~/.clamav/daily.cvd` must not win
/// freshness over a real (stale) database: real databases are
/// megabytes, and `.cvd` files carry a `ClamAV-VDB:` header.
/// `.cld` is the uncompressed tar-like form with no such
/// header, so size is the only cheap plausibility signal for
/// it. Anything else is not a database we recognise.
fn is_plausible_signature_db(name: &str, size: u64, header: &[u8]) -> bool {
    // Real daily/main databases are tens of megabytes. A 1 KiB
    // (or even 1 MiB) planted file with a fresh mtime must not
    // win freshness over a real stale database, so the floor is
    // well above anything a fake would plausibly pad to while
    // staying far below every real daily/main database.
    const MIN_SIGNATURE_DB_BYTES: u64 = 4 * 1024 * 1024;
    if size < MIN_SIGNATURE_DB_BYTES {
        return false;
    }
    if name.ends_with(".cvd") {
        // CVD header (512 bytes, colon-separated):
        // ClamAV-VDB:<build date>:<version>:<signature count>:
        // <functionality level>:<md5>:<dsig>:<builder>:<unix>
        // A bare prefix is not enough: version and signature
        // count must parse as plausible numbers, and the build
        // timestamp, when present, must be a plausible unix time
        // (not 0, not far future). Fields past the ones checked
        // are not judged.
        let Ok(text) = std::str::from_utf8(header) else {
            return false;
        };
        let Some(rest) = text.strip_prefix("ClamAV-VDB:") else {
            return false;
        };
        let fields: Vec<&str> = rest.split(':').collect();
        // fields[0] is the build date (contains spaces, no
        // colons in the canonical form beyond the time's, which
        // is why version is located from the numeric tail
        // instead of a fixed index): scan for the first
        // all-digit field as the version, then require the next
        // field to be a large signature count.
        let Some(vpos) = fields
            .iter()
            .position(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
        else {
            return false;
        };
        let version: u64 = fields[vpos].parse().unwrap_or(0);
        let signatures: u64 = fields
            .get(vpos + 1)
            .and_then(|f| f.parse().ok())
            .unwrap_or(0);
        if version == 0 || signatures < 10_000 {
            return false;
        }
        // Trailing unix build time, when it parses as a bare
        // number, must be plausible (2000..2100). A non-numeric
        // tail is padding/other fields and is not judged.
        if let Some(tail) = fields.iter().rev().find(|f| {
            !f.trim_matches('\0').is_empty()
                && f.trim_matches('\0').bytes().all(|b| b.is_ascii_digit())
        }) {
            if let Ok(unix) = tail.trim_matches('\0').parse::<u64>() {
                // Only judge values that look like timestamps
                // (9+ digits); small numbers are other fields.
                if unix >= 100_000_000 && !(946_684_800..4_102_444_800).contains(&unix) {
                    return false;
                }
            }
        }
        true
    } else {
        // .cld is the uncompressed form with no CVD header;
        // size is the only cheap plausibility signal for it.
        name.ends_with(".cld")
    }
}

fn probe_clamav_freshness(engine: &ScanEngine) -> Check {
    if !engine.is_available() {
        return clamav_freshness_check(
            None,
            "no scan engine installed; no signature database probed",
        );
    }
    let mut dirs: Vec<PathBuf> = vec![
        PathBuf::from("/var/lib/clamav"),
        PathBuf::from("/usr/local/share/clamav"),
        PathBuf::from("/opt/homebrew/share/clamav"),
    ];
    // Absolute HOME only: a relative HOME would probe a
    // cwd-relative `.clamav` a planted directory can satisfy.
    if let Some(home) = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_absolute())
    {
        dirs.push(home.join(".clamav"));
    }
    // Daily database decides freshness when present: a fresh
    // bytecode/main file must not mask a stale daily database
    // (bytecode alone proves nothing about signature coverage, so
    // it is not counted at all). Newest wins within the tier.
    // (rank, mtime, path, is_home): a plausible system
    // database decides freshness; a fresh home database must
    // not mask a stale system one the engine actually loads.
    let mut best: Option<(u8, std::time::SystemTime, PathBuf, bool)> = None;
    for (dir_idx, dir) in dirs.iter().enumerate() {
        let is_home = dir_idx == dirs.len() - 1 && dirs.len() > 3;
        for (rank, name) in [
            (0u8, "daily.cld"),
            (0, "daily.cvd"),
            (1, "main.cld"),
            (1, "main.cvd"),
        ] {
            let path = dir.join(name);
            // symlink_metadata, never metadata: a symlinked
            // database is judged by where it points, which this
            // probe does not vouch for. Owner/mode authority
            // too: a database another user can rewrite (or a
            // size-padded fake in a writable dir) must not mint
            // freshness.
            if let Ok(m) = std::fs::symlink_metadata(&path) {
                if m.file_type().is_symlink() || !m.is_file() {
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    if !trusted_owner(m.uid(), effective_uid())
                        || m.permissions().mode() & 0o022 != 0
                    {
                        continue;
                    }
                }
                // Plausibility before freshness: an empty/tiny
                // or headerless file is not a signature
                // database, however new its mtime is.
                let mut header = [0u8; 512];
                let header_len = open_regular_nonblock(&path, false)
                    .and_then(|mut f| {
                        let mut filled = 0;
                        while filled < header.len() {
                            let n = f.read(&mut header[filled..])?;
                            if n == 0 {
                                break;
                            }
                            filled += n;
                        }
                        Ok(filled)
                    })
                    .unwrap_or(0);
                if !is_plausible_signature_db(name, m.len(), &header[..header_len]) {
                    continue;
                }
                if let Ok(mtime) = m.modified() {
                    let better = best
                        .as_ref()
                        .map(|(r, t, _, home)| {
                            // System tier beats home tier outright;
                            // within a tier daily beats main, then
                            // newest wins.
                            (*home && !is_home)
                                || (*home == is_home && (rank < *r || (rank == *r && mtime > *t)))
                        })
                        .unwrap_or(true);
                    if better {
                        best = Some((rank, mtime, path, is_home));
                    }
                }
            }
        }
    }
    match best {
        Some((_, mtime, path, is_home)) => {
            let now = std::time::SystemTime::now();
            // A database dated well in the future (clock skew or a
            // planted file) is not evidence of fresh signatures.
            if mtime
                .duration_since(now)
                .map(|d| d.as_secs() > 86_400)
                .unwrap_or(false)
            {
                return Check::new(
                    "clamav-signatures",
                    Category::MalwareScan,
                    "ClamAV signature freshness",
                    Status::Unknown,
                    "The newest ClamAV signature database is dated in the future, so signature freshness is not verified.",
                    display_path(&path).to_string(),
                    Some("Check the system clock, then run freshclam.".into()),
                );
            }
            let age = now
                .duration_since(mtime)
                .map(|d| d.as_secs() / 86_400)
                .unwrap_or(0);
            if is_home && age <= 2 {
                // A fresh home database is not evidence the
                // engine loads it (its configured directory is
                // the system one), and .cld plausibility is
                // size-only: Attention, never Protected.
                return Check::new(
                    "clamav-signatures",
                    Category::MalwareScan,
                    "ClamAV signature freshness",
                    Status::Attention,
                    "Only a home-directory ClamAV database looks fresh; whether the engine loads it is not verified, so signature freshness is not claimed.",
                    display_path(&path).to_string(),
                    Some("Run freshclam so the system signature database is current.".into()),
                );
            }
            clamav_freshness_check(Some(age), &display_path(&path).to_string())
        }
        None => clamav_freshness_check(
            None,
            "/var/lib/clamav, /usr/local/share/clamav, ~/.clamav (no daily/main database found)",
        ),
    }
}

/// Kernel hardening from real `/proc/sys` + `/sys/kernel/security`
/// readouts (Linux). Aggregated into one check so the overview
/// stays readable; the detail lists every value actually read and
/// names the weak ones. Anything unreadable is simply not counted
/// — if nothing could be read the check is `Unknown`, never
/// upgraded to Protected. `read` is injectable for fixture tests;
/// production passes a filesystem reader rooted at `/`.
pub fn kernel_hardening_check(read: &dyn Fn(&str) -> Option<String>) -> Check {
    // (path, label, is-strong predicate on the parsed integer)
    let int_checks: [(&str, &str, &dyn Fn(i64) -> bool); 5] = [
        ("proc/sys/kernel/randomize_va_space", "ASLR", &|v| v >= 2),
        ("proc/sys/kernel/kptr_restrict", "kptr hidden", &|v| v >= 1),
        ("proc/sys/kernel/dmesg_restrict", "dmesg restricted", &|v| {
            v >= 1
        }),
        (
            "proc/sys/kernel/unprivileged_bpf_disabled",
            "unpriv. BPF off",
            &|v| v >= 1,
        ),
        ("proc/sys/kernel/yama/ptrace_scope", "ptrace scoped", &|v| {
            v >= 1
        }),
    ];
    let mut verified: Vec<String> = Vec::new();
    let mut weak: Vec<String> = Vec::new();
    let mut aslr_off = false;
    for (path, label, strong) in int_checks {
        if let Some(raw) = read(path).filter(|raw| raw.len() <= 8192) {
            let trimmed = raw.trim();
            // /proc/sys emits canonical decimals; "+2"/"02" is
            // not kernel output and must not verify as strong.
            let canonical = !trimmed.is_empty()
                && trimmed.bytes().all(|b| b.is_ascii_digit())
                && (trimmed.len() == 1 || !trimmed.starts_with('0'));
            if let Ok(v) = trimmed.parse::<i64>() {
                if !canonical {
                    weak.push(format!(
                        "{label} has non-canonical value {}",
                        sanitize_display(trimmed, 32)
                    ));
                    continue;
                }
                if !(0..=3).contains(&v) {
                    weak.push(format!("{label} has implausible value {v}"));
                    continue;
                }
                if strong(v) {
                    verified.push(format!("{label} ({v})"));
                } else {
                    if label == "ASLR" && v == 0 {
                        aslr_off = true;
                    }
                    weak.push(format!("{label} is {v}"));
                }
            }
        }
    }
    // Kernel lockdown mode: "none [integrity] confidentiality".
    if let Some(raw) = read("sys/kernel/security/lockdown").filter(|raw| raw.len() <= 8192) {
        let modes: Vec<&str> = raw
            .split_whitespace()
            .filter_map(|w| w.strip_prefix('[').and_then(|w| w.strip_suffix(']')))
            .collect();
        if modes.len() > 1 {
            // "[integrity] [none]" is contradictory evidence,
            // not first-bracket-wins.
            weak.push("kernel lockdown mode is ambiguous (multiple bracketed modes)".into());
        } else if let Some(mode) = modes.first().copied() {
            match mode {
                "none" => weak.push("kernel lockdown is off (none)".into()),
                "integrity" | "confidentiality" => verified.push(format!("lockdown {mode}")),
                _ => weak.push("kernel lockdown mode is unrecognised".into()),
            }
        }
    }
    // Active LSMs, e.g. "lockdown,capability,landlock,yama,apparmor".
    if let Some(raw) = read("sys/kernel/security/lsm").filter(|raw| raw.len() <= 8192) {
        let lsms: Vec<&str> = raw
            .trim()
            .split(',')
            .filter(|x| {
                !x.is_empty()
                    && x.len() <= 32
                    && x.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            })
            .take(16)
            .collect();
        if lsms
            .iter()
            .any(|m| matches!(*m, "apparmor" | "selinux" | "smack" | "tomoyo"))
        {
            verified.push(format!("LSM {}", lsms.join("+")));
        } else if !lsms.is_empty() {
            weak.push(format!("no MAC LSM active ({})", lsms.join("+")));
        }
    }
    let evidence = "/proc/sys/kernel/*, /sys/kernel/security/{lockdown,lsm}";
    if verified.is_empty() && weak.is_empty() {
        return Check::new(
            "kernel-hardening",
            Category::KernelHardening,
            "Kernel hardening",
            Status::Unknown,
            "No kernel hardening settings could be read on this system, so none are claimed.",
            evidence,
            None,
        );
    }
    let (status, detail, recommendation) = if aslr_off {
        (
            Status::AtRisk,
            format!(
                "Address-space randomization is OFF. Weak: {}. Verified: {}.",
                weak.join("; "),
                verified.join(", ")
            ),
            Some("Set kernel.randomize_va_space=2 (sysctl) and reboot.".into()),
        )
    } else if !weak.is_empty() {
        (
            Status::Attention,
            format!(
                "Weak: {}. Verified: {}.",
                weak.join("; "),
                if verified.is_empty() {
                    "none".into()
                } else {
                    verified.join(", ")
                }
            ),
            Some("Review the weak sysctls above; most distros ship stronger defaults.".into()),
        )
    } else if verified.len() < 7 {
        // Only part of the surface could be read: that is not a
        // verified-strong kernel, it is a partial picture.
        (
            Status::Attention,
            format!(
                "Verified: {}. The remaining kernel hardening settings could not be read, so they are not claimed.",
                verified.join(", ")
            ),
            Some("Review kernel hardening sysctls with administrator rights.".into()),
        )
    } else {
        (Status::Protected, format!("{}.", verified.join(", ")), None)
    };
    Check::new(
        "kernel-hardening",
        Category::KernelHardening,
        "Kernel hardening",
        status,
        detail,
        evidence,
        recommendation,
    )
}

fn probe_kernel_hardening() -> Check {
    #[cfg(target_os = "linux")]
    {
        kernel_hardening_check(&|rel| read_probe_text(Path::new(&format!("/{rel}"))))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Check::new(
            "kernel-hardening",
            Category::KernelHardening,
            "Kernel hardening",
            Status::NotAvailable,
            "Kernel sysctl/LSM readouts are Linux-only in this build; nothing is claimed for this platform.",
            "no probe for this platform",
            None,
        )
    }
}

/// Run every probe. Read-only; safe to call on refresh.
/// Windows reports Defender state instead of the ClamAV check (the
/// file-scan engine is still ClamAV when installed); macOS adds SIP
/// and Gatekeeper checks and reports XProtect as unverified rather
/// than claiming a scan engine it did not probe.
/// `probe_all` with the Privacy agent-api master toggle, so the
/// agent-api check reports live vs dormant grants honestly.
pub fn probe_all_with_agent_api(
    policy: &AgentPolicy,
    engine: &ScanEngine,
    agent_api_enabled: bool,
) -> ProtectionReport {
    let mut checks = vec![
        probe_firewall(),
        probe_updates(),
        probe_disk_encryption(),
        probe_account(),
        probe_app_permissions(),
        probe_agent_api(policy, agent_api_enabled),
        probe_kernel_hardening(),
        probe_backup(),
    ];
    #[cfg(windows)]
    {
        let _ = engine;
        checks.push(winmac::probe_malware_windows());
    }
    #[cfg(target_os = "macos")]
    {
        checks.extend(winmac::extra_checks_macos());
        if engine.is_available() {
            checks.push(probe_malware_scan(engine));
            checks.push(probe_clamav_freshness(engine));
        } else {
            checks.push(Check::new(
                "malware-scan",
                Category::MalwareScan,
                "Malware protection (XProtect)",
                Status::Unknown,
                "macOS ships XProtect, but its state is not probed in this build, so no protection is claimed here. Crabby file scanning needs ClamAV.",
                "no XProtect probe in this build",
                Some("Keep macOS updated so XProtect definitions stay current.".into()),
            ));
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        checks.push(probe_malware_scan(engine));
        checks.push(probe_clamav_freshness(engine));
        if std::env::consts::OS == "linux" {
            checks.extend(extra_checks_linux());
        }
    }
    ProtectionReport::from_checks(checks)
}

/// Run every probe with the agent API treated as off. Kept for
/// hosts that construct a deny-by-default policy without a
/// Privacy model (the agent host): their grants are dormant by
/// construction, which is exactly what this reports. Callers
/// with a real Privacy toggle must use
/// [`probe_all_with_agent_api`] instead.
pub fn probe_all(policy: &AgentPolicy, engine: &ScanEngine) -> ProtectionReport {
    probe_all_with_agent_api(policy, engine, false)
}

// ------------------------------------------------------------------ hashing & scanning

#[derive(Clone, PartialEq)]
pub struct FileHash {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
}

impl std::fmt::Debug for FileHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileHash")
            .field("path", &cap_redacted(&self.path.to_string_lossy(), 128))
            .field("size", &self.size)
            .field("sha256", &short_hash(&self.sha256))
            .finish()
    }
}

/// Largest file `hash_file` (and therefore scan/quarantine
/// verification built on it) will hash. No scan-size cap
/// existed before; hashing is streamed, so this bounds time
/// spent on a hostile or accidental giant file, not memory.
pub const MAX_HASH_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Streamed SHA-256 (foundation's audited implementation). A hash
/// identifies a file exactly; it says nothing about safety.
/// Regular files up to [`MAX_HASH_FILE_BYTES`] only.
pub fn hash_file(path: &Path) -> Result<FileHash, String> {
    // Regular files only: hashing a FIFO/device would hang or
    // stream forever, and a directory is a caller error. The
    // opened handle is re-checked (fstat) so a swap between
    // stat and open cannot change the file type under us, and
    // O_NONBLOCK means a FIFO swapped in after the stat cannot
    // block the open itself waiting for a writer.
    // Symlinks are refused, not followed: restore/verify hash
    // the stored path, and hashing through a swapped-in link
    // would vouch for the link target's bytes while the later
    // move/delete acts on the link path. O_NOFOLLOW closes the
    // stat-to-open swap race on unix.
    let oversize = |size: u64| {
        format!(
            "{} is {size} bytes, larger than the {} MiB hash limit; refusing to hash it",
            display_path(&path),
            MAX_HASH_FILE_BYTES / (1024 * 1024)
        )
    };
    let md =
        std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", display_path(&path)))?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(format!(
            "{} is not a regular file (symlinks are not hashed; hash the target directly)",
            display_path(&path)
        ));
    }
    if md.len() > MAX_HASH_FILE_BYTES {
        return Err(oversize(md.len()));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    // custom_flags replaces rather than accumulates, so
    // O_NOFOLLOW and O_NONBLOCK go in as one value.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o400_000 | 0o4000); // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", display_path(&path)))?;
    // fstat the opened handle, not the path: this is the file
    // whose bytes will actually be hashed.
    let opened = f
        .metadata()
        .map_err(|e| format!("{}: cannot inspect opened file: {e}", display_path(&path)))?;
    if !opened.is_file() {
        return Err(format!("{} is not a regular file", display_path(&path)));
    }
    if opened.len() > MAX_HASH_FILE_BYTES {
        return Err(oversize(opened.len()));
    }
    let mut hasher = foundation::crypto::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        size = size.saturating_add(n as u64);
        // A file growing past the cap while being read (or a
        // sparse size that understated the stream) is refused
        // rather than hashed without bound.
        if size > MAX_HASH_FILE_BYTES {
            return Err(oversize(size));
        }
        hasher.update(&buf[..n]);
    }
    Ok(FileHash {
        path: path.to_path_buf(),
        size,
        sha256: hex(&hasher.finalize()),
    })
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

#[derive(Clone, PartialEq)]
pub enum ScanEngine {
    ClamAv { path: PathBuf, version: String },
    Unavailable,
}

impl std::fmt::Debug for ScanEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanEngine::ClamAv { path, version } => f
                .debug_struct("ClamAv")
                .field("path", &cap_redacted(&path.to_string_lossy(), 128))
                .field("version", &cap_redacted(version, 80))
                .finish(),
            ScanEngine::Unavailable => f.write_str("Unavailable"),
        }
    }
}

impl ScanEngine {
    pub fn label(&self) -> String {
        match self {
            // The variant is publicly constructible, so the
            // version string is untrusted display text.
            ScanEngine::ClamAv { version, .. } => {
                format!("ClamAV ({})", cap_redacted(version, 80))
            }
            ScanEngine::Unavailable => "No scan engine installed".into(),
        }
    }
    pub fn is_available(&self) -> bool {
        matches!(self, ScanEngine::ClamAv { .. })
    }
}

/// Detect ClamAV on PATH and read its version. Detection only —
/// installing or updating it is the user's/package manager's job.
pub fn detect_scan_engine() -> ScanEngine {
    for name in ["clamdscan", "clamscan"] {
        if let Some(path) = find_in_path(name) {
            // Bounded, timeout-guarded, environment-cleared exec;
            // the version banner must actually look like ClamAV
            // and exit 0, or this is not claimed as an engine.
            let version = run_bounded(&path, &["--version"], None, 10)
                .ok()
                .filter(|(_, code)| *code == Some(0))
                .and_then(|(stdout, _)| {
                    let first = stdout.lines().next()?.trim().to_string();
                    first
                        .starts_with("ClamAV ")
                        .then(|| sanitize_display(&first, 80))
                });
            if let Some(version) = version {
                return ScanEngine::ClamAv { path, version };
            }
        }
    }
    ScanEngine::Unavailable
}

#[derive(Clone, PartialEq)]
pub enum ScanVerdict {
    /// A real engine scanned it and found nothing. Wording stays
    /// engine-scoped: "no detection", never "safe".
    NoDetection {
        engine: String,
    },
    /// A real engine flagged it.
    Detected {
        engine: String,
        signature: String,
    },
    /// Nobody scanned it. This is the honest default.
    NotScanned {
        reason: String,
    },
    Error {
        message: String,
    },
}

impl std::fmt::Debug for ScanVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Variant fields are publicly constructible display
        // text: cap and redact before they reach a log.
        match self {
            ScanVerdict::NoDetection { engine } => f
                .debug_struct("NoDetection")
                .field("engine", &cap_redacted(engine, 80))
                .finish(),
            ScanVerdict::Detected { engine, signature } => f
                .debug_struct("Detected")
                .field("engine", &cap_redacted(engine, 80))
                .field("signature", &cap_redacted(signature, 128))
                .finish(),
            ScanVerdict::NotScanned { reason } => f
                .debug_struct("NotScanned")
                .field("reason", &cap_redacted(reason, 256))
                .finish(),
            ScanVerdict::Error { message } => f
                .debug_struct("Error")
                .field("message", &cap_redacted(message, 256))
                .finish(),
        }
    }
}

impl ScanVerdict {
    pub fn label(&self) -> String {
        match self {
            ScanVerdict::NoDetection { engine } => format!(
                "No detection by {} (not a guarantee of safety)",
                cap_redacted(engine, 80)
            ),
            ScanVerdict::Detected { engine, signature } => format!(
                "Detected by {}: {}",
                cap_redacted(engine, 80),
                cap_redacted(signature, 128)
            ),
            ScanVerdict::NotScanned { reason } => {
                format!("Not scanned — {}", cap_redacted(reason, 256))
            }
            ScanVerdict::Error { message } => {
                format!("Scan error — {}", cap_redacted(message, 256))
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScanResult {
    pub hash: FileHash,
    pub verdict: ScanVerdict,
    pub scanned_unix: u64,
}

/// Parse one `clamscan --no-summary` output line set. Pure, tested.
pub fn parse_clamscan_output(stdout: &str, exit_code: Option<i32>) -> ScanVerdict {
    // Output lines and exit code must agree. A crafted file name
    // containing ": OK" or a forged FOUND line must not override
    // what the engine actually concluded (clamscan: 0 = clean,
    // 1 = detection, 2 = error).
    if stdout.len() > 1024 * 1024 {
        return ScanVerdict::Error {
            message: "ClamAV output exceeds the bounded parse limit; truncated output is not parsed as complete".into(),
        };
    }
    let mut detected: Option<String> = None;
    let mut ok_line = false;
    let mut error_line: Option<String> = None;
    // Conflicting FOUND lines (distinct signatures, or a
    // signature name that is not canonical) make the whole
    // output incoherent for a single-file scan: the last
    // line must not silently win, and an over-long name must
    // not be truncated into a different signature.
    let mut conflict = false;
    // No line cap within the byte bound: an ERROR/FOUND line
    // past an arbitrary cap is still part of the verdict.
    for line in stdout.lines() {
        if let Some((_, rest)) = line.rsplit_once(": ") {
            let rest = rest.trim();
            if let Some(sig) = rest.strip_suffix(" FOUND") {
                let sig = sig.trim();
                if sig.is_empty()
                    || sig.chars().count() > 128
                    || sig
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control() || is_invisible_format_char(c))
                {
                    conflict = true;
                } else if detected.as_deref().is_some_and(|d| d != sig) {
                    conflict = true;
                } else {
                    detected = Some(sig.to_string());
                }
            } else if rest == "OK" {
                ok_line = true;
            } else if rest.ends_with(" ERROR") || rest.contains("Can't open") {
                error_line = Some(sanitize_display(rest, 256));
            }
        }
    }
    match exit_code {
        // An ERROR line alongside OK disagrees with a clean
        // exit (part of the scan did not run): never NoDetection.
        Some(0) if ok_line && detected.is_none() && error_line.is_none() && !conflict => {
            ScanVerdict::NoDetection {
                engine: "ClamAV".into(),
            }
        }
        // A detection exit with a co-present OK/ERROR line or
        // conflicting signatures disagrees with itself: never
        // a clean Detected verdict naming one signature.
        Some(1) if conflict || ok_line || error_line.is_some() => ScanVerdict::Error {
            message:
                "ClamAV output lines conflict with the detection exit code; not naming a signature"
                    .into(),
        },
        Some(1) => match detected {
            Some(signature) if !signature.is_empty() => ScanVerdict::Detected {
                engine: "ClamAV".into(),
                signature,
            },
            _ => ScanVerdict::Error {
                message: "ClamAV reported a detection but no signature line was parsed".into(),
            },
        },
        Some(0) => ScanVerdict::Error {
            message: "ClamAV exited cleanly but produced no OK line; not claiming a scan".into(),
        },
        _ => ScanVerdict::Error {
            message: error_line
                .unwrap_or_else(|| format!("ClamAV exited with code {:?}", exit_code)),
        },
    }
}

/// Copy `path` to a private create_new 0600 snapshot whose
/// hash must equal `expected`; the caller scans the snapshot
/// and removes it. Any mismatch removes the snapshot and
/// errors, so a verdict can never pair with other bytes.
/// The snapshot directory must not let another local user
/// replace the snapshot between creation and scan: absolute,
/// trusted-owned, and not group/other-writable without the
/// sticky bit (the `/tmp` shape), ancestors included. A
/// `TMPDIR` pointing at a shared non-sticky directory is
/// refused, not scanned from.
fn validate_snapshot_dir(dir: &Path) -> Result<PathBuf, String> {
    if !dir.is_absolute() {
        return Err("scan snapshot directory is not absolute; refusing to scan".into());
    }
    let canon = std::fs::canonicalize(dir)
        .map_err(|e| format!("cannot resolve scan snapshot directory: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let md = std::fs::metadata(&canon)
            .map_err(|e| format!("cannot inspect scan snapshot directory: {e}"))?;
        let mode = md.permissions().mode();
        if !md.is_dir()
            || !trusted_owner(md.uid(), effective_uid())
            || (mode & 0o022 != 0 && mode & 0o1000 == 0)
            || !trusted_ancestor_chain(&canon)
        {
            return Err(
                "scan snapshot directory is writable or owned by another user without sticky protection; refusing to scan from it"
                    .into(),
            );
        }
    }
    Ok(canon)
}

fn make_scan_snapshot(
    path: &Path,
    expected: &FileHash,
) -> Result<(PathBuf, Option<(u64, u64)>), String> {
    use std::io::{Read, Write};
    // O_NOFOLLOW|O_NONBLOCK: hash_file refused symlinks, and a
    // FIFO/device swapped in since must neither hang the open
    // nor be scanned in place of the hashed regular file.
    let mut source = open_regular_nonblock(path, true)
        .map_err(|e| format!("cannot open {} for scan snapshot: {e}", display_path(&path)))?;
    let snap_dir = validate_snapshot_dir(&std::env::temp_dir())?;
    let mut snapshot: Option<(PathBuf, std::fs::File)> = None;
    for _ in 0..16 {
        let n = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Unpredictable suffix: a predictable name in shared
        // temp lets another local user pre-plant every candidate
        // and DoS scanning.
        let mut rand = [0u8; 8];
        if foundation::tls::fill_random(&mut rand).is_err() {
            return Err("cannot allocate a scan snapshot name (no randomness)".into());
        }
        let cand = snap_dir.join(format!(
            "crabby-scan-{}-{n}-{}.snapshot",
            std::process::id(),
            hex(&rand)
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&cand) {
            Ok(f) => {
                snapshot = Some((cand, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot create scan snapshot: {e}")),
        }
    }
    let (snap_path, mut snap_file) = snapshot.ok_or("cannot allocate a scan snapshot name")?;
    let copied = (|| -> Result<(), String> {
        let mut hasher = foundation::crypto::Sha256::new();
        let mut size = 0u64;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = source
                .read(&mut buf)
                .map_err(|e| format!("read {}: {e}", display_path(&path)))?;
            if n == 0 {
                break;
            }
            size = size.saturating_add(n as u64);
            if size > MAX_HASH_FILE_BYTES {
                return Err("scan target grew past the hash limit".into());
            }
            hasher.update(&buf[..n]);
            snap_file
                .write_all(&buf[..n])
                .map_err(|e| format!("write scan snapshot: {e}"))?;
        }
        if size != expected.size || hex(&hasher.finalize()) != expected.sha256 {
            return Err("file changed while snapshotting for scan; verdict discarded".into());
        }
        snap_file
            .sync_all()
            .map_err(|e| format!("sync scan snapshot: {e}"))
    })();
    #[cfg(unix)]
    let snap_id = {
        use std::os::unix::fs::MetadataExt;
        snap_file.metadata().map(|m| (m.dev(), m.ino())).ok()
    };
    #[cfg(not(unix))]
    let snap_id: Option<(u64, u64)> = None;
    drop(snap_file);
    if let Err(e) = copied {
        remove_snapshot_if_same(&snap_path, snap_id);
        return Err(e);
    }
    Ok((snap_path, snap_id))
}

/// Remove a snapshot only while it still names the inode we
/// created: a replacement planted at the path after the scan
/// is not ours to delete.
fn remove_snapshot_if_same(path: &Path, id: Option<(u64, u64)>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let same = id.is_some_and(|want| {
            std::fs::symlink_metadata(path)
                .map(|m| (m.dev(), m.ino()) == want)
                .unwrap_or(false)
        });
        if same {
            let _ = std::fs::remove_file(path);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = id;
        let _ = std::fs::remove_file(path);
    }
}

/// Hash a file and, only if a real engine exists, scan it.
pub fn scan_file(path: &Path, engine: &ScanEngine) -> Result<ScanResult, String> {
    let hash = hash_file(path)?;
    let verdict = match engine {
        ScanEngine::Unavailable => ScanVerdict::NotScanned {
            reason: "no scan engine installed (ClamAV not found); hash recorded only".into(),
        },
        ScanEngine::ClamAv { path: exe, version } => {
            // A publicly constructed engine gets the same
            // ancestor trust find_in_path requires: an euid
            // script under a writable/swappable directory is
            // not ClamAV however it is labelled.
            #[cfg(unix)]
            let engine_trusted = trusted_ancestor_chain(exe)
                && std::fs::canonicalize(exe).is_ok_and(|c| trusted_ancestor_chain(&c));
            #[cfg(not(unix))]
            let engine_trusted = true;
            // The variant is publicly constructible: a trusted
            // executable that is not ClamAV (e.g. /bin/true
            // labelled with a fake version) must not mint an
            // engine verdict. Require the canonical binary
            // name and a live --version banner matching the
            // recorded version, exactly as detection does.
            let canonical_name = exe.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                matches!(
                    n.to_ascii_lowercase().as_str(),
                    "clamscan" | "clamdscan" | "clamscan.exe" | "clamdscan.exe"
                )
            });
            let banner_ok = canonical_name
                && exe.is_absolute()
                && is_executable(exe)
                && engine_trusted
                && run_bounded(exe, &["--version"], None, 10)
                    .ok()
                    .filter(|(_, code)| *code == Some(0))
                    .and_then(|(stdout, _)| {
                        stdout
                            .lines()
                            .next()
                            .map(|first| sanitize_display(first.trim(), 80))
                    })
                    .is_some_and(|banner| {
                        banner.starts_with("ClamAV ")
                            && banner == sanitize_display(version.trim(), 80)
                    });
            if !banner_ok {
                ScanVerdict::Error {
                    message: "scan engine path is not a verified ClamAV executable (canonical name, trusted location, and matching --version banner required)".into(),
                }
            } else {
                // Scan a private snapshot, not the live path:
                // hash-before/after cannot bind the verdict to
                // the bytes ClamAV opened (swap clean in during
                // the scan, malicious back before the re-hash).
                // The snapshot is create_new 0600 in the temp
                // dir, hash-verified against the recorded hash
                // before scanning, and removed after.
                match make_scan_snapshot(path, &hash) {
                    Ok((snapshot, snap_id)) => {
                        let result = run_bounded(
                            exe,
                            &["--no-summary", "--stdout", "--"],
                            Some(&snapshot),
                            600,
                        );
                        remove_snapshot_if_same(&snapshot, snap_id);
                        match result {
                            Ok((stdout, code)) => parse_clamscan_output(&stdout, code),
                            Err(e) => ScanVerdict::Error { message: e },
                        }
                    }
                    Err(e) => ScanVerdict::Error { message: e },
                }
            }
        }
    };
    Ok(ScanResult {
        hash,
        verdict,
        scanned_unix: now_unix(),
    })
}

// ------------------------------------------------------------------ quarantine

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineState {
    Held,
    Restored,
    Deleted,
}

impl QuarantineState {
    pub fn label(self) -> &'static str {
        match self {
            QuarantineState::Held => "Held",
            QuarantineState::Restored => "Restored",
            QuarantineState::Deleted => "Deleted",
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct QuarantineEntry {
    pub id: u64,
    pub original_path: PathBuf,
    /// Where the bytes live while held (`None` in model-only use).
    pub stored_path: Option<PathBuf>,
    pub sha256: String,
    pub size: u64,
    pub reason: String,
    pub quarantined_unix: u64,
    pub state: QuarantineState,
}

impl std::fmt::Debug for QuarantineEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantineEntry")
            .field("id", &self.id)
            .field(
                "original_path",
                &cap_redacted(&self.original_path.to_string_lossy(), 128),
            )
            .field(
                "stored_path",
                &self
                    .stored_path
                    .as_ref()
                    .map(|p| cap_redacted(&p.to_string_lossy(), 128)),
            )
            .field("sha256", &short_hash(&self.sha256))
            .field("size", &self.size)
            .field("reason", &cap_redacted(&self.reason, 128))
            .field("quarantined_unix", &self.quarantined_unix)
            .field("state", &self.state)
            .finish()
    }
}

/// System roots we refuse to quarantine from (or restore into):
/// moving system binaries/libraries breaks the machine and is
/// never what "quarantine this download" means. Compared
/// component-wise and case-insensitively, so `/usr` itself,
/// `/USR/bin/ls` on a case-insensitive filesystem, and
/// `C:\Windows` with no trailing separator are all caught.
const SYSTEM_ROOTS: &[&[&str]] = &[
    &["usr"],
    &["bin"],
    &["sbin"],
    &["lib"],
    &["lib64"],
    &["etc"],
    &["boot"],
    &["system"],
    &["proc"],
    &["sys"],
    &["dev"],
    &["root"],
    &["var", "lib"],
    &["var", "db"],
    &["library"],
    &["applications"],
    &["private", "var", "db"],
    // macOS: /etc is a symlink to /private/etc, so a
    // canonicalized path (e.g. through a symlink into /etc)
    // arrives in this form. /private/var is deliberately not
    // listed: it holds per-user temp folders.
    &["private", "etc"],
];

fn is_system_path(path: &Path) -> bool {
    // Windows drive paths arrive as one component on unix; check
    // the string form too.
    let s = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    // Canonicalized Windows paths arrive verbatim-prefixed
    // (\\\\?\\C:\\Users\\...): that is a local drive path, not
    // the UNC form the // check below refuses. The verbatim
    // UNC spelling (\\\\?\\UNC\\server\\share) stays refused.
    if s.starts_with("//?/unc/") {
        return true;
    }
    let s = s.strip_prefix("//?/").unwrap_or(&s).to_string();
    if s.starts_with("//") {
        return true; // UNC / network path: never quarantine/restore there
    }
    // Component form with Windows decoration stripped: trailing
    // dots/spaces and an ADS suffix do not change which directory
    // Windows opens ("C:\\Windows.\\..." is C:\\Windows), and a
    // rooted or drive-relative spelling ("\\Windows\\...",
    // "C:Windows\\...") names the same system tree as the
    // drive-absolute one.
    let comps: Vec<String> = s
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(|c| {
            let c = c.trim_end_matches(['.', ' ']);
            // Strip an alternate-data-stream suffix, but keep a
            // bare drive component ("c:") intact.
            match c.split_once(':') {
                Some((head, _)) if head.len() > 1 => head.to_string(),
                _ => c.to_string(),
            }
        })
        .collect();
    let drive = comps.first().is_some_and(|c| {
        c.len() == 2 && c.as_bytes()[1] == b':' && c.as_bytes()[0].is_ascii_alphabetic()
    });
    // Drive-relative "C:Windows/..." collapses to one component
    // in the split above; judge it by its first segment too.
    let drive_relative_root = {
        let b = s.as_bytes();
        if b.len() > 2 && b[1] == b':' && b[0].is_ascii_alphabetic() && b[2] != b'/' {
            s[2..].split('/').next().map(|c| {
                c.trim_end_matches(['.', ' '])
                    .split(':')
                    .next()
                    .unwrap_or_default()
                    .to_string()
            })
        } else {
            None
        }
    };
    const WINDOWS_ROOTS: &[&str] = &[
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "progra~1",
        "progra~2",
    ];
    if drive_relative_root
        .as_deref()
        .is_some_and(|root| WINDOWS_ROOTS.contains(&root))
    {
        return true;
    }
    let rooted = s.starts_with('/') || drive;
    if !rooted {
        // A relative `usr/bin/ls` under the user's folder is not
        // `/usr`; only rooted paths can be system paths.
        return false;
    }
    let body: &[String] = if drive { &comps[1..] } else { &comps[..] };
    if body
        .first()
        .is_some_and(|root| WINDOWS_ROOTS.contains(&root.as_str()))
    {
        return true;
    }
    SYSTEM_ROOTS
        .iter()
        .any(|root| body.len() >= root.len() && body[..root.len()] == **root)
}

/// Lexically absolutize and normalize `.`/`..` without touching
/// the filesystem, so `Downloads/../../usr/bin/ls` is judged by
/// where it actually points.
fn normalize_absolute(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::RootDir => out.push("/"),
            std::path::Component::Prefix(p) => out.push(p.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(os) => out.push(os),
        }
    }
    out
}

/// Refuse system paths, judging the path three ways: lexically
/// normalized (catches relative traversal and `/usr` itself),
/// canonicalized when it exists (catches symlinks into system
/// directories), and via the canonical parent + file name when
/// only the parent exists (restore destinations, dangling
/// links). Directories are refused too.
pub fn quarantine_guard(path: &Path) -> Result<(), String> {
    let normalized = normalize_absolute(path);
    // Original form too: a Windows `C:\Windows` path is
    // "relative" on unix and normalization would bury it under
    // the cwd before the drive check could see it.
    let mut candidates = vec![path.to_path_buf(), normalized.clone()];
    if let Ok(canon) = std::fs::canonicalize(path) {
        candidates.push(canon);
    } else if let (Some(parent), Some(name)) = (normalized.parent(), normalized.file_name()) {
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            candidates.push(canon_parent.join(name));
        }
    }
    if candidates.iter().any(|c| is_system_path(c)) {
        return Err(format!(
            "refusing to quarantine a system path ({}); use your package manager / system antivirus",
            display_path(&path)
        ));
    }
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if md.is_dir() {
            return Err("refusing to quarantine a directory; pick individual files".into());
        }
    }
    Ok(())
}

/// Result of [`QuarantineStore::verify_held`]: entry ids by outcome.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuarantineVerifyReport {
    /// Stored bytes still match the recorded hash and size.
    pub ok: Vec<u64>,
    /// Stored file is gone.
    pub missing: Vec<u64>,
    /// Stored file exists but its bytes (or type: symlink/non-file)
    /// no longer match what was quarantined.
    pub tampered: Vec<u64>,
    /// Model-only entries with no stored bytes to check.
    pub unverifiable: Vec<u64>,
}

impl QuarantineVerifyReport {
    /// True only when every held entry was actually checked and
    /// matched. Unverifiable entries make this false on purpose.
    pub fn is_fully_verified(&self) -> bool {
        self.missing.is_empty() && self.tampered.is_empty() && self.unverifiable.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} ok, {} missing, {} tampered, {} unverifiable",
            self.ok.len(),
            self.missing.len(),
            self.tampered.len(),
            self.unverifiable.len()
        )
    }
}

#[derive(Clone)]
pub struct QuarantineStore {
    pub entries: Vec<QuarantineEntry>,
    /// Directory held bytes must live in, when known (set by
    /// `quarantine_file` and by `PersistedState::load`).
    /// Restore/delete/verify refuse stored paths outside it, so
    /// a tampered registry cannot turn delete into an
    /// arbitrary-file-delete primitive. Not serialized: it is
    /// derived from the state directory.
    pub quarantine_dir: Option<PathBuf>,
    next_id: u64,
}

impl std::fmt::Debug for QuarantineStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantineStore")
            .field("entries", &self.entries.len())
            .field(
                "held",
                &self
                    .entries
                    .iter()
                    .filter(|e| e.state == QuarantineState::Held)
                    .count(),
            )
            .field("quarantine_dir_set", &self.quarantine_dir.is_some())
            .finish_non_exhaustive()
    }
}

/// Canonical recorded hash: exactly 64 lowercase hex digits.
/// Uppercase is refused, not normalized — the stored file name
/// and registry comparisons key off the exact string, and a
/// case variant is a different (foreign) record.
fn is_lower_hex_hash(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Does `stored` carry a name this store creates for `sha256`?
/// Current: `<hash>-<pid>-<n>.quarantined` / `<hash>.quarantined`;
/// older: `<first12>-<last8>.quarantined`. A bare prefix is not
/// enough — it would let a tampered registry name almost any
/// file.
fn stored_name_ok(sha256: &str, stored: &Path) -> bool {
    if !is_lower_hex_hash(sha256) {
        return false;
    }
    let Some(name) = stored.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Some(stem) = name.strip_suffix(".quarantined") else {
        return false;
    };
    // Current suffix is exactly -<pid>-<counter>, both
    // canonical decimals: `<hash>-anything` is a planted name
    // shape this store never creates.
    let canonical_suffix = stem.strip_prefix(sha256).is_some_and(|rest| {
        let mut parts = rest.split('-');
        matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(""), Some(pid), Some(n), None)
                if parse_u64_canonical(pid).is_some_and(|v| v > 0)
                    && parse_u64_canonical(n).is_some()
        )
    });
    stem == sha256
        || canonical_suffix
        || stem == format!("{}-{}", &sha256[..12], &sha256[sha256.len() - 8..])
}

/// Validate (creating if needed) a quarantine directory and
/// return its canonical path. Refuses: a canonical destination
/// inside a system tree (including via a symlinked ancestor),
/// any symlink ancestor component (macOS system links exempt),
/// a final component that is a symlink or not a directory, and
/// on unix a directory not owned by the effective user or
/// group/other-writable. A designated (`*quarantine*`) or
/// newly-created directory we own is tightened to `0700` and
/// verified; an arbitrary pre-existing directory (e.g. `$HOME`
/// at `0775`) is refused, never chmodded as a side effect.
fn validate_quarantine_dir(dir: &Path) -> Result<PathBuf, String> {
    let normalized = normalize_absolute(dir);
    if is_system_path(&normalized) {
        return Err("refusing to use a system directory as quarantine".into());
    }
    // Canonical destination: resolve the nearest existing
    // ancestor and re-attach the missing tail, so a symlink
    // into a system tree is judged by where bytes would land.
    {
        let mut existing = normalized.clone();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        while std::fs::symlink_metadata(&existing).is_err() {
            match existing.file_name() {
                Some(name) => {
                    tail.push(name.to_os_string());
                    existing.pop();
                }
                None => break,
            }
        }
        if let Ok(canon) = std::fs::canonicalize(&existing) {
            let mut dest = canon;
            for part in tail.iter().rev() {
                dest.push(part);
            }
            if is_system_path(&dest) {
                return Err(
                    "refusing to use a system directory as quarantine (canonical destination is a system tree)"
                        .into(),
                );
            }
        }
    }
    // Ancestor symlink check over existing components, then
    // create missing components one at a time (never
    // create_dir_all through a link planted mid-walk; each
    // created/existing component is re-checked).
    let dir_existed = std::fs::symlink_metadata(&normalized).is_ok();
    for prefix in path_prefixes(&normalized) {
        match std::fs::symlink_metadata(&prefix) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    if is_exempt_system_link(&prefix) {
                        continue;
                    }
                    return Err(format!(
                        "quarantine directory ancestor {} is a symlink; refusing to store held files through it",
                        display_path(&prefix)
                    ));
                }
                if !md.is_dir() {
                    return Err(format!(
                        "quarantine directory component {} is not a directory",
                        display_path(&prefix)
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&prefix) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let md = std::fs::symlink_metadata(&prefix).map_err(|e| {
                            format!("quarantine dir {}: {e}", display_path(&prefix))
                        })?;
                        if md.file_type().is_symlink() || !md.is_dir() {
                            return Err(format!(
                                "quarantine directory component {} is not a real directory",
                                display_path(&prefix)
                            ));
                        }
                    }
                    Err(e) => {
                        return Err(format!(
                            "cannot create quarantine directory {}: {e}",
                            display_path(&prefix)
                        ));
                    }
                }
            }
            Err(e) => {
                return Err(format!(
                    "cannot stat quarantine directory {}: {e}",
                    display_path(&prefix)
                ));
            }
        }
    }
    let md = std::fs::symlink_metadata(&normalized)
        .map_err(|e| format!("quarantine dir {}: {e}", display_path(&normalized)))?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(format!(
            "quarantine directory {} is not a real directory; refusing to store held files through it",
            display_path(&normalized)
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if md.uid() != effective_uid() {
            return Err(format!(
                "quarantine directory {} is owned by uid {}, not the effective user; refusing to store held files there",
                display_path(&normalized),
                md.uid()
            ));
        }
        if md.permissions().mode() & 0o022 != 0 {
            let designated = normalized
                .file_name()
                .map(|n| n.to_string_lossy().contains("quarantine"))
                .unwrap_or(false);
            if dir_existed && !designated {
                return Err(format!(
                    "quarantine directory {} is group/other-writable; refusing to store held files there (and refusing to chmod a directory that is not a designated quarantine)",
                    display_path(&normalized)
                ));
            }
            std::fs::set_permissions(&normalized, std::fs::Permissions::from_mode(0o700)).map_err(
                |e| {
                    format!(
                        "cannot make quarantine directory {} private: {e}",
                        display_path(&normalized)
                    )
                },
            )?;
            let mode = std::fs::symlink_metadata(&normalized)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o777);
            if mode & 0o022 != 0 {
                return Err(format!(
                    "quarantine directory {} is still group/other-writable (mode {mode:o}) after tightening; refusing to store held files there",
                    display_path(&normalized)
                ));
            }
        }
    }
    // Canonical form for stored paths, so registry validation
    // compares like with like. Fall back to the normalized
    // path if canonicalization somehow fails after creation.
    Ok(std::fs::canonicalize(&normalized).unwrap_or(normalized))
}

impl Default for QuarantineStore {
    fn default() -> Self {
        // Not derived: a derived default zeroes `next_id`, so
        // the first recorded entry would mint id 0 -- the
        // failure sentinel `record` returns -- and serialize a
        // registry `parse` itself refuses.
        Self::new()
    }
}

impl QuarantineStore {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            quarantine_dir: None,
            next_id: 1,
        }
    }
    /// Index of the unique entry with `id`. Public fields let
    /// a caller push duplicate ids; restore/delete must refuse
    /// the ambiguity instead of acting on the first match the
    /// user may not have confirmed.
    fn entry_index(&self, id: u64) -> Result<usize, String> {
        let mut found: Option<usize> = None;
        for (i, e) in self.entries.iter().enumerate() {
            if e.id == id {
                if found.is_some() {
                    return Err(format!(
                        "quarantine entry id {id} is duplicated; refusing to act on an ambiguous entry"
                    ));
                }
                found = Some(i);
            }
        }
        found.ok_or_else(|| format!("no quarantine entry {id}"))
    }

    /// Refuse a registry that cannot round-trip exactly:
    /// duplicate ids, or non-UTF-8 paths a lossy serialization
    /// would silently rename into a different file.
    pub(crate) fn validate_serializable(&self) -> Result<(), String> {
        if self.entries.len() > 100_000 {
            return Err("quarantine registry exceeds the entry cap".into());
        }
        let mut seen = std::collections::HashSet::new();
        for e in &self.entries {
            // 0 is the record-failure sentinel and MAX has no
            // successor id; `parse` refuses both, so a publicly
            // pushed entry carrying either must not serialize
            // into a registry that cannot be read back.
            if e.id == 0 || e.id == u64::MAX {
                return Err(format!("quarantine entry id {} is not allocatable", e.id));
            }
            if !seen.insert(e.id) {
                return Err(format!("quarantine entry id {} is duplicated", e.id));
            }
            if e.original_path.to_str().is_none()
                || e.stored_path.as_ref().is_some_and(|p| p.to_str().is_none())
            {
                return Err(format!(
                    "quarantine entry {} has a non-UTF-8 path the registry cannot record exactly",
                    e.id
                ));
            }
            // Field caps and writer-canonical reason, checked
            // before serialize() builds the string: a publicly
            // mutated entry must not mint an oversized registry
            // or persist a secret-shaped reason the writer
            // would have redacted.
            let path_len = e.original_path.as_os_str().len()
                + e.stored_path
                    .as_ref()
                    .map(|p| p.as_os_str().len())
                    .unwrap_or(0);
            if path_len > 16 * 1024
                || e.sha256.len() > 64
                || e.reason != sanitize_display(&e.reason, 512)
                || e.reason != redact_secrets(&e.reason)
            {
                return Err(format!(
                    "quarantine entry {} has an oversized or non-writer-canonical field",
                    e.id
                ));
            }
        }
        Ok(())
    }

    pub fn held(&self) -> Vec<&QuarantineEntry> {
        self.entries
            .iter()
            .filter(|e| e.state == QuarantineState::Held)
            .collect()
    }
    fn push_entry(
        &mut self,
        hash: &FileHash,
        stored_path: Option<PathBuf>,
        reason: impl Into<String>,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.entries.push(QuarantineEntry {
            id,
            original_path: hash.path.clone(),
            stored_path,
            sha256: hash.sha256.clone(),
            size: hash.size,
            reason: sanitize_display(&redact_secrets(&sanitize_display(&reason.into(), 512)), 512),
            quarantined_unix: now_unix(),
            state: QuarantineState::Held,
        });
        id
    }
    /// Record a held file (model). Deduplicates a still-held
    /// entry with the same path+hash+stored path instead of
    /// stacking copies; a dedupe hit whose stored path differs
    /// is refused (`0`), because returning the existing id
    /// would claim the caller's bytes are the held ones.
    /// Malformed records return `0` and record nothing:
    /// non-lowercase-hex or wrong-length hash, relative or
    /// non-UTF-8 original path (serialization is UTF-8 text; a
    /// lossy round-trip would rename the file restore acts
    /// on), size past the hash cap (such an entry could never
    /// be verified or restored), or a stored path that is not
    /// quarantine-named for this hash / not inside the known
    /// quarantine directory.
    pub fn record(
        &mut self,
        hash: &FileHash,
        stored_path: Option<PathBuf>,
        reason: impl Into<String>,
    ) -> u64 {
        if !is_lower_hex_hash(&hash.sha256)
            || hash.size > MAX_HASH_FILE_BYTES
            || !hash.path.is_absolute()
            || hash.path.to_str().is_none()
            || self.entries.len() >= 100_000
            || self.next_id == u64::MAX
        {
            return 0;
        }
        if let Some(stored) = &stored_path {
            if stored.to_str().is_none()
                || !stored.is_absolute()
                || !stored_name_ok(&hash.sha256, stored)
            {
                return 0;
            }
            if let Some(dir) = &self.quarantine_dir {
                // Canonical equality only: lexical equality
                // through a swapped-in symlink parent would act
                // in the symlink target.
                let parent_ok = stored.parent().is_some_and(|parent| {
                    std::fs::canonicalize(parent)
                        .ok()
                        .zip(std::fs::canonicalize(dir).ok())
                        .is_some_and(|(a, b)| a == b)
                });
                if !parent_ok {
                    return 0;
                }
            }
        }
        let reason = sanitize_display(&reason.into(), 512);
        if let Some(e) = self.entries.iter().find(|e| {
            e.state == QuarantineState::Held
                && e.original_path == hash.path
                && e.sha256 == hash.sha256
        }) {
            return if e.stored_path == stored_path && e.size == hash.size {
                e.id
            } else {
                0
            };
        }
        self.push_entry(hash, stored_path, reason)
    }

    /// A stored path is trustworthy only if it looks like one
    /// this store created: absolute, inside the known quarantine
    /// directory when one is known, and named
    /// `<hash…>.quarantined` for the entry's recorded hash (full
    /// hash in current names, short-hash prefix in older ones).
    /// Anything else is a tampered/foreign registry entry and
    /// must not be restored, deleted, or vouched for.
    fn validate_stored_path(&self, e: &QuarantineEntry, stored: &Path) -> Result<(), String> {
        if !is_lower_hex_hash(&e.sha256) {
            return Err(format!(
                "quarantine entry {} has a malformed recorded hash; refusing to touch it",
                e.id
            ));
        }
        if stored.to_str().is_none() || !stored.is_absolute() || !stored_name_ok(&e.sha256, stored)
        {
            return Err(format!(
                "quarantine entry {} has an untrusted stored path ({}); refusing to touch it",
                e.id,
                display_path(&stored)
            ));
        }
        // Without a known quarantine directory there is no basis
        // to trust a stored path at all: a tampered registry
        // could otherwise name any <hash>.quarantined file on
        // disk for restore/delete.
        if self.quarantine_dir.is_none() {
            return Err(format!(
                "quarantine entry {} has no known quarantine directory; refusing to touch its stored path",
                e.id
            ));
        }
        if let Some(dir) = &self.quarantine_dir {
            // Canonical equality only, and the quarantine dir
            // itself must still be a real owned private dir at
            // touch time (not a symlink swapped in after load).
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let dir_ok = std::fs::symlink_metadata(dir).is_ok_and(|m| {
                    !m.file_type().is_symlink()
                        && m.is_dir()
                        && m.uid() == effective_uid()
                        && m.permissions().mode() & 0o002 == 0
                });
                if !dir_ok {
                    return Err(format!(
                        "quarantine directory {} is not a real owned private directory; refusing to touch entry {}",
                        display_path(&dir),
                        e.id
                    ));
                }
            }
            let parent_ok = stored.parent().is_some_and(|parent| {
                std::fs::canonicalize(parent)
                    .ok()
                    .zip(std::fs::canonicalize(dir).ok())
                    .is_some_and(|(a, b)| a == b)
            });
            if !parent_ok {
                return Err(format!(
                    "quarantine entry {} stored path {} is outside the quarantine directory {}; refusing to touch it",
                    e.id,
                    display_path(&stored),
                    display_path(&dir)
                ));
            }
        }
        Ok(())
    }

    /// Actually move a file into `dir` under a unique hash name,
    /// strip execute bits (unix), and record it. Symlinks and
    /// non-regular files are refused (quarantining through a
    /// link would move/chmod its target). The stored name is
    /// reserved with `create_new`, so an existing quarantined
    /// file is never overwritten on a name collision.
    /// Cross-device safe via copy+remove fallback; the original
    /// is only removed after the copy's hash is verified.
    ///
    /// Bounds and identity, all fail-closed: hashing/copying is
    /// capped at [`MAX_HASH_FILE_BYTES`] (a file past the cap
    /// could never be verified or restored later); the source
    /// is opened `O_NONBLOCK|O_NOFOLLOW` and fstat-checked; the
    /// quarantine directory's canonical destination must not be
    /// a system tree, no ancestor may be a symlink, and the
    /// directory itself must be owned by the effective user and
    /// not group/other-writable (tightened+verified when it is
    /// ours to tighten, refused otherwise); after a rename the
    /// stored inode must be the hashed source inode, with
    /// rollback attempted on mismatch. Non-UTF-8 source or
    /// directory paths are refused up front because the
    /// registry is UTF-8 text and a lossy round-trip would
    /// rename the file restore acts on.
    pub fn quarantine_file(
        &mut self,
        path: &Path,
        dir: &Path,
        reason: &str,
    ) -> Result<u64, String> {
        use std::io::{Read, Seek, SeekFrom, Write};
        if path.to_str().is_none() || dir.to_str().is_none() {
            return Err(
                "refusing to quarantine a non-UTF-8 path; the quarantine registry cannot record it exactly"
                    .into(),
            );
        }
        quarantine_guard(path)?;
        if self.entries.len() >= 100_000 || self.next_id == u64::MAX {
            return Err("quarantine registry is full; refusing to move the file".into());
        }
        let md = std::fs::symlink_metadata(path)
            .map_err(|e| format!("cannot stat {}: {e}", display_path(&path)))?;
        if md.file_type().is_symlink() {
            return Err(format!(
                "refusing to quarantine a symlink ({}); quarantine the target file directly if that is what you mean",
                display_path(&path)
            ));
        }
        if !md.is_file() {
            return Err(format!(
                "refusing to quarantine {}: not a regular file",
                display_path(&path)
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if md.nlink() != 1 {
                return Err(format!(
                    "refusing to quarantine {}: it has {} hard links, so moving one name would leave the same bytes reachable under the others",
                    display_path(&path),
                    md.nlink()
                ));
            }
        }
        // Record the canonical absolute original path: a
        // relative path would restore into whatever cwd a later
        // process happens to have.
        let canonical_path = std::fs::canonicalize(path)
            .map_err(|e| format!("cannot resolve {}: {e}", display_path(&path)))?;
        let path = canonical_path.as_path();
        if md.len() > MAX_HASH_FILE_BYTES {
            return Err(format!(
                "{} is {} bytes, larger than the {} MiB quarantine limit; refusing to move a file that could never be verified or restored",
                display_path(&path),
                md.len(),
                MAX_HASH_FILE_BYTES / (1024 * 1024)
            ));
        }
        // Hash through an open handle so the bytes hashed are
        // the bytes later copied on the cross-device path.
        // O_NOFOLLOW closes the swap-to-symlink race between the
        // stat above and this open; O_NONBLOCK means a FIFO
        // swapped in cannot block the open.
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(0o400_000 | 0o4000); // O_NOFOLLOW | O_NONBLOCK
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
        }
        let mut source = opts
            .open(path)
            .map_err(|e| format!("cannot open {}: {e}", display_path(&path)))?;
        // fstat the opened handle: this inode is what will be
        // hashed, copied, and identity-checked after the move.
        let opened = source
            .metadata()
            .map_err(|e| format!("cannot inspect opened {}: {e}", display_path(&path)))?;
        if !opened.is_file() {
            return Err(format!(
                "refusing to quarantine {}: not a regular file",
                display_path(&path)
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if opened.nlink() != 1 {
                return Err(format!(
                    "refusing to quarantine {}: the opened file has {} hard links, so moving one name would leave the same bytes reachable under the others",
                    display_path(&path),
                    opened.nlink()
                ));
            }
        }
        if opened.len() > MAX_HASH_FILE_BYTES {
            return Err(format!(
                "{} grew past the {} MiB quarantine limit; refusing to move it",
                display_path(&path),
                MAX_HASH_FILE_BYTES / (1024 * 1024)
            ));
        }
        #[cfg(unix)]
        let source_id = {
            use std::os::unix::fs::MetadataExt;
            (opened.dev(), opened.ino())
        };
        let mut hasher = foundation::crypto::Sha256::new();
        let mut size = 0u64;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = source
                .read(&mut buf)
                .map_err(|e| format!("read {}: {e}", display_path(&path)))?;
            if n == 0 {
                break;
            }
            size = size.saturating_add(n as u64);
            if size > MAX_HASH_FILE_BYTES {
                return Err(format!(
                    "{} grew past the {} MiB quarantine limit while hashing; nothing moved",
                    display_path(&path),
                    MAX_HASH_FILE_BYTES / (1024 * 1024)
                ));
            }
            hasher.update(&buf[..n]);
        }
        let hash = FileHash {
            path: path.to_path_buf(),
            size,
            sha256: hex(&hasher.finalize()),
        };

        // Validate (and if needed create) the quarantine
        // directory before reserving a name inside it.
        let dir_abs = validate_quarantine_dir(dir)?;
        // Rebinding the store to a second directory strands
        // held entries from the first (stored-path validation
        // is against the one recorded directory): refuse while
        // anything is held elsewhere.
        if let Some(existing) = &self.quarantine_dir {
            if *existing != dir_abs
                && self
                    .entries
                    .iter()
                    .any(|e| e.state == QuarantineState::Held)
            {
                return Err(
                    "refusing to quarantine into a different directory while entries are held in the current one; restore or delete them first"
                        .into(),
                );
            }
        }

        // Reserve a unique stored name with create_new: a
        // collision (same content quarantined twice, or a
        // planted file) gets a fresh name, never an overwrite.
        let mut reserved: Option<(PathBuf, std::fs::File)> = None;
        for _ in 0..16 {
            let n = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let name = format!("{}-{}-{}.quarantined", hash.sha256, std::process::id(), n);
            let stored = dir_abs.join(name);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&stored) {
                Ok(file) => {
                    reserved = Some((stored, file));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("cannot create quarantine file: {e}")),
            }
        }
        let (stored, mut stored_file) =
            reserved.ok_or("cannot allocate a unique quarantine file name")?;

        #[cfg(unix)]
        let path_is_source = |path: &Path| -> bool {
            use std::os::unix::fs::MetadataExt;
            std::fs::symlink_metadata(path)
                .map(|m| !m.file_type().is_symlink() && (m.dev(), m.ino()) == source_id)
                .unwrap_or(false)
        };
        #[cfg(unix)]
        if !path_is_source(path) {
            drop(stored_file);
            let _ = std::fs::remove_file(&stored);
            return Err(format!(
                "{} changed during quarantine; nothing moved",
                display_path(&path)
            ));
        }
        // Same-device: rename over our own reserved placeholder.
        // Cross-device (or any rename failure): stream-copy from
        // the hashed handle into the reserved file, verifying
        // the copy hash before removing the original.
        if std::fs::rename(path, &stored).is_err() {
            let copy_result = (|| -> Result<(), String> {
                source
                    .seek(SeekFrom::Start(0))
                    .map_err(|e| format!("rewind {}: {e}", display_path(&path)))?;
                let mut copy_hasher = foundation::crypto::Sha256::new();
                let mut copied = 0u64;
                loop {
                    let n = source
                        .read(&mut buf)
                        .map_err(|e| format!("read {}: {e}", display_path(&path)))?;
                    if n == 0 {
                        break;
                    }
                    copied = copied.saturating_add(n as u64);
                    // Copy cap: never write more than was hashed
                    // (and never past the hash cap) even if the
                    // source grew after hashing.
                    if copied > hash.size || copied > MAX_HASH_FILE_BYTES {
                        return Err(
                            "quarantine copy exceeded the hashed size; original kept".into()
                        );
                    }
                    copy_hasher.update(&buf[..n]);
                    stored_file
                        .write_all(&buf[..n])
                        .map_err(|e| format!("copy to quarantine: {e}"))?;
                }
                stored_file
                    .sync_all()
                    .map_err(|e| format!("sync quarantine copy: {e}"))?;
                if hex(&copy_hasher.finalize()) != hash.sha256 || copied != hash.size {
                    return Err("quarantine copy failed hash verification; original kept".into());
                }
                Ok(())
            })();
            if let Err(e) = copy_result {
                drop(stored_file);
                let _ = std::fs::remove_file(&stored);
                return Err(e);
            }
            #[cfg(unix)]
            if !path_is_source(path) {
                drop(stored_file);
                let _ = std::fs::remove_file(&stored);
                return Err(format!(
                    "{} changed during quarantine copy; original kept",
                    display_path(&path)
                ));
            }
            drop(source);
            if let Err(e) = std::fs::remove_file(path) {
                // Copy is verified and held; report that the
                // original could not be removed rather than
                // pretending the quarantine is clean.
                self.quarantine_dir = Some(dir_abs);
                let id = self.push_entry(&hash, Some(stored), reason);
                return Err(format!(
                    "quarantined as entry {id} but could not remove the original {}: {e}",
                    display_path(&path)
                ));
            }
        } else {
            // Renamed: the stored path must now name the exact
            // inode that was hashed. A mismatch means the path
            // was swapped under us and a different file was
            // moved — roll it back to the original name if that
            // name is still free, and refuse either way.
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let stored_id = std::fs::symlink_metadata(&stored)
                    .ok()
                    .filter(|m| m.is_file() && !m.file_type().is_symlink())
                    .map(|m| (m.dev(), m.ino()));
                if stored_id != Some(source_id) {
                    drop(stored_file);
                    let rollback = if std::fs::symlink_metadata(path).is_err() {
                        std::fs::rename(&stored, path).is_ok()
                    } else {
                        false
                    };
                    return Err(if rollback {
                        format!(
                            "{} changed during quarantine; the moved file was rolled back and nothing is held",
                            display_path(&path)
                        )
                    } else {
                        format!(
                            "{} changed during quarantine and rollback was not possible; a different file is held at {} and no entry was recorded — investigate before deleting anything",
                            display_path(&path),
                            display_path(&stored)
                        )
                    });
                }
            }
            // Tighten permissions via a no-follow handle and
            // verify: a held file that stays executable or
            // group/other-readable is not quarantined in any
            // meaningful sense, so failure rolls the move back.
            let tighten = (|| -> Result<(), String> {
                let mut opts = std::fs::OpenOptions::new();
                opts.read(true);
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.custom_flags(0o400_000 | 0o4000);
                }
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.custom_flags(0x0100 | 0x0004);
                }
                let f = opts
                    .open(&stored)
                    .map_err(|e| format!("cannot reopen quarantined file: {e}"))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    let m = f
                        .metadata()
                        .map_err(|e| format!("cannot inspect quarantined file: {e}"))?;
                    if !m.is_file() || (m.dev(), m.ino()) != source_id {
                        return Err("quarantined file changed identity during move".into());
                    }
                    f.set_permissions(std::fs::Permissions::from_mode(0o600))
                        .map_err(|e| format!("cannot tighten quarantined file: {e}"))?;
                    let mode = f
                        .metadata()
                        .map(|m| m.permissions().mode() & 0o777)
                        .unwrap_or(0o777);
                    if mode & 0o077 != 0 {
                        return Err(format!(
                            "quarantined file is still mode {mode:o} after tightening"
                        ));
                    }
                }
                f.sync_all()
                    .map_err(|e| format!("sync quarantined file: {e}"))?;
                Ok(())
            })();
            if let Err(e) = tighten {
                drop(stored_file);
                let rollback = if std::fs::symlink_metadata(path).is_err() {
                    std::fs::rename(&stored, path).is_ok()
                } else {
                    false
                };
                return Err(if rollback {
                    format!(
                        "{e}; the file was rolled back to {} and nothing is held",
                        display_path(&path)
                    )
                } else {
                    format!(
                        "{e}; rollback was not possible and the file is held at {} with no entry recorded — investigate before deleting anything",
                        display_path(&stored)
                    )
                });
            }
        }
        drop(stored_file);
        self.quarantine_dir = Some(dir_abs);
        // Bypass record()'s dedupe: this physical copy needs its
        // own entry even if identical content is already held.
        let id = self.push_entry(&hash, Some(stored.clone()), reason);
        // Durability of the move itself: if the directory sync
        // fails the entry exists and the bytes are held, but a
        // crash could resurrect the original name — say so
        // instead of reporting a clean quarantine.
        if let Err(e) = sync_parent_dir(&stored).and_then(|()| sync_parent_dir(path)) {
            return Err(format!(
                "quarantined as entry {id} but directory sync failed ({e}); the file is held, though a crash could resurrect the original path"
            ));
        }
        Ok(id)
    }

    pub fn restore(&mut self, id: u64) -> Result<(), String> {
        use std::io::{Read, Write};
        let idx = self.entry_index(id)?;
        if self.entries[idx].state != QuarantineState::Held {
            return Err(format!(
                "entry {id} is {}, not held",
                self.entries[idx].state.label()
            ));
        }
        if let Some(stored) = self.entries[idx].stored_path.clone() {
            self.validate_stored_path(&self.entries[idx], &stored)?;
            // Never restore bytes that no longer match the hash
            // recorded at quarantine time: a tampered or rotted
            // quarantine file must stay held and be reported, not
            // silently put back where the user will run/open it.
            match std::fs::symlink_metadata(&stored) {
                Ok(md) if md.file_type().is_symlink() || !md.is_file() => {
                    return Err(format!(
                        "quarantined file {} is not a regular file; refusing to restore",
                        display_path(&stored)
                    ));
                }
                Ok(_) => {}
                Err(err) => {
                    return Err(format!(
                        "quarantined file {} is missing ({err}); entry stays held",
                        display_path(&stored)
                    ));
                }
            }
            let check = hash_file(&stored)?;
            if check.sha256 != self.entries[idx].sha256 || check.size != self.entries[idx].size {
                return Err(format!(
                    "quarantined file {} no longer matches its recorded hash (recorded {}, now {}); refusing to restore, entry stays held",
                    display_path(&stored),
                    short_hash(&self.entries[idx].sha256),
                    short_hash(&check.sha256)
                ));
            }
            let original = self.entries[idx].original_path.clone();
            if original.to_str().is_none() {
                return Err(
                    "quarantine entry original path is not UTF-8; refusing to restore to a lossy-renamed destination"
                        .into(),
                );
            }
            // A tampered registry must not restore into a system
            // directory, and an existing destination — including
            // a dangling symlink, which `exists()` misses — is
            // never overwritten.
            quarantine_guard(&original)?;
            if std::fs::symlink_metadata(&original).is_ok() {
                return Err(format!(
                    "{} already exists; not overwriting it",
                    display_path(&original)
                ));
            }
            // Parent chain: refuse any existing symlink
            // component (even with missing components below it)
            // and create missing components one at a time —
            // never create_dir_all through a link, which would
            // restore held bytes into wherever the link points.
            if let Some(parent) = original.parent() {
                if !parent.as_os_str().is_empty() {
                    let normalized_parent = normalize_absolute(parent);
                    for prefix in path_prefixes(&normalized_parent) {
                        match std::fs::symlink_metadata(&prefix) {
                            Ok(md) => {
                                if md.file_type().is_symlink() {
                                    if is_exempt_system_link(&prefix) {
                                        continue;
                                    }
                                    return Err(format!(
                                        "restore destination parent {} is a symlink; refusing to restore through it",
                                        display_path(&prefix)
                                    ));
                                }
                                if !md.is_dir() {
                                    return Err(format!(
                                        "restore destination parent {} is not a directory",
                                        display_path(&prefix)
                                    ));
                                }
                                // A group/other-writable non-sticky
                                // or other-owned parent lets another
                                // user rename/unlink/plant at the
                                // restored name after creation.
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                                    let mode = md.permissions().mode();
                                    if !trusted_owner(md.uid(), effective_uid())
                                        || (mode & 0o002 != 0 && mode & 0o1000 == 0)
                                    {
                                        return Err(format!(
                                            "restore destination parent {} is writable or owned by another user without sticky protection; refusing to restore into it",
                                            display_path(&prefix)
                                        ));
                                    }
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                let mut builder = std::fs::DirBuilder::new();
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::DirBuilderExt;
                                    builder.mode(0o700);
                                }
                                match builder.create(&prefix) {
                                    Ok(()) => {}
                                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                                        let md =
                                            std::fs::symlink_metadata(&prefix).map_err(|e| {
                                                format!(
                                                    "cannot stat {}: {e}",
                                                    display_path(&prefix)
                                                )
                                            })?;
                                        if md.file_type().is_symlink() || !md.is_dir() {
                                            return Err(format!(
                                                "restore destination parent {} is not a real directory",
                                                display_path(&prefix)
                                            ));
                                        }
                                    }
                                    Err(e) => {
                                        return Err(format!(
                                            "cannot create {}: {e}",
                                            display_path(&prefix)
                                        ));
                                    }
                                }
                            }
                            Err(e) => {
                                return Err(format!("cannot stat {}: {e}", display_path(&prefix)));
                            }
                        }
                    }
                }
            }
            // Re-check after creating parents (a parent symlink
            // into a system dir is judged canonically now).
            quarantine_guard(&original)?;
            // Copy from a no-follow handle, never hard-link by
            // path: a stored-path swap between the hash check
            // above and a path-based link would restore (and
            // then delete) a different file than the one whose
            // hash was verified. The copy re-hashes as it goes,
            // so the restored bytes are the verified bytes, and
            // the stored path is only removed if it still names
            // the inode we copied from.
            {
                if std::fs::symlink_metadata(&original).is_ok() {
                    return Err(format!(
                        "{} already exists; not overwriting it",
                        display_path(&original)
                    ));
                }
                let mut src_opts = std::fs::OpenOptions::new();
                src_opts.read(true);
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    src_opts.custom_flags(0o400_000 | 0o4000); // O_NOFOLLOW | O_NONBLOCK
                }
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    src_opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
                }
                let mut src = src_opts
                    .open(&stored)
                    .map_err(|err| format!("restore open: {err}"))?;
                // fstat the handle that will be copied from,
                // hard-link count included: a swap between the
                // pre-open stat and this open must not smuggle
                // a multiply-linked inode past the refusal.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if src.metadata().map(|m| m.nlink()).unwrap_or(0) != 1 {
                        return Err(format!(
                            "quarantined file {} is hard-linked; refusing to restore",
                            display_path(&stored)
                        ));
                    }
                }
                match src.metadata() {
                    Ok(m) if m.is_file() && m.len() == self.entries[idx].size => {}
                    Ok(m) if m.is_file() => {
                        return Err(format!(
                            "quarantined file {} is {} bytes, not the recorded {}; refusing to restore",
                            display_path(&stored),
                            m.len(),
                            self.entries[idx].size
                        ));
                    }
                    _ => {
                        return Err(format!(
                            "quarantined file {} is not a regular file; refusing to restore",
                            display_path(&stored)
                        ));
                    }
                }
                #[cfg(unix)]
                let src_id = {
                    use std::os::unix::fs::MetadataExt;
                    src.metadata().map(|m| (m.dev(), m.ino())).ok()
                };
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut dst = opts
                    .open(&original)
                    .map_err(|err| format!("restore create: {err}"))?;
                let copy_result = (|| -> Result<(), String> {
                    let mut hasher = foundation::crypto::Sha256::new();
                    let mut copied = 0u64;
                    let mut buf = [0u8; 64 * 1024];
                    loop {
                        let n = src
                            .read(&mut buf)
                            .map_err(|err| format!("restore read: {err}"))?;
                        if n == 0 {
                            break;
                        }
                        // Copy cap is the recorded size: a
                        // stored file that grows mid-copy must
                        // fail, not stream unbounded bytes into
                        // the restored destination.
                        if copied.saturating_add(n as u64) > self.entries[idx].size {
                            return Err(
                                "quarantined file grew past its recorded size during restore; entry stays held"
                                    .into(),
                            );
                        }
                        hasher.update(&buf[..n]);
                        copied = copied.saturating_add(n as u64);
                        dst.write_all(&buf[..n])
                            .map_err(|err| format!("restore copy: {err}"))?;
                    }
                    dst.sync_all()
                        .map_err(|err| format!("restore sync: {err}"))?;
                    if hex(&hasher.finalize()) != self.entries[idx].sha256
                        || copied != self.entries[idx].size
                    {
                        return Err(
                            "restored copy failed hash verification; entry stays held".into()
                        );
                    }
                    Ok(())
                })();
                if let Err(e) = copy_result {
                    drop(dst);
                    drop(src);
                    // Only the file we just created is removed.
                    let _ = std::fs::remove_file(&original);
                    return Err(e);
                }
                drop(dst);
                drop(src);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let still_ours = match (src_id, std::fs::symlink_metadata(&stored)) {
                        (Some(id), Ok(m)) => {
                            !m.file_type().is_symlink() && (m.dev(), m.ino()) == id
                        }
                        _ => false,
                    };
                    if !still_ours {
                        return Err(format!(
                            "restored verified bytes to {}, but {} changed during restore; not deleting it, entry stays held",
                            display_path(&original),
                            display_path(&stored)
                        ));
                    }
                }
                // Durable order: restored name synced before
                // held bytes are removed, then quarantine dir
                // synced; a sync failure is reported, not
                // silently marked Restored.
                sync_parent_dir(&original).map_err(|e| {
                    format!("restored verified bytes but could not sync destination directory: {e}; entry stays held")
                })?;
                std::fs::remove_file(&stored).map_err(|err| format!("restore cleanup: {err}"))?;
                // Past this point the restore has physically
                // happened: record it in memory even if the
                // directory sync fails, so the entry does not
                // stay Held pointing at removed bytes.
                self.entries[idx].stored_path = None;
                self.entries[idx].state = QuarantineState::Restored;
                sync_parent_dir(&stored).map_err(|e| {
                    format!("restored verified bytes and marked the entry Restored, but could not sync quarantine directory: {e}; save state so the registry matches")
                })?;
            }
        } else {
            return Err(format!(
                "entry {id} holds no stored bytes in this store; cannot claim a physical restore"
            ));
        }
        self.entries[idx].stored_path = None;
        self.entries[idx].state = QuarantineState::Restored;
        Ok(())
    }

    pub fn delete(&mut self, id: u64) -> Result<(), String> {
        use std::io::Read;
        let idx = self.entry_index(id)?;
        if self.entries[idx].state != QuarantineState::Held {
            return Err(format!(
                "entry {id} is {}, not held",
                self.entries[idx].state.label()
            ));
        }
        if let Some(stored) = self.entries[idx].stored_path.clone() {
            // A tampered registry entry pointing outside the
            // quarantine directory (or at a non-quarantine name)
            // is refused, not deleted: delete must never become
            // an arbitrary-file-delete primitive.
            self.validate_stored_path(&self.entries[idx], &stored)?;
            // Verify the stored bytes still match the recorded
            // hash before deleting: if they do not, this is no
            // longer (only) the file that was quarantined, and
            // deleting it would destroy evidence of tampering.
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(0o400_000 | 0o4000); // O_NOFOLLOW | O_NONBLOCK
            }
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
            }
            let mut file = match opts.open(&stored) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(format!(
                        "quarantined file {} is missing; entry stays held for investigation",
                        display_path(&stored)
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "delete: cannot open {}: {e}",
                        display_path(&stored)
                    ))
                }
            };
            let opened = file
                .metadata()
                .map_err(|e| format!("delete: cannot inspect {}: {e}", display_path(&stored)))?;
            if !opened.is_file() {
                return Err(format!(
                    "quarantined file {} is not a regular file; refusing to delete through it",
                    display_path(&stored)
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if opened.nlink() != 1 {
                    return Err(format!(
                        "quarantined file {} is hard-linked; refusing to delete one name of shared bytes",
                        display_path(&stored)
                    ));
                }
            }
            #[cfg(unix)]
            let opened_id = {
                use std::os::unix::fs::MetadataExt;
                (opened.dev(), opened.ino())
            };
            if opened.len() != self.entries[idx].size || opened.len() > MAX_HASH_FILE_BYTES {
                return Err(format!(
                    "quarantined file {} no longer matches its recorded size; refusing to delete, entry stays held",
                    display_path(&stored)
                ));
            }
            let mut hasher = foundation::crypto::Sha256::new();
            let mut seen = 0u64;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file
                    .read(&mut buf)
                    .map_err(|e| format!("delete: read {}: {e}", display_path(&stored)))?;
                if n == 0 {
                    break;
                }
                seen = seen.saturating_add(n as u64);
                if seen > self.entries[idx].size {
                    return Err(format!(
                        "quarantined file {} grew past its recorded size; refusing to delete, entry stays held",
                        display_path(&stored)
                    ));
                }
                hasher.update(&buf[..n]);
            }
            if hex(&hasher.finalize()) != self.entries[idx].sha256 || seen != self.entries[idx].size
            {
                return Err(format!(
                    "quarantined file {} no longer matches its recorded hash; refusing to delete, entry stays held for investigation",
                    display_path(&stored)
                ));
            }
            drop(file);
            // The path must still name the inode just verified.
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let still = std::fs::symlink_metadata(&stored)
                    .map(|m| !m.file_type().is_symlink() && (m.dev(), m.ino()) == opened_id)
                    .unwrap_or(false);
                if !still {
                    return Err(format!(
                        "quarantined file {} changed during delete verification; not deleting it, entry stays held",
                        display_path(&stored)
                    ));
                }
            }
            std::fs::remove_file(&stored).map_err(|err| format!("delete: {err}"))?;
            self.entries[idx].stored_path = None;
            self.entries[idx].state = QuarantineState::Deleted;
            sync_parent_dir(&stored).map_err(|e| {
                format!("deleted held bytes and marked the entry Deleted, but could not sync quarantine directory: {e}; save state so the registry matches")
            })?;
        } else {
            return Err(format!(
                "entry {id} holds no stored bytes in this store; cannot claim a physical delete"
            ));
        }
        self.entries[idx].stored_path = None;
        self.entries[idx].state = QuarantineState::Deleted;
        Ok(())
    }

    /// Re-hash every held file and compare with the hash recorded
    /// at quarantine time. Model-only entries (no stored bytes)
    /// are reported `unverifiable`, never counted as ok: nobody
    /// can vouch for bytes this store does not hold. Entries
    /// whose stored path fails validation count as tampered.
    pub fn verify_held(&self) -> QuarantineVerifyReport {
        let mut report = QuarantineVerifyReport::default();
        // Duplicate ids (public-field smuggling) are tampering:
        // no entry sharing an id can be vouched for.
        let mut id_counts: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
        for e in &self.entries {
            *id_counts.entry(e.id).or_insert(0) += 1;
        }
        let duplicate_ids: std::collections::HashSet<u64> = id_counts
            .into_iter()
            .filter(|(_, n)| *n > 1)
            .map(|(id, _)| id)
            .collect();
        for id in &duplicate_ids {
            report.tampered.push(*id);
        }
        // Stored bytes attached to a non-held entry are registry
        // tampering (e.g. Held flipped to Deleted): report, never
        // vouch for a clean store while held bytes remain.
        for e in self
            .entries
            .iter()
            .filter(|e| e.state != QuarantineState::Held)
        {
            if e.stored_path.is_some() {
                report.tampered.push(e.id);
            }
        }
        // Total work budget: a registry of many large held
        // files must not make verify read unbounded bytes.
        // Past the budget entries are unverifiable, honestly.
        let mut budget_bytes: u64 = 2 * 1024 * 1024 * 1024;
        let mut budget_entries: usize = 10_000;
        for e in self
            .entries
            .iter()
            .filter(|e| e.state == QuarantineState::Held && !duplicate_ids.contains(&e.id))
        {
            if budget_entries == 0 || e.size > budget_bytes {
                if e.stored_path.is_some() {
                    report.unverifiable.push(e.id);
                    continue;
                }
            }
            budget_entries = budget_entries.saturating_sub(1);
            budget_bytes = budget_bytes.saturating_sub(e.size);
            let Some(stored) = &e.stored_path else {
                report.unverifiable.push(e.id);
                continue;
            };
            if self.validate_stored_path(e, stored).is_err() {
                report.tampered.push(e.id);
                continue;
            }
            match std::fs::symlink_metadata(stored) {
                Ok(md) if md.file_type().is_symlink() || !md.is_file() => {
                    report.tampered.push(e.id)
                }
                Ok(md) if md.len() != e.size => report.tampered.push(e.id),
                Ok(_) => match hash_file(stored) {
                    Ok(h) if h.sha256 == e.sha256 && h.size == e.size => report.ok.push(e.id),
                    Ok(_) => report.tampered.push(e.id),
                    // Distinguish "gone" from "present but
                    // unverifiable" (unreadable, over the hash
                    // cap, swapped mid-read): only a file that
                    // is actually absent now is missing.
                    Err(_) => {
                        if std::fs::symlink_metadata(stored)
                            .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
                        {
                            report.missing.push(e.id)
                        } else {
                            report.unverifiable.push(e.id)
                        }
                    }
                },
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => report.missing.push(e.id),
                Err(_) => report.unverifiable.push(e.id),
            }
        }
        // One id, one count: duplicate-id and non-held-stored
        // findings can name the same entry twice.
        let mut seen = std::collections::HashSet::new();
        report.tampered.retain(|id| seen.insert(*id));
        report
    }

    /// Tab-separated, escaped persistence (no serde dependency).
    pub fn serialize(&self) -> String {
        // Never lossy-rename a non-UTF-8 path or emit duplicate
        // ids: an invalid registry serializes to a form parse
        // refuses, and save validates before writing anything.
        if self.validate_serializable().is_err() {
            return "# crabby-security quarantine v1\n# invalid registry: duplicate id or non-UTF-8 path\n"
                .to_string();
        }
        let mut out = String::from("# crabby-security quarantine v1\n");
        for e in &self.entries {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                e.id,
                e.state.label(),
                e.quarantined_unix,
                e.size,
                e.sha256,
                esc(&e.original_path.to_string_lossy()),
                esc(&e
                    .stored_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default()),
                esc(&redact_secrets(&sanitize_display(&e.reason, 512))),
            ));
        }
        out
    }
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > 4 * 1024 * 1024 {
            return Err("quarantine registry is oversized".into());
        }
        if !text.ends_with('\n') || text.contains('\r') {
            return Err("quarantine registry is not exact writer grammar (LF endings)".into());
        }
        // Hostile-registry bounds, independent of the caller's
        // file-size cap: entry count and per-field length.
        const MAX_ENTRIES: usize = 100_000;
        const MAX_FIELD_LEN: usize = 16 * 1024;
        let mut store = Self::new();
        // HashSet, not a linear scan: at the 100k-entry cap a
        // hostile registry would otherwise force ~5e9 compares.
        let mut seen_ids = std::collections::HashSet::new();
        let mut seen_stored = std::collections::HashSet::new();
        // The writer always emits the header first; an empty or
        // headerless file is truncation/tampering, not an empty
        // registry (held bytes would be orphaned silently).
        let mut lines = text.lines();
        if lines.next() != Some("# crabby-security quarantine v1") {
            return Err("quarantine registry is missing its writer header".into());
        }
        for (i, line) in lines.enumerate() {
            let i = i + 1;
            if line.is_empty() || line.starts_with('#') {
                return Err(format!(
                    "quarantine line {}: unexpected blank/comment line",
                    i + 1
                ));
            }
            if store.entries.len() >= MAX_ENTRIES {
                return Err(format!("quarantine registry exceeds {MAX_ENTRIES} entries"));
            }
            let f: Vec<&str> = line.splitn(10, '\t').collect();
            if f.len() != 8 {
                return Err(format!("quarantine line {}: expected 8 fields", i + 1));
            }
            if f.iter().any(|field| field.len() > MAX_FIELD_LEN) {
                return Err(format!(
                    "line {}: field exceeds {MAX_FIELD_LEN} bytes",
                    i + 1
                ));
            }
            let id: u64 =
                parse_u64_canonical(f[0]).ok_or_else(|| format!("line {}: bad id", i + 1))?;
            if id == 0 || id == u64::MAX {
                return Err(format!("line {}: bad id", i + 1));
            }
            let state = match f[1] {
                "Held" => QuarantineState::Held,
                "Restored" => QuarantineState::Restored,
                "Deleted" => QuarantineState::Deleted,
                other => return Err(format!("line {}: bad state {other}", i + 1)),
            };
            if !seen_ids.insert(id) {
                return Err(format!("line {}: duplicate quarantine id {id}", i + 1));
            }
            if f[4].len() != 64
                || !f[4]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(format!("line {}: sha256 is not 64 hex digits", i + 1));
            }
            let original_path = PathBuf::from(
                unesc(f[5]).ok_or_else(|| format!("line {}: bad path escape", i + 1))?,
            );
            if !original_path.is_absolute() {
                return Err(format!("line {}: original path is not absolute", i + 1));
            }
            let stored_path = {
                let s =
                    unesc(f[6]).ok_or_else(|| format!("line {}: bad stored-path escape", i + 1))?;
                (!s.is_empty()).then(|| PathBuf::from(s))
            };
            // State/path consistency: held bytes belong to Held
            // entries only. (Model-only Held with no stored path
            // stays representable and reports unverifiable.)
            if state != QuarantineState::Held && stored_path.is_some() {
                return Err(format!(
                    "line {}: non-held entry still names stored bytes",
                    i + 1
                ));
            }
            if let Some(stored) = &stored_path {
                if !stored.is_absolute() || !seen_stored.insert(normalize_absolute(stored)) {
                    return Err(format!(
                        "line {}: stored path is relative or duplicated",
                        i + 1
                    ));
                }
            }
            let size =
                parse_u64_canonical(f[3]).ok_or_else(|| format!("line {}: bad size", i + 1))?;
            if size > MAX_HASH_FILE_BYTES {
                return Err(format!(
                    "line {}: size exceeds the hash limit; such an entry could never be verified",
                    i + 1
                ));
            }
            store.next_id = store.next_id.max(id + 1);
            store.entries.push(QuarantineEntry {
                id,
                state,
                quarantined_unix: parse_u64_canonical(f[2])
                    .ok_or_else(|| format!("line {}: bad quarantined time", i + 1))?,
                size,
                sha256: f[4].to_string(),
                original_path,
                stored_path,
                reason: {
                    // Writer reasons are already display-sanitized
                    // and capped; silently re-sanitizing on parse
                    // would rewrite the recorded reason.
                    let reason =
                        unesc(f[7]).ok_or_else(|| format!("line {}: bad reason escape", i + 1))?;
                    if reason != sanitize_display(&reason, 512) || reason != redact_secrets(&reason)
                    {
                        return Err(format!("line {}: reason is not writer-canonical", i + 1));
                    }
                    reason
                },
            });
        }
        Ok(store)
    }
}

fn esc(s: &str) -> String {
    foundation::text::escape_field_replace_chain(s)
}
/// Strict inverse of [`esc`]: only `\\`/`\t`/`\n`/`\r`
/// decode. A foreign escape (`\q`, trailing backslash) is
/// not a line this writer produced; loose decoding rewrote
/// quarantine path identity (`/tmp/\qx` -> `/tmp/qx`, the
/// path restore/delete then acts on) and let an audit line
/// verify its hash over text never recorded (proof36).
fn unesc(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Writer-canonical unsigned: digits only, no sign, no
/// leading zeros (`001`/`+1` are not lines this writer
/// emitted, and audit hashes verify over the value, so
/// non-canonical spellings must not slip through parse).
pub(crate) fn parse_u64_canonical(s: &str) -> Option<u64> {
    foundation::text::canonical_u64_len20_option(s)
}
fn parse_i64_nonneg_canonical(s: &str) -> Option<i64> {
    parse_u64_canonical(s).and_then(|v| i64::try_from(v).ok())
}

// ------------------------------------------------------------------ privacy toggles

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToggleSource {
    /// Enforced by Crabby apps themselves.
    CrabbyApp,
    /// Mirrors a system setting; changing it here does not change
    /// the system until a platform backend exists. Labeled as such.
    SystemModel,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrivacyToggle {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub enabled: bool,
    pub source: ToggleSource,
    /// Locked toggles encode a product promise (e.g. no telemetry)
    /// and cannot be flipped from this UI.
    pub locked: bool,
}

#[derive(Clone, Debug)]
pub struct PrivacySettings {
    // Sealed: external code reads via `toggles()`/`get()` and
    // writes via `set()`/`apply_serialized()`, so a locked
    // toggle cannot be flipped (or duplicates injected) by
    // direct field access. In-crate modules (depth persistence)
    // still see the field; the agent host never touched it.
    toggles: Vec<PrivacyToggle>,
}

impl Default for PrivacySettings {
    fn default() -> Self {
        Self::new()
    }
}

impl PrivacySettings {
    pub fn new() -> Self {
        use ToggleSource::*;
        let t = |id, label, description, enabled, source, locked| PrivacyToggle {
            id,
            label,
            description,
            enabled,
            source,
            locked,
        };
        Self {
            toggles: vec![
                t("telemetry", "Usage telemetry",
                  "Crabby apps send no usage telemetry. This is a product promise, not a setting.",
                  false, CrabbyApp, true),
                t("crash-reports", "Crash reports",
                  "Opt-in only. Nothing is sent unless you turn this on and confirm each report.",
                  false, CrabbyApp, false),
                t("update-checks", "Update checks",
                  "Periodically check for Crabby updates. Sends only the app version.",
                  true, CrabbyApp, false),
                t("nearby-discoverable", "Nearby sharing discoverable",
                  "Let nearby devices see this device for Crabby nearby sharing. Off until you share.",
                  false, CrabbyApp, false),
                t("agent-api", "Agent API",
                  "Allow AI agents to request the scopes granted in the Agent API tab. Off by default.",
                  false, CrabbyApp, false),
                t("audit-logging", "Agent audit logging",
                  "Record every agent permission decision in a tamper-evident log. Always on while the agent API exists.",
                  true, CrabbyApp, true),
                t("system-location", "System location services",
                  "Model of the system setting only — change it in system privacy settings; this toggle does not apply it.",
                  false, SystemModel, false),
                t("system-ad-id", "System advertising ID",
                  "Model of the system setting only — change it in system privacy settings; this toggle does not apply it.",
                  false, SystemModel, false),
            ],
        }
        .deduped()
    }
    /// Drop duplicate toggle ids (first wins). Construction and
    /// every mutator run this, so `get`/`set`/`serialize` can
    /// never observe two rows for one toggle.
    fn deduped(mut self) -> Self {
        let mut seen = std::collections::HashSet::new();
        self.toggles.retain(|t| seen.insert(t.id));
        self
    }
    fn dedupe_in_place(&mut self) {
        let mut seen = std::collections::HashSet::new();
        self.toggles.retain(|t| seen.insert(t.id));
    }
    pub fn toggles(&self) -> &[PrivacyToggle] {
        &self.toggles
    }
    pub fn get(&self, id: &str) -> Option<&PrivacyToggle> {
        self.toggles.iter().find(|t| t.id == id)
    }
    /// Flip a toggle. Locked toggles refuse, with the reason.
    pub fn set(&mut self, id: &str, enabled: bool) -> Result<bool, String> {
        self.dedupe_in_place();
        let t = self
            .toggles
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| "unknown privacy toggle".to_string())?;
        if t.locked {
            return Err(format!("\"{}\" is locked: {}", t.label, t.description));
        }
        let changed = t.enabled != enabled;
        t.enabled = enabled;
        Ok(changed)
    }
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-security privacy v1\n");
        let mut seen = std::collections::HashSet::new();
        for t in &self.toggles {
            if seen.insert(t.id) {
                out.push_str(&format!("{}={}\n", t.id, if t.enabled { 1 } else { 0 }));
            }
        }
        out
    }
    /// Apply serialized values. Fail-closed: any duplicate id,
    /// unknown id, malformed line (including a locked-toggle
    /// flip attempt or a non-`0`/`1` value), an empty/comment-
    /// only text, or more than 1000 lines resets the whole
    /// settings object to defaults (agent API off) instead of
    /// applying the plausible-looking prefix. A tampered or
    /// truncated privacy file must never leave the agent API
    /// on by partial application. Valid lines are exact
    /// `id=0` / `id=1`; `#` comment and blank lines are allowed.
    /// (Persisted files are additionally validated against the
    /// exact writer grammar before this is called, so a reset
    /// here means in-memory misuse, not a load path.)
    pub fn apply_serialized(&mut self, text: &str) {
        if text.len() > 64 * 1024 {
            // Oversized input fails closed to defaults, like
            // every other malformed privacy text.
            *self = Self::new();
            return;
        }
        let defaults = Self::new();
        let mut parsed: Vec<(&str, bool)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut valid = true;
        let mut lines = 0usize;
        for line in text.lines() {
            lines += 1;
            if lines > 1000 {
                valid = false;
                break;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((id, value)) = line.split_once('=') else {
                valid = false;
                break;
            };
            let enabled = match value {
                "1" => true,
                "0" => false,
                _ => {
                    valid = false;
                    break;
                }
            };
            // Exact id (no surrounding whitespace: the writer
            // never emits it), known, not locked-flipped, and
            // not a duplicate.
            let Some(toggle) = defaults.get(id) else {
                valid = false;
                break;
            };
            if toggle.locked && toggle.enabled != enabled {
                valid = false;
                break;
            }
            if !seen.insert(id) {
                valid = false;
                break;
            }
            parsed.push((id, enabled));
        }
        if !valid || parsed.is_empty() {
            *self = defaults;
            return;
        }
        self.dedupe_in_place();
        for (id, enabled) in parsed {
            // Locked flips were rejected above; set() re-checks.
            let _ = self.set(id, enabled);
        }
    }
}

// ------------------------------------------------------------------ agent API

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentScope {
    ReadStatus,
    ListChecks,
    ReadAudit,
    RunScan,
    ManageQuarantine,
    ChangePrivacy,
    ChangePermissions,
}

impl AgentScope {
    pub const ALL: [AgentScope; 7] = [
        AgentScope::ReadStatus,
        AgentScope::ListChecks,
        AgentScope::ReadAudit,
        AgentScope::RunScan,
        AgentScope::ManageQuarantine,
        AgentScope::ChangePrivacy,
        AgentScope::ChangePermissions,
    ];
    pub fn id(self) -> &'static str {
        match self {
            AgentScope::ReadStatus => "security.status.read",
            AgentScope::ListChecks => "security.checks.list",
            AgentScope::ReadAudit => "security.audit.read",
            AgentScope::RunScan => "security.scan.run",
            AgentScope::ManageQuarantine => "security.quarantine.manage",
            AgentScope::ChangePrivacy => "security.privacy.change",
            AgentScope::ChangePermissions => "security.permissions.change",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            AgentScope::ReadStatus => "Read protection status",
            AgentScope::ListChecks => "List security checks",
            AgentScope::ReadAudit => "Read audit log",
            AgentScope::RunScan => "Run a file scan",
            AgentScope::ManageQuarantine => "Manage quarantine",
            AgentScope::ChangePrivacy => "Change privacy toggles",
            AgentScope::ChangePermissions => "Change agent permissions",
        }
    }
    pub fn is_write(self) -> bool {
        matches!(
            self,
            AgentScope::RunScan
                | AgentScope::ManageQuarantine
                | AgentScope::ChangePrivacy
                | AgentScope::ChangePermissions
        )
    }
    /// Writes always need a human confirmation, even when granted.
    /// Changing permissions itself can never be delegated.
    pub fn requires_confirmation(self) -> bool {
        self.is_write()
    }
    pub fn delegable(self) -> bool {
        self != AgentScope::ChangePermissions
    }
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.id() == id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermission {
    // Sealed fields with getters: a grant (above all the
    // non-delegable one) can only be created through
    // `AgentPolicy::set_granted` / `set_grant_expiry`, never by
    // constructing or mutating a row directly from outside the
    // crate. In-crate persistence still sees the fields.
    scope: AgentScope,
    granted: bool,
    /// Optional grant expiry (Unix seconds). A grant at or past
    /// its expiry is denied by `evaluate_at` even though the
    /// stored flag still says granted — time-boxed consent
    /// must not silently become permanent consent.
    expires_at_unix: Option<i64>,
}

impl AgentPermission {
    pub fn scope(&self) -> AgentScope {
        self.scope
    }
    pub fn granted(&self) -> bool {
        self.granted
    }
    pub fn expires_at_unix(&self) -> Option<i64> {
        self.expires_at_unix
    }
    /// Granted and unexpired at `now_unix`.
    pub fn is_live_at(&self, now_unix: i64) -> bool {
        self.granted && self.expires_at_unix.is_none_or(|expiry| now_unix < expiry)
    }
    /// Granted on paper but past its expiry at `now_unix`.
    pub fn is_expired_at(&self, now_unix: i64) -> bool {
        self.granted
            && self
                .expires_at_unix
                .is_some_and(|expiry| now_unix >= expiry)
    }
}

#[derive(Clone, Debug)]
pub struct AgentPolicy {
    // Sealed like PrivacySettings::toggles: read via
    // `permissions()`/`permission()`, write via the mutators.
    permissions: Vec<AgentPermission>,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentPolicy {
    /// Deny-by-default: nothing is granted until the user grants it.
    pub fn new() -> Self {
        Self {
            permissions: AgentScope::ALL
                .into_iter()
                .map(|scope| AgentPermission {
                    scope,
                    granted: false,
                    expires_at_unix: None,
                })
                .collect(),
        }
    }
    pub fn permissions(&self) -> &[AgentPermission] {
        &self.permissions
    }
    pub fn permission(&self, scope: AgentScope) -> Option<&AgentPermission> {
        self.permissions.iter().find(|p| p.scope == scope)
    }
    pub fn is_granted(&self, scope: AgentScope) -> bool {
        self.permissions
            .iter()
            .any(|p| p.scope == scope && p.granted)
    }
    pub fn granted_count(&self) -> usize {
        // Count delegable scopes, not raw rows: duplicates and a
        // manually-inserted non-delegable grant must not inflate
        // the number shown to the user or agents.
        // Live grants only: an expired grant is not access, and
        // counting it would overstate agent reach in the API.
        let now = now_unix() as i64;
        AgentScope::ALL
            .into_iter()
            .filter(|s| s.delegable() && self.is_granted_at(*s, now))
            .count()
    }
    pub fn set_granted(&mut self, scope: AgentScope, granted: bool) -> Result<(), String> {
        if granted && !scope.delegable() {
            return Err(
                "agents can never be granted permission to change agent permissions".into(),
            );
        }
        // Update every entry for the scope (the vec is public, so a
        // duplicate could otherwise keep `is_granted` true after a
        // revoke), and insert when absent instead of silently
        // reporting success for a grant that never landed.
        let mut found = false;
        let now = now_unix() as i64;
        for p in self.permissions.iter_mut().filter(|p| p.scope == scope) {
            p.granted = granted;
            if !granted {
                p.expires_at_unix = None;
            } else if p.expires_at_unix.is_some_and(|expiry| now >= expiry) {
                // Re-granting an expired grant is fresh consent;
                // leaving the dead expiry in place would make
                // the re-grant a no-op. A still-live expiry is
                // kept: re-affirming must not silently convert
                // time-boxed consent into permanent consent.
                p.expires_at_unix = None;
            }
            found = true;
        }
        if !found {
            self.permissions.push(AgentPermission {
                scope,
                granted,
                expires_at_unix: None,
            });
        }
        Ok(())
    }
    /// Time-box a grant. Setting an expiry on an ungranted or
    /// non-delegable scope is refused, so a persisted expiry
    /// line can never resurrect a grant by itself.
    pub fn set_grant_expiry(
        &mut self,
        scope: AgentScope,
        expires_at_unix: Option<i64>,
    ) -> Result<(), String> {
        if expires_at_unix.is_some_and(|expiry| expiry < 0) {
            return Err("grant expiry must not be negative".into());
        }
        if expires_at_unix.is_some() && !scope.delegable() {
            return Err("this scope can never be delegated to an agent".into());
        }
        if expires_at_unix.is_some() && !self.is_granted(scope) {
            return Err(format!("scope {} is not granted", scope.id()));
        }
        for p in self.permissions.iter_mut().filter(|p| p.scope == scope) {
            p.expires_at_unix = expires_at_unix;
        }
        Ok(())
    }
    /// Granted *and* unexpired at `now_unix`. With duplicate
    /// entries (public vec), every granted entry must be
    /// unexpired — one expired duplicate denies.
    pub fn is_granted_at(&self, scope: AgentScope, now_unix: i64) -> bool {
        let mut any_granted = false;
        for p in self.permissions.iter().filter(|p| p.scope == scope) {
            if p.granted {
                any_granted = true;
                if let Some(expiry) = p.expires_at_unix {
                    if now_unix >= expiry {
                        return false;
                    }
                }
            }
        }
        any_granted
    }
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-security agent-policy v1\n");
        for scope in AgentScope::ALL {
            out.push_str(&format!(
                "{}={}\n",
                scope.id(),
                if self.is_granted(scope) { 1 } else { 0 }
            ));
            if self.is_granted(scope) {
                if let Some(expiry) = self
                    .permissions
                    .iter()
                    .filter(|p| p.scope == scope && p.granted)
                    .filter_map(|p| p.expires_at_unix)
                    .min()
                {
                    out.push_str(&format!("{}.expires={expiry}\n", scope.id()));
                }
            }
        }
        out
    }
    /// Parse persisted grants. Unknown scopes and any attempt to
    /// persist the non-delegable permissions scope as granted are
    /// errors: a hand-edited file must not widen agent access
    /// beyond what the UI can grant.
    pub fn parse_serialized(text: &str) -> Result<Self, String> {
        if text.len() > 64 * 1024 {
            return Err("agent-policy file is oversized".into());
        }
        // Exact writer grammar only (header, every scope in
        // writer order, `id=0|1`, an expiry row only directly
        // after its granted scope, LF endings, one final LF):
        // a partial/padded/CRLF/reordered file was not written
        // by save() and must not widen or reshape agent access.
        let corrupt = || "corrupt agent-policy file (not exact writer grammar)".to_string();
        let mut lines = text.split('\n').peekable();
        if lines.next() != Some("# crabby-security agent-policy v1") {
            return Err(corrupt());
        }
        let mut policy = Self::new();
        for scope in AgentScope::ALL {
            let line = lines.next().ok_or_else(corrupt)?;
            let value = line
                .strip_prefix(scope.id())
                .and_then(|rest| rest.strip_prefix('='))
                .ok_or_else(corrupt)?;
            let granted = match value {
                "1" => true,
                "0" => false,
                _ => return Err(corrupt()),
            };
            policy.set_granted(scope, granted)?;
            let expiry_prefix = format!("{}.expires=", scope.id());
            if lines
                .peek()
                .is_some_and(|next| next.starts_with(&expiry_prefix))
            {
                if !granted {
                    return Err(corrupt());
                }
                let expiry_line = lines.next().unwrap_or_default();
                let expiry: i64 = parse_i64_nonneg_canonical(
                    expiry_line.strip_prefix(&expiry_prefix).unwrap_or_default(),
                )
                .ok_or_else(|| "bad expiry value".to_string())?;
                policy.set_grant_expiry(scope, Some(expiry))?;
            }
        }
        if lines.next() != Some("") || lines.next().is_some() {
            return Err(corrupt());
        }
        Ok(policy)
    }
    /// The single decision point every agent action goes through.
    /// `agent_api_enabled` is the master privacy toggle.
    pub fn evaluate(&self, scope: AgentScope, agent_api_enabled: bool) -> Decision {
        self.evaluate_at(scope, agent_api_enabled, now_unix() as i64)
    }
    /// `evaluate` at an explicit time, so grant expiry is
    /// enforced (and testable) rather than advisory.
    pub fn evaluate_at(
        &self,
        scope: AgentScope,
        agent_api_enabled: bool,
        now_unix: i64,
    ) -> Decision {
        if !agent_api_enabled {
            return Decision::Deny("agent API is turned off in Privacy".into());
        }
        if !scope.delegable() {
            return Decision::Deny("this scope can never be delegated to an agent".into());
        }
        if !self.is_granted(scope) {
            return Decision::Deny(format!("scope {} is not granted", scope.id()));
        }
        if !self.is_granted_at(scope, now_unix) {
            return Decision::Deny(format!(
                "scope {} grant has expired; the user must re-grant it",
                scope.id()
            ));
        }
        if scope.requires_confirmation() {
            return Decision::NeedsConfirmation(format!(
                "{} is a write scope; the user must confirm each action",
                scope.id()
            ));
        }
        Decision::Allow
    }
}

/// How long a minted [`Confirmation`] stays valid.
pub const CONFIRMATION_TTL_SECS: i64 = 120;

/// A human confirmation bound to exactly one
/// (actor, action, target) triple, minted by
/// [`AgentPolicy::request_confirmation`] when a write action
/// needs confirmation. Fields are private and there is no
/// constructor: holding one is proof the policy minted it for
/// that triple. Single-use — [`Confirmation::consume`] (called
/// by [`AgentPolicy::authorize_with_token`]) burns it — and
/// short-lived ([`CONFIRMATION_TTL_SECS`]). It is an in-process
/// capability, not a bearer secret to serialize or send.
pub struct Confirmation {
    actor: String,
    action: String,
    target: String,
    scope: AgentScope,
    expires_at_unix: i64,
    /// Monotonic mint time: a wall-clock rollback must not
    /// stretch the TTL, so consume also enforces elapsed
    /// real time.
    minted: std::time::Instant,
    nonce: u64,
    consumed: bool,
}

impl std::fmt::Debug for Confirmation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No target echo: targets can be file paths.
        f.debug_struct("Confirmation")
            .field("action", &self.action)
            .field("scope", &self.scope)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("consumed", &self.consumed)
            .finish_non_exhaustive()
    }
}

impl Confirmation {
    pub fn actor(&self) -> &str {
        &self.actor
    }
    pub fn action(&self) -> &str {
        &self.action
    }
    pub fn target(&self) -> &str {
        &self.target
    }
    pub fn scope(&self) -> AgentScope {
        self.scope
    }
    pub fn expires_at_unix(&self) -> i64 {
        self.expires_at_unix
    }
    pub fn is_consumed(&self) -> bool {
        self.consumed
    }
    /// Burn the token for exactly this actor/action/target at
    /// `now_unix`. A mismatch does not consume it (a confused
    /// or hostile presentation must not burn the legitimate
    /// confirmation); a match consumes it even if the caller
    /// then fails, so it can never be replayed.
    pub(crate) fn consume(
        &mut self,
        actor: &str,
        action: &str,
        target: &str,
        now_unix: i64,
    ) -> Result<(), String> {
        if self.consumed {
            return Err("confirmation already used".into());
        }
        if now_unix >= self.expires_at_unix
            || self.minted.elapsed() > std::time::Duration::from_secs(CONFIRMATION_TTL_SECS as u64)
        {
            self.consumed = true;
            return Err("confirmation expired; ask the user again".into());
        }
        if self.actor != actor || self.action != action || self.target != target {
            return Err("confirmation was minted for a different actor/action/target".into());
        }
        self.consumed = true;
        Ok(())
    }
}

static CONFIRMATION_NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl AgentPolicy {
    /// Authorize one catalog action (`security.status`, …) and audit
    /// the decision either way. Unknown actions are denied. Only
    /// `Decision::Allow` may proceed. Kept for host compatibility
    /// (read actions and decision reporting); for write actions
    /// hosts should use [`AgentPolicy::request_confirmation`] +
    /// [`AgentPolicy::authorize_with_token`], which bind the
    /// human's confirmation to one actor/action/target for
    /// [`CONFIRMATION_TTL_SECS`] seconds, single-use — a prior or
    /// generic confirmation never covers a different action.
    /// The `api_*` payload renderers below are host-internal: call
    /// this first, never expose them directly to an agent/MCP tool.
    pub fn authorize(
        &self,
        action_id: &str,
        agent_api_enabled: bool,
        actor: &str,
        target: &str,
        audit: &mut AuditLog,
    ) -> Decision {
        if !audit.can_append() {
            // No audit capacity = no authorization. An unaudited
            // allow would break the core promise of this API.
            return Decision::Deny(
                "audit log is full; refusing to authorize unaudited actions".into(),
            );
        }
        let decision = match AGENT_ACTIONS.iter().find(|a| a.id == action_id) {
            Some(action) => self.evaluate(action.scope, agent_api_enabled),
            None => Decision::Deny("unknown action".into()),
        };
        audit.append(
            sanitize_display(actor, 128),
            sanitize_display(action_id, 128),
            sanitize_display(target, 512),
            &decision,
            decision.reason().to_string(),
        );
        decision
    }

    /// Like [`AgentPolicy::authorize`], but when the decision
    /// is `NeedsConfirmation` also mint a bound, single-use
    /// [`Confirmation`] for this exact actor/action/target.
    /// The host shows the confirmation prompt; on approval it
    /// calls [`AgentPolicy::authorize_with_token`] with the
    /// same triple. Deny/Allow mint nothing.
    pub fn request_confirmation(
        &self,
        action_id: &str,
        agent_api_enabled: bool,
        actor: &str,
        target: &str,
        audit: &mut AuditLog,
    ) -> (Decision, Option<Confirmation>) {
        if !audit.can_append() {
            return (
                Decision::Deny("audit log is full; refusing to authorize unaudited actions".into()),
                None,
            );
        }
        let action = AGENT_ACTIONS.iter().find(|a| a.id == action_id);
        let mut decision = match action {
            Some(action) => self.evaluate(action.scope, agent_api_enabled),
            None => Decision::Deny("unknown action".into()),
        };
        // Refuse to mint for over-long, control-laden, empty, or
        // non-canonical triples: the token retains the raw
        // strings, and a target that cannot be shown exactly
        // cannot be confirmed exactly. The actor must already
        // be its canonical audit form — minting for "alice bob"
        // while the chain records "unknown-actor" binds the
        // confirmation to an identity the audit never names.
        // An unmintable NeedsConfirmation is a Deny, never a
        // tokenless "awaiting confirmation" a host could treat
        // loosely.
        let triple_ok = sanitize_actor(actor) == actor
            && actor != "unknown-actor"
            // A secret-shaped target would be retained raw in
            // the token (and shown in the prompt) even though
            // the audit chain redacts it: refuse to mint.
            && redact_secrets(target) == target
            && !target.is_empty()
            && target.trim() == target
            && [actor, action_id, target].iter().all(|v| {
                v.len() <= 512
                    && !v
                        .chars()
                        .any(|c| c.is_control() || is_invisible_format_char(c))
            });
        if matches!(decision, Decision::NeedsConfirmation(_)) && !triple_ok {
            decision = Decision::Deny(
                "confirmation identity/target is empty, non-canonical, or cannot be shown exactly; refusing to mint"
                    .into(),
            );
        }
        audit.append(
            actor.to_string(),
            action_id.to_string(),
            target.to_string(),
            &decision,
            decision.reason().to_string(),
        );
        let token = match (&decision, action) {
            (Decision::NeedsConfirmation(_), Some(action)) if triple_ok => Some(Confirmation {
                actor: actor.to_string(),
                action: action_id.to_string(),
                target: target.to_string(),
                scope: action.scope,
                expires_at_unix: (now_unix() as i64).saturating_add(CONFIRMATION_TTL_SECS),
                minted: std::time::Instant::now(),
                nonce: CONFIRMATION_NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                consumed: false,
            }),
            _ => None,
        };
        (decision, token)
    }

    /// Spend a minted [`Confirmation`]: re-evaluates the scope
    /// at spend time (a grant revoked, expired, or a master
    /// toggle turned off since minting denies), verifies the
    /// token binds this exact actor/action/target, consumes it
    /// (single-use), and audits the outcome either way. Only
    /// `Decision::Allow` may proceed with the write.
    pub fn authorize_with_token(
        &self,
        token: &mut Confirmation,
        action_id: &str,
        agent_api_enabled: bool,
        actor: &str,
        target: &str,
        audit: &mut AuditLog,
    ) -> Decision {
        if !audit.can_append() {
            return Decision::Deny(
                "audit log is full; refusing to authorize unaudited actions".into(),
            );
        }
        let now = now_unix() as i64;
        let decision = match AGENT_ACTIONS.iter().find(|a| a.id == action_id) {
            None => Decision::Deny("unknown action".into()),
            Some(action) if action.scope != token.scope => {
                Decision::Deny("confirmation was minted for a different scope".into())
            }
            Some(action) => match self.evaluate_at(action.scope, agent_api_enabled, now) {
                Decision::NeedsConfirmation(_) => {
                    match token.consume(actor, action_id, target, now) {
                        Ok(()) => Decision::Allow,
                        Err(e) => Decision::Deny(e),
                    }
                }
                other => {
                    // Grant state changed since minting (revoked,
                    // expired, API off): burn a matching token so
                    // it cannot be spent later if the grant
                    // returns inside the TTL.
                    let _ = token.consume(actor, action_id, target, now);
                    other
                }
            },
        };
        audit.append(
            actor.to_string(),
            action_id.to_string(),
            target.to_string(),
            &decision,
            if decision == Decision::Allow {
                format!("confirmed by user (token #{})", token.nonce)
            } else {
                decision.reason().to_string()
            },
        );
        decision
    }
}

#[derive(Clone, PartialEq)]
pub enum Decision {
    Allow,
    NeedsConfirmation(String),
    Deny(String),
}

impl std::fmt::Debug for Decision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Decision::Allow => f.write_str("Allow"),
            Decision::NeedsConfirmation(reason) => f
                .debug_tuple("NeedsConfirmation")
                .field(&cap_redacted(reason, 256))
                .finish(),
            Decision::Deny(reason) => f
                .debug_tuple("Deny")
                .field(&cap_redacted(reason, 256))
                .finish(),
        }
    }
}

impl Decision {
    pub fn label(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::NeedsConfirmation(_) => "confirm",
            Decision::Deny(_) => "deny",
        }
    }
    pub fn reason(&self) -> &str {
        match self {
            Decision::Allow => "granted read scope",
            Decision::NeedsConfirmation(r) | Decision::Deny(r) => r,
        }
    }
}

/// One semantic action an agent may request. The catalog is what
/// `security.actions.list` returns; execution goes through
/// [`AgentPolicy::evaluate`] and is audit-logged either way.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentAction {
    pub id: &'static str,
    pub scope: AgentScope,
    pub description: &'static str,
}

pub const AGENT_ACTIONS: &[AgentAction] = &[
    AgentAction { id: "security.status", scope: AgentScope::ReadStatus,
        description: "Overall score, grade and per-category status" },
    AgentAction { id: "security.health", scope: AgentScope::ReadStatus,
        description: "One-line health: healthy only when nothing is unverified or flagged" },
    AgentAction { id: "security.checks.list", scope: AgentScope::ListChecks,
        description: "Every check with status, detail and evidence source" },
    AgentAction { id: "security.recommendations.list", scope: AgentScope::ListChecks,
        description: "Prioritized recommendations derived from checks" },
    AgentAction { id: "security.audit.list", scope: AgentScope::ReadAudit,
        description: "Recent audit entries (hash-chained)" },
    AgentAction { id: "security.scan.file", scope: AgentScope::RunScan,
        description: "Hash a file and scan it if an engine is installed; verdict is engine-scoped or not-scanned" },
    AgentAction { id: "security.quarantine.list", scope: AgentScope::ManageQuarantine,
        description: "List quarantine entries" },
    AgentAction { id: "security.quarantine.restore", scope: AgentScope::ManageQuarantine,
        description: "Restore a held file to its original path" },
    AgentAction { id: "security.quarantine.delete", scope: AgentScope::ManageQuarantine,
        description: "Permanently delete a held file" },
    AgentAction { id: "security.privacy.list", scope: AgentScope::ChangePrivacy,
        description: "List privacy toggles and their state" },
    AgentAction { id: "security.privacy.set", scope: AgentScope::ChangePrivacy,
        description: "Flip an unlocked privacy toggle" },
];

// ------------------------------------------------------------------ audit log

#[derive(Clone, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub unix: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub decision: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("seq", &self.seq)
            .field("unix", &self.unix)
            .field("actor", &cap_redacted(&self.actor, 64))
            .field("action", &cap_redacted(&self.action, 128))
            .field("target", &cap_redacted(&self.target, 128))
            .field("decision", &cap_redacted(&self.decision, 16))
            .field("detail", &cap_redacted(&self.detail, 256))
            .field("hash", &short_hash(&self.hash))
            .finish_non_exhaustive()
    }
}

fn audit_hash(
    seq: u64,
    unix: u64,
    actor: &str,
    action: &str,
    target: &str,
    decision: &str,
    detail: &str,
    prev: &str,
) -> String {
    let mut canonical = String::from("crabby-security-audit-v2");
    for field in [
        seq.to_string(),
        unix.to_string(),
        actor.to_string(),
        action.to_string(),
        target.to_string(),
        decision.to_string(),
        detail.to_string(),
        prev.to_string(),
    ] {
        canonical.push_str(&format!("|{}:{}", field.len(), field));
    }
    hex(&foundation::crypto::sha256(canonical.as_bytes()))
}

/// Append-only, hash-chained audit log: editing or deleting an old
/// entry breaks every later hash, which [`AuditLog::verify`] catches.
pub const MAX_AUDIT_ENTRIES: usize = 100_000;
/// Serialized-size cap, matching the persisted load cap: a
/// log that can no longer be saved must stop authorizing
/// long before the entry-count cap, or every later save
/// fails and decisions ride on an unpersistable chain.
pub const MAX_AUDIT_SERIALIZED_BYTES: usize = 16 * 1024 * 1024;
const MAX_AUDIT_FIELD: usize = 1024;
/// Worst-case serialized size of one audit entry: every
/// field is char-capped in `append` (actor 64, action 128,
/// target 512, detail [`MAX_AUDIT_FIELD`]) at at most 4
/// bytes per char escaped, plus seq/unix/decision and both
/// 64-hex hashes — under 7 KiB; 8 KiB is the reserve unit
/// capacity checks hold back per entry they promise.
pub const MAX_AUDIT_ENTRY_BYTES: usize = 8192;
const AUDIT_HEADER: &str = "# crabby-security audit v2\n";

#[derive(Clone)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    /// Exact `serialize().len()` for the entries as they
    /// stand, maintained on append/parse so capacity checks
    /// are O(1) instead of re-serializing the chain.
    serialized_bytes: usize,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("entries", &self.entries.len())
            .field("serialized_bytes", &self.serialized_bytes)
            .field(
                "head",
                &self
                    .entries
                    .last()
                    .map(|e| short_hash(&e.hash))
                    .unwrap_or_else(|| "genesis".into()),
            )
            .finish_non_exhaustive()
    }
}

/// Redact secret-shaped substrings from audit text before it
/// is hashed, persisted, or shown: `Bearer …`, `Basic …`,
/// `token=`/`password=`/`passwd=`/`secret=`/`api_key=`/
/// `apikey=`/`authorization:` values, `--password …`, and
/// `-p<value>` / `-p <value>` password flags. The value run
/// (up to whitespace or a quote) is replaced with
/// `[redacted]`; the surrounding text stays readable. This is
/// defense-in-depth for callers that pass command lines or
/// URLs as targets/details — it is not a guarantee that every
/// secret shape is caught, so callers must still not log
/// secrets deliberately.
fn redact_secrets(text: &str) -> String {
    // Work on a lowercased copy for matching; byte indices are
    // shared because to_ascii_lowercase preserves length and
    // only ASCII patterns are matched. Non-ASCII bytes pass
    // through untouched in the output.
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    // (pattern, value starts after pattern; pattern includes
    // the separator). Longest first so --password= wins over -p.
    const PATTERNS: &[&str] = &[
        "authorization: bearer ",
        "authorization: basic ",
        "authorization:bearer ",
        "authorization:basic ",
        "authorization:",
        "bearer ",
        "bearer\t",
        "basic ",
        "basic\t",
        "\"password\":",
        "\"password\" :",
        "\"token\":",
        "\"token\" :",
        "\"secret\":",
        "\"secret\" :",
        "\"api_key\":",
        "\"api_key\" :",
        "\"apikey\":",
        "\"access_token\":",
        "aws_secret_access_key=",
        "aws_secret_access_key:",
        "password:",
        "password :",
        "password =",
        "passwd:",
        "passwd =",
        "token:",
        "token =",
        "secret:",
        "secret =",
        "api_key:",
        "api_key =",
        "apikey:",
        "access_token:",
        "access_token =",
        "--password=",
        "--password ",
        "--passwd ",
        "--token ",
        "--secret ",
        "--api-key=",
        "--api-key ",
        "--passwd=",
        "--token=",
        "--secret=",
        "password=",
        "passwd=",
        "token=",
        "secret=",
        "api_key=",
        "apikey=",
        "api-key=",
        "access_token=",
        "client_secret=",
        "client_secret:",
        "client_secret\":",
        "auth_token=",
        "auth_token:",
        "refresh_token=",
        "refresh_token:",
        "id_token=",
        "session_id=",
        "session=",
        "cookie:",
        "set-cookie:",
        "x-api-key:",
        "x-api-key=",
        "private_key=",
        "private_key:",
        "private-key=",
        "pwd=",
        "password\":",
        "token\":",
        "secret\":",
        "api_key\":",
    ];
    while i < text.len() {
        // URL userinfo `scheme://user:pass@host`: redact the
        // password part, keep scheme/user/host readable.
        if lower[i..].starts_with("://") {
            let auth_start = i + 3;
            let mut auth_end = auth_start;
            while auth_end < text.len()
                && !matches!(
                    bytes[auth_end],
                    b'/' | b'?' | b'#' | b' ' | b'\t' | b'"' | b'\''
                )
            {
                auth_end += 1;
            }
            if let Some(at) = text[auth_start..auth_end].rfind('@') {
                let at = auth_start + at;
                if let Some(colon) = text[auth_start..at].find(':') {
                    let colon = auth_start + colon;
                    out.push_str(&text[i..=colon]);
                    out.push_str("[redacted]");
                    i = at;
                    continue;
                }
                // Token-as-username (https://ghp_...@host): a
                // long token-shaped userinfo is a credential,
                // not a username worth preserving.
                let userinfo = &text[auth_start..at];
                if userinfo.len() >= 12
                    && userinfo.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'~')
                    })
                {
                    out.push_str(&text[i..auth_start]);
                    out.push_str("[redacted]");
                    i = at;
                    continue;
                }
            }
        }
        // -p<value> / -p <value>: only at a word boundary so
        // ordinary words containing -p are untouched, and only
        // when a value actually follows.
        // Boundary = previous byte cannot be part of a word, so
        // `(-psecret)` counts but `foo-psecret` does not.
        let dash_boundary = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'-' | b'_'));
        let dash_p = dash_boundary
            && lower[i..].starts_with("-p")
            && i + 2 < text.len()
            && !bytes[i + 2].is_ascii_whitespace();
        let dash_p_spaced = dash_boundary
            && lower[i..].starts_with("-p ")
            && i + 3 < text.len()
            && !bytes[i + 3].is_ascii_whitespace();
        let matched = PATTERNS
            .iter()
            .find(|pat| lower[i..].starts_with(**pat))
            .map(|pat| pat.len());
        if dash_p || dash_p_spaced || matched.is_some() {
            let pat_len = if dash_p {
                2
            } else if dash_p_spaced {
                3
            } else {
                matched.unwrap()
            };
            out.push_str(&text[i..i + pat_len]);
            // Skip optional quote, then the value run.
            let mut j = i + pat_len;
            while j < text.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            // A quoted value runs to its closing quote, spaces
            // included: `password="correct horse"` must not
            // leave `horse` behind. An unterminated quote runs
            // to end of text (fail closed).
            let quote = if j < text.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                let q = bytes[j];
                j += 1;
                Some(q)
            } else {
                None
            };
            let value_start = j;
            if let Some(q) = quote {
                while j < text.len() && bytes[j] != q {
                    // An escaped quote is part of the value,
                    // not its end: password="a\"b" must not
                    // leave b behind.
                    if bytes[j] == b'\\' && j + 1 < text.len() {
                        j += 1;
                    }
                    j += 1;
                }
            } else if lower[i..].starts_with("authorization:") {
                // Whole header value: Digest parameters
                // (`username="x", response="..."`) are one
                // credential, not a first token plus prose.
                while j < text.len() && bytes[j] != b'\n' && bytes[j] != b'\r' {
                    j += 1;
                }
                while j > value_start && bytes[j - 1].is_ascii_whitespace() {
                    j -= 1;
                }
            } else {
                while j < text.len()
                    && !bytes[j].is_ascii_whitespace()
                    && bytes[j] != b'"'
                    && bytes[j] != b'\''
                    && bytes[j] != b'&'
                {
                    j += 1;
                }
            }
            // Bearer/Basic only redact token-shaped values
            // (long, base64-ish), so ordinary prose like
            // "basic checks passed" is not mangled.
            let auth_scheme = lower[i..].starts_with("bearer ")
                || lower[i..].starts_with("bearer\t")
                || lower[i..].starts_with("basic ")
                || lower[i..].starts_with("basic\t")
                || lower[i..].starts_with("authorization:");
            // An explicit Authorization header value is a
            // credential whatever punctuation it carries
            // (abc:def, %-escapes); the token-shape guard only
            // protects bare "basic/bearer" prose.
            let auth_header = lower[i..].starts_with("authorization:");
            let token_shaped = (auth_header && j > value_start)
                || (j - value_start >= 4
                    && text[value_start..j].bytes().any(|b| {
                        b.is_ascii_digit()
                            || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
                    })
                    && text[value_start..j].bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
                    }))
                // Bare scheme + long digit-bearing value is a
                // credential whatever punctuation it carries
                // (abc%20def123, abc:def123); short/alpha prose
                // ("basic checks") stays untouched.
                || (auth_scheme
                    && j - value_start >= 10
                    && text[value_start..j].bytes().any(|b| b.is_ascii_digit()))
                || (j - value_start >= 8
                    && (auth_header
                        // Bearer is a scheme, not prose: a long
                        // alpha token after it is a credential.
                        // Basic + a long alpha word is prose
                        // ("basic understanding") and stays.
                        || ((lower[i..].starts_with("bearer ")
                            || lower[i..].starts_with("bearer\t"))
                            && text[value_start..j].bytes().all(|b| {
                                b.is_ascii_alphanumeric()
                                    || matches!(
                                        b,
                                        b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-'
                                    )
                            }))));
            if j > value_start && (!auth_scheme || token_shaped) {
                if let Some(q) = quote {
                    out.push(q as char);
                }
                out.push_str("[redacted]");
                i = j;
                continue;
            }
            if j > value_start {
                // Auth scheme with a non-token value: emit the
                // pattern and value untouched.
                out.push_str(&text[i + pat_len..j]);
                i = j;
                continue;
            }
            // No value followed: emit the pattern as-is.
            i += pat_len;
            continue;
        }
        // Advance one UTF-8 char.
        let ch_len = text[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&text[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// Canonical audit actor: a short identifier from a known
/// shape (`user`, `crabby-agent`, `agent:foo`, …). Anything
/// else — empty, whitespace/control-laden, secret-shaped, or
/// over-long — is recorded as `unknown-actor` rather than
/// letting arbitrary caller text pose as an identity in the
/// chain.
fn sanitize_actor(actor: &str) -> String {
    let clean = sanitize_display(actor.trim(), 64);
    let ok = !clean.is_empty()
        && clean.len() == actor.trim().len()
        && clean.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'@' | b'/')
        });
    if ok {
        clean
    } else {
        "unknown-actor".into()
    }
}

/// Exact serialized line length for one entry (tabs, escapes
/// and the trailing LF included).
fn audit_line_len(e: &AuditEntry) -> usize {
    e.seq.to_string().len()
        + e.unix.to_string().len()
        + esc(&e.actor).len()
        + esc(&e.action).len()
        + esc(&e.target).len()
        + e.decision.len()
        + esc(&e.detail).len()
        + e.prev_hash.len()
        + e.hash.len()
        + 9 // 8 tabs + LF
}

impl AuditLog {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            serialized_bytes: AUDIT_HEADER.len(),
        }
    }
    /// Exact serialized size of the log as it stands.
    pub fn serialized_len(&self) -> usize {
        self.serialized_bytes
    }
    /// Room for one more worst-case entry under both the
    /// entry-count and serialized-size caps. Authorization
    /// paths check this first: no audit capacity, no action.
    pub fn can_append(&self) -> bool {
        self.can_append_n(1)
    }
    /// Room for `n` more worst-case entries under BOTH caps.
    /// Multi-entry actions (quarantine intent + outcome)
    /// reserve every entry up front: checking the count cap
    /// alone let a byte-full log (within one entry of
    /// [`MAX_AUDIT_SERIALIZED_BYTES`], far under
    /// [`MAX_AUDIT_ENTRIES`]) pass the gate, silently drop
    /// the intent entry, and still move the file unaudited.
    pub fn can_append_n(&self, n: usize) -> bool {
        self.entries.len().saturating_add(n) <= MAX_AUDIT_ENTRIES
            && self
                .serialized_bytes
                .saturating_add(n.saturating_mul(MAX_AUDIT_ENTRY_BYTES))
                <= MAX_AUDIT_SERIALIZED_BYTES
    }
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    /// Append one entry. At [`MAX_AUDIT_ENTRIES`] or
    /// [`MAX_AUDIT_SERIALIZED_BYTES`] the log is full: the
    /// entry is NOT appended (the log must never grow past
    /// what `parse` accepts, or the next load would refuse
    /// the whole chain) and the current head entry is
    /// returned. Callers that must not act unaudited check
    /// [`AuditLog::can_append`] first, as `authorize` does. There is deliberately no rotation or
    /// truncation here: silently dropping old entries would
    /// break the chain the log exists to provide; a full log
    /// is an operator-visible state, not a silent reset.
    pub fn append(
        &mut self,
        actor: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        decision: &Decision,
        detail: impl Into<String>,
    ) -> &AuditEntry {
        if self.entries.len() >= MAX_AUDIT_ENTRIES
            || self.serialized_bytes >= MAX_AUDIT_SERIALIZED_BYTES
        {
            return self.entries.last().expect("cap is nonzero");
        }
        let seq = self.entries.len() as u64 + 1;
        // Clock rollback must not mint a chain verify() rejects.
        let unix = now_unix().max(self.entries.last().map(|e| e.unix).unwrap_or(0));
        // Bounded, display-safe, secret-redacted fields: audit
        // entries are shown in terminals/UIs and persisted;
        // unbounded, escape-laden, or credential-bearing fields
        // are an injection/leak surface.
        // Pre-cap before redaction: redact_secrets allocates
        // copies proportional to input, so a multi-GB field
        // must be bounded before it, not after.
        fn pre_cap(v: String) -> String {
            if v.len() <= 8192 {
                return v;
            }
            let mut end = 8192;
            while !v.is_char_boundary(end) {
                end -= 1;
            }
            v[..end].to_string()
        }
        // Clean control/format chars to spaces BEFORE
        // redaction, or a format-split keyword evades the
        // redactor and sanitize joins it into a live secret
        // in the persisted chain.
        fn clean(v: String) -> String {
            // Invisible format chars are removed, not spaced:
            // spacing would leave "pass word=" unredacted.
            pre_cap(v)
                .chars()
                .filter(|c| !is_invisible_format_char(*c))
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect()
        }
        let (actor, action, target, detail) = (
            sanitize_actor(&pre_cap(actor.into())),
            sanitize_display(&redact_secrets(&clean(action.into())), 128),
            sanitize_display(&redact_secrets(&clean(target.into())), 512),
            sanitize_display(&redact_secrets(&clean(detail.into())), MAX_AUDIT_FIELD),
        );
        // An action that sanitizes to empty would mint an entry
        // parse() rejects as non-writer-canonical.
        let action = if action.is_empty() {
            "unknown-action".to_string()
        } else {
            action
        };
        let decision = decision.label().to_string();
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| "genesis".into());
        let hash = audit_hash(
            seq, unix, &actor, &action, &target, &decision, &detail, &prev_hash,
        );
        let entry = AuditEntry {
            seq,
            unix,
            actor,
            action,
            target,
            decision,
            detail,
            prev_hash,
            hash,
        };
        let line_len = audit_line_len(&entry);
        if self.serialized_bytes.saturating_add(line_len) > MAX_AUDIT_SERIALIZED_BYTES {
            // Full by bytes: do not append a chain the next
            // load would refuse as oversized.
            return self.entries.last().expect("header fits the cap");
        }
        self.serialized_bytes += line_len;
        self.entries.push(entry);
        self.entries.last().unwrap()
    }
    /// Record a local (human, in-app) action; still chained.
    /// Subject to the same full-log behavior as [`AuditLog::append`].
    /// Returns whether the entry was recorded. `false` means
    /// the log is full (count or bytes) and the action is
    /// unaudited: callers must not proceed as if it were.
    #[must_use = "false means the log is full and the action is unaudited; gate or surface it"]
    pub fn append_local(&mut self, action: &str, target: &str, detail: &str) -> bool {
        let before = self.entries.len();
        self.append("user", action, target, &Decision::Allow, detail);
        self.entries.len() > before
    }
    pub fn verify(&self) -> Result<(), String> {
        let mut prev = "genesis".to_string();
        for (i, e) in self.entries.iter().enumerate() {
            if e.seq != i as u64 + 1 {
                return Err(format!("audit seq gap at entry {}", i + 1));
            }
            if e.prev_hash != prev {
                return Err(format!("audit chain broken at seq {}", e.seq));
            }
            if i > 0 && e.unix < self.entries[i - 1].unix {
                return Err(format!("audit time goes backwards at seq {}", e.seq));
            }
            let expect = audit_hash(
                e.seq,
                e.unix,
                &e.actor,
                &e.action,
                &e.target,
                &e.decision,
                &e.detail,
                &e.prev_hash,
            );
            if expect != e.hash {
                return Err(format!("audit entry seq {} was modified", e.seq));
            }
            prev = e.hash.clone();
        }
        Ok(())
    }
    pub fn tail(&self, n: usize) -> &[AuditEntry] {
        let start = self.entries.len().saturating_sub(n);
        &self.entries[start..]
    }
    pub fn serialize(&self) -> String {
        let mut out = String::from(AUDIT_HEADER);
        for e in &self.entries {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                e.seq,
                e.unix,
                esc(&e.actor),
                esc(&e.action),
                esc(&e.target),
                e.decision,
                esc(&e.detail),
                e.prev_hash,
                e.hash
            ));
        }
        out
    }
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > MAX_AUDIT_SERIALIZED_BYTES {
            return Err("audit log is oversized".into());
        }
        if !text.ends_with('\n') || text.contains('\r') {
            return Err("audit log is not exact writer grammar (LF endings)".into());
        }
        let mut log = Self::new();
        // Writer header required: an empty/headerless file is a
        // truncated log, not an empty one.
        let mut lines = text.lines();
        if lines.next() != Some("# crabby-security audit v2") {
            return Err("audit log is missing its writer header".into());
        }
        for (i, line) in lines.enumerate() {
            let i = i + 1;
            if line.is_empty() || line.starts_with('#') {
                return Err(format!(
                    "audit line {}: unexpected blank/comment line",
                    i + 1
                ));
            }
            if log.entries.len() >= MAX_AUDIT_ENTRIES {
                return Err("audit log exceeds entry cap".into());
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 9 {
                return Err(format!("audit line {}: expected 9 fields", i + 1));
            }
            if f.iter().any(|field| field.len() > 4096) {
                return Err(format!("audit line {}: field too long", i + 1));
            }
            if !matches!(f[5], "allow" | "confirm" | "deny") {
                return Err(format!("audit line {}: bad decision", i + 1));
            }
            let lower_hex = |v: &str| {
                v.len() == 64
                    && v.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            };
            if f[7] != "genesis" && !lower_hex(f[7]) {
                return Err(format!("audit line {}: bad prev hash", i + 1));
            }
            if !lower_hex(f[8]) {
                return Err(format!("audit line {}: bad hash", i + 1));
            }
            // Field coherence: append() sanitizes and caps every
            // field and always names an actor/action. A chain
            // that verifies over empty/format-laden/oversized
            // fields was not written by append(), MAC-less hash
            // or not, and must not load as audit evidence.
            let actor = unesc(f[2]).ok_or_else(|| format!("line {}: bad actor escape", i + 1))?;
            let action = unesc(f[3]).ok_or_else(|| format!("line {}: bad action escape", i + 1))?;
            let target = unesc(f[4]).ok_or_else(|| format!("line {}: bad target escape", i + 1))?;
            let detail = unesc(f[6]).ok_or_else(|| format!("line {}: bad detail escape", i + 1))?;
            for (value, cap, required) in [
                (&actor, 128usize, true),
                (&action, 128, true),
                (&target, 512, false),
                (&detail, MAX_AUDIT_FIELD, false),
            ] {
                if (required && value.is_empty()) || *value != sanitize_display(value, cap) {
                    return Err(format!(
                        "audit line {}: field is not writer-canonical",
                        i + 1
                    ));
                }
            }
            // append() also canonicalizes the actor shape and
            // redacts secrets from every field; a hash-valid
            // forgery carrying `password=...` or a spaced actor
            // was not written by append() and must not load as
            // audit evidence (or be displayed later).
            if actor != sanitize_actor(&actor)
                || action != redact_secrets(&action)
                || target != redact_secrets(&target)
                || detail != redact_secrets(&detail)
            {
                return Err(format!(
                    "audit line {}: field is not writer-canonical",
                    i + 1
                ));
            }
            let unix = parse_u64_canonical(f[1])
                .ok_or_else(|| format!("line {}: bad unix time", i + 1))?;
            if unix > now_unix().saturating_add(86_400) {
                return Err(format!("audit line {}: time is in the future", i + 1));
            }
            log.entries.push(AuditEntry {
                seq: parse_u64_canonical(f[0]).ok_or_else(|| format!("line {}: bad seq", i + 1))?,
                unix,
                actor,
                action,
                target,
                decision: f[5].to_string(),
                detail,
                prev_hash: f[7].to_string(),
                hash: f[8].to_string(),
            });
        }
        log.verify()?;
        log.serialized_bytes =
            AUDIT_HEADER.len() + log.entries.iter().map(audit_line_len).sum::<usize>();
        Ok(log)
    }
}

// ------------------------------------------------------------------ semantic API (JSON)

/// Escape a string for JSON. Beyond the JSON-required escapes,
/// DEL, C1 controls, and invisible/format characters (bidi
/// overrides, zero-width, U+2028/U+2029, tag/variation
/// selectors, …) are `\uXXXX`-escaped: raw, they let a hostile
/// hostname/path/evidence string spoof or reorder what a human
/// or a downstream renderer sees while parsers see another
/// token. Astral format characters use surrogate pairs.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20
                || (0x7f..=0x9f).contains(&(c as u32))
                || is_invisible_format_char(c) =>
            {
                let v = c as u32;
                if v <= 0xffff {
                    out.push_str(&format!("\\u{v:04x}"));
                } else {
                    let v = v - 0x1_0000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ));
                }
            }
            c => out.push(c),
        }
    }
    out
}

fn js(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

/// Cap a payload field to `max_chars` characters (ellipsis
/// marks truncation), char-boundary safe.
fn cap_field(s: &str, max_chars: usize) -> String {
    // Stop after max+1 chars: counting a hostile multi-MB field
    // in full before truncating it is the unbounded work the
    // cap exists to prevent.
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i == max_chars {
            out.push('…');
            return out;
        }
        out.push(c);
    }
    out
}

/// Agent-facing text is redacted before it is capped: check
/// detail/evidence/recommendation can carry paths and command
/// lines, and a secret must not ride the API payload just
/// because it was not an audit field.
fn cap_redacted(s: &str, max_chars: usize) -> String {
    // Bound the work before redaction (redact_secrets copies
    // proportional to input), and clean control/format
    // characters to spaces first: otherwise a format-split
    // keyword (`pass<ZWSP>word=…`) evades the redactor and a
    // later sanitize joins it back into a live secret.
    let bounded: String = s
        .chars()
        .take(8192)
        .filter(|c| !is_invisible_format_char(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cap_field(&redact_secrets(&bounded), max_chars)
}

/// `security.status` payload.
pub fn api_status(report: &ProtectionReport, policy: &AgentPolicy, engine: &ScanEngine) -> String {
    // Recompute from the checks: the public score field can
    // disagree with them, and the payload must not mint a grade
    // the checks do not support.
    let score = score_checks(&report.checks);
    let mut cats = String::new();
    for (i, cat) in Category::ALL.into_iter().enumerate() {
        if i > 0 {
            cats.push(',');
        }
        cats.push_str(&format!(
            "{{\"id\":{},\"label\":{},\"status\":{}}}",
            js(cat.id()),
            js(cat.label()),
            js(report.category_status(cat).label())
        ));
    }
    format!(
        "{{\"tool\":\"crabby-security\",\"antivirus\":false,\"os\":{},\"generated_unix\":{},\"score\":{},\"grade\":{},\"summary\":{},\"categories\":[{}],\"scan_engine\":{},\"agent_scopes_granted\":{}}}",
        js(&cap_redacted(&report.os, 128)),
        report.generated_unix,
        score.value,
        js(score.grade()),
        js(&score.summary()),
        cats,
        js(&cap_redacted(&engine.label(), 128)),
        policy.granted_count(),
    )
}

/// `security.checks.list` payload. Count- and field-capped:
/// a hostile or duplicated report must not mint an unbounded
/// payload for agent consumers. `total`/`truncated` say when
/// the cap bit.
pub fn api_list_checks(report: &ProtectionReport) -> String {
    const MAX_CHECKS: usize = 256;
    let items: Vec<String> = report
        .checks
        .iter()
        .take(MAX_CHECKS)
        .map(|c| {
            format!(
                "{{\"id\":{},\"category\":{},\"title\":{},\"status\":{},\"detail\":{},\"evidence\":{},\"recommendation\":{}}}",
                js(&cap_field(c.id, 128)),
                js(c.category.id()),
                js(&cap_redacted(&c.title, 128)),
                js(c.status.label()),
                js(&cap_redacted(&c.detail, 256)),
                js(&cap_redacted(&c.evidence, 128)),
                c.recommendation
                    .as_deref()
                    .map(|r| js(&cap_redacted(r, 256)))
                    .unwrap_or_else(|| "null".into()),
            )
        })
        .collect();
    format!(
        "{{\"checks\":[{}],\"total\":{},\"truncated\":{}}}",
        items.join(","),
        report.checks.len(),
        report.checks.len() > MAX_CHECKS
    )
}

/// `security.health` payload: one-line health for agent/bus
/// consumers. `healthy` is only true when every expected
/// category is present and every check verified protected — an
/// incomplete picture (missing categories included) is reported
/// as such, never as healthy.
pub fn api_health(report: &ProtectionReport) -> String {
    // Recompute: a public score field disagreeing with the
    // checks must not mint healthy=true over a flagged check.
    let s = &score_checks(&report.checks);
    let healthy = s.healthy();
    let worst = report
        .checks
        .iter()
        .map(|c| c.status)
        .min_by_key(|st| st.severity())
        .unwrap_or(Status::NotAvailable);
    format!(
        "{{\"healthy\":{},\"grade\":{},\"score\":{},\"worst_status\":{},\"protected\":{},\"attention\":{},\"at_risk\":{},\"unverified\":{},\"total\":{},\"missing_categories\":{},\"summary\":{}}}",
        healthy, js(s.grade()), s.value, js(worst.label()),
        s.protected, s.attention, s.at_risk, s.unverified, s.total, s.missing_categories, js(&s.summary()),
    )
}

/// `security.recommendations.list` payload: worst-first actions
/// derived only from checks that carry a recommendation.
/// Count- and field-capped like `api_list_checks`.
pub fn api_recommendations(report: &ProtectionReport) -> String {
    const MAX_RECOMMENDATIONS: usize = 128;
    let (recs, total) = recommendations_limited(&report.checks, MAX_RECOMMENDATIONS);
    let items: Vec<String> = recs
        .iter()
        .map(|r| {
            format!(
                "{{\"priority\":{},\"category\":{},\"title\":{},\"action\":{}}}",
                r.priority,
                js(r.category.id()),
                js(&cap_redacted(&r.title, 128)),
                js(&cap_redacted(&r.action, 256)),
            )
        })
        .collect();
    format!(
        "{{\"recommendations\":[{}],\"total\":{},\"truncated\":{}}}",
        items.join(","),
        total,
        total > MAX_RECOMMENDATIONS
    )
}

/// `security.actions.list` payload: catalog + live permission state.
pub fn api_list_actions(policy: &AgentPolicy, agent_api_enabled: bool) -> String {
    let items: Vec<String> = AGENT_ACTIONS
        .iter()
        .map(|a| {
            let d = policy.evaluate(a.scope, agent_api_enabled);
            format!(
                "{{\"id\":{},\"scope\":{},\"write\":{},\"requires_confirmation\":{},\"decision\":{},\"reason\":{},\"description\":{}}}",
                js(a.id),
                js(a.scope.id()),
                a.scope.is_write(),
                a.scope.requires_confirmation(),
                js(d.label()),
                js(&cap_redacted(d.reason(), 256)),
                js(a.description),
            )
        })
        .collect();
    format!(
        "{{\"agent_api_enabled\":{},\"actions\":[{}]}}",
        agent_api_enabled,
        items.join(",")
    )
}

/// `security.audit.list` payload (most recent `n`).
pub fn api_audit_tail(log: &AuditLog, n: usize) -> String {
    let n = n.min(1000);
    let items: Vec<String> = log
        .tail(n)
        .iter()
        .map(|e| {
            format!(
                "{{\"seq\":{},\"unix\":{},\"actor\":{},\"action\":{},\"target\":{},\"decision\":{},\"detail\":{},\"hash\":{}}}",
                e.seq, e.unix, js(&cap_redacted(&e.actor, 64)),
                js(&cap_redacted(&e.action, 128)), js(&cap_redacted(&e.target, 512)),
                js(&cap_redacted(&e.decision, 16)), js(&cap_redacted(&e.detail, 512)),
                js(&short_hash(&e.hash)),
            )
        })
        .collect();
    format!(
        "{{\"entries\":[{}],\"total\":{},\"truncated\":{},\"chain_valid\":{}}}",
        items.join(","),
        log.entries().len(),
        log.entries().len() > items.len(),
        log.verify().is_ok()
    )
}

/// Group checks by category for compact display.
pub fn by_category(checks: &[Check]) -> BTreeMap<Category, Vec<&Check>> {
    let mut map: BTreeMap<Category, Vec<&Check>> = BTreeMap::new();
    for c in checks {
        map.entry(c.category).or_default().push(c);
    }
    map
}

// ------------------------------------------------------------------ CLI args

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

// ---------- chunk3 hardening helpers (argv/render/audit/subprocess) ----------

/// Collect argv as UTF-8 strings. `std::env::args()` panics on a
/// non-UTF8 argument; a usage error is the honest refusal.
pub fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    // Bounded count and per-argument size, matching parse_args:
    // an unbounded iterator must not balloon memory before the
    // parser ever sees a flag.
    let mut out = Vec::new();
    for a in args {
        if out.len() >= 1024 {
            return Err("too many arguments".into());
        }
        let a = a
            .into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())?;
        if a.len() > 8192 {
            return Err("argument is oversized".into());
        }
        out.push(a);
    }
    Ok(out)
}

/// Refuse a render destination written through a symlink or
/// onto a hardlink: the file itself (when present) must be a
/// regular, single-link file, and every parent component —
/// including existing components above missing ones — must be
/// a real directory (macOS canonical /tmp, /var, /etc links
/// exempt). The parent walk does not stop at the first missing
/// component: a symlink above a not-yet-created directory is
/// still where the bytes would land.
pub fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                display_path(&path)
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                return Err(format!(
                    "refusing hardlinked render destination {} ({} links); writing it would alias another name",
                    display_path(&path),
                    meta.nlink()
                ));
            }
        }
    }
    let normalized = normalize_absolute(path);
    if let Some(parent) = normalized.parent() {
        for prefix in path_prefixes(parent) {
            match std::fs::symlink_metadata(&prefix) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        if is_exempt_system_link(&prefix) {
                            continue;
                        }
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            display_path(&prefix)
                        ));
                    }
                    if !meta.is_dir() {
                        return Err(format!(
                            "render parent is not a directory: {}",
                            display_path(&prefix)
                        ));
                    }
                }
                Err(_) => continue,
            }
        }
    }
    Ok(())
}

/// Write a render PNG: destination-guarded, via a unique
/// `create_new` temp file in the destination directory renamed
/// over the destination (never truncate-in-place, so a crash
/// or a hardlink alias cannot corrupt another name), mode
/// `0600` on unix. Empty/non-PNG bytes are refused. Errors,
/// never panics.
pub fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    if png.is_empty() || !png.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err("refusing to write an empty or non-PNG render".into());
    }
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            let normalized_parent = normalize_absolute(parent);
            for prefix in path_prefixes(&normalized_parent) {
                match std::fs::symlink_metadata(&prefix) {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        match std::fs::create_dir(&prefix) {
                            Ok(()) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                            Err(e) => {
                                return Err(format!(
                                    "create render parent {}: {e}",
                                    display_path(&prefix)
                                ));
                            }
                        }
                    }
                    Err(e) => {
                        return Err(format!("stat render parent {}: {e}", display_path(&prefix)));
                    }
                }
            }
            check_render_destination(dest)?;
        }
    }
    // If the destination exists, open it O_NONBLOCK|O_NOFOLLOW
    // and fstat-verify regular + single-link + same inode as
    // the path stat, closing the check-to-write swap race as
    // far as a path-based rename allows.
    if let Ok(meta) = std::fs::symlink_metadata(dest) {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(0o400_000 | 0o4000); // O_NOFOLLOW | O_NONBLOCK
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
        }
        let file = opts
            .open(dest)
            .map_err(|e| format!("open render destination: {e}"))?;
        let opened = file
            .metadata()
            .map_err(|e| format!("inspect render destination: {e}"))?;
        if !opened.is_file() {
            return Err("render destination is not a regular file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if opened.nlink() > 1 || (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
                return Err(
                    "render destination is hardlinked or changed during check; refusing".into(),
                );
            }
        }
        drop(file);
    }
    let tmp = stage_private_temp(dest, png).map_err(|e| format!("write screenshot png: {e}"))?;
    if let Err(e) = check_render_destination(dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("write screenshot png: {e}")
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(dest)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o777);
        if mode & 0o077 != 0 {
            return Err(format!(
                "render destination {} landed with mode {mode:o}, not owner-only",
                display_path(&dest)
            ));
        }
    }
    sync_parent_dir(dest).map_err(|e| {
        format!(
            "committed render {} but parent directory sync failed: {e}",
            display_path(&dest)
        )
    })
}

/// In-memory audit retention cap (oldest dropped, counted).
pub const AUDIT_CAP: usize = 512;
/// Per-field audit string cap (chars).
pub const AUDIT_FIELD_CAP: usize = 512;

/// Strip control/bidi-override chars and cap length for untrusted
/// strings (device names, audit fields, partition names, ...).
#[allow(dead_code)]
pub(crate) fn sanitize_untrusted(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !is_invisible_format_char(*c))
        .take(max_chars)
        .collect()
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    sanitize_untrusted(text, AUDIT_FIELD_CAP)
}

/// Current Unix time in seconds (0 before epoch / on clock failure).
pub fn now_unix_secs() -> i64 {
    foundation::time::now_unix()
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    foundation::time::snapshot_age_secs(captured_at, now)
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    foundation::time::snapshot_is_stale(captured_at, now, max_age_secs)
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    foundation::time::freshness_label(captured_at, now, max_age_secs)
}

/// Bounded read of a regular file (sysfs/proc/config): opens
/// nonblocking on unix so a FIFO swap cannot hang us, refuses
/// non-regular files, retains at most `cap` bytes, and reports
/// whether the file was truncated. Callers that parse the
/// bytes must check the flag — a truncated prefix parsed as
/// complete is how hostile files forge a clean verdict.
pub fn read_bounded_bytes_capped(path: &std::path::Path, cap: usize) -> Option<(Vec<u8>, bool)> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let mut f = opts.open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref()
        .take((cap as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    let truncated = buf.len() > cap;
    buf.truncate(cap);
    Some((buf, truncated))
}

/// Bounded read that refuses truncated content outright:
/// `None` when the file is missing, non-regular, unreadable,
/// or larger than `cap`. Use
/// [`read_bounded_bytes_capped`] when the caller needs the
/// prefix plus the truncation signal.
pub fn read_bounded_bytes(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    match read_bounded_bytes_capped(path, cap) {
        Some((bytes, false)) => Some(bytes),
        _ => None,
    }
}

pub fn read_bounded_text(path: &std::path::Path, cap: usize) -> Option<String> {
    read_bounded_bytes(path, cap).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Output of a bounded subprocess run.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        // Truncated output is not success: the caller did not
        // see everything the tool said, and parsing the prefix
        // as complete is exactly the failure the cap exists to
        // prevent.
        !self.timed_out && !self.truncated && self.status.success()
    }
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

#[allow(dead_code)]
fn drain_capped<R: std::io::Read + Send + 'static>(
    pipe: R,
    cap: usize,
) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
    foundation::fs::drain_capped(pipe, cap)
}

/// Run a tool with pinned PATH and a scrubbed environment
/// (PATH and LANG only — HOME, DBUS_SESSION_BUS_ADDRESS,
/// DISPLAY, XAUTHORITY and friends are dropped so a probe tool
/// cannot reach the session bus, display, or home-directory
/// config), stdin closed, stdout+stderr drained on threads
/// with byte caps, and a deadline kill. Never a shell.
#[allow(dead_code)]
pub(crate) fn run_bounded_cmd<S: AsRef<std::ffi::OsStr>>(
    prog: &str,
    args: &[S],
    timeout: std::time::Duration,
    cap: usize,
) -> std::io::Result<BoundedOutput> {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    cmd.env("PATH", r"C:\Windows\System32;C:\Windows");
    #[cfg(not(windows))]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    // Deliberately no passthrough allowlist: see above.
    let mut child = cmd.spawn()?;
    let out_thread = child.stdout.take().map(|p| drain_capped(p, cap));
    let err_thread = child.stderr.take().map(|p| drain_capped(p, cap));
    let deadline = std::time::Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    };
    let grace = std::time::Duration::from_secs(2);
    let (stdout, t1) = out_thread
        .and_then(|t| t.recv_timeout(grace).ok())
        .unwrap_or_else(|| (Vec::new(), true));
    let (stderr, t2) = err_thread
        .and_then(|t| t.recv_timeout(grace).ok())
        .unwrap_or_else(|| (Vec::new(), true));
    Ok(BoundedOutput {
        stdout,
        stderr,
        status,
        timed_out,
        truncated: t1 || t2,
    })
}

#[cfg(test)]
mod chunk3_guard_tests {
    use super::*;
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        assert!(utf8_args([std::ffi::OsString::from("--help")].into_iter()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            assert!(utf8_args([bad].into_iter()).is_err());
        }
    }
    #[test]
    fn symlinked_render_destination_and_parent_refused_victim_intact() {
        let base = std::env::temp_dir().join(format!(
            "crabby-chunk3-render-{}-{}",
            std::process::id(),
            module_path!().replace("::", "-")
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            let png = encode_png_argb(&[0xff11_2233], 1, 1);
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), &png).is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), &png).is_err()
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(write_render_png(
            base.join("real/new.png").to_str().unwrap(),
            &encode_png_argb(&[0xff11_2233], 1, 1)
        )
        .is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn freshness_labels() {
        assert_eq!(freshness_label(0, 100, 30), "capture time unknown");
        assert_eq!(freshness_label(95, 100, 30), "captured 5s ago");
        assert!(freshness_label(0 + 10, 1000, 30).starts_with("stale"));
        assert!(snapshot_is_stale(0, 100, 30));
        assert!(!snapshot_is_stale(95, 100, 30));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_drains_stderr_spew_and_caps() {
        // ~200KB to stderr: must not deadlock/false-timeout.
        let out = run_bounded_cmd(
            "sh",
            &[
                "-c",
                "i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done; echo done",
            ],
            std::time::Duration::from_secs(20),
            4096,
        )
        .unwrap();
        assert!(!out.timed_out, "stderr spew false-timed-out");
        assert!(!out.success(), "truncated output is not success");
        assert!(out.stderr.len() <= 4096 && out.truncated);
        assert!(out.stdout_text().contains("done"));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_deadline_kills() {
        let out = run_bounded_cmd(
            "sleep",
            &["30"],
            std::time::Duration::from_millis(200),
            1024,
        )
        .unwrap();
        assert!(out.timed_out && !out.success());
    }
}

#[cfg(test)]
mod chunk3_args_tests {
    #[test]
    fn duplicate_and_boolean_value_flags_refused() {
        for bad in [
            vec!["--once", "--once"],
            vec!["--json=x"],
            vec!["--render", "a.png", "--render=b.png"],
            vec!["--render", "--once"],
            vec!["--render="],
        ] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(super::parse_args(v.into_iter()).is_err(), "{bad:?}");
        }
    }
}

#[derive(Clone, Default, PartialEq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub page: Option<String>,
    pub once: bool,
    pub json: bool,
    pub hash: Option<String>,
    pub locale: Option<String>,
    pub scan: Option<String>,
    /// `--totp-enroll <vault-entry-id>`: create replay+throttle
    /// state for the entry (master password on stdin).
    pub totp_enroll: Option<u64>,
    /// `--totp-verify <vault-entry-id>`: verify a code for the
    /// entry (master password, then code, on stdin).
    pub totp_verify: Option<u64>,
    pub help: bool,
}

impl std::fmt::Debug for Args {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Path-valued fields can carry secret-shaped file
        // names; Debug shows presence and a redacted cap only.
        let path = |v: &Option<String>| v.as_deref().map(|s| cap_redacted(s, 64));
        f.debug_struct("Args")
            .field("theme", &self.theme)
            .field("render", &path(&self.render))
            .field("page", &path(&self.page))
            .field("once", &self.once)
            .field("json", &self.json)
            .field("hash", &path(&self.hash))
            .field("locale", &path(&self.locale))
            .field("scan", &path(&self.scan))
            .field("totp_enroll", &self.totp_enroll.is_some())
            .field("totp_verify", &self.totp_verify.is_some())
            .field("help", &self.help)
            .finish()
    }
}

pub const HELP: &str = "\
Crabby Security Center — honest protection-status overview.
This tool is not an antivirus: it reports what it can verify,
hashes and quarantines files, and runs ClamAV only if installed.

USAGE:
  crabby-security [--theme light|dark|glass]
  crabby-security --render out.png [--theme ...] [--page overview|scan|privacy|agent|vault]
  crabby-security --once            text report, then exit
  crabby-security --json            semantic API status+checks JSON, then exit
  crabby-security --hash FILE       SHA-256 of FILE, then exit
  crabby-security --scan FILE       hash + ClamAV scan if installed, then exit
                                    exit 0 no detection, 3 detected, 4 not scanned,
                                    5 scan error, 1 hash/IO error
  crabby-security --locale en|es|fr|de   UI chrome language (probe evidence stays English)
  crabby-security --totp-enroll ID  enroll vault entry ID for TOTP verification:
                                    master password on stdin (one line), then exit
  crabby-security --totp-verify ID  verify a TOTP code for vault entry ID:
                                    master password, then code, on stdin (two lines)
                                    exit 0 accepted, 3 rejected/replay, 4 locked out,
                                    1 error (incl. missing/corrupt state: fail closed)
                                    Password/code are never taken from argv or env.
Env: CRABBY_SEC_THEME, CRABBY_SEC_RENDER, CRABBY_LOCALE, CRABBY_SECURITY_HOME
Primary modes (--once/--json/--hash/--scan/--render/--totp-*/--help)
cannot be combined; conflicting modes are a usage error (exit 2).
";

pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Args, String> {
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        // Never echo the supplied value: argv can carry secrets
        // or terminal escapes, and the error goes to a terminal.
        match inline {
            Some(_) => Err(format!("{name} takes no value")),
            None => Ok(()),
        }
    }
    fn take_value<I: Iterator<Item = String>>(
        inline: Option<String>,
        it: &mut std::iter::Peekable<I>,
        name: &str,
    ) -> Result<String, String> {
        let v = match inline {
            Some(v) => v,
            None => match it.peek() {
                Some(n) if !n.starts_with("--") => it.next().unwrap(),
                _ => return Err(format!("{name} needs a value")),
            },
        };
        if v.is_empty() {
            return Err(format!("{name} needs a non-empty value"));
        }
        // Separate-form values bypass the per-argument cap in
        // the main loop (only the flag token was checked).
        if v.len() > 8192 {
            return Err("argument is oversized".into());
        }
        Ok(v)
    }
    let mut a = Args::default();
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = args.into_iter().peekable();
    while let Some(arg) = it.next() {
        if arg.len() > 8192 {
            return Err("argument is oversized".into());
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        // Duplicate flags (any spelling) are refused.
        let canon: &'static str = match key.as_str() {
            "--help" | "-h" => "--help",
            "--once" => "--once",
            "--json" => "--json",
            "--theme" => "--theme",
            "--render" => "--render",
            "--page" => "--page",
            "--locale" => "--locale",
            "--hash" => "--hash",
            "--scan" => "--scan",
            "--totp-enroll" => "--totp-enroll",
            "--totp-verify" => "--totp-verify",
            _ => "",
        };
        if !canon.is_empty() {
            if seen.contains(&canon) {
                return Err(format!("{canon} given more than once"));
            }
            seen.push(canon);
        }
        match key.as_str() {
            "--help" | "-h" => {
                no_value(&inline, "--help")?;
                a.help = true;
            }
            "--once" => {
                no_value(&inline, "--once")?;
                a.once = true;
            }
            "--json" => {
                no_value(&inline, "--json")?;
                a.json = true;
            }
            "--theme" => {
                let v = take_value(inline, &mut it, "--theme")?;
                a.theme = Some(parse_theme(&v).ok_or("unknown theme (light|dark|glass)")?);
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            "--page" => {
                let v = take_value(inline, &mut it, "--page")?;
                match v.as_str() {
                    "overview" | "scan" | "privacy" | "agent" | "vault" => a.page = Some(v),
                    _ => return Err("unknown page (overview|scan|privacy|agent|vault)".into()),
                }
            }
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                if v.len() > 32
                    || !v.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@')
                    })
                {
                    return Err("invalid locale tag".into());
                }
                a.locale = Some(v);
            }
            "--hash" => a.hash = Some(take_value(inline, &mut it, "--hash")?),
            "--scan" => a.scan = Some(take_value(inline, &mut it, "--scan")?),
            "--totp-enroll" => {
                a.totp_enroll = Some(parse_entry_id(
                    &take_value(inline, &mut it, "--totp-enroll")?,
                    "--totp-enroll",
                )?);
            }
            "--totp-verify" => {
                a.totp_verify = Some(parse_entry_id(
                    &take_value(inline, &mut it, "--totp-verify")?,
                    "--totp-verify",
                )?);
            }
            _other => return Err("unknown argument (try --help)".into()),
        }
    }
    // Primary-mode exclusivity: exactly one of help / once /
    // json / hash / scan / render / totp-enroll / totp-verify
    // (or none, for the GUI). Combining primaries used to let
    // whichever branch ran first silently swallow the rest —
    // e.g. `--json --scan file` printing JSON and never
    // scanning. Conflicts are usage errors (main exits 2).
    let primaries = [
        a.help,
        a.once,
        a.json,
        a.hash.is_some(),
        a.scan.is_some(),
        a.render.is_some(),
        a.totp_enroll.is_some(),
        a.totp_verify.is_some(),
    ]
    .into_iter()
    .filter(|set| *set)
    .count();
    if primaries > 1 {
        return Err(
            "conflicting modes: give only one of --help/--once/--json/--hash/--scan/--render/--totp-enroll/--totp-verify"
                .into(),
        );
    }
    // Modifiers only where they take effect: --page is a
    // GUI/render modifier; --theme/--locale are GUI/render
    // modifiers. With a headless primary they would be
    // silently ignored, so refuse instead.
    let headless = a.once
        || a.json
        || a.hash.is_some()
        || a.scan.is_some()
        || a.totp_enroll.is_some()
        || a.totp_verify.is_some()
        || a.help;
    if headless && (a.page.is_some() || a.theme.is_some() || a.locale.is_some()) {
        return Err(
            "--page/--theme/--locale only apply to the GUI or --render, not to headless modes"
                .into(),
        );
    }
    Ok(a)
}

/// Vault entry ids are canonical positive decimals: no sign,
/// no leading zeros, no whitespace tricks.
fn parse_entry_id(value: &str, name: &str) -> Result<u64, String> {
    let parsed = if !value.is_empty()
        && !(value.len() > 1 && value.starts_with('0'))
        && value.bytes().all(|b| b.is_ascii_digit())
    {
        value.parse::<u64>().ok()
    } else {
        None
    };
    match parsed {
        Some(id) if id > 0 => Ok(id),
        _ => Err(format!("{name} needs a positive vault entry id")),
    }
}

// ------------------------------------------------------------------ PNG (screenshots)
//
// Stored-block DEFLATE: larger than a real compressor, but tiny,
// dependency-free and exactly correct. Screenshots are evidence,
// not shipped assets; the marketing copies can be recompressed.

fn crc32(data: &[u8]) -> u32 {
    foundation::checksum::crc32(data)
}

fn adler32(data: &[u8]) -> u32 {
    foundation::checksum::adler32(data)
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    foundation::checksum::png_chunk(out, kind, data)
}

/// Encode an ARGB framebuffer (`0xAARRGGBB`) as an RGB PNG.
/// Invalid dimensions (zero, over 4096 in either axis, or over
/// the total-pixel cap) or a pixel buffer that does not hold
/// exactly `width * height` pixels return an empty vec —
/// never a clamped/red-filled image with a lying IHDR, which
/// a caller could mistake for a real screenshot. Callers must
/// treat empty as failure (the render path does).
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    const MAX_DIM: u32 = 4096;
    const MAX_PIXELS: u64 = 4_194_304;
    if width == 0
        || height == 0
        || width > MAX_DIM
        || height > MAX_DIM
        || width as u64 * height as u64 > MAX_PIXELS
        || pixels.len() as u64 != width as u64 * height as u64
    {
        return Vec::new();
    }
    let (w, h) = (width as usize, height as usize);
    let mut raw = Vec::with_capacity(h.saturating_mul(1 + w.saturating_mul(3)));
    for y in 0..h {
        raw.push(0); // filter: none
        for x in 0..w {
            let px = pixels[y * w + x];
            raw.push(((px >> 16) & 0xff) as u8);
            raw.push(((px >> 8) & 0xff) as u8);
            raw.push((px & 0xff) as u8);
        }
    }
    // zlib stream of stored DEFLATE blocks (max 65535 bytes each).
    let mut zlib = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65535).peekable();
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        zlib.push(if last { 1 } else { 0 });
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chief1141_quarantine_default_mints_allocatable_ids() {
        // Derived Default used to zero next_id: first record
        // minted id 0 (the failure sentinel) and serialized a
        // registry parse() refuses.
        let hash = FileHash {
            path: PathBuf::from("/tmp/chief1141-evil.bin"),
            size: 3,
            sha256: "a".repeat(64),
        };
        let mut store = QuarantineStore::default();
        assert_eq!(store.record(&hash, None, "test"), 1);
        let parsed = QuarantineStore::parse(&store.serialize()).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].id, 1);
        // Publicly pushed sentinel/MAX ids must not serialize
        // into an unreadable registry.
        for bad_id in [0, u64::MAX] {
            let mut forged = QuarantineStore::new();
            forged.entries.push(QuarantineEntry {
                id: bad_id,
                original_path: PathBuf::from("/tmp/chief1141-evil.bin"),
                stored_path: None,
                sha256: "a".repeat(64),
                size: 3,
                reason: "test".into(),
                quarantined_unix: 1,
                state: QuarantineState::Held,
            });
            assert!(forged.validate_serializable().is_err(), "id {bad_id}");
            assert!(QuarantineStore::parse(&forged.serialize()).is_err());
        }
    }

    fn check(cat: Category, status: Status) -> Check {
        Check::new("t", cat, "t", status, "d", "e", None)
    }
    fn check_rec(cat: Category, status: Status, rec: &str) -> Check {
        Check::new("t", cat, "t", status, "d", "e", Some(rec.into()))
    }

    #[test]
    fn scoring_weights_and_excludes_unknown() {
        let checks = vec![
            check(Category::Firewall, Status::Protected), // 3
            check(Category::Updates, Status::AtRisk),     // 0 of 3
            check(Category::Account, Status::Unknown),    // excluded
        ];
        let s = score_checks(&checks);
        assert_eq!(s.value, 50);
        assert_eq!(
            (s.protected, s.at_risk, s.unverified, s.total),
            (1, 1, 1, 3)
        );
    }

    #[test]
    fn scoring_attention_is_half_and_grade_incomplete() {
        let checks = vec![
            check(Category::Firewall, Status::Attention),
            check(Category::Updates, Status::Unknown),
            check(Category::Account, Status::Unknown),
        ];
        let s = score_checks(&checks);
        assert_eq!(s.value, 50);
        assert_eq!(s.grade(), "Incomplete"); // 2/3 unverified
                                             // One Protected check is not a Strong system: the other
                                             // eight categories were never examined.
        let single = score_checks(&[check(Category::Firewall, Status::Protected)]);
        assert_eq!(single.grade(), "Incomplete");
        assert!(!single.healthy());
        assert_eq!(score_checks(&[]).grade(), "Incomplete");
    }

    #[test]
    fn incomplete_report_cannot_mint_strong_or_healthy() {
        // Single Protected check: value is 100 over itself, but
        // grade/healthy must reflect the missing categories.
        let single =
            ProtectionReport::from_checks(vec![check(Category::Firewall, Status::Protected)]);
        assert_eq!(single.score.value, 100);
        assert_eq!(single.score.missing_categories, Category::ALL.len() - 1);
        assert_ne!(single.score.grade(), "Strong");
        assert_ne!(single.score.grade(), "Good");
        assert!(!single.score.healthy());
        let health = api_health(&single);
        assert!(health.contains("\"healthy\":false"), "{health}");
        assert!(health.contains("\"missing_categories\":8"), "{health}");

        // Nearly complete (one category missing) is capped
        // below Strong/Good and is not healthy either.
        let partial: Vec<Check> = Category::ALL[..Category::ALL.len() - 1]
            .iter()
            .map(|cat| check(*cat, Status::Protected))
            .collect();
        let s = score_checks(&partial);
        assert_eq!(s.missing_categories, 1);
        assert_eq!(s.grade(), "Fair");
        assert!(!s.healthy());

        // Full category coverage, all Protected: Strong and
        // healthy remain reachable (probe_all emits every
        // category, so real reports are unaffected).
        let full: Vec<Check> = Category::ALL
            .iter()
            .map(|cat| check(*cat, Status::Protected))
            .collect();
        let report = ProtectionReport::from_checks(full);
        assert_eq!(report.score.missing_categories, 0);
        assert_eq!(report.score.grade(), "Strong");
        assert!(report.score.healthy());
        assert!(api_health(&report).contains("\"healthy\":true"));

        // A verified AtRisk finding caps the grade below
        // Strong/Good even when everything else is Protected
        // and coverage is complete.
        let mut with_risk: Vec<Check> = Category::ALL
            .iter()
            .map(|cat| check(*cat, Status::Protected))
            .collect();
        with_risk[0] = check(Category::Firewall, Status::AtRisk);
        let s = score_checks(&with_risk);
        assert_eq!(s.at_risk, 1);
        assert_ne!(s.grade(), "Strong");
        assert_ne!(s.grade(), "Good");
        assert!(!s.healthy());
    }

    #[test]
    fn recommendations_worst_first_deduped() {
        let checks = vec![
            check_rec(Category::Updates, Status::Attention, "update now"),
            check_rec(Category::Account, Status::AtRisk, "fix account"),
            check_rec(Category::Firewall, Status::Attention, "update now"),
            check_rec(Category::Firewall, Status::Protected, "ignored"),
        ];
        let recs = recommendations(&checks);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].action, "fix account");
        assert_eq!(recs[1].action, "update now");
    }

    #[test]
    fn category_status_is_worst_verified() {
        let report = ProtectionReport::from_checks(vec![
            check(Category::Firewall, Status::Protected),
            check(Category::Firewall, Status::Attention),
            check(Category::Updates, Status::Unknown),
        ]);
        assert_eq!(
            report.category_status(Category::Firewall),
            Status::Attention
        );
        assert_eq!(report.category_status(Category::Updates), Status::Unknown);
        assert_eq!(
            report.category_status(Category::Account),
            Status::NotAvailable
        );
    }

    #[test]
    fn parse_kv_and_clamscan() {
        assert_eq!(
            parse_kv("# c\nENABLED=yes\n", "ENABLED").as_deref(),
            Some("yes")
        );
        assert_eq!(
            parse_kv("ENABLED = \"no\"\n", "ENABLED").as_deref(),
            Some("no")
        );
        assert_eq!(parse_kv("X=1\n", "ENABLED"), None);

        assert!(matches!(
            parse_clamscan_output("/tmp/a: OK\n", Some(0)),
            ScanVerdict::NoDetection { .. }
        ));
        match parse_clamscan_output("/tmp/a: Win.Test.EICAR_HDB-1 FOUND\n", Some(1)) {
            ScanVerdict::Detected { signature, .. } => {
                assert_eq!(signature, "Win.Test.EICAR_HDB-1")
            }
            other => panic!("expected detection, got {other:?}"),
        }
        assert!(matches!(
            parse_clamscan_output("", Some(2)),
            ScanVerdict::Error { .. }
        ));
        // A path containing ": " must not break parsing.
        assert!(matches!(
            parse_clamscan_output("/tmp/a: b: OK\n", Some(0)),
            ScanVerdict::NoDetection { .. }
        ));
    }

    #[test]
    fn hash_known_vector_and_no_engine_means_not_scanned() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("abc.txt");
        std::fs::write(&f, b"abc").unwrap();
        let h = hash_file(&f).unwrap();
        assert_eq!(
            h.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(h.size, 3);
        let r = scan_file(&f, &ScanEngine::Unavailable).unwrap();
        assert!(matches!(r.verdict, ScanVerdict::NotScanned { .. }));
        assert!(r.verdict.label().contains("Not scanned"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn hash_file_refuses_symlink_instead_of_hashing_target() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-hashlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target.bin");
        std::fs::write(&target, b"abc").unwrap();
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(hash_file(&link).is_err());
        assert!(scan_file(&link, &ScanEngine::Unavailable).is_err());
        assert!(hash_file(&target).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn hash_file_refuses_fifo_and_oversize_without_hanging() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-hashfifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A FIFO with no writer: opening it for reading would
        // block forever without the regular-file refusal (and
        // O_NONBLOCK covers a FIFO swapped in after the stat).
        let fifo = dir.join("pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        assert!(hash_file(&fifo).is_err());
        // Sparse file one byte past the cap: refused by size,
        // without reading half a gigabyte.
        let big = dir.join("big.bin");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(MAX_HASH_FILE_BYTES + 1).unwrap();
        drop(f);
        let err = hash_file(&big).unwrap_err();
        assert!(err.contains("hash limit"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn executable_trust_requires_root_or_euid_owner() {
        // The trust predicate itself: only root/euid count,
        // never an arbitrary (e.g. $HOME-owning) uid.
        assert!(trusted_owner(0, 1000));
        assert!(trusted_owner(1000, 1000));
        assert!(!trusted_owner(1001, 1000));
        assert!(!trusted_owner(1000, 0));

        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-sec-exetrust-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tool = dir.join("tool");
        std::fs::write(&tool, b"#!/bin/sh\n").unwrap();
        // Owned by the test process's euid, mode 0755: trusted.
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_executable(&tool));
        // Symlink to a trusted target still works (metadata
        // follows the link).
        let link = dir.join("tool-link");
        std::os::unix::fs::symlink(&tool, &link).unwrap();
        assert!(is_executable(&link));
        // Group/world-writable: replaceable by others, refused
        // through the link as well as directly.
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!is_executable(&tool));
        assert!(!is_executable(&link));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_roundtrip_and_guards() {
        assert!(quarantine_guard(Path::new("/usr/bin/ls")).is_err());
        assert!(quarantine_guard(Path::new("/etc/passwd")).is_err());
        assert!(quarantine_guard(Path::new("/home/u/Downloads/x.bin")).is_ok());

        let dir = std::env::temp_dir().join(format!("crabby-sec-q-{}", std::process::id()));
        let qdir = dir.join("quarantine");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("suspect.bin");
        std::fs::write(&f, b"payload").unwrap();

        let mut store = QuarantineStore::new();
        let id = store.quarantine_file(&f, &qdir, "test").unwrap();
        assert!(!f.exists(), "original moved");
        assert_eq!(store.held().len(), 1);
        // Dedupe: recording same path+hash+stored path while
        // held reuses the id; a mismatched stored path (here
        // None vs the held bytes) is refused, not aliased.
        let h = FileHash {
            path: f.clone(),
            size: 7,
            sha256: store.entries[0].sha256.clone(),
        };
        assert_eq!(store.record(&h, None, "again"), 0);
        assert_eq!(
            store.record(&h, store.entries[0].stored_path.clone(), "again"),
            id
        );
        assert_eq!(store.entries.len(), 1);

        // Persistence roundtrip.
        let parsed = QuarantineStore::parse(&store.serialize()).unwrap();
        assert_eq!(parsed.entries, store.entries);

        store.restore(id).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"payload");
        assert!(store.restore(id).is_err(), "double restore refused");

        let id2 = store.quarantine_file(&f, &qdir, "again").unwrap();
        store.delete(id2).unwrap();
        assert_eq!(store.held().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_verify_and_tampered_restore_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-qv-{}", std::process::id()));
        let qdir = dir.join("quarantine");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("suspect.bin");
        std::fs::write(&f, b"payload").unwrap();

        let mut store = QuarantineStore::new();
        let id = store.quarantine_file(&f, &qdir, "test").unwrap();
        // Model-only entry: unverifiable, never counted ok.
        let model_id = store.record(
            &FileHash {
                path: dir.join("model-only.bin"),
                size: 3,
                sha256: "ab".repeat(32),
            },
            None,
            "model",
        );
        let report = store.verify_held();
        assert_eq!(report.ok, vec![id]);
        assert_eq!(report.unverifiable, vec![model_id]);
        assert!(!report.is_fully_verified());

        // Tamper with the held bytes: verify flags it and restore
        // refuses, leaving the entry held and nothing put back.
        let stored = store.entries[0].stored_path.clone().unwrap();
        std::fs::write(&stored, b"tampered!").unwrap();
        let report = store.verify_held();
        assert_eq!(report.tampered, vec![id], "{}", report.summary());
        assert!(store.restore(id).is_err());
        assert!(!f.exists(), "tampered bytes not restored");
        assert_eq!(store.entries[0].state, QuarantineState::Held);

        // Missing stored file is its own outcome, restore also refuses.
        std::fs::remove_file(&stored).unwrap();
        assert_eq!(store.verify_held().missing, vec![id]);
        assert!(store.restore(id).is_err());

        // Parse hardening: duplicate ids and bad hashes are rejected
        // instead of silently coerced.
        let good = store.serialize();
        let line = good.lines().nth(1).unwrap().to_string();
        assert!(QuarantineStore::parse(&format!("{good}{line}\n")).is_err());
        let bad_hash = good.replacen(&store.entries[0].sha256, "xyz", 1);
        assert!(QuarantineStore::parse(&bad_hash).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_guard_canonical_and_case_variants() {
        for bad in [
            "/usr",
            "/USR/bin/ls",
            "/etc",
            "/private/etc/passwd",
            "/home/u/../../usr/bin/ls",
            "C:\\Windows",
            "C:\\Windows\\System32\\evil.exe",
            "c:\\windows\\evil.exe",
        ] {
            assert!(quarantine_guard(Path::new(bad)).is_err(), "{bad}");
        }
        assert!(quarantine_guard(Path::new("/home/u/Downloads/x.bin")).is_ok());
        assert!(quarantine_guard(Path::new("/home/u/usr/bin/ls")).is_ok());
        #[cfg(unix)]
        {
            let dir = std::env::temp_dir().join(format!("crabby-sec-guard-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let link = dir.join("passwd-link");
            std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
            assert!(
                quarantine_guard(&link).is_err(),
                "symlink into /etc refused"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn quarantine_symlink_source_and_collision_never_overwrite() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-qc-{}", std::process::id()));
        let qdir = dir.join("quarantine");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&qdir).unwrap();
        // A pre-existing file in the quarantine dir (e.g. an
        // older held file under the old short-hash name) must
        // never be overwritten.
        let planted = qdir.join("pre-existing.quarantined");
        std::fs::write(&planted, b"keep me").unwrap();

        let f = dir.join("suspect.bin");
        std::fs::write(&f, b"payload").unwrap();
        let mut store = QuarantineStore::new();
        let id1 = store.quarantine_file(&f, &qdir, "one").unwrap();
        // Same path + same content again: a second physical copy
        // gets its own entry and stored file.
        std::fs::write(&f, b"payload").unwrap();
        let id2 = store.quarantine_file(&f, &qdir, "two").unwrap();
        assert_ne!(id1, id2);
        let stored: Vec<_> = store
            .entries
            .iter()
            .map(|e| e.stored_path.clone().unwrap())
            .collect();
        assert_ne!(stored[0], stored[1]);
        for p in &stored {
            assert_eq!(std::fs::read(p).unwrap(), b"payload");
        }
        assert_eq!(std::fs::read(&planted).unwrap(), b"keep me");
        assert_eq!(store.verify_held().ok.len(), 2);

        #[cfg(unix)]
        {
            // Symlink source refused; target untouched.
            let target = dir.join("target.bin");
            std::fs::write(&target, b"real").unwrap();
            let link = dir.join("link.bin");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(store.quarantine_file(&link, &qdir, "link").is_err());
            assert_eq!(std::fs::read(&target).unwrap(), b"real");
            assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_tampered_registry_cannot_delete_or_restore_outside() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-qt-{}", std::process::id()));
        let qdir = dir.join("quarantine");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&qdir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"important").unwrap();
        let hash = hash_file(&victim).unwrap();

        // Registry entry pointing straight at the victim:
        // record() refuses it outright now; a hand-forged entry
        // (tampered registry file) still cannot delete/restore.
        let mut store = QuarantineStore::new();
        store.quarantine_dir = Some(qdir.clone());
        assert_eq!(store.record(&hash, Some(victim.clone()), "tampered"), 0);
        assert!(store.entries.is_empty());
        store.entries.push(QuarantineEntry {
            id: 41,
            original_path: hash.path.clone(),
            stored_path: Some(victim.clone()),
            sha256: hash.sha256.clone(),
            size: hash.size,
            reason: "tampered".into(),
            quarantined_unix: 0,
            state: QuarantineState::Held,
        });
        let id = 41;
        assert!(store.delete(id).is_err());
        assert!(store.restore(id).is_err());
        assert_eq!(store.verify_held().tampered, vec![id]);
        assert_eq!(std::fs::read(&victim).unwrap(), b"important");
        assert_eq!(store.entries[0].state, QuarantineState::Held);

        // Even a quarantine-shaped name outside the quarantine
        // directory is refused when the directory is known.
        let outside = dir.join(format!("{}-1.quarantined", hash.sha256));
        std::fs::write(&outside, b"important").unwrap();
        let mut store2 = QuarantineStore::new();
        store2.quarantine_dir = Some(qdir.clone());
        assert_eq!(store2.record(&hash, Some(outside.clone()), "tampered"), 0);
        store2.entries.push(QuarantineEntry {
            id: 42,
            original_path: hash.path.clone(),
            stored_path: Some(outside.clone()),
            sha256: hash.sha256.clone(),
            size: hash.size,
            reason: "tampered".into(),
            quarantined_unix: 0,
            state: QuarantineState::Held,
        });
        let id2 = 42;
        assert!(store2.delete(id2).is_err());
        assert!(store2.restore(id2).is_err());
        assert_eq!(std::fs::read(&outside).unwrap(), b"important");

        // A bare 12-char hash prefix is not a quarantine name
        // this store ever created, even inside the directory.
        let prefix_only = qdir.join(format!("{}-anything.quarantined", &hash.sha256[..12]));
        std::fs::write(&prefix_only, b"important").unwrap();
        let mut store3 = QuarantineStore::new();
        store3.quarantine_dir = Some(qdir);
        assert_eq!(
            store3.record(&hash, Some(prefix_only.clone()), "tampered"),
            0
        );
        store3.entries.push(QuarantineEntry {
            id: 43,
            original_path: hash.path.clone(),
            stored_path: Some(prefix_only.clone()),
            sha256: hash.sha256.clone(),
            size: hash.size,
            reason: "tampered".into(),
            quarantined_unix: 0,
            state: QuarantineState::Held,
        });
        let id3 = 43;
        assert!(store3.delete(id3).is_err());
        assert_eq!(std::fs::read(&prefix_only).unwrap(), b"important");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_restore_refuses_dangling_symlink_destination() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-qd-{}", std::process::id()));
        let qdir = dir.join("quarantine");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("suspect.bin");
        std::fs::write(&f, b"payload").unwrap();
        let mut store = QuarantineStore::new();
        let id = store.quarantine_file(&f, &qdir, "test").unwrap();
        // Dangling symlink at the destination: `exists()` says
        // false, but restore must not write through it.
        std::os::unix::fs::symlink(dir.join("nowhere"), &f).unwrap();
        assert!(store.restore(id).is_err());
        assert!(f.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(store.entries[0].state, QuarantineState::Held);
        std::fs::remove_file(&f).unwrap();
        store.restore(id).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"payload");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn privacy_locked_toggles_refuse() {
        let mut p = PrivacySettings::new();
        assert_eq!(p.get("telemetry").unwrap().enabled, false);
        assert!(p.set("telemetry", true).is_err());
        assert!(p.set("audit-logging", false).is_err());
        assert_eq!(p.set("crash-reports", true).unwrap(), true);
        assert_eq!(p.set("crash-reports", true).unwrap(), false);
        assert!(p.set("nope", true).is_err());
        // Serialized attempt to flip a locked toggle (or an
        // unknown id) fails closed: whole object resets to
        // defaults, nothing is partially applied.
        let mut p2 = PrivacySettings::new();
        p2.set("crash-reports", true).unwrap();
        p2.set("agent-api", true).unwrap();
        p2.apply_serialized("telemetry=1\ncrash-reports=1\nunknown=1\n");
        assert_eq!(p2.get("telemetry").unwrap().enabled, false);
        assert_eq!(p2.get("crash-reports").unwrap().enabled, false);
        assert_eq!(p2.get("agent-api").unwrap().enabled, false);
        // A clean serialized text still applies.
        p2.apply_serialized("crash-reports=1\n");
        assert_eq!(p2.get("crash-reports").unwrap().enabled, true);
    }

    #[test]
    fn agent_policy_deny_by_default_and_confirmation() {
        let mut policy = AgentPolicy::new();
        // Master switch off beats everything.
        assert!(matches!(
            policy.evaluate(AgentScope::ReadStatus, false),
            Decision::Deny(_)
        ));
        // Not granted.
        assert!(matches!(
            policy.evaluate(AgentScope::ReadStatus, true),
            Decision::Deny(_)
        ));
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        assert_eq!(
            policy.evaluate(AgentScope::ReadStatus, true),
            Decision::Allow
        );
        // Granted write still needs confirmation.
        policy.set_granted(AgentScope::RunScan, true).unwrap();
        assert!(matches!(
            policy.evaluate(AgentScope::RunScan, true),
            Decision::NeedsConfirmation(_)
        ));
        // Permission-changing can never be delegated.
        assert!(policy
            .set_granted(AgentScope::ChangePermissions, true)
            .is_err());
        assert!(matches!(
            policy.evaluate(AgentScope::ChangePermissions, true),
            Decision::Deny(_)
        ));
        assert_eq!(
            AgentScope::from_id("security.scan.run"),
            Some(AgentScope::RunScan)
        );
        assert_eq!(AgentScope::from_id("bogus"), None);
    }

    #[test]
    fn set_granted_revoke_beats_duplicates_and_missing_scope() {
        // Duplicate granted entry (public vec) must not survive revoke.
        let mut policy = AgentPolicy::new();
        policy.permissions.push(AgentPermission {
            scope: AgentScope::ReadStatus,
            granted: true,
            expires_at_unix: None,
        });
        policy.set_granted(AgentScope::ReadStatus, false).unwrap();
        assert!(!policy.is_granted(AgentScope::ReadStatus));
        // Granting a scope absent from the vec actually lands.
        let mut policy = AgentPolicy {
            permissions: Vec::new(),
        };
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        assert!(policy.is_granted(AgentScope::ReadStatus));
    }

    #[test]
    fn agent_grant_expiry_denies_and_roundtrips() {
        let mut policy = AgentPolicy::new();
        // Expiry cannot create or resurrect a grant.
        assert!(policy
            .set_grant_expiry(AgentScope::ReadStatus, Some(2_000))
            .is_err());
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        policy
            .set_grant_expiry(AgentScope::ReadStatus, Some(2_000))
            .unwrap();
        assert_eq!(
            policy.evaluate_at(AgentScope::ReadStatus, true, 1_999),
            Decision::Allow
        );
        match policy.evaluate_at(AgentScope::ReadStatus, true, 2_000) {
            Decision::Deny(reason) => assert!(reason.contains("expired"), "{reason}"),
            other => panic!("expired grant must deny, got {other:?}"),
        }
        // Persistence round-trips the expiry; a stray expiry
        // line for an ungranted scope is rejected, not applied.
        let text = policy.serialize();
        assert!(text.contains("security.status.read.expires=2000"), "{text}");
        let parsed = AgentPolicy::parse_serialized(&text).unwrap();
        assert!(!parsed.is_granted_at(AgentScope::ReadStatus, 2_000));
        assert!(parsed.is_granted_at(AgentScope::ReadStatus, 1_999));
        assert!(AgentPolicy::parse_serialized("security.audit.read.expires=2000\n").is_err());
        // Revoke clears expiry; re-grant starts unexpired.
        policy.set_granted(AgentScope::ReadStatus, false).unwrap();
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        assert_eq!(
            policy.evaluate_at(AgentScope::ReadStatus, true, 9_999),
            Decision::Allow
        );
    }

    #[test]
    fn audit_chain_detects_tampering() {
        let mut log = AuditLog::new();
        log.append("agent-1", "security.status", "-", &Decision::Allow, "ok");
        log.append(
            "agent-1",
            "security.scan.file",
            "/tmp/x",
            &Decision::Deny("no".into()),
            "denied",
        );
        assert!(log.append_local("privacy.set", "crash-reports", "on"));
        assert!(log.verify().is_ok());
        assert_eq!(log.tail(2).len(), 2);

        let parsed = AuditLog::parse(&log.serialize()).unwrap();
        assert_eq!(parsed.entries(), log.entries());

        let mut tampered = log.clone();
        tampered.entries[0].detail = "edited".into();
        assert!(tampered.verify().is_err());
        let mut deleted = log.clone();
        deleted.entries.remove(1);
        assert!(deleted.verify().is_err());
        assert!(AuditLog::parse(&tampered.serialize()).is_err());
    }

    #[test]
    fn authorize_audits_every_decision() {
        let mut policy = AgentPolicy::new();
        let mut audit = AuditLog::new();
        // Master switch off, then ungranted, then unknown: all deny.
        assert!(matches!(
            policy.authorize("security.status", false, "agent-1", "-", &mut audit),
            Decision::Deny(_)
        ));
        assert!(matches!(
            policy.authorize("security.status", true, "agent-1", "-", &mut audit),
            Decision::Deny(_)
        ));
        assert!(matches!(
            policy.authorize("security.explode", true, "agent-1", "-", &mut audit),
            Decision::Deny(_)
        ));
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        assert_eq!(
            policy.authorize("security.status", true, "agent-1", "-", &mut audit),
            Decision::Allow
        );
        // Granted write still cannot proceed without confirmation.
        policy
            .set_granted(AgentScope::ManageQuarantine, true)
            .unwrap();
        assert!(matches!(
            policy.authorize(
                "security.quarantine.delete",
                true,
                "agent-1",
                "entry-1",
                &mut audit
            ),
            Decision::NeedsConfirmation(_)
        ));
        assert_eq!(audit.entries().len(), 5);
        assert!(audit.verify().is_ok());
        let decisions: Vec<&str> = audit
            .entries()
            .iter()
            .map(|e| e.decision.as_str())
            .collect();
        assert_eq!(decisions, vec!["deny", "deny", "deny", "allow", "confirm"]);
    }

    #[test]
    fn api_json_is_escaped_and_honest() {
        let report = ProtectionReport::from_checks(vec![Check::new(
            "firewall",
            Category::Firewall,
            "Firewall \"x\"",
            Status::Unknown,
            "line\nbreak",
            "evidence",
            None,
        )]);
        let policy = AgentPolicy::new();
        let status = api_status(&report, &policy, &ScanEngine::Unavailable);
        assert!(status.contains("\"antivirus\":false"));
        assert!(status.contains("\"grade\":\"Incomplete\""));
        let checks = api_list_checks(&report);
        assert!(checks.contains("\\\"x\\\""));
        assert!(checks.contains("line break"));
        let actions = api_list_actions(&policy, false);
        assert!(actions.contains("\"agent_api_enabled\":false"));
        assert!(actions.contains("\"decision\":\"deny\""));
        let audit = api_audit_tail(&AuditLog::new(), 5);
        assert!(audit.contains("\"chain_valid\":true"));
    }

    #[test]
    fn args_parse() {
        let a = parse_args(
            ["--theme", "dark", "--render", "x.png", "--page", "agent"].map(String::from),
        )
        .unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert_eq!(a.render.as_deref(), Some("x.png"));
        assert_eq!(a.page.as_deref(), Some("agent"));
        assert!(parse_args(["--theme", "neon"].map(String::from)).is_err());
        assert!(parse_args(["--bogus"].map(String::from)).is_err());
        assert!(parse_args(["--hash"].map(String::from)).is_err());
    }

    #[test]
    fn kernel_hardening_from_fixture_readouts() {
        use std::collections::HashMap;
        let strong: HashMap<&str, &str> = [
            ("proc/sys/kernel/randomize_va_space", "2\n"),
            ("proc/sys/kernel/kptr_restrict", "1\n"),
            ("proc/sys/kernel/dmesg_restrict", "1\n"),
            ("proc/sys/kernel/unprivileged_bpf_disabled", "2\n"),
            ("proc/sys/kernel/yama/ptrace_scope", "1\n"),
            (
                "sys/kernel/security/lockdown",
                "none [integrity] confidentiality\n",
            ),
            (
                "sys/kernel/security/lsm",
                "lockdown,capability,landlock,yama,apparmor\n",
            ),
        ]
        .into_iter()
        .collect();
        let c = kernel_hardening_check(&|rel| strong.get(rel).map(|v| v.to_string()));
        assert_eq!(c.status, Status::Protected, "{}", c.detail);
        assert!(c.detail.contains("ASLR (2)"), "{}", c.detail);
        assert!(c.detail.contains("lockdown integrity"), "{}", c.detail);

        // ASLR off is at-risk even if the rest is fine.
        let c = kernel_hardening_check(&|rel| match rel {
            "proc/sys/kernel/randomize_va_space" => Some("0".into()),
            "proc/sys/kernel/kptr_restrict" => Some("1".into()),
            _ => None,
        });
        assert_eq!(c.status, Status::AtRisk, "{}", c.detail);

        // One weak knob among verified ones needs attention.
        let c = kernel_hardening_check(&|rel| match rel {
            "proc/sys/kernel/randomize_va_space" => Some("2".into()),
            "proc/sys/kernel/yama/ptrace_scope" => Some("0".into()),
            _ => None,
        });
        assert_eq!(c.status, Status::Attention, "{}", c.detail);
        assert!(c.detail.contains("ptrace scoped is 0"), "{}", c.detail);

        // Nothing readable: unknown, never protected.
        let c = kernel_hardening_check(&|_| None);
        assert_eq!(c.status, Status::Unknown);
    }

    #[test]
    fn png_signature_and_ihdr() {
        let png = encode_png_argb(&[0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xff12_3456], 2, 2);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 2);
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn crypt_volumes_scan() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-crypt-{}", std::process::id()));
        let dm = dir.join("dm-0/dm");
        std::fs::create_dir_all(&dm).unwrap();
        std::fs::write(dm.join("uuid"), "CRYPT-LUKS2-abc-root\n").unwrap();
        std::fs::write(dm.join("name"), "cryptroot\n").unwrap();
        let plain = dir.join("sda");
        std::fs::create_dir_all(&plain).unwrap();
        assert_eq!(crypt_volumes(&dir), vec!["cryptroot".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_for_uid_maps_passwd() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nhatch:x:1000:1000::/home/hatch:/bin/bash\n";
        assert_eq!(user_for_uid(passwd, 0).as_deref(), Some("root"));
        assert_eq!(user_for_uid(passwd, 1000).as_deref(), Some("hatch"));
        assert_eq!(user_for_uid(passwd, 4242), None);
    }

    #[test]
    fn probe_all_shape() {
        // Whatever this machine is, the report must be complete and
        // every check must name its evidence.
        let report = probe_all(&AgentPolicy::new(), &ScanEngine::Unavailable);
        // 8 base (incl. kernel hardening + backup) + malware;
        // macOS adds FileVault/Gatekeeper, Linux adds signature
        // freshness + SSH/sudo/PATH depth probes.
        #[cfg(target_os = "macos")]
        assert_eq!(report.checks.len(), 11);
        #[cfg(target_os = "linux")]
        assert_eq!(report.checks.len(), 14);
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        assert_eq!(report.checks.len(), 9);
        for c in &report.checks {
            assert!(!c.evidence.is_empty(), "{} has no evidence", c.id);
            assert!(!c.detail.is_empty());
        }
        // Every expected category is probed, so the
        // completeness cap never penalises a real report.
        assert_eq!(report.score.missing_categories, 0);
        // No engine -> malware check can never claim Protected.
        let scan = report
            .checks
            .iter()
            .find(|c| c.id == "malware-scan")
            .unwrap();
        assert_ne!(scan.status, Status::Protected);
        // Deny-by-default policy -> agent check Protected.
        let agent = report.checks.iter().find(|c| c.id == "agent-api").unwrap();
        assert_eq!(agent.status, Status::Protected);
    }
    #[test]
    fn backup_signal_is_honest() {
        // No jobs file: unknown, never protected or at-risk.
        let c = backup_check_from_jobs(None, "missing");
        assert_eq!(c.category, Category::Backup);
        assert_eq!(c.status, Status::Unknown);
        assert!(c.recommendation.is_some());
        // Empty file: verified nothing scheduled.
        assert_eq!(
            backup_check_from_jobs(Some("# none\n"), "f").status,
            Status::Attention
        );
        // Disabled + manual-only are attention.
        let disabled = "job a\nname A\nschedule daily 02:00\nenabled false\n";
        assert_eq!(
            backup_check_from_jobs(Some(disabled), "f").status,
            Status::Attention
        );
        let manual = "job a\nname A\nschedule manual\nenabled true\n";
        assert_eq!(
            backup_check_from_jobs(Some(manual), "f").status,
            Status::Attention
        );
        // Enabled + scheduled: configuration only, still not
        // verified as a successful run.
        let ok = "job a\nname A\nsource /home/u\ndestination /backup\nschedule daily 02:00\nenabled true\njob b\nname B\nsource /home/u\ndestination /backup2\nschedule manual\nenabled true\n";
        let c = backup_check_from_jobs(Some(ok), "f");
        assert_eq!(c.status, Status::Unknown);
        assert!(
            c.detail.contains("not proof of a successful run"),
            "{}",
            c.detail
        );
        // Malformed entries crabby-backup would reject wholesale
        // must not read as a configured schedule.
        for bad in [
            "job a\nschedule daily 25:00\nenabled true\n",
            "job a\nschedule monthly\nenabled true\n",
            "job a\nschedule weekly 9 02:00\nenabled true\n",
            "job a\nschedule daily 02:00\nenabled yes\n",
            "schedule daily 02:00\njob a\nenabled true\n",
            "job a b\nschedule daily 02:00\nenabled true\n",
        ] {
            assert_eq!(
                backup_check_from_jobs(Some(bad), "f").status,
                Status::Attention,
                "{bad}"
            );
        }
        assert!(Category::ALL.contains(&Category::Backup));
        assert_eq!(Category::Backup.id(), "backup");
    }

    #[test]
    fn clamav_freshness_bands() {
        assert_eq!(clamav_freshness_check(None, "e").status, Status::Unknown);
        assert_eq!(
            clamav_freshness_check(Some(0), "e").status,
            Status::Protected
        );
        assert_eq!(
            clamav_freshness_check(Some(2), "e").status,
            Status::Protected
        );
        assert_eq!(
            clamav_freshness_check(Some(5), "e").status,
            Status::Attention
        );
        assert_eq!(clamav_freshness_check(Some(30), "e").status, Status::AtRisk);
    }

    #[test]
    fn clamav_signature_db_plausibility() {
        // A touched empty/tiny daily.cvd is not a database,
        // however fresh its mtime would be. Even 1 MiB with a
        // plausible header is far below any real daily/main DB.
        assert!(!is_plausible_signature_db("daily.cvd", 0, b""));
        assert!(!is_plausible_signature_db(
            "daily.cvd",
            100,
            b"ClamAV-VDB:fake"
        ));
        assert!(!is_plausible_signature_db("daily.cld", 0, b""));
        assert!(!is_plausible_signature_db(
            "daily.cvd",
            1024 * 1024,
            b"ClamAV-VDB:04 Dec 2025 09:24 -0500:27856:2081234:90:abc:def:builder:1764848640"
        ));
        // Big enough but no CVD header / implausible fields.
        assert!(!is_plausible_signature_db(
            "daily.cvd",
            8_000_000,
            b"not a clamav header"
        ));
        assert!(!is_plausible_signature_db("main.cvd", 8_000_000, b""));
        assert!(!is_plausible_signature_db(
            "daily.cvd",
            8_000_000,
            b"ClamAV-VDB:04 Dec 2025 09:24 -0500:0:12:90:abc"
        ));
        // Real shapes pass: .cvd with parsed header fields,
        // .cld by size.
        assert!(is_plausible_signature_db(
            "daily.cvd",
            8_000_000,
            b"ClamAV-VDB:04 Dec 2025 09:24 -0500:27856:2081234:90:abc:def:builder:1764848640"
        ));
        assert!(is_plausible_signature_db(
            "daily.cld",
            8_000_000,
            b"daily.ndb\0..."
        ));
        // Unrecognised names never count.
        assert!(!is_plausible_signature_db(
            "bytecode.cvd.bak",
            8_000_000,
            b"ClamAV-VDB:04 Dec 2025 09:24 -0500:27856:2081234:90:abc"
        ));
    }

    #[test]
    fn health_and_recommendations_api() {
        let report = ProtectionReport::from_checks(vec![
            Check::new(
                "a",
                Category::Firewall,
                "FW",
                Status::Protected,
                "d",
                "e",
                None,
            ),
            Check::new(
                "backup",
                Category::Backup,
                "Backup",
                Status::Unknown,
                "d",
                "e",
                Some("Set up a backup.".into()),
            ),
        ]);
        let health = api_health(&report);
        // Unverified present: never "healthy".
        assert!(health.contains("\"healthy\":false"), "{health}");
        assert!(health.contains("\"unverified\":1"), "{health}");
        let recs = api_recommendations(&report);
        assert!(recs.contains("Set up a backup."), "{recs}");
        assert!(recs.contains("\"category\":\"backup\""), "{recs}");
        // Healthy requires every category present and
        // Protected; a single Protected check is incomplete.
        let single_ok = ProtectionReport::from_checks(vec![Check::new(
            "a",
            Category::Firewall,
            "FW",
            Status::Protected,
            "d",
            "e",
            None,
        )]);
        assert!(api_health(&single_ok).contains("\"healthy\":false"));
        let all_ok = ProtectionReport::from_checks(
            Category::ALL
                .iter()
                .map(|cat| Check::new("a", *cat, "t", Status::Protected, "d", "e", None))
                .collect(),
        );
        assert!(api_health(&all_ok).contains("\"healthy\":true"));
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    #[test]
    fn args_equals_forms_duplicates_and_locale() {
        let a = parse_args(["--hash=/tmp/x"].map(String::from)).unwrap();
        assert_eq!(a.hash.as_deref(), Some("/tmp/x"));
        // GUI modifiers with a headless primary are refused,
        // not silently ignored.
        assert!(parse_args(["--hash=/tmp/x", "--page=scan"].map(String::from)).is_err());
        assert!(parse_args(["--locale=en_US", "--page=scan"].map(String::from)).is_ok());
        assert!(parse_args(["--hash=a", "--hash=b"].map(String::from)).is_err());
        assert!(parse_args(["--locale=../../etc"].map(String::from)).is_err());
        assert!(parse_args(["--page=admin"].map(String::from)).is_err());
        assert!(parse_args(["--unknown=1"].map(String::from)).is_err());
    }

    #[test]
    fn png_dimensions_bounded_no_panic() {
        // Invalid dims / missing pixels: empty, never a
        // clamped image with a lying IHDR.
        assert!(encode_png_argb(&[0xff112233], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[0xff112233], 0, 1).is_empty());
        assert!(encode_png_argb(&[0xff112233], 2, 1).is_empty());
        assert!(encode_png_argb(&[0xff112233, 0xff445566, 0], 2, 1).is_empty());
        assert!(!encode_png_argb(&[0xff112233, 0xff445566], 2, 1).is_empty());
    }

    #[test]
    fn privacy_serialized_strict_values_first_wins() {
        // Malformed value or duplicate id: fail-closed reset to
        // defaults (agent-api off), never first-wins partial.
        let mut p = PrivacySettings::new();
        p.set("agent-api", true).unwrap();
        p.apply_serialized("crash-reports=yes\ncrash-reports=1\n");
        assert!(!p.get("crash-reports").unwrap().enabled);
        assert!(!p.get("agent-api").unwrap().enabled);
        let mut q = PrivacySettings::new();
        q.set("agent-api", true).unwrap();
        q.apply_serialized("crash-reports=1\ncrash-reports=0\n");
        assert!(!q.get("crash-reports").unwrap().enabled);
        assert!(!q.get("agent-api").unwrap().enabled);
    }

    #[test]
    fn policy_parse_rejects_duplicates_and_redacts() {
        let scope = AgentScope::ALL.iter().find(|s| s.delegable()).unwrap();
        let text = format!("{0}=1\n{0}=0\n", scope.id());
        assert!(AgentPolicy::parse_serialized(&text).is_err());
        let err = AgentPolicy::parse_serialized("evil\u{1b}[31m=1\n").unwrap_err();
        assert!(!err.contains('\u{1b}'));
    }

    #[test]
    fn audit_parse_rejects_bad_decision_and_hash() {
        let mut log = AuditLog::new();
        log.append("actor", "act", "target", &Decision::Allow, "ok");
        let good = log.serialize();
        assert!(AuditLog::parse(&good).is_ok());
        let bad = good.replacen("allow", "maybe", 1);
        assert!(AuditLog::parse(&bad).is_err());
        // truncation of last entry: chain still verifies alone,
        // which is why depth.rs anchors the head; here at least
        // mid-chain edits fail.
        let mut lines: Vec<&str> = good.lines().collect();
        lines[1] = lines[1].replacen("actor", "mallory", 1).leak();
        assert!(AuditLog::parse(&lines.join("\n")).is_err());
    }

    #[test]
    fn quarantine_registry_rejects_duplicate_stored_and_bad_header() {
        let mut store = QuarantineStore::new();
        #[cfg(not(windows))]
        let (orig, stored) = (
            "/tmp/x",
            "/q/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.quarantined",
        );
        #[cfg(windows)]
        let (orig, stored) = (
            r"C:\tmp\x",
            r"C:\q\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.quarantined",
        );
        let hash = FileHash {
            path: PathBuf::from(orig),
            size: 3,
            sha256: "a".repeat(64),
        };
        let id = store.record(&hash, Some(PathBuf::from(stored)), "test");
        assert!(id > 0);
        let text = store.serialize();
        assert!(QuarantineStore::parse(&text).is_ok());
        let dup = format!(
            "{text}{}",
            text.lines().nth(1).unwrap().replacen("1\t", "2\t", 1)
        );
        assert!(QuarantineStore::parse(&dup).is_err());
        assert!(QuarantineStore::parse("# forged header\n").is_err());
        // malformed hash records nothing
        let bad = FileHash {
            sha256: "zz".into(),
            ..hash.clone()
        };
        assert_eq!(store.record(&bad, None, "x"), 0);
    }

    #[test]
    fn system_path_guard_covers_roots() {
        for p in [
            "/proc/1/mem",
            "/sys/kernel/x",
            "/dev/sda",
            "/root/.ssh/id",
            "/Library/x",
            "//server/share/x",
        ] {
            assert!(is_system_path(Path::new(p)), "{p}");
        }
        assert!(!is_system_path(Path::new("/home/user/file.txt")));
    }

    #[test]
    fn clamscan_exit_code_agreement() {
        assert!(matches!(
            parse_clamscan_output("/tmp/x: OK\n", Some(0)),
            ScanVerdict::NoDetection { .. }
        ));
        assert!(matches!(
            parse_clamscan_output("/tmp/x: OK\n", Some(1)),
            ScanVerdict::Error { .. }
        ));
        assert!(matches!(
            parse_clamscan_output("garbage\n", Some(0)),
            ScanVerdict::Error { .. }
        ));
        // Mixed OK + ERROR lines disagree with a clean exit:
        // never claim NoDetection when part of the scan errored.
        assert!(matches!(
            parse_clamscan_output("/tmp/x: OK\n/tmp/y: Can't open file ERROR\n", Some(0)),
            ScanVerdict::Error { .. }
        ));
    }

    #[test]
    fn grade_not_strong_with_unverified_and_no_hostname_in_api() {
        let mk = |cat, status| Check::new("t", cat, "t", status, "d", "e", None);
        let s = score_checks(&[
            mk(Category::Firewall, Status::Protected),
            mk(Category::Updates, Status::Unknown),
        ]);
        assert_ne!(s.grade(), "Strong");
        assert_ne!(s.grade(), "Good");
        let report = ProtectionReport::from_checks(vec![mk(Category::Firewall, Status::Protected)]);
        let json = api_status(&report, &AgentPolicy::new(), &ScanEngine::Unavailable);
        assert!(!json.contains("hostname"), "{json}");
    }

    #[test]
    fn quarantine_registry_consistency_and_hash_panic_guard() {
        // Non-held entry naming stored bytes is rejected.
        let text = "# crabby-security quarantine v1\n1\tDeleted\t1\t3\t";
        let text = format!(
            "{text}{}\t/tmp/x\t/q/{}.quarantined\ttest\n",
            "a".repeat(64),
            "a".repeat(64)
        );
        assert!(QuarantineStore::parse(&text).is_err());
        // Relative original path rejected.
        let text = format!(
            "# crabby-security quarantine v1\n1\tHeld\t1\t3\t{}\trelative/x\t\ttest\n",
            "a".repeat(64)
        );
        assert!(QuarantineStore::parse(&text).is_err());
        // Malformed public hash must not panic slicing.
        let mut store = QuarantineStore::new();
        store.entries.push(QuarantineEntry {
            id: 1,
            state: QuarantineState::Held,
            quarantined_unix: 1,
            size: 3,
            sha256: "\u{20ac}".repeat(10),
            original_path: PathBuf::from("/tmp/x"),
            stored_path: Some(PathBuf::from("/q/x.quarantined")),
            reason: "t".into(),
        });
        assert_eq!(store.verify_held().tampered, vec![1]);
        assert!(store.restore(1).is_err());
        assert!(store.delete(1).is_err());
    }

    #[test]
    fn proof36_security_stores_strict_escapes_and_canonical_numbers() {
        // Foreign escape in audit actor decodes to the hashed text
        // under loose unesc, so the chain verifies over a line the
        // writer never emitted.
        let mut log = AuditLog::new();
        log.append("actor", "act", "target", &Decision::Allow, "ok");
        let good = log.serialize();
        assert!(AuditLog::parse(&good.replace("actor", r"act\or")).is_err());
        assert!(AuditLog::parse(&good.replacen("\n1\t", "\n001\t", 1)).is_err());
        // Quarantine path identity must not be rewritten by \q.
        let sha = "a".repeat(64);
        let row = |id: &str, t: &str, size: &str, sha: &str, orig: &str| {
            format!(
                "# crabby-security quarantine v1\n{id}\tHeld\t{t}\t{size}\t{sha}\t{orig}\t\ttest\n"
            )
        };
        assert!(QuarantineStore::parse(&row("1", "1", "3", &sha, r"/tmp/\qx")).is_err());
        assert!(QuarantineStore::parse(&row("001", "1", "3", &sha, "/tmp/x")).is_err());
        assert!(QuarantineStore::parse(&row("+1", "1", "3", &sha, "/tmp/x")).is_err());
        assert!(QuarantineStore::parse(&row("1", "-1", "3", &sha, "/tmp/x")).is_err());
        assert!(QuarantineStore::parse(&row("1", "1", "003", &sha, "/tmp/x")).is_err());
        assert!(QuarantineStore::parse(&row("1", "1", "3", &"A".repeat(64), "/tmp/x")).is_err());
        assert!(QuarantineStore::parse(&row("1", "1", "3", &sha, "/tmp/x")).is_ok());
        // Relative backup-jobs bases must not resolve in cwd.
        let rel = |v: &str| Some(std::ffi::OsString::from(v));
        assert_eq!(
            backup_jobs_path_from(rel("jobs.txt"), rel("cfg"), rel("app"), rel("home")),
            None
        );
        assert!(backup_jobs_path_from(rel("/x/jobs.txt"), None, None, None).is_some());
        // Agent-policy expiry is writer-canonical too (in an
        // otherwise exact writer file, proof163).
        let scope = AgentScope::ALL.iter().find(|s| s.delegable()).unwrap();
        let mut policy = AgentPolicy::new();
        policy.set_granted(*scope, true).unwrap();
        policy
            .set_grant_expiry(*scope, Some(9_999_999_999))
            .unwrap();
        let good = policy.serialize();
        for exp in ["+9999999999", "09999999999", "-1"] {
            let text = good.replacen("9999999999", exp, 1);
            assert!(AgentPolicy::parse_serialized(&text).is_err(), "{exp}");
        }
    }

    #[test]
    fn parse_kv_last_wins_and_comments() {
        let text = "export A=1\nA=2 # note\n# B=3\nB='x y'\n";
        assert_eq!(parse_kv(text, "A").as_deref(), Some("2"));
        assert_eq!(parse_kv(text, "B").as_deref(), Some("x y"));
    }
    #[test]
    fn proof58_kernel_lockdown_duplicate_and_noncanonical_int_not_protected() {
        let strong = |lockdown: &str, aslr: &str| {
            let lockdown = lockdown.to_string();
            let aslr = aslr.to_string();
            kernel_hardening_check(&move |rel| match rel {
                "proc/sys/kernel/randomize_va_space" => Some(aslr.clone()),
                "proc/sys/kernel/kptr_restrict" => Some("1".into()),
                "proc/sys/kernel/dmesg_restrict" => Some("1".into()),
                "proc/sys/kernel/unprivileged_bpf_disabled" => Some("2".into()),
                "proc/sys/kernel/yama/ptrace_scope" => Some("1".into()),
                "sys/kernel/security/lockdown" => Some(lockdown.clone()),
                "sys/kernel/security/lsm" => Some("lockdown,capability,apparmor".into()),
                _ => None,
            })
            .status
        };
        assert_ne!(
            strong("none [integrity] [none] confidentiality", "2"),
            Status::Protected
        );
        assert_ne!(
            strong("none [integrity] confidentiality", "+2"),
            Status::Protected
        );
        assert_ne!(
            strong("none [integrity] confidentiality", "02"),
            Status::Protected
        );
        assert_eq!(
            strong("none [integrity] confidentiality", "2"),
            Status::Protected
        );
    }
    #[test]
    fn proof58_score_duplicate_check_ids_do_not_inflate() {
        let mut checks: Vec<Check> = (0..20)
            .map(|_| {
                Check::new(
                    "firewall",
                    Category::Firewall,
                    "t",
                    Status::Protected,
                    "d",
                    "e",
                    None,
                )
            })
            .collect();
        checks.push(Check::new(
            "updates",
            Category::Updates,
            "t",
            Status::AtRisk,
            "d",
            "e",
            None,
        ));
        let s = score_checks(&checks);
        assert_eq!((s.protected, s.at_risk, s.total), (1, 1, 2));
        assert_ne!(s.grade(), "Strong");
    }
    #[test]
    fn proof58_sanitize_strips_more_format_chars() {
        assert_eq!(
            sanitize_display("a\u{2060}b\u{00ad}c\u{061c}d\u{180e}e", 64),
            "abcde"
        );
    }
}

#[cfg(test)]
mod chunk3_run_bounded_tests {
    #[cfg(unix)]
    #[test]
    fn grandchild_holding_pipe_does_not_hang() {
        let started = std::time::Instant::now();
        let result = super::run_bounded(
            std::path::Path::new("/bin/sh"),
            &["-c", "(sleep 10) & echo done"],
            None,
            5,
        );
        assert!(result.is_err(), "{result:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(8));
    }

    #[cfg(unix)]
    #[test]
    fn truncated_stdout_is_error_not_partial_parse() {
        let result = super::run_bounded(
            std::path::Path::new("/bin/sh"),
            &[
                "-c",
                "i=0; while [ $i -lt 20000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; i=$((i+1)); done",
            ],
            None,
            20,
        );
        assert!(result.is_err(), "truncated output must not parse");
    }

    #[cfg(unix)]
    #[test]
    fn stderr_spew_does_not_false_timeout() {
        let (out, code) = super::run_bounded(
            std::path::Path::new("/bin/sh"),
            &[
                "-c",
                "i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done; echo done",
            ],
            None,
            20,
        )
        .unwrap();
        assert_eq!(code, Some(0));
        assert!(out.contains("done"), "{out}");
    }
}

#[cfg(test)]
mod proof87_tests {
    use super::*;

    #[test]
    fn proof87_parse_kv_format_spoof_and_late_assignment() {
        // Sanitizing must not mint the canonical value the real
        // config parser never saw.
        assert_ne!(
            parse_kv("ENABLED=y\u{200b}es\n", "ENABLED").as_deref(),
            Some("yes")
        );
        assert_ne!(
            parse_kv(
                "AutomaticLoginEnable=tr\u{3164}ue\n",
                "AutomaticLoginEnable"
            )
            .as_deref(),
            Some("true")
        );
        let mut text = "ENABLED=yes\n".to_string();
        for _ in 0..10_001 {
            text.push_str("FILLER=1\n");
        }
        text.push_str("ENABLED=no\n");
        assert_eq!(parse_kv(&text, "ENABLED").as_deref(), Some("no"));
    }

    #[test]
    fn proof121_parse_kv_noncanonical_key_not_masked() {
        // A later assignment whose key only matches after
        // stripping BOM/format characters (or a tab after
        // `export`) must not be ignored: that let an early
        // ENABLED=yes mask the later no. It poisons the value
        // instead, so exact comparisons fail.
        for later in [
            "\u{feff}ENABLED=no\n",
            "ENABLED\u{200b}=no\n",
            "EN\u{3164}ABLED=no\n",
            "export\tENABLED=no\n",
        ] {
            let text = format!("ENABLED=yes\n{later}");
            let v = parse_kv(&text, "ENABLED");
            assert_ne!(v.as_deref(), Some("yes"), "{later:?} masked");
            assert_ne!(v.as_deref(), Some("no"), "{later:?} minted");
            assert!(
                v.as_deref().is_some_and(|v| v.starts_with('\u{fffd}')),
                "{later:?} not marked: {v:?}"
            );
        }
        // Non-canonical key alone never mints the canonical value.
        assert_ne!(
            parse_kv("\u{feff}ENABLED=yes\n", "ENABLED").as_deref(),
            Some("yes")
        );
        // Canonical forms still parse, last wins.
        assert_eq!(
            parse_kv("ENABLED=yes\nexport ENABLED=no\n", "ENABLED").as_deref(),
            Some("no")
        );
    }

    #[test]
    fn proof121_clamscan_conflicts_not_detected() {
        // Exit 1 with a co-present OK or ERROR line disagrees
        // with itself: not a clean Detected verdict.
        for text in [
            "/tmp/a: Win.Test FOUND\n/tmp/b: OK\n",
            "/tmp/b: OK\n/tmp/a: Win.Test FOUND\n",
            "/tmp/a: Win.Test FOUND\n/tmp/b: Can't open file ERROR\n",
        ] {
            assert!(
                matches!(
                    parse_clamscan_output(text, Some(1)),
                    ScanVerdict::Error { .. }
                ),
                "{text:?}"
            );
        }
        // Conflicting signatures for one scanned file: the
        // last must not silently win.
        assert!(matches!(
            parse_clamscan_output("/tmp/a: Win.One FOUND\n/tmp/a: Win.Two FOUND\n", Some(1)),
            ScanVerdict::Error { .. }
        ));
        // Identical duplicate FOUND lines still detect.
        assert!(matches!(
            parse_clamscan_output("/tmp/a: Win.One FOUND\n/tmp/a: Win.One FOUND\n", Some(1)),
            ScanVerdict::Detected { .. }
        ));
        // Over-long signature is refused, not truncated into a
        // different signature name.
        let long = format!("/tmp/a: {} FOUND\n", "A".repeat(129));
        assert!(matches!(
            parse_clamscan_output(&long, Some(1)),
            ScanVerdict::Error { .. }
        ));
        // Signature names carry no whitespace/format characters;
        // sanitizing must not mint a clean name.
        for sig in ["Win.\u{200b}Test", "Win Test", "Win.Test\u{3164}"] {
            let text = format!("/tmp/a: {sig} FOUND\n");
            assert!(
                matches!(
                    parse_clamscan_output(&text, Some(1)),
                    ScanVerdict::Error { .. }
                ),
                "{sig:?}"
            );
        }
    }

    #[test]
    fn proof87_sanitize_display_extended_format_set() {
        let spoof =
            "Ba\u{034f}n\u{17b4}k\u{2800}\u{3164}\u{fe0f}\u{ffa0}\u{fffc}\u{e0001}\u{e0020}";
        assert_eq!(sanitize_display(spoof, 64), "Bank");
    }

    #[test]
    fn proof87_clamscan_tail_beyond_line_cap_not_clean() {
        let mut text = "/tmp/a: OK\n".to_string();
        for _ in 0..1001 {
            text.push_str("filler\n");
        }
        text.push_str("/tmp/b: Can't open file ERROR\n");
        assert!(!matches!(
            parse_clamscan_output(&text, Some(0)),
            ScanVerdict::NoDetection { .. }
        ));
        let huge = format!("/tmp/a: OK\n{}", "x".repeat(1024 * 1024));
        assert!(!matches!(
            parse_clamscan_output(&huge, Some(0)),
            ScanVerdict::NoDetection { .. }
        ));
    }

    #[test]
    fn proof87_quarantine_guard_windows_rooted_and_decorated() {
        for path in [
            r"\Windows\System32\evil.exe",
            r"C:Windows\System32\evil.exe",
            r"C:\Windows.\System32\evil.exe",
            r"C:\Windows \System32\evil.exe",
            "/Program Files/App/evil.exe",
            r"\Program Files (x86)\App\evil.exe",
        ] {
            assert!(
                quarantine_guard(Path::new(path)).is_err(),
                "{path} must be refused"
            );
        }
    }

    #[test]
    fn proof87_user_for_uid_incoherent_passwd_not_identity() {
        // Duplicate uid with different names is ambiguous.
        assert_eq!(
            user_for_uid(
                "alice:x:1000:1000::/home/a:/bin/sh\nmallory:x:1000:1000::/home/m:/bin/sh\n",
                1000
            ),
            None
        );
        // Non-canonical uid field and short records are not passwd.
        assert_eq!(
            user_for_uid("alice:x:+1000:1000::/home/a:/bin/sh\n", 1000),
            None
        );
        assert_eq!(
            user_for_uid("alice:x:01000:1000::/home/a:/bin/sh\n", 1000),
            None
        );
        assert_eq!(user_for_uid("alice:x:1000\n", 1000), None);
        // Format-char name must not sanitize into a clean identity.
        assert_eq!(
            user_for_uid("al\u{3164}ice:x:1000:1000::/home/a:/bin/sh\n", 1000),
            None
        );
        assert_eq!(
            user_for_uid("alice:x:1000:1000::/home/a:/bin/sh\n", 1000).as_deref(),
            Some("alice")
        );
    }

    #[test]
    fn proof87_backup_jobs_tail_and_format_identity() {
        let mut text = "job a\ndestination /tmp/b\nschedule daily 02:00\n".to_string();
        for _ in 0..100_001 {
            text.push_str("# filler\n");
        }
        text.push_str("bogus line\n");
        assert_eq!(
            backup_check_from_jobs(Some(&text), "fixture").status,
            Status::Attention
        );
        let spoof = "job a\u{3164}\ndestination /tmp/b\nschedule daily 02:00\n";
        assert_eq!(
            backup_check_from_jobs(Some(spoof), "fixture").status,
            Status::Attention
        );
        let empty_source = "job a\nsource \ndestination /tmp/b\nschedule daily 02:00\n";
        assert_eq!(
            backup_check_from_jobs(Some(empty_source), "fixture").status,
            Status::Attention
        );
    }

    #[test]
    fn proof87_registry_and_audit_require_writer_header() {
        assert!(QuarantineStore::parse("").is_err());
        assert!(QuarantineStore::parse("# crabby-security quarantine v1\n").is_ok());
        assert!(AuditLog::parse("").is_err());
        assert!(AuditLog::parse("# crabby-security audit v2\n").is_ok());
    }

    #[test]
    fn proof87_audit_parse_rejects_incoherent_fields() {
        // A self-consistent hash over fields append() would never
        // emit (empty/format-laden actor, oversized detail) is
        // still not a writer-produced record.
        for (actor, detail) in [
            ("", "ok"),
            ("al\u{3164}ice", "ok"),
            ("alice", "\u{1b}[31mforged"),
        ] {
            let hash = audit_hash(
                1,
                1_700_000_000,
                actor,
                "act",
                "t",
                "allow",
                detail,
                "genesis",
            );
            let text = format!(
                "# crabby-security audit v2\n1\t1700000000\t{}\tact\tt\tallow\t{}\tgenesis\t{hash}\n",
                esc(actor),
                esc(detail)
            );
            assert!(AuditLog::parse(&text).is_err(), "{actor:?} {detail:?}");
        }
        let detail = "x".repeat(MAX_AUDIT_FIELD + 1);
        let hash = audit_hash(
            1,
            1_700_000_000,
            "alice",
            "act",
            "t",
            "allow",
            &detail,
            "genesis",
        );
        let text = format!(
            "# crabby-security audit v2\n1\t1700000000\talice\tact\tt\tallow\t{detail}\tgenesis\t{hash}\n"
        );
        assert!(AuditLog::parse(&text).is_err());
    }

    #[test]
    fn proof87_api_health_and_granted_count_not_false_ready() {
        // Public score fields disagreeing with the checks must not
        // mint healthy=true over an AtRisk check.
        let mut report = ProtectionReport::from_checks(vec![Check::new(
            "firewall",
            Category::Firewall,
            "Firewall",
            Status::AtRisk,
            "off",
            "fixture",
            None,
        )]);
        report.score = Score {
            value: 100,
            protected: 1,
            attention: 0,
            at_risk: 0,
            unverified: 0,
            total: 1,
            missing_categories: 0,
        };
        assert!(api_health(&report).contains("\"healthy\":false"));
        // Expired grants are not live grants in the count either.
        let mut policy = AgentPolicy::new();
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        policy
            .set_grant_expiry(AgentScope::ReadStatus, Some(1))
            .unwrap();
        assert_eq!(policy.granted_count(), 0);
    }
}

#[cfg(test)]
mod proof103_tests {
    use super::*;
    #[test]
    fn proof103_security_canonical_extended_format_set() {
        for c in [
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(is_invisible_format_char(c), "U+{:04X}", c as u32);
            assert_eq!(sanitize_display(&format!("a{c}b"), 64), "ab");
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
            assert!(is_invisible_format_char(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_invisible_format_char('a')));
    }
}

#[cfg(test)]
mod proof163_tests {
    use super::*;

    #[test]
    fn proof163_agent_policy_exact_writer_grammar() {
        let mut policy = AgentPolicy::new();
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        policy
            .set_grant_expiry(AgentScope::ReadStatus, Some(2_000))
            .unwrap();
        let good = policy.serialize();
        assert!(AgentPolicy::parse_serialized(&good).is_ok());
        let mut lines: Vec<&str> = good.lines().collect();
        lines.swap(1, 3);
        let reordered = format!("{}\n", lines.join("\n"));
        // Expiry row moved before its grant row.
        let expiry_first = good.replacen(
            "security.status.read=1\nsecurity.status.read.expires=2000\n",
            "security.status.read.expires=2000\nsecurity.status.read=1\n",
            1,
        );
        for bad in [
            good.replace('\n', "\r\n"),
            good.trim_end().to_string(),
            format!("{good}\n"),
            format!("# extra\n{good}"),
            good.replacen("security.status.read=1", "security.status.read = 1", 1),
            good.replacen("security.checks.list=0\n", "", 1),
            reordered,
            expiry_first,
            "security.status.read=1\n".to_string(),
        ] {
            assert!(AgentPolicy::parse_serialized(&bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod security3_tests {
    use super::*;

    fn check(id: &'static str, cat: Category, status: Status) -> Check {
        Check::new(id, cat, "t", status, "d", "e", None)
    }

    #[test]
    fn score_category_normalized_no_dilution() {
        // Ten Protected account checks cannot dilute one AtRisk
        // firewall: Firewall weight 3 at 0, Account weight 2 at
        // 1 => 40, not ~87.
        let mut checks = vec![check("fw", Category::Firewall, Status::AtRisk)];
        for i in 0..10 {
            // Distinct ids: dedupe is by (id, category).
            let id: &'static str = Box::leak(format!("acct{i}").into_boxed_str());
            checks.push(check(id, Category::Account, Status::Protected));
        }
        assert_eq!(score_checks(&checks).value, 40);
    }

    #[test]
    fn category_status_not_available_only_when_nothing_else() {
        let report = ProtectionReport::from_checks(vec![
            check("a", Category::Firewall, Status::Protected),
            check("b", Category::Firewall, Status::NotAvailable),
            check("c", Category::Updates, Status::NotAvailable),
            check("d", Category::Account, Status::Unknown),
            check("e", Category::Account, Status::NotAvailable),
        ]);
        assert_eq!(
            report.category_status(Category::Firewall),
            Status::Protected
        );
        assert_eq!(
            report.category_status(Category::Updates),
            Status::NotAvailable
        );
        assert_eq!(report.category_status(Category::Account), Status::Unknown);
        assert_eq!(
            report.category_status(Category::Backup),
            Status::NotAvailable
        );
    }

    #[test]
    fn json_escape_del_c1_bidi_and_astral() {
        let escaped = json_escape("a\u{7f}\u{85}\u{202e}\u{2028}\u{200b}b");
        assert_eq!(escaped, "a\\u007f\\u0085\\u202e\\u2028\\u200bb");
        // Astral format char (language tag) => surrogate pair.
        assert_eq!(json_escape("\u{e0001}"), "\\udb40\\udc01");
        assert_eq!(json_escape("plain"), "plain");
    }

    #[test]
    fn api_payloads_capped() {
        let checks: Vec<Check> = (0..300)
            .map(|i| {
                let id: &'static str = Box::leak(format!("c{i}").into_boxed_str());
                Check::new(
                    id,
                    Category::Firewall,
                    "t".repeat(1000),
                    Status::Attention,
                    "d".repeat(5000),
                    "e".repeat(5000),
                    Some(format!("fix {i} {}", "x".repeat(5000))),
                )
            })
            .collect();
        let report = ProtectionReport::from_checks(checks);
        let listed = api_list_checks(&report);
        assert!(listed.contains("\"total\":300"), "{listed:.200}");
        assert!(listed.contains("\"truncated\":true"));
        assert!(listed.len() < 300_000, "{}", listed.len());
        let recs = api_recommendations(&report);
        assert!(recs.contains("\"truncated\":true"));
        assert!(recs.len() < 100_000, "{}", recs.len());
    }

    #[test]
    fn audit_redacts_secrets_and_canonicalizes_actor() {
        let mut log = AuditLog::new();
        log.append(
            "agent-1",
            "security.scan.file",
            "https://x.test/?token=hunter2&ok=1",
            &Decision::Allow,
            "ran mysql -phunter2 with Authorization: Bearer abcdefgh12345678 and password=hunter2",
        );
        let e = &log.entries()[0];
        assert!(!e.target.contains("hunter2"), "{}", e.target);
        assert!(!e.detail.contains("hunter2"), "{}", e.detail);
        assert!(!e.detail.contains("abcdefgh12345678"), "{}", e.detail);
        assert!(e.detail.contains("[redacted]"));
        // Ordinary prose is not mangled.
        log.append("user", "act", "t", &Decision::Allow, "basic checks passed");
        assert_eq!(log.entries()[1].detail, "basic checks passed");
        // Non-identifier actors do not pose as identities.
        log.append("Evil Actor\nroot", "act", "t", &Decision::Allow, "x");
        assert_eq!(log.entries()[2].actor, "unknown-actor");
        log.verify().unwrap();
        // Redacted entries still parse (writer-canonical).
        assert!(AuditLog::parse(&log.serialize()).is_ok());
    }

    #[test]
    fn audit_append_caps_at_max_entries() {
        let mut log = AuditLog::new();
        assert!(log.append_local("act", "t", "d"));
        let head = log.entries()[0].clone();
        while log.entries.len() < MAX_AUDIT_ENTRIES {
            log.entries.push(head.clone());
        }
        assert!(!log.append_local("act2", "t", "d"));
        assert_eq!(log.entries().len(), MAX_AUDIT_ENTRIES);
    }

    #[test]
    fn confirmation_token_bound_single_use() {
        let mut policy = AgentPolicy::new();
        policy.set_granted(AgentScope::RunScan, true).unwrap();
        let mut audit = AuditLog::new();
        let (decision, token) = policy.request_confirmation(
            "security.scan.file",
            true,
            "agent-1",
            "/tmp/a.bin",
            &mut audit,
        );
        assert!(matches!(decision, Decision::NeedsConfirmation(_)));
        let mut token = token.expect("write scope mints a token");
        // Wrong target: denied, token not burned.
        assert!(matches!(
            policy.authorize_with_token(
                &mut token,
                "security.scan.file",
                true,
                "agent-1",
                "/tmp/other.bin",
                &mut audit
            ),
            Decision::Deny(_)
        ));
        assert!(!token.is_consumed());
        // Exact triple: allowed once.
        assert_eq!(
            policy.authorize_with_token(
                &mut token,
                "security.scan.file",
                true,
                "agent-1",
                "/tmp/a.bin",
                &mut audit
            ),
            Decision::Allow
        );
        assert!(matches!(
            policy.authorize_with_token(
                &mut token,
                "security.scan.file",
                true,
                "agent-1",
                "/tmp/a.bin",
                &mut audit
            ),
            Decision::Deny(_)
        ));
        // Revoked after minting: denied at spend time.
        let (_, token2) = policy.request_confirmation(
            "security.scan.file",
            true,
            "agent-1",
            "/tmp/a.bin",
            &mut audit,
        );
        let mut token2 = token2.unwrap();
        policy.set_granted(AgentScope::RunScan, false).unwrap();
        assert!(matches!(
            policy.authorize_with_token(
                &mut token2,
                "security.scan.file",
                true,
                "agent-1",
                "/tmp/a.bin",
                &mut audit
            ),
            Decision::Deny(_)
        ));
        audit.verify().unwrap();
    }

    #[test]
    fn privacy_fail_closed_variants() {
        for text in [
            "unknown-toggle=1\n",
            "agent-api=2\n",
            "agent-api =1\n",
            "telemetry=1\n",
            "",
            "# only a comment\n",
        ] {
            let mut p = PrivacySettings::new();
            p.set("agent-api", true).unwrap();
            p.apply_serialized(text);
            assert!(!p.get("agent-api").unwrap().enabled, "{text:?}");
        }
        // Over 1000 lines resets even if every line is a comment.
        let mut p = PrivacySettings::new();
        p.set("agent-api", true).unwrap();
        p.apply_serialized(&"# c\n".repeat(1001));
        assert!(!p.get("agent-api").unwrap().enabled);
        // Writer output round-trips through apply_serialized.
        let mut q = PrivacySettings::new();
        q.set("agent-api", true).unwrap();
        let text = q.serialize();
        let mut r = PrivacySettings::new();
        r.apply_serialized(&text);
        assert!(r.get("agent-api").unwrap().enabled);
        // Serialize dedupes injected duplicate rows.
        let dup = r.toggles[0].clone();
        r.toggles.push(dup);
        assert_eq!(r.serialize().matches("telemetry=").count(), 1);
    }

    #[test]
    fn grant_expiry_negative_and_regrant() {
        let mut policy = AgentPolicy::new();
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        assert!(policy
            .set_grant_expiry(AgentScope::ReadStatus, Some(-1))
            .is_err());
        policy
            .set_grant_expiry(AgentScope::ReadStatus, Some(1))
            .unwrap();
        assert!(!policy.is_granted_at(AgentScope::ReadStatus, 2));
        // Re-granting clears the dead expiry.
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        assert_eq!(
            policy
                .permission(AgentScope::ReadStatus)
                .unwrap()
                .expires_at_unix(),
            None
        );
        assert!(policy.is_granted_at(AgentScope::ReadStatus, now_unix() as i64));
    }

    #[test]
    fn record_validates_hash_and_stored_naming() {
        let mut store = QuarantineStore::new();
        let base = FileHash {
            path: PathBuf::from("/tmp/x.bin"),
            size: 3,
            sha256: "ab".repeat(32),
        };
        assert!(store.record(&base, None, "ok") > 0);
        let upper = FileHash {
            sha256: "AB".repeat(32),
            ..base.clone()
        };
        assert_eq!(store.record(&upper, None, "x"), 0);
        let relative = FileHash {
            path: PathBuf::from("x.bin"),
            ..base.clone()
        };
        assert_eq!(store.record(&relative, None, "x"), 0);
        let bad_stored = PathBuf::from("/q/not-the-hash.quarantined");
        assert_eq!(store.record(&base, Some(bad_stored), "x"), 0);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = FileHash {
                path: PathBuf::from(std::ffi::OsString::from_vec(vec![
                    b'/', b't', b'm', b'p', b'/', 0xff,
                ])),
                ..base.clone()
            };
            assert_eq!(store.record(&non_utf8, None, "x"), 0);
        }
    }

    #[test]
    fn unattended_upgrades_exact_lines_only() {
        assert!(unattended_upgrades_enabled(
            "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
        ));
        assert!(!unattended_upgrades_enabled(
            "// APT::Periodic::Unattended-Upgrade \"1\";\n"
        ));
        assert!(!unattended_upgrades_enabled(
            "# APT::Periodic::Unattended-Upgrade \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n"
        ));
        assert!(!unattended_upgrades_enabled(
            "APT::Periodic::Unattended-Upgrade::DevRelease \"1\";\n"
        ));
        // Last exact assignment wins.
        assert!(!unattended_upgrades_enabled(
            "APT::Periodic::Unattended-Upgrade \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n"
        ));
    }

    #[test]
    fn autologin_section_aware() {
        let gdm = "[security]\nAutomaticLoginEnable=true\n[daemon]\nAutomaticLoginEnable=false\n";
        assert_eq!(
            ini_section_value(gdm, "daemon", "AutomaticLoginEnable").as_deref(),
            Some("false")
        );
        let lightdm = "[LightDM]\nautologin-user=alice\n[Seat:*]\n# autologin-user=bob\n";
        assert_eq!(ini_section_value(lightdm, "Seat:*", "autologin-user"), None);
        let sddm = "[General]\nUser=alice\n[Autologin]\nSession=plasma\n";
        assert_eq!(ini_section_value(sddm, "Autologin", "User"), None);
        let sddm2 = "[Autologin]\nUser=alice\n";
        assert_eq!(
            ini_section_value(sddm2, "Autologin", "User").as_deref(),
            Some("alice")
        );
    }

    #[test]
    fn probe_agent_api_dormant_when_disabled() {
        let mut policy = AgentPolicy::new();
        policy.set_granted(AgentScope::RunScan, true).unwrap();
        let off = probe_agent_api(&policy, false);
        assert_eq!(off.status, Status::Protected);
        assert!(off.detail.contains("dormant"), "{}", off.detail);
        let on = probe_agent_api(&policy, true);
        assert_eq!(on.status, Status::Attention);
    }

    #[test]
    fn args_mode_exclusivity_and_no_value_echo() {
        for bad in [
            vec!["--once", "--json"],
            vec!["--json", "--scan", "f"],
            vec!["--hash", "f", "--scan", "f"],
            vec!["--render", "x.png", "--once"],
            vec!["--help", "--once"],
            vec!["--once", "--theme", "dark"],
        ] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(parse_args(v.into_iter()).is_err(), "{bad:?}");
        }
        let err = parse_args(["--json=secretvalue"].map(String::from)).unwrap_err();
        assert!(!err.contains("secretvalue"), "{err}");
        let err = parse_args(["--secretvalue"].map(String::from)).unwrap_err();
        assert!(!err.contains("secretvalue"), "{err}");
        let err = parse_args(["secretvalue"].map(String::from)).unwrap_err();
        assert!(!err.contains("secretvalue"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_dir_and_size_guards() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-sec3-q-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("suspect.bin");
        std::fs::write(&f, b"payload").unwrap();
        let mut store = QuarantineStore::new();
        // System-tree quarantine destination refused.
        assert!(store
            .quarantine_file(&f, Path::new("/usr/quarantine"), "x")
            .is_err());
        assert!(f.exists());
        // Symlink ancestor refused.
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = dir.join("linkdir");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(store
            .quarantine_file(&f, &link.join("quarantine"), "x")
            .is_err());
        assert!(f.exists());
        // Group-writable designated dir is tightened + verified.
        let qdir = dir.join("quarantine");
        std::fs::create_dir_all(&qdir).unwrap();
        std::fs::set_permissions(&qdir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let id = store.quarantine_file(&f, &qdir, "x").unwrap();
        assert_eq!(
            std::fs::metadata(&qdir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Delete refuses tampered bytes (same size, wrong hash).
        let stored = store.entries[0].stored_path.clone().unwrap();
        std::fs::write(&stored, b"PAYLOAD").unwrap();
        assert!(store.delete(id).is_err());
        assert!(stored.exists());
        assert_eq!(store.entries[0].state, QuarantineState::Held);
        // Oversize (sparse) source refused before any move.
        let big = dir.join("big.bin");
        let file = std::fs::File::create(&big).unwrap();
        file.set_len(MAX_HASH_FILE_BYTES + 1).unwrap();
        drop(file);
        assert!(store.quarantine_file(&big, &qdir, "x").is_err());
        assert!(big.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn restore_refuses_symlink_parent() {
        let dir = std::env::temp_dir().join(format!("crabby-sec3-r-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let f = sub.join("suspect.bin");
        std::fs::write(&f, b"payload").unwrap();
        let qdir = dir.join("quarantine");
        let mut store = QuarantineStore::new();
        let id = store.quarantine_file(&f, &qdir, "x").unwrap();
        std::fs::remove_dir_all(&sub).unwrap();
        let elsewhere = dir.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &sub).unwrap();
        assert!(store.restore(id).is_err());
        assert!(!elsewhere.join("suspect.bin").exists());
        assert_eq!(store.entries[0].state, QuarantineState::Held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn verify_held_unverifiable_vs_missing() {
        let dir = std::env::temp_dir().join(format!("crabby-sec3-v-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let qdir = dir.join("quarantine");
        std::fs::create_dir_all(&qdir).unwrap();
        // Stored file present but over the hash cap: unverifiable,
        // not missing.
        let hash = "cd".repeat(32);
        let stored = qdir.join(format!("{hash}-1-1.quarantined"));
        let file = std::fs::File::create(&stored).unwrap();
        file.set_len(MAX_HASH_FILE_BYTES + 1).unwrap();
        drop(file);
        let mut store = QuarantineStore::new();
        store.quarantine_dir = Some(qdir.clone());
        store.entries.push(QuarantineEntry {
            id: 7,
            original_path: dir.join("big.bin"),
            stored_path: Some(stored.clone()),
            sha256: hash,
            size: MAX_HASH_FILE_BYTES + 1,
            reason: "x".into(),
            quarantined_unix: 0,
            state: QuarantineState::Held,
        });
        let report = store.verify_held();
        assert_eq!(report.unverifiable, vec![7], "{}", report.summary());
        assert!(report.missing.is_empty());
        std::fs::remove_file(&stored).unwrap();
        assert_eq!(store.verify_held().missing, vec![7]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_and_parent_dir_guards() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-sec3-io-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("state.txt");
        std::fs::write(&f, b"secret").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            read_bounded(&f, 1024).is_err(),
            "group/other-readable refused"
        );
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_bounded(&f, 1024).unwrap().unwrap(), b"secret");
        // Hardlink refused.
        let link = dir.join("state-link.txt");
        std::fs::hard_link(&f, &link).unwrap();
        assert!(read_bounded(&f, 1024).is_err(), "hardlinked state refused");
        std::fs::remove_file(&link).unwrap();
        // ensure_parent_dir: symlink component refused.
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let slink = dir.join("slink");
        std::os::unix::fs::symlink(&real, &slink).unwrap();
        assert!(ensure_parent_dir(&slink.join("state.txt")).is_err());
        // Other-writable (non-sticky) component refused.
        let open = dir.join("open");
        std::fs::create_dir_all(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(ensure_parent_dir(&open.join("state.txt")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_bounded_bytes_truncation_signalled() {
        let dir = std::env::temp_dir().join(format!("crabby-sec3-rb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("data.bin");
        std::fs::write(&f, b"0123456789").unwrap();
        assert_eq!(
            read_bounded_bytes_capped(&f, 4).unwrap(),
            (b"0123".to_vec(), true)
        );
        assert_eq!(read_bounded_bytes(&f, 4), None);
        assert_eq!(read_bounded_bytes(&f, 10).unwrap(), b"0123456789");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_cmd_scrubs_environment() {
        let out = run_bounded_cmd(
            "sh",
            &[
                "-c",
                "printf '[%s][%s]' \"$HOME\" \"$DBUS_SESSION_BUS_ADDRESS\"",
            ],
            std::time::Duration::from_secs(10),
            4096,
        )
        .unwrap();
        assert!(out.success(), "{}", out.stderr_text());
        assert_eq!(out.stdout_text(), "[][]");
    }

    #[cfg(unix)]
    #[test]
    fn render_hardlink_refused_and_mode_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-sec3-png-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let png = encode_png_argb(&[0xff11_2233], 1, 1);
        let dest = dir.join("shot.png");
        write_render_png(dest.to_str().unwrap(), &png).unwrap();
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Hardlinked destination refused; alias untouched.
        let alias = dir.join("alias.png");
        std::fs::hard_link(&dest, &alias).unwrap();
        let before = std::fs::read(&alias).unwrap();
        assert!(write_render_png(dest.to_str().unwrap(), &png).is_err());
        assert_eq!(std::fs::read(&alias).unwrap(), before);
        // Symlink above a missing component refused.
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = dir.join("linkdir");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(write_render_png(link.join("new/sub/shot.png").to_str().unwrap(), &png).is_err());
        assert!(!real.join("new").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod security4_tests {
    use super::*;

    #[test]
    fn redaction_covers_auth_json_and_url_userinfo() {
        for (input, secret) in [
            ("Authorization:Bearer abcdefghijklmnop", "abcdefghijklmnop"),
            ("token=\tsupersecretvalue", "supersecretvalue"),
            ("{\"password\": \"hunter2hunter2\"}", "hunter2hunter2"),
            ("password: correcthorsebattery", "correcthorsebattery"),
            ("https://user:p4ssw0rdvalue@example.com/x", "p4ssw0rdvalue"),
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains(secret), "{input} -> {out}");
            assert!(out.contains("[redacted]"), "{input} -> {out}");
        }
        // Ordinary prose is not mangled.
        assert_eq!(redact_secrets("basic checks passed"), "basic checks passed");
    }

    #[test]
    fn confirmation_refuses_overlong_or_control_target() {
        let mut policy = AgentPolicy::new();
        policy
            .set_granted(AgentScope::ManageQuarantine, true)
            .unwrap();
        let mut audit = AuditLog::new();
        let long = "x".repeat(600);
        let (_, token) = policy.request_confirmation(
            "security.quarantine.delete",
            true,
            "agent",
            &long,
            &mut audit,
        );
        assert!(token.is_none());
        let (_, token) = policy.request_confirmation(
            "security.quarantine.delete",
            true,
            "agent",
            "/tmp/a\nb",
            &mut audit,
        );
        assert!(token.is_none());
    }
}

#[cfg(test)]
mod security5_tests {
    use super::*;

    #[test]
    fn redaction_whitespace_auth_and_token_userinfo() {
        for (input, secret) in [
            (
                "Authorization: Bearer abc:defghijklmnop",
                "abc:defghijklmnop",
            ),
            ("password = hunter2hunter2", "hunter2hunter2"),
            ("{\"password\" : \"hunter2hunter2\"}", "hunter2hunter2"),
            (
                "https://ghp_tokenvalue123@example.com/x",
                "ghp_tokenvalue123",
            ),
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains(secret), "{input} -> {out}");
        }
    }

    #[test]
    fn backup_source_required_and_evidence_sanitized() {
        let no_source = "job a\ndestination /backup\nschedule hourly\nenabled true\n";
        assert_eq!(
            backup_check_from_jobs(Some(no_source), "ev").status,
            Status::Attention
        );
        let dup_source = "job a\nsource /home\nsource /etc\ndestination /backup\nschedule hourly\n";
        assert_eq!(
            backup_check_from_jobs(Some(dup_source), "ev").status,
            Status::Attention
        );
        let c = backup_check_from_jobs(None, "path\nforged\u{202e}line");
        assert!(!c.evidence.contains('\n') && !c.evidence.contains('\u{202e}'));
    }

    #[test]
    fn quarantine_parse_refuses_oversize_entry() {
        let text = format!(
            "# crabby-security quarantine v1\n1\tHeld\t100\t{}\t{}\t/tmp/a\t/tmp/q/{}.quarantined\treason\n",
            MAX_HASH_FILE_BYTES + 1,
            "a".repeat(64),
            "a".repeat(64)
        );
        assert!(QuarantineStore::parse(&text).is_err());
    }
}

#[cfg(test)]
mod security6_tests {
    use super::*;
    #[test]
    fn audit_redaction_quoted_digest_and_short_bearer() {
        assert_eq!(
            redact_secrets("password=\"correct horse\" x"),
            "password=\"[redacted]\" x"
        );
        let d = redact_secrets("Authorization: Digest username=\"x\", response=\"abc123\"");
        assert!(!d.contains("abc123") && !d.contains("username"), "{d}");
        assert!(!redact_secrets("Bearer abc123").contains("abc123"));
        assert_eq!(redact_secrets("basic checks passed"), "basic checks passed");
    }
    #[test]
    fn audit_parse_refuses_unredacted_forgery() {
        let mut log = AuditLog::new();
        log.append("user", "act", "tgt", &Decision::Allow, "ok");
        let text = log.serialize();
        assert!(AuditLog::parse(&text).is_ok());
        // Forge a secret-bearing detail with a recomputed hash.
        let mut forged = AuditLog::new();
        forged.entries.push(AuditEntry {
            seq: 1,
            unix: now_unix(),
            actor: "bad actor".into(),
            action: "act".into(),
            target: "tgt".into(),
            decision: "allow".into(),
            detail: "password=hunter2".into(),
            prev_hash: "genesis".into(),
            hash: audit_hash(
                1,
                now_unix(),
                "bad actor",
                "act",
                "tgt",
                "allow",
                "password=hunter2",
                "genesis",
            ),
        });
        assert!(AuditLog::parse(&forged.serialize()).is_err());
    }
    #[test]
    fn separate_form_arg_value_capped() {
        let big = "x".repeat(8193);
        assert!(parse_args(["--hash".to_string(), big].into_iter()).is_err());
    }
}

#[cfg(test)]
mod security7_tests {
    use super::*;
    #[test]
    fn confirmation_empty_or_noncanonical_identity_denied() {
        let mut policy = AgentPolicy::new();
        policy
            .set_granted(AgentScope::ManageQuarantine, true)
            .unwrap();
        for (actor, target) in [
            ("", "/tmp/x"),
            ("alice bob", "/tmp/x"),
            ("agent", ""),
            ("agent", " /tmp/x"),
        ] {
            let mut audit = AuditLog::new();
            let (decision, token) = policy.request_confirmation(
                "security.quarantine.delete",
                true,
                actor,
                target,
                &mut audit,
            );
            assert!(
                matches!(decision, Decision::Deny(_)),
                "{actor:?} {target:?}: {decision:?}"
            );
            assert!(token.is_none());
        }
        let mut audit = AuditLog::new();
        let (decision, token) = policy.request_confirmation(
            "security.quarantine.delete",
            true,
            "agent",
            "/tmp/x",
            &mut audit,
        );
        assert!(matches!(decision, Decision::NeedsConfirmation(_)));
        assert!(token.is_some());
    }
    #[test]
    fn redaction_sweep_seven() {
        for (input, secret) in [
            ("Bearer\tabc123456789", "abc123456789"),
            ("Bearer abc%20def123456", "abc%20def123456"),
            ("Bearer abc:def123456", "abc:def123456"),
            ("api_key: hunter2hunter2", "hunter2hunter2"),
            ("{\"api_key\":\"hunter2hunter2\"}", "hunter2hunter2"),
            ("AWS_SECRET_ACCESS_KEY=hunter2hunter2", "hunter2hunter2"),
            ("--passwd hunter2hunter2", "hunter2hunter2"),
            ("--token hunter2hunter2", "hunter2hunter2"),
            ("password=abc;defsecret", "defsecret"),
            ("https://abcdefghijkl@example.com/", "abcdefghijkl"),
            ("(-psecretvalue)", "secretvalue"),
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains(secret), "{input} -> {out}");
        }
        assert_eq!(redact_secrets("basic checks passed"), "basic checks passed");
        assert_eq!(
            redact_secrets("basic understanding matters"),
            "basic understanding matters"
        );
    }
    #[test]
    fn quarantine_duplicate_id_and_nonutf8_refused() {
        let mut store = QuarantineStore::new();
        let hash = FileHash {
            path: PathBuf::from("/tmp/example.bin"),
            sha256: "a".repeat(64),
            size: 3,
        };
        let id = store.record(&hash, None, "password=hunter2hunter2");
        assert!(id > 0);
        assert!(!store.entries[0].reason.contains("hunter2"));
        let dup = store.entries[0].clone();
        store.entries.push(dup);
        assert!(store.restore(id).is_err());
        assert!(store.delete(id).is_err());
        assert!(store.verify_held().tampered.contains(&id));
        assert!(QuarantineStore::parse(&store.serialize()).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut store = QuarantineStore::new();
            let id = store.record(&hash, None, "test");
            store.entries[0].original_path =
                PathBuf::from(std::ffi::OsString::from_vec(vec![b'/', 0xff]));
            assert!(store.validate_serializable().is_err());
            assert!(QuarantineStore::parse(&store.serialize()).is_err());
            let _ = id;
        }
    }
    #[test]
    fn api_payloads_redact_cap_and_count() {
        let mut report = ProtectionReport::from_checks(vec![Check::new(
            "x",
            Category::Account,
            "t",
            Status::Attention,
            "detail token=hunter2hunter2",
            "evidence",
            None,
        )]);
        report.os = format!("os password=hunter2hunter2 {}", "x".repeat(500));
        let policy = AgentPolicy::new();
        let status = api_status(&report, &policy, &ScanEngine::Unavailable);
        assert!(!status.contains("hunter2"), "{status}");
        assert!(!status.contains(&"x".repeat(200)), "{status}");
        let checks = api_list_checks(&report);
        assert!(!checks.contains("hunter2"), "{checks}");
        let mut log = AuditLog::new();
        for _ in 0..3 {
            log.append("user", "act", "tgt", &Decision::Allow, "ok");
        }
        let tail = api_audit_tail(&log, 2);
        assert!(tail.contains("\"total\":3"), "{tail}");
        assert!(tail.contains("\"truncated\":true"), "{tail}");
    }
    #[test]
    fn snapshot_dir_shared_nonsticky_refused() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir()
                .join(format!("crabby-security-s7-snap-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(validate_snapshot_dir(&dir).is_err());
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(validate_snapshot_dir(&dir).is_ok());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(test)]
mod security_depth_hardening_tests {
    use super::*;

    #[test]
    fn format_split_secret_never_reaches_audit_or_api() {
        let mut log = AuditLog::new();
        log.append(
            "agent-1",
            "act",
            "tgt",
            &Decision::Allow,
            "pass\u{200b}word=hunter2 and client_secret=hunter3 Cookie: session=hunter4",
        );
        let e = &log.entries()[0];
        for secret in ["hunter2", "hunter3", "hunter4"] {
            assert!(!e.detail.contains(secret), "{}", e.detail);
        }
        assert!(AuditLog::parse(&log.serialize()).is_ok());
        let report = ProtectionReport::from_checks(vec![Check::new(
            "x",
            Category::Account,
            "t",
            Status::Attention,
            "pass\u{200b}word=hunter2",
            "evidence",
            None,
        )]);
        assert!(!api_list_checks(&report).contains("hunter2"));
        assert!(!format!("{:?}", report.checks[0]).contains("hunter2"));
        assert!(!format!("{report:?}").contains("hunter2"));
    }

    #[test]
    fn check_fields_capped_and_score_coherence_enforced() {
        let check = Check::new(
            "x",
            Category::Account,
            "t".repeat(5000),
            Status::Attention,
            format!("detail\u{202e}{}", "d".repeat(5000)),
            "e".repeat(5000),
            Some("   ".into()),
        );
        assert!(check.title.chars().count() <= 128);
        assert!(check.detail.chars().count() <= 2048);
        assert!(!check.detail.contains('\u{202e}'));
        assert!(check.evidence.chars().count() <= 256);
        assert!(check.recommendation.is_none());
        let forged = Score {
            value: 100,
            protected: 9,
            attention: 0,
            at_risk: 0,
            unverified: 0,
            total: 9,
            missing_categories: 0,
        };
        // Coherent counts can still grade; incoherent cannot.
        assert_eq!(forged.grade(), "Strong");
        let incoherent = Score { total: 1, ..forged };
        assert_eq!(incoherent.grade(), "Incomplete");
        assert!(!incoherent.healthy());
        assert!(incoherent.summary().contains("inconsistent"));
    }

    #[test]
    fn confirmation_refuses_secret_target_and_debug_redacts() {
        let mut policy = AgentPolicy::new();
        policy.set_granted(AgentScope::RunScan, true).unwrap();
        let mut audit = AuditLog::new();
        let (decision, token) = policy.request_confirmation(
            "security.scan.file",
            true,
            "agent-1",
            "/tmp/x?token=hunter2",
            &mut audit,
        );
        assert!(matches!(decision, Decision::Deny(_)));
        assert!(token.is_none());
        assert!(!audit.entries()[0].target.contains("hunter2"));
        let args = Args {
            scan: Some("/tmp/password=hunter2".into()),
            ..Args::default()
        };
        assert!(!format!("{args:?}").contains("hunter2"));
        let entry = AuditEntry {
            seq: 1,
            unix: 1,
            actor: "user".into(),
            action: "act".into(),
            target: "password=hunter2".into(),
            decision: "allow".into(),
            detail: "token=hunter2".into(),
            prev_hash: "genesis".into(),
            hash: "a".repeat(64),
        };
        assert!(!format!("{entry:?}").contains("hunter2"));
    }

    #[test]
    fn audit_serialized_len_exact_and_append_local_reports_full() {
        let mut log = AuditLog::new();
        assert!(log.append_local("act", "tgt", "detail with \\ backslash"));
        assert_eq!(log.serialized_len(), log.serialize().len());
        assert!(log.can_append());
        let parsed = AuditLog::parse(&log.serialize()).unwrap();
        assert_eq!(parsed.serialized_len(), log.serialized_len());
        // Missing final LF / CRLF is not writer grammar.
        assert!(AuditLog::parse(log.serialize().trim_end()).is_err());
        assert!(AuditLog::parse(&log.serialize().replace('\n', "\r\n")).is_err());
    }

    #[test]
    fn audit_byte_full_log_refuses_capacity_under_entry_cap() {
        // Byte-full but count-light: the exact shape that
        // slipped the old count-only quarantine gate.
        let mut log = AuditLog::new();
        assert!(log.append_local("act", "tgt", "detail"));
        log.serialized_bytes = MAX_AUDIT_SERIALIZED_BYTES - 10;
        assert!(log.entries().len() < MAX_AUDIT_ENTRIES);
        assert!(!log.can_append(), "one worst-case entry no longer fits");
        assert!(!log.can_append_n(2));
        let before = log.entries().len();
        assert!(
            !log.append_local("security.quarantine.intent", "/tmp/x", "sha256 abc"),
            "append_local must report the drop, not pretend success"
        );
        assert_eq!(log.entries().len(), before, "nothing was recorded");
        // Exactly one reserve unit of room: one entry fits,
        // a two-entry action (intent + outcome) does not.
        log.serialized_bytes = MAX_AUDIT_SERIALIZED_BYTES - MAX_AUDIT_ENTRY_BYTES;
        assert!(log.can_append());
        assert!(!log.can_append_n(2));
        log.serialized_bytes = MAX_AUDIT_SERIALIZED_BYTES - 2 * MAX_AUDIT_ENTRY_BYTES;
        assert!(log.can_append_n(2));
        // Count cap binds the same way.
        let mut log = AuditLog::new();
        assert!(log.append_local("act", "t", "d"));
        let head = log.entries()[0].clone();
        while log.entries.len() < MAX_AUDIT_ENTRIES - 1 {
            log.entries.push(head.clone());
        }
        assert!(log.can_append());
        assert!(!log.can_append_n(2));
    }

    #[test]
    fn fake_scan_engine_and_oversized_inputs_refused() {
        // /bin/true labelled as ClamAV must not mint a verdict.
        #[cfg(unix)]
        {
            let dir = std::env::temp_dir().join(format!(
                "crabby-security-fake-engine-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("sample.bin");
            std::fs::write(&file, b"payload").unwrap();
            let engine = ScanEngine::ClamAv {
                path: PathBuf::from("/bin/true"),
                version: "ClamAV 1.0".into(),
            };
            let result = scan_file(&file, &engine).unwrap();
            assert!(matches!(result.verdict, ScanVerdict::Error { .. }));
            assert!(!format!("{engine:?}").contains("hunter2"));
            let _ = std::fs::remove_dir_all(&dir);
        }
        assert!(utf8_args((0..2000).map(|_| std::ffi::OsString::from("--once"))).is_err());
        let mut privacy = PrivacySettings::new();
        privacy.set("agent-api", true).unwrap();
        privacy.apply_serialized(&"x".repeat(64 * 1024 + 1));
        assert!(!privacy.get("agent-api").unwrap().enabled);
        // Bounded sanitize: format-char flood stays capped.
        let flooded = format!("{}hello", "\u{200b}".repeat(100_000));
        assert!(sanitize_display(&flooded, 64).chars().count() <= 64);
    }

    #[test]
    fn quarantine_reason_and_stored_name_canonical() {
        let hash = "a".repeat(64);
        assert!(stored_name_ok(
            &hash,
            Path::new(&format!("/q/{hash}-123-4.quarantined"))
        ));
        assert!(!stored_name_ok(
            &hash,
            Path::new(&format!("/q/{hash}-anything.quarantined"))
        ));
        let text = format!(
            "# crabby-security quarantine v1\n1\tHeld\t100\t3\t{hash}\t/tmp/a\t/tmp/q/{hash}.quarantined\tpassword=hunter2\n"
        );
        assert!(QuarantineStore::parse(&text).is_err());
        assert!(QuarantineStore::parse(text.trim_end()).is_err());
    }
}
