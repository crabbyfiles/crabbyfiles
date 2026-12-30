//! Live tail/follow for plain log files: poll-based append reader.
//! Detects truncation/rotation (file shrank, or (device, inode)
//! changed on Unix) and restarts from the beginning, labelled via
//! `rotated`; a rotation to a symlink or to another owner's file
//! is refused. Each poll is byte- and line-capped and advances
//! only past consumed input. Partial last lines are held until
//! their newline arrives, so an event is never emitted
//! half-written. Read-only: never writes to or truncates the
//! followed file.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::{parse_log_text, Event};

pub struct TailWatcher {
    path: PathBuf,
    source_id: String,
    offset: u64,
    /// (device, inode) of the followed file on Unix; inode alone
    /// is not an identity across filesystems/mounts.
    identity: Option<(u64, u64)>,
    /// Owner uid of the followed file on Unix: a rotation to a
    /// file owned by someone else is refused, not followed.
    owner: Option<u32>,
    // Held as bytes: a multi-byte UTF-8 sequence split across
    // polls must decode whole, never as replacement chars.
    partial: Vec<u8>,
    /// The file was missing at the last poll: partial/pending
    /// state was cleared and the next appearance is a rotation
    /// restart (identity/owner are kept for the swap checks, so
    /// a recreated file cannot launder a new owner/symlink).
    missing: bool,
    next_id: u64,
    /// (dev,ino) of the symlink itself when the followed path
    /// was a symlink at open (legitimate, e.g. /var/log/syslog).
    /// A later symlink with a different identity — or any
    /// symlink where the path was a plain file — is a swap and
    /// is refused BEFORE opening, so the target is never read.
    link_identity: Option<(u64, u64)>,
    /// Canonical target path when the followed path was a
    /// symlink at open. A swap-to-secret / swap-back race
    /// restores the link identity, but the opened fd's
    /// identity then differs from this target's — checked on
    /// every poll so the secret is never read as a rotation.
    link_target: Option<PathBuf>,
    /// Last consumed bytes (up to 4 KiB) before `offset`:
    /// copy-truncate-and-regrow past the offset keeps identity
    /// and length plausible, but the consumed prefix changes.
    tail_bytes: Vec<u8>,
    /// Opened at EOF mid-line: discard through the first
    /// newline instead of emitting the completion as an event.
    discard_partial: bool,
}

#[derive(Default)]
pub struct TailBatch {
    pub events: Vec<Event>,
    /// True when rotation/truncation was detected this poll.
    pub rotated: bool,
    /// The followed file was missing this poll.
    pub missing: bool,
    /// An oversized unterminated line was flushed in chunks.
    pub continued: bool,
    /// Input contained invalid UTF-8 (lossily replaced).
    pub lossy: bool,
}

/// Events carry log message text: Debug shows the count and
/// flags only, never the events themselves.
impl std::fmt::Debug for TailBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailBatch")
            .field("events", &self.events.len())
            .field("rotated", &self.rotated)
            .field("missing", &self.missing)
            .field("continued", &self.continued)
            .field("lossy", &self.lossy)
            .finish()
    }
}

/// Per-poll caps: one poll never emits more than this many
/// lines/events, and the offset advances only past consumed
/// input, so a burst is drained over successive polls with
/// nothing dropped or duplicated.
const MAX_POLL_LINES: usize = 5000;
const MAX_POLL_BYTES: u64 = 1024 * 1024;
const MAX_PARTIAL: usize = 64 * 1024;

/// Open once, nonblocking on Unix (a FIFO swapped in must not
/// block), and let the caller fstat the fd: stat-then-open let
/// a swap change the file between check and read.
fn open_follow(path: &Path, nofollow: bool) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is O_EXCL
        // on macOS, so a FIFO would block the open there.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nofollow_flag = 0o400000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nofollow_flag = 0x0100;
        // A path that was a plain file at open is opened
        // no-follow forever: a swap-to-symlink/swap-back race
        // cannot make the fd a secret target.
        opts.custom_flags(if nofollow {
            nonblock | nofollow_flag
        } else {
            nonblock
        });
    }
    opts.open(path)
}

fn link_identity(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_symlink() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        Some((0, 0))
    }
}

enum LinkState {
    Plain,
    Link(Option<(u64, u64)>),
    Missing,
    Error,
}

fn link_state(path: &Path) -> LinkState {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => LinkState::Link(link_identity(path)),
        Ok(_) => LinkState::Plain,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => LinkState::Missing,
        Err(_) => LinkState::Error,
    }
}

fn display_path(path: &Path) -> String {
    crate::sanitize_terminal_text(&path.display().to_string(), 512)
}

fn identity_owner(meta: &std::fs::Metadata) -> (Option<(u64, u64)>, Option<u32>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        (Some((meta.dev(), meta.ino())), Some(meta.uid()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (None, None)
    }
}

/// For a followed symlink, the opened fd must be the file the
/// recorded canonical target names right now. This catches a
/// swap-to-another-file / swap-back race that restores the
/// link itself: the fd identity then differs from the
/// target's, and the foreign file is refused unread. A legit
/// rotation replacing the target at the same canonical path
/// passes (both identities are the new file's).
fn link_target_matches(path: &Path, target: &Path, fd_identity: Option<(u64, u64)>) -> bool {
    if std::fs::canonicalize(path).ok().as_deref() != Some(target) {
        return false;
    }
    match std::fs::metadata(target) {
        Ok(meta) => {
            let (identity, _) = identity_owner(&meta);
            identity.is_none() || identity == fd_identity
        }
        Err(_) => false,
    }
}

impl TailWatcher {
    /// Start following at end-of-file (only new lines), or from the
    /// start when `from_start` is set.
    pub fn open(path: &Path, source_id: &str, from_start: bool) -> Result<Self, String> {
        if source_id.is_empty()
            || source_id.len() > 4096
            || source_id
                .chars()
                .any(|c| c.is_control() || crate::is_format_spoof_char(c))
        {
            return Err("cannot follow: invalid source id".into());
        }
        let (link_id, plain) = match link_state(path) {
            LinkState::Plain => (None, true),
            LinkState::Link(id) => (id, false),
            LinkState::Missing => {
                return Err(format!("cannot follow {}: not found", display_path(path)))
            }
            LinkState::Error => {
                return Err(format!(
                    "cannot follow {}: cannot stat path",
                    display_path(path)
                ))
            }
        };
        let mut f = open_follow(path, plain)
            .map_err(|e| format!("cannot follow {}: {e}", display_path(path)))?;
        if !plain && link_identity(path) != link_id {
            return Err(format!(
                "cannot follow {}: path changed during open; refusing",
                display_path(path)
            ));
        }
        let meta = f
            .metadata()
            .map_err(|e| format!("cannot follow {}: {e}", display_path(path)))?;
        if !meta.is_file() {
            return Err(format!(
                "cannot follow {}: not a regular file",
                display_path(path)
            ));
        }
        let (identity, owner) = identity_owner(&meta);
        // Record and verify the symlink's canonical target:
        // the fd must be that target, not a file swapped in
        // and back out during the open.
        let link_target = if plain {
            None
        } else {
            let target = std::fs::canonicalize(path)
                .map_err(|e| format!("cannot follow {}: {e}", display_path(path)))?;
            if !link_target_matches(path, &target, identity) {
                return Err(format!(
                    "cannot follow {}: path changed during open; refusing",
                    display_path(path)
                ));
            }
            Some(target)
        };
        let offset = if from_start { 0 } else { meta.len() };
        // Fingerprint the consumed prefix and note a mid-line
        // EOF so its completion is not emitted standalone.
        let mut tail_bytes = Vec::new();
        let mut discard_partial = false;
        if offset > 0 {
            let start = offset.saturating_sub(4096);
            if f.seek(SeekFrom::Start(start)).is_ok() {
                let _ = f.by_ref().take(offset - start).read_to_end(&mut tail_bytes);
            }
            discard_partial = tail_bytes.last().is_some_and(|b| *b != b'\n');
        }
        Ok(TailWatcher {
            path: path.to_path_buf(),
            source_id: source_id.to_string(),
            offset,
            identity,
            owner,
            partial: Vec::new(),
            missing: false,
            next_id: 1,
            link_identity: link_id,
            link_target,
            tail_bytes,
            discard_partial,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read any appended complete lines. Missing file (mid-rotation)
    /// is an empty batch, not an error, and clears held partial/
    /// pending state; other IO errors surface. State is committed
    /// only after a fully successful poll: an error leaves the
    /// watcher exactly as it was, so the next poll retries the
    /// same input instead of skipping or duplicating it.
    pub fn poll(&mut self) -> Result<TailBatch, String> {
        // Symlink-swap check BEFORE open: checking after open
        // let a swap-to-symlink / swap-back race read the
        // target while the post-open lstat saw a regular file.
        let plain = self.link_identity.is_none();
        match link_state(&self.path) {
            LinkState::Plain if plain => {}
            LinkState::Link(id) if !plain && id == self.link_identity => {}
            LinkState::Missing => {
                self.partial.clear();
                self.offset = 0;
                self.tail_bytes.clear();
                self.discard_partial = false;
                self.missing = true;
                return Ok(TailBatch {
                    missing: true,
                    ..Default::default()
                });
            }
            _ => {
                return Err(format!(
                    "cannot follow {}: rotated to a symlink or unreadable path; refusing",
                    display_path(&self.path)
                ));
            }
        }
        let mut f = match open_follow(&self.path, plain) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.partial.clear();
                self.offset = 0;
                self.tail_bytes.clear();
                self.discard_partial = false;
                self.missing = true;
                return Ok(TailBatch {
                    missing: true,
                    ..Default::default()
                });
            }
            Err(e) => return Err(format!("cannot open {}: {e}", display_path(&self.path))),
        };
        if !plain && link_identity(&self.path) != self.link_identity {
            return Err(format!(
                "cannot follow {}: path changed during open; refusing",
                display_path(&self.path)
            ));
        }
        let meta = f
            .metadata()
            .map_err(|e| format!("cannot stat {}: {e}", display_path(&self.path)))?;
        if !meta.is_file() {
            return Err(format!(
                "cannot follow {}: not a regular file",
                display_path(&self.path)
            ));
        }
        let (identity, owner) = identity_owner(&meta);
        if self.owner.is_some() && owner != self.owner {
            return Err(format!(
                "cannot follow {}: owner changed; refusing",
                display_path(&self.path)
            ));
        }
        // Symlink target must still be the recorded canonical
        // path and the fd must be that file: a repointed link
        // (or swap-back race) is refused before any byte of
        // the foreign target is read, never treated as a
        // rotation into it.
        if let Some(target) = &self.link_target {
            if !link_target_matches(&self.path, target, identity) {
                return Err(format!(
                    "cannot follow {}: symlink target changed; refusing",
                    display_path(&self.path)
                ));
            }
        }
        // Work on locals; commit to self only at the end.
        let mut offset = self.offset;
        let mut partial = self.partial.clone();
        let mut tail_bytes = self.tail_bytes.clone();
        let mut discard_partial = self.discard_partial;
        let mut rotated = false;
        let identity_changed = self.identity.is_some() && identity != self.identity;
        // Copy-truncate/regrow: same identity, plausible length,
        // but the consumed prefix no longer matches.
        let prefix_changed = !self.missing
            && !identity_changed
            && offset > 0
            && meta.len() >= offset
            && !tail_bytes.is_empty()
            && {
                let start = offset - tail_bytes.len() as u64;
                let mut window = Vec::new();
                f.seek(SeekFrom::Start(start)).is_err()
                    || f.by_ref()
                        .take(tail_bytes.len() as u64)
                        .read_to_end(&mut window)
                        .is_err()
                    || window != tail_bytes
            };
        if self.missing || identity_changed || meta.len() < offset || prefix_changed {
            // Rotation/truncation/reappearance: before following
            // the new file, refuse a symlink swap or an owner
            // change. (The initial open may legitimately follow
            // a symlink, e.g. /var/log/syslog; a swap to one
            // mid-follow may not redirect the tail.)
            if self.missing || identity_changed {
                // Same original symlink (link identity checked at
                // poll start) may rotate its target; a newly
                // appearing symlink may not.
                #[cfg(unix)]
                if self.link_identity.is_none()
                    && std::fs::symlink_metadata(&self.path)
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false)
                {
                    return Err(format!(
                        "cannot follow {}: rotated to a symlink; refusing",
                        display_path(&self.path)
                    ));
                }
                if self.owner.is_some() && owner != self.owner {
                    return Err(format!(
                        "cannot follow {}: rotated to a file owned by another user; refusing",
                        display_path(&self.path)
                    ));
                }
            }
            offset = 0;
            partial.clear();
            tail_bytes.clear();
            discard_partial = false;
            rotated = true;
        }
        if meta.len() == offset {
            self.offset = offset;
            self.partial = partial;
            self.tail_bytes = tail_bytes;
            self.discard_partial = discard_partial;
            self.identity = identity;
            self.owner = owner;
            self.missing = false;
            return Ok(TailBatch {
                events: Vec::new(),
                rotated,
                ..Default::default()
            });
        }
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("cannot seek {}: {e}", display_path(&self.path)))?;
        let mut buf = Vec::new();
        f.by_ref()
            .take(MAX_POLL_BYTES)
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", display_path(&self.path)))?;
        // The file must not have been truncated under the read:
        // bytes past the new EOF were not stable input. Refuse
        // without committing; the next poll sees the rotation.
        if let Ok(after) = f.metadata() {
            let (after_identity, _) = identity_owner(&after);
            if after_identity != identity || after.len() < offset + buf.len() as u64 {
                return Err(format!(
                    "cannot follow {}: file changed during read",
                    display_path(&self.path)
                ));
            }
        }
        if discard_partial {
            // Drop through the first newline: the completion of
            // a line that began before we started following is
            // not a standalone event.
            match buf.iter().position(|b| *b == b'\n') {
                Some(i) => {
                    let consumed = buf[..=i].to_vec();
                    tail_bytes.extend_from_slice(&consumed);
                    if tail_bytes.len() > 4096 {
                        tail_bytes.drain(..tail_bytes.len() - 4096);
                    }
                    buf.drain(..=i);
                    offset += consumed.len() as u64;
                    discard_partial = false;
                    if buf.is_empty() {
                        self.offset = offset;
                        self.partial = partial;
                        self.tail_bytes = tail_bytes;
                        self.discard_partial = false;
                        self.identity = identity;
                        self.owner = owner;
                        self.missing = false;
                        return Ok(TailBatch {
                            events: Vec::new(),
                            rotated,
                            ..Default::default()
                        });
                    }
                }
                None => {
                    tail_bytes.extend_from_slice(&buf);
                    if tail_bytes.len() > 4096 {
                        tail_bytes.drain(..tail_bytes.len() - 4096);
                    }
                    self.offset = offset + buf.len() as u64;
                    self.partial = partial;
                    self.tail_bytes = tail_bytes;
                    self.discard_partial = true;
                    self.identity = identity;
                    self.owner = owner;
                    self.missing = false;
                    return Ok(TailBatch {
                        events: Vec::new(),
                        rotated,
                        ..Default::default()
                    });
                }
            }
        }
        // Logical stream position of data[0]: the held partial
        // was already consumed from the file, so it sits just
        // before `offset`.
        let partial_len = partial.len();
        let base = offset - partial_len as u64;
        let mut data = partial;
        data.extend_from_slice(&buf);
        // Cap complete lines: cut after the MAX_POLL_LINES-th
        // newline and leave the rest in the file (offset only
        // advances past consumed bytes) for the next poll.
        let mut complete_end = data.len();
        let mut lines = 0usize;
        for (i, b) in data.iter().enumerate() {
            if *b == b'\n' {
                lines += 1;
                if lines == MAX_POLL_LINES {
                    complete_end = i + 1;
                    break;
                }
            }
        }
        let capped = complete_end < data.len() && data[complete_end..].iter().any(|b| *b == b'\n');
        let data_snapshot = data.clone();
        let (complete_bytes, mut rest) = if lines == MAX_POLL_LINES && capped {
            (data[..complete_end].to_vec(), Vec::new())
        } else {
            match data.iter().rposition(|b| *b == b'\n') {
                Some(i) => (data[..=i].to_vec(), data[i + 1..].to_vec()),
                None => (Vec::new(), data),
            }
        };
        let complete_len = complete_bytes.len();
        // Lossy covers only bytes emitted this poll: a held
        // partial ending mid-UTF-8-sequence is not lossy, it
        // decodes whole when the rest arrives.
        let mut lossy = std::str::from_utf8(&complete_bytes).is_err();
        let mut complete = String::from_utf8_lossy(&complete_bytes).into_owned();
        // A never-terminated line must not grow without bound
        // across polls: flush MAX_PARTIAL-sized chunks as events
        // (within the remaining per-poll event budget) and hold
        // at most MAX_PARTIAL bytes. Any excess stays in the
        // file: the committed offset is rewound by the unheld
        // amount and the next poll re-reads it as continuation.
        let mut budget = MAX_POLL_LINES.saturating_sub(lines.min(MAX_POLL_LINES));
        let mut flushed = 0usize;
        let mut continued = false;
        while rest.len() > MAX_PARTIAL && budget > 0 {
            let mut cut = MAX_PARTIAL;
            while cut > 0 && (rest[cut] & 0xc0) == 0x80 {
                cut -= 1;
            }
            if cut == 0 {
                // All continuation bytes: no char boundary to
                // back off to; flush a cap-sized chunk lossily
                // rather than retain the partial unbounded.
                cut = MAX_PARTIAL;
            }
            lossy |= std::str::from_utf8(&rest[..cut]).is_err();
            complete.push_str(&String::from_utf8_lossy(&rest[..cut]));
            complete.push_str(" \u{2026}[continued]\n");
            continued = true;
            flushed += cut;
            budget -= 1;
            rest = rest[cut..].to_vec();
        }
        let held = rest.len().min(MAX_PARTIAL);
        let new_partial = rest[..held].to_vec();
        let new_offset = base + (complete_len + flushed + held) as u64;
        let mut events = parse_log_text(&complete, &self.source_id);
        if self.next_id.checked_add(events.len() as u64).is_none() {
            return Err(format!(
                "cannot follow {}: event id space exhausted; refusing duplicate ids",
                display_path(&self.path)
            ));
        }
        let mut next_id = self.next_id;
        for e in &mut events {
            e.id = next_id;
            next_id = next_id.saturating_add(1);
        }
        // Fingerprint the consumed stream tail: only the
        // bytes past the previously held partial are new to
        // the fingerprint. Extending with the whole consumed
        // span duplicated the partial in `tail_bytes`, so the
        // next poll's prefix check mismatched the file and
        // spuriously rotated (re-emitting from the start)
        // after any partial line completed.
        let consumed_len = (new_offset - base) as usize;
        let fresh = &data_snapshot[partial_len.min(consumed_len)..consumed_len];
        tail_bytes.extend_from_slice(fresh);
        if tail_bytes.len() > 4096 {
            tail_bytes.drain(..tail_bytes.len() - 4096);
        }
        // Commit only now that the poll has fully succeeded.
        self.offset = new_offset;
        self.partial = new_partial;
        self.tail_bytes = tail_bytes;
        self.discard_partial = discard_partial;
        self.identity = identity;
        self.owner = owner;
        self.missing = false;
        self.next_id = next_id;
        Ok(TailBatch {
            events,
            rotated,
            missing: false,
            continued,
            lossy,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmp(name: &str) -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("crabby-ev-tail-{}-{name}.log", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn append_partial_and_rotation() {
        let p = tmp("a");
        std::fs::write(&p, "Jan  1 00:00:01 host sshd[1]: first\n").unwrap();
        let mut w = TailWatcher::open(&p, "file:test", false).unwrap();
        assert!(w.poll().unwrap().events.is_empty(), "starts at EOF");

        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        writeln!(f, "Jan  1 00:00:02 host sshd[1]: second error").unwrap();
        write!(f, "Jan  1 00:00:03 host sshd[1]: partial").unwrap();
        drop(f);
        let b = w.poll().unwrap();
        assert_eq!(b.events.len(), 1);
        assert!(b.events[0].message.contains("second"));
        assert!(!b.rotated);

        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        writeln!(f, " completed").unwrap();
        drop(f);
        let b = w.poll().unwrap();
        assert_eq!(b.events.len(), 1);
        assert!(b.events[0].message.contains("partial completed"));

        // Truncation = rotation restart.
        std::fs::write(&p, "Jan  1 00:00:04 host sshd[1]: after rotate\n").unwrap();
        let b = w.poll().unwrap();
        assert!(b.rotated);
        assert_eq!(b.events.len(), 1);
        assert!(b.events[0].message.contains("after rotate"));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn partial_line_is_bounded() {
        let p = tmp("c");
        std::fs::write(&p, "x".repeat(200_000)).unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        let b = w.poll().unwrap();
        assert!(!b.events.is_empty(), "oversized partial flushed, not held");
        assert!(b.events.iter().all(|e| e.message.len() <= 64 * 1024 + 64));
        assert!(w.partial.len() <= 64 * 1024);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn partial_line_all_continuation_bytes_stays_bounded() {
        // All-0x80: every byte is a UTF-8 continuation byte, so
        // backing the cut off to a char boundary reached 0 and
        // the old code broke, retaining the partial unbounded
        // across polls.
        let p = tmp("cont");
        std::fs::write(&p, vec![0x80u8; 200_000]).unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        let b = w.poll().unwrap();
        assert!(!b.events.is_empty(), "oversized partial flushed lossily");
        assert!(w.partial.len() <= 64 * 1024, "partial {}", w.partial.len());
        // Another huge unterminated continuation-byte chunk:
        // still bounded after the next poll.
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(&vec![0x80u8; 200_000]).unwrap();
        drop(f);
        let b = w.poll().unwrap();
        assert!(!b.events.is_empty());
        assert!(w.partial.len() <= 64 * 1024, "partial {}", w.partial.len());
        let _ = std::fs::remove_file(&p);
    }

    #[cfg(unix)]
    #[test]
    fn fifo_is_refused() {
        let p = tmp("fifo");
        let _ = std::fs::remove_file(&p);
        let ok = std::process::Command::new("mkfifo")
            .arg(&p)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            assert!(TailWatcher::open(&p, "file:test", true).is_err());
            let _ = std::fs::remove_file(&p);
        }
    }

    #[test]
    fn missing_file_is_empty_batch() {
        let p = tmp("b");
        std::fs::write(&p, "x\n").unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        assert_eq!(w.poll().unwrap().events.len(), 1);
        std::fs::remove_file(&p).unwrap();
        assert!(w.poll().unwrap().events.is_empty());
    }
}

#[cfg(test)]
mod chunk3_tail_tests {
    use super::*;
    use std::io::Write as _;
    #[test]
    fn partial_line_never_grows_across_polls() {
        let p =
            std::env::temp_dir().join(format!("crabby-ev-tail-partial-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, "x".repeat(200_000)).unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        let b = w.poll().unwrap();
        assert!(w.partial.len() <= 64 * 1024, "partial {}", w.partial.len());
        assert!(!b.events.is_empty());
        // Append another huge unterminated chunk; still bounded.
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all("y".repeat(200_000).as_bytes()).unwrap();
        drop(f);
        let _ = w.poll().unwrap();
        assert!(w.partial.len() <= 64 * 1024, "partial {}", w.partial.len());
        let _ = std::fs::remove_file(&p);
    }
}

#[cfg(test)]
mod proof132_tail_tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn proof132_utf8_split_across_polls() {
        let p =
            std::env::temp_dir().join(format!("crabby-ev-tail-utf8-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, b"").unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        // 'é' = 0xC3 0xA9 split across two polls must decode as é,
        // never as replacement chars minted from half a sequence.
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"caf\xc3").unwrap();
        drop(f);
        assert!(w.poll().unwrap().events.is_empty());
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"\xa9 open\n").unwrap();
        drop(f);
        let b = w.poll().unwrap();
        assert_eq!(b.events.len(), 1);
        assert!(
            b.events[0].message.contains("café open"),
            "{}",
            b.events[0].message
        );
        assert!(
            !b.events[0].message.contains('\u{fffd}'),
            "{}",
            b.events[0].message
        );
        let _ = std::fs::remove_file(&p);
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use std::io::Write as _;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "crabby-ev-tail-hard-{}-{name}.log",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn poll_line_cap_advances_only_past_consumed() {
        let p = tmp("cap");
        let mut text = String::new();
        for i in 0..6000 {
            text.push_str(&format!("host app[1]: line {i}\n"));
        }
        std::fs::write(&p, &text).unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        let b = w.poll().unwrap();
        assert_eq!(b.events.len(), MAX_POLL_LINES);
        assert!(b.events.last().unwrap().message.contains("line 4999"));
        let b = w.poll().unwrap();
        assert_eq!(b.events.len(), 1000, "remainder drained, none lost/duped");
        assert!(b.events.first().unwrap().message.contains("line 5000"));
        assert!(b.events.last().unwrap().message.contains("line 5999"));
        assert_eq!(b.events.last().unwrap().id, 6000);
        assert!(w.poll().unwrap().events.is_empty());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn missing_file_clears_partial_and_reappearance_rotates() {
        let p = tmp("missing");
        std::fs::write(&p, "host app[1]: first\nstale-partial").unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        assert_eq!(w.poll().unwrap().events.len(), 1);
        assert!(!w.partial.is_empty());
        std::fs::remove_file(&p).unwrap();
        assert!(w.poll().unwrap().events.is_empty());
        assert!(w.partial.is_empty(), "missing clears held partial");
        // Recreated (possibly reusing the inode, larger than the
        // old offset): stale partial must not prefix new content.
        std::fs::write(&p, "host app[1]: fresh line that is longer than before\n").unwrap();
        let b = w.poll().unwrap();
        assert!(b.rotated);
        assert_eq!(b.events.len(), 1);
        assert!(
            b.events[0].message.contains("fresh line"),
            "{}",
            b.events[0].message
        );
        assert!(!b.events[0].message.contains("stale"));
        let _ = std::fs::remove_file(&p);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_swap_on_rotation_refused_state_unchanged() {
        let p = tmp("swap");
        let other = tmp("swap-target");
        let saved = tmp("swap-saved");
        std::fs::write(&p, "host app[1]: original\n").unwrap();
        std::fs::write(&other, "host app[1]: redirected secret\n").unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        assert_eq!(w.poll().unwrap().events.len(), 1);
        // Swap the followed path for a symlink to another file.
        std::fs::rename(&p, &saved).unwrap();
        std::os::unix::fs::symlink(&other, &p).unwrap();
        assert!(w.poll().is_err(), "symlink rotation refused");
        // State unchanged: restoring the original file resumes
        // exactly where the tail left off.
        std::fs::remove_file(&p).unwrap();
        std::fs::rename(&saved, &p).unwrap();
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        writeln!(f, "host app[1]: appended").unwrap();
        drop(f);
        let b = w.poll().unwrap();
        assert!(!b.rotated);
        assert_eq!(b.events.len(), 1);
        assert!(b.events[0].message.contains("appended"));
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&other);
    }

    #[cfg(unix)]
    #[test]
    fn replaced_file_same_size_is_rotation() {
        let p = tmp("ident");
        let replacement = tmp("ident-new");
        std::fs::write(&p, "host app[1]: aaaa\n").unwrap();
        let mut w = TailWatcher::open(&p, "file:test", false).unwrap();
        // New inode (created while the original exists), same size.
        std::fs::write(&replacement, "host app[1]: bbbb\n").unwrap();
        std::fs::rename(&replacement, &p).unwrap();
        let b = w.poll().unwrap();
        assert!(b.rotated, "(dev,ino) change detected at same size");
        assert_eq!(b.events.len(), 1);
        assert!(b.events[0].message.contains("bbbb"));
        let _ = std::fs::remove_file(&p);
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;
    use std::io::Write as _;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "crabby-ev-tail-depth2-{}-{name}.log",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn append(p: &Path, bytes: &[u8]) {
        let mut f = std::fs::OpenOptions::new().append(true).open(p).unwrap();
        f.write_all(bytes).unwrap();
    }

    #[test]
    fn partial_completion_does_not_spuriously_rotate_next_poll() {
        let p = tmp("partial-rotate");
        std::fs::write(&p, "host app[1]: first\npartial").unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        assert_eq!(w.poll().unwrap().events.len(), 1);
        append(&p, b" completed\n");
        let b = w.poll().unwrap();
        assert_eq!(b.events.len(), 1);
        assert!(!b.rotated);
        // The fingerprint must still match the file prefix:
        // the next append is a plain append, not a rotation
        // re-emitting every line from the start.
        append(&p, b"host app[1]: third\n");
        let b = w.poll().unwrap();
        assert!(!b.rotated, "spurious rotation after partial completion");
        assert_eq!(b.events.len(), 1);
        assert!(
            b.events[0].message.contains("third"),
            "{}",
            b.events[0].message
        );
        assert_eq!(b.events[0].id, 3);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn split_utf8_partial_is_not_lossy() {
        let p = tmp("lossy");
        std::fs::write(&p, b"").unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        append(&p, b"caf\xc3");
        let b = w.poll().unwrap();
        assert!(b.events.is_empty());
        assert!(!b.lossy, "held split sequence is not lossy");
        append(&p, b"\xa9 open\n");
        let b = w.poll().unwrap();
        assert!(!b.lossy);
        assert!(b.events[0].message.contains("café open"));
        // Genuinely invalid bytes in an emitted line are lossy.
        append(&p, b"bad \xff byte\n");
        let b = w.poll().unwrap();
        assert!(b.lossy);
        let _ = std::fs::remove_file(&p);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_repoint_refused_but_target_rotation_followed() {
        let target = tmp("link-target");
        let other = tmp("link-other");
        let link = tmp("link");
        std::fs::write(&target, "host app[1]: original\n").unwrap();
        std::fs::write(&other, "host app[1]: redirected secret\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut w = TailWatcher::open(&link, "file:test", true).unwrap();
        assert_eq!(w.poll().unwrap().events.len(), 1);
        // Repointing the link at another file is refused
        // unread, state unchanged.
        let saved_link = tmp("link-saved");
        std::fs::rename(&link, &saved_link).unwrap();
        std::os::unix::fs::symlink(&other, &link).unwrap();
        assert!(w.poll().is_err(), "repointed symlink refused");
        // Restoring the original link (same inode) resumes.
        std::fs::remove_file(&link).unwrap();
        std::fs::rename(&saved_link, &link).unwrap();
        append(&target, b"host app[1]: appended\n");
        let b = w.poll().unwrap();
        assert!(!b.rotated);
        assert_eq!(b.events.len(), 1);
        assert!(b.events[0].message.contains("appended"));
        // Rotating the target at the same canonical path
        // (new inode) is followed as a rotation.
        let replacement = tmp("link-replacement");
        std::fs::write(&replacement, "host app[1]: rotated\n").unwrap();
        std::fs::rename(&replacement, &target).unwrap();
        let b = w.poll().unwrap();
        assert!(b.rotated);
        assert_eq!(b.events.len(), 1);
        assert!(b.events[0].message.contains("rotated"));
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_file(&other);
    }

    #[test]
    fn tail_batch_debug_redacts_events() {
        let p = tmp("debug");
        std::fs::write(&p, "host app[1]: SECRETVALUE\n").unwrap();
        let mut w = TailWatcher::open(&p, "file:test", true).unwrap();
        let b = w.poll().unwrap();
        let dbg = format!("{b:?}");
        assert!(!dbg.contains("SECRETVALUE"), "{dbg}");
        assert!(dbg.contains("events: 1"), "{dbg}");
        let _ = std::fs::remove_file(&p);
    }
}
