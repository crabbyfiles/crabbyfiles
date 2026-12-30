//! CalDAV sync-session bookkeeping: applying a [`plan_sync`] round's
//! outcomes back into local state without losing edits.
//!
//! [`crate::caldav`] builds requests and plans actions; this module
//! owns the *state transitions* after the host executes them:
//!
//! - a successful upload records the new ETag and clears `dirty`
//!   only if the event was not edited again while the PUT was in
//!   flight (the host passes the revision it uploaded);
//! - a 412 / both-sides-changed becomes a recorded conflict the
//!   user resolves explicitly ([`ConflictChoice`]) — keep local
//!   (re-upload conditional on the *new* remote ETag), keep remote
//!   (download), or keep both (local copy gets a fresh UID);
//! - the sync token advances only when the whole round succeeded,
//!   so a partial failure replays safely next round (uploads are
//!   conditional, downloads idempotent);
//! - failures back off exponentially with a cap, per calendar.
//!
//! State serialises to a line format the host can persist next to
//! the calendar store. No network I/O here, same split as
//! [`crate::caldav`].
//!
//! [`plan_sync`]: crate::caldav::plan_sync

use crate::caldav::{LocalState, SyncAction};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictChoice {
    /// Overwrite the server with the local copy (conditional on
    /// the remote ETag we just learned).
    KeepLocal,
    /// Discard local edits, download the server copy.
    KeepRemote,
    /// Keep both: local copy is re-uploaded under a new UID
    /// (host supplies it), server copy downloads as-is.
    KeepBoth,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    /// PUT succeeded; server returned this ETag (may be `None`
    /// when the server omits it — then the next round must do a
    /// full listing to learn it, flagged by `needs_full_listing`).
    Uploaded { uid: String, etag: Option<String> },
    /// GET/multiget body applied locally.
    Downloaded {
        uid: String,
        href: String,
        etag: Option<String>,
    },
    /// DELETE succeeded (or 404: already gone — same result).
    DeletedRemote { uid: String },
    /// Local copy deleted to match the server.
    DeletedLocal { uid: String },
    /// 412 Precondition Failed, or planner conflict confirmed.
    Conflict {
        uid: String,
        remote_etag: Option<String>,
    },
    /// Transport/server failure for one action; retried next round.
    Failed { uid: String, retryable: bool },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub uid: String,
    pub remote_etag: Option<String>,
    /// Local copy was a tombstone (delete vs. remote edit).
    pub local_deleted: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncSession {
    /// Per-event local sync state, keyed by UID.
    pub local: BTreeMap<String, LocalState>,
    /// RFC 6578 sync token from the last fully successful round.
    pub sync_token: Option<String>,
    pub conflicts: Vec<Conflict>,
    /// Consecutive failed rounds (drives backoff).
    pub failure_streak: u32,
    /// True when an upload returned no ETag: next round cannot be
    /// incremental-only for that resource. Cleared by the sync
    /// engine once a full listing has actually been fetched (not
    /// by `finish_round`, so a flag raised *during* a round
    /// survives that round).
    pub needs_full_listing: bool,
    /// True when the server refused the RFC 6578 sync-collection
    /// report itself (not merely an expired token): rounds go
    /// straight to a full calendar-query listing instead of
    /// re-asking every time. Full listing stays correct; it is
    /// only slower.
    pub sync_unsupported: bool,
    /// Content hash per UID at last sync, for local-edit
    /// detection by the sync engine.
    pub hashes: BTreeMap<String, String>,
}

impl SyncSession {
    pub fn new() -> SyncSession {
        SyncSession::default()
    }

    pub fn upsert_local(&mut self, state: LocalState) {
        self.local.insert(state.uid.clone(), state);
    }

    pub fn mark_dirty(&mut self, uid: &str) {
        if let Some(s) = self.local.get_mut(uid) {
            s.dirty = true;
        }
    }

    pub fn mark_deleted(&mut self, uid: &str) {
        if let Some(s) = self.local.get_mut(uid) {
            s.deleted = true;
            s.dirty = true;
        }
    }

    /// Apply one action's outcome. `uploaded_revision` /
    /// `current_revision` guard the edit-during-upload race: if
    /// the event changed while the PUT was in flight, the new
    /// ETag is recorded but `dirty` stays set so the newer edit
    /// uploads next round instead of being silently dropped.
    pub fn apply(&mut self, outcome: SyncOutcome, uploaded_revision: u64, current_revision: u64) {
        match outcome {
            SyncOutcome::Uploaded { uid, etag } => {
                if etag.is_none() {
                    self.needs_full_listing = true;
                }
                if let Some(s) = self.local.get_mut(&uid) {
                    if etag.is_some() {
                        s.etag = etag;
                    }
                    if uploaded_revision == current_revision {
                        s.dirty = false;
                    }
                    s.deleted = false;
                }
                self.clear_conflict(&uid);
            }
            SyncOutcome::Downloaded { uid, href, etag } => {
                self.local.insert(
                    uid.clone(),
                    LocalState {
                        uid: uid.clone(),
                        href: Some(href),
                        etag,
                        dirty: false,
                        deleted: false,
                    },
                );
                self.clear_conflict(&uid);
            }
            SyncOutcome::DeletedRemote { uid } | SyncOutcome::DeletedLocal { uid } => {
                self.local.remove(&uid);
                self.clear_conflict(&uid);
            }
            SyncOutcome::Conflict { uid, remote_etag } => {
                let local_deleted = self.local.get(&uid).map(|s| s.deleted).unwrap_or(false);
                self.clear_conflict(&uid);
                self.conflicts.push(Conflict {
                    uid,
                    remote_etag,
                    local_deleted,
                });
            }
            SyncOutcome::Failed { .. } => {
                // State untouched: the planner will re-emit the
                // same action next round. Round-level failure
                // accounting is in `finish_round`.
            }
        }
    }

    fn clear_conflict(&mut self, uid: &str) {
        self.conflicts.retain(|c| c.uid != uid);
    }

    /// Resolve a recorded conflict into the next round's action.
    /// `new_uid` is required for [`ConflictChoice::KeepBoth`]
    /// (host mints it and clones the event under it).
    pub fn resolve_conflict(
        &mut self,
        uid: &str,
        choice: ConflictChoice,
        new_uid: Option<&str>,
    ) -> Option<SyncAction> {
        let pos = self.conflicts.iter().position(|c| c.uid == uid)?;
        let conflict = self.conflicts.remove(pos);
        let state = self.local.get_mut(uid)?;
        match choice {
            ConflictChoice::KeepLocal => {
                // Re-upload conditional on the remote ETag we just
                // learned, so a third edit in between still 412s.
                state.deleted = conflict.local_deleted && state.deleted;
                state.dirty = true;
                match (state.href.clone(), conflict.remote_etag.clone()) {
                    (Some(href), Some(etag)) if !state.deleted => {
                        Some(SyncAction::UploadUpdate(uid.into(), href, etag))
                    }
                    (Some(href), etag) if state.deleted => {
                        Some(SyncAction::DeleteRemote(uid.into(), href, etag))
                    }
                    _ => Some(SyncAction::UploadNew(uid.into())),
                }
            }
            ConflictChoice::KeepRemote => {
                state.dirty = false;
                state.deleted = false;
                state
                    .href
                    .clone()
                    .map(SyncAction::DownloadUpdate)
                    .or_else(|| Some(SyncAction::Unchanged(uid.into())))
            }
            ConflictChoice::KeepBoth => {
                let new_uid = new_uid?;
                // Original UID now tracks the server copy (clean,
                // will download); the clone uploads as new.
                let href = state.href.clone();
                state.dirty = false;
                state.deleted = false;
                self.local.insert(
                    new_uid.to_string(),
                    LocalState {
                        uid: new_uid.to_string(),
                        href: None,
                        etag: None,
                        dirty: true,
                        deleted: false,
                    },
                );
                let _ = href;
                Some(SyncAction::UploadNew(new_uid.to_string()))
            }
        }
    }

    /// Close a sync round. The token advances only on a fully
    /// successful round; any failure keeps the old token so the
    /// next incremental query replays the changes (safe because
    /// every write is conditional). Returns the delay before the
    /// next round should be attempted.
    pub fn finish_round(&mut self, all_succeeded: bool, new_token: Option<String>) -> u64 {
        if all_succeeded {
            if new_token.is_some() {
                self.sync_token = new_token;
            }
            self.failure_streak = 0;
            // needs_full_listing is deliberately not cleared here:
            // an upload in this very round may have raised it, and
            // only a subsequent full listing satisfies it.
        } else {
            self.failure_streak = self.failure_streak.saturating_add(1);
        }
        self.backoff_seconds()
    }

    /// Exponential backoff: 30s, 60s, 120s, ... capped at 1 hour.
    /// Zero after a successful round (poll on the normal cadence).
    pub fn backoff_seconds(&self) -> u64 {
        if self.failure_streak == 0 {
            return 0;
        }
        let shift = (self.failure_streak - 1).min(7);
        (30u64 << shift).min(3600)
    }

    pub fn local_states(&self) -> Vec<LocalState> {
        self.local.values().cloned().collect()
    }

    // ---- persistence ----
    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-caldav-sync\tv1\n");
        if let Some(token) = &self.sync_token {
            out.push_str(&format!("token\t{}\n", escape(token)));
        }
        out.push_str(&format!("failures\t{}\n", self.failure_streak));
        if self.needs_full_listing {
            out.push_str("full-listing\t1\n");
        }
        if self.sync_unsupported {
            out.push_str("sync-unsupported\t1\n");
        }
        for s in self.local.values() {
            out.push_str(&format!(
                "local\t{}\t{}\t{}\t{}\t{}\n",
                escape(&s.uid),
                s.href.as_deref().map(escape).unwrap_or_else(|| "-".into()),
                s.etag.as_deref().map(escape).unwrap_or_else(|| "-".into()),
                s.dirty as u8,
                s.deleted as u8,
            ));
        }
        for (uid, hash) in &self.hashes {
            out.push_str(&format!("hash\t{}\t{}\n", escape(uid), escape(hash)));
        }
        for c in &self.conflicts {
            out.push_str(&format!(
                "conflict\t{}\t{}\t{}\n",
                escape(&c.uid),
                c.remote_etag
                    .as_deref()
                    .map(escape)
                    .unwrap_or_else(|| "-".into()),
                c.local_deleted as u8,
            ));
        }
        out
    }

    pub fn deserialize(text: &str) -> Result<SyncSession, String> {
        // Bounds like the sibling state parsers: this text
        // rides inside the store file, and a crafted store
        // otherwise expands millions of tiny records into
        // map entries (each UID stored twice) on load.
        const MAX_SYNC_SESSION_BYTES: usize = 16 * 1024 * 1024;
        const MAX_SYNC_SESSION_RECORDS: usize = 100_000;
        if text.len() > MAX_SYNC_SESSION_BYTES {
            return Err(format!(
                "sync session exceeds the {MAX_SYNC_SESSION_BYTES}-byte cap"
            ));
        }
        let mut lines = text.lines();
        match lines.next() {
            Some("crabby-caldav-sync\tv1") => {}
            other => {
                let shown: String = other.unwrap_or_default().chars().take(64).collect();
                return Err(format!("bad sync header {shown:?}"));
            }
        }
        let mut session = SyncSession::new();
        let mut records = 0usize;
        for (i, line) in lines.enumerate() {
            if line.is_empty() {
                continue;
            }
            records += 1;
            if records > MAX_SYNC_SESSION_RECORDS {
                return Err(format!(
                    "sync session has more than {MAX_SYNC_SESSION_RECORDS} records"
                ));
            }
            // Records have at most 6 fields; stop at a
            // sentinel past that instead of materialising
            // every field of a tab flood before the shape
            // check below.
            let f: Vec<&str> = line.split('\t').take(7).collect();
            let at = |m: String| format!("sync line {}: {m}", i + 2);
            match f[0] {
                "token" if f.len() == 2 => session.sync_token = Some(unescape(f[1]).map_err(at)?),
                "failures" if f.len() == 2 => {
                    session.failure_streak = f[1].parse().map_err(|_| {
                        let shown: String = f[1].chars().take(64).collect();
                        at(format!("bad failures {shown:?}"))
                    })?;
                }
                // Additive v1 records; older files simply lack them.
                "full-listing" if f.len() == 2 => session.needs_full_listing = f[1] == "1",
                "sync-unsupported" if f.len() == 2 => session.sync_unsupported = f[1] == "1",
                "local" if f.len() == 6 => {
                    let uid = unescape(f[1]).map_err(at)?;
                    let opt = |s: &str| -> Result<Option<String>, String> {
                        if s == "-" {
                            Ok(None)
                        } else {
                            unescape(s).map(Some).map_err(at)
                        }
                    };
                    session.local.insert(
                        uid.clone(),
                        LocalState {
                            uid,
                            href: opt(f[2])?,
                            etag: opt(f[3])?,
                            dirty: f[4] == "1",
                            deleted: f[5] == "1",
                        },
                    );
                }
                "hash" if f.len() == 3 => {
                    let uid = unescape(f[1]).map_err(at)?;
                    let hash = unescape(f[2]).map_err(at)?;
                    session.hashes.insert(uid, hash);
                }
                "conflict" if f.len() == 4 => {
                    session.conflicts.push(Conflict {
                        uid: unescape(f[1]).map_err(at)?,
                        remote_etag: if f[2] == "-" {
                            None
                        } else {
                            Some(unescape(f[2]).map_err(at)?)
                        },
                        local_deleted: f[3] == "1",
                    });
                }
                other => {
                    let shown: String = other.chars().take(64).collect();
                    return Err(at(format!("unknown record {shown:?}")));
                }
            }
        }
        Ok(session)
    }
}

use crate::reminders::{escape, unescape};

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded() -> SyncSession {
        let mut s = SyncSession::new();
        s.upsert_local(LocalState {
            uid: "a".into(),
            href: Some("/cal/a.ics".into()),
            etag: Some("e1".into()),
            dirty: true,
            deleted: false,
        });
        s
    }

    #[test]
    fn upload_clears_dirty_unless_edited_in_flight() {
        let mut s = seeded();
        s.apply(
            SyncOutcome::Uploaded {
                uid: "a".into(),
                etag: Some("e2".into()),
            },
            5,
            5,
        );
        assert!(!s.local["a"].dirty);
        assert_eq!(s.local["a"].etag.as_deref(), Some("e2"));

        // Edited again during the PUT: ETag recorded, dirty kept.
        s.mark_dirty("a");
        s.apply(
            SyncOutcome::Uploaded {
                uid: "a".into(),
                etag: Some("e3".into()),
            },
            6,
            7,
        );
        assert!(s.local["a"].dirty, "newer edit must not be dropped");
        assert_eq!(s.local["a"].etag.as_deref(), Some("e3"));

        // No ETag from server: full listing needed next round.
        s.apply(
            SyncOutcome::Uploaded {
                uid: "a".into(),
                etag: None,
            },
            7,
            7,
        );
        assert!(s.needs_full_listing);
    }

    #[test]
    fn conflict_resolution_paths() {
        let mut s = seeded();
        s.apply(
            SyncOutcome::Conflict {
                uid: "a".into(),
                remote_etag: Some("e9".into()),
            },
            1,
            1,
        );
        assert_eq!(s.conflicts.len(), 1);
        // Keep local: conditional on the *new* remote etag.
        let action = s
            .resolve_conflict("a", ConflictChoice::KeepLocal, None)
            .unwrap();
        assert_eq!(
            action,
            SyncAction::UploadUpdate("a".into(), "/cal/a.ics".into(), "e9".into())
        );
        assert!(s.conflicts.is_empty());

        // Keep both: clone uploads as new, original goes clean.
        s.apply(
            SyncOutcome::Conflict {
                uid: "a".into(),
                remote_etag: Some("e10".into()),
            },
            1,
            1,
        );
        let action = s
            .resolve_conflict("a", ConflictChoice::KeepBoth, Some("a-copy"))
            .unwrap();
        assert_eq!(action, SyncAction::UploadNew("a-copy".into()));
        assert!(!s.local["a"].dirty);
        assert!(s.local["a-copy"].dirty);
        assert!(s.local["a-copy"].etag.is_none());

        // Keep remote: download, local edits dropped.
        s.mark_dirty("a");
        s.apply(
            SyncOutcome::Conflict {
                uid: "a".into(),
                remote_etag: Some("e11".into()),
            },
            1,
            1,
        );
        let action = s
            .resolve_conflict("a", ConflictChoice::KeepRemote, None)
            .unwrap();
        assert_eq!(action, SyncAction::DownloadUpdate("/cal/a.ics".into()));
        assert!(!s.local["a"].dirty);
    }

    #[test]
    fn token_advances_only_on_full_success_and_backoff() {
        let mut s = seeded();
        s.sync_token = Some("tok-1".into());
        let delay = s.finish_round(false, Some("tok-2".into()));
        assert_eq!(s.sync_token.as_deref(), Some("tok-1"), "token held");
        assert_eq!(delay, 30);
        assert_eq!(s.finish_round(false, None), 60);
        assert_eq!(s.finish_round(false, None), 120);
        for _ in 0..10 {
            s.finish_round(false, None);
        }
        assert_eq!(s.backoff_seconds(), 3600, "capped");
        assert_eq!(s.finish_round(true, Some("tok-2".into())), 0);
        assert_eq!(s.sync_token.as_deref(), Some("tok-2"));
        assert_eq!(s.failure_streak, 0);
        // A needs-full-listing flag raised during a round survives
        // that round's successful finish; only the engine fetching
        // a full listing clears it.
        s.needs_full_listing = true;
        s.finish_round(true, Some("tok-3".into()));
        assert!(s.needs_full_listing);
    }

    #[test]
    fn persistence_round_trip() {
        let mut s = seeded();
        s.sync_token = Some("tok\twith\\escapes".into());
        s.failure_streak = 2;
        s.apply(
            SyncOutcome::Conflict {
                uid: "a".into(),
                remote_etag: Some("\"e9\"".into()),
            },
            1,
            1,
        );
        s.needs_full_listing = true;
        s.sync_unsupported = true;
        let back = SyncSession::deserialize(&s.serialize()).unwrap();
        assert_eq!(back.local, s.local);
        assert_eq!(back.sync_token, s.sync_token);
        assert_eq!(back.conflicts, s.conflicts);
        assert_eq!(back.failure_streak, 2);
        assert!(back.needs_full_listing);
        assert!(back.sync_unsupported);
        assert!(SyncSession::deserialize("junk").is_err());
        // Older files without the additive flag records load with
        // both flags off.
        let old = SyncSession::deserialize("crabby-caldav-sync\tv1\nfailures\t0\n").unwrap();
        assert!(!old.needs_full_listing);
        assert!(!old.sync_unsupported);
    }

    #[test]
    fn deserialize_bounds_records_and_bytes() {
        // Benign neighbour round-trips.
        let text = seeded().serialize();
        assert!(SyncSession::deserialize(&text).is_ok());
        // Record flood: millions of tiny records in a
        // crafted store must refuse, not expand into maps.
        let mut flood = String::from("crabby-caldav-sync\tv1\n");
        for i in 0..100_001 {
            flood.push_str(&format!("hash\tu{i}\th\n"));
        }
        let err = SyncSession::deserialize(&flood).unwrap_err();
        assert!(err.contains("records"), "{err}");
        // Byte flood refuses before parsing.
        let huge = format!("crabby-caldav-sync\tv1\n{}", "x".repeat(16 * 1024 * 1024));
        assert!(SyncSession::deserialize(&huge).is_err());
        // Error echoes are snippets, not whole hostile lines.
        let bad = format!("{}\n", "y".repeat(10_000));
        let err = SyncSession::deserialize(&bad).unwrap_err();
        assert!(err.len() < 200, "{err}");
        // Tab flood: fields are collected only to a sentinel
        // past the widest record, then refused by shape.
        let tabs = format!("crabby-caldav-sync\tv1\nlocal{}\n", "\t".repeat(1_000_000));
        let err = SyncSession::deserialize(&tabs).unwrap_err();
        assert!(err.len() < 200, "{err}");
        // The failures echo is a snippet like the others.
        let failures = format!(
            "crabby-caldav-sync\tv1\nfailures\t{}\n",
            "9".repeat(100_000)
        );
        let err = SyncSession::deserialize(&failures).unwrap_err();
        assert!(err.len() < 200, "{}", err.len());
        // Benign neighbour: a real failures record parses.
        let ok = SyncSession::deserialize("crabby-caldav-sync\tv1\nfailures\t3\n").unwrap();
        assert_eq!(ok.failure_streak, 3);
    }
}
