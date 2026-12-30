//! Posting API suite apps use to deliver notifications into the
//! shared center. Two routes, same model rules (per-app prefs,
//! DND/focus, history):
//! - in-process: [`Poster`] wraps a borrowed [`Center`];
//! - cross-process: [`post_to_store`] load-post-save against the
//!   shared store file the GUI and `--serve-dbus` also use, so an
//!   app never needs the GUI running to post. The CLI `--post`
//!   flag is a thin wrapper for scripts/other lanes.
//!
//! Coalescing: a repost with the same app + group key + title
//! (and urgency/actions/source/category/sound) within
//! [`COALESCE_WINDOW_SECS`] replaces the live item in place
//! instead of stacking duplicates (progress updates).
//! Cross-process posters serialize on the store lock file
//! (see `persist::acquire_store_lock`) held across
//! load-post-save, so concurrent posters cannot lose each
//! other's post; a non-cooperating writer (old binary, hand
//! edit) is still caught by the fingerprint re-check and
//! merged on retry.

use std::path::{Path, PathBuf};

use crate::digest::{DigestPolicy, DigestStatus};
use crate::model::{
    canonical_app_id, canonical_opt_text, sanitize_actions, sanitize_text, Center, DigestOutcome,
    NewNotification, PostOutcome, SoundDecision, MAX_BODY_CHARS, MAX_TITLE_CHARS,
};
use crate::persist;

pub const COALESCE_WINDOW_SECS: i64 = 60;
pub const STORE_ENV: &str = "CRABBY_NOTIFICATIONS_STORE";

/// Default shared store: `$CRABBY_NOTIFICATIONS_STORE` (an
/// explicit path, held to the same clean-absolute-spelling
/// rule as the bases below), else
/// `$XDG_DATA_HOME/crabby/notifications.crabby`, else
/// `~/.local/share/crabby/notifications.crabby`. XDG/HOME
/// bases must be absolute (relative XDG is invalid per
/// freedesktop); there is deliberately no cwd fallback, so
/// `None` means no usable base is known and callers must
/// ask for `--store` instead of writing into the cwd.
///
/// An explicitly set but invalid `$CRABBY_NOTIFICATIONS_STORE`
/// is an error, never a silent fall-through to a base the user
/// did not name (writing notifications to a different store
/// than the one configured is worse than not writing). This
/// legacy `Option` form reports that as `None`; callers that
/// can surface the reason should use
/// [`default_store_path_checked`].
pub fn default_store_path() -> Option<PathBuf> {
    default_store_path_checked().ok().flatten()
}

/// [`default_store_path`] with the invalid-explicit-override
/// case as an explicit error naming the variable (never its
/// value, which may carry control characters).
pub fn default_store_path_checked() -> Result<Option<PathBuf>, String> {
    default_store_path_from_checked(
        std::env::var_os(STORE_ENV).map(PathBuf::from),
        std::env::var_os("XDG_DATA_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
    )
}

/// Pure core of [`default_store_path`]. An invalid explicit
/// override yields `None`, not a fallback base; see
/// [`default_store_path_from_checked`] for the error form.
pub fn default_store_path_from(
    store_env: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    default_store_path_from_checked(store_env, xdg_data_home, home)
        .ok()
        .flatten()
}

/// Pure core of [`default_store_path_checked`].
pub fn default_store_path_from_checked(
    store_env: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Result<Option<PathBuf>, String> {
    // A base must be a clean absolute directory spelling:
    // root alone, `.`/`..` components, doubled/trailing
    // separators, or control/format/Unicode-whitespace chars
    // name a different (or disguised) directory than the one
    // shown, so they are refused, never repaired.
    let absolute = |p: &PathBuf| {
        if !p.is_absolute() {
            return false;
        }
        let Some(text) = p.to_str() else {
            return false;
        };
        // Cap before scanning/sanitizing: a hostile env value
        // must not be copied whole just to be refused. No
        // real store base approaches PATH_MAX.
        if text.len() > 4096 {
            return false;
        }
        if text.len() <= 1
            || text.ends_with('/')
            || text.ends_with('\\')
            || text.contains("//")
            || text.contains("\\\\")
            || text
                .chars()
                .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
            || sanitize_text(text, text.chars().count(), false) != text
        {
            return false;
        }
        !text.split(['/', '\\']).any(|c| c == "." || c == "..")
    };
    // The env override is not exempt: a relative value would
    // write into the cwd (contradicting the no-cwd-fallback
    // rule) and control characters would forge log lines.
    // Set-but-invalid is an explicit error: silently using
    // XDG/HOME instead would post into a store the operator
    // explicitly configured away from. Empty is the one
    // exception -- the conventional "unset" spelling in
    // service environments -- and falls through to the bases.
    if let Some(p) = store_env.filter(|p| !p.as_os_str().is_empty()) {
        if !absolute(&p) {
            return Err(format!(
                "{STORE_ENV} is set but is not a clean absolute path; \
                 refusing to fall back to a default store"
            ));
        }
        return Ok(Some(p));
    }
    if let Some(x) = xdg_data_home.filter(absolute) {
        return Ok(Some(x.join("crabby/notifications.crabby")));
    }
    Ok(home
        .filter(absolute)
        .map(|h| h.join(".local/share/crabby/notifications.crabby")))
}

/// Apply coalescing, then post. Shared by both routes.
///
/// Coalescing is a progress-update fold, not a merge of
/// different notifications that happen to share a title: the
/// live item and the repost must agree on app, group, title,
/// app name, urgency, actions, source, category, sound
/// (requested name and suppress flag) and transient-ness.
/// Body (and expiry) may differ -- that is the update. A
/// repost that escalates urgency, swaps actions, changes
/// category/source, or flips the sound request stacks as its
/// own item instead of silently rewriting the live one (or
/// inheriting its banner/sound treatment).
pub fn post_coalescing(
    center: &mut Center,
    mut new: NewNotification,
    now_unix: i64,
) -> Result<PostOutcome, String> {
    if new.replaces_id.is_none() {
        // Identity fields match in canonical form only:
        // truncating/sanitizing a long or zero-width key
        // onto a stored one would coalesce distinct
        // notifications. Non-canonical group = no fold.
        if let Some(group) = canonical_opt_text(new.group_key.as_deref()) {
            let app_id = sanitize_text(&new.app_id, 128, false);
            let app_name = sanitize_text(&new.app_name, 60, false);
            let title = sanitize_text(&new.title, MAX_TITLE_CHARS, false);
            let category = canonical_opt_text(new.category.as_deref());
            // `sanitize_actions` only ever scans the first 64
            // candidates, so clone no more than that.
            // Bound each string before cloning: 64 actions
            // with multi-MB ids/labels must not clone whole.
            let actions = sanitize_actions(
                new.actions
                    .iter()
                    .take(64)
                    .map(|a| crate::model::NotificationAction {
                        id: a.id.chars().take(256).collect(),
                        label: a.label.chars().take(256).collect(),
                    })
                    .collect(),
            );
            let sound_name = canonical_opt_text(new.sound_name.as_deref());
            // An identity/group/title that sanitizes to empty
            // names nothing: never fold into a hand-grown row
            // carrying empty fields (center.post will refuse
            // the post itself with an honest error).
            let hit = (!app_id.is_empty()
                && !app_name.is_empty()
                && !group.is_empty()
                && !title.is_empty())
            .then(|| {
                center.items().iter().find(|n| {
                    n.app_id == app_id
                    && n.app_name == app_name
                    && n.group_key.as_deref() == Some(group.as_str())
                    && n.title == title
                    && n.urgency == new.urgency
                    && n.actions == actions
                    && n.source == new.source
                    && n.category == category
                    && n.sound_name == sound_name
                    // The stored decision is the only record of
                    // the original suppress flag: a sender who
                    // asked for silence must not be folded into
                    // (or out of) a sounding item. When the
                    // first post was silenced for another reason
                    // the flag is unrecoverable, so a suppress
                    // repost still stacks rather than guessing.
                    && new.suppress_sound
                        == matches!(
                            &n.sound,
                            SoundDecision::Silent(why)
                                if why == "sender asked for no sound"
                        )
                    && (0..=COALESCE_WINDOW_SECS).contains(&now_unix.saturating_sub(n.created_unix))
                    // Coalescing replaces in place and resets
                    // read/snooze: folding into a snoozed item
                    // un-snoozes it, and folding into an expired
                    // one resurrects it. Those stack fresh.
                    && !n.is_snoozed(now_unix)
                    && !n.is_expired(now_unix)
                    // Never coalesce across the transient
                    // boundary: that would either persist
                    // live-only content or make a persistent
                    // item vanish from store/history.
                    && n.transient == new.transient
                })
            })
            .flatten();
            if let Some(existing) = hit {
                new.replaces_id = Some(existing.id);
            }
        }
    }
    center.post(new, now_unix)
}

pub(crate) fn post_coalescing_reserved(
    center: &mut Center,
    mut new: NewNotification,
    now_unix: i64,
    reserved_id: &str,
) -> Result<PostOutcome, String> {
    // Agent facade path: no coalescing (agent clears group),
    // reserved identity only for its owner.
    new.replaces_id = None;
    center.post_reserved(new, now_unix, reserved_id)
}

/// In-process poster for an app that already holds the center.
pub struct Poster<'a> {
    center: &'a mut Center,
    app_id: String,
    app_name: String,
}

impl<'a> Poster<'a> {
    pub fn new(center: &'a mut Center, app_id: &str, app_name: &str) -> Self {
        Self {
            center,
            // Canonical identity or empty (post then errors):
            // sanitizing a spoofed id (`ma\u{200b}il`) would
            // silently impersonate the real app's permission
            // row, bypassing center.post's canonical check.
            // Bounded at construction either way.
            app_id: canonical_app_id(app_id).unwrap_or_default(),
            app_name: sanitize_text(app_name, 60, false),
        }
    }
    pub fn post(&mut self, title: &str, body: &str, now_unix: i64) -> Result<PostOutcome, String> {
        let new = NewNotification::new(&self.app_id, &self.app_name, title, body);
        post_coalescing(self.center, new, now_unix)
    }
    pub fn post_full(
        &mut self,
        mut new: NewNotification,
        now_unix: i64,
    ) -> Result<PostOutcome, String> {
        new.app_id = self.app_id.clone();
        new.app_name = self.app_name.clone();
        // In-process poster cannot claim platform provenance
        // or replace another app's live item.
        new.source = crate::model::Source::Local;
        if let Some(rid) = new.replaces_id {
            if !self
                .center
                .items()
                .iter()
                .any(|n| n.id == rid && n.app_id == new.app_id)
            {
                new.replaces_id = None;
            }
        }
        post_coalescing(self.center, new, now_unix)
    }
}

/// Cross-process post into the shared store (created if absent,
/// parent directories created). Returns the delivery outcome so
/// callers can tell banner/silent/suppressed apart.
pub fn post_to_store(
    store: &Path,
    new: NewNotification,
    now_unix: i64,
) -> Result<PostOutcome, String> {
    let clock = crate::tz::discover_local_clock(None, None)
        .unwrap_or(crate::tz::LocalClock::FixedOffsetMin(0));
    post_to_store_with_clock(store, new, now_unix, &clock)
}

/// Like [`post_to_store`] with an explicit local UTC offset
/// (minutes) for quiet-hours/focus-schedule decisions.
pub fn post_to_store_with_offset(
    store: &Path,
    new: NewNotification,
    now_unix: i64,
    offset_min: i32,
) -> Result<PostOutcome, String> {
    post_to_store_with_clock(
        store,
        new,
        now_unix,
        &crate::tz::LocalClock::FixedOffsetMin(offset_min),
    )
}

/// Like [`post_to_store`] with an explicit [`crate::tz::LocalClock`]
/// (DST-aware zone or fixed offset).
pub fn post_to_store_with_clock(
    store: &Path,
    mut new: NewNotification,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<PostOutcome, String> {
    // Validate + bound before acquiring the lock (which
    // creates the parent directory and lock file): a garbage
    // post must leave no residue, and the retry loop below
    // clones `new` per attempt, so hostile megabyte fields
    // are capped to exactly what `center.post` would store
    // before any clone. Identity is canonicalized, never
    // sanitize-repaired onto another app.
    new.app_id = canonical_app_id(&new.app_id)?;
    if new.app_id == crate::model::DIGEST_APP_ID || new.app_id == "crabby-agent" {
        return Err("app id is reserved".into());
    }
    new.app_name = sanitize_text(&new.app_name, 60, false);
    new.title = sanitize_text(&new.title, MAX_TITLE_CHARS, false);
    if new.app_name.is_empty() {
        return Err("notification needs an app id and name".into());
    }
    if new.title.is_empty() {
        return Err("notification title is empty".into());
    }
    new.body = sanitize_text(&new.body, MAX_BODY_CHARS, true);
    // Identity fields are exact-or-drop, never truncated:
    // two group keys differing past 128 chars (or by a
    // zero-width char) must not collapse onto one stored
    // key and coalesce. `center.post` applies the same
    // canonicalization; doing it here bounds the clones.
    new.category = canonical_opt_text(new.category.as_deref());
    new.group_key = canonical_opt_text(new.group_key.as_deref());
    new.sound_name = canonical_opt_text(new.sound_name.as_deref());
    new.actions = new
        .actions
        .into_iter()
        .take(64)
        .map(|a| crate::model::NotificationAction {
            id: a.id.chars().take(256).collect(),
            label: a.label.chars().take(256).collect(),
        })
        .collect();
    // Serialize load-post-save on the store lock: no
    // cooperating poster/GUI/server can rename the store
    // between our load and our save, so the old
    // fingerprint-check-to-rename race window is closed. The
    // fingerprint re-check + bounded retry remain as defence
    // against non-cooperating writers (old binary, hand edit)
    // that ignore the advisory lock.
    let _lock = persist::acquire_store_lock(store)?;
    for _attempt in 0..3 {
        // Corrupt/oversized/symlinked store errors out (never
        // clobbered); only a genuinely absent store (no
        // directory entry at all) starts empty.
        let before = persist::store_fingerprint(store)?;
        let mut center = persist::load_if_present(store)?.unwrap_or_default();
        center.set_clock(now_unix, clock);
        let outcome = post_coalescing(&mut center, new.clone(), now_unix)?;
        if persist::store_fingerprint(store)? != before {
            continue; // someone else wrote; merge on retry
        }
        persist::save_locked(&center, store)?;
        return Ok(outcome);
    }
    Err("notification store kept changing under concurrent posters; retry".into())
}

/// One-line machine-readable summary of a store, for `--summary`
/// and other lanes' health checks. Counts only, no bodies.
pub fn store_summary_line(store: &Path, now_unix: i64) -> Result<String, String> {
    let clock = crate::tz::discover_local_clock(None, None)
        .unwrap_or(crate::tz::LocalClock::FixedOffsetMin(0));
    store_summary_line_with_clock(store, now_unix, &clock)
}

pub fn store_summary_line_with_offset(
    store: &Path,
    now_unix: i64,
    offset_min: i32,
) -> Result<String, String> {
    store_summary_line_with_clock(
        store,
        now_unix,
        &crate::tz::LocalClock::FixedOffsetMin(offset_min),
    )
}

pub fn store_summary_line_with_clock(
    store: &Path,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<String, String> {
    let mut center = persist::load_if_present(store)?.unwrap_or_default();
    center.set_clock(now_unix, clock);
    center.expire_due(now_unix);
    Ok(format!(
        "live={} unread={} snoozed={} critical={} history={} focus={}",
        center.items().len(),
        center.unread(now_unix),
        center.snoozed_count(now_unix),
        center.critical_count(),
        center.history().len(),
        center.effective_focus().tag()
    ))
}

/// Load-mutate-save against the shared store under the
/// store lock, with the same corrupt-store refusal and
/// fingerprint retry as [`post_to_store_with_clock`].
/// `save` false = read-only (status): the file is never
/// rewritten, so a status check cannot resurrect pruned
/// state or touch mtimes other writers watch.
fn with_store<T>(
    store: &Path,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
    save: bool,
    mut f: impl FnMut(&mut Center) -> Result<T, String>,
) -> Result<T, String> {
    if !save {
        // Read-only: no lock, no parent/lock-file creation.
        // Rename is atomic, so an unlocked load sees a
        // complete old or new store (as digest status does).
        let mut center = persist::load_if_present(store)?.unwrap_or_default();
        center.set_clock(now_unix, clock);
        return f(&mut center);
    }
    let _lock = persist::acquire_store_lock(store)?;
    for _attempt in 0..3 {
        let before = persist::store_fingerprint(store)?;
        let mut center = persist::load_if_present(store)?.unwrap_or_default();
        center.set_clock(now_unix, clock);
        let out = f(&mut center)?;
        if persist::store_fingerprint(store)? != before {
            continue;
        }
        persist::save_locked(&center, store)?;
        return Ok(out);
    }
    Err("notification store kept changing under concurrent writers; retry".into())
}

/// Counts-only digest status of a store (CLI `--digest
/// status`). Read-only: never rewrites the store.
pub fn digest_status_in_store(
    store: &Path,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<DigestStatus, String> {
    // No lock, no directory/lock-file creation: rename is
    // atomic, so an unlocked load sees a complete old or
    // new store, and a status check leaves no residue.
    let mut center = persist::load_if_present(store)?.unwrap_or_default();
    center.set_clock(now_unix, clock);
    Ok(center.digest_status(now_unix))
}

/// Flush the digest in a store now (CLI `--digest flush`):
/// drains the queue into one summary notification in the
/// same store, under the store lock, so a running GUI
/// merges the result instead of clobbering it.
pub fn flush_digest_in_store(
    store: &Path,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<DigestOutcome, String> {
    with_store(store, now_unix, clock, true, |center| {
        Ok(center.deliver_due_digest(now_unix, true))
    })
}

/// Replace the digest policy in a store (CLI
/// `--digest on|off` and the interval/threshold/max-age
/// flags). Returns the applied (clamped) policy.
pub fn set_digest_policy_in_store(
    store: &Path,
    policy: DigestPolicy,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<DigestPolicy, String> {
    with_store(store, now_unix, clock, true, |center| {
        Ok(center.set_digest_policy(policy))
    })
}

/// Set one app's sound on/off in the shared store (the
/// `--sound-off`/`--sound-on` CLI path). Future posts only;
/// live items keep their recorded decision.
pub fn set_app_sound_in_store(
    store: &Path,
    app_id: &str,
    enabled: bool,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<(), String> {
    // Canonicalize before the lock creates parent/lock
    // residue for an id that can never name a row.
    let app_id = canonical_app_id(app_id)?;
    with_store(store, now_unix, clock, true, |center| {
        center.set_app_sound(&app_id, &app_id, enabled)
    })
}

/// Set one app's digest opt-in/opt-out in a store (CLI
/// `--digest-opt-out` / `--digest-opt-in`). Returns how
/// many queued entries the opt-out dropped.
pub fn set_app_digest_in_store(
    store: &Path,
    app_id: &str,
    enabled: bool,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<usize, String> {
    let app_id = canonical_app_id(app_id)?;
    with_store(store, now_unix, clock, true, |center| {
        center.set_app_digest(&app_id, &app_id, enabled)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FocusMode, Urgency};

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn poster_posts_and_coalesces_progress_updates() {
        let mut center = Center::default();
        let mut poster = Poster::new(&mut center, "crabby-backup", "Crabby Backup");
        let first = poster
            .post_full(
                NewNotification::new("x", "y", "Backing up", "10%").group("job-1"),
                NOW,
            )
            .unwrap();
        let second = poster
            .post_full(
                NewNotification::new("x", "y", "Backing up", "90%").group("job-1"),
                NOW + 30,
            )
            .unwrap();
        assert_eq!(first.id, second.id);
        assert!(second.replaced);
        assert_eq!(poster.center.items().len(), 1);
        assert_eq!(poster.center.items()[0].body, "90%");
        // Outside the window it stacks again.
        let third = poster
            .post_full(
                NewNotification::new("x", "y", "Backing up", "done").group("job-1"),
                NOW + COALESCE_WINDOW_SECS + 120,
            )
            .unwrap();
        assert_ne!(third.id, first.id);
    }

    #[test]
    fn post_to_store_round_trips_and_respects_dnd() {
        let dir = std::env::temp_dir().join(format!("crabby-notify-post-{}", std::process::id()));
        let store = dir.join("nested/notifications.crabby");
        let out = post_to_store(
            &store,
            NewNotification::new("crabby-mail", "Crabby Mail", "New message", "hi"),
            NOW,
        )
        .unwrap();
        assert!(out.delivery.is_banner());
        // Turn DND on in the store; next normal post is silent,
        // critical still banners.
        let mut center = persist::load(&store).unwrap();
        center.focus = FocusMode::DoNotDisturb;
        persist::save(&center, &store).unwrap();
        let silent = post_to_store(
            &store,
            NewNotification::new("crabby-mail", "Crabby Mail", "Another", "hi"),
            NOW + 10,
        )
        .unwrap();
        assert!(!silent.delivery.is_banner());
        let crit = post_to_store(
            &store,
            NewNotification::new("crabby-store", "Crabby Store", "Security", "act")
                .urgency(Urgency::Critical),
            NOW + 20,
        )
        .unwrap();
        assert!(crit.delivery.is_banner());
        let line = store_summary_line(&store, NOW + 20).unwrap();
        assert!(line.contains("live=3"), "{line}");
        assert!(line.contains("focus=dnd"), "{line}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn long_or_zero_width_identity_never_collapses() {
        // Regression: bound_opt truncated category/group/
        // sound at 128 (and stripped zero-width chars), so
        // keys differing past 128 coalesced onto one item.
        // Identity is exact-or-drop now.
        let dir = std::env::temp_dir().join(format!("crabby-notify-ident-{}", std::process::id()));
        let store = dir.join("notifications.crabby");
        let prefix = "g".repeat(128);
        let a = post_to_store(
            &store,
            NewNotification::new("mail", "Mail", "Job", "a")
                .group(&format!("{prefix}-a"))
                .category(&format!("{prefix}-a"))
                .sound_name(&format!("{prefix}-a")),
            NOW,
        )
        .unwrap();
        let b = post_to_store(
            &store,
            NewNotification::new("mail", "Mail", "Job", "b")
                .group(&format!("{prefix}-b"))
                .category(&format!("{prefix}-b"))
                .sound_name(&format!("{prefix}-b")),
            NOW + 10,
        )
        .unwrap();
        assert_ne!(a.id, b.id, "distinct long keys must not coalesce");
        // Zero-width variant of a stored key must not fold
        // into it either.
        let c1 = post_to_store(
            &store,
            NewNotification::new("mail", "Mail", "Job2", "a").group("job-1"),
            NOW + 20,
        )
        .unwrap();
        let c2 = post_to_store(
            &store,
            NewNotification::new("mail", "Mail", "Job2", "b").group("job-\u{200b}1"),
            NOW + 30,
        )
        .unwrap();
        assert_ne!(c1.id, c2.id);
        let center = persist::load(&store).unwrap();
        assert_eq!(center.items().len(), 4);
        // Over-long identity fields dropped whole, not
        // truncated onto the 128-char prefix.
        assert!(center
            .items()
            .iter()
            .all(|n| n.group_key.as_deref() != Some(prefix.as_str())
                && n.category.as_deref() != Some(prefix.as_str())
                && n.sound_name.as_deref() != Some(prefix.as_str())));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn digest_store_status_flush_policy_and_optout() {
        use crate::model::FocusMode;
        let dir = std::env::temp_dir().join(format!("crabby-notify-digest-{}", std::process::id()));
        let store = dir.join("notifications.crabby");
        let clock = crate::tz::LocalClock::FixedOffsetMin(0);
        // Seed a DND store with two silenced items.
        let mut center = Center::default();
        center.focus = FocusMode::DoNotDisturb;
        center
            .post(NewNotification::new("mail", "Mail", "One", "secret"), NOW)
            .unwrap();
        center
            .post(NewNotification::new("chat", "Chat", "Two", ""), NOW)
            .unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        persist::save(&center, &store).unwrap();
        let before = std::fs::read(&store).unwrap();
        let status = digest_status_in_store(&store, NOW, &clock).unwrap();
        assert_eq!(status.queued, 2);
        assert_eq!(
            std::fs::read(&store).unwrap(),
            before,
            "status is read-only"
        );
        // Opt chat out: queued entry dropped in the store.
        assert_eq!(
            set_app_digest_in_store(&store, "chat", false, NOW, &clock).unwrap(),
            1
        );
        assert_eq!(
            digest_status_in_store(&store, NOW, &clock).unwrap().queued,
            1
        );
        // Retune policy, then flush: summary lands in store.
        let policy = DigestPolicy {
            interval_secs: 1800,
            ..DigestPolicy::default()
        };
        assert_eq!(
            set_digest_policy_in_store(&store, policy, NOW, &clock)
                .unwrap()
                .interval_secs,
            1800
        );
        let outcome = flush_digest_in_store(&store, NOW, &clock).unwrap();
        let (summary, post) = outcome.delivered().expect("flushed");
        assert_eq!(summary.total, 1);
        assert!(!post.delivery.is_banner(), "store focus is DND");
        let back = persist::load(&store).unwrap();
        assert!(back.digest.is_empty());
        assert!(back
            .items()
            .iter()
            .any(|n| n.app_id == crate::model::DIGEST_APP_ID));
        assert!(!back.permission("chat").unwrap().digest);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn default_store_path_absolute_bases_only_no_cwd() {
        #[cfg(not(windows))]
        let (env_path, xdg, home) = ("/tmp/crabby-notify-env.crabby", "/xdg-data", "/home/u");
        #[cfg(windows)]
        let (env_path, xdg, home) = (
            r"C:\tmp\crabby-notify-env.crabby",
            r"C:\xdg-data",
            r"C:\home\u",
        );
        assert_eq!(
            default_store_path_from(Some(PathBuf::from(env_path)), None, None),
            Some(PathBuf::from(env_path))
        );
        assert_eq!(
            default_store_path_from(None, Some(PathBuf::from(xdg)), None),
            Some(
                PathBuf::from(xdg)
                    .join("crabby")
                    .join("notifications.crabby")
            )
        );
        // Relative XDG ignored; absolute HOME used.
        assert_eq!(
            default_store_path_from(
                None,
                Some(PathBuf::from("relative")),
                Some(PathBuf::from(home))
            ),
            Some(
                PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("crabby")
                    .join("notifications.crabby")
            )
        );
        // No absolute base: None, never a cwd-relative path.
        assert_eq!(
            default_store_path_from(
                None,
                Some(PathBuf::from("relative")),
                Some(PathBuf::from("also-relative"))
            ),
            None
        );
        assert_eq!(default_store_path_from(None, None, None), None);
    }

    #[test]
    fn proof25_coalescing_does_not_unsnooze_or_resurrect_expired() {
        let mut center = Center::default();
        let first = post_coalescing(
            &mut center,
            NewNotification::new("mail", "Mail", "Syncing", "10%").group("job"),
            NOW,
        )
        .unwrap();
        center.snooze(first.id.unwrap(), 60, NOW).unwrap();
        let second = post_coalescing(
            &mut center,
            NewNotification::new("mail", "Mail", "Syncing", "90%").group("job"),
            NOW + 30,
        )
        .unwrap();
        assert!(!second.replaced, "snoozed item must not be coalesced into");
        assert_ne!(second.id, first.id);
        assert!(center.get(first.id.unwrap()).unwrap().is_snoozed(NOW + 30));

        let mut center = Center::default();
        let mut expiring = NewNotification::new("mail", "Mail", "Syncing", "10%").group("job");
        expiring.expires_in_secs = Some(10);
        let first = post_coalescing(&mut center, expiring, NOW).unwrap();
        let second = post_coalescing(
            &mut center,
            NewNotification::new("mail", "Mail", "Syncing", "90%").group("job"),
            NOW + 30,
        )
        .unwrap();
        assert!(!second.replaced, "expired item must not be resurrected");
        assert_ne!(second.id, first.id);
    }
}

#[cfg(test)]
mod proof177_tests {
    use super::*;

    #[test]
    #[cfg(not(windows))]
    fn proof177_store_base_hostile_spellings_refused() {
        for bad in [
            "/",
            "/x/../etc",
            "/x/./y",
            "//x",
            "/x//y",
            "/x/",
            "/x\u{a0}y",
            "/x\u{200b}y",
            "/x\ty",
        ] {
            assert_eq!(
                default_store_path_from(None, Some(PathBuf::from(bad)), None),
                None,
                "XDG {bad:?}"
            );
            assert_eq!(
                default_store_path_from(None, None, Some(PathBuf::from(bad))),
                None,
                "HOME {bad:?}"
            );
        }
        // A hostile XDG base falls back to a clean HOME, never to
        // a repaired spelling of itself.
        assert_eq!(
            default_store_path_from(
                None,
                Some(PathBuf::from("/x/../etc")),
                Some(PathBuf::from("/home/u"))
            ),
            Some(PathBuf::from(
                "/home/u/.local/share/crabby/notifications.crabby"
            ))
        );
    }
}

#[cfg(test)]
mod third_pass_tests {
    use super::*;

    #[test]
    fn env_store_override_validated_like_bases() {
        for bad in [
            "relative/path.crabby",
            "/tmp/a\nb.crabby",
            "/tmp/../etc/x.crabby",
        ] {
            assert_eq!(
                default_store_path_from(Some(PathBuf::from(bad)), None, None),
                None,
                "{bad:?}"
            );
        }
        assert_eq!(
            default_store_path_from(Some(PathBuf::from("/home/u/store.crabby")), None, None),
            Some(PathBuf::from("/home/u/store.crabby"))
        );
    }
}

#[cfg(test)]
mod store_env_and_coalescing_hardening_tests {
    use super::*;
    use crate::model::{Source, Urgency};

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn invalid_store_env_is_explicit_error_not_fallback() {
        // Set-but-invalid override + perfectly good bases: an
        // error naming the variable, never the fallback store.
        for bad in [
            "relative/path.crabby",
            "/tmp/../etc/x.crabby",
            "/tmp/a\nb.crabby",
        ] {
            let err = default_store_path_from_checked(
                Some(PathBuf::from(bad)),
                Some(PathBuf::from("/xdg-data")),
                Some(PathBuf::from("/home/u")),
            )
            .unwrap_err();
            assert!(err.contains(STORE_ENV), "{err}");
            assert!(!err.contains(bad) || bad.is_empty(), "value leaked: {err}");
            // Legacy Option form: None, still no fallback.
            assert_eq!(
                default_store_path_from(
                    Some(PathBuf::from(bad)),
                    Some(PathBuf::from("/xdg-data")),
                    Some(PathBuf::from("/home/u")),
                ),
                None,
                "{bad:?}"
            );
        }
        // Empty override is the conventional unset spelling.
        assert_eq!(
            default_store_path_from_checked(
                Some(PathBuf::from("")),
                Some(PathBuf::from("/xdg-data")),
                None,
            )
            .unwrap(),
            Some(PathBuf::from("/xdg-data/crabby/notifications.crabby"))
        );
        // Unset override still uses the bases; valid override wins.
        assert_eq!(
            default_store_path_from_checked(None, Some(PathBuf::from("/xdg-data")), None).unwrap(),
            Some(PathBuf::from("/xdg-data/crabby/notifications.crabby"))
        );
        assert_eq!(
            default_store_path_from_checked(
                Some(PathBuf::from("/home/u/store.crabby")),
                Some(PathBuf::from("/xdg-data")),
                None,
            )
            .unwrap(),
            Some(PathBuf::from("/home/u/store.crabby"))
        );
    }

    fn base() -> NewNotification {
        let mut n = NewNotification::new("mail", "Mail", "Syncing", "10%")
            .group("job")
            .category("transfer")
            .action("open", "Open")
            .sound_name("message-new-instant");
        n.source = Source::Local;
        n
    }

    #[test]
    fn coalescing_requires_same_identity_fields() {
        // Identical identity, new body: folds.
        let mut center = Center::default();
        let first = post_coalescing(&mut center, base(), NOW).unwrap();
        let mut update = base();
        update.body = "90%".into();
        let second = post_coalescing(&mut center, update, NOW + 10).unwrap();
        assert!(second.replaced);
        assert_eq!(first.id, second.id);

        // Any identity-field difference stacks instead.
        let variants: Vec<(&str, NewNotification)> = {
            let mut v: Vec<(&str, NewNotification)> = Vec::new();
            let mut n = base();
            n.urgency = Urgency::Critical;
            v.push(("urgency", n));
            let mut n = base();
            n.actions.clear();
            v.push(("actions removed", n));
            let mut n = base();
            n.actions[0].label = "View".into();
            v.push(("action label", n));
            let mut n = base();
            n.source = Source::DBus;
            v.push(("source", n));
            let mut n = base();
            n.category = Some("chat".into());
            v.push(("category", n));
            let mut n = base();
            n.sound_name = Some("bell".into());
            v.push(("sound name", n));
            let mut n = base();
            n.suppress_sound = true;
            v.push(("suppress sound", n));
            let mut n = base();
            n.app_name = "Other Mail".into();
            v.push(("app name", n));
            v
        };
        for (label, variant) in variants {
            let mut center = Center::default();
            let first = post_coalescing(&mut center, base(), NOW).unwrap();
            let second = post_coalescing(&mut center, variant, NOW + 10).unwrap();
            assert!(!second.replaced, "{label} coalesced");
            assert_ne!(first.id, second.id, "{label}");
            assert_eq!(center.items().len(), 2, "{label}");
        }

        // Suppress-first then sounding repost also stacks.
        let mut center = Center::default();
        let mut quiet = base();
        quiet.suppress_sound = true;
        post_coalescing(&mut center, quiet, NOW).unwrap();
        let second = post_coalescing(&mut center, base(), NOW + 10).unwrap();
        assert!(
            !second.replaced,
            "sounding repost folded into suppressed item"
        );
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn poster_spoofed_identity_cannot_impersonate_app() {
        let mut center = Center::default();
        center.permission_mut("mail", "Mail").allowed = false;
        let mut poster = Poster::new(&mut center, "ma\u{200b}il", "Mail");
        assert!(poster.post("Hi", "b", NOW).is_err());
        assert!(poster.center.items().is_empty());
        assert!(!poster.center.permission("mail").unwrap().allowed);
        // Canonical case variant still posts as the same app.
        let mut poster = Poster::new(&mut center, "MAIL", "Mail");
        let out = poster.post("Hi", "b", NOW).unwrap();
        assert!(out.id.is_none(), "blocked app stays suppressed: {out:?}");
    }

    #[test]
    fn invalid_cross_process_posts_leave_no_residue() {
        let dir = std::env::temp_dir().join(format!("crabby-notify-depth2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = dir.join("nested/notifications.crabby");
        let clock = crate::tz::LocalClock::FixedOffsetMin(0);
        for new in [
            NewNotification::new("ma\u{200b}il", "Mail", "Hi", "b"),
            NewNotification::new("crabby-digest", "Digest", "Hi", "b"),
            NewNotification::new("mail", "Mail", "  ", "b"),
            NewNotification::new("mail", "", "Hi", "b"),
        ] {
            assert!(post_to_store_with_clock(&store, new, NOW, &clock).is_err());
            assert!(!dir.exists(), "invalid post created {}", dir.display());
        }
        assert!(set_app_sound_in_store(&store, "ma\u{200b}il", false, NOW, &clock).is_err());
        assert!(set_app_digest_in_store(&store, "", false, NOW, &clock).is_err());
        assert!(!dir.exists(), "invalid app id created {}", dir.display());
        // Read-only with_store: no lock/parent creation either.
        let count = with_store(&store, NOW, &clock, false, |center| {
            Ok(center.items().len())
        })
        .unwrap();
        assert_eq!(count, 0);
        assert!(!dir.exists(), "read-only check created {}", dir.display());
    }

    #[test]
    fn huge_store_base_and_whitespace_group_refused_or_stacked() {
        let huge = PathBuf::from(format!("/{}", "a".repeat(100_000)));
        assert_eq!(default_store_path_from(None, Some(huge), None), None);
        // A group key that sanitizes to empty never coalesces.
        let mut center = Center::default();
        let first = post_coalescing(
            &mut center,
            NewNotification::new("mail", "Mail", "Syncing", "10%").group("  "),
            NOW,
        )
        .unwrap();
        let second = post_coalescing(
            &mut center,
            NewNotification::new("mail", "Mail", "Syncing", "90%").group("  "),
            NOW + 10,
        )
        .unwrap();
        assert!(!second.replaced);
        assert_ne!(first.id, second.id);
    }
}
