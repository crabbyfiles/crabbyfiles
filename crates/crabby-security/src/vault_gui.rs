//! In-window vault create / unlock / add / reveal / edit /
//! delete form: the GUI
//! counterpart of the sealed-vault core in [`crate::vault`].
//!
//! This module is the testable state machine behind the dialog
//! in `main.rs`; it contains no drawing and no cryptography of
//! its own. Creating and unlocking go through
//! [`crate::vault::create_vault_file`] /
//! [`crate::vault::unlock_vault_file`] at production KDF
//! parameters (Argon2id defaults — nothing here weakens them),
//! and entries are added as ordinary login entries. Both entry
//! points acquire the inter-process session lock
//! ([`crate::vault::VaultLock`]) before touching the file and
//! return it with the unlocked vault; the form holds that lock
//! for the whole unlocked session — until manual lock, idle
//! auto-lock, a fail-closed lock, or drop — and every save in
//! the session goes through the `_locked` save APIs, never
//! plain `vault::save_sealed` (which would wait on the very
//! lock this form holds and then fail).
//!
//! What the form holds, and what it never exposes:
//! - While locked it holds only the typed fields. The master
//!   password, its confirmation, and the add-entry secret are
//!   only ever exposed masked; there is no accessor that
//!   returns them, and `Debug` redacts them.
//! - While unlocked it holds the [`crate::vault::UnlockedVault`],
//!   the session [`crate::vault::VaultLock`], plus entry
//!   *summaries* (id, kind label, title, username).
//!   Summaries deliberately have no secret or TOTP field, so
//!   rendering the entry list cannot leak one. A secret is
//!   shown only after an explicit reveal of one entry, only
//!   as a borrow of the vault's own copy (no second copy is
//!   made), and it re-masks after [`REVEAL_SECS`] seconds, on
//!   lock, on selecting/editing/deleting another entry, on
//!   typing or focus navigation, and on Escape. Reveal/hide
//!   audit labels are fixed strings; the secret itself never
//!   enters a message, summary, or audit label.
//! - Every submit wipes the password and confirmation on every
//!   outcome; every add-entry attempt wipes the secret field on
//!   every outcome. Title/username (not secrets) are kept after
//!   a failed add so a retry does not retype them, and cleared
//!   on success, on lock, and on drop. Locking drops the
//!   unlocked vault (which wipes its key and entry secrets)
//!   and clears summaries and all fields.
//! - Messages carry no password, secret, or entry secret. The
//!   `Failed` message passes through the vault core's error,
//!   which by its own contract never echoes secret material;
//!   errors originating in this module are fixed strings.
//!
//! File handling, and its honest limits:
//! - Create and unlock take the session lock first
//!   (`create_vault_file` / `unlock_vault_file` in the vault
//!   core): an advisory OS file lock on `vault.crabvault.lock`
//!   beside the vault, held from create/unlock until lock,
//!   auto-lock, or drop, so a second CrabbyFiles window or
//!   process cannot unlock-for-edit (or create) the same vault
//!   concurrently and silently overwrite this session's
//!   entries. A contender waits a bounded time
//!   (`vault::VAULT_LOCK_TIMEOUT`, 5 seconds) and then fails
//!   closed with [`VaultFormMessage::LockedElsewhere`] — a
//!   fixed message and audit label naming no path or secret —
//!   instead of hanging or proceeding unlocked. The lock is
//!   advisory only: a hostile process running as the same user
//!   can ignore or unlink it, so it prevents accidental lost
//!   updates between cooperating processes; it is not a
//!   security boundary against same-uid malware. The lock
//!   *file* is left behind after locking (the kernel releases
//!   the lock itself when the handle closes, including on
//!   process death; deleting the file under a holder would
//!   split the lock domain).
//! - Create refuses if `vault.crabvault` exists in *any* form
//!   (regular file, symlink — including dangling — directory,
//!   FIFO, …) and never overwrites it. Under the session lock
//!   the core writes with `create_new` (`O_EXCL` on Unix,
//!   `0600` at creation and verified there) directly at the
//!   final path, fsyncs the file, then fsyncs the parent
//!   directory on Unix; it never rename-replaces an existing
//!   vault. A handled error removes the partial file that call
//!   created (inode-checked on Unix) so a retry is not
//!   blocked; a crash or power loss mid-write can still leave
//!   a partial file, which then fails closed — create refuses
//!   with `AlreadyExists`, unlock refuses to parse it — until
//!   the user removes it by hand. It is never silently
//!   replaced. A vault path whose parent chain contains a
//!   symlink or an other-writable directory is refused by the
//!   lock/save checks rather than followed.
//! - Add-entry persists through
//!   `UnlockedVault::add_entry_and_save_locked` and edit/delete
//!   through `UnlockedVault::save_to_file_locked`, all under
//!   the held session lock and addressed to the exact path the
//!   lock was acquired for: unique `create_new` temp (`0600`
//!   on Unix, verified before rename), fsync, rename over the
//!   target, parent-directory fsync. A crash leaves the old or
//!   the new complete vault, never a torn one. A vault path
//!   that has become a symlink, non-regular file, hardlink, or
//!   group/other-accessible since unlock is refused rather
//!   than silently replaced. If sealing or saving an add
//!   fails, the just-added entry is rolled back out of the
//!   in-memory vault, so the form never claims `Added` for
//!   something disk does not have and memory stays equal to
//!   the last saved state. One ambiguity remains: a
//!   parent-directory sync failure *after* the rename reports
//!   `Failed` even though the new file is already in place
//!   (the core's error says so), so disk may hold the
//!   reported-failed entry until the next successful save
//!   re-seals from memory (without it). No `Added` is claimed
//!   either way.
//! - The form remembers the state directory it created or
//!   unlocked from and refuses to save through a different
//!   one, so a stray path cannot rename a re-sealed vault over
//!   some other directory's vault; swapping the vault *file*
//!   itself between unlock and save is refused by the
//!   target checks above when it changes the file's kind or
//!   permissions, but replacing it with another regular `0600`
//!   vault file is not detected (rename replaces whatever
//!   regular file is there).
//! - Unlock loads under the session lock through
//!   `vault::load_sealed`: bounded size, regular-file-only,
//!   symlink refused, group/other-accessible and
//!   multi-hardlink files refused on Unix, `O_NOFOLLOW` open
//!   on Linux/macOS. On other Unix targets a stat/open swap
//!   race remains in that helper. A genuinely absent vault is
//!   reported as absent before any lock is taken, so a stray
//!   unlock attempt creates neither the vault nor its lock
//!   file.
//! - On non-Unix targets there is no `0600` mode or parent-
//!   directory fsync here: the created file inherits the
//!   directory's ACLs. `create_new` exclusivity still holds.
//! - Idle auto-lock is enforced here, not only by the GUI's
//!   tick: [`VaultForm::note_activity`] on any key/click in
//!   the dialog, [`VaultForm::tick`] on every event-loop
//!   wake, and every timed operation (reveal, add, select,
//!   begin/save edit, request/confirm delete, escape,
//!   re-submit) checks the idle deadline *before* recording
//!   its own activity, so an operation arriving after the
//!   deadline auto-locks and fails instead of reviving the
//!   session and acting on it — enforcement does not depend
//!   on a tick having fired first. After [`AUTO_LOCK_SECS`]
//!   seconds (5 minutes, the vault core's own default)
//!   without activity the form locks — wiping fields,
//!   summaries, reveal and edit state, dropping the unlocked
//!   vault, and only then releasing the session lock — even
//!   if the dialog was left open untouched, and becomes a
//!   fresh unlock form. A backwards clock never extends the
//!   deadline (activity is monotonic) and a backwards
//!   `note_activity` does not lock; a future-dated activity
//!   stamp fails closed on tick/operation instead of riding
//!   the stamp. The GUI must still call
//!   [`VaultForm::lock`] (or drop the form) on dialog close
//!   and page change; dropping wipes everything too. Until
//!   lock, an unlocked form holds entry secrets in memory
//!   (inside the vault) and titles/usernames in summaries —
//!   that is what "unlocked" means.
//! - Edit changes title/username/secret of one entry in
//!   place (kind, URL, notes, TOTP, favorite and creation
//!   time are preserved), re-seals and saves before claiming
//!   success, and rolls memory back to the original entry
//!   if sealing/saving fails. A blank secret field keeps the
//!   existing secret; the resulting entry must satisfy the
//!   same title/secret requirements as add-entry (passkey
//!   references, which carry no secret, are the exception).
//! - Delete needs an explicit request-then-confirm pair.
//!   The confirmation is bound to the entry id *and* a title
//!   snapshot, expires after [`DELETE_CONFIRM_SECS`] seconds,
//!   is cancelled by typing or focus navigation, and is
//!   cleared by any confirm attempt (successful or not), so a
//!   stale or retargeted confirmation can never delete.
//! - Typed locked secrets (password/confirmation) expire
//!   after [`LOCKED_SECRET_EXPIRY_SECS`] seconds idle: the
//!   tick wipes them, and typing/focus/submit self-expire
//!   first if no tick fired.
//!   The entry is removed, re-sealed and saved before
//!   `Deleted` is claimed. If sealing/saving fails the form
//!   fails closed and locks: the vault core's public API
//!   cannot re-insert a removed entry under its original id
//!   (`add` assigns a fresh id, which would orphan TOTP
//!   references to the old id), so the only rollback that
//!   keeps memory, disk and ids in agreement is to drop the
//!   unlocked copy and make the user unlock what is actually
//!   on disk. The same post-rename ambiguity as add-entry
//!   applies: a parent-directory sync failure after the
//!   rename reports failure even though the deletion may
//!   already be on disk; unlocking shows the truth either
//!   way, and no `Deleted` is claimed.
//! - The mode is fixed at construction, except that locking
//!   a form that held an unlocked vault switches it to
//!   `Unlock` (the vault exists; reopening is an unlock, not
//!   a create that would refuse as `AlreadyExists`).

use std::path::{Path, PathBuf};

use crate::vault::{self, EntryKind, UnlockedVault, VaultEntry};

/// Idle seconds before an unlocked form auto-locks: the vault
/// core's own default (5 minutes), stated in the UI copy.
pub const AUTO_LOCK_SECS: u64 = vault::DEFAULT_AUTO_LOCK_SECS;

/// Seconds a revealed secret stays visible before the tick
/// re-masks it, stated in the UI copy. Activity does not
/// extend a reveal; only revealing again does.
pub const REVEAL_SECS: u64 = 15;

/// Seconds a delete confirmation stays armed. Confirming
/// after this (or after typing/focus navigation, which
/// cancels it) refuses and deletes nothing.
pub const DELETE_CONFIRM_SECS: u64 = 120;

/// Idle seconds after which typed locked secrets (master
/// password and confirmation) are wiped by the tick.
pub const LOCKED_SECRET_EXPIRY_SECS: u64 = 120;

/// File name of the sealed vault inside the state directory,
/// matching the rest of the Security Center.
const VAULT_FILE_NAME: &str = "vault.crabvault";

/// Typing bounds. The password bound is the vault's own master
/// password cap; title/username are capped well under the
/// vault's per-field cap (they are display strings, and a
/// multi-kilobyte title is a paste accident, not a title);
/// the entry secret may use the vault's full field bound so
/// the form never refuses a secret the vault would store.
const MAX_PASSWORD_BYTES: usize = vault::MAX_MASTER_PASSWORD_LEN;
const MAX_TITLE_BYTES: usize = 1024;
const MAX_USERNAME_BYTES: usize = 1024;
const MAX_SECRET_BYTES: usize = vault::MAX_FIELD_LEN;

/// Masked display cap, so a long secret does not overflow the
/// field (same cap as the TOTP form).
const MASK_CAP: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultFormMode {
    Create,
    Unlock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultFormField {
    Password,
    Confirm,
    Title,
    Username,
    Secret,
}

/// What one Escape press did, so the GUI knows whether the
/// dialog stays open. Escape peels one layer at a time —
/// revealed secret, pending delete confirmation, in-progress
/// edit — and only then closes the dialog, so it can never
/// leave a revealed secret on screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultEscape {
    HidSecret,
    CancelledDelete,
    CancelledEdit,
    CloseDialog,
}

/// One entry as the list may show it. Deliberately has no
/// secret, TOTP, URL, or notes field: a summary can be
/// rendered, logged, or screenshotted without leaking the
/// credential it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultEntrySummary {
    pub id: u64,
    pub kind: String,
    pub title: String,
    pub username: String,
}

/// Outcome of one create/unlock/add/lock attempt, for display.
/// Never carries a password or an entry secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultFormMessage {
    Created,
    /// Unlocked; payload is the number of entries.
    Unlocked(usize),
    /// Entry added and persisted; payload is its id.
    Added(u64),
    /// One entry's secret was explicitly revealed; payload is
    /// its id. The secret itself is never in the message.
    Revealed(u64),
    /// A revealed secret was re-masked (timeout, navigation,
    /// Escape, or explicit hide); payload is its id.
    SecretHidden(u64),
    /// Entry edited and persisted; payload is its id.
    Edited(u64),
    /// Entry deleted and persisted; payload is its former id.
    Deleted(u64),
    Locked,
    /// Idle timeout reached; the vault locked itself.
    AutoLocked,
    PasswordRequired,
    PasswordTooShort,
    PasswordMismatch,
    TitleRequired,
    SecretRequired,
    NoStateDir,
    AlreadyExists,
    /// Another window/process holds the vault session lock;
    /// this attempt waited the bounded lock timeout and
    /// failed closed without reading or modifying the vault.
    /// Carries no path or secret, by design.
    LockedElsewhere,
    Failed(String),
}

impl VaultFormMessage {
    /// Whether the attempted operation succeeded. `Locked`
    /// and `AutoLocked` are *not* successes: they are the
    /// session ending (manually or by idle timeout), and a
    /// caller that treats them as success would refresh/
    /// celebrate an operation that did not happen.
    pub fn is_success(&self) -> bool {
        matches!(
            self,
            VaultFormMessage::Created
                | VaultFormMessage::Unlocked(_)
                | VaultFormMessage::Added(_)
                | VaultFormMessage::Revealed(_)
                | VaultFormMessage::SecretHidden(_)
                | VaultFormMessage::Edited(_)
                | VaultFormMessage::Deleted(_)
        )
    }

    /// Short audit-log label. Fixed strings only: the audit log
    /// must never receive the error text, let alone a secret.
    pub fn audit_label(&self) -> &'static str {
        match self {
            VaultFormMessage::Created => "created",
            VaultFormMessage::Unlocked(_) => "unlocked",
            VaultFormMessage::Added(_) => "added",
            VaultFormMessage::Revealed(_) => "revealed",
            VaultFormMessage::SecretHidden(_) => "hidden",
            VaultFormMessage::Edited(_) => "edited",
            VaultFormMessage::Deleted(_) => "deleted",
            VaultFormMessage::Locked => "locked",
            VaultFormMessage::AutoLocked => "auto-locked",
            VaultFormMessage::PasswordRequired => "password required",
            VaultFormMessage::PasswordTooShort => "password too short",
            VaultFormMessage::PasswordMismatch => "password mismatch",
            VaultFormMessage::TitleRequired => "title required",
            VaultFormMessage::SecretRequired => "secret required",
            VaultFormMessage::NoStateDir => "no state directory",
            VaultFormMessage::AlreadyExists => "already exists",
            VaultFormMessage::LockedElsewhere => "locked elsewhere",
            VaultFormMessage::Failed(_) => "failed closed",
        }
    }
}

/// An armed delete confirmation: the entry, a snapshot of
/// its title at request time (a retitled entry is not the
/// entry the user agreed to delete), and when it was armed.
struct PendingDelete {
    id: u64,
    title: String,
    requested_unix: u64,
}

pub struct VaultForm {
    mode: VaultFormMode,
    focus: VaultFormField,
    password: String,
    confirm: String,
    title: String,
    username: String,
    secret: String,
    unlocked: Option<UnlockedVault>,
    /// Inter-process session lock held for exactly as long as
    /// `unlocked` is `Some`: acquired by create/unlock before
    /// the file is touched, dropped only after the vault is
    /// wiped on lock/auto-lock/drop. Every save in the session
    /// goes through the `_locked` APIs under this lock.
    vault_lock: Option<vault::VaultLock>,
    /// Canonical state directory the vault was created in or
    /// unlocked from; add-entry must name the same directory.
    unlocked_dir: Option<PathBuf>,
    entries: Vec<VaultEntrySummary>,
    message: Option<VaultFormMessage>,
    /// Entry the reveal/edit/delete actions act on.
    selected_id: Option<u64>,
    /// Revealed entry and the unix time it re-masks. The
    /// secret itself is borrowed from the vault on display;
    /// no copy is stored here.
    revealed: Option<(u64, u64)>,
    /// Entry loaded into the title/username/secret fields for
    /// editing, if any.
    editing_id: Option<u64>,
    /// Entry awaiting explicit delete confirmation, if any.
    pending_delete: Option<PendingDelete>,
    /// Last time a locked secret field (password/confirm)
    /// was typed into, for [`LOCKED_SECRET_EXPIRY_SECS`]
    /// expiry. `type_char` stamps it from the crate clock so
    /// its signature (and the GUI caller) is unchanged.
    locked_secret_typed_unix: Option<u64>,
    /// Last key/click/operation while unlocked, for idle
    /// auto-lock. `None` while locked.
    last_activity_unix: Option<u64>,
}

impl std::fmt::Debug for VaultForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Lengths only for the non-secret fields too: a Debug
        // dump in a log should not become a copy of the entry
        // list. Secrets are redacted outright.
        f.debug_struct("VaultForm")
            .field("mode", &self.mode)
            .field("focus", &self.focus)
            .field("password", &"<redacted>")
            .field("confirm", &"<redacted>")
            .field("title_len", &self.title.len())
            .field("username_len", &self.username.len())
            .field("secret", &"<redacted>")
            .field("unlocked", &self.unlocked.is_some())
            .field("session_lock", &self.vault_lock.is_some())
            .field("entries", &self.entries.len())
            .field("selected_id", &self.selected_id)
            .field("revealed_id", &self.revealed.map(|(id, _)| id))
            .field("editing_id", &self.editing_id)
            .field(
                "pending_delete_id",
                &self.pending_delete.as_ref().map(|pending| pending.id),
            )
            .field("message", &self.message)
            .finish()
    }
}

impl Drop for VaultForm {
    fn drop(&mut self) {
        wipe(&mut self.password);
        wipe(&mut self.confirm);
        wipe(&mut self.secret);
        wipe(&mut self.title);
        wipe(&mut self.username);
        self.entries.clear();
        // Fields then drop in declaration order: `unlocked`
        // wipes its key and entry secrets, and only after it
        // does `vault_lock` release the session lock.
    }
}

fn wipe(s: &mut String) {
    // Best-effort, same caveat as the vault: overwrite the live
    // bytes (and spare capacity, which can hold bytes from
    // before an edit) before clearing, so the secret does not
    // linger in the freed allocation.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
    // Wipe spare capacity but retain the allocation, so the
    // next typing session does not reallocate (leaving secret
    // prefixes in freed blocks) from zero capacity.
    // SAFETY: bytes are valid UTF-8 (empty after clear); we
    // only overwrite spare capacity beyond the length.
    let v = unsafe { s.as_mut_vec() };
    for slot in v.spare_capacity_mut() {
        // SAFETY: valid, uniquely borrowed memory.
        unsafe { std::ptr::write_volatile(slot.as_mut_ptr(), 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Wipe the secret-bearing fields of a cloned entry (the
/// edit-rollback copy) before dropping it.
fn wipe_entry_secrets(entry: &mut VaultEntry) {
    wipe(&mut entry.secret);
    // Notes routinely hold recovery codes / answers; the
    // entry's own `Drop` also wipes all three, this makes
    // the wipe explicit before the rollback copy is dropped
    // or moved back into the vault.
    wipe(&mut entry.notes);
    if let Some(totp) = &mut entry.totp_secret_base32 {
        wipe(totp);
    }
}

/// Overwrite the last character's bytes before popping it, so
/// backspacing a secret does not leave it in spare capacity.
fn backspace_wiping(s: &mut String) {
    if let Some(c) = s.chars().last() {
        let start = s.len() - c.len_utf8();
        unsafe {
            for b in s.as_bytes_mut()[start..].iter_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
        // Truncate, not pop: the zeroed bytes are individual
        // NULs, so pop() would leave multibyte residue behind
        // as live NUL characters in the secret.
        s.truncate(start);
    }
}

fn masked(s: &str) -> String {
    "*".repeat(s.chars().count().min(MASK_CAP))
}

fn summaries(vault: &UnlockedVault) -> Vec<VaultEntrySummary> {
    vault
        .entries()
        .iter()
        .map(|e| VaultEntrySummary {
            id: e.id,
            kind: e.kind.label().to_string(),
            title: e.title.clone(),
            username: e.username.clone(),
        })
        .collect()
}

/// Ensure the create target directory exists as a real
/// directory. A symlink (even to a directory) or a non-
/// directory at the state-dir path is refused rather than
/// followed/used, and a directory we create is private
/// (`0700`) from birth on Unix. Existing directories are
/// left untouched. Residual race: a symlink swapped in
/// between the check and the exclusive file create inside it
/// would redirect the new file; the file create itself is
/// still exclusive, so nothing existing is overwritten.
fn ensure_state_dir(dir: &Path) -> Result<(), VaultFormMessage> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(VaultFormMessage::Failed(
                "the state directory path is not a directory".into(),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(VaultFormMessage::Failed(format!(
                "could not inspect the state directory ({:?})",
                e.kind()
            )))
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| {
                VaultFormMessage::Failed(format!(
                    "could not create the state directory ({:?})",
                    e.kind()
                ))
            })?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).map_err(|e| {
        VaultFormMessage::Failed(format!(
            "could not create the state directory ({:?})",
            e.kind()
        ))
    })?;
    // Re-check after creation: if something else won the race
    // and left a symlink or file there, refuse.
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => Ok(()),
        _ => Err(VaultFormMessage::Failed(
            "the state directory path is not a directory".into(),
        )),
    }
}

/// Map a create/unlock error from the vault core to a form
/// message. Lock contention and already-exists become fixed
/// messages carrying no path or secret (the core's error text
/// names the vault path; the user already knows which vault
/// they opened, and the audit label must stay fixed). The
/// substrings are the core's own refusal wording in
/// `vault.rs`; the session-lock tests pin this mapping, so a
/// wording change there fails a test here instead of silently
/// downgrading contention to a generic failure. Every other
/// error passes through the core's text, which by its own
/// contract never echoes secret material.
fn map_open_error(e: vault::VaultError) -> VaultFormMessage {
    let text = e.to_string();
    if text.contains("is locked by another process") {
        VaultFormMessage::LockedElsewhere
    } else if text.contains("already exists; refusing to overwrite") {
        VaultFormMessage::AlreadyExists
    } else {
        VaultFormMessage::Failed(text)
    }
}

impl VaultForm {
    pub fn new(mode: VaultFormMode) -> Self {
        Self {
            mode,
            focus: VaultFormField::Password,
            password: String::with_capacity(MAX_PASSWORD_BYTES),
            confirm: String::with_capacity(MAX_PASSWORD_BYTES),
            title: String::new(),
            username: String::new(),
            secret: String::with_capacity(MAX_SECRET_BYTES),
            unlocked: None,
            vault_lock: None,
            unlocked_dir: None,
            entries: Vec::new(),
            message: None,
            selected_id: None,
            revealed: None,
            editing_id: None,
            pending_delete: None,
            locked_secret_typed_unix: None,
            last_activity_unix: None,
        }
    }

    pub fn mode(&self) -> VaultFormMode {
        self.mode
    }

    pub fn focus(&self) -> VaultFormField {
        self.focus
    }

    /// Fields in tab order for the current state: password
    /// (plus confirmation when creating) while locked, the
    /// add-entry fields while unlocked.
    fn fields(&self) -> &'static [VaultFormField] {
        if self.unlocked.is_some() {
            &[
                VaultFormField::Title,
                VaultFormField::Username,
                VaultFormField::Secret,
            ]
        } else {
            match self.mode {
                VaultFormMode::Create => &[VaultFormField::Password, VaultFormField::Confirm],
                VaultFormMode::Unlock => &[VaultFormField::Password],
            }
        }
    }

    /// Clock for the untimed wrappers: the last activity
    /// stamp while unlocked (so simulated-time callers are
    /// not judged against the wall clock), else wall time.
    /// The GUI uses the `_at` forms with real time, which
    /// enforce the idle deadline before acting.
    fn form_now(&self) -> u64 {
        if self.unlocked.is_some() {
            self.last_activity_unix.unwrap_or_else(crate::now_unix)
        } else {
            crate::now_unix()
        }
    }

    /// Move focus to `field` if it is part of the current
    /// state (e.g. `Confirm` only while creating and locked,
    /// `Title` only while unlocked). Returns whether focus
    /// moved; an inapplicable field leaves focus unchanged.
    pub fn focus_field(&mut self, field: VaultFormField) -> bool {
        self.focus_field_at(field, self.form_now())
    }

    pub fn focus_field_at(&mut self, field: VaultFormField, now_unix: u64) -> bool {
        if self.enforce_idle(now_unix) {
            return false;
        }
        if self.fields().contains(&field) {
            // Navigating to a field re-masks any revealed
            // secret and cancels an armed delete confirmation:
            // both are looks/prompts, not modes.
            self.revealed = None;
            self.pending_delete = None;
            self.expire_locked_secrets(now_unix);
            self.focus = field;
            true
        } else {
            false
        }
    }

    pub fn focus_next(&mut self) {
        self.focus_next_at(self.form_now());
    }

    pub fn focus_next_at(&mut self, now_unix: u64) {
        if self.enforce_idle(now_unix) {
            return;
        }
        self.revealed = None;
        self.pending_delete = None;
        self.expire_locked_secrets(now_unix);
        let fields = self.fields();
        let at = fields.iter().position(|f| *f == self.focus).unwrap_or(0);
        self.focus = fields[(at + 1) % fields.len()];
    }

    pub fn focus_prev(&mut self) {
        self.focus_prev_at(self.form_now());
    }

    pub fn focus_prev_at(&mut self, now_unix: u64) {
        if self.enforce_idle(now_unix) {
            return;
        }
        self.revealed = None;
        self.pending_delete = None;
        self.expire_locked_secrets(now_unix);
        let fields = self.fields();
        let at = fields.iter().position(|f| *f == self.focus).unwrap_or(0);
        self.focus = fields[(at + fields.len() - 1) % fields.len()];
    }

    /// Route one typed character into the focused field.
    /// Returns false when the character is refused: a control
    /// character anywhere, a control/format character in
    /// title/username (the vault would reject the entry), or
    /// the field's length bound.
    pub fn type_char(&mut self, c: char) -> bool {
        self.type_char_at(c, self.form_now())
    }

    pub fn type_char_at(&mut self, c: char, now_unix: u64) -> bool {
        // Idle deadline first: typing after it must lock, not
        // revive, even if no tick fired.
        if self.enforce_idle(now_unix) {
            return false;
        }
        // Typing is a move away from any armed delete
        // confirmation, whatever field it lands in and even
        // if the character itself is refused.
        self.pending_delete = None;
        let now = now_unix;
        self.expire_locked_secrets(now);
        if c.is_control() {
            return false;
        }
        self.revealed = None;
        let (field, cap) = match self.focus {
            VaultFormField::Password => (&mut self.password, MAX_PASSWORD_BYTES),
            VaultFormField::Confirm => (&mut self.confirm, MAX_PASSWORD_BYTES),
            VaultFormField::Title => (&mut self.title, MAX_TITLE_BYTES),
            VaultFormField::Username => (&mut self.username, MAX_USERNAME_BYTES),
            VaultFormField::Secret => (&mut self.secret, MAX_SECRET_BYTES),
        };
        // Canonical crate set, not a local hand-list: the vault
        // entry validator refuses the full invisible/format set
        // (incl. U+13430..=U+1343F, U+FDD0..=U+FDEF,
        // U+FFF0..=U+FFF8 and plane noncharacters), so the form
        // must refuse the same chars at typing time instead of
        // accepting a title/username submit then rejects.
        if matches!(self.focus, VaultFormField::Title | VaultFormField::Username)
            && crate::is_invisible_format_char(c)
        {
            return false;
        }
        if field.len() + c.len_utf8() > cap {
            return false;
        }
        field.push(c);
        if self.unlocked.is_some() {
            self.note_activity(now);
        }
        if matches!(
            self.focus,
            VaultFormField::Password | VaultFormField::Confirm
        ) {
            self.locked_secret_typed_unix = Some(now);
        }
        true
    }

    pub fn backspace(&mut self) {
        self.backspace_at(self.form_now());
    }

    pub fn backspace_at(&mut self, now_unix: u64) {
        if self.enforce_idle(now_unix) {
            return;
        }
        self.revealed = None;
        self.pending_delete = None;
        let now = now_unix;
        self.expire_locked_secrets(now);
        if matches!(
            self.focus,
            VaultFormField::Password | VaultFormField::Confirm
        ) {
            self.locked_secret_typed_unix = Some(now);
        }
        match self.focus {
            VaultFormField::Password => backspace_wiping(&mut self.password),
            VaultFormField::Confirm => backspace_wiping(&mut self.confirm),
            VaultFormField::Title => {
                self.title.pop();
            }
            VaultFormField::Username => {
                self.username.pop();
            }
            VaultFormField::Secret => backspace_wiping(&mut self.secret),
        }
    }

    /// Masked password for display: one `*` per character,
    /// capped so a long password does not overflow the field.
    pub fn masked_password(&self) -> String {
        masked(&self.password)
    }

    pub fn masked_confirm(&self) -> String {
        masked(&self.confirm)
    }

    pub fn masked_secret(&self) -> String {
        masked(&self.secret)
    }

    /// The add-entry title as typed. Not a secret.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// The add-entry username as typed. Not a secret.
    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn message(&self) -> Option<&VaultFormMessage> {
        self.message.as_ref()
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    /// Entry summaries while unlocked; empty while locked.
    /// Never contains a secret (see [`VaultEntrySummary`]).
    pub fn entries(&self) -> &[VaultEntrySummary] {
        &self.entries
    }

    pub fn selected_id(&self) -> Option<u64> {
        self.selected_id
    }

    pub fn editing_id(&self) -> Option<u64> {
        self.editing_id
    }

    pub fn pending_delete_id(&self) -> Option<u64> {
        self.pending_delete.as_ref().map(|pending| pending.id)
    }

    /// Wipe typed locked secrets if they have been idle for
    /// [`LOCKED_SECRET_EXPIRY_SECS`] at `now_unix` (a stamp in
    /// the future — clock rollback — also expires: fail
    /// closed). Returns whether anything was wiped. No-op
    /// while unlocked (password fields are already empty).
    fn expire_locked_secrets(&mut self, now_unix: u64) -> bool {
        if self.unlocked.is_some() {
            return false;
        }
        let Some(last) = self.locked_secret_typed_unix else {
            return false;
        };
        if last <= now_unix && now_unix - last < LOCKED_SECRET_EXPIRY_SECS {
            return false;
        }
        let had_secret = !self.password.is_empty() || !self.confirm.is_empty();
        wipe(&mut self.password);
        wipe(&mut self.confirm);
        self.locked_secret_typed_unix = None;
        had_secret
    }

    /// Drop an armed delete confirmation whose window has
    /// closed at `now_unix` (future stamps fail closed too).
    fn expire_pending_delete(&mut self, now_unix: u64) -> bool {
        if let Some(pending) = &self.pending_delete {
            if pending.requested_unix > now_unix
                || now_unix - pending.requested_unix >= DELETE_CONFIRM_SECS
            {
                self.pending_delete = None;
                return true;
            }
        }
        false
    }

    /// Row window the GUI should draw so the selected entry
    /// stays visible when there are more entries than rows.
    pub fn visible_entry_range(&self, max_rows: usize) -> std::ops::Range<usize> {
        let len = self.entries.len();
        if max_rows == 0 {
            return 0..0;
        }
        if len <= max_rows {
            return 0..len;
        }
        let selected = self
            .selected_id
            .and_then(|id| self.entries.iter().position(|e| e.id == id))
            .unwrap_or(0);
        let start = selected.saturating_sub(max_rows / 2).min(len - max_rows);
        start..start + max_rows
    }

    /// Record user activity (any key or click in the dialog,
    /// or an operation below) at `now_unix`, resetting the
    /// idle auto-lock deadline. Monotonic: a backwards clock
    /// cannot shorten or extend it. No-op while locked.
    pub fn note_activity(&mut self, now_unix: u64) {
        if self.unlocked.is_none() {
            return;
        }
        // Activity arriving after the idle deadline must not
        // revive the session: enforce first, exactly as the
        // timed operations do. The one exception is a
        // backwards clock (`now` before the last stamp): that
        // is not idleness, it neither locks nor extends the
        // deadline (the stamp stays where it was).
        let backwards = matches!(self.last_activity_unix, Some(last) if now_unix < last);
        if !backwards && self.enforce_idle(now_unix) {
            return;
        }
        if let Some(vault) = &mut self.unlocked {
            vault.touch(now_unix);
            self.last_activity_unix = Some(match self.last_activity_unix {
                Some(last) => last.max(now_unix),
                None => now_unix,
            });
        }
    }

    /// Enforce the idle auto-lock deadline at `now_unix`
    /// before an operation records its own activity. Returns
    /// `true` when the form auto-locked (vault wiped and
    /// dropped, session lock released, mode back to
    /// `Unlock`, `AutoLocked` recorded) and the caller must
    /// fail without touching the vault; `false` when locked
    /// already or still within the deadline. A future-dated
    /// activity stamp or a missing stamp while unlocked
    /// fails closed, matching [`Self::tick`].
    fn enforce_idle(&mut self, now_unix: u64) -> bool {
        if self.unlocked.is_none() {
            return false;
        }
        let idle = match self.last_activity_unix {
            // Future stamp: fail closed (see auto_lock_remaining).
            Some(last) if last > now_unix => AUTO_LOCK_SECS,
            Some(last) => now_unix.saturating_sub(last),
            // Unlocked with no activity stamp cannot happen
            // through the public API; fail closed if it does.
            None => AUTO_LOCK_SECS,
        };
        if idle < AUTO_LOCK_SECS {
            return false;
        }
        self.lock_inner();
        // The vault file exists; reopening is an unlock,
        // not a create that would refuse as AlreadyExists.
        self.mode = VaultFormMode::Unlock;
        self.record(VaultFormMessage::AutoLocked);
        true
    }

    /// Idle seconds left before auto-lock; `None` while
    /// locked. For display/tests; enforcement is
    /// `enforce_idle`, driven by [`Self::tick`] and by every
    /// timed operation before it records activity.
    pub fn auto_lock_remaining(&self, now_unix: u64) -> Option<u64> {
        let last = self.last_activity_unix?;
        if self.unlocked.is_none() {
            return None;
        }
        // Future-dated activity (clock jumped, then corrected)
        // fails closed instead of extending the deadline.
        if last > now_unix {
            return Some(0);
        }
        Some(AUTO_LOCK_SECS.saturating_sub(now_unix.saturating_sub(last)))
    }

    /// Drive time-based state at `now_unix`. The GUI calls
    /// this on every event-loop wake while the dialog exists,
    /// so these fire even if the dialog is left untouched:
    /// a revealed secret re-masks at [`REVEAL_SECS`], an
    /// unlocked vault idle for [`AUTO_LOCK_SECS`] locks and
    /// wipes (the form becomes a fresh unlock form), an armed
    /// delete confirmation expires at [`DELETE_CONFIRM_SECS`],
    /// and typed locked secrets are wiped after
    /// [`LOCKED_SECRET_EXPIRY_SECS`] idle. Returns the message
    /// to display/audit, if anything changed. Boundary is
    /// exact: at precisely the deadline, it fires.
    pub fn tick(&mut self, now_unix: u64) -> Option<VaultFormMessage> {
        if self.unlocked.is_none() {
            self.revealed = None;
            self.pending_delete = None;
            // Typed locked secrets do not sit in the form
            // indefinitely waiting for a submit. Report it so
            // the host redraws the now-empty masked fields.
            if self.expire_locked_secrets(now_unix) {
                return Some(self.record(VaultFormMessage::Failed(
                    "the typed password expired after 120 seconds idle and was cleared".into(),
                )));
            }
            return None;
        }
        // Auto-lock first: it clears the confirmation too,
        // and must never be delayed by an expiry message.
        if self.enforce_idle(now_unix) {
            return Some(VaultFormMessage::AutoLocked);
        }
        if self.expire_pending_delete(now_unix) {
            return Some(self.record(VaultFormMessage::Failed(
                "the delete confirmation expired; nothing was deleted".into(),
            )));
        }
        if let Some((id, until)) = self.revealed {
            if now_unix >= until {
                self.revealed = None;
                return Some(self.record(VaultFormMessage::SecretHidden(id)));
            }
        }
        None
    }

    /// Select the entry reveal/edit/delete act on. Selecting
    /// a different entry re-masks any revealed secret and
    /// cancels a pending delete confirmation.
    pub fn select_entry(&mut self, id: u64, now_unix: u64) -> bool {
        if self.enforce_idle(now_unix) {
            return false;
        }
        if self.unlocked.is_none() || !self.entries.iter().any(|e| e.id == id) {
            return false;
        }
        self.note_activity(now_unix);
        if self.selected_id != Some(id) {
            self.revealed = None;
            self.pending_delete = None;
            self.selected_id = Some(id);
        }
        true
    }

    fn select_step(&mut self, now_unix: u64, forward: bool) -> Option<u64> {
        if self.enforce_idle(now_unix) {
            return None;
        }
        if self.unlocked.is_none() || self.entries.is_empty() {
            return None;
        }
        self.note_activity(now_unix);
        let at = self
            .selected_id
            .and_then(|id| self.entries.iter().position(|e| e.id == id))
            .unwrap_or(0);
        let len = self.entries.len();
        let next = if forward {
            (at + 1) % len
        } else {
            (at + len - 1) % len
        };
        let id = self.entries[next].id;
        if self.selected_id != Some(id) {
            self.revealed = None;
            self.pending_delete = None;
            self.selected_id = Some(id);
        }
        Some(id)
    }

    pub fn select_next(&mut self, now_unix: u64) -> Option<u64> {
        self.select_step(now_unix, true)
    }

    pub fn select_prev(&mut self, now_unix: u64) -> Option<u64> {
        self.select_step(now_unix, false)
    }

    /// Explicitly reveal one entry's secret for
    /// [`REVEAL_SECS`] seconds. Selects the entry, cancels
    /// any pending delete confirmation, and counts as
    /// activity (but activity does not extend the reveal).
    /// Entries with no secret (passkey references) refuse
    /// honestly instead of revealing an empty string.
    pub fn reveal_entry(&mut self, id: u64, now_unix: u64) -> VaultFormMessage {
        let message = self.reveal_inner(id, now_unix);
        self.record(message)
    }

    fn reveal_inner(&mut self, id: u64, now_unix: u64) -> VaultFormMessage {
        if self.enforce_idle(now_unix) {
            return VaultFormMessage::AutoLocked;
        }
        let Some(vault) = &self.unlocked else {
            return VaultFormMessage::Failed(
                "the vault is locked; unlock it before revealing a secret".into(),
            );
        };
        let Some(entry) = vault.get(id) else {
            return VaultFormMessage::Failed("that entry no longer exists".into());
        };
        if entry.secret.is_empty() {
            return VaultFormMessage::Failed("that entry has no secret to reveal".into());
        }
        self.note_activity(now_unix);
        self.selected_id = Some(id);
        self.pending_delete = None;
        self.revealed = Some((id, now_unix.saturating_add(REVEAL_SECS)));
        VaultFormMessage::Revealed(id)
    }

    /// Re-mask any revealed secret now. Returns the message
    /// to display/audit, or `None` if nothing was revealed.
    pub fn hide_secret(&mut self) -> Option<VaultFormMessage> {
        let (id, _) = self.revealed.take()?;
        Some(self.record(VaultFormMessage::SecretHidden(id)))
    }

    pub fn is_revealed(&self, id: u64, now_unix: u64) -> bool {
        // Window is [until-REVEAL_SECS, until): a reveal stamped
        // in the future is not yet (and must not become) visible
        // for longer than REVEAL_SECS of real time.
        matches!(self.revealed, Some((rid, until)) if rid == id
            && until.saturating_sub(REVEAL_SECS) <= now_unix && now_unix < until)
    }

    /// The revealed secret, borrowed from the vault's own
    /// copy, only while its reveal window is open. Masked
    /// (absent) by default, after the timeout, and after any
    /// lock/navigation. Callers must render it only; it must
    /// never enter a log, audit entry, or summary.
    pub fn revealed_secret(&self, now_unix: u64) -> Option<&str> {
        let (id, until) = self.revealed?;
        if now_unix >= until || now_unix < until.saturating_sub(REVEAL_SECS) {
            return None;
        }
        let secret = &self.unlocked.as_ref()?.get(id)?.secret;
        if secret.is_empty() {
            None
        } else {
            Some(secret)
        }
    }

    /// One Escape press: peel the innermost layer (revealed
    /// secret, pending delete, in-progress edit) before the
    /// GUI closes the dialog. See [`VaultEscape`].
    pub fn escape(&mut self, now_unix: u64) -> VaultEscape {
        if self.enforce_idle(now_unix) {
            // Already locked and wiped; nothing left to peel.
            return VaultEscape::CloseDialog;
        }
        self.note_activity(now_unix);
        if self.revealed.is_some() {
            self.hide_secret();
            VaultEscape::HidSecret
        } else if self.pending_delete.is_some() {
            self.pending_delete = None;
            VaultEscape::CancelledDelete
        } else if self.editing_id.is_some() {
            self.cancel_edit();
            VaultEscape::CancelledEdit
        } else {
            VaultEscape::CloseDialog
        }
    }

    fn record(&mut self, message: VaultFormMessage) -> VaultFormMessage {
        self.message = Some(message.clone());
        message
    }

    /// Create (mode `Create`) or unlock (mode `Unlock`) the
    /// vault in `state_dir`. The password and confirmation are
    /// wiped on every outcome, before this returns. On success
    /// the form is unlocked, summaries are populated (empty
    /// after create), and focus moves to the add-entry title.
    /// On failure the form stays locked with no summaries; a
    /// failed create leaves no vault file behind (see module
    /// docs for the crash-mid-write exception).
    pub fn submit(&mut self, state_dir: Option<&Path>, now_unix: u64) -> VaultFormMessage {
        self.submit_with_lock_timeout(state_dir, now_unix, vault::VAULT_LOCK_TIMEOUT)
    }

    /// [`Self::submit`] with a caller-chosen session-lock
    /// wait. Production always passes
    /// `vault::VAULT_LOCK_TIMEOUT`; tests pass zero so
    /// contention is exercised without waiting it out.
    fn submit_with_lock_timeout(
        &mut self,
        state_dir: Option<&Path>,
        now_unix: u64,
        lock_timeout: std::time::Duration,
    ) -> VaultFormMessage {
        // A submit arriving after the locked-secret idle
        // window (no tick fired) must not use the stale typed
        // password; a future stamp (clock rollback) fails
        // closed here too, exactly as the tick does.
        self.expire_locked_secrets(now_unix);
        let message = self.submit_inner(state_dir, now_unix, lock_timeout);
        if self.unlocked.is_some() {
            self.last_activity_unix = Some(now_unix);
            self.revealed = None;
            self.editing_id = None;
            self.pending_delete = None;
            if self.selected_id.is_none()
                || !self.entries.iter().any(|e| Some(e.id) == self.selected_id)
            {
                self.selected_id = self.entries.first().map(|e| e.id);
            }
        }
        wipe(&mut self.password);
        wipe(&mut self.confirm);
        self.locked_secret_typed_unix = None;
        self.focus = if self.unlocked.is_some() {
            // Success, or a refused re-submit while unlocked:
            // either way the add-entry fields are what's live.
            if self.fields().contains(&self.focus) {
                self.focus
            } else {
                VaultFormField::Title
            }
        } else {
            VaultFormField::Password
        };
        self.record(message)
    }

    fn submit_inner(
        &mut self,
        state_dir: Option<&Path>,
        now_unix: u64,
        lock_timeout: std::time::Duration,
    ) -> VaultFormMessage {
        if self.enforce_idle(now_unix) {
            return VaultFormMessage::AutoLocked;
        }
        if self.unlocked.is_some() {
            return VaultFormMessage::Failed(
                "the vault is already unlocked; lock it before creating or unlocking again".into(),
            );
        }
        if self.password.is_empty() {
            return VaultFormMessage::PasswordRequired;
        }
        if self.mode == VaultFormMode::Create {
            // Bytes, matching the vault's own minimum.
            if self.password.len() < vault::MIN_MASTER_PASSWORD_LEN {
                return VaultFormMessage::PasswordTooShort;
            }
            if !vault::ct_eq(self.password.as_bytes(), self.confirm.as_bytes()) {
                return VaultFormMessage::PasswordMismatch;
            }
        }
        let Some(dir) = state_dir else {
            return VaultFormMessage::NoStateDir;
        };
        match self.mode {
            VaultFormMode::Create => self.create_inner(dir, now_unix, lock_timeout),
            VaultFormMode::Unlock => self.unlock_inner(dir, now_unix, lock_timeout),
        }
    }

    fn create_inner(
        &mut self,
        dir: &Path,
        now_unix: u64,
        lock_timeout: std::time::Duration,
    ) -> VaultFormMessage {
        if let Err(m) = ensure_state_dir(dir) {
            return m;
        }
        let path = dir.join(VAULT_FILE_NAME);
        // Refuse anything already there, in any form, before
        // taking the lock or spending KDF work. The core
        // re-checks under the session lock and creates
        // exclusively; this only fails faster and cheaper, and
        // keeps an existing vault's answer `AlreadyExists`
        // even while another window holds it open.
        match std::fs::symlink_metadata(&path) {
            Ok(_) => return VaultFormMessage::AlreadyExists,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return VaultFormMessage::Failed(format!(
                    "could not inspect the vault path ({:?})",
                    e.kind()
                ))
            }
        }
        let mut rng = vault::OsRandom;
        // Session lock first, then create + seal + exclusive
        // write under it. On contention (another window is
        // creating/opening this vault) this fails closed as
        // `LockedElsewhere` and creates nothing; on any other
        // failure the core leaves no partial vault behind.
        let (unlocked, lock) = match vault::create_vault_file_with_timeout(
            &path,
            self.password.as_bytes(),
            &mut rng,
            now_unix,
            lock_timeout,
        ) {
            Ok(pair) => pair,
            Err(e) => return map_open_error(e),
        };
        self.entries = Vec::new();
        self.unlocked_dir = Some(std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()));
        self.unlocked = Some(unlocked);
        self.vault_lock = Some(lock);
        VaultFormMessage::Created
    }

    fn unlock_inner(
        &mut self,
        dir: &Path,
        now_unix: u64,
        lock_timeout: std::time::Duration,
    ) -> VaultFormMessage {
        let path = dir.join(VAULT_FILE_NAME);
        // A genuinely absent vault is reported as absent
        // before any lock is taken, so a stray unlock attempt
        // creates neither the vault nor its lock file (and
        // never waits on a lock for a file that is not there).
        // Anything present in any form — dangling symlink,
        // directory, FIFO — goes through the locked load,
        // which refuses it honestly rather than as absent.
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return VaultFormMessage::Failed("vault file does not exist".into());
            }
            Err(e) => {
                return VaultFormMessage::Failed(format!(
                    "could not inspect the vault path ({:?})",
                    e.kind()
                ));
            }
        }
        // Session lock first, then load + decrypt under it, so
        // the entries this form edits are the ones its saves
        // replace. Contention fails closed as
        // `LockedElsewhere`; a wrong password releases the
        // lock with the error, so a retry is never blocked by
        // this attempt.
        let (unlocked, lock) = match vault::unlock_vault_file_with_timeout(
            &path,
            self.password.as_bytes(),
            now_unix,
            lock_timeout,
        ) {
            Ok(pair) => pair,
            Err(e) => return map_open_error(e),
        };
        self.entries = summaries(&unlocked);
        let count = self.entries.len();
        self.unlocked_dir = Some(std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()));
        self.unlocked = Some(unlocked);
        self.vault_lock = Some(lock);
        VaultFormMessage::Unlocked(count)
    }

    /// Add a login entry from the title/username/secret fields
    /// and persist it (re-seal + atomic save) before claiming
    /// success. Title and secret are required; title/username
    /// are trimmed, the secret is stored exactly as typed.
    /// The secret field is wiped on every outcome; title and
    /// username are kept on failure and cleared on success.
    /// If sealing or saving fails, the entry is rolled back
    /// out of memory so memory matches disk (see module docs
    /// for the one post-rename ambiguity).
    pub fn add_entry(&mut self, state_dir: Option<&Path>, now_unix: u64) -> VaultFormMessage {
        if self.enforce_idle(now_unix) {
            // lock_inner already wiped every field (secret
            // included) and reset focus to Password.
            return VaultFormMessage::AutoLocked;
        }
        self.note_activity(now_unix);
        self.pending_delete = None;
        let message = self.add_entry_inner(state_dir, now_unix);
        if let VaultFormMessage::Added(id) = &message {
            self.selected_id = Some(*id);
        }
        wipe(&mut self.secret);
        match &message {
            VaultFormMessage::Added(_) => {
                // Success re-masks any revealed secret: the
                // list just changed under it.
                self.revealed = None;
                wipe(&mut self.title);
                wipe(&mut self.username);
                self.focus = VaultFormField::Title;
            }
            VaultFormMessage::TitleRequired => self.focus = VaultFormField::Title,
            VaultFormMessage::SecretRequired => self.focus = VaultFormField::Secret,
            _ => {
                if self.unlocked.is_none() {
                    self.focus = VaultFormField::Password;
                }
            }
        }
        self.record(message)
    }

    fn add_entry_inner(&mut self, state_dir: Option<&Path>, now_unix: u64) -> VaultFormMessage {
        if self.unlocked.is_none() {
            return VaultFormMessage::Failed(
                "the vault is locked; unlock it before adding an entry".into(),
            );
        }
        if self.editing_id.is_some() {
            return VaultFormMessage::Failed(
                "finish or cancel the edit before adding an entry".into(),
            );
        }
        let title = self.title.trim();
        if title.is_empty() {
            return VaultFormMessage::TitleRequired;
        }
        if self.secret.is_empty() {
            return VaultFormMessage::SecretRequired;
        }
        if let Err(m) = self.check_state_dir(state_dir) {
            return m;
        }
        if self.vault_lock.is_none() {
            // Unlocked without the session lock cannot happen
            // through the public API; if it ever does, saving
            // unlocked would race another window, so fail
            // closed and lock instead.
            self.lock_inner();
            return VaultFormMessage::Failed(
                "the vault session lock was lost; the vault was locked — unlock it again".into(),
            );
        }
        let entry = VaultEntry::new_login(title, self.username.trim(), &self.secret, now_unix);
        // Persist under the held session lock, addressed to
        // the exact path the lock names. The core rolls the
        // entry back out of memory if sealing/saving fails,
        // so memory stays equal to the last saved state.
        let path = self
            .vault_lock
            .as_ref()
            .expect("checked above")
            .vault_path()
            .to_path_buf();
        let mut rng = vault::OsRandom;
        let vault = self.unlocked.as_mut().expect("checked unlocked above");
        let lock = self.vault_lock.as_ref().expect("checked above");
        let id = match vault.add_entry_and_save_locked(entry, now_unix, &path, lock, &mut rng) {
            Ok(id) => id,
            Err(e) => return VaultFormMessage::Failed(e.to_string()),
        };
        self.entries = summaries(self.unlocked.as_ref().expect("still unlocked"));
        VaultFormMessage::Added(id)
    }

    /// The directory this vault may be re-sealed into: the
    /// one it was created in or unlocked from. Anything else
    /// would rename a re-sealed vault over a different
    /// directory's vault file.
    fn check_state_dir(&self, state_dir: Option<&Path>) -> Result<(), VaultFormMessage> {
        let Some(dir) = state_dir else {
            return Err(VaultFormMessage::NoStateDir);
        };
        let supplied = std::fs::canonicalize(dir).ok();
        if supplied.is_none() || supplied != self.unlocked_dir {
            return Err(VaultFormMessage::Failed(
                "the state directory changed since unlock; lock and unlock again".into(),
            ));
        }
        Ok(())
    }

    /// Re-seal the in-memory vault and atomically save it
    /// under the held session lock, addressed to the exact
    /// path the lock was acquired for. Plain
    /// `vault::save_sealed` must never be used here: it would
    /// wait on this form's own session lock and then fail.
    /// Callers check the state directory first and roll their
    /// mutation back on error (see module docs for the one
    /// post-rename ambiguity).
    fn seal_and_save(&mut self) -> Result<(), VaultFormMessage> {
        let Some(lock) = self.vault_lock.as_ref() else {
            return Err(VaultFormMessage::Failed(
                "the vault session lock was lost; lock and unlock the vault again".into(),
            ));
        };
        let path = lock.vault_path().to_path_buf();
        let mut rng = vault::OsRandom;
        let vault = self.unlocked.as_mut().expect("checked unlocked by caller");
        let lock = self.vault_lock.as_ref().expect("checked above");
        vault
            .save_to_file_locked(&path, lock, &mut rng)
            .map_err(|e| VaultFormMessage::Failed(e.to_string()))
    }

    /// Load one entry into the title/username fields for
    /// editing. The secret field starts empty: blank means
    /// "keep the current secret", so the secret is never
    /// copied into a form field just to edit a title.
    /// Re-masks any reveal and cancels a pending delete.
    pub fn begin_edit(&mut self, id: u64, now_unix: u64) -> bool {
        if self.enforce_idle(now_unix) {
            return false;
        }
        let Some(vault) = &self.unlocked else {
            return false;
        };
        let Some(entry) = vault.get(id) else {
            return false;
        };
        let (title, username) = (entry.title.clone(), entry.username.clone());
        self.note_activity(now_unix);
        self.revealed = None;
        self.pending_delete = None;
        self.selected_id = Some(id);
        self.editing_id = Some(id);
        wipe(&mut self.title);
        wipe(&mut self.username);
        wipe(&mut self.secret);
        self.title = title;
        self.username = username;
        self.focus = VaultFormField::Title;
        true
    }

    /// Abandon an in-progress edit, clearing the fields
    /// (secret wiped). The stored entry is untouched.
    pub fn cancel_edit(&mut self) {
        self.editing_id = None;
        wipe(&mut self.title);
        wipe(&mut self.username);
        wipe(&mut self.secret);
        if self.unlocked.is_some() {
            self.focus = VaultFormField::Title;
        }
    }

    /// Save the in-progress edit: title/username from the
    /// fields (trimmed), secret replaced only if typed, all
    /// other entry data preserved. Validation matches
    /// add-entry for the resulting entry. The secret field
    /// is wiped on every outcome; title/username and the
    /// editing state are kept on failure for retry. If
    /// sealing/saving fails, the original entry is restored
    /// in memory so memory matches disk.
    pub fn save_edit(&mut self, state_dir: Option<&Path>, now_unix: u64) -> VaultFormMessage {
        if self.enforce_idle(now_unix) {
            return VaultFormMessage::AutoLocked;
        }
        self.note_activity(now_unix);
        self.pending_delete = None;
        let message = self.save_edit_inner(state_dir, now_unix);
        wipe(&mut self.secret);
        match &message {
            VaultFormMessage::Edited(id) => {
                self.selected_id = Some(*id);
                self.editing_id = None;
                wipe(&mut self.title);
                wipe(&mut self.username);
                self.focus = VaultFormField::Title;
            }
            VaultFormMessage::TitleRequired => self.focus = VaultFormField::Title,
            VaultFormMessage::SecretRequired => self.focus = VaultFormField::Secret,
            _ => {
                if self.unlocked.is_none() {
                    self.focus = VaultFormField::Password;
                }
            }
        }
        self.record(message)
    }

    fn save_edit_inner(&mut self, state_dir: Option<&Path>, now_unix: u64) -> VaultFormMessage {
        if self.unlocked.is_none() {
            return VaultFormMessage::Failed(
                "the vault is locked; unlock it before editing an entry".into(),
            );
        }
        let Some(id) = self.editing_id else {
            return VaultFormMessage::Failed("no entry is being edited".into());
        };
        let title = self.title.trim();
        if title.is_empty() {
            return VaultFormMessage::TitleRequired;
        }
        // Clone the original for rollback. This is the one
        // place a secret is copied; it is wiped on success
        // and moved back into the vault on rollback.
        let mut original = match self.unlocked.as_ref().and_then(|v| v.get(id)) {
            Some(entry) => entry.clone(),
            None => {
                self.cancel_edit();
                return VaultFormMessage::Failed("that entry no longer exists".into());
            }
        };
        if self.secret.is_empty()
            && original.secret.is_empty()
            && original.kind != EntryKind::PasskeyReference
        {
            wipe_entry_secrets(&mut original);
            return VaultFormMessage::SecretRequired;
        }
        if let Err(m) = self.check_state_dir(state_dir) {
            wipe_entry_secrets(&mut original);
            return m;
        }
        if self.vault_lock.is_none() {
            wipe_entry_secrets(&mut original);
            self.lock_inner();
            return VaultFormMessage::Failed(
                "the vault session lock was lost; the vault was locked — unlock it again".into(),
            );
        }
        let mut edited = original.clone();
        edited.title = title.to_string();
        edited.username = self.username.trim().to_string();
        if !self.secret.is_empty() {
            wipe(&mut edited.secret);
            edited.secret = self.secret.clone();
        }
        let vault = self.unlocked.as_mut().expect("checked unlocked above");
        if let Err(e) = vault.update(edited, now_unix) {
            wipe_entry_secrets(&mut original);
            return VaultFormMessage::Failed(e.to_string());
        }
        if let Err(m) = self.seal_and_save() {
            // Roll memory back to the original entry. If even
            // that fails, memory cannot be trusted to match
            // disk: fail closed and lock (see module docs).
            let restored = match self.unlocked.as_mut() {
                Some(v) => v.update(original, now_unix).is_ok(),
                None => {
                    wipe_entry_secrets(&mut original);
                    false
                }
            };
            if restored {
                self.entries = summaries(self.unlocked.as_ref().expect("still unlocked"));
            } else {
                self.lock_inner();
            }
            return m;
        }
        wipe_entry_secrets(&mut original);
        self.revealed = None;
        self.entries = summaries(self.unlocked.as_ref().expect("still unlocked"));
        VaultFormMessage::Edited(id)
    }

    /// Ask to delete one entry: selects it, re-masks any
    /// reveal, and arms the confirmation. Nothing is removed
    /// until [`Self::confirm_delete`].
    pub fn request_delete(&mut self, id: u64, now_unix: u64) -> bool {
        if self.enforce_idle(now_unix) {
            return false;
        }
        if self.unlocked.is_none() {
            return false;
        }
        let Some(title) = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.title.clone())
        else {
            return false;
        };
        self.note_activity(now_unix);
        self.revealed = None;
        self.selected_id = Some(id);
        self.pending_delete = Some(PendingDelete {
            id,
            title,
            requested_unix: now_unix,
        });
        true
    }

    pub fn cancel_delete(&mut self) {
        self.pending_delete = None;
    }

    /// Delete the entry armed by [`Self::request_delete`],
    /// re-sealing and saving before claiming `Deleted`.
    /// Without a pending confirmation this refuses. On a
    /// seal/save failure the form locks (fail-closed
    /// rollback; see module docs) and reports `Failed`.
    pub fn confirm_delete(&mut self, state_dir: Option<&Path>, now_unix: u64) -> VaultFormMessage {
        // Any confirm attempt consumes the confirmation —
        // including one that fails on the state directory,
        // expiry, or a changed title — so it can never be
        // replayed by a later stray confirm.
        let pending = self.pending_delete.take();
        if self.enforce_idle(now_unix) {
            return VaultFormMessage::AutoLocked;
        }
        self.note_activity(now_unix);
        let message = self.confirm_delete_inner(pending, state_dir, now_unix);
        if self.unlocked.is_none() {
            self.focus = VaultFormField::Password;
        }
        self.record(message)
    }

    fn confirm_delete_inner(
        &mut self,
        pending: Option<PendingDelete>,
        state_dir: Option<&Path>,
        now_unix: u64,
    ) -> VaultFormMessage {
        if self.unlocked.is_none() {
            return VaultFormMessage::Failed(
                "the vault is locked; unlock it before deleting an entry".into(),
            );
        }
        let Some(pending) = pending else {
            return VaultFormMessage::Failed(
                "deletion was not confirmed; nothing was deleted".into(),
            );
        };
        if pending.requested_unix > now_unix
            || now_unix - pending.requested_unix >= DELETE_CONFIRM_SECS
        {
            return VaultFormMessage::Failed(
                "the delete confirmation expired; nothing was deleted — request deletion again"
                    .into(),
            );
        }
        let id = pending.id;
        // Check the save target before mutating anything, so
        // a wrong/missing directory refuses cleanly instead
        // of forcing the fail-closed lock below.
        if let Err(m) = self.check_state_dir(state_dir) {
            return m;
        }
        if self.vault_lock.is_none() {
            self.lock_inner();
            return VaultFormMessage::Failed(
                "the vault session lock was lost; the vault was locked — unlock it again".into(),
            );
        }
        // Bound to the title snapshot: if the entry was
        // retitled since the request, this is not the
        // deletion the user confirmed.
        match self.unlocked.as_ref().and_then(|v| v.get(id)) {
            Some(entry) if entry.title == pending.title => {}
            Some(_) => {
                return VaultFormMessage::Failed(
                    "that entry's title changed since deletion was requested; \
                     nothing was deleted — request deletion again"
                        .into(),
                );
            }
            None => {
                self.entries = summaries(self.unlocked.as_ref().expect("still unlocked"));
                return VaultFormMessage::Failed("that entry no longer exists".into());
            }
        }
        self.revealed = None;
        let removed = self
            .unlocked
            .as_mut()
            .map(|v| v.remove(id, now_unix))
            .unwrap_or(false);
        if !removed {
            self.entries = summaries(self.unlocked.as_ref().expect("still unlocked"));
            return VaultFormMessage::Failed("that entry no longer exists".into());
        }
        if let Err(m) = self.seal_and_save() {
            // No public API re-inserts under the original id,
            // so drop the unlocked copy: disk (which still
            // holds the entry, modulo the post-rename sync
            // ambiguity) is the truth the user re-unlocks.
            self.lock_inner();
            return match m {
                VaultFormMessage::Failed(e) => VaultFormMessage::Failed(format!(
                    "the deletion could not be saved ({e}); the vault was locked so memory matches disk — unlock to see what is stored"
                )),
                other => other,
            };
        }
        if self.editing_id == Some(id) {
            self.cancel_edit();
        }
        self.entries = summaries(self.unlocked.as_ref().expect("still unlocked"));
        if self.selected_id == Some(id) {
            self.selected_id = self.entries.first().map(|e| e.id);
        }
        VaultFormMessage::Deleted(id)
    }

    /// Lock the vault: drop the unlocked vault (wiping its key
    /// and entry secrets), clear summaries, wipe/clear every
    /// field, and release the session lock. Idempotent — locking a locked form still
    /// clears the fields and reports `Locked`.
    pub fn lock(&mut self) -> VaultFormMessage {
        self.lock_inner();
        self.record(VaultFormMessage::Locked)
    }

    /// Wipe everything unlocked state holds, without
    /// recording a message (callers record `Locked` or
    /// `AutoLocked`, or a `Failed` explaining the lock).
    fn lock_inner(&mut self) {
        // A form that held an unlocked vault knows the vault
        // exists: reopening is an unlock, never a create.
        if self.unlocked.is_some() || self.vault_lock.is_some() {
            self.mode = VaultFormMode::Unlock;
        }
        let vault = self.unlocked.take();
        self.unlocked_dir = None;
        self.entries.clear();
        self.selected_id = None;
        self.revealed = None;
        self.editing_id = None;
        self.pending_delete = None;
        self.locked_secret_typed_unix = None;
        self.last_activity_unix = None;
        wipe(&mut self.password);
        wipe(&mut self.confirm);
        wipe(&mut self.secret);
        wipe(&mut self.title);
        wipe(&mut self.username);
        self.focus = VaultFormField::Password;
        // Wipe the vault (key and entry secrets) before
        // releasing the session lock, so another window can
        // only open the vault once this session holds nothing.
        if let Some(vault) = vault {
            vault.lock();
        }
        drop(self.vault_lock.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const NOW: u64 = 1_700_000_010;
    const MASTER: &str = "correct horse battery staple";
    const ENTRY_SECRET: &str = "entry-secret-do-not-leak";

    fn temp_dir(name: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "crabby-vault-gui-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Private like a real state dir: the locked save
        // refuses a group/other-writable vault directory.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    fn type_into(form: &mut VaultForm, field: VaultFormField, text: &str) {
        type_into_at(form, field, text, NOW)
    }

    fn type_into_at(form: &mut VaultForm, field: VaultFormField, text: &str, at: u64) {
        assert!(
            form.focus_field_at(field, at),
            "field {field:?} not focusable"
        );
        for c in text.chars() {
            assert!(form.type_char_at(c, at), "refused {c:?}");
        }
    }

    fn create_form(dir: &Path) -> VaultForm {
        let mut form = VaultForm::new(VaultFormMode::Create);
        type_into(&mut form, VaultFormField::Password, MASTER);
        type_into(&mut form, VaultFormField::Confirm, MASTER);
        assert_eq!(form.submit(Some(dir), NOW), VaultFormMessage::Created);
        form
    }

    fn add_entry(form: &mut VaultForm, dir: &Path, title: &str, secret: &str) -> u64 {
        type_into(form, VaultFormField::Title, title);
        type_into(form, VaultFormField::Username, "user@example.com");
        type_into(form, VaultFormField::Secret, secret);
        match form.add_entry(Some(dir), NOW) {
            VaultFormMessage::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        }
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn create_add_lock_unlock_roundtrip() {
        let base = temp_dir("roundtrip");
        // Nonexistent nested state dir: create makes it.
        let dir = base.join("state");
        let mut form = create_form(&dir);
        assert!(form.is_unlocked());
        assert!(form.entries().is_empty());
        assert_eq!(form.masked_password(), "");
        assert_eq!(form.masked_confirm(), "");
        assert_eq!(form.focus(), VaultFormField::Title);
        assert_eq!(form.message(), Some(&VaultFormMessage::Created));
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::metadata(dir.join(VAULT_FILE_NAME)).unwrap();
            assert_eq!(meta.mode() & 0o777, 0o600);
            let dmeta = std::fs::metadata(&dir).unwrap();
            assert_eq!(dmeta.mode() & 0o777, 0o700);
        }

        type_into(&mut form, VaultFormField::Title, "Example Bank");
        type_into(&mut form, VaultFormField::Username, "user@example.com");
        type_into(&mut form, VaultFormField::Secret, ENTRY_SECRET);
        // Password field is not focusable while unlocked.
        assert!(!form.focus_field(VaultFormField::Password));
        assert_eq!(form.add_entry(Some(&dir), NOW), VaultFormMessage::Added(1));
        // Success clears all add-entry fields, secret included.
        assert_eq!(form.title(), "");
        assert_eq!(form.username(), "");
        assert_eq!(form.masked_secret(), "");
        assert_eq!(form.entries().len(), 1);
        let summary = &form.entries()[0];
        assert_eq!(summary.id, 1);
        assert_eq!(summary.kind, "Login");
        assert_eq!(summary.title, "Example Bank");
        assert_eq!(summary.username, "user@example.com");
        assert!(!format!("{summary:?}").contains(ENTRY_SECRET));
        assert!(!format!("{form:?}").contains(ENTRY_SECRET));

        // Sealed bytes contain neither secret nor master password.
        let sealed = std::fs::read(dir.join(VAULT_FILE_NAME)).unwrap();
        assert!(!contains(&sealed, ENTRY_SECRET.as_bytes()));
        assert!(!contains(&sealed, MASTER.as_bytes()));

        // Re-submit while unlocked fails closed, stays unlocked.
        match form.submit(Some(&dir), NOW) {
            VaultFormMessage::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        assert!(form.is_unlocked());
        assert_eq!(form.entries().len(), 1);

        // Lock clears summaries and fields; add then fails.
        type_into(&mut form, VaultFormField::Title, "Leftover");
        type_into(&mut form, VaultFormField::Secret, "leftover-secret");
        assert_eq!(form.lock(), VaultFormMessage::Locked);
        assert!(!form.is_unlocked());
        assert!(form.entries().is_empty());
        assert_eq!(form.title(), "");
        assert_eq!(form.masked_secret(), "");
        assert_eq!(form.focus(), VaultFormField::Password);
        match form.add_entry(Some(&dir), NOW) {
            VaultFormMessage::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }

        // Fresh unlock form: entry persisted, summary only.
        let mut form = VaultForm::new(VaultFormMode::Unlock);
        type_into(&mut form, VaultFormField::Password, MASTER);
        assert_eq!(form.submit(Some(&dir), NOW), VaultFormMessage::Unlocked(1));
        assert_eq!(form.masked_password(), "");
        assert_eq!(form.entries().len(), 1);
        assert_eq!(form.entries()[0].title, "Example Bank");
        assert!(!format!("{:?}", form.entries()).contains(ENTRY_SECRET));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn create_refuses_overwrite_in_any_form() {
        let dir = temp_dir("overwrite");
        let form = create_form(&dir);
        drop(form);
        let path = dir.join(VAULT_FILE_NAME);
        let before = std::fs::read(&path).unwrap();

        // Existing regular file: refused, bytes preserved.
        let mut form = VaultForm::new(VaultFormMode::Create);
        type_into(&mut form, VaultFormField::Password, "another password");
        type_into(&mut form, VaultFormField::Confirm, "another password");
        assert_eq!(
            form.submit(Some(&dir), NOW),
            VaultFormMessage::AlreadyExists
        );
        assert!(!form.is_unlocked());
        assert_eq!(form.masked_password(), "");
        assert_eq!(std::fs::read(&path).unwrap(), before);

        // Directory at the vault path: refused, left in place.
        let dir2 = temp_dir("overwrite-dir");
        std::fs::create_dir(dir2.join(VAULT_FILE_NAME)).unwrap();
        let mut form = VaultForm::new(VaultFormMode::Create);
        type_into(&mut form, VaultFormField::Password, MASTER);
        type_into(&mut form, VaultFormField::Confirm, MASTER);
        assert_eq!(
            form.submit(Some(&dir2), NOW),
            VaultFormMessage::AlreadyExists
        );
        assert!(dir2.join(VAULT_FILE_NAME).is_dir());

        // Symlink at the vault path (to a victim file, and
        // dangling): refused, target untouched.
        #[cfg(unix)]
        {
            let dir3 = temp_dir("overwrite-link");
            let victim = dir3.join("victim.txt");
            std::fs::write(&victim, b"victim bytes").unwrap();
            std::os::unix::fs::symlink(&victim, dir3.join(VAULT_FILE_NAME)).unwrap();
            let mut form = VaultForm::new(VaultFormMode::Create);
            type_into(&mut form, VaultFormField::Password, MASTER);
            type_into(&mut form, VaultFormField::Confirm, MASTER);
            assert_eq!(
                form.submit(Some(&dir3), NOW),
                VaultFormMessage::AlreadyExists
            );
            assert_eq!(std::fs::read(&victim).unwrap(), b"victim bytes");
            assert!(std::fs::symlink_metadata(dir3.join(VAULT_FILE_NAME))
                .unwrap()
                .file_type()
                .is_symlink());

            let dir4 = temp_dir("overwrite-dangling");
            std::os::unix::fs::symlink(dir4.join("nowhere"), dir4.join(VAULT_FILE_NAME)).unwrap();
            let mut form = VaultForm::new(VaultFormMode::Create);
            type_into(&mut form, VaultFormField::Password, MASTER);
            type_into(&mut form, VaultFormField::Confirm, MASTER);
            assert_eq!(
                form.submit(Some(&dir4), NOW),
                VaultFormMessage::AlreadyExists
            );
            let _ = std::fs::remove_dir_all(&dir3);
            let _ = std::fs::remove_dir_all(&dir4);
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn create_validation_and_no_state_dir() {
        let dir = temp_dir("validation");
        // Empty password.
        let mut form = VaultForm::new(VaultFormMode::Create);
        assert_eq!(
            form.submit(Some(&dir), NOW),
            VaultFormMessage::PasswordRequired
        );
        // Too short (bytes), even with matching confirm.
        type_into(&mut form, VaultFormField::Password, "short");
        type_into(&mut form, VaultFormField::Confirm, "short");
        assert_eq!(
            form.submit(Some(&dir), NOW),
            VaultFormMessage::PasswordTooShort
        );
        assert_eq!(form.masked_password(), "");
        assert_eq!(form.masked_confirm(), "");
        // Mismatch (same length and different length).
        type_into(&mut form, VaultFormField::Password, MASTER);
        type_into(
            &mut form,
            VaultFormField::Confirm,
            "correct horse battery staplf",
        );
        assert_eq!(
            form.submit(Some(&dir), NOW),
            VaultFormMessage::PasswordMismatch
        );
        assert_eq!(form.masked_password(), "");
        assert_eq!(form.masked_confirm(), "");
        type_into(&mut form, VaultFormField::Password, MASTER);
        assert_eq!(
            form.submit(Some(&dir), NOW),
            VaultFormMessage::PasswordMismatch
        );
        // No state directory.
        type_into(&mut form, VaultFormField::Password, MASTER);
        type_into(&mut form, VaultFormField::Confirm, MASTER);
        assert_eq!(form.submit(None, NOW), VaultFormMessage::NoStateDir);
        assert_eq!(form.masked_password(), "");
        assert!(!form.is_unlocked());
        // Nothing was created by any refused attempt.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

        // Unlock with no password / no state dir / missing vault.
        let mut form = VaultForm::new(VaultFormMode::Unlock);
        assert_eq!(
            form.submit(Some(&dir), NOW),
            VaultFormMessage::PasswordRequired
        );
        type_into(&mut form, VaultFormField::Password, MASTER);
        assert_eq!(form.submit(None, NOW), VaultFormMessage::NoStateDir);
        assert_eq!(form.masked_password(), "");
        type_into(&mut form, VaultFormField::Password, MASTER);
        match form.submit(Some(&dir), NOW) {
            VaultFormMessage::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        assert!(!form.is_unlocked());
        assert_eq!(form.masked_password(), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_password_fails_closed() {
        let dir = temp_dir("wrong");
        drop(create_form(&dir));
        let mut form = VaultForm::new(VaultFormMode::Unlock);
        type_into(&mut form, VaultFormField::Password, "wrong password here");
        match form.submit(Some(&dir), NOW) {
            VaultFormMessage::Failed(e) => {
                assert!(!e.contains("wrong password here"), "{e}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        assert!(!form.is_unlocked());
        assert!(form.entries().is_empty());
        assert_eq!(form.masked_password(), "");
        assert_eq!(form.focus(), VaultFormField::Password);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_entry_validation_and_locked() {
        // Locked form: add fails, secret wiped, title kept.
        let mut form = VaultForm::new(VaultFormMode::Unlock);
        // Title/secret are not focusable while locked, so this
        // also covers a GUI calling add_entry out of turn.
        match form.add_entry(None, NOW) {
            VaultFormMessage::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }

        let dir = temp_dir("add-validation");
        let mut form = create_form(&dir);
        // Missing title (whitespace only counts as missing).
        type_into(&mut form, VaultFormField::Title, "   ");
        type_into(&mut form, VaultFormField::Secret, ENTRY_SECRET);
        assert_eq!(
            form.add_entry(Some(&dir), NOW),
            VaultFormMessage::TitleRequired
        );
        assert_eq!(form.masked_secret(), "", "secret wiped on failure");
        assert_eq!(form.focus(), VaultFormField::Title);
        // Missing secret; title kept for retry.
        type_into(&mut form, VaultFormField::Title, "Bank");
        assert_eq!(
            form.add_entry(Some(&dir), NOW),
            VaultFormMessage::SecretRequired
        );
        assert_eq!(form.focus(), VaultFormField::Secret);
        // No state dir; secret wiped, title/username kept.
        type_into(&mut form, VaultFormField::Username, "user");
        type_into(&mut form, VaultFormField::Secret, ENTRY_SECRET);
        assert_eq!(form.add_entry(None, NOW), VaultFormMessage::NoStateDir);
        assert_eq!(form.masked_secret(), "");
        assert!(form.title().contains("Bank"));
        assert_eq!(form.username(), "user");
        // Different state directory: refused, nothing written there.
        let other = temp_dir("add-other-dir");
        type_into(&mut form, VaultFormField::Secret, ENTRY_SECRET);
        match form.add_entry(Some(&other), NOW) {
            VaultFormMessage::Failed(_) => {}
            other_msg => panic!("expected Failed, got {other_msg:?}"),
        }
        assert_eq!(form.masked_secret(), "");
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
        assert!(form.entries().is_empty());
        // Correct directory now succeeds; title was trimmed.
        type_into(&mut form, VaultFormField::Secret, ENTRY_SECRET);
        assert_eq!(form.add_entry(Some(&dir), NOW), VaultFormMessage::Added(1));
        assert_eq!(form.entries()[0].title, "Bank");

        // Add-entry typing bounds and format-character refusal.
        assert!(form.focus_field(VaultFormField::Title));
        assert!(!form.type_char('\u{202e}'), "bidi override refused");
        for _ in 0..MAX_TITLE_BYTES {
            assert!(form.type_char('t'));
        }
        assert!(!form.type_char('t'));
        assert!(form.focus_field(VaultFormField::Username));
        for _ in 0..MAX_USERNAME_BYTES {
            assert!(form.type_char('u'));
        }
        assert!(!form.type_char('u'));
        assert!(form.focus_field(VaultFormField::Secret));
        for _ in 0..MAX_SECRET_BYTES {
            assert!(form.type_char('s'));
        }
        assert!(!form.type_char('s'));
        assert_eq!(form.masked_secret().len(), MASK_CAP);
        assert!(!format!("{form:?}").contains("ssss"));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn add_entry_save_failure_rolls_back() {
        let dir = temp_dir("rollback");
        let mut form = create_form(&dir);
        // Replace the vault file with a directory: the locked
        // save must refuse the non-regular target, and the
        // entry must be rolled back out of memory rather than
        // claimed.
        // (Permission-based failure would not bite as root.)
        std::fs::remove_file(dir.join(VAULT_FILE_NAME)).unwrap();
        std::fs::create_dir(dir.join(VAULT_FILE_NAME)).unwrap();
        type_into(&mut form, VaultFormField::Title, "Bank");
        type_into(&mut form, VaultFormField::Username, "user");
        type_into(&mut form, VaultFormField::Secret, ENTRY_SECRET);
        let result = form.add_entry(Some(&dir), NOW);
        std::fs::remove_dir(dir.join(VAULT_FILE_NAME)).unwrap();
        match result {
            VaultFormMessage::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        assert!(form.is_unlocked(), "rollback keeps the vault unlocked");
        assert!(form.entries().is_empty(), "memory matches disk");
        assert_eq!(form.masked_secret(), "");
        assert_eq!(form.title(), "Bank", "title kept for retry");
        // Retry once the path is clear succeeds. The id is 2:
        // rollback removes the entry but does not recycle its
        // id, so a later entry can never alias the failed one.
        type_into(&mut form, VaultFormField::Secret, ENTRY_SECRET);
        assert_eq!(form.add_entry(Some(&dir), NOW), VaultFormMessage::Added(2));
        assert_eq!(form.entries().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn typing_bounds_focus_and_masking() {
        let mut form = VaultForm::new(VaultFormMode::Create);
        assert_eq!(form.focus(), VaultFormField::Password);
        // Add-entry fields are not focusable while locked.
        assert!(!form.focus_field(VaultFormField::Title));
        assert!(!form.focus_field(VaultFormField::Secret));
        // Control characters refused everywhere.
        assert!(!form.type_char('\n'));
        assert!(!form.type_char('\0'));
        type_into(&mut form, VaultFormField::Password, "p@ss word");
        assert_eq!(form.masked_password(), "*********");
        form.focus_next_at(NOW);
        assert_eq!(form.focus(), VaultFormField::Confirm);
        form.focus_next_at(NOW);
        assert_eq!(form.focus(), VaultFormField::Password);
        // Backspace edits the focused field.
        form.backspace_at(NOW);
        assert_eq!(form.masked_password(), "********");
        // Debug never echoes the password.
        let debug = format!("{form:?}");
        assert!(!debug.contains("p@ss"), "{debug}");

        // Password bound is the vault's 4096-byte cap.
        let mut form = VaultForm::new(VaultFormMode::Unlock);
        assert!(!form.focus_field(VaultFormField::Confirm));
        form.focus_next();
        assert_eq!(
            form.focus(),
            VaultFormField::Password,
            "single field cycles"
        );
        for _ in 0..MAX_PASSWORD_BYTES {
            assert!(form.type_char('a'));
        }
        assert!(!form.type_char('a'));
        assert_eq!(form.masked_password().len(), MASK_CAP);

        // Title/username caps and format-character refusal,
        // exercised on an unlocked form without KDF cost via
        // the locked-field refusal above; here just the caps
        // through a created vault would cost a derivation, so
        // assert the constants stay within the vault bound.
        assert!(MAX_TITLE_BYTES <= vault::MAX_FIELD_LEN);
        assert!(MAX_USERNAME_BYTES <= vault::MAX_FIELD_LEN);
        assert!(MAX_SECRET_BYTES <= vault::MAX_FIELD_LEN);
    }

    #[test]
    fn message_success_and_audit_labels() {
        let cases = [
            (VaultFormMessage::Created, true, "created"),
            (VaultFormMessage::Unlocked(3), true, "unlocked"),
            (VaultFormMessage::Added(7), true, "added"),
            (VaultFormMessage::Revealed(7), true, "revealed"),
            (VaultFormMessage::SecretHidden(7), true, "hidden"),
            (VaultFormMessage::Edited(7), true, "edited"),
            (VaultFormMessage::Deleted(7), true, "deleted"),
            (VaultFormMessage::Locked, false, "locked"),
            (VaultFormMessage::AutoLocked, false, "auto-locked"),
            (
                VaultFormMessage::PasswordRequired,
                false,
                "password required",
            ),
            (
                VaultFormMessage::PasswordTooShort,
                false,
                "password too short",
            ),
            (
                VaultFormMessage::PasswordMismatch,
                false,
                "password mismatch",
            ),
            (VaultFormMessage::TitleRequired, false, "title required"),
            (VaultFormMessage::SecretRequired, false, "secret required"),
            (VaultFormMessage::NoStateDir, false, "no state directory"),
            (VaultFormMessage::AlreadyExists, false, "already exists"),
            (VaultFormMessage::LockedElsewhere, false, "locked elsewhere"),
            (
                VaultFormMessage::Failed("boom".into()),
                false,
                "failed closed",
            ),
        ];
        for (message, success, label) in cases {
            assert_eq!(message.is_success(), success, "{message:?}");
            assert_eq!(message.audit_label(), label, "{message:?}");
            assert!(!message.audit_label().contains("boom"));
        }
    }

    #[test]
    fn idle_auto_lock_state_machine() {
        // Locked form: tick never does anything.
        let mut locked = VaultForm::new(VaultFormMode::Unlock);
        assert_eq!(locked.tick(NOW + 10 * AUTO_LOCK_SECS), None);
        assert_eq!(locked.auto_lock_remaining(NOW), None);

        let dir = temp_dir("auto-lock");
        let mut form = create_form(&dir);
        let id = add_entry(&mut form, &dir, "Bank", ENTRY_SECRET);
        // Activity stamp is the add at NOW.
        assert_eq!(form.auto_lock_remaining(NOW), Some(AUTO_LOCK_SECS));
        assert_eq!(form.tick(NOW + AUTO_LOCK_SECS - 1), None);
        assert!(form.is_unlocked());
        // Activity resets the deadline; boundary is exact.
        form.note_activity(NOW + AUTO_LOCK_SECS - 1);
        let deadline = NOW + 2 * AUTO_LOCK_SECS - 1;
        assert_eq!(form.tick(deadline - 1), None);
        assert!(form.is_unlocked());
        // Reveal, then let it idle out: auto-lock wipes the
        // reveal, summaries, fields and selection too.
        assert_eq!(
            form.reveal_entry(id, deadline - 1),
            VaultFormMessage::Revealed(id)
        );
        assert_eq!(form.revealed_secret(deadline - 1), Some(ENTRY_SECRET));
        type_into_at(&mut form, VaultFormField::Title, "Leftover", deadline - 1);
        // Typing re-masked the reveal; reveal again so the
        // auto-lock itself is what wipes it. (Reveal is
        // activity, so the deadline moves to this stamp.)
        assert_eq!(form.revealed_secret(deadline - 1), None);
        assert_eq!(
            form.reveal_entry(id, deadline - 1),
            VaultFormMessage::Revealed(id)
        );
        let lock_at = deadline - 1 + AUTO_LOCK_SECS;
        assert_eq!(
            form.tick(lock_at - 1),
            Some(VaultFormMessage::SecretHidden(id))
        );
        assert!(form.is_unlocked(), "reveal timeout is not a lock");
        assert_eq!(form.tick(lock_at), Some(VaultFormMessage::AutoLocked));
        assert!(!form.is_unlocked());
        assert!(form.entries().is_empty());
        assert_eq!(form.revealed_secret(lock_at), None);
        assert_eq!(form.selected_id(), None);
        assert_eq!(form.title(), "");
        assert_eq!(form.focus(), VaultFormField::Password);
        // The form reopened as an unlock form, and the entry
        // is still on disk with its secret.
        assert_eq!(form.mode(), VaultFormMode::Unlock);
        assert_eq!(
            form.tick(lock_at + AUTO_LOCK_SECS),
            None,
            "locked tick is inert"
        );
        type_into_at(&mut form, VaultFormField::Password, MASTER, lock_at);
        assert_eq!(
            form.submit(Some(&dir), lock_at),
            VaultFormMessage::Unlocked(1)
        );
        assert_eq!(
            form.reveal_entry(id, lock_at),
            VaultFormMessage::Revealed(id)
        );
        assert_eq!(form.revealed_secret(lock_at), Some(ENTRY_SECRET));
        // A backwards clock neither locks nor extends.
        form.note_activity(lock_at - 1000);
        assert_eq!(form.auto_lock_remaining(lock_at), Some(AUTO_LOCK_SECS));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timed_ops_enforce_idle_auto_lock_without_a_tick() {
        // Regression: idle enforcement used to live only in
        // tick(), so a reveal (or add/edit/delete) arriving
        // after the deadline recorded its own activity first
        // and acted on a session that should have locked.
        let dir = temp_dir("idle-op-lock");
        let mut form = create_form(&dir);
        let id = add_entry(&mut form, &dir, "Bank", ENTRY_SECRET);
        // No tick: reveal an hour later must auto-lock and
        // expose no secret.
        assert_eq!(
            form.reveal_entry(id, NOW + 3600),
            VaultFormMessage::AutoLocked
        );
        assert!(!form.is_unlocked());
        assert_eq!(form.mode(), VaultFormMode::Unlock);
        assert_eq!(form.revealed_secret(NOW + 3600), None);
        assert!(!form.is_revealed(id, NOW + 3600));
        assert!(form.entries().is_empty());
        assert_eq!(form.message(), Some(&VaultFormMessage::AutoLocked));
        // The entry is still on disk; unlocking again works
        // and the same reveal inside the deadline succeeds.
        type_into_at(&mut form, VaultFormField::Password, MASTER, NOW + 3600);
        assert_eq!(
            form.submit(Some(&dir), NOW + 3600),
            VaultFormMessage::Unlocked(1)
        );
        assert_eq!(
            form.reveal_entry(id, NOW + 3600),
            VaultFormMessage::Revealed(id)
        );
        assert_eq!(form.revealed_secret(NOW + 3600), Some(ENTRY_SECRET));
        // Other timed ops fail closed the same way instead of
        // reviving the session: select and delete-request
        // after the deadline lock and report failure.
        assert!(!form.select_entry(id, NOW + 3600 + AUTO_LOCK_SECS));
        assert!(!form.is_unlocked());
        type_into_at(
            &mut form,
            VaultFormField::Password,
            MASTER,
            NOW + 3600 + AUTO_LOCK_SECS,
        );
        assert_eq!(
            form.submit(Some(&dir), NOW + 3600 + AUTO_LOCK_SECS),
            VaultFormMessage::Unlocked(1)
        );
        assert!(!form.request_delete(id, NOW + 3600 + 2 * AUTO_LOCK_SECS));
        assert!(!form.is_unlocked());
        assert_eq!(form.pending_delete_id(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof26_future_activity_stamp_locks_instead_of_extending() {
        let dir = temp_dir("future-lock");
        let mut form = create_form(&dir);
        let id = add_entry(&mut form, &dir, "Bank", ENTRY_SECRET);
        // Clock jumps far forward for one event: the reveal
        // itself is past the idle deadline, so it auto-locks
        // instead of revealing under a future stamp, and the
        // corrected clock afterwards finds a locked form.
        assert_eq!(
            form.reveal_entry(id, NOW + 10 * AUTO_LOCK_SECS),
            VaultFormMessage::AutoLocked
        );
        assert_eq!(form.revealed_secret(NOW), None);
        assert!(!form.is_revealed(id, NOW));
        assert_eq!(form.auto_lock_remaining(NOW), None);
        assert_eq!(form.tick(NOW), None);
        assert!(!form.is_unlocked());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reveal_mask_remask_navigation_and_lock() {
        let dir = temp_dir("reveal");
        let mut form = create_form(&dir);
        let first = add_entry(&mut form, &dir, "Bank", ENTRY_SECRET);
        let second = add_entry(&mut form, &dir, "Mail", "second-secret");
        // Masked by default; summaries never carry secrets.
        assert_eq!(form.revealed_secret(NOW), None);
        assert!(!form.is_revealed(first, NOW));
        // Explicit reveal only, for REVEAL_SECS exactly.
        assert_eq!(
            form.reveal_entry(first, NOW),
            VaultFormMessage::Revealed(first)
        );
        assert_eq!(form.revealed_secret(NOW), Some(ENTRY_SECRET));
        assert_eq!(
            form.revealed_secret(NOW + REVEAL_SECS - 1),
            Some(ENTRY_SECRET)
        );
        assert_eq!(
            form.revealed_secret(NOW + REVEAL_SECS),
            None,
            "window closed"
        );
        assert_eq!(form.tick(NOW + REVEAL_SECS - 1), None);
        assert_eq!(
            form.tick(NOW + REVEAL_SECS),
            Some(VaultFormMessage::SecretHidden(first))
        );
        assert_eq!(form.revealed_secret(NOW + REVEAL_SECS), None);
        // Audit/message/Debug never contain the secret.
        assert!(!format!("{:?}", form.message()).contains(ENTRY_SECRET));
        assert!(!format!("{form:?}").contains(ENTRY_SECRET));
        // Selecting another entry re-masks.
        assert_eq!(
            form.reveal_entry(first, NOW),
            VaultFormMessage::Revealed(first)
        );
        assert!(form.select_entry(second, NOW));
        assert_eq!(form.revealed_secret(NOW), None);
        // Escape hides first, closes only when nothing is open.
        assert_eq!(
            form.reveal_entry(second, NOW),
            VaultFormMessage::Revealed(second)
        );
        assert_eq!(form.escape(NOW), VaultEscape::HidSecret);
        assert_eq!(form.revealed_secret(NOW), None);
        assert_eq!(form.escape(NOW), VaultEscape::CloseDialog);
        // Lock wipes the reveal.
        assert_eq!(
            form.reveal_entry(second, NOW),
            VaultFormMessage::Revealed(second)
        );
        assert_eq!(form.lock(), VaultFormMessage::Locked);
        assert_eq!(form.revealed_secret(NOW), None);
        // Locked / unknown reveals fail closed.
        match form.reveal_entry(second, NOW) {
            VaultFormMessage::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn edit_entry_validation_persistence_and_rollback() {
        let dir = temp_dir("edit");
        let mut form = create_form(&dir);
        let id = add_entry(&mut form, &dir, "Bank", ENTRY_SECRET);
        // Begin edit loads title/username, never the secret.
        assert!(form.begin_edit(id, NOW));
        assert_eq!(form.editing_id(), Some(id));
        assert_eq!(form.title(), "Bank");
        assert_eq!(form.masked_secret(), "");
        // Add-entry refuses while editing.
        match form.add_entry(Some(&dir), NOW) {
            VaultFormMessage::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        // Title required, same as add; still editing after.
        form.title.clear();
        type_into(&mut form, VaultFormField::Secret, "typed-secret");
        assert_eq!(
            form.save_edit(Some(&dir), NOW),
            VaultFormMessage::TitleRequired
        );
        assert_eq!(form.editing_id(), Some(id));
        assert_eq!(form.masked_secret(), "", "secret wiped on failure");
        // Blank secret keeps the existing one.
        type_into(&mut form, VaultFormField::Title, "Bank Renamed");
        assert_eq!(
            form.save_edit(Some(&dir), NOW),
            VaultFormMessage::Edited(id)
        );
        assert_eq!(form.editing_id(), None);
        assert_eq!(form.entries()[0].title, "Bank Renamed");
        assert_eq!(form.reveal_entry(id, NOW), VaultFormMessage::Revealed(id));
        assert_eq!(form.revealed_secret(NOW), Some(ENTRY_SECRET));
        // Replacing the secret persists across lock/unlock.
        assert!(form.begin_edit(id, NOW));
        assert_eq!(form.revealed_secret(NOW), None, "edit re-masks");
        type_into(&mut form, VaultFormField::Secret, "new-secret");
        assert_eq!(
            form.save_edit(Some(&dir), NOW),
            VaultFormMessage::Edited(id)
        );
        assert_eq!(form.lock(), VaultFormMessage::Locked);
        let mut form = VaultForm::new(VaultFormMode::Unlock);
        type_into(&mut form, VaultFormField::Password, MASTER);
        assert_eq!(form.submit(Some(&dir), NOW), VaultFormMessage::Unlocked(1));
        assert_eq!(form.entries()[0].title, "Bank Renamed");
        assert_eq!(form.reveal_entry(id, NOW), VaultFormMessage::Revealed(id));
        assert_eq!(form.revealed_secret(NOW), Some("new-secret"));
        assert_eq!(form.hide_secret(), Some(VaultFormMessage::SecretHidden(id)));
        // Save failure rolls memory back to the original.
        assert!(form.begin_edit(id, NOW));
        form.title.clear();
        type_into(&mut form, VaultFormField::Title, "Should Not Stick");
        type_into(&mut form, VaultFormField::Secret, "should-not-stick");
        std::fs::remove_file(dir.join(VAULT_FILE_NAME)).unwrap();
        std::fs::create_dir(dir.join(VAULT_FILE_NAME)).unwrap();
        let result = form.save_edit(Some(&dir), NOW);
        std::fs::remove_dir(dir.join(VAULT_FILE_NAME)).unwrap();
        match result {
            VaultFormMessage::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        assert!(form.is_unlocked(), "edit rollback keeps the vault unlocked");
        assert_eq!(form.editing_id(), Some(id), "still editing for retry");
        assert_eq!(
            form.entries()[0].title,
            "Bank Renamed",
            "memory matches disk"
        );
        assert_eq!(form.title(), "Should Not Stick", "fields kept for retry");
        assert_eq!(form.masked_secret(), "");
        // The stored secret is the pre-edit one, not the typed one.
        assert!(form.select_entry(id, NOW));
        assert_eq!(form.reveal_entry(id, NOW), VaultFormMessage::Revealed(id));
        assert_eq!(form.revealed_secret(NOW), Some("new-secret"));
        assert_eq!(form.hide_secret(), Some(VaultFormMessage::SecretHidden(id)));
        // Retry with the path clear succeeds (blank secret
        // keeps "new-secret"); Escape cancels a fresh edit.
        assert_eq!(
            form.save_edit(Some(&dir), NOW),
            VaultFormMessage::Edited(id)
        );
        assert_eq!(form.entries()[0].title, "Should Not Stick");
        assert!(form.begin_edit(id, NOW));
        assert_eq!(form.escape(NOW), VaultEscape::CancelledEdit);
        assert_eq!(form.editing_id(), None);
        assert_eq!(form.title(), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_confirm_cancel_persistence_and_rollback() {
        let dir = temp_dir("delete");
        let mut form = create_form(&dir);
        let first = add_entry(&mut form, &dir, "Bank", ENTRY_SECRET);
        let second = add_entry(&mut form, &dir, "Mail", "second-secret");
        // Confirm without a request refuses; nothing deleted.
        match form.confirm_delete(Some(&dir), NOW) {
            VaultFormMessage::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(form.entries().len(), 2);
        // Request arms, cancel disarms, entry stays.
        assert!(form.request_delete(first, NOW));
        assert_eq!(form.pending_delete_id(), Some(first));
        assert_eq!(form.entries().len(), 2, "request alone deletes nothing");
        assert_eq!(form.escape(NOW), VaultEscape::CancelledDelete);
        assert_eq!(form.pending_delete_id(), None);
        assert_eq!(form.entries().len(), 2);
        // Request + confirm deletes and persists.
        assert!(form.request_delete(first, NOW));
        assert_eq!(
            form.confirm_delete(Some(&dir), NOW),
            VaultFormMessage::Deleted(first)
        );
        assert_eq!(form.entries().len(), 1);
        assert_eq!(form.entries()[0].id, second);
        assert_eq!(form.selected_id(), Some(second));
        // Save failure: fail-closed lock, entry survives on
        // disk under its original id.
        let backup = dir.join("vault.backup");
        std::fs::rename(dir.join(VAULT_FILE_NAME), &backup).unwrap();
        std::fs::create_dir(dir.join(VAULT_FILE_NAME)).unwrap();
        assert!(form.request_delete(second, NOW));
        let result = form.confirm_delete(Some(&dir), NOW);
        std::fs::remove_dir(dir.join(VAULT_FILE_NAME)).unwrap();
        std::fs::rename(&backup, dir.join(VAULT_FILE_NAME)).unwrap();
        match result {
            VaultFormMessage::Failed(e) => {
                assert!(!e.contains("second-secret"), "{e}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        assert!(
            !form.is_unlocked(),
            "delete save failure locks (fail closed)"
        );
        assert!(form.entries().is_empty());
        let mut form = VaultForm::new(VaultFormMode::Unlock);
        type_into(&mut form, VaultFormField::Password, MASTER);
        assert_eq!(form.submit(Some(&dir), NOW), VaultFormMessage::Unlocked(1));
        assert_eq!(
            form.entries()[0].id,
            second,
            "original id preserved on disk"
        );
        assert_eq!(
            form.reveal_entry(second, NOW),
            VaultFormMessage::Revealed(second)
        );
        assert_eq!(form.revealed_secret(NOW), Some("second-secret"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_lock_held_across_session_and_saves_do_not_wait() {
        let dir = temp_dir("session-lock");
        let mut form = create_form(&dir);
        assert!(form.vault_lock.is_some(), "create holds the session lock");

        // Add + edit + delete under the held lock: if any save
        // went through plain `save_sealed` it would wait out
        // the 5s lock timeout on this form's own lock and then
        // fail, so success well inside that bound proves the
        // `_locked` paths are wired.
        let started = std::time::Instant::now();
        let first = add_entry(&mut form, &dir, "Bank", ENTRY_SECRET);
        let second = add_entry(&mut form, &dir, "Mail", "second-secret");
        assert!(form.begin_edit(first, NOW));
        form.title.clear();
        type_into(&mut form, VaultFormField::Title, "Bank Renamed");
        assert_eq!(
            form.save_edit(Some(&dir), NOW),
            VaultFormMessage::Edited(first)
        );
        assert!(form.request_delete(second, NOW));
        assert_eq!(
            form.confirm_delete(Some(&dir), NOW),
            VaultFormMessage::Deleted(second)
        );
        assert!(
            started.elapsed() < vault::VAULT_LOCK_TIMEOUT,
            "saves under the session lock must not wait on it: {:?}",
            started.elapsed()
        );
        assert_eq!(form.entries().len(), 1);

        // A second form unlocking the same vault while the
        // first session holds the lock fails closed as
        // LockedElsewhere (zero test timeout: no 5s wait),
        // stays locked, wipes the password, and leaks neither
        // the secret nor the vault path in the message.
        let mut other = VaultForm::new(VaultFormMode::Unlock);
        type_into(&mut other, VaultFormField::Password, MASTER);
        let message = other.submit_with_lock_timeout(Some(&dir), NOW, std::time::Duration::ZERO);
        assert_eq!(message, VaultFormMessage::LockedElsewhere);
        assert!(!message.is_success());
        assert_eq!(message.audit_label(), "locked elsewhere");
        assert!(!format!("{message:?}").contains(ENTRY_SECRET));
        assert!(!format!("{message:?}").contains(&dir.display().to_string()));
        assert!(!other.is_unlocked());
        assert!(other.vault_lock.is_none());
        assert_eq!(other.masked_password(), "");

        // Manual lock releases the session lock: the second
        // form now unlocks and sees the edited entry.
        assert_eq!(form.lock(), VaultFormMessage::Locked);
        assert!(form.vault_lock.is_none());
        type_into(&mut other, VaultFormField::Password, MASTER);
        assert_eq!(
            other.submit_with_lock_timeout(Some(&dir), NOW, std::time::Duration::ZERO),
            VaultFormMessage::Unlocked(1)
        );
        assert!(other.vault_lock.is_some());
        assert_eq!(other.entries()[0].title, "Bank Renamed");

        // Idle auto-lock releases it too.
        assert_eq!(
            other.tick(NOW + AUTO_LOCK_SECS),
            Some(VaultFormMessage::AutoLocked)
        );
        assert!(other.vault_lock.is_none());
        let mut third = VaultForm::new(VaultFormMode::Unlock);
        type_into_at(
            &mut third,
            VaultFormField::Password,
            MASTER,
            NOW + AUTO_LOCK_SECS,
        );
        assert_eq!(
            third.submit_with_lock_timeout(
                Some(&dir),
                NOW + AUTO_LOCK_SECS,
                std::time::Duration::ZERO
            ),
            VaultFormMessage::Unlocked(1)
        );
        // Dropping the form releases the lock as well.
        drop(third);
        let mut fourth = VaultForm::new(VaultFormMode::Unlock);
        type_into_at(
            &mut fourth,
            VaultFormField::Password,
            MASTER,
            NOW + AUTO_LOCK_SECS,
        );
        assert_eq!(
            fourth.submit_with_lock_timeout(
                Some(&dir),
                NOW + AUTO_LOCK_SECS,
                std::time::Duration::ZERO
            ),
            VaultFormMessage::Unlocked(1)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_contention_fails_closed_and_creates_nothing() {
        let dir = temp_dir("create-contention");
        // Another process/window holds the session lock for a
        // vault that does not exist yet (e.g. it is creating
        // it): create must fail closed as LockedElsewhere and
        // leave no vault file behind.
        let held = vault::acquire_vault_lock(&dir.join(VAULT_FILE_NAME)).unwrap();
        let mut form = VaultForm::new(VaultFormMode::Create);
        type_into(&mut form, VaultFormField::Password, MASTER);
        type_into(&mut form, VaultFormField::Confirm, MASTER);
        assert_eq!(
            form.submit_with_lock_timeout(Some(&dir), NOW, std::time::Duration::ZERO),
            VaultFormMessage::LockedElsewhere
        );
        assert!(!form.is_unlocked());
        assert!(form.vault_lock.is_none());
        assert_eq!(form.masked_password(), "");
        assert!(
            std::fs::symlink_metadata(dir.join(VAULT_FILE_NAME)).is_err(),
            "no vault file created under contention"
        );
        // Once the holder releases, the same form creates.
        drop(held);
        type_into(&mut form, VaultFormField::Password, MASTER);
        type_into(&mut form, VaultFormField::Confirm, MASTER);
        assert_eq!(
            form.submit_with_lock_timeout(Some(&dir), NOW, std::time::Duration::ZERO),
            VaultFormMessage::Created
        );
        assert!(form.vault_lock.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof111_tests {
    use super::*;

    const EXTRA: [char; 10] = [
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
    ];

    #[test]
    fn proof111_title_refuses_canonical_extra_format_set() {
        let mut form = VaultForm::new(VaultFormMode::Unlock);
        form.focus = VaultFormField::Title;
        for c in EXTRA {
            assert!(!form.type_char(c), "title accepted {c:?}");
        }
        assert_eq!(form.title(), "");
        assert!(form.type_char('B'));
    }

    #[test]
    fn proof111_username_refuses_canonical_extra_format_set() {
        let mut form = VaultForm::new(VaultFormMode::Unlock);
        form.focus = VaultFormField::Username;
        for c in EXTRA {
            assert!(!form.type_char(c), "username accepted {c:?}");
        }
        assert_eq!(form.username(), "");
        assert!(form.type_char('a'));
    }
}

#[cfg(test)]
mod security3_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const NOW: u64 = 1_700_000_010;
    const MASTER: &str = "correct horse battery staple";

    fn temp_dir(name: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "crabby-vault-gui-s3-{name}-{}-{n}",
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

    fn type_into(form: &mut VaultForm, field: VaultFormField, text: &str) {
        assert!(form.focus_field_at(field, NOW));
        for c in text.chars() {
            assert!(form.type_char_at(c, NOW));
        }
    }

    fn created_with_entry(dir: &Path) -> (VaultForm, u64) {
        let mut form = VaultForm::new(VaultFormMode::Create);
        type_into(&mut form, VaultFormField::Password, MASTER);
        type_into(&mut form, VaultFormField::Confirm, MASTER);
        assert_eq!(form.submit(Some(dir), NOW), VaultFormMessage::Created);
        type_into(&mut form, VaultFormField::Title, "Bank");
        type_into(&mut form, VaultFormField::Username, "alice");
        type_into(&mut form, VaultFormField::Secret, "entry-secret");
        let id = match form.add_entry(Some(dir), NOW) {
            VaultFormMessage::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        (form, id)
    }

    #[test]
    fn delete_confirmation_expires_and_cancels_on_typing_and_focus() {
        let dir = temp_dir("delete-expiry");
        let (mut form, id) = created_with_entry(&dir);
        // Typing cancels.
        assert!(form.request_delete(id, NOW));
        assert!(form.type_char('x'));
        assert_eq!(form.pending_delete_id(), None);
        // Focus navigation cancels.
        assert!(form.request_delete(id, NOW));
        form.focus_next();
        assert_eq!(form.pending_delete_id(), None);
        // Tick expiry at exactly 120s.
        assert!(form.request_delete(id, NOW));
        assert_eq!(form.tick(NOW + DELETE_CONFIRM_SECS - 1), None);
        assert_eq!(form.pending_delete_id(), Some(id));
        assert!(matches!(
            form.tick(NOW + DELETE_CONFIRM_SECS),
            Some(VaultFormMessage::Failed(_))
        ));
        assert_eq!(form.pending_delete_id(), None);
        // Confirm after expiry (no tick) refuses, deletes
        // nothing, and clears the confirmation.
        assert!(form.request_delete(id, NOW));
        match form.confirm_delete(Some(&dir), NOW + DELETE_CONFIRM_SECS) {
            VaultFormMessage::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(form.pending_delete_id(), None);
        assert_eq!(form.entries().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_confirm_attempt_always_clears_and_title_is_bound() {
        let dir = temp_dir("delete-bound");
        let (mut form, id) = created_with_entry(&dir);
        // State-dir failure still consumes the confirmation.
        assert!(form.request_delete(id, NOW));
        assert_eq!(form.confirm_delete(None, NOW), VaultFormMessage::NoStateDir);
        assert_eq!(form.pending_delete_id(), None);
        match form.confirm_delete(Some(&dir), NOW) {
            VaultFormMessage::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(form.entries().len(), 1);
        // Retitling after the request refuses the confirm.
        assert!(form.request_delete(id, NOW));
        let mut edited = form.unlocked.as_ref().unwrap().get(id).unwrap().clone();
        edited.title = "Bank Renamed".into();
        form.unlocked.as_mut().unwrap().update(edited, NOW).unwrap();
        match form.confirm_delete(Some(&dir), NOW) {
            VaultFormMessage::Failed(e) => assert!(e.contains("title changed"), "{e}"),
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(form.pending_delete_id(), None);
        assert_eq!(form.entries().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_typed_secrets_expire_on_tick_and_submit() {
        let mut form = VaultForm::new(VaultFormMode::Create);
        type_into(&mut form, VaultFormField::Password, MASTER);
        type_into(&mut form, VaultFormField::Confirm, MASTER);
        form.locked_secret_typed_unix = Some(NOW);
        assert_eq!(form.tick(NOW + LOCKED_SECRET_EXPIRY_SECS - 1), None);
        assert!(!form.masked_password().is_empty());
        assert!(matches!(
            form.tick(NOW + LOCKED_SECRET_EXPIRY_SECS),
            Some(VaultFormMessage::Failed(_))
        ));
        assert_eq!(form.masked_password(), "");
        assert_eq!(form.masked_confirm(), "");
        // Submit after the window does not use the stale
        // password even without a tick.
        type_into(&mut form, VaultFormField::Password, MASTER);
        form.locked_secret_typed_unix = Some(NOW);
        assert_eq!(
            form.submit(None, NOW + LOCKED_SECRET_EXPIRY_SECS),
            VaultFormMessage::PasswordRequired
        );
    }

    #[test]
    fn add_success_remasks_reveal_and_lock_switches_to_unlock() {
        let dir = temp_dir("add-remask");
        let (mut form, id) = created_with_entry(&dir);
        assert_eq!(form.reveal_entry(id, NOW), VaultFormMessage::Revealed(id));
        assert_eq!(form.revealed_secret(NOW), Some("entry-secret"));
        // Fill the add fields directly (typing already
        // re-masks) so only the add success can re-mask.
        form.title = "Mail".into();
        form.username = "alice".into();
        form.secret = "mail-secret".into();
        match form.add_entry(Some(&dir), NOW) {
            VaultFormMessage::Added(_) => {}
            other => panic!("add failed: {other:?}"),
        }
        assert_eq!(form.revealed_secret(NOW), None);
        // Locking a form that held the vault: unlock mode.
        assert_eq!(form.lock(), VaultFormMessage::Locked);
        assert_eq!(form.mode(), VaultFormMode::Unlock);
        assert!(!VaultFormMessage::Locked.is_success());
        assert!(!VaultFormMessage::AutoLocked.is_success());
        // A never-unlocked create form stays a create form.
        let mut fresh = VaultForm::new(VaultFormMode::Create);
        assert_eq!(fresh.lock(), VaultFormMessage::Locked);
        assert_eq!(fresh.mode(), VaultFormMode::Create);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod security5_tests {
    use super::*;

    #[test]
    fn backspace_multibyte_leaves_nothing() {
        let mut s = String::with_capacity(64);
        s.push('é');
        backspace_wiping(&mut s);
        assert!(s.is_empty(), "{s:?}");
        s.push('🔐');
        backspace_wiping(&mut s);
        assert!(s.is_empty(), "{s:?}");
        // Wipe retains allocation for the next session.
        let cap = s.capacity();
        wipe(&mut s);
        assert_eq!(s.capacity(), cap);
    }
}
