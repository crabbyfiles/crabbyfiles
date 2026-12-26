//! In-window TOTP enroll/verify entry form: the GUI counterpart
//! of the headless `--totp-enroll` / `--totp-verify` path.
//!
//! This module is the testable state machine behind the dialog
//! in `main.rs`; it contains no drawing and no cryptography of
//! its own. Submitting calls exactly the landed core
//! ([`crate::totp_verify::enroll_from_vault`] /
//! [`crate::totp_verify::verify_from_vault`]), so the GUI
//! inherits its contract unchanged: vault unlock with the
//! master password, MAC-bound replay persistence before any
//! acceptance is reported, persisted throttling, and
//! fail-closed errors for missing/corrupt/foreign state, a
//! locked or unreadable vault, or an unknown entry.
//!
//! Secret handling:
//! - The master password and the code are only ever exposed
//!   masked ([`TotpEntryForm::masked_password`] /
//!   [`TotpEntryForm::masked_code`]); there is no accessor that
//!   returns them, and `Debug` redacts them.
//! - Every submit attempt — success, rejection, lockout,
//!   validation failure, missing state directory — wipes and
//!   clears both secret fields before returning. Cancelling or
//!   dropping the form wipes them too. The entry id is not a
//!   secret and is kept so a retry does not retype it.
//! - Typed secrets expire after [`SECRET_EXPIRY_SECS`] seconds
//!   idle: [`TotpEntryForm::tick`] wipes them (the host should
//!   call it on every event-loop wake while the dialog is
//!   open), and typing/focus/backspace/submit self-expire
//!   first if no tick fired, so a stale typed password/code
//!   is never submitted or kept.
//! - Messages carry no password, code, counter or secret. The
//!   `Failed` message passes through the core error, which by
//!   its own contract never echoes secret material.
//!
//! Local validation (entry id shape, non-empty password, code
//! is 6–8 digits) happens before the core is called, so an
//! obvious typo does not consume a throttled attempt or a
//! replay counter. A well-formed but wrong code still goes to
//! the core and counts toward throttling, exactly as headless.

use std::path::Path;

use crate::totp_verify::{self, TotpVerifyOutcome};

/// Bounds mirroring the headless stdin reader (4096 bytes) and
/// the vault entry-id space, so the GUI cannot build an input
/// the headless path would refuse as oversized.
const MAX_PASSWORD_BYTES: usize = 4096;
const MAX_ENTRY_ID_DIGITS: usize = 20;
/// Stored TOTP parameters allow 6–8 digits (see
/// [`crate::vault::TotpParams`]); the form accepts that range
/// and lets the core judge the exact length for the entry.
const MIN_CODE_DIGITS: usize = 6;
const MAX_CODE_DIGITS: usize = 8;
/// Idle seconds after which typed password/code are wiped.
pub const SECRET_EXPIRY_SECS: u64 = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpFormMode {
    Enroll,
    Verify,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpFormField {
    EntryId,
    Password,
    Code,
}

/// Outcome of one submit attempt, for display. Never carries
/// the password, the code, a counter, or secret material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TotpFormMessage {
    Enrolled(u64),
    Accepted(u64),
    Rejected(u64),
    Replay(u64),
    LockedOut {
        entry_id: u64,
        retry_after_secs: u64,
    },
    InvalidEntryId,
    PasswordRequired,
    InvalidCode,
    NoStateDir,
    Failed(String),
}

impl TotpFormMessage {
    pub fn is_success(&self) -> bool {
        matches!(
            self,
            TotpFormMessage::Enrolled(_) | TotpFormMessage::Accepted(_)
        )
    }

    /// Short audit-log label. Fixed strings only: the audit log
    /// must never receive the error text, let alone a secret.
    pub fn audit_label(&self) -> &'static str {
        match self {
            TotpFormMessage::Enrolled(_) => "enrolled",
            TotpFormMessage::Accepted(_) => "accepted",
            TotpFormMessage::Rejected(_) => "rejected",
            TotpFormMessage::Replay(_) => "replay refused",
            TotpFormMessage::LockedOut { .. } => "locked out",
            TotpFormMessage::InvalidEntryId => "invalid entry id",
            TotpFormMessage::PasswordRequired => "password required",
            TotpFormMessage::InvalidCode => "invalid code shape",
            TotpFormMessage::NoStateDir => "no state directory",
            TotpFormMessage::Failed(_) => "failed closed",
        }
    }

    /// Entry id the attempt named, when it parsed as one.
    pub fn entry_id(&self) -> Option<u64> {
        match self {
            TotpFormMessage::Enrolled(id)
            | TotpFormMessage::Accepted(id)
            | TotpFormMessage::Rejected(id)
            | TotpFormMessage::Replay(id)
            | TotpFormMessage::LockedOut { entry_id: id, .. } => Some(*id),
            _ => None,
        }
    }
}

pub struct TotpEntryForm {
    mode: TotpFormMode,
    entry_id: String,
    password: String,
    code: String,
    focus: TotpFormField,
    message: Option<TotpFormMessage>,
    /// Last time a secret field (password/code) was typed
    /// into, stamped from the crate clock in `push_char` so
    /// its signature (and the GUI caller) is unchanged.
    secret_typed_unix: Option<u64>,
}

impl std::fmt::Debug for TotpEntryForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpEntryForm")
            .field("mode", &self.mode)
            .field("entry_id", &self.entry_id)
            .field("password", &"<redacted>")
            .field("code", &"<redacted>")
            .field("focus", &self.focus)
            .field("message", &self.message)
            .finish()
    }
}

impl Drop for TotpEntryForm {
    fn drop(&mut self) {
        wipe(&mut self.password);
        wipe(&mut self.code);
    }
}

fn wipe(s: &mut String) {
    // Best-effort, same caveat as the vault: overwrite the
    // live bytes and spare capacity (which can hold bytes
    // from before a backspace/edit) before clearing, so the
    // secret does not linger in the freed allocation.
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

impl TotpEntryForm {
    pub fn new(mode: TotpFormMode) -> Self {
        Self {
            mode,
            entry_id: String::new(),
            password: String::with_capacity(MAX_PASSWORD_BYTES),
            code: String::with_capacity(MAX_CODE_DIGITS),
            focus: TotpFormField::EntryId,
            message: None,
            secret_typed_unix: None,
        }
    }

    pub fn mode(&self) -> TotpFormMode {
        self.mode
    }

    pub fn focus(&self) -> TotpFormField {
        self.focus
    }

    pub fn message(&self) -> Option<&TotpFormMessage> {
        self.message.as_ref()
    }

    /// The entry id as typed. Not a secret.
    pub fn entry_id_text(&self) -> &str {
        &self.entry_id
    }

    /// Masked password for display: one `*` per character,
    /// capped so a long password does not overflow the field.
    pub fn masked_password(&self) -> String {
        "*".repeat(self.password.chars().count().min(48))
    }

    /// Masked code for display. A one-time code is still a
    /// credential while valid, so it is never echoed either.
    pub fn masked_code(&self) -> String {
        "*".repeat(self.code.chars().count())
    }

    pub fn password_is_empty(&self) -> bool {
        self.password.is_empty()
    }

    pub fn code_is_empty(&self) -> bool {
        self.code.is_empty()
    }

    /// Fields in tab order for this mode (enroll has no code).
    fn fields(&self) -> &'static [TotpFormField] {
        match self.mode {
            TotpFormMode::Enroll => &[TotpFormField::EntryId, TotpFormField::Password],
            TotpFormMode::Verify => &[
                TotpFormField::EntryId,
                TotpFormField::Password,
                TotpFormField::Code,
            ],
        }
    }

    pub fn set_focus(&mut self, field: TotpFormField) {
        self.set_focus_at(field, crate::now_unix())
    }

    pub fn set_focus_at(&mut self, field: TotpFormField, now: u64) {
        self.expire_secrets(now);
        if self.fields().contains(&field) {
            self.focus = field;
        }
    }

    pub fn focus_next(&mut self) {
        self.focus_next_at(crate::now_unix())
    }

    pub fn focus_next_at(&mut self, now: u64) {
        self.expire_secrets(now);
        let fields = self.fields();
        let at = fields.iter().position(|f| *f == self.focus).unwrap_or(0);
        self.focus = fields[(at + 1) % fields.len()];
    }

    pub fn focus_prev(&mut self) {
        self.focus_prev_at(crate::now_unix())
    }

    pub fn focus_prev_at(&mut self, now: u64) {
        self.expire_secrets(now);
        let fields = self.fields();
        let at = fields.iter().position(|f| *f == self.focus).unwrap_or(0);
        self.focus = fields[(at + fields.len() - 1) % fields.len()];
    }

    /// Route one typed character into the focused field.
    /// Returns false when the character is refused for that
    /// field (non-digit in id/code, control character or the
    /// length bound in the password).
    pub fn push_char(&mut self, c: char) -> bool {
        self.push_char_at(c, crate::now_unix())
    }

    pub fn push_char_at(&mut self, c: char, now: u64) -> bool {
        self.expire_secrets(now);
        let accepted = match self.focus {
            TotpFormField::EntryId => {
                if c.is_ascii_digit() && self.entry_id.len() < MAX_ENTRY_ID_DIGITS {
                    self.entry_id.push(c);
                    true
                } else {
                    false
                }
            }
            TotpFormField::Password => {
                if !c.is_control() && self.password.len() + c.len_utf8() <= MAX_PASSWORD_BYTES {
                    self.password.push(c);
                    true
                } else {
                    false
                }
            }
            TotpFormField::Code => {
                if self.mode == TotpFormMode::Verify
                    && c.is_ascii_digit()
                    && self.code.len() < MAX_CODE_DIGITS
                {
                    self.code.push(c);
                    true
                } else {
                    false
                }
            }
        };
        if accepted && matches!(self.focus, TotpFormField::Password | TotpFormField::Code) {
            self.secret_typed_unix = Some(now);
        }
        accepted
    }

    pub fn backspace(&mut self) {
        self.backspace_at(crate::now_unix())
    }

    pub fn backspace_at(&mut self, now: u64) {
        self.expire_secrets(now);
        match self.focus {
            TotpFormField::EntryId => {
                self.entry_id.pop();
            }
            // A code is a live credential: backspacing it
            // wipes the removed bytes exactly like the
            // password, never a plain pop into spare capacity.
            TotpFormField::Password => backspace_wiping(&mut self.password),
            TotpFormField::Code => backspace_wiping(&mut self.code),
        }
        if matches!(self.focus, TotpFormField::Password | TotpFormField::Code) {
            self.secret_typed_unix = Some(now);
        }
    }

    /// Wipe and clear both secret fields (cancel path; submit
    /// does this itself on every outcome).
    pub fn clear_secrets(&mut self) {
        wipe(&mut self.password);
        wipe(&mut self.code);
        self.secret_typed_unix = None;
    }

    /// Wipe typed secrets idle for [`SECRET_EXPIRY_SECS`] at
    /// `now_unix` (a future stamp — clock rollback — also
    /// expires: fail closed). Returns whether anything was
    /// wiped.
    fn expire_secrets(&mut self, now_unix: u64) -> bool {
        let Some(last) = self.secret_typed_unix else {
            return false;
        };
        if last <= now_unix && now_unix - last < SECRET_EXPIRY_SECS {
            return false;
        }
        if self.password.is_empty() && self.code.is_empty() {
            self.secret_typed_unix = None;
            return false;
        }
        self.clear_secrets();
        true
    }

    /// Drive time-based expiry at `now_unix`: typed password/
    /// code idle for [`SECRET_EXPIRY_SECS`] are wiped.
    /// Returns whether anything was wiped (so the host can
    /// redraw). The host should call this on every event-loop
    /// wake while the dialog exists; interactions also
    /// self-expire, so a missing tick cannot submit a stale
    /// secret, only leave it masked on screen longer.
    pub fn tick(&mut self, now_unix: u64) -> bool {
        self.expire_secrets(now_unix)
    }

    fn parse_entry_id(&self) -> Option<u64> {
        // Canonical decimal, same shape the CLI parser accepts:
        // no sign, no leading zeros, no zero id.
        if self.entry_id.is_empty()
            || (self.entry_id.len() > 1 && self.entry_id.starts_with('0'))
            || !self.entry_id.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        match self.entry_id.parse::<u64>() {
            Ok(id) if id > 0 => Some(id),
            _ => None,
        }
    }

    /// Submit through the landed core. `state_dir` is the
    /// Security Center state directory holding `vault.crabvault`
    /// and the replay/throttle state; `None` fails closed
    /// without calling the core. Both secret fields are wiped
    /// and cleared on every outcome, before this returns.
    pub fn submit(&mut self, state_dir: Option<&Path>, now_unix: u64) -> TotpFormMessage {
        // Never submit a stale typed secret if no tick fired.
        // A future stamp (clock rolled back after typing)
        // fails closed here too, exactly as the tick does —
        // submit must not be the one path that uses it.
        self.expire_secrets(now_unix);
        let message = self.submit_inner(state_dir, now_unix);
        self.clear_secrets();
        // Land focus where the retry starts: the id when it did
        // not parse, otherwise the (now cleared) password.
        self.focus = match message {
            TotpFormMessage::InvalidEntryId => TotpFormField::EntryId,
            _ => TotpFormField::Password,
        };
        self.message = Some(message.clone());
        message
    }

    fn submit_inner(&mut self, state_dir: Option<&Path>, now_unix: u64) -> TotpFormMessage {
        let Some(entry_id) = self.parse_entry_id() else {
            return TotpFormMessage::InvalidEntryId;
        };
        if self.password.is_empty() {
            return TotpFormMessage::PasswordRequired;
        }
        if self.mode == TotpFormMode::Verify
            && !(MIN_CODE_DIGITS..=MAX_CODE_DIGITS).contains(&self.code.len())
        {
            // Shape only; the core counts a well-formed wrong
            // code toward throttling exactly as headless does.
            return TotpFormMessage::InvalidCode;
        }
        let Some(dir) = state_dir else {
            return TotpFormMessage::NoStateDir;
        };
        match self.mode {
            TotpFormMode::Enroll => {
                match totp_verify::enroll_from_vault(
                    dir,
                    self.password.as_bytes(),
                    entry_id,
                    now_unix,
                ) {
                    Ok(()) => TotpFormMessage::Enrolled(entry_id),
                    Err(e) => TotpFormMessage::Failed(e),
                }
            }
            TotpFormMode::Verify => match totp_verify::verify_from_vault(
                dir,
                self.password.as_bytes(),
                entry_id,
                &self.code,
                now_unix,
            ) {
                Ok(TotpVerifyOutcome::Accepted) => TotpFormMessage::Accepted(entry_id),
                Ok(TotpVerifyOutcome::Rejected) => TotpFormMessage::Rejected(entry_id),
                Ok(TotpVerifyOutcome::Replay) => TotpFormMessage::Replay(entry_id),
                Ok(TotpVerifyOutcome::LockedOut { retry_after_secs }) => {
                    TotpFormMessage::LockedOut {
                        entry_id,
                        retry_after_secs,
                    }
                }
                Err(e) => TotpFormMessage::Failed(e),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{UnlockedVault, VaultEntry};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const SECRET: &[u8] = b"12345678901234567890";
    const NOW: u64 = 1_700_000_010;
    const MASTER: &str = "correct horse battery staple";

    fn temp_dir(name: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("crabby-totp-gui-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn type_text(form: &mut TotpEntryForm, text: &str) {
        for c in text.chars() {
            assert!(form.push_char_at(c, NOW), "refused {c:?}");
        }
    }

    fn fill(form: &mut TotpEntryForm, entry_id: &str, password: &str, code: &str) {
        // Typing stamps the real clock; fixtures submit at NOW,
        // so re-stamp after typing below.
        form.set_focus_at(TotpFormField::EntryId, NOW);
        type_text(form, entry_id);
        form.set_focus_at(TotpFormField::Password, NOW);
        type_text(form, password);
        if form.mode() == TotpFormMode::Verify {
            form.set_focus_at(TotpFormField::Code, NOW);
            type_text(form, code);
        }
        form.secret_typed_unix = Some(NOW);
    }

    fn vault_with_totp_entry(dir: &Path) -> u64 {
        let mut rng = crate::vault::OsRandom;
        let mut unlocked = UnlockedVault::create(MASTER.as_bytes(), &mut rng, NOW).unwrap();
        let mut e = VaultEntry::new_login("Example Bank", "user@example.com", "pw", NOW);
        e.totp_secret_base32 = Some(crate::totp::base32_encode(SECRET));
        let id = unlocked.add(e, NOW).unwrap();
        let sealed = unlocked.seal(&mut rng).unwrap();
        drop(unlocked);
        crate::vault::save_sealed(&dir.join("vault.crabvault"), &sealed).unwrap();
        id
    }

    fn code_at(unix: u64) -> String {
        crate::totp::totp_at(SECRET, unix, 30, 6, crate::totp::TotpAlgorithm::Sha1).unwrap()
    }

    #[test]
    fn typing_routes_by_field_and_secrets_stay_masked() {
        let mut form = TotpEntryForm::new(TotpFormMode::Verify);
        // Entry id and code take digits only, bounded.
        assert!(form.push_char_at('7', NOW));
        assert!(!form.push_char_at('a', NOW));
        assert!(!form.push_char_at('-', NOW));
        form.focus_next_at(NOW);
        assert_eq!(form.focus(), TotpFormField::Password);
        type_text(&mut form, "p@ss word");
        assert!(!form.push_char_at('\n', NOW));
        assert!(!form.push_char_at('\0', NOW));
        form.focus_next_at(NOW);
        assert_eq!(form.focus(), TotpFormField::Code);
        type_text(&mut form, "12345678");
        assert!(!form.push_char_at('9', NOW), "code is capped at 8 digits");
        form.focus_next_at(NOW);
        assert_eq!(form.focus(), TotpFormField::EntryId);
        form.focus_prev_at(NOW);
        assert_eq!(form.focus(), TotpFormField::Code);
        // Masked display and Debug never echo the secrets.
        assert_eq!(form.masked_password(), "*********");
        assert_eq!(form.masked_code(), "********");
        let debug = format!("{form:?}");
        assert!(!debug.contains("p@ss"), "{debug}");
        assert!(!debug.contains("12345678"), "{debug}");
        // Backspace edits the focused field.
        form.backspace_at(NOW);
        assert_eq!(form.masked_code(), "*******");
        form.set_focus_at(TotpFormField::Password, NOW);
        form.backspace_at(NOW);
        assert_eq!(form.masked_password(), "********");
    }

    #[test]
    fn enroll_form_has_no_code_field() {
        let mut form = TotpEntryForm::new(TotpFormMode::Enroll);
        form.set_focus(TotpFormField::Code);
        assert_eq!(form.focus(), TotpFormField::EntryId);
        form.focus_next();
        assert_eq!(form.focus(), TotpFormField::Password);
        form.focus_next();
        assert_eq!(form.focus(), TotpFormField::EntryId);
    }

    #[test]
    fn validation_failures_clear_secrets_and_touch_no_state() {
        let dir = temp_dir("validation");
        // Bad entry id (leading zero).
        let mut form = TotpEntryForm::new(TotpFormMode::Verify);
        fill(&mut form, "07", MASTER, "123456");
        assert_eq!(
            form.submit(Some(&dir), NOW),
            TotpFormMessage::InvalidEntryId
        );
        assert!(form.password_is_empty() && form.code_is_empty());
        assert_eq!(form.focus(), TotpFormField::EntryId);
        // Empty password.
        let mut form = TotpEntryForm::new(TotpFormMode::Verify);
        fill(&mut form, "7", "", "123456");
        assert_eq!(
            form.submit(Some(&dir), NOW),
            TotpFormMessage::PasswordRequired
        );
        assert!(form.code_is_empty());
        // Malformed code shape: refused locally, so it cannot
        // consume a throttled attempt in the core.
        let mut form = TotpEntryForm::new(TotpFormMode::Verify);
        fill(&mut form, "7", MASTER, "12345");
        assert_eq!(form.submit(Some(&dir), NOW), TotpFormMessage::InvalidCode);
        assert!(form.password_is_empty() && form.code_is_empty());
        // No state directory: fail closed, secrets cleared.
        let mut form = TotpEntryForm::new(TotpFormMode::Verify);
        fill(&mut form, "7", MASTER, "123456");
        assert_eq!(form.submit(None, NOW), TotpFormMessage::NoStateDir);
        assert!(form.password_is_empty() && form.code_is_empty());
        // None of the refused attempts created verifier state.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gui_enroll_then_verify_accepts_once_then_replay() {
        let dir = temp_dir("e2e");
        let id = vault_with_totp_entry(&dir);
        let id_text = id.to_string();

        let mut form = TotpEntryForm::new(TotpFormMode::Enroll);
        fill(&mut form, &id_text, MASTER, "");
        assert_eq!(form.submit(Some(&dir), NOW), TotpFormMessage::Enrolled(id));
        assert!(form.password_is_empty());

        // Wrong master password (locked vault): fail closed,
        // code not consumed, fields cleared.
        let code = code_at(NOW);
        let mut form = TotpEntryForm::new(TotpFormMode::Verify);
        fill(&mut form, &id_text, "wrong password here", &code);
        match form.submit(Some(&dir), NOW) {
            TotpFormMessage::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
        assert!(form.password_is_empty() && form.code_is_empty());

        // Correct password: accepted once, then replay refused,
        // through the same persisted core state as headless.
        let mut form = TotpEntryForm::new(TotpFormMode::Verify);
        fill(&mut form, &id_text, MASTER, &code);
        assert_eq!(form.submit(Some(&dir), NOW), TotpFormMessage::Accepted(id));
        assert!(form.password_is_empty() && form.code_is_empty());
        let mut form = TotpEntryForm::new(TotpFormMode::Verify);
        fill(&mut form, &id_text, MASTER, &code);
        assert_eq!(form.submit(Some(&dir), NOW), TotpFormMessage::Replay(id));
        assert!(form.password_is_empty() && form.code_is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod security3_tests {
    use super::*;

    const NOW: u64 = 1_700_000_010;

    fn filled() -> TotpEntryForm {
        let mut form = TotpEntryForm::new(TotpFormMode::Verify);
        form.set_focus_at(TotpFormField::EntryId, NOW);
        assert!(form.push_char_at('7', NOW));
        form.set_focus_at(TotpFormField::Password, NOW);
        for c in "master password".chars() {
            assert!(form.push_char_at(c, NOW));
        }
        form.set_focus_at(TotpFormField::Code, NOW);
        for c in "123456".chars() {
            assert!(form.push_char_at(c, NOW));
        }
        form
    }

    #[test]
    fn tick_expires_typed_secrets_at_120s() {
        let mut form = filled();
        form.secret_typed_unix = Some(NOW);
        assert!(!form.tick(NOW + SECRET_EXPIRY_SECS - 1));
        assert!(!form.password_is_empty() && !form.code_is_empty());
        assert!(form.tick(NOW + SECRET_EXPIRY_SECS));
        assert!(form.password_is_empty() && form.code_is_empty());
        assert_eq!(form.entry_id_text(), "7", "entry id is not a secret");
    }

    #[test]
    fn stale_secret_is_not_submitted_and_typing_self_expires() {
        // Submit after the idle window: expired first, so the
        // refusal is PasswordRequired, never a core attempt.
        let mut form = filled();
        form.secret_typed_unix = Some(NOW);
        assert_eq!(
            form.submit(None, NOW + SECRET_EXPIRY_SECS),
            TotpFormMessage::PasswordRequired
        );
        // Typing after the window starts from wiped fields.
        let mut form = filled();
        form.secret_typed_unix = Some(crate::now_unix().saturating_sub(SECRET_EXPIRY_SECS + 1));
        form.focus = TotpFormField::Password;
        assert!(form.push_char_at('x', NOW));
        assert_eq!(form.masked_password(), "*");
        assert!(form.code_is_empty());
    }

    #[test]
    fn code_backspace_and_clear() {
        let mut form = filled();
        form.backspace_at(NOW);
        assert_eq!(form.masked_code(), "*****");
        form.clear_secrets();
        assert!(form.password_is_empty() && form.code_is_empty());
        assert_eq!(form.secret_typed_unix, None);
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
    }
}

#[cfg(test)]
mod security7_tests {
    use super::*;
    #[test]
    fn future_stamped_secret_not_submitted() {
        let mut form = TotpEntryForm::new(TotpFormMode::Verify);
        form.set_focus_at(TotpFormField::EntryId, 1_700_000_010);
        assert!(form.push_char_at('7', 1_700_000_010));
        form.set_focus_at(TotpFormField::Password, 1_700_000_010);
        for c in "master password".chars() {
            assert!(form.push_char_at(c, 1_700_000_010));
        }
        form.secret_typed_unix = Some(1_700_003_610);
        assert_eq!(
            form.submit(None, 1_700_000_010),
            TotpFormMessage::PasswordRequired
        );
    }
}
