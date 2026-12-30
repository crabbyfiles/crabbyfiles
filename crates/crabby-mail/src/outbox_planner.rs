//! Mail Leap-14: outbox send-queue *planning* depth.
//!
//! What already existed: a flat persisted queue
//! ([`crate::protocol::QueuedMessage`] + [`crate::protocol::QueueState`])
//! drained by `protocol::send_queued`, where every failure — a
//! greylisting 450, a dead mailbox 550, an auth failure 535, a
//! dropped connection — took the same path: attempts + 1, fixed
//! 30s-doubling backoff, `Failed` after
//! [`crate::protocol::MAX_QUEUE_ATTEMPTS`]. The undo-send hold
//! ([`crate::productivity::UndoSendQueue`]) and send-later
//! planning ([`crate::deferral`]) are separate queues with no
//! shared view of the outbox, and nothing tracked *per-recipient*
//! outcomes, so a partial delivery (two RCPTs accepted, one
//! greylisted) could only retry the whole envelope and duplicate
//! mail to the accepted recipients.
//!
//! This module is that planner layer, pure and deterministic.
//! It never talks SMTP and never mutates the store: the caller
//! feeds it a queue snapshot plus the outcomes the transport
//! observed, and gets back decisions it can apply and explain.
//!
//! * [`classify_smtp_reply`] — SMTP reply code (+ optional
//!   RFC 3463 enhanced status code) to a [`FailureClass`]:
//!   accepted, transient (retry), permanent (dead-letter now),
//!   auth (stop the account, retrying burns lockouts), size,
//!   rate-limited (back off harder), or unknown (fail closed:
//!   treated as transient but capped by the same attempt/age
//!   limits, never as success).
//! * [`plan_recipient_retry`] — per-recipient outcome folding:
//!   accepted recipients are never re-sent, permanent failures
//!   are dropped from the envelope and reported, transient
//!   failures stay for the next attempt; the message-level
//!   verdict (sent / partial-retry / dead-letter / auth-hold)
//!   is derived, with reasons.
//! * [`backoff_delay_secs`] — deterministic exponential backoff
//!   with a per-message hash spread (no RNG, so plans are
//!   reproducible and testable) and class multipliers
//!   (rate-limit and greylist wait longer).
//! * [`plan_outbox`] — one ordered drain plan over a snapshot:
//!   undo-send holds, not-yet-due retries, per-account send-rate
//!   budget, per-recipient-domain concurrency cap, priority then
//!   age ordering, dead-letter decisions (attempt cap, age cap,
//!   permanent failure), and a bounded batch. Every entry gets
//!   a [`DrainDecision`] with a human-readable reason; nothing
//!   is silently skipped.
//!
//! Honest limits: classification is only as good as the reply
//! code the transport reports — a server that accepts then
//! silently drops mail is indistinguishable from success here,
//! exactly as in SMTP itself. Rate budgets are caller-supplied
//! policy, not provider truth. Applying a plan (actually
//! sending, persisting attempt counts) stays with the existing
//! drain path; this layer decides, it does not send.

use std::collections::BTreeMap;
use std::fmt;

/// Most queue entries one [`plan_outbox`] call considers. A
/// larger snapshot is refused whole (fail closed) rather than
/// silently truncated, so a corrupt store cannot hide mail.
pub const MAX_OUTBOX_PLAN_ENTRIES: usize = 2_048;
/// Most recipients one planned entry may carry.
pub const MAX_OUTBOX_RECIPIENTS: usize = 500;
/// Longest entry id / account id / recipient accepted (bytes).
/// Tab/newline are refused so ids stay log- and line-safe.
pub const MAX_OUTBOX_ID_BYTES: usize = 512;
/// Largest message size the planner reasons about (bytes).
/// Bigger is corrupt input, not a plan.
pub const MAX_OUTBOX_MESSAGE_BYTES: u64 = 256 * 1024 * 1024;
/// Instants the planner accepts: 1970-01-01 ..= 2100-01-01 UTC.
pub const MIN_OUTBOX_UNIX: i64 = 0;
pub const MAX_OUTBOX_UNIX: i64 = 4_102_444_800;
/// Hard ceiling on attempts any policy may allow.
pub const MAX_OUTBOX_ATTEMPTS: u32 = 32;
/// Hard ceiling on queue age any policy may allow (30 days).
pub const MAX_OUTBOX_AGE_SECS: i64 = 30 * 86_400;
/// Hard ceiling on one backoff delay (24 h).
pub const MAX_BACKOFF_SECS: i64 = 86_400;
/// Most entries one drain batch may release.
pub const MAX_DRAIN_BATCH: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboxError {
    InvalidNow(i64),
    InvalidPolicy(String),
    InvalidEntry(String),
    TooManyEntries(usize),
}

impl fmt::Display for OutboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNow(t) => write!(f, "invalid planning instant {t}"),
            Self::InvalidPolicy(m) => write!(f, "invalid outbox policy: {m}"),
            Self::InvalidEntry(m) => write!(f, "invalid outbox entry: {m}"),
            Self::TooManyEntries(n) => {
                write!(
                    f,
                    "outbox snapshot has {n} entries (max {MAX_OUTBOX_PLAN_ENTRIES})"
                )
            }
        }
    }
}
impl std::error::Error for OutboxError {}

pub type OutboxResult<T> = Result<T, OutboxError>;

fn check_id(what: &str, id: &str) -> OutboxResult<()> {
    if id.is_empty() || id.len() > MAX_OUTBOX_ID_BYTES {
        return Err(OutboxError::InvalidEntry(format!(
            "{what} id length out of bounds"
        )));
    }
    if id.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(OutboxError::InvalidEntry(format!(
            "{what} id contains control characters"
        )));
    }
    Ok(())
}

fn check_unix(what: &str, t: i64) -> OutboxResult<()> {
    if !(MIN_OUTBOX_UNIX..=MAX_OUTBOX_UNIX).contains(&t) {
        return Err(OutboxError::InvalidEntry(format!(
            "{what} instant {t} out of range"
        )));
    }
    Ok(())
}

// ---------------- reply classification ----------------

/// What an SMTP outcome means for the queue. The class, not the
/// raw code, drives retry / dead-letter / hold decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FailureClass {
    /// 2xx: the server accepted it. Never re-send.
    Accepted,
    /// 4xx temporary: greylisting, mailbox busy, local error.
    /// Retry with backoff.
    Transient,
    /// 421 / 4.7.x rate or connection throttling: retry, but
    /// wait materially longer and slow the whole account.
    RateLimited,
    /// 535 / 5.7.x authentication or policy refusal tied to the
    /// account: retrying unchanged burns lockouts, so hold the
    /// account until credentials/policy change.
    AuthHold,
    /// 552 / 5.2.2 / 5.3.4 size refusal: retrying the same
    /// bytes cannot succeed. Dead-letter with a size reason.
    TooLarge,
    /// 5xx permanent: no such user/domain, rejected content.
    /// Dead-letter now; further attempts only harm reputation.
    Permanent,
    /// No usable code (connection drop, timeout, malformed
    /// reply). Fail closed: retry like transient, but the
    /// attempt/age caps still apply and it is never success.
    Unknown,
}

impl FailureClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Transient => "transient",
            Self::RateLimited => "rate-limited",
            Self::AuthHold => "auth-hold",
            Self::TooLarge => "too-large",
            Self::Permanent => "permanent",
            Self::Unknown => "unknown",
        }
    }

    /// Whether another attempt can ever succeed unchanged.
    pub fn retryable(self) -> bool {
        matches!(self, Self::Transient | Self::RateLimited | Self::Unknown)
    }

    /// Backoff multiplier for this class (rate limits and
    /// greylisting-style transients wait longer than a drop).
    pub fn backoff_multiplier(self) -> i64 {
        match self {
            Self::RateLimited => 4,
            Self::Transient => 2,
            _ => 1,
        }
    }
}

/// Parse an RFC 3463 enhanced status code (`x.y.z`) if present.
/// Returns `(class_digit, subject, detail)`; malformed input is
/// `None`, never a guess.
pub fn parse_enhanced_status(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.trim().split('.');
    let a: u32 = parts.next()?.parse().ok()?;
    let b: u32 = parts.next()?.parse().ok()?;
    let c: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || a > 5 || b > 999 || c > 999 {
        return None;
    }
    Some((a, b, c))
}

/// Classify one SMTP reply. `code` is the three-digit reply
/// code (`0` or out-of-range means no usable reply);
/// `enhanced` is the optional RFC 3463 code as text. The
/// enhanced code refines, never overrides, the class digit:
/// a 5xx with a 4.x.x enhanced code is still permanent
/// (servers mislabel; the reply code is authoritative).
pub fn classify_smtp_reply(code: u32, enhanced: Option<&str>) -> FailureClass {
    let enh = enhanced.and_then(parse_enhanced_status);
    match code {
        200..=299 => FailureClass::Accepted,
        // Authentication failures first: they look permanent
        // but the fix is credentials, not dead-lettering mail.
        530 | 534 | 535 | 538 => FailureClass::AuthHold,
        421 => FailureClass::RateLimited,
        552 => FailureClass::TooLarge,
        400..=499 => match enh {
            Some((4, 7, _)) => FailureClass::RateLimited,
            Some((4, 2, 2)) => FailureClass::Transient, // mailbox full: may clear
            _ => FailureClass::Transient,
        },
        500..=599 => match enh {
            Some((5, 7, _)) => FailureClass::AuthHold,
            Some((5, 2, 2)) | Some((5, 3, 4)) => FailureClass::TooLarge,
            _ => FailureClass::Permanent,
        },
        _ => FailureClass::Unknown,
    }
}

// ---------------- policy ----------------

/// Caller-supplied send policy. Defaults mirror the existing
/// drain (8 attempts) with planner-grade bounds around them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboxPolicy {
    /// Attempts (including the first) before dead-letter.
    pub max_attempts: u32,
    /// Queue age after which even a retryable entry
    /// dead-letters instead of retrying forever.
    pub max_age_secs: i64,
    /// First retry delay; doubles per attempt.
    pub base_backoff_secs: i64,
    /// Backoff ceiling.
    pub max_backoff_secs: i64,
    /// Deterministic spread window added per message id so a
    /// reconnecting fleet does not retry in lockstep. `0`
    /// disables the spread.
    pub spread_secs: i64,
    /// Most messages one account may release in one batch.
    pub account_batch_cap: usize,
    /// Most messages to one recipient domain per batch, so a
    /// single greylisting domain cannot consume the batch.
    pub domain_batch_cap: usize,
    /// Most messages released per drain plan overall.
    pub batch_cap: usize,
}

impl Default for OutboxPolicy {
    fn default() -> Self {
        Self {
            max_attempts: crate::protocol::MAX_QUEUE_ATTEMPTS,
            max_age_secs: 5 * 86_400,
            base_backoff_secs: 60,
            max_backoff_secs: 3_600,
            spread_secs: 30,
            account_batch_cap: 50,
            domain_batch_cap: 10,
            batch_cap: 100,
        }
    }
}

impl OutboxPolicy {
    pub fn validate(&self) -> OutboxResult<()> {
        let bad = |m: &str| OutboxError::InvalidPolicy(m.to_string());
        if self.max_attempts == 0 || self.max_attempts > MAX_OUTBOX_ATTEMPTS {
            return Err(bad("max_attempts out of bounds"));
        }
        if self.max_age_secs <= 0 || self.max_age_secs > MAX_OUTBOX_AGE_SECS {
            return Err(bad("max_age_secs out of bounds"));
        }
        if self.base_backoff_secs <= 0 || self.base_backoff_secs > MAX_BACKOFF_SECS {
            return Err(bad("base_backoff_secs out of bounds"));
        }
        if self.max_backoff_secs < self.base_backoff_secs
            || self.max_backoff_secs > MAX_BACKOFF_SECS
        {
            return Err(bad("max_backoff_secs out of bounds"));
        }
        if !(0..=3_600).contains(&self.spread_secs) {
            return Err(bad("spread_secs out of bounds"));
        }
        if self.account_batch_cap == 0 || self.account_batch_cap > MAX_DRAIN_BATCH {
            return Err(bad("account_batch_cap out of bounds"));
        }
        if self.domain_batch_cap == 0 || self.domain_batch_cap > MAX_DRAIN_BATCH {
            return Err(bad("domain_batch_cap out of bounds"));
        }
        if self.batch_cap == 0 || self.batch_cap > MAX_DRAIN_BATCH {
            return Err(bad("batch_cap out of bounds"));
        }
        Ok(())
    }
}

/// Deterministic retry delay after `attempts_done` failed
/// attempts (1-based: the delay before attempt 2 is
/// `backoff_delay_secs(policy, 1, class, id)`). Exponential
/// doubling from the policy base, class multiplier applied,
/// capped, plus a stable per-id spread in `[0, spread_secs]`
/// derived from an FNV-1a hash of the id — same inputs, same
/// delay, on every machine and every run.
pub fn backoff_delay_secs(
    policy: &OutboxPolicy,
    attempts_done: u32,
    class: FailureClass,
    entry_id: &str,
) -> i64 {
    let shift = attempts_done.saturating_sub(1).min(20);
    let grown = policy
        .base_backoff_secs
        .saturating_mul(1i64 << shift)
        .saturating_mul(class.backoff_multiplier());
    let capped = grown.min(policy.max_backoff_secs);
    if policy.spread_secs == 0 {
        return capped;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in entry_id.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    capped + (hash % (policy.spread_secs as u64 + 1)) as i64
}

// ---------------- per-recipient outcomes ----------------

/// One recipient's observed outcome from a send attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientOutcome {
    pub recipient: String,
    pub class: FailureClass,
    /// Raw reply code if the transport reported one (0 = none).
    pub reply_code: u32,
}

impl RecipientOutcome {
    pub fn from_reply(recipient: &str, code: u32, enhanced: Option<&str>) -> RecipientOutcome {
        RecipientOutcome {
            recipient: recipient.to_string(),
            class: classify_smtp_reply(code, enhanced),
            reply_code: code,
        }
    }
}

/// Message-level verdict after folding recipient outcomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryVerdict {
    /// Every recipient accepted: remove from the outbox.
    Sent,
    /// Some accepted, some retryable, none permanent: retry
    /// only the retryable remainder (never the accepted set).
    PartialRetry,
    /// Nothing accepted yet, retryable failures only.
    RetryAll,
    /// At least one permanent/too-large failure and nothing
    /// retryable remains: dead-letter, reporting the failures.
    DeadLetter,
    /// Some accepted, the rest permanent: delivered where it
    /// could be; report the permanent failures, do not retry.
    PartialDeadLetter,
    /// Auth/policy refusal: hold the whole entry (and signal
    /// the account) until credentials/policy change.
    AuthHold,
}

impl RetryVerdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::PartialRetry => "partial-retry",
            Self::RetryAll => "retry",
            Self::DeadLetter => "dead-letter",
            Self::PartialDeadLetter => "partial-dead-letter",
            Self::AuthHold => "auth-hold",
        }
    }
}

/// The folded plan for one attempt's recipient outcomes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientRetryPlan {
    pub verdict: RetryVerdict,
    /// Recipients the server accepted (never re-send).
    pub accepted: Vec<String>,
    /// Recipients to include in the next attempt's envelope.
    pub retry_recipients: Vec<String>,
    /// Recipients that will never succeed unchanged, with the
    /// class that says why.
    pub permanent_failures: Vec<(String, FailureClass)>,
    /// Worst retryable class seen (drives the backoff), if any.
    pub retry_class: Option<FailureClass>,
    pub reason: String,
}

impl RecipientRetryPlan {
    pub fn summary(&self) -> String {
        format!(
            "{}: {} accepted, {} to retry, {} permanent",
            self.verdict.label(),
            self.accepted.len(),
            self.retry_recipients.len(),
            self.permanent_failures.len()
        )
    }
}

/// Fold one attempt's per-recipient outcomes into a verdict.
/// Fail closed: an empty outcome list, a duplicate recipient,
/// or an outcome for a recipient not in the envelope is an
/// error, never a silent "sent". Recipients in the envelope
/// with no outcome are treated as `Unknown` (the attempt died
/// before their RCPT) and stay retryable.
pub fn plan_recipient_retry(
    envelope_recipients: &[String],
    outcomes: &[RecipientOutcome],
) -> OutboxResult<RecipientRetryPlan> {
    if envelope_recipients.is_empty() || envelope_recipients.len() > MAX_OUTBOX_RECIPIENTS {
        return Err(OutboxError::InvalidEntry(
            "envelope recipient count out of bounds".into(),
        ));
    }
    if outcomes.len() > MAX_OUTBOX_RECIPIENTS {
        return Err(OutboxError::InvalidEntry(
            "outcome count out of bounds".into(),
        ));
    }
    // Membership set, not a Vec rescan per recipient
    // (500-recipient envelopes made validation quadratic).
    // Error order unchanged: validate, then duplicate.
    let mut envelope: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(envelope_recipients.len());
    for r in envelope_recipients {
        check_id("recipient", r)?;
        if !envelope.insert(r.as_str()) {
            return Err(OutboxError::InvalidEntry(format!(
                "duplicate envelope recipient {r:?}"
            )));
        }
    }
    let mut by_recipient: BTreeMap<&str, FailureClass> = BTreeMap::new();
    for o in outcomes {
        check_id("recipient", &o.recipient)?;
        if !envelope.contains(&o.recipient.as_str()) {
            return Err(OutboxError::InvalidEntry(format!(
                "outcome for non-envelope recipient {:?}",
                o.recipient
            )));
        }
        if by_recipient.insert(o.recipient.as_str(), o.class).is_some() {
            return Err(OutboxError::InvalidEntry(format!(
                "duplicate outcome for {:?}",
                o.recipient
            )));
        }
    }

    let mut accepted = Vec::new();
    let mut retry_recipients = Vec::new();
    let mut permanent_failures = Vec::new();
    let mut auth_hold = false;
    let mut retry_class: Option<FailureClass> = None;
    for r in envelope_recipients {
        let class = by_recipient
            .get(r.as_str())
            .copied()
            .unwrap_or(FailureClass::Unknown);
        match class {
            FailureClass::Accepted => accepted.push(r.clone()),
            FailureClass::AuthHold => {
                auth_hold = true;
                retry_recipients.push(r.clone());
            }
            FailureClass::Permanent | FailureClass::TooLarge => {
                permanent_failures.push((r.clone(), class));
            }
            retryable => {
                debug_assert!(retryable.retryable());
                retry_recipients.push(r.clone());
                retry_class = Some(match retry_class {
                    None => retryable,
                    Some(prev) => {
                        if retryable.backoff_multiplier() > prev.backoff_multiplier() {
                            retryable
                        } else {
                            prev
                        }
                    }
                });
            }
        }
    }

    let verdict = if auth_hold {
        RetryVerdict::AuthHold
    } else if retry_recipients.is_empty() && permanent_failures.is_empty() {
        RetryVerdict::Sent
    } else if retry_recipients.is_empty() && accepted.is_empty() {
        RetryVerdict::DeadLetter
    } else if retry_recipients.is_empty() {
        RetryVerdict::PartialDeadLetter
    } else if accepted.is_empty() {
        RetryVerdict::RetryAll
    } else {
        RetryVerdict::PartialRetry
    };
    let reason = match verdict {
        RetryVerdict::Sent => "all recipients accepted".to_string(),
        RetryVerdict::PartialRetry => {
            "some recipients accepted; retry only the remainder".to_string()
        }
        RetryVerdict::RetryAll => "no recipient accepted yet; retryable failure".to_string(),
        RetryVerdict::DeadLetter => {
            "permanent failure for every recipient; retrying cannot succeed".to_string()
        }
        RetryVerdict::PartialDeadLetter => {
            "delivered where possible; remaining failures are permanent".to_string()
        }
        RetryVerdict::AuthHold => {
            "authentication/policy refusal; hold until credentials or policy change".to_string()
        }
    };
    Ok(RecipientRetryPlan {
        verdict,
        accepted,
        retry_recipients,
        permanent_failures,
        retry_class,
        reason,
    })
}

// ---------------- drain planning ----------------

/// Priority lane for ordering. Higher drains first; age breaks
/// ties inside a lane so nothing starves behind newer mail.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum SendPriority {
    Bulk,
    #[default]
    Normal,
    High,
}

impl SendPriority {
    pub fn label(self) -> &'static str {
        match self {
            Self::Bulk => "bulk",
            Self::Normal => "normal",
            Self::High => "high",
        }
    }
}

/// One queue entry as the planner sees it: metadata only, never
/// the raw message or any credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxEntrySnapshot {
    pub id: String,
    pub account_id: String,
    pub recipients: Vec<String>,
    pub size_bytes: u64,
    pub queued_unix: i64,
    pub attempts: u32,
    /// Earliest instant the next attempt may run (backoff).
    pub next_attempt_unix: i64,
    /// Undo-send hold: do not release before this instant.
    /// `None` (or a past instant) means the window has closed.
    pub undo_until_unix: Option<i64>,
    pub priority: SendPriority,
    /// Class of the most recent failure, if any attempt ran.
    pub last_failure: Option<FailureClass>,
    /// Account is on auth hold (credentials/policy): nothing
    /// for the account releases until the host clears it.
    pub account_auth_hold: bool,
}

impl OutboxEntrySnapshot {
    fn validate(&self) -> OutboxResult<()> {
        check_id("entry", &self.id)?;
        check_id("account", &self.account_id)?;
        if self.recipients.is_empty() || self.recipients.len() > MAX_OUTBOX_RECIPIENTS {
            return Err(OutboxError::InvalidEntry(format!(
                "entry {:?} recipient count out of bounds",
                self.id
            )));
        }
        for r in &self.recipients {
            check_id("recipient", r)?;
        }
        if self.size_bytes > MAX_OUTBOX_MESSAGE_BYTES {
            return Err(OutboxError::InvalidEntry(format!(
                "entry {:?} size out of bounds",
                self.id
            )));
        }
        check_unix("queued", self.queued_unix)?;
        check_unix("next attempt", self.next_attempt_unix)?;
        if let Some(u) = self.undo_until_unix {
            check_unix("undo hold", u)?;
        }
        if self.attempts > MAX_OUTBOX_ATTEMPTS {
            return Err(OutboxError::InvalidEntry(format!(
                "entry {:?} attempts out of bounds",
                self.id
            )));
        }
        Ok(())
    }
}

/// What the drain should do with one entry, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainDecision {
    /// Release in this batch, in plan order.
    SendNow,
    /// Undo-send window still open.
    HoldUndoWindow,
    /// Backoff has not elapsed.
    WaitBackoff,
    /// Account on auth hold.
    HoldAuth,
    /// Ready, but a batch/account/domain cap deferred it.
    DeferredByCap,
    /// Give up: move to dead-letter / Failed with the reason.
    DeadLetter,
}

impl DrainDecision {
    pub fn label(self) -> &'static str {
        match self {
            Self::SendNow => "send-now",
            Self::HoldUndoWindow => "hold-undo-window",
            Self::WaitBackoff => "wait-backoff",
            Self::HoldAuth => "hold-auth",
            Self::DeferredByCap => "deferred-by-cap",
            Self::DeadLetter => "dead-letter",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedDrainEntry {
    pub id: String,
    pub account_id: String,
    pub decision: DrainDecision,
    /// For `WaitBackoff`/`HoldUndoWindow`: when it becomes
    /// eligible. For `SendNow`: the planning instant.
    pub eligible_unix: i64,
    pub reason: String,
}

/// One drain plan: every snapshot entry exactly once, releases
/// first in drain order, then the rest in the same order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxPlan {
    pub entries: Vec<PlannedDrainEntry>,
    pub send_now: usize,
    pub held: usize,
    pub deferred: usize,
    pub dead_letter: usize,
    /// Earliest instant at which a held/waiting entry becomes
    /// eligible, so the host can schedule one wake-up.
    pub next_wake_unix: Option<i64>,
}

impl OutboxPlan {
    pub fn summary(&self) -> String {
        format!(
            "outbox plan: {} to send, {} held/waiting, {} deferred by cap, {} dead-letter",
            self.send_now, self.held, self.deferred, self.dead_letter
        )
    }

    /// Ids released in this batch, in drain order.
    pub fn release_ids(&self) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|e| e.decision == DrainDecision::SendNow)
            .map(|e| e.id.as_str())
            .collect()
    }
}

fn recipient_domain(recipient: &str) -> String {
    recipient
        .rsplit('@')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Plan one drain over a queue snapshot. Pure: same snapshot,
/// policy, and instant always produce the same plan.
///
/// Decision order per entry (first match wins, so reasons are
/// unambiguous): permanent/too-large last failure, attempt
/// cap, and age cap dead-letter before any hold is considered
/// (a dead entry must not hide behind an undo window); then
/// auth hold, undo window, and backoff; survivors compete for
/// the batch under account/domain caps in priority-then-age
/// order. A future `queued_unix` (clock skew) is clamped to
/// `now` for age purposes rather than making age negative.
pub fn plan_outbox(
    snapshot: &[OutboxEntrySnapshot],
    policy: &OutboxPolicy,
    now_unix: i64,
) -> OutboxResult<OutboxPlan> {
    policy.validate()?;
    if !(MIN_OUTBOX_UNIX..=MAX_OUTBOX_UNIX).contains(&now_unix) {
        return Err(OutboxError::InvalidNow(now_unix));
    }
    if snapshot.len() > MAX_OUTBOX_PLAN_ENTRIES {
        return Err(OutboxError::TooManyEntries(snapshot.len()));
    }
    // Membership set, not a Vec rescan per entry (a
    // 2,048-entry snapshot made planning quadratic).
    // Error order unchanged: validate, then duplicate.
    let mut seen_ids: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(snapshot.len());
    for e in snapshot {
        e.validate()?;
        if !seen_ids.insert(e.id.as_str()) {
            return Err(OutboxError::InvalidEntry(format!(
                "duplicate entry id {:?}",
                e.id
            )));
        }
    }

    // Drain order: priority lane first, then oldest queued,
    // then id for a stable total order.
    let mut ordered: Vec<&OutboxEntrySnapshot> = snapshot.iter().collect();
    ordered.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then(a.queued_unix.cmp(&b.queued_unix))
            .then(a.id.cmp(&b.id))
    });

    let mut entries: Vec<PlannedDrainEntry> = Vec::with_capacity(ordered.len());
    let mut account_released: BTreeMap<&str, usize> = BTreeMap::new();
    let mut domain_released: BTreeMap<String, usize> = BTreeMap::new();
    let mut released = 0usize;
    let mut next_wake: Option<i64> = None;
    let mut wake = |t: i64| {
        if t > now_unix {
            next_wake = Some(next_wake.map_or(t, |w: i64| w.min(t)));
        }
    };

    for e in ordered {
        let age = now_unix.saturating_sub(e.queued_unix.min(now_unix));
        let (decision, eligible, reason) = if matches!(
            e.last_failure,
            Some(FailureClass::Permanent) | Some(FailureClass::TooLarge)
        ) {
            (
                DrainDecision::DeadLetter,
                now_unix,
                format!(
                    "last failure was {}; retrying cannot succeed",
                    e.last_failure
                        .map(FailureClass::label)
                        .unwrap_or("permanent")
                ),
            )
        } else if e.attempts >= policy.max_attempts {
            (
                DrainDecision::DeadLetter,
                now_unix,
                format!("attempt cap reached ({} attempts)", e.attempts),
            )
        } else if age > policy.max_age_secs && e.attempts > 0 {
            (
                DrainDecision::DeadLetter,
                now_unix,
                format!(
                    "queued {age}s ago, past the {}s age cap",
                    policy.max_age_secs
                ),
            )
        } else if e.account_auth_hold || e.last_failure == Some(FailureClass::AuthHold) {
            (
                DrainDecision::HoldAuth,
                now_unix,
                "account on auth hold; fix credentials/policy first".to_string(),
            )
        } else if e.undo_until_unix.is_some_and(|u| u > now_unix) {
            let until = e.undo_until_unix.unwrap_or(now_unix);
            wake(until);
            (
                DrainDecision::HoldUndoWindow,
                until,
                format!("undo-send window open until {until}"),
            )
        } else if e.next_attempt_unix > now_unix {
            wake(e.next_attempt_unix);
            (
                DrainDecision::WaitBackoff,
                e.next_attempt_unix,
                format!("backoff until {}", e.next_attempt_unix),
            )
        } else {
            // Ready: compete for the batch under the caps. The
            // domain cap counts every distinct recipient domain
            // on the envelope; one saturated domain defers the
            // whole message rather than splitting the envelope.
            let mut domains: Vec<String> = Vec::new();
            for r in &e.recipients {
                let d = recipient_domain(r);
                if !d.is_empty() && !domains.contains(&d) {
                    domains.push(d);
                }
            }
            let account_used = account_released
                .get(e.account_id.as_str())
                .copied()
                .unwrap_or(0);
            let domain_full = domains
                .iter()
                .any(|d| domain_released.get(d).copied().unwrap_or(0) >= policy.domain_batch_cap);
            if released >= policy.batch_cap {
                (
                    DrainDecision::DeferredByCap,
                    now_unix,
                    format!("batch cap {} reached", policy.batch_cap),
                )
            } else if account_used >= policy.account_batch_cap {
                (
                    DrainDecision::DeferredByCap,
                    now_unix,
                    format!("account batch cap {} reached", policy.account_batch_cap),
                )
            } else if domain_full {
                (
                    DrainDecision::DeferredByCap,
                    now_unix,
                    format!(
                        "recipient-domain batch cap {} reached",
                        policy.domain_batch_cap
                    ),
                )
            } else {
                released += 1;
                *account_released.entry(e.account_id.as_str()).or_insert(0) += 1;
                for d in domains {
                    *domain_released.entry(d).or_insert(0) += 1;
                }
                (
                    DrainDecision::SendNow,
                    now_unix,
                    if e.attempts == 0 {
                        "ready, first attempt".to_string()
                    } else {
                        format!("ready, attempt {}", e.attempts + 1)
                    },
                )
            }
        };
        entries.push(PlannedDrainEntry {
            id: e.id.clone(),
            account_id: e.account_id.clone(),
            decision,
            eligible_unix: eligible,
            reason,
        });
    }

    // Releases first (drain order preserved), then the rest.
    entries.sort_by_key(|e| e.decision != DrainDecision::SendNow);
    let send_now = entries
        .iter()
        .filter(|e| e.decision == DrainDecision::SendNow)
        .count();
    let dead_letter = entries
        .iter()
        .filter(|e| e.decision == DrainDecision::DeadLetter)
        .count();
    let deferred = entries
        .iter()
        .filter(|e| e.decision == DrainDecision::DeferredByCap)
        .count();
    let held = entries.len() - send_now - dead_letter - deferred;
    Ok(OutboxPlan {
        entries,
        send_now,
        held,
        deferred,
        dead_letter,
        next_wake_unix: next_wake,
    })
}

/// Build planner snapshots from the persisted queue, so the
/// host drains exactly what is stored. Metadata only: the raw
/// message and envelope sender never enter the plan. Undo
/// holds and auth holds are host state the persisted queue
/// does not carry, so they default off here and the caller
/// stamps them on the snapshot before planning.
pub fn snapshots_from_queue(queue: &[crate::protocol::QueuedMessage]) -> Vec<OutboxEntrySnapshot> {
    queue
        .iter()
        .filter(|q| q.state == crate::protocol::QueueState::Queued)
        .map(|q| OutboxEntrySnapshot {
            id: q.id.clone(),
            account_id: q.account_id.clone(),
            recipients: q.recipients.clone(),
            size_bytes: q.raw_message.len() as u64,
            queued_unix: q.queued_unix,
            attempts: q.attempts,
            next_attempt_unix: q.next_attempt_unix,
            undo_until_unix: None,
            priority: SendPriority::Normal,
            last_failure: None,
            account_auth_hold: false,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    fn entry(id: &str) -> OutboxEntrySnapshot {
        OutboxEntrySnapshot {
            id: id.to_string(),
            account_id: "acct".to_string(),
            recipients: vec!["sam@example.com".to_string()],
            size_bytes: 1_024,
            queued_unix: NOW - 60,
            attempts: 0,
            next_attempt_unix: NOW - 60,
            undo_until_unix: None,
            priority: SendPriority::Normal,
            last_failure: None,
            account_auth_hold: false,
        }
    }

    #[test]
    fn classify_accepted_and_unknown() {
        assert_eq!(classify_smtp_reply(250, None), FailureClass::Accepted);
        assert_eq!(
            classify_smtp_reply(251, Some("2.1.5")),
            FailureClass::Accepted
        );
        assert_eq!(classify_smtp_reply(0, None), FailureClass::Unknown);
        assert_eq!(classify_smtp_reply(999, None), FailureClass::Unknown);
        assert_eq!(classify_smtp_reply(199, None), FailureClass::Unknown);
        assert!(FailureClass::Unknown.retryable());
    }

    #[test]
    fn classify_transient_permanent_auth_size_rate() {
        assert_eq!(classify_smtp_reply(450, None), FailureClass::Transient);
        assert_eq!(
            classify_smtp_reply(451, Some("4.3.0")),
            FailureClass::Transient
        );
        assert_eq!(
            classify_smtp_reply(452, Some("4.2.2")),
            FailureClass::Transient
        );
        assert_eq!(classify_smtp_reply(421, None), FailureClass::RateLimited);
        assert_eq!(
            classify_smtp_reply(454, Some("4.7.0")),
            FailureClass::RateLimited
        );
        assert_eq!(
            classify_smtp_reply(550, Some("5.1.1")),
            FailureClass::Permanent
        );
        assert_eq!(classify_smtp_reply(553, None), FailureClass::Permanent);
        assert_eq!(
            classify_smtp_reply(554, Some("5.7.1")),
            FailureClass::AuthHold
        );
        assert_eq!(classify_smtp_reply(535, None), FailureClass::AuthHold);
        assert_eq!(classify_smtp_reply(530, None), FailureClass::AuthHold);
        assert_eq!(classify_smtp_reply(552, None), FailureClass::TooLarge);
        assert_eq!(
            classify_smtp_reply(554, Some("5.3.4")),
            FailureClass::TooLarge
        );
        assert_eq!(
            classify_smtp_reply(552, Some("5.2.2")),
            FailureClass::TooLarge
        );
    }

    #[test]
    fn enhanced_never_overrides_reply_class_digit() {
        // Mislabelled enhanced code must not resurrect a 5xx.
        assert_eq!(
            classify_smtp_reply(550, Some("4.2.0")),
            FailureClass::Permanent
        );
        assert_eq!(
            classify_smtp_reply(450, Some("5.1.1")),
            FailureClass::Transient
        );
        assert_eq!(parse_enhanced_status("5.7.26"), Some((5, 7, 26)));
        assert_eq!(parse_enhanced_status("5.7"), None);
        assert_eq!(parse_enhanced_status("x.y.z"), None);
        assert_eq!(parse_enhanced_status("5.7.1.2"), None);
        assert_eq!(parse_enhanced_status(""), None);
    }

    #[test]
    fn chief0641_outbox_duplicate_sets_error_order() {
        // Set-based duplicate checks keep error order and
        // wording: first duplicate named, non-envelope and
        // duplicate outcomes refused, entry validation
        // still runs before the duplicate-id check.
        let env: Vec<String> = (0..200).map(|i| format!("u{i}@x.com")).collect();
        let mut dup_env = env.clone();
        dup_env.push("u7@x.com".into());
        let err = plan_recipient_retry(&dup_env, &[]).unwrap_err();
        assert!(format!("{err:?}").contains("u7@x.com"), "{err:?}");
        let err = plan_recipient_retry(
            &env,
            &[RecipientOutcome::from_reply("ghost@x.com", 250, None)],
        )
        .unwrap_err();
        assert!(format!("{err:?}").contains("ghost@x.com"), "{err:?}");
        let snapshot: Vec<_> = (0..500).map(|i| entry(&format!("e{i}"))).collect();
        assert!(plan_outbox(&snapshot, &OutboxPolicy::default(), NOW).is_ok());
        let mut dup = snapshot.clone();
        dup.push(entry("e9"));
        let err = plan_outbox(&dup, &OutboxPolicy::default(), NOW).unwrap_err();
        assert!(format!("{err:?}").contains("e9"), "{err:?}");
        // An invalid duplicate reports its validation
        // error, not the duplicate-id error.
        let mut invalid_dup = snapshot;
        let mut bad = entry("e9");
        bad.recipients.clear();
        invalid_dup.push(bad);
        let err = plan_outbox(&invalid_dup, &OutboxPolicy::default(), NOW).unwrap_err();
        assert!(
            !format!("{err:?}").contains("duplicate entry id"),
            "{err:?}"
        );
    }

    #[test]
    fn policy_validation_bounds() {
        assert!(OutboxPolicy::default().validate().is_ok());
        let mut p = OutboxPolicy::default();
        p.max_attempts = 0;
        assert!(p.validate().is_err());
        p = OutboxPolicy::default();
        p.max_attempts = MAX_OUTBOX_ATTEMPTS + 1;
        assert!(p.validate().is_err());
        p = OutboxPolicy::default();
        p.max_backoff_secs = p.base_backoff_secs - 1;
        assert!(p.validate().is_err());
        p = OutboxPolicy::default();
        p.batch_cap = MAX_DRAIN_BATCH + 1;
        assert!(p.validate().is_err());
        p = OutboxPolicy::default();
        p.spread_secs = -1;
        assert!(p.validate().is_err());
    }

    #[test]
    fn backoff_doubles_caps_and_spreads_deterministically() {
        let mut p = OutboxPolicy::default();
        p.spread_secs = 0;
        assert_eq!(backoff_delay_secs(&p, 1, FailureClass::Unknown, "a"), 60);
        assert_eq!(backoff_delay_secs(&p, 2, FailureClass::Unknown, "a"), 120);
        assert_eq!(backoff_delay_secs(&p, 3, FailureClass::Unknown, "a"), 240);
        assert_eq!(
            backoff_delay_secs(&p, 30, FailureClass::Unknown, "a"),
            3_600
        );
        // Class multipliers: transient x2, rate-limited x4.
        assert_eq!(backoff_delay_secs(&p, 1, FailureClass::Transient, "a"), 120);
        assert_eq!(
            backoff_delay_secs(&p, 1, FailureClass::RateLimited, "a"),
            240
        );
        // Spread: stable per id, inside the window, differs by id.
        p.spread_secs = 30;
        let d1 = backoff_delay_secs(&p, 1, FailureClass::Unknown, "msg-1");
        let d2 = backoff_delay_secs(&p, 1, FailureClass::Unknown, "msg-1");
        assert_eq!(d1, d2);
        assert!((60..=90).contains(&d1));
        let others: Vec<i64> = (0..20)
            .map(|i| backoff_delay_secs(&p, 1, FailureClass::Unknown, &format!("msg-{i}")))
            .collect();
        assert!(others.iter().all(|d| (60..=90).contains(d)));
        assert!(others.iter().any(|d| *d != others[0]));
    }

    #[test]
    fn recipient_retry_all_accepted_is_sent() {
        let env = vec!["a@x.com".to_string(), "b@y.com".to_string()];
        let out = vec![
            RecipientOutcome::from_reply("a@x.com", 250, None),
            RecipientOutcome::from_reply("b@y.com", 250, None),
        ];
        let plan = plan_recipient_retry(&env, &out).unwrap();
        assert_eq!(plan.verdict, RetryVerdict::Sent);
        assert_eq!(plan.accepted.len(), 2);
        assert!(plan.retry_recipients.is_empty());
    }

    #[test]
    fn recipient_retry_partial_never_resends_accepted() {
        let env = vec![
            "a@x.com".to_string(),
            "b@y.com".to_string(),
            "c@z.com".to_string(),
        ];
        let out = vec![
            RecipientOutcome::from_reply("a@x.com", 250, None),
            RecipientOutcome::from_reply("b@y.com", 450, Some("4.2.0")),
            RecipientOutcome::from_reply("c@z.com", 421, None),
        ];
        let plan = plan_recipient_retry(&env, &out).unwrap();
        assert_eq!(plan.verdict, RetryVerdict::PartialRetry);
        assert_eq!(plan.accepted, vec!["a@x.com"]);
        assert_eq!(plan.retry_recipients, vec!["b@y.com", "c@z.com"]);
        // Worst class drives backoff: rate-limited beats transient.
        assert_eq!(plan.retry_class, Some(FailureClass::RateLimited));
    }

    #[test]
    fn recipient_retry_permanent_and_partial_dead_letter() {
        let env = vec!["a@x.com".to_string(), "b@y.com".to_string()];
        let out = vec![
            RecipientOutcome::from_reply("a@x.com", 550, Some("5.1.1")),
            RecipientOutcome::from_reply("b@y.com", 552, None),
        ];
        let plan = plan_recipient_retry(&env, &out).unwrap();
        assert_eq!(plan.verdict, RetryVerdict::DeadLetter);
        assert_eq!(plan.permanent_failures.len(), 2);

        let out = vec![
            RecipientOutcome::from_reply("a@x.com", 250, None),
            RecipientOutcome::from_reply("b@y.com", 550, None),
        ];
        let plan = plan_recipient_retry(&env, &out).unwrap();
        assert_eq!(plan.verdict, RetryVerdict::PartialDeadLetter);
        assert!(plan.retry_recipients.is_empty());
    }

    #[test]
    fn recipient_retry_auth_hold_and_missing_outcome() {
        let env = vec!["a@x.com".to_string(), "b@y.com".to_string()];
        // b has no outcome (attempt died first): stays retryable.
        let out = vec![RecipientOutcome::from_reply("a@x.com", 535, None)];
        let plan = plan_recipient_retry(&env, &out).unwrap();
        assert_eq!(plan.verdict, RetryVerdict::AuthHold);
        assert_eq!(plan.retry_recipients.len(), 2);

        let out = vec![RecipientOutcome::from_reply("a@x.com", 250, None)];
        let plan = plan_recipient_retry(&env, &out).unwrap();
        assert_eq!(plan.verdict, RetryVerdict::PartialRetry);
        assert_eq!(plan.retry_recipients, vec!["b@y.com"]);
        assert_eq!(plan.retry_class, Some(FailureClass::Unknown));
    }

    #[test]
    fn recipient_retry_rejects_bad_inputs() {
        let env = vec!["a@x.com".to_string()];
        assert!(plan_recipient_retry(&[], &[]).is_err());
        assert!(
            plan_recipient_retry(&env, &[RecipientOutcome::from_reply("b@y.com", 250, None)])
                .is_err()
        );
        let dup = vec![
            RecipientOutcome::from_reply("a@x.com", 250, None),
            RecipientOutcome::from_reply("a@x.com", 450, None),
        ];
        assert!(plan_recipient_retry(&env, &dup).is_err());
        let dup_env = vec!["a@x.com".to_string(), "a@x.com".to_string()];
        assert!(plan_recipient_retry(&dup_env, &[]).is_err());
    }

    #[test]
    fn plan_releases_ready_in_priority_then_age_order() {
        let mut bulk_old = entry("bulk-old");
        bulk_old.priority = SendPriority::Bulk;
        bulk_old.queued_unix = NOW - 10_000;
        let mut high_new = entry("high-new");
        high_new.priority = SendPriority::High;
        high_new.queued_unix = NOW - 10;
        let mut normal_old = entry("normal-old");
        normal_old.queued_unix = NOW - 5_000;
        let mut normal_new = entry("normal-new");
        normal_new.queued_unix = NOW - 20;
        let plan = plan_outbox(
            &[bulk_old, normal_new, high_new, normal_old],
            &OutboxPolicy::default(),
            NOW,
        )
        .unwrap();
        assert_eq!(
            plan.release_ids(),
            vec!["high-new", "normal-old", "normal-new", "bulk-old"]
        );
        assert_eq!(plan.send_now, 4);
        assert_eq!(plan.next_wake_unix, None);
    }

    #[test]
    fn plan_holds_undo_backoff_and_auth_with_wake_time() {
        let mut undo = entry("undo");
        undo.undo_until_unix = Some(NOW + 30);
        let mut backoff = entry("backoff");
        backoff.attempts = 2;
        backoff.next_attempt_unix = NOW + 600;
        let mut auth = entry("auth");
        auth.account_auth_hold = true;
        let ready = entry("ready");
        let plan =
            plan_outbox(&[undo, backoff, auth, ready], &OutboxPolicy::default(), NOW).unwrap();
        assert_eq!(plan.release_ids(), vec!["ready"]);
        assert_eq!(plan.held, 3);
        assert_eq!(plan.next_wake_unix, Some(NOW + 30));
        let by_id = |id: &str| plan.entries.iter().find(|e| e.id == id).unwrap();
        assert_eq!(by_id("undo").decision, DrainDecision::HoldUndoWindow);
        assert_eq!(by_id("backoff").decision, DrainDecision::WaitBackoff);
        assert_eq!(by_id("auth").decision, DrainDecision::HoldAuth);
        assert!(plan.entries.iter().all(|e| !e.reason.is_empty()));
    }

    #[test]
    fn plan_dead_letters_permanent_attempt_cap_and_age_cap() {
        let mut perm = entry("perm");
        perm.attempts = 1;
        perm.last_failure = Some(FailureClass::Permanent);
        // Even inside an undo window, a dead entry surfaces.
        perm.undo_until_unix = Some(NOW + 30);
        let mut capped = entry("capped");
        capped.attempts = OutboxPolicy::default().max_attempts;
        let mut aged = entry("aged");
        aged.attempts = 1;
        aged.queued_unix = NOW - 6 * 86_400;
        // Never attempted + old (offline for a week) still sends:
        // the age cap only kills entries that keep failing.
        let mut old_fresh = entry("old-fresh");
        old_fresh.queued_unix = NOW - 6 * 86_400;
        let plan = plan_outbox(
            &[perm, capped, aged, old_fresh],
            &OutboxPolicy::default(),
            NOW,
        )
        .unwrap();
        assert_eq!(plan.dead_letter, 3);
        assert_eq!(plan.release_ids(), vec!["old-fresh"]);
    }

    #[test]
    fn plan_caps_batch_account_and_domain() {
        let mut p = OutboxPolicy::default();
        p.batch_cap = 2;
        let plan = plan_outbox(&[entry("a"), entry("b"), entry("c")], &p, NOW).unwrap();
        assert_eq!(plan.send_now, 2);
        assert_eq!(plan.deferred, 1);

        p = OutboxPolicy::default();
        p.account_batch_cap = 1;
        let mut other = entry("other");
        other.account_id = "acct2".to_string();
        other.recipients = vec!["kim@other.org".to_string()];
        let plan = plan_outbox(&[entry("a"), entry("b"), other], &p, NOW).unwrap();
        assert_eq!(plan.send_now, 2);
        assert_eq!(plan.deferred, 1);

        p = OutboxPolicy::default();
        p.domain_batch_cap = 1;
        let mut same_domain = entry("b");
        same_domain.recipients = vec!["kim@example.com".to_string()];
        let mut diff_domain = entry("c");
        diff_domain.recipients = vec!["kim@other.org".to_string()];
        let plan = plan_outbox(&[entry("a"), same_domain, diff_domain], &p, NOW).unwrap();
        assert_eq!(plan.release_ids(), vec!["a", "c"]);
        assert_eq!(plan.deferred, 1);
    }

    #[test]
    fn plan_rejects_bad_snapshots_fail_closed() {
        let p = OutboxPolicy::default();
        assert!(matches!(
            plan_outbox(&[entry("a")], &p, -1),
            Err(OutboxError::InvalidNow(-1))
        ));
        assert!(plan_outbox(&[entry("a"), entry("a")], &p, NOW).is_err());
        let mut bad = entry("bad");
        bad.recipients.clear();
        assert!(plan_outbox(&[bad], &p, NOW).is_err());
        let mut bad = entry("bad");
        bad.size_bytes = MAX_OUTBOX_MESSAGE_BYTES + 1;
        assert!(plan_outbox(&[bad], &p, NOW).is_err());
        let many: Vec<_> = (0..=MAX_OUTBOX_PLAN_ENTRIES)
            .map(|i| entry(&format!("e{i}")))
            .collect();
        assert!(matches!(
            plan_outbox(&many, &p, NOW),
            Err(OutboxError::TooManyEntries(_))
        ));
        // Empty snapshot is a valid empty plan.
        let plan = plan_outbox(&[], &p, NOW).unwrap();
        assert_eq!(plan.send_now, 0);
        assert!(plan.entries.is_empty());
    }

    #[test]
    fn plan_clock_skew_future_queue_time_clamps_age() {
        let mut e = entry("skew");
        e.queued_unix = NOW + 3_600;
        e.attempts = 1;
        let plan = plan_outbox(&[e], &OutboxPolicy::default(), NOW).unwrap();
        assert_eq!(plan.release_ids(), vec!["skew"]);
    }

    #[test]
    fn snapshots_from_queue_skips_non_queued_and_hides_body() {
        use crate::protocol::{OutgoingMessage, QueueState, QueuedMessage};
        use crate::Address;
        let msg = OutgoingMessage {
            from: Address::new(Some("Me"), "me@example.com"),
            to: vec![Address::new(Some("Sam"), "sam@example.com")],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "hi".to_string(),
            body: "body".to_string(),
            in_reply_to: None,
            references: Vec::new(),
            extra_headers: Vec::new(),
            message_id: None,
            date_unix: NOW,
            attachments: Vec::new(),
            pgp_mime_content_type: None,
            imip_content_type: None,
            autocrypt_header: None,
        };
        let mut q = QueuedMessage::new("q1", "acct", "d1", &msg, NOW).unwrap();
        let mut failed = q.clone();
        failed.id = "q2".to_string();
        failed.state = QueueState::Failed;
        q.attempts = 3;
        let snaps = snapshots_from_queue(&[q, failed]);
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].id, "q1");
        assert_eq!(snaps[0].attempts, 3);
        assert_eq!(snaps[0].recipients, vec!["sam@example.com"]);
        assert!(snaps[0].size_bytes > 0);
    }
}
