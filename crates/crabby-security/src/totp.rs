//! HOTP (RFC 4226) and TOTP (RFC 6238) one-time codes.
//!
//! Algorithms: HMAC-SHA-1 (the otpauth default most services
//! issue; HMAC use is not affected by SHA-1 collision attacks),
//! HMAC-SHA-256 and HMAC-SHA-512. HMAC-SHA-256 is
//! `foundation::crypto::hmac_sha256` (RustCrypto `hmac` + `sha2`,
//! ADR 0002). HMAC-SHA-512 is the standard RFC 2104 construction
//! over `foundation::crypto::sha512` (the same audited `sha2`
//! crate), verified below against RFC 4231 test cases 1 and 2.
//! Dynamic truncation and counter encoding follow RFC 4226 §5.3;
//! the generator is verified against the RFC 6238 Appendix B
//! SHA-256 and SHA-512 test vectors (8 digits).
//!
//! Verification uses constant-time comparison, a configurable
//! ±window for clock drift, and a replay guard: a counter that
//! has already been accepted is never accepted again. The
//! in-memory guard alone does **not** survive a restart, so
//! verifiers must use [`TotpAccount::verify_persistent`] with a
//! replay-state file initialized at enrollment, **plus persisted
//! guessing throttling** (`crate::totp_verify` is the production
//! verifier that adds it): replay persistence alone leaves a
//! 6-digit code open to unlimited online guesses.
//! ([`TotpAccount::initialize_replay_state`]): the accepted
//! counter is persisted atomically (private temp file, fsync,
//! rename, parent fsync) *before* acceptance is reported, the
//! state is MAC-bound to the account and secret, and a missing,
//! corrupt, symlinked, oversized or foreign state file fails
//! closed instead of resetting replay protection.
//!
//! Honest limits of the replay state: it stops replay across
//! restarts and detects corruption/tampering by anyone who does
//! not know the TOTP secret, but an attacker who can snapshot
//! and roll back the whole state file (or the whole disk) can
//! restore an older counter — there is no hardware monotonic
//! counter behind it — and deleting the file denies service
//! (by design) until re-enrollment. A stale `.lock` directory
//! left by a crashed verifier also denies service until an
//! operator confirms no verifier is running and removes it
//! (recursively: it holds an owner-token file, see
//! `ReplayLock`).

use foundation::crypto::{hmac_sha1, hmac_sha256, sha256, sha512};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    pub fn label(self) -> &'static str {
        match self {
            TotpAlgorithm::Sha1 => "SHA-1",
            TotpAlgorithm::Sha256 => "SHA-256",
            TotpAlgorithm::Sha512 => "SHA-512",
        }
    }
    /// Name used in `otpauth://` URIs.
    pub fn otpauth_name(self) -> &'static str {
        match self {
            TotpAlgorithm::Sha1 => "SHA1",
            TotpAlgorithm::Sha256 => "SHA256",
            TotpAlgorithm::Sha512 => "SHA512",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TotpError {
    InvalidSecret(String),
    InvalidUri(String),
    UnsupportedAlgorithm(String),
    Validation(String),
    /// Replay-state file missing/corrupt/foreign/unwritable.
    /// Verification fails closed on this; it is never treated
    /// as "no code accepted yet".
    ReplayState(String),
    /// The code matched and was consumed (the in-memory replay
    /// guard advanced), but persisting that acceptance failed,
    /// so acceptance is withheld. Distinct from
    /// [`TotpError::ReplayState`], which is raised before any
    /// guess is evaluated: callers must not refund a throttle
    /// reservation for this outcome, or an attacker who can
    /// break persistence after a correct guess would also erase
    /// the attempt accounting. The code must not be retried as
    /// if unconsumed; a fresh code is needed.
    AcceptedNotPersisted(String),
}

impl std::fmt::Display for TotpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TotpError::InvalidSecret(m) => write!(f, "invalid TOTP secret: {m}"),
            TotpError::InvalidUri(m) => write!(f, "invalid otpauth URI: {m}"),
            TotpError::UnsupportedAlgorithm(m) => write!(f, "unsupported TOTP algorithm: {m}"),
            TotpError::Validation(m) => write!(f, "invalid TOTP parameters: {m}"),
            TotpError::ReplayState(m) => write!(f, "TOTP replay state: {m}"),
            TotpError::AcceptedNotPersisted(m) => write!(
                f,
                "TOTP code was consumed but its acceptance could not be persisted, so it is not accepted: {m}"
            ),
        }
    }
}
impl std::error::Error for TotpError {}

pub type TotpResult<T> = Result<T, TotpError>;

/// Volatile wipe of a byte buffer's live bytes.
fn wipe_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: uniquely borrowed byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Wipe a byte vector including spare capacity (which can hold
/// bytes from before a shrink/reallocation), then clear it.
fn wipe_vec(bytes: &mut Vec<u8>) {
    wipe_bytes(bytes);
    for slot in bytes.spare_capacity_mut() {
        // SAFETY: valid, uniquely borrowed memory.
        unsafe { std::ptr::write_volatile(slot.as_mut_ptr(), 0) };
    }
    bytes.clear();
}

/// Wipe a string including spare capacity, then clear it.
fn wipe_string(text: &mut String) {
    // SAFETY: overwriting in place; cleared immediately after
    // and never read as UTF-8 again.
    unsafe { wipe_bytes(text.as_bytes_mut()) };
    text.clear();
    let mut v = std::mem::take(text).into_bytes();
    wipe_vec(&mut v);
}

/// HMAC-SHA-512 (RFC 2104) over the audited SHA-512. Block size
/// for SHA-512 is 128 bytes. Verified against RFC 4231 below.
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    const BLOCK: usize = 128;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        key_block[..64].copy_from_slice(&sha512(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(BLOCK + data.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let mut inner_hash = sha512(&inner);
    let mut outer = Vec::with_capacity(BLOCK + 64);
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    let result = sha512(&outer);
    // Key-derived pads and the inner hash must not linger in
    // freed heap (spare capacity is exact by construction).
    wipe_bytes(&mut key_block);
    wipe_bytes(&mut inner);
    wipe_bytes(&mut outer);
    wipe_bytes(&mut inner_hash);
    result
}

pub const MAX_SECRET_LEN: usize = 256;
/// Largest drift window (steps each side) verification will
/// honor, however large a window the caller asks for. Two
/// steps already tolerates a badly skewed clock; the old cap
/// of 10 accepted 21 distinct codes at once at a 30s period
/// (a code stayed valid ~10 minutes and each guess had 21
/// chances), which is a guessing oracle, not drift tolerance.
/// Production verification asks for 1.
pub const MAX_VERIFY_WINDOW: u64 = 2;
pub const MAX_URI_LEN: usize = 4096;
/// Longest period accepted for a *new* enrollment
/// ([`TotpAccount::new`] and therefore otpauth parsing): a
/// longer period makes one code valid for many minutes,
/// widening the guessing/replay window for no usability gain
/// (30s is the norm, 60s the common variant).
pub const MAX_ENROLL_PERIOD_SECS: u64 = 120;
/// Longest period an already-stored/enrolled entry may carry
/// and still verify. Entries enrolled before the enrollment
/// cap above (up to the old 3600s limit) must not be locked
/// out by it; only the crate-private stored-entry constructor
/// and the verify/generate paths use this bound, never a new
/// enrollment.
pub(crate) const MAX_STORED_PERIOD_SECS: u64 = 3600;

/// Predictable-secret shape refused at enrollment: fewer
/// than five distinct bytes, a short-period repetition, or a
/// constant-step arithmetic progression (sequential bytes
/// have plenty of distinct values and no short period, but
/// no entropy either).
pub(crate) fn degenerate_secret(secret: &[u8]) -> bool {
    let mut distinct = [false; 256];
    for b in secret {
        distinct[*b as usize] = true;
    }
    let distinct_count = distinct.iter().filter(|d| **d).count();
    let periodic = (1..=8usize)
        .any(|p| secret.len() > p && secret.iter().enumerate().all(|(i, b)| *b == secret[i % p]));
    let arithmetic = secret.len() >= 10
        && secret.windows(2).all(|w| {
            i16::from(w[1]) - i16::from(w[0]) == i16::from(secret[1]) - i16::from(secret[0])
        })
        && secret[1] != secret[0];
    distinct_count < 5 || periodic || arithmetic
}

fn validate_digits(digits: u32) -> TotpResult<()> {
    if !(6..=8).contains(&digits) {
        return Err(TotpError::Validation(format!(
            "digits must be 6..=8, got {digits}"
        )));
    }
    Ok(())
}

/// HOTP (RFC 4226): HMAC over the 8-byte big-endian counter,
/// dynamic truncation, reduced modulo 10^digits. Raw
/// primitive: the 80-bit floor is enforced, but degenerate
/// (predictable) secrets are only refused at enrollment
/// ([`TotpAccount::new`]), not here.
pub fn hotp(
    secret: &[u8],
    counter: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> TotpResult<String> {
    validate_digits(digits)?;
    // Same 80-bit floor as enrollment: a public primitive that
    // happily codes from a 1-byte secret invites callers to
    // build a verifier on a guessable key.
    if !(10..=MAX_SECRET_LEN).contains(&secret.len()) {
        return Err(TotpError::InvalidSecret(
            "secret must be 80..=2048 bits".into(),
        ));
    }
    let counter_bytes = counter.to_be_bytes();
    // Dynamic truncation needs the last nibble + 4 bytes; both
    // digests are >= 32 bytes, so index math is identical.
    // The MAC is secret-derived; wipe it after truncation
    // instead of leaving it in a dead stack slot.
    let truncated: u32 = match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = hmac_sha1(secret, &counter_bytes);
            let value = truncate(&mac);
            wipe_bytes(&mut mac);
            value
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = hmac_sha256(secret, &counter_bytes);
            let value = truncate(&mac);
            wipe_bytes(&mut mac);
            value
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = hmac_sha512(secret, &counter_bytes);
            let value = truncate(&mac);
            wipe_bytes(&mut mac);
            value
        }
    };
    let modulus = 10u32.pow(digits);
    Ok(format!(
        "{:0width$}",
        truncated % modulus,
        width = digits as usize
    ))
}

fn truncate(mac: &[u8]) -> u32 {
    let offset = (mac[mac.len() - 1] & 0x0f) as usize;
    ((mac[offset] as u32 & 0x7f) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32)
}

/// Counter for a Unix time and period (RFC 6238 §4.2, T0 = 0).
/// A zero period is treated as 1s so this pure helper cannot
/// divide by zero; every validating entry point
/// ([`totp_at`], enrollment, verify) rejects a zero period
/// outright instead of relying on this fallback.
pub fn counter_at(unix_secs: u64, period_secs: u64) -> u64 {
    unix_secs / period_secs.max(1)
}

/// TOTP code for a Unix time.
pub fn totp_at(
    secret: &[u8],
    unix_secs: u64,
    period_secs: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> TotpResult<String> {
    // Generation keeps the stored-entry bound so a legacy
    // long-period entry can still produce/verify its code;
    // enrolling such a period is refused in `TotpAccount::new`.
    if period_secs == 0 || period_secs > MAX_STORED_PERIOD_SECS {
        return Err(TotpError::Validation(format!(
            "period must be 1..={MAX_STORED_PERIOD_SECS} seconds, got {period_secs}"
        )));
    }
    hotp(
        secret,
        counter_at(unix_secs, period_secs),
        digits,
        algorithm,
    )
}

/// Seconds until the current code rolls over (for UI
/// countdowns). Zero period: same defensive 1s fallback as
/// [`counter_at`]; validating entry points reject it.
pub fn seconds_remaining(unix_secs: u64, period_secs: u64) -> u64 {
    let period = period_secs.max(1);
    period - (unix_secs % period)
}

// ------------------------------------------------------------ base32 (RFC 4648)

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    // Exact capacity up front: growing by reallocation would
    // copy the encoded secret through freed, unwiped buffers.
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let mut n = u64::from_be_bytes([0, 0, 0, buf[0], buf[1], buf[2], buf[3], buf[4]]);
        wipe_bytes(&mut buf);
        let chars = match chunk.len() {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 8,
        };
        for i in 0..8 {
            if i < chars {
                let idx = ((n >> (35 - 5 * i)) & 0x1f) as usize;
                out.push(BASE32_ALPHABET[idx] as char);
            } else {
                out.push('=');
            }
        }
        // SAFETY: uniquely borrowed local holding secret bits.
        unsafe { std::ptr::write_volatile(&mut n, 0) };
    }
    out
}

/// Decode base32, accepting lowercase, embedded spaces/hyphens and
/// missing padding (the shapes services actually print). Invalid
/// characters and impossible lengths are errors, never guesses.
pub fn base32_decode(text: &str) -> TotpResult<Vec<u8>> {
    if text.len() > 1024 {
        return Err(TotpError::InvalidSecret("base32 secret too long".into()));
    }
    // Padding only as a canonical suffix: '=' in the middle (or
    // an all-padding string) must not silently decode.
    let trimmed = text.trim();
    let body = trimmed.trim_end_matches('=');
    if body.contains('=') {
        return Err(TotpError::InvalidSecret(
            "base32 padding is not canonical".into(),
        ));
    }
    // Separators only between groups: a leading, trailing or
    // doubled space/hyphen/tab (or one immediately before the
    // padding) is a respelling no service prints, and
    // accepting it multiplies the spellings of one secret
    // that string comparisons elsewhere must recognize.
    {
        let bytes = body.as_bytes();
        let is_sep = |b: u8| matches!(b, b' ' | b'-' | b'\t');
        if bytes.first().is_some_and(|b| is_sep(*b))
            || bytes.last().is_some_and(|b| is_sep(*b))
            || bytes.windows(2).any(|w| is_sep(w[0]) && is_sep(w[1]))
        {
            return Err(TotpError::InvalidSecret(
                "base32 separators are not canonical".into(),
            ));
        }
    }
    // Padding, when present, must be exactly the canonical
    // count for the body length (mod 8: 2->6, 4->4, 5->3, 7->1,
    // 0->0); "MY=" is not an encoding of anything. Spaces and
    // hyphens in the body do not count toward its length.
    let pad_len = trimmed.len() - body.len();
    if pad_len > 0 {
        let body_len = body
            .bytes()
            .filter(|b| !matches!(b, b' ' | b'-' | b'\t'))
            .count();
        let expected = match body_len % 8 {
            0 => 0,
            2 => 6,
            4 => 4,
            5 => 3,
            7 => 1,
            _ => usize::MAX,
        };
        if pad_len != expected {
            return Err(TotpError::InvalidSecret(
                "base32 padding is not canonical".into(),
            ));
        }
    }
    // `cleaned`/`canonical` are copies of the printed secret
    // and `out` is the decoded secret: every exit below wipes
    // the intermediates (including spare capacity), and error
    // exits wipe the partial `out` too.
    let mut cleaned: Vec<u8> = Vec::with_capacity(body.len());
    cleaned.extend(
        body.bytes()
            .filter(|b| !matches!(b, b' ' | b'-' | b'\t'))
            .map(|b| b.to_ascii_uppercase()),
    );
    if cleaned.is_empty() {
        wipe_vec(&mut cleaned);
        // Empty input decodes to empty (callers enforce minimum
        // secret length); all-padding input is malformed.
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        return Err(TotpError::InvalidSecret("base32 secret is empty".into()));
    }
    // Valid unpadded lengths mod 8: 0, 2, 4, 5, 7.
    match cleaned.len() % 8 {
        0 | 2 | 4 | 5 | 7 => {}
        other => {
            wipe_vec(&mut cleaned);
            return Err(TotpError::InvalidSecret(format!(
                "base32 length mod 8 = {other} is impossible"
            )));
        }
    }
    let mut out = Vec::with_capacity(cleaned.len() * 5 / 8);
    for chunk in cleaned.chunks(8) {
        let mut acc: u64 = 0;
        for &c in chunk {
            let value = match c {
                b'A'..=b'Z' => c - b'A',
                b'2'..=b'7' => c - b'2' + 26,
                _ => {
                    // SAFETY: uniquely borrowed local.
                    unsafe { std::ptr::write_volatile(&mut acc, 0) };
                    wipe_vec(&mut cleaned);
                    wipe_vec(&mut out);
                    return Err(TotpError::InvalidSecret("character is not base32".into()));
                }
            };
            acc = (acc << 5) | value as u64;
        }
        let bits = chunk.len() * 5;
        let bytes = bits / 8;
        // Left-align the meaningful bits, then take whole bytes.
        acc <<= 40 - bits;
        for i in 0..bytes {
            out.push((acc >> (32 - 8 * i)) as u8);
        }
        // SAFETY: uniquely borrowed local holding secret bits.
        unsafe { std::ptr::write_volatile(&mut acc, 0) };
    }
    // Re-encoding must reproduce the input (modulo case/spacing):
    // catches non-canonical trailing bits that would let two
    // printed secrets decode to the same bytes.
    let mut canonical_text = base32_encode(&out);
    let mut canonical: Vec<u8> = Vec::with_capacity(canonical_text.len());
    canonical.extend(canonical_text.bytes().filter(|b| *b != b'='));
    wipe_string(&mut canonical_text);
    let canonical_ok = canonical == cleaned;
    wipe_vec(&mut canonical);
    wipe_vec(&mut cleaned);
    if !canonical_ok {
        wipe_vec(&mut out);
        return Err(TotpError::InvalidSecret(
            "base32 encoding is not canonical".into(),
        ));
    }
    Ok(out)
}

// ------------------------------------------------------------ otpauth URI

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn percent_decode(text: &str) -> TotpResult<String> {
    percent_decode_plus(text, true)
}

fn percent_decode_plus(text: &str, plus_is_space: bool) -> TotpResult<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(TotpError::InvalidUri("truncated % escape".into()));
                }
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| TotpError::InvalidUri("bad % escape".into()))?;
                // from_str_radix accepts a leading '+': "%+1"
                // is not a percent escape and must not decode
                // to a control byte another parser rejects.
                if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(TotpError::InvalidUri("bad % escape".into()));
                }
                let value = u8::from_str_radix(hex, 16)
                    .map_err(|_| TotpError::InvalidUri("bad % escape".into()))?;
                out.push(value);
                i += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    // The decoded bytes can be a secret parameter value; do
    // not drop them unwiped on the UTF-8 error path.
    String::from_utf8(out).map_err(|e| {
        let mut bytes = e.into_bytes();
        wipe_vec(&mut bytes);
        TotpError::InvalidUri("not valid UTF-8".into())
    })
}

fn parse_canonical_u64(value: &str) -> Option<u64> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

/// One enrolled TOTP account. The secret is wiped on drop
/// (best-effort, same caveat as the vault) and never debugged.
/// There is deliberately no `Clone`: cloning would duplicate
/// the secret. The public fields are the enrolled identity
/// and parameters — mutating them after enrollment changes
/// the replay/throttle binding (persisted state then fails
/// closed as foreign) and can make [`Self::to_otpauth_uri`]
/// emit a URI enrollment would refuse; treat them as
/// read-only and re-enroll to change them.
pub struct TotpAccount {
    pub issuer: String,
    pub account: String,
    secret: Vec<u8>,
    pub algorithm: TotpAlgorithm,
    pub digits: u32,
    pub period_secs: u64,
    /// Highest counter ever accepted; replay guard.
    last_accepted_counter: Option<u64>,
}

impl std::fmt::Debug for TotpAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpAccount")
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("secret", &"<redacted>")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period_secs", &self.period_secs)
            .finish()
    }
}

impl Drop for TotpAccount {
    fn drop(&mut self) {
        for b in self.secret.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        for slot in self.secret.spare_capacity_mut() {
            unsafe { std::ptr::write_volatile(slot.as_mut_ptr(), 0) };
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// Code matched this counter (recorded for replay protection).
    Accepted {
        counter: u64,
    },
    /// Code matched an already-accepted counter: replay attempt.
    Replay {
        counter: u64,
    },
    Rejected,
}

/// Persist an acceptance that has already consumed the code.
/// Any failure here is [`TotpError::AcceptedNotPersisted`],
/// never the pre-evaluation [`TotpError::ReplayState`]: the
/// distinction is what lets callers refuse to refund throttle
/// accounting for a consumed code.
fn persist_acceptance(path: &std::path::Path, state: &[u8]) -> TotpResult<()> {
    crate::write_atomic_private(path, state).map_err(TotpError::AcceptedNotPersisted)
}

/// Persist a previously accepted counter *before* evaluating
/// a new guess (memory-ahead merge). Failure here is a
/// pre-evaluation [`TotpError::ReplayState`], not
/// [`TotpError::AcceptedNotPersisted`]: the current code was
/// not consumed, so callers may refund its throttle
/// reservation — no guess was evaluated, so refunding opens
/// no guessing oracle.
fn persist_before_evaluation(path: &std::path::Path, state: &[u8]) -> TotpResult<()> {
    crate::write_atomic_private(path, state).map_err(|e| {
        TotpError::ReplayState(format!(
            "previously accepted counter could not be persisted; refusing to evaluate a new code: {e}"
        ))
    })
}

/// Drift window actually honored: at most
/// [`MAX_VERIFY_WINDOW`] steps and at most 120s of drift
/// each side, whatever the caller asked for. A legacy stored
/// period over 120s therefore gets a zero window — drift
/// tolerance never extends a long-lived code further. One
/// helper for both verify paths so they cannot diverge.
fn clamped_window(window: u64, period_secs: u64) -> u64 {
    window.min(MAX_VERIFY_WINDOW).min(120 / period_secs.max(1))
}

impl TotpAccount {
    /// Enroll a new account. Periods over
    /// [`MAX_ENROLL_PERIOD_SECS`] are refused: an hour-long
    /// code is a long-lived credential, not a one-time code.
    pub fn new(
        issuer: &str,
        account: &str,
        secret: Vec<u8>,
        algorithm: TotpAlgorithm,
        digits: u32,
        period_secs: u64,
    ) -> TotpResult<Self> {
        Self::with_period_cap(
            issuer,
            account,
            secret,
            algorithm,
            digits,
            period_secs,
            MAX_ENROLL_PERIOD_SECS,
        )
    }

    /// Load an already-stored entry for verification. This is
    /// the *only* constructor that accepts a legacy period up
    /// to [`MAX_STORED_PERIOD_SECS`], so entries enrolled
    /// before the enrollment cap still verify; it must never
    /// be used to enroll a new account (enrollment entry
    /// points re-check the cap explicitly).
    pub(crate) fn from_stored(
        issuer: &str,
        account: &str,
        secret: Vec<u8>,
        algorithm: TotpAlgorithm,
        digits: u32,
        period_secs: u64,
    ) -> TotpResult<Self> {
        Self::with_period_cap(
            issuer,
            account,
            secret,
            algorithm,
            digits,
            period_secs,
            MAX_STORED_PERIOD_SECS,
        )
    }

    fn with_period_cap(
        issuer: &str,
        account: &str,
        mut secret: Vec<u8>,
        algorithm: TotpAlgorithm,
        digits: u32,
        period_secs: u64,
        max_period_secs: u64,
    ) -> TotpResult<Self> {
        // Every refusal below must wipe the caller's secret
        // copy instead of dropping it into freed heap.
        macro_rules! refuse {
            ($err:expr) => {{
                wipe_vec(&mut secret);
                return Err($err);
            }};
        }
        if let Err(e) = validate_digits(digits) {
            refuse!(e);
        }
        for (what, value) in [("issuer", issuer), ("account", account)] {
            if value.len() > 256
                || value
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format_char(c))
            {
                refuse!(TotpError::Validation(format!(
                    "{what} is oversized or contains control/format characters"
                )));
            }
        }
        if account.trim().is_empty() {
            refuse!(TotpError::Validation("account must not be empty".into()));
        }
        // Issuer/account are binding identity for replay and
        // throttle state. Whitespace padding must not mint a
        // second spelling of one identity, nor be silently
        // trimmed into it later: refuse it at enrollment.
        if issuer.trim() != issuer || account.trim() != account {
            refuse!(TotpError::Validation(
                "issuer/account must not have leading or trailing whitespace".into(),
            ));
        }
        if secret.len() < 10 || secret.len() > MAX_SECRET_LEN {
            refuse!(TotpError::InvalidSecret(
                "secret must be 80..=2048 bits; refusing weak/oversized enrollment".into(),
            ));
        }
        if period_secs == 0 || period_secs > max_period_secs {
            refuse!(TotpError::Validation(format!(
                "period must be 1..={max_period_secs} seconds"
            )));
        }
        // Enrollment-only gates (stored legacy entries still
        // verify): a sub-15s period rotates codes faster than
        // a human can type them while the drift window accepts
        // three counters, and a degenerate secret (all-same,
        // few distinct bytes, short-period repetition) is
        // guessable regardless of its length.
        if max_period_secs == MAX_ENROLL_PERIOD_SECS {
            if period_secs < 15 {
                refuse!(TotpError::Validation(
                    "enrollment period must be at least 15 seconds".into(),
                ));
            }
            if degenerate_secret(&secret) {
                refuse!(TotpError::InvalidSecret(
                    "secret is degenerate (too few distinct bytes or a repeated pattern); refusing predictable enrollment".into(),
                ));
            }
        }
        Ok(Self {
            issuer: issuer.to_string(),
            account: account.to_string(),
            secret,
            algorithm,
            digits,
            period_secs,
            last_accepted_counter: None,
        })
    }

    /// Enrollment gates for an account built through the
    /// stored-entry constructor: production enrollment must
    /// refuse a tiny period or degenerate secret exactly as
    /// [`TotpAccount::new`] does, or a crafted/imported vault
    /// entry enrolls a publicly computable code. Stored
    /// legacy entries still verify; only *new* enrollment
    /// calls this.
    pub(crate) fn validate_enrollment(&self) -> TotpResult<()> {
        validate_digits(self.digits)?;
        if self.period_secs > MAX_ENROLL_PERIOD_SECS {
            return Err(TotpError::Validation(format!(
                "TOTP period {}s exceeds the {MAX_ENROLL_PERIOD_SECS}s enrollment cap; refusing to enroll",
                self.period_secs
            )));
        }
        if self.period_secs < 15 {
            return Err(TotpError::Validation(
                "enrollment period must be at least 15 seconds".into(),
            ));
        }
        if !(10..=MAX_SECRET_LEN).contains(&self.secret.len()) || degenerate_secret(&self.secret) {
            return Err(TotpError::InvalidSecret(
                "secret is degenerate (too few distinct bytes or a repeated pattern); refusing predictable enrollment".into(),
            ));
        }
        Ok(())
    }

    /// Parse an `otpauth://totp/...` URI (the QR-code payload
    /// shape). `algorithm=SHA1` (the otpauth default) is supported
    /// via HMAC-SHA-1; see the module docs. Parsing is a new
    /// enrollment, so a period over [`MAX_ENROLL_PERIOD_SECS`]
    /// is refused here even though a stored legacy entry with
    /// such a period still verifies.
    pub fn from_otpauth_uri(uri: &str) -> TotpResult<Self> {
        if uri.len() > MAX_URI_LEN || uri.contains('#') {
            return Err(TotpError::InvalidUri(
                "URI is oversized or carries a fragment".into(),
            ));
        }
        let rest = uri
            .strip_prefix("otpauth://totp/")
            .ok_or_else(|| TotpError::InvalidUri("must start with otpauth://totp/".into()))?;
        let (label, query) = match rest.split_once('?') {
            Some((label, query)) => (label, query),
            None => (rest, ""),
        };
        // Label is a path segment: '+' is a literal plus there,
        // not a space (that rule is for query values only).
        // Split issuer/account on the RAW ':' before decoding:
        // an encoded %3A is part of a name, not a separator an
        // attacker can use to forge the displayed issuer.
        if label.starts_with(':') {
            return Err(TotpError::InvalidUri("label issuer is empty".into()));
        }
        // A label issuer that is only whitespace decodes to an
        // empty issuer below; that is the same empty-issuer
        // forgery with padding, so refuse it here too (the
        // decoded check after parsing covers %20 shapes).
        let (label_issuer, account) = match label.split_once(':') {
            // No trimming: padding is a second spelling of the
            // binding identity; `new` refuses it, and trimming
            // here would silently enroll the trimmed identity
            // the QR label did not show.
            Some((issuer, account)) => (
                Some(percent_decode_plus(issuer, false)?),
                percent_decode_plus(account, false)?,
            ),
            None => (None, percent_decode_plus(label, false)?),
        };
        // Wiped on every exit, including early parse errors
        // after the secret parameter was seen.
        struct SecretGuard(Option<String>);
        impl Drop for SecretGuard {
            fn drop(&mut self) {
                if let Some(secret) = &mut self.0 {
                    wipe_string(secret);
                }
            }
        }
        let mut secret_guard = SecretGuard(None);
        let mut seen_keys: Vec<String> = Vec::new();
        let mut issuer: Option<String> = None;
        // Key URI Format default is SHA1 when `algorithm` is
        // absent; defaulting to SHA256 silently enrolls a
        // different code generator than the issuer intended.
        let mut algorithm = TotpAlgorithm::Sha1;
        let mut digits = 6u32;
        let mut period_secs = 30u64;
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            // Never echo the pair: a malformed secret parameter
            // would leak the secret into logs via this error.
            let (raw_key, value) = pair
                .split_once('=')
                .ok_or_else(|| TotpError::InvalidUri("bad parameter".into()))?;
            // Decode the name before matching: "%64igits=8" is
            // the digits parameter, not an unknown parameter to
            // ignore while defaults enroll instead.
            let key = percent_decode(raw_key)?;
            if seen_keys.contains(&key) {
                return Err(TotpError::InvalidUri("duplicate otpauth parameter".into()));
            }
            // Case variants of known keys must not be silently
            // ignored while defaults enroll instead.
            if [
                "secret",
                "issuer",
                "algorithm",
                "digits",
                "period",
                "counter",
            ]
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&key) && *k != key)
            {
                return Err(TotpError::InvalidUri(
                    "otpauth parameter name has wrong case".into(),
                ));
            }
            seen_keys.push(key.clone());
            let value = percent_decode(value)?;
            match key.as_str() {
                "secret" => secret_guard.0 = Some(value),
                "issuer" => issuer = Some(value),
                "algorithm" => {
                    algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA256" => TotpAlgorithm::Sha256,
                        "SHA512" => TotpAlgorithm::Sha512,
                        "SHA1" => TotpAlgorithm::Sha1,
                        _ => {
                            return Err(TotpError::UnsupportedAlgorithm(
                                "not SHA1/SHA256/SHA512".into(),
                            ))
                        }
                    }
                }
                "digits" => {
                    digits = parse_canonical_u64(&value)
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| TotpError::InvalidUri("digits is not a number".into()))?
                }
                "period" => {
                    period_secs = parse_canonical_u64(&value)
                        .ok_or_else(|| TotpError::InvalidUri("period is not a number".into()))?
                }
                // A `counter` parameter means this payload is
                // HOTP, not TOTP: ignoring it would enroll a
                // time-based generator the issuer never issued.
                "counter" => {
                    return Err(TotpError::InvalidUri(
                        "counter parameter indicates HOTP, not TOTP".into(),
                    ))
                }
                // Other unknown parameters (image, etc.) are
                // ignored, matching mainstream authenticator
                // behavior.
                _ => {}
            }
        }
        // Label issuer and issuer parameter must agree when both
        // are present (Key URI Format): a mismatch is how a QR
        // code shows one service while enrolling another.
        // An issuer that is present but empty/whitespace (label
        // or parameter) must not blank out or bypass the other:
        // "Bank:alice&issuer=" previously enrolled with issuer
        // "" while the QR label showed Bank.
        if label_issuer.as_deref().is_some_and(|i| i.trim().is_empty())
            || issuer.as_deref().is_some_and(|i| i.trim().is_empty())
        {
            return Err(TotpError::InvalidUri("issuer is empty".into()));
        }
        if let (Some(label_iss), Some(param_iss)) = (&label_issuer, &issuer) {
            if label_iss != param_iss {
                return Err(TotpError::InvalidUri(
                    "label issuer and issuer parameter disagree".into(),
                ));
            }
        }
        let mut secret_b32 = secret_guard
            .0
            .take()
            .ok_or_else(|| TotpError::InvalidUri("missing secret parameter".into()))?;
        let secret = base32_decode(&secret_b32);
        // Best-effort wipe of the printed-secret copy,
        // spare capacity included.
        wipe_string(&mut secret_b32);
        let secret = secret?;
        Self::new(
            issuer.as_deref().or(label_issuer.as_deref()).unwrap_or(""),
            &account,
            secret,
            algorithm,
            digits,
            period_secs,
        )
    }

    /// Serialize back to an `otpauth://` URI (for QR display /
    /// migration). Contains the secret: treat like a password.
    /// A stored legacy account whose period exceeds the
    /// enrollment cap serializes faithfully, but
    /// [`Self::from_otpauth_uri`] will refuse to re-enroll it —
    /// migration of such an entry needs a new secret/period,
    /// not a URI round-trip.
    pub fn to_otpauth_uri(&self) -> String {
        let label = if self.issuer.is_empty() {
            percent_encode(&self.account)
        } else {
            format!(
                "{}:{}",
                percent_encode(&self.issuer),
                percent_encode(&self.account)
            )
        };
        // Omit the issuer parameter entirely when there is no
        // issuer: "issuer=" is (rightly) rejected on parse as an
        // empty-issuer forgery shape, so emitting it would make
        // our own URI unparseable.
        let issuer_param = if self.issuer.is_empty() {
            String::new()
        } else {
            format!("&issuer={}", percent_encode(&self.issuer))
        };
        let mut encoded = base32_encode(&self.secret);
        let encoded_len = encoded.trim_end_matches('=').len();
        let mut uri = String::with_capacity(label.len() + encoded_len + issuer_param.len() + 64);
        uri.push_str("otpauth://totp/");
        uri.push_str(&label);
        uri.push_str("?secret=");
        uri.push_str(&encoded[..encoded_len]);
        wipe_string(&mut encoded);
        uri.push_str(&issuer_param);
        uri.push_str("&algorithm=");
        uri.push_str(self.algorithm.otpauth_name());
        uri.push_str(&format!(
            "&digits={}&period={}",
            self.digits, self.period_secs
        ));
        uri
    }

    /// Base32 secret for vault storage. Sensitive: store only
    /// inside the encrypted vault.
    pub fn secret_base32(&self) -> String {
        base32_encode(&self.secret)
    }

    pub fn code_at(&self, unix_secs: u64) -> TotpResult<String> {
        totp_at(
            &self.secret,
            unix_secs,
            self.period_secs,
            self.digits,
            self.algorithm,
        )
    }

    /// Verify a user-entered code with ±`window` steps of clock
    /// drift tolerance. Constant-time comparison; a counter that
    /// was already accepted yields [`VerifyOutcome::Replay`] and
    /// is never accepted twice **by this in-memory account**.
    /// Across restarts this guard resets — verifiers must use
    /// [`Self::verify_persistent`] (or persist
    /// [`Self::last_accepted_counter`] themselves).
    pub fn verify(&mut self, code: &str, unix_secs: u64, window: u64) -> VerifyOutcome {
        if code.len() > 64 {
            return VerifyOutcome::Rejected;
        }
        if validate_digits(self.digits).is_err()
            || self.period_secs == 0
            || self.period_secs > MAX_STORED_PERIOD_SECS
            || !(10..=MAX_SECRET_LEN).contains(&self.secret.len())
        {
            return VerifyOutcome::Rejected;
        }
        // An unbounded window is a CPU denial of service and a
        // guessing oracle; clamp counters and total drift
        // (see `clamped_window`).
        let window = clamped_window(window, self.period_secs);
        // `cleaned` and each `expected` are live codes: reserve
        // once (no realloc copies) and wipe both, spare
        // capacity included, on every exit.
        let mut cleaned = String::with_capacity(code.len());
        cleaned.extend(code.chars().filter(|c| !c.is_whitespace()));
        if cleaned.len() != self.digits as usize || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
            wipe_string(&mut cleaned);
            return VerifyOutcome::Rejected;
        }
        let current = counter_at(unix_secs, self.period_secs);
        let start = current.saturating_sub(window);
        let end = current.saturating_add(window);
        // Earliest match wins, and the earliest *unmatched*
        // counter is what acceptance records: on a code
        // collision across the window, recording the highest
        // match would burn the next period's code and accept
        // a replayed string as the future code.
        let mut matched: Option<u64> = None;
        let mut matched_fresh: Option<u64> = None;
        for counter in start..=end {
            if let Ok(mut expected) = hotp(&self.secret, counter, self.digits, self.algorithm) {
                if constant_time_eq(expected.as_bytes(), cleaned.as_bytes()) {
                    if matched.is_none() {
                        matched = Some(counter);
                    }
                    if matched_fresh.is_none()
                        && self.last_accepted_counter.is_none_or(|last| counter > last)
                    {
                        matched_fresh = Some(counter);
                    }
                }
                wipe_string(&mut expected);
            }
        }
        wipe_string(&mut cleaned);
        match (matched, matched_fresh) {
            (_, Some(counter)) => {
                self.last_accepted_counter = Some(counter);
                VerifyOutcome::Accepted { counter }
            }
            (Some(counter), None) => VerifyOutcome::Replay { counter },
            (None, None) => VerifyOutcome::Rejected,
        }
    }

    /// Highest counter accepted so far, if any. Persist this
    /// (or use [`Self::verify_persistent`]) or replay protection
    /// resets on restart.
    pub fn last_accepted_counter(&self) -> Option<u64> {
        self.last_accepted_counter
    }

    /// Restore a previously persisted accepted counter. The
    /// guard only ever moves forward: restoring a lower counter
    /// (or `None` over a known counter) is refused, so a stale
    /// backup cannot silently re-enable replay.
    pub fn restore_last_accepted_counter(&mut self, counter: Option<u64>) -> TotpResult<()> {
        match (self.last_accepted_counter, counter) {
            (Some(current), Some(restored)) if restored < current => Err(TotpError::ReplayState(
                "refusing to move the replay guard backwards".into(),
            )),
            (Some(_), None) => Err(TotpError::ReplayState(
                "refusing to clear the replay guard".into(),
            )),
            (_, restored) => {
                if restored.is_some() {
                    self.last_accepted_counter = restored;
                }
                Ok(())
            }
        }
    }

    /// Create the replay-state file for this account at
    /// enrollment time. Refuses to overwrite anything already
    /// at `path` (file, symlink, FIFO, …): re-initializing over
    /// existing state would reset replay protection. The file
    /// records the current guard (usually "none accepted") and
    /// is MAC-bound to this account + secret; it contains
    /// neither the secret nor any code. If the final parent
    /// sync fails, the state file is already in place and only
    /// its crash-durability is unconfirmed: the error says so
    /// via the sync failure, a retry of initialization will
    /// refuse the existing file, and verification can proceed
    /// against it.
    pub fn initialize_replay_state(&self, path: &std::path::Path) -> TotpResult<()> {
        let _lock = ReplayLock::acquire(path)?;
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                return Err(TotpError::ReplayState(
                    "replay state already exists; refusing to reset it".into(),
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(TotpError::ReplayState(format!("cannot stat state: {e}"))),
        }
        // Stage beside the target, then hard-link into place:
        // link(2) fails if the destination appeared meanwhile,
        // so initialization can never replace existing state
        // (rename would). The staged temp is private (0600).
        let tmp = crate::stage_private_temp(path, &self.encode_replay_state())
            .map_err(TotpError::ReplayState)?;
        let linked = std::fs::hard_link(&tmp, path);
        if linked.is_ok() {
            if let Err(e) = std::fs::remove_file(&tmp) {
                // State file would keep nlink=2 and later reads
                // refuse it: roll the link back and say so,
                // rather than report a half-enrollment as done.
                let _ = std::fs::remove_file(path);
                return Err(TotpError::ReplayState(format!(
                    "cannot remove staged replay-state temp ({e}); enrollment rolled back"
                )));
            }
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
        linked.map_err(|e| TotpError::ReplayState(format!("cannot create replay state: {e}")))?;
        crate::sync_parent_dir(path).map_err(TotpError::ReplayState)
    }

    /// Verify a code with replay protection that survives
    /// restarts. `path` must be the state file created by
    /// [`Self::initialize_replay_state`] at enrollment.
    ///
    /// Fail-closed contract: a missing, corrupt, tampered,
    /// symlinked/FIFO, oversized, group/other-writable or
    /// foreign-account state file is an `Err`, never a reset.
    /// On acceptance the new counter is persisted atomically
    /// *before* `Accepted` is returned; if persisting fails,
    /// the result is [`TotpError::AcceptedNotPersisted`] (the
    /// in-memory guard still advances, so this process will
    /// not accept the code twice, and the error states the
    /// code was consumed but is not accepted). Errors before
    /// a guess is evaluated are [`TotpError::ReplayState`].
    /// Concurrent verifiers serialize on a lock directory; a
    /// verifier that cannot get the lock fails closed.
    pub fn verify_persistent(
        &mut self,
        path: &std::path::Path,
        code: &str,
        unix_secs: u64,
        window: u64,
    ) -> TotpResult<VerifyOutcome> {
        let _lock = ReplayLock::acquire(path)?;
        let bytes = crate::read_bounded(path, MAX_REPLAY_STATE_LEN as u64)
            .map_err(TotpError::ReplayState)?
            .ok_or_else(|| {
                TotpError::ReplayState(
                    "replay state is missing; refusing to verify without it \
                     (initialize it at enrollment, or re-enroll)"
                        .into(),
                )
            })?;
        let persisted = self.decode_replay_state(&bytes)?;
        // A persisted counter far ahead of the current step
        // (clock jumped forward, then corrected) would report
        // every real code as Replay for the jump duration.
        // That is corrupt/future state, not a replay: fail
        // closed with a distinct error so the operator
        // re-enrolls instead of waiting out years.
        let current = counter_at(unix_secs, self.period_secs);
        // Bound in time, not steps, with the clamped window:
        // 10_000 steps at a legacy 3600s period is ~416 days
        // of Replay, and a raw window=u64::MAX disabled the
        // check entirely. Allowance: ~3.5 days past now.
        let clamped_window = clamped_window(window, self.period_secs);
        let future_steps = (300_000 / self.period_secs.max(1)).max(clamped_window + 1);
        if persisted.is_some_and(|last| last > current.saturating_add(future_steps)) {
            return Err(TotpError::ReplayState(
                "replay state is dated far in the future (clock rollback?); refusing to verify — re-enroll the entry".into(),
            ));
        }
        // Merge by maximum, never rewind: another process may
        // have accepted later than memory knows, and memory
        // may be ahead of disk (in-memory verify, or an
        // AcceptedNotPersisted). Memory-ahead merges and is
        // persisted before another guess is evaluated, so
        // the account stays usable and replay stays refused.
        match (self.last_accepted_counter, persisted) {
            (Some(memory), Some(disk)) if memory > disk => {
                persist_before_evaluation(path, &self.encode_replay_state())?;
            }
            (Some(_), None) => {
                persist_before_evaluation(path, &self.encode_replay_state())?;
            }
            _ => self.restore_last_accepted_counter(persisted)?,
        }
        let outcome = self.verify(code, unix_secs, window);
        if let VerifyOutcome::Accepted { .. } = outcome {
            persist_acceptance(path, &self.encode_replay_state())?;
        }
        Ok(outcome)
    }

    /// Binding digest over the public account parameters (not
    /// the secret): a state file copied from another account,
    /// or left over after digits/period/algorithm changed, does
    /// not validate for this account. Crate-visible so the
    /// production verifier (`crate::totp_verify`) can bind its
    /// throttle state to the same account identity.
    pub(crate) fn binding_digest(&self) -> [u8; 32] {
        self.replay_binding()
    }

    /// HMAC-SHA-256 keyed by the TOTP secret over
    /// `domain || body`, for MAC-binding sibling verifier state
    /// (throttling) without exposing the secret itself. The
    /// domain must be a distinct constant per state-file kind
    /// so a MAC from one file can never validate another.
    pub(crate) fn state_mac(&self, domain: &[u8], body: &[u8]) -> [u8; 32] {
        let mut mac_input = Vec::with_capacity(domain.len() + body.len());
        mac_input.extend_from_slice(domain);
        mac_input.extend_from_slice(body);
        hmac_sha256(&self.secret, &mac_input)
    }

    fn replay_binding(&self) -> [u8; 32] {
        let mut material = Vec::new();
        for part in [
            self.issuer.as_bytes(),
            self.account.as_bytes(),
            self.algorithm.otpauth_name().as_bytes(),
        ] {
            material.extend_from_slice(part);
            material.push(0);
        }
        material.extend_from_slice(&self.digits.to_be_bytes());
        material.extend_from_slice(&self.period_secs.to_be_bytes());
        sha256(&material)
    }

    fn encode_replay_state(&self) -> Vec<u8> {
        let counter = match self.last_accepted_counter {
            Some(c) => c.to_string(),
            None => "none".to_string(),
        };
        let body = format!(
            "CRABBY-TOTP-REPLAY-v1\nbinding={}\nlast-accepted={counter}\n",
            hex_encode(&self.replay_binding())
        );
        // Keyed by the TOTP secret: a local writer who does not
        // know the secret cannot forge a rolled-back counter,
        // and corruption is detected instead of parsed loosely.
        let mut mac_input = b"crabby-totp-replay-v1\0".to_vec();
        mac_input.extend_from_slice(body.as_bytes());
        let mut mac = hmac_sha256(&self.secret, &mac_input);
        let state = format!("{body}mac={}\n", hex_encode(&mac)).into_bytes();
        wipe_bytes(&mut mac);
        state
    }

    fn decode_replay_state(&self, bytes: &[u8]) -> TotpResult<Option<u64>> {
        let corrupt = |what: &str| {
            TotpError::ReplayState(format!(
                "replay state is corrupt or foreign ({what}); refusing to verify"
            ))
        };
        let text = std::str::from_utf8(bytes).map_err(|_| corrupt("not UTF-8"))?;
        let mut lines = text.split('\n');
        if lines.next() != Some("CRABBY-TOTP-REPLAY-v1") {
            return Err(corrupt("bad header"));
        }
        let binding_hex = lines
            .next()
            .and_then(|l| l.strip_prefix("binding="))
            .ok_or_else(|| corrupt("missing binding"))?;
        let counter_text = lines
            .next()
            .and_then(|l| l.strip_prefix("last-accepted="))
            .ok_or_else(|| corrupt("missing counter"))?;
        let mac_hex = lines
            .next()
            .and_then(|l| l.strip_prefix("mac="))
            .ok_or_else(|| corrupt("missing MAC"))?;
        // Exactly one trailing newline, nothing after it.
        if lines.next() != Some("") || lines.next().is_some() {
            return Err(corrupt("trailing data"));
        }
        let binding = hex_decode_32(binding_hex).ok_or_else(|| corrupt("bad binding"))?;
        if !constant_time_eq(&binding, &self.replay_binding()) {
            return Err(corrupt("account binding mismatch"));
        }
        let counter = if counter_text == "none" {
            None
        } else {
            // Canonical decimal only: "+1", "01", " 1" and
            // overflowing values are corruption, not counters.
            match parse_canonical_u64(counter_text) {
                Some(c) => Some(c),
                None => return Err(corrupt("bad counter")),
            }
        };
        let mut mac = hex_decode_32(mac_hex).ok_or_else(|| corrupt("bad MAC"))?;
        let body =
            format!("CRABBY-TOTP-REPLAY-v1\nbinding={binding_hex}\nlast-accepted={counter_text}\n");
        let mut mac_input = b"crabby-totp-replay-v1\0".to_vec();
        mac_input.extend_from_slice(body.as_bytes());
        let mut expected = hmac_sha256(&self.secret, &mac_input);
        let mac_ok = constant_time_eq(&mac, &expected);
        wipe_bytes(&mut mac);
        wipe_bytes(&mut expected);
        if !mac_ok {
            return Err(corrupt("MAC mismatch"));
        }
        Ok(counter)
    }
}

/// Hard cap on the replay-state file; the real file is ~200
/// bytes. Anything larger is refused before parsing.
pub const MAX_REPLAY_STATE_LEN: usize = 512;

fn hex_encode(bytes: &[u8]) -> String {
    foundation::text::hex_encode(bytes)
}

fn hex_decode_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

// ------------------------------------------------------------ lock ownership
//
// Both verifier locks (here and `crate::totp_verify`) are
// atomically created directories. A bare directory has no
// owner: if an operator removes a lock they believe is stale
// while its verifier is still running, a second verifier can
// acquire a fresh directory at the same path, and the first
// verifier's unconditional `remove_dir` on drop would then
// delete the *second* verifier's lock, reopening the race
// the lock exists to close. So acquisition writes a unique
// owner token (pid + 128 bits from the OS random source, the
// same `foundation::tls::fill_random` the vault uses) into
// an `owner` file inside the directory, and drop removes
// the directory only if that file still holds our token. A
// replaced/missing/unreadable token leaves the directory in
// place (fail closed: a stale lock an operator must clear,
// never another verifier's lock deleted under it).

pub(crate) const LOCK_OWNER_FILE: &str = "owner";

/// Claim a just-created lock directory: mint and record the
/// owner token. On failure, removes only what this call
/// created (the owner file if we created it, then the empty
/// directory); a file someone else planted in the directory
/// is left alone and keeps the lock held.
pub(crate) fn claim_lock_dir(dir: &std::path::Path) -> Result<String, String> {
    use std::io::Write;
    let mut random = [0u8; 16];
    if let Err(e) = foundation::tls::fill_random(&mut random) {
        let _ = std::fs::remove_dir(dir);
        return Err(format!("cannot mint lock owner token: {e}"));
    }
    let token = format!("{}-{}", std::process::id(), hex_encode(&random));
    wipe_bytes(&mut random);
    let owner_path = dir.join(LOCK_OWNER_FILE);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(&owner_path) {
        Ok(mut file) => match (|| -> std::io::Result<()> {
            // Exact 0600 regardless of umask, via the handle:
            // a hostile umask (0777) would otherwise create an
            // unreadable owner file and every drop would leave
            // a stale lock behind.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(token.as_bytes())
        })() {
            Ok(()) => Ok(token),
            Err(e) => {
                drop(file);
                let _ = std::fs::remove_file(&owner_path);
                let _ = std::fs::remove_dir(dir);
                Err(format!("cannot write lock owner token: {e}"))
            }
        },
        Err(e) => {
            // Not our file (or no file): remove_dir only
            // succeeds if the directory is still empty.
            let _ = std::fs::remove_dir(dir);
            Err(format!("cannot create lock owner file: {e}"))
        }
    }
}

/// Remove a lock directory on drop, but only while it is
/// still ours: the owner file must hold exactly our token.
/// Anything else (another verifier re-acquired the path, an
/// operator is mid-cleanup, the token is unreadable) leaves
/// the directory untouched.
pub(crate) fn release_lock_dir(dir: &std::path::Path, token: &str) {
    // Rename first, verify inside the renamed directory, then
    // delete: check-then-delete on the live path can land on a
    // successor's lock (operator cleared ours as stale, a new
    // verifier re-acquired, our removes delete theirs). The
    // Trash name is unpredictable per release: a predictable
    // pid+counter name lets a same-directory writer plant a
    // non-empty directory there first and wedge every release
    // into leaving a stale lock. (Not derived from the owner
    // token — the name is visible in the parent listing.)
    // A token mismatch renames back when the live path is
    // still free.
    static RELEASE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = RELEASE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut random = [0u8; 16];
    let suffix = match foundation::tls::fill_random(&mut random) {
        Ok(()) => hex_encode(&random),
        Err(_) => format!("{}-{n}", std::process::id()),
    };
    wipe_bytes(&mut random);
    let mut trash_os = dir.as_os_str().to_os_string();
    trash_os.push(format!(".release-{suffix}"));
    let trash = std::path::PathBuf::from(trash_os);
    if std::fs::rename(dir, &trash).is_err() {
        return;
    }
    if lock_owner_matches(&trash, token) {
        let _ = std::fs::remove_file(trash.join(LOCK_OWNER_FILE));
        let _ = std::fs::remove_dir(&trash);
    } else if std::fs::rename(&trash, dir).is_err() {
        // Live path was re-acquired meanwhile; leave the
        // renamed directory for the operator rather than
        // deleting a lock that is not ours.
    }
}

fn lock_owner_matches(dir: &std::path::Path, token: &str) -> bool {
    use std::io::Read;
    let owner_path = dir.join(LOCK_OWNER_FILE);
    let mut buf = Vec::new();
    // O_NONBLOCK + regular-file check: a FIFO planted as the
    // owner file must not hang Drop forever.
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o400_000 | 0o4000); // O_NOFOLLOW | O_NONBLOCK
    }
    // Other Unix (macOS/BSD values): without these a planted
    // symlink is followed and a planted FIFO hangs Drop.
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
    }
    let read = opts.open(&owner_path).and_then(|file| {
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "lock owner is not a regular file",
            ));
        }
        // Bounded: a replaced owner file must not make drop
        // read an unbounded file; one byte past our token
        // already proves it is not ours.
        file.take(token.len() as u64 + 1).read_to_end(&mut buf)
    });
    read.is_ok() && buf == token.as_bytes()
}

/// Cross-process verifier lock: an atomically created
/// `<state>.lock` directory. Two verifiers racing the same
/// code must not both read the old counter and both accept;
/// the loser waits briefly, then fails closed. A lock left by
/// a crashed verifier blocks verification (fail closed) until
/// an operator removes it — deliberately not auto-expired,
/// because expiring a live verifier's lock reopens the race.
struct ReplayLock {
    dir: std::path::PathBuf,
    token: String,
}

impl ReplayLock {
    fn acquire(state_path: &std::path::Path) -> TotpResult<Self> {
        // The state path must name a file: ".", "..", "/" or a
        // trailing-slash directory would put the `.lock`
        // directory inside that directory instead of beside a
        // state file (and create directories as a side effect
        // of a typo'd path).
        let raw = state_path.as_os_str().to_string_lossy();
        if state_path.file_name().is_none() || raw.ends_with('/') || raw.ends_with('\\') {
            return Err(TotpError::ReplayState(format!(
                "replay state path {} does not name a file; refusing",
                state_path.display()
            )));
        }
        crate::ensure_parent_dir(state_path).map_err(TotpError::ReplayState)?;
        let mut lock_os = state_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let dir = std::path::PathBuf::from(lock_os);
        for _ in 0..100 {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => {
                    // Exact 0700 regardless of umask (a hostile
                    // umask would make the just-created lock
                    // directory unusable and claim would fail).
                    // Only chmod a plain directory, never a
                    // symlink swapped in meanwhile.
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let plain_dir = std::fs::symlink_metadata(&dir)
                            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
                        if !plain_dir
                            || std::fs::set_permissions(
                                &dir,
                                std::fs::Permissions::from_mode(0o700),
                            )
                            .is_err()
                        {
                            let _ = std::fs::remove_dir(&dir);
                            return Err(TotpError::ReplayState(
                                "cannot secure replay lock directory; refusing to verify".into(),
                            ));
                        }
                    }
                    let token = claim_lock_dir(&dir).map_err(TotpError::ReplayState)?;
                    return Ok(Self { dir, token });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => {
                    return Err(TotpError::ReplayState(format!(
                        "cannot lock replay state: {e}"
                    )))
                }
            }
        }
        Err(TotpError::ReplayState(
            "replay state is locked by another verifier (or a stale lock remains); \
             refusing to verify"
                .into(),
        ))
    }
}

impl Drop for ReplayLock {
    fn drop(&mut self) {
        release_lock_dir(&self.dir, &self.token);
    }
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // No length early-exit: fold the length difference in
    // and always scan the longer input, so timing reveals
    // only the lengths (never the matching prefix).
    let mut diff: usize = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
        diff = std::hint::black_box(diff);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chief1141_percent_decode_rejects_plus_hex_escape() {
        // from_str_radix accepts a leading '+': "%+1" decoded
        // to a control byte instead of refusing the escape.
        assert!(percent_decode("%+1").is_err());
        assert!(percent_decode("%+f").is_err());
        assert!(percent_decode("a%+1b").is_err());
        assert_eq!(percent_decode("%41%7a").unwrap(), "Az");
        assert_eq!(percent_decode("%2B").unwrap(), "+");
    }

    // RFC 6238 Appendix B secrets.
    const SECRET_SHA256: &[u8] = b"12345678901234567890123456789012";
    const SECRET_SHA512: &[u8] =
        b"1234567890123456789012345678901234567890123456789012345678901234";

    #[test]
    fn rfc6238_appendix_b_vectors_sha256_and_sha512() {
        // (unix time, SHA-256 code, SHA-512 code), 8 digits,
        // period 30. Cross-checked against an independent
        // implementation during development.
        let vectors: [(u64, &str, &str); 6] = [
            (59, "46119246", "90693936"),
            (1_111_111_109, "68084774", "25091201"),
            (1_111_111_111, "67062674", "99943326"),
            (1_234_567_890, "91819424", "93441116"),
            (2_000_000_000, "90698825", "38618901"),
            (20_000_000_000, "77737706", "47863826"),
        ];
        for (time, sha256_code, sha512_code) in vectors {
            assert_eq!(
                totp_at(SECRET_SHA256, time, 30, 8, TotpAlgorithm::Sha256).unwrap(),
                sha256_code,
                "SHA-256 at {time}"
            );
            assert_eq!(
                totp_at(SECRET_SHA512, time, 30, 8, TotpAlgorithm::Sha512).unwrap(),
                sha512_code,
                "SHA-512 at {time}"
            );
        }
    }

    #[test]
    fn hmac_sha512_matches_rfc4231() {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        // Test case 1: key = 0x0b * 20, data = "Hi There".
        assert_eq!(
            hex(&hmac_sha512(&[0x0b; 20], b"Hi There")),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
        // Test case 2: key = "Jefe".
        assert_eq!(
            hex(&hmac_sha512(b"Jefe", b"what do ya want for nothing?")),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
        // Key longer than the 128-byte block is hashed first.
        let long_key = [0xaa; 200];
        assert_eq!(hmac_sha512(&long_key, b"data").len(), 64);
    }

    #[test]
    fn hotp_counter_progression_and_digit_widths() {
        // HOTP with the RFC SHA-256 secret, 6 digits, counters
        // 0..2 (independently cross-checked).
        assert_eq!(
            hotp(SECRET_SHA256, 0, 6, TotpAlgorithm::Sha256).unwrap(),
            "920136"
        );
        assert_eq!(
            hotp(SECRET_SHA256, 1, 6, TotpAlgorithm::Sha256).unwrap(),
            "119246"
        );
        assert_eq!(
            hotp(SECRET_SHA256, 2, 6, TotpAlgorithm::Sha256).unwrap(),
            "882438"
        );
        assert_eq!(
            hotp(SECRET_SHA256, 1, 7, TotpAlgorithm::Sha256)
                .unwrap()
                .len(),
            7
        );
        assert!(hotp(SECRET_SHA256, 1, 5, TotpAlgorithm::Sha256).is_err());
        assert!(hotp(b"", 1, 6, TotpAlgorithm::Sha256).is_err());
        assert_eq!(seconds_remaining(59, 30), 1);
        assert_eq!(seconds_remaining(60, 30), 30);
    }

    #[test]
    fn base32_round_trip_and_lenient_decode() {
        assert_eq!(
            base32_encode(b"12345678901234567890"),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        assert_eq!(
            base32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
            b"12345678901234567890"
        );
        // Lowercase, spaces, missing padding.
        assert_eq!(base32_decode("gezd gnbv-gy3t qojq").unwrap(), b"1234567890");
        for len in 0..40usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(base32_decode(&base32_encode(&data)).unwrap(), data);
        }
        assert!(base32_decode("GEZDGNB!").is_err());
        assert!(base32_decode("A").is_err(), "impossible length");
    }

    #[test]
    fn otpauth_uri_round_trip_and_sha1_support() {
        let uri = "otpauth://totp/Example%20Bank:roshan%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&issuer=Example%20Bank&algorithm=SHA256&digits=8&period=30";
        let account = TotpAccount::from_otpauth_uri(uri).unwrap();
        assert_eq!(account.issuer, "Example Bank");
        assert_eq!(account.account, "roshan@example.com");
        assert_eq!(account.digits, 8);
        assert_eq!(account.code_at(59).unwrap(), "46119246");
        let reparsed = TotpAccount::from_otpauth_uri(&account.to_otpauth_uri()).unwrap();
        assert_eq!(reparsed.code_at(59).unwrap(), "46119246");
        // SHA1 (the otpauth default) computes the RFC 6238
        // Appendix B value: secret "12345678901234567890",
        // t=59, 8 digits -> 94287082.
        let sha1_uri =
            "otpauth://totp/Issuer:acct?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=8";
        let sha1 = TotpAccount::from_otpauth_uri(sha1_uri).unwrap();
        assert_eq!(sha1.code_at(59).unwrap(), "94287082");
        assert_eq!(
            totp_at(
                b"12345678901234567890",
                1111111109,
                30,
                8,
                TotpAlgorithm::Sha1
            )
            .unwrap(),
            "07081804"
        );
        assert!(matches!(
            TotpAccount::from_otpauth_uri(
                "otpauth://totp/I:a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=MD5"
            ),
            Err(TotpError::UnsupportedAlgorithm(_))
        ));
        assert!(TotpAccount::from_otpauth_uri("https://example.com").is_err());
        assert!(TotpAccount::from_otpauth_uri("otpauth://totp/x?issuer=Y").is_err());
        // Weak secrets are refused at enrollment.
        assert!(TotpAccount::new("I", "a", vec![1, 2, 3], TotpAlgorithm::Sha256, 6, 30).is_err());
    }

    #[test]
    fn hostile_uri_and_base32_rejected_without_leaking_secret() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        for uri in [
            format!("otpauth://totp/I:a?secret={secret}&secret={secret}"),
            format!("otpauth://totp/Evil:a?secret={secret}&issuer=Good"),
            format!("otpauth://totp/I:a?secret={secret}#fragment"),
            format!("otpauth://totp/I:a?secret={secret}&digits=06"),
            format!("otpauth://totp/I:a?secret={secret}&digits=+6"),
            format!("otpauth://totp/:a?secret={secret}"),
            format!("otpauth://totp/I:?secret={secret}"),
            "otpauth://totp/I:a?".to_string() + &"x".repeat(MAX_URI_LEN),
        ] {
            assert!(TotpAccount::from_otpauth_uri(&uri).is_err(), "{uri}");
        }
        // A malformed secret parameter must not echo the secret.
        let err = TotpAccount::from_otpauth_uri(&format!("otpauth://totp/I:a?secret{secret}"))
            .unwrap_err()
            .to_string();
        assert!(!err.contains(secret), "{err}");
        // '+' in the label is literal, in the query it is a space.
        let acct = TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/I:a+b?secret={secret}&issuer=I"
        ))
        .unwrap();
        assert_eq!(acct.account, "a+b");
        for bad in [
            "GE==ZDGN",
            "========",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJ 1",
            "MY======",
        ] {
            // Last one is canonical "f"; check separately below.
            if bad != "MY======" {
                assert!(base32_decode(bad).is_err(), "{bad}");
            }
        }
        assert_eq!(base32_decode("MY======").unwrap(), b"f");
        assert!(
            base32_decode("MZ======").is_err(),
            "non-canonical trailing bits"
        );
        // Unbounded verify window is clamped, not a hang.
        let mut account = TotpAccount::new(
            "I",
            "a",
            SECRET_SHA256.to_vec(),
            TotpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap();
        assert_eq!(
            account.verify("46119246", 59, u64::MAX),
            VerifyOutcome::Accepted { counter: 1 }
        );
        assert_eq!(
            account.verify(&"1".repeat(10_000), 59, 1),
            VerifyOutcome::Rejected
        );
    }

    #[test]
    fn otpauth_absent_algorithm_defaults_to_sha1() {
        // Key URI Format: algorithm defaults to SHA1.
        let acct = TotpAccount::from_otpauth_uri(
            "otpauth://totp/Issuer:acct?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8",
        )
        .unwrap();
        assert_eq!(acct.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(acct.code_at(59).unwrap(), "94287082");
        // Encoded colon in account name is not an issuer separator.
        let acct = TotpAccount::from_otpauth_uri(
            "otpauth://totp/Evil%3Aacct?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        )
        .unwrap();
        assert_eq!(acct.issuer, "");
        assert_eq!(acct.account, "Evil:acct");
    }

    #[test]
    fn verify_window_replay_and_rejection() {
        let mut account = TotpAccount::new(
            "Example Bank",
            "roshan",
            SECRET_SHA256.to_vec(),
            TotpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap();
        // t=59 is counter 1; code from RFC vector.
        assert_eq!(
            account.verify("46119246", 59, 1),
            VerifyOutcome::Accepted { counter: 1 }
        );
        // Same code again: replay, even inside the window.
        assert_eq!(
            account.verify("46119246", 61, 1),
            VerifyOutcome::Replay { counter: 1 }
        );
        // Wrong code and malformed input are plain rejections.
        assert_eq!(account.verify("00000000", 61, 1), VerifyOutcome::Rejected);
        assert_eq!(account.verify("4611", 61, 1), VerifyOutcome::Rejected);
        assert_eq!(account.verify("abcdefgh", 61, 1), VerifyOutcome::Rejected);
        // Next period's code verifies; grouped input is accepted.
        let next = account.code_at(90).unwrap();
        let grouped = format!("{} {}", &next[..4], &next[4..]);
        assert_eq!(
            account.verify(&grouped, 90, 1),
            VerifyOutcome::Accepted { counter: 3 }
        );
        // Debug output never contains the secret.
        assert!(!format!("{account:?}").contains("1234567890"));
    }
    fn replay_test_dir(name: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "crabby-totp-replay-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn replay_account() -> TotpAccount {
        TotpAccount::new(
            "Example Bank",
            "roshan",
            SECRET_SHA256.to_vec(),
            TotpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap()
    }

    #[test]
    fn replay_state_survives_restart_and_blocks_replay() {
        let dir = replay_test_dir("restart");
        let path = dir.join("replay.state");
        let mut account = replay_account();
        account.initialize_replay_state(&path).unwrap();
        // State file carries neither the secret nor the code.
        let state = std::fs::read_to_string(&path).unwrap();
        assert!(!state.contains("1234567890") && !state.contains("46119246"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "replay state must be owner-only");
        }
        assert_eq!(
            account.verify_persistent(&path, "46119246", 59, 1).unwrap(),
            VerifyOutcome::Accepted { counter: 1 }
        );
        // Simulated restart: a fresh account (guard reset in
        // memory) must still reject the same code as replay.
        let mut restarted = replay_account();
        assert_eq!(restarted.last_accepted_counter(), None);
        assert_eq!(
            restarted
                .verify_persistent(&path, "46119246", 61, 1)
                .unwrap(),
            VerifyOutcome::Replay { counter: 1 }
        );
        assert_eq!(restarted.last_accepted_counter(), Some(1));
        // A wrong code neither advances nor resets the guard.
        assert_eq!(
            restarted
                .verify_persistent(&path, "00000000", 61, 1)
                .unwrap(),
            VerifyOutcome::Rejected
        );
        // The next period's code still verifies after restart,
        // and then the older code is replay forever.
        let next = restarted.code_at(90).unwrap();
        assert_eq!(
            restarted.verify_persistent(&path, &next, 90, 1).unwrap(),
            VerifyOutcome::Accepted { counter: 3 }
        );
        let mut again = replay_account();
        assert_eq!(
            again.verify_persistent(&path, "46119246", 90, 10).unwrap(),
            VerifyOutcome::Replay { counter: 1 }
        );
        // Re-initializing over existing state is refused.
        assert!(matches!(
            again.initialize_replay_state(&path),
            Err(TotpError::ReplayState(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_state_missing_corrupt_or_foreign_fails_closed() {
        let dir = replay_test_dir("corrupt");
        let path = dir.join("replay.state");
        let mut account = replay_account();
        // Missing state: never silently treated as fresh.
        assert!(matches!(
            account.verify_persistent(&path, "46119246", 59, 1),
            Err(TotpError::ReplayState(_))
        ));
        account.initialize_replay_state(&path).unwrap();
        assert_eq!(
            account.verify_persistent(&path, "46119246", 59, 1).unwrap(),
            VerifyOutcome::Accepted { counter: 1 }
        );
        let good = std::fs::read(&path).unwrap();
        // Tampered counter (rollback attempt), truncation,
        // trailing junk, non-canonical counter, oversized file:
        // all fail closed and leave the file untouched.
        let text = String::from_utf8(good.clone()).unwrap();
        for bad in [
            text.replace("last-accepted=1", "last-accepted=none")
                .into_bytes(),
            text.replace("last-accepted=1", "last-accepted=01")
                .into_bytes(),
            text.replace("last-accepted=1", "last-accepted=+1")
                .into_bytes(),
            good[..good.len() / 2].to_vec(),
            format!("{text}extra=1\n").into_bytes(),
            vec![b'x'; MAX_REPLAY_STATE_LEN + 1],
            Vec::new(),
        ] {
            std::fs::write(&path, &bad).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            let mut fresh = replay_account();
            assert!(
                matches!(
                    fresh.verify_persistent(&path, "46119246", 59, 1),
                    Err(TotpError::ReplayState(_))
                ),
                "state {:?} must fail closed",
                String::from_utf8_lossy(&bad[..bad.len().min(60)])
            );
            assert_eq!(std::fs::read(&path).unwrap(), bad, "file must be untouched");
        }
        // Foreign account (different binding) and same account
        // with a different secret (MAC mismatch) both refused.
        std::fs::write(&path, &good).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut other = TotpAccount::new(
            "Other Bank",
            "roshan",
            SECRET_SHA256.to_vec(),
            TotpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap();
        assert!(other.verify_persistent(&path, "46119246", 59, 1).is_err());
        let mut wrong_secret = TotpAccount::new(
            "Example Bank",
            "roshan",
            SECRET_SHA512.to_vec(),
            TotpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap();
        assert!(wrong_secret
            .verify_persistent(&path, "46119246", 59, 1)
            .is_err());
        // Deleted state after acceptance: fail closed, not reset.
        std::fs::remove_file(&path).unwrap();
        let mut fresh = replay_account();
        assert!(fresh.verify_persistent(&path, "46119246", 59, 1).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn replay_state_symlink_fifo_and_lock_refused() {
        let dir = replay_test_dir("links");
        let path = dir.join("replay.state");
        let mut account = replay_account();
        account.initialize_replay_state(&path).unwrap();
        let good = std::fs::read(&path).unwrap();
        // Symlink at the state path is never followed.
        let target = dir.join("target.state");
        std::fs::write(&target, &good).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(account.verify_persistent(&path, "46119246", 59, 1).is_err());
        assert!(account.initialize_replay_state(&path).is_err());
        // FIFO must not hang the verifier.
        std::fs::remove_file(&path).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(account.verify_persistent(&path, "46119246", 59, 1).is_err());
        std::fs::remove_file(&path).unwrap();
        // A held (or stale) lock fails closed; removing it
        // restores verification.
        std::fs::write(&path, &good).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::create_dir(dir.join("replay.state.lock")).unwrap();
        assert!(account.verify_persistent(&path, "46119246", 59, 1).is_err());
        std::fs::remove_dir(dir.join("replay.state.lock")).unwrap();
        assert_eq!(
            account.verify_persistent(&path, "46119246", 59, 1).unwrap(),
            VerifyOutcome::Accepted { counter: 1 }
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_last_accepted_counter_only_moves_forward() {
        let mut account = replay_account();
        account.restore_last_accepted_counter(Some(5)).unwrap();
        assert_eq!(account.last_accepted_counter(), Some(5));
        assert!(account.restore_last_accepted_counter(Some(4)).is_err());
        assert!(account.restore_last_accepted_counter(None).is_err());
        account.restore_last_accepted_counter(Some(5)).unwrap();
        account.restore_last_accepted_counter(Some(6)).unwrap();
        assert_eq!(account.last_accepted_counter(), Some(6));
    }

    #[test]
    fn proof25_base32_padding_and_otpauth_issuer_exact() {
        assert_eq!(base32_decode("MY======").unwrap(), b"f");
        assert_eq!(base32_decode("MZXW6===").unwrap(), b"foo");
        assert_eq!(base32_decode("MZXW6YQ=").unwrap(), b"foob");
        for bad in ["MY=", "MY====", "MY=======", "MZXW6YQ======", "MZXW6YQ=="] {
            assert!(base32_decode(bad).is_err(), "{bad:?}");
        }
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        for uri in [
            format!("otpauth://totp/Bank:alice?secret={secret}&issuer="),
            format!("otpauth://totp/Bank:alice?secret={secret}&issuer=%20"),
            format!("otpauth://totp/%20:alice?secret={secret}"),
            format!("otpauth://totp/Bank:alice?secret={secret}&issuer=Other"),
        ] {
            assert!(TotpAccount::from_otpauth_uri(&uri).is_err(), "{uri}");
        }
        let ok = TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/Bank:alice?secret={secret}&issuer=Bank"
        ))
        .unwrap();
        assert_eq!(ok.issuer, "Bank");
    }

    #[test]
    fn proof26_whitespace_padded_binding_names_refused() {
        // Issuer/account are replay/throttle binding identity.
        // Padding must not create a second spelling of the same
        // identity (or silently trim into it at verify time).
        for (issuer, account) in [
            (" Bank", "alice"),
            ("Bank ", "alice"),
            ("Bank", " alice"),
            ("Bank", "alice "),
        ] {
            assert!(
                TotpAccount::new(issuer, account, vec![7u8; 20], TotpAlgorithm::Sha256, 6, 30)
                    .is_err(),
                "{issuer:?}/{account:?}"
            );
        }
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert!(TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/alice?secret={secret}&issuer=%20Bank%20"
        ))
        .is_err());
    }

    #[test]
    fn proof29_otpauth_roundtrip_encoded_keys_label_padding_format_chars() {
        // Empty-issuer account must round-trip through its own URI.
        let acct = TotpAccount::new(
            "",
            "alice",
            b"kX9$mQ2!vR7#zL4&pW8@".to_vec(),
            TotpAlgorithm::Sha1,
            6,
            30,
        )
        .unwrap();
        let reparsed = TotpAccount::from_otpauth_uri(&acct.to_otpauth_uri()).unwrap();
        assert_eq!(reparsed.issuer, "");
        assert_eq!(reparsed.account, "alice");
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        // Percent-encoded parameter names are the same parameters:
        // ignoring them enrolls defaults the issuer did not intend.
        let enc = TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/Bank:alice?secret={secret}&issuer=Bank&%64igits=8&period=60"
        ))
        .unwrap();
        assert_eq!(enc.digits, 8);
        assert_eq!(enc.period_secs, 60);
        // Encoded duplicate of a plain key is still a duplicate.
        assert!(TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/Bank:alice?secret={secret}&digits=6&%64igits=8"
        ))
        .is_err());
        // Label padding must not silently trim into the binding identity.
        for uri in [
            format!("otpauth://totp/%20Bank:alice?secret={secret}"),
            format!("otpauth://totp/Bank%20:alice?secret={secret}"),
            format!("otpauth://totp/Bank:%20alice?secret={secret}"),
            format!("otpauth://totp/Bank:alice%20?secret={secret}"),
            format!("otpauth://totp/%20alice?secret={secret}"),
        ] {
            assert!(TotpAccount::from_otpauth_uri(&uri).is_err(), "{uri}");
        }
        // Bidi isolates / format / tag chars are display-spoofing in
        // issuer/account, same list the vault enforces.
        for bad in [
            "\u{2066}Bank",
            "Bank\u{2069}",
            "\u{061c}Bank",
            "Bank\u{00ad}",
            "\u{180e}Bank",
            "Bank\u{fe0f}",
            "Bank\u{e0020}",
        ] {
            assert!(
                TotpAccount::new(bad, "alice", vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).is_err(),
                "{bad:?}"
            );
            assert!(
                TotpAccount::new("Bank", bad, vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).is_err(),
                "{bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof87_tests {
    use super::*;

    #[test]
    fn proof87_extended_format_identity_refused() {
        for bad in [
            "Ba\u{034f}nk",
            "Bank\u{17b4}",
            "Bank\u{2800}",
            "Bank\u{3164}",
            "Bank\u{ffa0}",
            "Bank\u{fffc}",
        ] {
            assert!(
                TotpAccount::new(bad, "alice", vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).is_err(),
                "{bad:?}"
            );
            assert!(
                TotpAccount::new("Bank", bad, vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).is_err(),
                "{bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof111_tests {
    use super::*;

    #[test]
    fn proof111_issuer_account_canonical_extra_format_set_pin() {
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
            let bad = format!("Ba{c}nk");
            assert!(
                TotpAccount::new(&bad, "alice", vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).is_err(),
                "issuer {c:?}"
            );
            assert!(
                TotpAccount::new("Bank", &bad, vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).is_err(),
                "account {c:?}"
            );
        }
    }
}

#[cfg(test)]
mod period_and_lock_tests {
    use super::*;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "crabby-totp-period-lock-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn enrollment_period_capped_at_120_but_stored_legacy_still_verifies() {
        let secret = b"kX9$mQ2!vR7#zL4&pW8@".to_vec();
        // New enrollment: 30s and the 120s cap itself are fine,
        // anything over the cap (including the old 3600s
        // maximum) is refused.
        for period in [30, MAX_ENROLL_PERIOD_SECS] {
            assert!(
                TotpAccount::new(
                    "Bank",
                    "alice",
                    secret.clone(),
                    TotpAlgorithm::Sha256,
                    6,
                    period
                )
                .is_ok(),
                "period {period} must enroll"
            );
        }
        for period in [MAX_ENROLL_PERIOD_SECS + 1, 3600] {
            assert!(
                TotpAccount::new(
                    "Bank",
                    "alice",
                    secret.clone(),
                    TotpAlgorithm::Sha256,
                    6,
                    period
                )
                .is_err(),
                "period {period} must not enroll"
            );
        }
        // Otpauth parsing is a new enrollment: same cap.
        let b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert!(TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/Bank:alice?secret={b32}&issuer=Bank&period=30"
        ))
        .is_ok());
        assert!(TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/Bank:alice?secret={b32}&issuer=Bank&period=3600"
        ))
        .is_err());
        // A stored legacy entry at the old maximum still loads
        // through the stored-entry constructor and verifies
        // (with the drift window clamped to zero at that
        // period); only new enrollment is capped.
        let mut legacy = TotpAccount::from_stored(
            "Bank",
            "alice",
            secret.clone(),
            TotpAlgorithm::Sha256,
            6,
            3600,
        )
        .unwrap();
        let code = totp_at(&secret, 3600, 3600, 6, TotpAlgorithm::Sha256).unwrap();
        assert_eq!(
            legacy.verify(&code, 3600, 1),
            VerifyOutcome::Accepted { counter: 1 }
        );
        assert!(TotpAccount::from_stored(
            "Bank",
            "alice",
            secret,
            TotpAlgorithm::Sha256,
            6,
            MAX_STORED_PERIOD_SECS + 1,
        )
        .is_err());
    }

    #[test]
    fn replay_lock_drop_removes_only_its_own_lock() {
        let dir = temp_dir("replay-lock");
        let path = dir.join("replay.state");
        // Normal drop: our lock directory (and token) is gone.
        {
            let _lock = ReplayLock::acquire(&path).unwrap();
            assert!(dir.join("replay.state.lock").is_dir());
        }
        assert!(!dir.join("replay.state.lock").exists());
        // Another verifier's lock at the same path (operator
        // cleared ours, they re-acquired): replacing the owner
        // token must make our drop leave their directory.
        let lock = ReplayLock::acquire(&path).unwrap();
        let lock_dir = dir.join("replay.state.lock");
        std::fs::write(lock_dir.join(LOCK_OWNER_FILE), "999999-other-verifier").unwrap();
        drop(lock);
        assert!(
            lock_dir.is_dir(),
            "drop deleted another verifier's lock directory"
        );
        assert_eq!(
            std::fs::read_to_string(lock_dir.join(LOCK_OWNER_FILE)).unwrap(),
            "999999-other-verifier"
        );
        // A missing token is also not ours to remove.
        std::fs::remove_file(lock_dir.join(LOCK_OWNER_FILE)).unwrap();
        let lock = ReplayLock {
            dir: lock_dir.clone(),
            token: "12345-ours".to_string(),
        };
        drop(lock);
        assert!(lock_dir.is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod security3_tests {
    use super::*;

    #[test]
    fn accepted_not_persisted_is_distinct_from_pre_evaluation_state_error() {
        // Persisting an already-consumed acceptance under a
        // path whose parent is a regular file must fail as
        // AcceptedNotPersisted (consumed, not accepted), never
        // as the pre-evaluation ReplayState error callers may
        // refund throttle accounting for.
        let dir = std::env::temp_dir().join(format!(
            "crabby-totp-persist-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let err = persist_acceptance(&blocker.join("replay.state"), b"state").unwrap_err();
        assert!(matches!(err, TotpError::AcceptedNotPersisted(_)), "{err:?}");
        let text = err.to_string();
        assert!(text.contains("consumed"), "{text}");
        assert!(text.contains("not accepted"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn base32_wipe_paths_still_decode_and_refuse() {
        // Exercise the wiped intermediates on success and on
        // each refusal shape; behavior must be unchanged.
        let secret = b"12345678901234567890";
        let encoded = base32_encode(secret);
        assert_eq!(base32_decode(&encoded).unwrap(), secret);
        assert_eq!(base32_decode(&encoded.to_lowercase()).unwrap(), secret);
        assert!(base32_decode("GEZDGNBVGY3TQOJ!").is_err());
        assert!(base32_decode("GEZ").is_err());
        // Non-canonical trailing bits.
        assert!(base32_decode("MZ").is_err());
    }
}

#[cfg(test)]
mod security5_tests {
    use super::*;

    #[test]
    fn verify_persistent_merges_memory_ahead_of_disk() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security5-totp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("replay.state");
        let mut account = TotpAccount::new(
            "Example Bank",
            "user",
            b"12345678901234567890123456789012".to_vec(),
            TotpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap();
        account.initialize_replay_state(&path).unwrap();
        // In-memory accept first: memory is ahead of disk.
        let code = account.code_at(59).unwrap();
        assert!(matches!(
            account.verify(&code, 59, 1),
            VerifyOutcome::Accepted { .. }
        ));
        // Persistent verify must merge (persist memory) and
        // refuse the replay, not error the account unusable.
        assert!(matches!(
            account.verify_persistent(&path, &code, 59, 1).unwrap(),
            VerifyOutcome::Replay { .. }
        ));
        let next = account.code_at(90).unwrap();
        assert!(matches!(
            account.verify_persistent(&path, &next, 90, 1).unwrap(),
            VerifyOutcome::Accepted { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod security6_tests {
    use super::*;
    #[test]
    fn enrollment_refuses_degenerate_secret_and_tiny_period() {
        for secret in [
            vec![0u8; 20],
            vec![7u8; 20],
            b"abababababababababab".to_vec(),
        ] {
            assert!(
                TotpAccount::new("Bank", "alice", secret, TotpAlgorithm::Sha256, 6, 30).is_err()
            );
        }
        let good = b"kX9$mQ2!vR7#zL4&pW8@".to_vec();
        assert!(
            TotpAccount::new("Bank", "alice", good.clone(), TotpAlgorithm::Sha256, 6, 1).is_err()
        );
        assert!(
            TotpAccount::new("Bank", "alice", good.clone(), TotpAlgorithm::Sha256, 6, 14).is_err()
        );
        assert!(
            TotpAccount::new("Bank", "alice", good.clone(), TotpAlgorithm::Sha256, 6, 15).is_ok()
        );
        // Stored legacy entries still load.
        assert!(TotpAccount::from_stored(
            "Bank",
            "alice",
            vec![7u8; 20],
            TotpAlgorithm::Sha256,
            6,
            1
        )
        .is_ok());
    }
}

#[cfg(test)]
mod security7_tests {
    use super::*;
    #[test]
    fn hotp_weak_secret_and_enrollment_validation() {
        assert!(hotp(b"a", 0, 6, TotpAlgorithm::Sha256).is_err());
        assert!(hotp(b"123456789", 0, 6, TotpAlgorithm::Sha256).is_err());
        assert!(hotp(b"1234567890", 0, 6, TotpAlgorithm::Sha256).is_ok());
        for (secret, period) in [
            (vec![0u8; 20], 30),
            (b"kX9$mQ2!vR7#zL4&pW8@".to_vec(), 1),
            (b"kX9$mQ2!vR7#zL4&pW8@".to_vec(), 3600),
        ] {
            let account =
                TotpAccount::from_stored("Bank", "alice", secret, TotpAlgorithm::Sha256, 6, period)
                    .unwrap();
            assert!(account.validate_enrollment().is_err(), "period {period}");
        }
    }
    #[test]
    fn lock_release_leaves_successor_lock() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security-s7-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(LOCK_OWNER_FILE), "successor-token").unwrap();
        release_lock_dir(&dir, "our-token");
        assert_eq!(
            std::fs::read_to_string(dir.join(LOCK_OWNER_FILE)).unwrap(),
            "successor-token"
        );
        release_lock_dir(&dir, "successor-token");
        assert!(!dir.exists());
    }
}

#[cfg(test)]
mod security8_tests {
    use super::*;

    fn account() -> TotpAccount {
        TotpAccount::new(
            "Example Bank",
            "alice",
            b"12345678901234567890123456789012".to_vec(),
            TotpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap()
    }

    #[test]
    fn verify_window_capped_at_two_steps_and_120s_drift() {
        assert_eq!(MAX_VERIFY_WINDOW, 2);
        assert_eq!(clamped_window(u64::MAX, 30), 2);
        assert_eq!(clamped_window(u64::MAX, 60), 2);
        assert_eq!(clamped_window(u64::MAX, 120), 1);
        assert_eq!(clamped_window(u64::MAX, 3600), 0);
        // Code for counter 1 presented at counter 5 (t=150)
        // with an absurd requested window: outside the capped
        // ±2 window, so rejected — not accepted as drift.
        let mut acct = account();
        let old_code = acct.code_at(59).unwrap();
        assert_eq!(
            acct.verify(&old_code, 150, u64::MAX),
            VerifyOutcome::Rejected
        );
        // Two steps of drift still verifies.
        let mut acct = account();
        let code = acct.code_at(59).unwrap();
        assert_eq!(
            acct.verify(&code, 119, u64::MAX),
            VerifyOutcome::Accepted { counter: 1 }
        );
    }

    #[test]
    fn enrollment_refuses_periodic_and_sequential_secrets() {
        for secret in [
            b"abcd1234abcd1234abcd".to_vec(),
            b"abcdefghijklmnopqrst".to_vec(),
            b"tsrqponmlkjihgfedcba".to_vec(),
        ] {
            assert!(
                TotpAccount::new(
                    "Bank",
                    "alice",
                    secret.clone(),
                    TotpAlgorithm::Sha256,
                    6,
                    30
                )
                .is_err(),
                "degenerate secret must not enroll"
            );
            // Stored legacy entries with the same secret still load.
            assert!(TotpAccount::from_stored(
                "Bank",
                "alice",
                secret,
                TotpAlgorithm::Sha256,
                6,
                30
            )
            .is_ok());
        }
    }

    #[test]
    fn base32_separator_spellings_are_canonical() {
        assert_eq!(base32_decode("GEZD-GNBV").unwrap(), b"12345");
        for bad in [
            "-GEZDGNBV",
            "GEZDGNBV-",
            "GEZD--GNBV",
            "GEZD  GNBV",
            "MY-======",
            "MY ======",
        ] {
            assert!(base32_decode(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn otpauth_counter_parameter_is_not_silently_ignored() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        for uri in [
            format!("otpauth://totp/Bank:alice?secret={secret}&counter=0"),
            format!("otpauth://totp/Bank:alice?secret={secret}&Counter=0"),
        ] {
            assert!(TotpAccount::from_otpauth_uri(&uri).is_err(), "{uri}");
        }
        // Genuinely unknown parameters (image) remain ignored.
        assert!(TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/Bank:alice?secret={secret}&image=https%3A%2F%2Fexample.com%2Fi.png"
        ))
        .is_ok());
    }

    #[test]
    fn replay_state_path_must_name_a_file() {
        let mut acct = account();
        assert!(acct
            .initialize_replay_state(std::path::Path::new("."))
            .is_err());
        assert!(acct
            .verify_persistent(std::path::Path::new(".."), "46119246", 59, 1)
            .is_err());
        let dir = std::env::temp_dir().join(format!(
            "crabby-totp-path-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let trailing = format!("{}/", dir.display());
        assert!(acct
            .initialize_replay_state(std::path::Path::new(&trailing))
            .is_err());
        assert!(
            !dir.join(".lock").exists(),
            "lock must not be created inside the named directory"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_release_not_wedged_by_planted_predictable_names() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-totp-release-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.join("replay.state");
        let lock = ReplayLock::acquire(&state).unwrap();
        // Plant non-empty directories at every predictable
        // pid+counter release name the old scheme could pick.
        for n in 0..64 {
            let planted = dir.join(format!(
                "replay.state.lock.release-{}-{n}",
                std::process::id()
            ));
            std::fs::create_dir_all(&planted).unwrap();
            std::fs::write(planted.join("keep"), b"x").unwrap();
        }
        drop(lock);
        assert!(
            !dir.join("replay.state.lock").exists(),
            "release was wedged by a planted predictable trash name"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_before_evaluation_is_pre_evaluation_error() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-totp-persist-before-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let err = persist_before_evaluation(&blocker.join("replay.state"), b"state").unwrap_err();
        assert!(matches!(err, TotpError::ReplayState(_)), "{err:?}");
        assert!(err.to_string().contains("refusing to evaluate"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn constant_time_eq_length_and_content() {
        assert!(constant_time_eq(b"46119246", b"46119246"));
        assert!(!constant_time_eq(b"46119246", b"46119247"));
        assert!(!constant_time_eq(b"4611924", b"46119246"));
        assert!(!constant_time_eq(b"46119246", b"4611924"));
        assert!(constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"", b"0"));
    }
}
