//! SHA-512-crypt (`$6$`) shadow password hashing for the
//! privileged installer helper.
//!
//! The helper receives the user password on its inherited
//! user-password fd at execute dispatch (see
//! `helper::InstallSecrets` and docs/DISTRO_HELPER.md). This
//! module turns those bytes into a Debian-compatible
//! `/etc/shadow` password field:
//! `$6$rounds=<n>$<salt>$<86-char hash>`.
//!
//! Format choice, honestly: `$6$` is the glibc/libxcrypt
//! SHA-512-crypt format (Ulrich Drepper's specification),
//! verifiable by every Debian PAM/libxcrypt stack, including
//! ones too old for yescrypt. Yescrypt (`$y$`, the current
//! Debian default) has no audited pure-Rust implementation
//! in this workspace and implementing it from scratch here
//! would be a much larger, riskier primitive; argon2id is
//! present in the workspace (`crabby-security`'s vault) but
//! `$argon2id$` is not a stock Debian shadow format — it
//! needs libargon2 plus PAM support in the target, which
//! the repo docs do not establish. SHA-512-crypt needs only
//! SHA-512, which `foundation::crypto` already exposes from
//! the exact-pinned RustCrypto `sha2` crate (ADR 0002), so
//! this adds no dependency. Its known weakness is stated
//! plainly: it is not memory-hard and is GPU-friendly, so
//! the round count is set well above libxcrypt's legacy
//! 5000 default and recorded explicitly in the entry;
//! migrating the installed account to yescrypt at first
//! password change (PAM's usual rehash-on-login) remains
//! the stronger end state and is not claimed here.
//!
//! Handling rules: the password is only ever a borrowed
//! byte slice (the caller's `Secret` wrapper owns and
//! clears it), never logged, never in argv, never in an
//! error message. Intermediate password-derived buffers
//! are overwritten before drop (best-effort, matching the
//! `Secret` wrapper; no mlock/zeroize crate). Empty,
//! oversize, NUL/newline-bearing passwords refuse rather
//! than hash. The salt is 16 crypt-base64 characters
//! (96 bits) drawn from OS randomness; if randomness is
//! unavailable hashing refuses — there is no deterministic
//! or time/pid-derived fallback salt, ever.

use foundation::crypto::Sha512;

/// Rounds written by [`hash_password`]. libxcrypt's legacy
/// default is 5000; 200_000 costs roughly 0.2 s on current
/// hardware at install time and at each password login,
/// which is the deliberate trade for a non-memory-hard KDF.
pub const DEFAULT_ROUNDS: u32 = 200_000;
/// glibc/libxcrypt bounds for the `rounds=` parameter.
/// Values outside refuse; they are never silently clamped,
/// because a clamped entry would not verify as written.
pub const MIN_ROUNDS: u32 = 1_000;
pub const MAX_ROUNDS: u32 = 999_999_999;
/// Verify-side rounds bound. The `rounds=` value in a
/// presented shadow field is hostile input: at the
/// libxcrypt maximum (999,999,999) one verification would
/// burn roughly a thousand seconds of CPU, so a crafted
/// entry is a denial of service against any caller that
/// verifies it. Entries above this bound (10× the rounds
/// [`hash_password`] writes; no stock Debian entry comes
/// close) verify as `false` without hashing. Hashing with
/// an explicitly caller-chosen count is unchanged.
pub const MAX_VERIFY_ROUNDS: u32 = 2_000_000;
/// Salt length in characters; 16 is the `$6$` maximum.
pub const SALT_CHARS: usize = 16;
/// Password byte cap, matching `helper::MAX_SECRET_BYTES`
/// (the fd transport bound). Longer input refuses instead
/// of being truncated — a truncated password would set a
/// credential the user does not know.
pub const MAX_PASSWORD_BYTES: usize = 4096;

const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowCryptError {
    EmptyPassword,
    PasswordTooLong,
    /// NUL, CR or LF in the password: shadow-field
    /// structure bytes, refused even though the fd
    /// transport already excludes them.
    PasswordControlByte,
    InvalidSalt,
    RoundsOutOfRange,
    NoRandomness,
}

impl std::fmt::Display for ShadowCryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No variant carries secret material or its length.
        f.write_str(match self {
            ShadowCryptError::EmptyPassword => "password is empty",
            ShadowCryptError::PasswordTooLong => "password exceeds the transport bound",
            ShadowCryptError::PasswordControlByte => "password contains a NUL or newline byte",
            ShadowCryptError::InvalidSalt => "salt must be 1..=16 crypt-base64 characters",
            ShadowCryptError::RoundsOutOfRange => {
                "rounds outside the libxcrypt bounds 1000..=999999999"
            }
            ShadowCryptError::NoRandomness => "OS randomness unavailable for the salt",
        })
    }
}

impl std::error::Error for ShadowCryptError {}

fn check_password(password: &[u8]) -> Result<(), ShadowCryptError> {
    if password.is_empty() {
        return Err(ShadowCryptError::EmptyPassword);
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(ShadowCryptError::PasswordTooLong);
    }
    if password.iter().any(|b| matches!(b, 0 | b'\n' | b'\r')) {
        return Err(ShadowCryptError::PasswordControlByte);
    }
    Ok(())
}

fn check_salt(salt: &[u8]) -> Result<(), ShadowCryptError> {
    if salt.is_empty() || salt.len() > SALT_CHARS || !salt.iter().all(|b| ALPHABET.contains(b)) {
        return Err(ShadowCryptError::InvalidSalt);
    }
    Ok(())
}

fn check_rounds(rounds: u32) -> Result<(), ShadowCryptError> {
    if !(MIN_ROUNDS..=MAX_ROUNDS).contains(&rounds) {
        return Err(ShadowCryptError::RoundsOutOfRange);
    }
    Ok(())
}

/// Overwrite a password-derived buffer in place.
fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(buf);
}

/// Repeat `digest` cyclically into a fresh `len`-byte buffer
/// (the spec's P and S sequences).
fn repeat_to(digest: &[u8; 64], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let take = (len - out.len()).min(64);
        out.extend_from_slice(&digest[..take]);
    }
    out
}

/// The Drepper SHA-512-crypt core: returns the 64-byte
/// final digest for `password`/`salt`/`rounds`. Inputs are
/// pre-validated by the callers.
fn crypt_digest(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 64] {
    // B = SHA512(password || salt || password)
    let mut h = Sha512::new();
    h.update(password);
    h.update(salt);
    h.update(password);
    let mut b = h.finalize();

    // A = SHA512(password || salt || B repeated to the
    // password length, then for each bit of the password
    // length, LSB first: B if the bit is set, else the
    // password itself).
    let mut h = Sha512::new();
    h.update(password);
    h.update(salt);
    let mut remaining = password.len();
    while remaining > 0 {
        let take = remaining.min(64);
        h.update(&b[..take]);
        remaining -= take;
    }
    let mut bits = password.len();
    while bits > 0 {
        if bits & 1 == 1 {
            h.update(&b);
        } else {
            h.update(password);
        }
        bits >>= 1;
    }
    let mut a = h.finalize();
    wipe(&mut b);

    // DP = SHA512(password repeated password-length times);
    // P is DP repeated to the password length.
    let mut h = Sha512::new();
    for _ in 0..password.len() {
        h.update(password);
    }
    let mut dp = h.finalize();
    let mut p = repeat_to(&dp, password.len());
    wipe(&mut dp);

    // DS = SHA512(salt repeated 16 + A[0] times); S is DS
    // repeated to the salt length.
    let mut h = Sha512::new();
    for _ in 0..(16 + usize::from(a[0])) {
        h.update(salt);
    }
    let mut ds = h.finalize();
    let mut s = repeat_to(&ds, salt.len());
    wipe(&mut ds);

    // The rounds loop. The input composition depends only
    // on the round index, never on secret bytes, so the
    // loop shape leaks nothing about the password.
    let mut c = a;
    wipe(&mut a);
    for i in 0..rounds {
        let mut h = Sha512::new();
        if i % 2 == 1 {
            h.update(&p);
        } else {
            h.update(&c);
        }
        if i % 3 != 0 {
            h.update(&s);
        }
        if i % 7 != 0 {
            h.update(&p);
        }
        if i % 2 == 1 {
            h.update(&c);
        } else {
            h.update(&p);
        }
        let next = h.finalize();
        wipe(&mut c);
        c = next;
    }
    wipe(&mut p);
    wipe(&mut s);
    c
}

/// Crypt-base64 encode the final digest in the spec's
/// permuted triplet order: 21 triplets of 4 characters
/// plus the last byte as 2 characters = 86 characters.
fn encode_digest(digest: &[u8; 64]) -> String {
    const TRIPLETS: [(usize, usize, usize); 21] = [
        (0, 21, 42),
        (22, 43, 1),
        (44, 2, 23),
        (3, 24, 45),
        (25, 46, 4),
        (47, 5, 26),
        (6, 27, 48),
        (28, 49, 7),
        (50, 8, 29),
        (9, 30, 51),
        (31, 52, 10),
        (53, 11, 32),
        (12, 33, 54),
        (34, 55, 13),
        (56, 14, 35),
        (15, 36, 57),
        (37, 58, 16),
        (59, 17, 38),
        (18, 39, 60),
        (40, 61, 19),
        (62, 20, 41),
    ];
    let mut out = String::with_capacity(86);
    let mut push = |mut value: u32, chars: usize| {
        for _ in 0..chars {
            out.push(ALPHABET[(value & 0x3f) as usize] as char);
            value >>= 6;
        }
    };
    for (x, y, z) in TRIPLETS {
        let value =
            (u32::from(digest[x]) << 16) | (u32::from(digest[y]) << 8) | u32::from(digest[z]);
        push(value, 4);
    }
    push(u32::from(digest[63]), 2);
    out
}

/// Deterministic `$6$` entry for an explicit salt and
/// round count. This is the known-answer-testable core;
/// production hashing goes through [`hash_password`],
/// which draws a fresh random salt. The `rounds=` field
/// is always written explicitly so the entry verifies
/// identically regardless of the verifying stack's
/// default.
pub fn hash_password_with_salt(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
) -> Result<String, ShadowCryptError> {
    check_password(password)?;
    check_salt(salt)?;
    check_rounds(rounds)?;
    let mut digest = crypt_digest(password, salt, rounds);
    let encoded = encode_digest(&digest);
    wipe(&mut digest);
    // Salt is validated crypt-base64 ASCII, so this is exact.
    let salt = std::str::from_utf8(salt).map_err(|_| ShadowCryptError::InvalidSalt)?;
    Ok(format!("$6$rounds={rounds}${salt}${encoded}"))
}

/// Draw `buf` from OS randomness. Unix: `/dev/urandom`
/// opened `O_NOFOLLOW|O_NONBLOCK` (a planted symlink or
/// FIFO refuses instead of being followed or blocking)
/// and fstat-checked to be a character device before the
/// exact read. Other platforms use foundation's OS RNG
/// (BCryptGenRandom on Windows), the same source the
/// security vault's salt comes from.
fn fill_random_guarded(buf: &mut [u8]) -> Result<(), ShadowCryptError> {
    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        const FLAGS: i32 = 0x0004 | 0x0100; // O_NONBLOCK | O_NOFOLLOW
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        const FLAGS: i32 = 0o4000 | 0o400000; // O_NONBLOCK | O_NOFOLLOW
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FLAGS)
            .open("/dev/urandom")
            .map_err(|_| ShadowCryptError::NoRandomness)?;
        let is_char_device = file
            .metadata()
            .map(|md| md.file_type().is_char_device())
            .unwrap_or(false);
        if !is_char_device {
            return Err(ShadowCryptError::NoRandomness);
        }
        file.read_exact(buf)
            .map_err(|_| ShadowCryptError::NoRandomness)
    }
    #[cfg(not(unix))]
    {
        foundation::tls::fill_random(buf).map_err(|_| ShadowCryptError::NoRandomness)
    }
}

/// Hash `password` into a shadow password field with a
/// fresh 96-bit random salt and [`DEFAULT_ROUNDS`].
/// Refuses (never falls back to a locked/pending entry
/// silently — the caller decides and reports) on an
/// invalid password or unavailable OS randomness.
pub fn hash_password(password: &[u8]) -> Result<String, ShadowCryptError> {
    check_password(password)?;
    let mut raw = [0u8; SALT_CHARS];
    fill_random_guarded(&mut raw)?;
    // 64-symbol alphabet: masking 6 bits is unbiased.
    let salt: Vec<u8> = raw
        .iter()
        .map(|b| ALPHABET[usize::from(b & 0x3f)])
        .collect();
    wipe(&mut raw);
    hash_password_with_salt(password, &salt, DEFAULT_ROUNDS)
}

/// Constant-time equality over equal-length inputs; the
/// length itself is public (it is in the shadow entry).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Verify `password` against a `$6$` shadow field, with or
/// without an explicit `rounds=` (absent means the
/// libxcrypt default of 5000). Anything malformed —
/// including a locked (`!`-prefixed) entry, an out-of-range
/// round count (above [`MAX_VERIFY_ROUNDS`] included: the
/// presented count is hostile input, not a work order), or
/// a hash field that is not exactly the
/// 86-character encoding — verifies as `false`, never as
/// an error a caller could mistake for a match. The final
/// comparison is constant-time over the encoded hash.
pub fn verify_password(password: &[u8], shadow_field: &str) -> bool {
    if check_password(password).is_err() {
        return false;
    }
    let Some(rest) = shadow_field.strip_prefix("$6$") else {
        return false;
    };
    let (rounds, rest) = match rest.strip_prefix("rounds=") {
        Some(after) => {
            let Some((digits, rest)) = after.split_once('$') else {
                return false;
            };
            // No leading zeros / signs: exactly the decimal
            // form libxcrypt writes and accepts.
            if digits.is_empty()
                || !digits.bytes().all(|b| b.is_ascii_digit())
                || (digits.len() > 1 && digits.starts_with('0'))
            {
                return false;
            }
            let Ok(rounds) = digits.parse::<u32>() else {
                return false;
            };
            (rounds, rest)
        }
        None => (5_000, rest),
    };
    if check_rounds(rounds).is_err() || rounds > MAX_VERIFY_ROUNDS {
        return false;
    }
    let Some((salt, encoded)) = rest.split_once('$') else {
        return false;
    };
    if check_salt(salt.as_bytes()).is_err()
        || encoded.len() != 86
        || !encoded.bytes().all(|b| ALPHABET.contains(&b))
    {
        return false;
    }
    let mut digest = crypt_digest(password, salt.as_bytes(), rounds);
    let computed = encode_digest(&digest);
    wipe(&mut digest);
    ct_eq(computed.as_bytes(), encoded.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known-answer vectors. The first two are Drepper's
    /// published SHA-512-crypt test vectors; every vector
    /// here was additionally cross-checked against the
    /// system libxcrypt (`crypt(3)` / `openssl passwd -6`)
    /// during development, so they pin glibc-verifiable
    /// output, not just self-consistency.
    #[test]
    fn known_answer_vectors() {
        // Published vector, default rounds (5000).
        assert_eq!(
            hash_password_with_salt(b"Hello world!", b"saltstring", 5_000).unwrap(),
            "$6$rounds=5000$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        );
        // Published vector, explicit rounds=10000.
        assert_eq!(
            hash_password_with_salt(b"Hello world!", b"saltstring", 10_000).unwrap(),
            "$6$rounds=10000$saltstring$buk9gc9MDdd3Z11.ZzxK8sKnFNbxNdTnCf.XHjjiTHcgFuFgkKvBQPLIaUn4Ixl3TLN8ZgCk52MPgbWjATwhH0"
        );
        // Password longer than the 64-byte digest (P-sequence
        // repetition and the A bit loop), 16-char salt,
        // minimum rounds.
        assert_eq!(
            hash_password_with_salt(&[b'a'; 100], b"0123456789abcdef", MIN_ROUNDS).unwrap(),
            "$6$rounds=1000$0123456789abcdef$jQ6bwegryDq1MRKq5EZuqcnOhQvGqSGFa6/y5sdYc7kbpWU8Gj5X9bQpu4IOu9uWIt/dHGrGqxFWMTaro0ZeC/"
        );
        // Salt exercising the full alphabet edges.
        assert_eq!(
            hash_password_with_salt(b"correct-horse-battery-staple", b"./Ab09zZ", 5_000)
                .unwrap(),
            "$6$rounds=5000$./Ab09zZ$2WjKUEoRcj1UevCblZSjolD3NCkvwEfy7J/duf6sSRMWETYlEPNxzbNl4uWzE.tYN0mIX1QiDAx1M7ytR4MI8."
        );
        // Non-ASCII password bytes hash as their UTF-8 bytes,
        // exactly as PAM would present them.
        assert_eq!(
            hash_password_with_salt("pässwörd-üñïçødé".as_bytes(), b"salty", MIN_ROUNDS)
                .unwrap(),
            "$6$rounds=1000$salty$neDrh1.sKpG0OT8fntQzQUlVVd.G6p2NywKxtVvr..Cp1.3CsKKYfKVS/qOExoM3B2OLRkqrsSzNn9FamJ60r0"
        );
    }

    #[test]
    fn verify_accepts_known_answers_and_rejects_wrong_password() {
        // Entry without rounds= means libxcrypt's 5000.
        assert!(verify_password(
            b"Hello world!",
            "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        ));
        assert!(verify_password(
            b"Hello world!",
            "$6$rounds=10000$saltstring$buk9gc9MDdd3Z11.ZzxK8sKnFNbxNdTnCf.XHjjiTHcgFuFgkKvBQPLIaUn4Ixl3TLN8ZgCk52MPgbWjATwhH0"
        ));
        assert!(!verify_password(
            b"Hello world?",
            "$6$rounds=10000$saltstring$buk9gc9MDdd3Z11.ZzxK8sKnFNbxNdTnCf.XHjjiTHcgFuFgkKvBQPLIaUn4Ixl3TLN8ZgCk52MPgbWjATwhH0"
        ));
        // Locked / pending / malformed entries never verify.
        for field in [
            "!",
            "!CRABBY-PASSWORD-PENDING",
            "*",
            "",
            "$6$",
            "$6$saltstring$tooshort",
            "$6$rounds=999$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
            "$6$rounds=010000$saltstring$buk9gc9MDdd3Z11.ZzxK8sKnFNbxNdTnCf.XHjjiTHcgFuFgkKvBQPLIaUn4Ixl3TLN8ZgCk52MPgbWjATwhH0",
            "$6$rounds=10000$bad:salt$buk9gc9MDdd3Z11.ZzxK8sKnFNbxNdTnCf.XHjjiTHcgFuFgkKvBQPLIaUn4Ixl3TLN8ZgCk52MPgbWjATwhH0",
            "$y$j9T$saltsaltsaltsalt$hashhashhash",
        ] {
            assert!(!verify_password(b"Hello world!", field), "{field}");
        }
    }

    #[test]
    fn refusal_paths_fail_closed() {
        assert_eq!(hash_password(b""), Err(ShadowCryptError::EmptyPassword));
        assert_eq!(
            hash_password(&vec![b'x'; MAX_PASSWORD_BYTES + 1]),
            Err(ShadowCryptError::PasswordTooLong)
        );
        for bad in [&b"has\0nul"[..], b"has\nnewline", b"has\rcr"] {
            assert_eq!(
                hash_password(bad),
                Err(ShadowCryptError::PasswordControlByte)
            );
        }
        // Salt: empty, overlong (never truncated), and
        // out-of-alphabet all refuse.
        for salt in [&b""[..], b"0123456789abcdefg", b"bad:salt", b"bad$salt"] {
            assert_eq!(
                hash_password_with_salt(b"password-123", salt, 5_000),
                Err(ShadowCryptError::InvalidSalt)
            );
        }
        // Rounds bounds refuse rather than clamp.
        for rounds in [0, MIN_ROUNDS - 1, MAX_ROUNDS + 1, u32::MAX] {
            assert_eq!(
                hash_password_with_salt(b"password-123", b"saltstring", rounds),
                Err(ShadowCryptError::RoundsOutOfRange)
            );
        }
        // Boundary values are accepted.
        assert!(hash_password_with_salt(b"password-123", b"s", MIN_ROUNDS).is_ok());
        assert!(
            hash_password_with_salt(&vec![b'x'; MAX_PASSWORD_BYTES], b"salt", MIN_ROUNDS).is_ok()
        );
    }

    #[test]
    fn random_salt_hash_verifies_and_differs_per_call() {
        let one = hash_password(b"correct-horse-battery").unwrap();
        let two = hash_password(b"correct-horse-battery").unwrap();
        // Fresh salt per call: entries differ, both verify,
        // and the shape is exactly the documented field.
        assert_ne!(one, two);
        // One full verify at production rounds (wrong-password
        // rejection is pinned by the known-answer tests; each
        // default-round hash is deliberately expensive).
        assert!(verify_password(b"correct-horse-battery", &one));
        for entry in [&one, &two] {
            let prefix = format!("$6$rounds={DEFAULT_ROUNDS}$");
            let rest = entry.strip_prefix(&prefix).expect("rounds prefix");
            let (salt, encoded) = rest.split_once('$').expect("salt separator");
            assert_eq!(salt.len(), SALT_CHARS);
            assert!(salt.bytes().all(|b| ALPHABET.contains(&b)));
            assert_eq!(encoded.len(), 86);
            // The plaintext never appears in the entry.
            assert!(!entry.contains("correct-horse"));
        }
    }

    #[test]
    fn chief1241_verify_refuses_hostile_rounds_without_hashing() {
        let encoded = "a".repeat(86);
        // At the libxcrypt maximum and just past the verify
        // bound: refused immediately (this test returning
        // at all is the proof no hashing happened).
        for rounds in [MAX_VERIFY_ROUNDS + 1, MAX_ROUNDS, u32::MAX] {
            let field = format!("$6$rounds={rounds}$saltstring${encoded}");
            assert!(!verify_password(b"Hello world!", &field), "rounds={rounds}");
        }
        // A real entry at ordinary rounds still verifies.
        let field = hash_password_with_salt(b"Hello world!", b"saltstring", 5_000).unwrap();
        assert!(verify_password(b"Hello world!", &field));
    }
}
