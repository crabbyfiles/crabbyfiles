//! Passkey / WebAuthn model: ceremony options, authenticator-data
//! and client-data parsing, a credential registry, clone
//! detection via signature counters, and the backend seam.
//!
//! What is real here:
//! - `PublicKeyCredentialCreationOptions` / `...RequestOptions`
//!   builders with WebAuthn validation rules (challenge length,
//!   RP id shape, timeout bounds, algorithm preferences).
//! - A strict parser for authenticator data (WebAuthn §6.1):
//!   rpIdHash, flags (UP/UV/BE/BS/AT/ED), signCount, and the
//!   attested-credential-data prefix (AAGUID + credential id).
//! - A `clientDataJSON` builder/parser with type/challenge/origin
//!   validation (WebAuthn §7.1/§7.2 steps that do not need crypto).
//! - Base64url (RFC 4648 §5, unpadded) encode/decode, the encoding
//!   WebAuthn JSON uses for ids and challenges.
//! - A credential registry (register/list/revoke, last-used,
//!   sign-counter regression = possible cloned authenticator).
//! - A ceremony state machine with challenge expiry, bound to
//!   the exact options it was issued from (RP, challenge,
//!   user, allow/exclude lists, algorithms, UV policy).
//!   [`Ceremony::complete_assertion`] verifies an assertion
//!   against the *registered* credential's stored COSE key —
//!   never a caller-supplied key — and
//!   [`Ceremony::complete_registration`] registers only the
//!   attested credential answering the issued creation
//!   options, under the ceremony's user/RP identity.
//!
//! - COSE_Key parsing (strict CBOR subset: EC2/P-256, OKP/
//!   Ed25519, RSA) and assertion signature verification
//!   ([`verify_assertion_signature`]: ES256, EdDSA and RS256
//!   over `authenticatorData || SHA-256(clientDataJSON)`, via
//!   `foundation`'s ECDSA/Ed25519/RSA verifiers). Attested
//!   credential data is split from authenticator extensions by
//!   the CBOR parser, so extension bytes can never be mistaken
//!   for key material.
//!
//! What is deliberately NOT here (honest stubs, fail closed):
//! - No CTAP2 transport, no platform authenticator integration
//!   (Windows Hello / Touch ID / Android), and no attestation
//!   statement verification (fmt/attStmt trust chains).
//!   [`UnavailablePasskeyBackend`] therefore returns
//!   `BackendUnavailable` for every ceremony. Verification of
//!   an assertion presented by a real backend is real; obtaining
//!   one still needs that backend, so nothing here can make a
//!   caller believe a passkey sign-in succeeded on its own.
//! All timestamps are caller-supplied Unix seconds so ceremony
//! expiry is deterministic in tests.

/// Minimum challenge length (WebAuthn recommends at least 16
/// bytes from a CSPRNG; the caller supplies the randomness).
pub const MIN_CHALLENGE_LEN: usize = 16;
pub const DEFAULT_TIMEOUT_MS: u64 = 60_000;
pub const MAX_TIMEOUT_MS: u64 = 600_000;
/// Bounds for every caller/peer-supplied collection and string.
/// WebAuthn objects are small; anything larger is hostile or a bug
/// and must not drive unbounded allocation on a login surface.
pub const MAX_CHALLENGE_LEN: usize = 256;
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;
pub const MAX_CREDENTIALS: usize = 256;
pub const MAX_AUTHENTICATOR_DATA_LEN: usize = 64 * 1024;
pub const MAX_CLIENT_DATA_LEN: usize = 16 * 1024;
pub const MAX_BASE64URL_LEN: usize = 16 * 1024;
pub const MAX_NAME_LEN: usize = 256;

/// Best-effort wipe of secret/identity bytes before the
/// allocation is freed (challenge, user handle, signature).
/// Volatile writes so the compiler cannot elide them as
/// dead stores; copies a caller made through the public
/// fields or `Clone` are the caller's to wipe.
fn wipe_bytes(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: uniquely borrowed byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}
fn wipe_vec(bytes: &mut Vec<u8>) {
    wipe_bytes(bytes);
    bytes.clear();
}
fn wipe_string(text: &mut String) {
    // SAFETY: uniquely borrowed bytes; zeroing ASCII/UTF-8
    // bytes in place keeps the buffer valid (NUL is a scalar)
    // and the string is cleared immediately after.
    wipe_bytes(unsafe { text.as_bytes_mut() });
    text.clear();
}

// ------------------------------------------------------------ base64url

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        let chars = chunk.len() + 1;
        for i in 0..4 {
            if i < chars {
                out.push(B64URL[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
            }
        }
    }
    out
}

pub fn base64url_decode(text: &str) -> Result<Vec<u8>, PasskeyError> {
    if text.len() > MAX_BASE64URL_LEN {
        return Err(PasskeyError::Malformed("base64url input too long".into()));
    }
    // WebAuthn JSON is unpadded base64url: accepting both
    // `Zg` and `Zg==` gives one byte string two accepted
    // encodings, which string-keyed stores see as two ids.
    if text.contains('=') {
        return Err(PasskeyError::Malformed(
            "base64url padding is not accepted".into(),
        ));
    }
    let cleaned = text;
    if cleaned.len() % 4 == 1 {
        return Err(PasskeyError::Malformed("base64url length mod 4 = 1".into()));
    }
    let mut values = Vec::with_capacity(cleaned.len());
    for c in cleaned.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(PasskeyError::Malformed("character is not base64url".into())),
        };
        values.push(value);
    }
    // Non-canonical trailing bits (e.g. "Zh" for "f") are refused:
    // one byte string must have exactly one accepted encoding.
    if let Some(&last) = values.last() {
        let spare_bits = match values.len() % 4 {
            2 => 4,
            3 => 2,
            _ => 0,
        };
        if spare_bits > 0 && last & ((1u8 << spare_bits) - 1) != 0 {
            return Err(PasskeyError::Malformed(
                "base64url trailing bits are not zero".into(),
            ));
        }
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        let mut acc: u32 = 0;
        for &v in chunk {
            acc = (acc << 6) | v as u32;
        }
        acc <<= 6 * (4 - chunk.len());
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Ok(out)
}

// ------------------------------------------------------------ errors

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasskeyError {
    Validation(String),
    Malformed(String),
    /// No authenticator backend exists in this build. Fail closed:
    /// this is never a successful ceremony and never a wrong
    /// credential.
    BackendUnavailable,
    /// The step is modeled but not implemented (attestation
    /// statement verification). Never treat as success.
    NotImplemented(&'static str),
    /// Signature did not verify against the COSE public key.
    SignatureInvalid,
    /// Sign counter regressed after a *valid* signature:
    /// possible cloned authenticator. Distinct so callers can
    /// trigger clone response without string matching; safe to
    /// distinguish because it only follows signature proof.
    PossibleClone {
        previous: u32,
        presented: u32,
    },
    Expired,
    WrongCeremonyState(String),
}

impl std::fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PasskeyError::Validation(m) => write!(f, "invalid passkey options: {m}"),
            PasskeyError::Malformed(m) => write!(f, "malformed WebAuthn data: {m}"),
            PasskeyError::BackendUnavailable => {
                write!(f, "no passkey authenticator backend in this build")
            }
            PasskeyError::NotImplemented(what) => write!(f, "not implemented: {what}"),
            PasskeyError::SignatureInvalid => write!(f, "passkey signature did not verify"),
            PasskeyError::PossibleClone { .. } => {
                write!(f, "sign counter regressed; possible cloned authenticator")
            }
            PasskeyError::Expired => write!(f, "passkey ceremony challenge expired"),
            PasskeyError::WrongCeremonyState(m) => write!(f, "ceremony state error: {m}"),
        }
    }
}
impl std::error::Error for PasskeyError {}

pub type PasskeyResult<T> = Result<T, PasskeyError>;

// ------------------------------------------------------------ option types

/// COSE algorithm identifiers (WebAuthn §5.3 / COSE registry).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoseAlgorithm {
    /// ECDSA with P-256 and SHA-256. The passkey default.
    Es256,
    /// EdDSA (Ed25519).
    EdDsa,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (Windows Hello legacy).
    Rs256,
}

impl CoseAlgorithm {
    pub fn cose_id(self) -> i64 {
        match self {
            CoseAlgorithm::Es256 => -7,
            CoseAlgorithm::EdDsa => -8,
            CoseAlgorithm::Rs256 => -257,
        }
    }
    pub fn from_cose_id(id: i64) -> Option<Self> {
        match id {
            -7 => Some(CoseAlgorithm::Es256),
            -8 => Some(CoseAlgorithm::EdDsa),
            -257 => Some(CoseAlgorithm::Rs256),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            CoseAlgorithm::Es256 => "ES256 (P-256)",
            CoseAlgorithm::EdDsa => "EdDSA (Ed25519)",
            CoseAlgorithm::Rs256 => "RS256",
        }
    }
    /// Whether this build can verify assertion signatures for
    /// the algorithm end to end (COSE_Key parse + verify).
    /// All three modeled algorithms can; obtaining an assertion
    /// still needs a platform authenticator backend.
    pub fn verification_available(self) -> bool {
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthenticatorTransport {
    Usb,
    Nfc,
    Ble,
    Internal,
    Hybrid,
}

impl AuthenticatorTransport {
    pub fn id(self) -> &'static str {
        match self {
            AuthenticatorTransport::Usb => "usb",
            AuthenticatorTransport::Nfc => "nfc",
            AuthenticatorTransport::Ble => "ble",
            AuthenticatorTransport::Internal => "internal",
            AuthenticatorTransport::Hybrid => "hybrid",
        }
    }
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "usb" => Some(Self::Usb),
            "nfc" => Some(Self::Nfc),
            "ble" => Some(Self::Ble),
            "internal" => Some(Self::Internal),
            "hybrid" => Some(Self::Hybrid),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            AuthenticatorTransport::Usb => "USB security key",
            AuthenticatorTransport::Nfc => "NFC security key",
            AuthenticatorTransport::Ble => "Bluetooth security key",
            AuthenticatorTransport::Internal => "This device",
            AuthenticatorTransport::Hybrid => "Phone (QR / hybrid)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserVerification {
    Required,
    Preferred,
    Discouraged,
}

impl UserVerification {
    pub fn id(self) -> &'static str {
        match self {
            UserVerification::Required => "required",
            UserVerification::Preferred => "preferred",
            UserVerification::Discouraged => "discouraged",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationPreference {
    None,
    Indirect,
    Direct,
    Enterprise,
}

impl AttestationPreference {
    pub fn id(self) -> &'static str {
        match self {
            AttestationPreference::None => "none",
            AttestationPreference::Indirect => "indirect",
            AttestationPreference::Direct => "direct",
            AttestationPreference::Enterprise => "enterprise",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthenticatorAttachment {
    Platform,
    CrossPlatform,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelyingParty {
    /// Effective domain, e.g. `example.com`. No scheme, no port,
    /// no path (WebAuthn RP ID rules).
    pub id: String,
    pub name: String,
}

impl RelyingParty {
    pub fn validate(&self) -> PasskeyResult<()> {
        let id = &self.id;
        if id.is_empty() || id.len() > 253 {
            return Err(PasskeyError::Validation("RP id length".into()));
        }
        if id.contains("://") || id.contains('/') || id.contains(':') || id.contains('@') {
            return Err(PasskeyError::Validation(
                "RP id must be a bare domain (no scheme, port or path)".into(),
            ));
        }
        if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
            return Err(PasskeyError::Validation("RP id has empty labels".into()));
        }
        if !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        {
            return Err(PasskeyError::Validation(
                "RP id must be a lowercase ASCII domain (punycode for IDN)".into(),
            ));
        }
        for label in id.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
            {
                return Err(PasskeyError::Validation(
                    "RP id has an invalid DNS label".into(),
                ));
            }
        }
        // An IP literal or all-numeric name is not a registrable
        // domain and cannot be an RP id; "localhost" is the one
        // single-label exception (development secure context).
        let labels: Vec<&str> = id.split('.').collect();
        // The TLD must have a real TLD shape: at least two
        // letters, or an xn-- punycode label. A one-letter or
        // digit-bearing TLD ("example.c", "example.1a") is not
        // a registrable domain a browser would scope to.
        let tld_ok = labels.last().is_some_and(|tld| {
            tld.len() >= 2
                && (tld.bytes().all(|b| b.is_ascii_lowercase())
                    || tld.strip_prefix("xn--").is_some_and(|rest| {
                        !rest.is_empty()
                            && rest
                                .bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    }))
        });
        // Known public suffixes are not registrable domains:
        // RP "github.io" would scope-match every tenant.
        // This is a subset, not the full Public Suffix List;
        // the exact expected-origin binding at ceremony issue
        // is the primary defence.
        const PUBLIC_SUFFIXES: &[&str] = &[
            "github.io",
            "gitlab.io",
            "co.uk",
            "org.uk",
            "ac.uk",
            "com.au",
            "net.au",
            "co.jp",
            "com.br",
            "co.nz",
            "com.cn",
            "com.tw",
            "co.kr",
            "co.in",
            "com.mx",
            "com.sg",
            "com.hk",
            "appspot.com",
            "herokuapp.com",
            "netlify.app",
            "vercel.app",
            "pages.dev",
            "workers.dev",
            "s3.amazonaws.com",
            "azurewebsites.net",
            "cloudfront.net",
            "firebaseapp.com",
            "web.app",
            "blogspot.com",
            "run.app",
            "githubusercontent.com",
            "gitlab-pages.io",
            "bitbucket.io",
            "sourceforge.io",
            "herokuapp.com",
            "azureedge.net",
            "cloudapp.net",
            "trafficmanager.net",
            "firebaseio.com",
            "supabase.co",
            "fly.dev",
            "railway.app",
            "render.com",
            "deta.app",
            "glitch.me",
            "repl.co",
            "replit.app",
            "ngrok.io",
            "trycloudflare.com",
            "wordpress.com",
            "tumblr.com",
            "ghost.io",
            "surge.sh",
            "r2.dev",
            "deno.dev",
            "uk.com",
            "us.com",
            "eu.com",
            "de.com",
        ];
        if PUBLIC_SUFFIXES.contains(&id.as_str()) {
            return Err(PasskeyError::Validation(
                "RP id must be a registrable domain, not a public suffix".into(),
            ));
        }
        // Reserved TLDs (RFC 2606/6761) are not registrable
        // RP ids; foo.localhost/example.test scope-match
        // tenants that do not exist as one principal.
        if id != "localhost"
            && matches!(
                labels.last().copied(),
                Some(
                    "local"
                        | "test"
                        | "invalid"
                        | "onion"
                        | "localhost"
                        | "internal"
                        | "home"
                        | "corp"
                        | "lan"
                )
            )
        {
            return Err(PasskeyError::Validation("RP id uses a reserved TLD".into()));
        }
        if id != "localhost" && (labels.len() < 2 || !tld_ok) {
            return Err(PasskeyError::Validation(
                "RP id must be a domain name, not an IP or single label".into(),
            ));
        }
        validate_display_name(&self.name, "RP name")?;
        Ok(())
    }
    /// Whether an origin (`https://login.example.com`) is within
    /// this RP id's scope: host equals the RP id or is a subdomain
    /// of it, over HTTPS (or http on localhost for development,
    /// matching WebAuthn secure-context rules).
    pub fn origin_in_scope(&self, origin: &str) -> bool {
        // An invalid RP id (bare TLD, IP, uppercase, empty name)
        // puts nothing in scope: without this, rp "com" would
        // scope-match every .com origin.
        if self.validate().is_err() {
            return false;
        }
        // A serialized origin is exactly scheme "://" host [":" port]:
        // no userinfo, path, query, fragment, backslash or percent
        // tricks. Anything else is not an origin a browser produced
        // and is refused rather than reinterpreted.
        if origin.len() > 512
            || origin
                .chars()
                .any(|c| c.is_control() || crate::is_format_spoof(c) || c == '\\' || c == '%')
        {
            return false;
        }
        let Some((scheme, authority)) = origin.split_once("://") else {
            return false;
        };
        if authority.is_empty() || authority.contains(['/', '?', '#', '@', ' ', '\t']) {
            return false;
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if let Some(port) = port {
            // Canonical decimal port, no leading zeros, in range;
            // the default port must be omitted in a serialized
            // origin, so an explicit one is non-canonical input.
            if port.is_empty()
                || (port.len() > 1 && port.starts_with('0'))
                || !port.bytes().all(|b| b.is_ascii_digit())
            {
                return false;
            }
            match port.parse::<u32>() {
                Ok(443) if scheme == "https" => return false,
                Ok(80) if scheme == "http" => return false,
                Ok(1..=65535) => {}
                _ => return false,
            }
        }
        // A serialized origin's host is lowercase canonical;
        // an uppercase host is non-canonical input, refused
        // rather than case-repaired into scope.
        if host.is_empty()
            || host.ends_with('.')
            || !host.is_ascii()
            || host.bytes().any(|b| b.is_ascii_uppercase())
        {
            return false;
        }
        let host = host.to_string();
        let rp = self.id.clone();
        if (RelyingParty {
            id: host.clone(),
            name: "x".into(),
        })
        .validate()
        .is_err()
        {
            return false;
        }
        let host_ok = host == rp || host.ends_with(&format!(".{rp}"));
        if !host_ok {
            return false;
        }
        scheme == "https" || (scheme == "http" && host == "localhost" && rp == "localhost")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CredentialDescriptor {
    pub id: Vec<u8>,
    pub transports: Vec<AuthenticatorTransport>,
}

impl std::fmt::Debug for CredentialDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Credential ids are identifiers, not log material:
        // a hand-built descriptor may also carry an uncapped
        // id that must not flood a log line whole.
        f.debug_struct("CredentialDescriptor")
            .field("id_len", &self.id.len())
            .field("transports", &self.transports)
            .finish()
    }
}

impl CredentialDescriptor {
    pub fn id_base64url(&self) -> String {
        base64url_encode(&self.id)
    }
}

fn validate_challenge(challenge: &[u8]) -> PasskeyResult<()> {
    if challenge.len() < MIN_CHALLENGE_LEN || challenge.len() > MAX_CHALLENGE_LEN {
        return Err(PasskeyError::Validation(format!(
            "challenge must be {MIN_CHALLENGE_LEN}..={MAX_CHALLENGE_LEN} bytes from a CSPRNG"
        )));
    }
    // A constant challenge is not a challenge: it proves the
    // caller did not use a CSPRNG (or zeroed the buffer).
    if challenge.iter().all(|b| *b == challenge[0]) {
        return Err(PasskeyError::Validation(
            "challenge is constant; it must come from a CSPRNG".into(),
        ));
    }
    // Sequential / arithmetic / short-period challenges are
    // predictable however long they are: a CSPRNG output
    // does not look like 0,1,2,... or ABABAB...
    let diff = challenge[1].wrapping_sub(challenge[0]);
    if challenge
        .windows(2)
        .all(|w| w[1].wrapping_sub(w[0]) == diff)
    {
        return Err(PasskeyError::Validation(
            "challenge is sequential; it must come from a CSPRNG".into(),
        ));
    }
    // Sparse challenges (timestamp/counter padded with
    // zeros, one nonzero byte) carry a handful of entropy
    // bits however long they are: a CSPRNG output has many
    // distinct byte values and no dominant byte.
    let mut counts = [0usize; 256];
    for b in challenge {
        counts[usize::from(*b)] += 1;
    }
    let distinct = counts.iter().filter(|c| **c > 0).count();
    let dominant = counts.iter().copied().max().unwrap_or(0);
    if distinct < 8 || dominant * 2 > challenge.len() {
        return Err(PasskeyError::Validation(
            "challenge is sparse; it must come from a CSPRNG".into(),
        ));
    }
    // Any exact repetition, not just short periods: a
    // 16-byte block duplicated to 32 bytes carries 16 bytes
    // of entropy however the length looks. Bounded by the
    // 256-byte cap, so the quadratic scan is trivial.
    for period in 1..=challenge.len() / 2 {
        if challenge
            .iter()
            .enumerate()
            .all(|(i, b)| *b == challenge[i % period])
        {
            return Err(PasskeyError::Validation(
                "challenge is periodic; it must come from a CSPRNG".into(),
            ));
        }
    }
    Ok(())
}

fn validate_display_name(name: &str, what: &str) -> PasskeyResult<()> {
    // Cap first: trim/contains scans over a hostile-sized name
    // are work the cap exists to prevent.
    if name.len() > MAX_NAME_LEN {
        return Err(PasskeyError::Validation(format!(
            "{what} must be 1..={MAX_NAME_LEN} bytes without control/format characters"
        )));
    }
    // Canonical spacing: padded or double-spaced names are
    // not the identity the user registered.
    if name.trim() != name
        || name.contains("  ")
        || name.trim().is_empty()
        || !name.chars().any(|c| c.is_alphanumeric())
        || name
            .chars()
            .any(|c| c.is_control() || crate::is_format_spoof(c))
    {
        return Err(PasskeyError::Validation(format!(
            "{what} must be 1..={MAX_NAME_LEN} bytes without control/format characters"
        )));
    }
    Ok(())
}

fn validate_user_id(user_id: &[u8]) -> PasskeyResult<()> {
    // Opaque handle, not an email/PII and not control text:
    // discoverable credentials store it on the authenticator.
    if user_id.is_empty()
        || user_id.len() > 64
        || std::str::from_utf8(user_id).is_ok_and(|s| {
            // Email-shaped PII, not binary opaque handles
            // (which may legitimately contain low bytes).
            s.split_once('@')
                .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
                || s.chars().any(crate::is_format_spoof)
        })
    {
        return Err(PasskeyError::Validation(
            "user id must be 1..=64 opaque bytes (not an email)".into(),
        ));
    }
    Ok(())
}

fn validate_descriptors(list: &[CredentialDescriptor], what: &str) -> PasskeyResult<()> {
    if list.len() > MAX_CREDENTIALS {
        return Err(PasskeyError::Validation(format!(
            "{what} exceeds {MAX_CREDENTIALS} credentials"
        )));
    }
    for (i, d) in list.iter().enumerate() {
        if d.id.is_empty() || d.id.len() > MAX_CREDENTIAL_ID_LEN {
            return Err(PasskeyError::Validation(format!(
                "{what} credential id length out of range"
            )));
        }
        if list[..i].iter().any(|o| o.id == d.id) {
            return Err(PasskeyError::Validation(format!(
                "{what} contains a duplicate credential id"
            )));
        }
        if d.transports.len() > 5 {
            return Err(PasskeyError::Validation(
                "too many authenticator transports".into(),
            ));
        }
        for (j, t) in d.transports.iter().enumerate() {
            if d.transports[..j].contains(t) {
                return Err(PasskeyError::Validation(
                    "duplicate authenticator transport".into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_timeout(timeout_ms: u64) -> PasskeyResult<()> {
    // Whole-second ceremony clock: sub-second timeouts are
    // unenforceable and would silently gain <1s grace.
    if timeout_ms < 1000 || timeout_ms > MAX_TIMEOUT_MS || timeout_ms % 1000 != 0 {
        return Err(PasskeyError::Validation(format!(
            "timeout must be 1000..={MAX_TIMEOUT_MS} ms"
        )));
    }
    Ok(())
}

/// Registration ceremony options (WebAuthn §5.4), validated.
#[derive(Clone, PartialEq, Eq)]
pub struct CreationOptions {
    pub rp: RelyingParty,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub challenge: Vec<u8>,
    pub algorithms: Vec<CoseAlgorithm>,
    pub timeout_ms: u64,
    pub attestation: AttestationPreference,
    pub user_verification: UserVerification,
    pub attachment: Option<AuthenticatorAttachment>,
    /// Discoverable-credential (passkey) preference: true asks
    /// for a resident key so sign-in needs no username first.
    pub discoverable: bool,
    pub exclude_credentials: Vec<CredentialDescriptor>,
}

impl std::fmt::Debug for CreationOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreationOptions")
            .field("rp_id", &self.rp.id)
            .field("user_id", &"<redacted>")
            .field("challenge", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Drop for CreationOptions {
    fn drop(&mut self) {
        // The options retain a challenge/user copy after a
        // ceremony is issued from them; wiping the ceremony
        // alone would leave this copy in freed heap.
        wipe_vec(&mut self.challenge);
        wipe_vec(&mut self.user_id);
        wipe_string(&mut self.user_name);
        wipe_string(&mut self.user_display_name);
        for descriptor in &mut self.exclude_credentials {
            wipe_vec(&mut descriptor.id);
        }
    }
}

impl CreationOptions {
    pub fn new(
        rp: RelyingParty,
        user_id: Vec<u8>,
        user_name: &str,
        challenge: Vec<u8>,
    ) -> PasskeyResult<Self> {
        if user_name.len() > MAX_NAME_LEN {
            return Err(PasskeyError::Validation("user name too long".into()));
        }
        let opts = Self {
            rp,
            user_id,
            user_name: user_name.to_string(),
            user_display_name: user_name.to_string(),
            challenge,
            algorithms: vec![CoseAlgorithm::Es256, CoseAlgorithm::EdDsa],
            timeout_ms: DEFAULT_TIMEOUT_MS,
            attestation: AttestationPreference::None,
            user_verification: UserVerification::Preferred,
            attachment: None,
            discoverable: true,
            exclude_credentials: Vec::new(),
        };
        opts.validate()?;
        Ok(opts)
    }
    pub fn validate(&self) -> PasskeyResult<()> {
        self.rp.validate()?;
        validate_challenge(&self.challenge)?;
        validate_timeout(self.timeout_ms)?;
        validate_user_id(&self.user_id)?;
        validate_display_name(&self.user_name, "user name")?;
        validate_display_name(&self.user_display_name, "user display name")?;
        if self.algorithms.is_empty() || self.algorithms.len() > 8 {
            return Err(PasskeyError::Validation(
                "1..=8 COSE algorithms are required".into(),
            ));
        }
        for (i, a) in self.algorithms.iter().enumerate() {
            if self.algorithms[..i].contains(a) {
                return Err(PasskeyError::Validation("duplicate COSE algorithm".into()));
            }
        }
        validate_descriptors(&self.exclude_credentials, "excludeCredentials")?;
        Ok(())
    }
    pub fn challenge_base64url(&self) -> String {
        base64url_encode(&self.challenge)
    }
}

/// Authentication ceremony options (WebAuthn §5.5), validated.
/// An empty `allow_credentials` means discoverable-credential
/// (usernameless) flow.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestOptions {
    pub rp_id: String,
    pub challenge: Vec<u8>,
    pub timeout_ms: u64,
    pub user_verification: UserVerification,
    pub allow_credentials: Vec<CredentialDescriptor>,
}

impl std::fmt::Debug for RequestOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestOptions")
            .field("rp_id", &self.rp_id)
            .field("challenge", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Drop for RequestOptions {
    fn drop(&mut self) {
        wipe_vec(&mut self.challenge);
        for descriptor in &mut self.allow_credentials {
            wipe_vec(&mut descriptor.id);
        }
    }
}

impl RequestOptions {
    pub fn new(rp_id: &str, challenge: Vec<u8>) -> PasskeyResult<Self> {
        if rp_id.len() > 253 {
            return Err(PasskeyError::Validation("RP id length".into()));
        }
        let opts = Self {
            rp_id: rp_id.to_string(),
            challenge,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            user_verification: UserVerification::Preferred,
            allow_credentials: Vec::new(),
        };
        opts.validate()?;
        Ok(opts)
    }
    pub fn validate(&self) -> PasskeyResult<()> {
        RelyingParty {
            id: self.rp_id.clone(),
            name: "x".into(),
        }
        .validate()?;
        validate_challenge(&self.challenge)?;
        validate_timeout(self.timeout_ms)?;
        validate_descriptors(&self.allow_credentials, "allowCredentials")
    }
    pub fn is_discoverable_flow(&self) -> bool {
        self.allow_credentials.is_empty()
    }
}

// ------------------------------------------------------------ COSE keys

/// A parsed COSE_Key (RFC 9052) for the modeled algorithms.
/// Coordinates/keys are exact-length; RSA modulus is bounded.
#[derive(Clone, PartialEq, Eq)]
pub enum CosePublicKey {
    /// EC2, curve P-256 (kty 2, crv 1).
    Ec2 { x: [u8; 32], y: [u8; 32] },
    /// OKP, curve Ed25519 (kty 1, crv 6).
    Okp { x: [u8; 32] },
    /// RSA (kty 3): modulus and exponent, big-endian.
    Rsa { n: Vec<u8>, e: Vec<u8> },
}

impl std::fmt::Debug for CosePublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Public, but a fingerprint and (RSA) up to 512 bytes
        // of log flood; the algorithm is the useful part.
        let (variant, key_len) = match self {
            CosePublicKey::Ec2 { .. } => ("Ec2", 64),
            CosePublicKey::Okp { .. } => ("Okp", 32),
            CosePublicKey::Rsa { n, .. } => ("Rsa", n.len()),
        };
        f.debug_struct("CosePublicKey")
            .field("variant", &variant)
            .field("algorithm", &self.algorithm())
            .field("key_len", &key_len)
            .finish()
    }
}

impl CosePublicKey {
    pub fn algorithm(&self) -> CoseAlgorithm {
        match self {
            CosePublicKey::Ec2 { .. } => CoseAlgorithm::Es256,
            CosePublicKey::Okp { .. } => CoseAlgorithm::EdDsa,
            CosePublicKey::Rsa { .. } => CoseAlgorithm::Rs256,
        }
    }
}

/// Strict CBOR reader for the COSE_Key subset: definite-length
/// maps with integer keys and integer/byte-string values only.
/// Indefinite lengths, floats, tags, text keys, duplicate keys
/// and non-canonical (overlong) integer/length encodings are
/// refused — a login surface does not accept creative encodings
/// of key material.
struct CborReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> CborReader<'a> {
    fn byte(&mut self) -> PasskeyResult<u8> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| PasskeyError::Malformed("CBOR truncated".into()))?;
        self.pos += 1;
        Ok(b)
    }
    /// Head: (major type, argument). Rejects indefinite (31),
    /// reserved (28..=30) and overlong encodings.
    fn head(&mut self) -> PasskeyResult<(u8, u64)> {
        let first = self.byte()?;
        let (major, info) = (first >> 5, first & 0x1f);
        let arg = match info {
            0..=23 => info as u64,
            24 => {
                let v = self.byte()? as u64;
                if v < 24 {
                    return Err(PasskeyError::Malformed("CBOR overlong encoding".into()));
                }
                v
            }
            25 | 26 | 27 => {
                let n = 1usize << (info - 24);
                let mut v: u64 = 0;
                for _ in 0..n {
                    v = (v << 8) | self.byte()? as u64;
                }
                let min = match info {
                    25 => 256,
                    26 => 65_536,
                    _ => 4_294_967_296,
                };
                if v < min {
                    return Err(PasskeyError::Malformed("CBOR overlong encoding".into()));
                }
                v
            }
            _ => {
                return Err(PasskeyError::Malformed(
                    "CBOR indefinite/reserved length".into(),
                ))
            }
        };
        Ok((major, arg))
    }
    fn int(&mut self) -> PasskeyResult<i64> {
        let (major, arg) = self.head()?;
        match major {
            0 => i64::try_from(arg)
                .map_err(|_| PasskeyError::Malformed("CBOR integer out of range".into())),
            1 => {
                let v = i64::try_from(arg)
                    .map_err(|_| PasskeyError::Malformed("CBOR integer out of range".into()))?;
                Ok(-1 - v)
            }
            _ => Err(PasskeyError::Malformed("CBOR expected integer".into())),
        }
    }
    fn bytes(&mut self) -> PasskeyResult<&'a [u8]> {
        let (major, len) = self.head()?;
        if major != 2 {
            return Err(PasskeyError::Malformed("CBOR expected byte string".into()));
        }
        let len = usize::try_from(len)
            .map_err(|_| PasskeyError::Malformed("CBOR byte string too long".into()))?;
        if len > 4096
            || self
                .pos
                .checked_add(len)
                .is_none_or(|end| end > self.bytes.len())
        {
            return Err(PasskeyError::Malformed(
                "CBOR byte string overruns input".into(),
            ));
        }
        let out = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }
    /// Skip one value of the subset authenticators actually emit
    /// in COSE maps / extension maps (ints, byte/text strings,
    /// arrays, maps, booleans/null), bounded in depth and size.
    fn skip(&mut self, depth: usize) -> PasskeyResult<()> {
        if depth > 8 {
            return Err(PasskeyError::Malformed("CBOR nesting too deep".into()));
        }
        // Major 7 is only false/true/null here, in their
        // one-byte forms. `head` alone cannot tell those from
        // a float whose bit pattern is 20..=23 (0xf9 0x0014 is
        // a float16, not `false`) or an unassigned simple
        // value; accepting either is a parser differential.
        // `undefined` (0xf7) is not authenticator output.
        if self
            .bytes
            .get(self.pos)
            .is_some_and(|b| b >> 5 == 7 && !(0xf4..=0xf6).contains(b))
        {
            return Err(PasskeyError::Malformed("CBOR type not allowed here".into()));
        }
        let (major, arg) = self.head()?;
        match major {
            0 | 1 => Ok(()),
            2 | 3 => {
                let len = usize::try_from(arg)
                    .map_err(|_| PasskeyError::Malformed("CBOR string too long".into()))?;
                if len > 65_536
                    || self
                        .pos
                        .checked_add(len)
                        .is_none_or(|end| end > self.bytes.len())
                {
                    return Err(PasskeyError::Malformed("CBOR string overruns input".into()));
                }
                // CBOR text strings are UTF-8 by definition;
                // invalid bytes are malformed, not opaque text
                // another parser might read differently.
                if major == 3 && std::str::from_utf8(&self.bytes[self.pos..self.pos + len]).is_err()
                {
                    return Err(PasskeyError::Malformed(
                        "CBOR text string is not valid UTF-8".into(),
                    ));
                }
                self.pos += len;
                Ok(())
            }
            4 => {
                if arg > 256 {
                    return Err(PasskeyError::Malformed("CBOR array too large".into()));
                }
                for _ in 0..arg {
                    self.skip(depth + 1)?;
                }
                Ok(())
            }
            5 => {
                if arg > 256 {
                    return Err(PasskeyError::Malformed("CBOR map too large".into()));
                }
                // Duplicate keys are ambiguous (first-wins vs
                // last-wins parsers disagree). Encodings here
                // are canonical (overlong refused), so raw key
                // bytes identify the key exactly.
                let mut keys: Vec<&[u8]> = Vec::new();
                for _ in 0..arg {
                    // Map keys are scalars (int/byte/text):
                    // array/map/bool keys are unhashable or
                    // ambiguous in other CBOR consumers and
                    // never appear in authenticator extensions.
                    if self.bytes.get(self.pos).is_none_or(|b| b >> 5 > 3) {
                        return Err(PasskeyError::Malformed(
                            "CBOR map key is not a scalar".into(),
                        ));
                    }
                    let start = self.pos;
                    self.skip(depth + 1)?;
                    let key = &self.bytes[start..self.pos];
                    if keys.contains(&key) {
                        return Err(PasskeyError::Malformed("CBOR map has duplicate key".into()));
                    }
                    keys.push(key);
                    self.skip(depth + 1)?;
                }
                Ok(())
            }
            // Only false/true/null (one-byte forms checked
            // above); unassigned simple values and floats are
            // not authenticator output.
            7 if (20..=22).contains(&arg) => Ok(()),
            _ => Err(PasskeyError::Malformed("CBOR type not allowed here".into())),
        }
    }
}

/// Ed25519 public-key validity: canonical y, a decompressable
/// on-curve point, and not small-order (`[8]P` is not the
/// identity — the full torsion set, not a listed subset).
/// Small-order keys are forgeable under a lax verifier and
/// off-curve keys can never authenticate; both squat the
/// credential id if registered. Public-key arithmetic over
/// foundation's BigUint, mirroring the TLS SPKI policy.
fn ed25519_point_valid(bytes: &[u8; 32]) -> bool {
    use foundation::verify::BigUint;
    let p = BigUint::one().shl_bits(255).sub(&BigUint::from_u64(19));
    let sign = bytes[31] >> 7;
    let mut y_bytes = *bytes;
    y_bytes[31] &= 0x7f;
    let y = BigUint::from_le_bytes(&y_bytes);
    if y >= p {
        return false;
    }
    let d = p
        .sub(&BigUint::from_u64(121665))
        .modmul(&BigUint::from_u64(121666).modinv_prime(&p), &p);
    let mod_add = |a: &BigUint, b: &BigUint| a.add(b).rem(&p);
    let mod_sub = |a: &BigUint, b: &BigUint| a.add(&p).sub(&b.rem(&p)).rem(&p);
    // x² = (y² − 1) / (d·y² + 1)
    let y2 = y.modmul(&y, &p);
    let num = mod_sub(&y2, &BigUint::one());
    let den = mod_add(&d.modmul(&y2, &p), &BigUint::one());
    if den.is_zero() {
        return false;
    }
    let x2 = num.modmul(&den.modinv_prime(&p), &p);
    let exp = p.add(&BigUint::from_u64(3)).shr_bits(3);
    let mut x = x2.modpow(&exp, &p);
    if x.modmul(&x, &p) != x2 {
        let i = BigUint::from_u64(2).modpow(&p.sub(&BigUint::one()).shr_bits(2), &p);
        x = x.modmul(&i, &p);
        if x.modmul(&x, &p) != x2 {
            return false;
        }
    }
    if x.is_zero() && sign == 1 {
        return false;
    }
    if (x.bit(0) as u8) != sign {
        x = p.sub(&x);
    }
    // [8]P via three doublings in extended coordinates.
    #[derive(Clone)]
    struct Point {
        x: BigUint,
        y: BigUint,
        z: BigUint,
        t: BigUint,
    }
    let add = |a: &Point, b: &Point| -> Point {
        let aa = mod_sub(&a.y, &a.x).modmul(&mod_sub(&b.y, &b.x), &p);
        let bb = mod_add(&a.y, &a.x).modmul(&mod_add(&b.y, &b.x), &p);
        let c = BigUint::from_u64(2)
            .modmul(&d, &p)
            .modmul(&a.t, &p)
            .modmul(&b.t, &p);
        let dd = BigUint::from_u64(2).modmul(&a.z, &p).modmul(&b.z, &p);
        let e = mod_sub(&bb, &aa);
        let f = mod_sub(&dd, &c);
        let g = mod_add(&dd, &c);
        let h = mod_add(&bb, &aa);
        Point {
            x: e.modmul(&f, &p),
            y: g.modmul(&h, &p),
            t: e.modmul(&h, &p),
            z: f.modmul(&g, &p),
        }
    };
    let point = Point {
        t: x.modmul(&y, &p),
        x,
        y,
        z: BigUint::one(),
    };
    let doubled = add(&point, &point);
    let quadrupled = add(&doubled, &doubled);
    let octupled = add(&quadrupled, &quadrupled);
    if octupled.x.rem(&p).is_zero() && octupled.y.rem(&p) == octupled.z.rem(&p) {
        return false;
    }
    // Prime-subgroup membership [L]P = identity: a mixed
    // point [a]B + torsion passes the [8]P check yet is
    // forgeable with public a (e.g. B + order-2 point).
    let order = BigUint::from_be_bytes(&[
        0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x14, 0xde, 0xf9, 0xde, 0xa2, 0xf7,
        0x9c, 0xd6, 0x58, 0x12, 0x63, 0x1a, 0x5c, 0xf5, 0xd3, 0xed,
    ]);
    let mut acc = Point {
        x: BigUint::zero(),
        y: BigUint::one(),
        z: BigUint::one(),
        t: BigUint::zero(),
    };
    for i in (0..253).rev() {
        acc = add(&acc, &acc);
        if order.bit(i) {
            acc = add(&acc, &point);
        }
    }
    acc.x.rem(&p).is_zero() && acc.y.rem(&p) == acc.z.rem(&p)
}

/// RSA modulus shape beyond small factors: a prime modulus
/// (φ(n) = n−1 is public, so d is computable from the
/// public key alone) or a perfect square (√n factors it)
/// is forgeable however large. Miller–Rabin with fixed
/// bases: a prime passes every base, a genuine semiprime
/// passes only with negligible probability.
fn rsa_modulus_implausible(n: &[u8]) -> bool {
    use foundation::verify::BigUint;
    let modulus = BigUint::from_be_bytes(n);
    // Perfect square via Newton iteration from 2^ceil(bits/2).
    let mut root = BigUint::one().shl_bits(modulus.bit_len().div_ceil(2));
    loop {
        let next = root.add(&modulus.divmod(&root).0).shr_bits(1);
        if next >= root {
            break;
        }
        root = next;
    }
    if root.mul(&root) == modulus {
        return true;
    }
    // n − 1 = d · 2^s, d odd.
    let n_minus_1 = modulus.sub(&BigUint::one());
    let mut d = n_minus_1.clone();
    let mut s = 0usize;
    while d.is_even() {
        d = d.shr_bits(1);
        s += 1;
    }
    let probably_prime = [2u64, 3, 5].iter().all(|base| {
        let mut x = BigUint::from_u64(*base).modpow(&d, &modulus);
        if x == BigUint::one() || x == n_minus_1 {
            return true;
        }
        for _ in 1..s {
            x = x.modmul(&x, &modulus);
            if x == n_minus_1 {
                return true;
            }
        }
        false
    });
    probably_prime
}

fn bigint_gcd(a: &[u8], b: &[u8]) -> foundation::verify::BigUint {
    use foundation::verify::BigUint;
    let (mut x, mut y) = (BigUint::from_be_bytes(a), BigUint::from_be_bytes(b));
    while !y.is_zero() {
        let r = x.rem(&y);
        x = y;
        y = r;
    }
    x
}

/// Parse a COSE_Key, returning the key and bytes consumed (so
/// attested credential data can split key from extensions).
/// Unknown map entries are skipped strictly; required entries
/// must appear exactly once with exact shapes.
pub fn parse_cose_public_key(bytes: &[u8]) -> PasskeyResult<(CosePublicKey, usize)> {
    parse_cose_public_key_inner(bytes, true)
}

/// Structural parse of a key that already passed the full
/// validation when it entered the registry. Re-running the
/// Ed25519 subgroup / RSA primality-shape checks for every
/// registered credential on every registration, and again
/// on every assertion, would let one hostile ceremony burn
/// that work 256 times over; the registry has no mutation
/// path, so the validated-at-entry invariant holds. Never
/// use this for caller-supplied key material.
fn parse_cose_public_key_trusted(bytes: &[u8]) -> PasskeyResult<(CosePublicKey, usize)> {
    parse_cose_public_key_inner(bytes, false)
}

fn parse_cose_public_key_inner(
    bytes: &[u8],
    validate_key_strength: bool,
) -> PasskeyResult<(CosePublicKey, usize)> {
    // Input is capped at the authenticator-data cap:
    // attested data passes key+extensions within that bound,
    // and an unbounded direct input would let the CBOR skip
    // duplicate-key check run quadratically over megabytes
    // before the consumed-size cap below ever applies.
    if bytes.is_empty() || bytes.len() > MAX_AUTHENTICATOR_DATA_LEN {
        return Err(PasskeyError::Malformed(
            "COSE key size out of bounds".into(),
        ));
    }
    let mut r = CborReader { bytes, pos: 0 };
    let (major, count) = r.head()?;
    if major != 5 || count == 0 || count > 16 {
        return Err(PasskeyError::Malformed(
            "COSE key is not a small CBOR map".into(),
        ));
    }
    let (mut kty, mut alg, mut crv) = (None, None, None);
    let (mut neg1, mut neg2, mut neg3): (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>) =
        (None, None, None);
    let mut seen: Vec<i64> = Vec::new();
    for _ in 0..count {
        let key = r.int()?;
        if seen.contains(&key) {
            return Err(PasskeyError::Malformed(
                "COSE key has duplicate entry".into(),
            ));
        }
        seen.push(key);
        match key {
            1 => kty = Some(r.int()?),
            3 => alg = Some(r.int()?),
            // -1 is crv (int) for EC2/OKP but n (bytes) for RSA;
            // peek the major type to decide.
            -1 => {
                let peek = *r
                    .bytes
                    .get(r.pos)
                    .ok_or_else(|| PasskeyError::Malformed("CBOR truncated".into()))?;
                if peek >> 5 == 2 {
                    neg1 = Some(r.bytes()?.to_vec());
                } else {
                    crv = Some(r.int()?);
                }
            }
            -2 => neg2 = Some(r.bytes()?.to_vec()),
            -3 => neg3 = Some(r.bytes()?.to_vec()),
            _ => r.skip(0)?,
        }
    }
    let consumed = r.pos;
    if consumed > 4096 {
        return Err(PasskeyError::Malformed(
            "COSE key size out of bounds".into(),
        ));
    }
    // Label allowlist per key type: unknown entries (kid,
    // key_ops, x5c, and above all private parameters EC2/OKP
    // -4 `d`, RSA -4..-8 `p`/`q`/`dP`/`dQ`/`qInv`) must never
    // be accepted into a stored "public" key.
    let allowed: &[i64] = match kty {
        Some(2) => &[1, 3, -1, -2, -3],
        Some(1) | Some(3) => &[1, 3, -1, -2],
        _ => &[],
    };
    if seen.iter().any(|k| !allowed.contains(k)) {
        return Err(PasskeyError::Malformed(
            "COSE key carries a non-public-key parameter".into(),
        ));
    }
    let fixed32 = |v: Option<Vec<u8>>, what: &str| -> PasskeyResult<[u8; 32]> {
        v.and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .ok_or_else(|| PasskeyError::Malformed(format!("COSE {what} missing or not 32 bytes")))
    };
    let key = match kty {
        Some(2) => {
            if crv != Some(1) {
                return Err(PasskeyError::Malformed(
                    "COSE EC2 curve is not P-256".into(),
                ));
            }
            let x = fixed32(neg2, "EC2 x")?;
            let y = fixed32(neg3, "EC2 y")?;
            // On-curve now, not at first assertion: an off-curve
            // point registers a credential that can never
            // authenticate and squats its credential id.
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..33].copy_from_slice(&x);
            uncompressed[33..65].copy_from_slice(&y);
            const GX: [u8; 32] = [
                0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
                0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
                0xd8, 0x98, 0xc2, 0x96,
            ];
            const GY: [u8; 32] = [
                0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f,
                0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
                0x37, 0xbf, 0x51, 0xf5,
            ];
            if (x == GX && y == GY)
                || (validate_key_strength
                    && foundation::verify::P256PublicKey::from_uncompressed(&uncompressed)
                        .is_none())
            {
                return Err(PasskeyError::Malformed(
                    "COSE EC2 point is not on P-256".into(),
                ));
            }
            CosePublicKey::Ec2 { x, y }
        }
        Some(1) => {
            if neg3.is_some() {
                return Err(PasskeyError::Malformed(
                    "COSE OKP key carries a -3 parameter".into(),
                ));
            }
            if crv != Some(6) {
                return Err(PasskeyError::Malformed(
                    "COSE OKP curve is not Ed25519".into(),
                ));
            }
            let x = fixed32(neg2, "OKP x")?;
            // Reject small-order, off-curve and non-canonical
            // encodings at registration (full point check,
            // not a listed subset of the torsion set).
            if x == [0x58; 32]
                || x[0] == 0x58 && x[1..].iter().all(|b| *b == 0x66)
                || (validate_key_strength && !ed25519_point_valid(&x))
            {
                return Err(PasskeyError::Malformed(
                    "COSE OKP key is small-order, off-curve or non-canonical".into(),
                ));
            }
            CosePublicKey::Okp { x }
        }
        Some(3) => {
            if neg3.is_some() {
                return Err(PasskeyError::Malformed(
                    "COSE RSA key carries a -3 parameter".into(),
                ));
            }
            let n = neg1.ok_or_else(|| PasskeyError::Malformed("COSE RSA n missing".into()))?;
            let e = neg2.ok_or_else(|| PasskeyError::Malformed("COSE RSA e missing".into()))?;
            // 2048..=4096-bit modulus (top bit set, so the
            // length is the bit length), odd, small odd
            // exponent >= 3, and no small factor: a modulus
            // with a factor <= 1000 is factorable from the
            // public key alone. Cheap shape checks run before
            // any big-integer work: the byte-string cap alone
            // admits a 4096-byte exponent, and folding that
            // into a u64 overflowed (panic in debug, wrap to
            // a plausible small exponent in release) while a
            // gcd against it burned big-int time first.
            if !(256..=512).contains(&n.len()) || n[0] & 0x80 == 0 || n[n.len() - 1] & 1 == 0 {
                return Err(PasskeyError::Malformed(
                    "COSE RSA modulus implausible".into(),
                ));
            }
            if e.is_empty() || e.len() > 4 || e[0] == 0 || e[e.len() - 1] & 1 == 0 {
                return Err(PasskeyError::Malformed(
                    "COSE RSA exponent implausible".into(),
                ));
            }
            // e.len() <= 4 here, so the fold cannot overflow.
            let e_value = e.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
            if !(3..=16_777_216).contains(&e_value) {
                return Err(PasskeyError::Malformed(
                    "COSE RSA exponent implausible".into(),
                ));
            }
            if validate_key_strength {
                let small_factor = (3..=1000u32).step_by(2).any(|prime| {
                    n.iter()
                        .fold(0u32, |acc, b| (acc * 256 + u32::from(*b)) % prime)
                        == 0
                });
                if small_factor || rsa_modulus_implausible(&n) {
                    return Err(PasskeyError::Malformed(
                        "COSE RSA modulus implausible".into(),
                    ));
                }
                if bigint_gcd(&n, &e) > foundation::verify::BigUint::one() {
                    return Err(PasskeyError::Malformed(
                        "COSE RSA exponent shares a factor with modulus".into(),
                    ));
                }
            }
            CosePublicKey::Rsa { n, e }
        }
        _ => {
            return Err(PasskeyError::Malformed(
                "COSE key type not supported".into(),
            ))
        }
    };
    match alg {
        Some(alg) if CoseAlgorithm::from_cose_id(alg) == Some(key.algorithm()) => {}
        _ => {
            return Err(PasskeyError::Malformed(
                "COSE alg missing or does not match key type/curve".into(),
            ));
        }
    }
    Ok((key, consumed))
}

// ------------------------------------------------------------ authenticator data

/// Parsed authenticator data (WebAuthn §6.1). The COSE public key
/// (when attested credential data is present) is parsed strictly
/// during this parse and split from any extension bytes; parsing
/// is not attestation verification and must not be read as
/// "authenticator trusted".
#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticatorData {
    pub rp_id_hash: [u8; 32],
    pub user_present: bool,
    pub user_verified: bool,
    /// Backup eligibility / state (synced passkeys).
    pub backup_eligible: bool,
    pub backed_up: bool,
    pub sign_count: u32,
    pub attested: Option<AttestedCredentialData>,
    pub has_extensions: bool,
    /// Raw extension CBOR (ED flag), split from the COSE key.
    /// Empty when ED is clear. Not interpreted here.
    pub extensions: Vec<u8>,
}

impl std::fmt::Debug for AuthenticatorData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the raw extension bytes (up to the 64 KiB
        // cap, and extension values can carry credential
        // blobs) or the full attested credential id/key.
        f.debug_struct("AuthenticatorData")
            .field("user_present", &self.user_present)
            .field("user_verified", &self.user_verified)
            .field("backup_eligible", &self.backup_eligible)
            .field("backed_up", &self.backed_up)
            .field("sign_count", &self.sign_count)
            .field("attested", &self.attested.is_some())
            .field("extensions_len", &self.extensions.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AttestedCredentialData {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    /// COSE_Key bytes (CBOR), exactly the key map; parse with
    /// [`parse_cose_public_key`].
    pub cose_public_key: Vec<u8>,
}

impl std::fmt::Debug for AttestedCredentialData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestedCredentialData")
            .field("credential_id_len", &self.credential_id.len())
            .field("cose_public_key_len", &self.cose_public_key.len())
            .finish_non_exhaustive()
    }
}

/// Extensions must be one non-empty CBOR map with non-empty
/// text keys (WebAuthn extension identifiers), exactly
/// consuming `tail`. An empty map or integer keys are not
/// authenticator extension output.
fn validate_extensions(tail: &[u8]) -> PasskeyResult<()> {
    let mut r = CborReader {
        bytes: tail,
        pos: 0,
    };
    let (major, count) = r.head()?;
    if major != 5 || count == 0 || count > 256 {
        return Err(PasskeyError::Malformed(
            "authenticator extensions are not a non-empty CBOR map".into(),
        ));
    }
    let mut keys: Vec<&[u8]> = Vec::new();
    for _ in 0..count {
        let (major, len) = r.head()?;
        let len = usize::try_from(len)
            .map_err(|_| PasskeyError::Malformed("CBOR string too long".into()))?;
        if major != 3
            || len == 0
            || len > 256
            || r.pos.checked_add(len).is_none_or(|end| end > tail.len())
            || len > 64
            || !tail[r.pos].is_ascii_alphabetic()
            || !tail[r.pos..r.pos + len]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(PasskeyError::Malformed(
                "authenticator extension key is not a short text identifier".into(),
            ));
        }
        let key = &tail[r.pos..r.pos + len];
        if keys.contains(&key) {
            return Err(PasskeyError::Malformed(
                "authenticator extensions have duplicate key".into(),
            ));
        }
        keys.push(key);
        r.pos += len;
        r.skip(1)?;
    }
    if r.pos != tail.len() {
        return Err(PasskeyError::Malformed(
            "trailing bytes after authenticator extensions".into(),
        ));
    }
    Ok(())
}

pub fn parse_authenticator_data(bytes: &[u8]) -> PasskeyResult<AuthenticatorData> {
    if bytes.len() > MAX_AUTHENTICATOR_DATA_LEN {
        return Err(PasskeyError::Malformed(
            "authenticator data exceeds size cap".into(),
        ));
    }
    // rpIdHash(32) + flags(1) + signCount(4) is the minimum.
    if bytes.len() < 37 {
        return Err(PasskeyError::Malformed(format!(
            "authenticator data is {} bytes, minimum is 37",
            bytes.len()
        )));
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&bytes[..32]);
    let flags = bytes[32];
    let sign_count = u32::from_be_bytes(bytes[33..37].try_into().unwrap());
    let has_attested = flags & 0x40 != 0;
    let has_extensions = flags & 0x80 != 0;
    // Reserved flag bits (0x02, 0x20) must be zero; backup state
    // without backup eligibility is contradictory. Both mean the
    // blob was not produced by a conforming authenticator.
    if flags & 0x22 != 0 {
        return Err(PasskeyError::Malformed(
            "authenticator data has reserved flag bits set".into(),
        ));
    }
    if flags & 0x10 != 0 && flags & 0x08 == 0 {
        return Err(PasskeyError::Malformed(
            "backed-up flag set without backup-eligibility".into(),
        ));
    }
    if has_extensions && !has_attested && bytes.len() == 37 {
        return Err(PasskeyError::Malformed(
            "extension flag set but no extension bytes present".into(),
        ));
    }
    let mut attested = None;
    let mut extensions = Vec::new();
    if has_attested {
        // AAGUID(16) + credentialIdLength(2) + credentialId + COSE key.
        if bytes.len() < 37 + 18 {
            return Err(PasskeyError::Malformed(
                "attested credential data truncated".into(),
            ));
        }
        let mut aaguid = [0u8; 16];
        aaguid.copy_from_slice(&bytes[37..53]);
        let id_len = u16::from_be_bytes(bytes[53..55].try_into().unwrap()) as usize;
        if id_len == 0 || id_len > MAX_CREDENTIAL_ID_LEN {
            return Err(PasskeyError::Malformed(format!(
                "implausible credential id length {id_len}"
            )));
        }
        if bytes.len() < 55 + id_len {
            return Err(PasskeyError::Malformed(
                "credential id overruns authenticator data".into(),
            ));
        }
        let credential_id = bytes[55..55 + id_len].to_vec();
        // COSE key, then extension CBOR iff ED is set. The CBOR
        // parser reports consumed bytes, so the split is exact:
        // extension bytes never inflate the key, and a malformed
        // key is refused here instead of at verification time.
        let rest = &bytes[55 + id_len..];
        if rest.is_empty() {
            return Err(PasskeyError::Malformed(
                "attested data carries no COSE public key".into(),
            ));
        }
        let (_key, consumed) = parse_cose_public_key(rest)?;
        let cose_public_key = rest[..consumed].to_vec();
        let tail = &rest[consumed..];
        if has_extensions {
            if tail.is_empty() {
                return Err(PasskeyError::Malformed(
                    "extension flag set but no extension bytes present".into(),
                ));
            }
            validate_extensions(tail)?;
            extensions = tail.to_vec();
        } else if !tail.is_empty() {
            return Err(PasskeyError::Malformed(
                "trailing bytes after COSE key without ED flag".into(),
            ));
        }
        attested = Some(AttestedCredentialData {
            aaguid,
            credential_id,
            cose_public_key,
        });
    } else if bytes.len() > 37 {
        if !has_extensions {
            return Err(PasskeyError::Malformed(
                "trailing bytes without AT/ED flags".into(),
            ));
        }
        let tail = &bytes[37..];
        validate_extensions(tail)?;
        extensions = tail.to_vec();
    }
    Ok(AuthenticatorData {
        rp_id_hash,
        user_present: flags & 0x01 != 0,
        user_verified: flags & 0x04 != 0,
        backup_eligible: flags & 0x08 != 0,
        backed_up: flags & 0x10 != 0,
        sign_count,
        attested,
        has_extensions,
        extensions,
    })
}

/// Policy checks on parsed authenticator data that need no crypto:
/// user presence always, user verification when required. The
/// rpIdHash comparison: the caller passes the expected
/// SHA-256(rpId) hash in (see [`rp_id_hash`]).
pub fn check_authenticator_data_policy(
    data: &AuthenticatorData,
    expected_rp_id_hash: &[u8; 32],
    user_verification: UserVerification,
) -> PasskeyResult<()> {
    if expected_rp_id_hash.iter().all(|b| *b == 0) {
        return Err(PasskeyError::Validation(
            "expected rpIdHash is all zero; caller did not compute it".into(),
        ));
    }
    if &data.rp_id_hash != expected_rp_id_hash {
        return Err(PasskeyError::Validation(
            "rpIdHash does not match the relying party".into(),
        ));
    }
    if !data.user_present {
        return Err(PasskeyError::Validation(
            "user-presence flag not set".into(),
        ));
    }
    if user_verification == UserVerification::Required && !data.user_verified {
        return Err(PasskeyError::Validation(
            "user verification required but UV flag not set".into(),
        ));
    }
    Ok(())
}

// ------------------------------------------------------------ client data

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CeremonyType {
    Create,
    Get,
}

impl CeremonyType {
    pub fn client_data_type(self) -> &'static str {
        match self {
            CeremonyType::Create => "webauthn.create",
            CeremonyType::Get => "webauthn.get",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ClientData {
    pub ceremony: CeremonyType,
    pub challenge: Vec<u8>,
    pub origin: String,
    pub cross_origin: bool,
}

impl std::fmt::Debug for ClientData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientData")
            .field("ceremony", &self.ceremony)
            .field("challenge", &"<redacted>")
            .field("origin", &self.origin)
            .field("cross_origin", &self.cross_origin)
            .finish()
    }
}

impl Drop for ClientData {
    fn drop(&mut self) {
        wipe_vec(&mut self.challenge);
        wipe_string(&mut self.origin);
    }
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Build the exact `clientDataJSON` a client would hash into the
/// ceremony. Field order matches mainstream browsers.
pub fn build_client_data_json(
    ceremony: CeremonyType,
    challenge: &[u8],
    origin: &str,
    cross_origin: bool,
) -> String {
    format!(
        "{{\"type\":\"{}\",\"challenge\":\"{}\",\"origin\":\"{}\",\"crossOrigin\":{}}}",
        ceremony.client_data_type(),
        base64url_encode(challenge),
        json_escape(origin),
        cross_origin
    )
}

/// Strict parser for the one JSON shape WebAuthn defines for
/// clientDataJSON: a flat object whose values are strings, a
/// boolean (`crossOrigin`), or the nested flat `tokenBinding`
/// object. Duplicate keys, unknown value shapes, raw control
/// characters, trailing garbage and oversized input are errors,
/// never guesses. (The previous substring search let a crafted
/// origin string spoof `crossOrigin` and let duplicate
/// `challenge` fields disagree with other parsers.)
struct ClientDataParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

#[derive(Clone, Debug, PartialEq)]
enum JsonValue {
    Str(String),
    Bool(bool),
    Object(Vec<(String, JsonValue)>),
}

impl<'a> ClientDataParser<'a> {
    fn ws(&mut self) {
        self.pos = foundation::text::skip_ws(self.bytes, self.pos);
    }
    fn peek(&mut self) -> PasskeyResult<u8> {
        self.ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| PasskeyError::Malformed("clientDataJSON truncated".into()))
    }
    fn expect(&mut self, b: u8) -> PasskeyResult<()> {
        if self.peek()? == b {
            self.pos += 1;
            Ok(())
        } else {
            Err(PasskeyError::Malformed(
                "clientDataJSON structure invalid".into(),
            ))
        }
    }
    fn literal(&mut self, lit: &str) -> PasskeyResult<()> {
        self.ws();
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(PasskeyError::Malformed(
                "clientDataJSON literal invalid".into(),
            ))
        }
    }
    fn hex4(&mut self) -> PasskeyResult<u32> {
        if self.pos + 4 > self.bytes.len() {
            return Err(PasskeyError::Malformed(
                "clientDataJSON \\u truncated".into(),
            ));
        }
        let mut v = 0u32;
        for i in 0..4 {
            let d = (self.bytes[self.pos + i] as char)
                .to_digit(16)
                .ok_or_else(|| PasskeyError::Malformed("clientDataJSON \\u invalid".into()))?;
            v = v * 16 + d;
        }
        self.pos += 4;
        Ok(v)
    }
    fn string(&mut self) -> PasskeyResult<String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = *self.bytes.get(self.pos).ok_or_else(|| {
                PasskeyError::Malformed("clientDataJSON string unterminated".into())
            })?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.bytes.get(self.pos).ok_or_else(|| {
                        PasskeyError::Malformed("clientDataJSON escape truncated".into())
                    })?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if self.bytes[self.pos..].starts_with(b"\\u") {
                                    self.pos += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err(PasskeyError::Malformed(
                                            "clientDataJSON lone surrogate".into(),
                                        ));
                                    }
                                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                                } else {
                                    return Err(PasskeyError::Malformed(
                                        "clientDataJSON lone surrogate".into(),
                                    ));
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(PasskeyError::Malformed(
                                    "clientDataJSON lone surrogate".into(),
                                ));
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp).ok_or_else(|| {
                                PasskeyError::Malformed("clientDataJSON bad codepoint".into())
                            })?);
                        }
                        _ => {
                            return Err(PasskeyError::Malformed(
                                "clientDataJSON escape invalid".into(),
                            ))
                        }
                    }
                }
                0x00..=0x1f => {
                    return Err(PasskeyError::Malformed(
                        "clientDataJSON raw control character in string".into(),
                    ))
                }
                _ => {
                    // Whole UTF-8 scalar (input is &str, already valid).
                    let start = self.pos - 1;
                    let len = if b < 0x80 {
                        1
                    } else if b >> 5 == 0b110 {
                        2
                    } else if b >> 4 == 0b1110 {
                        3
                    } else {
                        4
                    };
                    let end = (start + len).min(self.bytes.len());
                    let s = std::str::from_utf8(&self.bytes[start..end]).map_err(|_| {
                        PasskeyError::Malformed("clientDataJSON invalid UTF-8".into())
                    })?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
            if out.len() > 4096 {
                return Err(PasskeyError::Malformed(
                    "clientDataJSON string too long".into(),
                ));
            }
        }
    }
    fn value(&mut self, depth: usize) -> PasskeyResult<JsonValue> {
        match self.peek()? {
            b'"' => Ok(JsonValue::Str(self.string()?)),
            b't' => {
                self.literal("true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.literal("false")?;
                Ok(JsonValue::Bool(false))
            }
            b'{' if depth == 0 => Ok(JsonValue::Object(self.object(depth + 1)?)),
            _ => Err(PasskeyError::Malformed(
                "clientDataJSON value shape not allowed".into(),
            )),
        }
    }
    fn object(&mut self, depth: usize) -> PasskeyResult<Vec<(String, JsonValue)>> {
        self.expect(b'{')?;
        let mut fields: Vec<(String, JsonValue)> = Vec::new();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Ok(fields);
        }
        loop {
            if fields.len() >= 16 {
                return Err(PasskeyError::Malformed(
                    "clientDataJSON has too many fields".into(),
                ));
            }
            let key = self.string()?;
            if key.len() > 64 || fields.iter().any(|(k, _)| *k == key) {
                return Err(PasskeyError::Malformed(
                    "clientDataJSON duplicate or oversized key".into(),
                ));
            }
            self.expect(b':')?;
            let value = self.value(depth)?;
            fields.push((key, value));
            match self.peek()? {
                b',' => {
                    self.pos += 1;
                }
                b'}' => {
                    self.pos += 1;
                    return Ok(fields);
                }
                _ => {
                    return Err(PasskeyError::Malformed(
                        "clientDataJSON structure invalid".into(),
                    ))
                }
            }
        }
    }
}

pub fn parse_client_data_json(json: &str) -> PasskeyResult<ClientData> {
    if json.len() > MAX_CLIENT_DATA_LEN {
        return Err(PasskeyError::Malformed("clientDataJSON too long".into()));
    }
    let mut parser = ClientDataParser {
        bytes: json.as_bytes(),
        pos: 0,
    };
    let fields = parser.object(0)?;
    parser.ws();
    if parser.pos != parser.bytes.len() {
        return Err(PasskeyError::Malformed(
            "clientDataJSON trailing bytes".into(),
        ));
    }
    let get_str = |name: &str| -> PasskeyResult<&str> {
        match fields.iter().find(|(k, _)| k == name) {
            Some((_, JsonValue::Str(s))) => Ok(s),
            Some(_) => Err(PasskeyError::Malformed(format!(
                "clientDataJSON {name} is not a string"
            ))),
            None => Err(PasskeyError::Malformed(format!(
                "clientDataJSON missing {name}"
            ))),
        }
    };
    // Only the fields WebAuthn defines; anything else means this
    // was not produced by a conforming client.
    for (key, value) in &fields {
        match (key.as_str(), value) {
            ("type" | "challenge" | "origin", JsonValue::Str(_)) => {}
            ("crossOrigin", JsonValue::Bool(_)) => {}
            ("tokenBinding", JsonValue::Object(inner)) => {
                let status = inner.iter().find(|(k, _)| k == "status");
                let id = inner.iter().find(|(k, _)| k == "id");
                let shape_ok = inner
                    .iter()
                    .all(|(k, v)| matches!((k.as_str(), v), ("status" | "id", JsonValue::Str(_))))
                    && match (status, id) {
                        // present is refused: binding id is not
                        // verified by this API, fail closed.
                        (Some((_, JsonValue::Str(s))), Some((_, JsonValue::Str(_id))))
                            if s == "present" =>
                        {
                            false
                        }
                        (Some((_, JsonValue::Str(s))), None)
                            if s == "supported" || s == "not-supported" =>
                        {
                            true
                        }
                        _ => false,
                    };
                if !shape_ok {
                    return Err(PasskeyError::Malformed(
                        "clientDataJSON tokenBinding shape invalid".into(),
                    ));
                }
            }
            _ => {
                return Err(PasskeyError::Malformed(
                    "clientDataJSON has an unknown field".into(),
                ))
            }
        }
    }
    let ceremony = match get_str("type")? {
        "webauthn.create" => CeremonyType::Create,
        "webauthn.get" => CeremonyType::Get,
        _ => {
            return Err(PasskeyError::Malformed(
                "clientDataJSON type is not a WebAuthn ceremony".into(),
            ))
        }
    };
    let challenge = base64url_decode(get_str("challenge")?)?;
    validate_challenge(&challenge)?;
    let origin = get_str("origin")?.to_string();
    // crossOrigin is required in CollectedClientData; a missing
    // field is not a conforming client, not an implicit false.
    let cross_origin = match fields.iter().find(|(k, _)| k == "crossOrigin") {
        Some((_, JsonValue::Bool(v))) => *v,
        _ => {
            return Err(PasskeyError::Malformed(
                "clientDataJSON missing crossOrigin".into(),
            ))
        }
    };
    Ok(ClientData {
        ceremony,
        challenge,
        origin,
        cross_origin,
    })
}

/// The non-cryptographic client-data checks from WebAuthn
/// §7.1/§7.2: ceremony type, challenge echo, and origin
/// exactly matching one of `expected_origins` (which must
/// also be in RP scope). Scope alone is not enough: any
/// subdomain is in scope, so a hostile/compromised subdomain
/// could relay a ceremony for the RP. An empty allowlist
/// refuses everything.
pub fn check_client_data(
    data: &ClientData,
    expected_ceremony: CeremonyType,
    expected_challenge: &[u8],
    rp: &RelyingParty,
    expected_origins: &[&str],
) -> PasskeyResult<()> {
    if data.cross_origin {
        // Login-surface policy: a cross-origin (iframe)
        // ceremony is refused here rather than left for each
        // caller to notice in the parsed struct.
        return Err(PasskeyError::Validation(
            "cross-origin passkey ceremony refused".into(),
        ));
    }
    // Hand-built ClientData must meet the same challenge rules
    // as parsed data: an empty/constant challenge matching an
    // empty/constant expectation is not a ceremony.
    validate_challenge(&data.challenge)?;
    validate_challenge(expected_challenge)?;
    if data.ceremony != expected_ceremony {
        return Err(PasskeyError::Validation(
            "clientDataJSON ceremony type mismatch".into(),
        ));
    }
    // Lengths are public; content compare does not early-exit.
    let mut diff = data.challenge.len() ^ expected_challenge.len();
    for i in 0..data.challenge.len().max(expected_challenge.len()) {
        diff |= usize::from(
            data.challenge.get(i).copied().unwrap_or(0)
                ^ expected_challenge.get(i).copied().unwrap_or(0),
        );
    }
    if diff != 0 {
        return Err(PasskeyError::Validation(
            "clientDataJSON challenge does not echo the issued challenge".into(),
        ));
    }
    if expected_origins.is_empty()
        || !expected_origins.contains(&data.origin.as_str())
        || !rp.origin_in_scope(&data.origin)
    {
        // No origin/RP interpolation: both are attacker-influenced
        // strings and this error may be logged or displayed.
        return Err(PasskeyError::Validation(
            "origin is outside the RP id scope".into(),
        ));
    }
    Ok(())
}

// ------------------------------------------------------------ registry

#[derive(Clone, PartialEq, Eq)]
pub struct RegisteredPasskey {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    /// Opaque user handle (WebAuthn user.id) this credential
    /// was registered for. Assertions are bound to it.
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub algorithm: CoseAlgorithm,
    /// The credential's COSE public key, exactly as attested.
    /// Assertion signatures verify against this stored key;
    /// a registry entry without key material could never
    /// authenticate anyone and is refused at registration.
    pub cose_public_key: Vec<u8>,
    pub transports: Vec<AuthenticatorTransport>,
    pub discoverable: bool,
    /// Backup eligibility (BE) is fixed at registration;
    /// an assertion flipping it is refused.
    pub backup_eligible: bool,
    pub backed_up: bool,
    pub sign_count: u32,
    pub created_unix: i64,
    pub last_used_unix: Option<i64>,
}

impl std::fmt::Debug for RegisteredPasskey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredPasskey")
            .field("credential_id", &self.short_id())
            .field("rp_id", &self.rp_id)
            .field("user_id", &"<redacted>")
            .field("algorithm", &self.algorithm)
            .field("sign_count", &self.sign_count)
            .finish_non_exhaustive()
    }
}

impl Drop for RegisteredPasskey {
    fn drop(&mut self) {
        // Revocation/removal and the clones made during
        // verification must not leave the user handle or
        // credential id in freed heap.
        wipe_vec(&mut self.credential_id);
        wipe_vec(&mut self.user_id);
        wipe_string(&mut self.user_name);
        wipe_vec(&mut self.cose_public_key);
    }
}

impl RegisteredPasskey {
    pub fn credential_id_base64url(&self) -> String {
        base64url_encode(&self.credential_id)
    }
    /// Short human-checkable form for settings UI.
    pub fn short_id(&self) -> String {
        // Encode only the shown slices: a hostile restored
        // credential id must not allocate its whole base64
        // form for a settings/log line (Debug calls this).
        if self.credential_id.len() <= 9 {
            return self.credential_id_base64url();
        }
        let head = base64url_encode(&self.credential_id[..6]);
        let tail = base64url_encode(&self.credential_id[self.credential_id.len() - 6..]);
        format!("{head}…{tail}")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignCountVerdict {
    /// Counter advanced (or authenticator does not support
    /// counters, both zero): normal.
    Ok,
    /// Counter went backwards or repeated a non-zero value:
    /// possible cloned authenticator (WebAuthn §7.2 step 21).
    /// The caller must surface this, not silently accept.
    PossibleClone { previous: u32, presented: u32 },
}

fn fold_user_name(name: &str) -> String {
    // Case/combining-insensitive identity comparison:
    // composed vs decomposed or Alice vs alice must not be
    // two accounts that render as one on the same RP.
    let mut out = String::new();
    for c in name.chars().flat_map(|c| c.to_lowercase()) {
        match c {
            '\u{0300}'..='\u{036f}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{fe20}'..='\u{fe2f}' => {}
            'à'..='å' | 'ā' | 'ă' | 'ą' => out.push('a'),
            'è'..='ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => out.push('e'),
            'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => out.push('i'),
            'ò'..='ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => out.push('o'),
            'ù'..='ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => out.push('u'),
            'ý' | 'ÿ' | 'ŷ' => out.push('y'),
            'ñ' | 'ń' | 'ņ' | 'ň' => out.push('n'),
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => out.push('c'),
            'ß' => out.push_str("ss"),
            'æ' => out.push_str("ae"),
            'œ' => out.push_str("oe"),
            'ſ' => out.push('s'),
            'ﬀ' => out.push_str("ff"),
            'ﬁ' => out.push_str("fi"),
            'ﬂ' => out.push_str("fl"),
            'ﬃ' => out.push_str("ffi"),
            'ﬄ' => out.push_str("ffl"),
            'ḃ' | 'ḅ' | 'ḇ' => out.push('b'),
            'ḋ' | 'ḍ' | 'ḏ' | 'ḑ' | 'ḓ' => out.push('d'),
            'ḣ' | 'ḥ' | 'ḧ' | 'ḩ' | 'ḫ' => out.push('h'),
            'ḷ' | 'ḹ' | 'ḻ' | 'ḽ' => out.push('l'),
            'ḿ' | 'ṁ' | 'ṃ' => out.push('m'),
            'ṅ' | 'ṇ' | 'ṉ' | 'ṋ' => out.push('n'),
            'ṙ' | 'ṛ' | 'ṝ' | 'ṟ' => out.push('r'),
            'ṡ' | 'ṣ' | 'ṥ' | 'ṧ' | 'ṩ' => out.push('s'),
            'ṫ' | 'ṭ' | 'ṯ' | 'ṱ' => out.push('t'),
            'ẑ' | 'ẓ' | 'ẕ' => out.push('z'),
            // Cyrillic/Greek homoglyphs render as Latin:
            // "\u{430}lice" must fold to the same identity
            // as "alice", not register as a second account.
            '\u{430}' | '\u{3b1}' => out.push('a'),
            '\u{435}' | '\u{3b5}' => out.push('e'),
            '\u{43e}' | '\u{3bf}' => out.push('o'),
            '\u{440}' | '\u{3c1}' => out.push('p'),
            '\u{441}' => out.push('c'),
            '\u{443}' => out.push('y'),
            '\u{445}' | '\u{3c7}' => out.push('x'),
            '\u{456}' | '\u{3b9}' => out.push('i'),
            '\u{458}' => out.push('j'),
            '\u{455}' => out.push('s'),
            '\u{4bb}' => out.push('h'),
            '\u{43a}' | '\u{3ba}' => out.push('k'),
            '\u{3bd}' => out.push('v'),
            '\u{3c4}' => out.push('t'),
            '\u{3c5}' | '\u{b5}' => out.push('u'),
            '\u{2113}' => out.push('l'),
            // Fullwidth ASCII renders as ASCII.
            '\u{ff01}'..='\u{ff5e}' => out.push(char::from_u32(c as u32 - 0xfee0).unwrap_or(c)),
            _ => out.push(c),
        }
    }
    out
}

#[derive(Debug, Default)]
pub struct PasskeyRegistry {
    credentials: Vec<RegisteredPasskey>,
}

impl PasskeyRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn list(&self) -> &[RegisteredPasskey] {
        &self.credentials
    }
    pub fn for_rp<'a>(&'a self, rp_id: &str) -> Vec<&'a RegisteredPasskey> {
        self.credentials
            .iter()
            .filter(|c| c.rp_id == rp_id)
            .collect()
    }
    pub fn register(&mut self, credential: RegisteredPasskey) -> PasskeyResult<()> {
        if credential.credential_id.is_empty()
            || credential.credential_id.len() > MAX_CREDENTIAL_ID_LEN
        {
            return Err(PasskeyError::Validation(
                "credential id length out of range".into(),
            ));
        }
        if self.credentials.len() >= MAX_CREDENTIALS {
            return Err(PasskeyError::Validation("passkey registry is full".into()));
        }
        if credential.rp_id.len() > 253 {
            return Err(PasskeyError::Validation("RP id length".into()));
        }
        RelyingParty {
            id: credential.rp_id.clone(),
            name: "x".into(),
        }
        .validate()?;
        validate_display_name(&credential.user_name, "user name")?;
        if credential.sign_count >= u32::MAX - 1 {
            // Every later counter would read as a clone
            // regression: a credential bricked at registration.
            return Err(PasskeyError::Validation(
                "initial sign counter is exhausted".into(),
            ));
        }
        validate_user_id(&credential.user_id)?;
        // The stored key must parse exactly and match the
        // claimed algorithm, or assertions could be verified
        // against different key material than was registered.
        let (key, consumed) = parse_cose_public_key(&credential.cose_public_key)?;
        if consumed != credential.cose_public_key.len() {
            return Err(PasskeyError::Malformed(
                "trailing bytes after registered COSE key".into(),
            ));
        }
        if key.algorithm() != credential.algorithm {
            return Err(PasskeyError::Validation(
                "registered COSE key does not match the claimed algorithm".into(),
            ));
        }
        if credential.backed_up && !credential.backup_eligible {
            return Err(PasskeyError::Validation(
                "backed-up credential without backup eligibility".into(),
            ));
        }
        if credential.created_unix < 0
            || credential
                .last_used_unix
                .is_some_and(|u| u < credential.created_unix)
        {
            return Err(PasskeyError::Validation(
                "credential timestamps are inconsistent".into(),
            ));
        }
        if credential.transports.len() > 5 {
            return Err(PasskeyError::Validation(
                "too many authenticator transports".into(),
            ));
        }
        for (i, tr) in credential.transports.iter().enumerate() {
            if credential.transports[..i].contains(tr) {
                return Err(PasskeyError::Validation(
                    "duplicate authenticator transport".into(),
                ));
            }
        }
        if self
            .credentials
            .iter()
            .any(|c| c.credential_id == credential.credential_id)
        {
            return Err(PasskeyError::Validation(
                "credential already registered".into(),
            ));
        }
        // Identity ambiguity: credential_id/user_handle are not
        // signed, so the same key under two ids/users would let
        // one signature authenticate as either identity (and
        // split clone-counter tracking). Same for a user id
        // with two names, a name with two user ids, and a
        // short-id display collision in settings UI.
        for existing in &self.credentials {
            // Already strength-validated at entry; see
            // parse_cose_public_key_trusted.
            let (existing_key, _) = parse_cose_public_key_trusted(&existing.cose_public_key)?;
            if existing_key == key {
                return Err(PasskeyError::Validation(
                    "public key already registered under another credential".into(),
                ));
            }
            // Two RSA moduli sharing a prime factor each
            // other from the public keys alone (batch gcd):
            // one weak-RNG authenticator must not compromise
            // another credential in the same registry.
            if let (CosePublicKey::Rsa { n: existing_n, .. }, CosePublicKey::Rsa { n: new_n, .. }) =
                (&existing_key, &key)
            {
                if bigint_gcd(existing_n, new_n) > foundation::verify::BigUint::one() {
                    return Err(PasskeyError::Validation(
                        "RSA modulus shares a factor with a registered credential".into(),
                    ));
                }
            }
            if existing.rp_id == credential.rp_id
                && ((existing.user_id == credential.user_id
                    && existing.user_name != credential.user_name)
                    || (fold_user_name(&existing.user_name)
                        == fold_user_name(&credential.user_name)
                        && existing.user_id != credential.user_id))
            {
                return Err(PasskeyError::Validation(
                    "user id/name mapping conflicts with a registered credential".into(),
                ));
            }
            if existing.rp_id == credential.rp_id && existing.short_id() == credential.short_id() {
                return Err(PasskeyError::Validation(
                    "credential short id collides with a registered credential".into(),
                ));
            }
        }
        self.credentials.push(credential);
        Ok(())
    }
    pub fn revoke(&mut self, credential_id: &[u8]) -> bool {
        if let Some(pos) = self
            .credentials
            .iter()
            .position(|c| c.credential_id == credential_id)
        {
            self.credentials.remove(pos);
            true
        } else {
            false
        }
    }
    /// Record a verified assertion's sign counter / backup
    /// state and check for clone signals. Private on purpose:
    /// only [`Ceremony::complete_assertion`], after signature
    /// verification against the registered key, may record an
    /// assertion — a caller-asserted "success" must not move
    /// counters or last-used history.
    fn record_assertion(
        &mut self,
        credential_id: &[u8],
        presented_sign_count: u32,
        backed_up: bool,
        now_unix: i64,
    ) -> PasskeyResult<SignCountVerdict> {
        let credential = self
            .credentials
            .iter_mut()
            .find(|c| c.credential_id == credential_id)
            .ok_or_else(|| PasskeyError::Validation("unknown credential".into()))?;
        if now_unix < credential.created_unix
            || credential.last_used_unix.is_some_and(|u| now_unix < u)
        {
            // Clock rollback must not rewrite last-used history.
            return Err(PasskeyError::Validation(
                "assertion time precedes credential history".into(),
            ));
        }
        let previous = credential.sign_count;
        // An exhausted counter (u32::MAX) stored here would
        // brick the credential: every later real count reads
        // as a clone regression. Treat it as a clone signal
        // and record nothing.
        let verdict = if presented_sign_count >= u32::MAX - 1 {
            SignCountVerdict::PossibleClone {
                previous,
                presented: presented_sign_count,
            }
        } else if previous == 0 && presented_sign_count == 0 {
            SignCountVerdict::Ok // authenticator without counter support
        } else if presented_sign_count > previous {
            SignCountVerdict::Ok
        } else {
            SignCountVerdict::PossibleClone {
                previous,
                presented: presented_sign_count,
            }
        };
        if verdict == SignCountVerdict::Ok {
            credential.sign_count = presented_sign_count;
            credential.backed_up = backed_up;
            credential.last_used_unix = Some(now_unix);
        }
        Ok(verdict)
    }
}

// ------------------------------------------------------------ ceremony + backend seam

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CeremonyState {
    Idle,
    ChallengeIssued,
    AwaitingAuthenticator,
    Completed,
    Failed,
    Expired,
}

/// What a backend returns from an authentication ceremony:
/// the raw assertion, untrusted until
/// [`Ceremony::complete_assertion`] binds it to the issued
/// challenge/RP/user and verifies the signature against the
/// registered credential's stored key.
#[derive(Clone, PartialEq, Eq)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: String,
    pub signature: Vec<u8>,
    /// Authenticator-returned user handle (discoverable flow).
    pub user_handle: Option<Vec<u8>>,
}

/// What a backend returns from a registration ceremony.
/// Only `attestation_format == "none"` can complete here:
/// attestation-statement verification is not implemented, so
/// a `packed`/`fido-u2f`/etc. response is refused by name
/// rather than silently trusted. With `none`, the attested
/// credential data is bound to the ceremony by the
/// clientData challenge/origin/RP checks; it is not proof
/// of authenticator model or trustworthiness.
#[derive(Clone, PartialEq, Eq)]
pub struct RegistrationResponse {
    pub authenticator_data: Vec<u8>,
    pub client_data_json: String,
    pub attestation_format: String,
    pub transports: Vec<AuthenticatorTransport>,
    /// Whether the backend created a discoverable
    /// (resident) credential, as reported by the platform.
    pub discoverable: bool,
}

/// The result of a fully verified assertion: the registered
/// identity the signature actually authenticated.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_verified: bool,
    pub backed_up: bool,
    pub sign_count: u32,
}

impl std::fmt::Debug for Assertion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Assertion")
            .field("credential_id", &"<redacted>")
            .field("signature", &"<redacted>")
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for RegistrationResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistrationResponse")
            // Attacker-controlled and uncapped at this layer:
            // never print it whole into a log line.
            .field(
                "attestation_format",
                &self.attestation_format.chars().take(32).collect::<String>(),
            )
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for VerifiedAssertion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedAssertion")
            .field("rp_id", &self.rp_id)
            .field("user_verified", &self.user_verified)
            .finish_non_exhaustive()
    }
}

impl Drop for Assertion {
    fn drop(&mut self) {
        wipe_vec(&mut self.credential_id);
        wipe_vec(&mut self.authenticator_data);
        wipe_string(&mut self.client_data_json);
        wipe_vec(&mut self.signature);
        if let Some(handle) = &mut self.user_handle {
            wipe_vec(handle);
        }
    }
}
impl Drop for RegistrationResponse {
    fn drop(&mut self) {
        wipe_vec(&mut self.authenticator_data);
        wipe_string(&mut self.client_data_json);
    }
}
impl Drop for VerifiedAssertion {
    fn drop(&mut self) {
        wipe_vec(&mut self.credential_id);
        wipe_vec(&mut self.user_id);
        wipe_string(&mut self.user_name);
    }
}

/// One ceremony's lifecycle, bound at issue time to the exact
/// options it answers. The challenge is single-use: once the
/// ceremony completes, fails or expires, the same challenge
/// can never be presented again, and a failed verification
/// consumes it (no signature-oracle retries). Identity
/// fields are private so they cannot be swapped after the
/// challenge is issued.
// No Clone: cloning would copy the challenge and defeat
// single-use (both copies could complete) and the wipe on
// completion/failure/expiry.
pub struct Ceremony {
    kind: CeremonyType,
    rp: RelyingParty,
    challenge: Vec<u8>,
    issued_unix: i64,
    timeout_ms: u64,
    state: CeremonyState,
    user_verification: UserVerification,
    // Get binding.
    allow_credentials: Vec<CredentialDescriptor>,
    expected_user_id: Option<Vec<u8>>,
    // Create binding.
    user_id: Vec<u8>,
    user_name: String,
    algorithms: Vec<CoseAlgorithm>,
    exclude_credentials: Vec<CredentialDescriptor>,
    attachment: Option<AuthenticatorAttachment>,
    discoverable: bool,
    /// Exact origins this ceremony may complete from
    /// (WebAuthn expected-origin check), bound at issue.
    expected_origins: Vec<String>,
}

impl std::fmt::Debug for Ceremony {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ceremony")
            .field("kind", &self.kind)
            .field("rp_id", &self.rp.id)
            .field("challenge", &"<redacted>")
            .field("state", &self.state)
            .finish()
    }
}

impl Drop for Ceremony {
    fn drop(&mut self) {
        // An abandoned ceremony must not leave challenge or
        // identity bytes in freed heap.
        self.wipe_challenge();
        wipe_vec(&mut self.user_id);
        if let Some(id) = &mut self.expected_user_id {
            wipe_vec(id);
        }
        wipe_string(&mut self.user_name);
        wipe_string(&mut self.rp.id);
        wipe_string(&mut self.rp.name);
        for origin in &mut self.expected_origins {
            wipe_string(origin);
        }
        for descriptor in &mut self.allow_credentials {
            wipe_vec(&mut descriptor.id);
        }
        for descriptor in &mut self.exclude_credentials {
            wipe_vec(&mut descriptor.id);
        }
    }
}

fn validate_expected_origins(rp: &RelyingParty, origins: &[&str]) -> PasskeyResult<Vec<String>> {
    if origins.is_empty() || origins.len() > 8 {
        return Err(PasskeyError::Validation(
            "1..=8 expected origins are required".into(),
        ));
    }
    let mut out: Vec<String> = Vec::new();
    for origin in origins {
        if !rp.origin_in_scope(origin) || out.iter().any(|o| o == origin) {
            return Err(PasskeyError::Validation(
                "expected origin is duplicate or outside the RP id scope".into(),
            ));
        }
        out.push(origin.to_string());
    }
    Ok(out)
}

impl Ceremony {
    /// Issue a registration ceremony bound to `options`:
    /// the credential it registers will carry the options'
    /// RP, user id/name and an offered algorithm, and must
    /// not be on the exclude list.
    pub fn issue_for_creation(
        options: &CreationOptions,
        expected_origins: &[&str],
        now_unix: i64,
    ) -> PasskeyResult<Self> {
        options.validate()?;
        let expected_origins = validate_expected_origins(&options.rp, expected_origins)?;
        // Attestation verification is unimplemented: issuing a
        // ceremony that asked for direct/indirect/enterprise
        // attestation and then accepting `none` would silently
        // downgrade the policy the caller requested.
        if options.attestation != AttestationPreference::None {
            return Err(PasskeyError::NotImplemented(
                "attestation statement verification",
            ));
        }
        if !(0..=253_402_300_799).contains(&now_unix) {
            return Err(PasskeyError::Validation(
                "ceremony issue time is out of range".into(),
            ));
        }
        Ok(Self {
            kind: CeremonyType::Create,
            rp: options.rp.clone(),
            challenge: options.challenge.clone(),
            issued_unix: now_unix,
            timeout_ms: options.timeout_ms,
            state: CeremonyState::ChallengeIssued,
            user_verification: options.user_verification,
            allow_credentials: Vec::new(),
            expected_user_id: None,
            user_id: options.user_id.clone(),
            user_name: options.user_name.clone(),
            algorithms: options.algorithms.clone(),
            exclude_credentials: options.exclude_credentials.clone(),
            attachment: options.attachment,
            discoverable: options.discoverable,
            expected_origins,
        })
    }

    /// Issue an authentication ceremony bound to `options`.
    /// `expected_user_id` pins the account being signed into
    /// (username-first flow); in the discoverable flow pass
    /// `None` and the assertion's user handle must match the
    /// registered credential's user.
    pub fn issue_for_request(
        options: &RequestOptions,
        expected_user_id: Option<&[u8]>,
        expected_origins: &[&str],
        now_unix: i64,
    ) -> PasskeyResult<Self> {
        options.validate()?;
        let rp = RelyingParty {
            id: options.rp_id.clone(),
            name: "x".into(),
        };
        let expected_origins = validate_expected_origins(&rp, expected_origins)?;
        if !(0..=253_402_300_799).contains(&now_unix) {
            return Err(PasskeyError::Validation(
                "ceremony issue time is out of range".into(),
            ));
        }
        if let Some(user_id) = expected_user_id {
            validate_user_id(user_id)?;
        }
        Ok(Self {
            kind: CeremonyType::Get,
            // RequestOptions carries no RP display name; the
            // placeholder is never exposed (only `rp_id()`),
            // it exists so origin-scope validation can run.
            rp,
            challenge: options.challenge.clone(),
            issued_unix: now_unix,
            timeout_ms: options.timeout_ms,
            state: CeremonyState::ChallengeIssued,
            user_verification: options.user_verification,
            allow_credentials: options.allow_credentials.clone(),
            expected_user_id: expected_user_id.map(|u| u.to_vec()),
            user_id: Vec::new(),
            user_name: String::new(),
            algorithms: Vec::new(),
            exclude_credentials: Vec::new(),
            attachment: None,
            discoverable: false,
            expected_origins,
        })
    }

    pub fn kind(&self) -> CeremonyType {
        self.kind
    }
    pub fn rp_id(&self) -> &str {
        &self.rp.id
    }
    pub fn state(&self) -> CeremonyState {
        self.state
    }
    /// State at `now_unix`, expiring (and wiping) a live
    /// ceremony whose timeout has passed instead of
    /// reporting it awaiting forever.
    pub fn state_at(&mut self, now_unix: i64) -> CeremonyState {
        if matches!(
            self.state,
            CeremonyState::ChallengeIssued | CeremonyState::AwaitingAuthenticator
        ) {
            let _ = self.check_live(now_unix);
        }
        self.state
    }
    pub fn challenge(&self) -> &[u8] {
        &self.challenge
    }
    fn check_live(&mut self, now_unix: i64) -> PasskeyResult<()> {
        // A clock set backwards must not keep a challenge alive
        // forever: time before issuance is expiry, fail closed.
        if now_unix < self.issued_unix {
            self.state = CeremonyState::Expired;
            self.wipe_challenge();
            return Err(PasskeyError::Expired);
        }
        let elapsed_ms = now_unix
            .saturating_sub(self.issued_unix)
            .saturating_mul(1000);
        if elapsed_ms >= self.timeout_ms as i64 {
            self.state = CeremonyState::Expired;
            self.wipe_challenge();
            return Err(PasskeyError::Expired);
        }
        Ok(())
    }
    fn wipe_challenge(&mut self) {
        wipe_vec(&mut self.challenge);
        self.challenge.shrink_to_fit();
    }
    /// Consume the ceremony on verification failure: the
    /// challenge must not survive for a second attempt.
    fn fail_with(&mut self, error: PasskeyError) -> PasskeyError {
        self.state = CeremonyState::Failed;
        self.wipe_challenge();
        error
    }
    pub fn begin_authenticator(&mut self, now_unix: i64) -> PasskeyResult<()> {
        if self.state != CeremonyState::ChallengeIssued {
            return Err(PasskeyError::WrongCeremonyState(format!(
                "cannot start authenticator from {:?}",
                self.state
            )));
        }
        self.check_live(now_unix)?;
        self.state = CeremonyState::AwaitingAuthenticator;
        Ok(())
    }
    pub fn fail(&mut self) {
        if matches!(
            self.state,
            CeremonyState::ChallengeIssued | CeremonyState::AwaitingAuthenticator
        ) {
            self.state = CeremonyState::Failed;
            self.wipe_challenge();
        }
    }

    /// Gate shared by both completions: right kind, begun,
    /// and still live. A wrong-state/kind call is a no-op
    /// error; once live verification starts, any failure
    /// consumes the challenge via `fail_with`.
    fn begin_completion(&mut self, kind: CeremonyType, now_unix: i64) -> PasskeyResult<()> {
        if self.kind != kind {
            return Err(PasskeyError::WrongCeremonyState(
                "ceremony kind does not match this completion".into(),
            ));
        }
        if self.state != CeremonyState::AwaitingAuthenticator {
            return Err(PasskeyError::WrongCeremonyState(format!(
                "cannot complete from {:?}",
                self.state
            )));
        }
        self.check_live(now_unix)
    }

    /// Verify an assertion end to end and record it: client
    /// data (type, issued challenge, origin in RP scope, no
    /// cross-origin), authenticator data (rpIdHash, UP, UV
    /// policy, no attested data in an assertion), credential
    /// binding (registered, this RP, on the allow list when
    /// one was issued, user handle / expected user match,
    /// backup-eligibility unchanged), signature against the
    /// registered COSE key, and sign-counter clone detection
    /// (a possible clone fails closed, never authenticates).
    pub fn complete_assertion(
        &mut self,
        registry: &mut PasskeyRegistry,
        assertion: &Assertion,
        now_unix: i64,
    ) -> PasskeyResult<VerifiedAssertion> {
        self.begin_completion(CeremonyType::Get, now_unix)?;
        match self.verify_assertion(registry, assertion, now_unix) {
            Ok(verified) => {
                self.state = CeremonyState::Completed;
                self.wipe_challenge();
                Ok(verified)
            }
            Err(e) => Err(self.fail_with(e)),
        }
    }

    fn verify_assertion(
        &mut self,
        registry: &mut PasskeyRegistry,
        assertion: &Assertion,
        now_unix: i64,
    ) -> PasskeyResult<VerifiedAssertion> {
        if assertion.credential_id.is_empty()
            || assertion.credential_id.len() > MAX_CREDENTIAL_ID_LEN
        {
            return Err(PasskeyError::Validation(
                "assertion credential id length out of range".into(),
            ));
        }
        let client_data = parse_client_data_json(&assertion.client_data_json)?;
        check_client_data(
            &client_data,
            CeremonyType::Get,
            &self.challenge,
            &self.rp,
            &self
                .expected_origins
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        )?;
        let auth_data = parse_authenticator_data(&assertion.authenticator_data)?;
        check_authenticator_data_policy(
            &auth_data,
            &rp_id_hash(&self.rp.id),
            self.user_verification,
        )?;
        if auth_data.attested.is_some() {
            return Err(PasskeyError::Validation(
                "assertion carries attested credential data".into(),
            ));
        }
        // One indistinguishable refusal for every binding
        // failure below (allow list, unknown credential, RP,
        // expected user, user handle, discoverability, backup
        // eligibility, signature): distinguishing them before
        // proof of possession is an oracle for credential
        // existence and credential-to-user binding.
        let refused = || PasskeyError::Validation("assertion refused".into());
        if !self.allow_credentials.is_empty()
            && !self
                .allow_credentials
                .iter()
                .any(|d| d.id == assertion.credential_id)
        {
            return Err(refused());
        }
        // Bind to the registered credential: RP, user and
        // key material all come from the registry entry,
        // never from the assertion or the caller.
        let credential = registry
            .list()
            .iter()
            .find(|c| c.credential_id == assertion.credential_id)
            .ok_or_else(refused)?
            .clone();
        if credential.rp_id != self.rp.id {
            return Err(refused());
        }
        if self.allow_credentials.is_empty() && !credential.discoverable {
            // Usernameless flow requires a discoverable
            // credential; a non-discoverable one presented here
            // was not created for it.
            return Err(refused());
        }
        if let Some(expected) = &self.expected_user_id {
            if &credential.user_id != expected {
                return Err(refused());
            }
        }
        match &assertion.user_handle {
            Some(handle) => {
                if handle.is_empty() || handle.len() > 64 || handle != &credential.user_id {
                    return Err(refused());
                }
            }
            None if self.allow_credentials.is_empty() => {
                return Err(refused());
            }
            None => {}
        }
        if auth_data.backup_eligible != credential.backup_eligible {
            return Err(refused());
        }
        // Registered key: strength was validated at entry,
        // so this does not re-run subgroup/primality checks
        // on every assertion attempt.
        verify_assertion_signature_inner(
            credential.algorithm,
            &credential.cose_public_key,
            &assertion.authenticator_data,
            &client_data_hash(&assertion.client_data_json),
            &assertion.signature,
            true,
        )
        .map_err(|_| refused())?;
        let verdict = registry.record_assertion(
            &assertion.credential_id,
            auth_data.sign_count,
            auth_data.backed_up,
            now_unix,
        )?;
        if let SignCountVerdict::PossibleClone {
            previous,
            presented,
        } = verdict
        {
            return Err(PasskeyError::PossibleClone {
                previous,
                presented,
            });
        }
        Ok(VerifiedAssertion {
            rp_id: credential.rp_id.clone(),
            credential_id: credential.credential_id.clone(),
            user_id: credential.user_id.clone(),
            user_name: credential.user_name.clone(),
            user_verified: auth_data.user_verified,
            backed_up: auth_data.backed_up,
            sign_count: auth_data.sign_count,
        })
    }

    /// Verify a registration response against the issued
    /// creation options and register the attested credential
    /// under the ceremony's RP/user identity (never identity
    /// fields from the response): client data (type, issued
    /// challenge, origin scope), authenticator data
    /// (rpIdHash, UP, UV policy, attested credential present),
    /// algorithm offered, credential not excluded and not
    /// already registered. Non-`none` attestation formats
    /// are refused: their statements are not verified here.
    pub fn complete_registration(
        &mut self,
        registry: &mut PasskeyRegistry,
        response: &RegistrationResponse,
        now_unix: i64,
    ) -> PasskeyResult<RegisteredPasskey> {
        self.begin_completion(CeremonyType::Create, now_unix)?;
        match self.verify_registration(registry, response, now_unix) {
            Ok(registered) => {
                self.state = CeremonyState::Completed;
                self.wipe_challenge();
                Ok(registered)
            }
            Err(e) => Err(self.fail_with(e)),
        }
    }

    fn verify_registration(
        &mut self,
        registry: &mut PasskeyRegistry,
        response: &RegistrationResponse,
        now_unix: i64,
    ) -> PasskeyResult<RegisteredPasskey> {
        if response.transports.len() > 5 {
            return Err(PasskeyError::Validation(
                "too many authenticator transports".into(),
            ));
        }
        match response.attestation_format.as_str() {
            "none" => {}
            // Recognized formats whose statements we cannot
            // verify yet; anything else is malformed, not
            // "not implemented".
            "packed" | "fido-u2f" | "android-key" | "android-safetynet" | "tpm" | "apple" => {
                return Err(PasskeyError::NotImplemented(
                    "attestation statement verification",
                ));
            }
            _ => {
                return Err(PasskeyError::Malformed("unknown attestation format".into()));
            }
        }
        // Issued policy must not silently downgrade: a
        // discoverable request answered with a non-discoverable
        // credential, or an attachment request the reported
        // transports contradict, is refused whole.
        if self.discoverable != response.discoverable {
            return Err(PasskeyError::Validation(
                "discoverable credential policy was not honoured".into(),
            ));
        }
        match self.attachment {
            Some(AuthenticatorAttachment::Platform)
                if response.transports != [AuthenticatorTransport::Internal] =>
            {
                return Err(PasskeyError::Validation(
                    "platform authenticator was requested but not reported".into(),
                ));
            }
            Some(AuthenticatorAttachment::CrossPlatform)
                if response.transports.is_empty()
                    || response
                        .transports
                        .contains(&AuthenticatorTransport::Internal) =>
            {
                return Err(PasskeyError::Validation(
                    "cross-platform authenticator was requested but not reported".into(),
                ));
            }
            _ => {}
        }
        let client_data = parse_client_data_json(&response.client_data_json)?;
        check_client_data(
            &client_data,
            CeremonyType::Create,
            &self.challenge,
            &self.rp,
            &self
                .expected_origins
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        )?;
        let auth_data = parse_authenticator_data(&response.authenticator_data)?;
        check_authenticator_data_policy(
            &auth_data,
            &rp_id_hash(&self.rp.id),
            self.user_verification,
        )?;
        let attested = auth_data.attested.ok_or_else(|| {
            PasskeyError::Validation("registration carries no attested credential".into())
        })?;
        if self
            .exclude_credentials
            .iter()
            .any(|d| d.id == attested.credential_id)
        {
            return Err(PasskeyError::Validation(
                "credential is on the exclude list".into(),
            ));
        }
        let (key, consumed) = parse_cose_public_key(&attested.cose_public_key)?;
        if consumed != attested.cose_public_key.len() {
            return Err(PasskeyError::Malformed(
                "trailing bytes after attested COSE key".into(),
            ));
        }
        if !self.algorithms.contains(&key.algorithm()) {
            return Err(PasskeyError::Validation(
                "attested algorithm was not offered".into(),
            ));
        }
        let registered = RegisteredPasskey {
            credential_id: attested.credential_id,
            rp_id: self.rp.id.clone(),
            user_id: self.user_id.clone(),
            user_name: self.user_name.clone(),
            algorithm: key.algorithm(),
            cose_public_key: attested.cose_public_key,
            transports: response.transports.clone(),
            discoverable: response.discoverable,
            backup_eligible: auth_data.backup_eligible,
            backed_up: auth_data.backed_up,
            sign_count: auth_data.sign_count,
            created_unix: now_unix,
            last_used_unix: None,
        };
        // register() re-validates key/algorithm/user binding
        // and refuses duplicates and a full registry.
        registry.register(registered.clone())?;
        Ok(registered)
    }
}

/// The seam where a real authenticator stack plugs in (CTAP2 over
/// USB/NFC/BLE, Windows Hello, Touch ID, Android Credential
/// Manager). Implementations perform the platform ceremony and
/// return the raw response; the caller must still complete the
/// bound [`Ceremony`] against the registry — a backend result
/// on its own is never an authenticated identity.
pub trait PasskeyBackend {
    fn backend_label(&self) -> &'static str;
    fn is_available(&self) -> bool;
    fn create_credential(
        &mut self,
        options: &CreationOptions,
    ) -> PasskeyResult<RegistrationResponse>;
    fn get_assertion(&mut self, options: &RequestOptions) -> PasskeyResult<Assertion>;
}

/// Default backend: none. Every ceremony fails closed with
/// `BackendUnavailable`, and the label says so wherever the UI
/// shows it. This is what ships until a platform backend exists.
pub struct UnavailablePasskeyBackend;

impl PasskeyBackend for UnavailablePasskeyBackend {
    fn backend_label(&self) -> &'static str {
        "Passkeys not available yet (no authenticator backend in this build)"
    }
    fn is_available(&self) -> bool {
        false
    }
    fn create_credential(
        &mut self,
        options: &CreationOptions,
    ) -> PasskeyResult<RegistrationResponse> {
        options.validate()?;
        Err(PasskeyError::BackendUnavailable)
    }
    fn get_assertion(&mut self, options: &RequestOptions) -> PasskeyResult<Assertion> {
        options.validate()?;
        Err(PasskeyError::BackendUnavailable)
    }
}

/// SHA-256(rpId), the value authenticator data carries.
pub fn rp_id_hash(rp_id: &str) -> [u8; 32] {
    foundation::crypto::sha256(rp_id.as_bytes())
}

/// SHA-256(clientDataJSON), the hash appended to authenticator
/// data in the signed message.
pub fn client_data_hash(client_data_json: &str) -> [u8; 32] {
    foundation::crypto::sha256(client_data_json.as_bytes())
}

/// Low-level signature check only (WebAuthn §7.2 step 20):
/// the key is caller-supplied, so `Ok` here is NOT an
/// authenticated identity — use
/// [`Ceremony::complete_assertion`], which binds challenge,
/// RP, user and the registered key. ES256/RS256 are ECDSA/RSA over SHA-256 of
/// `authenticatorData || clientDataHash`; EdDSA is pure
/// Ed25519 over the same concatenation. The COSE key is parsed
/// strictly and must match `algorithm`; a key whose embedded
/// alg disagrees was already refused by the parser. Returns
/// `Ok` only when the signature actually verifies.
pub fn verify_assertion_signature(
    algorithm: CoseAlgorithm,
    cose_public_key: &[u8],
    authenticator_data: &[u8],
    client_data_hash: &[u8; 32],
    signature: &[u8],
) -> PasskeyResult<()> {
    verify_assertion_signature_inner(
        algorithm,
        cose_public_key,
        authenticator_data,
        client_data_hash,
        signature,
        false,
    )
}

/// Strict DER `SEQUENCE { INTEGER r, INTEGER s }` (the ES256
/// signature form CTAP/WebAuthn defines) to raw `r || s`.
/// The foundation verifier also accepts raw JOSE form and
/// treats every 64-byte input as raw, so passing DER through
/// would both accept a form authenticators never emit and
/// misread a legitimate 64-byte DER signature. Canonical
/// INTEGERs only: no negative, no redundant leading zero,
/// at most 33 content bytes with the sign pad stripped.
fn es256_der_to_raw(signature: &[u8]) -> Option<[u8; 64]> {
    if signature.len() < 8
        || signature.len() > 72
        || signature[0] != 0x30
        || usize::from(signature[1]) != signature.len() - 2
    {
        return None;
    }
    let mut pos = 2usize;
    let mut raw = [0u8; 64];
    for half in 0..2 {
        if signature.get(pos) != Some(&0x02) {
            return None;
        }
        let len = usize::from(*signature.get(pos + 1)?);
        let start = pos + 2;
        let end = start.checked_add(len)?;
        let content = signature.get(start..end)?;
        if content.is_empty()
            || content.len() > 33
            || content[0] & 0x80 != 0
            || (content.len() > 1 && content[0] == 0 && content[1] & 0x80 == 0)
        {
            return None;
        }
        let value = if content.len() == 33 {
            if content[0] != 0 {
                return None;
            }
            &content[1..]
        } else {
            content
        };
        raw[half * 32 + (32 - value.len())..half * 32 + 32].copy_from_slice(value);
        pos = end;
    }
    if pos != signature.len() {
        return None;
    }
    Some(raw)
}

fn verify_assertion_signature_inner(
    algorithm: CoseAlgorithm,
    cose_public_key: &[u8],
    authenticator_data: &[u8],
    client_data_hash: &[u8; 32],
    signature: &[u8],
    registered_key: bool,
) -> PasskeyResult<()> {
    if cose_public_key.is_empty()
        || cose_public_key.len() > 4096
        || authenticator_data.len() < 37
        || authenticator_data.len() > MAX_AUTHENTICATOR_DATA_LEN
        || signature.is_empty()
        || signature.len() > 1024
        || client_data_hash.iter().all(|b| *b == 0)
    {
        return Err(PasskeyError::Malformed(
            "assertion inputs out of bounds".into(),
        ));
    }
    // Authenticator data must itself parse (flags, attested
    // split, extensions) before its bytes are trusted as the
    // signed prefix.
    parse_authenticator_data(authenticator_data)?;
    let (key, consumed) = if registered_key {
        parse_cose_public_key_trusted(cose_public_key)?
    } else {
        parse_cose_public_key(cose_public_key)?
    };
    if consumed != cose_public_key.len() {
        return Err(PasskeyError::Malformed(
            "trailing bytes after COSE key".into(),
        ));
    }
    if key.algorithm() != algorithm {
        return Err(PasskeyError::Validation(
            "COSE key does not match the claimed algorithm".into(),
        ));
    }
    let mut message = Vec::with_capacity(authenticator_data.len() + 32);
    message.extend_from_slice(authenticator_data);
    message.extend_from_slice(client_data_hash);
    // Exact signature shape per algorithm, checked here
    // rather than left to each verifier's leniency: DER for
    // ES256, 64 bytes for EdDSA, one modulus for RS256.
    let verified = match &key {
        CosePublicKey::Ec2 { x, y } => {
            let Some(raw) = es256_der_to_raw(signature) else {
                return Err(PasskeyError::SignatureInvalid);
            };
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..33].copy_from_slice(x);
            uncompressed[33..65].copy_from_slice(y);
            // from_uncompressed checks the point is on-curve.
            foundation::verify::P256PublicKey::from_uncompressed(&uncompressed)
                .is_some_and(|k| k.verify(foundation::verify::HashAlg::Sha256, &message, &raw))
        }
        CosePublicKey::Okp { x } => {
            signature.len() == 64 && foundation::verify::verify_ed25519(x, &message, signature)
        }
        CosePublicKey::Rsa { n, e } => {
            signature.len() == n.len()
                && foundation::verify::RsaPublicKey::new(n, e).verify_pkcs1_v15(
                    foundation::verify::HashAlg::Sha256,
                    &message,
                    signature,
                )
        }
    };
    if verified {
        Ok(())
    } else {
        Err(PasskeyError::SignatureInvalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rp() -> RelyingParty {
        RelyingParty {
            id: "example.com".into(),
            name: "Example".into(),
        }
    }

    #[test]
    fn base64url_rfc4648_vectors() {
        // RFC 4648 §10 vectors, unpadded, plus URL-safe alphabet.
        for (raw, encoded) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64url_encode(raw.as_bytes()), encoded);
            assert_eq!(base64url_decode(encoded).unwrap(), raw.as_bytes());
        }
        assert_eq!(base64url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(base64url_decode("-_8").unwrap(), vec![0xfb, 0xff]);
        assert!(base64url_decode("Zm9vYg==").is_err(), "padded form refused");
        assert!(base64url_decode("Zm9v!").is_err());
        assert!(base64url_decode("Z").is_err());
    }

    #[test]
    fn rp_id_and_origin_scope_rules() {
        assert!(rp().validate().is_ok());
        for bad in [
            "https://example.com",
            "example.com:443",
            "example.com/path",
            ".example.com",
            "exa mple.com",
            "",
        ] {
            let candidate = RelyingParty {
                id: bad.into(),
                name: "X".into(),
            };
            assert!(candidate.validate().is_err(), "{bad} must be refused");
        }
        assert!(rp().origin_in_scope("https://example.com"));
        assert!(rp().origin_in_scope("https://login.example.com"));
        assert!(!rp().origin_in_scope("https://example.com.evil.com"));
        assert!(!rp().origin_in_scope("https://notexample.com"));
        assert!(!rp().origin_in_scope("http://example.com"));
        let local = RelyingParty {
            id: "localhost".into(),
            name: "Dev".into(),
        };
        assert!(local.origin_in_scope("http://localhost:8080"));
    }

    #[test]
    fn creation_and_request_options_validate() {
        let opts = CreationOptions::new(
            rp(),
            vec![1, 2, 3, 4],
            "roshan",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
        )
        .unwrap();
        assert_eq!(opts.algorithms[0], CoseAlgorithm::Es256);
        assert!(opts.discoverable);
        // Short challenge, empty user id, no algorithms: refused.
        assert!(CreationOptions::new(rp(), vec![1], "roshan", vec![7u8; 8]).is_err());
        assert!(CreationOptions::new(
            rp(),
            vec![],
            "roshan",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68
            ]
        )
        .is_err());
        let mut no_algs = opts.clone();
        no_algs.algorithms.clear();
        assert!(no_algs.validate().is_err());
        let request = RequestOptions::new(
            "example.com",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13,
            ],
        )
        .unwrap();
        assert!(request.is_discoverable_flow());
        assert!(RequestOptions::new(
            "https://example.com",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13
            ]
        )
        .is_err());
        assert_eq!(CoseAlgorithm::from_cose_id(-7), Some(CoseAlgorithm::Es256));
        assert_eq!(CoseAlgorithm::from_cose_id(-999), None);
        // Verification is real for every modeled algorithm.
        assert!(CoseAlgorithm::Es256.verification_available());
        assert!(CoseAlgorithm::EdDsa.verification_available());
        assert!(CoseAlgorithm::Rs256.verification_available());
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// COSE EC2 key for the OpenSSL-generated P-256 test vector.
    fn cose_ec2() -> Vec<u8> {
        let xy = hex(
            "ff0d59715a7efbb4e54dd4088dd030c34c8fb2e2773cc0ab2ded3b604f7ae39a\
                      d4b5e02ef3442d701f3ca82c184462ac6f2a7466a220de11364a539fd74c8968",
        );
        let mut out = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        out.extend_from_slice(&xy[..32]);
        out.extend_from_slice(&[0x22, 0x58, 0x20]);
        out.extend_from_slice(&xy[32..]);
        out
    }

    fn auth_data(flags: u8, sign_count: u32, attested_id: Option<&[u8]>) -> Vec<u8> {
        let mut bytes = vec![0xabu8; 32];
        bytes.push(flags);
        bytes.extend_from_slice(&sign_count.to_be_bytes());
        if let Some(id) = attested_id {
            bytes.extend_from_slice(&[0u8; 16]); // AAGUID
            bytes.extend_from_slice(&(id.len() as u16).to_be_bytes());
            bytes.extend_from_slice(id);
            bytes.extend_from_slice(&cose_ec2());
        }
        bytes
    }

    #[test]
    fn authenticator_data_parsing_and_policy() {
        // UP|UV, counter 41, no attestation.
        let data = parse_authenticator_data(&auth_data(0x05, 41, None)).unwrap();
        assert!(data.user_present && data.user_verified);
        assert_eq!(data.sign_count, 41);
        assert!(data.attested.is_none());
        let expected = [0xabu8; 32];
        assert!(
            check_authenticator_data_policy(&data, &expected, UserVerification::Required).is_ok()
        );
        assert!(
            check_authenticator_data_policy(&data, &[0u8; 32], UserVerification::Preferred)
                .is_err()
        );
        // UP only: UV-required policy must refuse.
        let up_only = parse_authenticator_data(&auth_data(0x01, 1, None)).unwrap();
        assert!(
            check_authenticator_data_policy(&up_only, &expected, UserVerification::Required)
                .is_err()
        );
        // AT flag with attested credential data + BE/BS flags.
        let attested = parse_authenticator_data(&auth_data(
            0x01 | 0x04 | 0x08 | 0x10 | 0x40,
            0,
            Some(b"cred-123"),
        ))
        .unwrap();
        assert!(attested.backup_eligible && attested.backed_up);
        let att = attested.attested.unwrap();
        assert_eq!(att.credential_id, b"cred-123");
        assert_eq!(att.cose_public_key, cose_ec2());
        assert!(attested.extensions.is_empty());
        // Truncation and trailing garbage are errors.
        assert!(parse_authenticator_data(&[0u8; 20]).is_err());
        let mut trailing = auth_data(0x01, 1, None);
        trailing.push(0xff);
        assert!(parse_authenticator_data(&trailing).is_err());
        assert!(parse_authenticator_data(&auth_data(0x41, 0, Some(b""))).is_err());
    }

    #[test]
    fn client_data_build_parse_and_checks() {
        let challenge: Vec<u8> = vec![
            0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
            0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
            0x71, 0x0d, 0xc9, 0x68,
        ];
        let json = build_client_data_json(
            CeremonyType::Get,
            &challenge,
            "https://login.example.com",
            false,
        );
        let parsed = parse_client_data_json(&json).unwrap();
        assert_eq!(parsed.ceremony, CeremonyType::Get);
        assert_eq!(parsed.challenge, challenge);
        assert_eq!(parsed.origin, "https://login.example.com");
        assert!(!parsed.cross_origin);
        assert!(check_client_data(
            &parsed,
            CeremonyType::Get,
            &challenge,
            &rp(),
            &["https://login.example.com"]
        )
        .is_ok());
        // Wrong ceremony, wrong challenge, foreign origin: refused.
        assert!(check_client_data(
            &parsed,
            CeremonyType::Create,
            &challenge,
            &rp(),
            &["https://login.example.com"]
        )
        .is_err());
        assert!(check_client_data(
            &parsed,
            CeremonyType::Get,
            &[4u8; 32],
            &rp(),
            &["https://login.example.com"]
        )
        .is_err());
        let foreign = parse_client_data_json(&build_client_data_json(
            CeremonyType::Get,
            &challenge,
            "https://example.com.evil.com",
            false,
        ))
        .unwrap();
        assert!(check_client_data(
            &foreign,
            CeremonyType::Get,
            &challenge,
            &rp(),
            &["https://example.com"]
        )
        .is_err());
        assert!(parse_client_data_json("{\"type\":\"webauthn.get\"}").is_err());
        assert!(parse_client_data_json("not json").is_err());
    }

    #[test]
    fn registry_clone_detection_and_revoke() {
        let mut registry = PasskeyRegistry::new();
        let credential = RegisteredPasskey {
            credential_id: b"cred-1234567890".to_vec(),
            rp_id: "example.com".into(),
            user_id: vec![9, 9],
            user_name: "roshan".into(),
            algorithm: CoseAlgorithm::Es256,
            cose_public_key: cose_ec2(),
            transports: vec![AuthenticatorTransport::Internal],
            discoverable: true,
            backup_eligible: true,
            backed_up: true,
            sign_count: 0,
            created_unix: 100,
            last_used_unix: None,
        };
        registry.register(credential.clone()).unwrap();
        assert!(registry.register(credential).is_err(), "duplicate refused");
        assert_eq!(registry.for_rp("example.com").len(), 1);
        assert_eq!(
            registry
                .record_assertion(b"cred-1234567890", 5, true, 200)
                .unwrap(),
            SignCountVerdict::Ok
        );
        // Repeated / regressed counter: possible clone, and the
        // stored counter must not move backwards.
        assert_eq!(
            registry
                .record_assertion(b"cred-1234567890", 5, true, 300)
                .unwrap(),
            SignCountVerdict::PossibleClone {
                previous: 5,
                presented: 5
            }
        );
        assert_eq!(
            registry
                .record_assertion(b"cred-1234567890", 3, true, 300)
                .unwrap(),
            SignCountVerdict::PossibleClone {
                previous: 5,
                presented: 3
            }
        );
        assert_eq!(registry.list()[0].sign_count, 5);
        assert!(registry.revoke(b"cred-1234567890"));
        assert!(!registry.revoke(b"cred-1234567890"));
    }

    #[test]
    fn hostile_client_data_and_origins_rejected() {
        let good = build_client_data_json(
            CeremonyType::Get,
            &&vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
            "https://example.com",
            false,
        );
        assert!(parse_client_data_json(&good).is_ok());
        for bad in [
            // Duplicate challenge: parsers must not disagree.
            good.replace("\"origin\"", "\"challenge\":\"AA\",\"origin\""),
            format!("{good} trailing"),
            good.replace("false", "false,\"admin\":true"),
            good.replace("\"crossOrigin\":false", "\"crossOrigin\":\"false\""),
            "{\"type\":\"webauthn.get\"}".to_string(),
            good.replace("webauthn.get", "webauthn.get\\u0000"),
            "x".repeat(MAX_CLIENT_DATA_LEN + 1),
        ] {
            assert!(parse_client_data_json(&bad).is_err(), "{bad}");
        }
        // Spoofed crossOrigin inside the origin string parses as
        // JSON but the real field stays false and origin scope
        // check rejects the mangled origin.
        let spoof = good.replace(
            "https://example.com",
            "https://example.com/\\\",\\\"crossOrigin\\\":true,\\\"x\\\":\\\"",
        );
        let parsed = parse_client_data_json(&spoof).unwrap();
        assert!(!parsed.cross_origin);
        assert!(check_client_data(
            &parsed,
            CeremonyType::Get,
            &&vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68
            ],
            &rp(),
            &["https://example.com"]
        )
        .is_err());
        // tokenBinding present is refused: id is unverified here.
        let tb = good.replace(
            "\"crossOrigin\":false",
            "\"crossOrigin\":false,\"tokenBinding\":{\"status\":\"present\",\"id\":\"abc\"}",
        );
        assert!(parse_client_data_json(&tb).is_err());
        for origin in [
            "https://example.com@evil.com",
            "https://evil.com@example.com",
            "https://example.com:443",
            "https://example.com:99999",
            "https://example.com:0443",
            "https://example.com/path",
            "https://example.com?x=1",
            "https://example.com.",
            "https://127.0.0.1",
            "https://example%2ecom",
            "https:\\\\example.com",
            "HTTPS://example.com",
        ] {
            assert!(!rp().origin_in_scope(origin), "{origin}");
        }
        assert!(rp().origin_in_scope("https://login.example.com:8443"));
        for id in [
            "EXAMPLE.com",
            "-bad.example.com",
            "bad-.example.com",
            "127.0.0.1",
            "intranet",
            "a..b.com",
        ] {
            assert!(
                RelyingParty {
                    id: id.into(),
                    name: "x".into()
                }
                .validate()
                .is_err(),
                "{id}"
            );
        }
    }

    #[test]
    fn canonical_base64url_and_auth_data_flags() {
        assert!(
            base64url_decode("Zh").is_err(),
            "non-canonical trailing bits"
        );
        assert!(base64url_decode("Zg=").is_err(), "wrong padding count");
        assert!(base64url_decode("Zg===").is_err());
        assert!(base64url_decode("Z=g=").is_err());
        assert!(base64url_decode("Zg==").is_err(), "padded form refused");
        assert!(base64url_decode(&"A".repeat(MAX_BASE64URL_LEN + 1)).is_err());
        // Reserved flags, BS without BE, ED with no bytes.
        for flags in [0x03u8, 0x21, 0x11, 0x81] {
            assert!(
                parse_authenticator_data(&auth_data(flags, 1, None)).is_err(),
                "{flags:#x}"
            );
        }
        assert!(parse_authenticator_data(&vec![0u8; MAX_AUTHENTICATOR_DATA_LEN + 1]).is_err());
        // Constant / oversized challenges refused.
        assert!(RequestOptions::new("example.com", vec![7u8; 32]).is_err());
        assert!(
            RequestOptions::new("example.com", (0..=255u8).cycle().take(300).collect()).is_err()
        );
    }

    #[test]
    fn ceremony_clock_rollback_and_single_use() {
        let request = RequestOptions::new(
            "example.com",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
        )
        .unwrap();
        let mut c =
            Ceremony::issue_for_request(&request, None, &["https://example.com"], 1_000).unwrap();
        assert_eq!(c.kind(), CeremonyType::Get);
        assert_eq!(c.rp_id(), "example.com");
        assert!(c.begin_authenticator(999).is_err());
        assert_eq!(c.state(), CeremonyState::Expired);
        assert!(c.challenge().is_empty(), "challenge wiped on expiry");
        assert!(!format!("{c:?}").contains("0, 1, 2"));
        // Options are validated at issue: a hand-mutated RP id
        // or challenge cannot bind a ceremony.
        let mut bad = request.clone();
        bad.rp_id = "bad..id".into();
        assert!(Ceremony::issue_for_request(&bad, None, &["https://example.com"], 0).is_err());
        let mut bad = request;
        bad.challenge = vec![1u8; 4];
        assert!(Ceremony::issue_for_request(&bad, None, &["https://example.com"], 0).is_err());
    }

    #[test]
    fn invalid_rp_and_cross_origin_fail_closed() {
        // An RP id that is itself invalid (bare TLD) must not
        // put every host under it in scope.
        let tld = RelyingParty {
            id: "com".into(),
            name: "X".into(),
        };
        assert!(!tld.origin_in_scope("https://anything.com"));
        assert!(!tld.origin_in_scope("https://com"));
        // Cross-origin ceremonies are refused by the policy
        // check, not left for callers to notice.
        let challenge: Vec<u8> = vec![
            0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
            0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
            0x71, 0x0d, 0xc9, 0x68,
        ];
        let json = build_client_data_json(
            CeremonyType::Get,
            &challenge,
            "https://login.example.com",
            true,
        );
        let parsed = parse_client_data_json(&json).unwrap();
        assert!(parsed.cross_origin);
        assert!(check_client_data(
            &parsed,
            CeremonyType::Get,
            &challenge,
            &rp(),
            &["https://login.example.com"]
        )
        .is_err());
    }

    #[test]
    fn ceremony_lifecycle_expiry_and_backend_fail_closed() {
        // There is no unbound "complete": finishing requires a
        // verified assertion/registration (auth2 tests below).
        // Expiry: 61 seconds later with a 60s timeout.
        let creation = CreationOptions::new(
            rp(),
            vec![1],
            "roshan",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
        )
        .unwrap();
        let mut stale =
            Ceremony::issue_for_creation(&creation, &["https://example.com"], 1_000).unwrap();
        assert_eq!(stale.begin_authenticator(1_061), Err(PasskeyError::Expired));
        assert_eq!(stale.state(), CeremonyState::Expired);
        // The shipped backend fails closed, with an honest label.
        let mut backend = UnavailablePasskeyBackend;
        assert!(!backend.is_available());
        assert!(backend.backend_label().contains("not available"));
        let creation = CreationOptions::new(
            rp(),
            vec![1],
            "roshan",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
        )
        .unwrap();
        assert_eq!(
            backend.create_credential(&creation).unwrap_err(),
            PasskeyError::BackendUnavailable
        );
        let request = RequestOptions::new(
            "example.com",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
        )
        .unwrap();
        assert_eq!(
            backend.get_assertion(&request).unwrap_err(),
            PasskeyError::BackendUnavailable
        );
        // Garbage key material is malformed, never success.
        assert!(verify_assertion_signature(
            CoseAlgorithm::Es256,
            &[1u8; 65],
            &[2u8; 37],
            &[3u8; 32],
            &[4u8; 64]
        )
        .is_err());
    }

    #[test]
    fn cose_parse_and_assertion_verification_vectors() {
        // OpenSSL-generated vectors: authData = 0xab*32 || 0x05 ||
        // signCount 41; clientDataHash = SHA-256 of the JSON below.
        let auth = auth_data(0x05, 41, None);
        let cd_hash = client_data_hash("{\"type\":\"webauthn.get\"}");
        assert_eq!(
            cd_hash.to_vec(),
            hex("0fbcf5f3474f8296a87cc6804a0dc77a055e4a1f051f6abf2a3e3cd41f7cf597")
        );
        // ES256 (DER signature from `openssl dgst -sha256 -sign`).
        let ec_sig = hex(
            "30440220173e9714eceb73fdbe6d72ea93fa2ecf392eb5150f059c75682cc9f734f1801c\
                          02203c96a8cb3655518ca19e3888d6db17b091d05ace8d3f623cd0d4f1164ad9ab2b",
        );
        let (key, consumed) = parse_cose_public_key(&cose_ec2()).unwrap();
        assert_eq!(consumed, cose_ec2().len());
        assert_eq!(key.algorithm(), CoseAlgorithm::Es256);
        assert!(verify_assertion_signature(
            CoseAlgorithm::Es256,
            &cose_ec2(),
            &auth,
            &cd_hash,
            &ec_sig
        )
        .is_ok());
        // Tampered signature / wrong hash / wrong algorithm claim.
        let mut bad = ec_sig.clone();
        bad[10] ^= 1;
        assert_eq!(
            verify_assertion_signature(CoseAlgorithm::Es256, &cose_ec2(), &auth, &cd_hash, &bad),
            Err(PasskeyError::SignatureInvalid)
        );
        assert!(verify_assertion_signature(
            CoseAlgorithm::Es256,
            &cose_ec2(),
            &auth,
            &[9u8; 32],
            &ec_sig
        )
        .is_err());
        assert!(verify_assertion_signature(
            CoseAlgorithm::EdDsa,
            &cose_ec2(),
            &auth,
            &cd_hash,
            &ec_sig
        )
        .is_err());
        // RS256 (2048-bit OpenSSL vector, e = 65537).
        let n = hex("dc4942a03a2436fa6fa8531a54abbcc7213dcd88e1aab45f0cbc1f0b878f1cc0a9c74fb2fe49b43246aafd37563a0367664fdcad945c69c43d8c5f6852ccfab54fed1bf65f137c674f77e4153bddfc1b3e5417b9f47db182c5360ae3f9d366074545c8c951e5fb8d2e1bac6d35cf7fd414f5876fffa90ea3bc5f287c43414d294b83279bcbc92380612b7b75e2caf99d016323e45b80704b9f902f84c275f8c7de3746332faf281777e4443a08756b1cff8cded9ea01f6425d27050d9e2a117c0a439b76ba1dc92655b706e519d5429bd664209ac108eebf3ffe0facd2b62e95ff7a03a4902f91bfa2f3865788e269df882eeecedc8f1a41f3eb26c7330ecbcf");
        let mut cose_rsa = vec![
            0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x59, 0x01, 0x00,
        ];
        cose_rsa.extend_from_slice(&n);
        cose_rsa.extend_from_slice(&[0x21, 0x43, 0x01, 0x00, 0x01]);
        let rsa_sig = hex("1eb8711d66f1f199ffe33f7ed3e7f0d040f4b85a568c162c31ec7a833328f8ea05009b298abf69089cd615cfb257928ebd56c777d026a5e9103c7bdb6790ffb6ba431154656cff91b8de011e9854f1f36e5d5cf004ae7641727c840c260d0cc81a578738fc8ce3f9ef169a132a15432ba58079b8f5cca085b8d61da3292a22af9f44532a86e7cbd1a4e94963a03c1eedd8cf4f5118187eea6227a3c92c1bdd0ae9865e8cba6609a4e73e89f54471752f17d5847430a4212b5c17b0a750aacc150e70b4420dc3a7be8b134a201add87518c83c274066b706ad464829665e551118a9a70787cd7acf3285f451534d1a8778527948b0925fca0fa61c109bf49a0c1");
        assert!(verify_assertion_signature(
            CoseAlgorithm::Rs256,
            &cose_rsa,
            &auth,
            &cd_hash,
            &rsa_sig
        )
        .is_ok());
        let mut bad_rsa = rsa_sig.clone();
        bad_rsa[0] ^= 1;
        assert!(verify_assertion_signature(
            CoseAlgorithm::Rs256,
            &cose_rsa,
            &auth,
            &cd_hash,
            &bad_rsa
        )
        .is_err());
        // EdDSA: sign with foundation's Ed25519 (RFC 8032).
        let seed = [7u8; 32];
        let public = foundation::verify::ed25519_public_key(&seed);
        let mut cose_okp = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        cose_okp.extend_from_slice(&public);
        let mut message = auth.clone();
        message.extend_from_slice(&cd_hash);
        let ed_sig = foundation::verify::sign_ed25519(&seed, &message);
        assert!(verify_assertion_signature(
            CoseAlgorithm::EdDsa,
            &cose_okp,
            &auth,
            &cd_hash,
            &ed_sig
        )
        .is_ok());
        assert!(verify_assertion_signature(
            CoseAlgorithm::EdDsa,
            &cose_okp,
            &auth,
            &[9u8; 32],
            &ed_sig
        )
        .is_err());
    }

    #[test]
    fn cose_parser_refuses_hostile_encodings() {
        // Indefinite-length map, duplicate keys, overlong int,
        // alg/kty mismatch, truncated byte string, wrong curve.
        assert!(parse_cose_public_key(&[0xbf, 0x01, 0x02, 0xff]).is_err());
        assert!(parse_cose_public_key(&[0xa2, 0x01, 0x02, 0x01, 0x02]).is_err());
        assert!(parse_cose_public_key(&[0xa1, 0x18, 0x01, 0x02]).is_err());
        let mut mismatch = cose_ec2();
        mismatch[4] = 0x27; // alg -8 on an EC2 key
        assert!(parse_cose_public_key(&mismatch).is_err());
        let mut truncated = cose_ec2();
        truncated.truncate(20);
        assert!(parse_cose_public_key(&truncated).is_err());
        let mut wrong_crv = cose_ec2();
        wrong_crv[6] = 0x02; // P-384 crv on a 32-byte key
        assert!(parse_cose_public_key(&wrong_crv).is_err());
        // Attested data with ED: extensions split from the key.
        let mut bytes = auth_data(0x01 | 0x40 | 0x80, 0, Some(b"cred-123"));
        bytes.extend_from_slice(&[0xa1, 0x63, b'a', b'p', b'p', 0x01]); // {"app":1}
        let parsed = parse_authenticator_data(&bytes).unwrap();
        assert_eq!(parsed.attested.unwrap().cose_public_key, cose_ec2());
        assert_eq!(parsed.extensions, vec![0xa1, 0x63, b'a', b'p', b'p', 0x01]);
        // Same tail without ED is trailing garbage: refused.
        let mut no_ed = auth_data(0x01 | 0x40, 0, Some(b"cred-123"));
        no_ed.extend_from_slice(&[0xa1, 0x63, b'a', b'p', b'p', 0x01]);
        assert!(parse_authenticator_data(&no_ed).is_err());
        // rp_id_hash is plain SHA-256.
        assert_eq!(
            rp_id_hash("example.com"),
            foundation::crypto::sha256(b"example.com")
        );
    }

    #[test]
    fn proof5_client_data_check_rejects_handbuilt_empty_challenge() {
        let data = ClientData {
            ceremony: CeremonyType::Get,
            challenge: Vec::new(),
            origin: "https://example.com".into(),
            cross_origin: false,
        };
        assert!(check_client_data(
            &data,
            CeremonyType::Get,
            &[],
            &rp(),
            &["https://example.com"]
        )
        .is_err());
        let constant = ClientData {
            ceremony: CeremonyType::Get,
            challenge: vec![7; 32],
            origin: "https://example.com".into(),
            cross_origin: false,
        };
        assert!(check_client_data(
            &constant,
            CeremonyType::Get,
            &[7; 32],
            &rp(),
            &["https://example.com"]
        )
        .is_err());
        // crossOrigin is a required CollectedClientData field.
        let challenge: Vec<u8> = vec![
            0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
            0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
            0x71, 0x0d, 0xc9, 0x68,
        ];
        let json = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://example.com\"}}",
            base64url_encode(&challenge)
        );
        assert!(
            parse_client_data_json(&json).is_err(),
            "missing crossOrigin"
        );
        let bad_binding = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://example.com\",\"crossOrigin\":false,\"tokenBinding\":{{\"status\":\"bogus\"}}}}",
            base64url_encode(&challenge)
        );
        assert!(
            parse_client_data_json(&bad_binding).is_err(),
            "bogus tokenBinding status"
        );
    }

    #[test]
    fn proof5_cose_rejects_wrong_kty_params_and_huge_rsa_exponent() {
        // OKP key carrying an EC2/RSA -3 parameter.
        let mut okp = vec![0xa4, 0x01, 0x01, 0x20, 0x06, 0x21, 0x58, 0x20];
        okp.extend_from_slice(&[7u8; 32]);
        okp.extend_from_slice(&[0x22, 0x58, 0x20]);
        okp.extend_from_slice(&[8u8; 32]);
        assert!(parse_cose_public_key(&okp).is_err(), "OKP with -3 param");
        // RSA exponent 2^64-1: verification DoS, not a real key.
        let mut rsa = vec![0xa3, 0x01, 0x03, 0x20, 0x59, 0x01, 0x00];
        rsa.extend_from_slice(&[0xffu8; 256]);
        rsa.extend_from_slice(&[0x21, 0x48]);
        rsa.extend_from_slice(&[0xffu8; 8]);
        assert!(parse_cose_public_key(&rsa).is_err(), "huge RSA exponent");
        // Transports are a 5-value enum; a huge list is quadratic work.
        let mut request = RequestOptions::new(
            "example.com",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
        )
        .unwrap();
        request.allow_credentials.push(CredentialDescriptor {
            id: vec![1],
            transports: vec![AuthenticatorTransport::Usb; 10_000],
        });
        assert!(request.validate().is_err(), "unbounded transports");
    }
    #[test]
    fn proof140_origin_rp_and_names_are_canonical_case_and_spacing() {
        assert!(rp().origin_in_scope("https://login.example.com"));
        assert!(!rp().origin_in_scope("https://LOGIN.example.com"));
        assert!(!rp().origin_in_scope("https://Login.Example.Com"));
        for bad_name in [" Example", "Example ", "Ex  ample"] {
            let candidate = RelyingParty {
                id: "example.com".into(),
                name: bad_name.into(),
            };
            assert!(candidate.validate().is_err(), "{bad_name:?}");
        }
        let mut registry = PasskeyRegistry::new();
        registry
            .register(RegisteredPasskey {
                credential_id: vec![1, 2, 3],
                rp_id: "example.com".into(),
                user_id: vec![1],
                user_name: "alice".into(),
                algorithm: CoseAlgorithm::Es256,
                cose_public_key: cose_ec2(),
                transports: vec![],
                discoverable: true,
                backup_eligible: false,
                backed_up: false,
                sign_count: 0,
                created_unix: 1,
                last_used_unix: None,
            })
            .unwrap();
        assert_eq!(registry.for_rp("example.com").len(), 1);
        assert!(registry.for_rp("EXAMPLE.COM").is_empty());
        assert!(registry.for_rp(" example.com").is_empty());
    }

    #[test]
    fn proof140_cbor_extensions_refuse_duplicate_keys_and_bad_utf8() {
        let mut auth = vec![0u8; 32];
        auth.push(0x81); // UP + ED
        auth.extend_from_slice(&[0, 0, 0, 1]);
        // Extension map {"a": 1, "a": 2}: duplicate keys, ambiguous.
        let mut dup = auth.clone();
        dup.extend_from_slice(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]);
        assert!(
            parse_authenticator_data(&dup).is_err(),
            "duplicate extension key"
        );
        // Extension map {"a": <text 0xff>}: invalid UTF-8 text string.
        let mut bad_utf8 = auth.clone();
        bad_utf8.extend_from_slice(&[0xa1, 0x61, b'a', 0x61, 0xff]);
        assert!(
            parse_authenticator_data(&bad_utf8).is_err(),
            "invalid UTF-8 extension text"
        );
        // Well-formed extension still parses.
        let mut good = auth;
        good.extend_from_slice(&[0xa1, 0x61, b'a', 0x01]);
        assert!(parse_authenticator_data(&good).is_ok());
    }
}

#[cfg(test)]
mod proof173_tests {
    use super::*;
    #[test]
    fn proof173_rp_tld_is_a_real_tld_shape() {
        for bad in [
            "example.c",
            "example.1a",
            "example.a1",
            "example.123abc",
            "login.example.x",
        ] {
            assert!(
                RelyingParty {
                    id: bad.into(),
                    name: "x".into()
                }
                .validate()
                .is_err(),
                "{bad} must be refused"
            );
            assert!(
                !RelyingParty {
                    id: "example.com".into(),
                    name: "x".into()
                }
                .origin_in_scope(&format!("https://{bad}")),
                "origin {bad} out of scope"
            );
        }
        for good in ["example.com", "example.co.uk", "example.xn--p1ai"] {
            assert!(
                RelyingParty {
                    id: good.into(),
                    name: "x".into()
                }
                .validate()
                .is_ok(),
                "{good} must validate"
            );
        }
    }
}

#[cfg(test)]
mod auth2_binding_tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    // OpenSSL Ed25519 vector: authData rpIdHash=SHA256(example.com),
    // flags UP|UV|BE|BS, signCount 41; clientDataJSON is the
    // webauthn.get echo of the fixture challenge at https://example.com.
    fn cose_okp() -> Vec<u8> {
        hex("a401010327200621582060b9e7406189aff35b017111a9e75e0153d93c85674d3ebc710de204ed446f00")
    }
    fn assertion() -> Assertion {
        Assertion {
            credential_id: b"cred-1234567890".to_vec(),
            authenticator_data: hex(
                "a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce19471d00000029",
            ),
            client_data_json: build_client_data_json(
                CeremonyType::Get,
                &vec![0x9e,0x37,0x11,0xc4,0x5a,0x02,0xf1,0x88,0x3d,0x6b,0xd0,0x27,0x94,0x4e,0xa9,0x13,0x7c,0xe5,0x60,0x1f,0xb8,0x42,0xdd,0x09,0x86,0x53,0xfa,0x2c,0x71,0x0d,0xc9,0x68],
                "https://example.com",
                false,
            ),
            signature: hex(
                "04a961f69a4e2723cddc89fc4d7de167e472470630ec2a7c63fee5354c49b4481b7b6d69140650e2ceaafa15f87634447b41800f2b272f9e0e2ed7b65b3b8d05",
            ),
            user_handle: Some(vec![9, 9]),
        }
    }
    fn registration() -> RegistrationResponse {
        RegistrationResponse {
            // UP|UV|BE|BS|AT, signCount 0, AAGUID 0, cred id, COSE OKP.
            authenticator_data: hex(
                "a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce19475d0000000000000000000000000000000000000000000f637265642d31323334353637383930a401010327200621582060b9e7406189aff35b017111a9e75e0153d93c85674d3ebc710de204ed446f00",
            ),
            client_data_json: build_client_data_json(
                CeremonyType::Create,
                &&vec![0x9e,0x37,0x11,0xc4,0x5a,0x02,0xf1,0x88,0x3d,0x6b,0xd0,0x27,0x94,0x4e,0xa9,0x13,0x7c,0xe5,0x60,0x1f,0xb8,0x42,0xdd,0x09,0x86,0x53,0xfa,0x2c,0x71,0x0d,0xc9,0x68],
                "https://example.com",
                false,
            ),
            attestation_format: "none".into(),
            transports: vec![AuthenticatorTransport::Internal],
            discoverable: true,
        }
    }
    fn creation() -> CreationOptions {
        CreationOptions::new(
            RelyingParty {
                id: "example.com".into(),
                name: "Example".into(),
            },
            vec![9, 9],
            "roshan",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
        )
        .unwrap()
    }
    fn registered_registry() -> PasskeyRegistry {
        let mut registry = PasskeyRegistry::new();
        let mut ceremony =
            Ceremony::issue_for_creation(&creation(), &["https://example.com"], 1_000).unwrap();
        ceremony.begin_authenticator(1_001).unwrap();
        let registered = ceremony
            .complete_registration(&mut registry, &registration(), 1_002)
            .unwrap();
        assert_eq!(registered.user_id, vec![9, 9]);
        assert_eq!(registered.cose_public_key, cose_okp());
        assert_eq!(registered.algorithm, CoseAlgorithm::EdDsa);
        assert!(registered.backup_eligible && registered.backed_up);
        assert_eq!(ceremony.state(), CeremonyState::Completed);
        registry
    }
    fn get_ceremony(allow: bool, expected: Option<&[u8]>) -> Ceremony {
        let mut request = RequestOptions::new(
            "example.com",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
        )
        .unwrap();
        if allow {
            request.allow_credentials.push(CredentialDescriptor {
                id: b"cred-1234567890".to_vec(),
                transports: vec![],
            });
        }
        let mut ceremony =
            Ceremony::issue_for_request(&request, expected, &["https://example.com"], 2_000)
                .unwrap();
        ceremony.begin_authenticator(2_001).unwrap();
        ceremony
    }

    #[test]
    fn auth2_bound_registration_then_assertion() {
        let mut registry = registered_registry();
        // Discoverable flow: user handle binds the identity.
        let mut ceremony = get_ceremony(false, None);
        let verified = ceremony
            .complete_assertion(&mut registry, &assertion(), 2_002)
            .unwrap();
        assert_eq!(verified.user_id, vec![9, 9]);
        assert_eq!(verified.user_name, "roshan");
        assert!(verified.user_verified && verified.backed_up);
        assert_eq!(verified.sign_count, 41);
        assert_eq!(registry.list()[0].sign_count, 41);
        assert_eq!(registry.list()[0].last_used_unix, Some(2_002));
        // Replay of the same counter is a possible clone and
        // fails closed, even with a valid signature.
        let mut ceremony = get_ceremony(false, None);
        assert!(ceremony
            .complete_assertion(&mut registry, &assertion(), 2_003)
            .is_err());
        assert_eq!(ceremony.state(), CeremonyState::Failed);
    }

    #[test]
    fn auth2_assertion_binding_refusals_consume_challenge() {
        // Wrong user handle.
        let mut registry = registered_registry();
        let mut bad = assertion();
        bad.user_handle = Some(vec![1]);
        let mut ceremony = get_ceremony(false, None);
        assert!(ceremony
            .complete_assertion(&mut registry, &bad, 2_002)
            .is_err());
        // The challenge is consumed: the good assertion cannot
        // retry on the same ceremony.
        assert!(ceremony
            .complete_assertion(&mut registry, &assertion(), 2_002)
            .is_err());
        assert_eq!(registry.list()[0].sign_count, 0, "nothing recorded");
        // Missing user handle in discoverable flow.
        let mut bad = assertion();
        bad.user_handle = None;
        let mut ceremony = get_ceremony(false, None);
        assert!(ceremony
            .complete_assertion(&mut registry, &bad, 2_002)
            .is_err());
        // Expected-user mismatch (username-first flow).
        let mut ceremony = get_ceremony(true, Some(&[1]));
        assert!(ceremony
            .complete_assertion(&mut registry, &assertion(), 2_002)
            .is_err());
        // Credential not on the allow list.
        let mut request = RequestOptions::new(
            "example.com",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
        )
        .unwrap();
        request.allow_credentials.push(CredentialDescriptor {
            id: b"other-credential".to_vec(),
            transports: vec![],
        });
        let mut ceremony =
            Ceremony::issue_for_request(&request, None, &["https://example.com"], 2_000).unwrap();
        ceremony.begin_authenticator(2_001).unwrap();
        assert!(ceremony
            .complete_assertion(&mut registry, &assertion(), 2_002)
            .is_err());
        // Tampered signature against the registered key.
        let mut bad = assertion();
        bad.signature[0] ^= 1;
        let mut ceremony = get_ceremony(true, Some(&[9, 9]));
        assert_eq!(
            ceremony.complete_assertion(&mut registry, &bad, 2_002),
            Err(PasskeyError::Validation("assertion refused".into())),
            "binding/signature failures are indistinguishable pre-proof"
        );
        // Unknown credential id: no caller-supplied key path.
        let mut bad = assertion();
        bad.credential_id = b"attacker-cred".to_vec();
        let mut ceremony = get_ceremony(false, None);
        assert!(ceremony
            .complete_assertion(&mut registry, &bad, 2_002)
            .is_err());
        // Wrong ceremony kind / not begun.
        let mut ceremony =
            Ceremony::issue_for_creation(&creation(), &["https://example.com"], 2_000).unwrap();
        assert!(ceremony
            .complete_assertion(&mut registry, &assertion(), 2_001)
            .is_err());
        let request = RequestOptions::new(
            "example.com",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
        )
        .unwrap();
        let mut ceremony =
            Ceremony::issue_for_request(&request, None, &["https://example.com"], 2_000).unwrap();
        assert!(
            ceremony
                .complete_assertion(&mut registry, &assertion(), 2_001)
                .is_err(),
            "must begin first"
        );
    }

    #[test]
    fn auth2_registration_binding_refusals() {
        // Non-none attestation is refused, never silently trusted.
        let mut registry = PasskeyRegistry::new();
        let mut response = registration();
        response.attestation_format = "packed".into();
        let mut ceremony =
            Ceremony::issue_for_creation(&creation(), &["https://example.com"], 1_000).unwrap();
        ceremony.begin_authenticator(1_001).unwrap();
        assert_eq!(
            ceremony.complete_registration(&mut registry, &response, 1_002),
            Err(PasskeyError::NotImplemented(
                "attestation statement verification"
            ))
        );
        assert!(registry.list().is_empty());
        // Excluded credential.
        let mut opts = creation();
        opts.exclude_credentials.push(CredentialDescriptor {
            id: b"cred-1234567890".to_vec(),
            transports: vec![],
        });
        let mut ceremony =
            Ceremony::issue_for_creation(&opts, &["https://example.com"], 1_000).unwrap();
        ceremony.begin_authenticator(1_001).unwrap();
        assert!(ceremony
            .complete_registration(&mut registry, &registration(), 1_002)
            .is_err());
        // Algorithm not offered.
        let mut opts = creation();
        opts.algorithms = vec![CoseAlgorithm::Es256];
        let mut ceremony =
            Ceremony::issue_for_creation(&opts, &["https://example.com"], 1_000).unwrap();
        ceremony.begin_authenticator(1_001).unwrap();
        assert!(ceremony
            .complete_registration(&mut registry, &registration(), 1_002)
            .is_err());
        // Wrong challenge echo.
        let mut response = registration();
        response.client_data_json = build_client_data_json(
            CeremonyType::Create,
            &(32..64u8).collect::<Vec<_>>(),
            "https://example.com",
            false,
        );
        let mut ceremony =
            Ceremony::issue_for_creation(&creation(), &["https://example.com"], 1_000).unwrap();
        ceremony.begin_authenticator(1_001).unwrap();
        assert!(ceremony
            .complete_registration(&mut registry, &response, 1_002)
            .is_err());
        assert!(registry.list().is_empty(), "no partial registration");
        // Duplicate registration of the same credential.
        let mut registry = registered_registry();
        let mut ceremony =
            Ceremony::issue_for_creation(&creation(), &["https://example.com"], 3_000).unwrap();
        ceremony.begin_authenticator(3_001).unwrap();
        assert!(ceremony
            .complete_registration(&mut registry, &registration(), 3_002)
            .is_err());
        // Registry refuses key/algorithm mismatch, empty user
        // id, and backed-up without eligibility.
        let mut bad = registry.list()[0].clone();
        bad.credential_id = b"another-cred".to_vec();
        bad.algorithm = CoseAlgorithm::Es256;
        assert!(PasskeyRegistry::new().register(bad).is_err());
        let mut bad = registry.list()[0].clone();
        bad.credential_id = b"another-cred".to_vec();
        bad.user_id = Vec::new();
        assert!(PasskeyRegistry::new().register(bad).is_err());
        let mut bad = registry.list()[0].clone();
        bad.credential_id = b"another-cred".to_vec();
        bad.backup_eligible = false;
        assert!(PasskeyRegistry::new().register(bad).is_err());
    }
}

#[cfg(test)]
mod auth3_tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn cose_okp() -> Vec<u8> {
        hex("a401010327200621582060b9e7406189aff35b017111a9e75e0153d93c85674d3ebc710de204ed446f00")
    }
    fn registered(id: &[u8], user_id: &[u8], name: &str) -> RegisteredPasskey {
        RegisteredPasskey {
            credential_id: id.to_vec(),
            rp_id: "example.com".into(),
            user_id: user_id.to_vec(),
            user_name: name.into(),
            algorithm: CoseAlgorithm::EdDsa,
            cose_public_key: cose_okp(),
            transports: vec![AuthenticatorTransport::Internal],
            discoverable: true,
            backup_eligible: true,
            backed_up: false,
            sign_count: 0,
            created_unix: 1,
            last_used_unix: None,
        }
    }

    #[test]
    fn auth3_cose_private_params_and_off_curve_refused() {
        // OKP with private -4 (d) appended: a6 map, 23 5820 <32B>.
        let mut okp = cose_okp();
        okp[0] = 0xa5;
        okp.extend_from_slice(&[0x23, 0x58, 0x20]);
        okp.extend_from_slice(&[9u8; 32]);
        assert!(parse_cose_public_key(&okp).is_err(), "private d stored");
        // key_ops sign-only entry also refused.
        let mut okp = cose_okp();
        okp[0] = 0xa5;
        okp.extend_from_slice(&[0x04, 0x81, 0x01]);
        assert!(parse_cose_public_key(&okp).is_err(), "key_ops skipped");
        // EC2 (0,0) is not on P-256.
        let mut ec2 = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        ec2.extend_from_slice(&[0u8; 32]);
        ec2.extend_from_slice(&[0x22, 0x58, 0x20]);
        ec2.extend_from_slice(&[0u8; 32]);
        assert!(parse_cose_public_key(&ec2).is_err(), "off-curve EC2");
    }

    #[test]
    fn auth3_extensions_shape_and_large_value() {
        let mut auth = vec![0u8; 32];
        auth.push(0x81);
        auth.extend_from_slice(&[0, 0, 0, 1]);
        for tail in [
            vec![0xa0],                   // empty map
            vec![0xa1, 0x01, 0x02],       // integer key
            vec![0xa1, 0x61, b'a', 0xf0], // unassigned simple
            vec![0xa1, 0x60, 0x01],       // empty text key
        ] {
            let mut bytes = auth.clone();
            bytes.extend_from_slice(&tail);
            assert!(parse_authenticator_data(&bytes).is_err(), "{tail:02x?}");
        }
        // 5 KiB extension value within the 64 KiB auth-data cap
        // parses; the COSE consumed cap no longer rejects it.
        let mut bytes = auth.clone();
        bytes.extend_from_slice(&[0xa1, 0x61, b'x', 0x59, 0x13, 0x88]);
        bytes.extend_from_slice(&vec![7u8; 5000]);
        assert!(parse_authenticator_data(&bytes).is_ok());
    }

    #[test]
    fn auth3_registry_identity_ambiguity_refused() {
        let mut registry = PasskeyRegistry::new();
        registry
            .register(registered(b"cred-a", &[9, 9], "alice"))
            .unwrap();
        // Same key, different credential/user: one signature
        // must not authenticate as either identity.
        assert!(registry
            .register(registered(b"cred-b", &[1], "bob"))
            .is_err());
        // Exhausted initial counter bricks the credential.
        let mut bad = registered(b"cred-c", &[9, 9], "alice");
        bad.sign_count = u32::MAX;
        assert!(PasskeyRegistry::new().register(bad).is_err());
    }

    #[test]
    fn auth3_creation_policy_not_silently_downgraded() {
        let mut opts = CreationOptions::new(
            RelyingParty {
                id: "example.com".into(),
                name: "Example".into(),
            },
            vec![9, 9],
            "roshan",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
        )
        .unwrap();
        opts.attestation = AttestationPreference::Direct;
        assert_eq!(
            Ceremony::issue_for_creation(&opts, &["https://example.com"], 1_000).err(),
            Some(PasskeyError::NotImplemented(
                "attestation statement verification"
            ))
        );
    }
}

#[cfg(test)]
mod auth4_tests {
    use super::*;
    #[test]
    fn auth4_origin_binding_public_suffix_and_cose_cap() {
        // Subdomain in scope is not an expected origin.
        let challenge: Vec<u8> = vec![
            0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
            0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
            0x71, 0x0d, 0xc9, 0x68,
        ];
        let data = parse_client_data_json(&build_client_data_json(
            CeremonyType::Get,
            &challenge,
            "https://evil.example.com",
            false,
        ))
        .unwrap();
        let rp = RelyingParty {
            id: "example.com".into(),
            name: "Example".into(),
        };
        assert!(rp.origin_in_scope("https://evil.example.com"));
        assert!(check_client_data(
            &data,
            CeremonyType::Get,
            &challenge,
            &rp,
            &["https://example.com"]
        )
        .is_err());
        assert!(check_client_data(&data, CeremonyType::Get, &challenge, &rp, &[]).is_err());
        for suffix in ["github.io", "co.uk", "pages.dev"] {
            assert!(
                RelyingParty {
                    id: suffix.into(),
                    name: "X".into()
                }
                .validate()
                .is_err(),
                "{suffix}"
            );
        }
        // Oversized COSE input refused before traversal.
        assert!(parse_cose_public_key(&vec![0xa1; MAX_AUTHENTICATOR_DATA_LEN + 1]).is_err());
        // Debug redaction.
        assert!(
            !format!("{data:?}").contains("evil") || format!("{data:?}").contains("<redacted>")
        );
    }
}

#[cfg(test)]
mod auth5_tests {
    use super::*;
    #[test]
    fn auth5_predictable_challenge_and_weak_keys_refused() {
        assert!(RequestOptions::new("example.com", (0..32u8).collect()).is_err());
        assert!(RequestOptions::new("example.com", vec![0xab, 0xcd].repeat(16)).is_err());
        assert!(base64url_decode("Zg==").is_err());
        // Identity Ed25519 point in COSE OKP.
        let mut cose = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        cose.extend_from_slice(&[0u8; 32]);
        assert!(parse_cose_public_key(&cose).is_err());
        // Reserved RP TLD.
        assert!(RelyingParty {
            id: "example.test".into(),
            name: "X".into()
        }
        .validate()
        .is_err());
        let opts = CreationOptions::new(
            RelyingParty {
                id: "example.com".into(),
                name: "Example".into(),
            },
            b"alice@example.com".to_vec(),
            "alice",
            vec![
                0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
                0xa9, 0x13, 0x7c, 0xe5, 0x60, 0x1f, 0xb8, 0x42, 0xdd, 0x09, 0x86, 0x53, 0xfa, 0x2c,
                0x71, 0x0d, 0xc9, 0x68,
            ],
        );
        assert!(opts.is_err(), "email user id refused");
    }
}

#[cfg(test)]
mod auth6_tests {
    use super::*;

    use foundation::text::unhex;

    #[test]
    fn auth6_ed25519_torsion_and_off_curve_refused() {
        // Order-8 torsion points (not in the old listed
        // subset) and y=2, which has no curve point at all.
        for hex in [
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ] {
            let bytes: [u8; 32] = unhex(hex).try_into().unwrap();
            assert!(!ed25519_point_valid(&bytes), "{hex}");
        }
        let mut y2 = [0u8; 32];
        y2[0] = 2;
        assert!(!ed25519_point_valid(&y2), "off-curve y=2");
        // A real key (base point encoding) passes.
        let base: [u8; 32] =
            unhex("5866666666666666666666666666666666666666666666666666666666666666")
                .try_into()
                .unwrap();
        assert!(ed25519_point_valid(&base));
    }

    #[test]
    fn auth6_rsa_prime_and_square_moduli_refused() {
        // 2048-bit prime (2^2048 − 0x615): φ(n) is public.
        let mut prime = vec![0xffu8; 256];
        prime[254] = 0xf9;
        prime[255] = 0xeb;
        assert!(rsa_modulus_implausible(&prime), "prime modulus");
        // Perfect square: √n factors it.
        use foundation::verify::BigUint;
        let p = BigUint::one()
            .shl_bits(1023)
            .add(&BigUint::from_u64(1_234_567_891_011));
        let square = p.mul(&p).to_be_bytes();
        assert_eq!(square.len(), 256);
        assert!(rsa_modulus_implausible(&square), "square modulus");
        // Genuine semiprime shape (product of two distinct
        // large odd numbers with no small factor) passes the
        // shape check; primality of factors is the
        // authenticator's job.
        let q = BigUint::one()
            .shl_bits(1023)
            .add(&BigUint::from_u64(9_876_543_210_123));
        let semiprime = p.mul(&q).to_be_bytes();
        assert!(!rsa_modulus_implausible(&semiprime));
    }

    #[test]
    fn auth6_sparse_challenge_and_subsecond_timeout_refused() {
        let mut sparse = vec![0u8; 31];
        sparse.push(42);
        assert!(validate_challenge(&sparse).is_err());
        let mut timestamp = vec![0u8; 32];
        timestamp[..4].copy_from_slice(&1_700_000_000u32.to_be_bytes());
        assert!(validate_challenge(&timestamp).is_err());
        assert!(validate_timeout(1500).is_err());
        assert!(validate_timeout(2000).is_ok());
    }

    #[test]
    fn auth6_fold_user_name_fullwidth_and_ligature() {
        assert_eq!(fold_user_name("Ａｌｉｃｅ"), "alice");
        assert_eq!(fold_user_name("ﬁona"), "fiona");
        assert_eq!(fold_user_name("Ṣita"), "sita");
    }
}

#[cfg(test)]
mod auth7_tests {
    use super::*;

    #[test]
    fn auth7_mixed_order_ed25519_refused() {
        // B + order-2 point: [8]P != identity, [L]P = torsion.
        let mut bytes = [0x99u8; 32];
        bytes[0] = 0x95;
        assert!(!ed25519_point_valid(&bytes));
    }
}

#[cfg(test)]
mod auth8_tests {
    use super::*;

    use foundation::text::unhex;

    #[test]
    fn auth8_rsa_exponent_shape_checked_before_bigint_work() {
        // Modulus with no small factor and not prime/square,
        // so only the exponent can refuse this key. The
        // 10-byte exponent 2^72 + 65537 folded into a u64
        // wrapped to 65537 (and overflow-panicked in debug).
        use foundation::verify::BigUint;
        let p = BigUint::from_u64(3)
            .shl_bits(1022)
            .add(&BigUint::from_u64(31));
        let q = BigUint::from_u64(3)
            .shl_bits(1022)
            .add(&BigUint::from_u64(1_000_034));
        let n = p.mul(&q).to_be_bytes();
        assert_eq!(n.len(), 256);
        let mut cose = vec![
            0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x59, 0x01, 0x00,
        ];
        cose.extend_from_slice(&n);
        cose.extend_from_slice(&[0x21, 0x4a]);
        cose.extend_from_slice(&unhex("01000000000000010001"));
        assert!(
            parse_cose_public_key(&cose).is_err(),
            "wrapping RSA exponent"
        );
    }

    #[test]
    fn auth8_cbor_float_and_undefined_are_not_simple_values() {
        let mut auth = vec![0u8; 32];
        auth.push(0x81); // UP + ED
        auth.extend_from_slice(&[0, 0, 0, 1]);
        for tail in [
            vec![0xa1, 0x61, b'a', 0xf9, 0x00, 0x14], // float16, not false
            vec![0xa1, 0x61, b'a', 0xfa, 0, 0, 0, 0x15], // float32, not true
            vec![0xa1, 0x61, b'a', 0xf7],             // undefined
            vec![0xa1, 0x61, b'a', 0xa1, 0x81, 0x01, 0x02], // array map key
            vec![0xa1, 0x61, b'a', 0xa1, 0xf5, 0x02], // bool map key
        ] {
            let mut bytes = auth.clone();
            bytes.extend_from_slice(&tail);
            assert!(parse_authenticator_data(&bytes).is_err(), "{tail:02x?}");
        }
        let mut good = auth;
        good.extend_from_slice(&[0xa1, 0x61, b'a', 0xf5]);
        assert!(parse_authenticator_data(&good).is_ok(), "true still parses");
    }

    #[test]
    fn auth8_es256_signature_must_be_der() {
        // Same key/message/signature as the OpenSSL vector in
        // cose_parse_and_assertion_verification_vectors, but
        // presented as raw r || s (JOSE form): authenticators
        // emit DER, and the raw form must not verify here.
        let xy = unhex(
            "ff0d59715a7efbb4e54dd4088dd030c34c8fb2e2773cc0ab2ded3b604f7ae39a\
             d4b5e02ef3442d701f3ca82c184462ac6f2a7466a220de11364a539fd74c8968",
        );
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        cose.extend_from_slice(&xy[..32]);
        cose.extend_from_slice(&[0x22, 0x58, 0x20]);
        cose.extend_from_slice(&xy[32..]);
        let mut auth = vec![0xabu8; 32];
        auth.push(0x05);
        auth.extend_from_slice(&41u32.to_be_bytes());
        let cd_hash = client_data_hash("{\"type\":\"webauthn.get\"}");
        let raw = unhex(
            "173e9714eceb73fdbe6d72ea93fa2ecf392eb5150f059c75682cc9f734f1801c\
             3c96a8cb3655518ca19e3888d6db17b091d05ace8d3f623cd0d4f1164ad9ab2b",
        );
        assert_eq!(
            verify_assertion_signature(CoseAlgorithm::Es256, &cose, &auth, &cd_hash, &raw),
            Err(PasskeyError::SignatureInvalid),
            "raw ES256 form refused"
        );
        // A legitimate 64-byte DER signature (29-byte r and s)
        // converts instead of being misread as raw form.
        let mut der = vec![0x30, 62, 0x02, 29];
        der.extend_from_slice(&[0x11u8; 29]);
        der.extend_from_slice(&[0x02, 29]);
        der.extend_from_slice(&[0x22u8; 29]);
        assert_eq!(der.len(), 64);
        let converted = es256_der_to_raw(&der).unwrap();
        assert_eq!(&converted[..4], &[0, 0, 0, 0x11]);
        assert_eq!(&converted[32..36], &[0, 0, 0, 0x22]);
        assert!(es256_der_to_raw(&raw).is_none());
    }

    #[test]
    fn auth8_debug_never_prints_ids_keys_or_extensions() {
        let descriptor = CredentialDescriptor {
            id: vec![0xab; 64],
            transports: vec![],
        };
        assert!(!format!("{descriptor:?}").contains("171"));
        let key = CosePublicKey::Okp { x: [0xab; 32] };
        assert!(!format!("{key:?}").contains("171"));
        let data = AuthenticatorData {
            rp_id_hash: [0xab; 32],
            user_present: true,
            user_verified: false,
            backup_eligible: false,
            backed_up: false,
            sign_count: 1,
            attested: Some(AttestedCredentialData {
                aaguid: [0xab; 16],
                credential_id: vec![0xab; 100],
                cose_public_key: vec![0xab; 100],
            }),
            has_extensions: true,
            extensions: vec![0xab; 1000],
        };
        let rendered = format!("{data:?}");
        assert!(!rendered.contains("171"), "{rendered}");
        assert!(rendered.len() < 300, "{rendered}");
    }

    #[test]
    fn auth8_duplicated_challenge_block_and_homoglyph_names_refused() {
        let block: Vec<u8> = vec![
            0x9e, 0x37, 0x11, 0xc4, 0x5a, 0x02, 0xf1, 0x88, 0x3d, 0x6b, 0xd0, 0x27, 0x94, 0x4e,
            0xa9, 0x13,
        ];
        let duplicated = [block.clone(), block].concat();
        assert!(validate_challenge(&duplicated).is_err());
        assert!(RequestOptions::new("example.com", duplicated).is_err());
        // Cyrillic/Greek homoglyphs fold onto the Latin name.
        assert_eq!(fold_user_name("\u{430}lice"), "alice");
        assert_eq!(fold_user_name("\u{3b1}lice"), "alice");
        assert_eq!(fold_user_name("r\u{43e}shan"), "roshan");
        // Private-section public suffixes are not RP ids.
        assert!(RelyingParty {
            id: "wordpress.com".into(),
            name: "X".into()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn auth8_trusted_parse_is_structural_only() {
        // Order-8 torsion OKP key: full parse refuses it;
        // the trusted path (registered keys only, already
        // strength-validated at entry) parses structure.
        let mut cose = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        cose.extend_from_slice(&unhex(
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        ));
        assert!(parse_cose_public_key(&cose).is_err());
        assert!(parse_cose_public_key_trusted(&cose).is_ok());
    }
}
