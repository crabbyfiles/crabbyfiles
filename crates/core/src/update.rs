//! Self-update: signed release manifest, verified download, staged
//! replace-on-restart.
//!
//! Trust model, in order:
//! 1. The manifest is fetched over HTTPS with our own TLS 1.3 stack
//!    ([`crate::net::HttpClient`]). Plain HTTP is refused except for
//!    loopback development servers.
//! 2. The manifest envelope carries an Ed25519 signature over the
//!    canonical JSON of the inner manifest object, verified with
//!    [`foundation::verify::verify_ed25519`] against a public key
//!    pinned in the binary ([`UPDATE_PUBLIC_KEY`]). A compromised
//!    server or CDN cannot forge a release without the offline
//!    signing seed.
//! 3. The downloaded artifact must match the SHA-256 and size in the
//!    signed manifest before it is staged, and is re-hashed again
//!    immediately before it replaces the executable.
//!
//! Honest current state: **no update server and no release signing
//! key exist yet**, so [`UPDATE_PUBLIC_KEY`] is `None` and the app
//! reports "no update server configured" instead of pretending.
//! Developers can point a *debug* build at their own manifest with
//! `CRABBY_UPDATE_URL` + `CRABBY_UPDATE_PUBKEY` (hex); in release
//! builds those environment overrides are inert and a pinned key
//! always wins (enforced in the app's update config resolution).
//! See `docs/UPDATES.md` for the manifest format and the
//! release-signing procedure.
//!
//! Staging: the verified artifact is written to
//! `<data>/updates/staged.bin` with a `staged.json` marker **and
//! the signed manifest envelope** (`manifest.json`). The marker
//! alone is never trusted: anyone who can write the stage
//! directory could otherwise plant arbitrary executable bytes
//! plus a marker carrying their hash, and the next start would
//! install them. On the
//! next start (or "Restart to update") [`apply_staged_update`]
//! renames the running executable to `<exe>.old`, moves the staged
//! file into place, and the caller re-executes. The `.old` file is
//! removed on the following start ([`cleanup_old_exe`]); on Windows
//! a running executable can be renamed but not deleted, which is
//! exactly why the rename dance exists.

use crate::net::HttpClient;
use crate::sha256::sha256_hex;
use foundation::verify::{sign_ed25519, verify_ed25519};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Pinned Ed25519 public key for release manifests.
///
/// `None` until the first signed release exists: generate the seed
/// offline, keep it off any server, and paste only the public half
/// here (see `docs/UPDATES.md`). While this is `None` (and no
/// developer override is set) update checks honestly report that no
/// update server is configured.
pub const UPDATE_PUBLIC_KEY: Option<[u8; 32]> = None;

/// Default manifest location once a release server exists. Empty for
/// the same reason as [`UPDATE_PUBLIC_KEY`]; the Settings field can
/// override it, and `CRABBY_UPDATE_URL` can in debug builds only.
pub const UPDATE_MANIFEST_URL: &str = "";

/// Refuse absurd downloads: the whole binary is ~1.5 MB today.
pub const MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
/// Manifests are small; anything bigger is not a manifest.
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub enum UpdateError {
    /// No manifest URL / public key configured (the shipped state).
    NotConfigured,
    /// Network or HTTP failure.
    Network(String),
    /// Manifest JSON or field validation failed.
    Invalid(String),
    /// Signature did not verify against the pinned key.
    BadSignature,
    /// Downloaded bytes did not match the signed size/SHA-256.
    HashMismatch {
        expected: String,
        actual: String,
    },
    Io(io::Error),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::NotConfigured => write!(f, "no update server configured"),
            UpdateError::Network(m) => write!(f, "update check failed: {m}"),
            UpdateError::Invalid(m) => write!(f, "invalid update manifest: {m}"),
            UpdateError::BadSignature => {
                write!(f, "update manifest signature did not verify; refusing")
            }
            UpdateError::HashMismatch { expected, actual } => write!(
                f,
                "downloaded update hash mismatch (expected {expected}, got {actual}); refusing"
            ),
            UpdateError::Io(e) => write!(f, "update I/O error: {e}"),
        }
    }
}

impl std::error::Error for UpdateError {}
impl From<io::Error> for UpdateError {
    fn from(e: io::Error) -> Self {
        UpdateError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, UpdateError>;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(UpdateError::Invalid(msg.into()))
}

// ------------------------------------------------------------------ version

/// `MAJOR.MINOR.PATCH[-prerelease]` version, compared numerically;
/// a release outranks its own prereleases (`1.0.0` > `1.0.0-rc1`),
/// prerelease identifiers compare dot-wise (numeric < alphanumeric,
/// per semver).
#[derive(Clone, Debug, Eq)]
pub struct Version {
    pub parts: [u64; 3],
    pub prerelease: Vec<String>,
    pub raw: String,
}

impl Version {
    pub fn parse(raw: &str) -> Option<Version> {
        let raw = raw.trim().trim_start_matches('v');
        let (core, pre) = match raw.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (raw, None),
        };
        let mut parts = [0u64; 3];
        let mut seen = 0;
        for (i, piece) in core.split('.').enumerate() {
            if i >= 3 || piece.is_empty() || !piece.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            parts[i] = piece.parse().ok()?;
            seen += 1;
        }
        if seen == 0 {
            return None;
        }
        let prerelease = match pre {
            None => Vec::new(),
            Some(p) => {
                if p.is_empty() {
                    return None;
                }
                p.split('.').map(|s| s.to_string()).collect()
            }
        };
        Some(Version {
            parts,
            prerelease,
            raw: raw.to_string(),
        })
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        // "1.2" and "1.2.0" are the same version; raw is display only.
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering::*;
        match self.parts.cmp(&other.parts) {
            Equal => {}
            ord => return ord,
        }
        match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
            (true, true) => Equal,
            (true, false) => Greater,
            (false, true) => Less,
            (false, false) => {
                for (a, b) in self.prerelease.iter().zip(&other.prerelease) {
                    let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                        (Ok(x), Ok(y)) => x.cmp(&y),
                        (Ok(_), Err(_)) => Less,
                        (Err(_), Ok(_)) => Greater,
                        (Err(_), Err(_)) => a.cmp(b),
                    };
                    if ord != Equal {
                        return ord;
                    }
                }
                self.prerelease.len().cmp(&other.prerelease.len())
            }
        }
    }
}
impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

// ------------------------------------------------------------------ JSON
//
// Minimal JSON for the manifest: objects, arrays, strings, integers,
// booleans, null. Floats are rejected (the manifest has none, and
// canonical serialization of floats is a trap). Canonical form:
// object keys sorted, no whitespace, minimal string escaping — this
// exact byte string is what the Ed25519 signature covers.

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Json::Int(n) => Some(*n),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Canonical serialization: sorted keys, no whitespace.
    pub fn canonical(&self) -> String {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out
    }

    fn write_canonical(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Int(n) => out.push_str(&n.to_string()),
            Json::Str(s) => write_json_string(s, out),
            Json::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Json::Object(pairs) => {
                let mut sorted: Vec<&(String, Json)> = pairs.iter().collect();
                sorted.sort_by(|a, b| a.0.cmp(&b.0));
                out.push('{');
                for (i, (k, v)) in sorted.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(k, out);
                    out.push(':');
                    v.write_canonical(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_json_string(s: &str, out: &mut String) {
    foundation::text::write_json_string(out, s)
}

pub fn parse_json(bytes: &[u8]) -> Result<Json> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return invalid("manifest too large");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| UpdateError::Invalid("not UTF-8".into()))?;
    let mut parser = JsonParser {
        chars: text.chars().peekable(),
        depth: 0,
    };
    parser.skip_ws();
    let value = parser.value()?;
    parser.skip_ws();
    if parser.chars.next().is_some() {
        return invalid("trailing data after JSON value");
    }
    Ok(value)
}

struct JsonParser<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
    depth: usize,
}

impl JsonParser<'_> {
    fn skip_ws(&mut self) {
        while matches!(self.chars.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.chars.next();
        }
    }
    fn expect(&mut self, want: char) -> Result<()> {
        self.skip_ws();
        if self.chars.next() == Some(want) {
            Ok(())
        } else {
            invalid(format!("expected '{want}'"))
        }
    }
    fn value(&mut self) -> Result<Json> {
        self.skip_ws();
        self.depth += 1;
        if self.depth > 64 {
            return invalid("JSON nested too deep");
        }
        let result = match self.chars.peek() {
            Some('{') => {
                self.chars.next();
                let mut pairs = Vec::new();
                self.skip_ws();
                if self.chars.peek() == Some(&'}') {
                    self.chars.next();
                } else {
                    // Duplicate keys refused by set, not a
                    // rescan per key: a hostile 1 MiB manifest
                    // object with tens of thousands of keys
                    // must not parse quadratically. The error
                    // still fires before the duplicate's value
                    // is parsed, exactly as the scan did.
                    let mut seen_keys: std::collections::HashSet<String> =
                        std::collections::HashSet::new();
                    loop {
                        self.skip_ws();
                        let key = match self.value()? {
                            Json::Str(s) => s,
                            _ => return invalid("object key must be a string"),
                        };
                        if !seen_keys.insert(key.clone()) {
                            return invalid(format!("duplicate object key {key:?}"));
                        }
                        self.expect(':')?;
                        let value = self.value()?;
                        pairs.push((key, value));
                        self.skip_ws();
                        match self.chars.next() {
                            Some(',') => continue,
                            Some('}') => break,
                            _ => return invalid("expected ',' or '}' in object"),
                        }
                    }
                }
                Ok(Json::Object(pairs))
            }
            Some('[') => {
                self.chars.next();
                let mut items = Vec::new();
                self.skip_ws();
                if self.chars.peek() == Some(&']') {
                    self.chars.next();
                } else {
                    loop {
                        items.push(self.value()?);
                        self.skip_ws();
                        match self.chars.next() {
                            Some(',') => continue,
                            Some(']') => break,
                            _ => return invalid("expected ',' or ']' in array"),
                        }
                    }
                }
                Ok(Json::Array(items))
            }
            Some('"') => Ok(Json::Str(self.string()?)),
            Some('t') => self.literal("true", Json::Bool(true)),
            Some('f') => self.literal("false", Json::Bool(false)),
            Some('n') => self.literal("null", Json::Null),
            Some(c) if *c == '-' || c.is_ascii_digit() => self.number(),
            _ => invalid("unexpected character in JSON"),
        };
        self.depth -= 1;
        result
    }
    fn literal(&mut self, word: &str, value: Json) -> Result<Json> {
        for want in word.chars() {
            if self.chars.next() != Some(want) {
                return invalid(format!("bad literal, expected {word}"));
            }
        }
        Ok(value)
    }
    fn number(&mut self) -> Result<Json> {
        let mut text = String::new();
        if self.chars.peek() == Some(&'-') {
            text.push(self.chars.next().unwrap());
        }
        while matches!(self.chars.peek(), Some(c) if c.is_ascii_digit()) {
            text.push(self.chars.next().unwrap());
        }
        if matches!(self.chars.peek(), Some('.' | 'e' | 'E')) {
            return invalid("non-integer numbers are not allowed in the manifest");
        }
        text.parse::<i64>()
            .map(Json::Int)
            .map_err(|_| UpdateError::Invalid(format!("bad number {text:?}")))
    }
    fn string(&mut self) -> Result<String> {
        // Opening quote is the peeked char.
        self.chars.next();
        let mut out = String::new();
        loop {
            match self.chars.next() {
                None => return invalid("unterminated string"),
                Some('"') => return Ok(out),
                Some('\\') => match self.chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('/') => out.push('/'),
                    Some('b') => out.push('\u{0008}'),
                    Some('f') => out.push('\u{000c}'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('u') => {
                        let hi = self.hex4()?;
                        if (0xd800..0xdc00).contains(&hi) {
                            // High surrogate: expect a low one.
                            if self.chars.next() != Some('\\') || self.chars.next() != Some('u') {
                                return invalid("lone high surrogate in string");
                            }
                            let lo = self.hex4()?;
                            if !(0xdc00..0xe000).contains(&lo) {
                                return invalid("bad low surrogate in string");
                            }
                            let cp = 0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00);
                            out.push(char::from_u32(cp).ok_or_else(|| {
                                UpdateError::Invalid("bad unicode escape".into())
                            })?);
                        } else {
                            out.push(char::from_u32(hi).ok_or_else(|| {
                                UpdateError::Invalid("bad unicode escape".into())
                            })?);
                        }
                    }
                    _ => return invalid("bad string escape"),
                },
                Some(c) if (c as u32) < 0x20 => {
                    return invalid("control character in string");
                }
                Some(c) => out.push(c),
            }
        }
    }
    fn hex4(&mut self) -> Result<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            let digit = self
                .chars
                .next()
                .and_then(|c| c.to_digit(16))
                .ok_or_else(|| UpdateError::Invalid("bad \\u escape".into()))?;
            value = value * 16 + digit;
        }
        Ok(value)
    }
}

// ------------------------------------------------------------------ manifest

#[derive(Clone, Debug, PartialEq)]
pub struct Artifact {
    /// e.g. "linux-x86_64", "windows-x86_64".
    pub platform: String,
    pub url: String,
    /// Lowercase hex SHA-256 of the artifact bytes.
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Manifest {
    pub version: Version,
    pub notes: String,
    /// ISO date string, informational.
    pub published: String,
    pub artifacts: Vec<Artifact>,
    /// The exact signed envelope this manifest was parsed from,
    /// when it came through [`parse_signed_manifest`]. Staging
    /// persists it beside the artifact so apply-time can
    /// re-verify the signature instead of trusting an unsigned
    /// marker. `None` for locally constructed manifests, which
    /// therefore cannot be staged.
    pub signed_envelope: Option<String>,
}

impl Manifest {
    pub fn artifact_for(&self, platform: &str) -> Option<&Artifact> {
        self.artifacts.iter().find(|a| a.platform == platform)
    }

    fn to_json(&self) -> Json {
        Json::Object(vec![
            ("version".into(), Json::Str(self.version.raw.clone())),
            ("notes".into(), Json::Str(self.notes.clone())),
            ("published".into(), Json::Str(self.published.clone())),
            (
                "artifacts".into(),
                Json::Array(
                    self.artifacts
                        .iter()
                        .map(|a| {
                            Json::Object(vec![
                                ("platform".into(), Json::Str(a.platform.clone())),
                                ("url".into(), Json::Str(a.url.clone())),
                                ("sha256".into(), Json::Str(a.sha256.clone())),
                                ("size".into(), Json::Int(a.size as i64)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    fn from_json(value: &Json) -> Result<Manifest> {
        let version_raw = value
            .get("version")
            .and_then(Json::as_str)
            .ok_or_else(|| UpdateError::Invalid("manifest.version missing".into()))?;
        let version = Version::parse(version_raw)
            .ok_or_else(|| UpdateError::Invalid(format!("bad version {version_raw:?}")))?;
        let notes = value
            .get("notes")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string();
        let published = value
            .get("published")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string();
        let artifacts_json = value
            .get("artifacts")
            .and_then(Json::as_array)
            .ok_or_else(|| UpdateError::Invalid("manifest.artifacts missing".into()))?;
        if artifacts_json.is_empty() || artifacts_json.len() > 32 {
            return invalid("manifest.artifacts must have 1..=32 entries");
        }
        let mut artifacts = Vec::new();
        for entry in artifacts_json {
            let platform = entry
                .get("platform")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| UpdateError::Invalid("artifact.platform missing".into()))?
                .to_string();
            let url = entry
                .get("url")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| UpdateError::Invalid("artifact.url missing".into()))?
                .to_string();
            require_secure_url(&url)?;
            let sha256 = entry
                .get("sha256")
                .and_then(Json::as_str)
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| UpdateError::Invalid("artifact.sha256 must be 64 hex".into()))?;
            let size = entry
                .get("size")
                .and_then(Json::as_int)
                .filter(|n| *n > 0 && *n as u64 <= MAX_ARTIFACT_BYTES)
                .ok_or_else(|| UpdateError::Invalid("artifact.size out of range".into()))?
                as u64;
            artifacts.push(Artifact {
                platform,
                url,
                sha256,
                size,
            });
        }
        Ok(Manifest {
            version,
            notes,
            published,
            artifacts,
            signed_envelope: None,
        })
    }
}

/// HTTPS everywhere; plain HTTP only to loopback (developer manifest
/// servers). The signature is the real trust anchor, but there is no
/// reason to leak version checks or accept downgrade redirects.
pub fn require_secure_url(url: &str) -> Result<()> {
    let parsed = crate::net::Url::parse(url)
        .map_err(|e| UpdateError::Invalid(format!("bad url {url:?}: {e}")))?;
    match parsed.scheme.as_str() {
        "https" => Ok(()),
        "http" if is_loopback_host(&parsed.host) => Ok(()),
        _ => invalid(format!(
            "update URLs must be https (got {}://{})",
            parsed.scheme, parsed.host
        )),
    }
}

fn url_string(url: &crate::net::Url) -> String {
    format!("{}://{}:{}{}", url.scheme, url.host, url.port, url.path)
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
}

pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    foundation::text::hex_encode(bytes)
}

/// Verify a signed manifest envelope and return the manifest.
///
/// Envelope: `{"manifest": {...}, "signature": "<128 hex chars>"}`
/// where the signature covers the canonical JSON of the inner
/// manifest object (sorted keys, no whitespace).
pub fn parse_signed_manifest(bytes: &[u8], public_key: &[u8; 32]) -> Result<Manifest> {
    let envelope = parse_json(bytes)?;
    let manifest_json = envelope
        .get("manifest")
        .ok_or_else(|| UpdateError::Invalid("envelope.manifest missing".into()))?;
    let signature_hex = envelope
        .get("signature")
        .and_then(Json::as_str)
        .ok_or_else(|| UpdateError::Invalid("envelope.signature missing".into()))?;
    let signature = hex_decode(signature_hex)
        .filter(|s| s.len() == 64)
        .ok_or_else(|| UpdateError::Invalid("signature must be 64 bytes hex".into()))?;
    let canonical = manifest_json.canonical();
    if !verify_ed25519(public_key, canonical.as_bytes(), &signature) {
        return Err(UpdateError::BadSignature);
    }
    let mut manifest = Manifest::from_json(manifest_json)?;
    manifest.signed_envelope = Some(String::from_utf8_lossy(bytes).into_owned());
    Ok(manifest)
}

/// Build a signed manifest envelope (release tooling + tests). The
/// seed is the offline release secret; never ship it in the app.
pub fn build_signed_manifest(manifest: &Manifest, seed: &[u8; 32]) -> String {
    let manifest_json = manifest.to_json();
    let signature = sign_ed25519(seed, manifest_json.canonical().as_bytes());
    Json::Object(vec![
        ("manifest".into(), manifest_json),
        ("signature".into(), Json::Str(hex_encode(&signature))),
    ])
    .canonical()
}

/// Platform identifier used in manifest artifacts, e.g.
/// `linux-x86_64`. Matches `std::env::consts` naming.
pub fn current_platform_id() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

#[derive(Clone, Debug, PartialEq)]
pub enum UpdateCheck {
    UpToDate {
        current: String,
        latest: String,
    },
    Available {
        manifest: Manifest,
        artifact: Artifact,
    },
    /// The manifest is valid but has no build for this platform.
    NoArtifactForPlatform {
        version: String,
        platform: String,
    },
}

/// Fetch + verify the manifest and compare against `current`.
pub fn check_for_update(
    client: &HttpClient,
    manifest_url: &str,
    current: &Version,
    public_key: &[u8; 32],
    platform: &str,
) -> Result<UpdateCheck> {
    if manifest_url.trim().is_empty() {
        return Err(UpdateError::NotConfigured);
    }
    require_secure_url(manifest_url)?;
    // Cap while reading, not after: a hostile manifest URL
    // must not buffer unbounded before the size check.
    let mut capped = client.clone();
    capped.max_body_bytes = capped.max_body_bytes.min(MAX_MANIFEST_BYTES as u64);
    let response = capped
        .get(manifest_url)
        .map_err(|e| UpdateError::Network(e.to_string()))?;
    if !response.is_success() {
        return Err(UpdateError::Network(format!(
            "manifest fetch returned HTTP {}",
            response.status
        )));
    }
    // Redirects are followed by HttpClient; the final URL must not
    // have downgraded to plain HTTP off-loopback.
    require_secure_url(&url_string(&response.url))?;
    let manifest = parse_signed_manifest(&response.body, public_key)?;
    if manifest.version <= *current {
        return Ok(UpdateCheck::UpToDate {
            current: current.raw.clone(),
            latest: manifest.version.raw.clone(),
        });
    }
    match manifest.artifact_for(platform) {
        Some(artifact) => Ok(UpdateCheck::Available {
            artifact: artifact.clone(),
            manifest,
        }),
        None => Ok(UpdateCheck::NoArtifactForPlatform {
            version: manifest.version.raw.clone(),
            platform: platform.to_string(),
        }),
    }
}

// ------------------------------------------------------------------ staging

#[derive(Clone, Debug, PartialEq)]
pub struct StagedUpdate {
    pub version: String,
    pub sha256: String,
    pub size: u64,
    /// `<stage_dir>/staged.bin`
    pub staged_path: PathBuf,
}

fn staged_bin(stage_dir: &Path) -> PathBuf {
    stage_dir.join("staged.bin")
}
fn staged_marker(stage_dir: &Path) -> PathBuf {
    stage_dir.join("staged.json")
}

/// Download the artifact, verify size + SHA-256 against the signed
/// manifest, and stage it for replace-on-restart. Nothing is staged
/// unless the hash matches.
pub fn download_and_stage(
    client: &HttpClient,
    manifest: &Manifest,
    artifact: &Artifact,
    stage_dir: &Path,
) -> Result<StagedUpdate> {
    require_secure_url(&artifact.url)?;
    // The signed size is the exact cap: one byte more is
    // refused while reading, never buffered then compared.
    let mut capped = client.clone();
    capped.max_body_bytes = capped
        .max_body_bytes
        .min(artifact.size.min(MAX_ARTIFACT_BYTES));
    let response = capped
        .get(&artifact.url)
        .map_err(|e| UpdateError::Network(e.to_string()))?;
    if !response.is_success() {
        return Err(UpdateError::Network(format!(
            "artifact download returned HTTP {}",
            response.status
        )));
    }
    require_secure_url(&url_string(&response.url))?;
    stage_bytes(manifest, artifact, &response.body, stage_dir)
}

/// Verify + stage already-downloaded bytes (split out for tests).
pub fn stage_bytes(
    manifest: &Manifest,
    artifact: &Artifact,
    bytes: &[u8],
    stage_dir: &Path,
) -> Result<StagedUpdate> {
    if bytes.len() as u64 != artifact.size {
        return Err(UpdateError::HashMismatch {
            expected: format!("{} bytes", artifact.size),
            actual: format!("{} bytes", bytes.len()),
        });
    }
    let actual = sha256_hex(bytes);
    if actual != artifact.sha256 {
        return Err(UpdateError::HashMismatch {
            expected: artifact.sha256.clone(),
            actual,
        });
    }
    let Some(envelope) = &manifest.signed_envelope else {
        return invalid(
            "refusing to stage a manifest without its signed envelope;              apply-time re-verification would have nothing to verify",
        );
    };
    if manifest.artifact_for(&artifact.platform) != Some(artifact) {
        return invalid("artifact is not an entry of the signed manifest");
    }
    fs::create_dir_all(stage_dir)?;
    fs::write(stage_dir.join("manifest.json"), envelope)?;
    let tmp = stage_dir.join("staged.bin.tmp");
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    }
    fs::rename(&tmp, staged_bin(stage_dir))?;
    let marker = Json::Object(vec![
        ("version".into(), Json::Str(manifest.version.raw.clone())),
        ("platform".into(), Json::Str(artifact.platform.clone())),
        ("sha256".into(), Json::Str(artifact.sha256.clone())),
        ("size".into(), Json::Int(artifact.size as i64)),
    ])
    .canonical();
    fs::write(staged_marker(stage_dir), marker)?;
    Ok(StagedUpdate {
        version: manifest.version.raw.clone(),
        sha256: artifact.sha256.clone(),
        size: artifact.size,
        staged_path: staged_bin(stage_dir),
    })
}

/// Read the staged update **only if it re-verifies**: the
/// persisted signed envelope must verify against
/// `public_key`, name a version newer than `current`
/// (anti-downgrade at apply time, not just check time), carry
/// an artifact for `platform`, and the unsigned marker must
/// match that signed artifact exactly. A stage that fails any
/// of this — including a legacy unsigned stage or a planted
/// binary+marker pair — is discarded and reported as nothing
/// pending, so it can never be applied by a later start.
pub fn pending_staged(
    stage_dir: &Path,
    public_key: &[u8; 32],
    current: &Version,
    platform: &str,
) -> Option<StagedUpdate> {
    if !staged_marker(stage_dir).exists() {
        return None;
    }
    let verified = (|| -> Option<StagedUpdate> {
        let envelope = foundation::fs::read_bytes_bounded(
            &stage_dir.join("manifest.json"),
            4 * 1024 * 1024,
            false,
        )
        .ok()??;
        let manifest = parse_signed_manifest(&envelope, public_key).ok()?;
        if manifest.version <= *current {
            return None;
        }
        let artifact = manifest.artifact_for(platform)?;
        let marker =
            foundation::fs::read_bytes_bounded(&staged_marker(stage_dir), 64 * 1024, false)
                .ok()??;
        let json = parse_json(&marker).ok()?;
        if json.get("version")?.as_str()? != manifest.version.raw
            || json.get("platform")?.as_str()? != artifact.platform
            || json.get("sha256")?.as_str()? != artifact.sha256
            || json.get("size")?.as_int()? as u64 != artifact.size
        {
            return None;
        }
        let staged_path = staged_bin(stage_dir);
        if !staged_path.is_file() {
            return None;
        }
        Some(StagedUpdate {
            version: manifest.version.raw.clone(),
            sha256: artifact.sha256.clone(),
            size: artifact.size,
            staged_path,
        })
    })();
    if verified.is_none() {
        discard_staged(stage_dir);
    }
    verified
}

pub fn discard_staged(stage_dir: &Path) {
    let _ = fs::remove_file(staged_bin(stage_dir));
    let _ = fs::remove_file(staged_marker(stage_dir));
    let _ = fs::remove_file(stage_dir.join("manifest.json"));
}

/// Replace `exe_path` with the staged update, if any. Returns the
/// new version on success. The staged bytes are re-hashed first; a
/// mismatch discards the stage and errors. The previous executable
/// is kept as `<exe>.old` until [`cleanup_old_exe`] on a later start
/// (Windows cannot delete a running exe, but can rename it).
///
/// Callers should re-execute themselves after `Ok(Some(_))` so the
/// new binary is what actually runs.
pub fn apply_staged_update(
    stage_dir: &Path,
    exe_path: &Path,
    public_key: &[u8; 32],
    current: &Version,
    platform: &str,
) -> Result<Option<String>> {
    let Some(staged) = pending_staged(stage_dir, public_key, current, platform) else {
        return Ok(None);
    };
    // Read at most the signed size: a staged file grown past
    // it is a hash mismatch by definition, never slurped whole.
    let Some(bytes) = foundation::fs::read_bytes_bounded(&staged.staged_path, staged.size, false)?
    else {
        discard_staged(stage_dir);
        return Err(UpdateError::HashMismatch {
            expected: staged.sha256.clone(),
            actual: "staged file larger than signed size".into(),
        });
    };
    if !looks_like_executable(&bytes) {
        // Hash matched the signed manifest but the payload is not
        // an executable image (publisher error): never replace a
        // working binary with it.
        discard_staged(stage_dir);
        return Err(UpdateError::Invalid(
            "staged update is not an executable image; refusing to install".into(),
        ));
    }
    if bytes.len() as u64 != staged.size || sha256_hex(&bytes) != staged.sha256 {
        discard_staged(stage_dir);
        return Err(UpdateError::HashMismatch {
            expected: staged.sha256.clone(),
            actual: sha256_hex(&bytes),
        });
    }
    let old_path = exe_path.with_extension("old");
    let _ = fs::remove_file(&old_path);
    // Rename the current exe aside (allowed while running on both
    // Windows and Linux), then move the staged file into place.
    // Staging may live on another filesystem than the exe, so fall
    // back to copy when rename refuses.
    if exe_path.exists() {
        fs::rename(exe_path, &old_path)?;
    }
    match fs::rename(&staged.staged_path, exe_path) {
        Ok(()) => {}
        Err(_) => {
            if let Err(e) = fs::copy(&staged.staged_path, exe_path) {
                // Roll back so the user still has a working binary.
                let _ = fs::rename(&old_path, exe_path);
                return Err(UpdateError::Io(e));
            }
            let _ = fs::remove_file(&staged.staged_path);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(exe_path, fs::Permissions::from_mode(0o755));
    }
    let _ = fs::remove_file(staged_marker(stage_dir));
    let _ = fs::remove_file(stage_dir.join("manifest.json"));
    Ok(Some(staged.version))
}

/// ELF, PE (MZ), or Mach-O magic — a sanity gate before replacing
/// the running executable, on top of the hash check.
fn looks_like_executable(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"MZ")
        || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
}

/// Remove the `<exe>.old` left by a previous update. Best-effort:
/// on Windows it only succeeds once no process runs the old image.
pub fn cleanup_old_exe(exe_path: &Path) {
    let _ = fs::remove_file(exe_path.with_extension("old"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use foundation::verify::ed25519_public_key;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    const SEED: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];

    fn sample_manifest(version: &str, artifact_bytes: &[u8]) -> Manifest {
        Manifest {
            version: Version::parse(version).unwrap(),
            notes: "Bug fixes and polish.".into(),
            published: "2026-12-20".into(),
            artifacts: vec![Artifact {
                platform: "linux-x86_64".into(),
                url: "https://example.com/releases/crabbyfiles".into(),
                sha256: sha256_hex(artifact_bytes),
                size: artifact_bytes.len() as u64,
            }],
            signed_envelope: None,
        }
    }

    #[test]
    fn version_ordering() {
        let v = |s: &str| Version::parse(s).unwrap();
        assert!(v("0.2.0") > v("0.1.9"));
        assert!(v("1.0.0") > v("1.0.0-rc1"));
        assert!(v("1.0.0-rc2") > v("1.0.0-rc1"));
        assert!(v("1.0.0-alpha.1") < v("1.0.0-alpha.beta"));
        assert_eq!(v("v1.2"), v("1.2.0"));
        assert!(Version::parse("").is_none());
        assert!(Version::parse("1.x.0").is_none());
        assert!(Version::parse("1.0.0-").is_none());
    }

    #[test]
    fn signed_manifest_round_trip_and_tamper() {
        let public = ed25519_public_key(&SEED);
        let manifest = sample_manifest("0.2.0", b"fake-binary-bytes");
        let envelope = build_signed_manifest(&manifest, &SEED);
        let parsed = parse_signed_manifest(envelope.as_bytes(), &public).unwrap();
        assert_eq!(parsed.version, manifest.version);
        assert_eq!(parsed.artifacts, manifest.artifacts);
        assert_eq!(parsed.signed_envelope.as_deref(), Some(envelope.as_str()));

        // Tamper with the version after signing: signature must fail.
        let tampered = envelope.replace("0.2.0", "9.9.9");
        assert!(matches!(
            parse_signed_manifest(tampered.as_bytes(), &public),
            Err(UpdateError::BadSignature)
        ));
        // Tamper with the artifact hash.
        let tampered = envelope.replacen(&manifest.artifacts[0].sha256, &"0".repeat(64), 1);
        assert!(matches!(
            parse_signed_manifest(tampered.as_bytes(), &public),
            Err(UpdateError::BadSignature)
        ));
        // Tamper with the download URL.
        let tampered = envelope.replace("example.com", "evil.example");
        assert!(matches!(
            parse_signed_manifest(tampered.as_bytes(), &public),
            Err(UpdateError::BadSignature)
        ));
        // Wrong pinned key.
        let other = ed25519_public_key(&[7u8; 32]);
        assert!(matches!(
            parse_signed_manifest(envelope.as_bytes(), &other),
            Err(UpdateError::BadSignature)
        ));
        // Key order / whitespace in the envelope must not matter:
        // canonicalization is over the parsed manifest object.
        let reordered = format!(
            "{{ \"signature\" : \"{}\", \"manifest\" : {} }}",
            hex_encode(&sign_ed25519(
                &SEED,
                manifest.to_json().canonical().as_bytes()
            )),
            manifest.to_json().canonical()
        );
        assert_eq!(
            parse_signed_manifest(reordered.as_bytes(), &public)
                .unwrap()
                .version,
            manifest.version
        );
    }

    #[test]
    fn manifest_validation() {
        let public = ed25519_public_key(&SEED);
        // Plain-HTTP artifact URL is refused even when signed.
        let mut manifest = sample_manifest("0.2.0", b"x");
        manifest.artifacts[0].url = "http://example.com/crabbyfiles".into();
        let envelope = build_signed_manifest(&manifest, &SEED);
        assert!(matches!(
            parse_signed_manifest(envelope.as_bytes(), &public),
            Err(UpdateError::Invalid(_))
        ));
        // Garbage inputs error, never panic.
        for junk in [&b""[..], b"{}", b"{\"manifest\":{}}", b"not json", b"[1,2]"] {
            assert!(parse_signed_manifest(junk, &public).is_err());
        }
        assert!(require_secure_url("https://example.com/m.json").is_ok());
        assert!(require_secure_url("http://127.0.0.1:8080/m.json").is_ok());
        assert!(require_secure_url("http://example.com/m.json").is_err());
        assert!(require_secure_url("ftp://example.com/m.json").is_err());
    }

    #[test]
    fn json_canonical_and_escapes() {
        let value =
            parse_json("{\"b\":1,\"a\":\"x\\nyé\",\"c\":[true,null,-3]}".as_bytes()).unwrap();
        assert_eq!(
            value.canonical(),
            "{\"a\":\"x\\nyé\",\"b\":1,\"c\":[true,null,-3]}"
        );
        assert!(parse_json(b"{\"a\":1.5}").is_err()); // floats refused
        assert!(parse_json(b"{\"a\":1,\"a\":2}").is_err()); // dup keys
        assert!(parse_json(b"{\"a\":}").is_err());
        // Case-variant keys are distinct; nested objects get
        // their own duplicate scope; empty object parses.
        assert!(parse_json(b"{\"a\":1,\"A\":2}").is_ok());
        assert!(parse_json(b"{\"a\":{\"a\":1},\"b\":{\"a\":2}}").is_ok());
        assert!(parse_json(b"{\"a\":{\"x\":1,\"x\":2}}").is_err());
        assert_eq!(parse_json(b"{}").unwrap(), Json::Object(Vec::new()));
        // Duplicate error fires before the duplicate's value
        // is parsed, exactly as the old scan did.
        let err = parse_json(b"{\"a\":1,\"a\":}").unwrap_err();
        assert!(err.to_string().contains("duplicate object key"), "{err}");
        // Many keys parse (set, not quadratic rescan).
        let mut text = String::from("{");
        for i in 0..5_000 {
            if i > 0 {
                text.push(',');
            }
            text.push_str(&format!("\"k{i}\":{i}"));
        }
        text.push('}');
        assert!(parse_json(text.as_bytes()).is_ok());
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-update-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn stage_verify_and_apply() {
        let dir = temp_dir("apply");
        let stage_dir = dir.join("updates");
        let exe = dir.join("crabbyfiles");
        fs::write(&exe, b"old-binary").unwrap();
        let public = ed25519_public_key(&SEED);
        let current = Version::parse("0.1.0").unwrap();
        let new_bytes = b"\x7fELFnew-binary-v2";
        // Stage only through a verified signed manifest.
        let unsigned = sample_manifest("0.2.0", new_bytes);
        let envelope = build_signed_manifest(&unsigned, &SEED);
        let manifest = parse_signed_manifest(envelope.as_bytes(), &public).unwrap();
        let artifact = manifest.artifacts[0].clone();

        // A locally constructed (unsigned) manifest cannot stage.
        assert!(stage_bytes(&unsigned, &artifact, new_bytes, &stage_dir).is_err());
        // Wrong bytes never stage.
        assert!(matches!(
            stage_bytes(&manifest, &artifact, b"\x7fELFevil-bytes", &stage_dir),
            Err(UpdateError::HashMismatch { .. })
        ));
        assert!(pending_staged(&stage_dir, &public, &current, "linux-x86_64").is_none());

        let staged = stage_bytes(&manifest, &artifact, new_bytes, &stage_dir).unwrap();
        assert_eq!(staged.version, "0.2.0");
        assert_eq!(
            pending_staged(&stage_dir, &public, &current, "linux-x86_64"),
            Some(staged)
        );
        // Wrong platform / downgrade current version: discarded.
        assert!(pending_staged(&stage_dir, &public, &current, "windows-x86_64").is_none());
        stage_bytes(&manifest, &artifact, new_bytes, &stage_dir).unwrap();
        let newer = Version::parse("0.2.0").unwrap();
        assert!(pending_staged(&stage_dir, &public, &newer, "linux-x86_64").is_none());
        stage_bytes(&manifest, &artifact, new_bytes, &stage_dir).unwrap();

        let applied =
            apply_staged_update(&stage_dir, &exe, &public, &current, "linux-x86_64").unwrap();
        assert_eq!(applied.as_deref(), Some("0.2.0"));
        assert_eq!(fs::read(&exe).unwrap(), new_bytes);
        assert_eq!(
            fs::read(dir.join("crabbyfiles.old")).unwrap(),
            b"old-binary"
        );
        assert!(pending_staged(&stage_dir, &public, &current, "linux-x86_64").is_none());
        // Second apply is a no-op; cleanup removes the backup.
        assert_eq!(
            apply_staged_update(&stage_dir, &exe, &public, &current, "linux-x86_64").unwrap(),
            None
        );
        cleanup_old_exe(&exe);
        assert!(!dir.join("crabbyfiles.old").exists());

        // Adversarial: planted executable + forged unsigned
        // marker (the pre-fix trust path) is discarded, never
        // applied, even with a self-consistent hash.
        let evil = b"\x7fELFplanted-evil-binary";
        fs::create_dir_all(&stage_dir).unwrap();
        fs::write(stage_dir.join("staged.bin"), evil).unwrap();
        fs::write(
            stage_dir.join("staged.json"),
            format!(
                "{{\"version\":\"9.9.9\",\"platform\":\"linux-x86_64\",\"sha256\":\"{}\",\"size\":{}}}",
                sha256_hex(evil),
                evil.len()
            ),
        )
        .unwrap();
        assert_eq!(
            apply_staged_update(&stage_dir, &exe, &public, &current, "linux-x86_64").unwrap(),
            None
        );
        assert_eq!(fs::read(&exe).unwrap(), new_bytes);
        assert!(!stage_dir.join("staged.bin").exists());

        // Tampered persisted envelope: discarded.
        stage_bytes(&manifest, &artifact, new_bytes, &stage_dir).unwrap();
        let env_path = stage_dir.join("manifest.json");
        let tampered = fs::read_to_string(&env_path)
            .unwrap()
            .replace("0.2.0", "9.9.9");
        fs::write(&env_path, tampered).unwrap();
        assert!(pending_staged(&stage_dir, &public, &current, "linux-x86_64").is_none());

        // A hash-valid but non-executable payload is refused.
        let junk = b"not-an-executable";
        let junk_unsigned = sample_manifest("0.3.0", junk);
        let junk_env = build_signed_manifest(&junk_unsigned, &SEED);
        let junk_manifest = parse_signed_manifest(junk_env.as_bytes(), &public).unwrap();
        stage_bytes(
            &junk_manifest,
            &junk_manifest.artifacts[0].clone(),
            junk,
            &stage_dir,
        )
        .unwrap();
        assert!(apply_staged_update(&stage_dir, &exe, &public, &current, "linux-x86_64").is_err());
        assert_eq!(fs::read(&exe).unwrap(), new_bytes);
        assert!(pending_staged(&stage_dir, &public, &current, "linux-x86_64").is_none());

        // Corrupted stage is discarded, exe untouched.
        stage_bytes(&manifest, &artifact, new_bytes, &stage_dir).unwrap();
        fs::write(stage_dir.join("staged.bin"), b"\x7fELFcorrupted!!").unwrap();
        assert!(apply_staged_update(&stage_dir, &exe, &public, &current, "linux-x86_64").is_err());
        assert_eq!(fs::read(&exe).unwrap(), new_bytes);
        assert!(pending_staged(&stage_dir, &public, &current, "linux-x86_64").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_and_download_over_loopback() {
        let public = ed25519_public_key(&SEED);
        let new_bytes = b"\x7fELFdownloaded-binary".to_vec();
        // Artifact URL must be known before signing, so the server
        // reads its routes from a shared cell filled in afterwards.
        let routes: std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = routes.clone();
        std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = shared
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(p, _)| *p == path)
                    .map(|(_, b)| b.clone())
                    .unwrap_or_default();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&body);
            }
        });
        let mut manifest = sample_manifest("0.2.0", &new_bytes);
        manifest.artifacts[0].url = format!("http://{addr}/crabbyfiles");
        let envelope = build_signed_manifest(&manifest, &SEED);
        routes.lock().unwrap().extend([
            ("/manifest.json".to_string(), envelope.into_bytes()),
            ("/crabbyfiles".to_string(), new_bytes.clone()),
        ]);

        let client = HttpClient::default();
        let current = Version::parse("0.1.0").unwrap();
        let check = check_for_update(
            &client,
            &format!("http://{addr}/manifest.json"),
            &current,
            &public,
            "linux-x86_64",
        )
        .unwrap();
        let UpdateCheck::Available { manifest, artifact } = check else {
            panic!("expected Available, got {check:?}");
        };
        let dir = temp_dir("download");
        let staged = download_and_stage(&client, &manifest, &artifact, &dir).unwrap();
        assert_eq!(fs::read(&staged.staged_path).unwrap(), new_bytes);

        // Already-current version reports UpToDate.
        let check = check_for_update(
            &client,
            &format!("http://{addr}/manifest.json"),
            &Version::parse("0.2.0").unwrap(),
            &public,
            "linux-x86_64",
        )
        .unwrap();
        assert!(matches!(check, UpdateCheck::UpToDate { .. }));
        // Unknown platform is reported, not silently ignored.
        let check = check_for_update(
            &client,
            &format!("http://{addr}/manifest.json"),
            &current,
            &public,
            "plan9-mips",
        )
        .unwrap();
        assert!(matches!(check, UpdateCheck::NoArtifactForPlatform { .. }));
        // Empty URL = not configured.
        assert!(matches!(
            check_for_update(&client, "", &current, &public, "linux-x86_64"),
            Err(UpdateError::NotConfigured)
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
