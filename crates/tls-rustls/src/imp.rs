//! The actual prototype wiring, compiled only with
//! `--features prototype`. See the crate docs for why this is
//! quarantined and must not carry real traffic yet.

use foundation::tls_client::{pem_blocks, RootStore};
use rustls::client::ClientConnection;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, StreamOwned, SupportedCipherSuite,
    SupportedProtocolVersion,
};
use std::collections::HashSet;
use std::fmt;
use std::io::{self, IoSlice, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Rustls(rustls::Error),
    Invalid(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "tls prototype io error: {e}"),
            Error::Rustls(e) => write!(f, "tls prototype rustls error: {e}"),
            Error::Invalid(m) => write!(f, "tls prototype invalid input: {m}"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Rustls(e) => Some(e),
            Error::Invalid(_) => None,
        }
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}
impl From<rustls::Error> for Error {
    fn from(e: rustls::Error) -> Self {
        Error::Rustls(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// AEAD confidentiality limit for one traffic key, by suite
/// (RFC 8446 §5.5; draft-irtf-cfrg-aead-limits): AES-GCM suites
/// get 2^24 records, ChaCha20-Poly1305 effectively the whole
/// 64-bit sequence space. Fail closed for everything else
/// (AES-CCM, CBC, PSK, or a suite added upstream later): the
/// conservative 2^24 cap only ever rekeys (TLS 1.3) or fails
/// (TLS 1.2) earlier than necessary, while an unlimited default
/// would silently encrypt past a real AEAD limit under one key.
pub fn confidentiality_limit(suite: rustls::CipherSuite) -> u64 {
    use rustls::CipherSuite::*;
    match suite {
        TLS13_CHACHA20_POLY1305_SHA256
        | TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        | TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => u64::MAX,
        _ => 1 << 24,
    }
}

/// The upstream provider's suites with corrected
/// `confidentiality_limit`s. rustls-rustcrypto 0.1.0-pre.0 sets
/// `u64::MAX` on every suite, including AES-GCM, which would
/// let a long-lived connection encrypt past the AEAD limit
/// under one key instead of KeyUpdating (TLS 1.3) or failing
/// (TLS 1.2, which has no rekey). Suites are `&'static`, so the
/// corrected copies are leaked once and cached; everything else
/// (hash/HKDF/AEAD/PRF providers, signature schemes) is the
/// upstream suite's own.
fn corrected_suites() -> Vec<SupportedCipherSuite> {
    static SUITES: OnceLock<Vec<SupportedCipherSuite>> = OnceLock::new();
    SUITES
        .get_or_init(|| {
            let upstream = rustls_rustcrypto::provider();
            let mut suites: Vec<SupportedCipherSuite> = upstream
                .cipher_suites
                .iter()
                .map(|suite| {
                    let limit = confidentiality_limit(suite.suite());
                    match suite {
                        SupportedCipherSuite::Tls13(inner) => SupportedCipherSuite::Tls13(
                            Box::leak(Box::new(rustls::Tls13CipherSuite {
                                common: rustls::CipherSuiteCommon {
                                    suite: inner.common.suite,
                                    hash_provider: inner.common.hash_provider,
                                    confidentiality_limit: limit,
                                },
                                hkdf_provider: inner.hkdf_provider,
                                aead_alg: inner.aead_alg,
                                quic: inner.quic,
                            })),
                        ),
                        SupportedCipherSuite::Tls12(inner) => SupportedCipherSuite::Tls12(
                            Box::leak(Box::new(rustls::Tls12CipherSuite {
                                common: rustls::CipherSuiteCommon {
                                    suite: inner.common.suite,
                                    hash_provider: inner.common.hash_provider,
                                    confidentiality_limit: limit,
                                },
                                prf_provider: inner.prf_provider,
                                kx: inner.kx,
                                sign: inner.sign,
                                aead_alg: inner.aead_alg,
                            })),
                        ),
                    }
                })
                .collect();
            // TLS 1.3 suites before TLS 1.2 (upstream lists 1.2 first).
            suites.sort_by_key(|suite| match suite {
                SupportedCipherSuite::Tls13(_) => 0,
                SupportedCipherSuite::Tls12(_) => 1,
            });
            suites
        })
        .clone()
}

/// The pure-Rust CryptoProvider under evaluation:
/// `rustls-rustcrypto` over RustCrypto/dalek primitives, with
/// two deliberate changes from its defaults — TLS 1.3 suites
/// are offered before TLS 1.2 suites (upstream lists TLS 1.2
/// first), and AES-GCM suites carry the RFC 8446 §5.5
/// confidentiality limit instead of `u64::MAX` (see
/// [`corrected_suites`]). Only ECDHE + AEAD suites exist in the
/// provider at all; there is no RSA key exchange, no CBC, no
/// static DH to accidentally enable. Key-exchange groups are
/// X25519, secp256r1, secp384r1 (no post-quantum hybrid — see
/// docs/RUSTLS_PROTOTYPE.md).
/// The only cipher suites this prototype will ever offer or
/// accept, in preference order. An upstream provider bump that
/// adds a suite (CBC, static RSA, CCM, …) must not silently
/// widen the offering: [`provider`] filters to this list and
/// [`validate_client_config`] refuses caller providers offering
/// anything outside it.
const ALLOWED_SUITES: &[rustls::CipherSuite] = &[
    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// The only key-exchange groups offered/accepted, in order.
const ALLOWED_KX_GROUPS: &[rustls::NamedGroup] = &[
    rustls::NamedGroup::X25519,
    rustls::NamedGroup::secp256r1,
    rustls::NamedGroup::secp384r1,
];

/// The only signature schemes offered/accepted for chain and
/// handshake verification (no SHA-1, no weak RSA hashes).
const ALLOWED_SIG_SCHEMES: &[rustls::SignatureScheme] = &[
    rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
    rustls::SignatureScheme::ED25519,
    rustls::SignatureScheme::RSA_PKCS1_SHA256,
    rustls::SignatureScheme::RSA_PKCS1_SHA384,
    rustls::SignatureScheme::RSA_PKCS1_SHA512,
    rustls::SignatureScheme::RSA_PSS_SHA256,
    rustls::SignatureScheme::RSA_PSS_SHA384,
    rustls::SignatureScheme::RSA_PSS_SHA512,
];

pub fn provider() -> CryptoProvider {
    let mut provider = rustls_rustcrypto::provider();
    provider.cipher_suites = corrected_suites()
        .into_iter()
        .filter(|suite| ALLOWED_SUITES.contains(&suite.suite()))
        .collect();
    // Preference order is ours, not upstream's: sort by the
    // allowlist position (stable, so duplicates would stay
    // adjacent and be caught by validate_client_config).
    provider.cipher_suites.sort_by_key(|suite| {
        ALLOWED_SUITES
            .iter()
            .position(|allowed| *allowed == suite.suite())
            .unwrap_or(usize::MAX)
    });
    provider
        .kx_groups
        .retain(|group| ALLOWED_KX_GROUPS.contains(&group.name()));
    provider.kx_groups.sort_by_key(|group| {
        ALLOWED_KX_GROUPS
            .iter()
            .position(|allowed| *allowed == group.name())
            .unwrap_or(usize::MAX)
    });
    // Signature algorithms: `mapping`/`all` are &'static
    // slices. If upstream ever widens them past the allowlist,
    // leak one filtered copy (cached) rather than offering
    // the wider set; today they already match and nothing
    // leaks.
    let algorithms = &provider.signature_verification_algorithms;
    let mapping_ok = algorithms
        .mapping
        .iter()
        .all(|(scheme, _)| ALLOWED_SIG_SCHEMES.contains(scheme));
    if !mapping_ok {
        static FILTERED: OnceLock<rustls::crypto::WebPkiSupportedAlgorithms> = OnceLock::new();
        provider.signature_verification_algorithms = *FILTERED.get_or_init(|| {
            let upstream = rustls_rustcrypto::provider().signature_verification_algorithms;
            let mapping: Vec<_> = upstream
                .mapping
                .iter()
                .filter(|(scheme, _)| ALLOWED_SIG_SCHEMES.contains(scheme))
                .copied()
                .collect();
            rustls::crypto::WebPkiSupportedAlgorithms {
                all: upstream.all,
                mapping: Box::leak(mapping.into_boxed_slice()),
            }
        });
    }
    provider
}

/// Build a rustls root store from a PEM bundle. Returns the store
/// plus (added, skipped) counts. Only anchors [`client_config`]
/// would accept are counted as added: foundation-parseable,
/// supported SPKI (RSA 2048–8192, ECDSA P-256/P-384, Ed25519),
/// and within the root-store shape caps — `added` never
/// overstates the usable trust set. `skipped` counts every PEM
/// block marker not added (any label, malformed, duplicate,
/// oversized, over-cap); for inputs past the 8 MiB marker-scan
/// bound it is a lower bound, and markerless junk is not counted.
/// At most 8192 blocks are examined; further blocks count as
/// skipped without being decoded.
pub fn roots_from_pem_bundle(pem: &[u8]) -> (RootCertStore, usize, usize) {
    // Count PEM block markers ourselves: `pem_blocks` drops its
    // malformed-block count, so deriving `skipped` only from
    // blocks it returns would silently hide malformed, oversized,
    // duplicate, and over-cap certificates from the caller.
    // Every block type counts, not just CERTIFICATE: a private
    // key (or any other block) sitting in a roots bundle is
    // material the caller should hear about in `skipped`, not
    // something silently stepped over.
    // The marker scan itself is bounded: a caller handing us a
    // huge slice must not turn the count into an unbounded scan
    // (for inputs past the scan bound, `skipped` is a lower
    // bound, never an overstatement of what was trusted).
    let markers = pem_block_markers(&pem[..pem.len().min(8 * 1024 * 1024)]);
    let mut roots = RootCertStore::empty();
    let mut added = 0;
    if pem.len() > 4 * 1024 * 1024 {
        return (roots, 0, markers);
    }
    // Bound decoding work before `pem_blocks` collects: slice
    // the input just past the 8192nd END marker so a bundle of
    // tens of thousands of tiny blocks is not fully decoded
    // only to be discarded by a later cap.
    let examine = &pem[..pem_examine_len(pem, 8192)];
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut total_anchor_bytes = 0usize;
    for der in pem_blocks(examine, "CERTIFICATE") {
        if der.len() > 64 * 1024 {
            continue;
        }
        match add_root(&mut roots, &mut seen, &mut total_anchor_bytes, der) {
            RootAdd::Added => {
                if added >= 512 {
                    roots.roots.pop();
                } else {
                    added += 1;
                }
            }
            RootAdd::Duplicate | RootAdd::Invalid => {}
        }
    }
    (roots, added, markers.saturating_sub(added))
}

/// Byte length of the prefix of `pem` ending just after the
/// `max_blocks`-th `-----END` marker line, or the whole input
/// if there are fewer. Bounds `pem_blocks` collection work.
fn pem_examine_len(pem: &[u8], max_blocks: usize) -> usize {
    let needle = b"-----END";
    let mut seen = 0usize;
    let mut i = 0usize;
    while i + needle.len() <= pem.len() {
        if &pem[i..i + needle.len()] == needle {
            seen += 1;
            if seen == max_blocks {
                // End of this marker's line.
                let mut j = i + needle.len();
                while j < pem.len() && pem[j] != b'\n' {
                    j += 1;
                }
                return (j + 1).min(pem.len());
            }
            i += needle.len();
        } else {
            i += 1;
        }
    }
    pem.len()
}

/// Count PEM block markers of *any* label, as the larger of the
/// `-----BEGIN` and `-----END` occurrence counts. Substring
/// counting (not line-anchored) is deliberate: an indented or
/// junk-prefixed `BEGIN ENCRYPTED PRIVATE KEY` line is still a
/// block the caller put in the input, and `pem_blocks` stepping
/// over it must not make it invisible to the accounting. The
/// base64 alphabet contains no `-`, so markers cannot occur
/// inside a well-formed block body; a marker spelling in
/// surrounding comment text counts as a skipped/refused block,
/// which is the fail-closed direction. Taking the max catches
/// stray END markers and unterminated blocks alike.
fn pem_block_markers(pem: &[u8]) -> usize {
    let count = |needle: &[u8]| pem.windows(needle.len()).filter(|w| *w == needle).count();
    count(b"-----BEGIN").max(count(b"-----END"))
}

enum RootAdd {
    Added,
    /// Same subject/SPKI/name-constraints as an anchor already
    /// present (a reissued root with different DER is the same
    /// trust anchor; keeping both only multiplies chain-building
    /// candidates, and `client_config` refuses duplicate anchors).
    Duplicate,
    Invalid,
}

/// Add one anchor, enforcing the same shape caps
/// [`validate_roots`] applies (so producers never emit a store
/// `client_config` rejects), the supported-SPKI policy, and
/// the running total-size cap. Dedupe is by hashed anchor
/// identity in `seen`, not a linear scan: a store full of
/// same-subject large-SPKI candidates must not turn conversion
/// quadratic.
fn add_root(
    roots: &mut RootCertStore,
    seen: &mut HashSet<Vec<u8>>,
    total_anchor_bytes: &mut usize,
    der: Vec<u8>,
) -> RootAdd {
    // Foundation parity gate + supported-SPKI policy: a cert
    // the shipped client rejects, or whose key type the
    // provider cannot verify with (P-521, DSA, Ed448, weak or
    // oversized RSA), is not a usable anchor and must not be
    // counted as added.
    let parsed = match foundation::tls::parse_certificate(&der) {
        Ok(parsed) => parsed,
        Err(_) => return RootAdd::Invalid,
    };
    if classify_spki(&parsed).is_none() {
        return RootAdd::Invalid;
    }
    if roots.add(CertificateDer::from(der)).is_err() {
        return RootAdd::Invalid;
    }
    let new = roots.roots.last().expect("just added");
    let subject: &[u8] = new.subject.as_ref();
    let spki: &[u8] = new.subject_public_key_info.as_ref();
    let constraints: Option<&[u8]> = new.name_constraints.as_ref().map(|c| c.as_ref());
    let anchor_bytes = subject.len() + spki.len() + constraints.map_or(0, |c| c.len());
    if subject.is_empty()
        || subject.len() > 4 * 1024
        || spki.is_empty()
        || spki.len() > 16 * 1024
        || constraints.is_some_and(|c| c.is_empty() || c.len() > 16 * 1024)
        || *total_anchor_bytes + anchor_bytes > 4 * 1024 * 1024
    {
        roots.roots.pop();
        return RootAdd::Invalid;
    }
    let mut key = Vec::with_capacity(anchor_bytes + 24);
    for part in [subject, spki, constraints.unwrap_or(&[])] {
        key.extend_from_slice(&(part.len() as u64).to_be_bytes());
        key.extend_from_slice(part);
    }
    if !seen.insert(key) {
        roots.roots.pop();
        return RootAdd::Duplicate;
    }
    *total_anchor_bytes += anchor_bytes;
    RootAdd::Added
}

/// Supported subject-public-key types, classified by the exact
/// AlgorithmIdentifier encoding in the SPKI (curve OID
/// included — a P-256 point under P-384 parameters, or an
/// unknown-curve OID, classifies as unsupported, never as the
/// curve the point happens to fit).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SpkiKind {
    Rsa,
    EcP256,
    EcP384,
    Ed25519,
}

impl SpkiKind {
    /// The signature scheme a private key for this SPKI must
    /// be able to produce in the binding check.
    fn scheme(self) -> rustls::SignatureScheme {
        match self {
            SpkiKind::Rsa => rustls::SignatureScheme::RSA_PSS_SHA256,
            SpkiKind::EcP256 => rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            SpkiKind::EcP384 => rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            SpkiKind::Ed25519 => rustls::SignatureScheme::ED25519,
        }
    }
}

/// Extract the raw AlgorithmIdentifier TLV from an SPKI DER
/// encoding (`SEQUENCE { algorithm, BIT STRING }`).
fn spki_algorithm_tlv(spki_raw: &[u8]) -> Option<&[u8]> {
    fn tlv_len(buf: &[u8]) -> Option<usize> {
        if buf.len() < 2 {
            return None;
        }
        let first = buf[1];
        if first < 0x80 {
            return Some(2 + first as usize).filter(|n| *n <= buf.len());
        }
        let len_bytes = (first & 0x7f) as usize;
        if len_bytes == 0 || len_bytes > 4 || buf.len() < 2 + len_bytes {
            return None;
        }
        let mut len = 0usize;
        for b in &buf[2..2 + len_bytes] {
            len = (len << 8) | *b as usize;
        }
        Some(2 + len_bytes + len).filter(|n| *n <= buf.len())
    }
    if spki_raw.first() != Some(&0x30) {
        return None;
    }
    let outer = tlv_len(spki_raw)?;
    if outer != spki_raw.len() {
        return None;
    }
    let header = if spki_raw[1] < 0x80 {
        2
    } else {
        2 + (spki_raw[1] & 0x7f) as usize
    };
    let content = &spki_raw[header..];
    if content.first() != Some(&0x30) {
        return None;
    }
    let alg_len = tlv_len(content)?;
    Some(&content[..alg_len])
}

fn classify_spki(cert: &foundation::tls::Certificate) -> Option<SpkiKind> {
    // Exact AlgorithmIdentifier encodings. RSA parameters may
    // be NULL (canonical) or absent (tolerated by foundation);
    // both spellings are the same algorithm, anything else is
    // a different one.
    const RSA_NULL: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    const RSA_NO_NULL: &[u8] = &[
        0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ];
    const EC_P256: &[u8] = &[
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ];
    const EC_P384: &[u8] = &[
        0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81,
        0x04, 0x00, 0x22,
    ];
    const ED25519: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    let alg = spki_algorithm_tlv(&cert.spki_raw)?;
    let kind = if alg == RSA_NULL || alg == RSA_NO_NULL {
        if !rsa_public_key_in_bounds(&cert.public_key_bytes) {
            return None;
        }
        SpkiKind::Rsa
    } else if alg == EC_P256 {
        if cert.public_key_bytes.len() != 65 || cert.public_key_bytes[0] != 0x04 {
            return None;
        }
        SpkiKind::EcP256
    } else if alg == EC_P384 {
        if cert.public_key_bytes.len() != 97 || cert.public_key_bytes[0] != 0x04 {
            return None;
        }
        SpkiKind::EcP384
    } else if alg == ED25519 {
        if cert.public_key_bytes.len() != 32 {
            return None;
        }
        SpkiKind::Ed25519
    } else {
        return None;
    };
    Some(kind)
}

/// RSA public key bounds: modulus 2048–8192 bits, exponent odd
/// and in `3..=2^32-1`. Below-floor keys are not a trust anchor
/// or server identity this prototype will use; oversized keys
/// are a config-time/handshake CPU amplifier.
fn rsa_public_key_in_bounds(public_key_bytes: &[u8]) -> bool {
    // RSAPublicKey ::= SEQUENCE { modulus INTEGER, exponent INTEGER }
    fn read_integer(buf: &[u8]) -> Option<(&[u8], &[u8])> {
        if buf.len() < 2 || buf[0] != 0x02 {
            return None;
        }
        let (len, header) = if buf[1] < 0x80 {
            (buf[1] as usize, 2)
        } else {
            let n = (buf[1] & 0x7f) as usize;
            if n == 0 || n > 2 || buf.len() < 2 + n {
                return None;
            }
            let mut len = 0usize;
            for b in &buf[2..2 + n] {
                len = (len << 8) | *b as usize;
            }
            (len, 2 + n)
        };
        if len == 0 || buf.len() < header + len {
            return None;
        }
        Some((&buf[header..header + len], &buf[header + len..]))
    }
    if public_key_bytes.first() != Some(&0x30) {
        return false;
    }
    // Skip the SEQUENCE header.
    let content = {
        let buf = public_key_bytes;
        if buf.len() < 2 {
            return false;
        }
        let header = if buf[1] < 0x80 {
            2
        } else {
            let n = (buf[1] & 0x7f) as usize;
            if n == 0 || n > 2 {
                return false;
            }
            2 + n
        };
        if buf.len() < header {
            return false;
        }
        &buf[header..]
    };
    let Some((modulus, rest)) = read_integer(content) else {
        return false;
    };
    let Some((exponent, rest)) = read_integer(rest) else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    // Modulus: positive, canonical (single leading zero only
    // when the top bit needs it), 2048–8192 bits, odd.
    let modulus_bits = {
        let bytes = if modulus.len() > 1 && modulus[0] == 0 {
            if modulus[1] & 0x80 == 0 {
                return false;
            }
            &modulus[1..]
        } else {
            modulus
        };
        if bytes.is_empty() || (modulus[0] & 0x80 != 0) {
            return false;
        }
        let leading = bytes[0].leading_zeros() as usize;
        bytes.len() * 8 - leading
    };
    if !(2048..=8192).contains(&modulus_bits) || modulus[modulus.len() - 1] & 1 == 0 {
        return false;
    }
    // Exponent: positive, odd, at least 3, fits u32.
    let exponent_bytes = if exponent.len() > 1 && exponent[0] == 0 {
        &exponent[1..]
    } else {
        exponent
    };
    if exponent_bytes.is_empty() || exponent_bytes.len() > 4 {
        return false;
    }
    let mut value = 0u64;
    for b in exponent_bytes {
        value = (value << 8) | *b as u64;
    }
    value >= 3 && value % 2 == 1
}

/// Convert our own TLS client's root store, so the prototype trusts
/// exactly the same anchors as the shipped path (parity is the
/// point of the evaluation). Note: the returned set can be a
/// partial copy if the input exceeds the prototype caps —
/// use [`roots_from_foundation_checked`] to detect that.
pub fn roots_from_foundation(store: &RootStore) -> (RootCertStore, usize, usize) {
    let (roots, added, skipped, _truncated) = roots_from_foundation_inner(store);
    (roots, added, skipped)
}

/// As [`roots_from_foundation`], plus whether the conversion
/// dropped any anchor for a reason other than duplication —
/// i.e. whether the resulting trust set is a partial copy of
/// the input rather than the same anchors.
pub fn roots_from_foundation_checked(store: &RootStore) -> (RootCertStore, usize, usize, bool) {
    roots_from_foundation_inner(store)
}

fn roots_from_foundation_inner(store: &RootStore) -> (RootCertStore, usize, usize, bool) {
    let mut roots = RootCertStore::empty();
    let mut added = 0;
    let total = store.certificates().len();
    // Examine far past the 512-anchor cap so a store padded
    // with duplicates cannot starve distinct anchors behind
    // them; anything past the examined bound is unexamined
    // remainder and counts as truncation, never as examined.
    let examined = total.min(16384);
    let mut truncated = total > examined;
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut total_anchor_bytes = 0usize;
    for cert in store.certificates().iter().take(examined) {
        if cert.raw.len() > 64 * 1024 {
            truncated = true;
            continue;
        }
        match add_root(
            &mut roots,
            &mut seen,
            &mut total_anchor_bytes,
            cert.raw.clone(),
        ) {
            RootAdd::Added => {
                if added >= 512 {
                    // A unique anchor past the cap: the trust
                    // set would be partial, say so.
                    roots.roots.pop();
                    truncated = true;
                } else {
                    added += 1;
                }
            }
            RootAdd::Duplicate => {}
            RootAdd::Invalid => truncated = true,
        }
    }
    // Over-cap and duplicate anchors are skipped, not invisible.
    (roots, added, total.saturating_sub(added), truncated)
}

/// System roots via the same discovery as the shipped TLS
/// client (`$SSL_CERT_FILE` if set, else the Windows `ROOT`
/// certificate store on Windows, else well-known Unix PEM
/// bundle paths), so the prototype trusts exactly the anchors
/// the shipped path trusts on every platform. If conversion
/// would drop any anchor (over the prototype cap, oversized,
/// or unrepresentable as a webpki trust anchor), this refuses
/// rather than silently trusting a partial set — parity is
/// the point, and a partial copy would mislead evaluation.
pub fn system_roots() -> Result<RootCertStore> {
    // The foundation error can embed the operator-supplied
    // `$SSL_CERT_FILE` path verbatim; escape it before it can
    // reach a log or terminal (a path containing ESC/newline/
    // bidi controls must not become log injection).
    let store = RootStore::from_system().map_err(|e| {
        Error::Invalid(format!(
            "system root bundle: {}",
            sanitize_for_error(&e.to_string())
        ))
    })?;
    let (roots, added, _skipped, truncated) = roots_from_foundation_inner(&store);
    if added == 0 {
        return Err(Error::Invalid(
            "system root bundle contained no usable certificates".into(),
        ));
    }
    if truncated {
        return Err(Error::Invalid(
            "system root bundle contains anchors the prototype cannot \
             represent within its limits; refusing a partial trust set"
                .into(),
        ));
    }
    Ok(roots)
}

/// Client config: TLS 1.3 + TLS 1.2 (in that preference order),
/// certificate verification by rustls-webpki against `roots`
/// (empty store refused), no client authentication, optional
/// ALPN protocol list, session resumption and 0-RTT disabled,
/// Extended Master Secret required for TLS 1.2.
pub fn client_config(roots: RootCertStore, alpn: &[&[u8]]) -> Result<Arc<ClientConfig>> {
    client_config_with_versions(
        roots,
        alpn,
        &[&rustls::version::TLS13, &rustls::version::TLS12],
    )
}

/// [`client_config`] with an explicit protocol-version list, for
/// interop tests that pin TLS 1.2 or TLS 1.3.
pub fn client_config_with_versions(
    roots: RootCertStore,
    alpn: &[&[u8]],
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Arc<ClientConfig>> {
    // Fail closed at config time, not handshake time: an empty
    // root store can only ever reject (or, worse, tempt a caller
    // into a no-verify fallback), and malformed ALPN ids would
    // produce a ClientHello no server can answer sensibly.
    validate_roots(&roots)?;
    validate_versions(versions)?;
    validate_alpn(alpn)?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(versions)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config.check_selected_alpn = true;
    // Pin the safe defaults explicitly so a future rustls
    // default change cannot silently enable them: SNI always
    // sent (name-only prototype; see validate_host), no secret
    // extraction, and no key logging (SSLKEYLOGFILE is never
    // consulted — session keys do not leave the process).
    config.enable_sni = true;
    config.enable_secret_extraction = false;
    config.key_log = Arc::new(rustls::NoKeyLog {});
    // Certificate compression defaults depend on rustls crate
    // features (feature unification in a future binary could
    // enable brotli/zlib decompressors silently); pin them off,
    // along with the compression cache, fragment size, and
    // ticket requests, so this config always satisfies the
    // policy validate_client_config enforces at connect time.
    config.cert_decompressors = Vec::new();
    config.cert_compressors = Vec::new();
    config.cert_compression_cache = Arc::new(rustls::compress::CompressionCache::Disabled);
    config.max_fragment_size = None;
    config.send_ticket_request = None;
    // No resumption, no 0-RTT: session tickets/PSKs are a
    // tracking and replay surface this client does not need
    // (the shipped TLS client has neither), and enabling them
    // is a deliberate policy decision for the step-2 switch,
    // not a library default to inherit silently.
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    // TLS 1.2: require Extended Master Secret (RFC 7627) so a
    // resumed/renegotiated session cannot be spliced onto this
    // handshake; every maintained server supports it.
    config.require_ems = true;
    Ok(Arc::new(config))
}

/// Server config from PEM cert chain + PKCS#8/SEC1/PKCS#1 key.
/// Exists for loopback interop tests and the probe example;
/// CrabbyFiles is not a TLS server and this is not a product API.
///
/// The key is verified to match the leaf certificate at config
/// time, bound to the leaf's declared SPKI algorithm (curve
/// OID included), and loaded exactly once. The leaf must not
/// be a CA certificate, intermediates must not be non-CA, and
/// no two chain certs may share subject+SPKI. Leaf expiry,
/// SANs, and chain trust are *not* checked: a test server may
/// legitimately serve an expired or untrusted chain to exercise
/// client rejection. ALPN is fixed to `http/1.1` + `echo` (the
/// two protocols the probe and interop tests offer); a client
/// offering anything else gets no selection, which our client
/// now refuses. Inputs must be exactly PEM blocks and blank
/// lines — trailing junk, PEM headers, and extra blocks of any
/// label are ambiguity and fail closed.
pub fn server_config_from_pem(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Arc<ServerConfig>> {
    validate_versions(versions)?;
    if cert_chain_pem.len() > 1024 * 1024 || key_pem.len() > 256 * 1024 {
        return Err(Error::Invalid("PEM input oversized".into()));
    }
    // Marker pre-checks before any decoding: a chain of
    // thousands of tiny blocks, or a key file with many key
    // blocks, is refused without collecting/decoding them
    // (decoded private keys are secret copies).
    if pem_block_markers(cert_chain_pem) > 16 || pem_block_markers(key_pem) != 1 {
        return Err(Error::Invalid("PEM block count out of bounds".into()));
    }
    if !pem_shape_strict(cert_chain_pem) || !pem_shape_strict(key_pem) {
        return Err(Error::Invalid(
            "PEM input must contain only blocks and blank lines".into(),
        ));
    }
    let certs: Vec<CertificateDer<'static>> = pem_blocks(cert_chain_pem, "CERTIFICATE")
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    // Parse every chain cert once: role and identity checks
    // below need the parsed form, and rustls does not parse
    // intermediates at config time (a junk extra cert would
    // otherwise be served as-is).
    let parsed: Vec<foundation::tls::Certificate> = certs
        .iter()
        .map(|c| foundation::tls::parse_certificate(c.as_ref()))
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| Error::Invalid("cert chain does not parse".into()))?;
    if certs.is_empty()
        || certs.len() > 16
        || certs.iter().any(|c| c.len() > 64 * 1024)
        || pem_block_markers(cert_chain_pem) != certs.len()
        || parsed[0].is_ca == Some(true)
        || parsed[1..].iter().any(|c| c.is_ca == Some(false))
        || parsed.iter().enumerate().any(|(i, c)| {
            parsed[..i]
                .iter()
                .any(|prev| prev.subject == c.subject && prev.spki_raw == c.spki_raw)
        })
        || classify_spki(&parsed[0]).is_none()
    {
        return Err(Error::Invalid("cert chain size out of bounds".into()));
    }
    // Exactly one private-key block (marker count already
    // proved there is exactly one block of any label):
    // ambiguity about which key is in use is a fail-closed
    // error, not first-wins.
    let mut keys: Vec<(&str, Vec<u8>)> = ["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"]
        .iter()
        .flat_map(|label| {
            pem_blocks(key_pem, label)
                .into_iter()
                .map(move |der| (*label, der))
        })
        .collect();
    if keys.len() != 1 {
        for (_, k) in &mut keys {
            wipe(k);
        }
        return Err(Error::Invalid(
            "expected exactly one private key block".into(),
        ));
    }
    let (label, mut key) = keys.remove(0);
    // Key size bound before any signing: an oversized RSA key
    // is a config-time and per-handshake CPU amplifier.
    if key.len() > 16 * 1024 {
        wipe(&mut key);
        return Err(Error::Invalid("private key oversized".into()));
    }
    // The PEM label must agree with the DER format rustls
    // detects; a mislabelled key is ambiguity, not a repair job.
    let format_ok = match PrivateKeyDer::try_from(key.as_slice()) {
        Ok(PrivateKeyDer::Pkcs8(_)) => label == "PRIVATE KEY",
        Ok(PrivateKeyDer::Sec1(_)) => label == "EC PRIVATE KEY",
        Ok(PrivateKeyDer::Pkcs1(_)) => label == "RSA PRIVATE KEY",
        _ => false,
    };
    if !format_ok {
        wipe(&mut key);
        return Err(Error::Invalid(
            "private key label does not match key format".into(),
        ));
    }
    // Load the signing key exactly once, verify it against the
    // leaf, and hand that same key to the config — no second
    // DER copy is parsed (and dropped unwiped) inside
    // `with_single_cert`. Our decoded buffer is wiped with
    // volatile writes; copies inside foundation's base64
    // decoding and the provider's key parsing are outside this
    // crate's control and are not claimed wiped.
    let provider = provider();
    let signing = {
        let owned = PrivateKeyDer::try_from(key.as_slice()).map(|k| k.clone_key());
        wipe(&mut key);
        let owned = owned.map_err(|e| Error::Invalid(e.to_string()))?;
        provider.key_provider.load_private_key(owned).map_err(|_| {
            Error::Invalid("private key is not supported by the prototype provider".into())
        })?
    };
    verify_key_matches_leaf(&parsed[0], &provider, &signing)?;
    let certified = rustls::sign::CertifiedKey {
        cert: certs,
        key: signing,
        ocsp: None,
    };
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    // No resumption of either flavour and no 0-RTT, matching
    // the client: TLS 1.3 tickets off, TLS 1.2 session-id
    // storage explicitly disabled (not just builder default),
    // early data refused.
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.max_early_data_size = 0;
    // Server preference wins for TLS 1.2 suite selection (a
    // client must not force the weakest mutually supported
    // suite), Extended Master Secret is required from clients
    // just as our client requires it from servers (the builder
    // default is FIPS-only), and the safe defaults are pinned
    // as on the client: no secret extraction, no key logging,
    // no certificate compression.
    config.ignore_client_order = true;
    config.require_ems = true;
    config.enable_secret_extraction = false;
    config.key_log = Arc::new(rustls::NoKeyLog {});
    config.cert_decompressors = Vec::new();
    config.cert_compressors = Vec::new();
    config.cert_compression_cache = Arc::new(rustls::compress::CompressionCache::Disabled);
    config.max_fragment_size = None;
    config.alpn_protocols = vec![b"http/1.1".to_vec(), b"echo".to_vec()];
    Ok(Arc::new(config))
}

/// Strict PEM shape for server inputs: only exact
/// `-----BEGIN <LABEL>-----` / `-----END <LABEL>-----` lines,
/// base64 lines, and blank lines outside blocks. Markerless
/// junk (a trailing second key in DER, comment text) and PEM
/// headers (`Proc-Type:` etc., whose semantics `pem_blocks`
/// silently discards) are refused rather than stepped over.
/// Roots bundles legitimately carry comments, so this is
/// server-input only.
fn pem_shape_strict(pem: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(pem) else {
        return false;
    };
    let mut in_block = false;
    for line in text.lines() {
        if in_block {
            if line.starts_with("-----END ") && line.ends_with("-----") {
                in_block = false;
            } else if line.is_empty()
                || line.contains(':')
                || !line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            {
                return false;
            }
        } else if line.starts_with("-----BEGIN ") && line.ends_with("-----") {
            in_block = true;
        } else if !line.is_empty() {
            return false;
        }
    }
    !in_block
}

/// Wipe secret bytes with volatile writes so the stores are
/// not dead-store-eliminated before the buffer is freed.
fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, writable byte for
        // the duration of the call.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Prove the private key belongs to the leaf certificate by
/// signing a fixed, domain-separated message (bound to the
/// leaf SPKI) and verifying it under the leaf public key with
/// the one provider algorithm whose `public_key_alg_id` equals
/// the leaf's declared AlgorithmIdentifier. Binding to the
/// declared algorithm matters: verifying with *any* algorithm
/// for the signer's scheme would accept a leaf whose SPKI
/// declares an unknown curve (or a different key type) over
/// unchanged key bytes — config would succeed and every
/// handshake would fail. `SigningKey::public_key` is not
/// implemented by rustls-rustcrypto, so a direct SPKI
/// comparison is not available; sign/verify is the binding
/// proof that remains. The message is internal and fixed, so
/// this is not a signing oracle for caller-chosen data.
fn verify_key_matches_leaf(
    leaf: &foundation::tls::Certificate,
    provider: &CryptoProvider,
    signing: &Arc<dyn rustls::sign::SigningKey>,
) -> Result<()> {
    let kind = classify_spki(leaf)
        .ok_or_else(|| Error::Invalid("leaf SPKI is not a supported key type".into()))?;
    let scheme = kind.scheme();
    let signer = signing.choose_scheme(&[scheme]).ok_or_else(|| {
        Error::Invalid("private key offers no scheme matching the leaf SPKI".into())
    })?;
    if signer.scheme() != scheme {
        return Err(Error::Invalid(
            "private key scheme does not match leaf SPKI".into(),
        ));
    }
    let leaf_alg = spki_algorithm_tlv(&leaf.spki_raw)
        .ok_or_else(|| Error::Invalid("leaf SPKI does not parse".into()))?;
    let mut message = b"crabby-tls-rustls server key binding check\0".to_vec();
    message.extend_from_slice(&leaf.spki_raw);
    let signature = signer
        .sign(&message)
        .map_err(|_| Error::Invalid("private key cannot sign".into()))?;
    let verified = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .filter(|(candidate, _)| *candidate == scheme)
        .flat_map(|(_, algorithms)| algorithms.iter())
        .filter(|algorithm| {
            // The verifier's algorithm identifier must be the
            // leaf's declared one (RSA NULL-vs-absent params
            // are the same algorithm; classify_spki already
            // restricted the leaf to those two spellings).
            // `public_key_alg_id` is the AlgorithmIdentifier
            // content (OID + params), without the SEQUENCE
            // wrapper our extraction returns.
            let id = algorithm.public_key_alg_id();
            let leaf_content = &leaf_alg[2..];
            id.as_ref() == leaf_content
                || (kind == SpkiKind::Rsa && id.as_ref().len() == leaf_content.len() + 2)
        })
        .any(|algorithm| {
            algorithm
                .verify_signature(&leaf.public_key_bytes, &message, &signature)
                .is_ok()
        });
    if verified {
        Ok(())
    } else {
        Err(Error::Invalid(
            "private key does not match leaf certificate".into(),
        ))
    }
}

/// A connected prototype TLS stream. Read/Write like the shipped
/// `foundation::tls_client::TlsStream`, plus negotiated-parameter
/// accessors for evaluation reporting.
///
/// Read semantics are stricter than a plain TCP stream: clean
/// EOF (`Ok(0)`) means the peer sent `close_notify`; a TCP FIN
/// without it (truncation) is an `UnexpectedEof` error, never a
/// clean end of response. Dropping the stream closes the socket
/// without `close_notify`; call [`PrototypeTlsStream::shutdown`]
/// for a clean close.
pub struct PrototypeTlsStream {
    inner: StreamOwned<ClientConnection, TcpStream>,
}

impl PrototypeTlsStream {
    /// Negotiated protocol version name ("TLSv1.3" / "TLSv1.2").
    pub fn protocol_version(&self) -> Option<String> {
        self.inner.conn.protocol_version().map(|v| format!("{v:?}"))
    }

    /// Negotiated cipher suite name, e.g. `TLS13_AES_256_GCM_SHA384`.
    pub fn cipher_suite(&self) -> Option<String> {
        self.inner
            .conn
            .negotiated_cipher_suite()
            .map(|s| format!("{:?}", s.suite()))
    }

    /// Negotiated ALPN protocol, if any.
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        self.inner.conn.alpn_protocol().map(|p| p.to_vec())
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_read_timeout(timeout)
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_write_timeout(timeout)
    }

    /// Send `close_notify` and half-close the write side of
    /// the TCP connection, matching
    /// `foundation::tls_client::TlsStream::shutdown`: the read
    /// side stays open so a final response can still be read.
    /// Note the read side is stricter than the shipped client:
    /// rustls reports EOF without `close_notify` as an
    /// `UnexpectedEof` error, not a clean EOF, so truncation
    /// cannot be mistaken for a complete response.
    ///
    /// Flushing queued data + the alert is bounded by an
    /// overall 5s deadline (sliced socket timeouts, so a peer
    /// accepting one byte at a time cannot stretch it); if
    /// data remains queued at the deadline this returns an
    /// error rather than reporting a clean close that dropped
    /// bytes. The socket write timeout is overwritten during
    /// shutdown and cleared afterwards (std has no getter to
    /// preserve a caller-set value with).
    pub fn shutdown(&mut self) -> Result<()> {
        self.inner.conn.send_close_notify();
        let deadline = Instant::now() + Duration::from_secs(5);
        let flush = (|| -> io::Result<()> {
            while self.inner.conn.wants_write() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "tls shutdown deadline exceeded with data still queued",
                    ));
                }
                self.inner
                    .sock
                    .set_write_timeout(Some(remaining.min(Duration::from_millis(50))))?;
                match self.inner.conn.write_tls(&mut self.inner.sock) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "tls shutdown write made no progress",
                        ))
                    }
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        })();
        let _ = self.inner.sock.set_write_timeout(None);
        let shut = self.inner.sock.shutdown(std::net::Shutdown::Write);
        flush?;
        shut?;
        Ok(())
    }
}

impl Read for PrototypeTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Empty reads must not block on the network (rustls
        // Stream::read runs complete_io even for a zero-length
        // buffer); TcpStream semantics return Ok(0) at once.
        if buf.is_empty() {
            return Ok(0);
        }
        self.inner.read(buf)
    }
}

impl Write for PrototypeTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.inner.write(buf)
    }
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        if bufs.iter().all(|b| b.is_empty()) {
            return Ok(0);
        }
        self.inner.write_vectored(bufs)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Default overall deadline for TCP connect + TLS handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// TCP-connect to `host:port` and complete the TLS handshake
/// (SNI + hostname verification against `host`), with
/// [`DEFAULT_HANDSHAKE_TIMEOUT`] as the overall deadline. The
/// handshake is driven to completion before returning, so
/// certificate and protocol failures surface here, not on
/// first read.
pub fn connect(host: &str, port: u16, config: Arc<ClientConfig>) -> Result<PrototypeTlsStream> {
    connect_with_timeout(host, port, config, DEFAULT_HANDSHAKE_TIMEOUT)
}

/// [`connect`] with an explicit overall deadline covering
/// every TCP connect attempt and handshake, starting after
/// DNS resolution (std `getaddrinfo` cannot be deadline-bound;
/// that is stated, not hidden). The deadline is a true overall
/// bound: handshake I/O runs in sliced socket timeouts
/// re-checked against the deadline, so a peer trickling one
/// byte per timeout window cannot stretch it. Each resolved
/// address gets a fair share of the remaining time so a
/// blackholed first address cannot starve fallback. Fallback
/// to the next address happens only for transport failures —
/// a certificate, alert, or policy failure aborts immediately
/// rather than being masked by a later address. There is no
/// private/loopback-range guard: named hosts may legitimately
/// resolve to LAN/loopback (only non-unicast answers are
/// refused), so callers needing SSRF policy must apply it
/// above this layer.
pub fn connect_with_timeout(
    host: &str,
    port: u16,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> Result<PrototypeTlsStream> {
    validate_host(host)?;
    if port == 0 {
        return Err(Error::Invalid("port 0 is not a destination".into()));
    }
    // Policy first: a weakened config must not cause DNS
    // lookups or TCP connections before being refused.
    validate_client_config(&config)?;
    let deadline = checked_deadline(timeout)?;
    // Try resolved addresses (localhost may resolve to ::1
    // first while the server listens on 127.0.0.1 only).
    // Scan a bounded raw count, then filter/dedupe/cap, so
    // duplicate or non-unicast answers cannot crowd out a
    // usable address behind them.
    let resolved: Vec<_> = (host, port).to_socket_addrs()?.take(64).collect();
    if resolved.is_empty() {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("cannot resolve {host}"),
        )));
    }
    let addrs = usable_addresses(resolved);
    if addrs.is_empty() {
        return Err(Error::Invalid(
            "host resolved only to non-unicast addresses".into(),
        ));
    }
    let mut last_err: Option<Error> = None;
    let total = addrs.len();
    for (index, addr) in addrs.into_iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        // Fair share per remaining address; the last attempt
        // gets everything left.
        let budget = remaining / (total - index) as u32;
        let attempt_deadline = Instant::now() + budget;
        match TcpStream::connect_timeout(&addr, budget) {
            Ok(sock) => match handshake_over(sock, host, config.clone(), attempt_deadline) {
                Ok(stream) => return Ok(stream),
                Err(e) => {
                    // Authentication/policy failures are not
                    // masked by trying another address: a bad
                    // certificate on one endpoint is a signal,
                    // not a routing problem.
                    if !matches!(e, Error::Io(_)) {
                        return Err(e);
                    }
                    last_err = Some(e);
                }
            },
            Err(e) => last_err = Some(Error::Io(e)),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        Error::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "tls connect deadline exceeded",
        ))
    }))
}

/// Handshake over an already-connected TCP stream (e.g. through
/// a CONNECT tunnel), mirroring
/// `foundation::tls_client::TlsStream::connect_over` — the seam
/// the step-2 switch needs so callers in `crabby-core::net`,
/// the browser, and mail do not change shape. `server_name` is
/// used for SNI + hostname verification; `timeout` is the
/// overall handshake deadline.
///
/// The socket is switched to blocking mode and any read/write
/// timeouts already set on it are overwritten by the handshake
/// deadline and then cleared (std offers no timeout getter to
/// preserve them with); set data-phase timeouts on the returned
/// stream instead.
///
/// `config` is checked against the same policy [`client_config`]
/// pins, as far as rustls exposes it: weakened inspectable
/// fields (early data, secret extraction, SNI/EMS/ALPN-check
/// off, ticket requests, certificate compression, malformed
/// ALPN, a client-auth resolver holding certificates, and a
/// crypto provider offering suites/groups/signature schemes
/// outside the allowlists) are refused before any bytes are
/// sent, and the negotiated version, suite, key-exchange
/// group, handshake kind (resumption is refused), peer
/// certificate chain, and ALPN selection are verified after
/// the handshake. What rustls does not expose — the verifier,
/// resumption store contents, key log, time provider, ECH
/// mode, version list — cannot be inspected here and remains
/// the caller's responsibility; build the config with
/// [`client_config`] to get the pinned policy for those too.
pub fn connect_over(
    sock: TcpStream,
    server_name: &str,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> Result<PrototypeTlsStream> {
    validate_host(server_name)?;
    validate_client_config(&config)?;
    handshake_over(sock, server_name, config, checked_deadline(timeout)?)
}

fn handshake_over(
    sock: TcpStream,
    server_name: &str,
    config: Arc<ClientConfig>,
    deadline: Instant,
) -> Result<PrototypeTlsStream> {
    validate_client_config(&config)?;
    // Offered ALPN is needed after the handshake to verify the
    // selection; the config moves into the connection.
    let offered_alpn = config.alpn_protocols.clone();
    // A caller-supplied nonblocking socket would make the
    // handshake loop fail with WouldBlock instead of honouring
    // the deadline; the loop is blocking by design.
    sock.set_nonblocking(false)?;
    let server_name = ServerName::try_from(server_name.to_string())
        .map_err(|_| Error::Invalid("invalid server name".into()))?;
    let conn = ClientConnection::new(config, server_name)?;
    let mut stream = PrototypeTlsStream {
        inner: StreamOwned::new(conn, sock),
    };
    // Drive the handshake one I/O step at a time with sliced
    // socket timeouts. `complete_io` loops internally over
    // many reads, and a per-syscall timeout resets on every
    // trickled byte, so it cannot enforce an overall deadline
    // against a trickling peer; here every step re-checks the
    // deadline, and WouldBlock/TimedOut from a slice simply
    // retries until the deadline actually passes.
    let mut total_read = 0usize;
    let mut total_written = 0usize;
    let mut steps = 0usize;
    while stream.inner.conn.is_handshaking() {
        steps += 1;
        if steps > 100_000 || total_read > 2 * 1024 * 1024 || total_written > 256 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls handshake exceeded size/step bounds",
            )
            .into());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(
                io::Error::new(io::ErrorKind::TimedOut, "tls handshake deadline exceeded").into(),
            );
        }
        let slice = remaining.min(Duration::from_millis(25));
        stream.inner.sock.set_read_timeout(Some(slice))?;
        stream.inner.sock.set_write_timeout(Some(slice))?;
        let mut progressed = false;
        while stream.inner.conn.wants_write() {
            match stream.inner.conn.write_tls(&mut stream.inner.sock) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tls handshake write made no progress",
                    )
                    .into())
                }
                Ok(n) => {
                    total_written += n;
                    progressed = true;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(e.into()),
            }
            if deadline.saturating_duration_since(Instant::now()).is_zero() {
                break;
            }
        }
        if !stream.inner.conn.is_handshaking() {
            break;
        }
        if stream.inner.conn.wants_read() {
            match stream.inner.conn.read_tls(&mut stream.inner.sock) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed during tls handshake",
                    )
                    .into())
                }
                Ok(n) => {
                    total_read += n;
                    progressed = true;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
        match stream.inner.conn.process_new_packets() {
            Ok(_) => {}
            Err(e) => {
                // Last-gasp alert flush, bounded by one slice;
                // the primary error is what surfaces.
                let _ = stream.inner.conn.write_tls(&mut stream.inner.sock);
                return Err(Error::Rustls(e));
            }
        }
        if !progressed && !stream.inner.conn.wants_read() && !stream.inner.conn.wants_write() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls handshake made no progress",
            )
            .into());
        }
    }
    verify_negotiated(&stream.inner.conn, &offered_alpn)?;
    // The handshake deadline must not leak into the data phase
    // as a surprise idle timeout; callers set their own via
    // set_read_timeout/set_write_timeout.
    stream.inner.sock.set_read_timeout(None)?;
    stream.inner.sock.set_write_timeout(None)?;
    Ok(stream)
}

/// SNI host validation: bounded DNS name, no controls/empty
/// labels; IP literals rejected (name-only prototype, SNI must
/// not silently disappear).
fn validate_host(host: &str) -> Result<()> {
    if host.is_empty() || host.len() > 253 || host.parse::<std::net::IpAddr>().is_ok() {
        return Err(Error::Invalid("invalid host name".into()));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::Invalid("invalid host name".into()));
        }
    }
    // IP-ish forms resolvers reinterpret (127.1, 2130706433,
    // 0x7f000001, 0177.0.0.1): the final label of a DNS name is
    // never all-numeric, and a lone hex label is not a hostname
    // we will put in SNI while the resolver dials an address.
    let last = host.rsplit('.').next().unwrap_or(host);
    let hex_label = |l: &str| {
        l.len() > 2
            && l[..2].eq_ignore_ascii_case("0x")
            && l[2..].bytes().all(|b| b.is_ascii_hexdigit())
    };
    if last.bytes().all(|b| b.is_ascii_digit())
        || host
            .split('.')
            .all(|l| l.bytes().all(|b| b.is_ascii_digit()) || hex_label(l))
    {
        return Err(Error::Invalid("invalid host name".into()));
    }
    Ok(())
}

fn checked_deadline(timeout: Duration) -> Result<Instant> {
    if timeout.is_zero() || timeout > Duration::from_secs(300) {
        return Err(Error::Invalid(
            "timeout out of bounds (<=300s, nonzero)".into(),
        ));
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| Error::Invalid("timeout overflow".into()))
}

fn validate_versions(versions: &[&'static SupportedProtocolVersion]) -> Result<()> {
    // Allowlist, not just ordering: only TLS 1.3 and TLS 1.2
    // exist here, whatever future rustls versions add.
    let allowed = |v: &SupportedProtocolVersion| {
        matches!(
            v.version,
            rustls::ProtocolVersion::TLSv1_3 | rustls::ProtocolVersion::TLSv1_2
        )
    };
    if versions.is_empty() || versions.len() > 2 || !versions.iter().all(|v| allowed(v)) {
        return Err(Error::Invalid("protocol version list out of bounds".into()));
    }
    if versions.len() == 2 && versions[0].version == versions[1].version {
        return Err(Error::Invalid("duplicate protocol version".into()));
    }
    // Preference order must be newest first: a reversed list
    // would offer TLS 1.2 ahead of TLS 1.3 and invite
    // downgrade to the weaker protocol when both are enabled.
    // (Pinning a single version for interop tests stays legal.)
    if versions.len() == 2 && u16::from(versions[0].version) < u16::from(versions[1].version) {
        return Err(Error::Invalid(
            "protocol versions must be newest first".into(),
        ));
    }
    Ok(())
}

fn validate_alpn(alpn: &[impl AsRef<[u8]>]) -> Result<()> {
    if alpn.len() > 16 {
        return Err(Error::Invalid("too many ALPN protocol ids".into()));
    }
    // Total encoded size too: 16 maximum-length ids would be
    // ~4 KiB of ClientHello extension for no legitimate use.
    // Ids are opaque bytes; control/DEL bytes are refused
    // because they cannot be a registered protocol name and
    // would poison logs that print the selection.
    if alpn.iter().map(|p| p.as_ref().len() + 1).sum::<usize>() > 512 {
        return Err(Error::Invalid(
            "ALPN protocol ids too large in total".into(),
        ));
    }
    for (i, proto) in alpn.iter().enumerate() {
        let proto = proto.as_ref();
        if proto.is_empty()
            || proto.len() > 255
            || proto.iter().any(|b| *b < 0x20 || *b == 0x7f)
            || alpn[..i].iter().any(|p| p.as_ref() == proto)
        {
            return Err(Error::Invalid("invalid ALPN protocol id".into()));
        }
    }
    Ok(())
}

/// Root-store shape validation for [`client_config`]: the count
/// cap alone does not bound a caller-assembled store, whose
/// anchors are public fields — a forged anchor can carry
/// megabyte subject/SPKI blobs (chain building compares issuer
/// names against every anchor) or hundreds of copies of one
/// anchor (each copy is another chain-building candidate).
/// Real anchors are a few hundred bytes; the caps below are
/// generous for future algorithms while keeping the store a
/// bounded, duplicate-free set.
fn validate_roots(roots: &RootCertStore) -> Result<()> {
    if roots.roots.is_empty() || roots.roots.len() > 512 {
        return Err(Error::Invalid("root store size out of bounds".into()));
    }
    let mut total = 0usize;
    let mut anchors: Vec<(&[u8], &[u8], Option<&[u8]>)> = Vec::with_capacity(roots.roots.len());
    for anchor in &roots.roots {
        let subject: &[u8] = anchor.subject.as_ref();
        let spki: &[u8] = anchor.subject_public_key_info.as_ref();
        let constraints: Option<&[u8]> = anchor.name_constraints.as_ref().map(|c| c.as_ref());
        if subject.is_empty()
            || subject.len() > 4 * 1024
            || spki.is_empty()
            || spki.len() > 16 * 1024
            || constraints.is_some_and(|c| c.is_empty() || c.len() > 16 * 1024)
        {
            return Err(Error::Invalid("trust anchor size out of bounds".into()));
        }
        total += subject.len() + spki.len() + constraints.map_or(0, |c| c.len());
        if total > 4 * 1024 * 1024 {
            return Err(Error::Invalid("root store size out of bounds".into()));
        }
        anchors.push((subject, spki, constraints));
    }
    anchors.sort_unstable();
    if anchors.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(Error::Invalid("duplicate trust anchor".into()));
    }
    Ok(())
}

/// Enforce the [`client_config`] policy on a caller-supplied
/// config, for every field rustls exposes. See
/// [`connect_over`] for what cannot be inspected.
fn validate_client_config(config: &ClientConfig) -> Result<()> {
    validate_alpn(&config.alpn_protocols)?;
    // The crypto provider is inspectable, so inspect it: a
    // caller provider offering a non-allowlisted suite (static
    // RSA, CBC, CCM), an uncorrected confidentiality limit, a
    // weak/unknown kx group, or a SHA-1 signature scheme would
    // put those offerings in the ClientHello before any
    // post-handshake check could run. Subsets of the allowlists
    // in allowlist order are fine; anything else is refused.
    let provider = config.crypto_provider();
    let suite_ids: Vec<rustls::CipherSuite> =
        provider.cipher_suites.iter().map(|s| s.suite()).collect();
    let suites_ok = !suite_ids.is_empty()
        && suite_ids.iter().all(|id| ALLOWED_SUITES.contains(id))
        && suite_ids.windows(2).all(|pair| {
            ALLOWED_SUITES.iter().position(|a| a == &pair[0])
                < ALLOWED_SUITES.iter().position(|a| a == &pair[1])
        })
        && provider.cipher_suites.iter().all(|suite| {
            let limit = match suite {
                SupportedCipherSuite::Tls13(inner) => inner.common.confidentiality_limit,
                SupportedCipherSuite::Tls12(inner) => inner.common.confidentiality_limit,
            };
            limit == confidentiality_limit(suite.suite())
        });
    let kx_names: Vec<rustls::NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
    let kx_ok = !kx_names.is_empty()
        && kx_names.iter().all(|name| ALLOWED_KX_GROUPS.contains(name))
        && kx_names.windows(2).all(|pair| {
            ALLOWED_KX_GROUPS.iter().position(|a| a == &pair[0])
                < ALLOWED_KX_GROUPS.iter().position(|a| a == &pair[1])
        });
    let sig_ok = !provider
        .signature_verification_algorithms
        .mapping
        .is_empty()
        && provider
            .signature_verification_algorithms
            .mapping
            .iter()
            .all(|(scheme, algorithms)| {
                ALLOWED_SIG_SCHEMES.contains(scheme) && !algorithms.is_empty()
            });
    let weakened = if !suites_ok {
        Some("crypto provider cipher suites outside allowlist")
    } else if !kx_ok {
        Some("crypto provider key-exchange groups outside allowlist")
    } else if !sig_ok {
        Some("crypto provider signature schemes outside allowlist")
    } else if config.client_auth_cert_resolver.has_certs()
        || config.client_auth_cert_resolver.only_raw_public_keys()
    {
        // No client authentication: a resolver holding a
        // certificate would present a client identity to any
        // server that asks.
        Some("client authentication resolver holds certificates")
    } else if !config.check_selected_alpn {
        Some("ALPN selection check disabled")
    } else if !config.enable_sni {
        Some("SNI disabled")
    } else if config.enable_secret_extraction {
        Some("secret extraction enabled")
    } else if config.enable_early_data {
        Some("early data enabled")
    } else if !config.require_ems {
        Some("extended master secret not required")
    } else if !config.cert_decompressors.is_empty() || !config.cert_compressors.is_empty() {
        Some("certificate compression enabled")
    } else if !matches!(
        *config.cert_compression_cache,
        rustls::compress::CompressionCache::Disabled
    ) {
        Some("certificate compression cache enabled")
    } else if config.send_ticket_request.is_some() {
        Some("session ticket request enabled")
    } else if config
        .max_fragment_size
        .is_some_and(|n| !(1024..=16 * 1024).contains(&n))
    {
        Some("max fragment size out of bounds")
    } else {
        None
    };
    match weakened {
        Some(reason) => Err(Error::Invalid(format!(
            "client config weakens pinned policy: {reason}"
        ))),
        None => Ok(()),
    }
}

/// Verify what was actually negotiated, catching the policy
/// parts a caller-supplied config could weaken through fields
/// rustls does not expose (provider suite limits above all:
/// the raw upstream provider carries `u64::MAX` AES-GCM
/// limits). Runs before any application data is handed out;
/// on failure the stream is dropped unusable.
fn verify_negotiated(conn: &ClientConnection, offered_alpn: &[Vec<u8>]) -> Result<()> {
    use rustls::ProtocolVersion;
    if !matches!(
        conn.protocol_version(),
        Some(ProtocolVersion::TLSv1_3 | ProtocolVersion::TLSv1_2)
    ) {
        return Err(Error::Invalid(
            "negotiated protocol version is not TLS 1.2/1.3".into(),
        ));
    }
    // Resumption is refused outright: a resumed handshake
    // repopulates peer_certificates from the stored session
    // without re-verifying the chain, so the chain check below
    // cannot detect it — handshake_kind can. (Our own config
    // disables resumption; this catches caller configs whose
    // opaque resumption store is enabled.)
    if !matches!(
        conn.handshake_kind(),
        Some(rustls::HandshakeKind::Full | rustls::HandshakeKind::FullWithHelloRetryRequest)
    ) {
        return Err(Error::Invalid(
            "resumed handshake refused; resumption is disabled by policy".into(),
        ));
    }
    let suite = conn
        .negotiated_cipher_suite()
        .ok_or_else(|| Error::Invalid("no negotiated cipher suite".into()))?;
    if !ALLOWED_SUITES.contains(&suite.suite()) {
        return Err(Error::Invalid(
            "negotiated cipher suite is outside the allowlist".into(),
        ));
    }
    match conn.negotiated_key_exchange_group() {
        Some(group) if ALLOWED_KX_GROUPS.contains(&group.name()) => {}
        _ => {
            return Err(Error::Invalid(
                "negotiated key-exchange group is outside the allowlist".into(),
            ))
        }
    }
    let limit = match suite {
        SupportedCipherSuite::Tls13(inner) => inner.common.confidentiality_limit,
        SupportedCipherSuite::Tls12(inner) => inner.common.confidentiality_limit,
    };
    if limit != confidentiality_limit(suite.suite()) {
        return Err(Error::Invalid(
            "negotiated suite confidentiality limit is not the pinned value; \
             build the config with client_config()/provider()"
                .into(),
        ));
    }
    // A full handshake presents a peer chain; its absence means
    // resumption/PSK authentication this prototype never
    // enables, and an unbounded chain is not something webpki
    // verification should have let through unremarked.
    let peer = conn
        .peer_certificates()
        .ok_or_else(|| Error::Invalid("peer presented no certificate chain".into()))?;
    if peer.is_empty() || peer.len() > 16 || peer.iter().any(|c| c.len() > 64 * 1024) {
        return Err(Error::Invalid(
            "peer certificate chain size out of bounds".into(),
        ));
    }
    // If ALPN was offered, a selection is required: handing
    // out a stream with no negotiated protocol invites the
    // caller to speak the offered protocol to a server that
    // never agreed to it.
    match conn.alpn_protocol() {
        Some(selected) => {
            if !offered_alpn.iter().any(|p| p.as_slice() == selected) {
                return Err(Error::Invalid(
                    "server selected an ALPN protocol that was not offered".into(),
                ));
            }
        }
        None if !offered_alpn.is_empty() => {
            return Err(Error::Invalid("server selected no ALPN protocol".into()));
        }
        None => {}
    }
    Ok(())
}

/// Filter resolved addresses to dialable unicast destinations,
/// deduplicated in resolver order. Unspecified (`0.0.0.0`/`::`,
/// which several stacks route to localhost), multicast, and
/// broadcast answers are never legitimate TCP destinations for
/// a named host; duplicates would only re-dial the same
/// endpoint through the full handshake.
fn usable_addresses(addrs: Vec<std::net::SocketAddr>) -> Vec<std::net::SocketAddr> {
    let mut out: Vec<std::net::SocketAddr> = Vec::new();
    for addr in addrs {
        // Classify on the embedded IPv4 form too: the OS dials
        // ::ffff:224.0.0.1 as IPv4 multicast and
        // ::ffff:0.0.0.0 as unspecified, whatever the literal
        // IPv6 checks say. 0.0.0.0/8 ("this host") likewise
        // routes to localhost on Linux.
        let ip = addr.ip();
        let v4 = match ip {
            std::net::IpAddr::V4(v4) => Some(v4),
            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().or_else(|| {
                // IPv4-compatible ::a.b.c.d (not :: or ::1,
                // which `to_ipv4` would map to 0.0.0.0/0.0.0.1).
                let seg = v6.segments();
                if seg[..6] == [0; 6] && !(seg[6] == 0 && seg[7] <= 1) {
                    Some(std::net::Ipv4Addr::new(
                        (seg[6] >> 8) as u8,
                        seg[6] as u8,
                        (seg[7] >> 8) as u8,
                        seg[7] as u8,
                    ))
                } else {
                    None
                }
            }),
        };
        let non_unicast = ip.is_unspecified()
            || ip.is_multicast()
            || v4.is_some_and(|v4| {
                v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() || v4.octets()[0] == 0
            });
        // Dedupe on the normalized endpoint so 127.0.0.1 and
        // ::ffff:127.0.0.1 do not each get a full handshake.
        let normalized = match v4 {
            Some(v4) => std::net::SocketAddr::from((v4, addr.port())),
            None => addr,
        };
        if !non_unicast && !out.contains(&normalized) {
            out.push(normalized);
            if out.len() >= 16 {
                break;
            }
        }
    }
    out
}

/// Escape a string that may contain operator/peer-controlled
/// text (paths, error details) for safe inclusion in an error
/// message: control and bidi/format characters are escaped,
/// and the result is length-capped.
fn sanitize_for_error(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars().take(256) {
        if c.is_control() || is_format_char(c) {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    if text.chars().count() > 256 {
        out.push('…');
    }
    out
}

/// Unicode format/bidi characters that can spoof terminal or
/// log output without being `char::is_control`.
fn is_format_char(c: char) -> bool {
    // Default-ignorable / bidi / tag / variation-selector
    // ranges that can spoof terminal or log output without
    // being `char::is_control`.
    matches!(c,
        '\u{00ad}'
        | '\u{034f}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061c}'
        | '\u{06dd}'
        | '\u{070f}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08e2}'
        | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}'
        | '\u{180b}'..='\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2065}'
        | '\u{2066}'..='\u{206f}'
        | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}'
        | '\u{ffa0}'
        | '\u{fff0}'..='\u{ffff}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn pem_markers_count_every_block_type() {
        assert_eq!(pem_block_markers(b"no pem here"), 0);
        assert_eq!(
            pem_block_markers(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
            1
        );
        // Other labels and indented markers are still blocks.
        assert_eq!(
            pem_block_markers(
                b"  -----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
            ),
            1
        );
        // Stray END and unterminated BEGIN both surface.
        assert_eq!(pem_block_markers(b"-----END CERTIFICATE-----\n"), 1);
        assert_eq!(pem_block_markers(b"-----BEGIN CERTIFICATE-----\nAAAA\n"), 1);
        assert_eq!(
            pem_block_markers(
                b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----END CERTIFICATE-----\n"
            ),
            2
        );
    }

    #[test]
    fn usable_addresses_dedupes_and_drops_non_unicast() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        let input = vec![
            addr("0.0.0.0:443"),
            addr("127.0.0.1:443"),
            addr("127.0.0.1:443"),
            addr("224.0.0.1:443"),
            addr("255.255.255.255:443"),
            addr("[::]:443"),
            addr("[::1]:443"),
            addr("[ff02::1]:443"),
            addr("127.0.0.1:8443"),
            // IPv4-mapped/compatible evasions and 0.0.0.0/8.
            addr("[::ffff:224.0.0.1]:443"),
            addr("[::ffff:255.255.255.255]:443"),
            addr("[::ffff:0.0.0.0]:443"),
            addr("[::224.0.0.1]:443"),
            addr("0.0.0.1:443"),
            // Mapped duplicate of an endpoint already kept.
            addr("[::ffff:127.0.0.1]:443"),
        ];
        assert_eq!(
            usable_addresses(input),
            vec![
                addr("127.0.0.1:443"),
                addr("[::1]:443"),
                addr("127.0.0.1:8443")
            ]
        );
    }

    #[test]
    fn add_root_dedupes_by_anchor_identity() {
        let ca = include_bytes!("../tests/fixtures/ca.pem");
        let der = pem_blocks(ca, "CERTIFICATE").remove(0);
        let mut roots = RootCertStore::empty();
        let mut seen = HashSet::new();
        let mut total = 0usize;
        assert!(matches!(
            add_root(&mut roots, &mut seen, &mut total, der.clone()),
            RootAdd::Added
        ));
        // Same DER again, and (by construction of the comparison)
        // a reissued cert with the same subject/SPKI, collapse
        // to the one anchor already present.
        assert!(matches!(
            add_root(&mut roots, &mut seen, &mut total, der),
            RootAdd::Duplicate
        ));
        assert_eq!(roots.roots.len(), 1);
        assert!(matches!(
            add_root(&mut roots, &mut seen, &mut total, vec![0x30, 0x00]),
            RootAdd::Invalid
        ));
        assert_eq!(roots.roots.len(), 1);
    }

    #[test]
    fn sanitize_for_error_escapes_controls_and_bidi() {
        let dirty = "path\u{1b}[2J\nnext\u{202e}spoof\u{200b}\u{034f}\u{e0041}\u{fe0f}";
        let clean = sanitize_for_error(dirty);
        assert!(!clean.contains('\u{1b}'), "{clean}");
        assert!(!clean.contains('\n'), "{clean}");
        assert!(!clean.contains('\u{202e}'), "{clean}");
        assert!(!clean.contains('\u{200b}'), "{clean}");
        assert!(!clean.contains('\u{034f}'), "{clean}");
        assert!(!clean.contains('\u{e0041}'), "{clean}");
        assert!(!clean.contains('\u{fe0f}'), "{clean}");
        assert!(clean.starts_with("path"), "{clean}");
        let long = sanitize_for_error(&"x".repeat(1000));
        assert!(long.chars().count() <= 257, "{}", long.chars().count());
    }

    #[test]
    fn validate_versions_is_an_allowlist() {
        use rustls::version::{TLS12, TLS13};
        assert!(validate_versions(&[&TLS13]).is_ok());
        assert!(validate_versions(&[&TLS12]).is_ok());
        assert!(validate_versions(&[&TLS13, &TLS12]).is_ok());
        assert!(validate_versions(&[]).is_err());
        assert!(validate_versions(&[&TLS12, &TLS13]).is_err());
        assert!(validate_versions(&[&TLS13, &TLS13]).is_err());
    }

    #[test]
    fn validate_alpn_bounds() {
        assert!(validate_alpn(&[b"h2".as_slice(), b"http/1.1".as_slice()]).is_ok());
        assert!(validate_alpn(&[b"".as_slice()]).is_err());
        assert!(validate_alpn(&[b"h2".as_slice(), b"h2".as_slice()]).is_err());
        assert!(validate_alpn(&[b"h\x1b2".as_slice()]).is_err());
        let big: Vec<Vec<u8>> = (0..16).map(|i| vec![b'a' + i; 255]).collect();
        assert!(validate_alpn(&big).is_err(), "total size cap");
    }

    #[test]
    fn classify_spki_binds_declared_algorithm() {
        let leaf = include_bytes!("../tests/fixtures/ecdsa-leaf.pem");
        let der = pem_blocks(leaf, "CERTIFICATE").remove(0);
        let cert = foundation::tls::parse_certificate(&der).unwrap();
        assert_eq!(classify_spki(&cert), Some(SpkiKind::EcP256));
        // Flip the curve OID's last byte (…3.1.7 -> …3.1.8):
        // same length, same key bytes, unknown declared curve.
        let mut mutated = der.clone();
        let needle: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        let pos = mutated
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("curve oid present");
        mutated[pos + needle.len() - 1] = 0x08;
        let cert = foundation::tls::parse_certificate(&mutated).unwrap();
        assert_eq!(classify_spki(&cert), None);
        let rsa = include_bytes!("../tests/fixtures/rsa-leaf.pem");
        let der = pem_blocks(rsa, "CERTIFICATE").remove(0);
        let cert = foundation::tls::parse_certificate(&der).unwrap();
        assert_eq!(classify_spki(&cert), Some(SpkiKind::Rsa));
    }

    #[test]
    fn pem_shape_strict_rejects_junk_and_headers() {
        assert!(pem_shape_strict(
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        ));
        assert!(pem_shape_strict(
            b"\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n\n"
        ));
        assert!(!pem_shape_strict(
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\njunk\n"
        ));
        assert!(!pem_shape_strict(
            b"-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END PRIVATE KEY-----\n"
        ));
        assert!(!pem_shape_strict(
            b"comment\n-----BEGIN X-----\nAAAA\n-----END X-----\n"
        ));
        assert!(!pem_shape_strict(b"-----BEGIN X-----\nAAAA\n"));
    }

    #[test]
    fn wipe_zeroes_buffer() {
        let mut secret = vec![0xabu8; 64];
        wipe(&mut secret);
        assert!(secret.iter().all(|b| *b == 0));
    }
}
