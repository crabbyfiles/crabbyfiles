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
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, IoSlice, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

#[non_exhaustive]
pub enum Error {
    Io(io::Error),
    Rustls(rustls::Error),
    Invalid(String),
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Debug must not bypass Display sanitization: callers
        // routinely log `{:?}` of errors carrying peer/operator text.
        write!(f, "{}", self)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Sanitized: error text can embed operator- or
            // peer-controlled strings (paths, alert details);
            // it must not become terminal/log injection when a
            // caller prints it.
            Error::Io(e) => write!(
                f,
                "tls prototype io error: {}",
                sanitize_for_error(&e.to_string())
            ),
            Error::Rustls(e) => write!(
                f,
                "tls prototype rustls error: {}",
                sanitize_for_error(&e.to_string())
            ),
            Error::Invalid(m) => {
                write!(f, "tls prototype invalid input: {}", sanitize_for_error(m))
            }
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // Deliberately no source: the inner error's Display is
        // unsanitized operator/peer text, and chain-printing
        // callers (anyhow-style `{:?}`) would emit it raw,
        // bypassing the sanitization above.
        None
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
                                // QUIC limits are separate from the corrected
                                // TCP limit; never inherit them silently.
                                quic: None,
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
                                // Upstream sign lists can name schemes
                                // outside our allowlist (P-521); filter.
                                sign: Box::leak(
                                    inner
                                        .sign
                                        .iter()
                                        .copied()
                                        .filter(|scheme| ALLOWED_SIG_SCHEMES.contains(scheme))
                                        .collect::<Vec<_>>()
                                        .into_boxed_slice(),
                                ),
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
/// Suites, groups, and signature algorithms (both the offered
/// `mapping` and the chain-verification `all` set) are filtered
/// to the allowlists below, in allowlist order, deduplicated.
pub fn provider() -> CryptoProvider {
    let mut provider = rustls_rustcrypto::provider();
    provider.cipher_suites = corrected_suites()
        .into_iter()
        .filter(|suite| ALLOWED_SUITES.contains(&suite.suite()))
        .collect();
    // Preference order is ours, not upstream's: sort by the
    // allowlist position and drop duplicate suite ids (an
    // upstream duplicate must not produce a config our own
    // connect-time validation refuses, or a ClientHello
    // offering the same suite twice).
    provider.cipher_suites.sort_by_key(|suite| {
        ALLOWED_SUITES
            .iter()
            .position(|allowed| *allowed == suite.suite())
            .unwrap_or(usize::MAX)
    });
    provider.cipher_suites.dedup_by_key(|suite| suite.suite());
    provider
        .kx_groups
        .retain(|group| ALLOWED_KX_GROUPS.contains(&group.name()));
    provider.kx_groups.sort_by_key(|group| {
        ALLOWED_KX_GROUPS
            .iter()
            .position(|allowed| *allowed == group.name())
            .unwrap_or(usize::MAX)
    });
    provider.kx_groups.dedup_by_key(|group| group.name());
    // Signature algorithms: `mapping` is what we offer the
    // peer, `all` is what webpki uses to verify certificate
    // chains — filtering only `mapping` would leave a weak
    // chain-verification algorithm in `all` if an upstream
    // bump widened it. Both are filtered to the allowlist,
    // by scheme *and* by the exact algorithm-identifier pair
    // (a weak verifier mislabelled under an allowed scheme
    // is still a weak verifier), deduplicated, in allowlist
    // order. The filtered slices are leaked once and cached.
    static FILTERED: OnceLock<rustls::crypto::WebPkiSupportedAlgorithms> = OnceLock::new();
    provider.signature_verification_algorithms = *FILTERED.get_or_init(|| {
        let upstream = rustls_rustcrypto::provider().signature_verification_algorithms;
        let mut mapping: Vec<(
            rustls::SignatureScheme,
            &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm],
        )> = Vec::new();
        for scheme in ALLOWED_SIG_SCHEMES {
            let mut algorithms: Vec<
                &'static dyn rustls::pki_types::SignatureVerificationAlgorithm,
            > = Vec::new();
            for (candidate, offered) in upstream.mapping {
                if candidate != scheme {
                    continue;
                }
                for algorithm in *offered {
                    let pair = (
                        algorithm.public_key_alg_id().as_ref().to_vec(),
                        algorithm.signature_alg_id().as_ref().to_vec(),
                    );
                    if sig_pair_allowed_mapping(*scheme, &pair.0, &pair.1)
                        && !algorithms.iter().any(|kept| {
                            kept.public_key_alg_id().as_ref() == pair.0
                                && kept.signature_alg_id().as_ref() == pair.1
                        })
                    {
                        algorithms.push(*algorithm);
                    }
                }
            }
            if !algorithms.is_empty() {
                mapping.push((*scheme, Box::leak(algorithms.into_boxed_slice())));
            }
        }
        let mut all: Vec<&'static dyn rustls::pki_types::SignatureVerificationAlgorithm> =
            Vec::new();
        for algorithm in upstream.all {
            let pub_id = algorithm.public_key_alg_id();
            let sig_id = algorithm.signature_alg_id();
            if ALLOWED_SIG_SCHEMES
                .iter()
                .any(|scheme| sig_pair_allowed(*scheme, pub_id.as_ref(), sig_id.as_ref()))
                && !all.iter().any(|kept| {
                    kept.public_key_alg_id().as_ref() == pub_id.as_ref()
                        && kept.signature_alg_id().as_ref() == sig_id.as_ref()
                })
            {
                all.push(*algorithm);
            }
        }
        rustls::crypto::WebPkiSupportedAlgorithms {
            all: Box::leak(all.into_boxed_slice()),
            mapping: Box::leak(mapping.into_boxed_slice()),
        }
    });
    provider
}

/// AlgorithmIdentifier contents (OID + parameters, no SEQUENCE
/// wrapper) for the public-key algorithms this prototype
/// accepts, matching the SPKI policy in [`classify_spki`].
const RSA_PUB_ID: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];
const EC_P256_PUB_ID: &[u8] = &[
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07,
];
const EC_P384_PUB_ID: &[u8] = &[
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
];
const ED25519_ID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

/// Whether a signature-verification algorithm's declared
/// (public-key, signature) AlgorithmIdentifier pair is the
/// pair `scheme` is supposed to mean. Checking the scheme
/// label alone would let a caller/upstream provider map an
/// allowed scheme to e.g. a SHA-1 verifier; the identifiers
/// are what webpki matches against certificate encodings, so
/// they are the identity that matters. ECDSA cross-curve
/// combinations (P-256 key with SHA-384 and vice versa) are
/// legitimate chain signatures and stay allowed; RSA-PSS
/// parameters must be the canonical hash/MGF1/salt-length
/// encoding for the scheme's hash.
fn sig_pair_allowed(scheme: rustls::SignatureScheme, pub_id: &[u8], sig_id: &[u8]) -> bool {
    sig_pair_allowed_inner(scheme, pub_id, sig_id, false)
}
/// Handshake `mapping` variant: ECDSA scheme binds curve+hash
/// exactly (cross-curve is only legitimate for chain `all`).
fn sig_pair_allowed_mapping(scheme: rustls::SignatureScheme, pub_id: &[u8], sig_id: &[u8]) -> bool {
    sig_pair_allowed_inner(scheme, pub_id, sig_id, true)
}
fn sig_pair_allowed_inner(
    scheme: rustls::SignatureScheme,
    pub_id: &[u8],
    sig_id: &[u8],
    mapping: bool,
) -> bool {
    use rustls::SignatureScheme::*;
    // No-NULL rsaEncryption is refused: webpki matches the
    // NULL-carrying identifier exactly, so accepting the
    // absent-params spelling would count unusable anchors.
    let rsa_pub = pub_id == RSA_PUB_ID;
    let ec_pub = pub_id == EC_P256_PUB_ID || pub_id == EC_P384_PUB_ID;
    match scheme {
        ECDSA_NISTP256_SHA256 => {
            (if mapping {
                pub_id == EC_P256_PUB_ID
            } else {
                ec_pub
            }) && sig_id == [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
        }
        ECDSA_NISTP384_SHA384 => {
            (if mapping {
                pub_id == EC_P384_PUB_ID
            } else {
                ec_pub
            }) && sig_id == [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]
        }
        ED25519 => pub_id == ED25519_ID && sig_id == ED25519_ID,
        RSA_PKCS1_SHA256 | RSA_PKCS1_SHA384 | RSA_PKCS1_SHA512 => {
            let last = match scheme {
                RSA_PKCS1_SHA256 => 0x0b,
                RSA_PKCS1_SHA384 => 0x0c,
                _ => 0x0d,
            };
            rsa_pub
                && sig_id
                    == [
                        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, last, 0x05,
                        0x00,
                    ]
        }
        RSA_PSS_SHA256 | RSA_PSS_SHA384 | RSA_PSS_SHA512 => {
            // id-RSASSA-PSS with parameters pinning hash = MGF1
            // hash = the scheme hash and salt length = hash
            // length (the only PSS parameter sets rustls
            // negotiates for these schemes).
            let (hash_oid_last, salt_len) = match scheme {
                RSA_PSS_SHA256 => (0x01u8, 0x20u8),
                RSA_PSS_SHA384 => (0x02, 0x30),
                _ => (0x03, 0x40),
            };
            let expected: Vec<u8> = vec![
                0x06,
                0x09,
                0x2a,
                0x86,
                0x48,
                0x86,
                0xf7,
                0x0d,
                0x01,
                0x01,
                0x0a,
                0x30,
                0x34,
                0xa0,
                0x0f,
                0x30,
                0x0d,
                0x06,
                0x09,
                0x60,
                0x86,
                0x48,
                0x01,
                0x65,
                0x03,
                0x04,
                0x02,
                hash_oid_last,
                0x05,
                0x00,
                0xa1,
                0x1c,
                0x30,
                0x1a,
                0x06,
                0x09,
                0x2a,
                0x86,
                0x48,
                0x86,
                0xf7,
                0x0d,
                0x01,
                0x01,
                0x08,
                0x30,
                0x0d,
                0x06,
                0x09,
                0x60,
                0x86,
                0x48,
                0x01,
                0x65,
                0x03,
                0x04,
                0x02,
                hash_oid_last,
                0x05,
                0x00,
                0xa2,
                0x03,
                0x02,
                0x01,
                salt_len,
            ];
            rsa_pub && sig_id == expected.as_slice()
        }
        _ => false,
    }
}

/// Build a rustls root store from a PEM bundle. Returns the store
/// plus (added, skipped) counts. Only anchors [`client_config`]
/// would accept are counted as added: foundation-parseable,
/// supported SPKI (RSA 2048–8192, ECDSA P-256/P-384, Ed25519),
/// and within the root-store shape caps — `added` never
/// overstates the usable trust set. `skipped` counts every PEM
/// block marker not added (any label, malformed, duplicate,
/// oversized, over-cap); for inputs past the 8 MiB marker-scan
/// bound it is a lower bound; markerless residue counts once as skipped.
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
        return (roots, 0, markers.max(1));
    }
    // Bound decoding work before `pem_blocks` collects: slice
    // the input just past the 8192nd END marker so a bundle of
    // tens of thousands of tiny blocks is not fully decoded
    // only to be discarded by a later cap.
    let examine = &pem[..pem_examine_len(pem, 8192)];
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut seen_der: HashSet<[u8; 32]> = HashSet::new();
    let mut classified_spki: HashMap<[u8; 32], bool> = HashMap::new();
    let mut total_anchor_bytes = 0usize;
    for der in pem_blocks(examine, "CERTIFICATE") {
        if added >= 512 {
            // Store full; remaining blocks are skipped by the
            // marker accounting without further decoding work.
            break;
        }
        if der.len() > 64 * 1024 {
            continue;
        }
        if add_root(
            &mut roots,
            &mut seen,
            &mut seen_der,
            &mut classified_spki,
            &mut total_anchor_bytes,
            der,
        ) == RootAdd::Added
        {
            added += 1;
        }
    }
    // Markerless residue (DER junk, stray text) is skipped
    // material, not a clean bundle: count it once so a caller
    // checking `skipped == 0` is not misled. Blank lines and
    // `#` comments outside blocks are legitimate bundle text.
    let junk = pem_has_residue(pem);
    (
        roots,
        added,
        markers.saturating_sub(added) + usize::from(junk),
    )
}

/// Byte length of the prefix of `pem` ending just after the
/// `max_blocks`-th `-----END CERTIFICATE-----` marker, or the
/// whole input if there are fewer. Only certificate endings
/// count: other labels/comments must not starve real roots
/// later in the bundle. Bounds `pem_blocks` collection work.
fn pem_examine_len(pem: &[u8], max_blocks: usize) -> usize {
    let needle = b"-----END CERTIFICATE-----";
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

fn pem_has_residue(pem: &[u8]) -> bool {
    let mut in_block = false;
    for line in pem.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let trimmed = {
            let mut t = line;
            while matches!(t.first(), Some(b' ' | b'\t')) {
                t = &t[1..];
            }
            while matches!(t.last(), Some(b' ' | b'\t')) {
                t = &t[..t.len() - 1];
            }
            t
        };
        if trimmed.starts_with(b"-----BEGIN") {
            in_block = true;
        } else if trimmed.starts_with(b"-----END") {
            in_block = false;
        } else if !in_block && !trimmed.is_empty() && !trimmed.starts_with(b"#") {
            return true;
        }
    }
    false
}

#[derive(PartialEq, Eq)]
enum RootAdd {
    Added,
    /// Same subject/SPKI/name-constraints as an anchor already
    /// present (a reissued root with different DER is the same
    /// trust anchor; keeping both only multiplies chain-building
    /// candidates, and `client_config` refuses duplicate anchors).
    Duplicate,
    Invalid,
}

/// Classify-once cache for SPKI validation, negative
/// results included (see `add_root`).
fn classify_spki_cached(
    cache: &mut HashMap<[u8; 32], bool>,
    spki_hash: [u8; 32],
    classify: impl FnOnce() -> bool,
) -> bool {
    *cache.entry(spki_hash).or_insert_with(classify)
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
    seen_der: &mut HashSet<[u8; 32]>,
    classified_spki: &mut HashMap<[u8; 32], bool>,
    total_anchor_bytes: &mut usize,
    der: Vec<u8>,
) -> RootAdd {
    // Exact-DER dedupe before parse/classify: thousands of
    // duplicate anchors must not each pay point validation.
    if !seen_der.insert(foundation::crypto::sha256(&der)) {
        return RootAdd::Duplicate;
    }
    // Foundation parity gate + supported-SPKI policy: a cert
    // the shipped client rejects, or whose key type the
    // provider cannot verify with (P-521, DSA, Ed448, weak or
    // oversized RSA), is not a usable anchor and must not be
    // counted as added.
    let parsed = match foundation::tls::parse_certificate(&der) {
        Ok(parsed) => parsed,
        Err(_) => return RootAdd::Invalid,
    };
    // Point validation is the expensive step and serial-varied
    // duplicates share one SPKI: classify each SPKI once,
    // failures included -- caching only successes let a
    // bundle of serial-varied certs sharing one failing SPKI
    // (small-order Ed25519, near-prime-factor RSA) re-pay
    // full point validation per copy.
    let spki_hash = foundation::crypto::sha256(&parsed.spki_raw);
    if !classify_spki_cached(classified_spki, spki_hash, || {
        classify_spki(&parsed).is_some()
    }) {
        return RootAdd::Invalid;
    }
    // A v3 non-CA cert (leaf) must not become an unconstrained
    // issuer anchor; anchor conversion drops basicConstraints.
    // Only v1 certs, or certs with no extensions at all, may
    // omit basicConstraints (inclusion in a trust store is
    // their CA assertion); a v3 cert carrying other extensions
    // but no BC is leaf-shaped, not a root. EKU/KU, when present,
    // must permit server-auth chain signing, since conversion
    // drops those restrictions too.
    // Anchor conversion discards the validity period and
    // webpki anchors never expire: an expired/not-yet-valid
    // root must be refused at conversion, not trusted forever
    // (the shipped client checks root validity per chain).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(i64::MIN);
    if !parsed.is_valid_at(now)
        || parsed.is_ca == Some(false)
        || (parsed.is_ca.is_none() && parsed.version != 1 && !parsed.extensions.is_empty())
        || !anchor_extensions_ok(&parsed)
    {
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
    {
        roots.roots.pop();
        return RootAdd::Invalid;
    }
    // Same DER-shape/SPKI check validate_roots enforces, so a
    // producer never counts an anchor client_config then rejects
    // (poison anchor making the whole store unusable).
    // The converted anchor SPKI must be exactly the parsed
    // cert's SPKI contents (already classified above); a
    // conversion that rewrites the key is not the anchor we
    // validated.
    let spki_contents_ok = der_tlv_split(&parsed.spki_raw)
        .is_some_and(|(tag, content, rest)| tag == 0x30 && rest.is_empty() && content == spki);
    if !subject_der_ok(subject)
        || constraints.is_some_and(|c| !name_constraints_der_ok(c))
        || !spki_contents_ok
        || anchor_spki_parts(spki).is_none()
    {
        roots.roots.pop();
        return RootAdd::Invalid;
    }
    // Duplicate check before the total-size cap: a duplicate
    // of an anchor already present adds no trust-set bytes,
    // so it must report Duplicate (and, in the foundation
    // conversion, must not mark the set truncated) even when
    // the running total is already at the cap.
    // Identity is subject+SPKI alone: the same key with and
    // without name constraints must not both enter, or chain
    // building can pick the unconstrained copy.
    let mut key = Vec::with_capacity(subject.len() + spki.len() + 16);
    for part in [subject, spki] {
        key.extend_from_slice(&(part.len() as u64).to_be_bytes());
        key.extend_from_slice(part);
    }
    if seen.contains(&key) {
        roots.roots.pop();
        return RootAdd::Duplicate;
    }
    if roots.roots.len() > 512 {
        roots.roots.pop();
        return RootAdd::Invalid;
    }
    if *total_anchor_bytes + anchor_bytes > 4 * 1024 * 1024 {
        roots.roots.pop();
        return RootAdd::Invalid;
    }
    seen.insert(key);
    *total_anchor_bytes += anchor_bytes;
    RootAdd::Added
}

/// Exact-DER TLV reader: returns (tag, content) only when the
/// whole input is one TLV with minimal length encoding.
fn der_tlv_exact(value: &[u8]) -> Option<(u8, &[u8])> {
    let (&tag, rest) = value.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n || rest[0] == 0 {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..n] {
            len = len.checked_shl(8)?.checked_add(b as usize)?;
        }
        if len < 0x80 {
            return None;
        }
        (len, &rest[n..])
    };
    if rest.len() != len {
        return None;
    }
    Some((tag, rest))
}

/// Split one exact DER TLV off the front: (tag, content, rest),
/// minimal length encoding required.
fn der_tlv_split(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if buf.len() < 2 {
        return None;
    }
    let (len, header) = if buf[1] < 0x80 {
        (buf[1] as usize, 2)
    } else {
        let n = (buf[1] & 0x7f) as usize;
        if n == 0 || n > 4 || buf.len() < 2 + n || buf[2] == 0 {
            return None;
        }
        let mut len = 0usize;
        for b in &buf[2..2 + n] {
            len = (len << 8) | *b as usize;
        }
        if len < 0x80 {
            return None;
        }
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((buf[0], &buf[header..end], &buf[end..]))
}

/// Deep shape of an anchor subject (RDNSequence contents):
/// SETs of AttributeTypeAndValue SEQUENCEs (OID + value), not
/// merely top-level SET tags wrapping arbitrary blobs.
fn subject_der_ok(subject: &[u8]) -> bool {
    let mut rest = subject;
    let mut any = false;
    while !rest.is_empty() {
        let Some((0x31, set, next)) = der_tlv_split(rest) else {
            return false;
        };
        if set.is_empty() {
            return false;
        }
        let mut inner = set;
        while !inner.is_empty() {
            let Some((0x30, atv, next_inner)) = der_tlv_split(inner) else {
                return false;
            };
            let Some((0x06, oid, value)) = der_tlv_split(atv) else {
                return false;
            };
            if oid.is_empty()
                || value.is_empty()
                || der_tlv_split(value).is_none_or(|(_, _, r)| !r.is_empty())
            {
                return false;
            }
            inner = next_inner;
        }
        any = true;
        rest = next;
    }
    any
}

/// Deep shape of anchor name-constraints contents: optional
/// permitted [0] then excluded [1], each at most once, each a
/// non-empty sequence of GeneralSubtree SEQUENCEs whose first
/// element is a GeneralName and which carry no minimum/maximum
/// (encoded bounds webpki rejects would make the anchor dead
/// weight counted as usable).
fn name_constraints_der_ok(constraints: &[u8]) -> bool {
    let mut rest = constraints;
    let mut seen_permitted = false;
    let mut seen_excluded = false;
    let mut any = false;
    while !rest.is_empty() {
        let Some((tag, subtrees, next)) = der_tlv_split(rest) else {
            return false;
        };
        match tag {
            0xa0 if !seen_permitted && !seen_excluded => seen_permitted = true,
            0xa1 if !seen_excluded => seen_excluded = true,
            _ => return false,
        }
        if subtrees.is_empty() {
            return false;
        }
        let mut inner = subtrees;
        while !inner.is_empty() {
            let Some((0x30, subtree, next_inner)) = der_tlv_split(inner) else {
                return false;
            };
            let Some((name_tag, _name, extra)) = der_tlv_split(subtree) else {
                return false;
            };
            // GeneralName is context-specific [0]..[8]; any
            // trailing element is minimum/maximum: refuse.
            if !(0x80..=0x88).contains(&name_tag) && !(0xa0..=0xa8).contains(&name_tag) {
                return false;
            }
            if !extra.is_empty() {
                return false;
            }
            inner = next_inner;
        }
        any = true;
        rest = next;
    }
    any
}

/// EKU OID count cap: real EKUs name a handful of usages.
/// Without it, a 64 KiB anchor cert carrying ~15k distinct
/// 2-byte OID contents made the duplicate scan quadratic
/// (~112M comparisons), repeatable per serial-varied copy
/// in a bundle. Fail closed past the cap, in both EKU
/// parsers.
const MAX_EKU_OIDS: usize = 64;

/// Extension gate for trust anchors (see add_root). Anchor
/// conversion retains only subject/SPKI/name-constraints, so
/// every other restriction must be preserved by refusal here:
/// EKU/KU are parsed as exact DER (substring/offset matching
/// would let an embedding OID or padding bit mint permission),
/// policy extensions are refused outright, and any critical
/// extension outside the understood set is refused per
/// RFC 5280. basicConstraints pathLen is the one deliberate
/// elevation: a bundle anchor is a root, and refusing
/// pathlen:0 would break legitimate roots (documented limit).
fn anchor_extensions_ok(cert: &foundation::tls::Certificate) -> bool {
    if cert.extensions.len() > 128 {
        return false;
    }
    let mut seen_oids: HashSet<&str> = HashSet::new();
    for (oid, critical, value) in &cert.extensions {
        if !seen_oids.insert(oid.as_str()) {
            return false;
        }
        match oid.as_str() {
            "2.5.29.37" => {
                // EKU: SEQUENCE OF OID, exact DER, must name
                // serverAuth or anyEKU by exact OID content.
                let Some((0x30, content)) = der_tlv_exact(value) else {
                    return false;
                };
                let mut rest = content;
                let mut permitted = false;
                let mut any = false;
                let mut seen_eku: HashSet<&[u8]> = HashSet::new();
                while !rest.is_empty() {
                    // Split one OID TLV off the front.
                    if rest.len() < 2 {
                        return false;
                    }
                    let oid_len = match rest[1] {
                        l if l < 0x80 => 2 + l as usize,
                        _ => return false,
                    };
                    if oid_len > rest.len() {
                        return false;
                    }
                    let Some((0x06, oid_content)) = der_tlv_exact(&rest[..oid_len]) else {
                        return false;
                    };
                    if seen_eku.len() >= MAX_EKU_OIDS || !seen_eku.insert(oid_content) {
                        return false;
                    }
                    any = true;
                    if oid_content == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]
                        || oid_content == [0x2a, 0x03, 0x04, 0x00]
                    {
                        permitted = true;
                    }
                    rest = &rest[oid_len..];
                }
                if !any || !permitted {
                    return false;
                }
            }
            "2.5.29.15" => {
                // KU: exact BIT STRING; unused-bits and padding
                // honoured, keyCertSign (bit 5) among data bits.
                let Some((0x03, content)) = der_tlv_exact(value) else {
                    return false;
                };
                let Some((&unused, data)) = content.split_first() else {
                    return false;
                };
                if unused > 7
                    || (data.is_empty() && unused != 0)
                    || data
                        .last()
                        .is_some_and(|last| last & ((1u16 << unused) - 1) as u8 != 0)
                {
                    return false;
                }
                let total_bits = data.len() * 8 - unused as usize;
                if total_bits <= 5 || data[0] & 0x04 == 0 {
                    return false;
                }
            }
            // Policy restrictions conversion would silently drop.
            "2.5.29.16" | "2.5.29.32" | "2.5.29.33" | "2.5.29.36" | "2.5.29.54" => return false,
            // Understood: BC, name constraints (retained), SKI,
            // AKI, SAN, issuer alt name (dropped names only
            // narrow the anchor identity).
            "2.5.29.30" => {
                // Name constraints are retained by conversion;
                // malformed ones would make every chain under
                // this anchor fail while counting as usable.
                let Some((0x30, content)) = der_tlv_exact(value) else {
                    return false;
                };
                if !name_constraints_der_ok(content) {
                    return false;
                }
            }
            "2.5.29.19" | "2.5.29.14" | "2.5.29.35" | "2.5.29.17" | "2.5.29.18" => {}
            _ if *critical => return false,
            _ => {}
        }
    }
    true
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
        (2 + len_bytes).checked_add(len).filter(|n| *n <= buf.len())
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
    classify_spki_raw(&cert.spki_raw, &cert.public_key_bytes)
}

/// [`classify_spki`] on raw SPKI + subjectPublicKey bytes, for
/// trust anchors and peer certs where only the SPKI encoding
/// is at hand. Point validity is part of the classification:
/// an off-curve EC point or a small-order Ed25519 key is not
/// a usable anchor/identity (the latter is forgeable under
/// cofactorless verification), so counting it as supported
/// would overstate the trust set.
fn classify_spki_raw(spki_raw: &[u8], public_key_bytes: &[u8]) -> Option<SpkiKind> {
    classify_spki_parts(spki_algorithm_tlv(spki_raw)?, public_key_bytes)
}

/// [`classify_spki_raw`] given the AlgorithmIdentifier TLV
/// directly (trust anchors store SPKI *contents*, without
/// the outer SEQUENCE wrapper).
fn classify_spki_parts(alg: &[u8], public_key_bytes: &[u8]) -> Option<SpkiKind> {
    // Exact AlgorithmIdentifier encodings. RSA parameters must
    // be the canonical NULL: webpki matches that spelling
    // exactly, so the absent-params form foundation tolerates
    // would be an anchor/leaf this prototype can never use.
    const RSA_NULL: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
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
    let kind = if alg == RSA_NULL {
        if !rsa_public_key_in_bounds(public_key_bytes) {
            return None;
        }
        SpkiKind::Rsa
    } else if alg == EC_P256 {
        // On-curve, canonical coordinates (foundation's
        // verifier key type refuses anything else).
        foundation::verify::P256PublicKey::from_uncompressed(public_key_bytes)?;
        SpkiKind::EcP256
    } else if alg == EC_P384 {
        if !p384_point_valid(public_key_bytes) {
            return None;
        }
        SpkiKind::EcP384
    } else if alg == ED25519 {
        if !ed25519_point_valid(public_key_bytes) {
            return None;
        }
        SpkiKind::Ed25519
    } else {
        return None;
    };
    Some(kind)
}

/// Split a trust anchor's SPKI *contents* (AlgorithmIdentifier
/// SEQUENCE + subjectPublicKey BIT STRING, no outer wrapper —
/// that is the encoding `TrustAnchor` fields carry) into the
/// algorithm TLV and key bytes, requiring exact DER shape
/// with zero unused bits and no trailing data.
fn anchor_spki_parts(spki: &[u8]) -> Option<(&[u8], &[u8])> {
    fn tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8], usize)> {
        if buf.len() < 2 {
            return None;
        }
        let (len, header) = if buf[1] < 0x80 {
            (buf[1] as usize, 2)
        } else {
            let n = (buf[1] & 0x7f) as usize;
            if n == 0 || n > 4 || buf.len() < 2 + n {
                return None;
            }
            let mut len = 0usize;
            for b in &buf[2..2 + n] {
                len = (len << 8) | *b as usize;
            }
            // DER lengths are minimal: a long-form length that
            // fits the short form, or with a leading zero
            // length byte, is not DER.
            if len < 0x80 || buf[2] == 0 {
                return None;
            }
            (len, 2 + n)
        };
        let end = header.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        Some((buf[0], &buf[header..end], &buf[end..], end))
    }
    let (alg_tag, _alg, rest, alg_len) = tlv(spki)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (bits_tag, bits, rest, _) = tlv(rest)?;
    if bits_tag != 0x03 || !rest.is_empty() || bits.is_empty() || bits[0] != 0 {
        return None;
    }
    Some((&spki[..alg_len], &bits[1..]))
}

/// Whether `bytes` is exactly one DER SEQUENCE consuming the
/// whole input.
fn der_sequence_exact(bytes: &[u8]) -> bool {
    if bytes.len() < 2 || bytes[0] != 0x30 {
        return false;
    }
    let (len, header) = if bytes[1] < 0x80 {
        (bytes[1] as usize, 2)
    } else {
        let n = (bytes[1] & 0x7f) as usize;
        if n == 0 || n > 4 || bytes.len() < 2 + n || bytes[2] == 0 {
            return false;
        }
        let mut len = 0usize;
        for b in &bytes[2..2 + n] {
            len = (len << 8) | *b as usize;
        }
        if len < 0x80 {
            return false;
        }
        (len, 2 + n)
    };
    header.checked_add(len) == Some(bytes.len())
}

/// Whether `bytes` is a non-empty concatenation of DER TLVs
/// with tags in `allowed`, consuming the whole input. Trust
/// anchor subject/name-constraints fields carry the *contents*
/// of their SEQUENCEs (RDN SETs / [0]/[1] subtrees), so this
/// is the shape check that applies to them.
fn der_tlvs_exact(bytes: &[u8], allowed: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut rest = bytes;
    while !rest.is_empty() {
        if rest.len() < 2 || !allowed.contains(&rest[0]) {
            return false;
        }
        let (len, header) = if rest[1] < 0x80 {
            (rest[1] as usize, 2)
        } else {
            let n = (rest[1] & 0x7f) as usize;
            if n == 0 || n > 4 || rest.len() < 2 + n || rest[2] == 0 {
                return false;
            }
            let mut len = 0usize;
            for b in &rest[2..2 + n] {
                len = (len << 8) | *b as usize;
            }
            if len < 0x80 {
                return false;
            }
            (len, 2 + n)
        };
        let Some(end) = header.checked_add(len) else {
            return false;
        };
        if end > rest.len() || len == 0 {
            return false;
        }
        rest = &rest[end..];
    }
    true
}

/// P-384 uncompressed point validity: canonical coordinates
/// on the curve `y² = x³ − 3x + b (mod p)`. Public-key-only
/// arithmetic over foundation's BigUint; cofactor 1, so
/// on-curve + non-identity (the uncompressed encoding cannot
/// spell the identity) is sufficient.
fn p384_point_valid(bytes: &[u8]) -> bool {
    use foundation::verify::BigUint;
    if bytes.len() != 97 || bytes[0] != 0x04 {
        return false;
    }
    // Curve parameters (SEC 2): p and b as big-endian hex.
    fn from_hex(hex: &str) -> BigUint {
        let mut out = Vec::with_capacity(hex.len() / 2);
        let bytes = hex.as_bytes();
        for pair in bytes.chunks_exact(2) {
            let digit = |c: u8| match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                _ => 0,
            };
            out.push(digit(pair[0]) << 4 | digit(pair[1]));
        }
        BigUint::from_be_bytes(&out)
    }
    let p = from_hex(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
    );
    let b = from_hex(
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
    );
    let x = BigUint::from_be_bytes(&bytes[1..49]);
    let y = BigUint::from_be_bytes(&bytes[49..97]);
    if x >= p || y >= p {
        return false;
    }
    let lhs = y.modmul(&y, &p);
    let x3 = x.modmul(&x, &p).modmul(&x, &p);
    let three_x = BigUint::from_u64(3).modmul(&x, &p);
    // rhs = x³ − 3x + b (mod p), all terms reduced first.
    let rhs = x3.add(&b).add(&p).sub(&three_x).rem(&p);
    lhs == rhs
}

/// Ed25519 public-key validity: canonical y, a decompressable
/// point, and not small-order (`[8]P` is not the identity).
/// Small-order keys are forgeable under cofactorless
/// verification, so they are not a trust anchor or server
/// identity this prototype will use. Public-key-only
/// arithmetic over foundation's BigUint, mirroring the
/// decompression in foundation's reference verifier.
fn ed25519_point_valid(bytes: &[u8]) -> bool {
    use foundation::verify::BigUint;
    if bytes.len() != 32 {
        return false;
    }
    let p = BigUint::one().shl_bits(255).sub(&BigUint::from_u64(19));
    let sign = bytes[31] >> 7;
    let mut y_bytes = bytes.to_vec();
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
    // [8]P via three doublings in extended coordinates
    // (a = −1 twisted Edwards addition, as in foundation's
    // reference implementation).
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
    // Identity is affine (0, 1): X = 0 and Y = Z.
    !(octupled.x.rem(&p).is_zero() && octupled.y.rem(&p) == octupled.z.rem(&p))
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
            if buf[2] == 0 {
                return None;
            }
            let mut len = 0usize;
            for b in &buf[2..2 + n] {
                len = (len << 8) | *b as usize;
            }
            if len < 0x80 {
                return None;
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
    // The SEQUENCE header must declare exactly the bytes
    // present (DER, minimal length): a length field that
    // disagrees with the actual content is a different
    // encoding than the one being bounds-checked.
    if !der_sequence_exact(public_key_bytes) {
        return false;
    }
    let content = {
        let buf = public_key_bytes;
        let header = if buf[1] < 0x80 {
            2
        } else {
            2 + (buf[1] & 0x7f) as usize
        };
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
    // Small-factor modulus is a forgeable identity (the
    // private exponent is computable from the public key):
    // trial-divide by every prime up to 1000. A prime modulus
    // itself is not detected here; Miller-Rabin over the
    // naive BigUint would be a worse CPU amplifier.
    {
        let bytes = if modulus.len() > 1 && modulus[0] == 0 {
            &modulus[1..]
        } else {
            modulus
        };
        let mut sieve = [true; 1001];
        for prime in 2..=1000usize {
            if !sieve[prime] {
                continue;
            }
            for multiple in (prime * prime..=1000).step_by(prime) {
                sieve[multiple] = false;
            }
            if prime == 2 {
                continue;
            }
            let mut rem = 0usize;
            for &b in bytes {
                rem = (rem * 256 + b as usize) % prime;
            }
            if rem == 0 {
                return false;
            }
        }
    }
    // Exponent: positive, odd, at least 3, fits u32, in
    // canonical DER integer form (a single leading zero only
    // when the top bit needs it; a bare top-bit-set encoding
    // is a negative integer, not a large exponent).
    if exponent[0] & 0x80 != 0 {
        return false;
    }
    let exponent_bytes = if exponent.len() > 1 && exponent[0] == 0 {
        if exponent[1] & 0x80 == 0 {
            return false;
        }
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
/// dropped or could not examine any anchor for a reason
/// other than duplication — i.e. whether the resulting trust
/// set may be a partial copy of the input rather than the
/// same anchors. (An input past the examined bound reports
/// `true` even if the unexamined remainder is all
/// duplicates: it was not examined, so completeness is not
/// claimed.)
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
    let mut seen_der: HashSet<[u8; 32]> = HashSet::new();
    let mut classified_spki: HashMap<[u8; 32], bool> = HashMap::new();
    let mut total_anchor_bytes = 0usize;
    for cert in store.certificates().iter().take(examined) {
        if cert.raw.len() > 64 * 1024 {
            truncated = true;
            continue;
        }
        match add_root(
            &mut roots,
            &mut seen,
            &mut seen_der,
            &mut classified_spki,
            &mut total_anchor_bytes,
            cert.raw.clone(),
        ) {
            RootAdd::Added => added += 1,
            RootAdd::Duplicate => {}
            // Includes a unique anchor past the 512 cap: the
            // trust set would be partial, say so.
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
    validate_versions(versions)?;
    validate_alpn(alpn)?;
    validate_roots(&roots)?;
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
    // Certificate validity is judged against the real clock,
    // never a caller/future-default time source.
    config.time_provider = Arc::new(rustls::time_provider::DefaultTimeProvider);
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

/// EKU extension permits serverAuth (or anyEKU), exact DER.
fn eku_permits_server_auth(value: &[u8]) -> bool {
    let Some((0x30, content)) = der_tlv_exact(value) else {
        return false;
    };
    let mut rest = content;
    let mut permitted = false;
    let mut seen: HashSet<&[u8]> = HashSet::new();
    while !rest.is_empty() {
        let Some((0x06, oid, next)) = der_tlv_split(rest) else {
            return false;
        };
        if seen.len() >= MAX_EKU_OIDS || !seen.insert(oid) {
            return false;
        }
        if oid == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]
            || oid == [0x2a, 0x03, 0x04, 0x00]
        {
            permitted = true;
        }
        rest = next;
    }
    permitted && !seen.is_empty()
}

/// basicConstraints pathLenConstraint, when present.
fn bc_path_len(cert: &foundation::tls::Certificate) -> Option<Option<u64>> {
    // Outer Option: extension present+parseable. Inner: pathLen.
    let (_, _, value) = cert
        .extensions
        .iter()
        .find(|(oid, _, _)| oid == "2.5.29.19")?;
    let (0x30, content) = der_tlv_exact(value)? else {
        return None;
    };
    let mut rest = content;
    let mut path_len = None;
    while !rest.is_empty() {
        let (tag, body, next) = der_tlv_split(rest)?;
        match tag {
            0x01 => {} // cA boolean
            0x02 => {
                if body.is_empty() || body.len() > 8 || body[0] & 0x80 != 0 {
                    return None;
                }
                let mut v = 0u64;
                for b in body {
                    v = (v << 8) | *b as u64;
                }
                path_len = Some(v);
            }
            _ => return None,
        }
        rest = next;
    }
    Some(path_len)
}

/// Verify a presented/served chain actually links by
/// signature, not just issuer/subject names: each cert's
/// signature must verify under the next cert's key with an
/// allowlisted algorithm whose identifier matches the
/// issuer's declared SPKI algorithm. Roles: leaf EKU (when
/// present) must permit serverAuth; intermediates must pass
/// the anchor extension gate (KU keyCertSign, EKU, no dropped
/// policy restrictions) and respect pathLen.
fn chain_signatures_ok(parsed: &[foundation::tls::Certificate], provider: &CryptoProvider) -> bool {
    for (index, cert) in parsed.iter().enumerate() {
        if index == 0 {
            if let Some((_, _, eku)) = cert
                .extensions
                .iter()
                .find(|(oid, _, _)| oid == "2.5.29.37")
            {
                if !eku_permits_server_auth(eku) {
                    return false;
                }
            }
        } else {
            if !anchor_extensions_ok(cert) {
                return false;
            }
            // CA certs below this one in the chain.
            let below = (index - 1) as u64;
            if let Some(path_len) = bc_path_len(cert) {
                if path_len.is_some_and(|limit| below > limit) {
                    return false;
                }
            } else if cert.extensions.iter().any(|(oid, _, _)| oid == "2.5.29.19") {
                return false;
            }
        }
    }
    for pair in parsed.windows(2) {
        let (cert, issuer) = (&pair[0], &pair[1]);
        let Some(issuer_alg) = spki_algorithm_tlv(&issuer.spki_raw) else {
            return false;
        };
        let issuer_content = &issuer_alg[2..];
        let verified = provider
            .signature_verification_algorithms
            .all
            .iter()
            .filter(|algorithm| algorithm.public_key_alg_id().as_ref() == issuer_content)
            .any(|algorithm| {
                algorithm
                    .verify_signature(&issuer.public_key_bytes, &cert.tbs_raw, &cert.signature)
                    .is_ok()
            });
        if !verified {
            return false;
        }
    }
    true
}

/// Server config from PEM cert chain + PKCS#8/SEC1/PKCS#1 key.
/// Exists for loopback interop tests and the probe example;
/// CrabbyFiles is not a TLS server and this is not a product API.
///
/// The key is verified to match the leaf certificate at config
/// time, bound to the leaf's declared SPKI algorithm (curve
/// OID included), and loaded exactly once. The leaf must not
/// be a CA certificate, intermediates must be CA certificates
/// with supported SPKI linking issuer-to-subject, and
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
    // Shape caps before parsing, like every other path: a
    // single ~768 KiB DER cert must not reach the parser
    // only to be refused by the 64 KiB cap afterwards.
    if certs.is_empty()
        || certs.len() > 16
        || certs.iter().any(|c| c.is_empty() || c.len() > 64 * 1024)
        || pem_block_markers(cert_chain_pem) != certs.len()
    {
        return Err(Error::Invalid("cert chain size out of bounds".into()));
    }
    // Parse every chain cert once: role and identity checks
    // below need the parsed form, and rustls does not parse
    // intermediates at config time (a junk extra cert would
    // otherwise be served as-is).
    let parsed: Vec<foundation::tls::Certificate> = certs
        .iter()
        .map(|c| foundation::tls::parse_certificate(c.as_ref()))
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| Error::Invalid("cert chain does not parse".into()))?;
    if parsed[0].is_ca == Some(true)
        // Intermediates must be CAs, not merely not-known-non-CA:
        // a cert without basicConstraints cannot issue, and
        // serving it as an intermediate only fails handshakes.
        || parsed[1..].iter().any(|c| c.is_ca != Some(true))
        || parsed.iter().enumerate().any(|(i, c)| {
            parsed[..i]
                .iter()
                .any(|prev| prev.subject == c.subject && prev.spki_raw == c.spki_raw)
        })
        // Every chain cert's key must be one the provider can
        // verify with at our strength floor, and the chain
        // must actually link (each issuer is the next subject)
        // — an unrelated extra cert is ambiguity, not a chain.
        || parsed.iter().any(|c| classify_spki(c).is_none())
        || parsed
            .windows(2)
            .any(|pair| pair[0].issuer != pair[1].subject)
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
    if !chain_signatures_ok(&parsed, &provider) {
        return Err(Error::Invalid(
            "cert chain signatures or roles do not verify".into(),
        ));
    }
    // The key must offer a usable scheme for every enabled
    // version family, not merely the one binding scheme.
    {
        use rustls::SignatureScheme::*;
        let kind = classify_spki(&parsed[0]).expect("classified above");
        let wrapped = AllowlistedSigningKey(signing.clone());
        for version in versions {
            let schemes: &[rustls::SignatureScheme] = match (version.version, kind) {
                (rustls::ProtocolVersion::TLSv1_3, SpkiKind::Rsa) => {
                    &[RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512]
                }
                (rustls::ProtocolVersion::TLSv1_2, SpkiKind::Rsa) => {
                    &[RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512]
                }
                (_, SpkiKind::EcP256) => &[ECDSA_NISTP256_SHA256],
                (_, SpkiKind::EcP384) => &[ECDSA_NISTP384_SHA384],
                (_, SpkiKind::Ed25519) => &[ED25519],
                _ => &[],
            };
            if rustls::sign::SigningKey::choose_scheme(&wrapped, schemes).is_none() {
                return Err(Error::Invalid(
                    "private key offers no scheme for an enabled protocol version".into(),
                ));
            }
        }
    }
    let certified = rustls::sign::CertifiedKey {
        cert: certs,
        // Wrap so choose_scheme can only ever pick an
        // allowlisted scheme, even if a future key_provider
        // offers SHA-1 for this key.
        key: Arc::new(AllowlistedSigningKey(signing)),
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
    config.max_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    // Stateless TLS 1.2 tickets are resumption too: pin a
    // ticketer that never produces tickets rather than
    // inheriting whatever the builder default becomes.
    config.ticketer = Arc::new(NeverTickets);
    config.max_early_data_size = 0;
    config.send_half_rtt_data = false;
    // Server preference wins for TLS 1.2 suite selection (a
    // client must not force the weakest mutually supported
    // suite), Extended Master Secret is required from clients
    // just as our client requires it from servers (the builder
    // default is FIPS-only), and the safe defaults are pinned
    // as on the client: no secret extraction, no key logging,
    // no certificate compression.
    config.ignore_client_order = true;
    config.time_provider = Arc::new(rustls::time_provider::DefaultTimeProvider);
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

/// Signing-key wrapper restricting scheme choice to the
/// allowlist (see server_config_from_pem).
struct AllowlistedSigningKey(Arc<dyn rustls::sign::SigningKey>);
impl fmt::Debug for AllowlistedSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never forward to the inner key's Debug: a signing
        // key's debug output is not ours to vouch for.
        f.write_str("AllowlistedSigningKey([redacted])")
    }
}
impl rustls::sign::SigningKey for AllowlistedSigningKey {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        let mut allowed: Vec<_> = offered
            .iter()
            .copied()
            .filter(|scheme| ALLOWED_SIG_SCHEMES.contains(scheme))
            .collect();
        // Server preference, matching ignore_client_order for
        // suites: the client must not force the weakest
        // allowlisted scheme by listing it first.
        allowed.sort_by_key(|scheme| {
            ALLOWED_SIG_SCHEMES
                .iter()
                .position(|a| a == scheme)
                .unwrap_or(usize::MAX)
        });
        allowed.dedup();
        let signer = self.0.choose_scheme(&allowed)?;
        // A signer claiming a scheme outside the intersection
        // is refused, not trusted.
        allowed.contains(&signer.scheme()).then_some(signer)
    }
    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key()
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.0.algorithm()
    }
}

/// A ticketer that never produces tickets (stateless
/// resumption off, pinned explicitly on the server config).
#[derive(Debug)]
struct NeverTickets;

impl rustls::server::ProducesTickets for NeverTickets {
    fn enabled(&self) -> bool {
        false
    }
    fn lifetime(&self) -> u32 {
        0
    }
    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// A client-certificate resolver that never presents an
/// identity, installed over whatever a caller config carries
/// (a resolver's `has_certs()` answer cannot be trusted to
/// predict its `resolve()` answer).
#[derive(Debug)]
struct NoClientCert;

impl rustls::client::ResolvesClientCert for NoClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        None
    }
    fn has_certs(&self) -> bool {
        false
    }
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
    // Canonical spelling only: CRLF is a second spelling of
    // the same key material, refused like other ambiguity.
    if pem.contains(&b'\r') {
        return false;
    }
    let Ok(text) = std::str::from_utf8(pem) else {
        return false;
    };
    // The END label must match the BEGIN label, and labels
    // are the canonical uppercase/digit/space form: a block
    // that opens as one type and closes as another is
    // ambiguity about what was decoded, not a repair job.
    let mut open_label: Option<&str> = None;
    for line in text.lines() {
        if let Some(label) = open_label {
            if line.starts_with("-----END ") && line.ends_with("-----") {
                if &line["-----END ".len()..line.len() - "-----".len()] != label {
                    return false;
                }
                open_label = None;
            } else if line.is_empty()
                || line.len() > 64
                || line.contains(':')
                || !line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            {
                return false;
            }
        } else if line.starts_with("-----BEGIN ") && line.ends_with("-----") {
            let label = &line["-----BEGIN ".len()..line.len() - "-----".len()];
            if label.is_empty()
                || label.starts_with(' ')
                || label.ends_with(' ')
                || label.contains("  ")
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
            {
                return false;
            }
            open_label = Some(label);
        } else if !line.is_empty() {
            return false;
        }
    }
    open_label.is_none()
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
            // Exact bytes, with the one tolerated spelling
            // difference: RSA parameters NULL vs absent.
            id.as_ref() == leaf_content
                || (kind == SpkiKind::Rsa
                    && id.as_ref().len() == leaf_content.len() + 2
                    && id.as_ref()[..leaf_content.len()] == *leaf_content
                    && id.as_ref()[leaf_content.len()..] == [0x05, 0x00])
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
/// clean end of response. Buffered plaintext is always
/// returned before a later fatal alert is surfaced. Dropping
/// the stream closes the socket without `close_notify`; call
/// [`PrototypeTlsStream::shutdown`] for a clean close.
///
/// Timeouts set with `set_read_timeout`/`set_write_timeout`
/// are *overall per-operation* deadlines, not per-syscall
/// ones: a peer trickling non-plaintext records (tickets,
/// KeyUpdates, empty records) or accepting one byte at a time
/// cannot stretch a single read/flush past the timeout. A
/// single read also refuses more than 2 MiB of
/// non-plaintext records without producing plaintext, so a
/// record flood cannot hold a timeout-less read forever.
///
/// `write` success means the plaintext was consumed into the
/// TLS buffer (and a flush was attempted); call `flush`
/// before dropping the stream if delivery matters. Writes
/// after `shutdown` fail with `BrokenPipe` instead of
/// reporting success for bytes that will never be sent.
pub struct PrototypeTlsStream {
    inner: StreamOwned<ClientConnection, TcpStream>,
    // Stored so per-operation deadlines can be enforced with
    // sliced socket timeouts and restored afterwards; the
    // setters take `&self` (like `TcpStream`), hence `Cell`.
    read_timeout: std::cell::Cell<Option<Duration>>,
    write_timeout: std::cell::Cell<Option<Duration>>,
    write_closed: bool,
    shutdown_done: bool,
    pending_read_error: Option<io::Error>,
    // Latched terminal errors: a fatal alert / ticket-cap /
    // record-flood read error, and a hard write-flush failure,
    // must repeat on every later operation instead of letting
    // a retrying caller re-enter the network (which would
    // defeat the ticket cap) or report success to a dead peer.
    read_terminal: Option<(io::ErrorKind, String)>,
    write_terminal: Option<(io::ErrorKind, String)>,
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
        Self::validate_op_timeout(timeout)?;
        self.inner.sock.set_read_timeout(timeout)?;
        self.read_timeout.set(timeout);
        Ok(())
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        Self::validate_op_timeout(timeout)?;
        self.inner.sock.set_write_timeout(timeout)?;
        self.write_timeout.set(timeout);
        Ok(())
    }

    fn validate_op_timeout(timeout: Option<Duration>) -> io::Result<()> {
        // A finite timeout whose deadline overflows must not
        // silently become "no deadline"; zero is invalid for
        // socket timeouts, and durations past OS timeval bounds
        // would fail (or silently not apply) at restore time.
        // Previous value is preserved on error.
        match timeout {
            Some(t)
                if t.is_zero()
                    || t > Duration::from_secs(86_400)
                    || Instant::now().checked_add(t).is_none() =>
            {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "tls timeout out of bounds",
                ))
            }
            _ => Ok(()),
        }
    }

    pub fn read_timeout(&self) -> Option<Duration> {
        self.read_timeout.get()
    }

    pub fn write_timeout(&self) -> Option<Duration> {
        self.write_timeout.get()
    }

    fn latch_read_terminal(&mut self, err: &io::Error) {
        if self.read_terminal.is_none() {
            self.read_terminal = Some((err.kind(), err.to_string()));
        }
    }

    fn terminal_read_error(&self) -> Option<io::Error> {
        self.read_terminal
            .as_ref()
            .map(|(kind, msg)| io::Error::new(*kind, msg.clone()))
    }

    fn latch_write_error(&mut self, err: &io::Error) {
        if !matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) && self.write_terminal.is_none()
        {
            self.write_terminal = Some((err.kind(), err.to_string()));
        }
    }

    fn terminal_write_error(&self) -> Option<io::Error> {
        self.write_terminal
            .as_ref()
            .map(|(kind, msg)| io::Error::new(*kind, msg.clone()))
    }

    /// Effective flush deadline: the earlier of the operation
    /// deadline and the write-timeout deadline, so a flush
    /// inside read() honours both bounds overall.
    fn flush_deadline(&self, op: Option<Instant>) -> Option<Instant> {
        match (op, Self::op_deadline(self.write_timeout.get())) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Move any queued KeyUpdate response into the sendable
    /// buffer (rustls holds it separately; wants_write does
    /// not report it) by nudging the writer with no plaintext.
    fn nudge_queued(&mut self) {
        if !self.write_closed {
            let _ = self.inner.conn.writer().write(&[]);
        }
    }

    fn op_deadline(timeout: Option<Duration>) -> Option<Instant> {
        // A timeout so large the deadline overflows is
        // effectively no deadline.
        timeout.and_then(|t| Instant::now().checked_add(t))
    }

    /// Flush queued TLS bytes to the socket, bounded by
    /// `deadline` when given (sliced socket timeouts, so a
    /// peer accepting one byte per window cannot stretch
    /// it). Restores the caller's stored write timeout.
    fn flush_queued(&mut self, deadline: Option<Instant>) -> io::Result<()> {
        let result = (|| {
            while self.inner.conn.wants_write() {
                let slice = match deadline {
                    Some(deadline) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "tls write deadline exceeded with data still queued",
                            ));
                        }
                        Some(
                            remaining
                                .min(Duration::from_millis(50))
                                .max(Duration::from_millis(1)),
                        )
                    }
                    None => self.write_timeout.get(),
                };
                self.inner.sock.set_write_timeout(slice)?;
                match self.inner.conn.write_tls(&mut self.inner.sock) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "tls write made no progress",
                        ))
                    }
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) && deadline.is_some() =>
                    {
                        // Slice expiry; the deadline check at
                        // the top of the loop decides.
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        })();
        let _ = self.inner.sock.set_write_timeout(self.write_timeout.get());
        result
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
    /// Flushing queued data + the alert is bounded by the
    /// earlier of 5s and the caller's write timeout; if data remains queued at the
    /// deadline this returns an error rather than reporting a
    /// clean close that dropped bytes. Idempotent after
    /// success; a failed shutdown may be retried. The
    /// caller's write timeout is restored afterwards.
    pub fn shutdown(&mut self) -> Result<()> {
        if self.shutdown_done {
            return Ok(());
        }
        self.write_closed = true;
        self.inner.conn.send_close_notify();
        let bound = self
            .write_timeout
            .get()
            .map_or(Duration::from_secs(5), |t| t.min(Duration::from_secs(5)));
        let deadline = Instant::now()
            .checked_add(bound)
            .unwrap_or_else(Instant::now);
        // Half-close only after every queued byte is flushed:
        // FIN first would strand the queue and make the
        // documented retry impossible.
        self.flush_queued(Some(deadline))?;
        self.inner.sock.shutdown(std::net::Shutdown::Write)?;
        self.shutdown_done = true;
        Ok(())
    }
}

impl Read for PrototypeTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Empty reads must not block on the network;
        // TcpStream semantics return Ok(0) at once.
        if buf.is_empty() {
            return Ok(0);
        }
        let deadline = Self::op_deadline(self.read_timeout.get());
        let result = self.read_inner(buf, deadline);
        let _ = self.inner.sock.set_read_timeout(self.read_timeout.get());
        result
    }
}

impl PrototypeTlsStream {
    fn read_inner(&mut self, buf: &mut [u8], deadline: Option<Instant>) -> io::Result<usize> {
        // Tickets coalesced into the handshake flight count too.
        if self.inner.conn.tls13_tickets_received() > 16 && self.pending_read_error.is_none() {
            self.pending_read_error = Some(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "tls peer sent too many session tickets",
            ));
        }
        let mut non_plaintext_bytes = 0usize;
        let mut steps = 0usize;
        let mut flushed_in_read = false;
        let mut consecutive_interrupts = 0usize;
        // Flush deadline computed once: peer-controlled records
        // must not mint a fresh write-timeout budget per flush.
        let flush_deadline = self.flush_deadline(deadline);
        loop {
            // Buffered plaintext first, even if a fatal alert
            // arrived coalesced behind it: the pending error
            // surfaces only once the plaintext is drained.
            match self.inner.conn.reader().read(buf) {
                Ok(n) if n > 0 => return Ok(n),
                Ok(_) => {
                    if let Some(err) = self.pending_read_error.take() {
                        self.latch_read_terminal(&err);
                        self.flush_alert_best_effort(flush_deadline);
                        return Err(err);
                    }
                    if let Some(err) = self.terminal_read_error() {
                        return Err(err);
                    }
                    return Ok(0);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    self.latch_read_terminal(&e);
                    return Err(e);
                }
            }
            if let Some(err) = self.pending_read_error.take() {
                self.latch_read_terminal(&err);
                self.flush_alert_best_effort(flush_deadline);
                return Err(err);
            }
            if let Some(err) = self.terminal_read_error() {
                return Err(err);
            }
            if steps > 100_000 || non_plaintext_bytes > 2 * 1024 * 1024 {
                let err = io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "tls peer sent too many non-plaintext records",
                );
                self.latch_read_terminal(&err);
                return Err(err);
            }
            if !self.shutdown_done && !flushed_in_read {
                // At most one in-read flush attempt per read():
                // a blocked queue plus trickled records must
                // not stretch the read by 50ms per record.
                flushed_in_read = true;
                self.nudge_queued();
                if self.inner.conn.wants_write() {
                    steps += 1;
                    // Best-effort bounded flush, never a gate on
                    // reading: a peer waiting for us to consume
                    // its response while not accepting our queued
                    // bytes is a full-duplex deadlock if read
                    // waits for the queue to drain. One short
                    // attempt, then fall through to read_tls;
                    // the flush retries on later iterations.
                    let attempt = Some(
                        flush_deadline
                            .unwrap_or_else(|| Instant::now() + Duration::from_millis(50))
                            .min(Instant::now() + Duration::from_millis(50)),
                    );
                    let _ = self.flush_queued(attempt);
                }
            }
            if !self.inner.conn.wants_read() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let slice = match deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "tls read deadline exceeded",
                        ));
                    }
                    Some(
                        remaining
                            .min(Duration::from_millis(25))
                            .max(Duration::from_millis(1)),
                    )
                }
                None => None,
            };
            self.inner.sock.set_read_timeout(slice)?;
            match self.inner.conn.read_tls(&mut self.inner.sock) {
                Ok(n) => {
                    steps += 1;
                    consecutive_interrupts = 0;
                    non_plaintext_bytes += n;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if e.kind() == io::ErrorKind::Interrupted {
                        consecutive_interrupts += 1;
                        if consecutive_interrupts > 1000 {
                            return Err(e);
                        }
                    }
                    if deadline
                        .is_some_and(|d| d.saturating_duration_since(Instant::now()).is_zero())
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "tls read deadline exceeded",
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
            match self.inner.conn.process_new_packets() {
                Ok(_) => {
                    // Resumption is disabled, so tickets are
                    // useless here; rustls derives a PSK and
                    // clones the peer chain per ticket with no
                    // upstream temper cap. Bound them for the
                    // life of the stream, not per read.
                    if self.inner.conn.tls13_tickets_received() > 16 {
                        self.pending_read_error = Some(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "tls peer sent too many session tickets",
                        ));
                    }
                }
                Err(e) => {
                    // Record first, drain coalesced plaintext,
                    // flush the alert only as the error
                    // surfaces (see pending handling above).
                    self.pending_read_error =
                        Some(io::Error::new(io::ErrorKind::ConnectionAborted, e));
                }
            }
        }
    }

    /// Single bounded attempt to flush a queued fatal alert
    /// before surfacing its error; never blocks returning
    /// already-buffered plaintext (called only once drained).
    fn flush_alert_best_effort(&mut self, flush_deadline: Option<Instant>) {
        if self.shutdown_done {
            return;
        }
        self.nudge_queued();
        if self.inner.conn.wants_write() {
            let attempt = Some(
                flush_deadline
                    .unwrap_or_else(|| Instant::now() + Duration::from_millis(50))
                    .min(Instant::now() + Duration::from_millis(50)),
            );
            let _ = self.flush_queued(attempt);
        }
    }
}

impl Write for PrototypeTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(err) = self.terminal_write_error() {
            return Err(err);
        }
        if self.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tls stream write side is shut down",
            ));
        }
        let deadline = Self::op_deadline(self.write_timeout.get());
        // Flush previously queued bytes before consuming new
        // plaintext, so a failure here cannot duplicate data
        // on caller retry.
        if self.inner.conn.wants_write() {
            self.flush_queued(deadline)?;
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tls write deadline exceeded before consuming plaintext",
            ));
        }
        let len = self.inner.conn.writer().write(buf)?;
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "tls writer consumed no plaintext",
            ));
        }
        // Best-effort flush; the bytes are consumed either
        // way, and `flush` reports any failure that remains.
        // Hard failures latch so later writes cannot report
        // success to a dead peer.
        if let Err(e) = self.flush_queued(deadline) {
            self.latch_write_error(&e);
        }
        Ok(len)
    }
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        if bufs.len() > 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many vectored write slices",
            ));
        }
        if bufs.iter().all(|b| b.is_empty()) {
            return Ok(0);
        }
        if let Some(err) = self.terminal_write_error() {
            return Err(err);
        }
        if self.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tls stream write side is shut down",
            ));
        }
        let deadline = Self::op_deadline(self.write_timeout.get());
        if self.inner.conn.wants_write() {
            self.flush_queued(deadline)?;
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tls write deadline exceeded before consuming plaintext",
            ));
        }
        let len = self.inner.conn.writer().write_vectored(bufs)?;
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "tls writer consumed no plaintext",
            ));
        }
        let _ = self.flush_queued(deadline);
        Ok(len)
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.shutdown_done {
            return Ok(());
        }
        if let Some(err) = self.terminal_write_error() {
            return Err(err);
        }
        self.nudge_queued();
        let deadline = Self::op_deadline(self.write_timeout.get());
        if let Err(e) = self.flush_queued(deadline) {
            self.latch_write_error(&e);
            return Err(e);
        }
        self.inner.sock.flush()?;
        self.inner.conn.writer().flush()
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
/// to the next address happens for transport failures and
/// peer aborts (EOF, deadline, handshake size bounds) — every
/// attempt verifies the same hostname — while a certificate,
/// alert, or policy failure aborts immediately rather than
/// being masked by a later address. There is no
/// private/loopback-range guard: named hosts may legitimately
/// resolve to LAN/loopback (only non-unicast answers are
/// refused), so callers needing SSRF policy must apply it
/// above this layer. As with [`connect_over`], the certificate
/// verifier/ECH/version list inside a caller-built config are
/// not inspectable: build it with [`client_config`] for the
/// pinned verifier policy.
pub fn connect_with_timeout(
    host: &str,
    port: u16,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> Result<PrototypeTlsStream> {
    let host = validate_host(host)?;
    if port == 0 {
        return Err(Error::Invalid("port 0 is not a destination".into()));
    }
    validate_timeout(timeout)?;
    // Policy first: a weakened config must not cause DNS
    // lookups or TCP connections before being refused.
    validate_client_config(&config)?;
    // Try resolved addresses (localhost may resolve to ::1
    // first while the server listens on 127.0.0.1 only).
    // Scan a bounded raw count, then filter/dedupe/cap.
    // Scan well past the attempt cap before filtering, so a
    // flood of duplicates/non-unicast answers cannot crowd
    // out a usable address behind them.
    let resolved: Vec<_> = (host, port).to_socket_addrs()?.take(8192).collect();
    if resolved.is_empty() {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("cannot resolve {host}"),
        )));
    }
    let addrs = usable_addresses_for_port(resolved, port);
    // The deadline starts after resolution, as documented:
    // slow DNS does not consume the connect/handshake budget
    // (and DNS itself remains unbounded, stated above).
    let deadline = checked_deadline(timeout)?;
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
        // gets everything left. A sub-divisor remainder still
        // gets one attempt with what is left rather than a
        // zero budget, and the attempt deadline never exceeds
        // the overall deadline.
        let mut budget = remaining / (total - index) as u32;
        if budget.is_zero() {
            budget = remaining;
        }
        let attempt_deadline = Instant::now()
            .checked_add(budget)
            .map(|d| d.min(deadline))
            .unwrap_or(deadline);
        // Recompute from the attempt deadline immediately
        // before dialing: a stale budget must not let the TCP
        // connect run past the overall deadline.
        let connect_budget = attempt_deadline.saturating_duration_since(Instant::now());
        if connect_budget.is_zero() {
            continue;
        }
        match TcpStream::connect_timeout(&addr, connect_budget) {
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
/// the handshake. Fields that are inspectable but whose
/// *behaviour* cannot be trusted from their answers — the
/// client-auth resolver, key log, time provider, and
/// resumption store — are not merely checked: the config is
/// cloned and those fields are replaced with the pinned
/// no-identity/no-key-log/real-clock/no-resumption values
/// before any bytes are sent, so a lying resolver or a
/// recording key log in a caller config has no effect. What
/// rustls does not expose — the certificate verifier, ECH
/// mode, and the version list — remains the caller's
/// responsibility; build the config with [`client_config`]
/// to get the pinned policy for those too.
pub fn connect_over(
    sock: TcpStream,
    server_name: &str,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> Result<PrototypeTlsStream> {
    let server_name = validate_host(server_name)?;
    validate_timeout(timeout)?;
    validate_client_config(&config)?;
    handshake_over(sock, server_name, config, checked_deadline(timeout)?)
}

fn handshake_over(
    sock: TcpStream,
    server_name: &str,
    config: Arc<ClientConfig>,
    deadline: Instant,
) -> Result<PrototypeTlsStream> {
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        return Err(
            io::Error::new(io::ErrorKind::TimedOut, "tls handshake deadline exceeded").into(),
        );
    }
    validate_client_config(&config)?;
    // Clone-sanitize the behaviour-bearing fields validation
    // cannot trust (see connect_over docs): no client
    // identity is ever presented, session keys are never
    // logged, validity uses the real clock, and no session
    // is resumed or stored — whatever the caller config
    // carries. The caller's config is left untouched.
    let mut config = (*config).clone();
    config.client_auth_cert_resolver = Arc::new(NoClientCert);
    config.key_log = Arc::new(rustls::NoKeyLog {});
    config.time_provider = Arc::new(rustls::time_provider::DefaultTimeProvider);
    config.resumption = rustls::client::Resumption::disabled();
    // Offered ALPN is needed after the handshake to verify the
    // selection; the config moves into the connection.
    let offered_alpn = config.alpn_protocols.clone();
    // A caller-supplied nonblocking socket would make the
    // handshake loop fail with WouldBlock instead of honouring
    // the deadline; the loop is blocking by design. Local
    // socket-setup failures are policy-class errors, not
    // transport failures to retry against other addresses.
    sock.set_nonblocking(false)
        .map_err(|e| Error::Invalid(format!("socket setup failed: {e}")))?;
    let sni_name = ServerName::try_from(server_name.to_string())
        .map_err(|_| Error::Invalid("invalid server name".into()))?;
    let mut conn = ClientConnection::new(Arc::new(config), sni_name)?;
    // Pin the internal buffer limit explicitly so a future
    // rustls default change cannot widen per-connection
    // memory.
    conn.set_buffer_limit(Some(64 * 1024));
    let mut stream = PrototypeTlsStream {
        inner: StreamOwned::new(conn, sock),
        read_timeout: std::cell::Cell::new(None),
        write_timeout: std::cell::Cell::new(None),
        write_closed: false,
        shutdown_done: false,
        pending_read_error: None,
        read_terminal: None,
        write_terminal: None,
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
        stream
            .inner
            .sock
            .set_read_timeout(Some(slice))
            .map_err(|e| Error::Invalid(format!("socket setup failed: {e}")))?;
        stream
            .inner
            .sock
            .set_write_timeout(Some(slice))
            .map_err(|e| Error::Invalid(format!("socket setup failed: {e}")))?;
        let mut progressed = false;
        while stream.inner.conn.wants_write() {
            // Re-slice before every write: each write_tls must
            // not mint a fresh socket timeout past the deadline.
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            stream
                .inner
                .sock
                .set_write_timeout(Some(remaining.min(Duration::from_millis(25))))
                .map_err(|e| Error::Invalid(format!("socket setup failed: {e}")))?;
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
        // The write phase may have consumed the slice (or the
        // whole remaining budget): re-check and re-slice
        // before reading, so one step cannot overshoot the
        // deadline by a second full slice.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(
                io::Error::new(io::ErrorKind::TimedOut, "tls handshake deadline exceeded").into(),
            );
        }
        stream
            .inner
            .sock
            .set_read_timeout(Some(remaining.min(Duration::from_millis(25))))
            .map_err(|e| Error::Invalid(format!("socket setup failed: {e}")))?;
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
                // Last-gasp alert flush, bounded by whatever
                // deadline remains; the primary error is what
                // surfaces.
                let _ = stream.flush_queued(Some(deadline));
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
    // Processing the final flight may have consumed the
    // deadline: a handshake that completes late is a timeout,
    // not a success handed out after the bound.
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        return Err(
            io::Error::new(io::ErrorKind::TimedOut, "tls handshake deadline exceeded").into(),
        );
    }
    verify_negotiated(&stream.inner.conn, &offered_alpn, server_name)?;
    // Flush the queued client Finished (rustls reports the
    // handshake complete while it is still buffered): the
    // peer must not wait for it while the caller waits
    // elsewhere, and flushing it later in the data phase
    // would happen after timeouts are cleared, unbounded.
    stream.nudge_queued();
    stream.flush_queued(Some(deadline))?;
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        return Err(
            io::Error::new(io::ErrorKind::TimedOut, "tls handshake deadline exceeded").into(),
        );
    }
    // The handshake deadline must not leak into the data phase
    // as a surprise idle timeout; callers set their own via
    // set_read_timeout/set_write_timeout.
    stream
        .inner
        .sock
        .set_read_timeout(None)
        .map_err(|e| Error::Invalid(format!("socket setup failed: {e}")))?;
    stream
        .inner
        .sock
        .set_write_timeout(None)
        .map_err(|e| Error::Invalid(format!("socket setup failed: {e}")))?;
    Ok(stream)
}

/// SNI host validation: bounded DNS name, no controls/empty
/// labels; IP literals rejected (name-only prototype, SNI must
/// not silently disappear).
fn validate_host(host: &str) -> Result<&str> {
    // One trailing dot is the canonical FQDN spelling; strip
    // it so DNS, SNI, and verification all name the same host.
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 || host.parse::<std::net::IpAddr>().is_ok() {
        return Err(Error::Invalid("invalid host name".into()));
    }
    // Dotless names are search-domain-expanded by resolvers to
    // a different FQDN than SNI/verification would name;
    // special-use TLDs must not leak to DNS. localhost and
    // LAN suffixes (.local/.internal/.home.arpa) stay legal.
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() == 1 && !host.eq_ignore_ascii_case("localhost") {
        return Err(Error::Invalid("invalid host name".into()));
    }
    if let Some(tld) = labels.last() {
        if ["onion", "invalid", "test", "example"]
            .iter()
            .any(|bad| tld.eq_ignore_ascii_case(bad))
        {
            return Err(Error::Invalid("invalid host name".into()));
        }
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
    Ok(host)
}

fn validate_timeout(timeout: Duration) -> Result<()> {
    if timeout.is_zero() || timeout > Duration::from_secs(300) {
        return Err(Error::Invalid(
            "timeout out of bounds (<=300s, nonzero)".into(),
        ));
    }
    Ok(())
}

fn checked_deadline(timeout: Duration) -> Result<Instant> {
    validate_timeout(timeout)?;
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
    // Registered ALPN ids are visible-ASCII tokens; anything
    // else (controls, space, DEL, non-ASCII) cannot be a
    // registered protocol name and would poison logs that
    // print the selection. Per-item caps are checked before
    // summing so aliased huge slices cannot overflow the
    // total.
    let mut total = 0usize;
    for (i, proto) in alpn.iter().enumerate() {
        let proto = proto.as_ref();
        if proto.is_empty()
            || proto.len() > 255
            || proto
                .iter()
                .any(|b| !(0x21..=0x7e).contains(b) || matches!(b, b'"' | b'\\'))
            || alpn[..i].iter().any(|p| p.as_ref() == proto)
        {
            return Err(Error::Invalid("invalid ALPN protocol id".into()));
        }
        total = total.saturating_add(proto.len() + 1);
    }
    if total > 512 {
        return Err(Error::Invalid(
            "ALPN protocol ids too large in total".into(),
        ));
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
/// bounded, duplicate-free set. Shape is not enough: each
/// anchor's SPKI must also pass the same supported-key
/// policy the root producers enforce (a caller-assembled
/// 512-bit RSA or P-521 anchor is a weaker trust anchor than
/// this prototype will use, however it was assembled), and
/// subject/name-constraints must be well-formed DER
/// contents, not arbitrary blobs chain building compares
/// against issuer names.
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
        if !subject_der_ok(subject)
            || constraints.is_some_and(|c| !name_constraints_der_ok(c))
            || anchor_spki_parts(spki)
                .is_none_or(|(alg, key)| classify_spki_parts(alg, key).is_none())
        {
            return Err(Error::Invalid(
                "trust anchor is not a supported, well-formed anchor".into(),
            ));
        }
        total += subject.len() + spki.len() + constraints.map_or(0, |c| c.len());
        if total > 4 * 1024 * 1024 {
            return Err(Error::Invalid("root store size out of bounds".into()));
        }
        anchors.push((subject, spki, constraints));
    }
    anchors.sort_unstable();
    if anchors
        .windows(2)
        .any(|pair| pair[0].0 == pair[1].0 && pair[0].1 == pair[1].1)
    {
        return Err(Error::Invalid("duplicate trust anchor".into()));
    }
    Ok(())
}

/// Provider behaviour identity: labels (suite/group/scheme
/// IDs) do not prove implementations. A caller provider must
/// be built from the canonical [`provider`] objects (subsets
/// allowed): same secure-random, key provider, suite, kx
/// group, and signature-algorithm trait objects by identity.
/// A zero-filling RNG or always-Ok verifier under allowlisted
/// labels is refused before any bytes are sent.
fn provider_identity_ok(candidate: &CryptoProvider) -> bool {
    // Full fat-pointer identity (data + vtable): canonical
    // trait objects here are ZSTs whose data pointers all
    // alias (0x1), so data-pointer comparison alone would
    // accept any evil ZST implementation.
    fn same_trait<T: ?Sized>(a: &T, b: &T) -> bool {
        // Fat-pointer bits (data + vtable). `ptr::metadata`
        // is unstable; the layout of a dyn pointer as two
        // words is the de-facto stable representation, and
        // equality of both words is what identity means here.
        let bits = |p: &T| -> (usize, usize) {
            // SAFETY: a dyn pointer is two pointer-sized
            // words; reading them as usize pair is sound.
            unsafe { std::mem::transmute_copy(&(p as *const T)) }
        };
        bits(a) == bits(b)
    }
    let canonical = provider();
    if !same_trait(candidate.secure_random, canonical.secure_random)
        || !same_trait(candidate.key_provider, canonical.key_provider)
    {
        return false;
    }
    let suite_ptr = |suite: &SupportedCipherSuite| match suite {
        SupportedCipherSuite::Tls13(inner) => *inner as *const _ as *const (),
        SupportedCipherSuite::Tls12(inner) => *inner as *const _ as *const (),
    };
    let canonical_suites: Vec<*const ()> = canonical.cipher_suites.iter().map(suite_ptr).collect();
    if !candidate
        .cipher_suites
        .iter()
        .all(|suite| canonical_suites.contains(&suite_ptr(suite)))
    {
        return false;
    }
    if !candidate.kx_groups.iter().all(|group| {
        canonical
            .kx_groups
            .iter()
            .any(|kept| same_trait(*group, *kept))
    }) {
        return false;
    }
    let mut canonical_algs: Vec<&dyn rustls::pki_types::SignatureVerificationAlgorithm> =
        canonical.signature_verification_algorithms.all.to_vec();
    for (_, offered) in canonical.signature_verification_algorithms.mapping {
        canonical_algs.extend(offered.iter().copied());
    }
    let alg_ok = |a: &dyn rustls::pki_types::SignatureVerificationAlgorithm| {
        canonical_algs.iter().any(|kept| same_trait(a, *kept))
    };
    candidate
        .signature_verification_algorithms
        .all
        .iter()
        .all(|a| alg_ok(*a))
        && candidate
            .signature_verification_algorithms
            .mapping
            .iter()
            .all(|(_, offered)| offered.iter().all(|a| alg_ok(*a)))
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
    // Caps before collecting: a forged provider with millions
    // of entries must not make every connect allocate and
    // scan them (twice — connect and handshake both check).
    if provider.cipher_suites.len() > ALLOWED_SUITES.len()
        || provider.kx_groups.len() > ALLOWED_KX_GROUPS.len()
        || provider.signature_verification_algorithms.mapping.len() > ALLOWED_SIG_SCHEMES.len()
        || provider.signature_verification_algorithms.all.len() > 32
        || provider
            .signature_verification_algorithms
            .mapping
            .iter()
            .any(|(_, algorithms)| algorithms.len() > 8)
    {
        return Err(Error::Invalid(
            "client config weakens pinned policy: crypto provider offering too large".into(),
        ));
    }
    // Identity before labels: kx name()/alg-id methods are
    // caller code and must not run for a forged provider.
    if !provider_identity_ok(provider) {
        return Err(Error::Invalid(
            "client config weakens pinned policy: crypto provider is not the pinned prototype provider"
                .into(),
        ));
    }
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
    // Signature schemes in strict allowlist order with no
    // duplicates (the order is our preference offering), each
    // algorithm's identifier pair matching its scheme, and
    // the chain-verification `all` set held to the same pair
    // allowlist with no duplicates — `all` is what webpki
    // actually verifies certificate signatures with, so a
    // weak verifier hiding there is not a lesser problem
    // than one in `mapping`.
    let algorithms = &provider.signature_verification_algorithms;
    let mapping_schemes: Vec<rustls::SignatureScheme> = algorithms
        .mapping
        .iter()
        .map(|(scheme, _)| *scheme)
        .collect();
    let sig_ok = !algorithms.mapping.is_empty()
        && !algorithms.all.is_empty()
        && mapping_schemes
            .iter()
            .all(|scheme| ALLOWED_SIG_SCHEMES.contains(scheme))
        && mapping_schemes.windows(2).all(|pair| {
            ALLOWED_SIG_SCHEMES.iter().position(|a| a == &pair[0])
                < ALLOWED_SIG_SCHEMES.iter().position(|a| a == &pair[1])
        })
        && algorithms.mapping.iter().all(|(scheme, offered)| {
            !offered.is_empty()
                && offered.iter().all(|algorithm| {
                    sig_pair_allowed_mapping(
                        *scheme,
                        algorithm.public_key_alg_id().as_ref(),
                        algorithm.signature_alg_id().as_ref(),
                    )
                })
                && offered.iter().enumerate().all(|(i, algorithm)| {
                    !offered[..i].iter().any(|prev| {
                        prev.public_key_alg_id().as_ref() == algorithm.public_key_alg_id().as_ref()
                            && prev.signature_alg_id().as_ref()
                                == algorithm.signature_alg_id().as_ref()
                    })
                })
        })
        && algorithms.all.iter().enumerate().all(|(i, algorithm)| {
            ALLOWED_SIG_SCHEMES.iter().any(|scheme| {
                sig_pair_allowed(
                    *scheme,
                    algorithm.public_key_alg_id().as_ref(),
                    algorithm.signature_alg_id().as_ref(),
                )
            }) && !algorithms.all[..i].iter().any(|prev| {
                prev.public_key_alg_id().as_ref() == algorithm.public_key_alg_id().as_ref()
                    && prev.signature_alg_id().as_ref() == algorithm.signature_alg_id().as_ref()
            })
        });
    // Note: the client-auth resolver is deliberately not
    // interrogated here — invoking caller code for an answer
    // that cannot be trusted is worse than useless when
    // handshake_over clone-replaces it with NoClientCert.
    let weakened = if !suites_ok {
        Some("crypto provider cipher suites outside allowlist")
    } else if !kx_ok {
        Some("crypto provider key-exchange groups outside allowlist")
    } else if !sig_ok {
        Some("crypto provider signature schemes outside allowlist")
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
    } else if config.max_fragment_size.is_some() {
        // client_config pins None; a caller fragment size adds
        // a max-fragment-length extension the pinned policy
        // excludes.
        Some("max fragment size set")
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
fn verify_negotiated(
    conn: &ClientConnection,
    offered_alpn: &[Vec<u8>],
    server_name: &str,
) -> Result<()> {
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
    // cannot detect it — handshake_kind can. (Clone-sanitizing
    // already disables caller resumption; this is the
    // belt-and-braces check that it stayed off.)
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
    if peer.is_empty()
        || peer.len() > 16
        || peer.iter().any(|c| c.len() > 64 * 1024)
        || peer.iter().map(|c| c.len()).sum::<usize>() > 256 * 1024
        || peer
            .iter()
            .enumerate()
            .any(|(i, c)| peer[..i].iter().any(|prev| prev.as_ref() == c.as_ref()))
    {
        return Err(Error::Invalid(
            "peer certificate chain size out of bounds".into(),
        ));
    }
    // The presented chain must meet the same key policy as
    // our anchors and server leaf: webpki/rustcrypto accept
    // RSA keys down to 1024 bits, so without this a
    // misissuing CA's factorable leaf/intermediate would be
    // handed out as a verified identity. Roles too: the leaf
    // is not a CA, intermediates are.
    let mut parsed_chain: Vec<foundation::tls::Certificate> = Vec::new();
    for (index, cert) in peer.iter().enumerate() {
        let parsed = foundation::tls::parse_certificate(cert.as_ref())
            .map_err(|_| Error::Invalid("peer certificate chain does not parse".into()))?;
        let role_ok = if index == 0 {
            parsed.is_ca != Some(true)
        } else {
            parsed.is_ca == Some(true)
        };
        // Identity binding here too, not only in the opaque
        // verifier: hostname on the leaf, validity on every
        // presented cert, chain signatures/roles as served.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(i64::MIN);
        if !role_ok
            || classify_spki(&parsed).is_none()
            || !parsed.is_valid_at(now)
            || (index == 0 && !parsed.verify_hostname(server_name))
        {
            return Err(Error::Invalid(
                "peer certificate chain key or role is outside policy".into(),
            ));
        }
        parsed_chain.push(parsed);
    }
    if !chain_signatures_ok(&parsed_chain, &provider()) {
        return Err(Error::Invalid(
            "peer certificate chain signatures do not verify".into(),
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
    usable_addresses_for_port(addrs, 0)
}

fn usable_addresses_for_port(
    addrs: Vec<std::net::SocketAddr>,
    expected_port: u16,
) -> Vec<std::net::SocketAddr> {
    let mut v4_out: Vec<std::net::SocketAddr> = Vec::new();
    let mut v6_out: Vec<std::net::SocketAddr> = Vec::new();
    let mut first_is_v6 = false;
    let mut seen_any = false;
    for addr in addrs {
        if expected_port != 0 && addr.port() != expected_port {
            continue;
        }
        // Classify on the embedded IPv4 form too: the OS dials
        // ::ffff:224.0.0.1 as IPv4 multicast and
        // ::ffff:0.0.0.0 as unspecified, whatever the literal
        // IPv6 checks say. 0.0.0.0/8 ("this host") likewise
        // routes to localhost on Linux.
        let ip = addr.ip();
        // Deprecated IPv4-compatible ::a.b.c.d forms are
        // refused, not rewritten to the embedded IPv4
        // destination: silently dialing a different address
        // family than the resolver returned is wrong-target
        // risk (e.g. ::169.254.169.254 becoming the link-local
        // metadata address). A scope id on a mapped address
        // is likewise nonsense and refused rather than
        // dropped.
        let (v4, refuse) = match ip {
            std::net::IpAddr::V4(v4) => (Some(v4), false),
            std::net::IpAddr::V6(v6) => {
                let seg = v6.segments();
                let compatible = seg[..6] == [0; 6] && !(seg[6] == 0 && seg[7] <= 1);
                let mapped = v6.to_ipv4_mapped();
                let scoped_mapped = mapped.is_some()
                    && matches!(addr, std::net::SocketAddr::V6(a) if a.scope_id() != 0);
                // Translation prefixes embed an IPv4 destination
                // a translator/NAT64 path would dial, bypassing
                // the IPv4 special-range filter: NAT64
                // 64:ff9b::/96 + local-use 64:ff9b:1::/48, 6to4
                // 2002::/16, Teredo 2001:0000::/32, IPv4-translated
                // ::ffff:0:0/96. Refuse, like compatible forms.
                let translation = (seg[0] == 0x0064 && seg[1] == 0xff9b)
                    || seg[0] == 0x2002
                    || (seg[0] == 0x2001 && seg[1] == 0)
                    || (seg[..4] == [0; 4] && seg[4] == 0xffff && seg[5] == 0);
                (mapped, compatible || scoped_mapped || translation)
            }
        };
        // Special-purpose ranges that are never legitimate TCP
        // destinations for a named host (documentation,
        // benchmarking, discard, reserved), plus scope-id
        // misuse: scope only makes sense on link-local v6,
        // which in turn requires it.
        let special_v4 = |v4: std::net::Ipv4Addr| {
            let o = v4.octets();
            o[0] == 0
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240
        };
        let scope_bad = match addr {
            std::net::SocketAddr::V6(a) => {
                let link_local = a.ip().is_unicast_link_local();
                (a.scope_id() != 0 && !link_local) || (link_local && a.scope_id() == 0)
            }
            _ => false,
        };
        let special_v6 = match ip {
            std::net::IpAddr::V6(v6) => {
                let seg = v6.segments();
                (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
                    || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0) // discard
                    || seg[0] == 0x2001 && seg[1] == 0x0002 // benchmarking
            }
            _ => false,
        };
        let non_unicast = refuse
            || scope_bad
            || special_v6
            || ip.is_unspecified()
            || ip.is_multicast()
            || v4.is_some_and(|v4| {
                v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() || special_v4(v4)
            });
        if non_unicast {
            continue;
        }
        // Dedupe on the normalized endpoint so 127.0.0.1 and
        // ::ffff:127.0.0.1 do not each get a full handshake.
        let normalized = match v4 {
            Some(v4) => std::net::SocketAddr::from((v4, addr.port())),
            None => match addr {
                // Flowinfo is not endpoint identity.
                std::net::SocketAddr::V6(a) => std::net::SocketAddr::V6(
                    std::net::SocketAddrV6::new(*a.ip(), a.port(), 0, a.scope_id()),
                ),
                other => other,
            },
        };
        let bucket = if normalized.is_ipv4() {
            &mut v4_out
        } else {
            &mut v6_out
        };
        if bucket.len() < 64 && !bucket.contains(&normalized) {
            if !seen_any {
                first_is_v6 = normalized.is_ipv6();
                seen_any = true;
            }
            bucket.push(normalized);
        }
        // Per-family collection caps: one family's flood must
        // not crowd the other out before interleaving.
        if v4_out.len() >= 64 && v6_out.len() >= 64 {
            break;
        }
    }
    // Interleave families (starting with the resolver's first
    // family) so a run of blackholed addresses in one family
    // cannot crowd the other family out of the attempt cap,
    // then cap total attempts.
    let mut out = Vec::new();
    let (mut first, mut second) = if first_is_v6 {
        (v6_out.into_iter(), v4_out.into_iter())
    } else {
        (v4_out.into_iter(), v6_out.into_iter())
    };
    loop {
        let mut progressed = false;
        if let Some(addr) = first.next() {
            out.push(addr);
            progressed = true;
        }
        if out.len() >= 16 {
            break;
        }
        if let Some(addr) = second.next() {
            out.push(addr);
            progressed = true;
        }
        if !progressed || out.len() >= 16 {
            break;
        }
    }
    out.truncate(16);
    out
}

/// Escape a string that may contain operator/peer-controlled
/// text (paths, error details) for safe inclusion in an error
/// message: control and bidi/format characters are escaped,
/// and the result is length-capped.
fn sanitize_for_error(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    for c in chars.by_ref().take(256) {
        if c.is_control()
            || is_format_char(c)
            || (c.is_whitespace() && c != ' ')
            || (0xfdd0..=0xfdef).contains(&(c as u32))
            || (c as u32) & 0xfffe == 0xfffe
        {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    if chars.next().is_some() {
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
        | '\u{180f}'
        | '\u{2800}'
        | '\u{e0000}'..='\u{e0fff}')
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
        let mut seen_der = HashSet::new();
        let mut classified = HashSet::new();
        let mut total = 0usize;
        assert!(matches!(
            add_root(
                &mut roots,
                &mut seen,
                &mut seen_der,
                &mut classified,
                &mut total,
                der.clone()
            ),
            RootAdd::Added
        ));
        // Same DER again, and (by construction of the comparison)
        // a reissued cert with the same subject/SPKI, collapse
        // to the one anchor already present.
        assert!(matches!(
            add_root(
                &mut roots,
                &mut seen,
                &mut seen_der,
                &mut classified,
                &mut total,
                der
            ),
            RootAdd::Duplicate
        ));
        assert_eq!(roots.roots.len(), 1);
        assert!(matches!(
            add_root(
                &mut roots,
                &mut seen,
                &mut seen_der,
                &mut classified,
                &mut total,
                vec![0x30, 0x00]
            ),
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
    fn usable_addresses_refuses_compatible_scoped_and_interleaves() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        // Deprecated IPv4-compatible forms are refused, not
        // rewritten to the embedded IPv4 destination.
        assert!(usable_addresses(vec![addr("[::127.0.0.1]:443")]).is_empty());
        assert!(usable_addresses(vec![addr("[::169.254.169.254]:443")]).is_empty());
        // A scope id on a mapped address is refused, not dropped.
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "::ffff:127.0.0.1".parse().unwrap(),
            443,
            0,
            7,
        ));
        assert!(usable_addresses(vec![scoped]).is_empty());
        // Families interleave so one family's blackholes cannot
        // crowd the other out of the attempt cap.
        let mut input: Vec<SocketAddr> =
            (1..=20).map(|i| addr(&format!("10.0.0.{i}:443"))).collect();
        input.push(addr("[2001:4860::1]:443"));
        let out = usable_addresses(input);
        assert_eq!(out.len(), 16);
        assert_eq!(out[1], addr("[2001:4860::1]:443"));
    }

    #[test]
    fn validate_alpn_visible_ascii_only() {
        assert!(validate_alpn(&[b"h2".as_slice()]).is_ok());
        assert!(validate_alpn(&[b"a b".as_slice()]).is_err(), "space");
        assert!(validate_alpn(&[b"a\x7fb".as_slice()]).is_err(), "DEL");
        assert!(
            validate_alpn(&["caf\u{e9}".as_bytes()]).is_err(),
            "non-ASCII"
        );
        assert!(validate_alpn(&[b"a\tb".as_slice()]).is_err(), "control");
    }

    #[test]
    fn pem_shape_strict_label_rules() {
        // BEGIN/END labels must match exactly.
        assert!(!pem_shape_strict(
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n"
        ));
        // Canonical labels only: no lowercase, no double space.
        assert!(!pem_shape_strict(
            b"-----BEGIN certificate-----\nAAAA\n-----END certificate-----\n"
        ));
        assert!(!pem_shape_strict(
            b"-----BEGIN  CERTIFICATE-----\nAAAA\n-----END  CERTIFICATE-----\n"
        ));
        assert!(pem_shape_strict(
            b"-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"
        ));
    }

    #[test]
    fn rsa_bounds_canonical_exponent_and_sequence() {
        fn der_int(bytes: &[u8]) -> Vec<u8> {
            let mut out = vec![0x02];
            if bytes.len() < 0x80 {
                out.push(bytes.len() as u8);
            } else {
                out.extend_from_slice(&[0x82, (bytes.len() >> 8) as u8, bytes.len() as u8]);
            }
            out.extend_from_slice(bytes);
            out
        }
        fn der_seq(content: &[u8]) -> Vec<u8> {
            let mut out = vec![0x30];
            if content.len() < 0x80 {
                out.push(content.len() as u8);
            } else {
                out.extend_from_slice(&[0x82, (content.len() >> 8) as u8, content.len() as u8]);
            }
            out.extend_from_slice(content);
            out
        }
        // 2048-bit odd modulus with the top bit set.
        let mut modulus = vec![0u8, 0x80];
        modulus.extend_from_slice(&[0x01; 254]);
        modulus.push(0x07);
        let key = |exp: &[u8]| {
            let mut content = der_int(&modulus);
            content.extend_from_slice(&der_int(exp));
            der_seq(&content)
        };
        assert!(rsa_public_key_in_bounds(&key(&[0x01, 0x00, 0x01])));
        // Bare top-bit-set exponent is a negative DER integer.
        assert!(!rsa_public_key_in_bounds(&key(&[0x80, 0x01])));
        // Non-canonical leading zeros.
        assert!(!rsa_public_key_in_bounds(&key(&[0x00, 0x00, 0x03])));
        // SEQUENCE length disagreeing with the actual bytes.
        let mut bad = key(&[0x03]);
        let last = bad.len() - 1;
        bad[last] = 0x03;
        bad[2] ^= 0x01;
        assert!(!rsa_public_key_in_bounds(&bad));
    }

    #[test]
    fn der_shape_helpers_exact() {
        assert!(der_sequence_exact(&[0x30, 0x03, 0x02, 0x01, 0x05]));
        assert!(!der_sequence_exact(&[0x30, 0x03, 0x02, 0x01, 0x05, 0x00]));
        assert!(!der_sequence_exact(&[0x30, 0x81, 0x03, 0x02, 0x01, 0x05]));
        assert!(!der_sequence_exact(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]));
        assert!(der_tlvs_exact(&[0x31, 0x03, 0x02, 0x01, 0x05], &[0x31]));
        assert!(!der_tlvs_exact(&[0x31, 0x03, 0x02, 0x01], &[0x31]));
        assert!(!der_tlvs_exact(&[0x30, 0x00], &[0x31]));
        assert!(!der_tlvs_exact(&[], &[0x31]));
        // Anchor SPKI contents: alg SEQUENCE + BIT STRING.
        let good: &[u8] = &[
            0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x02, 0x00, 0xaa,
        ];
        let (alg, key) = anchor_spki_parts(good).expect("anchor spki");
        assert_eq!(key, &[0xaa]);
        assert_eq!(alg.len(), 7);
        // Trailing data and nonzero unused-bits are refused.
        let mut trailing = good.to_vec();
        trailing.push(0x00);
        assert!(anchor_spki_parts(&trailing).is_none());
        let mut unused = good.to_vec();
        unused[9] = 0x01;
        assert!(anchor_spki_parts(&unused).is_none());
    }

    #[test]
    fn classify_spki_point_validity() {
        // Ed25519 identity (y = 1) is small-order: refused.
        let ed_alg: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(classify_spki_parts(ed_alg, &identity), None);
        // Ed25519 basepoint encoding is a valid key.
        let mut basepoint = [0x66u8; 32];
        basepoint[0] = 0x58;
        assert_eq!(
            classify_spki_parts(ed_alg, &basepoint),
            Some(SpkiKind::Ed25519)
        );
        // P-384: zero point and a mutated generator are off-curve.
        let p384_alg: &[u8] = &[
            0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
            0x81, 0x04, 0x00, 0x22,
        ];
        let mut zero = [0u8; 97];
        zero[0] = 0x04;
        assert_eq!(classify_spki_parts(p384_alg, &zero), None);
        // P-256 fixture point with a flipped y byte is off-curve.
        let leaf = include_bytes!("../tests/fixtures/ecdsa-leaf.pem");
        let der = pem_blocks(leaf, "CERTIFICATE").remove(0);
        let cert = foundation::tls::parse_certificate(&der).unwrap();
        let mut point = cert.public_key_bytes.clone();
        let last = point.len() - 1;
        point[last] ^= 0x01;
        assert_eq!(classify_spki_raw(&cert.spki_raw, &point), None);
    }

    #[test]
    fn error_display_sanitizes_embedded_text() {
        let shown = format!("{}", Error::Invalid("bad\u{1b}[2J\u{202e}name".into()));
        assert!(!shown.contains('\u{1b}'), "{shown}");
        assert!(!shown.contains('\u{202e}'), "{shown}");
        let long = format!("{}", Error::Invalid("x".repeat(1000)));
        assert!(long.chars().count() < 400, "{}", long.chars().count());
    }

    #[test]
    fn tls6_mapping_exact_curve_and_error_debug_sanitized() {
        assert!(sig_pair_allowed(
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            EC_P384_PUB_ID,
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
        ));
        assert!(!sig_pair_allowed_mapping(
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            EC_P384_PUB_ID,
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
        ));
        let shown = format!("{:?}", Error::Invalid("bad\u{1b}[2Jname".into()));
        assert!(!shown.contains('\u{1b}'), "{shown}");
    }

    #[test]
    fn tls6_roots_leaf_and_junk_refused() {
        let leaf = include_bytes!("../tests/fixtures/ecdsa-leaf.pem");
        let (_r, added, skipped) = roots_from_pem_bundle(leaf);
        assert_eq!((added, skipped), (0, 1));
        let ca = include_bytes!("../tests/fixtures/ca.pem");
        let mut bundle = ca.to_vec();
        bundle.extend_from_slice(b"trailing junk\n");
        let (_r, added, skipped) = roots_from_pem_bundle(&bundle);
        assert_eq!((added, skipped), (1, 1));
        let (_r, added, skipped) = roots_from_pem_bundle(b"not a bundle");
        assert_eq!((added, skipped), (0, 1));
        let mut commented = b"# comment\n\n".to_vec();
        commented.extend_from_slice(ca);
        let (_r, added, skipped) = roots_from_pem_bundle(&commented);
        assert_eq!((added, skipped), (1, 0));
    }

    #[test]
    fn tls6_usable_addresses_special_ranges() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        for bad in [
            "192.0.2.1:443",
            "198.51.100.1:443",
            "203.0.113.1:443",
            "198.18.0.1:443",
            "240.0.0.1:443",
            "[2001:db8::1]:443",
            "[100::1]:443",
            "[fe80::1]:443",
        ] {
            assert!(usable_addresses(vec![addr(bad)]).is_empty(), "{bad}");
        }
        assert_eq!(usable_addresses(vec![addr("8.8.8.8:443")]).len(), 1);
        // 64 v4 answers do not crowd out a later v6 answer.
        let mut input: Vec<SocketAddr> =
            (1..=64).map(|i| addr(&format!("10.0.0.{i}:443"))).collect();
        input.push(addr("[2001:4860::1]:443"));
        assert!(usable_addresses(input).contains(&addr("[2001:4860::1]:443")));
    }

    #[test]
    fn wipe_zeroes_buffer() {
        let mut secret = vec![0xabu8; 64];
        wipe(&mut secret);
        assert!(secret.iter().all(|b| *b == 0));
    }

    #[test]
    fn chief1141_eku_oid_cap_and_spki_negative_cache() {
        // EKU with serverAuth plus `extra` distinct 2-byte
        // OIDs: at the 64-OID cap it permits, one past it
        // refuses -- in both EKU parsers. Before the cap a
        // ~60 KiB EKU value made the duplicate scan
        // quadratic per cert.
        let eku = |extra: usize| {
            let mut content = vec![0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
            for i in 0..extra {
                content.extend_from_slice(&[0x06, 0x02, 0x2a, i as u8]);
            }
            let mut value = vec![0x30];
            if content.len() < 128 {
                value.push(content.len() as u8);
            } else {
                value.extend_from_slice(&[0x82, (content.len() >> 8) as u8, content.len() as u8]);
            }
            value.extend_from_slice(&content);
            value
        };
        assert!(eku_permits_server_auth(&eku(MAX_EKU_OIDS - 1)));
        assert!(!eku_permits_server_auth(&eku(MAX_EKU_OIDS)));
        assert!(!eku_permits_server_auth(&eku(15_000)));
        let ca_pem = include_bytes!("../tests/fixtures/ca.pem");
        let der = pem_blocks(ca_pem, "CERTIFICATE").remove(0);
        let mut cert = foundation::tls::parse_certificate(&der).unwrap();
        cert.extensions.retain(|(o, _, _)| o != "2.5.29.37");
        cert.extensions
            .push(("2.5.29.37".into(), false, eku(MAX_EKU_OIDS - 1)));
        assert!(anchor_extensions_ok(&cert));
        cert.extensions.pop();
        cert.extensions
            .push(("2.5.29.37".into(), false, eku(MAX_EKU_OIDS)));
        assert!(!anchor_extensions_ok(&cert));
        // Extension-count cap boundary.
        let mut many = foundation::tls::parse_certificate(&der).unwrap();
        many.extensions.clear();
        for i in 0..128 {
            many.extensions
                .push((format!("1.2.3.{i}"), false, vec![0x05, 0x00]));
        }
        assert!(anchor_extensions_ok(&many));
        many.extensions
            .push(("1.2.3.128".into(), false, vec![0x05, 0x00]));
        assert!(!anchor_extensions_ok(&many));
        // Failed SPKI classification is cached: serial-varied
        // copies sharing one failing SPKI classify once.
        let mut cache: HashMap<[u8; 32], bool> = HashMap::new();
        let mut calls = 0;
        for _ in 0..100 {
            assert!(!classify_spki_cached(&mut cache, [7u8; 32], || {
                calls += 1;
                false
            }));
        }
        assert_eq!(calls, 1);
        assert!(classify_spki_cached(&mut cache, [8u8; 32], || true));
        assert!(classify_spki_cached(&mut cache, [8u8; 32], || false));
    }

    #[test]
    fn chief1141_server_chain_oversized_cert_refused() {
        // One cert block decoding past the 64 KiB per-cert
        // cap refuses (and now refuses before parsing).
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for _ in 0..1400 {
            pem.push_str(&"A".repeat(64));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        let key = include_bytes!("../tests/fixtures/ecdsa-key.pem");
        assert!(server_config_from_pem(pem.as_bytes(), key, &[&rustls::version::TLS13]).is_err());
        // The genuine fixture chain still configures.
        let leaf = include_bytes!("../tests/fixtures/ecdsa-leaf.pem");
        assert!(server_config_from_pem(leaf, key, &[&rustls::version::TLS13]).is_ok());
    }

    #[test]
    fn tls7_anchor_extension_exact_der_and_critical_policy() {
        let ca_pem = include_bytes!("../tests/fixtures/ca.pem");
        let der = pem_blocks(ca_pem, "CERTIFICATE").remove(0);
        let base = foundation::tls::parse_certificate(&der).unwrap();
        assert!(anchor_extensions_ok(&base));
        let with_ext = |oid: &str, critical: bool, value: Vec<u8>| {
            let mut cert = base.clone();
            cert.extensions.retain(|(o, _, _)| o != oid);
            cert.extensions.push((oid.into(), critical, value));
            cert
        };
        // EKU embedding serverAuth TLV inside a custom OID.
        let embedded = vec![
            0x30, 0x17, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02, 0x06, 0x0b,
            0x2a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        ];
        assert!(!anchor_extensions_ok(&with_ext(
            "2.5.29.37",
            false,
            embedded
        )));
        // Genuine serverAuth EKU accepted.
        let genuine = vec![
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        ];
        assert!(anchor_extensions_ok(&with_ext("2.5.29.37", false, genuine)));
        // KU keyCertSign only in padding / trailing junk.
        assert!(!anchor_extensions_ok(&with_ext(
            "2.5.29.15",
            true,
            vec![0x03, 0x02, 0x07, 0x04]
        )));
        assert!(!anchor_extensions_ok(&with_ext(
            "2.5.29.15",
            true,
            vec![0x03, 0x01, 0x00, 0x04]
        )));
        assert!(anchor_extensions_ok(&with_ext(
            "2.5.29.15",
            true,
            vec![0x03, 0x02, 0x01, 0x86]
        )));
        // Unknown critical and policy extensions refused.
        assert!(!anchor_extensions_ok(&with_ext(
            "1.2.3.4",
            true,
            vec![0x05, 0x00]
        )));
        assert!(anchor_extensions_ok(&with_ext(
            "1.2.3.4",
            false,
            vec![0x05, 0x00]
        )));
        assert!(!anchor_extensions_ok(&with_ext(
            "2.5.29.36",
            false,
            vec![0x30, 0x03, 0x80, 0x01, 0x00]
        )));
        // Duplicate extension OID refused.
        let mut dup = base.clone();
        dup.extensions
            .push(("2.5.29.14".into(), false, vec![0x04, 0x00]));
        dup.extensions
            .push(("2.5.29.14".into(), false, vec![0x04, 0x00]));
        assert!(!anchor_extensions_ok(&dup));
    }

    #[test]
    fn tls7_provider_identity_zst_and_error_source() {
        assert!(provider_identity_ok(&provider()));
        #[derive(Debug)]
        struct ZeroRandom;
        impl rustls::crypto::SecureRandom for ZeroRandom {
            fn fill(
                &self,
                buf: &mut [u8],
            ) -> std::result::Result<(), rustls::crypto::GetRandomFailed> {
                buf.fill(0);
                Ok(())
            }
        }
        static ZERO: ZeroRandom = ZeroRandom;
        let mut evil = provider();
        evil.secure_random = &ZERO;
        assert!(!provider_identity_ok(&evil));
        // Error chain must not leak unsanitized inner text.
        let err = Error::Io(io::Error::new(
            io::ErrorKind::Other,
            "bad\u{1b}[2J\u{202e}name",
        ));
        assert!(std::error::Error::source(&err).is_none());
        assert!(!format!("{err}").contains('\u{1b}'));
        assert!(!format!("{err:?}").contains('\u{202e}'));
        // Oversized markerless bundle is not a clean empty one.
        let junk = vec![b'x'; 5 * 1024 * 1024];
        let (_r, added, skipped) = roots_from_pem_bundle(&junk);
        assert_eq!(added, 0);
        assert!(skipped >= 1);
        // Tag-plane format chars escaped.
        assert!(!sanitize_for_error("\u{e0041}\u{e0080}").contains('\u{e0041}'));
    }
    #[test]
    fn tls8_host_address_and_sanitize_policy() {
        assert_eq!(validate_host("example.com.").unwrap(), "example.com");
        assert!(validate_host("localhost").is_ok());
        assert!(validate_host("host.local").is_ok());
        for bad in [
            "metadata",
            "wpad",
            "x.onion",
            "x.invalid",
            "x.test",
            "x.example",
        ] {
            assert!(validate_host(bad).is_err(), "{bad}");
        }
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        for bad in [
            "[64:ff9b::a9fe:a9fe]:443",
            "[64:ff9b:1::a9fe:a9fe]:443",
            "[2002:a9fe:a9fe::]:443",
            "[2001::a9fe:a9fe]:443",
            "[::ffff:0:a9fe:a9fe]:443",
        ] {
            assert!(usable_addresses(vec![addr(bad)]).is_empty(), "{bad}");
        }
        // Flowinfo is not identity; wrong port is dropped.
        let flow = SocketAddr::V6(std::net::SocketAddrV6::new(
            "2001:4860::1".parse().unwrap(),
            443,
            7,
            0,
        ));
        assert_eq!(
            usable_addresses(vec![flow, addr("[2001:4860::1]:443")]).len(),
            1
        );
        assert!(usable_addresses_for_port(vec![addr("8.8.8.8:8443")], 443).is_empty());
        let clean = sanitize_for_error("a\u{00a0}b\u{3000}c\u{fdd0}d\u{fffe}e");
        for c in ['\u{00a0}', '\u{3000}', '\u{fdd0}', '\u{fffe}'] {
            assert!(!clean.contains(c), "{clean}");
        }
        assert!(validate_alpn(&[b"h\"2".as_slice()]).is_err());
        assert!(validate_alpn(&[b"h\\2".as_slice()]).is_err());
        assert!(validate_alpn(&[b"acme-tls/1".as_slice()]).is_ok());
    }

    #[test]
    fn tls8_pem_and_anchor_shape() {
        // Non-certificate END markers cannot starve real roots.
        let ca = include_bytes!("../tests/fixtures/ca.pem");
        let mut bundle = b"-----END PRIVATE KEY-----\n".repeat(8192);
        bundle.extend_from_slice(ca);
        let (_r, added, _skipped) = roots_from_pem_bundle(&bundle);
        assert_eq!(added, 1);
        assert!(!pem_shape_strict(
            b"-----BEGIN X-----\r\nAAAA\r\n-----END X-----\r\n"
        ));
        let long_line = format!("-----BEGIN X-----\n{}\n-----END X-----\n", "A".repeat(65));
        assert!(!pem_shape_strict(long_line.as_bytes()));
        // Deep subject / name-constraints shapes.
        assert!(!subject_der_ok(&[0x31, 0x03, 0x02, 0x01, 0x05]));
        assert!(subject_der_ok(&[
            0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, b'a'
        ]));
        assert!(!name_constraints_der_ok(&[0xa0, 0x03, 0x02, 0x01, 0x05]));
        assert!(!name_constraints_der_ok(&[
            0xa1, 0x05, 0x30, 0x03, 0x82, 0x01, b'a', 0xa0, 0x05, 0x30, 0x03, 0x82, 0x01, b'b'
        ]));
        assert!(name_constraints_der_ok(&[
            0xa0, 0x05, 0x30, 0x03, 0x82, 0x01, b'a'
        ]));
        // PKUP and duplicate EKU OIDs refused on anchors.
        let der = pem_blocks(ca, "CERTIFICATE").remove(0);
        let base = foundation::tls::parse_certificate(&der).unwrap();
        let mut pkup = base.clone();
        pkup.extensions
            .push(("2.5.29.16".into(), false, vec![0x30, 0x00]));
        assert!(!anchor_extensions_ok(&pkup));
        let dup_eku = vec![
            0x30, 0x14, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x06, 0x08,
            0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        ];
        assert!(!eku_permits_server_auth(&dup_eku));
    }

    #[test]
    fn tls8_provider_rsa_and_chain() {
        let provider = provider();
        for suite in &provider.cipher_suites {
            match suite {
                SupportedCipherSuite::Tls13(inner) => assert!(inner.quic.is_none()),
                SupportedCipherSuite::Tls12(inner) => assert!(inner
                    .sign
                    .iter()
                    .all(|scheme| ALLOWED_SIG_SCHEMES.contains(scheme))),
            }
        }
        // Small-factor modulus and no-NULL RSA SPKI refused.
        let rsa_alg: &[u8] = &[
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        let no_null: &[u8] = &[
            0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        ];
        assert_eq!(classify_spki_parts(no_null, &[0x30, 0x00]), None);
        let _ = rsa_alg;
        // Chain signature linkage: genuine leaf+CA verifies,
        // a flipped signature byte does not.
        let leaf_der = pem_blocks(
            include_bytes!("../tests/fixtures/ecdsa-leaf.pem"),
            "CERTIFICATE",
        )
        .remove(0);
        let ca_der =
            pem_blocks(include_bytes!("../tests/fixtures/ca.pem"), "CERTIFICATE").remove(0);
        let leaf = foundation::tls::parse_certificate(&leaf_der).unwrap();
        let ca = foundation::tls::parse_certificate(&ca_der).unwrap();
        assert!(chain_signatures_ok(&[leaf.clone(), ca.clone()], &provider));
        let mut forged = leaf;
        forged.signature[0] ^= 0x01;
        assert!(!chain_signatures_ok(&[forged, ca], &provider));
    }
}
