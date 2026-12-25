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
use std::fmt;
use std::io::{self, Read, Write};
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
pub fn provider() -> CryptoProvider {
    let mut provider = rustls_rustcrypto::provider();
    provider.cipher_suites = corrected_suites();
    provider
}

/// Build a rustls root store from a PEM bundle. Returns the store
/// plus (added, skipped) counts; unparseable blocks are skipped,
/// mirroring `foundation::tls_client::RootStore::add_pem_bundle`.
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
    for der in pem_blocks(pem, "CERTIFICATE").into_iter().take(2048) {
        if added >= 512 || der.len() > 64 * 1024 {
            continue;
        }
        if matches!(add_root(&mut roots, der), RootAdd::Added) {
            added += 1;
        }
    }
    (roots, added, markers.saturating_sub(added))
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

fn add_root(roots: &mut RootCertStore, der: Vec<u8>) -> RootAdd {
    if roots.add(CertificateDer::from(der)).is_err() {
        return RootAdd::Invalid;
    }
    let (existing, new) = roots.roots.split_at(roots.roots.len() - 1);
    let new = &new[0];
    let duplicate = existing.iter().any(|anchor| {
        anchor.subject.as_ref() == new.subject.as_ref()
            && anchor.subject_public_key_info.as_ref() == new.subject_public_key_info.as_ref()
            && anchor.name_constraints.as_ref().map(|c| c.as_ref())
                == new.name_constraints.as_ref().map(|c| c.as_ref())
    });
    if duplicate {
        roots.roots.pop();
        RootAdd::Duplicate
    } else {
        RootAdd::Added
    }
}

/// Convert our own TLS client's root store, so the prototype trusts
/// exactly the same anchors as the shipped path (parity is the
/// point of the evaluation).
pub fn roots_from_foundation(store: &RootStore) -> (RootCertStore, usize, usize) {
    let (roots, added, skipped, _truncated) = roots_from_foundation_inner(store);
    (roots, added, skipped)
}

/// As [`roots_from_foundation`], plus whether the conversion
/// dropped any anchor for a reason other than duplication —
/// i.e. whether the resulting trust set is a partial copy of
/// the input rather than the same anchors.
fn roots_from_foundation_inner(store: &RootStore) -> (RootCertStore, usize, usize, bool) {
    let mut roots = RootCertStore::empty();
    let mut added = 0;
    let total = store.certificates().len();
    let mut truncated = total > 2048;
    for cert in store.certificates().iter().take(2048) {
        if cert.raw.len() > 64 * 1024 {
            truncated = true;
            continue;
        }
        match add_root(&mut roots, cert.raw.clone()) {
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
/// time (the provider's `CertifiedKey::from_der` does not check
/// this, so a mismatched pair would otherwise only fail at
/// handshake time, signing with the wrong key). Leaf expiry,
/// SANs, and chain trust are *not* checked: a test server may
/// legitimately serve an expired or untrusted chain to exercise
/// client rejection.
pub fn server_config_from_pem(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Arc<ServerConfig>> {
    validate_versions(versions)?;
    if cert_chain_pem.len() > 1024 * 1024 || key_pem.len() > 256 * 1024 {
        return Err(Error::Invalid("PEM input oversized".into()));
    }
    let certs: Vec<CertificateDer<'static>> = pem_blocks(cert_chain_pem, "CERTIFICATE")
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    if certs.is_empty()
        || certs.len() > 16
        || certs.iter().any(|c| c.len() > 64 * 1024)
        || certs
            .iter()
            .enumerate()
            .any(|(i, c)| certs[..i].contains(c))
        // Malformed blocks pem_blocks dropped must not vanish,
        // and no other block type may ride along: every PEM
        // block marker in the input (a private key in the chain
        // file included) must yield exactly one cert.
        || pem_block_markers(cert_chain_pem) != certs.len()
        // rustls does not parse intermediates at config time;
        // a junk extra cert would otherwise be served as-is.
        || certs
            .iter()
            .any(|c| foundation::tls::parse_certificate(c.as_ref()).is_err())
    {
        return Err(Error::Invalid("cert chain size out of bounds".into()));
    }
    // Exactly one private-key block: ambiguity about which key
    // is in use is a fail-closed error, not first-wins.
    let mut keys: Vec<(&str, Vec<u8>)> = ["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"]
        .iter()
        .flat_map(|label| {
            pem_blocks(key_pem, label)
                .into_iter()
                .map(move |der| (*label, der))
        })
        .collect();
    // Encrypted or malformed key blocks are invisible to
    // pem_blocks, and so is any other block type (a certificate
    // in the key file, an indented ENCRYPTED PRIVATE KEY the
    // line-anchored scan used to miss): the input must contain
    // exactly one PEM block marker pair, for the one usable
    // key. Anything else is ambiguity and fails closed.
    if keys.len() != 1 || pem_block_markers(key_pem) != 1 {
        for (_, k) in &mut keys {
            k.iter_mut().for_each(|b| *b = 0);
        }
        return Err(Error::Invalid(
            "expected exactly one private key block".into(),
        ));
    }
    let (label, key) = keys.remove(0);
    // The PEM label must agree with the DER format rustls
    // detects; a mislabelled key is ambiguity, not a repair job.
    let format_ok = match PrivateKeyDer::try_from(key.as_slice()) {
        Ok(PrivateKeyDer::Pkcs8(_)) => label == "PRIVATE KEY",
        Ok(PrivateKeyDer::Sec1(_)) => label == "EC PRIVATE KEY",
        Ok(PrivateKeyDer::Pkcs1(_)) => label == "RSA PRIVATE KEY",
        _ => false,
    };
    if !format_ok {
        let mut key = key;
        key.iter_mut().for_each(|b| *b = 0);
        return Err(Error::Invalid(
            "private key label does not match key format".into(),
        ));
    }
    // Clone the owned key out of our buffer, then wipe our
    // copy: the PEM-decoded secret should not linger in freed
    // heap beyond the copy rustls itself holds.
    let owned_key = PrivateKeyDer::try_from(key.as_slice()).map(|k| k.clone_key());
    let mut key = key;
    key.iter_mut().for_each(|b| *b = 0);
    let owned_key = owned_key.map_err(|e| Error::Invalid(e.to_string()))?;
    verify_key_matches_leaf(certs[0].as_ref(), &owned_key)?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(certs, owned_key)?;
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
    // as on the client: no secret extraction, no key logging.
    config.ignore_client_order = true;
    config.require_ems = true;
    config.enable_secret_extraction = false;
    config.key_log = Arc::new(rustls::NoKeyLog {});
    Ok(Arc::new(config))
}

/// Prove the private key belongs to the leaf certificate by
/// signing a fixed, domain-separated message (bound to the
/// leaf SPKI) and verifying it under the leaf public key with
/// the provider's own verification algorithms.
/// `SigningKey::public_key` is not implemented by
/// rustls-rustcrypto, so a direct SPKI comparison is not
/// available; sign/verify is the binding proof that remains.
/// The message is internal and fixed, so this is not a signing
/// oracle for caller-chosen data.
fn verify_key_matches_leaf(leaf_der: &[u8], key: &PrivateKeyDer<'static>) -> Result<()> {
    use rustls::SignatureScheme;
    let leaf = foundation::tls::parse_certificate(leaf_der)
        .map_err(|_| Error::Invalid("leaf certificate does not parse".into()))?;
    let provider = provider();
    let signing = provider
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|_| {
            Error::Invalid("private key is not supported by the prototype provider".into())
        })?;
    let signer = signing
        .choose_scheme(&[
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
        ])
        .ok_or_else(|| Error::Invalid("private key offers no supported signature scheme".into()))?;
    let scheme = signer.scheme();
    let mut message = b"crabby-tls-rustls server key binding check\0".to_vec();
    message.extend_from_slice(&leaf.spki_raw);
    let signature = signer
        .sign(&message)
        .map_err(|_| Error::Invalid("private key cannot sign".into()))?;
    let verified = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(candidate, _)| *candidate == scheme)
        .is_some_and(|(_, algorithms)| {
            algorithms.iter().any(|algorithm| {
                algorithm
                    .verify_signature(&leaf.public_key_bytes, &message, &signature)
                    .is_ok()
            })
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

    /// Send `close_notify` and half-close the TCP connection,
    /// matching `foundation::tls_client::TlsStream::shutdown`.
    /// Note the read side is stricter than the shipped client:
    /// rustls reports EOF without `close_notify` as an
    /// `UnexpectedEof` error, not a clean EOF, so truncation
    /// cannot be mistaken for a complete response.
    pub fn shutdown(&mut self) -> Result<()> {
        self.inner.conn.send_close_notify();
        // Bounded: a peer that never reads must not wedge
        // shutdown forever on a blocking socket. Zero-progress
        // writes are capped too (a write returning Ok(0) with
        // data still pending would otherwise spin), and the
        // socket shutdown is attempted even if flushing the
        // close_notify fails.
        let flush = (|| -> io::Result<()> {
            self.inner
                .sock
                .set_write_timeout(Some(Duration::from_secs(5)))?;
            let mut written = 0usize;
            let mut stalled = 0usize;
            while self.inner.conn.wants_write() {
                let n = self.inner.conn.write_tls(&mut self.inner.sock)?;
                written += n;
                stalled = if n == 0 { stalled + 1 } else { 0 };
                if written > 64 * 1024 || stalled > 100 {
                    break;
                }
            }
            Ok(())
        })();
        let shut = self.inner.sock.shutdown(std::net::Shutdown::Both);
        flush?;
        shut?;
        Ok(())
    }
}

impl Read for PrototypeTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for PrototypeTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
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

/// [`connect`] with an explicit overall deadline covering DNS
/// resolution results, every TCP connect attempt, and the
/// handshake. A per-read timeout alone lets a trickling peer
/// hold the handshake open indefinitely, one byte per timeout
/// window; the deadline is re-applied as the socket timeout
/// before every handshake I/O step.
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
    let deadline = checked_deadline(timeout)?;
    // Try every resolved address (localhost may resolve to ::1
    // first while the server listens on 127.0.0.1 only), each
    // bounded by the time remaining to the deadline.
    // DNS itself is not deadline-bounded by std; resolved
    // addresses are capped so a hostile answer cannot make us
    // dial unbounded endpoints.
    let resolved: Vec<_> = (host, port).to_socket_addrs()?.take(16).collect();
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
    // Try each address through the full handshake, not just
    // TCP: a stale/wrong service answering on the first address
    // must not mask a good one on the next. Every attempt is
    // verified against the same hostname, so fallback cannot
    // weaken authentication; the shared deadline bounds all.
    let mut last_err: Option<Error> = None;
    for addr in addrs {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(sock) => match handshake_over(sock, host, config.clone(), deadline) {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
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
/// ALPN) are refused before any bytes are sent, and the
/// negotiated version, suite confidentiality limit, peer
/// certificate chain, and ALPN selection are verified after
/// the handshake. What rustls does not expose — the verifier,
/// resumption store, key log, time provider, provider
/// internals, version list, client-auth resolver — cannot be
/// inspected here and remains the caller's responsibility;
/// build the config with [`client_config`] to get the pinned
/// policy for those too.
pub fn connect_over(
    sock: TcpStream,
    server_name: &str,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> Result<PrototypeTlsStream> {
    validate_host(server_name)?;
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
    // A caller-supplied nonblocking socket would make
    // complete_io fail with WouldBlock instead of honouring
    // the deadline; the handshake loop is blocking by design.
    sock.set_nonblocking(false)?;
    let server_name = ServerName::try_from(server_name.to_string())
        .map_err(|_| Error::Invalid("invalid server name".into()))?;
    let conn = ClientConnection::new(config, server_name)?;
    let mut stream = PrototypeTlsStream {
        inner: StreamOwned::new(conn, sock),
    };
    let mut stalled = 0usize;
    while stream.inner.conn.is_handshaking() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "tls handshake deadline exceeded",
            )));
        }
        stream.inner.sock.set_read_timeout(Some(remaining))?;
        stream.inner.sock.set_write_timeout(Some(remaining))?;
        let (read, written) = stream
            .inner
            .conn
            .complete_io(&mut stream.inner.sock)
            .map_err(Error::Io)?;
        // complete_io blocks on the socket, so repeated
        // zero-progress returns mean a stuck state machine,
        // not a slow peer; cap them instead of spinning until
        // the deadline.
        stalled = if read == 0 && written == 0 {
            stalled + 1
        } else {
            0
        };
        if stalled > 100 {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls handshake made no progress",
            )));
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
    if versions.is_empty() || versions.len() > 2 {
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
    let weakened = if !config.check_selected_alpn {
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
    let suite = conn
        .negotiated_cipher_suite()
        .ok_or_else(|| Error::Invalid("no negotiated cipher suite".into()))?;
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
    if let Some(selected) = conn.alpn_protocol() {
        if !offered_alpn.iter().any(|p| p.as_slice() == selected) {
            return Err(Error::Invalid(
                "server selected an ALPN protocol that was not offered".into(),
            ));
        }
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
        let ip = addr.ip();
        let non_unicast = ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast());
        if !non_unicast && !out.contains(&addr) {
            out.push(addr);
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
    matches!(c,
        '\u{00ad}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061c}'
        | '\u{06dd}'
        | '\u{070f}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08e2}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}'
        | '\u{feff}'
        | '\u{fff0}'..='\u{ffff}')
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
        assert!(matches!(add_root(&mut roots, der.clone()), RootAdd::Added));
        // Same DER again, and (by construction of the comparison)
        // a reissued cert with the same subject/SPKI, collapse
        // to the one anchor already present.
        assert!(matches!(add_root(&mut roots, der), RootAdd::Duplicate));
        assert_eq!(roots.roots.len(), 1);
        assert!(matches!(
            add_root(&mut roots, vec![0x30, 0x00]),
            RootAdd::Invalid
        ));
        assert_eq!(roots.roots.len(), 1);
    }

    #[test]
    fn sanitize_for_error_escapes_controls_and_bidi() {
        let dirty = "path\u{1b}[2J\nnext\u{202e}spoof\u{200b}";
        let clean = sanitize_for_error(dirty);
        assert!(!clean.contains('\u{1b}'), "{clean}");
        assert!(!clean.contains('\n'), "{clean}");
        assert!(!clean.contains('\u{202e}'), "{clean}");
        assert!(!clean.contains('\u{200b}'), "{clean}");
        assert!(clean.starts_with("path"), "{clean}");
        let long = sanitize_for_error(&"x".repeat(1000));
        assert!(long.chars().count() <= 257, "{}", long.chars().count());
    }
}
