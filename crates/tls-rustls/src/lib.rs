//! Quarantined rustls TLS prototype (ADR 0002 migration step 2).
//!
//! **This is not the shipped TLS path.** CrabbyFiles still connects
//! with our own TLS 1.3 client (`foundation::tls_client`) in every
//! default build. No shipped crate depends on this crate, it is
//! excluded from the shipped workspace (own `Cargo.lock`), and
//! without the
//! non-default `prototype` feature it compiles to the stub below
//! and pulls in no dependencies at all.
//!
//! With `--features prototype`, this crate wires rustls
//! (`default-features = false`, so no aws-lc-rs/ring; the
//! `custom-provider` feature makes any implicit default provider a
//! hard error) to the pure-Rust `rustls-rustcrypto`
//! `CryptoProvider` (RustCrypto/dalek primitives — the same
//! primitive families migration step 1 already adopted behind
//! `foundation`'s APIs). The point is evaluation: interop,
//! dependency-tree, and maturity evidence for the step-2 decision,
//! recorded in `docs/RUSTLS_PROTOTYPE.md` and
//! `docs/DEPENDENCY_AUDIT.md`.
//!
//! Honest status: `rustls-rustcrypto` 0.1.0-pre.0 is a pre-release
//! whose README says "DO NOT USE THIS IN PRODUCTION", and neither
//! it nor the provider glue has had an outside security audit.
//! Do not route real traffic through this crate until the gates in
//! `docs/RUSTLS_PROTOTYPE.md` are met and the default is flipped
//! deliberately. No revocation (CRL/OCSP) or CT checking is
//! performed; a revoked-but-unexpired leaf is accepted. That
//! is a prototype limit to close before any step-2 switch,
//! not a property to inherit silently. Anchor validity is
//! checked at conversion time only (webpki anchors carry no
//! expiry), so a long-lived root store can age out; RSA
//! moduli are trial-divided for small factors but a prime
//! modulus is not detected.

/// Whether the real rustls prototype is compiled in. `false` in
/// every default build; the shipped app never enables it.
pub const PROTOTYPE_ENABLED: bool = cfg!(feature = "prototype");

#[cfg(feature = "prototype")]
mod imp;

#[cfg(feature = "prototype")]
pub use imp::{
    client_config, client_config_with_versions, confidentiality_limit, connect, connect_over,
    connect_with_timeout, provider, roots_from_foundation, roots_from_foundation_checked,
    roots_from_pem_bundle, server_config_from_pem, system_roots, Error, PrototypeTlsStream, Result,
    DEFAULT_HANDSHAKE_TIMEOUT,
};

/// Re-exported so callers/tests can name protocol versions without
/// taking their own rustls dependency.
#[cfg(feature = "prototype")]
pub use rustls::version::{TLS12, TLS13};
#[cfg(feature = "prototype")]
pub use rustls::SupportedProtocolVersion;

#[cfg(test)]
mod tests {
    use super::PROTOTYPE_ENABLED;

    #[test]
    fn prototype_flag_matches_feature() {
        // The default build must be the stub: the prototype may
        // never turn itself on.
        #[cfg(not(feature = "prototype"))]
        assert!(!PROTOTYPE_ENABLED);
        #[cfg(feature = "prototype")]
        assert!(PROTOTYPE_ENABLED);
    }
}
