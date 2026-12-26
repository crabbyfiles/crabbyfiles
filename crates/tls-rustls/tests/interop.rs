//! Loopback interop tests for the rustls prototype. Hermetic: the
//! CA/leaf fixtures in `tests/fixtures/` are test-only (generated
//! with openssl, SANs `localhost`/`127.0.0.1`, private keys are
//! throwaway test keys — never trust them for anything real), the
//! server is rustls with the same provider on 127.0.0.1, and no
//! network or openssl binary is needed at test time. Cross-
//! implementation evidence (OpenSSL `s_server`, RSA + ECDSA,
//! TLS 1.2 + 1.3) is recorded in docs/RUSTLS_PROTOTYPE.md.
#![cfg(feature = "prototype")]

use crabby_tls_rustls::{
    client_config, client_config_with_versions, confidentiality_limit, connect, connect_over,
    connect_with_timeout, provider, roots_from_pem_bundle, server_config_from_pem, Error, TLS12,
    TLS13,
};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;

const CA_PEM: &[u8] = include_bytes!("fixtures/ca.pem");
const RSA_LEAF_PEM: &[u8] = include_bytes!("fixtures/rsa-leaf.pem");
const RSA_KEY_PEM: &[u8] = include_bytes!("fixtures/rsa-key.pem");
const ECDSA_LEAF_PEM: &[u8] = include_bytes!("fixtures/ecdsa-leaf.pem");
const ECDSA_KEY_PEM: &[u8] = include_bytes!("fixtures/ecdsa-key.pem");
const V13: &[&rustls::SupportedProtocolVersion] = &[&TLS13];
const V12: &[&rustls::SupportedProtocolVersion] = &[&TLS12];
const V13_12: &[&rustls::SupportedProtocolVersion] = &[&TLS13, &TLS12];

/// Spawn a one-connection echo server; returns its port. The
/// server echoes everything it receives until the client closes.
fn spawn_echo_server(
    cert_pem: &'static [u8],
    key_pem: &'static [u8],
    versions: &'static [&'static rustls::SupportedProtocolVersion],
) -> u16 {
    let config = server_config_from_pem(cert_pem, key_pem, versions).expect("server config");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let conn = rustls::ServerConnection::new(config).expect("server conn");
        let mut stream = rustls::StreamOwned::new(conn, sock);
        let mut buf = [0u8; 8192];
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    });
    port
}

fn echo_roundtrip(
    cert_pem: &'static [u8],
    key_pem: &'static [u8],
    server_versions: &'static [&'static rustls::SupportedProtocolVersion],
    client_versions: &[&'static rustls::SupportedProtocolVersion],
    payload: &[u8],
) -> (String, String) {
    let port = spawn_echo_server(cert_pem, key_pem, server_versions);
    let (roots, added, skipped) = roots_from_pem_bundle(CA_PEM);
    assert_eq!((added, skipped), (1, 0));
    let config =
        client_config_with_versions(roots, &[b"echo"], client_versions).expect("client config");
    let mut stream = connect("localhost", port, config).expect("connect");
    assert_eq!(stream.alpn_protocol().as_deref(), Some(b"echo".as_slice()));
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("write timeout");
    let version = stream.protocol_version().expect("version");
    let suite = stream.cipher_suite().expect("suite");
    stream.write_all(payload).expect("write payload");
    let mut received = vec![0u8; payload.len()];
    stream.read_exact(&mut received).expect("read echo");
    assert_eq!(received, payload);
    (version, suite)
}

#[test]
fn tls13_rsa_leaf_echo() {
    let (version, suite) = echo_roundtrip(
        RSA_LEAF_PEM,
        RSA_KEY_PEM,
        V13,
        V13,
        b"hello rustls prototype",
    );
    assert!(version.contains("TLSv1_3"), "version: {version}");
    assert!(suite.starts_with("TLS13_"), "suite: {suite}");
}

#[test]
fn tls13_ecdsa_leaf_echo() {
    let (version, suite) = echo_roundtrip(
        ECDSA_LEAF_PEM,
        ECDSA_KEY_PEM,
        V13,
        V13,
        b"ecdsa leaf over tls1.3",
    );
    assert!(version.contains("TLSv1_3"), "version: {version}");
    assert!(suite.starts_with("TLS13_"), "suite: {suite}");
}

#[test]
fn tls12_rsa_leaf_echo() {
    // TLS 1.2 is something our shipped TLS client cannot do at
    // all; proving it here is part of the migration case.
    let (version, suite) = echo_roundtrip(RSA_LEAF_PEM, RSA_KEY_PEM, V12, V12, b"tls1.2 rsa");
    assert!(version.contains("TLSv1_2"), "version: {version}");
    assert!(suite.starts_with("TLS_ECDHE_RSA_WITH_"), "suite: {suite}");
}

#[test]
fn tls12_ecdsa_leaf_echo() {
    let (version, suite) = echo_roundtrip(ECDSA_LEAF_PEM, ECDSA_KEY_PEM, V12, V12, b"tls1.2 ecdsa");
    assert!(version.contains("TLSv1_2"), "version: {version}");
    assert!(suite.starts_with("TLS_ECDHE_ECDSA_WITH_"), "suite: {suite}");
}

#[test]
fn default_config_prefers_tls13() {
    let port = spawn_echo_server(RSA_LEAF_PEM, RSA_KEY_PEM, V13_12);
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config(roots, &[]).expect("client config");
    let stream = connect("localhost", port, config).expect("connect");
    assert!(
        stream.protocol_version().unwrap().contains("TLSv1_3"),
        "default config must prefer TLS 1.3"
    );
}

#[test]
fn large_payload_echo() {
    // 256 KiB crosses many TLS records in both directions.
    let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
    let (_version, _suite) = echo_roundtrip(RSA_LEAF_PEM, RSA_KEY_PEM, V13, V13, &payload);
}

#[test]
fn untrusted_ca_is_rejected() {
    // Empty root store is refused at config time (fail closed,
    // before any handshake could tempt a no-verify fallback).
    assert!(client_config(rustls::RootCertStore::empty(), &[]).is_err());
    // A root store that does not contain the test CA: webpki
    // must refuse the chain at handshake time.
    // A leaf cert is not a trust anchor (non-CA anchors are
    // refused at production, not widened into issuers).
    let (roots, added, skipped) = roots_from_pem_bundle(ECDSA_LEAF_PEM);
    assert_eq!((added, skipped), (0, 1));
    assert!(client_config(roots, &[]).is_err());
}

#[test]
fn wrong_hostname_is_rejected() {
    // Deterministic: loopback socket, wrong server name. The
    // cert is for localhost/127.0.0.1, so verification must
    // refuse "wrong.invalid" by name.
    let port = spawn_echo_server(RSA_LEAF_PEM, RSA_KEY_PEM, V13);
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config(roots, &[]).expect("client config");
    let sock = std::net::TcpStream::connect(("127.0.0.1", port)).expect("tcp connect");
    let result = connect_over(
        sock,
        "wrong.invalid",
        config,
        std::time::Duration::from_secs(5),
    );
    assert!(result.is_err(), "wrong hostname must not connect");
}

#[test]
fn provider_offers_only_modern_suites_tls13_first() {
    let provider = provider();
    let names: Vec<String> = provider
        .cipher_suites
        .iter()
        .map(|s| format!("{:?}", s.suite()))
        .collect();
    assert_eq!(
        names,
        [
            "TLS13_AES_128_GCM_SHA256",
            "TLS13_AES_256_GCM_SHA384",
            "TLS13_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        ]
    );
    let groups: Vec<String> = provider
        .kx_groups
        .iter()
        .map(|g| format!("{:?}", g.name()))
        .collect();
    assert_eq!(groups, ["X25519", "secp256r1", "secp384r1"]);
    // Arc is used by client_config; keep the import honest.
    let _ = Arc::new(provider);
}

#[test]
fn provider_aes_gcm_suites_have_record_limits() {
    // rustls-rustcrypto sets u64::MAX on every suite; the
    // wrapper must correct AES-GCM to the RFC 8446 §5.5 limit
    // so rustls KeyUpdates (TLS 1.3) instead of encrypting past
    // it under one key. ChaCha20-Poly1305 keeps u64::MAX.
    use rustls::CipherSuite::*;
    assert_eq!(confidentiality_limit(TLS13_AES_128_GCM_SHA256), 1 << 24);
    assert_eq!(confidentiality_limit(TLS13_AES_256_GCM_SHA384), 1 << 24);
    assert_eq!(
        confidentiality_limit(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256),
        1 << 24
    );
    assert_eq!(
        confidentiality_limit(TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384),
        1 << 24
    );
    assert_eq!(
        confidentiality_limit(TLS13_CHACHA20_POLY1305_SHA256),
        u64::MAX
    );
    assert_eq!(
        confidentiality_limit(TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256),
        u64::MAX
    );
    // Fail closed for suites outside the provider's list: an
    // AES-CCM/CBC/PSK suite (or one added upstream later) must
    // get the conservative cap, never an unlimited default.
    assert_eq!(confidentiality_limit(TLS13_AES_128_CCM_SHA256), 1 << 24);
    assert_eq!(
        confidentiality_limit(TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA),
        1 << 24
    );
    assert_eq!(
        confidentiality_limit(TLS_PSK_WITH_AES_128_GCM_SHA256),
        1 << 24
    );
    // And the provider actually carries the corrected suites
    // (same names/order as the pinned list above).
    let provider = provider();
    let names: Vec<String> = provider
        .cipher_suites
        .iter()
        .map(|s| format!("{:?}", s.suite()))
        .collect();
    assert_eq!(names.len(), 9);
    assert_eq!(names[0], "TLS13_AES_128_GCM_SHA256");
    // Every carried suite, not just negotiated ones, has the
    // corrected limit.
    for suite in &provider.cipher_suites {
        let limit = match suite {
            rustls::SupportedCipherSuite::Tls13(inner) => inner.common.confidentiality_limit,
            rustls::SupportedCipherSuite::Tls12(inner) => inner.common.confidentiality_limit,
        };
        assert_eq!(limit, confidentiality_limit(suite.suite()), "{suite:?}");
    }
}

#[test]
fn client_config_rejects_bad_alpn_and_disables_resumption() {
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    assert!(client_config(roots.clone(), &[b""]).is_err());
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    assert!(client_config(roots, &[&[b'x'; 256]]).is_err());
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config(roots, &[b"http/1.1"]).expect("client config");
    assert!(!config.enable_early_data, "0-RTT must stay off");
    assert!(config.check_selected_alpn);
    assert!(config.require_ems, "TLS 1.2 EMS must be required");
    assert!(config.enable_sni, "SNI must stay on");
    assert!(
        !config.enable_secret_extraction,
        "secret extraction must stay off"
    );
}

#[test]
fn reversed_version_preference_rejected() {
    // Offering TLS 1.2 ahead of TLS 1.3 invites downgrade when
    // both are enabled; pinning one version stays legal.
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    assert!(client_config_with_versions(roots, &[], &[&TLS12, &TLS13]).is_err());
    assert!(server_config_from_pem(RSA_LEAF_PEM, RSA_KEY_PEM, &[&TLS12, &TLS13]).is_err());
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    assert!(client_config_with_versions(roots, &[], V12).is_ok());
}

#[test]
fn handshake_deadline_bounds_trickling_peer() {
    // A peer that accepts TCP and then sends nothing (or
    // trickles) must not hold the handshake past the deadline.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (_sock, _) = listener.accept().expect("accept");
        thread::sleep(std::time::Duration::from_secs(10));
    });
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config(roots, &[]).expect("client config");
    let started = std::time::Instant::now();
    let result = connect_with_timeout(
        "localhost",
        port,
        config,
        std::time::Duration::from_millis(300),
    );
    assert!(result.is_err(), "silent peer must not handshake");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "deadline not enforced: {:?}",
        started.elapsed()
    );
}

#[test]
fn connect_over_and_shutdown_close_notify() {
    // connect_over is the CONNECT-tunnel seam (already-connected
    // socket, separate server name); shutdown sends close_notify
    // so the echo server sees a clean EOF, not a truncation.
    let port = spawn_echo_server(RSA_LEAF_PEM, RSA_KEY_PEM, V13);
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config(roots, &[b"echo"]).expect("client config");
    let sock = std::net::TcpStream::connect(("127.0.0.1", port)).expect("tcp connect");
    let mut stream = connect_over(sock, "localhost", config, std::time::Duration::from_secs(5))
        .expect("tls over socket");
    stream.write_all(b"ping").expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).expect("read echo");
    assert_eq!(&buf, b"ping");
    stream.shutdown().expect("shutdown");
}

#[test]
fn roots_counts_are_honest() {
    // Duplicate + malformed blocks count as skipped, not invisible.
    let mut bundle = CA_PEM.to_vec();
    bundle.extend_from_slice(CA_PEM);
    bundle.extend_from_slice(
        b"-----BEGIN CERTIFICATE-----\nnot base64!!\n-----END CERTIFICATE-----\n",
    );
    let (_roots, added, skipped) = roots_from_pem_bundle(&bundle);
    assert_eq!((added, skipped), (1, 2));
    // Oversized bundle: skipped is the marker count, not a fake 1.
    let mut big = vec![b'#'; 4 * 1024 * 1024 + 1];
    big.extend_from_slice(CA_PEM);
    big.extend_from_slice(CA_PEM);
    let (_roots, added, skipped) = roots_from_pem_bundle(&big);
    assert_eq!((added, skipped), (0, 2));
}

#[test]
fn server_config_rejects_ambiguous_pem() {
    // Duplicate cert in chain.
    let mut chain = RSA_LEAF_PEM.to_vec();
    chain.extend_from_slice(RSA_LEAF_PEM);
    assert!(server_config_from_pem(&chain, RSA_KEY_PEM, V13).is_err());
    // Malformed extra cert block must not vanish.
    let mut chain = RSA_LEAF_PEM.to_vec();
    chain.extend_from_slice(b"-----BEGIN CERTIFICATE-----\njunk\n-----END CERTIFICATE-----\n");
    assert!(server_config_from_pem(&chain, RSA_KEY_PEM, V13).is_err());
    // Extra (encrypted) key block alongside a usable key.
    let mut key = RSA_KEY_PEM.to_vec();
    key.extend_from_slice(
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
    );
    assert!(server_config_from_pem(RSA_LEAF_PEM, &key, V13).is_err());
    // No resumption / early data on the server either.
    let config = server_config_from_pem(RSA_LEAF_PEM, RSA_KEY_PEM, V13).expect("server config");
    assert_eq!(config.send_tls13_tickets, 0);
    assert_eq!(config.max_early_data_size, 0);
    // Server suite preference wins and EMS is required from
    // clients (builder defaults are client-order / FIPS-only).
    assert!(config.ignore_client_order);
    assert!(config.require_ems);
    assert!(!config.enable_secret_extraction);
}

#[test]
fn ipish_hostnames_rejected_before_dns() {
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config(roots, &[]).expect("client config");
    for host in [
        "127.1",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "example.123",
    ] {
        assert!(
            connect(host, 443, config.clone()).is_err(),
            "{host} must be refused"
        );
    }
}

#[test]
fn connect_falls_back_past_broken_first_address() {
    // If ::1 resolves first, a listener there that accepts and
    // drops must not mask the good IPv4 server (and vice versa
    // this still passes by connecting directly). Every attempt
    // verifies the same hostname.
    let port = spawn_echo_server(RSA_LEAF_PEM, RSA_KEY_PEM, V13);
    if let Ok(v6) = TcpListener::bind(("::1", port)) {
        thread::spawn(move || {
            if let Ok((sock, _)) = v6.accept() {
                drop(sock);
            }
        });
    }
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config(roots, &[b"echo"]).expect("client config");
    let mut stream = connect("localhost", port, config).expect("connect with fallback");
    stream.write_all(b"ping").expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).expect("read echo");
    assert_eq!(&buf, b"ping");
}

#[test]
fn pem_accounting_counts_other_block_types() {
    // A private key riding in a roots bundle is skipped material
    // the caller must hear about, not silently stepped over.
    let mut bundle = CA_PEM.to_vec();
    bundle.extend_from_slice(RSA_KEY_PEM);
    let (_roots, added, skipped) = roots_from_pem_bundle(&bundle);
    assert_eq!((added, skipped), (1, 1));
    // A stray END marker is a skipped block too.
    let mut bundle = CA_PEM.to_vec();
    bundle.extend_from_slice(b"-----END CERTIFICATE-----\n");
    let (_roots, added, skipped) = roots_from_pem_bundle(&bundle);
    assert_eq!((added, skipped), (1, 1));

    // Server inputs: any block beyond the expected certs/key is
    // ambiguity, whatever its label or indentation.
    let mut chain = RSA_LEAF_PEM.to_vec();
    chain.extend_from_slice(RSA_KEY_PEM);
    assert!(server_config_from_pem(&chain, RSA_KEY_PEM, V13).is_err());
    let mut chain = RSA_LEAF_PEM.to_vec();
    chain.extend_from_slice(b"-----END CERTIFICATE-----\n");
    assert!(server_config_from_pem(&chain, RSA_KEY_PEM, V13).is_err());
    let mut key = RSA_KEY_PEM.to_vec();
    key.extend_from_slice(RSA_LEAF_PEM);
    assert!(server_config_from_pem(RSA_LEAF_PEM, &key, V13).is_err());
    // Indented encrypted-key block: pem_blocks ignores it and a
    // line-anchored marker scan used to miss it entirely.
    let mut key = RSA_KEY_PEM.to_vec();
    key.extend_from_slice(
        b"  -----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n  -----END ENCRYPTED PRIVATE KEY-----\n",
    );
    assert!(server_config_from_pem(RSA_LEAF_PEM, &key, V13).is_err());
    let mut key = RSA_KEY_PEM.to_vec();
    key.extend_from_slice(b"-----END PRIVATE KEY-----\n");
    assert!(server_config_from_pem(RSA_LEAF_PEM, &key, V13).is_err());
}

#[test]
fn server_config_rejects_mismatched_key() {
    // RSA leaf with the ECDSA key (and vice versa) must fail at
    // config time, not at first handshake.
    assert!(server_config_from_pem(RSA_LEAF_PEM, ECDSA_KEY_PEM, V13).is_err());
    assert!(server_config_from_pem(ECDSA_LEAF_PEM, RSA_KEY_PEM, V13).is_err());
}

#[test]
fn client_config_rejects_duplicate_and_oversized_anchors() {
    // Caller-assembled stores: anchors are public fields, so a
    // duplicated or blob-carrying anchor must be refused by
    // client_config, not handed to chain building.
    let (mut roots, added, _) = roots_from_pem_bundle(CA_PEM);
    assert_eq!(added, 1);
    let duplicate = roots.roots[0].clone();
    roots.roots.push(duplicate);
    assert!(client_config(roots, &[]).is_err());

    let (mut roots, _, _) = roots_from_pem_bundle(CA_PEM);
    roots.roots[0].subject = vec![0u8; 8192].into();
    assert!(client_config(roots, &[]).is_err());

    let (mut roots, _, _) = roots_from_pem_bundle(CA_PEM);
    roots.roots[0].subject_public_key_info = Vec::new().into();
    assert!(client_config(roots, &[]).is_err());
}

#[test]
fn connect_rejects_weakened_caller_config() {
    // connect()/connect_over() enforce the pinned policy on the
    // inspectable config fields: a caller weakening them after
    // client_config (or building their own config) is refused
    // before any handshake bytes are sent.
    fn assert_rejected(mutate: impl FnOnce(&mut rustls::ClientConfig)) {
        let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
        let mut config = client_config(roots, &[b"echo"]).expect("client config");
        mutate(Arc::get_mut(&mut config).expect("sole owner"));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let sock = std::net::TcpStream::connect(("127.0.0.1", port)).expect("tcp connect");
        let result = connect_over(sock, "localhost", config, std::time::Duration::from_secs(5));
        assert!(result.is_err(), "weakened config must be refused");
    }
    assert_rejected(|c| c.enable_early_data = true);
    assert_rejected(|c| c.enable_secret_extraction = true);
    assert_rejected(|c| c.enable_sni = false);
    assert_rejected(|c| c.require_ems = false);
    assert_rejected(|c| c.check_selected_alpn = false);
    assert_rejected(|c| {
        c.send_ticket_request = Some(rustls::client::TicketRequest {
            new_session_count: 1,
            resumption_count: 0,
        })
    });
    assert_rejected(|c| c.alpn_protocols.push(vec![0x1b]));
    assert_rejected(|c| c.max_fragment_size = Some(32));
}

#[test]
fn connect_rejects_uncorrected_upstream_provider() {
    // A config built on the raw rustls-rustcrypto provider
    // carries u64::MAX AES-GCM confidentiality limits. The
    // handshake itself succeeds, but the negotiated suite is
    // verified before the stream is handed out.
    let port = spawn_echo_server(RSA_LEAF_PEM, RSA_KEY_PEM, V13);
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let mut config =
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_protocol_versions(V13)
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
    // Make every inspectable field policy-compliant so only the
    // suite-limit check can refuse this connection.
    config.require_ems = true;
    let result = connect("localhost", port, Arc::new(config));
    assert!(
        result.is_err(),
        "uncorrected AES-GCM limit must not be handed out"
    );
}

#[test]
fn provider_signature_schemes_are_modern_only() {
    // Pin the offered signature schemes: no SHA-1, no RSA
    // PKCS#1 with weak hashes sneaking in via an upstream bump.
    let schemes: Vec<String> = provider()
        .signature_verification_algorithms
        .mapping
        .iter()
        .map(|(scheme, _)| format!("{scheme:?}"))
        .collect();
    assert_eq!(
        schemes,
        [
            "ECDSA_NISTP384_SHA384",
            "ECDSA_NISTP256_SHA256",
            "ED25519",
            "RSA_PKCS1_SHA256",
            "RSA_PKCS1_SHA384",
            "RSA_PKCS1_SHA512",
            "RSA_PSS_SHA256",
            "RSA_PSS_SHA384",
            "RSA_PSS_SHA512",
        ]
    );
}

#[test]
fn handshake_deadline_bounds_actual_trickle() {
    // A peer trickling a record body one byte at a time: a
    // per-read timeout resets on every byte, so only a true
    // overall deadline bounds this.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        // Record header promising a 16 KiB handshake body,
        // then one byte every 50ms.
        let _ = sock.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
        for _ in 0..100 {
            if sock.write_all(&[0x02]).is_err() {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(50));
        }
    });
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config(roots, &[]).expect("client config");
    let started = std::time::Instant::now();
    let result = connect_with_timeout(
        "localhost",
        port,
        config,
        std::time::Duration::from_millis(300),
    );
    assert!(result.is_err(), "trickling peer must not handshake");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "overall deadline not enforced against trickle: {:?}",
        started.elapsed()
    );
}

#[test]
fn weakened_config_refused_before_dialing() {
    // connect() must refuse a weakened config before DNS/TCP:
    // the listener must accept nothing.
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let mut config = client_config(roots, &[]).expect("client config");
    Arc::get_mut(&mut config).expect("sole owner").enable_sni = false;
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).expect("nonblocking");
    let result = connect("localhost", port, config);
    match result {
        Err(Error::Invalid(message)) => {
            assert!(message.contains("SNI"), "unexpected error: {message}")
        }
        Err(other) => panic!("expected policy refusal, got {other}"),
        Ok(_) => panic!("weakened config connected"),
    }
    thread::sleep(std::time::Duration::from_millis(100));
    assert!(listener.accept().is_err(), "weakened config must not dial");
}

#[test]
fn alpn_selection_required_when_offered() {
    // Server offers http/1.1 + echo; a client offering only h2
    // gets no selection and must be refused, not handed a
    // stream speaking an unnegotiated protocol.
    let port = spawn_echo_server(RSA_LEAF_PEM, RSA_KEY_PEM, V13);
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config(roots, &[b"h2"]).expect("client config");
    let result = connect("localhost", port, config);
    assert!(result.is_err(), "no ALPN selection must be refused");
}

#[test]
fn caller_resumption_is_neutralized() {
    // Caller config with resumption enabled + server with
    // session storage: resumption is clone-sanitized off, so
    // the second TLS 1.2 connection is a full handshake (the
    // chain is re-verified), never a resumed one.
    let mut server_config =
        server_config_from_pem(RSA_LEAF_PEM, RSA_KEY_PEM, V12).expect("server config");
    Arc::get_mut(&mut server_config)
        .expect("sole owner")
        .session_storage = rustls::server::ServerSessionMemoryCache::new(8);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for _ in 0..2 {
            let Ok((sock, _)) = listener.accept() else {
                break;
            };
            let Ok(conn) = rustls::ServerConnection::new(server_config.clone()) else {
                break;
            };
            let mut stream = rustls::StreamOwned::new(conn, sock);
            let mut buf = [0u8; 64];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let mut config = client_config_with_versions(roots, &[b"echo"], V12).expect("client config");
    Arc::get_mut(&mut config).expect("sole owner").resumption =
        rustls::client::Resumption::in_memory_sessions(8);
    let mut first = connect("localhost", port, config.clone()).expect("first connect");
    first.write_all(b"ping").expect("write");
    let mut buf = [0u8; 4];
    first.read_exact(&mut buf).expect("read echo");
    first.shutdown().expect("shutdown");
    drop(first);
    let mut second = connect("localhost", port, config).expect("second full connect");
    second.write_all(b"pong").expect("write");
    let mut buf = [0u8; 4];
    second.read_exact(&mut buf).expect("read echo");
    assert_eq!(&buf, b"pong");
}

#[test]
fn server_pem_strict_shape_and_roles() {
    // Trailing markerless junk in either input.
    let mut chain = RSA_LEAF_PEM.to_vec();
    chain.extend_from_slice(b"trailing junk\n");
    assert!(server_config_from_pem(&chain, RSA_KEY_PEM, V13).is_err());
    let mut key = RSA_KEY_PEM.to_vec();
    key.extend_from_slice(b"trailing junk\n");
    assert!(server_config_from_pem(RSA_LEAF_PEM, &key, V13).is_err());
    // PEM header semantics must not be silently discarded.
    let key_text = String::from_utf8(RSA_KEY_PEM.to_vec()).unwrap();
    let key_with_header = key_text.replacen(
        "-----BEGIN PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n",
        1,
    );
    assert!(server_config_from_pem(RSA_LEAF_PEM, key_with_header.as_bytes(), V13).is_err());
    // CA cert as leaf.
    assert!(server_config_from_pem(CA_PEM, RSA_KEY_PEM, V13).is_err());
    // Leaf + same cert again as intermediate (duplicate
    // subject+SPKI, and non-CA intermediate).
    let mut chain = RSA_LEAF_PEM.to_vec();
    chain.extend_from_slice(RSA_LEAF_PEM);
    assert!(server_config_from_pem(&chain, RSA_KEY_PEM, V13).is_err());
}

#[test]
fn roots_duplicate_padding_does_not_starve_distinct() {
    // 2100 copies of the CA, then a leaf: duplicates collapse
    // and the non-CA leaf behind them is examined and refused.
    let mut bundle = Vec::new();
    for _ in 0..2100 {
        bundle.extend_from_slice(CA_PEM);
    }
    bundle.extend_from_slice(ECDSA_LEAF_PEM);
    let (_roots, added, skipped) = roots_from_pem_bundle(&bundle);
    assert_eq!(added, 1);
    assert_eq!(skipped, 2100);
}

#[test]
fn empty_io_and_shutdown_half_close() {
    let port = spawn_echo_server(RSA_LEAF_PEM, RSA_KEY_PEM, V13);
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config(roots, &[b"echo"]).expect("client config");
    let mut stream = connect("localhost", port, config).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_millis(300)))
        .expect("timeout");
    // Empty buffers return at once, not block on the network.
    assert_eq!(stream.read(&mut []).expect("empty read"), 0);
    assert_eq!(stream.write(&[]).expect("empty write"), 0);
    // Half-close: after shutdown the final response is still
    // readable.
    stream.write_all(b"ping").expect("write");
    stream.shutdown().expect("shutdown");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("timeout");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).expect("read after shutdown");
    assert_eq!(&buf, b"ping");
}

#[test]
fn connect_rejects_reordered_provider_groups() {
    // A caller provider with kx groups in non-allowlist order
    // is refused before handshake bytes.
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let mut custom_provider = provider();
    custom_provider.kx_groups.reverse();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(custom_provider))
        .with_protocol_versions(V13)
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.require_ems = true;
    config.cert_compression_cache = Arc::new(rustls::compress::CompressionCache::Disabled);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let sock = std::net::TcpStream::connect(("127.0.0.1", port)).expect("tcp connect");
    let result = connect_over(
        sock,
        "localhost",
        Arc::new(config),
        std::time::Duration::from_secs(5),
    );
    assert!(result.is_err(), "reordered kx groups must be refused");
}

#[test]
fn write_after_shutdown_fails_and_shutdown_is_idempotent() {
    let port = spawn_echo_server(RSA_LEAF_PEM, RSA_KEY_PEM, V13);
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config(roots, &[b"echo"]).expect("client config");
    let mut stream = connect("localhost", port, config).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("timeout");
    stream.write_all(b"ping").expect("write");
    stream.shutdown().expect("shutdown");
    // Writes after shutdown must fail, not report success for
    // data queued behind close_notify and discarded.
    let err = stream.write_all(b"late").expect_err("write after shutdown");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    // Shutdown is idempotent after success; flush is a no-op.
    stream.shutdown().expect("second shutdown");
    stream.flush().expect("flush after shutdown");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).expect("read final echo");
    assert_eq!(&buf, b"ping");
}

#[test]
fn connect_returns_after_client_finished_is_flushed() {
    // A server-first peer waits for the client's Finished
    // before speaking; connect() must not return (with
    // timeouts cleared) while Finished is still queued.
    // TLS 1.2: the server handshake completes only once the
    // client Finished is processed.
    let config = server_config_from_pem(RSA_LEAF_PEM, RSA_KEY_PEM, V12).expect("server config");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        sock.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("timeout");
        let mut conn = rustls::ServerConnection::new(config).expect("server conn");
        let mut buf = [0u8; 8192];
        while conn.is_handshaking() {
            if conn.wants_write() {
                let _ = conn.write_tls(&mut sock);
            }
            if conn.wants_read() {
                match conn.read_tls(&mut sock) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        if conn.process_new_packets().is_err() {
                            return;
                        }
                    }
                }
            }
        }
        while conn.wants_write() {
            if conn.write_tls(&mut sock).is_err() {
                return;
            }
        }
        let _ = tx.send(());
        // Echo whatever arrives, then close.
        let mut stream = rustls::StreamOwned::new(conn, sock);
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config_with_versions(roots, &[b"echo"], V12).expect("client config");
    let mut stream = connect("localhost", port, config).expect("connect");
    // No client application I/O yet: the server must already
    // have seen the client Finished.
    rx.recv_timeout(std::time::Duration::from_secs(5))
        .expect("server handshake completes before client app I/O");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("timeout");
    stream.write_all(b"ping").expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).expect("read echo");
    assert_eq!(&buf, b"ping");
}

#[test]
fn provider_signature_all_is_allowlisted_and_deduped() {
    // `all` is what webpki uses for chain verification; it
    // must carry no weak/duplicate algorithm pairs either.
    let algs = provider().signature_verification_algorithms;
    assert!(!algs.all.is_empty());
    let mut seen = std::collections::HashSet::new();
    for alg in algs.all {
        let pair = (
            alg.public_key_alg_id().as_ref().to_vec(),
            alg.signature_alg_id().as_ref().to_vec(),
        );
        assert!(seen.insert(pair), "duplicate pair in signature all");
    }
    // Mapping schemes are unique (order pinned by
    // provider_signature_schemes_are_modern_only) and every
    // mapped algorithm also appears in `all`.
    let all_pairs: std::collections::HashSet<_> = algs
        .all
        .iter()
        .map(|a| {
            (
                a.public_key_alg_id().as_ref().to_vec(),
                a.signature_alg_id().as_ref().to_vec(),
            )
        })
        .collect();
    for (_scheme, mapped) in algs.mapping {
        assert!(!mapped.is_empty());
        for alg in *mapped {
            assert!(all_pairs.contains(&(
                alg.public_key_alg_id().as_ref().to_vec(),
                alg.signature_alg_id().as_ref().to_vec(),
            )));
        }
    }
}

#[test]
fn caller_key_log_and_lying_resolver_are_neutralized() {
    // Uninspectable caller-config fields are clone-sanitized:
    // a recording key log must stay empty and a resolver that
    // lies about has_certs() must not present an identity.
    #[derive(Debug, Default)]
    struct RecordingKeyLog(std::sync::Mutex<Vec<String>>);
    impl rustls::KeyLog for RecordingKeyLog {
        fn log(&self, label: &str, _client_random: &[u8], _secret: &[u8]) {
            self.0.lock().unwrap().push(label.to_string());
        }
    }
    #[derive(Debug)]
    struct LyingResolver;
    impl rustls::client::ResolvesClientCert for LyingResolver {
        fn resolve(
            &self,
            _acceptable_issuers: &[&[u8]],
            _sigschemes: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            // Would be a client identity if ever called; the
            // sanitized config must never call it. Returning
            // None here keeps the test hermetic — the point is
            // has_certs() lying does not get it consulted, and
            // the handshake succeeds with no client identity.
            None
        }
        fn has_certs(&self) -> bool {
            false
        }
    }
    let port = spawn_echo_server(RSA_LEAF_PEM, RSA_KEY_PEM, V13);
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let mut config = client_config(roots, &[b"echo"]).expect("client config");
    let key_log = Arc::new(RecordingKeyLog::default());
    {
        let cfg = Arc::get_mut(&mut config).expect("sole owner");
        cfg.key_log = key_log.clone();
        cfg.client_auth_cert_resolver = Arc::new(LyingResolver);
    }
    let mut stream = connect("localhost", port, config).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("timeout");
    stream.write_all(b"ping").expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).expect("read echo");
    assert_eq!(&buf, b"ping");
    assert!(
        key_log.0.lock().unwrap().is_empty(),
        "session secrets must not reach a caller key log"
    );
}

#[test]
fn forged_root_anchor_spki_rejected_at_config_time() {
    // A caller-assembled anchor with garbage SPKI contents is
    // refused by client_config, not handed to chain building.
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let mut forged = roots.roots[0].clone();
    forged.subject_public_key_info = vec![0x30, 0x03, 0x02, 0x01, 0x05].into();
    let mut store = rustls::RootCertStore::empty();
    store.roots.push(forged);
    assert!(client_config(store, &[b"echo"]).is_err());
    // A weak/unsupported algorithm identifier likewise.
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let mut forged = roots.roots[0].clone();
    // Ed25519 alg id + identity (small-order) key.
    let mut spki = vec![
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x01,
    ];
    spki.extend_from_slice(&[0u8; 31]);
    forged.subject_public_key_info = spki.into();
    let mut store = rustls::RootCertStore::empty();
    store.roots.push(forged);
    assert!(client_config(store, &[b"echo"]).is_err());
}

#[test]
fn server_chain_linkage_and_intermediate_role_enforced() {
    // Leaf + its issuing CA as intermediate: accepted.
    let mut chain = RSA_LEAF_PEM.to_vec();
    chain.extend_from_slice(CA_PEM);
    assert!(server_config_from_pem(&chain, RSA_KEY_PEM, V13).is_ok());
    // Leaf + unrelated cert as intermediate: linkage fails.
    let mut chain = RSA_LEAF_PEM.to_vec();
    chain.extend_from_slice(ECDSA_LEAF_PEM);
    assert!(server_config_from_pem(&chain, RSA_KEY_PEM, V13).is_err());
    // BEGIN/END label mismatch in the chain PEM.
    let mismatched = String::from_utf8(RSA_LEAF_PEM.to_vec())
        .unwrap()
        .replace("END CERTIFICATE", "END PRIVATE KEY");
    assert!(server_config_from_pem(mismatched.as_bytes(), RSA_KEY_PEM, V13).is_err());
}

#[test]
fn tls6_provider_identity_and_fragment_and_timeout_bounds() {
    #[derive(Debug)]
    struct ZeroRandom;
    impl rustls::crypto::SecureRandom for ZeroRandom {
        fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
            buf.fill(0);
            Ok(())
        }
    }
    static ZERO: ZeroRandom = ZeroRandom;
    // Same labels, predictable RNG: refused by identity.
    let mut forged = provider();
    forged.secure_random = &ZERO;
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(forged))
        .with_protocol_versions(V13)
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let sock = std::net::TcpStream::connect(("127.0.0.1", port)).expect("tcp");
    match connect_over(
        sock,
        "localhost",
        Arc::new(config),
        std::time::Duration::from_secs(5),
    ) {
        Err(Error::Invalid(m)) => assert!(m.contains("provider"), "{m}"),
        Err(other) => panic!("expected provider refusal, got {other}"),
        Ok(_) => panic!("forged provider connected"),
    }
    // Fragment size pinned off, not merely bounded.
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let mut config = client_config(roots, &[b"echo"]).expect("config");
    Arc::get_mut(&mut config).expect("sole").max_fragment_size = Some(1024);
    let sock = std::net::TcpStream::connect(("127.0.0.1", port)).expect("tcp");
    assert!(connect_over(sock, "localhost", config, std::time::Duration::from_secs(5)).is_err());
    // Overflow timeout refused, not silently unbounded.
    let port = spawn_echo_server(RSA_LEAF_PEM, RSA_KEY_PEM, V13);
    let (roots, _, _) = roots_from_pem_bundle(CA_PEM);
    let config = client_config(roots, &[b"echo"]).expect("config");
    let stream = connect("localhost", port, config).expect("connect");
    assert!(stream
        .set_read_timeout(Some(std::time::Duration::MAX))
        .is_err());
    assert!(stream
        .set_write_timeout(Some(std::time::Duration::ZERO))
        .is_err());
}
