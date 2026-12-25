//! Manual interop probe for the rustls prototype (feature
//! `prototype` only; never part of the shipped app).
//!
//! Usage: `cargo run -p crabby-tls-rustls --features prototype
//! --example probe -- <host> <port> [ca-bundle.pem]`
//!
//! Connects, prints the negotiated version/suite/ALPN, sends a
//! minimal HTTP/1.1 GET, and prints the first response bytes.
//! Without a CA bundle argument it uses the system roots (same
//! discovery as the shipped TLS client); pass a PEM file to trust
//! a local test CA, e.g. against `openssl s_server`.

use crabby_tls_rustls::{client_config, connect, roots_from_pem_bundle, system_roots};
use std::io::{Read, Write};
use std::time::Duration;

fn main() {
    // args_os + explicit UTF-8 refusal: env::args() panics on
    // non-UTF-8 argv, and extra arguments are ambiguity, not
    // something to silently ignore.
    let args: Vec<String> = match std::env::args_os()
        .map(|a| a.into_string())
        .collect::<std::result::Result<Vec<String>, _>>()
    {
        Ok(args) if args.len() == 3 || args.len() == 4 => args,
        _ => {
            eprintln!("usage: probe <host> <port> [ca-bundle.pem]");
            std::process::exit(2);
        }
    };
    let host = &args[1];
    // Host goes into an HTTP header: reject anything that could
    // inject headers or is not a plain DNS name.
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        eprintln!("invalid host");
        std::process::exit(2);
    }
    let port: u16 = match args[2].parse() {
        Ok(p) if p != 0 => p,
        _ => {
            eprintln!("port must be 1..=65535");
            std::process::exit(2);
        }
    };
    let roots = if let Some(path) = args.get(3) {
        // Bounded read: checking the length after fs::read would
        // already have loaded an arbitrarily large file.
        let pem = match std::fs::File::open(path).and_then(|f| {
            let mut buf = Vec::new();
            f.take(4 * 1024 * 1024 + 1).read_to_end(&mut buf)?;
            Ok(buf)
        }) {
            Ok(pem) if pem.len() <= 4 * 1024 * 1024 => pem,
            Ok(_) => {
                eprintln!("CA bundle oversized");
                std::process::exit(2);
            }
            Err(e) => {
                eprintln!("read CA bundle: {e}");
                std::process::exit(2);
            }
        };
        let (roots, added, skipped) = roots_from_pem_bundle(&pem);
        eprintln!("roots from {path}: {added} added, {skipped} skipped");
        roots
    } else {
        match system_roots() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("system roots: {e}");
                std::process::exit(1);
            }
        }
    };
    let config = match client_config(roots, &[b"http/1.1"]) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("client config: {e}");
            std::process::exit(1);
        }
    };
    let mut stream = match connect(host, port, config) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("TLS connect: {e}");
            std::process::exit(1);
        }
    };
    // The handshake deadline does not cover the data phase; a
    // trickling server must not hold the probe forever.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    println!(
        "connected: version={:?} suite={:?} alpn={:?}",
        stream.protocol_version(),
        stream.cipher_suite(),
        stream
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(&p).into_owned())
    );
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: crabbyfiles-rustls-prototype-probe\r\n\r\n"
    );
    if let Err(e) = stream.write_all(request.as_bytes()) {
        eprintln!("write: {e}");
        std::process::exit(1);
    }
    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&buf[..n]);
                if response.len() > 8192 {
                    break;
                }
            }
            Err(e) => {
                eprintln!("read ended: {e}");
                break;
            }
        }
    }
    println!("--- first {} response bytes ---", response.len());
    // Server bytes are untrusted terminal input: escape control
    // characters (ESC/OSC sequences could clear the screen or
    // write the clipboard) instead of printing them raw.
    let text = String::from_utf8_lossy(&response);
    let sanitized: String = text
        .chars()
        .flat_map(|c| {
            if c == '\n' || c == '\r' || c == '\t' || !c.is_control() {
                vec![c]
            } else {
                c.escape_debug().collect()
            }
        })
        .collect();
    println!("{sanitized}");
}
