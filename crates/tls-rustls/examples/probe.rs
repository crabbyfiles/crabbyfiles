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
        // Regular files only: opening a FIFO for reading blocks
        // until a writer appears. (The metadata check races the
        // open; this is a manual probe taking an operator-named
        // path, so the residual is acceptable and noted.)
        if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
            eprintln!("CA bundle is not a regular file: {path:?}");
            std::process::exit(2);
        }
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
        // Debug-format the path: argv text must not inject
        // terminal escapes into the operator's console.
        eprintln!("roots from {path:?}: {added} added, {skipped} skipped");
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
    // trickling server must not hold the probe forever. One
    // overall deadline, re-applied as the socket timeout before
    // every I/O step (a per-read timeout alone resets on every
    // trickled byte). Failing to set a timeout is fatal here:
    // silently continuing would drop the bound entirely.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let apply_timeout = |stream: &crabby_tls_rustls::PrototypeTlsStream| -> bool {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        !remaining.is_zero()
            && stream.set_read_timeout(Some(remaining)).is_ok()
            && stream.set_write_timeout(Some(remaining)).is_ok()
    };
    if !apply_timeout(&stream) {
        eprintln!("could not set data-phase timeout");
        std::process::exit(1);
    }
    println!(
        "connected: version={:?} suite={:?} alpn={:?}",
        stream.protocol_version(),
        stream.cipher_suite(),
        stream
            .alpn_protocol()
            .map(|p| sanitize(&String::from_utf8_lossy(&p)))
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
        if !apply_timeout(&stream) {
            eprintln!("read ended: data-phase deadline exceeded");
            break;
        }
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
    println!("{}", sanitize(&String::from_utf8_lossy(&response)));
}

/// Server bytes are untrusted terminal input: escape control
/// characters (ESC/OSC sequences could clear the screen or
/// write the clipboard) and bidi/format characters (which can
/// visually reorder or hide text) instead of printing raw.
fn sanitize(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            let format = matches!(c,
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
                | '\u{fff0}'..='\u{ffff}');
            if c == '\n' || c == '\r' || c == '\t' || (!c.is_control() && !format) {
                vec![c]
            } else {
                c.escape_debug().collect()
            }
        })
        .collect()
}
