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

/// Broken-pipe-safe stderr: `elog!` panics if stderr is
/// closed, which a probe piped into `head` would hit.
macro_rules! elog {
    ($($arg:tt)*) => {{
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}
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
            elog!("usage: probe <host> <port> [ca-bundle.pem]");
            std::process::exit(2);
        }
    };
    let host = &args[1];
    // Host goes into an HTTP header: reject anything that could
    // inject headers or is not a plain DNS name.
    if !valid_host(host) {
        elog!("invalid host (DNS name only; punycode for IDN, no trailing dot, no IP literal)");
        std::process::exit(2);
    }
    // Canonical decimal only: "+443"/"0443" are ambiguity
    // (sign/octal spellings other tools read differently).
    let port: u16 = match args[2].parse() {
        Ok(p)
            if p != 0
                && args[2].bytes().all(|b| b.is_ascii_digit())
                && !args[2].starts_with('0') =>
        {
            p
        }
        _ => {
            elog!("port must be 1..=65535");
            std::process::exit(2);
        }
    };
    let roots = if let Some(path) = args.get(3) {
        // Open once, nonblocking, and fstat the fd: a
        // metadata-then-open sequence races a swap to a FIFO
        // (whose open would block forever), and a
        // world-writable bundle is a planted trust anchor
        // waiting for a victim, not an operator choice.
        let pem = match open_ca_bundle(path).and_then(|f| {
            let mut buf = Vec::new();
            f.take(4 * 1024 * 1024 + 1).read_to_end(&mut buf)?;
            Ok(buf)
        }) {
            Ok(pem) if pem.len() <= 4 * 1024 * 1024 => pem,
            Ok(_) => {
                elog!("CA bundle oversized");
                std::process::exit(2);
            }
            Err(e) => {
                elog!("read CA bundle: {e}");
                std::process::exit(2);
            }
        };
        let (roots, added, skipped) = roots_from_pem_bundle(&pem);
        // Debug-format the path: argv text must not inject
        // terminal escapes into the operator's console.
        elog!("roots from {path:?}: {added} added, {skipped} skipped");
        // A partial trust set is a usage error, not something
        // to probe with silently (same policy as system_roots).
        if added == 0 || skipped > 0 {
            elog!("CA bundle is not a clean root bundle");
            std::process::exit(2);
        }
        roots
    } else {
        match system_roots() {
            Ok(r) => r,
            Err(e) => {
                elog!("system roots: {e}");
                std::process::exit(1);
            }
        }
    };
    let config = match client_config(roots, &[b"http/1.1"]) {
        Ok(c) => c,
        Err(e) => {
            elog!("client config: {e}");
            std::process::exit(1);
        }
    };
    let mut stream = match connect(host, port, config) {
        Ok(s) => s,
        Err(e) => {
            elog!("TLS connect: {e}");
            std::process::exit(1);
        }
    };
    // The handshake deadline does not cover the data phase; a
    // trickling server must not hold the probe forever. One
    // overall deadline, re-applied as the socket timeout before
    // every I/O step (a per-read timeout alone resets on every
    // trickled byte). Failing to set a timeout is fatal here:
    // silently continuing would drop the bound entirely.
    let deadline = std::time::Instant::now()
        .checked_add(Duration::from_secs(15))
        .unwrap_or_else(std::time::Instant::now);
    let apply_timeout = |stream: &crabby_tls_rustls::PrototypeTlsStream| -> bool {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        !remaining.is_zero()
            && stream.set_read_timeout(Some(remaining)).is_ok()
            && stream.set_write_timeout(Some(remaining)).is_ok()
    };
    if !apply_timeout(&stream) {
        elog!("could not set data-phase timeout");
        std::process::exit(1);
    }
    // Stdout failure (/dev/full, closed pipe) is a failed
    // probe, not a successful one with no output.
    if writeln!(
        std::io::stdout(),
        "connected: version={:?} suite={:?} alpn={:?}",
        stream.protocol_version(),
        stream.cipher_suite(),
        stream
            .alpn_protocol()
            .map(|p| sanitize(&String::from_utf8_lossy(&p)))
    )
    .is_err()
    {
        elog!("write stdout failed");
        std::process::exit(1);
    }
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nUser-Agent: crabbyfiles-rustls-prototype-probe\r\n\r\n"
    );
    if let Err(e) = stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.flush())
    {
        elog!("write: {e}");
        std::process::exit(1);
    }
    if std::time::Instant::now() >= deadline {
        elog!("write exceeded data-phase deadline");
        std::process::exit(1);
    }
    let mut response = Vec::new();
    let mut total = 0usize;
    let mut buf = [0u8; 4096];
    // Read failure, truncation (EOF without close_notify), and
    // deadline expiry are failures with partial output, not a
    // successful probe: scripts must be able to tell. The
    // response is drained to EOF/error (deadline-bounded,
    // discarding past the print cap) so a truncation hiding
    // behind the cap is still reported as one.
    let mut read_failed = false;
    loop {
        if !apply_timeout(&stream) {
            elog!("read ended: data-phase deadline exceeded");
            read_failed = true;
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n);
                if total > 1024 * 1024 {
                    elog!("read ended: response exceeds 1 MiB probe cap");
                    read_failed = true;
                    break;
                }
                let take = n.min(8192usize.saturating_sub(response.len()));
                response.extend_from_slice(&buf[..take]);
            }
            Err(e) => {
                elog!("read ended: {e}");
                read_failed = true;
                break;
            }
        }
    }
    if writeln!(
        std::io::stdout(),
        "--- first {} of {total} response bytes ---",
        response.len()
    )
    .is_err()
        || writeln!(
            std::io::stdout(),
            "{}",
            sanitize(&String::from_utf8_lossy(&response))
        )
        .is_err()
    {
        elog!("write stdout failed");
        std::process::exit(1);
    }
    if read_failed {
        std::process::exit(1);
    }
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
                | '\u{e0000}'..='\u{e0fff}');
            if c == '\n' || c == '\t' || (!c.is_control() && !format) {
                vec![c]
            } else {
                c.escape_debug().collect()
            }
        })
        .collect()
}

/// Same host rules as the crate's `validate_host` (the probe
/// rejects at usage time what `connect` would refuse later):
/// bounded DNS name, no empty/overlong/hyphen-edged labels, no
/// IP literals or IP-ish numeric forms.
fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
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
            return false;
        }
    }
    let last = host.rsplit('.').next().unwrap_or(host);
    let hex_label = |l: &str| {
        l.len() > 2
            && l[..2].eq_ignore_ascii_case("0x")
            && l[2..].bytes().all(|b| b.is_ascii_hexdigit())
    };
    !last.bytes().all(|b| b.is_ascii_digit())
        && !host
            .split('.')
            .all(|l| l.bytes().all(|b| b.is_ascii_digit()) || hex_label(l))
}

/// Open a CA bundle without blocking on a FIFO, verify the
/// opened fd is a regular file, and (on Unix) refuse a
/// world-writable bundle.
fn open_ca_bundle(path: &str) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        // O_NONBLOCK: opening a FIFO read-only would otherwise
        // block until a writer appears. Cleared via fcntl
        // would need libc; instead the flag only affects the
        // open for regular files (reads are unaffected), and
        // non-regular files are refused by the fstat below.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc_o_nonblock())
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "CA bundle is not a regular file",
            ));
        }
        // Owned by root or by us: a bundle planted by another
        // user (e.g. via a world-writable directory symlink)
        // is not an operator choice. SAFETY: geteuid has no
        // preconditions; declared directly to avoid a libc dep.
        extern "C" {
            fn geteuid() -> u32;
        }
        let euid = unsafe { geteuid() };
        if metadata.uid() != 0 && metadata.uid() != euid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "CA bundle is owned by another user",
            ));
        }
        if metadata.mode() & 0o022 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "CA bundle is group/world-writable",
            ));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let file = std::fs::File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "CA bundle is not a regular file",
            ));
        }
        Ok(file)
    }
}

#[cfg(unix)]
fn libc_o_nonblock() -> i32 {
    // O_NONBLOCK value by platform family (no libc dep in
    // this quarantined crate): Linux/Android 0o4000,
    // macOS/iOS/FreeBSD/DragonFly 0x0004. Unknown Unixes get
    // 0 (blocking open) rather than a wrong flag with
    // different semantics; the regular-file fstat still runs.
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0o4000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0
    }
}
