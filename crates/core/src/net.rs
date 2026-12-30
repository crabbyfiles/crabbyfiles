//! Network file access, std only: a minimal HTTP/1.1 client (redirects,
//! chunked transfer decoding, Basic auth, streaming request bodies so
//! large uploads are never held whole in memory, and streaming
//! response bodies via [`HttpClient::request_streaming`] so large
//! downloads are not either), a WebDAV client built
//! on it (PROPFIND/GET/PUT/DELETE/MKCOL plus OPTIONS/HEAD/range/
//! conditional and streaming PUT/MOVE/COPY/PROPPATCH/LOCK/UNLOCK and
//! bounded recursive listing),
//! and an FTP client (extended passive mode per RFC 2428 with
//! classic PASV fallback, streaming RETR to a writer via
//! [`FtpClient::retr_to_writer`], incl. recursive folder
//! upload/download/delete with each downloaded file streamed
//! to disk in bounded chunks (fresh files via a temp file
//! published only on success, partial files resumed by
//! streaming append); FEAT discovery with RFC 3659 MLSD
//! machine-readable listings preferred over locale-shaped LIST
//! when the server advertises MLST, LIST as the fallback; RFC 3659
//! MDTM/MFMT timestamps, with modification times preserved across
//! recursive upload/download instead of resetting to "now").
//!
//! `https://` URLs run over our own TLS 1.3 client
//! ([`foundation::tls_client`]: ChaCha20-Poly1305 + X25519, chain
//! validation against the system root bundle) rather than downgrading;
//! a server that cannot do TLS 1.3 with that suite fails with
//! [`NetError::Tls`].

use foundation::tls_client::{RootStore, TlsConnectConfig, TlsStream};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

#[derive(Debug)]
pub enum NetError {
    Io(io::Error),
    Invalid(String),
    Unsupported(&'static str),
    /// TLS handshake / certificate validation failure.
    Tls(String),
    Http {
        status: u16,
        reason: String,
    },
    Ftp {
        code: u16,
        message: String,
    },
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::Io(e) => write!(f, "network io error: {e}"),
            NetError::Invalid(m) => write!(f, "invalid: {m}"),
            NetError::Unsupported(m) => write!(f, "unsupported: {m}"),
            NetError::Tls(m) => write!(f, "tls: {m}"),
            NetError::Http { status, reason } => write!(f, "http {status} {reason}"),
            NetError::Ftp { code, message } => write!(f, "ftp {code} {message}"),
        }
    }
}
impl std::error::Error for NetError {}
impl From<io::Error> for NetError {
    fn from(e: io::Error) -> Self {
        NetError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, NetError>;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(NetError::Invalid(msg.into()))
}

// ---------- URL ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Path including leading `/`, plus `?query` when present.
    pub path: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Url {
    pub fn parse(raw: &str) -> Result<Url> {
        // The parsed fields are interpolated into the HTTP request
        // line and Host header, so spaces/controls anywhere in the
        // raw URL are request-splitting material, never a URL.
        if raw.is_empty() || raw.chars().any(|c| c.is_control() || c == ' ') {
            return invalid(format!("control or space character in url: {raw:?}"));
        }
        // A literal '#' starts the fragment, which is never sent.
        let raw = raw.split('#').next().unwrap_or(raw);
        let Some((scheme, rest)) = raw.split_once("://") else {
            return invalid(format!("missing scheme in url: {raw}"));
        };
        if scheme.is_empty()
            || !scheme
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic())
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return invalid(format!("bad scheme in url: {raw}"));
        }
        let scheme = scheme.to_ascii_lowercase();
        let (authority, path) = match rest.find(['/', '?']) {
            Some(idx) if rest.as_bytes()[idx] == b'?' => {
                (&rest[..idx], format!("/{}", &rest[idx..]))
            }
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((user, hp)) => (Some(user), hp),
            None => (None, authority),
        };
        // Userinfo percent-escapes must be well-formed and must not
        // decode to controls (they end up in an Authorization header).
        let decode_userinfo = |u: &str| -> Result<String> {
            let bytes = u.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' {
                    let hex = u.get(i + 1..i + 3).unwrap_or("");
                    if hex.len() != 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return invalid(format!("bad percent-escape in url: {raw}"));
                    }
                    i += 3;
                } else {
                    i += 1;
                }
            }
            let decoded = percent_decode(u);
            if decoded.chars().any(|c| c.is_control()) {
                return invalid(format!("control character in url userinfo: {raw}"));
            }
            Ok(decoded)
        };
        let (username, password) = match userinfo {
            Some(u) => match u.split_once(':') {
                Some((name, pass)) => (Some(decode_userinfo(name)?), Some(decode_userinfo(pass)?)),
                None => (Some(decode_userinfo(u)?), None),
            },
            None => (None, None),
        };
        // Canonical port: decimal digits, no sign, no leading zero,
        // 1..=65535 (port 0 is not a connectable destination).
        let parse_port = |p: &str| -> Result<u16> {
            if p.is_empty()
                || !p.bytes().all(|b| b.is_ascii_digit())
                || (p.len() > 1 && p.starts_with('0'))
            {
                return invalid(format!("bad port in url: {raw}"));
            }
            match p.parse::<u16>() {
                Ok(0) | Err(_) => invalid(format!("bad port in url: {raw}")),
                Ok(port) => Ok(port),
            }
        };
        let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
            // IPv6 literal [::1]:8080 — nothing may follow the ']'
            // except an optional canonical :port.
            let Some((host, tail)) = stripped.split_once(']') else {
                return invalid(format!("bad ipv6 host in url: {raw}"));
            };
            if host.parse::<std::net::Ipv6Addr>().is_err() {
                return invalid(format!("bad ipv6 host in url: {raw}"));
            }
            let port = if tail.is_empty() {
                None
            } else if let Some(p) = tail.strip_prefix(':') {
                Some(parse_port(p)?)
            } else {
                return invalid(format!("trailing junk after ipv6 host in url: {raw}"));
            };
            (host.to_string(), port)
        } else {
            let (host, port) = match hostport.split_once(':') {
                Some((host, port)) => (host, Some(parse_port(port)?)),
                None => (hostport, None),
            };
            // Host names / IPv4 only: a second ':' (or '%', '_'-only
            // tricks aside) means the authority was malformed.
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
                || host.starts_with(['.', '-'])
                || host.ends_with('-')
                || host.contains("..")
            {
                return invalid(format!("bad host in url: {raw}"));
            }
            (host.to_string(), port)
        };
        let port = port.unwrap_or(match scheme.as_str() {
            "https" => 443,
            "ftp" => 21,
            "sftp" | "ssh" => 22,
            _ => 80,
        });
        Ok(Url {
            scheme,
            host,
            port,
            path: if path.is_empty() { "/".into() } else { path },
            username,
            password,
        })
    }

    /// Resolve a possibly-relative redirect `Location` against this URL.
    pub fn resolve(&self, location: &str) -> Result<Url> {
        if location.chars().any(|c| c.is_control() || c == ' ') {
            return invalid(format!(
                "control or space character in redirect: {location:?}"
            ));
        }
        let location = location.split('#').next().unwrap_or(location);
        if location.contains("://") {
            return Url::parse(location);
        }
        let mut url = self.clone();
        if let Some(rest) = location.strip_prefix("//") {
            return Url::parse(&format!("{}://{rest}", self.scheme));
        }
        if location.starts_with('/') {
            url.path = location.to_string();
        } else {
            // Relative to the current directory.
            let base = self.path.split('?').next().unwrap_or("/");
            let dir = match base.rfind('/') {
                Some(idx) => &base[..=idx],
                None => "/",
            };
            url.path = format!("{dir}{location}");
        }
        Ok(url)
    }

    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = match self.scheme.as_str() {
            "https" => 443,
            "ftp" => 21,
            "sftp" | "ssh" => 22,
            _ => 80,
        };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn basic_auth_header(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64_encode(format!("{username}:{password}").as_bytes())
    )
}

fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let mut last_err: Option<io::Error> = None;
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(NetError::Io(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "host did not resolve")
    })))
}

// ---------- HTTP/1.1 ----------

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Final URL after redirects.
    pub url: Url,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Default ceiling for one HTTP response body held in memory.
/// Matches the SFTP whole-file precedent (`sftp::MAX_FILE_BYTES`)
/// so Explorer DAV/HTTP downloads do not regress; callers that
/// know a tighter bound (manifest, listing, signed artifact,
/// store fetch) set [`HttpClient::max_body_bytes`] down.
pub const MAX_HTTP_BODY_BYTES: u64 = 1024 * 1024 * 1024;
/// One status/header/reply line from a remote server.
pub const MAX_NET_LINE_BYTES: u64 = 64 * 1024;
/// Whole HTTP response head (status + headers).
pub const MAX_HTTP_HEAD_BYTES: u64 = 1024 * 1024;
pub const MAX_HTTP_HEADERS: usize = 256;
/// FTP listing transfer (MLSD/LIST): ~320 B/entry at the
/// 100,000-entry walk budget.
pub const MAX_FTP_LISTING_BYTES: u64 = 32 * 1024 * 1024;
/// Default cap for one FTP file transfer, buffered or streamed
/// (SFTP precedent); streaming callers may set their own cap.
pub const MAX_FTP_FILE_BYTES: u64 = 1024 * 1024 * 1024;
/// Whole multi-line FTP control reply (FEAT/MLST payloads).
pub const MAX_FTP_REPLY_BYTES: u64 = 1024 * 1024;
/// DAV PROPFIND / HTTP listing body.
pub const MAX_DAV_LISTING_BYTES: u64 = 32 * 1024 * 1024;

fn is_cap_error(e: &NetError) -> bool {
    matches!(e, NetError::Invalid(m) if m.contains("byte cap"))
}

/// Cooperative cancellation of a streaming FTP transfer, as
/// reported by [`stream_ftp_data_to_writer`]. Distinct from a
/// transport failure: the final control reply was drained
/// best-effort, so the session stays usable when the server
/// answers.
fn is_cancel_error(e: &NetError) -> bool {
    matches!(e, NetError::Invalid(m) if m.contains("ftp transfer cancelled"))
}

/// Read one line, refusing a line longer than `cap` bytes
/// (judged by bytes actually read, never a declared length).
fn read_line_capped<R: BufRead>(reader: &mut R, cap: u64, what: &str) -> Result<String> {
    let mut line = String::new();
    reader.by_ref().take(cap + 1).read_line(&mut line)?;
    if line.len() as u64 > cap {
        return invalid(format!("{what} exceeds {cap} byte cap"));
    }
    Ok(line)
}

#[derive(Clone, Debug)]
pub struct HttpClient {
    pub timeout: Duration,
    pub user_agent: String,
    pub max_redirects: usize,
    /// When false, redirect responses are returned to the caller
    /// unfollowed. Update/store fetchers use this to validate each
    /// redirect hop (e.g. refuse an https -> http downgrade)
    /// *before* requesting it.
    pub follow_redirects: bool,
    /// Trust roots for `https://`; `None` loads the system bundle
    /// (cached per process). Set this to pin a private CA.
    pub tls_roots: Option<RootStore>,
    /// Ceiling for one response body, enforced while reading
    /// (declared `Content-Length` over the cap is refused
    /// before the body is read; undeclared/chunked bodies are
    /// cut at cap+1 and refused). Default
    /// [`MAX_HTTP_BODY_BYTES`].
    pub max_body_bytes: u64,
}

impl Default for HttpClient {
    fn default() -> Self {
        HttpClient {
            timeout: Duration::from_secs(30),
            user_agent: "CrabbyFiles/0.1".to_string(),
            max_redirects: 10,
            follow_redirects: true,
            tls_roots: None,
            max_body_bytes: MAX_HTTP_BODY_BYTES,
        }
    }
}

/// Plain TCP and TLS streams behind one interface for request handling.
trait ReadWrite: Read + Write + Send {}
impl ReadWrite for TcpStream {}
impl ReadWrite for TlsStream {}

/// An HTTP response whose body is streamed from the connection
/// instead of buffered whole in memory; see
/// [`HttpClient::request_streaming`]. Read [`Self::body`] until
/// it returns `Ok(0)`: that final read is what validates the
/// body framing (chunk terminators/trailers, declared length,
/// and the byte cap), so stopping early proves nothing about
/// the bytes already received. Dropping the response closes
/// the connection (`Connection: close` is always sent).
pub struct HttpStreamingResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    /// Final URL after redirects.
    pub url: Url,
    /// Streaming body reader, capped as documented on
    /// [`HttpClient::request_streaming`].
    pub body: HttpBodyReader,
}

impl HttpStreamingResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Declared body length when the body is framed by
    /// `Content-Length`; `None` for chunked, close-delimited,
    /// and no-body responses. For progress reporting only:
    /// the reader enforces the real framing either way.
    pub fn content_length(&self) -> Option<u64> {
        self.body.content_length()
    }
}

impl fmt::Debug for HttpStreamingResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpStreamingResponse")
            .field("status", &self.status)
            .field("reason", &self.reason)
            .field("headers", &self.headers)
            .field("url", &self.url)
            .field("body", &self.body)
            .finish()
    }
}

/// How a streamed response body is framed on the wire.
#[derive(Clone, Copy)]
enum BodyFraming {
    /// `HEAD`, 1xx, 204, 304: no body bytes follow the head.
    Empty,
    /// `Content-Length` bytes, then the body is complete
    /// (any further bytes on the closing connection are not
    /// part of the body, matching the buffered reader).
    Length { remaining: u64 },
    /// `Transfer-Encoding: chunked`, decoded incrementally.
    Chunked(ChunkState),
    /// No length and no chunking: body runs to connection
    /// close, as the buffered reader already supported.
    Close,
    /// Framing fully consumed and validated.
    Done,
}

#[derive(Clone, Copy)]
enum ChunkState {
    /// Next bytes are a chunk-size line.
    Size,
    /// Inside a chunk's data.
    Data { remaining: u64 },
    /// Chunk data done; the CRLF terminator is next.
    DataEnd,
    /// Terminal chunk seen; trailer field lines follow,
    /// bounded like a response head.
    Trailer { bytes: u64, lines: usize },
}

/// Streaming HTTP response body: implements [`Read`], handing
/// out body bytes in whatever pieces the caller's buffer and
/// the connection produce, without ever holding the whole
/// body. Framing errors (truncation, bad chunk sizes,
/// overflow, bad trailers) and byte-cap breaches surface as
/// `io::Error` from `read` with the refusal named in the
/// message; once a read has failed, every later read fails
/// the same way rather than reporting a clean EOF, so a
/// partial body can never look complete. Socket reads carry
/// the client's per-read inactivity timeout; there is no
/// total-download deadline.
pub struct HttpBodyReader {
    reader: BufReader<Box<dyn ReadWrite>>,
    framing: BodyFraming,
    /// Effective cap: `min(caller max_bytes, client max_body_bytes)`.
    cap: u64,
    delivered: u64,
    declared: Option<u64>,
    failed: Option<(io::ErrorKind, String)>,
}

impl fmt::Debug for HttpBodyReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpBodyReader")
            .field("cap", &self.cap)
            .field("delivered", &self.delivered)
            .field("declared", &self.declared)
            .field("failed", &self.failed.is_some())
            .finish_non_exhaustive()
    }
}

impl HttpBodyReader {
    /// Decide the framing from the response head, refusing
    /// header/body mismatches by name instead of guessing:
    /// duplicate or non-numeric `Content-Length`, a
    /// `Content-Length` alongside chunked encoding, and any
    /// transfer-encoding other than exactly `chunked` are
    /// all errors here, before any body byte is delivered.
    /// A declared length over the cap is likewise refused
    /// up front, matching the buffered reader.
    fn new(
        reader: BufReader<Box<dyn ReadWrite>>,
        method: &str,
        status: u16,
        headers: &[(String, String)],
        cap: u64,
    ) -> Result<HttpBodyReader> {
        let values = |name: &str| {
            headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim().to_string())
                .collect::<Vec<_>>()
        };
        let no_body = method == "HEAD" || status == 204 || status == 304 || status < 200;
        let (framing, declared) = if no_body {
            (BodyFraming::Empty, None)
        } else {
            let lengths = values("Content-Length");
            if lengths.len() > 1 {
                return invalid("duplicate Content-Length headers in response");
            }
            let declared = match lengths.first() {
                Some(value) => {
                    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                        return invalid(format!("bad Content-Length header: {value}"));
                    }
                    Some(value.parse::<u64>().map_err(|_| {
                        NetError::Invalid(format!("Content-Length overflow: {value}"))
                    })?)
                }
                None => None,
            };
            let encodings: Vec<String> = values("Transfer-Encoding")
                .iter()
                .flat_map(|v| v.split(','))
                .map(|token| token.trim().to_ascii_lowercase())
                .filter(|token| !token.is_empty())
                .collect();
            if encodings.is_empty() {
                match declared {
                    Some(len) => {
                        if len > cap {
                            return invalid(format!("response body exceeds {cap} byte cap"));
                        }
                        (BodyFraming::Length { remaining: len }, Some(len))
                    }
                    None => (BodyFraming::Close, None),
                }
            } else if encodings == ["chunked"] {
                if declared.is_some() {
                    return invalid(
                        "Content-Length with chunked Transfer-Encoding in response".to_string(),
                    );
                }
                (BodyFraming::Chunked(ChunkState::Size), None)
            } else {
                return invalid(format!(
                    "unsupported Transfer-Encoding in response: {}",
                    encodings.join(", ")
                ));
            }
        };
        Ok(HttpBodyReader {
            reader,
            framing,
            cap,
            delivered: 0,
            declared,
            failed: None,
        })
    }

    /// Body bytes delivered to the caller so far.
    pub fn bytes_read(&self) -> u64 {
        self.delivered
    }

    /// Declared `Content-Length`, when the body is framed by
    /// one; see [`HttpStreamingResponse::content_length`].
    pub fn content_length(&self) -> Option<u64> {
        self.declared
    }

    /// Record a terminal failure and return it; later reads
    /// repeat it instead of faking EOF.
    fn fail<T>(&mut self, kind: io::ErrorKind, message: String) -> io::Result<T> {
        self.failed = Some((kind, message.clone()));
        Err(io::Error::new(kind, message))
    }

    fn fail_cap<T>(&mut self) -> io::Result<T> {
        let cap = self.cap;
        self.fail(
            io::ErrorKind::InvalidData,
            format!("response body exceeds {cap} byte cap"),
        )
    }

    /// Read from the connection, retrying `Interrupted`;
    /// other I/O errors become terminal for this body.
    fn read_wire(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.reader.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let (kind, message) = (e.kind(), e.to_string());
                    return self.fail(kind, message);
                }
                Ok(n) => return Ok(n),
            }
        }
    }

    /// Read one CRLF-terminated framing line (chunk size or
    /// trailer), bounded by [`MAX_NET_LINE_BYTES`], returned
    /// without the CRLF. Bare-LF, overlong, and truncated
    /// lines are refused by name.
    fn read_framing_line(&mut self, what: &str) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            // Retry an interrupted read appending to the same
            // buffer, so a partially read line is never lost
            // or reparsed from the middle.
            let budget = (MAX_NET_LINE_BYTES + 1).saturating_sub(line.len() as u64);
            match self
                .reader
                .by_ref()
                .take(budget)
                .read_until(b'\n', &mut line)
            {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let (kind, message) = (e.kind(), e.to_string());
                    return self.fail(kind, message);
                }
                Ok(_) => break,
            }
        }
        if line.len() as u64 > MAX_NET_LINE_BYTES {
            return self.fail(
                io::ErrorKind::InvalidData,
                format!("{what} exceeds {MAX_NET_LINE_BYTES} byte cap"),
            );
        }
        if !line.ends_with(b"\n") {
            return self.fail(io::ErrorKind::UnexpectedEof, format!("truncated {what}"));
        }
        if !line.ends_with(b"\r\n") {
            return self.fail(
                io::ErrorKind::InvalidData,
                format!("{what} not terminated by CRLF"),
            );
        }
        line.truncate(line.len() - 2);
        Ok(line)
    }
}

impl Read for HttpBodyReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some((kind, message)) = &self.failed {
            return Err(io::Error::new(*kind, message.clone()));
        }
        loop {
            // Bytes the caller may still receive under the cap.
            let allowance = self.cap - self.delivered;
            match self.framing {
                BodyFraming::Empty | BodyFraming::Done => return Ok(0),
                BodyFraming::Length { remaining } => {
                    if remaining == 0 {
                        self.framing = BodyFraming::Done;
                        return Ok(0);
                    }
                    if allowance == 0 {
                        return self.fail_cap();
                    }
                    let want = (buf.len() as u64).min(remaining).min(allowance) as usize;
                    let n = self.read_wire(&mut buf[..want])?;
                    if n == 0 {
                        let declared = self.declared.unwrap_or(self.delivered + remaining);
                        let received = self.delivered;
                        return self.fail(
                            io::ErrorKind::UnexpectedEof,
                            format!(
                                "truncated response body: {declared} bytes declared, {received} received"
                            ),
                        );
                    }
                    self.delivered += n as u64;
                    self.framing = BodyFraming::Length {
                        remaining: remaining - n as u64,
                    };
                    return Ok(n);
                }
                BodyFraming::Close => {
                    if allowance == 0 {
                        // Exactly at the cap: only a clean EOF
                        // proves the body really ended here.
                        let mut probe = [0u8; 1];
                        if self.read_wire(&mut probe)? == 0 {
                            self.framing = BodyFraming::Done;
                            return Ok(0);
                        }
                        return self.fail_cap();
                    }
                    let want = (buf.len() as u64).min(allowance) as usize;
                    let n = self.read_wire(&mut buf[..want])?;
                    if n == 0 {
                        self.framing = BodyFraming::Done;
                        return Ok(0);
                    }
                    self.delivered += n as u64;
                    return Ok(n);
                }
                BodyFraming::Chunked(state) => match state {
                    ChunkState::Size => {
                        let line = self.read_framing_line("chunk header")?;
                        let size = match parse_chunk_size_line(&line) {
                            Ok(size) => size,
                            Err(e) => return self.fail(io::ErrorKind::InvalidData, e.to_string()),
                        };
                        if size == 0 {
                            self.framing =
                                BodyFraming::Chunked(ChunkState::Trailer { bytes: 0, lines: 0 });
                        } else if allowance == 0 {
                            return self.fail_cap();
                        } else {
                            self.framing =
                                BodyFraming::Chunked(ChunkState::Data { remaining: size });
                        }
                    }
                    ChunkState::Data { remaining } => {
                        if allowance == 0 {
                            return self.fail_cap();
                        }
                        let want = (buf.len() as u64).min(remaining).min(allowance) as usize;
                        let n = self.read_wire(&mut buf[..want])?;
                        if n == 0 {
                            return self.fail(
                                io::ErrorKind::UnexpectedEof,
                                format!("truncated chunk body: {remaining} bytes of chunk missing"),
                            );
                        }
                        self.delivered += n as u64;
                        let left = remaining - n as u64;
                        self.framing = BodyFraming::Chunked(if left == 0 {
                            ChunkState::DataEnd
                        } else {
                            ChunkState::Data { remaining: left }
                        });
                        return Ok(n);
                    }
                    ChunkState::DataEnd => {
                        let mut terminator = [0u8; 2];
                        let mut filled = 0;
                        while filled < terminator.len() {
                            let n = self.read_wire(&mut terminator[filled..])?;
                            if n == 0 {
                                return self.fail(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated chunk terminator".to_string(),
                                );
                            }
                            filled += n;
                        }
                        if terminator != *b"\r\n" {
                            return self.fail(
                                io::ErrorKind::InvalidData,
                                "chunk not terminated by CRLF".to_string(),
                            );
                        }
                        self.framing = BodyFraming::Chunked(ChunkState::Size);
                    }
                    ChunkState::Trailer { bytes, lines } => {
                        let line = self.read_framing_line("chunk trailer")?;
                        if line.is_empty() {
                            self.framing = BodyFraming::Done;
                            return Ok(0);
                        }
                        if let Err(e) = validate_chunk_trailer_line(&line) {
                            return self.fail(io::ErrorKind::InvalidData, e.to_string());
                        }
                        let bytes = bytes + line.len() as u64 + 2;
                        let lines = lines + 1;
                        if bytes > MAX_HTTP_HEAD_BYTES || lines > MAX_HTTP_HEADERS {
                            return self.fail(
                                io::ErrorKind::InvalidData,
                                format!("chunk trailer exceeds {MAX_HTTP_HEAD_BYTES} byte cap"),
                            );
                        }
                        self.framing = BodyFraming::Chunked(ChunkState::Trailer { bytes, lines });
                    }
                },
            }
        }
    }
}

/// Build a raw HTTP request. Pure, so request shape is unit-testable.
pub fn build_http_request(
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    user_agent: &str,
) -> Vec<u8> {
    let mut bytes = build_http_request_head(
        method,
        url,
        headers,
        body.map(|body| body.len() as u64),
        user_agent,
    );
    if let Some(body) = body {
        bytes.extend_from_slice(body);
    }
    bytes
}

/// Request line + headers (ending in the blank line), with the
/// declared body length when there is a body. Split out so a
/// streamed body ([`HttpClient::request_reader`]) sends exactly
/// the head an in-memory body would.
fn build_http_request_head(
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    content_length: Option<u64>,
    user_agent: &str,
) -> Vec<u8> {
    let mut out = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nConnection: close\r\n",
        url.path,
        url.host_header()
    );
    if let (Some(user), pass) = (&url.username, &url.password) {
        out.push_str(&format!(
            "Authorization: {}\r\n",
            basic_auth_header(user, pass.as_deref().unwrap_or(""))
        ));
    }
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(content_length) = content_length {
        out.push_str(&format!("Content-Length: {content_length}\r\n"));
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// Decode a `Transfer-Encoding: chunked` body.
pub fn decode_chunked(data: &[u8]) -> Result<Vec<u8>> {
    decode_chunked_capped(data, MAX_HTTP_BODY_BYTES)
}

/// Parse one chunk-size line (without its CRLF), shared by the
/// buffered decoder and the streaming body reader so both refuse
/// exactly the same hostile sizes by name.
fn parse_chunk_size_line(line: &[u8]) -> Result<u64> {
    if !line.is_ascii() || line.iter().any(|b| b.is_ascii_control()) {
        return invalid("bad chunk header");
    }
    let line = std::str::from_utf8(line).unwrap_or("");
    let mut parts = line.split(';');
    let size_str = parts.next().unwrap_or("");
    // Canonical hex size: digits only (no sign/space padding),
    // no leading zero unless the size is exactly "0".
    if size_str.is_empty()
        || !size_str.bytes().all(|b| b.is_ascii_hexdigit())
        || (size_str.len() > 1 && size_str.starts_with('0'))
        || parts.any(|ext| ext.trim().is_empty())
    {
        return invalid(format!("bad chunk size: {size_str}"));
    }
    u64::from_str_radix(size_str, 16)
        .map_err(|_| NetError::Invalid(format!("chunk size overflow: {size_str}")))
}

/// Validate one chunk trailer field line (without its CRLF),
/// shared by the buffered decoder and the streaming reader.
fn validate_chunk_trailer_line(trailer: &[u8]) -> Result<()> {
    let Some(colon) = trailer.iter().position(|b| *b == b':') else {
        return invalid("bad chunk trailer");
    };
    if colon == 0
        || !trailer[..colon]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        || trailer.iter().any(|b| b.is_ascii_control() && *b != b'\t')
    {
        return invalid("bad chunk trailer");
    }
    Ok(())
}

/// [`decode_chunked`] refusing a decoded body over `cap` bytes,
/// checked before each chunk is copied out.
pub fn decode_chunked_capped(data: &[u8], cap: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(line_end) = find_crlf(&data[pos..]) else {
            return invalid("truncated chunk header");
        };
        let size = parse_chunk_size_line(&data[pos..pos + line_end])?;
        pos += line_end + 2;
        if size == 0 {
            // Trailer section: field lines ended by an empty line,
            // and nothing may follow it.
            loop {
                let Some(end) = find_crlf(&data[pos..]) else {
                    return invalid("truncated chunk trailer");
                };
                if end == 0 {
                    pos += 2;
                    if pos != data.len() {
                        return invalid("trailing data after chunked body");
                    }
                    return Ok(out);
                }
                validate_chunk_trailer_line(&data[pos..pos + end])?;
                pos += end + 2;
            }
        }
        if size > (data.len() - pos) as u64 {
            return invalid("truncated chunk body");
        }
        if out.len() as u64 + size > cap {
            return invalid(format!("response body exceeds {cap} byte cap"));
        }
        // `size` fits the remaining slice, so it fits `usize`.
        let end = pos + size as usize;
        out.extend_from_slice(&data[pos..end]);
        pos = end;
        if data[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else {
            return invalid("chunk not terminated by CRLF");
        }
    }
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

/// A request body: already in memory, or streamed from a reader
/// with a declared length (see [`HttpClient::request_reader`]).
enum RequestBody<'a> {
    Bytes(&'a [u8]),
    Reader(&'a mut dyn Read, u64),
}

/// Chunk size for streamed request bodies. Two buffers of this
/// size are held (current + one held back, see
/// [`write_streamed_body`]), independent of the body length.
const REQUEST_STREAM_CHUNK_BYTES: usize = 64 * 1024;

fn read_retrying_interrupted(reader: &mut dyn Read, buf: &mut [u8]) -> Result<usize> {
    loop {
        match reader.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return Ok(result?),
        }
    }
}

/// Copy exactly `content_length` bytes from `reader` to `stream`
/// in bounded chunks, then require EOF. The most recent chunk
/// is held back until the next read (or EOF) proves the length
/// is still exact, so a short/overlong reader or a read error
/// leaves fewer than `content_length` bytes on the wire: the
/// dropped connection reads as an incomplete request, never a
/// complete body of the wrong length.
fn write_streamed_body(
    stream: &mut dyn Write,
    reader: &mut dyn Read,
    content_length: u64,
) -> Result<()> {
    let mut current = vec![0u8; REQUEST_STREAM_CHUNK_BYTES];
    let mut pending = vec![0u8; REQUEST_STREAM_CHUNK_BYTES];
    let mut pending_len = 0usize;
    let mut read_total = 0u64;
    loop {
        // Read at most one byte past the declared length: that
        // byte is the overlong proof, and no more of a hostile
        // or mistaken reader is consumed than needed.
        let remaining = content_length - read_total;
        let want = if remaining >= REQUEST_STREAM_CHUNK_BYTES as u64 {
            REQUEST_STREAM_CHUNK_BYTES
        } else {
            remaining as usize + 1
        };
        let n = read_retrying_interrupted(reader, &mut current[..want])?;
        if n == 0 {
            if read_total != content_length {
                return invalid(format!(
                    "request body reader ended early: {read_total} of {content_length} declared bytes"
                ));
            }
            if pending_len > 0 {
                stream.write_all(&pending[..pending_len])?;
            }
            return Ok(());
        }
        read_total += n as u64;
        if read_total > content_length {
            return invalid(format!(
                "request body reader produced more than the declared {content_length} bytes"
            ));
        }
        if pending_len > 0 {
            stream.write_all(&pending[..pending_len])?;
        }
        std::mem::swap(&mut current, &mut pending);
        pending_len = n;
    }
}

/// Parse a response status line and headers under the shared
/// head limits ([`MAX_NET_LINE_BYTES`] per line,
/// [`MAX_HTTP_HEAD_BYTES`] and [`MAX_HTTP_HEADERS`] overall),
/// leaving `reader` positioned at the body. Used by both the
/// buffered and streaming response paths.
fn read_response_head<R: BufRead>(reader: &mut R) -> Result<(u16, String, Vec<(String, String)>)> {
    let status_line = read_line_capped(reader, MAX_NET_LINE_BYTES, "status line")?;
    let mut parts = status_line.trim_end().splitn(3, ' ');
    let _version = parts.next().unwrap_or("");
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| NetError::Invalid(format!("bad status line: {status_line:?}")))?;
    let reason = parts.next().unwrap_or("").to_string();

    let mut response_headers = Vec::new();
    let mut head_bytes = status_line.len() as u64;
    loop {
        let line = read_line_capped(reader, MAX_NET_LINE_BYTES, "header line")?;
        if line.is_empty() {
            break;
        }
        head_bytes += line.len() as u64;
        if head_bytes > MAX_HTTP_HEAD_BYTES || response_headers.len() >= MAX_HTTP_HEADERS {
            return invalid(format!(
                "response head exceeds {MAX_HTTP_HEAD_BYTES} byte cap"
            ));
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            response_headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    Ok((status, reason, response_headers))
}

impl HttpClient {
    pub fn get(&self, url: &str) -> Result<HttpResponse> {
        self.request("GET", url, &[], None)
    }

    /// One request, following redirects for GET/HEAD (303 switches to GET).
    pub fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let mut current = Url::parse(url)?;
        let mut method = method.to_string();
        let mut body: Option<Vec<u8>> = body.map(<[u8]>::to_vec);
        for _ in 0..=self.max_redirects {
            let response = self.request_once(&method, &current, headers, body.as_deref())?;
            let redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
            if !redirect || !self.follow_redirects {
                return Ok(response);
            }
            let Some(location) = response.header("Location") else {
                return Ok(response);
            };
            current = current.resolve(location)?;
            if response.status == 303 && method != "HEAD" {
                method = "GET".to_string();
                body = None;
            }
        }
        invalid("too many redirects")
    }

    /// One request whose body is streamed from `reader` in
    /// bounded chunks, so a large upload is never held whole in
    /// memory. `content_length` is declared up front (sent as
    /// `Content-Length`; no chunked request encoding) and the
    /// reader must produce exactly that many bytes and then EOF:
    /// a short reader and an overlong reader are both errors,
    /// never silently truncated or padded. The final chunk is
    /// held back until EOF confirms the length, so on a length
    /// mismatch (or a mid-stream read error) the connection is
    /// dropped with the request still incomplete on the wire
    /// rather than a complete truncated/padded body a server
    /// could commit; a caller that cannot tolerate ambiguity
    /// should still reconcile (e.g. a conditional PUT or a
    /// follow-up `HEAD`), because earlier chunks did reach the
    /// server. A zero `content_length` is verified against the
    /// reader before anything is sent. Note the reader itself
    /// has no timeout: `timeout` bounds the socket, not a
    /// blocking `reader`.
    ///
    /// Auth, custom headers, TLS, timeouts, and the response
    /// body cap behave as in [`HttpClient::request`], except
    /// redirects: a streamed body cannot be replayed, so a
    /// redirect that would need the body resent (307/308, and
    /// 301/302 — which [`HttpClient::request`] follows keeping
    /// method and body) is returned to the caller unfollowed
    /// instead of silently resending an empty or partial body.
    /// 303 is followed as a bodyless GET (except for `HEAD`,
    /// matching [`HttpClient::request`]), and a zero-length
    /// body replays exactly, so its redirects follow normally.
    /// Caller-supplied `Content-Length` / `Transfer-Encoding`
    /// headers are refused: they would conflict with the
    /// declared length this function owns.
    pub fn request_reader(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        reader: &mut dyn Read,
        content_length: u64,
    ) -> Result<HttpResponse> {
        for (name, _) in headers {
            let name = name.trim();
            if name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("transfer-encoding")
            {
                return invalid(format!(
                    "caller-supplied {name} header conflicts with streamed request body"
                ));
            }
        }
        if content_length == 0 {
            // A head declaring 0 is already a complete request,
            // so the overlong check must happen before sending.
            let mut probe = [0u8; 1];
            if read_retrying_interrupted(reader, &mut probe)? > 0 {
                return invalid(
                    "request body reader produced more than the declared 0 bytes".to_string(),
                );
            }
        }
        let mut current = Url::parse(url)?;
        let mut method = method.to_string();
        // Whether the (possibly redirected) request still
        // carries the streamed body. Only the first hop reads
        // `reader`; later hops are bodyless or empty-bodied.
        let mut body_present = true;
        for hop in 0..=self.max_redirects {
            let response = if hop == 0 {
                self.request_once_body(
                    &method,
                    &current,
                    headers,
                    Some(RequestBody::Reader(reader, content_length)),
                )?
            } else {
                let body: Option<&[u8]> = if body_present { Some(&[]) } else { None };
                self.request_once(&method, &current, headers, body)?
            };
            let redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
            if !redirect || !self.follow_redirects {
                return Ok(response);
            }
            let Some(location) = response.header("Location") else {
                return Ok(response);
            };
            let switches_to_get = response.status == 303 && method != "HEAD";
            let replayable = !body_present || content_length == 0;
            if !switches_to_get && !replayable {
                // Following would need the consumed reader
                // resent; hand the redirect back untouched.
                return Ok(response);
            }
            current = current.resolve(location)?;
            if switches_to_get {
                method = "GET".to_string();
                body_present = false;
            }
        }
        invalid("too many redirects")
    }

    /// One request whose response body is streamed: returns
    /// as soon as the response head is parsed, with the body
    /// behind an [`HttpBodyReader`] the caller drains in
    /// bounded pieces, so a large download (a store delta,
    /// say) is never held whole in memory. The request side
    /// is exactly [`HttpClient::request`]'s (an optional
    /// in-memory body); auth, custom headers, TLS, timeouts,
    /// and the response-head limits are shared with it.
    ///
    /// The body is capped at `min(max_bytes,
    /// self.max_body_bytes)`, enforced while streaming and
    /// never by silent truncation: a declared
    /// `Content-Length` over the cap is refused before this
    /// returns, and a chunked or close-delimited body that
    /// grows past the cap delivers exactly the cap and then
    /// fails the next read. A body of exactly the cap,
    /// properly terminated, succeeds. Callers that need a
    /// cap above the client's default must raise
    /// [`HttpClient::max_body_bytes`] as well as passing
    /// `max_bytes`. Read the body until `Ok(0)` to validate
    /// its framing; see [`HttpStreamingResponse`].
    ///
    /// Redirects follow [`HttpClient::request`]'s rules for
    /// bodyless requests (including 303 switching to GET,
    /// and `follow_redirects == false` returning the
    /// redirect unfollowed for callers that validate each
    /// hop themselves), with one tightening: a request body
    /// is never replayed. A redirect that would need a
    /// non-empty body resent (301/302/307/308) is returned
    /// to the caller unfollowed, body stream included,
    /// matching [`HttpClient::request_reader`]. Intermediate
    /// redirect bodies are dropped unread (the connection
    /// closes), so their framing and size are not judged;
    /// only the returned response's body is validated.
    pub fn request_streaming(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        max_bytes: u64,
    ) -> Result<HttpStreamingResponse> {
        let cap = max_bytes.min(self.max_body_bytes);
        let mut current = Url::parse(url)?;
        let mut method = method.to_string();
        let mut body: Option<Vec<u8>> = body.map(<[u8]>::to_vec);
        for _ in 0..=self.max_redirects {
            let (status, reason, response_headers, reader) =
                self.open_response(&method, &current, headers, body.as_deref())?;
            let redirect = matches!(status, 301 | 302 | 303 | 307 | 308);
            let location = response_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("Location"))
                .map(|(_, v)| v.clone());
            let switches_to_get = status == 303 && method != "HEAD";
            let replayable = body.as_deref().is_none_or(|body| body.is_empty());
            if !redirect
                || !self.follow_redirects
                || location.is_none()
                || (!switches_to_get && !replayable)
            {
                let body = HttpBodyReader::new(reader, &method, status, &response_headers, cap)?;
                return Ok(HttpStreamingResponse {
                    status,
                    reason,
                    headers: response_headers,
                    url: current,
                    body,
                });
            }
            // Following: the intermediate body is dropped
            // unread with its connection, never drained.
            drop(reader);
            current = current.resolve(location.as_deref().unwrap_or_default())?;
            if switches_to_get {
                method = "GET".to_string();
                body = None;
            }
        }
        invalid("too many redirects")
    }

    /// Connect (TLS when `https`), send the request head and
    /// optional in-memory body, and parse the response head,
    /// leaving the connection positioned at the body. Shared
    /// by the buffered and streaming response paths so their
    /// wire behavior and head limits cannot drift apart.
    fn open_response(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<(
        u16,
        String,
        Vec<(String, String)>,
        BufReader<Box<dyn ReadWrite>>,
    )> {
        let mut reader = self.open_stream(
            method,
            url,
            headers,
            body.map(|bytes| RequestBody::Bytes(bytes)),
        )?;
        let (status, reason, response_headers) = read_response_head(&mut reader)?;
        Ok((status, reason, response_headers, reader))
    }

    fn request_once(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        self.request_once_body(method, url, headers, body.map(RequestBody::Bytes))
    }

    /// Connect (TLS when `https`) and send the request head
    /// plus body, returning the connection ready to read the
    /// response from. The one place wire requests are sent,
    /// shared by buffered, streamed-request, and
    /// streamed-response calls.
    fn open_stream(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<BufReader<Box<dyn ReadWrite>>> {
        if url.scheme != "http" && url.scheme != "https" {
            return Err(NetError::Unsupported("only http:// and https:// urls"));
        }
        let tcp = connect(&url.host, url.port, self.timeout)?;
        let mut stream: Box<dyn ReadWrite> = if url.scheme == "https" {
            let roots = match &self.tls_roots {
                Some(roots) => roots.clone(),
                None => RootStore::system_cached().map_err(|e| NetError::Tls(e.to_string()))?,
            };
            let mut config = TlsConnectConfig::new(roots);
            config.timeout = Some(self.timeout);
            let tls = TlsStream::connect_over(tcp, &url.host, &config)
                .map_err(|e| NetError::Tls(e.to_string()))?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };
        let content_length = match &body {
            None => None,
            Some(RequestBody::Bytes(bytes)) => Some(bytes.len() as u64),
            Some(RequestBody::Reader(_, len)) => Some(*len),
        };
        stream.write_all(&build_http_request_head(
            method,
            url,
            headers,
            content_length,
            &self.user_agent,
        ))?;
        match body {
            None => {}
            Some(RequestBody::Bytes(bytes)) => stream.write_all(bytes)?,
            Some(RequestBody::Reader(reader, len)) => {
                write_streamed_body(&mut stream, reader, len)?;
            }
        }
        Ok(BufReader::new(stream))
    }

    fn request_once_body(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<RequestBody<'_>>,
    ) -> Result<HttpResponse> {
        let mut reader = self.open_stream(method, url, headers, body)?;
        let (status, reason, response_headers) = read_response_head(&mut reader)?;

        let header = |name: &str| {
            response_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        let no_body = method == "HEAD" || status == 204 || status == 304 || status < 200;
        let chunked =
            header("Transfer-Encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let cap = self.max_body_bytes;
        let mut raw = Vec::new();
        if !no_body {
            if chunked {
                // Framing rides on top of the body: allow a
                // bounded overhead, then judge the decoded
                // body against the cap itself.
                let raw_cap = cap
                    .saturating_add(cap / 16)
                    .saturating_add(MAX_NET_LINE_BYTES);
                reader.by_ref().take(raw_cap + 1).read_to_end(&mut raw)?;
                if raw.len() as u64 > raw_cap {
                    return invalid(format!("response body exceeds {cap} byte cap"));
                }
            } else if let Some(len) =
                header("Content-Length").and_then(|v| v.trim().parse::<u64>().ok())
            {
                if len > cap {
                    return invalid(format!("response body exceeds {cap} byte cap"));
                }
                reader.by_ref().take(len).read_to_end(&mut raw)?;
                if (raw.len() as u64) < len {
                    return invalid(format!(
                        "truncated response body: {len} bytes declared, {} received",
                        raw.len()
                    ));
                }
            } else {
                reader.by_ref().take(cap + 1).read_to_end(&mut raw)?;
                if raw.len() as u64 > cap {
                    return invalid(format!("response body exceeds {cap} byte cap"));
                }
            }
        }
        let body = if chunked {
            decode_chunked_capped(&raw, cap)?
        } else {
            raw
        };
        Ok(HttpResponse {
            status,
            reason,
            headers: response_headers,
            body,
            url: url.clone(),
        })
    }
}

// ---------- WebDAV ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DavEntry {
    pub href: String,
    pub display_name: String,
    pub is_collection: bool,
    pub content_length: Option<u64>,
    pub content_type: Option<String>,
    pub last_modified: Option<String>,
    pub etag: Option<String>,
    pub creation_date: Option<String>,
    /// HTTP status from the response/propstat (200 when props are
    /// present; e.g. 404 for a per-resource error inside a 207).
    pub status: u16,
}

#[derive(Clone, Debug)]
pub struct DavClient {
    pub http: HttpClient,
    pub base: Url,
}

const PROPFIND_BODY: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<D:propfind xmlns:D=\"DAV:\"><D:prop><D:displayname/><D:resourcetype/>\
<D:getcontentlength/><D:getcontenttype/><D:getlastmodified/><D:getetag/><D:creationdate/>\
</D:prop></D:propfind>";

/// Server capabilities from `OPTIONS` (RFC 4918 §10.1): the `DAV`
/// compliance classes and the `Allow` method list, verbatim.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DavCapabilities {
    pub dav_classes: Vec<String>,
    pub allow: Vec<String>,
}

impl DavCapabilities {
    pub fn supports(&self, method: &str) -> bool {
        self.allow.iter().any(|m| m.eq_ignore_ascii_case(method))
    }
    /// Class 2 = locking support.
    pub fn supports_locking(&self) -> bool {
        self.dav_classes.iter().any(|c| c == "2")
    }
}

/// `HEAD` result: metadata without a body transfer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DavHead {
    pub content_length: Option<u64>,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub accept_ranges: bool,
}

/// A `GET` with `Range`: `partial` is false when the server ignored
/// the range and returned the whole resource (200 instead of 206) —
/// callers doing resumable reads must check it, not assume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DavRange {
    pub data: Vec<u8>,
    pub partial: bool,
    pub content_range: Option<String>,
}

/// An exclusive write lock granted by `LOCK` (RFC 4918 §9.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DavLock {
    /// Opaque lock token URI (`opaquelocktoken:...`).
    pub token: String,
    pub timeout: Option<String>,
}

pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

impl DavClient {
    pub fn new(base_url: &str) -> Result<DavClient> {
        Ok(DavClient {
            http: HttpClient::default(),
            base: Url::parse(base_url)?,
        })
    }

    fn url_for(&self, path: &str) -> Url {
        let mut url = self.base.clone();
        if path.starts_with("http://") || path.starts_with("https://") {
            if let Ok(parsed) = Url::parse(path) {
                return parsed;
            }
        }
        let base_path = self.base.path.trim_end_matches('/');
        let rel = path.trim_start_matches('/');
        url.path = if rel.is_empty() {
            format!("{base_path}/")
        } else {
            format!("{base_path}/{}", percent_encode(rel))
        };
        url
    }

    fn url_string(&self, path: &str) -> String {
        let url = self.url_for(path);
        let auth = match (&url.username, &url.password) {
            (Some(u), Some(p)) => format!("{}:{}@", percent_encode(u), percent_encode(p)),
            (Some(u), None) => format!("{}@", percent_encode(u)),
            _ => String::new(),
        };
        format!("{}://{}{}{}", url.scheme, auth, url.host_header(), url.path)
    }

    /// List a collection (`depth` 0 = itself, 1 = itself + children).
    pub fn propfind(&self, path: &str, depth: u8) -> Result<Vec<DavEntry>> {
        let headers = vec![
            ("Depth".to_string(), depth.to_string()),
            (
                "Content-Type".to_string(),
                "application/xml; charset=utf-8".to_string(),
            ),
        ];
        let mut http = self.http.clone();
        http.max_body_bytes = http.max_body_bytes.min(MAX_DAV_LISTING_BYTES);
        let response = http.request(
            "PROPFIND",
            &self.url_string(path),
            &headers,
            Some(PROPFIND_BODY.as_bytes()),
        )?;
        if response.status != 207 {
            return Err(NetError::Http {
                status: response.status,
                reason: response.reason,
            });
        }
        parse_multistatus(&response.text())
    }

    pub fn get(&self, path: &str) -> Result<Vec<u8>> {
        let response = self.http.get(&self.url_string(path))?;
        if !response.is_success() {
            return Err(NetError::Http {
                status: response.status,
                reason: response.reason,
            });
        }
        Ok(response.body)
    }

    pub fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        let response = self
            .http
            .request("PUT", &self.url_string(path), &[], Some(data))?;
        expect_success(&response)
    }

    /// [`DavClient::put`] streaming from `reader`, so a large
    /// local file is never held whole in memory. `content_length`
    /// must be the exact byte count the reader will produce
    /// (see [`HttpClient::request_reader`] for the length,
    /// redirect, and failure semantics; in particular a
    /// 301/302/307/308 redirect is not followed with a resent
    /// body and surfaces here as `Http { status, .. }`, unlike
    /// the in-memory [`DavClient::put`], whose body can replay).
    pub fn put_reader(&self, path: &str, reader: &mut dyn Read, content_length: u64) -> Result<()> {
        let response =
            self.http
                .request_reader("PUT", &self.url_string(path), &[], reader, content_length)?;
        expect_success(&response)
    }

    pub fn delete(&self, path: &str) -> Result<()> {
        let response = self
            .http
            .request("DELETE", &self.url_string(path), &[], None)?;
        expect_success(&response)
    }

    pub fn mkcol(&self, path: &str) -> Result<()> {
        let response = self
            .http
            .request("MKCOL", &self.url_string(path), &[], None)?;
        expect_success(&response)
    }

    /// Absolute URL for `path` with no userinfo: `Destination` headers
    /// must never carry the password to the server (or its logs).
    fn destination_string(&self, path: &str) -> String {
        let url = self.url_for(path);
        format!("{}://{}{}", url.scheme, url.host_header(), url.path)
    }

    /// `OPTIONS`: DAV compliance classes + allowed methods.
    pub fn options(&self, path: &str) -> Result<DavCapabilities> {
        let response = self
            .http
            .request("OPTIONS", &self.url_string(path), &[], None)?;
        expect_success(&response)?;
        let split = |value: Option<&str>| -> Vec<String> {
            value
                .unwrap_or("")
                .split(',')
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .collect()
        };
        Ok(DavCapabilities {
            dav_classes: split(response.header("DAV")),
            allow: split(response.header("Allow")),
        })
    }

    /// `HEAD`: metadata only.
    pub fn head(&self, path: &str) -> Result<DavHead> {
        let response = self
            .http
            .request("HEAD", &self.url_string(path), &[], None)?;
        expect_success(&response)?;
        Ok(DavHead {
            content_length: response
                .header("Content-Length")
                .and_then(|v| v.trim().parse().ok()),
            content_type: response.header("Content-Type").map(str::to_string),
            etag: response.header("ETag").map(str::to_string),
            last_modified: response.header("Last-Modified").map(str::to_string),
            accept_ranges: response
                .header("Accept-Ranges")
                .is_some_and(|v| v.to_ascii_lowercase().contains("bytes")),
        })
    }

    /// `PROPFIND` depth 0 for one resource.
    pub fn stat(&self, path: &str) -> Result<DavEntry> {
        self.propfind(path, 0)?
            .into_iter()
            .next()
            .ok_or_else(|| NetError::Invalid("empty PROPFIND response".into()))
    }

    /// `GET` a byte range (`end` inclusive; `None` = to EOF).
    pub fn get_range(&self, path: &str, start: u64, end: Option<u64>) -> Result<DavRange> {
        if let Some(end) = end {
            if end < start {
                return invalid("range end before start");
            }
        }
        let range = match end {
            Some(end) => format!("bytes={start}-{end}"),
            None => format!("bytes={start}-"),
        };
        let headers = vec![("Range".to_string(), range)];
        // A bounded range caps the body at the range length; a
        // server ignoring Range and returning 200 with more
        // than asked is refused instead of buffered whole.
        // Open-ended ranges keep the client cap.
        let mut http = self.http.clone();
        if let Some(end) = end {
            http.max_body_bytes = http.max_body_bytes.min(end - start + 1);
        }
        let response = http.request("GET", &self.url_string(path), &headers, None)?;
        if response.status != 206 && response.status != 200 {
            return Err(NetError::Http {
                status: response.status,
                reason: response.reason,
            });
        }
        Ok(DavRange {
            partial: response.status == 206,
            content_range: response.header("Content-Range").map(str::to_string),
            data: response.body,
        })
    }

    /// Conditional `PUT`: `If-Match: etag` when `etag` is given
    /// (lost-update protection), `If-None-Match: *` when
    /// `create_only` (fail if the resource exists). A precondition
    /// failure surfaces as `Http { status: 412, .. }`.
    pub fn put_conditional(
        &self,
        path: &str,
        data: &[u8],
        etag: Option<&str>,
        create_only: bool,
    ) -> Result<()> {
        let headers = conditional_put_headers(etag, create_only);
        let response = self
            .http
            .request("PUT", &self.url_string(path), &headers, Some(data))?;
        expect_success(&response)
    }

    /// [`DavClient::put_conditional`] streaming from `reader`;
    /// length and redirect semantics as in
    /// [`DavClient::put_reader`]. The conditional headers are
    /// the lost-update guard that makes a streamed upload safe
    /// to reconcile after a mid-stream failure: retrying with
    /// the same `etag` / `create_only` precondition cannot
    /// silently overwrite a version that landed meanwhile.
    pub fn put_conditional_reader(
        &self,
        path: &str,
        reader: &mut dyn Read,
        content_length: u64,
        etag: Option<&str>,
        create_only: bool,
    ) -> Result<()> {
        let headers = conditional_put_headers(etag, create_only);
        let response = self.http.request_reader(
            "PUT",
            &self.url_string(path),
            &headers,
            reader,
            content_length,
        )?;
        expect_success(&response)
    }

    fn move_copy(
        &self,
        method: &str,
        from: &str,
        to: &str,
        overwrite: bool,
        depth: Option<&str>,
    ) -> Result<()> {
        let mut headers = vec![
            ("Destination".to_string(), self.destination_string(to)),
            (
                "Overwrite".to_string(),
                if overwrite { "T" } else { "F" }.to_string(),
            ),
        ];
        if let Some(depth) = depth {
            headers.push(("Depth".to_string(), depth.to_string()));
        }
        let response = self
            .http
            .request(method, &self.url_string(from), &headers, None)?;
        // 207 here means some members failed (partial MOVE/COPY of a
        // collection): surface it instead of claiming success.
        if response.status == 207 {
            let failed: Vec<String> = parse_multistatus(&response.text())
                .unwrap_or_default()
                .into_iter()
                .filter(|e| e.status >= 400)
                .map(|e| format!("{} ({})", e.href, e.status))
                .collect();
            if !failed.is_empty() {
                return Err(NetError::Invalid(format!(
                    "{method} partially failed: {}",
                    failed.join(", ")
                )));
            }
            return Ok(());
        }
        expect_success(&response)
    }

    /// `MOVE` (rename) within the server. `overwrite=false` sends
    /// `Overwrite: F`, so an existing destination fails with 412.
    pub fn move_to(&self, from: &str, to: &str, overwrite: bool) -> Result<()> {
        self.move_copy("MOVE", from, to, overwrite, None)
    }

    /// `COPY` within the server; collections copy recursively
    /// (`Depth: infinity`, the RFC default made explicit).
    pub fn copy_to(&self, from: &str, to: &str, overwrite: bool) -> Result<()> {
        self.move_copy("COPY", from, to, overwrite, Some("infinity"))
    }

    /// `PROPPATCH` the `displayname` property.
    pub fn set_display_name(&self, path: &str, name: &str) -> Result<()> {
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <D:propertyupdate xmlns:D=\"DAV:\"><D:set><D:prop>\
             <D:displayname>{}</D:displayname>\
             </D:prop></D:set></D:propertyupdate>",
            xml_escape(name)
        );
        let headers = vec![(
            "Content-Type".to_string(),
            "application/xml; charset=utf-8".to_string(),
        )];
        let response = self.http.request(
            "PROPPATCH",
            &self.url_string(path),
            &headers,
            Some(body.as_bytes()),
        )?;
        if response.status == 207 {
            let failed = parse_multistatus(&response.text())
                .unwrap_or_default()
                .into_iter()
                .any(|e| e.status >= 400);
            if failed {
                return Err(NetError::Invalid("PROPPATCH rejected by server".into()));
            }
            return Ok(());
        }
        expect_success(&response)
    }

    /// `LOCK` an exclusive write lock. Servers without class-2 DAV
    /// answer 405/501, surfaced as `Http`.
    pub fn lock(&self, path: &str, owner: &str, timeout_secs: u32) -> Result<DavLock> {
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope>\
             <D:locktype><D:write/></D:locktype>\
             <D:owner>{}</D:owner></D:lockinfo>",
            xml_escape(owner)
        );
        let headers = vec![
            (
                "Content-Type".to_string(),
                "application/xml; charset=utf-8".to_string(),
            ),
            ("Timeout".to_string(), format!("Second-{timeout_secs}")),
            ("Depth".to_string(), "0".to_string()),
        ];
        let response = self.http.request(
            "LOCK",
            &self.url_string(path),
            &headers,
            Some(body.as_bytes()),
        )?;
        expect_success(&response)?;
        let xml = response.text();
        // <D:locktoken><D:href>opaquelocktoken:...</D:href></D:locktoken>
        let token = split_elements(&xml, "locktoken")
            .into_iter()
            .next()
            .and_then(|inner| element_text(&inner, "href"))
            .or_else(|| {
                response
                    .header("Lock-Token")
                    .map(|v| v.trim_matches(['<', '>']).to_string())
            })
            .ok_or_else(|| NetError::Invalid("LOCK response has no lock token".into()))?;
        Ok(DavLock {
            token,
            timeout: element_text(&xml, "timeout"),
        })
    }

    /// `UNLOCK` a lock taken with [`DavClient::lock`].
    pub fn unlock(&self, path: &str, token: &str) -> Result<()> {
        let headers = vec![("Lock-Token".to_string(), format!("<{token}>"))];
        let response = self
            .http
            .request("UNLOCK", &self.url_string(path), &headers, None)?;
        expect_success(&response)
    }

    /// Bounded recursive listing: breadth-first `PROPFIND` depth 1
    /// (many servers reject `Depth: infinity`), revisiting no
    /// collection twice, stopping at `max_depth`/`max_entries`.
    /// Returned hrefs are server paths, suitable for `get`/`stat`
    /// only when they are under the base path; display names and
    /// collection flags are always usable.
    pub fn list_recursive(
        &self,
        path: &str,
        max_depth: usize,
        max_entries: usize,
    ) -> Result<Vec<DavEntry>> {
        let mut out: Vec<DavEntry> = Vec::new();
        // Server-controlled listing: membership and the BFS queue
        // must not be linear scans/shifts per entry.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut queue: std::collections::VecDeque<(String, usize)> =
            [(path.to_string(), 0)].into_iter().collect();
        while let Some((dir, depth)) = queue.pop_front() {
            let entries = self.propfind(&dir, 1)?;
            for entry in entries {
                // Skip the collection itself (first/self entry).
                let href_norm = entry.href.trim_end_matches('/').to_string();
                if entry.is_collection && seen.contains(href_norm.as_str()) {
                    continue;
                }
                if entry.is_collection {
                    seen.insert(href_norm);
                    if depth < max_depth {
                        // Child path relative to the base for the next
                        // PROPFIND: strip the base path prefix.
                        let base_path = self.base.path.trim_end_matches('/');
                        let rel = entry
                            .href
                            .strip_prefix(base_path)
                            .unwrap_or(&entry.href)
                            .trim_matches('/')
                            .to_string();
                        if rel != dir.trim_matches('/') {
                            queue.push_back((rel, depth + 1));
                        }
                    }
                }
                if !(entry.is_collection && depth == 0 && out.is_empty()) {
                    out.push(entry);
                    if out.len() >= max_entries {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Precondition headers shared by the conditional PUT variants.
fn conditional_put_headers(etag: Option<&str>, create_only: bool) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    if let Some(etag) = etag {
        headers.push(("If-Match".to_string(), etag.to_string()));
    }
    if create_only {
        headers.push(("If-None-Match".to_string(), "*".to_string()));
    }
    headers
}

fn expect_success(response: &HttpResponse) -> Result<()> {
    if response.is_success() {
        Ok(())
    } else {
        Err(NetError::Http {
            status: response.status,
            reason: response.reason.clone(),
        })
    }
}

/// Parse a DAV `207 Multi-Status` XML body. Namespace-agnostic: tags are
/// matched by local name, so `D:response`, `d:response` and `response`
/// all work.
pub fn parse_multistatus(xml: &str) -> Result<Vec<DavEntry>> {
    let mut entries = Vec::new();
    for response_xml in split_elements(xml, "response") {
        let href = element_text(&response_xml, "href").unwrap_or_default();
        if href.is_empty() {
            continue;
        }
        // Props live in propstat blocks, each with its own status:
        // a 404 propstat (unknown props) must not shadow the 200 one,
        // and a bare <status> marks a per-resource error (partial
        // MOVE/COPY/DELETE inside a 207).
        let propstats = split_elements(&response_xml, "propstat");
        let mut status = 200u16;
        let mut props_xml = response_xml.clone();
        if propstats.is_empty() {
            if let Some(st) = element_text(&response_xml, "status") {
                status = parse_http_status(&st).unwrap_or(status);
            }
        } else {
            let mut chosen: Option<String> = None;
            for block in &propstats {
                let block_status = element_text(block, "status")
                    .and_then(|st| parse_http_status(&st))
                    .unwrap_or(200);
                if (200..300).contains(&block_status) {
                    chosen = Some(block.clone());
                    status = block_status;
                    break;
                }
                status = block_status;
            }
            if let Some(block) = chosen {
                props_xml = block;
            }
        }
        let decoded_href = percent_decode(&href);
        let display_name = element_text(&props_xml, "displayname")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                decoded_href
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .to_string()
            });
        let is_collection = split_elements(&props_xml, "collection")
            .into_iter()
            .next()
            .is_some()
            || props_xml.contains(":collection")
            || href.ends_with('/');
        entries.push(DavEntry {
            href: decoded_href,
            display_name,
            is_collection,
            content_length: element_text(&props_xml, "getcontentlength")
                .and_then(|s| s.trim().parse().ok()),
            content_type: element_text(&props_xml, "getcontenttype"),
            last_modified: element_text(&props_xml, "getlastmodified"),
            etag: element_text(&props_xml, "getetag"),
            creation_date: element_text(&props_xml, "creationdate"),
            status,
        });
    }
    if entries.is_empty() && !xml.contains("multistatus") {
        return invalid("not a DAV multistatus document");
    }
    Ok(entries)
}

/// `HTTP/1.1 404 Not Found` -> 404.
fn parse_http_status(text: &str) -> Option<u16> {
    text.split_whitespace().nth(1)?.parse().ok()
}

/// Inner XML of every `<...:name>...</...:name>` element (non-nested use).
fn split_elements(xml: &str, local_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(open) = find_open_tag(rest, local_name) {
        let after_open = &rest[open.end..];
        if open.self_closing {
            out.push(String::new());
            rest = after_open;
            continue;
        }
        match find_close_tag(after_open, local_name) {
            Some((start, end)) => {
                out.push(after_open[..start].to_string());
                rest = &after_open[end..];
            }
            None => break,
        }
    }
    out
}

struct TagMatch {
    end: usize,
    self_closing: bool,
}

fn tag_local_name(tag: &str) -> &str {
    tag.rsplit(':').next().unwrap_or(tag)
}

/// Find `<prefix:name ...>` or `<name ...>`; returns offset just past `>`.
fn find_open_tag(xml: &str, local_name: &str) -> Option<TagMatch> {
    let mut search_from = 0;
    while let Some(rel) = xml[search_from..].find('<') {
        let lt = search_from + rel;
        let rest = &xml[lt + 1..];
        if rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('!') {
            search_from = lt + 1;
            continue;
        }
        let name_end = rest
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        if tag_local_name(&rest[..name_end]) == local_name {
            let gt = rest.find('>')?;
            return Some(TagMatch {
                end: lt + 1 + gt + 1,
                self_closing: rest[..gt].trim_end().ends_with('/'),
            });
        }
        search_from = lt + 1;
    }
    None
}

/// Find `</prefix:name>`; returns (start, end) offsets.
fn find_close_tag(xml: &str, local_name: &str) -> Option<(usize, usize)> {
    let mut search_from = 0;
    while let Some(rel) = xml[search_from..].find("</") {
        let lt = search_from + rel;
        let rest = &xml[lt + 2..];
        let name_end = rest
            .find(|c: char| c.is_whitespace() || c == '>')
            .unwrap_or(rest.len());
        if tag_local_name(&rest[..name_end]) == local_name {
            let gt = rest.find('>')?;
            return Some((lt, lt + 2 + gt + 1));
        }
        search_from = lt + 2;
    }
    None
}

fn element_text(xml: &str, local_name: &str) -> Option<String> {
    split_elements(xml, local_name)
        .into_iter()
        .next()
        .map(|inner| xml_unescape(inner.trim()))
}

pub fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let Some(semi) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        let entity = &tail[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=semi]),
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    out
}

// ---------- FTP ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtpEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    /// Raw permission string (Unix listings), e.g. `drwxr-xr-x`.
    /// For MLSD entries this is synthesized from the `UNIX.mode`
    /// fact when the server sends one, else empty.
    pub permissions: String,
    /// Raw date/time text as the server sent it. MLSD entries
    /// carry the normalized `YYYY-MM-DD HH:MM:SS UTC` form of
    /// the `modify` fact.
    pub modified: String,
    /// Modification time as Unix seconds, when the server gave a
    /// machine-readable UTC timestamp (MLSD `modify`/`create`
    /// facts). `None` for LIST entries: their dates are
    /// locale-shaped text with no year/timezone guarantee, so no
    /// instant is invented from them.
    pub modified_unix: Option<i64>,
}

/// Copy one FTP data connection to `writer` in bounded chunks:
/// the streaming core behind
/// [`FtpClient::transfer_to_writer`], split out so short reads,
/// the exact-cap boundary, cancellation, and writer failure
/// are unit-testable over in-memory streams. Writes at most
/// `cap` bytes; one probe byte past the cap proves the
/// transfer is longer and fails it after the cap prefix.
/// `progress(bytes_written, 0)` after each chunk, `false`
/// cancels. Returns the bytes written.
fn stream_ftp_data_to_writer(
    reader: &mut dyn Read,
    cap: u64,
    writer: &mut dyn Write,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<u64> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut written: u64 = 0;
    loop {
        let remaining = cap - written;
        // Read at most one byte past the cap so an over-cap
        // transfer is detected without buffering it.
        let want = if remaining >= buf.len() as u64 {
            buf.len()
        } else {
            (remaining + 1) as usize
        };
        let n = read_retrying_interrupted(reader, &mut buf[..want])?;
        if n == 0 {
            return Ok(written);
        }
        if n as u64 > remaining {
            writer.write_all(&buf[..remaining as usize])?;
            return invalid(format!("ftp transfer exceeds {cap} byte cap"));
        }
        writer.write_all(&buf[..n])?;
        written += n as u64;
        if !progress(written, 0) {
            return invalid(format!("ftp transfer cancelled after {written} bytes"));
        }
    }
}

pub struct FtpClient {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    timeout: Duration,
    /// FEAT probe cache: `None` = not probed yet, `Some(lines)` =
    /// feature lines the server advertised (empty when FEAT was
    /// refused or unparseable, so it is never probed twice).
    features: Option<Vec<String>>,
    /// True once MLSD was refused as unimplemented (500/502/504)
    /// despite FEAT advertising MLST; listings then use LIST for
    /// the rest of the session instead of re-trying MLSD.
    mlsd_refused: bool,
    /// True once `OPTS MLST ...` fact selection was attempted.
    mlsd_facts_selected: bool,
    /// True once EPSV was refused as unimplemented/unsupported
    /// (500/501/502/504/522); data connections then use classic
    /// PASV for the rest of the session instead of re-trying EPSV
    /// before every transfer.
    epsv_refused: bool,
    /// True once MFMT was refused as unimplemented (500/502/504)
    /// despite FEAT advertising it; uploads then stop trying to
    /// preserve timestamps for the rest of the session.
    mfmt_refused: bool,
}

impl FtpClient {
    pub fn connect(host: &str, port: u16) -> Result<FtpClient> {
        Self::connect_with_timeout(host, port, Duration::from_secs(30))
    }

    pub fn connect_with_timeout(host: &str, port: u16, timeout: Duration) -> Result<FtpClient> {
        let stream = connect(host, port, timeout)?;
        let writer = stream.try_clone()?;
        let mut client = FtpClient {
            reader: BufReader::new(stream),
            writer,
            timeout,
            features: None,
            mlsd_refused: false,
            mlsd_facts_selected: false,
            epsv_refused: false,
            mfmt_refused: false,
        };
        let (code, message) = client.read_reply()?;
        if code != 220 {
            return Err(NetError::Ftp { code, message });
        }
        Ok(client)
    }

    /// Read a (possibly multi-line) FTP reply: `230-...` continues until
    /// a line starting `230 `. The returned message joins every line's
    /// text with `\n` (continuation lines kept verbatim): FEAT and
    /// MLST carry their payload in the continuation lines, so dropping
    /// them would make those replies unreadable.
    fn read_reply(&mut self) -> Result<(u16, String)> {
        let mut code: Option<u16> = None;
        let mut message = String::new();
        let mut reply_bytes: u64 = 0;
        loop {
            let line = read_line_capped(&mut self.reader, MAX_NET_LINE_BYTES, "ftp reply line")?;
            if line.is_empty() {
                return invalid("ftp server closed connection");
            }
            reply_bytes += line.len() as u64;
            if reply_bytes > MAX_FTP_REPLY_BYTES {
                return invalid(format!("ftp reply exceeds {MAX_FTP_REPLY_BYTES} byte cap"));
            }
            let line = line.trim_end_matches(['\r', '\n']);
            if line.len() >= 3 && line[..3].chars().all(|c| c.is_ascii_digit()) {
                let this_code: u16 = line[..3].parse().unwrap_or(0);
                let separator = line.as_bytes().get(3).copied();
                match code {
                    None => {
                        code = Some(this_code);
                        message = line[3..].trim_start_matches([' ', '-']).to_string();
                        if separator != Some(b'-') {
                            return Ok((this_code, message));
                        }
                        continue;
                    }
                    Some(first) if this_code == first && separator == Some(b' ') => {
                        let tail = line[3..].trim_start_matches(' ');
                        if !tail.is_empty() {
                            message.push('\n');
                            message.push_str(tail);
                        }
                        return Ok((first, message));
                    }
                    _ => {}
                }
            }
            // Continuation line of a multi-line reply.
            if code.is_none() {
                return invalid(format!("bad ftp reply: {line:?}"));
            }
            message.push('\n');
            message.push_str(line);
        }
    }

    fn command(&mut self, command: &str) -> Result<(u16, String)> {
        self.writer.write_all(command.as_bytes())?;
        self.writer.write_all(b"\r\n")?;
        self.read_reply()
    }

    fn expect(&mut self, command: &str, ok: &[u16]) -> Result<(u16, String)> {
        let (code, message) = self.command(command)?;
        if ok.contains(&code) {
            Ok((code, message))
        } else {
            Err(NetError::Ftp { code, message })
        }
    }

    pub fn login(&mut self, username: &str, password: &str) -> Result<()> {
        let (code, message) = self.command(&format!("USER {username}"))?;
        match code {
            230 => Ok(()),
            331 => {
                self.expect(&format!("PASS {password}"), &[230])?;
                Ok(())
            }
            _ => Err(NetError::Ftp { code, message }),
        }
    }

    pub fn pwd(&mut self) -> Result<String> {
        let (_, message) = self.expect("PWD", &[257])?;
        // 257 "/path" is the current directory; quotes inside are doubled.
        let Some(start) = message.find('"') else {
            return Ok(message);
        };
        let rest = &message[start + 1..];
        let mut path = String::new();
        let mut chars = rest.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    path.push('"');
                } else {
                    break;
                }
            } else {
                path.push(c);
            }
        }
        Ok(path)
    }

    pub fn cwd(&mut self, path: &str) -> Result<()> {
        self.expect(&format!("CWD {path}"), &[250])?;
        Ok(())
    }

    pub fn cdup(&mut self) -> Result<()> {
        self.expect("CDUP", &[200, 250])?;
        Ok(())
    }

    /// Open a passive data connection. EPSV (RFC 2428) is tried
    /// first: its reply carries only a port, so the data
    /// connection goes to the control connection's peer address —
    /// the only form that works over IPv6, and immune to the
    /// bogus/private IPv4 address a NATted server often puts in a
    /// PASV tuple. A server that refuses EPSV as unimplemented or
    /// unsupported (500/501/502/504, or 522 network protocol not
    /// supported) is remembered and classic PASV serves this and
    /// every later transfer on the session; any other EPSV error
    /// (421 closing, a malformed 229, a refused data connect) is
    /// surfaced, not masked by a PASV retry.
    fn passive_connect(&mut self) -> Result<TcpStream> {
        if !self.epsv_refused {
            let (code, message) = self.command("EPSV")?;
            match code {
                229 => {
                    let port = parse_epsv_response(&message)?;
                    let peer = self.writer.peer_addr()?;
                    return connect(&peer.ip().to_string(), port, self.timeout);
                }
                500 | 501 | 502 | 504 | 522 => {
                    self.epsv_refused = true;
                }
                _ => return Err(NetError::Ftp { code, message }),
            }
        }
        let (_, message) = self.expect("PASV", &[227])?;
        let (host, port) = parse_pasv_response(&message)?;
        connect(&host, port, self.timeout)
    }

    /// Run a transfer command over a fresh passive data
    /// connection, refusing a transfer over `cap` bytes
    /// (judged by bytes actually read). Buffered form of
    /// [`FtpClient::transfer_to_writer`].
    fn transfer(&mut self, command: &str, cap: u64) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.transfer_to_writer(command, cap, &mut bytes, &mut |_, _| true)?;
        Ok(bytes)
    }

    /// Streaming form of [`FtpClient::transfer`]: copy the data
    /// connection to `writer` in bounded chunks, never holding
    /// the transfer whole in memory, and return the bytes
    /// written. At most `cap` bytes reach `writer`; a transfer
    /// longer than `cap` writes exactly that prefix, then fails
    /// with a byte-cap error. `progress(bytes_written, 0)` runs
    /// after each chunk (total unknown, as in the recursive
    /// walks); returning `false` cancels cooperatively after
    /// that chunk. On cap/cancel/writer/read failure the data
    /// connection is dropped and the final control reply is
    /// drained best-effort, so the session stays usable for the
    /// next item when the server answers; bytes already written
    /// stay written, so callers discard or resume the partial
    /// output themselves.
    fn transfer_to_writer(
        &mut self,
        command: &str,
        cap: u64,
        writer: &mut dyn Write,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<u64> {
        let mut data = self.passive_connect()?;
        let (code, message) = self.command(command)?;
        if code != 150 && code != 125 {
            return Err(NetError::Ftp { code, message });
        }
        let result = stream_ftp_data_to_writer(&mut data, cap, writer, progress);
        drop(data);
        match result {
            Ok(written) => {
                let (code, message) = self.read_reply()?;
                if code != 226 && code != 250 {
                    return Err(NetError::Ftp { code, message });
                }
                Ok(written)
            }
            Err(e) => {
                // Drain the final reply so the session stays
                // usable for the next item; a cap/cancel/writer
                // refusal is per-transfer, not a broken session.
                let _ = self.read_reply();
                Err(e)
            }
        }
    }

    /// Probe FEAT once (RFC 2389) and cache the advertised feature
    /// lines (trimmed, e.g. `MLST type*;size*;modify*;`). A refused
    /// or malformed FEAT caches an empty list: feature probing is
    /// best-effort and must never break a session that plain LIST
    /// would have served. Transport errors still surface.
    pub fn features(&mut self) -> Result<&[String]> {
        if self.features.is_none() {
            let (code, message) = self.command("FEAT")?;
            self.features = Some(if code == 211 {
                parse_feat_reply(&message)
            } else {
                Vec::new()
            });
        }
        Ok(self.features.as_deref().unwrap_or(&[]))
    }

    /// Facts the server advertised for MLST/MLSD (from the FEAT
    /// `MLST` line, `*` selection markers stripped), or `None`
    /// when MLST is not advertised.
    fn advertised_mlst_facts(&mut self) -> Result<Option<Vec<String>>> {
        let features = self.features()?.to_vec();
        Ok(features.iter().find_map(|line| {
            let (name, rest) = line.split_once(char::is_whitespace)?;
            if !name.eq_ignore_ascii_case("MLST") {
                return None;
            }
            Some(
                rest.split(';')
                    .map(|fact| fact.trim().trim_end_matches('*').to_string())
                    .filter(|fact| !fact.is_empty())
                    .collect(),
            )
        }))
    }

    /// Ask the server to include the facts we consume (RFC 3659
    /// `OPTS MLST`), intersected with what FEAT advertised so we
    /// never request a fact the server does not know. Attempted
    /// once per session; a refusal is ignored (the server's
    /// default fact set still parses).
    fn select_mlsd_facts(&mut self, advertised: &[String]) -> Result<()> {
        if self.mlsd_facts_selected {
            return Ok(());
        }
        self.mlsd_facts_selected = true;
        const WANTED: [&str; 6] = ["type", "size", "modify", "create", "perm", "UNIX.mode"];
        let chosen: Vec<&str> = advertised
            .iter()
            .map(String::as_str)
            .filter(|fact| WANTED.iter().any(|w| w.eq_ignore_ascii_case(fact)))
            .collect();
        if !chosen.is_empty() {
            let _ = self.command(&format!("OPTS MLST {};", chosen.join(";")));
        }
        Ok(())
    }

    /// List a directory. When the server advertises MLST in FEAT,
    /// this uses RFC 3659 MLSD machine-readable listings (exact
    /// type/size and UTC `modify` timestamps, names with spaces
    /// unambiguous); otherwise — and when MLSD is refused as
    /// unimplemented despite the advertisement — it falls back to
    /// LIST parsing. A 550-style refusal (no such directory) is
    /// surfaced, not masked by a LIST retry.
    pub fn list(&mut self, path: Option<&str>) -> Result<Vec<FtpEntry>> {
        self.expect("TYPE I", &[200])?;
        if !self.mlsd_refused {
            if let Some(facts) = self.advertised_mlst_facts()? {
                self.select_mlsd_facts(&facts)?;
                let command = match path {
                    Some(p) => format!("MLSD {p}"),
                    None => "MLSD".to_string(),
                };
                match self.transfer(&command, MAX_FTP_LISTING_BYTES) {
                    Ok(bytes) => {
                        let text = String::from_utf8_lossy(&bytes);
                        return Ok(text.lines().filter_map(parse_mlsd_line).collect());
                    }
                    Err(NetError::Ftp { code, .. }) if matches!(code, 500 | 502 | 504) => {
                        // Advertised but not implemented: remember
                        // and fall through to LIST for this and
                        // every later listing on the session.
                        self.mlsd_refused = true;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        let command = match path {
            Some(p) => format!("LIST {p}"),
            None => "LIST".to_string(),
        };
        let bytes = self.transfer(&command, MAX_FTP_LISTING_BYTES)?;
        let text = String::from_utf8_lossy(&bytes);
        Ok(text.lines().filter_map(parse_list_line).collect())
    }

    /// Stat one path with RFC 3659 MLST. Unlike [`Self::list`]
    /// there is no LIST fallback (a LIST of a file path is not a
    /// stat), so a server without MLST surfaces its refusal.
    pub fn mlst(&mut self, path: &str) -> Result<FtpEntry> {
        if path.contains(['\r', '\n']) {
            return invalid(format!("bad ftp path: {path:?}"));
        }
        if let Some(facts) = self.advertised_mlst_facts()? {
            self.select_mlsd_facts(&facts)?;
        }
        let (_, message) = self.expect(&format!("MLST {path}"), &[250])?;
        // 250-Listing <path>\n <facts>; <name>\n250 End: the entry
        // is the continuation line starting with a space.
        message
            .lines()
            .find_map(|line| line.strip_prefix(' ').and_then(parse_mlsd_line))
            .ok_or_else(|| NetError::Invalid(format!("no MLST entry in reply: {message:?}")))
    }

    pub fn retr(&mut self, path: &str) -> Result<Vec<u8>> {
        self.retr_from(path, 0)
    }

    /// Download `path` starting at byte `offset` (RFC 959 `REST`,
    /// the resume mechanism): `TYPE I`, then `REST offset` must be
    /// accepted with 350 before the `RETR`. A server that refuses
    /// `REST` (502/504/550...) surfaces that refusal as an error —
    /// the transfer is never silently restarted from zero, which
    /// would corrupt a caller appending to a partial file.
    /// `offset == 0` is a plain [`FtpClient::retr`] and sends no
    /// `REST`. The returned bytes are only the tail from `offset`;
    /// verifying the total against [`FtpClient::size`] (or the
    /// listing size) is the caller's job, as in
    /// [`FtpClient::download_dir`].
    pub fn retr_from(&mut self, path: &str, offset: u64) -> Result<Vec<u8>> {
        if path.is_empty() || path.contains(['\r', '\n']) {
            return invalid(format!("bad ftp path: {path:?}"));
        }
        self.retr_from_capped(path, offset, MAX_FTP_FILE_BYTES)
    }

    fn retr_from_capped(&mut self, path: &str, offset: u64, cap: u64) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.retr_from_to_writer(path, offset, cap, &mut bytes, &mut |_, _| true)?;
        Ok(bytes)
    }

    /// Stream `path` to `writer` in bounded chunks instead of
    /// buffering it whole like [`FtpClient::retr`], capped at
    /// [`MAX_FTP_FILE_BYTES`]. Returns the bytes written; see
    /// [`FtpClient::retr_from_to_writer`] for cap, progress, and
    /// cancellation semantics.
    pub fn retr_to_writer(&mut self, path: &str, writer: &mut dyn Write) -> Result<u64> {
        self.retr_from_to_writer(path, 0, MAX_FTP_FILE_BYTES, writer, &mut |_, _| true)
    }

    /// Streaming [`FtpClient::retr_from`]: download `path` from
    /// byte `offset` (RFC 959 `REST` when `offset > 0`, refused
    /// `REST` surfaced, never silently restarted from zero) to
    /// `writer` in bounded chunks, writing at most `cap` bytes
    /// and failing with a byte-cap error past that prefix.
    /// `progress(bytes_written, 0)` runs after each chunk;
    /// returning `false` cancels after that chunk with a
    /// cancelled error. Writer and data-connection errors
    /// surface as-is after the final control reply is drained
    /// best-effort, keeping the session usable when the server
    /// answers. Bytes already written stay written on any
    /// failure, so the caller owns discarding/resuming the
    /// partial output.
    pub fn retr_from_to_writer(
        &mut self,
        path: &str,
        offset: u64,
        cap: u64,
        writer: &mut dyn Write,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<u64> {
        if path.is_empty() || path.contains(['\r', '\n']) {
            return invalid(format!("bad ftp path: {path:?}"));
        }
        self.expect("TYPE I", &[200])?;
        if offset > 0 {
            self.expect(&format!("REST {offset}"), &[350])?;
        }
        self.transfer_to_writer(&format!("RETR {path}"), cap, writer, progress)
    }

    /// Size of `path` in bytes via RFC 3659 `SIZE` (`213 <bytes>`),
    /// measured in binary mode (`TYPE I` first, since the RFC makes
    /// the answer type-dependent) so it matches what
    /// [`FtpClient::retr`] would transfer. A 213 reply whose size
    /// does not parse as a non-negative integer is an error, never
    /// a guessed size; a server without `SIZE` surfaces its
    /// refusal code.
    pub fn size(&mut self, path: &str) -> Result<u64> {
        if path.is_empty() || path.contains(['\r', '\n']) {
            return invalid(format!("bad ftp path: {path:?}"));
        }
        self.expect("TYPE I", &[200])?;
        let (_, message) = self.expect(&format!("SIZE {path}"), &[213])?;
        message
            .split_whitespace()
            .next()
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or_else(|| NetError::Invalid(format!("bad SIZE reply: {message:?}")))
    }

    pub fn stor(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.stor_reader(path, &mut io::Cursor::new(data))?;
        Ok(())
    }

    /// [`Self::stor`] streaming from `reader` in chunks, so a
    /// large local file is never held whole in memory. Returns
    /// the bytes copied. A mid-stream read error surfaces after
    /// the partial transfer, like a dropped connection.
    pub fn stor_reader(&mut self, path: &str, reader: &mut dyn Read) -> Result<u64> {
        if path.is_empty() || path.contains(['\r', '\n']) {
            return invalid(format!("bad ftp path: {path:?}"));
        }
        self.expect("TYPE I", &[200])?;
        let mut stream = self.passive_connect()?;
        let (code, message) = self.command(&format!("STOR {path}"))?;
        if code != 150 && code != 125 {
            return Err(NetError::Ftp { code, message });
        }
        let copied = io::copy(reader, &mut stream)?;
        drop(stream);
        let (code, message) = self.read_reply()?;
        if code != 226 && code != 250 {
            return Err(NetError::Ftp { code, message });
        }
        Ok(copied)
    }

    pub fn delete(&mut self, path: &str) -> Result<()> {
        self.expect(&format!("DELE {path}"), &[250])?;
        Ok(())
    }

    pub fn mkdir(&mut self, path: &str) -> Result<()> {
        self.expect(&format!("MKD {path}"), &[257])?;
        Ok(())
    }

    /// Remove a directory with RMD. Servers refuse non-empty
    /// directories (typically 550); that error is surfaced as-is,
    /// no recursive delete is attempted.
    pub fn remove_dir(&mut self, path: &str) -> Result<()> {
        self.expect(&format!("RMD {path}"), &[250])?;
        Ok(())
    }

    /// Rename (or move) `from` to `to` with the RNFR/RNTO pair.
    /// RNTO is only sent after the server accepts RNFR with 350;
    /// a refused RNFR surfaces its error and leaves the session
    /// usable for the next command.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.expect(&format!("RNFR {from}"), &[350])?;
        self.expect(&format!("RNTO {to}"), &[250])?;
        Ok(())
    }

    /// Whether FEAT advertised `name` (case-insensitive first word
    /// of a feature line, e.g. `MFMT` in `MFMT` or `MLST` in
    /// `MLST type*;size*;`). Probes FEAT once, like
    /// [`FtpClient::features`].
    fn advertises(&mut self, name: &str) -> Result<bool> {
        Ok(self.features()?.iter().any(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|word| word.eq_ignore_ascii_case(name))
        }))
    }

    /// Modification time of `path` as Unix seconds, via RFC 3659
    /// MDTM (`213 YYYYMMDDHHMMSS[.fraction]`, UTC). A 213 reply
    /// whose timestamp does not parse is an error, never a guessed
    /// instant; a server without MDTM surfaces its refusal code.
    pub fn mdtm(&mut self, path: &str) -> Result<i64> {
        if path.is_empty() || path.contains(['\r', '\n']) {
            return invalid(format!("bad ftp path: {path:?}"));
        }
        let (_, message) = self.expect(&format!("MDTM {path}"), &[213])?;
        let stamp = message.split_whitespace().next().unwrap_or("");
        parse_mlsd_time(stamp)
            .map(|(unix, _)| unix)
            .ok_or_else(|| NetError::Invalid(format!("bad MDTM reply: {message:?}")))
    }

    /// Set the modification time of `path` via RFC 3659 MFMT.
    /// `unix` must fall in years 0000-9999 (the wire format's
    /// range); anything outside is refused before sending. The
    /// RFC reply is 213; 200/250 are accepted too because some
    /// servers answer MFMT with a plain success code. Callers who
    /// only want this when supported should check FEAT first, as
    /// [`FtpClient::upload_dir`] does.
    pub fn set_modified(&mut self, path: &str, unix: i64) -> Result<()> {
        if path.is_empty() || path.contains(['\r', '\n']) {
            return invalid(format!("bad ftp path: {path:?}"));
        }
        let Some(stamp) = format_mlsd_time(unix) else {
            return invalid(format!("modification time out of range: {unix}"));
        };
        self.expect(&format!("MFMT {stamp} {path}"), &[213, 200, 250])?;
        Ok(())
    }

    /// Recursively upload a local directory tree to `remote`
    /// (created with MKD, files sent with STOR, parents before
    /// children, entries in name order). A remote directory that
    /// already exists is merged into: MKD answering 550 is only
    /// accepted after CWD proves the directory is there (the
    /// session's working directory is restored afterwards), so a
    /// permission refusal is never mistaken for "already exists".
    ///
    /// Partial failure is reported, not hidden: a refused STOR,
    /// unreadable local file, symlink (never followed, so cycles
    /// cannot loop), non-UTF-8 name, or name containing CR/LF
    /// (which would inject FTP commands) lands in
    /// [`FtpUploadReport::errors`] and siblings still upload. A
    /// transport-level failure aborts the rest of the walk, since
    /// the session can no longer be trusted. Only upfront
    /// validation (missing/non-directory local path, empty or
    /// CR/LF remote path) returns `Err`. Files stream from
    /// disk in chunks ([`FtpClient::stor_reader`]), never
    /// held whole in memory. When FEAT
    /// advertises MFMT, each uploaded file's local modification
    /// time is restored on the server (counted in
    /// [`FtpUploadReport::mtimes_preserved`]); without the
    /// advertisement no MFMT is sent and the server stamps the
    /// upload moment, as before.
    pub fn upload_dir(&mut self, local: &Path, remote: &str) -> Result<FtpUploadReport> {
        self.upload_dir_progress(local, remote, &mut |_, _| true)
    }

    /// [`FtpClient::upload_dir`] with progress and cooperative
    /// cancellation between entries: `progress(items_done, 0)`
    /// (the total is not known before the walk) returning
    /// `false` stops the walk and sets
    /// [`FtpUploadReport::cancelled`]. A single file's STOR is
    /// not interrupted mid-transfer.
    pub fn upload_dir_progress(
        &mut self,
        local: &Path,
        remote: &str,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<FtpUploadReport> {
        if remote.is_empty() || remote.contains(['\r', '\n']) {
            return invalid(format!("bad remote upload path: {remote:?}"));
        }
        let metadata = std::fs::metadata(local)?;
        if !metadata.is_dir() {
            return invalid(format!("not a directory: {}", local.display()));
        }
        let remote = remote.trim_end_matches('/');
        let remote = if remote.is_empty() { "/" } else { remote };
        let mut report = FtpUploadReport::default();
        self.upload_dir_inner(local, remote, &mut report, progress);
        Ok(report)
    }

    /// Returns false when the walk must stop (broken session).
    fn upload_dir_inner(
        &mut self,
        local: &Path,
        remote: &str,
        report: &mut FtpUploadReport,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> bool {
        match self.ensure_remote_dir(remote, report) {
            DirOutcome::Usable => {}
            DirOutcome::Skip => return true,
            DirOutcome::Abort => return false,
        }
        let entries = match std::fs::read_dir(local) {
            Ok(entries) => entries,
            Err(e) => {
                report.errors.push(format!("{}: {e}", local.display()));
                return true;
            }
        };
        let mut entries: Vec<_> = entries.collect();
        entries.sort_by_key(|e| e.as_ref().map(|e| e.file_name()).unwrap_or_default());
        for entry in entries {
            if !progress(
                (report.files_uploaded + report.dirs_created + report.dirs_existing) as u64,
                0,
            ) {
                report.cancelled = true;
                return false;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    report.errors.push(format!("{}: {e}", local.display()));
                    continue;
                }
            };
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                report.errors.push(format!(
                    "{}: skipped, name is not valid UTF-8",
                    entry.path().display()
                ));
                continue;
            };
            if name.contains(['\r', '\n']) {
                report.errors.push(format!(
                    "{}: skipped, name contains a line break",
                    entry.path().display()
                ));
                continue;
            }
            let child_remote = if remote == "/" {
                format!("/{name}")
            } else {
                format!("{remote}/{name}")
            };
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(e) => {
                    report.errors.push(format!("{child_remote}: {e}"));
                    continue;
                }
            };
            if file_type.is_symlink() {
                report
                    .errors
                    .push(format!("{child_remote}: skipped, symlink not followed"));
            } else if file_type.is_dir() {
                if !self.upload_dir_inner(&entry.path(), &child_remote, report, progress) {
                    return false;
                }
            } else if file_type.is_file() {
                // Open (regular, non-blocking) before STOR so
                // the common unreadable-file error still sends
                // nothing; then stream, never whole-file.
                match foundation::fs::open_regular_nonblocking(&entry.path(), true) {
                    Ok(mut file) => match self.stor_reader(&child_remote, &mut file) {
                        Ok(copied) => {
                            report.files_uploaded += 1;
                            report.bytes_uploaded += copied;
                            if !self.preserve_upload_mtime(&entry.path(), &child_remote, report) {
                                return false;
                            }
                        }
                        Err(e @ NetError::Ftp { .. }) => {
                            // Server refused this file; the session
                            // is still usable for its siblings.
                            report.errors.push(format!("{child_remote}: {e}"));
                        }
                        Err(e) => {
                            report.errors.push(format!("{child_remote}: {e}"));
                            return false;
                        }
                    },
                    Err(e) => report.errors.push(format!("{child_remote}: {e}")),
                }
            } else {
                report
                    .errors
                    .push(format!("{child_remote}: skipped, not a regular file"));
            }
        }
        true
    }

    /// After a successful STOR, restore the local file's
    /// modification time on the server with MFMT — but only when
    /// FEAT advertises MFMT, so servers without it are never sent
    /// a command they would refuse per file. A refusal despite
    /// the advertisement (500/502/504) is remembered for the
    /// session; any MFMT failure lands in the report's errors
    /// (the file itself uploaded fine) and siblings continue.
    /// Returns false only on a transport failure, when the
    /// session can no longer be trusted.
    fn preserve_upload_mtime(
        &mut self,
        local: &Path,
        remote: &str,
        report: &mut FtpUploadReport,
    ) -> bool {
        if self.mfmt_refused {
            return true;
        }
        match self.advertises("MFMT") {
            Ok(false) => return true,
            Ok(true) => {}
            Err(e) => {
                report
                    .errors
                    .push(format!("{remote}: uploaded, timestamp not preserved: {e}"));
                return false;
            }
        }
        let unix = std::fs::metadata(local)
            .and_then(|m| m.modified())
            .ok()
            .and_then(system_time_unix);
        let Some(unix) = unix else {
            report.errors.push(format!(
                "{remote}: uploaded, local modification time unreadable"
            ));
            return true;
        };
        match self.set_modified(remote, unix) {
            Ok(()) => report.mtimes_preserved += 1,
            Err(NetError::Ftp { code, message }) => {
                if matches!(code, 500 | 502 | 504) {
                    self.mfmt_refused = true;
                }
                report.errors.push(format!(
                    "{remote}: uploaded, timestamp not preserved: ftp {code} {message}"
                ));
            }
            Err(e @ NetError::Invalid(_)) => {
                report
                    .errors
                    .push(format!("{remote}: uploaded, timestamp not preserved: {e}"));
            }
            Err(e) => {
                report
                    .errors
                    .push(format!("{remote}: uploaded, timestamp not preserved: {e}"));
                return false;
            }
        }
        true
    }

    fn ensure_remote_dir(&mut self, remote: &str, report: &mut FtpUploadReport) -> DirOutcome {
        if remote == "/" {
            report.dirs_existing += 1;
            return DirOutcome::Usable;
        }
        match self.command(&format!("MKD {remote}")) {
            Ok((257, _)) => {
                report.dirs_created += 1;
                DirOutcome::Usable
            }
            Ok((550, message)) => {
                // 550 covers both "already exists" and "permission
                // denied"; only a successful CWD distinguishes them.
                let saved = match self.pwd() {
                    Ok(saved) => saved,
                    Err(e) => {
                        report.errors.push(format!(
                            "{remote}: ftp 550 {message} (could not verify: {e})"
                        ));
                        return DirOutcome::Skip;
                    }
                };
                if self.cwd(remote).is_err() {
                    report.errors.push(format!("{remote}: ftp 550 {message}"));
                    return DirOutcome::Skip;
                }
                if let Err(e) = self.cwd(&saved) {
                    report.errors.push(format!(
                        "{remote}: could not restore working directory {saved}: {e}; upload stopped"
                    ));
                    return DirOutcome::Abort;
                }
                report.dirs_existing += 1;
                DirOutcome::Usable
            }
            Ok((code, message)) => {
                report
                    .errors
                    .push(format!("{remote}: ftp {code} {message}"));
                DirOutcome::Skip
            }
            Err(e) => {
                report.errors.push(format!("{remote}: {e}"));
                DirOutcome::Abort
            }
        }
    }

    /// Recursively download the remote directory `remote` into the
    /// local directory `local` (created if needed, merged into if it
    /// already exists; parents before children, entries in name
    /// order). The mirror of [`FtpClient::upload_dir`].
    ///
    /// Server-supplied names are untrusted: an entry whose name is
    /// empty or contains a path separator, CR/LF, or NUL is skipped
    /// with an error rather than allowed to escape `local` or inject
    /// FTP commands, `.`/`..` listing rows are ignored, symlinks are
    /// never followed (skipped with an error, so cycles cannot
    /// loop), a duplicate name within one listing is skipped
    /// after the first, and a file whose listed size exceeds
    /// [`MAX_FTP_FILE_BYTES`] is refused by name before any RETR.
    /// Existing local files are never overwritten:
    /// they land in [`FtpDownloadReport::errors`] and siblings still
    /// download, except that a strictly-smaller regular file is
    /// resumed (see below). A server-refused LIST/RETR is likewise
    /// per-item; a transport-level failure aborts the rest of the
    /// walk, since the session can no longer be trusted. Depth is
    /// capped at 64 and the walk at 100,000 entries. Only upfront
    /// validation (empty or CR/LF remote path, local path is an
    /// existing file) returns `Err`.
    ///
    /// Files stream to disk in bounded chunks via
    /// [`FtpClient::retr_from_to_writer`], never held whole in
    /// memory. A fresh file streams to a temp file in the
    /// destination directory and is published under its final
    /// name (hard link, checked rename fallback) only after the
    /// transfer completes, so a cancelled/failed transfer leaves
    /// no partial file claiming to be the download and a name
    /// taken meanwhile is never overwritten. The stream is
    /// capped at the listed size when the listing carries one
    /// (a server sending more than it listed fails that file),
    /// else at [`MAX_FTP_FILE_BYTES`] (a listed size of 0 is
    /// ambiguous between empty and unknown). A partial local
    /// file is resumed by streaming append from `REST`, capped
    /// at exactly the remaining listed bytes and verified to
    /// reach the listed size before it counts as downloaded;
    /// a short tail stays on disk as a still-resumable partial,
    /// and a tail that overruns the listed size is truncated
    /// back to the pre-resume length rather than left looking
    /// complete. A file whose MLSD listing carried a
    /// `modify` timestamp gets that instant restored locally
    /// (counted in [`FtpDownloadReport::mtimes_preserved`]);
    /// LIST-only entries keep the download moment, since their
    /// dates carry no trustworthy instant.
    pub fn download_dir(&mut self, remote: &str, local: &Path) -> Result<FtpDownloadReport> {
        self.download_dir_progress(remote, local, &mut |_, _| true)
    }

    /// [`FtpClient::download_dir`] with progress and cooperative
    /// cancellation: `progress(items_done, 0)` (the total is not
    /// known before the walk) is polled between entries and
    /// after each streamed chunk of a file in progress, so
    /// returning `false` also stops a large file mid-transfer
    /// and sets [`FtpDownloadReport::cancelled`]. A chunk that
    /// reaches the file's listed size is not cancelled: the
    /// transfer is allowed to prove EOF, that file counts as
    /// downloaded, and cancellation lands before the next entry
    /// instead of leaving a complete-length file uncounted.
    pub fn download_dir_progress(
        &mut self,
        remote: &str,
        local: &Path,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<FtpDownloadReport> {
        if remote.is_empty() || remote.contains(['\r', '\n']) {
            return invalid(format!("bad remote download path: {remote:?}"));
        }
        if let Ok(metadata) = std::fs::metadata(local) {
            if !metadata.is_dir() {
                return invalid(format!("not a directory: {}", local.display()));
            }
        }
        let remote = remote.trim_end_matches('/');
        let remote = if remote.is_empty() { "/" } else { remote };
        let mut report = FtpDownloadReport::default();
        let mut budget = FtpWalkBudget::default();
        self.download_dir_inner(remote, local, 0, &mut budget, &mut report, progress);
        Ok(report)
    }

    /// Returns false when the walk must stop (broken session).
    fn download_dir_inner(
        &mut self,
        remote: &str,
        local: &Path,
        depth: usize,
        budget: &mut FtpWalkBudget,
        report: &mut FtpDownloadReport,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> bool {
        if depth > FTP_WALK_MAX_DEPTH {
            report.errors.push(format!(
                "{remote}: skipped, deeper than {FTP_WALK_MAX_DEPTH} levels"
            ));
            return true;
        }
        let existed = local.is_dir();
        if let Err(e) = std::fs::create_dir_all(local) {
            report.errors.push(format!("{}: {e}", local.display()));
            return true;
        }
        if existed {
            report.dirs_existing += 1;
        } else {
            report.dirs_created += 1;
        }
        let mut entries = match self.list(Some(remote)) {
            Ok(entries) => entries,
            Err(e @ NetError::Ftp { .. }) => {
                report.errors.push(format!("{remote}: {e}"));
                return true;
            }
            Err(e) if is_cap_error(&e) => {
                report.errors.push(format!("{remote}: {e}"));
                return true;
            }
            Err(e) => {
                report.errors.push(format!("{remote}: {e}"));
                return false;
            }
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        // HashSet: a server listing with 100k names must not
        // dedup by linear scan per entry.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            if !progress(
                (report.files_downloaded + report.dirs_created + report.dirs_existing) as u64,
                0,
            ) {
                report.cancelled = true;
                return false;
            }
            if !budget.take() {
                report.errors.push(format!(
                    "{remote}: stopped, more than {FTP_WALK_MAX_ENTRIES} entries"
                ));
                return false;
            }
            if !ftp_local_child_name_ok(&entry.name) {
                report.errors.push(format!(
                    "{remote}: skipped entry with unsafe name {:?}",
                    entry.name
                ));
                continue;
            }
            if seen.contains(entry.name.as_str()) {
                report.errors.push(format!(
                    "{remote}/{}: skipped, duplicate name in listing",
                    entry.name
                ));
                continue;
            }
            seen.insert(entry.name.clone());
            let child_remote = ftp_join(remote, &entry.name);
            let child_local = local.join(&entry.name);
            let items_done =
                (report.files_downloaded + report.dirs_created + report.dirs_existing) as u64;
            if entry.is_symlink {
                report
                    .errors
                    .push(format!("{child_remote}: skipped, symlink not followed"));
            } else if entry.is_dir {
                if !self.download_dir_inner(
                    &child_remote,
                    &child_local,
                    depth + 1,
                    budget,
                    report,
                    progress,
                ) {
                    return false;
                }
            } else if entry.size > MAX_FTP_FILE_BYTES {
                // Refuse an absurd listed size by name before
                // any RETR (or resume append): the listing is
                // server-supplied and a multi-GiB promise is
                // either hostile or beyond the per-file cap the
                // stream would enforce anyway.
                report.errors.push(format!(
                    "{child_remote}: skipped, listed size {} exceeds {MAX_FTP_FILE_BYTES} byte cap",
                    entry.size
                ));
            } else if child_local.exists() {
                // Resume, never overwrite: a local regular file
                // strictly smaller than the listed remote size is
                // treated as a partial download of this file (the
                // standard FTP resume assumption — the prefix cannot
                // be verified without a hash the protocol does not
                // offer) and completed with REST + streaming append.
                // Anything else (same size, larger, not a regular
                // file, or a listing with no usable size) is left
                // untouched and reported, exactly as before.
                let local_len = std::fs::metadata(&child_local)
                    .ok()
                    .filter(|m| m.is_file())
                    .map(|m| m.len());
                match local_len {
                    Some(len) if len > 0 && len < entry.size => {
                        if !self.resume_download(
                            &child_remote,
                            &child_local,
                            len,
                            &entry,
                            items_done,
                            report,
                            progress,
                        ) {
                            return false;
                        }
                    }
                    _ => {
                        report.errors.push(format!(
                            "{}: skipped, local file already exists",
                            child_local.display()
                        ));
                    }
                }
            } else if !self.download_fresh_streaming(
                &child_remote,
                &child_local,
                &entry,
                items_done,
                report,
                progress,
            ) {
                return false;
            }
        }
        true
    }

    /// Count one completed download and restore the server's
    /// modification time (MLSD `modify`) instead of stamping
    /// the download moment. LIST entries carry no trustworthy
    /// instant, so their files keep the write time.
    fn note_downloaded_file(
        report: &mut FtpDownloadReport,
        local: &Path,
        entry: &FtpEntry,
        bytes: u64,
        resumed: bool,
    ) {
        report.files_downloaded += 1;
        if resumed {
            report.files_resumed += 1;
        }
        report.bytes_downloaded += bytes;
        if let Some(unix) = entry.modified_unix {
            match set_local_mtime(local, unix) {
                Ok(()) => report.mtimes_preserved += 1,
                Err(e) => report.errors.push(format!(
                    "{}: downloaded, timestamp not preserved: {e}",
                    local.display()
                )),
            }
        }
    }

    /// Stream one fresh file to a temp file in the destination
    /// directory and publish it under its final name only after
    /// the transfer completes, so a cancelled/failed transfer
    /// leaves no partial file claiming to be the download and
    /// an existing destination is never overwritten. Returns
    /// false when the walk must stop (cancellation, or a
    /// transport/local-write failure after which continuing
    /// would only repeat it); a server-refused or over-cap
    /// transfer is per-item and siblings still download.
    fn download_fresh_streaming(
        &mut self,
        remote: &str,
        local: &Path,
        entry: &FtpEntry,
        items_done: u64,
        report: &mut FtpDownloadReport,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> bool {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
        let parent = local
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temp = None;
        for _ in 0..100 {
            let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(
                ".crabby-ftp-download-{}-{n}.part",
                std::process::id()
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(file) => {
                    temp = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    report.errors.push(format!("{}: {e}", local.display()));
                    return true;
                }
            }
        }
        let Some((temp_path, mut file)) = temp else {
            report.errors.push(format!(
                "{}: could not create a temp download file",
                local.display()
            ));
            return true;
        };
        // Cap at the listed size when the listing carries one:
        // a server sending more than it listed fails this file
        // instead of filling the disk past its promise. A
        // listed 0 is empty-or-unknown, so the per-file cap
        // applies and the actual bytes are accepted.
        let cap = if entry.size > 0 {
            entry.size
        } else {
            MAX_FTP_FILE_BYTES
        };
        let result = {
            // Poll cancellation after each chunk, except a
            // chunk reaching the cap: let that transfer prove
            // EOF and count as downloaded, with cancellation
            // landing before the next entry (see
            // `download_dir_progress`).
            let mut poll = |written: u64, _: u64| written >= cap || progress(items_done, 0);
            self.retr_from_to_writer(remote, 0, cap, &mut file, &mut poll)
        };
        let written = match result {
            Ok(written) => match file.flush() {
                Ok(()) => written,
                Err(e) => {
                    drop(file);
                    let _ = std::fs::remove_file(&temp_path);
                    report.errors.push(format!("{}: {e}", local.display()));
                    return true;
                }
            },
            Err(e) => {
                drop(file);
                let _ = std::fs::remove_file(&temp_path);
                if is_cancel_error(&e) {
                    report.cancelled = true;
                    return false;
                }
                let per_item = matches!(e, NetError::Ftp { .. }) || is_cap_error(&e);
                report.errors.push(format!("{remote}: {e}"));
                return per_item;
            }
        };
        drop(file);
        // Publish without ever overwriting: hard link first
        // (fails if the name was taken meanwhile), checked
        // rename only on filesystems without hard links.
        let publish = match std::fs::hard_link(&temp_path, local) {
            Ok(()) => {
                let _ = std::fs::remove_file(&temp_path);
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
            Err(_) if !local.exists() => std::fs::rename(&temp_path, local),
            Err(e) => Err(e),
        };
        match publish {
            Ok(()) => Self::note_downloaded_file(report, local, entry, written, false),
            Err(e) => {
                let _ = std::fs::remove_file(&temp_path);
                if e.kind() == io::ErrorKind::AlreadyExists {
                    report.errors.push(format!(
                        "{}: skipped, local file already exists",
                        local.display()
                    ));
                } else {
                    report.errors.push(format!("{}: {e}", local.display()));
                }
            }
        }
        true
    }

    /// Complete a partial local file (`local_len` bytes already
    /// on disk) from `remote` with `REST` + streaming append,
    /// capped at exactly the remaining listed bytes. Returns
    /// false when the walk must stop (cancellation, or a
    /// transport/local-write failure). The appended length is
    /// verified against the listed remote size before the file
    /// counts as downloaded: a short tail is a per-item error
    /// and stays on disk as a still-resumable partial, while a
    /// tail that reaches the listed size without a clean EOF
    /// (overrun past the cap, refused final reply, dropped
    /// connection) is truncated back to `local_len` rather
    /// than left looking complete. A refused `REST` appends
    /// nothing and leaves the partial file untouched.
    fn resume_download(
        &mut self,
        remote: &str,
        local: &Path,
        local_len: u64,
        entry: &FtpEntry,
        items_done: u64,
        report: &mut FtpDownloadReport,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> bool {
        let mut file = match std::fs::OpenOptions::new().append(true).open(local) {
            Ok(file) => file,
            Err(e) => {
                report
                    .errors
                    .push(format!("{}: resume append failed: {e}", local.display()));
                return true;
            }
        };
        let remaining = entry.size - local_len;
        let result = {
            let mut poll = |written: u64, _: u64| written >= remaining || progress(items_done, 0);
            self.retr_from_to_writer(remote, local_len, remaining, &mut file, &mut poll)
        };
        match result {
            Ok(written) => {
                if let Err(e) = file.flush() {
                    if file.metadata().map(|m| m.len()).unwrap_or(0) >= entry.size {
                        let _ = file.set_len(local_len);
                    }
                    report
                        .errors
                        .push(format!("{}: resume append failed: {e}", local.display()));
                    return true;
                }
                drop(file);
                if written != remaining {
                    report.errors.push(format!(
                        "{remote}: resume sent {written} bytes for a {}-byte file with {local_len} already present; partial file kept",
                        entry.size
                    ));
                    return true;
                }
                Self::note_downloaded_file(report, local, entry, written, true);
                true
            }
            Err(e) => {
                // Bytes appended before the failure are a
                // genuine prefix (TCP order) and stay resumable,
                // unless they already reach the listed size
                // without a clean EOF: that length must not
                // pass as a completed download on the next walk.
                if file.metadata().map(|m| m.len()).unwrap_or(0) >= entry.size {
                    let _ = file.set_len(local_len);
                }
                drop(file);
                if is_cancel_error(&e) {
                    report.cancelled = true;
                    return false;
                }
                if matches!(e, NetError::Ftp { .. }) || is_cap_error(&e) {
                    report
                        .errors
                        .push(format!("{remote}: resume refused, partial file kept: {e}"));
                    return true;
                }
                report.errors.push(format!("{remote}: {e}"));
                false
            }
        }
    }

    /// Recursively delete the remote directory `remote`: children
    /// first (DELE for files and symlinks — a link itself is
    /// removed, never followed — then RMD for each emptied
    /// sub-directory), and `remote` itself last. A directory whose
    /// contents could not all be removed is left in place and
    /// reported, never claimed deleted; siblings of a failed item
    /// still proceed. Unsafe server-supplied names (separator,
    /// CR/LF, NUL) are skipped with an error instead of being sent
    /// back as commands, `.`/`..` rows are ignored, and depth /
    /// entry caps match [`FtpClient::download_dir`]. Only upfront
    /// validation returns `Err`: empty, CR/LF, `.`/`..`, or the
    /// server root `/` (refused outright — recursive delete must
    /// name a real folder).
    pub fn remove_dir_recursive(&mut self, remote: &str) -> Result<FtpDeleteReport> {
        self.remove_dir_recursive_progress(remote, &mut |_, _| true)
    }

    /// [`FtpClient::remove_dir_recursive`] with progress and
    /// cooperative cancellation between entries (see
    /// [`FtpClient::upload_dir_progress`]). Cancellation never
    /// removes a parent whose contents remain.
    pub fn remove_dir_recursive_progress(
        &mut self,
        remote: &str,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<FtpDeleteReport> {
        let trimmed = remote.trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." || remote.contains(['\r', '\n'])
        {
            return invalid(format!("bad remote delete path: {remote:?}"));
        }
        let mut report = FtpDeleteReport::default();
        let mut budget = FtpWalkBudget::default();
        self.remove_dir_recursive_inner(trimmed, 0, &mut budget, &mut report, progress);
        Ok(report)
    }

    /// Returns false when the walk must stop (broken session).
    /// Whether this directory itself was removed is visible in the
    /// report counts/errors, so callers do not need a second flag.
    fn remove_dir_recursive_inner(
        &mut self,
        remote: &str,
        depth: usize,
        budget: &mut FtpWalkBudget,
        report: &mut FtpDeleteReport,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> bool {
        if depth > FTP_WALK_MAX_DEPTH {
            report.errors.push(format!(
                "{remote}: skipped, deeper than {FTP_WALK_MAX_DEPTH} levels"
            ));
            return true;
        }
        let errors_before = report.errors.len();
        let mut entries = match self.list(Some(remote)) {
            Ok(entries) => entries,
            Err(e @ NetError::Ftp { .. }) => {
                report.errors.push(format!("{remote}: {e}"));
                return true;
            }
            Err(e) if is_cap_error(&e) => {
                report.errors.push(format!("{remote}: {e}"));
                return true;
            }
            Err(e) => {
                report.errors.push(format!("{remote}: {e}"));
                return false;
            }
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        // HashSet: a server listing with 100k names must not
        // dedup by linear scan per entry.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            if !budget.take() {
                report.errors.push(format!(
                    "{remote}: stopped, more than {FTP_WALK_MAX_ENTRIES} entries"
                ));
                return false;
            }
            if !ftp_child_name_ok(&entry.name) {
                report.errors.push(format!(
                    "{remote}: skipped entry with unsafe name {:?}",
                    entry.name
                ));
                continue;
            }
            if seen.contains(entry.name.as_str()) {
                report.errors.push(format!(
                    "{remote}/{}: skipped, duplicate name in listing",
                    entry.name
                ));
                continue;
            }
            if !progress((report.files_deleted + report.dirs_deleted) as u64, 0) {
                report.cancelled = true;
                return false;
            }
            seen.insert(entry.name.clone());
            let child = ftp_join(remote, &entry.name);
            if entry.is_dir && !entry.is_symlink {
                if !self.remove_dir_recursive_inner(&child, depth + 1, budget, report, progress) {
                    return false;
                }
            } else {
                match self.delete(&child) {
                    Ok(()) => report.files_deleted += 1,
                    Err(e @ NetError::Ftp { .. }) => {
                        report.errors.push(format!("{child}: {e}"));
                    }
                    Err(e) => {
                        report.errors.push(format!("{child}: {e}"));
                        return false;
                    }
                }
            }
        }
        if report.cancelled {
            return false;
        }
        if report.errors.len() > errors_before {
            report
                .errors
                .push(format!("{remote}: not removed, contents remain"));
            return true;
        }
        match self.remove_dir(remote) {
            Ok(()) => {
                report.dirs_deleted += 1;
                true
            }
            Err(e @ NetError::Ftp { .. }) => {
                report.errors.push(format!("{remote}: {e}"));
                true
            }
            Err(e) => {
                report.errors.push(format!("{remote}: {e}"));
                false
            }
        }
    }

    pub fn quit(mut self) {
        let _ = self.command("QUIT");
    }
}

/// Outcome of a recursive FTP folder upload; see
/// [`FtpClient::upload_dir`]. `errors` holds one entry per
/// skipped/failed item (`remote/path: reason`), so a non-empty
/// list means the upload was partial even when counts are > 0.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FtpUploadReport {
    pub files_uploaded: usize,
    pub dirs_created: usize,
    /// Remote directories that already existed and were merged into.
    pub dirs_existing: usize,
    pub bytes_uploaded: u64,
    /// Files whose local modification time was restored on the
    /// server with MFMT (only attempted when FEAT advertises it).
    pub mtimes_preserved: usize,
    pub errors: Vec<String>,
    /// The progress callback requested cancellation; the walk
    /// stopped between entries and counts describe what was
    /// already transferred, never a completed tree.
    pub cancelled: bool,
}

/// Outcome of a recursive FTP folder download; see
/// [`FtpClient::download_dir`]. `errors` holds one entry per
/// skipped/failed item, so a non-empty list means the download
/// was partial even when counts are > 0.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FtpDownloadReport {
    pub files_downloaded: usize,
    /// Subset of `files_downloaded` completed by resuming a
    /// partial local file with `REST` instead of downloading
    /// from byte zero.
    pub files_resumed: usize,
    pub dirs_created: usize,
    /// Local directories that already existed and were merged into.
    pub dirs_existing: usize,
    pub bytes_downloaded: u64,
    /// Files whose server modification time (MLSD `modify`) was
    /// restored on the local copy.
    pub mtimes_preserved: usize,
    pub errors: Vec<String>,
    /// The progress callback requested cancellation, between
    /// entries or mid-file; counts describe what was already
    /// transferred, never a completed tree, and no partial
    /// fresh file is left under its final name (a resumed
    /// partial stays resumable, short of the listed size).
    pub cancelled: bool,
}

/// Outcome of a recursive FTP folder delete; see
/// [`FtpClient::remove_dir_recursive`]. `errors` holds one entry
/// per item left behind, so a non-empty list means the folder
/// (or part of it) is still on the server.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FtpDeleteReport {
    pub files_deleted: usize,
    pub dirs_deleted: usize,
    pub errors: Vec<String>,
    /// See [`FtpUploadReport::cancelled`]. A cancelled delete
    /// leaves every not-yet-removed item (and its parents) in
    /// place.
    pub cancelled: bool,
}

const FTP_WALK_MAX_DEPTH: usize = 64;
const FTP_WALK_MAX_ENTRIES: usize = 100_000;

/// Entry budget shared across one recursive walk, so a hostile or
/// looping listing cannot keep the client busy forever.
#[derive(Default)]
struct FtpWalkBudget {
    taken: usize,
}

impl FtpWalkBudget {
    fn take(&mut self) -> bool {
        self.taken += 1;
        self.taken <= FTP_WALK_MAX_ENTRIES
    }
}

/// A server-supplied child name is safe to join onto a remote path
/// only when it is a single plain component. This looser check is
/// for remote-only walks (recursive delete): a Unix server may
/// legitimately hold `a:b`, and deleting it must not be refused
/// for a Windows rule that does not apply on the server.
fn ftp_child_name_ok(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\r', '\n', '\0'])
}

/// A server-supplied child name is safe to join onto a *local*
/// path only when it is legal on every platform CrabbyFiles runs
/// on. Win32 strips trailing dots/spaces per component, so a
/// hostile listing entry named `.. ` (or `...`, `. `) would join
/// as the parent directory and climb out of the chosen download
/// folder; `C:evil.txt` / `file.txt:stream` are drive-relative /
/// NTFS alternate-data-stream spellings and `CON.txt` is a device.
/// The union validator refuses all of those, matching archive
/// extraction, nearby sharing, and rename policy: a Unix file
/// whose name is Windows-illegal is skipped with an error rather
/// than written under a different meaning.
fn ftp_local_child_name_ok(name: &str) -> bool {
    crate::rename::validate_new_name(name).is_ok()
}

fn ftp_join(remote: &str, name: &str) -> String {
    if remote == "/" {
        format!("/{name}")
    } else {
        format!("{remote}/{name}")
    }
}

enum DirOutcome {
    Usable,
    /// This subtree is skipped; siblings may continue.
    Skip,
    /// Session state is untrustworthy; stop the whole walk.
    Abort,
}

/// Parse `227 Entering Passive Mode (127,0,0,1,195,80).`
pub fn parse_pasv_response(message: &str) -> Result<(String, u16)> {
    let start = message
        .find('(')
        .ok_or_else(|| NetError::Invalid(format!("no pasv tuple in: {message}")))?;
    let end = message
        .find(')')
        .ok_or_else(|| NetError::Invalid(format!("no pasv tuple in: {message}")))?;
    let parts: Vec<u16> = message[start + 1..end]
        .split(',')
        .map(|p| p.trim().parse::<u16>())
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| NetError::Invalid(format!("bad pasv tuple in: {message}")))?;
    if parts.len() != 6 || parts.iter().any(|p| *p > 255) {
        return invalid(format!("bad pasv tuple in: {message}"));
    }
    Ok((
        format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]),
        parts[4] * 256 + parts[5],
    ))
}

/// Parse `229 Entering Extended Passive Mode (|||6446|).`
/// (RFC 2428 §3): inside the parentheses the first character is
/// the delimiter, the next two fields (network protocol and
/// address) must be empty, and the last field is the TCP port.
/// Anything else — a non-empty protocol/address field, a missing
/// or mismatched delimiter, port 0 or above 65535 — is refused
/// rather than guessed at.
pub fn parse_epsv_response(message: &str) -> Result<u16> {
    let bad = || NetError::Invalid(format!("bad epsv reply: {message}"));
    let start = message.find('(').ok_or_else(bad)?;
    let end = message[start..]
        .find(')')
        .map(|i| start + i)
        .ok_or_else(bad)?;
    let inner = &message[start + 1..end];
    let mut chars = inner.chars();
    let delim = chars.next().ok_or_else(bad)?;
    if delim.is_ascii_digit() || !delim.is_ascii_graphic() {
        return Err(bad());
    }
    // Exactly: delim delim delim <digits> delim, nothing else.
    let rest = chars.as_str();
    let port_text = rest
        .strip_prefix(delim)
        .and_then(|r| r.strip_prefix(delim))
        .and_then(|r| r.strip_suffix(delim))
        .ok_or_else(bad)?;
    if port_text.is_empty() || !port_text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    match port_text.parse::<u32>() {
        Ok(port) if (1..=65535).contains(&port) => Ok(port as u16),
        _ => Err(bad()),
    }
}

/// Parse one `LIST` line, Unix (`-rw-r--r-- 1 user group 123 Jan 1 2020
/// name`) or DOS (`01-01-20  10:00AM <DIR> name`) style.
pub fn parse_list_line(line: &str) -> Option<FtpEntry> {
    let line = line.trim_end();
    if line.is_empty() || line.starts_with("total ") {
        return None;
    }
    // DOS style: MM-DD-YY hh:mmAM <DIR>|size name
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() >= 4
        && fields[0].len() == 8
        && fields[0].as_bytes().get(2) == Some(&b'-')
        && (fields[1].ends_with("AM") || fields[1].ends_with("PM"))
    {
        let is_dir = fields[2] == "<DIR>";
        let size = if is_dir {
            0
        } else {
            fields[2].parse().unwrap_or(0)
        };
        let name = fields[3..].join(" ");
        return Some(FtpEntry {
            name,
            is_dir,
            is_symlink: false,
            size,
            permissions: String::new(),
            modified: format!("{} {}", fields[0], fields[1]),
            modified_unix: None,
        });
    }
    // Unix style: perms links owner group size Mon day time/year name...
    if fields.len() < 9 {
        return None;
    }
    let permissions = fields[0];
    if permissions.len() < 10
        || !matches!(
            permissions.as_bytes()[0],
            b'-' | b'd' | b'l' | b'b' | b'c' | b'p' | b's'
        )
    {
        return None;
    }
    let is_dir = permissions.starts_with('d');
    let is_symlink = permissions.starts_with('l');
    let size = fields[4].parse().unwrap_or(0);
    let modified = format!("{} {} {}", fields[5], fields[6], fields[7]);
    let mut name = fields[8..].join(" ");
    if is_symlink {
        if let Some((target, _)) = name.split_once(" -> ") {
            name = target.to_string();
        }
    }
    Some(FtpEntry {
        name,
        is_dir,
        is_symlink,
        size,
        permissions: permissions.to_string(),
        modified,
        modified_unix: None,
    })
}

/// Parse a FEAT reply message (continuation lines joined with
/// `\n`, see `read_reply`) into feature lines: indented lines
/// between the `211-...` header and the `211 ...` terminator,
/// trimmed. Header/terminator text is not a feature.
pub fn parse_feat_reply(message: &str) -> Vec<String> {
    message
        .lines()
        .skip(1)
        .filter(|line| line.starts_with(char::is_whitespace))
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect()
}

/// Parse one RFC 3659 MLSD/MLST entry line:
/// `type=file;size=123;modify=20261213120000;UNIX.mode=0644; name`.
/// Fact names are case-insensitive; unknown facts are ignored.
/// `cdir`/`pdir` rows (the directory itself and its parent) yield
/// `None`, matching how LIST callers already skip `.`/`..`.
/// The pathname may contain spaces; a leading path prefix some
/// servers echo (`/pub/name`) is reduced to the final component,
/// which is what listing consumers join onto the listed folder.
pub fn parse_mlsd_line(line: &str) -> Option<FtpEntry> {
    let line = line.trim_end_matches(['\r', '\n']);
    let (facts, pathname) = line.split_once("; ")?;
    let pathname = pathname.trim_end_matches('/');
    let name = pathname.rsplit('/').next().unwrap_or(pathname);
    if name.is_empty() {
        return None;
    }
    let mut entry = FtpEntry {
        name: name.to_string(),
        is_dir: false,
        is_symlink: false,
        size: 0,
        permissions: String::new(),
        modified: String::new(),
        modified_unix: None,
    };
    let mut mode: Option<u32> = None;
    let mut created_unix: Option<i64> = None;
    for fact in facts.split(';') {
        let Some((key, value)) = fact.split_once('=') else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "type" => {
                let value = value.trim().to_ascii_lowercase();
                match value.as_str() {
                    "cdir" | "pdir" => return None,
                    "dir" => entry.is_dir = true,
                    // vsftpd/Pure-FTPd spell links OS.unix=symlink
                    // (the value itself contains '='); some use
                    // plain "symlink"/"slink".
                    v if v.ends_with("symlink") || v.ends_with("slink") => {
                        entry.is_symlink = true;
                    }
                    _ => {}
                }
            }
            "size" => entry.size = value.trim().parse().unwrap_or(0),
            "modify" => {
                if let Some((unix, text)) = parse_mlsd_time(value.trim()) {
                    entry.modified_unix = Some(unix);
                    entry.modified = text;
                }
            }
            "create" => {
                created_unix = parse_mlsd_time(value.trim()).map(|(unix, _)| unix);
            }
            "unix.mode" => {
                mode = u32::from_str_radix(value.trim(), 8).ok();
            }
            _ => {}
        }
    }
    if entry.modified_unix.is_none() {
        entry.modified_unix = created_unix;
    }
    if let Some(mode) = mode {
        entry.permissions = unix_mode_string(mode, entry.is_dir, entry.is_symlink);
    }
    Some(entry)
}

/// Parse an RFC 3659 timestamp `YYYYMMDDHHMMSS[.fraction]` (UTC)
/// into Unix seconds plus a normalized display string. Out-of-range
/// fields (month 13, Feb 30, hour 24, leap second 60) yield `None`
/// rather than a silently rolled-over instant.
pub fn parse_mlsd_time(value: &str) -> Option<(i64, String)> {
    let digits = value.split('.').next()?;
    if digits.len() != 14 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num = |range: std::ops::Range<usize>| digits[range].parse::<i64>().ok();
    let (year, month, day) = (num(0..4)?, num(4..6)?, num(6..8)?);
    let (hour, minute, second) = (num(8..10)?, num(10..12)?, num(12..14)?);
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if leap => 29,
        _ => 28,
    };
    if day < 1 || day > days_in_month {
        return None;
    }
    let days = foundation::time::days_from_civil(year, month as u32, day as u32);
    let unix = days * 86400 + hour * 3600 + minute * 60 + second;
    Some((
        unix,
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC"),
    ))
}

/// Format Unix seconds as an RFC 3659 timestamp
/// `YYYYMMDDHHMMSS` (UTC), the inverse of [`parse_mlsd_time`]
/// and the argument form MFMT/MDTM use. Instants outside years
/// 0000-9999 yield `None` rather than a truncated year.
pub fn format_mlsd_time(unix: i64) -> Option<String> {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (year, month, day) = foundation::time::civil_from_days(days);
    if !(0..=9999).contains(&year) {
        return None;
    }
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    Some(format!(
        "{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}"
    ))
}

/// Unix seconds for a filesystem timestamp, including pre-1970
/// instants (negative). Sub-second precision is dropped: the
/// FTP wire format is second-granular without a fraction here.
fn system_time_unix(time: std::time::SystemTime) -> Option<i64> {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => {
            let d = e.duration();
            // duration_since rounds the sub-second part up in
            // magnitude; step to the containing second.
            let secs = i64::try_from(d.as_secs()).ok()?;
            Some(if d.subsec_nanos() == 0 {
                -secs
            } else {
                -secs - 1
            })
        }
    }
}

/// Stamp `path` with modification time `unix` (seconds).
fn set_local_mtime(path: &Path, unix: i64) -> io::Result<()> {
    let time = if unix >= 0 {
        std::time::UNIX_EPOCH + Duration::from_secs(unix as u64)
    } else {
        std::time::UNIX_EPOCH - Duration::from_secs(unix.unsigned_abs())
    };
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)?
        .set_modified(time)
}

/// Synthesize a Unix `ls`-style permission string (`drwxr-sr-t`)
/// from an MLSD `UNIX.mode` octal mode, including setuid/setgid/
/// sticky markers.
fn unix_mode_string(mode: u32, is_dir: bool, is_symlink: bool) -> String {
    let mut out = String::with_capacity(10);
    out.push(if is_symlink {
        'l'
    } else if is_dir {
        'd'
    } else {
        '-'
    });
    // (read, write, execute, special-bit, special-on, special-off)
    let triples = [
        (0o400, 0o200, 0o100, 0o4000, 's', 'S'),
        (0o040, 0o020, 0o010, 0o2000, 's', 'S'),
        (0o004, 0o002, 0o001, 0o1000, 't', 'T'),
    ];
    for (read, write, exec, special, on, off) in triples {
        out.push(if mode & read != 0 { 'r' } else { '-' });
        out.push(if mode & write != 0 { 'w' } else { '-' });
        out.push(match (mode & exec != 0, mode & special != 0) {
            (true, true) => on,
            (false, true) => off,
            (true, false) => 'x',
            (false, false) => '-',
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// Spawn a one-shot mock HTTP server; `handler` maps request text to
    /// raw response bytes. Returns base URL and captured requests.
    fn mock_http<F>(handler: F) -> (String, Arc<Mutex<Vec<String>>>)
    where
        F: Fn(&str) -> Vec<u8> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = captured.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                    request.push_str(&line);
                    if line == "\r\n" {
                        break;
                    }
                }
                if content_length > 0 {
                    let mut body = vec![0u8; content_length];
                    let _ = reader.read_exact(&mut body);
                    request.push_str(&String::from_utf8_lossy(&body));
                }
                let response = handler(&request);
                captured_clone.lock().unwrap().push(request);
                let _ = stream.write_all(&response);
            }
        });
        (format!("http://127.0.0.1:{port}"), captured)
    }

    #[test]
    fn ftp_download_names_use_union_validator() {
        // Delivery proof: MLSD preserves the trailing space, so
        // the download gate is the only thing between a hostile
        // server and a Windows parent-directory join.
        assert_eq!(parse_mlsd_line("type=dir; .. ").unwrap().name, ".. ");
        for bad in [
            ".. ",
            ".. .",
            "...",
            ". ",
            " ",
            "C:evil.txt",
            "file.txt:stream",
            "CON.txt",
            "evil.txt.",
            "a\u{1}b.txt",
            "../evil.txt",
            "x/y.txt",
        ] {
            assert!(!ftp_local_child_name_ok(bad), "{bad:?}");
        }
        assert!(ftp_local_child_name_ok("report (1).txt"));
        assert!(ftp_local_child_name_ok(".hidden"));
        // Remote-only delete keeps the looser check.
        assert!(ftp_child_name_ok("a:b"));
        assert!(!ftp_child_name_ok("../evil.txt"));
    }

    #[test]
    fn url_parse_and_resolve() {
        let url = Url::parse("http://user:pass@example.com:8080/a/b?x=1").unwrap();
        assert_eq!(url.host, "example.com");
        assert_eq!(url.port, 8080);
        assert_eq!(url.path, "/a/b?x=1");
        assert_eq!(url.username.as_deref(), Some("user"));
        assert_eq!(url.host_header(), "example.com:8080");
        assert_eq!(Url::parse("ftp://ftp.example.com").unwrap().port, 21);
        assert_eq!(url.resolve("/other").unwrap().path, "/other");
        assert_eq!(url.resolve("c.txt").unwrap().path, "/a/c.txt");
        assert_eq!(
            url.resolve("http://other.test/x").unwrap().host,
            "other.test"
        );
        assert!(Url::parse("no-scheme").is_err());
    }

    #[test]
    fn proof68_url_and_chunked_hostile() {
        // CRLF / space / control in any component is request-line or
        // header injection once build_http_request interpolates it.
        for bad in [
            "http://example.com/\r\nInjected: 1",
            "http://exa mple.com/",
            "http://example.com\r\nInjected:1/",
            "ht tp://example.com/",
            "http://[::1]junk/",
            "http://[::1]:+80/",
            "http://[::1]:080/",
            "http://example.com:80:90/",
            "http://example.com:+80/",
            "http://example.com:080/",
            "http://example.com:0/",
            "http://:80/",
            "http://user%00name@example.com/",
            "http://user%zz@example.com/",
            "http://example.com/\u{7f}",
        ] {
            assert!(Url::parse(bad).is_err(), "accepted {bad:?}");
        }
        assert!(Url::parse("http://[::1]:8080/x").is_ok());
        // Chunked: overflow size must not panic/wrap; terminal chunk
        // must be properly terminated, no trailing junk; no signed
        // or space-padded size.
        assert!(decode_chunked(b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked(b"0\r\nGARBAGE").is_err());
        assert!(decode_chunked(b"0\r\n").is_err());
        assert!(decode_chunked(b"1\r\na\r\n0\r\n\r\nJUNK").is_err());
        assert!(decode_chunked(b"+1\r\na\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked(b" 1\r\na\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked(b"01\r\na\r\n0\r\n\r\n").is_err());
    }

    #[test]
    fn chunked_decode() {
        let data = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nX-Trailer: 1\r\n\r\n";
        assert_eq!(decode_chunked(data).unwrap(), b"Wikipedia");
        assert!(decode_chunked(b"zz\r\nabc\r\n").is_err());
        assert!(decode_chunked(b"5\r\nab").is_err());
    }

    #[test]
    fn chief1541net_http_body_over_cap_refused() {
        // Declared length over cap: refused before reading.
        let (base, _) = mock_http(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec());
        let mut client = HttpClient::default();
        client.max_body_bytes = 10;
        let err = client.get(&format!("{base}/x")).unwrap_err();
        assert!(err.to_string().contains("byte cap"), "{err}");
        // Undeclared (EOF-delimited) over cap: cut at cap+1.
        let (base, _) = mock_http(|_| {
            let mut r = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
            r.extend_from_slice(&[b'x'; 50]);
            r
        });
        let err = client.get(&format!("{base}/x")).unwrap_err();
        assert!(err.to_string().contains("byte cap"), "{err}");
        // Chunked decoded body over cap.
        let (base, _) =
            mock_http(|_| b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n32\r\n".to_vec());
        // (truncated chunk is also an error; cap path is unit-tested below)
        assert!(client.get(&format!("{base}/x")).is_err());
        assert!(decode_chunked_capped(b"5\r\nhello\r\n0\r\n\r\n", 4).is_err());
        assert_eq!(
            decode_chunked_capped(b"5\r\nhello\r\n0\r\n\r\n", 5).unwrap(),
            b"hello"
        );
        // Exactly at cap passes; short body vs declared is refused.
        let (base, _) =
            mock_http(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec());
        client.max_body_bytes = 5;
        assert_eq!(client.get(&format!("{base}/x")).unwrap().body, b"hello");
        let (base, _) = mock_http(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhi".to_vec());
        client.max_body_bytes = 100;
        let err = client.get(&format!("{base}/x")).unwrap_err();
        assert!(err.to_string().contains("truncated"), "{err}");
        // Oversized header line refused.
        let (base, _) = mock_http(|_| {
            let mut r = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
            r.extend_from_slice(&[b'y'; 70 * 1024]);
            r.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
            r
        });
        let err = client.get(&format!("{base}/x")).unwrap_err();
        assert!(err.to_string().contains("byte cap"), "{err}");
    }

    #[test]
    fn chief1541net_ftp_transfer_cap_and_stor_reader() {
        let (port, _commands, uploaded) = mock_ftp();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        // RETR body (5 bytes) over a 4-byte cap: refused, and
        // the session stays usable for the next transfer.
        let err = ftp.retr_from_capped("hello.txt", 0, 4).unwrap_err();
        assert!(err.to_string().contains("byte cap"), "{err}");
        assert_eq!(ftp.retr("hello.txt").unwrap(), b"hello");
        // Streaming STOR from a reader, bytes counted.
        let mut reader = io::Cursor::new(vec![9u8, 8, 7, 6]);
        assert_eq!(ftp.stor_reader("up.bin", &mut reader).unwrap(), 4);
        assert_eq!(*uploaded.lock().unwrap(), vec![9, 8, 7, 6]);
        ftp.quit();
    }

    #[test]
    fn chief1911_ftp_retr_to_writer_streams_with_progress_and_rest() {
        let (port, _commands, _uploaded) = mock_ftp();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let mut out: Vec<u8> = Vec::new();
        let mut seen: Vec<(u64, u64)> = Vec::new();
        let written = ftp
            .retr_from_to_writer(
                "hello.txt",
                0,
                MAX_FTP_FILE_BYTES,
                &mut out,
                &mut |done, total| {
                    seen.push((done, total));
                    true
                },
            )
            .unwrap();
        assert_eq!(written, 5);
        assert_eq!(out, b"hello");
        assert_eq!(seen, [(5, 0)]);
        // Convenience form and the buffered API both still work
        // on the same session.
        let mut out2: Vec<u8> = Vec::new();
        assert_eq!(ftp.retr_to_writer("hello.txt", &mut out2).unwrap(), 5);
        assert_eq!(out2, b"hello");
        assert_eq!(ftp.retr("hello.txt").unwrap(), b"hello");
        ftp.quit();

        // Streaming from a REST offset sends REST before RETR
        // and streams only the tail.
        let (port, commands) = mock_ftp_resume(true);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let mut tail: Vec<u8> = Vec::new();
        let written = ftp
            .retr_from_to_writer("/pub/Docs/a.txt", 2, 100, &mut tail, &mut |_, _| true)
            .unwrap();
        assert_eq!(written, 3);
        assert_eq!(tail, b"pha");
        ftp.quit();
        let commands = commands.lock().unwrap();
        let rest = commands
            .iter()
            .position(|c| c == "REST 2")
            .expect("REST sent");
        let retr = commands
            .iter()
            .position(|c| c == "RETR /pub/Docs/a.txt")
            .expect("RETR sent");
        assert!(rest < retr, "{commands:?}");
    }

    #[test]
    fn chief1911_ftp_retr_cap_cancel_writer_error_keep_session() {
        struct FailingWriter;
        impl Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(
                    io::ErrorKind::Other,
                    "chief1911 writer boom",
                ))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (port, _commands, _uploaded) = mock_ftp();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        // Over cap: exactly the cap prefix reaches the writer.
        let mut out: Vec<u8> = Vec::new();
        let err = ftp
            .retr_from_to_writer("hello.txt", 0, 4, &mut out, &mut |_, _| true)
            .unwrap_err();
        assert!(err.to_string().contains("byte cap"), "{err}");
        assert_eq!(out, b"hell");
        assert_eq!(ftp.retr("hello.txt").unwrap(), b"hello");
        // Exact cap succeeds (probe byte sees EOF, not excess).
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(
            ftp.retr_from_to_writer("hello.txt", 0, 5, &mut out, &mut |_, _| true)
                .unwrap(),
            5
        );
        assert_eq!(out, b"hello");
        // Cancel after the first chunk.
        let mut out: Vec<u8> = Vec::new();
        let err = ftp
            .retr_from_to_writer("hello.txt", 0, 100, &mut out, &mut |_, _| false)
            .unwrap_err();
        assert!(err.to_string().contains("cancelled"), "{err}");
        assert_eq!(out, b"hello");
        assert_eq!(ftp.retr("hello.txt").unwrap(), b"hello");
        // Writer failure surfaces and the session stays usable.
        let err = ftp
            .retr_from_to_writer("hello.txt", 0, 100, &mut FailingWriter, &mut |_, _| true)
            .unwrap_err();
        assert!(err.to_string().contains("chief1911 writer boom"), "{err}");
        assert_eq!(ftp.retr("hello.txt").unwrap(), b"hello");
        ftp.quit();
    }

    #[test]
    fn chief1911_ftp_stream_core_short_reads_and_boundaries() {
        // Reader yielding at most 2 bytes per call, with an
        // Interrupted error sprinkled in: the core coalesces
        // short reads and reports cumulative progress.
        struct ShortReader {
            data: Vec<u8>,
            pos: usize,
            interrupted: bool,
        }
        impl Read for ShortReader {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if !self.interrupted && self.pos == 4 {
                    self.interrupted = true;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "again"));
                }
                let n = (self.data.len() - self.pos).min(out.len()).min(2);
                out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }
        let data = b"123456789".to_vec();
        let mut reader = ShortReader {
            data: data.clone(),
            pos: 0,
            interrupted: false,
        };
        let mut out: Vec<u8> = Vec::new();
        let mut seen: Vec<u64> = Vec::new();
        let written = stream_ftp_data_to_writer(&mut reader, 9, &mut out, &mut |done, _| {
            seen.push(done);
            true
        })
        .unwrap();
        assert_eq!(written, 9);
        assert_eq!(out, data);
        assert_eq!(seen, [2, 4, 6, 8, 9]);
        // Cap 0 over a non-empty stream: nothing written, cap error.
        let mut reader = io::Cursor::new(b"x".to_vec());
        let mut out: Vec<u8> = Vec::new();
        let err =
            stream_ftp_data_to_writer(&mut reader, 0, &mut out, &mut |_, _| true).unwrap_err();
        assert!(err.to_string().contains("byte cap"), "{err}");
        assert!(out.is_empty());
        // Empty stream at cap 0 is a clean zero.
        let mut reader = io::Cursor::new(Vec::new());
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(
            stream_ftp_data_to_writer(&mut reader, 0, &mut out, &mut |_, _| true).unwrap(),
            0
        );
    }

    /// Drain a streamed body in fixed-size pieces, returning
    /// the bytes and how many non-empty reads produced them.
    fn chief1841_drain_pieces(
        body: &mut HttpBodyReader,
        piece: usize,
    ) -> io::Result<(Vec<u8>, usize)> {
        let mut out = Vec::new();
        let mut pieces = 0;
        loop {
            let mut buf = vec![0u8; piece];
            let n = body.read(&mut buf)?;
            if n == 0 {
                return Ok((out, pieces));
            }
            pieces += 1;
            out.extend_from_slice(&buf[..n]);
        }
    }

    #[test]
    fn chief1841_content_length_streaming_in_pieces() {
        // The server withholds the second half until the
        // client has read the first: the body is genuinely
        // streamed, not buffered whole before returning.
        use std::sync::mpsc;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello",
                )
                .unwrap();
            release_rx.recv().unwrap();
            stream.write_all(b" world").unwrap();
        });
        let mut client = HttpClient::default();
        client.timeout = Duration::from_secs(10);
        let mut response = client
            .request_streaming(
                "GET",
                &format!("http://127.0.0.1:{port}/x"),
                &[],
                None,
                1024,
            )
            .unwrap();
        assert_eq!(response.status, 200);
        assert!(response.is_success());
        assert_eq!(response.header("Content-Type"), Some("text/plain"));
        assert_eq!(response.content_length(), Some(11));
        let mut first = [0u8; 5];
        response.body.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"hello");
        assert_eq!(response.body.bytes_read(), 5);
        release_tx.send(()).unwrap();
        let (rest, pieces) = chief1841_drain_pieces(&mut response.body, 3).unwrap();
        assert_eq!(rest, b" world");
        assert!(pieces >= 2, "body arrived in {pieces} pieces");
        assert_eq!(response.body.bytes_read(), 11);
        // Clean EOF is stable.
        assert_eq!(response.body.read(&mut [0u8; 4]).unwrap(), 0);
    }

    #[test]
    fn chief1841_chunked_streaming() {
        let (base, _) = mock_http(|_| {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n"
                .to_vec()
        });
        let client = HttpClient::default();
        // Cap exactly at the decoded size succeeds.
        let mut response = client
            .request_streaming("GET", &format!("{base}/x"), &[], None, 11)
            .unwrap();
        assert_eq!(response.content_length(), None);
        let (body, pieces) = chief1841_drain_pieces(&mut response.body, 2).unwrap();
        assert_eq!(body, b"hello world");
        assert!(pieces >= 6, "body arrived in {pieces} pieces");
        assert_eq!(response.body.bytes_read(), 11);
        assert_eq!(response.body.read(&mut [0u8; 4]).unwrap(), 0);
    }

    #[test]
    fn chief1841_close_delimited_and_no_body_streaming() {
        // No length, no chunking: body runs to connection
        // close, as the buffered reader already supported.
        let (base, _) = mock_http(|_| b"HTTP/1.1 200 OK\r\n\r\nhello".to_vec());
        let client = HttpClient::default();
        let mut response = client
            .request_streaming("GET", &format!("{base}/x"), &[], None, 5)
            .unwrap();
        assert_eq!(response.content_length(), None);
        let (body, _) = chief1841_drain_pieces(&mut response.body, 2).unwrap();
        assert_eq!(body, b"hello");
        // HEAD: declared length describes a hypothetical GET
        // body; the streamed body is empty.
        let (base, _) = mock_http(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_vec());
        let mut response = client
            .request_streaming("HEAD", &format!("{base}/x"), &[], None, 5)
            .unwrap();
        assert_eq!(response.body.read(&mut [0u8; 4]).unwrap(), 0);
        assert_eq!(response.body.bytes_read(), 0);
    }

    #[test]
    fn chief1841_cap_exceeded_mid_stream() {
        let client = HttpClient::default();
        // Chunked: exactly the cap is delivered, then the
        // next read fails by name instead of truncating.
        let (base, _) = mock_http(|_| {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                .to_vec()
        });
        let mut response = client
            .request_streaming("GET", &format!("{base}/x"), &[], None, 8)
            .unwrap();
        let mut collected = Vec::new();
        let err = loop {
            let mut buf = [0u8; 3];
            match response.body.read(&mut buf) {
                Ok(0) => panic!("over-cap body reported clean EOF"),
                Ok(n) => collected.extend_from_slice(&buf[..n]),
                Err(e) => break e,
            }
        };
        assert_eq!(collected, b"hello wo");
        assert!(err.to_string().contains("byte cap"), "{err}");
        assert_eq!(response.body.bytes_read(), 8);
        // Failure is terminal, never a later clean EOF.
        let err = response.body.read(&mut [0u8; 4]).unwrap_err();
        assert!(err.to_string().contains("byte cap"), "{err}");
        // Declared length over the cap: refused up front.
        let (base, _) = mock_http(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec());
        let err = client
            .request_streaming("GET", &format!("{base}/x"), &[], None, 10)
            .unwrap_err();
        assert!(err.to_string().contains("byte cap"), "{err}");
        // Close-delimited over the cap: cut at the cap, error.
        let (base, _) = mock_http(|_| {
            let mut r = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
            r.extend_from_slice(&[b'x'; 50]);
            r
        });
        let mut response = client
            .request_streaming("GET", &format!("{base}/x"), &[], None, 10)
            .unwrap();
        let mut collected = Vec::new();
        let err = response.body.read_to_end(&mut collected).unwrap_err();
        assert!(err.to_string().contains("byte cap"), "{err}");
        assert_eq!(collected.len(), 10);
        // The client's own cap still binds when it is tighter
        // than the caller's max_bytes.
        let (base, _) =
            mock_http(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec());
        let mut tight = HttpClient::default();
        tight.max_body_bytes = 4;
        let err = tight
            .request_streaming("GET", &format!("{base}/x"), &[], None, 100)
            .unwrap_err();
        assert!(err.to_string().contains("4 byte cap"), "{err}");
    }

    #[test]
    fn chief1841_redirect_get_streaming() {
        let (base, captured) = mock_http(|request| {
            if request.starts_with("GET /old ") {
                b"HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                    .to_vec()
            }
        });
        let client = HttpClient::default();
        let mut response = client
            .request_streaming("GET", &format!("{base}/old"), &[], None, 1024)
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.url.path, "/new");
        let (body, _) = chief1841_drain_pieces(&mut response.body, 2).unwrap();
        assert_eq!(body, b"hello");
        assert_eq!(captured.lock().unwrap().len(), 2);
        // follow_redirects == false returns the redirect
        // unfollowed, for callers validating each hop.
        let mut manual = HttpClient::default();
        manual.follow_redirects = false;
        let mut response = manual
            .request_streaming("GET", &format!("{base}/old"), &[], None, 1024)
            .unwrap();
        assert_eq!(response.status, 302);
        assert_eq!(response.header("Location"), Some("/new"));
        assert_eq!(response.body.read(&mut [0u8; 4]).unwrap(), 0);
        assert_eq!(captured.lock().unwrap().len(), 3);
    }

    #[test]
    fn chief1841_redirect_never_replays_body() {
        // 307 would need the body resent: the redirect comes
        // back unfollowed and no second request is sent.
        let (base, captured) = mock_http(|request| {
            if request.starts_with("POST /submit ") {
                b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 2\r\n\r\nno"
                    .to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nreplayed!".to_vec()
            }
        });
        let client = HttpClient::default();
        let mut response = client
            .request_streaming(
                "POST",
                &format!("{base}/submit"),
                &[],
                Some(b"payload"),
                1024,
            )
            .unwrap();
        assert_eq!(response.status, 307);
        let (body, _) = chief1841_drain_pieces(&mut response.body, 8).unwrap();
        assert_eq!(body, b"no");
        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert!(captured[0].contains("payload"));
        drop(captured);
        // 303 switches to a bodyless GET, which is followed.
        let (base, captured) = mock_http(|request| {
            if request.starts_with("POST /submit ") {
                b"HTTP/1.1 303 See Other\r\nLocation: /done\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone".to_vec()
            }
        });
        let mut response = client
            .request_streaming(
                "POST",
                &format!("{base}/submit"),
                &[],
                Some(b"payload"),
                1024,
            )
            .unwrap();
        assert_eq!(response.status, 200);
        let (body, _) = chief1841_drain_pieces(&mut response.body, 8).unwrap();
        assert_eq!(body, b"done");
        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 2);
        assert!(captured[1].starts_with("GET /done "), "{}", captured[1]);
        assert!(!captured[1].contains("payload"));
    }

    #[test]
    fn chief1841_truncated_body_error() {
        let client = HttpClient::default();
        // Declared length not delivered before close.
        let (base, _) = mock_http(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhi".to_vec());
        let mut response = client
            .request_streaming("GET", &format!("{base}/x"), &[], None, 1024)
            .unwrap();
        let mut collected = Vec::new();
        let err = response.body.read_to_end(&mut collected).unwrap_err();
        assert_eq!(collected, b"hi");
        assert!(err.to_string().contains("truncated"), "{err}");
        // Still an error on the next read, never clean EOF.
        assert!(response.body.read(&mut [0u8; 4]).is_err());
        // Chunk data cut short.
        let (base, _) = mock_http(|_| {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel".to_vec()
        });
        let mut response = client
            .request_streaming("GET", &format!("{base}/x"), &[], None, 1024)
            .unwrap();
        let mut collected = Vec::new();
        let err = response.body.read_to_end(&mut collected).unwrap_err();
        assert_eq!(collected, b"hel");
        assert!(err.to_string().contains("truncated chunk body"), "{err}");
        // Terminal chunk without the closing empty line.
        let (base, _) = mock_http(|_| {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n".to_vec()
        });
        let mut response = client
            .request_streaming("GET", &format!("{base}/x"), &[], None, 1024)
            .unwrap();
        let mut collected = Vec::new();
        let err = response.body.read_to_end(&mut collected).unwrap_err();
        assert_eq!(collected, b"hello");
        assert!(err.to_string().contains("truncated chunk trailer"), "{err}");
    }

    #[test]
    fn chief1841_chunk_size_overflow_and_hostile_refusal() {
        let client = HttpClient::default();
        // Framing refusals that surface while reading.
        let read_cases: Vec<(Vec<u8>, &str)> = vec![
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffffff\r\n"
                    .to_vec(),
                "chunk size overflow",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n".to_vec(),
                "bad chunk size",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n01\r\na\r\n0\r\n\r\n"
                    .to_vec(),
                "bad chunk size",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\r\n0\r\n\r\n"
                    .to_vec(),
                "not terminated by CRLF",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n"
                    .to_vec(),
                "chunk not terminated by CRLF",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nGARBAGE\r\n\r\n"
                    .to_vec(),
                "bad chunk trailer",
            ),
        ];
        for (raw, expected) in read_cases {
            let (base, _) = mock_http(move |_| raw.clone());
            let mut response = client
                .request_streaming("GET", &format!("{base}/x"), &[], None, 1024)
                .unwrap();
            let mut collected = Vec::new();
            let err = response.body.read_to_end(&mut collected).unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "expected {expected:?}, got {err}"
            );
        }
        // Header/body mismatches refused before any body byte.
        let head_cases: Vec<(Vec<u8>, &str)> = vec![
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello"
                    .to_vec(),
                "duplicate Content-Length",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                    .to_vec(),
                "Content-Length with chunked",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 12x\r\n\r\nhello".to_vec(),
                "bad Content-Length",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n".to_vec(),
                "Content-Length overflow",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello".to_vec(),
                "unsupported Transfer-Encoding",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                    .to_vec(),
                "unsupported Transfer-Encoding",
            ),
        ];
        for (raw, expected) in head_cases {
            let (base, _) = mock_http(move |_| raw.clone());
            let err = client
                .request_streaming("GET", &format!("{base}/x"), &[], None, 1024)
                .unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "expected {expected:?}, got {err}"
            );
        }
    }

    #[test]
    fn chief1841_chunked_truncation_mutation_never_panics() {
        let client = HttpClient::default();
        let full: &[u8] = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-T: 1\r\n\r\n";
        // Every proper prefix is an incomplete body: an
        // error, never a panic and never clean EOF.
        for cut in 0..full.len() {
            let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            raw.extend_from_slice(&full[..cut]);
            let (base, _) = mock_http(move |_| raw.clone());
            let mut response = client
                .request_streaming("GET", &format!("{base}/x"), &[], None, 1024)
                .unwrap();
            let mut collected = Vec::new();
            assert!(
                response.body.read_to_end(&mut collected).is_err(),
                "prefix of {cut} bytes accepted"
            );
        }
        // Mutated chunk sizes are refused, not reinterpreted.
        for mutated in [b'z', b'9', b'0'] {
            let mut payload = full.to_vec();
            payload[0] = mutated;
            let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            raw.extend_from_slice(&payload);
            let (base, _) = mock_http(move |_| raw.clone());
            let mut response = client
                .request_streaming("GET", &format!("{base}/x"), &[], None, 1024)
                .unwrap();
            let mut collected = Vec::new();
            assert!(
                response.body.read_to_end(&mut collected).is_err(),
                "mutated size {:?} accepted",
                mutated as char
            );
        }
    }

    #[test]
    fn http_get_redirect_and_chunked() {
        let (base, captured) = mock_http(|request| {
            if request.starts_with("GET /old ") {
                b"HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec()
            }
        });
        let client = HttpClient::default();
        let response = client.get(&format!("{base}/old")).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.text(), "hello world");
        assert_eq!(response.url.path, "/new");
        assert_eq!(captured.lock().unwrap().len(), 2);
    }

    #[test]
    fn http_no_follow_redirects_returns_redirect_unfetched() {
        let (base, captured) = mock_http(|_| {
            b"HTTP/1.1 302 Found\r\nLocation: http://example.invalid/evil\r\nContent-Length: 0\r\n\r\n"
                .to_vec()
        });
        let mut client = HttpClient::default();
        client.follow_redirects = false;
        let response = client.get(&format!("{base}/old")).unwrap();
        assert_eq!(response.status, 302);
        assert_eq!(
            response.header("Location"),
            Some("http://example.invalid/evil")
        );
        // The redirect target was never requested.
        assert_eq!(captured.lock().unwrap().len(), 1);
    }

    #[test]
    fn http_basic_auth_and_content_length() {
        let (base, captured) =
            mock_http(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
        let authed = base.replacen("http://", "http://alice:secret@", 1);
        let response = HttpClient::default().get(&format!("{authed}/x")).unwrap();
        assert_eq!(response.text(), "ok");
        let request = captured.lock().unwrap()[0].clone();
        assert!(request.contains(&format!(
            "Authorization: Basic {}",
            base64_encode(b"alice:secret")
        )));
    }

    /// Byte-exact variant of `mock_http`: captured requests are
    /// head + the body bytes actually received (a client that
    /// drops mid-body leaves a short captured body, not padding).
    fn chief1811_mock_http_bytes<F>(handler: F) -> (String, Arc<Mutex<Vec<Vec<u8>>>>)
    where
        F: Fn(&[u8]) -> Vec<u8> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = captured.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = Vec::new();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                    request.extend_from_slice(line.as_bytes());
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut body = vec![0u8; content_length];
                let mut filled = 0;
                while filled < content_length {
                    match reader.read(&mut body[filled..]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => filled += n,
                    }
                }
                body.truncate(filled);
                request.extend_from_slice(&body);
                let response = handler(&request);
                captured_clone.lock().unwrap().push(request);
                let _ = stream.write_all(&response);
            }
        });
        (format!("http://127.0.0.1:{port}"), captured)
    }

    fn chief1811_wait_captured(captured: &Arc<Mutex<Vec<Vec<u8>>>>, count: usize) {
        // Error paths return without waiting for a response, so
        // the mock thread may not have recorded the request yet.
        for _ in 0..200 {
            if captured.lock().unwrap().len() >= count {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("mock server captured fewer than {count} requests");
    }

    fn chief1811_split_request(request: &[u8]) -> (&[u8], &[u8]) {
        let split = request
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("request head terminator")
            + 4;
        (&request[..split], &request[split..])
    }

    /// Reader that never returns more than `max` bytes per call,
    /// forcing chunk-boundary handling in streamed uploads.
    struct Chief1811TrickleReader {
        inner: io::Cursor<Vec<u8>>,
        max: usize,
    }

    impl Read for Chief1811TrickleReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let limit = buf.len().min(self.max);
            self.inner.read(&mut buf[..limit])
        }
    }

    #[test]
    fn chief1811_streamed_put_byte_exact_across_chunks_and_empty() {
        let (base, captured) = chief1811_mock_http_bytes(|_| {
            b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_vec()
        });
        let dav = DavClient::new(&format!("{base}/dav")).unwrap();
        // Binary payload spanning several 64 KiB chunks, fed
        // 1,000 bytes at a time.
        let payload: Vec<u8> = (0..200_003u32).map(|i| (i * 31 + 7) as u8).collect();
        let mut reader = Chief1811TrickleReader {
            inner: io::Cursor::new(payload.clone()),
            max: 1_000,
        };
        dav.put_reader("big.bin", &mut reader, payload.len() as u64)
            .unwrap();
        // Empty streamed PUT.
        dav.put_reader("empty.bin", &mut io::Cursor::new(Vec::new()), 0)
            .unwrap();

        let requests = captured.lock().unwrap();
        assert_eq!(requests.len(), 2);
        let (head, body) = chief1811_split_request(&requests[0]);
        assert!(String::from_utf8_lossy(head).contains("Content-Length: 200003\r\n"));
        assert_eq!(body, payload.as_slice());
        let (head, body) = chief1811_split_request(&requests[1]);
        assert!(String::from_utf8_lossy(head).contains("Content-Length: 0\r\n"));
        assert!(body.is_empty());
    }

    #[test]
    fn chief1811_streamed_put_short_and_overlong_readers_error() {
        // (declared, actual, expected message fragment)
        let cases: [(u64, usize, &str); 5] = [
            (10, 5, "ended early"),
            (5, 10, "more than the declared"),
            (0, 1, "more than the declared"),
            (80_000, 70_000, "ended early"),
            (70_000, 70_001, "more than the declared"),
        ];
        for (declared, actual, fragment) in cases {
            let (base, captured) = chief1811_mock_http_bytes(|_| {
                b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_vec()
            });
            let dav = DavClient::new(&format!("{base}/dav")).unwrap();
            let mut reader = io::Cursor::new(vec![0xABu8; actual]);
            let err = dav.put_reader("x.bin", &mut reader, declared).unwrap_err();
            assert!(err.to_string().contains(fragment), "{err}");
            if declared == 0 {
                // Refused before anything was sent.
                assert!(captured.lock().unwrap().is_empty());
            } else {
                chief1811_wait_captured(&captured, 1);
                let requests = captured.lock().unwrap();
                let (_, body) = chief1811_split_request(&requests[0]);
                // The wire request stayed incomplete: the server
                // never received a whole body of the wrong length.
                assert!(
                    (body.len() as u64) < declared,
                    "declared {declared}, server got {} body bytes",
                    body.len()
                );
            }
        }
    }

    #[test]
    fn chief1811_put_conditional_reader_sends_preconditions() {
        let (base, captured) = chief1811_mock_http_bytes(|_| {
            b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_vec()
        });
        let dav = DavClient::new(&format!("{base}/dav")).unwrap();
        dav.put_conditional_reader(
            "a.txt",
            &mut io::Cursor::new(b"hello".to_vec()),
            5,
            Some("\"abc123\""),
            false,
        )
        .unwrap();
        dav.put_conditional_reader(
            "b.txt",
            &mut io::Cursor::new(b"world".to_vec()),
            5,
            None,
            true,
        )
        .unwrap();
        let requests = captured.lock().unwrap();
        assert_eq!(requests.len(), 2);
        let (head, body) = chief1811_split_request(&requests[0]);
        let head = String::from_utf8_lossy(head);
        assert!(head.contains("If-Match: \"abc123\"\r\n"), "{head}");
        assert!(!head.contains("If-None-Match"), "{head}");
        assert_eq!(body, b"hello");
        let (head, body) = chief1811_split_request(&requests[1]);
        let head = String::from_utf8_lossy(head);
        assert!(head.contains("If-None-Match: *\r\n"), "{head}");
        assert!(!head.contains("If-Match"), "{head}");
        assert_eq!(body, b"world");
    }

    #[test]
    fn chief1811_streamed_redirect_with_body_not_replayed() {
        // 301/302/307/308 would need the consumed reader resent:
        // the redirect comes back unfollowed, exactly one request
        // (with the full body) reaches the server.
        for status in [301u16, 302, 307, 308] {
            let (base, captured) = chief1811_mock_http_bytes(move |request| {
                if request.starts_with(b"PUT /dav/x.bin ") {
                    format!(
                        "HTTP/1.1 {status} Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n"
                    )
                    .into_bytes()
                } else {
                    b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_vec()
                }
            });
            let dav = DavClient::new(&format!("{base}/dav")).unwrap();
            let err = dav
                .put_reader("x.bin", &mut io::Cursor::new(b"payload".to_vec()), 7)
                .unwrap_err();
            assert!(
                matches!(err, NetError::Http { status: s, .. } if s == status),
                "{err}"
            );
            let requests = captured.lock().unwrap();
            assert_eq!(requests.len(), 1, "status {status}");
            let (_, body) = chief1811_split_request(&requests[0]);
            assert_eq!(body, b"payload");
        }
        // 303 switches to a bodyless GET and is followed.
        let (base, captured) = chief1811_mock_http_bytes(|request| {
            if request.starts_with(b"PUT ") {
                b"HTTP/1.1 303 See Other\r\nLocation: /done\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
        });
        let dav = DavClient::new(&format!("{base}/dav")).unwrap();
        dav.put_reader("x.bin", &mut io::Cursor::new(b"payload".to_vec()), 7)
            .unwrap();
        let requests = captured.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[1].starts_with(b"GET /done "));
        let (head, body) = chief1811_split_request(&requests[1]);
        assert!(!String::from_utf8_lossy(head).contains("Content-Length"));
        assert!(body.is_empty());
        drop(requests);
        // A zero-length body replays exactly, so 307 follows.
        let (base, captured) = chief1811_mock_http_bytes(|request| {
            if request.starts_with(b"PUT /dav/x.bin ") {
                b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /dav/y.bin\r\nContent-Length: 0\r\n\r\n"
                    .to_vec()
            } else {
                b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
        });
        let dav = DavClient::new(&format!("{base}/dav")).unwrap();
        dav.put_reader("x.bin", &mut io::Cursor::new(Vec::new()), 0)
            .unwrap();
        let requests = captured.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[1].starts_with(b"PUT /dav/y.bin "));
    }

    #[test]
    fn chief1811_request_reader_refuses_conflicting_headers() {
        let (base, captured) = chief1811_mock_http_bytes(|_| {
            b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_vec()
        });
        let client = HttpClient::default();
        for name in ["Content-Length", "content-length", "Transfer-Encoding"] {
            let headers = vec![(name.to_string(), "5".to_string())];
            let err = client
                .request_reader(
                    "PUT",
                    &format!("{base}/x"),
                    &headers,
                    &mut io::Cursor::new(b"hello".to_vec()),
                    5,
                )
                .unwrap_err();
            assert!(err.to_string().contains("conflicts"), "{err}");
        }
        assert!(captured.lock().unwrap().is_empty());
        // Custom headers and URL auth ride along as in `request`.
        let authed = base.replacen("http://", "http://alice:secret@", 1);
        let headers = vec![("X-Custom".to_string(), "yes".to_string())];
        let response = client
            .request_reader(
                "PUT",
                &format!("{authed}/x"),
                &headers,
                &mut io::Cursor::new(b"hello".to_vec()),
                5,
            )
            .unwrap();
        assert_eq!(response.status, 201);
        let requests = captured.lock().unwrap();
        let (head, body) = chief1811_split_request(&requests[0]);
        let head = String::from_utf8_lossy(head);
        assert!(head.contains("X-Custom: yes\r\n"), "{head}");
        assert!(head.contains(&format!(
            "Authorization: Basic {}",
            base64_encode(b"alice:secret")
        )));
        assert_eq!(body, b"hello");
    }

    #[test]
    fn https_to_plain_http_server_fails_tls_not_downgraded() {
        // A plaintext HTTP server must not satisfy an https:// URL.
        let (base, _captured) =
            mock_http(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
        let https = base.replacen("http://", "https://", 1);
        let mut client = HttpClient::default();
        client.timeout = Duration::from_secs(5);
        let err = client.get(&format!("{https}/")).unwrap_err();
        assert!(matches!(err, NetError::Tls(_)), "{err}");
    }

    #[test]
    fn https_get_against_openssl_server() {
        // Full stack: our TLS 1.3 client + HTTP over it, against
        // `openssl s_server` with a throwaway self-signed CA leaf
        // pinned via tls_roots. Skips when openssl is absent.
        if std::process::Command::new("openssl")
            .arg("version")
            .stdout(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("openssl not available; skipping");
            return;
        }
        let dir = std::env::temp_dir().join(format!("crabby-https-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("ext.cnf"),
            "[leaf]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyCertSign\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
        )
        .unwrap();
        let status = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                "leaf.key",
                "-out",
                "leaf.crt",
                "-days",
                "365",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-extensions",
                "leaf",
                "-config",
                "ext.cnf",
            ])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());

        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut server = std::process::Command::new("openssl")
            .args([
                "s_server",
                "-accept",
                &port.to_string(),
                "-cert",
                "leaf.crt",
                "-key",
                "leaf.key",
                "-tls1_3",
                "-ciphersuites",
                "TLS_CHACHA20_POLY1305_SHA256",
                "-alpn",
                "http/1.1",
                "-www",
                "-naccept",
                "1",
            ])
            .current_dir(&dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let (roots, skipped) =
            RootStore::from_pem_bundle(&std::fs::read(dir.join("leaf.crt")).unwrap());
        assert_eq!(skipped, 0);
        let mut client = HttpClient::default();
        client.timeout = Duration::from_secs(10);
        client.tls_roots = Some(roots);

        let mut response = None;
        for _ in 0..50 {
            match client.get(&format!("https://localhost:{port}/")) {
                Ok(r) => {
                    response = Some(r);
                    break;
                }
                Err(NetError::Io(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => panic!("https get failed: {e}"),
            }
        }
        let response = response.expect("server never accepted");
        assert_eq!(response.status, 200);
        let _ = server.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    const MULTISTATUS: &str = r#"<?xml version="1.0"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/dav/</D:href>
    <D:propstat><D:prop>
      <D:displayname>dav</D:displayname>
      <D:resourcetype><D:collection/></D:resourcetype>
    </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/report%20final.pdf</D:href>
    <D:propstat><D:prop>
      <D:displayname>report final.pdf</D:displayname>
      <D:resourcetype/>
      <D:getcontentlength>12345</D:getcontentlength>
      <D:getcontenttype>application/pdf</D:getcontenttype>
      <D:getlastmodified>Sat, 13 Dec 2026 00:00:00 GMT</D:getlastmodified>
      <D:getetag>"abc123"</D:getetag>
    </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/a&amp;b.txt</D:href>
    <D:propstat><D:prop><D:resourcetype/></D:prop></D:propstat>
  </D:response>
</D:multistatus>"#;

    #[test]
    fn multistatus_parse() {
        let entries = parse_multistatus(MULTISTATUS).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries[0].is_collection);
        assert_eq!(entries[1].display_name, "report final.pdf");
        assert_eq!(entries[1].content_length, Some(12345));
        assert_eq!(entries[1].etag.as_deref(), Some("\"abc123\""));
        assert!(!entries[1].is_collection);
        // No displayname: derived from href, entities unescaped.
        assert_eq!(entries[2].display_name, "a&b.txt");
        assert!(parse_multistatus("<html>nope</html>").is_err());
    }

    #[test]
    fn webdav_against_mock() {
        let (base, captured) = mock_http(|request| {
            if request.starts_with("PROPFIND ") {
                format!(
                    "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{}",
                    MULTISTATUS.len(),
                    MULTISTATUS
                )
                .into_bytes()
            } else if request.starts_with("PUT ") || request.starts_with("MKCOL ") {
                b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else if request.starts_with("DELETE ") {
                b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()
            } else if request.starts_with("GET ") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata".to_vec()
            } else {
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
        });
        let dav = DavClient::new(&format!("{base}/dav")).unwrap();
        let entries = dav.propfind("", 1).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(dav.get("report final.pdf").unwrap(), b"data");
        dav.put("new file.txt", b"hello").unwrap();
        dav.mkcol("folder").unwrap();
        dav.delete("old.txt").unwrap();

        let requests = captured.lock().unwrap();
        assert!(requests[0].starts_with("PROPFIND /dav/ HTTP/1.1"));
        assert!(requests[0].contains("Depth: 1"));
        assert!(requests[0].contains("propfind"));
        assert!(requests[1].starts_with("GET /dav/report%20final.pdf "));
        assert!(requests[2].starts_with("PUT /dav/new%20file.txt "));
        assert!(requests[2].ends_with("hello"));
        assert!(requests[3].starts_with("MKCOL /dav/folder "));
        assert!(requests[4].starts_with("DELETE /dav/old.txt "));
    }

    #[test]
    fn pasv_and_list_parsing() {
        let (host, port) =
            parse_pasv_response("Entering Passive Mode (127,0,0,1,195,80).").unwrap();
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 195 * 256 + 80);
        assert!(parse_pasv_response("no tuple").is_err());

        // EPSV (RFC 2428): port-only reply, delimiter is the first
        // character inside the parentheses.
        assert_eq!(
            parse_epsv_response("Entering Extended Passive Mode (|||6446|).").unwrap(),
            6446
        );
        assert_eq!(parse_epsv_response("(!!!21!)").unwrap(), 21);
        for bad in [
            "no tuple",
            "(|||0|)",     // port 0
            "(|||65536|)", // port too large
            "(||6446|)",   // missing a field
            "(|2||6446|)", // protocol field must be empty
            "(|||6446)",   // missing closing delimiter
            "(|||64x6|)",  // non-digit port
            "(|||6446|extra)",
            "(1|||6446|)", // digit delimiter
            "()",
        ] {
            assert!(parse_epsv_response(bad).is_err(), "{bad}");
        }

        let file =
            parse_list_line("-rw-r--r--    1 roshan   staff        1234 Dec 13  2026 my file.txt")
                .unwrap();
        assert_eq!(file.name, "my file.txt");
        assert_eq!(file.size, 1234);
        assert!(!file.is_dir);
        let dir = parse_list_line("drwxr-xr-x 2 roshan staff 4096 Dec 13 00:01 Photos").unwrap();
        assert!(dir.is_dir);
        let link = parse_list_line("lrwxrwxrwx 1 a b 11 Jan  1  2020 link -> /target").unwrap();
        assert!(link.is_symlink);
        assert_eq!(link.name, "link");
        let dos = parse_list_line("12-13-26  12:01AM       <DIR>          Documents").unwrap();
        assert!(dos.is_dir);
        assert_eq!(dos.name, "Documents");
        assert!(parse_list_line("total 42").is_none());
        assert!(parse_list_line("garbage").is_none());
    }

    #[test]
    fn mlsd_line_and_time_parsing() {
        // File with spaces in the name, UTC modify, UNIX.mode.
        let file = parse_mlsd_line(
            "type=file;size=12345;modify=20261213120000;UNIX.mode=0644;perm=adfrw; report final.pdf",
        )
        .unwrap();
        assert_eq!(file.name, "report final.pdf");
        assert_eq!(file.size, 12345);
        assert!(!file.is_dir && !file.is_symlink);
        assert_eq!(file.modified_unix, Some(1797163200));
        assert_eq!(file.modified, "2026-12-13 12:00:00 UTC");
        assert_eq!(file.permissions, "-rw-r--r--");

        // Directory, symlink (vsftpd spelling), cdir/pdir skipped.
        let dir = parse_mlsd_line("type=dir;modify=20261213000102;UNIX.mode=2755; Photos").unwrap();
        assert!(dir.is_dir);
        assert_eq!(dir.permissions, "drwxr-sr-x");
        assert_eq!(dir.modified_unix, Some(1797120062));
        let link = parse_mlsd_line("type=OS.unix=symlink;size=11;UNIX.mode=0777; link").unwrap();
        assert!(link.is_symlink && !link.is_dir);
        assert_eq!(link.permissions, "lrwxrwxrwx");
        assert!(parse_mlsd_line("type=cdir;modify=20261213120000; /pub").is_none());
        assert!(parse_mlsd_line("type=pdir;modify=20261213120000; /").is_none());

        // Path prefix echoed by some servers reduces to the name;
        // create is the fallback timestamp; fractional seconds ok.
        let prefixed =
            parse_mlsd_line("type=file;size=1;create=20240229235959.5; /pub/a b.txt").unwrap();
        assert_eq!(prefixed.name, "a b.txt");
        assert_eq!(prefixed.modified_unix, Some(1709251199));

        // Case-insensitive facts, unknown facts ignored, sticky bit.
        let sticky = parse_mlsd_line("Type=dir;UNIX.MODE=1777;X.custom=1; tmp").unwrap();
        assert!(sticky.is_dir);
        assert_eq!(sticky.permissions, "drwxrwxrwt");

        // Malformed lines and out-of-range timestamps never invent
        // an instant.
        assert!(parse_mlsd_line("garbage").is_none());
        assert!(parse_mlsd_line("type=file; ").is_none());
        assert_eq!(parse_mlsd_time("19700101000000").unwrap().0, 0);
        for bad in [
            "20261301120000", // month 13
            "20260230120000", // Feb 30
            "20230229120000", // Feb 29, not a leap year
            "20261213240000", // hour 24
            "20261213120060", // leap second: refused, not rolled
            "2026121312000",  // too short
            "2026121312000x", // non-digit
        ] {
            assert!(parse_mlsd_time(bad).is_none(), "{bad}");
        }
        let no_time = parse_mlsd_line("type=file;modify=20261301120000; x.txt").unwrap();
        assert_eq!(no_time.modified_unix, None);
        assert_eq!(no_time.modified, "");

        // FEAT reply: only indented feature lines survive.
        let features = parse_feat_reply("Features:\n MLST type*;size*;modify*;\n UTF8\nEnd");
        assert_eq!(features, ["MLST type*;size*;modify*;", "UTF8"]);
    }

    /// In-process mock FTP server speaking just enough protocol.
    fn mock_ftp() -> (u16, Arc<Mutex<Vec<String>>>, Arc<Mutex<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let uploaded = Arc::new(Mutex::new(Vec::new()));
        let (commands_c, uploaded_c) = (commands.clone(), uploaded.clone());
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220-mock ftp\r\n220 ready\r\n");
            let mut data_listener: Option<TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "PWD" {
                    reply("257 \"/home/roshan\" is current\r\n");
                } else if line.starts_with("CWD ") {
                    reply("250 ok\r\n");
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if line.starts_with("LIST") {
                    reply("150 listing\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(
                        b"drwxr-xr-x 2 a b 4096 Dec 13 2026 Photos\r\n-rw-r--r-- 1 a b 5 Dec 13 2026 hello.txt\r\n",
                    );
                    drop(data);
                    reply("226 done\r\n");
                } else if line.starts_with("RETR ") {
                    reply("150 sending\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(b"hello");
                    drop(data);
                    reply("226 done\r\n");
                } else if line.starts_with("STOR ") {
                    reply("150 receiving\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let mut buf = Vec::new();
                    let _ = data.read_to_end(&mut buf);
                    *uploaded_c.lock().unwrap() = buf;
                    reply("226 done\r\n");
                } else if line.starts_with("RMD ") {
                    reply("250 directory removed\r\n");
                } else if line.starts_with("RNFR ") {
                    if line.contains("missing") {
                        reply("550 no such file\r\n");
                    } else {
                        reply("350 ready for RNTO\r\n");
                    }
                } else if line.starts_with("RNTO ") {
                    reply("250 renamed\r\n");
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands, uploaded)
    }

    #[test]
    fn ftp_against_mock() {
        let (port, commands, uploaded) = mock_ftp();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        assert_eq!(ftp.pwd().unwrap(), "/home/roshan");
        ftp.cwd("Photos").unwrap();
        let entries = ftp.list(None).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_dir);
        assert_eq!(entries[1].name, "hello.txt");
        assert_eq!(ftp.retr("hello.txt").unwrap(), b"hello");
        ftp.stor("upload.bin", b"\x00\x01\x02").unwrap();
        assert_eq!(*uploaded.lock().unwrap(), vec![0, 1, 2]);
        ftp.remove_dir("Photos").unwrap();
        ftp.rename("hello.txt", "hello-renamed.txt").unwrap();
        // A refused RNFR surfaces the server error and must not be
        // followed by RNTO; the session stays usable afterwards.
        let err = ftp.rename("missing.txt", "whatever.txt").unwrap_err();
        assert!(err.to_string().contains("550"), "{err}");
        ftp.remove_dir("Empty").unwrap();
        ftp.quit();
        let commands = commands.lock().unwrap();
        assert!(commands.iter().any(|c| c == "USER roshan"));
        assert!(commands.iter().any(|c| c == "PASV"));
        // This mock refuses EPSV (502): it is tried once, before
        // the first PASV, then remembered for the whole session
        // (list + retr + stor above all used PASV after that).
        assert_eq!(commands.iter().filter(|c| *c == "EPSV").count(), 1);
        let epsv = commands.iter().position(|c| c == "EPSV").unwrap();
        let pasv = commands.iter().position(|c| c == "PASV").unwrap();
        assert!(epsv < pasv);
        assert!(commands.iter().any(|c| c == "STOR upload.bin"));
        assert!(commands.iter().any(|c| c == "RMD Photos"));
        // Rename success: RNTO immediately follows its RNFR.
        let rnfr = commands
            .iter()
            .position(|c| c == "RNFR hello.txt")
            .expect("RNFR sent");
        assert_eq!(commands[rnfr + 1], "RNTO hello-renamed.txt");
        // Rename refused: no RNTO for the missing source, and the
        // next command on the session is the later RMD.
        let refused = commands
            .iter()
            .position(|c| c == "RNFR missing.txt")
            .expect("refused RNFR sent");
        assert_eq!(commands[refused + 1], "RMD Empty");
        assert!(!commands.iter().any(|c| c == "RNTO whatever.txt"));
    }

    /// Mock FTP server whose data connections are EPSV-only:
    /// PASV is refused 502, so a client that falls back to it
    /// fails visibly. `epsv_code` other than 229 makes EPSV
    /// itself answer that code (e.g. 421 closing). Binds IPv6
    /// loopback when available — the case PASV cannot serve at
    /// all — and returns the host to connect to.
    fn mock_ftp_epsv(epsv_code: u16) -> (String, u16, Arc<Mutex<Vec<String>>>) {
        let (listener, host) = match TcpListener::bind("[::1]:0") {
            Ok(l) => (l, "::1"),
            Err(_) => (TcpListener::bind("127.0.0.1:0").unwrap(), "127.0.0.1"),
        };
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let commands_c = commands.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let bind_host = stream.local_addr().unwrap().ip();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "EPSV" {
                    if epsv_code == 229 {
                        let dl = TcpListener::bind((bind_host, 0)).unwrap();
                        let p = dl.local_addr().unwrap().port();
                        reply(&format!(
                            "229 Entering Extended Passive Mode (|||{p}|).\r\n"
                        ));
                        data_listener = Some(dl);
                    } else {
                        reply(&format!("{epsv_code} closing\r\n"));
                    }
                } else if line.starts_with("LIST") {
                    reply("150 listing\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(b"-rw-r--r-- 1 a b 5 Dec 13 2026 hello.txt\r\n");
                    drop(data);
                    reply("226 done\r\n");
                } else if line.starts_with("RETR ") {
                    reply("150 sending\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(b"hello");
                    drop(data);
                    reply("226 done\r\n");
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    // PASV included: EPSV-only server.
                    reply("502 not implemented\r\n");
                }
            }
        });
        (host.to_string(), port, commands)
    }

    #[test]
    fn ftp_epsv_preferred_and_pasv_never_sent() {
        let (host, port, commands) = mock_ftp_epsv(229);
        let mut ftp = FtpClient::connect(&host, port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let entries = ftp.list(None).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hello.txt");
        assert_eq!(ftp.retr("hello.txt").unwrap(), b"hello");
        ftp.quit();
        let commands = commands.lock().unwrap();
        // One EPSV per transfer, no PASV at all.
        assert_eq!(commands.iter().filter(|c| *c == "EPSV").count(), 2);
        assert!(!commands.iter().any(|c| c == "PASV"));
    }

    #[test]
    fn ftp_epsv_fatal_error_not_masked_by_pasv() {
        // 421 (service closing) is not an unimplemented-EPSV
        // refusal: it surfaces as-is and PASV is never attempted.
        let (host, port, commands) = mock_ftp_epsv(421);
        let mut ftp = FtpClient::connect(&host, port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let err = ftp.list(None).unwrap_err();
        assert!(err.to_string().contains("421"), "{err}");
        ftp.quit();
        let commands = commands.lock().unwrap();
        assert!(!commands.iter().any(|c| c == "PASV"));
    }

    /// Mock FTP server advertising MLST in FEAT. With
    /// `mlsd_works` it serves MLSD/MLST; without, MLSD is refused
    /// 502 (advertised-but-unimplemented) and LIST must take over.
    fn mock_ftp_mlsd(mlsd_works: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let commands_c = commands.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "FEAT" {
                    reply(
                        "211-Features:\r\n MLST type*;size*;modify*;create*;perm*;UNIX.mode*;\r\n UTF8\r\n211 End\r\n",
                    );
                } else if line.starts_with("OPTS MLST") {
                    reply("200 MLST OPTS ok\r\n");
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if line.starts_with("MLSD") {
                    if mlsd_works {
                        reply("150 listing\r\n");
                        let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                        let _ = data.write_all(concat!(
                            "type=cdir;modify=20261213120000;UNIX.mode=0755; /pub\r\n",
                            "type=dir;modify=20261213000102;UNIX.mode=0755; Photos\r\n",
                            "type=file;size=12345;modify=20261213120000;UNIX.mode=0644; report final.pdf\r\n",
                        ).as_bytes());
                        drop(data);
                        reply("226 done\r\n");
                    } else {
                        reply("502 MLSD not implemented\r\n");
                    }
                } else if line.starts_with("MLST") {
                    reply(concat!(
                        "250-Listing report final.pdf\r\n",
                        " type=file;size=12345;modify=20261213120000;UNIX.mode=0644; report final.pdf\r\n",
                        "250 End\r\n",
                    ));
                } else if line.starts_with("LIST") {
                    reply("150 listing\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(b"-rw-r--r-- 1 a b 5 Dec 13 2026 hello.txt\r\n");
                    drop(data);
                    reply("226 done\r\n");
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands)
    }

    #[test]
    fn ftp_mlsd_preferred_when_advertised() {
        let (port, commands) = mock_ftp_mlsd(true);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let entries = ftp.list(Some("/pub")).unwrap();
        // cdir row skipped; exact size + UTC timestamp + mode.
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_dir && entries[0].name == "Photos");
        assert_eq!(entries[1].name, "report final.pdf");
        assert_eq!(entries[1].size, 12345);
        assert_eq!(entries[1].modified_unix, Some(1797163200));
        assert_eq!(entries[1].permissions, "-rw-r--r--");
        // Second listing reuses the FEAT cache and fact selection.
        let again = ftp.list(Some("/pub")).unwrap();
        assert_eq!(again.len(), 2);
        // MLST stat of one path.
        let stat = ftp.mlst("/pub/report final.pdf").unwrap();
        assert_eq!(stat.name, "report final.pdf");
        assert_eq!(stat.modified_unix, Some(1797163200));
        ftp.quit();
        let commands = commands.lock().unwrap();
        assert_eq!(commands.iter().filter(|c| *c == "FEAT").count(), 1);
        assert_eq!(
            commands
                .iter()
                .filter(|c| c.starts_with("OPTS MLST"))
                .count(),
            1
        );
        assert!(commands
            .iter()
            .any(|c| c == "OPTS MLST type;size;modify;create;perm;UNIX.mode;"));
        assert_eq!(commands.iter().filter(|c| c.starts_with("MLSD")).count(), 2);
        assert!(!commands.iter().any(|c| c.starts_with("LIST")));
    }

    #[test]
    fn ftp_mlsd_refused_falls_back_to_list_once() {
        let (port, commands) = mock_ftp_mlsd(false);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let entries = ftp.list(Some("/pub")).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hello.txt");
        assert_eq!(entries[0].modified_unix, None);
        // Refusal is remembered: the next listing goes straight
        // to LIST without re-trying MLSD.
        let again = ftp.list(Some("/pub")).unwrap();
        assert_eq!(again.len(), 1);
        ftp.quit();
        let commands = commands.lock().unwrap();
        assert_eq!(commands.iter().filter(|c| c.starts_with("MLSD")).count(), 1);
        assert_eq!(commands.iter().filter(|c| c.starts_with("LIST")).count(), 2);
    }

    /// Mock FTP server for folder upload: MKD succeeds except for
    /// paths containing "existing" (550, but CWD works) or "denied"
    /// (550 and CWD also 550); STOR is refused for paths containing
    /// "refused". Records commands and (path, bytes) per STOR.
    fn mock_ftp_upload() -> (
        u16,
        Arc<Mutex<Vec<String>>>,
        Arc<Mutex<Vec<(String, Vec<u8>)>>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let stored = Arc::new(Mutex::new(Vec::new()));
        let (commands_c, stored_c) = (commands.clone(), stored.clone());
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "PWD" {
                    reply("257 \"/home/roshan\" is current\r\n");
                } else if line.starts_with("CWD ") {
                    if line.contains("denied") {
                        reply("550 permission denied\r\n");
                    } else {
                        reply("250 ok\r\n");
                    }
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if line.starts_with("MKD ") {
                    if line.contains("existing") || line.contains("denied") {
                        reply("550 cannot create\r\n");
                    } else {
                        reply("257 created\r\n");
                    }
                } else if line.starts_with("STOR ") {
                    if line.contains("refused") {
                        reply("550 permission denied\r\n");
                    } else {
                        reply("150 receiving\r\n");
                        let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                        let mut buf = Vec::new();
                        let _ = data.read_to_end(&mut buf);
                        stored_c
                            .lock()
                            .unwrap()
                            .push((line["STOR ".len()..].to_string(), buf));
                        reply("226 done\r\n");
                    }
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands, stored)
    }

    #[test]
    fn ftp_upload_dir_against_mock() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-upload");
        let root = local.mkdir("Photos");
        std::fs::write(root.join("a.txt"), b"alpha").unwrap();
        std::fs::create_dir_all(root.join("sub/deep")).unwrap();
        std::fs::write(root.join("sub/b.bin"), [0u8, 1, 2]).unwrap();
        std::fs::write(root.join("sub/deep/c.txt"), b"deep").unwrap();
        std::fs::create_dir(root.join("empty")).unwrap();
        // Existing remote dir: merged into, contents still upload.
        std::fs::create_dir(root.join("existing")).unwrap();
        std::fs::write(root.join("existing/kept.txt"), b"kept").unwrap();
        // Denied remote dir: subtree skipped, siblings continue.
        std::fs::create_dir(root.join("denied")).unwrap();
        std::fs::write(root.join("denied/never.txt"), b"never").unwrap();
        // Refused file: per-file error, later siblings still upload.
        std::fs::write(root.join("refused.txt"), b"no").unwrap();
        std::fs::write(root.join("z-after.txt"), b"after").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("a.txt"), root.join("link.txt")).unwrap();

        let (port, commands, stored) = mock_ftp_upload();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let report = ftp.upload_dir(&root, "/pub/Photos").unwrap();
        ftp.quit();

        // a.txt, sub/b.bin, sub/deep/c.txt, existing/kept.txt, z-after.txt
        assert_eq!(report.files_uploaded, 5, "{report:?}");
        assert_eq!(report.bytes_uploaded, 5 + 3 + 4 + 4 + 5);
        // Photos, empty, sub, sub/deep created; existing merged.
        assert_eq!(report.dirs_created, 4, "{report:?}");
        assert_eq!(report.dirs_existing, 1, "{report:?}");
        // denied dir, refused file (+ symlink on Unix): partial, honest.
        #[cfg(unix)]
        assert_eq!(report.errors.len(), 3, "{report:?}");
        #[cfg(not(unix))]
        assert_eq!(report.errors.len(), 2, "{report:?}");
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("/pub/Photos/denied")),
            "{report:?}"
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("refused.txt") && e.contains("550")),
            "{report:?}"
        );

        let stored = stored.lock().unwrap();
        let paths: Vec<&str> = stored.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/pub/Photos/a.txt",
                "/pub/Photos/existing/kept.txt",
                "/pub/Photos/sub/b.bin",
                "/pub/Photos/sub/deep/c.txt",
                "/pub/Photos/z-after.txt",
            ]
        );
        assert_eq!(stored[2].1, vec![0, 1, 2]);

        let commands = commands.lock().unwrap();
        // Parents are created before children upload into them.
        let mkd_sub = commands
            .iter()
            .position(|c| c == "MKD /pub/Photos/sub")
            .expect("MKD sub");
        let stor_b = commands
            .iter()
            .position(|c| c == "STOR /pub/Photos/sub/b.bin")
            .expect("STOR b.bin");
        assert!(mkd_sub < stor_b, "{commands:?}");
        assert!(commands.iter().any(|c| c == "MKD /pub/Photos/empty"));
        // Existing dir: 550 verified by CWD, working directory restored.
        let cwd_existing = commands
            .iter()
            .position(|c| c == "CWD /pub/Photos/existing")
            .expect("CWD existing");
        assert_eq!(commands[cwd_existing + 1], "CWD /home/roshan");
        // Denied subtree never reaches STOR.
        assert!(!commands.iter().any(|c| c.contains("never.txt")));
    }

    #[test]
    fn ftp_upload_dir_validation() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-upload-validation");
        let file = local.write("plain.txt", b"x");
        let (port, _commands, _stored) = mock_ftp_upload();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        assert!(ftp.upload_dir(&file, "/pub/plain.txt").is_err());
        assert!(ftp
            .upload_dir(&local.path().join("missing"), "/pub/x")
            .is_err());
        assert!(ftp.upload_dir(local.path(), "").is_err());
        assert!(ftp.upload_dir(local.path(), "/pub/x\r\nDELE y").is_err());
        // Empty local folder: just the remote MKD, no errors.
        let empty = local.mkdir("empty");
        let report = ftp.upload_dir(&empty, "/pub/empty/").unwrap();
        assert_eq!(report.dirs_created, 1);
        assert_eq!(report.files_uploaded, 0);
        assert!(report.errors.is_empty(), "{report:?}");
        ftp.quit();
    }

    /// Mock FTP server with a fixed two-tree filesystem for the
    /// recursive download/delete walks. `/pub/Photos` is the messy
    /// tree (duplicate + unsafe names, a symlink, a file the server
    /// refuses to RETR/DELE); `/pub/Clean` deletes cleanly. RMD of
    /// a path still holding the refused file answers 550 like a
    /// real server, so a walk that wrongly attempts it is visible.
    fn mock_ftp_tree() -> (u16, Arc<Mutex<Vec<String>>>) {
        fn listing(path: &str) -> Option<&'static str> {
            Some(match path {
                "/pub/Photos" => concat!(
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 .\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 ..\r\n",
                    "-rw-r--r-- 1 a b 5 Dec 13 2026 a.txt\r\n",
                    "-rw-r--r-- 1 a b 5 Dec 13 2026 a.txt\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 empty\r\n",
                    "-rw-r--r-- 1 a b 4 Dec 13 2026 evil/name.txt\r\n",
                    "lrwxrwxrwx 1 a b 11 Dec 13 2026 link -> /etc/passwd\r\n",
                    "-rw-r--r-- 1 a b 2 Dec 13 2026 refused.txt\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 sub\r\n",
                    "-rw-r--r-- 1 a b 1 Dec 13 2026 z.txt\r\n",
                ),
                "/pub/Photos/empty" => "",
                "/pub/Photos/sub" => concat!(
                    "-rw-r--r-- 1 a b 3 Dec 13 2026 b.bin\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 deep\r\n",
                ),
                "/pub/Photos/sub/deep" => "-rw-r--r-- 1 a b 4 Dec 13 2026 c.txt\r\n",
                "/pub/Clean" => concat!(
                    "-rw-r--r-- 1 a b 1 Dec 13 2026 a.txt\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 empty\r\n",
                    "lrwxrwxrwx 1 a b 6 Dec 13 2026 link -> a.txt\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 sub\r\n",
                ),
                "/pub/Clean/empty" => "",
                "/pub/Clean/sub" => concat!(
                    "-rw-r--r-- 1 a b 1 Dec 13 2026 b.txt\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 deep\r\n",
                ),
                "/pub/Clean/sub/deep" => "-rw-r--r-- 1 a b 1 Dec 13 2026 c.txt\r\n",
                _ => return None,
            })
        }
        fn content(path: &str) -> Option<&'static [u8]> {
            Some(match path {
                "/pub/Photos/a.txt" => b"alpha",
                "/pub/Photos/sub/b.bin" => &[0u8, 1, 2],
                "/pub/Photos/sub/deep/c.txt" => b"deep",
                "/pub/Photos/z.txt" => b"z",
                _ => return None,
            })
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let commands_c = commands.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if let Some(path) = line.strip_prefix("LIST ") {
                    match listing(path) {
                        Some(text) => {
                            reply("150 listing\r\n");
                            let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                            let _ = data.write_all(text.as_bytes());
                            drop(data);
                            reply("226 done\r\n");
                        }
                        None => reply("550 no such directory\r\n"),
                    }
                } else if let Some(path) = line.strip_prefix("RETR ") {
                    match content(path) {
                        Some(bytes) => {
                            reply("150 sending\r\n");
                            let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                            let _ = data.write_all(bytes);
                            drop(data);
                            reply("226 done\r\n");
                        }
                        None => reply("550 permission denied\r\n"),
                    }
                } else if line.starts_with("DELE ") {
                    if line.contains("refused") {
                        reply("550 permission denied\r\n");
                    } else {
                        reply("250 deleted\r\n");
                    }
                } else if line.starts_with("RMD ") {
                    if line == "RMD /pub/Photos" {
                        reply("550 directory not empty\r\n");
                    } else {
                        reply("250 directory removed\r\n");
                    }
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands)
    }

    #[test]
    fn ftp_download_dir_against_mock() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-download");
        // Pre-existing local file must never be overwritten.
        let target = local.mkdir("Photos");
        std::fs::write(target.join("z.txt"), b"keep me").unwrap();

        let (port, commands) = mock_ftp_tree();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let report = ftp.download_dir("/pub/Photos", &target).unwrap();
        ftp.quit();

        assert_eq!(report.files_downloaded, 3, "{report:?}");
        assert_eq!(report.bytes_downloaded, 5 + 3 + 4);
        // empty, sub, sub/deep created; Photos itself merged into.
        assert_eq!(report.dirs_created, 3, "{report:?}");
        assert_eq!(report.dirs_existing, 1, "{report:?}");
        // duplicate a.txt, unsafe evil/name.txt, symlink, refused
        // RETR, pre-existing z.txt: partial, honest.
        assert_eq!(report.errors.len(), 5, "{report:?}");
        assert_eq!(std::fs::read(target.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(
            std::fs::read(target.join("sub/b.bin")).unwrap(),
            vec![0, 1, 2]
        );
        assert_eq!(
            std::fs::read(target.join("sub/deep/c.txt")).unwrap(),
            b"deep"
        );
        assert!(target.join("empty").is_dir());
        assert_eq!(std::fs::read(target.join("z.txt")).unwrap(), b"keep me");
        // The unsafe name never escaped the target directory.
        assert!(!target.join("evil").exists());
        assert!(!local.path().join("evil").exists());
        assert!(!target.join("link").exists());
        assert!(!target.join("refused.txt").exists());

        let commands = commands.lock().unwrap();
        // Parents are listed before children are fetched, and the
        // symlink / unsafe / duplicate entries are never RETR'd.
        let list_sub = commands
            .iter()
            .position(|c| c == "LIST /pub/Photos/sub")
            .expect("LIST sub");
        let retr_b = commands
            .iter()
            .position(|c| c == "RETR /pub/Photos/sub/b.bin")
            .expect("RETR b.bin");
        assert!(list_sub < retr_b, "{commands:?}");
        assert_eq!(
            commands
                .iter()
                .filter(|c| *c == "RETR /pub/Photos/a.txt")
                .count(),
            1
        );
        assert!(!commands.iter().any(|c| c.contains("evil")));
        assert!(!commands.iter().any(|c| c.contains("link")));
    }

    #[test]
    fn ftp_remove_dir_recursive_against_mock() {
        let (port, commands) = mock_ftp_tree();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();

        // Clean tree: everything goes, children before parents,
        // the symlink is DELE'd itself and never listed.
        let report = ftp.remove_dir_recursive("/pub/Clean").unwrap();
        assert_eq!(report.files_deleted, 4, "{report:?}"); // a, b, c, link
        assert_eq!(report.dirs_deleted, 4, "{report:?}"); // deep, sub, empty, Clean
        assert!(report.errors.is_empty(), "{report:?}");

        // Messy tree: refused/unsafe/duplicate items stay, the
        // emptied sub-directories still go, and the root folder is
        // reported left behind instead of RMD'd into a 550.
        let report = ftp.remove_dir_recursive("/pub/Photos/").unwrap();
        assert_eq!(report.files_deleted, 5, "{report:?}"); // a, link, z, b, c
        assert_eq!(report.dirs_deleted, 3, "{report:?}"); // empty, deep, sub
                                                          // duplicate, unsafe name, refused DELE, root not removed.
        assert_eq!(report.errors.len(), 4, "{report:?}");
        assert!(
            report.errors.iter().any(|e| e.contains("not removed")),
            "{report:?}"
        );
        ftp.quit();

        let commands = commands.lock().unwrap();
        let pos = |want: &str| {
            commands
                .iter()
                .position(|c| c == want)
                .unwrap_or_else(|| panic!("missing {want} in {commands:?}"))
        };
        assert!(pos("DELE /pub/Clean/sub/deep/c.txt") < pos("RMD /pub/Clean/sub/deep"));
        assert!(pos("RMD /pub/Clean/sub/deep") < pos("RMD /pub/Clean/sub"));
        assert!(pos("RMD /pub/Clean/sub") < pos("RMD /pub/Clean"));
        assert!(commands.iter().any(|c| c == "DELE /pub/Clean/link"));
        assert!(!commands.iter().any(|c| c == "LIST /pub/Clean/link"));
        assert!(!commands.iter().any(|c| c == "RMD /pub/Photos"));
        assert!(!commands.iter().any(|c| c.contains("evil")));
    }

    #[test]
    fn ftp_recursive_walks_cancel_between_entries() {
        let (port, commands) = mock_ftp_tree();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        // Cancel immediately: nothing deleted, report says so.
        let report = ftp
            .remove_dir_recursive_progress("/pub/Clean", &mut |_, _| false)
            .unwrap();
        assert!(report.cancelled, "{report:?}");
        assert_eq!(report.files_deleted, 0);
        assert_eq!(report.dirs_deleted, 0);
        // Cancel after one entry: partial counts, parents stay.
        let mut calls = 0;
        let report = ftp
            .remove_dir_recursive_progress("/pub/Clean", &mut |_, _| {
                calls += 1;
                calls <= 1
            })
            .unwrap();
        assert!(report.cancelled, "{report:?}");
        assert!(report.files_deleted < 4, "{report:?}");
        ftp.quit();
        let commands = commands.lock().unwrap();
        assert!(
            !commands.iter().any(|c| c == "RMD /pub/Clean"),
            "parent never removed after cancel: {commands:?}"
        );
    }

    #[test]
    fn ftp_recursive_validation() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-recursive-validation");
        let file = local.write("plain.txt", b"x");
        let (port, _commands) = mock_ftp_tree();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        // Recursive delete refuses the root and dot paths outright.
        for bad in ["", "/", ".", "..", "/pub/x\r\nDELE y"] {
            assert!(ftp.remove_dir_recursive(bad).is_err(), "{bad:?}");
        }
        assert!(ftp.download_dir("", local.path()).is_err());
        assert!(ftp.download_dir("/pub/x\r\nDELE y", local.path()).is_err());
        assert!(ftp.download_dir("/pub/Photos", &file).is_err());
        // A missing remote folder is a partial report, not a fake
        // success: local dir created, LIST error recorded.
        let target = local.path().join("gone");
        let report = ftp.download_dir("/pub/missing", &target).unwrap();
        assert_eq!(report.files_downloaded, 0);
        assert_eq!(report.errors.len(), 1, "{report:?}");
        assert!(report.errors[0].contains("550"), "{report:?}");
        ftp.quit();
    }

    /// Deterministic multi-chunk file body for the chief2041
    /// streaming folder-download tests (larger than the 64 KiB
    /// stream buffer, so progress polls land mid-file).
    const CHIEF2041_BIG_LEN: usize = 300_000;
    fn chief2041_pattern() -> Vec<u8> {
        (0..CHIEF2041_BIG_LEN)
            .map(|i| ((i * 31 + 7) % 251) as u8)
            .collect()
    }

    /// Mock FTP server for chief2041 folder-download streaming,
    /// modelled on `mock_ftp_tree`: `/pub/Stream` holds a small
    /// file, a multi-chunk `big.bin`, a `huge.bin` whose listed
    /// size exceeds the per-file cap, and `sub/` with a nested
    /// file plus a `../escape.txt` traversal entry; `/pub/Resume`
    /// holds only `big.bin`. RETR honours a preceding REST
    /// offset. Traversal/huge entries answer 550 if ever RETR'd,
    /// so a walk that attempts them is visible in `commands`.
    fn mock_ftp_stream_tree() -> (u16, Arc<Mutex<Vec<String>>>) {
        fn listing(path: &str) -> Option<String> {
            Some(match path {
                "/pub/Stream" => format!(
                    concat!(
                        "-rw-r--r-- 1 a b 5 Dec 13 2026 a.txt\r\n",
                        "-rw-r--r-- 1 a b {big} Dec 13 2026 big.bin\r\n",
                        "-rw-r--r-- 1 a b {huge} Dec 13 2026 huge.bin\r\n",
                        "drwxr-xr-x 2 a b 4096 Dec 13 2026 sub\r\n",
                    ),
                    big = CHIEF2041_BIG_LEN,
                    huge = MAX_FTP_FILE_BYTES + 1,
                ),
                "/pub/Stream/sub" => concat!(
                    "-rw-r--r-- 1 a b 4 Dec 13 2026 deep.txt\r\n",
                    "-rw-r--r-- 1 a b 4 Dec 13 2026 ../escape.txt\r\n",
                )
                .to_string(),
                "/pub/Resume" => format!(
                    "-rw-r--r-- 1 a b {big} Dec 13 2026 big.bin\r\n",
                    big = CHIEF2041_BIG_LEN,
                ),
                _ => return None,
            })
        }
        fn content(path: &str) -> Option<Vec<u8>> {
            Some(match path {
                "/pub/Stream/a.txt" => b"alpha".to_vec(),
                "/pub/Stream/sub/deep.txt" => b"deep".to_vec(),
                "/pub/Stream/big.bin" | "/pub/Resume/big.bin" => chief2041_pattern(),
                _ => return None,
            })
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let commands_c = commands.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            let mut rest_offset: usize = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if let Some(arg) = line.strip_prefix("REST ") {
                    rest_offset = arg.parse().unwrap_or(0);
                    reply("350 restart position accepted\r\n");
                } else if let Some(path) = line.strip_prefix("LIST ") {
                    match listing(path) {
                        Some(text) => {
                            reply("150 listing\r\n");
                            let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                            let _ = data.write_all(text.as_bytes());
                            drop(data);
                            reply("226 done\r\n");
                        }
                        None => reply("550 no such directory\r\n"),
                    }
                } else if let Some(path) = line.strip_prefix("RETR ") {
                    match content(path) {
                        Some(bytes) => {
                            reply("150 sending\r\n");
                            let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                            let tail = &bytes[rest_offset.min(bytes.len())..];
                            for chunk in tail.chunks(8192) {
                                if data.write_all(chunk).is_err() {
                                    break;
                                }
                            }
                            drop(data);
                            rest_offset = 0;
                            reply("226 done\r\n");
                        }
                        None => reply("550 permission denied\r\n"),
                    }
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands)
    }

    #[test]
    fn chief2041_ftp_download_dir_streams_nested_folder_byte_exact() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("chief2041-stream-nested");
        let target = local.mkdir("Stream");
        let (port, _commands) = mock_ftp_stream_tree();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let mut polls = 0u64;
        let report = ftp
            .download_dir_progress("/pub/Stream", &target, &mut |_, _| {
                polls += 1;
                true
            })
            .unwrap();
        ftp.quit();
        // a.txt, big.bin, sub/deep.txt stream to disk byte-exact;
        // huge.bin (absurd listed size) and ../escape.txt
        // (traversal) are the only errors.
        assert_eq!(report.files_downloaded, 3, "{report:?}");
        assert_eq!(
            report.bytes_downloaded,
            5 + CHIEF2041_BIG_LEN as u64 + 4,
            "{report:?}"
        );
        assert_eq!(report.errors.len(), 2, "{report:?}");
        assert!(!report.cancelled, "{report:?}");
        assert_eq!(std::fs::read(target.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(
            std::fs::read(target.join("big.bin")).unwrap(),
            chief2041_pattern()
        );
        assert_eq!(std::fs::read(target.join("sub/deep.txt")).unwrap(), b"deep");
        // Progress polled per streamed chunk, not only between
        // the handful of entries: big.bin alone spans several
        // 64 KiB chunks.
        assert!(polls >= 8, "polls={polls}");
        // No temp download files left behind.
        let names: Vec<String> = std::fs::read_dir(&target)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !names.iter().any(|n| n.contains("crabby-ftp-download")),
            "{names:?}"
        );
    }

    #[test]
    fn chief2041_ftp_download_dir_cancel_mid_file_no_partial_session_usable() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("chief2041-stream-cancel");
        let target = local.mkdir("Stream");
        let (port, _commands) = mock_ftp_stream_tree();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        // Poll order: a.txt entry, a.txt chunk, big.bin entry,
        // then big.bin chunk polls. Cancelling on the fifth poll
        // lands mid-big.bin, well short of its listed size.
        let mut polls = 0u64;
        let report = ftp
            .download_dir_progress("/pub/Stream", &target, &mut |_, _| {
                polls += 1;
                polls < 5
            })
            .unwrap();
        assert!(report.cancelled, "{report:?}");
        // Only a.txt counts; the interrupted big.bin is neither
        // counted nor left under its final name, and no temp
        // file remains. Entries after big.bin never ran.
        assert_eq!(report.files_downloaded, 1, "{report:?}");
        assert_eq!(report.bytes_downloaded, 5, "{report:?}");
        assert_eq!(std::fs::read(target.join("a.txt")).unwrap(), b"alpha");
        assert!(!target.join("big.bin").exists());
        assert!(!target.join("sub").exists());
        let names: Vec<String> = std::fs::read_dir(&target)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["a.txt"], "{names:?}");
        // The session survives the mid-transfer cancel: the
        // final control reply was drained, so the next transfer
        // on the same connection works.
        assert_eq!(ftp.retr("/pub/Stream/a.txt").unwrap(), b"alpha");
        ftp.quit();
    }

    #[test]
    fn chief2041_ftp_download_dir_refuses_traversal_and_absurd_size() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("chief2041-stream-hostile");
        let target = local.mkdir("Stream");
        let (port, commands) = mock_ftp_stream_tree();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let report = ftp.download_dir("/pub/Stream", &target).unwrap();
        ftp.quit();
        // Siblings still download; the hostile entries are
        // refused by name in the report.
        assert_eq!(report.files_downloaded, 3, "{report:?}");
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("escape.txt") && e.contains("unsafe name")),
            "{report:?}"
        );
        assert!(
            report.errors.iter().any(|e| e.contains("huge.bin")
                && e.contains("listed size")
                && e.contains("byte cap")),
            "{report:?}"
        );
        // Nothing escaped the target folder and no huge file
        // was created.
        assert!(!local.path().join("escape.txt").exists());
        assert!(!target.join("escape.txt").exists());
        assert!(!target.join("sub/escape.txt").exists());
        assert!(!target.join("huge.bin").exists());
        // Neither hostile entry was ever RETR'd.
        let commands = commands.lock().unwrap();
        assert!(
            !commands.iter().any(|c| c.contains("escape")),
            "{commands:?}"
        );
        assert!(!commands.iter().any(|c| c.contains("huge")), "{commands:?}");
    }

    #[test]
    fn chief2041_ftp_download_dir_resume_cancel_then_complete() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("chief2041-stream-resume");
        let target = local.mkdir("Resume");
        let pattern = chief2041_pattern();
        std::fs::write(target.join("big.bin"), &pattern[..100_000]).unwrap();
        let (port, commands) = mock_ftp_stream_tree();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        // Poll order: big.bin entry, then chunk polls of the
        // streamed tail. Cancelling on the fourth poll leaves a
        // grown but still-short partial: not counted, prefix
        // byte-exact, still resumable.
        let mut polls = 0u64;
        let report = ftp
            .download_dir_progress("/pub/Resume", &target, &mut |_, _| {
                polls += 1;
                polls < 4
            })
            .unwrap();
        assert!(report.cancelled, "{report:?}");
        assert_eq!(report.files_downloaded, 0, "{report:?}");
        assert_eq!(report.files_resumed, 0, "{report:?}");
        let partial = std::fs::read(target.join("big.bin")).unwrap();
        assert!(
            partial.len() > 100_000 && partial.len() < CHIEF2041_BIG_LEN,
            "partial len {}",
            partial.len()
        );
        assert_eq!(partial, pattern[..partial.len()]);
        // Same session resumes from the new length and completes
        // byte-exact, counted once as a resumed download.
        let report = ftp.download_dir("/pub/Resume", &target).unwrap();
        ftp.quit();
        assert_eq!(report.files_downloaded, 1, "{report:?}");
        assert_eq!(report.files_resumed, 1, "{report:?}");
        assert!(report.errors.is_empty(), "{report:?}");
        assert_eq!(std::fs::read(target.join("big.bin")).unwrap(), pattern);
        let commands = commands.lock().unwrap();
        assert!(commands.iter().any(|c| c == "REST 100000"), "{commands:?}");
    }

    #[test]
    fn multistatus_propstat_statuses() {
        // 404 propstat for unknown props must not shadow the 200 one;
        // a bare status marks a per-resource error inside the 207.
        let xml = r#"<?xml version="1.0"?>
<D:multistatus xmlns:D="DAV:">
  <D:response><D:href>/dav/a.txt</D:href>
    <D:propstat><D:prop><D:displayname>a.txt</D:displayname>
      <D:getcontentlength>5</D:getcontentlength></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
    <D:propstat><D:prop><D:creationdate/></D:prop>
      <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>
  </D:response>
  <D:response><D:href>/dav/gone.txt</D:href>
    <D:status>HTTP/1.1 423 Locked</D:status></D:response>
</D:multistatus>"#;
        let entries = parse_multistatus(xml).unwrap();
        assert_eq!(entries[0].status, 200);
        assert_eq!(entries[0].content_length, Some(5));
        assert_eq!(entries[1].status, 423);
    }

    #[test]
    fn webdav_depth_against_mock() {
        let lock_xml = r#"<?xml version="1.0"?>
<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>
<D:timeout>Second-600</D:timeout>
<D:locktoken><D:href>opaquelocktoken:abc-123</D:href></D:locktoken>
</D:activelock></D:lockdiscovery></D:prop>"#;
        let (base, captured) = mock_http(move |request| {
            if request.starts_with("OPTIONS ") {
                b"HTTP/1.1 200 OK\r\nDAV: 1, 2\r\nAllow: OPTIONS, PROPFIND, GET, PUT, MOVE, COPY, LOCK, UNLOCK\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else if request.starts_with("HEAD ") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\nContent-Type: text/plain\r\nETag: \"v1\"\r\nAccept-Ranges: bytes\r\n\r\n".to_vec()
            } else if request.starts_with("GET ") && request.contains("Range: bytes=2-5") {
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-5/10\r\nContent-Length: 4\r\n\r\ncdef".to_vec()
            } else if request.starts_with("LOCK ") {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{}",
                    lock_xml.len(),
                    lock_xml
                )
                .into_bytes()
            } else if request.starts_with("MOVE ")
                || request.starts_with("COPY ")
                || request.starts_with("UNLOCK ")
                || request.starts_with("PUT ")
            {
                b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else if request.starts_with("PROPPATCH ") {
                let body = r#"<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/a.txt</D:href><D:propstat><D:prop><D:displayname/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#;
                format!(
                    "HTTP/1.1 207 Multi-Status\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes()
            } else {
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
        });
        // Credentials in the base URL must not leak into Destination.
        let authed = base.replacen("http://", "http://alice:secret@", 1);
        let dav = DavClient::new(&format!("{authed}/dav")).unwrap();

        let caps = dav.options("").unwrap();
        assert!(caps.supports("MOVE"));
        assert!(caps.supports_locking());

        let head = dav.head("a.txt").unwrap();
        assert_eq!(head.content_length, Some(42));
        assert_eq!(head.etag.as_deref(), Some("\"v1\""));
        assert!(head.accept_ranges);

        let range = dav.get_range("a.txt", 2, Some(5)).unwrap();
        assert!(range.partial);
        assert_eq!(range.data, b"cdef");
        assert!(dav.get_range("a.txt", 5, Some(2)).is_err());

        dav.put_conditional("a.txt", b"new", Some("\"v1\""), false)
            .unwrap();
        dav.move_to("a.txt", "b final.txt", false).unwrap();
        dav.copy_to("b final.txt", "c.txt", true).unwrap();
        dav.set_display_name("c.txt", "See & <C>").unwrap();
        let lock = dav.lock("c.txt", "crabby", 600).unwrap();
        assert_eq!(lock.token, "opaquelocktoken:abc-123");
        dav.unlock("c.txt", &lock.token).unwrap();

        let requests = captured.lock().unwrap();
        let joined = requests.join("\n---\n");
        assert!(joined.contains("If-Match: \"v1\""), "{joined}");
        assert!(joined.contains("MOVE /dav/a.txt "), "{joined}");
        assert!(
            joined.contains("Destination: http://127.0.0.1:"),
            "{joined}"
        );
        assert!(joined.contains("/dav/b%20final.txt"), "{joined}");
        assert!(!joined.contains("Destination: http://alice"), "{joined}");
        assert!(joined.contains("Overwrite: F"), "{joined}");
        assert!(joined.contains("Depth: infinity"), "{joined}");
        assert!(joined.contains("See &amp; &lt;C&gt;"), "{joined}");
        assert!(
            joined.contains("Lock-Token: <opaquelocktoken:abc-123>"),
            "{joined}"
        );
    }

    #[test]
    fn webdav_list_recursive_bounded() {
        let (base, _captured) = mock_http(|request| {
            let body = if request.contains("PROPFIND /dav/sub/")
                || request.contains("PROPFIND /dav/sub ")
            {
                r#"<?xml version="1.0"?><D:multistatus xmlns:D="DAV:">
                <D:response><D:href>/dav/sub/</D:href><D:propstat><D:prop><D:displayname>sub</D:displayname><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                <D:response><D:href>/dav/sub/deep.txt</D:href><D:propstat><D:prop><D:displayname>deep.txt</D:displayname><D:resourcetype/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                </D:multistatus>"#
            } else {
                r#"<?xml version="1.0"?><D:multistatus xmlns:D="DAV:">
                <D:response><D:href>/dav/</D:href><D:propstat><D:prop><D:displayname>dav</D:displayname><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                <D:response><D:href>/dav/top.txt</D:href><D:propstat><D:prop><D:displayname>top.txt</D:displayname><D:resourcetype/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                <D:response><D:href>/dav/sub/</D:href><D:propstat><D:prop><D:displayname>sub</D:displayname><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                </D:multistatus>"#
            };
            format!(
                "HTTP/1.1 207 Multi-Status\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes()
        });
        let dav = DavClient::new(&format!("{base}/dav")).unwrap();
        let all = dav.list_recursive("", 4, 100).unwrap();
        let names: Vec<&str> = all.iter().map(|e| e.display_name.as_str()).collect();
        assert_eq!(names, vec!["top.txt", "sub", "deep.txt"]);
        // Depth cap: no descent.
        let shallow = dav.list_recursive("", 0, 100).unwrap();
        assert_eq!(shallow.len(), 2);
        // Entry cap.
        assert_eq!(dav.list_recursive("", 4, 1).unwrap().len(), 1);
    }

    #[test]
    fn mlsd_time_format_roundtrip() {
        for (unix, stamp) in [
            (0, "19700101000000"),
            (1797163200, "20261213120000"),
            (951782400, "20000229000000"), // leap day, year divisible by 400
            (-1, "19691231235959"),
            (-62167219200, "00000101000000"),
            (253402300799, "99991231235959"),
        ] {
            assert_eq!(format_mlsd_time(unix).as_deref(), Some(stamp), "{unix}");
            assert_eq!(parse_mlsd_time(stamp).unwrap().0, unix, "{stamp}");
        }
        // Outside years 0000-9999: no truncated year is invented.
        assert_eq!(format_mlsd_time(-62167219201), None);
        assert_eq!(format_mlsd_time(253402300800), None);
        // Dense sweep: format then parse is the identity.
        let mut unix = -2_000_000_000i64;
        while unix < 4_000_000_000 {
            let stamp = format_mlsd_time(unix).unwrap();
            assert_eq!(parse_mlsd_time(&stamp).unwrap().0, unix, "{stamp}");
            unix += 9_876_543;
        }
    }

    /// Mock FTP server advertising MLST + MFMT in FEAT. MLSD of
    /// `/pub/Docs` carries `modify` stamps; MFMT answers 213 (or
    /// 502 when `mfmt_works` is false, despite the advertisement);
    /// MDTM answers a fixed stamp, garbage for paths containing
    /// "bad", 550 otherwise unknown.
    fn mock_ftp_mfmt(mfmt_works: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let commands_c = commands.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "FEAT" {
                    reply(concat!(
                        "211-Features:\r\n",
                        " MLST type*;size*;modify*;\r\n",
                        " MFMT\r\n",
                        " MDTM\r\n",
                        "211 End\r\n",
                    ));
                } else if line.starts_with("OPTS MLST") || line == "TYPE I" {
                    reply("200 ok\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if line.starts_with("MLSD") {
                    reply("150 listing\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(
                        concat!(
                            "type=file;size=5;modify=20261213120000; a.txt\r\n",
                            "type=file;size=1;modify=20000229010203; b.txt\r\n",
                        )
                        .as_bytes(),
                    );
                    drop(data);
                    reply("226 done\r\n");
                } else if line.starts_with("RETR ") {
                    reply("150 sending\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(if line.ends_with("a.txt") {
                        b"alpha".as_slice()
                    } else {
                        b"z".as_slice()
                    });
                    drop(data);
                    reply("226 done\r\n");
                } else if line.starts_with("MKD ") {
                    reply("257 created\r\n");
                } else if line.starts_with("STOR ") {
                    reply("150 receiving\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let mut buf = Vec::new();
                    let _ = data.read_to_end(&mut buf);
                    reply("226 done\r\n");
                } else if line.starts_with("MFMT ") {
                    if mfmt_works {
                        // RFC 3659: 213 echoes the new stamp.
                        let stamp = line.split_whitespace().nth(1).unwrap_or("");
                        reply(&format!("213 Modify={stamp}; ok\r\n"));
                    } else {
                        reply("502 MFMT not implemented\r\n");
                    }
                } else if line.starts_with("MDTM ") {
                    if line.contains("bad") {
                        reply("213 not-a-timestamp\r\n");
                    } else if line.ends_with("a.txt") {
                        reply("213 20261213120000\r\n");
                    } else {
                        reply("550 no such file\r\n");
                    }
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands)
    }

    #[test]
    fn ftp_download_preserves_mlsd_mtime_and_mdtm() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-mtime-download");
        let target = local.mkdir("Docs");
        let (port, _commands) = mock_ftp_mfmt(true);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let report = ftp.download_dir("/pub/Docs", &target).unwrap();
        assert_eq!(report.files_downloaded, 2, "{report:?}");
        assert_eq!(report.mtimes_preserved, 2, "{report:?}");
        assert!(report.errors.is_empty(), "{report:?}");
        let mtime = |name: &str| {
            system_time_unix(
                std::fs::metadata(target.join(name))
                    .unwrap()
                    .modified()
                    .unwrap(),
            )
        };
        assert_eq!(mtime("a.txt"), Some(1797163200));
        assert_eq!(
            mtime("b.txt"),
            Some(parse_mlsd_time("20000229010203").unwrap().0)
        );
        // MDTM agrees with the listing; garbage and missing files
        // surface as errors, never guessed instants.
        assert_eq!(ftp.mdtm("/pub/Docs/a.txt").unwrap(), 1797163200);
        assert!(ftp.mdtm("/pub/Docs/bad.txt").is_err());
        assert!(matches!(
            ftp.mdtm("/pub/Docs/missing.txt"),
            Err(NetError::Ftp { code: 550, .. })
        ));
        assert!(ftp.mdtm("/pub/x\r\nDELE y").is_err());
        ftp.quit();
    }

    /// Mock FTP server for SIZE/REST resume: `/pub/Docs` lists
    /// a.txt (5) and b.txt (4); RETR honours a preceding REST
    /// offset when `rest_ok`, else REST is refused with 502.
    /// SIZE answers 213 for a.txt, garbage for bad.txt, 550 else.
    fn mock_ftp_resume(rest_ok: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let commands_c = commands.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            let mut rest_offset: usize = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if let Some(arg) = line.strip_prefix("REST ") {
                    if rest_ok {
                        rest_offset = arg.parse().unwrap_or(0);
                        reply("350 restart position accepted\r\n");
                    } else {
                        reply("502 REST not implemented\r\n");
                    }
                } else if line == "SIZE /pub/Docs/a.txt" {
                    reply("213 5\r\n");
                } else if line == "SIZE /pub/Docs/bad.txt" {
                    reply("213 plenty\r\n");
                } else if line.starts_with("SIZE ") {
                    reply("550 no such file\r\n");
                } else if line.starts_with("LIST ") {
                    reply("150 listing\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(
                        concat!(
                            "-rw-r--r-- 1 a b 5 Dec 13 2026 a.txt\r\n",
                            "-rw-r--r-- 1 a b 4 Dec 13 2026 b.txt\r\n",
                        )
                        .as_bytes(),
                    );
                    drop(data);
                    reply("226 done\r\n");
                } else if let Some(path) = line.strip_prefix("RETR ") {
                    let content: &[u8] = match path {
                        "/pub/Docs/a.txt" => b"alpha",
                        "/pub/Docs/b.txt" => b"beta",
                        _ => b"",
                    };
                    reply("150 sending\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(&content[rest_offset.min(content.len())..]);
                    drop(data);
                    rest_offset = 0;
                    reply("226 done\r\n");
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands)
    }

    #[test]
    fn ftp_size_and_resume_download() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-resume");
        let target = local.mkdir("Docs");
        // Partial download of a.txt; b.txt already present at the
        // full listed size (different bytes) must stay untouched.
        std::fs::write(target.join("a.txt"), b"al").unwrap();
        std::fs::write(target.join("b.txt"), b"keep").unwrap();
        let (port, commands) = mock_ftp_resume(true);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        assert_eq!(ftp.size("/pub/Docs/a.txt").unwrap(), 5);
        assert!(ftp.size("/pub/Docs/bad.txt").is_err());
        assert!(matches!(
            ftp.size("/pub/Docs/missing.txt"),
            Err(NetError::Ftp { code: 550, .. })
        ));
        assert!(ftp.size("/pub/x\r\nDELE y").is_err());
        assert_eq!(ftp.retr_from("/pub/Docs/a.txt", 2).unwrap(), b"pha");
        let report = ftp.download_dir("/pub/Docs", &target).unwrap();
        ftp.quit();
        assert_eq!(report.files_downloaded, 1, "{report:?}");
        assert_eq!(report.files_resumed, 1, "{report:?}");
        assert_eq!(report.bytes_downloaded, 3, "{report:?}");
        assert_eq!(report.errors.len(), 1, "{report:?}");
        assert!(report.errors[0].contains("b.txt"), "{report:?}");
        assert_eq!(std::fs::read(target.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(std::fs::read(target.join("b.txt")).unwrap(), b"keep");
        let commands = commands.lock().unwrap();
        assert_eq!(
            commands.iter().filter(|c| *c == "REST 2").count(),
            2,
            "direct retr_from + download resume: {commands:?}"
        );
    }

    #[test]
    fn ftp_resume_refused_keeps_partial_file() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-resume-refused");
        let target = local.mkdir("Docs");
        std::fs::write(target.join("a.txt"), b"al").unwrap();
        let (port, commands) = mock_ftp_resume(false);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        // Direct retr_from surfaces the refusal; no RETR follows it.
        assert!(matches!(
            ftp.retr_from("/pub/Docs/a.txt", 2),
            Err(NetError::Ftp { code: 502, .. })
        ));
        let report = ftp.download_dir("/pub/Docs", &target).unwrap();
        ftp.quit();
        // b.txt downloads fresh; a.txt's partial file is kept and
        // reported, never restarted from zero or appended to.
        assert_eq!(report.files_downloaded, 1, "{report:?}");
        assert_eq!(report.files_resumed, 0, "{report:?}");
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("a.txt") && e.contains("resume refused")),
            "{report:?}"
        );
        assert_eq!(std::fs::read(target.join("a.txt")).unwrap(), b"al");
        assert_eq!(std::fs::read(target.join("b.txt")).unwrap(), b"beta");
        let commands = commands.lock().unwrap();
        assert_eq!(
            commands
                .iter()
                .filter(|c| *c == "RETR /pub/Docs/a.txt")
                .count(),
            0,
            "refused REST must not fall through to RETR: {commands:?}"
        );
    }

    #[test]
    fn ftp_upload_preserves_mtime_via_mfmt() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-mtime-upload");
        let root = local.mkdir("Docs");
        std::fs::write(root.join("a.txt"), b"alpha").unwrap();
        std::fs::write(root.join("b.txt"), b"z").unwrap();
        set_local_mtime(&root.join("a.txt"), 1797163200).unwrap();
        set_local_mtime(&root.join("b.txt"), 951786123).unwrap();
        let (port, commands) = mock_ftp_mfmt(true);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let report = ftp.upload_dir(&root, "/pub/Docs").unwrap();
        ftp.quit();
        assert_eq!(report.files_uploaded, 2, "{report:?}");
        assert_eq!(report.mtimes_preserved, 2, "{report:?}");
        assert!(report.errors.is_empty(), "{report:?}");
        let commands = commands.lock().unwrap();
        assert!(
            commands
                .iter()
                .any(|c| c == "MFMT 20261213120000 /pub/Docs/a.txt"),
            "{commands:?}"
        );
        assert!(
            commands
                .iter()
                .any(|c| c == "MFMT 20000229010203 /pub/Docs/b.txt"),
            "{commands:?}"
        );
        // FEAT probed once for the whole walk.
        assert_eq!(commands.iter().filter(|c| *c == "FEAT").count(), 1);
    }

    #[test]
    fn ftp_upload_mfmt_refused_is_remembered() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-mtime-refused");
        let root = local.mkdir("Docs");
        std::fs::write(root.join("a.txt"), b"alpha").unwrap();
        std::fs::write(root.join("b.txt"), b"z").unwrap();
        let (port, commands) = mock_ftp_mfmt(false);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let report = ftp.upload_dir(&root, "/pub/Docs").unwrap();
        ftp.quit();
        // Both files uploaded; only the first MFMT was attempted,
        // its refusal reported once instead of per file.
        assert_eq!(report.files_uploaded, 2, "{report:?}");
        assert_eq!(report.mtimes_preserved, 0, "{report:?}");
        assert_eq!(report.errors.len(), 1, "{report:?}");
        assert!(
            report.errors[0].contains("timestamp not preserved")
                && report.errors[0].contains("502"),
            "{report:?}"
        );
        let commands = commands.lock().unwrap();
        assert_eq!(
            commands.iter().filter(|c| c.starts_with("MFMT ")).count(),
            1,
            "{commands:?}"
        );
    }
}
