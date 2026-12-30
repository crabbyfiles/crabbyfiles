//! Shared OAuth vault for Calendar (Leap-20): mint and
//! refresh CalDAV Bearer access tokens instead of pasting a
//! static token that dies within the hour.
//!
//! Before this module, Bearer mode (`crate::dav_auth`) took
//! whatever access token the user pasted into the dialog,
//! held it for the session, and reported a 401 as "reconnect
//! in Mail to mint a fresh token" — with no minting anywhere
//! on the Calendar side. Now:
//!
//! - [`CalendarOAuthVault`] holds a refresh token in memory,
//!   mints calendar-scoped access tokens from it
//!   (refresh-token grant over HTTPS, foundation TLS client),
//!   caches them until near expiry, and tracks refresh-token
//!   rotation so the host can persist the rotated token back
//!   to the shared keychain entry.
//! - The vault is *shared* with Crabby Mail by addressing:
//!   the refresh token lives under the same OS-keychain
//!   service/account Mail uses
//!   ([`SHARED_KEYCHAIN_SERVICE`] / [`shared_refresh_key`]),
//!   and the client id comes from the same environment names
//!   (`CRABBY_OAUTH_CLIENT_ID_<PROVIDER>`, then the historical
//!   `CRABBY_MAIL_OAUTH_CLIENT_ID_<PROVIDER>`). A suite host
//!   that already holds Mail's `SessionVault` should prefer
//!   its `mint_calendar_token`; this crate deliberately does
//!   not depend on the mail crate (standalone apps stay
//!   standalone, same precedent as the duplicated MD5 in
//!   `dav_auth`), so the standalone Calendar binary reads the
//!   refresh token from `CRABBY_CALENDAR_OAUTH_REFRESH_TOKEN`
//!   (session-only, never persisted) until a keychain backend
//!   is shared at the suite level. That limit is stated in
//!   the dialog hint, not hidden.
//! - Scope honesty mirrors Mail: Google CalDAV needs
//!   `https://www.googleapis.com/auth/calendar`; Microsoft
//!   calendar scopes are Graph scopes
//!   (`https://graph.microsoft.com/Calendars.ReadWrite`)
//!   because Microsoft 365 has no CalDAV endpoint; minted
//!   Microsoft tokens are spent by `crate::graph`, never
//!   against a CalDAV URL.
//!   Yahoo's CalDAV OAuth scope is not documented well
//!   enough to ship, so Yahoo minting refuses instead of
//!   inventing a scope string. A mail-only grant refreshed
//!   for calendar scopes is refused by the provider
//!   (`invalid_scope`) and surfaced as a re-sign-in request;
//!   `invalid_grant` clears the vault.
//!
//! Tokens are redacted in `Debug`, never persisted by this
//! crate, and scrubbed from errors by the sync layer.

use std::fmt;

use crate::dav_auth::{AuthMode, DavCredential};
use crate::keychain::SecretStore;

/// OS-keychain service Crabby Mail files OAuth refresh
/// tokens under. Calendar uses the same addressing so one
/// sign-in serves both apps.
pub const SHARED_KEYCHAIN_SERVICE: &str = "crabby-mail";

/// Keychain account key for the shared OAuth refresh token,
/// identical to Mail's `oauth_refresh_key`.
pub fn shared_refresh_key(email: &str, provider_id: &str) -> String {
    format!(
        "{}:oauth-refresh:{}",
        email.trim().to_ascii_lowercase(),
        provider_id
    )
}

/// Environment variable carrying a refresh token for the
/// standalone Calendar binary (session-only). The suite
/// path is the shared keychain entry above.
pub const REFRESH_TOKEN_ENV: &str = "CRABBY_CALENDAR_OAUTH_REFRESH_TOKEN";

/// A provider with OAuth2 calendar access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalendarOAuthProvider {
    pub id: &'static str,
    pub name: &'static str,
    pub token_endpoint: &'static str,
    /// Calendar/CalDAV scopes; empty = honestly unsupported.
    pub calendar_scopes: &'static [&'static str],
    /// CalDAV base URL for Bearer access, when one exists.
    pub caldav_url: Option<&'static str>,
}

pub const GOOGLE: CalendarOAuthProvider = CalendarOAuthProvider {
    id: "google",
    name: "Google (Gmail / Calendar)",
    token_endpoint: "https://oauth2.googleapis.com/token",
    calendar_scopes: &["https://www.googleapis.com/auth/calendar"],
    caldav_url: Some("https://apidata.googleusercontent.com/caldav/v2/"),
};

pub const MICROSOFT: CalendarOAuthProvider = CalendarOAuthProvider {
    id: "microsoft",
    name: "Microsoft (Outlook / Microsoft 365)",
    token_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
    calendar_scopes: &[
        "https://graph.microsoft.com/Calendars.ReadWrite",
        "offline_access",
    ],
    // No CalDAV endpoint exists for Microsoft 365; minted
    // tokens go to the Graph client (`crate::graph`).
    caldav_url: None,
};

pub const YAHOO: CalendarOAuthProvider = CalendarOAuthProvider {
    id: "yahoo",
    name: "Yahoo Mail / Calendar",
    token_endpoint: "https://api.login.yahoo.com/oauth2/get_token",
    calendar_scopes: &[],
    caldav_url: Some("https://caldav.calendar.yahoo.com/"),
};

pub const PROVIDERS: [CalendarOAuthProvider; 3] = [GOOGLE, MICROSOFT, YAHOO];

pub fn provider_by_id(id: &str) -> Option<CalendarOAuthProvider> {
    PROVIDERS.iter().find(|p| p.id == id).copied()
}

/// Where a provider's minted calendar token is actually
/// spent. Microsoft is Graph, never CalDAV; Yahoo has a
/// CalDAV endpoint but no documented OAuth scope, so its
/// surface is honestly unsupported for minting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalendarSurface {
    CalDav(&'static str),
    MicrosoftGraph,
    Unsupported,
}

impl CalendarOAuthProvider {
    pub fn surface(&self) -> CalendarSurface {
        if self.calendar_scopes.is_empty() {
            CalendarSurface::Unsupported
        } else if self.id == "microsoft" {
            CalendarSurface::MicrosoftGraph
        } else if let Some(url) = self.caldav_url {
            CalendarSurface::CalDav(url)
        } else {
            CalendarSurface::Unsupported
        }
    }
    pub fn surface_label(&self) -> &'static str {
        match self.surface() {
            CalendarSurface::CalDav(_) => "CalDAV",
            CalendarSurface::MicrosoftGraph => "Microsoft Graph (no CalDAV endpoint)",
            CalendarSurface::Unsupported => "unsupported (no documented OAuth scope)",
        }
    }
}

/// Where the vault's refresh token came from; only the
/// keychain source is written back on rotation / deleted
/// on revocation, env tokens stay session-only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RefreshSource {
    #[default]
    Session,
    SharedKeychain,
    Environment,
}

/// Guess the provider from the account username domain or
/// the CalDAV server host. Custom domains/hosts return
/// `None`: minting then needs an explicit provider, never a
/// guess that sends a refresh token to the wrong endpoint.
pub fn provider_for_account(username: &str, server_url: &str) -> Option<CalendarOAuthProvider> {
    let domain = username
        .rsplit('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match domain.as_str() {
        "gmail.com" | "googlemail.com" => return Some(GOOGLE),
        "outlook.com" | "hotmail.com" | "live.com" | "msn.com" => return Some(MICROSOFT),
        "ymail.com" => return Some(YAHOO),
        d if is_yahoo_domain(d) => return Some(YAHOO),
        _ => {}
    }
    let host = server_url
        .split("://")
        .nth(1)
        .unwrap_or(server_url)
        .split(['/', ':'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if host == "apidata.googleusercontent.com" || host.ends_with(".googleusercontent.com") {
        Some(GOOGLE)
    } else if host == "caldav.calendar.yahoo.com" {
        Some(YAHOO)
    } else {
        None
    }
}

fn is_yahoo_domain(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    match labels.as_slice() {
        ["yahoo", tld] => tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()),
        ["yahoo", "co", tld] | ["yahoo", "com", tld] => {
            tld.len() == 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
        }
        _ => false,
    }
}

/// Client-id environment names, shared first, then the
/// historical mail-specific name (same order as Mail).
pub fn client_id_env_names(provider: &CalendarOAuthProvider) -> [String; 2] {
    let upper = provider.id.to_ascii_uppercase();
    [
        format!("CRABBY_OAUTH_CLIENT_ID_{upper}"),
        format!("CRABBY_MAIL_OAUTH_CLIENT_ID_{upper}"),
    ]
}

pub fn client_id_from_env(provider: &CalendarOAuthProvider) -> Option<String> {
    for name in client_id_env_names(provider) {
        if let Ok(value) = std::env::var(&name) {
            let value = value.trim().to_string();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn url_encode(s: &str) -> String {
    foundation::text::url_encode(s)
}

/// Refresh-grant form body minting a calendar-scoped token.
pub fn refresh_body(
    provider: &CalendarOAuthProvider,
    client_id: &str,
    refresh_token: &str,
) -> Result<String, String> {
    if provider.calendar_scopes.is_empty() {
        return Err(format!(
            "{} does not expose a documented Calendar/CalDAV OAuth scope; \
             calendar token minting is unsupported for this provider",
            provider.name
        ));
    }
    let scopes = provider.calendar_scopes.join(" ");
    Ok([
        ("client_id", client_id),
        ("refresh_token", refresh_token),
        ("grant_type", "refresh_token"),
        ("scope", &scopes),
    ]
    .iter()
    .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
    .collect::<Vec<_>>()
    .join("&"))
}

/// One minted access token plus the possibly-rotated
/// refresh token. Debug is redacted.
pub struct MintedToken {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at_unix: i64,
    pub scope: String,
}

impl fmt::Debug for MintedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MintedToken {{ access_token: <redacted>, refresh_token: {}, expires_at_unix: {} }}",
            if self.refresh_token.is_some() {
                "<redacted>"
            } else {
                "none"
            },
            self.expires_at_unix
        )
    }
}

impl MintedToken {
    /// Refresh a little early so a sync never starts with a
    /// token that dies mid-round (same margin as Mail).
    pub fn needs_refresh(&self, now_unix: i64) -> bool {
        now_unix + 120 >= self.expires_at_unix
    }
}

/// Bounds for a hostile token endpoint: the whole
/// response, each copied field, and the error echo.
/// Tokens are refused whole past the cap, never truncated
/// into a different credential; error text is truncated
/// for display only. Real token responses are a few KiB.
pub const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;
pub const MAX_SCOPE_BYTES: usize = 4 * 1024;
pub const MAX_OAUTH_ERROR_BYTES: usize = 256;
pub const MAX_OAUTH_ERROR_DESCRIPTION_BYTES: usize = 1_024;

/// Parse a token-endpoint JSON response (flat object).
pub fn parse_token_response(json: &str, now_unix: i64) -> Result<MintedToken, String> {
    if json.len() > MAX_TOKEN_RESPONSE_BYTES {
        return Err("token response exceeds size bound".to_string());
    }
    if let Some(error) = json_string(json, "error", MAX_OAUTH_ERROR_BYTES, true) {
        let description = json_string(
            json,
            "error_description",
            MAX_OAUTH_ERROR_DESCRIPTION_BYTES,
            true,
        )
        .unwrap_or_default();
        return Err(format!("OAuth token error: {error} {description}")
            .trim()
            .to_string());
    }
    let access_token = json_string(json, "access_token", MAX_TOKEN_BYTES, false)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| "token response carried no access_token".to_string())?;
    // Clamp a hostile/buggy expires_in: unchecked addition
    // panics in debug and wraps in release.
    let expires_in = json_number(json, "expires_in")
        .unwrap_or(3600)
        .clamp(0, 30 * 24 * 3600);
    Ok(MintedToken {
        access_token,
        refresh_token: json_string(json, "refresh_token", MAX_TOKEN_BYTES, false)
            .filter(|t| !t.is_empty()),
        expires_at_unix: now_unix.saturating_add(expires_in),
        scope: json_string(json, "scope", MAX_SCOPE_BYTES, false).unwrap_or_default(),
    })
}

/// Bounded flat-JSON string field reader. Copies at most
/// `max_bytes`: with `truncate` the copy stops there
/// (display-only error text); without it an over-long
/// value is refused whole (`None`) as soon as the cap is
/// exceeded, without scanning or copying the rest of a
/// hostile value. Handles \" and \ escapes; nested
/// objects are not expected in token responses.
fn json_string(json: &str, key: &str, max_bytes: usize, truncate: bool) -> Option<String> {
    let needle = format!("\"{key}\"");
    let at = json.find(&needle)? + needle.len();
    let rest = json[at..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        let c = match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                other => other,
            },
            c => c,
        };
        if out.len() + c.len_utf8() > max_bytes {
            return if truncate { Some(out) } else { None };
        }
        out.push(c);
    }
    None
}

fn json_number(json: &str, key: &str) -> Option<i64> {
    let needle = format!("\"{key}\"");
    let at = json.find(&needle)? + needle.len();
    let rest = json[at..].trim_start().strip_prefix(':')?.trim_start();
    // Bounded: an i64 needs at most 20 chars; a longer
    // digit run is not a valid i64 (same bound as Mail).
    let digits: String = rest
        .chars()
        .take(21)
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    if digits.len() > 20 {
        return None;
    }
    digits.parse::<i64>().ok()
}

pub fn is_invalid_grant(error: &str) -> bool {
    oauth_error_code(error) == Some("invalid_grant")
}

/// The exact error code from `parse_token_response`'s
/// message, never a substring of the description (a
/// description merely mentioning invalid_grant must not
/// clear the vault / shared keychain entry).
fn oauth_error_code(error: &str) -> Option<&str> {
    error
        .strip_prefix("OAuth token error: ")?
        .split_whitespace()
        .next()
}

pub fn is_invalid_scope(error: &str) -> bool {
    oauth_error_code(error) == Some("invalid_scope")
}

/// Transport for token-endpoint POSTs, injectable for mock
/// tests. HTTP error bodies are returned too (they carry
/// the OAuth error JSON).
pub trait TokenEndpoint {
    fn post_form(&self, url: &str, body: &str) -> Result<String, String>;
}

/// Production endpoint: HTTPS only, foundation TLS client,
/// system trust roots, capped response.
pub struct HttpsTokenEndpoint;

impl TokenEndpoint for HttpsTokenEndpoint {
    fn post_form(&self, url: &str, body: &str) -> Result<String, String> {
        use std::io::{Read, Write};
        let (host, port, path) = parse_https_url(url)?;
        let roots = foundation::tls_client::RootStore::system_cached()
            .map_err(|e| format!("loading system trust roots: {e}"))?;
        let mut cfg = foundation::tls_client::TlsConnectConfig::new(roots);
        cfg.alpn = Vec::new();
        cfg.timeout = Some(std::time::Duration::from_secs(30));
        let mut stream = foundation::tls_client::TlsStream::connect(&host, port, &cfg)
            .map_err(|e| format!("connecting to the token endpoint: {e}"))?;
        stream
            .write_all(build_form_post(&host, &path, body).as_bytes())
            .map_err(|e| format!("sending the token request: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("sending the token request: {e}"))?;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() > 256 * 1024 {
                        return Err("token endpoint response exceeds the 256 KiB cap".into());
                    }
                }
                Err(e) => return Err(format!("reading the token response: {e}")),
            }
        }
        parse_http_response(&raw)
    }
}

/// Split an `https://host[:port]/path` URL. Plain HTTP is
/// refused: token requests carry refresh tokens.
pub fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    // The path is interpolated into the HTTP request line:
    // controls/spaces/backslashes/fragments anywhere in the
    // URL would inject headers or a pipelined request.
    if url
        .chars()
        .any(|c| c.is_control() || c == ' ' || c == '\\' || c == '#')
    {
        return Err("URL carries control or space characters".into());
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "token endpoint must be an https:// URL".to_string())?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host.to_string(),
            port.parse::<u16>()
                .map_err(|_| "bad port in token endpoint URL".to_string())?,
        ),
        None => (authority.to_string(), 443),
    };
    if host.is_empty()
        || port == 0
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '[' | ']' | ':'))
        || host.starts_with('.')
        || host.contains("..")
    {
        return Err("bad host in token endpoint URL".into());
    }
    Ok((host, port, path.to_string()))
}

pub fn build_form_post(host: &str, path: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Accept: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Extract the body from an HTTP/1.1 response, handling
/// `Content-Length` and `Transfer-Encoding: chunked`.
pub fn parse_http_response(raw: &[u8]) -> Result<String, String> {
    // Bytes, not lossy &str: chunk sizes are wire counts and
    // a boundary inside a multibyte character must not panic.
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("token endpoint returned a malformed HTTP response".into());
    };
    if split > 64 * 1024 {
        return Err("token endpoint response headers exceed the size cap".into());
    }
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = &raw[split + 4..];
    let chunked = head.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    if !chunked {
        return Ok(String::from_utf8_lossy(body).into_owned());
    }
    let mut out: Vec<u8> = Vec::new();
    let mut rest = body;
    loop {
        let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Err("malformed chunked token response".into());
        };
        let size_text = String::from_utf8_lossy(&rest[..line_end]);
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "malformed chunk size in token response".to_string())?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        if rest.len() < size {
            return Err("truncated chunked token response".into());
        }
        out.extend_from_slice(&rest[..size]);
        if out.len() > 1024 * 1024 {
            return Err("token response exceeds the size cap".into());
        }
        rest = rest[size..].strip_prefix(b"\r\n").unwrap_or(&rest[size..]);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// In-memory Calendar OAuth vault: one provider grant,
/// cached access token, rotation tracking. Values are
/// wiped on clear/drop and never appear in `Debug`.
pub struct CalendarOAuthVault {
    provider: CalendarOAuthProvider,
    client_id: String,
    refresh_token: String,
    cached: Option<MintedToken>,
    /// Set when a mint rotated the refresh token; the host
    /// persists it to the shared keychain entry
    /// ([`shared_refresh_key`]) and calls
    /// [`CalendarOAuthVault::mark_rotation_persisted`].
    rotated_refresh_token: Option<String>,
    /// Account the shared keychain entry is filed under.
    account_email: Option<String>,
    source: RefreshSource,
    /// Set when the provider said `invalid_grant`; the host
    /// deletes the shared keychain entry (the grant is dead
    /// for Mail too) via `forget_in_keychain`.
    grant_revoked: bool,
}

impl fmt::Debug for CalendarOAuthVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CalendarOAuthVault {{ provider: {:?}, cached: {}, rotation_pending: {} }}",
            self.provider.id,
            self.cached.is_some(),
            self.rotated_refresh_token.is_some()
        )
    }
}

impl CalendarOAuthVault {
    pub fn new(
        provider: CalendarOAuthProvider,
        client_id: String,
        refresh_token: String,
    ) -> Result<CalendarOAuthVault, String> {
        if client_id.trim().is_empty() {
            return Err(format!(
                "no OAuth client id configured for {}; set {} (Crabby ships no \
                 embedded client id)",
                provider.name,
                client_id_env_names(&provider)[0]
            ));
        }
        if refresh_token.trim().is_empty() {
            return Err("no OAuth refresh token held; sign in in Crabby Mail first".into());
        }
        if provider.calendar_scopes.is_empty() {
            return Err(format!(
                "{} does not expose a documented Calendar/CalDAV OAuth scope; \
                 calendar token minting is unsupported for this provider",
                provider.name
            ));
        }
        Ok(CalendarOAuthVault {
            provider,
            client_id,
            refresh_token,
            cached: None,
            rotated_refresh_token: None,
            account_email: None,
            source: RefreshSource::Session,
            grant_revoked: false,
        })
    }

    /// Build from the environment for one account: provider
    /// guessed from username/server, client id from the
    /// shared env names, refresh token from
    /// [`REFRESH_TOKEN_ENV`]. `Ok(None)` when minting is not
    /// configured (the dialog then asks for a pasted token,
    /// honestly); `Err` only for a guessed provider whose
    /// calendar minting is unsupported.
    pub fn from_env_for(
        username: &str,
        server_url: &str,
    ) -> Result<Option<CalendarOAuthVault>, String> {
        let Some(provider) = provider_for_account(username, server_url) else {
            return Ok(None);
        };
        let (Some(client_id), Ok(refresh_token)) = (
            client_id_from_env(&provider),
            std::env::var(REFRESH_TOKEN_ENV),
        ) else {
            return Ok(None);
        };
        if refresh_token.trim().is_empty() {
            return Ok(None);
        }
        CalendarOAuthVault::new(provider, client_id, refresh_token).map(Some)
    }

    /// Build from the shared OS keychain entry Mail filed at
    /// sign-in (`SHARED_KEYCHAIN_SERVICE` /
    /// `shared_refresh_key`). `Ok(None)` when the keychain
    /// holds no entry for this account or no client id is
    /// configured; a keychain *error* (locked/unavailable)
    /// is surfaced, never silently treated as signed out.
    pub fn from_keychain_for(
        store: &dyn SecretStore,
        username: &str,
        server_url: &str,
    ) -> Result<Option<CalendarOAuthVault>, String> {
        let Some(provider) = provider_for_account(username, server_url) else {
            return Ok(None);
        };
        let Some(client_id) = client_id_from_env(&provider) else {
            return Ok(None);
        };
        let key = shared_refresh_key(username, provider.id);
        let Some(refresh_token) = store
            .get(SHARED_KEYCHAIN_SERVICE, &key)
            .map_err(|e| format!("reading the shared OAuth sign-in: {e}"))?
        else {
            return Ok(None);
        };
        if refresh_token.trim().is_empty() {
            return Ok(None);
        }
        let mut vault = CalendarOAuthVault::new(provider, client_id, refresh_token)?;
        vault.account_email = Some(username.trim().to_ascii_lowercase());
        vault.source = RefreshSource::SharedKeychain;
        Ok(Some(vault))
    }

    /// Shared sign-in resolution order: OS keychain first
    /// (what Mail's combined sign-in filed), env refresh
    /// token as the session-only fallback.
    pub fn from_shared_for(
        store: &dyn SecretStore,
        username: &str,
        server_url: &str,
    ) -> Result<Option<CalendarOAuthVault>, String> {
        if let Some(vault) = Self::from_keychain_for(store, username, server_url)? {
            return Ok(Some(vault));
        }
        match Self::from_env_for(username, server_url)? {
            Some(mut vault) => {
                vault.account_email = Some(username.trim().to_ascii_lowercase());
                vault.source = RefreshSource::Environment;
                Ok(Some(vault))
            }
            None => Ok(None),
        }
    }

    pub fn source(&self) -> RefreshSource {
        self.source
    }

    pub fn grant_revoked(&self) -> bool {
        self.grant_revoked
    }

    /// Persist a rotated refresh token back to the shared
    /// keychain entry. No-op (Ok) when nothing rotated or
    /// the token is session/env-only; on write failure the
    /// rotation stays pending so the host can retry and the
    /// status line can say so.
    pub fn persist_rotation(&mut self, store: &dyn SecretStore) -> Result<bool, String> {
        let (Some(rotated), Some(email)) = (&self.rotated_refresh_token, &self.account_email)
        else {
            return Ok(false);
        };
        if self.source != RefreshSource::SharedKeychain {
            return Ok(false);
        }
        let key = shared_refresh_key(email, self.provider.id);
        store
            .set(SHARED_KEYCHAIN_SERVICE, &key, rotated)
            .map_err(|e| format!("writing the rotated OAuth token to the keychain: {e}"))?;
        self.rotated_refresh_token = None;
        Ok(true)
    }

    /// Delete the shared keychain entry after revocation.
    /// Only acts when this vault came from the keychain and
    /// the provider actually revoked the grant.
    pub fn forget_in_keychain(&mut self, store: &dyn SecretStore) -> Result<bool, String> {
        if !self.grant_revoked || self.source != RefreshSource::SharedKeychain {
            return Ok(false);
        }
        let Some(email) = &self.account_email else {
            return Ok(false);
        };
        let key = shared_refresh_key(email, self.provider.id);
        let removed = store
            .delete(SHARED_KEYCHAIN_SERVICE, &key)
            .map_err(|e| format!("removing the revoked OAuth sign-in: {e}"))?;
        self.grant_revoked = false;
        Ok(removed)
    }

    /// Mint, then write any rotation back to the shared
    /// keychain. A keychain write failure does not fail the
    /// sync (the access token is valid); it stays pending
    /// and is reported in the returned warning.
    pub fn mint_persisting(
        &mut self,
        endpoint: &dyn TokenEndpoint,
        store: &dyn SecretStore,
        now_unix: i64,
    ) -> Result<(String, Option<String>), String> {
        let token = self.mint(endpoint, now_unix)?;
        let warning = match self.persist_rotation(store) {
            Ok(_) => None,
            Err(e) => Some(e),
        };
        Ok((token, warning))
    }

    pub fn provider(&self) -> CalendarOAuthProvider {
        self.provider
    }

    /// Fresh cached access token without minting.
    pub fn cached_token(&self, now_unix: i64) -> Option<String> {
        self.cached
            .as_ref()
            .filter(|t| !t.access_token.is_empty() && !t.needs_refresh(now_unix))
            .map(|t| t.access_token.clone())
    }

    /// Mint (or reuse the cached) calendar access token.
    /// `invalid_scope` keeps the vault (mail grant may still
    /// be valid; re-sign-in granting calendar access is the
    /// fix), `invalid_grant` clears it.
    pub fn mint(&mut self, endpoint: &dyn TokenEndpoint, now_unix: i64) -> Result<String, String> {
        if let Some(token) = self.cached_token(now_unix) {
            return Ok(token);
        }
        let body = refresh_body(&self.provider, &self.client_id, &self.refresh_token)?;
        let json = endpoint.post_form(self.provider.token_endpoint, &body)?;
        match parse_token_response(&json, now_unix) {
            Ok(minted) => {
                if let Some(rotated) = &minted.refresh_token {
                    if *rotated != self.refresh_token {
                        self.refresh_token = rotated.clone();
                        self.rotated_refresh_token = Some(rotated.clone());
                    }
                }
                let access = minted.access_token.clone();
                self.cached = Some(minted);
                Ok(access)
            }
            Err(e) if is_invalid_scope(&e) => Err(format!(
                "this {} sign-in granted mail access only; sign in again granting \
                 calendar access so Crabby Calendar can mint CalDAV tokens",
                self.provider.name
            )),
            Err(e) if is_invalid_grant(&e) => {
                self.grant_revoked = true;
                self.clear();
                Err("OAuth sign-in expired or was revoked; sign in again in Crabby Mail.".into())
            }
            Err(e) => Err(format!("minting the Calendar access token failed: {e}")),
        }
    }

    /// Mint and wrap as a CalDAV Bearer credential.
    pub fn mint_credential(
        &mut self,
        endpoint: &dyn TokenEndpoint,
        username: &str,
        now_unix: i64,
    ) -> Result<DavCredential, String> {
        let token = self.mint(endpoint, now_unix)?;
        Ok(DavCredential::new(AuthMode::Bearer, username, token))
    }

    /// Rotated refresh token awaiting persistence to the
    /// shared keychain entry, if any.
    pub fn rotated_refresh_token(&self) -> Option<&str> {
        self.rotated_refresh_token.as_deref()
    }

    pub fn mark_rotation_persisted(&mut self) {
        self.rotated_refresh_token = None;
    }

    pub fn clear(&mut self) {
        wipe(&mut self.refresh_token);
        self.refresh_token.clear();
        if let Some(cached) = self.cached.as_mut() {
            wipe(&mut cached.access_token);
            if let Some(refresh) = cached.refresh_token.as_mut() {
                wipe(refresh);
            }
        }
        self.cached = None;
        if let Some(rotated) = self.rotated_refresh_token.as_mut() {
            wipe(rotated);
        }
        self.rotated_refresh_token = None;
    }
}

impl Drop for CalendarOAuthVault {
    fn drop(&mut self) {
        self.clear();
    }
}

fn wipe(value: &mut String) {
    let bytes = unsafe { value.as_bytes_mut() };
    for b in bytes.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(&*value);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct CountingEndpoint {
        calls: Mutex<Vec<(String, String)>>,
        response: String,
    }
    impl TokenEndpoint for CountingEndpoint {
        fn post_form(&self, url: &str, body: &str) -> Result<String, String> {
            self.calls
                .lock()
                .unwrap()
                .push((url.to_string(), body.to_string()));
            Ok(self.response.clone())
        }
    }

    #[test]
    fn mint_caches_and_tracks_rotation() {
        let endpoint = CountingEndpoint {
            calls: Mutex::new(Vec::new()),
            response: r#"{"access_token":"ya29.cal","expires_in":3600,"refresh_token":"refresh-2","scope":"https://www.googleapis.com/auth/calendar"}"#
                .into(),
        };
        let mut vault =
            CalendarOAuthVault::new(GOOGLE, "client-123".into(), "refresh-1".into()).unwrap();
        assert_eq!(vault.mint(&endpoint, 1_000).unwrap(), "ya29.cal");
        {
            let calls = endpoint.calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0, "https://oauth2.googleapis.com/token");
            assert!(calls[0].1.contains("auth%2Fcalendar"), "{}", calls[0].1);
            assert!(calls[0].1.contains("grant_type=refresh_token"));
        }
        assert_eq!(vault.rotated_refresh_token(), Some("refresh-2"));
        vault.mark_rotation_persisted();
        assert_eq!(vault.rotated_refresh_token(), None);
        // Cached mint is free; near expiry it stops counting.
        assert_eq!(vault.mint(&endpoint, 1_000).unwrap(), "ya29.cal");
        assert_eq!(endpoint.calls.lock().unwrap().len(), 1);
        assert!(vault.cached_token(1_000 + 3600).is_none());
        assert!(!format!("{vault:?}").contains("ya29.cal"));
        assert!(!format!("{vault:?}").contains("refresh-2"));
        // Credential wrapping carries Bearer mode.
        let cred = vault
            .mint_credential(&endpoint, "ada@gmail.com", 1_000)
            .unwrap();
        assert_eq!(cred.mode, AuthMode::Bearer);
        assert_eq!(cred.secret(), "ya29.cal");
    }

    #[test]
    fn mint_error_honesty() {
        // invalid_scope: vault kept, re-sign-in guidance.
        let endpoint = CountingEndpoint {
            calls: Mutex::new(Vec::new()),
            response: r#"{"error":"invalid_scope","error_description":"mail only"}"#.into(),
        };
        let mut vault =
            CalendarOAuthVault::new(GOOGLE, "client-123".into(), "refresh-1".into()).unwrap();
        let err = vault.mint(&endpoint, 0).unwrap_err();
        assert!(err.contains("mail access only"), "{err}");
        // invalid_grant: vault cleared.
        let endpoint = CountingEndpoint {
            calls: Mutex::new(Vec::new()),
            response: r#"{"error":"invalid_grant","error_description":"revoked"}"#.into(),
        };
        let err = vault.mint(&endpoint, 0).unwrap_err();
        assert!(err.contains("sign in again"), "{err}");
        assert!(vault.cached_token(0).is_none());
        // Yahoo refuses before any network; empty config too.
        assert!(CalendarOAuthVault::new(YAHOO, "c".into(), "r".into()).is_err());
        assert!(CalendarOAuthVault::new(GOOGLE, "".into(), "r".into()).is_err());
        assert!(CalendarOAuthVault::new(GOOGLE, "c".into(), "".into()).is_err());
        assert!(refresh_body(&YAHOO, "c", "r").is_err());
    }

    #[test]
    fn provider_guess_and_shared_addressing() {
        assert_eq!(
            provider_for_account("ada@gmail.com", "https://dav.example.com/"),
            Some(GOOGLE)
        );
        assert_eq!(provider_for_account("ada@outlook.com", ""), Some(MICROSOFT));
        assert_eq!(provider_for_account("ada@yahoo.co.uk", ""), Some(YAHOO));
        assert_eq!(
            provider_for_account(
                "ada@example.com",
                "https://apidata.googleusercontent.com/caldav/v2/"
            ),
            Some(GOOGLE)
        );
        assert_eq!(
            provider_for_account("ada@example.com", "https://dav.example.com/"),
            None,
            "custom host: no guessing a token endpoint"
        );
        assert_eq!(provider_for_account("ada@yahoo.evil.com", ""), None);
        // Shared addressing matches Mail's keychain layout.
        assert_eq!(SHARED_KEYCHAIN_SERVICE, "crabby-mail");
        assert_eq!(
            shared_refresh_key("Ada@Gmail.com", "google"),
            "ada@gmail.com:oauth-refresh:google"
        );
        assert_eq!(
            client_id_env_names(&GOOGLE),
            [
                "CRABBY_OAUTH_CLIENT_ID_GOOGLE".to_string(),
                "CRABBY_MAIL_OAUTH_CLIENT_ID_GOOGLE".to_string()
            ]
        );
        // Microsoft mints but has no CalDAV endpoint; say so.
        assert!(MICROSOFT.caldav_url.is_none());
        assert!(!MICROSOFT.calendar_scopes.is_empty());
    }

    #[test]
    fn shared_keychain_round_trip_rotation_and_revocation() {
        use crate::keychain::MemorySecretStore;
        let store = MemorySecretStore::new();
        // Nothing filed yet: honestly None, env not consulted.
        assert!(CalendarOAuthVault::from_keychain_for(
            &store,
            "ada@gmail.com",
            "https://apidata.googleusercontent.com/caldav/v2/"
        )
        .unwrap()
        .is_none());
        store
            .set(
                SHARED_KEYCHAIN_SERVICE,
                &shared_refresh_key("ada@gmail.com", "google"),
                "refresh-1",
            )
            .unwrap();
        // Client id comes from env; without one, still None
        // (no embedded id is invented). Set it for this test
        // process only if absent.
        if client_id_from_env(&GOOGLE).is_none() {
            std::env::set_var("CRABBY_OAUTH_CLIENT_ID_GOOGLE", "client-123");
        }
        let mut vault = CalendarOAuthVault::from_shared_for(
            &store,
            "Ada@Gmail.com",
            "https://apidata.googleusercontent.com/caldav/v2/",
        )
        .unwrap()
        .expect("keychain entry resolves");
        assert_eq!(vault.source(), RefreshSource::SharedKeychain);
        // Mint rotates; persist writes back to the same entry.
        let endpoint = CountingEndpoint {
            calls: Mutex::new(Vec::new()),
            response:
                r#"{"access_token":"ya29.cal","expires_in":3600,"refresh_token":"refresh-2"}"#
                    .into(),
        };
        let (token, warning) = vault.mint_persisting(&endpoint, &store, 1_000).unwrap();
        assert_eq!(token, "ya29.cal");
        assert!(warning.is_none());
        assert_eq!(
            store
                .get(
                    SHARED_KEYCHAIN_SERVICE,
                    &shared_refresh_key("ada@gmail.com", "google")
                )
                .unwrap()
                .as_deref(),
            Some("refresh-2")
        );
        // Revocation deletes the shared entry.
        let endpoint = CountingEndpoint {
            calls: Mutex::new(Vec::new()),
            response: r#"{"error":"invalid_grant"}"#.into(),
        };
        assert!(vault.mint(&endpoint, 1_000 + 7200).is_err());
        assert!(vault.grant_revoked());
        assert!(vault.forget_in_keychain(&store).unwrap());
        assert!(store.is_empty());
    }

    #[test]
    fn token_response_hostile_fields_bounded() {
        // Same bounds as Mail's copy of this parser.
        let json = format!(
            "{{\"access_token\":\"{}\"}}",
            "a".repeat(MAX_TOKEN_BYTES + 1)
        );
        assert!(parse_token_response(&json, 0).is_err());
        let json = format!(
            "{{\"access_token\":\"tok\",\"scope\":\"{}\"}}",
            "s".repeat(MAX_SCOPE_BYTES + 1)
        );
        assert!(parse_token_response(&json, 0).unwrap().scope.is_empty());
        let json = format!(
            "{{\"error\":\"{}\",\"error_description\":\"{}\"}}",
            "e".repeat(5_000),
            "d".repeat(5_000)
        );
        let err = parse_token_response(&json, 0).unwrap_err();
        assert!(
            err.len() <= MAX_OAUTH_ERROR_BYTES + MAX_OAUTH_ERROR_DESCRIPTION_BYTES + 32,
            "{}",
            err.len()
        );
        let json = format!(
            "{{\"access_token\":\"tok\",\"pad\":\"{}\"}}",
            "p".repeat(MAX_TOKEN_RESPONSE_BYTES)
        );
        assert!(parse_token_response(&json, 0).is_err());
    }

    #[test]
    fn provider_surfaces_are_honest() {
        assert_eq!(
            GOOGLE.surface(),
            CalendarSurface::CalDav("https://apidata.googleusercontent.com/caldav/v2/")
        );
        assert_eq!(MICROSOFT.surface(), CalendarSurface::MicrosoftGraph);
        assert!(MICROSOFT.surface_label().contains("Graph"));
        assert_eq!(YAHOO.surface(), CalendarSurface::Unsupported);
        assert!(MICROSOFT
            .calendar_scopes
            .contains(&"https://graph.microsoft.com/Calendars.ReadWrite"));
    }

    #[test]
    fn https_and_http_parsing() {
        assert_eq!(
            parse_https_url("https://oauth2.googleapis.com/token").unwrap(),
            ("oauth2.googleapis.com".into(), 443, "/token".into())
        );
        assert!(parse_https_url("http://oauth2.googleapis.com/token").is_err());
        assert!(parse_https_url("https://user@evil.example/token").is_err());
        let req = build_form_post("example.com", "/token", "a=b");
        assert!(req.starts_with("POST /token HTTP/1.1\r\nHost: example.com\r\n"));
        assert_eq!(
            parse_http_response(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
            )
            .unwrap(),
            "hello world"
        );
        assert!(parse_http_response(b"garbage").is_err());
        let minted =
            parse_token_response(r#"{"access_token":"tok","expires_in":3599}"#, 1_000).unwrap();
        assert_eq!(minted.expires_at_unix, 4_599);
        assert!(!minted.needs_refresh(1_000));
        assert!(minted.needs_refresh(4_500));
        assert!(!format!("{minted:?}").contains("tok\""));
    }
}
