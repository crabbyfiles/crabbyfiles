//! OAuth2 design + pure building blocks for mail providers that
//! no longer accept passwords (Google, Microsoft, Yahoo).
//!
//! What is implemented and tested here:
//! - provider presets (authorization/token endpoints, IMAP/SMTP
//!   scopes, Calendar/CalDAV scopes, server hosts) and scope
//!   sets ([`ScopeSet`]: mail, calendar, or both — Leap-20
//!   shared-vault minting for Crabby Calendar),
//! - PKCE (RFC 7636, S256) verifier/challenge generation from OS
//!   randomness (`foundation::tls::fill_random`),
//! - authorization URL construction (loopback redirect,
//!   `access_type=offline` + `prompt=consent` where needed so a
//!   refresh token is actually issued),
//! - redirect-callback parsing with `state` validation,
//! - token-exchange / refresh request bodies and token-response
//!   parsing (flat JSON, own parser),
//! - [`TokenSet`] expiry/refresh decisions with redacted Debug,
//! - the SASL XOAUTH2 initial response used by
//!   `protocol::ImapClient::authenticate_xoauth2` and
//!   `protocol::SmtpClient::authenticate_xoauth2`.
//!
//! Also implemented: the one-shot loopback redirect listener
//! ([`LoopbackListener`]), the HTTPS token exchange / refresh /
//! revocation over the foundation TLS client
//! ([`HttpsTokenEndpoint`], injectable for mock tests), and the
//! [`OAuthFlow`] that ties PKCE + listener + exchange together.
//! Refresh tokens persist only in the OS keychain
//! (`crate::keychain`); access tokens stay in memory.
//!
//! What is still missing is a registered OAuth client id:
//! Crabby must register an installed-app client with each
//! provider (no client secret is shipped or embedded). Until
//! then, sign-in completes only when a client id is supplied
//! via `CRABBY_MAIL_OAUTH_CLIENT_ID_<PROVIDER>`, and the account
//! dialog offers the button only in that case — never a button
//! that cannot complete. See docs/CRABBY_MAIL_OAUTH.md.

use std::fmt;

use crate::base64_encode;

/// A mail provider with OAuth2 + IMAP/SMTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OAuthProvider {
    pub id: &'static str,
    pub name: &'static str,
    pub authorization_endpoint: &'static str,
    pub token_endpoint: &'static str,
    /// Scopes for IMAP + SMTP submission.
    pub scopes: &'static [&'static str],
    /// Scopes for Calendar/CalDAV access, when the provider
    /// exposes CalDAV over OAuth2 at all. Empty means
    /// honestly unsupported (never invent a scope string):
    /// Yahoo's CalDAV scope is not documented well enough to
    /// ship, so Yahoo calendar minting refuses.
    pub calendar_scopes: &'static [&'static str],
    /// CalDAV base URL for OAuth2 Bearer access, when the
    /// provider has one. Microsoft 365 has no CalDAV endpoint
    /// (Graph/EWS only), so this is `None` there even though
    /// calendar scopes exist for a future Graph client.
    pub caldav_url: Option<&'static str>,
    pub imap_host: &'static str,
    pub smtp_host: &'static str,
    /// Extra authorization parameters (e.g. Google needs
    /// access_type=offline to issue a refresh token).
    pub extra_auth_params: &'static [(&'static str, &'static str)],
    /// Token revocation endpoint, when the provider exposes one.
    pub revocation_endpoint: Option<&'static str>,
}

pub const GOOGLE: OAuthProvider = OAuthProvider {
    id: "google",
    name: "Google (Gmail)",
    authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
    token_endpoint: "https://oauth2.googleapis.com/token",
    scopes: &["https://mail.google.com/"],
    // Google CalDAV requires the full calendar scope.
    calendar_scopes: &["https://www.googleapis.com/auth/calendar"],
    caldav_url: Some("https://apidata.googleusercontent.com/caldav/v2/"),
    imap_host: "imap.gmail.com",
    smtp_host: "smtp.gmail.com",
    extra_auth_params: &[("access_type", "offline"), ("prompt", "consent")],
    revocation_endpoint: Some("https://oauth2.googleapis.com/revoke"),
};

pub const MICROSOFT: OAuthProvider = OAuthProvider {
    id: "microsoft",
    name: "Microsoft (Outlook / Microsoft 365)",
    authorization_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    token_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
    scopes: &[
        "https://outlook.office.com/IMAP.AccessAsUser.All",
        "https://outlook.office.com/SMTP.Send",
        "offline_access",
    ],
    calendar_scopes: &[
        "https://graph.microsoft.com/Calendars.ReadWrite",
        "offline_access",
    ],
    caldav_url: None,
    imap_host: "outlook.office365.com",
    smtp_host: "smtp.office365.com",
    extra_auth_params: &[],
    revocation_endpoint: None,
};

pub const YAHOO: OAuthProvider = OAuthProvider {
    id: "yahoo",
    name: "Yahoo Mail",
    authorization_endpoint: "https://api.login.yahoo.com/oauth2/request_auth",
    token_endpoint: "https://api.login.yahoo.com/oauth2/get_token",
    scopes: &["mail-w"],
    calendar_scopes: &[],
    caldav_url: Some("https://caldav.calendar.yahoo.com/"),
    imap_host: "imap.mail.yahoo.com",
    smtp_host: "smtp.mail.yahoo.com",
    extra_auth_params: &[],
    revocation_endpoint: None,
};

pub const PROVIDERS: [OAuthProvider; 3] = [GOOGLE, MICROSOFT, YAHOO];

pub fn provider_by_id(id: &str) -> Option<OAuthProvider> {
    PROVIDERS.iter().find(|p| p.id == id).copied()
}

/// Which Crabby surface an access token is minted for. One
/// provider grant can cover both when the authorization
/// request asked for [`ScopeSet::MailAndCalendar`]; a
/// mail-only grant cannot be widened by refresh (providers
/// refuse with `invalid_scope`), which the vault surfaces
/// as "sign in again granting calendar access" instead of
/// retrying or silently using the mail token for CalDAV.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScopeSet {
    #[default]
    Mail,
    Calendar,
    MailAndCalendar,
}

impl ScopeSet {
    pub fn label(self) -> &'static str {
        match self {
            ScopeSet::Mail => "mail",
            ScopeSet::Calendar => "calendar",
            ScopeSet::MailAndCalendar => "mail + calendar",
        }
    }
    pub fn includes_calendar(self) -> bool {
        matches!(self, ScopeSet::Calendar | ScopeSet::MailAndCalendar)
    }
}

impl OAuthProvider {
    /// Scope strings for one surface, de-duplicated, in a
    /// stable order. `Err` when the provider cannot grant
    /// that surface (empty calendar scopes), so callers
    /// refuse honestly instead of minting a mail token and
    /// hoping CalDAV accepts it.
    pub fn scopes_for(&self, set: ScopeSet) -> Result<Vec<&'static str>, String> {
        let mut out: Vec<&'static str> = Vec::new();
        let mut push_all = |scopes: &'static [&'static str]| {
            for scope in scopes {
                if !out.contains(scope) {
                    out.push(scope);
                }
            }
        };
        match set {
            ScopeSet::Mail => push_all(self.scopes),
            ScopeSet::Calendar => {
                if self.calendar_scopes.is_empty() {
                    return Err(format!(
                        "{} does not expose a documented Calendar/CalDAV OAuth scope; \
                         calendar token minting is unsupported for this provider",
                        self.name
                    ));
                }
                push_all(self.calendar_scopes);
            }
            ScopeSet::MailAndCalendar => {
                if self.calendar_scopes.is_empty() {
                    return Err(format!(
                        "{} does not expose a documented Calendar/CalDAV OAuth scope; \
                         a combined mail + calendar grant is unsupported for this provider",
                        self.name
                    ));
                }
                push_all(self.scopes);
                push_all(self.calendar_scopes);
            }
        }
        Ok(out)
    }

    /// True when a granted-scope string (as returned in the
    /// token response) covers this surface. Empty granted
    /// scope means the provider did not say (Google omits it
    /// on refresh): unknown, reported as `None` by callers
    /// that need certainty — here it counts as not proven.
    pub fn granted_covers(&self, granted_scope: &str, set: ScopeSet) -> bool {
        let Ok(wanted) = self.scopes_for(set) else {
            return false;
        };
        let granted: Vec<&str> = granted_scope.split_whitespace().collect();
        !granted.is_empty()
            && wanted
                .iter()
                .filter(|scope| **scope != "offline_access")
                .all(|scope| granted.contains(scope))
    }
}

/// What one sign-in button press will actually grant and
/// where the calendar half is spent (Leap-21 combined-scope
/// button). The dialog renders `button_label`/`notice` from
/// this so the UI can never promise CalDAV for Microsoft or
/// a calendar grant for Yahoo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInPlan {
    pub scope_set: ScopeSet,
    pub scopes: Vec<&'static str>,
    pub button_label: String,
    /// Honest one-liner shown under the buttons / in status.
    pub notice: String,
    /// True when this grant lets Crabby Calendar mint tokens
    /// from the shared keychain entry without re-sign-in.
    pub serves_calendar: bool,
}

pub fn sign_in_plan(provider: &OAuthProvider, scope_set: ScopeSet) -> Result<SignInPlan, String> {
    let scopes = provider.scopes_for(scope_set)?;
    let (button_label, notice, serves_calendar) = match (provider.id, scope_set) {
        (_, ScopeSet::Mail) => (
            format!("Sign in: {} mail only", short_provider_name(provider)),
            "Mail-only grant: Crabby Calendar cannot mint calendar tokens from it;              choose mail + calendar to share one sign-in."
                .to_string(),
            false,
        ),
        ("microsoft", _) => (
            "Sign in: mail + calendar (Graph)".to_string(),
            "Microsoft calendar access is via Microsoft Graph (no CalDAV endpoint exists for Microsoft 365); one grant serves Mail and Calendar."
                .to_string(),
            true,
        ),
        ("google", _) => (
            "Sign in: mail + calendar".to_string(),
            "One Google grant serves Mail (IMAP/SMTP) and Calendar (CalDAV) via the              shared OS-keychain sign-in."
                .to_string(),
            true,
        ),
        _ => (
            format!("Sign in: {} mail + calendar", short_provider_name(provider)),
            "One grant serves Mail and Calendar via the shared OS-keychain sign-in."
                .to_string(),
            true,
        ),
    };
    Ok(SignInPlan {
        scope_set,
        scopes,
        button_label,
        notice,
        serves_calendar,
    })
}

fn short_provider_name(provider: &OAuthProvider) -> &'static str {
    match provider.id {
        "google" => "Google",
        "microsoft" => "Microsoft",
        "yahoo" => "Yahoo",
        _ => provider.name,
    }
}

/// Guess a provider from an email domain (gmail.com,
/// outlook.com/hotmail.com/live.com, yahoo.*). Custom domains
/// return None: the user picks explicitly.
pub fn provider_for_email(email: &str) -> Option<OAuthProvider> {
    let domain = email.rsplit('@').next()?.to_ascii_lowercase();
    match domain.as_str() {
        "gmail.com" | "googlemail.com" => Some(GOOGLE),
        "outlook.com" | "hotmail.com" | "live.com" | "msn.com" => Some(MICROSOFT),
        // yahoo.<tld> / yahoo.co.<tld> only: yahoo.evil.com and
        // yahoo.com.evil.com are not Yahoo.
        d if d == "ymail.com" || is_yahoo_domain(d) => Some(YAHOO),
        _ => None,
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

fn base64url(data: &[u8]) -> String {
    base64_encode(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

fn url_encode(s: &str) -> String {
    foundation::text::url_encode(s)
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => out.push(v),
                    Err(_) => out.push(bytes[i]),
                }
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// PKCE verifier + S256 challenge. The verifier is a secret
/// until the token exchange; Debug is redacted.
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

impl fmt::Debug for Pkce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pkce { verifier: <redacted>, challenge: <redacted> }")
    }
}

impl Pkce {
    /// From caller-supplied entropy (32+ bytes recommended).
    pub fn from_entropy(entropy: &[u8]) -> Pkce {
        let verifier = base64url(entropy);
        let challenge = base64url(&foundation::crypto::sha256(verifier.as_bytes()));
        Pkce {
            verifier,
            challenge,
        }
    }

    /// From OS randomness.
    pub fn generate() -> Result<Pkce, String> {
        let mut entropy = [0u8; 32];
        foundation::tls::fill_random(&mut entropy)
            .map_err(|e| format!("OS randomness unavailable: {e}"))?;
        Ok(Pkce::from_entropy(&entropy))
    }
}

/// Random `state` value for CSRF protection on the redirect.
pub fn generate_state() -> Result<String, String> {
    let mut entropy = [0u8; 16];
    foundation::tls::fill_random(&mut entropy)
        .map_err(|e| format!("OS randomness unavailable: {e}"))?;
    Ok(base64url(&entropy))
}

/// Loopback redirect URI (RFC 8252 installed-app flow). The GUI
/// will listen on 127.0.0.1:<port> for exactly one callback.
pub fn loopback_redirect_uri(port: u16) -> String {
    format!("http://127.0.0.1:{port}/oauth/callback")
}

/// Build the authorization URL to open in the system browser
/// (mail scopes; see [`authorization_url_for_scopes`]).
pub fn authorization_url(
    provider: &OAuthProvider,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    pkce: &Pkce,
    login_hint: Option<&str>,
) -> String {
    authorization_url_for_scopes(
        provider,
        ScopeSet::Mail,
        client_id,
        redirect_uri,
        state,
        pkce,
        login_hint,
    )
    .expect("mail scopes always exist")
}

/// Authorization URL for one scope set. A combined
/// mail + calendar grant is what lets the shared vault mint
/// CalDAV Bearer tokens later without a second sign-in.
pub fn authorization_url_for_scopes(
    provider: &OAuthProvider,
    set: ScopeSet,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    pkce: &Pkce,
    login_hint: Option<&str>,
) -> Result<String, String> {
    let scopes = provider.scopes_for(set)?;
    let mut params: Vec<(String, String)> = vec![
        ("client_id".into(), client_id.into()),
        ("redirect_uri".into(), redirect_uri.into()),
        ("response_type".into(), "code".into()),
        ("scope".into(), scopes.join(" ")),
        ("state".into(), state.into()),
        ("code_challenge".into(), pkce.challenge.clone()),
        ("code_challenge_method".into(), "S256".into()),
    ];
    for (k, v) in provider.extra_auth_params {
        params.push((k.to_string(), v.to_string()));
    }
    if let Some(hint) = login_hint {
        if !hint.is_empty() {
            params.push(("login_hint".into(), hint.into()));
        }
    }
    let query = params
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    Ok(format!("{}?{}", provider.authorization_endpoint, query))
}

/// Parsed loopback redirect callback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Callback {
    Code(String),
    Error { error: String, description: String },
}

/// Parse `GET /oauth/callback?code=..&state=..` (full URL or
/// just the query string), validating `state` exactly.
pub fn parse_callback(input: &str, expected_state: &str) -> Result<Callback, String> {
    let query = input.split('?').nth(1).unwrap_or(input);
    let query = query.split('#').next().unwrap_or(query);
    let mut code = None;
    let mut state = None;
    let mut error = None;
    let mut description = String::new();
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        match k {
            "code" => code = Some(url_decode(v)),
            "state" => state = Some(url_decode(v)),
            "error" => error = Some(url_decode(v)),
            "error_description" => description = url_decode(v),
            _ => {}
        }
    }
    if state.as_deref() != Some(expected_state) {
        return Err("OAuth state mismatch; refusing the callback".into());
    }
    if let Some(error) = error {
        return Ok(Callback::Error { error, description });
    }
    match code {
        Some(code) if !code.is_empty() => Ok(Callback::Code(code)),
        _ => Err("OAuth callback carried no code".into()),
    }
}

/// Form body for the authorization-code exchange. Installed-app
/// clients have no secret (PKCE proves possession instead);
/// `client_secret` is only for providers that issue one to
/// desktop clients and must never be embedded in source.
pub fn token_exchange_body(client_id: &str, code: &str, redirect_uri: &str, pkce: &Pkce) -> String {
    [
        ("client_id", client_id),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("grant_type", "authorization_code"),
        ("code_verifier", &pkce.verifier),
    ]
    .iter()
    .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
    .collect::<Vec<_>>()
    .join("&")
}

/// Form body for a refresh-token grant (mail scopes).
pub fn refresh_body(provider: &OAuthProvider, client_id: &str, refresh_token: &str) -> String {
    refresh_body_for_scopes(provider, ScopeSet::Mail, client_id, refresh_token)
        .expect("mail scopes always exist")
}

/// Refresh body minting an access token for one surface.
/// The `scope` parameter narrows the original grant; it can
/// never widen it, so a mail-only grant refreshed for
/// calendar scopes is refused by the provider
/// (`invalid_scope`) — see [`is_invalid_scope`].
pub fn refresh_body_for_scopes(
    provider: &OAuthProvider,
    set: ScopeSet,
    client_id: &str,
    refresh_token: &str,
) -> Result<String, String> {
    let scopes = provider.scopes_for(set)?.join(" ");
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

/// Access + refresh tokens with expiry. Debug is redacted;
/// tokens must never reach the mailbox JSON store or logs.
/// Refresh tokens belong in the OS keychain (`crate::keychain`).
pub struct TokenSet {
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// Unix seconds when the access token expires.
    pub expires_at_unix: i64,
    pub scope: String,
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TokenSet {{ access_token: <redacted>, refresh_token: {}, expires_at_unix: {} }}",
            if self.refresh_token.is_some() {
                "<redacted>"
            } else {
                "none"
            },
            self.expires_at_unix
        )
    }
}

impl TokenSet {
    /// Refresh a little early so a sync never starts with a
    /// token that dies mid-connect.
    pub fn needs_refresh(&self, now_unix: i64) -> bool {
        now_unix.saturating_add(120) >= self.expires_at_unix
    }
    pub fn can_refresh(&self) -> bool {
        self.refresh_token
            .as_deref()
            .map(|t| !t.is_empty())
            .unwrap_or(false)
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

/// Parse a token-endpoint JSON response (flat object). Keeps a
/// previous refresh token when the response omits one (Google
/// does this on refresh).
pub fn parse_token_response(
    json: &str,
    now_unix: i64,
    previous_refresh: Option<String>,
) -> Result<TokenSet, String> {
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
    let expires_in = json_number(json, "expires_in").unwrap_or(3600);
    Ok(TokenSet {
        access_token,
        refresh_token: json_string(json, "refresh_token", MAX_TOKEN_BYTES, false)
            .filter(|t| !t.is_empty())
            .or(previous_refresh),
        // Hostile token endpoint: expires_in near i64::MAX
        // must not overflow the expiry instant.
        expires_at_unix: now_unix.saturating_add(expires_in),
        scope: json_string(json, "scope", MAX_SCOPE_BYTES, false).unwrap_or_default(),
    })
}

/// Minimal flat-JSON string field reader (handles \" and \\
/// escapes; nested objects are not expected in token responses).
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
    // Bounded: an i64 needs at most 20 chars; collecting a
    // hostile megabyte digit run just to fail parsing is
    // wasted allocation. A longer run is not a valid i64.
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

/// SASL XOAUTH2 initial response (base64), shared by IMAP
/// AUTHENTICATE and SMTP AUTH.
pub fn xoauth2_initial_response(username: &str, access_token: &str) -> String {
    base64_encode(format!("user={username}\x01auth=Bearer {access_token}\x01\x01").as_bytes())
}

// ---------------------------------------------------------------- client id config

/// Environment variable carrying a registered OAuth client id
/// for a provider, e.g. `CRABBY_MAIL_OAUTH_CLIENT_ID_GOOGLE`.
/// Crabby ships no embedded client id (see
/// docs/CRABBY_MAIL_OAUTH.md); until the project registers its
/// own, a user who registers an installed-app client can supply
/// it here and provider sign-in works end to end. Client ids
/// are public identifiers, not secrets.
pub fn client_id_env_name(provider: &OAuthProvider) -> String {
    format!(
        "CRABBY_MAIL_OAUTH_CLIENT_ID_{}",
        provider.id.to_ascii_uppercase()
    )
}

pub fn client_id_from_env(provider: &OAuthProvider) -> Option<String> {
    // Shared name first (one registered client for the whole
    // suite), then the historical mail-specific name.
    for name in [
        format!(
            "CRABBY_OAUTH_CLIENT_ID_{}",
            provider.id.to_ascii_uppercase()
        ),
        client_id_env_name(provider),
    ] {
        if let Ok(value) = std::env::var(&name) {
            let value = value.trim().to_string();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

/// True when provider sign-in can actually complete for this
/// provider (a client id is configured). The UI must not offer
/// a sign-in button when this is false.
pub fn sign_in_available(provider: &OAuthProvider) -> bool {
    client_id_from_env(provider).is_some()
}

// ---------------------------------------------------------------- loopback listener

/// One-shot loopback redirect listener (RFC 8252 §7.3). Binds
/// `127.0.0.1` on an ephemeral port, serves exactly one OAuth
/// callback (plus harmless 404s for favicon probes), validates
/// `state`, answers with a plain close-this-tab page, and shuts
/// down. Nothing is served to non-loopback peers because the
/// socket never binds another interface.
pub struct LoopbackListener {
    listener: std::net::TcpListener,
    pub port: u16,
}

impl LoopbackListener {
    pub fn bind() -> Result<LoopbackListener, String> {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
            .map_err(|e| format!("binding the OAuth loopback listener: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("reading the OAuth loopback port: {e}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("configuring the OAuth loopback listener: {e}"))?;
        Ok(LoopbackListener { listener, port })
    }

    pub fn redirect_uri(&self) -> String {
        loopback_redirect_uri(self.port)
    }

    /// Wait for the provider redirect. `timeout` bounds the
    /// whole wait; setting `cancel` aborts promptly. A callback
    /// with the wrong `state` is refused and ends the flow (a
    /// mismatched state is never retried silently).
    pub fn wait_for_callback(
        &self,
        expected_state: &str,
        timeout: std::time::Duration,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Callback, String> {
        use std::io::{Read, Write};
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err("OAuth sign-in cancelled".into());
            }
            if std::time::Instant::now() >= deadline {
                return Err("OAuth sign-in timed out waiting for the browser redirect".into());
            }
            let (mut stream, _peer) = match self.listener.accept() {
                Ok(pair) => pair,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                    continue;
                }
                Err(e) => return Err(format!("OAuth loopback accept failed: {e}")),
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            // Read only the request head, capped: the callback is
            // a single GET line plus headers we ignore.
            let mut buf = Vec::new();
            let mut chunk = [0u8; 2048];
            while buf.len() < 16 * 1024 && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
            }
            let head = String::from_utf8_lossy(&buf);
            let target = head
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            if !target.starts_with("/oauth/callback") {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                continue;
            }
            let result = parse_callback(&target, expected_state);
            let (status, page) = match &result {
                Ok(Callback::Code(_)) => (
                    "200 OK",
                    "<!doctype html><title>Crabby Mail</title>\
                     <p>Signed in. You can close this tab and return to Crabby Mail.</p>",
                ),
                _ => (
                    "400 Bad Request",
                    "<!doctype html><title>Crabby Mail</title>\
                     <p>Sign-in did not complete. You can close this tab and \
                     return to Crabby Mail.</p>",
                ),
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{page}",
                page.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            return result;
        }
    }
}

// ---------------------------------------------------------------- token endpoint

/// Transport for token-endpoint POSTs, injectable so tests use
/// a mock and production uses HTTPS over the foundation TLS
/// client. Implementations return the response body; HTTP
/// error bodies are returned too (they carry the OAuth error
/// JSON `parse_token_response` understands).
pub trait TokenEndpoint {
    fn post_form(&self, url: &str, body: &str) -> Result<String, String>;
}

/// Production token endpoint: HTTPS only, TLS 1.3 via
/// `foundation::tls_client`, system trust roots, capped
/// response, `Connection: close`.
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
        let request = build_form_post(&host, &path, body);
        stream
            .write_all(request.as_bytes())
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
/// refused: token requests carry codes and refresh tokens.
pub fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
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
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '@')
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
/// `Content-Length` and `Transfer-Encoding: chunked`. The
/// status line is not treated as an error here: OAuth error
/// JSON rides in 400 bodies and is parsed by the caller.
pub fn parse_http_response(raw: &[u8]) -> Result<String, String> {
    // Bytes, not lossy &str: chunk sizes are wire counts and
    // a boundary inside a multibyte character must not
    // panic on a str slice.
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("token endpoint returned a malformed HTTP response".into());
    };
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
        rest = rest[size..].strip_prefix(b"\r\n").unwrap_or(&rest[size..]);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Exchange an authorization code for tokens.
pub fn exchange_code(
    endpoint: &dyn TokenEndpoint,
    provider: &OAuthProvider,
    client_id: &str,
    code: &str,
    redirect_uri: &str,
    pkce: &Pkce,
    now_unix: i64,
) -> Result<TokenSet, String> {
    let body = token_exchange_body(client_id, code, redirect_uri, pkce);
    let json = endpoint.post_form(provider.token_endpoint, &body)?;
    parse_token_response(&json, now_unix, None)
}

/// Refresh an access token. `invalid_grant` in the error means
/// the refresh token is dead (revoked/expired): the caller
/// marks the account sign-in-expired instead of retrying.
pub fn refresh_tokens(
    endpoint: &dyn TokenEndpoint,
    provider: &OAuthProvider,
    client_id: &str,
    tokens: &TokenSet,
    now_unix: i64,
) -> Result<TokenSet, String> {
    refresh_tokens_for_scopes(
        endpoint,
        provider,
        ScopeSet::Mail,
        client_id,
        tokens,
        now_unix,
    )
}

/// Mint a fresh access token for one surface from the held
/// refresh token (the shared-vault Calendar path). The
/// returned set carries the possibly-rotated refresh token;
/// callers must persist it back to the keychain or the next
/// mint may fail on providers that rotate.
pub fn refresh_tokens_for_scopes(
    endpoint: &dyn TokenEndpoint,
    provider: &OAuthProvider,
    set: ScopeSet,
    client_id: &str,
    tokens: &TokenSet,
    now_unix: i64,
) -> Result<TokenSet, String> {
    let refresh = tokens
        .refresh_token
        .as_deref()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| "no refresh token held; sign in again".to_string())?;
    let body = refresh_body_for_scopes(provider, set, client_id, refresh)?;
    let json = endpoint.post_form(provider.token_endpoint, &body)?;
    parse_token_response(&json, now_unix, tokens.refresh_token.clone())
}

pub fn is_invalid_grant(error: &str) -> bool {
    error.contains("invalid_grant")
}

/// The grant does not cover the requested scopes (e.g. a
/// mail-only sign-in refreshed for calendar scopes). The
/// refresh token itself is still valid for what was
/// granted; the fix is a fresh sign-in granting the wider
/// scope set, not clearing the credential.
pub fn is_invalid_scope(error: &str) -> bool {
    error.contains("invalid_scope")
}

/// Revoke a refresh token at the provider, when the provider
/// exposes a revocation endpoint. Providers without one return
/// an honest error; deleting the keychain entry still happens
/// caller-side.
pub fn revoke_token(
    endpoint: &dyn TokenEndpoint,
    provider: &OAuthProvider,
    token: &str,
) -> Result<(), String> {
    let Some(url) = provider.revocation_endpoint else {
        return Err(format!(
            "{} does not expose a token revocation endpoint; \
             remove Crabby Mail from the account's connected apps to revoke",
            provider.name
        ));
    };
    let body = format!("token={}", url_encode(token));
    endpoint.post_form(url, &body)?;
    Ok(())
}

// ---------------------------------------------------------------- full flow

/// One provider sign-in attempt: PKCE + state + loopback
/// listener bound before the browser opens, so the redirect
/// URI in the authorization URL is the one actually listening.
pub struct OAuthFlow {
    pub provider: OAuthProvider,
    pub scope_set: ScopeSet,
    client_id: String,
    pkce: Pkce,
    state: String,
    listener: LoopbackListener,
}

impl OAuthFlow {
    pub fn begin(provider: OAuthProvider, client_id: String) -> Result<OAuthFlow, String> {
        OAuthFlow::begin_with_scopes(provider, ScopeSet::Mail, client_id)
    }

    /// Begin a sign-in granting one scope set. The combined
    /// mail + calendar set is what enables shared-vault
    /// CalDAV token minting afterwards.
    pub fn begin_with_scopes(
        provider: OAuthProvider,
        scope_set: ScopeSet,
        client_id: String,
    ) -> Result<OAuthFlow, String> {
        // Refuse unsupported surfaces before opening a
        // browser the user cannot complete.
        provider.scopes_for(scope_set)?;
        if client_id.trim().is_empty() {
            return Err(
                "no OAuth client id configured for this provider; provider sign-in \
                 cannot complete yet"
                    .into(),
            );
        }
        Ok(OAuthFlow {
            provider,
            scope_set,
            client_id,
            pkce: Pkce::generate()?,
            state: generate_state()?,
            listener: LoopbackListener::bind()?,
        })
    }

    pub fn authorization_url(&self, login_hint: Option<&str>) -> String {
        authorization_url_for_scopes(
            &self.provider,
            self.scope_set,
            &self.client_id,
            &self.listener.redirect_uri(),
            &self.state,
            &self.pkce,
            login_hint,
        )
        .expect("scope set validated at begin")
    }

    /// Block until the browser redirect lands (or timeout /
    /// cancel), then exchange the code. The caller opens
    /// `authorization_url()` in the system browser first.
    pub fn complete(
        self,
        endpoint: &dyn TokenEndpoint,
        timeout: std::time::Duration,
        cancel: &std::sync::atomic::AtomicBool,
        now_unix: i64,
    ) -> Result<TokenSet, String> {
        let callback = self
            .listener
            .wait_for_callback(&self.state, timeout, cancel)?;
        match callback {
            Callback::Code(code) => exchange_code(
                endpoint,
                &self.provider,
                &self.client_id,
                &code,
                &self.listener.redirect_uri(),
                &self.pkce,
                now_unix,
            ),
            Callback::Error { error, description } => Err(format!(
                "provider sign-in was refused: {error} {description}"
            )
            .trim()
            .to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_rfc7636_test_vector() {
        // RFC 7636 appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = base64url(&foundation::crypto::sha256(verifier.as_bytes()));
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let pkce = Pkce::from_entropy(&[7u8; 32]);
        assert_eq!(pkce.verifier.len(), 43);
        assert!(!format!("{pkce:?}").contains(&pkce.verifier));
    }

    #[test]
    fn authorization_url_and_callback() {
        let pkce = Pkce::from_entropy(&[1u8; 32]);
        let url = authorization_url(
            &GOOGLE,
            "client-123",
            &loopback_redirect_uri(8765),
            "state-xyz",
            &pkce,
            Some("demo@gmail.com"),
        );
        assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("access_type=offline"));
        assert!(url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Foauth%2Fcallback"));
        assert_eq!(
            parse_callback(
                "http://127.0.0.1:8765/oauth/callback?code=abc%2F123&state=state-xyz",
                "state-xyz"
            ),
            Ok(Callback::Code("abc/123".into()))
        );
        assert!(parse_callback("?code=abc&state=wrong", "state-xyz").is_err());
        assert_eq!(
            parse_callback("?error=access_denied&state=state-xyz", "state-xyz"),
            Ok(Callback::Error {
                error: "access_denied".into(),
                description: String::new()
            })
        );
    }

    #[test]
    fn token_bodies_and_response() {
        let pkce = Pkce::from_entropy(&[2u8; 32]);
        let body = token_exchange_body("client-123", "code-1", &loopback_redirect_uri(8765), &pkce);
        assert!(body.contains("grant_type=authorization_code"));
        assert!(body.contains(&format!("code_verifier={}", pkce.verifier)));
        let refresh = refresh_body(&MICROSOFT, "client-123", "refresh-1");
        assert!(refresh.contains("grant_type=refresh_token"));
        assert!(refresh.contains("offline_access"));

        let tokens = parse_token_response(
            r#"{"access_token":"ya29.fake","expires_in":3599,"refresh_token":"1//fake","scope":"https://mail.google.com/","token_type":"Bearer"}"#,
            1_000,
            None,
        )
        .unwrap();
        assert_eq!(tokens.expires_at_unix, 4_599);
        assert!(!tokens.needs_refresh(1_000));
        assert!(tokens.needs_refresh(4_500));
        // Saturated expiry / extreme now must not overflow.
        let saturated = TokenSet {
            expires_at_unix: i64::MAX,
            ..parse_token_response(r#"{"access_token":"x","expires_in":3600}"#, 0, None).unwrap()
        };
        assert!(saturated.needs_refresh(i64::MAX));
        assert!(!saturated.needs_refresh(0));
        assert!(tokens.can_refresh());
        assert!(!format!("{tokens:?}").contains("ya29.fake"));
        // Refresh response without a new refresh token keeps the old.
        let refreshed = parse_token_response(
            r#"{"access_token":"ya29.new","expires_in":3600}"#,
            5_000,
            tokens.refresh_token.clone(),
        )
        .unwrap();
        assert_eq!(refreshed.refresh_token.as_deref(), Some("1//fake"));
        assert!(parse_token_response(
            r#"{"error":"invalid_grant","error_description":"expired"}"#,
            0,
            None
        )
        .is_err());
    }

    #[test]
    fn provider_guess_and_xoauth2() {
        assert_eq!(provider_for_email("a@gmail.com"), Some(GOOGLE));
        assert_eq!(provider_for_email("a@outlook.com"), Some(MICROSOFT));
        assert_eq!(provider_for_email("a@yahoo.co.uk"), Some(YAHOO));
        assert_eq!(provider_for_email("a@example.com"), None);
        assert_eq!(provider_for_email("a@yahoo.evil.com"), None);
        assert_eq!(provider_for_email("a@yahoo.com.evil.com"), None);
        assert_eq!(provider_for_email("a@notyahoo.com"), None);
        let initial = xoauth2_initial_response("demo@gmail.com", "token-1");
        let decoded = crate::base64_decode(&initial).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&decoded),
            "user=demo@gmail.com\x01auth=Bearer token-1\x01\x01"
        );
    }
    #[test]
    fn loopback_listener_serves_one_callback() {
        use std::io::{Read, Write};
        let listener = LoopbackListener::bind().unwrap();
        assert!(listener.redirect_uri().starts_with("http://127.0.0.1:"));
        let port = listener.port;
        let client = std::thread::spawn(move || {
            // Favicon probe first: 404, listener keeps waiting.
            let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            assert!(resp.contains("404"), "{resp}");
            let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.write_all(
                b"GET /oauth/callback?code=code-9&state=state-1 HTTP/1.1\r\n\
                  Host: 127.0.0.1\r\n\r\n",
            )
            .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            assert!(resp.contains("200 OK"), "{resp}");
            assert!(resp.contains("close this tab"), "{resp}");
        });
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let callback = listener
            .wait_for_callback("state-1", std::time::Duration::from_secs(10), &cancel)
            .unwrap();
        assert_eq!(callback, Callback::Code("code-9".into()));
        client.join().unwrap();
    }

    #[test]
    fn loopback_listener_refuses_wrong_state_and_times_out() {
        use std::io::Write;
        let listener = LoopbackListener::bind().unwrap();
        let port = listener.port;
        let client = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            let _ =
                s.write_all(b"GET /oauth/callback?code=x&state=forged HTTP/1.1\r\nHost: x\r\n\r\n");
        });
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let err = listener
            .wait_for_callback("real-state", std::time::Duration::from_secs(10), &cancel)
            .unwrap_err();
        assert!(err.contains("state mismatch"), "{err}");
        client.join().unwrap();

        let listener = LoopbackListener::bind().unwrap();
        let err = listener
            .wait_for_callback("s", std::time::Duration::from_millis(150), &cancel)
            .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let err = listener
            .wait_for_callback("s", std::time::Duration::from_secs(5), &cancel)
            .unwrap_err();
        assert!(err.contains("cancelled"), "{err}");
    }

    struct MockEndpoint {
        seen: std::sync::Mutex<Vec<(String, String)>>,
        response: String,
    }
    impl TokenEndpoint for MockEndpoint {
        fn post_form(&self, url: &str, body: &str) -> Result<String, String> {
            self.seen
                .lock()
                .unwrap()
                .push((url.to_string(), body.to_string()));
            Ok(self.response.clone())
        }
    }

    #[test]
    fn token_exchange_refresh_and_revoke_via_mock_endpoint() {
        let pkce = Pkce::from_entropy(&[3u8; 32]);
        let endpoint = MockEndpoint {
            seen: std::sync::Mutex::new(Vec::new()),
            response: r#"{"access_token":"ya29.fake","expires_in":3600,"refresh_token":"1//fake"}"#
                .into(),
        };
        let tokens = exchange_code(
            &endpoint,
            &GOOGLE,
            "client-123",
            "code-1",
            &loopback_redirect_uri(8765),
            &pkce,
            1_000,
        )
        .unwrap();
        assert_eq!(tokens.expires_at_unix, 4_600);
        {
            let seen = endpoint.seen.lock().unwrap();
            assert_eq!(seen[0].0, "https://oauth2.googleapis.com/token");
            assert!(seen[0].1.contains("grant_type=authorization_code"));
            assert!(!seen[0].1.contains("client_secret"));
        }
        // Refresh keeps the old refresh token when omitted.
        let endpoint = MockEndpoint {
            seen: std::sync::Mutex::new(Vec::new()),
            response: r#"{"access_token":"ya29.new","expires_in":3600}"#.into(),
        };
        let refreshed = refresh_tokens(&endpoint, &GOOGLE, "client-123", &tokens, 5_000).unwrap();
        assert_eq!(refreshed.refresh_token.as_deref(), Some("1//fake"));
        // invalid_grant is recognisable for sign-in-expired UX.
        let endpoint = MockEndpoint {
            seen: std::sync::Mutex::new(Vec::new()),
            response: r#"{"error":"invalid_grant","error_description":"revoked"}"#.into(),
        };
        let err = refresh_tokens(&endpoint, &GOOGLE, "client-123", &tokens, 5_000).unwrap_err();
        assert!(is_invalid_grant(&err), "{err}");
        // Revoke: Google has an endpoint, Microsoft does not.
        let endpoint = MockEndpoint {
            seen: std::sync::Mutex::new(Vec::new()),
            response: "{}".into(),
        };
        revoke_token(&endpoint, &GOOGLE, "1//fake").unwrap();
        assert_eq!(
            endpoint.seen.lock().unwrap()[0].0,
            "https://oauth2.googleapis.com/revoke"
        );
        assert!(revoke_token(&endpoint, &MICROSOFT, "x").is_err());
    }

    #[test]
    fn https_url_and_http_response_parsing() {
        assert_eq!(
            parse_https_url("https://oauth2.googleapis.com/token").unwrap(),
            ("oauth2.googleapis.com".into(), 443, "/token".into())
        );
        assert!(parse_https_url("http://oauth2.googleapis.com/token").is_err());
        let req = build_form_post("example.com", "/token", "a=b");
        assert!(req.starts_with("POST /token HTTP/1.1\r\nHost: example.com\r\n"));
        assert!(req.contains("Content-Length: 3\r\n"));
        assert_eq!(
            parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").unwrap(),
            "{}"
        );
        assert_eq!(
            parse_http_response(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                  5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
            )
            .unwrap(),
            "hello world"
        );
        assert!(parse_http_response(b"garbage").is_err());
        assert_eq!(
            client_id_env_name(&GOOGLE),
            "CRABBY_MAIL_OAUTH_CLIENT_ID_GOOGLE"
        );
    }
    #[test]
    fn scope_sets_mail_calendar_and_combined() {
        assert_eq!(
            GOOGLE.scopes_for(ScopeSet::Mail).unwrap(),
            vec!["https://mail.google.com/"]
        );
        assert_eq!(
            GOOGLE.scopes_for(ScopeSet::Calendar).unwrap(),
            vec!["https://www.googleapis.com/auth/calendar"]
        );
        assert_eq!(
            GOOGLE.scopes_for(ScopeSet::MailAndCalendar).unwrap().len(),
            2
        );
        // Microsoft: offline_access de-duplicated in combined.
        let combined = MICROSOFT.scopes_for(ScopeSet::MailAndCalendar).unwrap();
        assert_eq!(
            combined.iter().filter(|s| **s == "offline_access").count(),
            1
        );
        assert!(combined.iter().any(|s| s.contains("Calendars.ReadWrite")));
        // Yahoo calendar minting refuses honestly.
        assert!(YAHOO.scopes_for(ScopeSet::Calendar).is_err());
        assert!(YAHOO.scopes_for(ScopeSet::MailAndCalendar).is_err());
        // CalDAV endpoints: Google yes, Microsoft none (no
        // CalDAV service), Yahoo yes but no OAuth scope.
        assert!(GOOGLE.caldav_url.is_some());
        assert!(MICROSOFT.caldav_url.is_none());
        // Authorization URL carries exactly the asked scopes.
        let pkce = Pkce::from_entropy(&[9u8; 32]);
        let url = authorization_url_for_scopes(
            &GOOGLE,
            ScopeSet::MailAndCalendar,
            "client-123",
            &loopback_redirect_uri(8765),
            "state-1",
            &pkce,
            None,
        )
        .unwrap();
        assert!(url.contains("mail.google.com"), "{url}");
        assert!(url.contains("auth%2Fcalendar"), "{url}");
        // Refresh body for calendar scopes only.
        let body = refresh_body_for_scopes(&GOOGLE, ScopeSet::Calendar, "client-123", "refresh-1")
            .unwrap();
        assert!(body.contains("auth%2Fcalendar"), "{body}");
        assert!(!body.contains("mail.google.com"), "{body}");
        assert!(is_invalid_scope("OAuth token error: invalid_scope nope"));
        assert!(!is_invalid_scope("invalid_grant"));
        // Granted-scope coverage.
        assert!(GOOGLE.granted_covers(
            "https://mail.google.com/ https://www.googleapis.com/auth/calendar",
            ScopeSet::MailAndCalendar
        ));
        assert!(!GOOGLE.granted_covers("https://mail.google.com/", ScopeSet::Calendar));
        assert!(!GOOGLE.granted_covers("", ScopeSet::Mail));
    }
    #[test]
    fn sign_in_plan_labels_are_honest() {
        let google = sign_in_plan(&GOOGLE, ScopeSet::MailAndCalendar).unwrap();
        assert!(google.serves_calendar);
        assert!(google.notice.contains("CalDAV"));
        assert_eq!(google.scopes.len(), 2);
        let ms = sign_in_plan(&MICROSOFT, ScopeSet::MailAndCalendar).unwrap();
        assert!(ms.button_label.contains("Graph"));
        assert!(ms.notice.contains("no CalDAV"));
        assert!(ms
            .scopes
            .contains(&"https://graph.microsoft.com/Calendars.ReadWrite"));
        let mail_only = sign_in_plan(&GOOGLE, ScopeSet::Mail).unwrap();
        assert!(!mail_only.serves_calendar);
        // Yahoo combined refuses instead of inventing a scope.
        assert!(sign_in_plan(&YAHOO, ScopeSet::MailAndCalendar).is_err());
        assert!(sign_in_plan(&YAHOO, ScopeSet::Mail).is_ok());
    }

    #[test]
    fn token_expiry_extremes_saturate() {
        let json = "{\"access_token\":\"tok\",\"expires_in\":9223372036854775807}";
        let set = parse_token_response(json, i64::MAX - 10, None).unwrap();
        assert_eq!(set.expires_at_unix, i64::MAX);
        // An over-long digit run is not a valid i64: default applies.
        let json = format!(
            "{{\"access_token\":\"tok\",\"expires_in\":{}}}",
            "9".repeat(500)
        );
        let set = parse_token_response(&json, 1_000, None).unwrap();
        assert_eq!(set.expires_at_unix, 1_000 + 3600);
    }

    #[test]
    fn token_response_hostile_fields_bounded() {
        // Over-long access token refused whole, not
        // truncated into a different credential.
        let json = format!(
            "{{\"access_token\":\"{}\"}}",
            "a".repeat(MAX_TOKEN_BYTES + 1)
        );
        assert!(parse_token_response(&json, 0, None).is_err());
        // Exactly at the cap is kept whole.
        let json = format!("{{\"access_token\":\"{}\"}}", "a".repeat(MAX_TOKEN_BYTES));
        assert_eq!(
            parse_token_response(&json, 0, None)
                .unwrap()
                .access_token
                .len(),
            MAX_TOKEN_BYTES
        );
        // Over-long scope dropped, token still usable;
        // over-long refresh falls back to the previous one.
        let json = format!(
            "{{\"access_token\":\"tok\",\"refresh_token\":\"{}\",\"scope\":\"{}\"}}",
            "r".repeat(MAX_TOKEN_BYTES + 1),
            "s".repeat(MAX_SCOPE_BYTES + 1)
        );
        let set = parse_token_response(&json, 0, Some("prev".into())).unwrap();
        assert_eq!(set.refresh_token.as_deref(), Some("prev"));
        assert!(set.scope.is_empty());
        // Error echo truncated, never the hostile whole.
        let json = format!(
            "{{\"error\":\"{}\",\"error_description\":\"{}\"}}",
            "e".repeat(5_000),
            "d".repeat(5_000)
        );
        let err = parse_token_response(&json, 0, None).unwrap_err();
        assert!(
            err.len() <= MAX_OAUTH_ERROR_BYTES + MAX_OAUTH_ERROR_DESCRIPTION_BYTES + 32,
            "{}",
            err.len()
        );
        // Whole-response bound.
        let json = format!(
            "{{\"access_token\":\"tok\",\"pad\":\"{}\"}}",
            "p".repeat(MAX_TOKEN_RESPONSE_BYTES)
        );
        assert!(parse_token_response(&json, 0, None).is_err());
    }

    #[test]
    fn chunked_boundary_inside_multibyte_char_does_not_panic() {
        // Chunk sizes are wire byte counts; a boundary
        // inside a UTF-8 char used to panic on a str slice.
        let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n".to_vec();
        raw.push(0xc3);
        raw.extend_from_slice(b"\r\n1\r\n");
        raw.push(0xa9);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");
        let body = parse_http_response(&raw).unwrap();
        assert!(!body.is_empty());
        // Benign multibyte chunk still round-trips.
        let ok = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n\u{e9}\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(ok.as_bytes()).unwrap(), "\u{e9}");
    }
}
