//! Service workers: registry / lifecycle / Cache Storage,
//! wired into the JS subset and the engine fetch path
//! (Leap-17). See `SERVICE_WORKER.md` for the design and the
//! remaining phases (clients/messaging, push/sync).
//!
//! What is real today: registration validation (secure
//! context, same-origin script, scope rules incl.
//! `Service-Worker-Allowed`), the registration/worker
//! lifecycle state machine, longest-scope controller matching,
//! fetch-interception decision, Cache Storage with `put`
//! validation and a per-origin quota, and a process-wide
//! store (registrations incl. script source, caches, claimed
//! scopes) with opt-in profile persistence
//! (`service-workers.txt`, atomic tmp+rename, owner-only,
//! corrupt lines skipped). The JS layer (`crate::js`) exposes
//! `navigator.serviceWorker` + `caches` in secure contexts,
//! runs install/activate/fetch events in a worker realm with
//! no DOM, and the engine fetch choke point offers controlled
//! navigations/subresources/`fetch()` to the worker first.
//!
//! Leap-18 adds the clients/messaging surface: a live client
//! registry (open/navigate/close/focus, in-memory only --
//! clients do not survive a restart, per spec),
//! `clients.matchAll/get/claim`, `postMessage` both ways over
//! a bounded per-client mailbox, `controllerchange`/
//! `updatefound` queueing, background-sync tags (persisted,
//! dispatched on the next online opportunity in this
//! synchronous subset), and navigation preload (persisted
//! per registration; the preload fetch runs before dispatch
//! and its response is used when the worker does not
//! `respondWith`).
//!
//! Leap-19: mailbox payloads are the structured-clone graph
//! from [`crate::message_clone`] (owned, `Send`, cycles and
//! `undefined`/`NaN`/`Map`/`Set`/`Date`/`RegExp` preserved,
//! transferred `MessagePort` endpoint ids carried alongside)
//! instead of JSON-shaped data, and worker/registration
//! `statechange`/`updatefound` listeners fire from the JS
//! layer over identity-cached facades.
//!
//! Honest limits: dispatch is synchronous on the calling
//! (navigation) thread -- the engine fetch is synchronous and
//! the JS interpreter's values are `Rc`-based, so a worker
//! thread needs a `Send` value model first. Leap-19 lands
//! the payload half of that prerequisite (the clone graph is
//! `Send`); the interpreter value model itself is not, and
//! no worker thread is claimed. A worker realm is retained per scope on the
//! dispatching thread (top-level state survives between
//! events) but is killable: script updates, unregister,
//! clear-data and a bounded retained-realm cache evict it,
//! matching the spec's killable-worker contract. There is no
//! push service, periodic sync, or notification surface --
//! `PushManager`/`registration.pushManager` are absent, so
//! pages feature-detect and degrade honestly.

use std::collections::BTreeMap;

use crate::url::{parse_absolute, ParsedUrl};

/// Secure context for service workers: https anywhere, http
/// only on localhost / loopback. `file:`/`data:`/`crabby:`
/// pages cannot register workers.
pub fn is_secure_context(url: &str) -> bool {
    let Some(parsed) = parse_absolute(url) else {
        return false;
    };
    match parsed.scheme.as_str() {
        "https" => true,
        "http" => {
            parsed.host == "localhost"
                || parsed.host.ends_with(".localhost")
                || parsed.host == "127.0.0.1"
                || parsed.host == "::1"
        }
        _ => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwError {
    /// Page is not a secure context.
    InsecureContext,
    /// Script URL is not same-origin with the page.
    CrossOriginScript,
    /// Scope is not same-origin, or wider than the script's
    /// directory without a `Service-Worker-Allowed` header
    /// permitting it.
    ScopeTooWide,
    /// Malformed URL / fragment in scope or script.
    BadUrl(String),
}

impl std::fmt::Display for SwError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SwError::InsecureContext => {
                write!(f, "service workers require a secure context (https or localhost)")
            }
            SwError::CrossOriginScript => {
                write!(f, "service worker script must be same-origin with the page")
            }
            SwError::ScopeTooWide => write!(
                f,
                "scope is wider than the script directory and no Service-Worker-Allowed header permits it"
            ),
            SwError::BadUrl(why) => write!(f, "bad service worker URL: {why}"),
        }
    }
}

impl std::error::Error for SwError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationRequest {
    /// Absolute scope URL (always ends in `/`).
    pub scope: String,
    /// Absolute script URL.
    pub script_url: String,
}

fn directory_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[..=i],
        None => "/",
    }
}

/// Resolve a `Service-Worker-Allowed` header value against
/// the script URL, returning the maximum scope path. The
/// spec parses the value as a URL with the script URL as
/// base, so absolute paths (`/app`, `/`), relative paths
/// (`../`, `./`, `sub`) and same-origin absolute URLs are
/// all legal. `None` (header ignored, script directory
/// stays the maximum) for the empty value and for anything
/// unsafe to honour: a cross-origin target (absolute or
/// protocol-relative), query/fragment, backslash, whitespace or
/// control characters. Dot segments are normalized by the
/// URL parser, so `../` from `/app/sw.js` is `/` and
/// `%2e%2e/` cannot smuggle a different path past the
/// prefix test.
fn resolve_allowed_scope(allowed: &str, script: &ParsedUrl, script_dir: &str) -> Option<String> {
    let allowed = allowed.trim();
    if allowed.is_empty()
        || allowed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '?' | '#'))
    {
        return None;
    }
    let candidate = if allowed.contains("://") {
        allowed.to_string()
    } else if let Some(rest) = allowed.strip_prefix("//") {
        format!("{}://{}", script.scheme, rest)
    } else if allowed.starts_with('/') {
        format!("{}{}", script.origin(), allowed)
    } else {
        format!("{}{}{}", script.origin(), script_dir, allowed)
    };
    let resolved = parse_absolute(&candidate)?;
    if resolved.origin() != script.origin()
        || resolved.query.is_some()
        || resolved.fragment.is_some()
    {
        return None;
    }
    Some(resolved.path)
}

/// Validate a `navigator.serviceWorker.register(script, {scope})`
/// call the way the spec's Register algorithm does, minus the
/// fetch itself: secure context, same-origin script, default
/// scope = script directory, explicit scope must be
/// same-origin and no wider than the script directory unless
/// `service_worker_allowed` (the response header value,
/// resolved against the script URL) moves the maximum scope.
pub fn validate_registration(
    page_url: &str,
    script_url: &str,
    scope: Option<&str>,
    service_worker_allowed: Option<&str>,
) -> Result<RegistrationRequest, SwError> {
    if !is_secure_context(page_url) {
        return Err(SwError::InsecureContext);
    }
    let page = parse_absolute(page_url).ok_or_else(|| SwError::BadUrl(page_url.into()))?;
    let script = parse_absolute(script_url).ok_or_else(|| SwError::BadUrl(script_url.into()))?;
    if script.fragment.is_some() {
        return Err(SwError::BadUrl("script URL has a fragment".into()));
    }
    if script.origin() != page.origin() {
        return Err(SwError::CrossOriginScript);
    }
    // Maximum scope path: script directory, or the
    // Service-Worker-Allowed value resolved against the
    // script URL the way the spec parses it. That makes
    // "/app" (no trailing slash; scope matching is a path
    // prefix test) and "../" (relative to the script
    // directory) legal widenings, as they are in other
    // browsers. chief1111's guard stays for the unsafe
    // spellings: an empty value must not widen scope to
    // root (every path starts with ""), and a value that
    // resolves cross-origin, or carries a query, fragment,
    // backslash, whitespace or controls, is ignored rather
    // than honoured -- the script directory remains the
    // maximum, so a wider explicit scope still fails.
    let script_dir = directory_of(&script.path).to_string();
    let max_scope_path = service_worker_allowed
        .and_then(|allowed| resolve_allowed_scope(allowed, &script, &script_dir))
        .unwrap_or_else(|| script_dir.clone());
    let scope_path = match scope {
        None => {
            // A valid header can also narrow the maximum
            // below the script directory; the default scope
            // is then wider than allowed, as in the spec.
            if !script_dir.starts_with(&max_scope_path) {
                return Err(SwError::ScopeTooWide);
            }
            script_dir
        }
        Some(scope_url) => {
            let scope =
                parse_absolute(scope_url).ok_or_else(|| SwError::BadUrl(scope_url.into()))?;
            if scope.fragment.is_some() {
                return Err(SwError::BadUrl("scope URL has a fragment".into()));
            }
            if scope.origin() != page.origin() {
                return Err(SwError::ScopeTooWide);
            }
            let mut path = scope.path.clone();
            if !path.ends_with('/') {
                path.push('/');
            }
            if !path.starts_with(&max_scope_path) {
                return Err(SwError::ScopeTooWide);
            }
            path
        }
    };
    Ok(RegistrationRequest {
        scope: format!("{}{}", page.origin(), scope_path),
        script_url: script.display(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerState {
    Installing,
    /// Installed, waiting for existing clients to close (or
    /// `skipWaiting()`).
    Waiting,
    Activating,
    Activated,
    Redundant,
}

impl WorkerState {
    /// The `ServiceWorker.state` string pages observe
    /// (`Waiting` reads as `"installed"` per spec).
    pub fn js_name(self) -> &'static str {
        match self {
            WorkerState::Installing => "installing",
            WorkerState::Waiting => "installed",
            WorkerState::Activating => "activating",
            WorkerState::Activated => "activated",
            WorkerState::Redundant => "redundant",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Worker {
    pub id: u64,
    pub script_url: String,
    /// Hash of the script bytes this worker was installed
    /// from; an update check compares against it.
    pub script_hash: u64,
    pub state: WorkerState,
    /// Script source retained for per-event dispatch (the
    /// realm is re-created per event; see module docs).
    /// Empty for model-only registrations.
    pub script_source: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registration {
    pub scope: String,
    pub script_url: String,
    pub installing: Option<Worker>,
    pub waiting: Option<Worker>,
    pub active: Option<Worker>,
    /// Navigation preload (Leap-18): persisted per
    /// registration, default disabled with header `true`.
    pub navigation_preload_enabled: bool,
    pub navigation_preload_header: String,
    /// Background-sync tags awaiting dispatch (Leap-18),
    /// persisted, de-duplicated, registration order.
    pub sync_tags: Vec<String>,
}

impl Registration {
    /// The worker controlling pages under this scope, if any.
    pub fn controller(&self) -> Option<&Worker> {
        self.active
            .as_ref()
            .filter(|w| w.state == WorkerState::Activated)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterOutcome {
    /// First registration for this scope; worker installing.
    New,
    /// Script changed; new worker installing (will wait
    /// behind the active worker unless it skips waiting).
    Updated,
    /// Same script hash as the newest worker; no install.
    Unchanged,
}

/// In-memory registration registry. Persistence (profile dir)
/// and client tracking are wiring-phase work; see
/// SERVICE_WORKER.md.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    registrations: Vec<Registration>,
    next_id: u64,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn registrations(&self) -> &[Registration] {
        &self.registrations
    }

    /// Register (or update) a worker. `script_hash` is over
    /// the fetched script bytes; the caller fetches with
    /// cache bypass per the update algorithm.
    pub fn register(&mut self, request: &RegistrationRequest, script_hash: u64) -> RegisterOutcome {
        self.register_with_source(request, script_hash, String::new())
    }

    /// [`Registry::register`] retaining the script source so
    /// the JS layer can dispatch events to this worker.
    pub fn register_with_source(
        &mut self,
        request: &RegistrationRequest,
        script_hash: u64,
        script_source: String,
    ) -> RegisterOutcome {
        self.next_id += 1;
        let worker = Worker {
            id: self.next_id,
            script_url: request.script_url.clone(),
            script_hash,
            state: WorkerState::Installing,
            script_source,
        };
        match self
            .registrations
            .iter_mut()
            .find(|r| r.scope == request.scope)
        {
            None => {
                self.registrations.push(Registration {
                    scope: request.scope.clone(),
                    script_url: request.script_url.clone(),
                    installing: Some(worker),
                    waiting: None,
                    active: None,
                    navigation_preload_enabled: false,
                    navigation_preload_header: "true".into(),
                    sync_tags: Vec::new(),
                });
                RegisterOutcome::New
            }
            Some(reg) => {
                let newest_hash = reg
                    .installing
                    .as_ref()
                    .or(reg.waiting.as_ref())
                    .or(reg.active.as_ref())
                    .map(|w| w.script_hash);
                if newest_hash == Some(script_hash) && reg.script_url == request.script_url {
                    return RegisterOutcome::Unchanged;
                }
                reg.script_url = request.script_url.clone();
                // A superseded installing/waiting worker goes
                // redundant; the active worker keeps serving.
                reg.installing = Some(worker);
                reg.waiting = None;
                RegisterOutcome::Updated
            }
        }
    }

    fn registration_mut(&mut self, scope: &str) -> Option<&mut Registration> {
        self.registrations.iter_mut().find(|r| r.scope == scope)
    }

    /// `install` event succeeded. First worker for a scope
    /// activates immediately; an update waits unless
    /// `skip_waiting` (from `self.skipWaiting()`) or there
    /// are no controlled clients left.
    pub fn install_succeeded(
        &mut self,
        scope: &str,
        skip_waiting: bool,
        has_clients: bool,
    ) -> Option<WorkerState> {
        let reg = self.registration_mut(scope)?;
        let mut worker = reg.installing.take()?;
        if reg.active.is_none() || skip_waiting || !has_clients {
            worker.state = WorkerState::Activating;
            // Replaced active worker is dropped here; in the
            // wired version it goes redundant once its last
            // client unloads.
            reg.active = Some(worker);
            reg.waiting = None;
            Some(WorkerState::Activating)
        } else {
            worker.state = WorkerState::Waiting;
            reg.waiting = Some(worker);
            Some(WorkerState::Waiting)
        }
    }

    /// `install` event failed (`waitUntil` rejected): the
    /// installing worker goes redundant; a first registration
    /// with no other worker is removed entirely.
    pub fn install_failed(&mut self, scope: &str) {
        if let Some(reg) = self.registration_mut(scope) {
            reg.installing = None;
            if reg.active.is_none() && reg.waiting.is_none() {
                self.registrations.retain(|r| r.scope != scope);
            }
        }
    }

    /// `activate` event succeeded: worker now controls its
    /// scope.
    pub fn activate_succeeded(&mut self, scope: &str) -> Option<WorkerState> {
        let reg = self.registration_mut(scope)?;
        let active = reg.active.as_mut()?;
        if active.state == WorkerState::Activating {
            active.state = WorkerState::Activated;
        }
        Some(active.state)
    }

    /// Promote a waiting worker (all clients closed, or
    /// `skipWaiting()` called from the waiting worker).
    pub fn promote_waiting(&mut self, scope: &str) -> bool {
        let Some(reg) = self.registration_mut(scope) else {
            return false;
        };
        let Some(mut worker) = reg.waiting.take() else {
            return false;
        };
        worker.state = WorkerState::Activating;
        reg.active = Some(worker);
        true
    }

    /// `registration.unregister()`. Returns whether a
    /// registration existed. In the wired version the active
    /// worker keeps controlling already-open clients until
    /// they unload; the model drops it immediately and the
    /// design doc calls out the difference.
    pub fn unregister(&mut self, scope: &str) -> bool {
        let before = self.registrations.len();
        self.registrations.retain(|r| r.scope != scope);
        self.registrations.len() != before
    }

    /// Registration whose scope is the longest prefix of
    /// `url` (same origin, path prefix), per spec matching.
    pub fn registration_for_url(&self, url: &str) -> Option<&Registration> {
        let parsed = parse_absolute(url)?;
        self.registrations
            .iter()
            .filter(|reg| {
                parse_absolute(&reg.scope).is_some_and(|scope| {
                    scope.origin() == parsed.origin() && parsed.path.starts_with(&scope.path)
                })
            })
            .max_by_key(|reg| reg.scope.len())
    }

    /// The activated worker controlling `url`, if any.
    pub fn controller_for_url(&self, url: &str) -> Option<&Worker> {
        self.registration_for_url(url)?.controller()
    }
}

/// Whether an engine fetch should be offered to a worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchDecision {
    /// No controller, non-http(s), or bypass: fetch normally.
    Passthrough,
    /// Offer to this worker's `fetch` event; if it does not
    /// call `respondWith`, the fetch falls through to network.
    Intercept { scope: String, worker_id: u64 },
}

/// Decide interception for one fetch. The worker script
/// update fetch itself always bypasses (a worker must not
/// intercept its own update), as do non-http(s) URLs.
pub fn decide_fetch(
    registry: &Registry,
    url: &str,
    is_worker_script_update: bool,
) -> FetchDecision {
    if is_worker_script_update || !is_secure_context(url) {
        return FetchDecision::Passthrough;
    }
    match registry.registration_for_url(url) {
        Some(reg) => match reg.controller() {
            Some(worker) => FetchDecision::Intercept {
                scope: reg.scope.clone(),
                worker_id: worker.id,
            },
            None => FetchDecision::Passthrough,
        },
        None => FetchDecision::Passthrough,
    }
}

/// One Cache Storage entry (request URL -> response). Bodies
/// are bytes; headers are (name, value) pairs as fetched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Cache Storage model for one named cache. Persistence,
/// quota and origin partitioning are wiring-phase work.
#[derive(Clone, Debug, Default)]
pub struct Cache {
    pub name: String,
    entries: BTreeMap<String, CachedResponse>,
}

impl Cache {
    pub fn new(name: &str) -> Self {
        Cache {
            name: name.to_string(),
            entries: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `cache.put(request, response)` validation: only GET,
    /// no 206 partial content, no `Vary: *` -- the spec
    /// rejects all three with a TypeError.
    pub fn put(&mut self, method: &str, url: &str, response: CachedResponse) -> Result<(), String> {
        if !method.eq_ignore_ascii_case("GET") {
            return Err("Cache.put only accepts GET requests".into());
        }
        if response.status == 206 {
            return Err("Cache.put rejects 206 partial responses".into());
        }
        if response
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("vary") && value.trim() == "*")
        {
            return Err("Cache.put rejects Vary: * responses".into());
        }
        self.entries.insert(url.to_string(), response);
        Ok(())
    }

    /// `cache.match(request, {ignoreSearch})`.
    pub fn match_url(&self, url: &str, ignore_search: bool) -> Option<&CachedResponse> {
        if let Some(hit) = self.entries.get(url) {
            return Some(hit);
        }
        if ignore_search {
            let base = url.split('?').next().unwrap_or(url);
            return self
                .entries
                .iter()
                .find(|(key, _)| key.split('?').next() == Some(base))
                .map(|(_, value)| value);
        }
        None
    }

    pub fn delete(&mut self, url: &str) -> bool {
        self.entries.remove(url).is_some()
    }

    pub fn keys(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Stored bytes (bodies + header text + URLs), for quota.
    pub fn bytes(&self) -> usize {
        self.entries
            .iter()
            .map(|(url, resp)| {
                url.len()
                    + resp.body.len()
                    + resp
                        .headers
                        .iter()
                        .map(|(n, v)| n.len() + v.len())
                        .sum::<usize>()
            })
            .sum()
    }

    /// `cache.matchAll(request?, {ignoreSearch})`: every entry
    /// (no request) or every entry matching the URL.
    pub fn match_all(&self, url: Option<&str>, ignore_search: bool) -> Vec<CachedResponse> {
        match url {
            None => self.entries.values().cloned().collect(),
            Some(url) => self
                .match_url(url, ignore_search)
                .cloned()
                .into_iter()
                .collect(),
        }
    }

    pub fn entries_snapshot(&self) -> Vec<(String, CachedResponse)> {
        self.entries
            .iter()
            .map(|(url, resp)| (url.clone(), resp.clone()))
            .collect()
    }
}

/// Cache Storage for one origin: named caches in creation
/// order (`caches.keys()` order, and `caches.match` searches
/// oldest first, per spec).
#[derive(Clone, Debug, Default)]
pub struct CacheStorage {
    caches: Vec<Cache>,
}

impl CacheStorage {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn names(&self) -> Vec<String> {
        self.caches.iter().map(|c| c.name.clone()).collect()
    }

    pub fn has(&self, name: &str) -> bool {
        self.caches.iter().any(|c| c.name == name)
    }

    pub fn delete(&mut self, name: &str) -> bool {
        let before = self.caches.len();
        self.caches.retain(|c| c.name != name);
        self.caches.len() != before
    }

    /// `caches.open(name)`: existing cache or a new empty one.
    /// Err when the per-origin cache-count cap is hit.
    pub fn open(&mut self, name: &str) -> Result<&mut Cache, String> {
        if let Some(index) = self.caches.iter().position(|c| c.name == name) {
            return Ok(&mut self.caches[index]);
        }
        if self.caches.len() >= MAX_CACHES_PER_ORIGIN {
            return Err(format!(
                "Cache Storage quota exceeded ({MAX_CACHES_PER_ORIGIN} caches per origin)"
            ));
        }
        self.caches.push(Cache::new(name));
        Ok(self.caches.last_mut().expect("just pushed"))
    }

    pub fn get(&self, name: &str) -> Option<&Cache> {
        self.caches.iter().find(|c| c.name == name)
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut Cache> {
        self.caches.iter_mut().find(|c| c.name == name)
    }

    /// `caches.match(request, {ignoreSearch, cacheName})`.
    pub fn match_url(
        &self,
        url: &str,
        ignore_search: bool,
        cache_name: Option<&str>,
    ) -> Option<CachedResponse> {
        self.caches
            .iter()
            .filter(|c| cache_name.is_none_or(|name| c.name == name))
            .find_map(|c| c.match_url(url, ignore_search).cloned())
    }

    pub fn bytes(&self) -> usize {
        self.caches.iter().map(|c| c.bytes()).sum()
    }

    pub fn entry_count(&self) -> usize {
        self.caches.iter().map(|c| c.len()).sum()
    }

    pub fn caches_snapshot(&self) -> Vec<Cache> {
        self.caches.clone()
    }
}

/// FNV-1a over the script bytes: the update-check identity.
/// (Not a security hash; byte equality is what matters and a
/// collision only skips an update, never grants access.)
pub fn hash_script(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Script responses must carry a JavaScript content type
/// (spec: registration rejects otherwise). Parameters and
/// case are ignored; a missing type is rejected.
pub fn is_js_content_type(content_type: &str) -> bool {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        mime.as_str(),
        "text/javascript"
            | "application/javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "text/jscript"
            | "application/x-javascript"
            | "text/x-javascript"
            | "text/javascript1.0"
            | "text/javascript1.1"
            | "text/javascript1.2"
            | "text/javascript1.3"
            | "text/javascript1.4"
            | "text/javascript1.5"
    )
}

/// Caps (hostile-page bounds, labeled in SERVICE_WORKER.md).
pub const MAX_REGISTRATIONS: usize = 256;
pub const MAX_CACHES_PER_ORIGIN: usize = 64;
pub const MAX_CACHE_ENTRIES_PER_ORIGIN: usize = 4096;
pub const MAX_CACHE_BYTES_PER_ORIGIN: usize = 64 * 1024 * 1024;
pub const MAX_WORKER_SCRIPT_BYTES: usize = 512 * 1024;
/// Live-client registry bound (hostile-page / leak bound).
pub const MAX_CLIENTS: usize = 512;
/// Per-client queued worker->page messages bound; oldest
/// drops first (a page that never drains cannot grow memory).
pub const MAX_QUEUED_MESSAGES_PER_CLIENT: usize = 256;
/// One postMessage payload bound (clone-graph byte estimate).
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// Background-sync tags per registration bound.
pub const MAX_SYNC_TAGS: usize = 64;
pub const MAX_SYNC_TAG_CHARS: usize = 256;
pub const SERVICE_WORKERS_FILE: &str = "service-workers.txt";
const MAX_SW_FILE_BYTES: u64 = 96 * 1024 * 1024;
/// Aggregate serialized budget across ALL origins and worker
/// scripts. Per-origin caps alone cannot bound the file: one
/// origin at the 64 MiB body cap hex-encodes to 128 MiB, over
/// the 96 MiB load bound, so `save()` could write a file
/// `open_service_workers` then refuses whole (every
/// registration and cache lost). Mutations that would push
/// the estimated serialized size past this budget are refused
/// (cache_put / register) or skipped (load), keeping save and
/// load symmetric. Margin covers line framing not estimated.
pub const MAX_SW_SERIALIZED_BYTES: usize = 92 * 1024 * 1024;
/// Aggregate cache entries across all origins (per-origin cap
/// times unbounded origins was likewise unbounded).
pub const MAX_CACHE_ENTRIES_TOTAL: usize = 16_384;
/// Origins holding Cache Storage (empty storages included).
pub const MAX_CACHE_ORIGINS: usize = 512;

// ------------------------------------------------------------------
// Process-wide store: registrations + Cache Storage + claimed
// scopes, in-memory by default, persisted under the profile
// dir only after `open_service_workers` (the cookie/cache/
// web-storage rule: demo/render runs never touch disk).

/// One live window client (Leap-18): a document the shell or
/// the JS layer reported open. In-memory only; ids are opaque
/// to pages and never persisted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientRecord {
    pub id: String,
    pub url: String,
    /// Most recently opened/navigated/focused client is the
    /// focused one (single-window shell model, labeled).
    pub focused: bool,
}

/// One queued worker->page delivery (Leap-18 mailbox,
/// Leap-19 payload). `kind` is `message` or
/// `controllerchange`; `data` is the structured-clone graph
/// for `message` (`undefined` otherwise) and `ports` the
/// transferred `MessagePort` endpoint ids the JS layer
/// materializes as `event.ports`. The graph is `Send`, so
/// the mailbox no longer forces payloads through JSON.
#[derive(Clone, Debug, PartialEq)]
pub struct QueuedMessage {
    pub client_id: String,
    pub scope: String,
    pub kind: String,
    pub data: crate::message_clone::CloneGraph,
    pub ports: Vec<u64>,
}

#[derive(Default)]
struct SwStore {
    registry: Registry,
    caches: BTreeMap<String, CacheStorage>,
    /// Scopes whose active worker called `clients.claim()`:
    /// already-open pages under them count as controlled.
    claimed: Vec<String>,
    clients: Vec<ClientRecord>,
    next_client_id: u64,
    messages: Vec<QueuedMessage>,
    dir: Option<std::path::PathBuf>,
}

fn sw_store() -> &'static std::sync::Mutex<SwStore> {
    static STORE: std::sync::OnceLock<std::sync::Mutex<SwStore>> = std::sync::OnceLock::new();
    STORE.get_or_init(|| std::sync::Mutex::new(SwStore::default()))
}

fn lock_sw() -> std::sync::MutexGuard<'static, SwStore> {
    sw_store().lock().unwrap_or_else(|e| e.into_inner())
}

fn escape_field(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn unescape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    // chief1111: byte-wise; slicing &text[i..i+2] panicked
    // on non-ASCII crafted state at a UTF-8 boundary.
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    bytes
        .chunks_exact(2)
        .map(|pair| Some(digit(pair[0])? * 16 + digit(pair[1])?))
        .collect()
}

/// Length of `escape_field(s)` without building it.
fn escaped_len(s: &str) -> usize {
    s.len()
        + s.bytes()
            .filter(|b| matches!(b, b'\\' | b'\t' | b'\n' | b'\r'))
            .count()
}

/// Estimated serialized size of one cache entry line: origin,
/// cache name and URL escaped, headers escaped, body hex
/// (2 chars/byte), plus framing.
fn entry_serialized_len(origin: &str, name: &str, url: &str, resp: &CachedResponse) -> usize {
    escaped_len(origin)
        + escaped_len(name)
        + escaped_len(url)
        + resp
            .headers
            .iter()
            .map(|(n, v)| escaped_len(n) + escaped_len(v) + 2)
            .sum::<usize>()
        + resp.body.len() * 2
        + 32
}

impl SwStore {
    /// Estimated bytes `save()` would write for registrations,
    /// claims, preload/sync lines and every origin's caches.
    fn serialized_estimate(&self) -> usize {
        let mut total = 0usize;
        for reg in self.registry.registrations() {
            for worker in [&reg.installing, &reg.waiting, &reg.active]
                .into_iter()
                .flatten()
            {
                total += escaped_len(&reg.scope)
                    + escaped_len(&worker.script_url)
                    + escaped_len(&worker.script_source)
                    + 64;
            }
            total += escaped_len(&reg.scope) + escaped_len(&reg.navigation_preload_header) + 32;
            for tag in &reg.sync_tags {
                total += escaped_len(&reg.scope) + escaped_len(tag) + 16;
            }
        }
        for scope in &self.claimed {
            total += escaped_len(scope) + 16;
        }
        for (origin, storage) in &self.caches {
            for cache in storage.caches_snapshot() {
                total += escaped_len(origin) + escaped_len(&cache.name) + 16;
                for (url, resp) in cache.entries_snapshot() {
                    total += entry_serialized_len(origin, &cache.name, &url, &resp);
                }
            }
        }
        total
    }

    fn total_cache_entries(&self) -> usize {
        self.caches.values().map(|s| s.entry_count()).sum()
    }
}

fn state_name(state: WorkerState) -> &'static str {
    match state {
        WorkerState::Installing => "installing",
        WorkerState::Waiting => "waiting",
        WorkerState::Activating => "activating",
        WorkerState::Activated => "activated",
        WorkerState::Redundant => "redundant",
    }
}

fn state_from_name(name: &str) -> Option<WorkerState> {
    Some(match name {
        "installing" => WorkerState::Installing,
        "waiting" => WorkerState::Waiting,
        "activating" => WorkerState::Activating,
        "activated" => WorkerState::Activated,
        "redundant" => WorkerState::Redundant,
        _ => return None,
    })
}

impl SwStore {
    fn save(&self) {
        let Some(dir) = &self.dir else { return };
        let mut text = String::new();
        for reg in self.registry.registrations() {
            for (slot, worker) in [
                ("installing", &reg.installing),
                ("waiting", &reg.waiting),
                ("active", &reg.active),
            ] {
                if let Some(worker) = worker {
                    text.push_str(&format!(
                        "REG\t{}\t{}\t{}\t{}\t{}\t{}\n",
                        escape_field(&reg.scope),
                        escape_field(&worker.script_url),
                        worker.script_hash,
                        slot,
                        state_name(worker.state),
                        escape_field(&worker.script_source),
                    ));
                }
            }
        }
        for scope in &self.claimed {
            text.push_str(&format!("CLAIM\t{}\n", escape_field(scope)));
        }
        for reg in self.registry.registrations() {
            if reg.navigation_preload_enabled || reg.navigation_preload_header != "true" {
                text.push_str(&format!(
                    "PRELOAD\t{}\t{}\t{}\n",
                    escape_field(&reg.scope),
                    u8::from(reg.navigation_preload_enabled),
                    escape_field(&reg.navigation_preload_header),
                ));
            }
            for tag in &reg.sync_tags {
                text.push_str(&format!(
                    "SYNC\t{}\t{}\n",
                    escape_field(&reg.scope),
                    escape_field(tag),
                ));
            }
        }
        for (origin, storage) in &self.caches {
            for cache in storage.caches_snapshot() {
                text.push_str(&format!(
                    "CACHE\t{}\t{}\n",
                    escape_field(origin),
                    escape_field(&cache.name),
                ));
                for (url, resp) in cache.entries_snapshot() {
                    let headers = resp
                        .headers
                        .iter()
                        .map(|(n, v)| format!("{}\u{1f}{}", escape_field(n), escape_field(v)))
                        .collect::<Vec<_>>()
                        .join("\u{1e}");
                    text.push_str(&format!(
                        "ENTRY\t{}\t{}\t{}\t{}\t{}\t{}\n",
                        escape_field(origin),
                        escape_field(&cache.name),
                        escape_field(&url),
                        resp.status,
                        headers,
                        hex_encode(&resp.body),
                    ));
                }
            }
        }
        if text.len() as u64 > MAX_SW_FILE_BYTES {
            // Should be unreachable given the aggregate budget
            // enforced on mutation/load; if some path slipped
            // past, keeping the previous loadable file beats
            // replacing it with one load refuses whole.
            return;
        }
        let tmp = dir.join("service-workers.txt.tmp");
        let target = dir.join(SERVICE_WORKERS_FILE);
        let write = (|| -> std::io::Result<()> {
            std::fs::create_dir_all(dir)?;
            // Worker scripts/caches are site data: owner-only
            // on Unix, never write through a planted tmp link.
            let _ = std::fs::remove_file(&tmp);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp)?;
            use std::io::Write as _;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, &target)
        })();
        if write.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

/// Open persistent service-worker storage under `dir`,
/// loading any existing `service-workers.txt` (corrupt or
/// over-quota lines skipped). Replaces the in-memory state.
pub fn open_service_workers(dir: &std::path::Path) -> std::io::Result<()> {
    let mut loaded = SwStore {
        dir: Some(dir.to_path_buf()),
        ..SwStore::default()
    };
    let read = (|| -> std::io::Result<String> {
        use std::io::Read as _;
        let file =
            foundation::fs::open_regular_nonblocking(&dir.join(SERVICE_WORKERS_FILE), false)?;
        let mut buf = Vec::new();
        file.take(MAX_SW_FILE_BYTES + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_SW_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "service-workers.txt exceeds the storage size bound",
            ));
        }
        String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    })();
    match read {
        Ok(text) => {
            for line in text.lines() {
                let fields: Vec<&str> = line.split('\t').collect();
                match fields.first().copied() {
                    Some("REG") if fields.len() == 7 => {
                        if loaded.registry.registrations.len() >= MAX_REGISTRATIONS
                            && !loaded
                                .registry
                                .registrations
                                .iter()
                                .any(|r| r.scope == unescape_field(fields[1]))
                        {
                            continue;
                        }
                        let scope = unescape_field(fields[1]);
                        let script_url = unescape_field(fields[2]);
                        let Ok(script_hash) = fields[3].parse::<u64>() else {
                            continue;
                        };
                        let Some(state) = state_from_name(fields[5]) else {
                            continue;
                        };
                        let source = unescape_field(fields[6]);
                        if source.len() > MAX_WORKER_SCRIPT_BYTES || !is_secure_context(&scope) {
                            continue;
                        }
                        if loaded.serialized_estimate() + escaped_len(&source) + escaped_len(&scope)
                            > MAX_SW_SERIALIZED_BYTES
                        {
                            continue;
                        }
                        loaded.registry.next_id += 1;
                        let worker = Worker {
                            id: loaded.registry.next_id,
                            script_url: script_url.clone(),
                            script_hash,
                            state,
                            script_source: source,
                        };
                        let reg = match loaded
                            .registry
                            .registrations
                            .iter_mut()
                            .find(|r| r.scope == scope)
                        {
                            Some(reg) => reg,
                            None => {
                                loaded.registry.registrations.push(Registration {
                                    scope: scope.clone(),
                                    script_url: script_url.clone(),
                                    installing: None,
                                    waiting: None,
                                    active: None,
                                    navigation_preload_enabled: false,
                                    navigation_preload_header: "true".into(),
                                    sync_tags: Vec::new(),
                                });
                                loaded.registry.registrations.last_mut().expect("pushed")
                            }
                        };
                        reg.script_url = script_url;
                        match fields[4] {
                            "installing" => reg.installing = Some(worker),
                            "waiting" => reg.waiting = Some(worker),
                            "active" => reg.active = Some(worker),
                            _ => {}
                        }
                    }
                    Some("CLAIM") if fields.len() == 2 => {
                        let scope = unescape_field(fields[1]);
                        if !loaded.claimed.contains(&scope) {
                            loaded.claimed.push(scope);
                        }
                    }
                    Some("PRELOAD") if fields.len() == 4 => {
                        let scope = unescape_field(fields[1]);
                        if let Some(reg) = loaded
                            .registry
                            .registrations
                            .iter_mut()
                            .find(|r| r.scope == scope)
                        {
                            reg.navigation_preload_enabled = fields[2] == "1";
                            let header = unescape_field(fields[3]);
                            if !header.is_empty() && header.len() <= 256 {
                                reg.navigation_preload_header = header;
                            }
                        }
                    }
                    Some("SYNC") if fields.len() == 3 => {
                        let scope = unescape_field(fields[1]);
                        let tag = unescape_field(fields[2]);
                        if let Some(reg) = loaded
                            .registry
                            .registrations
                            .iter_mut()
                            .find(|r| r.scope == scope)
                        {
                            if tag.chars().take(MAX_SYNC_TAG_CHARS + 1).count()
                                <= MAX_SYNC_TAG_CHARS
                                && reg.sync_tags.len() < MAX_SYNC_TAGS
                                && !reg.sync_tags.contains(&tag)
                            {
                                reg.sync_tags.push(tag);
                            }
                        }
                    }
                    Some("CACHE") if fields.len() == 3 => {
                        let origin = unescape_field(fields[1]);
                        let name = unescape_field(fields[2]);
                        if loaded.caches.contains_key(&origin)
                            || loaded.caches.len() < MAX_CACHE_ORIGINS
                        {
                            let _ = loaded.caches.entry(origin).or_default().open(&name);
                        }
                    }
                    Some("ENTRY") if fields.len() == 7 => {
                        let origin = unescape_field(fields[1]);
                        let name = unescape_field(fields[2]);
                        let url = unescape_field(fields[3]);
                        let Ok(status) = fields[4].parse::<u16>() else {
                            continue;
                        };
                        let headers: Vec<(String, String)> = if fields[5].is_empty() {
                            Vec::new()
                        } else {
                            fields[5]
                                .split('\u{1e}')
                                .filter_map(|pair| {
                                    let (n, v) = pair.split_once('\u{1f}')?;
                                    Some((unescape_field(n), unescape_field(v)))
                                })
                                .collect()
                        };
                        let Some(body) = hex_decode(fields[6]) else {
                            continue;
                        };
                        if !loaded.caches.contains_key(&origin)
                            && loaded.caches.len() >= MAX_CACHE_ORIGINS
                        {
                            continue;
                        }
                        if loaded.total_cache_entries() >= MAX_CACHE_ENTRIES_TOTAL {
                            continue;
                        }
                        let candidate = CachedResponse {
                            status,
                            headers: headers.clone(),
                            body: body.clone(),
                        };
                        if loaded.serialized_estimate()
                            + entry_serialized_len(&origin, &name, &url, &candidate)
                            > MAX_SW_SERIALIZED_BYTES
                        {
                            continue;
                        }
                        let storage = loaded.caches.entry(origin).or_default();
                        if storage.bytes() + body.len() > MAX_CACHE_BYTES_PER_ORIGIN
                            || storage.entry_count() >= MAX_CACHE_ENTRIES_PER_ORIGIN
                        {
                            continue;
                        }
                        if let Ok(cache) = storage.open(&name) {
                            let _ = cache.put(
                                "GET",
                                &url,
                                CachedResponse {
                                    status,
                                    headers,
                                    body,
                                },
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    *lock_sw() = loaded;
    Ok(())
}

/// Register/update in the process-wide store, retaining the
/// script source. Err when the registration cap is hit by a
/// new scope.
pub fn sw_register(
    request: &RegistrationRequest,
    script_source: String,
) -> Result<RegisterOutcome, String> {
    let mut store = lock_sw();
    let known = store
        .registry
        .registrations()
        .iter()
        .any(|r| r.scope == request.scope);
    if !known && store.registry.registrations().len() >= MAX_REGISTRATIONS {
        return Err(format!(
            "service worker registration limit reached ({MAX_REGISTRATIONS})"
        ));
    }
    if store.serialized_estimate() + escaped_len(&script_source) + escaped_len(&request.scope)
        > MAX_SW_SERIALIZED_BYTES
    {
        return Err("service worker storage budget exceeded (aggregate)".into());
    }
    let hash = hash_script(script_source.as_bytes());
    let outcome = store
        .registry
        .register_with_source(request, hash, script_source);
    store.save();
    Ok(outcome)
}

pub fn sw_install_succeeded(
    scope: &str,
    skip_waiting: bool,
    has_clients: bool,
) -> Option<WorkerState> {
    let mut store = lock_sw();
    let state = store
        .registry
        .install_succeeded(scope, skip_waiting, has_clients);
    store.save();
    state
}

pub fn sw_install_failed(scope: &str) {
    let mut store = lock_sw();
    store.registry.install_failed(scope);
    store.save();
}

pub fn sw_activate_succeeded(scope: &str) -> Option<WorkerState> {
    let mut store = lock_sw();
    let state = store.registry.activate_succeeded(scope);
    store.save();
    state
}

pub fn sw_promote_waiting(scope: &str) -> bool {
    let mut store = lock_sw();
    let promoted = store.registry.promote_waiting(scope);
    if promoted {
        store.save();
    }
    promoted
}

pub fn sw_unregister(scope: &str) -> bool {
    let mut store = lock_sw();
    let removed = store.registry.unregister(scope);
    if removed {
        store.claimed.retain(|s| s != scope);
        store.messages.retain(|m| m.scope != scope);
        store.save();
    }
    removed
}

/// Snapshot of the registration matching `url` (longest scope).
pub fn sw_registration_for_url(url: &str) -> Option<Registration> {
    lock_sw().registry.registration_for_url(url).cloned()
}

/// Snapshot of every registration (settings/agent counts and
/// the JS `getRegistrations()` surface; script source is
/// included for dispatch, never shown in UI rows).
pub fn sw_registrations() -> Vec<Registration> {
    lock_sw().registry.registrations().to_vec()
}

/// The activated worker controlling `url`, with its scope:
/// (scope, worker). `client_url` is the page issuing the
/// request: a page is controlled only when it is itself under
/// the scope (or the scope was claimed); navigations pass
/// `client_url = None` and are controlled by their target URL.
pub fn sw_controller(url: &str, client_url: Option<&str>) -> Option<(String, Worker)> {
    let store = lock_sw();
    let reg = store.registry.registration_for_url(url)?;
    let worker = reg.controller()?.clone();
    if let Some(client) = client_url {
        let client_reg = store.registry.registration_for_url(client)?;
        if client_reg.scope != reg.scope && !store.claimed.contains(&reg.scope) {
            return None;
        }
    }
    Some((reg.scope.clone(), worker))
}

pub fn sw_claim(scope: &str) {
    let mut store = lock_sw();
    if !store.claimed.iter().any(|s| s == scope) {
        store.claimed.push(scope.to_string());
        store.save();
    }
    // Already-open clients under the scope gain a controller:
    // queue `controllerchange` for each (drained by the page
    // realm at its next synchronous checkpoint, labeled).
    let client_ids: Vec<String> = store
        .clients
        .iter()
        .filter(|c| url_under_scope(&c.url, scope))
        .map(|c| c.id.clone())
        .collect();
    for client_id in client_ids {
        queue_message_locked(
            &mut store,
            &client_id,
            scope,
            "controllerchange",
            crate::message_clone::CloneGraph::undefined(),
            Vec::new(),
        );
    }
}

pub fn sw_is_claimed(scope: &str) -> bool {
    lock_sw().claimed.iter().any(|s| s == scope)
}

/// (registrations, cache origins, cache entries, cache bytes)
/// for settings/clear-data/agent counts.
pub fn sw_counts() -> (usize, usize, usize, usize) {
    let store = lock_sw();
    (
        store.registry.registrations().len(),
        store.caches.len(),
        store.caches.values().map(|s| s.entry_count()).sum(),
        store.caches.values().map(|s| s.bytes()).sum(),
    )
}

/// Clear every registration + cache (clear-data). Returns
/// (registrations removed, cache entries removed).
pub fn clear_service_workers() -> (usize, usize) {
    let mut store = lock_sw();
    let registrations = store.registry.registrations().len();
    let entries: usize = store.caches.values().map(|s| s.entry_count()).sum();
    store.registry = Registry::new();
    store.caches.clear();
    store.claimed.clear();
    store.messages.clear();
    store.save();
    (registrations, entries)
}

/// Drop one origin's registrations, caches and claims (site
/// data clearing for that origin). Returns counts removed.
pub fn clear_service_workers_for_origin(origin: &str) -> (usize, usize) {
    let mut store = lock_sw();
    let before = store.registry.registrations().len();
    store
        .registry
        .registrations
        .retain(|r| parse_absolute(&r.scope).is_none_or(|s| s.origin() != origin));
    let registrations = before - store.registry.registrations().len();
    let entries = store
        .caches
        .remove(origin)
        .map(|s| s.entry_count())
        .unwrap_or(0);
    store
        .claimed
        .retain(|scope| parse_absolute(scope).is_none_or(|s| s.origin() != origin));
    store
        .clients
        .retain(|c| parse_absolute(&c.url).is_none_or(|u| u.origin() != origin));
    store
        .messages
        .retain(|m| parse_absolute(&m.scope).is_none_or(|s| s.origin() != origin));
    store.save();
    (registrations, entries)
}

// ---- Cache Storage store ops (per origin) ----

pub fn cache_storage_open(origin: &str, name: &str) -> Result<(), String> {
    let mut store = lock_sw();
    if !store.caches.contains_key(origin) && store.caches.len() >= MAX_CACHE_ORIGINS {
        return Err(format!(
            "Cache Storage quota exceeded ({MAX_CACHE_ORIGINS} origins)"
        ));
    }
    store
        .caches
        .entry(origin.to_string())
        .or_default()
        .open(name)?;
    store.save();
    Ok(())
}

pub fn cache_storage_has(origin: &str, name: &str) -> bool {
    lock_sw().caches.get(origin).is_some_and(|s| s.has(name))
}

pub fn cache_storage_delete(origin: &str, name: &str) -> bool {
    let mut store = lock_sw();
    let deleted = store.caches.get_mut(origin).is_some_and(|s| s.delete(name));
    if deleted {
        store.save();
    }
    deleted
}

pub fn cache_storage_keys(origin: &str) -> Vec<String> {
    lock_sw()
        .caches
        .get(origin)
        .map(|s| s.names())
        .unwrap_or_default()
}

pub fn cache_storage_match(
    origin: &str,
    url: &str,
    ignore_search: bool,
    cache_name: Option<&str>,
) -> Option<CachedResponse> {
    lock_sw()
        .caches
        .get(origin)
        .and_then(|s| s.match_url(url, ignore_search, cache_name))
}

pub fn cache_match(
    origin: &str,
    name: &str,
    url: &str,
    ignore_search: bool,
) -> Option<CachedResponse> {
    lock_sw()
        .caches
        .get(origin)
        .and_then(|s| s.get(name))
        .and_then(|c| c.match_url(url, ignore_search).cloned())
}

pub fn cache_match_all(
    origin: &str,
    name: &str,
    url: Option<&str>,
    ignore_search: bool,
) -> Vec<CachedResponse> {
    lock_sw()
        .caches
        .get(origin)
        .and_then(|s| s.get(name))
        .map(|c| c.match_all(url, ignore_search))
        .unwrap_or_default()
}

/// `cache.put` with quota: per-origin bytes/entries caps are
/// enforced before storing (replacing an entry frees its old
/// bytes first).
pub fn cache_put(
    origin: &str,
    name: &str,
    method: &str,
    url: &str,
    response: CachedResponse,
) -> Result<(), String> {
    let mut store = lock_sw();
    let replaced = store
        .caches
        .get(origin)
        .map(|storage| {
            storage
                .get(name)
                .and_then(|c| c.match_url(url, false))
                .map(|old| url.len() + old.body.len())
        })
        .flatten()
        .unwrap_or(0);
    let added = url.len()
        + response.body.len()
        + response
            .headers
            .iter()
            .map(|(n, v)| n.len() + v.len())
            .sum::<usize>();
    let origin_bytes = store.caches.get(origin).map(|s| s.bytes()).unwrap_or(0);
    if origin_bytes - replaced.min(origin_bytes) + added > MAX_CACHE_BYTES_PER_ORIGIN {
        return Err("Cache Storage quota exceeded (64 MiB per origin)".into());
    }
    if replaced == 0
        && store
            .caches
            .get(origin)
            .map(|s| s.entry_count())
            .unwrap_or(0)
            >= MAX_CACHE_ENTRIES_PER_ORIGIN
    {
        return Err(format!(
            "Cache Storage quota exceeded ({MAX_CACHE_ENTRIES_PER_ORIGIN} entries per origin)"
        ));
    }
    // Aggregate bounds across origins: total entries, origin
    // count, and the serialized-file budget (hex bodies make
    // the per-origin byte cap alone exceed the load bound).
    if !store.caches.contains_key(origin) && store.caches.len() >= MAX_CACHE_ORIGINS {
        return Err(format!(
            "Cache Storage quota exceeded ({MAX_CACHE_ORIGINS} origins)"
        ));
    }
    if replaced == 0 && store.total_cache_entries() >= MAX_CACHE_ENTRIES_TOTAL {
        return Err(format!(
            "Cache Storage quota exceeded ({MAX_CACHE_ENTRIES_TOTAL} entries total)"
        ));
    }
    let replaced_serialized = store
        .caches
        .get(origin)
        .and_then(|s| s.get(name))
        .and_then(|c| c.match_url(url, false))
        .map(|old| entry_serialized_len(origin, name, url, old))
        .unwrap_or(0);
    let added_serialized = entry_serialized_len(origin, name, url, &response);
    if store.serialized_estimate() - replaced_serialized.min(store.serialized_estimate())
        + added_serialized
        > MAX_SW_SERIALIZED_BYTES
    {
        return Err("Cache Storage quota exceeded (aggregate storage budget)".into());
    }
    let storage = store.caches.entry(origin.to_string()).or_default();
    storage.open(name)?.put(method, url, response)?;
    store.save();
    Ok(())
}

pub fn cache_delete_entry(origin: &str, name: &str, url: &str) -> bool {
    let mut store = lock_sw();
    let deleted = store
        .caches
        .get_mut(origin)
        .and_then(|s| s.get_mut(name))
        .is_some_and(|c| c.delete(url));
    if deleted {
        store.save();
    }
    deleted
}

pub fn cache_keys(origin: &str, name: &str) -> Vec<String> {
    lock_sw()
        .caches
        .get(origin)
        .and_then(|s| s.get(name))
        .map(|c| c.keys())
        .unwrap_or_default()
}

// ---- Live clients + mailbox + sync/preload (Leap-18) ----

fn url_under_scope(url: &str, scope: &str) -> bool {
    match (parse_absolute(url), parse_absolute(scope)) {
        (Some(url), Some(scope)) => {
            url.origin() == scope.origin() && url.path.starts_with(&scope.path)
        }
        _ => false,
    }
}

fn queue_message_locked(
    store: &mut SwStore,
    client_id: &str,
    scope: &str,
    kind: &str,
    data: crate::message_clone::CloneGraph,
    ports: Vec<u64>,
) {
    // Bound per client: oldest drops first.
    while store
        .messages
        .iter()
        .filter(|m| m.client_id == client_id)
        .count()
        >= MAX_QUEUED_MESSAGES_PER_CLIENT
    {
        if let Some(index) = store.messages.iter().position(|m| m.client_id == client_id) {
            store.messages.remove(index);
        } else {
            break;
        }
    }
    store.messages.push(QueuedMessage {
        client_id: client_id.to_string(),
        scope: scope.to_string(),
        kind: kind.to_string(),
        data,
        ports,
    });
}

/// Report a document open; returns its opaque client id.
/// The newest client is focused (single-window model). At
/// the cap the oldest client is evicted (its mailbox drops).
pub fn sw_client_open(url: &str) -> String {
    let mut store = lock_sw();
    store.next_client_id += 1;
    let id = format!("crabby-client-{}", store.next_client_id);
    for client in &mut store.clients {
        client.focused = false;
    }
    store.clients.push(ClientRecord {
        id: id.clone(),
        url: url.to_string(),
        focused: true,
    });
    while store.clients.len() > MAX_CLIENTS {
        let evicted = store.clients.remove(0);
        store.messages.retain(|m| m.client_id != evicted.id);
    }
    id
}

/// Navigate an existing client (same document slot, new URL).
/// Returns false when the id is unknown (already closed).
pub fn sw_client_navigate(id: &str, url: &str) -> bool {
    let mut store = lock_sw();
    for client in &mut store.clients {
        client.focused = client.id == id;
    }
    match store.clients.iter_mut().find(|c| c.id == id) {
        Some(client) => {
            client.url = url.to_string();
            true
        }
        None => false,
    }
}

pub fn sw_client_close(id: &str) -> bool {
    let mut store = lock_sw();
    let before = store.clients.len();
    store.clients.retain(|c| c.id != id);
    store.messages.retain(|m| m.client_id != id);
    if !store.clients.iter().any(|c| c.focused) {
        if let Some(last) = store.clients.last_mut() {
            last.focused = true;
        }
    }
    store.clients.len() != before
}

pub fn sw_client_focus(id: &str) -> bool {
    let mut store = lock_sw();
    if !store.clients.iter().any(|c| c.id == id) {
        return false;
    }
    for client in &mut store.clients {
        client.focused = client.id == id;
    }
    true
}

pub fn sw_client_get(id: &str) -> Option<ClientRecord> {
    lock_sw().clients.iter().find(|c| c.id == id).cloned()
}

pub fn sw_clients() -> Vec<ClientRecord> {
    lock_sw().clients.clone()
}

/// Clients a worker for `scope` may see: documents under the
/// scope; controlled-only unless `include_uncontrolled` (a
/// client is controlled when this registration is its longest
/// scope match or the scope was claimed).
pub fn sw_clients_for_scope(scope: &str, include_uncontrolled: bool) -> Vec<ClientRecord> {
    let store = lock_sw();
    store
        .clients
        .iter()
        .filter(|client| url_under_scope(&client.url, scope))
        .filter(|client| {
            include_uncontrolled
                || store.claimed.iter().any(|s| s == scope)
                || store
                    .registry
                    .registration_for_url(&client.url)
                    .is_some_and(|reg| reg.scope == scope)
        })
        .cloned()
        .collect()
}

/// Whether any live client sits under `scope` (waiting-worker
/// promotion input; replaces the had-active proxy).
pub fn sw_has_clients(scope: &str) -> bool {
    lock_sw()
        .clients
        .iter()
        .any(|client| url_under_scope(&client.url, scope))
}

/// Scopes with a waiting worker and no live clients left:
/// ready to promote (the JS layer dispatches `activate`).
pub fn sw_scopes_ready_to_promote() -> Vec<String> {
    let store = lock_sw();
    store
        .registry
        .registrations()
        .iter()
        .filter(|reg| reg.waiting.is_some())
        .filter(|reg| {
            !store
                .clients
                .iter()
                .any(|client| url_under_scope(&client.url, &reg.scope))
        })
        .map(|reg| reg.scope.clone())
        .collect()
}

/// Queue one worker->page delivery. Err when the client is
/// gone or the payload exceeds the bound.
pub fn sw_queue_message(
    client_id: &str,
    scope: &str,
    kind: &str,
    data: crate::message_clone::CloneGraph,
    ports: Vec<u64>,
) -> Result<(), String> {
    if data.byte_size() > MAX_MESSAGE_BYTES {
        return Err(format!(
            "postMessage payload exceeds the {MAX_MESSAGE_BYTES}-byte bound"
        ));
    }
    let mut store = lock_sw();
    if !store.clients.iter().any(|c| c.id == client_id) {
        return Err("postMessage target client is closed".into());
    }
    queue_message_locked(&mut store, client_id, scope, kind, data, ports);
    Ok(())
}

/// Drain every queued delivery for one client (page realm
/// checkpoint: register/postMessage/startMessages return).
pub fn sw_take_messages(client_id: &str) -> Vec<QueuedMessage> {
    let mut store = lock_sw();
    let (taken, kept): (Vec<_>, Vec<_>) = store
        .messages
        .drain(..)
        .partition(|m| m.client_id == client_id);
    store.messages = kept;
    taken
}

pub fn sw_registration_by_scope(scope: &str) -> Option<Registration> {
    lock_sw()
        .registry
        .registrations()
        .iter()
        .find(|r| r.scope == scope)
        .cloned()
}

/// Background sync: register a tag (de-duplicated). Err on an
/// unknown scope, an over-long tag, or the tag cap.
pub fn sw_sync_register(scope: &str, tag: &str) -> Result<(), String> {
    if tag.chars().take(MAX_SYNC_TAG_CHARS + 1).count() > MAX_SYNC_TAG_CHARS {
        return Err("background sync tag is too long".into());
    }
    let mut store = lock_sw();
    let Some(reg) = store
        .registry
        .registrations
        .iter_mut()
        .find(|r| r.scope == scope)
    else {
        return Err("background sync: no such registration".into());
    };
    if !reg.sync_tags.iter().any(|t| t == tag) {
        if reg.sync_tags.len() >= MAX_SYNC_TAGS {
            return Err(format!(
                "background sync tag limit reached ({MAX_SYNC_TAGS})"
            ));
        }
        reg.sync_tags.push(tag.to_string());
    }
    store.save();
    Ok(())
}

pub fn sw_sync_tags(scope: &str) -> Vec<String> {
    lock_sw()
        .registry
        .registrations()
        .iter()
        .find(|r| r.scope == scope)
        .map(|r| r.sync_tags.clone())
        .unwrap_or_default()
}

pub fn sw_sync_remove(scope: &str, tag: &str) -> bool {
    let mut store = lock_sw();
    let removed = store
        .registry
        .registrations
        .iter_mut()
        .find(|r| r.scope == scope)
        .is_some_and(|reg| {
            let before = reg.sync_tags.len();
            reg.sync_tags.retain(|t| t != tag);
            reg.sync_tags.len() != before
        });
    if removed {
        store.save();
    }
    removed
}

/// Navigation preload state for one scope: (enabled, header).
pub fn sw_preload_state(scope: &str) -> Option<(bool, String)> {
    lock_sw()
        .registry
        .registrations()
        .iter()
        .find(|r| r.scope == scope)
        .map(|r| {
            (
                r.navigation_preload_enabled,
                r.navigation_preload_header.clone(),
            )
        })
}

pub fn sw_preload_set(
    scope: &str,
    enabled: Option<bool>,
    header: Option<&str>,
) -> Result<(), String> {
    if let Some(header) = header {
        if header.is_empty() || header.len() > 256 || header.chars().any(|c| c.is_control()) {
            return Err("navigation preload header value is invalid".into());
        }
    }
    let mut store = lock_sw();
    let Some(reg) = store
        .registry
        .registrations
        .iter_mut()
        .find(|r| r.scope == scope)
    else {
        return Err("navigation preload: no such registration".into());
    };
    if let Some(enabled) = enabled {
        reg.navigation_preload_enabled = enabled;
    }
    if let Some(header) = header {
        reg.navigation_preload_header = header.to_string();
    }
    store.save();
    Ok(())
}

/// (live clients, queued messages, pending sync tags) for
/// settings/agent counts.
pub fn sw_live_counts() -> (usize, usize, usize) {
    let store = lock_sw();
    (
        store.clients.len(),
        store.messages.len(),
        store
            .registry
            .registrations()
            .iter()
            .map(|r| r.sync_tags.len())
            .sum(),
    )
}

/// Cache names/entries/bytes for one origin (agent listing;
/// contents are never exposed).
pub fn sw_cache_summary(origin: &str) -> (Vec<String>, usize, usize) {
    let store = lock_sw();
    match store.caches.get(origin) {
        Some(storage) => (storage.names(), storage.entry_count(), storage.bytes()),
        None => (Vec::new(), 0, 0),
    }
}

/// Serializes tests that touch the process-wide store
/// (`open_service_workers` replaces it wholesale, so a
/// persistence test would wipe parallel registrations).
#[cfg(test)]
pub(crate) static SW_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chief1111_empty_allowed_scope_and_hex_decode() {
        assert_eq!(hex_decode("00ff"), Some(vec![0, 255]));
        assert_eq!(hex_decode("\u{e9}\u{e9}"), None);
        let req = validate_registration(
            "https://e.com/app/page",
            "https://e.com/app/sw.js",
            Some("https://e.com/"),
            Some(""),
        );
        assert!(req.is_err(), "{req:?}");
    }

    #[test]
    fn chief2211_allowed_scope_spec_legal_values() {
        let page = "https://e.com/app/page";
        let script = "https://e.com/app/sw.js";
        // "/app" without a trailing slash is spec-legal:
        // scope matching is a path prefix test, so it also
        // covers the "/apple/" prefix neighbour, exactly as
        // in other browsers.
        for scope in ["https://e.com/app/", "https://e.com/apple/"] {
            let ok = validate_registration(page, script, Some(scope), Some("/app")).unwrap();
            assert_eq!(ok.scope, scope);
        }
        assert_eq!(
            validate_registration(page, script, Some("https://e.com/"), Some("/app")),
            Err(SwError::ScopeTooWide)
        );
        // Relative values resolve against the script URL.
        for allowed in ["../", "..", "../..", "%2e%2e/"] {
            let ok =
                validate_registration(page, script, Some("https://e.com/"), Some(allowed)).unwrap();
            assert_eq!(ok.scope, "https://e.com/", "{allowed}");
        }
        // Same-origin absolute and protocol-relative values.
        for allowed in ["https://e.com/", "//e.com/"] {
            assert!(
                validate_registration(page, script, Some("https://e.com/"), Some(allowed)).is_ok(),
                "{allowed}"
            );
        }
        // A valid header can narrow the maximum: the default
        // scope is then too wide, a narrower one is fine.
        assert_eq!(
            validate_registration(page, script, None, Some("sub/")),
            Err(SwError::ScopeTooWide)
        );
        assert!(
            validate_registration(page, script, Some("https://e.com/app/sub/"), Some("sub/"))
                .is_ok()
        );
        // Empty/unsafe values are ignored, never honoured:
        // root scope stays refused, default scope still works.
        for allowed in [
            "",
            "   ",
            "https://evil.example/",
            "//evil.example/",
            "/?x=1",
            "/#frag",
            "\\",
            "/ app/",
        ] {
            assert_eq!(
                validate_registration(page, script, Some("https://e.com/"), Some(allowed)),
                Err(SwError::ScopeTooWide),
                "{allowed:?}"
            );
            assert!(
                validate_registration(page, script, None, Some(allowed)).is_ok(),
                "{allowed:?}"
            );
        }
    }

    fn req(scope: &str, script: &str) -> RegistrationRequest {
        RegistrationRequest {
            scope: scope.into(),
            script_url: script.into(),
        }
    }

    #[test]
    fn secure_context_rules() {
        assert!(is_secure_context("https://example.com/"));
        assert!(is_secure_context("http://localhost:8080/"));
        assert!(is_secure_context("http://127.0.0.1/"));
        assert!(!is_secure_context("http://example.com/"));
        assert!(!is_secure_context("file:///tmp/page.html"));
        assert!(!is_secure_context("data:text/html,hi"));
    }

    #[test]
    fn registration_validation_scope_rules() {
        // Default scope = script directory.
        let ok = validate_registration(
            "https://example.com/app/page.html",
            "https://example.com/app/sw.js",
            None,
            None,
        )
        .unwrap();
        assert_eq!(ok.scope, "https://example.com/app/");
        // Narrower explicit scope is fine.
        let ok = validate_registration(
            "https://example.com/app/page.html",
            "https://example.com/app/sw.js",
            Some("https://example.com/app/sub/"),
            None,
        )
        .unwrap();
        assert_eq!(ok.scope, "https://example.com/app/sub/");
        // Wider scope rejected without the header, allowed with.
        assert_eq!(
            validate_registration(
                "https://example.com/app/page.html",
                "https://example.com/app/sw.js",
                Some("https://example.com/"),
                None,
            ),
            Err(SwError::ScopeTooWide)
        );
        let ok = validate_registration(
            "https://example.com/app/page.html",
            "https://example.com/app/sw.js",
            Some("https://example.com/"),
            Some("/"),
        )
        .unwrap();
        assert_eq!(ok.scope, "https://example.com/");
        // Cross-origin script and insecure page rejected.
        assert_eq!(
            validate_registration(
                "https://example.com/",
                "https://cdn.example.com/sw.js",
                None,
                None,
            ),
            Err(SwError::CrossOriginScript)
        );
        assert_eq!(
            validate_registration(
                "http://example.com/",
                "http://example.com/sw.js",
                None,
                None,
            ),
            Err(SwError::InsecureContext)
        );
    }

    #[test]
    fn lifecycle_first_install_activates_update_waits() {
        let mut registry = Registry::new();
        let request = req("https://example.com/", "https://example.com/sw.js");
        assert_eq!(registry.register(&request, 1), RegisterOutcome::New);
        assert_eq!(
            registry.install_succeeded("https://example.com/", false, true),
            Some(WorkerState::Activating)
        );
        assert_eq!(
            registry.activate_succeeded("https://example.com/"),
            Some(WorkerState::Activated)
        );
        assert!(registry
            .controller_for_url("https://example.com/page")
            .is_some());
        // Same script: no update. Changed script: waits.
        assert_eq!(registry.register(&request, 1), RegisterOutcome::Unchanged);
        assert_eq!(registry.register(&request, 2), RegisterOutcome::Updated);
        assert_eq!(
            registry.install_succeeded("https://example.com/", false, true),
            Some(WorkerState::Waiting)
        );
        // Old worker still controls until promotion.
        assert_eq!(
            registry
                .controller_for_url("https://example.com/page")
                .unwrap()
                .script_hash,
            1
        );
        assert!(registry.promote_waiting("https://example.com/"));
        registry.activate_succeeded("https://example.com/");
        assert_eq!(
            registry
                .controller_for_url("https://example.com/page")
                .unwrap()
                .script_hash,
            2
        );
        // skipWaiting path.
        assert_eq!(registry.register(&request, 3), RegisterOutcome::Updated);
        assert_eq!(
            registry.install_succeeded("https://example.com/", true, true),
            Some(WorkerState::Activating)
        );
        assert!(registry.unregister("https://example.com/"));
        assert!(registry
            .controller_for_url("https://example.com/page")
            .is_none());
    }

    #[test]
    fn failed_first_install_removes_registration() {
        let mut registry = Registry::new();
        let request = req("https://example.com/", "https://example.com/sw.js");
        registry.register(&request, 1);
        registry.install_failed("https://example.com/");
        assert!(registry.registrations().is_empty());
    }

    #[test]
    fn longest_scope_wins_and_fetch_decision() {
        let mut registry = Registry::new();
        for (scope, script) in [
            ("https://example.com/", "https://example.com/sw.js"),
            ("https://example.com/app/", "https://example.com/app/sw.js"),
        ] {
            registry.register(&req(scope, script), 1);
            registry.install_succeeded(scope, false, false);
            registry.activate_succeeded(scope);
        }
        let reg = registry
            .registration_for_url("https://example.com/app/page")
            .unwrap();
        assert_eq!(reg.scope, "https://example.com/app/");
        match decide_fetch(&registry, "https://example.com/app/page", false) {
            FetchDecision::Intercept { scope, .. } => {
                assert_eq!(scope, "https://example.com/app/")
            }
            other => panic!("expected intercept, got {other:?}"),
        }
        // Script update fetch and insecure URLs bypass.
        assert_eq!(
            decide_fetch(&registry, "https://example.com/app/sw.js", true),
            FetchDecision::Passthrough
        );
        assert_eq!(
            decide_fetch(&registry, "http://example.com/app/page", false),
            FetchDecision::Passthrough
        );
        assert_eq!(
            decide_fetch(&registry, "https://other.example.com/", false),
            FetchDecision::Passthrough
        );
    }

    #[test]
    fn cache_put_validation_and_match() {
        let mut cache = Cache::new("v1");
        let resp = CachedResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/html".into())],
            body: b"hi".to_vec(),
        };
        assert!(cache
            .put("POST", "https://example.com/", resp.clone())
            .is_err());
        let mut partial = resp.clone();
        partial.status = 206;
        assert!(cache.put("GET", "https://example.com/", partial).is_err());
        let mut vary = resp.clone();
        vary.headers.push(("Vary".into(), "*".into()));
        assert!(cache.put("GET", "https://example.com/", vary).is_err());
        cache
            .put("GET", "https://example.com/page?v=1", resp)
            .unwrap();
        assert!(cache
            .match_url("https://example.com/page?v=1", false)
            .is_some());
        assert!(cache
            .match_url("https://example.com/page?v=2", false)
            .is_none());
        assert!(cache
            .match_url("https://example.com/page?v=2", true)
            .is_some());
        assert!(cache.delete("https://example.com/page?v=1"));
        assert!(cache.is_empty());
    }
    #[test]
    fn cache_storage_order_match_and_quota_helpers() {
        let mut storage = CacheStorage::new();
        storage.open("v1").unwrap();
        storage.open("v2").unwrap();
        assert_eq!(storage.names(), vec!["v1", "v2"]);
        let resp = CachedResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/html".into())],
            body: b"one".to_vec(),
        };
        storage
            .get_mut("v1")
            .unwrap()
            .put("GET", "https://example.com/a?x=1", resp.clone())
            .unwrap();
        storage
            .get_mut("v2")
            .unwrap()
            .put(
                "GET",
                "https://example.com/a?x=1",
                CachedResponse {
                    body: b"two".to_vec(),
                    ..resp
                },
            )
            .unwrap();
        // Oldest cache wins caches.match; cacheName narrows it.
        assert_eq!(
            storage
                .match_url("https://example.com/a?x=1", false, None)
                .unwrap()
                .body,
            b"one"
        );
        assert_eq!(
            storage
                .match_url("https://example.com/a?x=1", false, Some("v2"))
                .unwrap()
                .body,
            b"two"
        );
        assert!(storage
            .match_url("https://example.com/a?x=9", true, None)
            .is_some());
        assert!(storage.bytes() > 0);
        assert_eq!(storage.entry_count(), 2);
        assert!(storage.delete("v1"));
        assert!(!storage.has("v1"));
    }

    #[test]
    fn js_content_type_and_script_hash() {
        assert!(is_js_content_type("text/javascript; charset=utf-8"));
        assert!(is_js_content_type("Application/JavaScript"));
        assert!(!is_js_content_type("text/html"));
        assert!(!is_js_content_type(""));
        assert_eq!(hash_script(b"abc"), hash_script(b"abc"));
        assert_ne!(hash_script(b"abc"), hash_script(b"abd"));
    }

    #[test]
    fn store_roundtrip_persistence_and_clear() {
        let _guard = SW_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Unique origin/scope so parallel tests cannot collide;
        // persistence goes to a temp profile dir.
        let dir = std::env::temp_dir().join(format!(
            "crabby-sw-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        open_service_workers(&dir).unwrap();
        let request = RegistrationRequest {
            scope: "https://sw-store.example/app/".into(),
            script_url: "https://sw-store.example/app/sw.js".into(),
        };
        assert_eq!(
            sw_register(&request, "self.addEventListener('fetch',e=>{});".into()).unwrap(),
            RegisterOutcome::New
        );
        sw_install_succeeded(&request.scope, false, false);
        sw_activate_succeeded(&request.scope);
        let (scope, worker) = sw_controller("https://sw-store.example/app/page", None).unwrap();
        assert_eq!(scope, request.scope);
        assert!(worker.script_source.contains("addEventListener"));
        // Uncontrolled client outside the scope is not served.
        assert!(sw_controller(
            "https://sw-store.example/app/page",
            Some("https://sw-store.example/other/")
        )
        .is_none());
        sw_claim(&request.scope);
        assert!(sw_is_claimed(&request.scope));
        cache_put(
            "https://sw-store.example",
            "v1",
            "GET",
            "https://sw-store.example/app/offline.html",
            CachedResponse {
                status: 200,
                headers: vec![("content-type".into(), "text/html".into())],
                body: b"<h1>offline</h1>".to_vec(),
            },
        )
        .unwrap();
        // Reopen from disk: registration, claim and cache survive.
        open_service_workers(&dir).unwrap();
        assert!(sw_registration_for_url("https://sw-store.example/app/x").is_some());
        assert!(sw_is_claimed(&request.scope));
        let hit = cache_storage_match(
            "https://sw-store.example",
            "https://sw-store.example/app/offline.html",
            false,
            None,
        )
        .unwrap();
        assert_eq!(hit.body, b"<h1>offline</h1>");
        assert_eq!(cache_storage_keys("https://sw-store.example"), vec!["v1"]);
        // Origin clear drops both; other origins untouched.
        let (regs, entries) = clear_service_workers_for_origin("https://sw-store.example");
        assert_eq!((regs, entries), (1, 1));
        assert!(sw_registration_for_url("https://sw-store.example/app/x").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn clients_mailbox_sync_and_preload_roundtrip() {
        let _guard = SW_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "crabby-sw-leap18-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        open_service_workers(&dir).unwrap();
        let request = RegistrationRequest {
            scope: "https://clients.example/app/".into(),
            script_url: "https://clients.example/app/sw.js".into(),
        };
        sw_register(&request, "self.addEventListener('fetch',e=>{});".into()).unwrap();
        sw_install_succeeded(&request.scope, false, false);
        sw_activate_succeeded(&request.scope);

        // Live clients: controlled under scope, uncontrolled
        // sibling scope client only with includeUncontrolled.
        let a = sw_client_open("https://clients.example/app/page.html");
        let b = sw_client_open("https://clients.example/other/page.html");
        assert!(sw_has_clients(&request.scope));
        let controlled = sw_clients_for_scope(&request.scope, false);
        assert_eq!(controlled.len(), 1);
        assert_eq!(controlled[0].id, a);
        assert_eq!(sw_clients_for_scope(&request.scope, true).len(), 1);
        assert!(sw_client_get(&b).unwrap().focused);
        assert!(sw_client_focus(&a));
        assert!(sw_client_get(&a).unwrap().focused);
        // Claim queues controllerchange for the in-scope client.
        sw_claim(&request.scope);
        let drained = sw_take_messages(&a);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].kind, "controllerchange");
        assert!(sw_take_messages(&b).is_empty());
        // Mailbox bound + closed-client refusal.
        let graph = crate::message_clone::CloneGraph {
            root: crate::message_clone::CloneData::Str("n=1".into()),
            nodes: Vec::new(),
        };
        sw_queue_message(&a, &request.scope, "message", graph.clone(), vec![7]).unwrap();
        let taken = sw_take_messages(&a);
        assert_eq!(taken[0].data, graph);
        assert_eq!(taken[0].ports, vec![7]);
        assert!(sw_queue_message(
            "nope",
            &request.scope,
            "message",
            crate::message_clone::CloneGraph::null(),
            Vec::new()
        )
        .is_err());
        let huge = crate::message_clone::CloneGraph {
            root: crate::message_clone::CloneData::Str("x".repeat(MAX_MESSAGE_BYTES + 1)),
            nodes: Vec::new(),
        };
        assert!(sw_queue_message(&a, &request.scope, "message", huge, Vec::new()).is_err());
        // Navigate away: no longer under scope.
        assert!(sw_client_navigate(&a, "https://clients.example/away.html"));
        assert!(!sw_has_clients(&request.scope));
        assert!(sw_client_close(&a));
        assert!(sw_client_get(&b).unwrap().focused);

        // Sync tags dedupe + preload state persist across reopen;
        // clients/messages do not (in-memory by spec).
        sw_sync_register(&request.scope, "outbox").unwrap();
        sw_sync_register(&request.scope, "outbox").unwrap();
        sw_sync_register(&request.scope, "inbox").unwrap();
        assert_eq!(sw_sync_tags(&request.scope), vec!["outbox", "inbox"]);
        sw_preload_set(&request.scope, Some(true), Some("crabby-preload")).unwrap();
        assert_eq!(
            sw_preload_state(&request.scope),
            Some((true, "crabby-preload".to_string()))
        );
        assert!(sw_preload_set(&request.scope, None, Some("bad\nheader")).is_err());
        open_service_workers(&dir).unwrap();
        assert_eq!(sw_sync_tags(&request.scope), vec!["outbox", "inbox"]);
        assert_eq!(
            sw_preload_state(&request.scope),
            Some((true, "crabby-preload".to_string()))
        );
        assert!(sw_clients().is_empty());
        assert!(sw_sync_remove(&request.scope, "outbox"));
        assert_eq!(sw_sync_tags(&request.scope), vec!["inbox"]);
        let (clients, queued, tags) = sw_live_counts();
        assert_eq!((clients, queued, tags), (0, 0, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief1711_aggregate_serialized_budget_covers_hex_bodies() {
        // One origin at the per-origin body cap hex-encodes
        // past the whole-file load bound: the aggregate budget
        // must catch what the per-origin cap cannot.
        let big = CachedResponse {
            status: 200,
            headers: Vec::new(),
            body: vec![0u8; MAX_CACHE_BYTES_PER_ORIGIN],
        };
        let len = entry_serialized_len("https://a.example", "c", "https://a.example/x", &big);
        assert!(len > MAX_SW_SERIALIZED_BYTES);
        assert!(MAX_SW_SERIALIZED_BYTES < MAX_SW_FILE_BYTES as usize);
        // Estimate sums across origins, not per origin.
        let mut store = SwStore::default();
        for origin in ["https://a.example", "https://b.example"] {
            let storage = store.caches.entry(origin.into()).or_default();
            storage
                .open("c")
                .unwrap()
                .put(
                    "GET",
                    "https://x.example/",
                    CachedResponse {
                        status: 200,
                        headers: vec![("x-a".into(), "b".into())],
                        body: vec![1u8; 1000],
                    },
                )
                .unwrap();
        }
        assert_eq!(store.total_cache_entries(), 2);
        assert!(store.serialized_estimate() > 4000);
        assert!(store.serialized_estimate() < MAX_SW_SERIALIZED_BYTES);
        // Escaped-length estimate matches the real escaper.
        for text in ["plain", "a\\tb", "x\ty\nz\rw", "\\\\"] {
            assert_eq!(escaped_len(text), escape_field(text).len(), "{text:?}");
        }
    }
}
