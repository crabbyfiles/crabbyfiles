//! Leap-4 bounded-input discipline for Task Manager.
//!
//! Every byte this crate reads from disk or `/proc` is
//! untrusted: a process controls its own argv/comm, a startup
//! folder or prefs/history file can be planted or corrupted,
//! and a path checked with `metadata()` can be swapped for a
//! FIFO before `File::open` (which would then block forever).
//! The helpers here are the single funnel for those reads:
//!
//! - [`read_capped`] opens with `O_NONBLOCK` on Unix so a
//!   swapped-in FIFO/device cannot hang the sampler or the
//!   prefs load, then `fstat`s the *opened* handle (not the
//!   path) and refuses non-regular files, then reads at most
//!   `cap + 1` bytes so growth after the check is caught.
//!   Symlinks are followed deliberately: prefs/history/startup
//!   entries are the user's own files and a symlinked config
//!   (dotfiles) or autostart entry is legitimate; the atomic
//!   writers replace a destination symlink itself rather than
//!   writing through it. What is *not* trusted is the file
//!   type, size, or contents.
//! - [`truncate_chars`] bounds hostile strings (comm, argv,
//!   usernames, startup fields, agent inputs, audit details)
//!   on a char boundary with an explicit `…` marker, so a
//!   truncated value never looks complete.
//! - [`redact_cmdline`] masks credential-shaped argv values
//!   before a command line is displayed, exported, searched
//!   or handed to an agent. Cmdline-specific shapes (curl
//!   user, cookie pairs, `sshpass`/`mysql -p`, quoted values)
//!   judge locally; joined/badge/encoded key spellings, the
//!   union supplement key set, planted-marker residue and
//!   segment chains route through the shared supplement
//!   judgement in `crabby-redact`, gated per token so
//!   ordinary argv (`--author=ada`, `monkey=banana`, paths,
//!   prose) stands exact. It is a heuristic, not a proof:
//!   a secret passed positionally with no recognisable key
//!   name still shows. The grant/audit gating in `agent.rs`
//!   remains the primary control; redaction is defence in
//!   depth for the common `--token=…` shapes.

use std::path::Path;

/// Largest `/proc` system file read whole (`/proc/stat` with
/// thousands of cores is the biggest; real files are KiBs).
pub const MAX_PROC_SYSTEM_BYTES: u64 = 1024 * 1024;
/// Largest per-process `/proc/<pid>/{stat,status,io}` read.
pub const MAX_PROC_ENTRY_BYTES: u64 = 64 * 1024;
/// Largest `/proc/<pid>/cmdline` read. argv can legally be
/// megabytes; the display cap below is far smaller, and
/// reading more only to truncate it wastes the sampler's
/// 1-second budget on a hostile process.
pub const MAX_CMDLINE_BYTES: u64 = 64 * 1024;
/// Largest `/etc/passwd` read (usernames only are kept).
pub const MAX_PASSWD_BYTES: u64 = 4 * 1024 * 1024;
/// Processes kept from one `/proc` scan. Far above any real
/// desktop; a fork-bombed or hostile `/proc` cannot make the
/// snapshot (and every per-row allocation after it) unbounded.
pub const MAX_PROCESSES: usize = 16_384;
/// Directory items examined in one `/proc` scan, so a `/proc`
/// full of non-pid entries cannot stall the sampler either.
pub const MAX_PROC_DIR_ITEMS: usize = 65_536;
/// Open-fd entries counted per process. The count saturates
/// at this cap (documented in the README) rather than
/// iterating a million-entry fd directory every second.
pub const MAX_FD_COUNT: u32 = 65_536;
/// Aggregate bytes read across one whole `/proc` process
/// scan. Per-file caps alone still allow
/// `MAX_PROCESSES × (stat+status+io+cmdline)` ≈ gigabytes of
/// churn per sample; once the budget is spent, remaining
/// processes are listed from `stat` alone (cmdline/io/fd
/// degrade to unavailable) instead of being dropped.
pub const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// Display/storage caps for hostile strings.
pub const MAX_NAME_CHARS: usize = 256;
pub const MAX_USER_CHARS: usize = 256;
pub const MAX_CMDLINE_CHARS: usize = 4_096;
pub const MAX_ARG_CHARS: usize = 1_024;
pub const MAX_ARGS: usize = 256;

/// Read at most `cap` bytes of the regular file at `path`,
/// race-safely (see module docs). Oversize is an error,
/// never a silent truncation the caller might parse as whole.
pub fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK: opening a FIFO read-only otherwise
        // blocks until a writer appears. std exposes no
        // constant and there is no libc dependency (pure-Rust
        // policy), so spell the per-OS values out, matching
        // the archive crate's convention.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        opts.custom_flags(0o4000);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        opts.custom_flags(0x0004);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    // fstat the handle we actually opened: a path swap
    // between any earlier check and this open cannot smuggle
    // in a FIFO/device/socket.
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > cap {
        return Err(format!(
            "{} is {} bytes, over the {cap}-byte limit",
            path.display(),
            meta.len()
        ));
    }
    let mut bytes = Vec::new();
    // saturating: cap == u64::MAX must not overflow-panic
    // (debug) or wrap to take(0) and misreport growth.
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > cap {
        return Err(format!("{} grew past the {cap}-byte limit", path.display()));
    }
    Ok(bytes)
}

/// [`read_capped`] as UTF-8 text. Invalid UTF-8 is an error
/// (callers that want lossy text read bytes themselves).
pub fn read_capped_text(path: &Path, cap: u64) -> Result<String, String> {
    let bytes = read_capped(path, cap)?;
    String::from_utf8(bytes).map_err(|_| format!("{} is not valid UTF-8 text", path.display()))
}

/// Bound `s` to `max_chars` characters, appending `…` when
/// anything was cut so truncation is visible, never silent.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    // Bounded scan: only max_chars + 1 chars are ever examined,
    // so truncating a hostile megabyte string to a display cap
    // is O(cap), not O(input) (callers run this per row/field).
    let mut out: String = s.chars().take(max_chars.saturating_add(1)).collect();
    if out.chars().count() <= max_chars {
        return out;
    }
    out = out.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Key names whose values are credentials wherever they
/// appear as `--key=value`, `--key value`, `key=value`,
/// `KEY=value` or a `Key: value` header. Matched
/// case-insensitively against the key's `-`/`_`-separated
/// segments (see [`key_is_secret`]), so `api-token`,
/// `client_secret`, `DB_PASSWORD` and `x-api-key` all hit.
const SECRET_KEY_MARKERS: &[&str] = &[
    "token",
    "password",
    "passwd",
    "secret",
    "api-key",
    "apikey",
    "api_key",
    "access-key",
    "access_key",
    "private-key",
    "private_key",
    "credential",
    "auth",
    "authorization",
    "bearer",
    "session",
    "cookie",
    // `MYSQL_PWD`, `--pwd=`, `PGPASSFILE` is a path, not a
    // value, and does not match (segment is `pgpassfile`).
    "pwd",
    "pass",
    "passphrase",
    "signature",
    "otp",
    "totp",
    "pin",
    // Digest-auth `response=` hash in an Authorization header.
    "response",
];

fn key_is_secret(key: &str) -> bool {
    let key = key.trim_start_matches('-').to_ascii_lowercase();
    // `author`/`authority` contain "auth" and `tokenizer`
    // contains "token", but neither is a credential; require
    // the marker to appear as whole `-`/`_`-separated
    // segments. Multi-segment markers (`api-key`) must appear
    // as a contiguous run, so `x-api-key`, `X_API_KEY` and
    // `ssh-private-key` hit even though no single segment
    // equals the marker.
    // Punctuation glued to the key by quoting/JSON/URL syntax
    // (`{"password"`, `?token`, `;Password`) is not part of the
    // name: trim it per segment so those shapes still match.
    let segments: Vec<&str> = key
        .split(['-', '_', '.'])
        .map(|segment| segment.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
        .filter(|segment| !segment.is_empty())
        .collect();
    if SECRET_KEY_MARKERS.iter().any(|marker| {
        let marker_segments: Vec<&str> = marker.split(['-', '_']).collect();
        segments
            .windows(marker_segments.len())
            .any(|window| window == marker_segments.as_slice())
    }) {
        return true;
    }
    // Glued names with no separator: `PGPASSWORD`,
    // `DBPASSWD`, `clientsecret`, `accesstoken`. Suffix-only
    // (never prefix) so `tokenizer`/`secretary` stay visible,
    // and `pass` is excluded here so `compass`/`bypass` do
    // not match; bare `pass` as a whole segment above does.
    segments.iter().any(|segment| {
        ["password", "passwd", "passphrase", "token", "secret"]
            .iter()
            .any(|suffix| segment.len() > suffix.len() && segment.ends_with(suffix))
    })
}

/// Bare credential values with well-known shapes, passed
/// positionally with no key name to match on: JWTs and the
/// prefixed token formats of common providers. Prefixes are
/// specific enough that ordinary arguments do not collide.
fn looks_like_bare_credential(token: &str) -> bool {
    let token = token.trim_matches(|c: char| c == '"' || c == '\'' || c == ',' || c == ';');
    if token.starts_with("eyJ") && token.matches('.').count() == 2 {
        return token.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    }
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "sk-proj-",
        "sk-ant-",
        "AIza",
    ];
    if PREFIXES.iter().any(|prefix| token.starts_with(prefix)) && token.len() > 12 {
        return true;
    }
    // AWS access key id: AKIA + 16 upper/digits.
    token.len() == 20
        && token.starts_with("AKIA")
        && token
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Quote opened by a masked value but not yet closed:
/// `--password "hunter 2"` splits into two tokens, and
/// masking only the first would leak the rest.
fn unclosed_quote(value: &str) -> Option<char> {
    let mut chars = value.chars();
    match chars.next() {
        Some(q @ ('"' | '\'')) if value.len() < 2 || !value.ends_with(q) => Some(q),
        _ => None,
    }
}

/// Auth scheme words that precede the actual credential
/// (`Authorization: Bearer <token>`). The scheme itself is
/// not secret; the token after it is.
const AUTH_SCHEMES: &[&str] = &[
    "bearer",
    "basic",
    "token",
    "apikey",
    "api-key",
    "digest",
    "negotiate",
];

fn is_auth_scheme(value: &str) -> bool {
    let value = value.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
    AUTH_SCHEMES.contains(&value.to_ascii_lowercase().as_str())
}

/// `user:pass` (curl `--user`/`-u` value) -> `user:•••`.
/// A bare user with no colon is not a credential.
fn redact_user_pass(value: &str) -> String {
    match value.split_once(':') {
        Some((user, _pass)) => format!("{user}:•••"),
        None => value.to_string(),
    }
}

/// Semicolon connection strings (`Server=x;Password=y;`) and
/// cookie pairs: mask secret-named `k=v` segments. With
/// `mask_all`, every value is masked (Cookie header values).
fn redact_semicolon_pairs(token: &str, mask_all: bool) -> String {
    token
        .split(';')
        .map(|pair| match pair.split_once('=') {
            Some((key, _value)) if mask_all || key_is_secret(key) => {
                format!("{key}=•••")
            }
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// Shared supplement marker. Local cmdline shapes keep the
/// local `•••` marker the agent surface pins; material the
/// shared judgement arms carries the shared marker, and a
/// planted shared marker stands as planted.
const SHARED_MARKER: &str = crabby_redact::REDACTED;
const LOCAL_MARKER: &str = "•••";

fn folded(token: &str) -> String {
    crabby_redact::supplement::folded_text(token)
}

/// Alphanumeric runs of the folded view, with the byte end
/// of each run in that view.
fn folded_runs(folded: &str) -> Vec<(usize, &str)> {
    let bytes = folded.as_bytes();
    let mut runs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        runs.push((i, &folded[start..i]));
    }
    runs
}

/// A supplement-key run with material behind it in the
/// token (`bindpw-…`, `authenticate=…`, `password★…`): the
/// union key set the local stage lacked. A key word as an
/// ordinary assignment value (`q=password`) has no tail
/// and does not gate.
fn key_run_with_tail(folded: &str) -> bool {
    folded_runs(folded).iter().any(|(end, run)| {
        // Prose words whose only key material is the
        // `pass` suffix (`compass`, `bypass`) stand, like
        // the shared prose exceptions (`monkey`, `author`);
        // a compound qualifier (`dbpass=…`) still gates.
        !matches!(*run, "compass" | "bypass" | "encompass")
            && crabby_redact::supplement::supplement_bare_key_word(run)
            && folded[*end..].chars().any(|c| c.is_ascii_alphanumeric())
    })
}

/// Badge material: a punctuation/symbol glyph joining
/// material, judged on the folded view so literal,
/// percent-encoded and entity spellings gate alike. The
/// ordinary categories are not badges: assignment
/// separators, path/userinfo, query/list delimiters and
/// identifier joiners, so `monkey=banana`, `--author=ada`
/// and ordinary paths never gate.
fn badge_material(folded: &str) -> bool {
    folded.chars().any(|c| {
        !c.is_alphanumeric()
            && !c.is_whitespace()
            && !matches!(
                c,
                '=' | ':' | '/' | '@' | '?' | '&' | ';' | ',' | '|' | '-' | '_' | '.'
            )
    })
}

/// Credential tail category for a segment standing behind
/// a key, marker or chain joiner: digit-bearing generic
/// material (`hunter2`, `report2024`), a key-carrying word
/// (`plainsecret`, `secretary` in chain position, flagged
/// benign conflict), or structured material the shared
/// token judgement arms. Ordinary alphabetic segments
/// (`menu`, `today`, `file.txt`, a username in a path)
/// stand exact.
fn credential_tail(segment: &str) -> bool {
    let folded = folded(segment);
    let runs = folded_runs(&folded);
    if runs.is_empty() {
        return false;
    }
    let key_carrying = runs.iter().any(|(_, run)| {
        crabby_redact::supplement::supplement_bare_key_word(run)
            || crabby_redact::supplement::SUPPLEMENT_KEYS
                .iter()
                .any(|key| run.len() > key.len() && run.starts_with(key))
    });
    if key_carrying {
        return true;
    }
    let digit_generic = folded.chars().any(|c| c.is_ascii_digit())
        && crabby_redact::supplement::generic_credential_value(segment);
    if digit_generic {
        return true;
    }
    // Structured tail (`hunter2&y=2`, `hunter2#x`, quoted or
    // encoded spellings): the shared judgement arms it
    // where its glued twin arms.
    (badge_material(&folded) || folded.contains(['&', ';', ',', '|']))
        && crabby_redact::supplement::supplement_token(segment) != segment
}

/// One segment of a backslash chain, judged in chain
/// position: a bare key segment arms the segment behind
/// it, and a credential-category segment arms itself,
/// head/intermediate/final alike. Ordinary path segments
/// stand exact (`colleague\menu\today`, `path\to\file`).
fn chain_segment(segment: &str, prev_bare_key: bool) -> String {
    if segment.is_empty() {
        return String::new();
    }
    if prev_bare_key || credential_tail(segment) {
        return SHARED_MARKER.to_string();
    }
    shared_token(segment)
}

fn bare_key_segment(segment: &str) -> bool {
    let folded = folded(segment);
    let runs = folded_runs(&folded);
    runs.len() == 1 && crabby_redact::supplement::supplement_bare_key_word(runs[0].1)
}

/// Residue items behind a marker inside one token
/// (`sid=[redacted]&hunter2`, `…,[redacted];y=2`): a bare
/// credential item arms, a benign assignment item stands
/// exact, a credential-key assignment judges on its own.
fn marker_residue(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    let mut rest = segment;
    while !rest.is_empty() {
        let (item, sep) = match rest.find(['&', ';', ',', '|']) {
            Some(i) => (&rest[..i], &rest[i..i + 1]),
            None => (rest, ""),
        };
        if item.is_empty() {
            // Leading delimiter: the item behind it is the
            // residue.
        } else if item.contains('=') || item.contains(':') {
            out.push_str(&shared_token(item));
        } else if credential_tail(item) {
            out.push_str(SHARED_MARKER);
        } else {
            out.push_str(item);
        }
        out.push_str(sep);
        rest = &rest[item.len() + sep.len()..];
    }
    out
}

/// Shared supplement judgement for one token, gated so
/// ordinary argv stands exact. Item lists (`&`/`;`) judge
/// item by item so benign neighbours behind a credential
/// value are restored by construction
/// (`bindpw-plainsecret&y=2`, a connection string, a URL
/// query); a marker does not shield the material around
/// it; a backslash chain judges segment by segment.
fn shared_token(token: &str) -> String {
    if token.is_empty() {
        return String::new();
    }
    for marker in [SHARED_MARKER, LOCAL_MARKER] {
        if let Some(idx) = token.find(marker) {
            let (before, after) = token.split_at(idx);
            let after = &after[marker.len()..];
            // Non-marker material either side judges on its
            // own; a bare credential segment glued to the
            // marker arms (`[redacted]hunter2`,
            // `hunter2[redacted]`), benign neighbours stand
            // (`theme=dark&y=[redacted]`).
            let before_judged = if !before.is_empty()
                && !before.contains(['=', ':', '&', ';', ',', '|', '/', '\\'])
                && credential_tail(before)
            {
                SHARED_MARKER.to_string()
            } else {
                shared_token(before)
            };
            let after_judged = if after.starts_with(['&', ';', ',', '|']) {
                marker_residue(after)
            } else if !after.is_empty()
                && !after.contains(['=', ':', '&', ';', ',', '|', '/', '\\'])
                && credential_tail(after)
            {
                SHARED_MARKER.to_string()
            } else {
                shared_token(after)
            };
            return format!("{before_judged}{marker}{after_judged}");
        }
    }
    if token.contains("://") {
        // URL: userinfo and authority judge locally; path
        // segments behind a bare key segment and query /
        // fragment items judge here, so a union-key query
        // item arms without consuming benign parameters.
        let (scheme, rest) = token.split_once("://").unwrap_or(("", token));
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        let mut out = format!("{scheme}://{authority}");
        let mut rest = tail;
        if let Some(path) = rest.strip_prefix('/') {
            let path_end = path.find(['?', '#']).unwrap_or(path.len());
            let (path, after) = path.split_at(path_end);
            out.push('/');
            let mut prev_bare_key = false;
            for (i, segment) in path.split('/').enumerate() {
                if i > 0 {
                    out.push('/');
                }
                out.push_str(&chain_segment(segment, prev_bare_key));
                prev_bare_key = bare_key_segment(segment);
            }
            out.push_str(&shared_token(after));
            rest = "";
        }
        if !rest.is_empty() {
            out.push_str(&shared_token(rest));
        }
        return out;
    }
    for sep in [';', '&'] {
        if token.contains(sep) {
            return token
                .split(sep)
                .map(shared_token)
                .collect::<Vec<_>>()
                .join(&sep.to_string());
        }
    }
    if token.contains('\\') {
        let mut prev_bare_key = false;
        let mut parts = Vec::new();
        for segment in token.split('\\') {
            parts.push(chain_segment(segment, prev_bare_key));
            prev_bare_key = bare_key_segment(segment);
        }
        return parts.join("\\");
    }
    let folded = folded(token);
    // A token ending in an auth scheme behind a key
    // (`Authorization:Bearer`, `--header=Authorization:Bearer`)
    // awaits its credential as the next token; the local
    // stage owns that shape and keeps the scheme visible.
    let runs = folded_runs(&folded);
    if runs.len() >= 2
        && is_auth_scheme(runs[runs.len() - 1].1)
        && runs[..runs.len() - 1]
            .iter()
            .any(|(_, run)| crabby_redact::supplement::supplement_bare_key_word(run))
    {
        return token.to_string();
    }
    if key_run_with_tail(&folded) || badge_material(&folded) {
        // Bounded: the caller truncates the cmdline to the
        // display cap before this pass, so a gated token is
        // at most that long and judges once.
        return crabby_redact::supplement::supplement_token(token);
    }
    token.to_string()
}

/// A token that is a bare supplement key as a label:
/// optional flag dashes / quotes / a trailing assignment
/// separator around one key run (`password`, `--bindpw`,
/// `bindpw:`, `dbpassword`). Program names whose local
/// `-p` handling owns the next token (`sshpass`) are not
/// labels here.
fn bare_key_label(token: &str) -> bool {
    let base = token.rsplit('/').next().unwrap_or(token);
    if matches!(
        base,
        "sshpass" | "mysql" | "mariadb" | "mysqldump" | "mariadb-dump" | "mysqladmin"
    ) {
        return false;
    }
    let folded = folded(token);
    let runs = folded_runs(&folded);
    if runs.len() != 1
        || matches!(runs[0].1, "compass" | "bypass" | "encompass")
        || !crabby_redact::supplement::supplement_bare_key_word(runs[0].1)
    {
        return false;
    }
    // Only label decoration around the run: dashes, quotes,
    // brackets, a trailing assignment separator.
    folded.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '-' | '_' | '.' | '"' | '\'' | '[' | ']' | '(' | ')' | '=' | ':'
            )
    })
}

/// A joiner atom standing alone between spaced segments
/// (`colleague \ menu`, `colleague # plainsecret`):
/// judged by folded category, so literal, percent/entity
/// and fullwidth spellings of the same glyph join alike.
/// Ordinary punctuation atoms (`fish & chips`) join only
/// for the tail judgement, which stands benign segments.
fn joiner_atom(token: &str) -> bool {
    let folded = folded(token);
    !folded.is_empty()
        && folded.chars().count() <= 2
        && folded
            .chars()
            .all(|c| !c.is_alphanumeric() && !c.is_whitespace())
        && folded.chars().any(|c| {
            matches!(
                c,
                '\\' | '#' | '★' | '☆' | '&' | '|' | '~' | '^' | '*' | '+'
            )
        })
}

/// Gated shared supplement pass over a bounded cmdline,
/// preserving whitespace exactly. Token judgement plus
/// the spaced contexts a token alone cannot see: a bare
/// key label arms a credential tail behind it, a marker
/// in credential position arms its continuation, and a
/// spaced joiner chain judges its segments in chain
/// position. Each token judges once; the input is already
/// truncated to the display cap, so floods stay bounded.
fn shared_supplement_cmdline(bounded: &str) -> String {
    // (is_whitespace, slice) pieces, whitespace preserved.
    let mut pieces: Vec<(bool, &str)> = Vec::new();
    let mut rest = bounded;
    while !rest.is_empty() {
        let ws = rest.starts_with(|c: char| c.is_whitespace());
        let len = rest
            .char_indices()
            .find(|(_, c)| c.is_whitespace() != ws)
            .map_or(rest.len(), |(idx, _)| idx);
        pieces.push((ws, &rest[..len]));
        rest = &rest[len..];
    }
    let tokens: Vec<usize> = pieces
        .iter()
        .enumerate()
        .filter(|(_, (ws, _))| !ws)
        .map(|(i, _)| i)
        .collect();
    let mut judged: Vec<Option<String>> = vec![None; pieces.len()];
    let mut arm_next = false;
    let mut quote_arm: Option<char> = None;
    for (pos, &idx) in tokens.iter().enumerate() {
        let token = pieces[idx].1;
        if let Some(q) = quote_arm {
            judged[idx] = Some(String::new());
            if token.ends_with(q) {
                quote_arm = None;
            }
            continue;
        }
        let prev_token = pos.checked_sub(1).map(|p| pieces[tokens[p]].1);
        let next_is_joiner = tokens
            .get(pos + 1)
            .is_some_and(|&n| joiner_atom(pieces[n].1));
        let prev_is_joiner = prev_token.is_some_and(joiner_atom);
        let prev_prev_bare_key = pos
            .checked_sub(2)
            .is_some_and(|p| bare_key_label(pieces[tokens[p]].1));
        if arm_next && is_auth_scheme(token) {
            // `Authorization: Bearer <token>`: the scheme
            // word stands, the credential behind it arms.
            judged[idx] = Some(token.to_string());
            continue;
        }
        if arm_next {
            // Continuation behind a key label or a marker
            // in credential position. A benign assignment
            // or flag stands; a quoted value arms through
            // its closing token so no tail fragment leaks.
            arm_next = false;
            if !token.contains('=') && (credential_tail(token) || !token.starts_with('-')) {
                judged[idx] = Some(SHARED_MARKER.to_string());
                quote_arm = unclosed_quote(token);
                continue;
            }
        }
        if prev_is_joiner {
            // Segment behind a spaced joiner, in chain
            // position.
            judged[idx] = Some(chain_segment(token, prev_prev_bare_key));
        } else if next_is_joiner && pos > 0 && prev_token.is_some_and(joiner_atom) {
            judged[idx] = Some(chain_segment(token, false));
        } else {
            judged[idx] = Some(shared_token(token));
        }
        if bare_key_label(token) {
            // Arm only a credential-category tail: an
            // ordinary topic word behind the label stands
            // (`password rotation`), a credential tail
            // arms (`password hunter2`, `--bindpw …`).
            if let Some(&next) = tokens.get(pos + 1) {
                // An assignment behind the label judges as
                // an assignment (`Cookie: session=…`), not
                // as a bare tail.
                if !pieces[next].1.contains('=') && credential_tail(pieces[next].1) {
                    arm_next = true;
                }
            }
        } else if crabby_redact::supplement::supplement_marker_credential(token)
            || (token.contains(LOCAL_MARKER) && key_run_with_tail(&folded(token)))
        {
            arm_next = true;
        }
    }
    let mut out = String::with_capacity(bounded.len());
    for (i, (ws, piece)) in pieces.iter().enumerate() {
        if *ws {
            out.push_str(piece);
        } else if let Some(judged) = &judged[i] {
            out.push_str(judged);
        } else {
            out.push_str(piece);
        }
    }
    out
}

/// Mask credential-shaped values in a space-joined command
/// line: the gated shared supplement pass first (joined /
/// badge / encoded key spellings, the union key set,
/// planted-marker residue, segment chains), then the
/// cmdline-local stage for the shapes it owns (curl user,
/// cookie pairs, `sshpass`/`mysql -p`, quoted values, URL
/// userinfo). Benign argv stands exact; benign conflicts
/// the shared judgement arms fail-closed (a digit-bearing
/// or key-carrying segment in chain position, an ordinary
/// badge-joined credential-shaped tail, a bare tail behind
/// a marker) are pinned in the tests, not excepted.
pub fn redact_cmdline(cmdline: &str) -> String {
    let bounded = truncate_chars(cmdline, MAX_CMDLINE_CHARS);
    redact_cmdline_local(&shared_supplement_cmdline(&bounded))
}

/// Mask credential-shaped values in a space-joined command
/// line. Handles `--key=value`, `--key value`, `KEY=value`,
/// `Key: value` headers (`x-api-key: …`, `Cookie: …`),
/// `Authorization: Bearer …` / bare `Bearer …`, URL userinfo
/// (`scheme://user:pass@host`) and credential-named URL
/// query parameters (`?token=…`). The key itself is kept so
/// the shape of the invocation stays recognisable; only the
/// value becomes `•••`.
fn redact_cmdline_local(cmdline: &str) -> String {
    // Bound first: callers truncate to this cap anyway, and an
    // injected unbounded cmdline must not make redaction itself
    // allocate without limit. A cut mid-token still masks: the
    // key survives the cut or the value is gone with it.
    let bounded = truncate_chars(cmdline, MAX_CMDLINE_CHARS);
    let mut out: Vec<String> = Vec::new();
    let mut mask_next = false;
    // `--user`/`-u` next token is `user:pass`: mask only the
    // password half, keep the user recognisable.
    let mut mask_next_user_pass = false;
    // Inside a `Cookie:` header value: every pair's value is a
    // credential, named or not, until a token not ending in `;`.
    let mut cookie_mode = false;
    // Inside a quoted masked value spanning several tokens.
    let mut quote_mask: Option<char> = None;
    // A `sshpass`/`mysql`-family program seen anywhere in
    // this argv, for context-sensitive short flags
    // (`sshpass -p`, `mysql -u root -p<pass>`). Sticky: the
    // program name is not necessarily the previous token.
    let mut pass_flag_context = false;
    let mut sshpass_context = false;
    for token in bounded.split(' ') {
        if token.is_empty() {
            continue;
        }
        match token.rsplit('/').next().unwrap_or(token) {
            "sshpass" => {
                pass_flag_context = true;
                sshpass_context = true;
            }
            "mysql" | "mariadb" | "mysqldump" | "mariadb-dump" | "mysqladmin" => {
                pass_flag_context = true;
            }
            _ => {}
        }
        if let Some(q) = quote_mask {
            if token.ends_with(q) {
                quote_mask = None;
            }
            continue;
        }
        if cookie_mode {
            // Pairs may be space-separated with no `;` at all
            // (`Cookie: a=b c=d https://…`): stay in cookie
            // mode while tokens still look like pairs, stop
            // at the first token that does not.
            if token.contains('=') && !token.contains("://") && !token.starts_with('-') {
                out.push(redact_semicolon_pairs(token, true));
                continue;
            }
            cookie_mode = false;
        }
        if mask_next_user_pass {
            out.push(redact_user_pass(token));
            mask_next_user_pass = false;
            quote_mask = unclosed_quote(token.trim_start_matches(|c| c != '"' && c != '\''));
            continue;
        }
        if mask_next {
            // `Authorization: Bearer <token>`: the scheme word
            // is not the credential — swallow it and keep
            // masking so the token after it is what is hidden.
            if is_auth_scheme(token) {
                continue;
            }
            out.push("•••".to_string());
            mask_next = false;
            quote_mask = unclosed_quote(token);
            continue;
        }
        let lower = token
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != ':')
            .to_ascii_lowercase();
        if lower == "bearer" || lower == "authorization:" || lower == "authorization" {
            out.push(token.to_string());
            mask_next = true;
            continue;
        }
        // curl-style basic-auth user: `--user=user:pass`,
        // `--user user:pass`, `-u user:pass`.
        if token == "--user" || token == "-u" {
            out.push(token.to_string());
            mask_next_user_pass = true;
            continue;
        }
        if let Some(value) = token.strip_prefix("--user=") {
            out.push(format!("--user={}", redact_user_pass(value)));
            quote_mask = unclosed_quote(value.trim_start_matches(|c| c != '"' && c != '\''));
            continue;
        }
        // Attached curl user: `-uuser:pass` / `-u=user:pass`.
        if let Some(value) = token
            .strip_prefix("-u=")
            .or_else(|| token.strip_prefix("-u").filter(|v| v.contains(':')))
        {
            out.push(format!("-u{}", redact_user_pass(value)));
            continue;
        }
        // `sshpass -p <pass>` / `-p<pass>`, and the MySQL
        // family's `-p<pass>`: `-p` alone is a port flag in
        // most tools, so only these contexts mask it.
        if pass_flag_context {
            if token == "-p" && sshpass_context {
                out.push(token.to_string());
                mask_next = true;
                continue;
            }
            if let Some(value) = token.strip_prefix("-p").filter(|v| !v.is_empty()) {
                let _ = value;
                out.push("-p•••".to_string());
                continue;
            }
        }
        // Semicolon connection string in one token:
        // `Server=db;User Id=x;Password=y` — the first `=` key
        // is innocent, so handle segments before the `=` rule.
        if token.contains(';') && token.contains('=') && !token.contains("://") {
            out.push(redact_semicolon_pairs(token, false));
            continue;
        }
        if let Some((key, value)) = token.split_once('=') {
            // A `/` in the key means this is a URL or path
            // (`https://user:pass@host/?x-api-key=…`), not a
            // flag/env assignment; the URL handler below masks
            // its userinfo and query instead of only the part
            // after the first `=`.
            if !key.contains('/') && key_is_secret(key) {
                // `--authorization=Bearer <token>`: the scheme
                // word is not the credential — keep it visible
                // and mask the token that follows.
                if is_auth_scheme(value) {
                    out.push(format!("{key}={value}"));
                    mask_next = true;
                } else {
                    out.push(format!("{key}=•••"));
                    quote_mask = unclosed_quote(value);
                }
                continue;
            }
        }
        // `Authorization:Bearer` / `x-api-key:value` colon
        // form, and the `x-api-key: value` header form where
        // the colon ends the token and the value is the next
        // one. JSON-ish `{"password":"…"}` lands here too.
        if let Some((key, value)) = token.split_once(':') {
            // `--header=Authorization:Bearer`: the credential
            // name is the part after the last `=`.
            let name = key.rsplit('=').next().unwrap_or(key);
            if !key.contains('/') && key_is_secret(name) {
                if is_auth_scheme(value) {
                    // `Authorization:Bearer <token>`: keep the
                    // scheme word, mask what follows.
                    out.push(format!("{key}:{value}"));
                    mask_next = true;
                } else if value.is_empty() {
                    // `x-api-key: <value>`: the value is the
                    // next token; it becomes the `•••`. A Cookie
                    // header's whole value is credential pairs.
                    out.push(format!("{key}:"));
                    if name
                        .trim_matches(|c: char| !c.is_ascii_alphanumeric())
                        .eq_ignore_ascii_case("cookie")
                    {
                        cookie_mode = true;
                    } else {
                        mask_next = true;
                    }
                } else {
                    out.push(format!("{key}:•••"));
                    cookie_mode = value.ends_with(';')
                        && name
                            .trim_matches(|c: char| !c.is_ascii_alphanumeric())
                            .eq_ignore_ascii_case("cookie");
                }
                continue;
            }
        }
        // `--token value` / `-password value`: a bare
        // secret-named flag masks the following token.
        if token.starts_with('-') && key_is_secret(token) {
            out.push(token.to_string());
            mask_next = true;
            continue;
        }
        if looks_like_bare_credential(token) {
            out.push("•••".to_string());
        } else {
            out.push(redact_url_userinfo(token));
        }
    }
    out.join(" ")
}

/// `scheme://user:pass@host/path` → `scheme://user:•••@host/path`,
/// plus credential-named query parameters in the tail.
///
/// The authority ends at the first `/`, `?` or `#`, and the
/// userinfo within it ends at the *last* `@`: a password may
/// itself contain `@` (raw or percent-encoded), so splitting
/// on the first `@` would leak the tail of the password as
/// part of the "host". Bounding the authority first also
/// keeps an `@` or `:` in the path/query from being mistaken
/// for userinfo. A username with no password is kept as-is.
fn redact_url_userinfo(token: &str) -> String {
    let Some((scheme, rest)) = token.split_once("://") else {
        // Scheme-less `user:pass@host/db` (DSNs, rsync-style
        // targets). The colon must precede the last `@` and
        // no `/` may precede the colon, so scp-style
        // `git@host:org/repo` and plain paths stay untouched.
        if let Some(at) = token.rfind('@') {
            let (userinfo, host) = token.split_at(at);
            if let Some((user, _pass)) = userinfo.split_once(':') {
                if !user.is_empty()
                    && !user.contains('/')
                    && host.len() > 1
                    && !host[1..].starts_with('/')
                {
                    return format!("{user}:•••{host}");
                }
            }
        }
        return token.to_string();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let authority = match authority.rfind('@') {
        Some(at) => {
            let (userinfo, host) = authority.split_at(at);
            match userinfo.split_once(':') {
                // `host` still carries its leading `@`.
                Some((user, _pass)) => format!("{user}:•••{host}"),
                None => authority.to_string(),
            }
        }
        None => authority.to_string(),
    };
    format!("{scheme}://{authority}{}", redact_url_query(tail))
}

/// Mask credential-named parameters in a URL tail: query
/// (`/path?token=abc&page=2`) and fragment
/// (`/cb#access_token=abc`, the OAuth implicit flow) alike.
/// `;` is a legacy query separator and is honoured too.
fn redact_url_query(tail: &str) -> String {
    fn mask_params(params: &str) -> String {
        let mut out = String::new();
        for (i, pair) in params.split(['&', ';']).enumerate() {
            if i > 0 {
                // Separator spelling is not preserved (`;`
                // becomes `&`); the shape stays recognisable.
                out.push('&');
            }
            match pair.split_once('=') {
                Some((key, _value)) if key_is_secret(key) => {
                    out.push_str(&format!("{key}=•••"));
                }
                _ => out.push_str(pair),
            }
        }
        out
    }
    let (before_query, rest) = match tail.find('?') {
        Some(i) => tail.split_at(i + 1),
        None => ("", tail),
    };
    let (query, fragment) = match rest.find('#') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let fragment = match fragment.strip_prefix('#') {
        Some(params) if params.contains('=') => format!("#{}", mask_params(params)),
        _ => fragment.to_string(),
    };
    if before_query.is_empty() {
        // No query: `query` here is the path, untouched.
        format!("{query}{fragment}")
    } else {
        format!("{before_query}{}{fragment}", mask_params(query))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_marks_the_cut_on_a_char_boundary() {
        assert_eq!(truncate_chars("héllo", 5), "héllo");
        assert_eq!(truncate_chars("héllo wörld", 5), "héllo…");
        assert_eq!(truncate_chars("", 0), "");
        assert_eq!(truncate_chars("x", 0), "…");
    }

    #[test]
    fn redacts_common_credential_shapes() {
        assert_eq!(
            redact_cmdline("app --token=abc123 --verbose"),
            "app --token=••• --verbose"
        );
        assert_eq!(
            redact_cmdline("app --api-key abc123 run"),
            "app --api-key ••• run"
        );
        assert_eq!(
            redact_cmdline("env DB_PASSWORD=hunter2 app"),
            "env DB_PASSWORD=••• app"
        );
        assert_eq!(
            redact_cmdline("curl -H Authorization: Bearer xyz https://x.test"),
            "curl -H Authorization: ••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("git clone https://user:p4ss@host/repo.git"),
            "git clone https://user:•••@host/repo.git"
        );
        // Non-credentials survive untouched.
        assert_eq!(
            redact_cmdline("app --author=ada --output=/tmp/x"),
            "app --author=ada --output=/tmp/x"
        );
        assert_eq!(redact_cmdline(""), "");
    }

    #[test]
    fn redacts_api_key_header_and_flag_forms() {
        // Header forms: the value is the next token, or glued
        // to the colon. `x-api-key` has no single segment equal
        // to a marker, so this needs the contiguous-run match.
        assert_eq!(
            redact_cmdline("curl -H x-api-key: abc123 https://x.test"),
            "curl -H x-api-key: ••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -H X-Api-Key:abc123 https://x.test"),
            "curl -H X-Api-Key:••• https://x.test"
        );
        // Flag and env forms with a prefix on the key name.
        assert_eq!(
            redact_cmdline("app --x-api-key=abc123 run"),
            "app --x-api-key=••• run"
        );
        assert_eq!(
            redact_cmdline("app --x-api-key abc123 run"),
            "app --x-api-key ••• run"
        );
        assert_eq!(
            redact_cmdline("env X_API_KEY=abc123 app"),
            "env X_API_KEY=••• app"
        );
        assert_eq!(
            redact_cmdline("app --ssh-private-key=hunter2 run"),
            "app --ssh-private-key=••• run"
        );
        // Other header shapes whose value is the next token.
        assert_eq!(
            redact_cmdline("curl -H Cookie: session=abc123 https://x.test"),
            "curl -H Cookie: session=••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -H Authorization: Token abc123 https://x.test"),
            "curl -H Authorization: ••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl --header=Authorization:Bearer abc123 https://x.test"),
            "curl --header=Authorization:Bearer ••• https://x.test"
        );
        // Lookalike non-credentials survive untouched.
        assert_eq!(
            redact_cmdline("app --tokenizer=bert --keyboard=us --api-version=2"),
            "app --tokenizer=bert --keyboard=us --api-version=2"
        );
    }

    #[test]
    fn url_userinfo_uses_last_at_in_authority() {
        // `@` inside the password: splitting on the first `@`
        // would leak the `ss` tail as part of the host.
        assert_eq!(
            redact_cmdline("git clone https://user:p@ss@host/repo.git"),
            "git clone https://user:•••@host/repo.git"
        );
        assert_eq!(
            redact_cmdline("app https://user:p@ss@w0rd@host:8443/x"),
            "app https://user:•••@host:8443/x"
        );
        // Percent-encoded `@`/`:` in the password.
        assert_eq!(
            redact_cmdline("app https://user:p%40ss%3Aword@host/x"),
            "app https://user:•••@host/x"
        );
        // Username only, and `@`/`:` confined to the path or
        // query, are not credentials and survive untouched.
        assert_eq!(
            redact_cmdline("git clone https://user@host/repo.git"),
            "git clone https://user@host/repo.git"
        );
        assert_eq!(
            redact_cmdline("app https://host/p:q@x https://host/repo@2"),
            "app https://host/p:q@x https://host/repo@2"
        );
        // Credential-named query parameters are masked;
        // ordinary parameters and the fragment survive.
        assert_eq!(
            redact_cmdline("app https://host/x?token=abc123&page=2#frag"),
            "app https://host/x?token=•••&page=2#frag"
        );
        assert_eq!(
            redact_cmdline("app https://user:p@ss@host/x?x-api-key=abc123"),
            "app https://user:•••@host/x?x-api-key=•••"
        );
    }

    #[test]
    fn leap5_redacts_connection_cookie_json_and_fragment_shapes() {
        // Semicolon connection strings: first key is innocent.
        assert_eq!(
            redact_cmdline("app Server=db;User Id=x;Password=hunter2;Encrypt=true"),
            "app Server=db;User Id=x;Password=•••;Encrypt=true"
        );
        assert_eq!(
            redact_cmdline("env MYSQL_PWD=hunter2 app --passphrase=hunter2"),
            "env MYSQL_PWD=••• app --passphrase=•••"
        );
        // curl basic-auth user, both spellings; bare user kept.
        assert_eq!(
            redact_cmdline("curl --user=ada:hunter2 https://x.test"),
            "curl --user=ada:••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -u ada:hunter2 https://x.test"),
            "curl -u ada:••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -u ada https://x.test"),
            "curl -u ada https://x.test"
        );
        // Cookie header: every pair value masked, URL after kept.
        assert_eq!(
            redact_cmdline("curl -H Cookie: theme=dark; session=abc123 https://x.test"),
            "curl -H Cookie: theme=•••; session=••• https://x.test"
        );
        // JSON-ish and quoted shapes.
        assert_eq!(
            redact_cmdline("app {\"password\":\"hunter2\"}"),
            "app {\"password\":•••"
        );
        assert_eq!(
            redact_cmdline("app \"Bearer\" abc123"),
            "app \"Bearer\" •••"
        );
        // OAuth fragment + legacy `;` query separator.
        assert_eq!(
            redact_cmdline("app https://host/cb#access_token=abc123&state=ok"),
            "app https://host/cb#access_token=•••&state=ok"
        );
        assert_eq!(
            redact_cmdline("app https://host/x?page=2;token=abc123"),
            "app https://host/x?page=2&token=•••"
        );
        // Digest response hash.
        assert_eq!(
            redact_cmdline("curl -H Authorization: Digest username=ada, response=deadbeef"),
            "curl -H Authorization: ••• response=•••"
        );
        // Output is bounded even for an injected huge cmdline,
        // and a secret past the cut cannot leak its tail.
        let huge = format!("app {} --password=hunter2", "x".repeat(100_000));
        let out = redact_cmdline(&huge);
        assert!(
            out.chars().count() <= MAX_CMDLINE_CHARS + 1,
            "{}",
            out.len()
        );
        assert!(!out.contains("hunter2"));
    }

    #[test]
    fn resume1_redacts_glued_pass_and_attached_short_forms() {
        // Glued env names with no separator segment.
        assert_eq!(
            redact_cmdline("env PGPASSWORD=hunter2 psql"),
            "env PGPASSWORD=••• psql"
        );
        assert_eq!(
            redact_cmdline("app --pass=hunter2 --db-pass hunter2 run"),
            "app --pass=••• --db-pass ••• run"
        );
        // Attached curl user, both spellings.
        assert_eq!(
            redact_cmdline("curl -uada:hunter2 https://x.test"),
            "curl -uada:••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -u=ada:hunter2 https://x.test"),
            "curl -uada:••• https://x.test"
        );
        // sshpass / MySQL -p forms; -p stays a port elsewhere.
        assert_eq!(
            redact_cmdline("sshpass -p hunter2 ssh host"),
            "sshpass -p ••• ssh host"
        );
        assert_eq!(
            redact_cmdline("mysql -u root -phunter2 db"),
            "mysql -u root -p••• db"
        );
        assert_eq!(redact_cmdline("app -p 8080 serve"), "app -p 8080 serve");
        // Lookalikes survive.
        assert_eq!(
            redact_cmdline("app --compass=north --tokenizer=bert"),
            "app --compass=north --tokenizer=bert"
        );
    }

    #[test]
    fn resume1_redacts_quoted_cookie_and_bare_credentials() {
        // Quoted multi-word secret: no tail leak.
        assert_eq!(
            redact_cmdline("app --password \"hunter 2\" run"),
            "app --password ••• run"
        );
        assert_eq!(
            redact_cmdline("app --password=\"hunter 2\" run"),
            "app --password=••• run"
        );
        // Cookie pairs with no semicolons.
        assert_eq!(
            redact_cmdline("curl -H Cookie: session=abc theme=dark https://x.test"),
            "curl -H Cookie: session=••• theme=••• https://x.test"
        );
        // Scheme-less userinfo; scp-style target untouched.
        assert_eq!(
            redact_cmdline("app ada:hunter2@db.internal/app"),
            "app ada:•••@db.internal/app"
        );
        assert_eq!(
            redact_cmdline("git clone git@github.com:org/repo.git"),
            "git clone git@github.com:org/repo.git"
        );
        // Bare provider tokens / JWT / AWS key id.
        assert_eq!(
            redact_cmdline("app ghp_1234567890abcdef run"),
            "app ••• run"
        );
        assert_eq!(
            redact_cmdline("app eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart run"),
            "app ••• run"
        );
        assert_eq!(
            redact_cmdline("app AKIAIOSFODNN7EXAMPLE run"),
            "app ••• run"
        );
        // Signed-URL signature parameter.
        assert_eq!(
            redact_cmdline("app https://host/x?signature=abc123&page=2"),
            "app https://host/x?signature=•••&page=2"
        );
    }

    #[test]
    fn supplement_routes_shared_home_gated() {
        // Union key set and joined/badge/encoded spellings
        // the local stage leaked now arm through the shared
        // supplement judgement; benign assignment neighbours
        // behind the value stand exact.
        assert_eq!(
            redact_cmdline("app bindpw-plainsecret&y=2 run"),
            "app bindpw-[redacted]&y=2 run"
        );
        assert_eq!(
            redact_cmdline("app --bindpw=hunter2 --authenticate=hunter2 run"),
            "app --bindpw=[redacted] --authenticate=[redacted] run"
        );
        assert_eq!(
            redact_cmdline("app --bindpw hunter2 run"),
            "app --bindpw [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app password hunter2 run"),
            "app password [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app password★hunter2 bindpw%2dplainsecret run"),
            "app password★[redacted] bindpw%2d[redacted] run"
        );
        assert_eq!(
            redact_cmdline("app https://host/x?bindpw=plainsecret&page=2"),
            "app https://host/x?bindpw=[redacted]&page=2"
        );
        // Segment chains, glued and spaced: credential
        // segment arms, ordinary path segments stand.
        assert_eq!(
            redact_cmdline("app colleague\\menu\\hunter2 run"),
            "app colleague\\menu\\[redacted] run"
        );
        assert_eq!(
            redact_cmdline("app colleague \\ menu \\ hunter2 run"),
            "app colleague \\ menu \\ [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app colleague\\menu\\today path\\to\\file"),
            "app colleague\\menu\\today path\\to\\file"
        );
        assert_eq!(
            redact_cmdline("app path \\ to \\ file"),
            "app path \\ to \\ file"
        );
        // Benign argv stands exact: ordinary assignments,
        // identifier compounds, badge neighbours, prose.
        assert_eq!(
            redact_cmdline("app --author=ada --output=/tmp/x monkey=banana theme=dark menu today"),
            "app --author=ada --output=/tmp/x monkey=banana theme=dark menu today"
        );
        assert_eq!(
            redact_cmdline("app secret-menu password-reset token-ring colleague#menu fish & chips"),
            "app secret-menu password-reset token-ring colleague#menu fish & chips"
        );
        assert_eq!(
            redact_cmdline("app api/foo/bar api=endpoint /home/user/app"),
            "app api/foo/bar api=endpoint /home/user/app"
        );
        assert_eq!(
            redact_cmdline("app password rotation --compass=north"),
            "app password rotation --compass=north"
        );
    }

    #[test]
    fn supplement_marker_residue_and_benign_conflicts() {
        // A planted marker does not shield its continuation
        // or glued residue; benign marker neighbours stand.
        assert_eq!(
            redact_cmdline("app sid=[redacted] hunter2 run"),
            "app sid=[redacted] [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app --token=[redacted] hunter2 run"),
            "app --token=••• [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app sid=[redacted]&hunter2 theme=dark&y=[redacted]"),
            "app sid=[redacted]&[redacted] theme=dark&y=[redacted]"
        );
        assert_eq!(
            redact_cmdline("app [redacted]hunter2 hunter2[redacted] run"),
            "app [redacted][redacted] [redacted][redacted] run"
        );
        assert_eq!(
            redact_cmdline("app sid=[redacted] y=2 --verbose"),
            "app sid=[redacted] y=2 --verbose"
        );
        // Flagged benign conflicts, armed fail-closed in
        // chain/badge position, not excepted: digit-bearing
        // and key-carrying chain segments, an ordinary
        // badge-joined credential-shaped tail.
        assert_eq!(
            redact_cmdline("app colleague\\menu\\report2024 colleague\\menu\\secretary"),
            "app colleague\\menu\\[redacted] colleague\\menu\\[redacted]"
        );
        assert_eq!(
            redact_cmdline("app colleague#plainsecret run"),
            "app colleague#[redacted] run"
        );
        // Bounded: a gated-token / marker flood inside the
        // display cap judges in bounded time, and a huge
        // cmdline cannot pull a secret tail into the window.
        let flood = format!("app {}", "bindpw-plainsecret ".repeat(200));
        let start = std::time::Instant::now();
        let out = redact_cmdline(&flood);
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
        assert!(!out.contains("plainsecret"));
        let markers = format!("app {}", "sid=[redacted] ".repeat(200));
        let out = redact_cmdline(&markers);
        assert!(out.chars().count() <= MAX_CMDLINE_CHARS + 1);
        let huge = format!("app {} bindpw-plainsecret", "x".repeat(100_000));
        let out = redact_cmdline(&huge);
        assert!(out.chars().count() <= MAX_CMDLINE_CHARS + 1);
        assert!(!out.contains("plainsecret"));
    }

    #[cfg(unix)]
    #[test]
    fn read_capped_refuses_fifo_without_blocking_and_oversize() {
        let dir = std::env::temp_dir().join(format!("crabby-tm-bounded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        // Would hang forever on a blocking open.
        assert!(read_capped(&fifo, 1024).is_err());
        let big = dir.join("big");
        std::fs::write(&big, vec![b'x'; 2048]).unwrap();
        assert!(read_capped(&big, 1024).is_err());
        assert_eq!(read_capped(&big, 4096).unwrap().len(), 2048);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief1141_read_capped_max_cap_and_truncate_boundaries() {
        let dir = std::env::temp_dir().join(format!("chief1141-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("small.txt");
        std::fs::write(&file, b"abc").unwrap();
        // u64::MAX cap: no overflow panic, no wrap to take(0).
        assert_eq!(read_capped(&file, u64::MAX).unwrap(), b"abc");
        assert_eq!(read_capped(&file, 3).unwrap(), b"abc");
        assert!(read_capped(&file, 2).is_err());
        assert!(read_capped(&file, 0).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        // Exact-fit, one-over, zero cap, and usize::MAX cap.
        assert_eq!(truncate_chars("abcd", 4), "abcd");
        assert_eq!(truncate_chars("abcde", 4), "abcd…");
        assert_eq!(truncate_chars("a", 0), "…");
        assert_eq!(truncate_chars("", usize::MAX), "");
        assert_eq!(truncate_chars("héllo", usize::MAX), "héllo");
    }
}
