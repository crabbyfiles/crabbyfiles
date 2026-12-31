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

/// A key run judged by folded credential category, not
/// exact whole-run equality: a stem key carrying ordinary
/// tail material (`passwords`, `token2`, `secretplain`,
/// `passworddb`, `bindpw2`) is the same label as its stem.
/// Short stems only count with a digit/plural tail, so
/// prose words that merely start with one (`author`,
/// `keyboard`, `passage`, `signal`) stand exact, as do the
/// shared prose exceptions (`monkey`, `compass`).
fn stem_key_word(run: &str) -> bool {
    if matches!(run, "compass" | "bypass" | "encompass")
        || crabby_redact::supplement::PROSE_EXCEPTION_WORDS.contains(&run)
    {
        return false;
    }
    if crabby_redact::supplement::supplement_bare_key_word(run) {
        return true;
    }
    crabby_redact::supplement::SUPPLEMENT_KEYS
        .iter()
        .any(|key| {
            if let Some(tail) = run.strip_prefix(key) {
                !tail.is_empty()
                    && (key.len() >= 5
                        || tail.chars().all(|c| c.is_ascii_digit())
                        || matches!(tail, "s" | "es"))
            } else {
                false
            }
        })
}

/// A key label word in segment position: exact key, or
/// stem with a digit/plural tail (`token2`, `passwords`).
/// An alphabetic stem tail is credential material in
/// segment position (`secretary`, `secretplain` arm,
/// flagged where the word is ordinary prose), as is a
/// compound ending in a key (`plainsecret`).
fn key_label_word(run: &str) -> bool {
    crabby_redact::supplement::SUPPLEMENT_KEYS
        .iter()
        .any(|key| {
            run == *key
                || run.strip_prefix(key).is_some_and(|tail| {
                    !tail.is_empty()
                        && (tail.chars().all(|c| c.is_ascii_digit()) || matches!(tail, "s" | "es"))
                })
        })
}

/// A supplement-key run with material behind it in the
/// token (`bindpw-…`, `authenticate=…`, `password★…`,
/// `passwords=…`): the union key set the local stage
/// lacked. A key word as an ordinary assignment value
/// (`q=password`) has no tail and does not gate.
fn key_run_with_tail(folded: &str) -> bool {
    folded_runs(folded).iter().any(|(end, run)| {
        stem_key_word(run) && folded[*end..].chars().any(|c| c.is_ascii_alphanumeric())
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
    // A long key stem prefix (`secretary`, flagged benign
    // conflict) or a compound ending in a key
    // (`plainsecret`) carries credential material; a short
    // stem inside an ordinary word (`signal`, `keystone`,
    // `pinot`, `seedling`, `passage`, `keyboard`) is prose
    // substring material, not a credential segment, and
    // stands exact.
    let key_carrying = runs.iter().any(|(_, run)| {
        crabby_redact::supplement::supplement_bare_key_word(run)
            || crabby_redact::supplement::SUPPLEMENT_KEYS
                .iter()
                .any(|key| key.len() >= 5 && run.len() > key.len() && run.starts_with(key))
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

/// Tail behind a credential label: the credential
/// category above, plus a letters-only passphrase behind
/// a label with no prose reading (`--bindpw correcthorse`,
/// `password correcthorse`). A prose topic word behind the
/// label stands by value judgement (`password rotation`,
/// `password menu`); an unlisted alphabetic word arms
/// fail-closed, pinned as a benign conflict where it is
/// ordinary prose (`password today`).
fn label_tail(segment: &str) -> bool {
    if credential_tail(segment) {
        return true;
    }
    let folded = folded(segment);
    let runs = folded_runs(&folded);
    runs.len() == 1
        && runs[0].1.len() >= 5
        && runs[0].1.chars().all(|c| c.is_ascii_alphabetic())
        && crabby_redact::supplement::generic_credential_value(segment)
}

/// A single-run credential segment (`plainsecret`,
/// `hunter2`, `report2024` in list position), as opposed
/// to a compound whose key material is a label
/// (`secret-menu` stands by its prose tail).
fn single_credential_segment(segment: &str) -> bool {
    let folded = folded(segment);
    folded_runs(&folded).len() == 1 && credential_tail(segment)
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
    if prev_bare_key {
        return SHARED_MARKER.to_string();
    }
    // The bare key segment itself stays visible; it arms
    // the segment behind it (`colleague\password\menu`).
    if bare_key_segment(segment) {
        return segment.to_string();
    }
    if single_credential_segment(segment) {
        return SHARED_MARKER.to_string();
    }
    shared_token(segment)
}

fn bare_key_segment(segment: &str) -> bool {
    let folded = folded(segment);
    let runs = folded_runs(&folded);
    runs.len() == 1 && key_label_word(runs[0].1)
}

/// Literal list delimiters in a token, judged on the
/// folded spelling before splitting: a delimiter that is
/// part of an encoded spelling (`&equals;`, `&#61;`,
/// `%26`) is joiner material the folded view spells, not
/// a list boundary, so entity spellings judge as their
/// literal twins instead of being split apart first.
fn item_delimiters(token: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < token.len() {
        let rest = &token[pos..];
        if let Some((_, used)) = crabby_redact::supplement::encoded_char_at(rest) {
            if used > 1 {
                pos += used;
                continue;
            }
        }
        if let Some((_, used)) = truncated_entity_at(rest) {
            // A truncated entity spelling is joiner
            // material, not a list boundary
            // (`bindpw&equalsmenu` stands benign,
            // `bindpw&equalsplainsecret` arms its tail).
            pos += used;
            continue;
        }
        let c = rest.chars().next().unwrap_or('\0');
        if matches!(c, '&' | ';' | ',' | '|') {
            out.push(pos);
        }
        pos += c.len_utf8();
    }
    out
}

/// Locate a folded run in the original spelling (the tail
/// of an encoded separator is usually literal:
/// `bindpw%2fplainsecret`, `bindpw&equals;plainsecret`),
/// so only that run is replaced and benign neighbours
/// behind it stand exact.
fn locate_run(token: &str, run: &str, after: usize) -> Option<(usize, usize)> {
    let lower = token.to_ascii_lowercase();
    if lower.len() != token.len() {
        return None;
    }
    let mut from = after.min(lower.len());
    while let Some(rel) = lower[from..].find(run) {
        let start = from + rel;
        let end = start + run.len();
        let before_ok = start == 0
            || !lower[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        let after_ok = end == lower.len()
            || !lower[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        if before_ok && after_ok {
            return Some((start, end));
        }
        from = start + 1;
    }
    None
}

/// Joined judgement on the folded view: a credential tail
/// behind a joiner of any category — ordinary separator
/// (`bindpw/plainsecret`, `bindpw@…`, `bindpw?…`),
/// identifier joiner (`colleague-plainsecret`), badge
/// (`password~…`, `colleague+…`, `colleague!…`) or an
/// encoded spelling of any of those — arms, and a
/// credential head before an ordinary/badge joiner arms
/// itself (`plainsecret/menu`, `hunter2@host`). An
/// assignment separator arms only behind a key/stem label
/// (`passwords=hunter2`, `bindpw&equals;plainsecret`), so
/// ordinary assignments stand exact (`menu=hunter2`,
/// `monkey=banana`, `api=endpoint`); a prose tail behind
/// a key stands (`secret-menu`, `password-reset`), as do
/// ordinary path/userinfo segments (`api/foo/bar`,
/// `user@example.com`, `colleague#menu`).
/// Spelling view for joined judgement: encoded spellings
/// decode layer by layer (bounded), so a double-encoded
/// or truncated spelling judges as the separator it
/// spells, not as material runs. A truncated entity name
/// (`&equalsmenu`, `&bsolplainsecret`) is joiner spelling
/// with a residue tail, judged by the same category as
/// its terminated twin (`&equals;menu` stands exact,
/// `&equalsplainsecret` arms); the entity name itself is
/// recognised through the shared spelling table, never a
/// local glyph list, and only a separator/badge glyph it
/// spells counts, so ordinary ampersand prose (`fish &
/// chips`, `&today`) is not rewritten.
/// Truncated entity spelling at the start of `rest`
/// (`&equalsmenu`, `&bsolplainsecret`): the longest
/// entity-name prefix the shared spelling table spells
/// as a separator/badge glyph, with its residue tail
/// left for judgement. Bounded name length keeps a
/// hostile alphabetic flood linear.
fn truncated_entity_at(rest: &str) -> Option<(char, usize)> {
    if !rest.starts_with('&') {
        return None;
    }
    let run_len = rest[1..]
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .map(char::len_utf8)
        .sum::<usize>();
    for name_len in (2..=run_len.min(32)).rev() {
        let name = &rest[1..1 + name_len];
        let probe = format!("&{name};");
        if let Some((decoded, used)) = crabby_redact::supplement::encoded_char_at(&probe) {
            // An unknown entity name decodes to a
            // boundary space in the shared table; only a
            // separator/badge glyph spells a joiner.
            if used == name_len + 2 && !decoded.is_alphanumeric() && !decoded.is_whitespace() {
                return Some((decoded, 1 + name_len));
            }
        }
    }
    None
}

fn spelling_view(token: &str) -> String {
    let mut view = folded(token);
    for _ in 0..4 {
        let mut out = String::with_capacity(view.len());
        let mut pos = 0;
        let mut changed = false;
        while pos < view.len() {
            let rest = &view[pos..];
            // Truncated entity first: the complete-spelling
            // decoder would otherwise consume the residue
            // tail as part of the name (`&equalsmenu`
            // spells `=` plus benign residue `menu`).
            let truncated = truncated_entity_at(rest).filter(|(_, used)| {
                !rest[*used..].starts_with(|c: char| c.is_ascii_alphabetic())
                    || !rest[1..].contains(';')
            });
            if let Some((decoded, used)) = truncated {
                out.push(decoded);
                pos += used;
                changed = true;
                continue;
            }
            if let Some((decoded, used)) = crabby_redact::supplement::encoded_char_at(rest) {
                if used > 1 {
                    out.push(decoded);
                    pos += used;
                    changed = true;
                    continue;
                }
            }
            let c = rest.chars().next().unwrap_or('\0');
            out.push(c);
            pos += c.len_utf8();
        }
        let next = folded(&out);
        if !changed || next == view {
            return next;
        }
        view = next;
    }
    view
}

fn joined_judgement(token: &str) -> Option<String> {
    let view = spelling_view(token);
    let runs = folded_runs(&view);
    if runs.len() < 2 {
        // Mark/format joiners drop out of the fold, fusing
        // the runs they join (`colleague` + variation
        // selector / combining mark + `plainsecret`): judge
        // the original runs in chain position, so the
        // credential tail arms and a benign today twin
        // stands exact, like their badge twins.
        let mut original: Vec<(usize, usize, String)> = Vec::new();
        let mut start = None;
        for (idx, c) in token.char_indices() {
            if c.is_alphanumeric() {
                if start.is_none() {
                    start = Some(idx);
                }
            } else if let Some(begin) = start.take() {
                original.push((begin, idx, folded(&token[begin..idx])));
            }
        }
        if let Some(begin) = start {
            original.push((begin, token.len(), folded(&token[begin..])));
        }
        if original.len() < 2 {
            return None;
        }
        let mut replace: Vec<&str> = Vec::new();
        for pair in original.windows(2) {
            let prev = pair[0].2.as_str();
            let next = pair[1].2.as_str();
            let sep = &token[pair[0].1..pair[1].0];
            if sep.is_empty() || sep.chars().any(|c| c.is_whitespace()) {
                continue;
            }
            if (credential_tail(next) || (stem_key_word(prev) && label_tail(next)))
                && !replace.contains(&next)
            {
                replace.push(next);
            }
            if !stem_key_word(prev) && single_credential_segment(prev) && !replace.contains(&prev) {
                replace.push(prev);
            }
        }
        if replace.is_empty() {
            return None;
        }
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for run in replace {
            match locate_run(token, run, 0) {
                Some(span) => spans.push(span),
                None => return Some(SHARED_MARKER.to_string()),
            }
        }
        spans.sort_unstable();
        spans.dedup();
        let mut out = String::with_capacity(token.len());
        let mut pos = 0;
        for (start, end) in spans {
            if start < pos {
                continue;
            }
            out.push_str(&token[pos..start]);
            out.push_str(SHARED_MARKER);
            pos = end;
        }
        out.push_str(&token[pos..]);
        return Some(out);
    }
    // (run, arm) spans to replace in the original spelling.
    let mut replace: Vec<&str> = Vec::new();
    for pair in runs.windows(2) {
        let (prev_end, prev) = pair[0];
        let (next_end, next) = pair[1];
        let next_start = next_end - next.len();
        let sep = &view[prev_end..next_start];
        if sep.is_empty() || sep.chars().any(|c| c.is_whitespace()) {
            continue;
        }
        let prev_key = stem_key_word(prev);
        let assignment = sep.chars().all(|c| matches!(c, '=' | ':'));
        let identifier = sep.chars().all(|c| matches!(c, '-' | '_' | '.'));
        // `Authorization:Custom` awaits its credential as
        // the next token whatever word occupies the scheme
        // position; the local stage owns that shape. A
        // digit-bearing value is not a scheme word and
        // arms here (`Authorization:hunter2`).
        if prev == "authorization" && assignment && next.chars().all(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        let arm_tail = if assignment {
            prev_key && label_tail(next)
        } else if identifier {
            // An exact key segment in an identifier
            // compound is label material, not a tail
            // (`x-api-key`, `db-pass`, `MYSQL_PWD` stand;
            // `colleague-plainsecret` arms its tail).
            (credential_tail(next) && !crabby_redact::supplement::SUPPLEMENT_KEYS.contains(&next))
                || (prev_key && label_tail(next))
        } else {
            credential_tail(next) || (prev_key && label_tail(next))
        };
        if arm_tail && !replace.contains(&next) {
            replace.push(next);
        }
        if !prev_key
            && !assignment
            && !identifier
            && single_credential_segment(prev)
            && !replace.contains(&prev)
        {
            replace.push(prev);
        }
    }
    if replace.is_empty() {
        return None;
    }
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for run in replace {
        match locate_run(token, run, 0) {
            Some(span) => spans.push(span),
            None if token.to_ascii_lowercase().ends_with(run) => {
                // Residue tail glued to its spelling
                // (`bindpw&equalsplainsecret`): only the
                // tail run is replaced, the spelling prefix
                // stands as written.
                spans.push((token.len() - run.len(), token.len()));
            }
            None => {
                // Encoded tail material: the shared
                // judgement spells it, or the whole token
                // collapses fail-closed rather than leak.
                let judged = crabby_redact::supplement::supplement_token(token);
                return Some(if judged != token {
                    judged
                } else {
                    SHARED_MARKER.to_string()
                });
            }
        }
    }
    spans.sort_unstable();
    spans.dedup();
    let mut out = String::with_capacity(token.len());
    let mut pos = 0;
    for (start, end) in spans {
        if start < pos {
            continue;
        }
        out.push_str(&token[pos..start]);
        out.push_str(SHARED_MARKER);
        pos = end;
    }
    out.push_str(&token[pos..]);
    Some(out)
}

/// Residue behind a marker inside one token, whatever
/// ordinary separator joins it (`[redacted]=hunter2`,
/// `[redacted]:hunter2`, `[redacted]/hunter2`,
/// `sid=[redacted]&hunter2`): a credential residue arms,
/// a benign assignment or prose neighbour stands exact
/// (`theme=dark&y=[redacted]`, `[redacted] menu` spaced).
fn marker_after(after: &str) -> String {
    if after.is_empty() {
        return String::new();
    }
    let residue = after.trim_start_matches(|c: char| !c.is_alphanumeric());
    let sep = &after[..after.len() - residue.len()];
    if !residue.is_empty()
        && !residue.contains('=')
        && (single_credential_segment(residue) || label_tail(residue))
        && folded_runs(&folded(residue)).len() == 1
    {
        return format!("{sep}{SHARED_MARKER}");
    }
    shared_token(after)
}

fn marker_before(before: &str) -> String {
    if before.is_empty() {
        return String::new();
    }
    let residue = before.trim_end_matches(|c: char| !c.is_alphanumeric());
    let sep = &before[residue.len()..];
    if !residue.is_empty()
        && !residue.contains('=')
        && single_credential_segment(residue)
        && !folded_runs(&folded(residue))
            .last()
            .is_some_and(|(_, run)| stem_key_word(run))
    {
        return format!("{SHARED_MARKER}{sep}");
    }
    shared_token(before)
}

/// Shared supplement judgement for one token, gated so
/// ordinary argv stands exact. The folded spelling judges
/// before any list splitting, item lists judge item by
/// item so benign neighbours behind a credential value
/// are restored by construction for every delimiter
/// (`bindpw-plainsecret,y=2`, `…|y=2`, `…&y=2`, `…;y=2`),
/// a marker does not shield the material around it, and
/// a backslash chain judges segment by segment.
fn shared_token(token: &str) -> String {
    if token.is_empty() || looks_like_bare_credential(token) {
        // Bare provider/JWT shapes mask whole locally.
        return token.to_string();
    }
    for marker in [SHARED_MARKER, LOCAL_MARKER] {
        if let Some(idx) = token.find(marker) {
            let (before, after) = token.split_at(idx);
            let after = &after[marker.len()..];
            return format!("{}{marker}{}", marker_before(before), marker_after(after));
        }
    }
    if token.contains("://") {
        // URL: credential material in userinfo judges even
        // without the colon shape (`https://bindpw-…@host`,
        // `https://password=…@host`,
        // `https://menu-plainsecret@host`; an ordinary
        // username stands), path
        // segments judge in chain position, and query /
        // fragment items judge item by item so a union-key
        // item arms without consuming benign parameters
        // (`#bindpw/plainsecret` like `?bindpw=…&page=2`).
        let (scheme, rest) = token.split_once("://").unwrap_or(("", token));
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        let authority = match authority.rfind('@') {
            Some(at) => {
                let (userinfo, host) = authority.split_at(at);
                if userinfo.contains(':') {
                    // `user:pass` masks locally, keeping the
                    // user recognisable.
                    authority.to_string()
                } else {
                    // Userinfo judges by the same tail
                    // category as argv/query/fragment/path:
                    // a credential compound arms its tail
                    // (`menu-plainsecret@host` like its
                    // twins), an ordinary username stands
                    // exact (`user@host`, `ada-lovelace@host`).
                    format!("{}{host}", shared_token(userinfo))
                }
            }
            None => authority.to_string(),
        };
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
                // A bare key path segment arms itself and
                // the segment behind it, as pinned
                // (`https://host/bindpw/plainsecret`,
                // `bindpw/today`). A completed credential
                // segment arms only itself: the benign
                // segment behind it stands
                // (`menu-plainsecret/today`,
                // `plainsecret/today`).
                let judged = if bare_key_segment(segment) && !prev_bare_key {
                    SHARED_MARKER.to_string()
                } else {
                    chain_segment(segment, prev_bare_key)
                };
                prev_bare_key =
                    bare_key_segment(segment) || (bare_key_label(segment) && judged == segment);
                out.push_str(&judged);
            }
            rest = after;
        }
        if !rest.is_empty() {
            // `?query` / `#fragment`: delimiter kept, items
            // judged with list neighbours restored.
            let (delim, items) = rest.split_at(1);
            out.push_str(delim);
            out.push_str(&shared_token(items));
        }
        return out;
    }
    let delimiters = item_delimiters(token);
    if !delimiters.is_empty() {
        let mut out = String::with_capacity(token.len());
        let mut pos = 0;
        let mut prev_item = "";
        for (i, &delim) in delimiters.iter().enumerate() {
            let item = &token[pos..delim];
            out.push_str(&list_item(item, prev_item, true));
            out.push_str(&token[delim..delim + 1]);
            prev_item = item;
            pos = delim + 1;
            let _ = i;
        }
        out.push_str(&list_item(&token[pos..], prev_item, false));
        return out;
    }
    if token.contains('\\') {
        let mut prev_bare_key = false;
        let mut parts = Vec::new();
        for segment in token.split('\\') {
            let judged = chain_segment(segment, prev_bare_key);
            // A completed credential segment does not arm
            // the benign segment behind it; only a label
            // segment standing as a label does.
            prev_bare_key =
                bare_key_segment(segment) || (bare_key_label(segment) && judged == segment);
            parts.push(judged);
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
            .any(|(_, run)| stem_key_word(run))
    {
        return token.to_string();
    }
    if let Some(judged) = joined_judgement(token) {
        return judged;
    }
    if key_run_with_tail(&folded) || badge_material(&folded) {
        // Bounded: the caller truncates the cmdline to the
        // display cap before this pass, so a gated token is
        // at most that long and judges once.
        return crabby_redact::supplement::supplement_token(token);
    }
    token.to_string()
}

/// One list item: a credential segment in list position
/// arms itself or behind a bare key item, a benign
/// assignment/prose neighbour stands exact.
fn list_item(item: &str, prev_item: &str, has_delimiter_after: bool) -> String {
    if item.is_empty() {
        return String::new();
    }
    if !item.contains('=')
        && single_credential_segment(item)
        && !key_label_word(&folded(item))
        && (has_delimiter_after || folded(prev_item).chars().any(|c| c.is_ascii_alphanumeric()))
    {
        return SHARED_MARKER.to_string();
    }
    if bare_key_label(prev_item) && !item.contains('=') && label_tail(item) {
        return SHARED_MARKER.to_string();
    }
    shared_token(item)
}

/// A token that is a credential key as a label, whatever
/// decoration or qualifier compound carries it
/// (`password`, `--bindpw`, `bindpw:`, `db-bindpw:`,
/// `password!`, `{password}`, `password#`). Program names
/// whose local `-p` handling owns the next token
/// (`sshpass`) are not labels here, and an assignment
/// carrying its value is not awaiting one.
fn bare_key_label(token: &str) -> bool {
    if token.contains('\\') {
        // A backslash chain segment is not a spaced label
        // for the token behind the chain.
        return false;
    }
    let base = token.rsplit('/').next().unwrap_or(token);
    if matches!(
        base,
        "sshpass" | "mysql" | "mariadb" | "mysqldump" | "mariadb-dump" | "mysqladmin"
    ) {
        return false;
    }
    let folded = folded(token);
    let runs = folded_runs(&folded);
    let Some((last_end, last)) = runs.last() else {
        return false;
    };
    // A completed credential compound is not a label
    // awaiting a value: `bindpw-plainsecret`,
    // `colleague#plainsecret` and `menu-plainsecret`
    // already carry their tail, so the ordinary word
    // behind them stands (`bindpw-plainsecret today`).
    // A label run is an exact/stem-tail key
    // (`password`, `passwords`, `secretplain`,
    // `db-bindpw:`) or a short-qualifier compound ending
    // in a key (`dbpassword`); a material prefix before
    // the key suffix (`plainsecret`) is the tail itself.
    let label_run = key_label_word(last)
        || (stem_key_word(last)
            && crabby_redact::supplement::SUPPLEMENT_KEYS
                .iter()
                .any(|key| last.starts_with(key)))
        || crabby_redact::supplement::SUPPLEMENT_KEYS
            .iter()
            .any(|key| {
                last.len() > key.len()
                    && last.len() - key.len() <= 3
                    && last.ends_with(key)
                    && crabby_redact::supplement::supplement_bare_key_word(last)
            });
    if !label_run {
        return false;
    }
    // No value material behind the key run: decoration and
    // separator material only (`bindpw:`, `password#`),
    // never an assignment value (`bindpw=hunter2`).
    !folded[*last_end..]
        .chars()
        .any(|c| c.is_ascii_alphanumeric())
}

/// A joiner atom standing alone between spaced segments,
/// judged by category whatever glyphs spell it
/// (`colleague , plainsecret`, `colleague / …`,
/// `colleague ### plainsecret`, `colleague ! …`): any
/// non-alphanumeric run joins for the tail judgement,
/// which stands benign segments exact (`fish & chips`,
/// `colleague , today`).
fn joiner_atom(token: &str) -> bool {
    // Judged on the original glyphs as well as the folded
    // spelling: the fold spells some joiners as boundary
    // material, but a spaced `,`/`/`/`:` atom is the same
    // joiner category as its badge twins.
    let folded = folded(token);
    (!folded.is_empty()
        && folded
            .chars()
            .all(|c| !c.is_alphanumeric() && !c.is_whitespace()))
        || (!token.is_empty()
            && token
                .chars()
                .all(|c| !c.is_alphanumeric() && !c.is_whitespace()))
}

/// Whatever occupies auth scheme position, judged by
/// category rather than by an alphanumeric-run shape:
/// a plain word (`Custom` like `Bearer`), a digit- or
/// symbol-bearing candidate (`Custom123`, `Custom-123`,
/// `Custom.123`, `1.2`, encoded and fullwidth twins), a
/// symbol run, or a planted marker. An alphabetic
/// scheme stands by category; any other candidate
/// stands as scheme only when a credential-category
/// token follows it, otherwise it judges as the value
/// itself, so the benign twins
/// (`Authorization:Custom123 menu`,
/// `Authorization:Custom-123 menu`) keep `menu` exact
/// without letting a lone digit-bearing value stand.
fn scheme_word(token: &str) -> bool {
    !token.is_empty() && !token.chars().any(|c| c.is_whitespace())
}

fn alphabetic_scheme(token: &str) -> bool {
    if !scheme_word(token) || credential_tail(token) {
        return false;
    }
    // Alphabetic material whatever symbol joiners spell
    // it (`Custom`, `Custom-menu`, `-Custom`, a planted
    // marker): every folded run is alphabetic. A
    // digit-bearing run is not an alphabetic scheme.
    let folded = folded(token);
    let runs = folded_runs(&folded);
    !runs.is_empty()
        && runs
            .iter()
            .all(|(_, run)| run.chars().all(|c| c.is_ascii_alphabetic()))
}

/// Scheme candidate stands, with the following token
/// judged as its credential: alphabetic by category, or
/// any other occupant of scheme position with a
/// credential-category follower.
fn scheme_stands(token: &str, next: Option<&str>) -> bool {
    alphabetic_scheme(token)
        || (scheme_word(token)
            && next.is_some_and(|next| {
                !next.starts_with('-') && !next.contains('=') && label_tail(next)
            }))
}

/// A token carrying an authorization scheme joined by
/// an assignment separator (`Authorization:Custom-123`,
/// `--authorization=Custom.123`,
/// `--header=Authorization:Custom_1`): everything
/// behind the separator is the scheme material,
/// whatever symbols it carries, judged on the folded
/// spelling so encoded and fullwidth twins judge alike.
fn authorization_scheme_token(token: &str) -> Option<String> {
    let folded = folded(token);
    let runs = folded_runs(&folded);
    // The last authorization run joined by an assignment
    // separator to non-empty scheme material.
    for (auth_end, auth) in runs.iter().rev() {
        if *auth != "authorization" {
            continue;
        }
        let rest = &folded[*auth_end..];
        let sep_len = rest
            .chars()
            .take_while(|c| matches!(c, '=' | ':'))
            .map(char::len_utf8)
            .sum::<usize>();
        if sep_len > 0 && sep_len < rest.len() {
            return Some(rest[sep_len..].to_string());
        }
    }
    None
}

fn authorization_label(token: &str) -> bool {
    let folded = folded(token);
    folded_runs(&folded)
        .last()
        .is_some_and(|(_, run)| *run == "authorization")
        && bare_key_label(token)
}

/// A planted marker in label position at the end of a
/// token (`menu=[redacted]`, `menu-[redacted]`,
/// `theme=dark&y=[redacted]`), as opposed to a completed
/// credential token carrying a marker
/// (`[redacted]hunter2`, `hunter2[redacted]`).
fn marker_label_token(token: &str) -> bool {
    for marker in [SHARED_MARKER, LOCAL_MARKER] {
        if let Some(before) = token.strip_suffix(marker) {
            if before.is_empty() {
                return false;
            }
            let separated = before
                .chars()
                .next_back()
                .is_some_and(|c| !c.is_alphanumeric());
            let folded = folded(before);
            let runs = folded_runs(&folded);
            let ordinary_label = runs
                .last()
                .is_some_and(|(_, run)| !single_credential_segment(run));
            return separated || ordinary_label;
        }
    }
    false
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
    let mut arm_next_credential_only = false;
    let mut arm_next_label_tail = false;
    let mut auth_scheme_pending = false;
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
        let prev_prev_bare_key = pos.checked_sub(2).is_some_and(|p| {
            let segment = pieces[tokens[p]].1;
            bare_key_segment(segment)
                || (bare_key_label(segment) && judged[tokens[p]].as_deref() == Some(segment))
        });
        if auth_scheme_pending {
            auth_scheme_pending = false;
            let next_token = tokens.get(pos + 1).map(|&n| pieces[n].1);
            if is_auth_scheme(token) {
                judged[idx] = Some(token.to_string());
                arm_next = true;
                continue;
            }
            if scheme_stands(token, next_token) {
                // Whatever word occupies the scheme
                // position stands; the token behind it is
                // the credential, judged by tail category
                // so a benign follower stands exact
                // (`Authorization: Custom123 hunter2` arms
                // the tail, `... Custom123 menu` keeps
                // `menu` exact and the digit-bearing
                // candidate judges as the value).
                judged[idx] = Some(token.to_string());
                arm_next_label_tail = true;
                continue;
            }
            arm_next = true;
        }
        if arm_next_credential_only {
            arm_next_credential_only = false;
            // Marker continuation by category across
            // keys: a credential tail arms behind any
            // assignment marker (`menu=[redacted]
            // plainsecret` like `sid=[redacted]
            // plainsecret`), a prose neighbour stands
            // (`theme=[redacted] dark`).
            if !token.contains('=') && !token.starts_with('-') && credential_tail(token) {
                judged[idx] = Some(SHARED_MARKER.to_string());
                quote_arm = unclosed_quote(token);
                continue;
            }
        }
        if arm_next_label_tail {
            arm_next_label_tail = false;
            if !token.contains('=') && !token.starts_with('-') && label_tail(token) {
                judged[idx] = Some(SHARED_MARKER.to_string());
                quote_arm = unclosed_quote(token);
                continue;
            }
        }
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
        let next_token = tokens.get(pos + 1).map(|&n| pieces[n].1);
        if let Some(scheme) = authorization_scheme_token(token) {
            if is_auth_scheme(&scheme) {
                judged[idx] = Some(token.to_string());
                arm_next = true;
                continue;
            }
            if next_token.is_some() && scheme_stands(&scheme, next_token) {
                // Glued scheme position judges like the
                // spaced twin, digit-bearing included;
                // the following token is the credential.
                judged[idx] = Some(token.to_string());
                arm_next_label_tail = true;
                continue;
            }
        }
        if prev_is_joiner {
            // Segment behind a spaced joiner, in chain
            // position.
            judged[idx] = Some(chain_segment(token, prev_prev_bare_key));
        } else if next_is_joiner {
            judged[idx] = Some(chain_segment(token, false));
        } else {
            judged[idx] = Some(shared_token(token));
        }
        if authorization_label(token) {
            auth_scheme_pending = true;
        } else if bare_key_label(token) {
            // Arm only a credential-category tail: an
            // ordinary topic word behind the label stands
            // (`password rotation`), a credential or
            // letters-only passphrase tail arms
            // (`password hunter2`, `--bindpw correcthorse`).
            if let Some(&next) = tokens.get(pos + 1) {
                // An assignment behind the label judges as
                // an assignment (`Cookie: session=…`), not
                // as a bare tail.
                if !pieces[next].1.contains('=') && label_tail(pieces[next].1) {
                    arm_next = true;
                }
            }
        } else if token == SHARED_MARKER || token == LOCAL_MARKER {
            // A bare planted marker must not shield a
            // credential tail behind it, while a prose
            // neighbour stands (`[redacted] hunter2` arms,
            // `[redacted] menu` stands exact). A marker in
            // credential position (`sid=[redacted] menu`)
            // arms its continuation whole, pinned below.
            arm_next_credential_only = true;
        } else if crabby_redact::supplement::supplement_marker_credential(token)
            || (token.contains(LOCAL_MARKER) && key_run_with_tail(&folded(token)))
        {
            // Marker in credential position arms its
            // continuation whole (`sid=[redacted] menu`,
            // pinned boundary).
            arm_next = true;
        } else if marker_label_token(token) {
            // Any other planted marker in label position
            // bounds its continuation by credential
            // category across keys (`menu=[redacted]
            // plainsecret`, `menu-[redacted] plainsecret`
            // arm the tail; `theme=[redacted] dark`
            // stands exact). A completed marker token
            // (`[redacted]hunter2`, `hunter2[redacted]`)
            // does not eat the word behind it.
            arm_next_credential_only = true;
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
    // Unknown auth scheme stands; the token behind it
    // masks only as a credential-category tail, so a
    // benign follower stands exact.
    let mut mask_next_credential = false;
    // `Authorization:` awaiting its scheme word: whatever
    // word occupies the scheme position stands, the token
    // behind it is the credential.
    let mut auth_pending = false;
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
    let local_tokens: Vec<&str> = bounded.split(' ').filter(|t| !t.is_empty()).collect();
    for (token_pos, token) in local_tokens.iter().enumerate() {
        let token = *token;
        let next_token = local_tokens.get(token_pos + 1).copied();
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
        if auth_pending {
            auth_pending = false;
            if is_auth_scheme(token) {
                // Known scheme swallowed, as pinned
                // (`Authorization: Bearer x` -> `Authorization: •••`).
                mask_next = true;
                continue;
            }
            if scheme_stands(token, next_token) {
                out.push(token.to_string());
                mask_next_credential = true;
                continue;
            }
            out.push("•••".to_string());
            quote_mask = unclosed_quote(token);
            continue;
        }
        if mask_next_credential {
            mask_next_credential = false;
            if !token.contains('=') && !token.starts_with('-') && label_tail(token) {
                out.push("•••".to_string());
                quote_mask = unclosed_quote(token);
                continue;
            }
            // Benign follower stands exact; fall through
            // to ordinary judgement for this token.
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
        if lower == "bearer" {
            out.push(token.to_string());
            mask_next = true;
            continue;
        }
        if lower == "authorization:" || lower == "authorization" {
            out.push(token.to_string());
            auth_pending = true;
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
                } else if key
                    .trim_matches(|c: char| !c.is_ascii_alphanumeric())
                    .eq_ignore_ascii_case("authorization")
                    && scheme_stands(value, next_token)
                {
                    out.push(format!("{key}={value}"));
                    mask_next_credential = true;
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
                    out.push(format!("{key}:{value}"));
                    mask_next = true;
                } else if name
                    .trim_matches(|c: char| !c.is_ascii_alphanumeric())
                    .eq_ignore_ascii_case("authorization")
                    && scheme_stands(value, next_token)
                {
                    // `Authorization:Custom <token>` /
                    // `Authorization:Custom123 <token>`:
                    // keep the scheme word, mask the
                    // credential-category token that follows;
                    // a benign follower stands exact.
                    out.push(format!("{key}:{value}"));
                    mask_next_credential = true;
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

    #[test]
    fn supplement2_folded_joiners_stem_label_marker_auth_url() {
        // Entity spellings judge folded before list
        // splitting, as their literal twins.
        for shape in [
            "bindpw&equals;plainsecret",
            "bindpw&hyphen;plainsecret",
            "bindpw&num;plainsecret",
            "bindpw&bsol;plainsecret",
            "colleague&num;plainsecret",
            "colleague&bsol;plainsecret",
            "bindpw&#61;plainsecret",
            "bindpw&#45;plainsecret",
            "bindpw&#35;plainsecret",
            "bindpw&#92;plainsecret",
            "bindpw%2fplainsecret",
            "bindpw%40plainsecret",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("plainsecret"), "{shape} -> {out}");
            assert!(out.contains("[redacted]"), "{shape} -> {out}");
        }
        // Ordinary-separator and badge joiners, glued and
        // spaced, judge by category; benign neighbours
        // stand exact.
        for shape in [
            "bindpw/plainsecret",
            "bindpw@plainsecret",
            "bindpw?plainsecret",
            "bindpw,plainsecret",
            "bindpw|plainsecret",
            "bindpw;plainsecret",
            "bindpw&plainsecret",
            "password~plainsecret",
            "password!plainsecret",
            "password%plainsecret",
            "colleague+plainsecret",
            "colleague!plainsecret",
            "colleague-plainsecret",
            "colleague_plainsecret",
            "colleague.plainsecret",
            "colleague/plainsecret",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("plainsecret"), "{shape} -> {out}");
        }
        for shape in [
            "colleague , plainsecret",
            "colleague / plainsecret",
            "colleague : plainsecret",
            "colleague . plainsecret",
            "colleague - plainsecret",
            "colleague _ plainsecret",
            "colleague @ plainsecret",
            "colleague ? plainsecret",
            "colleague ; plainsecret",
            "colleague | plainsecret",
            "colleague & plainsecret",
            "colleague ! plainsecret",
            "colleague $ plainsecret",
            "colleague % plainsecret",
            "colleague ### plainsecret",
            "bindpw , plainsecret",
            "bindpw / plainsecret",
            "bindpw ; plainsecret",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("plainsecret"), "{shape} -> {out}");
        }
        assert_eq!(
            redact_cmdline("app colleague , today fish & chips menu / today"),
            "app colleague , today fish & chips menu / today"
        );
        // List neighbours restore for every delimiter.
        for delim in [',', '|', '&', ';'] {
            assert_eq!(
                redact_cmdline(&format!("app bindpw-plainsecret{delim}y=2 run")),
                format!("app bindpw-[redacted]{delim}y=2 run")
            );
        }
        // Stem-tail assignment keys arm; ordinary
        // assignment labels stand exact.
        for shape in [
            "passwords=hunter2",
            "token2=hunter2",
            "secrets=hunter2",
            "bindpw2=hunter2",
            "secretplain=hunter2",
            "passworddb=hunter2",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("hunter2"), "{shape} -> {out}");
        }
        assert_eq!(
            redact_cmdline("app menu=hunter2 monkey=banana api=endpoint"),
            "app menu=hunter2 monkey=banana api=endpoint"
        );
        // Letters-only passphrase behind a union label
        // arms; a prose topic word stands.
        for shape in [
            "--bindpw correcthorse",
            "password correcthorse",
            "bindpw: correcthorse",
            "db-bindpw: correcthorse",
            "password! hunter2",
            "{password} hunter2",
            "password# hunter2",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(
                !out.contains("correcthorse") && !out.contains("hunter2"),
                "{shape} -> {out}"
            );
        }
        assert_eq!(
            redact_cmdline("app password rotation password menu"),
            "app password rotation password menu"
        );
        // Ordinary words carrying a short key substring
        // stand in chain position; digit-bearing and
        // long-stem segments arm as flagged conflicts.
        assert_eq!(
            redact_cmdline(
                "app colleague\\menu\\signal colleague\\menu\\keystone colleague\\menu\\pinot colleague\\menu\\seedling colleague\\menu\\passage colleague\\menu\\keyboard colleague\\menu\\today"
            ),
            "app colleague\\menu\\signal colleague\\menu\\keystone colleague\\menu\\pinot colleague\\menu\\seedling colleague\\menu\\passage colleague\\menu\\keyboard colleague\\menu\\today"
        );
        assert_eq!(
            redact_cmdline(
                "app colleague\\menu\\menu2024 colleague\\menu\\report2024 colleague\\menu\\secretary colleague\\menu\\plainsecret"
            ),
            "app colleague\\menu\\[redacted] colleague\\menu\\[redacted] colleague\\menu\\[redacted] colleague\\menu\\[redacted]"
        );
        // A planted marker shields no credential residue,
        // whatever separator joins it; prose neighbours
        // stand, and a marker in credential position arms
        // its continuation whole (pinned boundary:
        // `sid=[redacted] menu` arms the topic word, while
        // `password rotation` and `[redacted] menu` stand).
        for shape in [
            "[redacted]=hunter2",
            "[redacted]:hunter2",
            "[redacted]/hunter2",
            "[redacted] hunter2",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("hunter2"), "{shape} -> {out}");
        }
        assert_eq!(
            redact_cmdline("app [redacted] menu run"),
            "app [redacted] menu run"
        );
        assert_eq!(
            redact_cmdline("app sid=[redacted] menu theme=[redacted] dark"),
            "app sid=[redacted] [redacted] theme=[redacted] dark"
        );
        // Unknown auth scheme: the scheme word stands, the
        // token behind it is the credential.
        assert_eq!(
            redact_cmdline("app Authorization:Custom hunter2 run"),
            "app Authorization:Custom ••• run"
        );
        assert_eq!(
            redact_cmdline("app Authorization: Custom hunter2 run"),
            "app Authorization: Custom ••• run"
        );
        assert_eq!(
            redact_cmdline("curl -H Authorization: Bearer xyz https://x.test"),
            "curl -H Authorization: ••• https://x.test"
        );
        // URL authority and fragment judge like the query.
        assert_eq!(
            redact_cmdline("app https://bindpw-plainsecret@host/x"),
            "app https://bindpw-[redacted]@host/x"
        );
        assert_eq!(
            redact_cmdline("app https://password=hunter2@host/x"),
            "app https://password=[redacted]@host/x"
        );
        assert_eq!(
            redact_cmdline("app https://user@host/x https://ada-lovelace@host/x"),
            "app https://user@host/x https://ada-lovelace@host/x"
        );
        assert_eq!(
            redact_cmdline("app https://host/x#bindpw/plainsecret"),
            "app https://host/x#bindpw/[redacted]"
        );
        // Bounded: entity/joiner floods inside the display
        // cap judge in bounded time.
        for flood in [
            "bindpw&equals;plainsecret ".repeat(150),
            "colleague , plainsecret ".repeat(150),
            "colleague ### plainsecret ".repeat(150),
        ] {
            let start = std::time::Instant::now();
            let out = redact_cmdline(&format!("app {flood}"));
            assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
            assert!(!out.contains("plainsecret"));
            assert!(out.chars().count() <= MAX_CMDLINE_CHARS + 1);
        }
    }

    #[test]
    fn supplement3_folded_boundaries_benign_pinned() {
        // Digit-bearing auth scheme: scheme position
        // judges by category, the following token is the
        // credential, and a benign follower stands exact
        // (the digit-bearing candidate then judges as the
        // value, pinned boundary).
        for shape in [
            "Authorization:Custom123 hunter2",
            "Authorization:Custom1 plainsecret",
            "Authorization:C1 plainsecret",
            "Authorization:123 plainsecret",
            "Authorization: Custom123 hunter2",
            "--authorization=Custom123 plainsecret",
            "--header=Authorization:Custom123 plainsecret",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(
                !out.contains("hunter2") && !out.contains("plainsecret"),
                "{shape} -> {out}"
            );
            assert!(
                out.contains("Custom") || out.contains("C1") || out.contains("123"),
                "{shape} -> {out}"
            );
        }
        assert_eq!(
            redact_cmdline("app Authorization:Custom123 menu run"),
            "app Authorization:[redacted] menu run"
        );
        assert_eq!(
            redact_cmdline("app Authorization:Custom menu run"),
            "app Authorization:Custom menu run"
        );
        // URL userinfo judges by the same tail category
        // as argv/query/fragment/path; a completed
        // credential path segment does not arm the benign
        // segment behind it, a bare key segment does.
        assert_eq!(
            redact_cmdline("app https://menu-plainsecret@host/x https://menu-hunter2@host/x"),
            "app https://menu-[redacted]@host/x https://menu-[redacted]@host/x"
        );
        assert_eq!(
            redact_cmdline(
                "app https://host/menu-plainsecret/today https://host/plainsecret/today"
            ),
            "app https://host/menu-[redacted]/today https://host/[redacted]/today"
        );
        assert_eq!(
            redact_cmdline("app https://host/bindpw/today https://host/menu/today"),
            "app https://host/[redacted]/[redacted] https://host/menu/today"
        );
        // Marker continuation by category across keys;
        // a completed credential token does not eat the
        // ordinary word behind it.
        for shape in [
            "menu=[redacted] plainsecret",
            "q=[redacted] plainsecret",
            "theme=[redacted] plainsecret",
            "menu-[redacted] plainsecret",
            "sid=[redacted] plainsecret",
            "bindpw=[redacted] plainsecret",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("plainsecret"), "{shape} -> {out}");
        }
        assert_eq!(
            redact_cmdline("app theme=[redacted] dark menu=[redacted] menu"),
            "app theme=[redacted] dark menu=[redacted] menu"
        );
        assert_eq!(
            redact_cmdline(
                "app bindpw-plainsecret today colleague-plainsecret today colleague#plainsecret today bindpw&equals;plainsecret today"
            ),
            "app bindpw-[redacted] today colleague-[redacted] today colleague#[redacted] today bindpw&equals;[redacted] today"
        );
        assert_eq!(
            redact_cmdline("app bindpw-plainsecret menu --bindpw plainsecret today"),
            "app bindpw-[redacted] menu --bindpw [redacted] today"
        );
        // Combining/variation-selector joiners judge by
        // folded category; benign today twins stand.
        for joiner in ['\u{fe0f}', '\u{fe0e}', '\u{301}', '\u{34f}'] {
            let out = redact_cmdline(&format!("app colleague{joiner}plainsecret run"));
            assert!(!out.contains("plainsecret"), "{joiner:?} -> {out}");
            assert_eq!(
                redact_cmdline(&format!("app colleague{joiner}today run")),
                format!("app colleague{joiner}today run")
            );
        }
        let out = redact_cmdline("app bindpw\u{fe0f}plainsecret run");
        assert!(!out.contains("plainsecret"), "{out}");
        // Encoded benign material stands like its literal
        // twin; the credential residue twin arms.
        assert_eq!(
            redact_cmdline(
                "app bindpw&equalsmenu bindpw%26equals%3bmenu bindpw&equals;menu bindpw%3dmenu"
            ),
            "app bindpw&equalsmenu bindpw%26equals%3bmenu bindpw&equals;menu bindpw%3dmenu"
        );
        for shape in ["bindpw&equalsplainsecret", "bindpw%26equals%3bplainsecret"] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("plainsecret"), "{shape} -> {out}");
        }
        // Bounded: truncated/double-encoded spelling
        // floods inside the display cap judge in bounded
        // time.
        for flood in [
            "bindpw&equalsplainsecret ".repeat(150),
            "bindpw%26equals%3bplainsecret ".repeat(120),
            "colleague\u{fe0f}plainsecret ".repeat(150),
        ] {
            let start = std::time::Instant::now();
            let out = redact_cmdline(&format!("app {flood}"));
            assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
            assert!(!out.contains("plainsecret"));
            assert!(out.chars().count() <= MAX_CMDLINE_CHARS + 1);
        }
    }

    #[test]
    fn supplement4_scheme_category_benign_pinned() {
        // Symbol-bearing auth scheme: scheme position
        // judges by category whatever occupies it, in
        // every punctuation spelling, glued and spaced;
        // the following token is the credential and a
        // benign follower stands exact (the digit-bearing
        // candidate then judges as the value).
        for punct in "-._+/~:@'()#;=!$%^&*<>[]{},|?`\"\\".chars() {
            for shape in [
                format!("Authorization:Custom{punct}123 hunter2"),
                format!("Authorization: Custom{punct}123 hunter2"),
                format!("--authorization=Custom{punct}123 plainsecret"),
            ] {
                let out = redact_cmdline(&format!("app {shape} run"));
                assert!(
                    !out.contains("hunter2") && !out.contains("plainsecret"),
                    "{shape} -> {out}"
                );
            }
            let out = redact_cmdline(&format!("app Authorization:Custom{punct}123 menu run"));
            assert!(out.contains(" menu "), "{punct} -> {out}");
            assert!(!out.contains("123"), "{punct} -> {out}");
        }
        for shape in [
            "Authorization:C-1 plainsecret",
            "Authorization:1.2 plainsecret",
            "Authorization:Custom%2d123 hunter2",
            "Authorization:Custom\u{ff0d}123 hunter2",
            "Authorization:Custom&hyphen;123 hunter2",
            "--header=Authorization:Custom-123 plainsecret",
            "Authorization: ### hunter2",
            "Authorization:### hunter2",
            "Authorization:Custom--123 hunter2",
            "Authorization:Custom-.123 hunter2",
            "Authorization:Custom-\u{ff11}\u{ff12}\u{ff13} hunter2",
            "Authorization: [redacted] hunter2",
            "Authorization:[redacted] hunter2",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(
                !out.contains("hunter2") && !out.contains("plainsecret"),
                "{shape} -> {out}"
            );
        }
        // Benign twins stand exact: the digit-bearing
        // scheme candidate masks as the value, `menu`
        // stands; an alphabetic symbol-joined scheme
        // stands like its plain twin.
        assert_eq!(
            redact_cmdline("app Authorization:Custom-123 menu run"),
            "app Authorization:••• menu run"
        );
        // The shared stage masks the digit-bearing
        // candidate to the shared marker, which then
        // stands as planted in scheme position; `menu`
        // stands exact either way.
        assert_eq!(
            redact_cmdline("app Authorization:Custom123 menu run"),
            "app Authorization:[redacted] menu run"
        );
        assert_eq!(
            redact_cmdline("app Authorization:Custom-menu menu run"),
            "app Authorization:Custom-menu menu run"
        );
        assert_eq!(
            redact_cmdline("app Authorization:Custom-menu hunter2 run"),
            "app Authorization:Custom-menu ••• run"
        );
        assert_eq!(
            redact_cmdline("app Authorization: [redacted] menu run"),
            "app Authorization: [redacted] menu run"
        );
        // Bounded: symbol-scheme floods inside the
        // display cap judge in bounded time.
        for flood in [
            "Authorization:Custom-123 hunter2 ".repeat(120),
            "Authorization:Custom%2d123 hunter2 ".repeat(100),
        ] {
            let start = std::time::Instant::now();
            let out = redact_cmdline(&format!("app {flood}"));
            assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
            assert!(!out.contains("hunter2"));
            assert!(out.chars().count() <= MAX_CMDLINE_CHARS + 1);
        }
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
