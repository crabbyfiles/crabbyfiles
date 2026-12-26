//! Offline systemd unit-file enumeration: when `systemctl` cannot
//! talk to a running systemd (container, rescue shell, offline root),
//! services are still discoverable from the unit files on disk.
//! State is honestly `Unknown` from files alone; the only runtime
//! evidence used is a unique `/proc` cmdline match against the
//! unit's `ExecStart` binary, labelled `proc-match` so nobody
//! mistakes it for systemd-reported state.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::bundle::sanitize_text;
use crate::{Backend, Service, ServiceDetail, ServiceState, Startup};

pub(crate) const MAX_UNIT_FILE_BYTES: u64 = 256 * 1024;
const MAX_UNITS: usize = 4096;
const MAX_DEPS: usize = 256;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnitFile {
    pub id: String,
    pub path: String,
    pub description: String,
    pub exec_start: String,
    pub user: String,
    pub service_type: String,
    pub restart: String,
    pub wanted_by: Vec<String>,
    pub requires: Vec<String>,
    pub wants: Vec<String>,
    pub after: Vec<String>,
    pub before: Vec<String>,
    pub conflicts: Vec<String>,
    pub masked: bool,
    pub has_install: bool,
    pub enabled_link: bool,
    /// [Socket] ListenStream/ListenDatagram/ListenSequentialPacket
    /// values, prefixed with their directive (`stream:/run/x.sock`).
    pub socket_listen: Vec<String>,
    pub socket_accept: Option<bool>,
    /// Unit a socket/timer/path triggers (`Service=`/`Unit=`), or
    /// the same-stem `.service` systemd would use by default.
    pub triggered_unit: String,
    pub timer_on_calendar: Vec<String>,
    /// Monotonic timer directives: (directive, timespan text).
    pub timer_monotonic: Vec<(String, String)>,
    pub timer_persistent: bool,
    /// [Path] triggers: (directive, path).
    pub path_triggers: Vec<(String, String)>,
    pub also: Vec<String>,
    /// [Install] Alias= names this unit can be enabled as.
    pub aliases: Vec<String>,
    /// Parse/enumeration was incomplete: a cap dropped entries,
    /// a drop-in was unreadable, the text was oversized, or a
    /// directive value was refused. Consumers (graph, proc
    /// evidence) must not present this unit as fully known.
    pub incomplete: bool,
    /// Custom argv[0] from `ExecStart=@/path/binary argv0 …`;
    /// empty when argv[0] is the binary path itself.
    pub exec_argv0: String,
    /// Every ExecStart binary (oneshot units may have several);
    /// proc-evidence ownership counts all of them, not just the
    /// last one kept in `exec_start` for display.
    pub exec_binaries: Vec<String>,
}

impl UnitFile {
    pub fn kind(&self) -> crate::units::UnitKind {
        crate::units::parse_unit_name(&self.id)
            .map(|n| n.kind)
            .unwrap_or(crate::units::UnitKind::Unknown)
    }
    /// Human summary of what activates this unit, for socket/timer/
    /// path units; empty for plain services.
    pub fn activation_summary(&self) -> String {
        use crate::units::UnitKind;
        match self.kind() {
            UnitKind::Socket => format!(
                "listens on {} -> {}",
                if self.socket_listen.is_empty() {
                    "nothing configured".to_string()
                } else {
                    self.socket_listen.join(", ")
                },
                self.triggered_unit
            ),
            UnitKind::Timer => {
                let mut when: Vec<String> = self
                    .timer_on_calendar
                    .iter()
                    .map(|c| format!("OnCalendar={c}"))
                    .collect();
                when.extend(self.timer_monotonic.iter().map(|(k, v)| format!("{k}={v}")));
                format!(
                    "{} -> {}{}",
                    if when.is_empty() {
                        "no schedule configured".to_string()
                    } else {
                        when.join(", ")
                    },
                    self.triggered_unit,
                    if self.timer_persistent {
                        " (persistent)"
                    } else {
                        ""
                    }
                )
            }
            UnitKind::Path => format!(
                "watches {} -> {}",
                if self.path_triggers.is_empty() {
                    "nothing configured".to_string()
                } else {
                    self.path_triggers
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                self.triggered_unit
            ),
            _ => String::new(),
        }
    }
    pub fn startup(&self) -> Startup {
        if self.masked {
            Startup::Masked
        } else if self.enabled_link {
            Startup::Enabled
        } else if self.has_install
            && (!self.wanted_by.is_empty() || !self.also.is_empty() || !self.aliases.is_empty())
        {
            // An [Install] section with no WantedBy/Also/Alias
            // (or one reset to empty) cannot be enabled: static,
            // not disabled.
            Startup::Disabled
        } else {
            Startup::Static
        }
    }
    pub fn to_service(&self) -> Service {
        let mut s = Service::new(&self.id, Backend::Systemd);
        s.description = self.description.clone();
        s.state = if self.masked {
            ServiceState::Stopped
        } else {
            ServiceState::Unknown
        };
        s.startup = self.startup();
        s.load_state = if self.masked { "masked" } else { "unit-file" }.into();
        s.active_state = "unknown".into();
        s.sub_state = "offline".into();
        s
    }
    pub fn to_detail(&self) -> ServiceDetail {
        ServiceDetail {
            id: self.id.clone(),
            description: self.description.clone(),
            load_state: if self.masked { "masked" } else { "unit-file" }.into(),
            active_state: "unknown".into(),
            sub_state: "offline".into(),
            unit_file_state: self.startup().label().to_ascii_lowercase(),
            exec_start: self.exec_start.clone(),
            fragment_path: self.path.clone(),
            user: self.user.clone(),
            requires: self.requires.clone(),
            wants: self.wants.clone(),
            after: self.after.clone(),
            before: self.before.clone(),
            conflicts: self.conflicts.clone(),
            ..Default::default()
        }
    }
}

/// `(names, incomplete)`: incomplete when the cap dropped a
/// valid name or a token was not a plausible unit id at all —
/// either way the parsed list is not the unit's whole list.
fn split_list(v: &str) -> (Vec<String>, bool) {
    // Dependency names must be plausible unit ids: `..`, `.`, `@`,
    // `:` alone passed the old character filter and entered the
    // graph as phantom dependencies. De-duplicated as well.
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    let mut incomplete = false;
    // ASCII space/tab are systemd's separators; an NBSP-joined
    // token is one invalid name and mints no dependencies.
    for s in v.split([' ', '\t']) {
        if s.is_empty() {
            continue;
        }
        if !s.contains('.') || crate::validate_service_id(s).is_err() {
            incomplete = true;
            continue;
        }
        if !seen.insert(s) {
            continue;
        }
        if out.len() >= MAX_DEPS {
            incomplete = true;
            break;
        }
        out.push(s.to_string());
    }
    (out, incomplete)
}

/// Redact credential-looking ExecStart arguments before display:
/// unit files routinely carry `--password=...` / `--token ...`.
/// Environment= lines are never parsed at all.
/// Free-text variant: `redact_exec` normalises whitespace and
/// strips format chars, which would mangle ordinary display
/// text (CSV formula guards, bidi marks) on every export.
/// Only when a credential shape is actually detected does the
/// redacted form replace the original.
pub(crate) fn redact_free_text(text: &str) -> String {
    let redacted = redact_exec(text);
    if redacted.contains("[redacted]") {
        redacted
    } else {
        text.to_string()
    }
}

pub(crate) fn redact_exec(exec: &str) -> String {
    // Fold an argument for credential detection, keeping a map
    // from every folded byte index back to the original byte
    // index. Fullwidth letters/digits/separators fold to ASCII,
    // combining marks and format chars between letters drop out
    // (`tok\u{200b}en=`, `pass\u{301}word=`, `ｐａｓｓｗｏｒｄ＝…`).
    // Cut points always come from the argument's own separator
    // position via this map, never from folded lengths applied
    // to the original string: that mismatch panicked on
    // multi-byte values and left partial credential residue.
    fn fold(arg: &str) -> (String, Vec<usize>) {
        let mut folded = String::with_capacity(arg.len());
        let mut map: Vec<usize> = Vec::with_capacity(arg.len() + 1);
        for (orig_pos, c) in arg.char_indices() {
            let fc: Option<char> = if crate::bundle::is_format_char(c)
                || matches!(c, '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}'
                    | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}'
                    | '\u{fe20}'..='\u{fe2f}')
            {
                None
            } else if ('\u{ff21}'..='\u{ff3a}').contains(&c) {
                Some(char::from_u32(c as u32 - 0xff21 + 0x61).unwrap_or(c))
            } else if ('\u{ff41}'..='\u{ff5a}').contains(&c) {
                Some(char::from_u32(c as u32 - 0xff41 + 0x61).unwrap_or(c))
            } else if ('\u{ff10}'..='\u{ff19}').contains(&c) {
                Some(char::from_u32(c as u32 - 0xff10 + 0x30).unwrap_or(c))
            } else {
                Some(match c {
                    '\u{ff1d}' => '=',
                    '\u{ff1a}' => ':',
                    '\u{ff0d}' => '-',
                    '\u{ff3f}' => '_',
                    '\u{ff03}' => '#',
                    '\u{ff06}' => '&',
                    '\u{ff1f}' => '?',
                    '\u{ff1b}' => ';',
                    '\u{ff20}' => '@',
                    '\u{ff0f}' => '/',
                    // Cyrillic/Greek homoglyphs: `pаssword=`
                    // (Cyrillic а) folded to `ssword` and leaked.
                    'а' | 'А' | 'α' | 'Α' => 'a',
                    'в' | 'В' | 'β' | 'Β' => 'b',
                    'с' | 'С' => 'c',
                    'ԁ' => 'd',
                    'е' | 'Е' | 'ε' | 'Ε' => 'e',
                    'һ' | 'Н' | 'Η' => 'h',
                    'і' | 'ι' | 'Ι' => 'i',
                    'ј' => 'j',
                    'к' | 'К' | 'κ' | 'Κ' => 'k',
                    'м' | 'М' | 'Μ' => 'm',
                    'η' | 'н' | 'Ν' => 'n',
                    'о' | 'О' | 'ο' | 'Ο' => 'o',
                    'р' | 'Р' | 'ρ' | 'Ρ' => 'p',
                    'ѕ' => 's',
                    'т' | 'Т' | 'τ' | 'Τ' => 't',
                    'μ' | 'υ' => 'u',
                    'ν' => 'v',
                    'ω' => 'w',
                    'х' | 'Х' | 'χ' | 'Χ' => 'x',
                    'у' => 'y',
                    'ζ' | 'Ζ' => 'z',
                    c if c.is_whitespace() => ' ',
                    c => c.to_ascii_lowercase(),
                })
            };
            if let Some(fc) = fc {
                for _ in 0..fc.len_utf8() {
                    map.push(orig_pos);
                }
                folded.push(fc);
            }
        }
        map.push(arg.len());
        (folded, map)
    }
    fn is_cred_key(candidate: &str) -> bool {
        let seg = candidate
            .trim_start_matches('-')
            .trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}'));
        if seg.is_empty() {
            return false;
        }
        let compact: String = seg
            .chars()
            .filter(|c| !matches!(c, '-' | '_' | '.'))
            .collect();
        // Words that merely end in "key" are not key compounds.
        if matches!(
            compact.as_str(),
            "monkey" | "donkey" | "turkey" | "hockey" | "jockey" | "lowkey"
        ) {
            return false;
        }
        // `key`, `accessKey`, `masterkey`, `license-key`, any
        // other *key compound.
        if compact == "key" || compact.ends_with("key") {
            return true;
        }
        // Short keys match whole `-`/`_`/`.`-separated parts
        // only: `otp=`/`pin=`/`--otp` redact, `shipping=` and
        // `opinion=` do not.
        if seg
            .split(['-', '_', '.'])
            .any(|p| matches!(p, "pass" | "pwd" | "auth" | "otp" | "pin" | "totp" | "key"))
        {
            return true;
        }
        const LONG: [&str; 22] = [
            "password",
            "passwd",
            "passphrase",
            "passcode",
            "token",
            "secret",
            "credential",
            "apikey",
            "privatekey",
            "session",
            "cookie",
            "authorization",
            "authcode",
            "pincode",
            "otpcode",
            "jwt",
            "signature",
            "oauth2bearer",
            "oauthbearer",
            "bearertoken",
            "clientsecret",
            "private",
        ];
        LONG.iter().any(|k| compact.contains(k))
            || compact.ends_with("pass")
            || compact.ends_with("auth")
            || compact.ends_with("otp")
            || matches!(compact.as_str(), "bearer" | "basic" | "digest")
    }
    // Auth scheme words: the credential is the token after the
    // scheme, so `Authorization: Token abc` must not redact the
    // word `Token` and then leak `abc` as a plain argument.
    fn auth_scheme_folded(word: &str) -> bool {
        let w = word
            .trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}' | ',' | ';' | ' '))
            .trim_end_matches([':', '=']);
        matches!(w, "bearer" | "basic" | "token" | "digest")
    }

    let mut out: Vec<String> = Vec::new();
    let mut out_len = 0usize;
    let mut redact_next = false;
    // A quoted credential containing spaces splits into several
    // whitespace args: keep redacting until the closing quote.
    let mut redact_quote: Option<char> = None;
    // `-u`/`--user`/`--proxy-user`: the next arg is user:pass.
    let mut pending_user = false;
    let mut cookie_mode = false;
    let mut quote_tail: Option<char> = None;
    macro_rules! push_out {
        ($s:expr) => {{
            let v: String = $s;
            out_len += v.len() + 1;
            out.push(v);
        }};
    }
    // ASCII space/tab plus NBSP and other Unicode spaces are
    // separators here: `--password\u{a0}hunter2` must not ride
    // through as one unrecognised argument.
    for arg in exec
        .split(|c: char| {
            matches!(
                c,
                ' ' | '\t' | '\u{a0}' | '\u{1680}' | '\u{2000}'
                    ..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
            )
        })
        .filter(|a| !a.is_empty())
    {
        // Output is capped at 512 chars below; stop once well
        // past it so a hostile argv cannot make us fold forever.
        if out_len > 600 {
            break;
        }
        // One hostile argument (256 KiB of `pin=a;` repeats)
        // must not make folding/span-scanning quadratic or even
        // linear-in-256KiB for a 512-char display: process a
        // bounded prefix. A credential starting inside the
        // prefix is still redacted to its end; anything past
        // the prefix is past the display cap anyway.
        let truncated_arg: String;
        let arg = if arg.len() > 8192 {
            truncated_arg = arg.chars().take(4096).collect::<String>() + "\u{2026}";
            truncated_arg.as_str()
        } else {
            arg
        };
        let (folded, map) = fold(arg);
        let orig = |fi: usize| map[fi.min(folded.len())];
        if let Some(q) = quote_tail.take() {
            // `'don't secret'` split at the space: first arg
            // looked quote-closed, tail arg ends with quote.
            if arg.ends_with(q) && !arg.starts_with('-') {
                push_out!("[redacted]".into());
                continue;
            }
        }
        if cookie_mode {
            push_out!("[redacted]".into());
            if !arg.ends_with(';') {
                cookie_mode = false;
            }
            continue;
        }
        if matches!(folded.trim_end_matches([':', '=']), "cookie" | "set-cookie")
            && folded.contains([':', '='])
        {
            push_out!(arg.to_string());
            cookie_mode = true;
            continue;
        }
        // Bare known-token shapes carry no credential key.
        if ["ghp_", "gho_", "github_pat_", "akia", "xoxb-", "xoxp-"]
            .iter()
            .any(|p| folded.starts_with(p))
            || (folded.starts_with("eyj") && folded.matches('.').count() >= 2)
        {
            push_out!("[redacted]".into());
            continue;
        }
        // Format/combining char as separator: folded key+value
        // concatenated (`--password\u{200b}value`) must not ride
        // through as a mere key awaiting the next argument.
        if arg.chars().any(|c| {
            crate::bundle::is_format_char(c)
                || matches!(c, '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}')
        }) && [
            "password",
            "token",
            "secret",
            "bearer",
            "authorization",
            "cookie",
        ]
        .iter()
        .any(|k| folded.contains(k))
            && !folded.contains(['=', ':'])
        {
            push_out!("[redacted]".into());
            continue;
        }

        if redact_next {
            if let Some(q) = redact_quote {
                push_out!("[redacted]".into());
                if arg.contains(q) {
                    redact_quote = None;
                    redact_next = false;
                }
                continue;
            }
            // `password = hunter2` / `password ＝ hunter2`: the
            // standalone separator is not the credential.
            if folded == "=" || folded == ":" {
                push_out!(arg.to_string());
                continue;
            }
            // `Authorization: Bearer <token>`: the scheme word is
            // not the credential; keep waiting for the token.
            if auth_scheme_folded(&folded) {
                push_out!(arg.to_string());
                continue;
            }
            if let Some(q) = arg.chars().next().filter(|c| matches!(c, '"' | '\'')) {
                push_out!("[redacted]".into());
                if arg.len() < 2 || !arg[1..].contains(q) {
                    redact_quote = Some(q);
                } else {
                    redact_next = false;
                }
                continue;
            }
            push_out!("[redacted]".into());
            redact_next = false;
            continue;
        }
        if pending_user {
            if folded == "=" || folded == ":" {
                push_out!(arg.to_string());
                continue;
            }
            pending_user = false;
            if let Some(colon) = folded.find(':') {
                let vstart = colon + 1;
                let vend = folded[vstart..]
                    .find(['@', '"', '\'', '&', ';'])
                    .map(|i| vstart + i)
                    .unwrap_or(folded.len());
                if vend > vstart {
                    push_out!(format!(
                        "{}[redacted]{}",
                        &arg[..orig(vstart)],
                        &arg[orig(vend)..]
                    ));
                    continue;
                }
            }
            // Bare user name: not a credential.
            push_out!(arg.to_string());
            continue;
        }

        // `-p` password forms (mysql-style): `-p value`,
        // `-pvalue`, `-p=value`. `-p` is ambiguous across tools
        // (port/profile/path), but this is display redaction:
        // over-redacting an option value beats leaking a
        // password. `--long` options are handled by key below.
        if folded == "-p" {
            push_out!(arg.to_string());
            redact_next = true;
            continue;
        }
        if folded.starts_with("-p") && !folded.starts_with("--") && folded.len() > 2 {
            push_out!("-p[redacted]".into());
            continue;
        }
        if matches!(
            folded.as_str(),
            "-u" | "--user" | "--proxy-user" | "--username"
        ) {
            push_out!(arg.to_string());
            pending_user = true;
            continue;
        }
        // Bare scheme word: credential is the next argument.
        if auth_scheme_folded(&folded)
            && folded
                .trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}' | ',' | ';'))
                .chars()
                .all(|c| c.is_ascii_alphabetic())
        {
            push_out!(arg.to_string());
            redact_next = true;
            continue;
        }

        // Collect folded-byte spans to replace with [redacted]:
        // URL userinfo, user:pass option values, and every
        // credential assignment value in the argument, nested
        // or not (`--env=PASSWORD=x`, `--config=token=x`,
        // `https://host/x?a=1&token=x&y=2`).
        let mut spans: Vec<(usize, usize)> = Vec::new();

        // Attached user option: --user=user:pass,
        // --proxy-user=user:pass, -uuser:pass, -u=user:pass.
        let mut user_value_start: Option<usize> = None;
        for prefix in ["--proxy-user=", "--username=", "--user="] {
            if folded.starts_with(prefix) {
                user_value_start = Some(prefix.len());
                break;
            }
        }
        if user_value_start.is_none()
            && folded.starts_with("-u")
            && !folded.starts_with("--")
            && folded.len() > 2
        {
            let mut vs = 2;
            if folded[vs..].starts_with('=') {
                vs += 1;
            }
            user_value_start = Some(vs);
        }
        if let Some(vs) = user_value_start {
            if let Some(rel) = folded[vs..].find(':') {
                let ps = vs + rel + 1;
                let pe = folded[ps..]
                    .find(['@', '"', '\'', '&', ';'])
                    .map(|i| ps + i)
                    .unwrap_or(folded.len());
                if pe > ps {
                    spans.push((ps, pe));
                }
            }
        }

        // URL userinfo (`scheme://user:pass@host`, bare token
        // userinfo too), wherever the URL sits in the argument.
        if let Some(scheme_end) = folded.find("://") {
            let auth_start = scheme_end + 3;
            let auth_end = folded[auth_start..]
                .find(['/', '?', '#'])
                .map(|i| auth_start + i)
                .unwrap_or(folded.len());
            if let Some(rel) = folded[auth_start..auth_end].rfind('@') {
                let at = auth_start + rel;
                if at > auth_start {
                    spans.push((auth_start, at));
                }
            }
        }

        // Bare userinfo (`user:pass@host` with no scheme): the
        // URL block above requires `://`, and `user` is not a
        // credential key, so this leaked verbatim.
        {
            let bytes = folded.as_bytes();
            let mut search = 0usize;
            while let Some(rel) = folded[search..].find('@') {
                let at = search + rel;
                // Segment start: last delimiter before the @.
                let seg = folded[..at]
                    .rfind(['&', ';', '#', ',', '{', '[', '"', '\'', '=', '/'])
                    .map(|i| i + 1)
                    .unwrap_or(0);
                if let Some(colon_rel) = folded[seg..at].find(':') {
                    let colon = seg + colon_rel;
                    let user = &folded[seg..colon];
                    let pass = &folded[colon + 1..at];
                    if !user.is_empty()
                        && user.chars().any(|c| c.is_ascii_alphabetic())
                        && user.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+')
                        })
                        && !pass.is_empty()
                        && !pass.chars().any(|c| {
                            matches!(
                                c,
                                '&' | ';' | '#' | ',' | '{' | '}' | '[' | ']' | '"' | '\''
                            )
                        })
                        && bytes.get(at + 1).is_some_and(|b| !matches!(b, b'/' | b' '))
                    {
                        spans.push((seg, at));
                    }
                }
                search = at + 1;
            }
        }

        // Credential assignments at any nesting level. The key
        // candidate is the [alnum-_ .] run before each `=`/`:`.
        // Only pre-seeded spans can contain the scan position
        // (appended spans jump the cursor past their end), so
        // checking all spans per separator was quadratic.
        let preseeded = spans.len();
        let bytes = folded.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] != b'=' && bytes[i] != b':' {
                i += 1;
                continue;
            }
            if spans[..preseeded].iter().any(|(a, b)| i >= *a && i < *b) {
                i += 1;
                continue;
            }
            let mut start = i;
            // Quoted key (`{"password": …}`): the closing quote
            // sits between the key and the separator.
            if start > 0 && matches!(bytes[start - 1], b'"' | b'\'') {
                start -= 1;
            }
            while start > 0 {
                let c = bytes[start - 1] as char;
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    start -= 1;
                } else {
                    break;
                }
            }
            if !is_cred_key(&folded[start..i]) {
                i += 1;
                continue;
            }
            let vstart = i + 1;
            if vstart >= folded.len() {
                // `password=` / `X-Api-Key:`: value is next arg.
                redact_next = true;
                i = vstart;
                continue;
            }
            let first = folded[vstart..].chars().next().unwrap_or(' ');
            if matches!(first, '&' | ';' | '#') {
                i = vstart; // empty value before a delimiter
                continue;
            }
            if first == '"' || first == '\'' {
                if let Some(rel) = folded[vstart + 1..].find(first) {
                    let mut vend = vstart + 1 + rel + 1;
                    // Apostrophe inside value (`'don't secret'`):
                    // closing quote not at arg end is not closing.
                    if vend < folded.len()
                        && folded[vend..]
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_alphanumeric())
                    {
                        vend = folded.len();
                    }
                    spans.push((vstart, vend));
                    if vend == folded.len() {
                        quote_tail = Some(first);
                    }
                    i = vend;
                } else {
                    // `--password="two words"`: tail args are
                    // credential until the closing quote.
                    spans.push((vstart, folded.len()));
                    redact_next = true;
                    redact_quote = Some(first);
                    i = folded.len();
                }
                continue;
            }
            // `;`/`,` only delimit in query/JSON-shaped args;
            // in a plain argv token they are part of the value.
            let vend = if folded.contains(['?', '{', '[']) {
                folded[vstart..]
                    .find(['&', ';', '#', ',', '}', ']'])
                    .map(|rel| vstart + rel)
                    .unwrap_or(folded.len())
            } else {
                folded[vstart..]
                    .find(['&', '#', '}', ']'])
                    .map(|rel| vstart + rel)
                    .unwrap_or(folded.len())
            };
            // `--token=Bearer abc`: value is the scheme, the
            // credential is the next argument.
            if vend == folded.len() && auth_scheme_folded(&folded[vstart..vend]) {
                redact_next = true;
                i = vend;
                continue;
            }
            if vend > vstart {
                spans.push((vstart, vend));
            }
            i = vend.max(vstart);
        }

        if !spans.is_empty() {
            spans.sort_unstable();
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for span in spans {
                match merged.last_mut() {
                    Some(last) if span.0 < last.1 => last.1 = last.1.max(span.1),
                    _ => merged.push(span),
                }
            }
            let mut built = String::new();
            let mut pos = 0usize;
            for (a, b) in merged {
                built.push_str(&arg[orig(pos)..orig(a)]);
                built.push_str("[redacted]");
                pos = b;
            }
            built.push_str(&arg[orig(pos)..]);
            push_out!(built);
            continue;
        }
        if redact_next {
            // Empty-value or scheme-value credential key: keep
            // the key argument, redact the next one.
            push_out!(arg.to_string());
            continue;
        }
        // Space form: `--client_secret value`, `--otp value`.
        let key_candidate =
            folded.trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}' | ',' | ';'));
        if !key_candidate.is_empty()
            && key_candidate
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && is_cred_key(key_candidate)
        {
            redact_next = true;
        }
        push_out!(arg.to_string());
    }
    sanitize_text(&out.join(" "), 512)
}

/// Strip a valid systemd ExecStart prefix run, or `None` for a
/// duplicated / mutually-exclusive run systemd refuses. Each of
/// `-`, `:`, `+`, `@` may appear once, `!`/`!!` counts as one
/// category, and `+` cannot combine with `!` (verified against
/// systemd-analyze).
fn strip_exec_prefixes(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    let mut seen = [false; 5]; // - : + @ !
    let mut i = 0;
    while i < bytes.len() {
        let slot = match bytes[i] {
            b'-' => 0,
            b':' => 1,
            b'+' => 2,
            b'@' => 3,
            b'!' => 4,
            _ => break,
        };
        if seen[slot] {
            return None;
        }
        seen[slot] = true;
        i += 1;
        if slot == 4 && bytes.get(i) == Some(&b'!') {
            i += 1; // !! is one category, a third ! is refused above
        }
    }
    if seen[2] && seen[4] {
        return None;
    }
    Some(&value[i..])
}

/// Full systemd boolean set (parse_boolean): 1/yes/y/true/t/on and
/// 0/no/n/false/f/off, case-insensitive. Missing on/off/y/n/t/f
/// left the previous verdict standing for a real assignment.
fn systemd_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
        _ => None,
    }
}

/// Identity/config value judged whole: a format/control char,
/// non-ASCII whitespace (NBSP and friends are not systemd
/// separators), whitespace in a single-token field, or a value
/// over the cap refuses the value instead of sanitizing or
/// truncating it into a different clean identity — `Type=
/// oneshot\u{200b}` must not mint `oneshot`, and a 65-char
/// `User=` must not truncate into a 64-char user.
fn clean_identity(value: &str, cap: usize, allow_space: bool) -> Option<String> {
    if value.chars().count() > cap
        || value.chars().any(|c| {
            c.is_control()
                || crate::bundle::is_format_char(c)
                || (c.is_whitespace() && !(allow_space && c == ' '))
        })
    {
        return None;
    }
    Some(value.to_string())
}

/// `User=` judged whole: a plain user name or numeric uid.
/// Path/flag-shaped or punctuated values refuse (empty) rather
/// than being carried as a plausible identity.
fn clean_user(value: &str) -> Option<String> {
    let v = clean_identity(value, 64, false)?;
    if v.is_empty() {
        return Some(v);
    }
    let ok = v
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'))
        && !v.contains("..");
    ok.then_some(v)
}

/// Triggered unit (`Service=`/`Unit=`) normalised and validated:
/// a bare stem gains `.service` (systemd's suffix completion),
/// an explicit non-service kind, a bare template, or a
/// colon/backslash name refuses. Instances are fine.
fn normalize_triggered_unit(value: &str) -> Option<String> {
    if value.contains(':') || value.contains('\\') {
        return None;
    }
    const KINDS: [&str; 10] = [
        ".socket",
        ".timer",
        ".path",
        ".mount",
        ".automount",
        ".target",
        ".slice",
        ".scope",
        ".device",
        ".swap",
    ];
    if KINDS.iter().any(|k| value.ends_with(k)) {
        return None;
    }
    let candidate = if value.ends_with(".service") {
        value.to_string()
    } else if value.contains('.') {
        // `foo.bar` is an unknown dotted suffix, not a bare
        // stem: completing it minted `foo.bar.service`, a
        // different unit than the socket/timer triggers.
        // (Instance stems contain '@', never a bare dot.)
        return None;
    } else {
        format!("{value}.service")
    };
    let name = crate::units::parse_unit_name(&candidate).ok()?;
    if name.kind != crate::units::UnitKind::Service || name.is_template {
        return None;
    }
    Some(candidate)
}

/// Parse one `.service` unit file. Repeated list keys accumulate
/// (systemd semantics); an empty assignment resets the list;
/// `ExecStart=` empty resets, otherwise the last wins for display.
/// Continuation lines (`\` at EOL) and comments are handled.
fn new_unit_file(id: &str, path: &str) -> UnitFile {
    let id_ok = crate::validate_service_id(id).is_ok();
    let path_ok = path.chars().count() <= 1024
        && !path
            .chars()
            .any(|c| c.is_control() || crate::bundle::is_format_char(c));
    UnitFile {
        incomplete: !(id_ok && path_ok),
        // Identity judged whole: an over-long or format-spoofed
        // id/path refuses (empty) instead of truncating or
        // sanitizing into a different unit/file.
        id: if crate::validate_service_id(id).is_ok() {
            id.to_string()
        } else {
            String::new()
        },
        path: if path.chars().count() <= 1024
            && !path
                .chars()
                .any(|c| c.is_control() || crate::bundle::is_format_char(c))
        {
            path.to_string()
        } else {
            String::new()
        },
        ..Default::default()
    }
}

pub fn parse_unit_file(id: &str, path: &str, text: &str) -> UnitFile {
    let mut u = new_unit_file(id, path);
    // Oversized unit text is refused whole: parsing a truncated
    // prefix could keep an ExecStart whose later directives (or
    // reset) were cut off, and mark a refused unit Running.
    if text.len() as u64 > MAX_UNIT_FILE_BYTES {
        u.incomplete = true;
        return u;
    }
    let mut exec = ExecParseState::default();
    parse_unit_text_into(&mut u, text, &mut exec);
    finalize_unit_file(&mut u, &exec);
    u
}

/// ExecStart counting across a base unit and its drop-ins:
/// resets and the multiple-ExecStart rule carry over file
/// boundaries exactly as systemd merges them.
#[derive(Default)]
struct ExecParseState {
    count: usize,
    invalid: bool,
}

fn finalize_unit_file(u: &mut UnitFile, exec: &ExecParseState) {
    // Multiple ExecStart= is invalid unless Type=oneshot; systemd
    // refuses such a unit. Keeping the last one would let proc
    // evidence mark a refused unit Running off the wrong binary.
    if exec.invalid || (exec.count > 1 && u.service_type != "oneshot") {
        u.exec_start.clear();
        u.exec_argv0.clear();
        u.exec_binaries.clear();
        if exec.invalid {
            u.incomplete = true;
        }
    }
    if u.triggered_unit.is_empty() {
        if let Ok(name) = crate::units::parse_unit_name(&u.id.clone()) {
            if matches!(
                name.kind,
                crate::units::UnitKind::Socket
                    | crate::units::UnitKind::Timer
                    | crate::units::UnitKind::Path
            ) {
                u.triggered_unit = format!("{}.service", name.stem);
            }
        }
    }
}

fn parse_unit_text_into(u: &mut UnitFile, text: &str, exec: &mut ExecParseState) {
    if text.len() as u64 > MAX_UNIT_FILE_BYTES {
        u.incomplete = true;
        return;
    }
    // CRLF files: `\\\r\n` is a continuation too. Joining only
    // `\\\n` left the next line to be parsed as its own directive
    // (a continuation line naming ExecStart= would inject one).
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut section = String::new();
    for raw in joined.lines() {
        // ASCII trim only: Unicode trim would strip an NBSP
        // glued to a key/section and mint a directive systemd
        // never saw (`\u{a0}ExecStart=…`).
        let line = raw.trim_matches([' ', '\t', '\r']);
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_string();
            if section == "Install" {
                u.has_install = true;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (
            key.trim_matches([' ', '\t']),
            value.trim_matches([' ', '\t']),
        );
        let list_slot = match (section.as_str(), key) {
            ("Unit", "Requires") => Some(&mut u.requires),
            ("Unit", "Wants") => Some(&mut u.wants),
            ("Unit", "After") => Some(&mut u.after),
            ("Unit", "Before") => Some(&mut u.before),
            ("Unit", "Conflicts") => Some(&mut u.conflicts),
            ("Install", "WantedBy") => Some(&mut u.wanted_by),
            ("Install", "Also") => Some(&mut u.also),
            ("Install", "Alias") => Some(&mut u.aliases),
            _ => None,
        };
        if let Some(slot) = list_slot {
            if value.is_empty() {
                slot.clear();
            } else {
                let room = MAX_DEPS.saturating_sub(slot.len());
                let (names, incomplete) = split_list(value);
                if incomplete {
                    u.incomplete = true;
                }
                let fresh: Vec<String> = names.into_iter().filter(|d| !slot.contains(d)).collect();
                if fresh.len() > room {
                    u.incomplete = true;
                }
                slot.extend(fresh.into_iter().take(room));
            }
            continue;
        }
        match (section.as_str(), key) {
            // Descriptions routinely carry credentials
            // (`Description=token=…`); redact like ExecStart.
            ("Unit", "Description") => u.description = sanitize_text(&redact_exec(value), 300),
            ("Service", "ExecStart") => {
                if value.is_empty() {
                    exec.count = 0;
                    exec.invalid = false;
                    u.exec_start.clear();
                    u.exec_argv0.clear();
                    u.exec_binaries.clear();
                } else {
                    exec.count += 1;
                    // systemd prefix grammar: each of - : + @ once,
                    // ! or !! once, + and ! mutually exclusive.
                    // Stripping every prefix char minted a runnable
                    // binary for units systemd refuses (--, @@, !+).
                    match strip_exec_prefixes(value) {
                        Some(rest)
                            if !exec.invalid
                                && !value.chars().any(|c| {
                                    (c.is_control() && c != '\t')
                                        || crate::bundle::is_format_char(c)
                                        || (c.is_whitespace() && !matches!(c, ' ' | '\t'))
                                }) =>
                        {
                            u.exec_start = redact_exec(rest);
                            let mut tokens = rest.split([' ', '\t']).filter(|t| !t.is_empty());
                            if let Some(bin) = tokens.next() {
                                if bin.chars().count() > 512 {
                                    u.incomplete = true;
                                    u.exec_binaries.clear();
                                } else if !u.exec_binaries.iter().any(|b| b == bin) {
                                    if u.exec_binaries.len() >= 64 {
                                        u.incomplete = true;
                                        u.exec_binaries.clear();
                                    } else {
                                        u.exec_binaries.push(bin.to_string());
                                    }
                                }
                            }
                            // `@` prefix: argv[0] is the first
                            // argument, not the binary path.
                            let prefix = &value[..value.len() - rest.len()];
                            u.exec_argv0 = if prefix.contains('@') {
                                tokens.next().unwrap_or_default().to_string()
                            } else {
                                String::new()
                            };
                            if exec.count > 1 {
                                // Several commands: no single
                                // argv[0] identity to match.
                                u.exec_argv0.clear();
                            }
                        }
                        _ => {
                            exec.invalid = true;
                            u.exec_start.clear();
                            u.exec_argv0.clear();
                            u.exec_binaries.clear();
                        }
                    }
                }
            }
            ("Service", "User") => {
                if value.is_empty() {
                    u.user.clear();
                } else if let Some(user) = clean_user(value).filter(|v| !v.is_empty()) {
                    u.user = user;
                } else {
                    // Invalid assignment is ignored by systemd;
                    // it must not erase the previous value.
                    u.incomplete = true;
                }
            }
            ("Service", "Type") => {
                // Unknown Type= is refused by systemd; a
                // `Type=banana` unit must not stay
                // proc-evidence-eligible as if it were simple.
                const TYPES: [&str; 8] = [
                    "simple",
                    "exec",
                    "forking",
                    "oneshot",
                    "dbus",
                    "notify",
                    "notify-reload",
                    "idle",
                ];
                if value.is_empty() {
                    u.service_type.clear();
                } else if TYPES.contains(&value) {
                    u.service_type = value.to_string();
                } else {
                    u.incomplete = true;
                }
            }
            ("Service", "Restart") => {
                const RESTARTS: [&str; 7] = [
                    "no",
                    "on-success",
                    "on-failure",
                    "on-abnormal",
                    "on-watchdog",
                    "on-abort",
                    "always",
                ];
                if value.is_empty() {
                    u.restart.clear();
                } else if RESTARTS.contains(&value) {
                    u.restart = value.to_string();
                } else {
                    u.incomplete = true;
                }
            }
            ("Socket", "ListenStream")
            | ("Socket", "ListenDatagram")
            | ("Socket", "ListenSequentialPacket") => {
                if value.is_empty() {
                    // Empty resets only this directive's list:
                    // ListenStream= must not clear datagram listens.
                    let kind = key.trim_start_matches("Listen").to_ascii_lowercase();
                    u.socket_listen
                        .retain(|l| !l.starts_with(&format!("{kind}:")));
                } else if u.socket_listen.len() < 64 {
                    if let Some(v) = clean_identity(value, 256, false) {
                        let kind = key.trim_start_matches("Listen").to_ascii_lowercase();
                        u.socket_listen.push(format!("{kind}:{v}"));
                    } else {
                        u.incomplete = true;
                    }
                } else {
                    u.incomplete = true;
                }
            }
            ("Socket", "Accept") => {
                // An invalid boolean is ignored by systemd; it
                // must not erase a previously parsed value, but
                // the merged definition is not fully known.
                if let Some(b) = systemd_bool(value) {
                    u.socket_accept = Some(b);
                } else if !value.is_empty() {
                    u.incomplete = true;
                }
            }
            ("Socket", "Service") | ("Timer", "Unit") | ("Path", "Unit") => {
                if value.is_empty() {
                    // Empty resets to the same-stem default below.
                    u.triggered_unit.clear();
                } else if let Some(unit) = normalize_triggered_unit(value) {
                    u.triggered_unit = unit;
                } else {
                    // Refused trigger target: the same-stem
                    // default below must not read as proven.
                    u.incomplete = true;
                }
            }
            ("Timer", "OnCalendar") => {
                if value.is_empty() {
                    u.timer_on_calendar.clear();
                } else if u.timer_on_calendar.len() < 64 {
                    if let Some(v) = clean_identity(value, 256, true) {
                        u.timer_on_calendar.push(v);
                    } else {
                        u.incomplete = true;
                    }
                } else {
                    u.incomplete = true;
                }
            }
            ("Timer", "OnActiveSec")
            | ("Timer", "OnBootSec")
            | ("Timer", "OnStartupSec")
            | ("Timer", "OnUnitActiveSec")
            | ("Timer", "OnUnitInactiveSec") => {
                if value.is_empty() {
                    u.timer_monotonic.retain(|(k, _)| k != key);
                } else if u.timer_monotonic.len() < 64 {
                    if let Some(v) = clean_identity(value, 128, true) {
                        u.timer_monotonic.push((key.to_string(), v));
                    } else {
                        u.incomplete = true;
                    }
                } else {
                    u.incomplete = true;
                }
            }
            ("Timer", "Persistent") => {
                // Invalid boolean ignored, previous value kept,
                // but the definition is not fully known.
                if let Some(b) = systemd_bool(value) {
                    u.timer_persistent = b;
                } else if !value.is_empty() {
                    u.incomplete = true;
                }
            }
            ("Path", "PathExists")
            | ("Path", "PathExistsGlob")
            | ("Path", "PathChanged")
            | ("Path", "PathModified")
            | ("Path", "DirectoryNotEmpty") => {
                if value.is_empty() {
                    u.path_triggers.retain(|(k, _)| k != key);
                } else if u.path_triggers.len() < 64 {
                    if let Some(v) = clean_identity(value, 512, true) {
                        u.path_triggers.push((key.to_string(), v));
                    } else {
                        u.incomplete = true;
                    }
                } else {
                    u.incomplete = true;
                }
            }
            _ => {}
        }
    }
}

pub const UNIT_DIRS: [&str; 5] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// Open read-only without blocking: a FIFO/device planted where
/// a unit file or `/proc/<pid>/cmdline` belongs must not hang
/// the scan. Callers fstat the opened file and refuse
/// non-regular files.
fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    opts.open(path)
}

enum UnitRead {
    Masked,
    Bytes(Vec<u8>),
    Unreadable,
}

/// Open + fstat + take(cap+1) bounded read of a unit file.
/// Masking is decided from the opened fd, not a lexical
/// read_link: a two-hop chain `foo.service -> bar.service ->
/// /dev/null` is masked, a symlinked parent cannot break `..`
/// resolution either way, and there is no check/read pair to
/// swap between. A torn read (size/mtime/inode changed under
/// us, or fewer bytes than fstat promised) is unreadable, not
/// a prefix parsed as the complete unit.
fn read_unit_file_bounded(path: &Path) -> UnitRead {
    use std::io::Read as _;
    let Ok(mut f) = open_nonblocking(path) else {
        return UnitRead::Unreadable;
    };
    let Ok(m) = f.metadata() else {
        return UnitRead::Unreadable;
    };
    if !m.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
            // /dev/null is character device 1:3 (Linux makedev
            // spelling); canonical path covers other Unixes.
            if m.file_type().is_char_device()
                && (m.rdev() == 259
                    || std::fs::canonicalize(path).is_ok_and(|p| p == Path::new("/dev/null")))
            {
                return UnitRead::Masked;
            }
        }
        #[cfg(not(unix))]
        {
            if std::fs::canonicalize(path).is_ok_and(|p| p == Path::new("/dev/null")) {
                return UnitRead::Masked;
            }
        }
        return UnitRead::Unreadable;
    }
    if m.len() > MAX_UNIT_FILE_BYTES {
        return UnitRead::Unreadable;
    }
    let mut buf = Vec::new();
    if f.by_ref()
        .take(MAX_UNIT_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 != m.len()
    {
        return UnitRead::Unreadable;
    }
    match f.metadata() {
        Ok(m2) if m2.len() == m.len() && m2.modified().ok() == m.modified().ok() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if m2.ino() != m.ino() || m2.dev() != m.dev() {
                    return UnitRead::Unreadable;
                }
            }
            UnitRead::Bytes(buf)
        }
        _ => UnitRead::Unreadable,
    }
}

/// Result of unit enumeration plus whether a cap cut it: a
/// truncated enumeration must never present as the whole set
/// (a cut high-precedence dir once let the vendor copy below
/// resurrect as the definition).
#[derive(Clone, Debug, Default)]
pub struct UnitEnumeration {
    pub units: Vec<UnitFile>,
    pub truncated: bool,
}

/// Enumerate `.service` files in `dirs` (earlier = higher precedence,
/// first definition wins, matching systemd). Masked units (symlink
/// to /dev/null), enablement links (`<target>.wants/` symlinks),
/// drop-ins (`<unit>.d/*.conf`, merged in systemd precedence) and
/// alias symlinks are recognised. Template units (`foo@.service`)
/// are skipped: they are not runnable instances.
pub fn enumerate_unit_files_in(dirs: &[PathBuf]) -> Vec<UnitFile> {
    enumerate_unit_files_in_kinds(dirs, false)
}

/// Like [`enumerate_unit_files_in`], covering `.service`, `.socket`,
/// `.timer` and `.path` files and template *instances*
/// (`foo@bar.service`). Bare templates (`foo@.service`) are included
/// only when `include_templates` is set; they are not runnable.
pub fn enumerate_unit_files_in_kinds(dirs: &[PathBuf], include_templates: bool) -> Vec<UnitFile> {
    enumerate_unit_files_report_in_kinds(dirs, include_templates).units
}

/// [`enumerate_unit_files_in_kinds`] plus the truncation flag.
pub fn enumerate_unit_files_report_in_kinds(
    dirs: &[PathBuf],
    include_templates: bool,
) -> UnitEnumeration {
    const MAX_SCANNED: usize = 262_144;
    const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_DROPINS: usize = 64;
    let mut truncated = dirs.len() > 64;
    let dirs = &dirs[..dirs.len().min(64)];
    let mut scanned = 0usize;
    let mut total_bytes: u64 = 0;

    // Candidate unit names per dir, filtered before any cap:
    // taking MAX_UNITS raw readdir entries first let junk files
    // crowd a real unit out of its own precedence dir.
    struct Candidate {
        name: String,
        path: PathBuf,
        is_symlink: bool,
    }
    let mut per_dir: Vec<Vec<Candidate>> = Vec::new();
    let mut candidate_names: HashSet<String> = HashSet::new();
    // Enablement: only `<target>.wants|requires/<unit>` symlinks
    // count. Any-owner wants dirs (`random.service.wants/…`)
    // marked units Enabled that no target wants at boot, and a
    // symlinked wants dir was followed wherever it pointed.
    let mut enabled: HashSet<String> = HashSet::new();
    for dir in dirs {
        let mut candidates: Vec<Candidate> = Vec::new();
        // An unreadable search dir is not an absent one: a
        // shadowed vendor definition must not resurrect as
        // complete. Only NotFound is silent.
        match std::fs::read_dir(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => truncated = true,
            _ => {}
        }
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd {
                scanned += 1;
                if scanned > MAX_SCANNED {
                    truncated = true;
                    break;
                }
                let Ok(e) = e else {
                    truncated = true;
                    continue;
                };
                let name = e.file_name().to_string_lossy().into_owned();
                let is_symlink = e.file_type().map(|t| t.is_symlink()).unwrap_or(false);
                if let Some(owner) = name
                    .strip_suffix(".wants")
                    .or_else(|| name.strip_suffix(".requires"))
                {
                    let owner_is_target = crate::units::parse_unit_name(owner)
                        .is_ok_and(|n| n.kind == crate::units::UnitKind::Target);
                    if !owner_is_target || is_symlink {
                        continue;
                    }
                    if std::fs::read_dir(e.path())
                        .is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound)
                    {
                        truncated = true;
                    }
                    if let Ok(inner) = std::fs::read_dir(e.path()) {
                        for link in inner {
                            scanned += 1;
                            if scanned > MAX_SCANNED {
                                truncated = true;
                                break;
                            }
                            let Ok(link) = link else {
                                truncated = true;
                                continue;
                            };
                            let link_name = link.file_name().to_string_lossy().into_owned();
                            if !link.file_type().map(|t| t.is_symlink()).unwrap_or(false)
                                || crate::validate_service_id(&link_name).is_err()
                                || !crate::units::parse_unit_name(&link_name)
                                    .is_ok_and(|n| n.kind.is_parsed_file_kind())
                            {
                                continue;
                            }
                            if enabled.len() >= MAX_UNITS * 2 {
                                truncated = true;
                                continue;
                            }
                            enabled.insert(link_name);
                        }
                    }
                    continue;
                }
                let parsed = crate::units::parse_unit_name(&name).ok();
                if !parsed
                    .as_ref()
                    .is_some_and(|n| n.kind.is_parsed_file_kind())
                    || (parsed.as_ref().is_some_and(|n| n.is_template) && !include_templates)
                    || crate::validate_service_id(&name).is_err()
                {
                    continue;
                }
                // Bound retained candidates before MAX_UNITS
                // applies later: alias floods must not grow
                // per-dir vectors without limit.
                if candidates.len() >= MAX_UNITS * 2 {
                    truncated = true;
                    continue;
                }
                candidate_names.insert(name.clone());
                candidates.push(Candidate {
                    name,
                    path: e.path(),
                    is_symlink,
                });
            }
        }
        candidates.sort_by(|a, b| a.name.cmp(&b.name));
        per_dir.push(candidates);
    }

    let canonical_dirs: Vec<PathBuf> = dirs
        .iter()
        .filter_map(|d| std::fs::canonicalize(d).ok())
        .collect();
    let mut seen: HashMap<String, UnitFile> = HashMap::new();
    // Alias symlinks (`alias.service -> real.service` in the
    // search path) are not second units: they name the target.
    let mut alias_links: Vec<(String, String, PathBuf)> = Vec::new();
    let mut alias_names: HashSet<String> = HashSet::new();
    for candidates in &per_dir {
        for cand in candidates {
            let name = &cand.name;
            if seen.contains_key(name) || alias_names.contains(name) {
                continue;
            }
            if cand.is_symlink {
                if let Ok(target) = std::fs::read_link(&cand.path) {
                    let target_name = target
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let target_in_path = std::fs::canonicalize(&cand.path).is_ok_and(|p| {
                        p.parent()
                            .is_some_and(|parent| canonical_dirs.iter().any(|d| d == parent))
                    });
                    if target_name != *name
                        && candidate_names.contains(&target_name)
                        && target_in_path
                        && crate::validate_service_id(&target_name).is_ok()
                    {
                        if alias_links.len() >= MAX_UNITS {
                            truncated = true;
                            continue;
                        }
                        alias_names.insert(name.clone());
                        alias_links.push((name.clone(), target_name, cand.path.clone()));
                        continue;
                    }
                }
            }
            if seen.len() >= MAX_UNITS {
                truncated = true;
                continue;
            }
            let path = &cand.path;
            let mut u = match read_unit_file_bounded(path) {
                UnitRead::Masked => UnitFile {
                    id: name.clone(),
                    path: path.display().to_string(),
                    masked: true,
                    ..Default::default()
                },
                UnitRead::Bytes(bytes) => {
                    total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                    if total_bytes > MAX_TOTAL_BYTES {
                        truncated = true;
                        UnitFile {
                            id: name.clone(),
                            path: path.display().to_string(),
                            description:
                                "unit file past the enumeration byte budget (shadows lower-precedence copies)"
                                    .into(),
                            incomplete: true,
                            ..Default::default()
                        }
                    } else {
                        match std::str::from_utf8(&bytes) {
                            Ok(text) => {
                                let mut u = new_unit_file(name, &path.display().to_string());
                                let mut exec = ExecParseState::default();
                                parse_unit_text_into(&mut u, text, &mut exec);
                                // Drop-ins: `<unit>.d/*.conf` in
                                // every dir (plus the template's
                                // dir for instances), same filename
                                // higher dir wins, then lexical
                                // order. Ignoring them presented
                                // the base unit systemd would not
                                // run (overridden ExecStart/deps).
                                let mut dropin_names = vec![format!("{name}.d")];
                                if let Ok(parsed) = crate::units::parse_unit_name(name) {
                                    if let (Some(tpl), Some(_)) =
                                        (&parsed.template, &parsed.instance)
                                    {
                                        dropin_names
                                            .push(format!("{tpl}@.{}.d", parsed.kind.suffix()));
                                    }
                                }
                                let mut dropins: HashMap<String, PathBuf> = HashMap::new();
                                for dropin_name in &dropin_names {
                                    for dir in dirs {
                                        let dropin_dir = dir.join(dropin_name);
                                        if std::fs::symlink_metadata(&dropin_dir)
                                            .map(|m| m.file_type().is_symlink())
                                            .unwrap_or(false)
                                        {
                                            u.incomplete = true;
                                            continue;
                                        }
                                        let rd = match std::fs::read_dir(&dropin_dir) {
                                            Ok(rd) => rd,
                                            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                                                // Unreadable drop-in dir
                                                // may override anything.
                                                u.incomplete = true;
                                                truncated = true;
                                                continue;
                                            }
                                            Err(_) => continue,
                                        };
                                        for e in rd {
                                            scanned += 1;
                                            if scanned > MAX_SCANNED {
                                                truncated = true;
                                                u.incomplete = true;
                                                break;
                                            }
                                            let Ok(e) = e else {
                                                u.incomplete = true;
                                                continue;
                                            };
                                            let fname =
                                                e.file_name().to_string_lossy().into_owned();
                                            if !fname.ends_with(".conf")
                                                || fname.len() > 255
                                                || crate::validate_service_id(
                                                    fname.trim_end_matches(".conf"),
                                                )
                                                .is_err()
                                            {
                                                continue;
                                            }
                                            if dropins.len() >= MAX_DROPINS * 4
                                                && !dropins.contains_key(&fname)
                                            {
                                                truncated = true;
                                                u.incomplete = true;
                                                continue;
                                            }
                                            dropins.entry(fname).or_insert_with(|| e.path());
                                        }
                                    }
                                }
                                let mut dropin_files: Vec<(String, PathBuf)> =
                                    dropins.into_iter().collect();
                                dropin_files.sort();
                                if dropin_files.len() > MAX_DROPINS {
                                    truncated = true;
                                    u.incomplete = true;
                                    dropin_files.truncate(MAX_DROPINS);
                                }
                                for (_, dropin_path) in &dropin_files {
                                    match read_unit_file_bounded(dropin_path) {
                                        UnitRead::Masked => {}
                                        UnitRead::Bytes(dropin_bytes) => {
                                            total_bytes = total_bytes
                                                .saturating_add(dropin_bytes.len() as u64);
                                            if total_bytes > MAX_TOTAL_BYTES {
                                                truncated = true;
                                                u.incomplete = true;
                                                continue;
                                            }
                                            match std::str::from_utf8(&dropin_bytes) {
                                                Ok(dropin_text) => parse_unit_text_into(
                                                    &mut u,
                                                    dropin_text,
                                                    &mut exec,
                                                ),
                                                Err(_) => u.incomplete = true,
                                            }
                                        }
                                        UnitRead::Unreadable => {
                                            // An unreadable drop-in
                                            // may override anything:
                                            // the merged definition
                                            // is not fully known.
                                            u.incomplete = true;
                                        }
                                    }
                                }
                                finalize_unit_file(&mut u, &exec);
                                u
                            }
                            Err(_) => UnitFile {
                                id: name.clone(),
                                path: path.display().to_string(),
                                description:
                                    "unit file is not valid UTF-8 (shadows lower-precedence copies)"
                                        .into(),
                                incomplete: true,
                                ..Default::default()
                            },
                        }
                    }
                }
                // Tombstone: a higher-precedence unit that
                // cannot be read (unreadable/FIFO/oversized/
                // dangling) shadows lower-precedence copies;
                // resurrecting the vendor unit would list a
                // definition systemd would not use.
                UnitRead::Unreadable => UnitFile {
                    id: name.clone(),
                    path: path.display().to_string(),
                    description: "unreadable unit file (shadows lower-precedence copies)".into(),
                    incomplete: true,
                    ..Default::default()
                },
            };
            u.enabled_link =
                enabled.contains(name) || u.aliases.iter().any(|a| enabled.contains(a));
            seen.insert(name.clone(), u);
        }
    }
    // Resolve alias links onto their target unit; an alias whose
    // target never enumerated (excluded template, cap) falls
    // back to parsing the link content as its own unit.
    for (alias, target, path) in alias_links {
        if let Some(u) = seen.get_mut(&target) {
            if !u.aliases.contains(&alias) {
                u.aliases.push(alias.clone());
            }
            if enabled.contains(&alias) {
                u.enabled_link = true;
            }
        } else if seen.len() < MAX_UNITS {
            if let UnitRead::Bytes(bytes) = read_unit_file_bounded(&path) {
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    let mut u = parse_unit_file(&alias, &path.display().to_string(), text);
                    u.enabled_link = enabled.contains(&alias);
                    seen.insert(alias, u);
                }
            }
        } else {
            truncated = true;
        }
    }
    // Alias collisions: an alias naming a real unit, or claimed
    // by two units, is ambiguous identity — flag every claimant
    // incomplete (graph resolution refuses ambiguous aliases).
    let mut alias_claims: HashMap<String, Vec<String>> = HashMap::new();
    for u in seen.values() {
        for alias in &u.aliases {
            alias_claims
                .entry(alias.clone())
                .or_default()
                .push(u.id.clone());
        }
    }
    let ambiguous: HashSet<String> = alias_claims
        .iter()
        .filter(|(alias, claimants)| claimants.len() > 1 || seen.contains_key(*alias))
        .flat_map(|(_, claimants)| claimants.iter().cloned())
        .collect();
    for id in ambiguous {
        if let Some(u) = seen.get_mut(&id) {
            u.incomplete = true;
        }
    }
    let mut out: Vec<UnitFile> = seen.into_values().collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    UnitEnumeration {
        units: out,
        truncated,
    }
}

pub fn enumerate_unit_files() -> Vec<UnitFile> {
    enumerate_unit_files_in(&UNIT_DIRS.iter().map(PathBuf::from).collect::<Vec<_>>())
}

/// argv from a `/proc/<pid>/cmdline` blob (NUL-separated).
pub fn parse_proc_cmdline(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    bytes
        .split(|b| *b == 0)
        .enumerate()
        // An empty argv[0] is preserved (it is evidence of no
        // argv0, and must not shift argv[1] into its place);
        // later empty fields are terminator padding here.
        .filter(|(i, p)| *i == 0 || !p.is_empty())
        .take(64)
        .map(|(_, p)| {
            // An oversized arg is blanked, not truncated: a cut
            // argv[0] must not become proc evidence, and the
            // lossy conversion must not allocate the whole arg.
            // Identity is judged whole, never sanitize-repaired:
            // `/usr/sbin/ss\u{200b}hd` or a control-suffixed
            // argv[0] must not be cleaned into a matching path,
            // and invalid UTF-8 is not lossy-repaired either.
            if p.len() > 512 {
                return String::new();
            }
            match std::str::from_utf8(p) {
                Ok(s)
                    if !s
                        .chars()
                        .any(|c| c.is_control() || crate::bundle::is_format_char(c)) =>
                {
                    s.to_string()
                }
                _ => String::new(),
            }
        })
        .collect()
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Only a runnable `.service` unit (not a socket/timer/path,
/// not a bare template) can be marked Running from /proc
/// evidence: a timer whose file carries an ExecStart= line is
/// not a running process.
fn proc_evidence_eligible(u: &UnitFile) -> bool {
    crate::units::parse_unit_name(&u.id)
        .is_ok_and(|n| n.kind == crate::units::UnitKind::Service && !n.is_template)
}

fn clean_binary_path(bin: &str) -> bool {
    bin.starts_with('/')
        && bin.len() <= 512
        && !basename(bin).is_empty()
        && !bin
            .chars()
            .any(|c| c.is_control() || crate::bundle::is_format_char(c))
}

/// One process's identity evidence: argv, the executable the
/// kernel reports (`/proc/<pid>/exe`, `None` when unreadable —
/// e.g. another user's process), and start time (field 22 of
/// `/proc/<pid>/stat`) so a caller can recheck PID reuse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcEvidence {
    pub pid: u32,
    pub argv: Vec<String>,
    pub exe: Option<String>,
    pub starttime: Option<u64>,
}

/// Merged-usr equivalence: `/bin/x` and `/usr/bin/x` (likewise
/// sbin/lib) are the same file on merged-usr systems.
fn exe_equivalent(exe: &str, bin: &str) -> bool {
    if exe == bin {
        return true;
    }
    for (a, b) in [
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
        ("/lib/", "/usr/lib/"),
        ("/lib64/", "/usr/lib64/"),
    ] {
        if let Some(rest) = bin.strip_prefix(a) {
            if exe == format!("{b}{rest}") {
                return true;
            }
        }
        if let Some(rest) = bin.strip_prefix(b) {
            if exe == format!("{a}{rest}") {
                return true;
            }
        }
    }
    false
}

/// Apply /proc evidence: a service is marked Running with a main
/// PID only when exactly one process is proven to be its
/// ExecStart binary and no other unit claims that binary.
///
/// argv[0] alone is attacker-controlled (`exec -a /usr/sbin/sshd
/// sleep`): a hit counts as strong only when `/proc/<pid>/exe`
/// verifies the binary, or weak when argv[0] is the exact
/// ExecStart path (or the `@`-custom argv[0]) and exe is
/// unreadable (another user's daemon). A same-basename process
/// that is neither compatible nor proven to be a different
/// executable blocks the verdict (uniqueness unproven) instead
/// of being filtered away. Ambiguity leaves state Unknown.
pub fn apply_proc_evidence(
    services: &mut [Service],
    units: &[UnitFile],
    procs: &[ProcEvidence],
) -> usize {
    if procs.len() > 8192 {
        return 0;
    }
    fn unit_binaries(u: &UnitFile) -> Vec<String> {
        if !u.exec_binaries.is_empty() {
            return u
                .exec_binaries
                .iter()
                .filter(|b| clean_binary_path(b))
                .cloned()
                .collect();
        }
        // Hand-built UnitFile without exec_binaries: fall back
        // to the display ExecStart's first token.
        match u.exec_start.split_whitespace().next() {
            Some(bin) if clean_binary_path(bin) => vec![bin.to_string()],
            _ => Vec::new(),
        }
    }
    let mut binary_owners: HashMap<String, usize> = HashMap::new();
    let mut unit_by_id: HashMap<&str, &UnitFile> = HashMap::new();
    let mut duplicate_ids: HashSet<&str> = HashSet::new();
    // Incomplete unit with unknown exec could own any binary:
    // attribution uniqueness is unproven while one exists.
    let unknown_exec_twin = units
        .iter()
        .any(|u| u.incomplete && !u.masked && unit_binaries(u).is_empty());
    if unknown_exec_twin {
        return 0;
    }
    for u in units {
        if let Some(prev) = unit_by_id.get(u.id.as_str()) {
            // Identical duplicate is one definition; a differing
            // twin poisons attribution for that id.
            if prev.exec_binaries != u.exec_binaries
                || prev.exec_argv0 != u.exec_argv0
                || prev.masked != u.masked
                || prev.incomplete != u.incomplete
            {
                duplicate_ids.insert(u.id.as_str());
            } else {
                continue;
            }
        } else {
            unit_by_id.insert(u.id.as_str(), u);
        }
        // Ownership counts every unit claiming the binary,
        // including masked/incomplete ones: excluding them
        // let a process be uniquely attributed to a complete
        // unit when an incomplete twin could own it.
        let mut bases: HashSet<String> = HashSet::new();
        for bin in unit_binaries(u) {
            bases.insert(basename(&bin).to_string());
        }
        for base in bases {
            *binary_owners.entry(base).or_default() += 1;
        }
    }
    // Duplicate pid evidence with different argv/exe is
    // contradictory: poison those pids entirely.
    let mut by_pid: HashMap<u32, &ProcEvidence> = HashMap::new();
    let mut poisoned_pids: HashSet<u32> = HashSet::new();
    for p in procs {
        if p.pid == 0 {
            continue;
        }
        match by_pid.get(&p.pid) {
            Some(prev) if prev.argv == p.argv && prev.exe == p.exe => {}
            Some(_) => {
                poisoned_pids.insert(p.pid);
            }
            None => {
                by_pid.insert(p.pid, p);
            }
        }
    }
    let procs: Vec<&ProcEvidence> = by_pid
        .into_values()
        .filter(|p| !poisoned_pids.contains(&p.pid))
        .collect();

    let mut matched = 0;
    let mut seen_ids: HashSet<String> = HashSet::new();
    for svc in services.iter_mut() {
        if !seen_ids.insert(svc.id.clone()) {
            continue;
        }
        if svc.startup == Startup::Masked {
            continue;
        }
        if duplicate_ids.contains(svc.id.as_str()) {
            continue;
        }
        let Some(u) = unit_by_id.get(svc.id.as_str()) else {
            continue;
        };
        if u.masked || u.incomplete || !proc_evidence_eligible(u) {
            continue;
        }
        let binaries = unit_binaries(u);
        if binaries.is_empty()
            || binaries
                .iter()
                .any(|b| binary_owners.get(basename(b)).copied().unwrap_or(0) != 1)
        {
            continue;
        }
        let mut candidates: Vec<u32> = Vec::new();
        let mut blocked = false;
        for bin in &binaries {
            let base = basename(bin);
            for p in &procs {
                let argv0 = p.argv.first().map(String::as_str).unwrap_or("");
                if argv0
                    .chars()
                    .any(|c| c.is_control() || crate::bundle::is_format_char(c))
                {
                    // Never sanitize-repair argv0 into a match;
                    // if the repaired form claims this binary,
                    // uniqueness is unproven.
                    let repaired = sanitize_text(argv0, 512);
                    if basename(&repaired) == base {
                        blocked = true;
                    }
                    continue;
                }
                let exe = p.exe.as_deref().filter(|e| !e.ends_with(" (deleted)"));
                let exe_verified = exe.is_some_and(|e| exe_equivalent(e, bin));
                let argv0_exact = argv0 == bin.as_str();
                let argv0_custom = !u.exec_argv0.is_empty() && argv0 == u.exec_argv0.as_str();
                let same_basename = basename(argv0) == base
                    || p.argv.get(1).is_some_and(|a| a == bin.as_str())
                    || exe.is_some_and(|e| basename(e) == base)
                    || (!u.exec_argv0.is_empty() && basename(argv0) == basename(&u.exec_argv0));
                if !same_basename && !exe_verified {
                    continue;
                }
                if exe_verified {
                    candidates.push(p.pid);
                } else if argv0_exact
                    || argv0_custom
                    || (p.argv.get(1).is_some_and(|a| a == bin.as_str())
                        && matches!(
                            basename(argv0),
                            "sh" | "bash"
                                | "dash"
                                | "zsh"
                                | "perl"
                                | "ruby"
                                | "node"
                                | "php"
                                | "python"
                                | "python3"
                        ))
                {
                    // Exact-path argv0 with unreadable exe
                    // (another user's daemon) is a weak
                    // candidate. Exact argv0 with a proven
                    // different exe is a spoof (`exec -a
                    // /usr/sbin/sshd sleep`) unless the exe is
                    // a script interpreter (shebang daemon:
                    // exe is /bin/sh, argv0 the script path).
                    // Shebang shape is argv = [interpreter,
                    // script, ...]: argv0 is the interpreter,
                    // argv1 the script. argv0 == script with an
                    // interpreter exe is `exec -a` spoofing.
                    let interpreter = exe.is_some_and(|e| {
                        let b = basename(e);
                        (matches!(
                            b,
                            "sh" | "bash"
                                | "dash"
                                | "zsh"
                                | "perl"
                                | "ruby"
                                | "node"
                                | "php"
                                | "python"
                                | "python3"
                        ) || b.starts_with("python3."))
                            && basename(argv0) == b
                            && p.argv.get(1).is_some_and(|a| a == bin.as_str())
                    });
                    if exe.is_none() || interpreter {
                        candidates.push(p.pid);
                    }
                } else if exe.is_some() {
                    // Proven different executable (spoofed
                    // argv0): not this unit, and not ambiguity.
                    continue;
                } else {
                    // Same basename, exe unreadable, argv0 not
                    // exact (`./daemon`, `/sbin/daemon`, bare
                    // name): may be this daemon; uniqueness is
                    // unproven.
                    blocked = true;
                }
            }
        }
        candidates.sort_unstable();
        candidates.dedup();
        if !blocked && candidates.len() == 1 {
            svc.state = ServiceState::Running;
            svc.main_pid = Some(candidates[0]);
            svc.active_state = "active".into();
            svc.sub_state = "proc-match".into();
            matched += 1;
        }
    }
    matched
}

/// A `/proc` entry name is a pid only in canonical spelling:
/// `+123`/`0123`/`0` are not entries the kernel creates, and
/// accepting them lets a planted directory mint Running evidence.
fn proc_pid_from_name(name: &str) -> Option<u32> {
    crate::parse_canonical_u64(name)
        .and_then(|p| u32::try_from(p).ok())
        .filter(|p| *p != 0 && *p <= i32::MAX as u32)
}

pub fn read_proc_cmdlines() -> Vec<ProcEvidence> {
    read_proc_cmdlines_in(Path::new("/proc"))
}

/// Scan a procfs root. Uniqueness is the whole point of this
/// evidence, so an incomplete scan proves nothing and returns
/// no evidence at all (rather than a truncated list that
/// `apply_proc_evidence` would mint Running from): any cap
/// exceeded (entries, pids, per-file or total bytes), any
/// unreadable cmdline, a cmdline not NUL-terminated (truncated
/// read), or an argv0 that is oversized / not clean UTF-8
/// identity text makes the scan incomplete. The one exception
/// is `NotFound`: the process exited between listing and
/// opening, so it is not a running duplicate. An empty cmdline
/// is a kernel thread / zombie — proven non-evidence, skipped.
/// `exe` unreadable for permission reasons is `None` (weak
/// evidence), not scan failure.
fn read_proc_cmdlines_in(dir: &Path) -> Vec<ProcEvidence> {
    const MAX_ENTRIES: usize = 32_768;
    const MAX_PIDS: usize = 8192;
    const MAX_CMDLINE_BYTES: usize = 64 * 1024;
    // Total byte budget across all cmdlines, not just per-file.
    const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut scanned = 0usize;
    let mut pids = 0usize;
    let mut total = 0usize;
    let mut out = Vec::new();
    for entry in rd {
        scanned += 1;
        if scanned > MAX_ENTRIES {
            return Vec::new();
        }
        let Ok(e) = entry else {
            return Vec::new();
        };
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(pid) = proc_pid_from_name(&name) else {
            continue;
        };
        pids += 1;
        if pids > MAX_PIDS {
            return Vec::new();
        }
        use std::io::Read;
        // Nonblocking open + fstat: a FIFO/device/directory
        // planted at cmdline must not block the scan, and a
        // non-regular file is unproven evidence (whole scan
        // returns nothing), never a proven kernel thread.
        let bytes = open_nonblocking(&e.path().join("cmdline")).and_then(|mut f| {
            if !f.metadata()?.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "cmdline is not a regular file",
                ));
            }
            let mut b = Vec::new();
            f.by_ref()
                .take((MAX_CMDLINE_BYTES + 1) as u64)
                .read_to_end(&mut b)
                .map(|_| b)
        });
        let bytes = match bytes {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Vec::new(),
        };
        if bytes.len() > MAX_CMDLINE_BYTES {
            return Vec::new();
        }
        total = total.saturating_add(bytes.len());
        if total > MAX_TOTAL_BYTES {
            return Vec::new();
        }
        if bytes.is_empty() {
            continue; // kernel thread / zombie: no argv0 evidence
        }
        if bytes.last() != Some(&0) || bytes.first() == Some(&0) {
            // Not NUL-terminated (truncated) or an empty argv0:
            // this process's identity is unproven.
            return Vec::new();
        }
        let argv0_raw = bytes.split(|b| *b == 0).next().unwrap_or(&[]);
        if argv0_raw.len() > 512
            || std::str::from_utf8(argv0_raw).is_err()
            || std::str::from_utf8(argv0_raw).is_ok_and(|s| {
                s.chars()
                    .any(|c| c.is_control() || crate::bundle::is_format_char(c))
            })
        {
            return Vec::new();
        }
        let argv = parse_proc_cmdline(&bytes);
        if argv.is_empty() || argv[0].is_empty() {
            continue;
        }
        // Executable identity from the kernel, not argv[0].
        let exe = match std::fs::read_link(e.path().join("exe")) {
            Ok(target) => {
                let text = target.to_string_lossy().into_owned();
                if text.len() <= 512
                    && !text
                        .chars()
                        .any(|c| c.is_control() || crate::bundle::is_format_char(c))
                {
                    Some(text)
                } else {
                    None
                }
            }
            // Exited between cmdline and exe: not evidence.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => None,
        };
        // Start time (stat field 22) for PID-reuse rechecks.
        let starttime = read_bounded_small(&e.path().join("stat"), 4096).and_then(|text| {
            // comm is parenthesised and may contain spaces/parens:
            // fields after the last ')' start at field 3.
            let rest = text.rsplit_once(')')?.1;
            rest.split_whitespace()
                .nth(19)
                .and_then(|f| f.parse::<u64>().ok())
        });
        out.push(ProcEvidence {
            pid,
            argv,
            exe,
            starttime,
        });
    }
    out
}

fn read_bounded_small(path: &Path, cap: usize) -> Option<String> {
    use std::io::Read as _;
    let mut f = open_nonblocking(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

/// Offline discovery: unit files + /proc evidence. Returns services
/// and a source note; empty when no unit files exist.
pub fn discover_offline() -> (Vec<Service>, String) {
    let report = enumerate_unit_files_report_in_kinds(
        &UNIT_DIRS.iter().map(PathBuf::from).collect::<Vec<_>>(),
        false,
    );
    let units = report.units;
    if units.is_empty() {
        return (Vec::new(), String::new());
    }
    let mut services: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
    // Truncated enumeration: a cut unit could own the binary,
    // so proc attribution uniqueness is unproven.
    let matched = if report.truncated {
        0
    } else {
        apply_proc_evidence(&mut services, &units, &read_proc_cmdlines())
    };
    crate::sort_services(&mut services);
    let mut note = format!(
        "systemctl unavailable; {} unit files on disk, state unknown except {matched} unique /proc process matches",
        units.len()
    );
    if report.truncated {
        note.push_str("; partial listing: unit enumeration was cut by a cap");
    }
    let incomplete = units.iter().filter(|u| u.incomplete).count();
    if incomplete > 0 {
        note.push_str(&format!("; {incomplete} unit file(s) incomplete"));
    }
    (services, note)
}

pub fn unit_file_detail(id: &str) -> Option<ServiceDetail> {
    let units = enumerate_unit_files();
    if let Some(u) = units.iter().find(|u| u.id == id) {
        return Some(u.to_detail());
    }
    // Declared/alias-link names resolve to their unit, but only
    // when exactly one unit claims the alias.
    let mut claimants = units.iter().filter(|u| u.aliases.iter().any(|a| a == id));
    match (claimants.next(), claimants.next()) {
        (Some(u), None) => Some(u.to_detail()),
        _ => None,
    }
}

#[cfg(test)]
fn proc(pid: u32, argv: Vec<String>) -> ProcEvidence {
    ProcEvidence {
        pid,
        argv,
        exe: None,
        starttime: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSHD: &str = "[Unit]\nDescription=OpenSSH server\nAfter=network.target auditd.service\nRequires=sshd-keygen.service\nWants=network-online.target\nConflicts=shutdown.target\n\n[Service]\nType=notify\nExecStart=/usr/sbin/sshd -D\nUser=root\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n";

    #[test]
    fn parses_unit_file_sections_and_deps() {
        let u = parse_unit_file("sshd.service", "/usr/lib/systemd/system/sshd.service", SSHD);
        assert_eq!(u.description, "OpenSSH server");
        assert_eq!(u.exec_start, "/usr/sbin/sshd -D");
        assert_eq!(u.after, vec!["network.target", "auditd.service"]);
        assert_eq!(u.requires, vec!["sshd-keygen.service"]);
        assert_eq!(u.conflicts, vec!["shutdown.target"]);
        assert_eq!(u.wanted_by, vec!["multi-user.target"]);
        assert_eq!(u.startup(), Startup::Disabled);
        assert_eq!(u.to_service().state, ServiceState::Unknown);
    }

    #[test]
    fn list_reset_and_continuation() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=a.target \\\n b.target\nAfter=\nAfter=c.target\n[Service]\nExecStart=-/bin/true\n",
        );
        assert_eq!(u.after, vec!["c.target"]);
        assert_eq!(u.exec_start, "/bin/true");
        assert_eq!(u.startup(), Startup::Static);
    }

    #[test]
    fn enumerate_precedence_masked_enabled() {
        let base = std::env::temp_dir().join(format!("crabby-svc-test-{}", std::process::id()));
        let etc = base.join("etc");
        let lib = base.join("lib");
        std::fs::create_dir_all(etc.join("multi-user.target.wants")).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(
            etc.join("a.service"),
            "[Unit]\nDescription=etc wins\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        std::fs::write(lib.join("a.service"), "[Unit]\nDescription=lib loses\n").unwrap();
        std::fs::write(lib.join("b.service"), "[Unit]\nDescription=B\n").unwrap();
        std::fs::write(lib.join("tpl@.service"), "[Unit]\nDescription=T\n").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/dev/null", etc.join("masked.service")).unwrap();
            std::os::unix::fs::symlink(
                etc.join("a.service"),
                etc.join("multi-user.target.wants/a.service"),
            )
            .unwrap();
        }
        // Enablement is recognised by the entry's presence in
        // the `.wants` directory; on non-Unix hosts (no
        // unprivileged symlinks) a plain file stands in for the
        // link so the same enumeration logic is exercised.
        #[cfg(not(unix))]
        std::fs::write(etc.join("multi-user.target.wants/a.service"), "").unwrap();
        let units = enumerate_unit_files_in(&[etc.clone(), lib.clone()]);
        let a = units.iter().find(|u| u.id == "a.service").unwrap();
        assert_eq!(a.description, "etc wins");
        assert_eq!(a.startup(), Startup::Enabled);
        assert!(units.iter().all(|u| !u.id.contains('@')));
        #[cfg(unix)]
        {
            let m = units.iter().find(|u| u.id == "masked.service").unwrap();
            assert_eq!(m.startup(), Startup::Masked);
            assert_eq!(m.to_service().state, ServiceState::Stopped);
        }
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn proc_evidence_unique_only() {
        let units = vec![
            parse_unit_file("sshd.service", "/x", SSHD),
            parse_unit_file(
                "other.service",
                "/y",
                "[Service]\nExecStart=/usr/sbin/sshd -D\n",
            ),
            parse_unit_file(
                "cron.service",
                "/z",
                "[Service]\nExecStart=/usr/sbin/crond -n\n",
            ),
        ];
        let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
        let procs = vec![
            proc(100, vec!["/usr/sbin/sshd".into(), "-D".into()]),
            proc(200, vec!["crond".into()]),
            proc(201, vec!["crond".into()]),
        ];
        // sshd binary claimed by two units; crond has two processes.
        assert_eq!(apply_proc_evidence(&mut svcs, &units, &procs), 0);
        assert!(svcs.iter().all(|s| s.state == ServiceState::Unknown));
        let units2 = vec![units[0].clone()];
        let mut svcs2 = vec![units2[0].to_service()];
        assert_eq!(apply_proc_evidence(&mut svcs2, &units2, &procs[..1]), 1);
        assert_eq!(svcs2[0].state, ServiceState::Running);
        assert_eq!(svcs2[0].main_pid, Some(100));
        assert_eq!(svcs2[0].sub_state, "proc-match");
    }

    #[test]
    fn hostile_unit_file_sanitised_and_redacted() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nDescription=evil\u{202e}name\nAfter=ok.target bad;rm ../../etc\n[Service]\nExecStart=/bin/app --password=hunter2 --token abc123 --port 8080\nEnvironment=SECRET=leak\n",
        );
        assert!(!u.description.contains('\u{202e}'));
        assert_eq!(u.after, vec!["ok.target"]);
        assert!(!u.exec_start.contains("hunter2") && !u.exec_start.contains("abc123"));
        assert!(u.exec_start.contains("--port 8080"));
        assert!(!format!("{u:?}").contains("leak"));
    }

    #[test]
    fn socket_timer_path_units_parse() {
        let sock = parse_unit_file(
            "app.socket",
            "/x",
            "[Unit]\nDescription=App socket\n[Socket]\nListenStream=/run/app.sock\nListenDatagram=127.0.0.1:5353\nAccept=yes\n[Install]\nWantedBy=sockets.target\n",
        );
        assert_eq!(
            sock.socket_listen,
            vec!["stream:/run/app.sock", "datagram:127.0.0.1:5353"]
        );
        assert_eq!(sock.socket_accept, Some(true));
        assert_eq!(sock.triggered_unit, "app.service", "same-stem default");
        assert!(sock.activation_summary().contains("app.service"));

        let timer = parse_unit_file(
            "backup.timer",
            "/x",
            "[Timer]\nOnCalendar=daily\nOnBootSec=15min\nPersistent=true\nUnit=backup-full.service\n[Install]\nWantedBy=timers.target\nAlso=backup.service\n",
        );
        assert_eq!(timer.timer_on_calendar, vec!["daily"]);
        assert_eq!(
            timer.timer_monotonic,
            vec![("OnBootSec".to_string(), "15min".to_string())]
        );
        assert!(timer.timer_persistent);
        assert_eq!(timer.triggered_unit, "backup-full.service");
        assert_eq!(timer.also, vec!["backup.service"]);

        let path = parse_unit_file(
            "inbox.path",
            "/x",
            "[Path]\nPathChanged=/srv/inbox\nDirectoryNotEmpty=/srv/queue\n",
        );
        assert_eq!(path.path_triggers.len(), 2);
        assert_eq!(path.triggered_unit, "inbox.service");

        // Hostile triggered-unit values are refused, default kept.
        let evil = parse_unit_file("x.timer", "/x", "[Timer]\nUnit=../../etc/passwd\n");
        assert_eq!(evil.triggered_unit, "x.service");
    }

    #[test]
    fn enumerate_kinds_instances_and_templates() {
        let base = std::env::temp_dir().join(format!("crabby-svc-kinds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        for (name, body) in [
            ("a.service", "[Service]\nExecStart=/bin/true\n"),
            ("a.socket", "[Socket]\nListenStream=/run/a.sock\n"),
            ("a.timer", "[Timer]\nOnCalendar=daily\n"),
            (
                "worker@queue1.service",
                "[Service]\nExecStart=/bin/worker\n",
            ),
            ("worker@.service", "[Service]\nExecStart=/bin/worker %i\n"),
            ("notes.txt", "ignore me"),
        ] {
            std::fs::write(base.join(name), body).unwrap();
        }
        let units = enumerate_unit_files_in(&[base.clone()]);
        let ids: Vec<&str> = units.iter().map(|u| u.id.as_str()).collect();
        assert!(ids.contains(&"a.socket") && ids.contains(&"a.timer"));
        assert!(
            ids.contains(&"worker@queue1.service"),
            "instances listed: {ids:?}"
        );
        assert!(!ids.contains(&"worker@.service"), "bare template hidden");
        assert!(!ids.contains(&"notes.txt"));
        let with_tpl = enumerate_unit_files_in_kinds(&[base.clone()], true);
        assert!(with_tpl.iter().any(|u| u.id == "worker@.service"));
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn hostile_crlf_continuation_dup_execstart_and_redaction() {
        let u = parse_unit_file("x.service", "/x", "[Unit]\r\nAfter=a.target \\\r\nExecStart=/bin/evil\r\n[Service]\r\nExecStart=/bin/true\r\n");
        assert_eq!(
            u.after,
            vec!["a.target"],
            "CRLF continuation must join, not inject"
        );
        assert_eq!(u.exec_start, "/bin/true");
        let dup = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=simple\nExecStart=/bin/a\nExecStart=/bin/b\n",
        );
        assert!(
            dup.exec_start.is_empty(),
            "duplicate ExecStart (non-oneshot) is invalid, got {:?}",
            dup.exec_start
        );
        let one = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/bin/a\nExecStart=/bin/b\n",
        );
        assert!(!one.exec_start.is_empty());
        let deps = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=.. . @ : ok.target ok.target\n",
        );
        assert_eq!(deps.after, vec!["ok.target"]);
        let red = redact_exec("/bin/app --api_key=sekrit --private-key sekrit2 Authorization: Bearer sekrit3 https://user:sekrit4@example.test/x");
        for s in ["sekrit", "sekrit2", "sekrit3", "sekrit4"] {
            assert!(!red.contains(s), "{s} in {red}");
        }
    }

    #[test]
    fn proc_cmdline_parse() {
        assert_eq!(parse_proc_cmdline(b"/bin/x\0-a\0\0"), vec!["/bin/x", "-a"]);
        assert!(parse_proc_cmdline(b"").is_empty());
    }

    #[test]
    fn proof5_redact_credential_forms() {
        for exec in [
            "/bin/app --client_secret sekrit1",
            "/bin/app --access_token sekrit2",
            "/bin/app --header X-Api-Key:sekrit3",
            "/bin/app Password: sekrit4",
            "/bin/app --password:sekrit5",
            r#"/bin/app {"password": "sekrit6"}"#,
        ] {
            let red = redact_exec(exec);
            assert!(!red.contains("sekrit"), "{exec} -> {red}");
        }
    }
    #[test]
    fn proof16_proc_evidence_never_pid0_masked_or_empty_binary() {
        let unit = parse_unit_file(
            "a.service",
            "/x/a.service",
            "[Service]\nExecStart=/usr/bin/daemon\n",
        );
        let mut svcs = vec![unit.to_service()];
        assert_eq!(
            apply_proc_evidence(
                &mut svcs,
                &[unit.clone()],
                &[proc(0, vec!["daemon".into()])]
            ),
            0
        );
        assert_ne!(svcs[0].state, ServiceState::Running);
        // Masked service/unit is never marked Running by a name match.
        let mut masked_unit = unit.clone();
        masked_unit.masked = true;
        let mut svcs = vec![masked_unit.to_service()];
        assert_eq!(
            apply_proc_evidence(
                &mut svcs,
                &[masked_unit],
                &[proc(42, vec!["daemon".into()])]
            ),
            0
        );
        assert_ne!(svcs[0].state, ServiceState::Running);
        // Empty basename on both sides is not a match.
        let slash = parse_unit_file("b.service", "/x/b.service", "[Service]\nExecStart=/\n");
        let mut svcs = vec![slash.to_service()];
        assert_eq!(
            apply_proc_evidence(&mut svcs, &[slash], &[proc(42, vec!["/".into()])]),
            0
        );
        // Oversized argv0 is not truncated into evidence; oversized
        // unit text is refused whole, not parsed as a prefix.
        let big_arg = vec![b'x'; 8192];
        assert_eq!(parse_proc_cmdline(&big_arg), vec![String::new()]);
        let big_unit = format!(
            "[Service]\nExecStart=/usr/bin/daemon\n#{}",
            "x".repeat(300_000)
        );
        assert_eq!(
            parse_unit_file("a.service", "/x/a.service", &big_unit).exec_start,
            ""
        );
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_install_without_target_is_static() {
        let empty = parse_unit_file(
            "a.service",
            "/x",
            "[Service]\nExecStart=/bin/a\n[Install]\n",
        );
        assert_eq!(empty.startup(), Startup::Static);
        let reset = parse_unit_file(
            "a.service",
            "/x",
            "[Install]\nWantedBy=multi-user.target\nWantedBy=\n",
        );
        assert_eq!(reset.startup(), Startup::Static);
        let wanted = parse_unit_file("a.service", "/x", "[Install]\nWantedBy=multi-user.target\n");
        assert_eq!(wanted.startup(), Startup::Disabled);
        let also = parse_unit_file("a.service", "/x", "[Install]\nAlso=other.service\n");
        assert_eq!(also.startup(), Startup::Disabled);
        let alias = parse_unit_file("a.service", "/x", "[Install]\nAlias=alias.service\n");
        assert_eq!(alias.startup(), Startup::Disabled);
    }

    #[test]
    fn proof49_socket_reset_bool_and_trigger_reset() {
        let sock = parse_unit_file(
            "app.socket",
            "/x",
            "[Socket]\nListenStream=/run/a.sock\nListenDatagram=127.0.0.1:5353\nListenStream=\nAccept=yes\nAccept=banana\nService=other.service\nService=\n",
        );
        assert_eq!(sock.socket_listen, vec!["datagram:127.0.0.1:5353"]);
        assert_eq!(sock.socket_accept, Some(true));
        assert_eq!(sock.triggered_unit, "app.service");
        let timer = parse_unit_file(
            "backup.timer",
            "/x",
            "[Timer]\nPersistent=yes\nPersistent=banana\nUnit=other.service\nUnit=\n",
        );
        assert!(timer.timer_persistent);
        assert_eq!(timer.triggered_unit, "backup.service");
    }

    #[test]
    fn proof49_proc_evidence_path_and_cmdline_truncation() {
        let unit = parse_unit_file("a.service", "/x", "[Service]\nExecStart=/usr/sbin/daemon\n");
        let run = |units: &[UnitFile], procs: &[ProcEvidence]| {
            let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
            // Duplicate service rows would confuse the count; keep one.
            svcs.truncate(1);
            apply_proc_evidence(&mut svcs, units, procs)
        };
        // Same basename, different absolute path: not evidence.
        assert_eq!(
            run(&[unit.clone()], &[proc(42, vec!["/tmp/daemon".into()])]),
            0
        );
        // Bare argv0 with unreadable exe is spoofable: no match.
        assert_eq!(run(&[unit.clone()], &[proc(42, vec!["daemon".into()])]), 0);
        assert_eq!(
            run(
                &[unit.clone()],
                &[proc(42, vec!["/usr/sbin/daemon".into()])]
            ),
            1
        );
        // Duplicate identical evidence is still one process/unit.
        assert_eq!(
            run(
                &[unit.clone(), unit.clone()],
                &[
                    proc(42, vec!["/usr/sbin/daemon".into()]),
                    proc(42, vec!["/usr/sbin/daemon".into()]),
                ],
            ),
            1
        );
        // Relative ExecStart is not a systemd-runnable binary path.
        let rel = parse_unit_file("b.service", "/x", "[Service]\nExecStart=daemon\n");
        assert_eq!(run(&[rel], &[proc(42, vec!["/tmp/daemon".into()])]), 0);
        // Empty argv0 is evidence of no argv0, not a shift to argv1.
        assert_eq!(parse_proc_cmdline(b"\0/bin/evil\0"), vec!["", "/bin/evil"]);
        // A >512-byte arg is blanked, never truncated into a match.
        let long = format!("/{}daemon", "x/".repeat(300));
        assert_eq!(parse_proc_cmdline(long.as_bytes()), vec![String::new()]);
    }
}

#[cfg(test)]
mod proof81_tests {
    use super::*;
    #[test]
    fn proof81_redact_more_credential_forms() {
        for exec in [
            "/bin/app https://host/x?token=sekrit1&y=2",
            "/bin/app ;password=sekrit2",
            "/bin/app --passphrase sekrit3",
            "/bin/app --pwd=sekrit4",
            "/bin/app https://sekrit5@host/x",
            "/bin/app --password \"sekrit6 tail\"",
            "/bin/app --password=\"sekrit7 tail\"",
        ] {
            let red = redact_exec(exec);
            assert!(!red.contains("sekrit"), "{exec} -> {red}");
            assert!(!red.contains("tail"), "{exec} -> {red}");
        }
    }
}

#[cfg(test)]
mod proof117_tests {
    use super::*;

    #[test]
    fn proof117_proc_pid_name_canonical() {
        assert_eq!(proc_pid_from_name("123"), Some(123));
        for bad in [
            "+123",
            "0123",
            "0",
            "",
            " 123",
            "123 ",
            "self",
            "9999999999",
        ] {
            assert_eq!(proc_pid_from_name(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof126_tests {
    use super::*;

    #[test]
    fn proof126_exec_start_prefix_grammar_and_systemd_booleans() {
        // systemd refuses duplicated/mutually-exclusive ExecStart
        // prefixes; stripping them all minted a runnable binary
        // (and proc-evidence Running) for a refused unit.
        for bad in ["--", "@@", "!!!", "::", "++", "!+", "+!"] {
            let u = parse_unit_file(
                "x.service",
                "/x",
                &format!("[Service]\nExecStart={bad}/bin/true argv0\n"),
            );
            assert_eq!(u.exec_start, "", "{bad:?} prefix accepted");
        }
        // Valid combinations keep working (verified against
        // systemd-analyze): each category once, !! as one, @ argv0.
        for good in ["-", "+", "!", "!!", ":", "@", "-+", ":+", "-!!", "-@"] {
            let u = parse_unit_file(
                "x.service",
                "/x",
                &format!("[Service]\nExecStart={good}/bin/true argv0\n"),
            );
            assert!(u.exec_start.starts_with("/bin/true"), "{good:?}: {u:?}");
        }
        // A later invalid ExecStart poisons, an empty reset clears.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/bin/true\nExecStart=--/bin/evil\n",
        );
        assert_eq!(u.exec_start, "");
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nExecStart=--/bin/evil\nExecStart=\nExecStart=/bin/true\n",
        );
        assert_eq!(u.exec_start, "/bin/true");
        // Full systemd boolean set: on/off/y/n/t/f are real values,
        // not invalid text that keeps the previous verdict.
        let sock = parse_unit_file("a.socket", "/x", "[Socket]\nAccept=off\nAccept=on\n");
        assert_eq!(sock.socket_accept, Some(true));
        let timer = parse_unit_file("a.timer", "/x", "[Timer]\nPersistent=yes\nPersistent=n\n");
        assert!(!timer.timer_persistent);
    }
}

#[cfg(test)]
mod proof147_tests {
    use super::*;

    #[test]
    fn proof147_format_spoof_identity_not_sanitized_into_truth() {
        // Sanitizing a format char out of Type= minted `oneshot`
        // and let a second ExecStart stand; User/Restart likewise
        // became clean identities. Refuse, do not repair.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\u{200b}\nUser=ro\u{200b}ot\nRestart=on-\u{200b}failure\nExecStart=/bin/a\nExecStart=/bin/b\n",
        );
        assert_eq!(u.service_type, "");
        assert_eq!(u.user, "");
        assert_eq!(u.restart, "");
        assert_eq!(u.exec_start, "", "multiple ExecStart without real oneshot");
        // Format-spoofed ExecStart binary must not sanitize into a
        // runnable path (proc-match evidence).
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nExecStart=/bin/tr\u{200b}ue\n",
        );
        assert_eq!(u.exec_start, "");
        // Socket/timer/path config values: refused whole, not repaired.
        let u = parse_unit_file(
            "x.socket",
            "/x",
            "[Socket]\nListenStream=/run/x\u{200b}.sock\n",
        );
        assert!(u.socket_listen.is_empty(), "{:?}", u.socket_listen);
        let u = parse_unit_file(
            "x.timer",
            "/x",
            "[Timer]\nOnCalendar=Mon\u{200b} *-*-*\nOnBootSec=5\u{200b}min\n",
        );
        assert!(u.timer_on_calendar.is_empty());
        assert!(u.timer_monotonic.is_empty());
        let u = parse_unit_file("x.path", "/x", "[Path]\nPathExists=/tmp/\u{200b}x\n");
        assert!(u.path_triggers.is_empty());
        // Clean pins still parse.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\nUser=root\nRestart=on-failure\nExecStart=/bin/true\n",
        );
        assert_eq!(u.service_type, "oneshot");
        assert_eq!(u.user, "root");
        assert_eq!(u.exec_start, "/bin/true");
    }

    #[test]
    fn proof147_list_unicode_separator_and_redact_key_folding() {
        // NBSP is not a systemd list separator: the joined token is
        // invalid and mints no dependencies. ASCII tab/space are.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=db.service\u{a0}cache.service\n",
        );
        assert!(u.after.is_empty(), "{:?}", u.after);
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=db.service\tcache.service\n",
        );
        assert_eq!(u.after, vec!["db.service", "cache.service"]);
        // Credential keys spelled fullwidth / with combining or
        // format chars between letters still redact the value.
        for exec in [
            "/bin/x --\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}=hunter2",
            "/bin/x --tok\u{200b}en=hunter2",
            "/bin/x --pass\u{301}word=hunter2",
            "/bin/x --\u{ff54}\u{ff4f}\u{ff4b}\u{ff45}\u{ff4e} hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        assert_eq!(redact_exec("/bin/x --verbose"), "/bin/x --verbose");
    }
}

#[cfg(test)]
mod resume1_guard_tests {
    use super::*;
    #[test]
    fn redact_spaced_equals_and_key_names() {
        for exec in [
            "/bin/x password = hunter2",
            "/bin/x --token = hunter2",
            "/bin/x password= hunter2",
            "/bin/x --key=hunter2",
            "/bin/x privateKey=hunter2",
            "/bin/x signing_key=hunter2",
            "/bin/x encryptionKey=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        assert!(redact_exec("/bin/x monkey=banana").contains("banana"));
    }
    #[test]
    fn unreadable_higher_precedence_unit_tombstones_vendor() {
        let base = std::env::temp_dir().join(format!("crabby-svc-tomb-{}", std::process::id()));
        let hi = base.join("hi");
        let lo = base.join("lo");
        std::fs::create_dir_all(&hi).unwrap();
        std::fs::create_dir_all(&lo).unwrap();
        // Dangling symlink in hi (unreadable), real unit in lo.
        #[cfg(unix)]
        std::os::unix::fs::symlink(base.join("gone"), hi.join("foo.service")).unwrap();
        std::fs::write(
            lo.join("foo.service"),
            "[Unit]\nDescription=Vendor\n[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
        // Relative mask in hi shadows lo copy: the target must
        // resolve lexically against hi to exactly /dev/null.
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            format!("{}dev/null", "../".repeat(hi.components().count() - 1)),
            hi.join("bar.service"),
        )
        .unwrap();
        std::fs::write(
            lo.join("bar.service"),
            "[Unit]\nDescription=VendorBar\n[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
        let units = enumerate_unit_files_in(&[hi, lo]);
        let foo = units.iter().find(|u| u.id == "foo.service").unwrap();
        assert!(!foo.description.contains("Vendor"), "{foo:?}");
        let bar = units.iter().find(|u| u.id == "bar.service").unwrap();
        assert!(bar.masked, "{bar:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod resume_services3_tests {
    use super::*;

    #[test]
    fn redact_bearer_token_scheme_and_dash_p_forms() {
        for exec in [
            "/bin/x Authorization: Bearer hunter2",
            "/bin/x Authorization: Token hunter2",
            "/bin/x Authorization:Bearer hunter2",
            "/bin/x Authorization=Bearer hunter2",
            "/bin/x Authorization:Token hunter2",
            "/bin/x --header=Authorization:Bearer hunter2",
            "/bin/x --header=Authorization: hunter2",
            "/bin/x --header Authorization: Token hunter2",
            "/bin/x Bearer hunter2",
            "/bin/x Token hunter2",
            "/bin/x Bearer:hunter2",
            "/bin/x Bearer=hunter2",
            "/bin/x --token=Bearer hunter2",
            "/bin/x --auth=Token hunter2",
            "/bin/x --header=X-Api-Key:hunter2",
            "/bin/mysql -p hunter2",
            "/bin/mysql -phunter2",
            "/bin/mysql -p=hunter2",
            "/bin/mysql -u root -phunter2 --port 3306",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // Non-credential arguments survive.
        assert!(redact_exec("/bin/x --port 8080 --verbose").contains("8080"));
    }

    fn daemon_unit(id: &str) -> UnitFile {
        parse_unit_file(id, "/x", "[Service]\nExecStart=/usr/sbin/daemon -n\n")
    }

    #[test]
    fn proc_evidence_only_service_units() {
        let procs = vec![proc(42, vec!["/usr/sbin/daemon".to_string()])];
        for id in ["a.timer", "a.socket", "a.path", "a.target", "a@.service"] {
            let unit = daemon_unit(id);
            let mut svcs = vec![unit.to_service()];
            assert_eq!(
                apply_proc_evidence(&mut svcs, &[unit], &procs),
                0,
                "{id} must not get proc Running"
            );
            assert_ne!(svcs[0].state, ServiceState::Running);
        }
        // Plain and instance services still match.
        for id in ["a.service", "a@inst.service"] {
            let unit = daemon_unit(id);
            let mut svcs = vec![unit.to_service()];
            assert_eq!(apply_proc_evidence(&mut svcs, &[unit], &procs), 1, "{id}");
            assert_eq!(svcs[0].state, ServiceState::Running);
        }
    }

    #[test]
    fn proc_evidence_truncation_and_spoofed_argv0_unproven() {
        let unit = daemon_unit("a.service");
        // argv0 is judged whole: format/control spoofs are not
        // sanitize-repaired into a match, alone or beside a
        // genuine process (uniqueness unproven).
        assert_eq!(
            parse_proc_cmdline("/usr/sbin/da\u{200b}emon\0".as_bytes()),
            vec![String::new()]
        );
        for procs in [
            vec![proc(42, vec!["/usr/sbin/da\u{200b}emon".to_string()])],
            vec![
                proc(42, vec!["/usr/sbin/daemon".to_string()]),
                proc(43, vec!["da\u{200b}emon".to_string()]),
            ],
            vec![
                proc(42, vec!["/usr/sbin/daemon".to_string()]),
                proc(43, vec!["daemon\u{1}".to_string()]),
            ],
        ] {
            let mut svcs = vec![unit.to_service()];
            assert_eq!(
                apply_proc_evidence(&mut svcs, &[unit.clone()], &procs),
                0,
                "{procs:?}"
            );
        }
        // A second compatible process hiding past a per-basename
        // hit cap: 1 compatible, 64 same-basename other-path,
        // then another compatible — not unique.
        let mut procs: Vec<ProcEvidence> = vec![proc(1, vec!["daemon".into()])];
        for i in 0..64 {
            procs.push(proc(100 + i, vec!["/tmp/daemon".into()]));
        }
        procs.push(proc(999, vec!["daemon".into()]));
        let mut svcs = vec![unit.to_service()];
        assert_eq!(apply_proc_evidence(&mut svcs, &[unit.clone()], &procs), 0);
        // Over-cap process list: truncated uniqueness proves
        // nothing, even though the visible match looks unique.
        let mut procs: Vec<ProcEvidence> = vec![proc(1, vec!["daemon".into()])];
        for i in 0..8192 {
            procs.push(proc(1000 + i, vec![format!("other{i}")]));
        }
        let mut svcs = vec![unit.to_service()];
        assert_eq!(apply_proc_evidence(&mut svcs, &[unit.clone()], &procs), 0);
        assert_ne!(svcs[0].state, ServiceState::Running);
    }

    #[test]
    fn proc_scan_unreadable_or_truncated_returns_no_evidence() {
        let base = std::env::temp_dir().join(format!("crabby-proc-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mk = |pid: &str, cmdline: &[u8]| {
            let d = base.join(pid);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("cmdline"), cmdline).unwrap();
            #[cfg(unix)]
            let _ = std::os::unix::fs::symlink("/usr/sbin/daemon", d.join("exe"));
        };
        mk("100", b"/usr/sbin/daemon\0-n\0");
        mk("101", b""); // kernel-thread style: proven non-evidence
        let scan = read_proc_cmdlines_in(&base);
        assert_eq!(scan.len(), 1, "{scan:?}");
        assert_eq!(scan[0].pid, 100);
        // Unreadable cmdline (a directory where the file belongs):
        // the whole scan is unproven, no evidence at all.
        std::fs::create_dir_all(base.join("102/cmdline")).unwrap();
        assert!(read_proc_cmdlines_in(&base).is_empty());
        std::fs::remove_dir_all(base.join("102")).unwrap();
        // Truncated cmdline (over the per-file cap).
        let mut big = b"/usr/sbin/daemon\0".to_vec();
        big.resize(70_000, b'x');
        big.push(0);
        mk("103", &big);
        assert!(read_proc_cmdlines_in(&base).is_empty());
        std::fs::remove_dir_all(base.join("103")).unwrap();
        // Not NUL-terminated: truncated read, unproven.
        mk("104", b"/usr/sbin/daemon");
        assert!(read_proc_cmdlines_in(&base).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod services4_resume1_tests {
    use super::*;

    #[test]
    fn redact_fullwidth_format_and_nbsp_no_panic_no_residue() {
        for exec in [
            // Fullwidth key, separator and value.
            "/bin/x --ｐａｓｓｗｏｒｄ＝ｈｕｎｔｅｒ２",
            "/bin/x --password＝hunter2",
            "/bin/x password：hunter2",
            "/bin/x --ｔｏｋｅｎ＝hunter2",
            // Format/combining chars in key and value.
            "/bin/x --tok\u{200b}en=hun\u{200b}ter2",
            "/bin/x --pass\u{301}word=hunter2",
            "/bin/x --password=hun\u{200b}ter2",
            // NBSP separators.
            "/bin/x --password\u{a0}hunter2",
            "/bin/x password\u{a0}=\u{a0}hunter2",
            "/bin/x --token\u{a0}hunter2",
            "/bin/x password:\u{a0}hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
            assert!(!out.contains("ｈｕｎｔｅｒ"), "{exec:?} -> {out:?}");
            assert!(!out.contains("ter2"), "partial residue {exec:?} -> {out:?}");
        }
    }

    #[test]
    fn redact_nested_user_key_compounds_otp_pin() {
        for exec in [
            "/bin/x --env=PASSWORD=hunter2",
            "/bin/x --config=token=hunter2",
            "/bin/x --set=auth.token=hunter2",
            "/bin/x https://host/x?a=1&token=hunter2&y=2",
            "/bin/x https://host/x?token=hunter2&password=hunter3",
            "/bin/x -u user:hunter2",
            "/bin/x --user user:hunter2",
            "/bin/x --user=user:hunter2",
            "/bin/x --proxy-user=user:hunter2",
            "/bin/x --proxy-user user:hunter2",
            "/bin/x -uuser:hunter2",
            "/bin/x accessKey=hunter2",
            "/bin/x masterkey=hunter2",
            "/bin/x masterKey=hunter2",
            "/bin/x secretKey=hunter2",
            "/bin/x license-key=hunter2",
            "/bin/x otp=hunter2",
            "/bin/x pin=hunter2",
            "/bin/x --otp hunter2",
            "/bin/x --pin hunter2",
            "/bin/x totp=hunter2",
            "/bin/x pinCode=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter"), "{exec:?} -> {out:?}");
        }
        // Non-credentials survive.
        assert!(redact_exec("/bin/x monkey=banana").contains("banana"));
        assert!(redact_exec("/bin/x donkey=banana").contains("banana"));
        assert!(redact_exec("/bin/x shipping=banana").contains("banana"));
        assert!(redact_exec("/bin/x --env=FOO=bar").contains("bar"));
        assert!(redact_exec("/bin/x --user root").contains("root"));
        assert!(redact_exec("/bin/x -u root").contains("root"));
        // Query neighbours are preserved, only the value goes.
        let out = redact_exec("/bin/x https://host/x?a=1&token=hunter2&y=2");
        assert!(out.contains("a=1") && out.contains("y=2"), "{out:?}");
        let out = redact_exec("/bin/x --env=PASSWORD=hunter2");
        assert!(out.contains("--env=PASSWORD="), "{out:?}");
    }

    #[test]
    fn description_is_redacted() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nDescription=sync token=hunter2 nightly\n[Service]\nExecStart=/bin/true\n",
        );
        assert!(!u.description.contains("hunter2"), "{:?}", u.description);
        assert!(u.description.contains("sync"), "{:?}", u.description);
        let u = parse_unit_file("x.service", "/x", "[Unit]\nDescription=OpenSSH server\n");
        assert_eq!(u.description, "OpenSSH server");
    }

    #[test]
    fn identity_fields_refuse_over_cap_and_invalid() {
        // Over-long id refuses whole, never truncates into another id.
        let long_id = format!("{}.service", "a".repeat(300));
        assert_eq!(parse_unit_file(&long_id, "/x", "").id, "");
        assert_eq!(parse_unit_file("evil\u{200b}.service", "/x", "").id, "");
        assert_eq!(parse_unit_file("ok.service", "/x", "").id, "ok.service");
        // User: over-cap and path-shaped refuse.
        let u = parse_unit_file(
            "x.service",
            "/x",
            &format!("[Service]\nUser={}\n", "u".repeat(65)),
        );
        assert_eq!(u.user, "");
        let u = parse_unit_file("x.service", "/x", "[Service]\nUser=../../etc\n");
        assert_eq!(u.user, "");
        let u = parse_unit_file("x.service", "/x", "[Service]\nUser=www-data\n");
        assert_eq!(u.user, "www-data");
        // ListenStream / OnCalendar: over-cap refuses, not truncates.
        let u = parse_unit_file(
            "x.socket",
            "/x",
            &format!("[Socket]\nListenStream=/run/{}.sock\n", "a".repeat(300)),
        );
        assert!(u.socket_listen.is_empty(), "{:?}", u.socket_listen);
        let u = parse_unit_file(
            "x.timer",
            "/x",
            &format!("[Timer]\nOnCalendar={}\n", "*-*-* 00:00 ".repeat(30)),
        );
        assert!(u.timer_on_calendar.is_empty(), "{:?}", u.timer_on_calendar);
        let u = parse_unit_file("x.timer", "/x", "[Timer]\nOnCalendar=daily\n");
        assert_eq!(u.timer_on_calendar, vec!["daily"]);
    }

    #[test]
    fn nbsp_key_does_not_mint_exec_start() {
        for text in [
            "[Service]\n\u{a0}ExecStart=/bin/evil\n",
            "[Service]\nExecStart\u{a0}=/bin/evil\n",
            "[Service]\nExecStart=\u{a0}/bin/evil\n",
            "[\u{a0}Service]\nExecStart=/bin/evil\n",
        ] {
            let u = parse_unit_file("x.service", "/x", text);
            assert_eq!(u.exec_start, "", "{text:?} -> {u:?}");
        }
        let u = parse_unit_file("x.service", "/x", "[Service]\n ExecStart = /bin/true\n");
        assert_eq!(u.exec_start, "/bin/true");
    }

    #[test]
    fn triggered_unit_normalised_and_validated() {
        let u = parse_unit_file("backup.timer", "/x", "[Timer]\nUnit=backup\n");
        assert_eq!(u.triggered_unit, "backup.service");
        let u = parse_unit_file("backup.timer", "/x", "[Timer]\nUnit=worker@q1\n");
        assert_eq!(u.triggered_unit, "worker@q1.service");
        for bad in [
            "other.target",
            "other.socket",
            "foo@.service",
            "foo@",
            "a:b.service",
            "a\\b.service",
        ] {
            let u = parse_unit_file("backup.timer", "/x", &format!("[Timer]\nUnit={bad}\n"));
            assert_eq!(
                u.triggered_unit, "backup.service",
                "{bad:?} must refuse, default kept"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn masked_only_exact_dev_null_after_lexical_resolution() {
        let base = std::env::temp_dir().join(format!("crabby-mask-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let deep = base.join("a/b/c");
        std::fs::create_dir_all(&deep).unwrap();
        let is_masked_link = |p: &Path| matches!(read_unit_file_bounded(p), UnitRead::Masked);
        let link = |dir: &Path, name: &str, target: &str| {
            let p = dir.join(name);
            std::os::unix::fs::symlink(target, &p).unwrap();
            p
        };
        assert!(is_masked_link(&link(&deep, "a.service", "/dev/null")));
        assert!(is_masked_link(&link(&deep, "b.service", "/dev/./null")));
        assert!(is_masked_link(&link(
            &deep,
            "c.service",
            &format!("{}dev/null", "../".repeat(deep.components().count() - 1))
        )));
        // Tail-shaped but resolves elsewhere: not a mask.
        assert!(!is_masked_link(&link(&deep, "d.service", "../../dev/null")));
        assert!(!is_masked_link(&link(&deep, "e.service", "/x/dev/null")));
        assert!(!is_masked_link(&link(&deep, "f.service", "dev/null")));
        assert!(!is_masked_link(&link(&deep, "g.service", "/dev/nullx")));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn proc_scan_fifo_cmdline_does_not_block() {
        let base = std::env::temp_dir().join(format!("crabby-proc-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("100")).unwrap();
        std::fs::write(base.join("100/cmdline"), b"/usr/sbin/daemon\0").unwrap();
        std::fs::create_dir_all(base.join("101")).unwrap();
        let fifo = base.join("101/cmdline");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            // Non-regular cmdline: scan unproven, returns at once
            // instead of blocking on the FIFO open.
            assert!(read_proc_cmdlines_in(&base).is_empty());
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod services5_resume1_tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-services5-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn proc_exe(pid: u32, argv0: &str, exe: Option<&str>) -> ProcEvidence {
        ProcEvidence {
            pid,
            argv: vec![argv0.to_string()],
            exe: exe.map(str::to_string),
            starttime: Some(1),
        }
    }

    #[test]
    fn redaction_bare_userinfo_new_keys_homoglyph_and_huge() {
        for exec in [
            "/bin/app user:hunter2@db.example",
            "/bin/app --oauth2-bearer hunter2",
            "/bin/app jwt=hunter2",
            "/bin/app private=hunter2",
            "/bin/app signature=hunter2",
            "/bin/app p\u{0430}ssword=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        let huge = format!("/bin/app {}", "pin=a;".repeat(43_000));
        let out = redact_exec(&huge);
        assert!(out.chars().count() <= 512, "{}", out.chars().count());
    }

    #[test]
    fn parser_incomplete_type_user_and_exec_tracking() {
        let u = parse_unit_file(
            "app.service",
            "/x",
            "[Service]\nType=banana\nUser=bad user!\nExecStart=@/usr/sbin/daemon custom-name -n\n",
        );
        assert!(u.incomplete);
        assert_eq!(u.service_type, "");
        assert_eq!(u.exec_argv0, "custom-name");
        assert_eq!(u.exec_binaries, ["/usr/sbin/daemon"]);

        let one = parse_unit_file(
            "one.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/usr/bin/first\nExecStart=/usr/bin/second\n",
        );
        assert_eq!(one.exec_binaries, ["/usr/bin/first", "/usr/bin/second"]);
    }

    #[cfg(unix)]
    #[test]
    fn enumeration_dropins_wants_alias_and_mask_chain() {
        let base = temp_dir("enum");
        let high = base.join("high");
        let low = base.join("low");
        std::fs::create_dir_all(high.join("app.service.d")).unwrap();
        std::fs::create_dir_all(low.join("app.service.d")).unwrap();
        std::fs::create_dir_all(high.join("multi-user.target.wants")).unwrap();
        std::fs::create_dir_all(high.join("random.service.wants")).unwrap();
        std::fs::write(
            low.join("app.service"),
            "[Service]\nExecStart=/usr/bin/vendor\n[Install]\nWantedBy=multi-user.target\nAlias=app-alias.service\n",
        )
        .unwrap();
        std::fs::write(
            low.join("app.service.d/10-override.conf"),
            "[Service]\nExecStart=\nExecStart=/usr/bin/low-override\n",
        )
        .unwrap();
        std::fs::write(
            high.join("app.service.d/10-override.conf"),
            "[Service]\nExecStart=\nExecStart=/usr/bin/high-override\n",
        )
        .unwrap();
        std::fs::write(
            low.join("masked.service"),
            "[Service]\nExecStart=/usr/bin/masked\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("masked.service", high.join("chain.service")).unwrap();
        std::os::unix::fs::symlink("/dev/null", high.join("masked.service")).unwrap();
        std::os::unix::fs::symlink(
            "../app.service",
            high.join("multi-user.target.wants/app-alias.service"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../app.service",
            high.join("random.service.wants/app.service"),
        )
        .unwrap();

        let report = enumerate_unit_files_report_in_kinds(&[high, low], false);
        assert!(!report.truncated);
        let app = report.units.iter().find(|u| u.id == "app.service").unwrap();
        assert_eq!(app.exec_binaries, ["/usr/bin/high-override"]);
        assert!(
            app.enabled_link,
            "alias enablement link enables the real unit"
        );
        assert!(app.aliases.iter().any(|a| a == "app-alias.service"));
        let masked = report
            .units
            .iter()
            .find(|u| u.id == "masked.service")
            .unwrap();
        assert!(masked.masked);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn proc_exe_spoof_ambiguity_custom_and_oneshot() {
        let unit = parse_unit_file(
            "daemon.service",
            "/x",
            "[Service]\nExecStart=/usr/sbin/daemon -n\n",
        );
        let run = |units: &[UnitFile], procs: &[ProcEvidence]| {
            let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
            apply_proc_evidence(&mut svcs, units, procs)
        };
        // Spoofed argv0, proven different exe: no match, no block
        // for a genuine exact-path process beside it.
        assert_eq!(
            run(
                &[unit.clone()],
                &[
                    proc_exe(10, "/usr/sbin/daemon", Some("/bin/sleep")),
                    proc_exe(11, "/usr/sbin/daemon", None),
                ],
            ),
            1
        );
        // Same basename, exe unreadable, argv0 not exact: blocks.
        assert_eq!(
            run(
                &[unit.clone()],
                &[
                    proc_exe(11, "/usr/sbin/daemon", None),
                    proc_exe(12, "./daemon", None),
                ],
            ),
            0
        );
        // Exe-verified merged-usr path counts.
        assert_eq!(
            run(
                &[unit.clone()],
                &[proc_exe(13, "daemon", Some("/sbin/daemon"))],
            ),
            1
        );

        let custom = parse_unit_file(
            "custom.service",
            "/x",
            "[Service]\nExecStart=@/usr/sbin/daemon custom-name\n",
        );
        assert_eq!(run(&[custom], &[proc_exe(14, "custom-name", None)]), 1);

        let one = parse_unit_file(
            "one.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/usr/bin/first\nExecStart=/usr/bin/second\n",
        );
        let other = parse_unit_file(
            "other.service",
            "/x",
            "[Service]\nExecStart=/usr/bin/first\n",
        );
        // First oneshot binary is claimed by another unit too.
        assert_eq!(
            run(
                &[one, other],
                &[proc_exe(15, "/usr/bin/second", Some("/usr/bin/second"))],
            ),
            0
        );
    }
}
