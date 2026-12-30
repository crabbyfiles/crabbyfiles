//! Lock-screen model: users, notification preview with privacy
//! filtering, media session, battery/network status, credential
//! entry, lockout/backoff, auto-lock policy and accessibility
//! settings.
//!
//! SECURITY BOUNDARY (read before integrating): by default this
//! module does NOT handle, store or verify real passwords or PINs,
//! and it does not lock any real session. [`CredentialEntry`]
//! deliberately tracks only the *length* of what was typed so the
//! preview can draw masked dots; the characters themselves are
//! discarded at the input boundary. The single exception is the
//! explicit opt-in `--auth=unix-chkpwd` mode: only then does the
//! controller keep typed characters, in a capped [`SecureEntry`]
//! that is wiped on clear/switch/submit/drop and handed only to a
//! [`SecureAuthenticator`] (the `unix_chkpwd` helper for the
//! current user). Real session locking still belongs to the
//! compositor / OS. See `docs/LOCK_SCREEN.md`.
//!
//! All state machines take `now` (Unix seconds) as a parameter so
//! lockout timing is deterministic in tests.

// Shared login/lock model (single copy in `crabby-auth`):
// credential entry, lockout, authenticator boundary, privacy.
pub use crabby_auth::family_gate::{
    load_family_gate, parse_family_gate, FamilyGate, GateDecision, GateVerdict,
};
pub use crabby_auth::{
    AuthContext, AuthOutcome, Authenticator, CredentialEntry, CredentialKind, DemoAuthenticator,
    LockoutPolicy, LockoutState, NotificationPrivacy, UnavailableAuthenticator,
};

// ---------- users ----------

#[derive(Clone, PartialEq, Eq)]
pub struct UserAccount {
    pub id: String,
    pub display_name: String,
    /// Short hint shown under the name, e.g. "Signed in" /
    /// "2 apps running". Never a credential hint.
    pub session_hint: String,
    pub signed_in: bool,
    /// True only for the labelled demo/render sample users.
    pub sample: bool,
}

/// Debug redacts id/session_hint: account ids and session
/// hints must not leak through a stray `{:?}` log line.
impl std::fmt::Debug for UserAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserAccount")
            .field("id", &"<redacted>")
            .field("display_name", &"<redacted>")
            .field("session_hint", &"<redacted>")
            .field("signed_in", &self.signed_in)
            .field("sample", &self.sample)
            .finish()
    }
}

impl UserAccount {
    pub fn new(
        id: impl Into<String>,
        display_name: impl Into<String>,
        session_hint: impl Into<String>,
        signed_in: bool,
    ) -> Self {
        Self {
            id: id.into(),
            display_name: display_name.into(),
            session_hint: session_hint.into(),
            signed_in,
            sample: false,
        }
    }

    /// Up-to-two-letter avatar initials drawn in a circle.
    pub fn initials(&self) -> String {
        // A word starting with a format/combining character
        // (bidi override, stray accent) must not yield that
        // invisible mark as the avatar initial. Bounded scan:
        // two avatar letters never justify walking (or
        // allocating over) an unbounded display name, so only
        // the first words within a bounded prefix are read;
        // a name whose first usable word lies past it falls
        // back to the id initial.
        let prefix: String = self.display_name.chars().take(512).collect();
        let cleaned: String = prefix
            .split_whitespace()
            .map(|word| {
                word.trim_start_matches(|c: char| {
                    c.is_control()
                        || crabby_auth::is_format_spoof(c)
                        || ('\u{300}'..='\u{36f}').contains(&c)
                })
            })
            .filter(|w| !w.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        crabby_auth::initials_for(&cleaned, &self.id)
    }
}

// ---------- notifications preview ----------

#[derive(Clone, PartialEq, Eq)]
pub struct LockNotification {
    pub id: u64,
    pub app: String,
    pub title: String,
    pub body: String,
    pub at_unix: i64,
    /// Sensitive notifications never show a body, even under
    /// [`NotificationPrivacy::ShowAll`] (e.g. one-time codes).
    pub sensitive: bool,
}

/// Debug never carries notification content: title/body can
/// hold one-time codes, and a stray `{:?}` log line must not
/// become the leak the privacy filter exists to prevent.
impl std::fmt::Debug for LockNotification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockNotification")
            .field("id", &self.id)
            .field("app", &"<redacted>")
            .field("title", &"<redacted>")
            .field("body", &"<redacted>")
            .field("at_unix", &self.at_unix)
            .field("sensitive", &self.sensitive)
            .finish()
    }
}

/// What the lock screen may render for one notification after the
/// privacy filter. `None` fields must not be drawn or announced.
#[derive(Clone, PartialEq, Eq)]
pub struct NotificationPreview {
    pub id: u64,
    pub app: Option<String>,
    pub title: Option<String>,
    pub body: Option<String>,
    pub at_unix: i64,
}

impl std::fmt::Debug for NotificationPreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Notification text can carry codes/secrets; never leak
        // it through Debug/logs (same rule as LockNotification).
        f.debug_struct("NotificationPreview")
            .field("id", &self.id)
            .field("app", &self.app.as_ref().map(|_| "<redacted>"))
            .field("title", &self.title.as_ref().map(|_| "<redacted>"))
            .field("body", &self.body.as_ref().map(|_| "<redacted>"))
            .field("at_unix", &self.at_unix)
            .finish()
    }
}

/// Fold a notification field for sensitivity matching:
/// fullwidth and common Cyrillic/Greek homoglyphs to ASCII,
/// leetspeak digits/symbols to letters, format/zero-width
/// characters dropped, lowercased. Display sanitising strips
/// zero-width characters, so classification must see through
/// them too — `pass\u{200b}word` displays as `password`.
fn fold_for_sensitivity(text: &str) -> String {
    // Head + tail budgets: padding at either end cannot
    // push a keyword/code out of the scanned window. Bounded
    // work: never count/skip over the whole field (a directly
    // constructed multi-megabyte title must not be scanned
    // end to end on every preview).
    let head: String = text.chars().take(4096).collect();
    let tail: String = if text.chars().nth(4096).is_some() {
        let mut tail: Vec<char> = text.chars().rev().take(4096).collect();
        tail.reverse();
        tail.into_iter().collect()
    } else {
        String::new()
    };
    // Union: main's caller rule (any field over 4096 chars
    // is sensitive outright) is retained in
    // notification_is_sensitive; head+tail folding here
    // additionally bounds direct fold work.
    let mut out = String::new();
    for c in head.chars().chain(std::iter::once(' ')).chain(tail.chars()) {
        let c = match c {
            // Fullwidth ASCII.
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            // Mathematical alphanumeric styles (bold, italic,
            // script, fraktur, double-struck, sans, mono...):
            // 13 blocks of A-Z/a-z from U+1D400. Reserved holes
            // in some blocks fold to a letter too — fail-closed.
            '\u{1d400}'..='\u{1d6a5}' => {
                let idx = (c as u32 - 0x1d400) % 52;
                if idx < 26 {
                    char::from_u32('A' as u32 + idx).unwrap_or(c)
                } else {
                    char::from_u32('a' as u32 + idx - 26).unwrap_or(c)
                }
            }
            // Modifier letters + accented vowels (proof14
            // lowercase, proof15 uppercase): they spell the
            // keyword visually in either case.
            // Macron/breve/ogonek/caron vowels spell the
            // keyword too (proof16: pāssword, sēcret).
            '\u{1d43}'
            | '\u{e0}'..='\u{e5}'
            | '\u{c0}'..='\u{c5}'
            | '\u{100}'..='\u{105}'
            | '\u{1ce}'
            | '\u{1de}'
            | '\u{1e1}' => 'a',
            '\u{1d47}' | '\u{1e02}'..='\u{1e07}' => 'b',
            '\u{1d9c}' | '\u{e7}' | '\u{c7}' | '\u{106}'..='\u{10d}' | '\u{1e08}' | '\u{1e09}' => {
                'c'
            }
            '\u{1d48}' | '\u{1d30}' | '\u{10e}'..='\u{111}' | '\u{1e0a}'..='\u{1e13}' => 'd',
            '\u{1d49}'
            | '\u{e8}'..='\u{eb}'
            | '\u{c8}'..='\u{cb}'
            | '\u{112}'..='\u{11b}'
            | '\u{1eb9}' => 'e',
            '\u{da0}' | '\u{1e1e}' | '\u{1e1f}' => 'f',
            '\u{1d4d}' | '\u{11c}'..='\u{123}' | '\u{1e20}' | '\u{1e21}' => 'g',
            '\u{2b0}' | '\u{124}'..='\u{127}' | '\u{1e22}'..='\u{1e2b}' => 'h',
            '\u{2071}'
            | '\u{ec}'..='\u{ef}'
            | '\u{cc}'..='\u{cf}'
            | '\u{12a}'..='\u{131}'
            | '\u{1d0}' => 'i',
            '\u{2b2}' | '\u{134}' | '\u{135}' => 'j',
            '\u{1d4f}' | '\u{136}'..='\u{138}' | '\u{1e30}'..='\u{1e35}' => 'k',
            '\u{2e1}' | '\u{139}'..='\u{142}' | '\u{1e36}'..='\u{1e3d}' => 'l',
            '\u{1d50}' | '\u{1e3e}'..='\u{1e43}' => 'm',
            '\u{207f}' | '\u{f1}' | '\u{d1}' | '\u{143}'..='\u{14b}' | '\u{1e44}'..='\u{1e4b}' => {
                'n'
            }
            '\u{1d52}'
            | '\u{f2}'..='\u{f6}'
            | '\u{d2}'..='\u{d6}'
            | '\u{14c}'..='\u{151}'
            | '\u{1d2}'
            | '\u{f8}'
            | '\u{d8}' => 'o',
            '\u{1d56}' | '\u{1e54}'..='\u{1e57}' => 'p',
            '\u{2b3}' | '\u{1d3f}' | '\u{154}'..='\u{159}' | '\u{1e58}'..='\u{1e5f}' => 'r',
            // Long s (proof16: paſſword) and caron/cedilla s.
            '\u{2e2}' | '\u{17f}' | '\u{15a}'..='\u{161}' | '\u{1e60}'..='\u{1e69}' => 's',
            '\u{1d57}' | '\u{162}'..='\u{167}' | '\u{1e6a}'..='\u{1e71}' => 't',
            '\u{1d58}'
            | '\u{f9}'..='\u{fc}'
            | '\u{d9}'..='\u{dc}'
            | '\u{16a}'..='\u{173}'
            | '\u{1d4}' => 'u',
            '\u{2b7}' | '\u{174}' | '\u{175}' | '\u{1e80}'..='\u{1e89}' => 'w',
            '\u{2e3}' | '\u{1e8a}'..='\u{1e8d}' => 'x',
            '\u{2b8}' | '\u{fd}' | '\u{ff}' | '\u{dd}' => 'y',
            '\u{1dbb}' | '\u{179}'..='\u{17e}' | '\u{1e90}'..='\u{1e95}' => 'z',
            // Subscript/letterlike/turned/math-Greek forms
            // (lock7): \u{209a}\u{2090}\u{209b}sword, \u{2119}assword,
            // c\u{1d6d0}de spell the keyword visually.
            '\u{2090}' | '\u{0250}' | '\u{1d6c2}' | '\u{1d6fc}' | '\u{1d736}' | '\u{1d770}'
            | '\u{1d7aa}' | '\u{1d6a8}' | '\u{1d6e2}' | '\u{1d71c}' | '\u{1d756}' | '\u{1d790}' => {
                'a'
            }
            '\u{2102}' => 'c',
            '\u{2091}' | '\u{01dd}' | '\u{1d6c6}' | '\u{1d700}' | '\u{1d73a}' | '\u{1d774}'
            | '\u{1d7ae}' => 'e',
            '\u{2095}' => 'h',
            '\u{2c7c}' => 'i',
            '\u{2096}' => 'k',
            '\u{2097}' => 'l',
            '\u{2098}' => 'm',
            '\u{2099}' => 'n',
            '\u{209a}' | '\u{2119}' => 'p',
            '\u{209b}' => 's',
            '\u{209c}' => 't',
            '\u{2093}' => 'x',
            '\u{1d6d0}' | '\u{1d70a}' | '\u{1d744}' | '\u{1d77e}' | '\u{1d7b8}' | '\u{1d6b6}'
            | '\u{1d6f0}' | '\u{1d72a}' | '\u{1d764}' | '\u{1d798}' => 'o',
            // Latin small capitals (proof13): they spell the
            // keyword visually while folding to nothing above.
            '\u{1d00}' => 'a',
            '\u{299}' => 'b',
            '\u{1d04}' => 'c',
            '\u{1d05}' => 'd',
            '\u{1d07}' => 'e',
            '\u{a730}' => 'f',
            '\u{262}' => 'g',
            '\u{29c}' => 'h',
            '\u{26a}' => 'i',
            '\u{1d0a}' => 'j',
            '\u{1d0b}' => 'k',
            '\u{29f}' => 'l',
            '\u{1d0d}' => 'm',
            '\u{274}' => 'n',
            '\u{1d0f}' => 'o',
            '\u{1d18}' => 'p',
            '\u{a7af}' => 'q',
            '\u{280}' | '\u{1d1a}' => 'r',
            '\u{a731}' => 's',
            '\u{1d1b}' => 't',
            '\u{1d1c}' => 'u',
            '\u{1d20}' => 'v',
            '\u{1d21}' => 'w',
            '\u{28f}' => 'y',
            '\u{1d22}' => 'z',
            // Circled / parenthesised letters.
            '\u{24b6}'..='\u{24cf}' => {
                char::from_u32('A' as u32 + (c as u32 - 0x24b6)).unwrap_or(c)
            }
            '\u{24d0}'..='\u{24e9}' => {
                char::from_u32('a' as u32 + (c as u32 - 0x24d0)).unwrap_or(c)
            }
            '\u{249c}'..='\u{24b5}' => {
                char::from_u32('a' as u32 + (c as u32 - 0x249c)).unwrap_or(c)
            }
            // Enclosed Alphanumeric Supplement (lock5):
            // squared / negative-circled / negative-squared
            // letters and regional indicators render as the
            // plain keyword.
            '\u{1f130}'..='\u{1f149}' => {
                char::from_u32('A' as u32 + (c as u32 - 0x1f130)).unwrap_or(c)
            }
            '\u{1f150}'..='\u{1f169}' => {
                char::from_u32('A' as u32 + (c as u32 - 0x1f150)).unwrap_or(c)
            }
            '\u{1f170}'..='\u{1f189}' => {
                char::from_u32('A' as u32 + (c as u32 - 0x1f170)).unwrap_or(c)
            }
            '\u{1f1e6}'..='\u{1f1ff}' => {
                char::from_u32('A' as u32 + (c as u32 - 0x1f1e6)).unwrap_or(c)
            }
            // Cyrillic homoglyphs.
            'а' | 'А' => 'a',
            'е' | 'Е' => 'e',
            'о' | 'О' => 'o',
            'р' | 'Р' => 'p',
            'с' | 'С' => 'c',
            'у' | 'У' => 'y',
            'х' | 'Х' => 'x',
            'і' | 'І' | 'ї' | 'Ї' => 'i',
            'ѕ' | 'Ѕ' => 's',
            'һ' | 'Һ' => 'h',
            'ј' | 'Ј' => 'j',
            'к' | 'К' => 'k',
            'м' | 'М' => 'm',
            'н' | 'Н' => 'h',
            'т' | 'Т' => 't',
            'в' | 'В' => 'b',
            // Greek homoglyphs.
            'α' | 'Α' => 'a',
            'ε' | 'Ε' => 'e',
            'ι' | 'Ι' => 'i',
            'κ' | 'Κ' => 'k',
            'ν' | 'Ν' => 'v',
            'ο' | 'Ο' => 'o',
            'ρ' | 'Ρ' => 'p',
            'τ' | 'Τ' => 't',
            'υ' | 'Υ' => 'u',
            'χ' | 'Χ' => 'x',
            'ω' | 'Ω' => 'w',
            '\u{251}' => 'a',
            // Greek sigma / Cyrillic ghe spell s/r (lock6).
            '\u{3c2}' | '\u{3c3}' | '\u{3a3}' => 's',
            '\u{433}' | '\u{413}' => 'r',
            // Letterlike symbols (lock6): script l, e, o, g.
            '\u{2113}' => 'l',
            '\u{212f}' => 'e',
            '\u{2134}' => 'o',
            '\u{210a}' => 'g',
            // Roman numerals that spell keyword letters.
            '\u{2160}' | '\u{2170}' => 'i',
            '\u{2164}' | '\u{2174}' => 'v',
            '\u{2169}' | '\u{2179}' => 'x',
            '\u{216c}' | '\u{217c}' => 'l',
            '\u{216d}' | '\u{217d}' => 'c',
            '\u{216e}' | '\u{217e}' => 'd',
            '\u{216f}' | '\u{217f}' => 'm',
            '\u{585}' => 'o',
            _ => c,
        };
        // Ligatures spell keywords visually (proof17: the
        // fi ligature in "verification"), so expand them;
        // U+2212 minus groups a digit code like a hyphen.
        match c {
            '\u{fb00}' => {
                out.push_str("ff");
                continue;
            }
            '\u{fb01}' => {
                out.push_str("fi");
                continue;
            }
            '\u{fb02}' => {
                out.push_str("fl");
                continue;
            }
            '\u{fb03}' => {
                out.push_str("ffi");
                continue;
            }
            '\u{fb04}' => {
                out.push_str("ffl");
                continue;
            }
            '\u{fb05}' | '\u{fb06}' => {
                out.push_str("st");
                continue;
            }
            '\u{2212}' => {
                out.push('-');
                continue;
            }
            _ => {}
        }
        // Non-ASCII decimal digits (Arabic-Indic, Devanagari,
        // Thai, and the other decimal-digit blocks proof5
        // enumerated) are digit codes too; fold them to ASCII
        // in this single fold so the code heuristic and leet
        // folding see them.
        let c = match c {
            '\u{660}'..='\u{669}' => char::from_u32('0' as u32 + c as u32 - 0x660).unwrap_or(c),
            '\u{6f0}'..='\u{6f9}' => char::from_u32('0' as u32 + c as u32 - 0x6f0).unwrap_or(c),
            '\u{966}'..='\u{96f}' => char::from_u32('0' as u32 + c as u32 - 0x966).unwrap_or(c),
            '\u{9e6}'..='\u{9ef}' => char::from_u32('0' as u32 + c as u32 - 0x9e6).unwrap_or(c),
            '\u{e50}'..='\u{e59}' => char::from_u32('0' as u32 + c as u32 - 0xe50).unwrap_or(c),
            '\u{1040}'..='\u{1049}' => char::from_u32('0' as u32 + c as u32 - 0x1040).unwrap_or(c),
            '\u{7c0}'..='\u{7c9}' => char::from_u32('0' as u32 + c as u32 - 0x7c0).unwrap_or(c),
            '\u{a66}'..='\u{a6f}' => char::from_u32('0' as u32 + c as u32 - 0xa66).unwrap_or(c),
            '\u{ae6}'..='\u{aef}' => char::from_u32('0' as u32 + c as u32 - 0xae6).unwrap_or(c),
            '\u{b66}'..='\u{b6f}' => char::from_u32('0' as u32 + c as u32 - 0xb66).unwrap_or(c),
            '\u{be6}'..='\u{bef}' => char::from_u32('0' as u32 + c as u32 - 0xbe6).unwrap_or(c),
            '\u{c66}'..='\u{c6f}' => char::from_u32('0' as u32 + c as u32 - 0xc66).unwrap_or(c),
            '\u{ce6}'..='\u{cef}' => char::from_u32('0' as u32 + c as u32 - 0xce6).unwrap_or(c),
            '\u{d66}'..='\u{d6f}' => char::from_u32('0' as u32 + c as u32 - 0xd66).unwrap_or(c),
            '\u{de6}'..='\u{def}' => char::from_u32('0' as u32 + c as u32 - 0xde6).unwrap_or(c),
            '\u{ed0}'..='\u{ed9}' => char::from_u32('0' as u32 + c as u32 - 0xed0).unwrap_or(c),
            '\u{f20}'..='\u{f29}' => char::from_u32('0' as u32 + c as u32 - 0xf20).unwrap_or(c),
            '\u{1090}'..='\u{1099}' => char::from_u32('0' as u32 + c as u32 - 0x1090).unwrap_or(c),
            '\u{17e0}'..='\u{17e9}' => char::from_u32('0' as u32 + c as u32 - 0x17e0).unwrap_or(c),
            '\u{1810}'..='\u{1819}' => char::from_u32('0' as u32 + c as u32 - 0x1810).unwrap_or(c),
            '\u{1946}'..='\u{194f}' => char::from_u32('0' as u32 + c as u32 - 0x1946).unwrap_or(c),
            '\u{19d0}'..='\u{19d9}' => char::from_u32('0' as u32 + c as u32 - 0x19d0).unwrap_or(c),
            '\u{1a80}'..='\u{1a89}' => char::from_u32('0' as u32 + c as u32 - 0x1a80).unwrap_or(c),
            '\u{1a90}'..='\u{1a99}' => char::from_u32('0' as u32 + c as u32 - 0x1a90).unwrap_or(c),
            '\u{1b50}'..='\u{1b59}' => char::from_u32('0' as u32 + c as u32 - 0x1b50).unwrap_or(c),
            '\u{1bb0}'..='\u{1bb9}' => char::from_u32('0' as u32 + c as u32 - 0x1bb0).unwrap_or(c),
            '\u{1c40}'..='\u{1c49}' => char::from_u32('0' as u32 + c as u32 - 0x1c40).unwrap_or(c),
            '\u{1c50}'..='\u{1c59}' => char::from_u32('0' as u32 + c as u32 - 0x1c50).unwrap_or(c),
            '\u{a620}'..='\u{a629}' => char::from_u32('0' as u32 + c as u32 - 0xa620).unwrap_or(c),
            '\u{a8d0}'..='\u{a8d9}' => char::from_u32('0' as u32 + c as u32 - 0xa8d0).unwrap_or(c),
            '\u{a900}'..='\u{a909}' => char::from_u32('0' as u32 + c as u32 - 0xa900).unwrap_or(c),
            '\u{a9d0}'..='\u{a9d9}' => char::from_u32('0' as u32 + c as u32 - 0xa9d0).unwrap_or(c),
            '\u{a9f0}'..='\u{a9f9}' => char::from_u32('0' as u32 + c as u32 - 0xa9f0).unwrap_or(c),
            '\u{aa50}'..='\u{aa59}' => char::from_u32('0' as u32 + c as u32 - 0xaa50).unwrap_or(c),
            '\u{abf0}'..='\u{abf9}' => char::from_u32('0' as u32 + c as u32 - 0xabf0).unwrap_or(c),
            // Remaining Nd blocks (proof6: Osmanya, Hanifi,
            // Brahmi, Sora, Chakma, Sharada, Khudawadi, Newa,
            // Tirhuta, Modi, Takri, Ahom, Warang, Dives,
            // Bhaiksuki, Masaram, Kawi, Mro, Tangsa, Pahaw,
            // Nyiakeng, Wancho, Adlam, segmented). Mathematical
            // digit styles are folded in the next match.
            '\u{104a0}'..='\u{104a9}' => {
                char::from_u32('0' as u32 + c as u32 - 0x104a0).unwrap_or(c)
            }
            '\u{10d30}'..='\u{10d39}' => {
                char::from_u32('0' as u32 + c as u32 - 0x10d30).unwrap_or(c)
            }
            '\u{11066}'..='\u{1106f}' => {
                char::from_u32('0' as u32 + c as u32 - 0x11066).unwrap_or(c)
            }
            '\u{110f0}'..='\u{110f9}' => {
                char::from_u32('0' as u32 + c as u32 - 0x110f0).unwrap_or(c)
            }
            '\u{11136}'..='\u{1113f}' => {
                char::from_u32('0' as u32 + c as u32 - 0x11136).unwrap_or(c)
            }
            '\u{111d0}'..='\u{111d9}' => {
                char::from_u32('0' as u32 + c as u32 - 0x111d0).unwrap_or(c)
            }
            '\u{112f0}'..='\u{112f9}' => {
                char::from_u32('0' as u32 + c as u32 - 0x112f0).unwrap_or(c)
            }
            '\u{11450}'..='\u{11459}' => {
                char::from_u32('0' as u32 + c as u32 - 0x11450).unwrap_or(c)
            }
            '\u{114d0}'..='\u{114d9}' => {
                char::from_u32('0' as u32 + c as u32 - 0x114d0).unwrap_or(c)
            }
            '\u{11650}'..='\u{11659}' => {
                char::from_u32('0' as u32 + c as u32 - 0x11650).unwrap_or(c)
            }
            '\u{116c0}'..='\u{116c9}' => {
                char::from_u32('0' as u32 + c as u32 - 0x116c0).unwrap_or(c)
            }
            '\u{11730}'..='\u{11739}' => {
                char::from_u32('0' as u32 + c as u32 - 0x11730).unwrap_or(c)
            }
            '\u{118e0}'..='\u{118e9}' => {
                char::from_u32('0' as u32 + c as u32 - 0x118e0).unwrap_or(c)
            }
            '\u{11950}'..='\u{11959}' => {
                char::from_u32('0' as u32 + c as u32 - 0x11950).unwrap_or(c)
            }
            '\u{11c50}'..='\u{11c59}' => {
                char::from_u32('0' as u32 + c as u32 - 0x11c50).unwrap_or(c)
            }
            '\u{11da0}'..='\u{11da9}' => {
                char::from_u32('0' as u32 + c as u32 - 0x11da0).unwrap_or(c)
            }
            '\u{11f50}'..='\u{11f59}' => {
                char::from_u32('0' as u32 + c as u32 - 0x11f50).unwrap_or(c)
            }
            '\u{16a60}'..='\u{16a69}' => {
                char::from_u32('0' as u32 + c as u32 - 0x16a60).unwrap_or(c)
            }
            '\u{16ac0}'..='\u{16ac9}' => {
                char::from_u32('0' as u32 + c as u32 - 0x16ac0).unwrap_or(c)
            }
            '\u{16b50}'..='\u{16b59}' => {
                char::from_u32('0' as u32 + c as u32 - 0x16b50).unwrap_or(c)
            }
            '\u{1e140}'..='\u{1e149}' => {
                char::from_u32('0' as u32 + c as u32 - 0x1e140).unwrap_or(c)
            }
            '\u{1e2f0}'..='\u{1e2f9}' => {
                char::from_u32('0' as u32 + c as u32 - 0x1e2f0).unwrap_or(c)
            }
            '\u{1e950}'..='\u{1e959}' => {
                char::from_u32('0' as u32 + c as u32 - 0x1e950).unwrap_or(c)
            }
            '\u{1fbf0}'..='\u{1fbf9}' => {
                char::from_u32('0' as u32 + c as u32 - 0x1fbf0).unwrap_or(c)
            }
            // No-form digits a bare code can be written in
            // (proof6): circled, parenthesised, superscript,
            // subscript.
            '\u{24ea}' => '0',
            '\u{2460}'..='\u{2468}' => char::from_u32('1' as u32 + c as u32 - 0x2460).unwrap_or(c),
            '\u{2474}'..='\u{247c}' => char::from_u32('1' as u32 + c as u32 - 0x2474).unwrap_or(c),
            '\u{2070}' => '0',
            '\u{b9}' => '1',
            '\u{b2}' => '2',
            '\u{b3}' => '3',
            '\u{2074}'..='\u{2079}' => char::from_u32('4' as u32 + c as u32 - 0x2074).unwrap_or(c),
            '\u{2080}'..='\u{2089}' => char::from_u32('0' as u32 + c as u32 - 0x2080).unwrap_or(c),
            // Dingbat / negative-circled / double-circled
            // digits (proof20): a code written in them is
            // still a code. 10-forms are left unfolded.
            '\u{24ff}' => '0',
            '\u{2776}'..='\u{277e}' => char::from_u32('1' as u32 + c as u32 - 0x2776).unwrap_or(c),
            '\u{2780}'..='\u{2788}' => char::from_u32('1' as u32 + c as u32 - 0x2780).unwrap_or(c),
            '\u{278a}'..='\u{2792}' => char::from_u32('1' as u32 + c as u32 - 0x278a).unwrap_or(c),
            '\u{24f5}'..='\u{24fd}' => char::from_u32('1' as u32 + c as u32 - 0x24f5).unwrap_or(c),
            _ => c,
        };
        // Mathematical alphanumeric, circled/parenthesised
        // and small-caps letters render as the plain keyword;
        // fold them to ASCII (holes in the math blocks map to
        // some letter, which is fail-closed for matching).
        let c = match c {
            '\u{1d400}'..='\u{1d6a5}' => {
                let off = (c as u32 - 0x1d400) % 52;
                char::from_u32(if off < 26 {
                    'A' as u32 + off
                } else {
                    'a' as u32 + off - 26
                })
                .unwrap_or(c)
            }
            '\u{1d7ce}'..='\u{1d7ff}' => {
                char::from_u32('0' as u32 + (c as u32 - 0x1d7ce) % 10).unwrap_or(c)
            }
            '\u{24b6}'..='\u{24cf}' => char::from_u32('A' as u32 + c as u32 - 0x24b6).unwrap_or(c),
            '\u{24d0}'..='\u{24e9}' => char::from_u32('a' as u32 + c as u32 - 0x24d0).unwrap_or(c),
            '\u{249c}'..='\u{24b5}' => char::from_u32('a' as u32 + c as u32 - 0x249c).unwrap_or(c),
            '\u{1d00}' => 'a',
            '\u{299}' => 'b',
            '\u{1d04}' => 'c',
            '\u{1d05}' => 'd',
            '\u{1d07}' => 'e',
            '\u{a730}' => 'f',
            '\u{262}' => 'g',
            '\u{29c}' => 'h',
            '\u{26a}' => 'i',
            '\u{1d0a}' => 'j',
            '\u{1d0b}' => 'k',
            '\u{29f}' => 'l',
            '\u{1d0d}' => 'm',
            '\u{274}' => 'n',
            '\u{1d0f}' => 'o',
            '\u{1d18}' => 'p',
            '\u{a7af}' => 'q',
            '\u{280}' => 'r',
            '\u{a731}' => 's',
            '\u{1d1b}' => 't',
            '\u{1d1c}' => 'u',
            '\u{1d20}' => 'v',
            '\u{1d21}' => 'w',
            '\u{28f}' => 'y',
            '\u{1d22}' => 'z',
            // Leet symbols are folded contextually in
            // notification_is_sensitive (lock5), not here:
            // unconditional folding glued a trailing `!`/`@`
            // onto short keywords ("code!" -> "codei").
            _ => c,
        };
        // Same extended format set the display sanitiser
        // strips: a narrower fold let a code/short term split
        // by U+206A/U+180B past the classifiers while
        // rendering as the plain sensitive text. Combining
        // diacriticals (proof15) fold away too:
        // `pa\u{301}ssword` displays as the keyword with an
        // accent, so the mark must not split the fold.
        if c.is_control()
            || crabby_auth::is_format_spoof(c)
            || matches!(
                c,
                '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}'
                    | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}'
                    | '\u{fe20}'..='\u{fe2f}'
                    | '\u{180e}' | '\u{feff}' | '\u{fe00}'..='\u{fe0f}'
                    | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e00ff}'
                    // Rest of the display sanitiser's strip
                    // set (lock8): musical combining marks,
                    // the Egyptian format joiner and
                    // private-use planes render blank/tofu
                    // and are stripped for display, so they
                    // must not split a keyword here either
                    // ("s<PUA>e<PUA>c<PUA>ret" displays as
                    // the plain secret).
                    | '\u{13440}' | '\u{1d17b}'..='\u{1d182}'
                    | '\u{e000}'..='\u{f8ff}' | '\u{f0000}'..='\u{ffffd}'
                    | '\u{100000}'..='\u{10fffd}'
            )
        {
            continue;
        }
        out.extend(c.to_lowercase());
    }
    out
}

/// Whether notification content must be treated as sensitive
/// on the lock screen, judged on the content itself (app,
/// title, body, category), not only a category an app chose
/// or a flag a caller set. Fail-closed: keyword, spaced/
/// leet/homoglyph-obfuscated keyword, and digit-code forms
/// all count. Bare `verification`/`security` stay sensitive.
pub fn notification_is_sensitive(app: &str, title: &str, body: &str, category: &str) -> bool {
    // Classify every field separately with its own budget:
    // joining/concatenating first let a padded category/app/title
    // push the actual code/keyword in another field past the fold
    // window, so it was never scanned. A field too long to scan
    // whole is sensitive, not clean (proof29 rule).
    let mut folded = String::new();
    for field in [category, app, title, body] {
        if field.chars().take(4097).count() > 4096 {
            return true;
        }
        folded.push_str(&fold_for_sensitivity(field));
        folded.push(' ');
    }
    // Leet symbols fold to letters before word splitting,
    // so `p@ssword`/`$ecret`/`pa!!word` are one word, not
    // fragments (proof8) — but only when the leet run is
    // followed by a letter (lock5). A trailing `!`/`@`/`$`
    // is punctuation: folding it glued it onto short
    // keywords ("Your code! 1234" -> "codei") and leaked
    // the code under HideBody.
    let chars: Vec<char> = folded.chars().collect();
    // One reverse pass (lock6): the per-symbol forward scan
    // was quadratic on a field of `!`/`@`/`$`.
    let mut followed = vec![false; chars.len()];
    let mut next_is_letter = false;
    for i in (0..chars.len()).rev() {
        followed[i] = next_is_letter;
        let c = chars[i];
        if !matches!(c, '@' | '$' | '!' | '+' | '\u{20ac}' | '|') && !c.is_ascii_digit() {
            next_is_letter = c.is_alphabetic();
        }
    }
    let folded: String = chars
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            let leet = match c {
                '@' => 'a',
                '$' => 's',
                '!' | '|' => 'i',
                '+' => 't',
                '\u{20ac}' => 'e',
                _ => return c,
            };
            // +/\u{20ac} also fold word-finally (lock7:
            // "cod\u{20ac}:", "secre+") when a letter precedes;
            // @/$/! trailing stay punctuation (lock5).
            let preceded = i > 0 && chars[i - 1].is_alphabetic();
            if followed[i] || (matches!(c, '+' | '\u{20ac}') && preceded) {
                leet
            } else {
                c
            }
        })
        .collect();
    // Word form: leet-folded, punctuation as separators.
    let words: Vec<String> = folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| {
            w.chars()
                .map(|c| match c {
                    '0' => 'o',
                    '1' => 'i',
                    '3' => 'e',
                    '4' => 'a',
                    '5' => 's',
                    '6' => 'b',
                    '7' => 't',
                    '8' => 'b',
                    '9' => 'g',
                    _ => c,
                })
                .collect()
        })
        .collect();
    const WORD_TERMS: &[&str] = &[
        "auth",
        "otp",
        "password",
        "passcode",
        "passphrase",
        "verification",
        "security",
        "2fa",
        "code",
        "pin",
        "token",
        "secret",
        "credential",
        "credentials",
        "login",
        "signin",
        "authentication",
        "authorization",
        "authenticator",
        "approve",
        "approval",
        "reset",
        "recovery",
        "bank",
        "payment",
        "mfa",
        "totp",
        "passkey",
        // Plural forms are the same claim ("your codes",
        // "PINs", "secrets" leaked past singular terms).
        "codes",
        "pins",
        "secrets",
        "passwords",
        "passcodes",
        "passphrases",
        "tokens",
        "passkeys",
        "otps",
        "logins",
        // Same-claim forms (proof24): hyphenated/spaced
        // "log-in" splits to log+in, and plural/derived
        // payment/banking/approval/reset leaked.
        "payments",
        "banking",
        "approvals",
        "resets",
        // Abbreviations + i18n code/password terms (lock7).
        "pwd",
        "passwd",
        "codigo",
        "codice",
        "kod",
        "sifre",
        "wachtwoord",
        "haslo",
        "motdepasse",
        "contrasena",
        "passwort",
        "senha",
    ];
    if words.iter().any(|w| WORD_TERMS.contains(&w.as_str())) {
        return true;
    }
    // Chunk-split keywords (lock7): "se cret", "co de",
    // cross-field app="se" title="cret" — exact concatenation
    // of 2-3 adjacent words, so author/codec/secretary (one
    // word, or a longer concatenation) stay clean.
    for width in [2usize, 3] {
        if words.windows(width).any(|w| {
            let joined: String = w.concat();
            WORD_TERMS.contains(&joined.as_str())
        }) {
            return true;
        }
    }
    // Elongated keyword (lock7): passsword/coode/seecret —
    // deleting one char from a doubled run yields the term.
    if words.iter().any(|w| {
        let chars: Vec<char> = w.chars().collect();
        // Bounded (lock8): deleting one char can only
        // yield a term when the word is one char longer
        // than a term (3..=14 chars). Without this, a
        // 4096-char doubled-letter word built a fresh
        // variant string per position — quadratic
        // allocation on every preview of a hostile title.
        (4..=15).contains(&chars.len())
            && (1..chars.len()).any(|i| {
                chars[i] == chars[i - 1] && {
                    let variant: String = chars
                        .iter()
                        .enumerate()
                        .filter(|(j, _)| *j != i)
                        .map(|(_, c)| *c)
                        .collect();
                    WORD_TERMS.contains(&variant.as_str())
                }
            })
    }) {
        return true;
    }
    // `1` also spells `l` (lock6: "1ogin"): try that fold too.
    if words.iter().any(|w| w.contains('1') || w.contains('i'))
        && folded
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .any(|w| {
                let alt: String = w
                    .chars()
                    .map(|c| match c {
                        '0' => 'o',
                        '1' => 'l',
                        '3' => 'e',
                        '4' => 'a',
                        '5' => 's',
                        '6' => 'b',
                        '7' => 't',
                        '8' => 'b',
                        '9' => 'g',
                        _ => c,
                    })
                    .collect();
                WORD_TERMS.contains(&alt.as_str())
            })
    {
        return true;
    }
    // Spaced/split short keywords (lock6): "s e c r e t",
    // "t.o.k.e.n", "p-i-n" — join runs of single-letter
    // words and check the joined run (and its prefixes, so
    // a trailing single letter cannot hide the term).
    {
        let raw_words: Vec<&str> = folded
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect();
        // Leet-fold singles too (lock7): "p 1 n", "c 0 d e",
        // "0 t p" join to pin/code/otp only after folding;
        // 1 also spells l, so track both runs.
        let mut run = String::new();
        let mut run_alt = String::new();
        for w in raw_words.iter().chain(std::iter::once(&"")) {
            if w.chars().count() == 1 {
                let c = w.chars().next().unwrap_or(' ');
                run.push(match c {
                    '0' => 'o',
                    '1' => 'i',
                    '3' => 'e',
                    '4' => 'a',
                    '5' => 's',
                    '6' => 'b',
                    '7' => 't',
                    '8' => 'b',
                    '9' => 'g',
                    _ => c,
                });
                run_alt.push(if c == '1' {
                    'l'
                } else {
                    run.chars().last().unwrap_or(c)
                });
                if WORD_TERMS.contains(&run.as_str()) || WORD_TERMS.contains(&run_alt.as_str()) {
                    return true;
                }
            } else {
                run.clear();
                run_alt.clear();
            }
        }
    }
    // Bare alphanumeric one-time code (lock6): a standalone
    // token of >=6 alphanumerics mixing >=2 letters and
    // >=2 digits (X7K9P2, ABC123) is a code shape even
    // with no keyword. Hiding an order id is fail-closed.
    if folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .any(|w| {
            let letters = w.chars().filter(|c| c.is_alphabetic()).count();
            let digits = w.chars().filter(|c| c.is_ascii_digit()).count();
            w.chars().count() >= 6
                && letters >= 2
                && digits >= 2
                && letters + digits == w.chars().count()
        })
    {
        return true;
    }
    // Keyword glued to a short code (PIN1234, code1234,
    // 1234pin, token1234): strip leading/trailing ASCII
    // digits from the pre-leet word, then leet-fold what
    // remains. Interior digits stay, so codec/author/
    // secretary/shipping negatives are unaffected.
    let glued = folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .any(|w| {
            let core = w.trim_matches(|c: char| c.is_ascii_digit());
            if core.is_empty() || core == w {
                return false;
            }
            let fold = |one: char| -> String {
                core.chars()
                    .map(|c| match c {
                        '0' => 'o',
                        '1' => one,
                        '3' => 'e',
                        '4' => 'a',
                        '5' => 's',
                        '6' => 'b',
                        '7' => 't',
                        '8' => 'b',
                        '9' => 'g',
                        _ => c,
                    })
                    .collect()
            };
            // 1ogin1234 (lock7): glued check needs the 1->l
            // fold too, not only 1->i.
            WORD_TERMS.contains(&fold('i').as_str()) || WORD_TERMS.contains(&fold('l').as_str())
        });
    if glued {
        return true;
    }
    // Squashed form catches spaced/hyphenated obfuscation
    // ("p a s s w o r d", "sign-in", "two-factor") for the
    // long distinctive terms, where substring false positives
    // are unlikely. Short terms stay word-boundary only, so
    // "author"/"codec"/"shipping" are not sensitive.
    let squashed: String = words.concat();
    const SQUASHED_TERMS: &[&str] = &[
        "password",
        "passcode",
        "passphrase",
        "verification",
        "onetimecode",
        "onetime",
        "twofactor",
        "signin",
        "login",
        "credential",
        "passkey",
        "securitycode",
        "verificationcode",
        "logincode",
        "authcode",
        // Squashed compounds with no covered single word:
        // "pincode"/"otpcode" as one word leaked past the
        // word-boundary `pin`/`otp` + `code` terms.
        "pincode",
        "otpcode",
        "2facode",
        "mfacode",
        "totpcode",
        "secretcode",
        "resetcode",
        "recoverycode",
        "accesscode",
        "unlockcode",
        // Key material (proof13): no single covered keyword.
        "privatekey",
        "seedphrase",
        "apikey",
        "secretkey",
        // "log in" is the same phrase as the `login` word term.
        "login",
        // Compounds whose single word is word-boundary only:
        // securityalert/paymentalert/recoveryalert glued.
        "security",
        "payment",
        "recovery",
        // Non-English credential keywords (lock4): German,
        // Spanish, French, Portuguese, Chinese.
        "passwort",
        "contrasena",
        "motdepasse",
        "senha",
        "\u{9a8c}\u{8bc1}\u{7801}",
        "\u{5bc6}\u{7801}",
    ];
    if SQUASHED_TERMS.iter().any(|t| squashed.contains(t)) {
        return true;
    }
    // Digit-code heuristic: a run of 6 or more digits,
    // optionally grouped by separators, is a code even with
    // no keyword — a longer run contains a code, it does not
    // stop being one at 9 digits. 4-5 digits count with a
    // keyword above already handled, so bare years/prices do
    // not hide ordinary notifications. (A grouped date such
    // as 2026-12-25 already counted under the old separator
    // list; widening below adds no new date false positive.)
    // The separator is any non-alphanumeric character —
    // spaces, punctuation, dashes, Unicode spaces and emoji
    // alike ("123\u{1f511}456" groups a code as visibly as
    // "123-456") — while a letter ends the run, so
    // "123a456" is two short numbers, not one grouped code.
    let mut run = 0usize;
    for c in folded.chars() {
        if c.is_ascii_digit() {
            run += 1;
            if run >= 6 {
                return true;
            }
        } else if !c.is_alphanumeric() && run > 0 {
            // Separator inside a digit run, e.g. "(123) 456".
            // Separators keep the run alive however wide the
            // padding (proof15: ten spaces); a separator run
            // with no following digit adds nothing.
        } else {
            run = 0;
        }
    }
    false
}

pub fn preview_notification(
    n: &LockNotification,
    privacy: NotificationPrivacy,
) -> NotificationPreview {
    // Every rendered field is sanitised and capped: app/title/
    // body are attacker-influenced strings on a lock screen.
    // Redact-before-cap (residuals): plain sanitising left
    // `Bearer …`/`Cookie: …`/userinfo shapes (no classifier
    // keyword) in app/title/body at every privacy level.
    let clean = |s: &str, max: usize| crate::shell::sanitize_redacted(s, max);
    // Defense in depth: never trust the stored flag alone —
    // a directly-constructed or misclassified notification
    // with a code in its content is sensitive here too.
    // Classify the sanitised fields that will actually be
    // rendered as well as the raw ones: two-sided padding
    // can push a code out of the raw fold window while
    // sanitising collapses the padding and reveals it.
    // Sanitise once (lock8): the exact strings classified
    // are the exact strings rendered, and a hostile field
    // is not re-scanned for every privacy branch.
    let clean_app = clean(&n.app, 64);
    let clean_title = clean(&n.title, 120);
    let clean_body = clean(&n.body, 240);
    let sensitive = n.sensitive
        || notification_is_sensitive(&n.app, &n.title, &n.body, "")
        || notification_is_sensitive(&clean_app, &clean_title, &clean_body, "");
    match privacy {
        NotificationPrivacy::HideAll => NotificationPreview {
            id: n.id,
            app: None,
            title: None,
            body: None,
            at_unix: n.at_unix,
        },
        NotificationPrivacy::HideBody => NotificationPreview {
            id: n.id,
            // The app field is attacker-chosen too: a spoofed
            // app name can itself carry the secret, so it is
            // hidden for sensitive notifications.
            app: if sensitive { None } else { Some(clean_app) },
            // A sensitive title can itself carry the secret
            // ("Your code is 123456"), so it is hidden too
            // unless the user opted into ShowAll.
            title: if sensitive { None } else { Some(clean_title) },
            body: None,
            at_unix: n.at_unix,
        },
        NotificationPrivacy::ShowAll => NotificationPreview {
            id: n.id,
            app: Some(clean_app),
            title: Some(clean_title),
            body: if sensitive { None } else { Some(clean_body) },
            at_unix: n.at_unix,
        },
    }
}

/// `now`, `5 min ago`, `2 h ago`, `3 d ago`.
pub fn relative_age(at_unix: i64, now_unix: i64) -> String {
    // Beyond small clock skew, a future timestamp is not
    // "now" — say so instead of dressing it as fresh.
    if at_unix > now_unix.saturating_add(300) {
        return "future-dated".into();
    }
    let secs = now_unix.saturating_sub(at_unix).max(0);
    if secs < 60 {
        "now".into()
    } else if secs < 3600 {
        format!("{} min ago", secs / 60)
    } else if secs < 86_400 {
        format!("{} h ago", secs / 3600)
    } else {
        format!("{} d ago", secs / 86_400)
    }
}

// ---------- media session ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaybackState {
    Playing,
    Paused,
    Stopped,
}

/// Model of an OS media session (MPRIS on Linux, SMTC on Windows,
/// Now Playing on macOS). In live mode the binary fills this from
/// a real MPRIS player and drives that player; in demo/render it
/// is labelled sample data and controls mutate only the model.
#[derive(Clone, PartialEq)]
pub struct MediaSession {
    pub title: String,
    pub artist: String,
    pub album: String,
    pub state: PlaybackState,
    pub position_secs: i64,
    pub duration_secs: i64,
    /// 0..=100 when the player reports a volume; `None` when it
    /// does not (never invented).
    pub volume: Option<u8>,
    pub can_next: bool,
    pub can_previous: bool,
    pub can_play_pause: bool,
    /// MPRIS CanControl: false disables every transport and
    /// volume change, whatever the individual caps say.
    pub can_control: bool,
}

/// Debug redacts track metadata (title/artist/album are
/// private listening history on a lock screen).
impl std::fmt::Debug for MediaSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaSession")
            .field("title", &"<redacted>")
            .field("artist", &"<redacted>")
            .field("album", &"<redacted>")
            .field("state", &self.state)
            .field("position_secs", &self.position_secs)
            .field("duration_secs", &self.duration_secs)
            .field("volume", &self.volume)
            .field("can_next", &self.can_next)
            .field("can_previous", &self.can_previous)
            .field("can_play_pause", &self.can_play_pause)
            .field("can_control", &self.can_control)
            .finish()
    }
}

impl MediaSession {
    pub fn toggle(&mut self) {
        if !self.can_control || !self.can_play_pause {
            return;
        }
        self.state = match self.state {
            PlaybackState::Playing => PlaybackState::Paused,
            // Nothing to play: a stopped/empty session stays
            // stopped instead of claiming to play silence.
            PlaybackState::Stopped if self.duration_secs <= 0 => PlaybackState::Stopped,
            // Same for a paused empty/stale session (proof20):
            // toggling must not claim to play silence.
            PlaybackState::Paused if self.duration_secs <= 0 => PlaybackState::Paused,
            _ => PlaybackState::Playing,
        };
    }
    pub fn next(&mut self) -> bool {
        if !self.can_control
            || !self.can_next
            || self.duration_secs <= 0
            || self.state == PlaybackState::Stopped
        {
            return false;
        }
        self.position_secs = 0;
        true
    }
    pub fn previous(&mut self) -> bool {
        if !self.can_control
            || !self.can_previous
            || self.duration_secs <= 0
            || self.state == PlaybackState::Stopped
        {
            return false;
        }
        // Convention: restart the track if well into it.
        self.position_secs = 0;
        true
    }
    pub fn seek(&mut self, position_secs: i64) {
        if !self.can_control || self.state == PlaybackState::Stopped {
            return;
        }
        self.position_secs = position_secs.clamp(0, self.duration_secs.max(0));
    }
    /// Advance while playing; clamps at the end and pauses there.
    pub fn tick(&mut self, elapsed_secs: i64) {
        if self.state != PlaybackState::Playing || elapsed_secs <= 0 {
            return;
        }
        self.position_secs = self.position_secs.saturating_add(elapsed_secs);
        if self.duration_secs <= 0 || self.position_secs >= self.duration_secs {
            self.position_secs = self.duration_secs.max(0);
            self.state = PlaybackState::Paused;
        }
    }
    pub fn progress(&self) -> f32 {
        if self.duration_secs <= 0 {
            0.0
        } else {
            (self.position_secs as f32 / self.duration_secs as f32).clamp(0.0, 1.0)
        }
    }
    pub fn set_volume(&mut self, volume: i32) {
        // Only a controllable player that reported a volume
        // gets one set.
        if self.can_control && self.volume.is_some() {
            self.volume = Some(volume.clamp(0, 100) as u8);
        }
    }
}

/// `3:24` / `1:02:03`.
pub fn format_media_time(secs: i64) -> String {
    let secs = secs.max(0);
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

// ---------- battery / network status ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatteryState {
    Charging,
    Discharging,
    Full,
    /// Plugged in but not charging (sysfs `Not charging`).
    NotCharging,
    /// A battery exists but its state/charge could not be read.
    Unknown,
    /// Desktop / no battery reported by the OS.
    NoBattery,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatteryStatus {
    /// 0..=100 when known; `None` for no battery or an unreadable
    /// charge. There is deliberately no default percentage.
    pub percent: Option<u8>,
    pub state: BatteryState,
    /// Minutes to full (charging) or empty (discharging), if known.
    pub minutes_remaining: Option<i64>,
}

impl BatteryStatus {
    pub fn new(percent: i32, state: BatteryState, minutes_remaining: Option<i64>) -> Self {
        Self {
            // Out-of-range readings are unknown, not clamped
            // into plausible facts (999% is not 100%).
            percent: if state == BatteryState::NoBattery || !(0..=100).contains(&percent) {
                None
            } else {
                Some(percent as u8)
            },
            state,
            minutes_remaining: minutes_remaining.filter(|m| (1..=7 * 24 * 60).contains(m)),
        }
    }
    /// Honest absent-battery state (desktop / VM / no sysfs entry).
    pub fn no_battery() -> Self {
        Self {
            percent: None,
            state: BatteryState::NoBattery,
            minutes_remaining: None,
        }
    }
    pub fn unknown() -> Self {
        Self {
            percent: None,
            state: BatteryState::Unknown,
            minutes_remaining: None,
        }
    }
    pub fn is_low(&self) -> bool {
        self.state == BatteryState::Discharging && self.percent.map(|p| p <= 20).unwrap_or(false)
    }
    pub fn label(&self) -> String {
        // Forged out-of-range percent/minutes are unknown,
        // not clamped into plausible facts.
        let pct = self.percent.filter(|p| *p <= 100);
        match (self.state, pct) {
            (BatteryState::NoBattery, _) => "No battery".into(),
            (BatteryState::Unknown, None) => "Battery unknown".into(),
            // "Full" at a low percentage is contradictory
            // sysfs state; trust the percentage, drop the claim.
            (BatteryState::Full, Some(p)) if p >= 90 => format!("Battery {p}% · full"),
            (BatteryState::NotCharging, Some(p)) => {
                format!("Battery {p}% · not charging")
            }
            (BatteryState::Charging, Some(p)) => match self.minutes_remaining {
                Some(m) if (1..=7 * 24 * 60).contains(&m) => {
                    format!("Battery {p}% · charging, {} to full", fmt_mins(m))
                }
                _ => format!("Battery {p}% · charging"),
            },
            (BatteryState::Discharging, Some(p)) => match self.minutes_remaining {
                Some(m) if (1..=7 * 24 * 60).contains(&m) => {
                    format!("Battery {p}% · {} left", fmt_mins(m))
                }
                _ => format!("Battery {p}%"),
            },
            (_, Some(p)) => format!("Battery {p}%"),
            (_, None) => "Battery unknown".into(),
        }
    }
}

fn fmt_mins(m: i64) -> String {
    let m = m.clamp(0, 7 * 24 * 60);
    if m >= 60 {
        format!("{} h {:02} min", m / 60, m % 60)
    } else {
        format!("{m} min")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkKind {
    Wifi,
    Ethernet,
    /// Default route through a tunnel interface (wg/tun/...):
    /// online, but not Ethernet (proof20).
    Tunnel,
    Offline,
    AirplaneMode,
}

#[derive(Clone, PartialEq, Eq)]
pub struct NetworkStatus {
    pub kind: NetworkKind,
    /// SSID for Wi-Fi. Shown on the lock screen only because the
    /// user is physically present; never exposed to the agent API.
    pub ssid: Option<String>,
    /// 0..=4 bars for Wi-Fi.
    pub signal_bars: u8,
    pub vpn_active: bool,
}

/// Debug never carries the SSID (see the field note).
impl std::fmt::Debug for NetworkStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkStatus")
            .field("kind", &self.kind)
            .field("ssid", &self.ssid.as_ref().map(|_| "<redacted>"))
            .field("signal_bars", &self.signal_bars)
            .field("vpn_active", &self.vpn_active)
            .finish()
    }
}

impl NetworkStatus {
    /// Signal bars clamped to the 0..=4 model range.
    pub fn bars(&self) -> u8 {
        self.signal_bars.min(4)
    }
    pub fn label(&self) -> String {
        let base = match self.kind {
            NetworkKind::Wifi => match &self.ssid {
                // SSIDs are broadcast by strangers: sanitise and
                // cap before they reach the lock screen.
                Some(ssid) => {
                    let clean = crate::shell::sanitize_redacted(ssid, 32);
                    if clean.is_empty() {
                        "Wi-Fi".into()
                    } else {
                        format!("Wi-Fi · {clean}")
                    }
                }
                None => "Wi-Fi".into(),
            },
            NetworkKind::Ethernet => "Ethernet".into(),
            NetworkKind::Tunnel => "Tunnel".into(),
            NetworkKind::Offline => "Offline".into(),
            NetworkKind::AirplaneMode => "Airplane mode".into(),
        };
        // A forged Offline/Airplane status must not claim a
        // VPN (proof16): the claim needs a live link kind.
        if self.vpn_active
            && matches!(
                self.kind,
                NetworkKind::Wifi | NetworkKind::Ethernet | NetworkKind::Tunnel
            )
        {
            format!("{base} · VPN on")
        } else {
            base
        }
    }
}

// ---------- secure entry (opt-in real-auth mode only) ----------

/// Best-effort wipe the compiler may not elide.
pub(crate) fn wipe_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: b is a valid, uniquely borrowed byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::hint::black_box(bytes);
}

fn wipe_spare(bytes: &mut Vec<u8>) {
    for slot in bytes.spare_capacity_mut() {
        // SAFETY: slot is valid, uniquely borrowed memory.
        unsafe { std::ptr::write_volatile(slot.as_mut_ptr(), 0) };
    }
    std::hint::black_box(bytes);
}

/// One character class rule for every credential collection
/// path (typed, pasted, secure buffer): a paste must not be
/// able to mint a credential containing a character typing
/// would have refused, or vice versa.
fn credential_char_ok(kind: CredentialKind, c: char) -> bool {
    match kind {
        CredentialKind::Pin => c.is_ascii_digit(),
        // Parity with login SecureEntry / CredentialEntry:
        // one shared format-spoof set, not a narrower
        // hand list a lock-only password could slip past.
        // crabby_auth::is_format_spoof is a superset of
        // proof16's invisible-char list (soft hyphen, ALM,
        // MVS, variation selectors, CGJ, Khmer inherent,
        // tags), so this keeps both contracts.
        CredentialKind::Password => {
            !c.is_control()
                && !crabby_auth::is_format_spoof(c)
                // Tag chars past the shared set's U+E007F end
                // (proof23 explicit list) stay refused too.
                && !matches!(c, '\u{1d17b}'..='\u{1d182}' | '\u{e0080}'..='\u{e00ff}')
                // Depth-2: the rest of the display sanitiser's
                // strip set (lock8) is refused here too. A
                // private-use / noncharacter / Egyptian-joiner
                // character renders blank or as tofu, so a
                // pasted password containing one is a different
                // credential from the one the user can see or
                // retype; the masked dots must not hide that.
                && !matches!(
                    c,
                    '\u{13440}'
                        | '\u{fdd0}'..='\u{fdef}'
                        | '\u{e000}'..='\u{f8ff}'
                        | '\u{f0000}'..='\u{ffffd}'
                        | '\u{100000}'..='\u{10fffd}'
                )
        }
    }
}

/// Capped credential buffer used ONLY when a real backend is
/// explicitly enabled (`--auth=unix-chkpwd`). In every other mode
/// the controller never constructs one and typed characters are
/// discarded after counting. Wiped on clear, backspace (spare
/// capacity included), kind switch, submit and drop. No `Clone`,
/// no `Display`, redacted `Debug`; the only reader is the
/// [`SecureAuthenticator`] call the controller makes on submit.
/// This is not `mlock`ed memory — an honest limit, documented in
/// the README.
pub struct SecureEntry {
    bytes: Vec<u8>,
    chars: usize,
}

impl SecureEntry {
    pub fn new() -> Self {
        Self {
            // Preallocate the maximum (128 chars x 4 bytes):
            // growth reallocation would copy the typed prefix
            // into a new allocation and free the old one
            // unwiped, leaving secret residue in freed heap.
            bytes: Vec::with_capacity(512),
            chars: 0,
        }
    }
    pub fn char_len(&self) -> usize {
        self.chars
    }
    pub fn is_empty(&self) -> bool {
        self.chars == 0
    }
    /// Accept one character under the same class rules and cap as
    /// the length-only entry. Returns false (storing nothing) for
    /// a wrong class or a full field.
    pub fn push(&mut self, kind: CredentialKind, c: char) -> bool {
        if !credential_char_ok(kind, c) || self.chars >= kind.max_len() {
            return false;
        }
        let mut buf = [0u8; 4];
        self.bytes
            .extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        // The stack copy of the typed character must not
        // outlive the extend into the wiped-on-clear buffer.
        wipe_bytes(&mut buf);
        self.chars += 1;
        true
    }
    /// Accept a pasted string atomically: either every
    /// character is stored or none is. A paste that is
    /// overlong (past the remaining cap) or contains a
    /// character typing would refuse stores nothing and
    /// leaves any existing entry untouched — it is never
    /// truncated into a different, submittable credential.
    /// The scan stops at the first character past the cap,
    /// so a multi-megabyte paste is not walked whole.
    pub fn push_str(&mut self, kind: CredentialKind, text: &str) -> bool {
        let remaining = kind.max_len().saturating_sub(self.chars);
        let mut count = 0usize;
        for c in text.chars() {
            count += 1;
            if count > remaining || !credential_char_ok(kind, c) {
                return false;
            }
        }
        if count == 0 {
            return false;
        }
        // Pre-validated above: every push succeeds, so the
        // buffer never holds a partial paste.
        for c in text.chars() {
            let stored = self.push(kind, c);
            debug_assert!(stored);
        }
        true
    }
    pub fn backspace(&mut self) -> bool {
        if self.chars == 0 {
            return false;
        }
        while let Some(b) = self.bytes.pop() {
            if b & 0xC0 != 0x80 {
                break;
            }
        }
        wipe_spare(&mut self.bytes);
        self.chars -= 1;
        true
    }
    pub fn clear(&mut self) {
        wipe_bytes(&mut self.bytes);
        self.bytes.clear();
        wipe_spare(&mut self.bytes);
        self.chars = 0;
    }
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    #[cfg(test)]
    pub(crate) fn spare_is_zeroed(&self) -> bool {
        // SAFETY: reading spare capacity we uniquely own; only
        // used to prove backspace/clear wiped popped bytes.
        let spare = self.bytes.capacity() - self.bytes.len();
        // SAFETY: spare capacity is allocated and uniquely owned.
        let slice =
            unsafe { std::slice::from_raw_parts(self.bytes.as_ptr().add(self.bytes.len()), spare) };
        slice.iter().all(|b| *b == 0)
    }
}

impl Default for SecureEntry {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SecureEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No length either (lock7): exact password length
        // must not reach logs through Debug.
        write!(f, "SecureEntry(<redacted>)")
    }
}

impl Drop for SecureEntry {
    fn drop(&mut self) {
        wipe_bytes(&mut self.bytes);
        wipe_spare(&mut self.bytes);
    }
}

/// A real authentication backend that receives the secret itself.
/// Separate from [`Authenticator`] (length-only) so the demo and
/// unavailable stubs can never be handed a credential, and so a
/// secure backend cannot be plugged into the length-only path.
///
/// Contract: a backend verifies exactly the identity it is
/// wired for (e.g. `unix_chkpwd` verifies only the current
/// user). If `ctx.user_id` is not that identity, the backend
/// MUST return [`AuthOutcome::BackendUnavailable`] — it must
/// never verify the secret against a different account than
/// the one the context names, and never report `Rejected`
/// (which would record a lockout failure against the named
/// user for a check that was never theirs).
pub trait SecureAuthenticator {
    fn verify_secure(&mut self, ctx: &AuthContext<'_>, secret: &[u8]) -> AuthOutcome;
    fn backend_label(&self) -> &'static str;
}

// ---------- lock controller ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockPhase {
    Locked,
    /// Only reachable through the demo stub in this preview; a
    /// real unlock hands the session back to the OS.
    UnlockedDemo,
    /// A real backend (`--auth=unix-chkpwd`) verified the entry.
    /// This window still did not lock the session itself.
    UnlockedVerified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitResult {
    AcceptedDemo,
    /// Verified by a real secure backend (opt-in mode only).
    Accepted,
    Rejected {
        failures: u32,
        lockout_secs: i64,
    },
    BackendUnavailable,
    LockedOut {
        remaining_secs: i64,
    },
    EntryTooShort,
    NoUserSelected,
    /// Demo flow already unlocked; submitting again is refused
    /// rather than re-running the authenticator.
    AlreadyUnlockedDemo,
    /// Family limits refuse this user right now (fresh block,
    /// or a stale blocking verdict failing closed). The
    /// authenticator was not consulted and no lockout penalty
    /// was recorded.
    FamilyBlocked {
        reason: &'static str,
    },
    /// The entry kind is not in the enforced policy's
    /// configured methods (or no method this surface can
    /// collect is configured). The authenticator was not
    /// consulted and no lockout penalty was recorded; an
    /// unconfigured method must never reach a backend just
    /// because the UI happened to offer it.
    MethodNotConfigured,
}

/// Sign-in methods the enforced lock policy configured,
/// reduced to what this surface can actually collect.
/// Tokens other than `pin`/`password` (biometric,
/// security-key, picture-password) are remembered as
/// configured-but-unavailable here: they must not silently
/// fall back to a PIN/password field the user never
/// configured, and the UI must say so honestly instead of
/// inventing a method.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfiguredMethods {
    pub pin: bool,
    pub password: bool,
    /// A configured method this surface cannot collect.
    pub other: bool,
}

impl ConfiguredMethods {
    /// From enforced-policy method tokens. Unknown tokens
    /// count as `other` (configured, unavailable), never as
    /// permission to collect a PIN or password.
    pub fn from_tokens<'a>(tokens: impl IntoIterator<Item = &'a str>) -> Self {
        let mut m = ConfiguredMethods::default();
        // Bounded work on policy-supplied input: a real
        // method list is a handful of tokens, so cap how
        // many are consumed (anything past the cap is
        // unconfigured, which fails closed) and stop as
        // soon as every flag is known.
        // Normalise case/whitespace and ignore empties
        // (lock7): "PIN"/" password" are the configured
        // method, "" configures nothing. Byte-bounded scan
        // (not 128 tokens) so junk-token padding cannot hide
        // a real method past the cap.
        let mut budget = 64 * 1024usize;
        for token in tokens {
            // A token that exactly fills the budget is
            // still consumed (lock8): subtracting first
            // and breaking on zero dropped a configured
            // method whose padded token landed exactly on
            // the cap. Only a token past the budget, or
            // any token once it is spent, stops the scan.
            if budget == 0 || token.len() > budget {
                break;
            }
            budget = budget.saturating_sub(token.len().saturating_add(1));
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if token.eq_ignore_ascii_case("pin") {
                m.pin = true;
            } else if token.eq_ignore_ascii_case("password") {
                m.password = true;
            } else {
                m.other = true;
            }
            if m.pin && m.password && m.other {
                break;
            }
        }
        m
    }

    pub fn allows(&self, kind: CredentialKind) -> bool {
        match kind {
            CredentialKind::Pin => self.pin,
            CredentialKind::Password => self.password,
        }
    }

    /// Any method this surface can collect at all.
    pub fn any_collectable(&self) -> bool {
        self.pin || self.password
    }

    /// Entry kind to present first: password when configured
    /// (the restrictive default and the only kind a real
    /// backend here verifies), else PIN, else `None` — no
    /// collectable method, so no credential field is honest.
    pub fn preferred_kind(&self) -> Option<CredentialKind> {
        if self.password {
            Some(CredentialKind::Password)
        } else if self.pin {
            Some(CredentialKind::Pin)
        } else {
            None
        }
    }

    /// Why entry is refused, for the status/announcement
    /// line, when `kind` is not collectable.
    pub fn refusal(&self, kind: CredentialKind) -> Option<&'static str> {
        if self.allows(kind) {
            None
        } else if self.any_collectable() {
            Some(match kind {
                CredentialKind::Pin => {
                    "PIN entry is not configured. Use the configured sign-in method."
                }
                CredentialKind::Password => {
                    "Password entry is not configured. Use the configured sign-in method."
                }
            })
        } else if self.other {
            Some(
                "The configured sign-in method is not available on this surface. \
                 No PIN or password entry is configured.",
            )
        } else {
            Some("No sign-in method is configured. Unlock is unavailable.")
        }
    }
}

// ---------- entry feedback (wrong attempt / caps / shake) ----------

/// What the credential field should communicate right now.
/// Derived purely from the per-user lockout counters, so the
/// UI, the announcement line and tests all agree. This is
/// feedback about a preview entry only: nothing here verifies
/// a real credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryFeedback {
    /// No recent failure for the selected user.
    Ready,
    /// The last entry was rejected. `attempts_before_lockout`
    /// counts further failures before throttling starts (0
    /// once the free allowance is used up).
    WrongEntry {
        failures: u32,
        attempts_before_lockout: u32,
    },
    /// Throttled: entry is refused until the countdown ends.
    LockedOut { remaining_secs: i64 },
}

/// Credential-shake duration: the shared
/// `motion.duration.slow` token (320ms) plus a 40ms
/// offset — exactly the previous 360ms literal, so the
/// animation is unchanged; the offset keeps the
/// three-half-cycle shake readable instead of snapping
/// it to the nearest token.
pub const SHAKE_DURATION_MS: u64 = ui::motion::DURATION_SLOW.as_millis() as u64 + 40;

/// Horizontal shake offset (px) for the credential field
/// `elapsed_ms` after a rejected entry: a short decaying
/// oscillation, exactly 0 when reduced motion is on or the
/// animation has finished. Pure and deterministic for tests
/// and frozen-frame screenshots.
pub fn shake_offset_ms(elapsed_ms: u64, reduce_motion: bool) -> f32 {
    if reduce_motion || elapsed_ms >= SHAKE_DURATION_MS {
        return 0.0;
    }
    let t = elapsed_ms as f32 / SHAKE_DURATION_MS as f32;
    let decay = 1.0 - t;
    // Three half-cycles across the animation.
    (t * std::f32::consts::PI * 6.0).sin() * 9.0 * decay * decay
}

/// Caps-Lock hint text, shown only when it can actually bite:
/// password entry with Caps Lock on. PIN entry is digits, so
/// Caps Lock is irrelevant there and no hint is shown. The
/// preview cannot read the real Caps Lock state on every
/// platform, so the UI toggles this as a labelled simulation.
pub fn caps_lock_hint(caps_lock_on: bool, kind: CredentialKind) -> Option<&'static str> {
    if caps_lock_on && kind == CredentialKind::Password {
        Some("Caps Lock is on")
    } else {
        None
    }
}

/// Bound the user list a controller will carry (lock5):
/// snapshot/submit/reconcile scan it per call, so a hostile
/// or merely huge directory feed must not make each call
/// linear in an unbounded list. Ids/names are length-capped
/// too (truncating an id can only create duplicates, which
/// submit refuses — fail-closed).
fn cap_users(mut users: Vec<UserAccount>) -> Vec<UserAccount> {
    const MAX_CONTROLLER_USERS: usize = 512;
    users.truncate(MAX_CONTROLLER_USERS);
    users.shrink_to_fit();
    for u in &mut users {
        // Bounded scan (lock6): count at most limit+1, a
        // hostile multi-megabyte field is not walked whole.
        if u.id.chars().take(257).count() > 256 {
            u.id = u.id.chars().take(256).collect();
        }
        if u.display_name.chars().take(513).count() > 512 {
            u.display_name = u.display_name.chars().take(512).collect();
        }
        if u.session_hint.chars().take(513).count() > 512 {
            u.session_hint = u.session_hint.chars().take(512).collect();
        }
    }
    users
}

/// Owns the selected user, the masked entry and per-user lockout
/// counters. Switching users clears the entry but preserves each
/// user's lockout state, so switching away and back cannot reset
/// throttling.
pub struct LockController {
    pub users: Vec<UserAccount>,
    pub selected: usize,
    pub entry: CredentialEntry,
    /// Present only in opt-in real-auth mode. `entry` remains the
    /// length-only mirror the UI draws; characters live here and
    /// nowhere else.
    secure_entry: Option<SecureEntry>,
    /// Identity the current entry was typed for (lock6):
    /// (user id, sample, signed_in, kind) bound at the
    /// first keystroke. The controller's public fields let
    /// a caller move `selected` (or flip a row) directly
    /// without the clearing `select_user`/`reconcile_users`
    /// paths; submit refuses and wipes on any mismatch so
    /// a secret is never presented under another identity.
    entry_binding: Option<(String, String, bool, bool, CredentialKind)>,
    pub policy: LockoutPolicy,
    pub phase: LockPhase,
    lockouts: Vec<(String, LockoutState)>,
    /// Screen-reader style announcement of the last state change.
    pub announcement: String,
    /// Family-limits verdict consulted before an attempt, when
    /// the binary loaded one (`CRABBY_FAMILY_GATE_FILE`). `None`
    /// = no gate; behaviour is then exactly as before.
    family_gate: Option<FamilyGate>,
    /// Why an explicitly configured gate file failed to load.
    /// Present = fail closed (corrupt-state block), never
    /// silently "no gate": the file was configured on purpose.
    family_gate_error: Option<String>,
    /// Local offset (minutes east of UTC) used to turn `now`
    /// into the civil date/hour the gate is keyed by.
    family_offset_min: i32,
    /// Enforced configured methods, when the binary installed
    /// them (live mode). `None` = unrestricted preview/demo
    /// controller; `Some` = entry, kind switching and submit
    /// all refuse a kind the policy did not configure.
    configured_methods: Option<ConfiguredMethods>,
}

impl LockController {
    pub fn new(users: Vec<UserAccount>, kind: CredentialKind) -> Self {
        Self {
            users: cap_users(users),
            selected: 0,
            entry: CredentialEntry::new(kind),
            secure_entry: None,
            entry_binding: None,
            policy: LockoutPolicy::default(),
            phase: LockPhase::Locked,
            lockouts: Vec::new(),
            announcement: "Locked. Enter your PIN or password.".into(),
            family_gate: None,
            family_gate_error: None,
            family_offset_min: 0,
            configured_methods: None,
        }
    }

    /// Install the enforced policy's configured methods.
    /// Any entry in progress is wiped: it was typed under a
    /// method set that may no longer include its kind. When
    /// the current kind is not configured but another
    /// collectable kind is, the field switches to it; when
    /// nothing collectable is configured the field stays
    /// but entry/submit refuse (see `method_refusal`).
    /// A policy change also relocks: an unlock granted under
    /// the old method set must not stand under the new one.
    pub fn set_configured_methods(&mut self, methods: ConfiguredMethods) {
        self.entry_clear();
        self.phase = LockPhase::Locked;
        self.configured_methods = Some(methods);
        if !methods.allows(self.entry.kind()) {
            if let Some(kind) = methods.preferred_kind() {
                self.entry.set_kind(kind);
            }
        }
        self.announcement = self.locked_announcement();
    }

    pub fn configured_methods(&self) -> Option<ConfiguredMethods> {
        self.configured_methods
    }

    /// Install a lockout policy (depth-2). Parity with the
    /// other policy setters: any entry in progress is wiped
    /// and the phase relocks, so an unlock or a parked
    /// secret granted under the old throttling never stands
    /// under the new one. The stored policy is the sanitised
    /// form `LockoutPolicy::delay_after` would enforce
    /// anyway (free allowance capped, delay floor/cap
    /// clamped), so a hostile or buggy policy value cannot
    /// be read back as if it were the enforced one. Existing
    /// per-user lockout state is preserved: installing a
    /// policy never shortens a lockout already running or
    /// resets a failure count.
    pub fn set_lockout_policy(&mut self, policy: LockoutPolicy) {
        self.entry_clear();
        self.phase = LockPhase::Locked;
        let cap = policy.max_secs.clamp(5, 86_400);
        self.policy = LockoutPolicy {
            free_attempts: policy.free_attempts.min(20),
            base_secs: policy.base_secs.clamp(5, cap),
            max_secs: cap,
        };
        self.announcement = self.locked_announcement();
    }

    /// Is `kind` collectable under the installed methods?
    /// Unrestricted (demo/preview) controllers allow both.
    pub fn method_allowed(&self, kind: CredentialKind) -> bool {
        self.configured_methods
            .map(|m| m.allows(kind))
            .unwrap_or(true)
    }

    /// Why the current entry kind is refused, if it is.
    pub fn method_refusal(&self) -> Option<&'static str> {
        self.configured_methods
            .and_then(|m| m.refusal(self.entry.kind()))
    }

    fn locked_announcement(&self) -> String {
        // Secure mode verifies passwords only (lock6): a
        // PIN-only policy there must not announce a PIN
        // field that can never collect or verify.
        if self.secure_entry.is_some()
            && matches!(self.configured_methods, Some(m) if m.pin && !m.password)
        {
            return "Locked. PIN entry is not available with the real backend; \
                    use password entry."
                .into();
        }
        match self.configured_methods {
            None => "Locked. Enter your PIN or password.".into(),
            Some(m) => match (m.pin, m.password) {
                (true, true) => "Locked. Enter your PIN or password.".into(),
                (true, false) => "Locked. Enter your PIN.".into(),
                (false, true) => "Locked. Enter your password.".into(),
                (false, false) => m
                    .refusal(self.entry.kind())
                    .unwrap_or("Locked.")
                    .to_string(),
            },
        }
    }

    /// Announcement after the selected user changes. When
    /// no configured method is collectable on this surface,
    /// "signing in as X" would promise an entry that cannot
    /// happen, so the honest locked/refusal text wins.
    fn selection_announcement(&self) -> String {
        if matches!(self.configured_methods, Some(m) if !m.any_collectable()) {
            return self.locked_announcement();
        }
        // Over-cap list (lock8, see identity_within_caps):
        // the disambiguation scan is linear in the list
        // and each label, so announce no identity at all
        // rather than scanning hostile rows.
        if self.users.len() > 512
            || self
                .users
                .iter()
                .any(|u| u.display_name.chars().take(513).count() > 512)
        {
            return "Locked.".into();
        }
        match self.current_user() {
            Some(_) => format!(
                "Locked. Signing in as {}.",
                // Disambiguated, sanitised, non-empty (lock6):
                // duplicate/empty names must not announce
                // identically (or as nobody).
                crate::shell::unique_user_label(&self.users, self.selected, 64)
            ),
            None => "Locked.".into(),
        }
    }

    /// Enable the secure buffer (opt-in real-auth mode only).
    /// Any length-only entry in progress is cleared first so the
    /// mirror and the buffer can never disagree. Switching
    /// into real-auth mode also relocks: a demo (or earlier
    /// verified) unlock must not stand under the new mode.
    pub fn enable_secure_entry(&mut self) {
        self.entry_clear();
        self.phase = LockPhase::Locked;
        self.secure_entry = Some(SecureEntry::new());
        // Secure mode verifies passwords only (lock7): a
        // PIN-kind field there is dead (every keystroke
        // refused, no refusal reason). Switch to password
        // when collectable; PIN-only policy keeps the field
        // but locked_announcement says why.
        if self.entry.kind() == CredentialKind::Pin && self.method_allowed(CredentialKind::Password)
        {
            self.entry.set_kind(CredentialKind::Password);
        }
        // Mode change always resets the announcement
        // (lock8, parity with the policy/gate setters): a
        // stale wrong-attempt line must not stand under
        // the real backend.
        self.announcement = self.locked_announcement();
    }
    pub fn secure_entry_enabled(&self) -> bool {
        self.secure_entry.is_some()
    }

    /// The `cap_users` bounds, re-checked at use sites
    /// (lock8): `users` is a public field, so a caller can
    /// push rows or inflate the selected row past the caps
    /// after construction, making every keystroke/submit
    /// duplicate scan and binding clone linear in hostile
    /// input. Over-cap identity collects and submits
    /// nothing, exactly as a duplicate id does.
    fn identity_within_caps(users_len: usize, user: &UserAccount) -> bool {
        users_len <= 512
            && user.id.chars().take(257).count() <= 256
            && user.display_name.chars().take(513).count() <= 512
    }
    /// Route one typed character. Without secure mode it is
    /// counted and discarded; with it, it enters the secure
    /// buffer and only its length reaches the UI mirror.
    pub fn entry_push(&mut self, c: char) -> bool {
        // No-time route must not collect a real secret
        // (lock6): without `now` the lockout/family parking
        // gates cannot run, so secure collection refuses;
        // length-only demo entry is unaffected.
        if self.secure_entry.is_some() {
            // Parked secret + gate refusal = wipe (lock7).
            self.entry_clear();
            return false;
        }
        self.entry_push_inner(c, None)
    }

    /// `entry_push` with the current time: also refuses to
    /// collect a secret during lockout or a family block
    /// (lock5), where submit is guaranteed to refuse and
    /// wipe it — parking it until the block lifts lets the
    /// next person at the screen submit it.
    pub fn entry_push_at(&mut self, c: char, now_unix: i64) -> bool {
        self.entry_push_inner(c, Some(now_unix))
    }

    /// Route a pasted string atomically (depth-2): either
    /// the whole paste is collected under exactly the gates
    /// and character rules typing uses, or nothing is and
    /// any entry already typed is wiped. A paste looped
    /// through `entry_push_at` by a caller that ignores a
    /// `false` would otherwise submit the truncated prefix
    /// as if it were the pasted credential — a different
    /// credential minted by the cap. Overlong pastes are
    /// refused after scanning at most the remaining cap
    /// plus one character, never walked whole. An empty
    /// paste is a no-op returning `false` and does not
    /// clear an entry in progress.
    pub fn entry_push_str_at(&mut self, text: &str, now_unix: i64) -> bool {
        if text.is_empty() {
            return false;
        }
        let kind = self.entry.kind();
        let remaining = kind.max_len().saturating_sub(self.entry.len());
        let mut count = 0usize;
        for c in text.chars() {
            count += 1;
            if count > remaining || !credential_char_ok(kind, c) {
                self.entry_clear();
                return false;
            }
        }
        // Pre-validated for class and cap; the per-character
        // path re-runs every collection gate (lockout,
        // family block, identity, method). Any refusal
        // mid-paste wipes the partial paste whole rather
        // than leaving a truncated credential submittable.
        for c in text.chars() {
            if !self.entry_push_inner(c, Some(now_unix)) {
                self.entry_clear();
                return false;
            }
        }
        true
    }

    fn entry_push_inner(&mut self, c: char, now_unix: Option<i64>) -> bool {
        // Mirror/secure desync (direct `entry.clear()` /
        // `set_kind` on the public mirror): wipe both and
        // refuse, never park a secret behind a lying mirror.
        if let Some(secure) = &self.secure_entry {
            if secure.char_len() != self.entry.len() {
                self.entry_clear();
                return false;
            }
        }
        // Binding drift since the first keystroke (direct
        // `selected` assignment / row flip): wipe, refuse.
        if self.entry_binding.is_some() && !self.entry_binding_matches() {
            self.entry_clear();
            return false;
        }
        // Entry only while locked with a user to authenticate
        // (proof24): after unlock, or with nobody selected,
        // a typed secret must not park in the buffer.
        // Every gate refusal below wipes a parked entry
        // (lock7): a secret typed while allowed must not
        // survive block onset / lockout / identity loss
        // for the next person at the screen to submit.
        let Some(user) = self.current_user() else {
            self.entry_clear();
            return false;
        };
        if self.phase != LockPhase::Locked {
            self.entry_clear();
            return false;
        }
        if !Self::identity_within_caps(self.users.len(), user) {
            self.entry_clear();
            return false;
        }
        // Ambiguous identity collects nothing (lock5):
        // submit refuses duplicate/empty ids, so a secret
        // typed for one would only park.
        if user.id.is_empty() || self.users.iter().filter(|u| u.id == user.id).count() > 1 {
            self.entry_clear();
            return false;
        }
        // Secure mode verifies a password for a real,
        // signed-in user only; sample/PIN/signed-out entry
        // is refused at submit, so refuse collection too.
        if self.secure_entry.is_some()
            && (user.sample || !user.signed_in || self.entry.kind() == CredentialKind::Pin)
        {
            self.entry_clear();
            return false;
        }
        if !self.lockout_trackable(&user.id) {
            self.entry_clear();
            return false;
        }
        if let Some(now) = now_unix {
            if self.lockout_state(&user.id).remaining_secs(now) > 0
                || self.family_blocked_reason(now).is_some()
            {
                self.entry_clear();
                return false;
            }
        }
        // An unconfigured kind collects nothing: a secret
        // typed into a field the policy never offered must
        // not park in the buffer awaiting a submit that
        // would have to refuse it anyway.
        if !self.method_allowed(self.entry.kind()) {
            self.entry_clear();
            return false;
        }
        let pushed = match &mut self.secure_entry {
            Some(secure) => {
                if !secure.push(self.entry.kind(), c) {
                    return false;
                }
                if !self.entry.push(c) {
                    secure.backspace();
                    return false;
                }
                true
            }
            None => self.entry.push(c),
        };
        if pushed && self.entry_binding.is_none() {
            if let Some(u) = self.current_user() {
                self.entry_binding = Some((
                    u.id.clone(),
                    u.display_name.clone(),
                    u.sample,
                    u.signed_in,
                    self.entry.kind(),
                ));
            }
        }
        pushed
    }

    fn entry_binding_matches(&self) -> bool {
        match (&self.entry_binding, self.current_user()) {
            (Some((id, display_name, sample, signed_in, kind)), Some(u)) => {
                *id == u.id
                    // Label change is identity change (lock7):
                    // a secret typed for "Alice" must not
                    // submit while the screen says "Bob".
                    && *display_name == u.display_name
                    && *sample == u.sample
                    && *signed_in == u.signed_in
                    && *kind == self.entry.kind()
            }
            (None, _) => true,
            (Some(_), None) => false,
        }
    }
    pub fn entry_backspace(&mut self) -> bool {
        self.entry_backspace_inner(None)
    }

    /// `entry_backspace` with the current time: a parked
    /// entry is wiped whole, not merely shortened, when a
    /// lockout or family block has begun since it was typed
    /// (depth-2). Without `now` those two gates cannot run,
    /// exactly as with `entry_push`; callers in secure mode
    /// should use this form so backspacing during a block
    /// cannot keep a shortened secret parked for whoever is
    /// at the screen when the block lifts.
    pub fn entry_backspace_at(&mut self, now_unix: i64) -> bool {
        self.entry_backspace_inner(Some(now_unix))
    }

    fn entry_backspace_inner(&mut self, now_unix: Option<i64>) -> bool {
        // Fail closed on desync/drift (lock8), as push and
        // submit do: editing a secret whose mirror was
        // cleared directly left the residue unbound, and
        // editing after a direct selection swap mutated a
        // secret typed for another identity. Wipe both.
        if let Some(secure) = &self.secure_entry {
            if secure.char_len() != self.entry.len() {
                self.entry_clear();
                return false;
            }
        }
        if self.entry_binding.is_some() && !self.entry_binding_matches() {
            self.entry_clear();
            return false;
        }
        // Depth-2: every state in which collection/submit
        // would wipe the entry also wipes on backspace
        // instead of editing the parked secret in place —
        // unlocked, nobody/ambiguous/over-cap identity, a
        // secure entry for a sample/signed-out/PIN field, an
        // untrackable lockout identity, or an unconfigured
        // method. An empty entry has nothing to wipe and
        // simply reports no removal, so ordinary backspace
        // on an empty field stays a quiet no-op.
        if !self.entry.is_empty() {
            let refused = match self.current_user() {
                None => true,
                Some(user) => {
                    self.phase != LockPhase::Locked
                        || !Self::identity_within_caps(self.users.len(), user)
                        || user.id.is_empty()
                        || self.users.iter().filter(|u| u.id == user.id).count() > 1
                        || (self.secure_entry.is_some()
                            && (user.sample
                                || !user.signed_in
                                || self.entry.kind() == CredentialKind::Pin))
                        || !self.lockout_trackable(&user.id)
                        || !self.method_allowed(self.entry.kind())
                        || now_unix.is_some_and(|now| {
                            self.lockout_state(&user.id).remaining_secs(now) > 0
                                || self.family_blocked_reason(now).is_some()
                        })
                }
            };
            if refused {
                self.entry_clear();
                return false;
            }
        }
        if let Some(secure) = &mut self.secure_entry {
            secure.backspace();
        }
        let removed = self.entry.backspace();
        if self.entry.is_empty() {
            self.entry_binding = None;
        }
        removed
    }
    pub fn entry_clear(&mut self) {
        if let Some(secure) = &mut self.secure_entry {
            secure.clear();
        }
        self.entry.clear();
        self.entry_binding = None;
    }
    pub fn entry_set_kind(&mut self, kind: CredentialKind) {
        // Switching credential kind discards the typed entry
        // entirely: clearing only the secure buffer left the
        // mirror length (and, without secure entry, a PIN
        // typed as a password) submittable under the new kind.
        self.entry_clear();
        if self.secure_entry.is_some() && kind == CredentialKind::Pin {
            // Honest field (lock6): secure mode can never
            // collect/verify a PIN, so refuse the switch
            // itself instead of presenting a dead field.
            self.announcement = "PIN entry is not available with the real backend, \
                                 which verifies a password for a real user only. \
                                 Use password entry."
                .into();
            return;
        }
        if !self.method_allowed(kind) {
            // Refuse the switch itself, not just the submit:
            // presenting an unconfigured field invites typing
            // a secret no backend may ever check. The current
            // (configured) kind stands; when nothing is
            // collectable the announcement says why.
            if let Some(reason) = self.configured_methods.and_then(|m| m.refusal(kind)) {
                self.announcement = reason.to_string();
            }
            return;
        }
        self.entry.set_kind(kind);
        // A successful switch clears any stale refusal
        // announcement (lock8): "PIN entry is not
        // available" must not stand over a password field.
        self.announcement = self.locked_announcement();
    }

    /// Install (or clear) the family-limits gate. `offset_min`
    /// is the local fixed offset the gate's date/hour are in.
    /// Installing a gate clears any recorded load error.
    pub fn set_family_gate(&mut self, gate: Option<FamilyGate>, offset_min: i32) {
        // Policy change parity with set_configured_methods:
        // an entry typed / unlock granted under the old gate
        // must not stand under the new one (lock4).
        self.entry_clear();
        self.phase = LockPhase::Locked;
        // Installing no gate (e.g. file now missing) must not
        // clear a recorded corrupt-load error: that would
        // silently lift the fail-closed block. Only a gate
        // that actually loaded clears it.
        if gate.is_some() {
            self.family_gate_error = None;
        }
        self.family_gate = gate;
        // Relock must not leave a stale "unlocked"
        // announcement for the screen reader (lock5).
        self.announcement = self.locked_announcement();
        // Clamp to real timezone offsets (-12h..=+14h): an
        // absurd offset (CLI/env) would shift the gate's
        // civil date/hour by days and evaluate bedtime /
        // screen-time against the wrong day.
        self.family_offset_min = offset_min.clamp(-12 * 60, 14 * 60);
    }

    /// Record that an explicitly configured gate file failed
    /// to load (corrupt/unreadable). Verdicts then fail
    /// closed as corrupt-state until a gate loads cleanly;
    /// the child identity inside a corrupt file is unknowable,
    /// so the block is not scoped to one account.
    pub fn set_family_gate_load_error(&mut self, error: Option<String>, offset_min: i32) {
        self.entry_clear();
        self.phase = LockPhase::Locked;
        // Clearing via None here would also lift a fail-closed
        // block; only a successfully loaded gate clears it
        // (see set_family_gate). A None error is a no-op for
        // the recorded error, but still drops any gate the
        // caller says is no longer valid.
        self.family_gate = None;
        if let Some(error) = error {
            // Bounded, sanitised retention (lock6): a
            // corrupt-file error embedding file content is
            // not kept verbatim for the controller's life.
            self.family_gate_error = Some(crate::shell::sanitize_redacted(&error, 256));
        }
        self.announcement = self.locked_announcement();
        // Clamp to real timezone offsets (-12h..=+14h): an
        // absurd offset (CLI/env) would shift the gate's
        // civil date/hour by days and evaluate bedtime /
        // screen-time against the wrong day.
        self.family_offset_min = offset_min.clamp(-12 * 60, 14 * 60);
    }

    pub fn family_gate_error(&self) -> Option<&str> {
        self.family_gate_error.as_deref()
    }

    pub fn family_gate(&self) -> Option<&FamilyGate> {
        self.family_gate.as_ref()
    }

    /// Gate verdict for the selected user at `now_unix`, or
    /// `None` when no gate is installed / no user is selected.
    pub fn family_verdict(&self, now_unix: i64) -> Option<GateVerdict> {
        if self.family_gate_error.is_some() {
            return Some(GateVerdict::Blocked(GateDecision::CorruptState));
        }
        let gate = self.family_gate.as_ref()?;
        let user = self.current_user()?;
        let local = crate::time::civil_from_unix(now_unix, self.family_offset_min);
        let date = format!("{:04}-{:02}-{:02}", local.year, local.month, local.day);
        Some(gate.evaluate_at(
            &user.id,
            &date,
            local.hour as u8,
            now_unix,
            Some(crabby_auth::family_gate::MAX_FAMILY_GATE_AGE_SECS),
        ))
    }

    /// Launch verdict for exactly `app` for the selected
    /// user. Honest limit: unlocking resumes an existing
    /// session and launches no app, so this seam has no real
    /// app identity of its own to thread into `submit` — an
    /// app-scoped refusal therefore does not block unlock.
    /// A post-unlock launcher that knows the app it is about
    /// to start consults this verdict: the snapshot
    /// passes/refuses only the identity it checked, any
    /// other app is `UnknownApp` and fails closed for launch.
    pub fn family_launch_verdict(&self, now_unix: i64, app: &str) -> Option<GateVerdict> {
        if self.family_gate_error.is_some() {
            return Some(GateVerdict::Blocked(GateDecision::CorruptState));
        }
        let gate = self.family_gate.as_ref()?;
        let user = self.current_user()?;
        let local = crate::time::civil_from_unix(now_unix, self.family_offset_min);
        let date = format!("{:04}-{:02}-{:02}", local.year, local.month, local.day);
        Some(gate.evaluate_launch_at(
            &user.id,
            &date,
            local.hour as u8,
            app,
            now_unix,
            Some(crabby_auth::family_gate::MAX_FAMILY_GATE_AGE_SECS),
        ))
    }

    /// Human reason when launching exactly `app` is refused
    /// for the selected user (exact refusal, session-level
    /// block, corrupt state, or unchecked identity).
    pub fn family_launch_blocked_reason(&self, now_unix: i64, app: &str) -> Option<&'static str> {
        self.family_launch_verdict(now_unix, app)
            .filter(|v| v.blocks_launch())
            .and_then(|v| v.reason())
    }

    /// Human reason when family limits currently refuse the
    /// selected user, for the announcement/status line.
    pub fn family_blocked_reason(&self, now_unix: i64) -> Option<&'static str> {
        self.family_verdict(now_unix)
            .filter(|v| v.blocks_login())
            .and_then(|v| v.reason())
    }

    pub fn current_user(&self) -> Option<&UserAccount> {
        self.users.get(self.selected)
    }

    /// Reconcile a refreshed user list (feed refresh).
    /// Rows always replace the old ones, so signed-in /
    /// display data cannot go stale. The selected identity
    /// is preserved — entry, phase and index included —
    /// only when the refreshed list is unambiguous and the
    /// selected index still holds that same identity.
    /// Duplicate ids anywhere in the refreshed list, the
    /// selected identity moving to a different index, or it
    /// disappearing all count as an identity change: the
    /// typed secret is cleared and the phase relocked
    /// first, so a different (or ambiguously identified)
    /// person never inherits them. Returns true when the
    /// selected identity changed.
    pub fn reconcile_users(&mut self, users: Vec<UserAccount>) -> bool {
        let users = cap_users(users);
        // Bounded clones (lock8): the outgoing row may
        // have been inflated past the caps through the
        // public field; an over-cap id/label can never
        // match a capped refreshed row, so it is an
        // identity change without cloning it whole.
        let selected_id = self
            .current_user()
            .filter(|u| u.id.chars().take(257).count() <= 256)
            .map(|u| u.id.clone());
        let selected_flags = self.current_user().map(|u| {
            (
                u.sample,
                u.signed_in,
                (u.display_name.chars().take(513).count() <= 512).then(|| u.display_name.clone()),
            )
        });
        let selected_index = self.selected;
        // Duplicate ids make every row's identity ambiguous:
        // a first-match lookup could silently bind the
        // selection (and a typed secret) to the wrong row.
        // Ids are borrowed, never cloned, for the check.
        let mut seen_ids = std::collections::HashSet::with_capacity(users.len());
        let has_duplicate_ids = users.iter().any(|u| !seen_ids.insert(u.id.as_str()));
        self.users = users;
        let first_match = selected_id
            .as_deref()
            .and_then(|id| self.users.iter().position(|u| u.id == id));
        // sample/signed_in flips are identity changes too
        // (lock4): a secret typed for a sample row must not
        // be handed to the real backend after a refresh
        // flips the row real, nor a verified unlock stand
        // for a now-sample/signed-out row.
        let same_index_same_id = match (&selected_id, self.users.get(selected_index)) {
            (Some(id), Some(u)) => {
                u.id == *id
                    && selected_flags.as_ref().map(|f| f.0) == Some(u.sample)
                    // signed_in flip is an identity change
                    // even while locked (lock6): a secret
                    // typed against one session state must
                    // not submit against another.
                    && selected_flags.as_ref().map(|f| f.1) == Some(u.signed_in)
                    // Rename-only refresh is an identity
                    // change (lock7, see entry binding).
                    && selected_flags
                        .as_ref()
                        .and_then(|f| f.2.as_deref())
                        == Some(u.display_name.as_str())
            }
            _ => false,
        };
        if !has_duplicate_ids && same_index_same_id {
            // Same row, refreshed data: nothing to reset.
            self.selected = selected_index;
            return false;
        }
        // Identity changed (or there was none): select the
        // first match when the identity is still present
        // (moved/duplicated), else fall back to the first
        // user, but never carry entry or phase across.
        self.selected = first_match.unwrap_or(0);
        self.entry_clear();
        self.phase = LockPhase::Locked;
        self.announcement = self.selection_announcement();
        // Reset path ran: identity/selection changed even
        // when there was no prior selection (lock4).
        true
    }

    pub fn select_user(&mut self, index: usize) -> bool {
        if index >= self.users.len() || index == self.selected {
            return false;
        }
        self.selected = index;
        self.entry_clear();
        self.phase = LockPhase::Locked;
        self.announcement = self.selection_announcement();
        true
    }

    fn lockout_mut(&mut self, user_id: &str) -> &mut LockoutState {
        if let Some(pos) = self.lockouts.iter().position(|(id, _)| id == user_id) {
            return &mut self.lockouts[pos].1;
        }
        // Soft cap: only truly idle entries evict (lock6).
        // Lock5 also evicted free-allowance entries, but
        // repeated eviction made the free allowance
        // renewable: 3 guesses, cycle 128 identities to
        // evict the victim, repeat — throttling never
        // engages. Failure-bearing entries are never
        // evicted; new identities fail closed at the cap
        // (submit's hard-cap check).
        const MAX_LOCKOUT_ENTRIES: usize = 128;
        if self.lockouts.len() >= MAX_LOCKOUT_ENTRIES {
            if let Some(pos) = self
                .lockouts
                .iter()
                .position(|(_, s)| s.consecutive_failures() == 0 && s.locked_until_unix().is_none())
            {
                self.lockouts.remove(pos);
            }
        }
        self.lockouts
            .push((user_id.to_string(), LockoutState::default()));
        &mut self.lockouts.last_mut().expect("just pushed").1
    }

    pub fn lockout_state(&self, user_id: &str) -> LockoutState {
        self.lockouts
            .iter()
            .find(|(id, _)| id == user_id)
            .map(|(_, s)| *s)
            .unwrap_or_default()
    }

    pub fn current_lockout(&self) -> LockoutState {
        match self.current_user() {
            Some(u) => self.lockout_state(&u.id),
            None => LockoutState::default(),
        }
    }

    /// Hard cap (lock4): a new identity is trackable only
    /// below the cap or when an idle entry can evict.
    /// Cycling refreshed identities + one failure each must
    /// not grow the vec (and its linear scans) without
    /// bound; submit fails closed instead.
    fn lockout_trackable(&self, user_id: &str) -> bool {
        const MAX_LOCKOUT_ENTRIES: usize = 128;
        self.lockouts.len() < MAX_LOCKOUT_ENTRIES
            || self.lockouts.iter().any(|(id, s)| {
                id == user_id || (s.consecutive_failures() == 0 && s.locked_until_unix().is_none())
            })
    }

    /// Current wrong-attempt feedback for the selected user.
    pub fn feedback(&self, now_unix: i64) -> EntryFeedback {
        let state = self.current_lockout();
        let remaining = state.remaining_secs(now_unix);
        if remaining > 0 {
            return EntryFeedback::LockedOut {
                remaining_secs: remaining,
            };
        }
        if state.consecutive_failures() == 0 {
            return EntryFeedback::Ready;
        }
        EntryFeedback::WrongEntry {
            failures: state.consecutive_failures(),
            attempts_before_lockout: self
                .policy
                .free_attempts
                .min(20)
                .saturating_add(1)
                .saturating_sub(state.consecutive_failures()),
        }
    }

    /// Length-only submit (demo / unavailable stubs). Refused
    /// when the secure buffer is enabled: a real secret must only
    /// ever go through [`Self::submit_secure`].
    pub fn submit(&mut self, auth: &mut dyn Authenticator, now_unix: i64) -> SubmitResult {
        if self.secure_entry.is_some() {
            self.entry_clear();
            self.announcement =
                "Unlock unavailable: secure entry requires the secure backend.".into();
            return SubmitResult::BackendUnavailable;
        }
        self.submit_with(now_unix, false, |ctx, _secret| auth.verify(ctx))
    }

    /// Secure submit for a real backend. The secret is borrowed
    /// by the authenticator for this call only and wiped on every
    /// outcome. Without the secure buffer enabled this fails
    /// closed rather than verifying a length.
    pub fn submit_secure(
        &mut self,
        auth: &mut dyn SecureAuthenticator,
        now_unix: i64,
    ) -> SubmitResult {
        if self.secure_entry.is_none() {
            self.entry_clear();
            self.announcement = "Unlock unavailable: secure entry is not enabled.".into();
            return SubmitResult::BackendUnavailable;
        }
        // Unconfigured kind first: entry_push already refused
        // to collect it, so the buffer is empty and a
        // too-short verdict would misdescribe the refusal.
        if let Some(reason) = self.method_refusal() {
            self.entry_clear();
            self.announcement = reason.to_string();
            return SubmitResult::MethodNotConfigured;
        }
        // Every refusal that clears the entry must win over
        // the too-short precheck below, which deliberately
        // retains it: a short entry typed for nobody, after
        // unlock, under a family block or during lockout
        // must be wiped and reported as what it is, not kept
        // as "keep typing". `submit_with` re-checks these
        // for the length-only path; the secure path cannot
        // defer to it because its too-short check runs first
        // (the buffer, not the mirror, is authoritative).
        let Some(user) = self.current_user() else {
            self.entry_clear();
            return SubmitResult::NoUserSelected;
        };
        // Over-cap identity refuses before the id is cloned
        // (depth-2, parity with submit_with): `users` is a
        // public field, so the selected id may have been
        // inflated to megabytes after construction and a
        // clone-first submit would copy it on every call.
        if !Self::identity_within_caps(self.users.len(), user) {
            self.entry_clear();
            self.announcement = "Unlock unavailable: the account list is inconsistent.".into();
            return SubmitResult::BackendUnavailable;
        }
        let (user_id, sample, signed_in) = (user.id.clone(), user.sample, user.signed_in);
        if self.phase != LockPhase::Locked {
            self.entry_clear();
            return SubmitResult::AlreadyUnlockedDemo;
        }
        // The real backend verifies a password for a real
        // user only. A labelled sample user has no account
        // behind it, and a PIN is not a credential it can
        // check: refuse both here, clearing the secret,
        // rather than handing either to the backend (where
        // a sample id could collide with a real account, or
        // a PIN be checked as if it were the password).
        if sample || !signed_in {
            self.entry_clear();
            self.announcement = if sample {
                "Unlock unavailable: this is a sample user. \
                 The real backend verifies a password for a real user only."
                    .into()
            } else {
                "Unlock unavailable: this user is not signed in. \
                 The real backend verifies a password for a signed-in user only."
                    .into()
            };
            return SubmitResult::BackendUnavailable;
        }
        // Duplicate/empty ids (lock4): construction never
        // reconciled the initial list, so ambiguity must
        // refuse here rather than key backend/gate/lockout
        // by an id two rows share (or none).
        if user_id.is_empty() || self.users.iter().filter(|u| u.id == user_id).count() > 1 {
            self.entry_clear();
            self.announcement =
                "Unlock unavailable: the selected account identity is ambiguous.".into();
            return SubmitResult::BackendUnavailable;
        }
        if !self.entry_binding_matches() {
            self.entry_clear();
            self.announcement =
                "Unlock unavailable: the entry was typed for a different account.".into();
            return SubmitResult::BackendUnavailable;
        }
        if self.entry.kind() == CredentialKind::Pin {
            self.entry_clear();
            self.announcement = "PIN entry is not available with the real backend, \
                                 which verifies a password for a real user only. \
                                 Use password entry."
                .into();
            return SubmitResult::MethodNotConfigured;
        }
        if let Some(reason) = self.family_blocked_reason(now_unix) {
            self.entry_clear();
            self.announcement = format!("{reason} This preview does not lock your session.");
            return SubmitResult::FamilyBlocked { reason };
        }
        let remaining = self.lockout_state(&user_id).remaining_secs(now_unix);
        if remaining > 0 {
            self.entry_clear();
            self.announcement = format!(
                "Too many attempts. Try again in {}.",
                crate::time::format_countdown(remaining)
            );
            return SubmitResult::LockedOut {
                remaining_secs: remaining,
            };
        }
        // Trackable parity with submit_with (lock8): an
        // identity the lockout cap cannot track can never
        // submit, so its short entry is wiped here rather
        // than retained as "keep typing" past the
        // too-short check below.
        if !self.lockout_trackable(&user_id) {
            self.entry_clear();
            self.announcement = "Unlock unavailable: too many tracked lockout identities.".into();
            return SubmitResult::BackendUnavailable;
        }
        // Mirror/secure desync must fail closed: never hand the
        // backend a secret whose length disagrees with the
        // submittable entry the context claims.
        let secure_len = self
            .secure_entry
            .as_ref()
            .map(|e| e.char_len())
            .unwrap_or(0);
        if secure_len != self.entry.len() || secure_len > self.entry.kind().max_len() {
            self.entry_clear();
            self.announcement = "Unlock unavailable: entry state is inconsistent.".into();
            return SubmitResult::BackendUnavailable;
        }
        if secure_len < self.entry.kind().min_len() {
            // Merely too short is not a backend failure, and
            // the entry stays so the user can keep typing
            // (parity with the length-only path). Every
            // clearing refusal above has already had its say.
            self.announcement =
                format!("Enter at least {} characters.", self.entry.kind().min_len());
            return SubmitResult::EntryTooShort;
        }
        self.submit_with(now_unix, true, |ctx, secret| {
            auth.verify_secure(ctx, secret.unwrap_or(&[]))
        })
    }

    fn submit_with<F: FnOnce(&AuthContext<'_>, Option<&[u8]>) -> AuthOutcome>(
        &mut self,
        now_unix: i64,
        real_backend: bool,
        verify: F,
    ) -> SubmitResult {
        let Some(user) = self.current_user() else {
            // Nothing may stay entered with nobody to submit to.
            self.entry_clear();
            return SubmitResult::NoUserSelected;
        };
        // Over-cap identity (lock8) refuses before the id
        // is cloned or the duplicate scan runs.
        if !Self::identity_within_caps(self.users.len(), user) {
            self.entry_clear();
            self.announcement = "Unlock unavailable: the account list is inconsistent.".into();
            return SubmitResult::BackendUnavailable;
        }
        let user_id = user.id.clone();
        if self.phase != LockPhase::Locked {
            self.entry_clear();
            return SubmitResult::AlreadyUnlockedDemo;
        }
        // Configured methods refuse before family/lockout/
        // authenticator: an unconfigured kind (e.g. a PIN
        // field under a password-only policy, or any field
        // when only biometric is configured) must never
        // reach a backend, and refusing it is not a wrong
        // credential, so no lockout penalty.
        if let Some(reason) = self.method_refusal() {
            self.entry_clear();
            self.announcement = reason.to_string();
            return SubmitResult::MethodNotConfigured;
        }
        // Ambiguous identity / binding drift refuse before
        // family/lockout (lock6, parity with secure path):
        // a countdown keyed by an id two rows share, or a
        // secret typed for another row, is wrong-target.
        if user_id.is_empty() || self.users.iter().filter(|u| u.id == user_id).count() > 1 {
            self.entry_clear();
            self.announcement =
                "Unlock unavailable: the selected account identity is ambiguous.".into();
            return SubmitResult::BackendUnavailable;
        }
        if !self.entry_binding_matches() {
            self.entry_clear();
            self.announcement =
                "Unlock unavailable: the entry was typed for a different account.".into();
            return SubmitResult::BackendUnavailable;
        }
        // Family limits refuse before lockout/authenticator:
        // not a wrong credential, so no penalty, and the entry
        // is cleared rather than left sitting in the field.
        if let Some(reason) = self.family_blocked_reason(now_unix) {
            self.entry_clear();
            self.announcement = format!("{reason} This preview does not lock your session.");
            return SubmitResult::FamilyBlocked { reason };
        }
        let remaining = self.lockout_state(&user_id).remaining_secs(now_unix);
        if remaining > 0 {
            // Refused before verification: does not extend lockout
            // and does not consume an attempt. A credential typed
            // during lockout must not sit in the field either.
            self.entry_clear();
            self.announcement = format!(
                "Too many attempts. Try again in {}.",
                crate::time::format_countdown(remaining)
            );
            return SubmitResult::LockedOut {
                remaining_secs: remaining,
            };
        }
        if !self.lockout_trackable(&user_id) {
            self.entry_clear();
            self.announcement = "Unlock unavailable: too many tracked lockout identities.".into();
            return SubmitResult::BackendUnavailable;
        }
        if !self.entry.is_submittable() {
            self.announcement =
                format!("Enter at least {} characters.", self.entry.kind().min_len());
            return SubmitResult::EntryTooShort;
        }
        let ctx = AuthContext {
            user_id: &user_id,
            session_id: None,
            kind: self.entry.kind(),
            entry_len: self.entry.len(),
        };
        let secret = self.secure_entry.as_ref().map(|e| e.as_bytes());
        // A panicking backend must not leave the secret parked
        // or dodge lockout accounting if the caller catches
        // the unwind and reuses the controller.
        let outcome =
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| verify(&ctx, secret))) {
                Ok(outcome) => outcome,
                Err(_) => {
                    self.entry_clear();
                    let policy = self.policy;
                    let state = self.lockout_mut(&user_id);
                    let lockout_secs = state.record_failure(&policy, now_unix);
                    let failures = state.consecutive_failures();
                    self.announcement = "Unlock unavailable: authentication backend failed.".into();
                    return SubmitResult::Rejected {
                        failures,
                        lockout_secs,
                    };
                }
            };
        // The entry (and any secret) is cleared/wiped on every
        // submit path that reached verification.
        self.entry_clear();
        match outcome {
            AuthOutcome::Accepted => {
                self.lockout_mut(&user_id).record_success();
                if real_backend {
                    self.phase = LockPhase::UnlockedVerified;
                    self.announcement =
                        "Verified by the system helper. This window did not lock your session."
                            .into();
                    SubmitResult::Accepted
                } else {
                    self.phase = LockPhase::UnlockedDemo;
                    self.announcement =
                        "Demo unlock accepted. This preview does not lock your session.".into();
                    SubmitResult::AcceptedDemo
                }
            }
            AuthOutcome::Rejected => {
                let policy = self.policy;
                let state = self.lockout_mut(&user_id);
                let lockout_secs = state.record_failure(&policy, now_unix);
                let failures = state.consecutive_failures();
                self.announcement = if lockout_secs > 0 {
                    format!(
                        "Incorrect {}. Try again in {}.",
                        self.entry.kind().label(),
                        crate::time::format_countdown(lockout_secs)
                    )
                } else {
                    format!("Incorrect {}. Try again.", self.entry.kind().label())
                };
                SubmitResult::Rejected {
                    failures,
                    lockout_secs,
                }
            }
            AuthOutcome::BackendUnavailable => {
                // Fail closed, no lockout penalty: the user did
                // nothing wrong, the backend simply is not there.
                self.announcement = if real_backend {
                    "Unlock unavailable: the authentication backend refused or failed.".into()
                } else {
                    "Unlock unavailable: no authentication backend is wired up.".into()
                };
                SubmitResult::BackendUnavailable
            }
        }
    }

    /// Return to the locked preview (demo flow only).
    pub fn relock(&mut self) {
        self.phase = LockPhase::Locked;
        self.entry_clear();
        self.announcement = self.locked_announcement();
    }
}

// ---------- auto-lock policy ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutoLockPolicy {
    /// Idle minutes before locking; `None` = never auto-lock.
    pub idle_minutes: Option<u32>,
    pub lock_on_suspend: bool,
    pub lock_on_lid_close: bool,
    /// Seconds after waking/idle during which re-entry needs no
    /// credential. 0 = require authentication immediately.
    pub grace_secs: i64,
    pub privacy: NotificationPrivacy,
    pub show_media_controls: bool,
    pub allow_user_switching: bool,
}

impl Default for AutoLockPolicy {
    fn default() -> Self {
        Self {
            idle_minutes: Some(5),
            lock_on_suspend: true,
            lock_on_lid_close: true,
            grace_secs: 0,
            privacy: NotificationPrivacy::HideBody,
            show_media_controls: true,
            allow_user_switching: true,
        }
    }
}

impl AutoLockPolicy {
    pub fn idle_label(&self) -> String {
        // Label the policy that will actually be enforced:
        // a forged 481 (or 0) is sanitised to 480 (or 1),
        // so the label must not describe the raw value
        // (proof17).
        match self.sanitized().idle_minutes {
            None => "Never".into(),
            Some(1) => "1 minute".into(),
            Some(m) if m < 60 => format!("{m} minutes"),
            Some(m) if m % 60 == 0 => {
                format!("{} hour{}", m / 60, if m == 60 { "" } else { "s" })
            }
            Some(m) => format!(
                "{} hour{} {} minute{}",
                m / 60,
                if m / 60 == 1 { "" } else { "s" },
                m % 60,
                if m % 60 == 1 { "" } else { "s" }
            ),
        }
    }
    /// Policy with every field clamped to its safe range, for
    /// values that arrived from a file or another process:
    /// idle 1..=480 minutes (or never), grace 0..=300 s.
    pub fn sanitized(&self) -> Self {
        Self {
            idle_minutes: self.idle_minutes.map(|m| m.clamp(1, 480)),
            grace_secs: self.grace_secs.clamp(0, 300),
            ..*self
        }
    }
    /// Step through the preset idle timeouts (settings UI).
    pub fn cycle_idle(&mut self, forward: bool) {
        const PRESETS: [Option<u32>; 8] = [
            Some(1),
            Some(2),
            Some(5),
            Some(10),
            Some(15),
            Some(30),
            Some(60),
            None,
        ];
        // A custom (non-preset) value steps to the nearest
        // preset in the chosen direction instead of resetting
        // to the 5-minute default.
        let rank = |p: Option<u32>| p.map(i64::from).unwrap_or(i64::MAX);
        let current = rank(self.idle_minutes);
        // No wrap at either end (proof24): stepping down from
        // the 1-minute minimum must not land on Never (that
        // disables auto-lock), and stepping up from Never
        // stays Never.
        self.idle_minutes = if forward {
            // Never step a finite timeout up into Never: a
            // custom/forged value above the top preset (e.g.
            // 120) would silently disable auto-lock.
            PRESETS
                .iter()
                .copied()
                .find(|p| p.is_some() && rank(*p) > current)
                .unwrap_or(self.idle_minutes)
        } else {
            PRESETS
                .iter()
                .copied()
                .rev()
                .find(|p| rank(*p) < current)
                .unwrap_or(PRESETS[0])
        };
    }
    pub fn cycle_grace(&mut self) {
        const PRESETS: [i64; 4] = [0, 5, 30, 60];
        // Custom/forged grace above the top preset steps
        // down to it first (lock7), not straight to 0;
        // only the top preset itself wraps.
        self.grace_secs = if self.grace_secs > PRESETS[3] {
            PRESETS[3]
        } else {
            PRESETS
                .iter()
                .copied()
                .find(|p| *p > self.grace_secs)
                .unwrap_or(PRESETS[0])
        };
    }
    pub fn grace_label(&self) -> String {
        let grace = self.grace_secs.clamp(0, 300);
        if grace == 0 {
            "Immediately".into()
        } else {
            format!("After {grace} s grace")
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockTrigger {
    IdleTimeout,
    Suspend,
    LidClose,
    Manual,
    /// logind / OS "lock now" signal.
    SystemRequest,
}

/// Decide whether an event should lock the session under `policy`.
/// `idle_secs` is time since last input; `since_lock_secs` is how
/// long ago the session last locked/woke (for the grace window).
pub fn should_lock(
    policy: &AutoLockPolicy,
    trigger: LockTrigger,
    idle_secs: i64,
    since_wake_secs: i64,
) -> bool {
    match trigger {
        LockTrigger::Manual | LockTrigger::SystemRequest => true,
        LockTrigger::Suspend => policy.lock_on_suspend,
        LockTrigger::LidClose => policy.lock_on_lid_close,
        LockTrigger::IdleTimeout => match policy.sanitized().idle_minutes {
            None => false,
            Some(mins) => {
                idle_secs >= i64::from(mins) * 60
                    // A negative since-wake (clock stepped
                    // back) is unknown elapsed time, not a
                    // grace window that never ends (proof19).
                    && (since_wake_secs < 0
                        || since_wake_secs > policy.grace_secs.clamp(0, 300))
            }
        },
    }
}

// ---------- accessibility ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessibilitySettings {
    pub large_text: bool,
    pub high_contrast: bool,
    pub reduce_motion: bool,
    /// Announce state changes (attempts, lockout) to assistive
    /// tech. The preview shows the announcement line on screen.
    pub announcements: bool,
    /// Spoken/keyboard focus order starts on the credential field.
    pub focus_credential_first: bool,
}

impl Default for AccessibilitySettings {
    fn default() -> Self {
        Self {
            large_text: false,
            high_contrast: false,
            reduce_motion: false,
            announcements: true,
            focus_credential_first: true,
        }
    }
}

impl AccessibilitySettings {
    /// Type scale multiplier applied by the GUI.
    pub fn text_scale(&self) -> f32 {
        if self.large_text {
            1.25
        } else {
            1.0
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_media_transport_respects_caps_and_battery_label_honest() {
        let mut m = MediaSession {
            title: "Song".into(),
            artist: String::new(),
            album: String::new(),
            state: PlaybackState::Paused,
            position_secs: 10,
            duration_secs: 100,
            volume: Some(50),
            can_next: true,
            can_previous: true,
            can_play_pause: false,
            can_control: false,
        };
        m.toggle();
        assert_eq!(m.state, PlaybackState::Paused);
        assert!(!m.next() && !m.previous());
        m.seek(90);
        assert_eq!(m.position_secs, 10);
        m.can_control = true;
        m.toggle();
        assert_eq!(
            m.state,
            PlaybackState::Paused,
            "can_play_pause=false still gates"
        );
        let forged = BatteryStatus {
            percent: Some(200),
            state: BatteryState::Discharging,
            minutes_remaining: Some(999_999),
        };
        assert_eq!(forged.label(), "Battery unknown");
        assert!(notification_is_sensitive("Mail", "p@ssword 1234", "", ""));
        assert!(notification_is_sensitive("Mail", "$ecret 1234", "", ""));
        assert!(notification_is_sensitive("Mail", "code", "123:456", ""));
        assert!(notification_is_sensitive("Mail", "code", "123_456", ""));
    }
    use super::*;

    fn users() -> Vec<UserAccount> {
        vec![
            UserAccount::new("roshan", "Roshan Kumar Singh", "Signed in", true),
            UserAccount::new("guest", "Guest", "Not signed in", false),
        ]
    }

    struct RejectAuth;
    impl Authenticator for RejectAuth {
        fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
            AuthOutcome::Rejected
        }
        fn backend_label(&self) -> &'static str {
            "test reject"
        }
    }

    fn type_pin(c: &mut LockController, digits: &str) {
        for ch in digits.chars() {
            assert!(c.entry.push(ch));
        }
    }

    #[test]
    fn entry_masking_kind_rules_and_clearing() {
        let mut e = CredentialEntry::new(CredentialKind::Pin);
        assert!(!e.push('a'), "PIN rejects letters");
        assert!(e.push('1') && e.push('2') && e.push('3'));
        assert!(!e.is_submittable(), "3-digit PIN below minimum");
        assert!(e.push('4'));
        assert!(e.is_submittable());
        assert_eq!(e.masked(), "●●●●");
        assert!(e.backspace());
        assert_eq!(e.len(), 3);
        e.set_kind(CredentialKind::Password);
        assert_eq!(e.len(), 0, "kind switch clears entry");
        assert!(e.push('x') && e.push(' '));
        assert!(!e.push('\n'), "password rejects control chars");
        e.clear();
        assert!(e.is_empty() && !e.backspace());
        // Max length is enforced.
        let mut pin = CredentialEntry::new(CredentialKind::Pin);
        for _ in 0..20 {
            pin.push('9');
        }
        assert_eq!(pin.len(), CredentialKind::Pin.max_len());
    }

    #[test]
    fn lockout_backoff_timing_model() {
        let policy = LockoutPolicy::default(); // 3 free, 5s base, 300s cap
        assert_eq!(policy.delay_after(1), 0);
        assert_eq!(policy.delay_after(3), 0);
        assert_eq!(policy.delay_after(4), 5);
        assert_eq!(policy.delay_after(5), 10);
        assert_eq!(policy.delay_after(6), 20);
        assert_eq!(policy.delay_after(7), 40);
        assert_eq!(policy.delay_after(8), 80);
        assert_eq!(policy.delay_after(9), 160);
        assert_eq!(policy.delay_after(10), 300, "capped");
        assert_eq!(policy.delay_after(50), 300, "cap holds, no overflow");

        let mut c = LockController::new(users(), CredentialKind::Pin);
        let mut auth = RejectAuth;
        let t0 = 1_000_000;
        // Three free failures: no lockout.
        for i in 0..3 {
            type_pin(&mut c, "1234");
            assert_eq!(
                c.submit(&mut auth, t0 + i),
                SubmitResult::Rejected {
                    failures: (i + 1) as u32,
                    lockout_secs: 0
                }
            );
            assert_eq!(c.entry.len(), 0, "entry cleared on submit");
        }
        // Fourth failure: 5 s lockout.
        type_pin(&mut c, "1234");
        assert_eq!(
            c.submit(&mut auth, t0 + 10),
            SubmitResult::Rejected {
                failures: 4,
                lockout_secs: 5
            }
        );
        // Submitting during lockout is refused, consumes no
        // attempt and does not extend the deadline.
        type_pin(&mut c, "1234");
        assert_eq!(
            c.submit(&mut auth, t0 + 12),
            SubmitResult::LockedOut { remaining_secs: 3 }
        );
        assert_eq!(c.current_lockout().consecutive_failures(), 4);
        assert_eq!(c.current_lockout().locked_until_unix(), Some(t0 + 15));
        // After the deadline the next failure doubles to 10 s.
        c.entry.clear();
        type_pin(&mut c, "1234");
        assert_eq!(
            c.submit(&mut auth, t0 + 15),
            SubmitResult::Rejected {
                failures: 5,
                lockout_secs: 10
            }
        );
        // Success resets the counter entirely.
        let mut demo = DemoAuthenticator::new(false, "test stub");
        type_pin(&mut c, "1234");
        assert_eq!(c.submit(&mut demo, t0 + 100), SubmitResult::AcceptedDemo);
        assert_eq!(c.current_lockout(), LockoutState::default());
        assert_eq!(c.phase, LockPhase::UnlockedDemo);
    }

    #[test]
    fn unavailable_backend_fails_closed_without_penalty() {
        let mut c = LockController::new(users(), CredentialKind::Pin);
        let mut auth = UnavailableAuthenticator::new("test stub");
        for i in 0..6 {
            type_pin(&mut c, "1234");
            assert_eq!(
                c.submit(&mut auth, 2_000_000 + i),
                SubmitResult::BackendUnavailable
            );
        }
        assert_eq!(c.phase, LockPhase::Locked, "never unlocks");
        assert_eq!(
            c.current_lockout().consecutive_failures(),
            0,
            "unavailable backend is not the user's fault"
        );
        // Too-short entry never reaches the authenticator.
        type_pin(&mut c, "12");
        assert_eq!(c.submit(&mut auth, 2_000_100), SubmitResult::EntryTooShort);
    }

    #[test]
    fn user_switch_preserves_per_user_lockout() {
        let mut c = LockController::new(users(), CredentialKind::Pin);
        let mut auth = RejectAuth;
        for i in 0..4 {
            type_pin(&mut c, "1234");
            c.submit(&mut auth, 3_000_000 + i);
        }
        assert!(c.current_lockout().is_locked_out(3_000_004));
        type_pin(&mut c, "99");
        assert!(c.select_user(1));
        assert_eq!(c.entry.len(), 0, "switch clears entry");
        assert_eq!(
            c.current_lockout().consecutive_failures(),
            0,
            "guest has a clean counter"
        );
        assert!(c.select_user(0));
        assert_eq!(
            c.current_lockout().consecutive_failures(),
            4,
            "switching back does not reset throttling"
        );
        assert!(!c.select_user(0), "reselect is a no-op");
        assert!(!c.select_user(99));
    }

    #[test]
    fn notification_privacy_filter() {
        let n = LockNotification {
            id: 1,
            app: "Mail".into(),
            title: "Invoice".into(),
            body: "Your balance is due".into(),
            at_unix: 100,
            sensitive: false,
        };
        let p = preview_notification(&n, NotificationPrivacy::HideBody);
        assert_eq!(p.app.as_deref(), Some("Mail"));
        assert_eq!(p.title.as_deref(), Some("Invoice"));
        assert_eq!(p.body, None, "body hidden by default policy");
        let p = preview_notification(&n, NotificationPrivacy::HideAll);
        assert!(p.app.is_none() && p.title.is_none() && p.body.is_none());
        let p = preview_notification(&n, NotificationPrivacy::ShowAll);
        assert_eq!(p.body.as_deref(), Some("Your balance is due"));
        // Sensitive items never show a body, even in ShowAll.
        let code = LockNotification {
            sensitive: true,
            body: "123456".into(),
            ..n.clone()
        };
        assert_eq!(
            preview_notification(&code, NotificationPrivacy::ShowAll).body,
            None
        );
        assert_eq!(relative_age(100, 130), "now");
        assert_eq!(relative_age(100, 100 + 300), "5 min ago");
        assert_eq!(relative_age(100, 100 + 7200), "2 h ago");
    }

    #[test]
    fn media_controls_model() {
        let mut m = MediaSession {
            title: "Song".into(),
            artist: "Artist".into(),
            album: "Album".into(),
            state: PlaybackState::Playing,
            position_secs: 80,
            duration_secs: 214,
            volume: Some(60),
            can_next: true,
            can_previous: true,
            can_play_pause: true,
            can_control: true,
        };
        m.tick(10);
        assert_eq!(m.position_secs, 90);
        m.toggle();
        m.tick(10);
        assert_eq!(m.position_secs, 90, "paused does not advance");
        m.seek(9999);
        assert_eq!(m.position_secs, 214, "seek clamps");
        assert_eq!(m.progress(), 1.0);
        m.toggle();
        m.tick(5);
        assert_eq!(m.state, PlaybackState::Paused, "pauses at end");
        assert!(m.next());
        assert_eq!(m.position_secs, 0);
        m.can_next = false;
        assert!(!m.next());
        m.set_volume(250);
        assert_eq!(m.volume, Some(100));
        m.set_volume(-5);
        assert_eq!(m.volume, Some(0));
        assert_eq!(format_media_time(204), "3:24");
        assert_eq!(format_media_time(3723), "1:02:03");
    }

    #[test]
    fn battery_and_network_labels() {
        let b = BatteryStatus::new(82, BatteryState::Discharging, Some(215));
        assert_eq!(b.label(), "Battery 82% · 3 h 35 min left");
        assert!(!b.is_low());
        assert!(BatteryStatus::new(15, BatteryState::Discharging, None).is_low());
        assert!(!BatteryStatus::new(15, BatteryState::Charging, None).is_low());
        assert_eq!(
            BatteryStatus::new(150, BatteryState::Full, None).percent,
            None,
            "out-of-range percent is unknown, not clamped"
        );
        assert_eq!(BatteryStatus::no_battery().percent, None);
        assert_eq!(
            BatteryStatus::new(82, BatteryState::NoBattery, None).percent,
            None,
            "no battery never carries a percentage"
        );
        assert_eq!(BatteryStatus::no_battery().label(), "No battery");
        assert_eq!(BatteryStatus::unknown().label(), "Battery unknown");
        let net = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("HomeNet".into()),
            signal_bars: 3,
            vpn_active: true,
        };
        assert_eq!(net.label(), "Wi-Fi · HomeNet · VPN on");
    }

    #[test]
    fn auto_lock_policy_decisions() {
        let mut policy = AutoLockPolicy::default(); // 5 min, suspend+lid on
        assert!(should_lock(&policy, LockTrigger::Manual, 0, 0));
        assert!(should_lock(&policy, LockTrigger::SystemRequest, 0, 0));
        assert!(should_lock(&policy, LockTrigger::Suspend, 0, 0));
        assert!(!should_lock(&policy, LockTrigger::IdleTimeout, 299, 9999));
        assert!(should_lock(&policy, LockTrigger::IdleTimeout, 300, 9999));
        policy.idle_minutes = None;
        assert!(!should_lock(
            &policy,
            LockTrigger::IdleTimeout,
            999_999,
            9999
        ));
        policy.lock_on_suspend = false;
        assert!(!should_lock(&policy, LockTrigger::Suspend, 0, 0));
        // Grace window suppresses idle re-lock right after waking.
        policy.idle_minutes = Some(1);
        policy.grace_secs = 30;
        assert!(!should_lock(&policy, LockTrigger::IdleTimeout, 120, 10));
        assert!(should_lock(&policy, LockTrigger::IdleTimeout, 120, 31));
        // Preset cycling wraps and labels read well.
        let mut p = AutoLockPolicy::default();
        assert_eq!(p.idle_label(), "5 minutes");
        p.cycle_idle(true);
        assert_eq!(p.idle_label(), "10 minutes");
        p.cycle_idle(false);
        assert_eq!(p.idle_label(), "5 minutes");
        assert_eq!(p.grace_label(), "Immediately");
        p.cycle_grace();
        assert_eq!(p.grace_label(), "After 5 s grace");
    }

    #[test]
    fn accessibility_defaults_and_scale() {
        let mut a = AccessibilitySettings::default();
        assert!(a.announcements && a.focus_credential_first);
        assert_eq!(a.text_scale(), 1.0);
        a.large_text = true;
        assert_eq!(a.text_scale(), 1.25);
        assert_eq!(users()[0].initials(), "RK");
        assert_eq!(users()[1].initials(), "G");
    }
}

#[cfg(test)]
mod feedback_tests {
    use super::*;

    #[test]
    fn shake_is_zero_for_reduce_motion_and_after_animation() {
        // Token-plus-offset must stay exactly the old literal.
        assert_eq!(SHAKE_DURATION_MS, 360);
        assert_eq!(shake_offset_ms(0, true), 0.0);
        assert_eq!(shake_offset_ms(90, true), 0.0);
        assert_eq!(shake_offset_ms(360, false), 0.0);
        assert_eq!(shake_offset_ms(10_000, false), 0.0);
        // Mid-animation it actually moves, and decays.
        assert!(shake_offset_ms(30, false).abs() > 1.0);
        assert!(shake_offset_ms(300, false).abs() < shake_offset_ms(30, false).abs());
    }

    #[test]
    fn caps_hint_only_for_password_entry() {
        assert_eq!(
            caps_lock_hint(true, CredentialKind::Password),
            Some("Caps Lock is on")
        );
        assert_eq!(caps_lock_hint(true, CredentialKind::Pin), None);
        assert_eq!(caps_lock_hint(false, CredentialKind::Password), None);
    }
}

#[cfg(test)]
mod feedback_controller_tests {
    use super::*;

    #[test]
    fn feedback_tracks_failures_then_lockout() {
        let users = vec![
            UserAccount::new("a", "A", "signed in", true),
            UserAccount::new("b", "B", "signed in", true),
        ];
        let mut c = LockController::new(users, CredentialKind::Pin);
        assert_eq!(c.feedback(1_000), EntryFeedback::Ready);
        let mut auth = DemoAuthenticator::new(true, "demo");
        for d in "1234".chars() {
            c.entry.push(d);
        }
        c.submit(&mut auth, 1_000);
        assert_eq!(
            c.feedback(1_000),
            EntryFeedback::WrongEntry {
                failures: 1,
                attempts_before_lockout: 3
            }
        );
        for i in 0..3 {
            for d in "1234".chars() {
                c.entry.push(d);
            }
            c.submit(&mut auth, 1_001 + i);
        }
        assert!(matches!(c.feedback(1_004), EntryFeedback::LockedOut { .. }));
        assert!(c.select_user(1));
        assert_eq!(c.feedback(1_004), EntryFeedback::Ready);
    }
}

#[cfg(test)]
mod shell_depth_tests {
    use super::*;

    #[test]
    fn sensitive_title_hidden_until_show_all() {
        let n = LockNotification {
            id: 1,
            app: "Messages".into(),
            title: "Your code is 123456".into(),
            body: "123456".into(),
            at_unix: 0,
            sensitive: true,
        };
        let p = preview_notification(&n, NotificationPrivacy::HideBody);
        assert_eq!(p.title, None, "sensitive title can carry the secret");
        assert_eq!(p.body, None);
        let p = preview_notification(&n, NotificationPrivacy::ShowAll);
        assert!(p.title.is_some());
        assert_eq!(p.body, None, "sensitive body never shows");
        // Hostile strings are sanitised and capped.
        let hostile = LockNotification {
            title: format!("Evil\u{202e}{}", "x".repeat(300)),
            body: "hello".into(),
            sensitive: false,
            ..n.clone()
        };
        let p = preview_notification(&hostile, NotificationPrivacy::HideBody);
        let title = p.title.unwrap();
        assert!(title.chars().count() <= 120 && !title.contains('\u{202e}'));
    }

    #[test]
    fn overflow_and_range_hardening() {
        assert_eq!(
            relative_age(i64::MIN, i64::MAX),
            format!("{} d ago", i64::MAX / 86_400)
        );
        assert_eq!(relative_age(100, 50), "now", "future timestamps clamp");
        let mut m = MediaSession {
            title: "Song".into(),
            artist: String::new(),
            album: String::new(),
            state: PlaybackState::Playing,
            position_secs: i64::MAX - 1,
            duration_secs: i64::MAX,
            volume: Some(50),
            can_next: false,
            can_previous: false,
            can_play_pause: true,
            can_control: true,
        };
        m.tick(100);
        assert_eq!(m.state, PlaybackState::Paused);
        assert_eq!(m.position_secs, i64::MAX);
        // Stopped empty session does not claim to play.
        m.state = PlaybackState::Stopped;
        m.duration_secs = 0;
        m.toggle();
        assert_eq!(m.state, PlaybackState::Stopped);
        // Battery/network ranges: absurd estimates are unknown.
        let b = BatteryStatus::new(50, BatteryState::Discharging, Some(-90));
        assert_eq!(b.minutes_remaining, None);
        assert!(!b.label().contains("min left"));
        let net = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("Evil\u{202e}Net".into()),
            signal_bars: 9,
            vpn_active: false,
        };
        assert_eq!(net.bars(), 4);
        assert_eq!(net.label(), "Wi-Fi · EvilNet");
    }

    #[test]
    fn policy_sanitized_and_nearest_preset_cycling() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(0),
            grace_secs: 9999,
            ..AutoLockPolicy::default()
        }
        .sanitized();
        assert_eq!(policy.idle_minutes, Some(1));
        assert_eq!(policy.grace_secs, 300);
        // Custom values step to the nearest preset, not default.
        let mut p = AutoLockPolicy {
            idle_minutes: Some(7),
            grace_secs: 10,
            ..AutoLockPolicy::default()
        };
        p.cycle_idle(true);
        assert_eq!(p.idle_minutes, Some(10));
        p.cycle_idle(false);
        assert_eq!(p.idle_minutes, Some(5));
        p.idle_minutes = Some(7);
        p.cycle_idle(false);
        assert_eq!(p.idle_minutes, Some(5));
        p.cycle_grace();
        assert_eq!(p.grace_secs, 30);
        assert_eq!(
            AutoLockPolicy {
                idle_minutes: Some(90),
                ..AutoLockPolicy::default()
            }
            .idle_label(),
            "1 hour 30 minutes"
        );
    }

    #[test]
    fn submit_after_demo_unlock_and_no_user() {
        let users = vec![UserAccount::new("a", "A", "signed in", true)];
        let mut c = LockController::new(users, CredentialKind::Pin);
        let mut demo = DemoAuthenticator::new(false, "demo");
        for d in "1234".chars() {
            c.entry.push(d);
        }
        assert_eq!(c.submit(&mut demo, 1_000), SubmitResult::AcceptedDemo);
        for d in "1234".chars() {
            c.entry.push(d);
        }
        assert_eq!(
            c.submit(&mut demo, 1_001),
            SubmitResult::AlreadyUnlockedDemo
        );
        let mut empty = LockController::new(vec![], CredentialKind::Pin);
        assert_eq!(empty.submit(&mut demo, 1_000), SubmitResult::NoUserSelected);
    }
}

#[cfg(test)]
mod family_gate_tests {
    use super::*;

    // now = 0 at offset 0 is 1970-01-01 hour 0.
    fn gate(child: &str, date: &str, hour: u8, decision: &str, rest: &str) -> FamilyGate {
        parse_family_gate(&format!(
            // Stamped v2 (Auth6): legacy v1 allowed/no-profile
            // verdicts no longer lift limits.
            "crabby-family-gate 2\nchild\t{child}\ndate\t{date}\nhour\t{hour}\n\
             decision\t{decision}\n{rest}writer-pid\t4242\nupdated-epoch-secs\t0\n"
        ))
        .unwrap()
    }

    fn fresh(decision: &str, rest: &str) -> FamilyGate {
        gate("roshan", "1970-01-01", 0, decision, rest)
    }

    struct PanicAuth;
    impl Authenticator for PanicAuth {
        fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
            panic!("authenticator must not be consulted when family-blocked")
        }
        fn backend_label(&self) -> &'static str {
            "panic"
        }
    }

    fn controller_with(gate: Option<FamilyGate>) -> LockController {
        let users = vec![
            UserAccount::new("roshan", "Roshan Kumar Singh", "Signed in", true),
            UserAccount::new("guest", "Guest", "Not signed in", false),
        ];
        let mut c = LockController::new(users, CredentialKind::Pin);
        c.set_family_gate(gate, 0);
        for d in "1234".chars() {
            c.entry.push(d);
        }
        c
    }

    #[test]
    fn blocked_refuses_with_reason_and_no_penalty() {
        for (decision, rest, needle) in [
            (
                "bedtime",
                "remaining-mins\tnone\ncategory\tnone\n",
                "bedtime",
            ),
            (
                "screen-time-exhausted",
                "remaining-mins\tnone\ncategory\tnone\n",
                "Screen time",
            ),
            (
                "category-blocked",
                "remaining-mins\tnone\ncategory\tgames\n",
                "category",
            ),
        ] {
            let mut c = controller_with(Some(fresh(decision, rest)));
            let reason = c.family_blocked_reason(0).expect("blocked state exposed");
            assert!(reason.contains(needle), "{reason}");
            let result = c.submit(&mut PanicAuth, 0);
            assert_eq!(result, SubmitResult::FamilyBlocked { reason });
            assert!(c.announcement.contains(needle));
            assert!(c.announcement.contains("does not lock your session"));
            assert_eq!(c.entry.len(), 0, "entry cleared");
            assert_eq!(c.current_lockout().consecutive_failures(), 0, "no penalty");
            assert_eq!(c.phase, LockPhase::Locked);
        }
    }

    #[test]
    fn stale_blocking_fails_closed() {
        let stale = gate(
            "roshan",
            "1969-12-31",
            23,
            "bedtime",
            "remaining-mins\tnone\ncategory\tnone\n",
        );
        let mut c = controller_with(Some(stale));
        assert!(matches!(
            c.submit(&mut PanicAuth, 0),
            SubmitResult::FamilyBlocked { .. }
        ));
    }

    #[test]
    fn allowed_stale_blocks_no_gate_and_other_child_unchanged() {
        let mut demo = DemoAuthenticator::new(false, "demo");
        for rest in [
            "remaining-mins\t30\ncategory\tnone\n",
            "remaining-mins\tnone\ncategory\tnone\n",
        ] {
            let mut c = controller_with(Some(fresh("allowed", rest)));
            assert_eq!(c.family_blocked_reason(0), None);
            assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
        }
        let stale = gate(
            "roshan",
            "1969-12-31",
            23,
            "allowed",
            "remaining-mins\t30\ncategory\tnone\n",
        );
        let mut c = controller_with(Some(stale));
        // Auth6: a stale verdict blocks even if it said
        // allowed; only a fresh verdict lifts limits.
        assert!(c.family_blocked_reason(0).is_some());
        assert_ne!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
        let mut c = controller_with(None);
        assert_eq!(c.family_verdict(0), None);
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
        let other = gate(
            "guest",
            "1970-01-01",
            0,
            "bedtime",
            "remaining-mins\tnone\ncategory\tnone\n",
        );
        let mut c = controller_with(Some(other));
        assert_eq!(c.family_verdict(0), Some(GateVerdict::NoProfile));
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
        let mut c = controller_with(Some(fresh(
            "no-profile",
            "remaining-mins\tnone\ncategory\tnone\n",
        )));
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
    }

    #[test]
    fn switching_user_leaves_the_block_behind() {
        let mut c = controller_with(Some(fresh(
            "bedtime",
            "remaining-mins\tnone\ncategory\tnone\n",
        )));
        assert!(c.family_blocked_reason(0).is_some());
        assert!(c.select_user(1)); // guest, not the gated child
        assert_eq!(c.family_blocked_reason(0), None);
        for d in "1234".chars() {
            c.entry.push(d);
        }
        let mut demo = DemoAuthenticator::new(false, "demo");
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);
    }
    fn v3_gate(decision: &str, app: &str) -> FamilyGate {
        parse_family_gate(&format!(
            "crabby-family-gate 3\nchild\troshan\ndate\t1970-01-01\nhour\t0\n\
             decision\t{decision}\nremaining-mins\tnone\ncategory\tnone\n\
             app\t{app}\nwriter-pid\t4242\nupdated-epoch-secs\t0\n"
        ))
        .unwrap()
    }

    #[test]
    fn app_identity_threads_through_lock_seam_without_overblocking_unlock() {
        let mut demo = DemoAuthenticator::new(false, "demo");
        // Allowed checked app passes; unchecked fails closed
        // for launch only.
        let mut c = controller_with(Some(v3_gate("allowed", "Paint")));
        assert!(matches!(
            c.family_launch_verdict(0, "Paint"),
            Some(GateVerdict::Allowed { .. })
        ));
        assert_eq!(
            c.family_launch_verdict(0, "Browser"),
            Some(GateVerdict::UnknownApp)
        );
        assert!(c.family_launch_blocked_reason(0, "Browser").is_some());
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);

        // Unlock launches no app, so an app-scoped refusal
        // does not block it; the exact launch verdict is
        // still refused for a post-unlock launcher.
        let mut c = controller_with(Some(v3_gate("app-not-allowed", "Browser")));
        assert_eq!(
            c.family_launch_verdict(0, "Browser"),
            Some(GateVerdict::AppNotAllowed)
        );
        assert_eq!(c.family_blocked_reason(0), None);
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::AcceptedDemo);

        // Corrupt-state gate and a failed gate load both fail
        // closed for unlock and launch.
        let mut c = controller_with(Some(v3_gate("corrupt-state", "Paint")));
        assert!(c
            .family_blocked_reason(0)
            .unwrap()
            .contains("could not be read"));
        assert!(matches!(
            c.submit(&mut PanicAuth, 0),
            SubmitResult::FamilyBlocked { .. }
        ));
        let mut c = controller_with(None);
        c.set_family_gate_load_error(Some("bad header".into()), 0);
        assert_eq!(
            c.family_verdict(0),
            Some(GateVerdict::Blocked(GateDecision::CorruptState))
        );
        assert_eq!(
            c.family_launch_verdict(0, "Paint"),
            Some(GateVerdict::Blocked(GateDecision::CorruptState))
        );
        assert!(matches!(
            c.submit(&mut PanicAuth, 0),
            SubmitResult::FamilyBlocked { .. }
        ));
    }
}

#[cfg(test)]
mod hostile_submit_tests {
    use super::*;

    #[test]
    fn debug_never_leaks_notification_content_or_ssid() {
        let n = LockNotification {
            id: 7,
            app: "Messages".into(),
            title: "Your code is 123456".into(),
            body: "secret-body-123456".into(),
            at_unix: 0,
            sensitive: true,
        };
        let dbg = format!("{n:?}");
        assert!(!dbg.contains("123456"), "sensitive content in Debug: {dbg}");
        let net = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("HomeNetSecret".into()),
            signal_bars: 3,
            vpn_active: false,
        };
        assert!(!format!("{net:?}").contains("HomeNetSecret"));
    }

    #[test]
    fn locked_out_and_no_user_submits_clear_entry() {
        let users = vec![UserAccount::new("a", "A", "signed in", true)];
        let mut c = LockController::new(users, CredentialKind::Pin);
        let mut reject = DemoAuthenticator::new(true, "demo");
        for i in 0..4 {
            for d in "1234".chars() {
                c.entry.push(d);
            }
            c.submit(&mut reject, 1_000 + i);
        }
        for d in "1234".chars() {
            c.entry.push(d);
        }
        assert!(matches!(
            c.submit(&mut reject, 1_004),
            SubmitResult::LockedOut { .. }
        ));
        assert_eq!(c.entry.len(), 0, "locked-out submit clears the entry");
        let mut empty = LockController::new(vec![], CredentialKind::Pin);
        for d in "1234".chars() {
            empty.entry.push(d);
        }
        assert_eq!(
            empty.submit(&mut reject, 1_000),
            SubmitResult::NoUserSelected
        );
        assert_eq!(empty.entry.len(), 0);
    }

    #[test]
    fn secure_entry_wipe_cap_and_controller_routing() {
        let mut e = SecureEntry::new();
        for c in "hunter2".chars() {
            assert!(e.push(CredentialKind::Password, c));
        }
        assert_eq!(e.char_len(), 7);
        assert!(!format!("{e:?}").contains("hunter"));
        assert!(e.backspace());
        assert!(e.spare_is_zeroed(), "backspace wipes popped bytes");
        e.clear();
        assert!(e.is_empty() && e.spare_is_zeroed());
        // PIN class + cap.
        let mut pin = SecureEntry::new();
        assert!(!pin.push(CredentialKind::Pin, 'a'));
        for _ in 0..12 {
            assert!(pin.push(CredentialKind::Pin, '1'));
        }
        assert!(!pin.push(CredentialKind::Pin, '1'), "cap enforced");

        // Controller: characters only enter the buffer when
        // secure mode is enabled; length mirror stays in sync;
        // switch/kind/submit wipe.
        struct Accept;
        impl SecureAuthenticator for Accept {
            fn verify_secure(&mut self, _ctx: &AuthContext<'_>, secret: &[u8]) -> AuthOutcome {
                assert_eq!(secret, b"hunter2");
                AuthOutcome::Accepted
            }
            fn backend_label(&self) -> &'static str {
                "test"
            }
        }
        let users = vec![
            UserAccount::new("a", "A", "", true),
            UserAccount::new("b", "B", "", false),
        ];
        let mut c = LockController::new(users, CredentialKind::Password);
        assert!(!c.secure_entry_enabled());
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        assert_eq!(c.entry.len(), 7);
        // Length-only submit refuses and wipes in secure mode.
        let mut demo = DemoAuthenticator::new(false, "demo");
        assert_eq!(c.submit(&mut demo, 0), SubmitResult::BackendUnavailable);
        assert_eq!(c.entry.len(), 0);
        for ch in "hunter2".chars() {
            c.entry_push_at(ch, 0);
        }
        assert!(c.select_user(1), "switch wipes the buffer");
        assert_eq!(c.entry.len(), 0);
        assert!(c.select_user(0));
        for ch in "hunter2".chars() {
            c.entry_push_at(ch, 0);
        }
        assert_eq!(c.submit_secure(&mut Accept, 0), SubmitResult::Accepted);
        assert_eq!(c.phase, LockPhase::UnlockedVerified);
        assert_eq!(c.entry.len(), 0);
    }

    #[test]
    fn proof5_preview_debug_redacts_and_secure_desync_fails_closed() {
        let preview = preview_notification(
            &LockNotification {
                id: 1,
                app: "Mail".into(),
                title: "code 123456".into(),
                body: "secret body".into(),
                at_unix: 0,
                sensitive: false,
            },
            NotificationPrivacy::ShowAll,
        );
        let debug = format!("{preview:?}");
        assert!(
            !debug.contains("123456") && !debug.contains("secret body"),
            "{debug}"
        );
        // Mirror says submittable, secure buffer is empty (desync):
        // the backend must never be handed an empty secret as ready.
        struct AcceptEmpty;
        impl SecureAuthenticator for AcceptEmpty {
            fn verify_secure(&mut self, _ctx: &AuthContext<'_>, secret: &[u8]) -> AuthOutcome {
                if secret.is_empty() {
                    AuthOutcome::Accepted
                } else {
                    AuthOutcome::Rejected
                }
            }
            fn backend_label(&self) -> &'static str {
                "test"
            }
        }
        let mut c = LockController::new(
            vec![UserAccount::new("roshan", "Roshan", "", true)],
            CredentialKind::Password,
        );
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            c.entry.push(ch);
        }
        assert_eq!(
            c.submit_secure(&mut AcceptEmpty, 0),
            SubmitResult::BackendUnavailable
        );
        assert_ne!(c.phase, LockPhase::UnlockedVerified);
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;

    #[test]
    fn battery_out_of_range_is_unknown_not_clamped() {
        let b = BatteryStatus::new(999, BatteryState::Discharging, Some(999_999));
        assert_eq!(b.percent, None);
        assert_eq!(b.minutes_remaining, None);
        assert_eq!(BatteryStatus::no_battery().label(), "No battery");
        let full_low = BatteryStatus::new(5, BatteryState::Full, None);
        assert_eq!(full_low.label(), "Battery 5%");
    }

    #[test]
    fn future_notification_age_is_honest() {
        assert_eq!(relative_age(2_000_000_000, 1_700_000_000), "future-dated");
        assert_eq!(relative_age(1_700_000_100, 1_700_000_000), "now");
    }

    #[test]
    fn unsanitised_policy_cannot_disable_or_instant_lock() {
        let never = AutoLockPolicy {
            idle_minutes: Some(u32::MAX),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        // Sanitised to 480 minutes: 481 idle minutes locks.
        assert!(should_lock(
            &never,
            LockTrigger::IdleTimeout,
            481 * 60,
            10_000
        ));
        let instant = AutoLockPolicy {
            idle_minutes: Some(0),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        // Sanitised to 1 minute: fresh input does not lock.
        assert!(!should_lock(&instant, LockTrigger::IdleTimeout, 0, 10_000));
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    fn user(id: &str, name: &str) -> UserAccount {
        UserAccount::new(id, name, "Signed in", true)
    }
    #[test]
    fn select_user_announcement_is_sanitised() {
        let mut c = LockController::new(
            vec![user("a", "Alice"), user("b", "Evil\u{202e}\u{1b}[31mName")],
            CredentialKind::Password,
        );
        assert!(c.select_user(1));
        assert!(!c.announcement.contains('\u{202e}'));
        assert!(!c.announcement.contains('\u{1b}'));
    }
    #[test]
    fn entry_set_kind_clears_mirror_and_secure() {
        let mut c = LockController::new(vec![user("a", "Alice")], CredentialKind::Password);
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            c.entry_push_at(ch, 0);
        }
        assert_eq!(c.entry.len(), 7);
        c.entry_set_kind(CredentialKind::Pin);
        assert_eq!(c.entry.len(), 0, "kind switch must not keep typed length");
        assert_eq!(c.secure_entry.as_ref().map(|e| e.char_len()), Some(0));
    }
    #[test]
    fn family_offset_is_clamped_to_real_timezones() {
        let mut c = LockController::new(vec![user("a", "Alice")], CredentialKind::Password);
        c.set_family_gate(None, i32::MAX);
        assert_eq!(c.family_offset_min, 14 * 60);
        c.set_family_gate_load_error(Some("x".into()), i32::MIN);
        assert_eq!(c.family_offset_min, -12 * 60);
    }
    #[test]
    fn initials_skip_format_and_combining_leaders() {
        assert_eq!(user("alice", "\u{202e}Alice Smith").initials(), "AS");
        assert_eq!(user("bob", "\u{301}Bob Jones").initials(), "BJ");
    }
}

#[cfg(test)]
mod proof3_notification_tests {
    use super::*;
    #[test]
    fn padded_fields_cannot_hide_a_code() {
        let pad = "a".repeat(5000);
        assert!(notification_is_sensitive("Chat", "Hi", "123456", &pad));
        assert!(notification_is_sensitive(
            &pad,
            "Hi",
            "your code is 123456",
            ""
        ));
        assert!(notification_is_sensitive(
            "Chat",
            "Hi",
            &format!("{pad} 123456"),
            ""
        ));
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn reconcile_users_never_transfers_secret_or_unlock() {
        let alice = UserAccount::new("alice", "Alice", "Signed in", true);
        let bob = UserAccount::new("bob", "Bob", "Signed in", true);
        let mut c = LockController::new(vec![alice, bob.clone()], CredentialKind::Password);
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            c.entry_push_at(ch, 0);
        }
        c.phase = LockPhase::UnlockedVerified;
        // Alice disappears from passwd; Bob must not inherit
        // her typed secret or verified phase.
        assert!(c.reconcile_users(vec![bob]));
        assert_eq!(c.current_user().map(|u| u.id.as_str()), Some("bob"));
        assert_eq!(c.phase, LockPhase::Locked);
        assert_eq!(c.entry.len(), 0);
        assert_eq!(c.secure_entry.as_ref().map(|e| e.char_len()), Some(0));
        // Same identity, refreshed row data: no reset, but
        // the row itself is updated (signed_in/display).
        let mut c2 = LockController::new(
            vec![UserAccount::new("alice", "Alice", "Signed in", true)],
            CredentialKind::Password,
        );
        for ch in "hunter2".chars() {
            c2.entry_push(ch);
        }
        let refreshed = UserAccount::new("alice", "Alice A.", "Not signed in", false);
        // Lock6: signed_in flip is an identity change even
        // while locked; typed entry does not carry over.
        assert!(c2.reconcile_users(vec![refreshed]));
        assert_eq!(c2.current_user().unwrap().display_name, "Alice A.");
        assert!(!c2.current_user().unwrap().signed_in);
        assert_eq!(c2.entry.len(), 0);
    }

    #[test]
    fn two_sided_padding_cannot_hide_a_code_from_preview() {
        let pad = " ".repeat(5000);
        let n = LockNotification {
            id: 1,
            app: "Chat".into(),
            title: format!("{pad}123456{pad}"),
            body: format!("{pad}123456{pad}"),
            at_unix: 10,
            sensitive: false,
        };
        let show = preview_notification(&n, NotificationPrivacy::ShowAll);
        assert_eq!(show.body, None, "sanitised body would reveal the code");
        let hide = preview_notification(&n, NotificationPrivacy::HideBody);
        assert_eq!(hide.title, None, "sanitised title would reveal the code");
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_digit_code_separator_length_and_unicode_forms() {
        for body in [
            "1.2.3.4.5.6",
            "123456789",
            "\u{661}\u{662}\u{663}\u{664}\u{665}\u{666}",
            "12/34/56",
        ] {
            assert!(
                notification_is_sensitive("Chat", "Hi", body, ""),
                "code form {body:?} must be sensitive"
            );
        }
        // Ordinary numbers stay visible.
        assert!(!notification_is_sensitive(
            "Chat",
            "Hi",
            "meet at 12345",
            ""
        ));
        assert!(!notification_is_sensitive(
            "Chat",
            "Hi",
            "version 1.2.3",
            ""
        ));
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    #[test]
    fn proof29_sensitivity_not_padded_or_phrased_past() {
        // Title padding must not push the code body out of the scan.
        let padded = "a".repeat(4096);
        assert!(notification_is_sensitive("Mail", &padded, "123456", ""));
        assert!(notification_is_sensitive(
            "Mail",
            "Hello",
            "Log in: 1234",
            ""
        ));
        assert!(notification_is_sensitive(
            "Mail",
            "Hello",
            "Authentication: 1234",
            ""
        ));
        // Arabic-Indic digits are a digit code too.
        assert!(notification_is_sensitive("Mail", "Hello", "١٢٣٤٥٦", ""));
        // Ordinary content stays non-sensitive.
        assert!(!notification_is_sensitive(
            "Mail",
            "Lunch?",
            "See you at 1230 by the door",
            ""
        ));
    }
    #[test]
    fn proof93_secure_entry_and_sensitivity_parity() {
        // Lock SecureEntry must reject exactly what login/auth reject.
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{17b4}',
            '\u{180b}',
            '\u{2028}',
            '\u{206a}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e0100}',
            '\u{00a0}',
        ] {
            let mut e = SecureEntry::new();
            assert!(!e.push(CredentialKind::Password, c), "{c:?} accepted");
        }
        // Extended format chars must not split a code / short term
        // past the sensitivity classifier.
        assert!(notification_is_sensitive(
            "Chat",
            "Hi",
            "123\u{206a}456",
            ""
        ));
        assert!(notification_is_sensitive(
            "Chat",
            "Hi",
            "o\u{180b}tp inside",
            ""
        ));
        assert!(notification_is_sensitive(
            "Chat",
            "Hi",
            "12\u{e0041}3456",
            ""
        ));
    }
}

#[cfg(test)]
mod proof154_tests {
    use super::*;

    #[test]
    fn proof154_digit_codes_long_and_separated() {
        // A run longer than 8 digits still contains a code;
        // it must not read as clean just for being long.
        for body in [
            "Your number is 123456789",
            "1234567890",
            "code 123\u{a0}456",
            "code 123.456",
            "code 123/456",
            "code 123_456",
            "code 12:34:56",
            "code 123\u{2009}456",
        ] {
            assert!(notification_is_sensitive("app", "", body, ""), "{body:?}");
        }
        // Ordinary short numbers stay clean.
        for body in ["Meeting in 2026", "Price 12.99 today", "Room 404"] {
            assert!(!notification_is_sensitive("app", "", body, ""), "{body:?}");
        }
    }

    #[test]
    fn proof154_leet_and_unicode_homoglyph_keywords() {
        for body in [
            "your p@ssword expires",
            "pa$$word reset",
            "p@55w0rd",
            "\u{1d429}\u{1d41a}\u{1d42c}\u{1d42c}\u{1d430}\u{1d428}\u{1d42b}\u{1d41d} expires",
            "\u{24df}\u{24d0}\u{24e2}\u{24e2}\u{24e6}\u{24de}\u{24e1}\u{24d3} expires",
        ] {
            assert!(notification_is_sensitive("app", "", body, ""), "{body:?}");
        }
        for body in ["the author spoke", "codec updated", "shipping today"] {
            assert!(!notification_is_sensitive("app", "", body, ""), "{body:?}");
        }
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::*;
    #[test]
    fn proof6_unicode_digit_forms_are_sensitive() {
        for body in [
            "\u{1d7cf}\u{1d7d0}\u{1d7d1}\u{1d7d2}\u{1d7d3}\u{1d7d4}", // mathematical bold
            "\u{2460}\u{2461}\u{2462}\u{2463}\u{2464}\u{2465}",       // circled
            "\u{b9}\u{b2}\u{b3}\u{2074}\u{2075}\u{2076}",             // superscript
            "\u{2081}\u{2082}\u{2083}\u{2084}\u{2085}\u{2086}",       // subscript
            "\u{104a1}\u{104a2}\u{104a3}\u{104a4}\u{104a5}\u{104a6}", // Osmanya Nd
        ] {
            assert!(
                notification_is_sensitive("Chat", "Hi", body, ""),
                "code form {body:?} must be sensitive"
            );
        }
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    #[test]
    fn proof7_sensitivity_folds_math_and_circled_letters() {
        // Mathematical bold "password", circled "password".
        assert!(notification_is_sensitive(
            "Chat",
            "𝐩𝐚𝐬𝐬𝐰𝐨𝐫𝐝: hunter2",
            "",
            ""
        ));
        assert!(notification_is_sensitive(
            "Chat",
            "ⓟⓐⓢⓢⓦⓞⓡⓓ hunter2",
            "",
            ""
        ));
        assert!(notification_is_sensitive(
            "Chat",
            "Hi",
            "Your code is (123) 456",
            ""
        ));
        assert!(notification_is_sensitive("Chat", "Hi", "(123) 456", ""));
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_sensitive_plural_keyword_forms() {
        assert!(notification_is_sensitive("Chat", "Your codes", "1234", ""));
        assert!(notification_is_sensitive("Chat", "PINs: 1234", "", ""));
        assert!(notification_is_sensitive("Chat", "secrets", "hunter2", ""));
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_sensitivity_smallcaps_key_material_and_split_codes() {
        let cases = [
            // Small-capital letters spell PASSWORD visually.
            "Your \u{1d18}\u{1d00}\u{a731}\u{a731}\u{1d21}\u{1d0f}\u{1d1a}\u{1d05}",
            // Key material with no already-covered keyword.
            "Your private key",
            "Seed phrase backup",
            // Bare code split by a middle-dot separator.
            "123\u{b7}456",
        ];
        let missed: Vec<&str> = cases
            .into_iter()
            .filter(|t| !notification_is_sensitive("Chat", t, "hunter2", ""))
            .collect();
        assert!(missed.is_empty(), "not sensitive: {missed:?}");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_sensitivity_separator_padding_keycap_accent_modifier() {
        let cases = [
            "123     456",
            "123|456",
            "123\u{a0}456",
            "1\u{20e3}2\u{20e3}3\u{20e3}4\u{20e3}5\u{20e3}6\u{20e3}",
            "p\u{e0}ssword: hunter2",
            "\u{1d56}\u{1d43}\u{2e2}\u{2e2}\u{2b7}\u{1d52}\u{1d3f}\u{1d30}",
        ];
        let missed: Vec<&str> = cases
            .into_iter()
            .filter(|t| !notification_is_sensitive("Chat", t, "hunter2", ""))
            .collect();
        assert!(missed.is_empty(), "not sensitive: {missed:?}");
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_sensitivity_uppercase_accent_combining_and_digit_separators() {
        let cases = [
            // Uppercase accented letters spell the keyword
            // visually (proof14 covered lowercase à only).
            "P\u{c0}SSWORD: hunter2",
            "S\u{c9}CRET: hunter2",
            // Combining acute accent inside the keyword.
            "pa\u{301}ssword: hunter2",
            // Digit groups: wider padding than proof14, a
            // thin space, and a semicolon separator.
            "123          456",
            "123\u{2009}456",
            "123;456",
        ];
        let missed: Vec<&str> = cases
            .into_iter()
            .filter(|t| !notification_is_sensitive("Chat", t, "hunter2", ""))
            .collect();
        assert!(missed.is_empty(), "not sensitive: {missed:?}");
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_forged_offline_status_never_claims_vpn() {
        for kind in [NetworkKind::Offline, NetworkKind::AirplaneMode] {
            let s = NetworkStatus {
                kind,
                ssid: None,
                signal_bars: 0,
                vpn_active: true,
            };
            assert!(
                !s.label().contains("VPN"),
                "forged {kind:?} status claimed VPN: {}",
                s.label()
            );
        }
        let wifi = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("Home".into()),
            signal_bars: 3,
            vpn_active: true,
        };
        assert!(wifi.label().contains("VPN on"), "real wifi VPN claim lost");
    }

    #[test]
    fn proof16_sensitivity_macron_long_s_and_digit_separators() {
        for title in [
            "p\u{101}ssword: shown",
            "s\u{113}cret note",
            "pa\u{17f}\u{17f}word",
        ] {
            assert!(
                notification_is_sensitive("Chat", title, "hello", ""),
                "accented keyword spelling not sensitive: {title:?}"
            );
        }
        for body in ["123'456", "123+456", "123=456", "123*456", "123#456"] {
            assert!(
                notification_is_sensitive("Chat", "hi", body, ""),
                "separated digit code not sensitive: {body:?}"
            );
        }
    }

    #[test]
    fn proof16_secure_entry_refuses_invisible_format_chars() {
        for c in [
            '\u{ad}',
            '\u{61c}',
            '\u{180e}',
            '\u{fe0f}',
            '\u{34f}',
            '\u{17b4}',
            '\u{e0061}',
        ] {
            let mut e = SecureEntry::new();
            assert!(
                !e.push(CredentialKind::Password, c) && e.char_len() == 0,
                "invisible U+{:04X} accepted into secure entry",
                c as u32
            );
        }
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_secure_entry_refuses_extra_invisible_chars() {
        // The display sanitiser strips these invisible /
        // filler characters; a masked credential must not
        // accept what the screen cannot show either.
        let mut accepted = Vec::new();
        for cp in [
            0x180b, 0x180c, 0x180d, 0xfff9, 0xfffa, 0xfffb, 0x1bca0, 0x1d173, 0x13430, 0xfffc,
            0x115f, 0x1160, 0x3164, 0xffa0, 0x2800,
        ] {
            let c = char::from_u32(cp).unwrap();
            let mut e = SecureEntry::new();
            if e.push(CredentialKind::Password, c) || e.char_len() != 0 {
                accepted.push(cp);
            }
        }
        assert!(
            accepted.is_empty(),
            "invisible chars accepted into secure entry: {accepted:04x?}"
        );
    }

    #[test]
    fn proof17_idle_label_matches_sanitized_policy() {
        // 481 minutes is outside the sanitised 1..=480 range;
        // the label must describe the policy that will
        // actually be enforced (480 = 8 hours), not the
        // forged raw value.
        let policy = AutoLockPolicy {
            idle_minutes: Some(481),
            ..AutoLockPolicy::default()
        };
        assert_eq!(policy.idle_label(), policy.sanitized().idle_label());
        assert_eq!(policy.idle_label(), "8 hours");
    }

    #[test]
    fn proof17_sensitivity_unicode_minus_and_ligature() {
        // A digit code grouped by U+2212 MINUS SIGN reads
        // exactly like a hyphen-grouped code on screen.
        let left: String = ['4', '8', '2'].into_iter().collect();
        let right: String = ['9', '1', '7'].into_iter().collect();
        let body = format!("{left}{}{right}", char::from_u32(0x2212).unwrap());
        assert!(
            notification_is_sensitive("Chat", "hi", &body, ""),
            "unicode-minus digit code not sensitive: {body:?}"
        );
        // The fi ligature spells the keyword visually.
        let title = format!("veri{}cation", char::from_u32(0xfb01).unwrap());
        assert!(
            notification_is_sensitive("Chat", &title, "hello", ""),
            "ligature keyword spelling not sensitive: {title:?}"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_oversized_notification_middle_keyword_is_sensitive() {
        // Head+tail fold windows (4096 each) leave the middle
        // of an oversized field unscanned: a keyword parked
        // there must not classify as safe to show.
        let pad = "a".repeat(5000);
        let body = format!("{pad} password {pad}");
        assert!(notification_is_sensitive("Mail", "hello", &body, ""));
    }

    #[test]
    fn proof19_should_lock_negative_since_wake_is_not_grace() {
        // A wake timestamp in the future (clock stepped back)
        // makes since_wake negative; that is unknown elapsed
        // time, not a grace window that never ends.
        let policy = AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 30,
            ..AutoLockPolicy::default()
        };
        assert!(should_lock(
            &policy,
            LockTrigger::IdleTimeout,
            3600,
            -100_000
        ));
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_dingbat_digit_code_is_sensitive() {
        assert!(notification_is_sensitive("Mail", "➊➋➌➍➎➏", "", ""));
        assert!(notification_is_sensitive("Mail", "⓵⓶⓷⓸⓹⓺", "", ""));
        assert!(notification_is_sensitive("Mail", "➀➁➂➃➄➅", "", ""));
    }
    #[test]
    fn proof20_battery_zero_minutes_is_unknown() {
        assert_eq!(
            BatteryStatus::new(50, BatteryState::Charging, Some(0)).label(),
            "Battery 50% · charging"
        );
        let forged = BatteryStatus {
            percent: Some(50),
            state: BatteryState::Discharging,
            minutes_remaining: Some(0),
        };
        assert_eq!(forged.label(), "Battery 50%");
    }
    #[test]
    fn proof20_paused_empty_media_does_not_play() {
        let mut m = MediaSession {
            title: "t".into(),
            artist: String::new(),
            album: String::new(),
            state: PlaybackState::Paused,
            position_secs: 0,
            duration_secs: 0,
            volume: None,
            can_next: false,
            can_previous: false,
            can_play_pause: true,
            can_control: true,
        };
        m.toggle();
        assert_eq!(m.state, PlaybackState::Paused);
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_precomposed_consonant_diacritic_keyword_sensitive() {
        assert!(notification_is_sensitive(
            "",
            "\u{1e57}a\u{1e61}\u{1e61}word is x",
            "",
            ""
        ));
        assert!(notification_is_sensitive("", "\u{1e61}ecret", "", ""));
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_spoof_ranges_refused_in_entry_and_folded_in_sensitivity() {
        for c in ['\u{fff0}', '\u{e0000}', '\u{e0080}'] {
            let mut e = SecureEntry::new();
            assert!(
                !e.push(CredentialKind::Password, c),
                "invisible {c:?} accepted into masked entry"
            );
        }
        assert!(
            notification_is_sensitive("", "p\u{fff0}in", "", ""),
            "spoof-split keyword not sensitive"
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_sensitivity_login_and_payment_forms() {
        for (app, title, body) in [
            ("Mail", "Log-in link", "Tap to continue"),
            ("Mail", "Log in", "Tap to continue"),
            ("Banking", "Payments due", "Open the app"),
            ("Mail", "Approvals waiting", "Open the app"),
            ("Mail", "Password resets", "Open the app"),
        ] {
            assert!(
                notification_is_sensitive(app, title, body, ""),
                "{app}/{title} not sensitive"
            );
        }
    }
    #[test]
    fn proof24_entry_push_refused_when_unlocked_or_no_user() {
        let mut c = LockController::new(
            vec![UserAccount::new("alice", "Alice", "Signed in", true)],
            CredentialKind::Password,
        );
        c.enable_secure_entry();
        c.phase = LockPhase::UnlockedVerified;
        assert!(!c.entry_push('x'), "secret accepted after unlock");
        assert_eq!(c.entry.len(), 0);
        let mut empty = LockController::new(Vec::new(), CredentialKind::Password);
        empty.enable_secure_entry();
        assert!(!empty.entry_push('x'), "secret accepted with no user");
        assert_eq!(empty.entry.len(), 0);
    }
    #[test]
    fn proof24_cycle_idle_backward_never_wraps_to_never() {
        let mut p = AutoLockPolicy {
            idle_minutes: Some(1),
            ..AutoLockPolicy::default()
        };
        p.cycle_idle(false);
        assert_eq!(
            p.idle_minutes,
            Some(1),
            "minus-step at minimum disabled auto-lock"
        );
        let mut p = AutoLockPolicy {
            idle_minutes: None,
            ..AutoLockPolicy::default()
        };
        p.cycle_idle(true);
        assert_eq!(p.idle_minutes, None, "plus-step wrapped Never to a timeout");
    }
}

#[cfg(test)]
mod resume1_tests {
    use super::*;

    #[test]
    fn secure_entry_preallocated_no_realloc_residue() {
        let e = SecureEntry::new();
        assert!(e.bytes.capacity() >= 512, "max-size preallocation");
    }

    #[test]
    fn family_gate_none_does_not_clear_load_error() {
        let mut c = LockController::new(
            vec![UserAccount::new("roshan", "Roshan", "", true)],
            CredentialKind::Pin,
        );
        c.set_family_gate_load_error(Some("corrupt".into()), 0);
        c.set_family_gate(None, 0);
        assert_eq!(c.family_gate_error(), Some("corrupt"));
        c.set_family_gate_load_error(None, 0);
        assert_eq!(c.family_gate_error(), Some("corrupt"));
    }

    #[test]
    fn secure_too_short_is_not_backend_failure_and_keeps_entry() {
        struct Never;
        impl SecureAuthenticator for Never {
            fn verify_secure(&mut self, _ctx: &AuthContext<'_>, _s: &[u8]) -> AuthOutcome {
                panic!("must not be consulted for a too-short entry")
            }
            fn backend_label(&self) -> &'static str {
                "never"
            }
        }
        // Password kind: a secure PIN is refused outright
        // (real backend verifies passwords only), so the
        // too-short path is an empty password entry.
        let mut c = LockController::new(
            vec![UserAccount::new("roshan", "Roshan", "", true)],
            CredentialKind::Password,
        );
        c.enable_secure_entry();
        assert_eq!(c.submit_secure(&mut Never, 0), SubmitResult::EntryTooShort);
        assert_eq!(c.entry.len(), 0, "nothing typed, nothing cleared");
    }

    #[test]
    fn panicking_backend_clears_entry_and_counts_failure() {
        struct Boom;
        impl Authenticator for Boom {
            fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
                panic!("backend exploded")
            }
            fn backend_label(&self) -> &'static str {
                "boom"
            }
        }
        let mut c = LockController::new(
            vec![UserAccount::new("roshan", "Roshan", "", true)],
            CredentialKind::Pin,
        );
        for d in "1234".chars() {
            assert!(c.entry_push(d));
        }
        let result = c.submit(&mut Boom, 0);
        assert!(matches!(result, SubmitResult::Rejected { failures: 1, .. }));
        assert_eq!(c.entry.len(), 0);
        assert_eq!(c.phase, LockPhase::Locked);
    }

    #[test]
    fn cycle_idle_never_steps_finite_into_never() {
        let mut p = AutoLockPolicy {
            idle_minutes: Some(120),
            ..AutoLockPolicy::default()
        };
        p.cycle_idle(true);
        assert_eq!(p.idle_minutes, Some(120));
    }

    #[test]
    fn configured_methods_refuse_unconfigured_kind_everywhere() {
        struct Never;
        impl Authenticator for Never {
            fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
                panic!("unconfigured method must not reach a backend")
            }
            fn backend_label(&self) -> &'static str {
                "never"
            }
        }
        // Password-only policy on a PIN-first controller:
        // installing methods switches the field, wipes any
        // entry, and refuses switching back.
        let mut c = LockController::new(
            vec![UserAccount::new("roshan", "Roshan", "", true)],
            CredentialKind::Pin,
        );
        for d in "1234".chars() {
            assert!(c.entry_push(d));
        }
        c.set_configured_methods(ConfiguredMethods::from_tokens(["password"]));
        assert_eq!(c.entry.kind(), CredentialKind::Password);
        assert_eq!(c.entry.len(), 0, "entry typed under old methods wiped");
        assert_eq!(c.announcement, "Locked. Enter your password.");
        c.entry_set_kind(CredentialKind::Pin);
        assert_eq!(c.entry.kind(), CredentialKind::Password, "switch refused");
        assert!(c.announcement.contains("PIN entry is not configured"));
        // Password entry still works and submits.
        assert!(c.entry_push('x'));
        assert_eq!(
            c.submit(&mut DemoAuthenticator::new(false, "demo"), 0),
            SubmitResult::AcceptedDemo
        );
        c.relock();
        assert_eq!(c.announcement, "Locked. Enter your password.");

        // PIN-only: password switch refused, PIN submits.
        let mut c = LockController::new(
            vec![UserAccount::new("roshan", "Roshan", "", true)],
            CredentialKind::Password,
        );
        c.set_configured_methods(ConfiguredMethods::from_tokens(["pin"]));
        assert_eq!(c.entry.kind(), CredentialKind::Pin);
        c.entry_set_kind(CredentialKind::Password);
        assert_eq!(c.entry.kind(), CredentialKind::Pin);
        for d in "1234".chars() {
            assert!(c.entry_push(d));
        }

        // Empty set and biometric-only: nothing collectable,
        // entry collects nothing, submit refuses by name
        // without consulting the backend or counting a
        // failure. Unknown tokens never invent a method.
        for tokens in [vec![], vec!["biometric"], vec!["security-key", "bogus"]] {
            let mut c = LockController::new(
                vec![UserAccount::new("roshan", "Roshan", "", true)],
                CredentialKind::Password,
            );
            c.set_configured_methods(ConfiguredMethods::from_tokens(tokens));
            assert!(c.method_refusal().is_some());
            assert!(!c.entry_push('x'), "unconfigured kind collects nothing");
            assert_eq!(c.entry.len(), 0);
            assert_eq!(c.submit(&mut Never, 0), SubmitResult::MethodNotConfigured);
            assert_eq!(c.current_lockout().consecutive_failures(), 0);
            assert_eq!(c.phase, LockPhase::Locked);
        }

        // Secure path: chkpwd-style password entry when
        // password is not configured refuses as
        // MethodNotConfigured, not EntryTooShort, and never
        // consults the backend.
        struct NeverSecure;
        impl SecureAuthenticator for NeverSecure {
            fn verify_secure(&mut self, _ctx: &AuthContext<'_>, _s: &[u8]) -> AuthOutcome {
                panic!("unconfigured method must not reach a backend")
            }
            fn backend_label(&self) -> &'static str {
                "never"
            }
        }
        let mut c = LockController::new(
            vec![UserAccount::new("roshan", "Roshan", "", true)],
            CredentialKind::Password,
        );
        c.set_configured_methods(ConfiguredMethods::from_tokens(["biometric"]));
        c.enable_secure_entry();
        assert!(!c.entry_push('x'));
        assert_eq!(
            c.submit_secure(&mut NeverSecure, 0),
            SubmitResult::MethodNotConfigured
        );
    }
}

#[cfg(test)]
mod audit_lock3_tests {
    use super::*;

    struct NeverSecure;
    impl SecureAuthenticator for NeverSecure {
        fn verify_secure(&mut self, _ctx: &AuthContext<'_>, _s: &[u8]) -> AuthOutcome {
            panic!("refused secure submit must not reach the backend")
        }
        fn backend_label(&self) -> &'static str {
            "never"
        }
    }

    fn real(id: &str, name: &str) -> UserAccount {
        UserAccount::new(id, name, "Signed in", true)
    }

    #[test]
    fn squashed_code_compounds_and_emoji_grouped_digits_are_sensitive() {
        for title in [
            "pincode",
            "otpcode",
            "2facode",
            "mfacode",
            "totpcode",
            "secretcode",
            "resetcode",
            "recoverycode",
            "accesscode",
            "unlockcode",
            "Your PINCode expires",
        ] {
            assert!(
                notification_is_sensitive("Chat", title, "hunter2", ""),
                "{title:?} not sensitive"
            );
        }
        // Any non-alphanumeric separates digit groups, emoji
        // included; a letter ends the run instead.
        assert!(notification_is_sensitive(
            "Chat",
            "Hi",
            "123\u{1f511}456",
            ""
        ));
        assert!(notification_is_sensitive(
            "Chat",
            "Hi",
            "123 \u{1f511} 456",
            ""
        ));
        assert!(!notification_is_sensitive("Chat", "Hi", "123a456", ""));
        // Ordinary short numbers stay clean.
        for body in ["Meeting in 2026", "Price 12.99 today", "Room 404"] {
            assert!(!notification_is_sensitive("app", "", body, ""), "{body:?}");
        }
    }

    #[test]
    fn reconcile_duplicate_or_moved_identity_clears_and_relocks() {
        // Same index still holding the same id: preserved.
        let mut c = LockController::new(
            vec![real("alice", "Alice"), real("bob", "Bob")],
            CredentialKind::Password,
        );
        assert!(c.select_user(1));
        for ch in "hunter2".chars() {
            assert!(c.entry_push(ch));
        }
        // Rename-only refresh is an identity change
        // (lock7): entry typed for "Bob" must not submit
        // under "Bob B.".
        assert!(c.reconcile_users(vec![real("alice", "Alice A."), real("bob", "Bob B.")]));
        assert_eq!(c.selected, 1);
        assert_eq!(c.current_user().unwrap().display_name, "Bob B.");
        assert_eq!(c.entry.len(), 0, "rename clears entry");

        // Identity moved to a different index: changed.
        c.phase = LockPhase::UnlockedVerified;
        assert!(c.reconcile_users(vec![real("bob", "Bob"), real("alice", "Alice")]));
        assert_eq!(c.current_user().map(|u| u.id.as_str()), Some("bob"));
        assert_eq!(c.entry.len(), 0);
        assert_eq!(c.phase, LockPhase::Locked);

        // Duplicate ids, even with the selected row first:
        // identity is ambiguous, so clear and relock.
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        c.phase = LockPhase::UnlockedVerified;
        assert!(c.reconcile_users(vec![real("alice", "Alice"), real("alice", "Alice Two")]));
        assert_eq!(c.entry.len(), 0);
        assert_eq!(c.secure_entry.as_ref().map(|e| e.char_len()), Some(0));
        assert_eq!(c.phase, LockPhase::Locked);

        // Duplicates elsewhere in the list are ambiguous too.
        let mut c = LockController::new(
            vec![real("alice", "Alice"), real("bob", "Bob")],
            CredentialKind::Password,
        );
        for ch in "hunter2".chars() {
            assert!(c.entry_push(ch));
        }
        assert!(c.reconcile_users(vec![
            real("alice", "Alice"),
            real("bob", "Bob"),
            real("bob", "Bob Two"),
        ]));
        assert_eq!(c.entry.len(), 0);
        assert_eq!(c.phase, LockPhase::Locked);
    }

    #[test]
    fn submit_secure_refuses_sample_user_and_pin_kind() {
        // Sample user, full-length password: no backend call.
        let mut sample = real("roshan", "Roshan (sample)");
        sample.sample = true;
        let mut c = LockController::new(vec![sample], CredentialKind::Password);
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            assert!(!c.entry_push(ch), "lock5: refused at collection");
        }
        assert_eq!(
            c.submit_secure(&mut NeverSecure, 0),
            SubmitResult::BackendUnavailable
        );
        assert_eq!(c.entry.len(), 0, "secret cleared on refusal");
        assert_eq!(c.phase, LockPhase::Locked);
        assert!(c.announcement.contains("sample user"), "{}", c.announcement);
        assert!(
            c.announcement.contains("real user only"),
            "{}",
            c.announcement
        );

        // Real user, PIN kind: the real backend verifies a
        // password only, so the PIN never reaches it.
        let mut c = LockController::new(vec![real("roshan", "Roshan")], CredentialKind::Pin);
        c.set_configured_methods(ConfiguredMethods::from_tokens(["pin"]));
        c.enable_secure_entry();
        for ch in "1234".chars() {
            assert!(!c.entry_push(ch), "lock5: refused at collection");
        }
        assert_eq!(
            c.submit_secure(&mut NeverSecure, 0),
            SubmitResult::MethodNotConfigured
        );
        assert_eq!(c.entry.len(), 0, "PIN cleared on refusal");
        assert_eq!(c.phase, LockPhase::Locked);
        assert!(
            c.announcement.contains("password for a real user only"),
            "{}",
            c.announcement
        );
        assert_eq!(c.current_lockout().consecutive_failures(), 0, "no penalty");
    }

    #[test]
    fn submit_secure_too_short_does_not_mask_clearing_refusals() {
        // No user: not EntryTooShort.
        let mut empty = LockController::new(Vec::new(), CredentialKind::Password);
        empty.enable_secure_entry();
        assert_eq!(
            empty.submit_secure(&mut NeverSecure, 0),
            SubmitResult::NoUserSelected
        );

        // Already unlocked: not EntryTooShort.
        let mut c = LockController::new(vec![real("roshan", "Roshan")], CredentialKind::Password);
        c.enable_secure_entry();
        c.phase = LockPhase::UnlockedVerified;
        assert_eq!(
            c.submit_secure(&mut NeverSecure, 0),
            SubmitResult::AlreadyUnlockedDemo
        );

        // Family-blocked (now = 0 is 1970-01-01 hour 0 UTC).
        let gate = parse_family_gate(
            "crabby-family-gate 1\nchild\troshan\ndate\t1970-01-01\nhour\t0\n\
             decision\tbedtime\nremaining-mins\tnone\ncategory\tnone\n",
        )
        .unwrap();
        let mut c = LockController::new(vec![real("roshan", "Roshan")], CredentialKind::Password);
        c.set_family_gate(Some(gate), 0);
        c.enable_secure_entry();
        assert!(matches!(
            c.submit_secure(&mut NeverSecure, 0),
            SubmitResult::FamilyBlocked { .. }
        ));

        // Locked out: not EntryTooShort.
        let mut c = LockController::new(vec![real("roshan", "Roshan")], CredentialKind::Password);
        c.enable_secure_entry();
        let state = c.lockout_mut("roshan");
        *state = LockoutState::restored(4, Some(100), 0);
        assert_eq!(
            c.submit_secure(&mut NeverSecure, 0),
            SubmitResult::LockedOut {
                remaining_secs: 100
            }
        );

        // Ordinary too-short still reports as such.
        let mut c = LockController::new(vec![real("roshan", "Roshan")], CredentialKind::Password);
        c.enable_secure_entry();
        assert_eq!(
            c.submit_secure(&mut NeverSecure, 0),
            SubmitResult::EntryTooShort
        );
    }

    #[test]
    fn policy_or_mode_change_relocks_an_unlocked_controller() {
        // Demo unlock, then a policy change.
        let mut c = LockController::new(vec![real("roshan", "Roshan")], CredentialKind::Pin);
        for ch in "1234".chars() {
            assert!(c.entry_push(ch));
        }
        assert_eq!(
            c.submit(&mut DemoAuthenticator::new(false, "demo"), 0),
            SubmitResult::AcceptedDemo
        );
        c.set_configured_methods(ConfiguredMethods::from_tokens(["password"]));
        assert_eq!(c.phase, LockPhase::Locked);
        assert_eq!(c.announcement, "Locked. Enter your password.");

        // Verified unlock, then re-enabling secure entry.
        struct Accept;
        impl SecureAuthenticator for Accept {
            fn verify_secure(&mut self, _ctx: &AuthContext<'_>, _s: &[u8]) -> AuthOutcome {
                AuthOutcome::Accepted
            }
            fn backend_label(&self) -> &'static str {
                "accept"
            }
        }
        let mut c = LockController::new(vec![real("roshan", "Roshan")], CredentialKind::Password);
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        assert_eq!(c.submit_secure(&mut Accept, 0), SubmitResult::Accepted);
        assert_eq!(c.phase, LockPhase::UnlockedVerified);
        c.enable_secure_entry();
        assert_eq!(c.phase, LockPhase::Locked);
        assert_eq!(c.entry.len(), 0);

        // Demo unlock, then enabling secure entry.
        let mut c = LockController::new(vec![real("roshan", "Roshan")], CredentialKind::Pin);
        for ch in "1234".chars() {
            assert!(c.entry_push(ch));
        }
        assert_eq!(
            c.submit(&mut DemoAuthenticator::new(false, "demo"), 0),
            SubmitResult::AcceptedDemo
        );
        c.enable_secure_entry();
        assert_eq!(c.phase, LockPhase::Locked);
        assert!(c.announcement.starts_with("Locked."), "{}", c.announcement);
    }

    #[test]
    fn selection_announcement_honest_when_nothing_collectable() {
        let mut c = LockController::new(
            vec![real("alice", "Alice"), real("bob", "Bob")],
            CredentialKind::Password,
        );
        c.set_configured_methods(ConfiguredMethods::from_tokens(["biometric"]));
        assert!(c.select_user(1));
        assert!(
            c.announcement.contains("not available on this surface"),
            "{}",
            c.announcement
        );
        assert!(!c.announcement.contains("Signing in"), "{}", c.announcement);
        // Reconcile identity change says the same.
        assert!(c.reconcile_users(vec![real("alice", "Alice")]));
        assert!(
            c.announcement.contains("not available on this surface"),
            "{}",
            c.announcement
        );
        // With a collectable method, signing-in text stands.
        let mut c = LockController::new(
            vec![real("alice", "Alice"), real("bob", "Bob")],
            CredentialKind::Password,
        );
        c.set_configured_methods(ConfiguredMethods::from_tokens(["password"]));
        assert!(c.select_user(1));
        assert_eq!(c.announcement, "Locked. Signing in as Bob.");
    }

    #[test]
    fn bounded_initials_tokens_and_lockout_cap() {
        // Initials read only a bounded prefix.
        let huge = format!("{} Bob", "A".repeat(10_000));
        assert_eq!(real("alice", &huge).initials(), "A");
        assert_eq!(real("alice", "Alice Smith").initials(), "AS");

        // Token consumption is capped and stops early.
        // Byte-bounded, not token-count bounded (lock7):
        // junk padding cannot hide a real method.
        let capped = ConfiguredMethods::from_tokens((0..200).map(|_| "pin").chain(["password"]));
        assert!(capped.pin && capped.password);
        let all = ConfiguredMethods::from_tokens(
            ["pin", "password", "biometric"]
                .into_iter()
                .chain(std::iter::repeat_with(|| panic!("must stop early"))),
        );
        assert!(all.pin && all.password && all.other);

        // Lockout cap evicts idle entries; entries within
        // the free allowance also evict (lock5) so cycled
        // one-failure identities cannot deny newcomers.
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        for i in 0..130 {
            c.lockout_mut(&format!("user{i}"));
        }
        assert!(c.lockouts.len() <= 128, "idle entries evicted at cap");
        for (_, state) in c.lockouts.iter_mut() {
            *state = LockoutState::restored(1, None, 0);
        }
        let before = c.lockouts.len();
        *c.lockout_mut("newcomer") = LockoutState::restored(1, None, 0);
        // Lock6: failure-bearing entries never evict (the
        // free allowance must not be renewable by cycling
        // identities); the newcomer is tracked past the cap
        // here, and submit's hard cap fails closed instead.
        assert_eq!(c.lockouts.len(), before + 1);
        assert_eq!(c.lockout_state("newcomer").consecutive_failures(), 1);
    }
}

#[cfg(test)]
mod lock4_tests {
    use super::*;

    struct NeverSecure;
    impl SecureAuthenticator for NeverSecure {
        fn verify_secure(&mut self, _ctx: &AuthContext<'_>, _s: &[u8]) -> AuthOutcome {
            panic!("refused submit must not reach backend")
        }
        fn backend_label(&self) -> &'static str {
            "never"
        }
    }
    fn real(id: &str, name: &str) -> UserAccount {
        UserAccount::new(id, name, "Signed in", true)
    }

    #[test]
    fn classifier_glued_codes_i18n_homoglyphs() {
        for title in [
            "PIN1234",
            "code1234",
            "otp12345",
            "1234pin",
            "token1234",
            "Authorization: Bearer hunter2",
            "securityalert: hunter2",
            "Passwort: hunter2",
            "Tu contrase\u{00f1}a es hunter2",
            "Votre mot de passe: hunter2",
            "\u{9a8c}\u{8bc1}\u{7801}\u{ff1a}1234",
            "pass\u{3c9}ord: hunter2",
            "p\u{251}ssword: hunter2",
        ] {
            assert!(
                notification_is_sensitive("Chat", title, "", ""),
                "{title:?}"
            );
        }
        for title in [
            "codec review",
            "author talk",
            "secretary notes",
            "shipping update",
        ] {
            assert!(
                !notification_is_sensitive("Chat", title, "", ""),
                "{title:?}"
            );
        }
    }

    #[test]
    fn family_gate_change_clears_and_relocks() {
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        c.phase = LockPhase::UnlockedVerified;
        c.set_family_gate_load_error(Some("corrupt".into()), 0);
        assert_eq!(c.phase, LockPhase::Locked);
        // Entry typed under no gate is cleared by a gate
        // change / load error (collection itself is refused
        // while the corrupt-state block stands).
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        assert!(c.entry.len() > 0);
        c.set_family_gate_load_error(Some("corrupt".into()), 0);
        assert_eq!(c.entry.len(), 0);
    }

    #[test]
    fn reconcile_sample_signed_in_flips_reset() {
        let mut sample = real("alice", "Alice");
        sample.sample = true;
        let mut c = LockController::new(vec![sample], CredentialKind::Password);
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            c.entry_push(ch);
        }
        assert!(c.reconcile_users(vec![real("alice", "Alice")]));
        assert_eq!(c.entry.len(), 0);
        assert_eq!(c.phase, LockPhase::Locked);
        // none -> user returns true
        let mut empty = LockController::new(vec![], CredentialKind::Password);
        assert!(empty.reconcile_users(vec![real("alice", "Alice")]));
    }

    #[test]
    fn duplicate_or_empty_id_never_reaches_backend() {
        for users in [
            vec![real("alice", "Alice"), real("alice", "Alice Two")],
            vec![real("", "Nobody")],
        ] {
            let mut c = LockController::new(users, CredentialKind::Password);
            c.enable_secure_entry();
            for ch in "hunter2".chars() {
                c.entry_push(ch);
            }
            assert_eq!(
                c.submit_secure(&mut NeverSecure, 0),
                SubmitResult::BackendUnavailable
            );
            assert_eq!(c.entry.len(), 0);
        }
    }

    #[test]
    fn lockout_hard_cap_fails_closed_for_new_identity() {
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        for i in 0..128 {
            // Past the free allowance and actively locked:
            // never evictable (lock5 evicts only free/idle).
            let state = c.lockout_mut(&format!("user{i}"));
            *state = LockoutState::restored(4, Some(100), 0);
        }
        assert!(!c.lockout_trackable("alice"));
        assert!(c.lockout_trackable("user0"));
        for ch in "hunter2".chars() {
            c.entry_push(ch);
        }
        struct Never;
        impl Authenticator for Never {
            fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
                panic!("over-cap identity must not reach backend")
            }
            fn backend_label(&self) -> &'static str {
                "never"
            }
        }
        assert_eq!(c.submit(&mut Never, 0), SubmitResult::BackendUnavailable);
        assert_eq!(c.lockouts.len(), 128);
    }

    #[test]
    fn debug_redacts_account_and_media() {
        let u = real("alice-id", "Alice");
        let dbg = format!("{u:?}");
        assert!(!dbg.contains("alice-id") && !dbg.contains("Signed in"));
        let m = MediaSession {
            title: "Secret Track".into(),
            artist: "Secret Artist".into(),
            album: "Secret Album".into(),
            state: PlaybackState::Playing,
            position_secs: 0,
            duration_secs: 10,
            volume: None,
            can_next: false,
            can_previous: false,
            can_play_pause: false,
            can_control: false,
        };
        let dbg = format!("{m:?}");
        assert!(!dbg.contains("Secret"));
    }

    #[test]
    fn lock5_trailing_leet_punctuation_does_not_hide_short_keyword() {
        for title in [
            "Your code! 1234",
            "PIN! 1234",
            "Secret! hunter2",
            "auth! 1234",
            "reset! 1234",
            "bank! 1234",
            "code@ 1234",
            "code1234!",
            "code!1234",
        ] {
            assert!(
                notification_is_sensitive("App", title, "", ""),
                "{title} must be sensitive"
            );
        }
        // Internal/leading leet still folds.
        for title in ["p@ssword", "$ecret", "p@55w0rd"] {
            assert!(notification_is_sensitive("App", title, "", ""), "{title}");
        }
        // Enclosed-supplement letters spell the keyword.
        assert!(notification_is_sensitive(
            "App",
            "\u{1f17f}\u{1f130}\u{1f182}\u{1f182}\u{1f186}\u{1f17e}\u{1f181}\u{1f173}: hunter2",
            "",
            ""
        ));
    }

    #[test]
    fn lock5_free_allowance_lockouts_evict_for_new_identity() {
        // Superseded by lock6: one-failure entries must NOT
        // evict, or cycling identities renews the victim's
        // free allowance forever. New identities fail
        // closed at the cap instead.
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        for i in 0..128 {
            *c.lockout_mut(&format!("user{i}")) = LockoutState::restored(1, None, 0);
        }
        assert!(
            !c.lockout_trackable("alice"),
            "one-failure entries must not evict"
        );
        assert!(c.lockout_trackable("user0"));
    }

    #[test]
    fn lock5_entry_refused_during_lockout_and_for_sample_secure() {
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        let state = c.lockout_mut("alice");
        *state = LockoutState::restored(4, Some(1_000), 0);
        assert!(!c.entry_push_at('x', 900), "no parking during lockout");
        assert!(c.entry_push_at('x', 1_001));
        let mut sample = UserAccount::new("demo", "Demo", "Sample", true);
        sample.sample = true;
        let mut c2 = LockController::new(vec![sample], CredentialKind::Password);
        c2.enable_secure_entry();
        assert!(!c2.entry_push('x'), "secure sample entry refused");
        // Duplicate identity collects nothing.
        let mut c3 = LockController::new(
            vec![real("alice", "Alice"), real("alice", "Alice Two")],
            CredentialKind::Password,
        );
        assert!(!c3.entry_push('x'));
    }

    #[test]
    fn lock5_user_list_capped_and_feedback_clamped() {
        let users: Vec<UserAccount> = (0..600)
            .map(|i| real(&format!("user{i}"), "User"))
            .collect();
        let mut c = LockController::new(users, CredentialKind::Password);
        assert_eq!(c.users.len(), 512);
        c.policy.free_attempts = 100;
        *c.lockout_mut("user0") = LockoutState::restored(10, None, 0);
        match c.feedback(0) {
            EntryFeedback::WrongEntry {
                attempts_before_lockout,
                ..
            } => assert_eq!(attempts_before_lockout, 11),
            other => panic!("expected WrongEntry, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod lock6_tests {
    use super::*;

    fn real(id: &str, name: &str) -> UserAccount {
        UserAccount::new(id, name, "Signed in", true)
    }
    struct NeverSecure;
    impl SecureAuthenticator for NeverSecure {
        fn verify_secure(&mut self, _ctx: &AuthContext<'_>, _s: &[u8]) -> AuthOutcome {
            panic!("refused submit must not reach backend")
        }
        fn backend_label(&self) -> &'static str {
            "never"
        }
    }

    #[test]
    fn direct_selection_swap_never_submits_typed_secret() {
        let mut c = LockController::new(
            vec![real("alice", "Alice"), real("bob", "Bob")],
            CredentialKind::Password,
        );
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        // Forged/host-bug selection change bypassing
        // select_user: binding refuses and wipes.
        c.selected = 1;
        assert_eq!(
            c.submit_secure(&mut NeverSecure, 0),
            SubmitResult::BackendUnavailable
        );
        assert_eq!(c.entry.len(), 0);
        assert_eq!(c.phase, LockPhase::Locked);
        // Typing after a swap also refuses (desync/binding).
        c.selected = 0;
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        c.selected = 1;
        assert!(!c.entry_push_at('x', 0));
        assert_eq!(c.entry.len(), 0);
    }

    #[test]
    fn entry_push_no_time_refuses_secure_mode() {
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        assert!(c.entry_push('x'), "length-only demo unaffected");
        c.entry_clear();
        c.enable_secure_entry();
        assert!(!c.entry_push('x'));
        assert_eq!(c.entry.len(), 0);
        assert!(c.entry_push_at('x', 0));
    }

    #[test]
    fn sensitivity_spaced_homoglyph_and_bare_codes() {
        for title in [
            "s e c r e t",
            "t.o.k.e.n",
            "p-i-n",
            "1ogin code",
            "Your code X7K9P2",
            "ABC123",
            "123ABC",
            "ѕecret", // Cyrillic ѕ
            "seсret", // Cyrillic с
        ] {
            assert!(
                notification_is_sensitive("Mail", title, "", ""),
                "{title:?} must be sensitive"
            );
        }
        for title in [
            "shipping update",
            "author talk",
            "codec pack",
            "secretary",
            "Room 404",
            "Meeting in 2026",
        ] {
            assert!(
                !notification_is_sensitive("Mail", title, "", ""),
                "{title:?} must stay clean"
            );
        }
    }

    #[test]
    fn secure_pin_switch_refused_and_announced() {
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        c.enable_secure_entry();
        c.entry_set_kind(CredentialKind::Pin);
        assert_eq!(c.entry.kind(), CredentialKind::Password);
        assert!(c.announcement.contains("PIN"), "{}", c.announcement);
    }

    #[test]
    fn gate_error_retention_capped() {
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        c.set_family_gate_load_error(Some("x".repeat(10_000)), 0);
        assert!(c.family_gate_error().unwrap().chars().count() <= 256);
    }

    #[test]
    fn lock7_classifier_chunk_split_leet_i18n() {
        for title in [
            "se cret: 4829",
            "co de: 4829",
            "to ken: 4829",
            "p 1 n: 4829",
            "c 0 d e: 4829",
            "0 t p: 4829",
            "1ogin1234",
            "secret4829",
            "passsword: 4829",
            "coode: 4829",
            "+oken: 4829",
            "cod\u{20ac}: 4829",
            "p|n: 4829",
            "lo9in: 4829",
            "6ank: 4829",
            "pwd: 4829",
            "Tu c\u{f3}digo: 4829",
            "Il codice \u{e8} 4829",
            "Tw\u{f3}j kod: 4829",
            "\u{209a}\u{2090}\u{209b}sword: 4829",
            "\u{2119}assword: 4829",
            "c\u{1d6d0}de: 4829",
            "p\u{250}ssword: 4829",
        ] {
            assert!(
                notification_is_sensitive("Mail", title, "", ""),
                "{title:?}"
            );
        }
        assert!(notification_is_sensitive("se", "cret: 4829", "", ""));
        for title in ["author talk", "codec pack", "secretary", "shipping update"] {
            assert!(
                !notification_is_sensitive("Mail", title, "", ""),
                "{title:?}"
            );
        }
    }

    #[test]
    fn lock7_parked_secret_wiped_on_gate_refusal_and_rename() {
        let mut c = LockController::new(
            vec![UserAccount::new("alice", "Alice", "Signed in", true)],
            CredentialKind::Password,
        );
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        c.phase = LockPhase::UnlockedDemo;
        assert!(!c.entry_push_at('x', 0));
        assert_eq!(c.entry.len(), 0, "parked secret wiped");
        // Rename-only reconcile relocks + clears.
        c.phase = LockPhase::Locked;
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        assert!(c.reconcile_users(vec![UserAccount::new("alice", "Bob", "Signed in", true)]));
        assert_eq!(c.entry.len(), 0);
    }

    #[test]
    fn lock7_secure_pin_field_and_signed_out_and_tokens() {
        let mut c = LockController::new(
            vec![UserAccount::new("alice", "Alice", "Signed in", true)],
            CredentialKind::Pin,
        );
        c.enable_secure_entry();
        assert_eq!(c.entry.kind(), CredentialKind::Password);
        assert!(c.entry_push_at('x', 0));
        let mut out = LockController::new(
            vec![UserAccount::new("alice", "Alice", "Not signed in", false)],
            CredentialKind::Password,
        );
        out.enable_secure_entry();
        assert!(!out.entry_push_at('x', 0), "signed-out collects nothing");
        let m = ConfiguredMethods::from_tokens(["", " PIN ", "Password"]);
        assert!(m.pin && m.password && !m.other);
        let junk: Vec<String> = (0..200).map(|i| format!("junk{i}")).collect();
        let m = ConfiguredMethods::from_tokens(junk.iter().map(String::as_str).chain(["password"]));
        assert!(m.password, "junk padding cannot hide password");
        assert!(!ConfiguredMethods::from_tokens([""]).other);
    }
}

#[cfg(test)]
mod lock8_tests {
    use super::*;

    struct NeverSecure;
    impl SecureAuthenticator for NeverSecure {
        fn verify_secure(&mut self, _ctx: &AuthContext<'_>, _s: &[u8]) -> AuthOutcome {
            panic!("refused submit must not reach backend")
        }
        fn backend_label(&self) -> &'static str {
            "never"
        }
    }
    struct RejectAuth;
    impl Authenticator for RejectAuth {
        fn verify(&mut self, _ctx: &AuthContext<'_>) -> AuthOutcome {
            AuthOutcome::Rejected
        }
        fn backend_label(&self) -> &'static str {
            "test reject"
        }
    }
    fn real(id: &str, name: &str) -> UserAccount {
        UserAccount::new(id, name, "Signed in", true)
    }
    fn secure_len(c: &LockController) -> usize {
        c.secure_entry.as_ref().map(|e| e.char_len()).unwrap_or(0)
    }

    #[test]
    fn lock8_display_stripped_marks_do_not_split_secret() {
        // Marks the display sanitiser strips must not
        // split a keyword past the raw classifier either:
        // each title renders as the plain secret/token.
        for title in [
            "s\u{1d17b}e\u{1d17b}c\u{1d17b}ret: 4829",
            "s\u{e000}e\u{e000}c\u{e000}ret: 4829",
            "s\u{13440}e\u{13440}c\u{13440}ret: 4829",
            "t\u{f0000}o\u{f0000}k\u{f0000}en: 4829",
        ] {
            assert!(
                notification_is_sensitive("Mail", title, "", ""),
                "{title:?} must be sensitive"
            );
        }
        // Elongated check stays correct inside its bound
        // and a long doubled-letter word stays clean.
        assert!(notification_is_sensitive("Mail", "passsword: 4829", "", ""));
        assert!(!notification_is_sensitive(
            "Mail",
            "aaaaaaaaaaaaaaaaaaaaaaaa",
            "hello",
            ""
        ));
    }

    #[test]
    fn lock8_configured_methods_exact_budget_token() {
        // A padded token landing exactly on the byte
        // budget is still the configured method.
        let padded = format!("{}password", " ".repeat(64 * 1024 - 8));
        let m = ConfiguredMethods::from_tokens([padded.as_str()]);
        assert!(m.password && !m.other, "{m:?}");
        // Past the budget still fails closed.
        let over = format!("{}password", " ".repeat(64 * 1024));
        let m = ConfiguredMethods::from_tokens([over.as_str()]);
        assert!(!m.password && !m.other, "{m:?}");
    }

    #[test]
    fn lock8_backspace_desync_or_drift_wipes() {
        let mut c = LockController::new(
            vec![real("alice", "Alice"), real("bob", "Bob")],
            CredentialKind::Password,
        );
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        // Mirror cleared directly: backspace must wipe
        // the residue, not edit it into an unbound secret.
        c.entry.clear();
        assert!(!c.entry_backspace());
        assert_eq!(secure_len(&c), 0);
        // Selection swapped directly: backspace must not
        // mutate a secret typed for another identity.
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        c.selected = 1;
        assert!(!c.entry_backspace());
        assert_eq!(c.entry.len(), 0);
        assert_eq!(secure_len(&c), 0);
        // Ordinary backspace still edits.
        c.selected = 0;
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        assert!(c.entry_backspace());
        assert_eq!(c.entry.len(), 6);
        assert_eq!(secure_len(&c), 6);
    }

    #[test]
    fn lock8_submit_secure_trackable_before_too_short() {
        // Fill the lockout cap with failure-bearing
        // identities, then a newcomer's secure submit is
        // the trackable refusal, not a retained too-short.
        let users: Vec<UserAccount> = (0..129)
            .map(|i| real(&format!("user{i}"), "User"))
            .collect();
        let mut c = LockController::new(users, CredentialKind::Pin);
        for i in 0..128 {
            if i > 0 {
                assert!(c.select_user(i));
            }
            for ch in "1234".chars() {
                assert!(c.entry_push(ch));
            }
            assert!(matches!(
                c.submit(&mut RejectAuth, 0),
                SubmitResult::Rejected { .. }
            ));
        }
        assert!(c.select_user(128));
        c.enable_secure_entry();
        assert!(!c.entry_push_at('x', 0), "untrackable collects nothing");
        assert_eq!(
            c.submit_secure(&mut NeverSecure, 0),
            SubmitResult::BackendUnavailable
        );
        assert!(
            c.announcement.contains("too many tracked"),
            "{}",
            c.announcement
        );
    }

    #[test]
    fn lock8_over_cap_user_list_refuses_collection_and_submit() {
        // Rows pushed past the cap through the public
        // field: collection refuses and wipes.
        let mut c = LockController::new(
            vec![real("alice", "Alice"), real("bob", "Bob")],
            CredentialKind::Password,
        );
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        while c.users.len() <= 512 {
            c.users.push(real("bob", "Bob"));
        }
        assert!(!c.entry_push_at('x', 0));
        assert_eq!(c.entry.len(), 0);
        assert_eq!(secure_len(&c), 0);
        // Submit refuses before the backend, too.
        let mut c = LockController::new(
            vec![real("alice", "Alice"), real("bob", "Bob")],
            CredentialKind::Password,
        );
        c.enable_secure_entry();
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        while c.users.len() <= 512 {
            c.users.push(real("bob", "Bob"));
        }
        assert_eq!(
            c.submit_secure(&mut NeverSecure, 0),
            SubmitResult::BackendUnavailable
        );
        assert_eq!(secure_len(&c), 0);
        // Selection over an over-cap list announces no
        // identity instead of scanning hostile rows.
        assert!(c.select_user(1));
        assert_eq!(c.announcement, "Locked.");
        // An inflated selected row collects nothing.
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        c.users[0].id = "a".repeat(10_000);
        c.enable_secure_entry();
        assert!(!c.entry_push_at('x', 0));
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        c.users[0].display_name = "A".repeat(10_000);
        c.enable_secure_entry();
        assert!(!c.entry_push_at('x', 0));
    }

    #[test]
    fn lock8_mode_and_kind_switch_reset_announcement() {
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        c.announcement = "Incorrect password. Try again.".into();
        c.enable_secure_entry();
        assert!(c.announcement.starts_with("Locked."), "{}", c.announcement);
        c.entry_set_kind(CredentialKind::Pin);
        assert!(
            c.announcement.contains("not available"),
            "{}",
            c.announcement
        );
        c.entry_set_kind(CredentialKind::Password);
        assert!(
            !c.announcement.contains("not available"),
            "{}",
            c.announcement
        );
        assert!(c.announcement.starts_with("Locked."), "{}", c.announcement);
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    fn real(id: &str, name: &str) -> UserAccount {
        UserAccount::new(id, name, "Signed in", true)
    }
    fn secure_len(c: &LockController) -> usize {
        c.secure_entry.as_ref().map(|e| e.char_len()).unwrap_or(0)
    }
    struct RejectSecure;
    impl SecureAuthenticator for RejectSecure {
        fn verify_secure(&mut self, _ctx: &AuthContext<'_>, _secret: &[u8]) -> AuthOutcome {
            AuthOutcome::Rejected
        }
        fn backend_label(&self) -> &'static str {
            "depth2 reject"
        }
    }

    #[test]
    fn depth2_paste_is_atomic_never_truncated() {
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        c.enable_secure_entry();
        // Exactly at the cap collects whole.
        assert!(c.entry_push_str_at(&"x".repeat(128), 0));
        assert_eq!(secure_len(&c), 128);
        assert_eq!(c.entry.len(), 128);
        c.entry_clear();
        // Typed prefix + overlong paste: refused whole and
        // wiped, never truncated into a submittable prefix.
        for ch in "abc".chars() {
            assert!(c.entry_push_at(ch, 0));
        }
        assert!(!c.entry_push_str_at(&"y".repeat(126), 0));
        assert_eq!(secure_len(&c), 0);
        assert_eq!(c.entry.len(), 0);
        // An invalid character mid-paste refuses whole.
        assert!(c.entry_push_at('a', 0));
        assert!(!c.entry_push_str_at("ok\u{202e}no", 0));
        assert_eq!(secure_len(&c), 0);
        // Empty paste is a no-op and keeps the entry.
        assert!(c.entry_push_at('a', 0));
        assert!(!c.entry_push_str_at("", 0));
        assert_eq!(secure_len(&c), 1);
        // PIN paste with a letter refuses whole (length-only).
        let mut pin = LockController::new(vec![real("alice", "Alice")], CredentialKind::Pin);
        assert!(!pin.entry_push_str_at("12a4", 0));
        assert_eq!(pin.entry.len(), 0);
        assert!(pin.entry_push_str_at("1234", 0));
        assert_eq!(pin.entry.len(), 4);
        assert!(!pin.entry_push_str_at("567890123", 0), "past PIN cap");
        assert_eq!(pin.entry.len(), 0, "overlong paste wiped, not truncated");
    }

    #[test]
    fn depth2_secure_entry_push_str_and_invisible_refusals() {
        let mut e = SecureEntry::new();
        assert!(e.push_str(CredentialKind::Password, "hunter2"));
        assert_eq!(e.char_len(), 7);
        // Refusals store nothing and keep the existing entry.
        assert!(!e.push_str(CredentialKind::Password, &"y".repeat(122)));
        assert!(!e.push_str(CredentialKind::Password, "bad\u{200b}paste"));
        assert!(!e.push_str(CredentialKind::Password, ""));
        assert_eq!(e.char_len(), 7);
        // Display-stripped invisibles typing must refuse too:
        // private-use planes, noncharacters, Egyptian joiner.
        for c in [
            '\u{e000}',
            '\u{f8ff}',
            '\u{fdd0}',
            '\u{13440}',
            '\u{10fffd}',
        ] {
            let mut e = SecureEntry::new();
            assert!(!e.push(CredentialKind::Password, c), "{c:?} accepted");
            assert_eq!(e.char_len(), 0);
        }
        // Debug is identical empty or full: no length, no content.
        let empty = format!("{:?}", SecureEntry::new());
        let mut full = SecureEntry::new();
        assert!(full.push_str(CredentialKind::Password, "hunter2"));
        assert_eq!(empty, format!("{full:?}"));
        assert!(!empty.contains("hunter2"));
    }

    #[test]
    fn depth2_backspace_gates_wipe_parked_secret() {
        let typed = || {
            let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
            c.enable_secure_entry();
            for ch in "hunter2".chars() {
                assert!(c.entry_push_at(ch, 0));
            }
            c
        };
        // Ordinary backspace still edits.
        let mut c = typed();
        assert!(c.entry_backspace_at(0));
        assert_eq!(secure_len(&c), 6);
        // Phase flipped directly: wipe, do not edit.
        let mut c = typed();
        c.phase = LockPhase::UnlockedVerified;
        assert!(!c.entry_backspace());
        assert_eq!(secure_len(&c), 0);
        // Row flipped to sample: wipe, do not edit.
        let mut c = typed();
        c.users[0].sample = true;
        assert!(!c.entry_backspace());
        assert_eq!(secure_len(&c), 0);
        // Duplicate identity appeared: wipe, do not edit.
        let mut c = typed();
        c.users.push(real("alice", "Alice Two"));
        assert!(!c.entry_backspace());
        assert_eq!(secure_len(&c), 0);
        // Nobody selected any more: wipe, do not edit.
        let mut c = typed();
        c.users.clear();
        assert!(!c.entry_backspace());
        assert_eq!(secure_len(&c), 0);
        // Lockout window re-entered by a backwards clock
        // step: backspace_at wipes whole instead of keeping
        // a shortened secret parked through the block.
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        c.enable_secure_entry();
        for _ in 0..4 {
            assert!(c.entry_push_at('x', 0));
            assert!(matches!(
                c.submit_secure(&mut RejectSecure, 0),
                SubmitResult::Rejected { .. }
            ));
        }
        assert!(c.current_lockout().remaining_secs(0) > 0);
        // Paste during the lockout collects nothing.
        assert!(!c.entry_push_str_at("hunter2", 0));
        assert_eq!(secure_len(&c), 0);
        // After expiry a secret can be typed; stepping the
        // clock back into the window wipes it on backspace.
        for ch in "hunter2".chars() {
            assert!(c.entry_push_at(ch, 10_000));
        }
        assert!(!c.entry_backspace_at(0));
        assert_eq!(secure_len(&c), 0);
        assert_eq!(c.entry.len(), 0);
    }

    #[test]
    fn depth2_set_lockout_policy_sanitises_and_preserves_state() {
        let mut c = LockController::new(vec![real("alice", "Alice")], CredentialKind::Password);
        c.enable_secure_entry();
        assert!(c.entry_push_at('x', 0));
        assert!(matches!(
            c.submit_secure(&mut RejectSecure, 0),
            SubmitResult::Rejected { failures: 1, .. }
        ));
        assert!(c.entry_push_at('y', 0));
        c.set_lockout_policy(LockoutPolicy {
            free_attempts: u32::MAX,
            base_secs: -5,
            max_secs: 1,
        });
        // Entry wiped, phase locked, stored policy is the
        // enforced (clamped) form, failure count preserved.
        assert_eq!(secure_len(&c), 0);
        assert_eq!(c.phase, LockPhase::Locked);
        assert_eq!(c.policy.free_attempts, 20);
        assert_eq!(c.policy.base_secs, 5);
        assert_eq!(c.policy.max_secs, 5);
        assert_eq!(c.current_lockout().consecutive_failures(), 1);
    }
}

#[cfg(test)]
mod residuals_tests {
    use super::*;

    #[test]
    fn preview_redacts_secret_shapes_at_every_privacy() {
        let n = LockNotification {
            id: 1,
            app: "x-api-key=abcdef123456".into(),
            title: "Bearer abcdef123456".into(),
            body: "Cookie: session=abcdef123456".into(),
            at_unix: 0,
            sensitive: false,
        };
        for privacy in [NotificationPrivacy::HideBody, NotificationPrivacy::ShowAll] {
            let p = preview_notification(&n, privacy);
            for field in [&p.app, &p.title, &p.body].into_iter().flatten() {
                assert!(!field.contains("abcdef123456"), "{field}");
            }
        }
        // Ordinary notification text survives untouched.
        let plain = LockNotification {
            app: "Mail".into(),
            title: "Blue Track".into(),
            body: "Meeting at noon".into(),
            ..n.clone()
        };
        let p = preview_notification(&plain, NotificationPrivacy::ShowAll);
        assert_eq!(p.title.as_deref(), Some("Blue Track"));
        assert_eq!(p.body.as_deref(), Some("Meeting at noon"));
    }

    #[test]
    fn family_gate_error_and_ssid_redacted_before_cap() {
        let mut c = LockController::new(
            vec![UserAccount::new("alice", "Alice", "", true)],
            CredentialKind::Password,
        );
        c.set_family_gate_load_error(
            Some(format!(
                "{} db_password=hunter2pw Cookie: session=abcdef123456",
                "x ".repeat(100)
            )),
            0,
        );
        let err = c.family_gate_error().unwrap_or("");
        assert!(!err.contains("hunter2pw"), "{err}");
        assert!(!err.contains("abcdef123456"), "{err}");
        assert!(err.chars().count() <= 256, "{err}");

        let net = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("password=hunter2pw".into()),
            signal_bars: 3,
            vpn_active: false,
        };
        assert!(!net.label().contains("hunter2pw"), "{}", net.label());
        let plain = NetworkStatus {
            ssid: Some("HomeNet".into()),
            ..net
        };
        assert_eq!(plain.label(), "Wi-Fi · HomeNet");
    }
}
