//! Address-bar parsing and URL normalization.
//!
//! Pure string logic. Unicode hostnames are lowercased and kept
//! as Unicode, and existing ASCII A-labels are accepted as typed.
//! IDNA conversion remains an engine gap. Address-bar rules:
//!
//! * `crabby://history` and friends are internal pages.
//! * Bare domains and non-loopback IPv4 default to HTTPS.
//!   Loopback names and addresses, and bare IPv6 literals, default to HTTP.
//! * Unqualified words and phrases without explicit address syntax are searches.
//! * `javascript:` typed into the bar is refused, not run.
//! * `data:text/html,...` / `data:text/plain,...` typed by the user
//!   are allowed (the engine renders them); page links to `data:`
//!   are refused by the shell, and other data types are refused.
//! * Absolute local paths (`/home/user/page.html`) become file://.

/// Pages the browser shell itself renders. These are real UI, not
/// web content; there is no web engine behind external URLs yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InternalPage {
    Start,
    History,
    Bookmarks,
    ReadingList,
    Downloads,
    Settings,
    Permissions,
    About,
}

impl InternalPage {
    pub fn url(self) -> &'static str {
        match self {
            InternalPage::Start => "crabby://start",
            InternalPage::History => "crabby://history",
            InternalPage::Bookmarks => "crabby://bookmarks",
            InternalPage::ReadingList => "crabby://reading-list",
            InternalPage::Downloads => "crabby://downloads",
            InternalPage::Settings => "crabby://settings",
            InternalPage::Permissions => "crabby://permissions",
            InternalPage::About => "crabby://about",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            InternalPage::Start => "New Tab",
            InternalPage::History => "History",
            InternalPage::Bookmarks => "Bookmarks",
            InternalPage::ReadingList => "Reading List",
            InternalPage::Downloads => "Downloads",
            InternalPage::Settings => "Settings",
            InternalPage::Permissions => "Site Permissions",
            InternalPage::About => "About Crabby Browser",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "start" | "newtab" | "home" | "" => InternalPage::Start,
            "history" => InternalPage::History,
            "bookmarks" => InternalPage::Bookmarks,
            "reading-list" | "reading" => InternalPage::ReadingList,
            "downloads" => InternalPage::Downloads,
            "settings" | "privacy" => InternalPage::Settings,
            "permissions" | "site-permissions" => InternalPage::Permissions,
            "about" => InternalPage::About,
            _ => return None,
        })
    }
    pub fn all() -> [InternalPage; 8] {
        [
            InternalPage::Start,
            InternalPage::History,
            InternalPage::Bookmarks,
            InternalPage::ReadingList,
            InternalPage::Downloads,
            InternalPage::Settings,
            InternalPage::Permissions,
            InternalPage::About,
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
    pub fragment: Option<String>,
}

impl ParsedUrl {
    pub fn is_secure(&self) -> bool {
        self.scheme == "https"
    }
    pub fn is_local(&self) -> bool {
        is_local_host(&self.host)
    }
    /// `https://example.com` (default ports already stripped).
    /// IPv6 hosts are bracketed (`https://[::1]:8080`); without
    /// brackets the result is not a URL at all and re-parsing it
    /// would split the address at the wrong colon.
    pub fn origin(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            Some(p) => format!("{}://{}:{}", self.scheme, host, p),
            None => format!("{}://{}", self.scheme, host),
        }
    }
    pub fn display(&self) -> String {
        let mut s = self.origin();
        s.push_str(&self.path);
        if let Some(q) = &self.query {
            s.push('?');
            s.push_str(q);
        }
        if let Some(f) = &self.fragment {
            s.push('#');
            s.push_str(f);
        }
        s
    }
    /// Short label for tabs/tiles: host without a leading `www.`.
    pub fn host_label(&self) -> &str {
        self.host.strip_prefix("www.").unwrap_or(&self.host)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    Internal(InternalPage),
    Web(ParsedUrl),
    /// User-typed `data:text/html|text/plain,...` URL.
    Data {
        url: String,
    },
    Search {
        query: String,
        url: ParsedUrl,
    },
    Invalid {
        input: String,
        reason: String,
    },
}

impl Address {
    /// The URL string a tab should record for this address.
    pub fn url_string(&self) -> Option<String> {
        match self {
            Address::Internal(p) => Some(p.url().to_string()),
            Address::Web(u) => Some(u.display()),
            Address::Data { url } => Some(url.clone()),
            Address::Search { url, .. } => Some(url.display()),
            Address::Invalid { .. } => None,
        }
    }
    pub fn suggested_title(&self) -> String {
        match self {
            Address::Internal(p) => p.title().to_string(),
            Address::Web(u) => u.host_label().to_string(),
            Address::Data { .. } => "Data page".to_string(),
            Address::Search { query, .. } => format!("{query} - Search"),
            Address::Invalid { input, .. } => input.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchEngine {
    DuckDuckGo,
    Google,
    Bing,
}

impl SearchEngine {
    pub fn label(self) -> &'static str {
        match self {
            SearchEngine::DuckDuckGo => "DuckDuckGo",
            SearchEngine::Google => "Google",
            SearchEngine::Bing => "Bing",
        }
    }
    pub fn template(self) -> &'static str {
        match self {
            SearchEngine::DuckDuckGo => "https://duckduckgo.com/?q={query}",
            SearchEngine::Google => "https://www.google.com/search?q={query}",
            SearchEngine::Bing => "https://www.bing.com/search?q={query}",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "duckduckgo" | "ddg" => SearchEngine::DuckDuckGo,
            "google" => SearchEngine::Google,
            "bing" => SearchEngine::Bing,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            SearchEngine::DuckDuckGo => "duckduckgo",
            SearchEngine::Google => "google",
            SearchEngine::Bing => "bing",
        }
    }
    pub fn all() -> [SearchEngine; 3] {
        [
            SearchEngine::DuckDuckGo,
            SearchEngine::Google,
            SearchEngine::Bing,
        ]
    }
    pub fn search_url(self, query: &str) -> ParsedUrl {
        let raw = self.template().replace("{query}", &percent_encode(query));
        parse_absolute(&raw).expect("built-in search template parses")
    }
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The plain ASCII letter/digit a mathematical
/// alphanumeric character maps to under UTS46, or
/// `None`. The block (U+1D400..=U+1D7FF) holds thirteen
/// 52-letter styles (bold, italic, bold italic, script,
/// bold script, fraktur, double-struck, bold fraktur,
/// sans, sans bold, sans italic, sans bold italic,
/// monospace) and five digit styles, but letters that
/// already existed as letterlike symbols are holes in
/// the block (unassigned, refused by the label rules)
/// and live in U+2100..=U+2149 instead; both halves map.
/// Ranges below are the assigned runs only, each with
/// the ASCII letter its first codepoint maps to
/// (capitals keep their case; callers lowercase).
/// Mathematical Greek maps to non-ASCII and stays
/// unmapped here; the multi-letter letterlike forms
/// (numero, trademark) expand in `decode_host_spelling`.
fn mathematical_alphanumeric_ascii(c: char) -> Option<char> {
    // Letterlike hole-fillers and double-struck italic
    // singles (U+2145..=U+2149).
    let single = match c {
        '\u{2102}' | '\u{212d}' => 'C',
        '\u{210a}' => 'g',
        '\u{210b}' | '\u{210c}' | '\u{210d}' => 'H',
        '\u{210e}' => 'h',
        '\u{2110}' | '\u{2111}' => 'I',
        '\u{2112}' => 'L',
        '\u{2113}' => 'l',
        '\u{2115}' => 'N',
        '\u{2119}' => 'P',
        '\u{211a}' => 'Q',
        '\u{211b}' | '\u{211c}' => 'R',
        '\u{211d}' => 'R',
        '\u{2124}' | '\u{2128}' => 'Z',
        '\u{212c}' => 'B',
        '\u{212f}' => 'e',
        '\u{2130}' => 'E',
        '\u{2131}' => 'F',
        '\u{2133}' => 'M',
        '\u{2134}' => 'o',
        '\u{2145}' => 'D',
        '\u{2146}' => 'd',
        '\u{2147}' => 'e',
        '\u{2148}' => 'i',
        '\u{2149}' => 'j',
        _ => '\0',
    };
    if single != '\0' {
        return Some(single);
    }
    // Assigned runs of the mathematical block:
    // (first, last, ASCII letter/digit of first).
    const RUNS: &[(u32, u32, u8)] = &[
        // Bold, italic (small h is a hole), bold italic.
        (0x1d400, 0x1d419, b'A'),
        (0x1d41a, 0x1d433, b'a'),
        (0x1d434, 0x1d44d, b'A'),
        (0x1d44e, 0x1d454, b'a'),
        (0x1d456, 0x1d467, b'i'),
        (0x1d468, 0x1d481, b'A'),
        (0x1d482, 0x1d49b, b'a'),
        // Script capitals (B E F H I L M R are holes),
        // script smalls (e g o are holes), bold script.
        (0x1d49c, 0x1d49c, b'A'),
        (0x1d49e, 0x1d49f, b'C'),
        (0x1d4a2, 0x1d4a2, b'G'),
        (0x1d4a5, 0x1d4a6, b'J'),
        (0x1d4a9, 0x1d4ac, b'N'),
        (0x1d4ae, 0x1d4b5, b'S'),
        (0x1d4b6, 0x1d4b9, b'a'),
        (0x1d4bb, 0x1d4bb, b'f'),
        (0x1d4bd, 0x1d4c3, b'h'),
        (0x1d4c5, 0x1d4cf, b'p'),
        (0x1d4d0, 0x1d4e9, b'A'),
        (0x1d4ea, 0x1d503, b'a'),
        // Fraktur capitals (C H I R Z are holes), smalls.
        (0x1d504, 0x1d505, b'A'),
        (0x1d507, 0x1d50a, b'D'),
        (0x1d50d, 0x1d514, b'J'),
        (0x1d516, 0x1d51c, b'S'),
        (0x1d51e, 0x1d537, b'a'),
        // Double-struck capitals (C H N P Q R Z holes),
        // smalls, bold fraktur.
        (0x1d538, 0x1d539, b'A'),
        (0x1d53b, 0x1d53e, b'D'),
        (0x1d540, 0x1d544, b'I'),
        (0x1d546, 0x1d546, b'O'),
        (0x1d54a, 0x1d550, b'S'),
        (0x1d552, 0x1d56b, b'a'),
        (0x1d56c, 0x1d585, b'A'),
        (0x1d586, 0x1d59f, b'a'),
        // Sans, sans bold, sans italic, sans bold
        // italic, monospace.
        (0x1d5a0, 0x1d5b9, b'A'),
        (0x1d5ba, 0x1d5d3, b'a'),
        (0x1d5d4, 0x1d5ed, b'A'),
        (0x1d5ee, 0x1d607, b'a'),
        (0x1d608, 0x1d621, b'A'),
        (0x1d622, 0x1d63b, b'a'),
        (0x1d63c, 0x1d655, b'A'),
        (0x1d656, 0x1d66f, b'a'),
        (0x1d670, 0x1d689, b'A'),
        (0x1d68a, 0x1d6a3, b'a'),
        // Digits: bold, double-struck, sans, sans bold,
        // monospace.
        (0x1d7ce, 0x1d7d7, b'0'),
        (0x1d7d8, 0x1d7e1, b'0'),
        (0x1d7e2, 0x1d7eb, b'0'),
        (0x1d7ec, 0x1d7f5, b'0'),
        (0x1d7f6, 0x1d7ff, b'0'),
    ];
    let cp = c as u32;
    RUNS.iter()
        .find(|(first, last, _)| (*first..=*last).contains(&cp))
        .map(|(first, _, base)| (base + (cp - first) as u8) as char)
}

/// The plain ASCII letter a modifier letter maps to
/// under UTS46, or `None`: the spacing modifiers
/// (U+02B0..=U+02E3), phonetic-extension modifier
/// capitals/smalls and subscript i/r/u/v
/// (U+1D2C..=U+1D65), modifier small c/f/z
/// (U+1D9C, U+1DA0, U+1DBB), and the later-block
/// forms subscript j and modifier capital V
/// (U+2C7C, U+2C7D), modifier capitals S/C/F/Q
/// (U+A7F1..=U+A7F4), and modifier small q
/// (U+107A5). Only the forms whose
/// compatibility decomposition is a single ASCII
/// letter are listed (capitals keep their case;
/// callers lowercase); neighbours such as U+1D2F map
/// to non-ASCII and stay unmapped.
fn modifier_letter_ascii(c: char) -> Option<char> {
    Some(match c {
        '\u{2b0}' => 'h',
        '\u{2b2}' => 'j',
        '\u{2b3}' | '\u{1d63}' => 'r',
        '\u{2b7}' => 'w',
        '\u{2b8}' => 'y',
        '\u{2e1}' => 'l',
        '\u{2e2}' => 's',
        '\u{2e3}' => 'x',
        '\u{1d2c}' => 'A',
        '\u{1d2e}' => 'B',
        '\u{1d30}' => 'D',
        '\u{1d31}' => 'E',
        '\u{1d33}' => 'G',
        '\u{1d34}' => 'H',
        '\u{1d35}' => 'I',
        '\u{1d36}' => 'J',
        '\u{1d37}' => 'K',
        '\u{1d38}' => 'L',
        '\u{1d39}' => 'M',
        '\u{1d3a}' => 'N',
        '\u{1d3c}' => 'O',
        '\u{1d3e}' => 'P',
        '\u{1d3f}' => 'R',
        '\u{1d40}' => 'T',
        '\u{1d41}' => 'U',
        '\u{1d42}' => 'W',
        '\u{1d43}' => 'a',
        '\u{1d47}' => 'b',
        '\u{1d48}' => 'd',
        '\u{1d49}' => 'e',
        '\u{1d4d}' => 'g',
        '\u{1d4f}' => 'k',
        '\u{1d50}' => 'm',
        '\u{1d52}' => 'o',
        '\u{1d56}' => 'p',
        '\u{1d57}' => 't',
        '\u{1d58}' | '\u{1d64}' => 'u',
        '\u{1d5b}' | '\u{1d65}' => 'v',
        '\u{1d62}' => 'i',
        '\u{1d9c}' => 'c',
        '\u{1da0}' => 'f',
        '\u{1dbb}' => 'z',
        '\u{2c7c}' => 'j',
        '\u{2c7d}' => 'V',
        '\u{a7f1}' => 'S',
        '\u{a7f2}' => 'C',
        '\u{a7f3}' => 'F',
        '\u{a7f4}' => 'Q',
        '\u{107a5}' => 'q',
        _ => return None,
    })
}

/// Decode one host spelling the WHATWG way: percent-decode
/// once (UTF-8), then apply the UTS46 compatibility maps
/// domain-to-ASCII performs before IDNA/IP parsing:
/// ideographic dots (U+3002, U+FF61; U+FF0E is covered by
/// the fullwidth range) to `.`, fullwidth ASCII
/// (U+FF01..=U+FF5E) to ASCII, the small-form
/// punctuation U+FE62/U+FE63/U+FE66/U+FE69 to
/// `+`/`-`/`=`/`$` (the small forms whose ASCII forms
/// are not WHATWG forbidden host code points and are
/// valid label characters here; neighbours mapping
/// to forbidden code points, such as U+FE5F `#` and
/// U+FE6B `@`, stay refused), and the
/// enclosed/script
/// forms that map to plain ASCII alphanumerics (circled
/// digits U+2460..=U+2473 and U+24EA, circled numbers
/// 21..=50 at U+3251..=U+325F and U+32B1..=U+32BF,
/// segmented digits U+1FBF0..=U+1FBF9 and the legacy
/// segmented letters/digits U+1CCD6..=U+1CCF9 (a..=z,
/// 0..=9; digit forms interact with IPv4/
/// ends-in-a-number exactly like the U+1FBF0 digits,
/// since mapping runs first), circled letters
/// U+24B6..=U+24E9, squared capitals U+1F130..=U+1F149,
/// squared/enclosed Latin abbreviations
/// (U+1F12B..=U+1F12E, U+1F14A..=U+1F14F,
/// U+1F16A..=U+1F16C, U+1F190), the partnership sign
/// U+3250, and the CJK-block enclosed/square Latin
/// abbreviations (U+32CC..=U+32CF, U+3371..=U+337A,
/// and the rest of the square unit abbreviations
/// U+3380..=U+33DD/U+33FF whose expansion is plain
/// ASCII -- the micro/ohm/fraction and dotted a.m./
/// Co./p.m. forms stay unmapped/refused; the dm2/dm3
/// forms expand to letters plus a digit),
/// expanding to one-to-three ASCII letters,
/// superscript/subscript digits, the ASCII letters of
/// that block, and superscript/subscript plus/equals
/// U+207A/U+207C/U+208A/U+208C to `+`/`=` (their
/// minus neighbours map to U+2212, not ASCII, and
/// their parenthesis neighbours are not valid label
/// characters here; all stay refused), and the
/// mathematical alphanumeric
/// letters/digits (U+1D400..=U+1D7FF bold/italic/script/
/// fraktur/double-struck/sans/monospace, plus the
/// letterlike symbols filling those alphabets' holes),
/// and the Roman numerals (U+2160..=U+217F, capital and
/// small, expanding to one-to-four ASCII letters; the
/// archaic U+2180.. forms map to non-ASCII and stay
/// unmapped), and the Latin ligatures (U+FB00..=U+FB06,
/// expanding to two-to-three ASCII letters; the
/// Armenian/Hebrew presentation forms after them map to
/// non-ASCII and stay unmapped), and the Latin
/// digraphs/ligature expanding to two ASCII letters
/// (IJ U+0132/U+0133, LJ U+01C7..=U+01C9, NJ
/// U+01CA..=U+01CC, DZ U+01F1..=U+01F3; the caron
/// forms map to non-ASCII and stay unmapped), and the modifier
/// letters whose compatibility form is a single ASCII
/// letter (spacing modifiers, phonetic-extension
/// modifier capitals/smalls, subscript i/r/u/v, and
/// the later-block subscript j, modifier capitals
/// V/S/C/F/Q, and modifier small q), and
/// the letterlike symbols UTS46 maps to ASCII letters
/// (numero, service mark, telephone sign, trademark
/// and facsimile sign expanding to two-to-three
/// letters; Kelvin sign and information source to
/// single letters -- neighbours such as the pound,
/// prescription, and ounce signs are not mapped by
/// UTS46 and stay distinct), and
/// the characters UTS46 maps to nothing (soft hyphen,
/// combining grapheme joiner, Hangul/Khmer/Mongolian
/// fillers, zero-width space, word joiner and the
/// invisible/format controls, variation selectors
/// including the supplement, BOM), which are dropped,
/// so such a spelling is the same host as the plain form
/// (enclosed/script
/// loopback included),
/// never a distinct origin. Other forms UTS46 maps to
/// non-alphanumeric ASCII that is not a valid label
/// character here (parenthesized letters to `(a)`,
/// superscript parentheses to `(`/`)`) are not mapped
/// here and stay refused by the label rules. `None` on a
/// malformed escape, non-UTF-8, or a decoded/mapped
/// character that would conjure authority structure (`/`,
/// `@`, `:`, brackets, space, controls) -- decoding must
/// never change which host the authority named. A second
/// layer of encoding stays encoded and is refused later
/// by `host_is_valid`. Bracketed IPv6 hosts never pass
/// through here (a `%` there is a zone id).
pub(crate) fn decode_host_spelling(host: &str) -> Option<String> {
    let bytes = host.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = host.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    // Map first, then check: a fullwidth slash/@/colon
    // becomes the forbidden ASCII form and is refused,
    // exactly like its percent-encoded spelling. Circled
    // 10..=20 expand to two ASCII digits, so this builds
    // a string rather than mapping char to char.
    let mut mapped = String::with_capacity(decoded.len());
    for c in decoded.chars() {
        match c {
            '\u{3002}' | '\u{ff61}' => mapped.push('.'),
            '\u{ff01}'..='\u{ff5e}' => {
                mapped.push(char::from_u32(c as u32 - 0xff01 + 0x21).unwrap_or(c))
            }
            // Small plus/hyphen-minus/equals/dollar map
            // to `+`/`-`/`=`/`$`, none of them a WHATWG
            // forbidden host code point, so each
            // canonicalizes like its fullwidth form
            // above (their small-form neighbours map to
            // forbidden punctuation the label rules
            // refuse, and stay unmapped).
            '\u{fe62}' => mapped.push('+'),
            '\u{fe63}' => mapped.push('-'),
            '\u{fe66}' => mapped.push('='),
            '\u{fe69}' => mapped.push('$'),
            // Circled digits 1..=20, then circled zero.
            '\u{2460}'..='\u{2473}' => {
                mapped.push_str(&(c as u32 - 0x2460 + 1).to_string());
            }
            '\u{24ea}' => mapped.push('0'),
            // Circled numbers 21..=35 and 36..=50, in
            // their two later blocks (the neighbour
            // U+3250 partnership sign maps to `pte`,
            // letters, handled with the squared
            // abbreviations below; U+32C0 month sign
            // maps to no ASCII and stays unmapped).
            '\u{3251}'..='\u{325f}' => {
                mapped.push_str(&(c as u32 - 0x3251 + 21).to_string());
            }
            '\u{32b1}'..='\u{32bf}' => {
                mapped.push_str(&(c as u32 - 0x32b1 + 36).to_string());
            }
            // Segmented digits (seven-segment display
            // forms; the neighbours U+1FBEF and U+1FBFA
            // map to no digit and stay unmapped).
            '\u{1fbf0}'..='\u{1fbf9}' => {
                mapped.push(char::from_u32(c as u32 - 0x1fbf0 + '0' as u32).unwrap_or(c))
            }
            // Legacy segmented letters/digits map to
            // a..=z / 0..=9 (neighbours U+1CCD5 and
            // U+1CCFA.. map to non-ASCII or throw and
            // stay unmapped).
            '\u{1ccd6}'..='\u{1ccef}' => {
                mapped.push(char::from_u32(c as u32 - 0x1ccd6 + 'a' as u32).unwrap_or(c))
            }
            '\u{1ccf0}'..='\u{1ccf9}' => {
                mapped.push(char::from_u32(c as u32 - 0x1ccf0 + '0' as u32).unwrap_or(c))
            }
            // Circled capitals, circled smalls, squared capitals.
            '\u{24b6}'..='\u{24cf}' => {
                mapped.push(char::from_u32(c as u32 - 0x24b6 + 'A' as u32).unwrap_or(c))
            }
            '\u{24d0}'..='\u{24e9}' => {
                mapped.push(char::from_u32(c as u32 - 0x24d0 + 'a' as u32).unwrap_or(c))
            }
            '\u{1f130}'..='\u{1f149}' => {
                mapped.push(char::from_u32(c as u32 - 0x1f130 + 'A' as u32).unwrap_or(c))
            }
            // Squared/enclosed Latin abbreviations and
            // the partnership sign: each expands to its
            // ASCII letter sequence (neighbours U+324F,
            // U+32C0, U+1F12A, U+1F12F, U+1F150,
            // U+1F169, U+1F16D, U+1F18F, U+1F191 map to
            // no ASCII and stay unmapped; parenthesized
            // letters and digits-with-comma map to
            // non-alphanumeric ASCII and stay refused).
            '\u{3250}' => mapped.push_str("pte"),
            '\u{1f12b}' => mapped.push('c'),
            '\u{1f12c}' => mapped.push('r'),
            '\u{1f12d}' => mapped.push_str("cd"),
            '\u{1f12e}' => mapped.push_str("wz"),
            '\u{1f14a}'..='\u{1f14f}' => {
                const SQUARED_ABBREV: [&str; 6] = ["hv", "mv", "sd", "ss", "ppv", "wc"];
                mapped.push_str(SQUARED_ABBREV[(c as u32 - 0x1f14a) as usize]);
            }
            '\u{1f16a}'..='\u{1f16c}' => {
                const SQUARED_M: [&str; 3] = ["mc", "md", "mr"];
                mapped.push_str(SQUARED_M[(c as u32 - 0x1f16a) as usize]);
            }
            '\u{1f190}' => mapped.push_str("dj"),
            // Enclosed/square Latin abbreviations in the
            // CJK blocks: U+32CC..=U+32CF (Hg, erg, eV,
            // LTD; neighbours U+32CB month sign and
            // U+32D0 circled katakana map to non-ASCII)
            // and the square unit abbreviations
            // U+3371..=U+337A (hPa, da, AU, bar, oV, pc,
            // dm, dm2, dm3, IU; neighbours U+3370 and
            // U+337B map to non-ASCII and stay unmapped).
            // Case kept, callers lowercase.
            '\u{32cc}'..='\u{32cf}' => {
                const CJK_ENCLOSED_ABBREV: [&str; 4] = ["Hg", "erg", "eV", "LTD"];
                mapped.push_str(CJK_ENCLOSED_ABBREV[(c as u32 - 0x32cc) as usize]);
            }
            '\u{3371}'..='\u{337a}' => {
                const SQUARE_UNIT_ABBREV: [&str; 10] = [
                    "hPa", "da", "AU", "bar", "oV", "pc", "dm", "dm2", "dm3", "IU",
                ];
                mapped.push_str(SQUARE_UNIT_ABBREV[(c as u32 - 0x3371) as usize]);
            }
            // The rest of the square unit abbreviations
            // U+3380..=U+33DD plus U+33FF (gal), continuing
            // the U+3371..=U+337A set above: 76 of the 94
            // in-range forms expand to plain ASCII (case
            // kept, callers lowercase); the `None` slots
            // expand to non-ASCII (micro/ohm/fraction
            // forms, distinct punycode hosts in Node) or
            // to dotted forms Node refuses (U+33C2 a.m.,
            // U+33C7 Co., U+33D8 p.m. -- mapping must
            // never conjure a label boundary), so they
            // stay unmapped/refused.
            '\u{3380}'..='\u{33dd}' => {
                const SQUARE_UNIT_REST: [Option<&str>; 94] = [
                    Some("pA"),
                    Some("nA"),
                    None,
                    Some("mA"),
                    Some("kA"),
                    Some("KB"),
                    Some("MB"),
                    Some("GB"),
                    Some("cal"),
                    Some("kcal"),
                    Some("pF"),
                    Some("nF"),
                    None,
                    None,
                    Some("mg"),
                    Some("kg"),
                    Some("Hz"),
                    Some("kHz"),
                    Some("MHz"),
                    Some("GHz"),
                    Some("THz"),
                    None,
                    Some("ml"),
                    Some("dl"),
                    Some("kl"),
                    Some("fm"),
                    Some("nm"),
                    None,
                    Some("mm"),
                    Some("cm"),
                    Some("km"),
                    Some("mm2"),
                    Some("cm2"),
                    Some("m2"),
                    Some("km2"),
                    Some("mm3"),
                    Some("cm3"),
                    Some("m3"),
                    Some("km3"),
                    None,
                    None,
                    Some("Pa"),
                    Some("kPa"),
                    Some("MPa"),
                    Some("GPa"),
                    Some("rad"),
                    None,
                    None,
                    Some("ps"),
                    Some("ns"),
                    None,
                    Some("ms"),
                    Some("pV"),
                    Some("nV"),
                    None,
                    Some("mV"),
                    Some("kV"),
                    Some("MV"),
                    Some("pW"),
                    Some("nW"),
                    None,
                    Some("mW"),
                    Some("kW"),
                    Some("MW"),
                    None,
                    None,
                    None,
                    Some("Bq"),
                    Some("cc"),
                    Some("cd"),
                    None,
                    None,
                    Some("dB"),
                    Some("Gy"),
                    Some("ha"),
                    Some("HP"),
                    Some("in"),
                    Some("KK"),
                    Some("KM"),
                    Some("kt"),
                    Some("lm"),
                    Some("ln"),
                    Some("log"),
                    Some("lx"),
                    Some("mb"),
                    Some("mil"),
                    Some("mol"),
                    Some("PH"),
                    None,
                    Some("PPM"),
                    Some("PR"),
                    Some("sr"),
                    Some("Sv"),
                    Some("Wb"),
                ];
                match SQUARE_UNIT_REST[(c as u32 - 0x3380) as usize] {
                    Some(expansion) => mapped.push_str(expansion),
                    None => mapped.push(c),
                }
            }
            '\u{33ff}' => mapped.push_str("gal"),
            // Superscript digits (1/2/3 live in Latin-1).
            '\u{2070}' => mapped.push('0'),
            '\u{b9}' => mapped.push('1'),
            '\u{b2}' => mapped.push('2'),
            '\u{b3}' => mapped.push('3'),
            '\u{2074}'..='\u{2079}' => {
                mapped.push(char::from_u32(c as u32 - 0x2074 + '4' as u32).unwrap_or(c))
            }
            // Subscript digits.
            '\u{2080}'..='\u{2089}' => {
                mapped.push(char::from_u32(c as u32 - 0x2080 + '0' as u32).unwrap_or(c))
            }
            // Superscript/subscript letters that are ASCII
            // (U+2094 schwa is not, and stays unmapped).
            '\u{2071}' => mapped.push('i'),
            '\u{207f}' => mapped.push('n'),
            '\u{2090}' => mapped.push('a'),
            '\u{2091}' => mapped.push('e'),
            '\u{2092}' => mapped.push('o'),
            '\u{2093}' => mapped.push('x'),
            '\u{2095}' => mapped.push('h'),
            '\u{2096}' => mapped.push('k'),
            '\u{2097}' => mapped.push('l'),
            '\u{2098}' => mapped.push('m'),
            '\u{2099}' => mapped.push('n'),
            '\u{209a}' => mapped.push('p'),
            '\u{209b}' => mapped.push('s'),
            '\u{209c}' => mapped.push('t'),
            // Superscript/subscript plus and equals map
            // to `+`/`=`, valid label characters like
            // their small/fullwidth forms above (the
            // minus neighbours U+207B/U+208B map to
            // U+2212, not `-`, and the parenthesis
            // neighbours are not valid label characters
            // here; all stay unmapped/refused).
            '\u{207a}' | '\u{208a}' => mapped.push('+'),
            '\u{207c}' | '\u{208c}' => mapped.push('='),
            // Roman numerals, capital and small: each
            // expands to its ASCII letter sequence
            // (I..XII, then L/C/D/M; case kept, callers
            // lowercase).
            '\u{2160}'..='\u{217f}' => {
                const ROMAN: [&str; 16] = [
                    "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII", "L",
                    "C", "D", "M",
                ];
                let cp = c as u32;
                let expansion = ROMAN[(cp % 0x10) as usize];
                if cp < 0x2170 {
                    mapped.push_str(expansion);
                } else {
                    mapped.push_str(&expansion.to_ascii_lowercase());
                }
            }
            // Latin ligatures: each expands to its ASCII
            // letter sequence (both st forms to "st").
            '\u{fb00}'..='\u{fb06}' => {
                const LIGATURES: [&str; 7] = ["ff", "fi", "fl", "ffi", "ffl", "st", "st"];
                mapped.push_str(LIGATURES[(c as u32 - 0xfb00) as usize]);
            }
            // Latin digraphs/ligature whose compatibility
            // form is two ASCII letters: IJ, LJ, NJ, and
            // DZ, capital/titlecase/small alike (the
            // caron neighbours U+01C4..=U+01C6 expand to
            // non-ASCII and stay unmapped; case kept,
            // callers lowercase).
            '\u{132}' | '\u{133}' => mapped.push_str("IJ"),
            '\u{1c7}'..='\u{1c9}' => mapped.push_str("LJ"),
            '\u{1ca}'..='\u{1cc}' => mapped.push_str("NJ"),
            '\u{1f1}'..='\u{1f3}' => mapped.push_str("DZ"),
            // Letterlike symbols UTS46 maps to ASCII
            // letters: numero, service mark, telephone
            // sign, trademark, and facsimile sign expand
            // to two-to-three letters; Kelvin sign and
            // information source map to single letters
            // (case kept, callers lowercase).
            '\u{2116}' => mapped.push_str("No"),
            '\u{2120}' => mapped.push_str("SM"),
            '\u{2121}' => mapped.push_str("TEL"),
            '\u{2122}' => mapped.push_str("TM"),
            '\u{212a}' => mapped.push('K'),
            '\u{2139}' => mapped.push('i'),
            '\u{213b}' => mapped.push_str("FAX"),
            // Characters UTS46 maps to nothing (ignored):
            // soft hyphen, combining grapheme joiner,
            // Hangul/Khmer fillers, Mongolian variation
            // selectors and vowel separator, zero-width
            // space, word joiner / invisible operators /
            // format controls, Hangul filler, variation
            // selectors, BOM, halfwidth Hangul filler,
            // shorthand and musical format controls, and
            // the variation-selector supplement. Dropped,
            // so the spelling is the host without them.
            // ZWNJ/ZWJ and the bidi controls are not in
            // this set (context-checked / disallowed) and
            // stay refused by the label rules.
            '\u{ad}'
            | '\u{34f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206a}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0100}'..='\u{e01ef}' => {}
            c => match mathematical_alphanumeric_ascii(c).or_else(|| modifier_letter_ascii(c)) {
                Some(ascii) => mapped.push(ascii),
                None => mapped.push(c),
            },
        }
    }
    if mapped.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ' ' | '#' | '/' | ':' | '<' | '>' | '?' | '@' | '[' | '\\' | ']' | '^' | '|'
            )
    }) {
        return None;
    }
    Some(mapped)
}

/// Loopback in every spelling a user can type: `localhost`
/// and subdomains, the whole 127.0.0.0/8 block, `0.0.0.0`,
/// IPv6 `::1` expanded or compressed, and the IPv4-mapped
/// forms (`::ffff:127.0.0.1`, `::ffff:7f00:1`). Used for the http (not
/// https) bare-host default and the HTTPS-only exemption, so
/// it must not miss a loopback spelling (that would upgrade a
/// local dev server to https and break it) nor claim a public
/// host is local (that would exempt it from HTTPS-only).
pub fn is_local_host(host: &str) -> bool {
    let host = host.trim();
    // IPv6 literals (bracketed or bare) keep their colons;
    // every other spelling is percent/ideographic-decoded
    // first so `%6cocalhost` and `127%2e0.0.1` classify the
    // same as the host they name.
    let decoded;
    let host = if host.contains(':') {
        host.trim_end_matches('.')
    } else {
        decoded = match decode_host_spelling(host) {
            Some(d) => d.to_ascii_lowercase(),
            None => return false,
        };
        decoded.trim_end_matches('.')
    };
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            // std does not call ::ffff:127.0.0.1 loopback,
            // but it connects to loopback all the same.
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
            }
        };
    }
    // inet_aton spellings (127.1, 2130706433, 0x7f000001) are
    // resolved by some resolvers; treat loopback forms as local.
    if let Some(v4) = parse_aton_ipv4(host) {
        return v4.is_loopback() || v4.is_unspecified();
    }
    false
}

/// inet_aton-style IPv4 (`127.1`, `0x7f000001`, `0177.0.0.1`).
/// Shared shape with the engine SSRF guard; kept here so URL
/// classification and the guard agree on hostile spellings.
pub(crate) fn parse_aton_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    let parse_part = |part: &str| -> Option<u32> {
        if part.is_empty() {
            return None;
        }
        let (digits, radix) =
            if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                (hex, 16)
            } else if part.len() > 1 && part.starts_with('0') {
                (part, 8)
            } else {
                (part, 10)
            };
        if digits.is_empty() {
            // WHATWG IPv4 number parser: a bare `0x` is 0
            // (urlpattern's parse_ipv4 does the same), so
            // `0x` is 0.0.0.0 and `127.0x` is 127.0.0.0.
            return if radix == 16 { Some(0) } else { None };
        }
        u32::from_str_radix(digits, radix).ok()
    };
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    if !parts.iter().all(|p| {
        p.bytes().all(|b| b.is_ascii_alphanumeric())
            && p.bytes().next().is_some_and(|b| b.is_ascii_digit())
    }) {
        return None;
    }
    let values: Vec<u32> = parts.iter().map(|p| parse_part(p)).collect::<Option<_>>()?;
    let last_bits = 8 * (4 - values.len() as u32 + 1);
    if values[..values.len() - 1].iter().any(|v| *v > 255)
        || (last_bits < 32 && *values.last().unwrap() >= (1u64 << last_bits) as u32)
    {
        return None;
    }
    let mut addr: u32 = 0;
    for (i, v) in values.iter().enumerate() {
        if i + 1 == values.len() {
            addr |= v;
        } else {
            addr |= v << (24 - 8 * i as u32);
        }
    }
    Some(std::net::Ipv4Addr::from(addr))
}

/// WHATWG URL preprocessing: strip leading/trailing C0 controls
/// and spaces, and remove every ASCII tab/LF/CR anywhere. This
/// is what stops `java\tscript:` or a leading control byte from
/// slipping past scheme checks while a downstream consumer that
/// does strip them sees the dangerous scheme.
pub fn preprocess_url_input(input: &str) -> String {
    let trimmed = input.trim_matches(|c: char| (c as u32) <= 0x20);
    trimmed
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect()
}

/// Host validity for an absolute URL authority: no empty or
/// over-long labels, no leading/trailing hyphen label, no
/// percent/underscore/control/space bytes that resolvers and
/// origin comparisons would interpret differently. The
/// punctuation `+`, `=` and `$` is allowed in labels: none
/// is a WHATWG forbidden host code point, and UTS46 maps
/// their fullwidth/small-form spellings onto them, so
/// refusing them would split one host into two origins.
/// Non-ASCII
/// (IDNA-pending) labels stay allowed as typed, labeled gap.
/// IPv6 literals (containing `:`) must parse as an address.
fn host_is_valid(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.contains(':') {
        return host.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    // WHATWG ends-in-a-number: a last label that is a
    // number (all decimal digits, or a `0x` hex form --
    // a bare `0x` is the number 0) makes the whole host
    // an IPv4 candidate, so `example.123` and
    // `example.0x7f` fail instead of storing as domains
    // with a numeric TLD (urlpattern already refuses
    // them). Hosts reaching here are decoded, lowercased
    // and root-dot-trimmed, and real IPv4/atons forms
    // were canonicalized to dotted decimal above.
    let last = host.rsplit('.').next().unwrap_or(host);
    let ends_in_number = (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
    if ends_in_number && parse_aton_ipv4(host).is_none() {
        return false;
    }
    // Numeric-only hosts must be a real IPv4/atons form, never a
    // partial like 999.1.1.1 that some resolvers reinterpret.
    let numericish = host.split('.').all(|l| {
        !l.is_empty()
            && l.bytes().all(|b| b.is_ascii_alphanumeric())
            && l.bytes().next().is_some_and(|b| b.is_ascii_digit())
    });
    if numericish && parse_aton_ipv4(host).is_none() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '+' | '=' | '$'))
    })
}

/// Canonical stored form of an IP-literal host, so every
/// spelling of one address is one origin: inet_aton forms
/// (`127.1`, `0x7f000001`, `0177.0.0.1`) become dotted
/// decimal and IPv6 forms (`0:0:0:0:0:0:0:1`,
/// `::ffff:7f00:1`) become the std compressed form
/// (`::1`, `::ffff:127.0.0.1`). Non-IP hosts pass through
/// unchanged; out-of-range numeric hosts also pass through
/// so `host_is_valid` refuses them rather than wrapping.
fn canonicalize_ip_host(host: &str) -> String {
    if host.contains(':') {
        if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
            return v6.to_string();
        }
        return host.to_string();
    }
    match parse_aton_ipv4(host) {
        Some(v4) => v4.to_string(),
        None => host.to_string(),
    }
}

/// Recognize dotted decimal IPv4 intent before validating octet values.
fn looks_like_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Does this bare token look like a host (optionally `host:port`,
/// optionally followed by `/path`, `?query` or `#frag`)?
fn looks_like_host(token: &str) -> bool {
    let authority = token.split(['/', '?', '#']).next().unwrap_or("");
    // Userinfo requires an explicit URL. For a bare host, the parser
    // decides whether a port suffix is empty, valid, or malformed.
    if authority.contains('@') {
        return false;
    }
    // A standalone IPv6 literal has already been handled. If the
    // authority still contains a recognizable IPv6 host, it needs
    // URL validation rather than falling through to search.
    if authority.rsplit_once(':').is_some_and(|(host, _)| {
        authority.parse::<std::net::Ipv6Addr>().is_ok()
            || host.parse::<std::net::Ipv6Addr>().is_ok()
    }) {
        return true;
    }
    let host = authority.split(':').next().unwrap_or("");
    let host = host.trim_end_matches('.');
    if is_local_host(host) || looks_like_ipv4(host) {
        return true;
    }
    // A dotted name has an alphabetic suffix or an ASCII IDNA A-label.
    let mut labels = host.split('.');
    let Some(first) = labels.next() else {
        return false;
    };
    let rest: Vec<&str> = labels.collect();
    if rest.is_empty() || first.is_empty() {
        return false;
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_alphanumeric() || c == '-')
    };
    label_ok(first)
        && rest.iter().all(|l| label_ok(l))
        && rest.last().is_some_and(|tld| {
            (tld.len() >= 2 && tld.chars().all(|c| c.is_alphabetic()))
                || (tld.is_ascii() && tld.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("xn--")))
        })
}

/// Percent-encode bytes that must never survive verbatim in a
/// stored/displayed URL component: C0 controls, space, DEL,
/// bidi/format characters (address-bar spoofing) and the
/// HTML-unsafe delimiters. Everything else (including existing
/// percent-escapes and non-ASCII text) is kept as typed.
fn encode_url_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if (c as u32) <= 0x20
            || c == '\u{7f}'
            || matches!(
                c,
                '"' | '<'
                    | '>'
                    | '`'
                    | '\u{ad}'
                    | '\u{61c}'
                    | '\u{180e}'
                    | '\u{200b}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{feff}'
            )
        {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A canonical origin port: decimal digits only, no sign, no
/// leading zeros (`0443`/`+443` are spellings other parsers
/// disagree on, so they are refused rather than repaired).
fn parse_port(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse::<u16>().ok()
}

/// Resolve `.` / `..` segments and guarantee a leading `/`,
/// following the WHATWG path state: an empty segment (from
/// `//` in the path) is a real segment and is preserved --
/// servers route on it, so `//a//b` must not collapse to
/// `/a/b` -- and `..` pops whatever segment precedes it,
/// empty or not. For `file:` URLs a lone drive-letter
/// segment is never popped (WHATWG shorten-path), so
/// `file:///C:/../a` stays on drive C.
fn normalize_path(path: &str, is_file: bool) -> String {
    // Callers always pass an absolute path; the piece before
    // the leading `/` is not a segment, every piece after it
    // is (including the empty piece a trailing `/` leaves).
    let pieces: Vec<&str> = path.split('/').collect();
    let pieces = if pieces.first() == Some(&"") {
        &pieces[1..]
    } else {
        &pieces[..]
    };
    let mut segs: Vec<&str> = Vec::new();
    for (i, seg) in pieces.iter().enumerate() {
        let is_last = i + 1 == pieces.len();
        // Percent-encoded dot segments (%2e, .%2e, %2e., %2e%2e)
        // are dot segments too (WHATWG); leaving them in lets a
        // link escape the directory it appears to stay under
        // when the server decodes them.
        let decoded = seg.to_ascii_lowercase().replace("%2e", ".");
        match decoded.as_str() {
            "." => {
                // A trailing dot segment leaves a trailing
                // slash (`/a/.` -> `/a/`); a mid-path one
                // simply vanishes, empty neighbours included.
                if is_last {
                    segs.push("");
                }
            }
            ".." => {
                let lone_drive = is_file
                    && segs.len() == 1
                    && segs[0].len() == 2
                    && segs[0].as_bytes()[0].is_ascii_alphabetic()
                    && segs[0].as_bytes()[1] == b':';
                if !lone_drive {
                    segs.pop();
                }
                if is_last {
                    segs.push("");
                }
            }
            _ => segs.push(seg),
        }
    }
    let mut out = String::from("/");
    out.push_str(&segs.join("/"));
    encode_url_component(&out)
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    }
}

/// Parse an absolute `scheme://authority/path?query#frag` URL
/// (special schemes other than file also accept any number
/// of authority slashes, including none; `file:` follows
/// its own WHATWG state machine below). Returns None for
/// anything malformed or with an empty host (except
/// `file:`, whose host may be empty).
pub fn parse_absolute(raw: &str) -> Option<ParsedUrl> {
    let cleaned = preprocess_url_input(raw);
    let raw = cleaned.as_str();
    // Special schemes treat backslash as slash (WHATWG): a
    // `https://example.com\@evil.example/` or
    // `https:\\evil.example` must not parse with a host that
    // differs from what a server/resolver sees. The special
    // schemes are ftp/file/http/https/ws/wss; non-special
    // schemes keep backslash as an ordinary character.
    let normalized;
    let raw = {
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with("http:")
            || lower.starts_with("https:")
            || lower.starts_with("file:")
            || lower.starts_with("ws:")
            || lower.starts_with("wss:")
            || lower.starts_with("ftp:")
        {
            normalized = raw.replace('\\', "/");
            &normalized
        } else {
            raw
        }
    };
    let (scheme, rest) = raw.split_once(':')?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return None;
    }
    // Special schemes other than file skip any number of
    // slashes before the authority (WHATWG special
    // authority ignore-slashes; backslashes already became
    // slashes above), so `https:example.com`,
    // `https:/example.com` and `https:///example.com` are
    // the same URL as `https://example.com`, matching
    // urlpattern. File keeps everything after the colon
    // for its own state machine below, and non-special
    // schemes still require `://`; an empty authority
    // after the skipped slashes fails below.
    let rest = if scheme == "file" {
        rest
    } else if matches!(scheme.as_str(), "http" | "https" | "ws" | "wss" | "ftp") {
        rest.trim_start_matches('/')
    } else {
        rest.strip_prefix("//")?
    };
    let (before_frag, fragment) = match rest.split_once('#') {
        Some((a, f)) => (a, Some(encode_url_component(f))),
        None => (rest, None),
    };
    let (before_query, query) = match before_frag.split_once('?') {
        Some((a, q)) => (a, Some(encode_url_component(q))),
        None => (before_frag, None),
    };
    if scheme == "file" {
        // WHATWG file state machine (backslashes already
        // became slashes above): only `//` introduces an
        // authority. One slash, no slash, or a bare
        // relative segment is a local path with an empty
        // host, so `file:/tmp/x`, `file:tmp/x` and
        // `file:///tmp/x` are one URL. A localhost
        // authority is the empty host, never a distinct
        // origin; other hosts (including `sub.localhost`)
        // stay. `|` is the legacy drive-letter colon:
        // `file:C|/x`, `file:/C|/x`, `file:///C|/x` and
        // `file://C|/x` all mean `/C:/x`, as `file://C:/x`
        // already did. A file authority takes no port or
        // userinfo: the host decode below refuses the
        // `:`/`@` spellings instead of dropping them.
        let drive_pipe = |path: &str| -> String {
            let b = path.as_bytes();
            if b.len() >= 3
                && b[0] == b'/'
                && b[1].is_ascii_alphabetic()
                && b[2] == b'|'
                && (b.len() == 3 || b[3] == b'/')
            {
                format!("/{}:{}", &path[1..2], &path[3..])
            } else {
                path.to_string()
            }
        };
        let (host, path) = if let Some(after) = before_query.strip_prefix("//") {
            let (authority, path) = match after.find('/') {
                Some(i) => (&after[..i], &after[i..]),
                None => (after, "/"),
            };
            let drive = authority.len() == 2
                && authority.as_bytes()[0].is_ascii_alphabetic()
                && matches!(authority.as_bytes()[1], b':' | b'|');
            if drive {
                (String::new(), format!("/{}:{path}", &authority[..1]))
            } else if let Some(stripped) = authority.strip_prefix('[') {
                // Bracketed IPv6 file host, canonicalized
                // like any other scheme's; no tail (port).
                let (h, tail) = stripped.split_once(']')?;
                if !tail.is_empty() {
                    return None;
                }
                h.parse::<std::net::Ipv6Addr>().ok()?;
                (
                    canonicalize_ip_host(&h.to_ascii_lowercase()),
                    drive_pipe(path),
                )
            } else {
                let host = canonicalize_ip_host(
                    decode_host_spelling(authority)?
                        .to_lowercase()
                        .trim_end_matches('.'),
                );
                let host = if host == "localhost" {
                    String::new()
                } else {
                    host
                };
                (host, drive_pipe(path))
            }
        } else {
            let path = if before_query.starts_with('/') {
                before_query.to_string()
            } else {
                format!("/{before_query}")
            };
            (String::new(), drive_pipe(&path))
        };
        if !host.is_empty() && !host_is_valid(&host) {
            return None;
        }
        return Some(ParsedUrl {
            scheme,
            host,
            port: None,
            path: normalize_path(&path, true),
            query: query.filter(|q| !q.is_empty()),
            fragment: fragment.filter(|f| !f.is_empty()),
        });
    }
    let (authority, path) = match before_query.find('/') {
        Some(i) => (&before_query[..i], &before_query[i..]),
        None => (before_query, "/"),
    };
    // Strip any userinfo; we never store credentials in history.
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal [::1]:8080
        let (h, tail) = stripped.split_once(']')?;
        h.parse::<std::net::Ipv6Addr>().ok()?;
        let p = match tail.strip_prefix(':') {
            Some("") => None,
            Some(p) => Some(parse_port(p)?),
            None if tail.is_empty() => None,
            None => return None,
        };
        (h.to_ascii_lowercase(), p)
    } else {
        let (h, p) = authority.rsplit_once(':').unwrap_or((authority, ""));
        if h.contains(':') {
            return None;
        }
        let port = if p.is_empty() {
            None
        } else {
            Some(parse_port(p)?)
        };
        (h.to_string(), port)
    };
    // Bracketed IPv6 is already canonicalized below; other
    // hosts percent/ideographic-decode first so every
    // spelling of one host stores as that host.
    let host = if host.contains(':') {
        host
    } else {
        decode_host_spelling(&host)?
    };
    let host = canonicalize_ip_host(host.trim_end_matches('.').to_lowercase().as_str());
    if host.is_empty() && scheme != "file" {
        return None;
    }
    if !host_is_valid(&host) {
        return None;
    }
    // Port 0 is never a connectable origin port.
    if port == Some(0) {
        return None;
    }
    let port = port.filter(|p| Some(*p) != default_port(&scheme));
    Some(ParsedUrl {
        scheme,
        host,
        port,
        path: normalize_path(path, false),
        query: query.filter(|q| !q.is_empty()),
        fragment: fragment.filter(|f| !f.is_empty()),
    })
}

/// The one entry point the address bar uses.
pub fn parse_address(input: &str, engine: SearchEngine) -> Address {
    let cleaned = preprocess_url_input(input);
    let input = cleaned.as_str();
    if input.is_empty() {
        return Address::Internal(InternalPage::Start);
    }
    let lower = input.to_ascii_lowercase();
    if lower == "about:blank" || lower == "about:home" {
        return Address::Internal(InternalPage::Start);
    }
    if let Some(rest) = lower.strip_prefix("crabby://") {
        let name = rest.split(['/', '?', '#']).next().unwrap_or("");
        return match InternalPage::from_name(name) {
            Some(page) => Address::Internal(page),
            None => Address::Invalid {
                input: input.to_string(),
                reason: format!("Unknown internal page: crabby://{name}"),
            },
        };
    }
    if let Some(rest) = lower.strip_prefix("about:") {
        return match InternalPage::from_name(rest) {
            Some(page) => Address::Internal(page),
            None => Address::Invalid {
                input: input.to_string(),
                reason: format!("Unknown internal page: about:{rest}"),
            },
        };
    }
    // Refuse script URLs typed or pasted into the bar.
    for bad in ["javascript:", "vbscript:"] {
        if lower.starts_with(bad) {
            return Address::Invalid {
                input: input.to_string(),
                reason: "Script URLs cannot be opened from the address bar".into(),
            };
        }
    }
    if lower.starts_with("data:") {
        // No comma = no body: not a renderable data page.
        // Whitespace in the metadata is likewise refused
        // rather than trimmed into a mime it did not declare.
        let Some(comma) = lower.find(',') else {
            return Address::Invalid {
                input: input.to_string(),
                reason: "data: URL has no body (missing ',')".into(),
            };
        };
        let meta = &lower[5..comma];
        if meta.chars().any(char::is_whitespace) {
            return Address::Invalid {
                input: input.to_string(),
                reason: "data: URL metadata must not contain whitespace".into(),
            };
        }
        let mime = meta.split(';').next().unwrap_or("");
        return if matches!(
            mime,
            "" | "text/html" | "text/plain" | "application/xhtml+xml"
        ) {
            Address::Data {
                url: input.to_string(),
            }
        } else {
            Address::Invalid {
                input: input.to_string(),
                reason: format!("data:{mime} cannot be rendered; only text/html and text/plain"),
            }
        };
    }
    // Windows drive path typed bare (C:\\Users\\page.html).
    let bytes = input.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        let encoded = input.replace('\\', "/").replace(' ', "%20");
        if let Some(url) = parse_absolute(&format!("file:///{encoded}")) {
            return Address::Web(url);
        }
    }
    let invalid_url = || Address::Invalid {
        input: input.to_string(),
        reason: "That does not look like a valid URL".into(),
    };
    // An unbracketed IPv6 address must be a complete literal.
    // A port or path needs an explicitly bracketed host.
    let bracketed = input
        .parse::<std::net::Ipv6Addr>()
        .ok()
        .map(|_| format!("[{input}]"));
    let ipv6_input = bracketed.as_deref().unwrap_or(input);
    if ipv6_input.starts_with('[') {
        return parse_absolute(&format!("http://{ipv6_input}"))
            .map(Address::Web)
            .unwrap_or_else(invalid_url);
    }
    // Absolute local path -> file:// (spaces percent-encoded).
    if input.starts_with('/') {
        let encoded = input.replace(' ', "%20");
        if let Some(url) = parse_absolute(&format!("file://{encoded}")) {
            return Address::Web(url);
        }
    }
    let has_explicit_authority = input.split_once("://").is_some_and(|(prefix, _)| {
        !prefix.contains(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
    });
    if has_explicit_authority {
        return match parse_absolute(input) {
            Some(url) if matches!(url.scheme.as_str(), "http" | "https" | "file") => {
                Address::Web(url)
            }
            Some(url) => Address::Invalid {
                input: input.to_string(),
                reason: format!("Unsupported scheme: {}", url.scheme),
            },
            None => invalid_url(),
        };
    }
    let has_whitespace = input.contains(char::is_whitespace);
    let scheme = lower.split_once(':').map(|(scheme, _)| scheme);
    if !has_whitespace && matches!(scheme, Some("http" | "https" | "file")) {
        return invalid_url();
    }
    if !has_whitespace && looks_like_host(input) {
        let authority = input.split(['/', '?', '#']).next().unwrap_or("");
        let host_part = authority.split(':').next().unwrap_or("");
        let scheme = if is_local_host(host_part) {
            "http"
        } else {
            "https"
        };
        return parse_absolute(&format!("{scheme}://{input}"))
            .map(Address::Web)
            .unwrap_or_else(invalid_url);
    }
    Address::Search {
        query: input.to_string(),
        url: engine.search_url(input),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omnibox_address_classification() {
        let long_query = "rust browser ".repeat(512) + "engine";
        let long_host = format!("{}.example.com", "a".repeat(64));
        // Expectations follow the browser README and the WHATWG URL rules for
        // hosts, components and preprocessing. Crabby decides which inputs are
        // navigation candidates and which schemes and port spellings it accepts.
        let categories = [
            (
                "Bare domains",
                &[
                    (
                        "example.com",
                        "Web",
                        Some("https://example.com/"),
                        "A conventional dotted hostname gets the default HTTPS scheme.",
                    ),
                    (
                        "www.example.com",
                        "Web",
                        Some("https://www.example.com/"),
                        "A www label is part of the hostname.",
                    ),
                    (
                        "subdomain.example.org",
                        "Web",
                        Some("https://subdomain.example.org/"),
                        "Multiple DNS labels are valid.",
                    ),
                    (
                        "EXAMPLE.COM.",
                        "Web",
                        Some("https://example.com/"),
                        "A DNS root dot and ASCII uppercase normalize to the canonical host.",
                    ),
                    (
                        "foo.bar",
                        "Web",
                        Some("https://foo.bar/"),
                        "A plausible dotted token gets navigation without a suffix lookup.",
                    ),
                ] as &[_],
            ),
            (
                "Ports, paths, queries and fragments",
                &[
                    (
                        "example.com:8080",
                        "Web",
                        Some("https://example.com:8080/"),
                        "8080 is a non-default decimal origin port.",
                    ),
                    (
                        "example.com:443",
                        "Web",
                        Some("https://example.com/"),
                        "443 is the default HTTPS port and normalizes away.",
                    ),
                    (
                        "example.com:65535",
                        "Web",
                        Some("https://example.com:65535/"),
                        "The largest nonzero 16-bit port is valid.",
                    ),
                    (
                        "example.com:/a",
                        "Web",
                        Some("https://example.com/a"),
                        "An empty port means the default, as it does with an explicit scheme.",
                    ),
                    (
                        "example.com/path",
                        "Web",
                        Some("https://example.com/path"),
                        "The slash delimits the host and the path.",
                    ),
                    (
                        "example.com?q=test",
                        "Web",
                        Some("https://example.com/?q=test"),
                        "A query can follow an authority without a path.",
                    ),
                    (
                        "example.com/path#section",
                        "Web",
                        Some("https://example.com/path#section"),
                        "A fragment can follow a path directly.",
                    ),
                    (
                        "example.com#section",
                        "Web",
                        Some("https://example.com/#section"),
                        "A fragment can follow an authority without a path.",
                    ),
                    (
                        "example.com/?next=https://example.org/a",
                        "Web",
                        Some("https://example.com/?next=https://example.org/a"),
                        "A scheme marker within a query belongs to the query value.",
                    ),
                    (
                        "example.com/a@b",
                        "Web",
                        Some("https://example.com/a@b"),
                        "An at-sign in a path is ordinary path text.",
                    ),
                ],
            ),
            (
                "Localhost and IP literals",
                &[
                    (
                        "localhost",
                        "Web",
                        Some("http://localhost/"),
                        "The special-use loopback name gets the local HTTP default.",
                    ),
                    (
                        "localhost:8080",
                        "Web",
                        Some("http://localhost:8080/"),
                        "A development port preserves the loopback HTTP default.",
                    ),
                    (
                        "dev.LOCALHOST",
                        "Web",
                        Some("http://dev.localhost/"),
                        "Names under localhost are covered by the same local policy.",
                    ),
                    (
                        "127.0.0.1",
                        "Web",
                        Some("http://127.0.0.1/"),
                        "An IPv4 loopback literal gets HTTP.",
                    ),
                    (
                        "127.1:8000",
                        "Web",
                        Some("http://127.0.0.1:8000/"),
                        "The loopback shorthand gets HTTP and canonicalizes.",
                    ),
                    (
                        "192.168.1.1:8000",
                        "Web",
                        Some("https://192.168.1.1:8000/"),
                        "Private IPv4 addresses still use Crabby's non-loopback HTTPS default.",
                    ),
                    (
                        "[::1]",
                        "Web",
                        Some("http://[::1]/"),
                        "Brackets delimit an IPv6 URL host.",
                    ),
                    (
                        "[::1]:8080",
                        "Web",
                        Some("http://[::1]:8080/"),
                        "The port is outside the IPv6 brackets.",
                    ),
                    (
                        "[2001:db8::1]:8443",
                        "Web",
                        Some("http://[2001:db8::1]:8443/"),
                        "Bracketed IPv6 retains Crabby's existing implicit HTTP scheme.",
                    ),
                    (
                        "https://[2001:db8::1]:8443/",
                        "Web",
                        Some("https://[2001:db8::1]:8443/"),
                        "An explicit HTTPS URL can use a bracketed IPv6 authority and port.",
                    ),
                    (
                        "::1",
                        "Web",
                        Some("http://[::1]/"),
                        "A standalone IPv6 literal can be bracketed for navigation.",
                    ),
                    (
                        "2001:db8::1:8080",
                        "Web",
                        Some("http://[2001:db8::1:8080]/"),
                        "Without brackets, all groups belong to the valid IPv6 literal.",
                    ),
                ],
            ),
            (
                "Explicit schemes",
                &[
                    (
                        "https://example.com",
                        "Web",
                        Some("https://example.com/"),
                        "The explicit HTTPS scheme is retained.",
                    ),
                    (
                        "HTTP://example.org",
                        "Web",
                        Some("http://example.org/"),
                        "Schemes are case-insensitive and explicit HTTP is retained.",
                    ),
                    (
                        "http://intranet",
                        "Web",
                        Some("http://intranet/"),
                        "An explicit HTTP scheme disambiguates a single-label host.",
                    ),
                    (
                        "about:blank",
                        "Internal",
                        Some("crabby://start"),
                        "Crabby maps this built-in page to its start page.",
                    ),
                    (
                        "crabby://history",
                        "Internal",
                        Some("crabby://history"),
                        "Crabby handles its history URL internally.",
                    ),
                    (
                        "about:unknown",
                        "Invalid",
                        None,
                        "Only known internal page aliases are supported.",
                    ),
                    (
                        "file:///tmp/example.txt",
                        "Web",
                        Some("file:///tmp/example.txt"),
                        "An explicit file URL may have an empty authority.",
                    ),
                    (
                        "/tmp/my file.txt",
                        "Web",
                        Some("file:///tmp/my%20file.txt"),
                        "An absolute local path is disambiguated by its initial slash.",
                    ),
                    (
                        "data:text/plain,hello",
                        "Data",
                        Some("data:text/plain,hello"),
                        "User-typed plain-text data pages are supported.",
                    ),
                    (
                        "ftp://example.com/",
                        "Invalid",
                        None,
                        "A well-formed FTP URL uses an unsupported navigation scheme.",
                    ),
                    (
                        "custom://example.com",
                        "Invalid",
                        None,
                        "An explicit unknown scheme is refused.",
                    ),
                    (
                        "data:text/plain",
                        "Invalid",
                        None,
                        "A data URL requires a comma before the payload.",
                    ),
                ],
            ),
            (
                "Search queries",
                &[
                    (
                        "weather",
                        "Search",
                        Some("weather"),
                        "An unqualified word is usually search intent.",
                    ),
                    (
                        "rust programming",
                        "Search",
                        Some("rust programming"),
                        "Space-separated words form a search query.",
                    ),
                    (
                        "best gaming laptops",
                        "Search",
                        Some("best gaming laptops"),
                        "A natural-language product query is search input.",
                    ),
                    (
                        "what is an IP address",
                        "Search",
                        Some("what is an IP address"),
                        "An IP-related question contains no address to navigate to.",
                    ),
                    (
                        "what is https://example.com",
                        "Search",
                        Some("what is https://example.com"),
                        "A URL mentioned after words does not make the entire input a URL.",
                    ),
                ],
            ),
            (
                "Whitespace",
                &[
                    (
                        "  example.com",
                        "Web",
                        Some("https://example.com/"),
                        "Leading ASCII spaces are trimmed.",
                    ),
                    (
                        "example.com  ",
                        "Web",
                        Some("https://example.com/"),
                        "Trailing ASCII spaces are trimmed.",
                    ),
                    (
                        "  rust  programming  ",
                        "Search",
                        Some("rust  programming"),
                        "Edge spaces are trimmed while internal spaces remain.",
                    ),
                    (
                        "\texample.com\t",
                        "Web",
                        Some("https://example.com/"),
                        "Tabs at either edge are stripped.",
                    ),
                    (
                        "exa\tmple.com",
                        "Web",
                        Some("https://example.com/"),
                        "WHATWG preprocessing removes embedded ASCII tabs.",
                    ),
                    (
                        "example.com/path with spaces",
                        "Search",
                        Some("example.com/path with spaces"),
                        "Spaces in a schemeless address leave it a search query.",
                    ),
                    (
                        "https://example.com/path with spaces",
                        "Web",
                        Some("https://example.com/path%20with%20spaces"),
                        "An explicit scheme permits encoding spaces in the path.",
                    ),
                    (
                        "\t \r\n",
                        "Internal",
                        Some("crabby://start"),
                        "Whitespace-only ASCII input becomes empty and opens Start.",
                    ),
                    (
                        "",
                        "Internal",
                        Some("crabby://start"),
                        "Empty input opens Start.",
                    ),
                    (
                        "\u{a0}example.com\u{a0}",
                        "Search",
                        Some("\u{a0}example.com\u{a0}"),
                        "WHATWG URL preprocessing does not trim non-breaking spaces.",
                    ),
                ],
            ),
            (
                "Unicode",
                &[
                    (
                        "MÜNCHEN.de",
                        "Web",
                        Some("https://münchen.de/"),
                        "An umlaut in a domain is accepted and lowercased.",
                    ),
                    (
                        "café.fr",
                        "Web",
                        Some("https://café.fr/"),
                        "An accented Latin letter is permitted in a label.",
                    ),
                    (
                        "例子.中国",
                        "Web",
                        Some("https://例子.中国/"),
                        "Non-Latin alphabetic labels qualify as a dotted hostname.",
                    ),
                    (
                        "例子.example",
                        "Web",
                        Some("https://例子.example/"),
                        "Mixed scripts across labels are not a classification rejection.",
                    ),
                    (
                        "xn--bcher-kva.de",
                        "Web",
                        Some("https://xn--bcher-kva.de/"),
                        "An ASCII IDNA A-label is preserved as written.",
                    ),
                    (
                        "xn--e1afmkfd.xn--p1ai",
                        "Web",
                        Some("https://xn--e1afmkfd.xn--p1ai/"),
                        "An IDNA A-label can also appear in the final DNS label.",
                    ),
                    (
                        "東京 天気",
                        "Search",
                        Some("東京 天気"),
                        "A Japanese weather query is ordinary search text.",
                    ),
                    (
                        "café",
                        "Search",
                        Some("café"),
                        "A single accented word is still unqualified.",
                    ),
                ],
            ),
            (
                "Ambiguous input",
                &[
                    (
                        "a@b",
                        "Search",
                        Some("a@b"),
                        "A bare at-sign does not imply userinfo in a URL.",
                    ),
                    (
                        "user@example.com",
                        "Search",
                        Some("user@example.com"),
                        "An email-looking token should not navigate to its domain.",
                    ),
                    (
                        "example.com:user@example.org",
                        "Search",
                        Some("example.com:user@example.org"),
                        "A colon before an at-sign does not imply a bare URL authority.",
                    ),
                    (
                        "https://user@example.com/",
                        "Web",
                        Some("https://example.com/"),
                        "An explicit URL may contain userinfo, which is discarded.",
                    ),
                    (
                        "example",
                        "Search",
                        Some("example"),
                        "A single-label name needs an explicit scheme unless it is local.",
                    ),
                    (
                        "localhost test",
                        "Search",
                        Some("localhost test"),
                        "A local name in a phrase does not establish navigation intent.",
                    ),
                    (
                        "time:12:30",
                        "Search",
                        Some("time:12:30"),
                        "Colons alone do not establish an address or supported scheme.",
                    ),
                    (
                        "http: troubleshooting",
                        "Search",
                        Some("http: troubleshooting"),
                        "A scheme name followed by space-separated text can be a search topic.",
                    ),
                    (
                        "custom:example.com",
                        "Search",
                        Some("custom:example.com"),
                        "An unknown colon prefix without an authority marker is search text.",
                    ),
                    (
                        "1.2.3",
                        "Search",
                        Some("1.2.3"),
                        "A short non-loopback numeric token is more plausibly a version.",
                    ),
                    (
                        "bad..example.com",
                        "Search",
                        Some("bad..example.com"),
                        "An empty DNS label prevents a bare token from qualifying as a hostname.",
                    ),
                ],
            ),
            (
                "Malformed and unusual input",
                &[
                    (
                        "https://",
                        "Invalid",
                        None,
                        "An explicit HTTPS URL needs a host.",
                    ),
                    (
                        "https:",
                        "Invalid",
                        None,
                        "A recognized web scheme by itself is incomplete.",
                    ),
                    (
                        "http:/example.com",
                        "Invalid",
                        None,
                        "Crabby requires the authority marker for an explicit web URL.",
                    ),
                    (
                        "file:",
                        "Invalid",
                        None,
                        "A file scheme with no path or authority is incomplete.",
                    ),
                    (
                        "https://bad..example.com",
                        "Invalid",
                        None,
                        "An explicit URL with an empty DNS label must be refused.",
                    ),
                    (
                        "https://exa mple.com/",
                        "Invalid",
                        None,
                        "An embedded space is invalid in an explicit URL authority.",
                    ),
                    (
                        "256.0.0.1",
                        "Invalid",
                        None,
                        "Four decimal components signal IPv4 intent but 256 is not an octet.",
                    ),
                    (
                        "http://999.1.1.1/",
                        "Invalid",
                        None,
                        "An explicit IPv4 URL cannot contain an out-of-range octet.",
                    ),
                    (
                        "[::zz]",
                        "Invalid",
                        None,
                        "IPv6 groups cannot contain non-hexadecimal characters.",
                    ),
                    (
                        "[::1:8080",
                        "Invalid",
                        None,
                        "An IPv6 authority requires a closing bracket.",
                    ),
                    (
                        "::1:65536",
                        "Invalid",
                        None,
                        "The last group is too long for IPv6 and too large for a port.",
                    ),
                    (
                        "2001:db8::1/app",
                        "Invalid",
                        None,
                        "An IPv6 literal followed by a path needs brackets around the host.",
                    ),
                    (
                        "[example.com]",
                        "Invalid",
                        None,
                        "Brackets cannot delimit a DNS name in an IP literal.",
                    ),
                    (
                        "https://[example.com]/",
                        "Invalid",
                        None,
                        "Adding a scheme does not make a bracketed DNS name valid.",
                    ),
                    (
                        "https://2001:db8::1:443/",
                        "Invalid",
                        None,
                        "An IPv6 host in an explicit URL authority must be bracketed.",
                    ),
                    (
                        "example.com:65536",
                        "Invalid",
                        None,
                        "A port above 65535 is unrepresentable.",
                    ),
                    (
                        "example.com:0",
                        "Invalid",
                        None,
                        "Crabby refuses port zero for a connectable origin.",
                    ),
                    (
                        "example.com:abc",
                        "Invalid",
                        None,
                        "A domain followed by a non-decimal port is an invalid address.",
                    ),
                    (
                        "localhost:+8080",
                        "Invalid",
                        None,
                        "Crabby refuses signed ports.",
                    ),
                    (
                        "[::1]:08080",
                        "Invalid",
                        None,
                        "Crabby refuses ports with leading zeros.",
                    ),
                    (
                        "https://exam\u{0}ple.com",
                        "Invalid",
                        None,
                        "An embedded NUL cannot be part of a URL host.",
                    ),
                    (
                        "https://example.com/a\u{1b}b",
                        "Web",
                        Some("https://example.com/a%1Bb"),
                        "An embedded control in a path is percent-encoded.",
                    ),
                    (
                        long_query.as_str(),
                        "Search",
                        Some(long_query.as_str()),
                        "A long multi-word query still follows the classifier's search fallback.",
                    ),
                    (
                        long_host.as_str(),
                        "Invalid",
                        None,
                        "A DNS label over 63 octets cannot be an origin host.",
                    ),
                ],
            ),
        ];

        let mut failures = Vec::new();
        for (category, cases) in categories {
            for &(input, expected_kind, expected_value, reason) in cases {
                let address = parse_address(input, SearchEngine::DuckDuckGo);
                let (actual_kind, actual_value) = match &address {
                    Address::Web(url) => ("Web", Some(url.display())),
                    Address::Internal(page) => ("Internal", Some(page.url().to_owned())),
                    Address::Data { url } => ("Data", Some(url.clone())),
                    Address::Search { query, .. } => ("Search", Some(query.clone())),
                    Address::Invalid { .. } => ("Invalid", None),
                };
                if (actual_kind, actual_value.as_deref()) != (expected_kind, expected_value) {
                    failures.push(format!(
                        "{category}, input {input:?}: expected {expected_kind} {expected_value:?}, got {address:?}. {reason}"
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    fn web(input: &str) -> ParsedUrl {
        match parse_address(input, SearchEngine::DuckDuckGo) {
            Address::Web(u) => u,
            other => panic!("expected web for {input:?}, got {other:?}"),
        }
    }

    #[test]
    fn bare_domain_gets_https_and_root_path() {
        let u = web("example.com");
        assert_eq!(u.display(), "https://example.com/");
        assert!(u.is_secure());
        assert_eq!(u.host_label(), "example.com");
    }

    #[test]
    fn www_stripped_only_in_label() {
        let u = web("www.CrabbyFiles.com/download");
        assert_eq!(u.host, "www.crabbyfiles.com");
        assert_eq!(u.host_label(), "crabbyfiles.com");
        assert_eq!(u.path, "/download");
    }

    #[test]
    fn localhost_and_ips_use_http_and_keep_port() {
        assert_eq!(
            web("localhost:8080/app").display(),
            "http://localhost:8080/app"
        );
        assert_eq!(web("127.0.0.1:3000").display(), "http://127.0.0.1:3000/");
        assert!(web("localhost").is_local());
    }

    #[test]
    fn default_ports_stripped_custom_kept() {
        assert_eq!(
            web("https://example.com:443/a").display(),
            "https://example.com/a"
        );
        assert_eq!(
            web("http://example.com:80/a").display(),
            "http://example.com/a"
        );
        assert_eq!(web("https://example.com:8443/").port, Some(8443));
    }

    #[test]
    fn dot_segments_resolved() {
        assert_eq!(web("example.com/a/b/../c/./d").path, "/a/c/d");
        assert_eq!(web("example.com/a/..").path, "/");
        assert_eq!(web("example.com/dir/").path, "/dir/");
    }

    #[test]
    fn query_and_fragment_preserved_userinfo_dropped() {
        let u = web("https://user:secret@example.com/p?q=rust+browser#top");
        assert_eq!(u.display(), "https://example.com/p?q=rust+browser#top");
    }

    #[test]
    fn spaces_and_single_words_are_searches() {
        match parse_address("rust browser engine", SearchEngine::DuckDuckGo) {
            Address::Search { query, url } => {
                assert_eq!(query, "rust browser engine");
                assert_eq!(
                    url.display(),
                    "https://duckduckgo.com/?q=rust+browser+engine"
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse_address("crabbyfiles", SearchEngine::Google),
            Address::Search { .. }
        ));
        // "file.txt" has a dot but is not a plausible host (txt TLD is
        // alphabetic, so it IS treated as a host — same as mainstream
        // browsers; a version number is not).
        assert!(matches!(
            parse_address("1.2.3", SearchEngine::Bing),
            Address::Search { .. }
        ));
    }

    #[test]
    fn internal_pages() {
        assert_eq!(
            parse_address("crabby://history", SearchEngine::DuckDuckGo),
            Address::Internal(InternalPage::History)
        );
        assert_eq!(
            parse_address("about:blank", SearchEngine::DuckDuckGo),
            Address::Internal(InternalPage::Start)
        );
        assert_eq!(
            parse_address("  ", SearchEngine::DuckDuckGo),
            Address::Internal(InternalPage::Start)
        );
        assert!(matches!(
            parse_address("crabby://nope", SearchEngine::DuckDuckGo),
            Address::Invalid { .. }
        ));
        assert_eq!(
            parse_address("crabby://reading-list", SearchEngine::DuckDuckGo),
            Address::Internal(InternalPage::ReadingList)
        );
        assert_eq!(InternalPage::ReadingList.url(), "crabby://reading-list");
        assert_eq!(InternalPage::all().len(), 8);
        for page in InternalPage::all() {
            assert_eq!(
                parse_address(page.url(), SearchEngine::DuckDuckGo),
                Address::Internal(page),
                "{}",
                page.url()
            );
        }
    }

    #[test]
    fn dangerous_schemes_refused() {
        for bad in [
            "javascript:alert(1)",
            "data:image/png;base64,xx",
            "vbscript:x",
        ] {
            assert!(
                matches!(
                    parse_address(bad, SearchEngine::DuckDuckGo),
                    Address::Invalid { .. }
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            parse_address("chrome://settings", SearchEngine::DuckDuckGo),
            Address::Invalid { .. }
        ));
    }

    #[test]
    fn data_and_file_paths_from_address_bar() {
        assert!(matches!(
            parse_address("data:text/html,<h1>Hi</h1>", SearchEngine::DuckDuckGo),
            Address::Data { .. }
        ));
        assert_eq!(
            web("/home/user/my page.html").display(),
            "file:///home/user/my%20page.html"
        );
    }

    #[test]
    fn windows_file_urls_parse_as_local_drive_paths() {
        for raw in [
            "file://C:\\Users\\test\\page.html",
            "file://C:/Users/test/page.html",
            "file:///C:/Users/test/page.html",
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, "", "{raw}");
            assert_eq!(u.path, "/C:/Users/test/page.html", "{raw}");
        }
        let remote = parse_absolute("file://evil.example/etc/passwd").unwrap();
        assert_eq!(remote.host, "evil.example");
    }

    #[test]
    fn chief0941_empty_path_segments_are_preserved() {
        // WHATWG path state: an empty segment (from `//` in
        // the path) is a real segment, not noise to collapse.
        // Servers route on it, so `//a//b` and `/a/b` are
        // different URLs; collapsing silently retargets the
        // request (and every cache/cookie/history key derived
        // from the stored URL). Expected values cross-checked
        // against node's WHATWG URL implementation.
        for (raw, path) in [
            ("https://example.com//a//b", "//a//b"),
            ("https://example.com/a//", "/a//"),
            ("https://example.com///", "///"),
            ("https://example.com/a///b///", "/a///b///"),
            // Dot segments interact with the empty segment:
            // `..` pops the empty segment, not `a`, and `.`
            // leaves it in place.
            ("https://example.com/a//../b", "/a/b"),
            ("https://example.com/a//./b", "/a//b"),
            ("https://example.com//../a", "/a"),
            ("https://example.com//./a", "//a"),
            ("https://example.com/a//..", "/a/"),
            ("https://example.com/a//.", "/a//"),
            ("https://example.com/a//%2e%2e/b", "/a/b"),
            ("file:///a//b", "/a//b"),
            ("file:////a//b", "//a//b"),
            ("file:///C:/a//b", "/C:/a//b"),
            // WHATWG shorten-path: a lone file drive letter
            // is never popped by `..` (https has no such
            // protection, so the same path there loses it).
            ("file:///C:/../a", "/C:/a"),
            ("file:///C:/a/../../b", "/C:/b"),
            ("file:///C:/..", "/C:/"),
            ("https://example.com/C:/../a", "/a"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.path, path, "{raw}");
            // The stored form must re-parse to itself.
            assert_eq!(parse_absolute(&u.display()).unwrap(), u, "{raw}");
        }
    }

    #[test]
    fn leap2_ipv6_origin_brackets_and_bare_host() {
        let u = parse_absolute("http://[::1]:8080/app").unwrap();
        assert_eq!(u.display(), "http://[::1]:8080/app");
        assert_eq!(u.origin(), "http://[::1]:8080");
        assert!(u.is_local());
        // Display must re-parse to the same origin.
        assert_eq!(parse_absolute(&u.display()).unwrap(), u);
        assert_eq!(web("[::1]:3000/x").display(), "http://[::1]:3000/x");
        assert_eq!(
            parse_absolute("https://[2001:db8::1]/").unwrap().origin(),
            "https://[2001:db8::1]"
        );
    }

    #[test]
    fn leap2_hostile_url_spellings() {
        // Tab/control smuggling cannot hide a script scheme.
        for bad in [
            "java\tscript:alert(1)",
            "\u{1}javascript:alert(1)",
            " javascript:x",
        ] {
            assert!(
                matches!(
                    parse_address(bad, SearchEngine::DuckDuckGo),
                    Address::Invalid { .. }
                ),
                "{bad:?}"
            );
        }
        // Backslash authority confusion resolves to the real host.
        assert_eq!(
            web("https://example.com\\@evil.example/").host,
            "example.com"
        );
        assert_eq!(
            parse_absolute("https:\\\\evil.example/x").unwrap().host,
            "evil.example"
        );
        // Percent-encoded dot segments resolve.
        assert_eq!(web("example.com/a/b/%2e%2e/c").path, "/a/c");
        assert_eq!(web("example.com/a/%2E/b").path, "/a/b");
        // Invalid hosts / ports refused, not searched or fetched.
        for bad in [
            "https://exa mple.com/",
            "https://-bad-.example/",
            "https://a..b.example/",
            "https://example.com:0/",
            "https://999.1.1.1/",
            "1http://example.com/",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
        // Loopback spellings are local (http, no https upgrade).
        assert_eq!(web("127.1:8080/").display(), "http://127.0.0.1:8080/");
        assert!(is_local_host("foo.localhost"));
        assert!(is_local_host("127.5.0.9"));
        assert!(!is_local_host("example.com"));
        assert!(!is_local_host("192.168.1.1"));
        // Bare Windows drive path.
        assert_eq!(
            web("C:\\Users\\test\\page.html").display(),
            "file:///C:/Users/test/page.html"
        );
    }

    #[test]
    fn special_scheme_backslash_normalization_covers_ws_wss_ftp() {
        // WHATWG special schemes are ftp/file/http/https/ws/wss:
        // backslash is a slash for all of them, so authority
        // confusion spellings must resolve to the real host,
        // exactly as they already do for http/https/file.
        for scheme in ["ws", "wss", "ftp"] {
            assert_eq!(
                parse_absolute(&format!("{scheme}://example.com\\@evil.example/"))
                    .unwrap_or_else(|| panic!("{scheme} authority confusion"))
                    .host,
                "example.com",
                "{scheme}"
            );
            assert_eq!(
                parse_absolute(&format!("{scheme}:\\\\evil.example/x"))
                    .unwrap_or_else(|| panic!("{scheme} backslash authority"))
                    .host,
                "evil.example",
                "{scheme}"
            );
            assert_eq!(
                parse_absolute(&format!("{scheme}://example.com\\pub\\file"))
                    .unwrap_or_else(|| panic!("{scheme} backslash path"))
                    .path,
                "/pub/file",
                "{scheme}"
            );
        }
        // Scheme matching for the gate is case-insensitive.
        assert_eq!(
            parse_absolute("WS:\\\\evil.example/x").unwrap().host,
            "evil.example"
        );
        // Non-special schemes keep backslash as an ordinary
        // character: no authority is conjured out of `:\\`.
        assert!(parse_absolute("custom:\\\\evil.example/x").is_none());
    }

    #[test]
    fn percent_encoding() {
        assert_eq!(percent_encode("a b&c=d"), "a+b%26c%3Dd");
        assert_eq!(percent_encode("café"), "caf%C3%A9");
    }

    #[test]
    fn chief0025_url_canonicalization_hostile() {
        // Control/bidi/space bytes in path/query/fragment must
        // not survive into the stored/displayed URL (profile
        // line injection + address-bar spoofing); the result
        // must re-parse to itself.
        let u = parse_absolute("https://example.com/a\u{1b}b?x=\u{202e}y#z w").unwrap();
        let shown = u.display();
        assert!(
            !shown
                .chars()
                .any(|c| c.is_control() || c == '\u{202e}' || c == ' '),
            "{shown:?}"
        );
        assert_eq!(parse_absolute(&shown).unwrap(), u);
        // Non-canonical ports are refused, not repaired; an
        // empty port is the WHATWG spelling of the default.
        for bad in [
            "https://example.com:+443/",
            "https://example.com:0443/",
            "https://example.com:08080/",
            "http://[::1]:+80/",
            "http://[::1]:080/",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
        assert_eq!(
            parse_absolute("https://example.com:/a").unwrap().display(),
            "https://example.com/a"
        );
        // A data: URL without the comma has no body: invalid,
        // not a renderable page. With the comma it is fine.
        assert!(matches!(
            parse_address("data:text/html", SearchEngine::DuckDuckGo),
            Address::Invalid { .. }
        ));
        assert!(matches!(
            parse_address("data:text/plain;charset=utf-8", SearchEngine::DuckDuckGo),
            Address::Invalid { .. }
        ));
        assert!(matches!(
            parse_address("data:text/html,hi", SearchEngine::DuckDuckGo),
            Address::Data { .. }
        ));
        // A host-shaped token with an unusable port is an
        // invalid URL, not a search query sent to a search
        // engine (which would leak the typed host).
        for bad in ["example.com:99999", "example.com:0", "example.com:+443"] {
            assert!(
                matches!(
                    parse_address(bad, SearchEngine::DuckDuckGo),
                    Address::Invalid { .. }
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn ip_literal_hosts_canonicalize_and_mapped_loopback_is_local() {
        // inet_aton spellings of one address are one origin:
        // the stored host/display must be dotted decimal, not
        // whichever spelling was typed.
        for raw in [
            "http://127.1/app",
            "http://0x7f000001/app",
            "http://0x7f.1/app",
            "http://0177.0.0.1/app",
            "http://2130706433/app",
            "http://127.0.0.1/app",
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, "127.0.0.1", "{raw}");
            assert_eq!(u.display(), "http://127.0.0.1/app", "{raw}");
            assert!(u.is_local(), "{raw}");
        }
        assert_eq!(
            parse_absolute("http://127.1:8080/").unwrap(),
            parse_absolute("http://127.0.0.1:8080/").unwrap()
        );
        assert_eq!(web("127.1:8080/").display(), "http://127.0.0.1:8080/");
        // Public aton forms canonicalize too, without
        // becoming local.
        let public = parse_absolute("http://0x08080808/").unwrap();
        assert_eq!(public.host, "8.8.8.8");
        assert!(!public.is_local());
        assert_eq!(
            parse_absolute("http://192.168.257/").unwrap().host,
            "192.168.1.1"
        );
        assert_eq!(parse_absolute("http://123/").unwrap().host, "0.0.0.123");
        // Expanded / zero-padded IPv6 compresses to one form.
        let v6 = parse_absolute("http://[0:0:0:0:0:0:0:1]:8080/app").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.display(), "http://[::1]:8080/app");
        assert!(v6.is_local());
        let v6_public =
            parse_absolute("https://[2001:0DB8:0000:0000:0000:0000:0000:0001]/").unwrap();
        assert_eq!(v6_public.host, "2001:db8::1");
        assert!(!v6_public.is_local());
        // IPv4-mapped loopback is loopback in every spelling,
        // and all spellings store as the same host.
        for raw in [
            "http://[::ffff:127.0.0.1]/app",
            "http://[::ffff:7f00:1]/app",
            "http://[0:0:0:0:0:ffff:7f00:0001]/app",
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, "::ffff:127.0.0.1", "{raw}");
            assert_eq!(u.display(), "http://[::ffff:127.0.0.1]/app", "{raw}");
            assert!(u.is_local(), "{raw}");
        }
        assert!(is_local_host("::ffff:127.0.0.1"));
        assert!(is_local_host("[::ffff:7f00:1]"));
        assert!(is_local_host("::ffff:0.0.0.0"));
        assert_eq!(
            web("[::ffff:127.0.0.1]:3000/x").display(),
            "http://[::ffff:127.0.0.1]:3000/x"
        );
        assert!(web("[::ffff:127.0.0.1]:3000/x").is_local());
        // Mapped public addresses stay public.
        let mapped_public = parse_absolute("http://[::ffff:8.8.8.8]/").unwrap();
        assert_eq!(mapped_public.host, "::ffff:8.8.8.8");
        assert!(!mapped_public.is_local());
        assert!(!is_local_host("::ffff:8.8.8.8"));
        // file:// IP hosts canonicalize the same way.
        assert_eq!(
            parse_absolute("file://127.1/share").unwrap().host,
            "127.0.0.1"
        );
        // Out-of-range numeric hosts are still refused, not
        // wrapped into a different address.
        for bad in [
            "http://999.1.1.1/",
            "http://0x100000000/",
            "http://127.16777216/",
            "http://[::ffff:999.1.1.1]/",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn percent_and_ideographic_dot_hosts_canonicalize() {
        // WHATWG host parsing percent-decodes and maps
        // ideographic dots before IDNA/IP parsing (urlpattern
        // already does), so these spellings are the same host
        // as the plain form, not a different origin / refusal.
        for (raw, host, display) in [
            (
                "https://%65xample.com/a",
                "example.com",
                "https://example.com/a",
            ),
            (
                "https://%45XAMPLE.com/a",
                "example.com",
                "https://example.com/a",
            ),
            (
                "https://example%2ecom/a",
                "example.com",
                "https://example.com/a",
            ),
            (
                "https://example\u{3002}com/a",
                "example.com",
                "https://example.com/a",
            ),
            (
                "https://example\u{ff0e}com/a",
                "example.com",
                "https://example.com/a",
            ),
            (
                "https://example\u{ff61}com/a",
                "example.com",
                "https://example.com/a",
            ),
            (
                "https://m%C3%BCnchen.de/a",
                "m\u{fc}nchen.de",
                "https://m\u{fc}nchen.de/a",
            ),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
            assert_eq!(u.display(), display, "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Encoded loopback is loopback, in every spelling, and
        // stores as the canonical address.
        for raw in [
            "http://%31%32%37.0.0.1/app",
            "http://127%2e0%2e0%2e1/app",
            "http://127\u{3002}0\u{3002}0\u{3002}1/app",
            "http://%31%32%37%2e1/app",
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, "127.0.0.1", "{raw}");
            assert_eq!(u.display(), "http://127.0.0.1/app", "{raw}");
            assert!(u.is_local(), "{raw}");
        }
        assert!(is_local_host("%6cocalhost"));
        assert!(is_local_host("dev%2elocalhost"));
        assert!(is_local_host("localhost\u{3002}"));
        assert!(is_local_host("%31%32%37.0.0.1"));
        assert!(!is_local_host("%65xample.com"));
        assert_eq!(
            web("%6cocalhost:8080/app").display(),
            "http://localhost:8080/app"
        );
        // file:// hosts decode the same way.
        assert_eq!(
            parse_absolute("file://127%2e1/share").unwrap().host,
            "127.0.0.1"
        );
        // A decoded localhost file host canonicalizes to
        // the empty host (WHATWG file host state).
        assert_eq!(parse_absolute("file://%6cocalhost/share").unwrap().host, "");
        assert_eq!(
            parse_absolute("file://localhost\u{3002}/share")
                .unwrap()
                .host,
            ""
        );
        // Decoding happens once and never conjures authority
        // structure: encoded slash/@/colon/brackets/space/NUL,
        // malformed escapes, non-UTF-8, and double-encoding
        // are refused, not reinterpreted.
        for bad in [
            "https://example%2f.com/",
            "https://example%40evil.example/",
            "https://example%3a8080/",
            "https://%5b::1%5d/",
            "https://exa%20mple.com/",
            "https://exa%00mple.com/",
            "https://exa%zzmple.com/",
            "https://example.com%/",
            "https://%ff.com/",
            "https://%2565xample.com/",
            "https://%3a%3a1/",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
        assert!(!is_local_host("%zzlocalhost"));
        assert!(!is_local_host("%3a%3a1"));
        // Bracketed IPv6 classification is untouched.
        assert!(is_local_host("[::ffff:7f00:1]"));
        assert!(is_local_host("::ffff:127.0.0.1"));
    }

    #[test]
    fn special_scheme_authority_slashes_are_ignored() {
        // WHATWG special-authority-ignore-slashes: for a
        // special scheme other than file, any number of `/`
        // or `\` after the scheme colon is skipped before
        // the authority (urlpattern already parses this
        // way). Every spelling below is the same URL as the
        // canonical `scheme://example.com/a`, not a refusal
        // that downstream host/origin checks would miss.
        for scheme in ["http", "https", "ws", "wss", "ftp"] {
            let canonical = parse_absolute(&format!("{scheme}://example.com/a")).unwrap();
            for raw in [
                format!("{scheme}:example.com/a"),
                format!("{scheme}:/example.com/a"),
                format!("{scheme}:///example.com/a"),
                format!("{scheme}:////example.com/a"),
                format!("{scheme}:\\\\\\example.com/a"),
                format!("{scheme}:/\\/example.com/a"),
            ] {
                assert_eq!(
                    parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}")),
                    canonical,
                    "{raw}"
                );
            }
        }
        // Credentials, port, query and fragment still split
        // after the skipped slashes; userinfo is discarded.
        let u = parse_absolute("https:/user@example.com:8443/a?x=1#frag").unwrap();
        assert_eq!(u.display(), "https://example.com:8443/a?x=1#frag");
        // Loopback spelled this way is still loopback.
        assert!(parse_absolute("http:///127.0.0.1/app").unwrap().is_local());
        assert_eq!(
            parse_absolute("http:localhost:8080/app").unwrap().display(),
            "http://localhost:8080/app"
        );
        // Skipping slashes never conjures a host: an empty
        // authority is still a failure, and non-special
        // schemes gain no authority from a bare colon.
        for bad in [
            "https:",
            "https:/",
            "https:///",
            "https:?q",
            "https:#frag",
            "https://?q",
            "custom:example.com/a",
            "custom:/example.com/a",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn file_scheme_forms_canonicalize_to_empty_host() {
        // WHATWG file state machine (the gap left by the
        // special-authority slash work): `file:` has no
        // required `//`. A single slash, no slash, and a
        // bare relative segment are all the same local path
        // as the `file:///` spelling, so host/origin
        // consumers must not miss the file a WHATWG parser
        // sees -- or see a different one.
        let canonical = parse_absolute("file:///tmp/page.html").unwrap();
        for raw in [
            "file:/tmp/page.html",
            "file:tmp/page.html",
            "file:./tmp/page.html",
            "file:../tmp/page.html",
            "file:\\tmp\\page.html",
            "FILE:/tmp/page.html",
        ] {
            assert_eq!(
                parse_absolute(raw).unwrap_or_else(|| panic!("{raw}")),
                canonical,
                "{raw}"
            );
        }
        assert_eq!(canonical.host, "");
        assert_eq!(canonical.display(), "file:///tmp/page.html");
        // Empty file URL is the root path, query/fragment kept.
        assert_eq!(parse_absolute("file:").unwrap().display(), "file:///");
        assert_eq!(
            parse_absolute("file:?q=1#frag").unwrap().display(),
            "file:///?q=1#frag"
        );
        // A localhost file host is the empty host (every
        // spelling of it), never a distinct origin; other
        // hosts, including subdomains of localhost, stay.
        for raw in [
            "file://localhost/tmp/page.html",
            "file://LOCALHOST/tmp/page.html",
            "file://%6cocalhost/tmp/page.html",
            "file://localhost\u{3002}/tmp/page.html",
        ] {
            assert_eq!(
                parse_absolute(raw).unwrap_or_else(|| panic!("{raw}")),
                canonical,
                "{raw}"
            );
        }
        let remote = parse_absolute("file://sub.localhost/share").unwrap();
        assert_eq!(remote.host, "sub.localhost");
        assert_eq!(
            parse_absolute("file://127.1/share").unwrap().host,
            "127.0.0.1"
        );
        // Bracketed IPv6 file hosts parse and canonicalize
        // like any other scheme's; a port or userinfo in a
        // file authority is refused, never dropped.
        let v6 = parse_absolute("file://[0:0:0:0:0:ffff:7f00:0001]/share").unwrap();
        assert_eq!(v6.host, "::ffff:127.0.0.1");
        assert_eq!(v6.display(), "file://[::ffff:127.0.0.1]/share");
        assert!(v6.is_local());
        // Windows drive letters: `|` is the legacy spelling
        // of the drive colon in every position.
        let drive = parse_absolute("file:///C:/Users/page.html").unwrap();
        for raw in [
            "file:C:/Users/page.html",
            "file:/C:/Users/page.html",
            "file:C|/Users/page.html",
            "file:/C|/Users/page.html",
            "file:///C|/Users/page.html",
            "file://C|/Users/page.html",
            "file://C:/Users/page.html",
        ] {
            assert_eq!(
                parse_absolute(raw).unwrap_or_else(|| panic!("{raw}")),
                drive,
                "{raw}"
            );
        }
        assert_eq!(drive.host, "");
        assert_eq!(drive.path, "/C:/Users/page.html");
        // Refused, not reinterpreted: file ports/userinfo,
        // a percent-encoded drive letter, and a non-letter
        // drive authority.
        for bad in [
            "file://host:123/x",
            "file://localhost:123/x",
            "file://user@host/x",
            "file://[::1]:123/x",
            "file://%43:/x",
            "file://1:/x",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
        // Address-bar policy unchanged (same split as the
        // special-scheme slash work): typed `file:` forms
        // without `://` stay invalid in the omnibox.
        for typed in ["file:", "file:/tmp/page.html", "file:tmp/page.html"] {
            assert!(
                matches!(
                    parse_address(typed, SearchEngine::DuckDuckGo),
                    Address::Invalid { .. }
                ),
                "{typed}"
            );
        }
    }

    #[test]
    fn host_ending_in_number_must_be_ipv4() {
        // WHATWG ends-in-a-number: a host whose last label
        // is a number (decimal, or a 0x hex form) is parsed
        // as IPv4 or the URL fails -- it is never a domain
        // with a numeric TLD. urlpattern's canonicalize_host
        // already refuses these; parse_absolute must not
        // mint an origin a WHATWG consumer rejects (or a
        // resolver reinterprets as an address).
        for bad in [
            "https://example.123/a",
            "https://example.123./a",
            "https://example.1.2/a",
            "https://example.0x7f/a",
            "https://example.0X7F/a",
            "https://example.0x/a",
            "https://example.08/a",
            "http://foo.999/",
            "file://example.123/share",
            // Percent/ideographic spellings decode first,
            // so they cannot smuggle a numeric TLD past.
            "https://example%2e123/a",
            "https://example\u{3002}123/a",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
        assert!(matches!(
            parse_address("https://example.123/a", SearchEngine::DuckDuckGo),
            Address::Invalid { .. }
        ));
        // Empty hex digits are the IPv4 number 0 (WHATWG
        // IPv4 number parser; urlpattern's parse_ipv4 does
        // the same), so these canonicalize, not refuse.
        assert_eq!(parse_absolute("http://0x/").unwrap().host, "0.0.0.0");
        assert!(parse_absolute("http://0x/").unwrap().is_local());
        assert_eq!(parse_absolute("http://127.0x/").unwrap().host, "127.0.0.0");
        // Positive controls: a numeric label that is not
        // last, or a last label that is not a number, is
        // still an ordinary domain; real IPv4/atons forms
        // still canonicalize.
        for (raw, host) in [
            ("https://123.example.com/a", "123.example.com"),
            ("https://example.1a/a", "example.1a"),
            ("https://example.0x1g/a", "example.0x1g"),
            ("http://127.1/a", "127.0.0.1"),
            ("http://0x7f000001/a", "127.0.0.1"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
        }
    }

    #[test]
    fn fullwidth_host_spellings_canonicalize() {
        // WHATWG domain-to-ASCII (UTS46) maps fullwidth
        // ASCII (U+FF01..=U+FF5E) to ASCII before IDNA/IP
        // parsing, like the ideographic dots already
        // handled. A fullwidth spelling is therefore the
        // same host as the plain form, never a distinct
        // origin -- and fullwidth loopback is loopback,
        // not a public domain exempt from local handling.
        for (raw, host) in [
            (
                "https://\u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}.com/a",
                "example.com",
            ),
            (
                "https://\u{ff25}\u{ff38}\u{ff21}\u{ff2d}\u{ff30}\u{ff2c}\u{ff25}.com/a",
                "example.com",
            ),
            ("https://example\u{ff0d}test.com/a", "example-test.com"),
            (
                "https://\u{ff58}\u{ff4e}\u{ff0d}\u{ff0d}bcher-kva.de/a",
                "xn--bcher-kva.de",
            ),
            // Percent-encoded UTF-8 fullwidth decodes, then maps.
            ("https://%ef%bd%85xample.com/a", "example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Fullwidth loopback / localhost canonicalize and
        // classify local in every entry point.
        let v4 = parse_absolute(
            "http://\u{ff11}\u{ff12}\u{ff17}\u{ff0e}\u{ff10}\u{ff0e}\u{ff10}\u{ff0e}\u{ff11}/app",
        )
        .unwrap();
        assert_eq!(v4.host, "127.0.0.1");
        assert!(v4.is_local());
        let local = parse_absolute(
            "http://\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}\u{ff48}\u{ff4f}\u{ff53}\u{ff54}/app",
        )
        .unwrap();
        assert_eq!(local.host, "localhost");
        assert!(local.is_local());
        assert!(is_local_host(
            "\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}\u{ff48}\u{ff4f}\u{ff53}\u{ff54}"
        ));
        assert_eq!(
            web(
                "\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}\u{ff48}\u{ff4f}\u{ff53}\u{ff54}:8080/app"
            )
            .display(),
            "http://localhost:8080/app"
        );
        // A fullwidth localhost file host is the empty host.
        assert_eq!(
            parse_absolute(
                "file://\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}\u{ff48}\u{ff4f}\u{ff53}\u{ff54}/share"
            )
            .unwrap()
            .host,
            ""
        );
        // Mapping happens before the ends-in-a-number rule,
        // so a fullwidth numeric/hex TLD cannot smuggle
        // past it (the previous cycle's rule).
        for bad in [
            "https://example.\u{ff11}\u{ff12}\u{ff13}/a",
            "https://example.\u{ff10}\u{ff58}\u{ff17}\u{ff46}/a",
            // Fullwidth authority structure maps to the
            // forbidden ASCII form and is refused, never
            // reinterpreted as a separator.
            "https://example\u{ff0f}evil.com/a",
            "https://example\u{ff20}evil.com/a",
            "https://example\u{ff1a}8080/a",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn enclosed_and_script_host_spellings_canonicalize() {
        // Next UTS46 class after fullwidth: circled/squared
        // letters and digits and super/subscript forms map
        // to plain ASCII in domain-to-ASCII, so they are
        // the same host as the ASCII spelling, never a
        // distinct origin -- and circled/script loopback
        // is loopback, not a public domain. (Verified
        // against Node's WHATWG URL parser.)
        for (raw, host) in [
            // Circled small / capital letters.
            (
                "https://\u{24d4}\u{24e7}\u{24d0}\u{24dc}\u{24df}\u{24db}\u{24d4}.com/a",
                "example.com",
            ),
            (
                "https://\u{24ba}\u{24cd}\u{24b6}\u{24c2}\u{24c5}\u{24c1}\u{24ba}.com/a",
                "example.com",
            ),
            // Squared capital letters (U+1F130..=U+1F149).
            (
                "https://\u{1f134}\u{1f147}\u{1f130}\u{1f13c}\u{1f13f}\u{1f13b}\u{1f134}.com/a",
                "example.com",
            ),
            // Circled 10/20 expand to two ASCII digits.
            ("https://\u{2469}.example.com/a", "10.example.com"),
            ("https://\u{2473}.example.com/a", "20.example.com"),
            // Subscript / superscript letters in the
            // super/subscript block.
            ("https://\u{2091}xample.com/a", "example.com"),
            (
                "https://\u{2095}\u{2092}\u{209b}\u{209c}.example.com/a",
                "host.example.com",
            ),
            ("https://\u{2071}\u{207f}.example.com/a", "in.example.com"),
            // Percent-encoded UTF-8 circled decodes, then maps.
            ("https://%e2%93%94xample.com/a", "example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Circled, superscript and subscript loopback /
        // localhost canonicalize and classify local in
        // every entry point.
        for raw in [
            "http://\u{2460}\u{2461}\u{2466}.\u{24ea}.\u{24ea}.\u{2460}/app",
            "http://\u{b9}\u{b2}\u{2077}.\u{2070}.\u{2070}.\u{b9}/app",
            "http://\u{2081}\u{2082}\u{2087}.\u{2080}.\u{2080}.\u{2081}/app",
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, "127.0.0.1", "{raw}");
            assert!(u.is_local(), "{raw}");
        }
        let circled_localhost =
            "\u{24db}\u{24de}\u{24d2}\u{24d0}\u{24db}\u{24d7}\u{24de}\u{24e2}\u{24e3}";
        let local = parse_absolute(&format!("http://{circled_localhost}/app")).unwrap();
        assert_eq!(local.host, "localhost");
        assert!(local.is_local());
        assert!(is_local_host(circled_localhost));
        assert!(is_local_host(
            "\u{2460}\u{2461}\u{2466}.\u{24ea}.\u{24ea}.\u{2460}"
        ));
        assert_eq!(
            web(&format!("{circled_localhost}:8080/app")).display(),
            "http://localhost:8080/app"
        );
        // A circled localhost file host is the empty host.
        assert_eq!(
            parse_absolute(&format!("file://{circled_localhost}/share"))
                .unwrap()
                .host,
            ""
        );
        // Mapping happens before the ends-in-a-number
        // rule, so an enclosed/script numeric or hex TLD
        // cannot smuggle past it.
        for bad in [
            "https://example.\u{2460}\u{2461}\u{2462}/a",
            "https://example.\u{b9}\u{b2}\u{b3}/a",
            "https://example.\u{24ea}x\u{2466}f/a",
            "https://example.\u{2469}/a",
            // Parenthesized letters map to "(a)" in UTS46,
            // not plain ASCII, and parentheses are not
            // valid label characters here, so they stay
            // refused by the label rules, never stored
            // as a distinct host. (Superscript plus maps
            // to the valid label character `+` and
            // canonicalizes; see
            // superscript_subscript_plus_equals_host_spellings_canonicalize.)
            "https://\u{249c}.example.com/a",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn circled_numbers_21_to_50_host_spellings_canonicalize() {
        // Circled numbers continue past 20 in two more
        // blocks: U+3251..=U+325F is 21..=35 and
        // U+32B1..=U+32BF is 36..=50. UTS46 maps each to
        // its two ASCII digits in domain-to-ASCII, so
        // they are the same host as the ASCII spelling,
        // never a distinct origin. (Verified against
        // Node's WHATWG URL parser, codepoint by
        // codepoint: every one of the thirty expands.)
        for (range, first) in [(0x3251..=0x325f, 21u32), (0x32b1..=0x32bf, 36)] {
            for (offset, cp) in range.enumerate() {
                let c = char::from_u32(cp).unwrap();
                let raw = format!("https://{c}.example.com/a");
                let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
                assert_eq!(
                    u.host,
                    format!("{}.example.com", first + offset as u32),
                    "{raw}"
                );
                assert!(!u.is_local(), "{raw}");
            }
        }
        // Percent-encoded UTF-8 forms decode, then map
        // (21, 35, 36 and 50: both ends of both blocks).
        for (raw, host) in [
            ("https://%e3%89%91.example.com/a", "21.example.com"),
            ("https://%e3%89%9f.example.com/a", "35.example.com"),
            ("https://%e3%8a%b1.example.com/a", "36.example.com"),
            ("https://%e3%8a%bf.example.com/a", "50.example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
        }
        // Mapping happens before IPv4 parsing, so a
        // circled-number octet is that octet -- including
        // the inet_aton two-part form -- and loopback
        // spelled with one classifies local.
        for (raw, host) in [
            ("http://127.0.0.\u{3251}/app", "127.0.0.21"),
            ("http://127.0.0.\u{32bf}/app", "127.0.0.50"),
            ("http://\u{3251}.0.0.1/app", "21.0.0.1"),
            ("http://\u{32bf}.0.0.1/app", "50.0.0.1"),
            ("http://127.\u{3251}/app", "127.0.0.21"),
            ("http://\u{3251}.1/app", "21.0.0.1"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
        }
        assert!(parse_absolute("http://127.0.0.\u{3251}/app")
            .unwrap()
            .is_local());
        assert!(is_local_host("127.0.0.\u{3251}"));
        // Mapping also happens before the
        // ends-in-a-number rule, so a circled-number TLD
        // cannot smuggle a numeric-ending host past it:
        // `example.21` and `example.12321` are invalid
        // URLs in Node, and so are these spellings.
        for bad in [
            "https://example.\u{3251}/a",
            "https://example.\u{32bf}/a",
            "https://example.123\u{3251}/a",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn squared_abbreviation_host_spellings_canonicalize() {
        // Squared/enclosed Latin abbreviations and the
        // partnership sign expand to plain ASCII letters
        // in UTS46 domain-to-ASCII, so they are the same
        // host as the ASCII spelling, never a distinct
        // origin. (Verified against Node's WHATWG URL
        // parser, codepoint by codepoint: all fifteen
        // expand, plain and percent-encoded, including
        // as the TLD; neighbours U+324F, U+32C0,
        // U+1F12A, U+1F12F, U+1F150, U+1F169, U+1F16D,
        // U+1F18F and U+1F191 stay distinct/punycode
        // there and unmapped here. Parenthesized letters
        // U+1F110..=U+1F129 map to "(a)".."(z)" and
        // digits-with-comma U+1F101..=U+1F10A to
        // "0,"..="9,", non-alphanumeric, so they stay
        // refused by the label rules per policy.)
        for (cp, expansion) in [
            (0x3250, "pte"),
            (0x1f12b, "c"),
            (0x1f12c, "r"),
            (0x1f12d, "cd"),
            (0x1f12e, "wz"),
            (0x1f14a, "hv"),
            (0x1f14b, "mv"),
            (0x1f14c, "sd"),
            (0x1f14d, "ss"),
            (0x1f14e, "ppv"),
            (0x1f14f, "wc"),
            (0x1f16a, "mc"),
            (0x1f16b, "md"),
            (0x1f16c, "mr"),
            (0x1f190, "dj"),
        ] {
            let c = char::from_u32(cp).unwrap();
            let raw = format!("https://{c}.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("{expansion}.example.com"), "{raw}");
            assert!(!u.is_local(), "{raw}");
            // Embedded in a label and as the TLD (letters,
            // so no ends-in-a-number refusal).
            let raw = format!("https://x{c}y.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("x{expansion}y.example.com"), "{raw}");
            let raw = format!("https://example.{c}/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("example.{expansion}"), "{raw}");
        }
        // Percent-encoded UTF-8 decodes, then maps
        // (U+3250, U+1F12E, U+1F14A, U+1F190).
        for (raw, host) in [
            ("https://%e3%89%90.example.com/a", "pte.example.com"),
            ("https://%f0%9f%84%ae.example.com/a", "wz.example.com"),
            ("https://%f0%9f%85%8a.example.com/a", "hv.example.com"),
            ("https://%f0%9f%86%90.example.com/a", "dj.example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
        }
    }

    #[test]
    fn cjk_square_abbreviation_host_spellings_canonicalize() {
        // The enclosed/square Latin abbreviations in the
        // CJK blocks -- U+32CC..=U+32CF (Hg, erg, eV,
        // LTD) and the square unit abbreviations
        // U+3371..=U+337A (hPa, da, AU, bar, oV, pc, dm,
        // dm2, dm3, IU) -- expand to plain ASCII in UTS46
        // domain-to-ASCII, like the squared abbreviations
        // above, so they are the same host as the ASCII
        // spelling, never a distinct origin. (Verified
        // against Node v24's WHATWG URL parser, codepoint
        // by codepoint: all fourteen expand lowercased,
        // plain and percent-encoded, including as the
        // TLD; neighbours U+32CB, U+32D0, U+3370 and
        // U+337B map to non-ASCII there and stay unmapped
        // here.)
        for (cp, expansion) in [
            (0x32cc, "hg"),
            (0x32cd, "erg"),
            (0x32ce, "ev"),
            (0x32cf, "ltd"),
            (0x3371, "hpa"),
            (0x3372, "da"),
            (0x3373, "au"),
            (0x3374, "bar"),
            (0x3375, "ov"),
            (0x3376, "pc"),
            (0x3377, "dm"),
            (0x3378, "dm2"),
            (0x3379, "dm3"),
            (0x337a, "iu"),
        ] {
            let c = char::from_u32(cp).unwrap();
            let raw = format!("https://{c}.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("{expansion}.example.com"), "{raw}");
            assert!(!u.is_local(), "{raw}");
            // Embedded in a label and as the TLD (the
            // dm2/dm3 labels are not all-digit, so no
            // ends-in-a-number refusal).
            let raw = format!("https://x{c}y.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("x{expansion}y.example.com"), "{raw}");
            let raw = format!("https://example.{c}/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("example.{expansion}"), "{raw}");
        }
        // Percent-encoded UTF-8 decodes, then maps
        // (U+32CC, U+3371, U+3378).
        for (raw, host) in [
            ("https://%e3%8b%8c.example.com/a", "hg.example.com"),
            ("https://%e3%8d%b1.example.com/a", "hpa.example.com"),
            ("https://%e3%8d%b8.example.com/a", "dm2.example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
        }
        // Neighbours mapping to non-ASCII stay unmapped,
        // never expanded: they are symbols the label
        // rules refuse, as Node keeps them distinct
        // (punycode) hosts.
        for cp in [0x32cb, 0x32d0, 0x3370, 0x337b] {
            let c = char::from_u32(cp).unwrap();
            assert!(
                parse_absolute(&format!("https://a{c}b.example.com/a")).is_none(),
                "U+{cp:04X}"
            );
        }
    }

    #[test]
    fn square_unit_abbreviation_host_spellings_canonicalize() {
        // The rest of the square unit abbreviations --
        // U+3380..=U+33DD plus U+33FF (gal), continuing
        // the U+3371..=U+337A set above -- expand to
        // plain ASCII letters/digits in UTS46
        // domain-to-ASCII, so each is the same host as
        // its ASCII spelling, never a distinct origin.
        // (Verified against Node v24.22.1's WHATWG URL
        // parser, codepoint by codepoint: all 77 expand
        // lowercased as sole label, embedded, and as
        // the TLD. The in-range forms expanding to
        // non-ASCII (micro/ohm/fraction-slash forms)
        // stay distinct punycode hosts in Node and
        // refused here; U+33C2/U+33C7/U+33D8 expand to
        // dotted forms Node refuses outright, and they
        // stay refused here too -- mapping must never
        // conjure a label boundary.)
        for (cp, expansion) in [
            (0x3380, "pa"),
            (0x3381, "na"),
            (0x3383, "ma"),
            (0x3384, "ka"),
            (0x3385, "kb"),
            (0x3386, "mb"),
            (0x3387, "gb"),
            (0x3388, "cal"),
            (0x3389, "kcal"),
            (0x338a, "pf"),
            (0x338b, "nf"),
            (0x338e, "mg"),
            (0x338f, "kg"),
            (0x3390, "hz"),
            (0x3391, "khz"),
            (0x3392, "mhz"),
            (0x3393, "ghz"),
            (0x3394, "thz"),
            (0x3396, "ml"),
            (0x3397, "dl"),
            (0x3398, "kl"),
            (0x3399, "fm"),
            (0x339a, "nm"),
            (0x339c, "mm"),
            (0x339d, "cm"),
            (0x339e, "km"),
            (0x339f, "mm2"),
            (0x33a0, "cm2"),
            (0x33a1, "m2"),
            (0x33a2, "km2"),
            (0x33a3, "mm3"),
            (0x33a4, "cm3"),
            (0x33a5, "m3"),
            (0x33a6, "km3"),
            (0x33a9, "pa"),
            (0x33aa, "kpa"),
            (0x33ab, "mpa"),
            (0x33ac, "gpa"),
            (0x33ad, "rad"),
            (0x33b0, "ps"),
            (0x33b1, "ns"),
            (0x33b3, "ms"),
            (0x33b4, "pv"),
            (0x33b5, "nv"),
            (0x33b7, "mv"),
            (0x33b8, "kv"),
            (0x33b9, "mv"),
            (0x33ba, "pw"),
            (0x33bb, "nw"),
            (0x33bd, "mw"),
            (0x33be, "kw"),
            (0x33bf, "mw"),
            (0x33c3, "bq"),
            (0x33c4, "cc"),
            (0x33c5, "cd"),
            (0x33c8, "db"),
            (0x33c9, "gy"),
            (0x33ca, "ha"),
            (0x33cb, "hp"),
            (0x33cc, "in"),
            (0x33cd, "kk"),
            (0x33ce, "km"),
            (0x33cf, "kt"),
            (0x33d0, "lm"),
            (0x33d1, "ln"),
            (0x33d2, "log"),
            (0x33d3, "lx"),
            (0x33d4, "mb"),
            (0x33d5, "mil"),
            (0x33d6, "mol"),
            (0x33d7, "ph"),
            (0x33d9, "ppm"),
            (0x33da, "pr"),
            (0x33db, "sr"),
            (0x33dc, "sv"),
            (0x33dd, "wb"),
            (0x33ff, "gal"),
        ] {
            let c = char::from_u32(cp).unwrap();
            let raw = format!("https://{c}.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("{expansion}.example.com"), "{raw}");
            assert!(!u.is_local(), "{raw}");
            let raw = format!("https://x{c}y.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("x{expansion}y.example.com"), "{raw}");
            let raw = format!("https://example.{c}/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("example.{expansion}"), "{raw}");
        }
        // Percent-encoded UTF-8 decodes, then maps
        // (U+3380, U+3390, U+33FF).
        for (raw, host) in [
            ("https://a%e3%8e%80b.example.com/a", "apab.example.com"),
            ("https://%e3%8e%90.example.com/a", "hz.example.com"),
            ("https://a%e3%8f%bfb.example.com/a", "agalb.example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
        }
        // In-range non-ASCII/dotted neighbours and the
        // block neighbours stay unmapped/refused.
        for cp in [
            0x3382, 0x338c, 0x338d, 0x3395, 0x339b, 0x33a7, 0x33a8, 0x33ae, 0x33af, 0x33b2, 0x33b6,
            0x33bc, 0x33c0, 0x33c1, 0x33c2, 0x33c6, 0x33c7, 0x33d8, 0x33de, 0x33fe,
        ] {
            let c = char::from_u32(cp).unwrap();
            assert!(
                parse_absolute(&format!("https://a{c}b.example.com/a")).is_none(),
                "U+{cp:04X}"
            );
        }
    }

    #[test]
    fn latin_digraph_host_spellings_canonicalize() {
        // The Latin digraphs/ligature whose UTS46
        // compatibility form is two plain ASCII letters
        // -- IJ (U+0132/U+0133), LJ (U+01C7..=U+01C9),
        // NJ (U+01CA..=U+01CC), and DZ
        // (U+01F1..=U+01F3), capital/titlecase/small
        // alike -- are the same host as their ASCII
        // spelling, never a distinct origin. (Verified
        // against Node v24.22.1's WHATWG URL parser,
        // codepoint by codepoint: all 11 expand
        // lowercased as sole label, embedded, as the
        // TLD, and percent-encoded. Neighbours such as
        // U+01C4..=U+01C6 (DZ with caron) expand to
        // non-ASCII, stay distinct punycode hosts in
        // Node, and stay unmapped here.)
        for (cp, expansion) in [
            (0x0132, "ij"),
            (0x0133, "ij"),
            (0x01c7, "lj"),
            (0x01c8, "lj"),
            (0x01c9, "lj"),
            (0x01ca, "nj"),
            (0x01cb, "nj"),
            (0x01cc, "nj"),
            (0x01f1, "dz"),
            (0x01f2, "dz"),
            (0x01f3, "dz"),
        ] {
            let c = char::from_u32(cp).unwrap();
            let raw = format!("https://{c}.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("{expansion}.example.com"), "{raw}");
            assert!(!u.is_local(), "{raw}");
            let raw = format!("https://x{c}y.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("x{expansion}y.example.com"), "{raw}");
            let raw = format!("https://example.{c}/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("example.{expansion}"), "{raw}");
        }
        // Percent-encoded UTF-8 decodes, then maps
        // (U+0132, U+01C8, U+01F3).
        for (raw, host) in [
            ("https://a%c4%b2b.example.com/a", "aijb.example.com"),
            ("https://a%c7%88b.example.com/a", "aljb.example.com"),
            ("https://a%c7%b3b.example.com/a", "adzb.example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
        }
        // Non-ASCII neighbours stay unmapped: kept as
        // typed (lowercased), never folded to ASCII.
        // (U+0130 lowercases to i + combining dot and
        // is refused by the label rules, as before.)
        assert!(parse_absolute("https://a\u{130}b.example.com/a").is_none());
        for cp in [
            0x0131, 0x0134, 0x01c4, 0x01c5, 0x01c6, 0x01cd, 0x01f0, 0x01f4,
        ] {
            let c = char::from_u32(cp).unwrap();
            let u = parse_absolute(&format!("https://a{c}b.example.com/a"))
                .unwrap_or_else(|| panic!("U+{cp:04X}"));
            let kept: String = c.to_lowercase().collect();
            assert_eq!(u.host, format!("a{kept}b.example.com"), "U+{cp:04X}");
        }
    }

    #[test]
    fn late_modifier_letter_host_spellings_canonicalize() {
        // The modifier/subscript Latin letters outside
        // the blocks `modifier_letter_ascii` already
        // covers -- subscript j (U+2C7C), modifier
        // capital V (U+2C7D), modifier capitals S/C/F/Q
        // (U+A7F1..=U+A7F4), and modifier small q
        // (U+107A5) -- map to a single plain ASCII
        // letter under UTS46, so they are the same host
        // as the ASCII spelling, never a distinct
        // origin. (Verified against Node v24.22.1's
        // WHATWG URL parser, codepoint by codepoint:
        // all seven map lowercased as sole label,
        // embedded, as the TLD, and percent-encoded.
        // Neighbours such as U+2C7B, U+2C7E, U+A7F5,
        // U+107A4, and U+107A6 map to non-ASCII, stay
        // distinct punycode hosts in Node, and stay
        // unmapped here.)
        for (cp, expansion) in [
            (0x2c7c, "j"),
            (0x2c7d, "v"),
            (0xa7f1, "s"),
            (0xa7f2, "c"),
            (0xa7f3, "f"),
            (0xa7f4, "q"),
            (0x107a5, "q"),
        ] {
            let c = char::from_u32(cp).unwrap();
            let raw = format!("https://{c}.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("{expansion}.example.com"), "{raw}");
            assert!(!u.is_local(), "{raw}");
            let raw = format!("https://x{c}y.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("x{expansion}y.example.com"), "{raw}");
            let raw = format!("https://example.{c}/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("example.{expansion}"), "{raw}");
        }
        // Percent-encoded UTF-8 decodes, then maps
        // (U+2C7C, U+A7F1, U+107A5).
        for (raw, host) in [
            ("https://a%e2%b1%bcb.example.com/a", "ajb.example.com"),
            ("https://a%ea%9f%b1b.example.com/a", "asb.example.com"),
            ("https://a%f0%90%9e%a5b.example.com/a", "aqb.example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
        }
        // Non-ASCII neighbours stay unmapped: kept as
        // typed (lowercased), never folded to ASCII.
        for cp in [0x2c7b, 0x2c7e, 0xa7f5, 0x107a4, 0x107a6] {
            let c = char::from_u32(cp).unwrap();
            let u = parse_absolute(&format!("https://a{c}b.example.com/a"))
                .unwrap_or_else(|| panic!("U+{cp:04X}"));
            let kept: String = c.to_lowercase().collect();
            assert_eq!(u.host, format!("a{kept}b.example.com"), "U+{cp:04X}");
        }
    }

    #[test]
    fn segmented_digit_host_spellings_canonicalize() {
        // Segmented digits (U+1FBF0..=U+1FBF9, the
        // seven-segment display forms) are another digit
        // style UTS46 maps to plain ASCII in
        // domain-to-ASCII, like the circled, super/
        // subscript, and mathematical digits above, so
        // they are the same host as the ASCII spelling,
        // never a distinct origin -- and segmented
        // loopback is loopback, not a public domain.
        // (Verified against Node's WHATWG URL parser,
        // codepoint by codepoint: every one of the ten
        // maps to its digit; the neighbours U+1FBEF and
        // U+1FBFA stay distinct in Node and refused
        // here.)
        for offset in 0..=9u32 {
            let c = char::from_u32(0x1fbf0 + offset).unwrap();
            let raw = format!("https://{c}.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("{offset}.example.com"), "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Percent-encoded UTF-8 forms decode, then map
        // (both ends of the block).
        for (raw, host) in [
            ("https://%f0%9f%af%b0.example.com/a", "0.example.com"),
            ("https://%f0%9f%af%b9.example.com/a", "9.example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
        }
        // Mapping happens before IPv4 parsing, so a
        // segmented octet is that octet -- including the
        // inet_aton two-part form -- and loopback
        // spelled with them classifies local in every
        // entry point.
        for (raw, host) in [
            (
                "http://\u{1fbf1}\u{1fbf2}\u{1fbf7}.\u{1fbf0}.\u{1fbf0}.\u{1fbf1}/app",
                "127.0.0.1",
            ),
            ("http://127.0.0.\u{1fbf1}/app", "127.0.0.1"),
            ("http://127.\u{1fbf1}/app", "127.0.0.1"),
            ("http://\u{1fbf1}.1/app", "1.0.0.1"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
        }
        assert!(parse_absolute("http://127.0.0.\u{1fbf1}/app")
            .unwrap()
            .is_local());
        assert!(is_local_host("127.0.0.\u{1fbf1}"));
        // Mapping also happens before the
        // ends-in-a-number rule, so a segmented-digit
        // TLD cannot smuggle a numeric-ending host past
        // it: `example.1` is an invalid URL in Node, and
        // so is this spelling.
        for bad in [
            "https://example.\u{1fbf1}/a",
            "https://example.123\u{1fbf1}/a",
            // Neighbours of the block map to no digit
            // and stay refused, never a distinct host.
            "https://\u{1fbef}.example.com/a",
            "https://\u{1fbfa}.example.com/a",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn legacy_segmented_alphanumeric_host_spellings_canonicalize() {
        // Legacy segmented letters/digits
        // (U+1CCD6..=U+1CCF9) map to a..=z / 0..=9 in
        // UTS46 domain-to-ASCII, like the U+1FBF0
        // segmented digits above, so they are the same
        // host as the ASCII spelling, never a distinct
        // origin -- and segmented loopback is loopback.
        // (Verified against Node v24's WHATWG URL
        // parser, codepoint by codepoint, plain,
        // embedded, as TLD, and percent-encoded: all 36
        // expand as below; the digit forms as TLD throw
        // there under ends-in-a-number, so they are
        // refused here too. Neighbours U+1CCD5 and
        // U+1CCFA..=U+1CCFC map to non-ASCII and
        // U+1CCFD throws there; all stay refused here.)
        let expansions = b"abcdefghijklmnopqrstuvwxyz0123456789";
        for (offset, &expansion) in expansions.iter().enumerate() {
            let c = char::from_u32(0x1ccd6 + offset as u32).unwrap();
            let expansion = expansion as char;
            let raw = format!("https://{c}.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("{expansion}.example.com"), "{raw}");
            assert!(!u.is_local(), "{raw}");
            let raw = format!("https://x{c}y.example.com/a");
            let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("x{expansion}y.example.com"), "{raw}");
            let raw = format!("https://example.{c}/a");
            if offset < 26 {
                let u = parse_absolute(&raw).unwrap_or_else(|| panic!("{raw}"));
                assert_eq!(u.host, format!("example.{expansion}"), "{raw}");
            } else {
                assert!(parse_absolute(&raw).is_none(), "{raw}");
            }
        }
        // Percent-encoded UTF-8 decodes, then maps
        // (both letter ends, both digit ends).
        for (raw, host) in [
            ("https://%f0%9c%b3%96.example.com/a", "a.example.com"),
            ("https://%f0%9c%b3%af.example.com/a", "z.example.com"),
            ("https://%f0%9c%b3%b0.example.com/a", "0.example.com"),
            ("https://%f0%9c%b3%b9.example.com/a", "9.example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
        }
        // Mapping runs before IPv4 parsing, so legacy
        // segmented loopback classifies local.
        let u =
            parse_absolute("http://\u{1ccf1}\u{1ccf2}\u{1ccf7}.\u{1ccf0}.\u{1ccf0}.\u{1ccf1}/app")
                .unwrap();
        assert_eq!(u.host, "127.0.0.1");
        assert!(u.is_local());
        assert!(is_local_host(
            "\u{1ccf1}\u{1ccf2}\u{1ccf7}.\u{1ccf0}.\u{1ccf0}.\u{1ccf1}"
        ));
        // Neighbours mapping to non-ASCII (or throwing)
        // stay unmapped/refused, never expanded.
        for cp in [0x1ccd5, 0x1ccfa, 0x1ccfb, 0x1ccfc, 0x1ccfd] {
            let c = char::from_u32(cp).unwrap();
            assert!(
                parse_absolute(&format!("https://a{c}b.example.com/a")).is_none(),
                "U+{cp:04X}"
            );
        }
    }

    #[test]
    fn small_hyphen_minus_host_spelling_canonicalizes() {
        // U+FE63 SMALL HYPHEN-MINUS maps to `-` under
        // UTS46 domain-to-ASCII (disallowed_STD3_valid
        // mapping), so it is the same host as the ASCII
        // hyphen spelling, never a distinct origin.
        // (Verified against Node v24's WHATWG URL
        // parser: internal, doubled, in the TLD, as an
        // `xn--` prefix, and percent-encoded UTF-8 all
        // canonicalize as below. Neighbour U+FE64
        // small less-than maps to forbidden `<` and
        // stays refused here; U+FE62 small plus maps
        // to `+` and is covered by the next test.)
        for (raw, host) in [
            ("https://a\u{fe63}b.example.com/a", "a-b.example.com"),
            (
                "https://a\u{fe63}\u{fe63}b.example.com/a",
                "a--b.example.com",
            ),
            (
                "https://my\u{fe63}host.example.com/a",
                "my-host.example.com",
            ),
            ("https://example.c\u{fe63}om/a", "example.c-om"),
            (
                "https://xn\u{fe63}\u{fe63}n3h.example.com/a",
                "xn--n3h.example.com",
            ),
            // Percent-encoded UTF-8 decodes, then maps.
            ("https://a%ef%b9%a3b.example.com/a", "a-b.example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Mapping runs before the label rules, so a
        // leading/trailing small hyphen is a
        // leading/trailing hyphen label and is refused
        // exactly like its ASCII spelling here (Node is
        // laxer about hyphen-edge labels in general).
        for bad in [
            "https://\u{fe63}a.example.com/a",
            "https://a\u{fe63}.example.com/a",
            "https://\u{fe63}.example.com/a",
            // Neighbour maps to forbidden `<`, not `-`.
            "https://a\u{fe64}b.example.com/a",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn small_plus_equals_dollar_host_spellings_canonicalize() {
        // U+FE62 SMALL PLUS SIGN, U+FE66 SMALL EQUALS
        // SIGN and U+FE69 SMALL DOLLAR SIGN map to `+`,
        // `=` and `$` under UTS46 domain-to-ASCII, and
        // none of those is a WHATWG forbidden host code
        // point, so each spelling is the same host as
        // its ASCII form, never a distinct origin.
        // (Verified against Node v24.22.1's WHATWG URL
        // parser: internal, leading, trailing, sole
        // label, in the TLD, and percent-encoded UTF-8
        // all canonicalize as below, as do the plain
        // ASCII and fullwidth spellings. The other
        // small-form punctuation below maps to
        // forbidden host code points -- U+FE5F `#`,
        // U+FE64 `<`, U+FE65 `>`, U+FE68 `\`, U+FE6A
        // `%`, U+FE6B `@`; U+FE67 is unassigned -- and
        // Node throws for every one, so they stay
        // refused here.)
        for (raw, host) in [
            ("https://a\u{fe62}b.example.com/a", "a+b.example.com"),
            ("https://a\u{fe66}b.example.com/a", "a=b.example.com"),
            ("https://a\u{fe69}b.example.com/a", "a$b.example.com"),
            ("https://\u{fe62}a.example.com/a", "+a.example.com"),
            ("https://a\u{fe66}.example.com/a", "a=.example.com"),
            ("https://\u{fe69}.example.com/a", "$.example.com"),
            ("https://example.c\u{fe62}om/a", "example.c+om"),
            // Percent-encoded UTF-8 decodes, then maps.
            ("https://a%ef%b9%a2b.example.com/a", "a+b.example.com"),
            ("https://a%ef%b9%a6b.example.com/a", "a=b.example.com"),
            ("https://a%ef%b9%a9b.example.com/a", "a$b.example.com"),
            // The ASCII and fullwidth spellings are the
            // same hosts, not distinct origins.
            ("https://a+b.example.com/a", "a+b.example.com"),
            ("https://a=b.example.com/a", "a=b.example.com"),
            ("https://a$b.example.com/a", "a$b.example.com"),
            ("https://a\u{ff0b}b.example.com/a", "a+b.example.com"),
            ("https://a\u{ff1d}b.example.com/a", "a=b.example.com"),
            ("https://a\u{ff04}b.example.com/a", "a$b.example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Small-form neighbours mapping to forbidden
        // host code points stay refused, as in Node.
        for bad in [
            "https://a\u{fe5f}b.example.com/a",
            "https://a\u{fe64}b.example.com/a",
            "https://a\u{fe65}b.example.com/a",
            "https://a\u{fe67}b.example.com/a",
            "https://a\u{fe68}b.example.com/a",
            "https://a\u{fe6a}b.example.com/a",
            "https://a\u{fe6b}b.example.com/a",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn superscript_subscript_plus_equals_host_spellings_canonicalize() {
        // U+207A/U+208A superscript/subscript plus and
        // U+207C/U+208C superscript/subscript equals map
        // to `+`/`=` under UTS46 domain-to-ASCII, like
        // the superscript/subscript digits and letters
        // already mapped and the small/fullwidth plus
        // and equals above; neither ASCII form is a
        // WHATWG forbidden host code point, so each
        // spelling is the same host as its ASCII form,
        // never a distinct origin. (Verified against
        // Node v24.22.1's WHATWG URL parser: internal,
        // leading, trailing, sole label, in the TLD,
        // and percent-encoded UTF-8 all canonicalize
        // as below. Neighbours U+207B/U+208B map to
        // U+2212 minus, not ASCII `-`, and
        // U+207D/U+207E/U+208D/U+208E map to
        // parentheses, which are not valid label
        // characters here, so all six stay refused.)
        for (raw, host) in [
            ("https://a\u{207a}b.example.com/a", "a+b.example.com"),
            ("https://a\u{208a}b.example.com/a", "a+b.example.com"),
            ("https://a\u{207c}b.example.com/a", "a=b.example.com"),
            ("https://a\u{208c}b.example.com/a", "a=b.example.com"),
            ("https://\u{207a}a.example.com/a", "+a.example.com"),
            ("https://a\u{208c}.example.com/a", "a=.example.com"),
            ("https://\u{208a}.example.com/a", "+.example.com"),
            ("https://example.c\u{207c}om/a", "example.c=om"),
            // Percent-encoded UTF-8 decodes, then maps.
            ("https://a%e2%81%bab.example.com/a", "a+b.example.com"),
            ("https://a%e2%81%bcb.example.com/a", "a=b.example.com"),
            ("https://a%e2%82%8ab.example.com/a", "a+b.example.com"),
            ("https://a%e2%82%8cb.example.com/a", "a=b.example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Minus/paren neighbours stay refused.
        for bad in [
            "https://a\u{207b}b.example.com/a",
            "https://a\u{208b}b.example.com/a",
            "https://a\u{207d}b.example.com/a",
            "https://a\u{207e}b.example.com/a",
            "https://a\u{208d}b.example.com/a",
            "https://a\u{208e}b.example.com/a",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn mathematical_alphanumeric_host_spellings_canonicalize() {
        // Next UTS46 class after enclosed/script:
        // mathematical alphanumeric letters and digits
        // (U+1D400..=U+1D7FF, bold/italic/script/
        // fraktur/double-struck/sans/monospace) and the
        // letterlike symbols that fill the holes in
        // those alphabets map to plain ASCII in
        // domain-to-ASCII, so they are the same host as
        // the ASCII spelling, never a distinct origin --
        // and mathematical loopback is loopback, not a
        // public domain. (Verified against Node's
        // WHATWG URL parser, codepoint by codepoint.)
        for (raw, host) in [
            // Bold small / capital letters.
            (
                "https://\u{1d41e}\u{1d431}\u{1d41a}\u{1d426}\u{1d429}\u{1d425}\u{1d41e}.com/a",
                "example.com",
            ),
            (
                "https://\u{1d404}\u{1d417}\u{1d400}\u{1d40c}\u{1d40f}\u{1d40b}\u{1d404}.com/a",
                "example.com",
            ),
            // Italic, script (small e is the letterlike
            // U+212F hole-filler), fraktur, double-struck,
            // sans-serif and monospace small letters.
            (
                "https://\u{1d452}\u{1d465}\u{1d44e}\u{1d45a}\u{1d45d}\u{1d459}\u{1d452}.com/a",
                "example.com",
            ),
            (
                "https://\u{212f}\u{1d4cd}\u{1d4b6}\u{1d4c2}\u{1d4c5}\u{1d4c1}\u{212f}.com/a",
                "example.com",
            ),
            (
                "https://\u{1d522}\u{1d535}\u{1d51e}\u{1d52a}\u{1d52d}\u{1d529}\u{1d522}.com/a",
                "example.com",
            ),
            (
                "https://\u{1d556}\u{1d569}\u{1d552}\u{1d55e}\u{1d561}\u{1d55d}\u{1d556}.com/a",
                "example.com",
            ),
            (
                "https://\u{1d5be}\u{1d5d1}\u{1d5ba}\u{1d5c6}\u{1d5c9}\u{1d5c5}\u{1d5be}.com/a",
                "example.com",
            ),
            (
                "https://\u{1d68e}\u{1d6a1}\u{1d68a}\u{1d696}\u{1d699}\u{1d695}\u{1d68e}.com/a",
                "example.com",
            ),
            // Letterlike hole-fillers and double-struck
            // italic singles.
            ("https://\u{2102}.example.com/a", "c.example.com"),
            ("https://\u{210e}.example.com/a", "h.example.com"),
            ("https://\u{2124}.example.com/a", "z.example.com"),
            ("https://\u{2113}.example.com/a", "l.example.com"),
            ("https://\u{2147}.example.com/a", "e.example.com"),
            // Percent-encoded UTF-8 bold decodes, then maps.
            ("https://%f0%9d%90%9e%f0%9d%90%b1ample.com/a", "example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Bold, double-struck and monospace digit
        // loopback / bold localhost canonicalize and
        // classify local in every entry point.
        for raw in [
            "http://\u{1d7cf}\u{1d7d0}\u{1d7d5}.\u{1d7ce}.\u{1d7ce}.\u{1d7cf}/app",
            "http://\u{1d7d9}\u{1d7da}\u{1d7df}.\u{1d7d8}.\u{1d7d8}.\u{1d7d9}/app",
            "http://\u{1d7f7}\u{1d7f8}\u{1d7fd}.\u{1d7f6}.\u{1d7f6}.\u{1d7f7}/app",
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, "127.0.0.1", "{raw}");
            assert!(u.is_local(), "{raw}");
        }
        let bold_localhost =
            "\u{1d425}\u{1d428}\u{1d41c}\u{1d41a}\u{1d425}\u{1d421}\u{1d428}\u{1d42c}\u{1d42d}";
        let local = parse_absolute(&format!("http://{bold_localhost}/app")).unwrap();
        assert_eq!(local.host, "localhost");
        assert!(local.is_local());
        assert!(is_local_host(bold_localhost));
        assert!(is_local_host(
            "\u{1d7cf}\u{1d7d0}\u{1d7d5}.\u{1d7ce}.\u{1d7ce}.\u{1d7cf}"
        ));
        assert_eq!(
            web(&format!("{bold_localhost}:8080/app")).display(),
            "http://localhost:8080/app"
        );
        // A bold localhost file host is the empty host.
        assert_eq!(
            parse_absolute(&format!("file://{bold_localhost}/share"))
                .unwrap()
                .host,
            ""
        );
        // Mapping happens before the ends-in-a-number
        // rule, so a mathematical numeric or hex TLD
        // cannot smuggle past it. The unassigned holes
        // in the mathematical alphabets (italic h,
        // script B) stay refused, never mapped.
        for bad in [
            "https://example.\u{1d7cf}\u{1d7d0}\u{1d7d1}/a",
            "https://example.\u{1d7ce}\u{1d431}\u{1d7d5}\u{1d41f}/a",
            "https://\u{1d455}.example.com/a",
            "https://\u{1d49d}.example.com/a",
        ] {
            assert!(parse_absolute(bad).is_none(), "{bad}");
        }
    }
    #[test]
    fn roman_numeral_host_spellings_canonicalize() {
        // Next UTS46 class after mathematical
        // alphanumerics: Roman numerals
        // (U+2160..=U+217F, capital and small) map to
        // plain ASCII letter sequences in
        // domain-to-ASCII -- several expand to multiple
        // letters (VIII, XII) -- so they are the same
        // host as the ASCII spelling, never a distinct
        // origin, and Roman-spelled localhost is
        // loopback, not a public domain. (Verified
        // against Node's WHATWG URL parser, codepoint
        // by codepoint.)
        for (raw, host) in [
            // Every capital (U+2160..=U+216F) and small
            // (U+2170..=U+217F) numeral, in order.
            ("\u{2160}", "i"),
            ("\u{2161}", "ii"),
            ("\u{2162}", "iii"),
            ("\u{2163}", "iv"),
            ("\u{2164}", "v"),
            ("\u{2165}", "vi"),
            ("\u{2166}", "vii"),
            ("\u{2167}", "viii"),
            ("\u{2168}", "ix"),
            ("\u{2169}", "x"),
            ("\u{216a}", "xi"),
            ("\u{216b}", "xii"),
            ("\u{216c}", "l"),
            ("\u{216d}", "c"),
            ("\u{216e}", "d"),
            ("\u{216f}", "m"),
            ("\u{2170}", "i"),
            ("\u{2171}", "ii"),
            ("\u{2172}", "iii"),
            ("\u{2173}", "iv"),
            ("\u{2174}", "v"),
            ("\u{2175}", "vi"),
            ("\u{2176}", "vii"),
            ("\u{2177}", "viii"),
            ("\u{2178}", "ix"),
            ("\u{2179}", "x"),
            ("\u{217a}", "xi"),
            ("\u{217b}", "xii"),
            ("\u{217c}", "l"),
            ("\u{217d}", "c"),
            ("\u{217e}", "d"),
            ("\u{217f}", "m"),
        ] {
            let u = parse_absolute(&format!("https://{raw}.example.com/a"))
                .unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("{host}.example.com"), "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Multi-letter expansions compose inside a
        // label, mixed with plain ASCII.
        for (raw, host) in [
            (
                "https://\u{216f}\u{216f}\u{2169}\u{2169}\u{2163}.example.com/a",
                "mmxxiv.example.com",
            ),
            (
                "https://chapter\u{2177}.example.com/a",
                "chapterviii.example.com",
            ),
            // Percent-encoded UTF-8 Roman decodes, then maps.
            (
                "https://%e2%85%bcocalhost.example.com/a",
                "localhost.example.com",
            ),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Roman-spelled localhost canonicalizes and
        // classifies local in every entry point.
        let roman_localhost = "\u{217c}ocalhost";
        let local = parse_absolute(&format!("http://{roman_localhost}/app")).unwrap();
        assert_eq!(local.host, "localhost");
        assert!(local.is_local());
        assert!(is_local_host(roman_localhost));
        assert!(is_local_host(&format!("dev.{roman_localhost}")));
        assert_eq!(
            web(&format!("{roman_localhost}:8080/app")).display(),
            "http://localhost:8080/app"
        );
        // A Roman localhost file host is the empty host.
        assert_eq!(
            parse_absolute(&format!("file://{roman_localhost}/share"))
                .unwrap()
                .host,
            ""
        );
    }

    #[test]
    fn latin_ligature_host_spellings_canonicalize() {
        // Next UTS46 class after Roman numerals: the
        // Latin ligatures (U+FB00..=U+FB06, ff/fi/fl/
        // ffi/ffl/long-s-t/st) map to plain ASCII letter
        // sequences in domain-to-ASCII, so they are the
        // same host as the ASCII spelling, never a
        // distinct origin -- and ligature-spelled
        // localhost is loopback, not a public domain.
        // (Verified against Node's WHATWG URL parser,
        // codepoint by codepoint.)
        for (raw, host) in [
            ("\u{fb00}", "ff"),
            ("\u{fb01}", "fi"),
            ("\u{fb02}", "fl"),
            ("\u{fb03}", "ffi"),
            ("\u{fb04}", "ffl"),
            ("\u{fb05}", "st"),
            ("\u{fb06}", "st"),
        ] {
            let u = parse_absolute(&format!("https://{raw}.example.com/a"))
                .unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("{host}.example.com"), "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Expansions compose inside a label, mixed with
        // plain ASCII.
        for (raw, host) in [
            ("https://e\u{fb00}ect.example.com/a", "effect.example.com"),
            ("https://\u{fb01}le.example.com/a", "file.example.com"),
            ("https://o\u{fb03}ce.example.com/a", "office.example.com"),
            ("https://wa\u{fb04}e.example.com/a", "waffle.example.com"),
            // Percent-encoded UTF-8 ligature decodes, then maps.
            ("https://%ef%ac%86.example.com/a", "st.example.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Ligature-spelled localhost (both st forms)
        // canonicalizes and classifies local in every
        // entry point.
        for ligature_localhost in ["localho\u{fb05}", "localho\u{fb06}"] {
            let local = parse_absolute(&format!("http://{ligature_localhost}/app")).unwrap();
            assert_eq!(local.host, "localhost");
            assert!(local.is_local());
            assert!(is_local_host(ligature_localhost));
            assert!(is_local_host(&format!("dev.{ligature_localhost}")));
            assert_eq!(
                web(&format!("{ligature_localhost}:8080/app")).display(),
                "http://localhost:8080/app"
            );
            // A ligature localhost file host is the empty host.
            assert_eq!(
                parse_absolute(&format!("file://{ligature_localhost}/share"))
                    .unwrap()
                    .host,
                ""
            );
        }
    }

    #[test]
    fn modifier_letter_host_spellings_canonicalize() {
        // Next UTS46 class after Latin ligatures: the
        // modifier letters (spacing modifiers, phonetic
        // extension capitals/smalls, and the subscript
        // i/r/u/v) that map to plain ASCII in
        // domain-to-ASCII, so they are the same host as
        // the ASCII spelling, never a distinct origin --
        // and modifier-spelled localhost is loopback, not
        // a public domain. (Verified against Node's
        // WHATWG URL parser, codepoint by codepoint;
        // neighbours such as U+1D2F map to non-ASCII and
        // stay unmapped.)
        for (raw, host) in [
            ("\u{2b0}", "h"),
            ("\u{2b2}", "j"),
            ("\u{2b3}", "r"),
            ("\u{2b7}", "w"),
            ("\u{2b8}", "y"),
            ("\u{2e1}", "l"),
            ("\u{2e2}", "s"),
            ("\u{2e3}", "x"),
            ("\u{1d2c}", "a"),
            ("\u{1d2e}", "b"),
            ("\u{1d30}", "d"),
            ("\u{1d31}", "e"),
            ("\u{1d33}", "g"),
            ("\u{1d34}", "h"),
            ("\u{1d35}", "i"),
            ("\u{1d36}", "j"),
            ("\u{1d37}", "k"),
            ("\u{1d38}", "l"),
            ("\u{1d39}", "m"),
            ("\u{1d3a}", "n"),
            ("\u{1d3c}", "o"),
            ("\u{1d3e}", "p"),
            ("\u{1d3f}", "r"),
            ("\u{1d40}", "t"),
            ("\u{1d41}", "u"),
            ("\u{1d42}", "w"),
            ("\u{1d43}", "a"),
            ("\u{1d47}", "b"),
            ("\u{1d48}", "d"),
            ("\u{1d49}", "e"),
            ("\u{1d4d}", "g"),
            ("\u{1d4f}", "k"),
            ("\u{1d50}", "m"),
            ("\u{1d52}", "o"),
            ("\u{1d56}", "p"),
            ("\u{1d57}", "t"),
            ("\u{1d58}", "u"),
            ("\u{1d5b}", "v"),
            ("\u{1d62}", "i"),
            ("\u{1d63}", "r"),
            ("\u{1d64}", "u"),
            ("\u{1d65}", "v"),
            ("\u{1d9c}", "c"),
            ("\u{1da0}", "f"),
            ("\u{1dbb}", "z"),
        ] {
            let u = parse_absolute(&format!("https://x{raw}y.example.com/a"))
                .unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, format!("x{host}y.example.com"), "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Modifiers compose inside a label, mixed with
        // plain ASCII; percent-encoded UTF-8 decodes,
        // then maps.
        for (raw, host) in [
            ("https://\u{1d31}xample.com/a", "example.com"),
            (
                "https://%cb%a1ocalhost.example.com/a",
                "localhost.example.com",
            ),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // A non-mapping neighbour stays a distinct host,
        // never folded to ASCII.
        assert_eq!(
            parse_absolute("https://\u{1d2f}.example.com/a")
                .unwrap()
                .host,
            "\u{1d2f}.example.com"
        );
        // Mapping happens before the ends-in-a-number
        // rule, so a modifier-x hex TLD cannot smuggle
        // past it.
        assert!(parse_absolute("https://example.0\u{2e3}7f/a").is_none());
        // Fully modifier-spelled localhost canonicalizes
        // and classifies local in every entry point.
        let modifier_localhost =
            "\u{2e1}\u{1d52}\u{1d9c}\u{1d43}\u{2e1}\u{2b0}\u{1d52}\u{2e2}\u{1d57}";
        let local = parse_absolute(&format!("http://{modifier_localhost}/app")).unwrap();
        assert_eq!(local.host, "localhost");
        assert!(local.is_local());
        assert!(is_local_host(modifier_localhost));
        assert!(is_local_host(&format!("dev.{modifier_localhost}")));
        assert_eq!(
            web(&format!("{modifier_localhost}:8080/app")).display(),
            "http://localhost:8080/app"
        );
        // A modifier localhost file host is the empty host.
        assert_eq!(
            parse_absolute(&format!("file://{modifier_localhost}/share"))
                .unwrap()
                .host,
            ""
        );
    }

    #[test]
    fn uts46_ignored_host_characters_canonicalize() {
        // Next UTS46 class after modifier letters: the
        // characters domain-to-ASCII maps to nothing
        // (ignored) -- soft hyphen, combining grapheme
        // joiner, Hangul/Khmer/Mongolian fillers and
        // variation selectors, zero-width space, word
        // joiner and invisible operators, variation
        // selectors (including the supplement), BOM,
        // shorthand/musical format controls. They are
        // the same host as the spelling without them,
        // never a distinct origin or a refusal -- and
        // localhost with one inside is loopback, not a
        // public domain. (Verified against Node's
        // WHATWG URL parser, codepoint by codepoint,
        // in localhost/example/loopback spellings.)
        const IGNORED: &[(u32, u32)] = &[
            (0x00ad, 0x00ad),
            (0x034f, 0x034f),
            (0x115f, 0x1160),
            (0x17b4, 0x17b5),
            (0x180b, 0x180f),
            (0x200b, 0x200b),
            (0x2060, 0x2064),
            (0x206a, 0x206f),
            (0x3164, 0x3164),
            (0xfe00, 0xfe0f),
            (0xfeff, 0xfeff),
            (0xffa0, 0xffa0),
            (0x1bca0, 0x1bca3),
            (0x1d173, 0x1d17a),
            (0xe0100, 0xe01ef),
        ];
        for (first, last) in IGNORED {
            for cp in *first..=*last {
                let raw = char::from_u32(cp).unwrap();
                let u = parse_absolute(&format!("https://x{raw}y.example.com/a"))
                    .unwrap_or_else(|| panic!("U+{cp:04X}"));
                assert_eq!(u.host, "xy.example.com", "U+{cp:04X}");
                assert!(!u.is_local(), "U+{cp:04X}");
            }
        }
        // Ignored characters compose inside a label and
        // at its edges, mixed with plain ASCII;
        // percent-encoded UTF-8 decodes, then drops.
        for (raw, host) in [
            ("https://exam\u{200b}ple.com/a", "example.com"),
            ("https://\u{00ad}example.com/a", "example.com"),
            ("https://example\u{fe0f}.com/a", "example.com"),
            (
                "https://local%c2%adhost.example.com/a",
                "localhost.example.com",
            ),
            ("https://exam%e2%80%8bple.com/a", "example.com"),
            // Loopback digits with an ignored character
            // inside are still the loopback address.
            ("http://127\u{00ad}.0.0.1/a", "127.0.0.1"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
        }
        assert!(parse_absolute("http://127\u{00ad}.0.0.1/a")
            .unwrap()
            .is_local());
        // Neighbours UTS46 does not ignore stay refused
        // or distinct, never silently dropped: ZWNJ/ZWJ
        // are context-checked (Node throws here), and
        // the katakana-hiragana prolonged sound mark is
        // a real label character (Node punycodes it).
        assert!(parse_absolute("https://local\u{200c}host/a").is_none());
        assert!(parse_absolute("https://local\u{200d}host/a").is_none());
        assert_eq!(
            parse_absolute("https://\u{30fc}.example.com/a")
                .unwrap()
                .host,
            "\u{30fc}.example.com"
        );
        // Removal happens before the ends-in-a-number
        // rule, so an ignored character cannot smuggle
        // a hex TLD past it.
        assert!(parse_absolute("https://example.0x7f\u{00ad}/a").is_none());
        // Localhost with ignored characters inside
        // canonicalizes and classifies local in every
        // entry point.
        let ignored_localhost = "local\u{00ad}h\u{200b}ost";
        let local = parse_absolute(&format!("http://{ignored_localhost}/app")).unwrap();
        assert_eq!(local.host, "localhost");
        assert!(local.is_local());
        assert!(is_local_host(ignored_localhost));
        assert!(is_local_host(&format!("dev.{ignored_localhost}")));
        assert_eq!(
            web(&format!("{ignored_localhost}:8080/app")).display(),
            "http://localhost:8080/app"
        );
        // An ignored-character localhost file host is
        // the empty host.
        assert_eq!(
            parse_absolute(&format!("file://{ignored_localhost}/share"))
                .unwrap()
                .host,
            ""
        );
    }

    #[test]
    fn letterlike_ascii_expansion_host_spellings_canonicalize() {
        // Next UTS46 class after the ignored characters:
        // the letterlike symbols (U+2100 block) that
        // domain-to-ASCII maps to plain ASCII letters --
        // the multi-letter forms numero/trademark/service
        // mark/telephone/facsimile sign expanding to two
        // or three letters, plus Kelvin sign and
        // information source mapping to single letters
        // the mathematical hole-filler table missed.
        // They are the same host as the plain spelling,
        // never a distinct origin. (Verified against
        // Node's WHATWG URL parser: a<cp>b.com for every
        // codepoint U+2100..=U+214F.)
        for (raw, host) in [
            ("https://\u{2116}.example.com/a", "no.example.com"),
            ("https://exam\u{2116}ple.com/a", "examnople.com"),
            ("https://\u{2120}.example.com/a", "sm.example.com"),
            ("https://\u{2121}.example.com/a", "tel.example.com"),
            ("https://\u{2122}.example.com/a", "tm.example.com"),
            ("https://exam\u{212a}ple.com/a", "examkple.com"),
            ("https://exam\u{2139}ple.com/a", "examiple.com"),
            ("https://\u{213b}.example.com/a", "fax.example.com"),
            // Percent-encoded UTF-8 decodes, then expands.
            ("https://exam%e2%84%a2ple.com/a", "examtmple.com"),
            // Expansions compose with the earlier maps.
            ("https://\u{2122}\u{ff45}xample.com/a", "tmexample.com"),
        ] {
            let u = parse_absolute(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(u.host, host, "{raw}");
            assert!(!u.is_local(), "{raw}");
        }
        // Neighbours UTS46 does not map to ASCII are
        // never expanded to their compatibility letters
        // (Node punycodes them as distinct hosts; the
        // label rules here refuse symbol characters):
        // pound sign, prescription take, and ounce sign
        // do not become lb/rx/oz.
        for raw in ['\u{2114}', '\u{211e}', '\u{2125}'] {
            assert!(
                parse_absolute(&format!("https://a{raw}b.com/a")).is_none(),
                "U+{:04X}",
                raw as u32
            );
        }
        // Forms whose expansion would conjure authority
        // structure (account of / care of, mapping to
        // a/c and c/o) stay refused, as in Node.
        assert!(parse_absolute("https://a\u{2100}b.com/a").is_none());
        assert!(parse_absolute("https://a\u{2105}b.com/a").is_none());
    }
}
